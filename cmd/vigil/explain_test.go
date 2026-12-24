package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/levapveeskela/lv24-vigil/internal/guidance"
	"github.com/levapveeskela/lv24-vigil/internal/model"
	"github.com/levapveeskela/lv24-vigil/internal/rules"
	"github.com/levapveeskela/lv24-vigil/internal/store"
	"github.com/levapveeskela/lv24-vigil/internal/tools"
)

func cliJSON[T any](t *testing.T, args ...string) T {
	t.Helper()
	out, stderr, err := runCLI(t, append(args, "--json")...)
	if err != nil {
		t.Fatalf("%s: %v, %s", args[0], err, stderr)
	}
	var result T
	if err := json.Unmarshal([]byte(out), &result); err != nil {
		t.Fatalf("%s invalid JSON: %v", args[0], err)
	}
	return result
}

func TestInstructionsAndHistoryAreLocal(t *testing.T) {
	dir := newTestRepo(t)
	t.Setenv("VIGIL_PROVIDER", "invalid-provider")
	guide := cliJSON[guidance.Guide](t, "instructions")
	names := tools.ToolNames()
	if guide.SchemaVersion != "1" || guide.Version == "" || guide.Policy == "" || len(guide.Tools) != len(names) {
		t.Fatal("missing policy, schema or tools")
	}
	for i, tool := range guide.Tools {
		if tool.Name != names[i] || tool.Instruction == "" {
			t.Errorf("missing guidance for %s", names[i])
		}
	}
	if !strings.Contains(guide.SystemPrompt(), "Отсутствие меры не доказывает") {
		t.Error("release-hardening qualification missing")
	}
	if h := cliJSON[historyReport](t, "history"); h.SchemaVersion != "1" || h.Scans == nil || len(h.Scans) != 0 {
		t.Fatalf("expected an empty array: %+v", h)
	}
	s, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	first := &model.ScanResult{Root: dir, StartedAt: time.Now().Add(-time.Hour), Findings: []model.Finding{{Severity: model.SeverityHigh}}}
	other := &model.ScanResult{Root: t.TempDir(), StartedAt: time.Now()}
	for _, scan := range []*model.ScanResult{first, other} {
		if err := s.Save(scan); err != nil {
			t.Fatal(err)
		}
	}
	h := cliJSON[historyReport](t, "history", "--limit", "1")
	if len(h.Scans) != 1 || h.Scans[0].ID != first.ID || h.Scans[0].High != 1 {
		t.Fatalf("history must filter by root before limiting: %+v", h)
	}
	t.Setenv("VIGIL_PROVIDER", "")
	out, _, err := runCLI(t, "report", "--offline", "--format", "json", "--output", "-")
	if err != nil || decodeScan(t, out).ID != first.ID {
		t.Fatalf("unexpected latest scan for the selected folder: %v", err)
	}
	for _, args := range [][]string{
		{"report", "--offline", "--scan", other.ID}, {"history", "--limit", "-1"},
		{"history", "--limit", "101"}, {"instructions", "unexpected"}, {"explain"},
	} {
		if _, _, err := runCLI(t, args...); err == nil {
			t.Errorf("unexpected success for %v", args)
		}
	}
}

func TestExplainSendsOnlyOfficialRuleMetadata(t *testing.T) {
	dir := newTestRepo(t)
	const marker = "PRIVATE_PROJECT_TEXT"
	writeTestFile(t, dir, "source.txt", marker)
	f := model.Finding{
		ID: "VGL-FIXTURE", RuleID: "VGL-SEC-001", Title: marker, Description: marker, Evidence: marker,
		Location: model.Location{Path: "source.txt", StartLine: 1, Snippet: marker},
	}
	scan := &model.ScanResult{Root: dir, StartedAt: time.Now(), Findings: []model.Finding{f}}
	s, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Save(scan); err != nil {
		t.Fatal(err)
	}
	guide := cliJSON[guidance.Guide](t, "instructions")
	meta := rules.Default().Filter([]string{f.RuleID}, nil)[0].Meta()
	expected, err := json.Marshal(meta)
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.Path != "/v1/chat/completions" || r.Header.Get("Authorization") != "" {
			t.Error("wrong endpoint or inherited Authorization")
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		for _, private := range []string{marker, f.ID, f.Location.Path, scan.ID, filepath.Base(filepath.Dir(dir)), "private-profile-key"} {
			if strings.Contains(string(body), private) {
				t.Error("request contained data outside the registry")
			}
		}
		var req struct {
			Messages []struct{ Role, Content string }
			Model    string
		}
		if err := json.Unmarshal(body, &req); err != nil || req.Model != "fixture-model" || len(req.Messages) != 2 ||
			req.Messages[0].Role != "system" || req.Messages[0].Content != guide.SystemPrompt() ||
			req.Messages[1].Role != "user" || req.Messages[1].Content != string(expected) {
			t.Error("model request does not match the displayed guide and registry metadata")
		}
		_, _ = io.WriteString(w, `{"choices":[{"message":{"content":"Пояснение по правилу."}}]}`)
	}))
	defer server.Close()
	configDir := t.TempDir()
	writeTestFile(t, configDir, "profile.yaml", "provider: openai\napi_key: private-profile-key\n")
	t.Setenv("VIGIL_CONFIG", filepath.Join(configDir, "profile.yaml"))
	t.Setenv("VIGIL_NO_LLM", "")
	t.Setenv("VIGIL_USE_LLM", "1")
	t.Setenv("VIGIL_PROVIDER", "custom")
	t.Setenv("VIGIL_NO_AUTH", "1")
	t.Setenv("VIGIL_MODEL", "fixture-model")
	t.Setenv("VIGIL_BASE_URL", server.URL+"/v1")
	got := cliJSON[explanationReport](t, "explain", f.ID, "--scan", scan.ID)
	if got.ScanID != scan.ID || got.FindingID != f.ID || got.Provider != "custom" || got.Model != "fixture-model" ||
		got.SchemaVersion != "1" || got.Explanation != "Пояснение по правилу." {
		t.Fatalf("unexpected explanation: %+v", got)
	}
	scan.Findings[0].RuleID = marker
	if err := s.Save(scan); err != nil {
		t.Fatal(err)
	}
	if _, _, err := runCLI(t, "explain", f.ID, "--scan", scan.ID); err == nil {
		t.Error("unregistered rule accepted")
	}
	scan.Findings[0] = f
	scan.Root = t.TempDir()
	if err := s.Save(scan); err != nil {
		t.Fatal(err)
	}
	if _, _, err := runCLI(t, "explain", f.ID, "--scan", scan.ID); err == nil {
		t.Error("another directory's scan accepted")
	}
	if calls.Load() != 1 {
		t.Fatalf("got %d requests, want one", calls.Load())
	}
}
