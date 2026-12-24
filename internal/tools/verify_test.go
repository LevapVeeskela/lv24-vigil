package tools_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/levapveeskela/lv24-vigil/internal/scanner"
)

func TestVerifyRequiresTargetCoverage(t *testing.T) {
	h := newHarness(t)
	const target = ".mcp.json"
	const original = `{"mcpServers":{"fs":{"command":"npx","args":["-y","@scope/server"]}}}`
	write := func(content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(h.repo, target), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(original)
	scan := h.scan()
	var id string
	for _, f := range scan.Findings {
		if f.RuleID == "VGL-MCP-001" {
			id = f.ID
			break
		}
	}
	if id == "" {
		t.Fatal("expected MCP fixture finding")
	}
	verify := func(paths []string, files int, reason string, present bool) {
		t.Helper()
		result := h.client.mustTool("vigil_verify", map[string]any{"findingId": id, "scanId": scan.ID, "paths": paths})
		got := structuredInto[struct {
			verifyPayload
			Inconclusive bool   `json:"inconclusive"`
			Reason       string `json:"reason"`
			FilesScanned int    `json:"filesScanned"`
		}](t, result)
		if got.FilesScanned != files || got.Reason != reason || got.Inconclusive != (reason != "") ||
			got.StillPresent != present || got.Resolved != (reason == "" && !present) {
			t.Fatalf("verify %v: got %+v, want files=%d reason=%q present=%v", paths, got, files, reason, present)
		}
		if reason != "" && !strings.Contains(textOf(t, result), reason) {
			t.Fatalf("missing reason in summary: %s", textOf(t, result))
		}
	}
	verify(nil, 1, "", true)
	verify([]string{"config.py"}, 1, "target_not_selected", false)
	write(original + strings.Repeat(" ", int(scanner.DefaultMaxFileBytes)))
	verify(nil, 0, "too_large", false)
	verify([]string{"config.py", target}, 1, "too_large", false)
	write("\x00\x00")
	verify(nil, 0, "binary", false)
	write(original)
	h.app.Config.Scan.DisableRules = []string{"VGL-MCP-001"}
	verify(nil, 1, "rule_unavailable", false)
	h.app.Config.Scan.DisableRules = nil
	write(strings.Replace(original, "@scope/server", "@scope/server@1.2.3", 1))
	verify([]string{target, "../outside"}, 1, "scan_error", false)
	verify([]string{target, "missing.py"}, 1, "partial", false)
	verify([]string{target, "./" + target}, 1, "", false)
	verify([]string{"config.py", "./" + target}, 2, "", false)
	if err := os.Remove(filepath.Join(h.repo, target)); err != nil {
		t.Fatal(err)
	}
	verify(nil, 0, "missing", false)
}

func TestVerifySuppressionDoesNotResolve(t *testing.T) {
	h := newHarness(t)
	before := h.scan()
	f := before.Findings[0]
	contents := "# vigil:ignore " + f.RuleID + " reason=fixture\naws_access_key_id = \"" + awsKey + "\"\n"
	if err := os.WriteFile(filepath.Join(h.repo, f.Location.Path), []byte(contents), 0o644); err != nil {
		t.Fatal(err)
	}
	updated := h.client.mustTool("vigil_scan", nil)
	if len(structuredInto[struct{ Suppressed []struct{} }](t, updated).Suppressed) == 0 {
		t.Fatal("fixture did not suppress the original finding")
	}
	res := h.client.mustTool("vigil_verify", map[string]any{"scanId": before.ID, "findingId": f.ID})
	if got := structuredInto[verifyPayload](t, res); got.Resolved || !got.StillPresent {
		t.Fatalf("inline suppression was treated as a fix: %+v", got)
	}
}
