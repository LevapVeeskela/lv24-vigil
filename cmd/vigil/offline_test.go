package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/levapveeskela/lv24-vigil/internal/model"
)

func TestOfflineScanAndReview(t *testing.T) {
	dir := newTestRepo(t)
	writeTestFile(t, dir, "package.json", `{"dependencies":{"left-pad":"1.0.0"}}`)
	writeTestFile(t, dir, "change.diff", "--- a/config.go\n+++ b/config.go\n@@ -0,0 +1 @@\n+const token = \""+testGitHubToken+"\"\n")

	var osvCalls, modelCalls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/v1/querybatch" {
			osvCalls.Add(1)
			_, _ = w.Write([]byte(`{"results":[{}]}`))
			return
		}
		modelCalls.Add(1)
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"[]"}}]}`))
	}))
	defer server.Close()
	t.Setenv("VIGIL_NO_LLM", "")
	t.Setenv("VIGIL_USE_LLM", "1")
	t.Setenv("VIGIL_PROVIDER", "openai")
	t.Setenv("VIGIL_MODEL", "test")
	t.Setenv("VIGIL_API_KEY", "fixture")
	t.Setenv("VIGIL_BASE_URL", server.URL)
	t.Setenv("VIGIL_OSV", "1")
	t.Setenv("VIGIL_OSV_BASE_URL", server.URL)

	for _, command := range []string{"scan", "review"} {
		t.Run(command, func(t *testing.T) {
			args := []string{command, "--format", "json"}
			if command == "review" {
				args = append(args, "--diff", "change.diff")
			}
			run := func(flags ...string) model.ScanResult {
				t.Helper()
				osvCalls.Store(0)
				modelCalls.Store(0)
				out, stderr, err := runCLI(t, append(args, flags...)...)
				if err != nil {
					t.Fatalf("%s %v: %v, %s", command, flags, err, stderr)
				}
				var res model.ScanResult
				if err := json.Unmarshal([]byte(out), &res); err != nil || len(res.Findings) == 0 {
					t.Fatalf("expected deterministic findings, got %v, %s", err, out)
				}
				return res
			}
			res := run("--offline", "--deep", "--threat-model")
			if modelCalls.Load() != 0 || osvCalls.Load() != 0 || res.Model != nil || res.Stats.LLMCalls != 0 || res.Stats.OSVQueried {
				t.Fatalf("offline: model calls=%d, OSV calls=%d, stats=%+v", modelCalls.Load(), osvCalls.Load(), res.Stats)
			}
			// Positive controls: the same inputs reach both local stubs when
			// only the other integration is disabled.
			run("--no-llm")
			if osvCalls.Load() != 1 || modelCalls.Load() != 0 {
				t.Fatalf("--no-llm: OSV=%d model=%d", osvCalls.Load(), modelCalls.Load())
			}
			run("--no-osv")
			if osvCalls.Load() != 0 || modelCalls.Load() == 0 {
				t.Fatalf("--no-osv: OSV=%d model=%d", osvCalls.Load(), modelCalls.Load())
			}
		})
	}
}
