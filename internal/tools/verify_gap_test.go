package tools

import (
	"testing"

	"github.com/levapveeskela/lv24-vigil/internal/model"
)

func TestVerificationGap(t *testing.T) {
	target := model.Finding{RuleID: "test", Location: model.Location{Path: "file"}}
	coverage := map[string]string{"file": ""}
	for _, tc := range []struct {
		stats model.Stats
		want  string
	}{
		{model.Stats{RulesRun: 1}, "no_files_scanned"},
		{model.Stats{FilesScanned: 1}, "rule_unavailable"},
		{model.Stats{FilesScanned: 1, RulesRun: 1, Truncated: 1}, "truncated"},
		{model.Stats{FilesScanned: 1, RulesRun: 1, FindingsTotal: 1}, "truncated"},
	} {
		if got := verificationGap(&model.ScanResult{Stats: tc.stats}, coverage, target, true); got != tc.want {
			t.Errorf("stats %+v: got %q, want %q", tc.stats, got, tc.want)
		}
	}
}
