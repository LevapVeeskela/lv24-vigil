package compare

import (
	"testing"

	"github.com/levapveeskela/lv24-vigil/internal/model"
)

func makeFinding(ruleID, path string, line int, sev model.Severity, ev string) model.Finding {
	f := model.Finding{
		RuleID:   ruleID,
		Title:    "Test finding",
		Severity: sev,
		Source:   model.SourceRule,
		Location: model.Location{Path: path, StartLine: line},
		Evidence: ev,
	}
	f.Normalize()
	return f
}

func baseScope(kind string, rules, scanned []string) *model.ScanScope {
	return &model.ScanScope{
		Kind:         kind,
		RulesetHash:  "rs-1",
		RuleIDs:      rules,
		FilterHash:   "fh-1",
		MinSeverity:  model.SeverityLow,
		MaxFileBytes: 2 << 20,
		ScannedPaths: scanned,
	}
}

func baseScan(id, root string, scope *model.ScanScope, findings ...model.Finding) *model.ScanResult {
	return &model.ScanResult{
		ID:       id,
		Root:     root,
		Version:  "0.11.0",
		Mode:     "standard",
		Scope:    scope,
		Findings: findings,
		Stats: model.Stats{
			FilesScanned: len(scope.ScannedPaths),
			RulesRun:     len(scope.RuleIDs),
		},
	}
}

func TestIdenticalFullScansAreComparableAndUnchanged(t *testing.T) {
	f := makeFinding("VGL-MCP-001", "a.json", 3, model.SeverityHigh, "npx -y pkg")
	b := baseScan("scan_1", "/proj", baseScope(model.ScopeKindFull, []string{"VGL-MCP-001"}, []string{"a.json"}), f)
	a := baseScan("scan_2", "/proj", baseScope(model.ScopeKindFull, []string{"VGL-MCP-001"}, []string{"a.json"}), f)

	res, err := Compare(b, a)
	if err != nil {
		t.Fatal(err)
	}
	if res.Comparability.Status != ComparabilityComparable {
		t.Fatalf("comparability = %+v, want comparable", res.Comparability)
	}
	if res.Summary.Unchanged != 1 || res.Summary.Resolved != 0 || res.Summary.Unverified != 0 || res.Summary.New != 0 {
		t.Fatalf("unexpected summary: %+v", res.Summary)
	}
}

func TestVerifiedFixResolvedOnlyWhenFileAndRuleCovered(t *testing.T) {
	f := makeFinding("VGL-MCP-001", "a.json", 3, model.SeverityHigh, "npx -y pkg")
	b := baseScan("scan_1", "/proj", baseScope(model.ScopeKindFull, []string{"VGL-MCP-001"}, []string{"a.json"}), f)
	a := baseScan("scan_2", "/proj", baseScope(model.ScopeKindFull, []string{"VGL-MCP-001"}, []string{"a.json"}))

	res, err := Compare(b, a)
	if err != nil {
		t.Fatal(err)
	}
	if res.Comparability.Status != ComparabilityComparable {
		t.Fatalf("comparability = %+v, want comparable", res.Comparability)
	}
	if res.Summary.Resolved != 1 || res.Items[0].Status != StatusResolved {
		t.Fatalf("got summary=%+v items=%+v, want 1 resolved", res.Summary, res.Items)
	}
}

func TestSkippedFilesNeverReportResolved(t *testing.T) {
	for _, reason := range []string{"too_large", "read_error", "missing", "ignored"} {
		t.Run(reason, func(t *testing.T) {
			f := makeFinding("VGL-MCP-001", "target.json", 2, model.SeverityHigh, "npx -y pkg")
			b := baseScan("scan_1", "/proj", baseScope(model.ScopeKindFull, []string{"VGL-MCP-001"}, []string{"target.json", "other.json"}), f)
			afterScope := baseScope(model.ScopeKindFull, []string{"VGL-MCP-001"}, []string{"other.json"})
			afterScope.SkippedPaths = map[string]string{"target.json": reason}
			a := baseScan("scan_2", "/proj", afterScope)
			a.Stats.FilesSkipped = 1
			a.Stats.SkippedReasons = map[string]int{reason: 1}

			res, err := Compare(b, a)
			if err != nil {
				t.Fatal(err)
			}
			if res.Summary.Resolved != 0 || res.Summary.Unverified != 1 {
				t.Fatalf("reason %s: summary = %+v, want 0 resolved / 1 unverified", reason, res.Summary)
			}
			if res.Items[0].Reason != "file_skipped:"+reason {
				t.Fatalf("item reason = %q, want file_skipped:%s", res.Items[0].Reason, reason)
			}
		})
	}
}

func TestLineShiftKeepsFingerprintUnchanged(t *testing.T) {
	bf := makeFinding("VGL-MCP-001", "a.json", 3, model.SeverityHigh, "npx -y pkg")
	af := makeFinding("VGL-MCP-001", "a.json", 17, model.SeverityHigh, "npx -y pkg")
	b := baseScan("scan_1", "/proj", baseScope(model.ScopeKindFull, []string{"VGL-MCP-001"}, []string{"a.json"}), bf)
	a := baseScan("scan_2", "/proj", baseScope(model.ScopeKindFull, []string{"VGL-MCP-001"}, []string{"a.json"}), af)

	res, err := Compare(b, a)
	if err != nil {
		t.Fatal(err)
	}
	if res.Summary.Unchanged != 1 || res.Summary.New != 0 || res.Summary.Resolved != 0 {
		t.Fatalf("line shift summary = %+v, want 1 unchanged", res.Summary)
	}
	if res.Items[0].Finding.Location.StartLine != 17 || res.Items[0].BeforeFinding.Location.StartLine != 3 {
		t.Fatalf("unexpected line numbers: %+v", res.Items[0])
	}
}

func TestDuplicateFingerprintMultiplicity(t *testing.T) {
	f1 := makeFinding("VGL-MCP-001", "a.json", 3, model.SeverityHigh, "npx -y pkg")
	f2 := makeFinding("VGL-MCP-001", "a.json", 9, model.SeverityHigh, "npx -y pkg")
	b := baseScan("scan_1", "/proj", baseScope(model.ScopeKindFull, []string{"VGL-MCP-001"}, []string{"a.json"}), f1, f2)
	a := baseScan("scan_2", "/proj", baseScope(model.ScopeKindFull, []string{"VGL-MCP-001"}, []string{"a.json"}), f1)

	res, err := Compare(b, a)
	if err != nil {
		t.Fatal(err)
	}
	if res.Summary.Unchanged != 1 || res.Summary.Resolved != 1 || res.Summary.New != 0 {
		t.Fatalf("2->1 summary = %+v, want 1 unchanged / 1 resolved", res.Summary)
	}

	resRev, err := Compare(a, b)
	if err != nil {
		t.Fatal(err)
	}
	if resRev.Summary.Unchanged != 1 || resRev.Summary.New != 1 || resRev.Summary.Resolved != 0 {
		t.Fatalf("1->2 summary = %+v, want 1 unchanged / 1 new", resRev.Summary)
	}
}

func TestDeletedOrRenamedFileIsUnverified(t *testing.T) {
	f := makeFinding("VGL-MCP-001", "old.json", 2, model.SeverityHigh, "npx -y pkg")
	b := baseScan("scan_1", "/proj", baseScope(model.ScopeKindFull, []string{"VGL-MCP-001"}, []string{"old.json"}), f)
	a := baseScan("scan_2", "/proj", baseScope(model.ScopeKindFull, []string{"VGL-MCP-001"}, []string{"renamed.json"}))

	res, err := Compare(b, a)
	if err != nil {
		t.Fatal(err)
	}
	if res.Summary.Resolved != 0 || res.Summary.Unverified != 1 || res.Items[0].Reason != "file_absent" {
		t.Fatalf("deleted/renamed = summary %+v item %+v", res.Summary, res.Items[0])
	}
}

func TestSuppressionsAcceptedInlineAndReturned(t *testing.T) {
	fBase := makeFinding("VGL-MCP-001", "a.json", 1, model.SeverityHigh, "ev-a")
	fInline := makeFinding("VGL-MCP-001", "b.json", 1, model.SeverityHigh, "ev-b")
	fRet := makeFinding("VGL-MCP-001", "c.json", 1, model.SeverityHigh, "ev-c")

	fBaseSupp := fBase
	fBaseSupp.Suppressed = true
	fBaseSupp.SuppressKind = model.SuppressKindBaseline

	fInlineSupp := fInline
	fInlineSupp.Suppressed = true
	fInlineSupp.SuppressKind = model.SuppressKindInline

	fRetSupp := fRet
	fRetSupp.Suppressed = true
	fRetSupp.SuppressKind = model.SuppressKindBaseline

	scope := baseScope(model.ScopeKindFull, []string{"VGL-MCP-001"}, []string{"a.json", "b.json", "c.json"})
	b := baseScan("scan_1", "/proj", scope, fBase, fInline)
	b.Suppressed = []model.Finding{fRetSupp}
	a := baseScan("scan_2", "/proj", scope, fRet)
	a.Suppressed = []model.Finding{fBaseSupp, fInlineSupp}
	a.Errors = []string{"baseline entry for " + fRet.ID + " expired on 2026-12-01 at c.json"}

	res, err := Compare(b, a)
	if err != nil {
		t.Fatal(err)
	}
	if res.Comparability.Status != ComparabilityComparable {
		t.Fatalf("expired baseline warning should not mark comparability partial: %+v", res.Comparability)
	}
	if res.Summary.Accepted != 1 || res.Summary.SuppressedInline != 1 || res.Summary.Returned != 1 {
		t.Fatalf("unexpected suppression summary: %+v", res.Summary)
	}
	var retItem Item
	for _, it := range res.Items {
		if it.Status == StatusReturned {
			retItem = it
		}
	}
	if retItem.Reason != "suppression_expired" {
		t.Fatalf("returned reason = %q, want suppression_expired", retItem.Reason)
	}
}

func TestRulesetChangeDistinguishesNewRuleAndDisabledRule(t *testing.T) {
	fOld := makeFinding("VGL-OLD-001", "a.json", 1, model.SeverityMedium, "old")
	fNew := makeFinding("VGL-NEW-001", "a.json", 2, model.SeverityHigh, "new")

	bScope := baseScope(model.ScopeKindFull, []string{"VGL-OLD-001"}, []string{"a.json"})
	aScope := baseScope(model.ScopeKindFull, []string{"VGL-NEW-001"}, []string{"a.json"})
	aScope.RulesetHash = "rs-2"

	b := baseScan("scan_1", "/proj", bScope, fOld)
	a := baseScan("scan_2", "/proj", aScope, fNew)

	res, err := Compare(b, a)
	if err != nil {
		t.Fatal(err)
	}
	if res.Comparability.Status != ComparabilityPartial {
		t.Fatalf("comparability = %+v, want partial", res.Comparability)
	}
	if res.Summary.NewRule != 1 || res.Summary.Unverified != 1 || res.Summary.Resolved != 0 {
		t.Fatalf("summary = %+v, want 1 newRule / 1 unverified", res.Summary)
	}
}

func TestScopeMismatchChangedAndDiff(t *testing.T) {
	f := makeFinding("VGL-MCP-001", "uncovered.json", 1, model.SeverityHigh, "npx -y pkg")
	b := baseScan("scan_1", "/proj", baseScope(model.ScopeKindFull, []string{"VGL-MCP-001"}, []string{"uncovered.json", "changed.json"}), f)
	aChanged := baseScan("scan_2", "/proj", baseScope(model.ScopeKindChanged, []string{"VGL-MCP-001"}, []string{"changed.json"}))

	resChanged, err := Compare(b, aChanged)
	if err != nil {
		t.Fatal(err)
	}
	if resChanged.Comparability.Status != ComparabilityPartial || resChanged.Summary.Unverified != 1 || resChanged.Items[0].Reason != "outside_scope" {
		t.Fatalf("changed scope = comp %+v summary %+v items %+v", resChanged.Comparability, resChanged.Summary, resChanged.Items)
	}

	aDiff := baseScan("scan_3", "/proj", baseScope(model.ScopeKindDiff, []string{"VGL-MCP-001"}, []string{"uncovered.json"}))
	resDiff, err := Compare(b, aDiff)
	if err != nil {
		t.Fatal(err)
	}
	if resDiff.Comparability.Status != ComparabilityIncomparable || resDiff.Summary.Unverified != 1 || resDiff.Items[0].Reason != "diff_only_scope" {
		t.Fatalf("diff scope = comp %+v summary %+v items %+v", resDiff.Comparability, resDiff.Summary, resDiff.Items)
	}
}

func TestTruncatedAndLegacyReportsNeverMarkResolved(t *testing.T) {
	f := makeFinding("VGL-MCP-001", "a.json", 1, model.SeverityHigh, "npx -y pkg")
	b := baseScan("scan_1", "/proj", baseScope(model.ScopeKindFull, []string{"VGL-MCP-001"}, []string{"a.json"}), f)

	aTrunc := baseScan("scan_2", "/proj", baseScope(model.ScopeKindFull, []string{"VGL-MCP-001"}, []string{"a.json"}))
	aTrunc.Stats.Truncated = 3
	resTrunc, err := Compare(b, aTrunc)
	if err != nil {
		t.Fatal(err)
	}
	if resTrunc.Summary.Resolved != 0 || resTrunc.Summary.Unverified != 1 || resTrunc.Items[0].Reason != "findings_truncated" {
		t.Fatalf("truncated = %+v %+v", resTrunc.Summary, resTrunc.Items)
	}

	aLegacy := &model.ScanResult{ID: "scan_legacy", Root: "/proj", Version: "0.11.0", Stats: model.Stats{FilesScanned: 1, RulesRun: 1}}
	resLegacy, err := Compare(b, aLegacy)
	if err != nil {
		t.Fatal(err)
	}
	if resLegacy.Comparability.Status != ComparabilityIncomparable || resLegacy.Summary.Unverified != 1 || resLegacy.Items[0].Reason != "unknown_scope" {
		t.Fatalf("legacy = %+v %+v %+v", resLegacy.Comparability, resLegacy.Summary, resLegacy.Items)
	}
}
