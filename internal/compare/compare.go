// Package compare compares two stored Vigil scan results without re-scanning
// and without reporting skipped, out-of-scope or unverified findings as fixed.
package compare

import (
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/levapveeskela/lv24-vigil/internal/model"
)

// SchemaVersion identifies the compare JSON envelope.
const SchemaVersion = "1"

// Finding transition statuses.
const (
	StatusNew              = "new"
	StatusNewRule          = "new_rule"
	StatusResolved         = "resolved"
	StatusUnverified       = "unverified"
	StatusUnchanged        = "unchanged"
	StatusAccepted         = "accepted"
	StatusSuppressedInline = "suppressed_inline"
	StatusSuppressed       = "suppressed"
	StatusReturned         = "returned"
)

// Comparability levels.
const (
	ComparabilityComparable   = "comparable"
	ComparabilityPartial      = "partial"
	ComparabilityIncomparable = "incomparable"
)

// ScanMeta captures the summary metadata of one side of a comparison.
type ScanMeta struct {
	ID         string    `json:"id"`
	StartedAt  time.Time `json:"startedAt"`
	Root       string    `json:"root,omitempty"`
	Version    string    `json:"version,omitempty"`
	Mode       string    `json:"mode,omitempty"`
	ScopeKind  string    `json:"scopeKind,omitempty"`
	BaseRef    string    `json:"baseRef,omitempty"`
	HeadCommit string    `json:"headCommit,omitempty"`
	Dirty      *bool     `json:"dirty,omitempty"`
	Findings   int       `json:"findings"`
	Suppressed int       `json:"suppressed"`
}

// Comparability reports whether two runs can be compared reliably.
type Comparability struct {
	Status  string   `json:"status"`
	Reasons []string `json:"reasons,omitempty"`
}

// Summary counts transitions by status.
type Summary struct {
	New              int `json:"new"`
	NewRule          int `json:"newRule"`
	Resolved         int `json:"resolved"`
	Unverified       int `json:"unverified"`
	Unchanged        int `json:"unchanged"`
	Accepted         int `json:"accepted"`
	SuppressedInline int `json:"suppressedInline"`
	Suppressed       int `json:"suppressed"`
	Returned         int `json:"returned"`
	StillSuppressed  int `json:"stillSuppressed"`
}

// Item describes one finding transition between before and after scans.
type Item struct {
	Status        string         `json:"status"`
	Reason        string         `json:"reason,omitempty"`
	Finding       model.Finding  `json:"finding"`
	BeforeFinding *model.Finding `json:"beforeFinding,omitempty"`
}

// Result is the machine-readable output of comparing two scan results.
type Result struct {
	SchemaVersion string        `json:"schemaVersion"`
	Before        ScanMeta      `json:"before"`
	After         ScanMeta      `json:"after"`
	Comparability Comparability `json:"comparability"`
	Summary       Summary       `json:"summary"`
	Items         []Item        `json:"items"`
}

// Compare computes deterministic transitions between before and after scans.
// Absent findings are marked resolved only when scope, rule execution and
// file coverage prove the target was actually re-checked.
func Compare(before, after *model.ScanResult) (*Result, error) {
	if before == nil || after == nil {
		return nil, errors.New("compare: both before and after scan results are required")
	}

	comp := evaluateComparability(before, after)
	beforeRules := toSet(scopeRuleIDs(before.Scope))
	afterRules := toSet(scopeRuleIDs(after.Scope))
	afterScanned := toPathSet(scopeScannedPaths(after.Scope))
	expiredIDs := expiredBaselineIDs(after.Errors)
	hasFatalErrors := hasNonBaselineErrors(after.Errors)

	bActive := groupByFingerprint(before.Findings)
	aActive := groupByFingerprint(after.Findings)
	bSupp := groupByFingerprint(before.Suppressed)
	aSupp := groupByFingerprint(after.Suppressed)

	fpSet := make(map[string]struct{}, len(bActive)+len(aActive)+len(bSupp)+len(aSupp))
	for fp := range bActive {
		fpSet[fp] = struct{}{}
	}
	for fp := range aActive {
		fpSet[fp] = struct{}{}
	}
	for fp := range bSupp {
		fpSet[fp] = struct{}{}
	}
	for fp := range aSupp {
		fpSet[fp] = struct{}{}
	}
	fps := make([]string, 0, len(fpSet))
	for fp := range fpSet {
		fps = append(fps, fp)
	}
	sort.Strings(fps)

	var summary Summary
	items := make([]Item, 0, len(before.Findings)+len(after.Findings))

	for _, fp := range fps {
		ba := bActive[fp]
		aa := aActive[fp]
		bs := bSupp[fp]
		as := aSupp[fp]

		// 1. Pair active -> active (unchanged, including line shifts and duplicates).
		n := min(len(ba), len(aa))
		for i := 0; i < n; i++ {
			bf := ba[i]
			af := aa[i]
			items = append(items, Item{
				Status:        StatusUnchanged,
				Finding:       af,
				BeforeFinding: &bf,
			})
			summary.Unchanged++
		}
		ba = ba[n:]
		aa = aa[n:]

		// 2. Pair remaining active -> suppressed (accepted / inline suppressed).
		n = min(len(ba), len(as))
		for i := 0; i < n; i++ {
			bf := ba[i]
			af := as[i]
			af.Suppressed = true
			status, reason := classifySuppression(af.SuppressKind)
			items = append(items, Item{
				Status:        status,
				Reason:        reason,
				Finding:       af,
				BeforeFinding: &bf,
			})
			switch status {
			case StatusAccepted:
				summary.Accepted++
			case StatusSuppressedInline:
				summary.SuppressedInline++
			default:
				summary.Suppressed++
			}
		}
		ba = ba[n:]
		as = as[n:]

		// 3. Pair suppressed -> remaining active (returned).
		n = min(len(bs), len(aa))
		for i := 0; i < n; i++ {
			bf := bs[i]
			af := aa[i]
			reason := returnedReason(bf, af, after.Scope, expiredIDs)
			items = append(items, Item{
				Status:        StatusReturned,
				Reason:        reason,
				Finding:       af,
				BeforeFinding: &bf,
			})
			summary.Returned++
		}
		bs = bs[n:]
		aa = aa[n:]

		// 4. Pair remaining suppressed -> remaining suppressed.
		n = min(len(bs), len(as))
		summary.StillSuppressed += n

		// 5. Remaining unmatched before-active findings: resolved vs unverified.
		for _, bf := range ba {
			if reason := unverifiedReason(before, after, bf, afterRules, afterScanned, hasFatalErrors); reason != "" {
				items = append(items, Item{
					Status:        StatusUnverified,
					Reason:        reason,
					Finding:       bf,
					BeforeFinding: &bf,
				})
				summary.Unverified++
			} else {
				items = append(items, Item{
					Status:        StatusResolved,
					Finding:       bf,
					BeforeFinding: &bf,
				})
				summary.Resolved++
			}
		}

		// 6. Remaining unmatched after-active findings: new vs new_rule.
		for _, af := range aa {
			if before.Scope != nil && len(beforeRules) > 0 && af.RuleID != "" {
				if _, existed := beforeRules[af.RuleID]; !existed {
					items = append(items, Item{
						Status:  StatusNewRule,
						Reason:  "rule_added",
						Finding: af,
					})
					summary.NewRule++
					continue
				}
			}
			items = append(items, Item{
				Status:  StatusNew,
				Finding: af,
			})
			summary.New++
		}
	}

	sortItems(items)

	return &Result{
		SchemaVersion: SchemaVersion,
		Before:        buildMeta(before),
		After:         buildMeta(after),
		Comparability: comp,
		Summary:       summary,
		Items:         items,
	}, nil
}

func buildMeta(res *model.ScanResult) ScanMeta {
	meta := ScanMeta{
		ID:         res.ID,
		StartedAt:  res.StartedAt,
		Root:       res.Root,
		Version:    res.Version,
		Mode:       res.Mode,
		Findings:   len(res.Findings),
		Suppressed: len(res.Suppressed),
	}
	if res.Scope != nil {
		meta.ScopeKind = res.Scope.Kind
		meta.BaseRef = res.Scope.BaseRef
		meta.HeadCommit = res.Scope.HeadCommit
		meta.Dirty = res.Scope.Dirty
	}
	return meta
}

func evaluateComparability(before, after *model.ScanResult) Comparability {
	var reasons []string
	add := func(r string) {
		for _, existing := range reasons {
			if existing == r {
				return
			}
		}
		reasons = append(reasons, r)
	}

	incomparable := false
	if before.Scope == nil || after.Scope == nil {
		add("unknown_scope")
		incomparable = true
	}
	if rootsDiffer(before.Root, after.Root) {
		add("different_project")
		incomparable = true
	}
	if before.Scope != nil && after.Scope != nil {
		if before.Scope.Kind != after.Scope.Kind {
			add("scope_kind_mismatch")
		}
		if before.Scope.Kind == model.ScopeKindDiff || after.Scope.Kind == model.ScopeKindDiff {
			add("diff_only_scope")
			if after.Scope.Kind == model.ScopeKindDiff {
				incomparable = true
			}
		}
		if before.Scope.Kind == model.ScopeKindChanged && after.Scope.Kind == model.ScopeKindChanged &&
			before.Scope.BaseRef != after.Scope.BaseRef {
			add("base_ref_mismatch")
		}
		if before.Scope.RulesetHash != after.Scope.RulesetHash {
			add("ruleset_mismatch")
		}
		if before.Scope.FilterHash != after.Scope.FilterHash {
			add("filter_mismatch")
		}
		if before.Version != "" && after.Version != "" && before.Version != after.Version {
			add("engine_version_mismatch")
		}
	}
	if hasCoverageGaps(after) {
		add("coverage_gaps")
	}

	status := ComparabilityComparable
	if incomparable {
		status = ComparabilityIncomparable
	} else if len(reasons) > 0 {
		status = ComparabilityPartial
	}
	return Comparability{Status: status, Reasons: reasons}
}

func hasCoverageGaps(res *model.ScanResult) bool {
	if res.Stats.Truncated > 0 || (res.Stats.FindingsTotal > 0 && res.Stats.FindingsTotal > len(res.Findings)) {
		return true
	}
	if hasNonBaselineErrors(res.Errors) {
		return true
	}
	return hasGapSkipReasons(res.Stats.SkippedReasons)
}

func hasGapSkipReasons(reasons map[string]int) bool {
	for k, n := range reasons {
		if n <= 0 {
			continue
		}
		if strings.HasSuffix(k, "_error") {
			return true
		}
		switch k {
		case "missing", "too_large", "outside_root", "unsafe_path":
			return true
		}
	}
	return false
}

func hasNonBaselineErrors(errs []string) bool {
	for _, msg := range errs {
		trimmed := strings.TrimSpace(msg)
		if trimmed == "" {
			continue
		}
		if isExpiredBaselineWarning(trimmed) {
			continue
		}
		return true
	}
	return false
}

func isExpiredBaselineWarning(msg string) bool {
	return strings.HasPrefix(msg, "baseline entry for ") && strings.Contains(msg, " expired on ")
}

func expiredBaselineIDs(errs []string) map[string]struct{} {
	var out map[string]struct{}
	for _, msg := range errs {
		if !isExpiredBaselineWarning(msg) {
			continue
		}
		rest := strings.TrimPrefix(msg, "baseline entry for ")
		if idx := strings.Index(rest, " expired on "); idx > 0 {
			id := strings.ToUpper(strings.TrimSpace(rest[:idx]))
			if out == nil {
				out = make(map[string]struct{})
			}
			out[id] = struct{}{}
		}
	}
	return out
}

func classifySuppression(kind string) (status, reason string) {
	switch kind {
	case model.SuppressKindBaseline:
		return StatusAccepted, "baseline"
	case model.SuppressKindInline:
		return StatusSuppressedInline, "inline"
	default:
		return StatusSuppressed, "suppressed"
	}
}

func returnedReason(before, after model.Finding, afterScope *model.ScanScope, expired map[string]struct{}) string {
	if afterScope != nil {
		if afterScope.NoBaseline && before.SuppressKind == model.SuppressKindBaseline {
			return "baseline_disabled"
		}
		if afterScope.NoInlineSuppressions && before.SuppressKind == model.SuppressKindInline {
			return "inline_disabled"
		}
	}
	for _, candidate := range []string{before.ID, after.ID} {
		if candidate == "" {
			continue
		}
		if _, ok := expired[strings.ToUpper(candidate)]; ok {
			return "suppression_expired"
		}
	}
	return "suppression_removed"
}

func unverifiedReason(
	before, after *model.ScanResult,
	bf model.Finding,
	afterRules map[string]struct{},
	afterScanned map[string]struct{},
	hasFatalErrors bool,
) string {
	switch {
	case before.Scope == nil || after.Scope == nil:
		return "unknown_scope"
	case rootsDiffer(before.Root, after.Root):
		return "different_project"
	case after.Scope.Kind == model.ScopeKindDiff:
		return "diff_only_scope"
	case bf.Source == model.SourceLLM:
		return "non_deterministic_source"
	case after.Stats.RulesRun == 0 || bf.RuleID == "":
		return "rule_not_run"
	}
	if len(afterRules) > 0 {
		if _, ok := afterRules[bf.RuleID]; !ok {
			return "rule_not_run"
		}
	}
	if after.Scope.MinSeverity != "" && !bf.Severity.AtLeast(after.Scope.MinSeverity) {
		return "filtered_by_severity"
	}
	if after.Stats.Truncated > 0 || (after.Stats.FindingsTotal > 0 && after.Stats.FindingsTotal > len(after.Findings)) {
		return "findings_truncated"
	}

	target := normPath(bf.Location.Path)
	if reason, skipped := lookupSkippedPath(after.Scope.SkippedPaths, target); skipped {
		return "file_skipped:" + reason
	}
	if hasFatalErrors {
		return "scan_error"
	}
	if !after.Scope.ScannedPathsTruncated {
		if _, scanned := afterScanned[target]; !scanned {
			if after.Scope.Kind == model.ScopeKindChanged || after.Scope.Kind == model.ScopeKindPaths {
				return "outside_scope"
			}
			return "file_absent"
		}
		return ""
	}
	// When ScannedPaths was capped, we can only prove absence was scanned in a
	// clean full scan with identical filters and untruncated skip tracking.
	if after.Scope.Kind != model.ScopeKindFull || after.Scope.SkippedPathsTruncated || hasGapSkipReasons(after.Stats.SkippedReasons) {
		return "coverage_incomplete"
	}
	if before.Scope.FilterHash != after.Scope.FilterHash {
		return "filter_changed"
	}
	return ""
}

func lookupSkippedPath(skipped map[string]string, target string) (string, bool) {
	if len(skipped) == 0 || target == "" {
		return "", false
	}
	if reason, ok := skipped[target]; ok {
		return reason, true
	}
	for k, v := range skipped {
		if normPath(k) == target {
			return v, true
		}
	}
	return "", false
}

func groupByFingerprint(in []model.Finding) map[string][]model.Finding {
	out := make(map[string][]model.Finding, len(in))
	for _, f := range in {
		fp := f.Fingerprint
		if fp == "" {
			fp = f.ComputeFingerprint()
		}
		out[fp] = append(out[fp], f)
	}
	for fp := range out {
		sort.SliceStable(out[fp], func(i, j int) bool {
			a, b := out[fp][i], out[fp][j]
			if a.Location.Path != b.Location.Path {
				return a.Location.Path < b.Location.Path
			}
			if a.Location.StartLine != b.Location.StartLine {
				return a.Location.StartLine < b.Location.StartLine
			}
			return a.ID < b.ID
		})
	}
	return out
}

func statusPriority(status string) int {
	switch status {
	case StatusNew:
		return 0
	case StatusNewRule:
		return 1
	case StatusReturned:
		return 2
	case StatusUnverified:
		return 3
	case StatusResolved:
		return 4
	case StatusAccepted:
		return 5
	case StatusSuppressedInline:
		return 6
	case StatusSuppressed:
		return 7
	case StatusUnchanged:
		return 8
	default:
		return 9
	}
}

func sortItems(items []Item) {
	sort.SliceStable(items, func(i, j int) bool {
		a, b := items[i], items[j]
		if pa, pb := statusPriority(a.Status), statusPriority(b.Status); pa != pb {
			return pa < pb
		}
		if ra, rb := a.Finding.Severity.Rank(), b.Finding.Severity.Rank(); ra != rb {
			return ra > rb
		}
		if a.Finding.Location.Path != b.Finding.Location.Path {
			return a.Finding.Location.Path < b.Finding.Location.Path
		}
		if a.Finding.Location.StartLine != b.Finding.Location.StartLine {
			return a.Finding.Location.StartLine < b.Finding.Location.StartLine
		}
		return a.Finding.ID < b.Finding.ID
	})
}

func scopeRuleIDs(scope *model.ScanScope) []string {
	if scope == nil {
		return nil
	}
	return scope.RuleIDs
}

func scopeScannedPaths(scope *model.ScanScope) []string {
	if scope == nil {
		return nil
	}
	return scope.ScannedPaths
}

func toSet(items []string) map[string]struct{} {
	if len(items) == 0 {
		return nil
	}
	s := make(map[string]struct{}, len(items))
	for _, item := range items {
		if item != "" {
			s[item] = struct{}{}
		}
	}
	return s
}

func toPathSet(items []string) map[string]struct{} {
	if len(items) == 0 {
		return nil
	}
	s := make(map[string]struct{}, len(items))
	for _, item := range items {
		if p := normPath(item); p != "" {
			s[p] = struct{}{}
		}
	}
	return s
}

func normPath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	p = strings.ReplaceAll(p, "\\", "/")
	p = filepath.ToSlash(filepath.Clean(filepath.FromSlash(p)))
	p = strings.TrimPrefix(p, "./")
	if runtime.GOOS == "windows" {
		p = strings.ToLower(p)
	}
	return p
}

func rootsDiffer(a, b string) bool {
	if strings.TrimSpace(a) == "" || strings.TrimSpace(b) == "" {
		return false
	}
	return normPath(a) != normPath(b)
}

// RenderMarkdown formats a comparison result as a concise Markdown report.
func RenderMarkdown(r *Result) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "# Vigil scan comparison\n\n")
	fmt.Fprintf(&b, "- **Before:** `%s` (%s)\n", r.Before.ID, nonEmpty(r.Before.ScopeKind, "unknown"))
	fmt.Fprintf(&b, "- **After:** `%s` (%s)\n", r.After.ID, nonEmpty(r.After.ScopeKind, "unknown"))
	fmt.Fprintf(&b, "- **Comparability:** `%s`", r.Comparability.Status)
	if len(r.Comparability.Reasons) > 0 {
		fmt.Fprintf(&b, " (%s)", strings.Join(r.Comparability.Reasons, ", "))
	}
	b.WriteString("\n\n")

	fmt.Fprintf(&b, "| Status | Count |\n|---|---:|\n")
	fmt.Fprintf(&b, "| New | %d |\n", r.Summary.New)
	fmt.Fprintf(&b, "| New (added rule) | %d |\n", r.Summary.NewRule)
	fmt.Fprintf(&b, "| Returned | %d |\n", r.Summary.Returned)
	fmt.Fprintf(&b, "| Unverified | %d |\n", r.Summary.Unverified)
	fmt.Fprintf(&b, "| Resolved | %d |\n", r.Summary.Resolved)
	fmt.Fprintf(&b, "| Accepted (baseline) | %d |\n", r.Summary.Accepted)
	fmt.Fprintf(&b, "| Suppressed (inline) | %d |\n", r.Summary.SuppressedInline)
	fmt.Fprintf(&b, "| Suppressed | %d |\n", r.Summary.Suppressed)
	fmt.Fprintf(&b, "| Unchanged | %d |\n", r.Summary.Unchanged)
	fmt.Fprintf(&b, "| Still suppressed | %d |\n", r.Summary.StillSuppressed)

	if len(r.Items) > 0 {
		b.WriteString("\n## Changes\n\n")
		for _, item := range r.Items {
			reason := ""
			if item.Reason != "" {
				reason = " (" + item.Reason + ")"
			}
			fmt.Fprintf(&b, "- **%s%s** · `%s` · `%s` · `%s:%d` — %s\n",
				item.Status, reason, item.Finding.Severity, item.Finding.RuleID,
				item.Finding.Location.Path, item.Finding.Location.StartLine, item.Finding.Title)
		}
	}
	return []byte(b.String())
}

func nonEmpty(v, fallback string) string {
	if strings.TrimSpace(v) == "" {
		return fallback
	}
	return v
}
