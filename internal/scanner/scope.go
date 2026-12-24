package scanner

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"sort"
	"strings"

	"github.com/levapveeskela/lv24-vigil/internal/gitutil"
	"github.com/levapveeskela/lv24-vigil/internal/model"
	"github.com/levapveeskela/lv24-vigil/internal/rules"
)

const (
	maxScopeScannedPaths = 5000
	maxScopeSkippedPaths = 500
)

type skipPathRecorder struct {
	paths     map[string]string
	truncated bool
}

func isGapSkipReason(reason string) bool {
	if strings.HasSuffix(reason, "_error") {
		return true
	}
	switch reason {
	case skipReasonMissing, skipReasonTooLarge, skipReasonOutsideRoot, skipReasonUnsafePath:
		return true
	default:
		return false
	}
}

func (r *skipPathRecorder) record(rel, reason string) {
	rel = filepath.ToSlash(strings.TrimSpace(rel))
	if rel == "" || reason == "" {
		return
	}
	if r.paths == nil {
		r.paths = make(map[string]string, 16)
	}
	if _, exists := r.paths[rel]; exists {
		return
	}
	if len(r.paths) < maxScopeSkippedPaths {
		r.paths[rel] = reason
		return
	}
	r.truncated = true
	if !isGapSkipReason(reason) {
		return
	}
	// When the cap is saturated by benign skips (e.g. ignored/binary files),
	// keep gap reasons visible so comparison can explain why a target was missed.
	for k, v := range r.paths {
		if !isGapSkipReason(v) {
			delete(r.paths, k)
			r.paths[rel] = reason
			return
		}
	}
}

func mergeSkippedPaths(dst map[string]string, dstTruncated bool, src map[string]string, srcTruncated bool) (map[string]string, bool) {
	rec := skipPathRecorder{paths: dst, truncated: dstTruncated || srcTruncated}
	if len(src) == 0 {
		return rec.paths, rec.truncated
	}
	keys := make([]string, 0, len(src))
	for k := range src {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		rec.record(k, src[k])
	}
	return rec.paths, rec.truncated
}

type scopeMeta struct {
	kind                  string
	baseRef               string
	skippedPaths          map[string]string
	skippedPathsTruncated bool
}

func buildScanScope(ctx context.Context, meta scopeMeta, opts Options, selected []rules.Rule, files []*rules.File) *model.ScanScope {
	kind := meta.kind
	if kind == "" {
		kind = model.ScopeKindPaths
	}
	baseRef := strings.TrimSpace(meta.baseRef)
	if kind == model.ScopeKindChanged && baseRef == "" {
		baseRef = "HEAD"
	}

	ruleSet := make(map[string]struct{}, len(selected))
	for _, r := range selected {
		id := strings.TrimSpace(r.Meta().ID)
		if id != "" {
			ruleSet[id] = struct{}{}
		}
	}
	ruleIDs := make([]string, 0, len(ruleSet))
	for id := range ruleSet {
		ruleIDs = append(ruleIDs, id)
	}
	sort.Strings(ruleIDs)

	minSev := opts.MinSeverity
	if minSev == "" {
		minSev = model.SeverityLow
	}

	scannedSet := make(map[string]struct{}, len(files))
	for _, f := range files {
		if f == nil {
			continue
		}
		p := filepath.ToSlash(strings.TrimSpace(f.Path))
		if p != "" {
			scannedSet[p] = struct{}{}
		}
	}
	scanned := make([]string, 0, len(scannedSet))
	for p := range scannedSet {
		scanned = append(scanned, p)
	}
	sort.Strings(scanned)
	scannedTruncated := false
	if len(scanned) > maxScopeScannedPaths {
		scanned = scanned[:maxScopeScannedPaths]
		scannedTruncated = true
	}

	var headCommit string
	var dirty *bool
	if strings.TrimSpace(opts.Root) != "" {
		headCommit, dirty = gitutil.HeadInfo(ctx, opts.Root)
	}

	return &model.ScanScope{
		Kind:                  kind,
		BaseRef:               baseRef,
		HeadCommit:            headCommit,
		Dirty:                 dirty,
		RulesetHash:           hashLines(ruleIDs),
		RuleIDs:               ruleIDs,
		FilterHash:            hashFilterOptions(opts, minSev),
		MinSeverity:           minSev,
		MaxFindings:           opts.MaxFindings,
		MaxFileBytes:          effectiveMaxFileBytes(opts.MaxFileBytes),
		NoBaseline:            opts.NoBaseline,
		NoInlineSuppressions:  opts.NoInlineSuppressions,
		OSV:                   opts.OSV,
		ScannedPaths:          scanned,
		ScannedPathsTruncated: scannedTruncated,
		SkippedPaths:          meta.skippedPaths,
		SkippedPathsTruncated: meta.skippedPathsTruncated,
	}
}

func hashLines(lines []string) string {
	sum := sha256.Sum256([]byte(strings.Join(lines, "\n")))
	return hex.EncodeToString(sum[:])
}

func sortedCopy(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := append([]string(nil), in...)
	sort.Strings(out)
	return out
}

func hashFilterOptions(opts Options, effectiveMinSev model.Severity) string {
	canonical := struct {
		Include              []string       `json:"include,omitempty"`
		Exclude              []string       `json:"exclude,omitempty"`
		OnlyRules            []string       `json:"onlyRules,omitempty"`
		DisableRules         []string       `json:"disableRules,omitempty"`
		MinSeverity          model.Severity `json:"minSeverity"`
		MaxFindings          int            `json:"maxFindings"`
		MaxFileBytes         int64          `json:"maxFileBytes"`
		FollowLinks          bool           `json:"followLinks"`
		BaselinePath         string         `json:"baselinePath,omitempty"`
		NoBaseline           bool           `json:"noBaseline"`
		NoInlineSuppressions bool           `json:"noInlineSuppressions"`
		OSV                  bool           `json:"osv"`
	}{
		Include:              sortedCopy(opts.Include),
		Exclude:              sortedCopy(opts.Exclude),
		OnlyRules:            sortedCopy(opts.OnlyRules),
		DisableRules:         sortedCopy(opts.DisableRules),
		MinSeverity:          effectiveMinSev,
		MaxFindings:          opts.MaxFindings,
		MaxFileBytes:         effectiveMaxFileBytes(opts.MaxFileBytes),
		FollowLinks:          opts.FollowLinks,
		BaselinePath:         strings.TrimSpace(opts.BaselinePath),
		NoBaseline:           opts.NoBaseline,
		NoInlineSuppressions: opts.NoInlineSuppressions,
		OSV:                  opts.OSV,
	}
	data, _ := json.Marshal(canonical)
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
