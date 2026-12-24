// Package scanner walks a repository, selects the files that should be
// inspected, runs the deterministic rules with a worker pool and applies
// baselines and unified-diff filtering.
//
// The scanner is read-only: it never executes or modifies the code it scans.
package scanner

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/levapveeskela/lv24-vigil/internal/gitutil"
	"github.com/levapveeskela/lv24-vigil/internal/model"
	"github.com/levapveeskela/lv24-vigil/internal/rules"
	"github.com/levapveeskela/lv24-vigil/internal/safepath"
)

const (
	// EngineName identifies deterministic rule scans in reports and history.
	EngineName = "vigil-rules"
	// EngineVersion is the default version stamped on scan results.
	EngineVersion = "0.1.0-dev"

	defaultConcurrency = 4
	maxConcurrency     = 32
)

// Options controls a scan. The zero value is usable: Root defaults to the
// current directory, Concurrency to 4, MaxFileBytes to 2 MiB, Mode to
// "standard" and MinSeverity to "low".
type Options struct {
	Root         string
	Mode         string // quick|standard|deep
	ChangedOnly  bool
	BaseRef      string
	Diff         string
	Include      []string
	Exclude      []string
	OnlyRules    []string
	DisableRules []string
	MinSeverity  model.Severity // empty defaults to "low"
	MaxFindings  int            // 0 = unlimited; callers normally pass 200
	Concurrency  int            // 0 defaults to 4, capped at 32
	MaxFileBytes int64          // 0 defaults to 2 MiB
	FollowLinks  bool
	BaselinePath string // relative to Root; empty uses .vigil-baseline.json
	NoBaseline   bool
	OSV          bool
	// NoInlineSuppressions ignores vigil:ignore directives in comments. The
	// zero value keeps them active, which is the documented default.
	NoInlineSuppressions bool
}

// Scanner runs a rule registry over files.
type Scanner struct {
	reg    *rules.Registry
	logger *slog.Logger
}

// New builds a scanner. A nil registry scans nothing; a nil logger discards
// diagnostics.
func New(reg *rules.Registry, logger *slog.Logger) *Scanner {
	if reg == nil {
		reg = rules.NewRegistry()
	}
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return &Scanner{reg: reg, logger: logger}
}

// Scan resolves Root, selects files (whole tree, changed files or added diff
// lines) and runs the rules over them.
func (s *Scanner) Scan(ctx context.Context, opts Options) (*model.ScanResult, error) {
	started := time.Now().UTC()
	root, err := resolveRoot(opts.Root)
	if err != nil {
		return nil, err
	}
	opts.Root = root

	switch {
	case strings.TrimSpace(opts.Diff) != "":
		files, skipped, reasons, skippedPaths, errs, err := buildDiffFiles(ctx, root, opts)
		if err != nil {
			return nil, err
		}
		return s.scanFilesWithScope(ctx, files, opts, skipped, reasons, errs, started, scopeMeta{
			kind:                  model.ScopeKindDiff,
			skippedPaths:          skippedPaths.paths,
			skippedPathsTruncated: skippedPaths.truncated,
		})
	case opts.ChangedOnly:
		paths, err := gitutil.ChangedFiles(ctx, root, opts.BaseRef)
		if err != nil {
			return nil, err
		}
		filtered, skipped, reasons, filterSkipped := filterChangedPaths(paths, opts)
		res, err := s.ScanPaths(ctx, root, filtered, opts)
		if err != nil {
			return nil, err
		}
		res.Stats.FilesSkipped += skipped
		res.Stats.SkippedReasons = mergeReasons(res.Stats.SkippedReasons, reasons)
		if res.Scope != nil {
			res.Scope.Kind = model.ScopeKindChanged
			baseRef := strings.TrimSpace(opts.BaseRef)
			if baseRef == "" {
				baseRef = "HEAD"
			}
			res.Scope.BaseRef = baseRef
			res.Scope.SkippedPaths, res.Scope.SkippedPathsTruncated = mergeSkippedPaths(
				res.Scope.SkippedPaths, res.Scope.SkippedPathsTruncated,
				filterSkipped.paths, filterSkipped.truncated,
			)
		}
		return res, nil
	default:
		walked, err := walkFiles(ctx, root, opts)
		if err != nil {
			return nil, err
		}
		return s.scanFilesWithScope(ctx, walked.files, opts, walked.skipped, walked.reasons, walked.errs, started, scopeMeta{
			kind:                  model.ScopeKindFull,
			skippedPaths:          walked.skippedPaths.paths,
			skippedPathsTruncated: walked.skippedPaths.truncated,
		})
	}
}

// ScanFiles runs the selected rules over files that the caller has already
// loaded. It is used by the MCP review path and by fix verification.
func (s *Scanner) ScanFiles(ctx context.Context, files []*rules.File, opts Options) (*model.ScanResult, error) {
	started := time.Now().UTC()
	if strings.TrimSpace(opts.Root) != "" {
		if abs, err := filepath.Abs(opts.Root); err == nil {
			opts.Root = filepath.Clean(abs)
		}
	}
	return s.scanFilesWithScope(ctx, files, opts, 0, nil, nil, started, scopeMeta{kind: model.ScopeKindPaths})
}

// ScanPaths scans exactly the given paths, relative to root (absolute paths
// inside root are accepted too). Size, binary and language handling still
// applies; ignore/include patterns do not, because the caller has already made
// an explicit selection.
func (s *Scanner) ScanPaths(ctx context.Context, root string, paths []string, opts Options) (*model.ScanResult, error) {
	res, _, err := s.ScanPathsWithCoverage(ctx, root, paths, opts)
	return res, err
}

// ScanPathsWithCoverage also reports each in-root path's outcome, keyed by
// its normalised relative path. An empty value means the file was read and
// submitted to the rules, a nonempty value is a skip reason. An absent key
// gives no evidence of coverage. This map never enters a stored report.
func (s *Scanner) ScanPathsWithCoverage(ctx context.Context, root string, paths []string, opts Options) (*model.ScanResult, map[string]string, error) {
	started := time.Now().UTC()
	rootAbs, err := resolveRoot(root)
	if err != nil {
		return nil, nil, err
	}
	opts.Root = rootAbs

	maxBytes := effectiveMaxFileBytes(opts.MaxFileBytes)
	var (
		files        []*rules.File
		skipped      int
		reasons      map[string]int
		skippedPaths skipPathRecorder
		errs         []string
	)
	coverage := make(map[string]string, len(paths))
	for _, p := range paths {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		absPath, relPath, ok := resolveInput(rootAbs, p)
		if !ok {
			skipped++
			reasons = countSkip(reasons, skipReasonOutsideRoot)
			skippedPaths.record(p, skipReasonOutsideRoot)
			errs = append(errs, fmt.Sprintf("skip %q: outside scan root", p))
			continue
		}
		if _, seen := coverage[relPath]; seen {
			skipped++
			reasons = countSkip(reasons, skipReasonDuplicate)
			continue
		}
		f, err := loadFile(absPath, relPath, maxBytes, opts.FollowLinks)
		if err != nil {
			skipped++
			reason := skipReasonForErr(err)
			coverage[relPath] = reason
			reasons = countSkip(reasons, reason)
			skippedPaths.record(relPath, reason)
			if !isSkipError(err) && !errors.Is(err, os.ErrNotExist) {
				errs = append(errs, fmt.Sprintf("read %s: %v", relPath, err))
			}
			continue
		}
		coverage[relPath] = ""
		files = append(files, f)
	}
	res, err := s.scanFilesWithScope(ctx, files, opts, skipped, reasons, errs, started, scopeMeta{
		kind:                  model.ScopeKindPaths,
		skippedPaths:          skippedPaths.paths,
		skippedPathsTruncated: skippedPaths.truncated,
	})
	return res, coverage, err
}

func (s *Scanner) scanFiles(ctx context.Context, input []*rules.File, opts Options, skipped int, reasons map[string]int, initialErrors []string, started time.Time) (*model.ScanResult, error) {
	return s.scanFilesWithScope(ctx, input, opts, skipped, reasons, initialErrors, started, scopeMeta{kind: model.ScopeKindPaths})
}

func (s *Scanner) scanFilesWithScope(ctx context.Context, input []*rules.File, opts Options, skipped int, reasons map[string]int, initialErrors []string, started time.Time, meta scopeMeta) (*model.ScanResult, error) {
	if started.IsZero() {
		started = time.Now().UTC()
	}
	files, prepSkipped, prepReasons := prepareInputFiles(input)
	skipped += prepSkipped
	reasons = mergeReasons(reasons, prepReasons)

	selected := s.selectedRules(opts)
	res := &model.ScanResult{
		StartedAt: started,
		Root:      opts.Root,
		Mode:      modeOrDefault(opts.Mode),
		Engine:    EngineName,
		Version:   EngineVersion,
	}
	res.Errors = append(res.Errors, initialErrors...)

	res.Stats.FilesScanned = len(files)
	res.Stats.FilesSkipped = skipped
	// Reasons are only present when something was skipped; FilesSkipped is
	// their sum.
	if len(reasons) > 0 {
		res.Stats.SkippedReasons = reasons
	}
	res.Stats.RulesRun = len(selected)
	res.Scope = buildScanScope(ctx, meta, opts, selected, files)
	for _, f := range files {
		res.Stats.BytesScanned += int64(len(f.Content))
	}

	findings, ruleErrs, runErr := s.runRules(ctx, files, selected, opts.Concurrency)
	res.Errors = append(res.Errors, ruleErrs...)
	findings = dedupeFindings(findings)
	// IDs and fingerprints are fixed by dedupe, so masking the text afterwards
	// keeps every baseline entry valid.
	redactDetectedSecrets(findings)

	// Inline directives are applied after dedupe and before the baseline, so
	// an ignored finding is reported as suppressed and the baseline still
	// sees exactly the findings that were not ignored in the source.
	var inlineSuppressed []model.Finding
	if !opts.NoInlineSuppressions {
		var inlineErrs []string
		findings, inlineSuppressed, inlineErrs = applyInlineSuppressions(findings, files)
		res.Errors = append(res.Errors, inlineErrs...)
	}

	kept, suppressed, baselineErrs := applyBaseline(findings, opts)
	res.Errors = append(res.Errors, baselineErrs...)
	suppressed = append(inlineSuppressed, suppressed...)

	min := opts.MinSeverity
	if min == "" {
		min = model.SeverityLow
	}
	kept = filterBySeverity(kept, min)

	model.SortFindings(kept)
	model.SortFindings(suppressed)
	// Record the pool size before the per-request cap: paginated callers need
	// an honest total for findings this response does not contain.
	res.Stats.FindingsTotal = len(kept)
	if opts.MaxFindings > 0 && len(kept) > opts.MaxFindings {
		res.Stats.Truncated += len(kept) - opts.MaxFindings
		kept = kept[:opts.MaxFindings]
	}

	res.Findings = kept
	res.Suppressed = suppressed
	res.Stats.BySeverity = map[model.Severity]int{}
	res.Stats.ByCategory = map[model.Category]int{}
	for _, f := range kept {
		res.Stats.BySeverity[f.Severity]++
		res.Stats.ByCategory[f.Category]++
	}

	finished := time.Now().UTC()
	res.FinishedAt = finished
	res.Stats.DurationMS = finished.Sub(started).Milliseconds()
	res.ID = newScanID()

	if runErr != nil {
		return res, runErr
	}
	if err := ctx.Err(); err != nil {
		return res, err
	}
	return res, nil
}

// filterChangedPaths applies the same hard-skip directories and include/exclude
// patterns as a normal walk. Changed mode gets its paths from git, so without
// this a repository's own .vigil history, node_modules or generated bundles
// would be scanned as if they were source. It returns the kept paths plus the
// skipped count and reasons, so coverage cannot silently omit changed files.
func filterChangedPaths(paths []string, opts Options) ([]string, int, map[string]int, skipPathRecorder) {
	excludes := append(defaultExcludePatterns(), opts.Exclude...)
	matcher := newIgnoreMatcher(excludes, opts.Include)
	out := make([]string, 0, len(paths))
	skipped := 0
	var reasons map[string]int
	var skippedPaths skipPathRecorder
	for _, p := range paths {
		switch {
		case hasHardSkipSegment(p):
			skipped++
			reasons = countSkip(reasons, skipReasonToolState)
			skippedPaths.record(p, skipReasonToolState)
		case matcher.ignored(p, false):
			skipped++
			reasons = countSkip(reasons, skipReasonIgnored)
			skippedPaths.record(p, skipReasonIgnored)
		case !matcher.included(p):
			skipped++
			reasons = countSkip(reasons, skipReasonNotIncluded)
			skippedPaths.record(p, skipReasonNotIncluded)
		default:
			out = append(out, p)
		}
	}
	return out, skipped, reasons, skippedPaths
}

func (s *Scanner) selectedRules(opts Options) []rules.Rule {
	if s == nil || s.reg == nil {
		return nil
	}
	return s.reg.Filter(opts.OnlyRules, opts.DisableRules)
}

// runRules executes every selected rule against every file using a bounded
// worker pool. A panic in one rule is converted into an error entry; it never
// aborts the rest of the scan.
func (s *Scanner) runRules(ctx context.Context, files []*rules.File, selected []rules.Rule, concurrency int) ([]model.Finding, []string, error) {
	if len(files) == 0 || len(selected) == 0 {
		return nil, nil, nil
	}

	workers := concurrency
	if workers <= 0 {
		workers = defaultConcurrency
	}
	if workers > maxConcurrency {
		workers = maxConcurrency
	}
	if workers > len(files) {
		workers = len(files)
	}

	type job struct {
		index int
		file  *rules.File
	}
	type outcome struct {
		index    int
		findings []model.Finding
		errs     []string
	}

	jobs := make(chan job)
	outs := make(chan outcome)

	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				out := outcome{index: j.index}
				for _, rule := range selected {
					if ctx.Err() != nil {
						break
					}
					found, err := safeCheck(rule, j.file)
					if err != nil {
						out.errs = append(out.errs, err.Error())
						if s.logger != nil {
							s.logger.Debug("rule check failed", "error", err)
						}
						continue
					}
					out.findings = append(out.findings, found...)
				}
				outs <- out
			}
		}()
	}

	go func() {
		defer close(jobs)
		for i, f := range files {
			select {
			case jobs <- job{index: i, file: f}:
			case <-ctx.Done():
				return
			}
		}
	}()

	go func() {
		wg.Wait()
		close(outs)
	}()

	outcomes := make([]outcome, len(files))
	for out := range outs {
		outcomes[out.index] = out
	}

	var findings []model.Finding
	var errs []string
	for _, out := range outcomes {
		findings = append(findings, out.findings...)
		errs = append(errs, out.errs...)
	}
	return findings, errs, ctx.Err()
}

func safeCheck(rule rules.Rule, f *rules.File) (findings []model.Finding, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("rule %s panicked on %s: %v", rule.Meta().ID, f.Path, r)
			findings = nil
		}
	}()
	return rule.Check(f), nil
}

func prepareInputFiles(input []*rules.File) ([]*rules.File, int, map[string]int) {
	out := make([]*rules.File, 0, len(input))
	var reasons map[string]int
	skipped := 0
	seen := make(map[string]bool, len(input))
	for _, f := range input {
		if f == nil {
			skipped++
			reasons = countSkip(reasons, skipReasonMissing)
			continue
		}
		f.Path = filepath.ToSlash(f.Path)
		if f.Path != "" {
			if seen[f.Path] {
				skipped++
				reasons = countSkip(reasons, skipReasonDuplicate)
				continue
			}
			seen[f.Path] = true
		}
		if f.Content == nil && f.Lines != nil {
			f.Content = []byte(strings.Join(f.Lines, "\n"))
		}
		if len(f.Lines) == 0 && len(f.Content) > 0 {
			f.Lines = splitLines(f.Content)
		}
		for i := range f.Lines {
			f.Lines[i] = strings.TrimSuffix(f.Lines[i], "\r")
		}
		if f.Language == "" {
			f.Language = DetectLanguage(f.Path)
		}
		f.Size = len(f.Content)
		out = append(out, f)
	}
	return out, skipped, reasons
}

// redactDetectedSecrets masks credentials in the evidence and snippet of every
// finding. A rule masks the value it reports, but another rule that fires on
// the same or a neighbouring line quotes the source verbatim, so the raw value
// would still reach JSON, SARIF, the MCP result and the stored scan. The raw
// values rules hand over in SecretValues are dropped here and never leave the
// scanner.
func redactDetectedSecrets(findings []model.Finding) {
	byPath := make(map[string][]string)
	for i := range findings {
		if len(findings[i].SecretValues) == 0 {
			continue
		}
		p := findings[i].Location.Path
		byPath[p] = append(byPath[p], findings[i].SecretValues...)
	}
	for i := range findings {
		f := &findings[i]
		values := byPath[f.Location.Path]
		f.Location.Snippet = rules.RedactSecrets(f.Location.Snippet, values)
		f.Evidence = rules.RedactSecrets(f.Evidence, values)
		f.SecretValues = nil
	}
}

func dedupeFindings(in []model.Finding) []model.Finding {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]model.Finding, 0, len(in))
	for i := range in {
		f := in[i]
		f.Normalize()
		if f.ID != "" {
			if _, ok := seen[f.ID]; ok {
				continue
			}
			seen[f.ID] = struct{}{}
		}
		out = append(out, f)
	}
	return out
}

// MergeFindings adds findings produced outside the rule engine (OSV
// advisories) to res after the rule-level gates: disabled rules and the
// baseline. Without it such findings could not be accepted into the baseline.
// The caller re-applies the minimum severity, sort, cap and stats once all
// findings are in.
func MergeFindings(res *model.ScanResult, extra []model.Finding, opts Options) {
	if res == nil || len(extra) == 0 {
		return
	}
	disabled := make(map[string]bool, len(opts.DisableRules))
	for _, id := range opts.DisableRules {
		disabled[strings.ToUpper(strings.TrimSpace(id))] = true
	}
	filtered := make([]model.Finding, 0, len(extra))
	for _, f := range extra {
		if !disabled[strings.ToUpper(f.RuleID)] {
			filtered = append(filtered, f)
		}
	}

	kept, suppressed, errs := applyBaseline(filtered, opts)
	for _, e := range errs {
		if !containsString(res.Errors, e) {
			res.Errors = append(res.Errors, e)
		}
	}
	res.Findings = append(res.Findings, kept...)
	res.Suppressed = append(res.Suppressed, suppressed...)
	model.SortFindings(res.Suppressed)
}

func filterBySeverity(in []model.Finding, min model.Severity) []model.Finding {
	out := make([]model.Finding, 0, len(in))
	for _, f := range in {
		if f.Severity.AtLeast(min) {
			out = append(out, f)
		}
	}
	return out
}

func applyBaseline(findings []model.Finding, opts Options) (kept, suppressed []model.Finding, errs []string) {
	if opts.NoBaseline {
		return findings, nil, nil
	}

	path := strings.TrimSpace(opts.BaselinePath)
	if path == "" {
		if strings.TrimSpace(opts.Root) == "" {
			return findings, nil, nil
		}
		path = DefaultBaselineFile
	}
	if filepath.IsAbs(path) {
		return findings, nil, []string{fmt.Sprintf("baseline %s: path must be relative to the scan root", path)}
	}
	if strings.TrimSpace(opts.Root) != "" {
		resolved, err := safepath.Resolve(opts.Root, path)
		if err != nil {
			return findings, nil, []string{fmt.Sprintf("baseline %s: %v", path, err)}
		}
		path = resolved
	}

	baseline, err := LoadBaseline(path)
	if err != nil {
		// A corrupt baseline must not hide real findings: fail open and report.
		return findings, nil, []string{fmt.Sprintf("baseline %s: %v", path, err)}
	}
	if baseline.empty() {
		return findings, nil, nil
	}

	kept = make([]model.Finding, 0, len(findings))
	seenWarning := make(map[string]bool)
	for _, f := range findings {
		result := baseline.MatchFinding(f)
		if result.Matched {
			f.Suppressed = true
			f.SuppressWhy = result.Reason
			f.SuppressKind = model.SuppressKindBaseline
			suppressed = append(suppressed, f)
			continue
		}
		if result.Expired {
			// An expired acceptance is a warning, not a suppression: the
			// finding returns to the report at full severity.
			warningPath := result.Path
			if warningPath == "" {
				warningPath = f.Location.Path
			}
			id := f.ID
			if id == "" {
				id = f.ComputeID()
			}
			msg := fmt.Sprintf("baseline entry for %s expired on %s at %s", id, result.Expires, warningPath)
			if !seenWarning[msg] {
				seenWarning[msg] = true
				errs = append(errs, msg)
			}
		}
		kept = append(kept, f)
	}
	return kept, suppressed, errs
}

func modeOrDefault(mode string) string {
	mode = strings.TrimSpace(mode)
	if mode == "" {
		return "standard"
	}
	return mode
}

func newScanID() string {
	var b [3]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "scan_" + time.Now().UTC().Format("20060102T150405") + "_" +
			fmt.Sprintf("%06x", time.Now().UnixNano()&0xffffff)
	}
	return "scan_" + time.Now().UTC().Format("20060102T150405") + "_" + hex.EncodeToString(b[:])
}
