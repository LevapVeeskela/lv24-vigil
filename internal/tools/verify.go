package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/levapveeskela/lv24-vigil/internal/gitutil"
	"github.com/levapveeskela/lv24-vigil/internal/mcp"
	"github.com/levapveeskela/lv24-vigil/internal/model"
)

type verifyArgs struct {
	FindingID string   `json:"findingId"`
	Path      string   `json:"path"`
	Line      int      `json:"line"`
	ScanID    string   `json:"scanId"`
	Paths     []string `json:"paths"`
}

type verifyPayload struct {
	FindingID      string          `json:"findingId"`
	Fingerprint    string          `json:"fingerprint"`
	OriginalScanID string          `json:"originalScanId"`
	Root           string          `json:"root"`
	Paths          []string        `json:"paths"`
	Resolution     resolution      `json:"resolution"`
	Resolved       bool            `json:"resolved"`
	StillPresent   bool            `json:"stillPresent"`
	Inconclusive   bool            `json:"inconclusive,omitempty"`
	Reason         string          `json:"reason,omitempty"`
	MatchKind      string          `json:"matchKind,omitempty"`
	Match          *model.Finding  `json:"match,omitempty"`
	FilesScanned   int             `json:"filesScanned"`
	Findings       int             `json:"findings"`
	Remaining      []model.Finding `json:"remaining"`
	Warnings       []string        `json:"warnings,omitempty"`
}

func registerVerify(srv *mcp.Server, d Deps) {
	srv.AddTool(mcp.Tool{
		Name:  "vigil_verify",
		Title: "Verify that a Vigil finding is gone",
		Description: "Re-scan the finding's file (or explicit paths) with the deterministic rules and report " +
			"whether the same fingerprint is still present. An inconclusive result includes a reason and never counts as resolved.",
		InputSchema: mcp.ObjectSchema(map[string]any{
			"findingId": mcp.Prop("string", "Finding ID (VGL-...), fingerprint (fp_...) or a unique prefix."),
			"path":      mcp.Prop("string", "Repository-relative path of the finding; use with line instead of findingId."),
			"line":      mcp.PropInt("Line number within path. Omit to match the only finding on that path."),
			"scanId":    mcp.Prop("string", "Scan the finding belongs to. Defaults to the most recent scan."),
			"paths":     mcp.PropArray("Files to re-scan, relative to the scan root. Defaults to the finding's file."),
		}),
		Annotations: map[string]any{"readOnlyHint": true, "openWorldHint": false},
		Handler: func(ctx context.Context, raw json.RawMessage) (*mcp.CallToolResult, error) {
			return handleVerify(ctx, d, raw)
		},
	})
}

func handleVerify(ctx context.Context, d Deps, raw json.RawMessage) (*mcp.CallToolResult, error) {
	if errRes := appReady(d); errRes != nil {
		return errRes, nil
	}
	var args verifyArgs
	if errRes := decodeArgs(raw, &args); errRes != nil {
		return errRes, nil
	}

	scan, f, res, err := resolveFinding(d, args.ScanID, findingRef{
		FindingID: args.FindingID,
		Path:      args.Path,
		Line:      args.Line,
	})
	if err != nil {
		return toolErrorResult(d, err), nil
	}

	root := strings.TrimSpace(scan.Root)
	if root == "" {
		root = d.App.Root
	}
	paths := make([]string, 0, len(args.Paths))
	for _, p := range args.Paths {
		if p = strings.TrimSpace(p); p != "" {
			paths = append(paths, p)
		}
	}
	if len(paths) == 0 {
		if strings.TrimSpace(f.Location.Path) == "" {
			return mcp.TextError("invalid arguments: the finding has no file path; pass paths explicitly"), nil
		}
		paths = []string{f.Location.Path}
	}

	// Verification ignores suppressions and the configured severity floor: the
	// question is whether the issue is still in the code, not whether it is
	// currently accepted.
	opts := d.App.Options(model.ScanRequest{
		Root:        root,
		Mode:        "quick",
		MinSeverity: model.SeverityInfo,
		MaxFindings: 10000,
		NoBaseline:  true,
	})
	opts.NoInlineSuppressions = true
	scanRes, coverage, err := d.App.Scanner.ScanPathsWithCoverage(ctx, root, paths, opts)
	if err != nil {
		return errorResult(d, "verification scan failed: %v", err), nil
	}

	targetID := findingID(*f)
	targetFP := findingFingerprint(*f)

	var fpMatch, locMatch *model.Finding
	for i := range scanRes.Findings {
		cand := &scanRes.Findings[i]
		if strings.EqualFold(cand.ID, targetID) || strings.EqualFold(findingFingerprint(*cand), targetFP) {
			fpMatch = cand
			break
		}
	}
	if fpMatch == nil {
		for i := range scanRes.Findings {
			cand := &scanRes.Findings[i]
			if cand.RuleID == f.RuleID &&
				cand.Location.Path == f.Location.Path &&
				cand.Location.StartLine == f.Location.StartLine {
				locMatch = cand
				break
			}
		}
	}

	matchKind := ""
	switch {
	case fpMatch != nil:
		matchKind = "fingerprint"
	case locMatch != nil:
		matchKind = "location"
	}
	stillPresent := matchKind != ""

	payload := verifyPayload{
		FindingID:      targetID,
		Fingerprint:    targetFP,
		OriginalScanID: scan.ID,
		Root:           root,
		Paths:          paths,
		Resolution:     res,
		StillPresent:   stillPresent,
		MatchKind:      matchKind,
		FilesScanned:   scanRes.Stats.FilesScanned,
		Findings:       len(scanRes.Findings),
		Remaining:      scanRes.Findings,
		Warnings:       scanRes.Errors,
	}
	if !stillPresent {
		ruleEnabled := len(d.App.Registry.Filter([]string{f.RuleID}, opts.DisableRules)) > 0
		payload.Reason = verificationGap(scanRes, coverage, *f, ruleEnabled)
		if payload.Reason == "missing" && gitutil.Deleted(ctx, root, f.Location.Path) {
			payload.Reason = "deleted"
		}
		payload.Inconclusive = payload.Reason != ""
		payload.Resolved = !payload.Inconclusive
	}
	if fpMatch != nil {
		payload.Match = fpMatch
	} else if locMatch != nil {
		payload.Match = locMatch
	}

	return result(d, verifySummary(payload), payload), nil
}

// Positive matches stand on their own. Absence is meaningful only if the
// target and its rule were covered and the resulting list is complete.
func verificationGap(res *model.ScanResult, coverage map[string]string, target model.Finding, ruleEnabled bool) string {
	reason, included := coverage[target.Location.Path]
	switch {
	case !included:
		return "target_not_selected"
	case reason != "":
		return reason
	case res.Stats.FilesScanned == 0:
		return "no_files_scanned"
	case !ruleEnabled || target.RuleID == "" || target.Source == model.SourceLLM || res.Stats.RulesRun == 0:
		return "rule_unavailable"
	case res.Stats.Truncated > 0 || res.Stats.FindingsTotal > len(res.Findings):
		return "truncated"
	case len(res.Errors) != 0:
		return "scan_error"
	case res.Stats.FilesSkipped > res.Stats.SkippedReasons["duplicate"]:
		return "partial"
	default:
		return ""
	}
}

func verifySummary(p verifyPayload) string {
	var b strings.Builder
	fmt.Fprintf(&b, "## Verification — %s (`%s`)\n\n", p.FindingID, p.Fingerprint)
	fmt.Fprintf(&b, "- **Original scan:** %s\n", p.OriginalScanID)
	fmt.Fprintf(&b, "- **Root:** %s\n", p.Root)
	fmt.Fprintf(&b, "- **Re-scanned:** %s\n", strings.Join(p.Paths, ", "))
	fmt.Fprintf(&b, "- **Files scanned:** %d; findings: %d\n\n", p.FilesScanned, p.Findings)

	if p.Match != nil {
		switch p.MatchKind {
		case "location":
			fmt.Fprintf(&b, "**Result: STILL PRESENT (changed evidence)** — the same rule still fires at `%s`, but the fingerprint changed, so the value was edited without removing the issue.\n", locationString(p.Match.Location))
		default:
			fmt.Fprintf(&b, "**Result: STILL PRESENT** — the finding fingerprint is still present at `%s`.\n", locationString(p.Match.Location))
		}
	} else if p.Inconclusive {
		fmt.Fprintf(&b, "**Result: INCONCLUSIVE** — unable to verify the original finding (%s). Check the target file, enabled rules and scan limits.\n", p.Reason)
	} else {
		b.WriteString("**Result: RESOLVED** — the finding fingerprint no longer appears in the re-scan.\n")
	}

	if len(p.Remaining) > 0 {
		fmt.Fprintf(&b, "\nRemaining findings (%d):\n", len(p.Remaining))
		const top = 10
		for i, f := range p.Remaining {
			if i == top {
				fmt.Fprintf(&b, "  … and %d more\n", len(p.Remaining)-top)
				break
			}
			fmt.Fprintf(&b, "  %d. %s\n", i+1, findingSummary(f))
		}
	}
	if len(p.Warnings) > 0 {
		fmt.Fprintf(&b, "\nWarnings: %s\n", warningLine(p.Warnings))
	}
	return b.String()
}
