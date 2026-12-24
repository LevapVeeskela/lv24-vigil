package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/levapveeskela/lv24-vigil/internal/guidance"
	"github.com/levapveeskela/lv24-vigil/internal/report"
)

func runInstructions(args []string, out io.Writer) error {
	fs := newFlagSet("instructions")
	asJSON := fs.Bool("json", false, "emit JSON")
	positional, err := parseFlagSet(fs, args)
	if errors.Is(err, flag.ErrHelp) {
		_, err = fmt.Fprintln(out, "Usage: vigil instructions [--json]\nPrint the built-in policy and tool guide used by vigil explain.")
		return err
	}
	if err != nil {
		return fmt.Errorf("instructions: %w", err)
	}
	if len(positional) != 0 {
		return errors.New("instructions takes no positional arguments")
	}
	guide := guidance.Current()
	if *asJSON {
		return json.NewEncoder(out).Encode(guide)
	}
	_, err = io.WriteString(out, guide.SystemPrompt())
	return err
}

type explanationReport struct {
	SchemaVersion string `json:"schemaVersion"`
	ScanID        string `json:"scanId"`
	FindingID     string `json:"findingId"`
	Provider      string `json:"provider"`
	Model         string `json:"model"`
	Explanation   string `json:"explanation"`
}

func runExplain(args []string, out, stderr io.Writer) error {
	const usage = "Usage: vigil explain FINDING_ID [--scan ID] [--json]\nSend only built-in rule metadata and instructions to the configured HTTP model. No code, evidence or project paths.\n"
	fs := newFlagSet("explain")
	asJSON := fs.Bool("json", false, "emit JSON")
	scanID := fs.String("scan", "", "stored scan ID (default: newest in this directory)")
	positional, err := parseFlagSet(fs, args)
	if errors.Is(err, flag.ErrHelp) {
		_, err = io.WriteString(out, usage)
		return err
	}
	if err != nil {
		return fmt.Errorf("explain: %w", err)
	}
	if len(positional) != 1 {
		return errors.New("explain requires one finding ID")
	}
	a, err := buildApp(".", stderr)
	if err != nil {
		return err
	}
	defer a.Close()
	scan, err := a.Store.GetForRoot(a.Root, *scanID)
	if err != nil {
		return err
	}
	f, err := findFinding(scan, positional[0])
	if err != nil || f.ID != positional[0] {
		return errors.New("explain requires an exact finding ID from this scan")
	}
	ctx, stop := signalContext()
	defer stop()
	text, err := a.ExplainRule(ctx, f.RuleID)
	if err != nil {
		return err
	}
	if *asJSON {
		return json.NewEncoder(out).Encode(explanationReport{
			SchemaVersion: "1", ScanID: scan.ID, FindingID: f.ID,
			Provider: a.Model.Provider, Model: a.Model.Model, Explanation: text,
		})
	}
	_, err = fmt.Fprintln(out, report.SanitizeTerminal(text))
	return err
}
