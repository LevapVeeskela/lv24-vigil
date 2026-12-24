package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/levapveeskela/lv24-vigil/internal/app"
	"github.com/levapveeskela/lv24-vigil/internal/compare"
	"github.com/levapveeskela/lv24-vigil/internal/model"
)

func runCompare(args []string, stdout, stderr io.Writer) error {
	const usage = "Usage: vigil compare <before> <after> [--format md|json] [--output FILE] [--offline]\n\n" +
		"Compares two stored scans (or JSON report files without --offline) without re-scanning.\n" +
		"Findings in skipped, out-of-scope or unverified files are reported as unverified, never resolved.\n"

	fs := newFlagSet("compare")
	format := fs.String("format", "md", "output format: md or json")
	output := fs.String("output", "", "write output to a file (\"-\" for stdout)")
	offline := fs.Bool("offline", false, "restrict inputs to stored scan IDs belonging to the current directory")
	positional, err := parseFlagSet(fs, args)
	if errors.Is(err, flag.ErrHelp) {
		_, err = io.WriteString(stdout, usage)
		return err
	}
	if err != nil {
		return fmt.Errorf("compare: %w", err)
	}
	if len(positional) != 2 {
		return errors.New("compare requires exactly two arguments: <before> <after>")
	}

	fmtName := strings.ToLower(strings.TrimSpace(*format))
	if fmtName == "" {
		fmtName = "md"
	}
	if fmtName == "markdown" {
		fmtName = "md"
	}
	if fmtName != "md" && fmtName != "json" {
		return fmt.Errorf("unsupported format %q (use md or json)", *format)
	}

	a, err := buildApp(".", stderr, app.WithOffline())
	if err != nil {
		return err
	}
	defer a.Close()

	before, err := loadCompareInput(a, positional[0], *offline)
	if err != nil {
		return fmt.Errorf("compare before: %w", err)
	}
	after, err := loadCompareInput(a, positional[1], *offline)
	if err != nil {
		return fmt.Errorf("compare after: %w", err)
	}

	res, err := compare.Compare(before, after)
	if err != nil {
		return err
	}

	var data []byte
	if fmtName == "json" {
		data, err = json.MarshalIndent(res, "", "  ")
		if err != nil {
			return fmt.Errorf("compare: marshal json: %w", err)
		}
		data = append(data, '\n')
	} else {
		data = compare.RenderMarkdown(res)
	}

	if *output == "" || *output == "-" {
		if _, err := stdout.Write(data); err != nil {
			return fmt.Errorf("write comparison: %w", err)
		}
		return nil
	}
	if err := writeFile(*output, data); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "wrote %s\n", *output)
	return nil
}

func loadCompareInput(a *app.App, ref string, offline bool) (*model.ScanResult, error) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return nil, errors.New("empty scan reference")
	}
	if offline {
		return a.Store.GetForRoot(a.Root, ref)
	}
	if strings.HasPrefix(ref, "scan_") {
		if res, err := a.Store.GetForRoot(a.Root, ref); err == nil {
			return res, nil
		}
	}
	raw, err := os.ReadFile(ref)
	if err != nil {
		return nil, err
	}
	var env struct {
		SchemaVersion string `json:"schemaVersion"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("invalid JSON report %s: %w", ref, err)
	}
	if env.SchemaVersion != "" && env.SchemaVersion != "1" {
		return nil, fmt.Errorf("unsupported report schemaVersion %q", env.SchemaVersion)
	}
	var res model.ScanResult
	if err := json.Unmarshal(raw, &res); err != nil {
		return nil, fmt.Errorf("decode scan report %s: %w", ref, err)
	}
	return &res, nil
}
