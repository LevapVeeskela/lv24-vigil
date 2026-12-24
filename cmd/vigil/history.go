package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/levapveeskela/lv24-vigil/internal/store"
)

type historyReport struct {
	SchemaVersion string          `json:"schemaVersion"`
	Scans         []store.Summary `json:"scans"`
}

func runHistory(args []string, out io.Writer) error {
	const usage = "Usage: vigil history [--limit N] [--json]\nLists stored scans for this directory, newest first. No model or OSV requests.\n"
	fs := newFlagSet("history")
	asJSON := fs.Bool("json", false, "emit JSON")
	limit := fs.Int("limit", 50, "maximum scans to return (1–100)")
	positional, err := parseFlagSet(fs, args)
	if errors.Is(err, flag.ErrHelp) {
		_, err = io.WriteString(out, usage)
		return err
	}
	if err != nil {
		return fmt.Errorf("history: %w", err)
	}
	if len(positional) != 0 || *limit < 1 || *limit > 100 {
		return errors.New("history takes no positional arguments and --limit must be 1–100")
	}
	s, err := store.Open(".")
	if err != nil {
		return err
	}
	scans, err := s.ListForRoot(".", *limit)
	if err != nil {
		return err
	}
	if *asJSON {
		return json.NewEncoder(out).Encode(historyReport{SchemaVersion: "1", Scans: scans})
	}
	if len(scans) == 0 {
		_, err = fmt.Fprintln(out, "No stored scans for this directory.")
		return err
	}
	for _, s := range scans {
		if _, err := fmt.Fprintf(out, "%s  %s  %d findings (%d critical, %d high)\n",
			s.ID, s.StartedAt.UTC().Format(time.RFC3339), s.Findings, s.Critical, s.High); err != nil {
			return err
		}
	}
	return nil
}
