package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/levapveeskela/lv24-vigil/internal/compare"
	"github.com/levapveeskela/lv24-vigil/internal/model"
)

func writeNestedFile(t *testing.T, dir, rel, content string) {
	t.Helper()
	path := filepath.Join(dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestCompareCLIResolvedVsSkippedTooLarge(t *testing.T) {
	dir := t.TempDir()
	clearProviderEnv(t)
	cfg := filepath.Join(dir, "user-settings.yaml")
	writeNestedFile(t, dir, "user-settings.yaml", "scan:\n  osv: false\n  max_file_bytes: 1024\n")
	t.Setenv("VIGIL_CONFIG", cfg)
	if err := os.MkdirAll(filepath.Join(dir, ".vigil"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeNestedFile(t, dir, ".mcp.json", `{"mcpServers":{"a":{"command":"npx","args":["-y","@test/pkg-a"]}}}`)
	writeNestedFile(t, dir, "sub/.mcp.json", `{"mcpServers":{"b":{"command":"npx","args":["-y","@test/pkg-b"]}}}`)
	t.Chdir(dir)

	out1, _, _ := runCLI(t, "scan", ".", "--offline", "--format", "json", "--output", "-")
	s1 := decodeScan(t, out1)
	if len(s1.Findings) < 2 {
		t.Fatalf("scan 1 findings = %d, want >= 2", len(s1.Findings))
	}

	// Fix first file, bloat second past max_file_bytes.
	writeNestedFile(t, dir, ".mcp.json", `{"mcpServers":{"a":{"command":"npx","args":["-y","@test/pkg-a@1.0.0"]}}}`)
	writeNestedFile(t, dir, "sub/.mcp.json", `{"mcpServers":{"b":{"command":"npx","args":["-y","@test/pkg-b"]}},"pad":"`+strings.Repeat("x", 2048)+`"}`)

	out2, _, _ := runCLI(t, "scan", ".", "--offline", "--format", "json", "--output", "-")
	s2 := decodeScan(t, out2)

	cmpOut, stderr, err := runCLI(t, "compare", s1.ID, s2.ID, "--format", "json", "--output", "-", "--offline")
	if err != nil {
		t.Fatalf("compare failed: %v\nstderr:\n%s", err, stderr)
	}
	var res compare.Result
	if err := json.Unmarshal([]byte(cmpOut), &res); err != nil {
		t.Fatalf("invalid compare JSON: %v\n%s", err, cmpOut)
	}
	if res.SchemaVersion != "1" {
		t.Fatalf("schemaVersion = %q, want 1", res.SchemaVersion)
	}
	if res.Comparability.Status != compare.ComparabilityPartial {
		t.Fatalf("comparability = %+v, want partial", res.Comparability)
	}
	if res.Summary.Resolved != 1 || res.Summary.Unverified != 1 {
		t.Fatalf("summary = %+v, want 1 resolved and 1 unverified", res.Summary)
	}
	var sawTooLarge bool
	for _, it := range res.Items {
		if it.Status == compare.StatusUnverified && it.Finding.Location.Path == "sub/.mcp.json" && it.Reason == "file_skipped:too_large" {
			sawTooLarge = true
		}
	}
	if !sawTooLarge {
		t.Fatalf("expected sub/.mcp.json unverified with file_skipped:too_large, got %+v", res.Items)
	}

	// Markdown output works too.
	mdOut, _, err := runCLI(t, "compare", s1.ID, s2.ID, "--format", "md", "--offline")
	if err != nil {
		t.Fatalf("compare md: %v", err)
	}
	if !strings.Contains(mdOut, "file_skipped:too_large") {
		t.Fatalf("markdown missing file_skipped:too_large:\n%s", mdOut)
	}
}

func TestCompareCLIOfflineRejectsForeignScanAndPaths(t *testing.T) {
	clearProviderEnv(t)
	other := t.TempDir()
	t.Setenv("VIGIL_CONFIG", filepath.Join(other, "missing.yaml"))
	if err := os.MkdirAll(filepath.Join(other, ".vigil"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeNestedFile(t, other, ".mcp.json", `{"mcpServers":{"x":{"command":"npx","args":["-y","@test/x"]}}}`)
	t.Chdir(other)
	otherOut, _, _ := runCLI(t, "scan", ".", "--offline", "--format", "json", "--output", "-")
	otherScan := decodeScan(t, otherOut)
	otherReport := filepath.Join(other, "report.json")
	if err := os.WriteFile(otherReport, []byte(otherOut), 0o644); err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, ".vigil"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	ownOut, _, err := runCLI(t, "scan", ".", "--offline", "--format", "json", "--output", "-")
	if err != nil {
		t.Fatalf("own scan: %v", err)
	}
	ownScan := decodeScan(t, ownOut)

	if _, _, err := runCLI(t, "compare", ownScan.ID, otherScan.ID, "--format", "json", "--offline"); err == nil {
		t.Fatal("expected --offline compare to reject foreign scan ID")
	}
	if _, _, err := runCLI(t, "compare", ownScan.ID, otherReport, "--format", "json", "--offline"); err == nil {
		t.Fatal("expected --offline compare to reject file paths")
	}

	// Non-offline mode can read a legacy JSON report file without scope.
	legacy := model.ScanResult{ID: "scan_legacy", Root: dir, Version: "0.11.0", Stats: model.Stats{FilesScanned: 0, RulesRun: 1}}
	raw, _ := json.Marshal(legacy)
	legacyPath := filepath.Join(dir, "legacy.json")
	if err := os.WriteFile(legacyPath, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	out, _, err := runCLI(t, "compare", legacyPath, ownScan.ID, "--format", "json")
	if err != nil {
		t.Fatalf("compare legacy file: %v", err)
	}
	var res compare.Result
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatal(err)
	}
	if res.Comparability.Status != compare.ComparabilityIncomparable {
		t.Fatalf("legacy comparability = %+v, want incomparable", res.Comparability)
	}
}
