package main

import "io"

// runReview scans changed files against --base (default HEAD). Supplying
// --diff narrows the deterministic scan to added lines in that patch.
func runReview(args []string, stdout, stderr io.Writer) error {
	return runScanLike("review", args, true, stdout, stderr)
}
