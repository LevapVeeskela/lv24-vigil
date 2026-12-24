package gitutil

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func requireGit(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not available")
	}
}

func gitRun(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=Vigil Test",
		"GIT_AUTHOR_EMAIL=vigil@example.test",
		"GIT_COMMITTER_NAME=Vigil Test",
		"GIT_COMMITTER_EMAIL=vigil@example.test",
		"GIT_CONFIG_NOSYSTEM=1",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return string(out)
}

func initRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	gitRun(t, dir, "init", "-q")
	gitRun(t, dir, "config", "core.autocrlf", "false")
	gitRun(t, dir, "config", "commit.gpgsign", "false")
	return dir
}

func writeFile(t *testing.T, dir, rel, content string) {
	t.Helper()
	p := filepath.Join(dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func samePath(t *testing.T, a, b string) bool {
	t.Helper()
	aa, err := filepath.EvalSymlinks(a)
	if err != nil {
		aa = a
	}
	bb, err := filepath.EvalSymlinks(b)
	if err != nil {
		bb = b
	}
	aa = filepath.Clean(aa)
	bb = filepath.Clean(bb)
	if runtime.GOOS == "windows" {
		return strings.EqualFold(aa, bb)
	}
	return aa == bb
}

func TestRepoRootAndChangedFiles(t *testing.T) {
	requireGit(t)
	dir := initRepo(t)
	writeFile(t, dir, "a.go", "package a\n")
	writeFile(t, dir, "sub/b.go", "package b\n")
	gitRun(t, dir, "add", "-A")
	gitRun(t, dir, "commit", "-q", "-m", "initial")

	root, err := RepoRoot(filepath.Join(dir, "sub"))
	if err != nil {
		t.Fatalf("RepoRoot(sub): %v", err)
	}
	if !samePath(t, root, dir) {
		t.Fatalf("RepoRoot = %q, want %q", root, dir)
	}
	rootFromFile, err := RepoRoot(filepath.Join(dir, "a.go"))
	if err != nil {
		t.Fatalf("RepoRoot(file): %v", err)
	}
	if !samePath(t, rootFromFile, dir) {
		t.Fatalf("RepoRoot(file) = %q, want %q", rootFromFile, dir)
	}

	writeFile(t, dir, "a.go", "package a\n// changed\n")
	writeFile(t, dir, "sub/b.go", "package b\n// staged\n")
	gitRun(t, dir, "add", "sub/b.go")
	writeFile(t, dir, "c.go", "package c\n")
	writeFile(t, dir, "sub/d.go", "package d\n")

	changed, err := ChangedFiles(context.Background(), dir, "HEAD")
	if err != nil {
		t.Fatalf("ChangedFiles(root): %v", err)
	}
	want := []string{"a.go", "c.go", "sub/b.go", "sub/d.go"}
	if strings.Join(changed, ",") != strings.Join(want, ",") {
		t.Fatalf("ChangedFiles(root) = %v, want %v", changed, want)
	}

	changedSub, err := ChangedFiles(context.Background(), filepath.Join(dir, "sub"), "HEAD")
	if err != nil {
		t.Fatalf("ChangedFiles(sub): %v", err)
	}
	wantSub := []string{"b.go", "d.go"}
	if strings.Join(changedSub, ",") != strings.Join(wantSub, ",") {
		t.Fatalf("ChangedFiles(sub) = %v, want %v", changedSub, wantSub)
	}
}

func TestDiffAndApplyCheck(t *testing.T) {
	requireGit(t)
	dir := initRepo(t)
	writeFile(t, dir, "a.go", "package a\n")
	writeFile(t, dir, "sub/b.go", "package b\n")
	gitRun(t, dir, "add", "-A")
	gitRun(t, dir, "commit", "-q", "-m", "initial")

	writeFile(t, dir, "a.go", "package a\n// changed\n")
	diff, err := Diff(context.Background(), dir, "HEAD")
	if err != nil {
		t.Fatalf("Diff: %v", err)
	}
	if !strings.Contains(diff, "+// changed") {
		t.Fatalf("diff does not contain the change:\n%s", diff)
	}

	writeFile(t, dir, "sub/b.go", "package b\n// sub changed\n")
	subDiff, err := Diff(context.Background(), filepath.Join(dir, "sub"), "HEAD")
	if err != nil {
		t.Fatalf("Diff(sub): %v", err)
	}
	if !strings.Contains(subDiff, "b.go") {
		t.Fatalf("sub diff does not mention b.go:\n%s", subDiff)
	}
	if strings.Contains(subDiff, "a.go") {
		t.Fatalf("sub diff leaked a path outside the scan root:\n%s", subDiff)
	}

	// Restore the tree, then verify the patch applies cleanly without being
	// applied.
	gitRun(t, dir, "reset", "--hard", "-q", "HEAD")
	before, err := os.ReadFile(filepath.Join(dir, "a.go"))
	if err != nil {
		t.Fatal(err)
	}
	if err := ApplyCheck(context.Background(), dir, diff); err != nil {
		t.Fatalf("ApplyCheck(valid): %v", err)
	}
	after, err := os.ReadFile(filepath.Join(dir, "a.go"))
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Fatal("ApplyCheck modified the working tree")
	}

	if err := ApplyCheck(context.Background(), dir, "this is not a patch\n"); err == nil {
		t.Fatal("expected ApplyCheck to reject an invalid patch")
	}
	if err := ApplyCheck(context.Background(), dir, "  \n"); err != nil {
		t.Fatalf("empty diff should be a no-op: %v", err)
	}
}

func TestApplyZeroContextDiff(t *testing.T) {
	requireGit(t)
	dir := initRepo(t)
	writeFile(t, dir, "a.go", "package a\n")
	gitRun(t, dir, "add", "-A")
	gitRun(t, dir, "commit", "-q", "-m", "initial")

	diff := "--- a/a.go\n+++ b/a.go\n@@ -1 +1 @@\n-package a\n+package b\n"
	if err := Apply(context.Background(), dir, diff); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "a.go"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(data)) != "package b" {
		t.Fatalf("a.go = %q, want package b", data)
	}
}

func TestChangedFilesWithoutCommits(t *testing.T) {
	requireGit(t)
	dir := initRepo(t)
	writeFile(t, dir, "staged.go", "package staged\n")
	writeFile(t, dir, "untracked.go", "package untracked\n")
	gitRun(t, dir, "add", "staged.go")

	changed, err := ChangedFiles(context.Background(), dir, "HEAD")
	if err != nil {
		t.Fatalf("ChangedFiles: %v", err)
	}
	want := []string{"staged.go", "untracked.go"}
	if strings.Join(changed, ",") != strings.Join(want, ",") {
		t.Fatalf("ChangedFiles = %v, want %v", changed, want)
	}
}

func TestChangedFilesIncludesDeletion(t *testing.T) {
	requireGit(t)
	dir := initRepo(t)
	writeFile(t, dir, "gone.go", "package gone\n")
	gitRun(t, dir, "add", "-A")
	gitRun(t, dir, "commit", "-q", "-m", "initial")
	if err := os.Remove(filepath.Join(dir, "gone.go")); err != nil {
		t.Fatal(err)
	}

	changed, err := ChangedFiles(context.Background(), dir, "HEAD")
	if err != nil {
		t.Fatalf("ChangedFiles: %v", err)
	}
	if len(changed) != 1 || changed[0] != "gone.go" {
		t.Fatalf("ChangedFiles = %v, want [gone.go]", changed)
	}
	if !Deleted(t.Context(), dir, "gone.go") || Deleted(t.Context(), dir, "untracked.go") {
		t.Fatal("only the tracked deletion should be confirmed")
	}
	gitRun(t, dir, "add", "-u")
	if !Deleted(t.Context(), dir, "gone.go") {
		t.Fatal("staged deletion was not confirmed")
	}
}

func TestRejectsOptionLikeBaseRefs(t *testing.T) {
	requireGit(t)
	dir := initRepo(t)
	writeFile(t, dir, "a.go", "package a\n")
	gitRun(t, dir, "add", "-A")
	gitRun(t, dir, "commit", "-q", "-m", "initial")
	writeFile(t, dir, "a.go", "package a\n// changed\n")

	output := filepath.Join(dir, "should-not-exist.txt")
	refs := []string{
		"--output=" + output,
		"--ext-diff",
		"--upload-pack=evil",
		"-c",
		"HEAD extra",
		"HEAD\n--output=" + output,
		"HEAD\x00",
	}
	for _, ref := range refs {
		if _, err := ChangedFiles(context.Background(), dir, ref); err == nil {
			t.Errorf("ChangedFiles accepted ref %q", ref)
		}
		if _, err := Diff(context.Background(), dir, ref); err == nil {
			t.Errorf("Diff accepted ref %q", ref)
		}
	}
	if _, err := os.Stat(output); err == nil {
		t.Fatalf("git wrote %s through an option-like ref", output)
	}

	// A normal ref still works.
	if _, err := ChangedFiles(context.Background(), dir, "HEAD"); err != nil {
		t.Fatalf("ChangedFiles(HEAD): %v", err)
	}
}

func TestGitArgsDisableRepoControlledFsmonitor(t *testing.T) {
	args := gitArgs("/tmp/repo", "diff", "--name-only", "HEAD", "--")
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "-c core.fsmonitor=false") {
		t.Fatalf("git args do not disable core.fsmonitor: %v", args)
	}
	if !strings.Contains(joined, "-C /tmp/repo") {
		t.Fatalf("git args do not set the working directory: %v", args)
	}
}

func TestRepoRootOutsideRepo(t *testing.T) {
	requireGit(t)
	dir := t.TempDir()
	t.Setenv("GIT_CEILING_DIRECTORIES", dir)
	if _, err := RepoRoot(dir); err == nil {
		t.Fatal("expected an error outside a git repository")
	}
	commit, dirty := HeadInfo(context.Background(), dir)
	if commit != "" || dirty != nil {
		t.Fatalf("HeadInfo outside repo = (%q, %v), want (\"\", nil)", commit, dirty)
	}
}

func TestHeadInfo(t *testing.T) {
	requireGit(t)
	dir := initRepo(t)
	writeFile(t, dir, "a.go", "package a\n")
	commit, dirty := HeadInfo(context.Background(), dir)
	if commit != "" {
		t.Fatalf("unborn repo commit = %q, want empty", commit)
	}
	if dirty == nil || !*dirty {
		t.Fatalf("unborn repo with untracked file dirty = %v, want true", dirty)
	}

	gitRun(t, dir, "add", "-A")
	gitRun(t, dir, "commit", "-q", "-m", "initial")
	commit, dirty = HeadInfo(context.Background(), dir)
	if len(commit) != 40 {
		t.Fatalf("commit = %q, want 40-char SHA", commit)
	}
	if dirty == nil || *dirty {
		t.Fatalf("clean repo dirty = %v, want false", dirty)
	}

	writeFile(t, dir, "a.go", "package a\n// edit\n")
	commit2, dirty2 := HeadInfo(context.Background(), dir)
	if commit2 != commit {
		t.Fatalf("commit changed = %q, want %q", commit2, commit)
	}
	if dirty2 == nil || !*dirty2 {
		t.Fatalf("dirty repo dirty = %v, want true", dirty2)
	}
}
