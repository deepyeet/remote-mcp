package repofiles

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// makeRepo creates a git repository with the given files (slash
// relative paths) and returns its root. No commit is made: ls-files
// --others lists untracked files, which is the harder case.
func makeRepo(t *testing.T, files map[string]string) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	root := t.TempDir()
	runGitT(t, root, "init", "-q")
	for rel, content := range files {
		writeFile(t, root, rel, content)
	}
	return root
}

func runGitT(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(cleanGitEnv(),
		"GIT_AUTHOR_NAME=test", "GIT_AUTHOR_EMAIL=test@example.invalid",
		"GIT_COMMITTER_NAME=test", "GIT_COMMITTER_EMAIL=test@example.invalid")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

// cleanGitEnv drops inherited GIT_* location vars so a poisoned
// environment cannot redirect the test's own git commands.
func cleanGitEnv() []string {
	out := []string{}
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "GIT_DIR=") || strings.HasPrefix(kv, "GIT_WORK_TREE=") ||
			strings.HasPrefix(kv, "GIT_INDEX_FILE=") {
			continue
		}
		out = append(out, kv)
	}
	return out
}

func writeFile(t *testing.T, root, rel, content string) {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func rels(snap *Snapshot) []string {
	out := []string{}
	for _, f := range snap.Files {
		out = append(out, f.Rel)
	}
	return out
}

func TestRootAndTake(t *testing.T) {
	root := makeRepo(t, map[string]string{
		"a.go":       "package a\n",
		"sub/b.go":   "package b\n",
		"sub/deep/c": "text\n",
		"with space": "text\n",
		"new\nline":  "text\n",
	})
	ctx := context.Background()
	got, err := Root(ctx, filepath.Join(root, "sub"))
	if err != nil {
		t.Fatal(err)
	}
	wantRoot, _ := filepath.EvalSymlinks(root)
	if got != wantRoot {
		t.Fatalf("Root = %q, want %q", got, wantRoot)
	}
	snap, err := Take(ctx, got)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"a.go", "new\nline", "sub/b.go", "sub/deep/c", "with space"}
	if strings.Join(rels(snap), ",") != strings.Join(want, ",") {
		t.Fatalf("files = %q, want %q", rels(snap), want)
	}
	if snap.Skipped != 0 || snap.Truncated {
		t.Fatalf("skipped=%d truncated=%v, want 0/false", snap.Skipped, snap.Truncated)
	}
}

func TestRootOutsideRepo(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	_, err := Root(context.Background(), t.TempDir())
	if err == nil {
		t.Fatal("Root outside a repo succeeded")
	}
}

func TestSnapshotHonoursGitignore(t *testing.T) {
	root := makeRepo(t, map[string]string{
		".gitignore":    "ignored.txt\nbuild/\n",
		"kept.txt":      "kept\n",
		"ignored.txt":   "ignored\n",
		"build/out.txt": "ignored\n",
	})
	snap, err := Take(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(rels(snap), ",")
	if got != ".gitignore,kept.txt" {
		t.Fatalf("files = %q, want .gitignore,kept.txt", got)
	}
}

func TestSnapshotSkipsSymlinkEscape(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation needs privilege on Windows")
	}
	outside := t.TempDir()
	secret := filepath.Join(outside, "outside.txt")
	if err := os.WriteFile(secret, []byte("outside\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	root := makeRepo(t, map[string]string{"real.txt": "real\n"})
	if err := os.Symlink(secret, filepath.Join(root, "escape.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "escape-dir")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("real.txt", filepath.Join(root, "inside-link.txt")); err != nil {
		t.Fatal(err)
	}
	snap, err := Take(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	if got := rels(snap); len(got) != 1 || got[0] != "real.txt" {
		t.Fatalf("files = %q, want only real.txt", got)
	}
	if snap.Skipped != 3 {
		t.Fatalf("skipped = %d, want 3 symlinks", snap.Skipped)
	}
}

func TestSnapshotDiff(t *testing.T) {
	ctx := context.Background()
	root := makeRepo(t, map[string]string{
		"a.txt": "alpha\n",
		"b.txt": "bravo\n",
		"c.txt": "charlie\n",
	})
	before, err := Take(ctx, root)
	if err != nil {
		t.Fatal(err)
	}

	// Add, edit (different size), delete, rename.
	writeFile(t, root, "d.txt", "delta\n")
	writeFile(t, root, "a.txt", "alpha alpha alpha\n")
	if err := os.Remove(filepath.Join(root, "b.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(root, "c.txt"), filepath.Join(root, "renamed.txt")); err != nil {
		t.Fatal(err)
	}
	after, err := Take(ctx, root)
	if err != nil {
		t.Fatal(err)
	}
	added, changed, removed := Diff(before, after)
	if strings.Join(added, ",") != "d.txt,renamed.txt" {
		t.Errorf("added = %v", added)
	}
	if strings.Join(changed, ",") != "a.txt" {
		t.Errorf("changed = %v", changed)
	}
	if strings.Join(removed, ",") != "b.txt,c.txt" {
		t.Errorf("removed = %v", removed)
	}

	// Same-size edit with mtime restored: ctime (Linux/macOS) or the
	// inode must still flag it. On Windows there is neither, and the
	// spec accepts size+mtime identity there.
	full := filepath.Join(root, "a.txt")
	info, err := os.Stat(full)
	if err != nil {
		t.Fatal(err)
	}
	mtime := info.ModTime()
	// Same size as the previous content.
	prev := "alpha alpha alpha\n"
	same := "Alpha alpha alpha\n"
	if len(prev) != len(same) {
		t.Fatal("test bug: sizes differ")
	}
	writeFile(t, root, "a.txt", same)
	if err := os.Chtimes(full, mtime, mtime); err != nil {
		t.Fatal(err)
	}
	third, err := Take(ctx, root)
	if err != nil {
		t.Fatal(err)
	}
	_, changed, _ = Diff(after, third)
	if runtime.GOOS == "linux" || runtime.GOOS == "darwin" {
		if strings.Join(changed, ",") != "a.txt" {
			t.Errorf("same-size edit with restored mtime: changed = %v, want [a.txt]", changed)
		}
	}

	// Branch switch: commit on one branch, switch to another with a
	// different tree, and the diff must see it without any observer.
	runGitT(t, root, "add", "-A")
	runGitT(t, root, "commit", "-q", "-m", "one")
	runGitT(t, root, "checkout", "-q", "-b", "other")
	writeFile(t, root, "branch.txt", "other branch\n")
	runGitT(t, root, "add", "-A")
	runGitT(t, root, "commit", "-q", "-m", "two")
	onOther, err := Take(ctx, root)
	if err != nil {
		t.Fatal(err)
	}
	runGitT(t, root, "checkout", "-q", "-")
	backAgain, err := Take(ctx, root)
	if err != nil {
		t.Fatal(err)
	}
	_, _, removed = Diff(onOther, backAgain)
	if strings.Join(removed, ",") != "branch.txt" {
		t.Errorf("branch switch removed = %v, want [branch.txt]", removed)
	}
}

func TestDiffNilSnapshots(t *testing.T) {
	added, changed, removed := Diff(nil, nil)
	if len(added)+len(changed)+len(removed) != 0 {
		t.Fatalf("Diff(nil,nil) = %v %v %v", added, changed, removed)
	}
	snap := &Snapshot{Files: []File{{Rel: "a", Size: 1}}}
	added, _, _ = Diff(nil, snap)
	if len(added) != 1 || added[0] != "a" {
		t.Fatalf("added = %v", added)
	}
}

func TestTakeNoCommitsAndUnmerged(t *testing.T) {
	// No commits yet is covered by every makeRepo test. Unmerged
	// entries are listed once per stage by ls-files --cached; the
	// snapshot must deduplicate them.
	root := makeRepo(t, map[string]string{"conflict.txt": "base\n"})
	runGitT(t, root, "add", "-A")
	runGitT(t, root, "commit", "-q", "-m", "base")
	runGitT(t, root, "checkout", "-q", "-b", "side")
	writeFile(t, root, "conflict.txt", "side\n")
	runGitT(t, root, "commit", "-q", "-am", "side")
	runGitT(t, root, "checkout", "-q", "-")
	writeFile(t, root, "conflict.txt", "main\n")
	runGitT(t, root, "commit", "-q", "-am", "main")
	cmd := exec.Command("git", "-C", root, "merge", "side")
	cmd.Env = append(cleanGitEnv(),
		"GIT_AUTHOR_NAME=test", "GIT_AUTHOR_EMAIL=test@example.invalid",
		"GIT_COMMITTER_NAME=test", "GIT_COMMITTER_EMAIL=test@example.invalid")
	_ = cmd.Run() // conflict expected
	snap, err := Take(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, rel := range rels(snap) {
		if rel == "conflict.txt" {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("conflict.txt appears %d times in %q, want 1", count, rels(snap))
	}
}

func TestGitEnvHardening(t *testing.T) {
	t.Setenv("GIT_DIR", "/nonexistent/elsewhere")
	t.Setenv("GIT_OPTIONAL_LOCKS", "1")
	counts := map[string]int{}
	for _, kv := range GitEnv() {
		for _, key := range []string{"GIT_OPTIONAL_LOCKS=", "GIT_TERMINAL_PROMPT=", "GIT_DIR="} {
			if strings.HasPrefix(kv, key) {
				counts[key]++
				if key != "GIT_DIR=" && !strings.HasSuffix(kv, "=0") {
					t.Errorf("%s not forced to 0: %q", key, kv)
				}
			}
		}
	}
	if counts["GIT_OPTIONAL_LOCKS="] != 1 || counts["GIT_TERMINAL_PROMPT="] != 1 {
		t.Errorf("hardening vars = %v, want exactly one each", counts)
	}
	if counts["GIT_DIR="] != 0 {
		t.Errorf("GIT_DIR survived GitEnv")
	}
	// A snapshot must still work with a poisoned GIT_DIR in the env.
	root := makeRepo(t, map[string]string{"a.txt": "a\n"})
	snap, err := Take(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Files) != 1 {
		t.Fatalf("files = %q", rels(snap))
	}
}

// TestWorktreeIsItsOwnRepository: a linked worktree snapshots as its
// own root, so the index manager keys it separately from the main
// checkout.
func TestWorktreeIsItsOwnRepository(t *testing.T) {
	root := makeRepo(t, map[string]string{"a.txt": "alpha\n"})
	runGitT(t, root, "add", "-A")
	runGitT(t, root, "commit", "-q", "-m", "one")
	wt := filepath.Join(t.TempDir(), "linked")
	runGitT(t, root, "worktree", "add", "-q", wt)
	got, err := Root(context.Background(), wt)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := filepath.EvalSymlinks(wt)
	if got != want {
		t.Fatalf("worktree Root = %q, want %q", got, want)
	}
	snap, err := Take(context.Background(), got)
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Files) != 1 || snap.Files[0].Rel != "a.txt" {
		t.Fatalf("worktree files = %q", rels(snap))
	}
}

// B4 (REVIEW-U5): a tracked path whose intermediate directory was
// replaced by a symlink to outside the repo must be skipped, not
// recorded with the outside file's identity. The untracked symlink
// itself is also skipped.
func TestSnapshotSkipsTrackedPathThroughDirSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation needs privilege on Windows")
	}
	root := makeRepo(t, map[string]string{
		"a/f.txt":  "inside\n",
		"real.txt": "real\n",
	})
	runGitT(t, root, "add", "a/f.txt")
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "f.txt"),
		[]byte("outside\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(root, "a")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "a")); err != nil {
		t.Fatal(err)
	}
	snap, err := Take(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	if got := rels(snap); len(got) != 1 || got[0] != "real.txt" {
		t.Fatalf("files = %q, want only real.txt", got)
	}
	if snap.Skipped == 0 {
		t.Fatalf("skipped = 0, want the dir-symlink path counted")
	}
	if ComponentsOK(root, "a/f.txt") {
		t.Fatal("ComponentsOK(a/f.txt) = true through dir symlink")
	}
	if !ComponentsOK(root, "real.txt") {
		t.Fatal("ComponentsOK(real.txt) = false")
	}
}
