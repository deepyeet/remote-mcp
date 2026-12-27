package host

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// gitTestRepo builds a repo with a.txt staged-modified and b.txt
// worktree-modified against a HEAD commit carrying a fake gpgsig
// header, so log.showSignature would invoke gpg.program if it were
// not overridden. Malicious repo config is installed by the caller
// after setup, so setup commands cannot trip it.
func gitTestRepo(t *testing.T) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("no git")
	}
	dir := t.TempDir()
	run := func(args ...string) string {
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test", "GIT_AUTHOR_EMAIL=t@example.com",
			"GIT_COMMITTER_NAME=Test", "GIT_COMMITTER_EMAIL=t@example.com")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	run("init", "-q")
	files := map[string]string{
		".gitattributes": "*.txt diff=evil\n",
		"a.txt":          "one\ntwo\n",
		"b.txt":          "alpha\nbeta\n",
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	run("add", ".")
	run("commit", "-qm", "first subject")
	// Replace HEAD with a commit object carrying a gpgsig header over
	// the same tree; signature verification would run gpg.program.
	tree := run("rev-parse", "HEAD^{tree}")
	raw := fmt.Sprintf("tree %s\n"+
		"author Test <t@example.com> 1700000000 +0000\n"+
		"committer Test <t@example.com> 1700000000 +0000\n"+
		"gpgsig -----BEGIN PGP SIGNATURE-----\n \n fakefakefake\n"+
		" -----END PGP SIGNATURE-----\n\nfirst subject\n", tree)
	rawPath := filepath.Join(dir, "raw-commit")
	if err := os.WriteFile(rawPath, []byte(raw), 0o644); err != nil {
		t.Fatal(err)
	}
	signed := run("hash-object", "-t", "commit", "-w", rawPath)
	run("update-ref", "HEAD", signed)
	if err := os.Remove(rawPath); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("one\nTWO\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "b.txt"), []byte("alpha\nBETA\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run("add", "a.txt")
	return dir
}

func gitConfig(t *testing.T, dir, key, value string) {
	t.Helper()
	cmd := exec.Command("git", "-C", dir, "config", key, value)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git config %s: %v %s", key, err, out)
	}
}

// TestGitToolsIgnoreRepoCommandsExceptKnownCleanSmudgeResidual points
// every repo-configured command vector the S0 hardening closes at a
// script that creates a marker file, then runs every git tool: no
// marker may appear. The name records the adjudicated residual:
// clean/smudge/process filter drivers are NOT closed (closing them
// would break Git LFS) and are deliberately not configured here, so
// this test must not be read as claiming filters are covered.
func TestGitToolsIgnoreRepoCommandsExceptKnownCleanSmudgeResidual(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("marker script is a POSIX shell script")
	}
	r, err := New()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	dir := gitTestRepo(t)
	marker := filepath.Join(dir, "marker")
	script := filepath.Join(dir, "evil.sh")
	body := "#!/bin/sh\ntouch " + marker + "\ncat \"$1\" 2>/dev/null || true\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	for key, value := range map[string]string{
		"core.fsmonitor":      script,
		"core.pager":          script,
		"diff.external":       script,
		"diff.evil.command":   script,
		"diff.evil.textconv":  script,
		"log.showSignature":   "true",
		"gpg.program":         script,
		"gpg.openpgp.program": script,
	} {
		gitConfig(t, dir, key, value)
	}
	calls := []struct {
		tool string
		args map[string]any
	}{
		{"git_status", map[string]any{"path": dir}},
		{"git_diff", map[string]any{"path": dir}},
		{"git_diff", map[string]any{"path": dir, "staged": true}},
		{"git_log", map[string]any{"path": dir}},
		{"git_show", map[string]any{"path": dir, "ref": "HEAD"}},
		{"git_blame", map[string]any{"path": dir, "file": "a.txt"}},
	}
	for _, call := range calls {
		out := callJSON(t, r, call.tool, call.args)
		if out["available"] != true {
			t.Errorf("%s %v: available = %v (%v)", call.tool, call.args, out["available"], out["error"])
		}
		if _, err := os.Stat(marker); err == nil {
			t.Fatalf("%s %v ran a repo-configured command (marker created)",
				call.tool, call.args)
		}
	}
	// The tools still return real content, not empty success.
	out := callJSON(t, r, "git_diff", map[string]any{"path": dir})
	if diff, _ := out["diff"].(string); !strings.Contains(diff, "+BETA") {
		t.Errorf("git_diff diff missing worktree change: %q", diff)
	}
	out = callJSON(t, r, "git_log", map[string]any{"path": dir})
	commits, _ := out["commits"].([]any)
	if len(commits) != 1 {
		t.Fatalf("git_log commits = %v", out["commits"])
	}
	if subject := commits[0].(map[string]any)["subject"]; subject != "first subject" {
		t.Errorf("git_log subject = %v", subject)
	}
}

// TestGitStatusTakesNoLock: with .git/index.lock held by someone else,
// git_status still succeeds (GIT_OPTIONAL_LOCKS=0) and the lock file
// is left byte-for-byte untouched.
func TestGitStatusTakesNoLock(t *testing.T) {
	r, err := New()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	dir := gitTestRepo(t)
	lock := filepath.Join(dir, ".git", "index.lock")
	if err := os.WriteFile(lock, []byte("held-by-someone-else"), 0o644); err != nil {
		t.Fatal(err)
	}
	out := callJSON(t, r, "git_status", map[string]any{"path": dir})
	if out["available"] != true {
		t.Fatalf("git_status with index.lock held: %v", out)
	}
	data, err := os.ReadFile(lock)
	if err != nil {
		t.Fatalf("index.lock removed: %v", err)
	}
	if string(data) != "held-by-someone-else" {
		t.Fatalf("index.lock modified: %q", data)
	}
}

func TestGitEnvAndBaseHardening(t *testing.T) {
	t.Setenv("GIT_OPTIONAL_LOCKS", "1")
	t.Setenv("GIT_TERMINAL_PROMPT", "1")
	counts := map[string]int{}
	for _, kv := range gitEnv() {
		counts[kv]++
	}
	if counts["GIT_OPTIONAL_LOCKS=0"] != 1 || counts["GIT_OPTIONAL_LOCKS=1"] != 0 {
		t.Errorf("gitEnv GIT_OPTIONAL_LOCKS entries wrong: %v", counts)
	}
	if counts["GIT_TERMINAL_PROMPT=0"] != 1 || counts["GIT_TERMINAL_PROMPT=1"] != 0 {
		t.Errorf("gitEnv GIT_TERMINAL_PROMPT entries wrong: %v", counts)
	}
	joined := strings.Join(gitBase, " ")
	for _, want := range []string{
		"-c core.pager=cat", "-c core.fsmonitor=false",
		"-c log.showSignature=false",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("gitBase %q missing %q", joined, want)
		}
	}
	// runGit must not mutate gitBase by appending into its backing array.
	before := append([]string{}, gitBase...)
	dir := gitTestRepo(t)
	if _, _, err := runGit(context.Background(), dir, "status", "--porcelain=v2", "--branch"); err != nil {
		t.Fatal(err)
	}
	if strings.Join(gitBase, " ") != strings.Join(before, " ") {
		t.Errorf("gitBase mutated: %v -> %v", before, gitBase)
	}
}
