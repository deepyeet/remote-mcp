package host

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// F2 tests: multi-hunk boundedDiff, git_diff ref, file_info sha256.
// The property test is the load-bearing one: an untruncated diff
// must git-apply to exactly the after content. Truncated diffs are
// display-only and are never applied here.

func gitApplyDiff(t *testing.T, dir, name, before, diff string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(before), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("git", "-C", dir, "-c", "core.autocrlf=false",
		"apply", "--whitespace=nowarn", "-")
	cmd.Stdin = strings.NewReader(diff)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git apply failed: %v\n%s\ndiff:\n%s", err, out, diff)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestBoundedDiffPropertyGitApply(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("no git")
	}
	dir := t.TempDir()
	pool := []string{"alpha\n", "beta\n", "gamma\n", "x\n", "\n",
		"a longer line here\n", "beta\n", "x\n"}
	for seed := int64(0); seed < 300; seed++ {
		rng := rand.New(rand.NewSource(seed))
		n := rng.Intn(61)
		beforeLines := make([]string, n)
		for i := range beforeLines {
			beforeLines[i] = pool[rng.Intn(len(pool))]
		}
		afterLines := append([]string{}, beforeLines...)
		for e := 0; e < rng.Intn(9); e++ {
			switch rng.Intn(4) {
			case 0: // insert
				at := rng.Intn(len(afterLines) + 1)
				afterLines = append(afterLines, "")
				copy(afterLines[at+1:], afterLines[at:])
				afterLines[at] = pool[rng.Intn(len(pool))]
			case 1: // delete
				if len(afterLines) > 0 {
					at := rng.Intn(len(afterLines))
					afterLines = append(afterLines[:at], afterLines[at+1:]...)
				}
			case 2: // replace
				if len(afterLines) > 0 {
					afterLines[rng.Intn(len(afterLines))] = pool[rng.Intn(len(pool))]
				}
			case 3: // move a line
				if len(afterLines) > 1 {
					at := rng.Intn(len(afterLines))
					line := afterLines[at]
					afterLines = append(afterLines[:at], afterLines[at+1:]...)
					to := rng.Intn(len(afterLines) + 1)
					afterLines = append(afterLines, "")
					copy(afterLines[to+1:], afterLines[to:])
					afterLines[to] = line
				}
			}
		}
		before := strings.Join(beforeLines, "")
		after := strings.Join(afterLines, "")
		if rng.Intn(3) == 0 {
			before = strings.TrimSuffix(before, "\n")
		}
		if rng.Intn(3) == 0 {
			after = strings.TrimSuffix(after, "\n")
		}
		diff, truncated := boundedDiff("f.txt", before, after)
		if before == after {
			if diff != "" || truncated {
				t.Fatalf("seed %d: identical inputs gave diff %q truncated=%v", seed, diff, truncated)
			}
			continue
		}
		if truncated {
			t.Fatalf("seed %d: small diff truncated:\n%s", seed, diff)
		}
		if got := gitApplyDiff(t, dir, "f.txt", before, diff); got != after {
			t.Fatalf("seed %d: applied diff mismatch\ngot  %q\nwant %q\ndiff:\n%s",
				seed, got, after, diff)
		}
	}
}

func TestBoundedDiffRenameShape(t *testing.T) {
	var before, after []string
	for i := 1; i <= 150; i++ {
		before = append(before, fmt.Sprintf("line %d\n", i))
		after = append(after, fmt.Sprintf("line %d\n", i))
	}
	for _, at := range []int{9, 74, 139} {
		after[at] = fmt.Sprintf("renamed %d\n", at+1)
	}
	diff, truncated := boundedDiff("f.txt",
		strings.Join(before, ""), strings.Join(after, ""))
	if truncated {
		t.Fatalf("rename diff truncated:\n%s", diff)
	}
	if hunks := strings.Count(diff, "@@ -"); hunks != 3 {
		t.Fatalf("hunks = %d, want 3:\n%s", hunks, diff)
	}
	changed := 0
	for _, line := range strings.Split(diff, "\n") {
		if strings.HasPrefix(line, "+") || strings.HasPrefix(line, "-") {
			if strings.HasPrefix(line, "---") || strings.HasPrefix(line, "+++") {
				continue
			}
			changed++
		}
	}
	if changed != 6 {
		t.Fatalf("+/- lines = %d, want 6:\n%s", changed, diff)
	}
}

func TestBoundedDiffHunkMergeAndEmptySides(t *testing.T) {
	mk := func(changes map[int]bool, n int) string {
		var b strings.Builder
		for i := 0; i < n; i++ {
			if changes[i] {
				fmt.Fprintf(&b, "changed %d\n", i)
			} else {
				fmt.Fprintf(&b, "line %d\n", i)
			}
		}
		return b.String()
	}
	base := mk(nil, 30)
	// 6 equal lines between changes: contexts touch, one hunk.
	diff, _ := boundedDiff("f", base, mk(map[int]bool{5: true, 12: true}, 30))
	if got := strings.Count(diff, "@@ -"); got != 1 {
		t.Fatalf("gap 6: hunks = %d, want 1:\n%s", got, diff)
	}
	// 7 equal lines: one line omitted between hunks, two hunks.
	diff, _ = boundedDiff("f", base, mk(map[int]bool{5: true, 13: true}, 30))
	if got := strings.Count(diff, "@@ -"); got != 2 {
		t.Fatalf("gap 7: hunks = %d, want 2:\n%s", got, diff)
	}
	// Empty sides name the line before the hunk: -0,0 / +0,0.
	diff, _ = boundedDiff("f", "", "x\n")
	if !strings.Contains(diff, "@@ -0,0 +1,1 @@") {
		t.Fatalf("empty before header:\n%s", diff)
	}
	diff, _ = boundedDiff("f", "x\n", "")
	if !strings.Contains(diff, "@@ -1,1 +0,0 @@") {
		t.Fatalf("empty after header:\n%s", diff)
	}
	// No-final-newline marker on both sides of a last-line change.
	diff, _ = boundedDiff("f", "a\nb", "a\nc")
	if strings.Count(diff, `\ No newline at end of file`) != 2 {
		t.Fatalf("no-newline markers:\n%s", diff)
	}
}

func TestBoundedDiffFallbacksAndCaps(t *testing.T) {
	// More edits than the cap, middle within bounds: fallback.
	var before, after strings.Builder
	for i := 0; i < 2000; i++ {
		fmt.Fprintf(&before, "old %d\n", i)
		fmt.Fprintf(&after, "new %d\n", i)
	}
	diff, truncated := boundedDiff("f", before.String(), after.String())
	if !truncated || strings.Count(diff, "@@ -") != 1 {
		t.Fatalf("edit-cap fallback: truncated=%v hunks=%d",
			truncated, strings.Count(diff, "@@ -"))
	}
	// The bounds trip before any Myers work.
	big := make([]string, diffMaxMiddleLines+1)
	for i := range big {
		big[i] = "x\n"
	}
	if _, ok := myersDiffOps(big, big[:1]); ok {
		t.Fatal("oversize middle accepted by myersDiffOps")
	}
	if _, ok := myersDiffOpsBounded(
		[]string{"a\n", "b\n", "c\n"}, []string{"c\n", "b\n", "a\n"}, 1); ok {
		t.Fatal("work cap not enforced")
	}
	// One line longer than the byte cap is cut, not emitted whole.
	diff, truncated = boundedDiff("f",
		strings.Repeat("a", 100000)+"\n", strings.Repeat("b", 100000)+"\n")
	if !truncated || len(diff) > diffMaxBytes+64 {
		t.Fatalf("long line: truncated=%v len=%d", truncated, len(diff))
	}
}

// REVIEW-F2 M-2: the Myers middle limit is 20000 lines a side (the
// same as the whole-file split limit), with no line-product check;
// the comparison counter bounds the work. Three renames spread over
// 19000 lines must give three small hunks, not the single-hunk
// fallback the old 4000-line middle limit forced.
func TestBoundedDiffMiddleLimit20000Lines(t *testing.T) {
	if diffMaxMiddleLines != 20000 {
		t.Fatalf("diffMaxMiddleLines = %d, want 20000", diffMaxMiddleLines)
	}
	var before, after strings.Builder
	for i := 0; i < 19000; i++ {
		fmt.Fprintf(&before, "line %d\n", i)
		if i == 0 || i == 9500 || i == 18999 {
			fmt.Fprintf(&after, "renamed %d\n", i)
		} else {
			fmt.Fprintf(&after, "line %d\n", i)
		}
	}
	diff, truncated := boundedDiff("f", before.String(), after.String())
	if truncated {
		t.Fatalf("19000-line rename diff truncated:\n%s", diff)
	}
	if hunks := strings.Count(diff, "@@ -"); hunks != 3 {
		t.Fatalf("hunks = %d, want 3:\n%s", hunks, diff)
	}
	changed := 0
	for _, line := range strings.Split(diff, "\n") {
		if (strings.HasPrefix(line, "+") || strings.HasPrefix(line, "-")) &&
			!strings.HasPrefix(line, "---") && !strings.HasPrefix(line, "+++") {
			changed++
		}
	}
	if changed != 6 {
		t.Fatalf("+/- lines = %d, want 6:\n%s", changed, diff)
	}
}

func TestBoundedDiffLargeInput(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("no git")
	}
	var before strings.Builder
	for i := 1; i <= 25000; i++ {
		fmt.Fprintf(&before, "line %d\n", i)
	}
	// One change near the top of a >split-bound file: the streaming
	// path still produces a small applyable diff.
	after := strings.Replace(before.String(), "line 10\n", "changed 10\n", 1)
	diff, truncated := boundedDiff("f.txt", before.String(), after)
	if truncated {
		t.Fatalf("large single change truncated:\n%s", diff)
	}
	if got := gitApplyDiff(t, t.TempDir(), "f.txt", before.String(), diff); got != after {
		t.Fatal("large single-change diff did not apply to after")
	}
	// Changes at both ends: header counts cover the whole middle,
	// emission truncates at the caps (display-only).
	after = strings.Replace(after, "line 24990\n", "changed 24990\n", 1)
	diff, truncated = boundedDiff("f.txt", before.String(), after)
	if !truncated || !strings.Contains(diff, "@@ -7,24987 +7,24987 @@") {
		t.Fatalf("large spread change: truncated=%v\n%.200s", truncated, diff)
	}
	if len(diff) > diffMaxBytes+64 {
		t.Fatalf("large diff %d bytes over cap", len(diff))
	}
}

func TestBoundedDiffPathQuoting(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("no git")
	}
	for _, name := range []string{
		"with space.txt", "café.txt", "new\nline.txt", "tab\tname.txt",
	} {
		diff, truncated := boundedDiff(name, "one\ntwo\n", "one\nTWO\n")
		if truncated {
			t.Fatalf("%q: truncated", name)
		}
		if got := gitApplyDiff(t, t.TempDir(), name, "one\ntwo\n", diff); got != "one\nTWO\n" {
			t.Fatalf("%q: applied to %q\ndiff:\n%s", name, got, diff)
		}
	}
	// A newline in the name must not inject a raw header line.
	diff, _ := boundedDiff("new\nline.txt", "a\n", "b\n")
	if !strings.Contains(diff, `--- "a/new\nline.txt"`) {
		t.Fatalf("newline path not C-quoted:\n%s", diff)
	}
}

// --- git_diff ref ---

func makeGitRepo(t *testing.T) (string, func(args ...string)) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("no git")
	}
	dir := t.TempDir()
	run := func(args ...string) {
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test", "GIT_AUTHOR_EMAIL=t@example.com",
			"GIT_COMMITTER_NAME=Test", "GIT_COMMITTER_EMAIL=t@example.com")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	run("init", "-q")
	return dir, run
}

func TestGitDiffRef(t *testing.T) {
	r, err := New()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	dir, run := makeGitRepo(t)
	write := func(name, content string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("f.txt", "one\n")
	write("g.txt", "gee\n")
	run("add", ".")
	run("commit", "-qm", "first")
	write("f.txt", "two\n")
	run("commit", "-qam", "second")
	write("f.txt", "three\n")
	write("g.txt", "gee2\n")

	call := func(args map[string]any) map[string]any {
		args["path"] = dir
		return callJSON(t, r, "git_diff", args)
	}
	// Single ref vs worktree.
	out := call(map[string]any{"ref": "HEAD"})
	if out["available"] != true || out["ref"] != "HEAD" ||
		!strings.Contains(out["diff"].(string), "+three") {
		t.Fatalf("ref HEAD: %v", out)
	}
	// Range endpoints only: the worktree change is not in it.
	for _, ref := range []string{"HEAD~1..HEAD", "HEAD~1...HEAD"} {
		out = call(map[string]any{"ref": ref})
		d := out["diff"].(string)
		if out["available"] != true || out["ref"] != ref ||
			!strings.Contains(d, "+two") || strings.Contains(d, "three") {
			t.Fatalf("range %s: %v", ref, out)
		}
	}
	// Ref plus file filter.
	out = call(map[string]any{"ref": "HEAD", "file": "f.txt"})
	if d := out["diff"].(string); strings.Contains(d, "gee2") ||
		!strings.Contains(d, "+three") {
		t.Fatalf("ref+file: %v", out)
	}
	// Staged with a single ref diffs that ref against the index.
	run("add", "f.txt")
	out = call(map[string]any{"ref": "HEAD", "staged": true})
	if out["available"] != true || out["staged"] != true ||
		!strings.Contains(out["diff"].(string), "+three") {
		t.Fatalf("staged+ref: %v", out)
	}
	// Staged with a range is refused.
	raw, _ := json.Marshal(map[string]any{
		"path": dir, "ref": "HEAD~1..HEAD", "staged": true})
	if _, err := r.Call(context.Background(), "test", "git_diff", raw); err == nil ||
		!strings.HasPrefix(err.Error(), "invalid git ref ") ||
		!strings.Contains(err.Error(), "staged") {
		t.Fatalf("staged+range err = %v", err)
	}
	// Unknown ref: available=false, ref echoed (conflated with other
	// git failures, as before F2).
	out = call(map[string]any{"ref": "no-such-ref-xyz"})
	if out["available"] != false || out["ref"] != "no-such-ref-xyz" ||
		out["error"] == "" || out["error"] == nil {
		t.Fatalf("unknown ref: %v", out)
	}
}

func TestGitDiffRefValidationAndArgs(t *testing.T) {
	for _, bad := range []string{
		"-O/etc/passwd", "a:b", "..", "a..", "..b", "a..b..c",
		"a...b...c", "a....b", ".", "./f.txt", "/etc/passwd",
		"HEAD@{1}..", "a b", ":/text", "HEAD:", "a//b", "a/", ".hidden",
	} {
		if _, err := parseGitDiffRef(bad); err == nil ||
			!strings.HasPrefix(err.Error(), "invalid git ref ") {
			t.Fatalf("ref %q: err = %v", bad, err)
		}
	}
	for ref, wantRange := range map[string]bool{
		"": false, "HEAD": false, "HEAD@{1}": false, "HEAD~2": false,
		"HEAD^": false, "v1.2": false, "v1.2..v1.3": true,
		"main...feature": true, "origin/main..HEAD": true,
	} {
		isRange, err := parseGitDiffRef(ref)
		if err != nil || isRange != wantRange {
			t.Fatalf("ref %q: isRange=%v err=%v, want range=%v",
				ref, isRange, err, wantRange)
		}
	}
	// Argv order is pinned: ref before the always-present --, the
	// file filter after it.
	got := strings.Join(gitDiffArgs(true, "HEAD", "f.txt", false), " ")
	want := "diff --no-color --no-ext-diff --no-textconv --cached HEAD -- f.txt"
	if got != want {
		t.Fatalf("args = %q, want %q", got, want)
	}
	got = strings.Join(gitDiffArgs(false, "A..B", "", true), " ")
	want = "diff --no-color --no-ext-diff --no-textconv --stat A..B --"
	if got != want {
		t.Fatalf("args = %q, want %q", got, want)
	}
	got = strings.Join(gitDiffArgs(false, "", "", false), " ")
	want = "diff --no-color --no-ext-diff --no-textconv --"
	if got != want {
		t.Fatalf("args = %q, want %q", got, want)
	}
}

// --- file_info sha256 ---

func TestFileInfoSHA256(t *testing.T) {
	r, err := New()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	dir := t.TempDir()
	regular := filepath.Join(dir, "a.txt")
	if err := os.WriteFile(regular, []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(regular, filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	fifo := filepath.Join(dir, "pipe")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	paths := []string{regular, filepath.Join(dir, "link"),
		filepath.Join(dir, "sub"), fifo, filepath.Join(dir, "missing")}

	// Without the flag: no hash keys at all.
	out := callJSON(t, r, "file_info", map[string]any{"paths": paths})
	for _, e := range out["entries"].([]any) {
		entry := e.(map[string]any)
		if _, ok := entry["sha256"]; ok {
			t.Fatalf("hash without flag: %v", entry)
		}
		if _, ok := entry["sha256_skipped"]; ok {
			t.Fatalf("skipped without flag: %v", entry)
		}
	}

	// With the flag; the FIFO entry must not block the call.
	done := make(chan map[string]any, 1)
	go func() {
		done <- callJSON(t, r, "file_info",
			map[string]any{"paths": paths, "sha256": true})
	}()
	select {
	case out = <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("file_info sha256 blocked (FIFO opened?)")
	}
	entries := out["entries"].([]any)
	sum := sha256.Sum256([]byte("hello"))
	if entries[0].(map[string]any)["sha256"] != hex.EncodeToString(sum[:]) {
		t.Fatalf("regular hash: %v", entries[0])
	}
	wantSkipped := []string{"", "symlink", "directory", "special", "missing"}
	for i, want := range wantSkipped {
		if want == "" {
			continue
		}
		entry := entries[i].(map[string]any)
		if entry["sha256_skipped"] != want {
			t.Fatalf("entry %d skipped = %v, want %q (%v)",
				i, entry["sha256_skipped"], want, entry)
		}
		if _, ok := entry["sha256"]; ok {
			t.Fatalf("entry %d hashed despite skip: %v", i, entry)
		}
	}
}

func TestFileInfoSHA256LimitsAndBudget(t *testing.T) {
	r, err := New()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	dir := t.TempDir()
	sparse := func(name string, size int64) string {
		path := filepath.Join(dir, name)
		f, err := os.Create(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.Truncate(size); err != nil {
			t.Fatal(err)
		}
		f.Close()
		return path
	}
	// Over the per-file limit: skipped, and does not spend budget.
	tooLarge := sparse("big", hashLimit+1)
	small := filepath.Join(dir, "small")
	os.WriteFile(small, []byte("x"), 0o644)
	out := callJSON(t, r, "file_info", map[string]any{
		"paths": []string{tooLarge, small}, "sha256": true})
	entries := out["entries"].([]any)
	if entries[0].(map[string]any)["sha256_skipped"] != "too large" {
		t.Fatalf("too large: %v", entries[0])
	}
	if _, ok := entries[1].(map[string]any)["sha256"]; !ok {
		t.Fatalf("small after too-large not hashed: %v", entries[1])
	}

	// Budget: 16+16+16+15 MiB hashed (63), the next 2 MiB does not
	// fit the remaining 1 MiB and is skipped for budget without
	// spending, so a later 1 MiB file still fits. Order matters:
	// earlier paths win.
	paths := []string{
		sparse("b0", 16<<20), sparse("b1", 16<<20), sparse("b2", 16<<20),
		sparse("b3", 15<<20), sparse("b4", 2<<20), sparse("b5", 1<<20),
	}
	out = callJSON(t, r, "file_info", map[string]any{
		"paths": paths, "sha256": true})
	entries = out["entries"].([]any)
	for i := 0; i < 4; i++ {
		if h, ok := entries[i].(map[string]any)["sha256"].(string); !ok || len(h) != 64 {
			t.Fatalf("budget entry %d not hashed: %v", i, entries[i])
		}
	}
	if entries[4].(map[string]any)["sha256_skipped"] != "budget" {
		t.Fatalf("over-budget entry: %v", entries[4])
	}
	if _, ok := entries[5].(map[string]any)["sha256"]; !ok {
		t.Fatalf("later fitting file not hashed: %v", entries[5])
	}
}

// REVIEW-F2 M-1: the per-call hash budget is charged bytes actually
// read, with the reader limited to the remaining budget — not the
// stat size, which a growing file or a size-0 proc-style file can
// understate to ~0 while yielding up to the 16 MiB per-file cap.
func TestFileInfoSHA256BudgetChargesBytesRead(t *testing.T) {
	dir := t.TempDir()

	// Growing: the stat snapshot says 5 bytes, the file holds 100 by
	// the time the hash reader runs. A 10-byte remaining budget must
	// stop the read at 11 (budget + overflow probe), report not-ok
	// with no partial hash, and an exact-fit limit must hash all 100.
	growing := filepath.Join(dir, "growing")
	if err := os.WriteFile(growing, []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(growing)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if info, err := f.Stat(); err != nil || info.Size() != 5 {
		t.Fatalf("pre-growth stat: size=%v err=%v", info, err)
	}
	content := []byte(strings.Repeat("x", 100))
	if err := os.WriteFile(growing, content, 0o644); err != nil {
		t.Fatal(err)
	}
	sum, n, ok, err := fileSHA256Limit(f, 10)
	if err != nil || ok || sum != "" || n != 11 {
		t.Fatalf("growing over budget: sum=%q n=%d ok=%v err=%v, want n=11 not-ok", sum, n, ok, err)
	}
	sum, n, ok, err = fileSHA256Limit(f, 100)
	want := sha256.Sum256(content)
	if err != nil || !ok || n != 100 || sum != hex.EncodeToString(want[:]) {
		t.Fatalf("growing exact fit: sum=%q n=%d ok=%v err=%v", sum, n, ok, err)
	}

	// Size-0: /proc/version stats as a 0-byte regular file but yields
	// content. Charged by stat it would cost 0 and hash regardless of
	// budget; charged by bytes read, a budget one short skips as
	// "budget" having spent what it consumed, and a fitting budget
	// is debited the full content length.
	proc := "/proc/version"
	linfo, err := os.Lstat(proc)
	if err != nil || !linfo.Mode().IsRegular() || linfo.Size() != 0 {
		t.Skipf("no size-0 proc file here: linfo=%v err=%v", linfo, err)
	}
	procContent, err := os.ReadFile(proc)
	if err != nil || len(procContent) < 2 {
		t.Skipf("proc content unusable: len=%d err=%v", len(procContent), err)
	}
	entry := map[string]any{}
	remaining := addFileInfoSHA256(entry, proc, linfo, nil, int64(len(procContent)-1))
	if entry["sha256_skipped"] != "budget" || remaining != 0 {
		t.Fatalf("size-0 over budget: entry=%v remaining=%d, want budget/0", entry, remaining)
	}
	if _, hashed := entry["sha256"]; hashed {
		t.Fatalf("size-0 over budget hashed anyway: %v", entry)
	}
	entry = map[string]any{}
	remaining = addFileInfoSHA256(entry, proc, linfo, nil, int64(len(procContent)+7))
	procSum := sha256.Sum256(procContent)
	if entry["sha256"] != hex.EncodeToString(procSum[:]) || remaining != 7 {
		t.Fatalf("size-0 charged by bytes: entry=%v remaining=%d, want hash/7", entry, remaining)
	}

	// An empty file still hashes on a zero budget and spends nothing.
	empty := filepath.Join(dir, "empty")
	if err := os.WriteFile(empty, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	linfo, err = os.Lstat(empty)
	if err != nil {
		t.Fatal(err)
	}
	entry = map[string]any{}
	remaining = addFileInfoSHA256(entry, empty, linfo, nil, 0)
	emptySum := sha256.Sum256(nil)
	if entry["sha256"] != hex.EncodeToString(emptySum[:]) || remaining != 0 {
		t.Fatalf("empty on zero budget: entry=%v remaining=%d", entry, remaining)
	}
}
