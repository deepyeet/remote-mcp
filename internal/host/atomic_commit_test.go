package host

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/deepyeet/remote-mcp/internal/protocol"
)

func newCommitRuntime(t *testing.T) *Runtime {
	t.Helper()
	r, err := New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close() })
	return r
}

func mustPlan(t *testing.T, r *Runtime, path, before, after string) *atomicPlan {
	t.Helper()
	p, err := r.planContent(path, atomicSHA(before), []byte(after), 1)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func commitResult(t *testing.T, res protocol.Result) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(res.Data, &out); err != nil {
		t.Fatalf("bad result %q: %v", res.Data, err)
	}
	return out
}

// Characterization, written against the pre-split atomic_edit: its own
// caps (32 files, 4 MiB per file) allow more than 32 MiB of edited
// content in one call. The commit-engine split must not add a total
// limit to this path (invariant 4).
func TestAtomicEditTotalContentAboveRenameCapStillCommits(t *testing.T) {
	r, err := New()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	dir := t.TempDir()
	const files = 9
	body := "old\n" + strings.Repeat("x", 4<<20-8) + "\n"
	if total := files * len(body); total <= 32<<20 {
		t.Fatalf("fixture too small: %d", total)
	}
	args := []map[string]any{}
	paths := []string{}
	for i := 0; i < files; i++ {
		p := writeAtomicFixture(t, dir, string(rune('a'+i))+".txt", body, 0o644)
		paths = append(paths, p)
		args = append(args, atomicFileArg(p, body))
	}
	out, res, err := callAtomic(t, r, map[string]any{"files": args})
	if err != nil || res.Error != "" {
		t.Fatalf("err=%v res.Error=%q", err, res.Error)
	}
	for _, s := range atomicStatuses(out) {
		if s != "committed" {
			t.Fatalf("statuses %v", atomicStatuses(out))
		}
	}
	for _, p := range paths {
		if got := readFileString(t, p); !strings.HasPrefix(got, "new\n") {
			t.Fatalf("%s not edited", p)
		}
	}
	assertNoAtomicTemps(t, dir)
}

func TestAtomicPlanContentRefusals(t *testing.T) {
	r := newCommitRuntime(t)
	dir := t.TempDir()
	good := writeAtomicFixture(t, dir, "good.txt", "old\n", 0o644)
	link := filepath.Join(dir, "link.txt")
	if err := os.Symlink(good, link); err != nil {
		t.Fatal(err)
	}
	hard := writeAtomicFixture(t, dir, "hard.txt", "old\n", 0o644)
	if err := os.Link(hard, filepath.Join(dir, "hard2.txt")); err != nil {
		t.Fatal(err)
	}
	binary := writeAtomicFixture(t, dir, "bin.txt", "a\x00b", 0o644)
	suid := writeAtomicFixture(t, dir, "suid.txt", "old\n", 0o644)
	suidKept := false
	if err := os.Chmod(suid, 0o4755); err == nil {
		if info, _ := os.Stat(suid); info.Mode()&os.ModeSetuid != 0 {
			suidKept = true
		}
	}
	old := atomicSHA("old\n")
	cases := []struct {
		name, path, sha string
		after           []byte
		replacements    int
		want            string
	}{
		{"sha mismatch", good, atomicSHA("other"), []byte("new\n"), 1, "has changed: its sha256 is " + old},
		{"sha missing", good, "", []byte("new\n"), 1, "expected_sha256 is required"},
		{"symlink", link, old, []byte("new\n"), 1, "is a symlink"},
		{"hardlink", hard, old, []byte("new\n"), 1, "hard links"},
		{"binary before", binary, atomicSHA("a\x00b"), []byte("new\n"), 1, "binary or not valid UTF-8"},
		{"nul after", good, old, []byte("n\x00w"), 1, "edited content is binary"},
		{"invalid utf8 after", good, old, []byte{0xff, 0xfe}, 1, "edited content is binary"},
		{"missing", filepath.Join(dir, "nope"), old, []byte("new\n"), 1, "does not exist"},
		{"directory", dir, old, []byte("new\n"), 1, "not a regular file"},
		{"oversize after", good, old, make([]byte, maxCommitAfterBytes+1), 1, "exceeds the 32 MiB commit per-file limit"},
		{"negative replacements", good, old, []byte("new\n"), -1, "must not be negative"},
	}
	if suidKept {
		cases = append(cases, struct {
			name, path, sha string
			after           []byte
			replacements    int
			want            string
		}{"setuid", suid, old, []byte("new\n"), 1, "setuid"})
	}
	for _, c := range cases {
		p, err := r.planContent(c.path, c.sha, c.after, c.replacements)
		if err == nil || p != nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: plan=%v err=%v, want %q", c.name, p != nil, err, c.want)
		}
	}
	if got := readFileString(t, good); got != "old\n" {
		t.Fatalf("planning wrote: %q", got)
	}
	assertNoAtomicTemps(t, dir)
}

// The rename path admits files above atomic_edit's 4 MiB cap, while
// atomic_edit itself keeps it.
func TestAtomicPlanContentAdmitsRenameScale(t *testing.T) {
	r := newCommitRuntime(t)
	dir := t.TempDir()
	body := "old\n" + strings.Repeat("y", 5<<20)
	big := writeAtomicFixture(t, dir, "big.txt", body, 0o644)
	if _, _, err := callAtomic(t, r, map[string]any{"files": []map[string]any{atomicFileArg(big, body)}}); err == nil || !strings.Contains(err.Error(), "exceeds the 4 MiB atomic_edit per-file limit") {
		t.Fatalf("atomic_edit must keep its 4 MiB cap: %v", err)
	}
	after := "new\n" + body[4:]
	res, err := r.commitAtomicPlans([]*atomicPlan{mustPlan(t, r, big, body, after)}, false)
	if err != nil || res.Error != "" {
		t.Fatalf("err=%v res.Error=%q", err, res.Error)
	}
	if readFileString(t, big) != after {
		t.Fatal("large file not committed")
	}
	assertNoAtomicTemps(t, dir)
}

func commitFixtures(t *testing.T, r *Runtime, dir string, n int) ([]string, []*atomicPlan) {
	t.Helper()
	paths := []string{}
	plans := []*atomicPlan{}
	for i := 0; i < n; i++ {
		p := writeAtomicFixture(t, dir, fmt.Sprintf("f%03d.txt", i), "old\n", 0o644)
		paths = append(paths, p)
		plans = append(plans, mustPlan(t, r, p, "old\n", "new\n"))
	}
	return paths, plans
}

func TestAtomicCommitPlanCountLimits(t *testing.T) {
	r := newCommitRuntime(t)
	dir := t.TempDir()
	paths, plans := commitFixtures(t, r, dir, maxCommitPlans)
	res, err := r.commitAtomicPlans(plans, false)
	if err != nil || res.Error != "" {
		t.Fatalf("err=%v res.Error=%q", err, res.Error)
	}
	if got := atomicStatuses(commitResult(t, res)); len(got) != maxCommitPlans || got[0] != "committed" || got[len(got)-1] != "committed" {
		t.Fatalf("statuses %d", len(got))
	}
	for _, p := range paths {
		if readFileString(t, p) != "new\n" {
			t.Fatalf("%s not committed", p)
		}
	}
	assertNoAtomicTemps(t, dir)

	over := t.TempDir()
	overPaths, overPlans := commitFixtures(t, r, over, maxCommitPlans+1)
	if _, err := r.commitAtomicPlans(overPlans, false); err == nil || !strings.Contains(err.Error(), "at most 200 files") {
		t.Fatalf("err = %v", err)
	}
	for _, p := range overPaths {
		if readFileString(t, p) != "old\n" {
			t.Fatalf("%s written by a refused commit", p)
		}
	}
	assertNoAtomicTemps(t, over)
}

func TestAtomicCommitTotalContentLimit(t *testing.T) {
	r := newCommitRuntime(t)
	dir := t.TempDir()
	body := "old\n" + strings.Repeat("z", 11<<20)
	var paths []string
	var plans []*atomicPlan
	for i := 0; i < 3; i++ {
		p := writeAtomicFixture(t, dir, fmt.Sprintf("big%d.txt", i), body, 0o644)
		paths = append(paths, p)
		plans = append(plans, mustPlan(t, r, p, body, "new\n"+body[4:]))
	}
	for _, dryRun := range []bool{true, false} {
		if _, err := r.commitAtomicPlans(plans, dryRun); err == nil || !strings.Contains(err.Error(), "over the 32 MiB commit limit") {
			t.Fatalf("dry=%v err = %v", dryRun, err)
		}
	}
	for _, p := range paths {
		if readFileString(t, p) != body {
			t.Fatalf("%s written by a refused commit", p)
		}
	}
	assertNoAtomicTemps(t, dir)
}

func TestAtomicCommitDryRunWritesNothing(t *testing.T) {
	r := newCommitRuntime(t)
	dir := t.TempDir()
	a := writeAtomicFixture(t, dir, "a.txt", "old\n", 0o644)
	res, err := r.commitAtomicPlans([]*atomicPlan{mustPlan(t, r, a, "old\n", "new\n")}, true)
	if err != nil {
		t.Fatal(err)
	}
	out := commitResult(t, res)
	if out["dry_run"] != true || out["atomic_across_files"] != false {
		t.Fatalf("result %v", out)
	}
	entry := out["files"].([]any)[0].(map[string]any)
	if entry["status"] != "would_commit" || entry["sha256"] != atomicSHA("new\n") || entry["replacements"] != float64(1) || !strings.Contains(entry["diff"].(string), "+new") {
		t.Fatalf("entry %v", entry)
	}
	if readFileString(t, a) != "old\n" {
		t.Fatal("dry_run wrote")
	}
	assertNoAtomicTemps(t, dir)
}

func TestAtomicCommitRefusesDuplicates(t *testing.T) {
	r := newCommitRuntime(t)
	dir := t.TempDir()
	a := writeAtomicFixture(t, dir, "a.txt", "old\n", 0o644)
	linkDir := filepath.Join(dir, "linkdir")
	if err := os.Symlink(dir, linkDir); err != nil {
		t.Fatal(err)
	}
	for name, second := range map[string]string{"appears more than once": a, "same file": filepath.Join(linkDir, "a.txt")} {
		plans := []*atomicPlan{mustPlan(t, r, a, "old\n", "one\n"), mustPlan(t, r, second, "old\n", "two\n")}
		if _, err := r.commitAtomicPlans(plans, false); err == nil || !strings.Contains(err.Error(), name) {
			t.Fatalf("%s: err = %v", name, err)
		}
	}
	if readFileString(t, a) != "old\n" {
		t.Fatal("refused commit wrote")
	}
}

func TestAtomicCommitRollsBackOnFailure(t *testing.T) {
	r := newCommitRuntime(t)
	dir := t.TempDir()
	bigBody := "old\n" + strings.Repeat("q", 6<<20)
	a := writeAtomicFixture(t, dir, "a.txt", bigBody, 0o644)
	b := writeAtomicFixture(t, dir, "b.txt", "old b\n", 0o644)
	plans := []*atomicPlan{mustPlan(t, r, a, bigBody, "new\n"+bigBody[4:]), mustPlan(t, r, b, "old b\n", "new b\n")}
	origRename := atomicRename
	defer func() { atomicRename = origRename }()
	atomicRename = func(from, to string) error {
		if to == b && strings.Contains(from, "-new-") {
			return errors.New("injected rename failure")
		}
		return origRename(from, to)
	}
	res, err := r.commitAtomicPlans(plans, false)
	if err != nil || !strings.Contains(res.Error, "atomic_across_files: false") {
		t.Fatalf("err=%v res.Error=%q", err, res.Error)
	}
	// The first file is over 4 MiB: rollback must re-read it under the
	// plan's own cap to restore it.
	if got := atomicStatuses(commitResult(t, res)); strings.Join(got, ",") != "rolled_back,not_attempted" {
		t.Fatalf("statuses %v", got)
	}
	if readFileString(t, a) != bigBody || readFileString(t, b) != "old b\n" {
		t.Fatal("not restored")
	}
	assertNoAtomicTemps(t, dir)
}

// A file edited between planning and commit is never overwritten.
func TestAtomicCommitReverifiesAfterPlanning(t *testing.T) {
	r := newCommitRuntime(t)
	dir := t.TempDir()
	a := writeAtomicFixture(t, dir, "a.txt", "old a\n", 0o644)
	b := writeAtomicFixture(t, dir, "b.txt", "old b\n", 0o644)
	plans := []*atomicPlan{mustPlan(t, r, a, "old a\n", "new a\n"), mustPlan(t, r, b, "old b\n", "new b\n")}
	if err := os.WriteFile(b, []byte("mine b\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := r.commitAtomicPlans(plans, false)
	if err != nil || res.Error == "" {
		t.Fatalf("err=%v res.Error=%q", err, res.Error)
	}
	if readFileString(t, a) != "old a\n" || readFileString(t, b) != "mine b\n" {
		t.Fatalf("a=%q b=%q", readFileString(t, a), readFileString(t, b))
	}
	assertNoAtomicTemps(t, dir)
}
