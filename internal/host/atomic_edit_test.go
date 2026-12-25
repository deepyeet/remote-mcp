package host

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/deepyeet/remote-mcp/internal/protocol"
)

func atomicSHA(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func writeAtomicFixture(t *testing.T, dir, name, content string, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	return path
}

func atomicFileArg(path, content string, edits ...map[string]any) map[string]any {
	if edits == nil {
		edits = []map[string]any{{"old_string": "old", "new_string": "new"}}
	}
	return map[string]any{
		"path": path, "expected_sha256": atomicSHA(content), "edits": edits,
	}
}

func callAtomic(t *testing.T, r *Runtime, args map[string]any) (map[string]any, protocol.Result, error) {
	t.Helper()
	raw, err := json.Marshal(args)
	if err != nil {
		t.Fatal(err)
	}
	res, err := r.Call(context.Background(), "test", "atomic_edit", raw)
	var out map[string]any
	if len(res.Data) > 0 {
		if jerr := json.Unmarshal(res.Data, &out); jerr != nil {
			t.Fatalf("bad result %q: %v", res.Data, jerr)
		}
	}
	return out, res, err
}

func atomicStatuses(out map[string]any) []string {
	files, _ := out["files"].([]any)
	statuses := make([]string, 0, len(files))
	for _, f := range files {
		statuses = append(statuses, f.(map[string]any)["status"].(string))
	}
	return statuses
}

func assertNoAtomicTemps(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".atomic-edit-") {
			t.Fatalf("leftover temp %s in %s", e.Name(), dir)
		}
	}
}

func readFileString(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestAtomicEditCommitsMultiFileMultiHunk(t *testing.T) {
	r, err := New()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	dir := t.TempDir()
	a := writeAtomicFixture(t, dir, "a.txt", "alpha old\nbeta old\n", 0o640)
	b := writeAtomicFixture(t, dir, "b.txt", "x old y old z\n", 0o755)
	beforeInfo, err := os.Stat(a)
	if err != nil {
		t.Fatal(err)
	}
	out, res, err := callAtomic(t, r, map[string]any{"files": []map[string]any{
		atomicFileArg(a, "alpha old\nbeta old\n",
			map[string]any{"old_string": "alpha old", "new_string": "alpha new"},
			map[string]any{"old_string": "beta old", "new_string": "beta new"}),
		atomicFileArg(b, "x old y old z\n",
			map[string]any{"old_string": "old", "new_string": "new", "expected_replacements": 2}),
	}})
	if err != nil || res.Error != "" {
		t.Fatalf("err=%v res.Error=%q", err, res.Error)
	}
	if out["atomic_across_files"] != false || out["dry_run"] != false {
		t.Fatalf("flags: %v", out)
	}
	if got := atomicStatuses(out); strings.Join(got, ",") != "committed,committed" {
		t.Fatalf("statuses %v", got)
	}
	if got := readFileString(t, a); got != "alpha new\nbeta new\n" {
		t.Fatalf("a = %q", got)
	}
	if got := readFileString(t, b); got != "x new y new z\n" {
		t.Fatalf("b = %q", got)
	}
	files := out["files"].([]any)
	if files[0].(map[string]any)["sha256"] != atomicSHA("alpha new\nbeta new\n") {
		t.Fatalf("post sha: %v", files[0])
	}
	if files[0].(map[string]any)["previous_sha256"] != atomicSHA("alpha old\nbeta old\n") {
		t.Fatalf("previous sha: %v", files[0])
	}
	// Mode preserved, inode changed (rename install, disclosed).
	afterInfo, err := os.Stat(a)
	if err != nil {
		t.Fatal(err)
	}
	if afterInfo.Mode().Perm() != 0o640 {
		t.Fatalf("mode = %o, want 640", afterInfo.Mode().Perm())
	}
	if os.SameFile(beforeInfo, afterInfo) {
		t.Fatal("inode unchanged; rename install should replace it")
	}
	if info, _ := os.Stat(b); info.Mode().Perm() != 0o755 {
		t.Fatalf("b mode = %o, want 755", info.Mode().Perm())
	}
	assertNoAtomicTemps(t, dir)
}

func TestAtomicEditDryRunWritesNothing(t *testing.T) {
	r, err := New()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	dir := t.TempDir()
	a := writeAtomicFixture(t, dir, "a.txt", "old\n", 0o644)
	out, res, err := callAtomic(t, r, map[string]any{
		"dry_run": true,
		"files":   []map[string]any{atomicFileArg(a, "old\n")},
	})
	if err != nil || res.Error != "" {
		t.Fatalf("err=%v res.Error=%q", err, res.Error)
	}
	if got := atomicStatuses(out); len(got) != 1 || got[0] != "would_commit" {
		t.Fatalf("statuses %v", got)
	}
	entry := out["files"].([]any)[0].(map[string]any)
	if entry["sha256"] != atomicSHA("new\n") {
		t.Fatalf("would-be sha: %v", entry)
	}
	if diff, _ := entry["diff"].(string); !strings.Contains(diff, "+new") {
		t.Fatalf("diff: %q", diff)
	}
	if got := readFileString(t, a); got != "old\n" {
		t.Fatalf("dry_run wrote: %q", got)
	}
	assertNoAtomicTemps(t, dir)
}

func TestAtomicEditValidationFailureWritesNothing(t *testing.T) {
	r, err := New()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	dir := t.TempDir()
	a := writeAtomicFixture(t, dir, "a.txt", "old\n", 0o644)
	b := writeAtomicFixture(t, dir, "b.txt", "other\n", 0o644)
	// Second file's hunk does not match: first must stay untouched.
	_, _, err = callAtomic(t, r, map[string]any{"files": []map[string]any{
		atomicFileArg(a, "old\n"),
		atomicFileArg(b, "other\n"),
	}})
	if err == nil || !strings.Contains(err.Error(), "occurs 0") {
		t.Fatalf("err = %v", err)
	}
	if got := readFileString(t, a); got != "old\n" {
		t.Fatalf("a changed on validation failure: %q", got)
	}
	assertNoAtomicTemps(t, dir)
}

func TestAtomicEditHashMismatchReportsCurrentWithoutContent(t *testing.T) {
	r, err := New()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	dir := t.TempDir()
	a := writeAtomicFixture(t, dir, "a.txt", "secret-body old\n", 0o644)
	arg := atomicFileArg(a, "stale content\n",
		map[string]any{"old_string": "secret-body", "new_string": "replacement-body"})
	_, _, err = callAtomic(t, r, map[string]any{"files": []map[string]any{arg}})
	if err == nil {
		t.Fatal("hash mismatch accepted")
	}
	if !strings.Contains(err.Error(), atomicSHA("secret-body old\n")) {
		t.Fatalf("error lacks current hash: %v", err)
	}
	if strings.Contains(err.Error(), "secret-body") || strings.Contains(err.Error(), "replacement-body") {
		t.Fatalf("error leaked content: %v", err)
	}
	if got := readFileString(t, a); got != "secret-body old\n" {
		t.Fatalf("a changed: %q", got)
	}
}

func TestAtomicEditRejections(t *testing.T) {
	r, err := New()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	dir := t.TempDir()
	a := writeAtomicFixture(t, dir, "a.txt", "old\n", 0o644)
	link := filepath.Join(dir, "link.txt")
	if err := os.Symlink(a, link); err != nil {
		t.Fatal(err)
	}
	hard := writeAtomicFixture(t, dir, "hard.txt", "old\n", 0o644)
	if err := os.Link(hard, filepath.Join(dir, "hard2.txt")); err != nil {
		t.Fatal(err)
	}
	bin := writeAtomicFixture(t, dir, "bin.dat", "old\x00new\n", 0o644)
	cases := []struct {
		name string
		args map[string]any
		want string
	}{
		{"symlink", map[string]any{"files": []map[string]any{atomicFileArg(link, "old\n")}}, "symlink"},
		{"hardlink", map[string]any{"files": []map[string]any{atomicFileArg(hard, "old\n")}}, "hard links"},
		{"binary", map[string]any{"files": []map[string]any{atomicFileArg(bin, "old\x00new\n")}}, "binary"},
		{"duplicate", map[string]any{"files": []map[string]any{atomicFileArg(a, "old\n"), atomicFileArg(a, "old\n")}}, "more than once"},
		{"missing file", map[string]any{"files": []map[string]any{atomicFileArg(filepath.Join(dir, "nope.txt"), "old\n")}}, "does not exist"},
		{"directory", map[string]any{"files": []map[string]any{atomicFileArg(dir, "old\n")}}, "not a regular file"},
		{"empty old", map[string]any{"files": []map[string]any{atomicFileArg(a, "old\n",
			map[string]any{"old_string": "", "new_string": "x"})}}, "must not be empty"},
		{"no files", map[string]any{"files": []map[string]any{}}, "between 1 and 32"},
		{"no edits", map[string]any{"files": []map[string]any{
			{"path": a, "expected_sha256": atomicSHA("old\n"), "edits": []map[string]any{}}}}, "at least one edit"},
		{"missing hash", map[string]any{"files": []map[string]any{
			{"path": a, "edits": []map[string]any{{"old_string": "old", "new_string": "new"}}}}}, "expected_sha256 is required"},
	}
	for _, tc := range cases {
		_, _, err := callAtomic(t, r, tc.args)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want substring %q", tc.name, err, tc.want)
		}
	}
	if got := readFileString(t, a); got != "old\n" {
		t.Fatalf("a changed by a rejected call: %q", got)
	}
	assertNoAtomicTemps(t, dir)

	// Same file via a symlinked directory spelling: identity duplicate.
	linkDir := filepath.Join(dir, "linkdir")
	if err := os.Symlink(dir, linkDir); err != nil {
		t.Fatal(err)
	}
	_, _, err = callAtomic(t, r, map[string]any{"files": []map[string]any{
		atomicFileArg(a, "old\n"),
		atomicFileArg(filepath.Join(linkDir, "a.txt"), "old\n"),
	}})
	if err == nil || !strings.Contains(err.Error(), "same file") {
		t.Fatalf("identity duplicate err = %v", err)
	}

	// Setuid rejection where the filesystem keeps the bit.
	suid := writeAtomicFixture(t, dir, "suid.txt", "old\n", 0o644)
	if err := os.Chmod(suid, 0o4755); err == nil {
		if info, _ := os.Stat(suid); info.Mode()&os.ModeSetuid != 0 {
			_, _, err = callAtomic(t, r, map[string]any{"files": []map[string]any{atomicFileArg(suid, "old\n")}})
			if err == nil || !strings.Contains(err.Error(), "setuid") {
				t.Fatalf("setuid err = %v", err)
			}
		}
	}
}

func TestAtomicEditMidCommitFailureRollsBack(t *testing.T) {
	r, err := New()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	dir := t.TempDir()
	a := writeAtomicFixture(t, dir, "a.txt", "old a\n", 0o644)
	b := writeAtomicFixture(t, dir, "b.txt", "old b\n", 0o644)
	origRename := atomicRename
	defer func() { atomicRename = origRename }()
	atomicRename = func(from, to string) error {
		if to == b && strings.Contains(from, "-new-") {
			return errors.New("injected rename failure")
		}
		return origRename(from, to)
	}
	out, res, err := callAtomic(t, r, map[string]any{"files": []map[string]any{
		atomicFileArg(a, "old a\n"),
		atomicFileArg(b, "old b\n"),
	}})
	if err != nil {
		t.Fatalf("commit failure should report in result, got err %v", err)
	}
	if res.Error == "" || !strings.Contains(res.Error, "atomic_across_files: false") {
		t.Fatalf("res.Error = %q", res.Error)
	}
	if got := atomicStatuses(out); strings.Join(got, ",") != "rolled_back,not_attempted" {
		t.Fatalf("statuses %v", got)
	}
	if got := readFileString(t, a); got != "old a\n" {
		t.Fatalf("a not rolled back: %q", got)
	}
	if got := readFileString(t, b); got != "old b\n" {
		t.Fatalf("b changed: %q", got)
	}
	assertNoAtomicTemps(t, dir)
}

func TestAtomicEditReverifyCatchesChangeBeforeRename(t *testing.T) {
	r, err := New()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	dir := t.TempDir()
	a := writeAtomicFixture(t, dir, "a.txt", "old a\n", 0o644)
	b := writeAtomicFixture(t, dir, "b.txt", "old b\n", 0o644)
	origRename := atomicRename
	defer func() { atomicRename = origRename }()
	atomicRename = func(from, to string) error {
		if err := origRename(from, to); err != nil {
			return err
		}
		if to == a {
			// A concurrent writer changes b after validation,
			// before b's rename: re-verification must refuse.
			return os.WriteFile(b, []byte("concurrent b\n"), 0o644)
		}
		return nil
	}
	out, res, err := callAtomic(t, r, map[string]any{"files": []map[string]any{
		atomicFileArg(a, "old a\n"),
		atomicFileArg(b, "old b\n"),
	}})
	if err != nil || res.Error == "" {
		t.Fatalf("err=%v res.Error=%q", err, res.Error)
	}
	if got := atomicStatuses(out); strings.Join(got, ",") != "rolled_back,not_attempted" {
		t.Fatalf("statuses %v", got)
	}
	if got := readFileString(t, a); got != "old a\n" {
		t.Fatalf("a not rolled back: %q", got)
	}
	if got := readFileString(t, b); got != "concurrent b\n" {
		t.Fatalf("concurrent write clobbered: %q", got)
	}
	entry := out["files"].([]any)[1].(map[string]any)
	if msg, _ := entry["error"].(string); !strings.Contains(msg, atomicSHA("concurrent b\n")) {
		t.Fatalf("per-path error lacks current hash: %v", entry)
	}
	assertNoAtomicTemps(t, dir)
}

func TestAtomicEditRollbackFailureKeepsStagedOriginal(t *testing.T) {
	r, err := New()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	dir := t.TempDir()
	a := writeAtomicFixture(t, dir, "a.txt", "old a\n", 0o644)
	b := writeAtomicFixture(t, dir, "b.txt", "old b\n", 0o644)
	origRename := atomicRename
	defer func() { atomicRename = origRename }()
	atomicRename = func(from, to string) error {
		if to == b && strings.Contains(from, "-new-") {
			return errors.New("injected commit failure")
		}
		if to == a && strings.Contains(from, "-orig-") {
			return errors.New("injected rollback failure")
		}
		return origRename(from, to)
	}
	out, res, err := callAtomic(t, r, map[string]any{"files": []map[string]any{
		atomicFileArg(a, "old a\n"),
		atomicFileArg(b, "old b\n"),
	}})
	if err != nil || res.Error == "" {
		t.Fatalf("err=%v res.Error=%q", err, res.Error)
	}
	if got := atomicStatuses(out); strings.Join(got, ",") != "rollback_failed,not_attempted" {
		t.Fatalf("statuses %v", got)
	}
	if got := readFileString(t, a); got != "new a\n" {
		t.Fatalf("a = %q, want edited content left in place", got)
	}
	entry := out["files"].([]any)[0].(map[string]any)
	msg, _ := entry["error"].(string)
	if !strings.Contains(msg, ".atomic-edit-orig-") {
		t.Fatalf("rollback_failed error must name staged original: %v", entry)
	}
	// The staged original survives with the original bytes; clean it up.
	entries, _ := os.ReadDir(dir)
	found := 0
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".atomic-edit-") {
			found++
			if got := readFileString(t, filepath.Join(dir, e.Name())); got != "old a\n" {
				t.Fatalf("staged original = %q", got)
			}
			os.Remove(filepath.Join(dir, e.Name()))
		}
	}
	if found != 1 {
		t.Fatalf("staged temps left = %d, want exactly the kept original", found)
	}
}

func TestAtomicEditDisabledTool(t *testing.T) {
	r, err := New()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if err := r.SetDisabledTools([]string{"atomic_edit"}); err != nil {
		t.Fatal(err)
	}
	for _, tool := range r.Tools() {
		if tool.Name == "atomic_edit" {
			t.Fatal("disabled atomic_edit still advertised")
		}
	}
	_, _, err = callAtomic(t, r, map[string]any{"files": []map[string]any{}})
	if err == nil || !strings.Contains(err.Error(), "disabled") {
		t.Fatalf("disabled call err = %v", err)
	}
}
