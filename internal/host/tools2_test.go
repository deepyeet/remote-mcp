package host

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func callJSON(t *testing.T, r *Runtime, name string, args map[string]any) map[string]any {
	t.Helper()
	raw, err := json.Marshal(args)
	if err != nil {
		t.Fatal(err)
	}
	res, err := r.Call(context.Background(), "test", name, raw)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	var out map[string]any
	if err := json.Unmarshal(res.Data, &out); err != nil {
		t.Fatalf("%s: bad result %q: %v", name, res.Data, err)
	}
	return out
}

func TestTools2CountAndDisabled(t *testing.T) {
	all := Tools()
	optIn := 0
	for _, tool := range all {
		if tool.Name == "code_search" || strings.HasPrefix(tool.Name, "lsp_") {
			optIn++
		}
	}
	if got := len(all); got != 42 || optIn != 5 {
		t.Fatalf("tool count = %d (opt-in = %d), want 42 (5 opt-in)", got, optIn)
	}
	r, err := New()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if err := r.SetDisabledTools([]string{"unit_control", "nope"}); err == nil {
		t.Fatal("unknown disabled tool accepted")
	}
	if err := r.SetDisabledTools([]string{"unit_control", "docker_control"}); err != nil {
		t.Fatal(err)
	}
	// Total minus opt-in features (off by default) minus the two disabled above.
	wantAdvertised := len(all) - optIn - 2
	if got := len(r.Tools()); got != wantAdvertised {
		t.Fatalf("advertised = %d, want %d", got, wantAdvertised)
	}
	raw, _ := json.Marshal(map[string]any{"name": "x.service", "action": "restart"})
	if _, err := r.Call(context.Background(), "test", "unit_control", raw); err == nil ||
		!strings.Contains(err.Error(), "disabled") {
		t.Fatalf("disabled call err = %v", err)
	}
}

func TestFileInfoTreeCopyMkdir(t *testing.T) {
	r, err := New()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	dir := t.TempDir()
	src := filepath.Join(dir, "a.txt")
	if err := os.WriteFile(src, []byte("hello"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(src, filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	out := callJSON(t, r, "file_info", map[string]any{
		"paths": []string{src, filepath.Join(dir, "link"), filepath.Join(dir, "missing")},
	})
	entries := out["entries"].([]any)
	if entries[0].(map[string]any)["size_bytes"].(float64) != 5 {
		t.Fatalf("size: %v", entries[0])
	}
	if entries[1].(map[string]any)["is_symlink"] != true {
		t.Fatalf("symlink: %v", entries[1])
	}
	if entries[2].(map[string]any)["exists"] != false {
		t.Fatalf("missing: %v", entries[2])
	}

	tree := callJSON(t, r, "directory_tree", map[string]any{"path": dir})
	if tree["entry_count"].(float64) != 2 {
		t.Fatalf("tree: %v", tree)
	}

	dst := filepath.Join(dir, "b.txt")
	callJSON(t, r, "copy_path", map[string]any{"from": src, "to": dst})
	if data, _ := os.ReadFile(dst); string(data) != "hello" {
		t.Fatalf("copy content %q", data)
	}
	raw, _ := json.Marshal(map[string]any{"from": src, "to": dst})
	if _, err := r.Call(context.Background(), "test", "copy_path", raw); err == nil {
		t.Fatal("copy overwrote without overwrite=true")
	}

	sub := filepath.Join(dir, "x", "y")
	out = callJSON(t, r, "create_directory", map[string]any{"path": sub, "parents": true})
	if out["created"] != true {
		t.Fatalf("mkdir: %v", out)
	}
	out = callJSON(t, r, "create_directory", map[string]any{"path": sub, "parents": true})
	if out["already_existed"] != true {
		t.Fatalf("mkdir again: %v", out)
	}

	// Recursive copy refuses symlinks in the tree.
	raw, _ = json.Marshal(map[string]any{
		"from": dir, "to": filepath.Join(t.TempDir(), "copy"), "recursive": true,
	})
	res, err := r.Call(context.Background(), "test", "copy_path", raw)
	if err != nil {
		t.Fatal(err)
	}
	var partial map[string]any
	json.Unmarshal(res.Data, &partial)
	if partial["partial"] != true {
		t.Fatalf("recursive copy with symlink: %v", partial)
	}
}

func TestGitLogShowBlame(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("no git")
	}
	r, err := New()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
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
	os.WriteFile(filepath.Join(dir, "f.txt"), []byte("one\ntwo\n"), 0o644)
	run("add", ".")
	run("commit", "-qm", "first subject")

	out := callJSON(t, r, "git_log", map[string]any{"path": dir})
	commits := out["commits"].([]any)
	if len(commits) != 1 || commits[0].(map[string]any)["subject"] != "first subject" {
		t.Fatalf("log: %v", out)
	}
	out = callJSON(t, r, "git_show", map[string]any{"path": dir, "ref": "HEAD"})
	if !strings.Contains(out["diff"].(string), "+one") {
		t.Fatalf("show diff: %v", out["diff"])
	}
	out = callJSON(t, r, "git_blame", map[string]any{"path": dir, "file": "f.txt"})
	lines := out["lines"].([]any)
	if len(lines) != 2 || lines[0].(map[string]any)["content"] != "one" {
		t.Fatalf("blame: %v", out)
	}
	raw, _ := json.Marshal(map[string]any{"path": dir, "ref": "--upload-pack=touch"})
	if _, err := r.Call(context.Background(), "test", "git_show", raw); err == nil {
		t.Fatal("option-injection ref accepted")
	}
}

func TestWaitForPortAndFile(t *testing.T) {
	r, err := New()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	out := callJSON(t, r, "wait_for", map[string]any{"port": port, "timeout_ms": 5000})
	if out["matched"] != true {
		t.Fatalf("port wait: %v", out)
	}
	out = callJSON(t, r, "wait_for", map[string]any{"port": 1, "timeout_ms": 300})
	if out["matched"] != false {
		t.Fatalf("closed port wait: %v", out)
	}

	path := filepath.Join(t.TempDir(), "log.txt")
	os.WriteFile(path, []byte("boot\nready now\n"), 0o644)
	out = callJSON(t, r, "wait_for", map[string]any{
		"path": path, "file_pattern": "ready", "timeout_ms": 5000,
	})
	if out["matched"] != true {
		t.Fatalf("file wait: %v", out)
	}
	go func() {
		time.Sleep(300 * time.Millisecond)
		f, _ := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o644)
		f.WriteString("later marker\n")
		f.Close()
	}()
	out = callJSON(t, r, "wait_for", map[string]any{
		"path": path, "file_pattern": "later marker", "timeout_ms": 5000,
	})
	if out["matched"] != true {
		t.Fatalf("append wait: %v", out)
	}
}

func TestValidationRejects(t *testing.T) {
	r, err := New()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	bad := []struct {
		name string
		args map[string]any
	}{
		{"unit_control", map[string]any{"name": "../etc.service", "action": "restart"}},
		{"unit_control", map[string]any{"name": "x.service", "action": "mask"}},
		{"docker_control", map[string]any{"container": "x", "action": "rm"}},
		{"docker_inspect", map[string]any{"container": "-v"}},
		{"journal_search", map[string]any{"priority": "9"}},
		{"journal_search", map[string]any{"pattern": "("}},
		{"wait_for", map[string]any{"port": 80, "unit": "x.service"}},
		{"git_log", map[string]any{"ref": "-n1"}},
	}
	for _, b := range bad {
		raw, _ := json.Marshal(b.args)
		if _, err := r.Call(context.Background(), "test", b.name, raw); err == nil {
			t.Errorf("%s %v accepted", b.name, b.args)
		}
	}
}

func TestEnvKeysOnly(t *testing.T) {
	keys := envKeys([]string{"SECRET=hunter2", "PATH=/bin", "NOEQUALS"})
	if len(keys) != 2 || keys[0] != "PATH" || keys[1] != "SECRET" {
		t.Fatalf("envKeys = %v", keys)
	}
}

func TestCopyRefusesDstSymlinkAndProtectedUnits(t *testing.T) {
	r, err := New()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	dir := t.TempDir()
	src := filepath.Join(dir, "src.txt")
	victim := filepath.Join(dir, "victim.txt")
	os.WriteFile(src, []byte("new"), 0o644)
	os.WriteFile(victim, []byte("original"), 0o644)
	link := filepath.Join(dir, "link.txt")
	os.Symlink(victim, link)
	raw, _ := json.Marshal(map[string]any{"from": src, "to": link, "overwrite": true})
	if _, err := r.Call(context.Background(), "test", "copy_path", raw); err == nil {
		t.Fatal("copy followed dst symlink")
	}
	if data, _ := os.ReadFile(victim); string(data) != "original" {
		t.Fatalf("victim modified: %q", data)
	}
	for _, unit := range []string{"user@1000.service", "default.target", "dbus.service", "dbus", "app.slice", "user.slice"} {
		raw, _ := json.Marshal(map[string]any{"name": unit, "action": "stop"})
		if _, err := r.Call(context.Background(), "test", "unit_control", raw); err == nil {
			t.Errorf("protected unit %s stop accepted", unit)
		}
	}
}

func TestWaitForFIFODoesNotHang(t *testing.T) {
	r, err := New()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	fifo := filepath.Join(t.TempDir(), "pipe")
	if err := exec.Command("mkfifo", fifo).Run(); err != nil {
		t.Skip("no mkfifo")
	}
	done := make(chan map[string]any, 1)
	go func() {
		done <- callJSON(t, r, "wait_for", map[string]any{
			"path": fifo, "file_pattern": "x", "timeout_ms": 500,
		})
	}()
	select {
	case out := <-done:
		if out["matched"] != false {
			t.Fatalf("fifo wait: %v", out)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("wait_for hung on FIFO")
	}
}

func TestRecursiveCopyPreservesPreexistingDirModes(t *testing.T) {
	r, err := New()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	src := t.TempDir()
	os.MkdirAll(filepath.Join(src, "sub"), 0o750)
	os.WriteFile(filepath.Join(src, "sub", "f.txt"), []byte("x"), 0o644)
	dst := filepath.Join(t.TempDir(), "dst")
	os.MkdirAll(filepath.Join(dst, "sub"), 0o711)
	os.Chmod(dst, 0o711)
	os.Chmod(filepath.Join(dst, "sub"), 0o700)
	// overwrite=false: f.txt does not exist yet so copy succeeds;
	// pre-existing dir modes must not be rewritten either way.
	callJSON(t, r, "copy_path", map[string]any{"from": src, "to": dst, "recursive": true})
	for path, want := range map[string]os.FileMode{dst: 0o711, filepath.Join(dst, "sub"): 0o700} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != want {
			t.Errorf("%s mode = %04o, want %04o (pre-existing dir rewritten)", path, info.Mode().Perm(), want)
		}
	}
}
