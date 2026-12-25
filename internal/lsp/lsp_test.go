package lsp

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func initTempGitRepo(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	// Resolve symlinks on TempDir itself (macOS /var -> /private/var).
	if resolved, err := filepath.EvalSymlinks(dir); err == nil {
		dir = resolved
	}
	runGitTest(t, dir, "init", "-q")
	runGitTest(t, dir, "config", "user.email", "test@example.com")
	runGitTest(t, dir, "config", "user.name", "Test")
	for rel, content := range files {
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	runGitTest(t, dir, "add", ".")
	runGitTest(t, dir, "commit", "-q", "-m", "init")
	return dir
}

func runGitTest(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

func newFakeManager(t *testing.T, roots []string, mode string, extraEnv []string) *Manager {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	m := NewManager(Config{
		Roots:   roots,
		Servers: map[string]string{"go": exe, "python": exe, "typescript": exe},
	})
	m.forceWatchdog = true
	m.testArgs = func(string) []string { return []string{} }
	m.testEnv = func(string) []string {
		return append([]string{"FAKE_LSP=" + mode}, extraEnv...)
	}
	t.Cleanup(func() { m.Close() })
	return m
}

func readPIDs(t *testing.T, path string) []int {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read pidfile %s: %v", path, err)
	}
	var out []int
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if line == "" {
			continue
		}
		n, err := strconv.Atoi(strings.TrimSpace(line))
		if err != nil {
			t.Fatalf("parse pid %q: %v", line, err)
		}
		out = append(out, n)
	}
	return out
}

func TestConfigValidationAndEmptyRoots(t *testing.T) {
	root := initTempGitRepo(t, map[string]string{"main.go": "package main\n"})

	// Empty roots = disabled (no config error, every start refused).
	mEmpty := NewManager(Config{})
	defer mEmpty.Close()
	st := mEmpty.Status(context.Background())
	if st.Enabled || st.ConfigError != "" {
		t.Fatalf("empty roots status: enabled=%v cfgErr=%q", st.Enabled, st.ConfigError)
	}
	if _, err := mEmpty.Diagnostics(context.Background(), root, "go", DiagQuery{}); err == nil {
		t.Fatal("expected error with empty roots")
	}

	home := userHome()
	badConfigs := []struct {
		name string
		cfg  Config
	}{
		{"relative root", Config{Roots: []string{"relative/path"}}},
		{"missing root", Config{Roots: []string{filepath.Join(t.TempDir(), "does-not-exist")}}},
		{"filesystem root", Config{Roots: []string{"/"}}},
		{"home dir", Config{Roots: []string{home}}},
		{"unknown server lang", Config{Roots: []string{root}, Servers: map[string]string{"rust": "/usr/bin/rust-analyzer"}}},
		{"relative server path", Config{Roots: []string{root}, Servers: map[string]string{"go": "bin/gopls"}}},
		{"max_instances low", Config{Roots: []string{root}, MaxInst: -1}},
		{"max_instances high", Config{Roots: []string{root}, MaxInst: 5}},
		{"idle too low", Config{Roots: []string{root}, Idle: 30 * time.Second}},
		{"idle too high", Config{Roots: []string{root}, Idle: 4000 * time.Second}},
		{"rss too low", Config{Roots: []string{root}, MaxRSSMB: 128}},
		{"rss too high", Config{Roots: []string{root}, MaxRSSMB: 8192}},
	}
	for _, tc := range badConfigs {
		t.Run(tc.name, func(t *testing.T) {
			m := NewManager(tc.cfg)
			defer m.Close()
			st := m.Status(context.Background())
			if st.Enabled || st.ConfigError == "" {
				t.Fatalf("expected config error for %s, got enabled=%v err=%q", tc.name, st.Enabled, st.ConfigError)
			}
			if _, err := m.Diagnostics(context.Background(), root, "go", DiagQuery{}); err == nil {
				t.Fatalf("expected operation error for %s", tc.name)
			}
		})
	}
}

func TestMissingBinaryStatusAndInstallCommand(t *testing.T) {
	root := initTempGitRepo(t, map[string]string{"main.go": "package main\n"})
	missing := filepath.Join(t.TempDir(), "no-such-gopls")
	m := NewManager(Config{
		Roots:   []string{root},
		Servers: map[string]string{"go": missing},
	})
	defer m.Close()

	st := m.Status(context.Background())
	if !st.Enabled || st.ConfigError != "" {
		t.Fatalf("missing binary must NOT be a config error: %+v", st)
	}
	var goSt *LanguageStatus
	for i := range st.Languages {
		if st.Languages[i].Language == "go" {
			goSt = &st.Languages[i]
		}
	}
	if goSt == nil || goSt.Present || goSt.Usable || !strings.Contains(goSt.InstallCommand, "gopls@v0.25.0") {
		t.Fatalf("unexpected go language status: %+v", goSt)
	}

	_, err := m.Diagnostics(context.Background(), root, "go", DiagQuery{})
	if err == nil || !strings.Contains(err.Error(), "gopls@v0.25.0") {
		t.Fatalf("expected error naming install command, got: %v", err)
	}
}

func TestSymlinkedRootEscapeAndSiblingPrefix(t *testing.T) {
	base := t.TempDir()
	if resolved, err := filepath.EvalSymlinks(base); err == nil {
		base = resolved
	}
	allowed := filepath.Join(base, "repos")
	sibling := filepath.Join(base, "repos-evil")
	outside := filepath.Join(base, "outside")
	for _, d := range []string{allowed, sibling, outside} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// Make sibling and outside real git repos.
	for _, d := range []string{sibling, outside} {
		runGitTest(t, d, "init", "-q")
		runGitTest(t, d, "config", "user.email", "t@e.com")
		runGitTest(t, d, "config", "user.name", "T")
		if err := os.WriteFile(filepath.Join(d, "main.go"), []byte("package main\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		runGitTest(t, d, "add", ".")
		runGitTest(t, d, "commit", "-q", "-m", "init")
	}

	// Symlink inside allowed root pointing to outside.
	escapeLink := filepath.Join(allowed, "escape")
	if err := os.Symlink(outside, escapeLink); err != nil {
		t.Fatal(err)
	}

	m := newFakeManager(t, []string{allowed}, "normal", nil)

	if _, err := m.Diagnostics(context.Background(), sibling, "go", DiagQuery{}); err == nil {
		t.Fatal("sibling-prefix root /repos-evil was accepted against /repos")
	}
	if _, err := m.Diagnostics(context.Background(), escapeLink, "go", DiagQuery{}); err == nil {
		t.Fatal("symlinked root escaping allowed_roots was accepted")
	}
	if _, err := m.Diagnostics(context.Background(), filepath.Join(allowed, "..", "outside"), "go", DiagQuery{}); err == nil {
		t.Fatal(".. traversal escaping allowed_roots was accepted")
	}
	if st := m.Status(context.Background()); len(st.Instances) != 0 {
		t.Fatalf("refused roots must never start instances: %+v", st.Instances)
	}
}

func TestUnsafeBinaryPermissionsRefused(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission bits not enforced on Windows")
	}
	root := initTempGitRepo(t, map[string]string{"main.go": "package main\n"})
	dir := t.TempDir()
	writable := filepath.Join(dir, "bad-gopls")
	if err := os.WriteFile(writable, []byte("#!/bin/sh\nexit 0\n"), 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(writable, 0o777); err != nil {
		t.Fatal(err)
	}

	m := NewManager(Config{
		Roots:   []string{root},
		Servers: map[string]string{"go": writable},
	})
	defer m.Close()

	st := m.Status(context.Background())
	if !st.Languages[0].Present || st.Languages[0].Usable || !strings.Contains(st.Languages[0].Problem, "writable") {
		t.Fatalf("expected writable binary problem, got %+v", st.Languages[0])
	}
	if _, err := m.Diagnostics(context.Background(), root, "go", DiagQuery{}); err == nil || !strings.Contains(err.Error(), "writable") {
		t.Fatalf("expected refusal on writable binary, got %v", err)
	}
}

func TestChildEnvContainsNoParentSecrets(t *testing.T) {
	t.Setenv("PARENT_SECRET_TOKEN", "TOP_SECRET_XYZ_999")
	root := initTempGitRepo(t, map[string]string{"main.go": "package main\nfunc foo() {}\n"})
	m := newFakeManager(t, []string{root}, "dump_env", nil)

	res, err := m.Navigate(context.Background(), root, NavQuery{
		Action: ActionHover,
		Path:   "main.go",
		Line:   2,
		Symbol: "foo",
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(res.Hover, "PARENT_SECRET_TOKEN") || strings.Contains(res.Hover, "TOP_SECRET_XYZ_999") {
		t.Fatalf("parent secret leaked into child env:\n%s", res.Hover)
	}
	for _, want := range []string{"HOME=", "USER=", "LANG=", "PATH=", "GOPROXY=off", "GOSUMDB=off", "GOTOOLCHAIN=local", "GOPACKAGESDRIVER=off", "GOENV=off", "GOFLAGS=-mod=readonly", "CGO_ENABLED=0", "GOMEMLIMIT="} {
		if !strings.Contains(res.Hover, want) {
			t.Errorf("expected %q in child env, got:\n%s", want, res.Hover)
		}
	}
}

func TestSlowStartTimeout(t *testing.T) {
	root := initTempGitRepo(t, map[string]string{"main.go": "package main\nfunc foo() {}\n"})
	m := newFakeManager(t, []string{root}, "slow_start", nil)
	m.startTimeout = 150 * time.Millisecond

	_, err := m.Navigate(context.Background(), root, NavQuery{
		Action: ActionHover, Path: "main.go", Line: 2, Symbol: "foo",
	})
	if err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("expected start timeout error, got %v", err)
	}
}

func TestHangRequestTimeout(t *testing.T) {
	root := initTempGitRepo(t, map[string]string{"main.go": "package main\nfunc foo() {}\n"})
	m := newFakeManager(t, []string{root}, "hang", nil)
	m.reqTimeout = 150 * time.Millisecond

	_, err := m.Navigate(context.Background(), root, NavQuery{
		Action: ActionHover, Path: "main.go", Line: 2, Symbol: "foo",
	})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded on hung request, got %v", err)
	}
}

func TestCrashMidRequestAndCrashLoop(t *testing.T) {
	root := initTempGitRepo(t, map[string]string{"main.go": "package main\nfunc foo() {}\n"})
	pidFile := filepath.Join(t.TempDir(), "pids.txt")
	m := newFakeManager(t, []string{root}, "crash_loop", []string{"FAKE_LSP_PIDFILE=" + pidFile})

	// Initial start + 3 restarts = 4 spawns, all crashing mid-request.
	for i := 0; i < 4; i++ {
		_, err := m.Navigate(context.Background(), root, NavQuery{
			Action: ActionHover, Path: "main.go", Line: 2, Symbol: "foo",
		})
		if err == nil {
			t.Fatalf("call %d unexpectedly succeeded", i)
		}
		// Give onEOF a moment to transition state before next call.
		time.Sleep(30 * time.Millisecond)
	}

	pidsBefore := len(readPIDs(t, pidFile))
	if pidsBefore != 4 {
		t.Fatalf("expected 4 spawns (1 initial + 3 restarts), got %d", pidsBefore)
	}

	st := m.Status(context.Background())
	if len(st.Instances) != 1 || st.Instances[0].State != StateFailed || st.Instances[0].Restarts != 3 {
		t.Fatalf("expected failed state with 3 restarts, got %+v", st.Instances)
	}

	// 5th call must fail immediately without spawning again.
	_, err := m.Navigate(context.Background(), root, NavQuery{
		Action: ActionHover, Path: "main.go", Line: 2, Symbol: "foo",
	})
	if err == nil || !strings.Contains(err.Error(), "crash loop") {
		t.Fatalf("expected crash loop failure, got %v", err)
	}
	if pidsAfter := len(readPIDs(t, pidFile)); pidsAfter != 4 {
		t.Fatalf("failed instance must not respawn: before=%d after=%d", pidsBefore, pidsAfter)
	}
}

func TestOversizedAndMalformedFramesEndOnlyThatInstance(t *testing.T) {
	for _, mode := range []string{"oversized_frame", "malformed_frame"} {
		t.Run(mode, func(t *testing.T) {
			rootA := initTempGitRepo(t, map[string]string{"main.go": "package main\nfunc foo() {}\n"})
			rootB := initTempGitRepo(t, map[string]string{"main.py": "def bar(): pass\n"})

			exe, _ := os.Executable()
			m := NewManager(Config{
				Roots:   []string{rootA, rootB},
				Servers: map[string]string{"go": exe, "python": exe},
			})
			m.forceWatchdog = true
			m.testArgs = func(string) []string { return []string{} }
			m.testEnv = func(lang string) []string {
				if lang == "go" {
					return []string{"FAKE_LSP=" + mode}
				}
				return []string{"FAKE_LSP=normal"}
			}
			defer m.Close()

			// Healthy python instance starts first.
			if _, err := m.Navigate(context.Background(), rootB, NavQuery{
				Action: ActionHover, Path: "main.py", Line: 1, Symbol: "bar",
			}); err != nil {
				t.Fatalf("python healthy nav failed: %v", err)
			}

			// Bad go instance emits oversized/malformed frame.
			_, err := m.Navigate(context.Background(), rootA, NavQuery{
				Action: ActionHover, Path: "main.go", Line: 2, Symbol: "foo",
			})
			if err == nil {
				t.Fatalf("expected error on %s", mode)
			}

			// Python instance must still be alive and responsive!
			if _, err := m.Navigate(context.Background(), rootB, NavQuery{
				Action: ActionHover, Path: "main.py", Line: 1, Symbol: "bar",
			}); err != nil {
				t.Fatalf("other instance broken after %s: %v", mode, err)
			}
		})
	}
}

func TestUnsupportedServerCapabilities(t *testing.T) {
	for _, mode := range []string{"unsupported_no_diag", "unsupported_no_rename"} {
		t.Run(mode, func(t *testing.T) {
			root := initTempGitRepo(t, map[string]string{"main.go": "package main\nfunc foo() {}\n"})
			m := newFakeManager(t, []string{root}, mode, nil)
			_, err := m.Navigate(context.Background(), root, NavQuery{
				Action: ActionHover, Path: "main.go", Line: 2, Symbol: "foo",
			})
			if err == nil {
				t.Fatal("expected unsupported error")
			}
			st := m.Status(context.Background())
			if len(st.Instances) != 1 || st.Instances[0].State != StateUnsupported || st.Instances[0].Reason == "" {
				t.Fatalf("expected StateUnsupported with reason, got %+v", st.Instances)
			}
		})
	}
}

func TestApplyEditRequestRefused(t *testing.T) {
	root := initTempGitRepo(t, map[string]string{"main.go": "package main\nfunc foo() {}\n"})
	m := newFakeManager(t, []string{root}, "apply_edit", nil)

	res, err := m.Navigate(context.Background(), root, NavQuery{
		Action: ActionHover, Path: "main.go", Line: 2, Symbol: "foo",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(res.Hover, "error:") {
		t.Fatalf("workspace/applyEdit must be refused with RPC error, server observed: %q", res.Hover)
	}
}

func TestTwoCallersOneStart(t *testing.T) {
	root := initTempGitRepo(t, map[string]string{"main.go": "package main\nfunc foo() {}\n"})
	pidFile := filepath.Join(t.TempDir(), "pids.txt")
	m := newFakeManager(t, []string{root}, "slow_ready", []string{"FAKE_LSP_PIDFILE=" + pidFile})

	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_, errs[idx] = m.Navigate(context.Background(), root, NavQuery{
				Action: ActionHover, Path: "main.go", Line: 2, Symbol: "foo",
			})
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("caller %d failed: %v", i, err)
		}
	}
	if pids := readPIDs(t, pidFile); len(pids) != 1 {
		t.Fatalf("expected exactly 1 server start for 2 concurrent callers, got %d (%v)", len(pids), pids)
	}
}

func TestIdleStopAndNoRestartCountOnCleanStop(t *testing.T) {
	root := initTempGitRepo(t, map[string]string{"main.go": "package main\nfunc foo() {}\n"})
	pidFile := filepath.Join(t.TempDir(), "pids.txt")
	m := newFakeManager(t, []string{root}, "normal", []string{"FAKE_LSP_PIDFILE=" + pidFile})
	m.idle = 120 * time.Millisecond
	m.idleTick = 30 * time.Millisecond

	if _, err := m.Navigate(context.Background(), root, NavQuery{
		Action: ActionHover, Path: "main.go", Line: 2, Symbol: "foo",
	}); err != nil {
		t.Fatal(err)
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		st := m.Status(context.Background())
		if len(st.Instances) == 1 && st.Instances[0].State == StateStopped {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	st := m.Status(context.Background())
	if len(st.Instances) != 1 || st.Instances[0].State != StateStopped {
		t.Fatalf("expected idle-stopped instance, got %+v", st.Instances)
	}

	// Next call starts cleanly without counting as a crash restart.
	if _, err := m.Navigate(context.Background(), root, NavQuery{
		Action: ActionHover, Path: "main.go", Line: 2, Symbol: "foo",
	}); err != nil {
		t.Fatal(err)
	}
	st = m.Status(context.Background())
	if st.Instances[0].State != StateReady || st.Instances[0].Restarts != 0 {
		t.Fatalf("idle stop must not increment Restarts: %+v", st.Instances[0])
	}
}

func TestLRUEvictionAndAllBusyError(t *testing.T) {
	rootA := initTempGitRepo(t, map[string]string{"a.go": "package a\nfunc fa() {}\n"})
	rootB := initTempGitRepo(t, map[string]string{"b.go": "package b\nfunc fb() {}\n"})
	rootC := initTempGitRepo(t, map[string]string{"c.go": "package c\nfunc fc() {}\n"})

	m := newFakeManager(t, []string{rootA, rootB, rootC}, "slow_nav", nil)
	m.maxInst = 2

	// Start A, then B, then touch A -> B is LRU.
	if _, err := m.Navigate(context.Background(), rootA, NavQuery{Action: ActionHover, Path: "a.go", Line: 2, Symbol: "fa"}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(10 * time.Millisecond)
	if _, err := m.Navigate(context.Background(), rootB, NavQuery{Action: ActionHover, Path: "b.go", Line: 2, Symbol: "fb"}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(10 * time.Millisecond)
	if _, err := m.Navigate(context.Background(), rootA, NavQuery{Action: ActionHover, Path: "a.go", Line: 2, Symbol: "fa"}); err != nil {
		t.Fatal(err)
	}

	// Start C -> B must be evicted, A and C remain ready.
	if _, err := m.Navigate(context.Background(), rootC, NavQuery{Action: ActionHover, Path: "c.go", Line: 2, Symbol: "fc"}); err != nil {
		t.Fatal(err)
	}
	st := m.Status(context.Background())
	states := map[string]string{}
	for _, is := range st.Instances {
		states[is.Root] = is.State
	}
	if states[rootA] != StateReady || states[rootC] != StateReady || states[rootB] != StateStopped {
		t.Fatalf("unexpected LRU eviction states: %+v", states)
	}

	// Now hold both A and C busy simultaneously and request B -> must return all-busy error!
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = m.Navigate(context.Background(), rootA, NavQuery{Action: ActionHover, Path: "a.go", Line: 2, Symbol: "fa"})
	}()
	go func() {
		defer wg.Done()
		_, _ = m.Navigate(context.Background(), rootC, NavQuery{Action: ActionHover, Path: "c.go", Line: 2, Symbol: "fc"})
	}()
	time.Sleep(80 * time.Millisecond)
	_, err := m.Navigate(context.Background(), rootB, NavQuery{Action: ActionHover, Path: "b.go", Line: 2, Symbol: "fb"})
	wg.Wait()
	if err == nil || !strings.Contains(err.Error(), "busy") {
		t.Fatalf("expected all-busy error, got %v", err)
	}
}

func TestWatchdogKillsOverMemoryCap(t *testing.T) {
	if !watchdogSupported {
		t.Skip("watchdog not supported on this platform")
	}
	root := initTempGitRepo(t, map[string]string{"main.go": "package main\nfunc foo() {}\n"})
	m := newFakeManager(t, []string{root}, "balloon_rss", nil)
	m.forceWatchdog = true
	m.watchdogInterval = 40 * time.Millisecond
	// 24 MiB cap; balloon_rss touches 128 MiB.
	m.maxRSSBytesHook = 24 << 20

	if _, err := m.Navigate(context.Background(), root, NavQuery{
		Action: ActionHover, Path: "main.go", Line: 2, Symbol: "foo",
	}); err != nil {
		t.Fatal(err)
	}

	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		st := m.Status(context.Background())
		if len(st.Instances) == 1 && st.Instances[0].State == StateStopped && strings.Contains(st.Instances[0].Reason, "memory limit") {
			if st.Instances[0].MemoryLimit != LimitWatchdog {
				t.Fatalf("expected watchdog memory_limit, got %q", st.Instances[0].MemoryLimit)
			}
			return
		}
		time.Sleep(40 * time.Millisecond)
	}
	t.Fatalf("watchdog did not kill ballooning instance: %+v", m.Status(context.Background()).Instances)
}

func TestShellEditSeenOnNextQuery(t *testing.T) {
	root := initTempGitRepo(t, map[string]string{
		"main.go": "package main\nfunc alpha() {}\n",
	})
	m := newFakeManager(t, []string{root}, "normal", nil)

	res1, err := m.Navigate(context.Background(), root, NavQuery{
		Action: ActionHover, Path: "main.go", Line: 2, Symbol: "alpha",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res1.Hover, "v=1") || !strings.Contains(res1.Hover, "ident=alpha") {
		t.Fatalf("unexpected initial hover: %q", res1.Hover)
	}

	// Simulate an out-of-band shell edit to main.go.
	time.Sleep(15 * time.Millisecond)
	if err := os.WriteFile(filepath.Join(root, "main.go"), []byte("package main\nfunc beta() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	res2, err := m.Navigate(context.Background(), root, NavQuery{
		Action: ActionHover, Path: "main.go", Line: 2, Symbol: "beta",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res2.Hover, "v=2") || !strings.Contains(res2.Hover, "ident=beta") {
		t.Fatalf("shell edit was not synced (expected v=2, ident=beta), got: %q", res2.Hover)
	}
}

func TestUTF16AndUTF8UnicodePositionsAndRename(t *testing.T) {
	content := "package main\nvar s = \"😀中\" + oldName\n"
	for _, tc := range []struct {
		mode string
		enc  string
	}{
		{"normal", "utf-16"},
		{"utf8_unicode", "utf-8"},
	} {
		t.Run(tc.enc, func(t *testing.T) {
			root := initTempGitRepo(t, map[string]string{
				"main.go":  content,
				"other.go": "// note: oldName and oldNameSuffix\n",
			})
			m := newFakeManager(t, []string{root}, tc.mode, nil)

			// Line 2: `var s = "😀中" + oldName`
			// 1-based character column of oldName:
			// `var s = "` (9) + `😀` (1) + `中` (1) + `" + ` (4) = 15 -> col 16!
			def, err := m.Navigate(context.Background(), root, NavQuery{
				Action: ActionDefinition, Path: "main.go", Line: 2, Symbol: "oldName",
			})
			if err != nil {
				t.Fatal(err)
			}
			if len(def.Locations) != 1 || def.Locations[0].Line != 2 || def.Locations[0].Column != 16 {
				t.Fatalf("bad definition column for %s: %+v", tc.enc, def.Locations)
			}

			edits, matches, err := m.Rename(context.Background(), root, RenameQuery{
				Path: "main.go", Line: 2, Symbol: "oldName", NewName: "newName",
			})
			if err != nil {
				t.Fatal(err)
			}
			if len(edits) != 1 || edits[0].Replacements != 1 {
				t.Fatalf("unexpected edits: %+v", edits)
			}
			wantAfter := "package main\nvar s = \"😀中\" + newName\n"
			if string(edits[0].After) != wantAfter {
				t.Fatalf("after = %q want %q", string(edits[0].After), wantAfter)
			}
			// Rename must write NOTHING to disk.
			onDisk, err := os.ReadFile(filepath.Join(root, "main.go"))
			if err != nil || string(onDisk) != content {
				t.Fatalf("Rename modified disk! got %q", string(onDisk))
			}
			// unrenamed_matches finds whole-word oldName in other.go (not oldNameSuffix).
			if len(matches) != 1 || matches[0].Path != "other.go" || matches[0].Line != 1 || matches[0].Count != 1 {
				t.Fatalf("unexpected unrenamed_matches: %+v", matches)
			}
		})
	}
}

func TestRenameRefusalsAndRetryOnFileChange(t *testing.T) {
	outsideDir := t.TempDir()
	outsideFile := filepath.Join(outsideDir, "outside.go")
	if err := os.WriteFile(outsideFile, []byte("package outside\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		mode    string
		wantSub string
	}{
		{"rename_resource_op", "resource operation"},
		{"rename_outside_root", "outside"},
		{"rename_overlapping", "overlapping"},
		{"rename_version_mismatch", "mismatched document version"},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			root := initTempGitRepo(t, map[string]string{
				"main.go": "package main\nfunc alpha() {}\n",
			})
			m := newFakeManager(t, []string{root}, tc.mode, []string{"FAKE_LSP_OUTSIDE_FILE=" + outsideFile})
			_, _, err := m.Rename(context.Background(), root, RenameQuery{
				Path: "main.go", Line: 2, Symbol: "alpha", NewName: "beta",
			})
			if err == nil || !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("%s: expected error containing %q, got %v", tc.mode, tc.wantSub, err)
			}
		})
	}

	t.Run("mutate_once_retries_and_succeeds", func(t *testing.T) {
		root := initTempGitRepo(t, map[string]string{
			"main.go": "package main\nfunc alpha() {}\n",
		})
		m := newFakeManager(t, []string{root}, "mutate_rename_once", nil)
		edits, _, err := m.Rename(context.Background(), root, RenameQuery{
			Path: "main.go", Line: 2, Symbol: "alpha", NewName: "beta",
		})
		if err != nil {
			t.Fatalf("expected retry to succeed, got %v", err)
		}
		if len(edits) != 1 || !strings.Contains(string(edits[0].After), "concurrent edit 1") || !strings.Contains(string(edits[0].After), "func beta()") {
			t.Fatalf("unexpected retried rename content: %q", string(edits[0].After))
		}
	})

	t.Run("mutate_always_errors_after_one_retry", func(t *testing.T) {
		root := initTempGitRepo(t, map[string]string{
			"main.go": "package main\nfunc alpha() {}\n",
		})
		m := newFakeManager(t, []string{root}, "mutate_rename_always", nil)
		_, _, err := m.Rename(context.Background(), root, RenameQuery{
			Path: "main.go", Line: 2, Symbol: "alpha", NewName: "beta",
		})
		if err == nil || !strings.Contains(err.Error(), "changed on disk") {
			t.Fatalf("expected drift error after retry, got %v", err)
		}
	})
}

func TestDiagnosticsBaselineDirtyFirstAndLimits(t *testing.T) {
	root := initTempGitRepo(t, map[string]string{
		"a_clean.go": "package p\n// ERR: existing clean error\n// WARN: existing warning\n",
		"z_dirty.go": "package p\n// ERR: existing dirty error\n",
	})
	// Dirty z_dirty.go (alphabetically after a_clean.go, so dirty-first must put it first).
	if err := os.WriteFile(filepath.Join(root, "z_dirty.go"), []byte("package p\n// ERR: existing dirty error\n// extra comment\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	m := newFakeManager(t, []string{root}, "normal", nil)

	// 1. First unfiltered check sets baseline.
	r1, err := m.Diagnostics(context.Background(), root, "go", DiagQuery{})
	if err != nil {
		t.Fatal(err)
	}
	if !r1.Complete || !r1.Baseline || r1.FilesChecked != 2 || r1.FilesTotal != 2 {
		t.Fatalf("unexpected r1: %+v", r1)
	}
	if r1.Totals.Errors != 2 || r1.Totals.Warnings != 1 || r1.Totals.New != 0 {
		t.Fatalf("unexpected r1 totals: %+v", r1.Totals)
	}
	if len(r1.Diagnostics) != 2 || !strings.HasSuffix(r1.Diagnostics[0].Path, "z_dirty.go") {
		t.Fatalf("expected dirty file z_dirty.go first, got %+v", r1.Diagnostics)
	}

	// 2. Introduce a new error in a_clean.go and shift the existing one down a line.
	time.Sleep(15 * time.Millisecond)
	if err := os.WriteFile(filepath.Join(root, "a_clean.go"), []byte("package p\n\n// ERR: existing clean error\n// ERR: brand new error\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Filtered check compares against baseline WITHOUT replacing it!
	rFilt, err := m.Diagnostics(context.Background(), root, "go", DiagQuery{Paths: []string{"a_clean.go"}})
	if err != nil {
		t.Fatal(err)
	}
	if rFilt.Baseline || rFilt.Totals.New != 1 {
		t.Fatalf("filtered check should flag 1 new error and not set baseline: %+v", rFilt)
	}

	// Unfiltered check STILL sees brand new error as new (filtered didn't overwrite baseline).
	r2, err := m.Diagnostics(context.Background(), root, "go", DiagQuery{})
	if err != nil {
		t.Fatal(err)
	}
	if r2.Baseline || r2.Totals.New != 1 {
		t.Fatalf("expected 1 new error vs original baseline, got %+v", r2)
	}
	newCount := 0
	for _, d := range r2.Diagnostics {
		if d.New {
			newCount++
			if !strings.Contains(d.Message, "brand new error") {
				t.Fatalf("wrong diagnostic marked new: %+v", d)
			}
		}
	}
	if newCount != 1 {
		t.Fatalf("expected exactly 1 diagnostic marked new, got %d", newCount)
	}

	// 3. Subsequent unfiltered check with no changes -> 0 new.
	r3, err := m.Diagnostics(context.Background(), root, "go", DiagQuery{})
	if err != nil {
		t.Fatal(err)
	}
	if r3.Totals.New != 0 {
		t.Fatalf("expected 0 new on unchanged recheck, got %+v", r3.Totals)
	}

	// 4. Limit test: maxFiles cap => Complete: false.
	m.diagMaxFiles = 1
	rCap, err := m.Diagnostics(context.Background(), root, "go", DiagQuery{})
	if err != nil {
		t.Fatal(err)
	}
	if rCap.Complete || rCap.FilesChecked != 1 || rCap.FilesTotal != 2 {
		t.Fatalf("expected incomplete when capped at 1 file: %+v", rCap)
	}
	m.diagMaxFiles = 0

	// 5. Timeout limit test: slow_diag with short diagTimeout => Complete: false.
	mSlow := newFakeManager(t, []string{root}, "slow_diag", nil)
	mSlow.diagTimeout = 80 * time.Millisecond
	rTime, err := mSlow.Diagnostics(context.Background(), root, "go", DiagQuery{})
	if err != nil {
		t.Fatal(err)
	}
	if rTime.Complete {
		t.Fatalf("expected incomplete on diag timeout: %+v", rTime)
	}
}

func TestNavigateAmbiguityHoverSymbolsAndOutsideRepo(t *testing.T) {
	outside := filepath.Join(t.TempDir(), "ext.go")
	if err := os.WriteFile(outside, []byte("package ext\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	root := initTempGitRepo(t, map[string]string{
		"main.go": "package main\nfunc f() { dup(); dup() }\n",
	})

	m := newFakeManager(t, []string{root}, "normal", nil)

	// Multiple occurrences of symbol -> error listing 1-based columns, NOT echoing symbol!
	_, err := m.Navigate(context.Background(), root, NavQuery{
		Action: ActionHover, Path: "main.go", Line: 2, Symbol: "dup",
	})
	if err == nil || !strings.Contains(err.Error(), "12, 19") || strings.Contains(err.Error(), "dup") {
		t.Fatalf("unexpected ambiguity error: %v", err)
	}

	// Disambiguating with Column succeeds.
	if _, err := m.Navigate(context.Background(), root, NavQuery{
		Action: ActionHover, Path: "main.go", Line: 2, Symbol: "dup", Column: 19,
	}); err != nil {
		t.Fatalf("column disambiguation failed: %v", err)
	}

	// Document symbols flattened with Depth & Container.
	syms, err := m.Navigate(context.Background(), root, NavQuery{
		Action: ActionSymbols, Path: "main.go",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(syms.Symbols) != 2 || syms.Symbols[0].Depth != 0 || syms.Symbols[1].Depth != 1 || syms.Symbols[1].Container != "Outer" {
		t.Fatalf("unexpected document symbols: %+v", syms.Symbols)
	}

	// Workspace symbols require language when Path is absent.
	if _, err := m.Navigate(context.Background(), root, NavQuery{
		Action: ActionWorkspaceSymbols, Query: "Foo",
	}); err == nil {
		t.Fatal("workspace_symbols without language should error")
	}
	ws, err := m.Navigate(context.Background(), root, NavQuery{
		Action: ActionWorkspaceSymbols, Language: "go", Query: "Foo",
	})
	if err != nil || len(ws.Symbols) != 1 || ws.Symbols[0].Name != "Found_Foo" {
		t.Fatalf("unexpected workspace symbols: %+v %v", ws, err)
	}

	// Hover truncation > 8 KiB.
	mLong := newFakeManager(t, []string{root}, "long_hover", nil)
	hRes, err := mLong.Navigate(context.Background(), root, NavQuery{
		Action: ActionHover, Path: "main.go", Line: 2, Symbol: "f",
	})
	if err != nil || !hRes.HoverTruncated || len(hRes.Hover) > maxHoverBytes {
		t.Fatalf("expected truncated hover <=8KiB: trunc=%v len=%d err=%v", hRes.HoverTruncated, len(hRes.Hover), err)
	}

	// OutsideRepo + non-file URI.
	mOut := newFakeManager(t, []string{root}, "outside_and_nonfile_def", []string{"FAKE_LSP_OUTSIDE_FILE=" + outside})
	dRes, err := mOut.Navigate(context.Background(), root, NavQuery{
		Action: ActionDefinition, Path: "main.go", Line: 2, Symbol: "f",
	})
	if err != nil || len(dRes.Locations) != 2 {
		t.Fatalf("unexpected outside def: %+v %v", dRes, err)
	}
	if !dRes.Locations[0].OutsideRepo || dRes.Locations[0].Text != "package ext" {
		t.Fatalf("expected outside file location with text: %+v", dRes.Locations[0])
	}
	if !dRes.Locations[1].OutsideRepo || dRes.Locations[1].Path != "untitled:virtual-doc" || dRes.Locations[1].Text != "" {
		t.Fatalf("expected non-file URI location: %+v", dRes.Locations[1])
	}
}

func TestAuditSentinelAbsentFromErrors(t *testing.T) {
	const sentinel = "SENTINEL_DO_NOT_LEAK_778899"
	root := initTempGitRepo(t, map[string]string{
		"main.go": "package main\nfunc " + sentinel + "() { " + sentinel + "() }\n",
	})

	m := newFakeManager(t, []string{root}, "server_error_sentinel", []string{
		"FAKE_LSP_SENTINEL=" + sentinel,
		"FAKE_LSP_STDERR_SENTINEL=" + sentinel,
	})

	checkNoSentinel := func(name string, err error) {
		t.Helper()
		if err == nil {
			t.Fatalf("%s: expected error", name)
		}
		if strings.Contains(err.Error(), sentinel) {
			t.Fatalf("%s: sentinel leaked in error %q", name, err.Error())
		}
	}

	// Symbol not found error must not echo symbol.
	_, err := m.Navigate(context.Background(), root, NavQuery{
		Action: ActionHover, Path: "main.go", Line: 1, Symbol: sentinel,
	})
	checkNoSentinel("symbol_not_found", err)

	// Symbol ambiguity error must not echo symbol.
	_, err = m.Navigate(context.Background(), root, NavQuery{
		Action: ActionHover, Path: "main.go", Line: 2, Symbol: sentinel,
	})
	checkNoSentinel("symbol_ambiguous", err)

	// ServerError from hover must not echo server detail.
	_, err = m.Navigate(context.Background(), root, NavQuery{
		Action: ActionHover, Path: "main.go", Line: 2, Column: 6,
	})
	checkNoSentinel("hover_server_error", err)

	// ServerError from diagnostics must not echo server detail.
	_, err = m.Diagnostics(context.Background(), root, "go", DiagQuery{})
	if err == nil {
		// Diagnostics treats non-fatal server errors as incomplete unless fatal;
		// ensure no error leaked if returned.
	} else {
		checkNoSentinel("diag_server_error", err)
	}

	// Invalid new_name error must not echo new_name.
	_, _, err = m.Rename(context.Background(), root, RenameQuery{
		Path: "main.go", Line: 2, Column: 6, NewName: sentinel + " bad/name",
	})
	checkNoSentinel("invalid_new_name", err)

	// Verify stderr is kept in Status (for caller) and not logged anywhere.
	st := m.Status(context.Background())
	if len(st.Instances) != 1 || !strings.Contains(st.Instances[0].Stderr, sentinel) {
		t.Fatalf("expected stderr ring to capture sentinel for Status: %+v", st.Instances)
	}
}

func TestCgroupSpawnIfAvailable(t *testing.T) {
	root := initTempGitRepo(t, map[string]string{
		"main.go": "package main\nfunc foo() {}\n",
	})
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	m := NewManager(Config{
		Roots:    []string{root},
		Servers:  map[string]string{"go": exe},
		MaxRSSMB: 512,
	})
	m.testArgs = func(string) []string { return []string{} }
	m.testEnv = func(string) []string { return []string{"FAKE_LSP=dump_env"} }
	defer m.Close()

	t.Setenv("CGROUP_SECRET_CHECK", "SHOULD_NOT_PASS")
	res, err := m.Navigate(context.Background(), root, NavQuery{
		Action: ActionHover, Path: "main.go", Line: 2, Symbol: "foo",
	})
	if err != nil {
		t.Fatalf("spawn with default memory limit failed: %v", err)
	}
	if strings.Contains(res.Hover, "CGROUP_SECRET_CHECK") || strings.Contains(res.Hover, "SHOULD_NOT_PASS") {
		t.Fatalf("parent secret leaked through cgroup/env -i wrapper:\n%s", res.Hover)
	}
	st := m.Status(context.Background())
	if len(st.Instances) != 1 {
		t.Fatalf("expected 1 instance, got %+v", st.Instances)
	}
	ml := st.Instances[0].MemoryLimit
	if ml != LimitCgroup && ml != LimitWatchdog && ml != LimitNone {
		t.Fatalf("unexpected memory_limit %q", ml)
	}
	t.Logf("active memory_limit on %s: %s (rss=%d)", runtime.GOOS, ml, st.Instances[0].MemoryBytes)
}

// TestCloseVsCrashDetachCleanupRace is the B1 regression test: a
// server crashing mid-request concurrently with Manager.Close() must
// never race cleanupWG.Add against cleanupWG.Wait or leave an
// untracked child process.
func TestCloseVsCrashDetachCleanupRace(t *testing.T) {
	root := initTempGitRepo(t, map[string]string{
		"main.go": "package main\nfunc foo() {}\n",
	})
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for iter := 0; iter < 40; iter++ {
		m := NewManager(Config{
			Roots:   []string{root},
			Servers: map[string]string{"go": exe},
		})
		m.forceWatchdog = true
		m.testArgs = func(string) []string { return []string{} }
		m.testEnv = func(string) []string { return []string{"FAKE_LSP=crash_mid_request"} }

		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			_, _ = m.Navigate(context.Background(), root, NavQuery{
				Action: ActionHover, Path: "main.go", Line: 2, Symbol: "foo",
			})
		}()
		go func(delay time.Duration) {
			defer wg.Done()
			time.Sleep(delay)
			m.Close()
		}(time.Duration(iter%10) * time.Millisecond)
		wg.Wait()
		m.Close()
	}
}

// TestRenameEquivalentURIVersionMismatchRefused is the M1 regression
// test: equivalent local file URIs (file://localhost/..., redundant
// slashes, percent-encoded characters) must match the open document
// and refuse mismatched versions (including version 0 on an open doc
// at version 2).
func TestRenameEquivalentURIVersionMismatchRefused(t *testing.T) {
	root := initTempGitRepo(t, map[string]string{
		"main.go":  "package main\nfunc alpha() {}\n",
		"other.go": "package main\nfunc other() {}\n",
	})
	absMain := filepath.Join(root, "main.go")
	absOther := filepath.Join(root, "other.go")

	// 1. Direct parseWorkspaceEdit unit check across URI spellings.
	inst := newInstance(NewManager(Config{Roots: []string{root}}), root, languages["go"])
	inst.openDocs["main.go"] = &openDoc{
		rel:     "main.go",
		uri:     pathToURI(absMain),
		version: 2,
	}
	slashed := filepath.ToSlash(filepath.Clean(absMain))
	if !strings.HasPrefix(slashed, "/") {
		slashed = "/" + slashed
	}
	equivURIs := []string{
		"file://localhost" + slashed,
		"file://" + strings.Replace(slashed, "/main.go", "//main.go", 1),
		"file://" + strings.Replace(slashed, "/main.go", "/%6dain.go", 1),
	}
	for _, u := range equivURIs {
		raw := `{"documentChanges":[{"textDocument":{"uri":` + strconv.Quote(u) + `,"version":0},"edits":[{"range":{"start":{"line":1,"character":5},"end":{"line":1,"character":10}},"newText":"beta"}]}]}`
		if _, err := inst.parseWorkspaceEdit([]byte(raw)); err == nil || !strings.Contains(err.Error(), "mismatched document version") {
			t.Fatalf("equivalent URI %q with version 0 on open doc v2 must be refused, got err=%v", u, err)
		}
	}
	// Matching version 2 via equivalent URI is accepted.
	rawMatch := `{"documentChanges":[{"textDocument":{"uri":` + strconv.Quote(equivURIs[0]) + `,"version":2},"edits":[{"range":{"start":{"line":1,"character":5},"end":{"line":1,"character":10}},"newText":"beta"}]}]}`
	if _, err := inst.parseWorkspaceEdit([]byte(rawMatch)); err != nil {
		t.Fatalf("matching version 2 via equivalent URI unexpectedly refused: %v", err)
	}
	// Unopened file with version 0 (gopls convention) is still accepted.
	rawUnopened := `{"documentChanges":[{"textDocument":{"uri":` + strconv.Quote(pathToURI(absOther)) + `,"version":0},"edits":[{"range":{"start":{"line":1,"character":5},"end":{"line":1,"character":10}},"newText":"beta"}]}]}`
	if _, err := inst.parseWorkspaceEdit([]byte(rawUnopened)); err != nil {
		t.Fatalf("unopened doc with version 0 unexpectedly refused: %v", err)
	}

	// 2. End-to-end fake-server check: advance open doc to version 2
	//    via shell edit, then rename returning file://localhost + version 0.
	m := newFakeManager(t, []string{root}, "rename_equiv_uri_v0", nil)
	if _, err := m.Navigate(context.Background(), root, NavQuery{
		Action: ActionHover, Path: "main.go", Line: 2, Symbol: "alpha",
	}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(15 * time.Millisecond)
	if err := os.WriteFile(absMain, []byte("package main\nfunc alpha() { _ = 1 }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Syncs open doc to version 2 before requesting rename.
	_, _, err := m.Rename(context.Background(), root, RenameQuery{
		Path: "main.go", Line: 2, Symbol: "alpha", NewName: "beta",
	})
	if err == nil || !strings.Contains(err.Error(), "mismatched document version") {
		t.Fatalf("expected mismatched document version refusal for file://localhost + v0 on open doc v2, got %v", err)
	}
}

// TestNavigateAndRenameSymbolColumnRejectsPrefix is the Minor #6
// regression test: passing both column and symbol must match the whole
// identifier, never a prefix of a longer identifier.
func TestNavigateAndRenameSymbolColumnRejectsPrefix(t *testing.T) {
	// Unit checks on symbolMatchesAt.
	line := []byte("func fooBar() { fmt.Println(foo); fmt.PrintlnX(barFoo) }")
	if symbolMatchesAt(line, 5, "foo", false) {
		t.Fatal("prefix 'foo' at 'fooBar' must be rejected")
	}
	if !symbolMatchesAt(line, 5, "fooBar", false) {
		t.Fatal("whole identifier 'fooBar' at start must match")
	}
	if !symbolMatchesAt(line, 8, "fooBar", false) {
		t.Fatal("whole identifier 'fooBar' at interior offset must match")
	}
	if symbolMatchesAt(line, strings.Index(string(line), "Foo"), "Foo", false) {
		t.Fatal("suffix 'Foo' inside 'barFoo' must be rejected")
	}
	if !symbolMatchesAt(line, strings.Index(string(line), "fmt.Println("), "fmt.Println", false) {
		t.Fatal("whole-word qualified 'fmt.Println' must match")
	}
	if symbolMatchesAt(line, strings.Index(string(line), "fmt.PrintlnX"), "fmt.Println", false) {
		t.Fatal("prefix 'fmt.Println' of 'fmt.PrintlnX' must be rejected")
	}

	// End-to-end Navigate and Rename reject prefix symbol+column.
	root := initTempGitRepo(t, map[string]string{
		"main.go": "package main\nfunc fooBar() { fooBar() }\n",
	})
	m := newFakeManager(t, []string{root}, "normal", nil)

	// Column 6 is the 'f' of fooBar.
	if _, err := m.Navigate(context.Background(), root, NavQuery{
		Action: ActionHover, Path: "main.go", Line: 2, Column: 6, Symbol: "foo",
	}); err == nil {
		t.Fatal("Navigate accepted prefix symbol 'foo' at column of 'fooBar'")
	}
	if _, _, err := m.Rename(context.Background(), root, RenameQuery{
		Path: "main.go", Line: 2, Column: 6, Symbol: "foo", NewName: "baz",
	}); err == nil {
		t.Fatal("Rename accepted prefix symbol 'foo' at column of 'fooBar'")
	}
	if _, err := m.Navigate(context.Background(), root, NavQuery{
		Action: ActionHover, Path: "main.go", Line: 2, Column: 6, Symbol: "fooBar",
	}); err != nil {
		t.Fatalf("Navigate rejected exact symbol 'fooBar': %v", err)
	}
}
