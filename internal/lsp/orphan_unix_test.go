//go:build unix

package lsp

// Tests that require Unix signals / kill(pid, 0): verifying Close
// leaves no child process and verifying that SIGKILL (kill -9) of the
// parent leaves no orphaned language server (stdin EOF cleanup).

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func processAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	err := syscall.Kill(pid, 0)
	return err == nil || err == syscall.EPERM
}

func waitProcessDead(t *testing.T, pid int, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if !processAlive(pid) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("process %d is still alive after %v", pid, timeout)
}

func runOrphanHelper() {
	root := os.Getenv("LSP_ORPHAN_ROOT")
	pidFile := os.Getenv("FAKE_LSP_PIDFILE")
	exe, err := os.Executable()
	if err != nil {
		os.Exit(10)
	}
	m := NewManager(Config{
		Roots:   []string{root},
		Servers: map[string]string{"go": exe},
	})
	m.forceWatchdog = true
	m.testArgs = func(string) []string { return []string{} }
	m.testEnv = func(string) []string {
		return []string{"FAKE_LSP=normal", "FAKE_LSP_PIDFILE=" + pidFile}
	}
	_, err = m.Navigate(context.Background(), root, NavQuery{
		Action: ActionHover,
		Path:   "main.go",
		Line:   2,
		Symbol: "foo",
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "helper navigate failed: %v\n", err)
		os.Exit(11)
	}
	fmt.Println("READY")
	// Block forever until outer test sends SIGKILL.
	select {}
}

func TestNoOrphanAfterParentSIGKILL(t *testing.T) {
	root := initTempGitRepo(t, map[string]string{
		"main.go": "package main\nfunc foo() {}\n",
	})
	pidFile := filepath.Join(t.TempDir(), "child.pid")
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command(exe)
	cmd.Env = append(os.Environ(),
		"LSP_ORPHAN_HELPER=1",
		"LSP_ORPHAN_ROOT="+root,
		"FAKE_LSP_PIDFILE="+pidFile,
	)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	stderr := &ringBuffer{max: 4096}
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()

	readyCh := make(chan string, 1)
	go func() {
		sc := bufio.NewScanner(stdout)
		if sc.Scan() {
			readyCh <- sc.Text()
		}
	}()
	select {
	case line := <-readyCh:
		if line != "READY" {
			t.Fatalf("unexpected helper output %q stderr=%s", line, stderr.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("helper never became ready; stderr=%s", stderr.String())
	}

	raw, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatalf("read child pid: %v", err)
	}
	childPID, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || childPID <= 0 {
		t.Fatalf("bad child pid %q", string(raw))
	}
	if !processAlive(childPID) {
		t.Fatalf("child pid %d not alive before parent kill", childPID)
	}

	// SIGKILL (kill -9) the parent helper process directly.
	if err := syscall.Kill(cmd.Process.Pid, syscall.SIGKILL); err != nil {
		t.Fatalf("sigkill helper: %v", err)
	}
	_ = cmd.Wait()

	// The child server must notice stdin EOF and exit with no orphan left.
	waitProcessDead(t, childPID, 5*time.Second)
}

func TestCloseLeavesNoChildProcess(t *testing.T) {
	root := initTempGitRepo(t, map[string]string{
		"main.go": "package main\nfunc foo() {}\n",
	})
	pidFile := filepath.Join(t.TempDir(), "pids.txt")
	m := newFakeManager(t, []string{root}, "normal", []string{"FAKE_LSP_PIDFILE=" + pidFile})

	_, err := m.Navigate(context.Background(), root, NavQuery{
		Action: ActionHover,
		Path:   "main.go",
		Line:   2,
		Symbol: "foo",
	})
	if err != nil {
		t.Fatal(err)
	}

	pids := readPIDs(t, pidFile)
	if len(pids) != 1 || !processAlive(pids[0]) {
		t.Fatalf("expected 1 alive pid, got %v", pids)
	}

	m.Close()
	m.Close() // idempotent

	waitProcessDead(t, pids[0], 3*time.Second)

	// Operations after Close fail cleanly.
	if _, err := m.Navigate(context.Background(), root, NavQuery{
		Action: ActionHover, Path: "main.go", Line: 2, Symbol: "foo",
	}); err == nil {
		t.Fatal("expected error after Close")
	}
	if st := m.Status(context.Background()); st.Enabled {
		t.Fatal("Status.Enabled must be false after Close")
	}
}
