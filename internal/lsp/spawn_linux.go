package lsp

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const watchdogSupported = true

// watchExit calls onExit when pid ends, leaving it to be reaped. A
// helper that inherited the server's stdout can keep the pipe open
// after the server is gone, so end of file alone is not enough.
func watchExit(pid int, onExit func()) {
	go func() {
		var info unix.Siginfo
		for unix.Waitid(unix.P_PID, pid, &info, unix.WEXITED|unix.WNOWAIT, nil) == unix.EINTR {
		}
		onExit()
	}()
}

// groupRSS sums the resident memory of the process group, from /proc.
func groupRSS(pgid int) (int64, bool) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return 0, false
	}
	var pages int64
	found := false
	for _, e := range entries {
		if name := e.Name(); name == "" || name[0] < '0' || name[0] > '9' {
			continue
		}
		data, err := os.ReadFile("/proc/" + e.Name() + "/stat")
		if err != nil {
			continue
		}
		// The command name may hold spaces and parentheses; fields
		// are counted from after its closing parenthesis (state is
		// the first, pgrp the third, rss the twenty-second).
		end := bytes.LastIndexByte(data, ')')
		if end < 0 {
			continue
		}
		fields := strings.Fields(string(data[end+1:]))
		if len(fields) < 22 || fields[2] != strconv.Itoa(pgid) {
			continue
		}
		n, err := strconv.ParseInt(fields[21], 10, 64)
		if err != nil {
			continue
		}
		pages += n
		found = true
	}
	return pages * int64(os.Getpagesize()), found
}

// probeCgroup test-spawns a capped scope and checks that the kernel
// really applied the cap: where the memory controller is off, the
// spawn can succeed and limit nothing.
func probeCgroup(capBytes int64) *cgroupRunner {
	systemdRun := "/usr/bin/systemd-run"
	if _, err := os.Stat(systemdRun); err != nil {
		if systemdRun, err = exec.LookPath("systemd-run"); err != nil {
			return nil
		}
	}
	if _, err := os.Stat("/usr/bin/env"); err != nil {
		return nil
	}
	runtimeDir := os.Getenv("XDG_RUNTIME_DIR")
	if runtimeDir == "" {
		runtimeDir = "/run/user/" + strconv.Itoa(os.Getuid())
	}
	if _, err := os.Stat(runtimeDir); err != nil {
		return nil
	}
	env := []string{"PATH=/usr/bin:/bin", "XDG_RUNTIME_DIR=" + runtimeDir}
	if bus := os.Getenv("DBUS_SESSION_BUS_ADDRESS"); bus != "" {
		env = append(env, "DBUS_SESSION_BUS_ADDRESS="+bus)
	}
	want := strconv.FormatInt(capBytes>>20<<20, 10)
	// The script goes on stdin so that no systemd version expands its
	// variables.
	const script = `cat "/sys/fs/cgroup$(sed -n 's/^0:://p' /proc/self/cgroup)/memory.max"` + "\n"
	for _, noExpand := range []bool{true, false} {
		c := &cgroupRunner{systemdRun: systemdRun, env: env, noExpand: noExpand}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		cmd := exec.CommandContext(ctx, systemdRun, append(c.args(capBytes), "/bin/sh")...)
		cmd.Env = env
		cmd.Stdin = strings.NewReader(script)
		cmd.WaitDelay = time.Second
		out, err := cmd.Output()
		cancel()
		if err == nil && strings.TrimSpace(string(out)) == want {
			return c
		}
	}
	return nil
}
