package lsp

// Windows is best effort: there is no process group, ownership check or
// memory limit here. Only the server process itself is killed; its
// helpers are expected to leave when their pipes close.

import (
	"io"
	"os"
	"os/exec"
	"syscall"
)

const watchdogSupported = false

func processAttr() *syscall.SysProcAttr { return nil }

func killTree(cmd *exec.Cmd) { _ = cmd.Process.Kill() }

func unsafeBinary(os.FileInfo) string { return "" }

func platformEnv(home string) []string {
	return []string{"SystemRoot=" + os.Getenv("SystemRoot"), "USERPROFILE=" + home}
}

func watchExit(int, func()) {}

func groupRSS(int) (int64, bool) { return 0, false }

func probeCgroup(int64) *cgroupRunner { return nil }

func readRegular(path string, max int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errNotRegular
	}
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, errTooLarge
	}
	return data, nil
}
