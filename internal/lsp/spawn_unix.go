//go:build unix

package lsp

import (
	"io"
	"os"
	"os/exec"
	"syscall"
)

// processAttr gives each instance its own process group, so that its
// helpers die with it.
func processAttr() *syscall.SysProcAttr { return &syscall.SysProcAttr{Setpgid: true} }

func killTree(cmd *exec.Cmd) {
	_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
}

func unsafeBinary(info os.FileInfo) string {
	if info.Mode().Perm()&0o022 != 0 {
		return "writable by group or others"
	}
	if st, ok := info.Sys().(*syscall.Stat_t); !ok || (st.Uid != 0 && int(st.Uid) != os.Geteuid()) {
		return "not owned by this user or root"
	}
	if info.Mode().Perm()&0o111 == 0 {
		return "not executable"
	}
	return ""
}

func platformEnv(string) []string { return nil }

// readRegular reads a regular file of at most max bytes. It opens
// without blocking, so a file swapped for a FIFO cannot hang it.
func readRegular(path string, max int64) ([]byte, error) {
	data, _, err := readRegularWithStat(path, max)
	return data, err
}

func readRegularWithStat(path string, max int64) ([]byte, os.FileInfo, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, nil, errNotRegular
	}
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, nil, err
	}
	if int64(len(data)) > max {
		return nil, nil, errTooLarge
	}
	return data, info, nil
}
