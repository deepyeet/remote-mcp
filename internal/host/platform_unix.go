//go:build !windows

package host

import (
	"errors"
	"os"
	"os/exec"
	"syscall"

	"github.com/creack/pty"
)

func setProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

// killProcessGroup signals the session's process group. sig is INT, TERM,
// KILL, or "" for an existence probe.
func killProcessGroup(pid int, sig string) error {
	var s syscall.Signal
	switch sig {
	case "INT":
		s = syscall.SIGINT
	case "TERM":
		s = syscall.SIGTERM
	case "KILL":
		s = syscall.SIGKILL
	case "":
		s = 0
	default:
		return errors.New("unknown signal " + sig)
	}
	return syscall.Kill(-pid, s)
}

func isNoProcess(err error) bool { return errors.Is(err, syscall.ESRCH) }

func exitSignal(cmd *exec.Cmd) string {
	if cmd.ProcessState == nil {
		return ""
	}
	if status, ok := cmd.ProcessState.Sys().(syscall.WaitStatus); ok && status.Signaled() {
		return status.Signal().String()
	}
	return ""
}

func startPTY(cmd *exec.Cmd) (*os.File, error) {
	return pty.StartWithSize(cmd, &pty.Winsize{Rows: 40, Cols: 120})
}

func resizePTY(f *os.File, rows, cols int) error {
	return pty.Setsize(f, &pty.Winsize{Rows: uint16(rows), Cols: uint16(cols)})
}

// openRaw opens without blocking on special files (FIFO guard).
func openRaw(path string, flags int, mode os.FileMode) (*os.File, error) {
	fd, err := syscall.Open(path, flags|syscall.O_NONBLOCK|syscall.O_CLOEXEC, uint32(mode.Perm()))
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(fd), path), nil
}

func fileIdentityOf(info os.FileInfo) (dev, ino uint64, ok bool) {
	if st, isStat := info.Sys().(*syscall.Stat_t); isStat {
		return uint64(st.Dev), uint64(st.Ino), true
	}
	return 0, 0, false
}

// preserveOwner chowns f to like's owner; reports success.
func preserveOwner(f *os.File, like os.FileInfo) bool {
	if st, ok := like.Sys().(*syscall.Stat_t); ok {
		return f.Chown(int(st.Uid), int(st.Gid)) == nil
	}
	return false
}

func isCrossDevice(err error) bool { return errors.Is(err, syscall.EXDEV) }

// linkFallbackErr reports whether a failed hard link should fall back to copy.
func linkFallbackErr(err error) bool {
	return errors.Is(err, syscall.EXDEV) || errors.Is(err, syscall.EPERM) ||
		errors.Is(err, syscall.ENOTSUP) || errors.Is(err, syscall.EMLINK)
}

func defaultShellPath() string {
	if s := os.Getenv("SHELL"); s != "" {
		return s
	}
	return "/bin/sh"
}

func shellArgs(shell, command string, login bool) []string {
	flag := "-c"
	if login {
		flag = "-lc"
	}
	return []string{shell, flag, command}
}

const ptySupported = true

// statFields extracts POSIX ownership/identity fields when available.
func statFields(info os.FileInfo) (uid, gid uint32, inode uint64, links uint64, ok bool) {
	st, isStat := info.Sys().(*syscall.Stat_t)
	if !isStat {
		return 0, 0, 0, 0, false
	}
	return st.Uid, st.Gid, st.Ino, uint64(st.Nlink), true
}
