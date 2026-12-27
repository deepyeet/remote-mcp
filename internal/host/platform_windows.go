//go:build windows

package host

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
)

// Windows notes: no POSIX process groups, signals, or PTY (ConPTY is not
// wired up). exec runs non-PTY; TERM/KILL terminate the process tree root
// via Process.Kill (children that detached may survive - documented limit).
// File modes are advisory; ACLs govern access.

func setProcessGroup(cmd *exec.Cmd) {
	// CREATE_NEW_PROCESS_GROUP so console Ctrl-C does not hit the server.
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: 0x00000200}
}

var errNoProcess = errors.New("no such process")

func killProcessGroup(pid int, sig string) error {
	p, err := os.FindProcess(pid)
	if err != nil {
		return errNoProcess
	}
	switch sig {
	case "":
		// Existence probe: FindProcess always succeeds on Windows; treat
		// as alive and let the caller's deadline force the kill.
		return nil
	case "INT":
		// No SIGINT delivery to another process group without console
		// attachment; report cleanly instead of pretending.
		return errors.New("INT signal is not supported on Windows; use TERM/KILL")
	case "TERM", "KILL":
		if err := p.Kill(); err != nil {
			return errNoProcess
		}
		return nil
	}
	return errors.New("unknown signal " + sig)
}

func isNoProcess(err error) bool { return errors.Is(err, errNoProcess) }

func exitSignal(cmd *exec.Cmd) string { return "" }

func startPTY(cmd *exec.Cmd) (*os.File, error) {
	return nil, errors.New("tty=true is not supported on Windows (no ConPTY); run without tty")
}

func resizePTY(f *os.File, rows, cols int) error {
	return errors.New("PTY resize is not supported on Windows")
}

func openRaw(path string, flags int, mode os.FileMode) (*os.File, error) {
	return os.OpenFile(path, flags, mode)
}

func fileIdentityOf(info os.FileInfo) (dev, ino uint64, ok bool) {
	// No portable inode identity; patch identity checks degrade to
	// content comparison only.
	return 0, 0, false
}

func preserveOwner(f *os.File, like os.FileInfo) bool { return false }

func isCrossDevice(err error) bool {
	// ERROR_NOT_SAME_DEVICE (17).
	var errno syscall.Errno
	return errors.As(err, &errno) && errno == 17
}

func linkFallbackErr(err error) bool {
	// Hard links fail across volumes and on some filesystems; copy instead.
	return true
}

func defaultShellPath() string {
	if s := os.Getenv("SHELL"); s != "" {
		return s
	}
	// Prefer PowerShell 7, then Windows PowerShell, then cmd.
	for _, name := range []string{"pwsh.exe", "powershell.exe"} {
		if p, err := exec.LookPath(name); err == nil {
			return p
		}
	}
	if comspec := os.Getenv("COMSPEC"); comspec != "" {
		return comspec
	}
	return "cmd.exe"
}

func shellArgs(shell, command string, login bool) []string {
	base := strings.ToLower(filepath.Base(shell))
	switch {
	case strings.Contains(base, "powershell") || strings.Contains(base, "pwsh"):
		args := []string{shell, "-NoLogo", "-NonInteractive"}
		if !login {
			args = append(args, "-NoProfile")
		}
		return append(args, "-Command", command)
	case strings.Contains(base, "cmd"):
		return []string{shell, "/C", command}
	default:
		// Git Bash / MSYS shells and anything else POSIX-shaped.
		flag := "-c"
		if login {
			flag = "-lc"
		}
		return []string{shell, flag, command}
	}
}

const ptySupported = false

// renameNoReplace: Windows rename already refuses to replace a directory
// but replaces files; guard with an existence check. The race window is
// documented; same-user local use only.
func renameNoReplace(from, to string) error {
	if _, err := os.Lstat(to); err == nil {
		return &os.LinkError{Op: "rename", Old: from, New: to, Err: os.ErrExist}
	}
	return os.Rename(from, to)
}

func reserveSpace(f *os.File, size int64) error { return nil }

// statFields: Windows has no POSIX uid/gid/inode in FileInfo.Sys.
func statFields(info os.FileInfo) (uid, gid uint32, inode uint64, links uint64, ok bool) {
	return 0, 0, 0, 0, false
}
