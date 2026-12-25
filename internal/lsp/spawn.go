package lsp

// Process handling shared by all platforms. The platform files add the
// process group, the ownership check, the memory limit mechanisms and
// exit detection.

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// stderrKept is how much of a server's stderr Status reports.
const stderrKept = 2 << 10

var (
	errNotRegular = errors.New("not a regular file")
	errTooLarge   = errors.New("file is too large")
)

func itoa64(n int64) string { return strconv.FormatInt(n, 10) }

type spawnSpec struct {
	path string
	args []string
	env  []string
	dir  string
}

// process is one server process and, through its process group, the
// helpers it starts.
type process struct {
	cmd    *exec.Cmd
	pid    int
	stdin  *os.File // write end
	stdout *os.File // read end
	stderr *ringBuffer

	// exited closes once the process is known to be gone, which may be
	// before it is reaped.
	exited   chan struct{}
	exitOnce sync.Once

	stopOnce sync.Once
	mu       sync.Mutex // orders kill against reaping
	reaped   bool
}

// startProcess runs spec in its own process group. It owns both pipes,
// so that stopping can close them whoever else holds the far end.
func startProcess(spec spawnSpec) (*process, error) {
	inR, inW, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		inR.Close()
		inW.Close()
		return nil, err
	}
	p := &process{stdin: inW, stdout: outR, stderr: &ringBuffer{max: stderrKept}, exited: make(chan struct{})}
	p.cmd = &exec.Cmd{
		Path: spec.path, Args: append([]string{spec.path}, spec.args...),
		Env: spec.env, Dir: spec.dir,
		Stdin: inR, Stdout: outW, Stderr: p.stderr,
		// A helper that keeps stderr open must not stall reaping.
		WaitDelay:   time.Second,
		SysProcAttr: processAttr(),
	}
	err = p.cmd.Start()
	inR.Close()
	outW.Close()
	if err != nil {
		inW.Close()
		outR.Close()
		return nil, err
	}
	p.pid = p.cmd.Process.Pid
	return p, nil
}

func (p *process) markExited() { p.exitOnce.Do(func() { close(p.exited) }) }

// kill ends the whole process group now, without reaping.
func (p *process) kill() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.reaped {
		killTree(p.cmd)
	}
}

// stop closes stdin, which tells a language server to leave, gives it
// grace to do so, then kills what is left of the group and reaps it.
// The group is killed before the leader is reaped so that its id
// cannot have been reused.
func (p *process) stop(grace time.Duration) {
	p.stopOnce.Do(func() {
		p.stdin.Close()
		if grace > 0 {
			timer := time.NewTimer(grace)
			select {
			case <-p.exited:
			case <-timer.C:
			}
			timer.Stop()
		}
		p.mu.Lock()
		killTree(p.cmd)
		_ = p.cmd.Wait()
		p.reaped = true
		p.mu.Unlock()
		p.markExited()
		p.stdout.Close()
	})
}

// ringBuffer keeps the last max bytes written to it.
type ringBuffer struct {
	mu  sync.Mutex
	buf []byte
	max int
}

func (r *ringBuffer) Write(b []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := len(b)
	if len(b) > r.max {
		b = b[len(b)-r.max:]
	}
	r.buf = append(r.buf, b...)
	if over := len(r.buf) - r.max; over > 0 {
		r.buf = append(r.buf[:0], r.buf[over:]...)
	}
	return n, nil
}

func (r *ringBuffer) String() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return strings.ToValidUTF8(string(r.buf), "")
}

var _ io.Writer = (*ringBuffer)(nil)

// userHome returns the home directory the server process runs under.
func userHome() string {
	if h, err := os.UserHomeDir(); err == nil && h != "" {
		return h
	}
	if u, err := user.Current(); err == nil {
		return u.HomeDir
	}
	return ""
}

// childEnv builds a server's whole environment. Nothing is inherited
// beyond the user's identity and locale: a language server runs next
// to repository code and must not see the connector's secrets.
func childEnv(extra []string) []string {
	home := userHome()
	name := os.Getenv("USER")
	if u, err := user.Current(); err == nil {
		name = u.Username
	}
	lang := os.Getenv("LANG")
	if lang == "" {
		lang = "C.UTF-8"
	}
	paths := []string{
		filepath.Join(home, ".local", "bin"), "/usr/local/go/bin",
		"/usr/local/bin", "/usr/bin", "/bin",
	}
	env := []string{
		"HOME=" + home, "USER=" + name, "LANG=" + lang,
		"PATH=" + strings.Join(paths, string(os.PathListSeparator)),
	}
	env = append(env, platformEnv(home)...)
	return append(env, extra...)
}

// binaryInfo is the verdict on a configured server binary.
type binaryInfo struct {
	resolved string // set when the binary may be run
	present  bool
	problem  string // "" when it may be run
}

// inspectBinary requires a regular file, after resolving symlinks,
// that only this user or root can have written. It runs at status
// time and again at every spawn.
func inspectBinary(path string) binaryInfo {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return binaryInfo{problem: "not installed"}
		}
		return binaryInfo{problem: "cannot be resolved"}
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return binaryInfo{problem: "cannot be inspected"}
	}
	if !info.Mode().IsRegular() {
		return binaryInfo{present: true, problem: "not a regular file"}
	}
	if problem := unsafeBinary(info); problem != "" {
		return binaryInfo{present: true, problem: problem}
	}
	return binaryInfo{present: true, resolved: resolved}
}

// cgroupRunner starts processes in a memory-capped transient scope of
// the user's service manager. probeCgroup returns nil where that does
// not work, and the watchdog is used instead.
type cgroupRunner struct {
	systemdRun string
	env        []string // for systemd-run itself; the server's is separate
	noExpand   bool
}

func (c *cgroupRunner) args(capBytes int64) []string {
	args := []string{"--user", "--scope", "--quiet", "--collect"}
	if c.noExpand {
		args = append(args, "--expand-environment=no")
	}
	return append(args,
		"-p", "MemoryMax="+itoa64(capBytes>>20)+"M",
		"-p", "MemorySwapMax=0",
		"-p", "TasksMax=256",
		"--")
}

// wrap turns spec into the same command inside a capped scope. The
// server still gets exactly spec.env: systemd-run needs the user bus,
// so env -i discards what it was given. systemd-run and env both exec,
// which keeps the process id, the group and the pipes.
func (c *cgroupRunner) wrap(spec spawnSpec, capBytes int64) (spawnSpec, bool) {
	if strings.Contains(spec.path, "=") {
		return spec, false // env would read it as an assignment
	}
	args := c.args(capBytes)
	args = append(args, "/usr/bin/env", "-i")
	args = append(args, spec.env...)
	args = append(args, spec.path)
	args = append(args, spec.args...)
	return spawnSpec{path: c.systemdRun, args: args, env: c.env, dir: spec.dir}, true
}
