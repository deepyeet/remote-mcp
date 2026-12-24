package host

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/deepyeet/remote-mcp/internal/protocol"
)

type ExecInput struct {
	Cmd            string            `json:"cmd"`
	Cwd            string            `json:"cwd,omitempty"`
	Env            map[string]string `json:"env,omitempty"`
	Shell          string            `json:"shell,omitempty"`
	Login          bool              `json:"login,omitempty"`
	TTY            bool              `json:"tty,omitempty"`
	YieldTimeMS    *int              `json:"yield_time_ms,omitempty"`
	TimeoutSeconds *int              `json:"timeout_seconds,omitempty"`
	MaxOutputBytes *int              `json:"max_output_bytes,omitempty"`
	RequestID      string            `json:"request_id,omitempty"`
	OutputMode     string            `json:"output_mode,omitempty"`
	CleanANSI      bool              `json:"clean_ansi,omitempty"`
}

type StdinInput struct {
	SessionID      string `json:"session_id"`
	Chars          string `json:"chars,omitempty"`
	Signal         string `json:"signal,omitempty"`
	CloseStdin     bool   `json:"close_stdin,omitempty"`
	YieldTimeMS    *int   `json:"yield_time_ms,omitempty"`
	MaxOutputBytes *int   `json:"max_output_bytes,omitempty"`
	Rows           int    `json:"rows,omitempty"`
	Cols           int    `json:"cols,omitempty"`
	WaitForExit    bool   `json:"wait_for_exit,omitempty"`
	OutputMode     string `json:"output_mode,omitempty"`
	CleanANSI      bool   `json:"clean_ansi,omitempty"`
}
type TerminateInput struct {
	SessionID string `json:"session_id"`
	Signal    string `json:"signal,omitempty"`
}

type session struct {
	mu                          sync.Mutex
	interact                    chan struct{}
	id, principal, command, cwd string
	cmd                         *exec.Cmd
	pid                         int
	tty                         bool
	input                       *os.File
	output                      *os.File
	inputClosed                 bool
	inputPending                bool
	startedAt, finishedAt       time.Time
	exitCode                    *int
	signal                      string
	waitError                   string
	timedOut                    bool
	pending                     []byte
	dropped                     int64
	totalDropped                int64
	notify                      chan struct{}
	done                        chan struct{}
	readDone                    chan struct{}
	killOnce                    sync.Once
	killDone                    chan struct{}
}

func bounds(value *int, def, min, max int, name string) (int, error) {
	n := def
	if value != nil {
		n = *value
	}
	if n < min || n > max {
		return 0, fmt.Errorf("%s must be between %d and %d", name, min, max)
	}
	return n, nil
}
func outputOptions(yield, max *int) (time.Duration, int, error) {
	y, e := bounds(yield, 1000, 0, 30000, "yield_time_ms")
	if e != nil {
		return 0, 0, e
	}
	m, e := bounds(max, 65536, 1024, 262144, "max_output_bytes")
	return time.Duration(y) * time.Millisecond, m, e
}

// outputMode selects what a drain returns when more output is buffered than
// max_output_bytes allows. Only stream keeps the rest for the next call.
type outputMode uint8

const (
	outputStream   outputMode = iota // oldest bytes first; the rest stays buffered
	outputTail                       // newest bytes; older unread bytes are skipped
	outputHeadTail                   // a quarter from the start, the rest from the end
)

func parseOutputMode(s string) (outputMode, error) {
	switch s {
	case "", "stream":
		return outputStream, nil
	case "tail":
		return outputTail, nil
	case "head_tail":
		return outputHeadTail, nil
	}
	return 0, errors.New("output_mode must be stream, tail or head_tail")
}

// drainSpec is how one call returns buffered output.
type drainSpec struct {
	max   int
	mode  outputMode
	clean bool
}

func newDrainSpec(max int, mode string, clean bool) (drainSpec, error) {
	m, err := parseOutputMode(mode)
	return drainSpec{max: max, mode: m, clean: clean}, err
}

func (r *Runtime) execCommand(ctx context.Context, principal string, in ExecInput) (protocol.Result, error) {
	yield, maxOut, err := outputOptions(in.YieldTimeMS, in.MaxOutputBytes)
	if err != nil {
		return protocol.Result{}, err
	}
	spec, err := newDrainSpec(maxOut, in.OutputMode, in.CleanANSI)
	if err != nil {
		return protocol.Result{}, err
	}
	timeout, err := bounds(in.TimeoutSeconds, 3600, 0, 86400, "timeout_seconds")
	if err != nil {
		return protocol.Result{}, err
	}
	if strings.TrimSpace(in.Cmd) == "" || len(in.Cmd) > 128<<10 {
		return protocol.Result{}, errors.New("cmd must contain 1 to 131072 bytes")
	}
	if len(in.RequestID) > 128 {
		return protocol.Result{}, errors.New("request_id exceeds 128 bytes")
	}
	cwd := in.Cwd
	if cwd == "" {
		cwd = r.cwd
	}
	cwd, err = r.path(cwd, "")
	if err != nil {
		return protocol.Result{}, err
	}
	// chdir resolves ".." after symlinks; a logical PWD containing ".." would be
	// reinterpreted lexically by shells. Use the physical directory in that case.
	if hasDotDot(cwd) {
		if cwd, err = filepath.EvalSymlinks(cwd); err != nil {
			return protocol.Result{}, err
		}
	}
	info, err := os.Stat(cwd)
	if err != nil {
		return protocol.Result{}, err
	}
	if !info.IsDir() {
		return protocol.Result{}, fmt.Errorf("working directory %s is not a directory", cwd)
	}
	shell := in.Shell
	if shell == "" {
		shell = r.defaultShell()
	}
	if strings.Contains(shell, "/") && !filepath.IsAbs(shell) {
		shell, err = r.path(shell, cwd)
		if err != nil {
			return protocol.Result{}, err
		}
	}
	if len(in.Env) > 128 {
		return protocol.Result{}, errors.New("at most 128 environment overrides are allowed")
	}
	for k, v := range in.Env {
		if k == "" || strings.ContainsAny(k, "=\x00") || strings.ContainsRune(v, 0) {
			return protocol.Result{}, errors.New("invalid environment variable")
		}
	}
	fingerprintBytes, _ := json.Marshal(struct {
		Cmd, Cwd, Shell string
		Env             map[string]string
		Login, TTY      bool
		Timeout         int
	}{in.Cmd, cwd, shell, in.Env, in.Login, in.TTY, timeout})
	fingerprint := fmt.Sprintf("%x", sha256.Sum256(fingerprintBytes))
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return protocol.Result{}, errors.New("device runtime is stopping")
	}
	r.pruneLocked(time.Now())
	if in.RequestID != "" {
		if rec, ok := r.requests[principal+"\x00"+in.RequestID]; ok {
			if rec.Fingerprint != fingerprint {
				r.mu.Unlock()
				return protocol.Result{}, errors.New("request_id was already used with different command arguments")
			}
			s := r.sessions[rec.SessionID]
			r.mu.Unlock()
			if s == nil {
				return protocol.Result{}, fmt.Errorf("request_id already executed as session %s; its output session was recycled and the command will not be replayed", rec.SessionID)
			}
			out, e := s.poll(ctx, yield, spec, waitForExit)
			if e != nil {
				return protocol.Result{}, e
			}
			out["replayed"] = true
			return protocol.JSONResult(out), nil
		}
		if len(r.requests) >= maxRequestRecords {
			r.mu.Unlock()
			return protocol.Result{}, errors.New("idempotency record capacity reached; retained keys expire 24 hours after their session is recycled")
		}
	}
	r.recycleCompletedLocked()
	if len(r.sessions) >= maxSessions {
		r.mu.Unlock()
		return protocol.Result{}, fmt.Errorf("session capacity reached (%d retained sessions); completed sessions expire after 30 minutes", maxSessions)
	}
	running, owned := 0, 0
	for _, s := range r.sessions {
		s.mu.Lock()
		live := s.finishedAt.IsZero()
		s.mu.Unlock()
		if live {
			running++
			if s.principal == principal {
				owned++
			}
		}
	}
	if running >= maxRunning || owned >= maxRunningPerPrincipal {
		r.mu.Unlock()
		return protocol.Result{}, errors.New("running session limit reached (16 per device, 8 per principal)")
	}
	idBytes := make([]byte, 16)
	if _, err = rand.Read(idBytes); err != nil {
		r.mu.Unlock()
		return protocol.Result{}, err
	}
	args := shellArgs(shell, in.Cmd, in.Login)
	cmd := exec.Command(args[0], args[1:]...)
	cmd.Dir = cwd
	env := map[string]string{}
	for _, entry := range os.Environ() {
		k, v, ok := strings.Cut(entry, "=")
		if ok {
			env[k] = v
		}
	}
	env["PWD"] = cwd
	for k, v := range in.Env {
		env[k] = v
	}
	if in.TTY && env["TERM"] == "" {
		env["TERM"] = "xterm-256color"
	}
	for k, v := range env {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	sort.Strings(cmd.Env)
	s := &session{id: hex.EncodeToString(idBytes), principal: principal, command: in.Cmd, cwd: cwd, cmd: cmd, tty: in.TTY, startedAt: time.Now().UTC(), interact: make(chan struct{}, 1), notify: make(chan struct{}, 1), done: make(chan struct{}), readDone: make(chan struct{}), killDone: make(chan struct{})}
	if err := ctx.Err(); err != nil {
		r.mu.Unlock()
		return protocol.Result{}, err
	}
	if in.TTY {
		f, startErr := startPTY(cmd)
		if startErr != nil {
			r.mu.Unlock()
			return protocol.Result{}, fmt.Errorf("start PTY: %w", startErr)
		}
		s.input = f
		s.output = f
	} else {
		inRead, inWrite, e := os.Pipe()
		if e != nil {
			r.mu.Unlock()
			return protocol.Result{}, e
		}
		outRead, outWrite, e := os.Pipe()
		if e != nil {
			inRead.Close()
			inWrite.Close()
			r.mu.Unlock()
			return protocol.Result{}, e
		}
		cmd.Stdin = inRead
		cmd.Stdout = outWrite
		cmd.Stderr = outWrite
		setProcessGroup(cmd)
		err = cmd.Start()
		inRead.Close()
		outWrite.Close()
		if err != nil {
			inWrite.Close()
			outRead.Close()
			r.mu.Unlock()
			return protocol.Result{}, fmt.Errorf("start shell: %w", err)
		}
		s.input = inWrite
		s.output = outRead
	}
	s.pid = cmd.Process.Pid
	r.sessions[s.id] = s
	if in.RequestID != "" {
		r.requests[principal+"\x00"+in.RequestID] = requestRecord{SessionID: s.id, Fingerprint: fingerprint, ExpiresAt: time.Now().Add(requestRetention)}
	}
	r.mu.Unlock()
	go s.readOutput()
	go s.wait()
	if timeout > 0 {
		go func() {
			t := time.NewTimer(time.Duration(timeout) * time.Second)
			defer t.Stop()
			select {
			case <-t.C:
				s.stop("TERM", true)
			case <-s.done:
			}
		}()
	}
	out, err := s.poll(ctx, yield, spec, waitForExit)
	if err != nil {
		return protocol.Result{}, err
	}
	return protocol.JSONResult(out), nil
}

func (s *session) wake() {
	select {
	case s.notify <- struct{}{}:
	default:
	}
}
func (s *session) appendOutput(p []byte) {
	s.mu.Lock()
	if len(p) >= maxBufferBytes {
		s.dropped += int64(len(s.pending) + len(p) - maxBufferBytes)
		s.pending = append(s.pending[:0], p[len(p)-maxBufferBytes:]...)
	} else {
		overflow := len(s.pending) + len(p) - maxBufferBytes
		if overflow > 0 {
			s.dropped += int64(overflow)
			copy(s.pending, s.pending[overflow:])
			s.pending = s.pending[:len(s.pending)-overflow]
		}
		s.pending = append(s.pending, p...)
	}
	// Never leave a cut UTF-8 continuation byte at the start after dropping bytes.
	if s.dropped > 0 {
		n := 0
		for n < len(s.pending) && s.pending[n]&0xc0 == 0x80 {
			n++
		}
		if n > 0 {
			s.dropped += int64(n)
			s.pending = s.pending[n:]
		}
	}
	s.mu.Unlock()
	s.wake()
}
func (s *session) readOutput() {
	defer close(s.readDone)
	buf := make([]byte, 32768)
	for {
		n, err := s.output.Read(buf)
		if n > 0 {
			s.appendOutput(buf[:n])
		}
		if err != nil {
			return
		}
	}
}

func (s *session) stop(signal string, timedOut bool) {
	s.mu.Lock()
	if !s.finishedAt.IsZero() {
		s.mu.Unlock()
		return
	}
	if timedOut {
		s.timedOut = true
	}
	s.mu.Unlock()
	if signal == "KILL" {
		_ = killProcessGroup(s.pid, "KILL")
	}
	s.killOnce.Do(func() {
		if signal == "KILL" {
			close(s.killDone)
			return
		}
		err := killProcessGroup(s.pid, "TERM")
		if isNoProcess(err) {
			close(s.killDone)
			return
		}
		go func() {
			defer close(s.killDone)
			deadline := time.Now().Add(500 * time.Millisecond)
			for time.Now().Before(deadline) {
				if isNoProcess(killProcessGroup(s.pid, "")) {
					return
				}
				time.Sleep(20 * time.Millisecond)
			}
			_ = killProcessGroup(s.pid, "KILL")
		}()
	})
}

func (s *session) wait() {
	err := s.cmd.Wait()
	// A shell that exits must not leave its ordinary process-group children owned
	// by nobody. Deliberately setsid-detached daemons require their own service lifecycle.
	s.stop("TERM", false)
	<-s.killDone
	if !s.tty {
		s.mu.Lock()
		if !s.inputClosed {
			s.inputClosed = true
			_ = s.input.Close()
		}
		s.mu.Unlock()
	}
	select {
	case <-s.readDone:
	case <-time.After(150 * time.Millisecond):
		_ = s.output.Close()
		<-s.readDone
	}
	_ = s.output.Close()
	s.mu.Lock()
	code := s.cmd.ProcessState.ExitCode()
	s.exitCode = &code
	s.signal = exitSignal(s.cmd)
	if err != nil {
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) {
			s.waitError = err.Error()
		}
	}
	s.finishedAt = time.Now().UTC()
	s.mu.Unlock()
	close(s.done)
	s.wake()
}

func (s *session) acquire(ctx context.Context) error {
	select {
	case s.interact <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
func (s *session) release() { <-s.interact }

func completeUTF8Prefix(p []byte) int {
	n := len(p)
	if n == 0 {
		return 0
	}
	start := n - 1
	for start > 0 && start >= n-4 && p[start]&0xc0 == 0x80 {
		start--
	}
	if !utf8.FullRune(p[start:]) {
		return start
	}
	return n
}

func (s *session) snapshotLocked() map[string]any {
	// Command metadata must stay small when all 64 retained sessions are listed.
	// Keep the execution command and its idempotency fingerprint unchanged.
	const maxCommandPreviewBytes = 4 << 10
	command := s.command
	commandTruncated := len(command) > maxCommandPreviewBytes
	if commandTruncated {
		prefix := []byte(command[:maxCommandPreviewBytes])
		command = string(prefix[:completeUTF8Prefix(prefix)])
	}
	o := map[string]any{"session_id": s.id, "pid": s.pid, "running": s.finishedAt.IsZero(), "tty": s.tty, "started_at": s.startedAt, "cwd": s.cwd, "command": command, "command_truncated": commandTruncated, "command_bytes": len(s.command), "buffered_bytes": len(s.pending), "dropped_bytes_total": s.totalDropped + s.dropped, "timed_out": s.timedOut}
	if s.inputPending {
		o["stdin_pending"] = true
	}
	if s.exitCode != nil {
		o["exit_code"] = *s.exitCode
	}
	if s.signal != "" {
		o["signal"] = s.signal
	}
	if s.waitError != "" {
		o["wait_error"] = s.waitError
	}
	if !s.finishedAt.IsZero() {
		o["finished_at"] = s.finishedAt
	}
	return o
}
func (s *session) drainLocked(spec drainSpec) map[string]any {
	end := len(s.pending)
	if s.finishedAt.IsZero() {
		end = completeUTF8Prefix(s.pending)
	}
	var text string
	var returned, skipped int
	if spec.mode != outputStream && end > spec.max {
		head := 0
		if spec.mode == outputHeadTail {
			head = completeUTF8Prefix(s.pending[:spec.max/4])
		}
		tail := end - (spec.max - head)
		for tail < end && s.pending[tail]&0xc0 == 0x80 {
			tail++
		}
		skipped = tail - head
		marker := fmt.Sprintf("[... %d bytes skipped ...]\n", skipped)
		if head > 0 {
			marker = "\n" + marker
		}
		text = string(s.pending[:head]) + marker + string(s.pending[tail:end])
		returned = head + end - tail
		s.pending = s.pending[end:]
	} else {
		n := min(len(s.pending), spec.max)
		if n < len(s.pending) || s.finishedAt.IsZero() {
			n = completeUTF8Prefix(s.pending[:n])
		}
		text = string(s.pending[:n])
		returned = n
		s.pending = s.pending[n:]
	}
	text = strings.ToValidUTF8(text, string(utf8.RuneError))
	if spec.clean {
		text = cleanTerminalText(text)
	}
	out := s.snapshotLocked()
	out["output"] = text
	out["output_bytes"] = returned
	if spec.mode != outputStream {
		out["skipped_bytes"] = skipped
	}
	out["dropped_bytes"] = s.dropped
	out["truncated"] = s.dropped > 0
	out["has_more_output"] = len(s.pending) > 0
	s.totalDropped += s.dropped
	s.dropped = 0
	return out
}

type pollMode uint8

const (
	waitForOutput pollMode = iota
	waitForExit
	// waitForExitOnly is write_stdin's explicit wait_for_exit: neither new
	// output nor a PTY ends the wait, only exit, the deadline or a full
	// stream-mode budget.
	waitForExitOnly
)

func (s *session) poll(ctx context.Context, yield time.Duration, spec drainSpec, mode pollMode) (map[string]any, error) {
	if err := s.acquire(ctx); err != nil {
		return nil, fmt.Errorf("session %s remains available: %w", s.id, err)
	}
	defer s.release()
	return s.pollLocked(ctx, yield, spec, mode)
}
func (s *session) pollLocked(ctx context.Context, yield time.Duration, spec drainSpec, mode pollMode) (map[string]any, error) {
	t := time.NewTimer(yield)
	defer t.Stop()
	for {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("session %s remains available; call cancellation does not stop the command: %w", s.id, err)
		}
		s.mu.Lock()
		// exec_command should collect a short command's complete result, not
		// return on its first banner while the process is still running. PTYs
		// and write_stdin return on readable output so prompts remain responsive.
		// A full output budget also yields early instead of accumulating output
		// for the whole wait and needlessly overflowing the bounded buffer;
		// tail and head_tail skip the excess anyway, so they keep waiting.
		readable := len(s.pending) > 0 && completeUTF8Prefix(s.pending) > 0
		full := readable && spec.mode == outputStream && len(s.pending) >= spec.max
		var ready bool
		switch {
		case !s.finishedAt.IsZero():
			ready = true
		case mode == waitForOutput:
			ready = readable
		case mode == waitForExit:
			ready = readable && s.tty || full
		default:
			ready = full
		}
		if ready || yield == 0 {
			out := s.drainLocked(spec)
			s.mu.Unlock()
			return out, nil
		}
		s.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("session %s remains available; call cancellation does not stop the command: %w", s.id, ctx.Err())
		case <-s.notify:
		case <-s.done:
		case <-t.C:
			s.mu.Lock()
			out := s.drainLocked(spec)
			s.mu.Unlock()
			return out, nil
		}
	}
}

func (r *Runtime) owned(principal, id string) (*session, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	s, ok := r.sessions[id]
	if !ok || s.principal != principal {
		return nil, errors.New("unknown session for this principal")
	}
	return s, nil
}

func (r *Runtime) writeStdin(ctx context.Context, principal string, in StdinInput) (protocol.Result, error) {
	yield, max, err := outputOptions(in.YieldTimeMS, in.MaxOutputBytes)
	if err != nil {
		return protocol.Result{}, err
	}
	spec, err := newDrainSpec(max, in.OutputMode, in.CleanANSI)
	if err != nil {
		return protocol.Result{}, err
	}
	if len(in.Chars) > 65536 {
		return protocol.Result{}, errors.New("stdin input exceeds 64 KiB")
	}
	if in.Signal != "" && in.Signal != "INT" && in.Signal != "TERM" && in.Signal != "KILL" {
		return protocol.Result{}, errors.New("signal must be INT, TERM or KILL")
	}
	if (in.Rows == 0) != (in.Cols == 0) || in.Rows < 0 || in.Rows > 500 || in.Cols < 0 || in.Cols > 500 {
		return protocol.Result{}, errors.New("rows and cols must both be between 1 and 500")
	}
	s, err := r.owned(principal, in.SessionID)
	if err != nil {
		return protocol.Result{}, err
	}
	if err = s.acquire(ctx); err != nil {
		return protocol.Result{}, err
	}
	defer s.release()
	s.mu.Lock()
	finished := !s.finishedAt.IsZero()
	inputClosed := s.inputClosed
	inputPending := s.inputPending
	s.mu.Unlock()
	if (in.Chars != "" || in.Signal != "" || in.CloseStdin || in.Rows > 0) && finished {
		return protocol.Result{}, errors.New("session has already exited; poll without input to read its remaining output")
	}
	if in.Rows > 0 {
		if !s.tty {
			return protocol.Result{}, errors.New("cannot resize a piped session")
		}
		if err = resizePTY(s.output, in.Rows, in.Cols); err != nil {
			return protocol.Result{}, err
		}
	}
	if in.Signal != "" {
		switch in.Signal {
		case "INT":
			err = killProcessGroup(s.pid, "INT")
		case "TERM", "KILL":
			s.stop(in.Signal, false)
		}
		if err != nil && !isNoProcess(err) {
			return protocol.Result{}, err
		}
	}
	queued := false
	if in.Chars != "" || in.CloseStdin {
		if inputClosed {
			return protocol.Result{}, errors.New("stdin is closed")
		}
		if inputPending {
			return protocol.Result{}, errors.New("earlier stdin input is still waiting for the process to read it; the session is still running. Poll without chars until stdin_pending is absent, then send more input or close stdin")
		}
		chars := in.Chars
		if in.CloseStdin && s.tty {
			chars += "\x04"
		}
		if chars != "" {
			if queued, err = s.writeInput(ctx, []byte(chars)); err != nil {
				return protocol.Result{}, err
			}
		}
		if queued && in.CloseStdin && !s.tty {
			return protocol.Result{}, errors.New("stdin input was queued but not yet read, so stdin was left open; the session is still running. Poll until stdin_pending is absent, then close stdin")
		}
		if in.CloseStdin && !s.tty {
			s.mu.Lock()
			s.inputClosed = true
			err = s.input.Close()
			s.mu.Unlock()
			if err != nil && !errors.Is(err, os.ErrClosed) {
				return protocol.Result{}, err
			}
		}
	}
	mode := waitForOutput
	if in.WaitForExit {
		mode = waitForExitOnly
	}
	out, err := s.pollLocked(ctx, yield, spec, mode)
	if err != nil {
		return protocol.Result{}, err
	}
	if queued {
		out["stdin_note"] = "the process did not read all input within 5 seconds; the rest stays queued in order and the process keeps running"
	}
	return protocol.JSONResult(out), nil
}

// stdinWait bounds how long one tool call waits for a child to read its input.
var stdinWait = 5 * time.Second

// writeInput delivers input like a terminal paste: a child that is busy and not
// reading yet keeps running, and the unread remainder stays queued in order.
// Only one write is outstanding, so later input cannot overtake it. It reports
// whether input is still queued after the bounded wait.
func (s *session) writeInput(ctx context.Context, b []byte) (bool, error) {
	s.mu.Lock()
	s.inputPending = true
	s.mu.Unlock()
	finished := make(chan error, 1)
	go func() {
		_, err := s.input.Write(b)
		s.mu.Lock()
		s.inputPending = false
		s.mu.Unlock()
		s.wake()
		finished <- err
	}()
	t := time.NewTimer(stdinWait)
	defer t.Stop()
	select {
	case err := <-finished:
		return false, err
	case <-ctx.Done():
		return true, fmt.Errorf("call cancelled while session %s had not read all input; the input stays queued and the session is still running: %w", s.id, ctx.Err())
	case <-t.C:
		return true, nil
	}
}

func (r *Runtime) listProcesses(principal string) protocol.Result {
	r.mu.Lock()
	ss := make([]*session, 0, len(r.sessions))
	for _, s := range r.sessions {
		if s.principal == principal {
			ss = append(ss, s)
		}
	}
	r.mu.Unlock()
	sort.Slice(ss, func(i, j int) bool { return ss[i].startedAt.Before(ss[j].startedAt) })
	items := make([]map[string]any, 0, len(ss))
	for _, s := range ss {
		s.mu.Lock()
		items = append(items, s.snapshotLocked())
		s.mu.Unlock()
	}
	return protocol.JSONResult(map[string]any{"sessions": items, "retention_seconds": int(retention.Seconds())})
}
func (r *Runtime) terminate(ctx context.Context, principal string, in TerminateInput) (protocol.Result, error) {
	if in.Signal == "" {
		in.Signal = "TERM"
	}
	if in.Signal != "TERM" && in.Signal != "KILL" {
		return protocol.Result{}, errors.New("signal must be TERM or KILL")
	}
	s, err := r.owned(principal, in.SessionID)
	if err != nil {
		return protocol.Result{}, err
	}
	s.stop(in.Signal, false)
	select {
	case <-s.done:
	case <-ctx.Done():
		return protocol.Result{}, fmt.Errorf("stop requested for session %s: %w", s.id, ctx.Err())
	case <-time.After(2 * time.Second):
	}
	out, err := s.poll(ctx, 0, drainSpec{max: 65536}, waitForOutput)
	if err != nil {
		return protocol.Result{}, err
	}
	return protocol.JSONResult(out), nil
}
