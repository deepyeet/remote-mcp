// Package host executes tools with the ordinary privileges of its OS account.
package host

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/deepyeet/remote-mcp/internal/codeidx"
	"github.com/deepyeet/remote-mcp/internal/lsp"
	"github.com/deepyeet/remote-mcp/internal/protocol"
)

const (
	maxSessions            = 64
	maxRunning             = 16
	maxRunningPerPrincipal = 8
	maxBufferBytes         = 1 << 20
	maxFileBytes           = 1 << 20
	retention              = 30 * time.Minute
	requestRetention       = 24 * time.Hour
	maxRequestRecords      = 4096
)

type Runtime struct {
	// startedAt tells a caller that lost a response whether the server, and
	// with it every session, restarted since.
	startedAt time.Time
	deviceID  string
	mu        sync.Mutex
	sessions  map[string]*session
	requests  map[string]requestRecord
	closed    bool
	cwd       string
	user      *user.User
	hostname  string
	filesMu   sync.Mutex
	calls     chan struct{}
	stop      chan struct{}
	disabled  map[string]bool
	features  Features
	codeIdx   *codeidx.Manager
	lsp       *lsp.Manager
}

// SetDisabledTools removes tools from this instance server-side: they
// are neither advertised nor callable. Unknown names are an error so a
// typo in config fails closed at startup instead of silently leaving a
// mutating tool enabled. extraKnown names tools owned by other packs
// (the 21 document/job tools): disabling one is valid config, it just
// has no host-side effect beyond this runtime remembering the name.
func (r *Runtime) SetDisabledTools(names []string, extraKnown ...string) error {
	known := map[string]bool{}
	for _, t := range Tools() {
		known[t.Name] = true
	}
	for _, name := range extraKnown {
		known[name] = true
	}
	disabled := map[string]bool{}
	for _, n := range names {
		if !known[n] {
			return fmt.Errorf("disabled_tools: unknown tool %q", n)
		}
		disabled[n] = true
	}
	r.mu.Lock()
	r.disabled = disabled
	r.mu.Unlock()
	return nil
}

type requestRecord struct {
	SessionID, Fingerprint string
	ExpiresAt              time.Time
}

func New() (*Runtime, error) { return NewForDevice("local") }

// NewForDevice records the registered node ID for device_info. It does not
// change the process account or grant permissions; those come from the OS.
func NewForDevice(deviceID string) (*Runtime, error) {
	if deviceID == "" {
		deviceID = "local"
	}
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" && runtime.GOOS != "windows" {
		return nil, errors.New("remote-mcp supports Linux, macOS and Windows")
	}
	cwd, err := os.Getwd()
	if err != nil {
		return nil, err
	}
	u, err := user.Current()
	if err != nil {
		return nil, fmt.Errorf("current OS account: %w", err)
	}
	// Process authority follows the effective UID. Most service launches have
	// matching real/effective UIDs; handle the other case without advertising the
	// unprivileged real account for a privileged executor.
	if runtime.GOOS != "windows" && u.Uid != strconv.Itoa(os.Geteuid()) {
		u, err = user.LookupId(strconv.Itoa(os.Geteuid()))
		if err != nil {
			return nil, fmt.Errorf("effective OS account: %w", err)
		}
	}
	hostname, err := os.Hostname()
	if err != nil {
		return nil, err
	}
	r := &Runtime{startedAt: time.Now().UTC(), deviceID: deviceID, sessions: map[string]*session{}, requests: map[string]requestRecord{}, cwd: cwd, user: u, hostname: hostname, calls: make(chan struct{}, 32), stop: make(chan struct{})}
	go r.reap()
	return r, nil
}

func (r *Runtime) Info(deviceID string) protocol.Device {
	if deviceID == "" {
		deviceID = r.deviceID
	}
	return protocol.Device{ID: deviceID, Hostname: r.hostname, OS: runtime.GOOS, Arch: runtime.GOARCH, Username: r.user.Username, UID: strconv.Itoa(os.Getuid()), EUID: strconv.Itoa(os.Geteuid()), Home: r.user.HomeDir, Version: protocol.Version, Online: true}
}

func (r *Runtime) Close() error {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil
	}
	r.closed = true
	close(r.stop)
	if r.codeIdx != nil {
		r.codeIdx.Close()
		r.codeIdx = nil
	}
	lspMgr := r.lsp
	r.lsp = nil
	ss := make([]*session, 0, len(r.sessions))
	for _, s := range r.sessions {
		ss = append(ss, s)
	}
	r.mu.Unlock()
	if lspMgr != nil {
		lspMgr.Close()
	}
	for _, s := range ss {
		s.stop("TERM", false)
	}
	for _, s := range ss {
		select {
		case <-s.done:
		case <-time.After(3 * time.Second):
			s.stop("KILL", false)
		}
	}
	return nil
}

func (r *Runtime) reap() {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-r.stop:
			return
		case now := <-t.C:
			r.mu.Lock()
			r.pruneLocked(now)
			r.mu.Unlock()
		}
	}
}

// Busy reports a tool call in progress or a managed process still running;
// restarting the node would interrupt either.
func (r *Runtime) Busy() bool {
	if len(r.calls) > 0 {
		return true
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, s := range r.sessions {
		s.mu.Lock()
		running := s.finishedAt.IsZero()
		s.mu.Unlock()
		if running {
			return true
		}
	}
	return false
}

func (r *Runtime) pruneLocked(now time.Time) {
	for id, s := range r.sessions {
		s.mu.Lock()
		expired := !s.finishedAt.IsZero() && now.Sub(s.finishedAt) > retention
		s.mu.Unlock()
		if expired {
			r.forgetLocked(id, now)
		}
	}
	for id, rec := range r.requests {
		if _, ok := r.sessions[rec.SessionID]; !ok && now.After(rec.ExpiresAt) {
			delete(r.requests, id)
		}
	}
}

// Keep request tombstones after recycling sessions: an old retry must not silently
// execute the command again simply because its output has already been consumed.
func (r *Runtime) forgetLocked(id string, now time.Time) {
	delete(r.sessions, id)
	for key, rec := range r.requests {
		if rec.SessionID == id {
			rec.ExpiresAt = now.Add(requestRetention)
			r.requests[key] = rec
		}
	}
}

func (r *Runtime) recycleCompletedLocked() {
	if len(r.sessions) < maxSessions {
		return
	}
	var oldest *session
	for _, s := range r.sessions {
		s.mu.Lock()
		available := !s.finishedAt.IsZero() && s.unread() == 0
		s.mu.Unlock()
		if available && (oldest == nil || s.startedAt.Before(oldest.startedAt)) {
			oldest = s
		}
	}
	if oldest != nil {
		r.forgetLocked(oldest.id, time.Now())
	}
}

func decodeArgs(raw json.RawMessage, out any) error {
	if len(raw) == 0 {
		raw = []byte("{}")
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return errors.New("tool arguments must be a JSON object")
	}
	if len(raw) > 3<<20 {
		return errors.New("tool arguments exceed 3 MiB")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(out); err != nil {
		return fmt.Errorf("invalid arguments: %w", err)
	}
	var extra any
	if err := d.Decode(&extra); err != io.EOF {
		return errors.New("expected one JSON argument object")
	}
	return nil
}

func (r *Runtime) Call(ctx context.Context, principal, name string, raw json.RawMessage) (protocol.Result, error) {
	if principal == "" || len(principal) > 256 {
		return protocol.Result{}, errors.New("a nonempty authenticated principal is required")
	}
	if err := ctx.Err(); err != nil {
		return protocol.Result{}, err
	}
	select {
	case r.calls <- struct{}{}:
		defer func() { <-r.calls }()
	default:
		return protocol.Result{}, errors.New("device is busy; maximum concurrent tool calls reached")
	}
	r.mu.Lock()
	closed := r.closed
	disabled := r.disabled[name]
	r.mu.Unlock()
	if closed {
		return protocol.Result{}, errors.New("device runtime is stopping")
	}
	if disabled {
		return protocol.Result{}, fmt.Errorf("tool %q is disabled on this instance", name)
	}
	switch name {
	case "device_info":
		var in struct{}
		if err := decodeArgs(raw, &in); err != nil {
			return protocol.Result{}, err
		}
		groups, _ := os.Getgroups()
		return protocol.JSONResult(map[string]any{"device": r.Info(""), "uid": os.Getuid(), "euid": os.Geteuid(), "gid": os.Getgid(), "groups": groups, "cwd": r.cwd, "shell": r.defaultShell(), "authority": "native OS account; no additional filesystem roots; OS permissions and macOS privacy controls still apply"}), nil
	case "exec_command":
		var in ExecInput
		if err := decodeArgs(raw, &in); err != nil {
			return protocol.Result{}, err
		}
		return r.execCommand(ctx, principal, in)
	case "write_stdin":
		var in StdinInput
		if err := decodeArgs(raw, &in); err != nil {
			return protocol.Result{}, err
		}
		return r.writeStdin(ctx, principal, in)
	case "list_processes":
		var in struct{}
		if err := decodeArgs(raw, &in); err != nil {
			return protocol.Result{}, err
		}
		return r.listProcesses(principal), nil
	case "terminate_process":
		var in TerminateInput
		if err := decodeArgs(raw, &in); err != nil {
			return protocol.Result{}, err
		}
		return r.terminate(ctx, principal, in)
	case "read":
		var in ReadInput
		if err := decodeArgs(raw, &in); err != nil {
			return protocol.Result{}, err
		}
		return r.read(in)
	case "write_file":
		var in WriteInput
		if err := decodeArgs(raw, &in); err != nil {
			return protocol.Result{}, err
		}
		r.filesMu.Lock()
		defer r.filesMu.Unlock()
		if err := ctx.Err(); err != nil {
			return protocol.Result{}, err
		}
		return r.writeFile(in)
	case "apply_patch":
		var in PatchInput
		if err := decodeArgs(raw, &in); err != nil {
			return protocol.Result{}, err
		}
		r.filesMu.Lock()
		defer r.filesMu.Unlock()
		if err := ctx.Err(); err != nil {
			return protocol.Result{}, err
		}
		return r.applyPatch(in)
	case "move_path":
		var in MoveInput
		if err := decodeArgs(raw, &in); err != nil {
			return protocol.Result{}, err
		}
		r.filesMu.Lock()
		defer r.filesMu.Unlock()
		if err := ctx.Err(); err != nil {
			return protocol.Result{}, err
		}
		return r.movePath(in)
	case "search":
		var in SearchInput
		if err := decodeArgs(raw, &in); err != nil {
			return protocol.Result{}, err
		}
		return r.search(ctx, in)
	case "code_search":
		var in CodeSearchInput
		if err := decodeArgs(raw, &in); err != nil {
			return protocol.Result{}, err
		}
		return r.codeSearch(ctx, in)
	case "lsp_status":
		var in struct{}
		if err := decodeArgs(raw, &in); err != nil {
			return protocol.Result{}, err
		}
		return r.lspStatus(ctx)
	case "lsp_diagnostics":
		var in LSPDiagnosticsInput
		if err := decodeArgs(raw, &in); err != nil {
			return protocol.Result{}, err
		}
		return r.lspDiagnostics(ctx, in)
	case "lsp_navigate":
		var in LSPNavigateInput
		if err := decodeArgs(raw, &in); err != nil {
			return protocol.Result{}, err
		}
		return r.lspNavigate(ctx, in)
	case "lsp_rename":
		var in LSPRenameInput
		if err := decodeArgs(raw, &in); err != nil {
			return protocol.Result{}, err
		}
		return r.lspRename(ctx, in)
	case "view_image":
		var in ImageInput
		if err := decodeArgs(raw, &in); err != nil {
			return protocol.Result{}, err
		}
		return r.viewImage(in)
	case "host_overview":
		var in struct{}
		if err := decodeArgs(raw, &in); err != nil {
			return protocol.Result{}, err
		}
		return r.hostOverview(ctx), nil
	case "unit_status":
		var in UnitStatusInput
		if err := decodeArgs(raw, &in); err != nil {
			return protocol.Result{}, err
		}
		return r.unitStatus(ctx, in)
	case "unit_logs":
		var in UnitLogsInput
		if err := decodeArgs(raw, &in); err != nil {
			return protocol.Result{}, err
		}
		return r.unitLogs(ctx, in)
	case "docker_ps":
		var in struct{}
		if err := decodeArgs(raw, &in); err != nil {
			return protocol.Result{}, err
		}
		return r.dockerPS(ctx), nil
	case "docker_logs":
		var in DockerLogsInput
		if err := decodeArgs(raw, &in); err != nil {
			return protocol.Result{}, err
		}
		return r.dockerLogs(ctx, in)
	case "docker_stats":
		var in struct{}
		if err := decodeArgs(raw, &in); err != nil {
			return protocol.Result{}, err
		}
		return r.dockerStats(ctx), nil
	case "edit_block":
		var in EditBlockInput
		if err := decodeArgs(raw, &in); err != nil {
			return protocol.Result{}, err
		}
		r.filesMu.Lock()
		defer r.filesMu.Unlock()
		if err := ctx.Err(); err != nil {
			return protocol.Result{}, err
		}
		return r.editBlock(in)
	case "atomic_edit":
		var in AtomicEditInput
		if err := decodeArgs(raw, &in); err != nil {
			return protocol.Result{}, err
		}
		r.filesMu.Lock()
		defer r.filesMu.Unlock()
		if err := ctx.Err(); err != nil {
			return protocol.Result{}, err
		}
		return r.atomicEdit(in)
	case "read_multiple_files":
		var in ReadMultipleInput
		if err := decodeArgs(raw, &in); err != nil {
			return protocol.Result{}, err
		}
		return r.readMultipleFiles(in)
	case "tail_file":
		var in TailFileInput
		if err := decodeArgs(raw, &in); err != nil {
			return protocol.Result{}, err
		}
		return r.tailFile(in)
	case "git_status":
		var in GitStatusInput
		if err := decodeArgs(raw, &in); err != nil {
			return protocol.Result{}, err
		}
		return r.gitStatus(ctx, in)
	case "git_diff":
		var in GitDiffInput
		if err := decodeArgs(raw, &in); err != nil {
			return protocol.Result{}, err
		}
		return r.gitDiff(ctx, in)
	case "gpu_status":
		var in struct{}
		if err := decodeArgs(raw, &in); err != nil {
			return protocol.Result{}, err
		}
		return r.gpuStatus(ctx), nil
	case "http_probe":
		var in HTTPProbeInput
		if err := decodeArgs(raw, &in); err != nil {
			return protocol.Result{}, err
		}
		return r.httpProbe(ctx, in)
	case "unit_control":
		var in UnitControlInput
		if err := decodeArgs(raw, &in); err != nil {
			return protocol.Result{}, err
		}
		return r.unitControl(ctx, in)
	case "docker_inspect":
		var in DockerInspectInput
		if err := decodeArgs(raw, &in); err != nil {
			return protocol.Result{}, err
		}
		return r.dockerInspect(ctx, in)
	case "docker_control":
		var in DockerControlInput
		if err := decodeArgs(raw, &in); err != nil {
			return protocol.Result{}, err
		}
		return r.dockerControl(ctx, in)
	case "git_log":
		var in GitLogInput
		if err := decodeArgs(raw, &in); err != nil {
			return protocol.Result{}, err
		}
		return r.gitLog(ctx, in)
	case "git_show":
		var in GitShowInput
		if err := decodeArgs(raw, &in); err != nil {
			return protocol.Result{}, err
		}
		return r.gitShow(ctx, in)
	case "git_blame":
		var in GitBlameInput
		if err := decodeArgs(raw, &in); err != nil {
			return protocol.Result{}, err
		}
		return r.gitBlame(ctx, in)
	case "file_info":
		var in FileInfoInput
		if err := decodeArgs(raw, &in); err != nil {
			return protocol.Result{}, err
		}
		return r.fileInfo(ctx, in)
	case "directory_tree":
		var in DirectoryTreeInput
		if err := decodeArgs(raw, &in); err != nil {
			return protocol.Result{}, err
		}
		return r.directoryTree(in)
	case "copy_path":
		var in CopyPathInput
		if err := decodeArgs(raw, &in); err != nil {
			return protocol.Result{}, err
		}
		r.filesMu.Lock()
		defer r.filesMu.Unlock()
		if err := ctx.Err(); err != nil {
			return protocol.Result{}, err
		}
		return r.copyPath(in)
	case "create_directory":
		var in CreateDirectoryInput
		if err := decodeArgs(raw, &in); err != nil {
			return protocol.Result{}, err
		}
		r.filesMu.Lock()
		defer r.filesMu.Unlock()
		if err := ctx.Err(); err != nil {
			return protocol.Result{}, err
		}
		return r.createDirectory(in)
	case "journal_search":
		var in JournalSearchInput
		if err := decodeArgs(raw, &in); err != nil {
			return protocol.Result{}, err
		}
		return r.journalSearch(ctx, in)
	case "wait_for":
		var in WaitForInput
		if err := decodeArgs(raw, &in); err != nil {
			return protocol.Result{}, err
		}
		return r.waitFor(ctx, in)
	default:
		return protocol.Result{}, fmt.Errorf("unknown device tool %q", name)
	}
}

func (r *Runtime) defaultShell() string { return defaultShellPath() }

// path makes a tool path absolute without resolving it. The kernel must see
// every component: "link/.." is the parent of the symlink's target, not the
// directory containing the link, so lexical cleaning would select another file.
func (r *Runtime) path(value, cwd string) (string, error) {
	if value == "" {
		return "", errors.New("path must not be empty")
	}
	if strings.IndexByte(value, 0) >= 0 || strings.IndexByte(cwd, 0) >= 0 {
		return "", errors.New("path contains NUL")
	}
	expand := func(p string) string {
		if runtime.GOOS == "windows" {
			// Normalize separators; backslash is not a valid filename
			// character on Windows, so this cannot rename a real file.
			p = strings.ReplaceAll(p, `\`, "/")
		}
		if p == "~" {
			return r.user.HomeDir
		}
		if strings.HasPrefix(p, "~/") {
			return nativeJoin(r.user.HomeDir, p[2:])
		}
		return p
	}
	value = expand(value)
	cwd = expand(cwd)
	if cwd == "" {
		cwd = r.cwd
	}
	if !filepath.IsAbs(cwd) {
		cwd = nativeJoin(r.cwd, cwd)
	}
	if !filepath.IsAbs(value) {
		value = nativeJoin(cwd, value)
	}
	return tidyPath(value), nil
}

func nativeJoin(base, name string) string {
	if name == "" {
		return base
	}
	if strings.HasSuffix(base, "/") {
		return base + name
	}
	return base + "/" + name
}

// tidyPath removes only spellings that cannot change traversal: repeated
// slashes and interior "." components. It never interprets "..", and keeps a
// final "/" or "/." because both require the named object to be a directory.
func tidyPath(p string) string {
	parts := strings.Split(p, "/")
	kept := make([]string, 0, len(parts))
	for i, part := range parts {
		if part == "" || part == "." && i != len(parts)-1 {
			continue
		}
		kept = append(kept, part)
	}
	out := strings.Join(kept, "/")
	if strings.HasPrefix(p, "/") {
		out = "/" + out
	}
	if strings.HasSuffix(p, "/") && out != "/" {
		out += "/"
	}
	if out == "" {
		out = "."
	}
	return out
}

// nativeDir returns the directory component of an unresolved path without
// cleaning it, so creating parents follows the same traversal as the leaf.
func nativeDir(p string) string {
	trimmed := strings.TrimRight(p, "/")
	i := strings.LastIndexByte(trimmed, '/')
	if i < 0 {
		return "."
	}
	if i == 0 {
		return "/"
	}
	return trimmed[:i]
}

func hasDotDot(p string) bool {
	for _, part := range strings.Split(p, "/") {
		if part == ".." {
			return true
		}
	}
	return false
}

func obj(props map[string]any, required ...string) map[string]any {
	m := map[string]any{"type": "object", "properties": props, "additionalProperties": false}
	if len(required) > 0 {
		m["required"] = required
	}
	return m
}
func str(description string) map[string]any {
	return map[string]any{"type": "string", "description": description}
}
func integer(description string, min, max int) map[string]any {
	return map[string]any{"type": "integer", "description": description, "minimum": min, "maximum": max}
}
func boolean(description string) map[string]any {
	return map[string]any{"type": "boolean", "description": description}
}
func outputModeSchema() map[string]any {
	return map[string]any{"type": "string", "enum": []string{"stream", "tail", "head_tail"}, "description": "When more output is buffered than max_output_bytes: stream (default) returns the oldest bytes and keeps the rest for write_stdin; tail returns the newest bytes; head_tail returns the first quarter of the budget from the oldest bytes and the rest from the newest. tail and head_tail discard the bytes in between, mark the gap in output and report skipped_bytes"}
}
func cleanANSISchema() map[string]any {
	return boolean("Return plain text: strip ANSI escape sequences and control characters, apply backspaces, and keep only the final rewrite of lines redrawn with carriage returns, such as progress bars. Each call cleans the output it returns, so a line redrawn across two calls appears in both. output_bytes still counts raw bytes")
}

// Tools lets a node advertise the native tools this runtime executes,
// minus any disabled for this instance.
func (r *Runtime) Tools() []protocol.Tool {
	r.mu.Lock()
	disabled := r.disabled
	features := r.features
	r.mu.Unlock()
	if len(disabled) == 0 && features.CodeIndex && features.LSP {
		return Tools()
	}
	out := []protocol.Tool{}
	for _, t := range Tools() {
		if disabled[t.Name] {
			continue
		}
		if t.Name == "code_search" && !features.CodeIndex {
			continue
		}
		if strings.HasPrefix(t.Name, "lsp_") && !features.LSP {
			continue
		}
		out = append(out, t)
	}
	return out
}

func Tools() []protocol.Tool {
	return []protocol.Tool{
		{Name: "device_info", Description: "Report the native OS account, device, working directory and effective UID. No secrets or environment variables are dumped.", ReadOnly: true, InputSchema: obj(map[string]any{})},
		{Name: "exec_command", Description: "Run a shell command as the device's OS account. Returns a durable-in-node-memory session_id, bounded combined stdout/stderr and actual status. Poll with write_stdin. Network disconnect does not undo execution. Existing OS permissions and sudo policy apply. Sessions survive network reconnects, but not node restarts. The result reports offset and next_offset, absolute byte offsets into the session output; pass next_offset to write_stdin as since_offset to read on without removing anything. If a response was lost, repeating the call with the same request_id does not run the command again and returns output from the earliest retained byte. The command runs in its own process group: when its shell exits, times out or is terminated, processes left in that group (including `cmd &` and nohup jobs) are stopped. Keep a session open (timeout_seconds 0) or use the OS service manager (systemd-run, launchctl) for daemons; restarting the node service also stops them.", InputSchema: obj(map[string]any{
			"cmd": str("Shell command to execute"), "cwd": str("Native working directory; defaults to node startup directory"), "env": map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}, "description": "Overrides merged over the agent's inherited environment"}, "shell": str("Shell executable; default SHELL or /bin/sh"), "login": boolean("Use a login shell; defaults to false so explicit cwd/env are preserved"), "tty": boolean("Allocate an interactive POSIX PTY"), "yield_time_ms": integer("Wait for command completion or this deadline; default 1000, zero returns immediately. PTYs return on first output; a full output budget also returns early", 0, 30000), "timeout_seconds": integer("Kill the command's process group after this duration; default 3600; zero disables the execution deadline", 0, 86400), "max_output_bytes": integer("Output bytes returned per call; default 65536; unread bytes remain buffered", 1024, 262144), "output_mode": outputModeSchema(), "clean_ansi": cleanANSISchema(), "request_id": str("Optional idempotency key, max 128 characters, scoped to this principal. A repeat returns the output from the earliest retained byte. Tombstones remain for 24 hours after session recycling, with a 4096-key limit. Not durable across agent restarts")}, "cmd")},
		{Name: "write_stdin", Description: "Read new output or send input to an owned session. Without since_offset, reads drain only returned bytes. With since_offset (the next_offset of the previous result, or 0), output is returned from that offset and nothing is removed, so a lost response can be read again; such a poll without chars, signal, close_stdin or resize never delays other calls. About 256 KiB of delivered output is retained within a 1 MiB session cap; a since_offset older than that reports the gap in dropped_bytes. Input is never a reason to stop the process: if it does not read all input within 5 seconds, the rest stays queued in order and the result reports stdin_pending until it is read; send more input after that. Completed sessions expire after 30 minutes; completed sessions with fully consumed output may be recycled sooner under capacity pressure. Use signal for INT/TERM/KILL; close_stdin sends EOF.", InputSchema: obj(map[string]any{"session_id": str("Session returned by exec_command"), "chars": str("Input text, at most 64 KiB"), "signal": map[string]any{"type": "string", "enum": []string{"INT", "TERM", "KILL"}}, "close_stdin": boolean("Close piped stdin, or send Ctrl-D to a PTY"), "yield_time_ms": integer("Wait for new output (with wait_for_exit, for the process to exit); default 1000", 0, 30000), "max_output_bytes": integer("Maximum bytes to drain; default 65536", 1024, 262144), "since_offset": map[string]any{"type": "integer", "minimum": 0, "description": "Read from this absolute output offset without removing anything; normally the next_offset of the previous result"}, "coalesce_ms": integer("Once output is readable, keep collecting for this long, or until max_output_bytes fills, the command exits or yield_time_ms ends; default 0", 0, 5000), "wait_for_exit": boolean("Keep waiting up to yield_time_ms for the process to exit instead of returning on the first new output, also for a PTY. Returns early only on exit or, in stream mode, when max_output_bytes of output is buffered. Use for long builds and tests"), "output_mode": outputModeSchema(), "clean_ansi": cleanANSISchema(), "rows": integer("Resize PTY rows (provide with cols)", 1, 500), "cols": integer("Resize PTY columns (provide with rows)", 1, 500)}, "session_id")},
		{Name: "list_processes", Description: "List only the calling principal's managed command sessions and real running/exit state, with each session's request_id and end_offset (output bytes so far) and server_started_at. This is session ownership, not isolation between principals sharing the same OS account.", ReadOnly: true, InputSchema: obj(map[string]any{})},
		{Name: "terminate_process", Description: "Stop an owned command's POSIX process group with TERM followed by KILL after a grace period, or KILL immediately. Daemons which deliberately detach into another session are outside this process group.", InputSchema: obj(map[string]any{"session_id": str("Owned session identifier"), "signal": map[string]any{"type": "string", "enum": []string{"TERM", "KILL"}}}, "session_id")},
		{Name: "read", Description: "Read real OS paths as bounded text, base64 bytes, directory entries or metadata. Paths are resolved by the OS exactly as given: symlinks are followed and .. after a symlink names the parent of its target. Text line ranges scan at most 16 MiB from the start; tail_lines reads the end of a file of any size. Results report truncation. Regular files up to 16 MiB also report the sha256 of their whole content, for write_file expected_sha256. No approved-directory list.", ReadOnly: true, InputSchema: obj(map[string]any{"paths": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "minItems": 1, "maxItems": 16}, "cwd": str("Base for relative paths"), "start_line": integer("First text line, inclusive; default 1", 1, 10000000), "end_line": integer("Last text line, inclusive; zero means no line limit", 0, 10000000), "max_bytes": integer("Total returned content budget, default 65536; maximum 1 MiB", 1024, 1048576), "encoding": map[string]any{"type": "string", "enum": []string{"utf8", "base64"}}, "offset": map[string]any{"type": "integer", "minimum": 0, "description": "With encoding=base64, start at this byte offset, to read a file larger than max_bytes in chunks; the entry reports offset, and truncated while bytes remain"}, "tail_lines": integer("Return the last N lines of each text file instead of a line range, reading backward from the end, so files larger than 16 MiB such as logs work too. Reports lines and start_offset; when they exceed max_bytes, the newest whole lines that fit are returned with truncated=true. Not with start_line, end_line or base64", 1, maxTailLines)}, "paths")},
		{Name: "write_file", Description: "Write UTF-8 text or base64-decoded bytes to a native file. Existing files require overwrite=true, or append=true to add to them. Writes follow symlinks and OS permissions; failures report bytes actually written. Use apply_patch for contextual changes.", InputSchema: obj(map[string]any{"path": str("Native destination path"), "content": str("UTF-8 text or base64-encoded bytes, up to 1 MiB decoded"), "cwd": str("Base for relative paths"), "encoding": map[string]any{"type": "string", "enum": []string{"utf8", "base64"}}, "overwrite": boolean("Explicitly allow replacing the contents of an existing file"), "create_parents": boolean("Create missing parent directories"), "mode": str("Octal permissions for a new file, e.g. 0600; default 0644 before umask"), "expected_sha256": str("Replace the file only if its current content has this sha256, as reported by read or a previous write_file; requires overwrite=true. If the file changed, nothing is written and the error reports its current sha256"), "append": boolean("Add content to the end of an existing file instead of creating one, e.g. to upload a file larger than 1 MiB in chunks. Reports the new size and, up to 16 MiB, the whole file's sha256. Not with overwrite, create_parents, expected_sha256 or mode"), "expected_size": map[string]any{"type": "integer", "minimum": 0, "description": "With append, write only if the file currently has exactly this many bytes, so a repeated chunk is refused rather than written twice"}}, "path", "content")},
		{Name: "apply_patch", Description: "Apply a *** Begin Patch / *** End Patch textual patch with Add File, Update File, Delete File, optional Move to and @@ hunks. Context must match exactly and unambiguously after the previous hunk; an @@ anchor selects the first matching line. A hunk with only + lines appends at end of file, or directly after its @@ anchor. Update edits the existing file in place, keeping its owner, mode, hard links and attributes, and restores the original bytes if a write fails; Move to renames that same file. Unchanged lines keep their line endings. Delete File removes a file or symlink without reading it. All edits are validated before writing; a filesystem failure during commit reports completed paths. The multi-file patch is not a filesystem transaction.", InputSchema: obj(map[string]any{"patch": str("Patch text, up to 1 MiB"), "cwd": str("Base for relative patch paths")}, "patch")},
		{Name: "move_path", Description: "Rename a file, directory or symlink within one filesystem, like mv without copying: the entry keeps its inode, owner, mode and hard links, and a final symlink is renamed, not followed. Never replaces an existing destination unless overwrite=true, which replaces it atomically like rename(2); a directory can replace only an empty directory. Fails across filesystems instead of copying. Parent directories must exist.", InputSchema: obj(map[string]any{"from": str("Existing native path"), "to": str("New native path"), "cwd": str("Base for relative paths"), "overwrite": boolean("Atomically replace an existing destination")}, "from", "to")},
		{Name: "search", Description: "Find files and search their contents without a shell; read-only. Without pattern, lists entries under path that match glob. With pattern (an RE2 regular expression, or a fixed string with literal), returns matching lines with line numbers, and with context_lines the lines around each match. Skips dot-named entries unless include_hidden; dependency and cache directories below path (node_modules, bower_components, __pycache__, Python virtual environments and CACHEDIR.TAG directories such as Rust target) unless include_dependencies, naming the ones skipped; binary files (NUL in the first 8 KiB) and files over 16 MiB, and does not follow symlinks. Results are bounded by max_results, max_bytes, 200000 visited entries and 20 seconds, and report truncation and skip counts. Uses normal OS file permissions.", ReadOnly: true, InputSchema: obj(map[string]any{"path": str("File or directory to search; default the working directory"), "cwd": str("Base for relative paths"), "pattern": str("RE2 regular expression matched against each line; omit to list files"), "literal": boolean("Treat pattern as a fixed string"), "case_insensitive": boolean("Match pattern case-insensitively"), "glob": str("Only paths matching this glob: *.go matches base names at any depth; a glob containing / matches the relative path, and ** spans directories, e.g. internal/**/*_test.go"), "exclude": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "maxItems": 32, "description": "Globs to skip, e.g. node_modules or build/**; matching directories are not descended"}, "include_hidden": boolean("Include dot-named files and directories such as .github (and .git)"), "include_dependencies": boolean("Also descend dependency and cache directories that are skipped by default. Naming one as path searches it either way"), "context_lines": integer("With pattern, also return up to this many lines before and after each match as before/after arrays; default 0. Lines already returned for the previous match are not repeated, and after stops before the next match", 0, 10), "max_depth": integer("Maximum directory depth below path; default 64; 1 covers only direct entries", 1, 64), "max_results": integer("Maximum matches or entries; default 200", 1, 2000), "max_bytes": integer("Approximate result budget in bytes; default 65536", 1024, 1048576)})},
		{Name: "code_search", Description: "Ranked multi-word code lookup inside a git repository, from an in-memory index refreshed on every call: BM25F over declarations (Go) or 40-line windows, symbol x4, path x3, body x1, test files x0.7. Query is words, not a pattern: identifiers match whole and by camelCase/snake_case parts, CJK text by character pairs. Returns repo_root, results (path, start_line, end_line, symbol, score, snippet), files_indexed, files_skipped, truncated, index_ms. Honours .gitignore; symlinks never followed; secret-named files and directories (.env*, *.env, *.pem, *.key, *credential*, *secret*, secrets/, credentials/, .netrc, ...) and binaries skipped and counted; nothing written to disk. Outside a git repository it errors: use search for exact text or regular expressions. Read-only; opt-in per instance (code_index.enabled).", ReadOnly: true, InputSchema: obj(map[string]any{"query": str("Words to rank by, 1-512 bytes, e.g. rollback concurrent write conflict"), "path": str("File or directory inside the repository to restrict to; default the working directory"), "cwd": str("Base for relative paths"), "glob": str("Only paths matching this glob: *.go matches base names at any depth; a glob containing / matches the relative path, and ** spans directories"), "max_results": integer("Maximum hits; default 10, maximum 50", 1, 50), "max_bytes": integer("Snippet byte budget across hits; default 16384, maximum 65536", 1024, 65536)}, "query")},
		{Name: "lsp_status", Description: "Report configured language servers (path, present, usable, version once run, install command) and running/stopped instances (root, state, memory, memory_limit cgroup/watchdog, uptime, restarts, last 2 KiB of stderr). Starts and executes nothing. Read-only; opt-in per instance (lsp.enabled).", ReadOnly: true, InputSchema: obj(map[string]any{})},
		{Name: "lsp_diagnostics", Description: "Pull diagnostics across every file of a language in a git repository under lsp.allowed_roots, git-dirty files first. The first complete unfiltered check sets a baseline; later checks mark items absent from the previous baseline with new=true. Limits: 2000 files and 20s, reporting complete=false if hit or if files changed mid-sync. Read-only; opt-in per instance (lsp.enabled).", ReadOnly: true, InputSchema: obj(map[string]any{"path": str("Repository directory or file; default cwd"), "cwd": str("Base for relative paths"), "language": map[string]any{"type": "string", "enum": []string{"go", "python", "typescript", "javascript"}, "description": "Language to check; auto-detected when unambiguous"}, "paths": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "maxItems": 64, "description": "Optional files or directories inside the repository to restrict results to; compares against baseline without replacing it"}, "severity": map[string]any{"type": "string", "enum": []string{"error", "warning", "info", "hint"}, "description": "Least severe level returned; default error"}, "max_results": integer("Maximum diagnostics returned; default 50, maximum 1000", 1, 1000)})},
		{Name: "lsp_navigate", Description: "Navigate code in a git repository under lsp.allowed_roots using the language server: definition, references, hover, document symbols, or workspace_symbols. Locations include their source line text and mark targets outside the repository with outside_repo=true. Specify symbol (identifier text on line) or 1-based character column. Read-only; opt-in per instance (lsp.enabled).", ReadOnly: true, InputSchema: obj(map[string]any{"action": map[string]any{"type": "string", "enum": []string{"definition", "references", "hover", "symbols", "workspace_symbols"}, "description": "Navigation query kind"}, "path": str("Source file inside the repository (required except workspace_symbols)"), "line": integer("1-based line number (required for definition, references, hover)", 1, 10000000), "symbol": str("Identifier text on line; if it occurs more than once, the error lists 1-based character columns"), "column": integer("1-based character column (code points); disambiguates symbol or locates position directly", 1, 1000000), "query": str("Search string for workspace_symbols"), "language": map[string]any{"type": "string", "enum": []string{"go", "python", "typescript", "javascript"}, "description": "Language (derived from path extension when omitted)"}, "cwd": str("Base for relative paths"), "max_results": integer("Maximum locations or symbols; default 50, maximum 500", 1, 500)}, "action")},
		{Name: "lsp_rename", Description: "Safely rename a symbol across a git repository under lsp.allowed_roots using the language server. Refuses resource operations, edits outside the repository or snapshot, symlinks, overlapping edits, and >200 files or >32 MiB. Commits through the hash-guarded multi-file commit engine (same result shape as atomic_edit with dry_run support and atomic_across_files=false), plus unrenamed_matches for whole-word uses of the old name in files the server did not edit (such as build-tag exclusions, comments, and strings). Opt-in per instance (lsp.enabled).", InputSchema: obj(map[string]any{"path": str("Source file inside the repository"), "line": integer("1-based line number", 1, 10000000), "symbol": str("Identifier text on line; required unless column is given"), "column": integer("1-based character column (code points)", 1, 1000000), "language": map[string]any{"type": "string", "enum": []string{"go", "python", "typescript", "javascript"}, "description": "Language (derived from path extension when omitted)"}, "new_name": str("Replacement identifier (non-empty, <=256 bytes, no whitespace, control chars or slashes)"), "dry_run": boolean("Plan and return diffs and unrenamed_matches without writing any file"), "cwd": str("Base for relative paths")}, "path", "line", "new_name")},
		{Name: "view_image", Description: "Return a PNG/JPEG/GIF image as MCP image content. Maximum 2 MiB file and 40 million pixels; no resizing. Uses normal OS file permissions.", ReadOnly: true, InputSchema: obj(map[string]any{"path": str("Native image path"), "cwd": str("Base for relative paths")}, "path")},
		{Name: "host_overview", Description: "One-call structured host snapshot, read-only and bounded: hostname/OS/arch, uptime, loadavg, memory, disk usage per real mount, failed systemd user units, top 5 processes by CPU (250ms sample) and by memory, listening TCP addresses (no process attribution), thermal zones. Partial failures appear in an errors field instead of failing the call.", ReadOnly: true, InputSchema: obj(map[string]any{})},
		{Name: "unit_status", Description: "Status of one systemd --user unit via systemctl show: LoadState, ActiveState, SubState, Result, ExecMainPID, ExecMainStatus, NRestarts, ActiveEnterTimestamp, UnitFileState. Read-only; user units only, never system units.", ReadOnly: true, InputSchema: obj(map[string]any{"name": str("User unit name, e.g. remote-mcp.service")}, "name")},
		{Name: "unit_logs", Description: "Recent journal lines for one systemd --user unit via journalctl --user. Read-only. If the account lacks journal access, returns available=false with the reason instead of fabricated logs.", ReadOnly: true, InputSchema: obj(map[string]any{"name": str("User unit name, e.g. remote-mcp.service"), "lines": integer("Lines to return; default 100, maximum 500", 1, 500)}, "name")},
		{Name: "docker_ps", Description: "List rootless Docker containers (all, including stopped) with image, state, status and ports. Read-only; returns available=false with the daemon error if unreachable.", ReadOnly: true, InputSchema: obj(map[string]any{})},
		{Name: "docker_logs", Description: "Tail a rootless Docker container's combined stdout/stderr log. Read-only, bounded lines.", ReadOnly: true, InputSchema: obj(map[string]any{"container": str("Container name or ID"), "lines": integer("Lines to return; default 100, maximum 500", 1, 500)}, "container")},
		{Name: "docker_stats", Description: "One-shot rootless Docker container resource stats: CPU percent, memory usage/percent, network and block IO, PIDs. Read-only; available=false if the daemon is unreachable.", ReadOnly: true, InputSchema: obj(map[string]any{})},
		{Name: "edit_block", Description: "Find/replace in a text file: old_string must occur exactly expected_replacements times (default 1, uniqueness enforced) or nothing is written. Atomic temp+rename install preserving mode; returns a bounded multi-hunk unified diff of the change (diff_truncated=true means display-only, not an applyable patch). Prefer over exec sed/perl for surgical edits.", InputSchema: obj(map[string]any{"path": str("Native file path"), "cwd": str("Base for relative paths"), "old_string": str("Exact text to replace, including enough context to be unique"), "new_string": str("Replacement text"), "expected_replacements": integer("Exact occurrence count required; default 1", 1, 10000)}, "path", "old_string", "new_string")},
		{Name: "atomic_edit", Description: "Hash-guarded multi-file find/replace over existing regular text files only (no create/delete/rename): each file requires expected_sha256 (from read) and one or more edits applied sequentially, old_string occurring exactly expected_replacements times (default 1). Caps: 32 files, 64 edits total, 4 MiB per file before and after. Refuses duplicate paths, final-component symlinks, hard-linked, setuid/setgid, binary/non-UTF-8 and non-regular files. All files are validated before anything is staged; new content and originals are staged as same-directory temps and fsynced, hash, identity, mode and owner re-verified immediately before each rename (a concurrent chmod/chown/write refuses the rename instead of being reverted), then directories fsynced. This is validated-then-committed with best-effort reverse rollback, not a filesystem transaction: rollback re-verifies each committed file still holds the installed sha256/inode/mode/owner before restoring its original, so a concurrent change is left in place as rollback_conflict (staged original kept and named) rather than clobbered. Results report atomic_across_files=false and per-path committed|rolled_back|rollback_failed|rollback_conflict|not_attempted, plus the sha256 known to be in place (omitted when unknown) and bounded multi-hunk diffs (diff_truncated=true means display-only, not an applyable patch). Rename install changes the inode; permission bits are preserved, ownership best-effort, xattrs/ACLs are not carried over. dry_run validates and returns would-be sha256/diffs, writing nothing. A writer racing the instant between re-verification and rename can still interleave.", InputSchema: obj(map[string]any{"cwd": str("Base for relative paths"), "dry_run": boolean("Validate and return would-be sha256/diffs without writing"), "files": map[string]any{"type": "array", "minItems": 1, "maxItems": 32, "items": obj(map[string]any{"path": str("Existing native file path"), "expected_sha256": str("Required: sha256 of the file's current content, as reported by read; a mismatch writes nothing and reports the current sha256"), "edits": map[string]any{"type": "array", "minItems": 1, "maxItems": 64, "items": obj(map[string]any{"old_string": str("Exact text to replace, including enough context to be unique"), "new_string": str("Replacement text"), "expected_replacements": integer("Exact occurrence count required; default 1", 1, 10000)}, "old_string", "new_string")}}, "path", "expected_sha256", "edits")}}, "files")},
		{Name: "read_multiple_files", Description: "Read up to 32 text files in one call, each capped by lines and bytes with a total output cap. Per-file content or error; binary files report an error. Read-only.", ReadOnly: true, InputSchema: obj(map[string]any{"paths": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "minItems": 1, "maxItems": 32}, "cwd": str("Base for relative paths"), "max_lines_per_file": integer("Default 200, maximum 2000", 1, 2000), "max_bytes_per_file": integer("Default 16384, maximum 262144", 256, 262144)}, "paths")},
		{Name: "tail_file", Description: "Last N lines of a text file via seek-from-end reads, byte-capped; works on files of any size. Read-only.", ReadOnly: true, InputSchema: obj(map[string]any{"path": str("Native file path"), "cwd": str("Base for relative paths"), "lines": integer("Default 100, maximum 10000", 1, 10000), "max_bytes": integer("Default 65536, maximum 262144", 256, 262144)}, "path")},
		{Name: "git_status", Description: "Structured git status (porcelain v2): branch, upstream, ahead/behind, staged/unstaged/untracked/conflicted counts and a capped file list. Read-only; available=false outside a repo.", ReadOnly: true, InputSchema: obj(map[string]any{"path": str("Repo directory; default cwd"), "cwd": str("Base for relative paths")})},
		{Name: "git_diff", Description: "Bounded git diff with --stat summary first; optional ref, staged flag and single-file filter. A single ref diffs that ref against the worktree (against the index when staged); a range A..B or A...B diffs the endpoints and cannot combine with staged. Server-side byte cap with truncation flagged. Read-only; available=false outside a repo or for an unresolvable ref.", ReadOnly: true, InputSchema: obj(map[string]any{"path": str("Repo directory; default cwd"), "cwd": str("Base for relative paths"), "ref": str("Single ref (diffed against the worktree, or the index when staged) or range A..B / A...B, e.g. HEAD~1, HEAD~1..HEAD"), "staged": boolean("Diff the index instead of the worktree; with a single ref, diff that ref against the index; cannot combine with a range"), "file": str("Repo-relative path filter"), "max_bytes": integer("Diff cap; default 32768, maximum 262144", 1024, 262144)})},
		{Name: "gpu_status", Description: "NVIDIA GPU status via nvidia-smi parsed structured: name, VRAM total/used/free, utilization, temperature, driver, and compute processes with per-process VRAM. Read-only; available=false when no GPU/driver. Works on WSL and Windows driver paths.", ReadOnly: true, InputSchema: obj(map[string]any{})},
		{Name: "http_probe", Description: "GET http://127.0.0.1:<port>/<path> only (loopback enforced, no external URLs, no redirect following): status, header subset, bounded body, elapsed ms. For local service health checks. Read-only.", ReadOnly: true, InputSchema: obj(map[string]any{"port": integer("Loopback TCP port", 1, 65535), "path": str("Absolute path, default /"), "timeout_ms": integer("Default 5000, maximum 30000", 100, 30000)}, "port")},
		{Name: "unit_control", Description: "Start/stop/restart/reload/enable/disable one systemd --user unit; returns resulting ActiveState/SubState. User units only, never system units. Refuses to stop/restart/disable the unit this server itself runs in.", InputSchema: obj(map[string]any{"name": str("User unit name, e.g. photo-sorter.service"), "action": map[string]any{"type": "string", "enum": []string{"start", "stop", "restart", "reload", "enable", "disable"}}}, "name", "action")},
		{Name: "docker_inspect", Description: "Structured rootless Docker container inspect: state/health, image, command, env KEY NAMES ONLY (values never returned), label keys, restart policy, mounts, networks, ports. Read-only.", ReadOnly: true, InputSchema: obj(map[string]any{"container": str("Container name or ID")}, "container")},
		{Name: "docker_control", Description: "Start/stop/restart one rootless Docker container with a graceful-stop timeout. No exec-into-container.", InputSchema: obj(map[string]any{"container": str("Container name or ID"), "action": map[string]any{"type": "string", "enum": []string{"start", "stop", "restart"}}, "timeout_seconds": integer("Graceful stop timeout for stop/restart; default 10, maximum 120", 0, 120)}, "container", "action")},
		{Name: "git_log", Description: "Structured git log: hash, short hash, author, ISO date, subject per commit. Optional ref and file filter. Read-only; available=false outside a repo.", ReadOnly: true, InputSchema: obj(map[string]any{"path": str("Repo directory; default cwd"), "cwd": str("Base for relative paths"), "limit": integer("Commits to return; default 20, maximum 200", 1, 200), "ref": str("Ref to log from, e.g. HEAD~5 or a branch"), "file": str("Repo-relative path filter")})},
		{Name: "git_show", Description: "One commit's header, --stat and byte-capped diff. Read-only.", ReadOnly: true, InputSchema: obj(map[string]any{"path": str("Repo directory; default cwd"), "cwd": str("Base for relative paths"), "ref": str("Commit ref, e.g. HEAD or a hash"), "max_bytes": integer("Diff cap; default 32768, maximum 262144", 1024, 262144)}, "ref")},
		{Name: "git_blame", Description: "Per-line blame for a repo file (commit, author, date, summary, content), range capped at 500 lines. Read-only.", ReadOnly: true, InputSchema: obj(map[string]any{"path": str("Repo directory; default cwd"), "cwd": str("Base for relative paths"), "file": str("Repo-relative file path"), "start_line": integer("First line; default 1", 1, 10000000), "end_line": integer("Last line; default start+499 (500-line cap)", 1, 10000000)}, "file")},
		{Name: "file_info", Description: "Metadata for up to 32 paths: exists, mode, size, mtime, symlink target, uid/gid/inode/hard links. Missing paths report exists=false instead of failing. With sha256=true, regular files also report their sha256 (symlinks, directories and special files are never opened; at most 16 MiB per file and 64 MiB per call in path order, otherwise sha256_skipped gives the reason). Read-only.", ReadOnly: true, InputSchema: obj(map[string]any{"paths": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "minItems": 1, "maxItems": 32}, "cwd": str("Base for relative paths"), "sha256": boolean("Also hash regular files: max 16 MiB each, 64 MiB per call in path order; unhashed entries report sha256_skipped (symlink, directory, special, too large, budget, missing, error)")}, "paths")},
		{Name: "directory_tree", Description: "Nested directory listing with sizes/modes/symlink targets, depth and entry caps, truncation flagged. Does not follow symlinked directories. Read-only.", ReadOnly: true, InputSchema: obj(map[string]any{"path": str("Directory; default cwd"), "cwd": str("Base for relative paths"), "max_depth": integer("Default 3, maximum 8", 1, 8), "max_entries": integer("Default 500, maximum 5000", 1, 5000)})},
		{Name: "copy_path", Description: "Copy a regular file preserving mode and mtime; recursive=true copies a directory tree (caps: 10000 files, 512 MiB total). Never overwrites unless overwrite=true (atomic rename; breaks hardlinks to the old destination). Symlinks are refused, not followed.", InputSchema: obj(map[string]any{"from": str("Existing native path"), "to": str("Destination native path; parent must exist"), "cwd": str("Base for relative paths"), "overwrite": boolean("Replace existing destination files"), "recursive": boolean("Copy a directory tree")}, "from", "to")},
		{Name: "create_directory", Description: "Create a directory; parents=true creates missing ancestors. Reports already_existed instead of failing when present.", InputSchema: obj(map[string]any{"path": str("Native directory path"), "cwd": str("Base for relative paths"), "parents": boolean("Create missing parent directories"), "mode": str("Octal permissions, e.g. 0755; default 0755 before umask")}, "path")},
		{Name: "journal_search", Description: "Search the systemd journal (user journal by default; user=false for system, needs journal group): RE2 pattern, unit, priority, since/until, bounded lines. Read-only; available=false without journal access.", ReadOnly: true, InputSchema: obj(map[string]any{"pattern": str("RE2 regexp matched against each line"), "unit": str("Restrict to one unit"), "priority": str("0-7, range like 0..3, or err/warning/notice/info/debug"), "since": str("journalctl time, e.g. \"2026-12-23 10:00\" or \"-2h\""), "until": str("journalctl time"), "lines": integer("Lines to return; default 100, maximum 500", 1, 500), "user": boolean("User journal (default true); false = system journal")})},
		{Name: "wait_for", Description: "Block until one condition holds or timeout: file_pattern (RE2) appears in the tail/appends of path, a loopback TCP port accepts, or a systemd --user unit becomes active. Replaces sleep-poll loops. Read-only.", ReadOnly: true, InputSchema: obj(map[string]any{"file_pattern": str("RE2 regexp to watch for in path"), "path": str("File to watch with file_pattern"), "cwd": str("Base for relative paths"), "port": integer("Loopback TCP port to wait for", 1, 65535), "unit": str("User unit to wait until active"), "timeout_ms": integer("Default 30000, maximum 120000", 100, 120000)})},
	}
}
