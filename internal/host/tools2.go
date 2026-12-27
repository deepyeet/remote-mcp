package host

// Second-wave tools modeled on common open-source MCP servers
// (filesystem, git, systemd, docker, Desktop Commander):
// unit_control, docker_inspect, docker_control, git_log, git_show,
// git_blame, file_info, directory_tree, copy_path, create_directory,
// journal_search, wait_for. Bounded output; subprocesses argv-only,
// no shell. Mutating tools can be disabled per instance via the
// disabled_tools config list (see Runtime.SetDisabledTools).

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/deepyeet/remote-mcp/internal/protocol"
)

// --- unit_control ---

type UnitControlInput struct {
	Name   string `json:"name"`
	Action string `json:"action"`
}

var unitActions = map[string]bool{
	"start": true, "stop": true, "restart": true,
	"reload": true, "enable": true, "disable": true,
}

func (r *Runtime) unitControl(ctx context.Context, in UnitControlInput) (protocol.Result, error) {
	if runtime.GOOS == "windows" {
		return protocol.JSONResult(map[string]any{"available": false, "unit": in.Name, "error": "systemd user units do not exist on Windows"}), nil
	}
	if err := validateUnitName(in.Name); err != nil {
		return protocol.Result{}, err
	}
	if !unitActions[in.Action] {
		return protocol.Result{}, fmt.Errorf("action must be start, stop, restart, reload, enable or disable, got %q", in.Action)
	}
	// Refuse to stop/restart/disable the unit this server runs in:
	// killing ourselves mid-call loses the result and the node.
	if in.Action != "start" && in.Action != "enable" {
		if protectedUnit(in.Name) {
			return protocol.Result{}, fmt.Errorf("refusing to %s %s: protected session/self unit; do it from outside (SSH) instead", in.Action, in.Name)
		}
	}
	stdout, stderr, _, err := runObserveCap(ctx, userEnv(), 60*time.Second, observeMaxOutput, "systemctl", "--user", in.Action, in.Name)
	out := map[string]any{
		"available": true, "unit": in.Name, "action": in.Action,
		"ok": err == nil,
	}
	if stdout != "" {
		out["stdout"] = truncate(stdout, 2000)
	}
	if err != nil {
		out["error"] = truncate(firstNonEmpty(stderr, err.Error()), 500)
		return protocol.JSONResult(out), nil
	}
	// Report resulting state so the caller need not poll separately.
	if status, serr := r.unitStatus(ctx, UnitStatusInput{Name: in.Name}); serr == nil {
		var fields map[string]any
		if json.Unmarshal(status.Data, &fields) == nil {
			out["active_state"] = fields["ActiveState"]
			out["sub_state"] = fields["SubState"]
			out["result"] = fields["Result"]
		}
	}
	return protocol.JSONResult(out), nil
}

// selfUnitName returns the systemd user unit this process runs in,
// from /proc/self/cgroup, or "" when not under systemd.
func selfUnitName() string {
	data, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		// 0::/user.slice/user-1000.slice/user@1000.service/app.slice/remote-mcp.service
		parts := strings.Split(line, "/")
		for i := len(parts) - 1; i >= 0; i-- {
			name := parts[i]
			if strings.HasSuffix(name, ".service") && !strings.HasPrefix(name, "user@") {
				return name
			}
		}
	}
	return ""
}

// protectedUnit names units whose stop/restart/reload/disable would
// kill this server or the whole user session.
func protectedUnit(name string) bool {
	// systemctl resolves suffix-less names to .service; normalize
	// before matching so "dbus" cannot slip past "dbus.service".
	normalized := name
	if !strings.Contains(normalized, ".") {
		normalized += ".service"
	}
	if strings.HasSuffix(normalized, ".slice") {
		return true
	}
	base := strings.TrimSuffix(normalized, ".service")
	if strings.HasPrefix(base, "user@") {
		return true
	}
	switch normalized {
	case "default.target", "dbus.service", "dbus.socket",
		"systemd-journald.service", "basic.target", "sockets.target",
		"timers.target", "paths.target", "shutdown.target", "exit.target":
		return true
	}
	if self := selfUnitName(); self != "" &&
		(normalized == self || base == strings.TrimSuffix(self, ".service")) {
		return true
	}
	return false
}

// --- docker_inspect / docker_control ---

type DockerInspectInput struct {
	Container string `json:"container"`
}

type DockerControlInput struct {
	Container string `json:"container"`
	Action    string `json:"action"`
	Timeout   *int   `json:"timeout_seconds,omitempty"`
}

var dockerActions = map[string]bool{"start": true, "stop": true, "restart": true}

// envKeys returns only the names from KEY=value entries: values may be
// secrets and inspect must not become a credential dump.
func envKeys(env []string) []string {
	keys := []string{}
	for _, e := range env {
		if k, _, ok := strings.Cut(e, "="); ok {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	return keys
}

func (r *Runtime) dockerInspect(ctx context.Context, in DockerInspectInput) (protocol.Result, error) {
	if runtime.GOOS == "windows" {
		return protocol.JSONResult(map[string]any{"available": false, "container": in.Container, "error": "rootless Docker tools are Linux/WSL only"}), nil
	}
	if err := validateContainerName(in.Container); err != nil {
		return protocol.Result{}, err
	}
	stdout, stderr, inspectTruncated, err := runObserveCap(ctx, dockerEnv(), observeTimeout, 4<<20, "docker", "inspect", in.Container)
	if err != nil {
		return dockerUnavailable(stderr, err), nil
	}
	var raw []map[string]any
	if inspectTruncated {
		return protocol.JSONResult(map[string]any{"available": false, "container": in.Container, "error": "docker inspect output exceeds 4 MiB cap"}), nil
	}
	if err := json.Unmarshal([]byte(stdout), &raw); err != nil || len(raw) == 0 {
		return protocol.JSONResult(map[string]any{"available": false, "container": in.Container, "error": "unparseable docker inspect output"}), nil
	}
	c := raw[0]
	out := map[string]any{"available": true, "container": in.Container}
	for _, k := range []string{"Id", "Name", "Created", "Image", "RestartCount", "Platform"} {
		if v, ok := c[k]; ok {
			if s, ok := v.(string); ok {
				out[k] = truncate(s, 300)
			} else {
				out[k] = v
			}
		}
	}
	if state, ok := c["State"].(map[string]any); ok {
		s := map[string]any{}
		for _, k := range []string{"Status", "Running", "Paused", "Restarting", "OOMKilled", "Dead", "Pid", "ExitCode", "StartedAt", "FinishedAt"} {
			if v, ok := state[k]; ok {
				s[k] = v
			}
		}
		if health, ok := state["Health"].(map[string]any); ok {
			s["HealthStatus"] = health["Status"]
		}
		out["State"] = s
	}
	if cfg, ok := c["Config"].(map[string]any); ok {
		cc := map[string]any{}
		for _, k := range []string{"Image", "User", "WorkingDir", "Hostname"} {
			if v, ok := cfg[k]; ok {
				cc[k] = v
			}
		}
		if cmd, ok := cfg["Cmd"].([]any); ok {
			parts := make([]string, 0, len(cmd))
			for _, p := range cmd {
				parts = append(parts, fmt.Sprint(p))
			}
			for i, part := range parts {
				if k, _, ok := strings.Cut(part, "="); ok && len(k) > 0 && !strings.Contains(k, "/") {
					parts[i] = k + "=<redacted>"
				}
				lower := strings.ToLower(part)
				if (strings.Contains(lower, "password") || strings.Contains(lower, "secret") ||
					strings.Contains(lower, "token")) && i+1 < len(parts) &&
					!strings.HasPrefix(parts[i+1], "-") {
					parts[i+1] = "<redacted>"
				}
			}
			cc["Cmd"] = truncate(strings.Join(parts, " "), 500)
		}
		if env, ok := cfg["Env"].([]any); ok {
			strs := make([]string, 0, len(env))
			for _, e := range env {
				strs = append(strs, fmt.Sprint(e))
			}
			cc["EnvKeys"] = envKeys(strs)
		}
		if labels, ok := cfg["Labels"].(map[string]any); ok {
			keys := make([]string, 0, len(labels))
			for k := range labels {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			cc["LabelKeys"] = keys
		}
		out["Config"] = cc
	}
	if hc, ok := c["HostConfig"].(map[string]any); ok {
		h := map[string]any{}
		for _, k := range []string{"NetworkMode", "Privileged", "ReadonlyRootfs", "Memory", "NanoCpus"} {
			if v, ok := hc[k]; ok {
				h[k] = v
			}
		}
		if rp, ok := hc["RestartPolicy"].(map[string]any); ok {
			h["RestartPolicy"] = rp["Name"]
		}
		out["HostConfig"] = h
	}
	if mounts, ok := c["Mounts"].([]any); ok {
		ms := []map[string]any{}
		for _, m := range mounts {
			if mm, ok := m.(map[string]any); ok && len(ms) < 32 {
				ms = append(ms, map[string]any{
					"Type": mm["Type"], "Source": truncate(fmt.Sprint(mm["Source"]), 300),
					"Destination": truncate(fmt.Sprint(mm["Destination"]), 300), "RW": mm["RW"],
				})
			}
		}
		out["Mounts"] = ms
	}
	if ns, ok := c["NetworkSettings"].(map[string]any); ok {
		if nets, ok := ns["Networks"].(map[string]any); ok {
			names := make([]string, 0, len(nets))
			for k := range nets {
				names = append(names, k)
			}
			sort.Strings(names)
			out["Networks"] = names
		}
		if ports, ok := ns["Ports"].(map[string]any); ok {
			ps := make([]string, 0, len(ports))
			for k := range ports {
				ps = append(ps, k)
			}
			sort.Strings(ps)
			out["Ports"] = ps
		}
	}
	return protocol.JSONResult(out), nil
}

func (r *Runtime) dockerControl(ctx context.Context, in DockerControlInput) (protocol.Result, error) {
	if runtime.GOOS == "windows" {
		return protocol.JSONResult(map[string]any{"available": false, "container": in.Container, "error": "rootless Docker tools are Linux/WSL only"}), nil
	}
	if err := validateContainerName(in.Container); err != nil {
		return protocol.Result{}, err
	}
	if !dockerActions[in.Action] {
		return protocol.Result{}, fmt.Errorf("action must be start, stop or restart, got %q", in.Action)
	}
	timeout := 10
	if in.Timeout != nil {
		timeout = *in.Timeout
	}
	if timeout < 0 || timeout > 120 {
		return protocol.Result{}, errors.New("timeout_seconds must be between 0 and 120")
	}
	args := []string{in.Action}
	if in.Action != "start" {
		args = append(args, "-t", strconv.Itoa(timeout))
	}
	args = append(args, in.Container)
	stdout, stderr, _, err := runObserveCap(ctx, dockerEnv(), time.Duration(timeout+30)*time.Second, observeMaxOutput, "docker", args...)
	out := map[string]any{
		"available": true, "container": in.Container,
		"action": in.Action, "ok": err == nil,
	}
	if stdout != "" {
		out["stdout"] = truncate(strings.TrimSpace(stdout), 500)
	}
	if err != nil {
		out["error"] = truncate(firstNonEmpty(stderr, err.Error()), 500)
	}
	return protocol.JSONResult(out), nil
}

// --- git_log / git_show / git_blame ---

type GitLogInput struct {
	Path  string `json:"path,omitempty"`
	Cwd   string `json:"cwd,omitempty"`
	Limit int    `json:"limit,omitempty"`
	Ref   string `json:"ref,omitempty"`
	File  string `json:"file,omitempty"`
}

type GitShowInput struct {
	Path     string `json:"path,omitempty"`
	Cwd      string `json:"cwd,omitempty"`
	Ref      string `json:"ref"`
	MaxBytes int    `json:"max_bytes,omitempty"`
}

type GitBlameInput struct {
	Path      string `json:"path,omitempty"`
	Cwd       string `json:"cwd,omitempty"`
	File      string `json:"file"`
	StartLine int    `json:"start_line,omitempty"`
	EndLine   int    `json:"end_line,omitempty"`
}

// validateGitRef rejects option injection and refspec tricks; refs are
// passed as a single argv element after "--" where git allows it, and
// rev arguments additionally must not start with '-'.
func validateGitRef(ref string) error {
	if ref == "" || len(ref) > 256 || strings.HasPrefix(ref, "-") ||
		strings.ContainsAny(ref, " \t\n\x00:\\") || strings.Contains(ref, "..") {
		return fmt.Errorf("invalid git ref %q", ref)
	}
	return nil
}

func (r *Runtime) gitLog(ctx context.Context, in GitLogInput) (protocol.Result, error) {
	limit := in.Limit
	if limit == 0 {
		limit = 20
	}
	if limit < 1 || limit > 200 {
		return protocol.Result{}, errors.New("limit must be between 1 and 200")
	}
	if in.Ref != "" {
		if err := validateGitRef(in.Ref); err != nil {
			return protocol.Result{}, err
		}
	}
	if err := validateGitFile(in.File); err != nil {
		return protocol.Result{}, err
	}
	dir, err := r.repoDir(in.Path, in.Cwd)
	if err != nil {
		return protocol.Result{}, err
	}
	// Unit-separator fields, record-separator terminated: subjects with
	// any punctuation survive parsing.
	format := "%H%x1f%h%x1f%an%x1f%aI%x1f%s%x1e"
	args := []string{"log", "--no-color", "-n", strconv.Itoa(limit), "--format=" + format}
	if in.Ref != "" {
		args = append(args, in.Ref)
	}
	if in.File != "" {
		args = append(args, "--", in.File)
	}
	stdout, stderr, err := runGit(ctx, dir, args...)
	if err != nil {
		return protocol.JSONResult(map[string]any{
			"available": false, "path": dir,
			"error": truncate(firstNonEmpty(stderr, err.Error()), 500),
		}), nil
	}
	commits := []map[string]any{}
	for _, rec := range strings.Split(stdout, "\x1e") {
		rec = strings.Trim(rec, "\n")
		if rec == "" {
			continue
		}
		f := strings.Split(rec, "\x1f")
		if len(f) < 5 {
			continue
		}
		commits = append(commits, map[string]any{
			"hash": f[0], "short": f[1], "author": truncate(f[2], 200),
			"date": f[3], "subject": truncate(f[4], 500),
		})
	}
	return protocol.JSONResult(map[string]any{
		"available": true, "path": dir, "commits": commits,
	}), nil
}

func (r *Runtime) gitShow(ctx context.Context, in GitShowInput) (protocol.Result, error) {
	if err := validateGitRef(in.Ref); err != nil {
		return protocol.Result{}, err
	}
	maxBytes := in.MaxBytes
	if maxBytes == 0 {
		maxBytes = 32768
	}
	if maxBytes < 1024 || maxBytes > 262144 {
		return protocol.Result{}, errors.New("max_bytes must be between 1024 and 262144")
	}
	dir, err := r.repoDir(in.Path, in.Cwd)
	if err != nil {
		return protocol.Result{}, err
	}
	stat, stderr, err := runGit(ctx, dir, "show", "--no-color", "--no-ext-diff", "--no-textconv", "--stat", "--format=%H%n%an%n%aI%n%s%n%b", in.Ref)
	if err != nil {
		return protocol.JSONResult(map[string]any{
			"available": false, "path": dir,
			"error": truncate(firstNonEmpty(stderr, err.Error()), 500),
		}), nil
	}
	diff, _, diffCapped, err := runGitCap(ctx, dir, maxBytes+65536, "show", "--no-color", "--no-ext-diff", "--no-textconv", "--format=", in.Ref)
	if err != nil {
		diff = ""
	}
	truncated := diffCapped
	if len(diff) > maxBytes {
		diff = diff[:maxBytes]
		if i := strings.LastIndex(diff, "\n"); i > 0 {
			diff = diff[:i+1]
		}
		truncated = true
	}
	return protocol.JSONResult(map[string]any{
		"available": true, "path": dir, "ref": in.Ref,
		"header_and_stat": truncate(strings.TrimSpace(stat), 8192),
		"diff":            diff, "diff_truncated": truncated,
	}), nil
}

func (r *Runtime) gitBlame(ctx context.Context, in GitBlameInput) (protocol.Result, error) {
	if in.File == "" {
		return protocol.Result{}, errors.New("file is required")
	}
	if err := validateGitFile(in.File); err != nil {
		return protocol.Result{}, err
	}
	start, end := in.StartLine, in.EndLine
	if start < 0 || end < 0 || (end != 0 && start != 0 && end < start) {
		return protocol.Result{}, errors.New("start_line/end_line must be positive with end >= start")
	}
	if start == 0 {
		start = 1
	}
	if end == 0 {
		end = start + 499
	}
	if end-start+1 > 500 {
		return protocol.Result{}, errors.New("blame range is capped at 500 lines")
	}
	dir, err := r.repoDir(in.Path, in.Cwd)
	if err != nil {
		return protocol.Result{}, err
	}
	args := []string{"blame", "--no-textconv", "--line-porcelain",
		"-L", fmt.Sprintf("%d,%d", start, end), "--", in.File}
	stdout, stderr, blameCapped, err := runGitCap(ctx, dir, 4<<20, args...)
	if err != nil {
		return protocol.JSONResult(map[string]any{
			"available": false, "path": dir,
			"error": truncate(firstNonEmpty(stderr, err.Error()), 500),
		}), nil
	}
	lines := parseBlamePorcelain(stdout, 500)
	return protocol.JSONResult(map[string]any{
		"available": true, "path": dir, "file": in.File, "lines": lines,
		"truncated": blameCapped,
	}), nil
}

func parseBlamePorcelain(data string, cap int) []map[string]any {
	out := []map[string]any{}
	var cur map[string]any
	for _, line := range strings.Split(data, "\n") {
		if strings.HasPrefix(line, "\t") {
			if cur != nil {
				cur["content"] = truncate(line[1:], 500)
				out = append(out, cur)
				cur = nil
				if len(out) >= cap {
					break
				}
			}
			continue
		}
		f := strings.Fields(line)
		if len(f) >= 3 && (len(f[0]) == 40 || len(f[0]) == 64) {
			if lineNo, err := strconv.Atoi(f[2]); err == nil {
				cur = map[string]any{"commit": f[0][:12], "line": lineNo}
				continue
			}
		}
		if cur == nil {
			continue
		}
		if strings.HasPrefix(line, "author ") {
			cur["author"] = truncate(strings.TrimPrefix(line, "author "), 200)
		} else if strings.HasPrefix(line, "author-time ") {
			if ts, err := strconv.ParseInt(strings.TrimSpace(strings.TrimPrefix(line, "author-time ")), 10, 64); err == nil {
				cur["date"] = time.Unix(ts, 0).UTC().Format(time.RFC3339)
			}
		} else if strings.HasPrefix(line, "summary ") {
			cur["summary"] = truncate(strings.TrimPrefix(line, "summary "), 300)
		}
	}
	return out
}

// --- file_info / directory_tree / copy_path / create_directory ---

type FileInfoInput struct {
	Paths  []string `json:"paths"`
	Cwd    string   `json:"cwd,omitempty"`
	SHA256 bool     `json:"sha256,omitempty"`
}

// fileInfoEntry returns the metadata entry plus the Lstat it came
// from (nil, with the error, when the Lstat failed), so the optional
// hash classifies the same snapshot the metadata describes.
func fileInfoEntry(path string) (map[string]any, os.FileInfo, error) {
	entry := map[string]any{"path": path}
	linfo, err := os.Lstat(path)
	if err != nil {
		entry["exists"] = false
		entry["error"] = err.Error()
		return entry, nil, err
	}
	entry["exists"] = true
	entry["mode"] = linfo.Mode().String()
	entry["mode_octal"] = fmt.Sprintf("%04o", linfo.Mode().Perm())
	entry["size_bytes"] = linfo.Size()
	entry["modified"] = linfo.ModTime().UTC().Format(time.RFC3339)
	entry["is_dir"] = linfo.IsDir()
	entry["is_symlink"] = linfo.Mode()&os.ModeSymlink != 0
	if entry["is_symlink"] == true {
		if target, err := os.Readlink(path); err == nil {
			entry["symlink_target"] = target
		}
		if info, err := os.Stat(path); err == nil {
			entry["target_size_bytes"] = info.Size()
			entry["target_is_dir"] = info.IsDir()
		} else {
			entry["target_error"] = err.Error()
		}
	}
	if uid, gid, inode, links, ok := statFields(linfo); ok {
		entry["uid"] = uid
		entry["gid"] = gid
		entry["inode"] = inode
		entry["hard_links"] = links
	}
	return entry, linfo, nil
}

// fileInfoHashBudget caps the total bytes hashed by one file_info
// call. The per-file cap is hashLimit (16 MiB, shared with read).
const fileInfoHashBudget = 64 << 20

// addFileInfoSHA256 hashes one entry in place when sha256 was
// requested, returning the remaining per-call budget. Only regular
// files are hashed, through openRegular + fileSHA256Limit; a symlink,
// a directory and a special file (FIFO, device, socket) are never
// opened, so a FIFO cannot block the call. Anything not hashed gets
// sha256_skipped with the reason: symlink, directory, special, too
// large (over 16 MiB), budget (over the remaining 64 MiB), missing,
// or error (with sha256_error carrying the OS error). The budget is
// spent in path order, so earlier paths win. Stat sizes are only a
// fast-path pre-check: a file they already rule out is skipped
// without spending, so a later smaller file that still fits is
// hashed. The charge itself is the bytes actually read, and the
// reader is limited to min(hashLimit, remaining budget)+1, so a file
// that grows between stat and hash — or a size-0 proc-style regular
// file that yields content — cannot read past the per-call bound
// while charged ~0 (REVIEW-F2 M-1). Such an attempted hash spends
// the budget it consumed (capped at what remained), including on
// overflow or error. A file that changes while hashing yields a
// torn hash of no single version (accepted, as with read: an
// atomic_edit expected_sha256 mismatch then fails safe), and growth
// past a cap mid-hash is reported as too large, or as budget when
// the remaining budget is the tighter cap, rather than returning a
// partial hash.
func addFileInfoSHA256(entry map[string]any, path string, linfo os.FileInfo, lerr error, budget int64) int64 {
	skip := func(reason string) int64 {
		entry["sha256_skipped"] = reason
		return budget
	}
	if lerr != nil {
		if errors.Is(lerr, os.ErrNotExist) {
			return skip("missing")
		}
		entry["sha256_error"] = lerr.Error()
		return skip("error")
	}
	switch {
	case linfo.Mode()&os.ModeSymlink != 0:
		return skip("symlink")
	case linfo.IsDir():
		return skip("directory")
	case !linfo.Mode().IsRegular():
		return skip("special")
	case linfo.Size() > hashLimit:
		return skip("too large")
	case linfo.Size() > budget:
		return skip("budget")
	}
	f, err := openRegular(path, os.O_RDONLY, 0)
	if err != nil {
		entry["sha256_error"] = err.Error()
		return skip("error")
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		entry["sha256_error"] = err.Error()
		return skip("error")
	}
	if !info.Mode().IsRegular() {
		return skip("special")
	}
	// A swap between Lstat and open must not hash a different file
	// than the metadata describes (in particular, never the target
	// of a symlink that appeared in between).
	if ldev, lino, lok := fileIdentityOf(linfo); lok {
		if dev, ino, ok := fileIdentityOf(info); ok && (ldev != dev || lino != ino) {
			entry["sha256_error"] = "file changed while opening; retry"
			return skip("error")
		}
	}
	if info.Size() > hashLimit {
		return skip("too large")
	}
	if info.Size() > budget {
		return skip("budget")
	}
	// Charge bytes actually read, not info.Size(): the stat size can
	// understate the content (growth after stat, size-0 proc files),
	// so the reader itself is capped at the remaining budget.
	limit := budget
	if limit > hashLimit {
		limit = hashLimit
	}
	sum, n, ok, err := fileSHA256Limit(f, limit)
	if n > budget {
		n = budget // the +1 overflow probe is not charged past empty
	}
	budget -= n
	if err != nil {
		entry["sha256_error"] = err.Error()
		entry["sha256_skipped"] = "error"
		return budget
	}
	if !ok {
		// Overflow of the tighter cap: budget when it is below the
		// per-file limit, too large otherwise (per-file precedence,
		// as in the stat pre-checks above).
		if limit < hashLimit {
			entry["sha256_skipped"] = "budget"
		} else {
			entry["sha256_skipped"] = "too large"
		}
		return budget
	}
	entry["sha256"] = sum
	return budget
}

func (r *Runtime) fileInfo(ctx context.Context, in FileInfoInput) (protocol.Result, error) {
	if len(in.Paths) == 0 || len(in.Paths) > 32 {
		return protocol.Result{}, errors.New("paths must contain between 1 and 32 entries")
	}
	entries := []map[string]any{}
	budget := int64(fileInfoHashBudget)
	for _, p := range in.Paths {
		// Cancellation is honoured between paths; one hash is at
		// most 16 MiB and runs to completion.
		if err := ctx.Err(); err != nil {
			return protocol.Result{}, err
		}
		path, err := r.path(p, in.Cwd)
		if err != nil {
			entry := map[string]any{"path": p, "exists": false, "error": err.Error()}
			if in.SHA256 {
				entry["sha256_skipped"] = "error"
				entry["sha256_error"] = err.Error()
			}
			entries = append(entries, entry)
			continue
		}
		entry, linfo, lerr := fileInfoEntry(path)
		if in.SHA256 {
			budget = addFileInfoSHA256(entry, path, linfo, lerr, budget)
		}
		entries = append(entries, entry)
	}
	return protocol.JSONResult(map[string]any{"entries": entries}), nil
}

type DirectoryTreeInput struct {
	Path       string `json:"path,omitempty"`
	Cwd        string `json:"cwd,omitempty"`
	MaxDepth   int    `json:"max_depth,omitempty"`
	MaxEntries int    `json:"max_entries,omitempty"`
}

func (r *Runtime) directoryTree(in DirectoryTreeInput) (protocol.Result, error) {
	depth := in.MaxDepth
	if depth == 0 {
		depth = 3
	}
	if depth < 1 || depth > 8 {
		return protocol.Result{}, errors.New("max_depth must be between 1 and 8")
	}
	maxEntries := in.MaxEntries
	if maxEntries == 0 {
		maxEntries = 500
	}
	if maxEntries < 1 || maxEntries > 5000 {
		return protocol.Result{}, errors.New("max_entries must be between 1 and 5000")
	}
	p := in.Path
	if p == "" {
		p = "."
	}
	root, err := r.path(p, in.Cwd)
	if err != nil {
		return protocol.Result{}, err
	}
	info, err := os.Stat(root)
	if err != nil {
		return protocol.Result{}, err
	}
	if !info.IsDir() {
		return protocol.Result{}, fmt.Errorf("%s is not a directory", root)
	}
	count := 0
	truncated := false
	var walk func(dir string, level int) []map[string]any
	walk = func(dir string, level int) []map[string]any {
		df, err := os.Open(dir)
		if err != nil {
			return []map[string]any{{"name": filepath.Base(dir), "error": err.Error()}}
		}
		// Incremental read: never load a huge directory whole.
		entries, _ := df.ReadDir(maxEntries - count + 1)
		df.Close()
		sort.Slice(entries, func(i, j int) bool {
			if entries[i].IsDir() != entries[j].IsDir() {
				return entries[i].IsDir()
			}
			return entries[i].Name() < entries[j].Name()
		})
		out := []map[string]any{}
		for _, e := range entries {
			if count >= maxEntries {
				truncated = true
				break
			}
			count++
			node := map[string]any{"name": e.Name(), "is_dir": e.IsDir()}
			if fi, err := e.Info(); err == nil {
				node["size_bytes"] = fi.Size()
				node["mode_octal"] = fmt.Sprintf("%04o", fi.Mode().Perm())
				if fi.Mode()&os.ModeSymlink != 0 {
					node["is_symlink"] = true
					if target, err := os.Readlink(filepath.Join(dir, e.Name())); err == nil {
						node["symlink_target"] = target
					}
				}
			}
			if e.IsDir() && level < depth {
				node["children"] = walk(filepath.Join(dir, e.Name()), level+1)
			} else if e.IsDir() {
				if sub, err := os.Open(filepath.Join(dir, e.Name())); err == nil {
					if names, _ := sub.Readdirnames(1); len(names) > 0 {
						node["children_omitted"] = true
						truncated = true
					}
					sub.Close()
				}
			}
			out = append(out, node)
		}
		return out
	}
	tree := walk(root, 1)
	return protocol.JSONResult(map[string]any{
		"path": root, "entries": tree, "entry_count": count,
		"truncated": truncated,
	}), nil
}

type CopyPathInput struct {
	From      string `json:"from"`
	To        string `json:"to"`
	Cwd       string `json:"cwd,omitempty"`
	Overwrite bool   `json:"overwrite,omitempty"`
	Recursive bool   `json:"recursive,omitempty"`
}

const maxCopyBytes = 512 << 20

// copyRegularFile copies src to dst atomically (temp in dst dir +
// rename), so a failed overwrite never destroys the original. A
// symlink destination is refused, never followed. budget caps bytes.
func copyRegularFile(src, dst string, overwrite bool, budget int64) (int64, error) {
	sf, err := openRegular(src, os.O_RDONLY, 0)
	if err != nil {
		return 0, err
	}
	defer sf.Close()
	info, err := sf.Stat()
	if err != nil {
		return 0, err
	}
	if info.Size() > budget {
		return 0, fmt.Errorf("%s (%d bytes) exceeds the remaining copy_path budget of %d bytes; use exec cp/rsync", src, info.Size(), budget)
	}
	if dinfo, err := os.Lstat(dst); err == nil {
		if dinfo.Mode()&os.ModeSymlink != 0 {
			return 0, fmt.Errorf("destination %s is a symlink; copy_path refuses to follow it", dst)
		}
		if dinfo.IsDir() {
			return 0, fmt.Errorf("destination %s is a directory", dst)
		}
		if os.SameFile(info, dinfo) {
			return 0, errors.New("from and to are the same file")
		}
		if !overwrite {
			return 0, fmt.Errorf("destination %s exists; set overwrite=true to replace it", dst)
		}
	} else if !os.IsNotExist(err) {
		return 0, err
	}
	dir := nativeDir(dst)
	tf, err := os.CreateTemp(dir, ".copy-path-*.tmp")
	if err != nil {
		return 0, err
	}
	tmp := tf.Name()
	defer os.Remove(tmp)
	n, err := io.Copy(tf, io.LimitReader(sf, budget+1))
	if err == nil && n > budget {
		err = fmt.Errorf("copy exceeded budget of %d bytes", budget)
	}
	if err == nil {
		err = tf.Chmod(info.Mode().Perm())
	}
	if err == nil {
		err = tf.Sync()
	}
	if cerr := tf.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return 0, err
	}
	if err := os.Rename(tmp, dst); err != nil {
		return 0, err
	}
	os.Chtimes(dst, info.ModTime(), info.ModTime())
	return n, nil
}

func (r *Runtime) copyPath(in CopyPathInput) (protocol.Result, error) {
	src, err := r.path(in.From, in.Cwd)
	if err != nil {
		return protocol.Result{}, err
	}
	dst, err := r.path(in.To, in.Cwd)
	if err != nil {
		return protocol.Result{}, err
	}
	if src == dst {
		return protocol.Result{}, errors.New("from and to are the same path")
	}
	info, err := os.Lstat(src)
	if err != nil {
		return protocol.Result{}, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return protocol.Result{}, errors.New("copy_path does not copy symlinks; copy the target or use exec cp -a")
	}
	if !info.IsDir() {
		n, err := copyRegularFile(src, dst, in.Overwrite, maxCopyBytes)
		if err != nil {
			return protocol.Result{}, err
		}
		return protocol.JSONResult(map[string]any{
			"from": src, "to": dst, "bytes": n, "files": 1,
		}), nil
	}
	if !in.Recursive {
		return protocol.Result{}, fmt.Errorf("%s is a directory; set recursive=true to copy it", src)
	}
	srcResolved, err := filepath.EvalSymlinks(src)
	if err != nil {
		return protocol.Result{}, err
	}
	dstParent, err := filepath.EvalSymlinks(nativeDir(dst))
	if err != nil {
		return protocol.Result{}, fmt.Errorf("destination parent: %w", err)
	}
	dstResolved := filepath.Join(dstParent, filepath.Base(dst))
	if dstResolved == srcResolved || strings.HasPrefix(dstResolved, srcResolved+"/") {
		return protocol.Result{}, errors.New("to must not be inside from")
	}
	if dinfo, err := os.Lstat(dst); err == nil && dinfo.Mode()&os.ModeSymlink != 0 {
		return protocol.Result{}, fmt.Errorf("destination %s is a symlink; copy_path refuses to follow it", dst)
	}
	var total int64
	files := 0
	type dirMode struct {
		path string
		mode os.FileMode
	}
	var dirs []dirMode
	err = filepath.Walk(src, func(p string, fi os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if fi.IsDir() {
			if dinfo, err := os.Lstat(target); err == nil && dinfo.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("destination %s is a symlink; copy_path refuses to follow it", target)
			}
			_, statErr := os.Lstat(target)
			created := os.IsNotExist(statErr)
			// Create writable now; exact mode applied after children
			// so read-only source dirs do not block their own copy.
			// Only dirs this copy creates get their mode rewritten;
			// pre-existing destination dirs are left untouched.
			if err := os.MkdirAll(target, 0o755); err != nil {
				return err
			}
			if created {
				dirs = append(dirs, dirMode{target, fi.Mode().Perm()})
			}
			return nil
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("symlink in tree not copied: %s", p)
		}
		if files >= 10000 {
			return errors.New("copy_path tree cap exceeded (10000 files); use exec rsync")
		}
		n, err := copyRegularFile(p, target, in.Overwrite, maxCopyBytes-total)
		if err != nil {
			return err
		}
		total += n
		files++
		return nil
	})
	for i := len(dirs) - 1; i >= 0; i-- {
		os.Chmod(dirs[i].path, dirs[i].mode)
	}
	if err != nil {
		return protocol.JSONResult(map[string]any{
			"from": src, "to": dst, "bytes": total, "files": files,
			"ok": false, "error": err.Error(), "partial": true,
		}), nil
	}
	return protocol.JSONResult(map[string]any{
		"from": src, "to": dst, "bytes": total, "files": files,
	}), nil
}

type CreateDirectoryInput struct {
	Path    string `json:"path"`
	Cwd     string `json:"cwd,omitempty"`
	Parents bool   `json:"parents,omitempty"`
	Mode    string `json:"mode,omitempty"`
}

func (r *Runtime) createDirectory(in CreateDirectoryInput) (protocol.Result, error) {
	path, err := r.path(in.Path, in.Cwd)
	if err != nil {
		return protocol.Result{}, err
	}
	mode := os.FileMode(0o755)
	if in.Mode != "" {
		v, err := strconv.ParseUint(in.Mode, 8, 32)
		if err != nil || v > 0o777 {
			return protocol.Result{}, fmt.Errorf("mode must be octal like 0755, got %q", in.Mode)
		}
		mode = os.FileMode(v)
	}
	if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return protocol.Result{}, fmt.Errorf("%s is a symlink; create_directory refuses to follow it", path)
	} else if err == nil && info.IsDir() {
		return protocol.JSONResult(map[string]any{
			"path": path, "created": false, "already_existed": true,
		}), nil
	}
	if in.Parents {
		err = os.MkdirAll(path, mode)
	} else {
		err = os.Mkdir(path, mode)
	}
	if err != nil {
		return protocol.Result{}, err
	}
	if in.Mode != "" {
		if err := os.Chmod(path, mode); err != nil {
			return protocol.Result{}, err
		}
	}
	return protocol.JSONResult(map[string]any{"path": path, "created": true}), nil
}

// --- journal_search ---

type JournalSearchInput struct {
	Pattern  string `json:"pattern,omitempty"`
	Unit     string `json:"unit,omitempty"`
	Priority string `json:"priority,omitempty"`
	Since    string `json:"since,omitempty"`
	Until    string `json:"until,omitempty"`
	Lines    int    `json:"lines,omitempty"`
	User     *bool  `json:"user,omitempty"`
}

var journalTimeRe = regexp.MustCompile(`^[A-Za-z0-9 :.\-+_/]+$`)

func (r *Runtime) journalSearch(ctx context.Context, in JournalSearchInput) (protocol.Result, error) {
	if runtime.GOOS == "windows" {
		return protocol.JSONResult(map[string]any{"available": false, "error": "systemd journal does not exist on Windows"}), nil
	}
	if in.Unit != "" {
		if err := validateUnitName(in.Unit); err != nil {
			return protocol.Result{}, err
		}
	}
	if len(in.Pattern) > 512 || strings.Contains(in.Pattern, "\x00") {
		return protocol.Result{}, errors.New("pattern must be at most 512 bytes")
	}
	var re *regexp.Regexp
	if in.Pattern != "" {
		var err error
		re, err = regexp.Compile(in.Pattern)
		if err != nil {
			return protocol.Result{}, fmt.Errorf("pattern is not a valid RE2 regexp: %w", err)
		}
	}
	for _, t := range []string{in.Since, in.Until} {
		if t != "" && (len(t) > 64 || !journalTimeRe.MatchString(t)) {
			return protocol.Result{}, fmt.Errorf("invalid journal time %q (use e.g. \"2026-12-23 10:00\" or \"-2h\")", t)
		}
	}
	lines := in.Lines
	if lines == 0 {
		lines = defaultLogLines
	}
	if lines < 1 || lines > maxLogLines {
		return protocol.Result{}, fmt.Errorf("lines must be between 1 and %d", maxLogLines)
	}
	// Fetch extra when filtering locally so pattern matches are not
	// crowded out by non-matching recent lines.
	fetch := lines
	if re != nil {
		fetch = maxLogLines
	}
	args := []string{}
	user := true
	if in.User != nil {
		user = *in.User
	}
	if user {
		args = append(args, "--user")
	}
	args = append(args, "--no-pager", "-o", "short-iso", "-n", strconv.Itoa(fetch))
	if in.Unit != "" {
		args = append(args, "-u", in.Unit)
	}
	if in.Priority != "" {
		if !regexp.MustCompile(`^[0-7](\.\.[0-7])?$|^(emerg|alert|crit|err|warning|notice|info|debug)$`).MatchString(in.Priority) {
			return protocol.Result{}, fmt.Errorf("invalid priority %q (0-7, range like 0..3, or err/warning/...)", in.Priority)
		}
		args = append(args, "-p", in.Priority)
	}
	if in.Since != "" {
		args = append(args, "--since", in.Since)
	}
	if in.Until != "" {
		args = append(args, "--until", in.Until)
	}
	// No journalctl -g: it prefilters on MESSAGE only, while the
	// documented pattern matches the whole short-iso line. Filter
	// locally with RE2 over the fetched window instead.
	stdout, stderr, err := runObserve(ctx, userEnv(), "journalctl", args...)
	combined := stdout + stderr
	if stdout == "" && (strings.Contains(combined, "No journal files were opened") || strings.Contains(combined, "insufficient permissions")) {
		return protocol.JSONResult(map[string]any{
			"available": false,
			"error":     truncate(firstNonEmpty(stderr, combined), 500),
			"hint":      "the account likely lacks systemd-journal group membership (system journal) or user journal access",
		}), nil
	}
	if err != nil && stdout == "" {
		// journalctl exits 1 with no matches when -g finds nothing.
		if strings.Contains(combined, "No entries") {
			return protocol.JSONResult(map[string]any{"available": true, "lines": []string{}}), nil
		}
		return protocol.JSONResult(map[string]any{
			"available": false,
			"error":     truncate(firstNonEmpty(stderr, err.Error()), 500),
		}), nil
	}
	all := splitLogLines(stdout, fetch)
	if re != nil {
		filtered := []string{}
		for _, l := range all {
			if re.MatchString(l) {
				filtered = append(filtered, l)
			}
		}
		all = filtered
	}
	if len(all) > lines {
		all = all[len(all)-lines:]
	}
	return protocol.JSONResult(map[string]any{"available": true, "lines": all}), nil
}

// --- wait_for ---

type WaitForInput struct {
	FilePattern string `json:"file_pattern,omitempty"`
	Path        string `json:"path,omitempty"`
	Cwd         string `json:"cwd,omitempty"`
	Port        int    `json:"port,omitempty"`
	Unit        string `json:"unit,omitempty"`
	TimeoutMS   int    `json:"timeout_ms,omitempty"`
}

func (r *Runtime) waitFor(ctx context.Context, in WaitForInput) (protocol.Result, error) {
	timeout := in.TimeoutMS
	if timeout == 0 {
		timeout = 30000
	}
	if timeout < 100 || timeout > 120000 {
		return protocol.Result{}, errors.New("timeout_ms must be between 100 and 120000")
	}
	kinds := 0
	if in.FilePattern != "" {
		kinds++
	}
	if in.Port != 0 {
		kinds++
	}
	if in.Unit != "" {
		kinds++
	}
	if kinds != 1 {
		return protocol.Result{}, errors.New("set exactly one of file_pattern (+path), port, or unit")
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(timeout)*time.Millisecond)
	defer cancel()
	start := time.Now()
	poll := 250 * time.Millisecond

	if in.Port != 0 {
		if in.Port < 1 || in.Port > 65535 {
			return protocol.Result{}, errors.New("port must be between 1 and 65535")
		}
		addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(in.Port))
		for {
			d := net.Dialer{Timeout: time.Second}
			conn, err := d.DialContext(ctx, "tcp", addr)
			if err == nil {
				conn.Close()
				return protocol.JSONResult(map[string]any{
					"matched": true, "kind": "port", "port": in.Port,
					"elapsed_ms": time.Since(start).Milliseconds(),
				}), nil
			}
			if ctx.Err() != nil {
				return protocol.JSONResult(map[string]any{
					"matched": false, "kind": "port", "port": in.Port,
					"elapsed_ms": time.Since(start).Milliseconds(),
					"error":      truncate(err.Error(), 300),
				}), nil
			}
			select {
			case <-ctx.Done():
			case <-time.After(poll):
			}
		}
	}

	if in.Unit != "" {
		if runtime.GOOS == "windows" {
			return protocol.JSONResult(map[string]any{"matched": false, "kind": "unit", "error": "systemd user units do not exist on Windows"}), nil
		}
		if err := validateUnitName(in.Unit); err != nil {
			return protocol.Result{}, err
		}
		for {
			stdout, _, err := runObserve(ctx, userEnv(), "systemctl", "--user", "is-active", in.Unit)
			state := strings.TrimSpace(stdout)
			if err == nil && state == "active" {
				return protocol.JSONResult(map[string]any{
					"matched": true, "kind": "unit", "unit": in.Unit,
					"elapsed_ms": time.Since(start).Milliseconds(),
				}), nil
			}
			if ctx.Err() != nil {
				return protocol.JSONResult(map[string]any{
					"matched": false, "kind": "unit", "unit": in.Unit,
					"state": state, "elapsed_ms": time.Since(start).Milliseconds(),
				}), nil
			}
			select {
			case <-ctx.Done():
			case <-time.After(poll):
			}
		}
	}

	// file_pattern: scan the current tail, then appended bytes.
	// Inode changes (rotation) and truncation reset the offset;
	// only complete lines are tested so anchored patterns cannot
	// match a partial line.
	if in.Path == "" {
		return protocol.Result{}, errors.New("path is required with file_pattern")
	}
	if len(in.FilePattern) > 512 {
		return protocol.Result{}, errors.New("file_pattern must be at most 512 bytes")
	}
	re, err := regexp.Compile(in.FilePattern)
	if err != nil {
		return protocol.Result{}, fmt.Errorf("file_pattern is not a valid RE2 regexp: %w", err)
	}
	path, err := r.path(in.Path, in.Cwd)
	if err != nil {
		return protocol.Result{}, err
	}
	var offset int64 = -1 // -1: first sighting, start at tail
	var inode uint64
	var carry string
	for {
		if f, err := openRegular(path, os.O_RDONLY, 0); err == nil {
			info, serr := f.Stat()
			if serr == nil {
				_, _, curInode, _, _ := statFields(info)
				if offset < 0 {
					offset = info.Size()
					if offset > 65536 {
						offset -= 65536
					} else {
						offset = 0
					}
					inode = curInode
				}
				if curInode != inode || info.Size() < offset {
					offset = 0
					carry = ""
					inode = curInode
				}
				// Drain all available bytes this poll, in capped chunks.
				for info.Size() > offset {
					chunk := info.Size() - offset
					if chunk > 262144 {
						chunk = 262144
					}
					buf := make([]byte, chunk)
					n, _ := f.ReadAt(buf, offset)
					if n == 0 {
						break
					}
					offset += int64(n)
					text := carry + string(buf[:n])
					lines := strings.Split(text, "\n")
					carry = lines[len(lines)-1]
					for _, line := range lines[:len(lines)-1] {
						if re.MatchString(line) {
							f.Close()
							return protocol.JSONResult(map[string]any{
								"matched": true, "kind": "file_pattern", "path": path,
								"line":       truncate(line, 1000),
								"elapsed_ms": time.Since(start).Milliseconds(),
							}), nil
						}
					}
					if len(carry) > 65536 {
						carry = carry[len(carry)-65536:]
					}
				}
			}
			f.Close()
		}
		if ctx.Err() != nil {
			return protocol.JSONResult(map[string]any{
				"matched": false, "kind": "file_pattern", "path": path,
				"elapsed_ms": time.Since(start).Milliseconds(),
			}), nil
		}
		select {
		case <-ctx.Done():
		case <-time.After(poll):
		}
	}
}
