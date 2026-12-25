package host

// Tools where server-side filtering/context reduction beats exec:
// edit_block, read_multiple_files, tail_file, git_status, git_diff,
// gpu_status, http_probe. All bounded; subprocesses argv-only, no shell.

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/deepyeet/remote-mcp/internal/protocol"
)

// --- edit_block ---

type EditBlockInput struct {
	Path                 string `json:"path"`
	Cwd                  string `json:"cwd,omitempty"`
	OldString            string `json:"old_string"`
	NewString            string `json:"new_string"`
	ExpectedReplacements int    `json:"expected_replacements,omitempty"`
}

const maxEditBytes = 4 << 20

// boundedDiff renders a single-hunk unified diff between before and after
// using common prefix/suffix lines, capped in lines and bytes.
func boundedDiff(path, before, after string) (string, bool) {
	split := func(s string) []string {
		lines := strings.SplitAfter(s, "\n")
		if n := len(lines); n > 0 && lines[n-1] == "" {
			lines = lines[:n-1]
		}
		return lines
	}
	bl := split(before)
	al := split(after)
	pre := 0
	for pre < len(bl) && pre < len(al) && bl[pre] == al[pre] {
		pre++
	}
	suf := 0
	for suf < len(bl)-pre && suf < len(al)-pre && bl[len(bl)-1-suf] == al[len(al)-1-suf] {
		suf++
	}
	const ctxLines = 3
	start := pre - ctxLines
	if start < 0 {
		start = 0
	}
	var b strings.Builder
	fmt.Fprintf(&b, "--- a/%s\n+++ b/%s\n@@ -%d,%d +%d,%d @@\n",
		path, path, start+1, len(bl)-suf-start, start+1, len(al)-suf-start)
	truncated := false
	lines := 0
	emit := func(prefix, line string) {
		if truncated {
			return
		}
		if lines >= 200 || b.Len() > 16<<10 {
			truncated = true
			return
		}
		b.WriteString(prefix)
		b.WriteString(line)
		if !strings.HasSuffix(line, "\n") {
			b.WriteString("\n\\ No newline at end of file\n")
		}
		lines++
	}
	for i := start; i < pre; i++ {
		emit(" ", bl[i])
	}
	for i := pre; i < len(bl)-suf; i++ {
		emit("-", bl[i])
	}
	for i := pre; i < len(al)-suf; i++ {
		emit("+", al[i])
	}
	for i := len(bl) - suf; i < len(bl) && i < len(bl)-suf+ctxLines; i++ {
		emit(" ", bl[i])
	}
	if truncated {
		b.WriteString("... diff truncated ...\n")
	}
	return b.String(), truncated
}

func (r *Runtime) editBlock(in EditBlockInput) (protocol.Result, error) {
	if in.OldString == "" {
		return protocol.Result{}, errors.New("old_string must not be empty")
	}
	if len(in.OldString) > maxEditBytes || len(in.NewString) > maxEditBytes {
		return protocol.Result{}, errors.New("old_string/new_string exceed 4 MiB")
	}
	expected := in.ExpectedReplacements
	if expected == 0 {
		expected = 1
	}
	if expected < 1 || expected > 10000 {
		return protocol.Result{}, errors.New("expected_replacements must be between 1 and 10000")
	}
	path, err := r.path(in.Path, in.Cwd)
	if err != nil {
		return protocol.Result{}, err
	}
	f, err := openRegular(path, os.O_RDONLY, 0)
	if err != nil {
		return protocol.Result{}, err
	}
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return protocol.Result{}, err
	}
	if info.Size() > maxEditBytes {
		f.Close()
		return protocol.Result{}, fmt.Errorf("%s exceeds the 4 MiB edit_block limit; use apply_patch or a shell command", path)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxEditBytes+1))
	f.Close()
	if err != nil {
		return protocol.Result{}, err
	}
	if bytes.IndexByte(data, 0) >= 0 {
		return protocol.Result{}, fmt.Errorf("%s is binary; edit_block is text only", path)
	}
	before := string(data)
	count := strings.Count(before, in.OldString)
	if count != expected {
		return protocol.Result{}, fmt.Errorf("old_string occurs %d time(s) in %s, expected %d; nothing written. Add context to make it unique or set expected_replacements", count, path, expected)
	}
	after := strings.Replace(before, in.OldString, in.NewString, expected)
	// Atomic install: temp in same directory, preserve mode, rename over.
	dir := nativeDir(path)
	var nonce [8]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return protocol.Result{}, err
	}
	tmp := filepath.Join(dir, fmt.Sprintf(".edit-block-%x.tmp", nonce))
	tf, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, info.Mode().Perm())
	if err != nil {
		return protocol.Result{}, err
	}
	defer os.Remove(tmp)
	if _, err := tf.WriteString(after); err != nil {
		tf.Close()
		return protocol.Result{}, err
	}
	if err := tf.Chmod(info.Mode().Perm()); err != nil {
		tf.Close()
		return protocol.Result{}, err
	}
	if err := tf.Sync(); err != nil {
		tf.Close()
		return protocol.Result{}, err
	}
	if err := tf.Close(); err != nil {
		return protocol.Result{}, err
	}
	if err := os.Rename(tmp, path); err != nil {
		return protocol.Result{}, err
	}
	diff, truncated := boundedDiff(in.Path, before, after)
	return protocol.JSONResult(map[string]any{
		"path": path, "replacements": count,
		"bytes_before": len(before), "bytes_after": len(after),
		"diff": diff, "diff_truncated": truncated,
	}), nil
}

// --- read_multiple_files / tail_file ---

type ReadMultipleInput struct {
	Paths           []string `json:"paths"`
	Cwd             string   `json:"cwd,omitempty"`
	MaxLinesPerFile int      `json:"max_lines_per_file,omitempty"`
	MaxBytesPerFile int      `json:"max_bytes_per_file,omitempty"`
}

func readBoundedText(path string, maxLines, maxBytes int) map[string]any {
	entry := map[string]any{"path": path}
	f, err := openRegular(path, os.O_RDONLY, 0)
	if err != nil {
		entry["error"] = err.Error()
		return entry
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, int64(maxBytes)+1))
	if err != nil {
		entry["error"] = err.Error()
		return entry
	}
	truncated := false
	if len(data) > maxBytes {
		data = data[:maxBytes]
		truncated = true
	}
	if bytes.IndexByte(data, 0) >= 0 {
		entry["error"] = "binary file; use read with encoding=base64"
		return entry
	}
	text := string(data)
	lines := strings.SplitAfter(text, "\n")
	// SplitAfter leaves a trailing empty element when text ends with \n.
	if n := len(lines); n > 0 && lines[n-1] == "" {
		lines = lines[:n-1]
	}
	total := len(lines)
	if total > maxLines {
		lines = lines[:maxLines]
		truncated = true
	}
	entry["content"] = strings.Join(lines, "")
	entry["lines_returned"] = len(lines)
	entry["truncated"] = truncated
	return entry
}

func (r *Runtime) readMultipleFiles(in ReadMultipleInput) (protocol.Result, error) {
	if len(in.Paths) == 0 || len(in.Paths) > 32 {
		return protocol.Result{}, errors.New("paths must contain between 1 and 32 entries")
	}
	maxLines := in.MaxLinesPerFile
	if maxLines == 0 {
		maxLines = 200
	}
	if maxLines < 1 || maxLines > 2000 {
		return protocol.Result{}, errors.New("max_lines_per_file must be between 1 and 2000")
	}
	maxBytes := in.MaxBytesPerFile
	if maxBytes == 0 {
		maxBytes = 16384
	}
	if maxBytes < 256 || maxBytes > 262144 {
		return protocol.Result{}, errors.New("max_bytes_per_file must be between 256 and 262144")
	}
	const totalCap = 262144
	files := []map[string]any{}
	used := 0
	for _, p := range in.Paths {
		path, err := r.path(p, in.Cwd)
		if err != nil {
			files = append(files, map[string]any{"path": p, "error": err.Error()})
			continue
		}
		if used >= totalCap {
			files = append(files, map[string]any{"path": path, "error": "total output cap reached; request fewer files"})
			continue
		}
		budget := maxBytes
		if rem := totalCap - used; budget > rem {
			budget = rem
		}
		entry := readBoundedText(path, maxLines, budget)
		if c, ok := entry["content"].(string); ok {
			used += len(c)
		}
		files = append(files, entry)
	}
	return protocol.JSONResult(map[string]any{"files": files, "total_bytes": used}), nil
}

type TailFileInput struct {
	Path     string `json:"path"`
	Cwd      string `json:"cwd,omitempty"`
	Lines    int    `json:"lines,omitempty"`
	MaxBytes int    `json:"max_bytes,omitempty"`
}

// tailBytes returns the last maxBytes of f using seek-from-end chunk reads,
// expanded to start at a line boundary when possible.
func tailBytes(f *os.File, size int64, maxBytes int) ([]byte, error) {
	if size <= int64(maxBytes) {
		return io.ReadAll(io.NewSectionReader(f, 0, size))
	}
	start := size - int64(maxBytes)
	buf := make([]byte, maxBytes)
	if _, err := f.ReadAt(buf, start); err != nil && err != io.EOF {
		return nil, err
	}
	if i := bytes.IndexByte(buf, '\n'); i >= 0 && i+1 < len(buf) {
		buf = buf[i+1:]
	}
	return buf, nil
}

func (r *Runtime) tailFile(in TailFileInput) (protocol.Result, error) {
	lines := in.Lines
	if lines == 0 {
		lines = 100
	}
	if lines < 1 || lines > 10000 {
		return protocol.Result{}, errors.New("lines must be between 1 and 10000")
	}
	maxBytes := in.MaxBytes
	if maxBytes == 0 {
		maxBytes = 65536
	}
	if maxBytes < 256 || maxBytes > 262144 {
		return protocol.Result{}, errors.New("max_bytes must be between 256 and 262144")
	}
	path, err := r.path(in.Path, in.Cwd)
	if err != nil {
		return protocol.Result{}, err
	}
	f, err := openRegular(path, os.O_RDONLY, 0)
	if err != nil {
		return protocol.Result{}, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return protocol.Result{}, err
	}
	// Read enough tail to cover the requested lines; grow once if short.
	readCap := maxBytes
	data, err := tailBytes(f, info.Size(), readCap)
	if err != nil {
		return protocol.Result{}, err
	}
	if bytes.IndexByte(data, 0) >= 0 {
		return protocol.Result{}, fmt.Errorf("%s is binary; tail_file is text only", path)
	}
	all := strings.SplitAfter(string(data), "\n")
	if n := len(all); n > 0 && all[n-1] == "" {
		all = all[:n-1]
	}
	truncated := info.Size() > int64(len(data))
	if len(all) > lines {
		all = all[len(all)-lines:]
		truncated = true
	}
	return protocol.JSONResult(map[string]any{
		"path": path, "size_bytes": info.Size(),
		"lines": all, "lines_returned": len(all), "truncated": truncated,
	}), nil
}

// --- git ---

type GitStatusInput struct {
	Path string `json:"path,omitempty"`
	Cwd  string `json:"cwd,omitempty"`
}

type GitDiffInput struct {
	Path     string `json:"path,omitempty"`
	Cwd      string `json:"cwd,omitempty"`
	Staged   bool   `json:"staged,omitempty"`
	File     string `json:"file,omitempty"`
	MaxBytes int    `json:"max_bytes,omitempty"`
}

func (r *Runtime) repoDir(path, cwd string) (string, error) {
	if path == "" {
		path = "."
	}
	dir, err := r.path(path, cwd)
	if err != nil {
		return "", err
	}
	info, err := os.Stat(dir)
	if err != nil {
		return "", err
	}
	if !info.IsDir() {
		return "", fmt.Errorf("%s is not a directory", dir)
	}
	return dir, nil
}

// Git hardening (S0): the git tools are read-only observation, so a
// repo must not be able to turn them into command execution through
// its own .git/config. gitBase overrides the repo-configured pager,
// fsmonitor hook and signature-verification program (log.showSignature
// makes both git log and git show run gpg.program); diff/show callers
// additionally pass --no-ext-diff --no-textconv, and blame passes
// --no-textconv, so diff.external, diff.<driver>.command and
// diff.<driver>.textconv never run either. gitEnv sets
// GIT_OPTIONAL_LOCKS=0 so status/diff never take the index lock or
// rewrite the index, and GIT_TERMINAL_PROMPT=0 so nothing can block on
// a credential prompt.
//
// KNOWN RESIDUAL: clean/smudge/process filter drivers
// (filter.<driver>.clean/smudge/process, selected by .gitattributes)
// are deliberately NOT closed. Worktree hashing in status/diff/blame
// runs the clean filter, so a hostile repo can still execute its
// configured filter command through these tools. Closing filters
// would break Git LFS repos, whose pointer files only become content
// through the smudge filter, so the vector stays open by decision
// until a filter policy that preserves LFS exists. Do not claim the
// git tools are fully repo-command-proof.
func gitEnv() []string {
	env := os.Environ()
	out := make([]string, 0, len(env)+2)
	for _, kv := range env {
		if strings.HasPrefix(kv, "GIT_OPTIONAL_LOCKS=") ||
			strings.HasPrefix(kv, "GIT_TERMINAL_PROMPT=") {
			continue
		}
		out = append(out, kv)
	}
	return append(out, "GIT_OPTIONAL_LOCKS=0", "GIT_TERMINAL_PROMPT=0")
}

var gitBase = []string{
	"-c", "core.pager=cat",
	"-c", "core.fsmonitor=false",
	"-c", "log.showSignature=false",
}

func runGit(ctx context.Context, dir string, args ...string) (string, string, error) {
	full := append([]string{"-C", dir}, gitBase...)
	full = append(full, args...)
	return runObserve(ctx, gitEnv(), "git", full...)
}

// runGitCap is runGit with an explicit stdout cap; truncated reports
// whether git output hit it, so callers never claim completeness.
func runGitCap(ctx context.Context, dir string, maxOutput int, args ...string) (string, string, bool, error) {
	full := append([]string{"-C", dir}, gitBase...)
	full = append(full, args...)
	return runObserveCap(ctx, gitEnv(), observeTimeout, maxOutput, "git", full...)
}

// parsePorcelainV2 parses `git status --porcelain=v2 --branch` output.
func parsePorcelainV2(data string) map[string]any {
	out := map[string]any{}
	var staged, unstaged, untracked, conflicted int
	files := []map[string]any{}
	addFile := func(status, path string) {
		if len(files) < 100 {
			files = append(files, map[string]any{"status": status, "path": truncate(path, 300)})
		}
	}
	for _, line := range strings.Split(data, "\n") {
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "# ") {
			f := strings.Fields(line)
			if len(f) >= 3 {
				switch f[1] {
				case "branch.head":
					out["branch"] = f[2]
				case "branch.upstream":
					out["upstream"] = f[2]
				case "branch.ab":
					if len(f) >= 4 {
						out["ahead"] = strings.TrimPrefix(f[2], "+")
						out["behind"] = strings.TrimPrefix(f[3], "-")
					}
				}
			}
			continue
		}
		switch line[0] {
		case '?':
			untracked++
			addFile("??", strings.TrimSpace(line[1:]))
		case '!':
			// ignored; not counted
		case 'u':
			conflicted++
			f := strings.Fields(line)
			addFile("conflict", f[len(f)-1])
		case '1', '2':
			f := strings.Fields(line)
			if len(f) < 2 || len(f[1]) < 2 {
				continue
			}
			xy := f[1]
			path := f[len(f)-1]
			if line[0] == '2' {
				// rename: last field is "new\told" in non-z mode with tab sep in field 9+
				if tab := strings.Index(line, "\t"); tab >= 0 {
					path = line[strings.LastIndex(line[:tab], " ")+1 : tab]
				}
			}
			if xy[0] != '.' {
				staged++
			}
			if xy[1] != '.' {
				unstaged++
			}
			addFile(xy, path)
		}
	}
	out["staged"] = staged
	out["unstaged"] = unstaged
	out["untracked"] = untracked
	out["conflicted"] = conflicted
	out["files"] = files
	out["files_truncated"] = staged+unstaged+untracked+conflicted > len(files)
	return out
}

func (r *Runtime) gitStatus(ctx context.Context, in GitStatusInput) (protocol.Result, error) {
	dir, err := r.repoDir(in.Path, in.Cwd)
	if err != nil {
		return protocol.Result{}, err
	}
	stdout, stderr, err := runGit(ctx, dir, "status", "--porcelain=v2", "--branch")
	if err != nil {
		return protocol.JSONResult(map[string]any{
			"available": false, "path": dir,
			"error": truncate(firstNonEmpty(stderr, err.Error()), 500),
		}), nil
	}
	out := parsePorcelainV2(stdout)
	out["available"] = true
	out["path"] = dir
	return protocol.JSONResult(out), nil
}

func validateGitFile(file string) error {
	if file == "" {
		return nil
	}
	if len(file) > 1024 || strings.HasPrefix(file, "-") || strings.HasPrefix(file, "/") ||
		strings.HasPrefix(file, ":") || strings.Contains(file, "\x00") {
		return fmt.Errorf("invalid file filter %q", file)
	}
	for _, part := range strings.Split(filepath.ToSlash(file), "/") {
		if part == ".." {
			return fmt.Errorf("file filter must stay inside the repo: %q", file)
		}
	}
	return nil
}

func (r *Runtime) gitDiff(ctx context.Context, in GitDiffInput) (protocol.Result, error) {
	if err := validateGitFile(in.File); err != nil {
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
	base := []string{"diff", "--no-color", "--no-ext-diff", "--no-textconv"}
	if in.Staged {
		base = append(base, "--cached")
	}
	statArgs := append(append([]string{}, base...), "--stat")
	diffArgs := append([]string{}, base...)
	if in.File != "" {
		statArgs = append(statArgs, "--", in.File)
		diffArgs = append(diffArgs, "--", in.File)
	}
	stat, stderr, err := runGit(ctx, dir, statArgs...)
	if err != nil {
		return protocol.JSONResult(map[string]any{
			"available": false, "path": dir,
			"error": truncate(firstNonEmpty(stderr, err.Error()), 500),
		}), nil
	}
	diff, _, err := runGit(ctx, dir, diffArgs...)
	if err != nil {
		return protocol.JSONResult(map[string]any{
			"available": false, "path": dir, "error": truncate(err.Error(), 500),
		}), nil
	}
	truncated := false
	if len(diff) > maxBytes {
		diff = diff[:maxBytes]
		if i := strings.LastIndex(diff, "\n"); i > 0 {
			diff = diff[:i+1]
		}
		truncated = true
	}
	return protocol.JSONResult(map[string]any{
		"available": true, "path": dir, "staged": in.Staged,
		"stat": truncate(strings.TrimSpace(stat), 4096),
		"diff": diff, "diff_truncated": truncated,
	}), nil
}

// --- gpu_status ---

func nvidiaSMIPath() string {
	candidates := []string{"nvidia-smi"}
	if runtime.GOOS == "windows" {
		candidates = []string{
			`C:\Windows\System32\nvidia-smi.exe`,
			"nvidia-smi.exe", "nvidia-smi",
		}
	} else {
		// WSL exposes the Windows driver tools here.
		candidates = append(candidates, "/usr/lib/wsl/lib/nvidia-smi")
	}
	for _, c := range candidates {
		if strings.Contains(c, "/") || strings.Contains(c, `\`) {
			if _, err := os.Stat(c); err == nil {
				return c
			}
			continue
		}
		if p, err := exec.LookPath(c); err == nil {
			return p
		}
	}
	return ""
}

// parseSMICSV parses nvidia-smi --format=csv,noheader,nounits rows.
func parseSMICSV(data string, fields []string) []map[string]any {
	out := []map[string]any{}
	for _, line := range strings.Split(data, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.Split(line, ",")
		row := map[string]any{}
		for i, f := range fields {
			if i >= len(parts) {
				break
			}
			v := strings.TrimSpace(parts[i])
			if n, err := strconv.ParseFloat(v, 64); err == nil {
				row[f] = n
			} else {
				row[f] = truncate(v, 200)
			}
		}
		out = append(out, row)
		if len(out) >= 16 {
			break
		}
	}
	return out
}

func (r *Runtime) gpuStatus(ctx context.Context) protocol.Result {
	smi := nvidiaSMIPath()
	if smi == "" {
		return protocol.JSONResult(map[string]any{
			"available": false, "error": "nvidia-smi not found (no NVIDIA GPU/driver on this host)",
		})
	}
	stdout, stderr, err := runObserve(ctx, os.Environ(), smi,
		"--query-gpu=name,memory.total,memory.used,memory.free,utilization.gpu,temperature.gpu,driver_version",
		"--format=csv,noheader,nounits")
	if err != nil {
		return protocol.JSONResult(map[string]any{
			"available": false,
			"error":     truncate(firstNonEmpty(stderr, err.Error()), 500),
		})
	}
	gpus := parseSMICSV(stdout, []string{
		"name", "vram_total_mib", "vram_used_mib", "vram_free_mib",
		"utilization_percent", "temperature_c", "driver_version",
	})
	out := map[string]any{"available": true, "gpus": gpus}
	if pout, _, perr := runObserve(ctx, os.Environ(), smi,
		"--query-compute-apps=pid,process_name,used_memory",
		"--format=csv,noheader,nounits"); perr == nil {
		out["processes"] = parseSMICSV(pout, []string{"pid", "process_name", "vram_used_mib"})
	}
	return protocol.JSONResult(out)
}

// --- http_probe (loopback only) ---

type HTTPProbeInput struct {
	Port      int    `json:"port"`
	Path      string `json:"path,omitempty"`
	TimeoutMS int    `json:"timeout_ms,omitempty"`
}

func (r *Runtime) httpProbe(ctx context.Context, in HTTPProbeInput) (protocol.Result, error) {
	if in.Port < 1 || in.Port > 65535 {
		return protocol.Result{}, errors.New("port must be between 1 and 65535")
	}
	path := in.Path
	if path == "" {
		path = "/"
	}
	if !strings.HasPrefix(path, "/") || strings.Contains(path, "://") || len(path) > 2048 {
		return protocol.Result{}, errors.New("path must be an absolute path like /health, no host or scheme")
	}
	timeout := in.TimeoutMS
	if timeout == 0 {
		timeout = 5000
	}
	if timeout < 100 || timeout > 30000 {
		return protocol.Result{}, errors.New("timeout_ms must be between 100 and 30000")
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(timeout)*time.Millisecond)
	defer cancel()
	url := fmt.Sprintf("http://127.0.0.1:%d%s", in.Port, path)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return protocol.Result{}, err
	}
	client := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return protocol.JSONResult(map[string]any{
			"available": false, "url": url,
			"error": truncate(err.Error(), 500),
		}), nil
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 16385))
	truncated := len(body) > 16384
	if truncated {
		body = body[:16384]
	}
	headers := map[string]string{}
	for _, h := range []string{"Content-Type", "Content-Length", "Server", "Location"} {
		if v := resp.Header.Get(h); v != "" {
			headers[h] = truncate(v, 300)
		}
	}
	out := map[string]any{
		"available": true, "url": url, "status": resp.StatusCode,
		"headers": headers, "body_truncated": truncated,
		"elapsed_ms": time.Since(start).Milliseconds(),
	}
	if bytes.IndexByte(body, 0) >= 0 {
		out["body"] = fmt.Sprintf("[binary body, %d bytes]", len(body))
	} else {
		out["body"] = string(body)
	}
	return protocol.JSONResult(out), nil
}
