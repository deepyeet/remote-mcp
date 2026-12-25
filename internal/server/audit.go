package server

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"
)

// Audit appends JSONL records. A nil *Audit is a no-op sink (stderr only
// via Event's caller). Audit failures never block tool execution, but are
// reported on stderr.
type Audit struct {
	mu sync.Mutex
	f  *os.File
}

func OpenAudit(path string) (*Audit, error) {
	if path == "" {
		return &Audit{}, nil
	}
	// Defense in depth behind config validation (which rejects
	// audit_log symlinks/aliases at load): never follow a symlink
	// here either, and never append to a file another account
	// owns, a hard-linked alias, or a too-open file silently
	// chmodded into compliance after exposure.
	if runtime.GOOS != "windows" {
		if fi, err := os.Lstat(path); err == nil {
			if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
				return nil, fmt.Errorf("audit log %q must be a non-symlink regular file", path)
			}
			if err := checkFileOwner(fi); err != nil {
				return nil, fmt.Errorf("audit log: %w", err)
			}
			if fi.Mode().Perm() != 0o600 || hasSpecialModeBits(fi.Mode()) {
				return nil, fmt.Errorf("audit log permissions %04o, must be 0600 with no special bits", fi.Mode().Perm())
			}
			if nlink, ok := fileLinkCount(fi); ok && nlink != 1 {
				return nil, fmt.Errorf("audit log %q has %d hard links, must be 1", path, nlink)
			}
		} else if !os.IsNotExist(err) {
			return nil, fmt.Errorf("audit log: %w", err)
		}
		if err := checkParentSafety("audit_log", path, false); err != nil {
			return nil, err
		}
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("audit log dir: %w", err)
	}
	f, err := os.OpenFile(path,
		os.O_CREATE|os.O_APPEND|os.O_WRONLY|auditOpenFlags, 0o600)
	if err != nil {
		return nil, fmt.Errorf("audit log: %w", err)
	}
	// Re-check the opened file itself: the path checks above and
	// this open are not atomic, so verify owner/mode/links on the
	// descriptor actually being appended to.
	if runtime.GOOS != "windows" {
		fi, err := f.Stat()
		if err != nil {
			f.Close()
			return nil, fmt.Errorf("audit log: %w", err)
		}
		if !fi.Mode().IsRegular() || checkFileOwner(fi) != nil ||
			fi.Mode().Perm() != 0o600 || hasSpecialModeBits(fi.Mode()) {
			f.Close()
			return nil, fmt.Errorf("audit log %q is not a 0600 regular file owned by the effective account", path)
		}
		if nlink, ok := fileLinkCount(fi); ok && nlink != 1 {
			f.Close()
			return nil, fmt.Errorf("audit log %q has %d hard links, must be 1", path, nlink)
		}
	}
	if runtime.GOOS == "windows" {
		if err := f.Chmod(0o600); err != nil {
			f.Close()
			return nil, fmt.Errorf("audit log chmod: %w", err)
		}
	}
	return &Audit{f: f}, nil
}

func (a *Audit) Close() error {
	if a == nil || a.f == nil {
		return nil
	}
	return a.f.Close()
}

func (a *Audit) Event(kind string, fields map[string]any) {
	rec := map[string]any{"ts": time.Now().UTC().Format(time.RFC3339Nano), "event": kind}
	for k, v := range fields {
		rec[k] = v
	}
	line, err := json.Marshal(rec)
	if err != nil {
		return
	}
	fmt.Fprintf(os.Stderr, "audit %s\n", line)
	if a == nil || a.f == nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, err := a.f.Write(append(line, '\n')); err != nil {
		fmt.Fprintf(os.Stderr, "audit log write failed: %v\n", err)
	}
}

// SummarizeArgs produces a redacted argument summary for audit.
// Allowlist-shaped: only named identifying fields are kept (truncated);
// everything else, including future tool arguments, is recorded as a
// byte count only.
func SummarizeArgs(raw json.RawMessage) map[string]any {
	var args map[string]any
	if err := json.Unmarshal(raw, &args); err != nil {
		return map[string]any{"_unparsed_bytes": len(raw)}
	}
	keep := map[string]bool{
		"cmd": true, "path": true, "from": true, "to": true, "cwd": true,
		"session_id": true, "tty": true, "login": true, "overwrite": true,
		"append": true, "yield_time_ms": true, "timeout_seconds": true,
		"max_output_bytes": true, "wait_for_exit": true, "signal": true,
		"close_stdin": true, "encoding": true, "literal": true,
		"case_insensitive": true, "include_hidden": true,
		"include_dependencies": true, "max_results": true, "max_bytes": true,
		"max_depth": true, "context_lines": true, "start_line": true,
		"end_line": true, "tail_lines": true, "offset": true,
		"create_parents": true, "mode": true, "rows": true, "cols": true,
		"output_mode": true, "clean_ansi": true,
	}
	out := make(map[string]any, len(args))
	for k, v := range args {
		if !keep[k] {
			out[k] = fmt.Sprintf("<redacted %d bytes>", len(fmt.Sprint(v)))
			continue
		}
		if str, ok := v.(string); ok && len(str) > 200 {
			out[k] = str[:200] + "…"
		} else {
			out[k] = v
		}
	}
	return out
}
