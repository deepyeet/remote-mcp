package server

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
	"unicode/utf8"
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
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("audit log dir: %w", err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("audit log: %w", err)
	}
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return nil, fmt.Errorf("audit log chmod: %w", err)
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
	fields = sanitizeToolCallFields(kind, fields)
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
// byte count only. The atomic_edit files/dry_run special cases are
// gated on the tool name: a files key on any other tool (malformed
// call today, different semantics tomorrow) is redacted like any
// other non-allowlisted argument, never path-logged.
func SummarizeArgs(tool string, raw json.RawMessage) map[string]any {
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
		if tool == "atomic_edit" && k == "files" {
			// atomic_edit: log only count, paths (capped) and edit
			// count. Edit bodies and expected hashes never reach
			// the audit record.
			out[k] = summarizeAtomicFiles(v)
			continue
		}
		if (tool == "atomic_edit" || tool == "lsp_rename") && k == "dry_run" {
			if b, ok := v.(bool); ok {
				out[k] = b
				continue
			}
		}
		// file_info's sha256 flag is a bool, not a hash: log it only
		// for file_info and only as a bool, so a string value (or the
		// same key on any other tool) stays redacted.
		if tool == "file_info" && k == "sha256" {
			if b, ok := v.(bool); ok {
				out[k] = b
				continue
			}
		}
		if isLSPTool(tool) {
			if sum, ok := summarizeLSPArg(tool, k, v); ok {
				out[k] = sum
				continue
			}
		}
		// write_stdin's offset and coalescing window: logged only as
		// numbers, so a malformed call cannot put text in the record.
		if tool == "write_stdin" && (k == "since_offset" || k == "coalesce_ms") {
			if n, ok := v.(float64); ok {
				out[k] = n
				continue
			}
		}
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

// summarizeAtomicFiles reduces an atomic_edit files array to
// {count, paths, edit_count}; anything unrecognized is dropped.
func summarizeAtomicFiles(v any) map[string]any {
	files, ok := v.([]any)
	if !ok {
		return map[string]any{"count": 0}
	}
	paths := []string{}
	editCount := 0
	for _, item := range files {
		entry, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if p, ok := entry["path"].(string); ok && len(paths) < 32 {
			if len(p) > 200 {
				p = p[:200] + "…"
			}
			paths = append(paths, p)
		}
		if edits, ok := entry["edits"].([]any); ok {
			editCount += len(edits)
		}
	}
	return map[string]any{
		"count": len(files), "paths": paths, "edit_count": editCount,
	}
}

func isLSPTool(tool string) bool {
	switch tool {
	case "lsp_status", "lsp_diagnostics", "lsp_navigate", "lsp_rename":
		return true
	}
	return false
}

// truncateUTF8 cuts s to at most maxBytes on a UTF-8 rune boundary,
// appending "…" when truncated.
func truncateUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	cut := 0
	for cut < len(s) {
		_, size := utf8.DecodeRuneInString(s[cut:])
		if cut+size > maxBytes {
			break
		}
		cut += size
	}
	return s[:cut] + "…"
}

// summarizeLSPArg allows only path/cwd (via keep), language, action,
// severity, numeric line/column, and capped paths lists for LSP tools.
// query, symbol, new_name and any other argument stay redacted.
func summarizeLSPArg(tool, k string, v any) (any, bool) {
	switch k {
	case "language", "action", "severity":
		if s, ok := v.(string); ok {
			return truncateUTF8(s, 40), true
		}
	case "line", "column":
		if n, ok := v.(float64); ok {
			return n, true
		}
	case "paths":
		if tool == "lsp_diagnostics" {
			if arr, ok := v.([]any); ok {
				paths := make([]string, 0, min(len(arr), 32))
				for _, item := range arr {
					if s, ok := item.(string); ok && len(paths) < 32 {
						paths = append(paths, truncateUTF8(s, 200))
					}
				}
				return map[string]any{"count": len(arr), "paths": paths}, true
			}
		}
	}
	return nil, false
}
