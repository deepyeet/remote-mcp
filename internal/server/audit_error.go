package server

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

// Audit error redaction (S0).
//
// SummarizeArgs already keeps content-bearing arguments out of the audit
// record, but error prose was logged verbatim, and several tools echo
// caller content in their errors: apply_patch names the missing @@
// anchor, search/journal_search quote the invalid regexp, edit_block and
// atomic_edit quote paths plus edit context, git tools quote refs and
// repo stderr, wait_for quotes its pattern. The caller still receives
// the full error text; only the audit record changes.
//
// Error prose is therefore allowlisted per tool. auditErrorProse holds
// the tools whose errors can only name paths, units, containers or
// sessions (all already logged via SummarizeArgs). Everything else,
// including unknown and future tools, logs error_class and error_bytes
// instead of the prose. Adding a tool means deciding which side it is
// on; TestAuditErrorProseCoversKnownTools fails until that decision is
// recorded.
var auditErrorProse = map[string]bool{
	"device_info": true, "exec_command": true, "write_stdin": true,
	"list_processes": true, "terminate_process": true, "read": true,
	"read_multiple_files": true, "tail_file": true, "write_file": true,
	"move_path": true, "copy_path": true, "create_directory": true,
	"file_info": true, "directory_tree": true, "view_image": true,
	"host_overview": true, "unit_status": true, "unit_logs": true,
	"unit_control": true, "docker_ps": true, "docker_logs": true,
	"docker_stats": true, "docker_inspect": true, "docker_control": true,
	"gpu_status": true, "http_probe": true,
}

// sanitizeToolCallFields is called as the first line of (*Audit).Event.
// For kind "tool_call" with a string "error" field, it returns a copy in
// which the prose is kept (one line, at most 300 bytes, cut on a rune
// boundary) only for tools in auditErrorProse, and otherwise replaced by
// error_class and error_bytes. A missing or non-string tool field is
// treated as unknown, hence withheld. Any other record is returned
// unchanged. It never mutates the caller's map.
func sanitizeToolCallFields(kind string, fields map[string]any) map[string]any {
	if kind != "tool_call" {
		return fields
	}
	msg, ok := fields["error"].(string)
	if !ok {
		return fields
	}
	tool, _ := fields["tool"].(string)
	out := make(map[string]any, len(fields)+1)
	for k, v := range fields {
		out[k] = v
	}
	// error_class/error_bytes are derived here, never accepted from the
	// caller, so a spoofed pair cannot ride along with kept prose.
	delete(out, "error_class")
	delete(out, "error_bytes")
	if auditErrorProse[tool] {
		out["error"] = auditErrorLine(msg)
		return out
	}
	delete(out, "error")
	out["error_class"] = auditErrorClass(tool, msg)
	out["error_bytes"] = len(msg)
	return out
}

// auditErrorLine reduces kept prose to its first line, at most 300
// bytes, cut on a rune boundary.
func auditErrorLine(msg string) string {
	if i := strings.IndexAny(msg, "\r\n"); i >= 0 {
		msg = msg[:i]
	}
	if len(msg) <= 300 {
		return msg
	}
	cut := 0
	for cut < len(msg) {
		_, size := utf8.DecodeRuneInString(msg[cut:])
		if cut+size > 300 {
			break
		}
		cut += size
	}
	return msg[:cut]
}

// auditErrorClass classifies a withheld error from fixed prefixes of
// our own messages, never from caller text: the message is matched at
// its start only, so a pattern, anchor or path that merely contains
// words like "timeout" or "disabled" cannot steer the class. Two
// templates interpolate caller text before their distinguishing words
// (the disabled-tool and missing-anchor messages); those are matched
// as whole templates against the known tool name / quoted anchor slot,
// not by scanning. Errors that start with a caller path or a raw OS
// message deliberately fall through to "other" rather than being
// classified by their suffix. The class is coarse telemetry, not a
// security decision.
func auditErrorClass(tool, msg string) string {
	if msg == fmt.Sprintf("tool %q is disabled on this instance", tool) ||
		strings.HasPrefix(msg, "not enabled on this instance") {
		return "disabled"
	}
	if isMissingAnchorError(msg) {
		return "not_found"
	}
	for _, rule := range auditErrorClassPrefixes {
		for _, prefix := range rule.prefixes {
			if strings.HasPrefix(msg, prefix) {
				return rule.class
			}
		}
	}
	return "other"
}

// isMissingAnchorError matches apply_patch's
// `anchor %q not found after the previous hunk` template as a whole,
// with the `<path>: ` prefix apply_patch wraps it in, so the
// caller-supplied anchor inside the quotes cannot fake the class: the
// message must end with the template and the quoted slot must contain
// no unescaped quote.
func isMissingAnchorError(msg string) bool {
	const head, tail = `anchor "`, `" not found after the previous hunk`
	if !strings.HasSuffix(msg, tail) {
		return false
	}
	start := 0
	if !strings.HasPrefix(msg, head) {
		i := strings.LastIndex(msg, ": "+head)
		if i < 0 {
			return false
		}
		start = i + len(": ")
	}
	if len(msg) < start+len(head)+len(tail) {
		return false
	}
	quoted := msg[start+len(head) : len(msg)-len(tail)]
	for i := 0; i < len(quoted); i++ {
		switch quoted[i] {
		case '\\':
			i++ // %q escape; the next byte is part of it
		case '"':
			return false // unescaped quote: not a single %q slot
		}
	}
	return true
}

type auditErrorClassRule struct {
	class    string
	prefixes []string
}

var auditErrorClassPrefixes = []auditErrorClassRule{
	{"invalid_arguments", []string{
		"invalid arguments:", "invalid pattern:",
		"pattern is not a valid RE2 regexp:",
		"file_pattern is not a valid RE2 regexp:",
		"invalid glob ", "invalid journal time ", "invalid priority ",
		"invalid git ref ", "invalid file filter ",
		"file filter must stay inside the repo:",
		"invalid container name/id ", "invalid unit name ",
		"invalid base64 content:", "invalid text line range",
		"invalid patch header on line ", "invalid or unsupported image:",
		"tool arguments must be a JSON object", "tool arguments exceed ",
		"expected one JSON argument object", "unknown device tool ",
		"unknown signal", "action must be ", "signal must be ",
		"encoding must be ", "mode must be octal", "output_mode must be ",
		"cmd must contain ", "stdin input exceeds ",
		"request_id exceeds ", "old_string must not be empty",
		"old_string/new_string exceed ", "expected_replacements must be ",
		"expected_sha256 must be ", "expected_sha256 replaces ",
		"expected_size applies only ", "expected_size must be ",
		"append adds to an existing file and cannot be combined",
		"paths must contain ", "path must not be empty", "path contains NUL",
		"path is required with file_pattern", "patch must start with ",
		"patch has no file operations", "patch exceeds ",
		"patch path must not be empty", "a patch may modify at most ",
		"combined patch input and output exceeds ", "empty update hunk",
		"added file line ", "expected @@ before hunk line ",
		"files must contain ", "at most ", "file is required",
		"blame range is capped ", "start_line/end_line must be ",
		"limit must be between ", "lines must be between ",
		"max_bytes must be between ", "max_lines_per_file must be between ",
		"max_bytes_per_file must be between ", "max_depth must be between ", "max_results must be between ",
		"query must be between ", "query has no usable tokens",
		"glob must be at most ", "code_search needs a git repository",
		"lsp_diagnostics requires a git repository",
		"lsp_navigate requires a git repository",
		"lsp_rename requires a git repository",
		"invalid navigate action ", "invalid severity ",
		"unknown language ", "new_name must ",
		"workspace_symbols requires language",
		"paths entries must not be empty",
		"max_entries must be between ", "timeout_ms must be between ",
		"timeout_seconds must be between ", "port must be between ",
		"pattern must be at most ", "file_pattern must be at most ",
		"pattern is limited to ", "set exactly one of ",
		"from and to are required", "from and to are the same ",
		"to must not be inside from", "tail_lines cannot be combined",
		"tail_lines must be between ", "offset must be ",
		"only PNG, JPEG and GIF", "image exceeds ",
		"image dimensions exceed ", "INT signal is not supported",
		"PTY resize is not supported", "tty=true is not supported",
		"cannot resize a piped session", "rows and cols must both be ",
		"decoded file content exceeds ",
	}},
	{"not_found", []string{
		"no such process", "unknown session for this principal",
		"nvidia-smi not found",
	}},
	{"permission", []string{
		"refusing to ", "a nonempty authenticated principal is required",
		"repository root ", "lsp is disabled:",
	}},
	{"timeout", []string{
		"context deadline exceeded", "code index build exceeded ",
	}},
	{"cancelled", []string{
		"context canceled", "call cancelled while session ",
		"stop requested for session ",
	}},
	{"busy", []string{
		"device is busy", "search limit reached",
		"running session limit reached", "session capacity reached",
		"idempotency record capacity reached",
		"earlier stdin input is still waiting",
		"request_id already executed", "request_id was already used",
		"all ",
	}},
}
