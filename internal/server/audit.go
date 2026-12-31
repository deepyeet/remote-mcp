package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/deepyeet/remote-mcp/internal/protocol"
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

var (
	reSafeAuditEnum   = regexp.MustCompile(`^[a-z0-9_-]{1,64}$`)
	reAuditArtifactID = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	// Only the exact shape docstore mints (job_ + 16 random bytes hex).
	// The wider schema pattern would let a lowercase sentinel ride in
	// as a plausible-looking job id (B1 round 2).
	reAuditJobID     = regexp.MustCompile(`^job_[0-9a-f]{32}$`)
	reAuditSessionID = regexp.MustCompile(`^[0-9a-f]{16,64}$`)
	reOctalMode      = regexp.MustCompile(`^[0-7]{3,4}$`)
)

// auditEnumValues is the exact set of schema enum/const strings that may
// appear under each document-tool argument key. A pattern such as
// ^[a-z0-9_-]+$ is not an allowlist: any lowercase sentinel matches it
// and would be echoed into the audit log (B1 round 2). Values not in
// the exact set for their key are redacted.
var auditEnumValues = map[string]map[string]bool{
	"action":              enumSet("add", "add_note", "append", "clear", "delete", "flatten", "gc_cache", "info", "list", "set", "strip"),
	"mode":                enumSet("apply", "both", "by_bookmarks", "by_pages", "by_ranges", "document_tile", "every_n_pages", "exact_phash", "field", "force_ocr", "long_receipt", "panorama", "pdf_diff", "pii", "preview", "redo_ocr", "regex", "skip_text", "text"),
	"profile":             enumSet("balanced", "compact", "lossless"),
	"recipe":              enumSet("book_scan", "filing_proposal", "form_fill_batch", "image_batch", "optimize_for_llm", "photo_scan", "publish_clean", "receipt_archive", "searchable_pdf", "stitch_and_ocr", "tax_evidence_pack"),
	"scope":               enumSet("affected_pages", "all_pages", "corpus", "document"),
	"format":              enumSet("jpeg", "json", "markdown", "pdf", "png", "rows", "tiff", "webp"),
	"engine":              enumSet("auto", "constrained", "opencv_scans", "rapidocr_medium", "rapidocr_small", "rapidocr_tiny", "tesseract"),
	"output_type":         enumSet("pdf", "pdfa-2b"),
	"extract_kv":          enumSet("none", "receipt"),
	"dewarp":              enumSet("auto", "force", "off"),
	"dewarp_engine":       enumSet("elastic", "fragment", "legacy"),
	"appearance_strategy": enumSet("auto_cjk", "need_appearances", "overlay_flatten"),
	"retention_filter":    enumSet("derivative", "ephemeral_sensitive", "origin", "read_cache"),
	"state_filter":        enumSet("cancelled", "completed", "failed", "queued", "working"),
	"hidden_text_policy":  enumSet("include_flagged", "strip_and_flag"),
}

// hostAuditEnumValues is the same exact-set rule for host-tool keys.
var hostAuditEnumValues = map[string]map[string]bool{
	"signal":      enumSet("INT", "KILL", "TERM"),
	"encoding":    enumSet("base64", "utf8"),
	"output_mode": enumSet("head_tail", "stream", "tail"),
}

func enumSet(vals ...string) map[string]bool {
	out := make(map[string]bool, len(vals))
	for _, v := range vals {
		out[v] = true
	}
	return out
}

// SanitizeAuditErrorCode returns code when it is one of the frozen 29
// protocol error codes, else "validation_failed". Audit records for
// document tools log only this code, never raw error prose (M-20).
func SanitizeAuditErrorCode(code string) string {
	if protocol.ValidErrorCode(code) {
		return code
	}
	return "validation_failed"
}

// SanitizeAuditToolName returns tool only when it is a registered tool
// matching ^[a-z0-9_-]{1,64}$; unknown or hostile tool names are never
// echoed raw into audit logs (B1).
func SanitizeAuditToolName(tool string, known bool) string {
	if known && reSafeAuditEnum.MatchString(tool) {
		return tool
	}
	return "<unknown_tool>"
}

func jsonByteSize(v any) int {
	b, err := json.Marshal(v)
	if err != nil {
		return 0
	}
	return len(b)
}

func redactAuditValue(v any) string {
	switch tv := v.(type) {
	case map[string]any:
		return fmt.Sprintf("<redacted %d entries, %d bytes>", len(tv), jsonByteSize(tv))
	case []any:
		return fmt.Sprintf("<redacted %d items, %d bytes>", len(tv), jsonByteSize(tv))
	default:
		return fmt.Sprintf("<redacted %d bytes>", jsonByteSize(tv))
	}
}

func decodeAuditArgsObject(raw json.RawMessage) (map[string]any, bool) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var args map[string]any
	if err := dec.Decode(&args); err != nil || args == nil {
		return nil, false
	}
	return args, true
}

func isStrictAuditInt(v any) (int64, bool) {
	num, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	n, err := strconv.ParseInt(num.String(), 10, 64)
	if err != nil {
		return 0, false
	}
	return n, true
}

// SummarizeArgs produces a redacted argument summary for audit of host
// tools. Strictly allowlist-shaped (B1): ONLY allowlisted key names may
// appear in the output map, and only safe scalar values are kept. All
// unallowlisted keys (including arbitrary caller keys or form-field maps)
// are collapsed into a single _redacted_args count/byte summary so
// caller-controlled map keys can never leak into audit logs. The
// atomic_edit files/dry_run, LSP and write_stdin offset special cases
// are gated on the tool name: the same keys on any other tool are
// redacted like any other non-allowlisted argument, never path-logged.
func SummarizeArgs(tool string, raw json.RawMessage) map[string]any {
	args, ok := decodeAuditArgsObject(raw)
	if !ok {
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
	// Typed keys: a value of the wrong JSON type under a known key is
	// caller-controlled prose, not the flag/number it claims to be, so
	// it is redacted instead of echoed (host audit hardening).
	boolKeys := map[string]bool{
		"tty": true, "login": true, "overwrite": true, "append": true,
		"wait_for_exit": true, "close_stdin": true, "literal": true,
		"case_insensitive": true, "include_hidden": true,
		"include_dependencies": true, "create_parents": true,
		"clean_ansi": true,
	}
	intKeys := map[string]bool{
		"yield_time_ms": true, "timeout_seconds": true,
		"max_output_bytes": true, "max_results": true, "max_bytes": true,
		"max_depth": true, "context_lines": true, "start_line": true,
		"end_line": true, "tail_lines": true, "offset": true,
		"rows": true, "cols": true,
	}
	out := make(map[string]any, len(args))
	var redactedKeys, redactedBytes int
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
			if n, ok := isStrictAuditInt(v); ok {
				out[k] = n
				continue
			}
		}
		if !keep[k] {
			redactedKeys++
			redactedBytes += len(k) + jsonByteSize(v)
			continue
		}
		switch {
		case hostAuditEnumValues[k] != nil:
			if s, ok := v.(string); ok && hostAuditEnumValues[k][s] {
				out[k] = s
			} else {
				out[k] = redactAuditValue(v)
			}
		case k == "mode":
			if s, ok := v.(string); ok && reOctalMode.MatchString(s) {
				out[k] = s
			} else {
				out[k] = redactAuditValue(v)
			}
		case k == "session_id":
			if s, ok := v.(string); ok && reAuditSessionID.MatchString(s) {
				out[k] = s
			} else {
				out[k] = redactAuditValue(v)
			}
		case boolKeys[k]:
			if b, ok := v.(bool); ok {
				out[k] = b
			} else {
				out[k] = redactAuditValue(v)
			}
		case intKeys[k]:
			if n, ok := isStrictAuditInt(v); ok {
				out[k] = n
			} else {
				out[k] = redactAuditValue(v)
			}
		default:
			// Free-text host fields (cmd/path/from/to/cwd) are the
			// operator's own audit trail, kept truncated on a rune
			// boundary; non-strings are never kept.
			if s, ok := v.(string); ok {
				if len(s) > 200 {
					cut := 200
					for cut > 0 && (s[cut]&0xC0) == 0x80 {
						cut--
					}
					out[k] = s[:cut] + "…"
				} else {
					out[k] = s
				}
			} else {
				out[k] = redactAuditValue(v)
			}
		}
	}
	if redactedKeys > 0 {
		out["_redacted_args"] = fmt.Sprintf("<redacted %d keys, %d bytes>", redactedKeys, redactedBytes)
	}
	return out
}

// SummarizeDocumentArgs produces a B1 / C-A2 / M-20 compliant audit summary
// for document-pack tools:
//   - ONLY static allowlisted schema keys may appear in the output map;
//     unknown or caller-invented keys are collapsed into _redacted_args
//     so sentinels placed as map keys never leak into audit logs (B1).
//   - Whitelisted form-field value maps (values, records, field_overrides)
//     and every nested map/array/free-text/host-path field are NEVER logged
//     by key or value — only counts and byte sizes are recorded.
//   - Allowlisted enum tokens are kept ONLY if they are in the exact schema set for their key.
//   - Allowlisted artifact/job IDs are kept ONLY if they match the exact
//     sha256:<64hex> / job_<id> pattern (never host paths).
//   - Allowlisted booleans and integers are kept ONLY as typed scalars.
//
// auditToolKeys / auditToolEnums are the per-tool top-level schema
// allowlists (audit drift, round 4): a value valid for one tool's
// engine/mode/format is not logged for another tool where it is not
// a schema value, and keys outside the tool's top-level schema are
// collapsed as unknown.
var auditToolKeys = map[string]map[string]bool{
	"artifact_manage":       enumSet("_ack", "action", "artifact_id", "confirm_artifact_id", "cursor", "limit", "retention_filter"),
	"corpus_ingest":         enumSet("_ack", "cursor", "idempotency_key", "ocr_as_needed", "sources", "time_budget_ms", "wait_ms"),
	"document_capabilities": enumSet("_ack", "include_licenses", "include_models"),
	"document_compare":      enumSet("_ack", "mode", "sources"),
	"document_extract":      enumSet("_ack", "cursor", "format", "hidden_text_policy", "include", "max_bytes", "pages", "password_ref", "ref", "region", "source"),
	"document_find":         enumSet("_ack", "max_hits", "mode", "pages", "password_ref", "query", "source"),
	"document_inspect":      enumSet("_ack", "password_ref", "source"),
	"document_ocr":          enumSet("_ack", "engine", "extract_kv", "idempotency_key", "languages", "mask_card_digits", "mode", "output_type", "password_ref", "sidecars", "source", "wait_ms"),
	"document_pipeline":     enumSet("_ack", "idempotency_key", "inputs", "overrides", "params", "password_ref", "recipe", "resume_from_job", "wait_ms"),
	"document_redact":       enumSet("_ack", "dpi", "explicit_bboxes_only", "idempotency_key", "mode", "password_ref", "preview_artifact_id", "preview_binding_hash", "re_ocr", "scope", "source", "targets", "wait_ms"),
	"document_render":       enumSet("_ack", "contact_sheet", "dpi", "max_images", "pages", "password_ref", "ref", "region", "source"),
	"document_sanitize":     enumSet("_ack", "dry_run", "idempotency_key", "password_ref", "source", "strip", "wait_ms"),
	"document_search":       enumSet("_ack", "cursor", "hidden_text_policy", "limit", "password_ref", "query", "scope", "source"),
	"document_transform":    enumSet("_ack", "dry_run", "export_path", "idempotency_key", "ops", "password_ref", "sources", "wait_ms"),
	"form_fill":             enumSet("_ack", "allow_invalidate_signatures", "appearance_strategy", "flatten", "idempotency_key", "password_ref", "records", "render_verify", "source", "template_artifact_id", "values", "wait_ms"),
	"form_inspect":          enumSet("_ack", "detect_flat_labels", "password_ref", "source", "verify_signatures"),
	"image_process":         enumSet("_ack", "idempotency_key", "ops", "preserve_icc", "sources", "wait_ms"),
	"image_stitch":          enumSet("_ack", "engine", "idempotency_key", "mode", "ordered", "sources", "wait_ms"),
	"job_cancel":            enumSet("_ack", "job_id", "reason"),
	"job_status":            enumSet("_ack", "cursor", "job_id", "limit", "state_filter", "wait_ms"),
	"scan_process":          enumSet("_ack", "assemble_pdf", "dewarp", "dewarp_engine", "idempotency_key", "profile", "quad_overrides", "sources", "variants", "wait_ms"),
}

var auditToolEnums = map[string]map[string]map[string]bool{
	"artifact_manage":  {"action": enumSet("delete", "gc_cache", "info", "list")},
	"document_compare": {"mode": enumSet("both", "exact_phash", "pdf_diff")},
	"document_extract": {"format": enumSet("json", "markdown", "rows")},
	"document_find":    {"mode": enumSet("field", "pii", "regex", "text")},
	"document_ocr": {
		"engine":      enumSet("auto", "rapidocr_medium", "rapidocr_small", "rapidocr_tiny", "tesseract"),
		"extract_kv":  enumSet("none", "receipt"),
		"mode":        enumSet("force_ocr", "redo_ocr", "skip_text"),
		"output_type": enumSet("pdf", "pdfa-2b"),
	},
	"document_pipeline": {"recipe": auditEnumValues["recipe"]},
	"document_redact": {
		"mode":  enumSet("apply", "preview"),
		"scope": enumSet("affected_pages", "all_pages"),
	},
	"document_search": {"scope": enumSet("corpus", "document")},
	"form_fill":       {"appearance_strategy": auditEnumValues["appearance_strategy"]},
	"image_stitch": {
		"engine": enumSet("constrained", "opencv_scans"),
		"mode":   enumSet("document_tile", "long_receipt", "panorama"),
	},
	"scan_process": {"dewarp": enumSet("auto", "force", "off"), "dewarp_engine": auditEnumValues["dewarp_engine"], "profile": auditEnumValues["profile"]},
}

func SummarizeDocumentArgs(raw json.RawMessage) map[string]any {
	return SummarizeDocumentArgsForTool("", raw)
}

// SummarizeDocumentArgsForTool is SummarizeDocumentArgs with the
// tool's own top-level schema allowlists applied when tool is known.
func SummarizeDocumentArgsForTool(tool string, raw json.RawMessage) map[string]any {
	args, ok := decodeAuditArgsObject(raw)
	if !ok {
		return map[string]any{"_unparsed_bytes": len(raw)}
	}
	boolKeys := map[string]bool{
		"_ack": true, "dry_run": true, "flatten": true, "render_verify": true,
		"allow_invalidate_signatures": true, "re_ocr": true,
		"explicit_bboxes_only": true, "preserve_icc": true, "ordered": true,
		"assemble_pdf": true, "contact_sheet": true, "ocr_as_needed": true,
		"detect_flat_labels": true, "verify_signatures": true,
		"include_models": true, "include_licenses": true,
		"mask_card_digits": true,
	}
	intKeys := map[string]bool{
		"limit": true, "max_hits": true, "max_images": true, "max_bytes": true,
		"dpi": true, "wait_ms": true, "time_budget_ms": true,
	}
	artifactIDKeys := map[string]bool{
		"artifact_id": true, "confirm_artifact_id": true,
		"preview_artifact_id": true, "template_artifact_id": true,
	}
	jobIDKeys := map[string]bool{
		"job_id": true, "resume_from_job": true,
	}
	// Static allowlist of known sensitive/complex document-tool top-level
	// keys whose presence may be summarized by count/bytes without ever
	// echoing nested keys or values. Any key outside all allowlists above
	// and below is collapsed into _redacted_args.
	knownRedactedKeys := map[string]bool{
		"values": true, "records": true, "field_overrides": true,
		"overrides": true, "params": true, "source": true,
		"sources": true, "inputs": true, "export_path": true,
		"password_ref": true, "owner_password_ref": true,
		"query": true, "targets": true, "ops": true, "reason": true,
		"cursor": true, "ref": true, "quad_overrides": true,
		"idempotency_key": true, "strip": true, "languages": true,
		"variants": true, "sidecars": true, "pages": true,
		"region": true, "include": true, "preview_binding_hash": true,
	}

	out := make(map[string]any, len(args))
	var unknownKeys, unknownBytes int
	toolKeys := auditToolKeys[tool]
	for k, v := range args {
		if toolKeys != nil && !toolKeys[k] {
			unknownKeys++
			unknownBytes += len(k) + jsonByteSize(v)
			continue
		}
		enumVals := auditEnumValues[k]
		if toolEnums := auditToolEnums[tool]; toolEnums != nil {
			if ev, ok := toolEnums[k]; ok {
				enumVals = ev
			}
		}
		switch {
		case k == "extract_kv":
			if b, ok := v.(bool); ok {
				out[k] = b
			} else if s, ok := v.(string); ok && enumVals[s] {
				out[k] = s
			} else {
				out[k] = redactAuditValue(v)
			}
		case enumVals != nil:
			if s, ok := v.(string); ok && enumVals[s] {
				out[k] = s
			} else {
				out[k] = redactAuditValue(v)
			}
		case boolKeys[k]:
			if b, ok := v.(bool); ok {
				out[k] = b
			} else {
				out[k] = redactAuditValue(v)
			}
		case intKeys[k]:
			if n, ok := isStrictAuditInt(v); ok {
				out[k] = n
			} else {
				out[k] = redactAuditValue(v)
			}
		case artifactIDKeys[k]:
			if s, ok := v.(string); ok && reAuditArtifactID.MatchString(s) {
				out[k] = s
			} else {
				out[k] = redactAuditValue(v)
			}
		case jobIDKeys[k]:
			if s, ok := v.(string); ok && reAuditJobID.MatchString(s) {
				out[k] = s
			} else {
				out[k] = redactAuditValue(v)
			}
		case knownRedactedKeys[k]:
			out[k] = redactAuditValue(v)
		default:
			unknownKeys++
			unknownBytes += len(k) + jsonByteSize(v)
		}
	}
	if unknownKeys > 0 {
		out["_redacted_args"] = fmt.Sprintf("<redacted %d keys, %d bytes>", unknownKeys, unknownBytes)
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
		if n, ok := isStrictAuditInt(v); ok {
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
