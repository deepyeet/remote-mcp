// Package protocol defines the native tool/result types shared by the host
// executor, the document pack registry and the MCP mapping. Derived from
// soren-labs/rmc (MIT); the Hub/node wire protocol was removed in this fork.
package protocol

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"unicode/utf8"
)

var Version = "0.1.0"

const MaxMessageBytes = 4 << 20

// DocumentAccess is the per-principal document-pack access level
// (plan section 3.4). The zero value is invalid; every resolution path
// fails closed to AccessOff.
type DocumentAccess string

const (
	AccessOff  DocumentAccess = "off"
	AccessRead DocumentAccess = "read"
	AccessFull DocumentAccess = "full"
)

func (a DocumentAccess) Valid() bool {
	return a == AccessOff || a == AccessRead || a == AccessFull
}

// Rank orders access levels; invalid values rank below off so a corrupt
// value can never satisfy a requirement.
func (a DocumentAccess) Rank() int {
	switch a {
	case AccessOff:
		return 0
	case AccessRead:
		return 1
	case AccessFull:
		return 2
	}
	return -1
}

// Allows reports whether access a satisfies a tool requiring req. An
// empty requirement is a host tool: document access does not gate it
// (disabled_tools and the caller allowlist still do).
func (a DocumentAccess) Allows(req DocumentAccess) bool {
	if req == "" {
		return true
	}
	if !req.Valid() || !a.Valid() {
		return false
	}
	return a.Rank() >= req.Rank()
}

// DeploymentProfile is the per-instance document-pack profile
// (plan section 3.4), distinct from per-principal DocumentAccess.
type DeploymentProfile string

const (
	ProfileVMDoc DeploymentProfile = "vm-doc"
	ProfilePiDoc DeploymentProfile = "pi-doc"
	ProfileOff   DeploymentProfile = "off"
)

func (p DeploymentProfile) Valid() bool {
	return p == ProfileVMDoc || p == ProfilePiDoc || p == ProfileOff
}

// Annotations carries the full MCP ToolAnnotations hint set. Pointer
// fields distinguish "explicitly false" (document pack: destructive and
// open-world are false and must be advertised as such) from "unset"
// (legacy host tools, whose wire shape is unchanged).
type Annotations struct {
	ReadOnly    bool
	Destructive *bool
	Idempotent  bool
	OpenWorld   *bool
}

func BoolPtr(b bool) *bool { return &b }

// FullAnnotations builds an annotation set with every hint explicit.
func FullAnnotations(readOnly, destructive, idempotent, openWorld bool) *Annotations {
	return &Annotations{
		ReadOnly:    readOnly,
		Destructive: BoolPtr(destructive),
		Idempotent:  idempotent,
		OpenWorld:   BoolPtr(openWorld),
	}
}

type Tool struct {
	Name        string
	Description string
	// InputSchema is the legacy host-tool schema shape. Document-pack
	// tools set InputSchemaRaw to the exact bundled 2020-12 schema
	// bytes, which take precedence when advertising and validating.
	InputSchema    map[string]any
	InputSchemaRaw json.RawMessage
	// OutputSchemaRaw is the bundled 2020-12 output schema for
	// document/job tools. It is nil for all 36 legacy host tools, whose
	// outputs are not schema-validated (plan section 4.1).
	OutputSchemaRaw json.RawMessage
	// ReadOnly is the legacy single hint, used when Annotations is nil.
	ReadOnly    bool
	Annotations *Annotations
	// Access is the minimum document access required to discover and
	// call this tool; empty means a host tool.
	Access DocumentAccess
	// Pack names the owning pack ("document") or is empty for host tools.
	Pack string
}

type Image struct {
	MIMEType string `json:"mime_type"`
	Data     []byte `json:"data"`
}

// ResourceLink is the MCP resource_link content projection
// (schemas/v1/error.schema.json#/$defs/ResourceLink). URI is a logical
// artifact:// or manifest:// URI, never a host filesystem path.
type ResourceLink struct {
	URI       string `json:"uri"`
	Name      string `json:"name"`
	MIMEType  string `json:"mime_type,omitempty"`
	SizeBytes *int64 `json:"size_bytes,omitempty"`
}

// ErrorCodes is the frozen 29-value stable error_code enum
// (plan section 4.2, schemas/v1/error.schema.json#/$defs/ErrorCode).
// internal/worker carries the same enum for the UDS wire; a pack test
// cross-checks the two so they cannot drift silently.
var ErrorCodes = []string{
	"encrypted_pdf", "password_required", "password_wrong", "xfa_form",
	"signed_form_protected", "unsupported_format", "missing_dependency",
	"model_missing", "low_confidence_review", "no_document",
	"output_exists", "path_outside_roots", "queue_full",
	"worker_unavailable", "worker_crashed", "worker_restarted",
	"resource_limit", "budget_exceeded", "timeout", "cancelled",
	"validation_failed", "redaction_residue", "form_field_unknown",
	"form_value_invalid", "unmapped_glyphs", "signature_invalid",
	"duplicate_of", "cursor_stale", "needs_input",
}

func ValidErrorCode(code string) bool {
	for _, c := range ErrorCodes {
		if c == code {
			return true
		}
	}
	return false
}

// StructuredError is the typed tool error (plan section 4.2,
// schemas/v1/error.schema.json#/$defs/StructuredError). Error prose must
// be sanitized: no host paths, stack traces, secrets or document text.
type StructuredError struct {
	ErrorCode    string   `json:"error_code"`
	Error        string   `json:"error"`
	Hint         string   `json:"hint,omitempty"`
	NextAction   string   `json:"next_action,omitempty"`
	RetryAfterMs *int     `json:"retry_after_ms,omitempty"`
	NeedsInput   []string `json:"needs_input,omitempty"`
}

// Validate mirrors the schema constraints so Convert/ConvertAck can fail
// closed on a malformed structured error instead of emitting it.
func (e *StructuredError) Validate() error {
	if e == nil {
		return fmt.Errorf("structured error is nil")
	}
	if !ValidErrorCode(e.ErrorCode) {
		return fmt.Errorf("invalid error_code %q", e.ErrorCode)
	}
	// Invalid UTF-8 would be silently replaced with U+FFFD at
	// marshal time; the wire contract is exact text, so reject it.
	for _, s := range []string{e.Error, e.Hint, e.NextAction} {
		if !utf8.ValidString(s) {
			return fmt.Errorf("structured error text is not valid UTF-8")
		}
	}
	if n := utf8.RuneCountInString(e.Error); n == 0 || n > 1024 {
		return fmt.Errorf("error must be 1..1024 codepoints")
	}
	if utf8.RuneCountInString(e.Hint) > 512 {
		return fmt.Errorf("hint exceeds 512 codepoints")
	}
	if utf8.RuneCountInString(e.NextAction) > 128 {
		return fmt.Errorf("next_action exceeds 128 codepoints")
	}
	if e.RetryAfterMs != nil && (*e.RetryAfterMs < 0 || *e.RetryAfterMs > 3600000) {
		return fmt.Errorf("retry_after_ms out of bounds")
	}
	if e.ErrorCode == "needs_input" && len(e.NeedsInput) == 0 {
		return fmt.Errorf("needs_input error requires needs_input list")
	}
	if e.ErrorCode != "needs_input" && e.ErrorCode != "password_required" && len(e.NeedsInput) > 0 {
		return fmt.Errorf("needs_input only valid for needs_input or password_required")
	}
	if len(e.NeedsInput) > 32 {
		return fmt.Errorf("needs_input exceeds 32 items")
	}
	seen := map[string]bool{}
	for _, f := range e.NeedsInput {
		if !utf8.ValidString(f) {
			return fmt.Errorf("needs_input item is not valid UTF-8")
		}
		if n := utf8.RuneCountInString(f); n == 0 || n > 128 {
			return fmt.Errorf("needs_input item must be 1..128 codepoints")
		}
		if seen[f] {
			return fmt.Errorf("duplicate needs_input item %q", f)
		}
		seen[f] = true
	}
	return nil
}

type Result struct {
	Data          json.RawMessage  `json:"data,omitempty"`
	Image         *Image           `json:"image,omitempty"`
	Images        []Image          `json:"images,omitempty"`
	ResourceLinks []ResourceLink   `json:"resource_links,omitempty"`
	Error         string           `json:"error,omitempty"`
	StructError   *StructuredError `json:"struct_error,omitempty"`
}

// IsError reports whether the result is an error in either the legacy
// string form or the structured form. _ack must never report ok:true
// when this is true.
func (r Result) IsError() bool { return r.Error != "" || r.StructError != nil }

func JSONResult(value any) Result {
	b, err := json.Marshal(value)
	if err != nil {
		return Result{Error: err.Error()}
	}
	return Result{Data: b}
}

// ErrorResult builds a structured-error result. An invalid code or
// oversized prose is replaced with a generic validation_failed error so
// callers can never emit an off-contract error shape.
func ErrorResult(code, message, hint, nextAction string) Result {
	se := &StructuredError{ErrorCode: code, Error: message, Hint: hint, NextAction: nextAction}
	if err := se.Validate(); err != nil {
		se = &StructuredError{
			ErrorCode:  "validation_failed",
			Error:      "tool failed with an invalid structured error",
			NextAction: "retry_later",
		}
	}
	return Result{StructError: se}
}

// WorkerUnavailableResult is the U1.1 stub outcome for every document/job
// tool until the U1.3 worker client lands.
func WorkerUnavailableResult() Result {
	retry := 5000
	return Result{StructError: &StructuredError{
		ErrorCode:    "worker_unavailable",
		Error:        "document worker is not available on this instance yet",
		Hint:         "The document pack registry and access control are live, but the worker dispatch lands in a later unit; retry after the worker is deployed.",
		NextAction:   "retry_later",
		RetryAfterMs: &retry,
	}}
}

type Device struct {
	ID       string `json:"id"`
	Hostname string `json:"hostname"`
	OS       string `json:"os"`
	Arch     string `json:"arch"`
	Username string `json:"username"`
	UID      string `json:"uid"`
	EUID     string `json:"euid,omitempty"`
	Home     string `json:"home"`
	Version  string `json:"version"`
	Online   bool   `json:"online"`
}

// Caller is the tailnet identity of a connecting node, from WhoIs. It
// lives in protocol so mcpserver can carry it in the request context
// without an import cycle; internal/server aliases it as server.Caller.
type Caller struct {
	NodeName  string   // MagicDNS name, e.g. juju-vm-mcp.tail1d4696.ts.net
	UserLogin string   // empty for tagged devices
	Tags      []string // e.g. tag:res-mcp
	// Loopback marks the --listen test mode, where WhoIs is disabled and
	// the bearer token is the only factor. Its principal string stays
	// the historical "loopback".
	Loopback bool
}

// Identity is a stable principal string for audit and session ownership.
// It returns "" when the caller carries no usable identity (nil caller,
// or no node, user or tag): an empty principal must fail closed at the
// auth/session layer, never collapse distinct unknown callers into a
// shared "unknown" principal that could reuse each other's sessions.
func (c *Caller) Identity() string {
	if c == nil {
		return ""
	}
	if c.Loopback {
		return "loopback"
	}
	node := strings.TrimSuffix(strings.TrimSpace(c.NodeName), ".")
	user := strings.TrimSpace(c.UserLogin)
	// Node-scoped: audit attribution and session ownership must not be
	// shared across every device a user owns.
	if node != "" && user != "" {
		return "node:" + node + "|user:" + user
	}
	if node != "" {
		return "node:" + node
	}
	if user != "" {
		return "user:" + user
	}
	if tags := c.normalizedTags(); len(tags) > 0 {
		// Tag-only identity (no node/user from WhoIs): still
		// distinguishable for audit and session ownership instead
		// of collapsing every such caller into one principal.
		names := make([]string, len(tags))
		for i, t := range tags {
			names[i] = strings.TrimPrefix(t, "tag:")
		}
		return "tag:" + strings.Join(names, ",")
	}
	return ""
}

// normalizedTags returns the caller's tags trimmed, lower-cased,
// de-duplicated and sorted, dropping empty entries. WhoIs tags carry
// the "tag:" prefix; a bare entry is kept as-is here so Identity stays
// descriptive, but Allowed requires the prefixed form.
func (c *Caller) normalizedTags() []string {
	seen := map[string]bool{}
	var tags []string
	for _, t := range c.Tags {
		t = strings.ToLower(strings.TrimSpace(t))
		if t == "" || t == "tag:" || seen[t] {
			continue
		}
		seen[t] = true
		tags = append(tags, t)
	}
	sort.Strings(tags)
	return tags
}

// Allowed reports whether any configured caller entry matches. Entries
// are "node:<magicdns-name>", "user:<login>" or "tag:<tag>"; the same
// matcher gates allowed_callers and document principal_access rules.
//
// Malformed entries never match: a missing colon, an empty or
// whitespace-bearing value, or a value that itself carries a prefix
// ("tag:tag:muse") is rejected rather than matching an equally empty
// caller field. Caller fields must be non-empty to match, and caller
// tags must carry the "tag:" prefix WhoIs reports.
func (c *Caller) Allowed(allowed []string) bool {
	if c == nil || c.Loopback {
		return false
	}
	node := strings.TrimSuffix(strings.TrimSpace(c.NodeName), ".")
	user := strings.TrimSpace(c.UserLogin)
	for _, entry := range allowed {
		kind, value, ok := strings.Cut(strings.TrimSpace(entry), ":")
		kind = strings.ToLower(strings.TrimSpace(kind))
		value = strings.TrimSpace(value)
		if !ok || value == "" || strings.ContainsAny(value, " \t\r\n") ||
			strings.Contains(value, ":") {
			continue
		}
		switch kind {
		case "node":
			if node != "" && strings.EqualFold(node, strings.TrimSuffix(value, ".")) {
				return true
			}
		case "user":
			if user != "" && strings.EqualFold(user, value) {
				return true
			}
		case "tag":
			for _, t := range c.normalizedTags() {
				if strings.EqualFold(t, "tag:"+value) {
					return true
				}
			}
		}
	}
	return false
}
