package lsp

import (
	"strconv"
	"time"
)

// Config is the operator's language-server configuration. It carries
// no "enabled" switch: an empty Roots list disables everything.
type Config struct {
	// Roots are the directories a language server may be started in,
	// or anywhere below. Each must be an absolute, existing directory
	// that is neither the filesystem root nor the home directory.
	// Symlinks are resolved once, by NewManager.
	Roots []string
	// Servers maps a language ("go", "python", "typescript") to the
	// absolute path of its server binary. A language that is absent or
	// empty is not configured.
	Servers map[string]string
	// MaxInst is the most server instances alive at once (1-4;
	// 0 means 2).
	MaxInst int
	// Idle stops an instance this long after its last request
	// (60s-3600s; 0 means 600s).
	Idle time.Duration
	// MaxRSSMB is the memory cap of one instance in MiB (256-4096;
	// 0 means 1536).
	MaxRSSMB int
}

// Location is a place in a file, as found by a language server.
type Location struct {
	// Path is the absolute path of a file URI, or the URI itself for
	// any other scheme.
	Path string `json:"path"`
	// Line is 1-based.
	Line int `json:"line"`
	// Column is 1-based and counts characters (Unicode code points).
	Column int `json:"column"`
	// Text is the source line, best effort and capped; empty when the
	// file cannot be read.
	Text string `json:"text,omitempty"`
	// OutsideRepo marks a target that is not under the root the
	// instance serves, including every non-file URI.
	OutsideRepo bool `json:"outside_repo,omitempty"`
}

// FileEdit is one file's new content, computed by Rename and not yet
// written.
type FileEdit struct {
	// Path is absolute, under the root, and free of symlinks.
	Path string
	// BeforeSHA is the hex sha256 of the content After was derived from.
	BeforeSHA string
	// After is the complete new content.
	After []byte
	// Replacements is the number of text edits applied.
	Replacements int
}

// Match is a line, in a file Rename did not edit, that still holds the
// old name as a whole word.
type Match struct {
	// Path is slash-separated and relative to the root.
	Path string `json:"path"`
	// Line is 1-based.
	Line int `json:"line"`
	// Count is the number of whole-word occurrences on the line.
	Count int `json:"count"`
}

// Severity names, from most to least severe.
const (
	SeverityError   = "error"
	SeverityWarning = "warning"
	SeverityInfo    = "info"
	SeverityHint    = "hint"
)

// DiagQuery selects what Diagnostics checks and returns.
type DiagQuery struct {
	// Paths restricts the check to these files or directories, either
	// relative to the root or absolute below it. Empty checks every
	// file of the language. A restricted check compares against the
	// baseline and leaves it as it is.
	Paths []string
	// Severity is the least severe level returned: "error" (the
	// default), "warning", "info" or "hint".
	Severity string
	// MaxResults caps the returned diagnostics (default 50, at most
	// 1000).
	MaxResults int
}

// Diagnostic is one problem a language server reported.
type Diagnostic struct {
	Path string `json:"path"` // absolute
	// Line and Column are 1-based; Column counts characters. EndLine
	// and EndColumn are the position just past the problem.
	Line      int    `json:"line"`
	Column    int    `json:"column"`
	EndLine   int    `json:"end_line"`
	EndColumn int    `json:"end_column"`
	Severity  string `json:"severity"`
	Code      string `json:"code,omitempty"`
	Source    string `json:"source,omitempty"`
	Message   string `json:"message"` // capped at 2 KiB
	// Text is the source line where the problem starts, capped.
	Text string `json:"text,omitempty"`
	// New marks a problem absent from the previous baseline.
	New bool `json:"new,omitempty"`
}

// DiagTotals counts diagnostics over all checked files, whatever
// severity was asked for. New counts new items at or above the
// requested severity.
type DiagTotals struct {
	Errors   int `json:"errors"`
	Warnings int `json:"warnings"`
	Infos    int `json:"infos"`
	Hints    int `json:"hints"`
	New      int `json:"new"`
}

// DiagResult is the answer to Diagnostics.
type DiagResult struct {
	Language string `json:"language"`
	Root     string `json:"root"`
	// Diagnostics are ordered git-dirty files first, then new items
	// first, then by path and position.
	Diagnostics []Diagnostic `json:"diagnostics"`
	Totals      DiagTotals   `json:"totals"`
	// FilesChecked counts files checked at their snapshot version,
	// out of FilesTotal selected.
	FilesChecked int `json:"files_checked"`
	FilesTotal   int `json:"files_total"`
	// Complete means every selected file was checked at its snapshot
	// version and nothing relevant changed during the check.
	Complete bool `json:"complete"`
	// Baseline means this check set the first baseline, so nothing is
	// marked new.
	Baseline bool `json:"baseline"`
	// Truncated means more diagnostics matched than MaxResults.
	Truncated bool `json:"truncated"`
}

// Navigation actions.
const (
	ActionDefinition       = "definition"
	ActionReferences       = "references"
	ActionHover            = "hover"
	ActionSymbols          = "symbols"
	ActionWorkspaceSymbols = "workspace_symbols"
)

// NavQuery is one navigation question.
type NavQuery struct {
	// Action is one of the Action constants.
	Action string
	// Language may be left empty when Path's extension names it, and
	// must agree with that extension otherwise. workspace_symbols
	// without a Path requires it.
	Language string
	// Path is the file asked about, relative to the root or absolute
	// below it. Unused by workspace_symbols.
	Path string
	// Line is 1-based. definition, references and hover require it,
	// with Symbol or Column.
	Line int
	// Column is 1-based and counts characters; 0 means unset.
	Column int
	// Symbol is the identifier's text on Line. It must occur exactly
	// once there unless Column picks an occurrence.
	Symbol string
	// Query is the workspace_symbols search string.
	Query string
	// MaxResults caps locations or symbols (default 50, at most 500).
	MaxResults int
}

// Symbol is one declared name.
type Symbol struct {
	Name string `json:"name"`
	Kind string `json:"kind"`
	// Container names the enclosing declaration, when the server says.
	Container string `json:"container,omitempty"`
	// Depth is the nesting level in a document outline, 0 at the top.
	Depth int `json:"depth"`
	Location
}

// NavResult is the answer to Navigate.
type NavResult struct {
	Language string `json:"language"`
	Root     string `json:"root"`
	Action   string `json:"action"`
	// Locations answers definition and references.
	Locations []Location `json:"locations,omitempty"`
	// Hover answers hover, capped at 8 KiB.
	Hover          string `json:"hover,omitempty"`
	HoverTruncated bool   `json:"hover_truncated,omitempty"`
	// Symbols answers symbols and workspace_symbols.
	Symbols []Symbol `json:"symbols,omitempty"`
	// Total counts locations or symbols before the MaxResults cap.
	Total     int  `json:"total"`
	Truncated bool `json:"truncated,omitempty"`
}

// RenameQuery asks for a symbol to be renamed.
type RenameQuery struct {
	// Path, Line, Column and Symbol locate the symbol, as in NavQuery.
	Path   string
	Line   int
	Column int
	Symbol string
	// Language may be left empty; see NavQuery.Language.
	Language string
	// NewName is at most 256 bytes without whitespace, control
	// characters or slashes.
	NewName string
}

// Instance states.
const (
	StateStarting    = "starting"
	StateReady       = "ready"
	StateFailed      = "failed"
	StateStopped     = "stopped"
	StateUnsupported = "unsupported"
)

// Memory limit mechanisms.
const (
	LimitCgroup   = "cgroup"
	LimitWatchdog = "watchdog"
	LimitNone     = "none"
)

// Status describes the manager without starting or running anything.
type Status struct {
	// Enabled is false when no root is allowed, the configuration is
	// invalid, or the manager is closed.
	Enabled            bool             `json:"enabled"`
	ConfigError        string           `json:"config_error,omitempty"`
	Languages          []LanguageStatus `json:"languages"`
	Instances          []InstanceStatus `json:"instances"`
	MaxInstances       int              `json:"max_instances"`
	IdleTimeoutSeconds int              `json:"idle_timeout_seconds"`
	MaxRSSMB           int              `json:"max_rss_mb"`
}

// LanguageStatus describes one language's configured server.
type LanguageStatus struct {
	Language string `json:"language"`
	Path     string `json:"path,omitempty"` // as configured
	// Present means a file exists at Path; Usable means it also passes
	// the ownership and permission checks. Problem says why not.
	Present bool   `json:"present"`
	Usable  bool   `json:"usable"`
	Problem string `json:"problem,omitempty"`
	// Version is what the server reported the last time one ran; empty
	// before that, because Status runs nothing.
	Version        string `json:"version,omitempty"`
	InstallCommand string `json:"install_command"`
}

// InstanceStatus describes one (root, language) instance.
type InstanceStatus struct {
	Root     string `json:"root"`
	Language string `json:"language"`
	State    string `json:"state"`
	Reason   string `json:"reason,omitempty"`
	// MemoryBytes is the resident memory of the process group: read at
	// the time of the call on Linux, the last watchdog sample
	// elsewhere, 0 when unknown.
	MemoryBytes   int64  `json:"memory_bytes"`
	MemoryLimit   string `json:"memory_limit,omitempty"`
	UptimeSeconds int64  `json:"uptime_seconds"`
	// Restarts counts restarts after crashes or failed starts.
	Restarts int `json:"restarts"`
	// Stderr is the last 2 KiB the server wrote. It may quote file
	// content: show it to the caller, never log it.
	Stderr string `json:"stderr,omitempty"`
}

// ServerError is a language server's refusal of a request. Error
// deliberately omits the server's own prose.
type ServerError struct {
	Method string
	Code   int
	// Detail is the server's message, capped. It may quote file
	// content or names: show it to the caller, never log it.
	Detail string
}

func (e *ServerError) Error() string {
	return "language server rejected " + e.Method + " (code " + strconv.Itoa(e.Code) + ")"
}
