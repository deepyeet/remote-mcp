// Package server provides config loading, bearer + WhoIs authentication,
// audit logging, and the HTTP handler for remote-mcp. Fail closed
// throughout: any missing or permissive config is a startup error.
package server

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/deepyeet/remote-mcp/internal/lsp"
)

type Config struct {
	// TokenSHA256 is the hex SHA-256 of the bearer token. Plaintext tokens
	// are never stored on this machine.
	TokenSHA256 string `json:"token_sha256"`
	// AllowedCallers entries are "node:<magicdns-name>", "user:<login>",
	// or "tag:<tag>". At least one must match the WhoIs identity.
	AllowedCallers []string `json:"allowed_callers"`
	// AuditLog is the JSONL audit path; empty disables file audit (stderr
	// still logs). Production config should set it.
	AuditLog string `json:"audit_log,omitempty"`
	// DisabledTools removes tools from this instance server-side:
	// neither advertised nor callable. Use to ship a second tenant's
	// instance without mutating tools (unit_control, docker_control,
	// copy_path, ...). Unknown names fail startup.
	DisabledTools []string `json:"disabled_tools,omitempty"`
	// DesktopSocket is the agent-owned desktop service unix socket
	// forwarded at /desktop/ (R1). Absent = route not registered.
	DesktopSocket string `json:"desktop_socket,omitempty"`
	// CodeIndex gates the code_search tool (U5). Absent or disabled
	// means the tool is neither advertised nor callable; the index
	// is memory-only and built per repository on first use.
	CodeIndex CodeIndexConfig `json:"code_index,omitempty"`
	// LSP gates the lsp_* tools (U4). Absent or disabled means the
	// tools are neither advertised nor callable and no Manager is
	// constructed.
	LSP LSPConfig `json:"lsp,omitempty"`

	tokenHash [sha256.Size]byte
}

// CodeIndexConfig is the code_index config block. Only enabled for
// now; unknown fields fail startup like everywhere else, so a typo
// cannot silently leave the feature off (or on).
type CodeIndexConfig struct {
	Enabled bool `json:"enabled"`
}

// LSPConfig is the lsp config block (PLAN2-OPUS 4.4).
type LSPConfig struct {
	Enabled            bool              `json:"enabled"`
	AllowedRoots       []string          `json:"allowed_roots"`
	MaxInstances       int               `json:"max_instances,omitempty"`
	IdleTimeoutSeconds int               `json:"idle_timeout_seconds,omitempty"`
	MaxRSSMB           int               `json:"max_rss_mb,omitempty"`
	Servers            map[string]string `json:"servers,omitempty"`
}

// ToManagerConfig converts the validated config into an lsp.Config.
func (c LSPConfig) ToManagerConfig() lsp.Config {
	servers := make(map[string]string, len(c.Servers))
	for k, v := range c.Servers {
		servers[k] = v
	}
	return lsp.Config{
		Roots:    append([]string(nil), c.AllowedRoots...),
		Servers:  servers,
		MaxInst:  c.MaxInstances,
		Idle:     time.Duration(c.IdleTimeoutSeconds) * time.Second,
		MaxRSSMB: c.MaxRSSMB,
	}
}

func LoadConfig(path string) (*Config, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return nil, errors.New("config: not a regular file")
	}
	// Windows has no POSIX mode bits (Go reports 0666); ACLs govern there.
	if runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("config: permissions %04o are too open, chmod 600 it", fi.Mode().Perm())
	}
	if fi.Size() > 1<<20 {
		return nil, errors.New("config: larger than 1 MiB")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	var cfg Config
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	if err := d.Decode(&struct{}{}); err != io.EOF {
		return nil, errors.New("config: expected one JSON object")
	}
	hash, err := hex.DecodeString(strings.TrimSpace(cfg.TokenSHA256))
	if err != nil || len(hash) != sha256.Size {
		return nil, errors.New("config: token_sha256 must be 64 hex characters")
	}
	copy(cfg.tokenHash[:], hash)
	if cfg.DesktopSocket != "" &&
		!strings.HasPrefix(cfg.DesktopSocket, "/") {
		return nil, errors.New(
			"config: desktop_socket must be an absolute path")
	}
	if len(cfg.AllowedCallers) == 0 {
		return nil, errors.New("config: allowed_callers must not be empty")
	}
	for i, c := range cfg.AllowedCallers {
		c = strings.TrimSpace(c)
		kind, value, ok := strings.Cut(c, ":")
		value = strings.TrimSuffix(strings.TrimSpace(value), ".")
		cfg.AllowedCallers[i] = kind + ":" + value
		if !ok || value == "" || (kind != "node" && kind != "user" && kind != "tag") {
			return nil, fmt.Errorf("config: allowed_callers entry %q must be node:<name>, user:<login>, or tag:<tag>", c)
		}
	}
	if err := validateLSPConfig(cfg.LSP); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func validateLSPConfig(c LSPConfig) error {
	if c.MaxInstances != 0 && (c.MaxInstances < 1 || c.MaxInstances > 4) {
		return errors.New("config: lsp.max_instances must be between 1 and 4")
	}
	if c.IdleTimeoutSeconds != 0 && (c.IdleTimeoutSeconds < 60 || c.IdleTimeoutSeconds > 3600) {
		return errors.New("config: lsp.idle_timeout_seconds must be between 60 and 3600")
	}
	if c.MaxRSSMB != 0 && (c.MaxRSSMB < 256 || c.MaxRSSMB > 4096) {
		return errors.New("config: lsp.max_rss_mb must be between 256 and 4096")
	}
	for lang, p := range c.Servers {
		switch lang {
		case "go", "python", "typescript":
		default:
			return fmt.Errorf("config: lsp.servers unknown language %q (allowed: go, python, typescript)", lang)
		}
		if p != "" && !filepath.IsAbs(p) {
			return fmt.Errorf("config: lsp.servers.%s must be an absolute path", lang)
		}
		// Missing server binary is NOT a startup error (PLAN2-OPUS 4.4);
		// lsp_status reports it.
	}
	if c.Enabled && len(c.AllowedRoots) == 0 {
		return errors.New("config: lsp.allowed_roots must not be empty when lsp.enabled is true")
	}
	home := configUserHome()
	resolvedHome := ""
	if home != "" {
		if rh, err := filepath.EvalSymlinks(home); err == nil {
			resolvedHome = filepath.Clean(rh)
		}
	}
	isHome := func(p string) bool {
		if home == "" {
			return false
		}
		cp := filepath.Clean(p)
		return cp == filepath.Clean(home) || (resolvedHome != "" && cp == resolvedHome)
	}
	isFSRoot := func(p string) bool {
		cp := filepath.Clean(p)
		return cp == filepath.Dir(cp)
	}
	for _, r := range c.AllowedRoots {
		if r == "" {
			return errors.New("config: lsp.allowed_roots contains an empty entry")
		}
		if !filepath.IsAbs(r) {
			return fmt.Errorf("config: lsp.allowed_roots entry %q must be an absolute path", r)
		}
		if isFSRoot(r) {
			return fmt.Errorf("config: lsp.allowed_roots entry %q cannot be the filesystem root", r)
		}
		if isHome(r) {
			return fmt.Errorf("config: lsp.allowed_roots entry %q cannot be the home directory itself", r)
		}
		resolved, err := filepath.EvalSymlinks(r)
		if err != nil {
			return fmt.Errorf("config: lsp.allowed_roots entry %q cannot be resolved: %w", r, err)
		}
		resolved = filepath.Clean(resolved)
		info, err := os.Stat(resolved)
		if err != nil {
			return fmt.Errorf("config: lsp.allowed_roots entry %q: %w", r, err)
		}
		if !info.IsDir() {
			return fmt.Errorf("config: lsp.allowed_roots entry %q is not a directory", r)
		}
		if isFSRoot(resolved) {
			return fmt.Errorf("config: lsp.allowed_roots entry %q resolves to the filesystem root", r)
		}
		if isHome(resolved) {
			return fmt.Errorf("config: lsp.allowed_roots entry %q resolves to the home directory itself", r)
		}
	}
	return nil
}

func configUserHome() string {
	if h, err := os.UserHomeDir(); err == nil && h != "" {
		return h
	}
	if u, err := user.Current(); err == nil {
		return u.HomeDir
	}
	return ""
}

// CheckToken reports whether the presented bearer token matches the
// configured hash, in constant time.
func (c *Config) CheckToken(token string) bool {
	if len(token) < 16 || len(token) > 1024 {
		return false
	}
	sum := sha256.Sum256([]byte(token))
	return subtle.ConstantTimeCompare(sum[:], c.tokenHash[:]) == 1
}
