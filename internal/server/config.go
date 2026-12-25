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
	"runtime"
	"strings"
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

	tokenHash [sha256.Size]byte
}

// CodeIndexConfig is the code_index config block. Only enabled for
// now; unknown fields fail startup like everywhere else, so a typo
// cannot silently leave the feature off (or on).
type CodeIndexConfig struct {
	Enabled bool `json:"enabled"`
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
	return &cfg, nil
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
