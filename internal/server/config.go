// Package server provides config loading, bearer-token and WhoIs authentication,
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
	"strconv"
	"strings"
	"time"

	"github.com/deepyeet/remote-mcp/internal/lsp"
	"github.com/deepyeet/remote-mcp/internal/protocol"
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
	// copy_path, ...). Unknown names fail startup. It is subordinate to
	// nothing: a disabled document tool stays disabled even for a
	// principal with document_access full.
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
	// DocumentPack is the optional document/job pack configuration
	// (plan section 3.4). Absent = pack disabled, existing configs stay
	// valid and only host tools are advertised (42 in the registry;
	// code_search/lsp_* additionally gated above).
	DocumentPack *DocumentPackConfig `json:"document_pack,omitempty"`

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

// PrincipalAccess is one document-access rule: the first rule whose
// Match (same node:/user:/tag: syntax as allowed_callers) matches the
// authenticated Caller wins.
type PrincipalAccess struct {
	Match  string                  `json:"match"`
	Access protocol.DocumentAccess `json:"access"`
}

// DocumentPackConfig is the document_pack config object (plan 3.4).
// deployment_profile is per-instance; document access is per-principal
// and defaults fail-closed to off.
type DocumentPackConfig struct {
	ConfigVersion     int                        `json:"config_version"`
	Enabled           bool                       `json:"enabled"`
	DeploymentProfile protocol.DeploymentProfile `json:"deployment_profile"`
	// DefaultDocumentAccess applies to authenticated callers matching
	// no principal_access rule. Empty means off.
	DefaultDocumentAccess protocol.DocumentAccess `json:"default_document_access,omitempty"`
	// LoopbackDocumentAccess applies in --listen test mode, where
	// WhoIs is disabled. Empty means off; production tsnet callers
	// never use it.
	LoopbackDocumentAccess protocol.DocumentAccess `json:"loopback_document_access,omitempty"`
	PrincipalAccess        []PrincipalAccess       `json:"principal_access,omitempty"`
	// ArtifactVisibility: only "principal" (per-principal grants) is
	// supported in v1. Empty means principal.
	ArtifactVisibility string   `json:"artifact_visibility,omitempty"`
	WorkerSocket       string   `json:"worker_socket,omitempty"`
	DocstoreDir        string   `json:"docstore_dir,omitempty"`
	AllowedRoots       []string `json:"allowed_roots,omitempty"`
	ExportRoots        []string `json:"export_roots,omitempty"`
	AllowHardlinks     bool     `json:"allow_hardlinks,omitempty"`
	PasswordRefsFile   string   `json:"password_refs_file,omitempty"`

	MaxInputBytes      int64 `json:"max_input_bytes,omitempty"`
	MaxDocstoreBytes   int64 `json:"max_docstore_bytes,omitempty"`
	MaxPrincipalBytes  int64 `json:"max_principal_bytes,omitempty"`
	MaxJobOutputBytes  int64 `json:"max_job_output_bytes,omitempty"`
	ReadCacheTTLMin    int   `json:"read_cache_ttl_minutes,omitempty"`
	EphemeralTTLMin    int   `json:"ephemeral_sensitive_ttl_minutes,omitempty"`
	DerivativeTTLHours int   `json:"derivative_ttl_hours,omitempty"`
	JobTTLHours        int   `json:"job_ttl_hours,omitempty"`
	HeavySlots         int   `json:"heavy_slots,omitempty"`
	LightSlots         int   `json:"light_slots,omitempty"`
	MaxLightQueue      int   `json:"max_light_queue,omitempty"`
	MaxHeavyQueue      int   `json:"max_heavy_queue,omitempty"`
	SyncTimeoutMs      int   `json:"sync_timeout_ms,omitempty"`
	MaxWaitMs          int   `json:"max_wait_ms,omitempty"`

	AllowGhostscriptFallback bool `json:"allow_ghostscript_fallback,omitempty"`
	EnableDocling            bool `json:"enable_docling,omitempty"`
	EnableMineru             bool `json:"enable_mineru,omitempty"`
	EnableSemanticSearch     bool `json:"enable_semantic_search,omitempty"`
	EnableURLFetch           bool `json:"enable_url_fetch,omitempty"`

	// defaultedDirs/defaultedSocket record which paths applyDefaults
	// filled in, so validation may create exactly those (0700) and
	// never an explicitly configured path, which must pre-exist.
	defaultedDirs   []string
	defaultedSocket bool
}

// DocumentPackEnabled reports whether the pack is configured on.
func (c *Config) DocumentPackEnabled() bool {
	return c != nil && c.DocumentPack != nil && c.DocumentPack.Enabled
}

// DeploymentProfile returns the instance profile, off when the pack is
// absent or disabled.
func (c *Config) DeploymentProfile() protocol.DeploymentProfile {
	if !c.DocumentPackEnabled() {
		return protocol.ProfileOff
	}
	return c.DocumentPack.DeploymentProfile
}

// DocumentAccessFor resolves a caller's document access. The caller
// must already be authenticated (bearer token + allowed_callers, or
// loopback test mode); this function only maps identity to access.
// Pack disabled, no matching rule and invalid values all fail closed
// to off. A nil caller is off, never loopback: loopback access
// requires the explicit Loopback marker Auth sets in --listen mode.
// Rules evaluate in order; first match wins.
func (c *Config) DocumentAccessFor(caller *Caller) protocol.DocumentAccess {
	if !c.DocumentPackEnabled() {
		return protocol.AccessOff
	}
	pack := c.DocumentPack
	if caller == nil {
		return protocol.AccessOff
	}
	if caller.Loopback {
		if pack.LoopbackDocumentAccess.Valid() {
			return pack.LoopbackDocumentAccess
		}
		return protocol.AccessOff
	}
	for _, rule := range pack.PrincipalAccess {
		if caller.Allowed([]string{rule.Match}) {
			if rule.Access.Valid() {
				return rule.Access
			}
			return protocol.AccessOff
		}
	}
	if pack.DefaultDocumentAccess.Valid() {
		return pack.DefaultDocumentAccess
	}
	return protocol.AccessOff
}

// validNodeName reports whether name is a DNS-style node name:
// dot-separated labels of letters, digits, hyphens and underscores
// (MagicDNS names derive from hostnames, which may carry
// underscores), no label empty, overlong, or hyphen-edged.
func validNodeName(name string) bool {
	if name == "" || len(name) > 253 {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > 63 ||
			strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
				c >= '0' && c <= '9' || c == '-' || c == '_' {
				continue
			}
			return false
		}
	}
	return true
}

// validUserLogin reports whether login is an email-style or bare
// username login: one optional "@", no separators, controls or
// wildcard characters, no dot-edged or doubled dots.
func validUserLogin(login string) bool {
	if login == "" || len(login) > 254 ||
		strings.Count(login, "@") > 1 ||
		strings.HasPrefix(login, ".") || strings.HasSuffix(login, ".") ||
		strings.HasPrefix(login, "@") || strings.HasSuffix(login, "@") ||
		strings.Contains(login, "..") || strings.Contains(login, ".@") ||
		strings.Contains(login, "@.") {
		return false
	}
	for i := 0; i < len(login); i++ {
		c := login[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
			c >= '0' && c <= '9' ||
			c == '.' || c == '_' || c == '-' || c == '+' ||
			c == '%' || c == '@' || c == '\'' {
			continue
		}
		return false
	}
	return true
}

// validTagName reports whether name (without the "tag:" prefix) is
// a tailnet tag name: letters, digits, hyphens and underscores,
// starting and ending alphanumeric.
func validTagName(name string) bool {
	if name == "" || len(name) > 128 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		alnum := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
			c >= '0' && c <= '9'
		if alnum || c == '-' || c == '_' {
			if (i == 0 || i == len(name)-1) && !alnum {
				return false
			}
			continue
		}
		return false
	}
	return true
}

// normalizeCallerEntry validates and canonicalizes one
// node:/user:/tag: entry, shared by allowed_callers and
// principal_access matches. The kind is case-insensitive and the
// value canonicalizes to lowercase (all three kinds match
// case-insensitively); anything else — whitespace anywhere, a
// second colon, identity separators, wildcards, controls, an
// overlong or malformed value — fails startup instead of becoming
// a dead entry that silently never matches (or, worse, an entry
// whose meaning differs between config and matcher).
func normalizeCallerEntry(entry string) (string, error) {
	kind, value, ok := strings.Cut(entry, ":")
	kind = strings.ToLower(kind)
	if !ok || value == "" || len(entry) > 320 ||
		strings.ContainsAny(entry, " \t\r\n") {
		return "", fmt.Errorf("entry %q must be node:<name>, user:<login>, or tag:<tag>", entry)
	}
	switch kind {
	case "node":
		value = strings.TrimSuffix(value, ".")
		if !validNodeName(value) {
			return "", fmt.Errorf("entry %q must be node:<magicdns-name>", entry)
		}
	case "user":
		if !validUserLogin(value) {
			return "", fmt.Errorf("entry %q must be user:<login>", entry)
		}
	case "tag":
		if !validTagName(value) {
			return "", fmt.Errorf("entry %q must be tag:<tag>", entry)
		}
	default:
		return "", fmt.Errorf("entry %q must be node:<name>, user:<login>, or tag:<tag>", entry)
	}
	return kind + ":" + strings.ToLower(value), nil
}

// instancePaths are this instance's own sensitive locations, which
// no document-pack directory or endpoint may cover, live inside, or
// alias: the config file itself, the audit log, the desktop socket
// and the tsnet state directory. An allowed/export root covering
// any of them would expose or overwrite instance state as documents;
// a worker socket or password file aliasing one would corrupt it.
type instancePaths struct {
	configPath    string
	auditLog      string
	desktopSocket string
	stateDir      string // tsnet state lives at stateDir/tsnet
}

// effectiveHome returns the home directory of the effective account
// from the system account database, never from $HOME: the service
// environment is not a trustworthy source for where ~/.ssh and
// friends live, and a spoofed HOME would move the sensitive-tree
// checks off the real credential directories. Any failure is an
// error so pack validation fails closed instead of skipping the
// home-relative checks.
func effectiveHome() (string, error) {
	var (
		u   *user.User
		err error
	)
	if runtime.GOOS == "windows" {
		u, err = user.Current()
	} else {
		u, err = user.LookupId(strconv.Itoa(os.Geteuid()))
	}
	if err != nil {
		return "", fmt.Errorf("config: cannot resolve effective account home: %w", err)
	}
	if u.HomeDir == "" || !filepath.IsAbs(u.HomeDir) {
		return "", fmt.Errorf("config: effective account home %q is not an absolute path", u.HomeDir)
	}
	return filepath.Clean(u.HomeDir), nil
}

// hasSpecialModeBits reports setuid/setgid/sticky. FileMode.Perm
// masks those out, so a 04600 config or password file would pass a
// Perm-only check while carrying a setuid bit.
func hasSpecialModeBits(mode os.FileMode) bool {
	return mode&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0
}

func LoadConfig(path string) (*Config, error) {
	return LoadConfigForInstance(path, "")
}

// LoadConfigForInstance is LoadConfig with the instance's tsnet
// state directory, so document-pack validation can keep pack paths
// disjoint from instance state. main passes its --state-dir; an
// empty stateDir still protects the config, audit and desktop paths
// plus the default home state location.
func LoadConfigForInstance(path, stateDir string) (*Config, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return nil, errors.New("config: not a regular file")
	}
	// Windows has no POSIX mode bits (Go reports 0666); ACLs govern there.
	if runtime.GOOS != "windows" &&
		(fi.Mode().Perm()&0o077 != 0 || hasSpecialModeBits(fi.Mode())) {
		return nil, fmt.Errorf("config: permissions %04o are too open or carry special bits, chmod 600 it", fi.Mode().Perm())
	}
	if fi.Size() > 1<<20 {
		return nil, errors.New("config: larger than 1 MiB")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	// Reject duplicate and case-variant keys before decoding:
	// the decoder's last-wins / case-insensitive matching would
	// otherwise resolve an ambiguous security config by accident.
	if err := validateConfigJSONKeys(data); err != nil {
		return nil, err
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
	// Minimal document_pack: {deployment_profile, principal_access}
	// is enough. An omitted "enabled" is inferred from a non-off
	// profile; an explicit enabled:false with a non-off profile
	// still fails closed in validate, so inference must key on key
	// presence, not the decoded bool. Key spelling/duplicates were
	// already rejected above, so this presence probe is exact.
	if cfg.DocumentPack != nil && !cfg.DocumentPack.Enabled &&
		cfg.DocumentPack.DeploymentProfile != "" &&
		cfg.DocumentPack.DeploymentProfile != protocol.ProfileOff {
		var probe struct {
			DocumentPack *struct {
				Enabled *bool `json:"enabled"`
			} `json:"document_pack"`
		}
		if err := json.Unmarshal(data, &probe); err != nil {
			return nil, fmt.Errorf("config: %w", err)
		}
		if probe.DocumentPack != nil && probe.DocumentPack.Enabled == nil {
			cfg.DocumentPack.Enabled = true
		}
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
	if err := cfg.validateDesktopSocket(); err != nil {
		return nil, err
	}
	if len(cfg.AllowedCallers) == 0 || len(cfg.AllowedCallers) > 256 {
		return nil, errors.New("config: allowed_callers must have 1..256 entries")
	}
	seenCaller := map[string]bool{}
	for i, entry := range cfg.AllowedCallers {
		normalized, err := normalizeCallerEntry(entry)
		if err != nil {
			return nil, fmt.Errorf("config: allowed_callers %w", err)
		}
		if seenCaller[normalized] {
			return nil, fmt.Errorf("config: allowed_callers duplicate entry %q", normalized)
		}
		seenCaller[normalized] = true
		cfg.AllowedCallers[i] = normalized
	}
	// audit_log is validated whether or not the pack is present:
	// it is opened for append at startup either way, so a symlink
	// or alias onto the config/desktop/state paths must fail here,
	// not corrupt the target with audit JSONL.
	configAbs, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	stateAbs := ""
	if stateDir != "" {
		if stateAbs, err = filepath.Abs(stateDir); err != nil {
			return nil, fmt.Errorf("config: state dir: %w", err)
		}
	}
	var home string
	if cfg.DocumentPack != nil || cfg.AuditLog != "" {
		if home, err = effectiveHome(); err != nil {
			return nil, err
		}
	}
	if err := cfg.validateAuditLog(configAbs, stateAbs, home); err != nil {
		return nil, err
	}
	if cfg.DocumentPack != nil {
		inst := instancePaths{
			configPath:    configAbs,
			auditLog:      cfg.AuditLog,
			desktopSocket: cfg.DesktopSocket,
			stateDir:      stateAbs,
		}
		if err := cfg.DocumentPack.validate(runtime.GOOS, home, inst); err != nil {
			return nil, err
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

func (p *DocumentPackConfig) validate(goos, home string, inst instancePaths) error {
	if p.ConfigVersion == 0 {
		p.ConfigVersion = 1 // omitted in a minimal config
	}
	if p.ConfigVersion != 1 {
		return fmt.Errorf("config: document_pack.config_version must be 1, got %d", p.ConfigVersion)
	}
	if p.DeploymentProfile == "" {
		p.DeploymentProfile = protocol.ProfileOff
	}
	if !p.DeploymentProfile.Valid() {
		return fmt.Errorf("config: document_pack.deployment_profile %q must be vm-doc, pi-doc, or off", p.DeploymentProfile)
	}
	if p.Enabled && p.DeploymentProfile == protocol.ProfileOff {
		return errors.New("config: document_pack enabled requires deployment_profile vm-doc or pi-doc")
	}
	if !p.Enabled && p.DeploymentProfile != protocol.ProfileOff {
		return errors.New("config: document_pack deployment_profile must be off when enabled is false")
	}
	if p.Enabled && goos != "linux" {
		return fmt.Errorf("config: document_pack is Linux-only, cannot enable on %s", goos)
	}
	for _, field := range []struct {
		name  string
		value *protocol.DocumentAccess
	}{
		{"default_document_access", &p.DefaultDocumentAccess},
		{"loopback_document_access", &p.LoopbackDocumentAccess},
	} {
		if *field.value == "" {
			*field.value = protocol.AccessOff
		}
		if !field.value.Valid() {
			return fmt.Errorf("config: document_pack.%s %q must be off, read, or full", field.name, *field.value)
		}
	}
	seenMatch := map[string]bool{}
	if len(p.PrincipalAccess) > 256 {
		return errors.New("config: document_pack.principal_access must have at most 256 entries")
	}
	for i, rule := range p.PrincipalAccess {
		normalized, err := normalizeCallerEntry(rule.Match)
		if err != nil {
			return fmt.Errorf("config: document_pack.principal_access[%d].match %w", i, err)
		}
		p.PrincipalAccess[i].Match = normalized
		if seenMatch[normalized] {
			return fmt.Errorf("config: document_pack.principal_access duplicate match %q", normalized)
		}
		seenMatch[normalized] = true
		if !rule.Access.Valid() {
			return fmt.Errorf("config: document_pack.principal_access[%d].access %q must be off, read, or full", i, rule.Access)
		}
	}
	switch p.ArtifactVisibility {
	case "":
		p.ArtifactVisibility = "principal"
	case "principal":
	default:
		return fmt.Errorf("config: document_pack.artifact_visibility %q unsupported, only principal", p.ArtifactVisibility)
	}
	p.applyDefaults(home)
	if err := p.validateCapabilityFlags(); err != nil {
		return err
	}
	if err := p.validateBounds(); err != nil {
		return err
	}
	return p.validatePaths(home, inst)
}

// runtimeDirBase is the per-user runtime directory parent for the
// default worker socket (/run/user/<uid> on systemd hosts). A var
// only so tests can point it at a temp dir.
var runtimeDirBase = "/run/user"

// applyDefaults fills profile defaults so an enabled pack needs
// only {deployment_profile, principal_access} in the config file:
// paths, caps, TTLs, slots, queues and timeouts come from the
// pi-doc/vm-doc profile here, artifact_visibility defaults to
// principal in validate, and the feature flags (allow_hardlinks,
// allow_ghostscript_fallback, enable_*) default false. Explicit
// values always win, so an existing full config is unchanged.
// Caps bound accidents for trusted inputs, profile-sized, one
// heavy job.
func (p *DocumentPackConfig) applyDefaults(home string) {
	if !p.Enabled || home == "" {
		return
	}
	if p.WorkerSocket == "" {
		p.WorkerSocket = filepath.Join(runtimeDirBase, strconv.Itoa(os.Geteuid()), "remote-mcp", "worker-sock", "doc-worker.sock")
		p.defaultedSocket = true
	}
	if p.DocstoreDir == "" {
		p.DocstoreDir = filepath.Join(home, ".local", "share", "remote-mcp", "docstore")
		p.defaultedDirs = append(p.defaultedDirs, p.DocstoreDir)
	}
	if len(p.AllowedRoots) == 0 {
		p.AllowedRoots = []string{filepath.Join(home, "doc-inbox")}
		p.defaultedDirs = append(p.defaultedDirs, p.AllowedRoots[0])
	}
	// ExportRoots deliberately not defaulted: omitted = export
	// disabled, never silently enable a write surface.
	pi := p.DeploymentProfile == protocol.ProfilePiDoc
	setI := func(dst *int, v int) {
		if *dst == 0 {
			*dst = v
		}
	}
	set64 := func(dst *int64, v int64) {
		if *dst == 0 {
			*dst = v
		}
	}
	setI(&p.HeavySlots, 1)
	if pi {
		setI(&p.LightSlots, 1)
	} else {
		setI(&p.LightSlots, 2)
	}
	setI(&p.MaxLightQueue, 4)
	setI(&p.MaxHeavyQueue, 4)
	setI(&p.SyncTimeoutMs, 25000)
	setI(&p.MaxWaitMs, 20000)
	setI(&p.ReadCacheTTLMin, 60)
	setI(&p.EphemeralTTLMin, 60)
	setI(&p.DerivativeTTLHours, 168)
	setI(&p.JobTTLHours, 72)
	if pi {
		set64(&p.MaxInputBytes, 64<<20)
		set64(&p.MaxDocstoreBytes, 1<<30)
		set64(&p.MaxJobOutputBytes, 256<<20)
	} else {
		set64(&p.MaxInputBytes, 256<<20)
		set64(&p.MaxDocstoreBytes, 15<<30)
		set64(&p.MaxJobOutputBytes, 512<<20)
	}
	set64(&p.MaxPrincipalBytes, p.MaxDocstoreBytes)
}

// validateCapabilityFlags fails startup when an enabled pack claims a
// capability no worker in this build implements. U1.1 ships the
// registry and access control with worker dispatch still pending, so
// every capability flag must stay false while enabled; silently
// ignoring a true flag would advertise a surface (hardlink ingest,
// Ghostscript fallback, Docling/MinerU engines, semantic search, URL
// fetch) that cannot honor it. A disabled pack may stage the flags
// for a later enable flip, which re-validates here. The Ghostscript
// rejection and the principal-only artifact_visibility are accepted
// fail-closed deviations from the plan pending the maintainer staging
// decision; see README "Document pack".
func (p *DocumentPackConfig) validateCapabilityFlags() error {
	if !p.Enabled {
		return nil
	}
	for _, flag := range []struct {
		name  string
		value bool
	}{
		{"allow_hardlinks", p.AllowHardlinks},
		{"allow_ghostscript_fallback", p.AllowGhostscriptFallback},
		{"enable_docling", p.EnableDocling},
		{"enable_mineru", p.EnableMineru},
		{"enable_semantic_search", p.EnableSemanticSearch},
		{"enable_url_fetch", p.EnableURLFetch},
	} {
		if flag.value {
			return fmt.Errorf("config: document_pack.%s is unsupported in this build (no worker capability negotiation yet); set it false or disable document_pack", flag.name)
		}
	}
	return nil
}

// validateBounds enforces the numeric ranges of plan section 3.4. When
// the pack is enabled every bound is required; when disabled, any
// non-zero value present must still be in range so a staged config
// cannot carry a latent out-of-bounds value into an enable flip.
func (p *DocumentPackConfig) validateBounds() error {
	type bound struct {
		name     string
		value    int64
		min, max int64
	}
	bounds := []bound{
		{"heavy_slots", int64(p.HeavySlots), 1, 2},
		{"light_slots", int64(p.LightSlots), 1, 4},
		{"max_light_queue", int64(p.MaxLightQueue), 1, 64},
		{"max_heavy_queue", int64(p.MaxHeavyQueue), 1, 64},
		{"sync_timeout_ms", int64(p.SyncTimeoutMs), 1000, 25000},
		{"max_wait_ms", int64(p.MaxWaitMs), 0, 20000},
		{"max_input_bytes", p.MaxInputBytes, 1 << 20, 512 << 20},
		{"max_docstore_bytes", p.MaxDocstoreBytes, 512 << 20, 1 << 62},
		{"max_principal_bytes", p.MaxPrincipalBytes, 1, 1 << 62},
		{"max_job_output_bytes", p.MaxJobOutputBytes, 16 << 20, 1 << 30},
		{"read_cache_ttl_minutes", int64(p.ReadCacheTTLMin), 1, 1440},
		{"ephemeral_sensitive_ttl_minutes", int64(p.EphemeralTTLMin), 1, 1440},
		{"derivative_ttl_hours", int64(p.DerivativeTTLHours), 1, 8760},
		{"job_ttl_hours", int64(p.JobTTLHours), 1, 8760},
	}
	for _, b := range bounds {
		if !p.Enabled && b.value == 0 {
			continue
		}
		// max_wait_ms may legitimately be 0 when enabled.
		if b.name == "max_wait_ms" && b.value == 0 {
			continue
		}
		if b.value < b.min || b.value > b.max {
			return fmt.Errorf("config: document_pack.%s %d out of range [%d, %d]", b.name, b.value, b.min, b.max)
		}
	}
	if p.MaxPrincipalBytes > 0 && p.MaxDocstoreBytes > 0 &&
		p.MaxPrincipalBytes > p.MaxDocstoreBytes {
		return errors.New("config: document_pack.max_principal_bytes must not exceed max_docstore_bytes")
	}
	if p.Enabled && p.MaxPrincipalBytes == 0 {
		return errors.New("config: document_pack.max_principal_bytes is required when enabled")
	}
	// Profile slot caps (plan section 3.3): pi-doc targets one heavy
	// and one light slot on Pi-class hardware; the generic ranges
	// above are the vm-doc envelope. A pi-doc config carrying vm
	// slot counts fails startup instead of oversubscribing the Pi.
	if p.DeploymentProfile == protocol.ProfilePiDoc {
		if p.HeavySlots > 1 {
			return fmt.Errorf("config: document_pack.heavy_slots %d exceeds pi-doc profile cap 1", p.HeavySlots)
		}
		if p.LightSlots > 1 {
			return fmt.Errorf("config: document_pack.light_slots %d exceeds pi-doc profile cap 1", p.LightSlots)
		}
	}
	return nil
}

// pathWithin reports whether child equals parent or lives beneath it.
// Both must be cleaned absolute paths.
func pathWithin(parent, child string) bool {
	if parent == child {
		return true
	}
	return strings.HasPrefix(child, strings.TrimSuffix(parent, "/")+"/")
}

func pathsOverlap(a, b string) bool {
	return pathWithin(a, b) || pathWithin(b, a)
}

// namedPath is one config path with the field it came from, for
// overlap errors that name both sides.
type namedPath struct {
	field string
	path  string
}

// sensitivePath is a location no pack directory may cover or live
// inside. passwordOK marks the one tree the password-refs file may
// legitimately live in (~/.config, the plan layout); every other
// sensitive tree also rejects both endpoints.
type sensitivePath struct {
	namedPath
	passwordOK bool
}

// resolvePath resolves symlinks in path component by component,
// including dangling symlinks: a symlink whose target does not exist
// yet still names where the path will land, so an endpoint or root
// dangling into an allowed root or a sensitive tree is caught
// instead of lexically passing as a harmless nonexistent tail
// (filepath.EvalSymlinks fails on dangling links and cannot be used
// for this). Nonexistent non-symlink components are reattached
// verbatim. Symlink loops and unreadable components are errors:
// validation fails closed rather than guessing.
func resolvePath(path string) (string, error) {
	if runtime.GOOS == "windows" {
		// The pack cannot enable on Windows; staged configs get
		// lexical checks only, as before.
		return filepath.Clean(path), nil
	}
	if !filepath.IsAbs(path) {
		return "", fmt.Errorf("path %q is not absolute", path)
	}
	rest := strings.Split(path, "/")
	resolved := "/"
	links := 0
	for len(rest) > 0 {
		comp := rest[0]
		rest = rest[1:]
		switch comp {
		case "", ".":
			continue
		case "..":
			resolved = filepath.Dir(resolved)
			continue
		}
		candidate := filepath.Join(resolved, comp)
		fi, err := os.Lstat(candidate)
		if err != nil {
			if os.IsNotExist(err) {
				// Nonexistent tail: no symlinks below a
				// missing component, reattach as-is.
				parts := append([]string{candidate}, rest...)
				return filepath.Clean(filepath.Join(parts...)), nil
			}
			return "", err
		}
		if fi.Mode()&os.ModeSymlink == 0 {
			resolved = candidate
			continue
		}
		links++
		if links > 40 {
			return "", fmt.Errorf("too many symlinks resolving %q", path)
		}
		target, err := os.Readlink(candidate)
		if err != nil {
			return "", err
		}
		if !filepath.IsAbs(target) {
			target = filepath.Join(resolved, target)
		}
		rest = append(strings.Split(target, "/"), rest...)
		resolved = "/"
	}
	return filepath.Clean(resolved), nil
}

// resolvedPaths maps named paths to their symlink-resolved forms.
func resolvedPaths(paths []namedPath) ([]namedPath, error) {
	out := make([]namedPath, 0, len(paths))
	for _, p := range paths {
		real, err := resolvePath(p.path)
		if err != nil {
			return nil, fmt.Errorf("config: document_pack.%s: %w", p.field, err)
		}
		out = append(out, namedPath{p.field, real})
	}
	return out, nil
}

func (p *DocumentPackConfig) validatePaths(home string, inst instancePaths) error {
	if p.WorkerSocket != "" {
		if !filepath.IsAbs(p.WorkerSocket) {
			return errors.New("config: document_pack.worker_socket must be an absolute path")
		}
		// POSIX sun_path is 108 bytes including the NUL; keep headroom.
		if len(p.WorkerSocket) > 100 {
			return fmt.Errorf("config: document_pack.worker_socket is %d bytes, maximum 100", len(p.WorkerSocket))
		}
	}
	var dirs []namedPath
	if p.DocstoreDir != "" {
		dirs = append(dirs, namedPath{"docstore_dir", p.DocstoreDir})
	}
	for i, root := range p.AllowedRoots {
		dirs = append(dirs, namedPath{fmt.Sprintf("allowed_roots[%d]", i), root})
	}
	for i, root := range p.ExportRoots {
		dirs = append(dirs, namedPath{fmt.Sprintf("export_roots[%d]", i), root})
	}
	if p.Enabled {
		if p.WorkerSocket == "" {
			return errors.New("config: document_pack.worker_socket is required when enabled")
		}
		if p.DocstoreDir == "" {
			return errors.New("config: document_pack.docstore_dir is required when enabled")
		}
		if len(p.AllowedRoots) == 0 {
			return errors.New("config: document_pack.allowed_roots must not be empty when enabled")
		}
	}
	// Sensitive locations no pack directory may cover or live
	// inside: system trees, the effective account's credential
	// directories, and this instance's own state/config/audit/
	// desktop/tsnet paths. home comes from the account database
	// (effectiveHome), never $HOME, and validation has already
	// failed closed if it could not be resolved.
	var sensitive []sensitivePath
	for _, s := range []string{"/etc", "/proc", "/sys", "/dev", "/root"} {
		sensitive = append(sensitive, sensitivePath{namedPath{"sensitive path", s}, false})
	}
	if home != "" {
		for _, sub := range []string{
			".ssh", ".gemini", ".aws", ".gnupg", ".docker", ".kube",
			".password-store", ".local/state/remote-mcp",
		} {
			sensitive = append(sensitive, sensitivePath{
				namedPath{"sensitive path", filepath.Join(home, sub)}, false})
		}
		// ~/.config holds this instance's config and, per the
		// plan layout, the password-refs file; directories and
		// the worker socket stay out, the password file may live
		// there (but never alias the config file itself, which
		// the instance entry below rejects).
		sensitive = append(sensitive, sensitivePath{
			namedPath{"sensitive path", filepath.Join(home, ".config")}, true})
	}
	for _, entry := range []namedPath{
		{"instance config", inst.configPath},
		{"instance audit log", inst.auditLog},
		{"instance desktop socket", inst.desktopSocket},
		{"instance state dir", inst.stateDir},
	} {
		if entry.path != "" {
			sensitive = append(sensitive, sensitivePath{
				namedPath{entry.field, filepath.Clean(entry.path)}, false})
		}
	}
	if inst.stateDir != "" {
		sensitive = append(sensitive, sensitivePath{
			namedPath{"instance tsnet state", filepath.Join(inst.stateDir, "tsnet")}, false})
	}
	cleaned := make([]namedPath, 0, len(dirs))
	for _, dir := range dirs {
		if !filepath.IsAbs(dir.path) {
			return fmt.Errorf("config: document_pack.%s %q must be an absolute path", dir.field, dir.path)
		}
		clean := filepath.Clean(dir.path)
		if clean == "/" {
			return fmt.Errorf("config: document_pack.%s must not be /", dir.field)
		}
		cleaned = append(cleaned, namedPath{dir.field, clean})
	}
	// The password-refs file and the worker socket are endpoints:
	// each must be disjoint from every pack directory, from the
	// other endpoint, and from sensitive/instance locations. A
	// password file inside an allowed root is readable as a
	// document; inside an export root or the docstore it is exposed
	// to export/artifact handling; aliasing the config, audit log
	// or desktop socket corrupts instance state. A socket inside
	// any of them is reachable (or replaceable) through document
	// paths. Checked lexically and again on resolved paths (dangling
	// symlinks included), in enabled and staged configs alike so an
	// enable flip cannot inherit the flaw.
	var endpoints []namedPath
	if p.WorkerSocket != "" {
		endpoints = append(endpoints, namedPath{"worker_socket", filepath.Clean(p.WorkerSocket)})
	}
	if p.PasswordRefsFile != "" {
		if !filepath.IsAbs(p.PasswordRefsFile) {
			return errors.New("config: document_pack.password_refs_file must be an absolute path")
		}
		endpoints = append(endpoints, namedPath{"password_refs_file", filepath.Clean(p.PasswordRefsFile)})
	}
	// checkDisjoint runs the full overlap matrix for one path form
	// (lexical or resolved): dirs vs sensitive, dirs vs dirs,
	// endpoints vs dirs, endpoints vs endpoints, endpoints vs
	// sensitive.
	checkDisjoint := func(dirs, endpoints []namedPath, sensitive []sensitivePath) error {
		for _, dir := range dirs {
			for _, s := range sensitive {
				if pathsOverlap(dir.path, s.path) {
					return fmt.Errorf("config: document_pack.%s %q overlaps %s %q",
						dir.field, dir.path, s.field, s.path)
				}
			}
		}
		for i := 0; i < len(dirs); i++ {
			for j := i + 1; j < len(dirs); j++ {
				if pathsOverlap(dirs[i].path, dirs[j].path) {
					return fmt.Errorf("config: document_pack.%s %q overlaps %s %q",
						dirs[i].field, dirs[i].path, dirs[j].field, dirs[j].path)
				}
			}
		}
		for _, ep := range endpoints {
			for _, dir := range dirs {
				if pathsOverlap(ep.path, dir.path) {
					return fmt.Errorf("config: document_pack.%s %q overlaps %s %q; password file and worker socket must be disjoint from docstore, allowed and export roots",
						ep.field, ep.path, dir.field, dir.path)
				}
			}
			for _, s := range sensitive {
				if ep.field == "password_refs_file" && s.passwordOK {
					continue
				}
				if pathsOverlap(ep.path, s.path) {
					return fmt.Errorf("config: document_pack.%s %q overlaps %s %q; password file and worker socket must be disjoint from sensitive and instance paths",
						ep.field, ep.path, s.field, s.path)
				}
			}
		}
		for i := 0; i < len(endpoints); i++ {
			for j := i + 1; j < len(endpoints); j++ {
				if pathsOverlap(endpoints[i].path, endpoints[j].path) {
					return fmt.Errorf("config: document_pack.%s %q overlaps %s %q",
						endpoints[i].field, endpoints[i].path,
						endpoints[j].field, endpoints[j].path)
				}
			}
		}
		return nil
	}
	if err := checkDisjoint(cleaned, endpoints, sensitive); err != nil {
		return err
	}
	// Resolved forms: a symlinked (or dangling-symlink) ancestor
	// cannot smuggle a root or endpoint into another root, a
	// sensitive tree, or an instance path it lexically sits
	// outside; two endpoints aliasing through different symlinked
	// parents are caught here too.
	resolvedDirs, err := resolvedPaths(cleaned)
	if err != nil {
		return err
	}
	resolvedEndpoints, err := resolvedPaths(endpoints)
	if err != nil {
		return err
	}
	resolvedSensitive := make([]sensitivePath, 0, len(sensitive))
	for _, s := range sensitive {
		real, err := resolvePath(s.path)
		if err != nil {
			return fmt.Errorf("config: %s: %w", s.field, err)
		}
		resolvedSensitive = append(resolvedSensitive, sensitivePath{
			namedPath{s.field, real}, s.passwordOK})
	}
	if err := checkDisjoint(resolvedDirs, resolvedEndpoints, resolvedSensitive); err != nil {
		return err
	}
	if p.Enabled {
		// Create only the directories applyDefaults filled in
		// (0700), after the disjointness checks above, so a
		// minimal profile+principals config loads on a fresh
		// host. Explicitly configured paths are never created:
		// they must pre-exist with safe owner/mode, checked
		// below, and a pre-existing defaulted directory with a
		// wrong mode still fails there instead of being
		// silently chmodded.
		for _, dir := range p.defaultedDirs {
			if err := os.MkdirAll(dir, 0o700); err != nil {
				return fmt.Errorf("config: document_pack default directory %q: %w", dir, err)
			}
		}
		if p.defaultedSocket {
			parent := filepath.Dir(p.WorkerSocket)
			if err := os.MkdirAll(parent, 0o700); err != nil {
				return fmt.Errorf("config: document_pack worker socket parent %q: %w", parent, err)
			}
		}
	}
	if p.Enabled {
		// Directories must already exist (Ansible creates them)
		// and be real directories, not symlinks, owned by the
		// service account with safe modes, under parents another
		// account cannot use to replace them. The docstore is
		// exactly 0700; allowed/export roots must not be
		// group/other writable (a writable allowed root lets
		// another account plant documents, a writable export
		// root lets it overwrite exports). The worker socket's
		// parent is exactly 0700 owned by the service account
		// (plan layout), so no other account can pre-create or
		// replace the socket and impersonate the worker. A
		// staged (disabled) pack skips these existence/owner
		// checks — its paths may not be provisioned yet — and
		// the enable flip re-validates here.
		for _, dir := range cleaned {
			fi, err := os.Lstat(dir.path)
			if err != nil {
				return fmt.Errorf("config: document_pack.%s: %w", dir.field, err)
			}
			if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
				return fmt.Errorf("config: document_pack.%s %q must be a non-symlink directory", dir.field, dir.path)
			}
			if err := checkDirOwnerMode(
				"document_pack."+dir.field, dir.path,
				dir.field == "docstore_dir", true); err != nil {
				return err
			}
			if err := checkParentSafety(
				"document_pack."+dir.field, dir.path, true); err != nil {
				return err
			}
		}
		if err := checkSocketParent(
			"document_pack.worker_socket", p.WorkerSocket, true); err != nil {
			return err
		}
	}
	if p.PasswordRefsFile != "" {
		fi, err := os.Lstat(p.PasswordRefsFile)
		if err != nil {
			return fmt.Errorf("config: document_pack.password_refs_file: %w", err)
		}
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return errors.New("config: document_pack.password_refs_file must be a non-symlink regular file")
		}
		if runtime.GOOS != "windows" &&
			(fi.Mode().Perm() != 0o600 || hasSpecialModeBits(fi.Mode())) {
			return fmt.Errorf("config: document_pack.password_refs_file permissions %04o, must be 0600 with no special bits", fi.Mode().Perm())
		}
		if err := checkFileOwner(fi); err != nil {
			return fmt.Errorf("config: document_pack.password_refs_file: %w", err)
		}
		if nlink, ok := fileLinkCount(fi); ok && nlink != 1 {
			return fmt.Errorf("config: document_pack.password_refs_file has %d hard links, must be 1", nlink)
		}
		if err := checkParentSafety(
			"document_pack.password_refs_file", p.PasswordRefsFile, false); err != nil {
			return err
		}
	}
	// Hard-link aliasing between an endpoint and the audit log
	// bypasses the path disjointness above (different paths, one
	// inode); the password file's link count already covers its
	// side, this names the pair explicitly.
	if inst.auditLog != "" {
		if afi, err := os.Lstat(inst.auditLog); err == nil {
			for _, ep := range endpoints {
				if efi, err := os.Lstat(ep.path); err == nil &&
					os.SameFile(afi, efi) {
					return fmt.Errorf("config: document_pack.%s %q aliases instance audit log %q",
						ep.field, ep.path, inst.auditLog)
				}
			}
		}
	}
	return nil
}
