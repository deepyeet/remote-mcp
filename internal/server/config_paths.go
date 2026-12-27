package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
)

// This file holds the config-file shape checks (duplicate and
// case-variant JSON keys) and the filesystem safety checks for
// instance and document-pack paths (audit log aliasing, root and
// socket-parent owner/mode). All fail closed at startup.

// jsonFieldNames returns the exact JSON key names of a config
// struct, from its field tags.
func jsonFieldNames(v any) map[string]bool {
	names := map[string]bool{}
	t := reflect.TypeOf(v)
	for i := 0; i < t.NumField(); i++ {
		tag := t.Field(i).Tag.Get("json")
		name, _, _ := strings.Cut(tag, ",")
		if name != "" && name != "-" {
			names[name] = true
		}
	}
	return names
}

// keyContext identifies which config object a JSON value belongs
// to, so its keys can be checked against that struct's exact field
// names. Go's decoder alone silently accepts duplicate keys
// (last wins) and case-variant keys (case-insensitive field
// matching), either of which makes a security config ambiguous:
// {"allowed_callers":[good],"allowed_callers":[evil]} or
// {"Allowed_Callers":[...]} must fail startup, not resolve by
// decoder accident.
type keyContext int

const (
	keyGeneric keyContext = iota
	keyRoot
	keyPack
	keyPrincipalAccess
)

func validateConfigJSONKeys(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := validateJSONValue(dec, keyRoot); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return fmt.Errorf("config: expected one JSON object")
	}
	return nil
}

func validateJSONValue(dec *json.Decoder, ctx keyContext) error {
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("config: %w", err)
	}
	delim, isDelim := tok.(json.Delim)
	if !isDelim {
		return nil // scalar
	}
	switch delim {
	case '[':
		elemCtx := keyGeneric
		if ctx == keyPrincipalAccess {
			elemCtx = keyPrincipalAccess
		}
		for dec.More() {
			if err := validateJSONValue(dec, elemCtx); err != nil {
				return err
			}
		}
	case '{':
		var allowed map[string]bool
		switch ctx {
		case keyRoot:
			allowed = jsonFieldNames(Config{})
		case keyPack:
			allowed = jsonFieldNames(DocumentPackConfig{})
		case keyPrincipalAccess:
			allowed = jsonFieldNames(PrincipalAccess{})
		}
		var seen []string
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return fmt.Errorf("config: %w", err)
			}
			key, ok := keyTok.(string)
			if !ok {
				return fmt.Errorf("config: object key is not a string")
			}
			if allowed != nil && !allowed[key] {
				return fmt.Errorf("config: unknown or case-variant key %q", key)
			}
			for _, prev := range seen {
				if prev == key || strings.EqualFold(prev, key) {
					return fmt.Errorf("config: duplicate key %q", key)
				}
			}
			seen = append(seen, key)
			childCtx := keyGeneric
			switch {
			case ctx == keyRoot && key == "document_pack":
				childCtx = keyPack
			case ctx == keyPack && key == "principal_access":
				childCtx = keyPrincipalAccess
			}
			if err := validateJSONValue(dec, childCtx); err != nil {
				return err
			}
		}
	default:
		return fmt.Errorf("config: unexpected delimiter %q", delim)
	}
	if _, err := dec.Token(); err != nil { // closing delimiter
		return fmt.Errorf("config: %w", err)
	}
	return nil
}

// checkDirOwnerMode requires path to be a directory owned by the
// effective account with no special mode bits and either exactly
// 0700 (docstore, socket parent) or no group/other write
// (allowed/export roots). A symlinked path is judged by its
// resolved target here; callers that must reject symlink roots
// check that separately. Missing paths pass unless required, so a
// staged config may name not-yet-provisioned locations; the
// enable flip re-validates with required set.
func checkDirOwnerMode(field, path string, exact0700, required bool) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	fi, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) && !required {
			return nil
		}
		return fmt.Errorf("config: %s: %w", field, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		resolved, err := resolvePath(path)
		if err != nil {
			return fmt.Errorf("config: %s: %w", field, err)
		}
		if fi, err = os.Lstat(resolved); err != nil {
			if os.IsNotExist(err) && !required {
				return nil
			}
			return fmt.Errorf("config: %s: %w", field, err)
		}
	}
	if !fi.IsDir() {
		return fmt.Errorf("config: %s %q is not a directory", field, path)
	}
	if err := checkFileOwner(fi); err != nil {
		return fmt.Errorf("config: %s %q: %w", field, path, err)
	}
	if hasSpecialModeBits(fi.Mode()) {
		return fmt.Errorf("config: %s %q permissions %04o carry special bits",
			field, path, fi.Mode().Perm())
	}
	if exact0700 && fi.Mode().Perm() != 0o700 {
		return fmt.Errorf("config: %s %q permissions %04o, must be 0700",
			field, path, fi.Mode().Perm())
	}
	if !exact0700 && fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("config: %s %q permissions %04o are group/other writable",
			field, path, fi.Mode().Perm())
	}
	return nil
}

// checkParentSafety requires every existing ancestor directory of
// path, from the nearest existing one up to the root, to not let
// another local account replace path: owned by the effective
// account or root (when ownerRequired), no setuid, and no
// group/other write unless sticky and owned by the effective
// account or root (sticky directories protect entries from
// rename/removal by non-owners, e.g. root-owned /tmp — but the
// directory's own owner can still remove entries despite sticky,
// so a writable sticky directory owned by a third account is no
// protection). Checking only the nearest ancestor was not enough:
// a safe 0700 directory under a writable non-sticky parent can be
// renamed away wholesale. With ownerRequired false only the mode
// half is enforced, for paths whose parent legitimately belongs
// to another account (an audit log under a root-owned state
// directory); the sticky-owner condition still applies.
func checkParentSafety(field, path string, ownerRequired bool) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	parent := filepath.Dir(filepath.Clean(path))
	// Find the nearest existing ancestor, resolving symlinks so
	// the chain walked is the real one.
	for {
		fi, err := os.Lstat(parent)
		if err != nil {
			if os.IsNotExist(err) {
				next := filepath.Dir(parent)
				if next == parent {
					return fmt.Errorf("config: %s: no existing parent of %q", field, path)
				}
				parent = next
				continue
			}
			return fmt.Errorf("config: %s: %w", field, err)
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			resolved, err := resolvePath(parent)
			if err != nil {
				return fmt.Errorf("config: %s: %w", field, err)
			}
			parent = resolved
			continue
		}
		if !fi.IsDir() {
			return fmt.Errorf("config: %s parent %q is not a directory", field, parent)
		}
		break
	}
	nearest := true
	for dir := parent; ; dir = filepath.Dir(dir) {
		fi, err := os.Lstat(dir)
		if err != nil {
			return fmt.Errorf("config: %s: %w", field, err)
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			resolved, err := resolvePath(dir)
			if err != nil {
				return fmt.Errorf("config: %s: %w", field, err)
			}
			dir = resolved
			if fi, err = os.Lstat(dir); err != nil {
				return fmt.Errorf("config: %s: %w", field, err)
			}
		}
		if !fi.IsDir() {
			return fmt.Errorf("config: %s parent %q is not a directory", field, dir)
		}
		uid, uidOK := fileOwnerUID(fi)
		// Owner required only for nearest ancestor; higher ancestors
		// legitimately belong to root/machine owner (e.g. /mnt/data,
		// /home under systemd userns where root maps to nobody).
		// Mode check below protects them.
		if ownerRequired && nearest {
			if !uidOK {
				return fmt.Errorf("config: %s parent %q: cannot determine owner", field, dir)
			}
			if uid != os.Geteuid() && uid != 0 {
				return fmt.Errorf("config: %s parent %q owned by uid %d, must be effective uid %d or root",
					field, dir, uid, os.Geteuid())
			}
		}
		nearest = false
		if fi.Mode()&os.ModeSetuid != 0 {
			return fmt.Errorf("config: %s parent %q permissions %04o carry special bits",
				field, dir, fi.Mode().Perm())
		}
		if fi.Mode().Perm()&0o022 != 0 &&
			(fi.Mode()&os.ModeSticky == 0 || !uidOK ||
				(uid != os.Geteuid() && uid != 0)) {
			return fmt.Errorf("config: %s parent %q permissions %04o are group/other writable without sticky protection",
				field, dir, fi.Mode().Perm())
		}
		if filepath.Dir(dir) == dir {
			return nil // reached the root
		}
	}
}

// checkSocketParent requires a unix socket's parent directory to
// exist (when required), be 0700 owned by the effective account,
// and itself sit under a non-replaceable parent: a writable socket
// directory lets another account pre-create or replace the socket
// and impersonate the worker/desktop service.
func checkSocketParent(field, socket string, required bool) error {
	parent := filepath.Dir(filepath.Clean(socket))
	if err := checkDirOwnerMode(field+" parent", parent, true, required); err != nil {
		return err
	}
	if _, err := os.Lstat(parent); err == nil {
		return checkParentSafety(field+" parent", parent, true)
	}
	return nil
}

// validateAuditLog checks audit_log itself, pack or no pack: an
// absolute path whose resolved form does not alias the config
// file, desktop socket, tsnet state or a credential tree, and
// whose existing file (if any) is a non-symlink, single-link,
// 0600 regular file owned by the effective account. OpenAudit
// appends and would otherwise follow a symlink onto the config
// file or another sensitive target, corrupting it with audit
// JSONL. ~/.config and ~/.local/state/remote-mcp are legitimate
// audit locations (plan layout); the tsnet subdirectory is not.
func (c *Config) validateAuditLog(configPath, stateDir, home string) error {
	if c.AuditLog == "" {
		return nil
	}
	if !filepath.IsAbs(c.AuditLog) {
		return fmt.Errorf("config: audit_log %q must be an absolute path", c.AuditLog)
	}
	clean := filepath.Clean(c.AuditLog)
	if clean == filepath.Dir(clean) {
		return fmt.Errorf("config: audit_log %q must name a file", c.AuditLog)
	}
	c.AuditLog = clean
	if runtime.GOOS == "windows" {
		return nil // ACLs govern; pack cannot enable there either
	}
	resolved, err := resolvePath(clean)
	if err != nil {
		return fmt.Errorf("config: audit_log: %w", err)
	}
	var forbidden []namedPath
	for _, s := range []string{"/etc", "/proc", "/sys", "/dev", "/root"} {
		forbidden = append(forbidden, namedPath{"sensitive path", s})
	}
	if home != "" {
		for _, sub := range []string{
			".ssh", ".gemini", ".aws", ".gnupg", ".docker", ".kube",
			".password-store", ".local/state/remote-mcp/tsnet",
		} {
			forbidden = append(forbidden,
				namedPath{"sensitive path", filepath.Join(home, sub)})
		}
	}
	for _, entry := range []namedPath{
		{"instance config", configPath},
		{"instance desktop socket", c.DesktopSocket},
		{"instance state dir", stateDir},
	} {
		if entry.path == "" {
			continue
		}
		real, err := resolvePath(entry.path)
		if err != nil {
			return fmt.Errorf("config: audit_log: %w", err)
		}
		if entry.field == "instance state dir" {
			// The audit log legitimately lives beside tsnet
			// state in the state dir; only the tsnet tree
			// itself and the dir as a file are forbidden.
			forbidden = append(forbidden,
				namedPath{"instance tsnet state", filepath.Join(real, "tsnet")})
			if resolved == real {
				return fmt.Errorf("config: audit_log %q is the state directory", clean)
			}
			continue
		}
		if resolved == real {
			return fmt.Errorf("config: audit_log %q aliases %s %q",
				clean, entry.field, entry.path)
		}
	}
	for _, s := range forbidden {
		real, err := resolvePath(s.path)
		if err != nil {
			return fmt.Errorf("config: audit_log: %w", err)
		}
		if pathWithin(real, resolved) {
			return fmt.Errorf("config: audit_log %q overlaps %s %q",
				clean, s.field, s.path)
		}
	}
	if fi, err := os.Lstat(clean); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return fmt.Errorf("config: audit_log %q must be a non-symlink regular file", clean)
		}
		if err := checkFileOwner(fi); err != nil {
			return fmt.Errorf("config: audit_log: %w", err)
		}
		if fi.Mode().Perm() != 0o600 || hasSpecialModeBits(fi.Mode()) {
			return fmt.Errorf("config: audit_log permissions %04o, must be 0600 with no special bits",
				fi.Mode().Perm())
		}
		if nlink, ok := fileLinkCount(fi); ok && nlink != 1 {
			return fmt.Errorf("config: audit_log %q has %d hard links, must be 1", clean, nlink)
		}
		for _, other := range []string{configPath, c.DesktopSocket} {
			if other == "" {
				continue
			}
			if ofi, err := os.Lstat(other); err == nil && os.SameFile(fi, ofi) {
				return fmt.Errorf("config: audit_log %q aliases %q", clean, other)
			}
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("config: audit_log: %w", err)
	}
	return checkParentSafety("audit_log", clean, false)
}

// validateDesktopSocket checks the desktop socket's parent and,
// when the socket file already exists, its type and owner. The
// socket itself may not exist yet (start order does not matter),
// but a parent another account can write lets it plant a socket
// impersonating the desktop service.
func (c *Config) validateDesktopSocket() error {
	if c.DesktopSocket == "" || runtime.GOOS == "windows" {
		return nil
	}
	if err := checkParentSafety("desktop_socket", c.DesktopSocket, true); err != nil {
		return err
	}
	fi, err := os.Lstat(c.DesktopSocket)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("config: desktop_socket: %w", err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("config: desktop_socket %q must not be a symlink", c.DesktopSocket)
	}
	if fi.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("config: desktop_socket %q is not a socket", c.DesktopSocket)
	}
	if err := checkFileOwner(fi); err != nil {
		return fmt.Errorf("config: desktop_socket: %w", err)
	}
	return nil
}
