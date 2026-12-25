package lsp

// URI and path-containment helpers. Everything here compares whole
// path components after resolving symlinks so sibling-prefix paths
// (such as /repos-evil against /repos) and symlink escapes are
// refused.

import (
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"runtime"
	"strings"
)

// pathToURI converts a clean absolute filesystem path to a file:// URI.
func pathToURI(absPath string) string {
	slashed := filepath.ToSlash(filepath.Clean(absPath))
	if !strings.HasPrefix(slashed, "/") {
		slashed = "/" + slashed
	}
	u := url.URL{Scheme: "file", Path: slashed}
	return u.String()
}

// uriToPath converts a URI to a clean filesystem path when it is a
// local file:// URI. Non-file URIs (and remote hosts) return the raw
// URI with isFile=false.
func uriToPath(rawURI string) (string, bool) {
	u, err := url.Parse(rawURI)
	if err != nil || !strings.EqualFold(u.Scheme, "file") {
		return rawURI, false
	}
	if u.Host != "" && !strings.EqualFold(u.Host, "localhost") {
		return rawURI, false
	}
	p := u.Path
	if p == "" {
		return rawURI, false
	}
	if runtime.GOOS == "windows" && len(p) >= 3 && p[0] == '/' && p[2] == ':' {
		p = p[1:]
	}
	return filepath.Clean(filepath.FromSlash(p)), true
}

// isWithinRoot reports whether target equals root or lies beneath it
// by whole path components. Both must be clean absolute paths.
func isWithinRoot(root, target string) bool {
	rel, err := filepath.Rel(filepath.Clean(root), filepath.Clean(target))
	if err != nil {
		return false
	}
	if rel == "." {
		return true
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// isFilesystemRoot reports whether p is a filesystem root ("/" on
// Unix, drive root on Windows).
func isFilesystemRoot(p string) bool {
	c := filepath.Clean(p)
	return c == filepath.Dir(c)
}

// isHomeDir reports whether p (already cleaned/resolved) is the
// current user's home directory itself.
func isHomeDir(p string) bool {
	home := userHome()
	if home == "" {
		return false
	}
	cleanP := filepath.Clean(p)
	if cleanP == filepath.Clean(home) {
		return true
	}
	if resolved, err := filepath.EvalSymlinks(home); err == nil {
		if cleanP == filepath.Clean(resolved) {
			return true
		}
	}
	return false
}

// resolvePathUnderRoot resolves p (relative to root, or absolute under
// root), follows symlinks, and requires the resolved path to remain
// inside root. It returns the resolved absolute path and its
// slash-separated path relative to root.
func resolvePathUnderRoot(root, p string) (abs, rel string, err error) {
	if p == "" {
		return "", "", errors.New("path is required")
	}
	var candidate string
	if filepath.IsAbs(p) {
		candidate = filepath.Clean(p)
	} else {
		candidate = filepath.Join(root, p)
	}
	if !isWithinRoot(root, candidate) {
		return "", "", fmt.Errorf("path %s is outside repository root %s", p, root)
	}
	resolved, err := filepath.EvalSymlinks(candidate)
	if err != nil {
		return "", "", fmt.Errorf("cannot resolve %s: %w", p, err)
	}
	resolved = filepath.Clean(resolved)
	if !isWithinRoot(root, resolved) {
		return "", "", fmt.Errorf("path %s resolves outside repository root %s", p, root)
	}
	relOS, err := filepath.Rel(root, resolved)
	if err != nil {
		return "", "", fmt.Errorf("cannot relate %s to %s: %w", p, root, err)
	}
	return resolved, filepath.ToSlash(relOS), nil
}

// isPathInsideRepo checks whether p (from a server Location) is under
// root, resolving symlinks when p exists on disk.
func isPathInsideRepo(root, p string) bool {
	if resolved, err := filepath.EvalSymlinks(p); err == nil {
		p = resolved
	}
	return isWithinRoot(root, p)
}
