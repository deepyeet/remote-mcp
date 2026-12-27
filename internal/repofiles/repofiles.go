// Package repofiles snapshots the file list of a git repository: the
// tracked and untracked-but-not-ignored regular files, with enough
// identity (size, mtime, ctime, inode) to diff two snapshots and find
// what changed. It is the shared freshness mechanism for the code
// index (U5) and, later, language servers (U4): instead of observing
// mutations, callers take a snapshot on every query and compare. That
// sees commits, checkouts and shell edits alike, which an observer
// hooked into the file tools never would.
//
// Nothing here writes to disk. Git runs with the hardened environment
// below so a repository cannot turn a listing into command execution
// through its own .git/config.
package repofiles

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// MaxFiles bounds one snapshot. A repository with more listed files is
// truncated deterministically (sorted order) and reports Truncated.
const MaxFiles = 50000

// maxListBytes caps captured `git ls-files` output. 50000 paths of
// ordinary length are a few MiB; the cap only bites on pathological
// names, where the snapshot is truncated rather than unbounded.
const maxListBytes = 64 << 20

// File is one regular file in a snapshot. Rel is slash-separated and
// relative to Snapshot.Root. Times are nanoseconds since the epoch;
// CTime is 0 where the platform does not expose it (Windows). Ino is
// 0 where unavailable.
type File struct {
	Rel   string
	Size  int64
	MTime int64
	CTime int64
	Ino   uint64
}

// Snapshot is the state of a repository's file list at one moment.
type Snapshot struct {
	Root      string // absolute, symlinks resolved
	Files     []File // sorted by Rel
	Skipped   int    // symlinks, submodules, non-regular, vanished
	Truncated bool   // more than MaxFiles listed, or list output capped
}

// Git hardening, shared with the git tools in internal/host (S0): the
// tools are read-only observation, so a repo must not be able to turn
// them into command execution through its own .git/config. GitBase
// overrides the repo-configured pager, fsmonitor hook and
// signature-verification program (log.showSignature makes both git log
// and git show run gpg.program); diff/show callers additionally pass
// --no-ext-diff --no-textconv, and blame passes --no-textconv, so
// diff.external, diff.<driver>.command and diff.<driver>.textconv
// never run either. GitEnv sets GIT_OPTIONAL_LOCKS=0 so status/diff
// never take the index lock or rewrite the index, and
// GIT_TERMINAL_PROMPT=0 so nothing can block on a credential prompt.
// It also drops GIT_DIR and friends: an inherited GIT_DIR would point
// every command at a different repository than the directory named,
// which for a snapshot would break the promise that results come from
// under Root.
//
// KNOWN RESIDUAL: clean/smudge/process filter drivers
// (filter.<driver>.clean/smudge/process, selected by .gitattributes)
// are deliberately NOT closed. Worktree hashing in status/diff/blame
// runs the clean filter, so a hostile repo can still execute its
// configured filter command through those tools. Closing filters
// would break Git LFS repos, whose pointer files only become content
// through the smudge filter, so the vector stays open by decision
// until a filter policy that preserves LFS exists. Do not claim the
// git tools are fully repo-command-proof. (Listing files with
// ls-files and reading worktree bytes directly, as this package and
// the code index do, runs no filter.)
var gitEnvDrop = []string{
	"GIT_OPTIONAL_LOCKS=", "GIT_TERMINAL_PROMPT=",
	"GIT_DIR=", "GIT_WORK_TREE=", "GIT_INDEX_FILE=",
	"GIT_OBJECT_DIRECTORY=", "GIT_ALTERNATE_OBJECT_DIRECTORIES=",
	"GIT_COMMON_DIR=", "GIT_NAMESPACE=", "GIT_PREFIX=",
}

// GitEnv is the environment for every git invocation in this module.
func GitEnv() []string {
	env := os.Environ()
	out := make([]string, 0, len(env)+2)
	for _, kv := range env {
		drop := false
		for _, prefix := range gitEnvDrop {
			if strings.HasPrefix(kv, prefix) {
				drop = true
				break
			}
		}
		if !drop {
			out = append(out, kv)
		}
	}
	return append(out, "GIT_OPTIONAL_LOCKS=0", "GIT_TERMINAL_PROMPT=0")
}

// GitBase is the -c override prefix for every git invocation. Callers
// must not append into its backing array; build a fresh slice.
var GitBase = []string{
	"-c", "core.pager=cat",
	"-c", "core.fsmonitor=false",
	"-c", "log.showSignature=false",
}

// ErrNotRepo reports a directory that is not inside a git repository.
var ErrNotRepo = errors.New("not inside a git repository")

// runGit runs git in dir with the hardened environment and a capped
// stdout. truncated reports whether stdout hit the cap; the captured
// prefix is still returned. stderr is capped small and trimmed.
func runGit(ctx context.Context, dir string, maxOut int, args ...string) (stdout []byte, stderr string, truncated bool, err error) {
	full := append([]string{"-C", dir}, GitBase...)
	full = append(full, args...)
	cmd := exec.CommandContext(ctx, "git", full...)
	cmd.Env = GitEnv()
	out := &cappedBuffer{max: maxOut}
	errb := &cappedBuffer{max: 16 << 10}
	cmd.Stdout = out
	cmd.Stderr = errb
	err = cmd.Run()
	return out.buf.Bytes(), strings.TrimSpace(errb.buf.String()), out.total > maxOut, err
}

type cappedBuffer struct {
	buf   bytes.Buffer
	max   int
	total int
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	b.total += len(p)
	if room := b.max - b.buf.Len(); room > 0 {
		if len(p) > room {
			b.buf.Write(p[:room])
		} else {
			b.buf.Write(p)
		}
	}
	return len(p), nil
}

// Root returns the git top level containing dir, with symlinks
// resolved. dir may be the root itself or any directory inside it.
// Outside a repository it returns an error wrapping ErrNotRepo.
func Root(ctx context.Context, dir string) (string, error) {
	if dir == "" {
		return "", errors.New("repofiles: empty directory")
	}
	if resolved, err := filepath.EvalSymlinks(dir); err == nil {
		dir = resolved
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, stderr, _, err := runGit(ctx, dir, 1<<20, "rev-parse", "--show-toplevel")
	if err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		// git's own message distinguishes "not a repository" from a
		// corrupt one; keep it for the caller. It names paths only.
		if stderr != "" {
			return "", fmt.Errorf("%w: %s", ErrNotRepo, firstLine(stderr))
		}
		return "", fmt.Errorf("%w: %s", ErrNotRepo, dir)
	}
	root := strings.TrimRight(string(out), "\r\n")
	if root == "" {
		return "", fmt.Errorf("%w: %s", ErrNotRepo, dir)
	}
	if resolved, err := filepath.EvalSymlinks(root); err == nil {
		root = resolved
	}
	return filepath.Clean(root), nil
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	return strings.TrimSpace(s)
}

// Take snapshots root, which must be a repository top level as
// returned by Root. The file list is `git ls-files --cached --others
// --exclude-standard`, so .gitignore is honoured for untracked files
// and tracked files are listed even if later ignored. Entries are
// deduplicated (an unmerged path is listed once per stage), sorted,
// and lstat'd; symlinks, submodules (directories), other non-regular
// files and entries that vanish before the lstat are counted in
// Skipped and omitted. Nothing is followed outside root: a listed
// name that is absolute or contains a ".." component is skipped
// rather than resolved, and so is a path whose intermediate
// directory component is a symlink (a tracked a/f.txt where a was
// replaced by a link to an outside directory would otherwise record
// the outside file's identity under the in-repo name).
func Take(ctx context.Context, root string) (*Snapshot, error) {
	if root == "" {
		return nil, errors.New("repofiles: empty root")
	}
	if resolved, err := filepath.EvalSymlinks(root); err == nil {
		root = resolved
	}
	root = filepath.Clean(root)
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	out, stderr, capped, err := runGit(ctx, root, maxListBytes,
		"ls-files", "-z", "--cached", "--others", "--exclude-standard")
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if stderr != "" {
			return nil, fmt.Errorf("git ls-files: %s", firstLine(stderr))
		}
		return nil, fmt.Errorf("git ls-files: %w", err)
	}
	snap := &Snapshot{Root: root, Truncated: capped}
	dirOK := map[string]bool{} // intermediate prefix -> real directory
	seen := map[string]bool{}
	names := []string{}
	for _, name := range strings.Split(string(out), "\x00") {
		if name == "" || seen[name] {
			continue
		}
		seen[name] = true
		names = append(names, name)
	}
	sort.Strings(names)
	if len(names) > MaxFiles {
		names = names[:MaxFiles]
		snap.Truncated = true
	}
	for i, rel := range names {
		if i%1024 == 0 {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
		}
		if !validRel(rel) || !componentsOK(root, rel, dirOK) {
			snap.Skipped++
			continue
		}
		info, err := os.Lstat(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil {
			// Deleted between list and lstat, or unreadable parent:
			// omit it; the next snapshot settles the question.
			snap.Skipped++
			continue
		}
		if !info.Mode().IsRegular() {
			// Symlink (never followed), submodule directory, fifo,
			// device, socket.
			snap.Skipped++
			continue
		}
		ctime, ino := fileIdentity(info)
		snap.Files = append(snap.Files, File{
			Rel:   rel,
			Size:  info.Size(),
			MTime: info.ModTime().UnixNano(),
			CTime: ctime,
			Ino:   ino,
		})
	}
	return snap, nil
}

// componentsOK reports whether every intermediate directory
// component of rel (all but the final element) is a real directory
// under root, not a symlink or another non-directory. cache memoizes
// prefix results within one snapshot; pass nil for a one-off check.
// There is a residual TOCTOU window between this check and a later
// open of the path: callers that open must also verify the opened
// file's identity against the snapshot entry, which catches a swap
// to a different file on platforms exposing inode/ctime.
func componentsOK(root, rel string, cache map[string]bool) bool {
	parts := strings.Split(rel, "/")
	prefix := ""
	for _, part := range parts[:len(parts)-1] {
		if prefix == "" {
			prefix = part
		} else {
			prefix += "/" + part
		}
		if ok, hit := cache[prefix]; hit {
			if !ok {
				return false
			}
			continue
		}
		info, err := os.Lstat(filepath.Join(root, filepath.FromSlash(prefix)))
		ok := err == nil && info.Mode().IsDir()
		if cache != nil {
			cache[prefix] = ok
		}
		if !ok {
			return false
		}
	}
	return true
}

// ComponentsOK is componentsOK for callers about to open a snapshot
// path (the code index re-checks before reading content and before
// reading a snippet, so a directory swapped for a symlink after the
// snapshot is not followed). Same TOCTOU note as componentsOK: pair
// it with an identity check on the opened file.
func ComponentsOK(root, rel string) bool {
	return componentsOK(root, rel, nil)
}

// Identity returns the ctime (nanoseconds) and inode of an already
// stat'd file, as recorded in File. Either may be 0 where the
// platform does not expose it. Callers use it to check that a file
// they opened is still the file a snapshot described.
func Identity(info os.FileInfo) (ctime int64, ino uint64) {
	return fileIdentity(info)
}

// validRel reports whether a listed name stays inside the root when
// joined onto it. Git should never emit anything else; this is the
// belt to ls-files' braces.
func validRel(rel string) bool {
	if rel == "" || strings.HasPrefix(rel, "/") || strings.ContainsRune(rel, 0) {
		return false
	}
	for _, part := range strings.Split(rel, "/") {
		if part == ".." || part == "" {
			return false
		}
	}
	return true
}

// Diff compares two snapshots of the same repository and returns the
// sorted relative paths that were added, changed (size, mtime, ctime
// or inode differs — ctime catches a same-size edit inside one mtime
// tick on Linux and macOS) or removed. Either snapshot may be nil,
// meaning empty.
func Diff(old, new *Snapshot) (added, changed, removed []string) {
	oldFiles := filesByRel(old)
	newFiles := filesByRel(new)
	for _, f := range snapshotFiles(new) {
		prev, ok := oldFiles[f.Rel]
		switch {
		case !ok:
			added = append(added, f.Rel)
		case prev != f:
			changed = append(changed, f.Rel)
		}
	}
	for _, f := range snapshotFiles(old) {
		if _, ok := newFiles[f.Rel]; !ok {
			removed = append(removed, f.Rel)
		}
	}
	// Files are sorted by Rel, so the outputs already are.
	return added, changed, removed
}

func snapshotFiles(s *Snapshot) []File {
	if s == nil {
		return nil
	}
	return s.Files
}

func filesByRel(s *Snapshot) map[string]File {
	out := map[string]File{}
	for _, f := range snapshotFiles(s) {
		out[f.Rel] = f
	}
	return out
}
