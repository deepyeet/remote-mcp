package docstore

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"sort"
	"strings"
	"sync"
)

// confinedFS is descriptor-confined IO beneath one root directory, built on
// os.OpenRoot: no operation can escape the root through a symlink, and on
// top of that every existing component is required to be a real directory
// (never a symlink) and every opened file is required to be the same
// regular file that was Lstat'd (os.SameFile) with exactly one hard link,
// so a swapped-in symlink, FIFO or externally-linked inode is rejected
// instead of followed. All paths are slash-separated and relative to the
// root; absolute paths and ".." are refused.
//
// Ambiguous durability (B1): once a mutation is visible (rename, link,
// unlink, mkdir, chmod) a following fsync failure cannot be reported as
// "the operation did not happen" -- the new state is already observable
// and only its crash durability is unknown. Such failures are wrapped in
// ErrAmbiguous and, for a live Store (poisonOnAmbiguous), poison the
// confined FS: every further mutation is refused, so no rollback or retry
// can diverge memory from disk or double-apply a terminal/version step.
// The only recovery is Close + reopen, which reconciles from disk.
type confinedFS struct {
	root string // absolute host path, for Dir()/scratch reporting only
	Root *os.Root

	// faultHook, when set, is invoked before every directory fsync with
	// step "fs.dirsync:<op>:<rel>"; returning an error simulates that
	// fsync failing. Test seam only (Config.FaultHook).
	faultHook func(step string) error
	// poisonOnAmbiguous is true for a live Store's FS, false for the
	// throwaway FS used by Restore (whose cleanup must still run).
	poisonOnAmbiguous bool

	mu        sync.Mutex
	poisonErr error
	ensured   map[string]bool // dirs whose parent entry was fsynced this process
	// syncedParents tracks parents already fsynced for pre-existing
	// entries: one parent fsync makes every current entry in it
	// durable, so 256 prefix dirs need one sync, not 256.
	syncedParents map[string]bool
}

// ambiguousError wraps a post-mutation fsync failure. errors.Is matches
// both ErrAmbiguous and the underlying fsync error.
type ambiguousError struct {
	op  string
	rel string
	err error
}

func (e *ambiguousError) Error() string {
	return fmt.Sprintf("%s (%s %s: %v)", ErrAmbiguous, e.op, path.Base(e.rel), e.err)
}

func (e *ambiguousError) Unwrap() []error { return []error{ErrAmbiguous, e.err} }

// markAmbiguous records the poison (first one wins) and returns the
// wrapped error. Callers must return it immediately without rollback.
func (f *confinedFS) markAmbiguous(op, rel string, err error) error {
	if err == nil {
		return nil
	}
	ae := &ambiguousError{op: op, rel: rel, err: err}
	if f.poisonOnAmbiguous {
		f.mu.Lock()
		if f.poisonErr == nil {
			f.poisonErr = ae
		}
		f.mu.Unlock()
	}
	return ae
}

func (f *confinedFS) poisoned() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.poisonErr
}

// checkPoison refuses a mutation once an ambiguous failure has poisoned
// this FS. Reads stay available; Close stays available.
func (f *confinedFS) checkPoison() error {
	if err := f.poisoned(); err != nil {
		return err
	}
	return nil
}

// checkSingleLink refuses a regular file with more than one hard link:
// an external name for the inode could mutate or retain supposedly
// immutable/deleted content outside the store's control.
func checkSingleLink(rel string, fi fs.FileInfo) error {
	if n, ok := linkCount(fi); ok && n != 1 {
		return fmt.Errorf("%w: %q has %d hard links", ErrValidation, path.Base(rel), n)
	}
	return nil
}

func cleanRel(rel string) (string, error) {
	if rel == "" || rel == "." {
		return ".", nil
	}
	if path.IsAbs(rel) || strings.Contains(rel, "\\") || strings.ContainsRune(rel, 0) {
		return "", fmt.Errorf("%w: invalid store-relative path", ErrValidation)
	}
	c := path.Clean(rel)
	if c == ".." || strings.HasPrefix(c, "../") {
		return "", fmt.Errorf("%w: store-relative path escapes root", ErrValidation)
	}
	return c, nil
}

func parentRel(rel string) string {
	d := path.Dir(rel)
	return d
}

// checkComponents verifies every existing component of rel (optionally
// including the final component when finalDir is true) is a real
// directory, not a symlink. Missing components stop the walk.
func (f *confinedFS) checkComponents(rel string, finalDir bool) error {
	rel, err := cleanRel(rel)
	if err != nil {
		return err
	}
	if rel == "." {
		return nil
	}
	parts := strings.Split(rel, "/")
	n := len(parts)
	if !finalDir {
		n--
	}
	cur := ""
	for i := 0; i < n; i++ {
		if cur == "" {
			cur = parts[i]
		} else {
			cur = cur + "/" + parts[i]
		}
		fi, err := f.Root.Lstat(cur)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if fi.Mode()&fs.ModeSymlink != 0 || !fi.IsDir() {
			return fmt.Errorf("%w: store path component %q is not a real directory", ErrValidation, parts[i])
		}
	}
	return nil
}

func (f *confinedFS) syncDirRel(rel string) error {
	return f.syncDirOp("sync", rel)
}

// syncDirOp fsyncs a directory. op names the mutation whose durability
// this fsync establishes ("rename", "remove", "link", "mkdir", "layout",
// ...); it is part of the fault-injection step name. The raw error is
// returned: a caller whose mutation is already visible must wrap it with
// markAmbiguous, never report the operation as simply failed.
func (f *confinedFS) syncDirOp(op, rel string) error {
	rel, err := cleanRel(rel)
	if err != nil {
		return err
	}
	if err := f.checkComponents(rel, true); err != nil {
		return err
	}
	d, err := f.Root.Open(rel)
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	fi, err := d.Stat()
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("%w: %q is not a directory", ErrValidation, path.Base(rel))
	}
	if f.faultHook != nil {
		if err := f.faultHook("fs.dirsync:" + op + ":" + rel); err != nil {
			return err
		}
	}
	return d.Sync()
}

// ensureDirRel creates rel and any missing parents component by component
// (0700), tightening existing directories to 0700. A created directory's
// parent is fsynced so the entry is durable; a pre-existing directory's
// parent is fsynced the first time this process ensures it, so a layout
// left by a crashed predecessor (mkdir done, parent fsync not done) is
// made durable at Open instead of being trusted (fsync pre-existing
// layout). Any fsync failure after a visible mutation is ErrAmbiguous.
func (f *confinedFS) ensureDirRel(rel string) error {
	if err := f.checkPoison(); err != nil {
		return err
	}
	rel, err := cleanRel(rel)
	if err != nil {
		return err
	}
	if rel == "." {
		return f.syncLayoutDir(".")
	}
	if f.isEnsured(rel) {
		return nil
	}
	parts := strings.Split(rel, "/")
	cur := ""
	for _, p := range parts {
		parent := cur
		if parent == "" {
			parent = "."
		}
		if cur == "" {
			cur = p
		} else {
			cur = cur + "/" + p
		}
		if f.isEnsured(cur) {
			// Already validated/tightened/synced this process;
			// re-lstat'ing every ancestor for each of the 256
			// prefix dirs is pure startup syscall overhead.
			continue
		}
		fi, err := f.Root.Lstat(cur)
		if errors.Is(err, fs.ErrNotExist) {
			if err := f.Root.Mkdir(cur, 0o700); err != nil {
				if errors.Is(err, fs.ErrExist) {
					// Lost a creation race; re-validate below.
					fi, err = f.Root.Lstat(cur)
					if err != nil {
						return err
					}
				} else {
					return err
				}
			} else {
				if err := f.Root.Chmod(cur, 0o700); err != nil {
					return f.markAmbiguous("mkdir", cur, err)
				}
				// Fsync the parent so the new entry survives a crash.
				if err := f.syncDirOp("mkdir", parent); err != nil {
					return f.markAmbiguous("mkdir", cur, err)
				}
				f.markParentSynced(parent)
				f.markEnsured(cur)
				continue
			}
		} else if err != nil {
			return err
		}
		if fi.Mode()&fs.ModeSymlink != 0 || !fi.IsDir() {
			return fmt.Errorf("%w: store path component %q is not a real directory", ErrValidation, p)
		}
		if fi.Mode().Perm() != 0o700 {
			if err := f.Root.Chmod(cur, 0o700); err != nil {
				return err
			}
			if err := f.syncDirOp("chmod", cur); err != nil {
				return f.markAmbiguous("chmod", cur, err)
			}
		}
		if !f.isEnsured(cur) {
			// Pre-existing entry: its parent may never have been
			// fsynced by the process that created it. One sync per
			// parent covers all its pre-existing entries.
			if !f.isParentSynced(parent) {
				if err := f.syncDirOp("layout", parent); err != nil {
					return f.markAmbiguous("layout", cur, err)
				}
				f.markParentSynced(parent)
			}
			f.markEnsured(cur)
		}
	}
	return nil
}

// syncLayoutDir fsyncs a pre-existing directory itself (the root) once
// per process.
func (f *confinedFS) syncLayoutDir(rel string) error {
	if f.isEnsured(rel) {
		return nil
	}
	if err := f.syncDirOp("layout", rel); err != nil {
		return f.markAmbiguous("layout", rel, err)
	}
	f.markEnsured(rel)
	return nil
}

func (f *confinedFS) isEnsured(rel string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.ensured[rel]
}

func (f *confinedFS) markEnsured(rel string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.ensured == nil {
		f.ensured = map[string]bool{}
	}
	f.ensured[rel] = true
}

// forgetEnsured drops a directory from the ensured set after it is
// pruned, so a later ensure recreates it instead of trusting the cache.
func (f *confinedFS) forgetEnsured(rel string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.ensured, rel)
}

func (f *confinedFS) isParentSynced(parent string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.syncedParents[parent]
}

func (f *confinedFS) markParentSynced(parent string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.syncedParents == nil {
		f.syncedParents = map[string]bool{}
	}
	f.syncedParents[parent] = true
}

func (f *confinedFS) lstatRel(rel string) (fs.FileInfo, error) {
	rel, err := cleanRel(rel)
	if err != nil {
		return nil, err
	}
	if err := f.checkComponents(rel, false); err != nil {
		return nil, err
	}
	return f.Root.Lstat(rel)
}

// openRegularRel opens rel after verifying it is a regular file (never a
// symlink/FIFO/device), that the opened file is the same inode that was
// Lstat'd, and optionally tightening its mode. Caller closes.
func (f *confinedFS) openRegularRel(rel string, tightenPerm fs.FileMode) (*os.File, fs.FileInfo, error) {
	rel, err := cleanRel(rel)
	if err != nil {
		return nil, nil, err
	}
	if err := f.checkComponents(rel, false); err != nil {
		return nil, nil, err
	}
	fi, err := f.Root.Lstat(rel)
	if err != nil {
		return nil, nil, err
	}
	if fi.Mode()&fs.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("%w: %q is not a regular file", ErrValidation, path.Base(rel))
	}
	file, err := f.Root.Open(rel)
	if err != nil {
		return nil, nil, err
	}
	st, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, nil, err
	}
	if !st.Mode().IsRegular() || !os.SameFile(fi, st) {
		_ = file.Close()
		return nil, nil, fmt.Errorf("%w: %q changed during open", ErrValidation, path.Base(rel))
	}
	if err := checkSingleLink(rel, st); err != nil {
		_ = file.Close()
		return nil, nil, err
	}
	if tightenPerm != 0 && st.Mode().Perm() != tightenPerm {
		if err := file.Chmod(tightenPerm); err != nil {
			_ = file.Close()
			return nil, nil, err
		}
		if err := file.Sync(); err != nil {
			_ = file.Close()
			return nil, nil, f.markAmbiguous("chmod", rel, err)
		}
		st, err = file.Stat()
		if err != nil {
			_ = file.Close()
			return nil, nil, err
		}
	}
	return file, st, nil
}

// readFileRelFast is readFileRel for callers that already validated every
// parent component and the final entry's type during directory listing
// (startup scan). The file is opened through the confined root and
// fstat-verified regular with an exact size cap; a symlink swapped in
// after listing can only point inside the root and its content still has
// to pass envelope identity validation before use.
func (f *confinedFS) readFileRelFast(rel string, maxBytes int64, tightenPerm fs.FileMode) ([]byte, fs.FileInfo, error) {
	rel, err := cleanRel(rel)
	if err != nil {
		return nil, nil, err
	}
	file, err := f.Root.Open(rel)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = file.Close() }()
	st, err := file.Stat()
	if err != nil {
		return nil, nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("%w: %q is not a regular file", ErrValidation, path.Base(rel))
	}
	if err := checkSingleLink(rel, st); err != nil {
		return nil, nil, err
	}
	if tightenPerm != 0 && st.Mode().Perm() != tightenPerm {
		if err := file.Chmod(tightenPerm); err != nil {
			return nil, nil, err
		}
		if err := file.Sync(); err != nil {
			return nil, nil, f.markAmbiguous("chmod", rel, err)
		}
		st, err = file.Stat()
		if err != nil {
			return nil, nil, err
		}
	}
	if st.Size() < 0 || st.Size() > maxBytes {
		return nil, nil, fmt.Errorf("%w: %q exceeds %d byte cap", ErrValidation, path.Base(rel), maxBytes)
	}
	data := make([]byte, st.Size())
	if _, err := io.ReadFull(file, data); err != nil {
		return nil, nil, err
	}
	var extra [1]byte
	if n, err := file.Read(extra[:]); n > 0 || (err != nil && !errors.Is(err, io.EOF)) {
		if err == nil {
			err = fmt.Errorf("%w: %q grew during read", ErrValidation, path.Base(rel))
		}
		return nil, nil, err
	}
	// Blob restat (round 7): identity after the read must match
	// identity at open, and the returned FileInfo describes the
	// bytes read.
	st2, err := file.Stat()
	if err != nil {
		return nil, nil, err
	}
	if !sameBlobIdentity(st, st2) {
		return nil, nil, fmt.Errorf("%w: %q changed during read", ErrValidation, path.Base(rel))
	}
	return data, st2, nil
}

// listDirRelCounted lists a directory in bounded batches, invoking count
// (when non-nil) with each batch size as it is enumerated so a startup
// scan can abort at MaxStartupRecords during enumeration instead of
// materializing a hostile directory first and counting afterwards.
// Entries are returned sorted by name for deterministic processing.
// validate=false skips parent-component re-validation for callers that
// already validated the parent during their own listing.
func (f *confinedFS) listDirRelCounted(rel string, validate bool, count func(int) error) ([]fs.DirEntry, error) {
	rel, err := cleanRel(rel)
	if err != nil {
		return nil, err
	}
	if validate {
		if err := f.checkComponents(rel, true); err != nil {
			return nil, err
		}
	}
	d, err := f.Root.Open(rel)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = d.Close() }()
	fi, err := d.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.IsDir() {
		return nil, fmt.Errorf("%w: %q is not a directory", ErrValidation, path.Base(rel))
	}
	var entries []fs.DirEntry
	for {
		batch, err := d.ReadDir(512)
		if len(batch) > 0 {
			if count != nil {
				if err := count(len(batch)); err != nil {
					return nil, err
				}
			}
			entries = append(entries, batch...)
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		if len(batch) == 0 {
			break
		}
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	return entries, nil
}

// listDirRelFast is listDirRel without re-validating parent components.
func (f *confinedFS) listDirRelFast(rel string) ([]fs.DirEntry, error) {
	return f.listDirRelCounted(rel, false, nil)
}

// readFileRel reads a regular file with an exact size cap: the size is
// checked from fstat before allocating, the read is exact, and a file that
// grows mid-read is an error rather than an unbounded allocation.
func (f *confinedFS) readFileRel(rel string, maxBytes int64, tightenPerm fs.FileMode) ([]byte, fs.FileInfo, error) {
	file, st, err := f.openRegularRel(rel, tightenPerm)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = file.Close() }()
	if st.Size() < 0 || st.Size() > maxBytes {
		return nil, nil, fmt.Errorf("%w: %q exceeds %d byte cap", ErrValidation, path.Base(rel), maxBytes)
	}
	data := make([]byte, st.Size())
	if _, err := io.ReadFull(file, data); err != nil {
		return nil, nil, err
	}
	var extra [1]byte
	if n, err := file.Read(extra[:]); n > 0 || (err != nil && !errors.Is(err, io.EOF)) {
		if err == nil {
			err = fmt.Errorf("%w: %q grew during read", ErrValidation, path.Base(rel))
		}
		return nil, nil, err
	}
	// Blob restat (round 7): identity after the read must match
	// identity at open, and the returned FileInfo describes the
	// bytes read.
	st2, err := file.Stat()
	if err != nil {
		return nil, nil, err
	}
	if !sameBlobIdentity(st, st2) {
		return nil, nil, fmt.Errorf("%w: %q changed during read", ErrValidation, path.Base(rel))
	}
	return data, st2, nil
}

func tempName() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return ".tmp-" + hex.EncodeToString(b[:]), nil
}

// writeAtomicRel is the durability primitive: temp file (O_EXCL) in the
// target directory, write, chmod, fsync(file), rename, fsync(parent dir).
// Missing parent directories are created with parent fsyncs first. Once
// the rename lands the new record is visible, so a parent-dir fsync
// failure is ErrAmbiguous (poison + reopen), never a plain failure that
// would let memory keep the old version while disk holds the new one.
func (f *confinedFS) writeAtomicRel(rel string, data []byte, perm fs.FileMode) error {
	if err := f.checkPoison(); err != nil {
		return err
	}
	rel, err := cleanRel(rel)
	if err != nil {
		return err
	}
	dir := parentRel(rel)
	if err := f.ensureDirRel(dir); err != nil {
		return err
	}
	// Refuse to replace a directory or other non-regular entry; replacing
	// a symlink replaces the link itself (rename never follows it), which
	// is safe, but a planted symlink signals tampering, so refuse it too.
	if fi, err := f.Root.Lstat(rel); err == nil {
		if fi.Mode()&fs.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return fmt.Errorf("%w: refusing to replace non-regular %q", ErrValidation, path.Base(rel))
		}
		if err := checkSingleLink(rel, fi); err != nil {
			return err
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	tmpRel, err := f.createTempRel(dir, data, perm)
	if err != nil {
		return err
	}
	defer func() { _ = f.Root.Remove(tmpRel) }()
	if err := f.Root.Rename(tmpRel, rel); err != nil {
		return err
	}
	if err := f.syncDirOp("rename", dir); err != nil {
		return f.markAmbiguous("rename", rel, err)
	}
	return nil
}

func (f *confinedFS) createTempRel(dir string, data []byte, perm fs.FileMode) (string, error) {
	for attempt := 0; attempt < 16; attempt++ {
		name, err := tempName()
		if err != nil {
			return "", err
		}
		tmpRel := name
		if dir != "." {
			tmpRel = dir + "/" + name
		}
		tmp, err := f.Root.OpenFile(tmpRel, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if errors.Is(err, fs.ErrExist) {
			continue
		}
		if err != nil {
			return "", err
		}
		if _, err := tmp.Write(data); err != nil {
			_ = tmp.Close()
			_ = f.Root.Remove(tmpRel)
			return "", err
		}
		if err := tmp.Chmod(perm); err != nil {
			_ = tmp.Close()
			_ = f.Root.Remove(tmpRel)
			return "", err
		}
		if err := tmp.Sync(); err != nil {
			_ = tmp.Close()
			_ = f.Root.Remove(tmpRel)
			return "", err
		}
		if err := tmp.Close(); err != nil {
			_ = f.Root.Remove(tmpRel)
			return "", err
		}
		return tmpRel, nil
	}
	return "", fmt.Errorf("%w: could not allocate temp file", ErrValidation)
}

// writeAtomicNoReplaceRel writes an immutable file. If the destination
// already exists it must be a regular file (never a symlink); its mode is
// tightened, the parent directory is fsynced (the entry may not be durable
// yet after a crash), and existed=true is returned for the caller to verify
// size/hash of the pre-existing content before trusting it. Once the
// link lands the file is visible, so temp-removal or dir-fsync failure
// after it is ErrAmbiguous.
func (f *confinedFS) writeAtomicNoReplaceRel(rel string, data []byte, perm fs.FileMode) (existed bool, err error) {
	if err := f.checkPoison(); err != nil {
		return false, err
	}
	rel, err = cleanRel(rel)
	if err != nil {
		return false, err
	}
	dir := parentRel(rel)
	if err := f.ensureDirRel(dir); err != nil {
		return false, err
	}
	if fi, err := f.Root.Lstat(rel); err == nil {
		if fi.Mode()&fs.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return false, fmt.Errorf("%w: immutable %q is not a regular file", ErrValidation, path.Base(rel))
		}
		if err := checkSingleLink(rel, fi); err != nil {
			return false, err
		}
		if fi.Size() != int64(len(data)) {
			return false, fmt.Errorf("%w: immutable %q size mismatch", ErrValidation, path.Base(rel))
		}
		if fi.Mode().Perm() != perm {
			file, _, err := f.openRegularRel(rel, perm)
			if err != nil {
				return false, err
			}
			_ = file.Close()
		}
		if err := f.syncDirOp("link", dir); err != nil {
			return false, f.markAmbiguous("link", rel, err)
		}
		return true, nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return false, err
	}
	tmpRel, err := f.createTempRel(dir, data, perm)
	if err != nil {
		return false, err
	}
	defer func() { _ = f.Root.Remove(tmpRel) }()
	if err := f.Root.Link(tmpRel, rel); err != nil {
		if errors.Is(err, fs.ErrExist) {
			// Lost the race: validate the winner like the existed path.
			return f.writeAtomicNoReplaceRel(rel, data, perm)
		}
		return false, err
	}
	// The destination is visible from here.
	if err := f.Root.Remove(tmpRel); err != nil {
		return false, f.markAmbiguous("link", rel, err)
	}
	if err := f.syncDirOp("link", dir); err != nil {
		return false, f.markAmbiguous("link", rel, err)
	}
	return false, nil
}

// syncNearestAncestor fsyncs rel if it is an existing real directory, or
// its nearest existing ancestor directory otherwise. It is the durability
// step for a removal whose target (and possibly parent/prefix directory)
// is already gone: syncing the ancestor makes the missing parent entry
// itself durable. The raw error is returned; the caller decides whether
// a visible mutation makes it ambiguous.
func (f *confinedFS) syncNearestAncestor(rel string) error {
	for {
		fi, err := f.Root.Lstat(rel)
		if err == nil {
			if fi.Mode()&fs.ModeSymlink != 0 || !fi.IsDir() {
				return fmt.Errorf("%w: store path component %q is not a real directory", ErrValidation, path.Base(rel))
			}
			return f.syncDirOp("remove", rel)
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		if rel == "." {
			return err
		}
		rel = parentRel(rel)
	}
}

// removeRel unlinks rel (file or symlink, never a directory tree) and
// fsyncs the parent. Missing target and/or missing parent is not an
// error and never poisons the store (GC of an artifact whose blob and
// prefix directory are already gone must succeed): the nearest existing
// ancestor is fsynced instead, and a failure of that sync is a plain,
// retryable error because this call mutated nothing. Once an unlink
// actually lands, a dir-fsync failure is ErrAmbiguous.
func (f *confinedFS) removeRel(rel string) error {
	if err := f.checkPoison(); err != nil {
		return err
	}
	rel, err := cleanRel(rel)
	if err != nil {
		return err
	}
	if err := f.checkComponents(rel, false); err != nil {
		return err
	}
	if err := f.Root.Remove(rel); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return f.syncNearestAncestor(parentRel(rel))
		}
		return err
	}
	if err := f.syncDirOp("remove", parentRel(rel)); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			// Parent was removed after the unlink; syncing the
			// ancestor makes both removals durable.
			if aerr := f.syncNearestAncestor(parentRel(rel)); aerr == nil {
				return nil
			}
		}
		return f.markAmbiguous("remove", rel, err)
	}
	return nil
}

// removeAllRel removes a tree beneath the root (confined by os.Root, which
// does not follow symlinks out of the root) and fsyncs the parent. It is
// used only for transient trees (job scratch, ingest temps, orphan .tmp
// entries, restore cleanup), never for records/blobs. A missing tree (or
// missing parent) is a no-op that syncs the nearest ancestor and never
// poisons. A partial RemoveAll failure is a plain error (startup/reap
// sweeps whatever remains), but once the tree is gone a parent-fsync
// failure is ErrAmbiguous like any post-mutation durability failure:
// best-effort callers must not report success on a poisoned store.
func (f *confinedFS) removeAllRel(rel string) error {
	if err := f.checkPoison(); err != nil {
		return err
	}
	rel, err := cleanRel(rel)
	if err != nil {
		return err
	}
	if rel == "." {
		return fmt.Errorf("%w: refusing to remove store root", ErrValidation)
	}
	if err := f.checkComponents(rel, false); err != nil {
		return err
	}
	if _, err := f.Root.Lstat(rel); errors.Is(err, fs.ErrNotExist) {
		return f.syncNearestAncestor(parentRel(rel))
	} else if err != nil {
		return err
	}
	if err := f.Root.RemoveAll(rel); err != nil {
		return err
	}
	if err := f.syncDirOp("remove", parentRel(rel)); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			if aerr := f.syncNearestAncestor(parentRel(rel)); aerr == nil {
				return nil
			}
		}
		return f.markAmbiguous("remove", rel, err)
	}
	return nil
}

// listDirRel returns sorted entries of a real directory (missing = empty).
func (f *confinedFS) listDirRel(rel string) ([]fs.DirEntry, error) {
	return f.listDirRelCounted(rel, true, nil)
}

// renameRel moves rel to dst (both confined), creating dst parents, and
// fsyncs both parent directories.
func (f *confinedFS) renameRel(rel, dst string) error {
	if err := f.checkPoison(); err != nil {
		return err
	}
	rel, err := cleanRel(rel)
	if err != nil {
		return err
	}
	dst, err = cleanRel(dst)
	if err != nil {
		return err
	}
	if err := f.checkComponents(rel, false); err != nil {
		return err
	}
	if err := f.ensureDirRel(parentRel(dst)); err != nil {
		return err
	}
	if err := f.Root.Rename(rel, dst); err != nil {
		return err
	}
	// The rename is visible from here: a dir-fsync failure is ambiguous,
	// never a plain failure the caller could roll back.
	if err := f.syncDirOp("rename", parentRel(rel)); err != nil {
		return f.markAmbiguous("rename", rel, err)
	}
	if err := f.syncDirOp("rename", parentRel(dst)); err != nil {
		return f.markAmbiguous("rename", dst, err)
	}
	return nil
}
