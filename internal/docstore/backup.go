package docstore

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Backup format: gzipped tar of state/ + artifacts/ (plan v2 section 3.3
// offline backup), entries sorted, followed by a final
// backup-manifest.json entry listing every file with size, mode and
// SHA-256. Restore requires and verifies that manifest, the gzip trailer
// checksum, and the absence of trailing data, so a truncated, appended or
// tampered archive fails closed. The archive contains sensitive document
// bytes: store it accordingly.

const backupManifestName = "backup-manifest.json"

type backupManifest struct {
	Version int               `json:"version"`
	Dirs    []string          `json:"dirs,omitempty"`
	Files   []backupFileEntry `json:"files"`
	// HMAC is hex HMAC-SHA256 over the canonical dir/file list
	// (version 2, Config.BackupAuthKey). Empty in version 1.
	HMAC string `json:"hmac,omitempty"`
}

type backupFileEntry struct {
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	Mode   int64  `json:"mode"`
	SHA256 string `json:"sha256"`
}

func backupManifestHMAC(key []byte, m *backupManifest) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("docstore-backup-v2\n"))
	for _, d := range m.Dirs {
		mac.Write([]byte("dir\x00" + d + "\n"))
	}
	for _, f := range m.Files {
		mac.Write([]byte("file\x00" + f.Name + "\x00" + strconv.FormatInt(f.Size, 10) +
			"\x00" + strconv.FormatInt(f.Mode, 10) + "\x00" + f.SHA256 + "\n"))
	}
	return hex.EncodeToString(mac.Sum(nil))
}

const (
	backupKindDir = iota
	backupKindFile
	// backupKindEither is the quarantine subtree: quarantined entries
	// keep their shape (dirs and files), so the actual filesystem type
	// decides, under strict component validation.
	backupKindEither
)

// validCorruptComponent bounds one quarantine path component: printable,
// no separators/controls, not "." or "..". Quarantine names derive from
// attacker-influenced entry names, so spaces/unicode are allowed but
// nothing that could escape or confuse the layout.
func validCorruptComponent(c string) bool {
	if c == "" || c == "." || c == ".." || len(c) > 200 || !utf8.ValidString(c) {
		return false
	}
	for _, r := range c {
		if r < 0x20 || r == 0x7f || r == '/' || r == '\\' {
			return false
		}
	}
	return true
}

// backupEntryKind classifies an allowed backup path and returns its
// canonical mode and size cap. Anything outside the exact store layout
// (unknown dirs, .lock, temp files, wrong prefixes) is refused. The
// state/corrupt quarantine subtree is backed up recursively (depth and
// component caps); symlinks/hardlinks/non-regular entries anywhere are
// refused explicitly by the collector/restore, never silently omitted.
func backupEntryKind(name string, maxBlobBytes int64) (kind int, mode fs.FileMode, maxSize int64, ok bool) {
	parts := strings.Split(name, "/")
	switch {
	case name == "state" || name == "artifacts" ||
		name == "state/jobs" || name == "state/artifacts" || name == "state/grants" ||
		name == "state/tombstones" || name == "state/idempotency" || name == "state/corrupt" ||
		name == "artifacts/sha256" || name == "artifacts/manifests":
		return backupKindDir, 0o700, 0, true
	case len(parts) >= 3 && parts[0] == "state" && parts[1] == "corrupt":
		if len(parts) > 18 {
			return 0, 0, 0, false
		}
		for _, c := range parts[2:] {
			if !validCorruptComponent(c) {
				return 0, 0, 0, false
			}
		}
		return backupKindEither, 0o600, maxBlobBytes, true
	case len(parts) == 3 && parts[0] == "state" && parts[1] == "artifacts" && isHex2(parts[2]):
		return backupKindDir, 0o700, 0, true
	case len(parts) == 3 && parts[0] == "state" &&
		(parts[1] == "grants" || parts[1] == "tombstones" || parts[1] == "idempotency") &&
		isHex64(parts[2]):
		return backupKindDir, 0o700, 0, true
	case len(parts) == 3 && parts[0] == "artifacts" && parts[1] == "sha256" && isHex2(parts[2]):
		return backupKindDir, 0o700, 0, true
	case len(parts) == 3 && parts[0] == "state" && parts[1] == "jobs" &&
		strings.HasSuffix(parts[2], ".json") && reJobID.MatchString(strings.TrimSuffix(parts[2], ".json")):
		return backupKindFile, 0o600, maxJobRecordBytes, true
	case len(parts) == 4 && parts[0] == "state" && parts[1] == "artifacts" && isHex2(parts[2]):
		h := strings.TrimSuffix(parts[3], ".json")
		if strings.HasSuffix(parts[3], ".json") && isHex64(h) && h[:2] == parts[2] {
			return backupKindFile, 0o600, maxSmallRecordBytes, true
		}
	case len(parts) == 4 && parts[0] == "state" &&
		(parts[1] == "grants" || parts[1] == "tombstones" || parts[1] == "idempotency") &&
		isHex64(parts[2]):
		h := strings.TrimSuffix(parts[3], ".json")
		if strings.HasSuffix(parts[3], ".json") && isHex64(h) {
			if parts[1] == "grants" {
				return backupKindFile, 0o600, maxGrantRecordBytes, true
			}
			return backupKindFile, 0o600, maxSmallRecordBytes, true
		}
	case len(parts) == 4 && parts[0] == "artifacts" && parts[1] == "sha256" && isHex2(parts[2]):
		if isHex64(parts[3]) && parts[3][:2] == parts[2] {
			return backupKindFile, 0o400, maxBlobBytes, true
		}
	case len(parts) == 3 && parts[0] == "artifacts" && parts[1] == "manifests" &&
		strings.HasSuffix(parts[2], ".json") && reJobID.MatchString(strings.TrimSuffix(parts[2], ".json")):
		return backupKindFile, 0o400, maxManifestBytes, true
	}
	return 0, 0, 0, false
}

// collectBackupEntries walks state/ and artifacts/ through the confined
// FS, refusing symlinks, hardlinks, non-regular files and unknown layout
// entries in the live layout. Temp files in the known layout are skipped
// (transient); anything under state/corrupt is included recursively,
// including temp-named quarantine entries -- quarantine is never
// silently omitted. A quarantined symlink/hardlink/non-regular/unknown
// entry cannot be archived as-is (following it would escape the store;
// a hardlink would alias outside content), so it is skipped with an
// explicit placeholder file in the archive
// (state/corrupt/backup-skipped-<hash>.json naming the skipped entry
// and kind) plus a store warning, instead of making every backup fail
// forever because of one planted quarantine entry. Restore recreates
// the placeholder; the skipped entry itself is not restored.
func (s *Store) collectBackupEntries() (entries []string, dirs map[string]bool, placeholders map[string][]byte, err error) {
	dirs = map[string]bool{}
	placeholders = map[string][]byte{}
	type skippedEntry struct{ rel, kind string }
	var skipped []skippedEntry
	var walk func(rel string) error
	walk = func(rel string) error {
		children, err := s.fsys.listDirRel(rel)
		if err != nil {
			return err
		}
		for _, e := range children {
			child := rel + "/" + e.Name()
			if child == "state/.lock" {
				continue
			}
			inCorrupt := strings.HasPrefix(child, "state/corrupt/")
			if !inCorrupt && strings.HasPrefix(e.Name(), ".tmp-") {
				continue
			}
			kind, _, _, ok := backupEntryKind(child, s.cfg.MaxBlobBytes)
			if !ok {
				if inCorrupt {
					skipped = append(skipped, skippedEntry{child, "unknown_layout"})
					continue
				}
				return fmt.Errorf("%w: refusing to back up unknown store entry %q", ErrValidation, safeWarningName(e.Name()))
			}
			if e.Type()&fs.ModeSymlink != 0 {
				if inCorrupt {
					skipped = append(skipped, skippedEntry{child, "symlink"})
					continue
				}
				return fmt.Errorf("%w: refusing to back up symlink %q", ErrValidation, safeWarningName(e.Name()))
			}
			isDir := kind == backupKindDir || (kind == backupKindEither && e.IsDir())
			if isDir {
				if !e.IsDir() {
					if inCorrupt {
						skipped = append(skipped, skippedEntry{child, "non_regular"})
						continue
					}
					return fmt.Errorf("%w: store entry %q is not a directory", ErrValidation, safeWarningName(e.Name()))
				}
				entries = append(entries, child)
				dirs[child] = true
				if err := walk(child); err != nil {
					return err
				}
			} else {
				if e.IsDir() || !e.Type().IsRegular() {
					if inCorrupt {
						skipped = append(skipped, skippedEntry{child, "non_regular"})
						continue
					}
					return fmt.Errorf("%w: store entry %q is not a regular file", ErrValidation, safeWarningName(e.Name()))
				}
				fi, err := e.Info()
				if err != nil {
					return err
				}
				if n, ok := linkCount(fi); ok && n != 1 {
					if inCorrupt {
						skipped = append(skipped, skippedEntry{child, "hardlink"})
						continue
					}
					return checkSingleLink(child, fi)
				}
				entries = append(entries, child)
			}
			if len(entries)+len(skipped) > 500000 {
				return fmt.Errorf("%w: backup exceeds entry cap", ErrValidation)
			}
		}
		return nil
	}
	for _, top := range []string{"state", "artifacts"} {
		entries = append(entries, top)
		dirs[top] = true
		if err := walk(top); err != nil {
			return nil, nil, nil, err
		}
	}
	if len(skipped) > 0 {
		sort.Slice(skipped, func(i, j int) bool { return skipped[i].rel < skipped[j].rel })
		taken := make(map[string]bool, len(entries))
		for _, e := range entries {
			taken[e] = true
		}
		for _, sk := range skipped {
			sum := sha256.Sum256([]byte(sk.rel))
			base := "state/corrupt/backup-skipped-" + hex.EncodeToString(sum[:8])
			name := base + ".json"
			for i := 1; taken[name]; i++ {
				name = fmt.Sprintf("%s-%d.json", base, i)
			}
			taken[name] = true
			content, err := json.Marshal(map[string]any{
				"version":                  1,
				"skipped_quarantine_entry": sk.rel,
				"kind":                     sk.kind,
				"note":                     "quarantined entry was not backed up; see docstore backup format",
			})
			if err != nil {
				return nil, nil, nil, err
			}
			placeholders[name] = append(content, '\n')
			entries = append(entries, name)
			s.warnf("backup skipped quarantined %s entry %s; placeholder recorded in archive",
				sk.kind, safeWarningName(path.Base(sk.rel)))
		}
	}
	sort.Strings(entries)
	return entries, dirs, placeholders, nil
}

// Backup writes a consistent snapshot under the store mutex for the
// whole archive: it is an offline/maintenance operation (plan v2
// section 3.3), every other store operation blocks until it returns,
// and the writer must drain promptly and must not call back into the
// Store. Schedule it in an idle window, never inline in a tool call.
// Each file is opened through the
// confined FS, fstat-verified, copied exactly, hashed for the manifest,
// and re-stat'd so a file changed mid-backup fails instead of producing a
// silently inconsistent archive.
func (s *Store) Backup(w io.Writer) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkOpenLocked(); err != nil {
		return err
	}
	if s.exportsInFlight > 0 || len(s.committingJobs) > 0 {
		// A snapshot taken mid-export would capture steps 1-3
		// (blobs/grants/manifest) with the job still working: an
		// incoherent commit state. Refuse; retry after Complete.
		return fmt.Errorf("%w: export in flight; retry Backup after Complete returns", ErrInvalidTransition)
	}
	entries, dirs, placeholders, err := s.collectBackupEntries()
	if err != nil {
		return err
	}
	gz := gzip.NewWriter(w)
	tw := tar.NewWriter(gz)
	manifest := backupManifest{Version: 1, Files: []backupFileEntry{}}
	if len(s.cfg.BackupAuthKey) > 0 {
		manifest.Version = 2
		manifest.Dirs = []string{}
	}
	for _, rel := range entries {
		_, mode, maxSize, _ := backupEntryKind(rel, s.cfg.MaxBlobBytes)
		if dirs[rel] {
			if manifest.Version == 2 {
				manifest.Dirs = append(manifest.Dirs, rel)
			}
			mode = 0o700
			hdr := &tar.Header{Name: rel + "/", Mode: int64(mode), Typeflag: tar.TypeDir}
			if err := tw.WriteHeader(hdr); err != nil {
				return err
			}
			continue
		}
		if content, isPlaceholder := placeholders[rel]; isPlaceholder {
			hdr := &tar.Header{
				Name: rel, Mode: 0o600, Size: int64(len(content)),
				Typeflag: tar.TypeReg,
			}
			if err := tw.WriteHeader(hdr); err != nil {
				return err
			}
			if _, err := tw.Write(content); err != nil {
				return err
			}
			sum := sha256.Sum256(content)
			manifest.Files = append(manifest.Files, backupFileEntry{
				Name: rel, Size: int64(len(content)), Mode: 0o600,
				SHA256: hex.EncodeToString(sum[:]),
			})
			continue
		}
		file, st, err := s.fsys.openRegularRel(rel, 0)
		if err != nil {
			return err
		}
		if st.Size() > maxSize {
			_ = file.Close()
			return fmt.Errorf("%w: store file %q exceeds backup size cap", ErrValidation, path.Base(rel))
		}
		hdr := &tar.Header{
			Name: rel, Mode: int64(mode), Size: st.Size(),
			Typeflag: tar.TypeReg, ModTime: st.ModTime(),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			_ = file.Close()
			return err
		}
		hasher := sha256.New()
		copied, copyErr := io.Copy(io.MultiWriter(tw, hasher), io.LimitReader(file, st.Size()+1))
		after, statErr := file.Stat()
		closeErr := file.Close()
		if copyErr != nil {
			return copyErr
		}
		if statErr != nil {
			return statErr
		}
		if closeErr != nil {
			return closeErr
		}
		if copied != st.Size() || after.Size() != st.Size() || !os.SameFile(st, after) {
			return fmt.Errorf("%w: store file %q changed during backup", ErrValidation, path.Base(rel))
		}
		sum := hex.EncodeToString(hasher.Sum(nil))
		if strings.HasPrefix(rel, "artifacts/sha256/") && sum != path.Base(rel) {
			return fmt.Errorf("%w: blob %q content does not match its hash", ErrValidation, path.Base(rel))
		}
		manifest.Files = append(manifest.Files, backupFileEntry{
			Name: rel, Size: st.Size(), Mode: int64(mode), SHA256: sum,
		})
	}
	if manifest.Version == 2 {
		manifest.HMAC = backupManifestHMAC(s.cfg.BackupAuthKey, &manifest)
	}
	manifestRaw, err := json.Marshal(manifest)
	if err != nil {
		return err
	}
	if err := tw.WriteHeader(&tar.Header{
		Name: backupManifestName, Mode: 0o600, Size: int64(len(manifestRaw)),
		Typeflag: tar.TypeReg,
	}); err != nil {
		return err
	}
	if _, err := tw.Write(manifestRaw); err != nil {
		return err
	}
	if err := tw.Close(); err != nil {
		return err
	}
	return gz.Close()
}

// openParentRoot resolves abs's parent once and confines all further
// operations to that directory descriptor, so a swapped path component
// cannot redirect temp creation/rename/open outside it (TOCTOU).
func openParentRoot(abs string) (*os.Root, string, string, error) {
	parent := filepath.Dir(abs)
	parentInfo, err := os.Lstat(parent)
	if err != nil {
		return nil, "", "", err
	}
	if parentInfo.Mode()&fs.ModeSymlink != 0 || !parentInfo.IsDir() {
		return nil, "", "", fmt.Errorf("%w: parent is not a real directory", ErrValidation)
	}
	canonParent, err := filepath.EvalSymlinks(parent)
	if err != nil {
		return nil, "", "", err
	}
	root, err := os.OpenRoot(canonParent)
	if err != nil {
		return nil, "", "", err
	}
	if fi, err := root.Stat("."); err != nil || !os.SameFile(parentInfo, fi) {
		_ = root.Close()
		if err != nil {
			return nil, "", "", err
		}
		return nil, "", "", fmt.Errorf("%w: parent directory changed during open", ErrValidation)
	}
	return root, filepath.Base(abs), canonParent, nil
}

func syncRootDir(root *os.Root) error {
	d, err := root.Open(".")
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	return d.Sync()
}

// BackupToFile writes Backup (offline/maintenance, store mutex held
// for the whole archive -- see Backup) to a 0600 file atomically
// (temp+fsync+rename
// +dir fsync, all confined to the destination parent descriptor). The
// destination must be outside the docstore (a backup inside the store
// would be archived into itself / pollute the layout), its parent must
// be an existing real directory, and an existing destination must be a
// regular file, never a symlink. If the rename succeeds but the parent
// fsync fails, the destination has been replaced and ErrAmbiguous is
// returned: the backup exists, only its crash durability is unknown.
func (s *Store) BackupToFile(dest string) error {
	abs, err := filepath.Abs(dest)
	if err != nil {
		return err
	}
	parentRoot, base, canonParent, err := openParentRoot(abs)
	if err != nil {
		return err
	}
	defer func() { _ = parentRoot.Close() }()
	canonDest := filepath.Join(canonParent, base)
	canonRoot, err := filepath.EvalSymlinks(s.root)
	if err != nil {
		canonRoot = s.root
	}
	if canonDest == canonRoot || strings.HasPrefix(canonDest, canonRoot+string(filepath.Separator)) {
		return fmt.Errorf("%w: backup destination must be outside the docstore", ErrValidation)
	}
	if fi, err := parentRoot.Lstat(base); err == nil {
		if fi.Mode()&fs.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return fmt.Errorf("%w: backup destination is not a regular file", ErrValidation)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	var tmp *os.File
	var tmpName string
	for attempt := 0; attempt < 16; attempt++ {
		name, err := tempName()
		if err != nil {
			return err
		}
		tmpName = ".backup-" + strings.TrimPrefix(name, ".tmp-")
		tmp, err = parentRoot.OpenFile(tmpName, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if errors.Is(err, fs.ErrExist) {
			continue
		}
		if err != nil {
			return err
		}
		break
	}
	if tmp == nil {
		return fmt.Errorf("%w: could not allocate backup temp file", ErrValidation)
	}
	defer func() { _ = parentRoot.Remove(tmpName) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := s.Backup(tmp); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := parentRoot.Rename(tmpName, base); err != nil {
		return err
	}
	if err := syncRootDir(parentRoot); err != nil {
		return &ambiguousError{op: "backup-rename", rel: base, err: err}
	}
	return nil
}

// RestoreOptions bounds a restore. Zero values take defaults sized for
// the largest deployment (Pi 100 GiB quota).
type RestoreOptions struct {
	// MaxBytes caps total restored file bytes (quota). 0 = 100 GiB.
	MaxBytes int64
	// MaxBlobBytes caps any single blob. 0 = 1 GiB.
	MaxBlobBytes int64
	// MaxEntries caps tar entries. 0 = 500000.
	MaxEntries int
	// AuthKey, if set (>= 16 bytes), requires a version-2
	// HMAC-authenticated manifest (Config.BackupAuthKey) and rejects
	// unauthenticated archives. An authenticated archive restored
	// without a key is also rejected.
	AuthKey []byte
}

func (o *RestoreOptions) applyDefaults() error {
	if o.MaxBytes < 0 || o.MaxBlobBytes < 0 || o.MaxEntries < 0 {
		return fmt.Errorf("%w: restore caps must be >= 0", ErrValidation)
	}
	if len(o.AuthKey) > 0 && len(o.AuthKey) < 16 {
		return fmt.Errorf("%w: AuthKey must be at least 16 bytes", ErrValidation)
	}
	if o.MaxBytes == 0 {
		o.MaxBytes = 100 << 30
	}
	if o.MaxBlobBytes == 0 {
		o.MaxBlobBytes = 1 << 30
	}
	if o.MaxEntries == 0 {
		o.MaxEntries = 500000
	}
	return nil
}

// RestoreResult summarizes a restore.
type RestoreResult struct {
	Files int
	Bytes int64
	// SkippedQuarantinePlaceholders counts backup-skipped placeholder
	// files restored under state/corrupt: quarantined symlink/
	// hardlink/non-regular entries that Backup skipped explicitly
	// (see collectBackupEntries) and that were therefore not restored.
	SkippedQuarantinePlaceholders int
}

// Restore extracts a Backup archive into dir with default caps.
func Restore(dir string, r io.Reader) (*RestoreResult, error) {
	return RestoreWithOptions(dir, r, RestoreOptions{})
}

// RestoreWithOptions extracts a Backup archive into dir, which must not
// exist (parent must be an existing real directory) or be an empty real
// directory. Only the exact state/ + artifacts/ layout is accepted;
// absolute paths, traversal, symlinks, hardlinks, devices, duplicates,
// unknown entries, oversize entries, quota overflow, a missing/mismatched
// checksum manifest, gzip corruption and trailing data are all rejected.
// Files are streamed (never buffered whole) with per-type caps, modes are
// tightened to 0700/0600/0400 regardless of archive claims, and every
// file and directory entry is fsynced. On any failure the partial tree is
// removed. Afterwards Open(dir) verifies every envelope CRC, quarantines
// corruption, and runs recovery — restore itself never trusts record
// contents beyond the checksum manifest.
func RestoreWithOptions(dir string, r io.Reader, opts RestoreOptions) (*RestoreResult, error) {
	if err := opts.applyDefaults(); err != nil {
		return nil, err
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	// All target operations are confined to the parent descriptor, so a
	// swapped path component cannot redirect the restore (TOCTOU).
	parentRoot, base, _, err := openParentRoot(abs)
	if err != nil {
		return nil, err
	}
	defer func() { _ = parentRoot.Close() }()
	created := false
	var targetInfo fs.FileInfo
	if fi, err := parentRoot.Lstat(base); err == nil {
		if fi.Mode()&fs.ModeSymlink != 0 || !fi.IsDir() {
			return nil, fmt.Errorf("%w: restore target is not a real directory", ErrValidation)
		}
		targetInfo = fi
	} else if errors.Is(err, fs.ErrNotExist) {
		if err := parentRoot.Mkdir(base, 0o700); err != nil {
			return nil, err
		}
		created = true
		fi, err := parentRoot.Lstat(base)
		if err != nil {
			_ = parentRoot.Remove(base)
			return nil, err
		}
		targetInfo = fi
	} else {
		return nil, err
	}
	rootHandle, err := parentRoot.OpenRoot(base)
	if err != nil {
		if created {
			if fi, lerr := parentRoot.Lstat(base); lerr == nil && os.SameFile(targetInfo, fi) {
				_ = parentRoot.Remove(base)
			}
		}
		return nil, err
	}
	// The opened root must be the exact directory that was lstat'd /
	// created: a target swapped for a symlink or another directory
	// between check and open is refused, never restored into.
	if st, err := rootHandle.Stat("."); err != nil || !st.IsDir() || !os.SameFile(targetInfo, st) {
		_ = rootHandle.Close()
		if created {
			if fi, lerr := parentRoot.Lstat(base); lerr == nil && os.SameFile(targetInfo, fi) {
				_ = parentRoot.Remove(base)
			}
		}
		if err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("%w: restore target changed during open", ErrValidation)
	}
	fsys := &confinedFS{root: abs, Root: rootHandle}
	cleanup := func(err error) (*RestoreResult, error) {
		// Remove everything restore created, confined to the target,
		// and verify: a partial tree left behind is reported, never
		// silently claimed cleaned.
		var cleanupErr error
		if entries, rerr := fsys.listDirRel("."); rerr == nil {
			for _, e := range entries {
				if rerr := fsys.removeAllRel(e.Name()); rerr != nil && cleanupErr == nil {
					cleanupErr = rerr
				}
			}
			if remaining, rerr := fsys.listDirRel("."); rerr == nil && len(remaining) > 0 && cleanupErr == nil {
				cleanupErr = fmt.Errorf("%w: restore cleanup left %d entries in target", ErrValidation, len(remaining))
			}
		} else {
			cleanupErr = rerr
		}
		_ = rootHandle.Close()
		if created {
			// Remove only the directory restore created: if the
			// target path was swapped during the restore, the
			// entry now at base is not ours to delete.
			if fi, lerr := parentRoot.Lstat(base); lerr == nil && os.SameFile(targetInfo, fi) {
				if rerr := parentRoot.Remove(base); rerr != nil && cleanupErr == nil {
					cleanupErr = rerr
				}
				_ = syncRootDir(parentRoot)
			} else if cleanupErr == nil {
				cleanupErr = fmt.Errorf("%w: restore target changed during cleanup", ErrValidation)
			}
		}
		if cleanupErr != nil {
			return nil, errors.Join(err, fmt.Errorf("restore cleanup incomplete, partial tree may remain: %w", cleanupErr))
		}
		return nil, err
	}
	// Tighten the target root itself via its descriptor and, for a
	// pre-existing target, require it empty.
	if d, err := rootHandle.Open("."); err == nil {
		_ = d.Chmod(0o700)
		_ = d.Close()
	}
	if !created {
		entries, err := fsys.listDirRel(".")
		if err != nil {
			_ = rootHandle.Close()
			return nil, err
		}
		if len(entries) > 0 {
			_ = rootHandle.Close()
			return nil, fmt.Errorf("%w: restore target is not empty", ErrExists)
		}
	} else if err := syncRootDir(parentRoot); err != nil {
		return cleanup(err)
	}

	buffered := bufio.NewReader(r)
	gz, err := gzip.NewReader(buffered)
	if err != nil {
		return cleanup(fmt.Errorf("%w: backup is not gzip", ErrValidation))
	}
	if gz.Name != "" || gz.Comment != "" || len(gz.Extra) > 0 {
		return cleanup(fmt.Errorf("%w: backup gzip header carries name/comment/extra", ErrValidation))
	}
	gz.Multistream(false)
	tr := tar.NewReader(gz)
	res := &RestoreResult{}
	seen := map[string]bool{}
	restored := map[string]backupFileEntry{}
	restoredDirs := map[string]bool{}
	var manifest *backupManifest
	entries := 0
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return cleanup(fmt.Errorf("%w: backup tar is corrupt", ErrValidation))
		}
		entries++
		if entries > opts.MaxEntries {
			return cleanup(fmt.Errorf("%w: backup exceeds entry cap", ErrValidation))
		}
		if manifest != nil {
			return cleanup(fmt.Errorf("%w: backup entries after checksum manifest", ErrValidation))
		}
		if len(hdr.PAXRecords) > 0 || hdr.Linkname != "" || hdr.Uid != 0 || hdr.Gid != 0 ||
			hdr.Uname != "" || hdr.Gname != "" {
			return cleanup(fmt.Errorf("%w: backup tar header carries extensions/ownership", ErrValidation))
		}
		name := hdr.Name
		if name == backupManifestName {
			if hdr.Typeflag != tar.TypeReg || hdr.Size < 0 || hdr.Size > 128<<20 || hdr.Mode != 0o600 {
				return cleanup(fmt.Errorf("%w: backup manifest entry invalid", ErrValidation))
			}
			raw, err := io.ReadAll(io.LimitReader(tr, hdr.Size+1))
			if err != nil || int64(len(raw)) != hdr.Size {
				return cleanup(fmt.Errorf("%w: backup manifest truncated", ErrValidation))
			}
			if err := strictJSONNoDuplicateKeys(raw); err != nil {
				return cleanup(fmt.Errorf("%w: backup manifest invalid", ErrValidation))
			}
			var m backupManifest
			dec := json.NewDecoder(bytes.NewReader(raw))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&m); err != nil || dec.More() {
				return cleanup(fmt.Errorf("%w: backup manifest invalid", ErrValidation))
			}
			switch {
			case len(opts.AuthKey) > 0 && m.Version != 2:
				return cleanup(fmt.Errorf("%w: backup manifest is not authenticated", ErrValidation))
			case len(opts.AuthKey) == 0 && m.Version == 2:
				return cleanup(fmt.Errorf("%w: backup manifest is authenticated; AuthKey required", ErrValidation))
			case m.Version != 1 && m.Version != 2:
				return cleanup(fmt.Errorf("%w: backup manifest invalid", ErrValidation))
			case m.Files == nil:
				return cleanup(fmt.Errorf("%w: backup manifest invalid", ErrValidation))
			case m.Version == 2 && m.Dirs == nil:
				return cleanup(fmt.Errorf("%w: backup manifest invalid", ErrValidation))
			case m.Version == 1 && (m.HMAC != "" || len(m.Dirs) > 0):
				return cleanup(fmt.Errorf("%w: backup manifest invalid", ErrValidation))
			case m.Version == 2 && !hmac.Equal([]byte(m.HMAC), []byte(backupManifestHMAC(opts.AuthKey, &m))):
				return cleanup(fmt.Errorf("%w: backup manifest authentication failed", ErrValidation))
			}
			manifest = &m
			continue
		}
		// Strict name form: cleaned, relative, no backslashes, dirs end
		// with exactly one slash in the header.
		trimmed := strings.TrimSuffix(name, "/")
		if trimmed == "" || path.Clean(trimmed) != trimmed || path.IsAbs(trimmed) ||
			strings.Contains(trimmed, "\\") || strings.ContainsRune(trimmed, 0) {
			return cleanup(fmt.Errorf("%w: forbidden backup entry name", ErrValidation))
		}
		if seen[trimmed] {
			return cleanup(fmt.Errorf("%w: duplicate backup entry", ErrValidation))
		}
		seen[trimmed] = true
		kind, mode, maxSize, ok := backupEntryKind(trimmed, opts.MaxBlobBytes)
		if !ok {
			return cleanup(fmt.Errorf("%w: unknown backup entry", ErrValidation))
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			if kind == backupKindFile || !strings.HasSuffix(name, "/") || hdr.Mode != 0o700 || hdr.Size != 0 {
				return cleanup(fmt.Errorf("%w: backup directory entry invalid", ErrValidation))
			}
			if err := fsys.ensureDirRel(trimmed); err != nil {
				return cleanup(err)
			}
			restoredDirs[trimmed] = true
		case tar.TypeReg:
			if kind == backupKindDir || strings.HasSuffix(name, "/") || hdr.Mode != int64(mode) {
				return cleanup(fmt.Errorf("%w: backup file entry invalid", ErrValidation))
			}
			if hdr.Size < 0 || hdr.Size > maxSize {
				return cleanup(fmt.Errorf("%w: backup entry exceeds size cap", ErrValidation))
			}
			if hdr.Size > opts.MaxBytes-res.Bytes {
				return cleanup(fmt.Errorf("%w: backup exceeds quota cap", ErrQuota))
			}
			sum, err := restoreStreamFile(fsys, trimmed, tr, hdr.Size, mode)
			if err != nil {
				return cleanup(err)
			}
			if strings.HasPrefix(trimmed, "artifacts/sha256/") && sum != path.Base(trimmed) {
				return cleanup(fmt.Errorf("%w: restored blob content does not match its hash", ErrValidation))
			}
			restored[trimmed] = backupFileEntry{
				Name: trimmed, Size: hdr.Size, Mode: int64(mode), SHA256: sum,
			}
			res.Files++
			res.Bytes += hdr.Size
			if strings.HasPrefix(trimmed, "state/corrupt/backup-skipped-") &&
				strings.HasSuffix(trimmed, ".json") {
				res.SkippedQuarantinePlaceholders++
			}
		default:
			return cleanup(fmt.Errorf("%w: unsupported backup entry type", ErrValidation))
		}
	}
	if manifest == nil {
		return cleanup(fmt.Errorf("%w: backup checksum manifest missing", ErrValidation))
	}
	if manifest.Version == 2 {
		if len(manifest.Dirs) != len(restoredDirs) {
			return cleanup(fmt.Errorf("%w: backup manifest directory count mismatch", ErrValidation))
		}
		prevDir := ""
		for _, d := range manifest.Dirs {
			if d <= prevDir || !restoredDirs[d] {
				return cleanup(fmt.Errorf("%w: backup manifest directory mismatch", ErrValidation))
			}
			prevDir = d
		}
	}
	// An archive with no store layout (e.g. a manifest-only empty
	// archive) is not a backup: the core directories Backup always
	// emits must all be present.
	for _, core := range []string{
		"state", "state/jobs", "state/artifacts", "state/grants",
		"state/tombstones", "state/idempotency", "state/corrupt",
		"artifacts", "artifacts/sha256", "artifacts/manifests",
	} {
		if !restoredDirs[core] {
			return cleanup(fmt.Errorf("%w: backup archive is missing core directory %s", ErrValidation, core))
		}
	}
	// Verify the manifest exactly covers the restored files.
	if len(manifest.Files) != len(restored) {
		return cleanup(fmt.Errorf("%w: backup manifest file count mismatch", ErrValidation))
	}
	prevName := ""
	for _, mf := range manifest.Files {
		if mf.Name <= prevName {
			return cleanup(fmt.Errorf("%w: backup manifest not sorted/unique", ErrValidation))
		}
		prevName = mf.Name
		rf, ok := restored[mf.Name]
		if !ok || rf.Size != mf.Size || rf.Mode != mf.Mode || rf.SHA256 != mf.SHA256 ||
			!isHex64(mf.SHA256) {
			return cleanup(fmt.Errorf("%w: backup checksum mismatch", ErrValidation))
		}
	}
	// Drain the gzip member: verifies the trailer CRC32/ISIZE. Any
	// remaining tar padding must be zero bytes, and there must be no
	// trailing data after the gzip member.
	rest, err := io.ReadAll(io.LimitReader(gz, 4097))
	if err != nil {
		return cleanup(fmt.Errorf("%w: backup gzip is corrupt", ErrValidation))
	}
	if len(rest) > 4096 {
		return cleanup(fmt.Errorf("%w: backup has excessive trailing padding", ErrValidation))
	}
	for _, b := range rest {
		if b != 0 {
			return cleanup(fmt.Errorf("%w: backup has trailing data", ErrValidation))
		}
	}
	if err := gz.Close(); err != nil {
		return cleanup(err)
	}
	if buffered.Buffered() > 0 {
		return cleanup(fmt.Errorf("%w: backup has trailing data", ErrValidation))
	}
	if _, err := buffered.ReadByte(); !errors.Is(err, io.EOF) {
		if err == nil {
			return cleanup(fmt.Errorf("%w: backup has trailing data", ErrValidation))
		}
		return cleanup(err)
	}
	// The target path must still name the directory that was restored
	// into; a swap during restore means the verified tree is not at
	// the requested path.
	if fi, err := parentRoot.Lstat(base); err != nil || !os.SameFile(targetInfo, fi) {
		_ = rootHandle.Close()
		if err != nil {
			return res, &ambiguousError{op: "restore-target-check", rel: base, err: err}
		}
		return res, &ambiguousError{op: "restore-target-check", rel: base,
			err: fmt.Errorf("%w: restore target changed during restore", ErrValidation)}
	}
	// Final durability: sync the root and its parent. The tree is in
	// place at this point; a failure here returns the result together
	// with ErrAmbiguous (restored, durability unconfirmed) instead of
	// deleting a verified tree or inviting a retry into a non-empty
	// target.
	if err := fsys.syncDirRel("."); err != nil {
		_ = rootHandle.Close()
		return res, &ambiguousError{op: "restore-sync", rel: base, err: err}
	}
	if err := rootHandle.Close(); err != nil {
		return res, &ambiguousError{op: "restore-close", rel: base, err: err}
	}
	if err := syncRootDir(parentRoot); err != nil {
		return res, &ambiguousError{op: "restore-parent-sync", rel: base, err: err}
	}
	return res, nil
}

// strictJSONNoDuplicateKeys rejects JSON with duplicate object keys at
// any depth (encoding/json silently keeps the last value).
func strictJSONNoDuplicateKeys(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var walk func(depth int) error
	walk = func(depth int) error {
		if depth > 64 {
			return fmt.Errorf("json too deep")
		}
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		delim, isDelim := tok.(json.Delim)
		if !isDelim {
			return nil
		}
		switch delim {
		case '{':
			seen := map[string]bool{}
			for dec.More() {
				keyTok, err := dec.Token()
				if err != nil {
					return err
				}
				key, ok := keyTok.(string)
				if !ok || seen[key] {
					return fmt.Errorf("duplicate json key")
				}
				seen[key] = true
				if err := walk(depth + 1); err != nil {
					return err
				}
			}
			_, err := dec.Token()
			return err
		case '[':
			for dec.More() {
				if err := walk(depth + 1); err != nil {
					return err
				}
			}
			_, err := dec.Token()
			return err
		default:
			return fmt.Errorf("unexpected json delimiter")
		}
	}
	if err := walk(0); err != nil {
		return err
	}
	if dec.More() {
		return fmt.Errorf("trailing json data")
	}
	return nil
}

// restoreStreamFile streams one tar entry to a temp file in its target
// directory (hashing, exact size), fsyncs, then links it into place
// no-replace and fsyncs the directory. Returns the SHA-256 hex.
func restoreStreamFile(fsys *confinedFS, rel string, r io.Reader, size int64, mode fs.FileMode) (string, error) {
	dir := parentRel(rel)
	if err := fsys.ensureDirRel(dir); err != nil {
		return "", err
	}
	if _, err := fsys.Root.Lstat(rel); err == nil {
		return "", fmt.Errorf("%w: duplicate backup entry", ErrValidation)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	var tmpRel string
	var tmp *os.File
	for attempt := 0; attempt < 16; attempt++ {
		name, err := tempName()
		if err != nil {
			return "", err
		}
		tmpRel = name
		if dir != "." {
			tmpRel = dir + "/" + name
		}
		tmp, err = fsys.Root.OpenFile(tmpRel, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if errors.Is(err, fs.ErrExist) {
			continue
		}
		if err != nil {
			return "", err
		}
		break
	}
	if tmp == nil {
		return "", fmt.Errorf("%w: could not allocate restore temp file", ErrValidation)
	}
	defer func() { _ = fsys.Root.Remove(tmpRel) }()
	hasher := sha256.New()
	copied, err := io.Copy(io.MultiWriter(tmp, hasher), io.LimitReader(r, size+1))
	if err != nil {
		_ = tmp.Close()
		return "", err
	}
	if copied != size {
		_ = tmp.Close()
		return "", fmt.Errorf("%w: truncated backup entry", ErrValidation)
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	if err := fsys.Root.Link(tmpRel, rel); err != nil {
		return "", err
	}
	if err := fsys.Root.Remove(tmpRel); err != nil {
		return "", err
	}
	if err := fsys.syncDirRel(dir); err != nil {
		return "", err
	}
	return hex.EncodeToString(hasher.Sum(nil)), nil
}

// RestoreFromFile restores a BackupToFile archive with default caps.
func RestoreFromFile(dir, archive string) (*RestoreResult, error) {
	return RestoreFromFileWithOptions(dir, archive, RestoreOptions{})
}

// RestoreFromFileWithOptions restores a BackupToFile archive. The archive
// must be a single-link regular file (never a symlink) outside the
// restore target, opened confined to its parent descriptor.
func RestoreFromFileWithOptions(dir, archive string, opts RestoreOptions) (*RestoreResult, error) {
	absArchive, err := filepath.Abs(archive)
	if err != nil {
		return nil, err
	}
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	if absArchive == absDir || strings.HasPrefix(absArchive, absDir+string(filepath.Separator)) {
		return nil, fmt.Errorf("%w: backup archive must be outside the restore target", ErrValidation)
	}
	parentRoot, base, canonParent, err := openParentRoot(absArchive)
	if err != nil {
		return nil, err
	}
	defer func() { _ = parentRoot.Close() }()
	// Re-check containment with the canonical archive path (symlinked
	// ancestors resolved).
	canonArchive := filepath.Join(canonParent, base)
	canonDir := absDir
	if resolved, err := filepath.EvalSymlinks(absDir); err == nil {
		canonDir = resolved
	} else if parentResolved, err := filepath.EvalSymlinks(filepath.Dir(absDir)); err == nil {
		canonDir = filepath.Join(parentResolved, filepath.Base(absDir))
	}
	if canonArchive == canonDir || strings.HasPrefix(canonArchive, canonDir+string(filepath.Separator)) {
		return nil, fmt.Errorf("%w: backup archive must be outside the restore target", ErrValidation)
	}
	fi, err := parentRoot.Lstat(base)
	if err != nil {
		return nil, err
	}
	if fi.Mode()&fs.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: backup archive is not a regular file", ErrValidation)
	}
	if err := checkSingleLink(base, fi); err != nil {
		return nil, err
	}
	f, err := parentRoot.Open(base)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || !os.SameFile(fi, st) {
		return nil, fmt.Errorf("%w: backup archive changed during open", ErrValidation)
	}
	return RestoreWithOptions(dir, f, opts)
}
