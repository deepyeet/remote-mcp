//go:build linux

package docpack

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/deepyeet/remote-mcp/internal/docstore"
	"github.com/deepyeet/remote-mcp/internal/worker"
	"golang.org/x/sys/unix"
)

var (
	ErrPathOutsideRoots = errors.New("path is outside configured roots")
	ErrOutputExists     = errors.New("export destination already exists")
	ErrNotRegularFile   = errors.New("source is not a regular file")
	ErrHardlinkRejected = errors.New("hardlinked source file is not permitted")
	ErrInputTooLarge    = errors.New("source exceeds max_input_bytes")
)

type openedRoot struct {
	absPath string
	osRoot  *os.Root
	dirFile *os.File
	fd      int
}

func (r *openedRoot) close() {
	if r.osRoot != nil {
		_ = r.osRoot.Close()
		r.osRoot = nil
	}
	if r.dirFile != nil {
		_ = r.dirFile.Close()
		r.dirFile = nil
		r.fd = -1
	}
}

// RootSet holds descriptor-pinned allowed_roots and export_roots opened at
// startup via os.OpenRoot + O_DIRECTORY|O_NOFOLLOW for race-free openat2 IO.
type RootSet struct {
	allowed []*openedRoot
	export  []*openedRoot
}

func effectiveAccountHome() (string, error) {
	u, err := user.LookupId(strconv.Itoa(os.Geteuid()))
	if err != nil {
		return "", fmt.Errorf("docpack: lookup effective home: %w", err)
	}
	if u.HomeDir == "" || !filepath.IsAbs(u.HomeDir) {
		return "", fmt.Errorf("docpack: effective home is not absolute")
	}
	return filepath.Clean(u.HomeDir), nil
}

func pathWithin(parent, child string) bool {
	if parent == child {
		return true
	}
	return strings.HasPrefix(child, strings.TrimSuffix(parent, "/")+"/")
}

func pathsOverlap(a, b string) bool {
	return pathWithin(a, b) || pathWithin(b, a)
}

func sensitiveForbiddenPaths(home string) []string {
	out := []string{"/etc", "/proc", "/sys", "/dev", "/root"}
	if home != "" {
		// Explicitly forbid home itself as well as credential subtrees.
		out = append(out,
			home,
			filepath.Join(home, ".ssh"),
			filepath.Join(home, ".config"),
			filepath.Join(home, ".gemini"),
			filepath.Join(home, ".aws"),
			filepath.Join(home, ".gnupg"),
			filepath.Join(home, ".docker"),
			filepath.Join(home, ".kube"),
			filepath.Join(home, ".password-store"),
			filepath.Join(home, ".local", "state", "remote-mcp"),
		)
	}
	return out
}

func validateRootDirPath(field, raw, home string) (string, error) {
	if raw == "" || !filepath.IsAbs(raw) {
		return "", fmt.Errorf("docpack: %s must be an absolute path", field)
	}
	clean := filepath.Clean(raw)
	if clean == "/" {
		return "", fmt.Errorf("docpack: %s must not be /", field)
	}
	fi, err := os.Lstat(clean)
	if err != nil {
		return "", fmt.Errorf("docpack: %s stat failed: %w", field, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return "", fmt.Errorf("docpack: %s must be a non-symlink directory", field)
	}
	real, err := filepath.EvalSymlinks(clean)
	if err != nil {
		return "", fmt.Errorf("docpack: %s resolve failed: %w", field, err)
	}
	real = filepath.Clean(real)
	if real == "/" {
		return "", fmt.Errorf("docpack: %s resolves to /", field)
	}
	for _, s := range sensitiveForbiddenPaths(home) {
		// Forbid root equal to $HOME or ancestor of any sensitive path or inside any sensitive path.
		if s == home {
			if clean == home || real == home || pathWithin(clean, home) || pathWithin(real, home) {
				return "", fmt.Errorf("docpack: %s must not be home directory or its ancestor", field)
			}
			continue
		}
		if pathsOverlap(clean, s) || pathsOverlap(real, s) {
			return "", fmt.Errorf("docpack: %s overlaps sensitive path", field)
		}
	}
	return clean, nil
}

func openPinnedRoot(clean string) (*openedRoot, error) {
	lfi, err := os.Lstat(clean)
	if err != nil {
		return nil, err
	}
	if lfi.Mode()&os.ModeSymlink != 0 || !lfi.IsDir() {
		return nil, fmt.Errorf("root is not a non-symlink directory")
	}
	osRoot, err := os.OpenRoot(clean)
	if err != nil {
		return nil, err
	}
	fd, err := unix.Open(clean, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		_ = osRoot.Close()
		return nil, err
	}
	dirFile := os.NewFile(uintptr(fd), "")
	dfi, err := dirFile.Stat()
	if err != nil {
		_ = dirFile.Close()
		_ = osRoot.Close()
		return nil, err
	}
	rfi, err := osRoot.Stat(".")
	if err != nil {
		_ = dirFile.Close()
		_ = osRoot.Close()
		return nil, err
	}
	if !os.SameFile(lfi, dfi) || !os.SameFile(lfi, rfi) {
		_ = dirFile.Close()
		_ = osRoot.Close()
		return nil, fmt.Errorf("root directory changed during open")
	}
	return &openedRoot{
		absPath: clean,
		osRoot:  osRoot,
		dirFile: dirFile,
		fd:      int(dirFile.Fd()),
	}, nil
}

// OpenRoots validates and pins allowed_roots and export_roots with
// descriptor-based os.OpenRoot + O_DIRECTORY|O_NOFOLLOW handles.
func OpenRoots(docstoreDir string, allowedRoots, exportRoots []string) (*RootSet, error) {
	home, err := effectiveAccountHome()
	if err != nil {
		return nil, err
	}
	cleanDocstore := ""
	realDocstore := ""
	if docstoreDir != "" {
		cleanDocstore = filepath.Clean(docstoreDir)
		if r, err := filepath.EvalSymlinks(cleanDocstore); err == nil {
			realDocstore = filepath.Clean(r)
		}
	}

	type rootCheck struct {
		field string
		clean string
		real  string
	}
	var all []rootCheck
	if cleanDocstore != "" {
		all = append(all, rootCheck{field: "docstore_dir", clean: cleanDocstore, real: realDocstore})
	}

	rs := &RootSet{}
	fail := func(err error) (*RootSet, error) {
		rs.Close()
		return nil, err
	}

	openList := func(kind string, paths []string) ([]*openedRoot, error) {
		out := make([]*openedRoot, 0, len(paths))
		for i, raw := range paths {
			field := fmt.Sprintf("%s[%d]", kind, i)
			clean, err := validateRootDirPath(field, raw, home)
			if err != nil {
				return nil, err
			}
			real, _ := filepath.EvalSymlinks(clean)
			real = filepath.Clean(real)
			for _, prev := range all {
				if pathsOverlap(clean, prev.clean) || (prev.real != "" && pathsOverlap(real, prev.real)) {
					return nil, fmt.Errorf("docpack: %s overlaps %s", field, prev.field)
				}
			}
			all = append(all, rootCheck{field: field, clean: clean, real: real})
			pinned, err := openPinnedRoot(clean)
			if err != nil {
				return nil, fmt.Errorf("docpack: open %s: %w", field, err)
			}
			out = append(out, pinned)
		}
		return out, nil
	}

	if rs.allowed, err = openList("allowed_roots", allowedRoots); err != nil {
		return fail(err)
	}
	if rs.export, err = openList("export_roots", exportRoots); err != nil {
		return fail(err)
	}
	return rs, nil
}

// Close releases all pinned root descriptors.
func (rs *RootSet) Close() {
	if rs == nil {
		return
	}
	for _, r := range rs.allowed {
		r.close()
	}
	for _, r := range rs.export {
		r.close()
	}
	rs.allowed = nil
	rs.export = nil
}

// AllowedRootsCount reports the number of pinned allowed roots.
func (rs *RootSet) AllowedRootsCount() int {
	if rs == nil {
		return 0
	}
	return len(rs.allowed)
}

// ExportRootsCount reports the number of pinned export roots.
func (rs *RootSet) ExportRootsCount() int {
	if rs == nil {
		return 0
	}
	return len(rs.export)
}

func (rs *RootSet) matchAllowed(rawPath string) (*openedRoot, string, error) {
	if rs == nil || len(rs.allowed) == 0 {
		return nil, "", ErrPathOutsideRoots
	}
	if rawPath == "" || !filepath.IsAbs(rawPath) || strings.ContainsAny(rawPath, "\x00\r\n") {
		return nil, "", ErrPathOutsideRoots
	}
	clean := filepath.Clean(rawPath)
	for _, r := range rs.allowed {
		if !pathWithin(r.absPath, clean) || clean == r.absPath {
			continue
		}
		rel, err := filepath.Rel(r.absPath, clean)
		if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, "../") || filepath.IsAbs(rel) {
			continue
		}
		return r, rel, nil
	}
	return nil, "", ErrPathOutsideRoots
}

// Check verifies that rawPath would be accepted by Ingest without reading
// or persisting anything (M2 preflight).
func (rs *RootSet) Check(rawPath string, maxInputBytes int64, allowHardlinks bool) error {
	_, err := rs.CheckSize(rawPath, maxInputBytes, allowHardlinks)
	return err
}

// CheckSize is Check plus the source size, for aggregate quota
// reservation before any source is ingested (M2 round 2).
func (rs *RootSet) CheckSize(rawPath string, maxInputBytes int64, allowHardlinks bool) (int64, error) {
	f, _, err := rs.openSource(rawPath, maxInputBytes, allowHardlinks)
	if err != nil {
		return 0, err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return 0, ErrPathOutsideRoots
	}
	return fi.Size(), nil
}

// HashSource opens rawPath under the same openat2 confinement as
// Ingest and returns its content artifact_id and size without
// persisting anything. Preflight uses it so idempotency replay /
// conflict and dedup quota are decided on the real artifact_id
// before ingest or secret resolution (M2 round 3).
func (rs *RootSet) HashSource(rawPath string, maxInputBytes int64, allowHardlinks bool) (string, int64, error) {
	return rs.HashSourceContext(context.Background(), rawPath, maxInputBytes, allowHardlinks)
}

// HashSourceContext is HashSource bounded by ctx and by
// maxInputBytes+1 bytes read: a growing file or slow filesystem
// cannot make preflight hash past the cap or past the caller's
// deadline (HashSource bounded context, round 4).
func (rs *RootSet) HashSourceContext(ctx context.Context, rawPath string, maxInputBytes int64, allowHardlinks bool) (string, int64, error) {
	f, _, err := rs.openSource(rawPath, maxInputBytes, allowHardlinks)
	if err != nil {
		return "", 0, err
	}
	defer func() { _ = f.Close() }()
	hasher := sha256.New()
	var src io.Reader = f
	if maxInputBytes > 0 {
		src = io.LimitReader(f, maxInputBytes+1)
	}
	buf := make([]byte, 256<<10)
	var n int64
	for {
		if err := ctx.Err(); err != nil {
			return "", 0, err
		}
		m, rerr := src.Read(buf)
		if m > 0 {
			_, _ = hasher.Write(buf[:m])
			n += int64(m)
			if maxInputBytes > 0 && n > maxInputBytes {
				return "", 0, ErrInputTooLarge
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return "", 0, ErrPathOutsideRoots
		}
	}
	return "sha256:" + hex.EncodeToString(hasher.Sum(nil)), n, nil
}

func (rs *RootSet) openSource(rawPath string, maxInputBytes int64, allowHardlinks bool) (*os.File, string, error) {
	root, rel, err := rs.matchAllowed(rawPath)
	if err != nil {
		return nil, "", err
	}
	how := &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_NONBLOCK | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV,
	}
	fd, err := unix.Openat2(root.fd, rel, how)
	if err != nil {
		return nil, "", ErrPathOutsideRoots
	}
	// Empty file name so File.Name() can never leak a host path.
	f := os.NewFile(uintptr(fd), "")
	fail := func(e error) (*os.File, string, error) {
		_ = f.Close()
		return nil, "", e
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return fail(ErrPathOutsideRoots)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return fail(ErrNotRegularFile)
	}
	if st.Size < 0 || (maxInputBytes > 0 && st.Size > maxInputBytes) {
		return fail(ErrInputTooLarge)
	}
	if st.Nlink != 1 && !allowHardlinks {
		return fail(ErrHardlinkRejected)
	}
	return f, rel, nil
}

// Ingest opens rawPath strictly beneath a pinned allowed_root using
// unix.Openat2(RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS|RESOLVE_NO_XDEV,
// O_RDONLY|O_NONBLOCK|O_CLOEXEC), fstats the exact opened FD (regular
// file, size cap, nlink==1 unless allowHardlinks), and streams bytes
// from that exact FD into docstore. Never echoes resolved host paths.
func (rs *RootSet) Ingest(
	ctx context.Context,
	store *docstore.Store,
	principal, rawPath, retention string,
	maxInputBytes int64,
	allowHardlinks bool,
	reservation *docstore.QuotaReservation,
) (*docstore.PutResult, error) {
	return rs.IngestExpected(ctx, store, principal, rawPath, retention, maxInputBytes, allowHardlinks, reservation, "")
}

// IngestExpected is Ingest with the preflight content hash pinned:
// if the file changed since preflight, ingest fails hash
// verification instead of silently substituting different bytes
// than the ones quota/idempotency were decided on.
func (rs *RootSet) IngestExpected(
	ctx context.Context,
	store *docstore.Store,
	principal, rawPath, retention string,
	maxInputBytes int64,
	allowHardlinks bool,
	reservation *docstore.QuotaReservation,
	expectedArtifactID string,
) (*docstore.PutResult, error) {
	f, rel, err := rs.openSource(rawPath, maxInputBytes, allowHardlinks)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	label := docstore.SanitizeFilenameLabel(filepath.Base(rel))
	res, err := store.PutFromReader(docstore.PutStreamRequest{
		Context:        ctx,
		Principal:      principal,
		Reader:         f,
		MaxBytes:       maxInputBytes,
		Retention:      retention,
		Label:          label,
		Reservation:    reservation,
		ExpectedSHA256: expectedArtifactID,
	})
	if err != nil {
		if errors.Is(err, docstore.ErrPayloadTooLarge) {
			return nil, ErrInputTooLarge
		}
		return nil, err
	}
	return res, nil
}

// ResolveExportPath validates rawExportPath against configured export_roots
// and returns (rootIndex, normalizedRelPath). Accepts either a normalized
// relative path (placed in export_roots[0]) or an absolute path beneath one
// of export_roots. Never echoes resolved host paths.
func (rs *RootSet) ResolveExportPath(rawExportPath string) (int, string, error) {
	if rs == nil || len(rs.export) == 0 {
		return -1, "", ErrPathOutsideRoots
	}
	if rawExportPath == "" || strings.ContainsAny(rawExportPath, "\x00\r\n\\") {
		return -1, "", ErrPathOutsideRoots
	}
	if filepath.IsAbs(rawExportPath) {
		clean := filepath.Clean(rawExportPath)
		for idx, r := range rs.export {
			if !pathWithin(r.absPath, clean) || clean == r.absPath {
				continue
			}
			rel, err := filepath.Rel(r.absPath, clean)
			if err != nil {
				continue
			}
			relSlash := filepath.ToSlash(rel)
			if err := worker.ValidateExportedRelPath(relSlash); err != nil {
				return -1, "", ErrPathOutsideRoots
			}
			return idx, relSlash, nil
		}
		return -1, "", ErrPathOutsideRoots
	}
	if err := worker.ValidateExportedRelPath(rawExportPath); err != nil {
		return -1, "", ErrPathOutsideRoots
	}
	return 0, rawExportPath, nil
}

// CheckExport verifies an export destination before any ingest or job
// submission (M2 round 2): the leaf must not already exist, existing
// parent components must be real directories (no symlinks), and the
// nearest existing ancestor must be writable so missing parents can
// be created at export time.
func (rs *RootSet) CheckExport(rootIdx int, exportedRelPath string) error {
	if rs == nil || rootIdx < 0 || rootIdx >= len(rs.export) {
		return ErrPathOutsideRoots
	}
	if err := worker.ValidateExportedRelPath(exportedRelPath); err != nil {
		return ErrPathOutsideRoots
	}
	parts := strings.Split(exportedRelPath, "/")
	curFD := rs.export[rootIdx].fd
	var openedDirs []int
	defer func() {
		for i := len(openedDirs) - 1; i >= 0; i-- {
			_ = unix.Close(openedDirs[i])
		}
	}()
	dirHow := &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV,
	}
	for _, comp := range parts[:len(parts)-1] {
		nextFD, err := unix.Openat2(curFD, comp, dirHow)
		if errors.Is(err, unix.ENOENT) {
			// Remaining parents will be created under curFD.
			if werr := unix.Faccessat(curFD, "", unix.W_OK|unix.X_OK, unix.AT_EMPTY_PATH); werr != nil {
				return ErrPathOutsideRoots
			}
			return nil
		}
		if err != nil {
			return ErrPathOutsideRoots
		}
		openedDirs = append(openedDirs, nextFD)
		curFD = nextFD
	}
	leaf := parts[len(parts)-1]
	leafHow := &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_NONBLOCK | unix.O_NOFOLLOW | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV,
	}
	fd, err := unix.Openat2(curFD, leaf, leafHow)
	if err == nil {
		_ = unix.Close(fd)
		return ErrOutputExists
	}
	if !errors.Is(err, unix.ENOENT) {
		// ELOOP (symlink leaf) and friends: destination is occupied
		// or violates confinement; either way reject pre-ingest.
		if errors.Is(err, unix.ELOOP) {
			return ErrOutputExists
		}
		return ErrPathOutsideRoots
	}
	if werr := unix.Faccessat(curFD, "", unix.W_OK|unix.X_OK, unix.AT_EMPTY_PATH); werr != nil {
		return ErrPathOutsideRoots
	}
	return nil
}

// Export writes data atomically into export_roots[rootIdx]/exportedRelPath
// using unix.Openat2 with RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS|RESOLVE_NO_XDEV
// and O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW (0600) on a temp leaf in the
// destination directory, fsynced then renameat2(RENAME_NOREPLACE) onto
// the final name, so a crash or write failure never leaves a partial
// file at the destination (export atomic minor). Never overwrites existing
// files (ErrOutputExists) and never follows symlinked parent directories
// (ErrPathOutsideRoots).
func (rs *RootSet) Export(rootIdx int, exportedRelPath string, data []byte) error {
	if rs == nil || rootIdx < 0 || rootIdx >= len(rs.export) {
		return ErrPathOutsideRoots
	}
	if err := worker.ValidateExportedRelPath(exportedRelPath); err != nil {
		return ErrPathOutsideRoots
	}
	parts := strings.Split(exportedRelPath, "/")
	if len(parts) == 0 {
		return ErrPathOutsideRoots
	}

	// Walk/create parent directories component by component with RESOLVE_NO_SYMLINKS.
	curFD := rs.export[rootIdx].fd
	var openedDirs []int
	defer func() {
		for i := len(openedDirs) - 1; i >= 0; i-- {
			_ = unix.Close(openedDirs[i])
		}
	}()

	dirHow := &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV,
	}
	for _, comp := range parts[:len(parts)-1] {
		nextFD, err := unix.Openat2(curFD, comp, dirHow)
		if errors.Is(err, unix.ENOENT) {
			merr := unix.Mkdirat(curFD, comp, 0o700)
			if merr != nil && !errors.Is(merr, unix.EEXIST) {
				return ErrPathOutsideRoots
			}
			if merr == nil {
				if ferr := unix.Fsync(curFD); ferr != nil {
					return ferr
				}
			}
			nextFD, err = unix.Openat2(curFD, comp, dirHow)
			if err == nil && merr == nil {
				// Fsync the new directory itself and every
				// ancestor created/held so far, so the whole
				// chain is durable, not just the parent entry.
				if ferr := unix.Fsync(nextFD); ferr != nil {
					_ = unix.Close(nextFD)
					return ferr
				}
				for _, afd := range openedDirs {
					if ferr := unix.Fsync(afd); ferr != nil {
						_ = unix.Close(nextFD)
						return ferr
					}
				}
				if ferr := unix.Fsync(rs.export[rootIdx].fd); ferr != nil {
					_ = unix.Close(nextFD)
					return ferr
				}
			}
		}
		if err != nil {
			return ErrPathOutsideRoots
		}
		openedDirs = append(openedDirs, nextFD)
		curFD = nextFD
	}

	leaf := parts[len(parts)-1]
	fileHow := &unix.OpenHow{
		Flags:   unix.O_WRONLY | unix.O_CREAT | unix.O_EXCL | unix.O_NOFOLLOW | unix.O_CLOEXEC,
		Mode:    0o600,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV,
	}
	// A temp-name collision is not a confinement failure: retry with
	// a fresh random leaf instead of reporting ErrPathOutsideRoots
	// (export collision minor, round 3).
	var tmpLeaf string
	var outFD int
	for attempt := 0; ; attempt++ {
		var rnd [12]byte
		if _, err := rand.Read(rnd[:]); err != nil {
			return err
		}
		tmpLeaf = ".export-tmp-" + hex.EncodeToString(rnd[:])
		fd, err := unix.Openat2(curFD, tmpLeaf, fileHow)
		if err == nil {
			outFD = fd
			break
		}
		if errors.Is(err, unix.EEXIST) && attempt < 16 {
			continue
		}
		return ErrPathOutsideRoots
	}
	outFile := os.NewFile(uintptr(outFD), "")
	writeAll := func() error {
		for len(data) > 0 {
			n, err := outFile.Write(data)
			if n > 0 {
				data = data[n:]
			}
			if err != nil {
				return err
			}
			if n == 0 {
				return io.ErrShortWrite
			}
		}
		if err := outFile.Sync(); err != nil {
			return err
		}
		return outFile.Close()
	}
	if err := writeAll(); err != nil {
		_ = outFile.Close()
		_ = unix.Unlinkat(curFD, tmpLeaf, 0)
		return err
	}
	if err := unix.Renameat2(curFD, tmpLeaf, curFD, leaf, unix.RENAME_NOREPLACE); err != nil {
		_ = unix.Unlinkat(curFD, tmpLeaf, 0)
		if errors.Is(err, unix.EEXIST) {
			return ErrOutputExists
		}
		return ErrPathOutsideRoots
	}
	// The rename is only durable once the destination directory is
	// fsynced; ignoring this error reported success for an export a
	// crash could silently lose (export fsync minor, round 3).
	if err := unix.Fsync(curFD); err != nil {
		// Destination is visible but durability is unproven;
		// report failure (a retry then sees ErrOutputExists,
		// never a silent overwrite).
		return err
	}
	return nil
}
