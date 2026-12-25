package docstore

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/deepyeet/remote-mcp/internal/worker"
)

// Store is the single-writer docstore. All methods are safe for concurrent
// use; mutations serialize on one mutex (plan v2: transitions serialize
// under the manager mutex), and the flock excludes other processes. All
// store IO goes through a descriptor-confined root (see fs.go): symlink
// components are refused, modes are tightened (dirs 0700, state 0600,
// blobs/manifests 0400), and every write is clone-validate-write-swap so a
// failed write never diverges memory from disk.
type Store struct {
	cfg  Config
	root string
	fsys *confinedFS

	mu       sync.Mutex
	lockFile *os.File
	// stateDirFile holds the flock on the state/ directory itself, taken
	// before state/.lock is touched: unlinking/replacing .lock while a
	// store is live therefore cannot let a second instance create a new
	// lock inode and split-brain past the single-writer exclusion.
	stateDirFile *os.File
	closed       bool

	jobs        map[string]*Job
	artifacts   map[string]*Artifact // key: sha256 hex
	grants      map[string]map[string]*Grant
	tombstones  map[string]map[string]*Tombstone
	idempotency map[string]*IdempotencyRecord // key: ph|tool|key

	// orphanBlobs tracks blob files with no artifact record (crash between
	// blob promotion and record write). Their bytes count toward quota
	// until ReapExpired GCs them, so crash loops cannot bypass quota.
	orphanBlobs map[string]int64
	// manifestBytes tracks immutable manifest file sizes by job id:
	// manifests are docstore disk and count toward docstore quota
	// for as long as they exist (manifest quota minor, round 3).
	// Admission alone (round 2) let each job's manifest escape the
	// running total, so N jobs could exceed quota by N manifests.
	manifestBytes     map[string]int64
	usedBytes         int64
	principalBytes    map[string]int64
	reservedDocstore  int64
	reservedPrincipal map[string]int64
	// softTempBytes/softTempPrincipal bound aggregate ingest-temp disk
	// written beyond a hard quota reservation (soft ingest): dedup
	// re-ingest near quota stays possible, but concurrent soft
	// ingests cannot fill the disk past the quota caps (M1 round 2).
	softTempBytes     int64
	softTempPrincipal map[string]int64
	// spoolBufferBytes bounds aggregate in-memory ingest spooling
	// across concurrent PutFromReader calls (round 4): each call
	// may buffer up to the spill threshold, so without an aggregate
	// budget N concurrent uploads pin N*threshold of heap. Calls
	// that cannot take budget spill to reserved temp instead.
	spoolBufferBytes int64
	streamSlots      int
	warnings         []string
	// warningsSuppressed counts warnings dropped past the cap, so a
	// tree with 100k corrupt entries cannot grow memory or the
	// capabilities payload without bound.
	warningsSuppressed int
	startupRecords     int
	// startupCountMu guards startupRecords, which parallel listing
	// workers increment as entries are enumerated.
	startupCountMu sync.Mutex

	lastProgressFlush map[string]time.Time
	// lastProgressWrite is the last actual progress-record write
	// (Progress auto-flush or FlushProgress), as opposed to the
	// coalescing window seed in lastProgressFlush; FlushProgress is
	// capped against it so explicit flushes cannot exceed 1 Hz.
	lastProgressWrite map[string]time.Time
	progressDirty     map[string]bool // coalesced progress not yet on disk

	// Jobs/artifacts in the export phase of Complete (mutex released while
	// the export callback runs). Every artifact the commit references --
	// produced blobs, outputs, lineage parents, manifest inputs/outputs/
	// steps/review refs, result refs, preview-binding inputs -- is
	// guarded, refcounted by owning job so overlapping exports of
	// different jobs cannot clear each other's guard. Mutations touching
	// a guarded artifact (Put/Pin/Delete/DeletePreview/reap, or another
	// job's Complete referencing it) are refused until the commit
	// finishes, so cancel/delete cannot race the commit point. Close and
	// Backup refuse while any export is in flight.
	committingJobs      map[string]bool
	committingArtifacts map[string]map[string]bool // hash -> set of jobIDs
	committingPrincipal map[string]string          // jobID -> principal hash (expiry pin)
	exportsInFlight     int
}

// PrincipalHash maps a caller principal identity (e.g. a node/user/tag
// match string) to the opaque hash used for grant scoping. Raw principal
// PII is never persisted.
func PrincipalHash(principal string) (string, error) {
	if principal == "" || len(principal) > 512 || strings.ContainsAny(principal, "\x00\r\n") {
		return "", fmt.Errorf("%w: invalid principal", ErrValidation)
	}
	sum := sha256.Sum256([]byte(principal))
	return hex.EncodeToString(sum[:]), nil
}

// ArtifactIDFor returns the content-addressed id for blob bytes.
func ArtifactIDFor(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func isHex2(s string) bool {
	if len(s) != 2 {
		return false
	}
	for i := 0; i < 2; i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func isHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func hashOfArtifactID(id string) (string, error) {
	if len(id) != 71 || id[:7] != "sha256:" || !isHex64(id[7:]) {
		return "", fmt.Errorf("%w: invalid artifact_id", ErrValidation)
	}
	return id[len("sha256:"):], nil
}

func (s *Store) now() time.Time { return s.cfg.Now().UTC() }

func formatTS(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

// validTSOrder reports whether every non-empty timestamp parses and the
// sequence is non-decreasing (empty entries are skipped).
func validTSOrder(stamps ...string) bool {
	var prev time.Time
	for _, ts := range stamps {
		if ts == "" {
			continue
		}
		t, err := time.Parse(time.RFC3339Nano, ts)
		if err != nil || t.Before(prev) {
			return false
		}
		prev = t
	}
	return true
}

func (s *Store) fault(step string) error {
	if s.cfg.FaultHook == nil {
		return nil
	}
	if err := s.cfg.FaultHook(step); err != nil {
		return fmt.Errorf("docstore: fault injected at %s: %w", step, err)
	}
	return nil
}

// --- store-relative paths (slash-separated, confined by fs.go) ---

func jobRel(id string) string { return "state/jobs/" + id + ".json" }
func artifactStateRel(hash string) string {
	return "state/artifacts/" + hash[:2] + "/" + hash + ".json"
}
func grantRel(ph, hash string) string { return "state/grants/" + ph + "/" + hash + ".json" }
func tombstoneRel(ph, hash string) string {
	return "state/tombstones/" + ph + "/" + hash + ".json"
}
func idempotencyRel(ph, tool, key string) string {
	sum := sha256.Sum256([]byte(tool + "\x00" + key))
	return "state/idempotency/" + ph + "/" + hex.EncodeToString(sum[:]) + ".json"
}
func blobRel(hash string) string { return "artifacts/sha256/" + hash[:2] + "/" + hash }
func manifestRel(jobID string) string {
	return "artifacts/manifests/" + jobID + ".json"
}
func jobScratchRel(jobID string) string { return "jobs/" + jobID }

// Absolute path helpers, retained for tests and internal wiring that needs
// a host path (worker mount mapping). They perform no IO and grant no
// access; blob bytes are served via OpenBlob/Read, never via a returned
// path (TOCTOU).
func (s *Store) grantPath(ph, hash string) string {
	return filepath.Join(s.root, filepath.FromSlash(grantRel(ph, hash)))
}
func (s *Store) blobPath(hash string) string {
	return filepath.Join(s.root, filepath.FromSlash(blobRel(hash)))
}
func (s *Store) jobScratchDir(jobID string) string {
	return filepath.Join(s.root, filepath.FromSlash(jobScratchRel(jobID)))
}

// Open creates (0700) or opens the docstore at cfg.Dir. Order matters:
// the root is opened through its parent descriptor and verified with
// os.SameFile against the lstat'd entry (a swapped root symlink/dir is
// refused, never followed), state/ is created only if absent, and the
// exclusive flocks (state/ directory, then state/.lock) are taken
// BEFORE any existing entry is tightened, synced, created or scanned,
// so a second instance fails with ErrLocked without touching the store
// (no chmod, no fsync, no recreated layout, no recreated .lock). Then
// state is scanned,
// corrupt records are quarantined, and startup recovery runs: expired
// grants are reaped, queued/working jobs fail as worker_restarted,
// dangling idempotency pointers are pruned, orphan temps/scratch/ingest
// files are swept, orphan blobs are counted toward quota, manifests are
// validated, and refcount/quota accounting is rebuilt from records.
func Open(cfg Config) (*Store, error) {
	if err := cfg.applyDefaults(); err != nil {
		return nil, err
	}
	root, err := filepath.Abs(cfg.Dir)
	if err != nil {
		return nil, err
	}
	rootHandle, parentRoot, err := openStoreRoot(root)
	if err != nil {
		return nil, err
	}
	s := &Store{
		cfg: cfg, root: root,
		fsys: &confinedFS{
			root: root, Root: rootHandle,
			faultHook: cfg.FaultHook, poisonOnAmbiguous: true,
		},
		jobs:                map[string]*Job{},
		artifacts:           map[string]*Artifact{},
		grants:              map[string]map[string]*Grant{},
		tombstones:          map[string]map[string]*Tombstone{},
		idempotency:         map[string]*IdempotencyRecord{},
		orphanBlobs:         map[string]int64{},
		manifestBytes:       map[string]int64{},
		principalBytes:      map[string]int64{},
		reservedPrincipal:   map[string]int64{},
		softTempPrincipal:   map[string]int64{},
		lastProgressFlush:   map[string]time.Time{},
		lastProgressWrite:   map[string]time.Time{},
		progressDirty:       map[string]bool{},
		committingJobs:      map[string]bool{},
		committingArtifacts: map[string]map[string]bool{},
		committingPrincipal: map[string]string{},
	}
	fail := func(err error) (*Store, error) {
		if s.lockFile != nil {
			unlock(s.lockFile)
			_ = s.lockFile.Close()
			s.lockFile = nil
		}
		if s.stateDirFile != nil {
			unlock(s.stateDirFile)
			_ = s.stateDirFile.Close()
			s.stateDirFile = nil
		}
		if parentRoot != nil {
			_ = parentRoot.Close()
		}
		_ = rootHandle.Close()
		return nil, err
	}
	if err := s.ensureStateDirForLock(); err != nil {
		return fail(err)
	}
	lf, stateDirFile, err := s.openLockFiles()
	if err != nil {
		return fail(err)
	}
	s.lockFile = lf
	s.stateDirFile = stateDirFile
	// Locks held: now tighten/sync the root and state/ entries a crashed
	// predecessor may have left loose or unsynced, then the layout.
	if err := s.tightenRootAfterLock(parentRoot); err != nil {
		return fail(err)
	}
	parentRoot = nil
	if err := s.fsys.ensureDirRel("state"); err != nil {
		return fail(err)
	}
	for _, d := range []string{
		"state/jobs", "state/corrupt", "state/artifacts", "state/grants",
		"state/tombstones", "state/idempotency",
		"artifacts", "artifacts/sha256", "artifacts/manifests",
		"jobs", "ingest-tmp",
	} {
		if err := s.fsys.ensureDirRel(d); err != nil {
			return fail(err)
		}
	}
	if err := s.scanAndRecover(); err != nil {
		return fail(err)
	}
	if err := s.fsys.poisoned(); err != nil {
		// An ambiguous durability failure during startup recovery:
		// fail Open so the caller retries and reconciles from disk
		// rather than running on a half-recovered store.
		return fail(err)
	}
	return s, nil
}

// openStoreRoot opens (creating if absent) the docstore root through
// its parent directory descriptor. The entry is lstat'd through the
// parent, must be a real directory (never a symlink), and the opened
// root is verified os.SameFile against that lstat, so a root swapped
// between check and open is refused instead of followed into another
// tree. An existing root is not chmodded or fsynced here: that happens
// after the store locks are held (tightenRootAfterLock), so a second
// Open that fails with ErrLocked touches nothing. A newly created root
// is 0700 and its parent entry is fsynced immediately (bootstrap: no
// lock can exist yet). Parent ancestors are operator-configured and
// created if absent; a symlinked parent is canonicalized once and then
// pinned by descriptor. The caller owns parentRoot until
// tightenRootAfterLock closes it.
func openStoreRoot(root string) (rootHandle, parentRoot *os.Root, err error) {
	parent := filepath.Dir(root)
	base := filepath.Base(root)
	if base == "." || base == string(filepath.Separator) || parent == root {
		return nil, nil, fmt.Errorf("%w: docstore dir must not be a filesystem root", ErrValidation)
	}
	if _, err := os.Lstat(parent); errors.Is(err, fs.ErrNotExist) {
		// Record ancestors MkdirAll is about to create so each new
		// entry's parent can be fsynced, not just the immediate one.
		var missing []string
		for d := parent; ; d = filepath.Dir(d) {
			if _, err := os.Lstat(d); err == nil {
				break
			}
			missing = append(missing, d)
			if filepath.Dir(d) == d {
				break
			}
		}
		if err := os.MkdirAll(parent, 0o700); err != nil {
			return nil, nil, err
		}
		for _, d := range missing {
			if err := syncHostDir(filepath.Dir(d)); err != nil {
				return nil, nil, err
			}
		}
	} else if err != nil {
		return nil, nil, err
	}
	canonParent, err := filepath.EvalSymlinks(parent)
	if err != nil {
		return nil, nil, err
	}
	parentRoot, _, _, err = openParentRoot(filepath.Join(canonParent, base))
	if err != nil {
		return nil, nil, err
	}
	fail := func(err error) (*os.Root, *os.Root, error) {
		_ = parentRoot.Close()
		return nil, nil, err
	}
	created := false
	fi, err := parentRoot.Lstat(base)
	if errors.Is(err, fs.ErrNotExist) {
		if err := parentRoot.Mkdir(base, 0o700); err != nil {
			if !errors.Is(err, fs.ErrExist) {
				return fail(err)
			}
			// Lost a creation race; validate the winner below.
		} else {
			created = true
		}
		fi, err = parentRoot.Lstat(base)
	}
	if err != nil {
		return fail(err)
	}
	if fi.Mode()&fs.ModeSymlink != 0 || !fi.IsDir() {
		return fail(fmt.Errorf("%w: docstore dir is not a real directory", ErrValidation))
	}
	rootHandle, err = parentRoot.OpenRoot(base)
	if err != nil {
		return fail(err)
	}
	st, err := rootHandle.Stat(".")
	if err != nil || !st.IsDir() || !os.SameFile(fi, st) {
		_ = rootHandle.Close()
		if err != nil {
			return fail(err)
		}
		return fail(fmt.Errorf("%w: docstore dir changed during open", ErrValidation))
	}
	if created {
		d, err := rootHandle.Open(".")
		if err != nil {
			_ = rootHandle.Close()
			return fail(err)
		}
		if st.Mode().Perm() != 0o700 {
			err = d.Chmod(0o700)
		}
		if err == nil {
			err = d.Sync()
		}
		_ = d.Close()
		if err != nil {
			_ = rootHandle.Close()
			return fail(err)
		}
		if err := syncRootDir(parentRoot); err != nil {
			_ = rootHandle.Close()
			return fail(err)
		}
	}
	return rootHandle, parentRoot, nil
}

// tightenRootAfterLock tightens the root to 0700 and fsyncs the root
// and its parent entry, with the store locks held. It closes parentRoot.
func (s *Store) tightenRootAfterLock(parentRoot *os.Root) error {
	defer func() { _ = parentRoot.Close() }()
	d, err := s.fsys.Root.Open(".")
	if err != nil {
		return err
	}
	fi, err := d.Stat()
	if err == nil && fi.Mode().Perm() != 0o700 {
		err = d.Chmod(0o700)
	}
	if err == nil {
		err = d.Sync()
	}
	_ = d.Close()
	if err != nil {
		return err
	}
	return syncRootDir(parentRoot)
}

func syncHostDir(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	return f.Sync()
}

// ensureStateDirForLock creates state/ only if absent (bootstrap: the
// lock lives inside it) and otherwise validates it without touching it
// -- no chmod, no fsync -- so a second Open fails on the flock without
// mutating the live store. Tightening happens after the locks via
// ensureDirRel.
func (s *Store) ensureStateDirForLock() error {
	fi, err := s.fsys.Root.Lstat("state")
	if errors.Is(err, fs.ErrNotExist) {
		if err := s.fsys.Root.Mkdir("state", 0o700); err != nil {
			if !errors.Is(err, fs.ErrExist) {
				return err
			}
			fi, err = s.fsys.Root.Lstat("state")
			if err != nil {
				return err
			}
		} else {
			if err := s.fsys.syncDirOp("mkdir", "."); err != nil {
				return s.fsys.markAmbiguous("mkdir", "state", err)
			}
			return nil
		}
	} else if err != nil {
		return err
	}
	if fi.Mode()&fs.ModeSymlink != 0 || !fi.IsDir() {
		return fmt.Errorf("%w: state is not a real directory", ErrValidation)
	}
	return nil
}

// openLockFiles takes the single-writer exclusion: first the flock on
// the state/ directory descriptor (so a replaced/unlinked .lock cannot
// split-brain a second instance, and a second Open fails before
// touching .lock at all), then state/.lock itself, refusing symlinks,
// non-regular files and hardlinked lock files (an external name for
// the lock inode could hold or observe the exclusion outside the
// store). The lock file is tightened to 0600 only after both flocks
// are held.
func (s *Store) openLockFiles() (lockFile, stateDirFile *os.File, err error) {
	before, err := s.fsys.Root.Lstat("state")
	if err != nil {
		return nil, nil, err
	}
	if before.Mode()&fs.ModeSymlink != 0 || !before.IsDir() {
		return nil, nil, fmt.Errorf("%w: state is not a real directory", ErrValidation)
	}
	stateDirFile, err = s.fsys.Root.Open("state")
	if err != nil {
		return nil, nil, err
	}
	fail := func(err error) (*os.File, *os.File, error) {
		unlock(stateDirFile)
		_ = stateDirFile.Close()
		return nil, nil, err
	}
	st, err := stateDirFile.Stat()
	if err != nil {
		return fail(err)
	}
	if !st.IsDir() || !os.SameFile(before, st) {
		return fail(fmt.Errorf("%w: state changed during open", ErrValidation))
	}
	if err := tryLock(stateDirFile); err != nil {
		_ = stateDirFile.Close()
		if errors.Is(err, ErrLocked) {
			return nil, nil, ErrLocked
		}
		return nil, nil, err
	}
	const rel = "state/.lock"
	var lockBefore fs.FileInfo
	if fi, err := s.fsys.Root.Lstat(rel); err == nil {
		if fi.Mode()&fs.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return fail(fmt.Errorf("%w: state/.lock is not a regular file", ErrValidation))
		}
		if err := checkSingleLink(rel, fi); err != nil {
			return fail(err)
		}
		lockBefore = fi
	} else if !errors.Is(err, fs.ErrNotExist) {
		return fail(err)
	}
	lf, err := s.fsys.Root.OpenFile(rel, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return fail(err)
	}
	lfFail := func(err error) (*os.File, *os.File, error) {
		unlock(lf)
		_ = lf.Close()
		return fail(err)
	}
	lst, err := lf.Stat()
	if err != nil {
		return lfFail(err)
	}
	if !lst.Mode().IsRegular() || (lockBefore != nil && !os.SameFile(lockBefore, lst)) {
		return lfFail(fmt.Errorf("%w: state/.lock changed during open", ErrValidation))
	}
	if err := checkSingleLink(rel, lst); err != nil {
		return lfFail(err)
	}
	if err := tryLock(lf); err != nil {
		_ = lf.Close()
		if errors.Is(err, ErrLocked) {
			return fail(ErrLocked)
		}
		return fail(err)
	}
	if lst.Mode().Perm() != 0o600 {
		if err := lf.Chmod(0o600); err != nil {
			return lfFail(err)
		}
		if err := lf.Sync(); err != nil {
			return lfFail(err)
		}
	}
	// Fsync state/ whether the lock file pre-existed or was just
	// created: a crashed predecessor may have created it without the
	// parent fsync.
	if err := s.fsys.syncDirOp("lock", "state"); err != nil {
		return lfFail(s.fsys.markAmbiguous("lock", rel, err))
	}
	return lf, stateDirFile, nil
}

// isCommittingArtifactLocked reports whether any in-flight export guards
// this artifact hash.
func (s *Store) isCommittingArtifactLocked(hash string) bool {
	return len(s.committingArtifacts[hash]) > 0
}

// committingByOtherLocked reports whether a different job's export guards
// this hash (a job never blocks its own commit).
func (s *Store) committingByOtherLocked(hash, jobID string) bool {
	for owner := range s.committingArtifacts[hash] {
		if owner != jobID {
			return true
		}
	}
	return false
}

func (s *Store) guardCommitLocked(jobID, ph string, hashes []string) {
	s.committingJobs[jobID] = true
	if s.committingPrincipal == nil {
		s.committingPrincipal = map[string]string{}
	}
	s.committingPrincipal[jobID] = ph
	for _, h := range hashes {
		if s.committingArtifacts[h] == nil {
			s.committingArtifacts[h] = map[string]bool{}
		}
		s.committingArtifacts[h][jobID] = true
	}
}

func (s *Store) unguardCommitLocked(jobID string, hashes []string) {
	delete(s.committingJobs, jobID)
	delete(s.committingPrincipal, jobID)
	for _, h := range hashes {
		delete(s.committingArtifacts[h], jobID)
		if len(s.committingArtifacts[h]) == 0 {
			delete(s.committingArtifacts, h)
		}
	}
}

// commitPinnedLocked reports whether hash is pinned by an in-flight
// Complete export for this principal. Pinned grants do not expire
// mid-commit: the export side effect must not be followed by a
// commit failure (or grant reap) solely because a TTL passed while
// the mutex was released for export (commit expiry pin, round 5).
func (s *Store) commitPinnedLocked(ph, hash string) bool {
	for jobID := range s.committingArtifacts[hash] {
		if s.committingPrincipal[jobID] == ph {
			return true
		}
	}
	return false
}

// Close releases the flock and the confined root. It is idempotent.
// Files returned by OpenBlob remain readable after Close (pinned FDs).
// While a Complete export callback is in flight Close refuses with
// ErrInvalidTransition and leaves the store open: closing underneath the
// export would strand the commit between export side effect and commit
// point. Retry Close after Complete returns. (Refusing, not waiting,
// also keeps an export callback that calls Close from deadlocking.)
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	if s.exportsInFlight > 0 || len(s.committingJobs) > 0 {
		return fmt.Errorf("%w: export in flight; retry Close after Complete returns", ErrInvalidTransition)
	}
	s.closed = true
	var err error
	if s.lockFile != nil {
		unlock(s.lockFile)
		err = s.lockFile.Close()
		s.lockFile = nil
	}
	if s.stateDirFile != nil {
		unlock(s.stateDirFile)
		if cerr := s.stateDirFile.Close(); err == nil {
			err = cerr
		}
		s.stateDirFile = nil
	}
	if s.fsys != nil && s.fsys.Root != nil {
		if cerr := s.fsys.Root.Close(); err == nil {
			err = cerr
		}
	}
	return err
}

func (s *Store) checkOpenLocked() error {
	if s.closed {
		return ErrClosed
	}
	if err := s.fsys.poisoned(); err != nil {
		return err
	}
	return nil
}

// Warnings returns startup warnings (plus any backup quarantine-skip
// warnings recorded since Open) for document_capabilities.warnings.
// Warnings never contain host paths or raw error prose from the
// filesystem: only record categories, basenames (hashes/job ids), counts
// and artifact ids.
func (s *Store) Warnings() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := append([]string(nil), s.warnings...)
	if s.warningsSuppressed > 0 {
		out = append(out, fmt.Sprintf("%d additional startup warning(s) suppressed", s.warningsSuppressed))
	}
	return out
}

const maxWarnings = 128

func (s *Store) warnf(format string, args ...any) {
	if len(s.warnings) >= maxWarnings {
		s.warningsSuppressed++
		return
	}
	s.warnings = append(s.warnings, fmt.Sprintf(format, args...))
}

// safeWarningName returns a basename safe to surface in warnings, or a
// redaction marker: unknown-entry names are attacker-controlled and must
// not smuggle host paths, newlines or secrets into capabilities output.
func safeWarningName(base string) string {
	if len(base) == 0 || len(base) > 128 {
		return "<redacted>"
	}
	for _, r := range base {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' ||
			r == '.' || r == '_' || r == '-') {
			return "<redacted>"
		}
	}
	return base
}

// Dir returns the docstore root for internal wiring (worker mounts).
// It must not be surfaced in tool outputs.
func (s *Store) Dir() string { return s.root }

// Usage reports docstore and quota bytes (artifact_manage output fields).
// Used bytes include orphan blobs awaiting GC.
func (s *Store) Usage() (used, quota int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.usedBytes, s.cfg.MaxDocstoreBytes
}

// PrincipalUsage reports summed grant bytes for a principal.
func (s *Store) PrincipalUsage(principal string) (int64, error) {
	ph, err := PrincipalHash(principal)
	if err != nil {
		return 0, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.principalBytes[ph], nil
}

// reconcileQuotaLocked rebuilds quota accounting and in-memory refcounts
// from the records themselves. Called after every mutation instead of
// incremental deltas, so a partial failure can never leave quota or
// refcount diverged from the grant set.
func (s *Store) reconcileQuotaLocked() {
	refcounts := map[string]int64{}
	principal := map[string]int64{}
	for ph, byHash := range s.grants {
		var sum int64
		for hash, g := range byHash {
			refcounts[hash]++
			sum = satAdd(sum, g.Bytes)
		}
		if sum > 0 {
			principal[ph] = sum
		}
	}
	var used int64
	for hash, art := range s.artifacts {
		art.Refcount = refcounts[hash]
		used = satAdd(used, art.Bytes)
	}
	for _, n := range s.orphanBlobs {
		used = satAdd(used, n)
	}
	for _, n := range s.manifestBytes {
		used = satAdd(used, n)
	}
	s.usedBytes = used
	s.principalBytes = principal
}

func satAdd(a, b int64) int64 {
	if b > 0 && a > math.MaxInt64-b {
		return math.MaxInt64
	}
	if b < 0 && a < math.MinInt64-b {
		return math.MinInt64
	}
	return a + b
}

// --- envelope codec ---

type envelope struct {
	SchemaVersion int             `json:"schema_version"`
	RecordType    string          `json:"record_type"`
	Version       uint64          `json:"version"`
	CRC32         string          `json:"crc32"`
	Payload       json.RawMessage `json:"payload"`
}

// Per-kind state record caps, sized generously above the largest legit
// record (job: 256KiB inline result + review/outputs; grant: preview
// binding targets) while bounding startup memory: parallel decode of
// 16MiB records was an OOM vector on a corrupt/hostile tree.
const maxStateRecordBytes = 16 << 20 // outer bound; per-kind caps below are enforced
const maxJobRecordBytes = 4 << 20
const maxGrantRecordBytes = 2 << 20
const maxSmallRecordBytes = 256 << 10 // artifact/tombstone/idempotency
const maxManifestBytes = 8 << 20

// encodeRecord marshals payload, computes the CRC over the canonical
// {schema_version, record_type, version, payload} object exactly as the
// frozen envelope schema specifies, and validates the finished envelope
// with the worker gate before anything touches disk.
func encodeRecord(recordType string, version uint64, payload any) ([]byte, error) {
	payloadRaw, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(payloadRaw))
	dec.UseNumber()
	var generic any
	if err := dec.Decode(&generic); err != nil {
		return nil, err
	}
	crc, err := worker.ComputeStateRecordCRC32(1, recordType, int64(version), generic)
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(envelope{
		SchemaVersion: 1, RecordType: recordType, Version: version,
		CRC32: crc, Payload: payloadRaw,
	})
	if err != nil {
		return nil, err
	}
	if err := worker.ValidateStateRecordEnvelope(raw); err != nil {
		return nil, fmt.Errorf("%w: refusing to persist invalid %s record", ErrValidation, recordType)
	}
	return raw, nil
}

// decodeRecord validates the envelope (strict JSON, CRC, discriminated
// payload schema, version coherence) and decodes the payload into dst.
func decodeRecord(raw []byte, wantType string, dst any) (version uint64, err error) {
	if err := worker.ValidateStateRecordEnvelope(raw); err != nil {
		return 0, err
	}
	// The worker gate above is the strict schema/duplicate-key/CRC
	// authority; the typed decode here only extracts fields, so plain
	// Unmarshal (no Decoder allocation, no second strict pass) is
	// enough and keeps startup validation allocations down.
	var env envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return 0, err
	}
	if env.RecordType != wantType {
		return 0, fmt.Errorf("%w: record_type mismatch", ErrValidation)
	}
	if env.Version < 1 {
		return 0, fmt.Errorf("%w: record version must be >= 1", ErrValidation)
	}
	if err := json.Unmarshal(env.Payload, dst); err != nil {
		return 0, err
	}
	return env.Version, nil
}

func (s *Store) writeRecordRel(rel, recordType string, version uint64, payload any) error {
	raw, err := encodeRecord(recordType, version, payload)
	if err != nil {
		return err
	}
	return s.fsys.writeAtomicRel(rel, raw, 0o600)
}

// --- startup scan & recovery ---

type scannedFile struct {
	rel   string // store-relative, slash-separated
	entry fs.DirEntry
}

// quarantine moves a corrupt/unknown entry to state/corrupt/ (preserved,
// never silently dropped) and records a path-free warning.
func (s *Store) quarantine(rel, category string) {
	base := category + "-" + path.Base(rel)
	dst := "state/corrupt/" + base
	for i := 1; ; i++ {
		if _, err := s.fsys.Root.Lstat(dst); errors.Is(err, fs.ErrNotExist) {
			break
		}
		dst = fmt.Sprintf("state/corrupt/%s.%d", base, i)
	}
	if err := s.fsys.renameRel(rel, dst); err != nil {
		s.warnf("could not quarantine corrupt %s record %s", category, safeWarningName(path.Base(rel)))
		return
	}
	// Tighten a quarantined regular file to 0600; symlinks/dirs keep
	// their type but live under 0700 state/corrupt.
	if fi, err := s.fsys.Root.Lstat(dst); err == nil && fi.Mode().IsRegular() && fi.Mode().Perm() != 0o600 {
		if f, _, err := s.fsys.openRegularRel(dst, 0o600); err == nil {
			_ = f.Close()
		}
	}
	s.warnf("quarantined corrupt %s record %s", category, safeWarningName(path.Base(rel)))
}

// countStartupEntries charges n enumerated startup entries against
// MaxStartupRecords as they are enumerated (batched directory listings),
// so a hostile tree aborts Open during enumeration instead of being
// materialized first and counted afterwards. Every entry a startup
// listing returns counts -- records, manifests, blobs, prefix/principal
// dirs, unknown/top-level and transient entries alike -- which bounds
// retained listing/record slices by the cap plus one batch per worker.
func (s *Store) startupCapExceeded() bool {
	s.startupCountMu.Lock()
	defer s.startupCountMu.Unlock()
	return s.startupRecords > s.cfg.MaxStartupRecords
}

func (s *Store) countStartupEntries(n int) error {
	s.startupCountMu.Lock()
	defer s.startupCountMu.Unlock()
	s.startupRecords += n
	if s.startupRecords > s.cfg.MaxStartupRecords {
		return fmt.Errorf("%w: startup record count exceeds cap %d", ErrValidation, s.cfg.MaxStartupRecords)
	}
	return nil
}

// removeAllStartupCounted removes a transient tree at startup after
// enumerating it with every entry charged against MaxStartupRecords,
// so a hostile scratch/.tmp tree (millions of nested files under one
// top-level entry) aborts Open during enumeration instead of being
// traversed unbounded by RemoveAll. Enumeration is iterative (no
// recursion depth limit) and symlinks are never followed. On a cap
// error the tree is left in place and Open fails.
func (s *Store) removeAllStartupCounted(rel string) error {
	stack := []string{rel}
	for len(stack) > 0 {
		cur := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		fi, err := s.fsys.Root.Lstat(cur)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			return err
		}
		if fi.Mode()&fs.ModeSymlink != 0 || !fi.IsDir() {
			continue
		}
		entries, err := s.fsys.listDirRelCounted(cur, false, s.countStartupEntries)
		if err != nil {
			return err
		}
		for _, e := range entries {
			stack = append(stack, cur+"/"+e.Name())
		}
	}
	return s.fsys.removeAllRel(rel)
}

// listStateRecords enumerates one record kind with strict layout checks:
// jobs are flat, artifacts live under 2-hex prefix dirs, grants /
// tombstones / idempotency under principal-hash dirs. Anything else
// (symlinks, directories in file position, unknown names, misplaced
// files) is quarantined; orphan .tmp files are swept.
func (s *Store) listStateRecords(kind string) ([]scannedFile, error) {
	var base string
	var subdirOK func(string) bool
	var fileOK func(sub, name string) bool
	switch kind {
	case "job":
		base = "state/jobs"
		fileOK = func(_, name string) bool {
			return strings.HasSuffix(name, ".json") && reJobID.MatchString(strings.TrimSuffix(name, ".json"))
		}
	case "artifact":
		base = "state/artifacts"
		subdirOK = func(n string) bool { return isHex2(n) }
		fileOK = func(sub, name string) bool {
			h := strings.TrimSuffix(name, ".json")
			return strings.HasSuffix(name, ".json") && isHex64(h) && h[:2] == sub
		}
	case "artifact_grant", "artifact_tombstone":
		if kind == "artifact_grant" {
			base = "state/grants"
		} else {
			base = "state/tombstones"
		}
		subdirOK = func(n string) bool { return isHex64(n) }
		fileOK = func(_, name string) bool {
			h := strings.TrimSuffix(name, ".json")
			return strings.HasSuffix(name, ".json") && isHex64(h)
		}
	case "idempotency":
		base = "state/idempotency"
		subdirOK = func(n string) bool { return isHex64(n) }
		fileOK = func(_, name string) bool {
			h := strings.TrimSuffix(name, ".json")
			return strings.HasSuffix(name, ".json") && isHex64(h)
		}
	default:
		return nil, fmt.Errorf("%w: unknown record kind", ErrValidation)
	}
	var out []scannedFile
	sweepEntry := func(rel string, e fs.DirEntry) (keep bool) {
		if strings.HasPrefix(e.Name(), ".tmp-") {
			_ = s.removeAllStartupCounted(rel)
			return false
		}
		return true
	}
	entries, err := s.fsys.listDirRelCounted(base, true, s.countStartupEntries)
	if err != nil {
		return nil, err
	}
	type subdir struct{ rel, name string }
	var subdirs []subdir
	for _, e := range entries {
		rel := base + "/" + e.Name()
		if !sweepEntry(rel, e) {
			continue
		}
		if subdirOK == nil {
			if e.Type()&fs.ModeSymlink != 0 || e.IsDir() || !e.Type().IsRegular() || !fileOK("", e.Name()) {
				s.quarantine(rel, kind)
				continue
			}
			out = append(out, scannedFile{rel: rel})
			continue
		}
		if e.Type()&fs.ModeSymlink != 0 || !e.IsDir() || !subdirOK(e.Name()) {
			s.quarantine(rel, kind)
			continue
		}
		subdirs = append(subdirs, subdir{rel: rel, name: e.Name()})
	}
	// Prefix/principal subdirectories are listed in parallel (256 of them
	// at 10k artifacts); merging stays in sorted order for determinism.
	subFiles := make([]scannedFile, len(subdirs))
	for i, sd := range subdirs {
		subFiles[i] = scannedFile{rel: sd.rel}
	}
	listings, errs := parallelScan(subFiles, 1<<20, func(f scannedFile) ([]fs.DirEntry, error) {
		return s.fsys.listDirRelCounted(f.rel, false, s.countStartupEntries)
	})
	for i, sd := range subdirs {
		if errs[i] != nil {
			return nil, errs[i]
		}
		// Tighten the subdir itself to 0700 and fsync its parent once
		// (pre-existing layout durability).
		if err := s.fsys.ensureDirRel(sd.rel); err != nil {
			return nil, err
		}
		kept := 0
		for _, se := range listings[i] {
			srel := sd.rel + "/" + se.Name()
			if !sweepEntry(srel, se) {
				continue
			}
			kept++
			if se.Type()&fs.ModeSymlink != 0 || se.IsDir() || !se.Type().IsRegular() || !fileOK(sd.name, se.Name()) {
				s.quarantine(srel, kind)
				continue
			}
			out = append(out, scannedFile{rel: srel})
		}
		if kept == 0 {
			// Prune empty prefix/principal dirs so they do not
			// accumulate across deletes/reaps.
			_ = s.fsys.removeRel(sd.rel)
			s.fsys.forgetEnsured(sd.rel)
		}
	}
	if s.startupCapExceeded() {
		return nil, fmt.Errorf("%w: startup record count exceeds cap %d", ErrValidation, s.cfg.MaxStartupRecords)
	}
	// out is already sorted: base entries, subdirs and per-subdir
	// listings are all filename-sorted.
	return out, nil
}

// quarantineUnknownTopLevel moves entries that do not belong in state/ or
// artifacts/ aside. Root-level entries outside the store layout (cache/,
// models/ from the deployment) are left alone.
func (s *Store) quarantineUnknownTopLevel() error {
	// Tighten modes inside state/corrupt itself; quarantined trees
	// (including temp-named entries) keep their shape under the 0700
	// corrupt dir -- quarantine is preserved, never swept.
	if entries, err := s.fsys.listDirRelCounted("state/corrupt", true, s.countStartupEntries); err == nil {
		for _, e := range entries {
			rel := "state/corrupt/" + e.Name()
			if e.IsDir() && e.Type()&fs.ModeSymlink == 0 {
				_ = s.fsys.ensureDirRel(rel)
			} else if e.Type().IsRegular() {
				if f, _, err := s.fsys.openRegularRel(rel, 0o600); err == nil {
					_ = f.Close()
				}
			}
		}
	} else if s.startupCapExceeded() {
		return err
	}
	for _, spec := range []struct {
		dir     string
		allowed map[string]bool
	}{
		{"state", map[string]bool{".lock": true, "jobs": true, "artifacts": true, "grants": true, "tombstones": true, "idempotency": true, "corrupt": true}},
		{"artifacts", map[string]bool{"sha256": true, "manifests": true}},
	} {
		entries, err := s.fsys.listDirRelCounted(spec.dir, true, s.countStartupEntries)
		if err != nil {
			if s.startupCapExceeded() {
				return err
			}
			s.warnf("could not scan %s directory at startup", spec.dir)
			continue
		}
		for _, e := range entries {
			rel := spec.dir + "/" + e.Name()
			if strings.HasPrefix(e.Name(), ".tmp-") {
				_ = s.removeAllStartupCounted(rel)
				continue
			}
			if !spec.allowed[e.Name()] {
				s.quarantine(rel, "unknown")
			}
		}
	}
	return nil
}

// blobInventory scans artifacts/sha256 with strict layout checks and
// returns valid blobs by hash. Invalid entries (symlinks, non-regular,
// wrong prefix, unknown names) are quarantined. Stats run in parallel so
// the 10k-artifact startup budget holds.
func (s *Store) blobInventory(startup bool) (map[string]int64, error) {
	// At startup every enumerated entry is charged against
	// MaxStartupRecords during enumeration; a runtime reap inventory
	// is bounded by the store's own quota/layout instead.
	var count func(int) error
	if startup {
		count = s.countStartupEntries
	}
	blobs := map[string]int64{}
	prefixes, err := s.fsys.listDirRelCounted("artifacts/sha256", true, count)
	if err != nil {
		return nil, err
	}
	type candidate struct {
		rel, hash string
		entry     fs.DirEntry
	}
	var cands []candidate
	type prefixDir struct{ rel, name string }
	var dirs []prefixDir
	for _, p := range prefixes {
		rel := "artifacts/sha256/" + p.Name()
		if strings.HasPrefix(p.Name(), ".tmp-") {
			_ = s.removeAllStartupCounted(rel)
			continue
		}
		if p.Type()&fs.ModeSymlink != 0 || !p.IsDir() || !isHex2(p.Name()) {
			s.quarantine(rel, "blob")
			continue
		}
		dirs = append(dirs, prefixDir{rel: rel, name: p.Name()})
	}
	dirFiles := make([]scannedFile, len(dirs))
	for i, d := range dirs {
		dirFiles[i] = scannedFile{rel: d.rel}
	}
	listings, lerrs := parallelScan(dirFiles, 1<<20, func(f scannedFile) ([]fs.DirEntry, error) {
		return s.fsys.listDirRelCounted(f.rel, false, count)
	})
	for i, d := range dirs {
		if lerrs[i] != nil {
			return nil, lerrs[i]
		}
		if err := s.fsys.ensureDirRel(d.rel); err != nil {
			return nil, err
		}
		kept := 0
		for _, e := range listings[i] {
			erel := d.rel + "/" + e.Name()
			if strings.HasPrefix(e.Name(), ".tmp-") {
				_ = s.removeAllStartupCounted(erel)
				continue
			}
			kept++
			if e.Type()&fs.ModeSymlink != 0 || e.IsDir() || !e.Type().IsRegular() ||
				!isHex64(e.Name()) || e.Name()[:2] != d.name {
				s.quarantine(erel, "blob")
				continue
			}
			cands = append(cands, candidate{rel: erel, hash: e.Name(), entry: e})
		}
		if kept == 0 {
			_ = s.fsys.removeRel(d.rel)
			s.fsys.forgetEnsured(d.rel)
		}
	}
	files := make([]scannedFile, len(cands))
	for i, c := range cands {
		files[i] = scannedFile{rel: c.rel, entry: c.entry}
	}
	sizes, errs := parallelScan(files, 64<<10, func(f scannedFile) (int64, error) {
		// DirEntry.Info is Lstat-semantics; re-check type from it.
		fi, err := f.entry.Info()
		if err != nil {
			return 0, err
		}
		if fi.Mode()&fs.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return 0, fmt.Errorf("%w: blob is not a regular file", ErrValidation)
		}
		if err := checkSingleLink(f.rel, fi); err != nil {
			return 0, err
		}
		if fi.Mode().Perm() != 0o400 {
			file, _, err := s.fsys.openRegularRel(f.rel, 0o400)
			if err != nil {
				return 0, err
			}
			_ = file.Close()
		}
		if s.cfg.VerifyBlobsOnStartup {
			sum, err := s.hashBlobRel(f.rel, fi.Size())
			if err != nil {
				return 0, err
			}
			if sum != path.Base(f.rel) {
				return 0, fmt.Errorf("%w: blob content does not match its hash", ErrValidation)
			}
		}
		return fi.Size(), nil
	})
	for i, c := range cands {
		if errs[i] != nil {
			s.quarantine(c.rel, "blob")
			continue
		}
		blobs[c.hash] = sizes[i]
	}
	if startup && s.startupCapExceeded() {
		return nil, fmt.Errorf("%w: startup record count exceeds cap %d", ErrValidation, s.cfg.MaxStartupRecords)
	}
	return blobs, nil
}

// hashBlobRel streams a blob through SHA-256 over a pinned, confined,
// single-link FD, capped at size+1 bytes.
func (s *Store) hashBlobRel(rel string, size int64) (string, error) {
	sum, _, err := s.hashBlobRelIdentity(rel, size)
	return sum, err
}

// hashBlobRelIdentity is hashBlobRel plus the verified file's
// identity. Callers that verify off-mutex must re-check identity
// under s.mu before trusting the verification: otherwise a blob
// swapped (deleted and recreated, or replaced) between the
// off-mutex hash and the locked grant/promote would be granted
// under a hash its current bytes do not have (mutex hash swap,
// round 5).
func (s *Store) hashBlobRelIdentity(rel string, size int64) (string, fs.FileInfo, error) {
	file, st, err := s.fsys.openRegularRel(rel, 0o400)
	if err != nil {
		return "", nil, err
	}
	defer func() { _ = file.Close() }()
	if st.Size() != size {
		return "", nil, fmt.Errorf("%w: blob size changed during hash", ErrValidation)
	}
	hasher := sha256.New()
	copied, err := io.Copy(hasher, io.LimitReader(file, size+1))
	if err != nil {
		return "", nil, err
	}
	if copied != size {
		return "", nil, fmt.Errorf("%w: blob size changed during hash", ErrValidation)
	}
	// Re-stat the pinned FD: identity must describe the bytes hashed.
	st2, err := file.Stat()
	if err != nil {
		return "", nil, err
	}
	if !sameBlobIdentity(st, st2) || st2.Size() != size {
		return "", nil, fmt.Errorf("%w: blob changed during hash", ErrValidation)
	}
	return hex.EncodeToString(hasher.Sum(nil)), st2, nil
}

// sameBlobIdentity compares the full file identity: device/inode,
// size, mtime, mode, link count and ctime. Mode/nlink/ctime matter
// because an in-place same-size rewrite can restore mtime but
// cannot restore ctime, and a hardlink or chmod between verify and
// grant changes what the path names (blob ctime/nlink/mode,
// round 6).
func sameBlobIdentity(a, b fs.FileInfo) bool {
	if a == nil || b == nil || !os.SameFile(a, b) {
		return false
	}
	if a.Size() != b.Size() || !a.ModTime().Equal(b.ModTime()) ||
		a.Mode() != b.Mode() {
		return false
	}
	if na, okA := linkCount(a); okA {
		nb, okB := linkCount(b)
		if !okB || na != nb {
			return false
		}
	}
	if sa, na, okA := fileCtime(a); okA {
		sb, nb, okB := fileCtime(b)
		if !okB || sa != sb || na != nb {
			return false
		}
	}
	return true
}

// blobIdentityMatchesLocked reports whether rel still names the
// exact file identity verified earlier (same device/inode, size and
// mtime). Caller holds s.mu, so no store operation can swap the
// blob between this check and the grant/promote that relies on it.
func (s *Store) blobIdentityMatchesLocked(rel string, want fs.FileInfo) bool {
	if want == nil {
		return false
	}
	fi, err := s.fsys.Root.Lstat(rel)
	if err != nil || !fi.Mode().IsRegular() {
		return false
	}
	return sameBlobIdentity(fi, want)
}

func (s *Store) scanAndRecover() error {
	now := s.now()
	if err := s.quarantineUnknownTopLevel(); err != nil {
		return err
	}

	// Jobs.
	files, err := s.listStateRecords("job")
	if err != nil {
		return err
	}
	jobRecs, jobErrs := parallelScan(files, maxJobRecordBytes, func(f scannedFile) (*Job, error) {
		raw, _, err := s.fsys.readFileRelFast(f.rel, maxJobRecordBytes, 0o600)
		if err != nil {
			return nil, err
		}
		var job Job
		ver, err := decodeRecord(raw, "job", &job)
		if err != nil {
			return nil, err
		}
		if job.Version != ver || jobRel(job.JobID) != f.rel ||
			!isHex64(job.PrincipalHash) || !asyncTools[job.Tool] ||
			(job.Tool == "document_pipeline") != (job.Recipe != "") ||
			!validTSOrder(job.CreatedAt, job.StartedAt, job.CompletedAt) ||
			!validTSOrder(job.CreatedAt, job.UpdatedAt) ||
			(job.Recipe != "" && !reRecipe.MatchString(job.Recipe)) {
			return nil, fmt.Errorf("%w: job record identity mismatch", ErrValidation)
		}
		return &job, nil
	})
	for i, f := range files {
		if jobErrs[i] != nil {
			s.quarantine(f.rel, "job")
			continue
		}
		s.jobs[jobRecs[i].JobID] = jobRecs[i]
	}

	// Artifacts.
	files, err = s.listStateRecords("artifact")
	if err != nil {
		return err
	}
	artRecs, artErrs := parallelScan(files, maxSmallRecordBytes, func(f scannedFile) (*Artifact, error) {
		raw, _, err := s.fsys.readFileRelFast(f.rel, maxSmallRecordBytes, 0o600)
		if err != nil {
			return nil, err
		}
		var art Artifact
		ver, err := decodeRecord(raw, "artifact", &art)
		if err != nil {
			return nil, err
		}
		hash, err := hashOfArtifactID(art.ArtifactID)
		if err != nil || artifactStateRel(hash) != f.rel || art.Bytes < 0 ||
			art.Bytes > s.cfg.MaxBlobBytes || art.Refcount < 0 ||
			!validTSOrder(art.CreatedAt) || art.CreatedAt == "" ||
			validateMediaType(art.MediaType) != nil ||
			validateDims(art.PageCount, art.WidthPx, art.HeightPx) != nil {
			return nil, fmt.Errorf("%w: artifact record identity mismatch", ErrValidation)
		}
		art.EnvelopeVersion = ver
		return &art, nil
	})
	for i, f := range files {
		if artErrs[i] != nil {
			s.quarantine(f.rel, "artifact")
			continue
		}
		hash, _ := hashOfArtifactID(artRecs[i].ArtifactID)
		rc := artRecs[i].Refcount
		artRecs[i].persistedRefcount = &rc
		s.artifacts[hash] = artRecs[i]
	}

	// Grants.
	files, err = s.listStateRecords("artifact_grant")
	if err != nil {
		return err
	}
	grantRecs, grantErrs := parallelScan(files, maxGrantRecordBytes, func(f scannedFile) (*Grant, error) {
		raw, _, err := s.fsys.readFileRelFast(f.rel, maxGrantRecordBytes, 0o600)
		if err != nil {
			return nil, err
		}
		var g Grant
		ver, err := decodeRecord(raw, "artifact_grant", &g)
		if err != nil {
			return nil, err
		}
		hash, err := hashOfArtifactID(g.ArtifactID)
		if err != nil || grantRel(g.PrincipalHash, hash) != f.rel ||
			!isHex64(g.PrincipalHash) ||
			g.Bytes > s.cfg.MaxBlobBytes || g.CreatedAt == "" ||
			!validTSOrder(g.CreatedAt, g.ExpiresAt) ||
			validateGrantSemantics(&g) != nil {
			return nil, fmt.Errorf("%w: grant record identity mismatch", ErrValidation)
		}
		g.EnvelopeVersion = ver
		return &g, nil
	})
	for i, f := range files {
		if grantErrs[i] != nil {
			s.quarantine(f.rel, "artifact_grant")
			continue
		}
		g := grantRecs[i]
		hash, _ := hashOfArtifactID(g.ArtifactID)
		if s.grants[g.PrincipalHash] == nil {
			s.grants[g.PrincipalHash] = map[string]*Grant{}
		}
		s.grants[g.PrincipalHash][hash] = g
	}

	// Tombstones.
	files, err = s.listStateRecords("artifact_tombstone")
	if err != nil {
		return err
	}
	tbRecs, tbErrs := parallelScan(files, maxSmallRecordBytes, func(f scannedFile) (*Tombstone, error) {
		raw, _, err := s.fsys.readFileRelFast(f.rel, maxSmallRecordBytes, 0o600)
		if err != nil {
			return nil, err
		}
		var tb Tombstone
		ver, err := decodeRecord(raw, "artifact_tombstone", &tb)
		if err != nil {
			return nil, err
		}
		hash, err := hashOfArtifactID(tb.ArtifactID)
		if err != nil || tombstoneRel(tb.PrincipalHash, hash) != f.rel ||
			!isHex64(tb.PrincipalHash) || !validTombstoneReason(tb.Reason) ||
			tb.DeletedAt == "" || !validTSOrder(tb.DeletedAt) {
			return nil, fmt.Errorf("%w: tombstone record identity mismatch", ErrValidation)
		}
		tb.EnvelopeVersion = ver
		return &tb, nil
	})
	for i, f := range files {
		if tbErrs[i] != nil {
			s.quarantine(f.rel, "artifact_tombstone")
			continue
		}
		tb := tbRecs[i]
		hash, _ := hashOfArtifactID(tb.ArtifactID)
		if s.tombstones[tb.PrincipalHash] == nil {
			s.tombstones[tb.PrincipalHash] = map[string]*Tombstone{}
		}
		s.tombstones[tb.PrincipalHash][hash] = tb
	}

	// Idempotency pointers: prune dangling, expired, and cross-record
	// mismatches (principal/tool/key/hash must match the job record).
	files, err = s.listStateRecords("idempotency")
	if err != nil {
		return err
	}
	idemRecs, idemErrs := parallelScan(files, maxSmallRecordBytes, func(f scannedFile) (*IdempotencyRecord, error) {
		raw, _, err := s.fsys.readFileRelFast(f.rel, maxSmallRecordBytes, 0o600)
		if err != nil {
			return nil, err
		}
		var rec IdempotencyRecord
		ver, err := decodeRecord(raw, "idempotency", &rec)
		if err != nil {
			return nil, err
		}
		if idempotencyRel(rec.PrincipalHash, rec.Tool, rec.IdempotencyKey) != f.rel ||
			!isHex64(rec.PrincipalHash) || !asyncTools[rec.Tool] ||
			!isHex64(rec.CanonicalArgsHash) || !reJobID.MatchString(rec.JobID) ||
			rec.CreatedAt == "" || rec.ExpiresAt == "" ||
			!validTSOrder(rec.CreatedAt, rec.ExpiresAt) {
			return nil, fmt.Errorf("%w: idempotency record identity mismatch", ErrValidation)
		}
		rec.EnvelopeVersion = ver
		return &rec, nil
	})
	for i, f := range files {
		if idemErrs[i] != nil {
			s.quarantine(f.rel, "idempotency")
			continue
		}
		rec := idemRecs[i]
		exp, perr := time.Parse(time.RFC3339Nano, rec.ExpiresAt)
		job, jobOK := s.jobs[rec.JobID]
		switch {
		case perr != nil || !exp.After(now):
			_ = s.fsys.removeRel(f.rel)
		case !jobOK:
			_ = s.fsys.removeRel(f.rel)
			s.warnf("pruned dangling idempotency pointer for missing job %s", rec.JobID)
		case job.PrincipalHash != rec.PrincipalHash || job.Tool != rec.Tool ||
			job.IdempotencyKey != rec.IdempotencyKey || job.CanonicalArgsHash != rec.CanonicalArgsHash:
			_ = s.fsys.removeRel(f.rel)
			s.warnf("pruned idempotency pointer mismatched with job %s", rec.JobID)
		default:
			s.idempotency[idemKey(rec.PrincipalHash, rec.Tool, rec.IdempotencyKey)] = rec
		}
	}

	// Blob inventory + manifest validation.
	blobs, err := s.blobInventory(true)
	if err != nil {
		return err
	}
	if err := s.scanManifests(); err != nil {
		return err
	}

	// Artifact/blob size coherence, including artifacts with no grants
	// (grant integrity below only sees granted artifacts). On a size
	// mismatch, hash the blob to arbitrate: content matching its
	// address means the artifact record is corrupt (quarantine it,
	// blob becomes an orphan); otherwise the blob is corrupt
	// (quarantine it, grants drop as missing-blob below).
	for hash, art := range s.artifacts {
		blobSize, ok := blobs[hash]
		if !ok {
			s.warnf("artifact %s has no blob", art.ArtifactID)
			continue
		}
		if blobSize == art.Bytes {
			continue
		}
		sum, herr := s.hashBlobRel(blobRel(hash), blobSize)
		if herr == nil && sum == hash {
			s.quarantine(artifactStateRel(hash), "artifact")
			delete(s.artifacts, hash)
		} else {
			s.quarantine(blobRel(hash), "blob")
			delete(blobs, hash)
		}
	}
	for hash, size := range blobs {
		if size > s.cfg.MaxBlobBytes {
			s.warnf("blob %s exceeds size cap (%d bytes) awaiting GC", "sha256:"+hash, size)
		}
	}

	// Cross-record grant integrity: a grant whose artifact record or blob
	// is missing, or whose byte size disagrees with either, grants
	// nothing readable; drop it rather than resurrecting a dangling ACL.
	for ph, byHash := range s.grants {
		for hash, g := range byHash {
			art, ok := s.artifacts[hash]
			blobSize, blobOK := blobs[hash]
			reason := ""
			switch {
			case !ok:
				reason = "no artifact record"
			case !blobOK:
				reason = "missing blob"
			case art.Bytes != g.Bytes || blobSize != g.Bytes:
				reason = "byte size mismatch"
			default:
				if g.SourceJobID != "" {
					if job, exists := s.jobs[g.SourceJobID]; exists && job.PrincipalHash != ph {
						reason = "source job principal mismatch"
					}
				}
			}
			if reason != "" {
				s.warnf("dropped grant for %s (%s)", g.ArtifactID, reason)
				_ = s.fsys.removeRel(grantRel(ph, hash))
				delete(byHash, hash)
			}
		}
		if len(byHash) == 0 {
			delete(s.grants, ph)
		}
	}
	// Tombstone + grant coexistence is the delete-crash state; the grant
	// governs access and a repeated delete completes the job.
	coexist := 0
	for ph, byHash := range s.tombstones {
		for hash := range byHash {
			if _, ok := s.grants[ph][hash]; ok {
				coexist++
			}
		}
	}
	if coexist > 0 {
		s.warnf("%d grant(s) coexist with a tombstone (interrupted delete)", coexist)
	}

	// Orphan blobs (no artifact record) count toward quota until GC.
	for hash, size := range blobs {
		if _, ok := s.artifacts[hash]; !ok {
			s.orphanBlobs[hash] = size
		}
	}
	if len(s.orphanBlobs) > 0 {
		var n int64
		for _, size := range s.orphanBlobs {
			n = satAdd(n, size)
		}
		s.warnf("%d orphan blob(s) with no artifact record (%d bytes) awaiting GC", len(s.orphanBlobs), n)
	}

	// Rebuild refcounts from grants; persist corrections clone-write-swap.
	grantCounts := map[string]int64{}
	for _, byHash := range s.grants {
		for hash := range byHash {
			grantCounts[hash]++
		}
	}
	for hash, art := range s.artifacts {
		if art.Refcount != grantCounts[hash] {
			next := art.clone()
			next.Refcount = grantCounts[hash]
			next.EnvelopeVersion = art.EnvelopeVersion + 1
			if err := s.writeRecordRel(artifactStateRel(hash), "artifact", next.EnvelopeVersion, next); err != nil {
				s.warnf("could not persist refcount correction for %s at startup", art.ArtifactID)
				art.Refcount = grantCounts[hash]
			} else {
				rc := next.Refcount
				next.persistedRefcount = &rc
				s.artifacts[hash] = next
			}
		}
	}
	// Reap grants that expired while the store was closed; expired
	// sensitive artifacts must not survive a restart.
	var expired []struct{ ph, hash, id string }
	for ph, byHash := range s.grants {
		for hash, g := range byHash {
			if s.grantExpired(g, now) {
				expired = append(expired, struct{ ph, hash, id string }{ph, hash, g.ArtifactID})
			}
		}
	}
	sort.Slice(expired, func(i, j int) bool { return expired[i].id < expired[j].id })
	for _, t := range expired {
		if _, err := s.deleteGrantLocked(t.ph, t.hash, t.id, ReasonTTLReap); err != nil {
			s.warnf("could not reap expired grant for %s at startup", t.id)
		}
	}
	if len(expired) > 0 {
		s.warnf("reaped %d expired grant(s) at startup", len(expired))
	}
	s.reconcileQuotaLocked()
	if s.usedBytes > s.cfg.MaxDocstoreBytes {
		s.warnf("docstore over quota at startup (%d of %d bytes); new work refused until GC/delete", s.usedBytes, s.cfg.MaxDocstoreBytes)
	}
	overPrincipals := 0
	for _, n := range s.principalBytes {
		if n > s.cfg.MaxPrincipalBytes {
			overPrincipals++
		}
	}
	if overPrincipals > 0 {
		s.warnf("%d principal(s) over quota at startup", overPrincipals)
	}

	// Recover non-terminal jobs: the worker that owned them is gone.
	for _, job := range s.sortedJobs() {
		if job.State == StateQueued || job.State == StateWorking {
			if err := s.failJobLocked(job, &worker.StructuredError{
				ErrorCode: "worker_restarted",
				Error:     "job was in flight when the server restarted",
				Hint:      "retryable: resubmit the job",
			}, false); err != nil {
				if s.jobs[job.JobID] == nil || s.jobs[job.JobID].State != StateFailed {
					return err
				}
				s.warnf("scratch wipe failed recovering job %s", job.JobID)
			}
			s.warnf("recovered in-flight job %s as failed(worker_restarted)", job.JobID)
		}
	}

	// Sweep worker scratch (terminal, recovered, and unknown jobs alike)
	// and abandoned ingest temps.
	if err := s.sweepTransient(); err != nil {
		return err
	}
	return nil
}

func (s *Store) sweepTransient() error {
	removed := 0
	if entries, err := s.fsys.listDirRelCounted("jobs", true, s.countStartupEntries); err == nil {
		for _, e := range entries {
			if err := s.removeAllStartupCounted("jobs/" + e.Name()); err == nil {
				removed++
			}
		}
	} else if s.startupCapExceeded() {
		return err
	}
	if entries, err := s.fsys.listDirRelCounted("ingest-tmp", true, s.countStartupEntries); err == nil {
		for _, e := range entries {
			if err := s.removeAllStartupCounted("ingest-tmp/" + e.Name()); err == nil {
				removed++
			}
		}
	} else if s.startupCapExceeded() {
		return err
	}
	if s.startupCapExceeded() {
		return fmt.Errorf("%w: startup record count exceeds cap %d", ErrValidation, s.cfg.MaxStartupRecords)
	}
	if removed > 0 {
		s.warnf("swept %d transient scratch/ingest entr(ies) at startup", removed)
	}
	return nil
}

func idemKey(ph, tool, key string) string { return ph + "\x00" + tool + "\x00" + key }

func (s *Store) sortedJobs() []*Job {
	out := make([]*Job, 0, len(s.jobs))
	for _, j := range s.jobs {
		out = append(out, j)
	}
	sort.Slice(out, func(i, k int) bool { return out[i].JobID < out[k].JobID })
	return out
}

func validateLabel(s string) error {
	if s == "" {
		return nil
	}
	if s == "." || s == ".." || strings.ContainsAny(s, "/\\\x00\r\n") || utf8.RuneCountInString(s) > 256 {
		return fmt.Errorf("%w: invalid label", ErrValidation)
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("%w: invalid label", ErrValidation)
		}
	}
	return nil
}

var reMediaType = regexp.MustCompile(`^[A-Za-z0-9!#$&^_.+-]+/[A-Za-z0-9!#$&^_.+-]+(; ?[A-Za-z0-9!#$&^_.+-]+=[A-Za-z0-9!#$&^_.+-]+)*$`)

var commonMediaTypes = map[string]bool{
	"application/pdf": true, "application/octet-stream": true,
	"application/json": true, "text/plain": true, "text/html": true,
	"image/png": true, "image/jpeg": true, "image/webp": true,
	"image/tiff": true, "image/gif": true,
}

func validateMediaType(s string) error {
	if commonMediaTypes[s] {
		return nil
	}
	if n := utf8.RuneCountInString(s); n < 3 || n > 128 || !reMediaType.MatchString(s) {
		return fmt.Errorf("%w: invalid media_type", ErrValidation)
	}
	return nil
}

func validateDims(pageCount, widthPx, heightPx *int64) error {
	for _, p := range []*int64{pageCount, widthPx, heightPx} {
		if p != nil && (*p < 1 || *p > 1000000) {
			return fmt.Errorf("%w: dimension out of range", ErrValidation)
		}
	}
	return nil
}

var reStage = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)

func validateStage(s string) error {
	if !reStage.MatchString(s) {
		return fmt.Errorf("%w: invalid stage", ErrValidation)
	}
	return nil
}

func validateExecutedOn(e *ExecutedOn) error {
	if e == nil {
		return nil
	}
	switch e.DeploymentProfile {
	case "vm-doc", "pi-doc", "off":
	default:
		return fmt.Errorf("%w: invalid executed_on.deployment_profile", ErrValidation)
	}
	if e.Arch != "amd64" && e.Arch != "arm64" {
		return fmt.Errorf("%w: invalid executed_on.arch", ErrValidation)
	}
	return nil
}

var reHostPath = regexp.MustCompile(`(?i)(^|[\s"'(\[{<,;:=])(/(home|users|tmp|var|etc|mnt|media|opt|root|private|volumes|usr|proc|sys|dev|data|srv|run|boot|bin|sbin|lib|lib64|snap|nix|workspace|applications|library|system)(/|\s|$|["')\]}<,;:])|file://|~/|~[a-z0-9._-]+/|\.\./|[a-z]:[\\/]|\\\\[a-z0-9._-]+[\\/])`)

// hostPathLike reports whether free text looks like it embeds a host
// filesystem path (or this store's root), which must never be persisted
// in job records, manifests, warnings or structured errors. Web URLs
// are stripped first: https://host/home/page is a URL, not a host
// path (https false-positive minor).
func (s *Store) hostPathLike(text string) bool {
	if s != nil && s.root != "" && strings.Contains(text, s.root) {
		return true
	}
	return reHostPath.MatchString(reWebURL.ReplaceAllString(text, ""))
}

var reWebURL = regexp.MustCompile(`(?i)\bhttps?://[a-z0-9][a-z0-9.-]*(?::[0-9]{1,5})?(?:/[^\s"'<>]*)?`)

func validateGrantSemantics(g *Grant) error {
	if !validRetentions[g.Retention] || g.Bytes < 0 || validateMediaType(g.MediaType) != nil ||
		validateLabel(g.Label) != nil {
		return fmt.Errorf("%w: grant fields invalid", ErrValidation)
	}
	if g.Pinned && g.Retention != RetentionDerivative {
		return fmt.Errorf("%w: only derivative grants may be pinned", ErrValidation)
	}
	if g.Retention == RetentionOrigin && g.ExpiresAt != "" {
		return fmt.Errorf("%w: origin grant must not expire", ErrValidation)
	}
	if g.Pinned && g.ExpiresAt != "" {
		return fmt.Errorf("%w: pinned grant must not expire", ErrValidation)
	}
	if g.ExpiresAt != "" {
		if _, err := time.Parse(time.RFC3339Nano, g.ExpiresAt); err != nil {
			return fmt.Errorf("%w: grant expires_at invalid", ErrValidation)
		}
	}
	seen := map[string]bool{}
	if len(g.LineageParents) > 256 {
		return fmt.Errorf("%w: lineage exceeds 256", ErrValidation)
	}
	for _, p := range g.LineageParents {
		if func() bool { _, err := hashOfArtifactID(p); return err != nil }() || p == g.ArtifactID || seen[p] {
			return fmt.Errorf("%w: lineage parent invalid", ErrValidation)
		}
		seen[p] = true
	}
	if g.SourceJobID != "" && !reJobID.MatchString(g.SourceJobID) {
		return fmt.Errorf("%w: source_job_id invalid", ErrValidation)
	}
	if g.PreviewBinding != nil {
		if g.Retention != RetentionEphemeralSensitive {
			return fmt.Errorf("%w: preview binding requires ephemeral_sensitive retention", ErrValidation)
		}
		if g.PreviewBinding.PreviewArtifactID != g.ArtifactID ||
			g.PreviewBindingHash != g.PreviewBinding.PreviewBindingHash {
			return fmt.Errorf("%w: preview binding identity mismatch", ErrValidation)
		}
		if err := worker.ValidateStoredPreviewBinding(*g.PreviewBinding); err != nil {
			return fmt.Errorf("%w: preview binding invalid", ErrValidation)
		}
	} else if g.PreviewBindingHash != "" {
		return fmt.Errorf("%w: preview_binding_hash without preview_binding", ErrValidation)
	}
	return nil
}

func validTombstoneReason(r string) bool {
	switch r {
	case "", ReasonExplicitDelete, ReasonTTLReap, ReasonPreviewConsumed, ReasonQuotaGC:
		return true
	}
	return false
}

// grantExpired reports whether a grant is past its retention TTL at now.
// Pinned and origin grants never expire. A TTL-class grant with a missing
// or unparseable expiry fails closed (expired) unless that class's TTL is
// disabled by config.
func (s *Store) grantExpired(g *Grant, now time.Time) bool {
	if g.Pinned || g.Retention == RetentionOrigin {
		return false
	}
	if g.ExpiresAt == "" {
		_, enabled := s.cfg.ttlFor(g.Retention)
		return enabled
	}
	exp, err := time.Parse(time.RFC3339Nano, g.ExpiresAt)
	if err != nil {
		return true
	}
	return !exp.After(now)
}
