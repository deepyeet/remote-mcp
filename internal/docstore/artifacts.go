package docstore

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"sort"

	"github.com/deepyeet/remote-mcp/internal/worker"
)

// admitLocked is quota admission, run before ingest/job-output promotion
// (plan v2 section 3.3): docstore total and per-principal grant bytes.
// Overflow-safe (subtraction form) and fail-closed with ErrQuota
// (resource_limit); nothing is written on failure.
func (s *Store) admitLocked(ph string, newDocstore, newPrincipal int64) error {
	if newDocstore < 0 || newPrincipal < 0 {
		return fmt.Errorf("%w: negative admission bytes", ErrValidation)
	}
	if newDocstore > 0 && newDocstore > s.cfg.MaxDocstoreBytes-s.usedBytes {
		return fmt.Errorf("%w: docstore quota exceeded", ErrQuota)
	}
	if newPrincipal > 0 && newPrincipal > s.cfg.MaxPrincipalBytes-s.principalBytes[ph] {
		return fmt.Errorf("%w: principal quota exceeded", ErrQuota)
	}
	return nil
}

// Admit checks whether additional bytes would fit both quotas without
// writing anything (pre-ingest admission for U1.3 upload streaming, where
// the final size is known from Content-Length or re-checked at promote).
func (s *Store) Admit(principal string, additionalBytes int64) error {
	ph, err := PrincipalHash(principal)
	if err != nil {
		return err
	}
	if additionalBytes < 0 {
		return fmt.Errorf("%w: negative bytes", ErrValidation)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkOpenLocked(); err != nil {
		return err
	}
	return s.admitLocked(ph, additionalBytes, additionalBytes)
}

func (s *Store) hasGrantLocked(ph, hash string) bool {
	_, ok := s.grants[ph][hash]
	return ok
}

// grantForLocked resolves ACL with retention expiry enforced on access:
// an expired grant grants nothing even before ReapExpired runs. Principal
// visibility requires the caller's own grant; instance visibility accepts
// any principal's unexpired grant (deterministic pick). Denial is
// ErrNotFound so existence never leaks across principals.
func (s *Store) grantForLocked(ph, hash string) (*Grant, error) {
	now := s.now()
	if g, ok := s.grants[ph][hash]; ok && !s.grantExpired(g, now) {
		return g, nil
	}
	if s.cfg.Visibility == VisibilityInstance {
		var phs []string
		for other, byHash := range s.grants {
			if g, ok := byHash[hash]; ok && !s.grantExpired(g, now) {
				phs = append(phs, other)
			}
		}
		if len(phs) > 0 {
			sort.Strings(phs)
			return s.grants[phs[0]][hash], nil
		}
	}
	return nil, ErrNotFound
}

func (s *Store) hasAccessLocked(ph, hash string) bool {
	_, err := s.grantForLocked(ph, hash)
	return err == nil
}

// Cross-record validation helpers. Lineage parents, preview-binding
// sources/inputs and source jobs must belong to the same principal;
// referencing another principal's artifact/job is ErrNotFound (no oracle).

func (s *Store) validateLineageLocked(ph string, lineage []string, selfID string, allow map[string]bool) error {
	if len(lineage) > 256 {
		return fmt.Errorf("%w: lineage exceeds 256", ErrValidation)
	}
	seen := map[string]bool{}
	for _, p := range lineage {
		hash, err := hashOfArtifactID(p)
		if err != nil || p == selfID || seen[p] {
			return fmt.Errorf("%w: invalid lineage parent", ErrValidation)
		}
		seen[p] = true
		if allow[p] {
			continue
		}
		if !s.hasAccessLocked(ph, hash) {
			return ErrNotFound
		}
	}
	return nil
}

func (s *Store) validateSourceJobLocked(ph, jobID string) error {
	if jobID == "" {
		return nil
	}
	if !reJobID.MatchString(jobID) {
		return fmt.Errorf("%w: invalid source_job_id", ErrValidation)
	}
	job, ok := s.jobs[jobID]
	if !ok || job.PrincipalHash != ph {
		return ErrNotFound
	}
	return nil
}

func (s *Store) validatePreviewBindingLocked(ph, artifactID string, b *worker.StoredPreviewBinding) error {
	if b == nil {
		return nil
	}
	if err := worker.ValidateStoredPreviewBinding(*b); err != nil {
		return fmt.Errorf("%w: preview_binding invalid", ErrValidation)
	}
	if b.PreviewArtifactID != artifactID {
		return fmt.Errorf("%w: preview_binding.preview_artifact_id != artifact_id", ErrValidation)
	}
	refs := append([]string{}, b.Inputs...)
	if b.SourceArtifactID != "" {
		refs = append(refs, b.SourceArtifactID)
	}
	for _, ref := range refs {
		hash, err := hashOfArtifactID(ref)
		if err != nil {
			return fmt.Errorf("%w: preview binding reference invalid", ErrValidation)
		}
		if !s.hasAccessLocked(ph, hash) {
			return ErrNotFound
		}
	}
	return nil
}

type putOptions struct {
	bytes          int64
	mediaType      string
	retention      string
	pinned         bool
	label          string
	lineage        []string
	sourceJobID    string
	pageCount      *int64
	widthPx        *int64
	heightPx       *int64
	previewBinding *worker.StoredPreviewBinding
	allowLineage   map[string]bool
}

// validatePutOptionsLocked checks everything upsert would reject, before
// any blob is promoted, so a validation failure leaves no orphan blob.
func (s *Store) validatePutOptionsLocked(ph, hash, id string, o putOptions) error {
	if o.bytes < 0 || o.bytes > s.cfg.MaxBlobBytes {
		return fmt.Errorf("%w: blob size exceeds cap", ErrValidation)
	}
	if err := validateMediaType(o.mediaType); err != nil {
		return err
	}
	if !validRetentions[o.retention] {
		return fmt.Errorf("%w: invalid retention", ErrValidation)
	}
	if o.pinned && o.retention != RetentionDerivative {
		return fmt.Errorf("%w: only derivative grants may be pinned", ErrValidation)
	}
	if err := validateLabel(o.label); err != nil {
		return err
	}
	if err := validateDims(o.pageCount, o.widthPx, o.heightPx); err != nil {
		return err
	}
	if o.previewBinding != nil && o.retention != RetentionEphemeralSensitive {
		return fmt.Errorf("%w: preview binding requires ephemeral_sensitive retention", ErrValidation)
	}
	if art, exists := s.artifacts[hash]; exists && art.Bytes != o.bytes {
		return fmt.Errorf("%w: artifact byte size mismatch", ErrValidation)
	}
	if art, exists := s.artifacts[hash]; exists {
		// Dimensions are a property of the content: a conflicting
		// re-put is a producer bug, not a metadata update. (Media
		// type is per-grant: the same bytes may legitimately be
		// viewed as e.g. application/pdf by one principal and
		// application/octet-stream by another; the artifact record
		// keeps the first producer's media type.)
		for _, pair := range [][2]*int64{
			{art.PageCount, o.pageCount}, {art.WidthPx, o.widthPx}, {art.HeightPx, o.heightPx},
		} {
			if pair[0] != nil && pair[1] != nil && *pair[0] != *pair[1] {
				return fmt.Errorf("%w: artifact dimension mismatch", ErrValidation)
			}
		}
	}
	if g, had := s.grants[ph][hash]; had && !s.grantExpired(g, s.now()) {
		// Ephemeral-sensitive grants are never upgraded to a longer-lived
		// class, and a longer-lived grant never becomes ephemeral (which
		// would let DeletePreview destroy an origin). Same bytes in both
		// roles must wait for expiry/delete of the first grant.
		if (g.Retention == RetentionEphemeralSensitive) != (o.retention == RetentionEphemeralSensitive) {
			return fmt.Errorf("%w: ephemeral_sensitive retention cannot be upgraded or downgraded", ErrValidation)
		}
		if g.PreviewBinding != nil && o.previewBinding == nil && o.retention == RetentionEphemeralSensitive {
			// Re-putting preview bytes without the binding must not strip
			// or extend the stored binding.
			return fmt.Errorf("%w: ephemeral preview re-put requires its preview binding", ErrValidation)
		}
	}
	if err := s.validateLineageLocked(ph, o.lineage, id, o.allowLineage); err != nil {
		return err
	}
	if err := s.validateSourceJobLocked(ph, o.sourceJobID); err != nil {
		return err
	}
	return s.validatePreviewBindingLocked(ph, id, o.previewBinding)
}

// expireGrantIfNeededLocked reaps the caller's grant for hash if it has
// expired, so a fresh Put/Complete starts from a clean grant (and may use
// a different retention class) instead of resurrecting the expired one.
func (s *Store) expireGrantIfNeededLocked(ph, hash string) error {
	g, ok := s.grants[ph][hash]
	if !ok || !s.grantExpired(g, s.now()) {
		return nil
	}
	_, err := s.deleteGrantLocked(ph, hash, g.ArtifactID, ReasonTTLReap)
	return err
}

// upsertArtifactGrantLocked writes/updates the artifact record and the
// principal grant as clone-validate-write-swap: both records are built
// and envelope-validated first, written to disk, and only then swapped
// into memory with quota/refcount reconciled. A failed write therefore
// never diverges memory from disk; if the grant write fails after the
// artifact write, the artifact record is rolled back best-effort (and
// startup/reap reconciliation repairs any residue).
//
// Retention may be upgraded among read_cache/derivative/origin (longer
// lifetime wins) but ephemeral_sensitive never changes class (enforced in
// validatePutOptionsLocked). Pinning is sticky and derivative-only.
// Dedupe extension decision: re-putting identical bytes under the same
// retention class never extends (or shortens) the grant's expiry -- the
// TTL runs from first grant, so a refresh loop cannot keep a
// read_cache/ephemeral/derivative artifact alive past its class TTL.
// Only an upgrade to a longer-lived class (or explicit Pin) moves the
// expiry, to now+new-class-TTL (or never, for origin/pinned).
func (s *Store) upsertArtifactGrantLocked(ph, hash, id string, o putOptions) error {
	now := s.now()
	existingArt, artExists := s.artifacts[hash]
	var nextArt *Artifact
	if !artExists {
		nextArt = &Artifact{
			ArtifactID: id, Bytes: o.bytes, MediaType: o.mediaType,
			Refcount: 0, CreatedAt: formatTS(now),
			PageCount: cloneInt64Ptr(o.pageCount),
			WidthPx:   cloneInt64Ptr(o.widthPx),
			HeightPx:  cloneInt64Ptr(o.heightPx),
		}
	} else {
		nextArt = existingArt.clone()
		if nextArt.PageCount == nil {
			nextArt.PageCount = cloneInt64Ptr(o.pageCount)
		}
		if nextArt.WidthPx == nil {
			nextArt.WidthPx = cloneInt64Ptr(o.widthPx)
		}
		if nextArt.HeightPx == nil {
			nextArt.HeightPx = cloneInt64Ptr(o.heightPx)
		}
	}

	existingGrant, hadGrant := s.grants[ph][hash]
	var nextGrant *Grant
	oldRetention := ""
	if !hadGrant {
		nextGrant = &Grant{
			ArtifactID: id, PrincipalHash: ph, Bytes: o.bytes,
			MediaType: o.mediaType, Retention: o.retention,
			CreatedAt: formatTS(now),
		}
		nextArt.Refcount++
	} else {
		nextGrant = existingGrant.clone()
		oldRetention = existingGrant.Retention
	}
	if retentionRank(o.retention) > retentionRank(nextGrant.Retention) {
		nextGrant.Retention = o.retention
	}
	if o.pinned {
		nextGrant.Pinned = true
	}
	if o.label != "" {
		nextGrant.Label = o.label
	}
	if len(o.lineage) > 0 {
		nextGrant.LineageParents = append([]string(nil), o.lineage...)
	}
	if o.sourceJobID != "" {
		nextGrant.SourceJobID = o.sourceJobID
	}
	if o.previewBinding != nil {
		nextGrant.PreviewBinding = clonePreviewBinding(o.previewBinding)
		nextGrant.PreviewBindingHash = o.previewBinding.PreviewBindingHash
	}
	nextGrant.MediaType = o.mediaType
	nextGrant.Bytes = o.bytes
	if ttl, expires := s.cfg.ttlFor(nextGrant.Retention); expires && !nextGrant.Pinned {
		if hadGrant && oldRetention == nextGrant.Retention && nextGrant.ExpiresAt != "" {
			// Same-class dedupe: expiry is unchanged (see decision
			// above). This covers ephemeral previews too.
		} else {
			nextGrant.ExpiresAt = formatTS(now.Add(ttl))
		}
	} else {
		nextGrant.ExpiresAt = ""
	}
	if err := validateGrantSemantics(nextGrant); err != nil {
		return err
	}

	nextArt.EnvelopeVersion++
	nextGrant.EnvelopeVersion++
	artRaw, err := encodeRecord("artifact", nextArt.EnvelopeVersion, nextArt)
	if err != nil {
		return err
	}
	grantRaw, err := encodeRecord("artifact_grant", nextGrant.EnvelopeVersion, nextGrant)
	if err != nil {
		return err
	}
	if err := s.fsys.writeAtomicRel(artifactStateRel(hash), artRaw, 0o600); err != nil {
		return err
	}
	if err := s.fsys.writeAtomicRel(grantRel(ph, hash), grantRaw, 0o600); err != nil {
		if errors.Is(err, ErrAmbiguous) {
			// The grant record is already visible on disk; rolling
			// back would diverge memory from disk. The store is
			// poisoned: Close + reopen reconciles (grant + artifact
			// present, refcount rebuilt).
			return err
		}
		// Roll back the artifact record best-effort; memory was never
		// swapped, so accounting stays exact either way. If the
		// rollback itself hits an ambiguous failure, surface that:
		// the store is poisoned and must be reopened.
		if artExists {
			rollback := existingArt.clone()
			rollback.EnvelopeVersion = nextArt.EnvelopeVersion + 1
			if raw, rerr := encodeRecord("artifact", rollback.EnvelopeVersion, rollback); rerr == nil {
				if werr := s.fsys.writeAtomicRel(artifactStateRel(hash), raw, 0o600); werr == nil {
					existingArt.EnvelopeVersion = rollback.EnvelopeVersion
					rc := rollback.Refcount
					existingArt.persistedRefcount = &rc
				}
			}
		} else {
			_ = s.fsys.removeRel(artifactStateRel(hash))
		}
		if perr := s.fsys.poisoned(); perr != nil {
			return perr
		}
		return err
	}

	// Both records durable: swap into memory and reconcile accounting.
	rc := nextArt.Refcount
	nextArt.persistedRefcount = &rc
	s.artifacts[hash] = nextArt
	if s.grants[ph] == nil {
		s.grants[ph] = map[string]*Grant{}
	}
	s.grants[ph][hash] = nextGrant
	delete(s.orphanBlobs, hash)
	// A fresh grant supersedes any tombstone for this principal. A
	// plain removal failure leaves grant+tombstone coexistence (grant
	// governs), which startup reports; it does not fail the Put. An
	// ambiguous removal failure poisons the store and must surface:
	// reporting success would invite the caller to keep using a store
	// that has to be closed and reopened.
	if _, ok := s.tombstones[ph][hash]; ok {
		if err := s.fsys.removeRel(tombstoneRel(ph, hash)); err == nil {
			delete(s.tombstones[ph], hash)
		} else if errors.Is(err, ErrAmbiguous) {
			s.reconcileQuotaLocked()
			return err
		}
	}
	s.reconcileQuotaLocked()
	return nil
}

func retentionRank(r string) int {
	switch r {
	case RetentionOrigin:
		return 3
	case RetentionDerivative:
		return 2
	case RetentionEphemeralSensitive, RetentionReadCache:
		return 1
	default:
		return 0
	}
}

// promoteBlobLocked writes a blob immutably and verifies any pre-existing
// blob byte-for-byte, so a planted/corrupt blob at the content address is
// rejected rather than granted.
func (s *Store) promoteBlobLocked(hash string, data []byte) (existed bool, err error) {
	existed, err = s.fsys.writeAtomicNoReplaceRel(blobRel(hash), data, 0o400)
	if err != nil {
		return false, err
	}
	if existed {
		prev, _, err := s.fsys.readFileRel(blobRel(hash), int64(len(data)), 0o400)
		if err != nil {
			return false, err
		}
		if !bytes.Equal(prev, data) {
			return false, fmt.Errorf("%w: existing blob content does not match its hash", ErrValidation)
		}
	}
	return existed, nil
}

// registerOrphanLocked accounts a promoted blob with no artifact record
// toward quota until GC, after a failed Put/Complete step.
func (s *Store) registerOrphanLocked(hash string) {
	if _, ok := s.artifacts[hash]; ok {
		return
	}
	if fi, err := s.fsys.Root.Lstat(blobRel(hash)); err == nil && fi.Mode().IsRegular() {
		s.orphanBlobs[hash] = fi.Size()
		s.reconcileQuotaLocked()
	}
}

// PutRequest ingests one blob for a principal.
type PutRequest struct {
	Principal      string
	Data           []byte
	MediaType      string
	Retention      string // default origin (upload semantics)
	Pinned         bool
	Label          string
	Lineage        []string
	SourceJobID    string
	PageCount      *int64
	WidthPx        *int64
	HeightPx       *int64
	ExpectedID     string
	PreviewBinding *worker.StoredPreviewBinding
}

// PutResult reports the artifact and whether the blob already existed.
type PutResult struct {
	ArtifactID string
	Bytes      int64
	Deduped    bool
	Summary    ArtifactSummary
}

// Put promotes data as a content-addressed blob (0400), writes artifact +
// grant records, and enforces quota admission before promotion. Identical
// bytes dedupe: no new docstore bytes, and re-granting to the same
// principal charges no new principal bytes.
func (s *Store) Put(req PutRequest) (*PutResult, error) {
	ph, err := PrincipalHash(req.Principal)
	if err != nil {
		return nil, err
	}
	retention := req.Retention
	if retention == "" {
		retention = RetentionOrigin
	}
	id := ArtifactIDFor(req.Data)
	if req.ExpectedID != "" && req.ExpectedID != id {
		return nil, fmt.Errorf("%w: hash mismatch", ErrValidation)
	}
	hash, _ := hashOfArtifactID(id)
	if err := validateMediaType(req.MediaType); err != nil {
		return nil, err
	}
	if !validRetentions[retention] {
		return nil, fmt.Errorf("%w: invalid retention", ErrValidation)
	}
	if req.Pinned && retention != RetentionDerivative {
		return nil, fmt.Errorf("%w: only derivative grants may be pinned", ErrValidation)
	}
	if err := validateLabel(req.Label); err != nil {
		return nil, err
	}
	if err := validateDims(req.PageCount, req.WidthPx, req.HeightPx); err != nil {
		return nil, err
	}
	if req.PreviewBinding != nil && retention != RetentionEphemeralSensitive {
		return nil, fmt.Errorf("%w: preview binding requires ephemeral_sensitive retention", ErrValidation)
	}
	opts := putOptions{
		bytes: int64(len(req.Data)), mediaType: req.MediaType, retention: retention,
		pinned: req.Pinned, label: req.Label, lineage: req.Lineage,
		sourceJobID: req.SourceJobID, pageCount: req.PageCount,
		widthPx: req.WidthPx, heightPx: req.HeightPx, previewBinding: req.PreviewBinding,
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkOpenLocked(); err != nil {
		return nil, err
	}
	if s.isCommittingArtifactLocked(hash) {
		return nil, fmt.Errorf("%w: artifact is being committed by a job", ErrInvalidTransition)
	}
	if err := s.expireGrantIfNeededLocked(ph, hash); err != nil {
		return nil, err
	}
	if err := s.validatePutOptionsLocked(ph, hash, id, opts); err != nil {
		return nil, err
	}
	_, artExists := s.artifacts[hash]
	_, orphanExists := s.orphanBlobs[hash]
	var newDocstore, newPrincipal int64
	if !artExists && !orphanExists {
		newDocstore = int64(len(req.Data))
	}
	if !s.hasGrantLocked(ph, hash) {
		newPrincipal = int64(len(req.Data))
	}
	if err := s.admitLocked(ph, newDocstore, newPrincipal); err != nil {
		return nil, err
	}
	existed, err := s.promoteBlobLocked(hash, req.Data)
	if err != nil {
		s.registerOrphanLocked(hash)
		return nil, err
	}
	if err := s.upsertArtifactGrantLocked(ph, hash, id, opts); err != nil {
		s.registerOrphanLocked(hash)
		return nil, err
	}
	return &PutResult{
		ArtifactID: id, Bytes: int64(len(req.Data)), Deduped: existed,
		Summary: summaryOf(s.grants[ph][hash]),
	}, nil
}

// HasAccess reports whether the principal may read the artifact now
// (grant present and unexpired). It is false on a closed or poisoned
// (ErrAmbiguous) store: no access decision is trustworthy until
// Close + reopen reconciles.
func (s *Store) HasAccess(principal, artifactID string) bool {
	ph, err := PrincipalHash(principal)
	if err != nil {
		return false
	}
	hash, err := hashOfArtifactID(artifactID)
	if err != nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.fsys.poisoned() != nil {
		return false
	}
	return s.hasAccessLocked(ph, hash)
}

// Info returns the caller's summary for an artifact (artifact_manage info).
func (s *Store) Info(principal, artifactID string) (*ArtifactSummary, error) {
	ph, err := PrincipalHash(principal)
	if err != nil {
		return nil, err
	}
	hash, err := hashOfArtifactID(artifactID)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkOpenLocked(); err != nil {
		return nil, err
	}
	g, err := s.grantForLocked(ph, hash)
	if err != nil {
		return nil, err
	}
	sum := summaryOf(g)
	return &sum, nil
}

// Grant returns a deep copy of the caller's own grant record, including
// any stored preview binding. Instance visibility does not fabricate a
// grant for a principal who has none, and an expired grant is ErrNotFound.
func (s *Store) Grant(principal, artifactID string) (*Grant, error) {
	ph, err := PrincipalHash(principal)
	if err != nil {
		return nil, err
	}
	hash, err := hashOfArtifactID(artifactID)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkOpenLocked(); err != nil {
		return nil, err
	}
	g, ok := s.grants[ph][hash]
	if !ok || s.grantExpired(g, s.now()) {
		return nil, ErrNotFound
	}
	return g.clone(), nil
}

// openBlobLocked ACL-checks and opens the blob as a pinned FD: regular
// file, no symlink, exact recorded size, mode tightened to 0400. The FD
// pins the inode, so there is no path TOCTOU for the caller.
func (s *Store) openBlobLocked(ph, hash, artifactID string) (*os.File, *ArtifactSummary, error) {
	g, err := s.grantForLocked(ph, hash)
	if err != nil {
		return nil, nil, err
	}
	art, ok := s.artifacts[hash]
	if !ok {
		return nil, nil, ErrNotFound
	}
	if art.Bytes > s.cfg.MaxBlobBytes {
		return nil, nil, fmt.Errorf("%w: blob exceeds size cap", ErrValidation)
	}
	file, st, err := s.fsys.openRegularRel(blobRel(hash), 0o400)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil, ErrNotFound
		}
		return nil, nil, err
	}
	if st.Size() != art.Bytes {
		_ = file.Close()
		return nil, nil, fmt.Errorf("%w: blob size does not match artifact record", ErrValidation)
	}
	sum := summaryOf(g)
	return file, &sum, nil
}

// OpenBlob returns the blob as an open file for streaming/range download
// (U1.3), replacing the former BlobPath API whose returned path was a
// TOCTOU hazard. The content hash is verified over the pinned FD before
// returning (seeked back to 0), so a corrupt/tampered blob is an error,
// never served; the caller must close the file. Verification runs
// without the store mutex (the FD pins the inode and ACL was checked at
// open), so hashing a large blob does not block the store.
//
// FD lifetime contract: the returned *os.File is read-only, has its own
// offset, and pins the inode -- it stays readable after Delete,
// ReapExpired, grant expiry and even Store.Close, because ACL/expiry
// are checked at open time only. Callers must therefore treat an open
// FD as already-authorized content, close it promptly, and never
// surface file.Name() (a host path) in tool outputs. Hash verification
// is at open; a same-uid writer mutating the blob through its path
// afterwards (mode is 0400, single-link enforced) is outside the
// threat model.
func (s *Store) OpenBlob(principal, artifactID string) (*os.File, *ArtifactSummary, error) {
	ph, err := PrincipalHash(principal)
	if err != nil {
		return nil, nil, err
	}
	hash, err := hashOfArtifactID(artifactID)
	if err != nil {
		return nil, nil, err
	}
	s.mu.Lock()
	if err := s.checkOpenLocked(); err != nil {
		s.mu.Unlock()
		return nil, nil, err
	}
	file, sum, err := s.openBlobLocked(ph, hash, artifactID)
	s.mu.Unlock()
	if err != nil {
		return nil, nil, err
	}
	hasher := sha256.New()
	copied, err := io.Copy(hasher, io.LimitReader(file, sum.Bytes+1))
	if err != nil {
		_ = file.Close()
		return nil, nil, err
	}
	if copied != sum.Bytes || hex.EncodeToString(hasher.Sum(nil)) != hash {
		_ = file.Close()
		return nil, nil, fmt.Errorf("%w: blob failed content-hash verification", ErrValidation)
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		_ = file.Close()
		return nil, nil, err
	}
	return file, sum, nil
}

// Read returns blob bytes after the ACL/expiry check, capped at the
// recorded size, and verifies the content hash on the way out; a
// corrupted blob is an error, never served.
func (s *Store) Read(principal, artifactID string) ([]byte, *ArtifactSummary, error) {
	ph, err := PrincipalHash(principal)
	if err != nil {
		return nil, nil, err
	}
	hash, err := hashOfArtifactID(artifactID)
	if err != nil {
		return nil, nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkOpenLocked(); err != nil {
		return nil, nil, err
	}
	file, sum, err := s.openBlobLocked(ph, hash, artifactID)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = file.Close() }()
	data := make([]byte, sum.Bytes)
	if _, err := readFullAt(file, data); err != nil {
		return nil, nil, err
	}
	if ArtifactIDFor(data) != artifactID {
		return nil, nil, fmt.Errorf("%w: blob failed content-hash verification", ErrValidation)
	}
	return data, sum, nil
}

func readFullAt(f *os.File, data []byte) (int, error) {
	n := 0
	for n < len(data) {
		m, err := f.Read(data[n:])
		n += m
		if err != nil {
			return n, err
		}
		if m == 0 {
			return n, fmt.Errorf("%w: short blob read", ErrValidation)
		}
	}
	return n, nil
}

// List returns the principal's unexpired artifact summaries, newest
// first, optionally filtered by retention class. limit == 0 means no
// caller limit (the hard cap of 10000 still applies); a negative limit
// is an error and a limit above the cap is clamped to it.
func (s *Store) List(principal, retentionFilter string, limit int) ([]ArtifactSummary, error) {
	ph, err := PrincipalHash(principal)
	if err != nil {
		return nil, err
	}
	if retentionFilter != "" && !validRetentions[retentionFilter] {
		return nil, fmt.Errorf("%w: invalid retention filter", ErrValidation)
	}
	if limit < 0 {
		return nil, fmt.Errorf("%w: negative limit", ErrValidation)
	}
	if limit > 10000 {
		limit = 10000
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkOpenLocked(); err != nil {
		return nil, err
	}
	now := s.now()
	var out []ArtifactSummary
	if s.cfg.Visibility == VisibilityInstance {
		// Deterministic: iterate principals in sorted order, first
		// unexpired grant per artifact wins.
		var phs []string
		for other := range s.grants {
			phs = append(phs, other)
		}
		sort.Strings(phs)
		seen := map[string]bool{}
		for _, other := range phs {
			for hash, g := range s.grants[other] {
				if seen[hash] || s.grantExpired(g, now) {
					continue
				}
				if retentionFilter != "" && g.Retention != retentionFilter {
					continue
				}
				seen[hash] = true
				out = append(out, summaryOf(g))
			}
		}
	} else {
		for _, g := range s.grants[ph] {
			if s.grantExpired(g, now) {
				continue
			}
			if retentionFilter == "" || g.Retention == retentionFilter {
				out = append(out, summaryOf(g))
			}
		}
	}
	sort.Slice(out, func(i, k int) bool {
		if out[i].CreatedAt != out[k].CreatedAt {
			return out[i].CreatedAt > out[k].CreatedAt
		}
		return out[i].ArtifactID > out[k].ArtifactID
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	if out == nil {
		out = []ArtifactSummary{}
	}
	return out, nil
}

// Pin sets or clears the pinned flag on the caller's derivative grant.
// Pinning exempts a derivative from TTL reap; the pinned -> unpinned
// transition restarts its TTL from now. Pinning an already-pinned grant
// or unpinning an already-unpinned grant is a no-op (no write, no
// expiry extension -- repeated unpin calls must not keep a derivative
// alive past its TTL). Other retention classes cannot be pinned
// (origin never expires; read_cache/ephemeral_sensitive must expire).
// Clone-write-swap: a failed write leaves the grant unchanged.
func (s *Store) Pin(principal, artifactID string, pinned bool) (*ArtifactSummary, error) {
	ph, err := PrincipalHash(principal)
	if err != nil {
		return nil, err
	}
	hash, err := hashOfArtifactID(artifactID)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkOpenLocked(); err != nil {
		return nil, err
	}
	if s.isCommittingArtifactLocked(hash) {
		return nil, fmt.Errorf("%w: artifact is being committed by a job", ErrInvalidTransition)
	}
	g, ok := s.grants[ph][hash]
	if !ok || s.grantExpired(g, s.now()) {
		return nil, ErrNotFound
	}
	if g.Retention != RetentionDerivative {
		return nil, fmt.Errorf("%w: only derivative grants may be pinned", ErrValidation)
	}
	if g.Pinned == pinned {
		sum := summaryOf(g)
		return &sum, nil
	}
	next := g.clone()
	next.Pinned = pinned
	if ttl, expires := s.cfg.ttlFor(next.Retention); expires && !pinned {
		next.ExpiresAt = formatTS(s.now().Add(ttl))
	} else {
		next.ExpiresAt = ""
	}
	next.EnvelopeVersion++
	raw, err := encodeRecord("artifact_grant", next.EnvelopeVersion, next)
	if err != nil {
		return nil, err
	}
	if err := s.fsys.writeAtomicRel(grantRel(ph, hash), raw, 0o600); err != nil {
		return nil, err
	}
	s.grants[ph][hash] = next
	sum := summaryOf(next)
	return &sum, nil
}

// DeleteResult reports an artifact_manage delete outcome.
type DeleteResult struct {
	Deleted      bool
	BlobUnlinked bool
	FreedBytes   int64
}

// Delete implements artifact_manage(action="delete"): confirm must equal
// artifactID, the caller's grant is removed, a content-free tombstone is
// written, refcount decrements, and the blob + artifact record are
// unlinked only when refcount reaches 0 (other principals keep access).
// Deleting an artifact the caller has no grant for is ErrNotFound, except
// that a retry after a partial delete failure finishes the cleanup.
func (s *Store) Delete(principal, artifactID, confirm string) (*DeleteResult, error) {
	return s.deleteWithReason(principal, artifactID, confirm, ReasonExplicitDelete)
}

// DeletePreview hard-deletes a consumed ephemeral_sensitive preview
// grant (redaction apply path), with a preview_consumed tombstone. It
// refuses anything that is not an ephemeral_sensitive grant carrying a
// stored preview binding whose hash matches expectedBindingHash, so it
// can never delete an origin/derivative grant.
func (s *Store) DeletePreview(principal, artifactID, expectedBindingHash string) (*DeleteResult, error) {
	ph, err := PrincipalHash(principal)
	if err != nil {
		return nil, err
	}
	hash, err := hashOfArtifactID(artifactID)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkOpenLocked(); err != nil {
		return nil, err
	}
	if s.isCommittingArtifactLocked(hash) {
		return nil, fmt.Errorf("%w: artifact is being committed by a job", ErrInvalidTransition)
	}
	g, ok := s.grants[ph][hash]
	if !ok {
		return nil, ErrNotFound
	}
	if g.Retention != RetentionEphemeralSensitive || g.PreviewBinding == nil {
		return nil, fmt.Errorf("%w: artifact is not a bound ephemeral preview", ErrValidation)
	}
	if err := worker.VerifyPreviewBinding(g.PreviewBinding.PreviewBindingHash, expectedBindingHash); err != nil {
		return nil, fmt.Errorf("%w: preview binding hash mismatch", ErrValidation)
	}
	if err := s.validatePreviewBindingLocked(ph, artifactID, g.PreviewBinding); err != nil {
		// Source may have been deleted after preview; binding integrity
		// (hash over stored params) is what matters here, and
		// ValidateStoredPreviewBinding already ran inside. Only fail on
		// structural invalidity, not a missing source grant.
		if !errors.Is(err, ErrNotFound) {
			return nil, err
		}
	}
	return s.deleteGrantLocked(ph, hash, artifactID, ReasonPreviewConsumed)
}

func (s *Store) deleteWithReason(principal, artifactID, confirm, reason string) (*DeleteResult, error) {
	ph, err := PrincipalHash(principal)
	if err != nil {
		return nil, err
	}
	hash, err := hashOfArtifactID(artifactID)
	if err != nil {
		return nil, err
	}
	if confirm != artifactID {
		return nil, fmt.Errorf("%w: confirm_artifact_id must equal artifact_id", ErrValidation)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkOpenLocked(); err != nil {
		return nil, err
	}
	if s.isCommittingArtifactLocked(hash) {
		return nil, fmt.Errorf("%w: artifact is being committed by a job", ErrInvalidTransition)
	}
	if _, ok := s.grants[ph][hash]; !ok {
		// Retry-after-partial-failure: grant already gone and a
		// tombstone present. Succeed only when there is pending
		// cleanup to finish (orphan GC, stale refcount, tombstone
		// blob_unlinked update); a plain double-delete after a
		// completed delete is ErrNotFound.
		if _, hasTomb := s.tombstones[ph][hash]; hasTomb {
			res, err := s.gcOrphanArtifactLocked(hash)
			if err != nil {
				return nil, err
			}
			if res != nil {
				if err := s.markTombstoneBlobUnlinkedLocked(ph, hash); err != nil {
					return nil, err
				}
				return res, nil
			}
			if art, ok := s.artifacts[hash]; ok {
				s.reconcileQuotaLocked()
				if art.persistedRefcount == nil || *art.persistedRefcount != art.Refcount {
					if err := s.persistRefcountCorrectionLocked(hash); err != nil {
						return nil, err
					}
					return &DeleteResult{Deleted: true}, nil
				}
			} else if tb := s.tombstones[ph][hash]; tb != nil && !tb.BlobUnlinked {
				// Blob and record are gone but the tombstone update
				// was lost; finish it once.
				if err := s.markTombstoneBlobUnlinkedLocked(ph, hash); err != nil {
					return nil, err
				}
				if s.tombstones[ph][hash].BlobUnlinked {
					return &DeleteResult{Deleted: true, BlobUnlinked: true}, nil
				}
			}
		}
		return nil, ErrNotFound
	}
	return s.deleteGrantLocked(ph, hash, artifactID, reason)
}

// persistRefcountCorrectionLocked writes the in-memory (grant-derived)
// refcount to disk if the persisted value is stale. No-op when there is
// no artifact record or the persisted value is already correct.
func (s *Store) persistRefcountCorrectionLocked(hash string) error {
	art, ok := s.artifacts[hash]
	if !ok {
		return nil
	}
	s.reconcileQuotaLocked()
	if art.persistedRefcount != nil && *art.persistedRefcount == art.Refcount {
		return nil
	}
	next := art.clone()
	next.EnvelopeVersion++
	raw, err := encodeRecord("artifact", next.EnvelopeVersion, next)
	if err != nil {
		return err
	}
	if err := s.fsys.writeAtomicRel(artifactStateRel(hash), raw, 0o600); err != nil {
		return err
	}
	rc := next.Refcount
	next.persistedRefcount = &rc
	s.artifacts[hash] = next
	s.reconcileQuotaLocked()
	return nil
}

// markTombstoneBlobUnlinkedLocked best-effort updates the tombstone to
// blob_unlinked=true after the blob is actually gone. The initial
// tombstone is written with false (truthful at that point); a plain
// failure here leaves a conservative audit record, never a false
// claim, and is swallowed. An ambiguous failure poisons the store and
// is returned so the public operation surfaces ErrAmbiguous instead of
// reporting success on a store that must be closed and reopened.
func (s *Store) markTombstoneBlobUnlinkedLocked(ph, hash string) error {
	tb, ok := s.tombstones[ph][hash]
	if !ok || tb.BlobUnlinked {
		return nil
	}
	next := *tb
	next.BlobUnlinked = true
	next.EnvelopeVersion = tb.EnvelopeVersion + 1
	raw, err := encodeRecord("artifact_tombstone", next.EnvelopeVersion, &next)
	if err != nil {
		return nil
	}
	if err := s.fsys.writeAtomicRel(tombstoneRel(ph, hash), raw, 0o600); err != nil {
		if errors.Is(err, ErrAmbiguous) {
			return err
		}
		return nil
	}
	s.tombstones[ph][hash] = &next
	return nil
}

// gcOrphanArtifactLocked removes an artifact record + blob that no grant
// references. Returns nil result when there is nothing to collect.
func (s *Store) gcOrphanArtifactLocked(hash string) (*DeleteResult, error) {
	for _, byHash := range s.grants {
		if _, ok := byHash[hash]; ok {
			return nil, nil
		}
	}
	art, hasArt := s.artifacts[hash]
	_, hasOrphan := s.orphanBlobs[hash]
	if !hasArt && !hasOrphan {
		return nil, nil
	}
	var freed int64
	if hasArt {
		freed = art.Bytes
	} else {
		freed = s.orphanBlobs[hash]
	}
	if err := s.fsys.removeRel(blobRel(hash)); err != nil {
		return nil, err
	}
	if hasArt {
		if err := s.fsys.removeRel(artifactStateRel(hash)); err != nil {
			// Blob gone, record remains: keep the record (bytes still
			// counted) so a retry/reap finishes the job.
			return nil, err
		}
		delete(s.artifacts, hash)
	}
	delete(s.orphanBlobs, hash)
	s.reconcileQuotaLocked()
	return &DeleteResult{Deleted: true, BlobUnlinked: true, FreedBytes: freed}, nil
}

// deleteGrantLocked: tombstone first (audit survives a crash), then grant
// removal, then refcount/blob unlink at zero. Memory is swapped only
// after each durable step and quota/refcount are reconciled from the
// grant set, so any partial failure leaves a state that a retry, reap,
// or restart can finish without divergence.
func (s *Store) deleteGrantLocked(ph, hash, artifactID, reason string) (*DeleteResult, error) {
	g, ok := s.grants[ph][hash]
	if !ok {
		return nil, ErrNotFound
	}
	_ = g
	// Refcount after this grant is removed.
	remaining := int64(0)
	for other, byHash := range s.grants {
		if _, ok := byHash[hash]; ok && other != ph {
			remaining++
		}
	}
	art := s.artifacts[hash]
	tb := &Tombstone{
		ArtifactID: artifactID, PrincipalHash: ph,
		// BlobUnlinked starts false and is updated after the blob is
		// actually unlinked; predicting it here would make the audit
		// record lie when the GC step fails.
		DeletedAt: formatTS(s.now()), BlobUnlinked: false, Reason: reason,
		EnvelopeVersion: 1,
	}
	if prev, ok := s.tombstones[ph][hash]; ok {
		tb.EnvelopeVersion = prev.EnvelopeVersion + 1
	}
	raw, err := encodeRecord("artifact_tombstone", tb.EnvelopeVersion, tb)
	if err != nil {
		return nil, err
	}
	if err := s.fsys.writeAtomicRel(tombstoneRel(ph, hash), raw, 0o600); err != nil {
		return nil, err
	}
	if s.tombstones[ph] == nil {
		s.tombstones[ph] = map[string]*Tombstone{}
	}
	s.tombstones[ph][hash] = tb
	if err := s.fault(StepDeleteTombstoneWritten); err != nil {
		return nil, err
	}

	if err := s.fsys.removeRel(grantRel(ph, hash)); err != nil {
		return nil, err
	}
	delete(s.grants[ph], hash)
	if len(s.grants[ph]) == 0 {
		delete(s.grants, ph)
	}
	s.reconcileQuotaLocked()
	if err := s.fault(StepDeleteGrantRemoved); err != nil {
		// Crash boundary: grant is gone, artifact/blob cleanup remains
		// for reap/retry/restart reconciliation.
		return nil, err
	}

	res := &DeleteResult{Deleted: true}
	if remaining == 0 {
		// Also covers art==nil with an orphan blob: the blob is
		// unlinked and its bytes freed, not left for reap.
		gc, err := s.gcOrphanArtifactLocked(hash)
		if err != nil {
			return nil, err
		}
		if gc != nil {
			res.BlobUnlinked = gc.BlobUnlinked
			res.FreedBytes = gc.FreedBytes
			if err := s.markTombstoneBlobUnlinkedLocked(ph, hash); err != nil {
				return nil, err
			}
		}
	} else if art != nil {
		next := art.clone()
		next.Refcount = remaining
		next.EnvelopeVersion++
		raw, err := encodeRecord("artifact", next.EnvelopeVersion, next)
		if err != nil {
			return nil, err
		}
		if err := s.fsys.writeAtomicRel(artifactStateRel(hash), raw, 0o600); err != nil {
			// Disk refcount is stale; persistedRefcount still points
			// at the old value so a Delete retry/reap/startup persists
			// a correction. The grant is already deleted.
			s.reconcileQuotaLocked()
			return nil, err
		}
		rc := remaining
		next.persistedRefcount = &rc
		s.artifacts[hash] = next
		s.reconcileQuotaLocked()
	}
	return res, nil
}

// Tombstone returns the caller's tombstone for an artifact, if any.
func (s *Store) Tombstone(principal, artifactID string) (*Tombstone, error) {
	ph, err := PrincipalHash(principal)
	if err != nil {
		return nil, err
	}
	hash, err := hashOfArtifactID(artifactID)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkOpenLocked(); err != nil {
		return nil, err
	}
	tb, ok := s.tombstones[ph][hash]
	if !ok {
		return nil, ErrNotFound
	}
	c := *tb
	return &c, nil
}

// ReapExpired is a maintenance operation: it holds the store mutex for
// the whole sweep (blob inventory, tombstone/grant/blob fsyncs), so
// every other operation blocks until it returns. Schedule it off the
// request path (offline/idle window), never inline in a tool call.
//
// ReapExpired deletes grants past their retention TTL (read_cache and
// ephemeral_sensitive 1h, derivative 7d unless pinned; origin never),
// writing ttl_reap tombstones and unlinking blobs at refcount 0. It also
// garbage-collects refcount-0 artifact records and no-record orphan blobs
// left by crashes (artifact_manage gc_cache), and persists any stale
// on-disk refcounts. Returns counts. Partial failures do not stop the
// sweep: every target is attempted, counts reflect what actually
// happened, and the first error is returned alongside them (an
// ErrAmbiguous poisons the store, so later attempts fail fast).
func (s *Store) ReapExpired() (grantsReaped int, blobsUnlinked int, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkOpenLocked(); err != nil {
		return 0, 0, err
	}
	var firstErr error
	noteErr := func(e error) {
		if e != nil && firstErr == nil {
			firstErr = e
		}
	}
	now := s.now()
	type target struct{ ph, hash, id string }
	var targets []target
	for ph, byHash := range s.grants {
		for hash, g := range byHash {
			if s.isCommittingArtifactLocked(hash) {
				continue
			}
			if s.grantExpired(g, now) {
				targets = append(targets, target{ph, hash, g.ArtifactID})
			}
		}
	}
	sort.Slice(targets, func(i, k int) bool { return targets[i].id < targets[k].id })
	for _, t := range targets {
		res, derr := s.deleteGrantLocked(t.ph, t.hash, t.id, ReasonTTLReap)
		if derr != nil {
			noteErr(derr)
			// The grant may still have been deleted before a later
			// step failed; count it only if it is actually gone.
			if _, still := s.grants[t.ph][t.hash]; !still {
				grantsReaped++
			}
			continue
		}
		grantsReaped++
		if res.BlobUnlinked {
			blobsUnlinked++
		}
	}

	// Refresh orphan-blob accounting from disk (runtime orphans from
	// failed promotions), then GC everything no grant references.
	blobs, err := s.blobInventory(false)
	if err != nil {
		noteErr(err)
		return grantsReaped, blobsUnlinked, firstErr
	}
	for hash, size := range blobs {
		if _, ok := s.artifacts[hash]; !ok {
			s.orphanBlobs[hash] = size
		}
	}
	for hash := range s.orphanBlobs {
		if _, ok := blobs[hash]; !ok {
			delete(s.orphanBlobs, hash)
		}
	}
	s.reconcileQuotaLocked()

	var gcHashes []string
	for hash := range s.artifacts {
		refs := int64(0)
		for _, byHash := range s.grants {
			if _, ok := byHash[hash]; ok {
				refs++
			}
		}
		if refs == 0 {
			gcHashes = append(gcHashes, hash)
		}
	}
	for hash := range s.orphanBlobs {
		gcHashes = append(gcHashes, hash)
	}
	sort.Strings(gcHashes)
	seenGC := map[string]bool{}
	for _, hash := range gcHashes {
		if seenGC[hash] {
			continue
		}
		seenGC[hash] = true
		if s.isCommittingArtifactLocked(hash) {
			continue
		}
		res, gerr := s.gcOrphanArtifactLocked(hash)
		if gerr != nil {
			noteErr(gerr)
			continue
		}
		if res != nil && res.BlobUnlinked {
			blobsUnlinked++
		}
	}

	// Persist stale refcounts left by partial delete/upsert failures,
	// in deterministic order.
	var stale []string
	for hash, art := range s.artifacts {
		if art.persistedRefcount != nil && *art.persistedRefcount != art.Refcount {
			stale = append(stale, hash)
		}
	}
	sort.Strings(stale)
	for _, hash := range stale {
		noteErr(s.persistRefcountCorrectionLocked(hash))
	}
	s.reconcileQuotaLocked()
	// Best-effort steps inside the sweep (quarantine during blob
	// inventory, tombstone updates) may have hit an ambiguous
	// durability failure and poisoned the store; surface it rather
	// than reporting a clean reap.
	if firstErr == nil {
		firstErr = s.fsys.poisoned()
	}
	return grantsReaped, blobsUnlinked, firstErr
}
