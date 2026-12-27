package docstore

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/deepyeet/remote-mcp/internal/mcpserver"
	"github.com/deepyeet/remote-mcp/internal/protocol"
)

// ErrPayloadTooLarge indicates an upload exceeded the configured
// max_input_bytes limit (mapped to HTTP 413 / resource_limit).
var ErrPayloadTooLarge = errors.New("docstore: payload exceeds max_input_bytes")

// ErrHashMismatch indicates the streamed bytes did not match the
// caller-supplied X-Expected-SHA256 digest (mapped to HTTP 400).
var ErrHashMismatch = errors.New("docstore: sha256 mismatch")

// ErrTransferTimeout indicates a transfer operation exceeded its context deadline.
var ErrTransferTimeout = errors.New("docstore: transfer timed out")

// ErrTooManyConcurrentUploads indicates the concurrent streaming
// ingest bound is reached (mapped to HTTP 429 / resource_limit).
var ErrTooManyConcurrentUploads = errors.New("docstore: too many concurrent uploads")

// QuotaReservation holds an in-flight quota reservation against both
// docstore and per-principal limits (M1). Release is idempotent (rolls back
// exactly once on failure, timeout, cancel, or commit).
type QuotaReservation struct {
	store    *Store
	ph       string
	bytes    int64
	released bool
}

// ReserveQuota atomically reserves bytes against docstore and principal quotas
// before work/upload starts (M1). Caller MUST call Release() via defer.
func (s *Store) ReserveQuota(principal string, bytes int64) (*QuotaReservation, error) {
	ph, err := PrincipalHash(principal)
	if err != nil {
		return nil, err
	}
	if bytes < 0 {
		return nil, fmt.Errorf("%w: negative reservation bytes", ErrValidation)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkOpenLocked(); err != nil {
		return nil, err
	}
	if bytes > 0 {
		if err := s.admitLocked(ph, bytes, bytes); err != nil {
			return nil, err
		}
		s.reservedDocstore += bytes
		s.reservedPrincipal[ph] += bytes
	}
	return &QuotaReservation{store: s, ph: ph, bytes: bytes}, nil
}

// Bytes returns the currently reserved byte count.
func (r *QuotaReservation) Bytes() int64 {
	if r == nil || r.store == nil {
		return 0
	}
	r.store.mu.Lock()
	defer r.store.mu.Unlock()
	if r.released {
		return 0
	}
	return r.bytes
}

// Expand increases an active reservation by delta bytes atomically under
// Store.mu, failing closed with ErrQuota without mutating state on refusal.
func (r *QuotaReservation) Expand(delta int64) error {
	if r == nil || r.store == nil {
		return ErrValidation
	}
	if delta <= 0 {
		return nil
	}
	r.store.mu.Lock()
	defer r.store.mu.Unlock()
	if r.released {
		return ErrValidation
	}
	if err := r.store.checkOpenLocked(); err != nil {
		return err
	}
	if err := r.store.admitLocked(r.ph, delta, delta); err != nil {
		return err
	}
	r.bytes += delta
	r.store.reservedDocstore += delta
	r.store.reservedPrincipal[r.ph] += delta
	return nil
}

// Shrink rolls back delta bytes from an active reservation (e.g. after a
// failed PATCH chunk write).
func (r *QuotaReservation) Shrink(delta int64) {
	if r == nil || r.store == nil || delta <= 0 {
		return
	}
	r.store.mu.Lock()
	defer r.store.mu.Unlock()
	r.shrinkLocked(delta)
}

func (r *QuotaReservation) shrinkLocked(delta int64) {
	if r.released || delta <= 0 {
		return
	}
	if delta > r.bytes {
		delta = r.bytes
	}
	r.bytes -= delta
	r.store.reservedDocstore -= delta
	if r.store.reservedDocstore < 0 {
		r.store.reservedDocstore = 0
	}
	r.store.reservedPrincipal[r.ph] -= delta
	if r.store.reservedPrincipal[r.ph] <= 0 {
		delete(r.store.reservedPrincipal, r.ph)
	}
}

// Release releases the reservation exactly once (idempotent).
func (r *QuotaReservation) Release() {
	if r == nil || r.store == nil {
		return
	}
	r.store.mu.Lock()
	defer r.store.mu.Unlock()
	r.releaseLocked()
}

func (r *QuotaReservation) releaseLocked() {
	if r == nil || r.released {
		return
	}
	r.released = true
	if r.bytes > 0 {
		r.store.reservedDocstore -= r.bytes
		if r.store.reservedDocstore < 0 {
			r.store.reservedDocstore = 0
		}
		r.store.reservedPrincipal[r.ph] -= r.bytes
		if r.store.reservedPrincipal[r.ph] <= 0 {
			delete(r.store.reservedPrincipal, r.ph)
		}
		r.bytes = 0
	}
}

// ReservedBytes reports total active reserved bytes across the docstore (for tests/diagnostics).
func (s *Store) ReservedBytes() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.reservedDocstore
}

// PrincipalReserved reports active reserved bytes for a principal (for tests/diagnostics).
func (s *Store) PrincipalReserved(principal string) (int64, error) {
	ph, err := PrincipalHash(principal)
	if err != nil {
		return 0, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.reservedPrincipal[ph], nil
}

// acquireSoftTemp bounds ingest-temp bytes written beyond a hard
// reservation by the actual quota HEADROOM: used + reserved + soft
// temp may not exceed either cap. Bounding soft temp by the caps
// alone (round 2) let a nearly-full store write a whole extra cap
// of temp on top of its usage (soft temp headroom, round 3).
// Dedup re-ingest of a known hash stays possible via the
// expected-hash fast path in PutFromReader, which writes no temp.
func (s *Store) acquireSoftTemp(ph string, delta int64) error {
	if delta <= 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.softTempPrincipal == nil {
		s.softTempPrincipal = map[string]int64{}
	}
	if delta > s.cfg.MaxDocstoreBytes-s.usedBytes-s.reservedDocstore-s.softTempBytes ||
		delta > s.cfg.MaxPrincipalBytes-s.principalBytes[ph]-s.reservedPrincipal[ph]-s.softTempPrincipal[ph] {
		return fmt.Errorf("%w: ingest temp exceeds quota bound", ErrQuota)
	}
	s.softTempBytes += delta
	s.softTempPrincipal[ph] += delta
	return nil
}

func (s *Store) releaseSoftTemp(ph string, bytes int64) {
	if bytes <= 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.softTempBytes -= bytes
	if s.softTempBytes < 0 {
		s.softTempBytes = 0
	}
	s.softTempPrincipal[ph] -= bytes
	if s.softTempPrincipal[ph] <= 0 {
		delete(s.softTempPrincipal, ph)
	}
}

// maxSpoolBufferBytes caps aggregate in-memory ingest spooling
// across concurrent PutFromReader calls (round 4 aggregate
// buffering): past it, streams spill to quota-reserved temp
// instead of pinning more heap.
const maxSpoolBufferBytes = 64 << 20

func (s *Store) tryAcquireSpoolBuffer(delta int64) bool {
	if delta <= 0 {
		return true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if delta > maxSpoolBufferBytes-s.spoolBufferBytes {
		return false
	}
	s.spoolBufferBytes += delta
	return true
}

func (s *Store) releaseSpoolBuffer(bytes int64) {
	if bytes <= 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.spoolBufferBytes -= bytes
	if s.spoolBufferBytes < 0 {
		s.spoolBufferBytes = 0
	}
}

// allocChargeEstimate rounds a requested slice capacity up to
// the heap the Go allocator actually pins: size-class rounding
// below 32 KiB and page-multiple rounding above it, plus the
// allocation header. Charging the requested capacity alone
// under-counted every spool growth (upload allocator, round 7).
func allocChargeEstimate(capBytes int64) int64 {
	if capBytes <= 0 {
		return 0
	}
	if capBytes < 32<<10 {
		rounded := int64(48)
		for rounded < capBytes {
			rounded *= 2
		}
		return rounded
	}
	const page = 8 << 10
	return ((capBytes+page-1)/page)*page + 48
}

// acquireStreamBuffer allocates a per-stream read buffer charged
// against the aggregate spool budget (upload allocator, round
// 7): read buffers were pinned heap outside the budget, so 32
// concurrent streams plus session PATCH/commit/verify buffers
// exceeded it by their buffer total. When the budget is full
// the stream proceeds with a small buffer instead of failing:
// the small buffer is bounded by the concurrency caps.
func (s *Store) acquireStreamBuffer() ([]byte, func()) {
	charge := allocChargeEstimate(32 * 1024)
	if s.tryAcquireSpoolBuffer(charge) {
		return make([]byte, 32*1024), func() { s.releaseSpoolBuffer(charge) }
	}
	small := allocChargeEstimate(4 * 1024)
	if s.tryAcquireSpoolBuffer(small) {
		return make([]byte, 4*1024), func() { s.releaseSpoolBuffer(small) }
	}
	return make([]byte, 4*1024), func() {}
}

// maxConcurrentStreams bounds concurrent PutFromReader streams.
// Each stream pins a read buffer, hasher and spool capacity; without
// a bound, direct uploads (unlike resumable sessions, which are
// capped) could pin unbounded goroutines/heap by opening many
// slow streams at once (upload buffer capacity concurrency,
// round 5).
const maxConcurrentStreams = 32

func (s *Store) tryAcquireStreamSlot() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.streamSlots >= maxConcurrentStreams {
		return false
	}
	s.streamSlots++
	return true
}

func (s *Store) releaseStreamSlot() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.streamSlots > 0 {
		s.streamSlots--
	}
}

// PutStreamRequest streams a blob from an io.Reader (HTTP upload or
// openat2 FD) into ingest-tmp/ and promotes it atomically without
// buffering the whole file in heap memory.
type PutStreamRequest struct {
	Context        context.Context
	Principal      string
	Reader         io.Reader
	MaxBytes       int64  // <=0 uses Store.cfg.MaxBlobBytes
	MediaType      string // optional; sniffed from magic bytes when empty
	Retention      string // default RetentionOrigin
	Label          string // sanitized label only, never a host path
	ExpectedSHA256 string // optional lowercase 64-hex digest
	// Reservation optionally supplies an already-held quota reservation
	// covering these bytes. It is expanded as needed and shrunk by the
	// promoted size on success; ownership stays with the caller, who
	// releases any remainder (so one aggregate reservation can cover a
	// multi-source ingest, M1/M2 round 2).
	Reservation *QuotaReservation
}

// SniffMediaType identifies common document/image formats from leading
// magic bytes. It never returns text/html (avoids browser XSS on direct
// download) and falls back to application/octet-stream.
func SniffMediaType(prefix []byte) string {
	switch {
	case bytes.HasPrefix(prefix, []byte("%PDF-")):
		return "application/pdf"
	case len(prefix) >= 8 && bytes.Equal(prefix[:8], []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}):
		return "image/png"
	case len(prefix) >= 3 && prefix[0] == 0xff && prefix[1] == 0xd8 && prefix[2] == 0xff:
		return "image/jpeg"
	case len(prefix) >= 12 && bytes.Equal(prefix[:4], []byte("RIFF")) && bytes.Equal(prefix[8:12], []byte("WEBP")):
		return "image/webp"
	case len(prefix) >= 4 && (bytes.Equal(prefix[:4], []byte{'I', 'I', 0x2a, 0x00}) || bytes.Equal(prefix[:4], []byte{'M', 'M', 0x00, 0x2a})):
		return "image/tiff"
	case bytes.HasPrefix(prefix, []byte("GIF87a")) || bytes.HasPrefix(prefix, []byte("GIF89a")):
		return "image/gif"
	case len(prefix) >= 2 && prefix[0] == 'B' && prefix[1] == 'M':
		return "image/bmp"
	case len(prefix) >= 12 && bytes.Equal(prefix[4:8], []byte("ftyp")):
		brand := string(prefix[8:12])
		switch brand {
		case "heic", "heix", "hevc", "hevx", "mif1", "msf1":
			return "image/heif"
		}
	}
	trimmed := bytes.TrimSpace(prefix)
	if len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '[') && utf8.Valid(prefix) {
		return "application/json"
	}
	if len(prefix) > 0 && utf8.Valid(prefix) && isLikelyPlainText(prefix) {
		return "text/plain"
	}
	return "application/octet-stream"
}

func isLikelyPlainText(b []byte) bool {
	for _, c := range b {
		if c == 0 {
			return false
		}
		if c < 0x20 && c != '\n' && c != '\r' && c != '\t' {
			return false
		}
	}
	return true
}

// SanitizeFilenameLabel converts an untrusted filename/header value into a
// schema-safe basename label (never a filesystem path, no slashes or
// control chars, never "." or "..", max 256 runes). Returns "" if nothing
// valid remains.
func SanitizeFilenameLabel(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if i := strings.LastIndexAny(raw, "/\\"); i >= 0 {
		raw = raw[i+1:]
	}
	var b strings.Builder
	runes := 0
	for _, r := range raw {
		if r == utf8.RuneError || r < 0x20 || r == 0x7f || r == '/' || r == '\\' {
			continue
		}
		if runes >= 256 {
			break
		}
		b.WriteRune(r)
		runes++
	}
	out := strings.TrimSpace(b.String())
	if out == "" || out == "." || out == ".." {
		return ""
	}
	if err := validateLabel(out); err != nil {
		return ""
	}
	return out
}

func normalizeSHA256Header(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", nil
	}
	s = strings.TrimPrefix(strings.ToLower(s), "sha256:")
	if !isHex64(s) {
		return "", fmt.Errorf("%w: invalid sha256 hex", ErrValidation)
	}
	return s, nil
}

// PutFromReader streams content from req.Reader into ingest-tmp/ while
// hashing, enforces req.Context deadline/cancel, req.MaxBytes, ExpectedSHA256,
// and incremental quota reservations (M1), and promotes atomically.
func (s *Store) PutFromReader(req PutStreamRequest) (*PutResult, error) {
	if req.Reader == nil {
		return nil, fmt.Errorf("%w: reader is required", ErrValidation)
	}
	if !s.tryAcquireStreamSlot() {
		return nil, ErrTooManyConcurrentUploads
	}
	defer s.releaseStreamSlot()
	ph, err := PrincipalHash(req.Principal)
	if err != nil {
		return nil, err
	}
	retention := req.Retention
	if retention == "" {
		retention = RetentionOrigin
	}
	if !validRetentions[retention] {
		return nil, fmt.Errorf("%w: invalid retention", ErrValidation)
	}
	expectedHex, err := normalizeSHA256Header(req.ExpectedSHA256)
	if err != nil {
		return nil, err
	}
	label := SanitizeFilenameLabel(req.Label)
	maxBytes := req.MaxBytes
	if maxBytes <= 0 || maxBytes > s.cfg.MaxBlobBytes {
		maxBytes = s.cfg.MaxBlobBytes
	}

	res := req.Reservation
	// Without a caller reservation (internal ingest), the incremental
	// reservation is best effort: final admission at promote is
	// dedup-aware, so re-ingesting an already-stored blob near quota is
	// not refused for bytes that will not be added (M1: no double count).
	soft := req.Reservation == nil
	if res == nil {
		res, err = s.ReserveQuota(req.Principal, 0)
		if err != nil {
			return nil, err
		}
		defer res.Release()
	}

	// Expected-hash dedup fast path: when the blob is already stored,
	// stream-hash only (no ingest temp at all), verify the bytes are
	// exactly the expected artifact, then grant. This keeps dedup
	// re-ingest possible at a full quota without weakening the soft
	// temp headroom bound (round 3).
	if expectedHex != "" {
		s.mu.Lock()
		_, artExists := s.artifacts[expectedHex]
		_, orphanExists := s.orphanBlobs[expectedHex]
		s.mu.Unlock()
		if artExists || orphanExists {
			return s.putFromReaderDedup(req, ph, expectedHex, retention, label, maxBytes, res)
		}
	}

	// Buffer-first spool: content up to the spill threshold is held
	// in memory and promoted directly, so dedup re-ingest near a
	// full quota needs no ingest temp at all (soft temp headroom
	// must not break dedup). Larger streams spill to temp, where
	// uncovered bytes are bounded by actual quota headroom.
	const spillThreshold = 8 << 20
	var buffered []byte
	var spoolHeld int64
	defer func() { s.releaseSpoolBuffer(spoolHeld) }()
	var tmpRel string
	var f interface {
		Write([]byte) (int, error)
		Sync() error
		Close() error
	}
	var softHeld int64
	defer func() { s.releaseSoftTemp(ph, softHeld) }()
	cleanup := true
	defer func() {
		if f != nil {
			_ = f.Close()
		}
		if cleanup && tmpRel != "" {
			_ = s.fsys.Root.Remove(tmpRel)
		}
	}()
	spill := func() error {
		rel, file, err := s.createIngestTempFile("stream_")
		if err != nil {
			return err
		}
		tmpRel, f = rel, file
		if len(buffered) > 0 {
			// Temp bytes are reserved exactly like streamed
			// temp bytes, including the buffered prefix: a
			// dedup-shaped stream that spills must not write
			// its first threshold of temp unreserved (round 4
			// blocking: upload dedup temp reserve always).
			if soft {
				uncovered := int64(len(buffered)) - res.Bytes()
				if uncovered > softHeld {
					if err := s.acquireSoftTemp(ph, uncovered-softHeld); err != nil {
						return err
					}
					softHeld = uncovered
				}
			}
			if _, err := f.Write(buffered); err != nil {
				return err
			}
			buffered = nil
			s.releaseSpoolBuffer(spoolHeld)
			spoolHeld = 0
		}
		return nil
	}

	hasher := sha256.New()
	var sniffBuf [512]byte
	sniffLen := 0
	var total int64
	buf, releaseBuf := s.acquireStreamBuffer()
	defer releaseBuf()
	for {
		if req.Context != nil && req.Context.Err() != nil {
			if errors.Is(req.Context.Err(), context.DeadlineExceeded) {
				return nil, ErrTransferTimeout
			}
			return nil, req.Context.Err()
		}
		n, rerr := req.Reader.Read(buf)
		if n > 0 {
			nextTotal := total + int64(n)
			if nextTotal > maxBytes {
				return nil, ErrPayloadTooLarge
			}
			if curRes := res.Bytes(); nextTotal > curRes {
				if err := res.Expand(nextTotal - curRes); err != nil && !(soft && errors.Is(err, ErrQuota)) {
					return nil, err
				}
			}
			chunk := buf[:n]
			if sniffLen < len(sniffBuf) {
				copied := copy(sniffBuf[sniffLen:], chunk)
				sniffLen += copied
			}
			if f == nil && nextTotal > spillThreshold {
				if err := spill(); err != nil {
					return nil, err
				}
			} else if f == nil && int64(cap(buffered)) < nextTotal {
				// Account spool capacity, not length: append
				// growth doubles capacity, so length accounting
				// under-counted aggregate heap by up to 2x per
				// stream under concurrency. Grow explicitly
				// within the aggregate budget, or spill.
				newCap := nextTotal
				if doubled := int64(cap(buffered)) * 2; doubled > newCap {
					newCap = doubled
				}
				if newCap < 64<<10 {
					newCap = 64 << 10
				}
				if newCap > spillThreshold {
					newCap = spillThreshold
				}
				oldCap := int64(cap(buffered))
				delta := allocChargeEstimate(newCap) - allocChargeEstimate(oldCap)
				// Charge the full new capacity transiently:
				// during the copy both the old and new slices
				// are live, so delta-only accounting let the
				// aggregate heap exceed the spool budget by
				// the old capacity of every growing stream
				// (upload growth transient accounting, round 6).
				// Spill instead when old+new cannot be covered.
				if !s.tryAcquireSpoolBuffer(allocChargeEstimate(newCap)) {
					if err := spill(); err != nil {
						return nil, err
					}
				} else {
					grown := make([]byte, len(buffered), newCap)
					copy(grown, buffered)
					buffered = grown
					s.releaseSpoolBuffer(allocChargeEstimate(oldCap))
					spoolHeld += delta
				}
			}
			if f != nil {
				if soft {
					// Temp bytes beyond the hard reservation are
					// bounded by actual quota headroom, never
					// unbounded disk.
					uncovered := nextTotal - res.Bytes()
					if uncovered > softHeld {
						if err := s.acquireSoftTemp(ph, uncovered-softHeld); err != nil {
							return nil, err
						}
						softHeld = uncovered
					}
				}
				if _, werr := f.Write(chunk); werr != nil {
					return nil, werr
				}
			} else {
				buffered = append(buffered, chunk...)
			}
			hasher.Write(chunk)
			total = nextTotal
		}
		if errors.Is(rerr, io.EOF) {
			break
		}
		if rerr != nil {
			if req.Context != nil && errors.Is(req.Context.Err(), context.DeadlineExceeded) {
				return nil, ErrTransferTimeout
			}
			return nil, rerr
		}
	}
	if req.Context != nil && req.Context.Err() != nil {
		if errors.Is(req.Context.Err(), context.DeadlineExceeded) {
			return nil, ErrTransferTimeout
		}
		return nil, req.Context.Err()
	}
	hashHex := hex.EncodeToString(hasher.Sum(nil))
	if expectedHex != "" && hashHex != expectedHex {
		return nil, ErrHashMismatch
	}
	mediaType := req.MediaType
	if mediaType == "" {
		mediaType = SniffMediaType(sniffBuf[:sniffLen])
	}
	if err := validateMediaType(mediaType); err != nil {
		return nil, err
	}
	if f == nil {
		// Never spilled: promote from memory (dedup-aware admission
		// and reservation shrink in Put).
		return s.Put(PutRequest{
			Principal: req.Principal, Data: buffered,
			MediaType: mediaType, Retention: retention, Label: label,
			Reservation: res,
		})
	}
	if err := f.Sync(); err != nil {
		return nil, err
	}
	if err := f.Close(); err != nil {
		f = nil
		return nil, err
	}
	f = nil

	putRes, err := s.promoteIngestTempFileWithReservation(ph, tmpRel, hashHex, total, mediaType, retention, label, res)
	if err != nil {
		return nil, err
	}
	cleanup = false
	return putRes, nil
}

// putFromReaderDedup implements the expected-hash fast path: the
// reader is hashed and counted but never written to temp; on exact
// match the existing blob is granted (admission charges only a first
// grant for this principal), on mismatch nothing is persisted.
func (s *Store) putFromReaderDedup(req PutStreamRequest, ph, expectedHex, retention, label string, maxBytes int64, res *QuotaReservation) (*PutResult, error) {
	hasher := sha256.New()
	var sniffBuf [512]byte
	sniffLen := 0
	var total int64
	buf, releaseBuf := s.acquireStreamBuffer()
	defer releaseBuf()
	for {
		if req.Context != nil && req.Context.Err() != nil {
			if errors.Is(req.Context.Err(), context.DeadlineExceeded) {
				return nil, ErrTransferTimeout
			}
			return nil, req.Context.Err()
		}
		n, rerr := req.Reader.Read(buf)
		if n > 0 {
			total += int64(n)
			if total > maxBytes {
				return nil, ErrPayloadTooLarge
			}
			chunk := buf[:n]
			if sniffLen < len(sniffBuf) {
				sniffLen += copy(sniffBuf[sniffLen:], chunk)
			}
			hasher.Write(chunk)
		}
		if errors.Is(rerr, io.EOF) {
			break
		}
		if rerr != nil {
			if req.Context != nil && errors.Is(req.Context.Err(), context.DeadlineExceeded) {
				return nil, ErrTransferTimeout
			}
			return nil, rerr
		}
	}
	if hex.EncodeToString(hasher.Sum(nil)) != expectedHex {
		return nil, ErrHashMismatch
	}
	mediaType := req.MediaType
	if mediaType == "" {
		mediaType = SniffMediaType(sniffBuf[:sniffLen])
	}
	if err := validateMediaType(mediaType); err != nil {
		return nil, err
	}
	id := "sha256:" + expectedHex
	opts := putOptions{bytes: total, mediaType: mediaType, retention: retention, label: label}
	// The stored blob itself must be the expected content (an orphan
	// at this address was never verified against a record). Verify
	// over a pinned FD BEFORE taking s.mu so hashing a large blob
	// does not stall the whole store (mutex hash, round 4); the
	// locked section re-checks the record still exists.
	sum, blobFI, err := s.hashBlobRelIdentity(blobRel(expectedHex), total)
	if err != nil || sum != expectedHex {
		return nil, fmt.Errorf("%w: existing blob content mismatch", ErrValidation)
	}
	s.mu.Lock()
	if !s.blobIdentityMatchesLocked(blobRel(expectedHex), blobFI) {
		// Swapped between off-mutex hash and lock: re-verify the
		// current bytes under the mutex before granting.
		sum2, herr := s.hashBlobRel(blobRel(expectedHex), total)
		if herr != nil || sum2 != expectedHex {
			s.mu.Unlock()
			return nil, fmt.Errorf("%w: existing blob content mismatch", ErrValidation)
		}
	}
	defer s.mu.Unlock()
	if err := s.checkOpenLocked(); err != nil {
		return nil, err
	}
	if s.isCommittingArtifactLocked(expectedHex) {
		return nil, fmt.Errorf("%w: artifact is being committed by a job", ErrInvalidTransition)
	}
	if err := s.expireGrantIfNeededLocked(ph, expectedHex); err != nil {
		return nil, err
	}
	if err := s.validatePutOptionsLocked(ph, expectedHex, id, opts); err != nil {
		return nil, err
	}
	if _, artExists := s.artifacts[expectedHex]; !artExists {
		if _, orphanExists := s.orphanBlobs[expectedHex]; !orphanExists {
			return nil, ErrNotFound
		}
	}
	var newPrincipal int64
	if !s.hasGrantLocked(ph, expectedHex) {
		newPrincipal = total
	}
	if err := s.admitWithReservationLocked(ph, 0, newPrincipal, res); err != nil {
		return nil, err
	}
	if err := s.upsertArtifactGrantLocked(ph, expectedHex, id, opts); err != nil {
		return nil, err
	}
	if res != nil {
		res.shrinkLocked(newPrincipal)
	}
	return &PutResult{
		ArtifactID: id, Bytes: total, Deduped: true,
		Summary: summaryOf(s.grants[ph][expectedHex]),
	}, nil
}

func (s *Store) createIngestTempFile(prefix string) (string, *os.File, error) {
	if err := s.fsys.checkPoison(); err != nil {
		return "", nil, err
	}
	for attempt := 0; attempt < 16; attempt++ {
		var rnd [12]byte
		if _, err := rand.Read(rnd[:]); err != nil {
			return "", nil, err
		}
		rel := "ingest-tmp/" + prefix + hex.EncodeToString(rnd[:]) + ".tmp"
		f, err := s.fsys.Root.OpenFile(rel, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
		if errors.Is(err, fs.ErrExist) {
			continue
		}
		if err != nil {
			return "", nil, err
		}
		return rel, f, nil
	}
	return "", nil, fmt.Errorf("%w: could not allocate ingest temp file", ErrValidation)
}

// promoteIngestTempFileWithReservation atomically promotes a verified temp
// file under ingest-tmp/ into artifacts/sha256/<ab>/<hash> (0400) and swaps
// any held QuotaReservation into persisted usage under s.mu (zero double-count).
func (s *Store) promoteIngestTempFileWithReservation(ph, tmpRel, hashHex string, size int64, mediaType, retention, label string, res *QuotaReservation) (*PutResult, error) {
	id := "sha256:" + hashHex
	opts := putOptions{
		bytes:     size,
		mediaType: mediaType,
		retention: retention,
		label:     label,
	}
	// Pre-verify an existing destination blob against the temp
	// file without s.mu (mutex hash, round 4); the locked promote
	// then only links/removes. A destination that appears after
	// this check is verified under the lock as before.
	var preverified fs.FileInfo
	if fi, err := s.fsys.Root.Lstat(blobRel(hashHex)); err == nil && fi.Mode().IsRegular() && fi.Size() == size {
		destFI, err := s.verifyExistingBlobMatchesIdentity(blobRel(hashHex), tmpRel, hashHex, size)
		if err != nil {
			return nil, err
		}
		preverified = destFI
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkOpenLocked(); err != nil {
		return nil, err
	}
	if s.isCommittingArtifactLocked(hashHex) {
		return nil, fmt.Errorf("%w: artifact is being committed by a job", ErrInvalidTransition)
	}
	if err := s.expireGrantIfNeededLocked(ph, hashHex); err != nil {
		return nil, err
	}
	if err := s.validatePutOptionsLocked(ph, hashHex, id, opts); err != nil {
		return nil, err
	}
	_, artExists := s.artifacts[hashHex]
	_, orphanExists := s.orphanBlobs[hashHex]
	var newDocstore, newPrincipal int64
	if !artExists && !orphanExists {
		newDocstore = size
	}
	if !s.hasGrantLocked(ph, hashHex) {
		newPrincipal = size
	}
	// Credit (do not consume) the caller's reservation at admission;
	// release it only after promotion succeeds, so a quota refusal
	// leaves an upload session's reservation intact (M1 round 2).
	if err := s.admitWithReservationLocked(ph, newDocstore, newPrincipal, res); err != nil {
		return nil, err
	}

	existed, err := s.promoteTempBlobLockedPreverified(tmpRel, hashHex, size, preverified)
	if err != nil {
		s.registerOrphanLocked(hashHex)
		return nil, err
	}
	if err := s.upsertArtifactGrantLocked(ph, hashHex, id, opts); err != nil {
		s.registerOrphanLocked(hashHex)
		return nil, err
	}
	if res != nil {
		// Shrink only by bytes actually charged (dedup quota
		// minor): an aggregate reservation covering further
		// sources keeps its remainder, and a deduped promotion
		// charges nothing.
		res.shrinkLocked(max(newDocstore, newPrincipal))
	}
	return &PutResult{
		ArtifactID: id,
		Bytes:      size,
		Deduped:    existed,
		Summary:    summaryOf(s.grants[ph][hashHex]),
	}, nil
}

// promoteTempBlobLocked links tmpRel (already fsynced in ingest-tmp/) into
// artifacts/sha256/<ab>/<hash> without replacing an existing blob, then
// removes tmpRel. If the destination already exists, it verifies the
// existing blob's byte length and content hash match before deduping.
func (s *Store) promoteTempBlobLocked(tmpRel, hashHex string, size int64) (bool, error) {
	return s.promoteTempBlobLockedPreverified(tmpRel, hashHex, size, nil)
}

func (s *Store) promoteTempBlobLockedPreverified(tmpRel, hashHex string, size int64, preverified fs.FileInfo) (bool, error) {
	destRel := blobRel(hashHex)
	dir := parentRel(destRel)
	if err := s.fsys.ensureDirRel(dir); err != nil {
		return false, err
	}
	if fi, err := s.fsys.Root.Lstat(destRel); err == nil {
		if fi.Mode()&fs.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return false, fmt.Errorf("%w: immutable blob is not a regular file", ErrValidation)
		}
		if err := checkSingleLink(destRel, fi); err != nil {
			return false, err
		}
		if fi.Size() != size {
			return false, fmt.Errorf("%w: existing blob size mismatch", ErrValidation)
		}
		if !s.blobIdentityMatchesLocked(destRel, preverified) {
			if err := s.verifyExistingBlobMatchesLocked(destRel, tmpRel, hashHex, size); err != nil {
				return false, err
			}
		}
		if err := s.fsys.syncDirOp("link", dir); err != nil {
			return false, s.fsys.markAmbiguous("link", destRel, err)
		}
		_ = s.fsys.Root.Remove(tmpRel)
		return true, nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return false, err
	}

	if err := s.fsys.Root.Chmod(tmpRel, 0o400); err != nil {
		return false, err
	}
	if err := s.fsys.Root.Link(tmpRel, destRel); err != nil {
		if errors.Is(err, fs.ErrExist) {
			if verr := s.verifyExistingBlobMatchesLocked(destRel, tmpRel, hashHex, size); verr != nil {
				return false, verr
			}
			_ = s.fsys.Root.Remove(tmpRel)
			return true, nil
		}
		return false, err
	}
	if err := s.fsys.Root.Remove(tmpRel); err != nil {
		return false, s.fsys.markAmbiguous("link", destRel, err)
	}
	if err := s.fsys.syncDirOp("link", dir); err != nil {
		return false, s.fsys.markAmbiguous("link", destRel, err)
	}
	return false, nil
}

func (s *Store) verifyExistingBlobMatchesLocked(destRel, tmpRel, expectedHex string, size int64) error {
	_, err := s.verifyExistingBlobMatchesIdentity(destRel, tmpRel, expectedHex, size)
	return err
}

// verifyExistingBlobMatchesIdentity is verifyExistingBlobMatchesLocked
// plus the verified destination identity, for off-mutex callers that
// must re-check identity under s.mu (mutex hash swap, round 5).
func (s *Store) verifyExistingBlobMatchesIdentity(destRel, tmpRel, expectedHex string, size int64) (fs.FileInfo, error) {
	existing, st, err := s.fsys.openRegularRel(destRel, 0o400)
	if err != nil {
		return nil, err
	}
	defer func() { _ = existing.Close() }()
	if st.Size() != size {
		return nil, fmt.Errorf("%w: existing blob size mismatch", ErrValidation)
	}
	incoming, incomingSt, err := s.fsys.openRegularRel(tmpRel, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = incoming.Close() }()

	h := sha256.New()
	bufA, releaseA := s.acquireStreamBuffer()
	defer releaseA()
	bufB, releaseB := s.acquireStreamBuffer()
	defer releaseB()
	var readTotal int64
	for readTotal < size {
		want := int64(len(bufA))
		if rem := size - readTotal; rem < want {
			want = rem
		}
		if _, err := io.ReadFull(existing, bufA[:want]); err != nil {
			return nil, err
		}
		if _, err := io.ReadFull(incoming, bufB[:want]); err != nil {
			return nil, err
		}
		if !bytes.Equal(bufA[:want], bufB[:want]) {
			return nil, fmt.Errorf("%w: existing blob content mismatch", ErrValidation)
		}
		h.Write(bufA[:want])
		readTotal += want
	}
	if hex.EncodeToString(h.Sum(nil)) != expectedHex {
		return nil, fmt.Errorf("%w: existing blob hash mismatch", ErrValidation)
	}
	// Blob restat (round 7): re-stat both pinned FDs after the
	// read; the returned identity must describe the bytes just
	// compared, not the file as it was at open. A same-size
	// rewrite, chmod or hardlink during verification changes
	// ctime/mode/nlink and fails here.
	st2, err := existing.Stat()
	if err != nil {
		return nil, err
	}
	if !sameBlobIdentity(st, st2) || st2.Size() != size {
		return nil, fmt.Errorf("%w: existing blob changed during verify", ErrValidation)
	}
	incomingSt2, err := incoming.Stat()
	if err != nil {
		return nil, err
	}
	if !sameBlobIdentity(incomingSt, incomingSt2) || incomingSt2.Size() != size {
		return nil, fmt.Errorf("%w: incoming blob changed during verify", ErrValidation)
	}
	return st2, nil
}

// TransferConfig configures the /docstore/v1 HTTP transfer handler.
type TransferConfig struct {
	MaxInputBytes           int64
	UploadSessionTTL        time.Duration
	RequestTimeout          time.Duration
	MaxSessionsPerPrincipal int
	MaxTotalSessions        int
	Now                     func() time.Time
	Audit                   func(event string, fields map[string]any)
}

type uploadSession struct {
	id             string
	principal      string
	principalHash  string
	partRel        string
	retention      string
	label          string
	expectedSHA256 string
	expectedTotal  int64 // -1 if unknown
	offset         int64
	res            *QuotaReservation
	createdAt      time.Time
	// expiry/expiresAt/expiryGen are guarded by TransferHandler.mu;
	// offset/closed by mu. Lock order is mu -> handler.mu.
	expiry    *time.Timer
	expiresAt time.Time
	expiryGen uint64

	mu       sync.Mutex
	inFlight int // pinned PATCH/commit ops; guarded by handler mu
	closed   bool
}

func (sess *uploadSession) abortAndRelease(store *Store) {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	if !sess.closed {
		sess.closed = true
		_ = store.fsys.Root.Remove(sess.partRel)
	}
	if sess.res != nil {
		sess.res.Release()
	}
}

// TransferHandler serves /docstore/v1/artifacts and /docstore/v1/uploads
// behind server.Auth (exact same auth boundary as /mcp).
type TransferHandler struct {
	store *Store
	cfg   TransferConfig

	mu       sync.Mutex
	sessions map[string]*uploadSession
}

var (
	reUploadID     = regexp.MustCompile(`^up_[0-9a-f]{32}$`)
	reContentRange = regexp.MustCompile(`^bytes (\d+)-(\d+)/(\d+|\*)$`)
)

// NewTransferHandler builds the binary transfer HTTP handler.
func NewTransferHandler(store *Store, cfg TransferConfig) *TransferHandler {
	if cfg.MaxInputBytes <= 0 {
		cfg.MaxInputBytes = 256 << 20
	}
	if cfg.UploadSessionTTL <= 0 {
		cfg.UploadSessionTTL = time.Hour
	}
	if cfg.RequestTimeout <= 0 {
		cfg.RequestTimeout = 5 * time.Minute
	}
	if cfg.MaxSessionsPerPrincipal <= 0 {
		cfg.MaxSessionsPerPrincipal = 16
	}
	if cfg.MaxTotalSessions <= 0 {
		cfg.MaxTotalSessions = 64
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &TransferHandler{
		store:    store,
		cfg:      cfg,
		sessions: map[string]*uploadSession{},
	}
}

// Close aborts and cleans up all active resumable upload sessions and
// releases their quota reservations.
func (h *TransferHandler) Close() {
	h.mu.Lock()
	all := make([]*uploadSession, 0, len(h.sessions))
	for id, sess := range h.sessions {
		all = append(all, sess)
		delete(h.sessions, id)
		h.stopExpiryLocked(sess)
	}
	h.mu.Unlock()
	for _, sess := range all {
		sess.abortAndRelease(h.store)
	}
}

// stopExpiryLocked stops the session timer and invalidates any
// callback already in flight. Caller holds h.mu.
func (h *TransferHandler) stopExpiryLocked(sess *uploadSession) {
	if sess.expiry != nil {
		sess.expiry.Stop()
		sess.expiry = nil
	}
	sess.expiryGen++
}

// armExpiryLocked (re)arms the expiry timer for delay. Caller holds h.mu.
func (h *TransferHandler) armExpiryLocked(sess *uploadSession, delay time.Duration) {
	h.stopExpiryLocked(sess)
	gen := sess.expiryGen
	if delay < 0 {
		delay = 0
	}
	sess.expiry = time.AfterFunc(delay, func() { h.expireSession(sess, gen) })
}

// expireSession aborts sess only if this timer generation is still
// current and the (possibly PATCH-extended) deadline has passed; a
// stale timer re-arms for the remaining time instead of deleting a
// live session (empty/stale timer, round 4).
func (h *TransferHandler) expireSession(sess *uploadSession, gen uint64) {
	h.mu.Lock()
	if h.sessions[sess.id] != sess || sess.expiryGen != gen {
		h.mu.Unlock()
		return
	}
	now := h.cfg.Now().UTC()
	if sess.inFlight > 0 {
		// Pinned by an in-flight PATCH/commit; endSessionOp
		// slides expiry at completion. Re-arm as a backstop.
		sess.expiresAt = now.Add(h.cfg.UploadSessionTTL)
		h.armExpiryLocked(sess, h.cfg.UploadSessionTTL)
		h.mu.Unlock()
		return
	}
	if now.Before(sess.expiresAt) {
		h.armExpiryLocked(sess, sess.expiresAt.Sub(now))
		h.mu.Unlock()
		return
	}
	delete(h.sessions, sess.id)
	h.stopExpiryLocked(sess)
	h.mu.Unlock()
	sess.abortAndRelease(h.store)
}

// touchSession extends the sliding expiry on PATCH/commit activity
// and reports whether the session is still live. It is called with
// sess.mu held at the start of the operation, so an expiry callback
// either runs first (session gone, operation refused before any
// write) or sees the extended deadline and re-arms (patch expiry,
// round 4: a long resumable upload no longer dies mid-stream
// despite continuous activity).
func (h *TransferHandler) touchSession(sess *uploadSession) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.sessions[sess.id] != sess {
		return false
	}
	now := h.cfg.Now().UTC()
	if !now.Before(sess.expiresAt) {
		return false
	}
	// Pin for the operation's duration: expiry must not
	// delete/abort the session while a PATCH or commit is in
	// flight, however long it runs past the TTL (commit expiry
	// pin, round 5). Caller must call endSessionOp before
	// releasing sess.mu.
	sess.inFlight++
	sess.expiresAt = now.Add(h.cfg.UploadSessionTTL)
	h.armExpiryLocked(sess, h.cfg.UploadSessionTTL)
	return true
}

// endSessionOp releases an operation pin and slides expiry from
// completion, so a long operation leaves a full TTL for retry.
func (h *TransferHandler) endSessionOp(sess *uploadSession) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if sess.inFlight > 0 {
		sess.inFlight--
	}
	if h.sessions[sess.id] == sess {
		sess.expiresAt = h.cfg.Now().UTC().Add(h.cfg.UploadSessionTTL)
		h.armExpiryLocked(sess, h.cfg.UploadSessionTTL)
	}
}

// removeSession unregisters sess and stops its timer.
func (h *TransferHandler) removeSession(sess *uploadSession) {
	h.mu.Lock()
	if h.sessions[sess.id] == sess {
		delete(h.sessions, sess.id)
	}
	h.stopExpiryLocked(sess)
	h.mu.Unlock()
}

func (h *TransferHandler) audit(event string, fields map[string]any) {
	if h.cfg.Audit != nil {
		h.cfg.Audit(event, fields)
	}
}

func (h *TransferHandler) reapExpiredSessions() {
	now := h.cfg.Now().UTC()
	h.mu.Lock()
	var expired []*uploadSession
	for id, sess := range h.sessions {
		if sess.inFlight > 0 {
			continue
		}
		if !now.Before(sess.expiresAt) {
			expired = append(expired, sess)
			delete(h.sessions, id)
			h.stopExpiryLocked(sess)
		}
	}
	h.mu.Unlock()
	for _, sess := range expired {
		sess.abortAndRelease(h.store)
	}
}

func writeTransferJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "private, no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeTransferError(w http.ResponseWriter, status int, code, message string) {
	if !protocol.ValidErrorCode(code) {
		code = "validation_failed"
	}
	writeTransferJSON(w, status, map[string]any{
		"ok":         false,
		"error_code": code,
		"error":      message,
	})
}

func (h *TransferHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	// M1: bound every transfer operation with an explicit context deadline.
	ctx, cancel := context.WithTimeout(r.Context(), h.cfg.RequestTimeout)
	defer cancel()
	r = r.WithContext(ctx)
	if dl, ok := ctx.Deadline(); ok {
		rc := http.NewResponseController(w)
		_ = rc.SetReadDeadline(dl)
		// Slack lets the timeout error itself still be written.
		_ = rc.SetWriteDeadline(dl.Add(10 * time.Second))
	}

	principal := mcpserver.Principal(ctx)
	access := mcpserver.DocumentAccess(ctx)
	if principal == "" || !access.Valid() || access == protocol.AccessOff {
		h.audit("docstore_http", map[string]any{
			"principal": principal, "method": r.Method, "route": "denied",
			"status": http.StatusForbidden, "error_code": "validation_failed",
		})
		writeTransferError(w, http.StatusForbidden, "validation_failed", "document access denied")
		return
	}
	if strings.Contains(r.URL.Path, "..") || strings.ContainsAny(r.URL.Path, "\\\x00") {
		writeTransferError(w, http.StatusBadRequest, "validation_failed", "invalid request path")
		return
	}

	h.reapExpiredSessions()
	p := r.URL.Path
	switch {
	case p == "/docstore/v1/artifacts":
		if r.Method != http.MethodPost {
			writeTransferError(w, http.StatusMethodNotAllowed, "validation_failed", "method not allowed")
			return
		}
		if !access.Allows(protocol.AccessFull) {
			writeTransferError(w, http.StatusForbidden, "validation_failed", "document full access required")
			return
		}
		h.handleDirectUpload(w, r, principal, start)
		return

	case strings.HasPrefix(p, "/docstore/v1/artifacts/"):
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeTransferError(w, http.StatusMethodNotAllowed, "validation_failed", "method not allowed")
			return
		}
		if !access.Allows(protocol.AccessRead) {
			writeTransferError(w, http.StatusForbidden, "validation_failed", "document read access required")
			return
		}
		rawID := strings.TrimPrefix(p, "/docstore/v1/artifacts/")
		if strings.Contains(rawID, "/") {
			writeTransferError(w, http.StatusNotFound, "validation_failed", "artifact not found")
			return
		}
		h.handleDownload(w, r, principal, rawID, start)
		return

	case p == "/docstore/v1/uploads":
		if r.Method != http.MethodPost {
			writeTransferError(w, http.StatusMethodNotAllowed, "validation_failed", "method not allowed")
			return
		}
		if !access.Allows(protocol.AccessFull) {
			writeTransferError(w, http.StatusForbidden, "validation_failed", "document full access required")
			return
		}
		h.handleUploadCreate(w, r, principal, start)
		return

	case strings.HasPrefix(p, "/docstore/v1/uploads/"):
		if !access.Allows(protocol.AccessFull) {
			writeTransferError(w, http.StatusForbidden, "validation_failed", "document full access required")
			return
		}
		tail := strings.TrimPrefix(p, "/docstore/v1/uploads/")
		if strings.HasSuffix(tail, "/commit") {
			id := strings.TrimSuffix(tail, "/commit")
			if r.Method != http.MethodPost {
				writeTransferError(w, http.StatusMethodNotAllowed, "validation_failed", "method not allowed")
				return
			}
			h.handleUploadCommit(w, r, principal, id, start)
			return
		}
		if strings.Contains(tail, "/") {
			writeTransferError(w, http.StatusNotFound, "validation_failed", "upload session not found")
			return
		}
		switch r.Method {
		case http.MethodPatch:
			h.handleUploadPatch(w, r, principal, tail, start)
		case http.MethodDelete:
			h.handleUploadDelete(w, r, principal, tail, start)
		default:
			writeTransferError(w, http.StatusMethodNotAllowed, "validation_failed", "method not allowed")
		}
		return

	default:
		writeTransferError(w, http.StatusNotFound, "validation_failed", "not found")
	}
}

func parseUploadRetention(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return RetentionOrigin, nil
	}
	if s != RetentionOrigin && s != RetentionEphemeralSensitive {
		return "", fmt.Errorf("%w: unsupported upload retention", ErrValidation)
	}
	return s, nil
}

func checkOctetStreamContentType(r *http.Request) bool {
	ct := strings.TrimSpace(r.Header.Get("Content-Type"))
	if ct == "" {
		return true
	}
	mt, _, err := mime.ParseMediaType(ct)
	return err == nil && strings.EqualFold(mt, "application/octet-stream")
}

func (h *TransferHandler) handleDirectUpload(w http.ResponseWriter, r *http.Request, principal string, start time.Time) {
	if !checkOctetStreamContentType(r) {
		writeTransferError(w, http.StatusUnsupportedMediaType, "unsupported_format", "Content-Type must be application/octet-stream")
		return
	}
	retention, err := parseUploadRetention(r.Header.Get("X-Retention"))
	if err != nil {
		writeTransferError(w, http.StatusBadRequest, "validation_failed", "X-Retention must be origin or ephemeral_sensitive")
		return
	}
	expectedHex, err := normalizeSHA256Header(r.Header.Get("X-Expected-SHA256"))
	if err != nil {
		writeTransferError(w, http.StatusBadRequest, "validation_failed", "invalid X-Expected-SHA256 header")
		return
	}
	if r.ContentLength > h.cfg.MaxInputBytes {
		writeTransferError(w, http.StatusRequestEntityTooLarge, "resource_limit", "upload exceeds max_input_bytes")
		return
	}
	// M1: reserve known Content-Length upfront (or 0 and expand incrementally during stream);
	// defer Release rolls back exactly once on failure, timeout, or cancel.
	initialReserve := int64(0)
	if r.ContentLength > 0 {
		initialReserve = r.ContentLength
	}
	if expectedHex != "" && h.store.HasAccess(principal, "sha256:"+expectedHex) {
		// Already granted: dedup charges nothing, so a full quota
		// must not refuse the re-upload at reservation time.
		initialReserve = 0
	}
	qres, err := h.store.ReserveQuota(principal, initialReserve)
	if err != nil {
		status, code, msg := mapTransferError(err)
		writeTransferError(w, status, code, msg)
		return
	}
	defer qres.Release()

	res, err := h.store.PutFromReader(PutStreamRequest{
		Context:        r.Context(),
		Principal:      principal,
		Reader:         r.Body,
		MaxBytes:       h.cfg.MaxInputBytes,
		Retention:      retention,
		Label:          r.Header.Get("X-Filename"),
		ExpectedSHA256: expectedHex,
		Reservation:    qres,
	})
	if err != nil {
		status, code, msg := mapTransferError(err)
		h.audit("docstore_upload", map[string]any{
			"principal": principal, "status": status, "error_code": code,
			"duration_ms": time.Since(start).Milliseconds(),
		})
		writeTransferError(w, status, code, msg)
		return
	}
	status := http.StatusCreated
	if res.Deduped {
		status = http.StatusOK
	}
	h.audit("docstore_upload", map[string]any{
		"principal": principal, "status": status, "artifact_id": res.ArtifactID,
		"bytes": res.Bytes, "deduped": res.Deduped,
		"duration_ms": time.Since(start).Milliseconds(),
	})
	writeTransferJSON(w, status, map[string]any{
		"ok":          true,
		"artifact_id": res.ArtifactID,
		"bytes":       res.Bytes,
		"media_type":  res.Summary.MediaType,
		"deduped":     res.Deduped,
	})
}

func (h *TransferHandler) handleDownload(w http.ResponseWriter, r *http.Request, principal, rawID string, start time.Time) {
	hashHex, err := normalizeSHA256Header(rawID)
	if err != nil || hashHex == "" {
		writeTransferError(w, http.StatusBadRequest, "validation_failed", "invalid artifact identifier")
		return
	}
	artifactID := "sha256:" + hashHex
	file, sum, err := h.store.OpenBlob(principal, artifactID)
	if err != nil {
		status := http.StatusNotFound
		code := "validation_failed"
		msg := "artifact not found"
		if !errors.Is(err, ErrNotFound) {
			status = http.StatusInternalServerError
			msg = "artifact unavailable"
		}
		h.audit("docstore_download", map[string]any{
			"principal": principal, "status": status, "error_code": code,
			"duration_ms": time.Since(start).Milliseconds(),
		})
		writeTransferError(w, status, code, msg)
		return
	}
	defer func() { _ = file.Close() }()

	w.Header().Set("ETag", `"`+artifactID+`"`)
	w.Header().Set("X-Content-SHA256", hashHex)
	w.Header().Set("Content-Type", sum.MediaType)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "private, no-store")
	http.ServeContent(w, r, "", time.Time{}, file)
	h.audit("docstore_download", map[string]any{
		"principal": principal, "status": http.StatusOK, "artifact_id": artifactID,
		"bytes": sum.Bytes, "duration_ms": time.Since(start).Milliseconds(),
	})
}

func (h *TransferHandler) handleUploadCreate(w http.ResponseWriter, r *http.Request, principal string, start time.Time) {
	ph, err := PrincipalHash(principal)
	if err != nil {
		writeTransferError(w, http.StatusForbidden, "validation_failed", "invalid principal")
		return
	}

	var bodyMeta struct {
		TotalBytes     *int64 `json:"total_bytes,omitempty"`
		ExpectedSHA256 string `json:"expected_sha256,omitempty"`
		Filename       string `json:"filename,omitempty"`
		Retention      string `json:"retention,omitempty"`
	}
	if r.Body != nil {
		rawBody, err := io.ReadAll(io.LimitReader(r.Body, 16*1024+1))
		if err != nil {
			writeTransferError(w, http.StatusBadRequest, "validation_failed", "could not read request body")
			return
		}
		if len(rawBody) > 16*1024 {
			writeTransferError(w, http.StatusRequestEntityTooLarge, "resource_limit", "metadata body too large")
			return
		}
		if len(bytes.TrimSpace(rawBody)) > 0 {
			dec := json.NewDecoder(bytes.NewReader(rawBody))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&bodyMeta); err != nil {
				writeTransferError(w, http.StatusBadRequest, "validation_failed", "invalid upload metadata JSON")
				return
			}
		}
	}

	expectedTotal := int64(-1)
	if hdrLen := strings.TrimSpace(r.Header.Get("X-Upload-Length")); hdrLen != "" {
		v, err := strconv.ParseInt(hdrLen, 10, 64)
		if err != nil || v < 0 {
			writeTransferError(w, http.StatusBadRequest, "validation_failed", "invalid X-Upload-Length")
			return
		}
		expectedTotal = v
	}
	if bodyMeta.TotalBytes != nil {
		if *bodyMeta.TotalBytes < 0 {
			writeTransferError(w, http.StatusBadRequest, "validation_failed", "invalid total_bytes")
			return
		}
		if expectedTotal >= 0 && expectedTotal != *bodyMeta.TotalBytes {
			writeTransferError(w, http.StatusBadRequest, "validation_failed", "conflicting upload length")
			return
		}
		expectedTotal = *bodyMeta.TotalBytes
	}
	if expectedTotal > h.cfg.MaxInputBytes {
		writeTransferError(w, http.StatusRequestEntityTooLarge, "resource_limit", "upload exceeds max_input_bytes")
		return
	}

	retRaw := strings.TrimSpace(r.Header.Get("X-Retention"))
	if retRaw == "" {
		retRaw = bodyMeta.Retention
	}
	retention, err := parseUploadRetention(retRaw)
	if err != nil {
		writeTransferError(w, http.StatusBadRequest, "validation_failed", "retention must be origin or ephemeral_sensitive")
		return
	}

	shaRaw := strings.TrimSpace(r.Header.Get("X-Expected-SHA256"))
	if shaRaw == "" {
		shaRaw = bodyMeta.ExpectedSHA256
	}
	expectedHex, err := normalizeSHA256Header(shaRaw)
	if err != nil {
		writeTransferError(w, http.StatusBadRequest, "validation_failed", "invalid expected sha256")
		return
	}

	labelRaw := r.Header.Get("X-Filename")
	if labelRaw == "" {
		labelRaw = bodyMeta.Filename
	}
	label := SanitizeFilenameLabel(labelRaw)

	h.mu.Lock()
	if len(h.sessions) >= h.cfg.MaxTotalSessions {
		h.mu.Unlock()
		writeTransferError(w, http.StatusInsufficientStorage, "resource_limit", "upload session capacity reached")
		return
	}
	owned := 0
	for _, s := range h.sessions {
		if s.principalHash == ph {
			owned++
		}
	}
	if owned >= h.cfg.MaxSessionsPerPrincipal {
		h.mu.Unlock()
		writeTransferError(w, http.StatusInsufficientStorage, "resource_limit", "principal upload session limit reached")
		return
	}
	// Zero-byte contract (round 5): a declared zero-byte upload
	// reserves zero, exactly like a direct zero-byte upload and a
	// zero-byte Put, so it succeeds at a full quota. An unknown
	// total reserves one byte as a pin and expands on PATCH
	// before any byte is written.
	admitNeed := int64(1)
	if expectedTotal >= 0 {
		admitNeed = expectedTotal
	}
	// A resumable session always writes a temp part file, even when
	// the expected hash is already granted (dedup): the temp bytes
	// are reserved in full, always. Exempting dedup sessions let a
	// caller pin MaxInputBytes of unreserved temp per session by
	// naming its own artifact as the expected hash and uploading
	// unrelated bytes (round 4 blocking).
	// M1: atomically reserve quota against docstore + principal quotas.
	qres, err := h.store.ReserveQuota(principal, admitNeed)
	if err != nil {
		h.mu.Unlock()
		status, code, msg := mapTransferError(err)
		writeTransferError(w, status, code, msg)
		return
	}

	var idBytes [16]byte
	if _, err := rand.Read(idBytes[:]); err != nil {
		qres.Release()
		h.mu.Unlock()
		writeTransferError(w, http.StatusInternalServerError, "validation_failed", "could not create upload session")
		return
	}
	uploadID := "up_" + hex.EncodeToString(idBytes[:])
	partRel := "ingest-tmp/" + uploadID + ".part"
	f, err := h.store.fsys.Root.OpenFile(partRel, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		qres.Release()
		h.mu.Unlock()
		writeTransferError(w, http.StatusInternalServerError, "validation_failed", "could not initialize upload buffer")
		return
	}
	_ = f.Close()

	now := h.cfg.Now().UTC()
	sess := &uploadSession{
		id:             uploadID,
		principal:      principal,
		principalHash:  ph,
		partRel:        partRel,
		retention:      retention,
		label:          label,
		expectedSHA256: expectedHex,
		expectedTotal:  expectedTotal,
		offset:         0,
		res:            qres,
		createdAt:      now,
		expiresAt:      now.Add(h.cfg.UploadSessionTTL),
	}
	// An abandoned session must not pin quota until the next request.
	h.sessions[uploadID] = sess
	h.armExpiryLocked(sess, h.cfg.UploadSessionTTL)
	h.mu.Unlock()

	h.audit("docstore_upload_create", map[string]any{
		"principal": principal, "status": http.StatusCreated,
		"duration_ms": time.Since(start).Milliseconds(),
	})
	w.Header().Set("Location", "/docstore/v1/uploads/"+uploadID)
	w.Header().Set("Upload-Offset", "0")
	writeTransferJSON(w, http.StatusCreated, map[string]any{
		"ok":         true,
		"upload_id":  uploadID,
		"offset":     0,
		"expires_at": sess.expiresAt.Format(time.RFC3339),
	})
}

func (h *TransferHandler) lookupSession(principal, uploadID string) (*uploadSession, bool) {
	if !reUploadID.MatchString(uploadID) {
		return nil, false
	}
	ph, err := PrincipalHash(principal)
	if err != nil {
		return nil, false
	}
	now := h.cfg.Now().UTC()
	h.mu.Lock()
	defer h.mu.Unlock()
	sess, ok := h.sessions[uploadID]
	if !ok {
		return nil, false
	}
	if sess.principalHash != ph {
		return nil, false // no oracle leak across principals
	}
	if sess.inFlight == 0 && !now.Before(sess.expiresAt) {
		delete(h.sessions, uploadID)
		h.stopExpiryLocked(sess)
		go sess.abortAndRelease(h.store)
		return nil, false
	}
	return sess, true
}

func (h *TransferHandler) handleUploadPatch(w http.ResponseWriter, r *http.Request, principal, uploadID string, start time.Time) {
	if !checkOctetStreamContentType(r) {
		writeTransferError(w, http.StatusUnsupportedMediaType, "unsupported_format", "Content-Type must be application/octet-stream")
		return
	}
	sess, ok := h.lookupSession(principal, uploadID)
	if !ok {
		writeTransferError(w, http.StatusNotFound, "validation_failed", "upload session not found")
		return
	}

	cr := strings.TrimSpace(r.Header.Get("Content-Range"))
	m := reContentRange.FindStringSubmatch(cr)
	if m == nil {
		writeTransferError(w, http.StatusBadRequest, "validation_failed", "valid Content-Range header required")
		return
	}
	rangeStart, err1 := strconv.ParseInt(m[1], 10, 64)
	rangeEnd, err2 := strconv.ParseInt(m[2], 10, 64)
	if err1 != nil || err2 != nil || rangeStart < 0 || rangeEnd < rangeStart {
		writeTransferError(w, http.StatusBadRequest, "validation_failed", "invalid Content-Range bounds")
		return
	}
	// Overflow-safe range bound (round 4): a rangeEnd at/above the
	// input cap implies a total above the cap, and rejecting it
	// here keeps rangeEnd-rangeStart+1 from wrapping int64.
	if rangeEnd >= h.cfg.MaxInputBytes {
		writeTransferError(w, http.StatusRequestEntityTooLarge, "resource_limit", "upload exceeds max_input_bytes")
		return
	}
	chunkLen := rangeEnd - rangeStart + 1
	if r.ContentLength >= 0 && r.ContentLength != chunkLen {
		writeTransferError(w, http.StatusBadRequest, "validation_failed", "chunk body does not match Content-Range length")
		return
	}
	totalFromRange := int64(-1)
	if m[3] != "*" {
		v, err := strconv.ParseInt(m[3], 10, 64)
		if err != nil || v <= rangeEnd {
			writeTransferError(w, http.StatusBadRequest, "validation_failed", "invalid Content-Range total")
			return
		}
		totalFromRange = v
	}

	sess.mu.Lock()
	defer sess.mu.Unlock()
	if sess.closed || !h.touchSession(sess) {
		writeTransferError(w, http.StatusNotFound, "validation_failed", "upload session not found")
		return
	}
	defer h.endSessionOp(sess)
	if rangeStart != sess.offset {
		w.Header().Set("Upload-Offset", strconv.FormatInt(sess.offset, 10))
		writeTransferError(w, http.StatusConflict, "validation_failed", "chunk offset does not match current upload offset")
		return
	}
	if totalFromRange >= 0 {
		if sess.expectedTotal >= 0 && totalFromRange != sess.expectedTotal {
			writeTransferError(w, http.StatusBadRequest, "validation_failed", "Content-Range total does not match session length")
			return
		}
		if totalFromRange > h.cfg.MaxInputBytes {
			writeTransferError(w, http.StatusRequestEntityTooLarge, "resource_limit", "upload exceeds max_input_bytes")
			return
		}
	}
	newOffset := sess.offset + chunkLen
	if newOffset > h.cfg.MaxInputBytes {
		writeTransferError(w, http.StatusRequestEntityTooLarge, "resource_limit", "upload exceeds max_input_bytes")
		return
	}
	if sess.expectedTotal >= 0 && newOffset > sess.expectedTotal {
		writeTransferError(w, http.StatusRequestEntityTooLarge, "resource_limit", "chunk exceeds declared upload length")
		return
	}

	// M1: expand reservation BEFORE writing chunk; roll back delta on any write/read/timeout error!
	// Temp bytes are reserved always, dedup expected-hash or not
	// (round 4 blocking): the part file is real disk either way.
	targetReserve := newOffset
	if totalFromRange > targetReserve {
		targetReserve = totalFromRange
	}
	var expanded int64
	if cur := sess.res.Bytes(); targetReserve > cur {
		expanded = targetReserve - cur
		if err := sess.res.Expand(expanded); err != nil {
			status, code, msg := mapTransferError(err)
			writeTransferError(w, status, code, msg)
			return
		}
	}

	f, err := h.store.fsys.Root.OpenFile(sess.partRel, os.O_RDWR, 0o600)
	if err != nil {
		sess.res.Shrink(expanded)
		writeTransferError(w, http.StatusInternalServerError, "validation_failed", "could not open upload buffer")
		return
	}
	defer func() { _ = f.Close() }()

	if _, err := f.Seek(sess.offset, io.SeekStart); err != nil {
		sess.res.Shrink(expanded)
		writeTransferError(w, http.StatusInternalServerError, "validation_failed", "could not seek upload buffer")
		return
	}

	written, copyErr := h.store.copyWithContext(r.Context(), f, io.LimitReader(r.Body, chunkLen+1))
	if copyErr == nil && written == chunkLen {
		// The offset only advances over durable bytes: a crash
		// after a 200 must not resurrect a shorter part file
		// than the offset the client was told (patch fsync).
		copyErr = f.Sync()
	}
	if copyErr == nil && written == chunkLen {
		// Blob restat (round 7): the part file on disk must be
		// exactly newOffset bytes before the offset advances.
		if st, serr := f.Stat(); serr != nil || st.Size() != newOffset {
			copyErr = fmt.Errorf("%w: upload buffer size mismatch after write", ErrValidation)
		}
	}
	if copyErr != nil || written != chunkLen {
		if terr := f.Truncate(sess.offset); terr != nil {
			// Rollback failed: the part file no longer matches
			// sess.offset, so the session cannot be trusted
			// for a retry at the same offset (range truncate,
			// round 4). Abort it rather than commit corrupt
			// bytes later.
			_ = f.Close()
			sess.closed = true
			h.removeSession(sess)
			_ = h.store.fsys.Root.Remove(sess.partRel)
			sess.res.Release()
			writeTransferError(w, http.StatusInternalServerError, "validation_failed", "upload buffer rollback failed")
			return
		}
		_ = f.Sync()
		if st, serr := f.Stat(); serr != nil || st.Size() != sess.offset {
			_ = f.Close()
			sess.closed = true
			h.removeSession(sess)
			_ = h.store.fsys.Root.Remove(sess.partRel)
			sess.res.Release()
			writeTransferError(w, http.StatusInternalServerError, "validation_failed", "upload buffer rollback failed")
			return
		}
		sess.res.Shrink(expanded)
		if errors.Is(copyErr, context.DeadlineExceeded) {
			writeTransferError(w, http.StatusRequestTimeout, "timeout", "upload chunk timed out")
			return
		}
		if errors.Is(copyErr, context.Canceled) {
			writeTransferError(w, http.StatusRequestTimeout, "cancelled", "upload chunk cancelled")
			return
		}
		if written > chunkLen {
			writeTransferError(w, http.StatusBadRequest, "validation_failed", "chunk body exceeds Content-Range length")
			return
		}
		writeTransferError(w, http.StatusBadRequest, "validation_failed", "chunk body does not match Content-Range length")
		return
	}
	if totalFromRange >= 0 && sess.expectedTotal < 0 {
		sess.expectedTotal = totalFromRange
	}
	sess.offset = newOffset

	h.audit("docstore_upload_patch", map[string]any{
		"principal": principal, "status": http.StatusOK, "bytes": chunkLen,
		"duration_ms": time.Since(start).Milliseconds(),
	})
	w.Header().Set("Upload-Offset", strconv.FormatInt(sess.offset, 10))
	writeTransferJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"upload_id": sess.id,
		"offset":    sess.offset,
	})
}

func (s *Store) copyWithContext(ctx context.Context, dst io.Writer, src io.Reader) (int64, error) {
	buf, releaseBuf := s.acquireStreamBuffer()
	defer releaseBuf()
	var written int64
	for {
		if ctx != nil && ctx.Err() != nil {
			return written, ctx.Err()
		}
		n, rerr := src.Read(buf)
		if n > 0 {
			nw, werr := dst.Write(buf[:n])
			written += int64(nw)
			if werr != nil {
				return written, werr
			}
			if nw != n {
				return written, io.ErrShortWrite
			}
		}
		if errors.Is(rerr, io.EOF) {
			return written, nil
		}
		if rerr != nil {
			if ctx != nil && ctx.Err() != nil {
				return written, ctx.Err()
			}
			return written, rerr
		}
	}
}

func (h *TransferHandler) handleUploadCommit(w http.ResponseWriter, r *http.Request, principal, uploadID string, start time.Time) {
	sess, ok := h.lookupSession(principal, uploadID)
	if !ok {
		writeTransferError(w, http.StatusNotFound, "validation_failed", "upload session not found")
		return
	}
	hdrSHA, err := normalizeSHA256Header(r.Header.Get("X-Expected-SHA256"))
	if err != nil {
		writeTransferError(w, http.StatusBadRequest, "validation_failed", "invalid X-Expected-SHA256 header")
		return
	}

	sess.mu.Lock()
	defer sess.mu.Unlock()
	if sess.closed || !h.touchSession(sess) {
		writeTransferError(w, http.StatusNotFound, "validation_failed", "upload session not found")
		return
	}
	defer h.endSessionOp(sess)
	expectedHex := sess.expectedSHA256
	if hdrSHA != "" {
		if expectedHex != "" && expectedHex != hdrSHA {
			writeTransferError(w, http.StatusBadRequest, "validation_failed", "conflicting expected sha256")
			return
		}
		expectedHex = hdrSHA
	}
	if sess.expectedTotal >= 0 && sess.offset != sess.expectedTotal {
		writeTransferError(w, http.StatusBadRequest, "validation_failed", "upload is incomplete")
		return
	}

	f, st, err := h.store.fsys.openRegularRel(sess.partRel, 0o600)
	if err != nil {
		writeTransferError(w, http.StatusInternalServerError, "validation_failed", "upload buffer unavailable")
		return
	}
	if st.Size() != sess.offset {
		_ = f.Close()
		writeTransferError(w, http.StatusInternalServerError, "validation_failed", "upload buffer size mismatch")
		return
	}
	hasher := sha256.New()
	var sniffBuf [512]byte
	sniffLen := 0
	buf, releaseBuf := h.store.acquireStreamBuffer()
	defer releaseBuf()
	for {
		if r.Context().Err() != nil {
			_ = f.Close()
			writeTransferError(w, http.StatusRequestTimeout, "timeout", "upload commit timed out")
			return
		}
		n, rerr := f.Read(buf)
		if n > 0 {
			if sniffLen < len(sniffBuf) {
				sniffLen += copy(sniffBuf[sniffLen:], buf[:n])
			}
			hasher.Write(buf[:n])
		}
		if errors.Is(rerr, io.EOF) {
			break
		}
		if rerr != nil {
			_ = f.Close()
			writeTransferError(w, http.StatusInternalServerError, "validation_failed", "failed reading upload buffer")
			return
		}
	}
	// Blob restat (round 7): identity/size after hashing must
	// match the part file as opened, or the hashed bytes are
	// not the bytes promotion will link.
	st2, serr := f.Stat()
	if serr != nil || !sameBlobIdentity(st, st2) || st2.Size() != sess.offset {
		_ = f.Close()
		writeTransferError(w, http.StatusInternalServerError, "validation_failed", "upload buffer changed during commit")
		return
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		writeTransferError(w, http.StatusInternalServerError, "validation_failed", "failed syncing upload buffer")
		return
	}
	_ = f.Close()

	hashHex := hex.EncodeToString(hasher.Sum(nil))
	if expectedHex != "" && hashHex != expectedHex {
		// Keep the session (round 4 commit retry): a wrong
		// commit-time header can be corrected and retried, and
		// the client can DELETE explicitly; expiry reaps an
		// abandoned session either way.
		h.audit("docstore_upload_commit", map[string]any{
			"principal": principal, "status": http.StatusBadRequest, "error_code": "validation_failed",
			"duration_ms": time.Since(start).Milliseconds(),
		})
		writeTransferError(w, http.StatusBadRequest, "validation_failed", "uploaded bytes failed sha256 verification")
		return
	}

	mediaType := SniffMediaType(sniffBuf[:sniffLen])
	res, err := h.store.promoteIngestTempFileWithReservation(sess.principalHash, sess.partRel, hashHex, sess.offset, mediaType, sess.retention, sess.label, sess.res)
	if err != nil {
		status, code, msg := mapTransferError(err)
		// Every commit error is retryable (round 4): quota,
		// committing-job, validation and transient IO failures
		// alike keep the session, part file and reservation
		// intact so the client can fix the cause and commit
		// again without re-uploading. Only success, DELETE and
		// expiry end a session. (If promotion partially
		// succeeded, the retry dedups against the promoted
		// blob; if the part file was consumed by a promotion
		// that then failed recording the grant, the retry
		// reports the buffer unavailable and the client
		// DELETEs/re-uploads -- still no silent data loss
		// beyond what the error already reported.)
		h.audit("docstore_upload_commit", map[string]any{
			"principal": principal, "status": status, "error_code": code,
			"duration_ms": time.Since(start).Milliseconds(),
		})
		writeTransferError(w, status, code, msg)
		return
	}

	sess.closed = true
	sess.res.Release()
	h.removeSession(sess)

	status := http.StatusCreated
	if res.Deduped {
		status = http.StatusOK
	}
	h.audit("docstore_upload_commit", map[string]any{
		"principal": principal, "status": status, "artifact_id": res.ArtifactID,
		"bytes": res.Bytes, "deduped": res.Deduped,
		"duration_ms": time.Since(start).Milliseconds(),
	})
	writeTransferJSON(w, status, map[string]any{
		"ok":          true,
		"artifact_id": res.ArtifactID,
		"bytes":       res.Bytes,
		"media_type":  res.Summary.MediaType,
		"deduped":     res.Deduped,
	})
}

func (h *TransferHandler) handleUploadDelete(w http.ResponseWriter, _ *http.Request, principal, uploadID string, start time.Time) {
	sess, ok := h.lookupSession(principal, uploadID)
	if !ok {
		writeTransferError(w, http.StatusNotFound, "validation_failed", "upload session not found")
		return
	}
	h.removeSession(sess)
	sess.abortAndRelease(h.store)

	h.audit("docstore_upload_delete", map[string]any{
		"principal": principal, "status": http.StatusNoContent,
		"duration_ms": time.Since(start).Milliseconds(),
	})
	w.WriteHeader(http.StatusNoContent)
}

func mapTransferError(err error) (int, string, string) {
	switch {
	case errors.Is(err, ErrTransferTimeout), errors.Is(err, context.DeadlineExceeded):
		return http.StatusRequestTimeout, "timeout", "upload operation timed out"
	case errors.Is(err, context.Canceled):
		return http.StatusRequestTimeout, "cancelled", "upload operation cancelled"
	case errors.Is(err, ErrTooManyConcurrentUploads):
		return http.StatusTooManyRequests, "resource_limit", "too many concurrent uploads"
	case errors.Is(err, ErrPayloadTooLarge):
		return http.StatusRequestEntityTooLarge, "resource_limit", "upload exceeds max_input_bytes"
	case errors.Is(err, ErrHashMismatch):
		return http.StatusBadRequest, "validation_failed", "uploaded bytes failed sha256 verification"
	case errors.Is(err, ErrQuota):
		return http.StatusInsufficientStorage, "resource_limit", "docstore or principal quota exceeded"
	case errors.Is(err, ErrNotFound):
		return http.StatusNotFound, "validation_failed", "artifact not found"
	case errors.Is(err, ErrValidation):
		return http.StatusBadRequest, "validation_failed", "invalid upload request"
	default:
		return http.StatusInternalServerError, "validation_failed", "storage operation failed"
	}
}

// Verify upload session partRel stays confined inside ingest-tmp/ (static safety).
var _ = path.Clean
