package docpack

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/deepyeet/remote-mcp/internal/docstore"
	"github.com/deepyeet/remote-mcp/internal/worker"
)

const (
	maxPasswordFileBytes   = 1 << 20 // 1 MiB
	defaultPasswordTTL     = 15 * time.Second
	maxPasswordCacheTTL    = 60 * time.Second
	maxCachedSecretEntries = 128
)

var (
	// ErrPasswordFileInvalid is returned without echoing any file path or value.
	ErrPasswordFileInvalid = errors.New("password references file is invalid or inaccessible")
	// ErrPasswordRefUnknown is returned without echoing the requested ref name or any value.
	ErrPasswordRefUnknown = errors.New("requested password reference is not configured")

	rePasswordRefKey = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
)

type secretCacheKey struct {
	principalHash string
	scopeID       string // artifact_id or job_id
	ref           string
}

type cachedSecret struct {
	value     []byte
	expiresAt time.Time
	ident     fileIdentity
	seq       uint64
}

// PasswordResolver resolves opaque password_ref keys from password_refs_file
// into ephemeral worker.RequestSecrets delivered strictly over UDS (never
// persisted to disk, job records, manifests, audit logs, or errors).
//
// Ephemeral cache policy (M3):
//   - Memory-only, short TTL (default 15s, max 60s), zeroed on evict/expiry/Close.
//   - Strictly bound to (principal_hash, scope_id, ref) — never shared across
//     principals or unrelated artifacts/jobs.
//   - Every Resolve call re-verifies Lstat security invariants (regular file,
//     non-symlink, mode 0600, owned by euid, nlink==1) and immediately evicts
//   - zeroes all cached bytes if the file changed or failed verification.
type PasswordResolver struct {
	path string
	ttl  time.Duration
	now  func() time.Time

	mu     sync.Mutex
	cache  map[secretCacheKey]*cachedSecret
	sweep  *time.Timer // zeroes expired entries even with no further calls
	closed bool        // Close is terminal: no resolve/check repopulates the cache
	hits   int64
	misses int64
	seq    uint64
}

// NewPasswordResolver constructs a resolver with default 15s ephemeral TTL.
func NewPasswordResolver(path string) *PasswordResolver {
	return NewPasswordResolverWithOptions(path, defaultPasswordTTL, time.Now)
}

// NewPasswordResolverWithOptions constructs a resolver with injectable TTL and clock.
func NewPasswordResolverWithOptions(path string, ttl time.Duration, now func() time.Time) *PasswordResolver {
	if ttl <= 0 {
		ttl = defaultPasswordTTL
	}
	if ttl > maxPasswordCacheTTL {
		ttl = maxPasswordCacheTTL
	}
	if now == nil {
		now = time.Now
	}
	return &PasswordResolver{
		path:  path,
		ttl:   ttl,
		now:   now,
		cache: map[secretCacheKey]*cachedSecret{},
	}
}

func (r *PasswordResolver) zeroAndDeleteLocked(k secretCacheKey) {
	if ent, ok := r.cache[k]; ok {
		clear(ent.value)
		ent.value = nil
		delete(r.cache, k)
	}
}

func (r *PasswordResolver) clearCacheLocked() {
	for k := range r.cache {
		r.zeroAndDeleteLocked(k)
	}
	if r.sweep != nil {
		r.sweep.Stop()
		r.sweep = nil
	}
}

// armSweepLocked schedules zeroing at the earliest entry expiry. Arming
// a fixed TTL from the first insertion let later entries live up to
// twice the TTL before the sweep reached them (M3 round 2).
func (r *PasswordResolver) armSweepLocked() {
	if r.closed || len(r.cache) == 0 {
		if r.sweep != nil {
			r.sweep.Stop()
			r.sweep = nil
		}
		return
	}
	var earliest time.Time
	for _, ent := range r.cache {
		if earliest.IsZero() || ent.expiresAt.Before(earliest) {
			earliest = ent.expiresAt
		}
	}
	delay := earliest.Sub(r.now())
	if delay < 0 {
		delay = 0
	}
	if r.sweep != nil {
		r.sweep.Stop()
	}
	r.sweep = time.AfterFunc(delay, func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.sweep = nil
		if r.closed {
			r.clearCacheLocked()
			return
		}
		r.sweepExpiredLocked(r.now())
		r.armSweepLocked()
	})
}

func (r *PasswordResolver) sweepExpiredLocked(now time.Time) {
	for k, ent := range r.cache {
		if !now.Before(ent.expiresAt) {
			r.zeroAndDeleteLocked(k)
		}
	}
}

// EvictScope zeroes and removes all cached secrets bound to (principal, scopeID).
func (r *PasswordResolver) EvictScope(principal, scopeID string) {
	if r == nil || principal == "" || scopeID == "" {
		return
	}
	ph, err := docstore.PrincipalHash(principal)
	if err != nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for k := range r.cache {
		if k.principalHash == ph && k.scopeID == scopeID {
			r.zeroAndDeleteLocked(k)
		}
	}
	r.armSweepLocked()
}

// Close zeroes and clears all cached secrets in memory. It is terminal:
// later Resolve/CheckRefs calls fail instead of repopulating the cache
// after shutdown (M3 round 2).
func (r *PasswordResolver) Close() {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.closed = true
	if r.sweep != nil {
		r.sweep.Stop()
		r.sweep = nil
	}
	r.clearCacheLocked()
}

// CheckRefs verifies that every ref is configured without caching or
// returning any secret value, so a request can be rejected before any
// source is ingested (M2).
func (r *PasswordResolver) CheckRefs(refs []string) error {
	if len(refs) == 0 {
		return nil
	}
	if r == nil || r.path == "" || !filepath.IsAbs(r.path) {
		return ErrPasswordRefUnknown
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return ErrPasswordFileInvalid
	}
	table, openedID, err := r.loadFileTableLocked()
	if err != nil {
		return err
	}
	defer zeroByteTable(table)
	// A rotated file invalidates cached entries from the old version
	// even when this call only checks refs (CheckRefs evict minor).
	for k, ent := range r.cache {
		if ent.ident != openedID {
			r.zeroAndDeleteLocked(k)
		}
	}
	r.armSweepLocked()
	for _, ref := range refs {
		if !rePasswordRefKey.MatchString(ref) || len(table[ref]) == 0 {
			return ErrPasswordRefUnknown
		}
	}
	return nil
}

// CacheStats returns cumulative cache hits and misses (for tests/diagnostics).
func (r *PasswordResolver) CacheStats() (hits, misses int64) {
	if r == nil {
		return 0, 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.hits, r.misses
}

// CachedCount returns the number of currently cached secret entries (for tests).
func (r *PasswordResolver) CachedCount() int {
	if r == nil {
		return 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sweepExpiredLocked(r.now())
	r.armSweepLocked()
	return len(r.cache)
}

func (r *PasswordResolver) loadFileTableLocked() (map[string][]byte, fileIdentity, error) {
	f, openedID, err := openPasswordFileVerified(r.path)
	if err != nil {
		r.clearCacheLocked()
		return nil, fileIdentity{}, ErrPasswordFileInvalid
	}
	defer func() { _ = f.Close() }()

	raw, err := io.ReadAll(io.LimitReader(f, maxPasswordFileBytes+1))
	if err != nil || int64(len(raw)) > maxPasswordFileBytes {
		clear(raw)
		r.clearCacheLocked()
		return nil, fileIdentity{}, ErrPasswordFileInvalid
	}
	defer clear(raw)
	sum := sha256.Sum256(raw)
	openedID.contentHash = hex.EncodeToString(sum[:])

	parsed, err := parseStrictPasswordMapBytes(raw)
	if err != nil {
		r.clearCacheLocked()
		return nil, fileIdentity{}, ErrPasswordFileInvalid
	}
	return parsed, openedID, nil
}

func zeroByteTable(tbl map[string][]byte) {
	for k, v := range tbl {
		clear(v)
		delete(tbl, k)
	}
}

// Resolve looks up refs directly from disk without caching (unscoped helper).
func (r *PasswordResolver) Resolve(refs []string) (worker.RequestSecrets, error) {
	return r.ResolveScoped("", "", refs)
}

// ResolveScoped looks up every ref in refs bound to (principal, scopeID).
// When both principal and scopeID are non-empty, uses the ephemeral short-TTL
// per-(principal, scopeID, ref) memory cache; cross-principal lookups NEVER
// share cached entries (M3). Returns a fresh ephemeral worker.RequestSecrets
// map; caller must zero it immediately after UDS frame transmission.
func (r *PasswordResolver) ResolveScoped(principal, scopeID string, refs []string) (worker.RequestSecrets, error) {
	if len(refs) == 0 {
		return nil, nil
	}
	// Dedupe: a repeated ref must not double-count misses or overwrite
	// (and leak) a just-cached slice.
	seenRefs := map[string]bool{}
	uniq := refs[:0:0]
	for _, ref := range refs {
		if !seenRefs[ref] {
			seenRefs[ref] = true
			uniq = append(uniq, ref)
		}
	}
	refs = uniq
	if r == nil || r.path == "" || !filepath.IsAbs(r.path) {
		return nil, ErrPasswordRefUnknown
	}
	for _, ref := range refs {
		if !rePasswordRefKey.MatchString(ref) {
			return nil, ErrPasswordRefUnknown
		}
	}

	var ph string
	useCache := false
	if principal != "" && scopeID != "" {
		var err error
		ph, err = docstore.PrincipalHash(principal)
		if err != nil {
			return nil, ErrPasswordRefUnknown
		}
		useCache = true
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil, ErrPasswordFileInvalid
	}

	now := r.now()
	r.sweepExpiredLocked(now)

	// Always read the file: stat identity (dev/ino/size/mtime/ctime)
	// cannot distinguish a same-size in-place rotation that restores
	// mtime inside one coarse ctime tick, so serving from cache on
	// stat identity alone can return a rotated-out secret (ctime
	// granularity minor, round 3). The cache still bounds retention
	// (TTL, scope, zeroing); a hit is recorded only when the cached
	// entry's content-hash identity matches the file just read.
	table, openedID, err := r.loadFileTableLocked()
	if err != nil {
		return nil, err
	}
	defer zeroByteTable(table)

	out := make(worker.RequestSecrets, len(refs))
	var missing []string
	var hitCount, missCount int64
	if useCache {
		for _, ref := range refs {
			k := secretCacheKey{principalHash: ph, scopeID: scopeID, ref: ref}
			if ent, ok := r.cache[k]; ok && now.Before(ent.expiresAt) && ent.ident == openedID {
				hitCount++
			} else {
				missCount++
				missing = append(missing, ref)
			}
		}
	} else {
		missCount = int64(len(refs))
		missing = refs
	}

	// Evict stale entries from an older file version.
	for k, ent := range r.cache {
		if ent.ident != openedID {
			r.zeroAndDeleteLocked(k)
		}
	}

	// Validate every missing ref before caching any of them, so a
	// rejected resolve leaves no newly cached secret behind.
	for _, ref := range refs {
		if val, ok := table[ref]; !ok || len(val) == 0 {
			worker.ZeroSecrets(out)
			return nil, ErrPasswordRefUnknown
		}
	}
	// Stats count only a fully validated resolve (password cache
	// drift, round 4).
	r.hits += hitCount
	r.misses += missCount
	for _, ref := range refs {
		out[ref] = string(table[ref])
	}
	for _, ref := range missing {
		val := table[ref]
		if useCache {
			k := secretCacheKey{principalHash: ph, scopeID: scopeID, ref: ref}
			if _, exists := r.cache[k]; !exists {
				for len(r.cache) >= maxCachedSecretEntries {
					var oldestKey secretCacheKey
					var oldestSeq uint64
					first := true
					for kk, ent := range r.cache {
						if first || ent.seq < oldestSeq {
							oldestKey, oldestSeq, first = kk, ent.seq, false
						}
					}
					r.zeroAndDeleteLocked(oldestKey)
				}
			}
			cp := append([]byte(nil), val...)
			r.zeroAndDeleteLocked(k)
			r.seq++
			r.cache[k] = &cachedSecret{
				value:     cp,
				expiresAt: now.Add(r.ttl),
				ident:     openedID,
				seq:       r.seq,
			}
		}
	}
	r.armSweepLocked()
	return out, nil
}

// parseStrictPasswordMapBytes decodes a flat JSON object of ref -> non-empty
// secret bytes, rejecting duplicate keys, non-string values, invalid ref
// names, or trailing tokens.
func parseStrictPasswordMapBytes(raw []byte) (map[string][]byte, error) {
	if !utf8.Valid(raw) {
		return nil, ErrPasswordFileInvalid
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return nil, ErrPasswordFileInvalid
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return nil, ErrPasswordFileInvalid
	}
	out := map[string][]byte{}
	for dec.More() {
		ktok, err := dec.Token()
		if err != nil {
			zeroByteTable(out)
			return nil, ErrPasswordFileInvalid
		}
		k, ok := ktok.(string)
		if !ok || !rePasswordRefKey.MatchString(k) {
			zeroByteTable(out)
			return nil, ErrPasswordFileInvalid
		}
		if _, dup := out[k]; dup {
			zeroByteTable(out)
			return nil, ErrPasswordFileInvalid
		}
		vtok, err := dec.Token()
		if err != nil {
			zeroByteTable(out)
			return nil, ErrPasswordFileInvalid
		}
		v, ok := vtok.(string)
		if !ok {
			zeroByteTable(out)
			return nil, ErrPasswordFileInvalid
		}
		n := utf8.RuneCountInString(v)
		if n < 1 || n > 512 {
			zeroByteTable(out)
			return nil, ErrPasswordFileInvalid
		}
		out[k] = []byte(v)
	}
	if _, err := dec.Token(); err != nil { // closing '}'
		zeroByteTable(out)
		return nil, ErrPasswordFileInvalid
	}
	if _, err := dec.Token(); err != io.EOF {
		zeroByteTable(out)
		return nil, ErrPasswordFileInvalid
	}
	return out, nil
}

// isFormFieldMapPath matches the exact whitelisted form-field value map
// locations (where a form field named "password_ref" is literal user data,
// never a secret reference).
func isFormFieldMapPath(tool string, path []string) bool {
	joined := strings.Join(path, ".")
	switch tool {
	case "form_fill":
		return joined == "values" || joined == "records.*"
	case "document_pipeline":
		return joined == "params.records.*" || joined == "overrides.field_overrides"
	}
	return false
}

// ExtractPasswordRefs returns the sorted, deduplicated set of password_ref
// and owner_password_ref values in args, skipping whitelisted form-field maps.
func ExtractPasswordRefs(tool string, args map[string]any) []string {
	seen := map[string]bool{}
	var walk func(path []string, node any)
	walk = func(path []string, node any) {
		if isFormFieldMapPath(tool, path) {
			return
		}
		switch v := node.(type) {
		case map[string]any:
			for k, val := range v {
				if k == "password_ref" || k == "owner_password_ref" {
					if s, ok := val.(string); ok && s != "" {
						seen[s] = true
					}
				}
				next := make([]string, len(path)+1)
				copy(next, path)
				next[len(path)] = k
				walk(next, val)
			}
		case []any:
			for _, elem := range v {
				next := make([]string, len(path)+1)
				copy(next, path)
				next[len(path)] = "*"
				walk(next, elem)
			}
		}
	}
	walk(nil, args)
	if len(seen) == 0 {
		return nil
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
