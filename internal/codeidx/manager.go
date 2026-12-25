package codeidx

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/deepyeet/remote-mcp/internal/repofiles"
)

// Query is one code_search request against a repository root.
type Query struct {
	Text string
	// Glob restricts to paths matching it (search-tool semantics:
	// no "/" means base name at any depth, "**" spans directories).
	Glob string
	// Prefix restricts to one repo-relative file or directory.
	Prefix string
	// MaxResults defaults to 10, at most 50.
	MaxResults int
	// MaxBytes is the snippet byte budget across all hits; defaults
	// to 16384, at most 65536.
	MaxBytes int
}

// Result is the code_search reply.
type Result struct {
	RepoRoot     string `json:"repo_root"`
	Results      []Hit  `json:"results"`
	FilesIndexed int    `json:"files_indexed"`
	FilesSkipped int    `json:"files_skipped"`
	Truncated    bool   `json:"truncated"`
	IndexMS      int64  `json:"index_ms"`
	Hint         string `json:"hint,omitempty"`
}

// Options bounds a Manager. The zero value takes every default from
// PLAN2-OPUS 5.3.
type Options struct {
	MaxRepos      int           // repositories held at once (default 4)
	MaxTotalBytes int64         // estimated bytes across repos (default 64 MiB)
	MaxRepoBytes  int64         // hard per-repo estimate cap (default 256 MiB)
	MaxFileBytes  int64         // largest indexed file (default 1 MiB)
	IdleTimeout   time.Duration // drop a repo after this idle (default 30m)
	BuildTimeout  time.Duration // snapshot+update budget (default 20s)

	// Now is the clock for idle/LRU accounting; tests substitute it.
	Now func() time.Time
}

func (o Options) withDefaults() Options {
	if o.MaxRepos <= 0 {
		o.MaxRepos = 4
	}
	if o.MaxTotalBytes <= 0 {
		o.MaxTotalBytes = 64 << 20
	}
	if o.MaxRepoBytes <= 0 {
		o.MaxRepoBytes = 256 << 20
	}
	if o.MaxFileBytes <= 0 {
		o.MaxFileBytes = 1 << 20
	}
	if o.IdleTimeout <= 0 {
		o.IdleTimeout = 30 * time.Minute
	}
	if o.BuildTimeout <= 0 {
		o.BuildTimeout = 20 * time.Second
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	return o
}

// Manager holds the per-repository indexes. Safe for concurrent use;
// concurrent queries on one repository serialize on that repository
// and share one build (the second query's snapshot diff is empty).
type Manager struct {
	opts Options

	mu     sync.Mutex
	repos  map[string]*repoIndex
	closed bool

	// Test hooks, same-package only: onBuild runs when an update
	// actually builds segments; skipRel excludes a path from the
	// index (the acceptance fixture contains the answers).
	onBuild func(root string)
	skipRel func(rel string) bool
}

func NewManager(opts Options) *Manager {
	return &Manager{opts: opts.withDefaults(), repos: map[string]*repoIndex{}}
}

// Close drops every index. Search after Close is an error.
func (m *Manager) Close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closed = true
	m.repos = map[string]*repoIndex{}
}

// repoIndex is one repository's resident index.
type repoIndex struct {
	mu   sync.Mutex // serializes snapshot+update+score for this repo
	root string

	snapshot *repofiles.Snapshot
	segments map[string]*segment
	// rejected remembers deterministically unindexable files at the
	// identity they were rejected at, so warm queries skip re-reading
	// binaries and secret-named files.
	rejected map[string]repofiles.File
	skipped  int // snapshot skipped + rejected present in snapshot
	trunc    bool

	dict  map[string]uint32
	terms []string

	totalChunks    int
	bodyLenTotal   int
	symbolLenTotal int
	pathLenTotal   int // sum over chunks of the file's path length
	// estBytes is atomic: updates mutate it under repo.mu while
	// the manager reads totals under its own mutex.
	estBytes atomic.Int64

	lastUsed time.Time
	refs     int // guarded by Manager.mu
}

func (r *repoIndex) intern(term string) uint32 {
	if id, ok := r.dict[term]; ok {
		return id
	}
	id := uint32(len(r.terms))
	r.dict[term] = id
	r.terms = append(r.terms, term)
	r.estBytes.Add(int64(len(term) + 24))
	return id
}

func (r *repoIndex) termFreq(tokens []string) (map[uint32]int, int) {
	if len(tokens) == 0 {
		return nil, 0
	}
	tf := make(map[uint32]int, len(tokens))
	for _, tok := range tokens {
		tf[r.intern(tok)]++
	}
	return tf, len(tokens)
}

func (r *repoIndex) addSegment(seg *segment) {
	if old := r.segments[seg.rel]; old != nil {
		r.removeSegment(old)
	}
	r.segments[seg.rel] = seg
	r.totalChunks += len(seg.chunks)
	r.bodyLenTotal += seg.bodyLenTotal
	r.symbolLenTotal += seg.symbolLenTotal
	r.pathLenTotal += seg.pathLen * len(seg.chunks)
	r.estBytes.Add(seg.estBytes)
}

func (r *repoIndex) removeSegment(seg *segment) {
	delete(r.segments, seg.rel)
	r.totalChunks -= len(seg.chunks)
	r.bodyLenTotal -= seg.bodyLenTotal
	r.symbolLenTotal -= seg.symbolLenTotal
	r.pathLenTotal -= seg.pathLen * len(seg.chunks)
	r.estBytes.Add(-seg.estBytes)
}

// Search answers one query against root, which must be a repository
// top level (repofiles.Root). Every call takes a fresh snapshot and
// re-indexes only what changed, so results reflect the files as of
// this call. A build that exceeds the budget is an error, never a
// partial result presented as complete.
func (m *Manager) Search(ctx context.Context, root string, q Query) (*Result, error) {
	terms := queryTerms(q.Text)
	if len(terms) == 0 {
		return nil, errors.New("query has no usable tokens; use search for exact text or regular expressions")
	}
	if err := validGlob(q.Glob); err != nil {
		return nil, fmt.Errorf("invalid glob %q: %w", q.Glob, err)
	}
	maxResults := q.MaxResults
	if maxResults <= 0 {
		maxResults = 10
	}
	if maxResults > 50 {
		maxResults = 50
	}
	maxBytes := q.MaxBytes
	if maxBytes <= 0 {
		maxBytes = 16384
	}
	if maxBytes > 65536 {
		maxBytes = 65536
	}

	repo, err := m.acquire(root)
	if err != nil {
		return nil, err
	}
	defer m.release(repo)

	repo.mu.Lock()
	defer repo.mu.Unlock()

	indexStart := time.Now()
	if err := m.update(ctx, repo); err != nil {
		return nil, err
	}
	indexMS := time.Since(indexStart).Milliseconds()
	m.evictOverBudget(repo)

	candidates := repo.score(terms, q.Glob, strings.TrimSuffix(q.Prefix, "/"))
	hits := make([]Hit, 0, maxResults)
	bytesLeft := maxBytes
	for _, cand := range candidates {
		if len(hits) >= maxResults || bytesLeft < 128 {
			break
		}
		snippet, ok := readSnippet(repo.root, cand, bytesLeft)
		if !ok {
			// The file changed after the snapshot: drop the hit
			// rather than show bytes the index never saw. The next
			// query's snapshot re-indexes it.
			continue
		}
		bytesLeft -= len(snippet)
		hits = append(hits, Hit{
			Path:      cand.seg.rel,
			StartLine: cand.chunk.start,
			EndLine:   cand.chunk.end,
			Symbol:    cand.chunk.symbol,
			Score:     cand.score,
			Snippet:   snippet,
		})
	}
	res := &Result{
		RepoRoot:     repo.root,
		Results:      hits,
		FilesIndexed: len(repo.segments),
		FilesSkipped: repo.skipped,
		Truncated:    repo.trunc,
		IndexMS:      indexMS,
	}
	if len(hits) == 0 {
		res.Hint = "no ranked matches; use search for exact text or regular expressions"
	}
	return res, nil
}

// update snapshots the repository and brings the segments in line.
// On error the previous snapshot stays committed, so the next query
// redoes the diff; segments already rebuilt are identity-checked
// content and harmless to keep.
func (m *Manager) update(ctx context.Context, repo *repoIndex) error {
	buildCtx, cancel := context.WithTimeout(ctx, m.opts.BuildTimeout)
	defer cancel()
	snap, err := repofiles.Take(buildCtx, repo.root)
	if err != nil {
		return m.buildError(ctx, err)
	}
	_, changed, removed := repofiles.Diff(repo.snapshot, snap)
	changedSet := make(map[string]bool, len(changed))
	for _, rel := range changed {
		changedSet[rel] = true
	}
	for _, rel := range removed {
		if seg := repo.segments[rel]; seg != nil {
			repo.removeSegment(seg)
		}
		delete(repo.rejected, rel)
	}
	built := 0
	for i, file := range snap.Files {
		if i%256 == 0 {
			if err := buildCtx.Err(); err != nil {
				return m.buildError(ctx, err)
			}
		}
		if m.skipRel != nil && m.skipRel(file.Rel) {
			continue
		}
		if seg := repo.segments[file.Rel]; seg != nil && !changedSet[file.Rel] {
			continue // unchanged and indexed
		}
		if prev, ok := repo.rejected[file.Rel]; ok && prev == file {
			continue // still unindexable at this identity
		}
		seg, outcome := repo.buildSegment(repo.root, file, m.opts.MaxFileBytes)
		switch outcome {
		case readOK:
			repo.addSegment(seg)
			delete(repo.rejected, file.Rel)
			built++
		case readRejected:
			if old := repo.segments[file.Rel]; old != nil {
				repo.removeSegment(old)
			}
			repo.rejected[file.Rel] = file
		case readTransient:
			if old := repo.segments[file.Rel]; old != nil && changedSet[file.Rel] {
				// The indexed bytes are no longer the file's bytes.
				repo.removeSegment(old)
			}
		}
		if repo.estBytes.Load() > m.opts.MaxRepoBytes {
			return fmt.Errorf("code index for this repository exceeds the %d MiB estimate cap; use search, or narrow the repository", m.opts.MaxRepoBytes>>20)
		}
	}
	if built > 0 && m.onBuild != nil {
		m.onBuild(repo.root)
	}
	repo.snapshot = snap
	repo.trunc = snap.Truncated
	skipped := snap.Skipped
	for _, file := range snap.Files {
		if prev, ok := repo.rejected[file.Rel]; ok && prev == file {
			skipped++
		}
	}
	repo.skipped = skipped
	return nil
}

// buildError distinguishes the caller's cancellation from the build
// budget: the first is the caller's error, the second is ours and
// says so.
func (m *Manager) buildError(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("code index build exceeded %s and was abandoned; retry, or use search", m.opts.BuildTimeout)
	}
	return err
}

// readSnippet re-reads the chunk's lines, verifying the file is
// still the one that was indexed. ok is false when it changed (or
// vanished) since the snapshot.
func readSnippet(root string, cand scoredChunk, budget int) (string, bool) {
	full := filepath.Join(root, filepath.FromSlash(cand.seg.rel))
	info, err := os.Lstat(full)
	if err != nil || !info.Mode().IsRegular() || !sameIdentity(info, cand.seg.file) {
		return "", false
	}
	content, err := os.ReadFile(full)
	if err != nil || int64(len(content)) != cand.seg.file.Size {
		return "", false
	}
	// The read itself could have raced a rewrite; identity after
	// the read must still match.
	if after, err := os.Lstat(full); err != nil || !sameIdentity(after, cand.seg.file) {
		return "", false
	}
	text := string(content)
	if !utf8.ValidString(text) {
		text = strings.ToValidUTF8(text, "�")
	}
	lines := splitLines(text)
	if cand.chunk.end > len(lines) {
		return "", false
	}
	snippet := strings.Join(lines[cand.chunk.start-1:cand.chunk.end], "\n")
	if len(snippet) > budget {
		snippet = truncateUTF8(snippet, budget)
	}
	return snippet, true
}

// truncateUTF8 cuts s to at most budget bytes on a rune boundary,
// marking the cut. The marker counts against the budget.
func truncateUTF8(s string, budget int) string {
	const marker = "\n…"
	if len(s) <= budget {
		return s
	}
	if budget <= len(marker) {
		return s[:0]
	}
	cut := budget - len(marker)
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + marker
}

// --- repository cache: LRU, idle expiry, byte budget ---

func (m *Manager) acquire(root string) (*repoIndex, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return nil, errors.New("code index manager is closed")
	}
	now := m.opts.Now()
	m.sweepIdleLocked(now)
	repo := m.repos[root]
	if repo == nil {
		repo = &repoIndex{
			root:     root,
			segments: map[string]*segment{},
			rejected: map[string]repofiles.File{},
			dict:     map[string]uint32{},
		}
		m.repos[root] = repo
	}
	repo.refs++
	repo.lastUsed = now
	m.evictLocked(repo)
	return repo, nil
}

func (m *Manager) release(repo *repoIndex) {
	m.mu.Lock()
	defer m.mu.Unlock()
	repo.refs--
	repo.lastUsed = m.opts.Now()
	m.evictLocked(nil)
}

// sweepIdleLocked drops repositories idle past the timeout. Lazy, on
// the next search, rather than a background goroutine: the memory is
// reclaimed when the feature is next used, and Close drops all of it
// regardless. The repository being acquired is swept too if it sat
// idle, so it rebuilds cold instead of trusting a stale snapshot —
// though the snapshot diff would catch changes either way, the idle
// drop is what bounds resident memory between uses.
func (m *Manager) sweepIdleLocked(now time.Time) {
	for root, repo := range m.repos {
		if repo.refs == 0 && now.Sub(repo.lastUsed) > m.opts.IdleTimeout {
			delete(m.repos, root)
		}
	}
}

// evictLocked enforces the repository count, least recently used
// first, never evicting a repository in use or the one just
// acquired. If everything is in use the count is exceeded until a
// release, rather than failing a query.
func (m *Manager) evictLocked(keep *repoIndex) {
	for len(m.repos) > m.opts.MaxRepos {
		victim := m.lruLocked(keep)
		if victim == nil {
			return
		}
		delete(m.repos, victim.root)
	}
}

// evictOverBudget enforces the estimated byte total after an update,
// evicting other repositories LRU-first. A single repository over
// the total is kept (its hard cap is MaxRepoBytes): evicting
// everything else is all the budget can do, and refusing the query
// would make the tool useless on exactly the large repositories it
// exists for.
func (m *Manager) evictOverBudget(keep *repoIndex) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for m.totalEstLocked() > m.opts.MaxTotalBytes {
		victim := m.lruLocked(keep)
		if victim == nil {
			return
		}
		delete(m.repos, victim.root)
	}
}

func (m *Manager) totalEstLocked() int64 {
	var total int64
	for _, repo := range m.repos {
		total += repo.estBytes.Load()
	}
	return total
}

func (m *Manager) lruLocked(keep *repoIndex) *repoIndex {
	var victim *repoIndex
	for _, repo := range m.repos {
		if repo == keep || repo.refs > 0 {
			continue
		}
		if victim == nil || repo.lastUsed.Before(victim.lastUsed) {
			victim = repo
		}
	}
	return victim
}
