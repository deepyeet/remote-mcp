package codeidx

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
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
	MaxRepos int // repositories held at once (default 4)
	// MaxTotalBytes is the estimated-bytes eviction target across
	// repos (default 64 MiB): over it, other repos are evicted
	// LRU-first, but a single repo over the total still answers
	// (bounded by MaxRepoBytes). With the calibrated estimate a
	// large real repo can exceed 64 MiB on its own; it then evicts
	// everything else rather than refusing queries. Raising the
	// total is an owner decision per instance size (Pi vs VM).
	MaxTotalBytes int64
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

// repoLock serializes snapshot+update+score for one repository.
// A one-slot channel rather than sync.Mutex so a query cancelled
// while queued behind another query's build returns promptly
// instead of waiting out the holder.
type repoLock chan struct{}

func (l repoLock) Lock()   { l <- struct{}{} }
func (l repoLock) Unlock() { <-l }
func (l repoLock) lockCtx(ctx context.Context) error {
	select {
	case l <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// repoIndex is one repository's resident index.
type repoIndex struct {
	mu   repoLock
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
	// termRefs counts, per term id, the termCount entries across all
	// resident segments referencing it. A term whose count reaches
	// zero is removed from dict and its id recycled via freeIDs, so
	// churn (generated files, lockfiles, hash-heavy fixtures) cannot
	// grow the dictionary without bound while the repo stays active.
	// Terms interned by a build that then aborted before its segment
	// was retained sit at zero until sweepOrphans; orphanTerms
	// counts those.
	termRefs    []int32
	freeIDs     []uint32
	orphanTerms int
	// peakSegments/peakRejected remember the largest the segments
	// and rejected maps have been, so shrinkMaps can rebuild them
	// after a peak-then-shrink instead of retaining peak bucket
	// capacity the estimate no longer charges for.
	peakSegments int
	peakRejected int
	// rejectedEst is the rejected map's share of estBytes
	// (cloned Rel length + entry charge per file), maintained by
	// setRejected/deleteRejected and folded into overheadEst at
	// commit.
	rejectedEst int64
	// overheadEst is the snapshot+rejected share of estBytes,
	// adjusted by delta when a snapshot commits.
	overheadEst int64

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

// Estimate shares for the dictionary, calibrated with segment
// estimates against measured heap: a retained term costs its bytes
// plus the dict map entry, terms-slice header and allocation
// rounding; an allocated id slot (terms header, refcount, free-list
// share, slice growth waste) is charged once and kept until the
// dictionary resets, so peak churn stays visible to eviction.
const (
	dictTermOverhead = 40
	dictSlotEst      = 20
	repoBaseEst      = 8192
)

func (r *repoIndex) intern(term string) uint32 {
	if id, ok := r.dict[term]; ok {
		return id
	}
	// Clone on first retain. Tokens are substrings of chunk bodies
	// (strings.ToLower returns already-lowercase input unchanged),
	// so storing the substring would pin the whole body backing
	// array for the dictionary's lifetime: a sparse-token near-1MiB
	// file held ~900KB of heap per unique token against a
	// len(term) estimate (REVIEW-U5 B2'). The clone's allocation is
	// what dictTermOverhead charges for.
	term = strings.Clone(term)
	var id uint32
	if n := len(r.freeIDs); n > 0 {
		id = r.freeIDs[n-1]
		r.freeIDs = r.freeIDs[:n-1]
		r.terms[id] = term
		r.termRefs[id] = 0
	} else {
		id = uint32(len(r.terms))
		r.terms = append(r.terms, term)
		r.termRefs = append(r.termRefs, 0)
		r.estBytes.Add(dictSlotEst)
	}
	r.dict[term] = id
	r.orphanTerms++ // until a retained segment references it
	return id
}

// retainTerms/releaseTerms adjust dictionary refcounts for every
// termCount entry in seg. Retaining a term's first reference charges
// its dictionary estimate; releasing its last removes it from the
// dictionary and recycles the id.
func (r *repoIndex) retainTerms(seg *segment) {
	for _, tf := range segTermCounts(seg) {
		for _, tc := range tf {
			if r.termRefs[tc.id] == 0 {
				r.orphanTerms--
				r.estBytes.Add(int64(len(r.terms[tc.id]) + dictTermOverhead))
			}
			r.termRefs[tc.id]++
		}
	}
}

func (r *repoIndex) releaseTerms(seg *segment) {
	for _, tf := range segTermCounts(seg) {
		for _, tc := range tf {
			r.termRefs[tc.id]--
			if r.termRefs[tc.id] == 0 {
				term := r.terms[tc.id]
				delete(r.dict, term)
				r.terms[tc.id] = ""
				r.freeIDs = append(r.freeIDs, tc.id)
				r.estBytes.Add(-int64(len(term) + dictTermOverhead))
			}
		}
	}
}

func segTermCounts(seg *segment) [][]termCount {
	out := make([][]termCount, 0, len(seg.chunks)*2+1)
	out = append(out, seg.pathTF)
	for _, c := range seg.chunks {
		out = append(out, c.bodyTF, c.symbolTF)
	}
	return out
}

// sweepOrphans removes dictionary terms no retained segment
// references (interned by an aborted build). Called when orphans
// dominate or after an aborted update, never on the warm path:
// the scan is O(dictionary).
func (r *repoIndex) sweepOrphans() {
	if r.orphanTerms == 0 {
		return
	}
	for term, id := range r.dict {
		if r.termRefs[id] == 0 {
			delete(r.dict, term)
			r.terms[id] = ""
			r.freeIDs = append(r.freeIDs, id)
		}
	}
	r.orphanTerms = 0
}

// resetDictionary drops the dictionary slices entirely. Only valid
// with no resident segments; releases peak-churn slice capacity and
// its slot estimate instead of holding it for the repo's lifetime.
func (r *repoIndex) resetDictionary() {
	if len(r.segments) > 0 {
		return
	}
	r.estBytes.Add(-int64(len(r.terms)) * dictSlotEst)
	r.dict = map[string]uint32{}
	r.terms = nil
	r.termRefs = nil
	r.freeIDs = nil
	r.orphanTerms = 0
}

// compactDictionary rebuilds dict/terms/termRefs at live size and
// remaps term ids in every resident segment, when freed ids
// dominate. Refcounting alone bounds the live dictionary, but the
// slices and map buckets keep peak capacity: after a peak-then-
// shrink (200 files x 1000 terms, then 199 deleted) heap stayed
// 2.55x the shrunk estimate, so a shrunk repo admitted neighbours
// against heap it still held (REVIEW-U5 B2'). Compaction releases
// that capacity and the slot estimate with it. It runs at update
// commit, never on the warm path, and only when dead ids exceed
// half the live dictionary, so its O(total termCount entries) scan
// is paid for by the deletions that freed those ids. Reports
// whether it compacted.
func (r *repoIndex) compactDictionary() bool {
	if len(r.freeIDs) <= 1024 || len(r.freeIDs)*2 <= len(r.dict) {
		return false
	}
	r.sweepOrphans() // orphans are dead weight; do not carry them over
	remap := make([]uint32, len(r.terms))
	terms := make([]string, 0, len(r.dict))
	refs := make([]int32, 0, len(r.dict))
	dict := make(map[string]uint32, len(r.dict))
	for oldID, term := range r.terms {
		if term == "" {
			continue // freed slot
		}
		remap[oldID] = uint32(len(terms))
		dict[term] = remap[oldID]
		terms = append(terms, term)
		refs = append(refs, r.termRefs[oldID])
	}
	for _, seg := range r.segments {
		for _, tf := range segTermCounts(seg) {
			for i := range tf {
				tf[i].id = remap[tf[i].id]
			}
			sort.Slice(tf, func(i, j int) bool { return tf[i].id < tf[j].id })
		}
	}
	r.estBytes.Add(-int64(len(r.terms)-len(terms)) * dictSlotEst)
	r.dict, r.terms, r.termRefs, r.freeIDs = dict, terms, refs, nil
	return true
}

// shrinkMaps rebuilds the segments/rejected maps at live size after
// a peak-then-shrink, for the same reason compactDictionary rebuilds
// the dictionary: Go maps never return bucket capacity on delete.
func (r *repoIndex) shrinkMaps() {
	if r.peakSegments > 1024 && len(r.segments)*4 < r.peakSegments {
		segments := make(map[string]*segment, len(r.segments))
		for rel, seg := range r.segments {
			segments[rel] = seg
		}
		r.segments = segments
		r.peakSegments = len(segments)
	}
	if r.peakRejected > 1024 && len(r.rejected)*4 < r.peakRejected {
		rejected := make(map[string]repofiles.File, len(r.rejected))
		for rel, file := range r.rejected {
			rejected[rel] = file
		}
		r.rejected = rejected
		r.peakRejected = len(rejected)
	}
}

// setRejected remembers file as unindexable at this identity. Rel
// is cloned: it is a substring of the ls-files output, and a
// rejected entry outlives the snapshot that produced it, so
// retaining it would pin that whole listing (REVIEW-U5 B2').
func (r *repoIndex) setRejected(file repofiles.File) {
	file.Rel = strings.Clone(file.Rel)
	if old, ok := r.rejected[file.Rel]; ok {
		r.rejectedEst -= int64(len(old.Rel) + 128)
	}
	r.rejected[file.Rel] = file
	r.rejectedEst += int64(len(file.Rel) + 128)
	if len(r.rejected) > r.peakRejected {
		r.peakRejected = len(r.rejected)
	}
}

func (r *repoIndex) deleteRejected(rel string) {
	if old, ok := r.rejected[rel]; ok {
		delete(r.rejected, rel)
		r.rejectedEst -= int64(len(old.Rel) + 128)
	}
}

func (r *repoIndex) termFreq(tokens []string) ([]termCount, int) {
	if len(tokens) == 0 {
		return nil, 0
	}
	counts := make(map[uint32]int32, len(tokens))
	for _, tok := range tokens {
		counts[r.intern(tok)]++
	}
	tf := make([]termCount, 0, len(counts))
	for id, n := range counts {
		tf = append(tf, termCount{id: id, n: n})
	}
	sort.Slice(tf, func(i, j int) bool { return tf[i].id < tf[j].id })
	return tf, len(tokens)
}

func (r *repoIndex) addSegment(seg *segment) {
	// Retain the new segment's terms before removing the old one:
	// terms shared by both must never transiently reach zero and be
	// freed out from under the new segment.
	r.retainTerms(seg)
	seg.retained = true
	if old := r.segments[seg.rel]; old != nil {
		r.removeSegment(old)
	}
	r.segments[seg.rel] = seg
	if len(r.segments) > r.peakSegments {
		r.peakSegments = len(r.segments)
	}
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
	if seg.retained {
		seg.retained = false
		r.releaseTerms(seg)
	}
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

	if err := repo.mu.lockCtx(ctx); err != nil {
		return nil, err
	}
	defer repo.mu.Unlock()

	indexStart := time.Now()
	if err := m.update(ctx, repo); err != nil {
		return nil, err
	}
	indexMS := time.Since(indexStart).Milliseconds()
	m.evictOverBudget(repo)

	candidates, err := repo.score(ctx, terms, q.Glob, strings.TrimSuffix(q.Prefix, "/"))
	if err != nil {
		return nil, err
	}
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
// redoes the diff. Segments already rebuilt are kept, but a segment
// is only ever reused when its recorded identity equals the current
// snapshot file (seg.file == file): after a failed update the next
// diff reports those files as added, not unchanged, and reusing a
// segment merely because one exists would commit the new snapshot
// over stale content and bypass the estimate cap on retry. The cap
// is therefore also re-checked after the loop, before committing,
// and a cap error drops the whole repository index so resident
// memory is not held by an index that can never answer; the next
// query rebuilds and errors again while the repo stays over cap.
func (m *Manager) update(ctx context.Context, repo *repoIndex) error {
	buildCtx, cancel := context.WithTimeout(ctx, m.opts.BuildTimeout)
	defer cancel()
	snap, err := repofiles.Take(buildCtx, repo.root)
	if err != nil {
		return m.buildError(ctx, err)
	}
	// Added/changed need no set: reuse is decided per file by
	// segment identity (seg.file == file), which covers both.
	_, _, removed := repofiles.Diff(repo.snapshot, snap)
	for _, rel := range removed {
		if seg := repo.segments[rel]; seg != nil {
			repo.removeSegment(seg)
		}
		repo.deleteRejected(rel)
	}
	built := 0
	for _, file := range snap.Files {
		if err := buildCtx.Err(); err != nil {
			repo.sweepOrphans()
			return m.buildError(ctx, err)
		}
		if m.skipRel != nil && m.skipRel(file.Rel) {
			continue
		}
		if seg := repo.segments[file.Rel]; seg != nil && seg.file == file {
			continue // unchanged and indexed at this exact identity
		}
		if prev, ok := repo.rejected[file.Rel]; ok && prev == file {
			continue // still unindexable at this identity
		}
		seg, outcome, err := repo.buildSegment(buildCtx, repo.root, file, m.opts.MaxFileBytes)
		if err != nil {
			repo.sweepOrphans()
			return m.buildError(ctx, err)
		}
		switch outcome {
		case readOK:
			repo.addSegment(seg)
			repo.deleteRejected(file.Rel)
			built++
		case readRejected:
			if old := repo.segments[file.Rel]; old != nil {
				repo.removeSegment(old)
			}
			repo.setRejected(file)
		case readTransient:
			if old := repo.segments[file.Rel]; old != nil && old.file != file {
				// The indexed bytes are no longer the file's bytes.
				repo.removeSegment(old)
			}
		}
		if repo.estBytes.Load() > m.opts.MaxRepoBytes {
			m.dropRepo(repo)
			return m.capError()
		}
	}
	// Snapshot+rejected share of the estimate, by delta so warm
	// queries do not drift. Applied before the final cap check so
	// the check sees the full resident estimate.
	overhead := snapshotEst(snap) + repo.rejectedEst
	repo.estBytes.Add(overhead - repo.overheadEst)
	repo.overheadEst = overhead
	if repo.estBytes.Load() > m.opts.MaxRepoBytes {
		m.dropRepo(repo)
		return m.capError()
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
	if len(repo.segments) == 0 {
		repo.resetDictionary()
	} else if !repo.compactDictionary() &&
		repo.orphanTerms > 1024 && repo.orphanTerms > len(repo.dict)/4 {
		repo.sweepOrphans()
	}
	repo.shrinkMaps()
	return nil
}

// snapshotEst estimates a snapshot's resident share: the Files slice
// (48 B per File) and the ls-files output backing the Rel strings
// share (len(Rel)+1 per file), with rounding margin.
func snapshotEst(snap *repofiles.Snapshot) int64 {
	est := int64(256)
	for _, f := range snap.Files {
		est += int64(64 + len(f.Rel) + 1)
	}
	return est
}

func (m *Manager) capError() error {
	return fmt.Errorf("code index for this repository exceeds the %d MiB estimate cap; use search, or narrow the repository", m.opts.MaxRepoBytes>>20)
}

// dropRepo removes repo from the cache (cap error: free the resident
// index instead of holding an unanswerable one). The caller still
// holds its acquire reference and repo.mu; the object is garbage
// once the query returns.
func (m *Manager) dropRepo(repo *repoIndex) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.repos[repo.root] == repo {
		delete(m.repos, repo.root)
	}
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
	if !repofiles.ComponentsOK(root, cand.seg.rel) {
		// Intermediate directory swapped for a symlink since the
		// snapshot: never read through it outside the root.
		return "", false
	}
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
			mu:       make(repoLock, 1),
			root:     root,
			segments: map[string]*segment{},
			rejected: map[string]repofiles.File{},
			dict:     map[string]uint32{},
		}
		repo.estBytes.Store(repoBaseEst)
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
