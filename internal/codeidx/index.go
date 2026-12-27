// Package codeidx is an in-memory ranked code index over one git
// repository at a time: BM25F over per-file segments, refreshed from
// a repofiles snapshot on every query.
//
// Memory only, by design (PLAN2-OPUS 5.3): a cold build is tens to
// hundreds of milliseconds on the repositories this serves, so an
// on-disk cache would buy nothing and would copy file contents —
// including anything secret that slipped past the name exclusions —
// to a second place on disk. Nothing in this package writes to disk.
//
// One segment per file, replaced whole when the file changes.
// Document frequency is summed at query time over the segments, so
// there is no global postings list to repair on an incremental
// update; the cost is a scan of every chunk per query term, which
// the benchmarks bound.
package codeidx

import (
	"bytes"
	"context"
	"math"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/deepyeet/remote-mcp/internal/repofiles"
)

// Hit is one ranked chunk.
type Hit struct {
	Path      string  `json:"path"`
	StartLine int     `json:"start_line"`
	EndLine   int     `json:"end_line"`
	Symbol    string  `json:"symbol,omitempty"`
	Score     float64 `json:"score"`
	Snippet   string  `json:"snippet"`
}

// segment is one file's index entry. Term frequencies are sorted
// (term id, count) slices keyed by interned token id
// (repoIndex.dict): a map per chunk cost several times the heap of
// the data itself (measured 3.5x the old estimate on a real repo),
// while a sorted slice is 8 bytes per entry and binary-searches
// fast enough for the handful of query terms scored per chunk.
type segment struct {
	rel      string
	file     repofiles.File // identity the content was read from
	chunks   []*chunk
	pathTF   []termCount
	pathLen  int
	testFile bool
	estBytes int64
	retained bool // dictionary refcounts include this segment

	// Aggregates for corpus averages, maintained by repoIndex.
	bodyLenTotal   int
	symbolLenTotal int
}

type chunk struct {
	start, end int
	symbol     string
	bodyTF     []termCount
	bodyLen    int
	symbolTF   []termCount
	symbolLen  int
}

// termCount is one term's frequency in one field.
type termCount struct {
	id uint32
	n  int32
}

// count returns id's frequency in a sorted termCount slice.
func tfCount(tf []termCount, id uint32) int {
	i := sort.Search(len(tf), func(i int) bool { return tf[i].id >= id })
	if i < len(tf) && tf[i].id == id {
		return int(tf[i].n)
	}
	return 0
}

// secretName reports whether a path is excluded from the index by
// name. Every path component is checked, not just the base name, so
// secrets/db.txt and credentials/prod.json are excluded like
// mysecret.txt. Patterns (case-insensitive, per component): .env*
// and *.env / *.env.* (a backup suffix does not un-secret a file:
// prod.env.bak, cert.p12.bak), *.pem / *.pem.*, *.key / *.key.*,
// *.p12 / *.pfx / *.jks / *.keystore / *.kdbx (each also with a
// trailing .*), *.tfstate / *.tfvars (likewise), id_rsa /
// id_ed25519 / id_ecdsa / id_dsa (also after a _/-/. prefix, e.g.
// my_id_rsa), *credential*, *secret*, *creds*, .netrc, .npmrc,
// .pypirc, auth.json, *service-account* / *service_account*,
// kubeconfig, and the .aws / .ssh / .gnupg / .docker / .kube
// directories. Generic names like token.txt are
// deliberately not excluded: token is ordinary code vocabulary.
// This limits accidental exposure through snippets; it is not a
// security boundary, since read and search already have the
// account's full access, and a copy or hardlink under an innocuous
// name is indexed. Excluded files are counted in files_skipped.
func secretName(rel string) bool {
	for _, comp := range strings.Split(rel, "/") {
		if secretComponent(strings.ToLower(comp)) {
			return true
		}
	}
	return false
}

func secretComponent(c string) bool {
	switch {
	case strings.HasPrefix(c, ".env"),
		strings.HasSuffix(c, ".env"), strings.Contains(c, ".env."),
		strings.HasSuffix(c, ".pem"), strings.Contains(c, ".pem."),
		strings.HasSuffix(c, ".key"), strings.Contains(c, ".key."),
		strings.HasSuffix(c, ".p12"), strings.Contains(c, ".p12."),
		strings.HasSuffix(c, ".pfx"), strings.Contains(c, ".pfx."),
		strings.HasSuffix(c, ".jks"), strings.Contains(c, ".jks."),
		strings.HasSuffix(c, ".keystore"), strings.Contains(c, ".keystore."),
		strings.HasSuffix(c, ".kdbx"), strings.Contains(c, ".kdbx."),
		strings.HasSuffix(c, ".tfstate"), strings.Contains(c, ".tfstate."),
		strings.HasSuffix(c, ".tfvars"), strings.Contains(c, ".tfvars."),
		strings.Contains(c, "credential"),
		strings.Contains(c, "secret"),
		strings.Contains(c, "creds"),
		strings.Contains(c, "service-account"),
		strings.Contains(c, "service_account"),
		c == "kubeconfig", strings.HasPrefix(c, "kubeconfig."):
		return true
	}
	switch c {
	case ".netrc", ".npmrc", ".pypirc", "auth.json",
		".aws", ".ssh", ".gnupg", ".docker", ".kube":
		return true
	}
	for _, key := range []string{"id_rsa", "id_ed25519", "id_ecdsa", "id_dsa"} {
		if strings.HasPrefix(c, key) || strings.Contains(c, "_"+key) ||
			strings.Contains(c, "-"+key) || strings.Contains(c, "."+key) {
			return true
		}
	}
	return false
}

// readOutcome classifies a file that could not be indexed.
type readOutcome int

const (
	readOK readOutcome = iota
	// readRejected: deterministically not indexable at this identity
	// (secret name, binary, over the size cap). Remembered until the
	// file changes, so warm queries do not re-read it.
	readRejected
	// readTransient: vanished, unreadable, or changed while being
	// read. Retried on the next query; never presented as indexed.
	readTransient
)

// buildSegment reads one file and indexes it, honouring ctx (the
// build budget) in the read loop, per chunk and inside tokenize, so
// a single pathological file cannot overrun the budget. The content
// is checked
// against the snapshot identity before and after the read: a file
// that changed since the snapshot is not indexed from its new bytes
// under the old snapshot (results reflect the snapshot taken in the
// same call); it is retried next query, when the snapshot sees it.
func (r *repoIndex) buildSegment(ctx context.Context, root string, file repofiles.File, maxFileBytes int64) (*segment, readOutcome, error) {
	if secretName(file.Rel) || file.Size > maxFileBytes {
		return nil, readRejected, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, readTransient, err
	}
	if !repofiles.ComponentsOK(root, file.Rel) {
		// An intermediate directory is a symlink (swapped in after
		// the snapshot, or the snapshot raced it): never follow it
		// outside the root. Transient, so a restored real directory
		// is indexed on the next query.
		return nil, readTransient, nil
	}
	full := filepath.Join(root, filepath.FromSlash(file.Rel))
	f, err := os.Open(full)
	if err != nil {
		return nil, readTransient, nil
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || !sameIdentity(info, file) {
		return nil, readTransient, nil
	}
	content := make([]byte, 0, file.Size)
	buf := make([]byte, 32<<10)
	for {
		if err := ctx.Err(); err != nil {
			return nil, readTransient, err
		}
		n, rerr := f.Read(buf)
		content = append(content, buf[:n]...)
		if int64(len(content)) > maxFileBytes {
			return nil, readRejected, nil
		}
		if rerr != nil {
			break
		}
	}
	if int64(len(content)) != file.Size {
		return nil, readTransient, nil
	}
	if after, err := f.Stat(); err != nil || !sameIdentity(after, file) {
		return nil, readTransient, nil
	}
	if isBinary(content) {
		return nil, readRejected, nil
	}
	text := string(content)
	if !utf8.ValidString(text) {
		// Not binary (no NUL) but not UTF-8 either, e.g. Latin-1
		// comments. Index the ASCII structure; snippets come out
		// sanitized rather than the file being invisible.
		text = strings.ToValidUTF8(text, "�")
	}
	lines := splitLines(text)
	// Clone Rel: it is a substring of the ls-files output, and the
	// segment outlives the snapshot that produced it, so retaining
	// it would pin that whole listing (REVIEW-U5 B2'). The
	// snapshot's own Rel strings pin the current listing, whose
	// bytes snapshotEst charges for.
	file.Rel = strings.Clone(file.Rel)
	seg := &segment{rel: file.Rel, file: file, testFile: isTestPath(file.Rel)}
	pathTokens, err := tokenizeCtx(ctx, file.Rel)
	if err != nil {
		return nil, readTransient, err
	}
	seg.pathTF, seg.pathLen = r.termFreq(pathTokens)
	for _, rc := range chunkFile(file.Rel, lines) {
		if err := ctx.Err(); err != nil {
			return nil, readTransient, err
		}
		// Clone the symbol: a regex capture is a substring of a
		// line, itself a substring of the whole file text, so
		// retaining it would pin the full file content per segment
		// against a len(symbol) estimate (REVIEW-U5 B2'). Go
		// declaration names happen to be copied by the parser
		// today; cloning both keeps the invariant in one place.
		c := &chunk{start: rc.start, end: rc.end, symbol: strings.Clone(rc.symbol)}
		body := strings.Join(lines[rc.start-1:rc.end], "\n")
		bodyTokens, err := tokenizeCtx(ctx, body)
		if err != nil {
			return nil, readTransient, err
		}
		c.bodyTF, c.bodyLen = r.termFreq(bodyTokens)
		if rc.symbol != "" {
			symbolTokens, err := tokenizeCtx(ctx, rc.symbol)
			if err != nil {
				return nil, readTransient, err
			}
			c.symbolTF, c.symbolLen = r.termFreq(symbolTokens)
		}
		seg.chunks = append(seg.chunks, c)
		seg.bodyLenTotal += c.bodyLen
		seg.symbolLenTotal += c.symbolLen
	}
	seg.estBytes = seg.estimate()
	return seg, readOK, nil
}

// sameIdentity compares an open file against the snapshot entry.
// Size and mtime always; inode and ctime where the platform gives
// them. A symlink swapped in after the snapshot points at a
// different inode and fails here on Linux/macOS.
func sameIdentity(info os.FileInfo, file repofiles.File) bool {
	if info.Size() != file.Size || info.ModTime().UnixNano() != file.MTime {
		return false
	}
	ctime, ino := repofiles.Identity(info)
	if file.Ino != 0 && ino != 0 && ino != file.Ino {
		return false
	}
	if file.CTime != 0 && ctime != 0 && ctime != file.CTime {
		return false
	}
	return true
}

// estimate is the segment's share of the resident-size budget,
// calibrated against measured live heap (runtime.MemStats after GC)
// on real and synthetic repositories; see the manager's dictionary
// and snapshot accounting for the other shares. Coefficients cover
// the segment/chunk structs, slice headers and growth waste, the
// segments-map entry, and termCount slice backing + allocation
// rounding. It is an accounting number for eviction and caps, kept
// within roughly 1.5x of heap by the calibration tests/probes, not
// a measurement of any one segment.
func (s *segment) estimate() int64 {
	// Base: segment struct, segments-map entry, chunks slice
	// backing share and the cloned Rel allocation. Per chunk:
	// chunk struct and symbol allocation. termCount entries are
	// 8 B of slice backing; 10 B covers allocation rounding, and
	// each non-empty TF slice carries a fixed share. Recalibrated
	// after the B2' clone fix removed the pinned file bodies the
	// previous coefficients implicitly covered (example-launcher
	// heap fell 43.8 MB -> 21.3 MB at the same 36.3 MB estimate;
	// with these coefficients heap/estimate measures 0.8-1.0
	// across example-app, dict-heavy synthetic and many-tiny-files
	// shapes).
	est := int64(256 + len(s.rel) + len(s.pathTF)*10)
	if len(s.pathTF) > 0 {
		est += 32
	}
	for _, c := range s.chunks {
		est += int64(128 + len(c.symbol) + (len(c.bodyTF)+len(c.symbolTF))*10)
		if c.symbol != "" {
			est += 16
		}
		if len(c.bodyTF) > 0 {
			est += 32
		}
		if len(c.symbolTF) > 0 {
			est += 32
		}
	}
	return est
}

func isBinary(content []byte) bool {
	probe := content
	if len(probe) > 8192 {
		probe = probe[:8192]
	}
	return bytes.IndexByte(probe, 0) >= 0
}

// --- scoring ---

// BM25F parameters. Field weights: symbol x4, path x3, body x1;
// test files x0.7 overall.
const (
	bm25K1       = 1.2
	bm25B        = 0.75
	weightSymbol = 4.0
	weightPath   = 3.0
	weightBody   = 1.0
	testFileMul  = 0.7
)

type scoredChunk struct {
	seg   *segment
	chunk *chunk
	score float64
}

// score ranks every chunk matching the glob/prefix filter. Ties
// break by path, then start line, so results are deterministic and
// an incremental index ranks exactly like a fresh one. ctx is
// checked periodically through the document-frequency and scoring
// scans, so a cancelled query does not hold the repository lock for
// a full scan of a large index.
func (r *repoIndex) score(ctx context.Context, terms []string, glob, prefix string) ([]scoredChunk, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	termIDs := make([]uint32, 0, len(terms))
	for _, term := range terms {
		if id, ok := r.dict[term]; ok {
			termIDs = append(termIDs, id)
		}
	}
	if len(termIDs) == 0 || r.totalChunks == 0 {
		return nil, nil
	}
	matcher := compileGlob(glob)
	avgBody := float64(r.bodyLenTotal) / float64(r.totalChunks)
	avgSymbol := float64(r.symbolLenTotal) / float64(r.totalChunks)
	avgPath := float64(r.pathLenTotal) / float64(r.totalChunks)

	// Document frequency per term, summed over segments at query
	// time: chunks containing the term in any field.
	idf := make(map[uint32]float64, len(termIDs))
	for _, id := range termIDs {
		df := 0
		seen := 0
		for _, seg := range r.segments {
			seen++
			if seen%256 == 0 {
				if err := ctx.Err(); err != nil {
					return nil, err
				}
			}
			inPath := tfCount(seg.pathTF, id) > 0
			for _, c := range seg.chunks {
				if inPath || tfCount(c.bodyTF, id) > 0 || tfCount(c.symbolTF, id) > 0 {
					df++
				}
			}
		}
		if df > 0 {
			n := float64(r.totalChunks)
			idf[id] = math.Log(1 + (n-float64(df)+0.5)/(float64(df)+0.5))
		}
	}

	var out []scoredChunk
	seen := 0
	for _, seg := range r.segments {
		seen++
		if seen%256 == 0 {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
		}
		if prefix != "" && seg.rel != prefix && !strings.HasPrefix(seg.rel, prefix+"/") {
			continue
		}
		if !matcher.match(seg.rel) {
			continue
		}
		for _, c := range seg.chunks {
			var score float64
			for _, id := range termIDs {
				termIDF, ok := idf[id]
				if !ok {
					continue
				}
				tf := weightSymbol*normTF(tfCount(c.symbolTF, id), c.symbolLen, avgSymbol) +
					weightPath*normTF(tfCount(seg.pathTF, id), seg.pathLen, avgPath) +
					weightBody*normTF(tfCount(c.bodyTF, id), c.bodyLen, avgBody)
				if tf > 0 {
					score += termIDF * tf * (bm25K1 + 1) / (tf + bm25K1)
				}
			}
			if score > 0 {
				if seg.testFile {
					score *= testFileMul
				}
				out = append(out, scoredChunk{seg: seg, chunk: c, score: score})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].score != out[j].score {
			return out[i].score > out[j].score
		}
		if out[i].seg.rel != out[j].seg.rel {
			return out[i].seg.rel < out[j].seg.rel
		}
		return out[i].chunk.start < out[j].chunk.start
	})
	return out, nil
}

// normTF is BM25 length normalization for one field. A field that is
// empty corpus-wide (avg 0, e.g. no symbols anywhere) contributes 0.
func normTF(tf, length int, avg float64) float64 {
	if tf == 0 || avg <= 0 {
		return 0
	}
	return float64(tf) / (1 - bm25B + bm25B*float64(length)/avg)
}

// --- glob ---

// globMatcher is a compiled glob, matched against every segment in
// a score scan, so the pattern is split once per query.
type globMatcher struct {
	pattern []string // slash segments; nil matches everything
	base    string   // no-"/" pattern: match base name at any depth
}

func compileGlob(g string) globMatcher {
	if g == "" {
		return globMatcher{}
	}
	if !strings.Contains(g, "/") {
		return globMatcher{base: g}
	}
	return globMatcher{pattern: strings.Split(strings.TrimPrefix(g, "/"), "/")}
}

func (m globMatcher) match(rel string) bool {
	if m.base != "" {
		ok, _ := path.Match(m.base, path.Base(rel))
		return ok
	}
	if m.pattern == nil {
		return true
	}
	return matchSegments(m.pattern, strings.Split(rel, "/"))
}

// matchGlob matches a slash-separated relative path, with the same
// semantics as the search tool: a pattern without "/" matches the
// base name at any depth; otherwise it matches the whole relative
// path and "**" spans directories.
func matchGlob(g, rel string) bool {
	return compileGlob(g).match(rel)
}

// matchSegments matches pattern segments against name segments,
// "**" spanning zero or more whole segments. It is the classic
// greedy wildcard scan with last-"**" backtracking: O(len(pattern)
// x len(name)) segment matches worst case, never exponential. The
// previous recursion on every "**" made a crafted glob
// (**/x repeated) exponential in path depth, under the repo lock.
func matchSegments(pattern, name []string) bool {
	p, n := 0, 0
	star, starName := -1, 0 // last "**" position and the name index it had consumed up to
	for n < len(name) {
		switch {
		case p < len(pattern) && pattern[p] != "**" && segmentMatch(pattern[p], name[n]):
			p++
			n++
		case p < len(pattern) && pattern[p] == "**":
			star, starName = p, n
			p++
		case star >= 0:
			// Let the last "**" consume one more segment and retry.
			p = star + 1
			starName++
			n = starName
		default:
			return false
		}
	}
	for p < len(pattern) && pattern[p] == "**" {
		p++
	}
	return p == len(pattern)
}

func segmentMatch(pattern, name string) bool {
	ok, _ := path.Match(pattern, name)
	return ok
}

func validGlob(g string) error {
	if g == "" {
		return nil
	}
	for _, seg := range strings.Split(g, "/") {
		if seg == "**" {
			continue
		}
		if _, err := path.Match(seg, ""); err != nil {
			return err
		}
	}
	return nil
}
