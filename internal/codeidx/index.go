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

// segment is one file's index entry. Term frequencies are keyed by
// interned token id (repoIndex.dict) to keep the resident size down.
type segment struct {
	rel      string
	file     repofiles.File // identity the content was read from
	chunks   []*chunk
	pathTF   map[uint32]int
	pathLen  int
	testFile bool
	estBytes int64

	// Aggregates for corpus averages, maintained by repoIndex.
	bodyLenTotal   int
	symbolLenTotal int
}

type chunk struct {
	start, end int
	symbol     string
	bodyTF     map[uint32]int
	bodyLen    int
	symbolTF   map[uint32]int
	symbolLen  int
}

// secretName reports whether a file name is excluded from the index
// by name: .env*, *.pem, *.key, *.p12, id_rsa*, id_ed25519*,
// *credentials*, *secret* (case-insensitive, base name only). This
// limits accidental exposure through snippets; it is not a security
// boundary, since read and search already have the account's full
// access. Excluded files are counted in files_skipped.
func secretName(rel string) bool {
	base := strings.ToLower(path.Base(rel))
	switch {
	case strings.HasPrefix(base, ".env"),
		strings.HasSuffix(base, ".pem"),
		strings.HasSuffix(base, ".key"),
		strings.HasSuffix(base, ".p12"),
		strings.HasPrefix(base, "id_rsa"),
		strings.HasPrefix(base, "id_ed25519"),
		strings.Contains(base, "credentials"),
		strings.Contains(base, "secret"):
		return true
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

// buildSegment reads one file and indexes it. The content is checked
// against the snapshot identity before and after the read: a file
// that changed since the snapshot is not indexed from its new bytes
// under the old snapshot (results reflect the snapshot taken in the
// same call); it is retried next query, when the snapshot sees it.
func (r *repoIndex) buildSegment(root string, file repofiles.File, maxFileBytes int64) (*segment, readOutcome) {
	if secretName(file.Rel) || file.Size > maxFileBytes {
		return nil, readRejected
	}
	full := filepath.Join(root, filepath.FromSlash(file.Rel))
	f, err := os.Open(full)
	if err != nil {
		return nil, readTransient
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || !sameIdentity(info, file) {
		return nil, readTransient
	}
	content := make([]byte, 0, file.Size)
	buf := make([]byte, 32<<10)
	for {
		n, rerr := f.Read(buf)
		content = append(content, buf[:n]...)
		if int64(len(content)) > maxFileBytes {
			return nil, readRejected
		}
		if rerr != nil {
			break
		}
	}
	if int64(len(content)) != file.Size {
		return nil, readTransient
	}
	if after, err := f.Stat(); err != nil || !sameIdentity(after, file) {
		return nil, readTransient
	}
	if isBinary(content) {
		return nil, readRejected
	}
	text := string(content)
	if !utf8.ValidString(text) {
		// Not binary (no NUL) but not UTF-8 either, e.g. Latin-1
		// comments. Index the ASCII structure; snippets come out
		// sanitized rather than the file being invisible.
		text = strings.ToValidUTF8(text, "�")
	}
	lines := splitLines(text)
	seg := &segment{rel: file.Rel, file: file, testFile: isTestPath(file.Rel)}
	seg.pathTF, seg.pathLen = r.termFreq(tokenize(file.Rel))
	for _, rc := range chunkFile(file.Rel, lines) {
		c := &chunk{start: rc.start, end: rc.end, symbol: rc.symbol}
		body := strings.Join(lines[rc.start-1:rc.end], "\n")
		c.bodyTF, c.bodyLen = r.termFreq(tokenize(body))
		if rc.symbol != "" {
			c.symbolTF, c.symbolLen = r.termFreq(tokenize(rc.symbol))
		}
		seg.chunks = append(seg.chunks, c)
		seg.bodyLenTotal += c.bodyLen
		seg.symbolLenTotal += c.symbolLen
	}
	seg.estBytes = seg.estimate()
	return seg, readOK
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

// estimate is the segment's share of the resident-size budget: map
// entries and chunk records at rough Go sizes. It is an accounting
// number for eviction, not a measurement.
func (s *segment) estimate() int64 {
	est := int64(128 + len(s.rel) + len(s.pathTF)*24)
	for _, c := range s.chunks {
		est += int64(96 + len(c.symbol) + (len(c.bodyTF)+len(c.symbolTF))*24)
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
// an incremental index ranks exactly like a fresh one.
func (r *repoIndex) score(terms []string, glob, prefix string) []scoredChunk {
	termIDs := make([]uint32, 0, len(terms))
	for _, term := range terms {
		if id, ok := r.dict[term]; ok {
			termIDs = append(termIDs, id)
		}
	}
	if len(termIDs) == 0 || r.totalChunks == 0 {
		return nil
	}
	avgBody := float64(r.bodyLenTotal) / float64(r.totalChunks)
	avgSymbol := float64(r.symbolLenTotal) / float64(r.totalChunks)
	avgPath := float64(r.pathLenTotal) / float64(r.totalChunks)

	// Document frequency per term, summed over segments at query
	// time: chunks containing the term in any field.
	idf := make(map[uint32]float64, len(termIDs))
	for _, id := range termIDs {
		df := 0
		for _, seg := range r.segments {
			inPath := seg.pathTF[id] > 0
			for _, c := range seg.chunks {
				if inPath || c.bodyTF[id] > 0 || c.symbolTF[id] > 0 {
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
	for _, seg := range r.segments {
		if prefix != "" && seg.rel != prefix && !strings.HasPrefix(seg.rel, prefix+"/") {
			continue
		}
		if glob != "" && !matchGlob(glob, seg.rel) {
			continue
		}
		for _, c := range seg.chunks {
			var score float64
			for _, id := range termIDs {
				termIDF, ok := idf[id]
				if !ok {
					continue
				}
				tf := weightSymbol*normTF(c.symbolTF[id], c.symbolLen, avgSymbol) +
					weightPath*normTF(seg.pathTF[id], seg.pathLen, avgPath) +
					weightBody*normTF(c.bodyTF[id], c.bodyLen, avgBody)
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
	return out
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

// matchGlob matches a slash-separated relative path, with the same
// semantics as the search tool: a pattern without "/" matches the
// base name at any depth; otherwise it matches the whole relative
// path and "**" spans directories.
func matchGlob(g, rel string) bool {
	if g == "" {
		return true
	}
	if !strings.Contains(g, "/") {
		ok, _ := path.Match(g, path.Base(rel))
		return ok
	}
	return matchSegments(strings.Split(strings.TrimPrefix(g, "/"), "/"),
		strings.Split(rel, "/"))
}

func matchSegments(pattern, name []string) bool {
	for len(pattern) > 0 {
		if pattern[0] == "**" {
			for len(pattern) > 1 && pattern[1] == "**" {
				pattern = pattern[1:]
			}
			if len(pattern) == 1 {
				return true
			}
			for i := 0; i <= len(name); i++ {
				if matchSegments(pattern[1:], name[i:]) {
					return true
				}
			}
			return false
		}
		if len(name) == 0 {
			return false
		}
		if ok, _ := path.Match(pattern[0], name[0]); !ok {
			return false
		}
		pattern, name = pattern[1:], name[1:]
	}
	return len(name) == 0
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
