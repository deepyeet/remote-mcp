package lsp

// Safe rename planning (textDocument/rename). Writes NOTHING to disk:
// callers commit the returned FileEdits through the U2 atomic commit
// engine. Error strings never interpolate new_name, symbol names, or
// file content.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"unicode"
	"unicode/utf8"

	"github.com/deepyeet/remote-mcp/internal/repofiles"
)

const (
	maxRenameFiles      = 200
	maxRenameTotalBytes = 32 << 20
	maxNewNameBytes     = 256
	maxUnrenamedMatches = 100
	maxMatchScanBytes   = 1 << 20
)

type lspTextEdit struct {
	Range   textRange `json:"range"`
	NewText string    `json:"newText"`
}

type lspWorkspaceEdit struct {
	Changes         map[string][]lspTextEdit `json:"changes"`
	DocumentChanges []json.RawMessage        `json:"documentChanges"`
}

type lspTextDocumentEdit struct {
	TextDocument struct {
		URI     string `json:"uri"`
		Version *int   `json:"version"`
	} `json:"textDocument"`
	Edits []lspTextEdit `json:"edits"`
}

func validateNewName(name string) error {
	if len(name) == 0 || len(name) > maxNewNameBytes || !utf8.ValidString(name) {
		return errors.New("new_name must be non-empty valid UTF-8 of at most 256 bytes")
	}
	for _, r := range name {
		if unicode.IsSpace(r) || unicode.IsControl(r) || r == '/' || r == '\\' {
			return errors.New("new_name must not contain whitespace, control characters, or slashes")
		}
	}
	return nil
}

// Rename asks the language server to rename the symbol at q and
// returns the prepared FileEdits plus any whole-word unrenamed_matches
// in files the server did not edit. It writes nothing to disk.
func (m *Manager) Rename(ctx context.Context, root string, q RenameQuery) ([]FileEdit, []Match, error) {
	if err := validateNewName(q.NewName); err != nil {
		return nil, nil, err
	}
	if q.Path == "" {
		return nil, nil, errors.New("rename requires path")
	}
	if q.Line < 1 {
		return nil, nil, errors.New("rename requires a 1-based line >= 1")
	}
	if q.Column < 0 {
		return nil, nil, errors.New("column must be >= 1 when set")
	}
	if q.Symbol == "" && q.Column == 0 {
		return nil, nil, errors.New("rename requires symbol or column")
	}
	l, err := resolveFileLanguage(q.Language, q.Path)
	if err != nil {
		return nil, nil, err
	}

	inst, err := m.acquire(ctx, root, l)
	if err != nil {
		return nil, nil, err
	}
	defer m.release(inst)

	if err := inst.lockOp(ctx); err != nil {
		return nil, nil, err
	}
	defer inst.unlockOp()

	for attempt := 0; attempt < 2; attempt++ {
		edits, matches, retry, err := inst.planRenameOnce(ctx, q)
		if err != nil {
			return nil, nil, err
		}
		if retry {
			if attempt == 0 {
				continue
			}
			return nil, nil, errors.New("edited file changed on disk during rename even after retry; nothing was written")
		}
		return edits, matches, nil
	}
	return nil, nil, errors.New("rename could not complete against a stable snapshot; nothing was written")
}

func (inst *instance) planRenameOnce(ctx context.Context, q RenameQuery) ([]FileEdit, []Match, bool, error) {
	// Step 1: sync snapshot and request rename.
	snap1, _, err := inst.syncSnapshot(ctx)
	if err != nil {
		return nil, nil, false, err
	}
	_, targetRel, err := resolvePathUnderRoot(inst.root, q.Path)
	if err != nil {
		return nil, nil, false, err
	}
	snap1Map := snapshotMap(snap1)
	targetFile, ok := snap1Map[targetRel]
	if !ok {
		return nil, nil, false, fmt.Errorf("file %s is not in the repository snapshot (missing, gitignored or symlink)", targetRel)
	}
	doc, drifted, err := inst.ensureOpen(ctx, targetRel, targetFile)
	if err != nil {
		return nil, nil, false, err
	}
	if drifted {
		return nil, nil, true, nil
	}

	pos, oldName, err := resolveTargetPos(doc, q.Line, q.Column, q.Symbol, inst.lang.dollar, inst.enc)
	if err != nil {
		return nil, nil, false, err
	}

	var raw json.RawMessage
	err = inst.call(ctx, "textDocument/rename", map[string]any{
		"textDocument": map[string]any{"uri": doc.uri},
		"position":     pos,
		"newName":      q.NewName,
	}, &raw)
	if err != nil {
		return nil, nil, false, err
	}

	// Step 2: parse WorkspaceEdit strictly, refusing any resource op
	// and any mismatched document version.
	byURI, err := inst.parseWorkspaceEdit(raw)
	if err != nil {
		return nil, nil, false, err
	}
	if len(byURI) == 0 {
		return nil, nil, false, errors.New("language server returned no rename edits")
	}

	// Step 3: validate every target file is inside root, in snap1,
	// non-symlink, within file-count limit.
	if len(byURI) > maxRenameFiles {
		return nil, nil, false, fmt.Errorf("rename would edit %d files, over the %d file limit; nothing written", len(byURI), maxRenameFiles)
	}

	type targetPlan struct {
		rel      string
		abs      string
		snapFile repofiles.File
		edits    []lspTextEdit
	}
	targetsByRel := map[string]*targetPlan{}
	for uri, edits := range byURI {
		p, isFile := uriToPath(uri)
		if !isFile {
			return nil, nil, false, errors.New("language server proposed editing a non-file URI; rename refused")
		}
		p = filepath.Clean(p)
		if !isWithinRoot(inst.root, p) {
			return nil, nil, false, errors.New("language server proposed editing a file outside the repository root; rename refused")
		}
		relOS, err := filepath.Rel(inst.root, p)
		if err != nil {
			return nil, nil, false, errors.New("language server proposed an unresolvable path; rename refused")
		}
		rel := filepath.ToSlash(relOS)
		sf, inSnap := snap1Map[rel]
		if !inSnap {
			return nil, nil, false, fmt.Errorf("language server proposed editing %s, which is not in the repository snapshot; rename refused", rel)
		}
		if !repofiles.ComponentsOK(inst.root, rel) {
			return nil, nil, false, fmt.Errorf("language server proposed editing %s through a symlink directory; rename refused", rel)
		}
		abs := filepath.Join(inst.root, filepath.FromSlash(rel))
		linfo, err := os.Lstat(abs)
		if err != nil {
			return nil, nil, false, fmt.Errorf("cannot inspect %s: %w", rel, err)
		}
		if linfo.Mode()&os.ModeSymlink != 0 || !linfo.Mode().IsRegular() {
			return nil, nil, false, fmt.Errorf("language server proposed editing symlink or non-regular file %s; rename refused", rel)
		}
		if tp, dup := targetsByRel[rel]; dup {
			tp.edits = append(tp.edits, edits...)
		} else {
			targetsByRel[rel] = &targetPlan{rel: rel, abs: abs, snapFile: sf, edits: edits}
		}
	}

	rels := make([]string, 0, len(targetsByRel))
	for rel := range targetsByRel {
		rels = append(rels, rel)
	}
	sort.Strings(rels)

	// Step 4: read each file, verify identity, convert positions,
	// refuse overlaps, compute hash and after-content within 32 MiB.
	fileEdits := make([]FileEdit, 0, len(rels))
	totalAfter := 0
	for _, rel := range rels {
		tp := targetsByRel[rel]
		data, err := readSnapshotFile(inst.root, rel, tp.snapFile, maxRenameTotalBytes)
		if errors.Is(err, errSnapshotDrift) {
			return nil, nil, true, nil
		}
		if err != nil {
			return nil, nil, false, fmt.Errorf("reading %s for rename: %w", rel, err)
		}
		if bytes.IndexByte(data, 0) >= 0 || !utf8.Valid(data) {
			return nil, nil, false, fmt.Errorf("rename target %s is binary or not valid UTF-8; rename refused", rel)
		}

		after, err := applyTextEdits(rel, data, tp.edits, inst.enc)
		if err != nil {
			return nil, nil, false, err
		}
		if bytes.IndexByte(after, 0) >= 0 || !utf8.Valid(after) {
			return nil, nil, false, fmt.Errorf("rename produced binary or invalid UTF-8 content for %s; rename refused", rel)
		}
		totalAfter += len(after)
		if totalAfter > maxRenameTotalBytes {
			return nil, nil, false, fmt.Errorf("rename edited content exceeds the %d MiB limit; nothing written", maxRenameTotalBytes>>20)
		}

		sum := sha256.Sum256(data)
		fileEdits = append(fileEdits, FileEdit{
			Path:         tp.abs,
			BeforeSHA:    hex.EncodeToString(sum[:]),
			After:        after,
			Replacements: len(tp.edits),
		})
	}

	// Step 5: second snapshot to detect concurrent changes since step 1.
	snap2, err := repofiles.Take(ctx, inst.root)
	if err != nil {
		return nil, nil, false, err
	}
	snap2Map := snapshotMap(snap2)
	for _, rel := range rels {
		sf2, ok := snap2Map[rel]
		if !ok || sf2 != targetsByRel[rel].snapFile {
			return nil, nil, true, nil
		}
	}

	// Step 7: scan remaining snapshot files for whole-word uses of
	// oldName (build-tag exclusions, comments, strings).
	matches := scanUnrenamedMatches(inst.root, snap2, targetsByRel, oldName, inst.lang.dollar)
	return fileEdits, matches, false, nil
}

func (inst *instance) parseWorkspaceEdit(raw json.RawMessage) (map[string][]lspTextEdit, error) {
	b := bytes.TrimSpace(raw)
	if len(b) == 0 || bytes.Equal(b, []byte("null")) {
		return nil, nil
	}
	var we lspWorkspaceEdit
	if err := json.Unmarshal(b, &we); err != nil {
		return nil, errors.New("unexpected WorkspaceEdit from language server")
	}

	out := map[string][]lspTextEdit{}
	if len(we.DocumentChanges) > 0 {
		// Key open documents by cleaned local path so equivalent URI
		// spellings (e.g. file://localhost/..., redundant slashes, or
		// percent-encoding) cannot bypass the open-doc version check.
		openByPath := make(map[string]*openDoc, len(inst.openDocs))
		for _, d := range inst.openDocs {
			if p, ok := uriToPath(d.uri); ok {
				openByPath[filepath.Clean(p)] = d
			}
		}
		for _, item := range we.DocumentChanges {
			var probe struct {
				Kind string `json:"kind"`
			}
			if err := json.Unmarshal(item, &probe); err != nil {
				return nil, errors.New("unexpected documentChanges entry from language server")
			}
			if probe.Kind != "" {
				return nil, fmt.Errorf("language server proposed a %q resource operation in rename, which is refused", capString(probe.Kind, 32))
			}
			var tde lspTextDocumentEdit
			if err := json.Unmarshal(item, &tde); err != nil || tde.TextDocument.URI == "" {
				return nil, errors.New("malformed TextDocumentEdit in rename result")
			}
			if tde.TextDocument.Version != nil {
				var doc *openDoc
				var ok bool
				if p, isFile := uriToPath(tde.TextDocument.URI); isFile {
					doc, ok = openByPath[filepath.Clean(p)]
				}
				if ok {
					if doc.version != *tde.TextDocument.Version {
						return nil, errors.New("language server returned a mismatched document version in rename; refused")
					}
				} else if *tde.TextDocument.Version != 0 {
					// Unopened documents are never assigned a client
					// version (didOpen starts at 1); gopls sends 0 for
					// on-disk files, which are verified by snapshot+SHA.
					return nil, errors.New("language server returned a mismatched document version in rename; refused")
				}
			}
			if len(tde.Edits) > 0 {
				out[tde.TextDocument.URI] = append(out[tde.TextDocument.URI], tde.Edits...)
			}
		}
		return out, nil
	}

	for uri, edits := range we.Changes {
		if len(edits) > 0 {
			out[uri] = append(out[uri], edits...)
		}
	}
	return out, nil
}

type byteEdit struct {
	start   int
	end     int
	newText string
	order   int
}

func posToByteOffset(ix lineIndex, p position, enc encoding) (int, bool) {
	if p.Line < 0 || p.Line > ix.count() {
		return 0, false
	}
	if p.Line == ix.count() {
		if p.Character == 0 {
			return len(ix.content), true
		}
		return 0, false
	}
	lb := ix.line(p.Line)
	off, ok := byteAtUnits(lb, p.Character, enc)
	if !ok {
		return 0, false
	}
	return ix.starts[p.Line] + off, true
}

func applyTextEdits(rel string, data []byte, edits []lspTextEdit, enc encoding) ([]byte, error) {
	ix := indexLines(data)
	converted := make([]byteEdit, len(edits))
	for i, e := range edits {
		s, okS := posToByteOffset(ix, e.Range.Start, enc)
		end, okE := posToByteOffset(ix, e.Range.End, enc)
		if !okS || !okE || s > end {
			return nil, fmt.Errorf("language server returned an out-of-range or mid-character edit in %s; rename refused", rel)
		}
		converted[i] = byteEdit{start: s, end: end, newText: e.NewText, order: i}
	}

	sort.Slice(converted, func(i, j int) bool {
		if converted[i].start != converted[j].start {
			return converted[i].start < converted[j].start
		}
		if converted[i].end != converted[j].end {
			return converted[i].end < converted[j].end
		}
		return converted[i].order < converted[j].order
	})

	for i := 1; i < len(converted); i++ {
		if converted[i].start < converted[i-1].end {
			return nil, fmt.Errorf("language server returned overlapping edits in %s; rename refused", rel)
		}
	}

	var buf bytes.Buffer
	buf.Grow(len(data))
	cursor := 0
	for _, e := range converted {
		buf.Write(data[cursor:e.start])
		buf.WriteString(e.newText)
		cursor = e.end
	}
	buf.Write(data[cursor:])
	return buf.Bytes(), nil
}

func scanUnrenamedMatches[T any](root string, snap *repofiles.Snapshot, edited map[string]T, oldName string, dollar bool) []Match {
	if oldName == "" || snap == nil {
		return nil
	}
	needle := []byte(oldName)
	var matches []Match
	for _, f := range snap.Files {
		if _, wasEdited := edited[f.Rel]; wasEdited {
			continue
		}
		if f.Size <= 0 || f.Size > maxMatchScanBytes {
			continue
		}
		if !repofiles.ComponentsOK(root, f.Rel) {
			continue
		}
		abs := filepath.Join(root, filepath.FromSlash(f.Rel))
		data, err := readRegular(abs, maxMatchScanBytes)
		if err != nil || bytes.IndexByte(data, 0) >= 0 || !utf8.Valid(data) {
			continue
		}
		if !bytes.Contains(data, needle) {
			continue
		}
		ix := indexLines(data)
		for i := 0; i < ix.count(); i++ {
			offs := wordOccurrences(ix.line(i), oldName, dollar)
			if len(offs) > 0 {
				matches = append(matches, Match{
					Path:  f.Rel,
					Line:  i + 1,
					Count: len(offs),
				})
				if len(matches) >= maxUnrenamedMatches {
					return matches
				}
			}
		}
	}
	return matches
}
