package lsp

// Pull diagnostics (textDocument/diagnostic) across every file of a
// language in the repository snapshot, with git-dirty ordering,
// baseline/new tracking, and strict completeness accounting.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/deepyeet/remote-mcp/internal/repofiles"
)

const (
	defaultDiagMaxResults = 50
	maxDiagMaxResults     = 1000
	maxDiagMessageBytes   = 2 << 10
	maxSourceLineBytes    = 500
)

func severityRank(s string) (int, bool) {
	switch s {
	case SeverityError:
		return 1, true
	case SeverityWarning:
		return 2, true
	case SeverityInfo:
		return 3, true
	case SeverityHint:
		return 4, true
	default:
		return 0, false
	}
}

func lspSeverityName(n int) string {
	switch n {
	case 1:
		return SeverityError
	case 2:
		return SeverityWarning
	case 3:
		return SeverityInfo
	case 4:
		return SeverityHint
	default:
		return SeverityInfo
	}
}

type lspDiagnostic struct {
	Range    textRange       `json:"range"`
	Severity int             `json:"severity"`
	Code     json.RawMessage `json:"code"`
	Source   string          `json:"source"`
	Message  string          `json:"message"`
}

type lspDiagReport struct {
	Kind  string          `json:"kind"`
	Items []lspDiagnostic `json:"items"`
}

func decodeDiagCode(raw json.RawMessage) string {
	b := bytes.TrimSpace(raw)
	if len(b) == 0 || bytes.Equal(b, []byte("null")) {
		return ""
	}
	var s string
	if json.Unmarshal(b, &s) == nil {
		return capString(s, 128)
	}
	var n int64
	if json.Unmarshal(b, &n) == nil {
		return strconv.FormatInt(n, 10)
	}
	return capString(string(b), 128)
}

// Diagnostics runs pull diagnostics for lang in root. Every file of
// lang in the snapshot is checked unless q.Paths restricts the set.
// Complete is true only when every selected file was checked at its
// snapshot version and nothing relevant drifted or was truncated.
func (m *Manager) Diagnostics(ctx context.Context, root, lang string, q DiagQuery) (*DiagResult, error) {
	l, err := lookupLanguage(lang)
	if err != nil {
		return nil, err
	}
	sev := q.Severity
	if sev == "" {
		sev = SeverityError
	}
	wantRank, ok := severityRank(sev)
	if !ok {
		return nil, fmt.Errorf("invalid severity %q (error, warning, info or hint)", capString(sev, 32))
	}
	maxRes := q.MaxResults
	if maxRes == 0 {
		maxRes = defaultDiagMaxResults
	}
	if maxRes < 1 || maxRes > maxDiagMaxResults {
		return nil, fmt.Errorf("max_results must be between 1 and %d", maxDiagMaxResults)
	}

	inst, err := m.acquire(ctx, root, l)
	if err != nil {
		return nil, err
	}
	defer m.release(inst)

	if err := inst.lockOp(ctx); err != nil {
		return nil, err
	}
	defer inst.unlockOp()

	// Validate path filters against the resolved repository root.
	filtered := len(q.Paths) > 0
	var filterRels []string
	if filtered {
		filterRels = make([]string, 0, len(q.Paths))
		for _, p := range q.Paths {
			_, rel, err := resolvePathUnderRoot(inst.root, p)
			if err != nil {
				return nil, err
			}
			filterRels = append(filterRels, rel)
		}
	}

	snap, syncDrifted, err := inst.syncSnapshot(ctx)
	if err != nil {
		return nil, err
	}

	var selected []repofiles.File
	for _, f := range snap.Files {
		if !l.owns(f.Rel) {
			continue
		}
		if filtered && !matchesAnyFilter(f.Rel, filterRels) {
			continue
		}
		selected = append(selected, f)
	}

	dirty := gitDirtyFiles(ctx, inst.root)
	sort.Slice(selected, func(i, j int) bool {
		di, dj := dirty[selected[i].Rel], dirty[selected[j].Rel]
		if di != dj {
			return di
		}
		return selected[i].Rel < selected[j].Rel
	})

	filesTotal := len(selected)
	maxFiles := m.getDiagMaxFiles()
	complete := !snap.Truncated && !syncDrifted
	if len(selected) > maxFiles {
		selected = selected[:maxFiles]
		complete = false
	}

	diagCtx, cancel := context.WithTimeout(ctx, m.getDiagTimeout())
	defer cancel()

	var all []diagWithRel
	filesChecked := 0

	for _, f := range selected {
		if diagCtx.Err() != nil {
			if ctx.Err() != nil && filesChecked == 0 {
				return nil, ctx.Err()
			}
			complete = false
			break
		}
		doc, drifted, err := inst.ensureOpen(diagCtx, f.Rel, f)
		if drifted {
			complete = false
			continue
		}
		if err != nil {
			if diagCtx.Err() != nil {
				if ctx.Err() != nil && filesChecked == 0 {
					return nil, ctx.Err()
				}
				complete = false
				break
			}
			if isConnFatal(inst, err) {
				return nil, err
			}
			complete = false
			continue
		}

		items, err := inst.pullFileDiagnostics(diagCtx, doc.uri)
		if err != nil {
			if diagCtx.Err() != nil {
				if ctx.Err() != nil && filesChecked == 0 {
					return nil, ctx.Err()
				}
				complete = false
				break
			}
			if isConnFatal(inst, err) {
				return nil, err
			}
			complete = false
			continue
		}

		filesChecked++
		ix := indexLines(doc.content)
		abs := filepath.Join(inst.root, filepath.FromSlash(f.Rel))
		for _, item := range items {
			d := convertDiagnostic(abs, ix, inst.enc, item)
			all = append(all, diagWithRel{rel: f.Rel, d: d})
		}
	}

	if filesChecked < filesTotal {
		complete = false
	}

	var totals DiagTotals
	for _, it := range all {
		switch it.d.Severity {
		case SeverityError:
			totals.Errors++
		case SeverityWarning:
			totals.Warnings++
		case SeverityInfo:
			totals.Infos++
		case SeverityHint:
			totals.Hints++
		}
	}

	// Baseline comparison and update.
	resBaseline := false
	if !filtered && !inst.hasBaseline {
		if complete {
			inst.baseline = buildBaseline(all)
			inst.hasBaseline = true
			resBaseline = true
		}
	} else if inst.hasBaseline {
		markNewAgainstBaseline(all, inst.baseline)
		if !filtered && complete {
			inst.baseline = buildBaseline(all)
		}
	}

	// Filter by severity and count new items at or above requested severity.
	kept := make([]diagWithRel, 0, len(all))
	for _, it := range all {
		r, _ := severityRank(it.d.Severity)
		if r <= wantRank {
			if it.d.New {
				totals.New++
			}
			kept = append(kept, it)
		}
	}

	// Order: git-dirty files first, then new items first, then path and position.
	sort.Slice(kept, func(i, j int) bool {
		a, b := kept[i], kept[j]
		da, db := dirty[a.rel], dirty[b.rel]
		if da != db {
			return da
		}
		if a.d.New != b.d.New {
			return a.d.New
		}
		if a.d.Path != b.d.Path {
			return a.d.Path < b.d.Path
		}
		if a.d.Line != b.d.Line {
			return a.d.Line < b.d.Line
		}
		if a.d.Column != b.d.Column {
			return a.d.Column < b.d.Column
		}
		ra, _ := severityRank(a.d.Severity)
		rb, _ := severityRank(b.d.Severity)
		if ra != rb {
			return ra < rb
		}
		return a.d.Message < b.d.Message
	})

	truncated := false
	if len(kept) > maxRes {
		kept = kept[:maxRes]
		truncated = true
	}

	out := make([]Diagnostic, len(kept))
	for i, it := range kept {
		out[i] = it.d
	}

	return &DiagResult{
		Language:     l.name,
		Root:         inst.root,
		Diagnostics:  out,
		Totals:       totals,
		FilesChecked: filesChecked,
		FilesTotal:   filesTotal,
		Complete:     complete,
		Baseline:     resBaseline,
		Truncated:    truncated,
	}, nil
}

func (inst *instance) pullFileDiagnostics(ctx context.Context, uri string) ([]lspDiagnostic, error) {
	params := map[string]any{
		"textDocument": map[string]any{"uri": uri},
	}
	backoffs := []time.Duration{
		50 * time.Millisecond,
		100 * time.Millisecond,
		200 * time.Millisecond,
		400 * time.Millisecond,
		400 * time.Millisecond,
	}
	for attempt := 0; ; attempt++ {
		var rep lspDiagReport
		err := inst.call(ctx, "textDocument/diagnostic", params, &rep)
		if err == nil {
			return rep.Items, nil
		}
		var serr *ServerError
		if errors.As(err, &serr) && (serr.Code == codeServerCancelled || serr.Code == codeContentModified) && attempt < len(backoffs) {
			timer := time.NewTimer(backoffs[attempt])
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil, ctx.Err()
			case <-timer.C:
			}
			continue
		}
		return nil, err
	}
}

func isConnFatal(inst *instance, err error) bool {
	if errors.Is(err, errServerExited) || errors.Is(err, errOversizedFrame) ||
		errors.Is(err, errMalformedFrame) || errors.Is(err, errWriteFailed) ||
		errors.Is(err, errQueueFull) {
		return true
	}
	inst.mgr.mu.Lock()
	conn := inst.conn
	inst.mgr.mu.Unlock()
	return conn == nil || conn.failure() != nil
}

func convertDiagnostic(absPath string, ix lineIndex, enc encoding, item lspDiagnostic) Diagnostic {
	startLine, startCol, lineText := lspPosToLineCol(ix, item.Range.Start, enc)
	endLine, endCol, _ := lspPosToLineCol(ix, item.Range.End, enc)
	return Diagnostic{
		Path:      absPath,
		Line:      startLine,
		Column:    startCol,
		EndLine:   endLine,
		EndColumn: endCol,
		Severity:  lspSeverityName(item.Severity),
		Code:      decodeDiagCode(item.Code),
		Source:    capString(item.Source, 64),
		Message:   capString(item.Message, maxDiagMessageBytes),
		Text:      capString(lineText, maxSourceLineBytes),
	}
}

func lspPosToLineCol(ix lineIndex, p position, enc encoding) (line, col int, text string) {
	if p.Line < 0 {
		return 1, 1, ""
	}
	line = p.Line + 1
	lb := ix.line(p.Line)
	if lb == nil {
		col = p.Character + 1
		if col < 1 {
			col = 1
		}
		return line, col, ""
	}
	off, _ := byteAtUnits(lb, p.Character, enc)
	return line, columnAtByte(lb, off), string(lb)
}

func matchesAnyFilter(rel string, filters []string) bool {
	for _, f := range filters {
		if f == "." || rel == f || strings.HasPrefix(rel, f+"/") {
			return true
		}
	}
	return false
}

// gitDirtyFiles returns slash-relative paths reported modified or
// untracked by git status --porcelain -z. Any error returns nil so
// diagnostics still run without dirty-first ordering.
func gitDirtyFiles(ctx context.Context, root string) map[string]bool {
	gctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	args := append([]string{"-C", root}, repofiles.GitBase...)
	args = append(args, "status", "--porcelain", "-z")
	cmd := exec.CommandContext(gctx, "git", args...)
	cmd.Env = repofiles.GitEnv()
	out, err := cmd.Output()
	if err != nil || len(out) == 0 {
		return nil
	}
	dirty := map[string]bool{}
	parts := bytes.Split(out, []byte{0})
	for i := 0; i < len(parts); i++ {
		rec := parts[i]
		if len(rec) < 4 {
			continue
		}
		x, y := rec[0], rec[1]
		p := filepath.ToSlash(string(rec[3:]))
		if p != "" {
			dirty[p] = true
		}
		// Renames and copies emit the original path in the next NUL token.
		if x == 'R' || x == 'C' || y == 'R' || y == 'C' {
			i++
		}
	}
	return dirty
}

type diagWithRel struct {
	rel string
	d   Diagnostic
}

// buildBaseline indexes all diagnostics for two-pass multiset matching.
func buildBaseline(items []diagWithRel) *diagBaseline {
	b := &diagBaseline{
		exact: make(map[diagExactKey]int, len(items)),
		loose: make(map[diagLooseKey]int, len(items)),
	}
	for _, it := range items {
		d := it.d
		ek := diagExactKey{path: d.Path, line: d.Line, column: d.Column, severity: d.Severity, code: d.Code, message: d.Message}
		lk := diagLooseKey{path: d.Path, severity: d.Severity, code: d.Code, message: d.Message}
		b.exact[ek]++
		b.loose[lk]++
	}
	return b
}

func markNewAgainstBaseline(items []diagWithRel, base *diagBaseline) {
	if base == nil {
		return
	}
	exact := make(map[diagExactKey]int, len(base.exact))
	for k, v := range base.exact {
		exact[k] = v
	}
	loose := make(map[diagLooseKey]int, len(base.loose))
	for k, v := range base.loose {
		loose[k] = v
	}

	matched := make([]bool, len(items))
	// Pass 1: exact (path, line, column, severity, code, message) matches.
	for i := range items {
		d := items[i].d
		ek := diagExactKey{path: d.Path, line: d.Line, column: d.Column, severity: d.Severity, code: d.Code, message: d.Message}
		if exact[ek] > 0 {
			exact[ek]--
			lk := diagLooseKey{path: d.Path, severity: d.Severity, code: d.Code, message: d.Message}
			if loose[lk] > 0 {
				loose[lk]--
			}
			matched[i] = true
		}
	}
	// Pass 2: line-shifted matches of the same (path, severity, code, message).
	for i := range items {
		if matched[i] {
			continue
		}
		d := items[i].d
		lk := diagLooseKey{path: d.Path, severity: d.Severity, code: d.Code, message: d.Message}
		if loose[lk] > 0 {
			loose[lk]--
			matched[i] = true
			continue
		}
		items[i].d.New = true
	}
}
