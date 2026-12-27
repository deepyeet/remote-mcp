package lsp

// Code navigation: definition, references, hover, document symbols,
// and workspace symbols. Error strings never interpolate caller
// symbols, queries, file contents, or hover text.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	defaultNavMaxResults = 50
	maxNavMaxResults     = 500
	maxHoverBytes        = 8 << 10
	maxQueryBytes        = 512
	maxLocReadBytes      = 4 << 20
)

// Navigate executes a code navigation action against the language
// server for root.
func (m *Manager) Navigate(ctx context.Context, root string, q NavQuery) (*NavResult, error) {
	switch q.Action {
	case ActionDefinition, ActionReferences, ActionHover, ActionSymbols, ActionWorkspaceSymbols:
	default:
		return nil, fmt.Errorf("invalid navigate action %q (definition, references, hover, symbols or workspace_symbols)", capString(q.Action, 32))
	}

	maxRes := q.MaxResults
	if maxRes == 0 {
		maxRes = defaultNavMaxResults
	}
	if maxRes < 1 || maxRes > maxNavMaxResults {
		return nil, fmt.Errorf("max_results must be between 1 and %d", maxNavMaxResults)
	}

	if q.Action == ActionWorkspaceSymbols && len(q.Query) > maxQueryBytes {
		return nil, fmt.Errorf("query exceeds %d bytes", maxQueryBytes)
	}

	needsPos := q.Action == ActionDefinition || q.Action == ActionReferences || q.Action == ActionHover
	if needsPos {
		if q.Line < 1 {
			return nil, fmt.Errorf("%s requires a 1-based line >= 1", q.Action)
		}
		if q.Column < 0 {
			return nil, errors.New("column must be >= 1 when set")
		}
		if q.Symbol == "" && q.Column == 0 {
			return nil, fmt.Errorf("%s requires symbol or column", q.Action)
		}
	}

	l, err := resolveNavLanguage(q.Action, q.Language, q.Path)
	if err != nil {
		return nil, err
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

	snap, _, err := inst.syncSnapshot(ctx)
	if err != nil {
		return nil, err
	}

	res := &NavResult{
		Language: l.name,
		Root:     inst.root,
		Action:   q.Action,
	}

	if q.Action == ActionWorkspaceSymbols {
		syms, total, trunc, err := inst.workspaceSymbols(ctx, q.Query, maxRes)
		if err != nil {
			return nil, err
		}
		res.Symbols = syms
		res.Total = total
		res.Truncated = trunc
		return res, nil
	}

	_, rel, err := resolvePathUnderRoot(inst.root, q.Path)
	if err != nil {
		return nil, err
	}
	snapFile, ok := snapshotMap(snap)[rel]
	if !ok {
		return nil, fmt.Errorf("file %s is not in the repository snapshot (missing, gitignored or symlink)", rel)
	}
	doc, drifted, err := inst.ensureOpen(ctx, rel, snapFile)
	if err != nil {
		return nil, err
	}
	if drifted {
		return nil, fmt.Errorf("file %s changed on disk during sync; retry", rel)
	}

	if q.Action == ActionSymbols {
		syms, total, trunc, err := inst.documentSymbols(ctx, doc, maxRes)
		if err != nil {
			return nil, err
		}
		res.Symbols = syms
		res.Total = total
		res.Truncated = trunc
		return res, nil
	}

	pos, _, err := resolveTargetPos(doc, q.Line, q.Column, q.Symbol, l.dollar, inst.enc)
	if err != nil {
		return nil, err
	}

	switch q.Action {
	case ActionDefinition:
		locs, total, trunc, err := inst.definition(ctx, doc, pos, maxRes)
		if err != nil {
			return nil, err
		}
		res.Locations = locs
		res.Total = total
		res.Truncated = trunc
	case ActionReferences:
		locs, total, trunc, err := inst.references(ctx, doc, pos, maxRes)
		if err != nil {
			return nil, err
		}
		res.Locations = locs
		res.Total = total
		res.Truncated = trunc
	case ActionHover:
		text, trunc, err := inst.hover(ctx, doc, pos)
		if err != nil {
			return nil, err
		}
		res.Hover = text
		res.HoverTruncated = trunc
	}
	return res, nil
}

func resolveNavLanguage(action, langName, p string) (*language, error) {
	if action == ActionWorkspaceSymbols {
		if langName != "" {
			return lookupLanguage(langName)
		}
		if p != "" {
			if l := languageForPath(p); l != nil {
				return l, nil
			}
		}
		return nil, errors.New("workspace_symbols requires language (go, python, typescript or javascript)")
	}
	if p == "" {
		return nil, fmt.Errorf("%s requires path", action)
	}
	return resolveFileLanguage(langName, p)
}

func resolveFileLanguage(langName, p string) (*language, error) {
	extLang := languageForPath(p)
	if langName != "" {
		l, err := lookupLanguage(langName)
		if err != nil {
			return nil, err
		}
		if extLang != nil && extLang.name != l.name {
			return nil, fmt.Errorf("language %s does not match file extension of %s (expected %s)", l.name, p, extLang.name)
		}
		return l, nil
	}
	if extLang == nil {
		return nil, fmt.Errorf("cannot determine language from file extension of %s; specify language or pass a supported source file", p)
	}
	return extLang, nil
}

// resolveTargetPos resolves 1-based line + (symbol and/or 1-based
// character column) to an LSP position in enc, and also returns the
// identifier text at that position. Never interpolates symbol text or
// file contents into error strings.
func resolveTargetPos(doc *openDoc, line, column int, symbol string, dollar bool, enc encoding) (position, string, error) {
	ix := indexLines(doc.content)
	if line < 1 || line > ix.count() {
		return position{}, "", fmt.Errorf("line %d is out of range for %s (1..%d)", line, doc.rel, ix.count())
	}
	lb := ix.line(line - 1)
	var byteOff int
	var ident string

	if column > 0 {
		off, ok := byteAtColumn(lb, column)
		if !ok {
			return position{}, "", fmt.Errorf("column %d is out of range on line %d of %s", column, line, doc.rel)
		}
		if symbol != "" {
			if !symbolMatchesAt(lb, off, symbol, dollar) {
				return position{}, "", fmt.Errorf("requested symbol does not occur at line %d column %d of %s", line, column, doc.rel)
			}
			ident = symbol
		} else {
			ident = identifierAt(lb, off, dollar)
		}
		byteOff = off
	} else {
		offs := wordOccurrences(lb, symbol, dollar)
		switch len(offs) {
		case 0:
			return position{}, "", fmt.Errorf("requested symbol not found on line %d of %s", line, doc.rel)
		case 1:
			byteOff = offs[0]
			ident = symbol
		default:
			cols := make([]string, len(offs))
			for i, o := range offs {
				cols[i] = strconv.Itoa(columnAtByte(lb, o))
			}
			return position{}, "", fmt.Errorf("requested symbol occurs %d times on line %d of %s at columns %s; pass column to select one",
				len(offs), line, doc.rel, strings.Join(cols, ", "))
		}
	}

	units := unitsAt(lb, byteOff, enc)
	return position{Line: line - 1, Character: units}, ident, nil
}

// symbolMatchesAt requires symbol to match the whole identifier at off
// (or, for multi-token names like pkg.Func, match at off with whole-word
// boundaries on both ends), never a mere prefix of a longer identifier.
func symbolMatchesAt(line []byte, off int, symbol string, dollar bool) bool {
	if symbol == "" || off < 0 || off > len(line) {
		return false
	}
	if identifierAt(line, off, dollar) == symbol {
		return true
	}
	end := off + len(symbol)
	if end > len(line) || string(line[off:end]) != symbol {
		return false
	}
	first, _ := utf8.DecodeRuneInString(symbol)
	last, _ := utf8.DecodeLastRuneInString(symbol)
	if off > 0 && identRune(first, dollar) {
		r, _ := utf8.DecodeLastRune(line[:off])
		if identRune(r, dollar) {
			return false
		}
	}
	if end < len(line) && identRune(last, dollar) {
		r, _ := utf8.DecodeRune(line[end:])
		if identRune(r, dollar) {
			return false
		}
	}
	return true
}

type lspLocation struct {
	URI                  string     `json:"uri"`
	Range                textRange  `json:"range"`
	TargetURI            string     `json:"targetUri"`
	TargetRange          *textRange `json:"targetRange"`
	TargetSelectionRange *textRange `json:"targetSelectionRange"`
}

func (l lspLocation) effective() (string, position) {
	if l.TargetURI != "" {
		if l.TargetSelectionRange != nil {
			return l.TargetURI, l.TargetSelectionRange.Start
		}
		if l.TargetRange != nil {
			return l.TargetURI, l.TargetRange.Start
		}
		return l.TargetURI, position{}
	}
	return l.URI, l.Range.Start
}

func (inst *instance) definition(ctx context.Context, doc *openDoc, pos position, maxRes int) ([]Location, int, bool, error) {
	var raw json.RawMessage
	err := inst.call(ctx, "textDocument/definition", map[string]any{
		"textDocument": map[string]any{"uri": doc.uri},
		"position":     pos,
	}, &raw)
	if err != nil {
		return nil, 0, false, err
	}
	items, err := parseLocationsRaw(raw)
	if err != nil {
		return nil, 0, false, err
	}
	locs, total, trunc := inst.convertLocations(items, maxRes)
	return locs, total, trunc, nil
}

func (inst *instance) references(ctx context.Context, doc *openDoc, pos position, maxRes int) ([]Location, int, bool, error) {
	var raw json.RawMessage
	err := inst.call(ctx, "textDocument/references", map[string]any{
		"textDocument": map[string]any{"uri": doc.uri},
		"position":     pos,
		"context":      map[string]any{"includeDeclaration": true},
	}, &raw)
	if err != nil {
		return nil, 0, false, err
	}
	items, err := parseLocationsRaw(raw)
	if err != nil {
		return nil, 0, false, err
	}
	locs, total, trunc := inst.convertLocations(items, maxRes)
	return locs, total, trunc, nil
}

func parseLocationsRaw(raw json.RawMessage) ([]lspLocation, error) {
	b := bytes.TrimSpace(raw)
	if len(b) == 0 || bytes.Equal(b, []byte("null")) {
		return nil, nil
	}
	if b[0] == '{' {
		var single lspLocation
		if err := json.Unmarshal(b, &single); err != nil {
			return nil, errors.New("unexpected location object from language server")
		}
		return []lspLocation{single}, nil
	}
	var list []lspLocation
	if err := json.Unmarshal(b, &list); err != nil {
		return nil, errors.New("unexpected location array from language server")
	}
	return list, nil
}

type lineCache struct {
	root  string
	enc   encoding
	files map[string]*lineIndex // nil entry marks unreadable file
}

func newLineCache(root string, enc encoding) *lineCache {
	return &lineCache{root: root, enc: enc, files: map[string]*lineIndex{}}
}

func (c *lineCache) convertURI(rawURI string, pos position) Location {
	p, isFile := uriToPath(rawURI)
	if !isFile {
		line, col := pos.Line+1, pos.Character+1
		if line < 1 {
			line = 1
		}
		if col < 1 {
			col = 1
		}
		return Location{Path: rawURI, Line: line, Column: col, OutsideRepo: true}
	}
	outside := !isPathInsideRepo(c.root, p)
	ix, seen := c.files[p]
	if !seen {
		if data, err := readRegular(p, maxLocReadBytes); err == nil {
			idx := indexLines(data)
			ix = &idx
		}
		c.files[p] = ix
	}
	if ix == nil {
		line, col := pos.Line+1, pos.Character+1
		if line < 1 {
			line = 1
		}
		if col < 1 {
			col = 1
		}
		return Location{Path: p, Line: line, Column: col, OutsideRepo: outside}
	}
	line, col, text := lspPosToLineCol(*ix, pos, c.enc)
	return Location{
		Path:        p,
		Line:        line,
		Column:      col,
		Text:        capString(text, maxSourceLineBytes),
		OutsideRepo: outside,
	}
}

func (inst *instance) convertLocations(items []lspLocation, maxRes int) ([]Location, int, bool) {
	cache := newLineCache(inst.root, inst.enc)
	type locKey struct {
		path string
		line int
		col  int
	}
	seen := map[locKey]bool{}
	out := make([]Location, 0, min(len(items), maxRes))
	total := 0
	for _, it := range items {
		uri, pos := it.effective()
		if uri == "" {
			continue
		}
		loc := cache.convertURI(uri, pos)
		k := locKey{path: loc.Path, line: loc.Line, col: loc.Column}
		if seen[k] {
			continue
		}
		seen[k] = true
		total++
		if len(out) < maxRes {
			out = append(out, loc)
		}
	}
	return out, total, total > maxRes
}

func (inst *instance) hover(ctx context.Context, doc *openDoc, pos position) (string, bool, error) {
	var raw json.RawMessage
	err := inst.call(ctx, "textDocument/hover", map[string]any{
		"textDocument": map[string]any{"uri": doc.uri},
		"position":     pos,
	}, &raw)
	if err != nil {
		return "", false, err
	}
	b := bytes.TrimSpace(raw)
	if len(b) == 0 || bytes.Equal(b, []byte("null")) {
		return "", false, nil
	}
	var h struct {
		Contents json.RawMessage `json:"contents"`
	}
	if err := json.Unmarshal(b, &h); err != nil {
		return "", false, errors.New("unexpected hover result from language server")
	}
	text := extractHoverContents(h.Contents)
	if len(text) > maxHoverBytes {
		return capString(text, maxHoverBytes), true, nil
	}
	return text, false, nil
}

func extractHoverContents(raw json.RawMessage) string {
	b := bytes.TrimSpace(raw)
	if len(b) == 0 || bytes.Equal(b, []byte("null")) {
		return ""
	}
	var s string
	if json.Unmarshal(b, &s) == nil {
		return s
	}
	var obj struct {
		Kind     string `json:"kind"`
		Language string `json:"language"`
		Value    string `json:"value"`
	}
	if json.Unmarshal(b, &obj) == nil {
		return obj.Value
	}
	var arr []json.RawMessage
	if json.Unmarshal(b, &arr) == nil {
		parts := make([]string, 0, len(arr))
		for _, el := range arr {
			if t := extractHoverContents(el); t != "" {
				parts = append(parts, t)
			}
		}
		return strings.Join(parts, "\n\n")
	}
	return ""
}

type lspDocumentSymbol struct {
	Name           string              `json:"name"`
	Kind           int                 `json:"kind"`
	Range          textRange           `json:"range"`
	SelectionRange *textRange          `json:"selectionRange"`
	Children       []lspDocumentSymbol `json:"children"`
	// SymbolInformation fields (when the server returns flat symbols):
	ContainerName string       `json:"containerName"`
	Location      *lspLocation `json:"location"`
}

func (inst *instance) documentSymbols(ctx context.Context, doc *openDoc, maxRes int) ([]Symbol, int, bool, error) {
	var raw json.RawMessage
	err := inst.call(ctx, "textDocument/documentSymbol", map[string]any{
		"textDocument": map[string]any{"uri": doc.uri},
	}, &raw)
	if err != nil {
		return nil, 0, false, err
	}
	b := bytes.TrimSpace(raw)
	if len(b) == 0 || bytes.Equal(b, []byte("null")) {
		return []Symbol{}, 0, false, nil
	}
	var list []lspDocumentSymbol
	if err := json.Unmarshal(b, &list); err != nil {
		return nil, 0, false, errors.New("unexpected documentSymbol result from language server")
	}
	ix := indexLines(doc.content)
	cache := newLineCache(inst.root, inst.enc)
	abs, _ := uriToPath(doc.uri)

	var flat []Symbol
	var walk func(items []lspDocumentSymbol, container string, depth int)
	walk = func(items []lspDocumentSymbol, container string, depth int) {
		for _, it := range items {
			var loc Location
			cName := container
			if it.Location != nil {
				uri, pos := it.Location.effective()
				loc = cache.convertURI(uri, pos)
				if it.ContainerName != "" {
					cName = it.ContainerName
				}
			} else {
				pos := it.Range.Start
				if it.SelectionRange != nil {
					pos = it.SelectionRange.Start
				}
				line, col, text := lspPosToLineCol(ix, pos, inst.enc)
				loc = Location{
					Path:   abs,
					Line:   line,
					Column: col,
					Text:   capString(text, maxSourceLineBytes),
				}
			}
			flat = append(flat, Symbol{
				Name:      it.Name,
				Kind:      symbolKindName(it.Kind),
				Container: cName,
				Depth:     depth,
				Location:  loc,
			})
			if len(it.Children) > 0 {
				walk(it.Children, it.Name, depth+1)
			}
		}
	}
	walk(list, "", 0)

	total := len(flat)
	trunc := false
	if len(flat) > maxRes {
		flat = flat[:maxRes]
		trunc = true
	}
	if flat == nil {
		flat = []Symbol{}
	}
	return flat, total, trunc, nil
}

func (inst *instance) workspaceSymbols(ctx context.Context, query string, maxRes int) ([]Symbol, int, bool, error) {
	var raw json.RawMessage
	err := inst.call(ctx, "workspace/symbol", map[string]any{"query": query}, &raw)
	if err != nil {
		return nil, 0, false, err
	}
	b := bytes.TrimSpace(raw)
	if len(b) == 0 || bytes.Equal(b, []byte("null")) {
		return []Symbol{}, 0, false, nil
	}
	var list []struct {
		Name          string       `json:"name"`
		Kind          int          `json:"kind"`
		ContainerName string       `json:"containerName"`
		Location      *lspLocation `json:"location"`
	}
	if err := json.Unmarshal(b, &list); err != nil {
		return nil, 0, false, errors.New("unexpected workspace/symbol result from language server")
	}

	cache := newLineCache(inst.root, inst.enc)
	total := len(list)
	trunc := false
	if len(list) > maxRes {
		list = list[:maxRes]
		trunc = true
	}
	out := make([]Symbol, 0, len(list))
	for _, it := range list {
		var loc Location
		if it.Location != nil {
			uri, pos := it.Location.effective()
			if uri != "" {
				loc = cache.convertURI(uri, pos)
			}
		}
		out = append(out, Symbol{
			Name:      it.Name,
			Kind:      symbolKindName(it.Kind),
			Container: it.ContainerName,
			Depth:     0,
			Location:  loc,
		})
	}
	return out, total, trunc, nil
}

func symbolKindName(k int) string {
	names := [...]string{
		1:  "file",
		2:  "module",
		3:  "namespace",
		4:  "package",
		5:  "class",
		6:  "method",
		7:  "property",
		8:  "field",
		9:  "constructor",
		10: "enum",
		11: "interface",
		12: "function",
		13: "variable",
		14: "constant",
		15: "string",
		16: "number",
		17: "boolean",
		18: "array",
		19: "object",
		20: "key",
		21: "null",
		22: "enum_member",
		23: "struct",
		24: "event",
		25: "operator",
		26: "type_parameter",
	}
	if k >= 1 && k < len(names) {
		return names[k]
	}
	return "unknown"
}
