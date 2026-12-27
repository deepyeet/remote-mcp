package codeidx

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path"
	"regexp"
	"sort"
	"strings"
)

// Chunking: one chunk is the unit that is scored and returned.
//
// Go files chunk by declaration (go/parser), so a hit names the
// function or type it landed in and the snippet is that declaration.
// A declaration longer than longDeclLines is subdivided into windows
// that keep its symbol, because one 500-line chunk would dilute every
// term in it. A Go file that does not parse falls back to windows.
//
// Everywhere else: 40-line windows with 10 lines of overlap, so a
// definition near a boundary is whole in at least one window. The
// symbol for a window comes from a small definition regex for Python,
// JS/TS, Kotlin, Rust and shell: the first definition inside the
// window, else the nearest one above it (the enclosing class or
// function a later window is still inside).
const (
	windowLines   = 40
	windowOverlap = 10
	longDeclLines = 60
)

type rawChunk struct {
	start  int // 1-based, inclusive
	end    int // 1-based, inclusive
	symbol string
}

// splitLines splits content into lines without terminators. A final
// newline does not produce a phantom empty line; CRLF is normalized.
func splitLines(content string) []string {
	if content == "" {
		return nil
	}
	lines := strings.Split(content, "\n")
	if lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	for i, line := range lines {
		lines[i] = strings.TrimSuffix(line, "\r")
	}
	return lines
}

// chunkFile returns the chunks for one file's lines.
func chunkFile(rel string, lines []string) []rawChunk {
	if len(lines) == 0 {
		return nil
	}
	if strings.HasSuffix(rel, ".go") {
		if chunks, ok := goChunks(rel, lines); ok {
			return chunks
		}
	}
	return windowChunks(rel, lines, 1, len(lines), "")
}

// windowChunks emits 40-line windows (10 overlap) over lines
// [from, to], labelling each with symbol if given, else with the
// definition regex for the file's language.
func windowChunks(rel string, lines []string, from, to int, symbol string) []rawChunk {
	var defs []definition
	if symbol == "" {
		defs = findDefinitions(rel, lines)
	}
	var chunks []rawChunk
	for start := from; start <= to; {
		end := start + windowLines - 1
		if end > to {
			end = to
		}
		sym := symbol
		if sym == "" {
			sym = symbolForWindow(defs, start, end)
		}
		chunks = append(chunks, rawChunk{start: start, end: end, symbol: sym})
		if end == to {
			break
		}
		start += windowLines - windowOverlap
	}
	return chunks
}

type definition struct {
	line int
	name string
}

// symbolForWindow: first definition inside the window, else the
// nearest above it. Binary search: a linear scan per window is
// quadratic on a file with many definitions and many windows.
func symbolForWindow(defs []definition, start, end int) string {
	// First definition at or after start.
	i := sort.Search(len(defs), func(i int) bool { return defs[i].line >= start })
	if i < len(defs) && defs[i].line <= end {
		return defs[i].name
	}
	if i > 0 {
		return defs[i-1].name
	}
	return ""
}

// definitionPatterns by extension. Each pattern has exactly one
// meaningful capture group per alternative; the first non-empty group
// is the name. These are deliberately small: they label chunks, they
// do not parse the language.
var definitionPatterns = map[string]*regexp.Regexp{
	".py": regexp.MustCompile(`^\s*(?:async\s+def|def|class)\s+([A-Za-z_]\w*)`),
	".js": jsPattern, ".jsx": jsPattern, ".ts": jsPattern, ".tsx": jsPattern,
	".mjs": jsPattern, ".cjs": jsPattern,
	".kt":   regexp.MustCompile(`^\s*(?:(?:public|private|protected|internal|open|final|abstract|sealed|data|enum|annotation|suspend|inline|override|lateinit|const)\s+)*(?:fun\s+(?:<[^>]*>\s*)?(?:[\w.]+\.)?(\w+)\s*\(|(?:class|object|interface)\s+(\w+))`),
	".rs":   regexp.MustCompile(`^\s*(?:pub(?:\([^)]*\))?\s+)?(?:(?:async|unsafe|const|extern(?:\s+"[^"]*")?)\s+)*(?:fn\s+(\w+)|(?:struct|enum|trait|union|type)\s+(\w+)|impl(?:<[^>]*>)?\s+(?:[\w:<>,\s]+?\s+for\s+)?(\w+))`),
	".sh":   regexp.MustCompile(`^\s*(?:function\s+)?([A-Za-z_][\w-]*)\s*\(\s*\)\s*\{`),
	".bash": regexp.MustCompile(`^\s*(?:function\s+)?([A-Za-z_][\w-]*)\s*\(\s*\)\s*\{`),
	".zsh":  regexp.MustCompile(`^\s*(?:function\s+)?([A-Za-z_][\w-]*)\s*\(\s*\)\s*\{`),
	".go":   regexp.MustCompile(`^(?:func\s+(?:\([^)]*\)\s*)?(\w+)|type\s+(\w+))`),
}

var jsPattern = regexp.MustCompile(`^\s*(?:export\s+)?(?:default\s+)?(?:(?:async\s+)?function\s*\*?\s*(\w+)|(?:abstract\s+)?class\s+(\w+)|(?:const|let|var)\s+(\w+)\s*=\s*(?:async\s*)?(?:\([^)]*\)|\w+)\s*=>)`)

// defKeywords is a cheap pre-filter for the definition regexes: the
// first word of a trimmed line must be one of these (shell is the
// exception, checked by "()"). Without it the regexes backtrack over
// every long data line in the repository, which profiling showed
// costing a quarter of a cold build on example-launcher. Lines over
// 512 bytes are minified or data, never a readable definition.
var defKeywords = map[string][]string{
	".py": {"def", "class", "async"},
	".js": jsKeywords, ".jsx": jsKeywords, ".ts": jsKeywords,
	".tsx": jsKeywords, ".mjs": jsKeywords, ".cjs": jsKeywords,
	".kt": {"fun", "class", "object", "interface", "public", "private",
		"protected", "internal", "open", "final", "abstract", "sealed",
		"data", "enum", "annotation", "suspend", "inline", "override",
		"lateinit", "const"},
	".rs": {"pub", "fn", "struct", "enum", "trait", "impl", "union",
		"type", "async", "unsafe", "const", "extern"},
	".go": {"func", "type"},
}

var jsKeywords = []string{"export", "function", "class", "const", "let",
	"var", "default", "async", "abstract"}

func findDefinitions(rel string, lines []string) []definition {
	ext := strings.ToLower(path.Ext(rel))
	re := definitionPatterns[ext]
	if re == nil {
		return nil
	}
	keywords := defKeywords[ext]
	var defs []definition
	for i, line := range lines {
		if len(line) > 512 {
			continue
		}
		if keywords == nil {
			// Shell: name() { or function name() {.
			if !strings.Contains(line, "()") {
				continue
			}
		} else if !hasKeywordPrefix(strings.TrimSpace(line), keywords) {
			continue
		}
		m := re.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		for _, group := range m[1:] {
			if group != "" {
				defs = append(defs, definition{line: i + 1, name: group})
				break
			}
		}
	}
	return defs
}

// goChunks chunks a Go file by top-level declaration. ok is false on
// a parse error, and the caller falls back to windows.
func goChunks(rel string, lines []string) ([]rawChunk, bool) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, rel, strings.Join(lines, "\n"),
		parser.ParseComments|parser.SkipObjectResolution)
	if err != nil {
		return nil, false
	}
	lineOf := func(pos token.Pos) int {
		return fset.Position(pos).Line
	}
	var chunks []rawChunk
	// Package clause and file doc comment, up to the first decl.
	firstDecl := len(lines) + 1
	if len(file.Decls) > 0 {
		firstDecl = declStartLine(file.Decls[0], lineOf)
	}
	if firstDecl > 1 {
		end := firstDecl - 1
		for end > 1 && strings.TrimSpace(lines[end-1]) == "" {
			end--
		}
		chunks = append(chunks, rawChunk{start: 1, end: end})
	}
	for _, decl := range file.Decls {
		start := declStartLine(decl, lineOf)
		end := lineOf(decl.End())
		if end > len(lines) {
			end = len(lines)
		}
		symbol := declSymbol(decl)
		if end-start+1 > longDeclLines {
			chunks = append(chunks, windowChunks(rel, lines, start, end, symbol)...)
		} else {
			chunks = append(chunks, rawChunk{start: start, end: end, symbol: symbol})
		}
	}
	if len(chunks) == 0 {
		return windowChunks(rel, lines, 1, len(lines), ""), true
	}
	return chunks, true
}

func declStartLine(decl ast.Decl, lineOf func(token.Pos) int) int {
	switch d := decl.(type) {
	case *ast.FuncDecl:
		if d.Doc != nil {
			return lineOf(d.Doc.Pos())
		}
	case *ast.GenDecl:
		if d.Doc != nil {
			return lineOf(d.Doc.Pos())
		}
	}
	return lineOf(decl.Pos())
}

// declSymbol names a declaration: Type.Method for methods, the first
// declared name for type/var/const groups, "" for imports.
func declSymbol(decl ast.Decl) string {
	switch d := decl.(type) {
	case *ast.FuncDecl:
		if d.Recv != nil && len(d.Recv.List) > 0 {
			if recv := receiverName(d.Recv.List[0].Type); recv != "" {
				return recv + "." + d.Name.Name
			}
		}
		return d.Name.Name
	case *ast.GenDecl:
		if d.Tok == token.IMPORT {
			return ""
		}
		for _, spec := range d.Specs {
			switch s := spec.(type) {
			case *ast.TypeSpec:
				return s.Name.Name
			case *ast.ValueSpec:
				if len(s.Names) > 0 {
					return s.Names[0].Name
				}
			}
		}
	}
	return ""
}

func receiverName(expr ast.Expr) string {
	switch t := expr.(type) {
	case *ast.Ident:
		return t.Name
	case *ast.StarExpr:
		return receiverName(t.X)
	case *ast.IndexExpr: // generic receiver T[P]
		return receiverName(t.X)
	case *ast.IndexListExpr:
		return receiverName(t.X)
	}
	return ""
}

// isTestPath reports whether a file is a test file, scored at 0.7 so
// the implementation outranks its tests for the same terms.
func isTestPath(rel string) bool {
	base := path.Base(rel)
	lower := strings.ToLower(base)
	switch {
	case strings.HasSuffix(lower, "_test.go"),
		strings.HasSuffix(lower, "_test.py"),
		strings.HasPrefix(lower, "test_") && strings.HasSuffix(lower, ".py"),
		strings.HasSuffix(lower, ".test.ts"), strings.HasSuffix(lower, ".test.tsx"),
		strings.HasSuffix(lower, ".test.js"), strings.HasSuffix(lower, ".test.jsx"),
		strings.HasSuffix(lower, ".spec.ts"), strings.HasSuffix(lower, ".spec.js"),
		strings.HasSuffix(lower, "_test.rs"),
		strings.HasSuffix(base, "Test.kt"), strings.HasSuffix(base, "Tests.kt"),
		strings.HasSuffix(base, "Test.java"), strings.HasSuffix(base, "Tests.java"):
		return true
	}
	for _, part := range strings.Split(rel, "/") {
		if part == "test" || part == "tests" || part == "__tests__" || part == "testdata" {
			return true
		}
	}
	return false
}

// hasKeywordPrefix reports whether s starts with one of the keywords
// as a whole word.
func hasKeywordPrefix(s string, keywords []string) bool {
	for _, kw := range keywords {
		if strings.HasPrefix(s, kw) {
			rest := s[len(kw):]
			if rest == "" || rest[0] == ' ' || rest[0] == '\t' || rest[0] == '(' {
				return true
			}
		}
	}
	return false
}
