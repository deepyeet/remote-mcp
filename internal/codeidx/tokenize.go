package codeidx

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// Tokenizer: identifiers plus their parts, lowercased; CJK runs as
// character bigrams.
//
// An identifier is a run of letters, digits and underscores. It is
// indexed whole (lowercased, underscores kept) and also as parts
// split on underscores, camelCase boundaries and letter/digit
// transitions, so "rollbackConflict", "rollback_conflict" and the
// query "rollback conflict" all meet. A run of Chinese, Japanese or
// Korean characters has no word boundaries to split on, so it is
// indexed as overlapping character pairs (a lone character as
// itself); a query in the same script produces the same pairs.
//
// The same function tokenizes documents and queries, which is what
// makes the two sides meet. Multiplicity is preserved: term
// frequency comes from counting the output.
//
// The scan is byte-based with an ASCII fast path; profiling a cold
// build over dikciz-launcher showed rune-slice conversion and
// unicode table lookups per character dominating otherwise.
func tokenize(text string) []string {
	var out []string
	i := 0
	for i < len(text) {
		c := text[i]
		if c < utf8.RuneSelf {
			if isASCIIIdent(c) {
				j := scanIdent(text, i)
				out = appendIdentifier(out, text[i:j])
				i = j
			} else {
				i++
			}
			continue
		}
		r, size := utf8.DecodeRuneInString(text[i:])
		switch {
		case isCJK(r):
			j := i + size
			for j < len(text) {
				r2, size2 := utf8.DecodeRuneInString(text[j:])
				if !isCJK(r2) {
					break
				}
				j += size2
			}
			out = appendCJK(out, []rune(text[i:j]))
			i = j
		case isIdentRune(r):
			j := scanIdent(text, i)
			out = appendIdentifier(out, text[i:j])
			i = j
		default:
			i += size
		}
	}
	return out
}

// scanIdent returns the end of the identifier starting at i,
// continuing through non-ASCII letters (café is one identifier) but
// stopping at CJK, which tokenizes as bigrams instead.
func scanIdent(text string, i int) int {
	j := i
	for j < len(text) {
		c := text[j]
		if c < utf8.RuneSelf {
			if !isASCIIIdent(c) {
				break
			}
			j++
			continue
		}
		r, size := utf8.DecodeRuneInString(text[j:])
		if isCJK(r) || !isIdentRune(r) {
			break
		}
		j += size
	}
	return j
}

func isASCIIIdent(c byte) bool {
	return c == '_' ||
		(c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
		(c >= '0' && c <= '9')
}

func isIdentRune(r rune) bool {
	return r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r)
}

// isCJK covers the scripts indexed as bigrams: Han, Hiragana,
// Katakana and Hangul syllables. Range checks instead of unicode.In
// table walks; the blocks below are the assigned ranges for those
// scripts.
func isCJK(r rune) bool {
	switch {
	case r >= 0x4E00 && r <= 0x9FFF, // Han
		r >= 0x3400 && r <= 0x4DBF,   // Han extension A
		r >= 0x20000 && r <= 0x2FA1F, // Han extensions B+
		r >= 0x3040 && r <= 0x309F,   // Hiragana
		r >= 0x30A0 && r <= 0x30FF,   // Katakana
		r >= 0x31F0 && r <= 0x31FF,   // Katakana phonetic extensions
		r >= 0xAC00 && r <= 0xD7AF:   // Hangul syllables
		return true
	}
	return false
}

func appendCJK(out []string, run []rune) []string {
	if len(run) == 1 {
		return append(out, string(run))
	}
	for i := 0; i+1 < len(run); i++ {
		out = append(out, string(run[i:i+2]))
	}
	return out
}

// appendIdentifier emits the whole identifier lowercased, then each
// distinct part that differs from the whole.
func appendIdentifier(out []string, ident string) []string {
	whole := strings.ToLower(ident)
	// A run of underscores alone carries no signal.
	if strings.Trim(whole, "_") == "" {
		return out
	}
	out = append(out, whole)
	seen := []string{whole}
	for _, part := range splitIdentifier(ident) {
		p := strings.ToLower(part)
		if p == "" || strings.Trim(p, "_") == "" {
			continue
		}
		dup := false
		for _, s := range seen {
			if s == p {
				dup = true
				break
			}
		}
		if !dup {
			seen = append(seen, p)
			out = append(out, p)
		}
	}
	return out
}

// splitIdentifier splits on underscores, camelCase boundaries
// (lower->Upper, and the last capital of an acronym run before a
// lowercase letter: HTTPServer -> HTTP, Server) and letter/digit
// transitions (sha256 -> sha, 256).
func splitIdentifier(ident string) []string {
	runes := []rune(ident)
	var parts []string
	start := 0
	flush := func(end int) {
		if end > start {
			parts = append(parts, string(runes[start:end]))
		}
	}
	for i := 1; i < len(runes); i++ {
		prev, cur := runes[i-1], runes[i]
		switch {
		case cur == '_':
			flush(i)
			start = i + 1
		case prev == '_':
			start = i
		case unicode.IsLower(prev) && unicode.IsUpper(cur):
			flush(i)
			start = i
		case unicode.IsUpper(prev) && unicode.IsUpper(cur) &&
			i+1 < len(runes) && unicode.IsLower(runes[i+1]):
			flush(i)
			start = i
		case unicode.IsLetter(prev) && unicode.IsDigit(cur):
			flush(i)
			start = i
		case unicode.IsDigit(prev) && unicode.IsLetter(cur):
			flush(i)
			start = i
		}
	}
	flush(len(runes))
	return parts
}

// queryTerms tokenizes a query and deduplicates, preserving order.
// Repeated words do not multiply a term's weight.
func queryTerms(text string) []string {
	seen := map[string]bool{}
	var out []string
	for _, tok := range tokenize(text) {
		if !seen[tok] {
			seen[tok] = true
			out = append(out, tok)
		}
	}
	return out
}
