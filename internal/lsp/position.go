package lsp

// LSP positions are a 0-based line and a 0-based offset within that
// line counted in code units of the encoding the server chose. Callers
// of this package use 1-based lines and 1-based columns that count
// characters (Unicode code points). Everything that converts between
// the two lives here.

import (
	"bytes"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

type encoding int

const (
	encUTF16 encoding = iota // the protocol default
	encUTF8
)

type position struct {
	Line      int `json:"line"`
	Character int `json:"character"`
}

type textRange struct {
	Start position `json:"start"`
	End   position `json:"end"`
}

// lineIndex splits content into lines as LSP does: "\n", "\r\n" and
// "\r" terminate, and content ending in a terminator has a final empty
// line.
type lineIndex struct {
	content      []byte
	starts, ends []int // ends exclude the terminator
}

func indexLines(content []byte) lineIndex {
	ix := lineIndex{content: content, starts: []int{0}}
	for i := 0; i < len(content); i++ {
		switch content[i] {
		case '\r':
			ix.ends = append(ix.ends, i)
			if i+1 < len(content) && content[i+1] == '\n' {
				i++
			}
			ix.starts = append(ix.starts, i+1)
		case '\n':
			ix.ends = append(ix.ends, i)
			ix.starts = append(ix.starts, i+1)
		}
	}
	ix.ends = append(ix.ends, len(content))
	return ix
}

func (ix lineIndex) count() int { return len(ix.starts) }

// line returns line i (0-based) without its terminator, or nil when
// there is no such line.
func (ix lineIndex) line(i int) []byte {
	if i < 0 || i >= len(ix.starts) {
		return nil
	}
	return ix.content[ix.starts[i]:ix.ends[i]]
}

func unitLen(r rune, size int, enc encoding) int {
	if enc == encUTF8 {
		return size
	}
	if r == utf8.RuneError && size == 1 {
		return 1 // an invalid byte decodes to one replacement unit
	}
	return utf16.RuneLen(r)
}

// unitsAt converts a byte offset within line to code units.
func unitsAt(line []byte, byteOff int, enc encoding) int {
	units := 0
	for i := 0; i < byteOff && i < len(line); {
		r, size := utf8.DecodeRune(line[i:])
		units += unitLen(r, size, enc)
		i += size
	}
	return units
}

// byteAtUnits converts a code-unit offset within line to a byte
// offset. ok is false when units lies past the end of the line or
// inside a character; the offset returned is then the nearest earlier
// boundary.
func byteAtUnits(line []byte, units int, enc encoding) (off int, ok bool) {
	if units < 0 {
		return 0, false
	}
	seen := 0
	for off < len(line) && seen < units {
		r, size := utf8.DecodeRune(line[off:])
		n := unitLen(r, size, enc)
		if seen+n > units {
			return off, false
		}
		seen += n
		off += size
	}
	return off, seen == units
}

// byteAtColumn converts a 1-based character column to a byte offset.
// The column just past the last character is allowed.
func byteAtColumn(line []byte, column int) (int, bool) {
	if column < 1 {
		return 0, false
	}
	off := 0
	for n := 1; n < column; n++ {
		if off >= len(line) {
			return off, false
		}
		_, size := utf8.DecodeRune(line[off:])
		off += size
	}
	return off, true
}

// columnAtByte converts a byte offset to a 1-based character column.
func columnAtByte(line []byte, byteOff int) int {
	if byteOff > len(line) {
		byteOff = len(line)
	}
	return utf8.RuneCount(line[:byteOff]) + 1
}

// identRune reports whether r can be part of an identifier. "$" counts
// for JavaScript and TypeScript.
func identRune(r rune, dollar bool) bool {
	return r == '_' || (dollar && r == '$') ||
		unicode.IsLetter(r) || unicode.IsDigit(r) || unicode.IsMark(r)
}

// wordOccurrences returns the byte offsets at which word occurs in
// line as a whole word. An end of word that is not an identifier
// character needs no boundary.
func wordOccurrences(line []byte, word string, dollar bool) []int {
	if word == "" {
		return nil
	}
	first, _ := utf8.DecodeRuneInString(word)
	last, _ := utf8.DecodeLastRuneInString(word)
	var out []int
	for from := 0; ; {
		i := bytes.Index(line[from:], []byte(word))
		if i < 0 {
			return out
		}
		start := from + i
		end := start + len(word)
		ok := true
		if start > 0 && identRune(first, dollar) {
			r, _ := utf8.DecodeLastRune(line[:start])
			ok = !identRune(r, dollar)
		}
		if ok && end < len(line) && identRune(last, dollar) {
			r, _ := utf8.DecodeRune(line[end:])
			ok = !identRune(r, dollar)
		}
		if ok {
			out = append(out, start)
			from = end
		} else {
			_, size := utf8.DecodeRune(line[start:])
			from = start + size
		}
	}
}

// identifierAt returns the identifier covering byte offset off, or
// ending there, and "" when there is none.
func identifierAt(line []byte, off int, dollar bool) string {
	if off > len(line) {
		return ""
	}
	start := off
	for start > 0 {
		r, size := utf8.DecodeLastRune(line[:start])
		if !identRune(r, dollar) {
			break
		}
		start -= size
	}
	end := off
	for end < len(line) {
		r, size := utf8.DecodeRune(line[end:])
		if !identRune(r, dollar) {
			break
		}
		end += size
	}
	return string(line[start:end])
}

// capString truncates s to at most max bytes on a character boundary.
func capString(s string, max int) string {
	if len(s) <= max {
		return s
	}
	cut := max
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}
