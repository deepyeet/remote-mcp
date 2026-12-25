package lsp

import (
	"reflect"
	"testing"
	"unicode/utf16"
)

// The line used throughout: an emoji is one character, two UTF-16
// units and four UTF-8 bytes; a Chinese character is one character,
// one UTF-16 unit and three bytes.
const mixedLine = `s := "😀中" + name`

func TestPositionConversionsMixedScripts(t *testing.T) {
	line := []byte(mixedLine)
	cases := []struct {
		column, byteOff, utf16Units, utf8Units int
	}{
		{1, 0, 0, 0},
		{7, 6, 6, 6},     // the emoji
		{8, 10, 8, 10},   // 中
		{9, 13, 9, 13},   // closing quote
		{13, 17, 13, 17}, // name
		{17, 21, 17, 21}, // end of line
	}
	for _, c := range cases {
		off, ok := byteAtColumn(line, c.column)
		if !ok || off != c.byteOff {
			t.Fatalf("byteAtColumn(%d) = %d,%v want %d", c.column, off, ok, c.byteOff)
		}
		if got := columnAtByte(line, c.byteOff); got != c.column {
			t.Fatalf("columnAtByte(%d) = %d want %d", c.byteOff, got, c.column)
		}
		for enc, want := range map[encoding]int{encUTF16: c.utf16Units, encUTF8: c.utf8Units} {
			if got := unitsAt(line, c.byteOff, enc); got != want {
				t.Fatalf("unitsAt(%d, %v) = %d want %d", c.byteOff, enc, got, want)
			}
			back, ok := byteAtUnits(line, want, enc)
			if !ok || back != c.byteOff {
				t.Fatalf("byteAtUnits(%d, %v) = %d,%v want %d", want, enc, back, ok, c.byteOff)
			}
		}
		// Independent oracle for UTF-16.
		if want := len(utf16.Encode([]rune(mixedLine[:c.byteOff]))); want != c.utf16Units {
			t.Fatalf("table disagrees with unicode/utf16 at %d: %d", c.byteOff, want)
		}
	}
}

func TestPositionRejectsOutOfRangeAndMidCharacter(t *testing.T) {
	line := []byte(mixedLine)
	// Inside the surrogate pair, and inside a multi-byte character.
	if off, ok := byteAtUnits(line, 7, encUTF16); ok || off != 6 {
		t.Fatalf("mid surrogate = %d,%v", off, ok)
	}
	if _, ok := byteAtUnits(line, 8, encUTF8); ok {
		t.Fatal("mid UTF-8 character accepted")
	}
	for _, units := range []int{-1, 18, 1000} {
		if _, ok := byteAtUnits(line, units, encUTF16); ok {
			t.Fatalf("units %d accepted", units)
		}
	}
	for _, column := range []int{0, -3, 18} {
		if _, ok := byteAtColumn(line, column); ok {
			t.Fatalf("column %d accepted", column)
		}
	}
}

func TestIndexLinesTerminators(t *testing.T) {
	ix := indexLines([]byte("a\r\nbb\nc\rd\n"))
	got := []string{}
	for i := 0; i < ix.count(); i++ {
		got = append(got, string(ix.line(i)))
	}
	if want := []string{"a", "bb", "c", "d", ""}; !reflect.DeepEqual(got, want) {
		t.Fatalf("lines %q want %q", got, want)
	}
	if empty := indexLines(nil); empty.count() != 1 || len(empty.line(0)) != 0 || empty.line(1) != nil || empty.line(-1) != nil {
		t.Fatal("empty content")
	}
}

func TestWordOccurrences(t *testing.T) {
	cases := []struct {
		line, word string
		dollar     bool
		want       []int
	}{
		{"foo(foo, foobar, barfoo, foo_1)", "foo", false, []int{0, 4}},
		{"x.foo = foo", "foo", false, []int{2, 8}},
		{"中文 := 中 + 中文", "中", false, []int{len("中文 := ")}},
		{"a$b a", "a", true, []int{4}},
		{"a$b a", "a", false, []int{0, 4}},
		{"aaaa", "aa", false, nil},
		{"fmt.Println(x)", "fmt.Println", false, []int{0}},
		{"anything", "", false, nil},
	}
	for _, c := range cases {
		if got := wordOccurrences([]byte(c.line), c.word, c.dollar); !reflect.DeepEqual(got, c.want) {
			t.Errorf("wordOccurrences(%q, %q) = %v want %v", c.line, c.word, got, c.want)
		}
	}
}

func TestIdentifierAt(t *testing.T) {
	line := []byte("x := 名前_1 + $y")
	start := len("x := ")
	for _, off := range []int{start, start + 3, start + len("名前_1")} {
		if got := identifierAt(line, off, false); got != "名前_1" {
			t.Fatalf("at %d: %q", off, got)
		}
	}
	if got := identifierAt(line, len(line), true); got != "$y" {
		t.Fatalf("dollar: %q", got)
	}
	if got := identifierAt(line, 2, false); got != "" {
		t.Fatalf("operator: %q", got)
	}
	if got := identifierAt(line, len(line)+5, false); got != "" {
		t.Fatalf("past end: %q", got)
	}
}

func TestCapStringKeepsRunes(t *testing.T) {
	if got := capString("中文", 4); got != "中" {
		t.Fatalf("%q", got)
	}
	if got := capString("ab", 4); got != "ab" {
		t.Fatalf("%q", got)
	}
}
