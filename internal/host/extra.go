package host

// Tools where server-side filtering/context reduction beats exec:
// edit_block, read_multiple_files, tail_file, git_status, git_diff,
// gpu_status, http_probe. All bounded; subprocesses argv-only, no shell.

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/deepyeet/remote-mcp/internal/protocol"
	"github.com/deepyeet/remote-mcp/internal/repofiles"
)

// --- edit_block ---

type EditBlockInput struct {
	Path                 string `json:"path"`
	Cwd                  string `json:"cwd,omitempty"`
	OldString            string `json:"old_string"`
	NewString            string `json:"new_string"`
	ExpectedReplacements int    `json:"expected_replacements,omitempty"`
}

const maxEditBytes = 4 << 20

// boundedDiff renders a unified diff between before and after with
// separate hunks (3 context lines; hunks merge when their contexts
// touch or overlap), capped at 200 body lines and 16 KiB.
//
// A truncated diff is display-only: truncation can cut a hunk in the
// middle, so the result is not an applyable patch. Callers report the
// truncated flag beside it (diff_truncated) and must not present a
// truncated diff as a patch. An untruncated diff is a valid unified
// diff for path (see diffHeaderPath for the quoting decision).
//
// Work is bounded before and during the line diff, not just by the
// output caps: inputs over diffMaxSplitLines lines per side take the
// streaming single-hunk path (boundedDiffLarge, O(input bytes) time,
// O(output cap) extra memory); the Myers middle is refused up front
// when it exceeds the line/product/byte bounds below, the edit count
// is capped, snake comparisons are counted against a work cap, and
// the backtrack trace stores at most O(diffMaxEdits^2) int32 values.
// Every refusal falls back to the old single-hunk shape (all middle
// lines deleted, then all inserted), which the output caps then cut.
const (
	diffContextLines   = 3
	diffMaxBodyLines   = 200
	diffMaxBytes       = 16 << 10
	diffMaxSplitLines  = 20000
	diffMaxMiddleLines = 4000
	diffMaxMiddleBytes = 16 << 20
	diffMaxMiddleProd  = 16000000
	diffMaxEdits       = 1000
	diffMaxMyersWork   = 4000000
)

// diffOp is one line of a diff: ' ' context, '-' deleted, '+'
// inserted. oldIdx/newIdx are the 0-based line indices on each side;
// for an insertion oldIdx is the old line count before the insertion
// point, and for a deletion newIdx is the new line count before it,
// so a hunk header can be read off its first op.
type diffOp struct {
	kind           byte
	oldIdx, newIdx int
}

// diffEmitter applies the body-line and byte caps shared by the
// multi-hunk and large-input renderers.
type diffEmitter struct {
	b         strings.Builder
	lines     int
	truncated bool
}

func (e *diffEmitter) emit(prefix, line string) {
	if e.truncated {
		return
	}
	if e.lines >= diffMaxBodyLines {
		e.truncated = true
		return
	}
	suffix := ""
	if !strings.HasSuffix(line, "\n") {
		suffix = "\n\\ No newline at end of file\n"
	}
	if e.b.Len()+len(prefix)+len(line)+len(suffix) > diffMaxBytes {
		// One line can exceed the whole cap (a minified file); emit
		// a partial line up to the cap instead of blowing through
		// it, and mark the diff truncated (display-only).
		if room := diffMaxBytes - e.b.Len(); room > len(prefix) {
			e.b.WriteString(prefix)
			e.b.WriteString(line[:room-len(prefix)])
			e.lines++
		}
		e.truncated = true
		return
	}
	e.b.WriteString(prefix)
	e.b.WriteString(line)
	e.b.WriteString(suffix)
	e.lines++
}

func (e *diffEmitter) finish() (string, bool) {
	if e.truncated {
		if s := e.b.String(); s != "" && !strings.HasSuffix(s, "\n") {
			e.b.WriteString("\n")
		}
		e.b.WriteString("... diff truncated ...\n")
	}
	return e.b.String(), e.truncated
}

// diffHeaderPath renders one ---/+++ header name. Decision (F2/B5):
// spaces and ordinary printable ASCII stay unquoted, which git apply
// accepts; a path containing a control character, DEL, a quote, a
// backslash or any non-ASCII byte is C-quoted the way git quotes it
// ("a/caf\303\251.txt", "a/new\nline.txt"), so a newline in a file
// name cannot inject fake header lines and git apply still decodes
// the exact name. Both shapes are covered by git-apply tests.
func diffHeaderPath(prefix, path string) string {
	needsQuote := false
	for i := 0; i < len(path); i++ {
		if c := path[i]; c < 0x20 || c >= 0x7f || c == '"' || c == '\\' {
			needsQuote = true
			break
		}
	}
	if !needsQuote {
		return prefix + path
	}
	var b strings.Builder
	b.WriteByte('"')
	b.WriteString(prefix)
	for i := 0; i < len(path); i++ {
		switch c := path[i]; c {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\n':
			b.WriteString(`\n`)
		case '\t':
			b.WriteString(`\t`)
		case '\r':
			b.WriteString(`\r`)
		default:
			if c < 0x20 || c >= 0x7f {
				fmt.Fprintf(&b, `\%03o`, c)
			} else {
				b.WriteByte(c)
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}

func countDiffLines(s string) int {
	if s == "" {
		return 0
	}
	n := strings.Count(s, "\n")
	if !strings.HasSuffix(s, "\n") {
		n++
	}
	return n
}

func splitDiffLines(s string) []string {
	lines := strings.SplitAfter(s, "\n")
	if n := len(lines); n > 0 && lines[n-1] == "" {
		lines = lines[:n-1]
	}
	return lines
}

func boundedDiff(path, before, after string) (string, bool) {
	if before == after {
		return "", false
	}
	// Bound the split itself: a 32 MiB rename target of tiny lines
	// would otherwise allocate a slice per line on both sides before
	// any middle bound could trip.
	if countDiffLines(before) > diffMaxSplitLines ||
		countDiffLines(after) > diffMaxSplitLines {
		return boundedDiffLarge(path, before, after)
	}
	bl := splitDiffLines(before)
	al := splitDiffLines(after)
	pre := 0
	for pre < len(bl) && pre < len(al) && bl[pre] == al[pre] {
		pre++
	}
	suf := 0
	for suf < len(bl)-pre && suf < len(al)-pre &&
		bl[len(bl)-1-suf] == al[len(al)-1-suf] {
		suf++
	}
	ops := make([]diffOp, 0, len(bl)+len(al))
	for i := 0; i < pre; i++ {
		ops = append(ops, diffOp{' ', i, i})
	}
	midA := bl[pre : len(bl)-suf]
	midB := al[pre : len(al)-suf]
	if midOps, ok := myersDiffOps(midA, midB); ok {
		for _, op := range midOps {
			op.oldIdx += pre
			op.newIdx += pre
			ops = append(ops, op)
		}
	} else {
		// Fallback: the pre-F2 single hunk over the whole middle.
		for i := range midA {
			ops = append(ops, diffOp{'-', pre + i, pre})
		}
		for j := range midB {
			ops = append(ops, diffOp{'+', pre + len(midA), pre + j})
		}
	}
	for i := 0; i < suf; i++ {
		ops = append(ops, diffOp{' ', len(bl) - suf + i, len(al) - suf + i})
	}
	return renderDiffOps(path, bl, al, ops)
}

// myersDiffOps diffs the middle lines a and b. ok=false means a bound
// tripped and the caller must fall back; it never returns a partial
// or approximate edit script.
func myersDiffOps(a, b []string) ([]diffOp, bool) {
	return myersDiffOpsBounded(a, b, diffMaxMyersWork)
}

func myersDiffOpsBounded(a, b []string, workCap int) ([]diffOp, bool) {
	n, m := len(a), len(b)
	// Input bound first (B5): discovering >diffMaxEdits edits must
	// not itself be unbounded work on a huge middle.
	if n > diffMaxMiddleLines || m > diffMaxMiddleLines ||
		int64(n)*int64(m) > diffMaxMiddleProd {
		return nil, false
	}
	if n == 0 {
		ops := make([]diffOp, 0, m)
		for j := range b {
			ops = append(ops, diffOp{'+', 0, j})
		}
		return ops, true
	}
	if m == 0 {
		ops := make([]diffOp, 0, n)
		for i := range a {
			ops = append(ops, diffOp{'-', i, 0})
		}
		return ops, true
	}
	if d := n - m; d > diffMaxEdits || d < -diffMaxEdits {
		return nil, false
	}
	middleBytes := 0
	for _, line := range a {
		middleBytes += len(line)
	}
	for _, line := range b {
		middleBytes += len(line)
	}
	if middleBytes > diffMaxMiddleBytes {
		return nil, false
	}
	// Compare line identities, not bytes: hashing each middle line
	// once makes every snake comparison O(1) even for very long
	// lines, so the work counter below bounds real work.
	ids := make(map[string]int32, n+m)
	encode := func(lines []string) []int32 {
		out := make([]int32, len(lines))
		for i, line := range lines {
			id, ok := ids[line]
			if !ok {
				id = int32(len(ids))
				ids[line] = id
			}
			out[i] = id
		}
		return out
	}
	aIDs, bIDs := encode(a), encode(b)

	maxD := diffMaxEdits
	if n+m < maxD {
		maxD = n + m
	}
	offset := maxD
	v := make([]int, 2*maxD+1)
	v[offset+1] = 0
	// trace[d] is the compact V from before iteration d (k from
	// -(d-1) to d-1), for backtracking. Total storage is
	// O(maxD^2) int32 values, capped by diffMaxEdits.
	trace := make([][]int32, 0, maxD+1)
	work := 0
	foundD := -1
	for d := 0; d <= maxD && foundD < 0; d++ {
		if d == 0 {
			trace = append(trace, nil)
		} else {
			seg := make([]int32, 2*d-1)
			for i := range seg {
				seg[i] = int32(v[offset-(d-1)+i])
			}
			trace = append(trace, seg)
		}
		for k := -d; k <= d; k += 2 {
			work++
			if work > workCap {
				return nil, false
			}
			var x int
			if k == -d || (k != d && v[offset+k-1] < v[offset+k+1]) {
				x = v[offset+k+1]
			} else {
				x = v[offset+k-1] + 1
			}
			y := x - k
			for x < n && y < m && aIDs[x] == bIDs[y] {
				x++
				y++
				work++
				if work > workCap {
					return nil, false
				}
			}
			v[offset+k] = x
			if x >= n && y >= m {
				foundD = d
				break
			}
		}
	}
	if foundD < 0 {
		// More than diffMaxEdits edits: fall back.
		return nil, false
	}
	rev := make([]diffOp, 0, n+m)
	x, y := n, m
	for d := foundD; d > 0; d-- {
		seg := trace[d]
		at := func(k int) int { return int(seg[k+(d-1)]) }
		k := x - y
		var prevK int
		if k == -d || (k != d && at(k-1) < at(k+1)) {
			prevK = k + 1
		} else {
			prevK = k - 1
		}
		prevX := at(prevK)
		prevY := prevX - prevK
		for x > prevX && y > prevY {
			rev = append(rev, diffOp{' ', x - 1, y - 1})
			x--
			y--
		}
		if x == prevX {
			rev = append(rev, diffOp{'+', x, y - 1})
			y--
		} else {
			rev = append(rev, diffOp{'-', x - 1, y})
			x--
		}
	}
	for x > 0 && y > 0 {
		rev = append(rev, diffOp{' ', x - 1, y - 1})
		x--
		y--
	}
	if x != 0 || y != 0 {
		return nil, false
	}
	ops := make([]diffOp, len(rev))
	for i, op := range rev {
		ops[len(rev)-1-i] = op
	}
	return ops, true
}

// diffHunkStart is the @@ start field: a zero-count side is named by
// the line before the hunk (so an empty side at the top is -0,0),
// any other side by its 1-based first line.
func diffHunkStart(pos, count int) int {
	if count == 0 {
		return pos
	}
	return pos + 1
}

func renderDiffOps(path string, bl, al []string, ops []diffOp) (string, bool) {
	type span struct{ start, end int }
	var spans []span
	first, prev := -1, -1
	flush := func() {
		if first < 0 {
			return
		}
		start := first - diffContextLines
		if start < 0 {
			start = 0
		}
		end := prev + diffContextLines + 1
		if end > len(ops) {
			end = len(ops)
		}
		spans = append(spans, span{start, end})
	}
	for i, op := range ops {
		if op.kind == ' ' {
			continue
		}
		if first < 0 {
			first, prev = i, i
			continue
		}
		// Merge when the context windows touch or overlap: a gap of
		// at most 2*context equal lines leaves no omitted line.
		if i-prev-1 > 2*diffContextLines {
			flush()
			first = i
		}
		prev = i
	}
	flush()
	if len(spans) == 0 {
		return "", false
	}
	var e diffEmitter
	e.b.WriteString("--- " + diffHeaderPath("a/", path) + "\n")
	e.b.WriteString("+++ " + diffHeaderPath("b/", path) + "\n")
	for _, sp := range spans {
		if e.truncated {
			break
		}
		oldCount, newCount := 0, 0
		for _, op := range ops[sp.start:sp.end] {
			if op.kind != '+' {
				oldCount++
			}
			if op.kind != '-' {
				newCount++
			}
		}
		fmt.Fprintf(&e.b, "@@ -%d,%d +%d,%d @@\n",
			diffHunkStart(ops[sp.start].oldIdx, oldCount), oldCount,
			diffHunkStart(ops[sp.start].newIdx, newCount), newCount)
		for _, op := range ops[sp.start:sp.end] {
			if e.truncated {
				break
			}
			switch op.kind {
			case ' ':
				e.emit(" ", bl[op.oldIdx])
			case '-':
				e.emit("-", bl[op.oldIdx])
			case '+':
				e.emit("+", al[op.newIdx])
			}
		}
	}
	return e.finish()
}

func nextDiffLine(s string, pos int) (string, int, bool) {
	if pos >= len(s) {
		return "", pos, false
	}
	if i := strings.IndexByte(s[pos:], '\n'); i >= 0 {
		return s[pos : pos+i+1], pos + i + 1, true
	}
	return s[pos:], len(s), true
}

// prevDiffLine returns the line ending at end, not crossing bound,
// and its start offset.
func prevDiffLine(s string, bound, end int) (string, int, bool) {
	if end <= bound {
		return "", end, false
	}
	searchEnd := end
	if s[end-1] == '\n' {
		searchEnd = end - 1
	}
	start := bound
	if i := strings.LastIndexByte(s[bound:searchEnd], '\n'); i >= 0 {
		start = bound + i + 1
	}
	return s[start:end], start, true
}

// boundedDiffLarge is the single-hunk path for inputs too many lines
// to split. It trims common prefix/suffix lines by scanning (no
// per-line allocation), then emits context plus the capped middle.
// Header counts cover the whole middle even when emission truncates.
func boundedDiffLarge(path, before, after string) (string, bool) {
	bp, ap, pre := 0, 0, 0
	for {
		bl, bn, bok := nextDiffLine(before, bp)
		al, an, aok := nextDiffLine(after, ap)
		if !bok || !aok || bl != al {
			break
		}
		bp, ap, pre = bn, an, pre+1
	}
	bEnd, aEnd := len(before), len(after)
	for {
		bl, bs, bok := prevDiffLine(before, bp, bEnd)
		al, as, aok := prevDiffLine(after, ap, aEnd)
		if !bok || !aok || bl != al {
			break
		}
		bEnd, aEnd = bs, as
	}
	var ctxBefore []string
	for end := bp; len(ctxBefore) < diffContextLines; {
		line, start, ok := prevDiffLine(before, 0, end)
		if !ok {
			break
		}
		ctxBefore = append([]string{line}, ctxBefore...)
		end = start
	}
	var ctxAfter []string
	for pos := bEnd; len(ctxAfter) < diffContextLines; {
		line, next, ok := nextDiffLine(before, pos)
		if !ok {
			break
		}
		ctxAfter = append(ctxAfter, line)
		pos = next
	}
	midBefore := before[bp:bEnd]
	midAfter := after[ap:aEnd]
	oldCount := len(ctxBefore) + countDiffLines(midBefore) + len(ctxAfter)
	newCount := len(ctxBefore) + countDiffLines(midAfter) + len(ctxAfter)
	pos := pre - len(ctxBefore)
	var e diffEmitter
	e.b.WriteString("--- " + diffHeaderPath("a/", path) + "\n")
	e.b.WriteString("+++ " + diffHeaderPath("b/", path) + "\n")
	fmt.Fprintf(&e.b, "@@ -%d,%d +%d,%d @@\n",
		diffHunkStart(pos, oldCount), oldCount,
		diffHunkStart(pos, newCount), newCount)
	for _, line := range ctxBefore {
		e.emit(" ", line)
	}
	for p := 0; !e.truncated; {
		line, next, ok := nextDiffLine(midBefore, p)
		if !ok {
			break
		}
		e.emit("-", line)
		p = next
	}
	for p := 0; !e.truncated; {
		line, next, ok := nextDiffLine(midAfter, p)
		if !ok {
			break
		}
		e.emit("+", line)
		p = next
	}
	for _, line := range ctxAfter {
		e.emit(" ", line)
	}
	return e.finish()
}

func (r *Runtime) editBlock(in EditBlockInput) (protocol.Result, error) {
	if in.OldString == "" {
		return protocol.Result{}, errors.New("old_string must not be empty")
	}
	if len(in.OldString) > maxEditBytes || len(in.NewString) > maxEditBytes {
		return protocol.Result{}, errors.New("old_string/new_string exceed 4 MiB")
	}
	expected := in.ExpectedReplacements
	if expected == 0 {
		expected = 1
	}
	if expected < 1 || expected > 10000 {
		return protocol.Result{}, errors.New("expected_replacements must be between 1 and 10000")
	}
	path, err := r.path(in.Path, in.Cwd)
	if err != nil {
		return protocol.Result{}, err
	}
	f, err := openRegular(path, os.O_RDONLY, 0)
	if err != nil {
		return protocol.Result{}, err
	}
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return protocol.Result{}, err
	}
	if info.Size() > maxEditBytes {
		f.Close()
		return protocol.Result{}, fmt.Errorf("%s exceeds the 4 MiB edit_block limit; use apply_patch or a shell command", path)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxEditBytes+1))
	f.Close()
	if err != nil {
		return protocol.Result{}, err
	}
	if bytes.IndexByte(data, 0) >= 0 {
		return protocol.Result{}, fmt.Errorf("%s is binary; edit_block is text only", path)
	}
	before := string(data)
	count := strings.Count(before, in.OldString)
	if count != expected {
		return protocol.Result{}, fmt.Errorf("old_string occurs %d time(s) in %s, expected %d; nothing written. Add context to make it unique or set expected_replacements", count, path, expected)
	}
	after := strings.Replace(before, in.OldString, in.NewString, expected)
	// Atomic install: temp in same directory, preserve mode, rename over.
	dir := nativeDir(path)
	var nonce [8]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return protocol.Result{}, err
	}
	tmp := filepath.Join(dir, fmt.Sprintf(".edit-block-%x.tmp", nonce))
	tf, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, info.Mode().Perm())
	if err != nil {
		return protocol.Result{}, err
	}
	defer os.Remove(tmp)
	if _, err := tf.WriteString(after); err != nil {
		tf.Close()
		return protocol.Result{}, err
	}
	if err := tf.Chmod(info.Mode().Perm()); err != nil {
		tf.Close()
		return protocol.Result{}, err
	}
	if err := tf.Sync(); err != nil {
		tf.Close()
		return protocol.Result{}, err
	}
	if err := tf.Close(); err != nil {
		return protocol.Result{}, err
	}
	if err := os.Rename(tmp, path); err != nil {
		return protocol.Result{}, err
	}
	diff, truncated := boundedDiff(in.Path, before, after)
	return protocol.JSONResult(map[string]any{
		"path": path, "replacements": count,
		"bytes_before": len(before), "bytes_after": len(after),
		"diff": diff, "diff_truncated": truncated,
	}), nil
}

// --- read_multiple_files / tail_file ---

type ReadMultipleInput struct {
	Paths           []string `json:"paths"`
	Cwd             string   `json:"cwd,omitempty"`
	MaxLinesPerFile int      `json:"max_lines_per_file,omitempty"`
	MaxBytesPerFile int      `json:"max_bytes_per_file,omitempty"`
}

func readBoundedText(path string, maxLines, maxBytes int) map[string]any {
	entry := map[string]any{"path": path}
	f, err := openRegular(path, os.O_RDONLY, 0)
	if err != nil {
		entry["error"] = err.Error()
		return entry
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, int64(maxBytes)+1))
	if err != nil {
		entry["error"] = err.Error()
		return entry
	}
	truncated := false
	if len(data) > maxBytes {
		data = data[:maxBytes]
		truncated = true
	}
	if bytes.IndexByte(data, 0) >= 0 {
		entry["error"] = "binary file; use read with encoding=base64"
		return entry
	}
	text := string(data)
	lines := strings.SplitAfter(text, "\n")
	// SplitAfter leaves a trailing empty element when text ends with \n.
	if n := len(lines); n > 0 && lines[n-1] == "" {
		lines = lines[:n-1]
	}
	total := len(lines)
	if total > maxLines {
		lines = lines[:maxLines]
		truncated = true
	}
	entry["content"] = strings.Join(lines, "")
	entry["lines_returned"] = len(lines)
	entry["truncated"] = truncated
	return entry
}

func (r *Runtime) readMultipleFiles(in ReadMultipleInput) (protocol.Result, error) {
	if len(in.Paths) == 0 || len(in.Paths) > 32 {
		return protocol.Result{}, errors.New("paths must contain between 1 and 32 entries")
	}
	maxLines := in.MaxLinesPerFile
	if maxLines == 0 {
		maxLines = 200
	}
	if maxLines < 1 || maxLines > 2000 {
		return protocol.Result{}, errors.New("max_lines_per_file must be between 1 and 2000")
	}
	maxBytes := in.MaxBytesPerFile
	if maxBytes == 0 {
		maxBytes = 16384
	}
	if maxBytes < 256 || maxBytes > 262144 {
		return protocol.Result{}, errors.New("max_bytes_per_file must be between 256 and 262144")
	}
	const totalCap = 262144
	files := []map[string]any{}
	used := 0
	for _, p := range in.Paths {
		path, err := r.path(p, in.Cwd)
		if err != nil {
			files = append(files, map[string]any{"path": p, "error": err.Error()})
			continue
		}
		if used >= totalCap {
			files = append(files, map[string]any{"path": path, "error": "total output cap reached; request fewer files"})
			continue
		}
		budget := maxBytes
		if rem := totalCap - used; budget > rem {
			budget = rem
		}
		entry := readBoundedText(path, maxLines, budget)
		if c, ok := entry["content"].(string); ok {
			used += len(c)
		}
		files = append(files, entry)
	}
	return protocol.JSONResult(map[string]any{"files": files, "total_bytes": used}), nil
}

type TailFileInput struct {
	Path     string `json:"path"`
	Cwd      string `json:"cwd,omitempty"`
	Lines    int    `json:"lines,omitempty"`
	MaxBytes int    `json:"max_bytes,omitempty"`
}

// tailBytes returns the last maxBytes of f using seek-from-end chunk reads,
// expanded to start at a line boundary when possible.
func tailBytes(f *os.File, size int64, maxBytes int) ([]byte, error) {
	if size <= int64(maxBytes) {
		return io.ReadAll(io.NewSectionReader(f, 0, size))
	}
	start := size - int64(maxBytes)
	buf := make([]byte, maxBytes)
	if _, err := f.ReadAt(buf, start); err != nil && err != io.EOF {
		return nil, err
	}
	if i := bytes.IndexByte(buf, '\n'); i >= 0 && i+1 < len(buf) {
		buf = buf[i+1:]
	}
	return buf, nil
}

func (r *Runtime) tailFile(in TailFileInput) (protocol.Result, error) {
	lines := in.Lines
	if lines == 0 {
		lines = 100
	}
	if lines < 1 || lines > 10000 {
		return protocol.Result{}, errors.New("lines must be between 1 and 10000")
	}
	maxBytes := in.MaxBytes
	if maxBytes == 0 {
		maxBytes = 65536
	}
	if maxBytes < 256 || maxBytes > 262144 {
		return protocol.Result{}, errors.New("max_bytes must be between 256 and 262144")
	}
	path, err := r.path(in.Path, in.Cwd)
	if err != nil {
		return protocol.Result{}, err
	}
	f, err := openRegular(path, os.O_RDONLY, 0)
	if err != nil {
		return protocol.Result{}, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return protocol.Result{}, err
	}
	// Read enough tail to cover the requested lines; grow once if short.
	readCap := maxBytes
	data, err := tailBytes(f, info.Size(), readCap)
	if err != nil {
		return protocol.Result{}, err
	}
	if bytes.IndexByte(data, 0) >= 0 {
		return protocol.Result{}, fmt.Errorf("%s is binary; tail_file is text only", path)
	}
	all := strings.SplitAfter(string(data), "\n")
	if n := len(all); n > 0 && all[n-1] == "" {
		all = all[:n-1]
	}
	truncated := info.Size() > int64(len(data))
	if len(all) > lines {
		all = all[len(all)-lines:]
		truncated = true
	}
	return protocol.JSONResult(map[string]any{
		"path": path, "size_bytes": info.Size(),
		"lines": all, "lines_returned": len(all), "truncated": truncated,
	}), nil
}

// --- git ---

type GitStatusInput struct {
	Path string `json:"path,omitempty"`
	Cwd  string `json:"cwd,omitempty"`
}

type GitDiffInput struct {
	Path     string `json:"path,omitempty"`
	Cwd      string `json:"cwd,omitempty"`
	Ref      string `json:"ref,omitempty"`
	Staged   bool   `json:"staged,omitempty"`
	File     string `json:"file,omitempty"`
	MaxBytes int    `json:"max_bytes,omitempty"`
}

func (r *Runtime) repoDir(path, cwd string) (string, error) {
	if path == "" {
		path = "."
	}
	dir, err := r.path(path, cwd)
	if err != nil {
		return "", err
	}
	info, err := os.Stat(dir)
	if err != nil {
		return "", err
	}
	if !info.IsDir() {
		return "", fmt.Errorf("%s is not a directory", dir)
	}
	return dir, nil
}

// Git hardening (S0) lives in internal/repofiles, shared with the
// code index snapshot: see repofiles.GitEnv/GitBase for the full
// rationale and the known clean/smudge filter residual. These aliases
// keep the git tools below unchanged.
func gitEnv() []string { return repofiles.GitEnv() }

var gitBase = repofiles.GitBase

func runGit(ctx context.Context, dir string, args ...string) (string, string, error) {
	full := append([]string{"-C", dir}, gitBase...)
	full = append(full, args...)
	return runObserve(ctx, gitEnv(), "git", full...)
}

// runGitCap is runGit with an explicit stdout cap; truncated reports
// whether git output hit it, so callers never claim completeness.
func runGitCap(ctx context.Context, dir string, maxOutput int, args ...string) (string, string, bool, error) {
	full := append([]string{"-C", dir}, gitBase...)
	full = append(full, args...)
	return runObserveCap(ctx, gitEnv(), observeTimeout, maxOutput, "git", full...)
}

// parsePorcelainV2 parses `git status --porcelain=v2 --branch` output.
func parsePorcelainV2(data string) map[string]any {
	out := map[string]any{}
	var staged, unstaged, untracked, conflicted int
	files := []map[string]any{}
	addFile := func(status, path string) {
		if len(files) < 100 {
			files = append(files, map[string]any{"status": status, "path": truncate(path, 300)})
		}
	}
	for _, line := range strings.Split(data, "\n") {
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "# ") {
			f := strings.Fields(line)
			if len(f) >= 3 {
				switch f[1] {
				case "branch.head":
					out["branch"] = f[2]
				case "branch.upstream":
					out["upstream"] = f[2]
				case "branch.ab":
					if len(f) >= 4 {
						out["ahead"] = strings.TrimPrefix(f[2], "+")
						out["behind"] = strings.TrimPrefix(f[3], "-")
					}
				}
			}
			continue
		}
		switch line[0] {
		case '?':
			untracked++
			addFile("??", strings.TrimSpace(line[1:]))
		case '!':
			// ignored; not counted
		case 'u':
			conflicted++
			f := strings.Fields(line)
			addFile("conflict", f[len(f)-1])
		case '1', '2':
			f := strings.Fields(line)
			if len(f) < 2 || len(f[1]) < 2 {
				continue
			}
			xy := f[1]
			path := f[len(f)-1]
			if line[0] == '2' {
				// rename: last field is "new\told" in non-z mode with tab sep in field 9+
				if tab := strings.Index(line, "\t"); tab >= 0 {
					path = line[strings.LastIndex(line[:tab], " ")+1 : tab]
				}
			}
			if xy[0] != '.' {
				staged++
			}
			if xy[1] != '.' {
				unstaged++
			}
			addFile(xy, path)
		}
	}
	out["staged"] = staged
	out["unstaged"] = unstaged
	out["untracked"] = untracked
	out["conflicted"] = conflicted
	out["files"] = files
	out["files_truncated"] = staged+unstaged+untracked+conflicted > len(files)
	return out
}

func (r *Runtime) gitStatus(ctx context.Context, in GitStatusInput) (protocol.Result, error) {
	dir, err := r.repoDir(in.Path, in.Cwd)
	if err != nil {
		return protocol.Result{}, err
	}
	stdout, stderr, err := runGit(ctx, dir, "status", "--porcelain=v2", "--branch")
	if err != nil {
		return protocol.JSONResult(map[string]any{
			"available": false, "path": dir,
			"error": truncate(firstNonEmpty(stderr, err.Error()), 500),
		}), nil
	}
	out := parsePorcelainV2(stdout)
	out["available"] = true
	out["path"] = dir
	return protocol.JSONResult(out), nil
}

func validateGitFile(file string) error {
	if file == "" {
		return nil
	}
	if len(file) > 1024 || strings.HasPrefix(file, "-") || strings.HasPrefix(file, "/") ||
		strings.HasPrefix(file, ":") || strings.Contains(file, "\x00") {
		return fmt.Errorf("invalid file filter %q", file)
	}
	for _, part := range strings.Split(filepath.ToSlash(file), "/") {
		if part == ".." {
			return fmt.Errorf("file filter must stay inside the repo: %q", file)
		}
	}
	return nil
}

// parseGitDiffRef validates a git_diff ref: a single REF, or a range
// A..B / A...B. Splitting happens before validateGitRef, which
// rejects ".." and ":" in any single side, so ":/text", "HEAD:path"
// and nested ranges ("a..b..c") are refused. Both sides of a range
// are required: "A.." (git's A..HEAD shorthand) is refused rather
// than guessed. Pathspec-looking sides (".", "./x", "/x", a leading
// or trailing dot, "//", "/.") are refused; reflog and ancestry
// syntax (HEAD@{1}, HEAD~2, HEAD^) passes through to git, which
// reports an unresolvable ref as available=false like any other git
// failure (the pre-F2 conflation, kept deliberately). Every error
// starts with "invalid git ref " for the audit error class.
func parseGitDiffRef(ref string) (isRange bool, err error) {
	if ref == "" {
		return false, nil
	}
	sides := []string{ref}
	if strings.Contains(ref, "...") {
		sides, isRange = strings.Split(ref, "..."), true
	} else if strings.Contains(ref, "..") {
		sides, isRange = strings.Split(ref, ".."), true
	}
	if len(sides) > 2 {
		return false, fmt.Errorf("invalid git ref %q", ref)
	}
	for _, side := range sides {
		if validateGitRef(side) != nil ||
			strings.HasPrefix(side, ".") || strings.HasPrefix(side, "/") ||
			strings.HasSuffix(side, ".") || strings.HasSuffix(side, "/") ||
			strings.Contains(side, "//") || strings.Contains(side, "/.") {
			return false, fmt.Errorf("invalid git ref %q", ref)
		}
	}
	return isRange, nil
}

// gitDiffArgs pins the argv shape: the ref (if any) sits before a
// "--" that is always present, so a ref can never be read as a path
// and the optional file filter is always a pathspec.
func gitDiffArgs(staged bool, ref, file string, stat bool) []string {
	args := []string{"diff", "--no-color", "--no-ext-diff", "--no-textconv"}
	if staged {
		args = append(args, "--cached")
	}
	if stat {
		args = append(args, "--stat")
	}
	if ref != "" {
		args = append(args, ref)
	}
	args = append(args, "--")
	if file != "" {
		args = append(args, file)
	}
	return args
}

func (r *Runtime) gitDiff(ctx context.Context, in GitDiffInput) (protocol.Result, error) {
	if err := validateGitFile(in.File); err != nil {
		return protocol.Result{}, err
	}
	// Semantics (F2/M4): no ref diffs the worktree (or, staged, the
	// index against HEAD). A single ref diffs that ref against the
	// worktree, or against the index when staged (--cached REF is
	// legitimate and allowed). A range diffs the two endpoints
	// (A...B from their merge base) and cannot combine with staged,
	// because there is no index side left to compare.
	isRange, err := parseGitDiffRef(in.Ref)
	if err != nil {
		return protocol.Result{}, err
	}
	if in.Staged && isRange {
		return protocol.Result{}, fmt.Errorf(
			"invalid git ref %q: staged cannot be combined with a range; use staged with a single ref, or drop staged for a range",
			in.Ref)
	}
	maxBytes := in.MaxBytes
	if maxBytes == 0 {
		maxBytes = 32768
	}
	if maxBytes < 1024 || maxBytes > 262144 {
		return protocol.Result{}, errors.New("max_bytes must be between 1024 and 262144")
	}
	dir, err := r.repoDir(in.Path, in.Cwd)
	if err != nil {
		return protocol.Result{}, err
	}
	unavailable := func(stderr string, err error) (protocol.Result, error) {
		return protocol.JSONResult(map[string]any{
			"available": false, "path": dir, "ref": in.Ref, "staged": in.Staged,
			"error": truncate(firstNonEmpty(stderr, err.Error()), 500),
		}), nil
	}
	stat, stderr, err := runGit(ctx, dir, gitDiffArgs(in.Staged, in.Ref, in.File, true)...)
	if err != nil {
		return unavailable(stderr, err)
	}
	diff, stderr, capped, err := runGitCap(ctx, dir, maxBytes+65536,
		gitDiffArgs(in.Staged, in.Ref, in.File, false)...)
	if err != nil {
		return unavailable(stderr, err)
	}
	truncated := capped
	if len(diff) > maxBytes {
		diff = diff[:maxBytes]
		if i := strings.LastIndex(diff, "\n"); i > 0 {
			diff = diff[:i+1]
		}
		truncated = true
	}
	return protocol.JSONResult(map[string]any{
		"available": true, "path": dir, "ref": in.Ref, "staged": in.Staged,
		"stat": truncate(strings.TrimSpace(stat), 4096),
		"diff": diff, "diff_truncated": truncated,
	}), nil
}

// --- gpu_status ---

func nvidiaSMIPath() string {
	candidates := []string{"nvidia-smi"}
	if runtime.GOOS == "windows" {
		candidates = []string{
			`C:\Windows\System32\nvidia-smi.exe`,
			"nvidia-smi.exe", "nvidia-smi",
		}
	} else {
		// WSL exposes the Windows driver tools here.
		candidates = append(candidates, "/usr/lib/wsl/lib/nvidia-smi")
	}
	for _, c := range candidates {
		if strings.Contains(c, "/") || strings.Contains(c, `\`) {
			if _, err := os.Stat(c); err == nil {
				return c
			}
			continue
		}
		if p, err := exec.LookPath(c); err == nil {
			return p
		}
	}
	return ""
}

// parseSMICSV parses nvidia-smi --format=csv,noheader,nounits rows.
func parseSMICSV(data string, fields []string) []map[string]any {
	out := []map[string]any{}
	for _, line := range strings.Split(data, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.Split(line, ",")
		row := map[string]any{}
		for i, f := range fields {
			if i >= len(parts) {
				break
			}
			v := strings.TrimSpace(parts[i])
			if n, err := strconv.ParseFloat(v, 64); err == nil {
				row[f] = n
			} else {
				row[f] = truncate(v, 200)
			}
		}
		out = append(out, row)
		if len(out) >= 16 {
			break
		}
	}
	return out
}

func (r *Runtime) gpuStatus(ctx context.Context) protocol.Result {
	smi := nvidiaSMIPath()
	if smi == "" {
		return protocol.JSONResult(map[string]any{
			"available": false, "error": "nvidia-smi not found (no NVIDIA GPU/driver on this host)",
		})
	}
	stdout, stderr, err := runObserve(ctx, os.Environ(), smi,
		"--query-gpu=name,memory.total,memory.used,memory.free,utilization.gpu,temperature.gpu,driver_version",
		"--format=csv,noheader,nounits")
	if err != nil {
		return protocol.JSONResult(map[string]any{
			"available": false,
			"error":     truncate(firstNonEmpty(stderr, err.Error()), 500),
		})
	}
	gpus := parseSMICSV(stdout, []string{
		"name", "vram_total_mib", "vram_used_mib", "vram_free_mib",
		"utilization_percent", "temperature_c", "driver_version",
	})
	out := map[string]any{"available": true, "gpus": gpus}
	if pout, _, perr := runObserve(ctx, os.Environ(), smi,
		"--query-compute-apps=pid,process_name,used_memory",
		"--format=csv,noheader,nounits"); perr == nil {
		out["processes"] = parseSMICSV(pout, []string{"pid", "process_name", "vram_used_mib"})
	}
	return protocol.JSONResult(out)
}

// --- http_probe (loopback only) ---

type HTTPProbeInput struct {
	Port      int    `json:"port"`
	Path      string `json:"path,omitempty"`
	TimeoutMS int    `json:"timeout_ms,omitempty"`
}

func (r *Runtime) httpProbe(ctx context.Context, in HTTPProbeInput) (protocol.Result, error) {
	if in.Port < 1 || in.Port > 65535 {
		return protocol.Result{}, errors.New("port must be between 1 and 65535")
	}
	path := in.Path
	if path == "" {
		path = "/"
	}
	if !strings.HasPrefix(path, "/") || strings.Contains(path, "://") || len(path) > 2048 {
		return protocol.Result{}, errors.New("path must be an absolute path like /health, no host or scheme")
	}
	timeout := in.TimeoutMS
	if timeout == 0 {
		timeout = 5000
	}
	if timeout < 100 || timeout > 30000 {
		return protocol.Result{}, errors.New("timeout_ms must be between 100 and 30000")
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(timeout)*time.Millisecond)
	defer cancel()
	url := fmt.Sprintf("http://127.0.0.1:%d%s", in.Port, path)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return protocol.Result{}, err
	}
	client := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return protocol.JSONResult(map[string]any{
			"available": false, "url": url,
			"error": truncate(err.Error(), 500),
		}), nil
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 16385))
	truncated := len(body) > 16384
	if truncated {
		body = body[:16384]
	}
	headers := map[string]string{}
	for _, h := range []string{"Content-Type", "Content-Length", "Server", "Location"} {
		if v := resp.Header.Get(h); v != "" {
			headers[h] = truncate(v, 300)
		}
	}
	out := map[string]any{
		"available": true, "url": url, "status": resp.StatusCode,
		"headers": headers, "body_truncated": truncated,
		"elapsed_ms": time.Since(start).Milliseconds(),
	}
	if bytes.IndexByte(body, 0) >= 0 {
		out["body"] = fmt.Sprintf("[binary body, %d bytes]", len(body))
	} else {
		out["body"] = string(body)
	}
	return protocol.JSONResult(out), nil
}
