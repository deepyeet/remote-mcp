package host

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func resultMap(t *testing.T, raw json.RawMessage) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestEditBlock(t *testing.T) {
	r, err := New()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	dir := t.TempDir()
	path := filepath.Join(dir, "f.txt")
	if err := os.WriteFile(path, []byte("alpha\nbeta\ngamma\nbeta\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	// Non-unique without expected count: refuse, file unchanged.
	if _, err := r.editBlock(EditBlockInput{Path: path, OldString: "beta", NewString: "BETA"}); err == nil {
		t.Fatal("expected uniqueness error")
	}
	data, _ := os.ReadFile(path)
	if string(data) != "alpha\nbeta\ngamma\nbeta\n" {
		t.Fatalf("file changed on refused edit: %q", data)
	}
	// Unique with context.
	res, err := r.editBlock(EditBlockInput{Path: path, OldString: "alpha\nbeta", NewString: "alpha\nBETA"})
	if err != nil {
		t.Fatal(err)
	}
	m := resultMap(t, res.Data)
	if m["replacements"] != float64(1) {
		t.Fatalf("replacements=%v", m["replacements"])
	}
	diff, _ := m["diff"].(string)
	if !strings.Contains(diff, "-beta") || !strings.Contains(diff, "+BETA") {
		t.Fatalf("diff missing change:\n%s", diff)
	}
	info, _ := os.Stat(path)
	if info.Mode().Perm() != 0o640 {
		t.Fatalf("mode not preserved: %o", info.Mode().Perm())
	}
	// Expected count 2.
	if _, err := r.editBlock(EditBlockInput{Path: path, OldString: "beta", NewString: "b", ExpectedReplacements: 1}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.editBlock(EditBlockInput{Path: path, OldString: "nope", NewString: "x"}); err == nil {
		t.Fatal("expected not-found error")
	}
}

func TestReadMultipleAndTail(t *testing.T) {
	r, err := New()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	dir := t.TempDir()
	a := filepath.Join(dir, "a.txt")
	b := filepath.Join(dir, "b.txt")
	os.WriteFile(a, []byte("1\n2\n3\n4\n5\n"), 0o644)
	os.WriteFile(b, []byte("x\ny\n"), 0o644)
	res, err := r.readMultipleFiles(ReadMultipleInput{Paths: []string{a, b, filepath.Join(dir, "missing")}, MaxLinesPerFile: 2})
	if err != nil {
		t.Fatal(err)
	}
	m := resultMap(t, res.Data)
	files := m["files"].([]any)
	if len(files) != 3 {
		t.Fatalf("files=%d", len(files))
	}
	first := files[0].(map[string]any)
	if first["content"] != "1\n2\n" || first["truncated"] != true {
		t.Fatalf("first=%v", first)
	}
	if _, ok := files[2].(map[string]any)["error"]; !ok {
		t.Fatalf("missing file should error per-file: %v", files[2])
	}
	res, err = r.tailFile(TailFileInput{Path: a, Lines: 2})
	if err != nil {
		t.Fatal(err)
	}
	m = resultMap(t, res.Data)
	lines := m["lines"].([]any)
	if len(lines) != 2 || lines[0] != "4\n" || lines[1] != "5\n" {
		t.Fatalf("tail=%v", lines)
	}
}

func TestParsePorcelainV2(t *testing.T) {
	data := "# branch.oid abc\n# branch.head main\n# branch.upstream origin/main\n# branch.ab +2 -1\n" +
		"1 M. N... 100644 100644 100644 abc abc staged.txt\n" +
		"1 .M N... 100644 100644 100644 abc abc unstaged.txt\n" +
		"? new.txt\n"
	m := parsePorcelainV2(data)
	if m["branch"] != "main" || m["ahead"] != "2" || m["behind"] != "1" {
		t.Fatalf("branch fields: %v", m)
	}
	if m["staged"] != 1 || m["unstaged"] != 1 || m["untracked"] != 1 {
		t.Fatalf("counts: %v", m)
	}
}

func TestValidateGitFile(t *testing.T) {
	for _, bad := range []string{"-rf", "../etc/passwd", "a/../../b"} {
		if err := validateGitFile(bad); err == nil {
			t.Fatalf("expected error for %q", bad)
		}
	}
	if err := validateGitFile("internal/host/extra.go"); err != nil {
		t.Fatal(err)
	}
}

func TestParseSMICSV(t *testing.T) {
	rows := parseSMICSV("NVIDIA GeForce RTX 4070, 12282, 4096, 8186, 35, 61, 551.86\n",
		[]string{"name", "vram_total_mib", "vram_used_mib", "vram_free_mib", "utilization_percent", "temperature_c", "driver_version"})
	if len(rows) != 1 || rows[0]["vram_used_mib"] != float64(4096) || rows[0]["name"] != "NVIDIA GeForce RTX 4070" {
		t.Fatalf("rows=%v", rows)
	}
}

func TestHTTPProbeLoopbackOnly(t *testing.T) {
	r, err := New()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.Write([]byte("healthy"))
	}))
	defer srv.Close()
	port, _ := strconv.Atoi(strings.TrimPrefix(srv.URL, "http://127.0.0.1:"))
	res, err := r.httpProbe(context.Background(), HTTPProbeInput{Port: port, Path: "/health"})
	if err != nil {
		t.Fatal(err)
	}
	m := resultMap(t, res.Data)
	if m["available"] != true || m["status"] != float64(200) || m["body"] != "healthy" {
		t.Fatalf("probe=%v", m)
	}
	if _, err := r.httpProbe(context.Background(), HTTPProbeInput{Port: port, Path: "http://example.com/"}); err == nil {
		t.Fatal("expected path validation error")
	}
	// Closed port: structured unavailable, not an error return.
	res, err = r.httpProbe(context.Background(), HTTPProbeInput{Port: 1, TimeoutMS: 500})
	if err != nil {
		t.Fatal(err)
	}
	if resultMap(t, res.Data)["available"] != false {
		t.Fatal("expected available=false for closed port")
	}
}

func TestBoundedDiffTruncation(t *testing.T) {
	var before, after strings.Builder
	for i := 0; i < 500; i++ {
		before.WriteString("old line\n")
		after.WriteString("new line\n")
	}
	_, truncated := boundedDiff("f", before.String(), after.String())
	if !truncated {
		t.Fatal("expected diff truncation")
	}
}
