package codeidx

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// TestAcceptanceQueries runs the 12 query-to-file pairs committed in
// testdata/acceptance.json before any tuning (PLAN2-OPUS 5.3): at
// least 10 expected files must appear in the top 5 distinct files.
// The fixture and this test file are excluded from the index because
// both contain the answers; everything else in the repository,
// including the index implementation itself, is fair game.
func TestAcceptanceQueries(t *testing.T) {
	if testing.Short() {
		t.Skip("acceptance indexes the whole repository")
	}
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	repoRoot := filepath.Dir(filepath.Dir(filepath.Dir(thisFile)))
	data, err := os.ReadFile(filepath.Join(repoRoot,
		"internal", "codeidx", "testdata", "acceptance.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Pairs []struct {
			Query string `json:"query"`
			File  string `json:"file"`
		} `json:"pairs"`
	}
	if err := json.Unmarshal(data, &fixture); err != nil {
		t.Fatal(err)
	}
	if len(fixture.Pairs) != 12 {
		t.Fatalf("acceptance pairs = %d, want 12", len(fixture.Pairs))
	}
	m := NewManager(Options{})
	defer m.Close()
	m.skipRel = func(rel string) bool {
		return rel == "internal/codeidx/testdata/acceptance.json" ||
			rel == "internal/codeidx/acceptance_test.go"
	}
	passed := 0
	for _, pair := range fixture.Pairs {
		res, err := m.Search(context.Background(), repoRoot,
			Query{Text: pair.Query, MaxResults: 50})
		if err != nil {
			t.Fatalf("Search(%q): %v", pair.Query, err)
		}
		top := []string{}
		seen := map[string]bool{}
		for _, h := range res.Results {
			if !seen[h.Path] {
				seen[h.Path] = true
				top = append(top, h.Path)
			}
			if len(top) == 5 {
				break
			}
		}
		rank := 0
		for i, p := range top {
			if p == pair.File {
				rank = i + 1
			}
		}
		if rank > 0 {
			passed++
			t.Logf("PASS rank %d  %q -> %s", rank, pair.Query, pair.File)
		} else {
			t.Logf("MISS       %q -> want %s, top5 %v", pair.Query, pair.File, top)
		}
	}
	t.Logf("acceptance: %d/12 in top 5", passed)
	if passed < 10 {
		t.Fatalf("acceptance %d/12 in top 5, want at least 10", passed)
	}
}

// TestAcceptanceExternalRepo measures cold build and warm query on a
// real repository named by CODEIDX_BENCH_REPO (the dikciz-launcher
// acceptance: cold under 2s, warm under 50ms including the snapshot).
// Skipped unless the variable is set; it only reads the repository.
func TestAcceptanceExternalRepo(t *testing.T) {
	root := os.Getenv("CODEIDX_BENCH_REPO")
	if root == "" {
		t.Skip("CODEIDX_BENCH_REPO not set")
	}
	m := NewManager(Options{})
	defer m.Close()
	start := time.Now()
	res, err := m.Search(context.Background(), root,
		Query{Text: "launcher search frecency ranking"})
	cold := time.Since(start)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("cold: %v (index_ms %d) files_indexed=%d skipped=%d truncated=%v hits=%d",
		cold, res.IndexMS, res.FilesIndexed, res.FilesSkipped, res.Truncated, len(res.Results))
	for _, h := range res.Results {
		t.Logf("  %s:%d-%d %s score=%.3f", h.Path, h.StartLine, h.EndLine, h.Symbol, h.Score)
	}
	if cold > 2*time.Second {
		t.Errorf("cold build %v exceeds 2s", cold)
	}
	// Warm: best of 5, snapshot included every time.
	best := time.Hour
	for i := 0; i < 5; i++ {
		start = time.Now()
		if _, err := m.Search(context.Background(), root,
			Query{Text: "launcher search frecency ranking"}); err != nil {
			t.Fatal(err)
		}
		if d := time.Since(start); d < best {
			best = d
		}
	}
	t.Logf("warm best of 5: %v", best)
	if best > 50*time.Millisecond {
		t.Errorf("warm query %v exceeds 50ms", best)
	}
}

// benchRepo builds a synthetic repository of Go files for the
// benchmarks: 200 files, each with several declarations.
func benchRepo(b *testing.B) string {
	b.Helper()
	files := map[string]string{}
	for i := 0; i < 200; i++ {
		var sb strings.Builder
		fmt.Fprintf(&sb, "package pkg%d\n\n", i%10)
		for j := 0; j < 8; j++ {
			fmt.Fprintf(&sb, "// Handler%d_%d processes widget requests and updates the session cache.\n", i, j)
			fmt.Fprintf(&sb, "func Handler%d_%d() {\n", i, j)
			for k := 0; k < 12; k++ {
				fmt.Fprintf(&sb, "\tvalue%d := computeWidget(%d, %d) // session cache lookup\n", k, i, k)
			}
			sb.WriteString("}\n\n")
		}
		files[fmt.Sprintf("pkg%d/file%03d.go", i%10, i)] = sb.String()
	}
	root := b.TempDir()
	if err := os.MkdirAll(root, 0o755); err != nil {
		b.Fatal(err)
	}
	// Reuse the test helper's git setup through a fake T is awkward;
	// do it inline.
	writeBenchFiles(b, root, files)
	return root
}

func writeBenchFiles(b *testing.B, root string, files map[string]string) {
	b.Helper()
	cmd := exec.Command("git", "-C", root, "init", "-q")
	if out, err := cmd.CombinedOutput(); err != nil {
		b.Fatalf("git init: %v\n%s", err, out)
	}
	for rel, content := range files {
		full := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			b.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkColdBuild(b *testing.B) {
	root := benchRepo(b)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		m := NewManager(Options{})
		if _, err := m.Search(context.Background(), root,
			Query{Text: "widget session cache"}); err != nil {
			b.Fatal(err)
		}
		m.Close()
	}
}

func BenchmarkQuery(b *testing.B) {
	root := benchRepo(b)
	m := NewManager(Options{})
	defer m.Close()
	if _, err := m.Search(context.Background(), root,
		Query{Text: "widget session cache"}); err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := m.Search(context.Background(), root,
			Query{Text: "widget session cache handler"}); err != nil {
			b.Fatal(err)
		}
	}
}
