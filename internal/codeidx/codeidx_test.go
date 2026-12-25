package codeidx

import (
	"context"
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

func makeRepo(t *testing.T, files map[string]string) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	root := t.TempDir()
	cmd := exec.Command("git", "-C", root, "init", "-q")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git init: %v\n%s", err, out)
	}
	for rel, content := range files {
		writeFile(t, root, rel, content)
	}
	return root
}

func writeFile(t *testing.T, root, rel, content string) {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func search(t *testing.T, m *Manager, root, query string) *Result {
	t.Helper()
	res, err := m.Search(context.Background(), root, Query{Text: query, MaxResults: 50})
	if err != nil {
		t.Fatalf("Search(%q): %v", query, err)
	}
	return res
}

func hitPaths(res *Result) []string {
	out := []string{}
	for _, h := range res.Results {
		out = append(out, h.Path)
	}
	return out
}

func TestTokenizer(t *testing.T) {
	cases := []struct {
		in   string
		want []string
	}{
		{"rollbackConflict", []string{"rollbackconflict", "rollback", "conflict"}},
		{"rollback_conflict", []string{"rollback_conflict", "rollback", "conflict"}},
		{"HTTPServer", []string{"httpserver", "http", "server"}},
		{"sha256sum", []string{"sha256sum", "sha", "256", "sum"}},
		{"parseJSON2XML", []string{"parsejson2xml", "parse", "json", "2", "xml"}},
		{"hello world", []string{"hello", "world"}},
		{"a.b/c-d", []string{"a", "b", "c", "d"}},
		{"__init__", []string{"__init__", "init"}},
		{"___", nil},
		{"", nil},
		{"ÜserName", []string{"üsername", "üser", "name"}},
	}
	for _, tc := range cases {
		if got := tokenize(tc.in); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("tokenize(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
	// Multiplicity is preserved for term frequency.
	if got := tokenize("cat cat dog"); len(got) != 3 {
		t.Errorf("tokenize multiplicity = %q", got)
	}
	// Query terms deduplicate.
	if got := queryTerms("cat cat dog cat"); !reflect.DeepEqual(got, []string{"cat", "dog"}) {
		t.Errorf("queryTerms = %q", got)
	}
}

func TestCJKBigrams(t *testing.T) {
	if got, want := tokenize("代码搜索"), []string{"代码", "码搜", "搜索"}; !reflect.DeepEqual(got, want) {
		t.Errorf("Han bigrams = %q, want %q", got, want)
	}
	if got, want := tokenize("検索エンジン"), []string{"検索", "索エ", "エン", "ンジ", "ジン"}; !reflect.DeepEqual(got, want) {
		t.Errorf("Japanese bigrams = %q, want %q", got, want)
	}
	if got, want := tokenize("검색"), []string{"검색"}; !reflect.DeepEqual(got, want) {
		t.Errorf("Hangul = %q, want %q", got, want)
	}
	if got, want := tokenize("猫"), []string{"猫"}; !reflect.DeepEqual(got, want) {
		t.Errorf("single Han = %q, want %q", got, want)
	}
	// Mixed: identifier and CJK runs split.
	got := tokenize("search代码")
	if !reflect.DeepEqual(got, []string{"search", "代码"}) {
		t.Errorf("mixed = %q", got)
	}

	// End to end: a Chinese query finds the Chinese comment.
	root := makeRepo(t, map[string]string{
		"a.go": "package a\n\n// 代码搜索引擎的入口\nfunc Start() {}\n",
		"b.go": "package b\n\n// unrelated english comment\nfunc Stop() {}\n",
	})
	m := NewManager(Options{})
	defer m.Close()
	res := search(t, m, root, "搜索引擎")
	if len(res.Results) == 0 || res.Results[0].Path != "a.go" {
		t.Fatalf("CJK search = %+v", res.Results)
	}
}

func TestGoChunksFollowDeclarations(t *testing.T) {
	src := strings.Join([]string{
		"// Package demo does things.", // 1
		"package demo",                 // 2
		"",                             // 3
		"import \"fmt\"",               // 4
		"",                             // 5
		"// Alpha does alpha things.",  // 6
		"func Alpha() {",               // 7
		"\tfmt.Println(\"alpha\")",     // 8
		"}",                            // 9
		"",                             // 10
		"type Beta struct {",           // 11
		"\tField int",                  // 12
		"}",                            // 13
		"",                             // 14
		"func (b *Beta) Gamma() int {", // 15
		"\treturn b.Field",             // 16
		"}",                            // 17
	}, "\n") + "\n"
	chunks := chunkFile("demo.go", splitLines(src))
	want := []rawChunk{
		{start: 1, end: 2, symbol: ""},
		{start: 4, end: 4, symbol: ""},
		{start: 6, end: 9, symbol: "Alpha"},
		{start: 11, end: 13, symbol: "Beta"},
		{start: 15, end: 17, symbol: "Beta.Gamma"},
	}
	if !reflect.DeepEqual(chunks, want) {
		t.Fatalf("chunks = %+v\nwant %+v", chunks, want)
	}

	// A long declaration subdivides into windows keeping its symbol.
	var b strings.Builder
	b.WriteString("package demo\n\nfunc Long() {\n")
	for i := 0; i < 200; i++ {
		fmt.Fprintf(&b, "\tprintln(%d)\n", i)
	}
	b.WriteString("}\n")
	chunks = chunkFile("long.go", splitLines(b.String()))
	longChunks := 0
	for _, c := range chunks {
		if c.symbol == "Long" {
			longChunks++
			if c.end-c.start+1 > windowLines {
				t.Errorf("subdivided chunk too long: %+v", c)
			}
		}
	}
	if longChunks < 4 {
		t.Fatalf("long decl produced %d chunks, want windows", longChunks)
	}

	// Unparseable Go falls back to windows, still labelled.
	broken := "package demo\n\nfunc Broken( {\n" + strings.Repeat("\tx := 1\n", 50)
	chunks = chunkFile("broken.go", splitLines(broken))
	if len(chunks) == 0 || chunks[0].symbol != "Broken" {
		t.Fatalf("broken Go chunks = %+v", chunks)
	}
}

func TestWindowChunksAndSymbols(t *testing.T) {
	var b strings.Builder
	b.WriteString("class Widget:\n")
	for i := 0; i < 100; i++ {
		fmt.Fprintf(&b, "    value_%d = %d\n", i, i)
	}
	b.WriteString("def helper():\n    return 1\n")
	lines := splitLines(b.String())
	chunks := chunkFile("widget.py", lines)
	if len(chunks) < 3 {
		t.Fatalf("chunks = %+v", chunks)
	}
	if chunks[0].start != 1 || chunks[0].end != windowLines {
		t.Errorf("first window = %+v", chunks[0])
	}
	if chunks[1].start != windowLines-windowOverlap+1 {
		t.Errorf("overlap wrong: %+v", chunks[1])
	}
	if chunks[0].symbol != "Widget" {
		t.Errorf("first symbol = %q", chunks[0].symbol)
	}
	last := chunks[len(chunks)-1]
	if last.end != len(lines) {
		t.Errorf("last window ends %d, want %d", last.end, len(lines))
	}

	// Definition regexes label the languages the spec names.
	samples := map[string]string{
		"x.ts":  "export function fetchUser(id: string) { return id; }",
		"x.kt":  "suspend fun loadProfile(): Profile { TODO() }",
		"x.rs":  "pub async fn connect_socket() {}",
		"x.sh":  "deploy_app() {\n  echo hi\n}",
		"x.py":  "async def fetch_rows():\n    pass",
		"x.jsx": "const renderRow = (row) => row.id;",
	}
	for rel, src := range samples {
		defs := findDefinitions(rel, splitLines(src))
		if len(defs) != 1 {
			t.Errorf("%s: defs = %+v", rel, defs)
		}
	}
}

func TestSearchRankingBasics(t *testing.T) {
	root := makeRepo(t, map[string]string{
		"internal/auth/session.go":      "package auth\n\n// RefreshSession rotates the session token.\nfunc RefreshSession() {}\n",
		"internal/auth/session_test.go": "package auth\n\nfunc TestRefreshSession() { RefreshSession() }\n",
		"docs/notes.md":                 "# Notes\n\nThe session refresh happens hourly.\n",
		"main.go":                       "package main\n\nfunc main() {}\n",
	})
	m := NewManager(Options{})
	defer m.Close()
	res := search(t, m, root, "refresh session token")
	if len(res.Results) == 0 || res.Results[0].Path != "internal/auth/session.go" {
		t.Fatalf("top hit = %+v", res.Results)
	}
	if res.Results[0].Symbol != "RefreshSession" {
		t.Errorf("symbol = %q", res.Results[0].Symbol)
	}
	if !strings.Contains(res.Results[0].Snippet, "RefreshSession") {
		t.Errorf("snippet = %q", res.Results[0].Snippet)
	}
	if res.FilesIndexed != 4 {
		t.Errorf("files_indexed = %d", res.FilesIndexed)
	}
	// Implementation outranks its test for the same terms.
	paths := hitPaths(res)
	impl, test := -1, -1
	for i, p := range paths {
		if p == "internal/auth/session.go" {
			impl = i
		}
		if p == "internal/auth/session_test.go" {
			test = i
		}
	}
	if test >= 0 && impl > test {
		t.Errorf("test file outranked implementation: %v", paths)
	}

	// Glob and prefix restrict.
	res, err := m.Search(context.Background(), root, Query{Text: "session", Glob: "*.md"})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Results) != 1 || res.Results[0].Path != "docs/notes.md" {
		t.Fatalf("glob search = %+v", res.Results)
	}
	res, err = m.Search(context.Background(), root, Query{Text: "session", Prefix: "internal/auth"})
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range res.Results {
		if !strings.HasPrefix(h.Path, "internal/auth/") {
			t.Errorf("prefix leak: %s", h.Path)
		}
	}
	if _, err := m.Search(context.Background(), root, Query{Text: "!!!"}); err == nil {
		t.Error("query with no usable tokens succeeded")
	}
	if _, err := m.Search(context.Background(), root, Query{Text: "session", Glob: "[bad"}); err == nil {
		t.Error("invalid glob succeeded")
	}
	res = search(t, m, root, "zzzznotpresent")
	if len(res.Results) != 0 || res.Hint == "" {
		t.Errorf("no-hit result = %+v", res)
	}
}

func TestSecretBinaryAndLargeSkipped(t *testing.T) {
	root := makeRepo(t, map[string]string{
		"ok.go":               "package ok\n\n// searchable unicorn\nfunc Ok() {}\n",
		".env":                "UNICORN_SECRET=1\n",
		".env.local":          "UNICORN_SECRET=2\n",
		"cert.pem":            "unicorn pem\n",
		"tls.key":             "unicorn key\n",
		"bundle.p12":          "unicorn p12\n",
		"id_rsa":              "unicorn rsa\n",
		"id_ed25519.pub":      "unicorn ed\n",
		"aws_credentials.txt": "unicorn creds\n",
		"mysecret.txt":        "unicorn secret\n",
		"blob.bin":            "unicorn\x00binary\n",
		"big.txt":             strings.Repeat("unicorn ", 200000), // > 1 MiB
		"latin.txt":           "caf\xe9 unicorn\n",                // invalid UTF-8, not binary
	})
	m := NewManager(Options{})
	defer m.Close()
	res := search(t, m, root, "unicorn")
	for _, h := range res.Results {
		if h.Path != "ok.go" && h.Path != "latin.txt" {
			t.Errorf("skipped file returned: %s", h.Path)
		}
		if strings.Contains(h.Snippet, "UNICORN_SECRET") {
			t.Errorf("secret content in snippet: %q", h.Snippet)
		}
	}
	if res.FilesIndexed != 2 {
		t.Errorf("files_indexed = %d, want 2 (ok.go, latin.txt)", res.FilesIndexed)
	}
	if res.FilesSkipped != 11 {
		t.Errorf("files_skipped = %d, want 11", res.FilesSkipped)
	}
	// Warm query: same counts, rejected files not re-read into hits.
	res = search(t, m, root, "unicorn")
	if res.FilesSkipped != 11 || res.FilesIndexed != 2 {
		t.Errorf("warm counts = %d/%d", res.FilesIndexed, res.FilesSkipped)
	}
}

// TestIncrementalEqualsRebuild is the property test: after random
// edits, the incremental index returns exactly what a fresh manager
// returns, scores included.
func TestIncrementalEqualsRebuild(t *testing.T) {
	vocab := []string{"alpha", "bravo", "charlie", "delta", "echo",
		"foxtrot", "golf", "hotel", "india", "juliet", "kilo", "lima"}
	rng := rand.New(rand.NewSource(42))
	content := func() string {
		var b strings.Builder
		lines := 5 + rng.Intn(60)
		for i := 0; i < lines; i++ {
			words := 1 + rng.Intn(6)
			for w := 0; w < words; w++ {
				b.WriteString(vocab[rng.Intn(len(vocab))])
				b.WriteByte(' ')
			}
			b.WriteByte('\n')
		}
		return b.String()
	}
	files := map[string]string{}
	for i := 0; i < 30; i++ {
		files[fmt.Sprintf("dir%d/file%02d.txt", i%3, i)] = content()
	}
	root := makeRepo(t, files)
	queries := []string{"alpha bravo", "charlie delta echo", "kilo",
		"foxtrot golf hotel india", "lima alpha"}

	inc := NewManager(Options{})
	defer inc.Close()
	for round := 0; round < 12; round++ {
		// Random edits: modify, add, delete, rename.
		for e := 0; e < 5; e++ {
			n := rng.Intn(40)
			rel := fmt.Sprintf("dir%d/file%02d.txt", n%3, n)
			switch rng.Intn(4) {
			case 0, 1:
				writeFile(t, root, rel, content())
			case 2:
				_ = os.Remove(filepath.Join(root, filepath.FromSlash(rel)))
			case 3:
				dst := fmt.Sprintf("dir%d/moved%02d.txt", n%3, n)
				_ = os.Rename(filepath.Join(root, filepath.FromSlash(rel)),
					filepath.Join(root, filepath.FromSlash(dst)))
			}
		}
		fresh := NewManager(Options{})
		for _, q := range queries {
			got := search(t, inc, root, q)
			want := search(t, fresh, root, q)
			if got.FilesIndexed != want.FilesIndexed ||
				got.FilesSkipped != want.FilesSkipped {
				t.Fatalf("round %d %q: counts inc %d/%d fresh %d/%d",
					round, q, got.FilesIndexed, got.FilesSkipped,
					want.FilesIndexed, want.FilesSkipped)
			}
			if len(got.Results) != len(want.Results) {
				t.Fatalf("round %d %q: %d hits inc, %d fresh",
					round, q, len(got.Results), len(want.Results))
			}
			for i := range got.Results {
				g, w := got.Results[i], want.Results[i]
				if g.Path != w.Path || g.StartLine != w.StartLine ||
					g.EndLine != w.EndLine || g.Symbol != w.Symbol ||
					g.Snippet != w.Snippet {
					t.Fatalf("round %d %q hit %d:\n inc %+v\nfresh %+v", round, q, i, g, w)
				}
				if diff := g.Score - w.Score; diff > 1e-9 || diff < -1e-9 {
					t.Fatalf("round %d %q hit %d score inc %v fresh %v",
						round, q, i, g.Score, w.Score)
				}
			}
		}
		fresh.Close()
	}
}

func TestConcurrentQueriesOneBuild(t *testing.T) {
	files := map[string]string{}
	for i := 0; i < 50; i++ {
		files[fmt.Sprintf("f%02d.go", i)] = fmt.Sprintf(
			"package f\n\n// shared unicorn handler %d\nfunc Handler%d() {}\n", i, i)
	}
	root := makeRepo(t, files)
	m := NewManager(Options{})
	defer m.Close()
	var mu sync.Mutex
	builds := 0
	m.onBuild = func(string) {
		mu.Lock()
		builds++
		mu.Unlock()
		time.Sleep(20 * time.Millisecond) // widen the race window
	}
	var wg sync.WaitGroup
	results := make([]*Result, 8)
	errs := make([]error, 8)
	for i := range results {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			results[i], errs[i] = m.Search(context.Background(), root,
				Query{Text: "unicorn handler"})
		}(i)
	}
	wg.Wait()
	for i := range results {
		if errs[i] != nil {
			t.Fatalf("concurrent search %d: %v", i, errs[i])
		}
		if len(results[i].Results) == 0 {
			t.Fatalf("concurrent search %d: no hits", i)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if builds != 1 {
		t.Fatalf("builds = %d, want exactly 1 shared build", builds)
	}
	// A second wave is warm: still no rebuild.
	search(t, m, root, "unicorn handler")
	if builds != 1 {
		t.Fatalf("builds after warm query = %d", builds)
	}
}

func TestEvictionAndCaps(t *testing.T) {
	roots := make([]string, 5)
	for i := range roots {
		roots[i] = makeRepo(t, map[string]string{
			"a.txt": fmt.Sprintf("unicorn repo %d\n", i),
		})
	}
	now := time.Now()
	m := NewManager(Options{
		MaxRepos:    3,
		IdleTimeout: time.Minute,
		Now:         func() time.Time { return now },
	})
	defer m.Close()
	for _, root := range roots {
		search(t, m, root, "unicorn")
		now = now.Add(time.Second)
	}
	m.mu.Lock()
	held := len(m.repos)
	_, oldestHeld := m.repos[roots[0]]
	m.mu.Unlock()
	if held != 3 {
		t.Fatalf("held repos = %d, want cap 3", held)
	}
	if oldestHeld {
		t.Fatal("least recently used repo was not evicted")
	}
	// Idle expiry: advance past the timeout; the next search sweeps.
	now = now.Add(2 * time.Minute)
	search(t, m, roots[4], "unicorn")
	m.mu.Lock()
	held = len(m.repos)
	m.mu.Unlock()
	if held != 1 {
		t.Fatalf("held after idle sweep = %d, want 1", held)
	}

	// Byte budget: a tiny total evicts other repos, never the one
	// being queried; a single repo over the total still answers.
	m2 := NewManager(Options{MaxTotalBytes: 1})
	defer m2.Close()
	search(t, m2, roots[0], "unicorn")
	res := search(t, m2, roots[1], "unicorn")
	if len(res.Results) == 0 {
		t.Fatal("single repo over byte budget returned nothing")
	}
	m2.mu.Lock()
	held = len(m2.repos)
	m2.mu.Unlock()
	if held != 1 {
		t.Fatalf("held under byte budget = %d, want 1", held)
	}

	// Hard per-repo cap: an error, not a partial index.
	m3 := NewManager(Options{MaxRepoBytes: 10})
	defer m3.Close()
	if _, err := m3.Search(context.Background(), roots[0],
		Query{Text: "unicorn"}); err == nil {
		t.Fatal("repo over hard cap indexed without error")
	}

	// Build budget: an already-expired context is an error.
	m4 := NewManager(Options{BuildTimeout: time.Nanosecond})
	defer m4.Close()
	if _, err := m4.Search(context.Background(), roots[0],
		Query{Text: "unicorn"}); err == nil {
		t.Fatal("expired build budget succeeded")
	}
}

func TestNoDiskWrites(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	root := makeRepo(t, map[string]string{
		"a.go": "package a\n\n// unicorn\nfunc A() {}\n",
	})
	before := treeList(t, root)
	m := NewManager(Options{})
	defer m.Close()
	search(t, m, root, "unicorn")
	search(t, m, root, "unicorn")
	if entries, err := os.ReadDir(home); err != nil || len(entries) != 0 {
		t.Fatalf("HOME not empty after search: %v %v", entries, err)
	}
	if after := treeList(t, root); !reflect.DeepEqual(before, after) {
		t.Fatalf("repo tree changed:\nbefore %v\nafter %v", before, after)
	}
}

func treeList(t *testing.T, root string) []string {
	t.Helper()
	var out []string
	err := filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		if strings.HasPrefix(rel, ".git"+string(filepath.Separator)) || rel == ".git" {
			if info.IsDir() && rel == ".git" {
				// Still record .git itself but do not descend: git
				// may update its own files on ls-files? It must not
				// with GIT_OPTIONAL_LOCKS=0, but index stat refresh
				// is git's business, not the index's.
				out = append(out, rel)
				return filepath.SkipDir
			}
			return nil
		}
		out = append(out, rel)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(out)
	return out
}

func TestDeletedAndChangedBetweenQueries(t *testing.T) {
	root := makeRepo(t, map[string]string{
		"a.txt": "unicorn alpha\n",
		"b.txt": "unicorn bravo\n",
	})
	m := NewManager(Options{})
	defer m.Close()
	if res := search(t, m, root, "unicorn"); len(res.Results) != 2 {
		t.Fatalf("hits = %+v", res.Results)
	}
	if err := os.Remove(filepath.Join(root, "a.txt")); err != nil {
		t.Fatal(err)
	}
	writeFile(t, root, "b.txt", "giraffe bravo\n")
	res := search(t, m, root, "unicorn")
	if len(res.Results) != 0 {
		t.Fatalf("stale hits after delete/edit: %+v", res.Results)
	}
	res = search(t, m, root, "giraffe")
	if len(res.Results) != 1 || res.Results[0].Path != "b.txt" {
		t.Fatalf("edited file not re-indexed: %+v", res.Results)
	}
}
