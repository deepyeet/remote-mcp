package codeidx

// Regression tests for REVIEW-U5 findings B1-B4, B2' and M1.

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// uniqueTokens emits n distinct all-lowercase-letter tokens, so
// each tokenizes to itself only (no digit/camel parts that would
// match across rounds). Token i=1 is prefix+"aaaab".
func uniqueTokens(prefix string, n int) string {
	var b strings.Builder
	for i := 0; i < n; i++ {
		b.WriteString(prefix)
		for shift := 16; shift >= 0; shift -= 4 {
			b.WriteByte(byte('a' + (i>>shift)%26))
		}
		b.WriteByte(' ')
		if i%10 == 9 {
			b.WriteByte('\n')
		}
	}
	return b.String()
}

func repoEst(t *testing.T, m *Manager, root string) int64 {
	t.Helper()
	m.mu.Lock()
	defer m.mu.Unlock()
	repo := m.repos[root]
	if repo == nil {
		t.Fatalf("repo %s not resident", root)
	}
	return repo.estBytes.Load()
}

// B1: a cap error must not be bypassed by an identical retry, and
// content edited after the failure must be what later queries see
// once the repo is back under the cap.
func TestCapErrorRetryStillErrorsAndRecovers(t *testing.T) {
	root := makeRepo(t, map[string]string{
		"a.txt": "oldtoken " + uniqueTokens("alpha", 2000),
		"b.txt": "bravotoken " + uniqueTokens("bravo", 2000),
	})
	probe := NewManager(Options{})
	search(t, probe, root, "oldtoken")
	est := repoEst(t, probe, root)
	probe.Close()

	m := NewManager(Options{MaxRepoBytes: est * 3 / 4})
	defer m.Close()
	for i := 0; i < 2; i++ {
		if _, err := m.Search(context.Background(), root,
			Query{Text: "oldtoken"}); err == nil {
			t.Fatalf("over-cap search %d succeeded; cap bypassed on retry", i)
		}
	}
	// Edit after the failure and drop back under the cap.
	writeFile(t, root, "a.txt", "newtoken "+uniqueTokens("alpha", 2000))
	if err := os.Remove(filepath.Join(root, "b.txt")); err != nil {
		t.Fatal(err)
	}
	res := search(t, m, root, "newtoken")
	if len(res.Results) != 1 || res.Results[0].Path != "a.txt" {
		t.Fatalf("edited content after cap failure not found: %+v", res.Results)
	}
	if res := search(t, m, root, "oldtoken"); len(res.Results) != 0 {
		t.Fatalf("stale pre-failure content still hits: %+v", res.Results)
	}
}

// B1: a segment left resident by a failed (uncommitted) update is
// reused only at the exact identity it was built from. Simulated by
// clearing the committed snapshot after an edit, which is the state
// a failed first update leaves behind: the next diff reports the
// file as added while a stale segment exists.
func TestFailedUpdateSegmentIdentityNotReused(t *testing.T) {
	root := makeRepo(t, map[string]string{
		"a.txt": "oldtoken alpha\n",
	})
	m := NewManager(Options{})
	defer m.Close()
	search(t, m, root, "oldtoken")
	writeFile(t, root, "a.txt", "newtoken alpha bravo\n")
	m.mu.Lock()
	repo := m.repos[root]
	m.mu.Unlock()
	repo.mu.Lock()
	repo.snapshot = nil // as if the update that built the segment failed
	repo.mu.Unlock()
	res := search(t, m, root, "newtoken")
	if len(res.Results) != 1 {
		t.Fatalf("newtoken after failed update: %+v", res.Results)
	}
	if res := search(t, m, root, "oldtoken"); len(res.Results) != 0 {
		t.Fatalf("stale oldtoken hits after failed update: %+v", res.Results)
	}
	// And it stays correct on later queries (no permanent staleness).
	res = search(t, m, root, "newtoken")
	if len(res.Results) != 1 {
		t.Fatalf("newtoken on third query: %+v", res.Results)
	}
}

// B2: dictionary and estimate return near fresh values under churn,
// and drop to near-empty when the only file is deleted.
func TestDictionaryShrinksOnChurn(t *testing.T) {
	root := makeRepo(t, map[string]string{
		"a.txt": uniqueTokens("roundatok", 2000),
	})
	m := NewManager(Options{})
	defer m.Close()
	search(t, m, root, "roundatokaaaab")
	m.mu.Lock()
	repo := m.repos[root]
	m.mu.Unlock()
	repo.mu.Lock()
	freshTerms, freshEst := len(repo.dict), repo.estBytes.Load()
	repo.mu.Unlock()

	for round := 1; round <= 20; round++ {
		prefix := fmt.Sprintf("round%ctok", 'a'+round)
		writeFile(t, root, "a.txt", uniqueTokens(prefix, 2000))
		search(t, m, root, prefix+"aaaab")
	}
	repo.mu.Lock()
	terms, est := len(repo.dict), repo.estBytes.Load()
	repo.mu.Unlock()
	if terms > freshTerms*3/2 {
		t.Errorf("dictionary grew under churn: fresh %d terms, after 20 rounds %d",
			freshTerms, terms)
	}
	if est > freshEst*3/2 {
		t.Errorf("estimate grew under churn: fresh %d, after 20 rounds %d",
			freshEst, est)
	}
	// Old-round terms are gone, not just uncounted.
	if res := search(t, m, root, "roundatokaaaab"); len(res.Results) != 0 {
		t.Errorf("stale churn term still hits: %+v", res.Results)
	}

	if err := os.Remove(filepath.Join(root, "a.txt")); err != nil {
		t.Fatal(err)
	}
	res := search(t, m, root, "roundutokaaaab")
	if res.FilesIndexed != 0 || len(res.Results) != 0 {
		t.Fatalf("after delete: %+v", res)
	}
	repo.mu.Lock()
	terms, est = len(repo.dict), repo.estBytes.Load()
	repo.mu.Unlock()
	if terms != 0 {
		t.Errorf("dictionary after deleting only file: %d terms, want 0", terms)
	}
	if est > freshEst/4 {
		t.Errorf("estimate after deleting only file: %d, want < %d", est, freshEst/4)
	}
}

// B3: one huge identifier tokenizes in linear time, the build
// budget is honoured inside tokenize, and a repo containing such a
// file answers within budget instead of taking ~17s.
func TestLongIdentifierWithinBuildBudget(t *testing.T) {
	var b strings.Builder
	for i := 0; i < 100000; i++ {
		fmt.Fprintf(&b, "A%05d", i)
	}
	ident := b.String() // 600 KiB, ~200k parts
	start := time.Now()
	tokens := tokenize(ident)
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("tokenize 600KiB identifier took %s", elapsed)
	}
	if len(tokens) < 100000 {
		t.Fatalf("tokens = %d, want the distinct parts", len(tokens))
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := tokenizeCtx(ctx, ident); err == nil {
		t.Fatal("tokenizeCtx with cancelled context succeeded")
	}

	root := makeRepo(t, map[string]string{
		"blob.txt":  ident + "\n",
		"small.txt": "unicorn small\n",
	})
	m := NewManager(Options{BuildTimeout: 2 * time.Second})
	defer m.Close()
	start = time.Now()
	res, err := m.Search(context.Background(), root, Query{Text: "unicorn"})
	elapsed := time.Since(start)
	if err != nil {
		// Erroring at the budget is acceptable; succeeding late is not.
		if elapsed > 5*time.Second {
			t.Fatalf("build errored after %s, past budget", elapsed)
		}
		return
	}
	if elapsed > 5*time.Second {
		t.Fatalf("build with huge identifier took %s", elapsed)
	}
	if len(res.Results) != 1 || res.Results[0].Path != "small.txt" {
		t.Fatalf("hits = %+v", res.Results)
	}
}

// B3: glob matching is not exponential in "**" count, and the
// greedy matcher agrees with the naive recursive definition on all
// small patterns.
func TestGlobManyDoubleStars(t *testing.T) {
	pattern := strings.Repeat("**/x/", 12) + "**/y"
	name := strings.Repeat("a/", 23) + "y"
	start := time.Now()
	for i := 0; i < 100; i++ {
		if matchGlob(pattern, name) {
			t.Fatal("pattern should not match a path with no x segment")
		}
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("100 pathological glob matches took %s", elapsed)
	}
	if !matchGlob(pattern, "x/x/x/x/x/x/x/x/x/x/x/x/y") {
		t.Fatal("pattern should match twelve x segments then y")
	}

	var naive func(pattern, name []string) bool
	naive = func(pattern, name []string) bool {
		if len(pattern) == 0 {
			return len(name) == 0
		}
		if pattern[0] == "**" {
			for i := 0; i <= len(name); i++ {
				if naive(pattern[1:], name[i:]) {
					return true
				}
			}
			return false
		}
		if len(name) == 0 || !segmentMatch(pattern[0], name[0]) {
			return false
		}
		return naive(pattern[1:], name[1:])
	}
	alphabet := []string{"a", "b", "**", "a*"}
	var gen func(n int) [][]string
	gen = func(n int) [][]string {
		if n == 0 {
			return [][]string{{}}
		}
		var out [][]string
		for _, rest := range gen(n - 1) {
			for _, a := range alphabet {
				out = append(out, append([]string{a}, rest...))
			}
		}
		return out
	}
	names := [][]string{{}, {"a"}, {"b"}, {"a", "b"}, {"b", "a", "b"},
		{"a", "a", "a", "a"}, {"ax", "b"}}
	for length := 0; length <= 4; length++ {
		for _, pattern := range gen(length) {
			for _, name := range names {
				if got, want := matchSegments(pattern, name), naive(pattern, name); got != want {
					t.Fatalf("matchSegments(%q, %q) = %v, want %v",
						pattern, name, got, want)
				}
			}
		}
	}
}

// B3: scoring honours a cancelled context instead of scanning on.
func TestScoreContextCancelled(t *testing.T) {
	root := makeRepo(t, map[string]string{"a.txt": "unicorn alpha\n"})
	m := NewManager(Options{})
	defer m.Close()
	search(t, m, root, "unicorn")
	m.mu.Lock()
	repo := m.repos[root]
	m.mu.Unlock()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	repo.mu.Lock()
	defer repo.mu.Unlock()
	if _, err := repo.score(ctx, []string{"unicorn"}, "", ""); err == nil {
		t.Fatal("score with cancelled context succeeded")
	}
}

// B4: a tracked path whose intermediate directory was replaced by a
// symlink to outside the repo is not indexed from outside content.
func TestDirSymlinkEscapeNotIndexed(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation needs privilege on Windows")
	}
	root := makeRepo(t, map[string]string{
		"a/f.txt":  "insidetoken\n",
		"real.txt": "realtoken\n",
	})
	cmd := exec.Command("git", "-C", root, "add", "a/f.txt")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git add: %v\n%s", err, out)
	}
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "f.txt"),
		[]byte("outsidetoken secretvalue\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(root, "a")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "a")); err != nil {
		t.Fatal(err)
	}
	m := NewManager(Options{})
	defer m.Close()
	res := search(t, m, root, "outsidetoken")
	if len(res.Results) != 0 {
		t.Fatalf("outside content indexed through dir symlink: %+v", res.Results)
	}
	if res.FilesSkipped == 0 {
		t.Errorf("dir-symlink path not counted skipped: %+v", res)
	}
	res = search(t, m, root, "realtoken")
	if len(res.Results) != 1 || res.Results[0].Path != "real.txt" {
		t.Fatalf("real file hits = %+v", res.Results)
	}
}

// M1: secret exclusion applies to every path component and the
// common variants, without excluding ordinary code vocabulary.
func TestSecretNamePathComponents(t *testing.T) {
	secret := []string{
		".env", ".env.local", "prod.env", "nested/.env",
		"credentials/prod.json", "secrets/db.txt",
		"config/secret/prod.yaml", "envdir/.env/prod.txt",
		"x.pem", "x.pem.bak", "x.key", "x.key.txt", "bundle.p12",
		"x.pfx", "keystore.jks", "private.keystore", "vault.kdbx",
		"id_rsa", "id_rsa.pub", "id_ed25519", "id_ecdsa", "id_dsa",
		"my_id_rsa", "credentials.json", "credential.txt",
		"aws_credentials", "creds.json", "mysecret.txt",
		".netrc", ".npmrc", ".pypirc", "auth.json",
		"service-account.json", "config/service_account_key.json",
		".aws/config", ".ssh/config", "nested/cert.pem",
		// Backup suffixes and the remaining common shapes
		// (REVIEW-U5 delta M1 residuals).
		"prod.env.bak", "cert.p12.bak", "backup.keystore.bak",
		"mycreds.txt", ".docker/config.json", ".kube/config",
		"kubeconfig", "kubeconfig.yaml", "terraform.tfstate",
		"terraform.tfstate.backup", "prod.tfvars",
	}
	for _, rel := range secret {
		if !secretName(rel) {
			t.Errorf("secretName(%q) = false, want true", rel)
		}
	}
	ordinary := []string{
		"config.yaml", "normal.go", "token.txt", "auth/token.go",
		"valid_rsa.go", "keyboard.go", "monkey.txt", "env/config.go",
		"docker/config.go", "kube/config.go", "environment.go",
		"env.go", "state.go",
		"secretary/notes.txt", // contains "secret": excluded, see below
	}
	for _, rel := range ordinary[:len(ordinary)-1] {
		if secretName(rel) {
			t.Errorf("secretName(%q) = true, want false", rel)
		}
	}
	// "secretary" is a known false positive of the *secret* pattern,
	// kept from the original spec list; pin it so it is a decision,
	// not an accident.
	if !secretName("secretary/notes.txt") {
		t.Error("secretary/notes.txt: *secret* false positive changed")
	}
}

// B3: a query cancelled while queued behind another query's build
// returns promptly instead of waiting out the holder.
func TestQueuedQueryCancellation(t *testing.T) {
	root := makeRepo(t, map[string]string{"a.txt": "unicorn alpha\n"})
	m := NewManager(Options{})
	defer m.Close()
	search(t, m, root, "unicorn")
	m.mu.Lock()
	repo := m.repos[root]
	m.mu.Unlock()
	repo.mu.Lock()
	defer repo.mu.Unlock()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := m.Search(ctx, root, Query{Text: "unicorn"})
		done <- err
	}()
	time.Sleep(20 * time.Millisecond) // let it queue on the repo lock
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("cancelled queued query succeeded")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("cancelled queued query did not return")
	}
}

// --- B2': retained substrings must not pin file bodies, and
// peak-then-shrink must release dictionary capacity. These assert
// measured live heap against the estimate, because the failure mode
// is exactly heap the estimate cannot see: before the fix the
// sparse-token shape held 663x its estimate. ---

// heapAlloc returns live heap after two GCs, so retained-but-dead
// objects from earlier phases do not count.
func heapAlloc() uint64 {
	runtime.GC()
	runtime.GC()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	return ms.HeapAlloc
}

// assertHeapWithinEst fails when the heap a search retained is far
// beyond what the estimate charged for it. The slack absorbs fixed
// manager/test overhead and allocator rounding on small indexes;
// the pinning shapes it guards against overshoot by tens of MB.
func assertHeapWithinEst(t *testing.T, baseline uint64, est int64) {
	t.Helper()
	delta := int64(heapAlloc()) - int64(baseline)
	if bound := est*2 + 2<<20; delta > bound {
		t.Errorf("retained heap delta %d bytes vs estimate %d (bound %d, ratio %.1fx)",
			delta, est, bound, float64(delta)/float64(est))
	}
}

// B2': one unique lowercase token per near-1MiB file. The token is a
// substring of the chunk body and strings.ToLower returns it
// unchanged, so interning it uncloned pinned every file body.
func TestSparseTokenHeapWithinEstimate(t *testing.T) {
	root := makeRepo(t, map[string]string{})
	const files = 20
	for i := 0; i < files; i++ {
		token := fmt.Sprintf("sparsetoken%c%c", 'a'+i/26, 'a'+i%26)
		writeFile(t, root, fmt.Sprintf("f%02d.txt", i),
			strings.Repeat(" ", 600<<10)+token+"\n")
	}
	m := NewManager(Options{})
	defer m.Close()
	baseline := heapAlloc()
	res := search(t, m, root, "sparsetokenaa")
	if len(res.Results) != 1 || res.FilesIndexed != files {
		t.Fatalf("sparse search: %+v", res)
	}
	assertHeapWithinEst(t, baseline, repoEst(t, m, root))
	runtime.KeepAlive(m)
}

// B2': a chunk symbol from the definition regex (Python shape) is a
// capture substring of a line, itself a substring of the whole file
// text; retaining it uncloned pinned every file body. The Go shape
// covers the declaration-symbol path the same way (the parser copies
// ident names today, so it is coverage, not the regression guard).
func TestSymbolPinningHeapWithinEstimate(t *testing.T) {
	pad := strings.Repeat(" ", 600<<10)
	shapes := []struct {
		name    string
		rel     func(i int) string
		content func(i int) string
		query   string
	}{
		{"python",
			func(i int) string { return fmt.Sprintf("f%02d.py", i) },
			func(i int) string {
				return fmt.Sprintf("def somefunc%c%c():\n    return 1\n# %s\n",
					'a'+i/26, 'a'+i%26, pad)
			},
			"somefuncaa"},
		{"go",
			func(i int) string { return fmt.Sprintf("f%02d.go", i) },
			func(i int) string {
				return fmt.Sprintf("package p\n\n// %s\nfunc SomeFunc%c%c() {}\n",
					pad, 'A'+i/26, 'A'+i%26)
			},
			"somefuncaa"},
	}
	for _, shape := range shapes {
		t.Run(shape.name, func(t *testing.T) {
			root := makeRepo(t, map[string]string{})
			const files = 20
			for i := 0; i < files; i++ {
				writeFile(t, root, shape.rel(i), shape.content(i))
			}
			m := NewManager(Options{})
			defer m.Close()
			baseline := heapAlloc()
			res := search(t, m, root, shape.query)
			if len(res.Results) == 0 || res.FilesIndexed != files {
				t.Fatalf("symbol search: %+v", res)
			}
			if res.Results[0].Symbol == "" {
				t.Fatalf("hit carries no symbol: %+v", res.Results[0])
			}
			assertHeapWithinEst(t, baseline, repoEst(t, m, root))
			runtime.KeepAlive(m)
		})
	}
}

// B2': peak-then-shrink. 200 files x 1000 unique terms, then delete
// 199: the dictionary slices, map buckets and segment map must be
// rebuilt at live size, not retain peak capacity against a shrunk
// estimate, and the surviving file must still rank (term ids are
// remapped by compaction).
func TestPeakShrinkReleasesDictionary(t *testing.T) {
	root := makeRepo(t, map[string]string{})
	const files = 200
	for i := 0; i < files; i++ {
		prefix := fmt.Sprintf("tok%c%c", 'a'+i/26, 'a'+i%26)
		writeFile(t, root, fmt.Sprintf("f%03d.txt", i), uniqueTokens(prefix, 1000))
	}
	m := NewManager(Options{})
	defer m.Close()
	baseline := heapAlloc()
	res := search(t, m, root, "tokaaaaaab")
	if len(res.Results) != 1 || res.FilesIndexed != files {
		t.Fatalf("peak search: %+v", res)
	}
	peakEst := repoEst(t, m, root)

	for i := 1; i < files; i++ {
		if err := os.Remove(filepath.Join(root, fmt.Sprintf("f%03d.txt", i))); err != nil {
			t.Fatal(err)
		}
	}
	res = search(t, m, root, "tokaaaaaab")
	if len(res.Results) != 1 || res.Results[0].Path != "f000.txt" ||
		res.FilesIndexed != 1 {
		t.Fatalf("shrunk search (compaction remap): %+v", res)
	}
	// A deleted file's terms are gone, not just uncounted.
	if res := search(t, m, root, "tokabaaaab"); len(res.Results) != 0 {
		t.Fatalf("deleted file term still hits after shrink: %+v", res.Results)
	}
	est := repoEst(t, m, root)
	if est > peakEst/4 {
		t.Errorf("estimate after shrink %d, peak %d: want under a quarter", est, peakEst)
	}
	m.mu.Lock()
	repo := m.repos[root]
	m.mu.Unlock()
	repo.mu.Lock()
	dictLen, freeLen, termsCap := len(repo.dict), len(repo.freeIDs), cap(repo.terms)
	// Accounting invariant: the charged estimate equals the sum of
	// its parts after compaction released the peak slot charge.
	wantEst := int64(repoBaseEst) + repo.overheadEst +
		int64(len(repo.terms))*dictSlotEst
	for id, term := range repo.terms {
		if repo.termRefs[id] > 0 {
			wantEst += int64(len(term) + dictTermOverhead)
		}
	}
	for _, seg := range repo.segments {
		wantEst += seg.estBytes
	}
	repo.mu.Unlock()
	if est != wantEst {
		t.Errorf("estimate accounting drift after compaction: charged %d, parts sum %d",
			est, wantEst)
	}
	if freeLen > 1024 && freeLen*2 > dictLen {
		t.Errorf("dictionary not compacted after shrink: %d live, %d free ids",
			dictLen, freeLen)
	}
	if termsCap > dictLen*2+1024 {
		t.Errorf("terms capacity %d retained for %d live terms", termsCap, dictLen)
	}
	assertHeapWithinEst(t, baseline, est)
	if delta := int64(heapAlloc()) - int64(baseline); delta > 4<<20 {
		t.Errorf("retained heap after shrink %d bytes, want under 4MiB (peak est %d)",
			delta, peakEst)
	}
	runtime.KeepAlive(m)
}
