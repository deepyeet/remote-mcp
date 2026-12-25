//go:build linux

// Regression tests for the U1.3 review round-2 findings.
package docpack

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/deepyeet/remote-mcp/internal/docstore"
	"github.com/deepyeet/remote-mcp/internal/protocol"
	"github.com/deepyeet/remote-mcp/internal/worker"
)

// --- B2 round 2 ---

func TestB2EnumExemptionKeyAwareAndSentinelWins(t *testing.T) {
	vocab, err := schemaVocabulary([]byte(`{"properties":{
		"state":{"enum":["completed","failed"]},
		"title":{"type":"string"}}}`))
	if err != nil {
		t.Fatal(err)
	}
	san := NewSanitizer([]string{"completed"})
	out, err := san.SanitizeWorkerJSON(json.RawMessage(
		`{"state":"completed","title":"completed","other":"failed"}`), vocab)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), "completed") {
		t.Fatalf("enum exemption leaked sentinel: %s", out)
	}
	// The same value under a non-declaring key is redacted when it is
	// the sentinel, even though another key declares it as an enum.
	san = NewSanitizer([]string{"failed"})
	out, err = san.SanitizeWorkerJSON(json.RawMessage(`{"title":"failed"}`), vocab)
	if err != nil || strings.Contains(string(out), "failed") {
		t.Fatalf("wrong-key enum exemption leaked sentinel: %s %v", out, err)
	}
	// Without the sentinel, the declared key keeps its enum value.
	san = NewSanitizer(nil)
	out, err = san.SanitizeWorkerJSON(json.RawMessage(`{"state":"completed"}`), vocab)
	if err != nil || !strings.Contains(string(out), `"completed"`) {
		t.Fatalf("declared enum value redacted: %s %v", out, err)
	}
}

func TestB2SplitSecretAndRelativePaths(t *testing.T) {
	const secret = "PW_SENTINEL_DO_NOT_LEAK_777"
	san := NewSanitizer([]string{secret})
	vocab, _ := schemaVocabulary([]byte(`{"properties":{"a":{"type":"string"},"b":{"type":"string"}}}`))
	for name, raw := range map[string]string{
		"split leaves":   `{"a":"PW_SENTINEL_","b":"DO_NOT_LEAK_777"}`,
		"split reversed": `{"a":"DO_NOT_LEAK_777","b":"PW_SENTINEL_"}`,
		"separators":     `{"a":"PW SENTINEL DO NOT LEAK 777"}`,
		"slashes":        `{"a":"PW/SENTINEL/DO/NOT/LEAK/777"}`,
	} {
		out, err := san.SanitizeWorkerJSON(json.RawMessage(raw), vocab)
		if err != nil {
			t.Fatal(err)
		}
		joined := strings.NewReplacer("_", "", " ", "", "/", "", `"`, "", ":", "", ",", "", "{", "", "}", "", "a", "", "b", "").Replace(string(out))
		if strings.Contains(joined, "PWSENTINELDONOTLEAK777") {
			t.Errorf("%s: split secret survived: %s", name, out)
		}
	}
	for _, leak := range []string{
		"secrets/password", "foo/bar/baz", `secrets\password`,
		"open private/key.txt now", "dir/sub/file",
	} {
		if !ContainsHostPath(leak) {
			t.Errorf("relative path not detected: %q", leak)
		}
	}
	for _, ok := range []string{
		"and/or", "yes/no", "application/pdf", "on 2026/12/25",
		"see https://example.com/a/b/c for details", "page 12/25",
	} {
		if ContainsHostPath(ok) {
			t.Errorf("false positive: %q", ok)
		}
	}
	if !san.ContainsForbidden("see https://example.com/" + secret) {
		t.Error("sentinel inside https URL not detected")
	}
}

// --- B4 round 2 ---

func TestB4EngineAliasesAndDuplicates(t *testing.T) {
	for _, eng := range []string{"docling-v2", "Docling", "mineru_v2", "ghost-script", "gs", "semantic-search"} {
		args := map[string]any{"params": map[string]any{"engine": eng}}
		if CheckStaticPolicy("document_pipeline", args, RouterPolicy{}) == nil {
			t.Errorf("alias engine %q not rejected by static policy", eng)
		}
	}
	hello := &worker.HelloAckFrame{Engines: []worker.EngineCapability{
		{Name: "ghostscript", Available: true},
		{Name: "gs", Available: false},
		{Name: "tesseract-ocr", Available: true},
	}}
	usable := ApplyPolicyToHello(hello, RouterPolicy{AllowGhostscriptFallback: true})
	if len(usable.Engines) != 2 {
		t.Fatalf("duplicate engines not merged: %+v", usable.Engines)
	}
	if se := checkHelloEngine("gs", usable, true); se == nil {
		t.Fatal("duplicate unavailable ghostscript advertised as available")
	}
	if se := checkHelloEngine("tesseract", usable, true); se != nil {
		t.Fatalf("tesseract alias not matched: %+v", se)
	}
}

func TestB4HelloSingleflightAndGeneration(t *testing.T) {
	fw := startFakeDocWorker(t, nil)
	fw.onHello = func(a *worker.HelloAckFrame) { time.Sleep(80 * time.Millisecond) }
	env := newTestEnv(t, fw.sockPath, nil)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, se := env.pack.dispatchHello(context.Background()); se != nil {
				t.Error(se)
			}
		}()
	}
	wg.Wait()
	if n := fw.hellos.Load(); n != 1 {
		t.Fatalf("concurrent dispatch handshakes = %d, want singleflight 1", n)
	}

	// Invalidation mid-probe: the stale probe must not cache; a fresh
	// handshake follows.
	env.pack.invalidateHello()
	var once atomic.Bool
	fw.mu.Lock()
	fw.onHello = func(a *worker.HelloAckFrame) {
		if once.CompareAndSwap(false, true) {
			env.pack.invalidateHello()
		}
	}
	fw.mu.Unlock()
	before := fw.hellos.Load()
	if _, se := env.pack.dispatchHello(context.Background()); se != nil {
		t.Fatal(se)
	}
	if n := fw.hellos.Load() - before; n != 2 {
		t.Fatalf("generation retry handshakes = %d, want 2", n)
	}
	if env.pack.cachedHello() == nil {
		t.Fatal("fresh hello not cached after generation retry")
	}
}

// --- M2 round 2 ---

func TestM2AggregateQuotaAndQueueFullNoSideEffects(t *testing.T) {
	fw := startFakeDocWorker(t, nil)
	env := newTestEnv(t, fw.sockPath, func(c *Config) {
		c.MaxDocstoreBytes = 4096
		c.MaxPrincipalBytes = 4096
		c.LightSlots = 1
		c.MaxLightQueue = 1
		c.HeavySlots = 1
		c.MaxHeavyQueue = 1
	})
	var srcs []string
	for i := 0; i < 2; i++ {
		p := filepath.Join(env.allowedDir, fmt.Sprintf("big%d.pdf", i))
		if err := os.WriteFile(p, []byte("%PDF-1.7\n"+strings.Repeat("x", 3000)+"\n%%EOF\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		srcs = append(srcs, p)
	}
	res := env.callAudited(t, alice, protocol.AccessFull, "document_transform",
		fmt.Sprintf(`{"sources":[%q,%q],"ops":[{"op":"optimize"}]}`, srcs[0], srcs[1]))
	if res.StructError == nil || res.StructError.ErrorCode != "resource_limit" {
		t.Fatalf("aggregate quota: %+v", res.StructError)
	}
	if list, _ := env.pack.Store().List(alice, "", 0); len(list) != 0 {
		t.Fatalf("aggregate-quota rejection ingested %d artifacts", len(list))
	}
	if jobs, _ := env.pack.Store().ListJobs(alice, "", 0); len(jobs) != 0 {
		t.Fatalf("aggregate-quota rejection created %d jobs", len(jobs))
	}

	// Queue full (sync light and async heavy) rejects before ingest.
	small := filepath.Join(env.allowedDir, "small.pdf")
	if err := os.WriteFile(small, []byte("%PDF-1.7\nq\n%%EOF\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fill := func(slot string) (release func(), cancelWaiter context.CancelFunc) {
		release, err := env.pack.pool.Acquire(context.Background(), slot, alice)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		go func() {
			rel, _ := env.pack.pool.Acquire(ctx, slot, alice)
			if rel != nil {
				rel()
			}
		}()
		eventually(t, slot+" queue fill", func() bool { return env.pack.pool.QueueFull(slot) })
		return release, cancel
	}
	releaseLight, cancelLight := fill("light")
	res = env.callAudited(t, alice, protocol.AccessRead, "document_inspect",
		fmt.Sprintf(`{"source":%q}`, small))
	cancelLight()
	releaseLight()
	if res.StructError == nil || res.StructError.ErrorCode != "queue_full" {
		t.Fatalf("sync queue full: %+v", res.StructError)
	}
	releaseHeavy, cancelHeavy := fill("heavy")
	res = env.callAudited(t, alice, protocol.AccessFull, "document_ocr",
		fmt.Sprintf(`{"source":%q}`, small))
	cancelHeavy()
	releaseHeavy()
	if res.StructError == nil || res.StructError.ErrorCode != "queue_full" {
		t.Fatalf("async queue full: %+v", res.StructError)
	}
	if list, _ := env.pack.Store().List(alice, "", 0); len(list) != 0 {
		t.Fatalf("queue-full rejection ingested %d artifacts", len(list))
	}
	if jobs, _ := env.pack.Store().ListJobs(alice, "", 0); len(jobs) != 0 {
		t.Fatalf("queue-full rejection created %d jobs", len(jobs))
	}
	if hits, misses := env.pack.passwords.CacheStats(); hits+misses != 0 {
		t.Fatal("rejected requests read secrets")
	}
}

// --- M3 round 2 ---

func TestM3PasswordRotationCloseCheckRefsAndSweep(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pw.json")
	write := func(v string) {
		if err := os.WriteFile(path, []byte(fmt.Sprintf(`{"a":%q}`, v)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("first-secret")
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	r := NewPasswordResolverWithOptions(path, 5*time.Second, time.Now)
	get := func() string {
		s, err := r.ResolveScoped(alice, "scope", []string{"a"})
		if err != nil {
			t.Fatal(err)
		}
		defer worker.ZeroSecrets(s)
		return s["a"]
	}
	if got := get(); got != "first-secret" {
		t.Fatal(got)
	}
	// Same-size in-place rotation with mtime restored: ctime catches it.
	time.Sleep(5 * time.Millisecond) // cross coarse timestamp tick
	write("secondsecret")
	if err := os.Chtimes(path, fi.ModTime(), fi.ModTime()); err != nil {
		t.Fatal(err)
	}
	if got := get(); got != "secondsecret" {
		t.Fatalf("rotated secret not served (stale cache): %q", got)
	}
	// CheckRefs evicts entries from a rotated file version.
	time.Sleep(5 * time.Millisecond)
	write("third-secret")
	if err := r.CheckRefs([]string{"a"}); err != nil {
		t.Fatal(err)
	}
	if n := r.CachedCount(); n != 0 {
		t.Fatalf("CheckRefs left %d stale cached entries", n)
	}
	// Close is terminal.
	if got := get(); got != "third-secret" {
		t.Fatal(got)
	}
	r.Close()
	if _, err := r.ResolveScoped(alice, "scope", []string{"a"}); err == nil {
		t.Fatal("resolve after Close succeeded")
	}
	if err := r.CheckRefs([]string{"a"}); err == nil {
		t.Fatal("CheckRefs after Close succeeded")
	}
	if n := r.CachedCount(); n != 0 {
		t.Fatalf("cache repopulated after Close: %d", n)
	}

	// Sweep fires at the earliest expiry, not a fixed TTL after the
	// first insertion.
	write("first-secret")
	idle := NewPasswordResolverWithOptions(path, 60*time.Millisecond, time.Now)
	defer idle.Close()
	if _, err := idle.ResolveScoped(alice, "s1", []string{"a"}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(30 * time.Millisecond)
	if _, err := idle.ResolveScoped(alice, "s2", []string{"a"}); err != nil {
		t.Fatal(err)
	}
	eventually(t, "earliest-expiry sweep", func() bool {
		idle.mu.Lock()
		defer idle.mu.Unlock()
		return len(idle.cache) == 1
	})
}

func TestM3TerminalReplayEvictsSecrets(t *testing.T) {
	var env *testEnv
	fw := startFakeDocWorker(t, func(conn net.Conn, req worker.RequestFrame, _ *fakeDocWorker) {
		accept(conn, req)
		out := []byte("%PDF-1.7\nreplay-out\n%%EOF\n")
		f := stage(env.docstoreDir, req, "o.pdf", out, "application/pdf")
		respond(conn, req, sanitizeData(req.JobID, docstore.ArtifactIDFor(out)), f)
	})
	env = newTestEnv(t, fw.sockPath, nil)
	id := putOrigin(t, env, []byte("%PDF-1.7\nreplay\n%%EOF\n"), "application/pdf")
	args := fmt.Sprintf(`{"source":%q,"strip":["metadata"],"password_ref":"pw_secret","idempotency_key":"replay-key-1","wait_ms":3000}`, id)
	job := jobResult(t, env.callAudited(t, alice, protocol.AccessFull, "document_sanitize", args))
	if job["state"] != "completed" {
		t.Fatalf("first job: %v", job)
	}
	// Repopulate the cache for the same scope, then replay: the
	// terminal replay must evict it.
	if _, err := env.pack.passwords.ResolveScoped(alice, id, []string{"pw_secret"}); err != nil {
		t.Fatal(err)
	}
	if env.pack.passwords.CachedCount() == 0 {
		t.Fatal("cache not populated for replay test")
	}
	replay := jobResult(t, env.callAudited(t, alice, protocol.AccessFull, "document_sanitize", args))
	if replay["job_id"] != job["job_id"] {
		t.Fatalf("not a replay: %v vs %v", replay["job_id"], job["job_id"])
	}
	if n := env.pack.passwords.CachedCount(); n != 0 {
		t.Fatalf("terminal replay left %d cached secrets", n)
	}
}

// --- M4 round 2 ---

func TestM4RenderCountDuplicatesAndTotalExact(t *testing.T) {
	var env *testEnv
	var srcID string
	mode := atomic.Value{}
	img := png(9, 64)
	imgID := docstore.ArtifactIDFor(img)
	fw := startFakeDocWorker(t, func(conn net.Conn, req worker.RequestFrame, _ *fakeDocWorker) {
		accept(conn, req)
		f := stage(env.docstoreDir, req, "r.png", img, "image/png")
		data := map[string]any{"artifact_id": srcID, "rendered_count": 1,
			"total_image_bytes": len(img), "render_artifact_ids": []string{imgID}}
		switch mode.Load() {
		case "count":
			data["rendered_count"] = 2
		case "dup":
			data["rendered_count"] = 2
			data["total_image_bytes"] = 2 * len(img)
			data["render_artifact_ids"] = []string{imgID, imgID}
		case "total":
			data["total_image_bytes"] = len(img) + 1
		}
		respond(conn, req, data, f)
	})
	env = newTestEnv(t, fw.sockPath, nil)
	srcID = putOrigin(t, env, []byte("%PDF-1.7\nrender\n%%EOF\n"), "application/pdf")
	for _, m := range []string{"count", "dup", "total"} {
		mode.Store(m)
		res := env.callAudited(t, alice, protocol.AccessRead, "document_render",
			fmt.Sprintf(`{"source":%q}`, srcID))
		if res.StructError == nil || res.StructError.ErrorCode != "validation_failed" || len(res.Images) != 0 {
			t.Fatalf("%s: err=%+v images=%d", m, res.StructError, len(res.Images))
		}
		if env.pack.Store().HasAccess(alice, imgID) {
			t.Fatalf("%s: rejected render persisted output", m)
		}
	}
	mode.Store("ok")
	res := env.callAudited(t, alice, protocol.AccessRead, "document_render",
		fmt.Sprintf(`{"source":%q}`, srcID))
	if res.IsError() || len(res.Images) != 1 {
		t.Fatalf("exact render rejected: %+v", res.StructError)
	}
}

// --- Minors ---

func TestStagingRelPathAndExportAtomic(t *testing.T) {
	for _, rel := range []string{"a.png", "sub/a..b.png", "a/b/c.pdf"} {
		if !validStagedRelPath(rel) {
			t.Errorf("valid relpath rejected: %q", rel)
		}
	}
	for _, rel := range []string{"", "/a.png", "./a.png", "a//b.png", "a/./b.png",
		"a/../b.png", "a/b/", `a\b.png`, "a\x01b.png", ".", ".."} {
		if validStagedRelPath(rel) {
			t.Errorf("invalid relpath accepted: %q", rel)
		}
	}

	fw := startFakeDocWorker(t, nil)
	env := newTestEnv(t, fw.sockPath, nil)
	if err := env.pack.roots.Export(0, "sub/out.pdf", []byte("data")); err != nil {
		t.Fatal(err)
	}
	if err := env.pack.roots.Export(0, "sub/out.pdf", []byte("other")); err == nil {
		t.Fatal("second export overwrote destination")
	}
	kept, err := os.ReadFile(filepath.Join(env.exportDir, "sub", "out.pdf"))
	if err != nil || string(kept) != "data" {
		t.Fatalf("export content: %q %v", kept, err)
	}
	entries, err := os.ReadDir(filepath.Join(env.exportDir, "sub"))
	if err != nil || len(entries) != 1 {
		t.Fatalf("export left temp files: %v %v", entries, err)
	}
	if err := env.pack.roots.CheckExport(0, "sub/out.pdf"); err == nil {
		t.Fatal("CheckExport accepted occupied destination")
	}
}
