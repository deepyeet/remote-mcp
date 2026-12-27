//go:build linux

// Regression tests for the U1.3 review round-3 findings.
package docpack

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/deepyeet/remote-mcp/internal/docstore"
	"github.com/deepyeet/remote-mcp/internal/protocol"
	"github.com/deepyeet/remote-mcp/internal/worker"
)

// --- Blocking: split secret permuted / short / single fragments ---

func TestR3SplitSecretPermutedShortSingle(t *testing.T) {
	vocab, _ := schemaVocabulary([]byte(`{"properties":{"a":{"type":"string"},"b":{"type":"string"},"c":{"type":"string"},"d":{"type":"string"}}}`))
	cases := []struct {
		secret string
		raw    string
	}{
		// Permuted across three leaves.
		{"PW_SENTINEL_DO_NOT_LEAK_777", `{"a":"DO_NOT_","b":"PW_SENTINEL_","c":"LEAK_777"}`},
		// Short secret, single-character fragments.
		{"ab12", `{"a":"a","b":"b","c":"1","d":"2"}`},
		// Single-char fragments of a longer secret, permuted.
		{"x9kq", `{"a":"q","b":"x","c":"k","d":"9"}`},
		// Two-char secret split in two.
		{"z7", `{"a":"7","b":"z"}`},
	}
	for _, tc := range cases {
		san := NewSanitizer([]string{tc.secret})
		out, err := san.SanitizeWorkerJSON(json.RawMessage(tc.raw), vocab)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(out), `"a"`) && !strings.Contains(string(out), "redacted") {
			t.Errorf("secret %q split %s not redacted: %s", tc.secret, tc.raw, out)
		}
	}
	// Benign short leaves that do not tile the secret pass.
	san := NewSanitizer([]string{"ab12"})
	out, err := san.SanitizeWorkerJSON(json.RawMessage(`{"a":"hello","b":"world"}`), vocab)
	if err != nil || !strings.Contains(string(out), "hello") {
		t.Fatalf("benign leaves redacted: %s %v", out, err)
	}
}

// --- Blocking: host path punctuation boundary, single-char relative ---

func TestR3HostPathPunctuationAndSingleChar(t *testing.T) {
	for _, leak := range []string{
		"failed!/etc/passwd", "path?/home/user/file", "x!/a/b",
		"(a/b)", "dir/f", "a/dir", "a/b", `a\b`, "see:secrets/key",
		"err;/var/log/x", "what?/usr/bin/tool",
	} {
		if !ContainsHostPath(leak) {
			t.Errorf("path not detected: %q", leak)
		}
	}
	for _, ok := range []string{
		"and/or", "i/o", "n/a", "yes/no", "application/pdf",
		"on 2026/12/25", "see https://example.com/a/b for details",
	} {
		if ContainsHostPath(ok) {
			t.Errorf("false positive: %q", ok)
		}
	}
	// Document content detector covers relative pairs too.
	san := NewSanitizer(nil)
	if !san.ContainsForbidden("line one\nopen a/b now") {
		t.Error("content relative pair not detected")
	}
	if san.ContainsForbidden("ratio and/or i/o n/a") {
		t.Error("content benign pairs flagged")
	}
}

// --- Blocking: engine aliases ---

func TestR3EngineAliases(t *testing.T) {
	for _, eng := range []string{
		"ghost-script-v2", "ghostscript10", "gs10", "gswin64c", "gs_v2",
		"docling2", "mineru2.0", "magic-pdf", "semanticsearch",
		"rapidocrtiny",
	} {
		args := map[string]any{"params": map[string]any{"engine": eng}}
		if CheckStaticPolicy("document_pipeline", args, RouterPolicy{}) == nil {
			t.Errorf("alias engine %q not rejected", eng)
		}
	}
	for _, key := range []string{"allow_gs_fallback", "use_ghost_script", "use_gs", "semantic_search", "enable_semantic"} {
		args := map[string]any{"params": map[string]any{key: true}}
		if CheckStaticPolicy("document_pipeline", args, RouterPolicy{}) == nil {
			t.Errorf("bool key %q not rejected", key)
		}
	}
	// rapidocr_tiny blocked for CJK even versioned.
	args := map[string]any{"engine": "rapidocr_tiny_v2", "languages": []any{"zh"}}
	if CheckStaticPolicy("document_ocr", args, RouterPolicy{}) == nil {
		t.Error("rapidocr_tiny_v2 not blocked for CJK")
	}
	// Hello exact match: generic rapidocr does not satisfy variants.
	hello := &worker.HelloAckFrame{Engines: []worker.EngineCapability{
		{Name: "rapidocr", Available: true},
		{Name: "ghost-script-v2", Available: true},
	}}
	usable := ApplyPolicyToHello(hello, RouterPolicy{AllowGhostscriptFallback: true})
	if se := checkHelloEngine("rapidocr_small", usable, true); se == nil {
		t.Error("generic rapidocr satisfied rapidocr_small (prefix match)")
	}
	if se := checkHelloEngine("rapidocr", usable, true); se != nil {
		t.Errorf("exact rapidocr rejected: %+v", se)
	}
	if se := checkHelloEngine("ghost-script-v2", usable, true); se != nil {
		t.Errorf("ghost-script-v2 advertisement not canonicalized: %+v", se)
	}
	if se := checkHelloEngine("ghostscript", usable, true); se == nil {
		t.Error("versioned ghostscript advertisement satisfied unversioned request")
	}
}

// --- Major: hello leader context poisoning ---

func TestR3HelloLeaderContextPoisoning(t *testing.T) {
	fw := startFakeDocWorker(t, nil)
	fw.onHello = func(a *worker.HelloAckFrame) { time.Sleep(150 * time.Millisecond) }
	env := newTestEnv(t, fw.sockPath, nil)

	leaderCtx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	leaderDone := make(chan *protocol.StructuredError, 1)
	go func() {
		_, se := env.pack.dispatchHello(leaderCtx)
		leaderDone <- se
	}()
	// Give the leader a head start so it owns the singleflight.
	time.Sleep(30 * time.Millisecond)
	hello, se := env.pack.dispatchHello(context.Background())
	if se != nil || hello == nil {
		t.Fatalf("waiter poisoned by leader context: %+v", se)
	}
	if lse := <-leaderDone; lse == nil {
		t.Fatal("leader with 10ms deadline should have timed out waiting")
	}
	if n := fw.hellos.Load(); n != 1 {
		t.Fatalf("handshakes = %d, want 1", n)
	}
	if env.pack.cachedHello() == nil {
		t.Fatal("hello not cached after detached probe")
	}
}

// --- Major: async idempotency / CheckRefs side effects ---

func TestR3AsyncIdempotencyNoSideEffects(t *testing.T) {
	var env *testEnv
	fw := startFakeDocWorker(t, func(conn net.Conn, req worker.RequestFrame, _ *fakeDocWorker) {
		accept(conn, req)
		out := []byte("%PDF-1.7\nr3-out\n%%EOF\n")
		f := stage(env.docstoreDir, req, "o.pdf", out, "application/pdf")
		respond(conn, req, sanitizeData(req.JobID, docstore.ArtifactIDFor(out)), f)
	})
	env = newTestEnv(t, fw.sockPath, nil)
	id := putOrigin(t, env, []byte("%PDF-1.7\nr3\n%%EOF\n"), "application/pdf")
	args := fmt.Sprintf(`{"source":%q,"strip":["metadata"],"password_ref":"pw_secret","idempotency_key":"r3-key-1","wait_ms":3000}`, id)
	job := jobResult(t, env.callAudited(t, alice, protocol.AccessFull, "document_sanitize", args))
	if job["state"] != "completed" {
		t.Fatalf("first job: %v", job)
	}
	artsBefore, _ := env.pack.Store().List(alice, "", 0)
	hitsBefore, missesBefore := env.pack.passwords.CacheStats()
	reqsBefore := fw.reqCount.Load()

	// Replay: same job, no ingest, no secret read, no worker request.
	replay := jobResult(t, env.callAudited(t, alice, protocol.AccessFull, "document_sanitize", args))
	if replay["job_id"] != job["job_id"] {
		t.Fatalf("not a replay: %v vs %v", replay["job_id"], job["job_id"])
	}
	// Conflict: same key, different args.
	conflict := fmt.Sprintf(`{"source":%q,"strip":["javascript"],"password_ref":"pw_secret","idempotency_key":"r3-key-1","wait_ms":3000}`, id)
	res := env.callAudited(t, alice, protocol.AccessFull, "document_sanitize", conflict)
	if res.StructError == nil || res.StructError.ErrorCode != "validation_failed" {
		t.Fatalf("conflict: %+v", res.StructError)
	}
	artsAfter, _ := env.pack.Store().List(alice, "", 0)
	jobs, _ := env.pack.Store().ListJobs(alice, "", 0)
	hitsAfter, missesAfter := env.pack.passwords.CacheStats()
	if len(artsAfter) != len(artsBefore) || len(jobs) != 1 {
		t.Fatalf("replay/conflict side effects: arts %d->%d jobs %d", len(artsBefore), len(artsAfter), len(jobs))
	}
	if hitsAfter+missesAfter != hitsBefore+missesBefore {
		t.Fatal("replay/conflict read secrets")
	}
	if fw.reqCount.Load() != reqsBefore {
		t.Fatal("replay/conflict reached worker")
	}
	if r := env.pack.Store().ReservedBytes(); r != 0 {
		t.Fatalf("reserved = %d after replay/conflict", r)
	}
}

// --- Minor: password ctime granularity (same-size, mtime restored) ---

func TestR3PasswordSameSizeRotationMtimeRestored(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pw.json")
	if err := os.WriteFile(path, []byte(`{"a":"secret-aaaa"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	r := NewPasswordResolverWithOptions(path, 5*time.Second, time.Now)
	defer r.Close()
	get := func() string {
		s, err := r.ResolveScoped(alice, "scope", []string{"a"})
		if err != nil {
			t.Fatal(err)
		}
		return s["a"]
	}
	if got := get(); got != "secret-aaaa" {
		t.Fatalf("first: %q", got)
	}
	// Same-size in-place rotation, mtime restored, no sleep: stat
	// identity may be identical within one ctime tick.
	if err := os.WriteFile(path, []byte(`{"a":"secret-bbbb"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, fi.ModTime(), fi.ModTime()); err != nil {
		t.Fatal(err)
	}
	if got := get(); got != "secret-bbbb" {
		t.Fatalf("stale secret after same-size rotation: %q", got)
	}
}

// --- Minor: render provenance ---

func TestR3RenderProvenance(t *testing.T) {
	var env *testEnv
	var srcID, ownedID string
	img := png(7, 64)
	fw := startFakeDocWorker(t, func(conn net.Conn, req worker.RequestFrame, _ *fakeDocWorker) {
		accept(conn, req)
		// Worker returns a pre-existing owned image with no lineage
		// to the input, staging nothing.
		data := map[string]any{"artifact_id": srcID, "rendered_count": 1,
			"total_image_bytes": len(img), "render_artifact_ids": []string{ownedID}}
		respond(conn, req, data)
	})
	env = newTestEnv(t, fw.sockPath, nil)
	srcID = putOrigin(t, env, []byte("%PDF-1.7\nrender-r3\n%%EOF\n"), "application/pdf")
	p, err := env.pack.Store().Put(docstore.PutRequest{
		Principal: alice, Data: img, MediaType: "image/png", Retention: docstore.RetentionOrigin,
	})
	if err != nil {
		t.Fatal(err)
	}
	ownedID = p.ArtifactID
	res := env.callAudited(t, alice, protocol.AccessRead, "document_render",
		fmt.Sprintf(`{"source":%q}`, srcID))
	if res.StructError == nil || len(res.Images) != 0 {
		t.Fatalf("unprovenanced render accepted: err=%+v images=%d", res.StructError, len(res.Images))
	}
}
