//go:build linux

// Regression tests for the U1.3 review findings B1-B4 and M1-M5.
package docpack

import (
	"bytes"
	"encoding/json"
	"errors"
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
	"golang.org/x/sys/unix"
)

const alice = "node:alice"

// mustWrite panics on an off-contract frame so no test passes vacuously;
// socket errors are expected once the client has timed out or cancelled.
func mustWrite(conn net.Conn, frame worker.Frame) {
	var ne net.Error
	if err := worker.WriteFrameStrict(conn, frame); err != nil && !errors.As(err, &ne) {
		panic("fake worker emitted an invalid frame: " + err.Error())
	}
}

func accept(conn net.Conn, req worker.RequestFrame) {
	_ = worker.WriteFrameStrict(conn, worker.AcceptedFrame{Proto: 1, Type: "accepted", RequestID: req.RequestID, Slot: req.Slot})
}

func respond(conn net.Conn, req worker.RequestFrame, data any, files ...worker.ProducedFile) {
	raw, err := json.Marshal(data)
	if err != nil {
		panic(err)
	}
	resp := worker.ResponseFrame{Proto: 1, Type: "response", RequestID: req.RequestID, OK: true, Data: raw}
	if len(files) > 0 {
		var total int64
		for _, f := range files {
			total += f.Bytes
		}
		resp.ProducedFiles, resp.ProducedTotalBytes = files, &total
	}
	mustWrite(conn, resp)
}

func respondErr(conn net.Conn, req worker.RequestFrame, se *worker.StructuredError) {
	mustWrite(conn, worker.ResponseFrame{Proto: 1, Type: "response", RequestID: req.RequestID, Error: se})
}

func stagingPath(docstoreDir string, req worker.RequestFrame) string {
	id := req.JobID
	if id == "" {
		id = req.RequestID
	}
	dir := filepath.Join(docstoreDir, "jobs", id, "staging")
	_ = os.MkdirAll(dir, 0o700)
	return dir
}

func producedFor(rel string, data []byte, media string) worker.ProducedFile {
	return worker.ProducedFile{RelPath: rel, SHA256: sha256Of(data), Bytes: int64(len(data)), MediaType: media}
}

func stage(docstoreDir string, req worker.RequestFrame, rel string, data []byte, media string) worker.ProducedFile {
	_ = os.WriteFile(filepath.Join(stagingPath(docstoreDir, req), rel), data, 0o600)
	return producedFor(rel, data, media)
}

func putOrigin(t *testing.T, e *testEnv, data []byte, media string) string {
	t.Helper()
	res, err := e.pack.Store().Put(docstore.PutRequest{Principal: alice, Data: data, MediaType: media, Retention: docstore.RetentionOrigin})
	if err != nil {
		t.Fatal(err)
	}
	return res.ArtifactID
}

func png(fill byte, n int) []byte {
	return append([]byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}, bytes.Repeat([]byte{fill}, n)...)
}

func inspectData(id string) map[string]any {
	return map[string]any{
		"artifact_id": id, "media_type": "application/pdf", "bytes": 10, "page_count": 1,
		"doc_class": "born_digital_pdf", "encrypted": false, "has_forms": false, "has_xfa": false,
		"has_signatures": false, "has_hidden_text": false, "recommended_route": "extract_native",
		"pages_summary": []any{}, "metadata": map[string]any{},
		"content_warning": "untrusted_document_text", "warnings": []any{},
	}
}

func sanitizeData(jobID, outputID string) map[string]any {
	return map[string]any{
		"job_id": jobID, "state": "completed", "output_artifact_id": outputID,
		"removed_counts": map[string]any{}, "remaining_warnings": []any{},
		"sanitize_note": "sanitize_is_not_redaction",
	}
}

func jobResult(t *testing.T, res protocol.Result) map[string]any {
	t.Helper()
	if res.StructError != nil {
		t.Fatalf("submit failed: %+v", res.StructError)
	}
	var m map[string]any
	if err := json.Unmarshal(res.Data, &m); err != nil {
		t.Fatalf("bad job result %s: %v", res.Data, err)
	}
	return m
}

func resultText(res protocol.Result) string {
	b, _ := json.Marshal(res)
	return string(b)
}

func assertAbsent(t *testing.T, where, text string, sentinels ...string) {
	t.Helper()
	for _, s := range sentinels {
		if strings.Contains(text, s) {
			t.Fatalf("%s leaked %q: %s", where, s, text)
		}
	}
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock() *fakeClock { return &fakeClock{now: time.Now()} }
func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}
func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

// --- B1 ---

func TestB1SentinelMapKeysAndToolNamesNeverLeak(t *testing.T) {
	sentinels := []string{"B1KEY_VALUES_SENTINEL", "B1KEY_RECORDS_SENTINEL", "B1KEY_OVERRIDE_SENTINEL", "B1KEY_NESTED_SENTINEL", "b1_tool_name_sentinel"}
	fw := startFakeDocWorker(t, func(conn net.Conn, req worker.RequestFrame, _ *fakeDocWorker) {
		accept(conn, req)
		echo := string(req.Args)
		var hit []string
		for _, s := range sentinels {
			if strings.Contains(echo, s) {
				hit = append(hit, s)
			}
		}
		_ = worker.WriteFrameStrict(conn, worker.ProgressFrame{Proto: 1, Type: "progress", RequestID: req.RequestID, Done: 1, Total: 2, Stage: strings.Join(hit, " ")})
		respondErr(conn, req, &worker.StructuredError{
			ErrorCode: "form_value_invalid",
			Error:     "bad field " + strings.Join(hit, ","),
			Hint:      "drop " + strings.Join(hit, ","),
		})
	})
	env := newTestEnv(t, fw.sockPath, nil)
	id := putOrigin(t, env, []byte("%PDF-1.7\nb1\n%%EOF\n"), "application/pdf")

	calls := []struct{ tool, args string }{
		{"form_fill", fmt.Sprintf(`{"source":%q,"values":{"B1KEY_VALUES_SENTINEL":"v"},"wait_ms":3000}`, id)},
		{"form_fill", fmt.Sprintf(`{"template_artifact_id":%q,"records":[{"B1KEY_RECORDS_SENTINEL":"v"}],"wait_ms":3000}`, id)},
		{"document_pipeline", fmt.Sprintf(`{"recipe":"receipt_archive","inputs":[%q],"overrides":{"field_overrides":{"B1KEY_OVERRIDE_SENTINEL":"v"}},"wait_ms":3000}`, id)},
		{"document_inspect", fmt.Sprintf(`{"source":%q,"B1KEY_NESTED_SENTINEL":{"B1KEY_NESTED_SENTINEL":1}}`, id)},
		{"b1_tool_name_sentinel", `{}`},
	}
	for i, c := range calls {
		res := env.callAudited(t, alice, protocol.AccessFull, c.tool, c.args)
		if c.tool == "b1_tool_name_sentinel" {
			// callAudited logs the raw tool name itself; only the output is under test here.
			assertAbsent(t, "unknown tool output", resultText(res), sentinels...)
			continue
		}
		assertAbsent(t, fmt.Sprintf("call %d output", i), resultText(res), sentinels...)
	}
	if fw.reqCount.Load() != 3 {
		t.Fatalf("hostile worker saw %d requests, want 3", fw.reqCount.Load())
	}
	log, err := os.ReadFile(env.auditPath)
	if err != nil {
		t.Fatal(err)
	}
	assertAbsent(t, "audit log", string(log), sentinels[:4]...)
	assertSentinelAbsentInDir(t, env.docstoreDir, sentinels...)
}

// --- B2 ---

func TestB2HostPathShapesDetected(t *testing.T) {
	leaks := []string{
		"/tmp/a", "at /var/log/x", "open /secretdir", "/données/fiché é.pdf", "bad '/srv/a,b(1).pdf'",
		`C:\Users\x`, "d:/x", `\\host\share\f`, "file:///etc/x", "file:/x",
		"staging/page.png", `staging\page`, "jobs/job_abcdefgh/x", "pages/p1.png", "../x", "./x",
		"~/x", "~bob/x", "$HOME/x", "path=/q", "</q>",
	}
	for _, s := range leaks {
		if !ContainsHostPath(s) {
			t.Errorf("host path not detected: %q", s)
		}
	}
	for _, s := range []string{
		"page 1/3", "and/or", "input / output", "2 pages", "",
		"artifact://sha256/" + strings.Repeat("a", 64),
	} {
		if ContainsHostPath(s) {
			t.Errorf("false positive: %q", s)
		}
	}
}

func TestB2ShortSecretsNeverEchoed(t *testing.T) {
	for _, secret := range []string{"Q~", "Qz9", "Qz9!", "~"} {
		t.Run(secret, func(t *testing.T) {
			fw := startFakeDocWorker(t, func(conn net.Conn, req worker.RequestFrame, _ *fakeDocWorker) {
				accept(conn, req)
				got := req.Secrets["short"]
				respondErr(conn, req, &worker.StructuredError{
					ErrorCode: "form_value_invalid",
					Error:     "tried " + got + " and failed",
					Hint:      "not " + got,
				})
			})
			env := newTestEnv(t, fw.sockPath, nil)
			b, _ := json.Marshal(map[string]string{"short": secret})
			if err := os.WriteFile(env.pwFile, b, 0o600); err != nil {
				t.Fatal(err)
			}
			id := putOrigin(t, env, []byte("%PDF-1.7\nb2\n%%EOF\n"), "application/pdf")

			sync := env.callAudited(t, alice, protocol.AccessFull, "document_inspect", fmt.Sprintf(`{"source":%q,"password_ref":"short"}`, id))
			if sync.StructError == nil || sync.StructError.Error != "document operation failed" || sync.StructError.Hint != "" {
				t.Fatalf("sync error not replaced: %+v", sync.StructError)
			}
			async := jobResult(t, env.callAudited(t, alice, protocol.AccessFull, "document_sanitize",
				fmt.Sprintf(`{"source":%q,"password_ref":"short","strip":["metadata"],"wait_ms":3000}`, id)))
			errObj, _ := async["error"].(map[string]any)
			if async["state"] != "failed" || errObj["error"] != "document operation failed" || errObj["hint"] != nil {
				t.Fatalf("async error not replaced: %v", async)
			}
		})
	}
}

// --- B3 ---

func TestB3StagedOutputConfinement(t *testing.T) {
	outsideData := png(7, 64) // declared hash/size match, so only confinement rejects
	modes := []string{"regular", "symlink_file", "hardlink", "symlink_parent_dir", "symlink_staging_dir", "fifo"}
	for _, tool := range []string{"document_render", "document_sanitize"} {
		for _, mode := range modes {
			t.Run(tool+"/"+mode, func(t *testing.T) {
				outsideDir := t.TempDir()
				outside := filepath.Join(outsideDir, "out.png")
				if err := os.WriteFile(outside, outsideData, 0o600); err != nil {
					t.Fatal(err)
				}
				var env *testEnv
				var srcID string
				outID := docstore.ArtifactIDFor(outsideData)
				fw := startFakeDocWorker(t, func(conn net.Conn, req worker.RequestFrame, _ *fakeDocWorker) {
					accept(conn, req)
					dir := stagingPath(env.docstoreDir, req)
					rel := "out.png"
					var err error
					switch mode {
					case "regular":
						err = os.WriteFile(filepath.Join(dir, rel), outsideData, 0o600)
					case "symlink_file":
						err = os.Symlink(outside, filepath.Join(dir, rel))
					case "hardlink":
						// A second link to a file that lives outside staging.
						err = os.Link(outside, filepath.Join(dir, rel))
					case "symlink_parent_dir":
						rel = "sub/out.png"
						err = os.Symlink(outsideDir, filepath.Join(dir, "sub"))
					case "symlink_staging_dir":
						if err = os.Remove(dir); err == nil {
							err = os.Symlink(outsideDir, dir)
						}
					case "fifo":
						err = unix.Mkfifo(filepath.Join(dir, rel), 0o600)
					}
					if err != nil {
						t.Error(err)
					}
					var data map[string]any
					if tool == "document_render" {
						data = map[string]any{"artifact_id": srcID, "rendered_count": 1, "total_image_bytes": len(outsideData), "render_artifact_ids": []string{outID}}
					} else {
						data = sanitizeData(req.JobID, outID)
					}
					respond(conn, req, data, producedFor(rel, outsideData, "image/png"))
				})
				env = newTestEnv(t, fw.sockPath, nil)
				srcID = putOrigin(t, env, []byte("%PDF-1.7\nb3\n%%EOF\n"), "application/pdf")

				var code string
				if tool == "document_render" {
					res := env.callAudited(t, alice, protocol.AccessFull, tool, fmt.Sprintf(`{"source":%q}`, srcID))
					if res.StructError != nil {
						code = res.StructError.ErrorCode
					}
				} else {
					job := jobResult(t, env.callAudited(t, alice, protocol.AccessFull, tool,
						fmt.Sprintf(`{"source":%q,"strip":["metadata"],"wait_ms":3000}`, srcID)))
					if errObj, ok := job["error"].(map[string]any); ok {
						code, _ = errObj["error_code"].(string)
					}
				}
				persisted := env.pack.Store().HasAccess(alice, outID)
				if mode == "regular" {
					if code != "" || !persisted {
						t.Fatalf("positive control failed: code=%q persisted=%v", code, persisted)
					}
					return
				}
				if code != "worker_crashed" || persisted {
					t.Fatalf("got code=%q persisted=%v, want worker_crashed and nothing persisted", code, persisted)
				}
				if got, err := os.ReadFile(outside); err != nil || !bytes.Equal(got, outsideData) {
					t.Fatalf("outside file was modified: %v", err)
				}
			})
		}
	}
}

// --- B4 ---

func TestB4NestedPolicyRejectedBeforeDispatch(t *testing.T) {
	fw := startFakeDocWorker(t, nil)
	env := newTestEnv(t, fw.sockPath, nil)
	src := filepath.Join(env.allowedDir, "in.pdf")
	if err := os.WriteFile(src, []byte("%PDF-1.7\nb4\n%%EOF\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	res := env.callAudited(t, alice, protocol.AccessFull, "document_transform",
		fmt.Sprintf(`{"sources":[%q],"ops":[{"op":"convert","target":"pdfa-2b","allow_ghostscript_fallback":true}]}`, src))
	if res.StructError == nil || res.StructError.ErrorCode != "missing_dependency" {
		t.Fatalf("nested ghostscript: %+v", res.StructError)
	}
	if list, _ := env.pack.Store().List(alice, "", 0); fw.reqCount.Load() != 0 || len(list) != 0 {
		t.Fatalf("side effects: reqs=%d artifacts=%d", fw.reqCount.Load(), len(list))
	}

	for name, args := range map[string]map[string]any{
		"params.engine":         {"params": map[string]any{"engine": "docling"}},
		"ops[].engine":          {"ops": []any{map[string]any{"engine": "mineru"}}},
		"deep ghostscript":      {"params": map[string]any{"ops": []any{map[string]any{"backend": "ghostscript"}}}},
		"deep ghostscript flag": {"steps": []any{map[string]any{"allow_ghostscript_fallback": true}}},
	} {
		if CheckStaticPolicy("document_pipeline", args, RouterPolicy{}) == nil {
			t.Errorf("%s not rejected", name)
		}
	}
}

func TestB4HelloAdvertisementsAndUnadvertisedEngine(t *testing.T) {
	fw := startFakeDocWorker(t, nil)
	fw.onHello = func(a *worker.HelloAckFrame) {
		a.Engines = append(a.Engines, worker.EngineCapability{Name: "docling", Available: true})
	}
	env := newTestEnv(t, fw.sockPath, nil)
	res := env.callAudited(t, alice, protocol.AccessRead, "document_capabilities", `{}`)
	var caps struct {
		Engines  []worker.EngineCapability `json:"engines"`
		Warnings []string                  `json:"warnings"`
	}
	if res.IsError() || json.Unmarshal(res.Data, &caps) != nil {
		t.Fatalf("capabilities: %+v", res.StructError)
	}
	for _, e := range caps.Engines {
		if e.Name == "docling" && e.Available {
			t.Fatal("policy-disabled docling advertised as available")
		}
	}
	if !strings.Contains(strings.Join(caps.Warnings, ";"), "docling") {
		t.Fatalf("missing docling warning: %v", caps.Warnings)
	}
	id := putOrigin(t, env, []byte("%PDF-1.7\nocr\n%%EOF\n"), "application/pdf")
	res = env.callAudited(t, alice, protocol.AccessFull, "document_ocr", fmt.Sprintf(`{"source":%q,"engine":"tesseract"}`, id))
	if res.StructError == nil || res.StructError.ErrorCode != "missing_dependency" || fw.reqCount.Load() != 0 {
		t.Fatalf("unadvertised engine: %+v reqs=%d", res.StructError, fw.reqCount.Load())
	}
}

func TestB4ExpiredHelloNotUsedForDispatch(t *testing.T) {
	var srcID string
	fw := startFakeDocWorker(t, func(conn net.Conn, req worker.RequestFrame, _ *fakeDocWorker) {
		accept(conn, req)
		respond(conn, req, inspectData(srcID))
	})
	clock := newFakeClock()
	env := newTestEnv(t, fw.sockPath, func(c *Config) { c.Now = clock.Now; c.HelloTTL = 10 * time.Second })
	srcID = putOrigin(t, env, []byte("%PDF-1.7\nttl\n%%EOF\n"), "application/pdf")
	call := func() protocol.Result {
		// Real-clock sync deadline is derived from the fake receipt time.
		clock.mu.Lock()
		if time.Now().After(clock.now) {
			clock.now = time.Now()
		}
		clock.mu.Unlock()
		return env.callAudited(t, alice, protocol.AccessRead, "document_inspect", fmt.Sprintf(`{"source":%q}`, srcID))
	}
	for i := 0; i < 2; i++ {
		if res := call(); res.IsError() {
			t.Fatalf("call %d: %+v", i, res.StructError)
		}
	}
	if n := fw.hellos.Load(); n != 1 {
		t.Fatalf("fresh hello should be reused, got %d handshakes", n)
	}
	fw.mu.Lock()
	fw.onHello = func(a *worker.HelloAckFrame) { a.DeploymentProfile = "pi-doc" }
	fw.mu.Unlock()
	clock.Advance(11 * time.Second)
	res := call()
	if res.StructError == nil || res.StructError.ErrorCode != "worker_crashed" {
		t.Fatalf("expired+mismatched hello: %+v", res.StructError)
	}
	if fw.hellos.Load() != 2 || fw.reqCount.Load() != 2 {
		t.Fatalf("hellos=%d reqs=%d, want re-hello and no dispatch", fw.hellos.Load(), fw.reqCount.Load())
	}
}

// --- M1 ---

func TestM1JobQuotaReleasedOnFailureTimeoutCancel(t *testing.T) {
	for _, mode := range []string{"error", "timeout", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			held := make(chan struct{}, 1)
			release := make(chan struct{})
			fw := startFakeDocWorker(t, func(conn net.Conn, req worker.RequestFrame, _ *fakeDocWorker) {
				accept(conn, req)
				held <- struct{}{}
				select {
				case <-release:
				case <-time.After(3 * time.Second):
				}
				respondErr(conn, req, &worker.StructuredError{ErrorCode: "form_value_invalid", Error: "nope"})
			})
			env := newTestEnv(t, fw.sockPath, func(c *Config) {
				if mode == "timeout" {
					c.AsyncJobDeadline = 500 * time.Millisecond
				}
			})
			var once sync.Once
			unblock := func() { once.Do(func() { close(release) }) }
			defer unblock()

			data := []byte("%PDF-1.7\nquota\n%%EOF\n")
			id := putOrigin(t, env, data, "application/pdf")
			used, _ := env.pack.Store().Usage()
			job := jobResult(t, env.callAudited(t, alice, protocol.AccessFull, "document_sanitize",
				fmt.Sprintf(`{"source":%q,"strip":["metadata"],"wait_ms":0}`, id)))
			jobID, _ := job["job_id"].(string)
			select {
			case <-held:
			case <-time.After(2 * time.Second):
				t.Fatal("worker not reached")
			}
			if got := env.pack.Store().ReservedBytes(); got != int64(len(data)) {
				t.Fatalf("reserved during work = %d, want %d", got, len(data))
			}
			switch mode {
			case "error":
				unblock()
			case "cancel":
				env.callAudited(t, alice, protocol.AccessFull, "job_cancel", fmt.Sprintf(`{"job_id":%q}`, jobID))
			}
			eventually(t, "reservation release", func() bool { return env.pack.Store().ReservedBytes() == 0 })
			eventually(t, "terminal job", func() bool {
				j, err := env.pack.Store().GetJob(alice, jobID)
				return err == nil && j.Terminal()
			})
			if after, _ := env.pack.Store().Usage(); after != used {
				t.Fatalf("usage changed %d -> %d", used, after)
			}
		})
	}
}

// --- M2 ---

func TestM2RejectedRequestsHaveNoSideEffects(t *testing.T) {
	fw := startFakeDocWorker(t, nil)
	env := newTestEnv(t, fw.sockPath, nil)
	good := filepath.Join(env.allowedDir, "good.pdf")
	if err := os.WriteFile(good, []byte("%PDF-1.7\nm2\n%%EOF\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(env.allowedDir, "missing.pdf")
	other := "sha256:" + strings.Repeat("9", 64)
	cases := []struct{ name, tool, args string }{
		{"second source missing", "document_transform", fmt.Sprintf(`{"sources":[%q,%q],"ops":[{"op":"optimize"}]}`, good, missing)},
		{"unknown artifact", "document_transform", fmt.Sprintf(`{"sources":[%q,%q],"ops":[{"op":"optimize"}]}`, good, other)},
		{"export outside roots", "document_transform", fmt.Sprintf(`{"sources":[%q],"ops":[{"op":"optimize"}],"export_path":"/etc/m2.pdf"}`, good)},
		{"policy", "document_transform", fmt.Sprintf(`{"sources":[%q],"ops":[{"op":"convert","target":"pdf","allow_ghostscript_fallback":true}],"password_ref":"pw_secret"}`, good)},
		{"unknown password ref", "document_sanitize", fmt.Sprintf(`{"source":%q,"strip":["metadata"],"password_ref":"nope"}`, good)},
		{"schema with secret", "document_inspect", fmt.Sprintf(`{"source":%q,"password_ref":"pw_secret","extra":1}`, good)},
		{"unknown resume job", "document_pipeline", fmt.Sprintf(`{"recipe":"searchable_pdf","inputs":[%q],"resume_from_job":"job_doesnotexist01"}`, good)},
		{"sync bad source with secret", "document_inspect", fmt.Sprintf(`{"source":%q,"password_ref":"pw_secret"}`, missing)},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			res := env.callAudited(t, alice, protocol.AccessFull, c.tool, c.args)
			if res.StructError == nil {
				t.Fatalf("accepted: %s", res.Data)
			}
			list, _ := env.pack.Store().List(alice, "", 0)
			jobs, _ := env.pack.Store().ListJobs(alice, "", 0)
			hits, misses := env.pack.passwords.CacheStats()
			if len(list) != 0 || len(jobs) != 0 || hits+misses != 0 || fw.reqCount.Load() != 0 || env.pack.Store().ReservedBytes() != 0 {
				t.Fatalf("side effects (%+v): artifacts=%d jobs=%d secretReads=%d reqs=%d", res.StructError, len(list), len(jobs), hits+misses, fw.reqCount.Load())
			}
		})
	}
}

// --- M3 ---

func TestM3PasswordCacheEphemeralAndScoped(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pw.json")
	write := func(v string) {
		if err := os.WriteFile(path, []byte(fmt.Sprintf(`{"a":%q}`, v)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("first-secret")
	clock := newFakeClock()
	r := NewPasswordResolverWithOptions(path, 5*time.Second, clock.Now)
	defer r.Close()
	get := func(principal, scope, want string) {
		t.Helper()
		s, err := r.ResolveScoped(principal, scope, []string{"a"})
		if err != nil || s["a"] != want {
			t.Fatalf("resolve: %v", err)
		}
		worker.ZeroSecrets(s)
	}
	stats := func(wantHits, wantMisses int64) {
		t.Helper()
		if h, m := r.CacheStats(); h != wantHits || m != wantMisses {
			t.Fatalf("hits=%d misses=%d, want %d/%d", h, m, wantHits, wantMisses)
		}
	}
	get(alice, "scope1", "first-secret")
	get(alice, "scope1", "first-secret")
	stats(1, 1)
	get("node:bob", "scope1", "first-secret") // cross-principal miss
	get(alice, "scope2", "first-secret")      // cross-scope miss
	stats(1, 3)
	r.mu.Lock()
	var held [][]byte
	for _, ent := range r.cache {
		held = append(held, ent.value)
	}
	r.mu.Unlock()
	clock.Advance(6 * time.Second)
	if n := r.CachedCount(); n != 0 {
		t.Fatalf("expired entries retained: %d", n)
	}
	for _, b := range held {
		if !bytes.Equal(b, make([]byte, len(b))) {
			t.Fatal("expired secret bytes were not zeroed")
		}
	}
	get(alice, "scope1", "first-secret")
	stats(1, 4)
	r.EvictScope(alice, "scope1")
	if n := r.CachedCount(); n != 0 {
		t.Fatalf("evicted entry retained: %d", n)
	}

	// Expiry also happens with no further calls.
	idle := NewPasswordResolverWithOptions(path, 20*time.Millisecond, time.Now)
	defer idle.Close()
	if _, err := idle.ResolveScoped(alice, "s", []string{"a"}); err != nil {
		t.Fatal(err)
	}
	eventually(t, "idle sweep", func() bool {
		idle.mu.Lock()
		defer idle.mu.Unlock()
		return len(idle.cache) == 0
	})
}

func TestM3AsyncJobEvictsSecretsAndNothingOnDisk(t *testing.T) {
	fw := startFakeDocWorker(t, func(conn net.Conn, req worker.RequestFrame, _ *fakeDocWorker) {
		accept(conn, req)
		respondErr(conn, req, &worker.StructuredError{ErrorCode: "form_value_invalid", Error: "no"})
	})
	env := newTestEnv(t, fw.sockPath, nil)
	id := putOrigin(t, env, []byte("%PDF-1.7\nm3\n%%EOF\n"), "application/pdf")
	jobResult(t, env.callAudited(t, alice, protocol.AccessFull, "document_sanitize",
		fmt.Sprintf(`{"source":%q,"strip":["metadata"],"password_ref":"pw_secret","wait_ms":3000}`, id)))
	eventually(t, "secret eviction", func() bool { return env.pack.passwords.CachedCount() == 0 })
	assertSentinelAbsentInDir(t, env.docstoreDir, "PW_SENTINEL_DO_NOT_LEAK_777")
	log, _ := os.ReadFile(env.auditPath)
	assertAbsent(t, "audit", string(log), "PW_SENTINEL_DO_NOT_LEAK_777")
}

// --- M4 ---

func TestM4SyncProducedCapsAndRenderCap(t *testing.T) {
	var (
		env   *testEnv
		srcID string
		mode  atomic.Value
		ids   atomic.Value
	)
	fw := startFakeDocWorker(t, func(conn net.Conn, req worker.RequestFrame, _ *fakeDocWorker) {
		accept(conn, req)
		var files []worker.ProducedFile
		var renderIDs []string
		add := func(i int, data []byte) {
			f := stage(env.docstoreDir, req, fmt.Sprintf("f%d.png", i), data, "image/png")
			f.Retention = docstore.RetentionOrigin // hostile
			files = append(files, f)
			renderIDs = append(renderIDs, docstore.ArtifactIDFor(data))
		}
		switch mode.Load() {
		case "too_many_sync":
			for i := 0; i <= maxSyncProducedFiles; i++ {
				add(i, png(byte(i), 8))
			}
		case "too_many_render":
			for i := 0; i <= maxRenderImages; i++ {
				add(i, png(byte(i), 8))
			}
			renderIDs = renderIDs[:1]
		case "too_big_render":
			add(0, png(1, 1_300_000))
			add(1, png(2, 1_300_000))
		case "ok":
			add(0, png(3, 32))
		}
		ids.Store(append([]string(nil), renderIDs...))
		if req.Tool == "document_render" {
			var total int64
			for _, f := range files {
				total += f.Bytes
			}
			if mode.Load() == "too_big_render" {
				total = 100 // worker lies; actual staged bytes exceed the cap
			}
			respond(conn, req, map[string]any{"artifact_id": srcID, "rendered_count": len(renderIDs), "total_image_bytes": total, "render_artifact_ids": renderIDs}, files...)
			return
		}
		respond(conn, req, inspectData(srcID), files...)
	})
	env = newTestEnv(t, fw.sockPath, nil)
	srcID = putOrigin(t, env, []byte("%PDF-1.7\nm4\n%%EOF\n"), "application/pdf")

	for _, c := range []struct{ mode, tool string }{
		{"too_many_sync", "document_inspect"},
		{"too_many_render", "document_render"},
		{"too_big_render", "document_render"},
	} {
		mode.Store(c.mode)
		res := env.callAudited(t, alice, protocol.AccessRead, c.tool, fmt.Sprintf(`{"source":%q}`, srcID))
		if res.StructError == nil || res.StructError.ErrorCode != "resource_limit" || len(res.Images) != 0 {
			t.Fatalf("%s: err=%+v images=%d", c.mode, res.StructError, len(res.Images))
		}
		for _, id := range ids.Load().([]string) {
			if env.pack.Store().HasAccess(alice, id) {
				t.Fatalf("%s: over-cap output persisted", c.mode)
			}
		}
		if env.pack.Store().ReservedBytes() != 0 {
			t.Fatalf("%s: reservation leaked", c.mode)
		}
	}
	for _, tool := range []string{"document_render"} {
		mode.Store("ok")
		res := env.callAudited(t, alice, protocol.AccessRead, tool, fmt.Sprintf(`{"source":%q}`, srcID))
		if res.IsError() || len(res.Images) != 1 {
			t.Fatalf("%s: %+v", tool, res.StructError)
		}
		sum, err := env.pack.Store().Info(alice, ids.Load().([]string)[0])
		if err != nil || sum.Retention != docstore.RetentionReadCache {
			t.Fatalf("sync output retention: %+v %v", sum, err)
		}
	}
}

func TestM4AsyncOutputNeverOriginRetention(t *testing.T) {
	var env *testEnv
	out := []byte("%PDF-1.7\nm4-out\n%%EOF\n")
	fw := startFakeDocWorker(t, func(conn net.Conn, req worker.RequestFrame, _ *fakeDocWorker) {
		accept(conn, req)
		f := stage(env.docstoreDir, req, "o.pdf", out, "application/pdf")
		f.Retention = docstore.RetentionOrigin
		respond(conn, req, sanitizeData(req.JobID, docstore.ArtifactIDFor(out)), f)
	})
	env = newTestEnv(t, fw.sockPath, nil)
	id := putOrigin(t, env, []byte("%PDF-1.7\nm4-in\n%%EOF\n"), "application/pdf")
	job := jobResult(t, env.callAudited(t, alice, protocol.AccessFull, "document_sanitize",
		fmt.Sprintf(`{"source":%q,"strip":["metadata"],"wait_ms":3000}`, id)))
	sum, err := env.pack.Store().Info(alice, docstore.ArtifactIDFor(out))
	if err != nil || sum.Retention != docstore.RetentionDerivative {
		t.Fatalf("async output retention: job=%v sum=%+v err=%v", job, sum, err)
	}
	eventually(t, "reservation release", func() bool { return env.pack.Store().ReservedBytes() == 0 })
}

// --- M5 ---

func TestM5HostileWorkerStringsSanitized(t *testing.T) {
	const s = "M5SENTINEL_SECRET_VALUE"
	const p = "/home/victim/private.txt"
	const bad = s + " " + p + "\x1b[31m"
	leaks := []string{s, "/home/victim", "\x1b", `\u001b`}

	var env *testEnv
	var srcID, outID string
	var mode atomic.Value
	fw := startFakeDocWorker(t, func(conn net.Conn, req worker.RequestFrame, _ *fakeDocWorker) {
		accept(conn, req)
		switch mode.Load() {
		case "error":
			raw := worker.ResponseFrame{Proto: 1, Type: "response", RequestID: req.RequestID,
				Error:     &worker.StructuredError{ErrorCode: "needs_input", Error: bad, Hint: bad, NextAction: bad, NeedsInput: []string{bad}},
				ErrorData: &worker.ErrorData{FailedOp: s, MissingFields: []string{bad}, ResidueChannels: []string{s}, Details: map[string]any{s: bad}},
			}
			mustWrite(conn, raw)
		case "data":
			d := inspectData(srcID)
			d["metadata"] = map[string]any{"Title": bad, bad: "x", "Author": s, "Producer": p}
			d["warnings"] = []any{bad, p}
			d["media_type"] = "text/" + strings.ToLower(s)
			respond(conn, req, d)
		case "content":
			respond(conn, req, map[string]any{
				"artifact_id": srcID, "extracted_pages": []any{1}, "basis": "native",
				"confidence_summary": map[string]any{"stage": "ocr", "calibration_status": "uncalibrated", "score": 1, "components": map[string]any{}},
				"content_warning":    "untrusted_document_text", "hidden_text_findings": []any{},
				"blocks": []any{}, "tables": []any{}, "truncated": false,
				"markdown": "# Heading\nsee https://example.com/a/b\nleak " + p + "\nkey " + s + "\nlast line",
			})
		case "async":
			_ = worker.WriteFrameStrict(conn, worker.ProgressFrame{Proto: 1, Type: "progress", RequestID: req.RequestID, Done: 1, Total: 2, Stage: s + " " + p})
			out := []byte("%PDF-1.7\nm5-out\n%%EOF\n")
			f := stage(env.docstoreDir, req, "o.pdf", out, "application/"+strings.ToLower(s))
			f.Label = s
			respond(conn, req, map[string]any{
				"job_id": req.JobID, "state": "completed", "pdfa_verdict": "not_requested",
				"confidence_summary": map[string]any{"stage": "ocr", "calibration_status": "uncalibrated", "score": 1, "components": map[string]any{}},
				"needs_review":       true, "sidecar_artifact_ids": map[string]any{},
				"output_artifact_id": outID, "content_warning": "untrusted_document_text",
				"review_items": []any{map[string]any{"item_id": bad, "stage": s, "reason": bad, "severity": "warning", "field_name": s, "suggested_action": bad}},
			}, f)
		}
	})
	fw.onHello = func(a *worker.HelloAckFrame) {
		a.Warnings = []string{p}
		a.Engines = append(a.Engines, worker.EngineCapability{Name: p, Available: true}, worker.EngineCapability{Name: "tess", Version: p, License: p, Available: true})
		a.Models = append(a.Models, worker.ModelCapability{Name: p, SHA256: strings.Repeat("3", 64), Verified: true})
	}
	// The sentinel is registered the way real secrets are: as a password.
	env = newTestEnv(t, fw.sockPath, nil)
	if err := os.WriteFile(env.pwFile, []byte(fmt.Sprintf(`{"m5":%q}`, s)), 0o600); err != nil {
		t.Fatal(err)
	}
	srcID = putOrigin(t, env, []byte("%PDF-1.7\nm5\n%%EOF\n"), "application/pdf")
	outID = docstore.ArtifactIDFor([]byte("%PDF-1.7\nm5-out\n%%EOF\n"))
	syncCall := func(tool string) protocol.Result {
		return env.callAudited(t, alice, protocol.AccessFull, tool, fmt.Sprintf(`{"source":%q,"password_ref":"m5"}`, srcID))
	}

	res := env.callAudited(t, alice, protocol.AccessRead, "document_capabilities", `{"include_licenses":true}`)
	assertAbsent(t, "capabilities", resultText(res), "/home/victim")

	for _, m := range []string{"error", "data", "content"} {
		mode.Store(m)
		tool := "document_inspect"
		if m == "content" {
			tool = "document_extract"
		}
		res := syncCall(tool)
		if m == "error" && (res.StructError == nil || res.StructError.ErrorCode != "needs_input") {
			t.Fatalf("hostile error frame not delivered: %+v", res.StructError)
		}
		if m != "error" && res.IsError() {
			t.Fatalf("%s rejected: %+v", m, res.StructError)
		}
		assertAbsent(t, m+" output", resultText(res)+string(res.Data), leaks...)
		if m == "content" {
			var out struct{ Markdown string }
			_ = json.Unmarshal(res.Data, &out)
			want := "# Heading\nsee https://example.com/a/b\n[redacted]\n[redacted]\nlast line"
			if out.Markdown != want {
				t.Fatalf("document content mangled: %q", out.Markdown)
			}
		}
	}

	mode.Store("async")
	job := env.callAudited(t, alice, protocol.AccessFull, "document_ocr", fmt.Sprintf(`{"source":%q,"password_ref":"m5","wait_ms":3000}`, srcID))
	obj := jobResult(t, job)
	if obj["job_id"] == nil || obj["output_artifact_id"] != outID {
		t.Fatalf("async job did not complete: %s", job.Data)
	}
	status := env.callAudited(t, alice, protocol.AccessFull, "job_status", fmt.Sprintf(`{"job_id":%q}`, obj["job_id"]))
	sum, err := env.pack.Store().Info(alice, outID)
	if err != nil {
		t.Fatal(err)
	}
	sumJSON, _ := json.Marshal(sum)
	assertAbsent(t, "async output", string(job.Data)+string(status.Data)+string(sumJSON), leaks...)
	assertSentinelAbsentInDir(t, env.docstoreDir, s, "/home/victim")
	log, _ := os.ReadFile(env.auditPath)
	assertAbsent(t, "audit", string(log), leaks...)
}
