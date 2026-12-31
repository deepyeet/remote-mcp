//go:build linux

package docpack

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/deepyeet/remote-mcp/internal/docstore"
	"github.com/deepyeet/remote-mcp/internal/protocol"
	"github.com/deepyeet/remote-mcp/internal/server"
	"github.com/deepyeet/remote-mcp/internal/worker"
	"golang.org/x/sys/unix"
)

type fakeDocWorker struct {
	sockPath string
	ln       net.Listener
	wg       sync.WaitGroup

	mu        sync.Mutex
	cancels   []worker.CancelFrame
	cancelCh  chan worker.CancelFrame
	reqCount  atomic.Int64
	onRequest func(conn net.Conn, req worker.RequestFrame, fw *fakeDocWorker)

	hellos  atomic.Int64
	onHello func(*worker.HelloAckFrame) // guarded by mu
}

func startFakeDocWorker(t *testing.T, onRequest func(conn net.Conn, req worker.RequestFrame, fw *fakeDocWorker)) *fakeDocWorker {
	t.Helper()
	dir, err := os.MkdirTemp("", "rmcp-dpw-*")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sockPath := filepath.Join(dir, "doc-worker.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	fw := &fakeDocWorker{
		sockPath:  sockPath,
		ln:        ln,
		cancelCh:  make(chan worker.CancelFrame, 32),
		onRequest: onRequest,
	}
	fw.wg.Add(1)
	go func() {
		defer fw.wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			fw.wg.Add(1)
			go func(c net.Conn) {
				defer fw.wg.Done()
				defer func() { _ = c.Close() }()
				fw.handleConn(c)
			}(conn)
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		fw.wg.Wait()
	})
	return fw
}

func (fw *fakeDocWorker) handleConn(conn net.Conn) {
	frame, err := worker.ReadFrameStrict(conn)
	if err != nil {
		return
	}
	switch f := frame.(type) {
	case worker.HelloFrame:
		fw.hellos.Add(1)
		ack := worker.HelloAckFrame{
			Proto:             1,
			Type:              "hello_ack",
			WorkerVersion:     "0.1.0-fake",
			ImageDigest:       "sha256:" + strings.Repeat("1", 64),
			DeploymentProfile: "vm-doc",
			Arch:              "amd64",
			HeavySlots:        1,
			LightSlots:        2,
			Engines:           []worker.EngineCapability{{Name: "pikepdf", Version: "9.0", Available: true, License: "MPL-2.0"}},
			Models:            []worker.ModelCapability{{Name: "docaligner-lcnet100", SHA256: strings.Repeat("2", 64), Verified: true, License: "Apache-2.0"}},
			Warnings:          []string{},
		}
		fw.mu.Lock()
		if fw.onHello != nil {
			fw.onHello(&ack)
		}
		fw.mu.Unlock()
		_ = worker.WriteFrameStrict(conn, ack)
	case worker.HealthFrame:
		_ = worker.WriteFrameStrict(conn, worker.HealthAckFrame{
			Proto: 1, Type: "health_ack", OK: true,
			HeavyBusy: 0, HeavySlots: 1, LightBusy: 0, LightSlots: 2,
		})
	case worker.CancelFrame:
		fw.mu.Lock()
		fw.cancels = append(fw.cancels, f)
		fw.mu.Unlock()
		select {
		case fw.cancelCh <- f:
		default:
		}
	case worker.RequestFrame:
		fw.reqCount.Add(1)
		if fw.onRequest != nil {
			fw.onRequest(conn, f, fw)
		}
	}
}

type testEnv struct {
	baseDir     string
	docstoreDir string
	allowedDir  string
	exportDir   string
	pwFile      string
	auditPath   string
	audit       *server.Audit
	pack        *Pack
}

func newTestEnv(t *testing.T, sockPath string, mutate func(*Config)) *testEnv {
	t.Helper()
	base := t.TempDir()
	if err := os.Chmod(base, 0o700); err != nil {
		t.Fatal(err)
	}
	ds := filepath.Join(base, "docstore")
	allowed := filepath.Join(base, "allowed")
	export := filepath.Join(base, "export")
	for _, d := range []string{ds, allowed, export} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	auditPath := filepath.Join(base, "audit.jsonl")
	audit, err := server.OpenAudit(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = audit.Close() })

	pwFile := filepath.Join(base, "doc-passwords.json")
	if err := os.WriteFile(pwFile, []byte(`{"pw_secret":"PW_SENTINEL_DO_NOT_LEAK_777"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := Config{
		DeploymentProfile:      protocol.ProfileVMDoc,
		ArtifactVisibility:     docstore.VisibilityPrincipal,
		WorkerSocket:           sockPath,
		DocstoreDir:            ds,
		AllowedRoots:           []string{allowed},
		ExportRoots:            []string{export},
		PasswordRefsFile:       pwFile,
		MaxInputBytes:          10 << 20,
		MaxDocstoreBytes:       64 << 20,
		MaxPrincipalBytes:      64 << 20,
		MaxJobOutputBytes:      16 << 20,
		HeavySlots:             1,
		LightSlots:             2,
		MaxLightQueue:          16,
		MaxHeavyQueue:          16,
		SyncTimeoutMs:          5000,
		MaxWaitMs:              5000,
		MinSyncRemaining:       100 * time.Millisecond,
		WorkerDialTimeout:      300 * time.Millisecond,
		WorkerHandshakeTimeout: 1 * time.Second,
		WorkerReadDeadline:     2 * time.Second,
		WorkerCancelTimeout:    1 * time.Second,
		ProgressMinInterval:    50 * time.Millisecond,
		Audit:                  audit.Event,
	}
	if mutate != nil {
		mutate(&cfg)
	}
	p, err := Open(cfg)
	if err != nil {
		t.Fatalf("Open docpack: %v", err)
	}
	t.Cleanup(func() { _ = p.Close() })
	return &testEnv{
		baseDir:     base,
		docstoreDir: ds,
		allowedDir:  allowed,
		exportDir:   export,
		pwFile:      pwFile,
		auditPath:   auditPath,
		audit:       audit,
		pack:        p,
	}
}

func (e *testEnv) callAudited(t *testing.T, principal string, access protocol.DocumentAccess, tool string, rawArgs string) protocol.Result {
	t.Helper()
	res, err := e.pack.Call(context.Background(), principal, access, tool, json.RawMessage(rawArgs))
	if err != nil {
		t.Fatalf("Call(%s) returned Go error: %v", tool, err)
	}
	fields := map[string]any{
		"principal": principal,
		"tool":      tool,
		"args":      server.SummarizeDocumentArgs(json.RawMessage(rawArgs)),
		"ok":        !res.IsError(),
	}
	if res.StructError != nil {
		fields["error_code"] = server.SanitizeAuditErrorCode(res.StructError.ErrorCode)
	}
	e.audit.Event("tool_call", fields)
	return res
}

func assertSentinelAbsentInDir(t *testing.T, dir string, sentinels ...string) {
	t.Helper()
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		data, rerr := os.ReadFile(path)
		if rerr != nil {
			return nil
		}
		for _, s := range sentinels {
			if bytes.Contains(data, []byte(s)) {
				t.Fatalf("sentinel %q leaked on disk in %s", s, path)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func sha256Of(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func TestOpenat2RootsAdversarial(t *testing.T) {
	// Root-is-home and /etc must be rejected by OpenRoots itself.
	u, err := user.LookupId(strconv.Itoa(os.Geteuid()))
	if err != nil {
		t.Fatal(err)
	}
	ds := t.TempDir()
	if _, err := OpenRoots(ds, []string{u.HomeDir}, nil); err == nil {
		t.Fatal("OpenRoots accepted home directory as allowed_root")
	}
	if _, err := OpenRoots(ds, []string{"/etc"}, nil); err == nil {
		t.Fatal("OpenRoots accepted /etc as allowed_root")
	}
	if _, err := OpenRoots(ds, []string{ds}, nil); err == nil {
		t.Fatal("OpenRoots accepted docstore_dir overlap")
	}

	// Setup valid roots + store.
	env := newTestEnv(t, filepath.Join(t.TempDir(), "absent.sock"), nil)

	// 1. Symlink inside allowed root pointing outside -> path_outside_roots, zero path echo.
	outsideSecret := filepath.Join(env.baseDir, "outside-secret.txt")
	if err := os.WriteFile(outsideSecret, []byte("OUTSIDE_SECRET"), 0o600); err != nil {
		t.Fatal(err)
	}
	symPath := filepath.Join(env.allowedDir, "sneaky.pdf")
	if err := os.Symlink(outsideSecret, symPath); err != nil {
		t.Fatal(err)
	}
	res := env.callAudited(t, "node:alice", protocol.AccessRead, "document_inspect", fmt.Sprintf(`{"source":%q}`, symPath))
	if res.StructError == nil || res.StructError.ErrorCode != "path_outside_roots" {
		t.Fatalf("symlink ingest: got %+v, want path_outside_roots", res.StructError)
	}
	if strings.Contains(res.StructError.Error, env.baseDir) || strings.Contains(res.StructError.Error, "outside-secret") {
		t.Fatalf("error echoed resolved path: %+v", res.StructError)
	}

	// 2. Hardlink (nlink > 1) rejected when allow_hardlinks=false.
	orig := filepath.Join(env.allowedDir, "orig.pdf")
	link := filepath.Join(env.allowedDir, "hard.pdf")
	if err := os.WriteFile(orig, []byte("%PDF-1.7\n%%EOF\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(orig, link); err != nil {
		t.Fatal(err)
	}
	res = env.callAudited(t, "node:alice", protocol.AccessRead, "document_inspect", fmt.Sprintf(`{"source":%q}`, link))
	if res.StructError == nil || res.StructError.ErrorCode != "path_outside_roots" {
		t.Fatalf("hardlink ingest: got %+v, want path_outside_roots", res.StructError)
	}
	// Remove extra link; now nlink == 1 passes preflight and fails at
	// worker_unavailable BEFORE ingest: a rejected sync request has
	// no side effects (M2 round 2).
	_ = os.Remove(link)
	res = env.callAudited(t, "node:alice", protocol.AccessRead, "document_inspect", fmt.Sprintf(`{"source":%q}`, orig))
	if res.StructError == nil || res.StructError.ErrorCode != "worker_unavailable" {
		t.Fatalf("regular nlink==1 should reach worker_unavailable: got %+v", res.StructError)
	}
	origID := "sha256:" + sha256Of([]byte("%PDF-1.7\n%%EOF\n"))
	if _, err := env.pack.Store().Info("node:alice", origID); err == nil {
		t.Fatal("worker_unavailable sync request ingested its source")
	}

	// 3. FIFO (non-regular) must NOT hang (O_NONBLOCK) and must fail with validation_failed.
	fifoPath := filepath.Join(env.allowedDir, "pipe.fifo")
	if err := unix.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan protocol.Result, 1)
	go func() {
		done <- env.callAudited(t, "node:alice", protocol.AccessRead, "document_inspect", fmt.Sprintf(`{"source":%q}`, fifoPath))
	}()
	select {
	case r := <-done:
		if r.StructError == nil || r.StructError.ErrorCode != "validation_failed" {
			t.Fatalf("FIFO ingest: got %+v, want validation_failed", r.StructError)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("FIFO ingest hung (O_NONBLOCK missing!)")
	}
}

func TestCA1GateRejectsExtraAndSecretArgsWithZeroSideEffects(t *testing.T) {
	fw := startFakeDocWorker(t, func(conn net.Conn, req worker.RequestFrame, _ *fakeDocWorker) {
		t.Errorf("worker should never be invoked for C-A1 rejected call: %+v", req)
	})
	env := newTestEnv(t, fw.sockPath, nil)

	regFile := filepath.Join(env.allowedDir, "doc.pdf")
	if err := os.WriteFile(regFile, []byte("%PDF-1.7\nhello\n%%EOF\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name string
		tool string
		args string
	}{
		{"extra field on inspect", "document_inspect", fmt.Sprintf(`{"source":%q,"undeclared_extra":true}`, regFile)},
		{"inline password key", "document_inspect", fmt.Sprintf(`{"source":%q,"password":"MY_INLINE_SECRET"}`, regFile)},
		{"duplicate JSON key", "document_capabilities", `{"include_models":true,"include_models":false}`},
		{"extra field on async", "document_sanitize", fmt.Sprintf(`{"source":%q,"strip":["metadata"],"api_key":"SECRET"}`, regFile)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := env.callAudited(t, "node:alice", protocol.AccessFull, tc.tool, tc.args)
			if res.StructError == nil || res.StructError.ErrorCode != "validation_failed" {
				t.Fatalf("expected validation_failed, got %+v", res)
			}
		})
	}
	// Verify ZERO side effects: nothing ingested, no jobs created, worker never called.
	if fw.reqCount.Load() != 0 {
		t.Fatalf("worker received %d calls despite C-A1 rejects", fw.reqCount.Load())
	}
	arts, _ := env.pack.Store().List("node:alice", "", 0)
	if len(arts) != 0 {
		t.Fatalf("C-A1 rejected calls ingested %d artifacts", len(arts))
	}
	jobs, _ := env.pack.Store().ListJobs("node:alice", "", 0)
	if len(jobs) != 0 {
		t.Fatalf("C-A1 rejected calls created %d jobs", len(jobs))
	}
}

func TestCA2FormFieldSentinelsNeverLeakInAuditErrorOrDisk(t *testing.T) {
	const (
		sentinelVal = "CA2_FORM_PASS_SENTINEL_9911"
		sentinelOvr = "CA2_OVERRIDE_SENTINEL_8822"
	)
	fw := startFakeDocWorker(t, func(conn net.Conn, req worker.RequestFrame, _ *fakeDocWorker) {
		_ = worker.WriteFrameStrict(conn, worker.AcceptedFrame{Proto: 1, Type: "accepted", RequestID: req.RequestID, Slot: req.Slot})
		// Deliberately hostile worker echoing THIS call's form-field sentinel and a host path in error prose!
		leaked := sentinelVal
		if req.Tool == "document_pipeline" {
			leaked = sentinelOvr
		}
		_ = worker.WriteFrameStrict(conn, worker.ResponseFrame{
			Proto: 1, Type: "response", RequestID: req.RequestID,
			OK: false,
			Error: &worker.StructuredError{
				ErrorCode: "form_value_invalid",
				Error:     "bad value " + leaked + " at /home/agent/secret.pdf",
				Hint:      "remove " + leaked,
			},
		})
	})
	env := newTestEnv(t, fw.sockPath, nil)

	putRes, err := env.pack.Store().Put(docstore.PutRequest{
		Principal: "node:alice",
		Data:      []byte("%PDF-1.7\nform\n%%EOF\n"),
		MediaType: "application/pdf",
		Retention: docstore.RetentionOrigin,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. form_fill with sentinel in values["password"].
	res := env.callAudited(t, "node:alice", protocol.AccessFull, "form_fill", fmt.Sprintf(
		`{"source":%q,"values":{"password":%q},"wait_ms":3000}`,
		putRes.ArtifactID, sentinelVal,
	))
	if res.IsError() {
		t.Fatalf("form_fill submit failed unexpectedly: %+v", res.StructError)
	}
	if strings.Contains(string(res.Data), sentinelVal) || strings.Contains(string(res.Data), "/home/agent") {
		t.Fatalf("form_fill output leaked sentinel/path: %s", string(res.Data))
	}

	// 2. document_pipeline with sentinel in overrides.field_overrides.
	res2 := env.callAudited(t, "node:alice", protocol.AccessFull, "document_pipeline", fmt.Sprintf(
		`{"recipe":"receipt_archive","inputs":[%q],"overrides":{"field_overrides":{"password":%q}},"wait_ms":3000}`,
		putRes.ArtifactID, sentinelOvr,
	))
	if res2.IsError() {
		t.Fatalf("document_pipeline submit failed unexpectedly: %+v", res2.StructError)
	}
	if strings.Contains(string(res2.Data), sentinelOvr) || strings.Contains(string(res2.Data), "/home/agent") {
		t.Fatalf("document_pipeline output leaked sentinel/path: %s", string(res2.Data))
	}

	// Verify audit log contains ZERO sentinels!
	auditBytes, err := os.ReadFile(env.auditPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{sentinelVal, sentinelOvr, "/home/agent"} {
		if bytes.Contains(auditBytes, []byte(s)) {
			t.Fatalf("audit log leaked %q:\n%s", s, string(auditBytes))
		}
	}
	// Verify entire docstore tree contains ZERO sentinels!
	assertSentinelAbsentInDir(t, env.docstoreDir, sentinelVal, sentinelOvr)
}

func TestPasswordsEphemeralUDSOnlyHotReloadAndTamperRejection(t *testing.T) {
	const pw1 = "PW_SENTINEL_DO_NOT_LEAK_777"
	const pw2 = "PW_ROTATED_SENTINEL_888"

	var gotSyncSecret, gotAsyncSecret atomic.Value
	fw := startFakeDocWorker(t, func(conn net.Conn, req worker.RequestFrame, _ *fakeDocWorker) {
		_ = worker.WriteFrameStrict(conn, worker.AcceptedFrame{Proto: 1, Type: "accepted", RequestID: req.RequestID, Slot: req.Slot})
		if req.Tool == "document_inspect" {
			gotSyncSecret.Store(req.Secrets["pw_secret"])
			aid := "sha256:" + sha256Of([]byte("%PDF-1.7\nenc\n%%EOF\n"))
			out, _ := json.Marshal(map[string]any{
				"artifact_id":       aid,
				"media_type":        "application/pdf",
				"bytes":             19,
				"page_count":        1,
				"doc_class":         "born_digital_pdf",
				"encrypted":         true,
				"has_forms":         false,
				"has_xfa":           false,
				"has_signatures":    false,
				"has_hidden_text":   false,
				"recommended_route": "extract_native",
				"pages_summary":     []any{},
				"metadata":          map[string]any{},
				"content_warning":   "untrusted_document_text",
				"warnings":          []string{},
			})
			_ = worker.WriteFrameStrict(conn, worker.ResponseFrame{
				Proto: 1, Type: "response", RequestID: req.RequestID, OK: true, Data: out,
			})
			return
		}
		if req.Tool == "document_sanitize" {
			gotAsyncSecret.Store(req.Secrets["pw_secret"])
			out, _ := json.Marshal(map[string]any{
				"job_id":             req.JobID,
				"state":              "completed",
				"removed_counts":     map[string]int{"metadata": 1},
				"remaining_warnings": []string{},
				"sanitize_note":      "sanitize_is_not_redaction",
			})
			_ = worker.WriteFrameStrict(conn, worker.ResponseFrame{
				Proto: 1, Type: "response", RequestID: req.RequestID, OK: true, Data: out,
			})
		}
	})
	env := newTestEnv(t, fw.sockPath, nil)

	putRes, err := env.pack.Store().Put(docstore.PutRequest{
		Principal: "node:alice",
		Data:      []byte("%PDF-1.7\nenc\n%%EOF\n"),
		MediaType: "application/pdf",
		Retention: docstore.RetentionOrigin,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Sync inspect with password_ref -> worker receives pw1 ephemerally.
	res := env.callAudited(t, "node:alice", protocol.AccessRead, "document_inspect", fmt.Sprintf(
		`{"source":%q,"password_ref":"pw_secret"}`, putRes.ArtifactID,
	))
	if res.IsError() {
		t.Fatalf("inspect with password_ref failed: %+v", res.StructError)
	}
	if gotSyncSecret.Load() != pw1 {
		t.Fatalf("worker got sync secret %v want %q", gotSyncSecret.Load(), pw1)
	}

	// Hot-reload password file (atomic rename with new mtime/ino).
	tmpPW := env.pwFile + ".new"
	if err := os.WriteFile(tmpPW, []byte(`{"pw_secret":"`+pw2+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmpPW, env.pwFile); err != nil {
		t.Fatal(err)
	}

	// Async sanitize with rotated password_ref -> worker receives pw2.
	res = env.callAudited(t, "node:alice", protocol.AccessFull, "document_sanitize", fmt.Sprintf(
		`{"source":%q,"strip":["metadata"],"password_ref":"pw_secret","wait_ms":3000}`, putRes.ArtifactID,
	))
	if res.IsError() {
		t.Fatalf("sanitize with password_ref failed: %+v", res.StructError)
	}
	if gotAsyncSecret.Load() != pw2 {
		t.Fatalf("worker got async secret %v want %q", gotAsyncSecret.Load(), pw2)
	}

	// Unknown password_ref -> structured error, zero ref-name echo!
	res = env.callAudited(t, "node:alice", protocol.AccessRead, "document_inspect", fmt.Sprintf(
		`{"source":%q,"password_ref":"unknown_secret_ref_name"}`, putRes.ArtifactID,
	))
	if res.StructError == nil || res.StructError.ErrorCode != "password_required" {
		t.Fatalf("unknown ref: got %+v want password_required", res.StructError)
	}
	if strings.Contains(res.StructError.Error, "unknown_secret_ref_name") {
		t.Fatalf("unknown ref error echoed ref name: %+v", res.StructError)
	}

	// Loose permissions (0644) on password_refs_file -> immediately rejected!
	if err := os.Chmod(env.pwFile, 0o644); err != nil {
		t.Fatal(err)
	}
	res = env.callAudited(t, "node:alice", protocol.AccessRead, "document_inspect", fmt.Sprintf(
		`{"source":%q,"password_ref":"pw_secret"}`, putRes.ArtifactID,
	))
	if res.StructError == nil || res.StructError.ErrorCode != "password_required" {
		t.Fatalf("0644 password file accepted: %+v", res)
	}

	// Scan entire docstore tree and audit log: neither pw1 nor pw2 may exist anywhere!
	assertSentinelAbsentInDir(t, env.docstoreDir, pw1, pw2)
	auditBytes, _ := os.ReadFile(env.auditPath)
	for _, s := range []string{pw1, pw2} {
		if bytes.Contains(auditBytes, []byte(s)) {
			t.Fatalf("audit log leaked password %q", s)
		}
	}
}

func TestExportOutputExistsAndSymlinkParent(t *testing.T) {
	exportedBytes := []byte("%PDF-1.7\ntransformed\n%%EOF\n")
	exportedHash := sha256Of(exportedBytes)

	var dsDir atomic.Value
	fw := startFakeDocWorker(t, func(conn net.Conn, req worker.RequestFrame, _ *fakeDocWorker) {
		_ = worker.WriteFrameStrict(conn, worker.AcceptedFrame{Proto: 1, Type: "accepted", RequestID: req.RequestID, Slot: req.Slot})
		// Stage output file under jobs/<job_id>/staging/out.pdf.
		stageFile := filepath.Join(dsDir.Load().(string), "jobs", req.JobID, "staging", "out.pdf")
		_ = os.WriteFile(stageFile, exportedBytes, 0o600)
		sz := int64(len(exportedBytes))
		out, _ := json.Marshal(map[string]any{
			"job_id":             req.JobID,
			"state":              "completed",
			"dry_run":            false,
			"output_artifact_id": "sha256:" + exportedHash,
			"page_count_before":  1,
			"page_count_after":   1,
			"bytes_before":       20,
			"bytes_after":        len(exportedBytes),
			"op_report":          []map[string]any{{"index": 0, "op": "rotate", "status": "applied"}},
		})
		_ = worker.WriteFrameStrict(conn, worker.ResponseFrame{
			Proto: 1, Type: "response", RequestID: req.RequestID, OK: true, Data: out,
			ProducedFiles: []worker.ProducedFile{{
				RelPath: "out.pdf", SHA256: exportedHash, Bytes: sz,
				MediaType: "application/pdf", Role: "output", Label: "out.pdf",
			}},
			ProducedTotalBytes: &sz,
		})
	})
	env := newTestEnv(t, fw.sockPath, nil)
	dsDir.Store(env.docstoreDir)

	putRes, err := env.pack.Store().Put(docstore.PutRequest{
		Principal: "node:alice",
		Data:      []byte("%PDF-1.7\norig\n%%EOF\n"),
		MediaType: "application/pdf",
		Retention: docstore.RetentionOrigin,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. First export succeeds and writes 0600 file.
	res := env.callAudited(t, "node:alice", protocol.AccessFull, "document_transform", fmt.Sprintf(
		`{"sources":[%q],"ops":[{"op":"rotate","pages":"1","angle":90}],"export_path":"sub/result.pdf","wait_ms":3000}`,
		putRes.ArtifactID,
	))
	if res.IsError() {
		t.Fatalf("first export failed: %+v", res.StructError)
	}
	var out1 map[string]any
	_ = json.Unmarshal(res.Data, &out1)
	if out1["state"] != "completed" || out1["exported_rel_path"] != "sub/result.pdf" {
		t.Fatalf("unexpected export output: %s", string(res.Data))
	}
	expFile := filepath.Join(env.exportDir, "sub", "result.pdf")
	fi, err := os.Stat(expFile)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("exported file stat=%v err=%v", fi, err)
	}

	// 2. Second export to same path MUST fail with output_exists at
	// preflight (before ingest/job creation) and never overwrite!
	if err := os.Chmod(expFile, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(expFile, []byte("DO_NOT_OVERWRITE"), 0o600); err != nil {
		t.Fatal(err)
	}
	jobsBefore, _ := env.pack.Store().ListJobs("node:alice", "", 0)
	res2 := env.callAudited(t, "node:alice", protocol.AccessFull, "document_transform", fmt.Sprintf(
		`{"sources":[%q],"ops":[{"op":"rotate","pages":"1","angle":90}],"export_path":"sub/result.pdf","wait_ms":3000}`,
		putRes.ArtifactID,
	))
	if res2.StructError == nil || res2.StructError.ErrorCode != "output_exists" {
		t.Fatalf("duplicate export should fail output_exists at preflight, got: %+v %s", res2.StructError, string(res2.Data))
	}
	if jobsAfter, _ := env.pack.Store().ListJobs("node:alice", "", 0); len(jobsAfter) != len(jobsBefore) {
		t.Fatal("duplicate export created a job before rejection")
	}
	kept, _ := os.ReadFile(expFile)
	if string(kept) != "DO_NOT_OVERWRITE" {
		t.Fatalf("existing export file was overwritten: %q", string(kept))
	}

	// 3. Symlink parent directory inside export_root -> path_outside_roots, nothing written!
	outsideDir := filepath.Join(env.baseDir, "outside-exp")
	_ = os.Mkdir(outsideDir, 0o700)
	_ = os.Symlink(outsideDir, filepath.Join(env.exportDir, "symparent"))
	res3 := env.callAudited(t, "node:alice", protocol.AccessFull, "document_transform", fmt.Sprintf(
		`{"sources":[%q],"ops":[{"op":"rotate","pages":"1","angle":90}],"export_path":"symparent/escape.pdf","wait_ms":3000}`,
		putRes.ArtifactID,
	))
	if res3.StructError == nil || res3.StructError.ErrorCode != "path_outside_roots" {
		t.Fatalf("symlink parent export should fail path_outside_roots at preflight, got: %+v %s", res3.StructError, string(res3.Data))
	}
	if _, err := os.Stat(filepath.Join(outsideDir, "escape.pdf")); !os.IsNotExist(err) {
		t.Fatal("symlink parent export escaped export_root!")
	}
}

func TestRenderImageCapAndCrossPrincipalIsolation(t *testing.T) {
	smallPNG := append([]byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}, bytes.Repeat([]byte{0}, 128)...)
	bigPNG := append([]byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}, bytes.Repeat([]byte{1}, 1_300_000)...) // 1.3 MB x 2 = 2.6 MB > 2.4 MiB

	var bigMode atomic.Bool
	var smallID, bigID string
	fw := startFakeDocWorker(t, func(conn net.Conn, req worker.RequestFrame, _ *fakeDocWorker) {
		_ = worker.WriteFrameStrict(conn, worker.AcceptedFrame{Proto: 1, Type: "accepted", RequestID: req.RequestID, Slot: req.Slot})
		var data []byte
		if bigMode.Load() {
			// Worker lies with small total_image_bytes, or declares valid <= cap, while actual blobs exceed 2.4 MiB!
			data, _ = json.Marshal(map[string]any{
				"artifact_id":         smallID,
				"rendered_count":      2,
				"total_image_bytes":   2000000,
				"render_artifact_ids": []string{bigID, bigID},
			})
		} else {
			data, _ = json.Marshal(map[string]any{
				"artifact_id":         smallID,
				"rendered_count":      1,
				"total_image_bytes":   len(smallPNG),
				"render_artifact_ids": []string{smallID},
			})
		}
		_ = worker.WriteFrameStrict(conn, worker.ResponseFrame{
			Proto: 1, Type: "response", RequestID: req.RequestID, OK: true, Data: data,
		})
	})
	env := newTestEnv(t, fw.sockPath, nil)

	p1, err := env.pack.Store().Put(docstore.PutRequest{
		Principal: "node:alice", Data: smallPNG, MediaType: "image/png", Retention: docstore.RetentionOrigin,
	})
	if err != nil {
		t.Fatal(err)
	}
	smallID = p1.ArtifactID
	p2, err := env.pack.Store().Put(docstore.PutRequest{
		Principal: "node:alice", Data: bigPNG, MediaType: "image/png", Retention: docstore.RetentionOrigin,
	})
	if err != nil {
		t.Fatal(err)
	}
	bigID = p2.ArtifactID

	// Small render succeeds with inline Image + ResourceLink.
	res := env.callAudited(t, "node:alice", protocol.AccessRead, "document_render", fmt.Sprintf(`{"source":%q}`, smallID))
	if res.IsError() || len(res.Images) != 1 || len(res.ResourceLinks) != 1 {
		t.Fatalf("small render failed: err=%+v imgs=%d links=%d", res.StructError, len(res.Images), len(res.ResourceLinks))
	}

	// Oversize render (>2.4 MiB actual bytes) MUST fail with resource_limit!
	bigMode.Store(true)
	res = env.callAudited(t, "node:alice", protocol.AccessRead, "document_render", fmt.Sprintf(`{"source":%q}`, smallID))
	if res.StructError == nil || res.StructError.ErrorCode != "resource_limit" {
		t.Fatalf("oversize render: got %+v want resource_limit", res.StructError)
	}

	// Cross-principal tool source access: Bob cannot read Alice's artifact_id!
	bigMode.Store(false)
	beforeReqs := fw.reqCount.Load()
	resBob := env.callAudited(t, "node:bob", protocol.AccessFull, "document_render", fmt.Sprintf(`{"source":%q}`, smallID))
	if resBob.StructError == nil || resBob.StructError.ErrorCode != "validation_failed" {
		t.Fatalf("bob cross-principal render: got %+v want validation_failed", resBob.StructError)
	}
	if fw.reqCount.Load() != beforeReqs {
		t.Fatal("cross-principal tool call reached worker")
	}
}

func TestWorkerAbsentDegradationAndAsyncLifecycle(t *testing.T) {
	// 1. Worker absent: Open succeeds, capabilities degrades honestly, artifact_manage & job_status work,
	// sync fails worker_unavailable, async fails job cleanly with worker_unavailable.
	env := newTestEnv(t, filepath.Join(t.TempDir(), "no-worker.sock"), nil)

	capRes := env.callAudited(t, "node:alice", protocol.AccessRead, "document_capabilities", `{}`)
	if capRes.IsError() {
		t.Fatalf("capabilities failed when worker absent: %+v", capRes.StructError)
	}
	var capObj map[string]any
	_ = json.Unmarshal(capRes.Data, &capObj)
	if capObj["worker_ok"] != false {
		t.Fatalf("expected worker_ok=false when absent, got %v", capObj["worker_ok"])
	}
	if strings.Contains(string(capRes.Data), env.baseDir) {
		t.Fatalf("capabilities leaked host path: %s", string(capRes.Data))
	}

	putRes, err := env.pack.Store().Put(docstore.PutRequest{
		Principal: "node:alice", Data: []byte("%PDF-1.7\nhello\n%%EOF\n"),
		MediaType: "application/pdf", Retention: docstore.RetentionOrigin,
	})
	if err != nil {
		t.Fatal(err)
	}

	// artifact_manage list / info / gc_cache / delete work offline.
	listRes := env.callAudited(t, "node:alice", protocol.AccessFull, "artifact_manage", `{"action":"list"}`)
	if listRes.IsError() {
		t.Fatalf("artifact_manage list failed: %+v", listRes.StructError)
	}
	infoRes := env.callAudited(t, "node:alice", protocol.AccessFull, "artifact_manage", fmt.Sprintf(`{"action":"info","artifact_id":%q}`, putRes.ArtifactID))
	if infoRes.IsError() {
		t.Fatalf("artifact_manage info failed: %+v", infoRes.StructError)
	}

	// Sync tool returns structured worker_unavailable.
	syncRes := env.callAudited(t, "node:alice", protocol.AccessRead, "document_inspect", fmt.Sprintf(`{"source":%q}`, putRes.ArtifactID))
	if syncRes.StructError == nil || syncRes.StructError.ErrorCode != "worker_unavailable" {
		t.Fatalf("absent worker sync: got %+v want worker_unavailable", syncRes.StructError)
	}

	// Async tool submits and transitions cleanly to failed/worker_unavailable.
	asyncRes := env.callAudited(t, "node:alice", protocol.AccessFull, "document_sanitize", fmt.Sprintf(
		`{"source":%q,"strip":["metadata"],"wait_ms":2000}`, putRes.ArtifactID,
	))
	if asyncRes.IsError() {
		t.Fatalf("async submit returned top-level error instead of job record: %+v", asyncRes.StructError)
	}
	var jobOut map[string]any
	_ = json.Unmarshal(asyncRes.Data, &jobOut)
	errObj, _ := jobOut["error"].(map[string]any)
	if jobOut["state"] != "failed" || errObj["error_code"] != "worker_unavailable" {
		t.Fatalf("absent worker async job: got %s", string(asyncRes.Data))
	}

	// job_cancel on already-terminal job returns already_terminal=true.
	cancelRes := env.callAudited(t, "node:alice", protocol.AccessFull, "job_cancel", fmt.Sprintf(`{"job_id":%q}`, jobOut["job_id"]))
	if cancelRes.IsError() {
		t.Fatalf("job_cancel failed: %+v", cancelRes.StructError)
	}
	var cancelObj map[string]any
	_ = json.Unmarshal(cancelRes.Data, &cancelObj)
	if cancelObj["already_terminal"] != true || cancelObj["state"] != "failed" {
		t.Fatalf("already_terminal cancel wrong: %s", string(cancelRes.Data))
	}

	// artifact_manage delete requires matching confirm_artifact_id.
	badDel := env.callAudited(t, "node:alice", protocol.AccessFull, "artifact_manage", fmt.Sprintf(
		`{"action":"delete","artifact_id":%q,"confirm_artifact_id":"sha256:%s"}`, putRes.ArtifactID, strings.Repeat("0", 64),
	))
	if badDel.StructError == nil || badDel.StructError.ErrorCode != "validation_failed" {
		t.Fatalf("mismatched confirm delete accepted: %+v", badDel)
	}
	goodDel := env.callAudited(t, "node:alice", protocol.AccessFull, "artifact_manage", fmt.Sprintf(
		`{"action":"delete","artifact_id":%q,"confirm_artifact_id":%q}`, putRes.ArtifactID, putRes.ArtifactID,
	))
	if goodDel.IsError() {
		t.Fatalf("valid delete failed: %+v", goodDel.StructError)
	}
}

func TestAsyncCancelWorkingAndCrashAndSyncDeadline(t *testing.T) {
	acceptedCh := make(chan string, 4)
	releaseWorker := make(chan struct{})
	var mode atomic.Int32 // 0=hold-until-cancel, 1=crash-eof, 2=sleep-sync

	fw := startFakeDocWorker(t, func(conn net.Conn, req worker.RequestFrame, s *fakeDocWorker) {
		_ = worker.WriteFrameStrict(conn, worker.AcceptedFrame{Proto: 1, Type: "accepted", RequestID: req.RequestID, Slot: req.Slot})
		switch mode.Load() {
		case 0:
			acceptedCh <- req.JobID
			select {
			case <-s.cancelCh:
			case <-releaseWorker:
			case <-time.After(3 * time.Second):
			}
		case 1:
			// Crash mid-job (EOF).
			return
		case 2:
			// Sleep past short sync deadline; wait only for THIS request's cancel.
			deadline := time.Now().Add(2 * time.Second)
			for time.Now().Before(deadline) {
				s.mu.Lock()
				cancelled := false
				for _, c := range s.cancels {
					if c.RequestID == req.RequestID {
						cancelled = true
						break
					}
				}
				s.mu.Unlock()
				if cancelled {
					return
				}
				time.Sleep(10 * time.Millisecond)
			}
		}
	})
	defer close(releaseWorker)

	env := newTestEnv(t, fw.sockPath, func(c *Config) {
		c.SyncTimeoutMs = 200
		c.MinSyncRemaining = 50 * time.Millisecond
	})
	putRes, err := env.pack.Store().Put(docstore.PutRequest{
		Principal: "node:alice", Data: []byte("%PDF-1.7\nwork\n%%EOF\n"),
		MediaType: "application/pdf", Retention: docstore.RetentionOrigin,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Cancel working async job after accepted.
	sub := env.callAudited(t, "node:alice", protocol.AccessFull, "document_sanitize", fmt.Sprintf(
		`{"source":%q,"strip":["metadata"],"wait_ms":0}`, putRes.ArtifactID,
	))
	var subObj map[string]any
	_ = json.Unmarshal(sub.Data, &subObj)
	jobID, _ := subObj["job_id"].(string)
	if jobID == "" {
		t.Fatalf("missing job_id: %s", string(sub.Data))
	}
	select {
	case got := <-acceptedCh:
		if got != jobID {
			t.Fatalf("accepted %q != %q", got, jobID)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("worker never sent accepted")
	}
	// Wait briefly until MarkWorking runs so isAccepted() is true.
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		j, _ := env.pack.Store().GetJob("node:alice", jobID)
		if j != nil && j.State == docstore.StateWorking {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	cRes := env.callAudited(t, "node:alice", protocol.AccessFull, "job_cancel", fmt.Sprintf(`{"job_id":%q,"reason":"user_stop"}`, jobID))
	var cObj map[string]any
	_ = json.Unmarshal(cRes.Data, &cObj)
	if cObj["state"] != "cancelled" || cObj["already_terminal"] != false || cObj["killed_worker_pg"] != true {
		t.Fatalf("working job cancel wrong: %s", string(cRes.Data))
	}

	// 2. Supervisor crash mid-job -> job transitions cleanly to failed/worker_crashed.
	mode.Store(1)
	crashRes := env.callAudited(t, "node:alice", protocol.AccessFull, "document_sanitize", fmt.Sprintf(
		`{"source":%q,"strip":["metadata"],"wait_ms":3000}`, putRes.ArtifactID,
	))
	var crashObj map[string]any
	_ = json.Unmarshal(crashRes.Data, &crashObj)
	errObj, _ := crashObj["error"].(map[string]any)
	if crashObj["state"] != "failed" || errObj["error_code"] != "worker_crashed" {
		t.Fatalf("crash mid-job wrong: %s", string(crashRes.Data))
	}

	// 3. Sync deadline timeout cancels worker cleanly.
	mode.Store(2)
	toRes := env.callAudited(t, "node:alice", protocol.AccessRead, "document_inspect", fmt.Sprintf(`{"source":%q}`, putRes.ArtifactID))
	if toRes.StructError == nil || toRes.StructError.ErrorCode != "timeout" {
		t.Fatalf("sync deadline timeout: got %+v want timeout", toRes.StructError)
	}
}

func TestCapabilitiesOnlineAndRouterPolicyAndRecordsCA2(t *testing.T) {
	const recSentinel = "CA2_RECORD_SECRET_5544"
	fw := startFakeDocWorker(t, func(conn net.Conn, req worker.RequestFrame, _ *fakeDocWorker) {
		_ = worker.WriteFrameStrict(conn, worker.AcceptedFrame{Proto: 1, Type: "accepted", RequestID: req.RequestID, Slot: req.Slot})
		_ = worker.WriteFrameStrict(conn, worker.ResponseFrame{
			Proto: 1, Type: "response", RequestID: req.RequestID,
			OK: false,
			Error: &worker.StructuredError{
				ErrorCode: "form_value_invalid",
				Error:     "failed on " + recSentinel,
			},
		})
	})
	env := newTestEnv(t, fw.sockPath, nil)

	// Online capabilities: worker_ok=true, licenses omitted by default, models included by default.
	capRes := env.callAudited(t, "node:alice", protocol.AccessRead, "document_capabilities", `{}`)
	if capRes.IsError() {
		t.Fatalf("online capabilities failed: %+v", capRes.StructError)
	}
	var capObj map[string]any
	_ = json.Unmarshal(capRes.Data, &capObj)
	if capObj["worker_ok"] != true {
		t.Fatalf("expected worker_ok=true, got %v", capObj["worker_ok"])
	}
	if strings.Contains(string(capRes.Data), "MPL-2.0") || strings.Contains(string(capRes.Data), env.baseDir) {
		t.Fatalf("capabilities leaked license or host path: %s", string(capRes.Data))
	}

	// Online capabilities with include_licenses=true, include_models=false.
	capRes2 := env.callAudited(t, "node:alice", protocol.AccessRead, "document_capabilities", `{"include_licenses":true,"include_models":false}`)
	if capRes2.IsError() {
		t.Fatalf("online capabilities 2 failed: %+v", capRes2.StructError)
	}
	if !strings.Contains(string(capRes2.Data), "MPL-2.0") {
		t.Fatalf("expected license when include_licenses=true: %s", string(capRes2.Data))
	}

	// C-A2 sentinel in form_fill.records[].
	putRes, err := env.pack.Store().Put(docstore.PutRequest{
		Principal: "node:alice", Data: []byte("%PDF-1.7\ntpl\n%%EOF\n"),
		MediaType: "application/pdf", Retention: docstore.RetentionOrigin,
	})
	if err != nil {
		t.Fatal(err)
	}
	recRes := env.callAudited(t, "node:alice", protocol.AccessFull, "form_fill", fmt.Sprintf(
		`{"template_artifact_id":%q,"records":[{"secret":%q}],"wait_ms":3000}`,
		putRes.ArtifactID, recSentinel,
	))
	if recRes.IsError() {
		t.Fatalf("form_fill records failed: %+v", recRes.StructError)
	}
	if strings.Contains(string(recRes.Data), recSentinel) {
		t.Fatalf("form_fill records leaked sentinel: %s", string(recRes.Data))
	}
	auditBytes, _ := os.ReadFile(env.auditPath)
	if bytes.Contains(auditBytes, []byte(recSentinel)) {
		t.Fatalf("audit leaked records sentinel")
	}
	assertSentinelAbsentInDir(t, env.docstoreDir, recSentinel)

	// Router policy: rapidocr_tiny rejected on ja/auto before worker dispatch.
	if se := CheckPolicy("document_ocr", map[string]any{
		"engine":    "rapidocr_tiny",
		"languages": []any{"ja", "en"},
	}, RouterPolicy{}, nil); se == nil || se.ErrorCode != "validation_failed" {
		t.Fatalf("rapidocr_tiny on ja not rejected: %+v", se)
	}
}

var _ = errors.New

// Coordinator regression (U1.3 verification): export_path is stripped
// before Submit, so the idempotency key must fold in the export target —
// same key + different export_path is a new job that actually exports,
// never a replay. Also every frozen pipeline recipe (incl.
// searchable_pdf) must be submittable through docstore.
func TestExportIdempotencyKeyAndFrozenRecipes(t *testing.T) {
	exportedBytes := []byte("%PDF-1.7\ntransformed\n%%EOF\n")
	exportedHash := sha256Of(exportedBytes)
	var dsDir atomic.Value
	fw := startFakeDocWorker(t, func(conn net.Conn, req worker.RequestFrame, _ *fakeDocWorker) {
		_ = worker.WriteFrameStrict(conn, worker.AcceptedFrame{Proto: 1, Type: "accepted", RequestID: req.RequestID, Slot: req.Slot})
		stageFile := filepath.Join(dsDir.Load().(string), "jobs", req.JobID, "staging", "out.pdf")
		_ = os.WriteFile(stageFile, exportedBytes, 0o600)
		sz := int64(len(exportedBytes))
		outMap := map[string]any{
			"job_id": req.JobID, "state": "completed", "dry_run": false,
			"output_artifact_id": "sha256:" + exportedHash,
			"page_count_before":  1, "page_count_after": 1,
			"bytes_before": 20, "bytes_after": len(exportedBytes),
			"op_report": []map[string]any{{"index": 0, "op": "rotate", "status": "applied"}},
		}
		if req.Tool == "document_pipeline" {
			outMap = map[string]any{
				"job_id": req.JobID, "state": "completed", "recipe": "searchable_pdf",
				"partial": false, "output_artifact_id": "sha256:" + exportedHash,
				"steps_done": 1, "steps_total": 1, "needs_review": false,
				"review_items": []any{}, "content_warning": "untrusted_document_text",
			}
		}
		out, _ := json.Marshal(outMap)
		_ = worker.WriteFrameStrict(conn, worker.ResponseFrame{
			Proto: 1, Type: "response", RequestID: req.RequestID, OK: true, Data: out,
			ProducedFiles: []worker.ProducedFile{{
				RelPath: "out.pdf", SHA256: exportedHash, Bytes: sz,
				MediaType: "application/pdf", Role: "output", Label: "out.pdf",
			}},
			ProducedTotalBytes: &sz,
		})
	})
	env := newTestEnv(t, fw.sockPath, nil)
	dsDir.Store(env.docstoreDir)
	putRes, err := env.pack.Store().Put(docstore.PutRequest{
		Principal: "node:alice", Data: []byte("%PDF-1.7\norig\n%%EOF\n"),
		MediaType: "application/pdf", Retention: docstore.RetentionOrigin,
	})
	if err != nil {
		t.Fatal(err)
	}
	call := func(tool, args string) map[string]any {
		t.Helper()
		res := env.callAudited(t, "node:alice", protocol.AccessFull, tool, args)
		if res.IsError() {
			t.Fatalf("%s failed: %+v", tool, res.StructError)
		}
		var out map[string]any
		if err := json.Unmarshal(res.Data, &out); err != nil {
			t.Fatalf("%s output: %v (%s)", tool, err, res.Data)
		}
		return out
	}
	a := call("document_transform", fmt.Sprintf(
		`{"sources":[%q],"ops":[{"op":"rotate","pages":"1","angle":90}],"export_path":"a.pdf","idempotency_key":"k1","wait_ms":3000}`, putRes.ArtifactID))
	b := call("document_transform", fmt.Sprintf(
		`{"sources":[%q],"ops":[{"op":"rotate","pages":"1","angle":90}],"export_path":"b.pdf","idempotency_key":"k1","wait_ms":3000}`, putRes.ArtifactID))
	if a["job_id"] == b["job_id"] || b["exported_rel_path"] != "b.pdf" || b["state"] != "completed" {
		t.Fatalf("same key + different export_path replayed instead of exporting: a=%v b=%v", a, b)
	}
	for _, name := range []string{"a.pdf", "b.pdf"} {
		if _, err := os.Stat(filepath.Join(env.exportDir, name)); err != nil {
			t.Fatalf("export %s missing: %v", name, err)
		}
	}
	// Replay with identical key+target returns the same job.
	c := call("document_transform", fmt.Sprintf(
		`{"sources":[%q],"ops":[{"op":"rotate","pages":"1","angle":90}],"export_path":"a.pdf","idempotency_key":"k1","wait_ms":3000}`, putRes.ArtifactID))
	if c["job_id"] != a["job_id"] {
		t.Fatalf("identical key+export_path did not replay: a=%v c=%v", a, c)
	}
	// Frozen recipe searchable_pdf submits (docstore validRecipes).
	p := call("document_pipeline", fmt.Sprintf(
		`{"recipe":"searchable_pdf","inputs":[%q],"wait_ms":3000}`, putRes.ArtifactID))
	if p["state"] != "completed" {
		t.Fatalf("searchable_pdf pipeline not completed: %v", p)
	}
}

// candidate_quads leaves ride ManifestLeaves
// and the candidate_quads/classical/docaligner keys are host
// generic vocabulary.
func TestCandidateQuadsLeaves(t *testing.T) {
	m := &docstore.Manifest{
		ReviewItems: []docstore.ReviewItem{{
			ItemID: "scan-0-1", Stage: "corners",
			Reason: "corner_disagreement", Severity: "blocking",
			CandidateQuads: json.RawMessage(
				`{"classical":[[10,10],[110,10],[110,210],[10,210]],` +
					`"docaligner":[[20,20],[120,20],[120,220],[20,220]]}`),
		}},
	}
	leaves := map[string]bool{}
	for _, leaf := range ManifestLeaves(m) {
		leaves[leaf] = true
	}
	for _, want := range []string{"classical", "docaligner", "120", "220"} {
		if !leaves[want] {
			t.Errorf("ManifestLeaves missing candidate_quads leaf %q", want)
		}
	}
	host := map[string]bool{}
	for _, leaf := range HostGenericLeaves(
		"scan_process", "", "job_12345678",
		docstore.ExecutedOn{DeploymentProfile: "vm-doc", Arch: "amd64"},
	) {
		host[leaf] = true
	}
	for _, want := range []string{"candidate_quads", "classical", "docaligner"} {
		if !host[want] {
			t.Errorf("HostGenericLeaves missing %q", want)
		}
	}
	// Sanitizer round-trip: a benign manifest keeps candidate_quads.
	san := NewSanitizer(nil)
	san.SanitizeManifest(m)
	if len(m.ReviewItems[0].CandidateQuads) == 0 {
		t.Fatal("SanitizeManifest dropped candidate_quads")
	}
}
