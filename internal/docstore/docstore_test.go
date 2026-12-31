package docstore

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/deepyeet/remote-mcp/internal/worker"
)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newFakeClock() *fakeClock {
	return &fakeClock{t: time.Date(2026, 12, 25, 5, 0, 0, 0, time.UTC)}
}
func (c *fakeClock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func openTemp(t *testing.T, cfg Config) (*Store, string, *fakeClock) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "docstore")
	clock := newFakeClock()
	cfg.Dir = dir
	if cfg.Now == nil {
		cfg.Now = clock.Now
	}
	s, err := Open(cfg)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s, dir, clock
}

func reopen(t *testing.T, dir string, cfg Config, clock *fakeClock) *Store {
	t.Helper()
	cfg.Dir = dir
	if cfg.Now == nil && clock != nil {
		cfg.Now = clock.Now
	}
	s, err := Open(cfg)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

const (
	alice = "node:alice.example.ts.net"
	bob   = "node:bob.example.ts.net"
)

func mustPut(t *testing.T, s *Store, principal string, data []byte, retention string) *PutResult {
	t.Helper()
	res, err := s.Put(PutRequest{Principal: principal, Data: data, MediaType: "application/pdf", Retention: retention})
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	return res
}

func TestOpenFlockModesAndReopen(t *testing.T) {
	s, dir, clock := openTemp(t, Config{})
	if fi, err := os.Stat(dir); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("root mode = %v, %v; want 0700", fi.Mode().Perm(), err)
	}
	if _, err := Open(Config{Dir: dir}); !errors.Is(err, ErrLocked) {
		t.Fatalf("second Open err = %v; want ErrLocked", err)
	}
	res := mustPut(t, s, alice, []byte("hello docstore"), RetentionOrigin)
	// State record mode 0600, blob 0400.
	hash, _ := hashOfArtifactID(res.ArtifactID)
	if fi, _ := os.Stat(s.grantPath(mustPH(t, alice), hash)); fi.Mode().Perm() != 0o600 {
		t.Fatalf("grant mode = %o; want 600", fi.Mode().Perm())
	}
	if fi, _ := os.Stat(s.blobPath(hash)); fi.Mode().Perm() != 0o400 {
		t.Fatalf("blob mode = %o; want 400", fi.Mode().Perm())
	}
	// Envelope on disk validates with the frozen gate.
	raw, err := os.ReadFile(s.grantPath(mustPH(t, alice), hash))
	if err != nil {
		t.Fatal(err)
	}
	if err := worker.ValidateStateRecordEnvelope(raw); err != nil {
		t.Fatalf("grant envelope invalid: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	s2 := reopen(t, dir, Config{}, clock)
	data, _, err := s2.Read(alice, res.ArtifactID)
	if err != nil || string(data) != "hello docstore" {
		t.Fatalf("Read after reopen = %q, %v", data, err)
	}
}

func mustPH(t *testing.T, principal string) string {
	t.Helper()
	ph, err := PrincipalHash(principal)
	if err != nil {
		t.Fatal(err)
	}
	return ph
}

func TestCorruptQuarantine(t *testing.T) {
	s, dir, clock := openTemp(t, Config{})
	good := mustPut(t, s, alice, []byte("good bytes"), RetentionOrigin)
	bad := mustPut(t, s, alice, []byte("bad bytes!"), RetentionOrigin)
	sub, err := s.Submit(SubmitRequest{Principal: alice, Tool: "document_ocr", Args: map[string]any{"source": good.ArtifactID}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.MarkWorking(sub.Job.JobID); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	// Corrupt the bad grant (CRC mismatch) and truncate the job record.
	badHash, _ := hashOfArtifactID(bad.ArtifactID)
	grantFile := filepath.Join(dir, "state", "grants", mustPH(t, alice), badHash+".json")
	raw, _ := os.ReadFile(grantFile)
	raw = bytes.Replace(raw, []byte("application/pdf"), []byte("application/pdX"), 1)
	if err := os.WriteFile(grantFile, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	jobFile := filepath.Join(dir, "state", "jobs", sub.Job.JobID+".json")
	if err := os.WriteFile(jobFile, []byte(`{"schema_version":1,`), 0o600); err != nil {
		t.Fatal(err)
	}

	s2 := reopen(t, dir, Config{}, clock)
	warnings := strings.Join(s2.Warnings(), "\n")
	if !strings.Contains(warnings, "quarantined") {
		t.Fatalf("warnings missing quarantine: %q", warnings)
	}
	entries, _ := os.ReadDir(filepath.Join(dir, "state", "corrupt"))
	if len(entries) != 2 {
		t.Fatalf("corrupt entries = %d; want 2 (%v)", len(entries), entries)
	}
	// Good artifact survives; corrupt grant grants nothing; job is gone
	// (quarantined), startup did not brick.
	if _, _, err := s2.Read(alice, good.ArtifactID); err != nil {
		t.Fatalf("good Read: %v", err)
	}
	if _, _, err := s2.Read(alice, bad.ArtifactID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("bad Read err = %v; want ErrNotFound", err)
	}
	if _, err := s2.GetJob(alice, sub.Job.JobID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("corrupt job err = %v; want ErrNotFound", err)
	}
	// Refcount-0 orphan blob from the quarantined grant is GC'd by reap.
	if _, unlinked, err := s2.ReapExpired(); err != nil || unlinked != 1 {
		t.Fatalf("ReapExpired unlinked = %d, %v; want 1", unlinked, err)
	}
}

func TestACLQuotaDedupDeleteRefcount(t *testing.T) {
	s, _, _ := openTemp(t, Config{MaxDocstoreBytes: 100, MaxPrincipalBytes: 60})
	data := bytes.Repeat([]byte("a"), 50)
	r1 := mustPut(t, s, alice, data, RetentionOrigin)
	// Knowing the hash grants bob nothing.
	if s.HasAccess(bob, r1.ArtifactID) {
		t.Fatal("bob has access without grant")
	}
	if _, err := s.Info(bob, r1.ArtifactID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("bob Info err = %v; want ErrNotFound (no oracle)", err)
	}
	// Same bytes for bob: deduped blob, but principal quota charges bob.
	r2 := mustPut(t, s, bob, data, RetentionOrigin)
	if !r2.Deduped || r2.ArtifactID != r1.ArtifactID {
		t.Fatalf("dedup = %+v", r2)
	}
	if used, _ := s.Usage(); used != 50 {
		t.Fatalf("used = %d; want 50 (shared blob counted once)", used)
	}
	// Principal quota: alice 50/60, another 20 unique bytes exceeds.
	if _, err := s.Put(PutRequest{Principal: alice, Data: bytes.Repeat([]byte("b"), 20), MediaType: "application/pdf"}); !errors.Is(err, ErrQuota) {
		t.Fatalf("principal quota err = %v; want ErrQuota", err)
	}
	// Docstore quota: carol fits principal (60) but 50+51 > 100 total.
	if _, err := s.Put(PutRequest{Principal: "node:carol", Data: bytes.Repeat([]byte("c"), 51), MediaType: "application/pdf"}); !errors.Is(err, ErrQuota) {
		t.Fatalf("docstore quota err = %v; want ErrQuota", err)
	}
	// Re-put same bytes for alice charges nothing new.
	if _, err := s.Put(PutRequest{Principal: alice, Data: data, MediaType: "application/pdf"}); err != nil {
		t.Fatalf("idempotent re-put: %v", err)
	}
	// Delete requires confirm == artifact_id.
	if _, err := s.Delete(alice, r1.ArtifactID, ArtifactIDFor([]byte("x"))); !errors.Is(err, ErrValidation) {
		t.Fatalf("confirm mismatch err = %v", err)
	}
	// Alice deletes: tombstone written, blob survives for bob.
	del, err := s.Delete(alice, r1.ArtifactID, r1.ArtifactID)
	if err != nil || !del.Deleted || del.BlobUnlinked {
		t.Fatalf("alice delete = %+v, %v", del, err)
	}
	tb, err := s.Tombstone(alice, r1.ArtifactID)
	if err != nil || tb.Reason != ReasonExplicitDelete || tb.BlobUnlinked {
		t.Fatalf("tombstone = %+v, %v", tb, err)
	}
	if _, _, err := s.Read(bob, r1.ArtifactID); err != nil {
		t.Fatalf("bob Read after alice delete: %v", err)
	}
	if used, _ := s.Usage(); used != 50 {
		t.Fatalf("used after alice delete = %d; want 50", used)
	}
	// Bob deletes: refcount 0, blob unlinked, bytes freed.
	del, err = s.Delete(bob, r1.ArtifactID, r1.ArtifactID)
	if err != nil || !del.BlobUnlinked || del.FreedBytes != 50 {
		t.Fatalf("bob delete = %+v, %v", del, err)
	}
	if used, _ := s.Usage(); used != 0 {
		t.Fatalf("used after bob delete = %d; want 0", used)
	}
	if _, err := s.Delete(bob, r1.ArtifactID, r1.ArtifactID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("double delete err = %v; want ErrNotFound", err)
	}
}

func TestRetentionReapAndPin(t *testing.T) {
	s, _, clock := openTemp(t, Config{})
	cache := mustPut(t, s, alice, []byte("cache"), RetentionReadCache)
	preview := mustPut(t, s, alice, []byte("preview"), RetentionEphemeralSensitive)
	deriv := mustPut(t, s, alice, []byte("derivative"), RetentionDerivative)
	origin := mustPut(t, s, alice, []byte("origin"), RetentionOrigin)
	if _, err := s.Pin(alice, deriv.ArtifactID, true); err != nil {
		t.Fatal(err)
	}
	clock.Advance(2 * time.Hour)
	reaped, unlinked, err := s.ReapExpired()
	if err != nil || reaped != 2 || unlinked != 2 {
		t.Fatalf("reap 2h = %d/%d, %v; want 2/2", reaped, unlinked, err)
	}
	for _, gone := range []string{cache.ArtifactID, preview.ArtifactID} {
		if _, err := s.Info(alice, gone); !errors.Is(err, ErrNotFound) {
			t.Fatalf("expired %s still visible", gone)
		}
		if tb, err := s.Tombstone(alice, gone); err != nil || tb.Reason != ReasonTTLReap {
			t.Fatalf("ttl tombstone = %+v, %v", tb, err)
		}
	}
	clock.Advance(30 * 24 * time.Hour)
	if reaped, _, err := s.ReapExpired(); err != nil || reaped != 0 {
		t.Fatalf("reap 30d = %d, %v; pinned derivative + origin must survive", reaped, err)
	}
	if _, err := s.Info(alice, deriv.ArtifactID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Info(alice, origin.ArtifactID); err != nil {
		t.Fatal(err)
	}
	// Unpin restarts derivative TTL.
	if _, err := s.Pin(alice, deriv.ArtifactID, false); err != nil {
		t.Fatal(err)
	}
	clock.Advance(8 * 24 * time.Hour)
	if reaped, _, _ := s.ReapExpired(); reaped != 1 {
		t.Fatalf("reap after unpin+8d = %d; want 1", reaped)
	}
}

func TestInstanceVisibility(t *testing.T) {
	s, _, _ := openTemp(t, Config{Visibility: VisibilityInstance})
	r := mustPut(t, s, alice, []byte("shared"), RetentionOrigin)
	if _, _, err := s.Read(bob, r.ArtifactID); err != nil {
		t.Fatalf("instance visibility Read: %v", err)
	}
	// But bob still cannot delete alice's grant.
	if _, err := s.Delete(bob, r.ArtifactID, r.ArtifactID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("bob delete err = %v; want ErrNotFound", err)
	}
}

func TestSubmitIdempotencyCanonical(t *testing.T) {
	s, _, clock := openTemp(t, Config{})
	src := mustPut(t, s, alice, []byte("receipt"), RetentionOrigin)
	args := map[string]any{
		"source": "/home/agent/doc-inbox/receipt.jpg", "wait_ms": 5000, "_ack": true,
		"languages": []any{"ja", "en", "ja"}, "sidecars": []any{"txt", "json"},
	}
	resolved := map[string]string{"/home/agent/doc-inbox/receipt.jpg": src.ArtifactID}
	first, err := s.Submit(SubmitRequest{
		Principal: alice, Tool: "document_ocr", Args: args,
		ResolvedSources: resolved, IdempotencyKey: "ocr-1", Total: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if first.Replayed || first.Job.State != StateQueued || first.Job.Version != 1 {
		t.Fatalf("first = %+v", first.Job)
	}
	// Retry: different wait_ms/_ack, set order, source already artifact_id.
	retry, err := s.Submit(SubmitRequest{
		Principal: alice, Tool: "document_ocr",
		Args: map[string]any{
			"source": src.ArtifactID, "wait_ms": 0,
			"languages": []any{"en", "ja"}, "sidecars": []any{"json", "txt"},
		},
		IdempotencyKey: "ocr-1", Total: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !retry.Replayed || retry.Job.JobID != first.Job.JobID {
		t.Fatalf("retry = %+v replayed=%v; want same job", retry.Job, retry.Replayed)
	}
	// Same key, different args: conflict.
	if _, err := s.Submit(SubmitRequest{
		Principal: alice, Tool: "document_ocr",
		Args:           map[string]any{"source": src.ArtifactID, "languages": []any{"en"}},
		IdempotencyKey: "ocr-1",
	}); !errors.Is(err, ErrIdempotencyConflict) {
		t.Fatalf("conflict err = %v", err)
	}
	// Bob cannot submit against alice's artifact (ACL, no oracle), even
	// with the same idempotency key scope.
	if _, err := s.Submit(SubmitRequest{
		Principal: bob, Tool: "document_ocr",
		Args:           map[string]any{"source": src.ArtifactID, "languages": []any{"en", "ja"}, "sidecars": []any{"json", "txt"}},
		IdempotencyKey: "ocr-1",
	}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("bob submit against alice artifact err = %v; want ErrNotFound", err)
	}
	// Once bob has his own grant for the same bytes, the same key under
	// his principal is a different scope and creates his own job.
	mustPut(t, s, bob, []byte("receipt"), RetentionOrigin)
	other, err := s.Submit(SubmitRequest{
		Principal: bob, Tool: "document_ocr",
		Args:           map[string]any{"source": src.ArtifactID, "languages": []any{"en", "ja"}, "sidecars": []any{"json", "txt"}},
		IdempotencyKey: "ocr-1",
	})
	if err != nil || other.Replayed || other.Job.JobID == first.Job.JobID {
		t.Fatalf("other principal = %+v, %v", other, err)
	}
	// Unresolved host path fails closed.
	if _, err := s.Submit(SubmitRequest{
		Principal: alice, Tool: "document_ocr",
		Args: map[string]any{"source": "/etc/passwd"},
	}); !errors.Is(err, ErrValidation) {
		t.Fatalf("unresolved source err = %v; want ErrValidation", err)
	}
	// After 24h the pointer expires and the key may be reused.
	clock.Advance(25 * time.Hour)
	fresh, err := s.Submit(SubmitRequest{
		Principal: alice, Tool: "document_ocr",
		Args:           map[string]any{"source": src.ArtifactID, "languages": []any{"en"}},
		IdempotencyKey: "ocr-1",
	})
	if err != nil || fresh.Replayed || fresh.Job.JobID == first.Job.JobID {
		t.Fatalf("after expiry = %+v, %v", fresh, err)
	}
}

func pipelineResult(jobID string) json.RawMessage {
	return json.RawMessage(fmt.Sprintf(`{"job_id":%q,"state":"completed","recipe":"receipt_archive","partial":false,"steps_done":1,"steps_total":1,"needs_review":false,"review_items":[],"content_warning":"untrusted_document_text"}`, jobID))
}

func TestStateMachineTerminalImmutabilityAndProgress(t *testing.T) {
	s, _, clock := openTemp(t, Config{})
	src := mustPut(t, s, alice, []byte("in"), RetentionOrigin)
	sub, err := s.Submit(SubmitRequest{
		Principal: alice, Tool: "document_pipeline",
		Args:  map[string]any{"recipe": "receipt_archive", "inputs": []any{src.ArtifactID}},
		Total: 4,
	})
	if err != nil {
		t.Fatal(err)
	}
	jobID := sub.Job.JobID
	// queued -> completed is invalid; progress on queued is invalid.
	if _, err := s.Complete(jobID, CompleteRequest{Result: pipelineResult(jobID)}); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("queued complete err = %v", err)
	}
	if _, err := s.Progress(jobID, 1, 4, "x"); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("queued progress err = %v", err)
	}
	working, err := s.MarkWorking(jobID)
	if err != nil || working.Version != 2 || working.StartedAt == "" {
		t.Fatalf("working = %+v, %v", working, err)
	}
	if _, err := s.MarkWorking(jobID); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("double working err = %v", err)
	}
	// Progress coalescing: first flush persists, immediate second does not
	// bump version, FlushProgress does.
	p1, err := s.Progress(jobID, 1, 4, "step1")
	if err != nil {
		t.Fatal(err)
	}
	p2, err := s.Progress(jobID, 2, 4, "step2")
	if err != nil {
		t.Fatal(err)
	}
	if p2.Version != p1.Version {
		t.Fatalf("coalesced progress bumped version %d -> %d", p1.Version, p2.Version)
	}
	if err := s.FlushProgress(jobID); err != nil {
		t.Fatal(err)
	}
	flushed, _ := s.GetJob(alice, jobID)
	if flushed.Version != p1.Version+1 || flushed.Done != 2 {
		t.Fatalf("flushed = %+v", flushed)
	}
	clock.Advance(2 * time.Second)
	done, err := s.Complete(jobID, CompleteRequest{
		Blobs:  []ProducedBlob{{Data: []byte("out-pdf"), MediaType: "application/pdf", Role: "output", Label: "out.pdf"}},
		Result: pipelineResult(jobID),
	})
	if err != nil {
		t.Fatal(err)
	}
	if done.State != StateCompleted || done.Done != 4 || len(done.Outputs) != 1 {
		t.Fatalf("done = %+v", done)
	}
	// Terminal immutability across every mutator.
	if _, err := s.Progress(jobID, 4, 4, "x"); !errors.Is(err, ErrTerminal) {
		t.Fatalf("terminal progress err = %v", err)
	}
	if _, err := s.Fail(jobID, &worker.StructuredError{ErrorCode: "timeout", Error: "x"}, false, nil); !errors.Is(err, ErrTerminal) {
		t.Fatalf("terminal fail err = %v", err)
	}
	if _, err := s.Complete(jobID, CompleteRequest{Result: pipelineResult(jobID)}); !errors.Is(err, ErrTerminal) {
		t.Fatalf("terminal complete err = %v", err)
	}
	cancelled, already, err := s.Cancel(alice, jobID, "too late")
	if err != nil || !already || cancelled.State != StateCompleted || cancelled.Version != done.Version {
		t.Fatalf("cancel terminal = %+v already=%v err=%v", cancelled, already, err)
	}
	// Another principal cannot see or cancel the job.
	if _, err := s.GetJob(bob, jobID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("bob GetJob err = %v", err)
	}
}

func TestCompleteManifestExportFailureAndScratchWipe(t *testing.T) {
	s, dir, _ := openTemp(t, Config{})
	src := mustPut(t, s, alice, []byte("scan"), RetentionOrigin)
	sub, err := s.Submit(SubmitRequest{
		Principal: alice, Tool: "document_pipeline",
		Args: map[string]any{"recipe": "receipt_archive", "inputs": []any{src.ArtifactID}}, Total: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	jobID := sub.Job.JobID
	scratch, err := s.JobScratchDir(jobID)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(scratch, "staging", "x.bin"), []byte("tmp"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.MarkWorking(jobID); err != nil {
		t.Fatal(err)
	}
	done, err := s.Complete(jobID, CompleteRequest{
		Blobs:  []ProducedBlob{{Data: []byte("archived"), MediaType: "application/pdf", Label: "a.pdf"}},
		Result: pipelineResult(jobID),
		Manifest: &Manifest{
			ExecutedOn: ExecutedOn{DeploymentProfile: "vm-doc", Arch: "amd64"},
			Inputs: []ManifestArtifactRef{{
				ArtifactID: src.ArtifactID, SHA256: strings.TrimPrefix(src.ArtifactID, "sha256:"),
				Bytes: 4, MediaType: "application/pdf", Role: "input",
			}},
			Engines: []EngineProvenance{{Name: "rapidocr", Version: "2.0.0"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(scratch); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("scratch not wiped: %v", err)
	}
	manifestFile := filepath.Join(dir, "artifacts", "manifests", jobID+".json")
	if fi, err := os.Stat(manifestFile); err != nil || fi.Mode().Perm() != 0o400 {
		t.Fatalf("manifest mode = %v, %v; want 0400", fi, err)
	}
	m, err := s.ReadManifest(alice, jobID)
	if err != nil || len(m.Outputs) != 1 || m.Outputs[0].ArtifactID != done.Outputs[0].ArtifactID {
		t.Fatalf("manifest = %+v, %v", m, err)
	}
	if _, err := s.ReadManifest(bob, jobID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("bob manifest err = %v", err)
	}
	// Immutable: different content for same job is rejected.
	m2 := *m
	m2.Warnings = []string{"tamper"}
	if err := s.WriteManifest(&m2); !errors.Is(err, ErrExists) {
		t.Fatalf("manifest overwrite err = %v; want ErrExists", err)
	}

	// Export failure aborts to failed/output_exists, never completed.
	sub2, err := s.Submit(SubmitRequest{
		Principal: alice, Tool: "document_pipeline",
		Args: map[string]any{"recipe": "receipt_archive", "inputs": []any{src.ArtifactID}}, Total: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.MarkWorking(sub2.Job.JobID); err != nil {
		t.Fatal(err)
	}
	failed, err := s.Complete(sub2.Job.JobID, CompleteRequest{
		Blobs:  []ProducedBlob{{Data: []byte("export-me"), MediaType: "application/pdf"}},
		Result: pipelineResult(sub2.Job.JobID),
		Export: func() error { return errors.New("destination exists") },
	})
	if err == nil || failed == nil || failed.State != StateFailed || failed.Error.ErrorCode != "output_exists" {
		t.Fatalf("export fail = %+v, %v", failed, err)
	}
	// Invalid inline result promotes nothing (dry-validated before step 1).
	sub3, err := s.Submit(SubmitRequest{
		Principal: alice, Tool: "document_pipeline",
		Args: map[string]any{"recipe": "receipt_archive", "inputs": []any{src.ArtifactID}}, Total: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.MarkWorking(sub3.Job.JobID); err != nil {
		t.Fatal(err)
	}
	blob := []byte("never-promoted")
	if _, err := s.Complete(sub3.Job.JobID, CompleteRequest{
		Blobs:  []ProducedBlob{{Data: blob, MediaType: "application/pdf"}},
		Result: json.RawMessage(`{"garbage":true}`),
	}); err == nil {
		t.Fatal("garbage result accepted")
	}
	if s.HasAccess(alice, ArtifactIDFor(blob)) {
		t.Fatal("blob promoted despite invalid result")
	}
	still, _ := s.GetJob(alice, sub3.Job.JobID)
	if still.State != StateWorking {
		t.Fatalf("job after invalid complete = %s; want working (retryable)", still.State)
	}
}

func TestRecoveryWorkerRestarted(t *testing.T) {
	s, dir, clock := openTemp(t, Config{})
	src := mustPut(t, s, alice, []byte("in"), RetentionOrigin)
	sub, err := s.Submit(SubmitRequest{
		Principal: alice, Tool: "document_ocr",
		Args: map[string]any{"source": src.ArtifactID}, IdempotencyKey: "k1", Total: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.MarkWorking(sub.Job.JobID); err != nil {
		t.Fatal(err)
	}
	scratch, _ := s.JobScratchDir(sub.Job.JobID)
	_ = os.WriteFile(filepath.Join(scratch, "tmp", "x"), []byte("x"), 0o600)
	if err := s.Close(); err != nil { // simulate crash/restart
		t.Fatal(err)
	}
	s2 := reopen(t, dir, Config{}, clock)
	job, err := s2.GetJob(alice, sub.Job.JobID)
	if err != nil {
		t.Fatal(err)
	}
	if job.State != StateFailed || job.Error == nil || job.Error.ErrorCode != "worker_restarted" {
		t.Fatalf("recovered job = %+v", job)
	}
	if _, err := os.Stat(scratch); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("scratch not wiped on recovery: %v", err)
	}
	// Idempotent replay still returns the (failed) job within TTL.
	replay, err := s2.Submit(SubmitRequest{
		Principal: alice, Tool: "document_ocr",
		Args: map[string]any{"source": src.ArtifactID}, IdempotencyKey: "k1", Total: 1,
	})
	if err != nil || !replay.Replayed || replay.Job.JobID != sub.Job.JobID {
		t.Fatalf("replay = %+v, %v", replay, err)
	}
}

func TestFaultInjectionBoundaries(t *testing.T) {
	commitSteps := []string{
		StepCommitBlobsPromoted, StepCommitRecordsWritten,
		StepCommitManifestWritten, StepCommitExported, StepCommitJobCompleted,
	}
	for _, step := range commitSteps {
		t.Run(step, func(t *testing.T) {
			armed := true
			cfg := Config{FaultHook: func(s string) error {
				if armed && s == step {
					armed = false
					return errors.New("simulated crash")
				}
				return nil
			}}
			s, dir, clock := openTemp(t, cfg)
			src := mustPut(t, s, alice, []byte("in-"+step), RetentionOrigin)
			sub, err := s.Submit(SubmitRequest{
				Principal: alice, Tool: "document_pipeline",
				Args: map[string]any{"recipe": "receipt_archive", "inputs": []any{src.ArtifactID}}, Total: 1,
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.MarkWorking(sub.Job.JobID); err != nil {
				t.Fatal(err)
			}
			_, err = s.Complete(sub.Job.JobID, CompleteRequest{
				Blobs:  []ProducedBlob{{Data: []byte("out-" + step), MediaType: "application/pdf"}},
				Result: pipelineResult(sub.Job.JobID),
				Manifest: &Manifest{
					ExecutedOn: ExecutedOn{DeploymentProfile: "vm-doc", Arch: "amd64"},
				},
			})
			if err == nil {
				t.Fatal("fault hook did not abort Complete")
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			s2 := reopen(t, dir, Config{}, clock)
			job, err := s2.GetJob(alice, sub.Job.JobID)
			if err != nil {
				t.Fatal(err)
			}
			if step == StepCommitJobCompleted {
				// Commit point passed: completed is durable.
				if job.State != StateCompleted {
					t.Fatalf("after commit-point crash job = %s; want completed", job.State)
				}
			} else {
				// Before commit point: never half-completed.
				if job.State != StateFailed || job.Error.ErrorCode != "worker_restarted" {
					t.Fatalf("after pre-commit crash job = %+v; want failed/worker_restarted", job)
				}
			}
		})
	}

	t.Run(StepSubmitJobWritten, func(t *testing.T) {
		armed := true
		cfg := Config{FaultHook: func(s string) error {
			if armed && s == StepSubmitJobWritten {
				armed = false
				return errors.New("simulated crash")
			}
			return nil
		}}
		s, dir, clock := openTemp(t, cfg)
		src := mustPut(t, s, alice, []byte("in"), RetentionOrigin)
		_, err := s.Submit(SubmitRequest{
			Principal: alice, Tool: "document_ocr",
			Args: map[string]any{"source": src.ArtifactID}, IdempotencyKey: "crash-k", Total: 1,
		})
		if err == nil {
			t.Fatal("fault hook did not abort Submit")
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		s2 := reopen(t, dir, Config{}, clock)
		// Queued job recovered as failed; no idempotency pointer was
		// written, so retry creates a fresh job.
		retry, err := s2.Submit(SubmitRequest{
			Principal: alice, Tool: "document_ocr",
			Args: map[string]any{"source": src.ArtifactID}, IdempotencyKey: "crash-k", Total: 1,
		})
		if err != nil || retry.Replayed {
			t.Fatalf("retry = %+v, %v; want fresh job", retry, err)
		}
		jobs, err := s2.ListJobs(alice, StateFailed, 10)
		if err != nil || len(jobs) != 1 || jobs[0].Error.ErrorCode != "worker_restarted" {
			t.Fatalf("failed jobs = %+v, %v", jobs, err)
		}
	})
}

func TestBackupRestore(t *testing.T) {
	s, _, clock := openTemp(t, Config{})
	src := mustPut(t, s, alice, []byte("backup-me"), RetentionOrigin)
	sub, err := s.Submit(SubmitRequest{
		Principal: alice, Tool: "document_pipeline",
		Args: map[string]any{"recipe": "receipt_archive", "inputs": []any{src.ArtifactID}}, Total: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.MarkWorking(sub.Job.JobID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Complete(sub.Job.JobID, CompleteRequest{
		Blobs:  []ProducedBlob{{Data: []byte("done"), MediaType: "application/pdf"}},
		Result: pipelineResult(sub.Job.JobID),
		Manifest: &Manifest{
			ExecutedOn: ExecutedOn{DeploymentProfile: "vm-doc", Arch: "amd64"},
		},
	}); err != nil {
		t.Fatal(err)
	}
	backupPath := filepath.Join(t.TempDir(), "backup.tar.gz")
	if err := s.BackupToFile(backupPath); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(backupPath); fi.Mode().Perm() != 0o600 {
		t.Fatalf("backup mode = %o; want 600", fi.Mode().Perm())
	}
	restoreDir := filepath.Join(t.TempDir(), "restored")
	res, err := RestoreFromFile(restoreDir, backupPath)
	if err != nil || res.Files == 0 {
		t.Fatalf("Restore = %+v, %v", res, err)
	}
	// Non-empty target rejected.
	if _, err := RestoreFromFile(restoreDir, backupPath); !errors.Is(err, ErrExists) {
		t.Fatalf("restore over non-empty err = %v; want ErrExists", err)
	}
	s2 := reopen(t, restoreDir, Config{}, clock)
	if data, _, err := s2.Read(alice, src.ArtifactID); err != nil || string(data) != "backup-me" {
		t.Fatalf("restored Read = %q, %v", data, err)
	}
	job, err := s2.GetJob(alice, sub.Job.JobID)
	if err != nil || job.State != StateCompleted {
		t.Fatalf("restored job = %+v, %v", job, err)
	}
	if _, err := s2.ReadManifest(alice, sub.Job.JobID); err != nil {
		t.Fatalf("restored manifest: %v", err)
	}

	// Traversal / symlink entries are rejected and partial tree removed.
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	_ = tw.WriteHeader(&tar.Header{Name: "../escape", Mode: 0o600, Size: 1, Typeflag: tar.TypeReg})
	_, _ = tw.Write([]byte("x"))
	_ = tw.Close()
	_ = gz.Close()
	evilDir := filepath.Join(t.TempDir(), "evil")
	if _, err := Restore(evilDir, &buf); !errors.Is(err, ErrValidation) {
		t.Fatalf("traversal restore err = %v; want ErrValidation", err)
	}
	if _, err := os.Stat(evilDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("partial restore not removed: %v", err)
	}
}

func TestConcurrentSubmitCancelComplete(t *testing.T) {
	s, _, _ := openTemp(t, Config{})
	src := mustPut(t, s, alice, []byte("race-in"), RetentionOrigin)

	// submit/submit same idempotency key: exactly one job.
	const n = 16
	ids := make([]string, n)
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			res, err := s.Submit(SubmitRequest{
				Principal: alice, Tool: "document_ocr",
				Args: map[string]any{"source": src.ArtifactID}, IdempotencyKey: "race-k", Total: 1,
			})
			if err == nil {
				ids[i] = res.Job.JobID
			}
			errs[i] = err
		}(i)
	}
	wg.Wait()
	for i := 0; i < n; i++ {
		if errs[i] != nil || ids[i] != ids[0] {
			t.Fatalf("concurrent submit %d: id=%q err=%v", i, ids[i], errs[i])
		}
	}

	// cancel/complete race: exactly one terminal outcome.
	for trial := 0; trial < 8; trial++ {
		sub, err := s.Submit(SubmitRequest{
			Principal: alice, Tool: "document_pipeline",
			Args: map[string]any{"recipe": "receipt_archive", "inputs": []any{src.ArtifactID}}, Total: 1,
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.MarkWorking(sub.Job.JobID); err != nil {
			t.Fatal(err)
		}
		var completeErr, cancelErr error
		var already bool
		wg.Add(2)
		go func() {
			defer wg.Done()
			_, completeErr = s.Complete(sub.Job.JobID, CompleteRequest{
				Result: pipelineResult(sub.Job.JobID),
			})
		}()
		go func() {
			defer wg.Done()
			_, already, cancelErr = s.Cancel(alice, sub.Job.JobID, "race")
		}()
		wg.Wait()
		job, err := s.GetJob(alice, sub.Job.JobID)
		if err != nil {
			t.Fatal(err)
		}
		switch job.State {
		case StateCompleted:
			if completeErr != nil || cancelErr != nil || !already {
				t.Fatalf("trial %d completed but completeErr=%v cancelErr=%v already=%v", trial, completeErr, cancelErr, already)
			}
		case StateCancelled:
			if !errors.Is(completeErr, ErrTerminal) || cancelErr != nil || already {
				t.Fatalf("trial %d cancelled but completeErr=%v cancelErr=%v already=%v", trial, completeErr, cancelErr, already)
			}
		default:
			t.Fatalf("trial %d job state = %s; want terminal", trial, job.State)
		}
	}

	// Concurrent puts of distinct + shared blobs keep accounting exact.
	wg.Add(n)
	for i := 0; i < n; i++ {
		go func(i int) {
			defer wg.Done()
			_, _ = s.Put(PutRequest{
				Principal: alice, Data: []byte(fmt.Sprintf("blob-%d", i)),
				MediaType: "application/octet-stream", Retention: RetentionDerivative,
			})
			_, _ = s.Put(PutRequest{
				Principal: bob, Data: []byte("shared-blob"),
				MediaType: "application/octet-stream", Retention: RetentionDerivative,
			})
		}(i)
	}
	wg.Wait()
	list, err := s.List(alice, RetentionDerivative, 100)
	if err != nil || len(list) != n {
		t.Fatalf("alice derivative list = %d, %v; want %d", len(list), err, n)
	}
	bobList, err := s.List(bob, RetentionDerivative, 100)
	if err != nil || len(bobList) != 1 {
		t.Fatalf("bob derivative list = %d, %v; want 1 (shared deduped)", len(bobList), err)
	}
}

func TestDeleteFaultAndEmptyBackup(t *testing.T) {
	armed := true
	cfg := Config{FaultHook: func(step string) error {
		if armed && step == StepDeleteTombstoneWritten {
			armed = false
			return errors.New("simulated crash")
		}
		return nil
	}}
	s, dir, clock := openTemp(t, cfg)
	r := mustPut(t, s, alice, []byte("delete-me"), RetentionOrigin)
	if _, err := s.Delete(alice, r.ArtifactID, r.ArtifactID); err == nil {
		t.Fatal("fault hook did not abort Delete")
	}
	// Tombstone is durable, grant still governs access; retry completes.
	if _, err := s.Tombstone(alice, r.ArtifactID); err != nil {
		t.Fatalf("tombstone after fault: %v", err)
	}
	if _, _, err := s.Read(alice, r.ArtifactID); err != nil {
		t.Fatalf("grant should survive tombstone-step crash: %v", err)
	}
	del, err := s.Delete(alice, r.ArtifactID, r.ArtifactID)
	if err != nil || !del.BlobUnlinked {
		t.Fatalf("retry delete = %+v, %v", del, err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s2 := reopen(t, dir, Config{}, clock)
	if _, err := s2.Tombstone(alice, r.ArtifactID); err != nil {
		t.Fatalf("tombstone after reopen: %v", err)
	}

	// Backup/restore of an empty store round-trips.
	empty, _, _ := openTemp(t, Config{})
	var buf bytes.Buffer
	if err := empty.Backup(&buf); err != nil {
		t.Fatal(err)
	}
	restoreDir := filepath.Join(t.TempDir(), "empty-restored")
	if _, err := Restore(restoreDir, &buf); err != nil {
		t.Fatalf("empty restore: %v", err)
	}
	s3 := reopen(t, restoreDir, Config{}, clock)
	if used, _ := s3.Usage(); used != 0 {
		t.Fatalf("empty restored used = %d", used)
	}
}

func TestCanonicalArgsHashDewarpEngine(t *testing.T) {
	src := "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	hash := func(args map[string]any) string {
		t.Helper()
		h, err := CanonicalArgsHash("scan_process", args, nil)
		if err != nil {
			t.Fatalf("CanonicalArgsHash(%v): %v", args, err)
		}
		return h
	}
	omitted := hash(map[string]any{
		"sources": []any{src}, "profile": "receipt",
	})
	legacy := hash(map[string]any{
		"sources": []any{src}, "profile": "receipt",
		"dewarp_engine": "legacy",
	})
	elastic := hash(map[string]any{
		"sources": []any{src}, "profile": "receipt",
		"dewarp_engine": "elastic",
	})
	if omitted != legacy {
		t.Fatalf("omitted hash %s != explicit legacy %s", omitted, legacy)
	}
	if omitted == elastic {
		t.Fatal("elastic hash equals legacy hash")
	}
}
