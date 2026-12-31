package docstore

// Regression tests for the U1.2 Spark review findings (B1-B6 + majors).

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/deepyeet/remote-mcp/internal/worker"
)

// B1: a failed grant write must not diverge memory/quota from disk, and
// the promoted blob is accounted as an orphan until GC.
func TestFailedGrantWriteNoDivergence(t *testing.T) {
	s, dir, _ := openTemp(t, Config{})
	data := []byte("grant-write-fails")
	id := ArtifactIDFor(data)
	hash, _ := hashOfArtifactID(id)
	ph := mustPH(t, alice)
	// Pre-create the grant record path as a directory: the grant write
	// must fail after blob promotion + artifact record write.
	grantFile := filepath.Join(dir, "state", "grants", ph, hash+".json")
	if err := os.MkdirAll(grantFile, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Put(PutRequest{Principal: alice, Data: data, MediaType: "application/pdf"}); err == nil {
		t.Fatal("Put with unwritable grant path succeeded")
	}
	if s.HasAccess(alice, id) {
		t.Fatal("grant exists in memory after failed write")
	}
	if used, _ := s.Usage(); used != int64(len(data)) {
		t.Fatalf("used = %d; want orphan blob bytes %d counted toward quota", used, len(data))
	}
	if err := os.Remove(grantFile); err != nil {
		t.Fatal(err)
	}
	// Retry succeeds, dedupes the orphan blob, and does not double-count.
	res, err := s.Put(PutRequest{Principal: alice, Data: data, MediaType: "application/pdf"})
	if err != nil || !res.Deduped {
		t.Fatalf("retry Put = %+v, %v", res, err)
	}
	if used, _ := s.Usage(); used != int64(len(data)) {
		t.Fatalf("used after retry = %d; want %d", used, len(data))
	}
}

// B1: Pin is clone-write-swap; a failed write leaves the grant unchanged.
func TestFailedPinWriteNoDivergence(t *testing.T) {
	s, dir, _ := openTemp(t, Config{})
	r := mustPut(t, s, alice, []byte("pin-me"), RetentionDerivative)
	hash, _ := hashOfArtifactID(r.ArtifactID)
	grantFile := filepath.Join(dir, "state", "grants", mustPH(t, alice), hash+".json")
	saved, err := os.ReadFile(grantFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(grantFile); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(grantFile, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Pin(alice, r.ArtifactID, true); err == nil {
		t.Fatal("Pin with unwritable grant path succeeded")
	}
	info, err := s.Info(alice, r.ArtifactID)
	if err != nil || info.Pinned {
		t.Fatalf("info after failed pin = %+v, %v; want unpinned", info, err)
	}
	if err := os.Remove(grantFile); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(grantFile, saved, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Pin(alice, r.ArtifactID, true); err != nil {
		t.Fatalf("Pin after restore: %v", err)
	}
}

// B1/major delete-failure: crash after grant removal is finishable by a
// Delete retry and by reap; quota is exact throughout.
func TestDeleteGrantRemovedFaultRetry(t *testing.T) {
	armed := true
	cfg := Config{FaultHook: func(step string) error {
		if armed && step == StepDeleteGrantRemoved {
			armed = false
			return errors.New("simulated crash")
		}
		return nil
	}}
	s, _, _ := openTemp(t, cfg)
	r := mustPut(t, s, alice, []byte("delete-crash"), RetentionOrigin)
	if _, err := s.Delete(alice, r.ArtifactID, r.ArtifactID); err == nil {
		t.Fatal("fault hook did not abort Delete")
	}
	if s.HasAccess(alice, r.ArtifactID) {
		t.Fatal("grant still grants access after removal")
	}
	if used, _ := s.Usage(); used != int64(len("delete-crash")) {
		t.Fatalf("used = %d; orphan artifact bytes must stay counted", used)
	}
	del, err := s.Delete(alice, r.ArtifactID, r.ArtifactID)
	if err != nil || !del.BlobUnlinked {
		t.Fatalf("retry delete = %+v, %v; want finished GC", del, err)
	}
	if used, _ := s.Usage(); used != 0 {
		t.Fatalf("used after retry = %d; want 0", used)
	}
}

// B1: no-record orphan blobs are counted at startup and GC'd by reap.
func TestOrphanBlobStartupQuotaAndGC(t *testing.T) {
	s, dir, clock := openTemp(t, Config{})
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	data := []byte("orphan-blob-bytes")
	hash, _ := hashOfArtifactID(ArtifactIDFor(data))
	blob := filepath.Join(dir, "artifacts", "sha256", hash[:2], hash)
	if err := os.MkdirAll(filepath.Dir(blob), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(blob, data, 0o400); err != nil {
		t.Fatal(err)
	}
	s2 := reopen(t, dir, Config{}, clock)
	if used, _ := s2.Usage(); used != int64(len(data)) {
		t.Fatalf("used = %d; want orphan bytes counted", used)
	}
	if !strings.Contains(strings.Join(s2.Warnings(), "\n"), "orphan blob") {
		t.Fatalf("warnings missing orphan blob: %v", s2.Warnings())
	}
	if _, unlinked, err := s2.ReapExpired(); err != nil || unlinked != 1 {
		t.Fatalf("reap unlinked = %d, %v; want 1", unlinked, err)
	}
	if _, err := os.Stat(blob); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("orphan blob not GC'd: %v", err)
	}
	if used, _ := s2.Usage(); used != 0 {
		t.Fatalf("used after GC = %d", used)
	}
}

// B2: symlinked blob / lock / state subdir / blob parent are refused or
// quarantined, never followed; modes are tightened on reopen.
func TestSymlinkEscapesAndModeTightening(t *testing.T) {
	s, dir, clock := openTemp(t, Config{})
	r := mustPut(t, s, alice, []byte("symlink-target"), RetentionOrigin)
	hash, _ := hashOfArtifactID(r.ArtifactID)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(outside, []byte("symlink-target"), 0o600); err != nil {
		t.Fatal(err)
	}
	blob := filepath.Join(dir, "artifacts", "sha256", hash[:2], hash)
	if err := os.Remove(blob); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, blob); err != nil {
		t.Fatal(err)
	}
	s2 := reopen(t, dir, Config{}, clock)
	if _, _, err := s2.Read(alice, r.ArtifactID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Read via symlinked blob err = %v; want ErrNotFound", err)
	}
	if got, _ := os.ReadFile(outside); string(got) != "symlink-target" {
		t.Fatal("outside file modified through symlink")
	}
	for _, w := range s2.Warnings() {
		if strings.Contains(w, dir) {
			t.Fatalf("warning leaks host path: %q", w)
		}
	}
	if err := s2.Close(); err != nil {
		t.Fatal(err)
	}

	// Symlinked lock file: Open must fail, outside file untouched.
	lockOutside := filepath.Join(t.TempDir(), "lock")
	if err := os.WriteFile(lockOutside, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	lockPath := filepath.Join(dir, "state", ".lock")
	if err := os.Remove(lockPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(lockOutside, lockPath); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(Config{Dir: dir}); err == nil {
		t.Fatal("Open with symlinked .lock succeeded")
	}
	if got, _ := os.ReadFile(lockOutside); string(got) != "keep" {
		t.Fatal("lock symlink target modified")
	}
	if err := os.Remove(lockPath); err != nil {
		t.Fatal(err)
	}

	// Symlinked state subdir: Open must fail.
	grantsDir := filepath.Join(dir, "state", "grants")
	if err := os.Rename(grantsDir, grantsDir+".real"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(t.TempDir(), grantsDir); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(Config{Dir: dir}); err == nil {
		t.Fatal("Open with symlinked state/grants succeeded")
	}
	if err := os.Remove(grantsDir); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(grantsDir+".real", grantsDir); err != nil {
		t.Fatal(err)
	}

	// Loose modes are tightened.
	r2data := []byte("mode-tighten")
	s3 := reopen(t, dir, Config{}, clock)
	r2 := mustPut(t, s3, alice, r2data, RetentionOrigin)
	if err := s3.Close(); err != nil {
		t.Fatal(err)
	}
	hash2, _ := hashOfArtifactID(r2.ArtifactID)
	grantFile := filepath.Join(dir, "state", "grants", mustPH(t, alice), hash2+".json")
	blob2 := filepath.Join(dir, "artifacts", "sha256", hash2[:2], hash2)
	for path, mode := range map[string]os.FileMode{dir: 0o755, grantFile: 0o666, blob2: 0o666} {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
	}
	s4 := reopen(t, dir, Config{}, clock)
	defer func() { _ = s4.Close() }()
	for path, want := range map[string]os.FileMode{dir: 0o700, grantFile: 0o600, blob2: 0o400} {
		fi, err := os.Stat(path)
		if err != nil || fi.Mode().Perm() != want {
			t.Fatalf("mode %s = %o, %v; want %o", filepath.Base(path), fi.Mode().Perm(), err, want)
		}
	}
}

// B2/major: OpenBlob pins an FD (no path TOCTOU); Read is size-capped.
func TestOpenBlobFDAndReadCap(t *testing.T) {
	s, dir, _ := openTemp(t, Config{})
	r := mustPut(t, s, alice, []byte("fd-pinned"), RetentionOrigin)
	f, _, err := s.OpenBlob(alice, r.ArtifactID)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if _, _, err := s.OpenBlob(bob, r.ArtifactID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("bob OpenBlob err = %v", err)
	}
	if _, err := s.Delete(alice, r.ArtifactID, r.ArtifactID); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 9)
	if _, err := f.ReadAt(buf, 0); err != nil || string(buf) != "fd-pinned" {
		t.Fatalf("FD read after unlink = %q, %v", buf, err)
	}
	// Corrupted (grown) blob is rejected by size before serving.
	r2 := mustPut(t, s, alice, []byte("size-check"), RetentionOrigin)
	hash2, _ := hashOfArtifactID(r2.ArtifactID)
	blob2 := filepath.Join(dir, "artifacts", "sha256", hash2[:2], hash2)
	if err := os.Chmod(blob2, 0o600); err != nil {
		t.Fatal(err)
	}
	fh, err := os.OpenFile(blob2, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fh.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	_ = fh.Close()
	if _, _, err := s.Read(alice, r2.ArtifactID); err == nil {
		t.Fatal("Read of grown blob succeeded")
	}
}

// B3: retention expiry is enforced on access, not only by the reaper.
func TestExpiryOnAccess(t *testing.T) {
	s, _, clock := openTemp(t, Config{})
	cache := mustPut(t, s, alice, []byte("cache"), RetentionReadCache)
	deriv := mustPut(t, s, alice, []byte("deriv"), RetentionDerivative)
	clock.Advance(2 * time.Hour)
	if s.HasAccess(alice, cache.ArtifactID) {
		t.Fatal("expired read_cache still grants access")
	}
	if _, err := s.Info(alice, cache.ArtifactID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired Info err = %v", err)
	}
	if _, _, err := s.Read(alice, cache.ArtifactID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired Read err = %v", err)
	}
	if _, err := s.Grant(alice, cache.ArtifactID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired Grant err = %v", err)
	}
	list, err := s.List(alice, "", 100)
	if err != nil || len(list) != 1 || list[0].ArtifactID != deriv.ArtifactID {
		t.Fatalf("list after expiry = %+v, %v", list, err)
	}
	clock.Advance(8 * 24 * time.Hour)
	if _, err := s.Pin(alice, deriv.ArtifactID, true); !errors.Is(err, ErrNotFound) {
		t.Fatalf("pin expired derivative err = %v; want ErrNotFound", err)
	}
}

// B3: ephemeral grants never upgrade/downgrade class; DeletePreview
// requires ephemeral class + stored binding + matching hash; only
// derivative grants can be pinned.
func TestEphemeralRulesAndDeletePreview(t *testing.T) {
	s, _, _ := openTemp(t, Config{})
	src := mustPut(t, s, alice, []byte("source-doc"), RetentionOrigin)
	previewData := []byte("preview-bytes")
	previewID := ArtifactIDFor(previewData)
	targets := []any{map[string]any{"kind": "text", "query": "CONFIDENTIAL", "pages": "1-2"}}
	bindingHash, err := worker.ComputePreviewBindingHash(src.ArtifactID, "affected_pages", 300, true, targets)
	if err != nil {
		t.Fatal(err)
	}
	binding := &worker.StoredPreviewBinding{
		Tool: "document_redact", PreviewArtifactID: previewID,
		PreviewBindingHash: bindingHash, SourceArtifactID: src.ArtifactID,
		Scope: "affected_pages", DPI: 300, ReOCR: true, Targets: targets,
	}
	if _, err := s.Put(PutRequest{
		Principal: alice, Data: previewData, MediaType: "application/pdf",
		Retention: RetentionEphemeralSensitive, PreviewBinding: binding,
	}); err != nil {
		t.Fatal(err)
	}
	// No upgrade to origin, no pin, wrong binding hash refused.
	if _, err := s.Put(PutRequest{Principal: alice, Data: previewData, MediaType: "application/pdf", Retention: RetentionOrigin}); err == nil {
		t.Fatal("ephemeral -> origin upgrade succeeded")
	}
	if _, err := s.Pin(alice, previewID, true); err == nil {
		t.Fatal("pin ephemeral succeeded")
	}
	if _, err := s.Pin(alice, src.ArtifactID, true); err == nil {
		t.Fatal("pin origin succeeded")
	}
	if _, err := s.DeletePreview(alice, src.ArtifactID, bindingHash); err == nil {
		t.Fatal("DeletePreview on origin succeeded")
	}
	if _, err := s.DeletePreview(alice, previewID, strings.Repeat("0", 64)); err == nil {
		t.Fatal("DeletePreview with wrong binding hash succeeded")
	}
	del, err := s.DeletePreview(alice, previewID, bindingHash)
	if err != nil || !del.BlobUnlinked {
		t.Fatalf("DeletePreview = %+v, %v", del, err)
	}
	if tb, err := s.Tombstone(alice, previewID); err != nil || tb.Reason != ReasonPreviewConsumed {
		t.Fatalf("preview tombstone = %+v, %v", tb, err)
	}
	// Origin bytes cannot become ephemeral either.
	if _, err := s.Put(PutRequest{Principal: alice, Data: []byte("source-doc"), MediaType: "application/pdf", Retention: RetentionEphemeralSensitive}); err == nil {
		t.Fatal("origin -> ephemeral downgrade succeeded")
	}
	// Ephemeral without a binding cannot use DeletePreview.
	plain := mustPut(t, s, alice, []byte("plain-ephemeral"), RetentionEphemeralSensitive)
	if _, err := s.DeletePreview(alice, plain.ArtifactID, bindingHash); err == nil {
		t.Fatal("DeletePreview without binding succeeded")
	}
}

// B4/major canonical: source resolution fails closed on every shape.
func TestCanonicalFailClosed(t *testing.T) {
	s, _, _ := openTemp(t, Config{})
	src := mustPut(t, s, alice, []byte("canon"), RetentionOrigin)
	bad := []map[string]any{
		{"source": 42},
		{"source": "/etc/passwd"},
		{"sources": []any{src.ArtifactID, "/etc/passwd"}},
		{"sources": src.ArtifactID},
		{"inputs": []any{map[string]any{"artifact_id": "/etc/passwd"}}},
		{"options": map[string]any{"source": "/etc/passwd"}},
		{"template_artifact_id": "/etc/passwd"},
		{"sidecar_artifact_ids": []any{"/etc/passwd"}},
		{"export_path": "/home/agent/out.pdf"},
		{"export_path": "../out.pdf"},
		{"source": src.ArtifactID, "weird": struct{ X int }{1}},
		{"source": src.ArtifactID, "n": math.NaN()},
	}
	for i, args := range bad {
		if _, err := s.Submit(SubmitRequest{Principal: alice, Tool: "document_ocr", Args: args}); err == nil {
			t.Fatalf("bad args[%d] accepted: %v", i, args)
		}
	}
	// Recipe disagreement and stage/host-path validation.
	if _, err := s.Submit(SubmitRequest{
		Principal: alice, Tool: "document_pipeline", Recipe: "receipt_archive",
		Args: map[string]any{"recipe": "photo_scan", "inputs": []any{src.ArtifactID}},
	}); err == nil {
		t.Fatal("recipe mismatch accepted")
	}
	if _, err := s.Submit(SubmitRequest{
		Principal: alice, Tool: "document_ocr", Stage: "/tmp/x",
		Args: map[string]any{"source": src.ArtifactID},
	}); err == nil {
		t.Fatal("path stage accepted")
	}
}

// B4: Complete/Fail cross-record ACL and size/media agreement.
func TestCompleteFailCrossRecord(t *testing.T) {
	s, _, _ := openTemp(t, Config{})
	aliceArt := mustPut(t, s, alice, []byte("alice-art"), RetentionOrigin)
	bobArt := mustPut(t, s, bob, []byte("bob-art!!"), RetentionOrigin)
	sub, err := s.Submit(SubmitRequest{
		Principal: alice, Tool: "document_pipeline",
		Args: map[string]any{"recipe": "receipt_archive", "inputs": []any{aliceArt.ArtifactID}}, Total: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	jobID := sub.Job.JobID
	if _, err := s.MarkWorking(jobID); err != nil {
		t.Fatal(err)
	}
	// Explicit output referencing bob's artifact.
	if _, err := s.Complete(jobID, CompleteRequest{
		Outputs: []OutputRef{{ArtifactID: bobArt.ArtifactID, Role: "output", MediaType: "application/pdf", Bytes: 9}},
		Result:  pipelineResult(jobID),
	}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("complete with bob output err = %v", err)
	}
	// Output size mismatch against alice's own artifact.
	if _, err := s.Complete(jobID, CompleteRequest{
		Outputs: []OutputRef{{ArtifactID: aliceArt.ArtifactID, Role: "output", MediaType: "application/pdf", Bytes: 999}},
		Result:  pipelineResult(jobID),
	}); err == nil {
		t.Fatal("complete with size-mismatched output succeeded")
	}
	// Lineage parent belonging to bob.
	if _, err := s.Complete(jobID, CompleteRequest{
		Blobs:  []ProducedBlob{{Data: []byte("out"), MediaType: "application/pdf", Lineage: []string{bobArt.ArtifactID}}},
		Result: pipelineResult(jobID),
	}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("complete with bob lineage err = %v", err)
	}
	// Manifest input belonging to bob.
	bobHash, _ := hashOfArtifactID(bobArt.ArtifactID)
	if _, err := s.Complete(jobID, CompleteRequest{
		Blobs:  []ProducedBlob{{Data: []byte("out"), MediaType: "application/pdf"}},
		Result: pipelineResult(jobID),
		Manifest: &Manifest{
			ExecutedOn: ExecutedOn{DeploymentProfile: "vm-doc", Arch: "amd64"},
			Inputs:     []ManifestArtifactRef{{ArtifactID: bobArt.ArtifactID, SHA256: bobHash, Bytes: 9, MediaType: "application/pdf"}},
		},
	}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("complete with bob manifest input err = %v", err)
	}
	// Review overlay belonging to bob.
	if _, err := s.Complete(jobID, CompleteRequest{
		Result:      pipelineResult(jobID),
		NeedsReview: true,
		ReviewItems: []ReviewItem{{ItemID: "r1", Stage: "ocr", Reason: "check", Severity: "warning", OverlayArtifactID: bobArt.ArtifactID}},
	}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("complete with bob overlay err = %v", err)
	}
	// Job is still working and completable after all rejections.
	done, err := s.Complete(jobID, CompleteRequest{
		Blobs:  []ProducedBlob{{Data: []byte("out"), MediaType: "application/pdf", Lineage: []string{aliceArt.ArtifactID}}},
		Result: pipelineResult(jobID),
	})
	if err != nil || done.State != StateCompleted {
		t.Fatalf("valid complete = %+v, %v", done, err)
	}
	// Fail with bob's output is refused.
	sub2, err := s.Submit(SubmitRequest{
		Principal: alice, Tool: "document_ocr",
		Args: map[string]any{"source": aliceArt.ArtifactID},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Fail(sub2.Job.JobID, &worker.StructuredError{ErrorCode: "timeout", Error: "x"}, true,
		[]OutputRef{{ArtifactID: bobArt.ArtifactID, Role: "output", MediaType: "application/pdf", Bytes: 9}}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("fail with bob output err = %v", err)
	}
	// Structured error embedding a host path is refused.
	if _, err := s.Fail(sub2.Job.JobID, &worker.StructuredError{ErrorCode: "timeout", Error: "open /home/agent/secret failed"}, false, nil); err == nil {
		t.Fatal("fail with host-path error text succeeded")
	}
}

// B4/major manifest scan: corrupt and orphan manifests are quarantined,
// warnings carry no host paths, and the job survives.
func TestManifestScanQuarantine(t *testing.T) {
	s, dir, clock := openTemp(t, Config{})
	src := mustPut(t, s, alice, []byte("in"), RetentionOrigin)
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
		Result:   pipelineResult(sub.Job.JobID),
		Manifest: &Manifest{ExecutedOn: ExecutedOn{DeploymentProfile: "vm-doc", Arch: "amd64"}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	manifestFile := filepath.Join(dir, "artifacts", "manifests", sub.Job.JobID+".json")
	if err := os.Chmod(manifestFile, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(manifestFile, []byte(`{"schema_version":0}`), 0o600); err != nil {
		t.Fatal(err)
	}
	orphan := filepath.Join(dir, "artifacts", "manifests", "job_orphan1234.json")
	if err := os.WriteFile(orphan, []byte(`{}`), 0o400); err != nil {
		t.Fatal(err)
	}
	s2 := reopen(t, dir, Config{}, clock)
	if _, err := s2.GetJob(alice, sub.Job.JobID); err != nil {
		t.Fatalf("job after manifest quarantine: %v", err)
	}
	if _, err := s2.ReadManifest(alice, sub.Job.JobID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("corrupt manifest ReadManifest err = %v", err)
	}
	joined := strings.Join(s2.Warnings(), "\n")
	if !strings.Contains(joined, "quarantined corrupt manifest") {
		t.Fatalf("warnings missing manifest quarantine: %q", joined)
	}
	if strings.Contains(joined, dir) {
		t.Fatalf("warnings leak host path: %q", joined)
	}
}

// B4 scan: a grant whose bytes disagree with the artifact record is
// dropped at startup.
func TestGrantBytesMismatchScan(t *testing.T) {
	s, dir, clock := openTemp(t, Config{})
	r := mustPut(t, s, alice, []byte("bytes-check"), RetentionOrigin)
	ph := mustPH(t, alice)
	hash, _ := hashOfArtifactID(r.ArtifactID)
	g, err := s.Grant(alice, r.ArtifactID)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	g.Bytes = 999
	g.EnvelopeVersion++
	raw, err := encodeRecord("artifact_grant", g.EnvelopeVersion, g)
	if err != nil {
		t.Fatal(err)
	}
	grantFile := filepath.Join(dir, "state", "grants", ph, hash+".json")
	if err := os.WriteFile(grantFile, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	s2 := reopen(t, dir, Config{}, clock)
	if s2.HasAccess(alice, r.ArtifactID) {
		t.Fatal("byte-mismatched grant still grants access")
	}
}

// Major export: runs without the store mutex, cancel/delete of the
// committing job are refused, raw export error text (host paths) is never
// persisted, and an invalid ExportError rejects before promotion.
func TestExportMutexAndErrorSanitization(t *testing.T) {
	s, _, _ := openTemp(t, Config{})
	src := mustPut(t, s, alice, []byte("export-in"), RetentionOrigin)
	mkJob := func() string {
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
		return sub.Job.JobID
	}
	jobID := mkJob()
	done, err := s.Complete(jobID, CompleteRequest{
		Blobs:  []ProducedBlob{{Data: []byte("export-out"), MediaType: "application/pdf"}},
		Result: pipelineResult(jobID),
		Export: func() error {
			// Mutex must be released: store reads work, mutations of the
			// committing job are refused.
			if _, err := s.Info(alice, src.ArtifactID); err != nil {
				return err
			}
			if _, _, err := s.Cancel(alice, jobID, "race"); err == nil {
				return errors.New("cancel during export succeeded")
			}
			return nil
		},
	})
	if err != nil || done.State != StateCompleted {
		t.Fatalf("export complete = %+v, %v", done, err)
	}

	job2 := mkJob()
	failed, err := s.Complete(job2, CompleteRequest{
		Blobs:  []ProducedBlob{{Data: []byte("export-out-2"), MediaType: "application/pdf"}},
		Result: pipelineResult(job2),
		Export: func() error { return errors.New("open /home/agent/exports/x.pdf: exists") },
	})
	if err == nil || failed == nil || failed.State != StateFailed {
		t.Fatalf("export failure = %+v, %v", failed, err)
	}
	if strings.Contains(failed.Error.Error, "/home/") {
		t.Fatalf("export error text leaked host path: %q", failed.Error.Error)
	}

	job3 := mkJob()
	blob := []byte("never-promoted-export")
	if _, err := s.Complete(job3, CompleteRequest{
		Blobs:       []ProducedBlob{{Data: blob, MediaType: "application/pdf"}},
		Result:      pipelineResult(job3),
		Export:      func() error { return nil },
		ExportError: &worker.StructuredError{ErrorCode: "output_exists", Error: "at /home/agent/x"},
	}); err == nil {
		t.Fatal("host-path ExportError accepted")
	}
	if s.HasAccess(alice, ArtifactIDFor(blob)) {
		t.Fatal("blob promoted despite invalid ExportError")
	}
}

// Major aliasing: caller/returned mutation never reaches store state.
func TestAliasingDeepClone(t *testing.T) {
	s, _, _ := openTemp(t, Config{})
	src := mustPut(t, s, alice, []byte("alias-src"), RetentionOrigin)
	lineage := []string{src.ArtifactID}
	r, err := s.Put(PutRequest{
		Principal: alice, Data: []byte("alias-out"), MediaType: "application/pdf",
		Retention: RetentionDerivative, Lineage: lineage,
	})
	if err != nil {
		t.Fatal(err)
	}
	lineage[0] = ArtifactIDFor([]byte("tampered"))
	g, err := s.Grant(alice, r.ArtifactID)
	if err != nil || len(g.LineageParents) != 1 || g.LineageParents[0] != src.ArtifactID {
		t.Fatalf("lineage aliased: %+v, %v", g, err)
	}
	g.LineageParents[0] = ArtifactIDFor([]byte("tampered"))
	g2, _ := s.Grant(alice, r.ArtifactID)
	if g2.LineageParents[0] != src.ArtifactID {
		t.Fatal("returned grant aliases store state")
	}
	// Job outputs/review items returned are deep copies.
	sub, err := s.Submit(SubmitRequest{
		Principal: alice, Tool: "document_pipeline",
		Args: map[string]any{"recipe": "receipt_archive", "inputs": []any{src.ArtifactID}}, Total: 1,
		ExecutedOn: &ExecutedOn{DeploymentProfile: "vm-doc", Arch: "amd64"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.MarkWorking(sub.Job.JobID); err != nil {
		t.Fatal(err)
	}
	done, err := s.Complete(sub.Job.JobID, CompleteRequest{
		Blobs:  []ProducedBlob{{Data: []byte("alias-job-out"), MediaType: "application/pdf"}},
		Result: pipelineResult(sub.Job.JobID),
	})
	if err != nil {
		t.Fatal(err)
	}
	done.Outputs[0].ArtifactID = ArtifactIDFor([]byte("tampered"))
	done.ExecutedOn.Arch = "arm64"
	again, err := s.GetJob(alice, sub.Job.JobID)
	if err != nil || again.Outputs[0].ArtifactID == done.Outputs[0].ArtifactID || again.ExecutedOn.Arch != "amd64" {
		t.Fatalf("returned job aliases store state: %+v", again)
	}
}

// Major quota: overflow-safe admission and caps.
func TestQuotaOverflowAndCaps(t *testing.T) {
	s, _, _ := openTemp(t, Config{MaxDocstoreBytes: 100, MaxPrincipalBytes: 100, MaxBlobBytes: 50})
	if err := s.Admit(alice, math.MaxInt64); !errors.Is(err, ErrQuota) {
		t.Fatalf("Admit(MaxInt64) err = %v; want ErrQuota", err)
	}
	if _, err := s.Put(PutRequest{Principal: alice, Data: make([]byte, 51), MediaType: "application/pdf"}); err == nil {
		t.Fatal("oversize blob accepted")
	}
	if _, err := Open(Config{Dir: filepath.Join(t.TempDir(), "x"), MaxDocstoreBytes: math.MaxInt64}); err == nil {
		t.Fatal("absurd quota accepted")
	}
	if _, err := Open(Config{Dir: filepath.Join(t.TempDir(), "y"), IdempotencyTTL: -time.Hour}); err == nil {
		t.Fatal("negative idempotency TTL accepted")
	}
}

// Major submit partial: idempotency write failure rolls the job back.
func TestSubmitPartialRollback(t *testing.T) {
	s, dir, _ := openTemp(t, Config{})
	src := mustPut(t, s, alice, []byte("submit-partial"), RetentionOrigin)
	ph := mustPH(t, alice)
	pointer := filepath.Join(dir, filepath.FromSlash(idempotencyRel(ph, "document_ocr", "k-partial")))
	if err := os.MkdirAll(pointer, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Submit(SubmitRequest{
		Principal: alice, Tool: "document_ocr",
		Args: map[string]any{"source": src.ArtifactID}, IdempotencyKey: "k-partial",
	}); err == nil {
		t.Fatal("submit with unwritable pointer succeeded")
	}
	jobs, err := s.ListJobs(alice, "", 10)
	if err != nil || len(jobs) != 0 {
		t.Fatalf("jobs after rolled-back submit = %d, %v; want 0", len(jobs), err)
	}
	if err := os.Remove(pointer); err != nil {
		t.Fatal(err)
	}
	res, err := s.Submit(SubmitRequest{
		Principal: alice, Tool: "document_ocr",
		Args: map[string]any{"source": src.ArtifactID}, IdempotencyKey: "k-partial",
	})
	if err != nil || res.Replayed {
		t.Fatalf("retry submit = %+v, %v", res, err)
	}
}

// Major scratch: terminal jobs get no scratch; wipe failures surface.
func TestScratchTerminalAndWipeError(t *testing.T) {
	s, dir, _ := openTemp(t, Config{})
	src := mustPut(t, s, alice, []byte("scratch"), RetentionOrigin)
	sub, err := s.Submit(SubmitRequest{
		Principal: alice, Tool: "document_ocr",
		Args: map[string]any{"source": src.ArtifactID},
	})
	if err != nil {
		t.Fatal(err)
	}
	scratch, err := s.JobScratchDir(sub.Job.JobID)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(scratch, "tmp", "x"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Make the jobs/ parent read-only so the wipe must fail.
	jobsDir := filepath.Join(dir, "jobs")
	if err := os.Chmod(jobsDir, 0o500); err != nil {
		t.Fatal(err)
	}
	job, already, err := s.Cancel(alice, sub.Job.JobID, "stop")
	if err == nil || already || job == nil || job.State != StateCancelled {
		t.Fatalf("cancel with wipe failure = %+v already=%v err=%v", job, already, err)
	}
	if err := os.Chmod(jobsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := s.JobScratchDir(sub.Job.JobID); !errors.Is(err, ErrTerminal) {
		t.Fatalf("scratch for terminal job err = %v; want ErrTerminal", err)
	}
}

// Major progress/Open flock order.
func TestProgressAndFlockOrder(t *testing.T) {
	s, dir, _ := openTemp(t, Config{})
	src := mustPut(t, s, alice, []byte("progress"), RetentionOrigin)
	sub, err := s.Submit(SubmitRequest{
		Principal: alice, Tool: "document_ocr",
		Args: map[string]any{"source": src.ArtifactID}, Total: 4,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.FlushProgress(sub.Job.JobID); err == nil {
		t.Fatal("FlushProgress on queued job succeeded")
	}
	if _, err := s.MarkWorking(sub.Job.JobID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Progress(sub.Job.JobID, 2, 4, "/tmp/stage"); err == nil {
		t.Fatal("path stage progress accepted")
	}
	if _, err := s.Progress(sub.Job.JobID, 3, 2, "x"); err == nil {
		t.Fatal("done>total progress accepted")
	}
	// Second Open fails on the flock without recreating layout dirs.
	ingest := filepath.Join(dir, "ingest-tmp")
	if err := os.Remove(ingest); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(Config{Dir: dir}); !errors.Is(err, ErrLocked) {
		t.Fatalf("second Open err = %v; want ErrLocked", err)
	}
	if _, err := os.Stat(ingest); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("second Open recreated layout before flock")
	}
}

// B6: backup checksum manifest, gzip verification, trailing data,
// inside-store refusal, stream caps and quota.
func TestBackupIntegrity(t *testing.T) {
	s, dir, _ := openTemp(t, Config{})
	r := mustPut(t, s, alice, []byte("backup-integrity"), RetentionOrigin)
	var buf bytes.Buffer
	if err := s.Backup(&buf); err != nil {
		t.Fatal(err)
	}
	archive := buf.Bytes()

	// Inside-store destination refused.
	if err := s.BackupToFile(filepath.Join(dir, "state", "backup.tar.gz")); err == nil {
		t.Fatal("BackupToFile inside store succeeded")
	}
	if err := s.BackupToFile(filepath.Join(dir, "backup.tar.gz")); err == nil {
		t.Fatal("BackupToFile at store root succeeded")
	}

	// Appended garbage rejected, partial tree removed.
	restoreDir := filepath.Join(t.TempDir(), "restored-append")
	if _, err := Restore(restoreDir, bytes.NewReader(append(append([]byte{}, archive...), []byte("garbage")...))); err == nil {
		t.Fatal("restore with trailing garbage succeeded")
	}
	if _, err := os.Stat(restoreDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("partial restore not removed after trailing garbage")
	}
	// Truncation rejected.
	if _, err := Restore(filepath.Join(t.TempDir(), "restored-trunc"), bytes.NewReader(archive[:len(archive)-20])); err == nil {
		t.Fatal("truncated restore succeeded")
	}
	// Bit flip inside the archive rejected (gzip CRC / checksum manifest).
	tampered := append([]byte{}, archive...)
	tampered[len(tampered)/2] ^= 0xff
	if _, err := Restore(filepath.Join(t.TempDir(), "restored-tamper"), bytes.NewReader(tampered)); err == nil {
		t.Fatal("tampered restore succeeded")
	}
	// Quota cap enforced, partial removed.
	quotaDir := filepath.Join(t.TempDir(), "restored-quota")
	if _, err := RestoreWithOptions(quotaDir, bytes.NewReader(archive), RestoreOptions{MaxBytes: 4}); err == nil {
		t.Fatal("restore over quota cap succeeded")
	}
	if _, err := os.Stat(quotaDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("partial restore not removed after quota failure")
	}
	// Clean restore still works and verifies content.
	cleanDir := filepath.Join(t.TempDir(), "restored-clean")
	if _, err := Restore(cleanDir, bytes.NewReader(archive)); err != nil {
		t.Fatal(err)
	}
	s2 := reopen(t, cleanDir, Config{}, newFakeClock())
	if data, _, err := s2.Read(alice, r.ArtifactID); err != nil || string(data) != "backup-integrity" {
		t.Fatalf("restored read = %q, %v", data, err)
	}
}

// B6: archives without a checksum manifest, with unknown entries, or with
// oversize state records are rejected.
func TestRestoreCraftedArchives(t *testing.T) {
	craft := func(entries []struct {
		name string
		data []byte
		dir  bool
	}) []byte {
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		tw := tar.NewWriter(gz)
		for _, e := range entries {
			if e.dir {
				_ = tw.WriteHeader(&tar.Header{Name: e.name + "/", Mode: 0o700, Typeflag: tar.TypeDir})
				continue
			}
			_ = tw.WriteHeader(&tar.Header{Name: e.name, Mode: 0o600, Size: int64(len(e.data)), Typeflag: tar.TypeReg})
			_, _ = tw.Write(e.data)
		}
		_ = tw.Close()
		_ = gz.Close()
		return buf.Bytes()
	}
	type entry = struct {
		name string
		data []byte
		dir  bool
	}
	// No manifest.
	noManifest := craft([]entry{{"state", nil, true}, {"artifacts", nil, true}})
	if _, err := Restore(filepath.Join(t.TempDir(), "a"), bytes.NewReader(noManifest)); err == nil {
		t.Fatal("restore without checksum manifest succeeded")
	}
	// Unknown entry.
	unknown := craft([]entry{{"state", nil, true}, {"state/evil.json", []byte("{}"), false}})
	if _, err := Restore(filepath.Join(t.TempDir(), "b"), bytes.NewReader(unknown)); err == nil {
		t.Fatal("restore with unknown entry succeeded")
	}
	// Symlink entry.
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	_ = tw.WriteHeader(&tar.Header{Name: "state/", Mode: 0o700, Typeflag: tar.TypeDir})
	_ = tw.WriteHeader(&tar.Header{Name: "state/jobs", Mode: 0o777, Typeflag: tar.TypeSymlink, Linkname: "/etc"})
	_ = tw.Close()
	_ = gz.Close()
	if _, err := Restore(filepath.Join(t.TempDir(), "c"), &buf); err == nil {
		t.Fatal("restore with symlink entry succeeded")
	}
	// Oversize state record (stream cap, not buffered).
	big := craft([]entry{
		{"state", nil, true}, {"state/jobs", nil, true},
		{"state/jobs/job_12345678.json", make([]byte, maxStateRecordBytes+1), false},
	})
	if _, err := Restore(filepath.Join(t.TempDir(), "d"), bytes.NewReader(big)); err == nil {
		t.Fatal("restore with oversize state record succeeded")
	}
	// Duplicate entry.
	dup := craft([]entry{
		{"state", nil, true}, {"state", nil, true},
	})
	if _, err := Restore(filepath.Join(t.TempDir(), "e"), bytes.NewReader(dup)); err == nil {
		t.Fatal("restore with duplicate entry succeeded")
	}
}

// Major backup consistency: unknown/symlink store entries fail the backup
// instead of being archived.
func TestBackupRefusesUnknownEntries(t *testing.T) {
	s, dir, _ := openTemp(t, Config{})
	mustPut(t, s, alice, []byte("backup-unknown"), RetentionOrigin)
	if err := os.WriteFile(filepath.Join(dir, "state", "evil.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := s.Backup(&buf); err == nil {
		t.Fatal("backup with unknown state entry succeeded")
	}
	if err := os.Remove(filepath.Join(dir, "state", "evil.json")); err != nil {
		t.Fatal(err)
	}
	if err := s.Backup(&buf); err != nil {
		t.Fatalf("backup after cleanup: %v", err)
	}
}

// Major startup orphans: unknown scratch/ingest entries are swept and
// warnings contain no host paths.
func TestStartupOrphanSweepWarnings(t *testing.T) {
	s, dir, clock := openTemp(t, Config{})
	mustPut(t, s, alice, []byte("sweep"), RetentionOrigin)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "jobs", "job_unknown99", "tmp"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "jobs", "job_unknown99", "tmp", "secret"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ingest-tmp", "upload-part"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "state", "unknown.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	s2 := reopen(t, dir, Config{}, clock)
	if _, err := os.Stat(filepath.Join(dir, "jobs", "job_unknown99")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("unknown scratch not swept")
	}
	if _, err := os.Stat(filepath.Join(dir, "ingest-tmp", "upload-part")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("ingest temp not swept")
	}
	joined := strings.Join(s2.Warnings(), "\n")
	if strings.Contains(joined, dir) {
		t.Fatalf("warnings leak host path: %q", joined)
	}
	if !strings.Contains(joined, "quarantined corrupt unknown") {
		t.Fatalf("warnings missing unknown quarantine: %q", joined)
	}
}

// Manifest validation strictness (major).
func TestManifestValidationStrict(t *testing.T) {
	base := func() *Manifest {
		return &Manifest{
			SchemaVersion: 1, JobID: "job_12345678", Tool: "document_ocr",
			ExecutedOn: ExecutedOn{DeploymentProfile: "vm-doc", Arch: "amd64"},
			Inputs:     []ManifestArtifactRef{}, Outputs: []ManifestArtifactRef{},
			Engines: []EngineProvenance{}, Steps: []StepRecord{},
			CreatedAt: "2026-12-25T05:00:00Z", CompletedAt: "2026-12-25T05:01:00Z",
			Warnings: []string{},
		}
	}
	if err := base().Validate(); err != nil {
		t.Fatalf("valid manifest rejected: %v", err)
	}
	mutants := []func(*Manifest){
		func(m *Manifest) { m.SchemaVersion = 0 },
		func(m *Manifest) { m.Inputs = nil },
		func(m *Manifest) { m.Recipe = "receipt_archive" },
		func(m *Manifest) { m.CompletedAt = "2026-12-25T04:00:00Z" },
		func(m *Manifest) { m.Warnings = []string{"see /home/agent/x"} },
		func(m *Manifest) {
			id := ArtifactIDFor([]byte("x"))
			h, _ := hashOfArtifactID(id)
			ref := ManifestArtifactRef{ArtifactID: id, SHA256: h, Bytes: 1, MediaType: "application/pdf"}
			m.Outputs = []ManifestArtifactRef{ref, ref}
		},
		func(m *Manifest) {
			m.Steps = []StepRecord{
				{StepID: "a", Name: "a", Status: "completed", StartedAt: m.CreatedAt, FinishedAt: m.CompletedAt},
				{StepID: "a", Name: "b", Status: "completed", StartedAt: m.CreatedAt, FinishedAt: m.CompletedAt},
			}
		},
	}
	for i, mutate := range mutants {
		m := base()
		mutate(m)
		if err := m.Validate(); err == nil {
			t.Fatalf("manifest mutant %d accepted", i)
		}
	}
	// JSON round-trip through decodeManifest rejects trailing data.
	raw, _ := json.Marshal(base())
	if _, err := decodeManifest(append(raw, []byte(" {}")...)); err == nil {
		t.Fatal("manifest with trailing data accepted")
	}
}

// candidate_quads manifest validation,
// round-trip, and clone independence.
func TestManifestCandidateQuads(t *testing.T) {
	quad := `[[10,10],[110,10],[110,210],[10,210]]`
	base := func() *Manifest {
		return &Manifest{
			SchemaVersion: 1, JobID: "job_12345678", Tool: "scan_process",
			ExecutedOn: ExecutedOn{DeploymentProfile: "vm-doc", Arch: "amd64"},
			Inputs:     []ManifestArtifactRef{}, Outputs: []ManifestArtifactRef{},
			Engines: []EngineProvenance{}, Steps: []StepRecord{},
			CreatedAt: "2026-12-25T05:00:00Z", CompletedAt: "2026-12-25T05:01:00Z",
			Warnings: []string{},
			ReviewItems: []ReviewItem{{
				ItemID: "scan-0-1", Stage: "corners",
				Reason: "corner_disagreement", Severity: "blocking",
				CandidateQuads: json.RawMessage(
					`{"classical":` + quad + `,"docaligner":` + quad + `}`),
			}},
		}
	}
	m := base()
	if err := m.Validate(); err != nil {
		t.Fatalf("valid candidate_quads manifest rejected: %v", err)
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	back, err := decodeManifest(raw)
	if err != nil {
		t.Fatalf("candidate_quads manifest round-trip: %v", err)
	}
	if string(back.ReviewItems[0].CandidateQuads) !=
		string(m.ReviewItems[0].CandidateQuads) {
		t.Fatalf("candidate_quads round-trip mismatch: %s",
			back.ReviewItems[0].CandidateQuads)
	}
	cloned := cloneReviewItems(m.ReviewItems)
	cloned[0].CandidateQuads[0] = 'x'
	if m.ReviewItems[0].CandidateQuads[0] == 'x' {
		t.Fatal("cloneReviewItems shares CandidateQuads backing array")
	}
	rotated := `[[110,10],[110,210],[10,210],[10,10]]`
	fivePoints := `[[10,10],[110,10],[110,210],[10,210],[10,10]]`
	threeCoords := `[[10,10,0],[110,10,0],[110,210,0],[10,210,0]]`
	for _, labeled := range []string{
		`{}`,
		`{"other":` + quad + `}`,
		`{"classical":` + rotated + `}`,
		`{"classical":` + quad + `,"classical":` + quad + `}`,
		`[]`,
		// L1: exactly 4 points x 2 coords; a 5th point or 3rd
		// coordinate must not be silently discarded by array decode.
		`{"classical":` + fivePoints + `}`,
		`{"docaligner":` + threeCoords + `}`,
		`{"classical":[[10,10],[110,10],[110,210]]}`,
		`{"classical":[[10],[110,10],[110,210],[10,210]]}`,
	} {
		bad := base()
		bad.ReviewItems[0].CandidateQuads = json.RawMessage(labeled)
		if err := bad.Validate(); err == nil {
			t.Errorf("invalid candidate_quads %s accepted", labeled)
		}
	}
	// L1: singular candidate_quad is equally strict.
	for _, singular := range []string{fivePoints, threeCoords} {
		bad := base()
		bad.ReviewItems[0].CandidateQuad = json.RawMessage(singular)
		if err := bad.Validate(); err == nil {
			t.Errorf("invalid candidate_quad %s accepted", singular)
		}
	}
	good := base()
	good.ReviewItems[0].CandidateQuad = json.RawMessage(quad)
	if err := good.Validate(); err != nil {
		t.Errorf("valid candidate_quad rejected: %v", err)
	}
}

// B1: representative Runner pipeline stages ("-" separator) are
// accepted by Store.Progress and apply done/total; the old ":"
// form is still rejected (Go regex is not loosened).
func TestProgressAcceptsRunnerStages(t *testing.T) {
	s, _, _ := openTemp(t, Config{})
	src := mustPut(t, s, alice, []byte("in"), RetentionOrigin)
	sub, err := s.Submit(SubmitRequest{
		Principal: alice, Tool: "document_pipeline",
		Args:  map[string]any{"recipe": "receipt_archive", "inputs": []any{src.ArtifactID}},
		Total: 400,
	})
	if err != nil {
		t.Fatal(err)
	}
	jobID := sub.Job.JobID
	if _, err := s.MarkWorking(jobID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Progress(jobID, 1, 400, "searchable_pdf:document_ocr:ocr"); err == nil {
		t.Fatal("colon stage accepted; reStage must stay strict")
	}
	stages := []struct {
		done  int64
		stage string
	}{
		{116, "searchable_pdf-document_ocr-ocr"},
		{200, "receipt_archive-process_receipt_input"},
		{250, "receipt_archive-scan_process-scan"},
		{299, "receipt_archive-document_ocr-ocr"},
	}
	for _, tc := range stages {
		job, err := s.Progress(jobID, tc.done, 400, tc.stage)
		if err != nil {
			t.Fatalf("Progress(%d, %q): %v", tc.done, tc.stage, err)
		}
		if job.Done != tc.done || job.Total != 400 || job.Stage != tc.stage {
			t.Fatalf("Progress(%d, %q) applied as done=%d total=%d stage=%q",
				tc.done, tc.stage, job.Done, job.Total, job.Stage)
		}
	}
	if err := s.FlushProgress(jobID); err != nil {
		t.Fatal(err)
	}
	flushed, err := s.GetJob(alice, jobID)
	if err != nil {
		t.Fatal(err)
	}
	if flushed.Done != 299 || flushed.Total != 400 ||
		flushed.Stage != "receipt_archive-document_ocr-ocr" {
		t.Fatalf("flushed progress = done=%d total=%d stage=%q",
			flushed.Done, flushed.Total, flushed.Stage)
	}
}
