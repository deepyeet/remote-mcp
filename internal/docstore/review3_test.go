package docstore

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// B1: GC with blob/record and their prefix directories already gone
// succeeds by syncing the nearest ancestor and never poisons; a sync
// failure on that missing-target path is plain/retryable, not ambiguous.
func TestGCMissingBlobAndParentNoPoison(t *testing.T) {
	var armed atomic.Bool
	hook := func(step string) error {
		if armed.Load() && step == "fs.dirsync:remove:artifacts/sha256" {
			return errors.New("simulated ancestor fsync failure")
		}
		return nil
	}
	s, dir, _ := openTemp(t, Config{FaultHook: hook})
	res := mustPut(t, s, alice, []byte("gc-missing"), RetentionOrigin)
	hash, _ := hashOfArtifactID(res.ArtifactID)
	// Blob, artifact record and both prefix dirs vanish externally.
	for _, p := range []string{
		filepath.Join(dir, "artifacts", "sha256", hash[:2]),
		filepath.Join(dir, "state", "artifacts", hash[:2]),
	} {
		if err := os.RemoveAll(p); err != nil {
			t.Fatal(err)
		}
	}
	armed.Store(true)
	if _, err := s.Delete(alice, res.ArtifactID, res.ArtifactID); err == nil || errors.Is(err, ErrAmbiguous) {
		t.Fatalf("missing-target sync failure err = %v; want plain error", err)
	}
	armed.Store(false)
	// Not poisoned: retry finishes the delete, fresh work succeeds.
	if _, err := s.Delete(alice, res.ArtifactID, res.ArtifactID); err != nil {
		t.Fatalf("retry delete after missing-parent GC: %v", err)
	}
	if _, err := s.Put(PutRequest{Principal: alice, Data: []byte("after-gc"), MediaType: "application/pdf", Retention: RetentionOrigin}); err != nil {
		t.Fatalf("Put after missing-parent GC (poisoned?): %v", err)
	}
}

// B2/minor: symlinked root refused; second Open touches nothing (no
// chmod/recreate, even with .lock unlinked -- the state-dir flock
// holds); hardlinked .lock refused.
func TestRootSwapLockNlinkSecondOpenTouch(t *testing.T) {
	s, dir, clock := openTemp(t, Config{})
	mustPut(t, s, alice, []byte("lock-src"), RetentionOrigin)

	// Symlinked root is refused, never followed.
	link := filepath.Join(t.TempDir(), "link-store")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(Config{Dir: link}); err == nil {
		t.Fatal("Open through symlinked root succeeded")
	}
	// Restore target symlink refused.
	var buf bytes.Buffer
	if err := s.Backup(&buf); err != nil {
		t.Fatal(err)
	}
	if _, err := Restore(link, bytes.NewReader(buf.Bytes())); err == nil {
		t.Fatal("Restore into symlinked target succeeded")
	}

	// Loosen modes, delete layout + lock; second Open must fail locked
	// without tightening or recreating anything.
	for p, mode := range map[string]os.FileMode{
		dir: 0o755, filepath.Join(dir, "state"): 0o755,
		filepath.Join(dir, "state", ".lock"): 0o644,
	} {
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Remove(filepath.Join(dir, "ingest-tmp")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, "state", ".lock")); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(Config{Dir: dir}); !errors.Is(err, ErrLocked) {
		t.Fatalf("second Open err = %v; want ErrLocked", err)
	}
	for p, mode := range map[string]os.FileMode{
		dir: 0o755, filepath.Join(dir, "state"): 0o755,
	} {
		fi, err := os.Stat(p)
		if err != nil || fi.Mode().Perm() != mode {
			t.Fatalf("second Open touched %s mode = %o, %v; want %o", p, fi.Mode().Perm(), err, mode)
		}
	}
	if _, err := os.Lstat(filepath.Join(dir, "ingest-tmp")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("second Open recreated ingest-tmp: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(dir, "state", ".lock")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("second Open recreated .lock: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	// Reopen recreates .lock and tightens; then hardlink it and refuse.
	s = reopen(t, dir, Config{}, clock)
	if fi, _ := os.Stat(dir); fi.Mode().Perm() != 0o700 {
		t.Fatalf("root mode after reopen = %o; want 700", fi.Mode().Perm())
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	hard := filepath.Join(filepath.Dir(dir), "lock-hardlink")
	if err := os.Link(filepath.Join(dir, "state", ".lock"), hard); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(Config{Dir: dir}); err == nil {
		t.Fatal("Open with hardlinked .lock succeeded")
	}
	if err := os.Remove(hard); err != nil {
		t.Fatal(err)
	}
	s = reopen(t, dir, Config{}, clock)
	_ = s.Close()
}

// M1: ambiguous failures in best-effort steps (tombstone update,
// scratch wipe, tombstone removal on re-put) surface ErrAmbiguous from
// the public operation instead of reporting success on a poisoned store.
func TestAmbiguousBestEffortSurfaces(t *testing.T) {
	// Tombstone blob_unlinked update: first tombstone rename (initial
	// write) succeeds, second (best-effort update) fsync fails.
	var tombRenames atomic.Int64
	var armed atomic.Bool
	hook := func(step string) error {
		if armed.Load() && strings.HasPrefix(step, "fs.dirsync:rename:state/tombstones/") {
			if tombRenames.Add(1) == 2 {
				return errors.New("simulated fsync failure")
			}
		}
		return nil
	}
	s, dir, clock := openTemp(t, Config{FaultHook: hook})
	res := mustPut(t, s, alice, []byte("ambig-tombstone"), RetentionOrigin)
	armed.Store(true)
	if _, err := s.Delete(alice, res.ArtifactID, res.ArtifactID); !errors.Is(err, ErrAmbiguous) {
		t.Fatalf("Delete with ambiguous tombstone update err = %v; want ErrAmbiguous", err)
	}
	armed.Store(false)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = reopen(t, dir, Config{FaultHook: hook}, clock)
	if s.HasAccess(alice, res.ArtifactID) {
		t.Fatal("grant survived delete after reconcile")
	}

	// Scratch wipe on Cancel.
	sub, err := s.Submit(SubmitRequest{Principal: alice, Tool: "document_ocr", Args: map[string]any{"source": mustPut(t, s, alice, []byte("ambig-scratch-src"), RetentionOrigin).ArtifactID}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.MarkWorking(sub.Job.JobID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.JobScratchDir(sub.Job.JobID); err != nil {
		t.Fatal(err)
	}
	wipeHook := func(step string) error {
		if armed.Load() && step == "fs.dirsync:remove:jobs" {
			return errors.New("simulated fsync failure")
		}
		return nil
	}
	_ = wipeHook
	// Reopen with the wipe hook armed only for the cancel.
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = reopen(t, dir, Config{FaultHook: wipeHook}, clock)
	// Job was working at close: recovered as failed; submit a fresh one.
	src2 := mustPut(t, s, alice, []byte("ambig-scratch-src2"), RetentionOrigin)
	sub, err = s.Submit(SubmitRequest{Principal: alice, Tool: "document_ocr", Args: map[string]any{"source": src2.ArtifactID}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.MarkWorking(sub.Job.JobID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.JobScratchDir(sub.Job.JobID); err != nil {
		t.Fatal(err)
	}
	armed.Store(true)
	job, _, err := s.Cancel(alice, sub.Job.JobID, "stop")
	if !errors.Is(err, ErrAmbiguous) || job == nil || job.State != StateCancelled {
		t.Fatalf("Cancel with ambiguous scratch wipe = %+v, %v; want cancelled + ErrAmbiguous", job, err)
	}
	armed.Store(false)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	// Tombstone removal on re-put.
	s, dir, clock = openTemp(t, Config{FaultHook: func(step string) error {
		if armed.Load() && strings.HasPrefix(step, "fs.dirsync:remove:state/tombstones/") {
			return errors.New("simulated fsync failure")
		}
		return nil
	}})
	res = mustPut(t, s, alice, []byte("ambig-reput"), RetentionOrigin)
	if _, err := s.Delete(alice, res.ArtifactID, res.ArtifactID); err != nil {
		t.Fatal(err)
	}
	armed.Store(true)
	if _, err := s.Put(PutRequest{Principal: alice, Data: []byte("ambig-reput"), MediaType: "application/pdf", Retention: RetentionOrigin}); !errors.Is(err, ErrAmbiguous) {
		t.Fatalf("re-Put with ambiguous tombstone removal err = %v; want ErrAmbiguous", err)
	}
	armed.Store(false)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = reopen(t, dir, Config{}, clock)
	if !s.HasAccess(alice, res.ArtifactID) {
		t.Fatal("grant missing after ambiguous re-put reconcile")
	}
}

// M2: quad_overrides duplicate normalized keys rejected; a form field
// named password_ref is literal data.
func TestQuadDuplicateAndFormPasswordRefLiteral(t *testing.T) {
	s, _, _ := openTemp(t, Config{})
	art := mustPut(t, s, alice, []byte("quad-src"), RetentionOrigin)
	quad := []any{[]any{0.0, 0.0}, []any{1.0, 0.0}, []any{1.0, 1.0}, []any{0.0, 1.0}}
	upper := "SHA256:" + strings.ToUpper(strings.TrimPrefix(art.ArtifactID, "sha256:"))
	if _, err := s.Submit(SubmitRequest{Principal: alice, Tool: "scan_process", Args: map[string]any{
		"sources": []any{art.ArtifactID}, "profile": "receipt",
		"quad_overrides": map[string]any{art.ArtifactID: quad, upper: quad},
	}}); !errors.Is(err, ErrValidation) {
		t.Fatalf("duplicate normalized quad key err = %v; want ErrValidation", err)
	}
	// Form field password_ref with a non-ref literal value, and with a
	// ref-shaped value: both literal, neither needs a secret.
	for _, v := range []string{"not a ref!", "vault:doc-pw"} {
		if _, err := s.Submit(SubmitRequest{Principal: alice, Tool: "form_fill", Args: map[string]any{
			"source": art.ArtifactID,
			"values": map[string]any{"password_ref": v, "owner_password_ref": v},
		}}); err != nil {
			t.Fatalf("form_fill literal password_ref %q: %v", v, err)
		}
		if _, err := s.Submit(SubmitRequest{Principal: alice, Tool: "form_fill", Args: map[string]any{
			"template_artifact_id": art.ArtifactID,
			"records":              []any{map[string]any{"password_ref": v}},
		}}); err != nil {
			t.Fatalf("form_fill records literal password_ref %q: %v", v, err)
		}
	}
	// Genuine top-level password_ref still works.
	if _, err := s.Submit(SubmitRequest{Principal: alice, Tool: "form_fill", Args: map[string]any{
		"source": art.ArtifactID, "password_ref": "vault:doc-pw",
		"values": map[string]any{"password_ref": "literal"},
	}}); err != nil {
		t.Fatalf("form_fill genuine+literal password_ref: %v", err)
	}
}

// M3: MaxStartupRecords counts manifests and aborts during enumeration.
func TestMaxStartupRecordsCountsManifests(t *testing.T) {
	s, dir, clock := openTemp(t, Config{})
	src := mustPut(t, s, alice, []byte("cap-src"), RetentionOrigin)
	sub, err := s.Submit(SubmitRequest{Principal: alice, Tool: "document_pipeline", Args: map[string]any{"recipe": "receipt_archive", "inputs": []any{src.ArtifactID}}, Total: 1})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.MarkWorking(sub.Job.JobID); err != nil {
		t.Fatal(err)
	}
	out := []byte("cap-out")
	if _, err := s.Complete(sub.Job.JobID, CompleteRequest{
		Blobs:  []ProducedBlob{{Data: out, MediaType: "application/pdf", Role: "output"}},
		Result: pipelineResult(sub.Job.JobID),
		Manifest: &Manifest{
			ExecutedOn: ExecutedOn{DeploymentProfile: "vm-doc", Arch: "amd64"},
			Inputs:     []ManifestArtifactRef{}, Engines: []EngineProvenance{},
			Steps: []StepRecord{}, Warnings: []string{},
		},
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	// Many manifest files: enumeration alone must trip a small cap
	// even though every manifest would be quarantined as orphan.
	for i := 0; i < 40; i++ {
		name := filepath.Join(dir, "artifacts", "manifests", "job_orphan"+strings.Repeat("x", 4)+string(rune('a'+i%26))+string(rune('0'+i/26))+".json")
		if err := os.WriteFile(name, []byte("{}"), 0o400); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := Open(Config{Dir: dir, Now: clock.Now, MaxStartupRecords: 30}); err == nil ||
		!strings.Contains(err.Error(), "startup record count exceeds cap") {
		t.Fatalf("Open over manifest cap err = %v; want cap error", err)
	}
	// Generous cap opens (orphans quarantined).
	s = reopen(t, dir, Config{MaxStartupRecords: 100000}, clock)
	_ = s.Close()
}

// M5: quarantined symlink/hardlink are skipped with explicit
// placeholders + warning; backup/restore otherwise succeed.
func TestBackupQuarantinedSymlinkHardlinkPlaceholder(t *testing.T) {
	s, dir, clock := openTemp(t, Config{})
	res := mustPut(t, s, alice, []byte("placeholder-src"), RetentionOrigin)
	corrupt := filepath.Join(dir, "state", "corrupt")
	if err := os.Symlink("/etc/passwd", filepath.Join(corrupt, "evil-link")); err != nil {
		t.Fatal(err)
	}
	orig := filepath.Join(corrupt, "hard-orig")
	if err := os.WriteFile(orig, []byte("hardlinked"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(orig, filepath.Join(corrupt, "hard-copy")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(corrupt, "keep.bin"), []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := s.Backup(&buf); err != nil {
		t.Fatalf("Backup with quarantined symlink/hardlink: %v", err)
	}
	if !strings.Contains(strings.Join(s.Warnings(), "\n"), "backup skipped quarantined") {
		t.Fatalf("warnings missing backup skip: %v", s.Warnings())
	}
	target := filepath.Join(t.TempDir(), "restored")
	rres, err := Restore(target, bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatalf("Restore placeholder archive: %v", err)
	}
	if rres.SkippedQuarantinePlaceholders < 2 {
		t.Fatalf("placeholder count = %d; want >= 2", rres.SkippedQuarantinePlaceholders)
	}
	entries, err := os.ReadDir(filepath.Join(target, "state", "corrupt"))
	if err != nil {
		t.Fatal(err)
	}
	var placeholders int
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "backup-skipped-") {
			placeholders++
			raw, err := os.ReadFile(filepath.Join(target, "state", "corrupt", e.Name()))
			if err != nil || !strings.Contains(string(raw), "skipped_quarantine_entry") {
				t.Fatalf("placeholder content = %q, %v", raw, err)
			}
		}
		if e.Name() == "evil-link" || e.Name() == "hard-orig" || e.Name() == "hard-copy" {
			t.Fatalf("skipped quarantine entry %s was restored", e.Name())
		}
	}
	if placeholders < 2 {
		t.Fatalf("restored placeholders = %d; want >= 2", placeholders)
	}
	if data, err := os.ReadFile(filepath.Join(target, "state", "corrupt", "keep.bin")); err != nil || string(data) != "keep" {
		t.Fatalf("kept quarantine file = %q, %v", data, err)
	}
	s2 := reopen(t, target, Config{}, clock)
	if !s2.HasAccess(alice, res.ArtifactID) {
		t.Fatal("restored grant missing")
	}
	_ = s2.Close()
}

// Minors: Pin no-op transitions, FlushProgress cap, List limit 0,
// Submit job_id oracle, host paths in free text, manifest duplicate
// keys + duplicate roles, empty archive.
func TestReview3Minors(t *testing.T) {
	s, dir, clock := openTemp(t, Config{})
	deriv := mustPut(t, s, alice, []byte("pin-deriv"), RetentionDerivative)
	g0, err := s.Grant(alice, deriv.ArtifactID)
	if err != nil {
		t.Fatal(err)
	}
	// Unpinning an unpinned grant does not extend expiry.
	clock.Advance(time.Hour)
	if _, err := s.Pin(alice, deriv.ArtifactID, false); err != nil {
		t.Fatal(err)
	}
	g1, _ := s.Grant(alice, deriv.ArtifactID)
	if g1.ExpiresAt != g0.ExpiresAt || g1.EnvelopeVersion != g0.EnvelopeVersion {
		t.Fatalf("unpin no-op changed grant: %+v -> %+v", g0, g1)
	}
	// Pin, pin again (no-op), unpin (TTL restarts), unpin again (no-op).
	if _, err := s.Pin(alice, deriv.ArtifactID, true); err != nil {
		t.Fatal(err)
	}
	gp, _ := s.Grant(alice, deriv.ArtifactID)
	clock.Advance(time.Hour)
	if _, err := s.Pin(alice, deriv.ArtifactID, true); err != nil {
		t.Fatal(err)
	}
	gp2, _ := s.Grant(alice, deriv.ArtifactID)
	if gp2.EnvelopeVersion != gp.EnvelopeVersion {
		t.Fatal("pin no-op churned version")
	}
	if _, err := s.Pin(alice, deriv.ArtifactID, false); err != nil {
		t.Fatal(err)
	}
	gu, _ := s.Grant(alice, deriv.ArtifactID)
	if gu.ExpiresAt == "" || gu.ExpiresAt <= gp.ExpiresAt && gp.ExpiresAt != "" {
		t.Fatalf("unpin expiry = %q", gu.ExpiresAt)
	}
	clock.Advance(time.Hour)
	if _, err := s.Pin(alice, deriv.ArtifactID, false); err != nil {
		t.Fatal(err)
	}
	gu2, _ := s.Grant(alice, deriv.ArtifactID)
	if gu2.ExpiresAt != gu.ExpiresAt {
		t.Fatalf("second unpin extended expiry %q -> %q", gu.ExpiresAt, gu2.ExpiresAt)
	}

	// List limit 0 = no caller limit (hard cap applies).
	list, err := s.List(alice, "", 0)
	if err != nil || len(list) != 1 {
		t.Fatalf("List limit0 = %v, %v", list, err)
	}
	jobs, err := s.ListJobs(alice, "", 0)
	if err != nil || len(jobs) != 0 {
		t.Fatalf("ListJobs limit0 = %v, %v", jobs, err)
	}

	// Submit job_id oracle: bob probing alice's job_id gets ErrNotFound.
	src := mustPut(t, s, alice, []byte("oracle-src"), RetentionOrigin)
	bobSrc := mustPut(t, s, bob, []byte("oracle-bob"), RetentionOrigin)
	sub, err := s.Submit(SubmitRequest{Principal: alice, Tool: "document_ocr", Args: map[string]any{"source": src.ArtifactID}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Submit(SubmitRequest{Principal: bob, Tool: "document_ocr", JobID: sub.Job.JobID,
		Args: map[string]any{"source": bobSrc.ArtifactID}}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("bob probing alice job_id err = %v; want ErrNotFound", err)
	}
	if _, err := s.Submit(SubmitRequest{Principal: alice, Tool: "document_ocr", JobID: sub.Job.JobID,
		Args: map[string]any{"source": src.ArtifactID}}); !errors.Is(err, ErrExists) {
		t.Fatalf("alice reusing own job_id err = %v; want ErrExists", err)
	}

	// Host paths in free text: cancel reason + structured needs_input.
	for _, reason := range []string{"see /data/secret/x", `open C:\Users\alice\x`, "at ~/secret", "via file:///etc/passwd", `share \\server\share\x`, "rel ../secret"} {
		if _, _, err := s.Cancel(alice, sub.Job.JobID, reason); !errors.Is(err, ErrValidation) {
			t.Fatalf("Cancel reason %q err = %v; want ErrValidation", reason, err)
		}
	}
	// FlushProgress cap: first explicit flush allowed, immediate
	// second progress+flush is rate-capped, after interval allowed.
	if _, err := s.MarkWorking(sub.Job.JobID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Progress(sub.Job.JobID, 1, 10, "ocr"); err != nil {
		t.Fatal(err)
	}
	if err := s.FlushProgress(sub.Job.JobID); err != nil {
		t.Fatalf("first FlushProgress: %v", err)
	}
	if _, err := s.Progress(sub.Job.JobID, 2, 10, "ocr"); err != nil {
		t.Fatal(err)
	}
	if err := s.FlushProgress(sub.Job.JobID); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("immediate second FlushProgress err = %v; want rate cap", err)
	}
	clock.Advance(2 * time.Second)
	if err := s.FlushProgress(sub.Job.JobID); err != nil {
		t.Fatalf("FlushProgress after interval: %v", err)
	}
	_ = dir
}

func TestManifestDuplicateKeysAndRoles(t *testing.T) {
	// Duplicate keys at any depth rejected by decodeManifest.
	raw := []byte(`{"schema_version":1,"schema_version":1,"job_id":"job_12345678","tool":"document_ocr","executed_on":{"deployment_profile":"vm-doc","arch":"amd64"},"inputs":[],"outputs":[],"engines":[],"steps":[],"created_at":"2026-12-25T05:00:00Z","completed_at":"2026-12-25T05:00:00Z","warnings":[]}`)
	if _, err := decodeManifest(raw); err == nil {
		t.Fatal("manifest with duplicate keys accepted")
	}
	nested := []byte(`{"schema_version":1,"job_id":"job_12345678","tool":"document_ocr","executed_on":{"deployment_profile":"vm-doc","deployment_profile":"vm-doc","arch":"amd64"},"inputs":[],"outputs":[],"engines":[],"steps":[],"created_at":"2026-12-25T05:00:00Z","completed_at":"2026-12-25T05:00:00Z","warnings":[]}`)
	if _, err := decodeManifest(nested); err == nil {
		t.Fatal("manifest with nested duplicate keys accepted")
	}

	// Same artifact under two roles completes with a manifest.
	s, _, _ := openTemp(t, Config{})
	src := mustPut(t, s, alice, []byte("dup-role-src"), RetentionOrigin)
	sub, err := s.Submit(SubmitRequest{Principal: alice, Tool: "document_pipeline", Args: map[string]any{"recipe": "receipt_archive", "inputs": []any{src.ArtifactID}}, Total: 1})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.MarkWorking(sub.Job.JobID); err != nil {
		t.Fatal(err)
	}
	out := []byte("dup-role-out")
	outID := ArtifactIDFor(out)
	done, err := s.Complete(sub.Job.JobID, CompleteRequest{
		Blobs: []ProducedBlob{{Data: out, MediaType: "application/pdf", Role: "output", Label: "a.pdf"}},
		Outputs: []OutputRef{
			{ArtifactID: outID, Role: "output", MediaType: "application/pdf", Bytes: int64(len(out)), Label: "a.pdf"},
			{ArtifactID: outID, Role: "variant", MediaType: "application/pdf", Bytes: int64(len(out)), Label: "b.pdf"},
		},
		Result: pipelineResult(sub.Job.JobID),
		Manifest: &Manifest{
			ExecutedOn: ExecutedOn{DeploymentProfile: "vm-doc", Arch: "amd64"},
			Inputs:     []ManifestArtifactRef{}, Engines: []EngineProvenance{},
			Steps: []StepRecord{}, Warnings: []string{},
		},
	})
	if err != nil || len(done.Outputs) != 2 {
		t.Fatalf("duplicate-role complete = %+v, %v", done, err)
	}
	m, err := s.ReadManifest(alice, sub.Job.JobID)
	if err != nil || len(m.Outputs) != 2 {
		t.Fatalf("duplicate-role manifest = %+v, %v", m, err)
	}
	// Exact (artifact, role) duplicate still rejected.
	m.Outputs = append(m.Outputs, m.Outputs[0])
	if err := m.Validate(); err == nil {
		t.Fatal("manifest exact duplicate role accepted")
	}
	// Host path in manifest free text rejected by Validate.
	m.Outputs = m.Outputs[:2]
	m.Warnings = []string{"see /data/secret"}
	if err := m.Validate(); err == nil {
		t.Fatal("manifest warning host path accepted")
	}
	m.Warnings = []string{}
	m.Engines = []EngineProvenance{{Name: "ocr", Version: "1", ModelName: "/srv/models/x"}}
	if err := m.Validate(); err == nil {
		t.Fatal("manifest engine host path accepted")
	}
}

func TestRestoreEmptyArchiveRejected(t *testing.T) {
	// Manifest-only archive (no core dirs) is not a backup.
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	manifest, _ := json.Marshal(backupManifest{Version: 1, Files: []backupFileEntry{}})
	if err := tw.WriteHeader(&tar.Header{Name: backupManifestName, Mode: 0o600, Size: int64(len(manifest)), Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(manifest); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "restored")
	if _, err := Restore(target, bytes.NewReader(buf.Bytes())); err == nil {
		t.Fatal("manifest-only empty archive restored")
	}
	if _, err := os.Lstat(target); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("empty-archive restore left target: %v", err)
	}
	// Null files list rejected too.
	buf.Reset()
	gz = gzip.NewWriter(&buf)
	tw = tar.NewWriter(gz)
	manifest = []byte(`{"version":1,"files":null}`)
	if err := tw.WriteHeader(&tar.Header{Name: backupManifestName, Mode: 0o600, Size: int64(len(manifest)), Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(manifest); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := Restore(target, bytes.NewReader(buf.Bytes())); err == nil {
		t.Fatal("null-files archive restored")
	}
}

// M3: nested transient trees are counted during startup enumeration.
func TestStartupTransientTreeCounted(t *testing.T) {
	s, dir, _ := openTemp(t, Config{})
	tree := filepath.Join(dir, "jobs", "job_scratchtree", "a", "b")
	if err := os.MkdirAll(tree, 0o700); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 10; i++ {
		if err := os.WriteFile(filepath.Join(tree, string(rune('a'+i))+".bin"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	s.cfg.MaxStartupRecords = s.startupRecords + 5
	if err := s.removeAllStartupCounted("jobs/job_scratchtree"); err == nil ||
		!strings.Contains(err.Error(), "startup record count exceeds cap") {
		t.Fatalf("counted transient removal err = %v; want cap error", err)
	}
	if _, err := os.Lstat(tree); err != nil {
		t.Fatalf("tree removed despite cap error: %v", err)
	}
}
