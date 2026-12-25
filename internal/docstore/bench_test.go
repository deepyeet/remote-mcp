package docstore

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// BenchmarkStartup10k measures Open() startup scan with 10,000 artifacts
// (blob + artifact record + grant record each). Plan v2 acceptance:
// <250ms on the amd64 VM deployment (vm-doc) -- this is a VM-only
// acceptance gate, not a Pi (arm64) gate. Pi trigger: >500ms startup
// at 10k artifacts on pi-doc, or >25k artifacts, means re-evaluate
// (sqlite migration) rather than weakening validation. ReportAllocs
// is on: allocations are dominated by the worker envelope validator's
// generic decode/CRC passes (several copies per record), which is the
// price of validating every record on load; docstore-side decode is
// a single typed Unmarshal after that gate.
// Setup writes records directly (no fsync) to simulate an existing store;
// only Open/Close is timed.
func BenchmarkStartup10k(b *testing.B) {
	dir := filepath.Join(b.TempDir(), "docstore")
	clock := newFakeClock()
	ph, err := PrincipalHash(alice)
	if err != nil {
		b.Fatal(err)
	}
	// Create layout via a real Open, then seed files directly.
	s, err := Open(Config{Dir: dir, Now: clock.Now})
	if err != nil {
		b.Fatal(err)
	}
	if err := s.Close(); err != nil {
		b.Fatal(err)
	}
	now := formatTS(clock.Now())
	for i := 0; i < 10000; i++ {
		data := []byte(fmt.Sprintf("artifact-%d", i))
		id := ArtifactIDFor(data)
		hash, _ := hashOfArtifactID(id)
		blob := filepath.Join(dir, "artifacts", "sha256", hash[:2], hash)
		if err := os.MkdirAll(filepath.Dir(blob), 0o700); err != nil {
			b.Fatal(err)
		}
		if err := os.WriteFile(blob, data, 0o400); err != nil {
			b.Fatal(err)
		}
		art := &Artifact{
			ArtifactID: id, Bytes: int64(len(data)), MediaType: "application/octet-stream",
			Refcount: 1, CreatedAt: now,
		}
		raw, err := encodeRecord("artifact", 1, art)
		if err != nil {
			b.Fatal(err)
		}
		artPath := filepath.Join(dir, "state", "artifacts", hash[:2], hash+".json")
		if err := os.MkdirAll(filepath.Dir(artPath), 0o700); err != nil {
			b.Fatal(err)
		}
		if err := os.WriteFile(artPath, raw, 0o600); err != nil {
			b.Fatal(err)
		}
		grant := &Grant{
			ArtifactID: id, PrincipalHash: ph, Bytes: int64(len(data)),
			MediaType: "application/octet-stream", Retention: RetentionOrigin, CreatedAt: now,
		}
		raw, err = encodeRecord("artifact_grant", 1, grant)
		if err != nil {
			b.Fatal(err)
		}
		grantPath := filepath.Join(dir, "state", "grants", ph, hash+".json")
		if err := os.MkdirAll(filepath.Dir(grantPath), 0o700); err != nil {
			b.Fatal(err)
		}
		if err := os.WriteFile(grantPath, raw, 0o600); err != nil {
			b.Fatal(err)
		}
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		store, err := Open(Config{Dir: dir, Now: clock.Now})
		if err != nil {
			b.Fatal(err)
		}
		if len(store.artifacts) != 10000 {
			b.Fatalf("scanned %d artifacts; want 10000", len(store.artifacts))
		}
		if err := store.Close(); err != nil {
			b.Fatal(err)
		}
	}
	b.StopTimer()
	if b.N > 0 {
		per := time.Duration(b.Elapsed().Nanoseconds() / int64(b.N))
		b.Logf("startup scan 10k artifacts: %v/op (VM acceptance <250ms; Pi trigger >500ms)", per)
	}
}

// BenchmarkStartupRealistic10k seeds a mixed store: 10,000 artifacts
// across 4 principals with varied blob sizes and retention classes, 500
// completed jobs with outputs/results/manifests, 500 tombstones and 500
// idempotency pointers. It asserts the scan actually loaded everything
// (counts + no warnings) so the benchmark cannot silently skip work.
func BenchmarkStartupRealistic10k(b *testing.B) {
	dir := filepath.Join(b.TempDir(), "docstore")
	clock := newFakeClock()
	principals := []string{alice, bob, "carol", "dave"}
	phs := make([]string, len(principals))
	for i, p := range principals {
		ph, err := PrincipalHash(p)
		if err != nil {
			b.Fatal(err)
		}
		phs[i] = ph
	}
	s, err := Open(Config{Dir: dir, Now: clock.Now})
	if err != nil {
		b.Fatal(err)
	}
	if err := s.Close(); err != nil {
		b.Fatal(err)
	}
	now := formatTS(clock.Now())
	future := formatTS(clock.Now().Add(24 * time.Hour))
	write := func(rel string, raw []byte, mode os.FileMode) {
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			b.Fatal(err)
		}
		if err := os.WriteFile(full, raw, mode); err != nil {
			b.Fatal(err)
		}
	}
	var totalBytes int64
	ids := make([]string, 10000)
	for i := 0; i < 10000; i++ {
		size := 64 + (i%97)*37
		data := make([]byte, size)
		for j := range data {
			data[j] = byte(i + j)
		}
		// Make content unique per i.
		data[0] = byte(i)
		data[1] = byte(i >> 8)
		data[2] = byte(i >> 16)
		id := ArtifactIDFor(data)
		ids[i] = id
		hash, _ := hashOfArtifactID(id)
		totalBytes += int64(size)
		write(blobRel(hash), data, 0o400)
		art := &Artifact{
			ArtifactID: id, Bytes: int64(size), MediaType: "application/pdf",
			Refcount: 1, CreatedAt: now,
		}
		raw, err := encodeRecord("artifact", 1, art)
		if err != nil {
			b.Fatal(err)
		}
		write(artifactStateRel(hash), raw, 0o600)
		retention := RetentionOrigin
		expires := ""
		if i%5 == 4 {
			retention = RetentionDerivative
			expires = future
		}
		grant := &Grant{
			ArtifactID: id, PrincipalHash: phs[i%4], Bytes: int64(size),
			MediaType: "application/pdf", Retention: retention,
			CreatedAt: now, ExpiresAt: expires, Label: "bench",
		}
		raw, err = encodeRecord("artifact_grant", 1, grant)
		if err != nil {
			b.Fatal(err)
		}
		write(grantRel(phs[i%4], hash), raw, 0o600)
	}
	for i := 0; i < 500; i++ {
		jobID := fmt.Sprintf("job_%032x", i+1)
		outID := ids[i*4] // principal alice (i*4 % 4 == 0)
		hash, _ := hashOfArtifactID(outID)
		_ = hash
		job := &Job{
			JobID: jobID, PrincipalHash: phs[0], Tool: "document_ocr",
			State: StateCompleted, Stage: "done", Version: 3,
			CreatedAt: now, StartedAt: now, CompletedAt: now, UpdatedAt: now,
			CanonicalArgsHash: fmt.Sprintf("%064x", i+1),
			IdempotencyKey:    fmt.Sprintf("bench-%d", i),
			Outputs: []OutputRef{{
				ArtifactID: outID, Role: "output", MediaType: "application/pdf",
				Bytes: int64(64 + ((i*4)%97)*37),
			}},
			Total: 1, Done: 1, OutputArtifactID: outID, ResultArtifactID: outID,
		}
		raw, err := encodeRecord("job", 3, job)
		if err != nil {
			b.Fatal(err)
		}
		write(jobRel(jobID), raw, 0o600)
		manifest := &Manifest{
			SchemaVersion: 1, JobID: jobID, Tool: "document_ocr",
			ExecutedOn: ExecutedOn{DeploymentProfile: "vm-doc", Arch: "amd64"},
			Inputs:     []ManifestArtifactRef{},
			Outputs: []ManifestArtifactRef{{
				ArtifactID: outID, SHA256: hash, Bytes: job.Outputs[0].Bytes,
				MediaType: "application/pdf", Role: "output",
			}},
			Engines: []EngineProvenance{}, Steps: []StepRecord{},
			CreatedAt: now, CompletedAt: now, Warnings: []string{},
		}
		mraw, err := json.Marshal(manifest)
		if err != nil {
			b.Fatal(err)
		}
		write(manifestRel(jobID), mraw, 0o400)
		idem := &IdempotencyRecord{
			PrincipalHash: phs[0], Tool: "document_ocr",
			IdempotencyKey: job.IdempotencyKey, JobID: jobID,
			CanonicalArgsHash: job.CanonicalArgsHash,
			CreatedAt:         now, ExpiresAt: future,
		}
		raw, err = encodeRecord("idempotency", 1, idem)
		if err != nil {
			b.Fatal(err)
		}
		write(idempotencyRel(phs[0], "document_ocr", job.IdempotencyKey), raw, 0o600)
		tbID := ids[5000+i*4]
		tbHash, _ := hashOfArtifactID(tbID)
		tb := &Tombstone{
			ArtifactID: tbID, PrincipalHash: phs[1], DeletedAt: now,
			Reason: ReasonExplicitDelete, BlobUnlinked: false,
		}
		raw, err = encodeRecord("artifact_tombstone", 1, tb)
		if err != nil {
			b.Fatal(err)
		}
		write(tombstoneRel(phs[1], tbHash), raw, 0o600)
	}

	b.ReportAllocs()
	b.SetBytes(totalBytes)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		store, err := Open(Config{Dir: dir, Now: clock.Now})
		if err != nil {
			b.Fatal(err)
		}
		grants := 0
		for _, byHash := range store.grants {
			grants += len(byHash)
		}
		if len(store.artifacts) != 10000 || len(store.jobs) != 500 || grants != 10000 {
			b.Fatalf("scanned artifacts=%d jobs=%d grants=%d", len(store.artifacts), len(store.jobs), grants)
		}
		if w := store.Warnings(); len(w) != 0 {
			b.Fatalf("startup warnings: %v", w)
		}
		if err := store.Close(); err != nil {
			b.Fatal(err)
		}
	}
}
