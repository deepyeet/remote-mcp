package docstore

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/deepyeet/remote-mcp/internal/protocol"
)

// Manifest bytes count toward docstore quota in the running total,
// not only at admission (manifest quota minor, round 3).
func TestR3ManifestQuotaAccounting(t *testing.T) {
	s, dir, _ := openTemp(t, Config{})
	src := mustPut(t, s, alice, []byte("scan"), RetentionOrigin)
	usedBefore, _ := s.Usage()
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
	out := []byte("archived")
	if _, err := s.Complete(sub.Job.JobID, CompleteRequest{
		Blobs:  []ProducedBlob{{Data: out, MediaType: "application/pdf", Label: "a.pdf"}},
		Result: pipelineResult(sub.Job.JobID),
		Manifest: &Manifest{
			ExecutedOn: ExecutedOn{DeploymentProfile: "vm-doc", Arch: "amd64"},
			Inputs: []ManifestArtifactRef{{
				ArtifactID: src.ArtifactID, SHA256: strings.TrimPrefix(src.ArtifactID, "sha256:"),
				Bytes: 4, MediaType: "application/pdf", Role: "input",
			}},
		},
	}); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(filepath.Join(dir, "artifacts", "manifests", sub.Job.JobID+".json"))
	if err != nil {
		t.Fatal(err)
	}
	usedAfter, _ := s.Usage()
	want := usedBefore + int64(len(out)) + fi.Size()
	if usedAfter != want {
		t.Fatalf("used = %d, want %d (manifest %d bytes unaccounted)", usedAfter, want, fi.Size())
	}
}

// Deduped Put/PutMany must not shrink an aggregate reservation by
// bytes that were never charged (dedup quota minor, round 3).
func TestR3DedupReservationShrink(t *testing.T) {
	st, _ := openTransferTestStore(t, 1<<20, 1<<20)
	data := bytes.Repeat([]byte("d"), 500)
	if _, err := st.Put(PutRequest{Principal: alice, Data: data, MediaType: "application/pdf"}); err != nil {
		t.Fatal(err)
	}
	res, err := st.ReserveQuota(alice, 1000)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Release()
	if _, err := st.Put(PutRequest{Principal: alice, Data: data, MediaType: "application/pdf", Reservation: res}); err != nil {
		t.Fatal(err)
	}
	if res.Bytes() != 1000 {
		t.Fatalf("dedup Put shrank reservation to %d, want 1000", res.Bytes())
	}
	if _, err := st.PutMany([]PutRequest{
		{Principal: alice, Data: data, MediaType: "application/pdf"},
	}, res); err != nil {
		t.Fatal(err)
	}
	if res.Bytes() != 1000 {
		t.Fatalf("dedup PutMany shrank reservation to %d, want 1000", res.Bytes())
	}
	// A genuinely new blob shrinks by exactly its size.
	fresh := bytes.Repeat([]byte("e"), 300)
	if _, err := st.Put(PutRequest{Principal: alice, Data: fresh, MediaType: "application/pdf", Reservation: res}); err != nil {
		t.Fatal(err)
	}
	if res.Bytes() != 700 {
		t.Fatalf("fresh Put reservation = %d, want 700", res.Bytes())
	}
}

// PutMany IO failure mid-batch rolls back earlier grants (PutMany IO
// minor, round 3).
func TestR3PutManyIORollback(t *testing.T) {
	s, dir, _ := openTemp(t, Config{})
	existing := mustPut(t, s, bob, []byte("corrupt-me-please"), RetentionOrigin)
	// Corrupt bob's blob on disk so promote verification fails.
	hash, _ := hashOfArtifactID(existing.ArtifactID)
	blobPath := filepath.Join(dir, "artifacts", "sha256", hash[:2], hash)
	if err := os.Chmod(blobPath, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(blobPath, []byte("corrupt-me-pleasX"), 0o600); err != nil {
		t.Fatal(err)
	}
	good := []byte("brand-new-good-blob")
	goodID := ArtifactIDFor(good)
	_, err := s.PutMany([]PutRequest{
		{Principal: alice, Data: good, MediaType: "application/pdf"},
		{Principal: alice, Data: []byte("corrupt-me-please"), MediaType: "application/pdf"},
	}, nil)
	if err == nil {
		t.Fatal("PutMany with corrupt existing blob succeeded")
	}
	if s.HasAccess(alice, goodID) {
		t.Fatal("rolled-back batch left earlier grant accessible")
	}
	if list, _ := s.List(alice, "", 0); len(list) != 0 {
		t.Fatalf("rolled-back batch left %d artifacts listed", len(list))
	}
}

// Soft temp is bounded by actual headroom: a nearly-full store
// refuses a large new stream instead of writing a cap's worth of
// temp on top of usage (soft temp headroom, round 3). The stream
// exceeds the in-memory spill threshold so temp is really used.
func TestR3SoftTempHeadroom(t *testing.T) {
	st, _ := openTransferTestStore(t, 9<<20, 9<<20)
	filler := bytes.Repeat([]byte("f"), 8<<20)
	if _, err := st.Put(PutRequest{Principal: alice, Data: filler, MediaType: "application/octet-stream"}); err != nil {
		t.Fatal(err)
	}
	big := bytes.Repeat([]byte("g"), 9<<20)
	if _, err := st.PutFromReader(PutStreamRequest{Principal: alice, Reader: bytes.NewReader(big)}); !errors.Is(err, ErrQuota) {
		t.Fatalf("soft ingest past headroom: %v", err)
	}
	st.mu.Lock()
	soft := st.softTempBytes
	st.mu.Unlock()
	if soft != 0 {
		t.Fatalf("soft temp accounting leaked: %d", soft)
	}
}

// Upload commit quota refusal keeps the session alive for retry
// (upload commit quota retry, round 3).
func TestR3UploadCommitQuotaRetry(t *testing.T) {
	st, now := openTransferTestStore(t, 1<<20, 1<<20)
	h := NewTransferHandler(st, TransferConfig{
		MaxInputBytes:    1 << 20,
		UploadSessionTTL: time.Hour,
		Now:              func() time.Time { return *now },
	})
	defer h.Close()
	payload := append([]byte("%PDF-1.7\n"), bytes.Repeat([]byte("X"), 91)...)
	rec := doTransferReq(h, "POST", "/docstore/v1/uploads",
		strings.NewReader(fmt.Sprintf(`{"total_bytes":%d,"expected_sha256":%q}`, len(payload), sha256Hex(payload))),
		alice, protocol.AccessFull, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", rec.Code, rec.Body.String())
	}
	var createResp struct {
		UploadID string `json:"upload_id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &createResp); err != nil {
		t.Fatal(err)
	}
	upURL := "/docstore/v1/uploads/" + createResp.UploadID
	rec = doTransferReq(h, "PATCH", upURL, bytes.NewReader(payload), alice, protocol.AccessFull, map[string]string{
		"Content-Type":  "application/octet-stream",
		"Content-Range": fmt.Sprintf("bytes 0-%d/%d", len(payload)-1, len(payload)),
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("patch: %d %s", rec.Code, rec.Body.String())
	}
	// Simulate quota consumed by other work after the patch: drop
	// the session reservation (as if it never covered the commit)
	// and fill the store. Commit must refuse with 507 but keep
	// session + part file for a retry.
	h.mu.Lock()
	h.sessions[createResp.UploadID].res.Release()
	h.mu.Unlock()
	filler, err := st.Put(PutRequest{Principal: bob, Data: bytes.Repeat([]byte("f"), (1<<20)-50), MediaType: "application/octet-stream"})
	if err != nil {
		t.Fatal(err)
	}
	rec = doTransferReq(h, "POST", upURL+"/commit", nil, alice, protocol.AccessFull, nil)
	if rec.Code != http.StatusInsufficientStorage {
		t.Fatalf("commit under full quota: %d %s, want 507", rec.Code, rec.Body.String())
	}
	if _, err := st.Delete(bob, filler.ArtifactID, filler.ArtifactID); err != nil {
		t.Fatal(err)
	}
	rec = doTransferReq(h, "POST", upURL+"/commit", nil, alice, protocol.AccessFull, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("commit retry after freeing quota: %d %s, want 201", rec.Code, rec.Body.String())
	}
	got, _, err := st.Read(alice, "sha256:"+sha256Hex(payload))
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("retried commit bytes: %v", err)
	}
}

// PeekIdempotency decides replay/conflict without side effects.
func TestR3PeekIdempotency(t *testing.T) {
	st, _ := openTransferTestStore(t, 1<<20, 1<<20)
	src, err := st.Put(PutRequest{Principal: alice, Data: []byte("%PDF"), MediaType: "application/pdf"})
	if err != nil {
		t.Fatal(err)
	}
	args := map[string]any{"source": src.ArtifactID, "strip": []any{"metadata"}}
	if job, err := st.PeekIdempotency(alice, "document_sanitize", "peek-key-1", args, nil); job != nil || err != nil {
		t.Fatalf("fresh peek: %v %v", job, err)
	}
	sub, err := st.Submit(SubmitRequest{Principal: alice, Tool: "document_sanitize", Args: args, IdempotencyKey: "peek-key-1"})
	if err != nil {
		t.Fatal(err)
	}
	job, err := st.PeekIdempotency(alice, "document_sanitize", "peek-key-1", args, nil)
	if err != nil || job == nil || job.JobID != sub.Job.JobID {
		t.Fatalf("replay peek: %v %v", job, err)
	}
	other := map[string]any{"source": src.ArtifactID, "strip": []any{"javascript"}}
	if _, err := st.PeekIdempotency(alice, "document_sanitize", "peek-key-1", other, nil); !errors.Is(err, ErrIdempotencyConflict) {
		t.Fatalf("conflict peek: %v", err)
	}
	if jobs, _ := st.ListJobs(alice, "", 0); len(jobs) != 1 {
		t.Fatalf("peek created jobs: %d", len(jobs))
	}
}
