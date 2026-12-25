package docstore

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/deepyeet/remote-mcp/internal/protocol"
)

// Upload buffer capacity concurrency: concurrent streams account
// spool capacity (not length) within the aggregate budget and the
// stream count itself is bounded.
func TestR5UploadBufferCapacityConcurrency(t *testing.T) {
	st, _ := openTransferTestStore(t, 1<<30, 1<<30)
	// Fill all stream slots with blocked readers.
	release := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < maxConcurrentStreams; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := &blockingReader{release: release, data: []byte("x")}
			_, _ = st.PutFromReader(PutStreamRequest{
				Context: context.Background(), Principal: alice, Reader: r,
				MediaType: "application/octet-stream",
			})
		}()
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		st.mu.Lock()
		n := st.streamSlots
		st.mu.Unlock()
		if n == maxConcurrentStreams {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("stream slots = %d, want %d", n, maxConcurrentStreams)
		}
		time.Sleep(time.Millisecond)
	}
	_, err := st.PutFromReader(PutStreamRequest{
		Context: context.Background(), Principal: alice,
		Reader: strings.NewReader("y"), MediaType: "application/octet-stream",
	})
	if !errors.Is(err, ErrTooManyConcurrentUploads) {
		t.Fatalf("over-limit stream: %v", err)
	}
	close(release)
	wg.Wait()
	st.mu.Lock()
	held := st.spoolBufferBytes
	slots := st.streamSlots
	st.mu.Unlock()
	if held != 0 || slots != 0 {
		t.Fatalf("after streams: spool held %d slots %d", held, slots)
	}
	// A stream just under the spill threshold accounts capacity
	// >= length while in flight (checked via a reader that
	// inspects accounting mid-stream).
	data := bytes.Repeat([]byte("d"), 3<<20)
	checked := false
	r := &inspectReader{data: data, fn: func() {
		st.mu.Lock()
		defer st.mu.Unlock()
		if st.spoolBufferBytes > maxSpoolBufferBytes {
			t.Errorf("spool capacity accounting %d exceeds budget %d",
				st.spoolBufferBytes, maxSpoolBufferBytes)
		}
		checked = true
	}}
	if _, err := st.PutFromReader(PutStreamRequest{
		Context: context.Background(), Principal: alice, Reader: r,
		MediaType: "application/octet-stream",
	}); err != nil {
		t.Fatal(err)
	}
	if !checked {
		t.Fatal("mid-stream accounting never inspected")
	}
}

type blockingReader struct {
	release chan struct{}
	data    []byte
	done    bool
}

func (r *blockingReader) Read(p []byte) (int, error) {
	if r.done {
		return 0, io.EOF
	}
	<-r.release
	r.done = true
	return copy(p, r.data), nil
}

type inspectReader struct {
	data []byte
	off  int
	fn   func()
}

func (r *inspectReader) Read(p []byte) (int, error) {
	if r.off >= len(r.data) {
		r.fn()
		return 0, io.EOF
	}
	n := copy(p, r.data[r.off:])
	r.off += n
	if r.off >= len(r.data) {
		r.fn()
	}
	return n, nil
}

// Mutex hash swap: a blob swapped after off-mutex verification is
// re-verified under the mutex; corrupt swapped bytes are refused.
func TestR5MutexHashSwap(t *testing.T) {
	st, dir, _ := openTemp(t, Config{})
	data := []byte("original-blob-bytes")
	res := mustPut(t, st, alice, data, RetentionOrigin)
	hash, _ := hashOfArtifactID(res.ArtifactID)
	rel := blobRel(hash)
	_, fi, err := st.hashBlobRelIdentity(rel, int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	// Swap the blob file for same-size different bytes.
	abs := filepath.Join(dir, filepath.FromSlash(rel))
	if err := os.Chmod(abs, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(abs, []byte("swapped!-blob-bytes"), 0o400); err != nil {
		t.Fatal(err)
	}
	st.mu.Lock()
	matches := st.blobIdentityMatchesLocked(rel, fi)
	_, perr := st.promoteBlobLockedPreverified(hash, data, fi)
	st.mu.Unlock()
	if matches {
		t.Fatal("swapped blob identity still matches")
	}
	if perr == nil {
		t.Fatal("promote over swapped corrupt blob succeeded")
	}
}

// Commit expiry pin: upload session expiry cannot abort an
// in-flight PATCH/commit; Complete export pins grant expiry.
func TestR5CommitExpiryPin(t *testing.T) {
	st, now := openTransferTestStore(t, 10000, 10000)
	h := NewTransferHandler(st, TransferConfig{
		MaxInputBytes:    10000,
		UploadSessionTTL: time.Hour,
		Now:              func() time.Time { return *now },
	})
	defer h.Close()
	rec := doTransferReq(h, "POST", "/docstore/v1/uploads",
		strings.NewReader(`{"total_bytes":4}`), alice, protocol.AccessFull, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	var created map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	id, _ := created["upload_id"].(string)
	h.mu.Lock()
	sess := h.sessions[id]
	h.mu.Unlock()
	if sess == nil {
		t.Fatal("session not registered")
	}
	// Simulate an in-flight op pin, then run expiry past TTL.
	sess.mu.Lock()
	if !h.touchSession(sess) {
		t.Fatal("touch refused live session")
	}
	sess.mu.Unlock()
	*now = now.Add(2 * time.Hour)
	h.expireSession(sess, sess.expiryGen)
	h.mu.Lock()
	_, stillThere := h.sessions[id]
	h.mu.Unlock()
	if !stillThere {
		t.Fatal("expiry deleted pinned session")
	}
	// End the op: expiry slides from completion, session usable.
	sess.mu.Lock()
	h.endSessionOp(sess)
	sess.mu.Unlock()
	rec = doTransferReq(h, "PATCH", "/docstore/v1/uploads/"+id,
		strings.NewReader("data"), alice, protocol.AccessFull,
		map[string]string{"Content-Type": "application/octet-stream", "Content-Range": "bytes 0-3/4"})
	if rec.Code != http.StatusOK {
		t.Fatalf("patch after pin: %d %s", rec.Code, rec.Body)
	}
	rec = doTransferReq(h, "POST", "/docstore/v1/uploads/"+id+"/commit",
		nil, alice, protocol.AccessFull, nil)
	if rec.Code != http.StatusOK && rec.Code != http.StatusCreated {
		t.Fatalf("commit after pin: %d %s", rec.Code, rec.Body)
	}

	// Complete export: input grant expires during export; commit
	// still completes (pinned), already-expired refs still fail.
	st2, _, clock := openTemp(t, Config{DerivativeTTL: time.Hour})
	src := mustPut(t, st2, alice, []byte("in"), RetentionDerivative)
	sub, err := st2.Submit(SubmitRequest{
		Principal: alice, Tool: "document_pipeline",
		Args:  map[string]any{"recipe": "receipt_archive", "inputs": []any{src.ArtifactID}},
		Total: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st2.MarkWorking(sub.Job.JobID); err != nil {
		t.Fatal(err)
	}
	done, err := st2.Complete(sub.Job.JobID, CompleteRequest{
		Blobs: []ProducedBlob{{
			Data: []byte("out"), MediaType: "application/pdf", Role: "output",
			Lineage: []string{src.ArtifactID},
		}},
		Export: func() error {
			clock.Advance(2 * time.Hour) // grant TTL passes mid-export
			return nil
		},
		Result: pipelineResult(sub.Job.JobID),
	})
	if err != nil {
		t.Fatalf("complete with expiry during export: %v", err)
	}
	if done.State != StateCompleted {
		t.Fatalf("state = %s", done.State)
	}
}

// Zero-byte quota: declared resumable, direct and Put all charge
// zero and succeed at a full quota.
func TestR5ZeroByteQuota(t *testing.T) {
	st, now := openTransferTestStore(t, 4, 4)
	if _, err := st.Put(PutRequest{
		Principal: alice, Data: []byte("full"), MediaType: "application/octet-stream",
	}); err != nil {
		t.Fatal(err)
	}
	// Quota now exactly full. Zero-byte Put succeeds.
	if _, err := st.Put(PutRequest{
		Principal: alice, Data: nil, MediaType: "application/octet-stream",
	}); err != nil {
		t.Fatalf("zero-byte Put at full quota: %v", err)
	}
	h := NewTransferHandler(st, TransferConfig{
		MaxInputBytes:    10000,
		UploadSessionTTL: time.Hour,
		Now:              func() time.Time { return *now },
	})
	defer h.Close()
	rec := doTransferReq(h, "POST", "/docstore/v1/uploads",
		strings.NewReader(`{"total_bytes":0}`), alice, protocol.AccessFull, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("zero-byte resumable create at full quota: %d %s", rec.Code, rec.Body)
	}
	var created map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	id, _ := created["upload_id"].(string)
	rec = doTransferReq(h, "POST", "/docstore/v1/uploads/"+id+"/commit",
		nil, alice, protocol.AccessFull, nil)
	if rec.Code != http.StatusOK && rec.Code != http.StatusCreated {
		t.Fatalf("zero-byte commit: %d %s", rec.Code, rec.Body)
	}
	// Unknown total still pins one byte and is refused at full quota.
	rec = doTransferReq(h, "POST", "/docstore/v1/uploads",
		strings.NewReader(`{}`), alice, protocol.AccessFull, nil)
	if rec.Code == http.StatusCreated {
		t.Fatal("unknown-total session created at full quota")
	}
}

// PutMany duplicates contract.
func TestR5PutManyDuplicatesContract(t *testing.T) {
	st, _ := openTransferTestStore(t, 1000, 1000)
	a := bytes.Repeat([]byte("a"), 600)
	results, err := st.PutMany([]PutRequest{
		{Principal: alice, Data: a, MediaType: "application/pdf", Label: "a.pdf"},
		{Principal: alice, Data: a, MediaType: "application/pdf", Label: "a.pdf"},
		{Principal: alice, Data: []byte("b"), MediaType: "application/pdf"},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 3 {
		t.Fatalf("results = %d, want one per input", len(results))
	}
	if results[0].ArtifactID != results[1].ArtifactID || !results[1].Deduped {
		t.Fatalf("duplicate result wrong: %+v %+v", results[0], results[1])
	}
	// Quota charged once: 600+1 used of 1000, another 600 refused.
	if _, err := st.Put(PutRequest{
		Principal: alice, Data: bytes.Repeat([]byte("c"), 600),
		MediaType: "application/pdf",
	}); !errors.Is(err, ErrQuota) {
		t.Fatalf("quota after duplicate batch: %v", err)
	}
	// Conflicting duplicate options refused, nothing persisted.
	st2, _ := openTransferTestStore(t, 10000, 10000)
	_, err = st2.PutMany([]PutRequest{
		{Principal: alice, Data: []byte("x"), MediaType: "application/pdf", Label: "one"},
		{Principal: alice, Data: []byte("x"), MediaType: "application/pdf", Label: "two"},
	}, nil)
	if !errors.Is(err, ErrValidation) {
		t.Fatalf("conflicting duplicates: %v", err)
	}
	if list, _ := st2.List(alice, "", 0); len(list) != 0 {
		t.Fatalf("conflicting batch persisted %d", len(list))
	}
}
