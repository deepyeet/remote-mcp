//go:build linux

package docstore

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
)

// Upload allocator (round 7): stream buffers are charged
// against the spool budget with allocator rounding, and
// released exactly.
func TestR7UploadAllocatorCharging(t *testing.T) {
	st, _ := openTransferTestStore(t, 1<<30, 1<<30)
	if allocChargeEstimate(32*1024) <= 32*1024 {
		t.Fatal("allocator estimate does not round up")
	}
	if allocChargeEstimate(3<<20) <= 3<<20 {
		t.Fatal("allocator estimate does not round spool capacity")
	}
	buf, release := st.acquireStreamBuffer()
	if len(buf) != 32*1024 {
		t.Fatalf("stream buffer len = %d", len(buf))
	}
	st.mu.Lock()
	held := st.spoolBufferBytes
	st.mu.Unlock()
	if held != allocChargeEstimate(32*1024) {
		t.Fatalf("spool held for stream buffer = %d", held)
	}
	release()
	st.mu.Lock()
	held = st.spoolBufferBytes
	st.mu.Unlock()
	if held != 0 {
		t.Fatalf("spool held after release = %d", held)
	}
	// Budget full: small buffer, still usable, no overcharge.
	st.mu.Lock()
	st.spoolBufferBytes = maxSpoolBufferBytes
	st.mu.Unlock()
	buf, release = st.acquireStreamBuffer()
	if len(buf) != 4*1024 {
		t.Fatalf("fallback stream buffer len = %d", len(buf))
	}
	release()
	st.mu.Lock()
	st.spoolBufferBytes = 0
	st.mu.Unlock()
	// A normal stream leaves no spool charge behind.
	data := bytes.Repeat([]byte("a"), 100<<10)
	if _, err := st.PutFromReader(PutStreamRequest{
		Context: context.Background(), Principal: alice,
		Reader: bytes.NewReader(data), MediaType: "application/octet-stream",
	}); err != nil {
		t.Fatal(err)
	}
	st.mu.Lock()
	held = st.spoolBufferBytes
	st.mu.Unlock()
	if held != 0 {
		t.Fatalf("spool held after stream = %d", held)
	}
}

// Blob restat (round 7): verify/read/open return post-read
// identity and identity comparison catches mode/nlink changes.
func TestR7BlobRestatIdentity(t *testing.T) {
	st, _ := openTransferTestStore(t, 1<<30, 1<<30)
	data := []byte("%PDF-1.7\nr7-restat\n%%EOF\n")
	res := mustPut(t, st, alice, data, RetentionOrigin)
	hash := res.ArtifactID[len("sha256:"):]
	rel := blobRel(hash)
	// readFileRel returns identity matching a fresh stat.
	_, st1, err := st.fsys.readFileRel(rel, 1<<20, 0o400)
	if err != nil {
		t.Fatal(err)
	}
	abs := filepath.Join(st.Dir(), filepath.FromSlash(rel))
	st2, err := os.Stat(abs)
	if err != nil {
		t.Fatal(err)
	}
	if !sameBlobIdentity(st1, st2) {
		t.Fatal("readFileRel identity does not match fresh stat")
	}
	// Mode change breaks identity (restat catches it).
	if err := os.Chmod(abs, 0o600); err != nil {
		t.Fatal(err)
	}
	st3, err := os.Stat(abs)
	if err != nil {
		t.Fatal(err)
	}
	if sameBlobIdentity(st1, st3) {
		t.Fatal("mode change not detected by identity")
	}
	if err := os.Chmod(abs, 0o400); err != nil {
		t.Fatal(err)
	}
	// Hardlink breaks identity via link count.
	link := abs + ".link"
	if err := os.Link(abs, link); err != nil {
		t.Fatal(err)
	}
	st4, err := os.Stat(abs)
	if err != nil {
		t.Fatal(err)
	}
	if sameBlobIdentity(st1, st4) {
		t.Fatal("hardlink not detected by identity")
	}
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	// OpenBlob hash-verifies and restats before serving.
	f, sum, err := st.OpenBlob(alice, res.ArtifactID)
	if err != nil {
		t.Fatal(err)
	}
	if sum.Bytes != int64(len(data)) {
		t.Fatalf("open blob bytes = %d", sum.Bytes)
	}
	_ = f.Close()
	// verifyExistingBlobMatchesIdentity returns post-read
	// identity for identical incoming bytes.
	tmpRel := "ingest/r7-verify.tmp"
	if err := os.MkdirAll(filepath.Join(st.Dir(), "ingest"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(st.Dir(), filepath.FromSlash(tmpRel)), data, 0o600); err != nil {
		t.Fatal(err)
	}
	ident, err := st.verifyExistingBlobMatchesIdentity(rel, tmpRel, hash, int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	st5, err := os.Stat(abs)
	if err != nil {
		t.Fatal(err)
	}
	if !sameBlobIdentity(ident, st5) {
		t.Fatal("verify identity does not match fresh stat")
	}
}
