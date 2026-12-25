package docstore

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
)

// Blob identity includes ctime/nlink/mode: an in-place same-size
// rewrite with restored mtime (ctime bumps), a hardlink, or a mode
// change must all break the preverified identity.
func TestR6BlobIdentityCtimeNlinkMode(t *testing.T) {
	st, dir, _ := openTemp(t, Config{})
	data := []byte("original-blob-bytes")
	res := mustPut(t, st, alice, data, RetentionOrigin)
	hash, _ := hashOfArtifactID(res.ArtifactID)
	rel := blobRel(hash)
	abs := filepath.Join(dir, filepath.FromSlash(rel))
	_, fi, err := st.hashBlobRelIdentity(rel, int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	matches := func() bool {
		st.mu.Lock()
		defer st.mu.Unlock()
		return st.blobIdentityMatchesLocked(rel, fi)
	}
	if !matches() {
		t.Fatal("fresh identity does not match")
	}
	// Mode change alone breaks it.
	if err := os.Chmod(abs, 0o600); err != nil {
		t.Fatal(err)
	}
	if matches() {
		t.Fatal("mode change kept identity")
	}
	if err := os.Chmod(abs, 0o400); err != nil {
		t.Fatal(err)
	}
	// Hardlink breaks it.
	link := abs + ".link"
	if err := os.Link(abs, link); err != nil {
		t.Fatal(err)
	}
	if matches() {
		t.Fatal("hardlink kept identity")
	}
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	// In-place same-size rewrite with mtime restored: ctime must
	// give it away.
	if err := os.Chmod(abs, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(abs, []byte("swapped!-blob-bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(abs, fi.ModTime(), fi.ModTime()); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(abs, 0o400); err != nil {
		t.Fatal(err)
	}
	if matches() {
		t.Fatal("in-place rewrite with restored mtime kept identity (ctime not checked)")
	}
}

// PutMany duplicate comparison is by pointer value and lineage set:
// distinct *int64 with equal values and lineage differing only in
// order/duplicates are the same options, not a conflict.
func TestR6PutManyDuplicatePointerValuesLineageSet(t *testing.T) {
	st, _ := openTransferTestStore(t, 100000, 100000)
	p1 := mustPut(t, st, alice, []byte("parent-one"), RetentionOrigin)
	p2 := mustPut(t, st, alice, []byte("parent-two"), RetentionOrigin)
	pc1, pc2 := int64(3), int64(3)
	w1, w2 := int64(800), int64(800)
	h1, h2 := int64(600), int64(600)
	data := []byte("duplicate-content")
	results, err := st.PutMany([]PutRequest{
		{Principal: alice, Data: data, MediaType: "application/pdf",
			PageCount: &pc1, WidthPx: &w1, HeightPx: &h1,
			Lineage: []string{p1.ArtifactID, p2.ArtifactID}},
		{Principal: alice, Data: data, MediaType: "application/pdf",
			PageCount: &pc2, WidthPx: &w2, HeightPx: &h2,
			Lineage: []string{p2.ArtifactID, p1.ArtifactID}},
	}, nil)
	if err != nil {
		t.Fatalf("duplicate with equal pointer values / lineage set refused: %v", err)
	}
	if len(results) != 2 || !results[1].Deduped {
		t.Fatalf("results = %+v", results)
	}
	// Lineage set semantics include duplicate entries.
	if !samePutOptions(
		putOptions{lineage: []string{"a", "b", "a"}},
		putOptions{lineage: []string{"b", "a"}},
	) {
		t.Fatal("lineage duplicates/order treated as conflicting options")
	}
	// Genuinely different dimension values still conflict.
	pc3 := int64(4)
	if _, err := st.PutMany([]PutRequest{
		{Principal: alice, Data: []byte("other"), MediaType: "application/pdf", PageCount: &pc1},
		{Principal: alice, Data: []byte("other"), MediaType: "application/pdf", PageCount: &pc3},
	}, nil); err == nil {
		t.Fatal("conflicting dimension values accepted as duplicates")
	}
}

// Upload spool growth transient accounting: growing the buffered
// slice holds old+new capacity during the copy, so growth must be
// charged the full new capacity transiently (spilling instead when
// the aggregate budget cannot cover old+new), not just the delta.
func TestR6UploadGrowthTransientAccounting(t *testing.T) {
	st, _ := openTransferTestStore(t, 1<<30, 1<<30)
	// Pre-hold all but 5 MiB of the spool budget. A 3 MiB stream
	// grows 2 MiB -> 4 MiB capacity: final accounted total fits
	// (pre + 4 MiB), but the copy transient (pre + 2 MiB old +
	// 4 MiB new) exceeds the budget, so it must spill.
	pre := int64(maxSpoolBufferBytes) - (5 << 20)
	st.mu.Lock()
	st.spoolBufferBytes = pre
	st.mu.Unlock()
	defer func() {
		st.mu.Lock()
		st.spoolBufferBytes = 0
		st.mu.Unlock()
	}()
	data := bytes.Repeat([]byte("g"), 3<<20)
	var heldAtEOF int64 = -1
	r := &inspectReader{data: data, fn: func() {
		st.mu.Lock()
		defer st.mu.Unlock()
		heldAtEOF = st.spoolBufferBytes
	}}
	if _, err := st.PutFromReader(PutStreamRequest{
		Context: context.Background(), Principal: alice, Reader: r,
		MediaType: "application/octet-stream",
	}); err != nil {
		t.Fatal(err)
	}
	if heldAtEOF < 0 {
		t.Fatal("mid-stream accounting never inspected")
	}
	// Round 7: the per-stream read buffer is charged too, so at
	// EOF only its charge remains on top of the pre-hold.
	if want := pre + allocChargeEstimate(32*1024); heldAtEOF != want {
		t.Fatalf("spool held at EOF = %d, want %d (stream should have spilled rather than exceed transient budget)", heldAtEOF, want)
	}
}
