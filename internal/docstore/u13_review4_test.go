package docstore

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/deepyeet/remote-mcp/internal/protocol"
)

// PutMany granting pre-existing blobs to a new principal charges
// principal quota (round 4 blocking).
func TestR4PutManyPrincipalQuota(t *testing.T) {
	st, _ := openTransferTestStore(t, 1<<20, 1000)
	a := bytes.Repeat([]byte("a"), 600)
	b := bytes.Repeat([]byte("b"), 600)
	for _, d := range [][]byte{a, b} {
		res, err := st.Put(PutRequest{Principal: bob, Data: d, MediaType: "application/pdf"})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.Delete(bob, res.ArtifactID, res.ArtifactID); err != nil {
			t.Fatal(err)
		}
	}
	_, err := st.PutMany([]PutRequest{
		{Principal: alice, Data: a, MediaType: "application/pdf"},
		{Principal: alice, Data: b, MediaType: "application/pdf"},
	}, nil)
	if !errors.Is(err, ErrQuota) {
		t.Fatalf("PutMany existing blobs past principal quota: %v", err)
	}
	if list, _ := st.List(alice, "", 0); len(list) != 0 {
		t.Fatalf("refused PutMany granted %d", len(list))
	}
}

// Resumable dedup session reserves temp bytes in full; commit hash
// mismatch keeps session; PATCH slides expiry; range overflow 413.
func TestR4UploadDedupReserveCommitRetryExpiryRange(t *testing.T) {
	st, now := openTransferTestStore(t, 10000, 10000)
	h := NewTransferHandler(st, TransferConfig{
		MaxInputBytes:    10000,
		UploadSessionTTL: time.Hour,
		Now:              func() time.Time { return *now },
	})
	defer h.Close()
	owned := bytes.Repeat([]byte("o"), 9000)
	if _, err := st.Put(PutRequest{Principal: alice, Data: owned, MediaType: "application/octet-stream"}); err != nil {
		t.Fatal(err)
	}
	// Naming own artifact as expected hash must still reserve the
	// declared temp total: 9000 used + 9000 temp > 10000 quota.
	rec := doTransferReq(h, "POST", "/docstore/v1/uploads",
		strings.NewReader(fmt.Sprintf(`{"total_bytes":9000,"expected_sha256":%q}`, sha256Hex(owned))),
		alice, protocol.AccessFull, nil)
	if rec.Code != http.StatusInsufficientStorage {
		t.Fatalf("dedup upload create without temp reserve: %d %s", rec.Code, rec.Body.String())
	}
	// Small session: wrong commit hash keeps session for retry.
	payload := []byte("%PDF-1.7 hello")
	rec = doTransferReq(h, "POST", "/docstore/v1/uploads",
		strings.NewReader(fmt.Sprintf(`{"total_bytes":%d}`, len(payload))),
		alice, protocol.AccessFull, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", rec.Code, rec.Body.String())
	}
	var cr struct {
		UploadID string `json:"upload_id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &cr); err != nil {
		t.Fatal(err)
	}
	up := "/docstore/v1/uploads/" + cr.UploadID
	// Overflow range rejected before arithmetic wraps.
	rec = doTransferReq(h, "PATCH", up, bytes.NewReader([]byte("x")), alice, protocol.AccessFull, map[string]string{
		"Content-Type": "application/octet-stream", "Content-Range": "bytes 0-9223372036854775807/*",
	})
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("overflow range: %d %s", rec.Code, rec.Body.String())
	}
	*now = now.Add(50 * time.Minute)
	rec = doTransferReq(h, "PATCH", up, bytes.NewReader(payload), alice, protocol.AccessFull, map[string]string{
		"Content-Type":  "application/octet-stream",
		"Content-Range": fmt.Sprintf("bytes 0-%d/%d", len(payload)-1, len(payload)),
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("patch: %d %s", rec.Code, rec.Body.String())
	}
	// Past original expiry (create+1h) but within PATCH-extended.
	*now = now.Add(50 * time.Minute)
	rec = doTransferReq(h, "POST", up+"/commit", nil, alice, protocol.AccessFull, map[string]string{
		"X-Expected-Sha256": strings.Repeat("0", 64),
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("wrong-hash commit: %d %s", rec.Code, rec.Body.String())
	}
	rec = doTransferReq(h, "POST", up+"/commit", nil, alice, protocol.AccessFull, map[string]string{
		"X-Expected-Sha256": sha256Hex(payload),
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("commit retry after hash mismatch / sliding expiry: %d %s", rec.Code, rec.Body.String())
	}
}

func TestR4ManifestEncodedSizeAndProgressTotal(t *testing.T) {
	m := &Manifest{JobID: "job_x", Tool: "document_ocr"}
	if got := ManifestEncodedSize(m); got <= 0 {
		t.Fatalf("manifest size %d", got)
	}
	cp := m.clone()
	cp.normalize()
	if want := int64(len(mustJSON(cp))); ManifestEncodedSize(m) != want {
		t.Fatalf("manifest size mismatch")
	}
}
