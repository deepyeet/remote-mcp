package docstore

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/deepyeet/remote-mcp/internal/mcpserver"
	"github.com/deepyeet/remote-mcp/internal/protocol"
)

func openTransferTestStore(t *testing.T, maxDocstore, maxPrincipal int64) (*Store, *time.Time) {
	t.Helper()
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	dir := filepath.Join(t.TempDir(), "docstore")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	st, err := Open(Config{
		Dir:               dir,
		MaxDocstoreBytes:  maxDocstore,
		MaxPrincipalBytes: maxPrincipal,
		Now:               func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st, &now
}

func doTransferReq(h http.Handler, method, target string, body io.Reader, principal string, access protocol.DocumentAccess, headers map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, body)
	ctx := mcpserver.WithPrincipal(req.Context(), principal)
	ctx = mcpserver.WithDocumentAccess(ctx, access)
	req = req.WithContext(ctx)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func sha256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func TestTransferDirectUploadDownloadAndACL(t *testing.T) {
	st, now := openTransferTestStore(t, 1<<20, 1<<20)
	h := NewTransferHandler(st, TransferConfig{
		MaxInputBytes: 4096,
		Now:           func() time.Time { return *now },
	})
	defer h.Close()

	pdf := []byte("%PDF-1.7\n1 0 obj\n<<>>\nendobj\n%%EOF\n")
	pdfHash := sha256Hex(pdf)

	// Access off rejected 403.
	rec := doTransferReq(h, "POST", "/docstore/v1/artifacts", bytes.NewReader(pdf), "node:alice", protocol.AccessOff, nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("off upload: got %d want 403", rec.Code)
	}
	// Access read cannot upload.
	rec = doTransferReq(h, "POST", "/docstore/v1/artifacts", bytes.NewReader(pdf), "node:alice", protocol.AccessRead, nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("read upload: got %d want 403", rec.Code)
	}
	// Wrong Content-Type rejected 415.
	rec = doTransferReq(h, "POST", "/docstore/v1/artifacts", bytes.NewReader(pdf), "node:alice", protocol.AccessFull, map[string]string{
		"Content-Type": "text/plain",
	})
	if rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("bad content-type: got %d want 415", rec.Code)
	}
	// SHA mismatch rejected 400 and nothing promoted.
	rec = doTransferReq(h, "POST", "/docstore/v1/artifacts", bytes.NewReader(pdf), "node:alice", protocol.AccessFull, map[string]string{
		"Content-Type":      "application/octet-stream",
		"X-Expected-SHA256": strings.Repeat("0", 64),
		"X-Filename":        "/home/agent/secret/dir/receipt.pdf",
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("sha mismatch: got %d want 400", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "/home/agent") || strings.Contains(rec.Body.String(), "receipt.pdf") {
		t.Fatalf("error echoed path/filename: %s", rec.Body.String())
	}
	if st.HasAccess("node:alice", "sha256:"+pdfHash) {
		t.Fatal("sha-mismatched upload was promoted")
	}

	// Oversize rejected 413.
	rec = doTransferReq(h, "POST", "/docstore/v1/artifacts", bytes.NewReader(bytes.Repeat([]byte("a"), 4097)), "node:alice", protocol.AccessFull, map[string]string{
		"Content-Type": "application/octet-stream",
	})
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversize: got %d want 413", rec.Code)
	}

	// Bad retention rejected 400.
	rec = doTransferReq(h, "POST", "/docstore/v1/artifacts", bytes.NewReader(pdf), "node:alice", protocol.AccessFull, map[string]string{
		"Content-Type": "application/octet-stream",
		"X-Retention":  "derivative",
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("bad retention: got %d want 400", rec.Code)
	}

	// Valid upload -> 201 Created.
	rec = doTransferReq(h, "POST", "/docstore/v1/artifacts", bytes.NewReader(pdf), "node:alice", protocol.AccessFull, map[string]string{
		"Content-Type":      "application/octet-stream",
		"X-Expected-SHA256": pdfHash,
		"X-Filename":        "../../secret/path/receipt-1.pdf",
		"X-Retention":       "origin",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("upload: got %d %s", rec.Code, rec.Body.String())
	}
	var upResp struct {
		OK         bool   `json:"ok"`
		ArtifactID string `json:"artifact_id"`
		Bytes      int64  `json:"bytes"`
		MediaType  string `json:"media_type"`
		Deduped    bool   `json:"deduped"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &upResp); err != nil {
		t.Fatal(err)
	}
	if !upResp.OK || upResp.ArtifactID != "sha256:"+pdfHash || upResp.Bytes != int64(len(pdf)) ||
		upResp.MediaType != "application/pdf" || upResp.Deduped {
		t.Fatalf("unexpected upload response: %+v", upResp)
	}
	sum, err := st.Info("node:alice", upResp.ArtifactID)
	if err != nil {
		t.Fatal(err)
	}
	if sum.Label != "receipt-1.pdf" {
		t.Fatalf("label not sanitized to basename: %q", sum.Label)
	}

	// Re-upload identical bytes -> 200 OK deduped=true.
	rec = doTransferReq(h, "POST", "/docstore/v1/artifacts", bytes.NewReader(pdf), "node:alice", protocol.AccessFull, map[string]string{
		"Content-Type": "application/octet-stream",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("dedupe upload: got %d want 200", rec.Code)
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &upResp); err != nil || !upResp.Deduped {
		t.Fatalf("dedupe response wrong: %+v", upResp)
	}

	// Alice downloads with read access -> 200 + ETag + X-Content-SHA256 + Content-Type.
	rec = doTransferReq(h, "GET", "/docstore/v1/artifacts/"+pdfHash, nil, "node:alice", protocol.AccessRead, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("alice GET: got %d", rec.Code)
	}
	if !bytes.Equal(rec.Body.Bytes(), pdf) {
		t.Fatal("downloaded bytes mismatch")
	}
	if rec.Header().Get("ETag") != `"sha256:`+pdfHash+`"` ||
		rec.Header().Get("X-Content-SHA256") != pdfHash ||
		rec.Header().Get("Content-Type") != "application/pdf" {
		t.Fatalf("unexpected headers: %+v", rec.Header())
	}

	// Range request -> 206 Partial Content.
	rec = doTransferReq(h, "GET", "/docstore/v1/artifacts/"+pdfHash, nil, "node:alice", protocol.AccessRead, map[string]string{
		"Range": "bytes=0-7",
	})
	if rec.Code != http.StatusPartialContent || !bytes.Equal(rec.Body.Bytes(), pdf[:8]) {
		t.Fatalf("range GET: code=%d body=%q", rec.Code, rec.Body.String())
	}

	// If-None-Match -> 304 Not Modified.
	rec = doTransferReq(h, "GET", "/docstore/v1/artifacts/"+pdfHash, nil, "node:alice", protocol.AccessRead, map[string]string{
		"If-None-Match": `"sha256:` + pdfHash + `"`,
	})
	if rec.Code != http.StatusNotModified {
		t.Fatalf("If-None-Match: got %d want 304", rec.Code)
	}

	// Cross-principal GET (Bob knows SHA-256) vs non-existent GET: MUST be indistinguishable 404!
	recBob := doTransferReq(h, "GET", "/docstore/v1/artifacts/"+pdfHash, nil, "node:bob", protocol.AccessFull, nil)
	recMissing := doTransferReq(h, "GET", "/docstore/v1/artifacts/"+strings.Repeat("f", 64), nil, "node:bob", protocol.AccessFull, nil)
	if recBob.Code != http.StatusNotFound || recMissing.Code != http.StatusNotFound {
		t.Fatalf("cross-principal/missing codes: %d vs %d", recBob.Code, recMissing.Code)
	}
	if recBob.Body.String() != recMissing.Body.String() {
		t.Fatalf("oracle leak between unauthorized (%q) and missing (%q)", recBob.Body.String(), recMissing.Body.String())
	}
}

func TestTransferResumableAdversarial(t *testing.T) {
	st, now := openTransferTestStore(t, 1<<20, 200)
	h := NewTransferHandler(st, TransferConfig{
		MaxInputBytes:    150,
		UploadSessionTTL: time.Hour,
		Now:              func() time.Time { return *now },
	})
	defer h.Close()

	payload := append([]byte("%PDF-1.7\n"), bytes.Repeat([]byte("X"), 91)...) // 100 bytes
	wantHash := sha256Hex(payload)

	// 1. Quota refusal at create (total_bytes=201 > maxPrincipal=200 -> 507; first test <= maxInputBytes=150 by using 140 after filling 100).
	// Create oversize (> maxInputBytes=150) -> 413.
	rec := doTransferReq(h, "POST", "/docstore/v1/uploads", strings.NewReader(`{"total_bytes":151}`), "node:alice", protocol.AccessFull, nil)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversize create: got %d want 413", rec.Code)
	}

	// 2. Create valid session.
	rec = doTransferReq(h, "POST", "/docstore/v1/uploads",
		strings.NewReader(fmt.Sprintf(`{"total_bytes":%d,"expected_sha256":%q,"filename":"dir/scan.pdf"}`, len(payload), wantHash)),
		"node:alice", protocol.AccessFull, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create: got %d %s", rec.Code, rec.Body.String())
	}
	var createResp struct {
		UploadID string `json:"upload_id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &createResp); err != nil || createResp.UploadID == "" {
		t.Fatalf("bad create response: %s", rec.Body.String())
	}
	upURL := "/docstore/v1/uploads/" + createResp.UploadID

	// Cross-principal PATCH / commit / DELETE -> 404 (no oracle).
	for _, tc := range []struct{ method, path string }{
		{"PATCH", upURL},
		{"POST", upURL + "/commit"},
		{"DELETE", upURL},
	} {
		r := doTransferReq(h, tc.method, tc.path, bytes.NewReader(payload[:10]), "node:bob", protocol.AccessFull, map[string]string{
			"Content-Type":  "application/octet-stream",
			"Content-Range": "bytes 0-9/100",
		})
		if r.Code != http.StatusNotFound {
			t.Fatalf("bob %s %s: got %d want 404", tc.method, tc.path, r.Code)
		}
	}

	// Gap chunk (start=10 when offset=0) -> 409 Conflict.
	rec = doTransferReq(h, "PATCH", upURL, bytes.NewReader(payload[10:20]), "node:alice", protocol.AccessFull, map[string]string{
		"Content-Type":  "application/octet-stream",
		"Content-Range": "bytes 10-19/100",
	})
	if rec.Code != http.StatusConflict {
		t.Fatalf("gap chunk: got %d want 409", rec.Code)
	}

	// Valid first chunk 0..39.
	rec = doTransferReq(h, "PATCH", upURL, bytes.NewReader(payload[:40]), "node:alice", protocol.AccessFull, map[string]string{
		"Content-Type":  "application/octet-stream",
		"Content-Range": "bytes 0-39/100",
	})
	if rec.Code != http.StatusOK || rec.Header().Get("Upload-Offset") != "40" {
		t.Fatalf("chunk 1: code=%d off=%q body=%s", rec.Code, rec.Header().Get("Upload-Offset"), rec.Body.String())
	}

	// Overlap chunk (start=20 when offset=40) -> 409 Conflict, offset stays 40.
	rec = doTransferReq(h, "PATCH", upURL, bytes.NewReader(bytes.Repeat([]byte("Z"), 20)), "node:alice", protocol.AccessFull, map[string]string{
		"Content-Type":  "application/octet-stream",
		"Content-Range": "bytes 20-39/100",
	})
	if rec.Code != http.StatusConflict || rec.Header().Get("Upload-Offset") != "40" {
		t.Fatalf("overlap chunk: code=%d off=%q", rec.Code, rec.Header().Get("Upload-Offset"))
	}

	// Body length mismatch (declares 40-59 = 20 bytes, sends 5) -> 400, must NOT corrupt offset.
	rec = doTransferReq(h, "PATCH", upURL, bytes.NewReader([]byte("short")), "node:alice", protocol.AccessFull, map[string]string{
		"Content-Type":  "application/octet-stream",
		"Content-Range": "bytes 40-59/100",
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("short body: got %d want 400", rec.Code)
	}

	// Premature commit (40 != 100) -> 400.
	rec = doTransferReq(h, "POST", upURL+"/commit", nil, "node:alice", protocol.AccessFull, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("incomplete commit: got %d want 400", rec.Code)
	}

	// Valid second chunk 40..99.
	rec = doTransferReq(h, "PATCH", upURL, bytes.NewReader(payload[40:]), "node:alice", protocol.AccessFull, map[string]string{
		"Content-Type":  "application/octet-stream",
		"Content-Range": "bytes 40-99/100",
	})
	if rec.Code != http.StatusOK || rec.Header().Get("Upload-Offset") != "100" {
		t.Fatalf("chunk 2: code=%d body=%s", rec.Code, rec.Body.String())
	}

	// Commit -> 201 Created, verified bytes match!
	rec = doTransferReq(h, "POST", upURL+"/commit", nil, "node:alice", protocol.AccessFull, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("commit: got %d %s", rec.Code, rec.Body.String())
	}
	gotBytes, _, err := st.Read("node:alice", "sha256:"+wantHash)
	if err != nil || !bytes.Equal(gotBytes, payload) {
		t.Fatalf("promoted bytes mismatch: err=%v", err)
	}

	// 3. Quota refusal tests (alice now uses 100/200 bytes):
	// Direct POST of 101 bytes -> 507.
	rec = doTransferReq(h, "POST", "/docstore/v1/artifacts", bytes.NewReader(bytes.Repeat([]byte("Q"), 101)), "node:alice", protocol.AccessFull, map[string]string{
		"Content-Type": "application/octet-stream",
	})
	if rec.Code != http.StatusInsufficientStorage {
		t.Fatalf("POST quota refusal: got %d want 507", rec.Code)
	}
	// Create upload declaring 101 bytes -> 507.
	rec = doTransferReq(h, "POST", "/docstore/v1/uploads", strings.NewReader(`{"total_bytes":101}`), "node:alice", protocol.AccessFull, nil)
	if rec.Code != http.StatusInsufficientStorage {
		t.Fatalf("create quota refusal: got %d want 507", rec.Code)
	}
	// Create upload without total_bytes, then PATCH 101 bytes -> 507.
	rec = doTransferReq(h, "POST", "/docstore/v1/uploads", nil, "node:alice", protocol.AccessFull, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("open-ended create: got %d %s", rec.Code, rec.Body.String())
	}
	var openResp struct {
		UploadID string `json:"upload_id"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &openResp)
	rec = doTransferReq(h, "PATCH", "/docstore/v1/uploads/"+openResp.UploadID, bytes.NewReader(bytes.Repeat([]byte("Q"), 101)), "node:alice", protocol.AccessFull, map[string]string{
		"Content-Type":  "application/octet-stream",
		"Content-Range": "bytes 0-100/*",
	})
	if rec.Code != http.StatusInsufficientStorage {
		t.Fatalf("PATCH quota refusal: got %d want 507", rec.Code)
	}
	// Clean up openResp via DELETE.
	rec = doTransferReq(h, "DELETE", "/docstore/v1/uploads/"+openResp.UploadID, nil, "node:alice", protocol.AccessFull, nil)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("delete session: got %d want 204", rec.Code)
	}

	// 4. Commit SHA mismatch -> 400 and nothing promoted.
	rec = doTransferReq(h, "POST", "/docstore/v1/uploads", nil, "node:alice", protocol.AccessFull, map[string]string{
		"X-Expected-SHA256": strings.Repeat("a", 64),
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create mismatch session: got %d", rec.Code)
	}
	var misResp struct {
		UploadID string `json:"upload_id"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &misResp)
	badData := []byte("wrong-content-bytes")
	rec = doTransferReq(h, "PATCH", "/docstore/v1/uploads/"+misResp.UploadID, bytes.NewReader(badData), "node:alice", protocol.AccessFull, map[string]string{
		"Content-Type":  "application/octet-stream",
		"Content-Range": fmt.Sprintf("bytes 0-%d/%d", len(badData)-1, len(badData)),
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("patch mismatch: got %d", rec.Code)
	}
	rec = doTransferReq(h, "POST", "/docstore/v1/uploads/"+misResp.UploadID+"/commit", nil, "node:alice", protocol.AccessFull, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("commit sha mismatch: got %d want 400", rec.Code)
	}
	if st.HasAccess("node:alice", "sha256:"+sha256Hex(badData)) {
		t.Fatal("mismatched resumable upload was promoted")
	}

	// 5. TTL expiry (1h) reaps abandoned session and deletes part file.
	rec = doTransferReq(h, "POST", "/docstore/v1/uploads", nil, "node:alice", protocol.AccessFull, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create ttl session: got %d", rec.Code)
	}
	var ttlResp struct {
		UploadID string `json:"upload_id"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &ttlResp)
	partPath := filepath.Join(st.Dir(), "ingest-tmp", ttlResp.UploadID+".part")
	if _, err := os.Stat(partPath); err != nil {
		t.Fatalf("expected part file %s: %v", partPath, err)
	}
	*now = now.Add(61 * time.Minute)
	rec = doTransferReq(h, "PATCH", "/docstore/v1/uploads/"+ttlResp.UploadID, bytes.NewReader([]byte("x")), "node:alice", protocol.AccessFull, map[string]string{
		"Content-Type":  "application/octet-stream",
		"Content-Range": "bytes 0-0/1",
	})
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expired session PATCH: got %d want 404", rec.Code)
	}
	if _, err := os.Stat(partPath); !os.IsNotExist(err) {
		t.Fatalf("expired part file was not removed: %v", err)
	}
}
