package docstore

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/deepyeet/remote-mcp/internal/protocol"
)

func assertNoReservation(t *testing.T, st *Store, wantUsed int64) {
	t.Helper()
	if r := st.ReservedBytes(); r != 0 {
		t.Fatalf("reserved = %d, want 0", r)
	}
	if used, _ := st.Usage(); used != wantUsed {
		t.Fatalf("used = %d, want %d", used, wantUsed)
	}
}

type cancelAfterRead struct{ cancel context.CancelFunc }

func (r cancelAfterRead) Read(p []byte) (int, error) {
	r.cancel()
	return copy(p, "partial"), nil
}

func TestM1ReservationReleasedOnFailTimeoutCancel(t *testing.T) {
	st, _ := openTransferTestStore(t, 1<<20, 1<<20)
	const who = "node:alice"

	res, err := st.ReserveQuota(who, 1000)
	if err != nil || st.ReservedBytes() != 1000 {
		t.Fatalf("reserve: %v %d", err, st.ReservedBytes())
	}
	if _, err := st.ReserveQuota(who, 1<<20); !errors.Is(err, ErrQuota) {
		t.Fatalf("over-reserve: %v", err)
	}
	res.Release()
	res.Release() // exactly once
	assertNoReservation(t, st, 0)

	ctx, cancel := context.WithCancel(context.Background())
	_, err = st.PutFromReader(PutStreamRequest{Context: ctx, Principal: who, Reader: cancelAfterRead{cancel}})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel: %v", err)
	}
	assertNoReservation(t, st, 0)

	expired, stop := context.WithDeadline(context.Background(), time.Unix(1, 0))
	defer stop()
	_, err = st.PutFromReader(PutStreamRequest{Context: expired, Principal: who, Reader: bytes.NewReader([]byte("x"))})
	if !errors.Is(err, ErrTransferTimeout) {
		t.Fatalf("timeout: %v", err)
	}
	assertNoReservation(t, st, 0)

	_, err = st.PutFromReader(PutStreamRequest{Principal: who, Reader: io.LimitReader(bytes.NewReader(make([]byte, 64)), 64), ExpectedSHA256: sha256Hex([]byte("other"))})
	if !errors.Is(err, ErrHashMismatch) {
		t.Fatalf("mismatch: %v", err)
	}
	assertNoReservation(t, st, 0)
}

func TestM1ReingestNearQuotaNotDoubleCounted(t *testing.T) {
	st, _ := openTransferTestStore(t, 100<<10, 100<<10)
	data := bytes.Repeat([]byte("a"), 80<<10)
	for i := 0; i < 2; i++ {
		if _, err := st.PutFromReader(PutStreamRequest{Principal: "node:alice", Reader: bytes.NewReader(data)}); err != nil {
			t.Fatalf("ingest %d: %v", i, err)
		}
	}
	assertNoReservation(t, st, int64(len(data)))
}

func TestM1SubmitReservationOnlyForFreshJobs(t *testing.T) {
	st, _ := openTransferTestStore(t, 1000, 1000)
	src, err := st.Put(PutRequest{Principal: "node:alice", Data: []byte("%PDF"), MediaType: "application/pdf"})
	if err != nil {
		t.Fatal(err)
	}
	args := map[string]any{"source": src.ArtifactID, "strip": []any{"metadata"}}
	req := SubmitRequest{Principal: "node:alice", Tool: "document_sanitize", Args: args, IdempotencyKey: "idem-key-0001", ReserveBytes: 2000}
	if _, err := st.Submit(req); !errors.Is(err, ErrQuota) {
		t.Fatalf("oversize reservation: %v", err)
	}
	if jobs, _ := st.ListJobs("node:alice", "", 0); len(jobs) != 0 {
		t.Fatal("refused submit left a job record")
	}
	req.ReserveBytes = 600
	first, err := st.Submit(req)
	if err != nil || first.Reservation.Bytes() != 600 {
		t.Fatalf("submit: %v", err)
	}
	replay, err := st.Submit(req)
	if err != nil || !replay.Replayed || replay.Reservation != nil || st.ReservedBytes() != 600 {
		t.Fatalf("replay double-reserved: %v %d", err, st.ReservedBytes())
	}
	first.Reservation.Release()
	assertNoReservation(t, st, 4)
}

func TestM1UploadTimeoutAndSessionExpiryReleaseQuota(t *testing.T) {
	st, _ := openTransferTestStore(t, 1<<20, 1<<20)
	h := NewTransferHandler(st, TransferConfig{MaxInputBytes: 1 << 20, RequestTimeout: time.Nanosecond})
	defer h.Close()
	rec := doTransferReq(h, http.MethodPost, "/docstore/v1/artifacts", bytes.NewReader([]byte("payload")), "node:alice", protocol.AccessFull,
		map[string]string{"Content-Type": "application/octet-stream"})
	if rec.Code != http.StatusRequestTimeout {
		t.Fatalf("direct upload: %d %s", rec.Code, rec.Body)
	}
	assertNoReservation(t, st, 0)

	abandoned := NewTransferHandler(st, TransferConfig{MaxInputBytes: 1 << 20, UploadSessionTTL: 50 * time.Millisecond})
	defer abandoned.Close()
	rec = doTransferReq(abandoned, http.MethodPost, "/docstore/v1/uploads", nil, "node:alice", protocol.AccessFull,
		map[string]string{"Upload-Length": "500", "X-Upload-Length": "500", "Content-Type": "application/json"})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	if st.ReservedBytes() == 0 {
		t.Fatal("session holds no reservation")
	}
	deadline := time.Now().Add(3 * time.Second)
	for st.ReservedBytes() != 0 {
		if time.Now().After(deadline) {
			t.Fatal("abandoned session kept its reservation")
		}
		time.Sleep(5 * time.Millisecond)
	}
}
