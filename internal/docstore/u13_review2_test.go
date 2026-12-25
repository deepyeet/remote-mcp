package docstore

import (
	"bytes"
	"errors"
	"testing"
)

// M1 round 2: a quota refusal must not consume the caller's
// reservation (shrink/release-before-admit lost it).
func TestM1ReservationIntactAfterQuotaRefusal(t *testing.T) {
	st, _ := openTransferTestStore(t, 1000, 1000)
	const who = "node:alice"
	blocker, err := st.ReserveQuota(who, 900)
	if err != nil {
		t.Fatal(err)
	}
	defer blocker.Release()
	mine, err := st.ReserveQuota(who, 50)
	if err != nil {
		t.Fatal(err)
	}
	defer mine.Release()
	data := bytes.Repeat([]byte("x"), 200)
	if _, err := st.Put(PutRequest{Principal: who, Data: data, MediaType: "application/pdf", Reservation: mine}); !errors.Is(err, ErrQuota) {
		t.Fatalf("put over quota: %v", err)
	}
	if mine.Bytes() != 50 {
		t.Fatalf("reservation consumed by refused Put: %d", mine.Bytes())
	}
	// PutMany is all-or-nothing on quota and likewise preserves it.
	reqs := []PutRequest{
		{Principal: who, Data: []byte("small"), MediaType: "application/pdf"},
		{Principal: who, Data: data, MediaType: "application/pdf"},
	}
	if _, err := st.PutMany(reqs, mine); !errors.Is(err, ErrQuota) {
		t.Fatalf("putmany over quota: %v", err)
	}
	if mine.Bytes() != 50 {
		t.Fatalf("reservation consumed by refused PutMany: %d", mine.Bytes())
	}
	if list, _ := st.List(who, "", 0); len(list) != 0 {
		t.Fatalf("refused PutMany persisted %d artifacts", len(list))
	}
	blocker.Release()
	if _, err := st.PutMany(reqs, mine); err != nil {
		t.Fatalf("putmany after headroom: %v", err)
	}
	if list, _ := st.List(who, "", 0); len(list) != 2 {
		t.Fatalf("putmany persisted %d artifacts, want 2", len(list))
	}
}

// M1 round 2: soft ingest temp is bounded in aggregate; a new blob
// far past quota is refused during streaming, not after writing it
// all, and the temp accounting is released afterwards.
func TestM1SoftIngestTempBounded(t *testing.T) {
	st, _ := openTransferTestStore(t, 4096, 4096)
	big := bytes.Repeat([]byte("y"), 1<<20)
	if _, err := st.PutFromReader(PutStreamRequest{Principal: "node:alice", Reader: bytes.NewReader(big)}); !errors.Is(err, ErrQuota) {
		t.Fatalf("soft ingest past quota: %v", err)
	}
	assertNoReservation(t, st, 0)
	st.mu.Lock()
	soft := st.softTempBytes
	st.mu.Unlock()
	if soft != 0 {
		t.Fatalf("soft temp accounting leaked: %d", soft)
	}
	if _, err := st.PutFromReader(PutStreamRequest{Principal: "node:alice", Reader: bytes.NewReader([]byte("ok"))}); err != nil {
		t.Fatalf("small ingest after refusal: %v", err)
	}
}

// https false-positive minor: a web URL is not a host path.
func TestHostPathLikeHTTPSNotFlagged(t *testing.T) {
	st, _ := openTransferTestStore(t, 4096, 4096)
	if st.hostPathLike("see https://example.com/home/victim/page for details") {
		t.Fatal("https URL flagged as host path")
	}
	if !st.hostPathLike("see /home/victim/page for details") {
		t.Fatal("host path not flagged")
	}
}
