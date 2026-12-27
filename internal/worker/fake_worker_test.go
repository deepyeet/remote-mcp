package worker

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestEmbeddedFrameSchemasMatchAuthored(t *testing.T) {
	coreMatches, err := filepath.Glob(filepath.Join(schemasV1Dir, "*.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	toolMatches, err := filepath.Glob(filepath.Join(schemasV1Dir, "tools", "*.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range append(coreMatches, toolMatches...) {
		rel, err := filepath.Rel(schemasV1Dir, p)
		if err != nil {
			t.Fatal(err)
		}
		want, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("read authored %s: %v", rel, err)
		}
		got, err := frameSchemaFS.ReadFile("schemas/" + filepath.ToSlash(rel))
		if err != nil {
			t.Fatalf("read embedded %s: %v", rel, err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("embedded schemas/%s drifted from schemas/v1/%s; run go generate ./internal/worker/", rel, rel)
		}
	}
}

type fakeWorkerServer struct {
	sockPath string
	ln       net.Listener
	wg       sync.WaitGroup

	mu           sync.Mutex
	preCancelled map[string]bool
	cancels      []CancelFrame
	cancelCh     chan CancelFrame
	onRequest    func(conn net.Conn, req RequestFrame, srv *fakeWorkerServer)
}

func startFakeWorker(t *testing.T, onRequest func(conn net.Conn, req RequestFrame, srv *fakeWorkerServer)) *fakeWorkerServer {
	t.Helper()
	dir, err := os.MkdirTemp("", "rmcp-wk-*")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sockPath := filepath.Join(dir, "w.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	srv := &fakeWorkerServer{
		sockPath:     sockPath,
		ln:           ln,
		preCancelled: map[string]bool{},
		cancelCh:     make(chan CancelFrame, 32),
		onRequest:    onRequest,
	}
	srv.wg.Add(1)
	go func() {
		defer srv.wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			srv.wg.Add(1)
			go func(c net.Conn) {
				defer srv.wg.Done()
				defer func() { _ = c.Close() }()
				srv.handleConn(c)
			}(conn)
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		srv.wg.Wait()
	})
	return srv
}

func (s *fakeWorkerServer) handleConn(conn net.Conn) {
	frame, err := ReadFrameStrict(conn)
	if err != nil {
		return
	}
	switch f := frame.(type) {
	case HelloFrame:
		_ = WriteFrameStrict(conn, HelloAckFrame{
			Proto:             1,
			Type:              "hello_ack",
			WorkerVersion:     "0.1.0-fake",
			DeploymentProfile: "vm-doc",
			Arch:              "amd64",
			HeavySlots:        1,
			LightSlots:        2,
			Engines:           []EngineCapability{{Name: "pikepdf", Version: "9.0", Available: true, License: "MPL-2.0"}},
			Models:            []ModelCapability{},
			Warnings:          []string{},
		})
	case HealthFrame:
		_ = WriteFrameStrict(conn, HealthAckFrame{
			Proto:      1,
			Type:       "health_ack",
			OK:         true,
			HeavyBusy:  0,
			HeavySlots: 1,
			LightBusy:  0,
			LightSlots: 2,
		})
	case CancelFrame:
		s.mu.Lock()
		s.preCancelled[f.RequestID] = true
		s.cancels = append(s.cancels, f)
		s.mu.Unlock()
		select {
		case s.cancelCh <- f:
		default:
		}
	case RequestFrame:
		if s.onRequest != nil {
			s.onRequest(conn, f, s)
		}
	}
}

func (s *fakeWorkerServer) isCancelled(reqID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.preCancelled[reqID]
}

func sampleInspectRequest(reqID string, secrets RequestSecrets) RequestFrame {
	args := map[string]any{
		"source": "sha256:" + strings.Repeat("a", 64),
	}
	if len(secrets) > 0 {
		for k := range secrets {
			args["password_ref"] = k
			break
		}
	}
	raw, _ := json.Marshal(args)
	return RequestFrame{
		Proto:      1,
		Type:       "request",
		RequestID:  reqID,
		Tool:       "document_inspect",
		Slot:       "light",
		Args:       raw,
		DeadlineMs: 5000,
		Secrets:    secrets,
	}
}

func TestWorkerHelloHealthAndUnavailable(t *testing.T) {
	// Absent socket -> worker_unavailable.
	absent := NewClient(ClientConfig{
		SocketPath:  filepath.Join(t.TempDir(), "missing.sock"),
		DialTimeout: 200 * time.Millisecond,
	})
	_, err := absent.Hello(context.Background())
	var ce *ClientError
	if !errors.As(err, &ce) || ce.Code != "worker_unavailable" {
		t.Fatalf("absent hello: got %v, want worker_unavailable", err)
	}

	srv := startFakeWorker(t, nil)
	cl := NewClient(ClientConfig{SocketPath: srv.sockPath})
	ack, err := cl.Hello(context.Background())
	if err != nil || ack.WorkerVersion != "0.1.0-fake" || ack.LightSlots != 2 {
		t.Fatalf("hello failed: ack=%+v err=%v", ack, err)
	}
	health, err := cl.Health(context.Background())
	if err != nil || !health.OK || health.HeavySlots != 1 {
		t.Fatalf("health failed: health=%+v err=%v", health, err)
	}
}

func TestWorkerProgressFloodCoalescedAndSecretsZeroed(t *testing.T) {
	var receivedSecret string
	srv := startFakeWorker(t, func(conn net.Conn, req RequestFrame, _ *fakeWorkerServer) {
		receivedSecret = req.Secrets["pw_1"]
		_ = WriteFrameStrict(conn, AcceptedFrame{Proto: 1, Type: "accepted", RequestID: req.RequestID, Slot: req.Slot})
		// Flood 40 rapid progress frames in a tight loop.
		for i := 1; i <= 40; i++ {
			_ = WriteFrameStrict(conn, ProgressFrame{
				Proto: 1, Type: "progress", RequestID: req.RequestID,
				Done: i, Total: 40, Stage: "processing",
			})
		}
		_ = WriteFrameStrict(conn, ResponseFrame{
			Proto: 1, Type: "response", RequestID: req.RequestID,
			OK: true, Data: json.RawMessage(`{"ok":true}`),
		})
	})

	cl := NewClient(ClientConfig{
		SocketPath:          srv.sockPath,
		ProgressMinInterval: 200 * time.Millisecond,
	})
	secrets := RequestSecrets{"pw_1": "SUPER_SECRET_PW_VALUE"}
	req := sampleInspectRequest("req-flood-1", secrets)

	var seen []ProgressFrame
	var accepted bool
	res, err := cl.Execute(context.Background(), req, ExecHooks{
		OnAccepted: func(AcceptedFrame) { accepted = true },
		OnProgress: func(p ProgressFrame) { seen = append(seen, p) },
	})
	if err != nil {
		t.Fatalf("execute failed: %v", err)
	}
	if !accepted || !res.Accepted || !res.Response.OK {
		t.Fatalf("unexpected exec result: %+v", res)
	}
	if receivedSecret != "SUPER_SECRET_PW_VALUE" {
		t.Fatalf("worker did not receive ephemeral secret: %q", receivedSecret)
	}
	if len(secrets) != 0 {
		t.Fatalf("secrets map not zeroed after send: %v", secrets)
	}
	// 40 frames in <5ms must be coalesced to <= 3 forwarded updates (first + final flush).
	if len(seen) == 0 || len(seen) > 4 {
		t.Fatalf("expected coalesced progress frames (1..4), got %d", len(seen))
	}
	if seen[len(seen)-1].Done != 40 {
		t.Fatalf("final progress not flushed before terminal: last done=%d want 40", seen[len(seen)-1].Done)
	}
}

func TestWorkerCancelBeforeAndAfterAccepted(t *testing.T) {
	// Case 1: pre-cancelled before request arrives -> immediate cancelled response without accepted.
	srv := startFakeWorker(t, func(conn net.Conn, req RequestFrame, s *fakeWorkerServer) {
		if s.isCancelled(req.RequestID) {
			_ = WriteFrameStrict(conn, ResponseFrame{
				Proto: 1, Type: "response", RequestID: req.RequestID,
				OK: false, Error: &StructuredError{ErrorCode: "cancelled", Error: "pre-cancelled"},
			})
			return
		}
		_ = WriteFrameStrict(conn, AcceptedFrame{Proto: 1, Type: "accepted", RequestID: req.RequestID, Slot: req.Slot})
		// Wait until the cancel frame for THIS request arrives; a
		// stale pre-cancel signal must not answer it early (flaky
		// cancel race, round 4).
		deadline := time.After(3 * time.Second)
		for {
			select {
			case f := <-s.cancelCh:
				if f.RequestID != req.RequestID {
					continue
				}
				_ = WriteFrameStrict(conn, ResponseFrame{
					Proto: 1, Type: "response", RequestID: req.RequestID,
					OK: false, Error: &StructuredError{ErrorCode: "cancelled", Error: "killed"},
				})
				return
			case <-deadline:
				return
			}
		}
	})
	cl := NewClient(ClientConfig{SocketPath: srv.sockPath})

	// Send cancel BEFORE Execute.
	if err := cl.Cancel(context.Background(), "req-precancel", "too_early"); err != nil {
		t.Fatalf("pre-cancel send failed: %v", err)
	}
	// Give listener goroutine a moment to record pre_cancelled.
	deadline := time.Now().Add(time.Second)
	for !srv.isCancelled("req-precancel") && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	res, err := cl.Execute(context.Background(), sampleInspectRequest("req-precancel", nil), ExecHooks{})
	if err != nil {
		t.Fatalf("pre-cancelled execute returned transport err: %v", err)
	}
	if res.Accepted || res.Response.OK || res.Response.Error == nil || res.Response.Error.ErrorCode != "cancelled" {
		t.Fatalf("expected clean pre_cancelled response, got %+v", res)
	}

	// Case 2: cancel AFTER accepted.
	ctx, cancel := context.WithCancel(context.Background())
	acceptedCh := make(chan struct{})
	go func() {
		<-acceptedCh
		cancel()
	}()
	_, err = cl.Execute(ctx, sampleInspectRequest("req-after-accept", nil), ExecHooks{
		OnAccepted: func(AcceptedFrame) { close(acceptedCh) },
	})
	var ce *ClientError
	if !errors.As(err, &ce) || ce.Code != "cancelled" {
		t.Fatalf("cancel after accepted: got %v, want cancelled", err)
	}
}

func TestWorkerCrashMalformedHeartbeatStallAndSyncTimeout(t *testing.T) {
	t.Run("supervisor crash EOF mid-job", func(t *testing.T) {
		srv := startFakeWorker(t, func(conn net.Conn, req RequestFrame, _ *fakeWorkerServer) {
			_ = WriteFrameStrict(conn, AcceptedFrame{Proto: 1, Type: "accepted", RequestID: req.RequestID, Slot: req.Slot})
			// Abruptly close socket mid-job.
		})
		cl := NewClient(ClientConfig{SocketPath: srv.sockPath})
		_, err := cl.Execute(context.Background(), sampleInspectRequest("req-eof", nil), ExecHooks{})
		var ce *ClientError
		if !errors.As(err, &ce) || ce.Code != "worker_crashed" {
			t.Fatalf("EOF mid-job: got %v, want worker_crashed", err)
		}
	})

	t.Run("C-A1 malformed inbound frame with extra field rejected", func(t *testing.T) {
		srv := startFakeWorker(t, func(conn net.Conn, req RequestFrame, _ *fakeWorkerServer) {
			// Emit an accepted frame with an undeclared extra property ("evil_extra").
			raw := []byte(`{"proto":1,"type":"accepted","request_id":"` + req.RequestID + `","slot":"light","evil_extra":true}`)
			var hdr [4]byte
			binary.BigEndian.PutUint32(hdr[:], uint32(len(raw)))
			_, _ = conn.Write(hdr[:])
			_, _ = conn.Write(raw)
		})
		cl := NewClient(ClientConfig{SocketPath: srv.sockPath})
		_, err := cl.Execute(context.Background(), sampleInspectRequest("req-extra", nil), ExecHooks{})
		var ce *ClientError
		if !errors.As(err, &ce) || ce.Code != "worker_crashed" {
			t.Fatalf("malformed extra-field frame: got %v, want worker_crashed", err)
		}
	})

	t.Run("heartbeat stall deadline", func(t *testing.T) {
		srv := startFakeWorker(t, func(conn net.Conn, req RequestFrame, _ *fakeWorkerServer) {
			_ = WriteFrameStrict(conn, AcceptedFrame{Proto: 1, Type: "accepted", RequestID: req.RequestID, Slot: req.Slot})
			// Go silent longer than injected short ReadDeadline.
			time.Sleep(500 * time.Millisecond)
		})
		cl := NewClient(ClientConfig{
			SocketPath:   srv.sockPath,
			ReadDeadline: 80 * time.Millisecond,
		})
		_, err := cl.Execute(context.Background(), sampleInspectRequest("req-hb-stall", nil), ExecHooks{})
		var ce *ClientError
		if !errors.As(err, &ce) || ce.Code != "worker_crashed" {
			t.Fatalf("heartbeat stall: got %v, want worker_crashed", err)
		}
	})

	t.Run("sync deadline cancels worker", func(t *testing.T) {
		var gotCancel atomic.Bool
		srv := startFakeWorker(t, func(conn net.Conn, req RequestFrame, s *fakeWorkerServer) {
			_ = WriteFrameStrict(conn, AcceptedFrame{Proto: 1, Type: "accepted", RequestID: req.RequestID, Slot: req.Slot})
			select {
			case c := <-s.cancelCh:
				if c.RequestID == req.RequestID {
					gotCancel.Store(true)
				}
			case <-time.After(2 * time.Second):
			}
		})
		cl := NewClient(ClientConfig{
			SocketPath:   srv.sockPath,
			ReadDeadline: 2 * time.Second,
		})
		ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
		defer cancel()
		_, err := cl.Execute(ctx, sampleInspectRequest("req-sync-to", nil), ExecHooks{})
		var ce *ClientError
		if !errors.As(err, &ce) || ce.Code != "timeout" {
			t.Fatalf("sync timeout: got %v, want timeout", err)
		}
		deadline := time.Now().Add(time.Second)
		for !gotCancel.Load() && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		if !gotCancel.Load() {
			t.Fatal("worker did not receive cancel frame on sync deadline timeout")
		}
	})
}

func TestPoolQueueFullRoundRobinAndSyncFailFast(t *testing.T) {
	pool := NewPool(PoolConfig{
		LightSlots:       1,
		HeavySlots:       1,
		MaxLightQueue:    2,
		MaxHeavyQueue:    1,
		MinSyncRemaining: 100 * time.Millisecond,
	})

	// Occupy the single light slot.
	rel1, err := pool.Acquire(context.Background(), "light", "node:alice")
	if err != nil {
		t.Fatal(err)
	}

	// Queue Alice, then Bob; third waiter must fail with ErrQueueFull.
	var order []string
	var orderMu sync.Mutex
	var wg sync.WaitGroup

	// Enqueue Alice first, wait until queued, then Bob, then verify 3rd fails.
	startWaiter := func(p string) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, err := pool.Acquire(context.Background(), "light", p)
			if err != nil {
				return
			}
			orderMu.Lock()
			order = append(order, p)
			orderMu.Unlock()
			r()
		}()
	}
	startWaiter("node:alice")
	for pool.Stats().LightQueue < 1 {
		time.Sleep(2 * time.Millisecond)
	}
	startWaiter("node:bob")
	for pool.Stats().LightQueue < 2 {
		time.Sleep(2 * time.Millisecond)
	}
	if _, err := pool.Acquire(context.Background(), "light", "node:carol"); !errors.Is(err, ErrQueueFull) {
		t.Fatalf("over-cap acquire: got %v want ErrQueueFull", err)
	}
	rel1()
	wg.Wait()
	if len(order) != 2 || order[0] != "node:alice" || order[1] != "node:bob" {
		t.Fatalf("unexpected waiter order: %v", order)
	}

	// Fail-fast when remaining sync budget < MinSyncRemaining.
	shortDeadline := time.Now().Add(50 * time.Millisecond)
	if _, _, err := pool.AcquireSync(context.Background(), "node:alice", shortDeadline); !errors.Is(err, ErrQueueFull) {
		t.Fatalf("short remaining sync budget: got %v want ErrQueueFull", err)
	}
	if st := pool.Stats(); st.LightBusy != 0 {
		t.Fatalf("slot leaked after fail-fast: %+v", st)
	}
}
