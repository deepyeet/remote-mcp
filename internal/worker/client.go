package worker

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

// ClientConfig configures the UDS worker protocol client (plan section 5.1).
type ClientConfig struct {
	SocketPath    string
	ClientVersion string
	// DialTimeout bounds UDS connection establishment (default 3s).
	DialTimeout time.Duration
	// HandshakeTimeout bounds hello/health short-lived RPCs (default 5s).
	HandshakeTimeout time.Duration
	// ReadDeadline is the per-frame socket read deadline while waiting
	// for heartbeats, progress, or terminal response (default 30s;
	// worker heartbeats arrive <=15s).
	ReadDeadline time.Duration
	// CancelTimeout bounds sending an out-of-band cancel frame (default 5s).
	CancelTimeout time.Duration
	// ProgressMinInterval enforces <=2 Hz progress forwarding (default 500ms).
	ProgressMinInterval time.Duration
	// MaxProgressFrames caps forwarded progress updates per op (default 200).
	MaxProgressFrames int
	// MaxInboundNonTerminalFrames bounds total non-terminal frames per op
	// (heartbeats + progress) so a runaway worker cannot spin Go forever.
	MaxInboundNonTerminalFrames int
	// MaxJobOutputBytes caps ResponseFrame.ProducedTotalBytes (default 512 MiB).
	MaxJobOutputBytes int64
	Now               func() time.Time
}

// ClientError carries a frozen 29-code ErrorCode and sanitized message
// (never raw socket paths or OS error text).
type ClientError struct {
	Code         string
	Message      string
	RetryAfterMs *int
	Cause        error
}

func (e *ClientError) Error() string {
	return e.Code + ": " + e.Message
}

func (e *ClientError) Unwrap() error { return e.Cause }

func newClientError(code, msg string, retryAfterMs int, cause error) *ClientError {
	ce := &ClientError{Code: code, Message: msg, Cause: cause}
	if retryAfterMs > 0 {
		v := retryAfterMs
		ce.RetryAfterMs = &v
	}
	return ce
}

// ExecHooks receives asynchronous lifecycle notifications during Execute.
type ExecHooks struct {
	OnAccepted  func(AcceptedFrame)
	OnProgress  func(ProgressFrame)
	OnHeartbeat func(HeartbeatFrame)
}

// ExecResult captures the outcome of one worker operation.
type ExecResult struct {
	Accepted      bool
	AcceptedFrame *AcceptedFrame
	Response      ResponseFrame
}

// Client speaks length-prefixed JSON v1 frames over a Unix domain socket
// to the document worker supervisor (plan section 5.1).
type Client struct {
	cfg ClientConfig
}

// NewClient constructs a UDS worker client with safe plan defaults.
func NewClient(cfg ClientConfig) *Client {
	if cfg.ClientVersion == "" {
		cfg.ClientVersion = "remote-mcp"
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = 3 * time.Second
	}
	if cfg.HandshakeTimeout <= 0 {
		cfg.HandshakeTimeout = 5 * time.Second
	}
	if cfg.ReadDeadline <= 0 {
		cfg.ReadDeadline = time.Duration(ReadDeadlineSec) * time.Second
	}
	if cfg.CancelTimeout <= 0 {
		cfg.CancelTimeout = 5 * time.Second
	}
	if cfg.ProgressMinInterval <= 0 {
		cfg.ProgressMinInterval = time.Second / ProgressMaxHz // 500ms (<=2 Hz)
	}
	if cfg.MaxProgressFrames <= 0 {
		cfg.MaxProgressFrames = MaxProgressFramesPerJob
	}
	if cfg.MaxInboundNonTerminalFrames <= 0 {
		cfg.MaxInboundNonTerminalFrames = 5000
	}
	if cfg.MaxJobOutputBytes <= 0 {
		cfg.MaxJobOutputBytes = 512 << 20
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Client{cfg: cfg}
}

func (c *Client) dial(ctx context.Context) (net.Conn, error) {
	if c.cfg.SocketPath == "" {
		return nil, newClientError("worker_unavailable", "document worker socket is not configured", 5000, nil)
	}
	dialCtx, cancel := context.WithTimeout(ctx, c.cfg.DialTimeout)
	defer cancel()
	var d net.Dialer
	conn, err := d.DialContext(dialCtx, "unix", c.cfg.SocketPath)
	if err != nil {
		if ctx.Err() != nil {
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return nil, newClientError("timeout", "operation deadline exceeded while connecting to worker", 0, ctx.Err())
			}
			return nil, newClientError("cancelled", "operation cancelled", 0, ctx.Err())
		}
		return nil, newClientError("worker_unavailable", "document worker is unreachable", 5000, err)
	}
	return conn, nil
}

// Hello performs a short-lived protocol v1 handshake and returns the
// schema-validated HelloAckFrame.
func (c *Client) Hello(ctx context.Context) (*HelloAckFrame, error) {
	callCtx, cancel := context.WithTimeout(ctx, c.cfg.HandshakeTimeout)
	defer cancel()
	conn, err := c.dial(callCtx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()

	if dl, ok := callCtx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	req := HelloFrame{
		Proto:         ProtoVersion,
		Type:          "hello",
		ClientVersion: c.cfg.ClientVersion,
	}
	if err := WriteFrameStrict(conn, req); err != nil {
		return nil, newClientError("worker_unavailable", "failed sending hello frame", 5000, err)
	}
	frame, err := ReadFrameStrict(conn)
	if err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, newClientError("worker_crashed", "worker closed connection during handshake", 2000, err)
		}
		return nil, newClientError("worker_crashed", "worker returned invalid handshake frame", 2000, err)
	}
	ack, ok := frame.(HelloAckFrame)
	if !ok {
		return nil, newClientError("worker_crashed", "worker returned unexpected frame type during handshake", 2000, nil)
	}
	return &ack, nil
}

// Health probes worker slot occupancy and health on a short-lived UDS conn.
func (c *Client) Health(ctx context.Context) (*HealthAckFrame, error) {
	callCtx, cancel := context.WithTimeout(ctx, c.cfg.HandshakeTimeout)
	defer cancel()
	conn, err := c.dial(callCtx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()

	if dl, ok := callCtx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	if err := WriteFrameStrict(conn, HealthFrame{Proto: ProtoVersion, Type: "health"}); err != nil {
		return nil, newClientError("worker_unavailable", "failed sending health probe", 5000, err)
	}
	frame, err := ReadFrameStrict(conn)
	if err != nil {
		return nil, newClientError("worker_crashed", "worker returned invalid health response", 2000, err)
	}
	ack, ok := frame.(HealthAckFrame)
	if !ok {
		return nil, newClientError("worker_crashed", "worker returned unexpected frame type for health probe", 2000, nil)
	}
	return &ack, nil
}

// Cancel sends a short-lived out-of-band cancel frame for requestID.
// Works both before accepted (supervisor pre_cancelled map) and after
// accepted (supervisor killpg).
func (c *Client) Cancel(ctx context.Context, requestID, reason string) error {
	callCtx, cancel := context.WithTimeout(ctx, c.cfg.CancelTimeout)
	defer cancel()
	conn, err := c.dial(callCtx)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()

	if dl, ok := callCtx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	frame := CancelFrame{
		Proto:     ProtoVersion,
		Type:      "cancel",
		RequestID: requestID,
		Reason:    sanitizeCancelReason(reason),
	}
	if err := WriteFrameStrict(conn, frame); err != nil {
		return newClientError("worker_unavailable", "failed sending cancel frame", 2000, err)
	}
	return nil
}

// sanitizeCancelReason reduces a cancel reason to a safe token
// before it reaches the worker: arbitrary prose (which may embed a
// secret or host path) never crosses the socket (cancel, round 4).
func sanitizeCancelReason(reason string) string {
	switch reason {
	case "caller_cancelled", "deadline_exceeded", "heartbeat_timeout",
		"protocol_error", "frame_flood", "cancelled", "timeout",
		"job_cancelled", "shutdown":
		return reason
	}
	return "cancelled"
}

// ZeroSecrets clears all entries in a RequestSecrets map best-effort.
func ZeroSecrets(secrets RequestSecrets) {
	for k := range secrets {
		delete(secrets, k)
	}
}

// Execute runs one operation over a dedicated UDS connection:
//   - validates and sends RequestFrame (C-A1 schema + ValidateWorkerArgs)
//   - zeroes req.Secrets immediately after writing the frame
//   - handles accepted, pre_cancelled, heartbeat (30s read deadline),
//     coalesced <=2 Hz progress, and exactly one terminal response
//   - cancels the worker out-of-band if ctx is cancelled or expires.
func (c *Client) Execute(ctx context.Context, req RequestFrame, hooks ExecHooks) (*ExecResult, error) {
	// Zero caller's secret map no matter how we exit.
	defer ZeroSecrets(req.Secrets)

	if err := req.Validate(); err != nil {
		return nil, newClientError("validation_failed", "worker request failed validation", 0, err)
	}
	if ctx.Err() != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return nil, newClientError("timeout", "operation deadline exceeded before dispatch", 0, ctx.Err())
		}
		return nil, newClientError("cancelled", "operation cancelled before dispatch", 0, ctx.Err())
	}

	conn, err := c.dial(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()

	// Write request frame (WriteFrameStrict validates schema + zeroes serialized bytes).
	writeDL := c.cfg.Now().Add(c.cfg.HandshakeTimeout)
	if ctxDL, ok := ctx.Deadline(); ok && ctxDL.Before(writeDL) {
		writeDL = ctxDL
	}
	_ = conn.SetWriteDeadline(writeDL)
	if err := WriteFrameStrict(conn, req); err != nil {
		ZeroSecrets(req.Secrets)
		if errors.Is(err, ErrInvalidFrame) || errors.Is(err, ErrArgsTooLarge) || errors.Is(err, ErrFrameTooLarge) {
			return nil, newClientError("validation_failed", "worker request failed wire validation", 0, err)
		}
		return nil, newClientError("worker_unavailable", "failed writing request to document worker", 5000, err)
	}
	ZeroSecrets(req.Secrets)

	// Watcher sends an out-of-band cancel frame and interrupts blocked reads
	// if ctx cancels or hits its deadline mid-flight (both before and after
	// accepted). Uses a done channel so it exits cleanly on normal finish.
	done := make(chan struct{})
	var cancelSent sync.Once
	sendCancel := func(reason string) {
		cancelSent.Do(func() {
			go func() {
				_ = c.Cancel(context.Background(), req.RequestID, reason)
			}()
		})
	}
	go func() {
		select {
		case <-done:
			return
		case <-ctx.Done():
			reason := "caller_cancelled"
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				reason = "deadline_exceeded"
			}
			sendCancel(reason)
			// Unblock ReadFrameStrict immediately.
			_ = conn.SetReadDeadline(time.Unix(1, 0))
		}
	}()
	defer close(done)

	var (
		res                ExecResult
		nonTerminalCount   int
		forwardedProgress  int
		lastProgressAt     time.Time
		lastProgressDone   int = -1
		lastProgressTotal  int = -1
		pendingProgress    *ProgressFrame
		hasPendingProgress bool
	)

	flushPendingProgress := func() {
		if hasPendingProgress && pendingProgress != nil {
			if hooks.OnProgress != nil && forwardedProgress < c.cfg.MaxProgressFrames {
				forwardedProgress++
				hooks.OnProgress(*pendingProgress)
			}
			pendingProgress = nil
			hasPendingProgress = false
		}
	}

	opDeadline := c.cfg.Now().Add(time.Duration(req.DeadlineMs) * time.Millisecond)
	if ctxDL, ok := ctx.Deadline(); ok && ctxDL.Before(opDeadline) {
		opDeadline = ctxDL
	}

	for {
		now := c.cfg.Now()
		readDL := now.Add(c.cfg.ReadDeadline)
		if opDeadline.Before(readDL) {
			readDL = opDeadline
		}
		if !readDL.After(now) {
			sendCancel("deadline_exceeded")
			if ctx.Err() != nil && !errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return &res, newClientError("cancelled", "operation cancelled", 0, ctx.Err())
			}
			return &res, newClientError("timeout", "operation deadline exceeded", 0, context.DeadlineExceeded)
		}
		_ = conn.SetReadDeadline(readDL)

		frame, err := ReadFrameStrict(conn)
		if err != nil {
			if ctx.Err() != nil {
				if errors.Is(ctx.Err(), context.DeadlineExceeded) {
					sendCancel("deadline_exceeded")
					return &res, newClientError("timeout", "operation deadline exceeded", 0, ctx.Err())
				}
				sendCancel("caller_cancelled")
				return &res, newClientError("cancelled", "operation cancelled", 0, ctx.Err())
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				if !c.cfg.Now().Before(opDeadline) {
					sendCancel("deadline_exceeded")
					return &res, newClientError("timeout", "operation deadline exceeded", 0, err)
				}
				// Heartbeat / read deadline stalled before opDeadline.
				sendCancel("heartbeat_timeout")
				return &res, newClientError("worker_crashed", "worker heartbeat deadline exceeded", 2000, err)
			}
			return &res, newClientError("worker_crashed", "worker connection closed or emitted invalid frame", 2000, err)
		}

		switch f := frame.(type) {
		case AcceptedFrame:
			if f.RequestID != req.RequestID {
				sendCancel("protocol_error")
				return &res, newClientError("worker_crashed", "worker sent accepted frame for wrong request", 2000, nil)
			}
			if res.Accepted {
				sendCancel("protocol_error")
				return &res, newClientError("worker_crashed", "worker sent duplicate accepted frame", 2000, nil)
			}
			af := f
			res.Accepted = true
			res.AcceptedFrame = &af
			if hooks.OnAccepted != nil {
				hooks.OnAccepted(f)
			}

		case HeartbeatFrame:
			if f.RequestID != req.RequestID || !res.Accepted {
				sendCancel("protocol_error")
				return &res, newClientError("worker_crashed", "worker sent unexpected heartbeat frame", 2000, nil)
			}
			nonTerminalCount++
			if nonTerminalCount > c.cfg.MaxInboundNonTerminalFrames {
				sendCancel("frame_flood")
				return &res, newClientError("worker_crashed", "worker exceeded maximum frame limit", 2000, nil)
			}
			if hooks.OnHeartbeat != nil {
				hooks.OnHeartbeat(f)
			}

		case ProgressFrame:
			if f.RequestID != req.RequestID || !res.Accepted {
				sendCancel("protocol_error")
				return &res, newClientError("worker_crashed", "worker sent unexpected progress frame", 2000, nil)
			}
			nonTerminalCount++
			if nonTerminalCount > c.cfg.MaxInboundNonTerminalFrames {
				sendCancel("frame_flood")
				return &res, newClientError("worker_crashed", "worker exceeded maximum frame limit", 2000, nil)
			}
			if f.Done < lastProgressDone || f.Done < 0 || f.Total < 0 ||
				(f.Total > 0 && f.Done > f.Total) ||
				(lastProgressTotal > 0 && f.Total > 0 && f.Total < lastProgressTotal) {
				sendCancel("protocol_error")
				return &res, newClientError("worker_crashed", "worker sent non-monotonic progress frame", 2000, nil)
			}
			lastProgressDone = f.Done
			if f.Total > lastProgressTotal {
				lastProgressTotal = f.Total
			}
			if hooks.OnProgress != nil {
				now := c.cfg.Now()
				if lastProgressAt.IsZero() || now.Sub(lastProgressAt) >= c.cfg.ProgressMinInterval {
					if forwardedProgress < c.cfg.MaxProgressFrames {
						forwardedProgress++
						lastProgressAt = now
						pendingProgress = nil
						hasPendingProgress = false
						hooks.OnProgress(f)
					}
				} else {
					pf := f
					pendingProgress = &pf
					hasPendingProgress = true
				}
			}

		case ResponseFrame:
			if f.RequestID != req.RequestID {
				sendCancel("protocol_error")
				return &res, newClientError("worker_crashed", "worker sent response frame for wrong request", 2000, nil)
			}
			// An immediate terminal ResponseFrame before AcceptedFrame is legal
			// when supervisor rejects pre_cancelled or queue_full without
			// spawning a child; otherwise ok=true requires accepted first.
			if f.OK && !res.Accepted {
				sendCancel("protocol_error")
				return &res, newClientError("worker_crashed", "worker sent ok response without accepted frame", 2000, nil)
			}
			if f.ProducedTotalBytes != nil && *f.ProducedTotalBytes > c.cfg.MaxJobOutputBytes {
				return &res, newClientError("resource_limit", "worker produced outputs exceeding max_job_output_bytes", 0, nil)
			}
			flushPendingProgress()
			res.Response = f
			// If the caller cancelled while the terminal frame
			// was in flight, the cancellation is the outcome the
			// caller must see (with the response attached), not
			// a nil error racing the watcher (cancel race,
			// round 4 flaky test).
			if ctx.Err() != nil {
				if errors.Is(ctx.Err(), context.DeadlineExceeded) {
					return &res, newClientError("timeout", "operation deadline exceeded", 0, ctx.Err())
				}
				return &res, newClientError("cancelled", "operation cancelled", 0, ctx.Err())
			}
			return &res, nil

		default:
			sendCancel("protocol_error")
			return &res, newClientError("worker_crashed", fmt.Sprintf("worker sent unexpected frame type %q", frame.FrameType()), 2000, nil)
		}
	}
}
