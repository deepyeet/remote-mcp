package lsp

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"strings"
	"sync"
)

const (
	// maxFrameBytes caps one incoming message.
	maxFrameBytes = 64 << 20
	// maxHeaderBytes caps the header block before a message body.
	maxHeaderBytes = 8 << 10
	// writeQueue bounds messages waiting to be written; a server that
	// floods requests and never reads the answers overflows it.
	writeQueue = 256
)

// JSON-RPC and LSP error codes used here.
const (
	codeMethodNotFound  = -32601
	codeRequestFailed   = -32803
	codeServerCancelled = -32802
	codeContentModified = -32801
)

// Connection failures. Their text carries nothing from the server.
var (
	errServerExited   = errors.New("language server closed its output (exited or crashed)")
	errOversizedFrame = errors.New("language server sent an oversized message")
	errMalformedFrame = errors.New("language server sent a malformed message")
	errWriteFailed    = errors.New("language server stopped accepting input")
	errQueueFull      = errors.New("language server floods requests without reading answers")
)

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcMessage struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type outgoing struct {
	frame []byte
	done  chan error // nil when nobody waits
}

// rpcConn speaks JSON-RPC 2.0 with Content-Length framing. One
// goroutine reads, one writes, so neither a large message going out
// nor a slow caller can stall the other direction.
type rpcConn struct {
	in  *bufio.Reader
	out io.Writer
	// onRequest answers a server request; it runs on the reader
	// goroutine and must not block.
	onRequest func(method string, params json.RawMessage) (any, *rpcError)
	onNotify  func(method string, params json.RawMessage)
	// onEOF runs once when reading ends.
	onEOF func()

	queue chan outgoing
	done  chan struct{}
	wg    sync.WaitGroup

	mu      sync.Mutex
	err     error
	nextID  int64
	pending map[int64]chan *rpcMessage
}

func newRPCConn(in io.Reader, out io.Writer,
	onRequest func(string, json.RawMessage) (any, *rpcError),
	onNotify func(string, json.RawMessage),
	onEOF func()) *rpcConn {
	c := &rpcConn{
		in: bufio.NewReaderSize(in, 64<<10), out: out,
		onRequest: onRequest, onNotify: onNotify, onEOF: onEOF,
		queue:   make(chan outgoing, writeQueue),
		done:    make(chan struct{}),
		pending: map[int64]chan *rpcMessage{},
	}
	c.wg.Add(2)
	go c.readLoop()
	go c.writeLoop()
	return c
}

// fail ends the connection; the first cause wins.
func (c *rpcConn) fail(err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.err != nil {
		return
	}
	c.err = err
	close(c.done)
}

// failure returns why the connection ended, or nil while it is alive.
func (c *rpcConn) failure() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.err
}

// wait blocks until both goroutines have ended. The caller must first
// have closed the underlying pipes, or killed the process behind them.
func (c *rpcConn) wait() { c.wg.Wait() }

func (c *rpcConn) writeLoop() {
	defer c.wg.Done()
	for {
		select {
		case m := <-c.queue:
			_, err := c.out.Write(m.frame)
			if err != nil {
				c.fail(errWriteFailed)
			}
			if m.done != nil {
				m.done <- err
			}
			if err != nil {
				return
			}
		case <-c.done:
			return
		}
	}
}

func (c *rpcConn) readLoop() {
	defer c.wg.Done()
	defer func() {
		if c.onEOF != nil {
			c.onEOF()
		}
	}()
	for {
		msg, err := readFrame(c.in)
		if err != nil {
			c.fail(err)
			return
		}
		switch {
		case msg.Method != "" && len(msg.ID) > 0:
			c.answer(msg)
		case msg.Method != "":
			if c.onNotify != nil {
				c.onNotify(msg.Method, msg.Params)
			}
		case len(msg.ID) > 0:
			id, err := strconv.ParseInt(string(msg.ID), 10, 64)
			if err != nil {
				continue // not one of ours
			}
			c.mu.Lock()
			ch := c.pending[id]
			delete(c.pending, id)
			c.mu.Unlock()
			if ch != nil {
				ch <- msg
			}
		}
		if c.failure() != nil {
			return
		}
	}
}

// answer replies to a server request without ever blocking the reader.
func (c *rpcConn) answer(msg *rpcMessage) {
	var result any
	var rerr *rpcError
	if c.onRequest != nil {
		result, rerr = c.onRequest(msg.Method, msg.Params)
	} else {
		rerr = &rpcError{Code: codeMethodNotFound, Message: "method not found"}
	}
	reply := map[string]any{"jsonrpc": "2.0", "id": msg.ID}
	if rerr != nil {
		reply["error"] = rerr
	} else {
		reply["result"] = result
	}
	frame, err := encodeFrame(reply)
	if err != nil {
		c.fail(errMalformedFrame)
		return
	}
	select {
	case c.queue <- outgoing{frame: frame}:
	default:
		c.fail(errQueueFull)
	}
}

// send queues a frame and waits until it is written.
func (c *rpcConn) send(ctx context.Context, v any) error {
	frame, err := encodeFrame(v)
	if err != nil {
		return err
	}
	m := outgoing{frame: frame, done: make(chan error, 1)}
	select {
	case c.queue <- m:
	case <-c.done:
		return c.failure()
	case <-ctx.Done():
		return ctx.Err()
	}
	select {
	case err := <-m.done:
		if err != nil {
			return errWriteFailed
		}
		return nil
	case <-c.done:
		return c.failure()
	case <-ctx.Done():
		return ctx.Err()
	}
}

// notify sends a notification.
func (c *rpcConn) notify(ctx context.Context, method string, params any) error {
	msg := map[string]any{"jsonrpc": "2.0", "method": method}
	if params != nil {
		msg["params"] = params
	}
	return c.send(ctx, msg)
}

// call sends a request and decodes its result into result, which may
// be nil. A server error comes back as *ServerError. When ctx ends the
// server is told to cancel, best effort.
func (c *rpcConn) call(ctx context.Context, method string, params, result any) error {
	c.mu.Lock()
	if c.err != nil {
		err := c.err
		c.mu.Unlock()
		return err
	}
	c.nextID++
	id := c.nextID
	ch := make(chan *rpcMessage, 1)
	c.pending[id] = ch
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		delete(c.pending, id)
		c.mu.Unlock()
	}()

	msg := map[string]any{"jsonrpc": "2.0", "id": id, "method": method}
	if params != nil {
		msg["params"] = params
	}
	if err := c.send(ctx, msg); err != nil {
		// The frame may already be queued or written when ctx ends
		// (send reports ctx.Err() while the write completes), so the
		// server must still be told to cancel; a cancel for an id it
		// never saw is harmless.
		if ctx.Err() != nil {
			c.enqueueCancel(id)
		}
		return err
	}
	var reply *rpcMessage
	select {
	case reply = <-ch:
	case <-c.done:
		// A reply that arrived before the connection ended counts.
		select {
		case reply = <-ch:
		default:
			return c.failure()
		}
	case <-ctx.Done():
		c.enqueueCancel(id)
		return ctx.Err()
	}
	if reply.Error != nil {
		return &ServerError{Method: method, Code: reply.Error.Code, Detail: capString(reply.Error.Message, 500)}
	}
	if result == nil || len(reply.Result) == 0 {
		return nil
	}
	if err := json.Unmarshal(reply.Result, result); err != nil {
		return errors.New("unexpected " + method + " result from language server")
	}
	return nil
}

// enqueueCancel queues a $/cancelRequest without blocking.
func (c *rpcConn) enqueueCancel(id int64) {
	frame, err := encodeFrame(map[string]any{"jsonrpc": "2.0", "method": "$/cancelRequest", "params": map[string]any{"id": id}})
	if err != nil {
		return
	}
	select {
	case c.queue <- outgoing{frame: frame}:
	default:
	}
}

func encodeFrame(v any) ([]byte, error) {
	body, err := json.Marshal(v)
	if err != nil {
		return nil, errors.New("could not encode message")
	}
	head := "Content-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n"
	return append([]byte(head), body...), nil
}

// readFrame reads one message. Every failure is terminal: after a bad
// header or body the stream position is unknown.
func readFrame(r *bufio.Reader) (*rpcMessage, error) {
	length, header := -1, 0
	for {
		line, err := r.ReadSlice('\n')
		header += len(line)
		if errors.Is(err, bufio.ErrBufferFull) || header > maxHeaderBytes {
			return nil, errMalformedFrame
		}
		if err != nil {
			if header == 0 {
				return nil, errServerExited
			}
			return nil, errMalformedFrame
		}
		text := strings.TrimRight(string(line), "\r\n")
		if text == "" {
			break
		}
		name, value, ok := strings.Cut(text, ":")
		if !ok {
			return nil, errMalformedFrame
		}
		if strings.EqualFold(strings.TrimSpace(name), "Content-Length") {
			n, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64)
			if err != nil || n < 0 {
				return nil, errMalformedFrame
			}
			if n > maxFrameBytes {
				return nil, errOversizedFrame
			}
			length = int(n)
		}
	}
	if length < 0 {
		return nil, errMalformedFrame
	}
	body := make([]byte, length)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, errMalformedFrame
	}
	msg := &rpcMessage{}
	if err := json.Unmarshal(body, msg); err != nil {
		return nil, errMalformedFrame
	}
	return msg, nil
}
