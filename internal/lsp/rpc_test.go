package lsp

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
	"time"
)

func TestReadFrame(t *testing.T) {
	ok := "Content-Type: application/vscode-jsonrpc; charset=utf-8\r\nContent-Length: 36\r\n\r\n" + `{"jsonrpc":"2.0","method":"m","x":1}`
	msg, err := readFrame(bufio.NewReader(strings.NewReader(ok)))
	if err != nil || msg.Method != "m" {
		t.Fatalf("%v %v", msg, err)
	}
	bad := map[string]error{
		"":                                             errServerExited,
		"Content-Length: 67108865\r\n\r\n":             errOversizedFrame,
		"Content-Length: -1\r\n\r\n":                   errMalformedFrame,
		"Content-Length: nope\r\n\r\n":                 errMalformedFrame,
		"X: y\r\n\r\n{}":                               errMalformedFrame,
		"garbage\r\n\r\n":                              errMalformedFrame,
		"Content-Length: 5\r\n\r\n{}":                  errMalformedFrame,
		"Content-Length: 5\r\n\r\nnotjs":               errMalformedFrame,
		"Content-Length: 2":                            errMalformedFrame,
		strings.Repeat("A: b\r\n", 2000):               errMalformedFrame,
		"X: " + strings.Repeat("y", 100<<10):           errMalformedFrame,
		"Content-Length: 99999999999999999999\r\n\r\n": errMalformedFrame,
	}
	for in, want := range bad {
		if _, err := readFrame(bufio.NewReader(strings.NewReader(in))); !errors.Is(err, want) {
			t.Errorf("%.40q: %v want %v", in, err, want)
		}
	}
}

// pipeConn connects a conn to a scripted peer.
type pipeConn struct {
	conn     *rpcConn
	fromConn *bufio.Reader
	toConn   *io.PipeWriter
}

func newPipeConn(t *testing.T, onRequest func(string, json.RawMessage) (any, *rpcError)) pipeConn {
	t.Helper()
	serverIn, connOut := io.Pipe()
	connIn, serverOut := io.Pipe()
	c := newRPCConn(connIn, connOut, onRequest, nil, nil)
	t.Cleanup(func() {
		serverIn.Close()
		serverOut.Close()
		c.fail(errServerExited)
		c.wait()
	})
	return pipeConn{conn: c, fromConn: bufio.NewReader(serverIn), toConn: serverOut}
}

func (p pipeConn) reply(t *testing.T, v any) {
	t.Helper()
	frame, err := encodeFrame(v)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.toConn.Write(frame); err != nil {
		t.Fatal(err)
	}
}

func (p pipeConn) read(t *testing.T) *rpcMessage {
	t.Helper()
	m, err := readFrame(p.fromConn)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestRPCCallResultAndServerError(t *testing.T) {
	p := newPipeConn(t, nil)
	done := make(chan error, 1)
	var out struct{ V int }
	go func() { done <- p.conn.call(context.Background(), "a/b", nil, &out) }()
	req := p.read(t)
	p.reply(t, map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": map[string]int{"V": 7}})
	if err := <-done; err != nil || out.V != 7 {
		t.Fatalf("%v %v", out, err)
	}

	go func() { done <- p.conn.call(context.Background(), "a/c", nil, nil) }()
	req = p.read(t)
	p.reply(t, map[string]any{"jsonrpc": "2.0", "id": req.ID, "error": map[string]any{"code": -32603, "message": "SECRET_DETAIL here"}})
	err := <-done
	var serr *ServerError
	if !errors.As(err, &serr) || serr.Code != -32603 || serr.Detail != "SECRET_DETAIL here" {
		t.Fatalf("%#v", err)
	}
	if strings.Contains(err.Error(), "SECRET_DETAIL") || !strings.Contains(err.Error(), "a/c") {
		t.Fatalf("error text %q", err.Error())
	}
}

func TestRPCContextCancelSendsCancelRequest(t *testing.T) {
	p := newPipeConn(t, nil)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- p.conn.call(ctx, "slow", nil, nil) }()
	req := p.read(t)
	cancel()
	note := p.read(t)
	if note.Method != "$/cancelRequest" || !strings.Contains(string(note.Params), `"id":`+string(req.ID)) {
		t.Fatalf("got %q %s", note.Method, note.Params)
	}
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	// A late reply to the cancelled request is dropped.
	p.reply(t, map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": nil})
	go func() { done <- p.conn.call(context.Background(), "next", nil, nil) }()
	next := p.read(t)
	p.reply(t, map[string]any{"jsonrpc": "2.0", "id": next.ID, "result": nil})
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestRPCAnswersServerRequests(t *testing.T) {
	p := newPipeConn(t, func(method string, _ json.RawMessage) (any, *rpcError) {
		if method == "yes" {
			return nil, nil
		}
		return nil, &rpcError{Code: codeMethodNotFound, Message: "no"}
	})
	p.reply(t, map[string]any{"jsonrpc": "2.0", "id": "s1", "method": "yes"})
	got := p.read(t)
	if string(got.ID) != `"s1"` || string(got.Result) != "null" || got.Error != nil {
		t.Fatalf("%+v", got)
	}
	p.reply(t, map[string]any{"jsonrpc": "2.0", "id": 9, "method": "other"})
	got = p.read(t)
	if string(got.ID) != "9" || got.Error == nil || got.Error.Code != codeMethodNotFound {
		t.Fatalf("%+v", got)
	}
}

func TestRPCBlockedWriteHonoursContext(t *testing.T) {
	serverIn, connOut := io.Pipe() // nobody reads: writes block
	connIn, serverOut := io.Pipe()
	c := newRPCConn(connIn, connOut, nil, nil, nil)
	defer func() {
		serverIn.Close()
		serverOut.Close()
		c.wait()
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := c.call(ctx, "m", nil, nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
}

func TestRPCRequestFloodFailsConnection(t *testing.T) {
	serverIn, connOut := io.Pipe()
	connIn, serverOut := io.Pipe()
	c := newRPCConn(connIn, connOut, nil, nil, nil)
	defer func() {
		serverIn.Close()
		serverOut.Close()
		c.wait()
	}()
	frame, _ := encodeFrame(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "x"})
	go func() {
		for i := 0; i < writeQueue*3; i++ {
			if _, err := serverOut.Write(frame); err != nil {
				return
			}
		}
	}()
	select {
	case <-c.done:
	case <-time.After(5 * time.Second):
		t.Fatal("flood not detected")
	}
	if !errors.Is(c.failure(), errQueueFull) {
		t.Fatal(c.failure())
	}
}
