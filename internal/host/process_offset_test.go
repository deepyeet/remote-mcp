package host

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/deepyeet/remote-mcp/internal/mcpserver"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// fakeSession registers a session with no process behind it, so a test can
// feed output and exit deterministically.
func fakeSession(t *testing.T, r *Runtime, id string) *session {
	t.Helper()
	s := &session{id: id, principal: "alice", startedAt: time.Now(), interact: make(chan struct{}, 1), changed: make(chan struct{}), done: make(chan struct{})}
	r.mu.Lock()
	r.sessions[id] = s
	r.mu.Unlock()
	// Runs before the runtime's Close, which must never signal pid 0.
	t.Cleanup(func() {
		r.mu.Lock()
		delete(r.sessions, id)
		r.mu.Unlock()
	})
	return s
}

func finish(s *session) {
	s.mu.Lock()
	code := 0
	s.exitCode = &code
	s.finishedAt = time.Now()
	s.wakeLocked()
	s.mu.Unlock()
	close(s.done)
}

// pollAt reads by offset without waiting unless extra says otherwise.
func pollAt(t *testing.T, r *Runtime, id any, offset int64, extra map[string]any) map[string]any {
	t.Helper()
	args := map[string]any{"session_id": id, "since_offset": offset, "yield_time_ms": 0}
	for k, v := range extra {
		args[k] = v
	}
	return call(t, r, "alice", "write_stdin", args)
}

func num(v any) int64 {
	f, _ := v.(float64)
	return int64(f)
}

func wantFields(t *testing.T, out map[string]any, want map[string]any) {
	t.Helper()
	for k, v := range want {
		if fmt.Sprint(out[k]) != fmt.Sprint(v) {
			t.Fatalf("%s = %v, want %v (result %.300v)", k, out[k], v, out)
		}
	}
}

// rawMCP is a minimal streamable HTTP client. The SDK client turns a
// cancelled context into a cancel notification; this one just hangs up, like
// a dropped connection.
type rawMCP struct {
	url, session string
	id           int
}

func (c *rawMCP) post(ctx context.Context, body map[string]any) (map[string]any, error) {
	b, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if c.session != "" {
		req.Header.Set("Mcp-Session-Id", c.session)
		req.Header.Set("MCP-Protocol-Version", "2025-06-18")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if id := resp.Header.Get("Mcp-Session-Id"); id != "" {
		c.session = id
	}
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	if body["id"] == nil {
		return nil, nil
	}
	var msg map[string]any
	if !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		err = json.NewDecoder(resp.Body).Decode(&msg)
		return msg, err
	}
	lines := bufio.NewReader(resp.Body)
	for {
		line, err := lines.ReadString('\n')
		if data, ok := strings.CutPrefix(line, "data:"); ok {
			msg = nil
			if json.Unmarshal([]byte(data), &msg) == nil && msg["id"] != nil {
				return msg, nil
			}
		}
		if err != nil {
			return nil, err
		}
	}
}

func (c *rawMCP) tool(ctx context.Context, name string, args map[string]any) (map[string]any, error) {
	c.id++
	msg, err := c.post(ctx, map[string]any{"jsonrpc": "2.0", "id": c.id, "method": "tools/call", "params": map[string]any{"name": name, "arguments": args}})
	if err != nil {
		return nil, err
	}
	result, _ := msg["result"].(map[string]any)
	if result == nil || result["isError"] == true {
		return nil, fmt.Errorf("tool failed: %v", msg)
	}
	out, _ := result["structuredContent"].(map[string]any)
	if out == nil {
		return nil, errors.New("no structured content")
	}
	return out, nil
}

// A dropped connection does not cancel the handler: it keeps polling and
// drains into a dead response. That output must stay recoverable.
func TestDisconnectDoesNotLoseOutput(t *testing.T) {
	r := newTestRuntime(t)
	server := mcpserver.New(mcpserver.Options{Tools: r.Tools(), Call: r.Call})
	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, nil)
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		handler.ServeHTTP(w, req.WithContext(mcpserver.WithPrincipal(req.Context(), "alice")))
	}))
	// Hanging GET streams would make Close wait.
	t.Cleanup(func() { web.CloseClientConnections(); web.Close() })
	connect := func(t *testing.T) *rawMCP {
		c := &rawMCP{url: web.URL}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if _, err := c.post(ctx, map[string]any{"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{}, "clientInfo": map[string]any{"name": "test", "version": "1"}}}); err != nil {
			t.Fatal(err)
		}
		if _, err := c.post(ctx, map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"}); err != nil {
			t.Fatal(err)
		}
		return c
	}
	must := func(t *testing.T, c *rawMCP, name string, args map[string]any) map[string]any {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		out, err := c.tool(ctx, name, args)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	hangUp := func(t *testing.T, c *rawMCP, name string, args map[string]any) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		defer cancel()
		if out, err := c.tool(ctx, name, args); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("call was not cut off: %v %v", out, err)
		}
	}
	// drained waits until the abandoned handler has consumed everything.
	drained := func(t *testing.T, c *rawMCP, id any) {
		t.Helper()
		for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
			for _, item := range must(t, c, "list_processes", map[string]any{})["sessions"].([]any) {
				s := item.(map[string]any)
				if (id == nil || s["session_id"] == id) && s["running"] == false && num(s["buffered_bytes"]) == 0 {
					return
				}
			}
		}
		t.Fatal("abandoned call never drained its output")
	}
	const cmd = "printf 'EARLY\\n'; sleep 1; printf 'LATE\\n'; sleep 0.2; printf 'END\\n'"
	const all = "EARLY\nLATE\nEND\n"

	t.Run("lost exec_command replayed by request_id", func(t *testing.T) {
		c := connect(t)
		args := map[string]any{"cmd": cmd, "shell": "/bin/sh", "yield_time_ms": 10000, "request_id": "lost-first"}
		hangUp(t, c, "exec_command", args)
		drained(t, c, nil)
		out := must(t, c, "exec_command", args)
		wantFields(t, out, map[string]any{"replayed": true, "output": all, "dropped_bytes": 0})
	})
	t.Run("lost write_stdin read again by offset", func(t *testing.T) {
		c := connect(t)
		first := must(t, c, "exec_command", map[string]any{"cmd": cmd, "shell": "/bin/sh", "yield_time_ms": 0})
		id := first["session_id"]
		hangUp(t, c, "write_stdin", map[string]any{"session_id": id, "wait_for_exit": true, "yield_time_ms": 10000})
		drained(t, c, id)
		out := must(t, c, "write_stdin", map[string]any{"session_id": id, "since_offset": num(first["next_offset"]), "yield_time_ms": 0})
		if got := first["output"].(string) + out["output"].(string); got != all {
			t.Fatalf("recovered %q, want %q", got, all)
		}
	})
}

func TestSinceOffsetIsRepeatable(t *testing.T) {
	r := newTestRuntime(t)
	first := call(t, r, "alice", "exec_command", map[string]any{"cmd": "printf 'one\\ntwo\\n'", "shell": "/bin/sh", "yield_time_ms": 5000})
	wantFields(t, first, map[string]any{"output": "one\ntwo\n", "offset": 0, "next_offset": 8, "running": false})
	id := first["session_id"]
	for range 3 {
		wantFields(t, pollAt(t, r, id, 0, nil), map[string]any{"output": "one\ntwo\n", "offset": 0, "next_offset": 8, "has_more_output": false, "dropped_bytes": 0})
		wantFields(t, pollAt(t, r, id, 4, nil), map[string]any{"output": "two\n", "offset": 4, "next_offset": 8})
	}
	wantFields(t, pollAt(t, r, id, 8, nil), map[string]any{"output": "", "offset": 8, "next_offset": 8})

	// Reading by offset advances the cursor of callers that send none, and
	// never moves it back.
	s := fakeSession(t, r, "cursor")
	s.appendOutput([]byte("abcdef"))
	wantFields(t, pollAt(t, r, s.id, 0, nil), map[string]any{"output": "abcdef"})
	wantFields(t, pollAt(t, r, s.id, 2, map[string]any{"max_output_bytes": 1024}), map[string]any{"output": "cdef"})
	s.appendOutput([]byte("gh"))
	wantFields(t, call(t, r, "alice", "write_stdin", map[string]any{"session_id": s.id, "yield_time_ms": 0}), map[string]any{"output": "gh", "offset": 6, "next_offset": 8})
}

// goldenOp and goldenScenarios produced legacyGolden when run against commit
// 916e697, before output offsets existed.
type goldenOp struct {
	data   string // appended when non-empty
	finish bool
	max    int // drain when > 0
	mode   outputMode
	clean  bool
}

func goldenScenarios() map[string][]goldenOp {
	rep := strings.Repeat
	app := func(s string) goldenOp { return goldenOp{data: s} }
	drain := func(max int) goldenOp { return goldenOp{max: max} }
	tail := func(max int) goldenOp { return goldenOp{max: max, mode: outputTail} }
	headTail := func(max int) goldenOp { return goldenOp{max: max, mode: outputHeadTail} }
	fin := goldenOp{finish: true}
	return map[string][]goldenOp{
		"basic":       {app("hello\nworld\n"), drain(1024), drain(1024), app("more"), drain(1024), fin, drain(1024)},
		"emoji_cut":   {app("a" + rep("😀", 600)), drain(1024), drain(1024), drain(1024), drain(1024)},
		"cjk_cut":     {app(rep("界", 1000)), drain(1024), drain(1025), drain(1026), drain(1024)},
		"incomplete":  {app("ab\xe4\xb8"), drain(1024), drain(1024), app("\x96cd\xf0\x9f"), drain(1024), fin, drain(1024)},
		"tail":        {app(rep("line of text\n", 500)), tail(1024), tail(1024), app("end"), tail(1024)},
		"head_tail":   {app(rep("é", 3000)), headTail(1025), app("x"), headTail(1024), app(rep("界", 900) + "\xe4"), headTail(1024), fin, headTail(1024)},
		"overflow":    {app(rep("a", 1<<20)), app("bbbbbbbbbb"), drain(1024), drain(1024)},
		"huge_chunk":  {app("x"), app(rep("中", 400000)), drain(4096), tail(2048), drain(1024)},
		"after_drain": {app(rep("界", 200000)), drain(65536), app(rep("界", 300000)), drain(1024), app(rep("z", 1<<19)), drain(1024), fin, tail(1024), drain(1024)},
		"trim_runes":  {app(rep("€", (1<<20)/3+5)), drain(1024), app("€€"), drain(262144)},
		"clean":       {app("\x1b[31mred\x1b[0m\r50%\r100%\nbad\x08d\n"), {max: 1024, clean: true}, app("\x1b]0;title\x07x\r\ny"), fin, {max: 1024, clean: true}},
		"binary":      {app("\x80\x81abc\xff\xfe"), drain(1024), app("\x80\x80\x80\x80\x80"), drain(1024), app(rep("\xbf", 2000)), drain(1024), fin, drain(1024)},
	}
}

func goldenLine(out map[string]any) string {
	text := out["output"].(string)
	if len(text) > 80 {
		text = fmt.Sprintf("sha256:%x len:%d", sha256.Sum256([]byte(text)), len(text))
	}
	return fmt.Sprintf("out=%q n=%v skip=%v drop=%v trunc=%v more=%v buffered=%v total=%v", text, out["output_bytes"], out["skipped_bytes"], out["dropped_bytes"], out["truncated"], out["has_more_output"], out["buffered_bytes"], out["dropped_bytes_total"])
}

var legacyGolden = map[string][]string{
	"after_drain": {
		"out=\"sha256:9a51650563dbac78a96a9de4ec2aa160b137808d321e0f5f77ba62166203066a len:65535\" n=65535 skip=<nil> drop=0 trunc=false more=true buffered=534465 total=0",
		"out=\"sha256:c9edfd4126820ec79dba203ae0beca1c51fdf6dceae7d18fca55ea0e47d72db4 len:1023\" n=1023 skip=<nil> drop=385890 trunc=true more=true buffered=1047552 total=385890",
		"out=\"sha256:c9edfd4126820ec79dba203ae0beca1c51fdf6dceae7d18fca55ea0e47d72db4 len:1023\" n=1023 skip=<nil> drop=523266 trunc=true more=true buffered=1047551 total=909156",
		"out=\"sha256:6207ee91460e6bb319211b6890b29ee7d73c3fe7e5a41cc4c29e094ef6de89ad len:1056\" n=1024 skip=1046527 drop=0 trunc=false more=false buffered=0 total=909156",
		"out=\"\" n=0 skip=<nil> drop=0 trunc=false more=false buffered=0 total=909156",
	},
	"basic": {
		"out=\"hello\\nworld\\n\" n=12 skip=<nil> drop=0 trunc=false more=false buffered=0 total=0",
		"out=\"\" n=0 skip=<nil> drop=0 trunc=false more=false buffered=0 total=0",
		"out=\"more\" n=4 skip=<nil> drop=0 trunc=false more=false buffered=0 total=0",
		"out=\"\" n=0 skip=<nil> drop=0 trunc=false more=false buffered=0 total=0",
	},
	"binary": {
		"out=\"�abc�\" n=7 skip=<nil> drop=0 trunc=false more=false buffered=0 total=0",
		"out=\"�\" n=5 skip=<nil> drop=0 trunc=false more=false buffered=0 total=0",
		"out=\"�\" n=1024 skip=<nil> drop=0 trunc=false more=true buffered=976 total=0",
		"out=\"�\" n=976 skip=<nil> drop=0 trunc=false more=false buffered=0 total=0",
	},
	"cjk_cut": {
		"out=\"sha256:c9edfd4126820ec79dba203ae0beca1c51fdf6dceae7d18fca55ea0e47d72db4 len:1023\" n=1023 skip=<nil> drop=0 trunc=false more=true buffered=1977 total=0",
		"out=\"sha256:c9edfd4126820ec79dba203ae0beca1c51fdf6dceae7d18fca55ea0e47d72db4 len:1023\" n=1023 skip=<nil> drop=0 trunc=false more=true buffered=954 total=0",
		"out=\"sha256:820190bb9123e0677afc48be3c02cc22faab50450608d5a0db52a706f0aca574 len:954\" n=954 skip=<nil> drop=0 trunc=false more=false buffered=0 total=0",
		"out=\"\" n=0 skip=<nil> drop=0 trunc=false more=false buffered=0 total=0",
	},
	"clean": {
		"out=\"100%\\nbad\\n\" n=28 skip=<nil> drop=0 trunc=false more=false buffered=0 total=0",
		"out=\"x\\ny\" n=14 skip=<nil> drop=0 trunc=false more=false buffered=0 total=0",
	},
	"emoji_cut": {
		"out=\"sha256:a9f0ba0edb168c2a07f80a1dec17672bbff37d59b40f836c22b6f192766e1917 len:1021\" n=1021 skip=<nil> drop=0 trunc=false more=true buffered=1380 total=0",
		"out=\"sha256:8041e66714937367b6c831f9d738485d4a463226cfc984dcdc52f9b469b2e5fb len:1024\" n=1024 skip=<nil> drop=0 trunc=false more=true buffered=356 total=0",
		"out=\"sha256:6350930392f8afc0c4e413e12debef065ef6669d31f872fcb3711d9efea777ba len:356\" n=356 skip=<nil> drop=0 trunc=false more=false buffered=0 total=0",
		"out=\"\" n=0 skip=<nil> drop=0 trunc=false more=false buffered=0 total=0",
	},
	"head_tail": {
		"out=\"sha256:90831f188dfe70d5d9ac3452ce9c34e7b5a8492774a2206e9b8da79cc1af3c3e len:1054\" n=1024 skip=4976 drop=0 trunc=false more=false buffered=0 total=0",
		"out=\"x\" n=1 skip=0 drop=0 trunc=false more=false buffered=0 total=0",
		"out=\"sha256:c3c48ea0ab6364bf95e079b8d96b332e3950bf54d8decceda81612bc5aac797a len:1053\" n=1023 skip=1677 drop=0 trunc=false more=true buffered=1 total=0",
		"out=\"�\" n=1 skip=0 drop=0 trunc=false more=false buffered=0 total=0",
	},
	"huge_chunk": {
		"out=\"sha256:4e012b280cf76ece9bdbc9873d9c07ab95d087fa4e53a90e4938fc5250ab6da2 len:4095\" n=4095 skip=<nil> drop=151426 trunc=true more=true buffered=1044480 total=151426",
		"out=\"sha256:a12e821447f94e6177e14023a490ad1ce98045a2bed185ea948e42d9cce27fab len:2078\" n=2046 skip=1042434 drop=0 trunc=false more=false buffered=0 total=151426",
		"out=\"\" n=0 skip=<nil> drop=0 trunc=false more=false buffered=0 total=151426",
	},
	"incomplete": {
		"out=\"ab\" n=2 skip=<nil> drop=0 trunc=false more=true buffered=2 total=0",
		"out=\"\" n=0 skip=<nil> drop=0 trunc=false more=true buffered=2 total=0",
		"out=\"世cd\" n=5 skip=<nil> drop=0 trunc=false more=true buffered=2 total=0",
		"out=\"�\" n=2 skip=<nil> drop=0 trunc=false more=false buffered=0 total=0",
	},
	"overflow": {
		"out=\"sha256:2edc986847e209b4016e141a6dc8716d3207350f416969382d431539bf292e4a len:1024\" n=1024 skip=<nil> drop=10 trunc=true more=true buffered=1047552 total=10",
		"out=\"sha256:2edc986847e209b4016e141a6dc8716d3207350f416969382d431539bf292e4a len:1024\" n=1024 skip=<nil> drop=0 trunc=false more=true buffered=1046528 total=10",
	},
	"tail": {
		"out=\"sha256:4b98c4ef4121f79851a99445546b0d31d6232732b694d7705e192a6bcb5a1dcf len:1053\" n=1024 skip=5476 drop=0 trunc=false more=false buffered=0 total=0",
		"out=\"\" n=0 skip=0 drop=0 trunc=false more=false buffered=0 total=0",
		"out=\"end\" n=3 skip=0 drop=0 trunc=false more=false buffered=0 total=0",
	},
	"trim_runes": {
		"out=\"sha256:7c530bd5b6a5cf2c131c8755526b07d67d206573d9de5dca98a2e7e6c923207d len:1023\" n=1023 skip=<nil> drop=15 trunc=true more=true buffered=1047552 total=15",
		"out=\"sha256:973b0fd630c3f5d89138b92828894ee571bb0c601aaaccc5e27bf6e89e5660a3 len:262143\" n=262143 skip=<nil> drop=0 trunc=false more=true buffered=785415 total=15",
	},
}

func TestLegacyDrainUnchanged(t *testing.T) {
	scenarios := goldenScenarios()
	if len(scenarios) != len(legacyGolden) {
		t.Fatalf("%d scenarios, %d golden", len(scenarios), len(legacyGolden))
	}
	names := []string{}
	for name := range scenarios {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		s := &session{changed: make(chan struct{}), done: make(chan struct{})}
		var got []string
		for _, op := range scenarios[name] {
			switch {
			case op.data != "":
				s.appendOutput([]byte(op.data))
			case op.finish:
				s.finishedAt = time.Now()
			default:
				got = append(got, goldenLine(s.drainLocked(drainSpec{max: op.max, mode: op.mode, clean: op.clean}, nil)))
			}
		}
		want := legacyGolden[name]
		if len(got) != len(want) {
			t.Fatalf("%s: %d drains, want %d", name, len(got), len(want))
		}
		for i := range got {
			if got[i] != want[i] {
				t.Errorf("%s drain %d:\n got %s\nwant %s", name, i, got[i], want[i])
			}
		}
	}
}

func TestOffsetGapReported(t *testing.T) {
	r := newTestRuntime(t)
	s := fakeSession(t, r, "gap")
	s.appendOutput([]byte(strings.Repeat("a", maxBufferBytes)))
	s.appendOutput([]byte(strings.Repeat("b", 1000)))
	out := pollAt(t, r, s.id, 10, map[string]any{"max_output_bytes": 1024})
	wantFields(t, out, map[string]any{"offset": 1000, "dropped_bytes": 990, "truncated": true, "next_offset": 2024, "output": strings.Repeat("a", 1024)})
	wantFields(t, pollAt(t, r, s.id, 2024, map[string]any{"max_output_bytes": 1024}), map[string]any{"offset": 2024, "dropped_bytes": 0, "truncated": false})

	// The oldest retained byte can fall inside a rune: skip to the next one
	// and count the skipped bytes as part of the gap.
	runes := fakeSession(t, r, "gap-rune")
	runes.appendOutput([]byte(strings.Repeat("界", 200000)))
	call(t, r, "alice", "write_stdin", map[string]any{"session_id": runes.id, "yield_time_ms": 0, "output_mode": "tail"})
	base := runes.base
	if base == 0 || base%3 == 0 {
		t.Fatalf("test needs a base inside a rune, got %d", base)
	}
	out = pollAt(t, r, runes.id, 0, map[string]any{"max_output_bytes": 1024})
	if off := num(out["offset"]); off%3 != 0 || off < base || off > base+2 || num(out["dropped_bytes"]) != off || !strings.HasPrefix(out["output"].(string), "界") {
		t.Fatalf("base %d: %.200v", base, out)
	}

	// A fast reader evicts delivered bytes past a slow one, which is told.
	slow := fakeSession(t, r, "gap-slow")
	slow.appendOutput(bytes.Repeat([]byte("x"), 600000))
	for off := int64(0); off < 600000; {
		out := pollAt(t, r, slow.id, off, map[string]any{"max_output_bytes": 262144})
		wantFields(t, out, map[string]any{"dropped_bytes": 0})
		off = num(out["next_offset"])
	}
	out = pollAt(t, r, slow.id, 100, map[string]any{"max_output_bytes": 1024})
	wantFields(t, out, map[string]any{"offset": 600000 - maxReplayBytes, "dropped_bytes": 600000 - maxReplayBytes - 100, "truncated": true})
}

func TestOffsetBeyondEnd(t *testing.T) {
	r := newTestRuntime(t)
	s := fakeSession(t, r, "beyond")
	s.appendOutput([]byte("hello"))
	wantFields(t, pollAt(t, r, s.id, 5, nil), map[string]any{"output": "", "next_offset": 5})
	for offset, want := range map[int64]string{6: "since_offset 6 is beyond the end of output 5", -1: "since_offset must be 0 or more"} {
		_, err := r.Call(context.Background(), "alice", "write_stdin", raw(t, map[string]any{"session_id": s.id, "since_offset": offset}))
		if err == nil || err.Error() != want {
			t.Fatalf("offset %d: %v", offset, err)
		}
	}
	for _, bad := range []int{-1, 5001} {
		if _, err := r.Call(context.Background(), "alice", "write_stdin", raw(t, map[string]any{"session_id": s.id, "coalesce_ms": bad})); err == nil {
			t.Fatalf("coalesce_ms %d accepted", bad)
		}
	}
	// A rejected offset must not deliver the input sent with it.
	live := call(t, r, "alice", "exec_command", map[string]any{"cmd": "read -r x; printf 'got %s\\n' \"$x\"", "shell": "/bin/sh", "yield_time_ms": 0})
	if _, err := r.Call(context.Background(), "alice", "write_stdin", raw(t, map[string]any{"session_id": live["session_id"], "since_offset": 999, "chars": "wrong\n"})); err == nil {
		t.Fatal("offset beyond the end accepted")
	}
	_, text := untilDone(t, r, "alice", call(t, r, "alice", "write_stdin", map[string]any{"session_id": live["session_id"], "chars": "right\n"}))
	if text != "got right\n" {
		t.Fatalf("input was delivered by a rejected call: %q", text)
	}
}

func TestEvictionPrefersDeliveredBytes(t *testing.T) {
	r := newTestRuntime(t)
	drain := func(s *session) map[string]any {
		return call(t, r, "alice", "write_stdin", map[string]any{"session_id": s.id, "yield_time_ms": 0, "max_output_bytes": 262144})
	}
	s := fakeSession(t, r, "evict")
	s.appendOutput(bytes.Repeat([]byte("a"), 200<<10))
	drain(s)
	// 200 KiB delivered plus 900 KiB new exceeds the cap: only delivered
	// bytes may go.
	s.appendOutput(bytes.Repeat([]byte("b"), 900<<10))
	if len(s.buf) != maxBufferBytes || s.dropped != 0 || s.base != int64(1100<<10-maxBufferBytes) {
		t.Fatalf("len %d dropped %d base %d", len(s.buf), s.dropped, s.base)
	}
	// Then the undelivered ones, which are counted.
	s.appendOutput(bytes.Repeat([]byte("c"), 200<<10))
	if len(s.buf) != maxBufferBytes || s.dropped != int64(1100<<10-maxBufferBytes) {
		t.Fatalf("len %d dropped %d", len(s.buf), s.dropped)
	}
	out := drain(s)
	wantFields(t, out, map[string]any{"dropped_bytes": 1100<<10 - maxBufferBytes, "truncated": true})
	// Once delivered, only the replay window is kept.
	for out["has_more_output"] == true {
		out = drain(s)
	}
	if len(s.buf) != maxReplayBytes || s.base != s.end()-maxReplayBytes || s.unread() != 0 {
		t.Fatalf("replay window len %d base %d end %d", len(s.buf), s.base, s.end())
	}
}

func TestOffsetPollDoesNotBlockStdin(t *testing.T) {
	r := newTestRuntime(t)
	first := call(t, r, "alice", "exec_command", map[string]any{"cmd": "read -r x; printf 'got %s\\n' \"$x\"; sleep 30", "shell": "/bin/sh", "yield_time_ms": 0})
	id := first["session_id"]
	waiting := func(extra map[string]any) chan error {
		done := make(chan error, 1)
		args := map[string]any{"session_id": id, "wait_for_exit": true, "yield_time_ms": 20000}
		for k, v := range extra {
			args[k] = v
		}
		b := raw(t, args)
		go func() {
			_, err := r.Call(context.Background(), "alice", "write_stdin", b)
			done <- err
		}()
		return done
	}
	start := time.Now()
	offsetPoll := waiting(map[string]any{"since_offset": 0})
	time.Sleep(100 * time.Millisecond)
	out := call(t, r, "alice", "write_stdin", map[string]any{"session_id": id, "chars": "hi\n", "yield_time_ms": 2000})
	wantFields(t, out, map[string]any{"output": "got hi\n"})
	wantFields(t, call(t, r, "alice", "terminate_process", map[string]any{"session_id": id, "signal": "KILL"}), map[string]any{"running": false})
	if err := <-offsetPoll; err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(start); elapsed > 10*time.Second {
		t.Fatalf("input or termination waited for the offset poll: %v", elapsed)
	}

	// Nor does an offset poll queue behind a consuming one.
	s := fakeSession(t, r, "locked")
	s.appendOutput([]byte("data"))
	s.interact <- struct{}{}
	defer func() { <-s.interact }()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := r.Call(ctx, "alice", "write_stdin", raw(t, map[string]any{"session_id": s.id, "since_offset": 0, "yield_time_ms": 0})); err != nil {
		t.Fatal(err)
	}
}

func TestConcurrentWaitersAllWake(t *testing.T) {
	r := newTestRuntime(t)
	for name, event := range map[string]func(*session){
		"output": func(s *session) { s.appendOutput([]byte("x")) },
		"exit":   finish,
	} {
		s := fakeSession(t, r, "waiters-"+name)
		var wg sync.WaitGroup
		results := make(chan error, 8)
		b := raw(t, map[string]any{"session_id": s.id, "since_offset": 0, "yield_time_ms": 20000})
		start := time.Now()
		for range cap(results) {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, err := r.Call(context.Background(), "alice", "write_stdin", b)
				results <- err
			}()
		}
		time.Sleep(100 * time.Millisecond)
		event(s)
		wg.Wait()
		close(results)
		for err := range results {
			if err != nil {
				t.Fatal(err)
			}
		}
		if elapsed := time.Since(start); elapsed > 5*time.Second {
			t.Fatalf("%s did not wake every waiter: %v", name, elapsed)
		}
	}
}

func TestCoalesceReturnsOnExitAndFullBudget(t *testing.T) {
	r := newTestRuntime(t)
	timed := func(name string, yield, coalesce int, later func(*session)) (map[string]any, time.Duration) {
		s := fakeSession(t, r, "coalesce-"+name)
		s.appendOutput([]byte("a"))
		done := make(chan struct{})
		go func() {
			defer close(done)
			if later != nil {
				time.Sleep(150 * time.Millisecond)
				later(s)
			}
		}()
		start := time.Now()
		out := pollAt(t, r, s.id, 0, map[string]any{"yield_time_ms": yield, "coalesce_ms": coalesce, "max_output_bytes": 1024})
		elapsed := time.Since(start)
		<-done
		return out, elapsed
	}
	more := func(n int) func(*session) {
		return func(s *session) { s.appendOutput(bytes.Repeat([]byte("b"), n)) }
	}
	out, elapsed := timed("exit", 20000, 5000, finish)
	wantFields(t, out, map[string]any{"output": "a", "running": false})
	if elapsed > 3*time.Second {
		t.Fatalf("exit did not end coalescing: %v", elapsed)
	}
	out, elapsed = timed("full", 20000, 5000, more(2000))
	wantFields(t, out, map[string]any{"output": "a" + strings.Repeat("b", 1023), "has_more_output": true})
	if elapsed > 3*time.Second {
		t.Fatalf("a full budget did not end coalescing: %v", elapsed)
	}
	out, elapsed = timed("window", 20000, 700, more(1))
	wantFields(t, out, map[string]any{"output": "ab"})
	if elapsed < 700*time.Millisecond || elapsed > 5*time.Second {
		t.Fatalf("coalesce window: %v", elapsed)
	}
	out, elapsed = timed("deadline", 400, 5000, nil)
	wantFields(t, out, map[string]any{"output": "a"})
	if elapsed < 400*time.Millisecond || elapsed > 3*time.Second {
		t.Fatalf("wait did not end coalescing: %v", elapsed)
	}
}

func TestReplayReturnsFromStart(t *testing.T) {
	r := newTestRuntime(t)
	args := map[string]any{"cmd": "printf 'abc\\n'; read -r x; printf 'def\\n'", "shell": "/bin/sh", "request_id": "replay", "yield_time_ms": 500}
	first := call(t, r, "alice", "exec_command", args)
	_, rest := untilDone(t, r, "alice", call(t, r, "alice", "write_stdin", map[string]any{"session_id": first["session_id"], "chars": "\n"}))
	if got := first["output"].(string) + rest; got != "abc\ndef\n" {
		t.Fatalf("output %q", got)
	}
	for range 2 {
		wantFields(t, call(t, r, "alice", "exec_command", args), map[string]any{"replayed": true, "offset": 0, "next_offset": 8, "output": "abc\ndef\n", "exit_code": 0, "dropped_bytes": 0})
	}

	// Past the replay window the retry gets what is left and is told.
	big := map[string]any{"cmd": "head -c 600000 /dev/zero | tr '\\000' x", "shell": "/bin/sh", "request_id": "replay-big", "yield_time_ms": 5000, "max_output_bytes": 262144}
	untilDone(t, r, "alice", call(t, r, "alice", "exec_command", big))
	wantFields(t, call(t, r, "alice", "exec_command", big), map[string]any{"replayed": true, "offset": 600000 - maxReplayBytes, "dropped_bytes": 600000 - maxReplayBytes, "truncated": true, "next_offset": 600000, "output_bytes": maxReplayBytes})
}

func TestOffsetsCountRawBytesWithCleanANSI(t *testing.T) {
	r := newTestRuntime(t)
	const data = "\x1b[31mred\x1b[0m\n\xff\xfe"
	s := fakeSession(t, r, "ansi")
	s.appendOutput([]byte(data))
	finish(s)
	clean := map[string]any{"clean_ansi": true}
	wantFields(t, pollAt(t, r, s.id, 0, clean), map[string]any{"output": "red\n\uFFFD", "offset": 0, "next_offset": len(data), "output_bytes": len(data)})
	wantFields(t, pollAt(t, r, s.id, 5, clean), map[string]any{"output": "red\n\uFFFD", "offset": 5, "next_offset": len(data)})
	listed := call(t, r, "alice", "list_processes", map[string]any{})
	wantFields(t, listed["sessions"].([]any)[0].(map[string]any), map[string]any{"end_offset": len(data)})
}

func TestOffsetInsideRune(t *testing.T) {
	r := newTestRuntime(t)
	s := fakeSession(t, r, "midrune")
	s.appendOutput([]byte("a\xe2\x82")) // € without its last byte
	wantFields(t, pollAt(t, r, s.id, 0, nil), map[string]any{"output": "a", "next_offset": 1, "has_more_output": true})
	// Inside the rune still being written: nothing yet, and never backwards.
	wantFields(t, pollAt(t, r, s.id, 2, nil), map[string]any{"output": "", "offset": 2, "next_offset": 2})
	s.appendOutput([]byte("\xacb"))
	wantFields(t, pollAt(t, r, s.id, 1, nil), map[string]any{"output": "€b", "next_offset": 5})
	wantFields(t, pollAt(t, r, s.id, 2, nil), map[string]any{"output": "\uFFFDb", "offset": 2, "next_offset": 5, "dropped_bytes": 0})
}

func TestOffsetTailAndHeadTail(t *testing.T) {
	r := newTestRuntime(t)
	s := fakeSession(t, r, "tail")
	data := strings.Repeat("h", 500) + strings.Repeat("m", 3000) + strings.Repeat("t", 800)
	s.appendOutput([]byte(data))
	for range 2 { // by offset nothing is removed, so a repeat is identical
		wantFields(t, pollAt(t, r, s.id, 100, map[string]any{"max_output_bytes": 1024, "output_mode": "tail"}), map[string]any{
			"output": fmt.Sprintf("[... %d bytes skipped ...]\n", len(data)-100-1024) + data[len(data)-1024:], "offset": 100, "next_offset": len(data), "skipped_bytes": len(data) - 100 - 1024, "has_more_output": false})
		wantFields(t, pollAt(t, r, s.id, 100, map[string]any{"max_output_bytes": 1024, "output_mode": "head_tail"}), map[string]any{
			"output": data[100:356] + fmt.Sprintf("\n[... %d bytes skipped ...]\n", len(data)-100-1024) + data[len(data)-768:], "next_offset": len(data)})
	}
}

func TestOffsetSmallBudgetFourByteRunes(t *testing.T) {
	r := newTestRuntime(t)
	s := fakeSession(t, r, "emoji")
	data := "a" + strings.Repeat("😀", 2000)
	s.appendOutput([]byte(data))
	finish(s)
	var joined strings.Builder
	for off := int64(0); off < int64(len(data)); {
		out := pollAt(t, r, s.id, off, map[string]any{"max_output_bytes": 1024})
		next := num(out["next_offset"])
		if next <= off || next < int64(len(data)) && !utf8.RuneStart(data[next]) {
			t.Fatalf("offset %d -> %d", off, next)
		}
		joined.WriteString(out["output"].(string))
		off = next
	}
	if joined.String() != data {
		t.Fatal("joined output differs")
	}
}

func TestOffsetPTYPromptWithoutNewline(t *testing.T) {
	r := newTestRuntime(t)
	first := call(t, r, "alice", "exec_command", map[string]any{"cmd": "printf 'name> '; read -r x", "shell": "/bin/sh", "tty": true, "yield_time_ms": 0})
	start := time.Now()
	out := pollAt(t, r, first["session_id"], 0, map[string]any{"yield_time_ms": 10000, "coalesce_ms": 200})
	wantFields(t, out, map[string]any{"output": "name> ", "running": true, "next_offset": 6})
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("prompt held back: %v", elapsed)
	}
	call(t, r, "alice", "terminate_process", map[string]any{"session_id": first["session_id"], "signal": "KILL"})
}

func TestOffsetTwoReaders(t *testing.T) {
	r := newTestRuntime(t)
	first := call(t, r, "alice", "exec_command", map[string]any{"cmd": "i=0; while [ $i -lt 20 ]; do echo line $i; i=$((i+1)); sleep 0.01; done", "shell": "/bin/sh", "yield_time_ms": 0})
	want := ""
	for i := range 20 {
		want += fmt.Sprintf("line %d\n", i)
	}
	var wg sync.WaitGroup
	got := make([]string, 2)
	for i := range got {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var off int64
			for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); {
				result, err := r.Call(context.Background(), "alice", "write_stdin", raw(t, map[string]any{"session_id": first["session_id"], "since_offset": off, "yield_time_ms": 2000, "coalesce_ms": 20 * i}))
				var out map[string]any
				if err != nil || json.Unmarshal(result.Data, &out) != nil {
					t.Error(err)
					return
				}
				got[i] += out["output"].(string)
				off = num(out["next_offset"])
				if out["running"] == false && out["has_more_output"] == false {
					return
				}
			}
		}()
	}
	wg.Wait()
	for i := range got {
		if got[i] != want {
			t.Errorf("reader %d got %q", i, got[i])
		}
	}
}

func TestOffsetListProcessesAndRecycling(t *testing.T) {
	before := time.Now()
	r := newTestRuntime(t)
	first := call(t, r, "alice", "exec_command", map[string]any{"cmd": "printf abc", "shell": "/bin/sh", "request_id": "listed", "yield_time_ms": 5000})
	listed := call(t, r, "alice", "list_processes", map[string]any{})
	started, err := time.Parse(time.RFC3339Nano, listed["server_started_at"].(string))
	if err != nil || started.Before(before.Add(-time.Second)) || started.After(time.Now()) {
		t.Fatalf("server_started_at %v %v", listed["server_started_at"], err)
	}
	wantFields(t, listed["sessions"].([]any)[0].(map[string]any), map[string]any{"session_id": first["session_id"], "request_id": "listed", "end_offset": 3, "buffered_bytes": 0})

	// A consumed session keeps replay bytes and is still recyclable.
	for i := 1; i < maxSessions; i++ {
		s := fakeSession(t, r, fmt.Sprintf("filler-%d", i))
		s.appendOutput([]byte("unread"))
		finish(s)
	}
	call(t, r, "alice", "exec_command", map[string]any{"cmd": ":", "shell": "/bin/sh", "yield_time_ms": 5000})
	if _, err := r.owned("alice", first["session_id"].(string)); err == nil {
		t.Fatal("consumed session was not recycled")
	}
}

// A writer emits random UTF-8 or binary chunks while a reader randomly loses
// responses and polls again, and an abandoned call drains now and then.
// Accepted responses must cover the input exactly, apart from reported gaps.
func TestOffsetPropertyLostResponses(t *testing.T) {
	r := newTestRuntime(t)
	alphabet := []string{"a", " ", "\n", "é", "界", "😀"}
	var floodGaps int64
	for seed := range 16 {
		rng := rand.New(rand.NewSource(int64(seed)))
		binary, flood := seed%2 == 1, seed%4 >= 2
		s := fakeSession(t, r, fmt.Sprintf("prop-%d", seed))
		var input []byte
		var joined strings.Builder
		var off, gaps int64
		write := func() {
			size := rng.Intn(20000)
			if flood && rng.Intn(10) == 0 {
				size = 300000 + rng.Intn(900000)
			}
			chunk := make([]byte, 0, size+4)
			for len(chunk) < size {
				if binary {
					chunk = append(chunk, byte(rng.Intn(256)))
				} else {
					chunk = append(chunk, alphabet[rng.Intn(len(alphabet))]...)
				}
			}
			// Cut anywhere, including inside a rune.
			for len(chunk) > 0 {
				n := 1 + rng.Intn(min(len(chunk), 32768))
				s.appendOutput(chunk[:n])
				input = append(input, chunk[:n]...)
				chunk = chunk[n:]
				if len(s.buf) > maxBufferBytes {
					t.Fatalf("seed %d: session holds %d bytes", seed, len(s.buf))
				}
			}
		}
		read := func(lose bool) {
			result, err := r.Call(context.Background(), "alice", "write_stdin", raw(t, map[string]any{"session_id": s.id, "since_offset": off, "yield_time_ms": 0, "max_output_bytes": 1024 + rng.Intn(261000)}))
			var out map[string]any
			if err != nil || json.Unmarshal(result.Data, &out) != nil {
				t.Fatalf("seed %d: %v", seed, err)
			}
			if lose {
				return
			}
			start, next, dropped := num(out["offset"]), num(out["next_offset"]), num(out["dropped_bytes"])
			if start != off+dropped || next < start || next > int64(len(input)) {
				t.Fatalf("seed %d: asked %d, got [%d,%d) dropped %d of %d", seed, off, start, next, dropped, len(input))
			}
			if want := strings.ToValidUTF8(string(input[start:next]), "\uFFFD"); out["output"] != want {
				t.Fatalf("seed %d: wrong bytes for [%d,%d)", seed, start, next)
			}
			if !binary && !utf8.Valid(input[start:next]) {
				t.Fatalf("seed %d: [%d,%d) cuts a rune", seed, start, next)
			}
			joined.WriteString(out["output"].(string))
			gaps += dropped
			off = next
		}
		for range 120 {
			switch rng.Intn(6) {
			case 0, 1:
				write()
			case 2: // the abandoned call
				call(t, r, "alice", "write_stdin", map[string]any{"session_id": s.id, "yield_time_ms": 0, "max_output_bytes": 1024 + rng.Intn(4000)})
			case 3:
				read(true)
			default:
				read(false)
			}
		}
		finish(s)
		for i := 0; off < int64(len(input)); i++ {
			if i > 10000 {
				t.Fatalf("seed %d: no progress at %d of %d", seed, off, len(input))
			}
			read(rng.Intn(4) == 0)
		}
		if !binary && gaps == 0 && joined.String() != string(input) {
			t.Fatalf("seed %d: joined output differs from input", seed)
		}
		// A reader of at most 800 KB of output never falls behind the cap.
		if !flood && gaps != 0 {
			t.Fatalf("seed %d: %d bytes reported dropped", seed, gaps)
		}
		floodGaps += gaps
		r.mu.Lock()
		delete(r.sessions, s.id)
		r.mu.Unlock()
	}
	if floodGaps == 0 {
		t.Fatal("no seed exercised a gap")
	}
}
