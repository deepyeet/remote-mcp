package lsp

// Fake LSP server driven by re-executing the compiled test binary
// with FAKE_LSP=<mode>. TestMain intercepts FAKE_LSP before testing
// writes anything to stdout, so stdout carries pure Content-Length
// JSON-RPC frames.

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestMain(m *testing.M) {
	if mode := os.Getenv("FAKE_LSP"); mode != "" {
		runFakeLSP(mode)
		os.Exit(0)
	}
	if os.Getenv("LSP_ORPHAN_HELPER") == "1" {
		runOrphanHelper()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

type fakeState struct {
	mu          sync.Mutex
	mode        string
	root        string
	enc         string
	docs        map[string]string
	versions    map[string]int
	renameCalls int
	diagCalls   int
	applyResult string
	outMu       sync.Mutex
	out         io.Writer
}

func (f *fakeState) send(v any) {
	frame, err := encodeFrame(v)
	if err != nil {
		return
	}
	f.outMu.Lock()
	defer f.outMu.Unlock()
	_, _ = f.out.Write(frame)
}

func (f *fakeState) sendRaw(b []byte) {
	f.outMu.Lock()
	defer f.outMu.Unlock()
	_, _ = f.out.Write(b)
}

func runFakeLSP(mode string) {
	st := &fakeState{
		mode:     mode,
		enc:      "utf-16",
		docs:     map[string]string{},
		versions: map[string]int{},
		out:      os.Stdout,
	}
	if mode == "utf8_unicode" {
		st.enc = "utf-8"
	}

	// Optional PID/start-counter recording for tests that verify
	// process lifecycle and single-start deduplication.
	if pidFile := os.Getenv("FAKE_LSP_PIDFILE"); pidFile != "" {
		f, err := os.OpenFile(pidFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err == nil {
			_, _ = fmt.Fprintf(f, "%d\n", os.Getpid())
			_ = f.Close()
		}
	}

	if sentinel := os.Getenv("FAKE_LSP_STDERR_SENTINEL"); sentinel != "" {
		_, _ = fmt.Fprintf(os.Stderr, "fake stderr: %s\n", sentinel)
	}

	if mode == "crash_start" {
		_, _ = fmt.Fprintln(os.Stderr, "fake crash on startup")
		os.Exit(2)
	}

	var balloon [][]byte
	if mode == "balloon_rss" {
		// Allocate and touch memory in background once initialized.
		go func() {
			time.Sleep(80 * time.Millisecond)
			for i := 0; i < 64; i++ {
				chunk := make([]byte, 2<<20)
				for j := 0; j < len(chunk); j += 4096 {
					chunk[j] = byte(i + 1)
				}
				balloon = append(balloon, chunk)
				time.Sleep(15 * time.Millisecond)
			}
			_ = len(balloon)
		}()
	}

	r := bufio.NewReaderSize(os.Stdin, 64<<10)
	for {
		msg, err := readFrame(r)
		if err != nil {
			// stdin closed (EOF) or broken pipe: exit immediately.
			return
		}
		if msg.Method == "" && len(msg.ID) > 0 {
			// Response to a server->client request (e.g. applyEdit).
			st.mu.Lock()
			if msg.Error != nil {
				st.applyResult = fmt.Sprintf("error:%d:%s", msg.Error.Code, msg.Error.Message)
			} else {
				st.applyResult = "result:" + string(msg.Result)
			}
			st.mu.Unlock()
			continue
		}
		switch msg.Method {
		case "initialize":
			st.handleInitialize(msg)
		case "initialized":
			if mode == "apply_edit" {
				st.send(map[string]any{
					"jsonrpc": "2.0",
					"id":      9001,
					"method":  "workspace/applyEdit",
					"params":  map[string]any{"edit": map[string]any{}},
				})
			}
		case "shutdown":
			st.send(map[string]any{"jsonrpc": "2.0", "id": msg.ID, "result": nil})
		case "exit":
			return
		case "textDocument/didOpen":
			var p struct {
				TextDocument struct {
					URI     string `json:"uri"`
					Version int    `json:"version"`
					Text    string `json:"text"`
				} `json:"textDocument"`
			}
			if json.Unmarshal(msg.Params, &p) == nil {
				st.mu.Lock()
				st.docs[p.TextDocument.URI] = p.TextDocument.Text
				st.versions[p.TextDocument.URI] = p.TextDocument.Version
				st.mu.Unlock()
			}
		case "textDocument/didChange":
			var p struct {
				TextDocument struct {
					URI     string `json:"uri"`
					Version int    `json:"version"`
				} `json:"textDocument"`
				ContentChanges []struct {
					Text string `json:"text"`
				} `json:"contentChanges"`
			}
			if json.Unmarshal(msg.Params, &p) == nil && len(p.ContentChanges) > 0 {
				st.mu.Lock()
				st.docs[p.TextDocument.URI] = p.ContentChanges[len(p.ContentChanges)-1].Text
				st.versions[p.TextDocument.URI] = p.TextDocument.Version
				st.mu.Unlock()
			}
		case "textDocument/didClose":
			var p struct {
				TextDocument struct {
					URI string `json:"uri"`
				} `json:"textDocument"`
			}
			if json.Unmarshal(msg.Params, &p) == nil {
				st.mu.Lock()
				delete(st.docs, p.TextDocument.URI)
				delete(st.versions, p.TextDocument.URI)
				st.mu.Unlock()
			}
		case "textDocument/diagnostic":
			st.handleDiagnostic(msg)
		case "textDocument/definition":
			st.handleDefinition(msg)
		case "textDocument/references":
			st.handleReferences(msg)
		case "textDocument/hover":
			st.handleHover(msg)
		case "textDocument/documentSymbol":
			st.handleDocSymbols(msg)
		case "workspace/symbol":
			st.handleWorkspaceSymbols(msg)
		case "textDocument/rename":
			st.handleRename(msg)
		default:
			if len(msg.ID) > 0 {
				st.send(map[string]any{
					"jsonrpc": "2.0",
					"id":      msg.ID,
					"error":   map[string]any{"code": codeMethodNotFound, "message": "unknown"},
				})
			}
		}
	}
}

func (f *fakeState) handleInitialize(msg *rpcMessage) {
	var p struct {
		RootURI string `json:"rootUri"`
	}
	_ = json.Unmarshal(msg.Params, &p)
	if rp, ok := uriToPath(p.RootURI); ok {
		f.root = rp
	}

	switch f.mode {
	case "slow_start":
		time.Sleep(5 * time.Second)
	case "slow_ready":
		time.Sleep(150 * time.Millisecond)
	}

	caps := map[string]any{
		"positionEncoding":        f.enc,
		"diagnosticProvider":      map[string]any{"interFileDependencies": true},
		"renameProvider":          true,
		"definitionProvider":      true,
		"referencesProvider":      true,
		"hoverProvider":           true,
		"documentSymbolProvider":  true,
		"workspaceSymbolProvider": true,
		"textDocumentSync":        1,
	}
	if f.mode == "unsupported_no_diag" {
		delete(caps, "diagnosticProvider")
	}
	if f.mode == "unsupported_no_rename" {
		delete(caps, "renameProvider")
	}
	f.send(map[string]any{
		"jsonrpc": "2.0",
		"id":      msg.ID,
		"result": map[string]any{
			"capabilities": caps,
			"serverInfo":   map[string]any{"name": "fake-lsp", "version": "1.2.3-fake"},
		},
	})
}

func (f *fakeState) handleDiagnostic(msg *rpcMessage) {
	var p struct {
		TextDocument struct {
			URI string `json:"uri"`
		} `json:"textDocument"`
	}
	_ = json.Unmarshal(msg.Params, &p)

	switch f.mode {
	case "crash_mid_request", "crash_loop":
		os.Exit(3)
	case "oversized_frame":
		f.sendRaw([]byte("Content-Length: 67108865\r\n\r\n"))
		return
	case "malformed_frame":
		f.sendRaw([]byte("NOT-A-VALID-HEADER\r\n\r\n{}"))
		return
	case "slow_diag":
		time.Sleep(120 * time.Millisecond)
	case "server_error_sentinel":
		sent := os.Getenv("FAKE_LSP_SENTINEL")
		f.send(map[string]any{
			"jsonrpc": "2.0",
			"id":      msg.ID,
			"error":   map[string]any{"code": -32603, "message": "diagnostic exploded: " + sent},
		})
		return
	}

	f.mu.Lock()
	text := f.docs[p.TextDocument.URI]
	f.diagCalls++
	f.mu.Unlock()

	var items []map[string]any
	ix := indexLines([]byte(text))
	for i := 0; i < ix.count(); i++ {
		line := string(ix.line(i))
		if idx := strings.Index(line, "ERR:"); idx >= 0 {
			msgText := strings.TrimSpace(line[idx+4:])
			items = append(items, map[string]any{
				"range": map[string]any{
					"start": map[string]int{"line": i, "character": unitsAt(ix.line(i), idx, f.encoding())},
					"end":   map[string]int{"line": i, "character": unitsAt(ix.line(i), len(line), f.encoding())},
				},
				"severity": 1,
				"code":     "E001",
				"source":   "fake",
				"message":  msgText,
			})
		}
		if idx := strings.Index(line, "WARN:"); idx >= 0 {
			msgText := strings.TrimSpace(line[idx+5:])
			items = append(items, map[string]any{
				"range": map[string]any{
					"start": map[string]int{"line": i, "character": unitsAt(ix.line(i), idx, f.encoding())},
					"end":   map[string]int{"line": i, "character": unitsAt(ix.line(i), len(line), f.encoding())},
				},
				"severity": 2,
				"code":     "W001",
				"source":   "fake",
				"message":  msgText,
			})
		}
	}
	f.send(map[string]any{
		"jsonrpc": "2.0",
		"id":      msg.ID,
		"result":  map[string]any{"kind": "full", "items": items},
	})
}

func (f *fakeState) handleHover(msg *rpcMessage) {
	var p struct {
		TextDocument struct {
			URI string `json:"uri"`
		} `json:"textDocument"`
		Position position `json:"position"`
	}
	_ = json.Unmarshal(msg.Params, &p)

	switch f.mode {
	case "crash_mid_request", "crash_loop":
		os.Exit(3)
	case "hang":
		// Never answer; wait until stdin closes.
		return
	case "slow_nav":
		time.Sleep(350 * time.Millisecond)
	case "oversized_frame":
		f.sendRaw([]byte("Content-Length: 67108865\r\n\r\n"))
		return
	case "malformed_frame":
		f.sendRaw([]byte("GARBAGE\r\n\r\n"))
		return
	case "dump_env":
		f.send(map[string]any{
			"jsonrpc": "2.0",
			"id":      msg.ID,
			"result":  map[string]any{"contents": map[string]any{"kind": "plaintext", "value": strings.Join(os.Environ(), "\n")}},
		})
		return
	case "apply_edit":
		// Wait briefly for the client's refusal to arrive.
		for i := 0; i < 40; i++ {
			f.mu.Lock()
			res := f.applyResult
			f.mu.Unlock()
			if res != "" {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		f.mu.Lock()
		res := f.applyResult
		f.mu.Unlock()
		f.send(map[string]any{
			"jsonrpc": "2.0",
			"id":      msg.ID,
			"result":  map[string]any{"contents": res},
		})
		return
	case "long_hover":
		f.send(map[string]any{
			"jsonrpc": "2.0",
			"id":      msg.ID,
			"result":  map[string]any{"contents": strings.Repeat("H", 12000)},
		})
		return
	case "server_error_sentinel":
		sent := os.Getenv("FAKE_LSP_SENTINEL")
		f.send(map[string]any{
			"jsonrpc": "2.0",
			"id":      msg.ID,
			"error":   map[string]any{"code": -32603, "message": "hover failed on " + sent},
		})
		return
	}

	f.mu.Lock()
	text := f.docs[p.TextDocument.URI]
	ver := f.versions[p.TextDocument.URI]
	f.mu.Unlock()

	ix := indexLines([]byte(text))
	lb := ix.line(p.Position.Line)
	off, _ := byteAtUnits(lb, p.Position.Character, f.encoding())
	ident := identifierAt(lb, off, false)
	val := fmt.Sprintf("v=%d line=%d char=%d ident=%s text=%s", ver, p.Position.Line, p.Position.Character, ident, string(lb))
	f.send(map[string]any{
		"jsonrpc": "2.0",
		"id":      msg.ID,
		"result":  map[string]any{"contents": map[string]any{"kind": "markdown", "value": val}},
	})
}

func (f *fakeState) handleDefinition(msg *rpcMessage) {
	var p struct {
		TextDocument struct {
			URI string `json:"uri"`
		} `json:"textDocument"`
		Position position `json:"position"`
	}
	_ = json.Unmarshal(msg.Params, &p)

	if f.mode == "outside_and_nonfile_def" {
		outside := os.Getenv("FAKE_LSP_OUTSIDE_FILE")
		f.send(map[string]any{
			"jsonrpc": "2.0",
			"id":      msg.ID,
			"result": []map[string]any{
				{
					"uri": pathToURI(outside),
					"range": map[string]any{
						"start": map[string]int{"line": 0, "character": 0},
						"end":   map[string]int{"line": 0, "character": 4},
					},
				},
				{
					"uri": "untitled:virtual-doc",
					"range": map[string]any{
						"start": map[string]int{"line": 2, "character": 3},
						"end":   map[string]int{"line": 2, "character": 8},
					},
				},
			},
		})
		return
	}

	// Return Location at the exact requested position (tests encoding round-trip).
	f.send(map[string]any{
		"jsonrpc": "2.0",
		"id":      msg.ID,
		"result": map[string]any{
			"uri": p.TextDocument.URI,
			"range": map[string]any{
				"start": p.Position,
				"end":   position{Line: p.Position.Line, Character: p.Position.Character + 1},
			},
		},
	})
}

func (f *fakeState) handleReferences(msg *rpcMessage) {
	var p struct {
		TextDocument struct {
			URI string `json:"uri"`
		} `json:"textDocument"`
		Position position `json:"position"`
	}
	_ = json.Unmarshal(msg.Params, &p)
	f.send(map[string]any{
		"jsonrpc": "2.0",
		"id":      msg.ID,
		"result": []map[string]any{
			{
				"uri": p.TextDocument.URI,
				"range": map[string]any{
					"start": p.Position,
					"end":   position{Line: p.Position.Line, Character: p.Position.Character + 1},
				},
			},
		},
	})
}

func (f *fakeState) handleDocSymbols(msg *rpcMessage) {
	f.send(map[string]any{
		"jsonrpc": "2.0",
		"id":      msg.ID,
		"result": []map[string]any{
			{
				"name":           "Outer",
				"kind":           23, // struct
				"range":          map[string]any{"start": map[string]int{"line": 0, "character": 0}, "end": map[string]int{"line": 2, "character": 1}},
				"selectionRange": map[string]any{"start": map[string]int{"line": 0, "character": 5}, "end": map[string]int{"line": 0, "character": 10}},
				"children": []map[string]any{
					{
						"name":           "Inner",
						"kind":           8, // field
						"range":          map[string]any{"start": map[string]int{"line": 1, "character": 1}, "end": map[string]int{"line": 1, "character": 6}},
						"selectionRange": map[string]any{"start": map[string]int{"line": 1, "character": 1}, "end": map[string]int{"line": 1, "character": 6}},
					},
				},
			},
		},
	})
}

func (f *fakeState) handleWorkspaceSymbols(msg *rpcMessage) {
	var p struct {
		Query string `json:"query"`
	}
	_ = json.Unmarshal(msg.Params, &p)
	f.send(map[string]any{
		"jsonrpc": "2.0",
		"id":      msg.ID,
		"result": []map[string]any{
			{
				"name":          "Found_" + p.Query,
				"kind":          12, // function
				"containerName": "pkg",
				"location": map[string]any{
					"uri":   pathToURI(filepath.Join(f.root, "main.go")),
					"range": map[string]any{"start": map[string]int{"line": 0, "character": 0}, "end": map[string]int{"line": 0, "character": 5}},
				},
			},
		},
	})
}

func (f *fakeState) handleRename(msg *rpcMessage) {
	var p struct {
		TextDocument struct {
			URI string `json:"uri"`
		} `json:"textDocument"`
		Position position `json:"position"`
		NewName  string   `json:"newName"`
	}
	_ = json.Unmarshal(msg.Params, &p)

	f.mu.Lock()
	f.renameCalls++
	callNum := f.renameCalls
	text := f.docs[p.TextDocument.URI]
	ver := f.versions[p.TextDocument.URI]
	f.mu.Unlock()

	switch f.mode {
	case "rename_resource_op":
		f.send(map[string]any{
			"jsonrpc": "2.0",
			"id":      msg.ID,
			"result": map[string]any{
				"documentChanges": []map[string]any{
					{"kind": "create", "uri": pathToURI(filepath.Join(f.root, "evil.go"))},
				},
			},
		})
		return
	case "rename_outside_root":
		outside := os.Getenv("FAKE_LSP_OUTSIDE_FILE")
		f.send(map[string]any{
			"jsonrpc": "2.0",
			"id":      msg.ID,
			"result": map[string]any{
				"changes": map[string]any{
					pathToURI(outside): []map[string]any{
						{
							"range":   map[string]any{"start": map[string]int{"line": 0, "character": 0}, "end": map[string]int{"line": 0, "character": 1}},
							"newText": p.NewName,
						},
					},
				},
			},
		})
		return
	case "rename_overlapping":
		f.send(map[string]any{
			"jsonrpc": "2.0",
			"id":      msg.ID,
			"result": map[string]any{
				"changes": map[string]any{
					p.TextDocument.URI: []map[string]any{
						{
							"range":   map[string]any{"start": map[string]int{"line": p.Position.Line, "character": p.Position.Character}, "end": map[string]any{"line": p.Position.Line, "character": p.Position.Character + 4}},
							"newText": p.NewName,
						},
						{
							"range":   map[string]any{"start": map[string]int{"line": p.Position.Line, "character": p.Position.Character + 2}, "end": map[string]any{"line": p.Position.Line, "character": p.Position.Character + 5}},
							"newText": p.NewName,
						},
					},
				},
			},
		})
		return
	case "rename_version_mismatch":
		f.send(map[string]any{
			"jsonrpc": "2.0",
			"id":      msg.ID,
			"result": map[string]any{
				"documentChanges": []map[string]any{
					{
						"textDocument": map[string]any{"uri": p.TextDocument.URI, "version": ver + 99},
						"edits": []map[string]any{
							{
								"range":   map[string]any{"start": p.Position, "end": position{Line: p.Position.Line, Character: p.Position.Character + 1}},
								"newText": p.NewName,
							},
						},
					},
				},
			},
		})
		return
	case "rename_equiv_uri_v0":
		// Return an equivalent local URI spelling (file://localhost/...)
		// with version 0 for an already-open document.
		equivURI := p.TextDocument.URI
		if fp, ok := uriToPath(p.TextDocument.URI); ok {
			slashed := filepath.ToSlash(filepath.Clean(fp))
			if !strings.HasPrefix(slashed, "/") {
				slashed = "/" + slashed
			}
			equivURI = "file://localhost" + slashed
		}
		f.send(map[string]any{
			"jsonrpc": "2.0",
			"id":      msg.ID,
			"result": map[string]any{
				"documentChanges": []map[string]any{
					{
						"textDocument": map[string]any{"uri": equivURI, "version": 0},
						"edits": []map[string]any{
							{
								"range":   map[string]any{"start": p.Position, "end": position{Line: p.Position.Line, Character: p.Position.Character + 5}},
								"newText": p.NewName,
							},
						},
					},
				},
			},
		})
		return
	case "mutate_rename_once":
		if callNum == 1 {
			if fp, ok := uriToPath(p.TextDocument.URI); ok {
				// Change file on disk while rename is in flight.
				_ = os.WriteFile(fp, []byte(text+"\n// concurrent edit 1\n"), 0o644)
			}
		}
	case "mutate_rename_always":
		if fp, ok := uriToPath(p.TextDocument.URI); ok {
			_ = os.WriteFile(fp, []byte(text+"\n// concurrent edit "+strconv.Itoa(callNum)+"\n"), 0o644)
		}
	}

	ix := indexLines([]byte(text))
	lb := ix.line(p.Position.Line)
	off, _ := byteAtUnits(lb, p.Position.Character, f.encoding())
	oldName := identifierAt(lb, off, false)
	var edits []map[string]any
	if oldName != "" {
		for li := 0; li < ix.count(); li++ {
			lineB := ix.line(li)
			for _, o := range wordOccurrences(lineB, oldName, false) {
				startU := unitsAt(lineB, o, f.encoding())
				endU := unitsAt(lineB, o+len(oldName), f.encoding())
				edits = append(edits, map[string]any{
					"range": map[string]any{
						"start": position{Line: li, Character: startU},
						"end":   position{Line: li, Character: endU},
					},
					"newText": p.NewName,
				})
			}
		}
	}

	f.send(map[string]any{
		"jsonrpc": "2.0",
		"id":      msg.ID,
		"result": map[string]any{
			"documentChanges": []map[string]any{
				{
					"textDocument": map[string]any{"uri": p.TextDocument.URI, "version": ver},
					"edits":        edits,
				},
			},
		},
	})
}

func (f *fakeState) encoding() encoding {
	if f.enc == "utf-8" {
		return encUTF8
	}
	return encUTF16
}
