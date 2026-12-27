package lsp

// One language-server instance: spawn, LSP initialize handshake,
// capability validation, server-to-client request handling, memory
// watchdog, crash handling and clean shutdown.
//
// Invariants upheld here:
// - This package never logs (no diagnostic/hover/symbol/query/stderr
//   text leaves the instance except through its return values).
// - workspace/applyEdit is always refused with a JSON-RPC error.
// - Incoming frames > 64 MiB or malformed terminate only this instance.
// - Shutdown kills the process group and reaps it so Close leaves no
//   child process.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/deepyeet/remote-mcp/internal/repofiles"
)

const (
	maxRestartsInWindow = 3
	maxPubDiagURIs      = 4096
)

type instanceKey struct {
	root string
	lang string
}

type pubDiagEntry struct {
	version *int
	count   int
}

type instance struct {
	mgr  *Manager
	root string
	lang *language

	// opSem serializes sync + LSP requests on this instance so
	// snapshot state, document versions and open-doc LRU stay
	// consistent when multiple callers share the same instance.
	opSem chan struct{}

	// Protected by mgr.mu:
	state        string
	reason       string
	startDone    chan struct{}
	startErr     error
	inFlight     int
	lastUsed     time.Time
	startedAt    time.Time
	restarts     int
	restartTimes []time.Time
	crashed      bool // true after unexpected exit or failed start
	stopping     bool // true during intentional stop/evict/close
	memoryLimit  string
	lastStderr   string
	proc         *process
	conn         *rpcConn
	wdStop       chan struct{}
	wdDone       chan struct{}

	// Atomic stats updated by watchdog/exit callbacks without mgr.mu:
	lastRSS     atomic.Int64
	killedByOOM atomic.Bool

	// Dynamic capability registration tracking (e.g. basedpyright
	// registers textDocument/diagnostic via client/registerCapability
	// right after initialized).
	dynDiagRegistered atomic.Bool
	dynDiagOnce       sync.Once
	dynDiagCh         chan struct{}

	// Owned by the active session (written during initialize, read
	// while ready; modified under opSem):
	enc      encoding
	snap     *repofiles.Snapshot
	openDocs map[string]*openDoc
	openSeq  uint64
	// Baseline state for Diagnostics (reset on restart):
	hasBaseline bool
	baseline    *diagBaseline

	// Published diagnostics received via notifications, stored per
	// URI+version (pull diagnostics is the primary path).
	pubMu    sync.Mutex
	pubDiags map[string]pubDiagEntry
}

func newInstance(m *Manager, root string, l *language) *instance {
	return &instance{
		mgr:      m,
		root:     root,
		lang:     l,
		opSem:    make(chan struct{}, 1),
		state:    StateStopped,
		openDocs: map[string]*openDoc{},
		pubDiags: map[string]pubDiagEntry{},
	}
}

func (inst *instance) lockOp(ctx context.Context) error {
	select {
	case inst.opSem <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (inst *instance) unlockOp() {
	<-inst.opSem
}

// call sends an LSP request on the active connection with a per-request
// deadline capped by reqTimeout.
func (inst *instance) call(ctx context.Context, method string, params, result any) error {
	inst.mgr.mu.Lock()
	conn := inst.conn
	inst.mgr.mu.Unlock()
	if conn == nil {
		return errServerExited
	}
	reqCtx, cancel := context.WithTimeout(ctx, inst.mgr.getReqTimeout())
	defer cancel()
	return conn.call(reqCtx, method, params, result)
}

// notify sends an LSP notification on the active connection.
func (inst *instance) notify(ctx context.Context, method string, params any) error {
	inst.mgr.mu.Lock()
	conn := inst.conn
	inst.mgr.mu.Unlock()
	if conn == nil {
		return errServerExited
	}
	reqCtx, cancel := context.WithTimeout(ctx, inst.mgr.getReqTimeout())
	defer cancel()
	return conn.notify(reqCtx, method, params)
}

type initializeResult struct {
	Capabilities struct {
		PositionEncoding   string          `json:"positionEncoding"`
		DiagnosticProvider json.RawMessage `json:"diagnosticProvider"`
		RenameProvider     json.RawMessage `json:"renameProvider"`
	} `json:"capabilities"`
	ServerInfo *struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	} `json:"serverInfo"`
}

func capabilityEnabled(raw json.RawMessage) bool {
	b := bytes.TrimSpace(raw)
	if len(b) == 0 || bytes.Equal(b, []byte("null")) || bytes.Equal(b, []byte("false")) {
		return false
	}
	return true
}

// startProcessAndInit spawns the language server, performs the LSP
// initialize handshake, and checks required capabilities. It runs
// without holding mgr.mu.
func (inst *instance) startProcessAndInit(binPath string) (
	proc *process,
	conn *rpcConn,
	wdStop chan struct{},
	wdDone chan struct{},
	memLimit string,
	enc encoding,
	version string,
	unsupportedReason string,
	err error,
) {
	// Re-check binary safety right at spawn time.
	bi := inspectBinary(binPath)
	if bi.problem != "" {
		if !bi.present {
			return nil, nil, nil, nil, "", encUTF16, "", "", fmt.Errorf(
				"%s language server is not installed at %s; install with: %s",
				inst.lang.name, binPath, inst.lang.install)
		}
		return nil, nil, nil, nil, "", encUTF16, "", "", fmt.Errorf(
			"%s language server binary at %s refused: %s",
			inst.lang.name, binPath, bi.problem)
	}

	capMiB := int64(inst.mgr.maxRSSMB)
	capBytes := capMiB << 20
	if inst.mgr.maxRSSBytesHook > 0 {
		capBytes = inst.mgr.maxRSSBytesHook
	}

	args := inst.lang.args
	if inst.mgr.testArgs != nil {
		if a := inst.mgr.testArgs(inst.lang.name); a != nil {
			args = a
		}
	}
	extraEnv := inst.lang.env(capMiB)
	if inst.mgr.testEnv != nil {
		extraEnv = append(extraEnv, inst.mgr.testEnv(inst.lang.name)...)
	}
	spec := spawnSpec{
		path: bi.resolved,
		args: args,
		env:  childEnv(extraEnv),
		dir:  inst.root,
	}

	useCgroup := false
	if !inst.mgr.forceWatchdog {
		if cg := inst.mgr.getCgroup(capBytes); cg != nil {
			if wrapped, ok := cg.wrap(spec, capBytes); ok {
				spec = wrapped
				useCgroup = true
			}
		}
	}
	switch {
	case useCgroup:
		memLimit = LimitCgroup
	case watchdogSupported:
		memLimit = LimitWatchdog
	default:
		memLimit = LimitNone
	}

	proc, err = startProcess(spec)
	if err != nil {
		return nil, nil, nil, nil, memLimit, encUTF16, "", "", fmt.Errorf("failed to start %s language server: %w", inst.lang.name, err)
	}

	initOpts, sections := inst.lang.settings(inst.root)
	inst.killedByOOM.Store(false)
	inst.lastRSS.Store(0)
	inst.dynDiagRegistered.Store(false)
	inst.dynDiagOnce = sync.Once{}
	inst.dynDiagCh = make(chan struct{})

	// Bind local p so closures never observe a zeroed named return on error.
	p := proc

	// Start exit watcher on Linux (no-op elsewhere).
	watchExit(p.pid, func() {
		p.markExited()
		inst.mgr.onInstanceUnexpectedExit(inst, p, nil)
	})

	// Start memory watchdog when cgroup is not active.
	if memLimit == LimitWatchdog {
		wdStop = make(chan struct{})
		wdDone = make(chan struct{})
		interval := inst.mgr.getWatchdogInterval()
		go func(p *process, stopCh, doneCh chan struct{}) {
			defer close(doneCh)
			t := time.NewTicker(interval)
			defer t.Stop()
			for {
				select {
				case <-stopCh:
					return
				case <-p.exited:
					return
				case <-t.C:
					rss, ok := groupRSS(p.pid)
					if !ok {
						continue
					}
					inst.lastRSS.Store(rss)
					if rss > capBytes {
						inst.killedByOOM.Store(true)
						p.kill()
						return
					}
				}
			}
		}(p, wdStop, wdDone)
	}

	onRequest := func(method string, params json.RawMessage) (any, *rpcError) {
		return inst.handleServerRequest(method, params, sections)
	}
	onNotify := func(method string, params json.RawMessage) {
		inst.handleServerNotify(method, params)
	}
	var connRef atomic.Pointer[rpcConn]
	onEOF := func() {
		p.markExited()
		var cause error
		if c := connRef.Load(); c != nil {
			cause = c.failure()
		}
		inst.mgr.onInstanceUnexpectedExit(inst, p, cause)
	}
	conn = newRPCConn(p.stdout, p.stdin, onRequest, onNotify, onEOF)
	connRef.Store(conn)

	cleanup := func() {
		if wdStop != nil {
			close(wdStop)
			<-wdDone
		}
		p.stop(0)
		conn.fail(errServerExited)
		conn.wait()
	}

	// Perform LSP initialize handshake within startTimeout (or manager close).
	initCtx, cancel := context.WithTimeout(inst.mgr.closeCtx, inst.mgr.getStartTimeout())
	defer cancel()

	initParams := map[string]any{
		"processId": os.Getpid(),
		"clientInfo": map[string]any{
			"name":    "remote-mcp",
			"version": "1",
		},
		"rootUri":  pathToURI(inst.root),
		"rootPath": inst.root,
		"workspaceFolders": []map[string]any{
			{"uri": pathToURI(inst.root), "name": filepath.Base(inst.root)},
		},
		"capabilities": map[string]any{
			"general": map[string]any{
				"positionEncodings": []string{"utf-8", "utf-16"},
			},
			"textDocument": map[string]any{
				"synchronization": map[string]any{
					"dynamicRegistration": false,
					"didSave":             true,
				},
				"diagnostic": map[string]any{
					"dynamicRegistration":    true,
					"relatedDocumentSupport": false,
				},
				"definition": map[string]any{
					"dynamicRegistration": false,
					"linkSupport":         true,
				},
				"references": map[string]any{
					"dynamicRegistration": false,
				},
				"hover": map[string]any{
					"dynamicRegistration": false,
					"contentFormat":       []string{"markdown", "plaintext"},
				},
				"documentSymbol": map[string]any{
					"dynamicRegistration":               false,
					"hierarchicalDocumentSymbolSupport": true,
				},
				"rename": map[string]any{
					"dynamicRegistration": false,
					"prepareSupport":      false,
				},
				"publishDiagnostics": map[string]any{
					"relatedInformation": false,
				},
			},
			"workspace": map[string]any{
				"workspaceFolders": true,
				"configuration":    true,
				"applyEdit":        false,
				"diagnostics": map[string]any{
					"refreshSupport": true,
				},
				"workspaceEdit": map[string]any{
					"documentChanges": true,
				},
				"didChangeWatchedFiles": map[string]any{
					"dynamicRegistration": false,
				},
				"symbol": map[string]any{
					"dynamicRegistration": false,
				},
			},
		},
	}
	if initOpts != nil {
		initParams["initializationOptions"] = initOpts
	}

	var initRes initializeResult
	if err := conn.call(initCtx, "initialize", initParams, &initRes); err != nil {
		stderr := p.stderr.String()
		cleanup()
		inst.mgr.mu.Lock()
		inst.lastStderr = stderr
		inst.mgr.mu.Unlock()
		if errors.Is(err, context.DeadlineExceeded) {
			return nil, nil, nil, nil, memLimit, encUTF16, "", "", fmt.Errorf("%s language server timed out during initialize", inst.lang.name)
		}
		return nil, nil, nil, nil, memLimit, encUTF16, "", "", fmt.Errorf("%s language server failed to initialize: %w", inst.lang.name, err)
	}

	if initRes.ServerInfo != nil && initRes.ServerInfo.Version != "" {
		version = serverVersion(initRes.ServerInfo.Version)
	}

	// Check chosen position encoding.
	switch initRes.Capabilities.PositionEncoding {
	case "", "utf-16":
		enc = encUTF16
	case "utf-8":
		enc = encUTF8
	default:
		reason := fmt.Sprintf("server requires unsupported position encoding %q", capString(initRes.Capabilities.PositionEncoding, 32))
		stderr := p.stderr.String()
		cleanup()
		inst.mgr.mu.Lock()
		inst.lastStderr = stderr
		inst.mgr.mu.Unlock()
		return nil, nil, nil, nil, memLimit, encUTF16, version, reason, errors.New(reason)
	}

	// Check required capabilities: rename (static) and pull diagnostics
	// (static diagnosticProvider, or dynamic client/registerCapability
	// for textDocument/diagnostic right after initialized, as used by
	// basedpyright).
	if !capabilityEnabled(initRes.Capabilities.RenameProvider) {
		reason := "server does not advertise rename (renameProvider)"
		stderr := p.stderr.String()
		cleanup()
		inst.mgr.mu.Lock()
		inst.lastStderr = stderr
		inst.mgr.mu.Unlock()
		return nil, nil, nil, nil, memLimit, enc, version, reason, errors.New(reason)
	}

	if err := conn.notify(initCtx, "initialized", map[string]any{}); err != nil {
		stderr := p.stderr.String()
		cleanup()
		inst.mgr.mu.Lock()
		inst.lastStderr = stderr
		inst.mgr.mu.Unlock()
		return nil, nil, nil, nil, memLimit, enc, version, "", fmt.Errorf("%s language server failed after initialize: %w", inst.lang.name, err)
	}

	if !capabilityEnabled(initRes.Capabilities.DiagnosticProvider) {
		// Wait briefly for dynamic registration of textDocument/diagnostic.
		wait := time.NewTimer(300 * time.Millisecond)
		select {
		case <-inst.dynDiagCh:
		case <-wait.C:
		case <-initCtx.Done():
		}
		wait.Stop()
		if !inst.dynDiagRegistered.Load() {
			reason := "server does not advertise pull diagnostics (diagnosticProvider)"
			stderr := p.stderr.String()
			cleanup()
			inst.mgr.mu.Lock()
			inst.lastStderr = stderr
			inst.mgr.mu.Unlock()
			return nil, nil, nil, nil, memLimit, enc, version, reason, errors.New(reason)
		}
	}

	return proc, conn, wdStop, wdDone, memLimit, enc, version, "", nil
}

func (inst *instance) handleServerRequest(method string, params json.RawMessage, sections map[string]any) (any, *rpcError) {
	switch method {
	case "workspace/applyEdit":
		// Invariant 2: never honour server-initiated workspace edits.
		return nil, &rpcError{Code: codeRequestFailed, Message: "workspace/applyEdit is not permitted"}
	case "workspace/configuration":
		var req struct {
			Items []struct {
				Section string `json:"section"`
			} `json:"items"`
		}
		_ = json.Unmarshal(params, &req)
		out := make([]any, len(req.Items))
		for i, item := range req.Items {
			if sections == nil {
				out[i] = nil
				continue
			}
			if item.Section == "" {
				out[i] = sections
			} else if v, ok := sections[item.Section]; ok {
				out[i] = v
			} else {
				out[i] = nil
			}
		}
		return out, nil
	case "workspace/workspaceFolders":
		return []map[string]any{
			{"uri": pathToURI(inst.root), "name": filepath.Base(inst.root)},
		}, nil
	case "client/registerCapability":
		var reg struct {
			Registrations []struct {
				Method string `json:"method"`
			} `json:"registrations"`
		}
		if json.Unmarshal(params, &reg) == nil {
			for _, r := range reg.Registrations {
				if r.Method == "textDocument/diagnostic" {
					inst.dynDiagRegistered.Store(true)
					inst.dynDiagOnce.Do(func() {
						if inst.dynDiagCh != nil {
							close(inst.dynDiagCh)
						}
					})
				}
			}
		}
		return nil, nil
	case "window/workDoneProgress/create",
		"client/unregisterCapability",
		"workspace/diagnostic/refresh":
		return nil, nil
	default:
		return nil, &rpcError{Code: codeMethodNotFound, Message: "method not found"}
	}
}

func (inst *instance) handleServerNotify(method string, params json.RawMessage) {
	if method != "textDocument/publishDiagnostics" {
		return
	}
	var p struct {
		URI         string            `json:"uri"`
		Version     *int              `json:"version,omitempty"`
		Diagnostics []json.RawMessage `json:"diagnostics"`
	}
	if json.Unmarshal(params, &p) != nil || p.URI == "" {
		return
	}
	inst.pubMu.Lock()
	defer inst.pubMu.Unlock()
	if _, exists := inst.pubDiags[p.URI]; !exists && len(inst.pubDiags) >= maxPubDiagURIs {
		return
	}
	inst.pubDiags[p.URI] = pubDiagEntry{version: p.Version, count: len(p.Diagnostics)}
}

// stopHandle shuts down a detached process+connection+watchdog tuple.
// When graceful is true it sends shutdown+exit first with a short cap.
func stopHandle(proc *process, conn *rpcConn, wdStop, wdDone chan struct{}, graceful bool) string {
	if proc == nil {
		return ""
	}
	if wdStop != nil {
		close(wdStop)
		<-wdDone
	}
	if graceful && conn != nil && conn.failure() == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = conn.call(ctx, "shutdown", nil, nil)
		_ = conn.notify(ctx, "exit", nil)
		cancel()
	}
	grace := time.Duration(0)
	if graceful {
		grace = 2 * time.Second
	}
	proc.stop(grace)
	stderr := proc.stderr.String()
	if conn != nil {
		conn.fail(errServerExited)
		conn.wait()
	}
	return stderr
}

func (inst *instance) currentRSS() int64 {
	if inst.proc != nil && runtime.GOOS == "linux" {
		if rss, ok := groupRSS(inst.proc.pid); ok {
			return rss
		}
	}
	return inst.lastRSS.Load()
}

// diagBaseline holds the multiset of diagnostics from the last
// complete unfiltered check, for two-pass new-item detection.
type diagBaseline struct {
	exact map[diagExactKey]int
	loose map[diagLooseKey]int
}

type diagExactKey struct {
	path     string
	line     int
	column   int
	severity string
	code     string
	message  string
}

type diagLooseKey struct {
	path     string
	severity string
	code     string
	message  string
}
