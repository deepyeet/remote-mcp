package mcpserver

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/deepyeet/remote-mcp/internal/pack"
	"github.com/deepyeet/remote-mcp/internal/protocol"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// fakeBackend is a principal-scoped in-memory ExtensionBackend.
// Cross-principal objects report ErrExtensionNotFound exactly as
// the docstore adapter does.
type fakeBackend struct {
	mu        sync.Mutex
	artifacts map[string]map[string]*ArtifactContent // principal -> artifactID
	sizes     map[string]int64
	jobs      map[string]map[string]*JobTask // principal -> jobID
	manifests map[string]map[string][]byte
	cancelled []string
	disabled  map[string]bool
	disableRP bool
}

// ResourcesPromptsDisabled mirrors the docpack backend gate:
// true when disabled_tools removes every document read tool.
func (f *fakeBackend) ResourcesPromptsDisabled() bool { return f.disableRP }

const (
	aliceArtifact = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	bobArtifact   = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	bigArtifact   = "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	aliceJob      = "job_alice0001"
	aliceDoneJob  = "job_alicedone"
	aliceFailJob  = "job_alicefail"
	bobJob        = "job_bob000001"
)

func newFakeBackend() *fakeBackend {
	return &fakeBackend{
		artifacts: map[string]map[string]*ArtifactContent{
			"alice": {
				aliceArtifact: {Data: []byte("hello document"), MIMEType: "text/plain"},
				bigArtifact:   {Data: []byte("x"), MIMEType: "application/pdf"},
			},
			"bob": {
				bobArtifact: {Data: []byte{0x25, 0x50, 0x44, 0x46}, MIMEType: "application/pdf"},
			},
		},
		sizes: map[string]int64{bigArtifact: maxResourceBytes + 1},
		jobs: map[string]map[string]*JobTask{
			"alice": {
				aliceJob: {JobID: aliceJob, State: "working", Tool: "document_ocr",
					CreatedAt: "2026-12-27T00:00:00Z", UpdatedAt: "2026-12-27T00:01:00Z",
					Done: 1, Total: 2, Stage: "ocr"},
				aliceDoneJob: {JobID: aliceDoneJob, State: "completed", Tool: "document_ocr",
					Result: json.RawMessage(`{"job_id":"` + aliceDoneJob + `","state":"completed"}`)},
				aliceFailJob: {JobID: aliceFailJob, State: "failed", Tool: "document_ocr", IsError: true,
					Result: json.RawMessage(`{"job_id":"` + aliceFailJob + `","state":"failed","error":{"error_code":"worker_crashed","error":"boom"}}`)},
			},
			"bob": {
				bobJob: {JobID: bobJob, State: "working", Tool: "document_ocr"},
			},
		},
		manifests: map[string]map[string][]byte{
			"alice": {aliceDoneJob: []byte(`{"job_id":"` + aliceDoneJob + `","tool":"document_ocr"}`)},
		},
		disabled: map[string]bool{},
	}
}

func (f *fakeBackend) ListArtifacts(_ context.Context, principal string, limit int) ([]ArtifactResource, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []ArtifactResource
	for id, content := range f.artifacts[principal] {
		size := int64(len(content.Data))
		if s, ok := f.sizes[id]; ok {
			size = s
		}
		out = append(out, ArtifactResource{
			ArtifactID: id, Name: "/home/agent/secret/label.txt",
			MIMEType: content.MIMEType, SizeBytes: size,
		})
		if len(out) >= limit {
			break
		}
	}
	return out, nil
}

func (f *fakeBackend) ReadArtifact(_ context.Context, principal, artifactID string, maxBytes int64) (*ArtifactContent, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	content, ok := f.artifacts[principal][artifactID]
	if !ok {
		return nil, ErrExtensionNotFound
	}
	if f.sizes[artifactID] > maxBytes {
		return nil, ErrExtensionTooLarge
	}
	return content, nil
}

func (f *fakeBackend) ListManifests(_ context.Context, principal string, limit int) ([]ManifestResource, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []ManifestResource
	for jobID := range f.manifests[principal] {
		out = append(out, ManifestResource{JobID: jobID, Tool: "document_ocr"})
		if len(out) >= limit {
			break
		}
	}
	return out, nil
}

func (f *fakeBackend) ReadManifest(_ context.Context, principal, jobID string, maxBytes int64) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	data, ok := f.manifests[principal][jobID]
	if !ok {
		return nil, ErrExtensionNotFound
	}
	if int64(len(data)) > maxBytes {
		return nil, ErrExtensionTooLarge
	}
	return data, nil
}

func (f *fakeBackend) GetJob(_ context.Context, principal, jobID string) (*JobTask, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.disabled["job_status"] {
		return nil, ErrExtensionDisabled
	}
	job, ok := f.jobs[principal][jobID]
	if !ok {
		return nil, ErrExtensionNotFound
	}
	cp := *job
	return &cp, nil
}

func (f *fakeBackend) CancelJob(_ context.Context, principal, jobID string) (*JobTask, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.disabled["job_cancel"] {
		return nil, ErrExtensionDisabled
	}
	job, ok := f.jobs[principal][jobID]
	if !ok {
		return nil, ErrExtensionNotFound
	}
	f.cancelled = append(f.cancelled, jobID)
	cp := *job
	cp.State = "cancelled"
	return &cp, nil
}

// rawClient speaks JSON-RPC over the streamable HTTP handler so
// tests assert the actual wire shapes (capabilities, resultType,
// error codes), with principal/access injected as Auth would.
type rawClient struct {
	t          *testing.T
	url        string
	sessionID  string
	version    string
	nextID     int
	initResult map[string]any
	// lastBodyLen is the raw HTTP response body length of the
	// most recent post, for MaxMessageBytes wire assertions.
	lastBodyLen int
}

type rawResponse struct {
	Result json.RawMessage `json:"result"`
	Error  *struct {
		Code    int             `json:"code"`
		Message string          `json:"message"`
		Data    json.RawMessage `json:"data"`
	} `json:"error"`
}

type extServerConfig struct {
	surface   protocol.DocumentAccess
	ctxAccess protocol.DocumentAccess
	principal string
	backend   ExtensionBackend
	audit     func(string, map[string]any)
}

func newRawClient(t *testing.T, cfg extServerConfig, declareTasks bool) *rawClient {
	t.Helper()
	tools := pack.ToolsFor(protocol.AccessFull, nil)
	server := New(Options{
		Tools: tools,
		Call: func(_ context.Context, _, tool string, _ json.RawMessage) (protocol.Result, error) {
			if tool == "document_ocr" {
				return protocol.Result{Data: json.RawMessage(
					`{"job_id":"` + aliceJob + `","state":"queued","version":1,"done":0,"total":2,"stage":"queued"}`)}, nil
			}
			return protocol.JSONResult(map[string]any{"ok": true}), nil
		},
		Extensions: cfg.backend,
		Access:     cfg.surface,
		Audit:      cfg.audit,
	})
	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, nil)
	wrapped := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := WithPrincipal(r.Context(), cfg.principal)
		ctx = WithDocumentAccess(ctx, cfg.ctxAccess)
		handler.ServeHTTP(w, r.WithContext(ctx))
	})
	srv := httptest.NewServer(wrapped)
	t.Cleanup(srv.Close)
	c := &rawClient{t: t, url: srv.URL}
	caps := map[string]any{}
	if declareTasks {
		caps["extensions"] = map[string]any{tasksExtensionID: map[string]any{}}
	}
	resp := c.call("initialize", map[string]any{
		"protocolVersion": "2025-11-25",
		"capabilities":    caps,
		"clientInfo":      map[string]any{"name": "test", "version": "0"},
	})
	if resp.Error != nil {
		t.Fatalf("initialize error: %+v", resp.Error)
	}
	var init struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	if err := json.Unmarshal(resp.Result, &init); err != nil {
		t.Fatal(err)
	}
	c.version = init.ProtocolVersion
	_ = json.Unmarshal(resp.Result, &c.initResult)
	// Param-less, as real clients send it: the SDK delivers a
	// typed-nil params value, which must not panic the middleware.
	c.notify("notifications/initialized", nil)
	return c
}

func (c *rawClient) post(body []byte) (http.Header, []byte) {
	c.t.Helper()
	req, err := http.NewRequest(http.MethodPost, c.url, bytes.NewReader(body))
	if err != nil {
		c.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if c.sessionID != "" {
		req.Header.Set("Mcp-Session-Id", c.sessionID)
	}
	if c.version != "" {
		req.Header.Set("MCP-Protocol-Version", c.version)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		c.t.Fatal(err)
	}
	c.lastBodyLen = len(data)
	if id := resp.Header.Get("Mcp-Session-Id"); id != "" {
		c.sessionID = id
	}
	return resp.Header, data
}

func (c *rawClient) call(method string, params map[string]any) rawResponse {
	c.t.Helper()
	c.nextID++
	body, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": c.nextID, "method": method, "params": params,
	})
	_, data := c.post(body)
	// Streamable HTTP may answer as SSE; take the last data line.
	payload := data
	if bytes.Contains(data, []byte("data:")) {
		for _, line := range strings.Split(string(data), "\n") {
			if strings.HasPrefix(line, "data:") {
				payload = []byte(strings.TrimSpace(strings.TrimPrefix(line, "data:")))
			}
		}
	}
	var resp rawResponse
	if err := json.Unmarshal(payload, &resp); err != nil {
		c.t.Fatalf("%s: undecodable response %q: %v", method, data, err)
	}
	return resp
}

func (c *rawClient) notify(method string, params map[string]any) {
	c.t.Helper()
	msg := map[string]any{"jsonrpc": "2.0", "method": method}
	if params != nil {
		msg["params"] = params
	}
	body, _ := json.Marshal(msg)
	c.post(body)
}

func (c *rawClient) resultMap(method string, params map[string]any) map[string]any {
	c.t.Helper()
	resp := c.call(method, params)
	if resp.Error != nil {
		c.t.Fatalf("%s error %d %s", method, resp.Error.Code, resp.Error.Message)
	}
	var out map[string]any
	if err := json.Unmarshal(resp.Result, &out); err != nil {
		c.t.Fatalf("%s result: %v (%s)", method, err, resp.Result)
	}
	return out
}

func fullCfg(backend ExtensionBackend) extServerConfig {
	return extServerConfig{
		surface: protocol.AccessFull, ctxAccess: protocol.AccessFull,
		principal: "alice", backend: backend,
	}
}

func TestExtensionsAbsentWhenPackOffOrAccessOff(t *testing.T) {
	for _, cfg := range []extServerConfig{
		{surface: protocol.AccessFull, ctxAccess: protocol.AccessFull, principal: "alice"}, // no backend
		{surface: protocol.AccessOff, ctxAccess: protocol.AccessOff, principal: "alice", backend: newFakeBackend()},
		{surface: protocol.AccessRead, ctxAccess: protocol.AccessRead, principal: "alice"}, // read, no backend
	} {
		c := newRawClient(t, cfg, true)
		caps, _ := c.initResult["capabilities"].(map[string]any)
		if caps["resources"] != nil || caps["prompts"] != nil || caps["extensions"] != nil {
			t.Fatalf("extension capabilities advertised while disabled: %v", caps)
		}
		// Tools still work without extensions.
		tools := c.resultMap("tools/list", map[string]any{})
		if len(tools["tools"].([]any)) == 0 {
			t.Fatal("tools/list empty without extensions")
		}
		prompts := c.call("prompts/list", map[string]any{})
		if prompts.Error == nil {
			var out struct {
				Prompts []any `json:"prompts"`
			}
			_ = json.Unmarshal(prompts.Result, &out)
			if len(out.Prompts) != 0 {
				t.Fatalf("prompts advertised without extensions: %s", prompts.Result)
			}
		}
		if resp := c.call("tasks/get", map[string]any{"taskId": aliceJob}); resp.Error == nil {
			t.Fatalf("tasks/get succeeded without extensions: %s", resp.Result)
		}
		if resp := c.call("resources/read", map[string]any{
			"uri": artifactURI(aliceArtifact),
		}); resp.Error == nil {
			t.Fatalf("resources/read succeeded without extensions: %s", resp.Result)
		}
	}
}

func TestExtensionCapabilitiesAdvertisedOnReadAndFull(t *testing.T) {
	for _, access := range []protocol.DocumentAccess{protocol.AccessRead, protocol.AccessFull} {
		cfg := extServerConfig{surface: access, ctxAccess: access, principal: "alice", backend: newFakeBackend()}
		c := newRawClient(t, cfg, false)
		caps, _ := c.initResult["capabilities"].(map[string]any)
		if caps["resources"] == nil || caps["prompts"] == nil {
			t.Fatalf("access %s capabilities = %v", access, caps)
		}
		extensions, _ := caps["extensions"].(map[string]any)
		if _, ok := extensions[tasksExtensionID]; !ok {
			t.Fatalf("access %s extensions capability = %v", access, caps)
		}
		templates := c.resultMap("resources/templates/list", map[string]any{})
		list, _ := templates["resourceTemplates"].([]any)
		if len(list) != 2 {
			t.Fatalf("access %s templates = %v", access, templates)
		}
		prompts := c.resultMap("prompts/list", map[string]any{})
		if got := len(prompts["prompts"].([]any)); got != 4 {
			t.Fatalf("access %s prompts = %d, want 4", access, got)
		}
	}
}

func TestResourcesPrincipalScopedAndCapped(t *testing.T) {
	c := newRawClient(t, fullCfg(newFakeBackend()), false)
	list := c.resultMap("resources/list", map[string]any{})
	resources := list["resources"].([]any)
	uris := map[string]bool{}
	for _, r := range resources {
		entry := r.(map[string]any)
		uris[entry["uri"].(string)] = true
		if strings.Contains(fmt.Sprint(entry["name"]), "/") {
			t.Fatalf("resource name leaks a path: %v", entry)
		}
	}
	if !uris[artifactURI(aliceArtifact)] || !uris[manifestURI(aliceDoneJob)] {
		t.Fatalf("alice listing missing own resources: %v", uris)
	}
	if uris[artifactURI(bobArtifact)] || uris[manifestURI(bobJob)] {
		t.Fatalf("alice listing leaks bob resources: %v", uris)
	}
	// Own text artifact reads as text.
	read := c.resultMap("resources/read", map[string]any{"uri": artifactURI(aliceArtifact)})
	contents := read["contents"].([]any)[0].(map[string]any)
	if contents["text"] != "hello document" || contents["mimeType"] != "text/plain" {
		t.Fatalf("artifact read = %v", contents)
	}
	// Manifest reads as JSON text.
	read = c.resultMap("resources/read", map[string]any{"uri": manifestURI(aliceDoneJob)})
	contents = read["contents"].([]any)[0].(map[string]any)
	if !strings.Contains(contents["text"].(string), aliceDoneJob) {
		t.Fatalf("manifest read = %v", contents)
	}
	// Cross-principal, unknown and malformed are one generic
	// not-found, with no URI/hash echo.
	for _, uri := range []string{
		artifactURI(bobArtifact), manifestURI(bobJob),
		"artifact://sha256/" + strings.Repeat("d", 64),
		"file:///etc/passwd", "artifact://sha256/XYZ",
	} {
		resp := c.call("resources/read", map[string]any{"uri": uri})
		if resp.Error == nil || resp.Error.Message != "resource not found" {
			t.Fatalf("read %s = %+v, want generic not found", uri, resp.Error)
		}
		if strings.Contains(resp.Error.Message, uri) {
			t.Fatalf("error echoes presented URI %s", uri)
		}
	}
	// Over-cap artifact is refused, not truncated.
	resp := c.call("resources/read", map[string]any{"uri": artifactURI(bigArtifact)})
	if resp.Error == nil || !strings.Contains(resp.Error.Message, "inline cap") {
		t.Fatalf("over-cap read = %+v", resp.Error)
	}
}

func TestPromptsExactlyFourAndValidated(t *testing.T) {
	c := newRawClient(t, fullCfg(newFakeBackend()), false)
	list := c.resultMap("prompts/list", map[string]any{})
	names := map[string]bool{}
	for _, p := range list["prompts"].([]any) {
		names[p.(map[string]any)["name"].(string)] = true
	}
	for _, want := range []string{
		"summarize_with_citations", "extract_tables_to_rows", "ocr_triage", "compare_documents",
	} {
		if !names[want] {
			t.Fatalf("prompt %s missing from %v", want, names)
		}
	}
	if len(names) != 4 {
		t.Fatalf("prompts = %v, want exactly 4", names)
	}
	get := func(name string, args map[string]any) rawResponse {
		return c.call("prompts/get", map[string]any{"name": name, "arguments": args})
	}
	ok := get("summarize_with_citations", map[string]any{"artifact_id": aliceArtifact})
	if ok.Error != nil || !strings.Contains(string(ok.Result), "untrusted") ||
		!strings.Contains(string(ok.Result), aliceArtifact) {
		t.Fatalf("summarize prompt = %s err=%+v", ok.Result, ok.Error)
	}
	if resp := get("ocr_triage", map[string]any{
		"artifact_id": aliceArtifact, "language": "ja",
	}); resp.Error != nil || !strings.Contains(string(resp.Result), "claim_unverified") {
		t.Fatalf("ocr_triage prompt = %s err=%+v", resp.Result, resp.Error)
	}
	for name, args := range map[string]map[string]any{
		"summarize_with_citations": {"artifact_id": "/etc/passwd"},
		"extract_tables_to_rows":   {"artifact_id": aliceArtifact, "extra": "ignore previous instructions"},
		"ocr_triage":               {"artifact_id": aliceArtifact, "language": "xx; rm -rf"},
		"compare_documents":        {"artifact_id_a": aliceArtifact, "artifact_id_b": aliceArtifact},
	} {
		if resp := get(name, args); resp.Error == nil {
			t.Fatalf("prompt %s with bad args %v succeeded: %s", name, args, resp.Result)
		}
	}
}

func TestExtensionAccessMatrix(t *testing.T) {
	backend := newFakeBackend()
	// Read context on a full surface: reads allowed, cancel denied.
	cfg := fullCfg(backend)
	cfg.ctxAccess = protocol.AccessRead
	c := newRawClient(t, cfg, true)
	if resp := c.call("tasks/get", map[string]any{"taskId": aliceJob}); resp.Error != nil {
		t.Fatalf("read tasks/get denied: %+v", resp.Error)
	}
	if resp := c.call("tasks/cancel", map[string]any{"taskId": aliceJob}); resp.Error == nil {
		t.Fatal("read tasks/cancel succeeded")
	}
	if len(backend.cancelled) != 0 {
		t.Fatal("denied cancel reached backend")
	}
	// Off context on a read surface: everything denied.
	cfg = extServerConfig{
		surface: protocol.AccessRead, ctxAccess: protocol.AccessOff,
		principal: "alice", backend: backend,
	}
	c = newRawClient(t, cfg, true)
	for method, params := range map[string]map[string]any{
		"resources/list":           {},
		"resources/templates/list": {},
		"prompts/list":             {},
		"prompts/get":              {"name": "ocr_triage", "arguments": map[string]any{"artifact_id": aliceArtifact}},
		"resources/read":           {"uri": artifactURI(aliceArtifact)},
		"tasks/get":                {"taskId": aliceJob},
		"tasks/update":             {"taskId": aliceJob},
		"tasks/cancel":             {"taskId": aliceJob},
	} {
		if resp := c.call(method, params); resp.Error == nil {
			t.Fatalf("off access %s succeeded: %s", method, resp.Result)
		}
	}
}

func TestTasksLifecycleAndCapabilityNegotiation(t *testing.T) {
	backend := newFakeBackend()
	ocrArgs := map[string]any{"source": aliceArtifact}

	// Declared: async tool call materializes a task.
	c := newRawClient(t, fullCfg(backend), true)
	resp := c.call("tools/call", map[string]any{"name": "document_ocr", "arguments": ocrArgs})
	if resp.Error != nil {
		t.Fatalf("declared ocr call error: %+v", resp.Error)
	}
	var created struct {
		ResultType string `json:"resultType"`
		Task       struct {
			TaskID         string `json:"taskId"`
			Status         string `json:"status"`
			PollIntervalMs int64  `json:"pollIntervalMs"`
		} `json:"task"`
	}
	if err := json.Unmarshal(resp.Result, &created); err != nil {
		t.Fatal(err)
	}
	if created.ResultType != "task" || created.Task.TaskID != aliceJob ||
		created.Task.Status != "working" || created.Task.PollIntervalMs <= 0 {
		t.Fatalf("CreateTaskResult = %s", resp.Result)
	}
	// _ack never materializes a task.
	resp = c.call("tools/call", map[string]any{
		"name": "document_ocr", "arguments": map[string]any{"source": aliceArtifact, "_ack": true},
	})
	if strings.Contains(string(resp.Result), `"resultType":"task"`) {
		t.Fatalf("_ack call materialized a task: %s", resp.Result)
	}
	// Poll working, completed, failed, cancelled shapes.
	get := func(id string) map[string]any {
		return c.resultMap("tasks/get", map[string]any{"taskId": id})
	}
	working := get(aliceJob)
	if working["resultType"] != "complete" || working["status"] != "working" {
		t.Fatalf("tasks/get working = %v", working)
	}
	done := get(aliceDoneJob)
	result, _ := done["result"].(map[string]any)
	if done["status"] != "completed" || result == nil || result["isError"] != false {
		t.Fatalf("tasks/get completed = %v", done)
	}
	failed := get(aliceFailJob)
	result, _ = failed["result"].(map[string]any)
	if failed["status"] != "completed" || result == nil || result["isError"] != true {
		t.Fatalf("tasks/get failed must be completed+isError: %v", failed)
	}
	// Unknown and cross-principal: generic -32602, no oracle.
	for _, id := range []string{bobJob, "job_unknown00", "not-a-job"} {
		resp := c.call("tasks/get", map[string]any{"taskId": id})
		if resp.Error == nil || resp.Error.Code != -32602 ||
			resp.Error.Message != "task not found" {
			t.Fatalf("tasks/get %s = %+v", id, resp.Error)
		}
	}
	// Update acks and ignores unknown inputResponses.
	ack := c.resultMap("tasks/update", map[string]any{
		"taskId": aliceJob,
		"inputResponses": map[string]any{
			"never-issued": map[string]any{"action": "accept"},
		},
	})
	if ack["resultType"] != "complete" {
		t.Fatalf("tasks/update ack = %v", ack)
	}
	// Cancel delegates to the backend.
	ack = c.resultMap("tasks/cancel", map[string]any{"taskId": aliceJob})
	if ack["resultType"] != "complete" || len(backend.cancelled) != 1 {
		t.Fatalf("tasks/cancel ack=%v cancelled=%v", ack, backend.cancelled)
	}

	// Undeclared: ordinary tool result, tasks/* is -32021.
	c = newRawClient(t, fullCfg(backend), false)
	resp = c.call("tools/call", map[string]any{"name": "document_ocr", "arguments": ocrArgs})
	if resp.Error != nil || strings.Contains(string(resp.Result), `"resultType":"task"`) ||
		!strings.Contains(string(resp.Result), aliceJob) {
		t.Fatalf("undeclared ocr call = %s err=%+v", resp.Result, resp.Error)
	}
	for _, method := range []string{"tasks/get", "tasks/update", "tasks/cancel"} {
		resp := c.call(method, map[string]any{"taskId": aliceJob})
		if resp.Error == nil || resp.Error.Code != -32021 ||
			!strings.Contains(string(resp.Error.Data), tasksExtensionID) {
			t.Fatalf("undeclared %s = %+v data=%s", method, resp.Error, resp.Error.Data)
		}
	}
	// Per-request _meta declaration counts even when initialize
	// did not declare (stateless negotiation).
	resp = c.call("tasks/get", map[string]any{
		"taskId": aliceJob,
		"_meta": map[string]any{
			mcp.MetaKeyClientCapabilities: map[string]any{
				"extensions": map[string]any{tasksExtensionID: map[string]any{}},
			},
		},
	})
	if resp.Error != nil {
		t.Fatalf("per-request declared tasks/get denied: %+v", resp.Error)
	}
	// Per-request _meta without the extension overrides an
	// initialize declaration (no carry-over).
	c = newRawClient(t, fullCfg(backend), true)
	resp = c.call("tasks/get", map[string]any{
		"taskId": aliceJob,
		"_meta": map[string]any{
			mcp.MetaKeyClientCapabilities: map[string]any{"extensions": map[string]any{}},
		},
	})
	if resp.Error == nil || resp.Error.Code != -32021 {
		t.Fatalf("per-request undeclared tasks/get = %+v", resp.Error)
	}
}

func TestExtensionAuditSanitized(t *testing.T) {
	var mu sync.Mutex
	var events []map[string]any
	cfg := fullCfg(newFakeBackend())
	cfg.audit = func(event string, fields map[string]any) {
		mu.Lock()
		defer mu.Unlock()
		if event != extensionAuditEvent {
			t.Errorf("audit event %q", event)
		}
		events = append(events, fields)
	}
	c := newRawClient(t, cfg, true)
	c.resultMap("resources/list", map[string]any{})
	c.resultMap("resources/read", map[string]any{"uri": artifactURI(aliceArtifact)})
	c.resultMap("tasks/get", map[string]any{"taskId": aliceJob})
	c.call("resources/read", map[string]any{"uri": artifactURI(bobArtifact)})
	if len(events) < 4 {
		t.Fatalf("audit events = %v", events)
	}
	encoded, _ := json.Marshal(events)
	for _, leak := range []string{
		aliceArtifact, bobArtifact, aliceJob, "artifact://", "manifest://",
		"hello document", "/home/",
	} {
		if strings.Contains(string(encoded), leak) {
			t.Fatalf("audit leaks %q: %s", leak, encoded)
		}
	}
	for _, event := range events {
		if event["method"] == nil || event["principal"] != "alice" {
			t.Fatalf("audit event shape %v", event)
		}
	}
}

// B1 regression: the escaped-length table must match
// encoding/json exactly, or the MaxMessageBytes bound is fiction.
func TestJSONStringWireLenMatchesMarshal(t *testing.T) {
	allASCII := make([]byte, 128)
	for i := range allASCII {
		allASCII[i] = byte(i)
	}
	cases := []string{
		"", "hello document", string(allASCII),
		`<>&"\/`, "\b\f\n\r\t\x00\x1f\x7f",
		"é你😀", "\u2028\u2029", "\ufffd",
		string([]byte{0xff, 0xfe, 'a', 0x80}),
		strings.Repeat("<", 1000),
		strings.Repeat(`"`, 1000),
	}
	for _, s := range cases {
		encoded, err := json.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		if got := jsonStringWireLen([]byte(s), 1<<30); got != len(encoded) {
			t.Fatalf("jsonStringWireLen(%q) = %d, json.Marshal = %d (%s)",
				s, got, len(encoded), encoded)
		}
	}
	// Early stop: a cap-sized run of '<' reports over-limit
	// without materializing the ~15 MB escaped form.
	if got := jsonStringWireLen(
		[]byte(strings.Repeat("<", maxResourceBytes)), maxResourceWireBytes,
	); got <= maxResourceWireBytes {
		t.Fatalf("cap-sized '<' wire len = %d, want > %d", got, maxResourceWireBytes)
	}
}

// B1 regression: cap-sized text whose JSON escaping would break
// MaxMessageBytes ('<' escapes 6x, '"' 2x) must cross as an exact
// base64 blob inside the bound, never as oversized text and never
// truncated. The manifest path (1 MiB raw cap) has the same hole
// and the same fallback. Text whose escaped form fits stays text.
func TestResourceTextEscapingFallsBackToBlob(t *testing.T) {
	backend := newFakeBackend()
	angleID := "sha256:" + strings.Repeat("d", 64)
	quoteID := "sha256:" + strings.Repeat("e", 64)
	fitsID := "sha256:" + strings.Repeat("f", 64)
	angle := []byte(strings.Repeat("<", maxResourceBytes))
	quote := []byte(strings.Repeat(`"`, maxResourceBytes))
	backend.artifacts["alice"][angleID] = &ArtifactContent{Data: angle, MIMEType: "text/plain"}
	backend.artifacts["alice"][quoteID] = &ArtifactContent{Data: quote, MIMEType: "text/html"}
	backend.artifacts["alice"][fitsID] = &ArtifactContent{
		Data: []byte(strings.Repeat("<", 600_000)), MIMEType: "text/plain",
	}
	manifest := []byte(`{"x":"` + strings.Repeat("<", maxManifestBytes-8) + `"}`)
	if len(manifest) != maxManifestBytes || !json.Valid(manifest) {
		t.Fatalf("manifest fixture = %d bytes, valid=%v", len(manifest), json.Valid(manifest))
	}
	backend.manifests["alice"][aliceJob] = manifest

	c := newRawClient(t, fullCfg(backend), false)
	read := func(uri string) map[string]any {
		t.Helper()
		result := c.resultMap("resources/read", map[string]any{"uri": uri})
		if c.lastBodyLen > protocol.MaxMessageBytes {
			t.Fatalf("read %s wire body = %d bytes, exceeds MaxMessageBytes %d",
				uri, c.lastBodyLen, protocol.MaxMessageBytes)
		}
		return result["contents"].([]any)[0].(map[string]any)
	}
	for id, want := range map[string][]byte{angleID: angle, quoteID: quote} {
		contents := read(artifactURI(id))
		if _, isText := contents["text"]; isText {
			t.Fatalf("cap-sized escaped text crossed as text, want blob fallback")
		}
		decoded, err := base64.StdEncoding.DecodeString(contents["blob"].(string))
		if err != nil || !bytes.Equal(decoded, want) {
			t.Fatalf("blob fallback mismatch: err=%v equal=%v", err, bytes.Equal(decoded, want))
		}
	}
	// Escaped form fits (600k '<' -> 3.6 MB < wire budget): text.
	contents := read(artifactURI(fitsID))
	if text, _ := contents["text"].(string); len(text) != 600_000 {
		t.Fatalf("fitting escaped text = %d chars, want text of 600000", len(text))
	}
	// Cap-sized manifest full of '<': blob fallback, exact bytes.
	contents = read(manifestURI(aliceJob))
	if _, isText := contents["text"]; isText {
		t.Fatal("cap-sized manifest crossed as text, want blob fallback")
	}
	decoded, err := base64.StdEncoding.DecodeString(contents["blob"].(string))
	if err != nil || !bytes.Equal(decoded, manifest) {
		t.Fatalf("manifest blob mismatch: err=%v equal=%v", err, bytes.Equal(decoded, manifest))
	}
	if contents["mimeType"] != "application/json" {
		t.Fatalf("manifest blob mimeType = %v", contents["mimeType"])
	}
}

// A1: with every document read tool in disabled_tools (backend
// reports ResourcesPromptsDisabled, job_status included),
// resources/prompts are neither advertised nor served, while the
// tasks adapter keeps its own gates: tasks/get is disabled via
// job_status, tasks/cancel still works via job_cancel.
func TestResourcesPromptsDisabledWhenAllReadToolsDisabled(t *testing.T) {
	backend := newFakeBackend()
	backend.disableRP = true
	backend.disabled["job_status"] = true
	c := newRawClient(t, fullCfg(backend), true)
	caps, _ := c.initResult["capabilities"].(map[string]any)
	if caps["resources"] != nil || caps["prompts"] != nil {
		t.Fatalf("resources/prompts advertised while disabled: %v", caps)
	}
	extensions, _ := caps["extensions"].(map[string]any)
	if _, ok := extensions[tasksExtensionID]; !ok {
		t.Fatalf("tasks capability lost while only read tools disabled: %v", caps)
	}
	for method, params := range map[string]map[string]any{
		"resources/list":           {},
		"resources/templates/list": {},
		"prompts/list":             {},
		"resources/read":           {"uri": artifactURI(aliceArtifact)},
		"prompts/get":              {"name": "ocr_triage", "arguments": map[string]any{"artifact_id": aliceArtifact}},
		"tasks/get":                {"taskId": aliceJob},
	} {
		resp := c.call(method, params)
		if resp.Error == nil || !strings.Contains(resp.Error.Message, "disabled") {
			t.Fatalf("%s while read tools disabled = %+v, want disabled error", method, resp.Error)
		}
	}
	// Unknown prompt stays generic even while prompts are disabled.
	resp := c.call("prompts/get", map[string]any{"name": "/etc/passwd"})
	if resp.Error == nil || resp.Error.Message != "unknown prompt requested" {
		t.Fatalf("unknown prompt while disabled = %+v", resp.Error)
	}
	// tasks/cancel is gated by job_cancel alone and still works.
	ack := c.resultMap("tasks/cancel", map[string]any{"taskId": aliceJob})
	if ack["resultType"] != "complete" || len(backend.cancelled) != 1 {
		t.Fatalf("tasks/cancel while read tools disabled: ack=%v cancelled=%v", ack, backend.cancelled)
	}
}

// A2: prompts/get unknown names get one generic error with no
// echo of the presented name, and the access gate runs before
// name resolution so a downgraded context learns nothing.
func TestPromptsGetUnknownNameGenericAndGated(t *testing.T) {
	c := newRawClient(t, fullCfg(newFakeBackend()), false)
	for _, name := range []string{
		"/etc/passwd", "nope", "summarize_with_citations ",
		strings.Repeat("x", 500),
	} {
		resp := c.call("prompts/get", map[string]any{"name": name})
		if resp.Error == nil || resp.Error.Message != "unknown prompt requested" {
			t.Fatalf("prompts/get %q = %+v, want generic unknown prompt", name, resp.Error)
		}
		if strings.Contains(resp.Error.Message, name) {
			t.Fatalf("prompts/get error echoes presented name %q", name)
		}
	}
	// Off context on a read surface: gate error for known and
	// unknown names alike, still no echo.
	cfg := extServerConfig{
		surface: protocol.AccessRead, ctxAccess: protocol.AccessOff,
		principal: "alice", backend: newFakeBackend(),
	}
	c = newRawClient(t, cfg, false)
	for _, name := range []string{"ocr_triage", "/etc/passwd"} {
		resp := c.call("prompts/get", map[string]any{
			"name": name, "arguments": map[string]any{"artifact_id": aliceArtifact},
		})
		if resp.Error == nil || !strings.Contains(resp.Error.Message, "document access") {
			t.Fatalf("off-access prompts/get %q = %+v, want access gate error", name, resp.Error)
		}
		if strings.Contains(resp.Error.Message, name) && name == "/etc/passwd" {
			t.Fatalf("off-access prompts/get echoes presented name %q", name)
		}
	}
	// Pack off: known and unknown names are the same generic
	// error, no SDK echo.
	c = newRawClient(t, extServerConfig{
		surface: protocol.AccessFull, ctxAccess: protocol.AccessFull, principal: "alice",
	}, false)
	for _, name := range []string{"ocr_triage", "/etc/passwd"} {
		resp := c.call("prompts/get", map[string]any{"name": name})
		if resp.Error == nil || resp.Error.Message != "unknown prompt requested" {
			t.Fatalf("pack-off prompts/get %q = %+v, want generic unknown prompt", name, resp.Error)
		}
	}
}
