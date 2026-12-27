package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/deepyeet/remote-mcp/internal/host"
	"github.com/deepyeet/remote-mcp/internal/pack"
	"github.com/deepyeet/remote-mcp/internal/protocol"
	"github.com/google/jsonschema-go/jsonschema"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Text-only clients must receive the same complete result as clients using
// structuredContent. A summary or an empty content list would lose the command
// output and session ID for clients that ignore the newer structured field.
func TestToolResultPreservesStructuredAndTextOnlyClients(t *testing.T) {
	data := json.RawMessage(`{"session_id":"test-session","output":"你好\nsecond line","running":false,"exit_code":7,"large_integer":9007199254740993}`)
	for _, toolError := range []string{"", "partial execution failed"} {
		t.Run(toolError, func(t *testing.T) {
			wire, err := json.Marshal(Convert(protocol.Result{Data: data, Error: toolError}))
			if err != nil {
				t.Fatal(err)
			}
			var legacy struct {
				Content []struct {
					Type string `json:"type"`
					Text string `json:"text"`
				} `json:"content"`
				IsError bool `json:"isError"`
			}
			if err := json.Unmarshal(wire, &legacy); err != nil {
				t.Fatal(err)
			}
			wantBlocks := 1
			if toolError != "" {
				wantBlocks++
			}
			if len(legacy.Content) != wantBlocks || legacy.IsError != (toolError != "") {
				t.Fatalf("text-only result lost error or content: %s", wire)
			}
			text := legacy.Content[len(legacy.Content)-1]
			if text.Type != "text" || text.Text != string(data) {
				t.Fatalf("text-only client lost complete JSON data: %s", wire)
			}
			var structured struct {
				Data json.RawMessage `json:"structuredContent"`
			}
			if err := json.Unmarshal(wire, &structured); err != nil {
				t.Fatal(err)
			}
			if string(structured.Data) != string(data) {
				t.Fatalf("structured client lost JSON data or integer precision: %s", wire)
			}
			if toolError != "" && legacy.Content[0].Text != toolError {
				t.Fatalf("tool error text was replaced by JSON data: %s", wire)
			}
		})
	}
}

func TestConvertAckSlimsPayload(t *testing.T) {
	data := json.RawMessage(`{"session_id":"abc","running":true,"output":"` +
		"xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx" +
		`","nested":{"a":1},"list":[1,2,3]}`)
	wire, err := json.Marshal(ConvertAck(protocol.Result{Data: data}))
	if err != nil {
		t.Fatal(err)
	}
	if len(wire) >= len(data) {
		t.Fatalf("ack not smaller than payload: %d vs %d", len(wire), len(data))
	}
	var ack struct {
		Structured struct {
			OK     bool           `json:"ok"`
			Bytes  int            `json:"bytes"`
			Fields map[string]any `json:"fields"`
			Nested []string       `json:"nestedKeys"`
		} `json:"structuredContent"`
	}
	if err := json.Unmarshal(wire, &ack); err != nil {
		t.Fatal(err)
	}
	if !ack.Structured.OK || ack.Structured.Bytes != len(data) {
		t.Fatalf("bad ack header: %s", wire)
	}
	if ack.Structured.Fields["session_id"] != "abc" {
		t.Fatalf("scalar field lost: %s", wire)
	}
	if len(ack.Structured.Nested) != 3 {
		t.Fatalf("nested keys wrong: %s", wire)
	}
}

func ackPayload(t *testing.T, result protocol.Result) map[string]any {
	t.Helper()
	out := ConvertAck(result)
	var payload map[string]any
	raw, err := json.Marshal(out.StructuredContent)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		t.Fatal(err)
	}
	if out.IsError != (payload["ok"] == false) {
		t.Fatalf("ack IsError=%v payload=%s", out.IsError, raw)
	}
	return payload
}

func TestConvertStructuredErrorGolden(t *testing.T) {
	retry := 5000
	result := protocol.Result{StructError: &protocol.StructuredError{
		ErrorCode: "queue_full", Error: "Heavy worker queue is at capacity",
		Hint: "Retry after backoff", NextAction: "retry_later", RetryAfterMs: &retry,
	}}
	out := Convert(result)
	if !out.IsError {
		t.Fatal("structured error not IsError")
	}
	structured, _ := json.Marshal(out.StructuredContent)
	var payload map[string]any
	if err := json.Unmarshal(structured, &payload); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{
		"ok": false, "error_code": "queue_full",
		"error": "Heavy worker queue is at capacity",
		"hint":  "Retry after backoff", "next_action": "retry_later",
		"retry_after_ms": float64(5000),
	}
	if !reflect.DeepEqual(payload, want) {
		t.Fatalf("payload %v want %v", payload, want)
	}
	if len(out.Content) != 1 {
		t.Fatalf("content blocks %d", len(out.Content))
	}
	text, ok := out.Content[0].(*mcp.TextContent)
	if !ok || text.Text != string(structured) {
		t.Fatalf("text content is not the exact structured payload: %+v", out.Content[0])
	}
	// _ack on a structured error must never report ok:true.
	ack := ackPayload(t, result)
	if ack["ok"] != false || ack["error_code"] != "queue_full" ||
		ack["retry_after_ms"] != float64(5000) || ack["bytes"] != float64(0) {
		t.Fatalf("ack %v", ack)
	}
}

func TestConvertAckNeedsInputPrompt(t *testing.T) {
	result := protocol.Result{StructError: &protocol.StructuredError{
		ErrorCode: "needs_input", Error: "Preview artifact ID required",
		NextAction: "preview_redact_first", NeedsInput: []string{"preview_artifact_id"},
	}}
	ack := ackPayload(t, result)
	if ack["ok"] != false || ack["prompt"] == nil || ack["prompt"] == "" {
		t.Fatalf("needs_input ack lacks prompt: %v", ack)
	}
	needs, _ := ack["needs_input"].([]any)
	if len(needs) != 1 || needs[0] != "preview_artifact_id" {
		t.Fatalf("needs_input %v", ack["needs_input"])
	}
	// An invalid structured error is sanitized, never emitted as-is.
	bad := ackPayload(t, protocol.Result{StructError: &protocol.StructuredError{
		ErrorCode: "not_a_code", Error: "boom", NeedsInput: []string{"x"},
	}})
	if bad["ok"] != false || bad["error_code"] != "validation_failed" {
		t.Fatalf("invalid structured error not sanitized: %v", bad)
	}
	if _, present := bad["needs_input"]; present {
		t.Fatalf("needs_input leaked on validation_failed: %v", bad)
	}
	if _, present := bad["prompt"]; present {
		t.Fatalf("prompt leaked on validation_failed: %v", bad)
	}
}

func TestConvertMultiImageResourceLinks(t *testing.T) {
	size := int64(204800)
	result := protocol.Result{
		Data: json.RawMessage(`{"rendered_count":2}`),
		Images: []protocol.Image{
			{MIMEType: "image/png", Data: []byte{1, 2, 3}},
			{MIMEType: "image/jpeg", Data: []byte{4, 5}},
		},
		ResourceLinks: []protocol.ResourceLink{{
			URI:  "artifact://sha256/" + strings.Repeat("a", 64),
			Name: "page-1.png", MIMEType: "image/png", SizeBytes: &size,
		}},
	}
	out := Convert(result)
	if out.IsError || len(out.Content) != 4 {
		t.Fatalf("content %+v", out)
	}
	if _, ok := out.Content[0].(*mcp.TextContent); !ok {
		t.Fatalf("first block %T", out.Content[0])
	}
	for i, mime := range []string{"image/png", "image/jpeg"} {
		image, ok := out.Content[1+i].(*mcp.ImageContent)
		if !ok || image.MIMEType != mime {
			t.Fatalf("image block %d: %+v", i, out.Content[1+i])
		}
	}
	link, ok := out.Content[3].(*mcp.ResourceLink)
	if !ok || link.Name != "page-1.png" || link.Size == nil || *link.Size != size {
		t.Fatalf("resource link %+v", out.Content[3])
	}
	ack := ackPayload(t, result)
	if ack["image_count"] != float64(2) || ack["resource_link_count"] != float64(1) {
		t.Fatalf("ack counts %v", ack)
	}
}

func TestConvertAckUTF8TruncationMeta(t *testing.T) {
	long := strings.Repeat("日", 310)
	data, _ := json.Marshal(map[string]any{"summary": long, "state": "completed"})
	ack := ackPayload(t, protocol.Result{Data: data})
	fields, _ := ack["fields"].(map[string]any)
	summary, _ := fields["summary"].(string)
	if n := utf8.RuneCountInString(summary); n != 201 || !strings.HasSuffix(summary, "…") {
		t.Fatalf("truncated summary %d runes", n)
	}
	if !utf8.ValidString(summary) {
		t.Fatal("truncation split a UTF-8 sequence")
	}
	truncation, _ := ack["truncation"].(map[string]any)
	if truncation["reason"] != "field_limit" || truncation["unit"] != "codepoints" ||
		truncation["original_size"] != float64(310) || truncation["returned_size"] != float64(201) {
		t.Fatalf("truncation meta %v", truncation)
	}
	truncatedFields, _ := truncation["truncated_fields"].([]any)
	if len(truncatedFields) != 1 || truncatedFields[0] != "summary" {
		t.Fatalf("truncated_fields %v", truncation["truncated_fields"])
	}
	// Deterministic nested key paths, sorted.
	data = json.RawMessage(`{"variant_artifact_ids":{"archival_color":"x","print":"y"},"review_items":[]}`)
	ack = ackPayload(t, protocol.Result{Data: data})
	nested, _ := ack["nestedKeys"].([]any)
	want := []any{"review_items", "variant_artifact_ids",
		"variant_artifact_ids.archival_color", "variant_artifact_ids.print"}
	if !reflect.DeepEqual(nested, want) {
		t.Fatalf("nestedKeys %v want %v", nested, want)
	}
}

// connectClient wires an in-memory MCP client to a server built from
// the given tools, with the given document access in the server-side
// context (mirroring Auth + getServer in main).
func connectClient(t *testing.T, tools []protocol.Tool,
	access protocol.DocumentAccess,
	call func(ctx context.Context, principal, tool string, args json.RawMessage) (protocol.Result, error),
) *mcp.ClientSession {
	t.Helper()
	server := New(Options{Tools: tools, Call: call})
	serverTransport, clientTransport := mcp.NewInMemoryTransports()
	ctx := WithPrincipal(context.Background(), "node:test")
	ctx = WithCaller(ctx, &protocol.Caller{NodeName: "test"})
	ctx = WithDocumentAccess(ctx, access)
	serverSession, err := server.Connect(ctx, serverTransport, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { serverSession.Close() })
	client := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "0"}, nil)
	clientSession, err := client.Connect(context.Background(), clientTransport, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { clientSession.Close() })
	return clientSession
}

func stubCall(ctx context.Context, principal, tool string, args json.RawMessage) (protocol.Result, error) {
	if pack.IsDocumentTool(tool) {
		return pack.Call(ctx, principal, DocumentAccess(ctx), tool, args)
	}
	return protocol.JSONResult(map[string]any{"ok": true}), nil
}

// Deterministic tools/list snapshot per access level: 42 host tools in
// current order, then document tools in tier order.
func TestToolsListSnapshotPerAccess(t *testing.T) {
	hostNames := []string{}
	for _, tool := range host.Tools() {
		hostNames = append(hostNames, tool.Name)
	}
	for _, tc := range []struct {
		access protocol.DocumentAccess
		want   []string
	}{
		{protocol.AccessOff, hostNames},
		{protocol.AccessRead, append(append([]string{}, hostNames...), pack.NamesFor(protocol.AccessRead, nil)...)},
		{protocol.AccessFull, append(append([]string{}, hostNames...), pack.Names()...)},
	} {
		tools := append(host.Tools(), pack.ToolsFor(tc.access, nil)...)
		session := connectClient(t, tools, tc.access, stubCall)
		list, err := session.ListTools(context.Background(), nil)
		if err != nil {
			t.Fatal(err)
		}
		got := make([]string, 0, len(list.Tools))
		byName := map[string]*mcp.Tool{}
		for _, tool := range list.Tools {
			got = append(got, tool.Name)
			byName[tool.Name] = tool
		}
		if !reflect.DeepEqual(got, tc.want) {
			t.Fatalf("access %s tools/list:\n got %v\nwant %v", tc.access, got, tc.want)
		}
		// Legacy tools keep OutputSchema nil; document tools
		// advertise the bundled 2020-12 output schema.
		if byName["device_info"].OutputSchema != nil {
			t.Fatal("legacy device_info gained OutputSchema")
		}
		if tc.access != protocol.AccessOff {
			schema, _ := byName["document_capabilities"].OutputSchema.(map[string]any)
			if schema["$schema"] != "https://json-schema.org/draft/2020-12/schema" {
				t.Fatalf("document_capabilities output schema %v", schema["$schema"])
			}
			ann := byName["document_capabilities"].Annotations
			if ann == nil || !ann.ReadOnlyHint || ann.DestructiveHint == nil ||
				*ann.DestructiveHint || !ann.IdempotentHint ||
				ann.OpenWorldHint == nil || *ann.OpenWorldHint {
				t.Fatalf("document_capabilities annotations %+v", ann)
			}
		}
		if tc.access == protocol.AccessFull {
			ann := byName["artifact_manage"].Annotations
			if ann == nil || ann.DestructiveHint == nil || !*ann.DestructiveHint {
				t.Fatalf("artifact_manage must be destructive: %+v", ann)
			}
			ann = byName["scan_process"].Annotations
			if ann == nil || ann.IdempotentHint {
				t.Fatalf("async mutating tool must not claim idempotent: %+v", ann)
			}
		}
	}
}

func TestDocumentToolCallStubAndAccess(t *testing.T) {
	tools := append(host.Tools(), pack.ToolsFor(protocol.AccessFull, nil)...)
	session := connectClient(t, tools, protocol.AccessFull, stubCall)
	result, err := session.CallTool(context.Background(), &mcp.CallToolParams{
		Name: "document_capabilities", Arguments: map[string]any{},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !result.IsError {
		t.Fatalf("stub call not error: %+v", result)
	}
	raw, _ := json.Marshal(result.StructuredContent)
	if !strings.Contains(string(raw), `"error_code":"worker_unavailable"`) {
		t.Fatalf("stub structured content %s", raw)
	}
	// _ack form: ok:false with the error_code projected.
	result, err = session.CallTool(context.Background(), &mcp.CallToolParams{
		Name: "document_capabilities", Arguments: map[string]any{"_ack": true},
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ = json.Marshal(result.StructuredContent)
	if !result.IsError || !strings.Contains(string(raw), `"ok":false`) ||
		!strings.Contains(string(raw), `"error_code":"worker_unavailable"`) {
		t.Fatalf("ack stub %s isError=%v", raw, result.IsError)
	}
	// Invalid input is a structured validation_failed, and the
	// offending value is not echoed back.
	result, err = session.CallTool(context.Background(), &mcp.CallToolParams{
		Name: "document_inspect", Arguments: map[string]any{"source": 12345},
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ = json.Marshal(result.StructuredContent)
	if !result.IsError || !strings.Contains(string(raw), `"error_code":"validation_failed"`) {
		t.Fatalf("invalid input %s", raw)
	}
	if strings.Contains(string(raw), "12345") {
		t.Fatalf("validation error leaked instance value: %s", raw)
	}
	// Read-access session: full tools are neither listed nor callable.
	readTools := append(host.Tools(), pack.ToolsFor(protocol.AccessRead, nil)...)
	readSession := connectClient(t, readTools, protocol.AccessRead, stubCall)
	if _, err := readSession.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      "scan_process",
		Arguments: map[string]any{"sources": []string{"sha256:" + strings.Repeat("1", 64)}, "profile": "receipt"},
	}); err == nil {
		t.Fatal("read session called full tool scan_process")
	}
	// Defense in depth: even if a full tool is registered on the
	// server, a read-access context is refused at Call time.
	mixedSession := connectClient(t, tools, protocol.AccessRead, stubCall)
	result, err = mixedSession.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      "scan_process",
		Arguments: map[string]any{"sources": []string{"sha256:" + strings.Repeat("1", 64)}, "profile": "receipt"},
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ = json.Marshal(result.StructuredContent)
	if !result.IsError || !strings.Contains(string(raw), "document access full is required") {
		t.Fatalf("call-time access check %s", raw)
	}
}

func TestDocumentOutputSchemaValidation(t *testing.T) {
	tools := pack.ToolsFor(protocol.AccessRead, nil)
	valid := json.RawMessage(`{"worker_ok":true,"deployment_profile":"vm-doc","arch":"amd64","document_access":"read","heavy_slots":1,"light_slots":2,"engines":[],"models":[],"limits":{"max_input_bytes":268435456,"max_job_output_bytes":536870912,"sync_timeout_ms":25000,"max_wait_ms":20000,"max_render_images":4,"max_render_total_bytes":2516582},"warnings":[]}`)
	call := func(ctx context.Context, principal, tool string, args json.RawMessage) (protocol.Result, error) {
		if strings.Contains(string(args), "include_models") {
			return protocol.Result{Data: json.RawMessage(`{"worker_ok":"yes"}`)}, nil
		}
		return protocol.Result{Data: valid}, nil
	}
	session := connectClient(t, tools, protocol.AccessRead, call)
	result, err := session.CallTool(context.Background(), &mcp.CallToolParams{
		Name: "document_capabilities", Arguments: map[string]any{},
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.IsError {
		t.Fatalf("valid output rejected: %+v", result.Content)
	}
	// Off-contract success output is withheld as validation_failed.
	result, err = session.CallTool(context.Background(), &mcp.CallToolParams{
		Name: "document_capabilities", Arguments: map[string]any{"include_models": true},
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(result.StructuredContent)
	if !result.IsError || !strings.Contains(string(raw), `"error_code":"validation_failed"`) ||
		strings.Contains(string(raw), "worker_ok") {
		t.Fatalf("invalid output not withheld: %s", raw)
	}
}

// convertAckSchema resolves the frozen ConvertAckPayload contract so
// ack projections are validated against the schema itself, not just
// hand-asserted caps.
func convertAckSchema(t *testing.T) *jsonschema.Resolved {
	t.Helper()
	byID := map[string]*jsonschema.Schema{}
	paths, err := filepath.Glob(filepath.Join("..", "..", "schemas", "v1", "*.schema.json"))
	if err != nil || len(paths) == 0 {
		t.Fatalf("glob schemas: %v (%d paths)", err, len(paths))
	}
	toolPaths, err := filepath.Glob(filepath.Join("..", "..", "schemas", "v1", "tools", "*.schema.json"))
	if err != nil {
		t.Fatalf("glob tool schemas: %v", err)
	}
	paths = append(paths, toolPaths...)
	for _, path := range paths {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var sc jsonschema.Schema
		if err := json.Unmarshal(raw, &sc); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		if sc.ID != "" {
			byID[sc.ID] = &sc
		}
	}
	loader := func(u *url.URL) (*jsonschema.Schema, error) {
		clean := *u
		clean.Fragment = ""
		sc, ok := byID[clean.String()]
		if !ok {
			return nil, errors.New("unknown schema URI: " + clean.String())
		}
		copied := *sc
		return &copied, nil
	}
	wrapper := &jsonschema.Schema{
		Schema: "https://json-schema.org/draft/2020-12/schema",
		Ref:    "https://remote-mcp.local/schemas/v1/error.schema.json#/$defs/ConvertAckPayload",
	}
	resolved, err := wrapper.Resolve(&jsonschema.ResolveOptions{
		Loader: loader, ValidateDefaults: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	return resolved
}

func validateAckAgainstSchema(t *testing.T, schema *jsonschema.Resolved, payload map[string]any) {
	t.Helper()
	if err := schema.Validate(payload); err != nil {
		raw, _ := json.Marshal(payload)
		t.Fatalf("ack payload violates ConvertAckPayload schema: %v\n%s", err, raw)
	}
}

func validLink(name string) protocol.ResourceLink {
	return protocol.ResourceLink{
		URI:  "artifact://sha256/" + strings.Repeat("a", 64),
		Name: name, MIMEType: "image/png",
	}
}

// ConvertAck caps image/resource counts and nested paths to the
// schema, reports every drop as truncation, and the resulting
// payload validates against ConvertAckPayload.
func TestConvertAckCapsAndSchema(t *testing.T) {
	schema := convertAckSchema(t)
	images := make([]protocol.Image, 7)
	for i := range images {
		images[i] = protocol.Image{MIMEType: "image/png", Data: []byte{1}}
	}
	links := make([]protocol.ResourceLink, 300)
	for i := range links {
		links[i] = validLink(fmt.Sprintf("page-%d.png", i))
	}
	// Nested object whose sub-paths exceed the 128-byte path cap,
	// plus enough scalar fields to exceed the 64-field cap and one
	// overlong string field (item drops win over field truncation).
	data := map[string]any{}
	longKey := strings.Repeat("k", 100)
	nestedObj := map[string]any{}
	for i := 0; i < 5; i++ {
		nestedObj[strings.Repeat("s", 40)+fmt.Sprint(i)] = i
	}
	data[longKey] = nestedObj
	for i := 0; i < 70; i++ {
		data[fmt.Sprintf("field_%02d", i)] = i
	}
	data["summary"] = strings.Repeat("x", 500)
	raw, _ := json.Marshal(data)
	ack := ackPayload(t, protocol.Result{Data: raw, Images: images, ResourceLinks: links})
	validateAckAgainstSchema(t, schema, ack)
	if ack["image_count"] != float64(4) {
		t.Fatalf("image_count %v, want capped 4", ack["image_count"])
	}
	if ack["resource_link_count"] != float64(256) {
		t.Fatalf("resource_link_count %v, want capped 256", ack["resource_link_count"])
	}
	fields, _ := ack["fields"].(map[string]any)
	if len(fields) > 64 {
		t.Fatalf("fields %d over cap", len(fields))
	}
	if _, present := fields["summary"]; present {
		t.Fatal("truncated field kept alongside item drops")
	}
	nested, _ := ack["nestedKeys"].([]any)
	if len(nested) > 64 {
		t.Fatalf("nestedKeys %d over cap", len(nested))
	}
	for _, path := range nested {
		if s, _ := path.(string); len(s) > 128 {
			t.Fatalf("nested path %d bytes over cap: %q", len(s), s)
		}
	}
	truncation, _ := ack["truncation"].(map[string]any)
	if truncation["reason"] != "item_limit" || truncation["unit"] != "items" {
		t.Fatalf("truncation meta %v", truncation)
	}
	original, _ := truncation["original_size"].(float64)
	returned, _ := truncation["returned_size"].(float64)
	if original <= returned {
		t.Fatalf("truncation sizes original=%v returned=%v", original, returned)
	}
	// A plain success ack and a needs_input ack also validate.
	validateAckAgainstSchema(t, schema,
		ackPayload(t, protocol.Result{Data: json.RawMessage(`{"ok":true,"count":3}`)}))
	validateAckAgainstSchema(t, schema, ackPayload(t, protocol.Result{
		StructError: &protocol.StructuredError{
			ErrorCode: "needs_input", Error: "missing",
			NeedsInput: []string{"preview_artifact_id"},
		},
	}))
	// Invalid media is dropped from the counts, not counted.
	ack = ackPayload(t, protocol.Result{
		Data: json.RawMessage(`{"ok":true}`),
		Images: []protocol.Image{
			{MIMEType: "text/html", Data: []byte{1}},
			{MIMEType: "image/png", Data: nil},
			{MIMEType: "image/png", Data: []byte{1}},
		},
		ResourceLinks: []protocol.ResourceLink{
			{URI: "/home/agent/secret.pdf", Name: "secret.pdf"},
			validLink("page-1.png"),
		},
	})
	validateAckAgainstSchema(t, schema, ack)
	if ack["image_count"] != float64(1) || ack["resource_link_count"] != float64(1) {
		t.Fatalf("invalid media counted: %v", ack)
	}
	if truncation, _ := ack["truncation"].(map[string]any); truncation["reason"] != "item_limit" {
		t.Fatalf("invalid media drop not reported: %v", ack)
	}
	// Non-object success Data acks as validation_failed, never ok.
	ack = ackPayload(t, protocol.Result{Data: json.RawMessage(`[1,2,3]`)})
	validateAckAgainstSchema(t, schema, ack)
	if ack["ok"] != false || ack["error_code"] != "validation_failed" {
		t.Fatalf("non-object data ack %v", ack)
	}
}

// Convert validates Data shape and media shapes/caps, failing closed
// with a structured validation_failed instead of emitting an
// off-contract envelope.
func TestConvertDataAndMediaValidation(t *testing.T) {
	negative := int64(-1)
	bad := []struct {
		name   string
		result protocol.Result
	}{
		{"array data", protocol.Result{Data: json.RawMessage(`[1,2]`)}},
		{"scalar data", protocol.Result{Data: json.RawMessage(`"hi"`)}},
		{"null data", protocol.Result{Data: json.RawMessage(`null`)}},
		{"invalid json data", protocol.Result{Data: json.RawMessage(`{`)}},
		{"trailing data", protocol.Result{Data: json.RawMessage(`{} {}`)}},
		{"too many images", protocol.Result{
			Data: json.RawMessage(`{}`),
			Images: []protocol.Image{
				{MIMEType: "image/png", Data: []byte{1}},
				{MIMEType: "image/png", Data: []byte{1}},
				{MIMEType: "image/png", Data: []byte{1}},
				{MIMEType: "image/png", Data: []byte{1}},
				{MIMEType: "image/png", Data: []byte{1}},
			},
		}},
		{"non-image mime", protocol.Result{
			Image: &protocol.Image{MIMEType: "text/html", Data: []byte{1}},
		}},
		{"empty image", protocol.Result{
			Image: &protocol.Image{MIMEType: "image/png"},
		}},
		{"host path link", protocol.Result{
			ResourceLinks: []protocol.ResourceLink{
				{URI: "/home/agent/secret.pdf", Name: "secret.pdf"},
			},
		}},
		{"link name path", protocol.Result{
			ResourceLinks: []protocol.ResourceLink{
				{URI: "artifact://sha256/" + strings.Repeat("a", 64), Name: "../secret.pdf"},
			},
		}},
		{"link negative size", protocol.Result{
			ResourceLinks: []protocol.ResourceLink{
				{URI: "artifact://sha256/" + strings.Repeat("a", 64),
					Name: "page.png", SizeBytes: &negative},
			},
		}},
		{"link bad mime", protocol.Result{
			ResourceLinks: []protocol.ResourceLink{
				{URI: "manifest://job_12345678", Name: "manifest", MIMEType: "x"},
			},
		}},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			out := Convert(tc.result)
			if !out.IsError || len(out.Content) != 1 {
				t.Fatalf("off-contract result emitted: %+v", out)
			}
			raw, _ := json.Marshal(out.StructuredContent)
			if !strings.Contains(string(raw), `"error_code":"validation_failed"`) {
				t.Fatalf("structured content %s", raw)
			}
			if strings.Contains(string(raw), "secret") {
				t.Fatalf("validation error leaked link detail: %s", raw)
			}
		})
	}
	// Too many resource links.
	links := make([]protocol.ResourceLink, 257)
	for i := range links {
		links[i] = validLink(fmt.Sprintf("page-%d.png", i))
	}
	if out := Convert(protocol.Result{ResourceLinks: links}); !out.IsError {
		t.Fatal("257 resource links emitted")
	}
	// Legacy error with invalid Data: error preserved, Data dropped.
	out := Convert(protocol.Result{Error: "partial failure", Data: json.RawMessage(`[1]`)})
	if !out.IsError || len(out.Content) != 1 {
		t.Fatalf("legacy error result %+v", out)
	}
	if text, ok := out.Content[0].(*mcp.TextContent); !ok || text.Text != "partial failure" {
		t.Fatalf("legacy error text %+v", out.Content[0])
	}
	// Valid manifest link and object data still convert.
	out = Convert(protocol.Result{
		Data:          json.RawMessage(`{"ok":true}`),
		ResourceLinks: []protocol.ResourceLink{{URI: "manifest://job_12345678", Name: "manifest.json"}},
	})
	if out.IsError || len(out.Content) != 2 {
		t.Fatalf("valid result rejected: %+v", out)
	}
}

// Duplicate object keys and invalid UTF-8 in Data are off-contract:
// Convert emits Data verbatim, so either would reach clients in a
// shape different parsers read differently.
func TestConvertDuplicateKeysAndInvalidUTF8(t *testing.T) {
	bad := []struct {
		name string
		data json.RawMessage
	}{
		{"duplicate top-level", json.RawMessage(`{"a":1,"a":2}`)},
		{"duplicate nested", json.RawMessage(`{"a":{"b":1,"b":2}}`)},
		{"duplicate in array", json.RawMessage(`{"a":[{"b":1,"b":2}]}`)},
		{"duplicate escaped key", json.RawMessage("{\"a\":1,\"\\u0061\":2}")},
		{"invalid utf8 value", json.RawMessage("{\"a\":\"\xff\"}")},
		{"invalid utf8 key", json.RawMessage("{\"\xff\":1}")},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			out := Convert(protocol.Result{Data: tc.data})
			if !out.IsError {
				t.Fatalf("off-contract data emitted: %+v", out)
			}
			ack := ackPayload(t, protocol.Result{Data: tc.data})
			if ack["ok"] != false {
				t.Fatalf("ack ok:true on off-contract data: %v", ack)
			}
		})
	}
	// Same key name at different depths is not a duplicate.
	out := Convert(protocol.Result{Data: json.RawMessage(`{"a":{"a":1},"b":[{"a":2}]}`)})
	if out.IsError {
		t.Fatalf("valid nested data rejected: %+v", out)
	}
	// Legacy error with duplicate-key Data: error preserved, Data dropped.
	out = Convert(protocol.Result{Error: "partial", Data: json.RawMessage(`{"a":1,"a":2}`)})
	if !out.IsError || len(out.Content) != 1 {
		t.Fatalf("legacy error with dup data: %+v", out)
	}
	if text, ok := out.Content[0].(*mcp.TextContent); !ok || text.Text != "partial" {
		t.Fatalf("legacy error text %+v", out.Content[0])
	}
}

// Ack truncation metadata counts what it returns, sums every
// truncated string, and names error/prompt truncations too.
func TestConvertAckTruncationConsistency(t *testing.T) {
	// Two truncated fields: sizes are sums, returned includes ellipses.
	data, _ := json.Marshal(map[string]any{
		"alpha": strings.Repeat("a", 300),
		"beta":  strings.Repeat("b", 250),
		"state": "done",
	})
	ack := ackPayload(t, protocol.Result{Data: data})
	truncation, _ := ack["truncation"].(map[string]any)
	if truncation["reason"] != "field_limit" ||
		truncation["original_size"] != float64(550) ||
		truncation["returned_size"] != float64(402) {
		t.Fatalf("truncation meta %v", truncation)
	}
	fields, _ := truncation["truncated_fields"].([]any)
	if len(fields) != 2 || fields[0] != "alpha" || fields[1] != "beta" {
		t.Fatalf("truncated_fields %v", truncation["truncated_fields"])
	}
	// Legacy error truncation is reported, not silent.
	ack = ackPayload(t, protocol.Result{Error: strings.Repeat("e", 2000)})
	truncation, _ = ack["truncation"].(map[string]any)
	if ack["ok"] != false || truncation["reason"] != "field_limit" ||
		truncation["original_size"] != float64(2000) ||
		truncation["returned_size"] != float64(1024) {
		t.Fatalf("legacy error ack %v truncation %v", ack["ok"], truncation)
	}
	fields, _ = truncation["truncated_fields"].([]any)
	if len(fields) != 1 || fields[0] != "error" {
		t.Fatalf("truncated_fields %v", truncation["truncated_fields"])
	}
	if errText, _ := ack["error"].(string); utf8.RuneCountInString(errText) != 1024 {
		t.Fatalf("ack error %d runes, want 1024", utf8.RuneCountInString(errText))
	}
	// Item drops plus a truncated legacy error: item_limit sizes,
	// truncated_fields still names the shortened error.
	many := map[string]any{}
	for i := 0; i < 80; i++ {
		many[fmt.Sprintf("field_%02d", i)] = i
	}
	data, _ = json.Marshal(many)
	ack = ackPayload(t, protocol.Result{Error: strings.Repeat("e", 2000), Data: data})
	truncation, _ = ack["truncation"].(map[string]any)
	if truncation["reason"] != "item_limit" || truncation["unit"] != "items" {
		t.Fatalf("truncation meta %v", truncation)
	}
	fields, _ = truncation["truncated_fields"].([]any)
	if len(fields) != 1 || fields[0] != "error" {
		t.Fatalf("truncated_fields %v", truncation["truncated_fields"])
	}
	original, _ := truncation["original_size"].(float64)
	returned, _ := truncation["returned_size"].(float64)
	if original-returned != 16 { // 80 fields, 64 kept
		t.Fatalf("item sizes original=%v returned=%v", original, returned)
	}
}
