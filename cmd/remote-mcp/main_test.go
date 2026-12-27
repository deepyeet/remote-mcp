package main

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/deepyeet/remote-mcp/internal/host"
	"github.com/deepyeet/remote-mcp/internal/pack"
	"github.com/deepyeet/remote-mcp/internal/protocol"
)

// A tool registration panic (unresolvable document schema here)
// must surface as a startup error from buildAccessServers, not as
// a panic inside the first initialize request.
func TestBuildAccessServersRecoversPanic(t *testing.T) {
	call := func(ctx context.Context, principal, tool string, args json.RawMessage) (protocol.Result, error) {
		return protocol.Result{}, nil
	}
	good := protocol.Tool{
		Name:        "good_tool",
		Description: "good",
		InputSchema: map[string]any{"type": "object"},
	}
	bad := protocol.Tool{
		Name:            "bad_tool",
		Description:     "bad schema",
		InputSchemaRaw:  json.RawMessage(`{"type":"object"}`),
		OutputSchemaRaw: json.RawMessage(`{`),
	}
	servers, err := buildAccessServers(
		func(protocol.DocumentAccess) []protocol.Tool {
			return []protocol.Tool{good, bad}
		}, call, nil, nil)
	if err == nil {
		t.Fatal("bad schema registration did not error")
	}
	if servers != nil {
		t.Fatalf("servers = %v, want nil on error", servers)
	}
	servers, err = buildAccessServers(
		func(protocol.DocumentAccess) []protocol.Tool {
			return []protocol.Tool{good}
		}, call, nil, nil)
	if err != nil {
		t.Fatalf("valid tools rejected: %v", err)
	}
	for _, access := range []protocol.DocumentAccess{
		protocol.AccessOff, protocol.AccessRead, protocol.AccessFull,
	} {
		if servers[access] == nil {
			t.Fatalf("no server for access %s", access)
		}
	}
}

func TestDisabledPackHostToolsUnaffected(t *testing.T) {
	rt, err := host.New()
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()

	// Pack disabled: every access level exposes only host tools
	// (37 by default: 42-tool registry minus gated code_search and
	// the four lsp_* tools) and never touches docpack/docstore.
	var hostToolCount int
	servers, err := buildAccessServers(
		func(_ protocol.DocumentAccess) []protocol.Tool {
			tools := rt.Tools()
			hostToolCount = len(tools)
			return tools
		},
		func(ctx context.Context, principal, tool string, args json.RawMessage) (protocol.Result, error) {
			if pack.IsDocumentTool(tool) {
				return protocol.ErrorResult("worker_unavailable", "document pack disabled", "", "enable_document_pack"), nil
			}
			return rt.Call(ctx, principal, tool, args)
		}, nil, nil,
	)
	if err != nil {
		t.Fatalf("buildAccessServers failed with pack disabled: %v", err)
	}
	if len(servers) != 3 {
		t.Fatalf("expected 3 access servers, got %d", len(servers))
	}
	if hostToolCount != 37 {
		t.Fatalf("expected 37 host tools when pack disabled, got %d", hostToolCount)
	}
	res, err := rt.Call(context.Background(), "loopback", "device_info", json.RawMessage(`{}`))
	if err != nil || res.IsError() {
		t.Fatalf("host tool device_info failed: res=%+v err=%v", res, err)
	}
}
