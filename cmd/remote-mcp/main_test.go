package main

import (
	"context"
	"encoding/json"
	"testing"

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
		}, call)
	if err == nil {
		t.Fatal("bad schema registration did not error")
	}
	if servers != nil {
		t.Fatalf("servers = %v, want nil on error", servers)
	}
	servers, err = buildAccessServers(
		func(protocol.DocumentAccess) []protocol.Tool {
			return []protocol.Tool{good}
		}, call)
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
