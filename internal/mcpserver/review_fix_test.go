package mcpserver

import (
	"context"
	"strings"
	"testing"

	"github.com/deepyeet/remote-mcp/internal/pack"
	"github.com/deepyeet/remote-mcp/internal/protocol"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestB1UnknownToolNameNotEchoed(t *testing.T) {
	session := connectClient(t, pack.ToolsFor(protocol.AccessFull, nil), protocol.AccessFull, stubCall)
	res, err := session.CallTool(context.Background(), &mcp.CallToolParams{Name: "b1_tool_name_sentinel"})
	if err == nil {
		t.Fatalf("unknown tool accepted: %+v", res)
	}
	if strings.Contains(err.Error(), "sentinel") || !strings.Contains(err.Error(), "unknown tool requested") {
		t.Fatalf("unknown tool error: %v", err)
	}
}
