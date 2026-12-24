// Package mcpserver maps the native tool API onto the official MCP SDK.
// Derived from soren-labs/rmc (MIT); multi-device routing was removed.
package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/deepyeet/remote-mcp/internal/protocol"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type principalKey struct{}

// WithPrincipal records the authenticated caller identity for tool calls.
func WithPrincipal(ctx context.Context, principal string) context.Context {
	return context.WithValue(ctx, principalKey{}, principal)
}

func Principal(ctx context.Context) string {
	if v, ok := ctx.Value(principalKey{}).(string); ok {
		return v
	}
	return ""
}

type Options struct {
	Tools []protocol.Tool
	Call  func(ctx context.Context, principal, tool string, args json.RawMessage) (protocol.Result, error)
}

func New(opts Options) *mcp.Server {
	server := mcp.NewServer(&mcp.Implementation{Name: "remote-mcp", Version: protocol.Version}, &mcp.ServerOptions{
		Instructions: "Native tools for one machine and the OS account running this server. A credential grants that account's full authority; there are no directory or command allowlists. Check device_info for username and UID. Long commands return a session ID; use write_stdin to collect output and terminate_process to stop them. A network failure does not roll back a command: query processes after reconnecting and do not blindly repeat side effects.",
		Capabilities: &mcp.ServerCapabilities{
			Tools: &mcp.ToolCapabilities{ListChanged: false},
		},
	})
	for _, spec := range opts.Tools {
		spec := spec
		schemaBytes, err := json.Marshal(spec.InputSchema)
		if err != nil {
			panic(fmt.Errorf("tool schema %s: %w", spec.Name, err))
		}
		var schema map[string]any
		if err := json.Unmarshal(schemaBytes, &schema); err != nil {
			panic(err)
		}
		// Declare the opt-in "_ack" flag so SDK schema validation
		// (additionalProperties: false) does not reject it before
		// the handler can consume it.
		if props, ok := schema["properties"].(map[string]any); ok {
			props["_ack"] = map[string]any{
				"type":        "boolean",
				"description": "Return a slim acknowledgement instead of the full result",
			}
		}
		mcp.AddTool[map[string]any, any](server, &mcp.Tool{
			Name: spec.Name, Description: spec.Description, InputSchema: schema,
			Annotations: &mcp.ToolAnnotations{ReadOnlyHint: spec.ReadOnly},
		}, func(ctx context.Context, req *mcp.CallToolRequest, args map[string]any) (*mcp.CallToolResult, any, error) {
			principal := Principal(ctx)
			if principal == "" {
				return nil, nil, errors.New("authenticated principal is missing")
			}
			// Opt-in slim acknowledgement: "_ack": true is consumed here
			// and never reaches the executor.
			ack, _ := args["_ack"].(bool)
			delete(args, "_ack")
			raw, err := json.Marshal(args)
			if err != nil {
				return nil, nil, err
			}
			if len(raw) > protocol.MaxMessageBytes-4096 {
				return nil, nil, errors.New("tool arguments are too large")
			}
			if opts.Call == nil {
				return nil, nil, errors.New("tool executor is unavailable")
			}
			result, err := opts.Call(ctx, principal, spec.Name, raw)
			if err != nil {
				return nil, nil, err
			}
			if ack {
				return ConvertAck(result), nil, nil
			}
			return Convert(result), nil, nil
		})
	}
	return server
}

// ConvertAck returns a slim acknowledgement instead of the full result:
// ok/error, full byte size, scalar fields, and nested key names. The
// caller opts in per call with "_ack": true when it does not need the
// payload, so large results never cross the network.
func ConvertAck(result protocol.Result) *mcp.CallToolResult {
	ack := map[string]any{"ok": result.Error == "", "bytes": len(result.Data)}
	if result.Error != "" {
		ack["error"] = result.Error
	}
	if len(result.Data) > 0 && json.Valid(result.Data) {
		var data map[string]any
		if err := json.Unmarshal(result.Data, &data); err == nil {
			fields := map[string]any{}
			var nested []string
			for key, value := range data {
				switch v := value.(type) {
				case map[string]any, []any:
					nested = append(nested, key)
				case string:
					if len(v) > 200 {
						v = v[:200] + "…"
					}
					fields[key] = v
				default:
					fields[key] = value
				}
			}
			ack["fields"] = fields
			ack["nestedKeys"] = nested
		}
	}
	encoded, err := json.Marshal(ack)
	if err != nil {
		encoded = []byte(`{"ok":false}`)
	}
	return &mcp.CallToolResult{
		IsError:           result.Error != "",
		StructuredContent: json.RawMessage(encoded),
		Content:           []mcp.Content{&mcp.TextContent{Text: string(encoded)}},
	}
}

// Convert preserves both human-readable and structured results.
func Convert(result protocol.Result) *mcp.CallToolResult {
	out := &mcp.CallToolResult{Content: []mcp.Content{}}
	if result.Error != "" {
		out.IsError = true
		out.Content = append(out.Content, &mcp.TextContent{Text: result.Error})
	}
	if len(result.Data) > 0 {
		if !json.Valid(result.Data) {
			out.IsError = true
			out.Content = append(out.Content, &mcp.TextContent{Text: "executor returned invalid JSON"})
			return out
		}
		out.StructuredContent = result.Data
		out.Content = append(out.Content, &mcp.TextContent{Text: string(result.Data)})
	}
	if result.Image != nil {
		out.Content = append(out.Content, &mcp.ImageContent{MIMEType: result.Image.MIMEType, Data: result.Image.Data})
	}
	if len(out.Content) == 0 {
		out.Content = append(out.Content, &mcp.TextContent{Text: "{}"})
	}
	return out
}
