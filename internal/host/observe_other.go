//go:build !windows

package host

import "github.com/deepyeet/remote-mcp/internal/protocol"

// Unreachable on non-Windows (hostOverview guards on GOOS); exists so the
// shared observe.go compiles everywhere.
func (r *Runtime) hostOverviewWindows() protocol.Result {
	return protocol.JSONResult(map[string]any{"available": false, "error": "not windows"})
}
