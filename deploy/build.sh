#!/bin/bash
# Build remote-mcp for Pi (linux/arm64), juju-vm (linux/amd64), Windows
# (windows/amd64). Outputs to ~/workspace/toolchains/ with SHA256SUMS.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/workspace/toolchains/go1.25.5/bin:$PATH"
export GOTMPDIR="${GOTMPDIR:-$HOME/workspace/toolchains/gotmp}"
mkdir -p "$GOTMPDIR" "$HOME/workspace/toolchains"
VERSION="$(git rev-parse --short HEAD 2>/dev/null || echo dev)"
LDFLAGS="-s -w -X github.com/deepyeet/remote-mcp/internal/protocol.Version=0.1.0+$VERSION"
build() {
  local goos="$1" goarch="$2" out="$3"
  echo "== $goos/$goarch -> $out"
  GOOS="$goos" GOARCH="$goarch" CGO_ENABLED=0 \
    go build -trimpath -ldflags="$LDFLAGS" -o "$HOME/workspace/toolchains/$out" ./cmd/remote-mcp
}
build linux arm64 remote-mcp-arm64
build linux amd64 remote-mcp-linux-amd64
build windows amd64 remote-mcp-windows-amd64.exe
cd "$HOME/workspace/toolchains"
sha256sum remote-mcp-arm64 remote-mcp-linux-amd64 remote-mcp-windows-amd64.exe > SHA256SUMS.remote-mcp
cat SHA256SUMS.remote-mcp
ls -lh remote-mcp-arm64 remote-mcp-linux-amd64 remote-mcp-windows-amd64.exe
