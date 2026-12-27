#!/bin/bash
# Build remote-mcp for linux/arm64 (Pi-class), linux/amd64 and
# windows/amd64. Outputs to $OUT_DIR (default ./dist) with SHA256SUMS.
# Uses `go` from PATH (override with $GO).
set -euo pipefail
cd "$(dirname "$0")/.."
GO="${GO:-go}"
OUT_DIR="${OUT_DIR:-$PWD/dist}"
mkdir -p "$OUT_DIR"
VERSION="$(git rev-parse --short HEAD 2>/dev/null || echo dev)"
LDFLAGS="-s -w -X github.com/deepyeet/remote-mcp/internal/protocol.Version=0.1.0+$VERSION"
build() {
  local goos="$1" goarch="$2" out="$3"
  echo "== $goos/$goarch -> $out"
  GOOS="$goos" GOARCH="$goarch" CGO_ENABLED=0 \
    "$GO" build -trimpath -ldflags="$LDFLAGS" -o "$OUT_DIR/$out" ./cmd/remote-mcp
}
build linux arm64 remote-mcp-arm64
build linux amd64 remote-mcp-linux-amd64
build windows amd64 remote-mcp-windows-amd64.exe
cd "$OUT_DIR"
sha256sum remote-mcp-arm64 remote-mcp-linux-amd64 remote-mcp-windows-amd64.exe > SHA256SUMS.remote-mcp
cat SHA256SUMS.remote-mcp
ls -lh remote-mcp-arm64 remote-mcp-linux-amd64 remote-mcp-windows-amd64.exe
