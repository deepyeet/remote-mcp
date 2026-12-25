//go:build !linux

package docpack

import (
	"github.com/deepyeet/remote-mcp/internal/docstore"
	"github.com/deepyeet/remote-mcp/internal/protocol"
	"github.com/deepyeet/remote-mcp/internal/worker"
)

func readAndVerifyStagedFiles(
	_, _ string,
	_ []worker.ProducedFile,
	_ int,
	_ int64,
	_ bool,
	_ *Sanitizer,
) ([]docstore.ProducedBlob, *protocol.StructuredError) {
	return nil, &protocol.StructuredError{
		ErrorCode: "worker_unavailable",
		Error:     "document pack is Linux-only",
	}
}
