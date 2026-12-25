//go:build !linux

package docpack

import (
	"context"
	"errors"

	"github.com/deepyeet/remote-mcp/internal/docstore"
)

var (
	ErrPathOutsideRoots = errors.New("path is outside configured roots")
	ErrOutputExists     = errors.New("export destination already exists")
	ErrNotRegularFile   = errors.New("source is not a regular file")
	ErrHardlinkRejected = errors.New("hardlinked source file is not permitted")
	ErrInputTooLarge    = errors.New("source exceeds max_input_bytes")
	ErrUnsupportedOS    = errors.New("document pack is Linux-only")
)

// RootSet is the non-Linux fail-closed stub.
type RootSet struct{}

func OpenRoots(_ string, _, _ []string) (*RootSet, error) { return nil, ErrUnsupportedOS }
func (*RootSet) Close()                                   {}
func (*RootSet) AllowedRootsCount() int                   { return 0 }
func (*RootSet) ExportRootsCount() int                    { return 0 }
func (*RootSet) Check(_ string, _ int64, _ bool) error    { return ErrUnsupportedOS }
func (*RootSet) CheckSize(_ string, _ int64, _ bool) (int64, error) {
	return 0, ErrUnsupportedOS
}
func (*RootSet) Ingest(_ context.Context, _ *docstore.Store, _, _, _ string, _ int64, _ bool, _ *docstore.QuotaReservation) (*docstore.PutResult, error) {
	return nil, ErrUnsupportedOS
}
func (*RootSet) HashSource(_ string, _ int64, _ bool) (string, int64, error) {
	return "", 0, ErrUnsupportedOS
}
func (*RootSet) HashSourceContext(_ context.Context, _ string, _ int64, _ bool) (string, int64, error) {
	return "", 0, ErrUnsupportedOS
}
func (*RootSet) IngestExpected(_ context.Context, _ *docstore.Store, _, _, _ string, _ int64, _ bool, _ *docstore.QuotaReservation, _ string) (*docstore.PutResult, error) {
	return nil, ErrUnsupportedOS
}
func (*RootSet) ResolveExportPath(_ string) (int, string, error) { return -1, "", ErrUnsupportedOS }
func (*RootSet) CheckExport(_ int, _ string) error               { return ErrUnsupportedOS }
func (*RootSet) Export(_ int, _ string, _ []byte) error          { return ErrUnsupportedOS }
