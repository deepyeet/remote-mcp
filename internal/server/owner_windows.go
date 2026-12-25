//go:build windows

package server

import "os"

// checkFileOwner is a no-op on Windows, where ACLs govern and the
// document pack cannot be enabled anyway.
func checkFileOwner(os.FileInfo) error { return nil }

func fileOwnerUID(os.FileInfo) (int, bool) { return 0, false }

func fileLinkCount(os.FileInfo) (uint64, bool) { return 1, true }
