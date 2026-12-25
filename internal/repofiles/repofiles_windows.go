//go:build windows

package repofiles

import "os"

// fileIdentity on Windows: Win32FileAttributeData carries no ctime
// (creation time is a different fact) and no file index, so identity
// rests on size and mtime alone. CTime is 0 by design (PLAN2 5.3).
func fileIdentity(info os.FileInfo) (ctime int64, ino uint64) {
	return 0, 0
}
