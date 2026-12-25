//go:build !windows && !linux && !darwin

package repofiles

import "os"

// fileIdentity on other Unix platforms: no portable ctime/inode in
// syscall.Stat_t, so identity rests on size and mtime alone.
func fileIdentity(info os.FileInfo) (ctime int64, ino uint64) {
	return 0, 0
}
