//go:build linux

package repofiles

import (
	"os"
	"syscall"
)

// fileIdentity returns ctime (nanoseconds) and inode. Ctime is what
// catches a same-size edit made inside one mtime tick: the write
// bumps ctime even when the caller restores mtime afterwards.
func fileIdentity(info os.FileInfo) (ctime int64, ino uint64) {
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		return st.Ctim.Sec*1e9 + st.Ctim.Nsec, st.Ino
	}
	return 0, 0
}
