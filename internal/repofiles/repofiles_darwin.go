//go:build darwin

package repofiles

import (
	"os"
	"syscall"
)

// fileIdentity returns ctime (nanoseconds) and inode; see the Linux
// version for why ctime matters.
func fileIdentity(info os.FileInfo) (ctime int64, ino uint64) {
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		return st.Ctimespec.Sec*1e9 + st.Ctimespec.Nsec, st.Ino
	}
	return 0, 0
}
