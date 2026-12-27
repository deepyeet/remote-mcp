//go:build darwin

package docstore

import (
	"io/fs"
	"syscall"
)

// fileCtime reports the inode change time: an in-place rewrite that
// restores mtime still bumps ctime, so blob identity includes it
// (blob ctime/nlink/mode, round 6).
func fileCtime(fi fs.FileInfo) (sec, nsec int64, ok bool) {
	st, isStat := fi.Sys().(*syscall.Stat_t)
	if !isStat {
		return 0, 0, false
	}
	return st.Ctimespec.Sec, st.Ctimespec.Nsec, true
}
