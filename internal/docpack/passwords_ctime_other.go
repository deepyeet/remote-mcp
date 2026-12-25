//go:build !linux && !darwin && !windows

package docpack

import "syscall"

// Platforms without a portable ctime in syscall.Stat_t fall back to
// mtime+size+inode identity; the resolver still re-stats every call.
func statCtime(_ *syscall.Stat_t) (sec, nsec int64) {
	return 0, 0
}
