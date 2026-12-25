//go:build !windows

package docstore

import (
	"errors"
	"io/fs"
	"os"
	"syscall"
)

// tryLock takes a non-blocking exclusive flock; a second live instance
// fails startup immediately (plan v2 section 3.2 single-writer exclusion).
func tryLock(f *os.File) error {
	err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	if errors.Is(err, syscall.EWOULDBLOCK) {
		return ErrLocked
	}
	return err
}

func unlock(f *os.File) {
	_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
}

// linkCount reports the hard-link count; ok=false when the platform
// cannot report it (the caller then skips the single-link check).
func linkCount(fi fs.FileInfo) (uint64, bool) {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return uint64(st.Nlink), true
	}
	return 0, false
}
