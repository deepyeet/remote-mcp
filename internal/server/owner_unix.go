//go:build !windows

package server

import (
	"fmt"
	"os"
	"syscall"
)

// fileOwnerUID returns the owning UID of fi.
func fileOwnerUID(fi os.FileInfo) (int, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return int(st.Uid), true
}

// fileLinkCount returns the hard-link count of fi. A count above
// one on a sensitive file (audit log, password refs) means another
// path aliases the same inode, bypassing path-based disjointness.
func fileLinkCount(fi os.FileInfo) (uint64, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return uint64(st.Nlink), true
}

// checkFileOwner requires the file to be owned by the effective UID.
func checkFileOwner(fi os.FileInfo) error {
	uid, ok := fileOwnerUID(fi)
	if !ok {
		return fmt.Errorf("cannot determine file owner")
	}
	if uid != os.Geteuid() {
		return fmt.Errorf("owned by uid %d, must be owned by effective uid %d", uid, os.Geteuid())
	}
	return nil
}
