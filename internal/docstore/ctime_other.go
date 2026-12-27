//go:build !linux && !darwin

package docstore

import "io/fs"

// fileCtime: platforms without a portable ctime fall back to
// dev/inode+size+mtime+mode+nlink identity (the document pack is
// Linux-gated in production).
func fileCtime(_ fs.FileInfo) (sec, nsec int64, ok bool) {
	return 0, 0, false
}
