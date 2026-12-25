//go:build windows

package docpack

import (
	"os"
	"time"
)

type fileIdentity struct {
	dev       uint64
	ino       uint64
	size      int64
	mtime     time.Time
	ctimeSec  int64
	ctimeNsec int64
	mode      os.FileMode
	uid       uint64
	nlink     uint64
	// contentHash is SHA-256 of the file bytes, set only when the
	// file was actually read (loadFileTableLocked). Stat identity
	// alone cannot distinguish a same-size rotation inside one
	// coarse ctime tick (ctime granularity minor, round 3).
	contentHash string
}

func openPasswordFileVerified(_ string) (*os.File, fileIdentity, error) {
	return nil, fileIdentity{}, ErrPasswordFileInvalid
}

func statPasswordFileVerified(_ string) (fileIdentity, error) {
	return fileIdentity{}, ErrPasswordFileInvalid
}
