//go:build !windows

package docpack

import (
	"errors"
	"fmt"
	"os"
	"syscall"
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

func openPasswordFileVerified(path string) (*os.File, fileIdentity, error) {
	lfi, err := os.Lstat(path)
	if err != nil {
		return nil, fileIdentity{}, ErrPasswordFileInvalid
	}
	if err := checkPasswordFileInfo(lfi); err != nil {
		return nil, fileIdentity{}, err
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, fileIdentity{}, ErrPasswordFileInvalid
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, fileIdentity{}, ErrPasswordFileInvalid
	}
	if !os.SameFile(lfi, fi) {
		_ = f.Close()
		return nil, fileIdentity{}, ErrPasswordFileInvalid
	}
	if err := checkPasswordFileInfo(fi); err != nil {
		_ = f.Close()
		return nil, fileIdentity{}, err
	}
	id, err := extractFileIdentity(fi)
	if err != nil {
		_ = f.Close()
		return nil, fileIdentity{}, err
	}
	return f, id, nil
}

func statPasswordFileVerified(path string) (fileIdentity, error) {
	lfi, err := os.Lstat(path)
	if err != nil {
		return fileIdentity{}, ErrPasswordFileInvalid
	}
	if err := checkPasswordFileInfo(lfi); err != nil {
		return fileIdentity{}, err
	}
	return extractFileIdentity(lfi)
}

func checkPasswordFileInfo(fi os.FileInfo) error {
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return ErrPasswordFileInvalid
	}
	if fi.Mode().Perm() != 0o600 || fi.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return ErrPasswordFileInvalid
	}
	if fi.Size() > maxPasswordFileBytes {
		return ErrPasswordFileInvalid
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return ErrPasswordFileInvalid
	}
	if int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("%w: wrong owner", ErrPasswordFileInvalid)
	}
	if st.Nlink != 1 {
		return errors.New("password file must have exactly 1 hard link")
	}
	return nil
}

func extractFileIdentity(fi os.FileInfo) (fileIdentity, error) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fileIdentity{}, ErrPasswordFileInvalid
	}
	// ctime is load-bearing: an in-place rotation that preserves size
	// and restores mtime still bumps ctime (write and utimens both do),
	// so cached secrets from the old contents are evicted (M3 round 2).
	sec, nsec := statCtime(st)
	return fileIdentity{
		dev:       uint64(st.Dev),
		ino:       uint64(st.Ino),
		size:      fi.Size(),
		mtime:     fi.ModTime(),
		ctimeSec:  sec,
		ctimeNsec: nsec,
		mode:      fi.Mode(),
		uid:       uint64(st.Uid),
		nlink:     uint64(st.Nlink),
	}, nil
}
