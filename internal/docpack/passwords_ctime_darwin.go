//go:build darwin

package docpack

import "syscall"

func statCtime(st *syscall.Stat_t) (sec, nsec int64) {
	return st.Ctimespec.Sec, st.Ctimespec.Nsec
}
