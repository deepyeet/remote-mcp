//go:build linux

package docpack

import "syscall"

func statCtime(st *syscall.Stat_t) (sec, nsec int64) {
	return st.Ctim.Sec, st.Ctim.Nsec
}
