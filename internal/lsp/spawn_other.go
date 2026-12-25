//go:build !linux && !windows

package lsp

// Other Unix systems have no transient scopes, so the memory cap is
// the watchdog alone, fed by ps. Exit is noticed by end of file on the
// server's output.

import (
	"context"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

const watchdogSupported = true

func watchExit(int, func()) {}

func groupRSS(pgid int) (int64, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/bin/ps", "-A", "-o", "pgid=,rss=").Output()
	if err != nil {
		return 0, false
	}
	var total int64
	found := false
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 || fields[0] != strconv.Itoa(pgid) {
			continue
		}
		kib, err := strconv.ParseInt(fields[1], 10, 64)
		if err != nil {
			continue
		}
		total += kib << 10
		found = true
	}
	return total, found
}

func probeCgroup(int64) *cgroupRunner { return nil }
