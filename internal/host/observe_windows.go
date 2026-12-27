//go:build windows

package host

import (
	"os"
	"runtime"
	"syscall"
	"unsafe"

	"github.com/deepyeet/remote-mcp/internal/protocol"
)

var (
	kernel32               = syscall.NewLazyDLL("kernel32.dll")
	procGetDiskFreeSpaceEx = kernel32.NewProc("GetDiskFreeSpaceExW")
	procGlobalMemoryStatus = kernel32.NewProc("GlobalMemoryStatusEx")
	procGetTickCount64     = kernel32.NewProc("GetTickCount64")
)

func diskUsage() ([]map[string]any, error) {
	out := []map[string]any{}
	for letter := 'A'; letter <= 'Z'; letter++ {
		root := string(letter) + `:\`
		if _, err := os.Stat(root); err != nil {
			continue
		}
		rootPtr, err := syscall.UTF16PtrFromString(root)
		if err != nil {
			continue
		}
		var avail, total, free uint64
		r, _, _ := procGetDiskFreeSpaceEx.Call(
			uintptr(unsafe.Pointer(rootPtr)),
			uintptr(unsafe.Pointer(&avail)),
			uintptr(unsafe.Pointer(&total)),
			uintptr(unsafe.Pointer(&free)),
		)
		if r == 0 || total == 0 {
			continue
		}
		used := total - free
		out = append(out, map[string]any{
			"mount": root, "source": root, "fstype": "windows",
			"total_bytes": total, "used_bytes": used, "available_bytes": avail,
			"used_percent": round2(float64(used) / float64(total) * 100),
		})
	}
	return out, nil
}

type memoryStatusEx struct {
	Length               uint32
	MemoryLoad           uint32
	TotalPhys            uint64
	AvailPhys            uint64
	TotalPageFile        uint64
	AvailPageFile        uint64
	TotalVirtual         uint64
	AvailVirtual         uint64
	AvailExtendedVirtual uint64
}

// hostOverviewWindows returns the structured subset available without
// /proc: identity, uptime, memory, disks. Linux-only sections are named
// in errors rather than omitted silently.
func (r *Runtime) hostOverviewWindows() protocol.Result {
	errs := map[string]string{
		"loadavg":           "not available on Windows",
		"processes":         "top processes not implemented on Windows; use exec_command Get-Process",
		"failed_user_units": "systemd does not exist on Windows",
		"thermal":           "not available on Windows",
	}
	out := map[string]any{
		"hostname": r.hostname, "os": runtime.GOOS, "arch": runtime.GOARCH,
		"username": r.user.Username, "cpu_count": runtime.NumCPU(),
		"listening_tcp": []string{}, "listening_tcp_truncated": false,
		"thermal": []map[string]any{},
	}
	if ms, _, _ := procGetTickCount64.Call(); ms > 0 {
		out["uptime_seconds"] = int64(ms / 1000)
	} else {
		errs["uptime"] = "GetTickCount64 failed"
	}
	var mem memoryStatusEx
	mem.Length = uint32(unsafe.Sizeof(mem))
	if r, _, _ := procGlobalMemoryStatus.Call(uintptr(unsafe.Pointer(&mem))); r != 0 {
		out["memory"] = map[string]any{
			"total_bytes": mem.TotalPhys, "available_bytes": mem.AvailPhys,
			"used_bytes":   mem.TotalPhys - mem.AvailPhys,
			"load_percent": mem.MemoryLoad,
		}
	} else {
		errs["memory"] = "GlobalMemoryStatusEx failed"
	}
	if disks, err := diskUsage(); err == nil {
		out["disks"] = disks
	} else {
		errs["disks"] = err.Error()
	}
	out["errors"] = errs
	return protocol.JSONResult(out)
}
