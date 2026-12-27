package host

// Read-only host observability tools: host_overview, unit_status,
// unit_logs, docker_ps, docker_logs, docker_stats. Structured and
// bounded; partial failures are reported, never fatal to the whole call
// (except argument validation). Subprocesses run argv-only, no shell,
// with short timeouts and capped output.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/deepyeet/remote-mcp/internal/protocol"
)

const (
	observeTimeout   = 8 * time.Second
	observeMaxOutput = 256 << 10
	maxLogLines      = 500
	defaultLogLines  = 100
	maxLogLineBytes  = 1000
)

var (
	unitNameRe      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.@:\\-]*$`)
	containerNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.\-]*$`)
)

func validateUnitName(name string) error {
	if name == "" || len(name) > 128 || !unitNameRe.MatchString(name) || strings.Contains(name, "..") {
		return fmt.Errorf("invalid unit name %q: letters, digits and _ . @ : \\ - only, no leading dash, no path separators", name)
	}
	return nil
}

func validateContainerName(name string) error {
	if name == "" || len(name) > 128 || !containerNameRe.MatchString(name) {
		return fmt.Errorf("invalid container name/id %q", name)
	}
	return nil
}

func clampLines(n int) int {
	if n <= 0 {
		return defaultLogLines
	}
	if n > maxLogLines {
		return maxLogLines
	}
	return n
}

// userEnv ensures XDG_RUNTIME_DIR is set so systemctl --user and the
// rootless Docker socket resolve even if the service env lacks it.
func userEnv() []string {
	env := os.Environ()
	if runtime.GOOS == "windows" {
		return env
	}
	if os.Getenv("XDG_RUNTIME_DIR") == "" {
		env = append(env, "XDG_RUNTIME_DIR=/run/user/"+strconv.Itoa(os.Getuid()))
	}
	return env
}

func runtimeDir() string {
	if d := os.Getenv("XDG_RUNTIME_DIR"); d != "" {
		return d
	}
	return "/run/user/" + strconv.Itoa(os.Getuid())
}

type boundedBuffer struct {
	buf   bytes.Buffer
	max   int
	total int
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	b.total += len(p)
	if room := b.max - b.buf.Len(); room > 0 {
		if len(p) > room {
			b.buf.Write(p[:room])
		} else {
			b.buf.Write(p)
		}
	}
	return len(p), nil
}

// runObserve runs argv directly (never a shell) with a timeout and
// bounded stdout/stderr capture.
func runObserve(ctx context.Context, env []string, name string, args ...string) (stdout, stderr string, err error) {
	stdout, stderr, _, err = runObserveCap(ctx, env, observeTimeout, observeMaxOutput, name, args...)
	return stdout, stderr, err
}

// runObserveCap is runObserve with explicit timeout and stdout cap;
// truncated reports whether stdout hit the cap.
func runObserveCap(ctx context.Context, env []string, timeout time.Duration, maxOutput int, name string, args ...string) (stdout, stderr string, truncated bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = env
	out := &boundedBuffer{max: maxOutput}
	errb := &boundedBuffer{max: 16 << 10}
	cmd.Stdout = out
	cmd.Stderr = errb
	err = cmd.Run()
	return out.buf.String(), strings.TrimSpace(errb.buf.String()), out.total > maxOutput, err
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}

func splitLogLines(s string, maxLines int) []string {
	s = strings.TrimRight(s, "\n")
	if s == "" {
		return []string{}
	}
	lines := strings.Split(s, "\n")
	if len(lines) > maxLines {
		lines = lines[len(lines)-maxLines:]
	}
	for i := range lines {
		lines[i] = truncate(lines[i], maxLogLineBytes)
	}
	return lines
}

// --- host_overview ---

func parseLoadavg(data string) (one, five, fifteen float64, err error) {
	f := strings.Fields(data)
	if len(f) < 3 {
		return 0, 0, 0, errors.New("short loadavg")
	}
	vals := make([]float64, 3)
	for i := 0; i < 3; i++ {
		vals[i], err = strconv.ParseFloat(f[i], 64)
		if err != nil {
			return 0, 0, 0, err
		}
	}
	return vals[0], vals[1], vals[2], nil
}

func parseMeminfo(data string) map[string]uint64 {
	out := map[string]uint64{}
	for _, line := range strings.Split(data, "\n") {
		key, rest, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		f := strings.Fields(rest)
		if len(f) == 0 {
			continue
		}
		v, err := strconv.ParseUint(f[0], 10, 64)
		if err != nil {
			continue
		}
		if len(f) > 1 && f[1] == "kB" {
			v *= 1024
		}
		out[key] = v
	}
	return out
}

var pseudoFS = map[string]bool{
	"proc": true, "sysfs": true, "devtmpfs": true, "devpts": true,
	"tmpfs": true, "cgroup": true, "cgroup2": true, "pstore": true,
	"bpf": true, "tracefs": true, "debugfs": true, "securityfs": true,
	"configfs": true, "fusectl": true, "mqueue": true, "hugetlbfs": true,
	"autofs": true, "binfmt_misc": true, "rpc_pipefs": true, "nsfs": true,
	"ramfs": true, "efivarfs": true, "fuse.gvfsd-fuse": true,
}

type mountEntry struct {
	Source, Target, FSType string
}

func parseMounts(data string) []mountEntry {
	var out []mountEntry
	for _, line := range strings.Split(data, "\n") {
		f := strings.Fields(line)
		if len(f) < 3 {
			continue
		}
		// /proc/mounts escapes spaces etc. as \040; unescape the target.
		target := strings.ReplaceAll(f[1], `\040`, " ")
		out = append(out, mountEntry{Source: f[0], Target: target, FSType: f[2]})
	}
	return out
}

type procSample struct {
	PID      int
	PPID     int
	Comm     string
	CPUTicks uint64
	RSSBytes uint64
	UID      int
	Cmdline  string
}

// parseProcStat parses /proc/<pid>/stat. comm may contain spaces and
// parens, so fields after the last ')' are indexed from state (field 3).
func parseProcStat(data string) (pid, ppid int, comm string, cpuTicks uint64, err error) {
	open := strings.IndexByte(data, '(')
	close := strings.LastIndexByte(data, ')')
	if open < 0 || close < open {
		return 0, 0, "", 0, errors.New("bad stat format")
	}
	pid, err = strconv.Atoi(strings.TrimSpace(data[:open]))
	if err != nil {
		return 0, 0, "", 0, err
	}
	comm = data[open+1 : close]
	f := strings.Fields(data[close+1:])
	// f[0]=state(3) f[1]=ppid(4) ... f[11]=utime(14) f[12]=stime(15)
	if len(f) < 13 {
		return 0, 0, "", 0, errors.New("short stat")
	}
	ppid, _ = strconv.Atoi(f[1])
	utime, e1 := strconv.ParseUint(f[11], 10, 64)
	stime, e2 := strconv.ParseUint(f[12], 10, 64)
	if e1 != nil || e2 != nil {
		return 0, 0, "", 0, errors.New("bad cpu ticks")
	}
	return pid, ppid, comm, utime + stime, nil
}

func readProcSamples() map[int]*procSample {
	out := map[int]*procSample{}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return out
	}
	pageSize := uint64(os.Getpagesize())
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		base := filepath.Join("/proc", e.Name())
		stat, err := os.ReadFile(filepath.Join(base, "stat"))
		if err != nil {
			continue
		}
		_, ppid, comm, ticks, err := parseProcStat(string(stat))
		if err != nil {
			continue
		}
		s := &procSample{PID: pid, PPID: ppid, Comm: comm, CPUTicks: ticks, UID: -1}
		if statm, err := os.ReadFile(filepath.Join(base, "statm")); err == nil {
			f := strings.Fields(string(statm))
			if len(f) >= 2 {
				if resident, err := strconv.ParseUint(f[1], 10, 64); err == nil {
					s.RSSBytes = resident * pageSize
				}
			}
		}
		if status, err := os.ReadFile(filepath.Join(base, "status")); err == nil {
			for _, line := range strings.Split(string(status), "\n") {
				if strings.HasPrefix(line, "Uid:") {
					f := strings.Fields(line)
					if len(f) >= 2 {
						s.UID, _ = strconv.Atoi(f[1])
					}
					break
				}
			}
		}
		if cmdline, err := os.ReadFile(filepath.Join(base, "cmdline")); err == nil && len(cmdline) > 0 {
			s.Cmdline = strings.TrimSpace(strings.ReplaceAll(string(cmdline), "\x00", " "))
		}
		if s.Cmdline == "" {
			s.Cmdline = "[" + comm + "]"
		}
		out[pid] = s
	}
	return out
}

func usernameForUID(uid int, cache map[int]string) string {
	if uid < 0 {
		return ""
	}
	if name, ok := cache[uid]; ok {
		return name
	}
	name := strconv.Itoa(uid)
	if u, err := user.LookupId(strconv.Itoa(uid)); err == nil {
		name = u.Username
	}
	cache[uid] = name
	return name
}

func topProcesses(ctx context.Context) (byCPU, byMem []map[string]any, err error) {
	const clkTck = 100.0
	first := readProcSamples()
	if len(first) == 0 {
		return nil, nil, errors.New("no processes readable under /proc")
	}
	const sampleWindow = 250 * time.Millisecond
	select {
	case <-ctx.Done():
		return nil, nil, ctx.Err()
	case <-time.After(sampleWindow):
	}
	second := readProcSamples()
	cache := map[int]string{}
	type row struct {
		s      *procSample
		cpuPct float64
		hasCPU bool
	}
	rows := make([]row, 0, len(second))
	for pid, s := range second {
		r := row{s: s}
		if prev, ok := first[pid]; ok && s.CPUTicks >= prev.CPUTicks {
			r.cpuPct = float64(s.CPUTicks-prev.CPUTicks) / clkTck / sampleWindow.Seconds() * 100
			r.hasCPU = true
		}
		rows = append(rows, r)
	}
	render := func(rs []row) []map[string]any {
		out := []map[string]any{}
		for _, r := range rs {
			m := map[string]any{
				"pid": r.s.PID, "user": usernameForUID(r.s.UID, cache),
				"rss_bytes": r.s.RSSBytes, "command": truncate(r.s.Cmdline, 120),
			}
			if r.hasCPU {
				m["cpu_percent"] = round2(r.cpuPct)
			}
			out = append(out, m)
		}
		return out
	}
	byCPURows := append([]row(nil), rows...)
	sort.Slice(byCPURows, func(i, j int) bool { return byCPURows[i].cpuPct > byCPURows[j].cpuPct })
	if len(byCPURows) > 5 {
		byCPURows = byCPURows[:5]
	}
	byMemRows := append([]row(nil), rows...)
	sort.Slice(byMemRows, func(i, j int) bool { return byMemRows[i].s.RSSBytes > byMemRows[j].s.RSSBytes })
	if len(byMemRows) > 5 {
		byMemRows = byMemRows[:5]
	}
	return render(byCPURows), render(byMemRows), nil
}

func round2(v float64) float64 {
	return float64(int64(v*100+0.5)) / 100
}

// parseProcNetTCP extracts listening sockets (state 0A) from
// /proc/net/tcp{,6} content. Process attribution needs privileges this
// account may not have, so only addresses are reported.
func parseProcNetTCP(data string, v6 bool) []string {
	var out []string
	for _, line := range strings.Split(data, "\n")[1:] {
		f := strings.Fields(line)
		if len(f) < 4 || f[3] != "0A" {
			continue
		}
		addr, portHex, ok := strings.Cut(f[1], ":")
		if !ok {
			continue
		}
		port, err := strconv.ParseInt(portHex, 16, 32)
		if err != nil {
			continue
		}
		out = append(out, decodeHexAddr(addr, v6)+":"+strconv.FormatInt(port, 10))
	}
	return out
}

func decodeHexAddr(hexAddr string, v6 bool) string {
	if !v6 && len(hexAddr) == 8 {
		b := make([]byte, 4)
		for i := 0; i < 4; i++ {
			v, err := strconv.ParseUint(hexAddr[i*2:i*2+2], 16, 8)
			if err != nil {
				return hexAddr
			}
			b[3-i] = byte(v)
		}
		return fmt.Sprintf("%d.%d.%d.%d", b[0], b[1], b[2], b[3])
	}
	if v6 && len(hexAddr) == 32 {
		// Four little-endian 32-bit words.
		raw := make([]byte, 16)
		for w := 0; w < 4; w++ {
			for i := 0; i < 4; i++ {
				v, err := strconv.ParseUint(hexAddr[w*8+i*2:w*8+i*2+2], 16, 8)
				if err != nil {
					return hexAddr
				}
				raw[w*4+3-i] = byte(v)
			}
		}
		// Render via groups; full RFC 5952 compression is unnecessary here.
		groups := make([]string, 8)
		for i := 0; i < 8; i++ {
			groups[i] = strconv.FormatInt(int64(raw[i*2])<<8|int64(raw[i*2+1]), 16)
		}
		return "[" + strings.Join(groups, ":") + "]"
	}
	return hexAddr
}

func thermalZones() []map[string]any {
	out := []map[string]any{}
	dirs, err := filepath.Glob("/sys/class/thermal/thermal_zone*")
	if err != nil {
		return out
	}
	sort.Strings(dirs)
	for _, d := range dirs {
		if len(out) >= 8 {
			break
		}
		tempRaw, err := os.ReadFile(filepath.Join(d, "temp"))
		if err != nil {
			continue
		}
		milli, err := strconv.ParseInt(strings.TrimSpace(string(tempRaw)), 10, 64)
		if err != nil {
			continue
		}
		zoneType := ""
		if t, err := os.ReadFile(filepath.Join(d, "type")); err == nil {
			zoneType = strings.TrimSpace(string(t))
		}
		out = append(out, map[string]any{
			"zone": filepath.Base(d), "type": zoneType,
			"celsius": round2(float64(milli) / 1000),
		})
	}
	return out
}

func (r *Runtime) hostOverview(ctx context.Context) protocol.Result {
	if runtime.GOOS == "windows" {
		return r.hostOverviewWindows()
	}
	errs := map[string]string{}
	out := map[string]any{
		"hostname": r.hostname, "os": runtime.GOOS, "arch": runtime.GOARCH,
		"username": r.user.Username, "uid": os.Getuid(),
		"cpu_count": runtime.NumCPU(),
	}
	if data, err := os.ReadFile("/proc/uptime"); err == nil {
		if f := strings.Fields(string(data)); len(f) > 0 {
			if secs, err := strconv.ParseFloat(f[0], 64); err == nil {
				out["uptime_seconds"] = int64(secs)
			}
		}
	} else {
		errs["uptime"] = err.Error()
	}
	if data, err := os.ReadFile("/proc/loadavg"); err == nil {
		if one, five, fifteen, err := parseLoadavg(string(data)); err == nil {
			out["loadavg"] = map[string]any{"1m": one, "5m": five, "15m": fifteen}
		} else {
			errs["loadavg"] = err.Error()
		}
	} else {
		errs["loadavg"] = err.Error()
	}
	if data, err := os.ReadFile("/proc/meminfo"); err == nil {
		mem := parseMeminfo(string(data))
		total, avail := mem["MemTotal"], mem["MemAvailable"]
		out["memory"] = map[string]any{
			"total_bytes": total, "available_bytes": avail,
			"used_bytes": total - avail, "swap_total_bytes": mem["SwapTotal"],
			"swap_free_bytes": mem["SwapFree"],
		}
	} else {
		errs["memory"] = err.Error()
	}
	if disks, err := diskUsage(); err == nil {
		out["disks"] = disks
	} else {
		errs["disks"] = err.Error()
	}
	if byCPU, byMem, err := topProcesses(ctx); err == nil {
		out["top_by_cpu"] = byCPU
		out["top_by_memory"] = byMem
	} else {
		errs["processes"] = err.Error()
	}
	listening := []string{}
	for _, spec := range []struct {
		path string
		v6   bool
	}{{"/proc/net/tcp", false}, {"/proc/net/tcp6", true}} {
		if data, err := os.ReadFile(spec.path); err == nil {
			listening = append(listening, parseProcNetTCP(string(data), spec.v6)...)
		}
	}
	sort.Strings(listening)
	truncated := false
	if len(listening) > 50 {
		listening = listening[:50]
		truncated = true
	}
	out["listening_tcp"] = listening
	out["listening_tcp_truncated"] = truncated
	out["thermal"] = thermalZones()
	if stdout, stderr, err := runObserve(ctx, userEnv(), "systemctl", "--user", "list-units", "--state=failed", "--no-legend", "--plain", "--no-pager"); err == nil {
		failed := []string{}
		for _, line := range strings.Split(strings.TrimSpace(stdout), "\n") {
			if f := strings.Fields(line); len(f) > 0 {
				failed = append(failed, f[0])
			}
			if len(failed) >= 20 {
				break
			}
		}
		out["failed_user_units"] = failed
	} else {
		errs["failed_user_units"] = truncate(firstNonEmpty(stderr, err.Error()), 300)
	}
	if len(errs) > 0 {
		out["errors"] = errs
	}
	return protocol.JSONResult(out)
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// --- systemd user units ---

type UnitStatusInput struct {
	Name string `json:"name"`
}

type UnitLogsInput struct {
	Name  string `json:"name"`
	Lines int    `json:"lines"`
}

func parseShowOutput(data string) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(data, "\n") {
		if k, v, ok := strings.Cut(line, "="); ok {
			out[k] = v
		}
	}
	return out
}

func (r *Runtime) unitStatus(ctx context.Context, in UnitStatusInput) (protocol.Result, error) {
	if runtime.GOOS == "windows" {
		return protocol.JSONResult(map[string]any{"available": false, "unit": in.Name, "error": "systemd user units do not exist on Windows"}), nil
	}
	if err := validateUnitName(in.Name); err != nil {
		return protocol.Result{}, err
	}
	props := "Id,Description,LoadState,ActiveState,SubState,Result,ExecMainPID,ExecMainStatus,NRestarts,ActiveEnterTimestamp,UnitFileState"
	stdout, stderr, err := runObserve(ctx, userEnv(), "systemctl", "--user", "show", "--no-pager", "-p", props, in.Name)
	if err != nil && stdout == "" {
		return protocol.JSONResult(map[string]any{
			"available": false, "unit": in.Name,
			"error": truncate(firstNonEmpty(stderr, err.Error()), 500),
		}), nil
	}
	fields := parseShowOutput(stdout)
	out := map[string]any{"available": true, "unit": in.Name}
	for _, k := range []string{"Id", "Description", "LoadState", "ActiveState", "SubState", "Result", "ActiveEnterTimestamp", "UnitFileState"} {
		out[k] = fields[k]
	}
	for _, k := range []string{"ExecMainPID", "ExecMainStatus", "NRestarts"} {
		if n, err := strconv.Atoi(fields[k]); err == nil {
			out[k] = n
		} else {
			out[k] = fields[k]
		}
	}
	return protocol.JSONResult(out), nil
}

func (r *Runtime) unitLogs(ctx context.Context, in UnitLogsInput) (protocol.Result, error) {
	if runtime.GOOS == "windows" {
		return protocol.JSONResult(map[string]any{"available": false, "unit": in.Name, "error": "systemd journal does not exist on Windows"}), nil
	}
	if err := validateUnitName(in.Name); err != nil {
		return protocol.Result{}, err
	}
	lines := clampLines(in.Lines)
	stdout, stderr, err := runObserve(ctx, userEnv(), "journalctl", "--user", "-u", in.Name, "-n", strconv.Itoa(lines), "--no-pager", "-o", "short-iso")
	combined := stdout + stderr
	if err != nil || strings.Contains(combined, "No journal files were opened") || strings.Contains(combined, "insufficient permissions") {
		reason := truncate(firstNonEmpty(stderr, combined), 500)
		if err != nil && reason == "" {
			reason = err.Error()
		}
		return protocol.JSONResult(map[string]any{
			"available": false, "unit": in.Name,
			"error": reason,
			"hint":  "the agent account likely lacks systemd-journal group membership; logs are not faked",
		}), nil
	}
	return protocol.JSONResult(map[string]any{
		"available": true, "unit": in.Name,
		"lines": splitLogLines(stdout, lines),
	}), nil
}

// --- rootless docker (read-only) ---

type DockerLogsInput struct {
	Container string `json:"container"`
	Lines     int    `json:"lines"`
}

func dockerEnv() []string {
	env := userEnv()
	if os.Getenv("DOCKER_HOST") == "" {
		sock := filepath.Join(runtimeDir(), "docker.sock")
		if _, err := os.Stat(sock); err == nil {
			env = append(env, "DOCKER_HOST=unix://"+sock)
		}
	}
	return env
}

func dockerUnavailable(stderr string, err error) protocol.Result {
	reason := truncate(firstNonEmpty(stderr, errString(err)), 500)
	return protocol.JSONResult(map[string]any{"available": false, "error": reason})
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// parseDockerJSONLines parses newline-delimited JSON objects from
// `docker --format json` output, keeping only the named fields.
func parseDockerJSONLines(data string, fields []string, cap int) []map[string]any {
	out := []map[string]any{}
	for _, line := range strings.Split(data, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var raw map[string]any
		if err := json.Unmarshal([]byte(line), &raw); err != nil {
			continue
		}
		row := map[string]any{}
		for _, f := range fields {
			if v, ok := raw[f]; ok {
				if s, ok := v.(string); ok {
					row[f] = truncate(s, 300)
				} else {
					row[f] = v
				}
			}
		}
		out = append(out, row)
		if len(out) >= cap {
			break
		}
	}
	return out
}

func (r *Runtime) dockerPS(ctx context.Context) protocol.Result {
	if runtime.GOOS == "windows" {
		return protocol.JSONResult(map[string]any{"available": false, "error": "rootless Docker tools are Linux/WSL only; use exec_command for Docker Desktop"})
	}
	stdout, stderr, err := runObserve(ctx, dockerEnv(), "docker", "ps", "-a", "--format", "json")
	if err != nil {
		return dockerUnavailable(stderr, err)
	}
	containers := parseDockerJSONLines(stdout,
		[]string{"ID", "Names", "Image", "State", "Status", "Ports", "CreatedAt", "RunningFor"}, 50)
	return protocol.JSONResult(map[string]any{"available": true, "containers": containers})
}

func (r *Runtime) dockerLogs(ctx context.Context, in DockerLogsInput) (protocol.Result, error) {
	if runtime.GOOS == "windows" {
		return protocol.JSONResult(map[string]any{"available": false, "container": in.Container, "error": "rootless Docker tools are Linux/WSL only; use exec_command for Docker Desktop"}), nil
	}
	if err := validateContainerName(in.Container); err != nil {
		return protocol.Result{}, err
	}
	lines := clampLines(in.Lines)
	stdout, stderr, err := runObserve(ctx, dockerEnv(), "docker", "logs", "--tail", strconv.Itoa(lines), in.Container)
	if err != nil && stdout == "" && !strings.Contains(stderr, "\n") {
		return dockerUnavailable(stderr, err), nil
	}
	// docker logs writes container stderr to our stderr; both are log content.
	combined := stdout
	if stderr != "" {
		if combined != "" && !strings.HasSuffix(combined, "\n") {
			combined += "\n"
		}
		combined += stderr
	}
	return protocol.JSONResult(map[string]any{
		"available": true, "container": in.Container,
		"lines": splitLogLines(combined, lines),
	}), nil
}

func (r *Runtime) dockerStats(ctx context.Context) protocol.Result {
	if runtime.GOOS == "windows" {
		return protocol.JSONResult(map[string]any{"available": false, "error": "rootless Docker tools are Linux/WSL only; use exec_command for Docker Desktop"})
	}
	stdout, stderr, err := runObserve(ctx, dockerEnv(), "docker", "stats", "--no-stream", "--format", "json")
	if err != nil {
		return dockerUnavailable(stderr, err)
	}
	stats := parseDockerJSONLines(stdout,
		[]string{"ID", "Name", "CPUPerc", "MemUsage", "MemPerc", "NetIO", "BlockIO", "PIDs"}, 50)
	return protocol.JSONResult(map[string]any{"available": true, "stats": stats})
}
