// Package lsp manages local language-server child processes (gopls,
// basedpyright-langserver, and TypeScript 7 tsc --lsp) for diagnostics,
// code navigation, and safe rename planning.
//
// Security boundaries:
//   - allowed_roots is the real control: starting a language server on
//     a repository can execute build/plugin/analysis logic tied to that
//     tree. Roots are resolved through symlinks and matched by whole
//     path components; "/" and the user's home directory are always
//     refused. An empty Roots list disables everything.
//   - Network access for language server child processes is NOT blocked
//     (Linux unprivileged network namespaces are unavailable here);
//     offline environment variables (GOPROXY=off, npm_config_offline,
//     etc.) are best-effort only.
//   - Child environments are built from scratch (HOME, USER, LANG,
//     fixed PATH, plus per-language variables). No other parent
//     environment variable is inherited.
//   - Server binaries must be regular files after resolving symlinks,
//     owned by the current effective user or root, and not writable by
//     group or others. This is checked by Status and again at each
//     spawn.
//   - Memory limits use a transient systemd user scope (MemoryMax,
//     MemorySwapMax=0, TasksMax=256) on Linux when a test spawn proves
//     the kernel memory controller enforces it; otherwise a 5-second
//     RSS watchdog kills the process group at the cap. On non-Linux
//     Unix systems the watchdog uses ps; on Windows memory limiting is
//     best-effort / unavailable (LimitNone).
//   - This package never logs anything, never downloads or installs
//     language servers, never honours workspace/applyEdit, and Rename
//     writes nothing to disk (callers commit FileEdits via atomic_edit).
//   - Status starts and executes nothing; server versions come from
//     initialize serverInfo once an instance has run.
//   - Close is idempotent and terminal; a configuration change requires
//     a new Manager.
package lsp

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

const (
	defaultMaxInst     = 2
	minMaxInst         = 1
	maxMaxInst         = 4
	defaultIdle        = 600 * time.Second
	minIdle            = 60 * time.Second
	maxIdle            = 3600 * time.Second
	defaultMaxRSSMB    = 1536
	minMaxRSSMB        = 256
	maxMaxRSSMB        = 4096
	defaultStartLimit  = 30 * time.Second
	defaultReqLimit    = 30 * time.Second
	defaultDiagLimit   = 20 * time.Second
	defaultDiagFiles   = 2000
	defaultWatchdog    = 5 * time.Second
	defaultCrashWindow = 10 * time.Minute
)

// Manager owns language-server instances across allowed repositories.
// All exported methods are safe for concurrent use, including multiple
// callers targeting the same (root, language) instance.
type Manager struct {
	mu       sync.Mutex
	closed   bool
	closeCtx context.Context
	closeFn  context.CancelFunc

	roots     []string
	servers   map[string]string
	maxInst   int
	idle      time.Duration
	maxRSSMB  int
	configErr error

	cgroupOnce sync.Once
	cgroup     *cgroupRunner

	versions  map[string]string
	instances map[instanceKey]*instance

	reaperStarted bool
	reaperStop    chan struct{}
	reaperDone    chan struct{}
	cleanupWG     sync.WaitGroup

	// Unexported test hooks; zero values select production defaults.
	nowFn            func() time.Time
	startTimeout     time.Duration
	reqTimeout       time.Duration
	diagTimeout      time.Duration
	diagMaxFiles     int
	watchdogInterval time.Duration
	idleTick         time.Duration
	crashWindow      time.Duration
	forceWatchdog    bool
	maxRSSBytesHook  int64
	testArgs         func(lang string) []string
	testEnv          func(lang string) []string
}

// NewManager validates cfg and returns a Manager. Because the
// signature has no error return, any configuration error is stored
// and returned by every operation (and reported by Status). An empty
// Roots list disables all language-server starts.
func NewManager(cfg Config) *Manager {
	ctx, cancel := context.WithCancel(context.Background())
	m := &Manager{
		closeCtx:  ctx,
		closeFn:   cancel,
		servers:   map[string]string{},
		maxInst:   defaultMaxInst,
		idle:      defaultIdle,
		maxRSSMB:  defaultMaxRSSMB,
		versions:  map[string]string{},
		instances: map[instanceKey]*instance{},
	}

	if err := m.initConfig(cfg); err != nil {
		m.configErr = err
	}
	return m
}

func (m *Manager) initConfig(cfg Config) error {
	if cfg.MaxInst != 0 {
		if cfg.MaxInst < minMaxInst || cfg.MaxInst > maxMaxInst {
			return fmt.Errorf("lsp config: max_instances must be between %d and %d", minMaxInst, maxMaxInst)
		}
		m.maxInst = cfg.MaxInst
	}
	if cfg.Idle != 0 {
		if cfg.Idle < minIdle || cfg.Idle > maxIdle {
			return fmt.Errorf("lsp config: idle_timeout_seconds must be between %d and %d", int(minIdle/time.Second), int(maxIdle/time.Second))
		}
		m.idle = cfg.Idle
	}
	if cfg.MaxRSSMB != 0 {
		if cfg.MaxRSSMB < minMaxRSSMB || cfg.MaxRSSMB > maxMaxRSSMB {
			return fmt.Errorf("lsp config: max_rss_mb must be between %d and %d", minMaxRSSMB, maxMaxRSSMB)
		}
		m.maxRSSMB = cfg.MaxRSSMB
	}

	for lang, p := range cfg.Servers {
		if _, ok := languages[lang]; !ok {
			return fmt.Errorf("lsp config: unknown server language %q (allowed: go, python, typescript)", capString(lang, 40))
		}
		if p == "" {
			continue
		}
		if !filepath.IsAbs(p) {
			return fmt.Errorf("lsp config: server path for %s must be absolute", lang)
		}
		m.servers[lang] = p
	}

	seen := map[string]bool{}
	for _, r := range cfg.Roots {
		if r == "" {
			return errors.New("lsp config: allowed_roots contains an empty entry")
		}
		if !filepath.IsAbs(r) {
			return fmt.Errorf("lsp config: allowed_root %q must be an absolute path", r)
		}
		if isFilesystemRoot(r) {
			return fmt.Errorf("lsp config: allowed_root %q cannot be the filesystem root", r)
		}
		if isHomeDir(r) {
			return fmt.Errorf("lsp config: allowed_root %q cannot be the home directory itself", r)
		}
		resolved, err := filepath.EvalSymlinks(r)
		if err != nil {
			return fmt.Errorf("lsp config: allowed_root %q cannot be resolved: %w", r, err)
		}
		resolved = filepath.Clean(resolved)
		info, err := os.Stat(resolved)
		if err != nil {
			return fmt.Errorf("lsp config: allowed_root %q: %w", r, err)
		}
		if !info.IsDir() {
			return fmt.Errorf("lsp config: allowed_root %q is not a directory", r)
		}
		if isFilesystemRoot(resolved) {
			return fmt.Errorf("lsp config: allowed_root %q resolves to the filesystem root", r)
		}
		if isHomeDir(resolved) {
			return fmt.Errorf("lsp config: allowed_root %q resolves to the home directory itself", r)
		}
		if !seen[resolved] {
			seen[resolved] = true
			m.roots = append(m.roots, resolved)
		}
	}
	return nil
}

func (m *Manager) now() time.Time {
	if m.nowFn != nil {
		return m.nowFn()
	}
	return time.Now()
}

func (m *Manager) getStartTimeout() time.Duration {
	if m.startTimeout > 0 {
		return m.startTimeout
	}
	return defaultStartLimit
}

func (m *Manager) getReqTimeout() time.Duration {
	if m.reqTimeout > 0 {
		return m.reqTimeout
	}
	return defaultReqLimit
}

func (m *Manager) getDiagTimeout() time.Duration {
	if m.diagTimeout > 0 {
		return m.diagTimeout
	}
	return defaultDiagLimit
}

func (m *Manager) getDiagMaxFiles() int {
	if m.diagMaxFiles > 0 {
		return m.diagMaxFiles
	}
	return defaultDiagFiles
}

func (m *Manager) getWatchdogInterval() time.Duration {
	if m.watchdogInterval > 0 {
		return m.watchdogInterval
	}
	return defaultWatchdog
}

func (m *Manager) getIdleTick() time.Duration {
	if m.idleTick > 0 {
		return m.idleTick
	}
	tick := m.idle / 4
	if tick > 15*time.Second {
		tick = 15 * time.Second
	}
	if tick < time.Second {
		tick = time.Second
	}
	return tick
}

func (m *Manager) getCrashWindow() time.Duration {
	if m.crashWindow > 0 {
		return m.crashWindow
	}
	return defaultCrashWindow
}

func (m *Manager) getCgroup(capBytes int64) *cgroupRunner {
	m.cgroupOnce.Do(func() {
		m.cgroup = probeCgroup(capBytes)
	})
	return m.cgroup
}

// resolveAllowedRoot checks manager config/closed state and verifies
// that root resolves (through symlinks) to a directory inside one of
// the configured allowed_roots and never "/" or the home directory.
func (m *Manager) resolveAllowedRoot(root string) (string, error) {
	m.mu.Lock()
	closed := m.closed
	cfgErr := m.configErr
	roots := m.roots
	m.mu.Unlock()

	if closed {
		return "", errors.New("lsp manager is closed")
	}
	if cfgErr != nil {
		return "", cfgErr
	}
	if len(roots) == 0 {
		return "", errors.New("lsp is disabled: no allowed_roots configured")
	}
	if root == "" || !filepath.IsAbs(root) {
		return "", errors.New("repository root must be an absolute path")
	}
	resolved, err := filepath.EvalSymlinks(root)
	if err != nil {
		return "", fmt.Errorf("cannot resolve repository root: %w", err)
	}
	resolved = filepath.Clean(resolved)
	info, err := os.Stat(resolved)
	if err != nil || !info.IsDir() {
		return "", errors.New("repository root is not an existing directory")
	}
	if isFilesystemRoot(resolved) || isHomeDir(resolved) {
		return "", errors.New("refusing to start language server on filesystem root or home directory")
	}
	for _, allowed := range roots {
		if isWithinRoot(allowed, resolved) {
			return resolved, nil
		}
	}
	return "", fmt.Errorf("repository root %s is outside configured lsp.allowed_roots", resolved)
}

// Status reports configured languages and current instances without
// starting or executing any process.
func (m *Manager) Status(_ context.Context) Status {
	m.mu.Lock()
	defer m.mu.Unlock()

	st := Status{
		Enabled:            !m.closed && m.configErr == nil && len(m.roots) > 0,
		MaxInstances:       m.maxInst,
		IdleTimeoutSeconds: int(m.idle / time.Second),
		MaxRSSMB:           m.maxRSSMB,
		Languages:          make([]LanguageStatus, 0, len(languageNames)),
		Instances:          make([]InstanceStatus, 0, len(m.instances)),
	}
	if m.configErr != nil {
		st.ConfigError = m.configErr.Error()
	}

	for _, name := range languageNames {
		l := languages[name]
		p := m.servers[name]
		ls := LanguageStatus{
			Language:       name,
			Path:           p,
			Version:        m.versions[name],
			InstallCommand: l.install,
		}
		if p == "" {
			ls.Problem = "not configured"
		} else {
			bi := inspectBinary(p)
			ls.Present = bi.present
			ls.Usable = bi.problem == ""
			ls.Problem = bi.problem
		}
		st.Languages = append(st.Languages, ls)
	}

	now := m.now()
	keys := make([]instanceKey, 0, len(m.instances))
	for k := range m.instances {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].root != keys[j].root {
			return keys[i].root < keys[j].root
		}
		return keys[i].lang < keys[j].lang
	})

	for _, k := range keys {
		inst := m.instances[k]
		is := InstanceStatus{
			Root:        inst.root,
			Language:    inst.lang.name,
			State:       inst.state,
			Reason:      inst.reason,
			MemoryLimit: inst.memoryLimit,
			Restarts:    inst.restarts,
		}
		if inst.state == StateReady || inst.state == StateStarting {
			is.MemoryBytes = inst.currentRSS()
			if !inst.startedAt.IsZero() {
				if up := int64(now.Sub(inst.startedAt) / time.Second); up > 0 {
					is.UptimeSeconds = up
				}
			}
			if inst.proc != nil {
				is.Stderr = inst.proc.stderr.String()
			}
		} else {
			is.Stderr = inst.lastStderr
		}
		st.Instances = append(st.Instances, is)
	}
	return st
}

// acquire returns a ready instance for (root, l) with an in-flight
// lease that the caller must release via m.release(inst). Multiple
// concurrent callers for the same cold instance share one start.
func (m *Manager) acquire(ctx context.Context, root string, l *language) (*instance, error) {
	resolved, err := m.resolveAllowedRoot(root)
	if err != nil {
		return nil, err
	}
	key := instanceKey{root: resolved, lang: l.name}

	for {
		m.mu.Lock()
		if m.closed {
			m.mu.Unlock()
			return nil, errors.New("lsp manager is closed")
		}

		inst := m.instances[key]
		if inst != nil {
			switch inst.state {
			case StateFailed:
				reason := inst.reason
				m.mu.Unlock()
				return nil, fmt.Errorf("%s language server failed: %s", l.name, reason)
			case StateUnsupported:
				reason := inst.reason
				m.mu.Unlock()
				return nil, fmt.Errorf("%s language server unsupported: %s", l.name, reason)
			case StateReady:
				if inst.conn != nil && inst.conn.failure() == nil {
					inst.inFlight++
					inst.lastUsed = m.now()
					m.mu.Unlock()
					return inst, nil
				}
				// Underlying connection died before the EOF callback
				// transitioned state; transition it now and loop to
				// restart or enter failed state.
				var cause error
				if inst.conn != nil {
					cause = inst.conn.failure()
				}
				proc, conn, wdStop, wdDone := m.markCrashedLocked(inst, cause)
				if proc != nil {
					m.cleanupWG.Add(1)
				}
				m.mu.Unlock()
				if proc != nil {
					m.detachCleanup(inst, proc, conn, wdStop, wdDone)
				}
				continue
			case StateStarting:
				ch := inst.startDone
				inst.inFlight++
				m.mu.Unlock()
				select {
				case <-ch:
					m.mu.Lock()
					if inst.state == StateReady && inst.conn != nil && inst.conn.failure() == nil {
						inst.lastUsed = m.now()
						m.mu.Unlock()
						return inst, nil
					}
					inst.inFlight--
					err := inst.startErr
					if err == nil {
						err = errors.New("language server did not become ready")
					}
					m.mu.Unlock()
					return nil, err
				case <-ctx.Done():
					m.mu.Lock()
					inst.inFlight--
					m.mu.Unlock()
					return nil, ctx.Err()
				}
			}
		}

		// Cold or stopped: check server configuration and binary safety
		// before evicting any live instance.
		binPath := m.servers[l.name]
		if binPath == "" {
			m.mu.Unlock()
			return nil, fmt.Errorf("%s language server is not configured; install with: %s", l.name, l.install)
		}
		if bi := inspectBinary(binPath); bi.problem != "" {
			m.mu.Unlock()
			if !bi.present {
				return nil, fmt.Errorf("%s language server is not installed at %s; install with: %s", l.name, binPath, l.install)
			}
			return nil, fmt.Errorf("%s language server binary at %s refused: %s", l.name, binPath, bi.problem)
		}

		// Check crash loop if this instance previously crashed.
		now := m.now()
		if inst != nil && inst.crashed {
			inst.restartTimes = pruneTimes(inst.restartTimes, now.Add(-m.getCrashWindow()))
			if len(inst.restartTimes) >= maxRestartsInWindow {
				inst.state = StateFailed
				if inst.reason == "" {
					inst.reason = "crash loop: exceeded 3 restarts in 10 minutes"
				}
				reason := inst.reason
				m.mu.Unlock()
				return nil, fmt.Errorf("%s language server failed: %s", l.name, reason)
			}
		}

		// Enforce MaxInst: evict LRU idle live instance if at cap.
		live := 0
		var victim *instance
		for _, other := range m.instances {
			if other.state == StateReady || other.state == StateStarting {
				live++
				if other.state == StateReady && other.inFlight == 0 {
					if victim == nil || other.lastUsed.Before(victim.lastUsed) {
						victim = other
					}
				}
			}
		}
		var vProc *process
		var vConn *rpcConn
		var vWDStop, vWDDone chan struct{}
		if live >= m.maxInst {
			if victim == nil {
				m.mu.Unlock()
				return nil, fmt.Errorf("all %d language server instances are busy; wait and retry", m.maxInst)
			}
			vProc, vConn, vWDStop, vWDDone = m.detachForStopLocked(victim, "evicted (LRU)")
		}

		if inst == nil {
			inst = newInstance(m, resolved, l)
			m.instances[key] = inst
		}
		if inst.crashed {
			inst.restarts++
			inst.restartTimes = append(inst.restartTimes, now)
			inst.crashed = false
		}
		inst.state = StateStarting
		inst.reason = ""
		inst.startErr = nil
		inst.startDone = make(chan struct{})
		inst.startedAt = now
		inst.lastUsed = now
		inst.inFlight++
		inst.stopping = false
		// Reset session-scoped state on every fresh start.
		inst.snap = nil
		inst.openDocs = map[string]*openDoc{}
		inst.openSeq = 0
		inst.hasBaseline = false
		inst.baseline = nil
		inst.pubMu.Lock()
		inst.pubDiags = map[string]pubDiagEntry{}
		inst.pubMu.Unlock()

		if vProc != nil {
			m.cleanupWG.Add(1)
		}
		m.ensureReaperLocked()
		startCh := inst.startDone
		m.mu.Unlock()

		// Stop any evicted victim synchronously before spawning so we
		// free its memory before starting the new server.
		if vProc != nil {
			stderr := stopHandle(vProc, vConn, vWDStop, vWDDone, true)
			m.mu.Lock()
			victim.lastStderr = stderr
			m.mu.Unlock()
			m.cleanupWG.Done()
		}

		// Run the start in a dedicated goroutine so cancelling this
		// caller's ctx does not abort a start shared with other waiters.
		go m.finishStart(inst, binPath, startCh)

		select {
		case <-startCh:
			m.mu.Lock()
			if inst.state == StateReady && inst.conn != nil && inst.conn.failure() == nil {
				inst.lastUsed = m.now()
				m.mu.Unlock()
				return inst, nil
			}
			inst.inFlight--
			err := inst.startErr
			if err == nil {
				err = errors.New("language server did not become ready")
			}
			m.mu.Unlock()
			return nil, err
		case <-ctx.Done():
			m.mu.Lock()
			inst.inFlight--
			m.mu.Unlock()
			return nil, ctx.Err()
		}
	}
}

func (m *Manager) finishStart(inst *instance, binPath string, startCh chan struct{}) {
	defer close(startCh)

	m.mu.Lock()
	if m.closed {
		inst.state = StateStopped
		inst.reason = "manager closed"
		inst.startErr = errors.New("lsp manager is closed")
		m.mu.Unlock()
		return
	}
	m.mu.Unlock()

	proc, conn, wdStop, wdDone, memLimit, enc, version, unsupReason, err := inst.startProcessAndInit(binPath)

	if err == nil {
		// Check whether the server died in the window between
		// initialized returning and installing it as Ready.
		dead := conn.failure() != nil
		if !dead {
			select {
			case <-proc.exited:
				dead = true
			default:
			}
		}
		if dead {
			stderr := stopHandle(proc, conn, wdStop, wdDone, false)
			m.mu.Lock()
			inst.lastStderr = stderr
			m.mu.Unlock()
			proc, conn, wdStop, wdDone = nil, nil, nil, nil
			err = errServerExited
		}
	}

	m.mu.Lock()
	if version != "" {
		m.versions[inst.lang.name] = version
	}
	inst.memoryLimit = memLimit

	if m.closed {
		inst.state = StateStopped
		inst.reason = "manager closed"
		inst.startErr = errors.New("lsp manager is closed")
		m.mu.Unlock()
		if proc != nil {
			stopHandle(proc, conn, wdStop, wdDone, false)
		}
		return
	}

	if err != nil {
		inst.startErr = err
		if unsupReason != "" {
			inst.state = StateUnsupported
			inst.reason = unsupReason
			inst.crashed = false
		} else {
			inst.crashed = true
			now := m.now()
			inst.restartTimes = pruneTimes(inst.restartTimes, now.Add(-m.getCrashWindow()))
			if len(inst.restartTimes) >= maxRestartsInWindow {
				inst.state = StateFailed
				inst.reason = "crash loop (3 restarts in 10m): " + err.Error()
			} else {
				inst.state = StateStopped
				inst.reason = err.Error()
			}
		}
		m.mu.Unlock()
		return
	}

	inst.proc = proc
	inst.conn = conn
	inst.wdStop = wdStop
	inst.wdDone = wdDone
	inst.enc = enc
	inst.state = StateReady
	inst.reason = ""
	inst.startedAt = m.now()
	inst.lastUsed = inst.startedAt
	m.mu.Unlock()
}

func (m *Manager) release(inst *instance) {
	m.mu.Lock()
	if inst.inFlight > 0 {
		inst.inFlight--
	}
	inst.lastUsed = m.now()
	m.mu.Unlock()
}

func (m *Manager) onInstanceUnexpectedExit(inst *instance, proc *process, cause error) {
	m.mu.Lock()
	if m.closed || inst.stopping || inst.proc != proc || inst.state != StateReady {
		m.mu.Unlock()
		return
	}
	p, conn, wdStop, wdDone := m.markCrashedLocked(inst, cause)
	if p != nil {
		m.cleanupWG.Add(1)
	}
	m.mu.Unlock()
	if p != nil {
		m.detachCleanup(inst, p, conn, wdStop, wdDone)
	}
}

func (m *Manager) markCrashedLocked(inst *instance, cause error) (*process, *rpcConn, chan struct{}, chan struct{}) {
	proc := inst.proc
	conn := inst.conn
	wdStop := inst.wdStop
	wdDone := inst.wdDone
	inst.proc = nil
	inst.conn = nil
	inst.wdStop = nil
	inst.wdDone = nil
	if proc != nil {
		inst.lastStderr = proc.stderr.String()
	}
	reason := "language server exited unexpectedly"
	if inst.killedByOOM.Load() {
		reason = "memory limit exceeded (watchdog)"
	} else if cause != nil {
		reason = cause.Error()
	}
	inst.crashed = true
	now := m.now()
	inst.restartTimes = pruneTimes(inst.restartTimes, now.Add(-m.getCrashWindow()))
	if len(inst.restartTimes) >= maxRestartsInWindow {
		inst.state = StateFailed
		inst.reason = "crash loop (3 restarts in 10m): " + reason
	} else {
		inst.state = StateStopped
		inst.reason = reason
	}
	return proc, conn, wdStop, wdDone
}

func (m *Manager) detachForStopLocked(inst *instance, reason string) (*process, *rpcConn, chan struct{}, chan struct{}) {
	inst.stopping = true
	inst.crashed = false
	inst.state = StateStopped
	inst.reason = reason
	proc := inst.proc
	conn := inst.conn
	wdStop := inst.wdStop
	wdDone := inst.wdDone
	inst.proc = nil
	inst.conn = nil
	inst.wdStop = nil
	inst.wdDone = nil
	if proc != nil {
		inst.lastStderr = proc.stderr.String()
	}
	return proc, conn, wdStop, wdDone
}

// detachCleanup stops and reaps a detached crashed process in the
// background. The caller must have called m.cleanupWG.Add(1) while
// still holding m.mu so Close() cannot race with Add or return before
// the process is reaped.
func (m *Manager) detachCleanup(inst *instance, proc *process, conn *rpcConn, wdStop, wdDone chan struct{}) {
	go func() {
		defer m.cleanupWG.Done()
		stderr := stopHandle(proc, conn, wdStop, wdDone, false)
		m.mu.Lock()
		if stderr != "" {
			inst.lastStderr = stderr
		}
		m.mu.Unlock()
	}()
}

func (m *Manager) ensureReaperLocked() {
	if m.reaperStarted {
		return
	}
	m.reaperStarted = true
	m.reaperStop = make(chan struct{})
	m.reaperDone = make(chan struct{})
	tick := m.getIdleTick()
	go func(stopCh, doneCh chan struct{}) {
		defer close(doneCh)
		t := time.NewTicker(tick)
		defer t.Stop()
		for {
			select {
			case <-stopCh:
				return
			case <-t.C:
				m.reapIdle()
			}
		}
	}(m.reaperStop, m.reaperDone)
}

func (m *Manager) reapIdle() {
	type victim struct {
		inst   *instance
		proc   *process
		conn   *rpcConn
		wdStop chan struct{}
		wdDone chan struct{}
	}
	var victims []victim

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	now := m.now()
	for _, inst := range m.instances {
		if inst.state == StateReady && inst.inFlight == 0 && now.Sub(inst.lastUsed) >= m.idle {
			p, c, ws, wd := m.detachForStopLocked(inst, "idle timeout")
			if p != nil {
				victims = append(victims, victim{inst: inst, proc: p, conn: c, wdStop: ws, wdDone: wd})
			}
		}
	}
	m.mu.Unlock()

	for _, v := range victims {
		stderr := stopHandle(v.proc, v.conn, v.wdStop, v.wdDone, true)
		m.mu.Lock()
		if stderr != "" {
			v.inst.lastStderr = stderr
		}
		m.mu.Unlock()
	}
}

// Close stops every running language server, waits for all child
// processes to be reaped, and refuses future operations. It is
// idempotent and terminal.
func (m *Manager) Close() {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	m.closed = true
	m.closeFn()
	reaperStop := m.reaperStop
	reaperDone := m.reaperDone

	type handle struct {
		inst    *instance
		proc    *process
		conn    *rpcConn
		wdStop  chan struct{}
		wdDone  chan struct{}
		startCh chan struct{}
	}
	var handles []handle
	for _, inst := range m.instances {
		var startCh chan struct{}
		if inst.state == StateStarting {
			startCh = inst.startDone
		}
		p, c, ws, wd := m.detachForStopLocked(inst, "manager closed")
		if p != nil || startCh != nil {
			handles = append(handles, handle{inst: inst, proc: p, conn: c, wdStop: ws, wdDone: wd, startCh: startCh})
		}
	}
	m.mu.Unlock()

	if reaperStop != nil {
		close(reaperStop)
		<-reaperDone
	}

	var wg sync.WaitGroup
	for _, h := range handles {
		h := h
		wg.Add(1)
		go func() {
			defer wg.Done()
			if h.startCh != nil {
				<-h.startCh
			}
			if h.proc != nil {
				stderr := stopHandle(h.proc, h.conn, h.wdStop, h.wdDone, true)
				m.mu.Lock()
				if stderr != "" {
					h.inst.lastStderr = stderr
				}
				m.mu.Unlock()
			}
		}()
	}
	wg.Wait()
	m.cleanupWG.Wait()
}

func pruneTimes(ts []time.Time, cutoff time.Time) []time.Time {
	out := ts[:0]
	for _, t := range ts {
		if !t.Before(cutoff) {
			out = append(out, t)
		}
	}
	return out
}
