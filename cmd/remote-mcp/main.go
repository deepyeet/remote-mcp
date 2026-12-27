// remote-mcp: native MCP tools for one OS account, served as its own
// tailnet node via tsnet. Forked from soren-labs/rmc (MIT) at fa0d4cb;
// Hub/node/OAuth/Cloudflare/auto-update were deleted, not disabled.
package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/deepyeet/remote-mcp/internal/docpack"
	"github.com/deepyeet/remote-mcp/internal/host"
	"github.com/deepyeet/remote-mcp/internal/mcpserver"
	"github.com/deepyeet/remote-mcp/internal/pack"
	"github.com/deepyeet/remote-mcp/internal/protocol"
	"github.com/deepyeet/remote-mcp/internal/server"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"tailscale.com/envknob"
	"tailscale.com/tsnet"
)

func main() {
	log.SetFlags(log.LstdFlags | log.LUTC)
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "gen-token":
			genToken()
			return
		case "hash-token":
			hashToken()
			return
		case "version":
			fmt.Println("remote-mcp", protocol.Version)
			return
		}
	}
	if err := run(); err != nil {
		log.Fatalf("remote-mcp: %v", err)
	}
}

// genToken prints a fresh bearer token and its SHA-256 hash once. Run it
// yourself: put the token in the credential vault, the hash in config.json.
func genToken() {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		log.Fatal(err)
	}
	token := base64.RawURLEncoding.EncodeToString(buf)
	sum := sha256.Sum256([]byte(token))
	fmt.Printf("token (vault only, never on the host): %s\ntoken_sha256 (config.json): %s\n", token, hex.EncodeToString(sum[:]))
}

// hashToken reads a token from stdin and prints its SHA-256 hex.
func hashToken() {
	data, err := io.ReadAll(io.LimitReader(os.Stdin, 4096))
	if err != nil {
		log.Fatal(err)
	}
	sum := sha256.Sum256([]byte(strings.TrimSpace(string(data))))
	fmt.Println(hex.EncodeToString(sum[:]))
}

func defaultStateDir() string {
	if runtime.GOOS == "windows" {
		if x := os.Getenv("LOCALAPPDATA"); x != "" {
			return filepath.Join(x, "remote-mcp", "state")
		}
	}
	if x := os.Getenv("XDG_STATE_HOME"); x != "" {
		return filepath.Join(x, "remote-mcp")
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".local", "state", "remote-mcp")
}

func defaultConfigPath() string {
	if runtime.GOOS == "windows" {
		if x := os.Getenv("LOCALAPPDATA"); x != "" {
			return filepath.Join(x, "remote-mcp", "config.json")
		}
	}
	if x := os.Getenv("XDG_CONFIG_HOME"); x != "" {
		return filepath.Join(x, "remote-mcp", "config.json")
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".config", "remote-mcp", "config.json")
}

// ensureEnv fills defaults exec children need under a user service:
// HOME, PATH, and XDG_RUNTIME_DIR (rootless Docker, systemctl --user).
func ensureEnv() {
	if runtime.GOOS == "windows" {
		if os.Getenv("HOME") == "" {
			if u, err := user.Current(); err == nil {
				os.Setenv("HOME", u.HomeDir)
			}
		}
		return
	}
	if os.Getenv("HOME") == "" {
		if u, err := user.Current(); err == nil {
			os.Setenv("HOME", u.HomeDir)
		}
	}
	if os.Getenv("PATH") == "" {
		os.Setenv("PATH", "/usr/local/bin:/usr/bin:/bin")
	}
	if home := os.Getenv("HOME"); home != "" && !strings.Contains(os.Getenv("PATH"), home+"/.local/bin") {
		os.Setenv("PATH", home+"/.local/bin:"+os.Getenv("PATH"))
	}
	if os.Getenv("XDG_RUNTIME_DIR") == "" {
		dir := fmt.Sprintf("/run/user/%d", os.Getuid())
		if fi, err := os.Stat(dir); err == nil && fi.IsDir() {
			os.Setenv("XDG_RUNTIME_DIR", dir)
		}
	}
	if os.Getenv("DBUS_SESSION_BUS_ADDRESS") == "" && os.Getenv("XDG_RUNTIME_DIR") != "" {
		bus := filepath.Join(os.Getenv("XDG_RUNTIME_DIR"), "bus")
		if _, err := os.Stat(bus); err == nil {
			os.Setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path="+bus)
		}
	}
	if os.Getenv("SHELL") == "" {
		os.Setenv("SHELL", "/bin/bash")
	}
}

type whoIsAdapter struct{ srv *tsnet.Server }

func (a whoIsAdapter) WhoIs(ctx context.Context, remoteAddr string) (*server.Caller, error) {
	lc, err := a.srv.LocalClient()
	if err != nil {
		return nil, err
	}
	resp, err := lc.WhoIs(ctx, remoteAddr)
	if err != nil {
		return nil, err
	}
	caller := &server.Caller{}
	if resp.Node != nil {
		caller.NodeName = strings.TrimSuffix(resp.Node.Name, ".")
		caller.Tags = resp.Node.Tags
	}
	if resp.UserProfile != nil {
		caller.UserLogin = resp.UserProfile.LoginName
	}
	return caller, nil
}

func run() error {
	configPath := flag.String("config", defaultConfigPath(), "path to config.json (0600)")
	listen := flag.String("listen", "", "loopback test mode: listen on 127.0.0.1:PORT instead of tsnet (WhoIs check disabled)")
	hostname := flag.String("hostname", "remote-mcp", "tsnet node hostname")
	stateDir := flag.String("state-dir", defaultStateDir(), "tsnet state directory")
	tags := flag.String("tags", "", "comma-separated tags to advertise, e.g. tag:remote-mcp")
	flag.Parse()
	if flag.NArg() > 0 {
		return fmt.Errorf("unexpected arguments: %v", flag.Args())
	}

	ensureEnv()
	cfg, err := server.LoadConfigForInstance(*configPath, *stateDir)
	if err != nil {
		return err
	}
	audit, err := server.OpenAudit(cfg.AuditLog)
	if err != nil {
		return err
	}
	defer audit.Close()

	runtime, err := host.New()
	if err != nil {
		return err
	}
	defer runtime.Close()
	if err := runtime.SetDisabledTools(cfg.DisabledTools, pack.Names()...); err != nil {
		return err
	}
	if len(cfg.DisabledTools) > 0 {
		log.Printf("disabled_tools: %v", cfg.DisabledTools)
	}
	features := host.Features{
		CodeIndex: cfg.CodeIndex.Enabled,
		LSP:       cfg.LSP.Enabled,
	}
	if cfg.LSP.Enabled {
		features.LSPConfig = cfg.LSP.ToManagerConfig()
	}
	runtime.SetFeatures(features)
	if cfg.CodeIndex.Enabled {
		log.Printf("code_index: enabled (code_search, in-memory)")
	}
	if cfg.LSP.Enabled {
		log.Printf("lsp: enabled (allowed_roots=%d)", len(cfg.LSP.AllowedRoots))
	}
	disabled := map[string]bool{}
	for _, name := range cfg.DisabledTools {
		disabled[name] = true
	}
	var dp *docpack.Pack
	if cfg.DocumentPackEnabled() {
		if !pack.Available() {
			return fmt.Errorf("document_pack is not available on this OS")
		}
		if err := pack.Validate(); err != nil {
			return err
		}
		p := cfg.DocumentPack
		dp, err = docpack.Open(docpack.Config{
			DeploymentProfile:  p.DeploymentProfile,
			ArtifactVisibility: p.ArtifactVisibility,
			WorkerSocket:       p.WorkerSocket,
			DocstoreDir:        p.DocstoreDir,
			AllowedRoots:       p.AllowedRoots,
			ExportRoots:        p.ExportRoots,
			AllowHardlinks:     p.AllowHardlinks,
			PasswordRefsFile:   p.PasswordRefsFile,
			MaxInputBytes:      p.MaxInputBytes,
			MaxDocstoreBytes:   p.MaxDocstoreBytes,
			MaxPrincipalBytes:  p.MaxPrincipalBytes,
			MaxJobOutputBytes:  p.MaxJobOutputBytes,
			ReadCacheTTLMin:    p.ReadCacheTTLMin,
			EphemeralTTLMin:    p.EphemeralTTLMin,
			DerivativeTTLHours: p.DerivativeTTLHours,
			JobTTLHours:        p.JobTTLHours,
			HeavySlots:         p.HeavySlots,
			LightSlots:         p.LightSlots,
			MaxLightQueue:      p.MaxLightQueue,
			MaxHeavyQueue:      p.MaxHeavyQueue,
			SyncTimeoutMs:      p.SyncTimeoutMs,
			MaxWaitMs:          p.MaxWaitMs,
			Policy: docpack.RouterPolicy{
				AllowGhostscriptFallback: p.AllowGhostscriptFallback,
				EnableDocling:            p.EnableDocling,
				EnableMineru:             p.EnableMineru,
				EnableSemanticSearch:     p.EnableSemanticSearch,
				EnableURLFetch:           p.EnableURLFetch,
			},
			DisabledTools: disabled,
			Audit:         audit.Event,
		})
		if err != nil {
			return err
		}
		defer dp.Close()
		log.Printf("document_pack: profile=%s read_tools=%d full_tools=%d",
			cfg.DeploymentProfile(),
			len(pack.ToolsFor(protocol.AccessRead, disabled)),
			len(pack.ToolsFor(protocol.AccessFull, disabled)))
	}

	knownHostTools := map[string]bool{}
	for _, t := range runtime.Tools() {
		knownHostTools[t.Name] = true
	}

	call := func(ctx context.Context, principal, tool string, args json.RawMessage) (protocol.Result, error) {
		start := time.Now()
		var result protocol.Result
		var err error
		isDoc := pack.IsDocumentTool(tool)
		knownTool := isDoc || knownHostTools[tool]
		if isDoc {
			// Dispatch-side enforcement, behind registration
			// filtering and the mcpserver handler check:
			// disabled_tools wins over access, access is
			// re-resolved from the authenticated context.
			switch {
			case !cfg.DocumentPackEnabled() || dp == nil:
				result = protocol.ErrorResult("worker_unavailable",
					"document pack is not enabled on this instance",
					"Enable document_pack in config to use document tools.", "enable_document_pack")
			case disabled[tool]:
				result = protocol.ErrorResult("validation_failed",
					"requested tool is disabled on this instance",
					"disabled_tools removes this tool for every principal.", "list_tools")
			default:
				result, err = dp.Call(ctx, principal, mcpserver.DocumentAccess(ctx), tool, args)
			}
		} else if !knownHostTools[tool] {
			result = protocol.ErrorResult("validation_failed",
				"unknown tool requested",
				"Call tools/list for the tools available to this principal.", "list_tools")
		} else {
			result, err = runtime.Call(ctx, principal, tool, args)
		}
		fields := map[string]any{
			"principal":   principal,
			"tool":        server.SanitizeAuditToolName(tool, knownTool),
			"duration_ms": time.Since(start).Milliseconds(),
			"ok":          err == nil && !result.IsError(),
		}
		if isDoc || !knownTool {
			// B1 / C-A2 / M-20: document and unknown tools use strict
			// allowlisted doc-arg redaction and log ONLY structured
			// error_code, never raw error prose or unknown tool names.
			fields["args"] = server.SummarizeDocumentArgsForTool(tool, args)
			if err != nil {
				fields["error_code"] = "worker_crashed"
			} else if result.StructError != nil {
				fields["error_code"] = server.SanitizeAuditErrorCode(result.StructError.ErrorCode)
			} else if result.Error != "" {
				fields["error_code"] = "validation_failed"
			}
		} else {
			fields["args"] = server.SummarizeArgs(tool, args)
			if err != nil {
				fields["error"] = err.Error()
			} else if result.StructError != nil {
				fields["error_code"] = server.SanitizeAuditErrorCode(result.StructError.ErrorCode)
			} else if result.Error != "" {
				fields["error"] = result.Error
			}
		}
		audit.Event("tool_call", fields)
		return result, err
	}
	// One MCP server per document-access level, prebuilt before
	// listening. getServer runs per new session with the
	// authenticated request, so a session's tool surface is fixed
	// by its creator's access; the session binder stops another
	// principal reusing that session. Building lazily under a
	// mutex meant a registration panic in mcpserver.New (bad tool
	// schema) surfaced per initialize request inside the SDK
	// handler, instead of failing startup; here a
	// panic is recovered into a startup error and the request
	// path is a plain map lookup with no lock to hold or leak.
	// U4.2 extensions exist only with the document pack: a
	// pack-disabled instance (pi-node-2) advertises no resources,
	// prompts or tasks surface at all.
	var extensions mcpserver.ExtensionBackend
	if dp != nil {
		extensions = dp
	}
	servers, err := buildAccessServers(
		func(access protocol.DocumentAccess) []protocol.Tool {
			tools := runtime.Tools()
			if cfg.DocumentPackEnabled() {
				tools = append(tools, pack.ToolsFor(access, disabled)...)
			}
			return tools
		}, call, extensions, audit.Event)
	if err != nil {
		return err
	}
	serverFor := func(access protocol.DocumentAccess) *mcp.Server {
		if srv, ok := servers[access]; ok {
			return srv
		}
		return servers[protocol.AccessOff]
	}
	// SessionTimeout closes idle SDK sessions on the same clock the
	// binder expires bindings; without it abandoned sessions (and
	// their bindings) accumulate to the cap and never free it.
	handler := mcp.NewStreamableHTTPHandler(func(r *http.Request) *mcp.Server {
		return serverFor(mcpserver.DocumentAccess(r.Context()))
	}, &mcp.StreamableHTTPOptions{SessionTimeout: server.SessionIdleTimeout})
	binder := server.NewSessionBinder()

	var ln net.Listener
	var checker server.WhoIsChecker
	if *listen != "" {
		hostPart, _, err := net.SplitHostPort(*listen)
		if err != nil {
			return fmt.Errorf("--listen: %w", err)
		}
		ip := net.ParseIP(hostPart)
		if ip == nil || !ip.IsLoopback() {
			return fmt.Errorf("--listen must be a loopback address, got %q", *listen)
		}
		ln, err = net.Listen("tcp", *listen)
		if err != nil {
			return err
		}
		log.Printf("WARNING: loopback test mode on %s — WhoIs caller check DISABLED, bearer token still required", *listen)
	} else {
		if err := os.MkdirAll(*stateDir, 0o700); err != nil {
			return err
		}
		envknob.SetNoLogsNoSupport()
		ts := &tsnet.Server{
			Hostname: *hostname,
			Dir:      filepath.Join(*stateDir, "tsnet"),
			// Pin the coordination server: never honor TS_CONTROL_URL
			// or OAuth client env fallbacks from the service env.
			ControlURL: "https://controlplane.tailscale.com",
			// AuthKey from TS_AUTHKEY env on first enrollment only;
			// afterwards node keys persist in Dir.
			AuthKey:   os.Getenv("TS_AUTHKEY"),
			Ephemeral: false,
			Logf:      log.Printf,
		}
		if *tags != "" {
			ts.AdvertiseTags = strings.Split(*tags, ",")
		}
		if err := ts.Start(); err != nil {
			return fmt.Errorf("tsnet start: %w", err)
		}
		defer ts.Close()
		// Enrollment secrets must not leak into exec children.
		for _, k := range []string{"TS_AUTHKEY", "TS_AUTH_KEY", "TS_CLIENT_SECRET", "TS_CLIENT_ID", "TS_ID_TOKEN", "TS_AUDIENCE", "TS_CONTROL_URL"} {
			os.Unsetenv(k)
		}
		upCtx, cancelUp := context.WithTimeout(context.Background(), 90*time.Second)
		_, err = ts.Up(upCtx)
		cancelUp()
		if err != nil {
			return fmt.Errorf("tsnet up (enrollment incomplete or key expired?): %w", err)
		}
		ln, err = ts.ListenTLS("tcp", ":443")
		if err != nil {
			return fmt.Errorf("tsnet ListenTLS: %w", err)
		}
		checker = whoIsAdapter{srv: ts}
		log.Printf("tsnet node %q listening on :443 (TLS), state %s", *hostname, ts.Dir)
	}

	mux := http.NewServeMux()
	mux.Handle("/mcp", server.Auth(cfg, checker, audit, binder.Wrap(audit, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, protocol.MaxMessageBytes)
		handler.ServeHTTP(w, r)
	}))))
	if dp != nil {
		mux.Handle("/docstore/v1/", server.Auth(cfg, checker, audit, dp.TransferHandler()))
	}
	if cfg.DesktopSocket != "" {
		mux.Handle("/desktop/", server.Auth(cfg, checker, audit,
			server.DesktopProxy(cfg.DesktopSocket, audit)))
	}
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		// Unauthenticated liveness only; reveals nothing but up/down.
		w.WriteHeader(http.StatusOK)
		io.WriteString(w, "ok\n")
	})

	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		srv.Shutdown(shutdownCtx)
	}()
	audit.Event("startup", map[string]any{"hostname": *hostname, "loopback": *listen != "", "uid": strconv.Itoa(os.Getuid())})
	if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
		return err
	}
	return nil
}

// buildAccessServers builds the MCP server for every document
// access level, converting a registration panic in mcpserver.New
// into an error so run fails startup cleanly instead of the first
// initialize request panicking inside the SDK handler.
func buildAccessServers(
	toolsFor func(protocol.DocumentAccess) []protocol.Tool,
	call func(ctx context.Context, principal, tool string, args json.RawMessage) (protocol.Result, error),
	extensions mcpserver.ExtensionBackend,
	audit func(event string, fields map[string]any),
) (servers map[protocol.DocumentAccess]*mcp.Server, err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			servers = nil
			err = fmt.Errorf("build MCP servers: %v", recovered)
		}
	}()
	servers = map[protocol.DocumentAccess]*mcp.Server{}
	for _, access := range []protocol.DocumentAccess{
		protocol.AccessOff, protocol.AccessRead, protocol.AccessFull,
	} {
		servers[access] = mcpserver.New(mcpserver.Options{
			Tools: toolsFor(access), Call: call,
			Extensions: extensions, Access: access, Audit: audit,
		})
	}
	return servers, nil
}
