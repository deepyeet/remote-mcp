package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/deepyeet/remote-mcp/internal/mcpserver"
	"github.com/deepyeet/remote-mcp/internal/protocol"
)

const testToken = "test-token-test-token-test-token-0123456789"

// tempDir0700 returns a t.TempDir() tightened to 0700 so tests exercising
// checkParentSafety / OpenAudit / LoadConfig pass reliably under umask 0002
// without weakening production parent-directory checks.
func tempDir0700(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func writeConfig(t *testing.T, perm os.FileMode, mutate func(map[string]any)) string {
	t.Helper()
	sum := sha256.Sum256([]byte(testToken))
	cfg := map[string]any{
		"token_sha256":    hex.EncodeToString(sum[:]),
		"allowed_callers": []string{"node:client-node.example.ts.net", "tag:agent"},
	}
	if mutate != nil {
		mutate(cfg)
	}
	data, _ := json.Marshal(cfg)
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, data, perm); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, perm); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadConfigFailClosed(t *testing.T) {
	if _, err := LoadConfig(writeConfig(t, 0o600, nil)); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	if _, err := LoadConfig(writeConfig(t, 0o644, nil)); err == nil {
		t.Fatal("0644 config accepted")
	}
	if _, err := LoadConfig(filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Fatal("missing config accepted")
	}
	if _, err := LoadConfig(writeConfig(t, 0o600, func(c map[string]any) { c["token_sha256"] = "zz" })); err == nil {
		t.Fatal("bad hash accepted")
	}
	if _, err := LoadConfig(writeConfig(t, 0o600, func(c map[string]any) { c["allowed_callers"] = []string{} })); err == nil {
		t.Fatal("empty allowed_callers accepted")
	}
	if _, err := LoadConfig(writeConfig(t, 0o600, func(c map[string]any) { c["allowed_callers"] = []string{"everyone"} })); err == nil {
		t.Fatal("unqualified caller accepted")
	}
	if _, err := LoadConfig(writeConfig(t, 0o600, func(c map[string]any) { c["surprise"] = true })); err == nil {
		t.Fatal("unknown field accepted")
	}
	// code_index: absent means disabled; enabled parses; a typo'd
	// sub-field fails startup instead of silently staying off.
	cfg, err := LoadConfig(writeConfig(t, 0o600, nil))
	if err != nil || cfg.CodeIndex.Enabled {
		t.Fatalf("absent code_index: enabled=%v err=%v", cfg.CodeIndex.Enabled, err)
	}
	cfg, err = LoadConfig(writeConfig(t, 0o600, func(c map[string]any) {
		c["code_index"] = map[string]any{"enabled": true}
	}))
	if err != nil || !cfg.CodeIndex.Enabled {
		t.Fatalf("code_index enabled: %v %v", cfg, err)
	}
	if _, err := LoadConfig(writeConfig(t, 0o600, func(c map[string]any) {
		c["code_index"] = map[string]any{"enabeld": true}
	})); err == nil {
		t.Fatal("code_index typo field accepted")
	}

	// lsp config fail-closed validation (PLAN2-OPUS 4.4).
	validRoot := t.TempDir()
	homeDir, _ := os.UserHomeDir()
	missingBin := filepath.Join(t.TempDir(), "no-such-gopls")

	// Disabled with empty roots and missing server binary is valid.
	cfg, err = LoadConfig(writeConfig(t, 0o600, func(c map[string]any) {
		c["lsp"] = map[string]any{
			"enabled":              false,
			"allowed_roots":        []string{},
			"max_instances":        2,
			"idle_timeout_seconds": 600,
			"max_rss_mb":           1536,
			"servers":              map[string]string{"go": missingBin},
		}
	}))
	if err != nil || cfg.LSP.Enabled {
		t.Fatalf("disabled lsp with empty roots rejected: enabled=%v err=%v", cfg.LSP.Enabled, err)
	}

	// Enabled with valid root and missing server binary is valid (4.4).
	cfg, err = LoadConfig(writeConfig(t, 0o600, func(c map[string]any) {
		c["lsp"] = map[string]any{
			"enabled":       true,
			"allowed_roots": []string{validRoot},
			"servers":       map[string]string{"go": missingBin},
		}
	}))
	if err != nil || !cfg.LSP.Enabled {
		t.Fatalf("enabled lsp with missing binary rejected: enabled=%v err=%v", cfg.LSP.Enabled, err)
	}

	badLSP := []struct {
		name string
		lsp  map[string]any
	}{
		{"enabled empty roots", map[string]any{"enabled": true, "allowed_roots": []string{}}},
		{"relative root", map[string]any{"enabled": true, "allowed_roots": []string{"rel/dir"}}},
		{"missing root", map[string]any{"enabled": true, "allowed_roots": []string{filepath.Join(t.TempDir(), "nope")}}},
		{"fs root", map[string]any{"enabled": true, "allowed_roots": []string{"/"}}},
		{"home dir root", map[string]any{"enabled": true, "allowed_roots": []string{homeDir}}},
		{"unknown lang", map[string]any{"enabled": false, "servers": map[string]string{"rust": "/usr/bin/ra"}}},
		{"relative server bin", map[string]any{"enabled": false, "servers": map[string]string{"go": "gopls"}}},
		{"max_instances low", map[string]any{"enabled": false, "max_instances": -1}},
		{"max_instances high", map[string]any{"enabled": false, "max_instances": 5}},
		{"max_rss_mb low", map[string]any{"enabled": false, "max_rss_mb": 128}},
		{"max_rss_mb high", map[string]any{"enabled": false, "max_rss_mb": 8192}},
		{"idle low", map[string]any{"enabled": false, "idle_timeout_seconds": 30}},
		{"idle high", map[string]any{"enabled": false, "idle_timeout_seconds": 4000}},
		{"unknown field", map[string]any{"enabled": false, "enabeld": true}},
	}
	for _, tc := range badLSP {
		t.Run("lsp_"+tc.name, func(t *testing.T) {
			if _, err := LoadConfig(writeConfig(t, 0o600, func(c map[string]any) {
				c["lsp"] = tc.lsp
			})); err == nil {
				t.Fatalf("bad lsp config %q accepted", tc.name)
			}
		})
	}
}

func TestCheckToken(t *testing.T) {
	cfg, err := LoadConfig(writeConfig(t, 0o600, nil))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.CheckToken(testToken) {
		t.Fatal("correct token rejected")
	}
	if cfg.CheckToken(testToken+"x") || cfg.CheckToken("short") || cfg.CheckToken("") {
		t.Fatal("wrong token accepted")
	}
}

type fakeWhoIs struct {
	caller *Caller
	err    error
}

func (f fakeWhoIs) WhoIs(context.Context, string) (*Caller, error) { return f.caller, f.err }

func TestAuth(t *testing.T) {
	cfg, err := LoadConfig(writeConfig(t, 0o600, nil))
	if err != nil {
		t.Fatal(err)
	}
	audit, _ := OpenAudit("")
	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(mcpserver.Principal(r.Context())))
	})
	cases := []struct {
		name    string
		checker WhoIsChecker
		token   string
		want    int
	}{
		{"no token", nil, "", 401},
		{"bad token", nil, "wrong-token-wrong-token-wrong-token-00", 401},
		{"loopback good token", nil, testToken, 200},
		{"whois node match", fakeWhoIs{caller: &Caller{NodeName: "client-node.example.ts.net"}}, testToken, 200},
		{"whois tag match", fakeWhoIs{caller: &Caller{NodeName: "other.example.ts.net", Tags: []string{"tag:agent"}}}, testToken, 200},
		{"whois no match", fakeWhoIs{caller: &Caller{NodeName: "evil.example.ts.net", UserLogin: "evil@example.com"}}, testToken, 403},
		{"whois error", fakeWhoIs{err: errors.New("boom")}, testToken, 403},
		{"whois nil caller", fakeWhoIs{}, testToken, 403},
		{"whois empty identity", fakeWhoIs{caller: &Caller{}}, testToken, 403},
		{"whois tag-only identity", fakeWhoIs{caller: &Caller{Tags: []string{"tag:agent"}}}, testToken, 200},
		{"whois loopback marker", fakeWhoIs{caller: &Caller{
			Loopback: true, NodeName: "client-node.example.ts.net",
		}}, testToken, 403},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest("POST", "/mcp", nil)
			if tc.token != "" {
				req.Header.Set("Authorization", "Bearer "+tc.token)
			}
			rec := httptest.NewRecorder()
			Auth(cfg, tc.checker, audit, ok).ServeHTTP(rec, req)
			if rec.Code != tc.want {
				t.Fatalf("got %d want %d", rec.Code, tc.want)
			}
		})
	}
}

func TestSummarizeArgsRedacts(t *testing.T) {
	out := SummarizeArgs("exec_command", json.RawMessage(`{"cmd":"ls -la","env":{"SECRET":"hunter2"},"content":"file body","path":"/tmp/x","mode":"bad secret mode","values":{"password":"FORM_VAL_SENTINEL"}}`))
	blob, _ := json.Marshal(out)
	for _, sentinel := range []string{"hunter2", "file body", "bad secret mode", "FORM_VAL_SENTINEL"} {
		if strings.Contains(string(blob), sentinel) {
			t.Fatalf("audit summary leaked %q: %s", sentinel, blob)
		}
	}
	if out["cmd"] != "ls -la" {
		t.Fatalf("cmd not kept: %v", out)
	}
}

func TestSummarizeDocumentArgsCA2(t *testing.T) {
	raw := json.RawMessage(`{
		"source": "/home/agent/secret/invoice.pdf",
		"export_path": "/home/agent/export/out.pdf",
		"password_ref": "pw_secret_ref",
		"action": "delete",
		"mode": "INVALID SECRET/PATH",
		"profile": "balanced",
		"recipe": "receipt_archive",
		"dry_run": true,
		"limit": 25,
		"artifact_id": "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		"job_id": "job_0123456789abcdef0123456789abcdef",
		"values": {"password": "CA2_SENTINEL_VALUE_1", "api_key": "CA2_SENTINEL_VALUE_2"},
		"records": [{"password": "CA2_SENTINEL_RECORD_3", "ssn": "123-45-6789"}],
		"overrides": {"field_overrides": {"password": "CA2_SENTINEL_OVERRIDE_4"}},
		"field_overrides": {"secret_field": "CA2_SENTINEL_OVERRIDE_5"},
		"query": "CA2_SENTINEL_QUERY_6"
	}`)
	out := SummarizeDocumentArgs(raw)
	blob, _ := json.Marshal(out)
	s := string(blob)
	for _, forbidden := range []string{
		"/home/agent", "invoice.pdf", "out.pdf", "pw_secret_ref",
		"INVALID SECRET", "CA2_SENTINEL_VALUE_1", "CA2_SENTINEL_VALUE_2",
		"CA2_SENTINEL_RECORD_3", "123-45-6789", "CA2_SENTINEL_OVERRIDE_4",
		"CA2_SENTINEL_OVERRIDE_5", "CA2_SENTINEL_QUERY_6", "secret_field",
	} {
		if strings.Contains(s, forbidden) {
			t.Fatalf("SummarizeDocumentArgs leaked %q: %s", forbidden, s)
		}
	}
	if out["action"] != "delete" || out["profile"] != "balanced" || out["job_id"] != "job_0123456789abcdef0123456789abcdef" || out["recipe"] != "receipt_archive" {
		t.Fatalf("valid doc enums not kept: %v", out)
	}
	if out["dry_run"] != true || out["limit"] != int64(25) {
		t.Fatalf("valid doc bool/int not kept: %v", out)
	}
	if !strings.HasPrefix(fmt.Sprint(out["values"]), "<redacted 2 entries,") {
		t.Fatalf("values summary missing entry count: %v", out["values"])
	}
	if !strings.HasPrefix(fmt.Sprint(out["records"]), "<redacted 1 items,") {
		t.Fatalf("records summary missing item count: %v", out["records"])
	}
	if SanitizeAuditErrorCode("worker_unavailable") != "worker_unavailable" ||
		SanitizeAuditErrorCode("raw error /home/agent/secret") != "validation_failed" {
		t.Fatal("SanitizeAuditErrorCode failed")
	}
}

func TestAuditWritesJSONL0600(t *testing.T) {
	path := filepath.Join(tempDir0700(t), "audit.jsonl")
	a, err := OpenAudit(path)
	if err != nil {
		t.Fatal(err)
	}
	a.Event("tool_call", map[string]any{"tool": "exec_command", "ok": true})
	a.Close()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("audit perm %04o", fi.Mode().Perm())
	}
	data, _ := os.ReadFile(path)
	var rec map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(data))), &rec); err != nil {
		t.Fatalf("audit line not JSON: %v", err)
	}
	if rec["event"] != "tool_call" || rec["tool"] != "exec_command" {
		t.Fatalf("audit record wrong: %v", rec)
	}
}

// validPack returns a document_pack config object that passes
// validation on Linux, with real directories under t.TempDir().
func validPack(t *testing.T) map[string]any {
	t.Helper()
	base := t.TempDir()
	// The worker socket's parent must be 0700 owned by the
	// service account; t.TempDir inherits the umask (0755).
	if err := os.Chmod(base, 0o700); err != nil {
		t.Fatal(err)
	}
	dirs := map[string]string{}
	for _, name := range []string{"docstore", "inbox", "export"} {
		dir := filepath.Join(base, name)
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		dirs[name] = dir
	}
	return map[string]any{
		"config_version": 1, "enabled": true, "deployment_profile": "vm-doc",
		"default_document_access": "off", "loopback_document_access": "read",
		"principal_access": []map[string]any{
			{"match": "node:client-node.example.ts.net", "access": "full"},
			{"match": "tag:agent", "access": "read"},
		},
		"artifact_visibility": "principal",
		"worker_socket":       filepath.Join(base, "worker.sock"),
		"docstore_dir":        dirs["docstore"],
		"allowed_roots":       []string{dirs["inbox"]},
		"export_roots":        []string{dirs["export"]},
		"max_input_bytes":     268435456, "max_docstore_bytes": 16106127360,
		"max_principal_bytes": 16106127360, "max_job_output_bytes": 536870912,
		"read_cache_ttl_minutes": 60, "ephemeral_sensitive_ttl_minutes": 60,
		"derivative_ttl_hours": 168, "job_ttl_hours": 72,
		"heavy_slots": 1, "light_slots": 2,
		"max_light_queue": 16, "max_heavy_queue": 16,
		"sync_timeout_ms": 25000, "max_wait_ms": 20000,
	}
}

func loadWithPack(t *testing.T, pack map[string]any) (*Config, error) {
	t.Helper()
	return LoadConfig(writeConfig(t, 0o600, func(c map[string]any) {
		c["document_pack"] = pack
	}))
}

func TestDocumentPackConfigValidAndAccess(t *testing.T) {
	cfg, err := loadWithPack(t, validPack(t))
	if err != nil {
		t.Fatalf("valid document_pack rejected: %v", err)
	}
	if !cfg.DocumentPackEnabled() || cfg.DeploymentProfile() != "vm-doc" {
		t.Fatalf("pack state enabled=%v profile=%s", cfg.DocumentPackEnabled(), cfg.DeploymentProfile())
	}
	cases := []struct {
		name   string
		caller *Caller
		want   string
	}{
		{"node rule full", &Caller{NodeName: "client-node.example.ts.net"}, "full"},
		{"tag rule read", &Caller{NodeName: "other.example.ts.net", Tags: []string{"tag:agent"}}, "read"},
		{"first match wins", &Caller{NodeName: "client-node.example.ts.net", Tags: []string{"tag:agent"}}, "full"},
		{"no rule default off", &Caller{NodeName: "stranger.example.ts.net", UserLogin: "x@example.com"}, "off"},
		{"loopback", &Caller{Loopback: true}, "read"},
		{"nil caller off", nil, "off"},
		{"empty caller off", &Caller{}, "off"},
	}
	for _, tc := range cases {
		if got := string(cfg.DocumentAccessFor(tc.caller)); got != tc.want {
			t.Fatalf("%s: access %s want %s", tc.name, got, tc.want)
		}
	}
	// Absent pack: disabled, profile off, access off for everyone.
	plain, err := LoadConfig(writeConfig(t, 0o600, nil))
	if err != nil {
		t.Fatal(err)
	}
	if plain.DocumentPackEnabled() || plain.DeploymentProfile() != "off" ||
		plain.DocumentAccessFor(&Caller{NodeName: "client-node.example.ts.net"}) != "off" {
		t.Fatal("absent document_pack must fail closed to off")
	}
	// Disabled pack with profile off is valid and grants nothing.
	disabled := validPack(t)
	disabled["enabled"] = false
	disabled["deployment_profile"] = "off"
	cfg, err = loadWithPack(t, disabled)
	if err != nil {
		t.Fatalf("disabled pack rejected: %v", err)
	}
	if cfg.DocumentAccessFor(&Caller{NodeName: "client-node.example.ts.net"}) != "off" {
		t.Fatal("disabled pack granted access")
	}
}

func TestDocumentPackConfigFailClosed(t *testing.T) {
	mutations := []struct {
		name   string
		mutate func(map[string]any)
	}{
		{"bad version", func(p map[string]any) { p["config_version"] = 2 }},
		{"bad profile", func(p map[string]any) { p["deployment_profile"] = "cloud-doc" }},
		{"enabled profile off", func(p map[string]any) { p["deployment_profile"] = "off" }},
		{"disabled profile vm-doc", func(p map[string]any) { p["enabled"] = false }},
		{"bad default access", func(p map[string]any) { p["default_document_access"] = "admin" }},
		{"bad loopback access", func(p map[string]any) { p["loopback_document_access"] = "admin" }},
		{"bad rule access", func(p map[string]any) {
			p["principal_access"] = []map[string]any{{"match": "tag:agent", "access": "admin"}}
		}},
		{"bad rule match", func(p map[string]any) {
			p["principal_access"] = []map[string]any{{"match": "everyone", "access": "read"}}
		}},
		{"duplicate match", func(p map[string]any) {
			p["principal_access"] = []map[string]any{
				{"match": "tag:agent", "access": "read"},
				{"match": "tag:AGENT", "access": "full"},
			}
		}},
		{"bad visibility", func(p map[string]any) { p["artifact_visibility"] = "shared" }},
		{"heavy slots 3", func(p map[string]any) { p["heavy_slots"] = 3 }},
		{"light slots 5", func(p map[string]any) { p["light_slots"] = 5 }},
		{"queue 65", func(p map[string]any) { p["max_light_queue"] = 65 }},
		{"sync timeout low", func(p map[string]any) { p["sync_timeout_ms"] = 999 }},
		{"sync timeout high", func(p map[string]any) { p["sync_timeout_ms"] = 25001 }},
		{"max wait high", func(p map[string]any) { p["max_wait_ms"] = 20001 }},
		{"input bytes small", func(p map[string]any) { p["max_input_bytes"] = 1024 }},
		{"docstore small", func(p map[string]any) { p["max_docstore_bytes"] = 1024 }},
		{"principal over docstore", func(p map[string]any) { p["max_principal_bytes"] = 99999999999 }},
		{"job output large", func(p map[string]any) { p["max_job_output_bytes"] = 2147483648 }},
		{"socket relative", func(p map[string]any) { p["worker_socket"] = "relative.sock" }},
		{"socket too long", func(p map[string]any) {
			p["worker_socket"] = "/" + strings.Repeat("a", 100) + ".sock"
		}},
		{"root relative", func(p map[string]any) { p["allowed_roots"] = []string{"relative"} }},
		{"root slash", func(p map[string]any) { p["allowed_roots"] = []string{"/"} }},
		{"root sensitive", func(p map[string]any) { p["allowed_roots"] = []string{"/etc"} }},
		{"roots overlap", func(p map[string]any) {
			p["export_roots"] = p["allowed_roots"]
		}},
		{"docstore inside root", func(p map[string]any) {
			p["docstore_dir"] = filepath.Join(p["allowed_roots"].([]string)[0], "store")
		}},
		{"missing docstore", func(p map[string]any) {
			p["docstore_dir"] = filepath.Join(t.TempDir(), "missing")
		}},
		{"allow_hardlinks unsupported", func(p map[string]any) { p["allow_hardlinks"] = true }},
		{"allow_ghostscript_fallback unsupported", func(p map[string]any) {
			p["allow_ghostscript_fallback"] = true
		}},
		{"enable_docling unsupported", func(p map[string]any) { p["enable_docling"] = true }},
		{"enable_mineru unsupported", func(p map[string]any) { p["enable_mineru"] = true }},
		{"enable_semantic_search unsupported", func(p map[string]any) {
			p["enable_semantic_search"] = true
		}},
		{"enable_url_fetch unsupported", func(p map[string]any) { p["enable_url_fetch"] = true }},
		{"pi-doc heavy slots over profile cap", func(p map[string]any) {
			p["deployment_profile"] = "pi-doc"
			p["heavy_slots"] = 2
		}},
		{"pi-doc light slots over profile cap", func(p map[string]any) {
			p["deployment_profile"] = "pi-doc"
			p["light_slots"] = 2
		}},
		{"docstore mode 0755", func(p map[string]any) {
			_ = os.Chmod(p["docstore_dir"].(string), 0o755)
		}},
		{"docstore mode 0750", func(p map[string]any) {
			_ = os.Chmod(p["docstore_dir"].(string), 0o750)
		}},
		{"socket inside docstore", func(p map[string]any) {
			p["worker_socket"] = filepath.Join(p["docstore_dir"].(string), "w.sock")
		}},
		{"socket inside allowed root", func(p map[string]any) {
			p["worker_socket"] = filepath.Join(p["allowed_roots"].([]string)[0], "w.sock")
		}},
		{"socket inside export root", func(p map[string]any) {
			p["worker_socket"] = filepath.Join(p["export_roots"].([]string)[0], "w.sock")
		}},
		{"socket is allowed root", func(p map[string]any) {
			p["worker_socket"] = p["allowed_roots"].([]string)[0]
		}},
		{"password inside docstore", func(p map[string]any) {
			pw := filepath.Join(p["docstore_dir"].(string), "pw.json")
			_ = os.WriteFile(pw, []byte("{}"), 0o600)
			p["password_refs_file"] = pw
		}},
		{"password inside allowed root", func(p map[string]any) {
			pw := filepath.Join(p["allowed_roots"].([]string)[0], "pw.json")
			_ = os.WriteFile(pw, []byte("{}"), 0o600)
			p["password_refs_file"] = pw
		}},
		{"password inside export root", func(p map[string]any) {
			pw := filepath.Join(p["export_roots"].([]string)[0], "pw.json")
			_ = os.WriteFile(pw, []byte("{}"), 0o600)
			p["password_refs_file"] = pw
		}},
		{"password equals socket", func(p map[string]any) {
			same := filepath.Join(filepath.Dir(p["docstore_dir"].(string)), "same")
			p["worker_socket"] = same
			p["password_refs_file"] = same
		}},
		{"unknown pack field", func(p map[string]any) { p["surprise"] = true }},
	}
	for _, tc := range mutations {
		t.Run(tc.name, func(t *testing.T) {
			pack := validPack(t)
			tc.mutate(pack)
			if _, err := loadWithPack(t, pack); err == nil {
				t.Fatalf("invalid document_pack accepted (%s)", tc.name)
			}
		})
	}
	// Symlinked root is rejected when enabled.
	pack := validPack(t)
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(pack["allowed_roots"].([]string)[0], link); err != nil {
		t.Fatal(err)
	}
	pack["allowed_roots"] = []string{link}
	if _, err := loadWithPack(t, pack); err == nil {
		t.Fatal("symlinked allowed_root accepted")
	}
	// Password refs file: 0600 regular file only.
	pack = validPack(t)
	pwFile := filepath.Join(tempDir0700(t), "doc-passwords.json")
	if err := os.WriteFile(pwFile, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	pack["password_refs_file"] = pwFile
	if _, err := loadWithPack(t, pack); err == nil {
		t.Fatal("0644 password_refs_file accepted")
	}
	if err := os.Chmod(pwFile, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadWithPack(t, pack); err != nil {
		t.Fatalf("0600 password_refs_file rejected: %v", err)
	}
	// Non-Linux enable fails closed (validate directly with a fake GOOS).
	enabled := &DocumentPackConfig{
		ConfigVersion: 1, Enabled: true, DeploymentProfile: "vm-doc",
	}
	if err := enabled.validate("windows", t.TempDir(), instancePaths{}); err == nil {
		t.Fatal("document_pack enabled on windows accepted")
	}
}

func TestAuthStoresCallerAndAccess(t *testing.T) {
	cfg, err := loadWithPack(t, validPack(t))
	if err != nil {
		t.Fatal(err)
	}
	audit, _ := OpenAudit("")
	var gotPrincipal, gotAccess string
	var gotCaller *Caller
	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPrincipal = mcpserver.Principal(r.Context())
		gotAccess = string(mcpserver.DocumentAccess(r.Context()))
		gotCaller = mcpserver.Caller(r.Context())
		w.WriteHeader(http.StatusOK)
	})
	req := httptest.NewRequest("POST", "/mcp", nil)
	req.Header.Set("Authorization", "Bearer "+testToken)
	rec := httptest.NewRecorder()
	checker := fakeWhoIs{caller: &Caller{NodeName: "client-node.example.ts.net", UserLogin: "owner@example.com"}}
	Auth(cfg, checker, audit, ok).ServeHTTP(rec, req)
	if rec.Code != 200 || gotAccess != "full" || gotCaller == nil ||
		gotPrincipal != "node:client-node.example.ts.net|user:owner@example.com" {
		t.Fatalf("auth context code=%d principal=%q access=%q caller=%+v",
			rec.Code, gotPrincipal, gotAccess, gotCaller)
	}
	// Loopback test mode: loopback_document_access applies.
	rec = httptest.NewRecorder()
	Auth(cfg, nil, audit, ok).ServeHTTP(rec, req)
	if rec.Code != 200 || gotPrincipal != "loopback" || gotAccess != "read" {
		t.Fatalf("loopback auth code=%d principal=%q access=%q", rec.Code, gotPrincipal, gotAccess)
	}
}

func TestSessionBinding(t *testing.T) {
	audit, _ := OpenAudit("")
	binder := NewSessionBinder()
	var issued atomic.Int64
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Header.Get("Mcp-Session-Id") == "expired":
			http.Error(w, "session not found", http.StatusNotFound)
		case r.Method == http.MethodDelete:
			w.WriteHeader(http.StatusNoContent)
		case r.Header.Get("Mcp-Session-Id") == "":
			n := issued.Add(1)
			w.Header().Set("Mcp-Session-Id", fmt.Sprintf("session-%d", n))
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusOK)
		}
	})
	handler := binder.Wrap(audit, next)
	do := func(principal, method, session string) int {
		req := httptest.NewRequest(method, "/mcp", nil)
		if session != "" {
			req.Header.Set("Mcp-Session-Id", session)
		}
		if principal != "" {
			req = req.WithContext(mcpserver.WithPrincipal(req.Context(), principal))
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Code
	}
	// Missing principal fails closed.
	if code := do("", "POST", ""); code != 403 {
		t.Fatalf("no principal: %d", code)
	}
	// Alice creates session-1; reuse by Alice is fine, by Bob is 403.
	if code := do("node:alice", "POST", ""); code != 200 {
		t.Fatalf("create: %d", code)
	}
	if binder.Len() != 1 {
		t.Fatalf("bindings %d", binder.Len())
	}
	if code := do("node:alice", "POST", "session-1"); code != 200 {
		t.Fatalf("owner reuse: %d", code)
	}
	if code := do("node:bob", "POST", "session-1"); code != 403 {
		t.Fatalf("cross-principal reuse: %d, want 403", code)
	}
	if code := do("node:bob", "GET", "session-1"); code != 403 {
		t.Fatalf("cross-principal GET: %d, want 403", code)
	}
	if code := do("node:bob", "DELETE", "session-1"); code != 403 {
		t.Fatalf("cross-principal DELETE: %d, want 403", code)
	}
	// Unknown session passes through to the SDK's 404 so clients
	// re-initialize; it is not bound to the presenter.
	if code := do("node:bob", "POST", "expired"); code != 404 {
		t.Fatalf("unknown session: %d, want 404 passthrough", code)
	}
	if binder.Len() != 1 {
		t.Fatalf("unknown session was bound: %d bindings", binder.Len())
	}
	// Owner DELETE drops the binding.
	if code := do("node:alice", "DELETE", "session-1"); code != 204 {
		t.Fatalf("owner delete: %d", code)
	}
	if binder.Len() != 0 {
		t.Fatalf("binding survived DELETE: %d", binder.Len())
	}
	// Concurrent creation binds each session to its own principal.
	done := make(chan struct{}, 16)
	for i := 0; i < 16; i++ {
		go func(i int) {
			principal := "node:p" + string(rune('a'+i))
			do(principal, "POST", "")
			done <- struct{}{}
		}(i)
	}
	for i := 0; i < 16; i++ {
		<-done
	}
	if binder.Len() != 16 {
		t.Fatalf("concurrent bindings %d, want 16", binder.Len())
	}
}

func TestConfigExampleLoads(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "deploy", "config.example.json"))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(testToken))
	data = []byte(strings.Replace(string(data),
		"REPLACE_WITH_64_HEX_CHARS_FROM_gen-token", hex.EncodeToString(sum[:]), 1))
	// The example names the deployment home's audit log; parent
	// safety now walks its whole ancestor chain to the root, so
	// loading it as-is would depend on this machine's /home/agent
	// modes. Point audit_log at a temp file, like the token.
	data = []byte(strings.Replace(string(data),
		"/home/agent/.local/state/remote-mcp/audit.jsonl",
		filepath.Join(tempDir0700(t), "audit.jsonl"), 1))
	path := filepath.Join(tempDir0700(t), "config.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("config.example.json does not load: %v", err)
	}
	if cfg.DocumentPackEnabled() {
		t.Fatal("example config must ship with document_pack disabled")
	}
}

// Resolved-path disjointness: a symlinked parent cannot smuggle the
// worker socket or password file into an allowed root. A disabled
// (staged) pack is held to the same disjointness, while capability
// flags may be staged true and only fail at the enable flip.
func TestDocumentPackEndpointDisjointResolvedAndStaged(t *testing.T) {
	pack := validPack(t)
	allowed := pack["allowed_roots"].([]string)[0]
	linkDir := filepath.Join(t.TempDir(), "linkdir")
	if err := os.Symlink(allowed, linkDir); err != nil {
		t.Fatal(err)
	}
	pack["worker_socket"] = filepath.Join(linkDir, "w.sock")
	if _, err := loadWithPack(t, pack); err == nil {
		t.Fatal("socket resolving into allowed root accepted")
	}
	pack = validPack(t)
	allowed = pack["allowed_roots"].([]string)[0]
	pw := filepath.Join(allowed, "pw.json")
	if err := os.WriteFile(pw, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	linkDir = filepath.Join(t.TempDir(), "linkdir")
	if err := os.Symlink(allowed, linkDir); err != nil {
		t.Fatal(err)
	}
	pack["password_refs_file"] = filepath.Join(linkDir, "pw.json")
	if _, err := loadWithPack(t, pack); err == nil {
		t.Fatal("password file resolving into allowed root accepted")
	}
	// Staged disabled pack: disjointness still enforced.
	pack = validPack(t)
	pack["enabled"] = false
	pack["deployment_profile"] = "off"
	pack["worker_socket"] = filepath.Join(pack["allowed_roots"].([]string)[0], "w.sock")
	if _, err := loadWithPack(t, pack); err == nil {
		t.Fatal("staged socket inside allowed root accepted")
	}
	// Staged capability flags load while disabled, fail when enabled.
	pack = validPack(t)
	pack["enabled"] = false
	pack["deployment_profile"] = "off"
	pack["allow_ghostscript_fallback"] = true
	pack["enable_docling"] = true
	if _, err := loadWithPack(t, pack); err != nil {
		t.Fatalf("staged capability flags rejected while disabled: %v", err)
	}
	pack["enabled"] = true
	pack["deployment_profile"] = "vm-doc"
	if _, err := loadWithPack(t, pack); err == nil {
		t.Fatal("unsupported capability flags accepted when enabled")
	}
	// pi-doc within profile slot caps loads.
	pack = validPack(t)
	pack["deployment_profile"] = "pi-doc"
	pack["heavy_slots"] = 1
	pack["light_slots"] = 1
	if _, err := loadWithPack(t, pack); err != nil {
		t.Fatalf("pi-doc within profile caps rejected: %v", err)
	}
}

// Access is part of the session binding: the same principal resolving
// to a different document access (downgrade or upgrade) gets 403 for
// use, and the original binding survives for the original access.
// DELETE is the exception: the owning principal may always terminate
// its own session after an access change, freeing the cap slot.
func TestSessionBindingAccessMismatch(t *testing.T) {
	audit, _ := OpenAudit("")
	binder := NewSessionBinder()
	var issued atomic.Int64
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Mcp-Session-Id") == "" {
			n := issued.Add(1)
			w.Header().Set("Mcp-Session-Id", fmt.Sprintf("session-%d", n))
		}
		w.WriteHeader(http.StatusOK)
	})
	handler := binder.Wrap(audit, next)
	do := func(principal string, access protocol.DocumentAccess, method, session string) int {
		req := httptest.NewRequest(method, "/mcp", nil)
		if session != "" {
			req.Header.Set("Mcp-Session-Id", session)
		}
		ctx := mcpserver.WithPrincipal(req.Context(), principal)
		ctx = mcpserver.WithDocumentAccess(ctx, access)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req.WithContext(ctx))
		return rec.Code
	}
	// Downgrade: full session, then read/off resolution.
	if code := do("node:alice", protocol.AccessFull, "POST", ""); code != 200 {
		t.Fatalf("create full: %d", code)
	}
	if code := do("node:alice", protocol.AccessFull, "POST", "session-1"); code != 200 {
		t.Fatalf("full reuse: %d", code)
	}
	if code := do("node:alice", protocol.AccessRead, "POST", "session-1"); code != 403 {
		t.Fatalf("downgraded reuse: %d, want 403", code)
	}
	if code := do("node:alice", protocol.AccessOff, "POST", "session-1"); code != 403 {
		t.Fatalf("downgraded-to-off reuse: %d, want 403", code)
	}
	if code := do("node:alice", protocol.AccessFull, "POST", "session-1"); code != 200 {
		t.Fatalf("binding lost after mismatch: %d", code)
	}
	// Cross-principal DELETE still 403s at any access; the owner
	// DELETEs its own session after a downgrade and the binding
	// is dropped.
	if code := do("node:bob", protocol.AccessRead, "DELETE", "session-1"); code != 403 {
		t.Fatalf("cross-principal delete: %d, want 403", code)
	}
	if code := do("node:alice", protocol.AccessRead, "DELETE", "session-1"); code != 200 {
		t.Fatalf("downgraded owner delete: %d, want 200", code)
	}
	if binder.Len() != 0 {
		t.Fatalf("binding survived owner delete: %d", binder.Len())
	}
	// Upgrade: read session, then full resolution.
	if code := do("node:alice", protocol.AccessRead, "POST", ""); code != 200 {
		t.Fatalf("create read: %d", code)
	}
	if code := do("node:alice", protocol.AccessFull, "POST", "session-2"); code != 403 {
		t.Fatalf("upgraded reuse: %d, want 403", code)
	}
	if code := do("node:alice", protocol.AccessRead, "POST", "session-2"); code != 200 {
		t.Fatalf("read reuse after upgrade mismatch: %d", code)
	}
	// Upgraded owner DELETE also terminates its own session.
	if code := do("node:alice", protocol.AccessFull, "DELETE", "session-2"); code != 200 {
		t.Fatalf("upgraded owner delete: %d, want 200", code)
	}
	if binder.Len() != 0 {
		t.Fatalf("bindings after owner deletes: %d", binder.Len())
	}
}

// Header validation, idle TTL with tombstone, and the binding cap.
func TestSessionBinderHeaderTTLAndCap(t *testing.T) {
	audit, _ := OpenAudit("")
	binder := NewSessionBinder()
	binder.ttl = time.Hour
	binder.max = 2
	now := time.Unix(1700000000, 0)
	binder.now = func() time.Time { return now }
	var issued atomic.Int64
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodDelete:
			w.WriteHeader(http.StatusNoContent)
		case r.Header.Get("Mcp-Session-Id") == "":
			n := issued.Add(1)
			w.Header().Set("Mcp-Session-Id", fmt.Sprintf("session-%d", n))
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusOK)
		}
	})
	handler := binder.Wrap(audit, next)
	do := func(principal, method, session string) int {
		req := httptest.NewRequest(method, "/mcp", nil)
		if session != "" {
			req.Header.Set("Mcp-Session-Id", session)
		}
		ctx := mcpserver.WithPrincipal(req.Context(), principal)
		ctx = mcpserver.WithDocumentAccess(ctx, protocol.AccessFull)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req.WithContext(ctx))
		return rec.Code
	}
	// Malformed presented headers never reach the handler.
	if code := do("node:alice", "POST", strings.Repeat("a", maxSessionIDBytes+1)); code != 400 {
		t.Fatalf("overlong session header: %d, want 400", code)
	}
	if code := do("node:alice", "POST", "bad id"); code != 400 {
		t.Fatalf("whitespace session header: %d, want 400", code)
	}
	req := httptest.NewRequest("POST", "/mcp", nil)
	req.Header.Add("Mcp-Session-Id", "session-x")
	req.Header.Add("Mcp-Session-Id", "session-y")
	ctx := mcpserver.WithPrincipal(req.Context(), "node:alice")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req.WithContext(ctx))
	if rec.Code != 400 {
		t.Fatalf("duplicate session header: %d, want 400", rec.Code)
	}
	// Cap: two bindings, third new session is 503, reuse still works.
	if code := do("node:alice", "POST", ""); code != 200 {
		t.Fatalf("create 1: %d", code)
	}
	if code := do("node:bob", "POST", ""); code != 200 {
		t.Fatalf("create 2: %d", code)
	}
	if code := do("node:carol", "POST", ""); code != 503 {
		t.Fatalf("create over cap: %d, want 503", code)
	}
	if code := do("node:alice", "POST", "session-1"); code != 200 {
		t.Fatalf("reuse at cap: %d", code)
	}
	// Idle TTL: activity refreshes, expiry forces owner re-init (404)
	// while other principals still get 403 against the tombstone.
	now = now.Add(30 * time.Minute)
	if code := do("node:alice", "POST", "session-1"); code != 200 {
		t.Fatalf("reuse before TTL: %d", code)
	}
	now = now.Add(45 * time.Minute)
	if code := do("node:alice", "POST", "session-1"); code != 200 {
		t.Fatalf("idle refresh failed: %d", code)
	}
	now = now.Add(61 * time.Minute)
	if code := do("node:alice", "POST", "session-1"); code != 404 {
		t.Fatalf("expired owner reuse: %d, want 404", code)
	}
	if code := do("node:bob", "POST", "session-1"); code != 403 {
		t.Fatalf("expired cross-principal reuse: %d, want 403", code)
	}
	// Alice's tombstone is retained (idle 61m < ttl+grace); bob's
	// session-2, idle since creation, is past ttl+grace and pruned.
	if binder.Len() != 1 {
		t.Fatalf("tombstone dropped or stale binding kept: %d bindings", binder.Len())
	}
	// Owner DELETE clears the tombstone and frees cap space.
	if code := do("node:alice", "DELETE", "session-1"); code != 204 {
		t.Fatalf("expired owner delete: %d", code)
	}
	if binder.Len() != 0 {
		t.Fatalf("bindings after delete: %d", binder.Len())
	}
	if code := do("node:carol", "POST", ""); code != 200 {
		t.Fatalf("create after freeing cap: %d", code)
	}
}

type mutableWhoIs struct {
	mu     sync.Mutex
	caller *Caller
}

func (m *mutableWhoIs) WhoIs(context.Context, string) (*Caller, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	copied := *m.caller
	copied.Tags = append([]string(nil), m.caller.Tags...)
	return &copied, nil
}

func (m *mutableWhoIs) set(caller *Caller) {
	m.mu.Lock()
	m.caller = caller
	m.mu.Unlock()
}

// End-to-end HTTP: Auth resolves access per request from WhoIs, and
// the binder rejects session reuse when that resolution changes for
// the same principal, in both downgrade and upgrade directions.
func TestSessionBindingAccessChangeOverHTTP(t *testing.T) {
	pack := validPack(t)
	// Tag rule first: gaining/losing the tag flips the same node's
	// resolved access between full and read.
	pack["principal_access"] = []map[string]any{
		{"match": "tag:fulltag", "access": "full"},
		{"match": "node:alice.example.ts.net", "access": "read"},
	}
	cfg, err := LoadConfig(writeConfig(t, 0o600, func(c map[string]any) {
		c["allowed_callers"] = []string{"node:alice.example.ts.net"}
		c["document_pack"] = pack
	}))
	if err != nil {
		t.Fatal(err)
	}
	audit, _ := OpenAudit("")
	checker := &mutableWhoIs{caller: &Caller{
		NodeName: "alice.example.ts.net", Tags: []string{"tag:fulltag"},
	}}
	var issued atomic.Int64
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.Header.Get("Mcp-Session-Id") == "" {
			n := issued.Add(1)
			w.Header().Set("Mcp-Session-Id", fmt.Sprintf("session-%d", n))
		}
		w.WriteHeader(http.StatusOK)
		io.WriteString(w, string(mcpserver.DocumentAccess(r.Context())))
	})
	srv := httptest.NewServer(Auth(cfg, checker, audit,
		NewSessionBinder().Wrap(audit, next)))
	defer srv.Close()
	do := func(method, session string) (int, string, string) {
		req, err := http.NewRequest(method, srv.URL+"/mcp", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+testToken)
		if session != "" {
			req.Header.Set("Mcp-Session-Id", session)
		}
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, resp.Header.Get("Mcp-Session-Id"), string(body)
	}
	// Downgrade: full session created with the tag, tag then lost.
	code, session, body := do("POST", "")
	if code != 200 || session == "" || body != "full" {
		t.Fatalf("create full: code=%d session=%q body=%q", code, session, body)
	}
	if code, _, body = do("POST", session); code != 200 || body != "full" {
		t.Fatalf("full reuse: code=%d body=%q", code, body)
	}
	checker.set(&Caller{NodeName: "alice.example.ts.net"})
	if code, _, _ = do("POST", session); code != 403 {
		t.Fatalf("downgraded reuse over HTTP: %d, want 403", code)
	}
	checker.set(&Caller{NodeName: "alice.example.ts.net", Tags: []string{"tag:fulltag"}})
	if code, _, _ = do("POST", session); code != 200 {
		t.Fatalf("full reuse after downgrade attempt: %d", code)
	}
	if code, _, _ = do("DELETE", session); code != 204 {
		t.Fatalf("owner delete: %d", code)
	}
	// Upgrade: read session created without the tag, tag then gained.
	checker.set(&Caller{NodeName: "alice.example.ts.net"})
	code, session, body = do("POST", "")
	if code != 200 || session == "" || body != "read" {
		t.Fatalf("create read: code=%d session=%q body=%q", code, session, body)
	}
	checker.set(&Caller{NodeName: "alice.example.ts.net", Tags: []string{"tag:fulltag"}})
	if code, _, _ = do("POST", session); code != 403 {
		t.Fatalf("upgraded reuse over HTTP: %d, want 403", code)
	}
	checker.set(&Caller{NodeName: "alice.example.ts.net"})
	if code, _, body = do("POST", session); code != 200 || body != "read" {
		t.Fatalf("read reuse after upgrade attempt: code=%d body=%q", code, body)
	}
}

// Failed initializes must not retain dead bindings: the SDK sets the
// session header before validating initialize and closes the session
// on failure, so binding those IDs would let one caller exhaust the
// cap with garbage initializes. Successful JSON and SSE initializes
// bind; JSON-RPC errors and bare 202s do not.
func TestSessionBinderFailedInitializeNotRetained(t *testing.T) {
	audit, _ := OpenAudit("")
	binder := NewSessionBinder()
	binder.max = 1
	binder.maxPerPrincipal = 1
	mode := "json-error"
	var issued atomic.Int64
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Mcp-Session-Id") != "" {
			w.WriteHeader(http.StatusOK)
			return
		}
		n := issued.Add(1)
		w.Header().Set("Mcp-Session-Id", fmt.Sprintf("session-%d", n))
		switch mode {
		case "json-error":
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"jsonrpc":"2.0","id":1,"error":{"code":-32602,"message":"bad initialize"}}`)
		case "sse-error":
			w.Header().Set("Content-Type", "text/event-stream")
			io.WriteString(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"error\":{\"code\":-32600,\"message\":\"no\"}}\n\n")
		case "accepted":
			w.WriteHeader(http.StatusAccepted)
		case "sse-ok":
			w.Header().Set("Content-Type", "text/event-stream")
			io.WriteString(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"protocolVersion\":\"2025-06-18\"}}\n\n")
		default: // json-ok
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18"}}`)
		}
	})
	handler := binder.Wrap(audit, next)
	do := func(principal, session string) int {
		req := httptest.NewRequest("POST", "/mcp", nil)
		if session != "" {
			req.Header.Set("Mcp-Session-Id", session)
		}
		ctx := mcpserver.WithPrincipal(req.Context(), principal)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req.WithContext(ctx))
		return rec.Code
	}
	for _, failMode := range []string{"json-error", "sse-error", "accepted"} {
		mode = failMode
		for i := 0; i < 5; i++ {
			if code := do("node:alice", ""); code != 200 && code != 202 {
				t.Fatalf("%s attempt %d: %d", failMode, i, code)
			}
		}
		if binder.Len() != 0 {
			t.Fatalf("%s retained %d dead bindings", failMode, binder.Len())
		}
	}
	// Cap untouched by failures: a real initialize still binds.
	mode = "json-ok"
	if code := do("node:alice", ""); code != 200 {
		t.Fatalf("create after failures: %d", code)
	}
	if binder.Len() != 1 {
		t.Fatalf("bindings %d, want 1", binder.Len())
	}
	if code := do("node:bob", ""); code != 503 {
		t.Fatalf("create over global cap: %d, want 503", code)
	}
	// SSE success binds too (fresh binder, same handler shape).
	binder2 := NewSessionBinder()
	handler = binder2.Wrap(audit, next)
	mode = "sse-ok"
	if code := do("node:alice", ""); code != 200 || binder2.Len() != 1 {
		t.Fatalf("sse initialize code=%d bindings=%d", code, binder2.Len())
	}
}

// Per-principal cap: one principal filling its share cannot block
// another principal, and its own live sessions stay usable.
func TestSessionBinderPerPrincipalCap(t *testing.T) {
	audit, _ := OpenAudit("")
	binder := NewSessionBinder()
	binder.max = 10
	binder.maxPerPrincipal = 2
	var issued atomic.Int64
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Mcp-Session-Id") == "" {
			n := issued.Add(1)
			w.Header().Set("Mcp-Session-Id", fmt.Sprintf("session-%d", n))
		}
		w.WriteHeader(http.StatusOK)
	})
	handler := binder.Wrap(audit, next)
	do := func(principal, session string) int {
		req := httptest.NewRequest("POST", "/mcp", nil)
		if session != "" {
			req.Header.Set("Mcp-Session-Id", session)
		}
		ctx := mcpserver.WithPrincipal(req.Context(), principal)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req.WithContext(ctx))
		return rec.Code
	}
	if code := do("node:alice", ""); code != 200 {
		t.Fatalf("alice create 1: %d", code)
	}
	if code := do("node:alice", ""); code != 200 {
		t.Fatalf("alice create 2: %d", code)
	}
	if code := do("node:alice", ""); code != 503 {
		t.Fatalf("alice over per-principal cap: %d, want 503", code)
	}
	if code := do("node:bob", ""); code != 200 {
		t.Fatalf("bob blocked by alice's cap: %d", code)
	}
	if code := do("node:alice", "session-1"); code != 200 {
		t.Fatalf("alice reuse at cap: %d", code)
	}
	if code := do("node:bob", "session-1"); code != 403 {
		t.Fatalf("bob reuse alice session: %d, want 403", code)
	}
}

// Tombstones prune after ttl+grace (SDK session closed by then), and
// a reissued ID binds to its new creator instead of stranding under
// the old principal.
func TestSessionBinderPruneAndReissue(t *testing.T) {
	audit, _ := OpenAudit("")
	binder := NewSessionBinder()
	binder.ttl = time.Hour
	binder.grace = 5 * time.Minute
	now := time.Unix(1700000000, 0)
	binder.now = func() time.Time { return now }
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Mcp-Session-Id") == "" {
			w.Header().Set("Mcp-Session-Id", "session-fixed")
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18"}}`)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	handler := binder.Wrap(audit, next)
	do := func(principal, session string) int {
		req := httptest.NewRequest("POST", "/mcp", nil)
		if session != "" {
			req.Header.Set("Mcp-Session-Id", session)
		}
		ctx := mcpserver.WithPrincipal(req.Context(), principal)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req.WithContext(ctx))
		return rec.Code
	}
	if code := do("node:alice", ""); code != 200 {
		t.Fatalf("alice create: %d", code)
	}
	now = now.Add(61 * time.Minute)
	if code := do("node:bob", "session-fixed"); code != 403 {
		t.Fatalf("tombstone cross-principal: %d, want 403", code)
	}
	now = now.Add(10 * time.Minute) // past ttl+grace: pruned
	if code := do("node:bob", ""); code != 200 {
		t.Fatalf("bob reissue create: %d", code)
	}
	if binder.Len() != 1 {
		t.Fatalf("bindings %d, want 1", binder.Len())
	}
	if code := do("node:bob", "session-fixed"); code != 200 {
		t.Fatalf("bob reuse reissued: %d", code)
	}
	if code := do("node:alice", "session-fixed"); code != 403 {
		t.Fatalf("alice reuse reissued: %d, want 403", code)
	}
}

// Duplicate Authorization headers reject even when one is valid.
func TestAuthDuplicateAuthorizationHeader(t *testing.T) {
	cfg, err := LoadConfig(writeConfig(t, 0o600, nil))
	if err != nil {
		t.Fatal(err)
	}
	audit, _ := OpenAudit("")
	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	for _, values := range [][]string{
		{"Bearer " + testToken, "Bearer " + testToken},
		{"Bearer " + testToken, "Bearer wrong-token-wrong-token-wrong"},
		{"Bearer wrong-token-wrong-token-wrong", "Bearer " + testToken},
	} {
		req := httptest.NewRequest("POST", "/mcp", nil)
		for _, v := range values {
			req.Header.Add("Authorization", v)
		}
		rec := httptest.NewRecorder()
		Auth(cfg, nil, audit, ok).ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("duplicate authorization %v: %d, want 401", values, rec.Code)
		}
	}
}

// Special mode bits (setuid/setgid/sticky) fail closed on the config
// file, docstore and password-refs file; Perm() alone masks them.
func TestConfigSpecialModeBits(t *testing.T) {
	if _, err := LoadConfig(writeConfig(t, 0o600|os.ModeSetuid, nil)); err == nil {
		t.Fatal("setuid config accepted")
	}
	if _, err := LoadConfig(writeConfig(t, 0o600|os.ModeSticky, nil)); err == nil {
		t.Fatal("sticky config accepted")
	}
	pack := validPack(t)
	if err := os.Chmod(pack["docstore_dir"].(string), 0o700|os.ModeSetgid); err != nil {
		t.Fatal(err)
	}
	if _, err := loadWithPack(t, pack); err == nil {
		t.Fatal("setgid docstore accepted")
	}
	pack = validPack(t)
	pw := filepath.Join(t.TempDir(), "pw.json")
	if err := os.WriteFile(pw, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(pw, 0o600|os.ModeSetuid); err != nil {
		t.Fatal(err)
	}
	pack["password_refs_file"] = pw
	if _, err := loadWithPack(t, pack); err == nil {
		t.Fatal("setuid password_refs_file accepted")
	}
}

// Instance paths are sensitive: pack dirs/endpoints may not cover or
// alias the config file, audit log, desktop socket or tsnet state.
func TestDocumentPackInstancePathsSensitive(t *testing.T) {
	load := func(t *testing.T, pack map[string]any, mutate func(map[string]any)) error {
		t.Helper()
		_, err := LoadConfig(writeConfig(t, 0o600, func(c map[string]any) {
			c["document_pack"] = pack
			if mutate != nil {
				mutate(c)
			}
		}))
		return err
	}
	// Allowed root covering the audit log.
	auditDir := t.TempDir()
	pack := validPack(t)
	pack["allowed_roots"] = []string{auditDir}
	if err := load(t, pack, func(c map[string]any) {
		c["audit_log"] = filepath.Join(auditDir, "audit.jsonl")
	}); err == nil {
		t.Fatal("allowed root covering audit log accepted")
	}
	// Worker socket aliasing the audit log / desktop socket.
	pack = validPack(t)
	pack["worker_socket"] = filepath.Join(auditDir, "audit.jsonl")
	if err := load(t, pack, func(c map[string]any) {
		c["audit_log"] = filepath.Join(auditDir, "audit.jsonl")
	}); err == nil {
		t.Fatal("worker socket aliasing audit log accepted")
	}
	pack = validPack(t)
	desktop := filepath.Join(t.TempDir(), "desktop.sock")
	pack["worker_socket"] = desktop
	if err := load(t, pack, func(c map[string]any) {
		c["desktop_socket"] = desktop
	}); err == nil {
		t.Fatal("worker socket aliasing desktop socket accepted")
	}
	// Export root inside tsnet state; docstore covering state dir.
	stateDir := t.TempDir()
	pack = validPack(t)
	pack["export_roots"] = []string{filepath.Join(stateDir, "tsnet")}
	path := writeConfig(t, 0o600, func(c map[string]any) { c["document_pack"] = pack })
	if _, err := LoadConfigForInstance(path, stateDir); err == nil {
		t.Fatal("export root inside tsnet state accepted")
	}
	pack = validPack(t)
	pack["worker_socket"] = filepath.Join(stateDir, "tsnet", "w.sock")
	path = writeConfig(t, 0o600, func(c map[string]any) { c["document_pack"] = pack })
	if _, err := LoadConfigForInstance(path, stateDir); err == nil {
		t.Fatal("worker socket inside tsnet state accepted")
	}
	// Password file aliasing the config file itself.
	pack = validPack(t)
	configPath := filepath.Join(t.TempDir(), "config.json")
	pack["password_refs_file"] = configPath
	sum := sha256.Sum256([]byte(testToken))
	data, _ := json.Marshal(map[string]any{
		"token_sha256":    hex.EncodeToString(sum[:]),
		"allowed_callers": []string{"node:client-node.example.ts.net"},
		"document_pack":   pack,
	})
	if err := os.WriteFile(configPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(configPath); err == nil {
		t.Fatal("password_refs_file aliasing config accepted")
	}
	// Allowed root covering the config file.
	pack = validPack(t)
	configDir := t.TempDir()
	pack["allowed_roots"] = []string{configDir}
	configPath = filepath.Join(configDir, "config.json")
	data, _ = json.Marshal(map[string]any{
		"token_sha256":    hex.EncodeToString(sum[:]),
		"allowed_callers": []string{"node:client-node.example.ts.net"},
		"document_pack":   pack,
	})
	if err := os.WriteFile(configPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(configPath); err == nil {
		t.Fatal("allowed root covering config accepted")
	}
}

// Dangling symlinks resolve to their targets for disjointness, and
// endpoints aliasing each other through symlinked parents reject.
func TestDocumentPackDanglingSymlinkAndEndpointAlias(t *testing.T) {
	// Worker socket is a dangling symlink into the allowed root.
	pack := validPack(t)
	allowed := pack["allowed_roots"].([]string)[0]
	link := filepath.Join(t.TempDir(), "w.sock")
	if err := os.Symlink(filepath.Join(allowed, "w.sock"), link); err != nil {
		t.Fatal(err)
	}
	pack["worker_socket"] = link
	if _, err := loadWithPack(t, pack); err == nil {
		t.Fatal("dangling-symlink socket into allowed root accepted")
	}
	// Staged allowed root dangling into a sensitive tree.
	pack = validPack(t)
	pack["enabled"] = false
	pack["deployment_profile"] = "off"
	link = filepath.Join(t.TempDir(), "root-link")
	if err := os.Symlink("/etc/remote-mcp-nonexistent", link); err != nil {
		t.Fatal(err)
	}
	pack["allowed_roots"] = []string{link}
	if _, err := loadWithPack(t, pack); err == nil {
		t.Fatal("dangling-symlink root into /etc accepted")
	}
	// Endpoints alias through a symlinked parent.
	pack = validPack(t)
	realDir := t.TempDir()
	pw := filepath.Join(realDir, "same")
	if err := os.WriteFile(pw, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	linkDir := filepath.Join(t.TempDir(), "linkdir")
	if err := os.Symlink(realDir, linkDir); err != nil {
		t.Fatal(err)
	}
	pack["password_refs_file"] = pw
	pack["worker_socket"] = filepath.Join(linkDir, "same")
	if _, err := loadWithPack(t, pack); err == nil {
		t.Fatal("endpoints aliasing through symlink accepted")
	}
	// Symlink loop fails closed.
	pack = validPack(t)
	loop := filepath.Join(t.TempDir(), "loop")
	if err := os.Symlink(loop, loop); err != nil {
		t.Fatal(err)
	}
	pack["worker_socket"] = filepath.Join(loop, "w.sock")
	if _, err := loadWithPack(t, pack); err == nil {
		t.Fatal("symlink-loop socket accepted")
	}
}

// Home comes from the effective account, not $HOME: a spoofed HOME
// neither moves the sensitive checks nor breaks a legitimate root
// under the spoofed tree, and the password file may live in
// ~/.config (plan layout) but never alias the config file.
func TestDocumentPackHomeFromEffectiveAccount(t *testing.T) {
	realHome, err := effectiveHome()
	if err != nil {
		t.Skipf("effective home unavailable: %v", err)
	}
	fakeHome := tempDir0700(t)
	t.Setenv("HOME", fakeHome)
	// Root under the spoofed HOME/.ssh is fine: it is not the
	// effective account's credential directory.
	fakeSSH := filepath.Join(fakeHome, ".ssh")
	if err := os.Mkdir(fakeSSH, 0o700); err != nil {
		t.Fatal(err)
	}
	pack := validPack(t)
	pack["allowed_roots"] = []string{fakeSSH}
	if _, err := loadWithPack(t, pack); err != nil {
		t.Fatalf("root under spoofed HOME rejected (HOME env honored?): %v", err)
	}
	// Root at the real ~/.ssh still rejects despite spoofed HOME.
	pack = validPack(t)
	pack["allowed_roots"] = []string{filepath.Join(realHome, ".ssh")}
	_, err = loadWithPack(t, pack)
	if err == nil || !strings.Contains(err.Error(), "sensitive") {
		t.Fatalf("real ~/.ssh root with spoofed HOME: err=%v", err)
	}
	// Password file in ~/.config/remote-mcp loads; aliasing the
	// config file or putting the socket in ~/.config does not.
	home := tempDir0700(t)
	configDir := filepath.Join(home, ".config", "remote-mcp")
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	pw := filepath.Join(configDir, "doc-passwords.json")
	if err := os.WriteFile(pw, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	base := t.TempDir()
	mkPack := func() *DocumentPackConfig {
		return &DocumentPackConfig{
			WorkerSocket:     filepath.Join(base, "w.sock"),
			DocstoreDir:      filepath.Join(base, "docstore"),
			AllowedRoots:     []string{filepath.Join(base, "inbox")},
			PasswordRefsFile: pw,
		}
	}
	inst := instancePaths{configPath: filepath.Join(configDir, "config.json")}
	if err := mkPack().validatePaths(home, inst); err != nil {
		t.Fatalf("password file in ~/.config rejected: %v", err)
	}
	alias := mkPack()
	alias.PasswordRefsFile = inst.configPath
	if err := alias.validatePaths(home, inst); err == nil {
		t.Fatal("password file aliasing config in ~/.config accepted")
	}
	socketInConfig := mkPack()
	socketInConfig.WorkerSocket = filepath.Join(configDir, "w.sock")
	if err := socketInConfig.validatePaths(home, inst); err == nil {
		t.Fatal("worker socket in ~/.config accepted")
	}
}

// A POST slower than ttl+grace must not have its binding pruned
// mid-flight: the SDK idle timer pauses during the POST, so the
// session is live and its binding must survive for cross-principal
// 403s and the owner's concurrent requests, then refresh at
// completion. A binding ended under an in-flight POST (concurrent
// DELETE) is retained marked terminated — still counting toward
// the caps, owner 404, others 403 — and dropped when the last
// in-flight POST completes; completion never rebinds it.
func TestSessionBinderSlowPOSTNotPruned(t *testing.T) {
	audit, _ := OpenAudit("")
	for _, terminate := range []bool{false, true} {
		binder := NewSessionBinder()
		binder.ttl = time.Hour
		binder.grace = 5 * time.Minute
		var nowNano atomic.Int64
		nowNano.Store(time.Unix(1700000000, 0).UnixNano())
		binder.now = func() time.Time {
			return time.Unix(0, nowNano.Load()).UTC()
		}
		advance := func(d time.Duration) {
			nowNano.Add(int64(d))
		}
		started := make(chan struct{})
		release := make(chan struct{})
		var presentedPosts atomic.Int64
		next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodDelete:
				w.WriteHeader(http.StatusNoContent)
			case r.Header.Get("Mcp-Session-Id") == "":
				w.Header().Set("Mcp-Session-Id", "session-slow")
				w.Header().Set("Content-Type", "application/json")
				io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18"}}`)
			case presentedPosts.Add(1) == 1:
				close(started)
				<-release
				w.WriteHeader(http.StatusOK)
			default:
				w.WriteHeader(http.StatusOK)
			}
		})
		handler := binder.Wrap(audit, next)
		do := func(principal, method, session string) int {
			req := httptest.NewRequest(method, "/mcp", nil)
			if session != "" {
				req.Header.Set("Mcp-Session-Id", session)
			}
			ctx := mcpserver.WithPrincipal(req.Context(), principal)
			ctx = mcpserver.WithDocumentAccess(ctx, protocol.AccessFull)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req.WithContext(ctx))
			return rec.Code
		}
		if code := do("node:alice", "POST", ""); code != 200 {
			t.Fatalf("terminate=%v create: %d", terminate, code)
		}
		slowDone := make(chan int, 1)
		go func() { slowDone <- do("node:alice", "POST", "session-slow") }()
		<-started
		// Well past ttl+grace while the POST is still in flight.
		advance(3 * time.Hour)
		if code := do("node:bob", "POST", "session-slow"); code != 403 {
			t.Fatalf("terminate=%v cross-principal during slow POST: %d, want 403 (binding pruned?)", terminate, code)
		}
		if binder.Len() != 1 {
			t.Fatalf("terminate=%v bindings during slow POST: %d, want 1", terminate, binder.Len())
		}
		if terminate {
			// Concurrent owner DELETE ends the session under
			// the in-flight POST; the binding is retained
			// terminated, not dropped and not rebound.
			if code := do("node:alice", "DELETE", "session-slow"); code != 204 {
				t.Fatalf("concurrent delete: %d", code)
			}
			if binder.Len() != 1 {
				t.Fatalf("bindings after concurrent delete: %d, want 1 terminated retained", binder.Len())
			}
			if code := do("node:bob", "POST", "session-slow"); code != 403 {
				t.Fatalf("cross-principal against terminated: %d, want 403", code)
			}
			if code := do("node:alice", "POST", "session-slow"); code != 404 {
				t.Fatalf("owner reuse of terminated: %d, want 404", code)
			}
			if code := do("node:alice", "GET", "session-slow"); code != 404 {
				t.Fatalf("owner GET of terminated: %d, want 404", code)
			}
		} else {
			// The owner's concurrent request is not expired
			// under its own in-flight POST.
			if code := do("node:alice", "POST", "session-slow"); code != 200 {
				t.Fatalf("owner concurrent POST during slow POST: %d, want 200", code)
			}
			advance(3 * time.Hour)
			if code := do("node:bob", "POST", "session-slow"); code != 403 {
				t.Fatalf("cross-principal still during slow POST: %d, want 403", code)
			}
		}
		close(release)
		if code := <-slowDone; code != 200 {
			t.Fatalf("terminate=%v slow POST completion: %d", terminate, code)
		}
		if terminate {
			// Last in-flight completion drops the terminated
			// binding; it is not rebound. The ID is unknown
			// again (the SDK 404s it) and a fresh initialize
			// reissuing it binds cleanly.
			if binder.Len() != 0 {
				t.Fatalf("bindings after terminated completion: %d, want 0 (rebound?)", binder.Len())
			}
			if code := do("node:alice", "POST", ""); code != 200 {
				t.Fatalf("recreate after terminated drop: %d", code)
			}
			if binder.Len() != 1 {
				t.Fatalf("bindings after recreate: %d, want 1", binder.Len())
			}
			if code := do("node:bob", "POST", "session-slow"); code != 403 {
				t.Fatalf("cross-principal after recreate: %d, want 403", code)
			}
			continue
		}
		// Completion refreshed the binding: still bound,
		// cross-principal 403, owner reuse works.
		if binder.Len() != 1 {
			t.Fatalf("bindings after slow POST: %d, want 1", binder.Len())
		}
		advance(30 * time.Minute)
		if code := do("node:bob", "POST", "session-slow"); code != 403 {
			t.Fatalf("cross-principal after slow POST: %d, want 403", code)
		}
		if code := do("node:alice", "POST", "session-slow"); code != 200 {
			t.Fatalf("owner reuse after slow POST: %d", code)
		}
	}
}

// Regression: ending a session under an in-flight POST must not
// bypass either cap. The terminated binding keeps counting toward
// the global and per-principal caps until the last in-flight POST
// completes and drops it, and completion never rebinds it — the
// old drop-then-rebind cycle freed the slot on DELETE/404, let
// new sessions fill the cap, then reinserted past it, growing Len
// by one per cycle.
func TestSessionBinderTerminatedCountsTowardCapsCycle(t *testing.T) {
	audit, _ := OpenAudit("")
	binder := NewSessionBinder()
	binder.max = 2
	binder.maxPerPrincipal = 1
	type blockState struct {
		started chan struct{}
		release chan struct{}
	}
	var block atomic.Pointer[blockState]
	var block2 atomic.Pointer[blockState]
	var issued atomic.Int64
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Header.Get("X-Block") == "1":
			st := block.Load()
			close(st.started)
			<-st.release
			w.WriteHeader(http.StatusOK)
		case r.Header.Get("X-Block") == "2":
			st := block2.Load()
			close(st.started)
			<-st.release
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodDelete:
			w.WriteHeader(http.StatusNoContent)
		case r.Header.Get("X-Force-404") == "1":
			http.Error(w, "session not found", http.StatusNotFound)
		case r.Header.Get("Mcp-Session-Id") == "":
			id := r.Header.Get("X-Issue")
			if id == "" {
				id = fmt.Sprintf("session-%d", issued.Add(1))
			}
			w.Header().Set("Mcp-Session-Id", id)
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18"}}`)
		default:
			w.WriteHeader(http.StatusOK)
		}
	})
	handler := binder.Wrap(audit, next)
	do := func(principal, method, session string, headers ...string) (int, string) {
		req := httptest.NewRequest(method, "/mcp", nil)
		if session != "" {
			req.Header.Set("Mcp-Session-Id", session)
		}
		for i := 0; i+1 < len(headers); i += 2 {
			req.Header.Set(headers[i], headers[i+1])
		}
		ctx := mcpserver.WithPrincipal(req.Context(), principal)
		ctx = mcpserver.WithDocumentAccess(ctx, protocol.AccessFull)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req.WithContext(ctx))
		return rec.Code, rec.Header().Get("Mcp-Session-Id")
	}
	for cycle, endBy404 := range []bool{false, true, false} {
		code, aliceSession := do("node:alice", "POST", "")
		if code != 200 || aliceSession == "" {
			t.Fatalf("cycle %d alice create: code=%d session=%q", cycle, code, aliceSession)
		}
		if binder.Len() != 1 {
			t.Fatalf("cycle %d bindings after create: %d, want 1", cycle, binder.Len())
		}
		st := &blockState{started: make(chan struct{}), release: make(chan struct{})}
		block.Store(st)
		slowDone := make(chan int, 1)
		go func() {
			code, _ := do("node:alice", "POST", aliceSession, "X-Block", "1")
			slowDone <- code
		}()
		<-st.started
		// End the session under the in-flight POST.
		if endBy404 {
			if code, _ := do("node:alice", "GET", aliceSession, "X-Force-404", "1"); code != 404 {
				t.Fatalf("cycle %d ending GET: %d, want 404", cycle, code)
			}
		} else {
			if code, _ := do("node:alice", "DELETE", aliceSession); code != 204 {
				t.Fatalf("cycle %d ending DELETE: %d, want 204", cycle, code)
			}
		}
		if binder.Len() != 1 {
			t.Fatalf("cycle %d bindings after end: %d, want 1 terminated retained", cycle, binder.Len())
		}
		// Terminated counts toward alice's per-principal cap.
		if code, _ := do("node:alice", "POST", ""); code != 503 {
			t.Fatalf("cycle %d alice create over per-principal cap: %d, want 503", cycle, code)
		}
		// Bob takes the second global slot; carol is over it.
		code, bobSession := do("node:bob", "POST", "")
		if code != 200 || bobSession == "" {
			t.Fatalf("cycle %d bob create: code=%d session=%q", cycle, code, bobSession)
		}
		if binder.Len() != 2 {
			t.Fatalf("cycle %d bindings at global cap: %d, want 2", cycle, binder.Len())
		}
		if code, _ := do("node:carol", "POST", ""); code != 503 {
			t.Fatalf("cycle %d carol create over global cap: %d, want 503", cycle, code)
		}
		if code, _ := do("node:bob", "DELETE", bobSession); code != 204 {
			t.Fatalf("cycle %d bob delete: %d, want 204", cycle, code)
		}
		if binder.Len() != 1 {
			t.Fatalf("cycle %d bindings after bob delete: %d, want 1 terminated retained", cycle, binder.Len())
		}
		// Last in-flight completion drops the terminated
		// binding; no rebind past either cap.
		close(st.release)
		if code := <-slowDone; code != 200 {
			t.Fatalf("cycle %d slow POST completion: %d, want 200", cycle, code)
		}
		if binder.Len() != 0 {
			t.Fatalf("cycle %d bindings after completion: %d, want 0 (rebound?)", cycle, binder.Len())
		}
	}
	// Two in-flight POSTs: only the last completion drops the
	// terminated binding.
	code, aliceSession := do("node:alice", "POST", "")
	if code != 200 || aliceSession == "" {
		t.Fatalf("two-slow create: code=%d session=%q", code, aliceSession)
	}
	st1 := &blockState{started: make(chan struct{}), release: make(chan struct{})}
	st2 := &blockState{started: make(chan struct{}), release: make(chan struct{})}
	block.Store(st1)
	block2.Store(st2)
	slow1 := make(chan int, 1)
	slow2 := make(chan int, 1)
	go func() {
		code, _ := do("node:alice", "POST", aliceSession, "X-Block", "1")
		slow1 <- code
	}()
	<-st1.started
	go func() {
		code, _ := do("node:alice", "POST", aliceSession, "X-Block", "2")
		slow2 <- code
	}()
	<-st2.started
	if code, _ := do("node:alice", "DELETE", aliceSession); code != 204 {
		t.Fatalf("two-slow delete: %d, want 204", code)
	}
	if code, _ := do("node:alice", "DELETE", aliceSession); code != 204 {
		t.Fatalf("two-slow repeat delete: %d, want 204", code)
	}
	close(st1.release)
	if code := <-slow1; code != 200 {
		t.Fatalf("two-slow first completion: %d, want 200", code)
	}
	if binder.Len() != 1 {
		t.Fatalf("bindings after first of two completions: %d, want 1 terminated retained", binder.Len())
	}
	if code, _ := do("node:alice", "POST", ""); code != 503 {
		t.Fatalf("alice create while terminated retained: %d, want 503", code)
	}
	close(st2.release)
	if code := <-slow2; code != 200 {
		t.Fatalf("two-slow last completion: %d, want 200", code)
	}
	if binder.Len() != 0 {
		t.Fatalf("bindings after last completion: %d, want 0", binder.Len())
	}
	// A 404 POST with no other POST in flight drops at its own
	// completion (its refcount is the last one).
	code, aliceSession = do("node:alice", "POST", "")
	if code != 200 || aliceSession == "" {
		t.Fatalf("404-post create: code=%d session=%q", code, aliceSession)
	}
	if code, _ := do("node:alice", "POST", aliceSession, "X-Force-404", "1"); code != 404 {
		t.Fatalf("404 POST: %d, want 404", code)
	}
	if binder.Len() != 0 {
		t.Fatalf("bindings after 404 POST: %d, want 0", binder.Len())
	}
	// Reissue of a terminated ID converts the retained slot to
	// the new creator in place: Len does not grow, the new owner
	// can use it, and the old POST's completion does not drop it.
	code, aliceSession = do("node:alice", "POST", "")
	if code != 200 || aliceSession == "" {
		t.Fatalf("reissue create: code=%d session=%q", code, aliceSession)
	}
	st := &blockState{started: make(chan struct{}), release: make(chan struct{})}
	block.Store(st)
	slowDone := make(chan int, 1)
	go func() {
		code, _ := do("node:alice", "POST", aliceSession, "X-Block", "1")
		slowDone <- code
	}()
	<-st.started
	if code, _ := do("node:alice", "DELETE", aliceSession); code != 204 {
		t.Fatalf("reissue delete: %d, want 204", code)
	}
	if code, id := do("node:bob", "POST", "", "X-Issue", aliceSession); code != 200 || id != aliceSession {
		t.Fatalf("bob reissue create: code=%d session=%q", code, id)
	}
	if binder.Len() != 1 {
		t.Fatalf("bindings after terminated reissue: %d, want 1 converted in place", binder.Len())
	}
	if code, _ := do("node:bob", "POST", aliceSession); code != 200 {
		t.Fatalf("bob reuse reissued terminated ID: %d, want 200", code)
	}
	if code, _ := do("node:alice", "POST", aliceSession); code != 403 {
		t.Fatalf("alice reuse converted ID: %d, want 403", code)
	}
	close(st.release)
	if code := <-slowDone; code != 200 {
		t.Fatalf("reissue slow completion: %d, want 200", code)
	}
	if binder.Len() != 1 {
		t.Fatalf("bindings after old completion: %d, want 1 converted binding kept", binder.Len())
	}
	if code, _ := do("node:bob", "DELETE", aliceSession); code != 204 || binder.Len() != 0 {
		t.Fatalf("bob delete converted: code=%d bindings=%d, want 204/0", code, binder.Len())
	}
}

// GET neither pauses nor resets the SDK idle timer, so it must not
// refresh the binding: a GET before expiry does not extend the
// session, and a GET against the expired tombstone does not push
// its pruning out.
func TestSessionBinderGETDoesNotRefresh(t *testing.T) {
	audit, _ := OpenAudit("")
	binder := NewSessionBinder()
	binder.ttl = time.Hour
	binder.grace = 5 * time.Minute
	now := time.Unix(1700000000, 0)
	binder.now = func() time.Time { return now }
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Mcp-Session-Id") == "" {
			w.Header().Set("Mcp-Session-Id", "session-get")
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18"}}`)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	handler := binder.Wrap(audit, next)
	do := func(principal, method, session string) int {
		req := httptest.NewRequest(method, "/mcp", nil)
		if session != "" {
			req.Header.Set("Mcp-Session-Id", session)
		}
		ctx := mcpserver.WithPrincipal(req.Context(), principal)
		ctx = mcpserver.WithDocumentAccess(ctx, protocol.AccessFull)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req.WithContext(ctx))
		return rec.Code
	}
	if code := do("node:alice", "POST", ""); code != 200 {
		t.Fatalf("create: %d", code)
	}
	now = now.Add(30 * time.Minute)
	if code := do("node:alice", "GET", "session-get"); code != 200 {
		t.Fatalf("GET before expiry: %d", code)
	}
	// 61m after the creating POST (31m after the GET): expired.
	now = now.Add(31 * time.Minute)
	if code := do("node:alice", "POST", "session-get"); code != 404 {
		t.Fatalf("owner reuse after GET: %d, want 404 (GET refreshed?)", code)
	}
	if code := do("node:bob", "POST", "session-get"); code != 403 {
		t.Fatalf("cross-principal tombstone: %d, want 403", code)
	}
	if code := do("node:alice", "GET", "session-get"); code != 404 {
		t.Fatalf("owner GET of tombstone: %d, want 404", code)
	}
	if binder.Len() != 1 {
		t.Fatalf("tombstone bindings: %d, want 1", binder.Len())
	}
	// Past ttl+grace on the creating POST's clock: pruned despite
	// the intervening GETs, and the reissued ID binds to bob.
	now = now.Add(10 * time.Minute)
	if code := do("node:bob", "POST", ""); code != 200 {
		t.Fatalf("bob reissue create: %d", code)
	}
	if binder.Len() != 1 {
		t.Fatalf("bindings after reissue: %d, want 1", binder.Len())
	}
	if code := do("node:bob", "POST", "session-get"); code != 200 {
		t.Fatalf("bob reuse reissued: %d", code)
	}
	if code := do("node:alice", "POST", "session-get"); code != 403 {
		t.Fatalf("alice reuse reissued: %d, want 403", code)
	}
}

// Parent safety walks the whole ancestor chain to the root: a safe
// directory under a group/other-writable non-sticky grandparent is
// replaceable wholesale and rejects; a writable sticky ancestor
// owned by the effective account (like root-owned /tmp above the
// temp dir) is the exception.
func TestCheckParentSafetyChainToRoot(t *testing.T) {
	base := tempDir0700(t)
	shared := filepath.Join(base, "shared")
	inner := filepath.Join(shared, "inner")
	if err := os.MkdirAll(inner, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(shared, 0o755) })
	target := filepath.Join(inner, "file")
	if err := os.Chmod(inner, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(shared, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := checkParentSafety("test", target, true); err == nil {
		t.Fatal("0700 dir under 0777 grandparent accepted (ownerRequired)")
	}
	if err := checkParentSafety("test", target, false); err == nil {
		t.Fatal("0700 dir under 0777 grandparent accepted (mode only)")
	}
	if err := os.Chmod(shared, os.ModeSticky|0o777); err != nil {
		t.Fatal(err)
	}
	if err := checkParentSafety("test", target, true); err != nil {
		t.Fatalf("sticky writable ancestor owned by euid rejected: %v", err)
	}
	if err := checkParentSafety("test", target, false); err != nil {
		t.Fatalf("sticky writable ancestor rejected (mode only): %v", err)
	}
	if err := os.Chmod(shared, 0o770); err != nil {
		t.Fatal(err)
	}
	if err := checkParentSafety("test", target, true); err == nil {
		t.Fatal("0700 dir under 0770 grandparent accepted")
	}
	if err := os.Chmod(shared, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := checkParentSafety("test", target, true); err != nil {
		t.Fatalf("safe ancestor chain rejected: %v", err)
	}
}

// At the cap, a POST carrying a stale/unknown session ID gets the
// SDK's 404 re-initialize signal, not a 503: only a POST with no
// presented ID can create a session, so only it reserves a slot.
func TestSessionBinderStaleIDAtCapGets404(t *testing.T) {
	audit, _ := OpenAudit("")
	binder := NewSessionBinder()
	binder.max = 1
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Mcp-Session-Id") == "" {
			w.Header().Set("Mcp-Session-Id", "session-1")
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18"}}`)
			return
		}
		if r.Header.Get("Mcp-Session-Id") != "session-1" {
			http.Error(w, "session not found", http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	handler := binder.Wrap(audit, next)
	do := func(principal, session string) int {
		req := httptest.NewRequest("POST", "/mcp", nil)
		if session != "" {
			req.Header.Set("Mcp-Session-Id", session)
		}
		ctx := mcpserver.WithPrincipal(req.Context(), principal)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req.WithContext(ctx))
		return rec.Code
	}
	if code := do("node:alice", ""); code != 200 {
		t.Fatalf("create: %d", code)
	}
	if code := do("node:bob", "stale-session"); code != 404 {
		t.Fatalf("stale ID at cap: %d, want 404 not 503", code)
	}
	if code := do("node:alice", "stale-session"); code != 404 {
		t.Fatalf("owner stale ID at cap: %d, want 404", code)
	}
	if code := do("node:bob", ""); code != 503 {
		t.Fatalf("create at cap: %d, want 503", code)
	}
	if code := do("node:alice", "session-1"); code != 200 {
		t.Fatalf("reuse at cap: %d", code)
	}
}

// Duplicate and case-variant JSON keys fail startup at every config
// level, and caller entries are strictly validated/canonicalized.
func TestConfigDuplicateCaseKeysAndCallerEntries(t *testing.T) {
	sum := sha256.Sum256([]byte(testToken))
	hash := hex.EncodeToString(sum[:])
	writeRaw := func(body string) string {
		path := filepath.Join(t.TempDir(), "config.json")
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	bad := map[string]string{
		"duplicate allowed_callers": fmt.Sprintf(
			`{"token_sha256":%q,"allowed_callers":["tag:agent"],"allowed_callers":["tag:evil"]}`, hash),
		"unknown key": fmt.Sprintf(
			`{"token_sha256":%q,"allowed_callers":["tag:agent"],"\\u0061llowed_callers":["tag:evil"]}`, hash),
		"case-variant key": fmt.Sprintf(
			`{"token_sha256":%q,"Allowed_Callers":["tag:agent"]}`, hash),
		"duplicate pack key": fmt.Sprintf(
			`{"token_sha256":%q,"allowed_callers":["tag:agent"],"document_pack":{"config_version":1,"config_version":1,"enabled":false,"deployment_profile":"off"}}`, hash),
		"case-variant pack key": fmt.Sprintf(
			`{"token_sha256":%q,"allowed_callers":["tag:agent"],"document_pack":{"config_version":1,"Enabled":false,"deployment_profile":"off"}}`, hash),
		"case-variant principal key": fmt.Sprintf(
			`{"token_sha256":%q,"allowed_callers":["tag:agent"],"document_pack":{"config_version":1,"enabled":false,"deployment_profile":"off","principal_access":[{"Match":"tag:agent","access":"read"}]}}`, hash),
		"duplicate principal key": fmt.Sprintf(
			`{"token_sha256":%q,"allowed_callers":["tag:agent"],"document_pack":{"config_version":1,"enabled":false,"deployment_profile":"off","principal_access":[{"match":"tag:agent","match":"tag:evil","access":"read"}]}}`, hash),
	}
	for name, body := range bad {
		if _, err := LoadConfig(writeRaw(body)); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
	for _, entry := range []string{
		"tag:tag:agent", "node:alice|user:bob", "node:*", "node:a..b",
		"node:-alice.example.ts.net", "node:alice.example.ts.net:443", "user:alice@@example.com",
		"user:alice@example.com:extra", "user:alice,bob", " node:alice.example.ts.net",
		"node: alice.example.ts.net", "tag:-agent", "tag:agent-", "everyone", "node:",
		"user:.alice@example.com", "node:" + strings.Repeat("a", 64) + ".ts.net",
	} {
		if _, err := LoadConfig(writeConfig(t, 0o600, func(c map[string]any) {
			c["allowed_callers"] = []string{entry}
		})); err == nil {
			t.Fatalf("caller entry %q accepted", entry)
		}
	}
	if _, err := LoadConfig(writeConfig(t, 0o600, func(c map[string]any) {
		c["allowed_callers"] = []string{"tag:agent", "TAG:AGENT"}
	})); err == nil {
		t.Fatal("duplicate allowed_callers accepted")
	}
	cfg, err := LoadConfig(writeConfig(t, 0o600, func(c map[string]any) {
		c["allowed_callers"] = []string{
			"NODE:ALICE.EXAMPLE.TS.NET.", "Tag:agent", "user:Owner@Example.COM",
		}
	}))
	if err != nil {
		t.Fatalf("canonicalizable caller entries rejected: %v", err)
	}
	want := []string{"node:alice.example.ts.net", "tag:agent", "user:owner@example.com"}
	for i := range want {
		if cfg.AllowedCallers[i] != want[i] {
			t.Fatalf("allowed_callers[%d] = %q, want %q", i, cfg.AllowedCallers[i], want[i])
		}
	}
}

// audit_log is validated with or without the pack: absolute,
// non-symlink, single-link, 0600, never aliasing the config file
// or tsnet state. OpenAudit enforces the same on its own.
func TestAuditLogPathValidation(t *testing.T) {
	if _, err := LoadConfig(writeConfig(t, 0o600, func(c map[string]any) {
		c["audit_log"] = "relative/audit.jsonl"
	})); err == nil {
		t.Fatal("relative audit_log accepted")
	}
	dir := tempDir0700(t)
	target := filepath.Join(dir, "target.jsonl")
	if err := os.WriteFile(target, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "audit.jsonl")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(writeConfig(t, 0o600, func(c map[string]any) {
		c["audit_log"] = link
	})); err == nil {
		t.Fatal("symlink audit_log accepted")
	}
	if _, err := OpenAudit(link); err == nil {
		t.Fatal("OpenAudit followed symlink")
	}
	// Dangling symlink audit_log.
	dangling := filepath.Join(dir, "dangling.jsonl")
	if err := os.Symlink(filepath.Join(dir, "missing.jsonl"), dangling); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(writeConfig(t, 0o600, func(c map[string]any) {
		c["audit_log"] = dangling
	})); err == nil {
		t.Fatal("dangling symlink audit_log accepted")
	}
	// Audit aliasing the config file itself.
	sum := sha256.Sum256([]byte(testToken))
	configPath := filepath.Join(t.TempDir(), "config.json")
	data, _ := json.Marshal(map[string]any{
		"token_sha256":    hex.EncodeToString(sum[:]),
		"allowed_callers": []string{"tag:agent"},
		"audit_log":       configPath,
	})
	if err := os.WriteFile(configPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(configPath); err == nil {
		t.Fatal("audit_log aliasing config accepted")
	}
	// Audit inside tsnet state rejects; beside it loads.
	stateDir := tempDir0700(t)
	if _, err := LoadConfigForInstance(writeConfig(t, 0o600, func(c map[string]any) {
		c["audit_log"] = filepath.Join(stateDir, "tsnet", "audit.jsonl")
	}), stateDir); err == nil {
		t.Fatal("audit_log inside tsnet state accepted")
	}
	if _, err := LoadConfigForInstance(writeConfig(t, 0o600, func(c map[string]any) {
		c["audit_log"] = filepath.Join(stateDir, "audit.jsonl")
	}), stateDir); err != nil {
		t.Fatalf("audit_log beside tsnet state rejected: %v", err)
	}
	// Hard-linked and too-open existing audit files reject.
	hard := filepath.Join(dir, "hard.jsonl")
	if err := os.Link(target, hard); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(writeConfig(t, 0o600, func(c map[string]any) {
		c["audit_log"] = hard
	})); err == nil {
		t.Fatal("hard-linked audit_log accepted")
	}
	if _, err := OpenAudit(hard); err == nil {
		t.Fatal("OpenAudit accepted hard-linked audit log")
	}
	open := filepath.Join(tempDir0700(t), "audit.jsonl")
	if err := os.WriteFile(open, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenAudit(open); err == nil {
		t.Fatal("OpenAudit accepted 0644 audit log")
	}
	if _, err := LoadConfig(writeConfig(t, 0o600, func(c map[string]any) {
		c["audit_log"] = open
	})); err == nil {
		t.Fatal("0644 audit_log accepted at load")
	}
	// Desktop socket under a group-writable parent rejects.
	shared := t.TempDir()
	if err := os.Chmod(shared, 0o770); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(writeConfig(t, 0o600, func(c map[string]any) {
		c["desktop_socket"] = filepath.Join(shared, "desktop.sock")
	})); err == nil {
		t.Fatal("desktop_socket under group-writable parent accepted")
	}
}

// Enabled allowed/export roots and the worker socket parent carry
// owner/mode checks; a writable parent that could replace a root
// rejects too.
func TestDocumentPackRootAndSocketParentModes(t *testing.T) {
	pack := validPack(t)
	if err := os.Chmod(pack["allowed_roots"].([]string)[0], 0o777); err != nil {
		t.Fatal(err)
	}
	if _, err := loadWithPack(t, pack); err == nil {
		t.Fatal("0777 allowed root accepted")
	}
	pack = validPack(t)
	if err := os.Chmod(pack["export_roots"].([]string)[0], 0o770); err != nil {
		t.Fatal(err)
	}
	if _, err := loadWithPack(t, pack); err == nil {
		t.Fatal("0770 export root accepted")
	}
	pack = validPack(t)
	if err := os.Chmod(pack["allowed_roots"].([]string)[0], 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := loadWithPack(t, pack); err != nil {
		t.Fatalf("0755 allowed root rejected: %v", err)
	}
	// Root under a group/other-writable non-sticky parent.
	pack = validPack(t)
	shared := t.TempDir()
	if err := os.Chmod(shared, 0o777); err != nil {
		t.Fatal(err)
	}
	inbox := filepath.Join(shared, "inbox")
	if err := os.Mkdir(inbox, 0o700); err != nil {
		t.Fatal(err)
	}
	pack["allowed_roots"] = []string{inbox}
	if _, err := loadWithPack(t, pack); err == nil {
		t.Fatal("allowed root under 0777 parent accepted")
	}
	// Worker socket parent must exist and be exactly 0700.
	pack = validPack(t)
	base := filepath.Dir(pack["docstore_dir"].(string))
	sockDir := filepath.Join(base, "sockdir")
	if err := os.Mkdir(sockDir, 0o755); err != nil {
		t.Fatal(err)
	}
	pack["worker_socket"] = filepath.Join(sockDir, "w.sock")
	if _, err := loadWithPack(t, pack); err == nil {
		t.Fatal("worker socket under 0755 parent accepted")
	}
	if err := os.Chmod(sockDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := loadWithPack(t, pack); err != nil {
		t.Fatalf("worker socket under 0700 parent rejected: %v", err)
	}
	pack = validPack(t)
	base = filepath.Dir(pack["docstore_dir"].(string))
	pack["worker_socket"] = filepath.Join(base, "missing", "w.sock")
	if _, err := loadWithPack(t, pack); err == nil {
		t.Fatal("worker socket under missing parent accepted when enabled")
	}
}

// Bearer scheme is case-insensitive with flexible spacing; WhoIs
// components carrying identity separators or excess length reject,
// while a long legitimate node+user principal (>512 bytes) works.
func TestAuthBearerInteropAndPrincipalBounds(t *testing.T) {
	cfg, err := LoadConfig(writeConfig(t, 0o600, nil))
	if err != nil {
		t.Fatal(err)
	}
	audit, _ := OpenAudit("")
	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	for header, want := range map[string]int{
		"Bearer " + testToken:          200,
		"bearer " + testToken:          200,
		"BEARER  " + testToken:         200,
		"Bearer\t" + testToken:         200,
		"Bearer\t " + testToken:        200,
		"Bearer \t" + testToken:        200,
		"Bearer\t \t" + testToken:      200,
		"Bearer " + testToken + " x":   401,
		"Bearer\t " + testToken + " x": 401,
		"Basic " + testToken:           401,
		"Bearer":                       401,
		"Bearer " + testToken + " ":    200,
	} {
		req := httptest.NewRequest("POST", "/mcp", nil)
		req.Header.Set("Authorization", header)
		rec := httptest.NewRecorder()
		Auth(cfg, nil, audit, ok).ServeHTTP(rec, req)
		if rec.Code != want {
			t.Fatalf("Authorization %q: %d, want %d", header, rec.Code, want)
		}
	}
	// Separator-bearing or overlong WhoIs identities reject even
	// when an allowlist entry would otherwise match.
	for name, caller := range map[string]*Caller{
		"node separator": {NodeName: "client-node.example.ts.net|user:evil@example.com"},
		"user separator": {NodeName: "client-node.example.ts.net", UserLogin: "a|user:b@example.com"},
		"tag comma":      {NodeName: "other.example.ts.net", Tags: []string{"tag:agent,evil"}},
		"bare tag":       {NodeName: "other.example.ts.net", Tags: []string{"muse"}},
		"long node":      {NodeName: strings.Repeat("a", 254)},
		"many tags": {NodeName: "other.example.ts.net", Tags: func() []string {
			tags := make([]string, 65)
			for i := range tags {
				tags[i] = "tag:agent"
			}
			return tags
		}()},
	} {
		req := httptest.NewRequest("POST", "/mcp", nil)
		req.Header.Set("Authorization", "Bearer "+testToken)
		rec := httptest.NewRecorder()
		Auth(cfg, fakeWhoIs{caller: caller}, audit, ok).ServeHTTP(rec, req)
		if rec.Code != 403 {
			t.Fatalf("%s: %d, want 403", name, rec.Code)
		}
	}
	// Long legitimate principal: node near 253 + user near 254
	// exceeds the old 512 cap and must still bind a session.
	longNode := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) +
		"." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 53) + ".ts.net"
	longUser := strings.Repeat("u", 240) + "@example.com"
	cfg, err = LoadConfig(writeConfig(t, 0o600, func(c map[string]any) {
		c["allowed_callers"] = []string{"node:" + longNode}
	}))
	if err != nil {
		t.Fatal(err)
	}
	caller := &Caller{NodeName: longNode, UserLogin: longUser}
	if len(caller.Identity()) <= 512 {
		t.Fatalf("test principal only %d bytes", len(caller.Identity()))
	}
	binder := NewSessionBinder()
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Mcp-Session-Id", "session-long")
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18"}}`)
	})
	req := httptest.NewRequest("POST", "/mcp", nil)
	req.Header.Set("Authorization", "bearer "+testToken)
	rec := httptest.NewRecorder()
	Auth(cfg, fakeWhoIs{caller: caller}, audit,
		binder.Wrap(audit, next)).ServeHTTP(rec, req)
	if rec.Code != 200 || binder.Len() != 1 {
		t.Fatalf("long principal session: code=%d bindings=%d", rec.Code, binder.Len())
	}
}
