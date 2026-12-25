package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/deepyeet/remote-mcp/internal/mcpserver"
)

const testToken = "test-token-test-token-test-token-0123456789"

func writeConfig(t *testing.T, perm os.FileMode, mutate func(map[string]any)) string {
	t.Helper()
	sum := sha256.Sum256([]byte(testToken))
	cfg := map[string]any{
		"token_sha256":    hex.EncodeToString(sum[:]),
		"allowed_callers": []string{"node:muse-vm.tail1d4696.ts.net", "tag:muse"},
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
		{"whois node match", fakeWhoIs{caller: &Caller{NodeName: "muse-vm.tail1d4696.ts.net"}}, testToken, 200},
		{"whois tag match", fakeWhoIs{caller: &Caller{NodeName: "other.ts.net", Tags: []string{"tag:muse"}}}, testToken, 200},
		{"whois no match", fakeWhoIs{caller: &Caller{NodeName: "evil.ts.net", UserLogin: "evil@example.com"}}, testToken, 403},
		{"whois error", fakeWhoIs{err: errors.New("boom")}, testToken, 403},
		{"whois nil caller", fakeWhoIs{}, testToken, 403},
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
	out := SummarizeArgs("exec_command", json.RawMessage(`{"cmd":"ls -la","env":{"SECRET":"hunter2"},"content":"file body","path":"/tmp/x"}`))
	blob, _ := json.Marshal(out)
	if strings.Contains(string(blob), "hunter2") || strings.Contains(string(blob), "file body") {
		t.Fatalf("audit summary leaked values: %s", blob)
	}
	if out["cmd"] != "ls -la" {
		t.Fatalf("cmd not kept: %v", out)
	}
}

func TestAuditWritesJSONL0600(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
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
