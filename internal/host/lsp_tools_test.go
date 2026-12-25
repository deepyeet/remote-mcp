package host

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/deepyeet/remote-mcp/internal/lsp"
)

func initTempLSPGitRepo(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	if resolved, err := filepath.EvalSymlinks(dir); err == nil {
		dir = resolved
	}
	run := func(args ...string) {
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	run("init", "-q")
	run("config", "user.email", "t@example.com")
	run("config", "user.name", "Test")
	for rel, body := range files {
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	run("add", ".")
	run("commit", "-q", "-m", "init")
	return dir
}

func TestLSPToolsDisabledByDefault(t *testing.T) {
	rt, err := New()
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()

	// Not advertised in Runtime.Tools() when disabled.
	for _, tool := range rt.Tools() {
		if strings.HasPrefix(tool.Name, "lsp_") {
			t.Fatalf("disabled LSP tool %q advertised in Runtime.Tools()", tool.Name)
		}
	}

	// Direct Call returns error naming lsp.enabled.
	for _, tc := range []struct {
		name string
		args string
	}{
		{"lsp_status", `{}`},
		{"lsp_diagnostics", `{}`},
		{"lsp_navigate", `{"action":"hover"}`},
		{"lsp_rename", `{"path":"a.go","line":1,"symbol":"x","new_name":"y"}`},
	} {
		_, err := rt.Call(context.Background(), "test", tc.name, json.RawMessage(tc.args))
		if err == nil || !strings.Contains(err.Error(), "lsp.enabled") {
			t.Fatalf("Call(%s) when disabled = %v, want lsp.enabled error", tc.name, err)
		}
	}

	// Enabled advertises all 4; disabled_tools still wins over Features.LSP.
	root := t.TempDir()
	rt.SetFeatures(Features{
		LSP:       true,
		LSPConfig: lsp.Config{Roots: []string{root}},
	})
	if err := rt.SetDisabledTools([]string{"lsp_rename"}); err != nil {
		t.Fatal(err)
	}
	advertised := map[string]bool{}
	for _, tool := range rt.Tools() {
		advertised[tool.Name] = true
	}
	for _, want := range []string{"lsp_status", "lsp_diagnostics", "lsp_navigate"} {
		if !advertised[want] {
			t.Errorf("%s not advertised when LSP enabled", want)
		}
	}
	if advertised["lsp_rename"] {
		t.Error("disabled_tools must win over Features.LSP for lsp_rename")
	}
	_, err = rt.Call(context.Background(), "test", "lsp_rename",
		json.RawMessage(`{"path":"a.go","line":1,"symbol":"x","new_name":"y"}`))
	if err == nil || !strings.Contains(err.Error(), "disabled on this instance") {
		t.Fatalf("disabled_tools Call(lsp_rename) = %v, want disabled error", err)
	}
}

func TestLSPDetectRepoLanguage(t *testing.T) {
	goRepo := initTempLSPGitRepo(t, map[string]string{
		"go.mod":  "module example.com/m\n\ngo 1.22\n",
		"main.go": "package main\n",
		"util.py": "x = 1\n", // no python project marker -> go.mod uniquely selects go
	})
	lang, err := detectRepoLanguage(context.Background(), goRepo)
	if err != nil || lang != "go" {
		t.Fatalf("go repo detect = %q, %v", lang, err)
	}

	ambig := initTempLSPGitRepo(t, map[string]string{
		"go.mod":         "module example.com/m\n",
		"pyproject.toml": "[project]\nname='x'\n",
	})
	if _, err := detectRepoLanguage(context.Background(), ambig); err == nil {
		t.Fatal("ambiguous multi-language repo must error")
	}
}

func TestLSPToolsEndToEndWithGopls(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil {
		t.Skip("no home dir")
	}
	goplsBin := filepath.Join(home, ".local", "bin", "gopls")
	if _, err := os.Stat(goplsBin); err != nil {
		t.Skip("gopls not installed at ~/.local/bin/gopls")
	}

	repo := initTempLSPGitRepo(t, map[string]string{
		"go.mod":   "module example.com/hostlsp\n\ngo 1.22\n",
		"a.go":     "package hostlsp\n\nfunc OldFunc(x int) int { return x + 1 }\n",
		"b.go":     "package hostlsp\n\nfunc Use() int { return OldFunc(2) }\n",
		"notes.md": "Remember OldFunc in docs.\n",
	})

	rt, err := New()
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	rt.SetFeatures(Features{
		LSP: true,
		LSPConfig: lsp.Config{
			Roots:   []string{repo},
			Servers: map[string]string{"go": goplsBin},
		},
	})

	// 1. lsp_status starts nothing.
	res, err := rt.lspStatus(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var st lsp.Status
	if err := json.Unmarshal(res.Data, &st); err != nil || !st.Enabled || len(st.Instances) != 0 {
		t.Fatalf("unexpected lsp_status: %s err=%v", res.Data, err)
	}

	// 2. lsp_diagnostics auto-detects Go.
	res, err = rt.lspDiagnostics(context.Background(), LSPDiagnosticsInput{Cwd: repo})
	if err != nil {
		t.Fatal(err)
	}
	var dr lsp.DiagResult
	if err := json.Unmarshal(res.Data, &dr); err != nil || !dr.Complete || dr.Totals.Errors != 0 {
		t.Fatalf("unexpected lsp_diagnostics: %s err=%v", res.Data, err)
	}

	// 3. lsp_navigate references.
	line := 3
	res, err = rt.lspNavigate(context.Background(), LSPNavigateInput{
		Action: "references", Path: "a.go", Line: &line, Symbol: "OldFunc", Cwd: repo,
	})
	if err != nil {
		t.Fatal(err)
	}
	var nr lsp.NavResult
	if err := json.Unmarshal(res.Data, &nr); err != nil || len(nr.Locations) < 2 {
		t.Fatalf("unexpected lsp_navigate: %s err=%v", res.Data, err)
	}

	// 4. lsp_rename dry_run writes nothing and returns atomic_edit shape + unrenamed_matches.
	res, err = rt.lspRename(context.Background(), LSPRenameInput{
		Path: "a.go", Line: 3, Symbol: "OldFunc", NewName: "NewFunc", DryRun: true, Cwd: repo,
	})
	if err != nil {
		t.Fatal(err)
	}
	var rr map[string]any
	if err := json.Unmarshal(res.Data, &rr); err != nil {
		t.Fatal(err)
	}
	if rr["dry_run"] != true || rr["atomic_across_files"] != false {
		t.Fatalf("dry_run result wrong shape: %s", res.Data)
	}
	matches, _ := rr["unrenamed_matches"].([]any)
	if len(matches) != 1 {
		t.Fatalf("expected 1 unrenamed_match in notes.md, got %s", res.Data)
	}
	diskA, _ := os.ReadFile(filepath.Join(repo, "a.go"))
	if !strings.Contains(string(diskA), "OldFunc") {
		t.Fatal("dry_run modified disk!")
	}

	// 5. lsp_rename real commit updates a.go and b.go atomically via commitAtomicPlans.
	res, err = rt.lspRename(context.Background(), LSPRenameInput{
		Path: "a.go", Line: 3, Symbol: "OldFunc", NewName: "NewFunc", DryRun: false, Cwd: repo,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Error != "" {
		t.Fatalf("unexpected commit error: %s", res.Error)
	}
	diskA, _ = os.ReadFile(filepath.Join(repo, "a.go"))
	diskB, _ := os.ReadFile(filepath.Join(repo, "b.go"))
	if !strings.Contains(string(diskA), "func NewFunc(") || !strings.Contains(string(diskB), "return NewFunc(2)") {
		t.Fatalf("rename did not commit both files:\na=%s\nb=%s", diskA, diskB)
	}
}
