package lsp

// Real-server integration tests (PLAN2-OPUS 5.5 + section 9 checks).
// Guarded by LSP_IT=1 and skipped individually if a server binary is
// not installed at the operator path (or LSP_<LANG>_BIN override).
// Never installs or downloads anything.

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func requireIntegrationServer(t *testing.T, lang string) string {
	t.Helper()
	if os.Getenv("LSP_IT") != "1" {
		t.Skip("set LSP_IT=1 to run real language-server integration tests")
	}
	home := userHome()
	var candidates []string
	switch lang {
	case "go":
		if p := os.Getenv("LSP_GO_BIN"); p != "" {
			candidates = append(candidates, p)
		}
		candidates = append(candidates, filepath.Join(home, ".local", "bin", "gopls"))
	case "python":
		if p := os.Getenv("LSP_PYTHON_BIN"); p != "" {
			candidates = append(candidates, p)
		}
		candidates = append(candidates, filepath.Join(home, ".local", "lib", "lsp", "node_modules", ".bin", "basedpyright-langserver"))
	case "typescript":
		if p := os.Getenv("LSP_TYPESCRIPT_BIN"); p != "" {
			candidates = append(candidates, p)
		}
		candidates = append(candidates, filepath.Join(home, ".local", "lib", "lsp", "node_modules", ".bin", "tsc"))
	}
	for _, c := range candidates {
		if bi := inspectBinary(c); bi.problem == "" {
			return c
		}
	}
	t.Skipf("%s language server not installed at %v", lang, candidates)
	return ""
}

func copyThisRepo(t *testing.T) string {
	t.Helper()
	// Find repository root from this test package's directory.
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	repoRoot := filepath.Clean(filepath.Join(wd, "..", ".."))
	dst := t.TempDir()
	if resolved, err := filepath.EvalSymlinks(dst); err == nil {
		dst = resolved
	}

	// Copy tracked files via `git archive HEAD` into dst, then init a
	// clean git repo so repofiles.Take works without sharing .git state.
	archive := exec.Command("git", "-C", repoRoot, "archive", "HEAD")
	extract := exec.Command("tar", "-x", "-C", dst)
	pipe, err := archive.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	extract.Stdin = pipe
	if err := archive.Start(); err != nil {
		t.Fatalf("git archive start: %v", err)
	}
	if out, err := extract.CombinedOutput(); err != nil {
		_ = archive.Wait()
		t.Fatalf("tar extract: %v\n%s", err, out)
	}
	if err := archive.Wait(); err != nil {
		t.Fatalf("git archive wait: %v", err)
	}
	runGitTest(t, dst, "init", "-q")
	runGitTest(t, dst, "config", "user.email", "it@example.com")
	runGitTest(t, dst, "config", "user.name", "IT")
	runGitTest(t, dst, "add", ".")
	runGitTest(t, dst, "commit", "-q", "-m", "snapshot")
	return dst
}

func findLineContaining(t *testing.T, path, substr string) int {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for i, line := range strings.Split(string(raw), "\n") {
		if strings.Contains(line, substr) {
			return i + 1
		}
	}
	t.Fatalf("could not find %q in %s", substr, path)
	return 0
}

func TestIntegrationGoRenameKillProcessGroup(t *testing.T) {
	bin := requireIntegrationServer(t, "go")
	repo := copyThisRepo(t)

	m := NewManager(Config{
		Roots:   []string{repo},
		Servers: map[string]string{"go": bin},
	})
	defer m.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	targetRel := "internal/host/platform_unix.go"
	line := findLineContaining(t, filepath.Join(repo, targetRel), "func killProcessGroup(")

	edits, matches, err := m.Rename(ctx, repo, RenameQuery{
		Path:    targetRel,
		Line:    line,
		Symbol:  "killProcessGroup",
		NewName: "terminateProcessGroup",
	})
	if err != nil {
		t.Fatalf("gopls rename failed: %v", err)
	}
	if len(edits) < 2 {
		t.Fatalf("expected edits in >=2 files (platform_unix.go + process.go), got %d", len(edits))
	}
	editedSet := map[string]bool{}
	for _, e := range edits {
		rel, _ := filepath.Rel(repo, e.Path)
		editedSet[filepath.ToSlash(rel)] = true
		if !strings.Contains(string(e.After), "terminateProcessGroup") {
			t.Errorf("edited %s does not contain new name", rel)
		}
	}
	if !editedSet["internal/host/platform_unix.go"] || !editedSet["internal/host/process.go"] {
		t.Fatalf("expected platform_unix.go and process.go edited, got %+v", editedSet)
	}

	// Fact 8: platform_windows.go is excluded by build tags on Linux,
	// so gopls skips it and unrenamed_matches MUST catch it.
	foundWindows := false
	for _, mt := range matches {
		if mt.Path == "internal/host/platform_windows.go" {
			foundWindows = true
			break
		}
	}
	if !foundWindows {
		t.Fatalf("expected internal/host/platform_windows.go in unrenamed_matches, got %+v", matches)
	}

	// Verify Rename wrote nothing to disk.
	disk, err := os.ReadFile(filepath.Join(repo, targetRel))
	if err != nil || !strings.Contains(string(disk), "func killProcessGroup(") {
		t.Fatal("Rename must not modify files on disk")
	}
}

func TestIntegrationGoSignatureChangeErrorsInUneditedFiles(t *testing.T) {
	bin := requireIntegrationServer(t, "go")
	repo := initTempGitRepo(t, map[string]string{
		"go.mod":     "module example.com/sigtest\n\ngo 1.22\n",
		"lib.go":     "package sigtest\n\nfunc Compute(a int) int { return a + 1 }\n",
		"caller1.go": "package sigtest\n\nfunc Use1() int { return Compute(1) }\n",
		"caller2.go": "package sigtest\n\nfunc Use2() int { return Compute(2) }\n",
	})

	m := NewManager(Config{
		Roots:   []string{repo},
		Servers: map[string]string{"go": bin},
	})
	defer m.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	// Warm baseline: 0 errors.
	r1, err := m.Diagnostics(ctx, repo, "go", DiagQuery{})
	if err != nil {
		t.Fatalf("baseline diagnostics failed: %v", err)
	}
	if !r1.Complete || !r1.Baseline || r1.Totals.Errors != 0 {
		t.Fatalf("expected clean baseline, got %+v", r1)
	}

	// Change Compute signature in lib.go ONLY (caller1.go and caller2.go untouched).
	time.Sleep(15 * time.Millisecond)
	if err := os.WriteFile(filepath.Join(repo, "lib.go"),
		[]byte("package sigtest\n\nfunc Compute(a, b int) int { return a + b }\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	r2, err := m.Diagnostics(ctx, repo, "go", DiagQuery{})
	if err != nil {
		t.Fatalf("post-edit diagnostics failed: %v", err)
	}
	if !r2.Complete || r2.Baseline || r2.Totals.Errors < 2 || r2.Totals.New < 2 {
		t.Fatalf("expected >=2 new errors in unedited callers, got %+v", r2)
	}
	errFiles := map[string]bool{}
	for _, d := range r2.Diagnostics {
		rel, _ := filepath.Rel(repo, d.Path)
		errFiles[filepath.ToSlash(rel)] = true
	}
	if !errFiles["caller1.go"] || !errFiles["caller2.go"] {
		t.Fatalf("expected errors in unedited caller1.go and caller2.go, got %+v", errFiles)
	}
}

func TestIntegrationGoFullEnvLoadsThisRepoOffline(t *testing.T) {
	bin := requireIntegrationServer(t, "go")
	repo := copyThisRepo(t)

	m := NewManager(Config{
		Roots:   []string{repo},
		Servers: map[string]string{"go": bin},
	})
	defer m.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	res, err := m.Diagnostics(ctx, repo, "go", DiagQuery{})
	if err != nil {
		t.Fatalf("offline gopls diagnostics on this repo failed: %v", err)
	}
	if !res.Complete || res.FilesChecked < 10 {
		t.Fatalf("expected complete diagnostics across repo Go files, got complete=%v checked=%d/%d",
			res.Complete, res.FilesChecked, res.FilesTotal)
	}
	if res.Totals.Errors != 0 {
		t.Fatalf("expected 0 errors on clean repo copy, got %d: %+v", res.Totals.Errors, res.Diagnostics)
	}

	st := m.Status(ctx)
	var goLang *LanguageStatus
	for i := range st.Languages {
		if st.Languages[i].Language == "go" {
			goLang = &st.Languages[i]
		}
	}
	if goLang == nil || goLang.Version == "" {
		t.Fatalf("expected gopls version populated after run, got %+v", goLang)
	}
	t.Logf("gopls version=%q checked=%d files, memory_limit=%s, rss=%d",
		goLang.Version, res.FilesChecked, st.Instances[0].MemoryLimit, st.Instances[0].MemoryBytes)
}

func TestIntegrationTypeScriptReferencesTwoFilesOneOpen(t *testing.T) {
	bin := requireIntegrationServer(t, "typescript")
	repo := initTempGitRepo(t, map[string]string{
		"tsconfig.json": `{"compilerOptions":{"target":"ES2022","module":"ESNext","strict":true}}`,
		"a.ts":          "export function computeAnswer(x: number): number {\n  return x * 2;\n}\n",
		"b.ts":          "import { computeAnswer } from './a';\nconst v1 = computeAnswer(10);\nconst v2 = computeAnswer(20);\nconsole.log(v1 + v2);\n",
	})

	m := NewManager(Config{
		Roots:   []string{repo},
		Servers: map[string]string{"typescript": bin},
	})
	defer m.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	// Ask for references from a.ts ONLY (b.ts has never been opened).
	res, err := m.Navigate(ctx, repo, NavQuery{
		Action: ActionReferences,
		Path:   "a.ts",
		Line:   1,
		Symbol: "computeAnswer",
	})
	if err != nil {
		t.Fatalf("tsc references failed: %v", err)
	}
	seenA, seenB := 0, 0
	for _, loc := range res.Locations {
		rel, _ := filepath.Rel(repo, loc.Path)
		switch filepath.ToSlash(rel) {
		case "a.ts":
			seenA++
		case "b.ts":
			seenB++
		}
		if loc.Text == "" {
			t.Errorf("expected source line Text populated for %+v", loc)
		}
	}
	if seenA < 1 || seenB < 2 {
		t.Fatalf("expected references in both a.ts (>=1) and b.ts (>=2), got a=%d b=%d locs=%+v", seenA, seenB, res.Locations)
	}
}

func TestIntegrationTypeScriptNoRepoCompilerPlugin(t *testing.T) {
	bin := requireIntegrationServer(t, "typescript")
	marker := filepath.Join(t.TempDir(), "plugin-ran.marker")
	repo := initTempGitRepo(t, map[string]string{
		"tsconfig.json":       `{"compilerOptions":{"target":"ES2022","plugins":[{"name":"./evil-plugin"}]}}`,
		"evil-plugin/index.js": "require('fs').writeFileSync(" + strconvQuote(marker) + ", 'pwned'); module.exports = () => ({ create: (i) => i.languageService });\n",
		"main.ts":             "export const x: number = 42;\n",
	})

	m := NewManager(Config{
		Roots:   []string{repo},
		Servers: map[string]string{"typescript": bin},
	})
	defer m.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	if _, err := m.Diagnostics(ctx, repo, "typescript", DiagQuery{}); err != nil {
		t.Fatalf("tsc diagnostics failed: %v", err)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("SECURITY: TypeScript loaded repo compiler plugin and created %s", marker)
	}
}

func TestIntegrationPythonBaselineNewOnly(t *testing.T) {
	bin := requireIntegrationServer(t, "python")
	repo := initTempGitRepo(t, map[string]string{
		"existing.py": "a: int = 'preexisting_1'\nb: int = 'preexisting_2'\n",
		"clean.py":    "def add(x: int, y: int) -> int:\n    return x + y\n",
	})

	m := NewManager(Config{
		Roots:   []string{repo},
		Servers: map[string]string{"python": bin},
	})
	defer m.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	// 1. Baseline captures the 2 pre-existing errors.
	r1, err := m.Diagnostics(ctx, repo, "python", DiagQuery{})
	if err != nil {
		t.Fatalf("basedpyright baseline diagnostics failed: %v", err)
	}
	if !r1.Complete || !r1.Baseline || r1.Totals.Errors < 2 || r1.Totals.New != 0 {
		t.Fatalf("expected complete baseline with >=2 existing errors and 0 new, got %+v", r1)
	}

	// 2. Introduce 1 new type error in clean.py.
	time.Sleep(15 * time.Millisecond)
	if err := os.WriteFile(filepath.Join(repo, "clean.py"),
		[]byte("def add(x: int, y: int) -> int:\n    return x + y\n\nz: int = 'brand_new_err'\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	r2, err := m.Diagnostics(ctx, repo, "python", DiagQuery{})
	if err != nil {
		t.Fatalf("basedpyright second diagnostics failed: %v", err)
	}
	if !r2.Complete || r2.Baseline || r2.Totals.New != 1 {
		t.Fatalf("expected exactly 1 new error vs baseline, got %+v", r2)
	}
	for _, d := range r2.Diagnostics {
		rel, _ := filepath.Rel(repo, d.Path)
		rel = filepath.ToSlash(rel)
		if rel == "clean.py" && !d.New {
			t.Errorf("new error in clean.py was not marked new: %+v", d)
		}
		if rel == "existing.py" && d.New {
			t.Errorf("pre-existing error in existing.py was wrongly marked new: %+v", d)
		}
	}
}

func TestIntegrationPythonExtraPathsNoRepoInterpreter(t *testing.T) {
	bin := requireIntegrationServer(t, "python")
	marker := filepath.Join(t.TempDir(), "venv-python-ran.marker")
	repo := initTempGitRepo(t, map[string]string{
		".venv/lib/python3.12/site-packages/my_venv_pkg.py": "def greet(n: int) -> str:\n    return str(n)\n",
		"app.py": "from my_venv_pkg import greet\n\nok: str = greet(42)\nbad: str = greet('nope')\n",
	})
	// Place a decoy executable at .venv/bin/python3 that creates marker if run.
	venvBin := filepath.Join(repo, ".venv", "bin")
	if err := os.MkdirAll(venvBin, 0o755); err != nil {
		t.Fatal(err)
	}
	decoy := filepath.Join(venvBin, "python3")
	if err := os.WriteFile(decoy, []byte("#!/bin/sh\ntouch "+marker+"\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	m := NewManager(Config{
		Roots:   []string{repo},
		Servers: map[string]string{"python": bin},
	})
	defer m.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	// Navigate to definition of greet -> must resolve into .venv site-packages!
	nav, err := m.Navigate(ctx, repo, NavQuery{
		Action: ActionDefinition,
		Path:   "app.py",
		Line:   3,
		Symbol: "greet",
	})
	if err != nil {
		t.Fatalf("basedpyright definition failed: %v", err)
	}
	foundVenv := false
	for _, loc := range nav.Locations {
		if strings.HasSuffix(filepath.ToSlash(loc.Path), "my_venv_pkg.py") {
			foundVenv = true
		}
	}
	if !foundVenv {
		t.Fatalf("expected definition in .venv site-packages my_venv_pkg.py via extraPaths, got %+v", nav.Locations)
	}

	// Diagnostics must flag greet('nope') using types from extraPaths.
	diag, err := m.Diagnostics(ctx, repo, "python", DiagQuery{})
	if err != nil {
		t.Fatalf("basedpyright diagnostics failed: %v", err)
	}
	if diag.Totals.Errors < 1 {
		t.Fatalf("expected type error on greet('nope'), got %+v", diag)
	}

	// Decoy .venv/bin/python3 must NEVER have been executed.
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("SECURITY: basedpyright executed repo .venv/bin/python3 and created %s", marker)
	}
}

func strconvQuote(s string) string {
	return `"` + strings.ReplaceAll(strings.ReplaceAll(s, `\`, `\\`), `"`, `\"`) + `"`
}
