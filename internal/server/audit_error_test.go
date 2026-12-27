package server

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/deepyeet/remote-mcp/internal/host"
	"github.com/deepyeet/remote-mcp/internal/lsp"
	"github.com/deepyeet/remote-mcp/internal/pack"
)

// TestAuditWithholdsContentErrors drives the real tools whose errors
// echo caller content, then records the failure the way main.go does.
// The sentinel must reach the caller in the tool error and must not
// reach the audit record in either the error prose or the arg summary.
func TestAuditWithholdsContentErrors(t *testing.T) {
	const sentinel = "S0-SENTINEL-7f3a9c"
	rt, err := host.New()
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "f.txt"), []byte("one\ntwo\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	audit, err := OpenAudit(auditPath)
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		tool      string
		args      map[string]any
		wantClass string
	}{
		{"apply_patch", map[string]any{
			"cwd": dir,
			"patch": "*** Begin Patch\n*** Update File: f.txt\n@@ " + sentinel +
				"\n-one\n+uno\n*** End Patch",
		}, "not_found"},
		{"search", map[string]any{"path": dir, "pattern": "(" + sentinel}, "invalid_arguments"},
	}
	if runtime.GOOS != "windows" {
		// journal_search returns available=false before compiling the
		// pattern on Windows, so the sentinel never reaches its error.
		cases = append(cases, struct {
			tool      string
			args      map[string]any
			wantClass string
		}{"journal_search", map[string]any{"pattern": "(" + sentinel}, "invalid_arguments"})
	}
	for _, tc := range cases {
		raw, _ := json.Marshal(tc.args)
		_, callErr := rt.Call(context.Background(), "test", tc.tool, raw)
		if callErr == nil {
			t.Fatalf("%s: expected an error", tc.tool)
		}
		if !strings.Contains(callErr.Error(), sentinel) {
			t.Fatalf("%s: sentinel not in caller-visible error %q; test would prove nothing",
				tc.tool, callErr)
		}
		audit.Event("tool_call", map[string]any{
			"principal": "test", "tool": tc.tool,
			"args": SummarizeArgs(tc.tool, raw), "ok": false,
			"error": callErr.Error(),
		})
	}
	if err := audit.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), sentinel) {
		t.Fatalf("sentinel leaked into audit record:\n%s", data)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != len(cases) {
		t.Fatalf("audit lines = %d, want %d:\n%s", len(lines), len(cases), data)
	}
	for i, line := range lines {
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("line %d not JSON: %v", i, err)
		}
		if _, ok := rec["error"]; ok {
			t.Errorf("%s: error prose kept: %v", cases[i].tool, rec)
		}
		if rec["error_class"] != cases[i].wantClass {
			t.Errorf("%s: error_class = %v, want %q", cases[i].tool, rec["error_class"], cases[i].wantClass)
		}
		if _, ok := rec["error_bytes"].(float64); !ok {
			t.Errorf("%s: error_bytes missing: %v", cases[i].tool, rec)
		}
	}
}

func TestAuditUnknownToolWithheld(t *testing.T) {
	for name, fields := range map[string]map[string]any{
		"future tool":     {"tool": "code_search", "error": "pattern S0SECRET not found"},
		"missing tool":    {"error": "pattern S0SECRET not found"},
		"non-string tool": {"tool": 42, "error": "pattern S0SECRET not found"},
		"empty tool":      {"tool": "", "error": "pattern S0SECRET not found"},
	} {
		out := sanitizeToolCallFields("tool_call", fields)
		blob, _ := json.Marshal(out)
		if strings.Contains(string(blob), "S0SECRET") {
			t.Errorf("%s: prose leaked: %s", name, blob)
		}
		if _, ok := out["error"]; ok {
			t.Errorf("%s: error key kept: %v", name, out)
		}
		if out["error_bytes"] != len("pattern S0SECRET not found") {
			t.Errorf("%s: error_bytes = %v", name, out["error_bytes"])
		}
	}
	// No error, non-string error, and non-tool_call records pass through.
	for name, tc := range map[string]struct {
		kind   string
		fields map[string]any
	}{
		"error absent":     {"tool_call", map[string]any{"tool": "search", "ok": true}},
		"error non-string": {"tool_call", map[string]any{"tool": "search", "error": 7}},
		"other kind":       {"startup", map[string]any{"error": "verbatim"}},
	} {
		out := sanitizeToolCallFields(tc.kind, tc.fields)
		if len(out) != len(tc.fields) {
			t.Errorf("%s: fields changed: %v -> %v", name, tc.fields, out)
		}
		for k, v := range tc.fields {
			if out[k] != v {
				t.Errorf("%s: field %q changed: %v -> %v", name, k, v, out[k])
			}
		}
	}
}

func TestAuditProseSingleLineAndBounded(t *testing.T) {
	kept := func(msg string) string {
		out := sanitizeToolCallFields("tool_call",
			map[string]any{"tool": "exec_command", "error": msg})
		s, _ := out["error"].(string)
		return s
	}
	if got := kept("first line\nsecond S0SECRET"); got != "first line" {
		t.Errorf("multi-line prose = %q", got)
	}
	if got := kept("first line\r\nsecond"); got != "first line" {
		t.Errorf("CRLF prose = %q", got)
	}
	if got := kept(`open C:\Users\someone\file.txt: Access is denied.`); !strings.Contains(got, `C:\Users`) {
		t.Errorf("windows path prose = %q", got)
	}
	// 200 two-byte runes: cut at exactly 300 bytes / 150 runes.
	got := kept(strings.Repeat("é", 200))
	if len(got) != 300 || !utf8.ValidString(got) {
		t.Errorf("multibyte cut = %d bytes, valid=%v", len(got), utf8.ValidString(got))
	}
	// A rune straddling byte 300 is dropped whole, not split.
	got = kept(strings.Repeat("a", 299) + "é" + strings.Repeat("b", 50))
	if len(got) != 299 || !utf8.ValidString(got) {
		t.Errorf("straddling rune cut = %d bytes %q", len(got), got)
	}
	if got := kept(strings.Repeat("x", 1000)); len(got) != 300 {
		t.Errorf("long prose = %d bytes", len(got))
	}
}

func TestAuditDoesNotMutateFields(t *testing.T) {
	fields := map[string]any{
		"tool": "search", "ok": false,
		"error": "invalid pattern: S0SECRET",
	}
	out := sanitizeToolCallFields("tool_call", fields)
	if fields["error"] != "invalid pattern: S0SECRET" {
		t.Fatalf("caller map mutated: %v", fields)
	}
	if _, ok := fields["error_class"]; ok {
		t.Fatalf("caller map gained error_class: %v", fields)
	}
	if _, ok := out["error"]; ok {
		t.Fatalf("withheld prose kept: %v", out)
	}
	prose := map[string]any{"tool": "read", "error": "line one\nline two"}
	sanitizeToolCallFields("tool_call", prose)
	if prose["error"] != "line one\nline two" {
		t.Fatalf("prose caller map mutated: %v", prose)
	}
}

// TestAuditErrorClassPrefixes pins the class table, including that
// caller text inside an error cannot steer the class: only fixed
// prefixes of our own messages (and two whole templates) classify.
func TestAuditErrorClassPrefixes(t *testing.T) {
	cases := []struct{ tool, msg, want string }{
		{"search", "invalid pattern: error parsing regexp: timeout permission disabled", "invalid_arguments"},
		{"journal_search", "pattern is not a valid RE2 regexp: missing closing )", "invalid_arguments"},
		{"wait_for", "file_pattern is not a valid RE2 regexp: (", "invalid_arguments"},
		{"git_show", "invalid git ref \"--upload-pack=x\"", "invalid_arguments"},
		{"git_diff", "max_bytes must be between 1024 and 262144", "invalid_arguments"},
		{"apply_patch", `anchor "some caller anchor" not found after the previous hunk`, "not_found"},
		{"apply_patch", `anchor "x\" not found after the previous hunk" not found after the previous hunk`, "not_found"},
		{"apply_patch", `anchor "unterminated not found after the previous hunk`, "other"},
		{"apply_patch", `/tmp/x/f.txt: anchor "caller anchor" not found after the previous hunk`, "not_found"},
		{"apply_patch", `/tmp/x/f.txt: anchor "a" b" not found after the previous hunk`, "other"},
		{"search", `tool "search" is disabled on this instance`, "disabled"},
		{"search", `tool "other" is disabled on this instance`, "other"},
		{"code_search", "not enabled on this instance; set code_index.enabled in config.json", "disabled"},
		{"search", "context deadline exceeded", "timeout"},
		{"search", "context canceled", "cancelled"},
		{"search", "device is busy; maximum concurrent tool calls reached", "busy"},
		{"search", "search limit reached", "busy"},
		{"unit_control", "refusing to stop remote-mcp.service: protected session/self unit", "permission"},
		{"search", "a nonempty authenticated principal is required", "permission"},
		// Path-first and raw OS errors are not classified by suffix,
		// even when the suffix is a recognizable OS phrase.
		{"apply_patch", "/home/x/S0SECRET: no such file or directory", "other"},
		{"search", "/home/x/timeout: permission denied", "other"},
		{"edit_block", "old_string occurs 0 time(s) in /x, expected 1", "other"},
	}
	for _, tc := range cases {
		if got := auditErrorClass(tc.tool, tc.msg); got != tc.want {
			t.Errorf("auditErrorClass(%q, %q) = %q, want %q", tc.tool, tc.msg, got, tc.want)
		}
	}
}

// TestAuditErrorProseCoversKnownTools forces an explicit prose/withheld
// decision for every advertised tool: a new tool fails here until it is
// added to auditErrorProse or to the withheld list below.
func TestAuditErrorProseCoversKnownTools(t *testing.T) {
	withheld := map[string]bool{
		"apply_patch": true, "search": true, "edit_block": true,
		"atomic_edit": true, "git_status": true, "git_diff": true,
		"git_log": true, "git_show": true, "git_blame": true,
		"journal_search": true, "wait_for": true, "code_search": true,
		"lsp_status": true, "lsp_diagnostics": true,
		"lsp_navigate": true, "lsp_rename": true,
	}
	for _, tool := range host.Tools() {
		prose, hold := auditErrorProse[tool.Name], withheld[tool.Name]
		if prose == hold {
			t.Errorf("tool %q: prose=%v withheld=%v; record exactly one decision in audit_error.go",
				tool.Name, prose, hold)
		}
	}
	// Document/job tools: main.go logs only structured error_code
	// for them (C-A2), never error prose, so every pack tool is
	// withheld by construction; none may enter auditErrorProse.
	for _, name := range pack.Names() {
		if auditErrorProse[name] {
			t.Errorf("document tool %q must not log error prose", name)
		}
	}
	for name := range auditErrorProse {
		found := false
		for _, tool := range host.Tools() {
			found = found || tool.Name == name
		}
		if !found {
			t.Errorf("auditErrorProse lists unknown tool %q", name)
		}
	}
}

// TestAuditRedactsQuery is the U5 sentinel test (PLAN2-OPUS 4.3):
// the marker rides in the query, the glob and the indexed file
// content. A success and a failure are both recorded the way main.go
// records them; the marker must be absent from the audit record in
// both cases, while the caller still gets the snippet.
func TestAuditRedactsQuery(t *testing.T) {
	const sentinel = "U5-SENTINEL-9b1e42"
	rt, err := host.New()
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	rt.SetFeatures(host.Features{CodeIndex: true})
	dir := t.TempDir()
	run := func(args ...string) {
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	run("init", "-q")
	content := "package demo\n\n// " + sentinel + " marker comment\nfunc Demo() {}\n"
	if err := os.WriteFile(filepath.Join(dir, "demo.go"), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}

	record := func(args json.RawMessage, callErr error) string {
		fields := map[string]any{
			"principal": "test", "tool": "code_search",
			"args": SummarizeArgs("code_search", args),
			"ok":   callErr == nil,
		}
		if callErr != nil {
			fields["error"] = callErr.Error()
		}
		line, err := json.Marshal(sanitizeToolCallFields("tool_call", fields))
		if err != nil {
			t.Fatal(err)
		}
		return string(line)
	}

	// Success: sentinel in query and glob, snippet returns it to the
	// caller, audit record must not contain it.
	args, _ := json.Marshal(map[string]any{
		"query": sentinel + " marker", "glob": "*" + sentinel + "*",
		"cwd": dir,
	})
	// The glob matches no file (it is a sentinel carrier), so run a
	// second success without it for the snippet assertion.
	res, err := rt.Call(context.Background(), "test", "code_search", args)
	if err != nil {
		t.Fatal(err)
	}
	if line := record(args, nil); strings.Contains(line, sentinel) {
		t.Fatalf("sentinel in audit record (success): %s", line)
	}
	args, _ = json.Marshal(map[string]any{
		"query": sentinel + " marker", "cwd": dir,
	})
	res, err = rt.Call(context.Background(), "test", "code_search", args)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(res.Data), sentinel) {
		t.Fatalf("caller did not get the snippet: %s", res.Data)
	}
	if line := record(args, nil); strings.Contains(line, sentinel) {
		t.Fatalf("sentinel in audit record (snippet success): %s", line)
	}

	// Failure: invalid glob carrying the sentinel; the caller sees
	// it in the error, the audit record must not.
	args, _ = json.Marshal(map[string]any{
		"query": sentinel, "glob": "[" + sentinel, "cwd": dir,
	})
	_, err = rt.Call(context.Background(), "test", "code_search", args)
	if err == nil {
		t.Fatal("invalid glob accepted")
	}
	if !strings.Contains(err.Error(), sentinel) {
		t.Fatalf("caller error lost the glob: %v", err)
	}
	if line := record(args, err); strings.Contains(line, sentinel) {
		t.Fatalf("sentinel in audit record (failure): %s", line)
	}
}

// TestAuditRedactsLSPTools is the U4 sentinel test (PLAN2-OPUS 4.3):
// a marker in query, symbol, new_name, repo file content, and
// diagnostic text must never appear in any audit record (success or
// failure) for lsp_status, lsp_diagnostics, lsp_navigate, lsp_rename.
func TestAuditRedactsLSPTools(t *testing.T) {
	const sentinel = "U4_SENTINEL_c7e2a1"
	rt, err := host.New()
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()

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
	run("config", "user.name", "T")
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/aud\n\ngo 1.22\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// File holds sentinel in identifier and in a type error / diagnostic.
	src := "package aud\n\nfunc " + sentinel + "() int { return \"broken_" + sentinel + "\" }\n"
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	run("add", ".")
	run("commit", "-q", "-m", "init")

	record := func(tool string, args json.RawMessage, callErr error) string {
		fields := map[string]any{
			"principal": "test", "tool": tool,
			"args": SummarizeArgs(tool, args),
			"ok":   callErr == nil,
		}
		if callErr != nil {
			fields["error"] = callErr.Error()
		}
		line, err := json.Marshal(sanitizeToolCallFields("tool_call", fields))
		if err != nil {
			t.Fatal(err)
		}
		return string(line)
	}

	home, _ := os.UserHomeDir()
	goplsBin := filepath.Join(home, ".local", "bin", "gopls")
	_, goplsErr := os.Stat(goplsBin)
	servers := map[string]string{}
	if goplsErr == nil {
		servers["go"] = goplsBin
	}
	rt.SetFeatures(host.Features{
		LSP: true,
		LSPConfig: lsp.Config{
			Roots:   []string{dir},
			Servers: servers,
		},
	})

	// 1. lsp_status success + error (unknown arg with sentinel value).
	for _, raw := range []json.RawMessage{
		json.RawMessage(`{}`),
		json.RawMessage(`{"unexpected":"` + sentinel + `"}`),
	} {
		_, err := rt.Call(context.Background(), "test", "lsp_status", raw)
		if line := record("lsp_status", raw, err); strings.Contains(line, sentinel) {
			t.Fatalf("lsp_status leaked sentinel: %s", line)
		}
	}

	// 2. Failure cases for diagnostics/navigate/rename carrying sentinel in every sensitive arg.
	failCases := []struct {
		tool string
		args map[string]any
	}{
		{"lsp_diagnostics", map[string]any{"cwd": dir, "language": "go", "severity": "bad"}},
		{"lsp_navigate", map[string]any{"action": "workspace_symbols", "cwd": dir, "language": "go", "query": sentinel, "max_results": 9999}},
		{"lsp_navigate", map[string]any{"action": "hover", "path": "main.go", "cwd": dir, "line": 3, "symbol": sentinel, "max_results": 9999}},
		{"lsp_rename", map[string]any{"path": "main.go", "cwd": dir, "line": 3, "symbol": sentinel, "new_name": sentinel + " bad/name", "dry_run": true}},
	}
	for _, tc := range failCases {
		raw, _ := json.Marshal(tc.args)
		_, err := rt.Call(context.Background(), "test", tc.tool, raw)
		if err == nil {
			t.Fatalf("%s failure case unexpectedly succeeded", tc.tool)
		}
		line := record(tc.tool, raw, err)
		if strings.Contains(line, sentinel) {
			t.Fatalf("%s failure leaked sentinel in audit record: %s", tc.tool, line)
		}
		if strings.Contains(line, `"error":`) {
			t.Fatalf("%s must withhold error prose: %s", tc.tool, line)
		}
	}

	// 3. Success cases against real gopls when installed (proves content
	//    returns to caller while audit record stays sentinel-free).
	if goplsErr == nil {
		// lsp_diagnostics: diagnostic message quotes sentinel; audit must not.
		rawDiag, _ := json.Marshal(map[string]any{"cwd": dir, "language": "go"})
		res, err := rt.Call(context.Background(), "test", "lsp_diagnostics", rawDiag)
		if err != nil {
			t.Fatalf("lsp_diagnostics failed: %v", err)
		}
		if !strings.Contains(string(res.Data), sentinel) {
			t.Fatalf("expected diagnostic response to include sentinel for caller: %s", res.Data)
		}
		if line := record("lsp_diagnostics", rawDiag, nil); strings.Contains(line, sentinel) {
			t.Fatalf("lsp_diagnostics success leaked sentinel: %s", line)
		}

		// lsp_navigate hover + workspace_symbols with sentinel in symbol/query.
		for _, args := range []map[string]any{
			{"action": "hover", "path": "main.go", "cwd": dir, "line": 3, "symbol": sentinel},
			{"action": "workspace_symbols", "cwd": dir, "language": "go", "query": sentinel},
		} {
			raw, _ := json.Marshal(args)
			res, err := rt.Call(context.Background(), "test", "lsp_navigate", raw)
			if err != nil {
				t.Fatalf("lsp_navigate %v failed: %v", args["action"], err)
			}
			if !strings.Contains(string(res.Data), sentinel) {
				t.Fatalf("expected navigate response to include sentinel for caller: %s", res.Data)
			}
			line := record("lsp_navigate", raw, nil)
			if strings.Contains(line, sentinel) {
				t.Fatalf("lsp_navigate success leaked sentinel: %s", line)
			}
		}

		// lsp_rename dry_run with sentinel in symbol and new_name.
		rawRen, _ := json.Marshal(map[string]any{
			"path": "main.go", "cwd": dir, "line": 3,
			"symbol": sentinel, "new_name": "Renamed_" + sentinel, "dry_run": true,
		})
		res, err = rt.Call(context.Background(), "test", "lsp_rename", rawRen)
		if err != nil {
			t.Fatalf("lsp_rename dry_run failed: %v", err)
		}
		if !strings.Contains(string(res.Data), sentinel) {
			t.Fatalf("expected rename diff to include sentinel for caller: %s", res.Data)
		}
		line := record("lsp_rename", rawRen, nil)
		if strings.Contains(line, sentinel) {
			t.Fatalf("lsp_rename success leaked sentinel: %s", line)
		}
		if !strings.Contains(line, `"dry_run":true`) {
			t.Fatalf("lsp_rename audit should keep dry_run bool: %s", line)
		}
	}
}

func TestSummarizeLSPArgTruncatesOnRuneBoundary(t *testing.T) {
	// Straddle both the 40-byte language cap and 200-byte path cap
	// with 3-byte UTF-8 runes.
	lang := strings.Repeat("a", 39) + "中" + "extra"
	path := strings.Repeat("p", 199) + "中" + "tail.go"
	raw, _ := json.Marshal(map[string]any{
		"language": lang,
		"paths":    []string{path},
	})
	out := SummarizeArgs("lsp_diagnostics", raw)
	gotLang, _ := out["language"].(string)
	if !utf8.ValidString(gotLang) || !strings.HasSuffix(gotLang, "…") || strings.ContainsRune(gotLang, utf8.RuneError) {
		t.Fatalf("language truncation broke UTF-8: %q", gotLang)
	}
	if gotLang != strings.Repeat("a", 39)+"…" {
		t.Fatalf("unexpected truncated language: %q", gotLang)
	}
	pathsObj, _ := out["paths"].(map[string]any)
	pathsList, _ := pathsObj["paths"].([]string)
	if len(pathsList) != 1 || !utf8.ValidString(pathsList[0]) || pathsList[0] != strings.Repeat("p", 199)+"…" {
		t.Fatalf("paths truncation broke UTF-8: %#v", pathsList)
	}
}
