package host

// Cross-file allowlist consistency: a tool is only real when every
// wiring point agrees — runtime Tools()/Call (42 host tools) plus
// the document pack registry (21 tools), client.py
// HOST_TOOLS/DOCUMENT_TOOLS/ALL_TOOLS (63-tool union),
// connector.example.json, install_client.py count text, and the CLI
// CWD_TOOLS set (exactly the host tools whose schema accepts cwd).
// This test is the guard the next-wave review found missing.

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/deepyeet/remote-mcp/internal/pack"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	// internal/host/<this file> -> repo root
	return filepath.Dir(filepath.Dir(filepath.Dir(file)))
}

func readRepoFile(t *testing.T, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(repoRoot(t), rel))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// quotedBlock extracts the double-quoted strings between start and the
// next closing brace at column zero-ish (Python set literals here).
func quotedBlock(t *testing.T, text, start string) map[string]bool {
	return quotedBlockEnd(t, text, start, "}")
}

func quotedBlockEnd(t *testing.T, text, start, end string) map[string]bool {
	t.Helper()
	i := strings.Index(text, start)
	if i < 0 {
		t.Fatalf("marker %q not found", start)
	}
	rest := text[i+len(start):]
	j := strings.Index(rest, end)
	if j < 0 {
		t.Fatalf("block after %q not closed by %q", start, end)
	}
	out := map[string]bool{}
	for _, m := range regexp.MustCompile(`"([a-z_]+)"`).FindAllStringSubmatch(rest[:j], -1) {
		out[m[1]] = true
	}
	return out
}

func setDiff(a, b map[string]bool) []string {
	var out []string
	for k := range a {
		if !b[k] {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

func TestToolAllowlistConsistency(t *testing.T) {
	runtimeTools := map[string]bool{}
	cwdTools := map[string]bool{}
	for _, tool := range Tools() {
		if runtimeTools[tool.Name] {
			t.Fatalf("duplicate tool %q in Tools()", tool.Name)
		}
		runtimeTools[tool.Name] = true
		props, _ := tool.InputSchema["properties"].(map[string]any)
		if _, ok := props["cwd"]; ok {
			cwdTools[tool.Name] = true
		}
	}
	if !runtimeTools["atomic_edit"] {
		t.Fatal("atomic_edit missing from Tools()")
	}

	documentTools := map[string]bool{}
	for _, name := range pack.Names() {
		if documentTools[name] {
			t.Fatalf("duplicate tool %q in pack.Names()", name)
		}
		if runtimeTools[name] {
			t.Fatalf("tool %q in both host Tools() and document pack", name)
		}
		documentTools[name] = true
	}
	if len(runtimeTools) != 42 || len(documentTools) != 21 {
		t.Fatalf("host %d + document %d tools, want 42+21=63",
			len(runtimeTools), len(documentTools))
	}
	unionTools := map[string]bool{}
	for name := range runtimeTools {
		unionTools[name] = true
	}
	for name := range documentTools {
		unionTools[name] = true
	}

	clientPy := readRepoFile(t, "deploy/client.py")
	hostClientTools := quotedBlock(t, clientPy, "HOST_TOOLS: set[str] = {")
	if d := setDiff(runtimeTools, hostClientTools); len(d) > 0 {
		t.Errorf("in runtime Tools() but not client.py HOST_TOOLS: %v", d)
	}
	if d := setDiff(hostClientTools, runtimeTools); len(d) > 0 {
		t.Errorf("in client.py HOST_TOOLS but not runtime Tools(): %v", d)
	}
	docClientTools := quotedBlockEnd(t, clientPy,
		"DOCUMENT_TOOLS: tuple[str, ...] = (", ")")
	if d := setDiff(documentTools, docClientTools); len(d) > 0 {
		t.Errorf("in pack.Names() but not client.py DOCUMENT_TOOLS: %v", d)
	}
	if d := setDiff(docClientTools, documentTools); len(d) > 0 {
		t.Errorf("in client.py DOCUMENT_TOOLS but not pack.Names(): %v", d)
	}
	if !strings.Contains(clientPy,
		"ALL_TOOLS: set[str] = HOST_TOOLS | set(DOCUMENT_TOOLS)") {
		t.Error("client.py ALL_TOOLS is not the HOST|DOCUMENT union")
	}

	var connector struct {
		Tools []string `json:"tools"`
	}
	if err := json.Unmarshal([]byte(readRepoFile(t, "deploy/connector.example.json")), &connector); err != nil {
		t.Fatal(err)
	}
	connectorTools := map[string]bool{}
	for _, name := range connector.Tools {
		if connectorTools[name] {
			t.Errorf("duplicate %q in connector.example.json", name)
		}
		connectorTools[name] = true
	}
	if d := setDiff(unionTools, connectorTools); len(d) > 0 {
		t.Errorf("in 63-tool union but not connector.example.json: %v", d)
	}
	if d := setDiff(connectorTools, unionTools); len(d) > 0 {
		t.Errorf("in connector.example.json but not 63-tool union: %v", d)
	}

	cliCwd := quotedBlock(t, readRepoFile(t, "deploy/cli/mcp_lib.py"), "CWD_TOOLS = frozenset({")
	if d := setDiff(cwdTools, cliCwd); len(d) > 0 {
		t.Errorf("schema accepts cwd but missing from CLI CWD_TOOLS: %v", d)
	}
	if d := setDiff(cliCwd, cwdTools); len(d) > 0 {
		t.Errorf("in CLI CWD_TOOLS but schema has no cwd: %v", d)
	}

	install := readRepoFile(t, "deploy/install_client.py")
	m := regexp.MustCompile(`\(default: all (\d+)`).FindStringSubmatch(install)
	if m == nil {
		t.Fatal("install_client.py count text not found")
	}
	if n, _ := strconv.Atoi(m[1]); n != len(unionTools) {
		t.Errorf("install_client.py says all %d, union has %d tools", n, len(unionTools))
	}

	cli := readRepoFile(t, "deploy/cli/mcp")
	if !strings.Contains(cli, `"atomic-edit"`) || !strings.Contains(cli, "do_atomic_edit") {
		t.Error("CLI full-word atomic-edit subcommand not wired")
	}
	if !strings.Contains(cli, `"lsp"`) || !strings.Contains(cli, "do_lsp") {
		t.Error("CLI lsp subcommand not wired")
	}
}

// TestEveryToolDispatches catches a Tools() entry with no Runtime.Call
// case: every handler decodes strictly before acting, so probing with
// an unknown field is safe even for mutating tools and must fail with
// an unknown-field error, never "unknown device tool".
func TestEveryToolDispatches(t *testing.T) {
	r, err := New()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	for _, tool := range Tools() {
		_, err := r.Call(context.Background(), "test", tool.Name,
			json.RawMessage(`{"__probe":1}`))
		if err == nil {
			t.Errorf("%s: probe call succeeded; handler did not decode strictly", tool.Name)
			continue
		}
		if !strings.Contains(err.Error(), `unknown field "__probe"`) {
			t.Errorf("%s: probe error = %q, want unknown field (missing Call case?)",
				tool.Name, err)
		}
	}
}

// TestToolAllowlistParallelSafeReadOnly: every PARALLEL_SAFE_TOOLS
// entry in client.py (parallel batching + lost-reply retry) must
// exist in Tools() and be ReadOnly there. A mutating or unknown
// tool in that set would be retried after a lost reply.
func TestToolAllowlistParallelSafeReadOnly(t *testing.T) {
	readOnly := map[string]bool{}
	for _, tool := range Tools() {
		readOnly[tool.Name] = tool.ReadOnly
	}
	parallel := quotedBlock(t, readRepoFile(t, "deploy/client.py"),
		"PARALLEL_SAFE_TOOLS = frozenset({")
	if len(parallel) == 0 {
		t.Fatal("PARALLEL_SAFE_TOOLS parsed empty")
	}
	for name := range parallel {
		ro, ok := readOnly[name]
		if !ok {
			t.Errorf("PARALLEL_SAFE_TOOLS %q not in runtime Tools()", name)
		} else if !ro {
			t.Errorf("PARALLEL_SAFE_TOOLS %q is not ReadOnly in Tools()", name)
		}
	}
	for _, excluded := range []string{"http_probe", "view_image", "wait_for", "lsp_diagnostics"} {
		if parallel[excluded] {
			t.Errorf("%q must not be parallel-safe (read-only but not side-effect-free)", excluded)
		}
	}
}
