package host

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func codeSearchRepo(t *testing.T) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	root := t.TempDir()
	cmd := exec.Command("git", "-C", root, "init", "-q")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git init: %v\n%s", err, out)
	}
	files := map[string]string{
		"auth/session.go": "package auth\n\n// RefreshSession rotates the session token.\nfunc RefreshSession() {}\n",
		"main.go":         "package main\n\nfunc main() {}\n",
	}
	for rel, content := range files {
		full := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func callCodeSearch(t *testing.T, r *Runtime, args string) (map[string]any, error) {
	t.Helper()
	res, err := r.Call(context.Background(), "test", "code_search", json.RawMessage(args))
	if err != nil {
		return nil, err
	}
	var out map[string]any
	if err := json.Unmarshal(res.Data, &out); err != nil {
		t.Fatalf("result not JSON: %v (%s)", err, res.Data)
	}
	return out, nil
}

// TestDisabledByDefault: without code_index.enabled the tool is
// neither advertised nor callable; the package-level Tools() still
// lists it so the consistency tests see every tool.
func TestDisabledByDefault(t *testing.T) {
	r, err := New()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	for _, tool := range r.Tools() {
		if tool.Name == "code_search" {
			t.Fatal("code_search advertised while disabled")
		}
	}
	listed := false
	for _, tool := range Tools() {
		listed = listed || tool.Name == "code_search"
	}
	if !listed {
		t.Fatal("code_search missing from package Tools()")
	}
	_, err = callCodeSearch(t, r, `{"query":"session"}`)
	if err == nil || !strings.HasPrefix(err.Error(), "not enabled on this instance") {
		t.Fatalf("disabled call error = %v", err)
	}
	// Strict decoding still happens first (dispatch probe contract).
	_, err = r.Call(context.Background(), "test", "code_search",
		json.RawMessage(`{"__probe":1}`))
	if err == nil || !strings.Contains(err.Error(), `unknown field "__probe"`) {
		t.Fatalf("probe error = %v", err)
	}
}

func TestCodeSearchEnabled(t *testing.T) {
	root := codeSearchRepo(t)
	r, err := New()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	r.SetFeatures(Features{CodeIndex: true})
	advertised := false
	for _, tool := range r.Tools() {
		advertised = advertised || tool.Name == "code_search"
	}
	if !advertised {
		t.Fatal("code_search not advertised while enabled")
	}
	args, _ := json.Marshal(map[string]any{
		"query": "refresh session token", "cwd": root,
	})
	out, err := callCodeSearch(t, r, string(args))
	if err != nil {
		t.Fatal(err)
	}
	results, _ := out["results"].([]any)
	if len(results) == 0 {
		t.Fatalf("no results: %v", out)
	}
	top, _ := results[0].(map[string]any)
	if top["path"] != "auth/session.go" || top["symbol"] != "RefreshSession" {
		t.Fatalf("top hit = %v", top)
	}
	if out["repo_root"] == "" || out["files_indexed"] != float64(2) {
		t.Fatalf("result fields = %v", out)
	}
	// Path restriction to a subdirectory.
	args, _ = json.Marshal(map[string]any{
		"query": "session", "path": "auth", "cwd": root,
	})
	out, err = callCodeSearch(t, r, string(args))
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range out["results"].([]any) {
		hit := item.(map[string]any)
		if !strings.HasPrefix(hit["path"].(string), "auth/") {
			t.Fatalf("prefix leak: %v", hit)
		}
	}
	// disabled_tools still wins over the feature.
	if err := r.SetDisabledTools([]string{"code_search"}); err != nil {
		t.Fatal(err)
	}
	for _, tool := range r.Tools() {
		if tool.Name == "code_search" {
			t.Fatal("code_search advertised while in disabled_tools")
		}
	}
	if _, err := callCodeSearch(t, r, `{"query":"session"}`); err == nil ||
		!strings.Contains(err.Error(), "disabled on this instance") {
		t.Fatalf("disabled_tools call error = %v", err)
	}
	// Turning the feature off drops it again.
	if err := r.SetDisabledTools(nil); err != nil {
		t.Fatal(err)
	}
	r.SetFeatures(Features{})
	if _, err := callCodeSearch(t, r, `{"query":"session"}`); err == nil ||
		!strings.HasPrefix(err.Error(), "not enabled on this instance") {
		t.Fatalf("feature-off call error = %v", err)
	}
}

func TestCodeSearchOutsideRepoAndValidation(t *testing.T) {
	r, err := New()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	r.SetFeatures(Features{CodeIndex: true})
	args, _ := json.Marshal(map[string]any{
		"query": "session", "cwd": t.TempDir(),
	})
	if _, err := callCodeSearch(t, r, string(args)); err == nil ||
		!strings.HasPrefix(err.Error(), "code_search needs a git repository") {
		t.Fatalf("outside-repo error = %v", err)
	}
	if _, err := callCodeSearch(t, r, `{"query":""}`); err == nil ||
		!strings.HasPrefix(err.Error(), "query must be between") {
		t.Fatalf("empty query error = %v", err)
	}
	long := strings.Repeat("x", 513)
	args, _ = json.Marshal(map[string]any{"query": long})
	if _, err := callCodeSearch(t, r, string(args)); err == nil {
		t.Fatal("overlong query accepted")
	}
	if _, err := callCodeSearch(t, r,
		`{"query":"session","max_results":51}`); err == nil ||
		!strings.HasPrefix(err.Error(), "max_results must be between") {
		t.Fatalf("max_results error = %v", err)
	}
	if _, err := callCodeSearch(t, r,
		`{"query":"session","max_bytes":10}`); err == nil ||
		!strings.HasPrefix(err.Error(), "max_bytes must be between") {
		t.Fatalf("max_bytes error = %v", err)
	}
}

// M2 (REVIEW-U5): a path restriction that resolves outside the
// repository (symlink to an outside file) errors instead of
// silently widening to a whole-repository search.
func TestCodeSearchPathSymlinkOutsideErrors(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation needs privilege on Windows")
	}
	root := codeSearchRepo(t)
	outside := filepath.Join(t.TempDir(), "outside.txt")
	if err := os.WriteFile(outside, []byte("session outside\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "extlink.txt")); err != nil {
		t.Fatal(err)
	}
	r, err := New()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	r.SetFeatures(Features{CodeIndex: true})
	args, _ := json.Marshal(map[string]any{
		"query": "session", "path": "extlink.txt", "cwd": root,
	})
	if _, err := callCodeSearch(t, r, string(args)); err == nil ||
		!strings.Contains(err.Error(), "resolves outside the repository") {
		t.Fatalf("symlink-outside path error = %v, want resolves-outside", err)
	}
	// A dir symlink to a non-repository also errors, never widens.
	if err := os.Symlink(filepath.Dir(outside), filepath.Join(root, "extdir")); err != nil {
		t.Fatal(err)
	}
	args, _ = json.Marshal(map[string]any{
		"query": "session", "path": "extdir", "cwd": root,
	})
	if _, err := callCodeSearch(t, r, string(args)); err == nil {
		t.Fatal("dir-symlink path to outside tree succeeded")
	}
	// Omitting path still searches the whole repository.
	args, _ = json.Marshal(map[string]any{"query": "session", "cwd": root})
	out, err := callCodeSearch(t, r, string(args))
	if err != nil {
		t.Fatal(err)
	}
	if results, _ := out["results"].([]any); len(results) == 0 {
		t.Fatalf("whole-repo search after path errors: %v", out)
	}
}
