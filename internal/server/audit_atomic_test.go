package server

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestSummarizeArgsAtomicEditRedactsBodies(t *testing.T) {
	raw := json.RawMessage(`{
		"cwd": "/home/muse/repo", "dry_run": true,
		"files": [
			{"path": "/home/muse/repo/a.go",
			 "expected_sha256": "aaaa1111bbbb2222",
			 "edits": [{"old_string": "secret-old-body",
			            "new_string": "secret-new-body"}]},
			{"path": "/home/muse/repo/b.go",
			 "expected_sha256": "cccc3333dddd4444",
			 "edits": [{"old_string": "x", "new_string": "y"},
			           {"old_string": "p", "new_string": "q"}]}
		]}`)
	out := SummarizeArgs(raw)
	blob, _ := json.Marshal(out)
	for _, leaked := range []string{
		"secret-old-body", "secret-new-body",
		"aaaa1111bbbb2222", "cccc3333dddd4444",
		"old_string", "new_string", "expected_sha256",
	} {
		if strings.Contains(string(blob), leaked) {
			t.Fatalf("audit summary leaked %q: %s", leaked, blob)
		}
	}
	if out["dry_run"] != true || out["cwd"] != "/home/muse/repo" {
		t.Fatalf("dry_run/cwd not kept: %v", out)
	}
	files, ok := out["files"].(map[string]any)
	if !ok {
		t.Fatalf("files summary shape: %v", out["files"])
	}
	if files["count"] != 2 || files["edit_count"] != 3 {
		t.Fatalf("files summary counts: %v", files)
	}
	paths, _ := files["paths"].([]string)
	if len(paths) != 2 || paths[0] != "/home/muse/repo/a.go" {
		t.Fatalf("files summary paths: %v", files)
	}
}
