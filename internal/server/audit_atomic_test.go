package server

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestSummarizeArgsAtomicEditRedactsBodies(t *testing.T) {
	raw := json.RawMessage(`{
		"cwd": "/home/agent/repo", "dry_run": true,
		"files": [
			{"path": "/home/agent/repo/a.go",
			 "expected_sha256": "aaaa1111bbbb2222",
			 "edits": [{"old_string": "secret-old-body",
			            "new_string": "secret-new-body"}]},
			{"path": "/home/agent/repo/b.go",
			 "expected_sha256": "cccc3333dddd4444",
			 "edits": [{"old_string": "x", "new_string": "y"},
			           {"old_string": "p", "new_string": "q"}]}
		]}`)
	out := SummarizeArgs("atomic_edit", raw)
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
	if out["dry_run"] != true || out["cwd"] != "/home/agent/repo" {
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
	if len(paths) != 2 || paths[0] != "/home/agent/repo/a.go" {
		t.Fatalf("files summary paths: %v", files)
	}
}

// M2 regression: the files/dry_run special cases must not fire for
// other tools — a files key there is collapsed into the B1
// _redacted_args summary (unallowlisted keys never appear by name)
// and its path strings never reach the audit record.
func TestSummarizeArgsFilesGateIsToolScoped(t *testing.T) {
	raw := json.RawMessage(`{
		"cmd": "ls", "dry_run": true,
		"files": [{"path": "/marker/secret-path.txt",
		           "edits": [{"old_string": "x", "new_string": "y"}]}]}`)
	for _, tool := range []string{"exec_command", "write_file", ""} {
		out := SummarizeArgs(tool, raw)
		blob, _ := json.Marshal(out)
		if strings.Contains(string(blob), "secret-path") {
			t.Fatalf("tool %q: audit summary leaked files path: %s", tool, blob)
		}
		if _, ok := out["files"]; ok {
			t.Fatalf("tool %q: files key not collapsed: %v", tool, out)
		}
		if _, ok := out["dry_run"]; ok {
			t.Fatalf("tool %q: dry_run key not collapsed: %v", tool, out)
		}
		if _, ok := out["_redacted_args"].(string); !ok {
			t.Fatalf("tool %q: no _redacted_args summary: %v", tool, out)
		}
	}
	// The gated tool still gets the structured summary.
	out := SummarizeArgs("atomic_edit", raw)
	if out["dry_run"] != true {
		t.Fatalf("atomic_edit dry_run not kept: %v", out)
	}
	if files, ok := out["files"].(map[string]any); !ok || files["count"] != 1 {
		t.Fatalf("atomic_edit files summary: %v", out["files"])
	}
}

// mask_card_digits is an allowlisted boolean
// for document_ocr; the boolean is logged cleanly and no document
// text rides along.
func TestSummarizeDocumentArgsMaskCardDigitsBool(t *testing.T) {
	for _, raw := range []string{
		`{"mask_card_digits": false, "engine": "auto"}`,
		`{"mask_card_digits": true, "engine": "auto"}`,
	} {
		out := SummarizeDocumentArgsForTool(
			"document_ocr", json.RawMessage(raw))
		want := strings.Contains(raw, "true")
		if out["mask_card_digits"] != want {
			t.Fatalf("mask_card_digits not kept as bool: %v", out)
		}
	}
	// Non-boolean values are never echoed as the boolean.
	out := SummarizeDocumentArgsForTool("document_ocr",
		json.RawMessage(`{"mask_card_digits": "123456789012"}`))
	blob, _ := json.Marshal(out)
	if strings.Contains(string(blob), "123456789012") {
		t.Fatalf("audit summary leaked non-bool value: %s", blob)
	}
}

func TestSummarizeDocumentArgsDewarpEngine(t *testing.T) {
	out := SummarizeDocumentArgsForTool(
		"scan_process",
		json.RawMessage(`{"dewarp_engine": "elastic", "dewarp": "auto"}`))
	if out["dewarp_engine"] != "elastic" {
		t.Fatalf("valid dewarp_engine not recorded: %v", out)
	}
	out = SummarizeDocumentArgsForTool(
		"scan_process",
		json.RawMessage(`{"dewarp_engine": "sentinel-value"}`))
	blob, _ := json.Marshal(out)
	if strings.Contains(string(blob), "sentinel-value") {
		t.Fatalf("audit summary leaked invalid dewarp_engine: %s", blob)
	}
}
