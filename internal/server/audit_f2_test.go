package server

import (
	"encoding/json"
	"strings"
	"testing"
)

// F2 audit: file_info's sha256 flag is logged only as a bool and
// only for file_info; git_diff's ref stays redacted.
func TestSummarizeArgsFileInfoSHA256Gate(t *testing.T) {
	out := SummarizeArgs("file_info",
		json.RawMessage(`{"paths":["/tmp/a"],"sha256":true}`))
	if out["sha256"] != true {
		t.Fatalf("file_info sha256 bool not kept: %v", out)
	}
	out = SummarizeArgs("file_info",
		json.RawMessage(`{"paths":["/tmp/a"],"sha256":"SENTINEL"}`))
	if s, ok := out["sha256"].(string); !ok || strings.Contains(s, "SENTINEL") {
		t.Fatalf("file_info sha256 string not redacted: %v", out)
	}
	out = SummarizeArgs("exec_command",
		json.RawMessage(`{"cmd":"ls","sha256":true}`))
	if _, ok := out["sha256"].(string); !ok {
		t.Fatalf("sha256 bool on another tool not redacted: %v", out)
	}
	out = SummarizeArgs("git_diff",
		json.RawMessage(`{"path":"/tmp/repo","ref":"SENTINEL..HEAD","staged":true}`))
	raw, _ := json.Marshal(out)
	if strings.Contains(string(raw), "SENTINEL") {
		t.Fatalf("git_diff ref leaked into audit summary: %s", raw)
	}
}
