package server

import (
	"encoding/json"
	"strings"
	"testing"
)

// F2 audit: file_info's sha256 flag is logged only as a bool and
// only for file_info; git_diff's ref stays redacted. Main's audit
// redacts the whole args object (_redacted_args) for a non-bool
// file_info sha256 and for sha256 on another tool, so those cases
// assert the value is absent from the marshalled summary.
func TestSummarizeArgsFileInfoSHA256Gate(t *testing.T) {
	out := SummarizeArgs("file_info",
		json.RawMessage(`{"paths":["/tmp/a"],"sha256":true}`))
	if out["sha256"] != true {
		t.Fatalf("file_info sha256 bool not kept: %v", out)
	}
	out = SummarizeArgs("file_info",
		json.RawMessage(`{"paths":["/tmp/a"],"sha256":"SENTINEL"}`))
	raw, _ := json.Marshal(out)
	if strings.Contains(string(raw), "SENTINEL") {
		t.Fatalf("file_info sha256 string leaked into audit summary: %s", raw)
	}
	out = SummarizeArgs("exec_command",
		json.RawMessage(`{"cmd":"ls","sha256":true}`))
	raw, _ = json.Marshal(out)
	if strings.Contains(string(raw), "sha256") {
		t.Fatalf("sha256 on another tool leaked into audit summary: %s", raw)
	}
	out = SummarizeArgs("git_diff",
		json.RawMessage(`{"path":"/tmp/repo","ref":"SENTINEL..HEAD","staged":true}`))
	raw, _ = json.Marshal(out)
	if strings.Contains(string(raw), "SENTINEL") {
		t.Fatalf("git_diff ref leaked into audit summary: %s", raw)
	}
}
