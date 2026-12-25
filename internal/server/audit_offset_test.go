package server

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestSummarizeArgsOffsetPollNumbersOnly(t *testing.T) {
	got := SummarizeArgs("write_stdin", json.RawMessage(`{"session_id":"abc","since_offset":4096,"coalesce_ms":2000,"chars":"SENTINEL"}`))
	if got["since_offset"] != float64(4096) || got["coalesce_ms"] != float64(2000) {
		t.Fatalf("offset arguments not logged: %v", got)
	}
	if b, _ := json.Marshal(got); strings.Contains(string(b), "SENTINEL") {
		t.Fatalf("stdin logged: %s", b)
	}
	// Anything that is not a number, or on another tool, stays redacted.
	for tool, raw := range map[string]string{
		"write_stdin":  `{"since_offset":"SENTINEL","coalesce_ms":["SENTINEL"]}`,
		"exec_command": `{"since_offset":"SENTINEL","coalesce_ms":"SENTINEL"}`,
	} {
		b, _ := json.Marshal(SummarizeArgs(tool, json.RawMessage(raw)))
		if strings.Contains(string(b), "SENTINEL") {
			t.Fatalf("%s logged: %s", tool, b)
		}
	}
}
