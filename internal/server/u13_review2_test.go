package server

import (
	"encoding/json"
	"strings"
	"testing"
)

// B1 round 2: a lowercase sentinel must not ride in through an enum
// key, a job id, or a mistyped host argument.
func TestB1LowercaseSentinelEnumJobAndHostTypesRedacted(t *testing.T) {
	const sentinel = "lowercase_sentinel_value"
	raw := json.RawMessage(`{"action":"` + sentinel + `","mode":"` + sentinel +
		`","recipe":"` + sentinel + `","engine":"` + sentinel +
		`","job_id":"job_` + sentinel + `","resume_from_job":"job_abcdefabcdefabcdefabcdefabcdefab"}`)
	out := SummarizeDocumentArgs(raw)
	blob, _ := json.Marshal(out)
	if strings.Contains(string(blob), sentinel) {
		t.Fatalf("document summary leaked lowercase sentinel: %s", blob)
	}
	// Exact schema values and minted job ids are still kept.
	raw = json.RawMessage(`{"action":"delete","mode":"preview","recipe":"receipt_archive","job_id":"job_0123456789abcdef0123456789abcdef"}`)
	out = SummarizeDocumentArgs(raw)
	if out["action"] != "delete" || out["mode"] != "preview" ||
		out["recipe"] != "receipt_archive" || out["job_id"] != "job_0123456789abcdef0123456789abcdef" {
		t.Fatalf("exact enum/job values not kept: %v", out)
	}

	host := SummarizeArgs("exec_command", json.RawMessage(`{"signal":"`+sentinel+
		`","encoding":"`+sentinel+`","output_mode":"`+sentinel+
		`","mode":"`+sentinel+`","session_id":"`+sentinel+
		`","tty":"`+sentinel+`","rows":"`+sentinel+`"}`))
	blob, _ = json.Marshal(host)
	if strings.Contains(string(blob), sentinel) {
		t.Fatalf("host summary leaked lowercase sentinel: %s", blob)
	}
	host = SummarizeArgs("exec_command", json.RawMessage(`{"signal":"TERM","encoding":"utf8","output_mode":"tail","mode":"0600","tty":true,"rows":24}`))
	if host["signal"] != "TERM" || host["encoding"] != "utf8" ||
		host["output_mode"] != "tail" || host["mode"] != "0600" ||
		host["tty"] != true || host["rows"] != int64(24) {
		t.Fatalf("exact host values not kept: %v", host)
	}
}
