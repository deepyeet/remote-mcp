package server

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestB1AuditSummariesDropCallerKeysAndToolNames(t *testing.T) {
	raw := json.RawMessage(`{"B1_SENTINEL_TOP":1,"values":{"B1_SENTINEL_VALUES":"v"},"records":[{"B1_SENTINEL_RECORDS":"v"}],
		"overrides":{"field_overrides":{"B1_SENTINEL_OVERRIDE":"v"}},"params":{"B1_SENTINEL_NESTED":{"B1_SENTINEL_DEEP":1}},
		"mode":"B1_SENTINEL_ENUM","job_id":"B1_SENTINEL_ID"}`)
	for name, summary := range map[string]map[string]any{"host": SummarizeArgs("exec_command", raw), "document": SummarizeDocumentArgs(raw)} {
		b, _ := json.Marshal(summary)
		if strings.Contains(string(b), "B1_SENTINEL") {
			t.Errorf("%s summary leaked: %s", name, b)
		}
	}
	for _, tool := range []string{"b1_tool_sentinel", "B1 Tool\n/etc"} {
		if got := SanitizeAuditToolName(tool, false); got != "<unknown_tool>" {
			t.Errorf("unknown tool echoed: %q", got)
		}
	}
	if got := SanitizeAuditToolName("document_inspect", true); got != "document_inspect" {
		t.Errorf("known tool redacted: %q", got)
	}
}
