package server

import (
	"encoding/json"
	"testing"
)

func TestR4AuditDriftToolAware(t *testing.T) {
	out := SummarizeDocumentArgsForTool("document_pipeline", json.RawMessage(`{"recipe":"image_batch"}`))
	if out["recipe"] != "image_batch" {
		t.Fatalf("image_batch redacted: %v", out)
	}
	out = SummarizeDocumentArgsForTool("form_fill", json.RawMessage(`{"appearance_strategy":"auto_cjk"}`))
	if out["appearance_strategy"] != "auto_cjk" {
		t.Fatalf("appearance_strategy redacted: %v", out)
	}
	out = SummarizeDocumentArgsForTool("document_ocr", json.RawMessage(`{"extract_kv":true,"engine":"constrained"}`))
	if out["extract_kv"] != true {
		t.Fatalf("extract_kv bool redacted: %v", out)
	}
	if out["engine"] == "constrained" {
		t.Fatalf("cross-tool engine value logged for document_ocr: %v", out)
	}
	out = SummarizeDocumentArgsForTool("image_stitch", json.RawMessage(`{"engine":"constrained","recipe":"image_batch"}`))
	if out["engine"] != "constrained" {
		t.Fatalf("stitch engine redacted: %v", out)
	}
	if _, ok := out["recipe"]; ok {
		t.Fatalf("non-schema key logged for image_stitch: %v", out)
	}
}
