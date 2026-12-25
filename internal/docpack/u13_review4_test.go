package docpack

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/deepyeet/remote-mcp/internal/worker"
)

func TestR4SplitSecretNumericMixedPaddedCrossChannel(t *testing.T) {
	cases := []struct {
		secret string
		raw    string
	}{
		{"987654321", `{"a":9876,"b":54321}`},
		{"abcd1234", `{"a":"abcd","b":1234}`},
		{"abcd1234", `{"a":"xxabcdxx","b":"0001234"}`},
		{"abcd1234", `{"a":"1234","b":"abcd"}`},
	}
	for _, tc := range cases {
		san := NewSanitizer([]string{tc.secret})
		out, err := san.SanitizeWorkerJSON(json.RawMessage(tc.raw), vocabulary{})
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(out), "abcd") || strings.Contains(string(out), "9876") {
			t.Fatalf("split secret survived %s -> %s", tc.raw, out)
		}
	}
	san := NewSanitizer([]string{"abcd1234"})
	se := san.SanitizeWorkerError(&worker.StructuredError{
		ErrorCode: "validation_failed", Error: "part abcd", Hint: "part 1234",
	})
	if strings.Contains(se.Error, "abcd") || strings.Contains(se.Hint, "1234") {
		t.Fatalf("cross-channel error split survived: %+v", se)
	}
	if !san.SplitAcrossChannels([]string{"abcd"}, []string{"1234"}) {
		t.Fatal("SplitAcrossChannels missed")
	}
	ack := san.SanitizeHelloAck(&worker.HelloAckFrame{
		WorkerVersion: "abcd", Engines: []worker.EngineCapability{{Name: "1234", Available: true}},
	})
	if ack.WorkerVersion == "abcd" || len(ack.Engines) != 0 {
		t.Fatalf("hello cross-channel split survived: %+v", ack)
	}
}

func TestR4HostPathEncodedUNCFileHomeDriveSingle(t *testing.T) {
	leaks := []string{
		"%2Fhome%2Fuser%2Fsecret", "%252Fhome%252Fuser", `\u002fhome\u002fuser`,
		"&#47;home&#47;user", "／home／user", `\\server`, `\\?\C:\secret`,
		`\\server/share`, "file:secret", `file:\secret`, "file%3Asecret",
		"~", "~alice", "$HOME", "${HOME}", "%USERPROFILE%", "C:", `C:secret.txt`,
		"c|/secret", "/secretfile", "see secret.txt here", "key.pem", ".env",
	}
	for _, leak := range leaks {
		if !ContainsHostPath(leak) {
			t.Errorf("ContainsHostPath(%q) = false", leak)
		}
	}
	for _, ok := range []string{"https://example.com/a/b", "and/or", "application/pdf", "ratio 1/2", "version 1.2.3"} {
		if ContainsHostPath(ok) {
			t.Errorf("ContainsHostPath(%q) = true, want false", ok)
		}
	}
}

func TestR4EngineAliasesHelpersPathsKeysListLanguages(t *testing.T) {
	policy := RouterPolicy{}
	for _, eng := range []string{
		"/usr/bin/ghostscript", `C:\gs\bin\gswin64c.exe`, "ghostscript.exe",
		"gs.exe", "gswin32c", "ps2pdf", "libgs.so.10", "./docling",
		"docling-serve", "magic-pdf", "mineru-api",
	} {
		if se := CheckStaticPolicy("document_ocr", map[string]any{"engine": eng}, policy); se == nil {
			t.Errorf("engine %q allowed under disabled policy", eng)
		}
	}
	for _, args := range []map[string]any{
		{"engines": []any{"ghostscript"}},
		{"engine": map[string]any{"name": "ghostscript"}},
		{"engine_name": "ghostscript"},
		{"fallback_engines": []any{"gs"}},
		{"allow_ghostscript_fallback": "true"},
		{"allow_ghostscript_fallback": json.Number("1")},
		{"engine": "rapidocr_tiny", "language": "ja-JP"},
		{"engine": "rapidocr_tiny", "langs": []any{map[string]any{"code": "zh-Hans"}}},
		{"engine": "rapidocr_tiny", "locale": "auto-detect"},
	} {
		if se := CheckStaticPolicy("document_ocr", args, policy); se == nil {
			t.Errorf("args %v allowed", args)
		}
	}
	if got := canonicalEngineName("pytesseract"); got != "tesseract" {
		t.Fatalf("pytesseract canonical = %q", got)
	}
	if se := CheckStaticPolicy("document_ocr", map[string]any{
		"engine": "rapidocr_tiny", "languages": []any{"en"},
	}, policy); se != nil {
		t.Fatalf("rapidocr_tiny en refused: %v", se)
	}
}
