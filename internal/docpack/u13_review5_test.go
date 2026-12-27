package docpack

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/deepyeet/remote-mcp/internal/docstore"
	"github.com/deepyeet/remote-mcp/internal/worker"
)

// Blocking: split secret across every worker channel jointly.
func TestR5SplitSecretEveryChannelJointly(t *testing.T) {
	san := NewSanitizer([]string{"abcd1234"})
	retry := 1234
	// Error message fragment + RetryAfterMs fragment.
	se := san.SanitizeWorkerError(&worker.StructuredError{
		ErrorCode: "validation_failed", Error: "part abcd", RetryAfterMs: &retry,
	})
	if strings.Contains(se.Error, "abcd") || se.RetryAfterMs != nil {
		t.Fatalf("error+retry split survived: %+v", se)
	}
	// Whole secret in retry number is dropped.
	whole := 0
	sanNum := NewSanitizer([]string{"12345678"})
	whole = 12345678
	se = sanNum.SanitizeWorkerError(&worker.StructuredError{
		ErrorCode: "validation_failed", Error: "slow down", RetryAfterMs: &whole,
	})
	if se.RetryAfterMs != nil {
		t.Fatalf("whole secret retry survived: %+v", se)
	}
	// Error + ErrorData details/missing/residue/failed-op jointly.
	resp := &worker.ResponseFrame{
		Error: &worker.StructuredError{ErrorCode: "validation_failed", Error: "abcd"},
		ErrorData: &worker.ErrorData{
			FailedOp: "1234", MissingFields: []string{"x"},
		},
	}
	unhandled, handled := ResponseChannelLeaves(resp)
	if !san.SplitJointChannels(unhandled, handled) {
		t.Fatal("error+errordata split missed")
	}
	// Produced fields (rel_path/sha/bytes/media/role/retention/label)
	// + parsed JSON leaf.
	total := int64(1234)
	resp = &worker.ResponseFrame{
		Data: json.RawMessage(`{"note":"abcd"}`),
		ProducedFiles: []worker.ProducedFile{{
			RelPath: "out.bin", SHA256: strings.Repeat("0", 64), Bytes: 1234,
			MediaType: "application/octet-stream", Role: "output",
			Retention: "derivative", Label: "out",
		}},
		ProducedTotalBytes: &total,
	}
	if !san.SplitJointChannels(ExtraResponseChannels(resp), [][]string{JSONLeaves(resp.Data)}) {
		t.Fatal("produced bytes + data split missed")
	}
	// Produced label fragment + metrics fragment.
	resp = &worker.ResponseFrame{
		ProducedFiles: []worker.ProducedFile{{Label: "abcd", Bytes: 1}},
		Metrics:       &worker.ResponseMetrics{DurationMs: &total},
	}
	if !san.SplitJointChannels(ExtraResponseChannels(resp), nil) {
		t.Fatal("produced+metrics split missed")
	}
	// Whole secret in produced sha / metrics numbers.
	resp = &worker.ResponseFrame{
		ProducedFiles: []worker.ProducedFile{{SHA256: "abcd1234", Bytes: 1}},
	}
	if !san.WholeSecretInResponseNumbers(resp) {
		t.Fatal("whole secret in produced sha missed")
	}
	peak := int64(12345678)
	resp = &worker.ResponseFrame{Metrics: &worker.ResponseMetrics{PeakRSSBytes: &peak}}
	if !sanNum.WholeSecretInResponseNumbers(resp) {
		t.Fatal("whole secret in metrics missed")
	}
	// Parsed JSON numeric whole secret force-redacts; numeric split.
	out, err := sanNum.SanitizeWorkerJSON(json.RawMessage(`{"a":12345678}`), vocabulary{})
	if err != nil || strings.Contains(string(out), "12345678") {
		t.Fatalf("numeric whole secret survived: %s %v", out, err)
	}
	out, err = san.SanitizeWorkerJSON(json.RawMessage(`{"a":1234,"b":"abcd"}`), vocabulary{})
	if err != nil || strings.Contains(string(out), "1234") {
		t.Fatalf("numeric split survived: %s %v", out, err)
	}
	// Hello split across arch/slots/model sha/engine fields resets all.
	ack := san.SanitizeHelloAck(&worker.HelloAckFrame{
		WorkerVersion: "1.0", Arch: "abcd", HeavySlots: 1234, LightSlots: 2,
		ImageDigest: "sha256:" + strings.Repeat("1", 64),
		Engines:     []worker.EngineCapability{{Name: "pikepdf", Available: true}},
		Models:      []worker.ModelCapability{{Name: "m", SHA256: strings.Repeat("2", 64), Verified: true}},
		Warnings:    []string{"w"},
	})
	if ack.Arch == "abcd" || ack.HeavySlots != 0 || len(ack.Engines) != 0 ||
		len(ack.Models) != 0 || len(ack.Warnings) != 0 || ack.ImageDigest != "" {
		t.Fatalf("hello joint split survived: %+v", ack)
	}
	// Progress frames jointly: stage fragment + done fragment.
	if !san.SplitAcrossChannels(
		ProgressLeaves(worker.ProgressFrame{Stage: "abcd", Done: 1, Total: 9}),
		ProgressLeaves(worker.ProgressFrame{Stage: "working", Done: 1234, Total: 9}),
	) {
		t.Fatal("progress joint split missed")
	}
	// Manifest worker fields + result leaf jointly.
	m := &docstore.Manifest{
		Outputs: []docstore.ManifestArtifactRef{{Label: "abcd", MediaType: "application/pdf"}},
	}
	if !san.SplitJointChannels([][]string{ManifestLeaves(m)},
		[][]string{JSONLeaves(json.RawMessage(`{"x":"1234"}`))}) {
		t.Fatal("manifest+data split missed")
	}
	// Handled-only split (inside result JSON) is not a joint failure:
	// that channel force-redacts on its own.
	if san.SplitJointChannels(nil, [][]string{JSONLeaves(json.RawMessage(`{"a":"abcd","b":"1234"}`))}) {
		t.Fatal("handled-only split reported as joint")
	}
}

// Major: padded short/long/single fragments, bounded.
func TestR5PaddedFragmentsWidenedBounded(t *testing.T) {
	cases := []struct {
		secret string
		leaves []string
	}{
		{"ab12", []string{"xxabxx", "xx12xx"}},                                                                                 // short secret padded
		{"abcd1234", []string{"xax", "bcd1234"}},                                                                               // single-char padded
		{"abcd1234", []string{"xxaxx", "xbcd1234x"}},                                                                           // single in short leaf
		{"abcd1234", []string{strings.Repeat("x", 40) + "abcd" + strings.Repeat("x", 40), "1234"}},                             // long filler padding
		{"abcd1234", []string{strings.Repeat("the quick brown fox ", 4) + "abcd " + strings.Repeat("jumps over ", 4), "1234"}}, // long fragment in prose
	}
	for _, tc := range cases {
		san := NewSanitizer([]string{tc.secret})
		groups := make([][]string, len(tc.leaves))
		for i, l := range tc.leaves {
			groups[i] = []string{l}
		}
		if !san.SplitAcrossChannels(groups...) {
			t.Errorf("padded split missed: secret %q leaves %q", tc.secret, tc.leaves)
		}
	}
	// Benign vocabulary must not tile a tiny export-filename
	// sentinel (a.pdf from application/pdf + out.pdf + schema
	// leaves), while xxabxx-style padded short fragments above
	// still count.
	sanTiny := NewSanitizer([]string{"a.pdf"})
	if sanTiny.SplitJointChannels(
		[][]string{{"out.pdf", "application/pdf", "output"}},
		[][]string{{"state", "completed", "op", "rotate", "status", "applied", "false"}},
	) {
		t.Fatal("benign vocabulary tiled tiny sentinel")
	}
	// Benign prose must not tile a long host-path sentinel.
	san := NewSanitizer([]string{"/tmp/TestExample123456789/001/docstore"})
	benign := [][]string{
		{"the document has three pages"}, {"ocr confidence is high"},
		{"stage complete"}, {"true"}, {"application/pdf"},
		{"output"}, {"derivative"}, {"warnings"}, {"state"},
	}
	if san.SplitJointChannels(benign, nil) {
		t.Fatal("benign leaves tiled host-path sentinel")
	}
}

// Major: host path drive/unicode/zero-width/encoding.
func TestR5HostPathDriveUnicodeZeroWidthEncoding(t *testing.T) {
	leaks := []string{
		"c:secret", "c:file.txt", `c:\secret`, "C|secret", "C|file.txt",
		`\secretfile`, `\home\user`,
		"C\uff1a\uff0fsecret", "\uff0f\uff48\uff4f\uff4d\uff45\uff0f\uff55\uff53\uff45\uff52",
		"/home\u2044user", "/home\u2215user", "/home\u29f8user", "/home\u29f5user",
		"C\u200b:\\secret", "/home\u200d/user", "file\u200b:///etc/passwd",
		"/home\ufeff/user", "C\u2060:\\secret",
		"%2525252Fhome%2525252Fuser", "&#47home&#47user", "&#x2f;home",
		`\u{2f}home\u{2f}user`, `\x2fhome\x2fuser`, "%u002fhome",
		"=2Fhome=2Fuser", "L2hvbWUvdXNlcg==", "2f686f6d652f75736572",
		"~+", "~-", "$PWD/x", "${ANY_ENV}/x", "$env:HOME\\x", "$APPDATA\\x",
	}
	for _, leak := range leaks {
		if !ContainsHostPath(leak) {
			t.Errorf("ContainsHostPath(%q) = false", leak)
		}
	}
	for _, ok := range []string{
		"https://example.com/a/b", "and/or", "yes/no", "application/pdf",
		"ratio 1/2", "page 12/25", "on 2026/12/25", "version 1.2.3",
		"the meeting is at 3:30", "note: see appendix",
	} {
		if ContainsHostPath(ok) {
			t.Errorf("ContainsHostPath(%q) = true, want false", ok)
		}
	}
}

// Major: engine versioned helpers.
func TestR5EngineVersionedHelpers(t *testing.T) {
	policy := RouterPolicy{}
	for _, eng := range []string{
		"ps2pdf2", "ps2pdf-v2", "pdf2ps10", "eps2eps2", "ocrmypdf16",
		"ocrmypdf-v16", "gsdll64c", "gsc2", "ps2pdfwr", "ps2ascii",
		"pdf2dsc", "dvipdf", "gswin64", "fallback_gs", "use_gs_v2",
		"my-ghostscript", "engine-docling", "ghostscript --version",
		"gs -dBATCH", "python -m docling", "python3 -m mineru",
		"ghostscript.exe.exe", "libgs10.so", "libghostscript.so.10",
		"docling-parse", "mineru-cli", "ps2pdf2.bat",
	} {
		if se := CheckStaticPolicy("document_ocr", map[string]any{"engine": eng}, policy); se == nil {
			t.Errorf("engine %q allowed under disabled policy", eng)
		}
	}
	// RapidOCR tiny variant boundary with non-version tails.
	for _, eng := range []string{"rapidocr_tiny_onnx", "rapidocr_tiny_onnxruntime", "rapidocrtinyonnx"} {
		if se := CheckStaticPolicy("document_ocr", map[string]any{
			"engine": eng, "language": "ja-JP",
		}, policy); se == nil {
			t.Errorf("rapidocr tiny form %q allowed for CJK", eng)
		}
	}
	if got := canonicalEngineName("ps2pdf2"); got != "ghostscript" {
		t.Fatalf("ps2pdf2 canonical = %q", got)
	}
	if got := canonicalEngineName("tesseract-ocr"); got != "tesseract" {
		t.Fatalf("tesseract-ocr canonical = %q", got)
	}
}
