//go:build linux

package docpack

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strings"
	"testing"

	"github.com/deepyeet/remote-mcp/internal/docstore"
	"github.com/deepyeet/remote-mcp/internal/protocol"
	"github.com/deepyeet/remote-mcp/internal/worker"
)

// Blocking: progressHistory jointly with terminal error, success
// and manifest. A fragment exposed in progress must suppress the
// completing fragment in every terminal channel.
func TestR6ProgressHistoryJointTerminal(t *testing.T) {
	const secret = "abcd1234"
	run := func(t *testing.T, mode string) (protocol.Result, *testEnv, string) {
		var env *testEnv
		out := []byte("%PDF-1.7\nr6-out\n%%EOF\n")
		fw := startFakeDocWorker(t, func(conn net.Conn, req worker.RequestFrame, _ *fakeDocWorker) {
			accept(conn, req)
			_ = worker.WriteFrameStrict(conn, worker.ProgressFrame{
				Proto: 1, Type: "progress", RequestID: req.RequestID,
				Done: 1, Total: 2, Stage: "abcd",
			})
			switch mode {
			case "error":
				respondErr(conn, req, &worker.StructuredError{
					ErrorCode: "validation_failed", Error: "1234",
				})
			case "success":
				f := stage(env.docstoreDir, req, "o.pdf", out, "application/pdf")
				f.Label = "1234"
				respond(conn, req, sanitizeData(req.JobID, docstore.ArtifactIDFor(out)), f)
			case "manifest":
				// Completing fragment only in the manifest input
				// label (host label "1234"); produced/result clean.
				f := stage(env.docstoreDir, req, "o.pdf", out, "application/pdf")
				respond(conn, req, sanitizeData(req.JobID, docstore.ArtifactIDFor(out)), f)
			}
		})
		env = newTestEnv(t, fw.sockPath, nil)
		if err := os.WriteFile(env.pwFile, []byte(fmt.Sprintf(`{"r6":%q}`, secret)), 0o600); err != nil {
			t.Fatal(err)
		}
		var id string
		if mode == "manifest" {
			res, err := env.pack.Store().Put(docstore.PutRequest{
				Principal: alice, Data: []byte("%PDF-1.7\nr6-in\n%%EOF\n"),
				MediaType: "application/pdf", Retention: docstore.RetentionOrigin,
				Label: "1234",
			})
			if err != nil {
				t.Fatal(err)
			}
			id = res.ArtifactID
		} else {
			id = putOrigin(t, env, []byte("%PDF-1.7\nr6-in\n%%EOF\n"), "application/pdf")
		}
		res := env.callAudited(t, alice, protocol.AccessFull, "document_sanitize",
			fmt.Sprintf(`{"source":%q,"password_ref":"r6","strip":["metadata"],"wait_ms":3000}`, id))
		return res, env, docstore.ArtifactIDFor(out)
	}

	// Terminal error fragment suppressed to generic.
	res, _, _ := run(t, "error")
	obj := jobResult(t, res)
	if obj["state"] != "failed" {
		t.Fatalf("error mode state = %v (%s)", obj["state"], res.Data)
	}
	if strings.Contains(string(res.Data), "1234") {
		t.Fatalf("progress+error split leaked completing fragment: %s", res.Data)
	}
	// Success completing fragment fails the job, nothing persisted.
	res, env, outID := run(t, "success")
	obj = jobResult(t, res)
	if obj["state"] == "completed" {
		t.Fatalf("progress+success split completed: %s", res.Data)
	}
	if env.pack.Store().HasAccess(alice, outID) {
		t.Fatal("progress+success split persisted output")
	}
	// Manifest-only completing fragment fails the job.
	res, env, outID = run(t, "manifest")
	obj = jobResult(t, res)
	if obj["state"] == "completed" {
		t.Fatalf("progress+manifest split completed: %s", res.Data)
	}
	if env.pack.Store().HasAccess(alice, outID) {
		t.Fatal("progress+manifest split persisted output")
	}
}

// Major: whole secret in bool/enum leaves.
func TestR6WholeSecretBoolEnumLeaves(t *testing.T) {
	// Hello bool leaves: available/verified equal to the secret.
	for _, secret := range []string{"true", "false"} {
		san := NewSanitizer([]string{secret})
		avail := secret == "true"
		ack := san.SanitizeHelloAck(&worker.HelloAckFrame{
			WorkerVersion: "1.0", Arch: "amd64", HeavySlots: 1, LightSlots: 2,
			ImageDigest: "sha256:" + strings.Repeat("1", 64),
			Engines:     []worker.EngineCapability{{Name: "pikepdf", Available: avail}},
			Models:      []worker.ModelCapability{{Name: "m", SHA256: strings.Repeat("2", 64), Verified: avail}},
		})
		for _, leaf := range HelloLeaves(ack) {
			if leaf == secret {
				t.Fatalf("hello bool leaf %q survived sanitization: %+v", secret, ack)
			}
		}
	}
	// Produced enum leaves + ErrorData bool leaf.
	partial := true
	for _, tc := range []struct {
		secret string
		resp   *worker.ResponseFrame
	}{
		{"output", &worker.ResponseFrame{ProducedFiles: []worker.ProducedFile{{Role: "output", Bytes: 1}}}},
		{"derivative", &worker.ResponseFrame{ProducedFiles: []worker.ProducedFile{{Retention: "derivative", Bytes: 1}}}},
		{"true", &worker.ResponseFrame{ErrorData: &worker.ErrorData{Partial: &partial}}},
	} {
		san := NewSanitizer([]string{tc.secret})
		if !san.WholeSecretInResponseNumbers(tc.resp) {
			t.Errorf("whole secret %q in bool/enum leaf missed", tc.secret)
		}
	}
	// Media type is a sanitized channel: an exact sentinel media
	// type is remapped, not echoed.
	if got := NewSanitizer([]string{"application/pdf"}).SanitizeMediaType("application/pdf"); got == "application/pdf" {
		t.Fatal("exact sentinel media type echoed")
	}
	// JSON bool/enum/numeric leaves equal to the secret must not
	// survive SanitizeWorkerJSON (false/0 replacements included).
	for _, tc := range []struct{ secret, raw string }{
		{"false", `{"partial":false}`},
		{"true", `{"partial":true}`},
		{"0", `{"count":0}`},
		{"completed", `{"state":"completed"}`},
	} {
		san := NewSanitizer([]string{tc.secret})
		out, err := san.SanitizeWorkerJSON(json.RawMessage(tc.raw), vocabulary{})
		if err == nil && strings.Contains(string(out), tc.secret) {
			t.Errorf("JSON leaf secret %q survived: %s", tc.secret, out)
		}
	}
}

// Major: split caps must not fail large legitimate content.
func TestR6SplitCapsLargeLegitimateContent(t *testing.T) {
	san := NewSanitizer([]string{"abcd1234"})
	// Many leaves, large total normalized size, no tiling fragments.
	leaves := make([]string, 20000)
	for i := range leaves {
		leaves[i] = "loremipsumdolorsitamet"
	}
	if san.SplitAcrossChannels(leaves) {
		t.Fatal("large legitimate leaf volume failed split check (caps)")
	}
	// One huge leaf.
	big := strings.Repeat("lorem ipsum dolor sit amet ", 40000) // ~1 MiB
	if san.SplitAcrossChannels([]string{big}, []string{"working"}) {
		t.Fatal("huge legitimate leaf failed split check (caps)")
	}
	// Many repeated fragment leaves that cannot tile (no 1234).
	frags := make([]string, 6000)
	for i := range frags {
		frags[i] = "xxabcdxx"
	}
	if san.SplitAcrossChannels(frags) {
		t.Fatal("repeated non-tiling fragments failed split check (group cap)")
	}
	// And a real split among many leaves still tiles.
	frags = append(frags, "1234")
	if !san.SplitAcrossChannels(frags) {
		t.Fatal("real split among many leaves missed")
	}
}

// Major: padded fragments widen (filler, edge, single, short, deep).
func TestR6PaddedFragmentsWiden(t *testing.T) {
	cases := []struct {
		secret string
		leaves []string
	}{
		// Long filler padding both sides.
		{"abcd1234", []string{strings.Repeat("x", 300) + "abcd" + strings.Repeat("x", 300), "1234"}},
		// Single-char fragment, long filler.
		{"abcd1234", []string{strings.Repeat("x", 60) + "a" + strings.Repeat("x", 60), "bcd1234"}},
		// Single-char fragment, moderate filler in a >5 leaf.
		{"abcd1234", []string{"xxxaxxx", "bcd1234"}},
		// Short secret, padded fragments.
		{"ab12", []string{strings.Repeat("x", 40) + "ab" + strings.Repeat("x", 40), "12"}},
		// Short secret, single-char filler fragment.
		{"ab12", []string{"xxxaxxx", "b12"}},
		// Fragment at the edge of a long leaf.
		{"abcd1234", []string{"abcd" + strings.Repeat("word ", 200), "1234"}},
		{"abcd1234", []string{strings.Repeat("word ", 200) + "abcd", "1234"}},
		// Fragment deep in prose padding.
		{"abcd1234", []string{strings.Repeat("lorem ipsum ", 40) + "abcd " + strings.Repeat("dolor sit ", 40), "1234"}},
		// Both fragments padded inside one leaf.
		{"abcd1234", []string{"xxabcdxx1234xx", "working"}},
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
	// Benign vocabulary still must not tile a tiny sentinel.
	sanTiny := NewSanitizer([]string{"a.pdf"})
	if sanTiny.SplitJointChannels(
		[][]string{{"out.pdf", "application/pdf", "output"}},
		[][]string{{"state", "completed", "op", "rotate", "status", "applied", "false"}},
	) {
		t.Fatal("benign vocabulary tiled tiny sentinel")
	}
}

// Major: host path short/glued/suffixed encodings.
func TestR6HostPathShortGluedSuffixedEncodings(t *testing.T) {
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	hx := func(s string) string { return hex.EncodeToString([]byte(s)) }
	leaks := []string{
		b64("/etc"), b64("a/b"), b64("/a/b"), b64("/home/user"),
		hx("/etc"), hx("a/b"), hx("/home/user"),
		"xx" + b64("/home/user") + "yy",
		"prefix_" + b64("/home/user") + "_suffix",
		b64("/home/user") + "extra",
		"dead" + hx("/home/user"),
		hx("/home/user") + "deadbeef",
		b64(b64("/home/user")),                                   // double base64
		b64(hx("/home/user")),                                    // base64 of hex
		hx(b64("/home/user")),                                    // hex of base64
		"L2hv bWUv dXNl cg==",                                    // chunked base64
		"2f:68:6f:6d:65:2f:75:73:65:72",                          // colon hex
		"F5UG63LFF52XGZLS",                                       // base32 /home/user
		hx("/\x00h\x00o\x00m\x00e\x00/\x00u\x00s\x00e\x00r\x00"), // UTF-16LE hex
		".ssh", ".aws", "id_rsa", // short plain shapes
		"x/home/user", "xC:\\secret", // glued plain
	}
	for _, leak := range leaks {
		if !ContainsHostPath(leak) {
			t.Errorf("ContainsHostPath(%q) = false", leak)
		}
	}
	for _, ok := range []string{
		"https://example.com/a/b", "and/or", "application/pdf",
		"the quick brown fox jumps over the lazy dog",
		strings.Repeat("a", 64), // hash-shaped
		"version 1.2.3", "ratio 1/2",
	} {
		if ContainsHostPath(ok) {
			t.Errorf("ContainsHostPath(%q) = true, want false", ok)
		}
	}
}

// Major: engine aliases embedded/tail/glued/fullwidth + bool keys.
func TestR6EngineAliasesEmbeddedTailGluedFullwidthBoolKeys(t *testing.T) {
	policy := RouterPolicy{}
	for _, eng := range []string{
		"myps2pdf", "use-ocrmypdf2", "xocrmypdf", "fallbackgs",
		"gsfallback", "enablegs", "withgs", "enginegs",
		"ｇｈｏｓｔｓｃｒｉｐｔ", "ｄｏｃｌｉｎｇ", "ｍｉｎｅｒｕ",
		"parserdoclingx", "doclingengine", "mineruparser",
	} {
		if se := CheckStaticPolicy("document_ocr", map[string]any{"engine": eng}, policy); se == nil {
			t.Errorf("engine %q allowed under disabled policy", eng)
		}
	}
	// RapidOCR tiny variant before the family name (tail form).
	for _, eng := range []string{"tinyrapidocr", "tiny-rapidocr", "rapidocr-tiny"} {
		if se := CheckStaticPolicy("document_ocr", map[string]any{
			"engine": eng, "language": "ja-JP",
		}, policy); se == nil {
			t.Errorf("rapidocr tiny form %q allowed for CJK", eng)
		}
	}
	// Bool keys: embedded/tail/glued/fullwidth, incl docling/mineru.
	for _, key := range []string{
		"enable_docling", "use_docling", "docling_enabled",
		"enable_mineru", "use_mineru", "magic_pdf_enabled",
		"enable_gs_fallback_x", "fallback_gs_enabled", "allowgsfallback2",
		"ａｌｌｏｗ＿ｇｈｏｓｔｓｃｒｉｐｔ＿ｆａｌｌｂａｃｋ",
		"ｅｎａｂｌｅ＿ｄｏｃｌｉｎｇ",
		"enable_semantic_search_x", "semanticsearch_enabled",
		"enable_url_fetch_x", "fetch_url_enabled", "allowfetchurl",
	} {
		if se := CheckStaticPolicy("document_ocr", map[string]any{key: true}, policy); se == nil {
			t.Errorf("bool key %q allowed under disabled policy", key)
		}
	}
	// Fullwidth engine key.
	if se := CheckStaticPolicy("document_ocr", map[string]any{
		"ｅｎｇｉｎｅ": "ghostscript",
	}, policy); se == nil {
		t.Error("fullwidth engine key allowed")
	}
}
