//go:build linux

package docpack

import (
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/deepyeet/remote-mcp/internal/docstore"
	"github.com/deepyeet/remote-mcp/internal/protocol"
	"github.com/deepyeet/remote-mcp/internal/worker"
)

// r11Encodings spells s in every named encoding of round 11 A1.
func r11Encodings(s string) map[string]string {
	pct, pctPartial, htmlDec, htmlHex, qp, qpPartial := "", "", "", "", "", ""
	for i := 0; i < len(s); i++ {
		pct += fmt.Sprintf("%%%02x", s[i])
		htmlDec += fmt.Sprintf("&#%d;", s[i])
		htmlHex += fmt.Sprintf("&#x%x;", s[i])
		qp += fmt.Sprintf("=%02X", s[i])
		if i == 0 {
			pctPartial = fmt.Sprintf("%%%02x", s[i])
			qpPartial = fmt.Sprintf("=%02X", s[i])
		} else {
			pctPartial += string(s[i])
			qpPartial += string(s[i])
		}
	}
	fullwidth := ""
	for _, r := range s {
		switch {
		case r == ' ':
			fullwidth += "　"
		case r >= '!' && r <= '~':
			fullwidth += string(r - '!' + '！')
		default:
			fullwidth += string(r)
		}
	}
	homoglyph := strings.NewReplacer(
		"a", "а", "e", "е", "o", "о", "p", "р", "c", "с", "y", "у", "x", "х",
	).Replace(s)
	return map[string]string{
		"base64":          base64.StdEncoding.EncodeToString([]byte(s)),
		"b64url-nopad":    base64.RawURLEncoding.EncodeToString([]byte(s)),
		"hex":             hex.EncodeToString([]byte(s)),
		"hex-upper":       strings.ToUpper(hex.EncodeToString([]byte(s))),
		"base32":          base32.StdEncoding.EncodeToString([]byte(s)),
		"base32-nopad":    strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte(s))),
		"base32hex":       base32.HexEncoding.EncodeToString([]byte(s)),
		"base32hex-nopad": strings.ToLower(base32.HexEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte(s))),
		"percent":         pct,
		"percent-part":    pctPartial,
		"html-entity":     htmlDec,
		"html-entityhex":  htmlHex,
		"html-nosemi":     strings.ReplaceAll(htmlDec, ";", ""),
		"quoted-lower":    strings.ToLower(qp),
		"quoted-print":    qp,
		"quoted-part":     qpPartial,
		"fullwidth":       fullwidth,
		"homoglyph":       homoglyph,
	}
}

// Blocking A1: a whole secret behind a named encoding is the
// same echo as the plain secret in SanitizeString,
// SanitizeWorkerError and JSON leaves.
func TestR11EncodedWholeSecretSanitizeStringErrorJSON(t *testing.T) {
	secret := "passwordsecret9"
	san := secretSan(secret)
	for name, enc := range r11Encodings(secret) {
		if got := san.SanitizeString("token "+enc+" end", 0, "fallback"); got != "fallback" {
			t.Errorf("%s: SanitizeString kept encoded secret: %q", name, got)
		}
		if got := san.SanitizeString(enc, 0, "fallback"); got != "fallback" {
			t.Errorf("%s: SanitizeString kept bare encoded secret: %q", name, got)
		}
		se := san.SanitizeWorkerError(&worker.StructuredError{
			ErrorCode: "validation_failed",
			Error:     "failed " + enc,
			Hint:      "hint " + enc,
		})
		if strings.Contains(se.Error, enc) || strings.Contains(se.Hint, enc) {
			t.Errorf("%s: SanitizeWorkerError echoed encoded secret: %+v", name, se)
		}
		raw, _ := json.Marshal(map[string]any{
			"note": "token " + enc + " end", "state": "completed",
		})
		out, err := san.SanitizeWorkerJSON(raw, vocabulary{})
		if err != nil {
			t.Fatalf("%s: SanitizeWorkerJSON error: %v", name, err)
		}
		if strings.Contains(string(out), enc) {
			t.Errorf("%s: JSON leaf echoed encoded secret: %s", name, out)
		}
	}
	// Encoded surrounding text carrying the secret, and chunked
	// token groups, decode to text containing it.
	surrounding := map[string]string{
		"b64-surrounding":    base64.StdEncoding.EncodeToString([]byte("prefix " + secret + " suffix")),
		"hex-surrounding":    hex.EncodeToString([]byte("prefix " + secret + " suffix")),
		"base32-surrounding": base32.StdEncoding.EncodeToString([]byte("prefix " + secret + " suffix")),
	}
	b64 := base64.StdEncoding.EncodeToString([]byte(secret))
	var groups []string
	for i := 0; i < len(b64); i += 4 {
		end := i + 4
		if end > len(b64) {
			end = len(b64)
		}
		groups = append(groups, b64[i:end])
	}
	surrounding["b64-chunked"] = strings.Join(groups, " ")
	var hexPairs []string
	hx := hex.EncodeToString([]byte(secret))
	for i := 0; i < len(hx); i += 2 {
		hexPairs = append(hexPairs, hx[i:i+2])
	}
	surrounding["hex-chunked"] = strings.Join(hexPairs, ":")
	b32 := base32.StdEncoding.EncodeToString([]byte(secret))
	groups = groups[:0]
	for i := 0; i < len(b32); i += 4 {
		end := i + 4
		if end > len(b32) {
			end = len(b32)
		}
		groups = append(groups, b32[i:end])
	}
	surrounding["base32-chunked"] = strings.Join(groups, "-")
	for name, enc := range surrounding {
		if got := san.SanitizeString("token "+enc+" end", 0, "fallback"); got != "fallback" {
			t.Errorf("%s: SanitizeString kept encoded secret: %q", name, got)
		}
	}
	// NeedsInput items are sanitized the same way.
	se := san.SanitizeWorkerError(&worker.StructuredError{
		ErrorCode:  "needs_input",
		Error:      "need input",
		NeedsInput: []string{b64, "field"},
	})
	for _, item := range se.NeedsInput {
		if item == b64 {
			t.Fatalf("needs_input echoed encoded secret: %+v", se)
		}
	}
}

// A1 exemptions: vocabulary/structural JSON leaves never cover
// an encoded whole secret, and content leaves redact only the
// offending line.
func TestR11EncodedWholeSecretJSONExemptionsContent(t *testing.T) {
	secret := "passwordsecret9"
	san := secretSan(secret)
	b64 := base64.StdEncoding.EncodeToString([]byte(secret))
	vocab := vocabulary{
		keys:        map[string]bool{"state": true},
		valuesByKey: map[string]map[string]bool{"state": {b64: true}},
	}
	out, err := san.SanitizeWorkerJSON(
		json.RawMessage(fmt.Sprintf(`{"state":%q}`, b64)), vocab)
	if err != nil || strings.Contains(string(out), b64) {
		t.Fatalf("vocab leaf echoed encoded secret: %s %v", out, err)
	}
	// A 64-char hex leaf is structural, unless it is the hex
	// encoding of a 32-char secret.
	secret32 := "0123456789abcdef0123456789abcdef"
	hexEnc := hex.EncodeToString([]byte(secret32))
	out, err = secretSan(secret32).SanitizeWorkerJSON(
		json.RawMessage(fmt.Sprintf(`{"digest":%q}`, hexEnc)), vocabulary{})
	if err != nil || strings.Contains(string(out), hexEnc) {
		t.Fatalf("structural hex leaf echoed encoded secret: %s %v", out, err)
	}
	// Content: only the encoded line is redacted.
	raw, _ := json.Marshal(map[string]any{
		"text": "first line\ntoken " + b64 + " end\nlast line",
	})
	out, err = san.SanitizeWorkerJSON(raw, vocabulary{})
	if err != nil || strings.Contains(string(out), b64) ||
		!strings.Contains(string(out), "first line") ||
		!strings.Contains(string(out), "last line") {
		t.Fatalf("content leaf mishandled encoded secret: %s %v", out, err)
	}
}

// A1 short secrets: the whole encoding of a two-character
// secret is still the echo, in prose or bare.
func TestR11EncodedShortSecret(t *testing.T) {
	san := secretSan("ab")
	for name, enc := range r11Encodings("ab") {
		if got := san.SanitizeString("token "+enc+" end", 0, "fallback"); got != "fallback" {
			t.Errorf("%s: short encoded secret kept: %q", name, got)
		}
	}
}

// A1 benign guards: encoded non-secret text, ordinary prose and
// structural leaves pass unchanged; a prose word that merely
// decodes to printable garbage containing a one-character
// secret is not an encoding of it.
func TestR11EncodedBenignGuards(t *testing.T) {
	san := secretSan("passwordsecret9")
	for name, enc := range r11Encodings("hello world document") {
		text := "token " + enc + " end"
		if got := san.SanitizeString(text, 0, "fallback"); got != text {
			t.Errorf("%s: benign encoded text redacted: %q", name, got)
		}
	}
	for _, text := range []string{
		"the document is completed and processing finished",
		"ordinary result with pages and warnings",
	} {
		if got := san.SanitizeString(text, 0, "fallback"); got != text {
			t.Errorf("benign prose redacted: %q", got)
		}
	}
	if got := secretSan("x").SanitizeString("password", 0, "fallback"); got != "password" {
		t.Fatalf("prose word decoding to garbage redacted: %q", got)
	}
	if got := secretSan("ab").SanitizeString(
		"token "+base64.StdEncoding.EncodeToString([]byte("hello world"))+" end",
		0, "fallback"); !strings.Contains(got, "aGVsbG8") {
		t.Fatalf("benign encoded text redacted for short secret: %q", got)
	}
	// Structural/vocab JSON leaves with benign values pass.
	digest := "sha256:" + strings.Repeat("ab", 32)
	raw := json.RawMessage(fmt.Sprintf(
		`{"digest":%q,"media_type":"application/pdf","state":"completed"}`, digest))
	vocab := vocabulary{
		keys:        map[string]bool{"state": true},
		valuesByKey: map[string]map[string]bool{"state": {"completed": true}},
	}
	out, err := san.SanitizeWorkerJSON(raw, vocab)
	if err != nil || !strings.Contains(string(out), digest) ||
		!strings.Contains(string(out), "application/pdf") ||
		!strings.Contains(string(out), "completed") {
		t.Fatalf("benign structural leaves redacted: %s %v", out, err)
	}
}

// Blocking A2: exported_rel_path is patched into the result
// after SanitizeWorkerJSON, so a whole secret in the export
// path (secret "outpdf", path "out.pdf") must refuse with a
// typed error before Complete persists the result or writes
// the export; a benign export path still completes.
func TestR11ExportedRelPathWholeSecretRefused(t *testing.T) {
	exportedBytes := []byte("%PDF-1.7\ntransformed\n%%EOF\n")
	exportedHash := sha256Of(exportedBytes)
	var dsDir atomic.Value
	fw := startFakeDocWorker(t, func(conn net.Conn, req worker.RequestFrame, _ *fakeDocWorker) {
		_ = worker.WriteFrameStrict(conn, worker.AcceptedFrame{Proto: 1, Type: "accepted", RequestID: req.RequestID, Slot: req.Slot})
		stageFile := filepath.Join(dsDir.Load().(string), "jobs", req.JobID, "staging", "result.pdf")
		_ = os.WriteFile(stageFile, exportedBytes, 0o600)
		sz := int64(len(exportedBytes))
		out, _ := json.Marshal(map[string]any{
			"job_id":             req.JobID,
			"state":              "completed",
			"dry_run":            false,
			"output_artifact_id": "sha256:" + exportedHash,
			"page_count_before":  1,
			"page_count_after":   1,
			"bytes_before":       20,
			"bytes_after":        len(exportedBytes),
			"op_report":          []map[string]any{{"index": 0, "op": "rotate", "status": "applied"}},
		})
		_ = worker.WriteFrameStrict(conn, worker.ResponseFrame{
			Proto: 1, Type: "response", RequestID: req.RequestID, OK: true, Data: out,
			ProducedFiles: []worker.ProducedFile{{
				RelPath: "result.pdf", SHA256: exportedHash, Bytes: sz,
				MediaType: "application/pdf", Role: "output", Label: "result.pdf",
			}},
			ProducedTotalBytes: &sz,
		})
	})
	env := newTestEnv(t, fw.sockPath, nil)
	dsDir.Store(env.docstoreDir)
	// Rotate the password secret to "outpdf".
	tmpPW := env.pwFile + ".new"
	if err := os.WriteFile(tmpPW, []byte(`{"pw_secret":"outpdf"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmpPW, env.pwFile); err != nil {
		t.Fatal(err)
	}
	putRes, err := env.pack.Store().Put(docstore.PutRequest{
		Principal: "node:alice",
		Data:      []byte("%PDF-1.7\norig\n%%EOF\n"),
		MediaType: "application/pdf",
		Retention: docstore.RetentionOrigin,
	})
	if err != nil {
		t.Fatal(err)
	}
	call := func(exportPath string) protocol.Result {
		return env.callAudited(t, "node:alice", protocol.AccessFull, "document_transform", fmt.Sprintf(
			`{"sources":[%q],"ops":[{"op":"rotate","pages":"1","angle":90}],"password_ref":"pw_secret","export_path":%q,"wait_ms":3000}`,
			putRes.ArtifactID, exportPath,
		))
	}
	// Whole normalized secret in the patched exported_rel_path.
	res := call("out.pdf")
	var out map[string]any
	_ = json.Unmarshal(res.Data, &out)
	errObj, _ := out["error"].(map[string]any)
	if res.StructError == nil && (out["state"] != "failed" || errObj["error_code"] != "validation_failed") {
		t.Fatalf("exported whole secret completed: %+v %s", res.StructError, res.Data)
	}
	if strings.Contains(string(res.Data), "out.pdf") || strings.Contains(string(res.Data), "outpdf") {
		t.Fatalf("refusal echoed the secret path: %s", res.Data)
	}
	if _, err := os.Stat(filepath.Join(env.exportDir, "out.pdf")); !os.IsNotExist(err) {
		t.Fatalf("export file written despite refusal: %v", err)
	}
	// Encoded whole secret as the export filename is refused too.
	encName := base64.RawURLEncoding.EncodeToString([]byte("outpdf")) + ".pdf"
	res = call(encName)
	_ = json.Unmarshal(res.Data, &out)
	errObj, _ = out["error"].(map[string]any)
	if res.StructError == nil && (out["state"] != "failed" || errObj["error_code"] != "validation_failed") {
		t.Fatalf("encoded exported secret completed: %+v %s", res.StructError, res.Data)
	}
	if _, err := os.Stat(filepath.Join(env.exportDir, encName)); !os.IsNotExist(err) {
		t.Fatalf("encoded export file written despite refusal: %v", err)
	}
	// Benign export path with the same secret still completes.
	res = call("benign.pdf")
	if res.IsError() {
		t.Fatalf("benign export refused: %+v %s", res.StructError, res.Data)
	}
	_ = json.Unmarshal(res.Data, &out)
	if out["state"] != "completed" || out["exported_rel_path"] != "benign.pdf" {
		t.Fatalf("benign export output: %s", res.Data)
	}
	if _, err := os.Stat(filepath.Join(env.exportDir, "benign.pdf")); err != nil {
		t.Fatalf("benign export file missing: %v", err)
	}
}

// A1 variants: alphabet-forcing secrets, fullwidth-encoded
// tokens, alt homoglyph readings, normalized secret inside the
// decoding, encoded JSON keys, warnings, stage and error code.
func TestR11EncodedVariants(t *testing.T) {
	for _, secret := range []string{"s3cr3t>>value??", "doclingsecret"} {
		san := secretSan(secret)
		for name, enc := range r11Encodings(secret) {
			if got := san.SanitizeString("token "+enc+" end", 0, "fallback"); got != "fallback" {
				t.Errorf("secret %q %s: kept encoded secret: %q", secret, name, got)
			}
		}
	}
	san := secretSan("passwordsecret9")
	b64 := base64.StdEncoding.EncodeToString([]byte("passwordsecret9"))
	fullwidthB64 := r11Encodings(b64)["fullwidth"]
	if got := san.SanitizeString("token "+fullwidthB64+" end", 0, "fallback"); got != "fallback" {
		t.Errorf("fullwidth base64 kept: %q", got)
	}
	// Alt homoglyph reading: л is l in docлing.
	if got := secretSan("doclingsecret").SanitizeString(
		"token docлingsecret end", 0, "fallback"); got != "fallback" {
		t.Errorf("alt homoglyph kept: %q", got)
	}
	// Normalized secret inside the decoding.
	normEnc := base64.StdEncoding.EncodeToString([]byte("out.pdf.secret"))
	if got := secretSan("outpdfsecret").SanitizeString(
		"token "+normEnc+" end", 0, "fallback"); got != "fallback" {
		t.Errorf("normalized decoded secret kept: %q", got)
	}
	// Encoded JSON key, warnings, stage, error code.
	raw, _ := json.Marshal(map[string]any{b64: "value", "state": "completed"})
	out, err := san.SanitizeWorkerJSON(raw, vocabulary{})
	if err != nil || strings.Contains(string(out), b64) {
		t.Fatalf("encoded JSON key echoed: %s %v", out, err)
	}
	for _, w := range san.SanitizeWarnings([]string{"warn " + b64, "ordinary warning"}) {
		if strings.Contains(w, b64) {
			t.Fatalf("warning echoed encoded secret: %q", w)
		}
	}
	if got := san.SanitizeStage(b64); got == b64 || got == "" {
		t.Fatalf("stage echoed encoded secret: %q", got)
	}
	se := san.SanitizeWorkerError(&worker.StructuredError{
		ErrorCode: worker.ErrorCode(b64), Error: "ordinary failure",
	})
	if se.ErrorCode == b64 {
		t.Fatalf("error code echoed encoded secret: %+v", se)
	}
}
