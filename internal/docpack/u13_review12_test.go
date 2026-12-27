//go:build linux

package docpack

import (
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

// Blocking B1 (round 12): a non-ASCII secret behind percent or
// quoted-printable UTF-8 bytes, HTML entities, fullwidth ASCII
// around the accents, or a homoglyph first letter is the same
// echo as the plain secret. Folding ä/ö to a/o before comparing
// must not destroy the only variant that still carries them.
func TestR12NonASCIISecretEncodings(t *testing.T) {
	secret := "pässwörd9"
	san := secretSan(secret)
	encodings := map[string]string{
		"percent-utf8":      "%70%C3%A4%73%73%77%C3%B6%72%64%39",
		"percent-accents":   "p%C3%A4ssw%C3%B6rd9",
		"percent-lower":     "p%c3%a4ssw%c3%b6rd9",
		"quoted-utf8":       "=70=C3=A4=73=73=77=C3=B6=72=64=39",
		"quoted-accents":    "p=C3=A4ssw=C3=B6rd9",
		"quoted-lower":      "p=c3=a4ssw=c3=b6rd9",
		"html-dec":          "p&#228;ssw&#246;rd9",
		"html-dec-full":     "&#112;&#228;&#115;&#115;&#119;&#246;&#114;&#100;&#57;",
		"html-hex":          "p&#xe4;ssw&#xf6;rd9",
		"html-named":        "p&auml;ssw&ouml;rd9",
		"html-nosemi":       "p&#228ssw&#246rd9",
		"fullwidth-accents": "ｐäｓｓｗöｒｄ９",
		"homoglyph-er":      "рässwörd9",
		"fullwidth-percent": "ｐ％Ｃ３％Ａ４ｓｓｗ％Ｃ３％Ｂ６ｒｄ９",
		"fullwidth-quoted":  "ｐ＝Ｃ３＝Ａ４ｓｓｗ＝Ｃ３＝Ｂ６ｒｄ９",
		"homoglyph-percent": "р%C3%A4ssw%C3%B6rd9",
		"homoglyph-fullw":   "рäｓｓｗöｒｄ９",
		"base64-utf8":       base64.StdEncoding.EncodeToString([]byte(secret)),
		"hex-utf8":          hex.EncodeToString([]byte(secret)),
		"unicode-escape":    `p\u00e4ssw\u00f6rd9`,
	}
	for name, enc := range encodings {
		if got := san.SanitizeString("token "+enc+" end", 0, "fallback"); got != "fallback" {
			t.Errorf("%s: SanitizeString kept encoded non-ASCII secret: %q", name, got)
		}
		if got := san.SanitizeString(enc, 0, "fallback"); got != "fallback" {
			t.Errorf("%s: SanitizeString kept bare encoded non-ASCII secret: %q", name, got)
		}
		if !san.ContainsSentinelNormalized(enc) {
			t.Errorf("%s: ContainsSentinelNormalized missed encoded non-ASCII secret", name)
		}
		if !san.ExactSentinelNormalized(enc) {
			t.Errorf("%s: ExactSentinelNormalized missed encoded non-ASCII secret", name)
		}
		raw, _ := json.Marshal(map[string]any{"note": "token " + enc + " end"})
		out, err := san.SanitizeWorkerJSON(raw, vocabulary{})
		if err != nil || strings.Contains(string(out), enc) {
			t.Errorf("%s: JSON leaf echoed encoded non-ASCII secret: %s %v", name, out, err)
		}
		se := san.SanitizeWorkerError(&worker.StructuredError{
			ErrorCode: "validation_failed", Error: "failed " + enc,
		})
		if strings.Contains(se.Error, enc) {
			t.Errorf("%s: SanitizeWorkerError echoed encoded non-ASCII secret: %+v", name, se)
		}
	}
}

// B1 benign guards: accented text that is not the secret, in
// plain, percent, HTML, fullwidth or homoglyph spelling, passes.
func TestR12NonASCIIBenignGuards(t *testing.T) {
	san := secretSan("pässwörd9")
	for _, text := range []string{
		"token p%C3%A4ssword9 end",
		"token caf%C3%A9 document end",
		"token caf&#233; document end",
		"token café document end",
		"token ｈｅｌｌｏ ｗｏｒｌｄ end",
		"token рassword9 end",
		"token p=C3=A4ssword9 end",
	} {
		if got := san.SanitizeString(text, 0, "fallback"); got != text {
			t.Errorf("benign accented text redacted: %q -> %q", text, got)
		}
	}
}

// Blocking B2 (round 12): an encoded secret glued to a
// structural prefix (job_/snap_/sha256:), glued by one extra
// character on either side of the token, or sitting as the hex
// suffix of an artifact-id key is still the whole-secret echo.
func TestR12GluedEncodedSecret(t *testing.T) {
	secret := "outpdf"
	san := secretSan(secret)
	b64 := base64.StdEncoding.EncodeToString([]byte(secret)) // b3V0cGRm
	hx := hex.EncodeToString([]byte(secret))
	glued := map[string]string{
		"job-b64":         "job_" + b64,
		"snap-b64":        "snap_" + b64,
		"sha256-b64":      "sha256:" + b64,
		"job-hex":         "job_" + hx,
		"snap-hex":        "snap_" + hx,
		"sha256-hex":      "sha256:" + hx,
		"job-base32":      "job_N52XI4DEMY======",
		"glue-prefix":     "x" + b64,
		"glue-suffix":     b64 + "x",
		"glue-both":       "x" + b64 + "y",
		"glue-hex-pre":    "x" + hx,
		"glue-hex-suf":    hx + "x",
		"prefix-dash":     "prefix-" + b64,
		"prefix-under":    "prefix_" + b64,
		"artifact-suffix": "sha256:" + strings.Repeat("ab", 26) + hx,
	}
	for name, enc := range glued {
		if got := san.SanitizeString("token "+enc+" end", 0, "fallback"); got != "fallback" {
			t.Errorf("%s: SanitizeString kept glued encoded secret: %q", name, got)
		}
		if got := san.SanitizeString(enc, 0, "fallback"); got != "fallback" {
			t.Errorf("%s: SanitizeString kept bare glued encoded secret: %q", name, got)
		}
		if !san.ContainsSentinelNormalized(enc) {
			t.Errorf("%s: ContainsSentinelNormalized missed glued encoded secret", name)
		}
		raw, _ := json.Marshal(map[string]any{"note": enc, "state": "completed"})
		out, err := san.SanitizeWorkerJSON(raw, vocabulary{})
		if err != nil || strings.Contains(string(out), enc) {
			t.Errorf("%s: JSON leaf echoed glued encoded secret: %s %v", name, out, err)
		}
	}
	for name, leaf := range map[string]string{
		"job_id":   "job_" + b64,
		"snap":     "snap_" + b64,
		"artifact": "sha256:" + strings.Repeat("ab", 26) + hx,
	} {
		raw := json.RawMessage(fmt.Sprintf(`{"digest":%q,"state":"completed"}`, leaf))
		out, err := san.SanitizeWorkerJSON(raw, vocabulary{})
		if err != nil || strings.Contains(string(out), leaf) {
			t.Errorf("%s: structural leaf echoed glued encoded secret: %s %v", name, out, err)
		}
	}
	// Glued encoded secrets as ordinary JSON keys redact too.
	for _, key := range []string{"job_" + b64, "x" + b64, b64 + "x", "prefix-" + b64} {
		raw, _ := json.Marshal(map[string]any{key: "value", "state": "completed"})
		out, err := san.SanitizeWorkerJSON(raw, vocabulary{})
		if err != nil || strings.Contains(string(out), key) {
			t.Errorf("JSON key %q echoed glued encoded secret: %s %v", key, out, err)
		}
	}
	artKey := "sha256:" + strings.Repeat("ab", 26) + hx
	raw, _ := json.Marshal(map[string]any{artKey: "value", "state": "completed"})
	out, err := san.SanitizeWorkerJSON(raw, vocabulary{})
	if err != nil || strings.Contains(string(out), artKey) {
		t.Fatalf("artifact-id key echoed hex-suffix secret: %s %v", out, err)
	}
	if !strings.Contains(string(out), "completed") {
		t.Fatalf("artifact-id key redaction lost benign leaf: %s", out)
	}
}

// B2 benign guards: glued encodings of non-secret text, benign
// structural ids and artifact keys, and a long benign token
// (substring work budget) pass unchanged.
func TestR12GluedBenignGuards(t *testing.T) {
	san := secretSan("outpdf")
	benignB64 := base64.StdEncoding.EncodeToString([]byte("hello!"))
	for _, text := range []string{
		"token job_" + benignB64 + " end",
		"token snap_" + benignB64 + " end",
		"token x" + benignB64 + " end",
		"token " + benignB64 + "x end",
		"the document is completed and processing finished",
		"token " + strings.Repeat("abcd1234", 512) + " end",
	} {
		if got := san.SanitizeString(text, 0, "fallback"); got != text {
			t.Errorf("benign glued text redacted: %q -> %q", text, got)
		}
	}
	// sha256:/prefix- glued benign encodings are not a
	// decoded secret (prose SanitizeString also runs the
	// host-path detector, which treats glued encodings in
	// prose as encoded paths regardless of the secret).
	for _, leaf := range []string{"sha256:" + benignB64, "prefix-" + benignB64} {
		if san.ContainsSentinelNormalized(leaf) || san.ExactSentinelNormalized(leaf) {
			t.Errorf("benign glued leaf flagged as secret: %q", leaf)
		}
	}
	benignArt := "sha256:" + strings.Repeat("ab", 32)
	raw, _ := json.Marshal(map[string]any{
		benignArt: "value", "digest": benignArt, "state": "completed",
		"job_id": "job_" + benignB64,
	})
	out, err := san.SanitizeWorkerJSON(raw, vocabulary{})
	if err != nil || !strings.Contains(string(out), benignArt) ||
		!strings.Contains(string(out), "job_"+benignB64) ||
		!strings.Contains(string(out), "completed") {
		t.Fatalf("benign structural/artifact leaves redacted: %s %v", out, err)
	}
	textArt := "sha256:" + hex.EncodeToString([]byte("hello world document 12345678901"))
	raw, _ = json.Marshal(map[string]any{textArt: "value"})
	out, err = san.SanitizeWorkerJSON(raw, vocabulary{})
	if err != nil || !strings.Contains(string(out), textArt) {
		t.Fatalf("benign text artifact key redacted: %s %v", out, err)
	}
}

// Blocking B2 export paths (round 12): the patched
// exported_rel_path carrying a glued encoded secret refuses
// before Complete writes the export; a benign path completes.
func TestR12ExportedGluedEncodedSecretRefused(t *testing.T) {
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
	b64 := base64.StdEncoding.EncodeToString([]byte("outpdf"))
	for _, exportPath := range []string{
		"job_" + b64 + ".pdf",
		"snap_" + b64 + ".pdf",
		"x" + b64 + ".pdf",
		b64 + "x.pdf",
		"prefix-" + b64 + ".pdf",
	} {
		res := call(exportPath)
		var out map[string]any
		_ = json.Unmarshal(res.Data, &out)
		errObj, _ := out["error"].(map[string]any)
		if res.StructError == nil && (out["state"] != "failed" || errObj["error_code"] != "validation_failed") {
			t.Fatalf("glued exported secret %q completed: %+v %s", exportPath, res.StructError, res.Data)
		}
		if strings.Contains(string(res.Data), exportPath) {
			t.Fatalf("refusal echoed the secret path %q: %s", exportPath, res.Data)
		}
		if _, err := os.Stat(filepath.Join(env.exportDir, exportPath)); !os.IsNotExist(err) {
			t.Fatalf("export file %q written despite refusal: %v", exportPath, err)
		}
	}
	res := call("benign.pdf")
	if res.IsError() {
		t.Fatalf("benign export refused: %+v %s", res.StructError, res.Data)
	}
	var out map[string]any
	_ = json.Unmarshal(res.Data, &out)
	if out["state"] != "completed" || out["exported_rel_path"] != "benign.pdf" {
		t.Fatalf("benign export output: %s", res.Data)
	}
	if _, err := os.Stat(filepath.Join(env.exportDir, "benign.pdf")); err != nil {
		t.Fatalf("benign export file missing: %v", err)
	}
}
