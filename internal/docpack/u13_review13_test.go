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
	"time"

	"github.com/deepyeet/remote-mcp/internal/docstore"
	"github.com/deepyeet/remote-mcp/internal/protocol"
	"github.com/deepyeet/remote-mcp/internal/worker"
)

// Blocking B1 (round 13): an NFD spelling of a non-ASCII secret
// (a + combining diaeresis U+0308 instead of precomposed ä) is
// the same echo as the NFC secret, plain and behind percent,
// HTML, quoted-printable, unicode-escape, base64 and hex
// encodings of the NFD bytes. Dropping the combining mark in
// normalization turns it into "password9" and leaks it.
func TestR13NFDSecretEcho(t *testing.T) {
	secret := "pässwörd9" // NFC
	nfd := "pa\u0308sswo\u0308rd9"
	if secret == nfd {
		t.Fatal("test setup: NFC and NFD spellings must differ")
	}
	san := secretSan(secret)
	encodings := map[string]string{
		"plain-nfd":       nfd,
		"percent-nfd":     "pa%CC%88sswo%CC%88rd9",
		"percent-nfd-all": "%70%61%CC%88%73%73%77%6F%CC%88%72%64%39",
		"html-dec-nfd":    "pa&#776;sswo&#776;rd9",
		"html-hex-nfd":    "pa&#x308;sswo&#x308;rd9",
		"quoted-nfd":      "pa=CC=88sswo=CC=88rd9",
		"unicode-esc-nfd": `pa\u0308sswo\u0308rd9`,
		"base64-nfd":      base64.StdEncoding.EncodeToString([]byte(nfd)),
		"hex-nfd":         hex.EncodeToString([]byte(nfd)),
	}
	for name, enc := range encodings {
		if got := san.SanitizeString("token "+enc+" end", 0, "fallback"); got != "fallback" {
			t.Errorf("%s: SanitizeString kept NFD secret: %q", name, got)
		}
		if got := san.SanitizeString(enc, 0, "fallback"); got != "fallback" {
			t.Errorf("%s: SanitizeString kept bare NFD secret: %q", name, got)
		}
		if !san.ContainsSentinelNormalized(enc) {
			t.Errorf("%s: ContainsSentinelNormalized missed NFD secret", name)
		}
		if !san.ExactSentinelNormalized(enc) {
			t.Errorf("%s: ExactSentinelNormalized missed NFD secret", name)
		}
		raw, _ := json.Marshal(map[string]any{"note": "token " + enc + " end"})
		out, err := san.SanitizeWorkerJSON(raw, vocabulary{})
		if err != nil || strings.Contains(string(out), enc) {
			t.Errorf("%s: JSON leaf echoed NFD secret: %s %v", name, out, err)
		}
		se := san.SanitizeWorkerError(&worker.StructuredError{
			ErrorCode: "validation_failed", Error: "failed " + enc,
		})
		if strings.Contains(se.Error, enc) {
			t.Errorf("%s: SanitizeWorkerError echoed NFD secret: %+v", name, se)
		}
	}
}

// B1 registration side: a secret registered in NFD form must
// still catch the NFC echo (and the encodings of the NFC
// bytes).
func TestR13NFDRegisteredSecret(t *testing.T) {
	nfd := "pa\u0308sswo\u0308rd9"
	san := secretSan(nfd)
	for name, enc := range map[string]string{
		"plain-nfc":   "pässwörd9",
		"plain-nfd":   nfd,
		"percent-nfc": "p%C3%A4ssw%C3%B6rd9",
		"html-nfc":    "p&#228;ssw&#246;rd9",
		"base64-nfc":  base64.StdEncoding.EncodeToString([]byte("pässwörd9")),
	} {
		if got := san.SanitizeString("token "+enc+" end", 0, "fallback"); got != "fallback" {
			t.Errorf("%s: SanitizeString kept echo of NFD-registered secret: %q", name, got)
		}
		if !san.ContainsSentinelNormalized(enc) {
			t.Errorf("%s: ContainsSentinelNormalized missed echo of NFD-registered secret", name)
		}
		if !san.ExactSentinelNormalized(enc) {
			t.Errorf("%s: ExactSentinelNormalized missed echo of NFD-registered secret", name)
		}
	}
}

// B1 benign guards: NFD café is ordinary accented text, not
// the secret, and NFC normalization must not strip accents
// (cafe9x is not café9x).
func TestR13NFDBenignGuards(t *testing.T) {
	san := secretSan("pässwörd9")
	for _, text := range []string{
		"token cafe\u0301 document end",
		"token café document end",
		"token cafe%CC%81 document end",
		"token cafe&#769; document end",
		"token password9 document end",
	} {
		if got := san.SanitizeString(text, 0, "fallback"); got != text {
			t.Errorf("benign NFD text redacted: %q -> %q", text, got)
		}
		if san.ContainsSentinelNormalized(text) {
			t.Errorf("benign NFD text flagged: %q", text)
		}
	}
	cafeSan := secretSan("café9x")
	if got := cafeSan.SanitizeString("token cafe9x end", 0, "fallback"); got != "token cafe9x end" {
		t.Errorf("unaccented cafe9x redacted as café9x: %q", got)
	}
	if got := cafeSan.SanitizeString("token cafe\u03019x end", 0, "fallback"); got != "fallback" {
		t.Errorf("NFD café9x kept: %q", got)
	}
}

// Blocking B1 export paths (round 13): export rel paths are
// ASCII-only, so the NFD secret reaches the patched
// exported_rel_path as an ASCII encoding of its NFD bytes
// (base64/hex filename); that refuses before Complete writes
// the export, a plain NFD name is refused by path policy,
// and a benign export path completes.
func TestR13ExportedNFDSecretRefused(t *testing.T) {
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
	if err := os.WriteFile(tmpPW, []byte(`{"pw_secret":"pässwörd9"}`), 0o600); err != nil {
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
	nfd := "pa\u0308sswo\u0308rd9"
	for _, exportPath := range []string{
		base64.RawStdEncoding.EncodeToString([]byte(nfd)) + ".pdf",
		hex.EncodeToString([]byte(nfd)) + ".pdf",
		"job_" + base64.RawStdEncoding.EncodeToString([]byte(nfd)) + ".pdf",
		nfd + ".pdf",
	} {
		res := call(exportPath)
		var out map[string]any
		_ = json.Unmarshal(res.Data, &out)
		errObj, _ := out["error"].(map[string]any)
		if res.StructError == nil && (out["state"] != "failed" || errObj["error_code"] != "validation_failed") {
			t.Fatalf("NFD exported secret %q completed: %+v %s", exportPath, res.StructError, res.Data)
		}
		if strings.Contains(string(res.Data), exportPath) {
			t.Fatalf("refusal echoed the secret path %q: %s", exportPath, res.Data)
		}
		if _, err := os.Stat(filepath.Join(env.exportDir, exportPath)); !os.IsNotExist(err) {
			t.Fatalf("export file %q written despite refusal: %v", exportPath, err)
		}
	}
	benign := "benign.pdf"
	res := call(benign)
	if res.IsError() {
		t.Fatalf("benign export refused: %+v %s", res.StructError, res.Data)
	}
	var out map[string]any
	_ = json.Unmarshal(res.Data, &out)
	if out["state"] != "completed" || out["exported_rel_path"] != benign {
		t.Fatalf("benign export output: %s", res.Data)
	}
	if _, err := os.Stat(filepath.Join(env.exportDir, benign)); err != nil {
		t.Fatalf("benign export file missing: %v", err)
	}
}

// Blocking B2 (round 13): a 4096-char filler token before a
// glued encoded secret must not starve the cheap
// structural/separator/strip-one checks of the later token by
// exhausting the shared arbitrary-substring budget first.
func TestR13BudgetStarvationGluedSecret(t *testing.T) {
	secret := "outpdf"
	san := secretSan(secret)
	b64 := base64.StdEncoding.EncodeToString([]byte(secret)) // b3V0cGRm
	filler := strings.Repeat("abcd1234", 512)                // 4096 chars
	glued := map[string]string{
		"job-b64":    "job_" + b64,
		"snap-b64":   "snap_" + b64,
		"sha256-b64": "sha256:" + b64,
		"prefix-b64": "prefix-" + b64,
		"glue-pre":   "x" + b64,
		"glue-suf":   b64 + "x",
	}
	for name, enc := range glued {
		text := filler + " " + enc + " end"
		if got := san.SanitizeString(text, 0, "fallback"); got != "fallback" {
			t.Errorf("%s: SanitizeString kept glued secret after filler (len %d)", name, len(got))
		}
		if !san.ContainsSentinelNormalized(text) {
			t.Errorf("%s: ContainsSentinelNormalized missed glued secret after filler", name)
		}
		raw, _ := json.Marshal(map[string]any{"note": text, "state": "completed"})
		out, err := san.SanitizeWorkerJSON(raw, vocabulary{})
		if err != nil || strings.Contains(string(out), enc) {
			t.Errorf("%s: JSON leaf echoed glued secret after filler: err=%v", name, err)
		}
	}
}

// B2 benign guards: a long benign token, alone or before a
// benign glued encoding, passes and stays CPU-bounded (the
// arbitrary-substring budget still caps the work).
func TestR13BudgetBenignLongToken(t *testing.T) {
	san := secretSan("outpdf")
	benignB64 := base64.StdEncoding.EncodeToString([]byte("hello!"))
	filler := strings.Repeat("abcd1234", 512) // 4096 chars
	for _, text := range []string{
		"token " + filler + " end",
		filler + " job_" + benignB64 + " end",
		filler + " x" + benignB64 + " end",
	} {
		start := time.Now()
		got := san.SanitizeString(text, 0, "fallback")
		if elapsed := time.Since(start); elapsed > 5*time.Second {
			t.Errorf("benign long token took %v (CPU bound)", elapsed)
		}
		if got != text {
			t.Errorf("benign long token redacted (len %d -> %d)", len(text), len(got))
		}
		if san.ContainsSentinelNormalized(text) {
			t.Errorf("benign long token flagged as secret")
		}
	}
	raw, _ := json.Marshal(map[string]any{"note": filler + " job_" + benignB64, "state": "completed"})
	out, err := san.SanitizeWorkerJSON(raw, vocabulary{})
	if err != nil || !strings.Contains(string(out), "job_"+benignB64) ||
		!strings.Contains(string(out), "completed") {
		t.Fatalf("benign long JSON leaf redacted: err=%v", err)
	}
}

// Cheap (round 13): a quoted-printable soft line break
// (=\r\n) joins the encoding before decoding, including
// inside a hex pair.
func TestR13QuotedPrintableSoftBreak(t *testing.T) {
	san := secretSan("outpdf")
	for name, enc := range map[string]string{
		"plain-soft":   "out=\r\npdf",
		"qp-soft":      "=6F=75=\r\n=74=70=64=66",
		"qp-soft-pair": "=6=\r\nF=75=74=70=64=66",
		"qp-soft-lf":   "=6F=75=\n=74=70=64=66",
	} {
		if !san.ContainsSentinelNormalized(enc) {
			t.Errorf("%s: ContainsSentinelNormalized missed QP soft-break secret", name)
		}
		if !san.ExactSentinelNormalized(enc) {
			t.Errorf("%s: ExactSentinelNormalized missed QP soft-break secret", name)
		}
		if got := san.SanitizeString("token "+enc+" end", 0, "fallback"); got != "fallback" {
			t.Errorf("%s: SanitizeString kept QP soft-break secret: %q", name, got)
		}
	}
	if san.ContainsSentinelNormalized("hello=\r\nworld document") {
		t.Errorf("benign QP soft-break text flagged as secret")
	}
}
