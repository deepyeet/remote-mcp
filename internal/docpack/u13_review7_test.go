//go:build linux

package docpack

import (
	"fmt"
	"net"
	"os"
	"strings"
	"testing"

	"github.com/deepyeet/remote-mcp/internal/docstore"
	"github.com/deepyeet/remote-mcp/internal/protocol"
	"github.com/deepyeet/remote-mcp/internal/worker"
)

func secretSan(secret string) *Sanitizer {
	san := NewSanitizer([]string{"/tmp/host/docstore"})
	san.AddSecrets(worker.RequestSecrets{"r7": secret})
	return san
}

// Blocking: progress fragments joint with host generic strings,
// and host generic leaves alone whole-carrying / tiling in few
// fragments. Generic vocabulary tiling from many fragments is
// coincidence and must not refuse ordinary secrets.
func TestR7ProgressHostGenericJoint(t *testing.T) {
	eo := docstore.ExecutedOn{DeploymentProfile: "vm-doc", Arch: "amd64"}
	for _, secret := range []string{"false", "true", "0", "completed", "workingfalse", "processing"} {
		if !secretSan(secret).HostGenericWholeOrSplit("document_sanitize", "", "", eo) {
			t.Fatalf("host generic whole/split missed secret %q", secret)
		}
	}
	if secretSan("abcd1234").HostGenericWholeOrSplit("document_sanitize", "", "", eo) {
		t.Fatal("generic vocabulary coincidence tiling refused abcd1234")
	}
	// Progress fragment + host generic completion.
	san := secretSan("abcdcompleted")
	host := HostGenericLeaves("document_sanitize", "", "job1", eo)
	if !san.SecretSplitJointChannelsHost([][]string{{"1", "2", "abcd"}}, nil, [][]string{host}) {
		t.Fatal("progress fragment + host completed not joint")
	}
	if san.SecretSplitJointChannelsHost([][]string{{"1", "2", "wxyz"}}, nil, [][]string{host}) {
		t.Fatal("benign progress fragment flagged joint with host generic")
	}
}

// Blocking: whole secret in false defaults / fallbacks gets a
// safe alternative, never the echo.
func TestR7WholeSecretFallbackAlternatives(t *testing.T) {
	if got := secretSan("processing").SanitizeStage("processing"); got == "processing" || got == "" {
		t.Fatalf("stage fallback = %q", got)
	}
	if got := secretSan("application/octet-stream").SanitizeMediaType("bogus"); secretSan("application/octet-stream").ContainsSecretNormalized(got) {
		t.Fatalf("media fallback = %q", got)
	}
	for _, secret := range []string{"document operation failed", "retry_later", "validation_failed", "[redacted]", "unknown"} {
		se := secretSan(secret).SafeGenericError("validation_failed")
		for _, leaf := range []string{se.ErrorCode, se.Error, se.NextAction} {
			if secretSan(secret).ContainsSecretNormalized(leaf) {
				t.Fatalf("generic error leaf %q carries secret %q", leaf, secret)
			}
		}
	}
	if alt, ok := secretSan("false").safeBoolLeaf(false); !ok || !alt {
		t.Fatalf("bool alternative = %v %v", alt, ok)
	}
	if alt, ok := secretSan("true").safeBoolLeaf(true); !ok || alt {
		t.Fatalf("bool true alternative = %v %v", alt, ok)
	}
	// Enum/slot/limit alternatives stay in range.
	san := secretSan("amd64")
	if got := san.safeEnumLeaf("amd64", "arm64"); got != "arm64" {
		t.Fatalf("arch alternative = %q", got)
	}
	if got := secretSan("0").safeSlotLeafWithin(0, 4); got == 0 {
		t.Fatalf("slot alternative = %d", got)
	}
	if got, ok := safeLimitLeaf(secretSan("4"), 4, 1, 4); !ok || got == 4 {
		t.Fatalf("limit alternative = %d %v", got, ok)
	}
}

// Blocking: manifest digest/label/role/severity/stage whole
// secret sanitized; inevitable fields fail whole check.
func TestR7ManifestDigestLabelWholeSecret(t *testing.T) {
	secret := "abcd1234"
	m := &docstore.Manifest{
		SchemaVersion:     1,
		JobID:             "job1",
		Tool:              "document_sanitize",
		WorkerImageDigest: "sha256:" + secret + strings.Repeat("0", 56),
		ExecutedOn:        docstore.ExecutedOn{DeploymentProfile: "vm-doc", Arch: "amd64"},
		Outputs: []docstore.ManifestArtifactRef{{
			ArtifactID: "sha256:" + strings.Repeat("a", 64),
			MediaType:  "application/pdf", Role: secret, Label: "x" + secret,
		}},
		ReviewItems: []docstore.ReviewItem{{
			ItemID: secret, Severity: secret, Stage: secret, Reason: secret,
		}},
	}
	san := secretSan(secret)
	san.SanitizeManifest(m)
	if san.WholeSecretInManifest(m) {
		t.Fatalf("manifest still carries whole secret: %+v", m)
	}
	m.Tool = secret
	if !san.WholeSecretInManifest(m) {
		t.Fatal("inevitable manifest tool whole secret missed")
	}
}

// Major: deep prose padding and split CPU bound; split reuse
// false positives.
func TestR7SplitDeepProseCPUReuse(t *testing.T) {
	san := secretSan("abcd1234")
	deep := strings.Repeat("x", 3000) + "abcd" + strings.Repeat("y", 3000)
	if !san.SplitAcrossChannels([]string{deep}, []string{"1234"}) {
		t.Fatal("deep prose padded fragment missed")
	}
	benign := strings.Repeat("the quick brown fox jumps over the lazy dog. ", 200)
	if secretSan("zzqq1234").SplitAcrossChannels([]string{benign}, []string{benign}) {
		t.Fatal("benign large prose flagged as split")
	}
	// Reuse: one ab leaf cannot tile abab, even via its own
	// subfragments; two copies or one leaf with both halves can.
	reuse := secretSan("abab")
	if reuse.SplitAcrossChannels([]string{"ab"}) {
		t.Fatal("single ab leaf reused to tile abab")
	}
	if !reuse.SplitAcrossChannels([]string{"ab", "ab"}) {
		t.Fatal("two ab leaves should tile abab")
	}
	if !reuse.SplitAcrossChannels([]string{"xxabxxabxx"}) {
		t.Fatal("one leaf carrying both halves should tile abab")
	}
	// CPU bound: many distinct substring-dense leaves fail
	// closed via the work budget instead of scanning forever.
	var leaves []string
	for i := 0; i < 200; i++ {
		leaves = append(leaves, strings.Repeat("a", 1000+i))
	}
	if !secretSan(strings.Repeat("a", 10000)).SplitAcrossChannels(leaves) {
		t.Fatal("substring-dense adversarial leaves should fail closed")
	}
}

// Major: host path base32/dash/hex/short sensitive names.
func TestR7HostPathEncodings(t *testing.T) {
	for _, text := range []string{
		"token f5ug63lff52xgzls end",              // lowercase base32 /home/user
		"token F5QQ end",                          // short base32 /a
		"token 5tk6urb55tqn6pbi end",              // base32hex /home/user
		"token F5UG-63LF-F52X-GZLS end",           // dash base32
		"token 2f-68-6f-6d-65-2f-75-73-65-72 end", // dash hex
		"token L2-hv-bW-Uv-dX-Nl-cg end",          // dash base64
		"token 2f61 end",                          // short hex /a
		"see .envrc here",
		"open id_rsa now",
		"the .git folder",
		"check .netrc and credentials",
		"path /hоme/user/file", // Cyrillic o
	} {
		if !ContainsHostPath(text) {
			t.Fatalf("host path encoding missed: %q", text)
		}
	}
	for _, text := range []string{
		"application/pdf",
		"version 1.2.3 released today",
		"the ratio is 16:9 and the date is 2026-12-25",
		"see https://example.com/docs/guide for details",
		"ordinary prose about documents and pages",
	} {
		if ContainsHostPath(text) {
			t.Fatalf("benign text flagged as host path: %q", text)
		}
	}
}

// Major: engine homoglyph / bool keys / choice / fullwidth
// language / truthy.
func TestR7EngineHomoglyphChoiceTruthy(t *testing.T) {
	blocked := []map[string]any{
		{"engine": "ghоstscript"}, // Cyrillic o
		{"engine": "ｇｓ"},          // fullwidth gs
		{"engine": "𝐠𝐬"},          // math bold gs
		{"engine": "gh0stscript"}, // leet
		{"choice": "docling"},
		{"selected": "mineru"},
		{"mode": "ghostscript"},
		{"engine": map[string]any{"choice": "gs"}},
		{"backend": map[string]any{"selected": "magic-pdf"}},
		{"allow_ghоstscript_fallback": true},
		{"docling_enabled": "ｙｅｓ"},
		{"mineru_fallback": "auto"},
		{"use_ghostscript": "1.0"},
		{"ghostscript": map[string]any{"enabled": true}},
		{"semantic_search_enabled": "on"},
		{"url_fetch_enabled": "y"},
		// RapidOCR tiny with CJK language, fullwidth/homoglyph.
		{"engine": "rapidocr_tiny", "language": "ｊａ"},
		{"engine": "rapidоcr_tiny", "language": "ja"}, // Cyrillic o
	}
	for _, args := range blocked {
		if CheckStaticPolicy("document_pipeline", args, RouterPolicy{}) == nil {
			t.Fatalf("policy bypass: %v", args)
		}
	}
	allowed := []map[string]any{
		{"engine": "tesseract"},
		{"engine": "rapidocr_tiny", "language": "ｅｎ"},
		{"engine": "rapidocr_tiny", "language": "en"},
		{"engine": "rapidocr_small", "language": "zh-Hans"},
		{"mode": "auto"},
		{"choice": "pdf"},
		{"docling_enabled": false},
		{"ghostscript": "never"},
	}
	for _, args := range allowed {
		if se := CheckStaticPolicy("document_pipeline", args, RouterPolicy{}); se != nil {
			t.Fatalf("benign args blocked: %v (%v)", args, se)
		}
	}
}

// Blocking integration: secret equal to a false default refuses
// before submit; progress fragment joint with host generic is
// suppressed and the job completes without the fragment.
func TestR7AsyncHostGenericIntegration(t *testing.T) {
	run := func(t *testing.T, secret, stage string) protocol.Result {
		var env *testEnv
		out := []byte("%PDF-1.7\nr7-out\n%%EOF\n")
		fw := startFakeDocWorker(t, func(conn net.Conn, req worker.RequestFrame, _ *fakeDocWorker) {
			accept(conn, req)
			_ = worker.WriteFrameStrict(conn, worker.ProgressFrame{
				Proto: 1, Type: "progress", RequestID: req.RequestID,
				Done: 1, Total: 2, Stage: stage,
			})
			f := stageFile(env, req, out)
			respond(conn, req, sanitizeData(req.JobID, docstore.ArtifactIDFor(out)), f)
		})
		env = newTestEnv(t, fw.sockPath, nil)
		if err := os.WriteFile(env.pwFile, []byte(fmt.Sprintf(`{"r7":%q}`, secret)), 0o600); err != nil {
			t.Fatal(err)
		}
		id := putOrigin(t, env, []byte("%PDF-1.7\nr7-in\n%%EOF\n"), "application/pdf")
		return env.callAudited(t, alice, protocol.AccessFull, "document_sanitize",
			fmt.Sprintf(`{"source":%q,"password_ref":"r7","strip":["metadata"],"wait_ms":3000}`, id))
	}
	// Secret "false": partial/needs_review false defaults would
	// echo it in every job_status; refuse pre-submit.
	res := run(t, "false", "working")
	if res.StructError == nil {
		t.Fatalf("secret false not refused: %s", res.Data)
	}
	if strings.Contains(res.StructError.Error, "false") {
		t.Fatalf("refusal echoes secret: %+v", res.StructError)
	}
	// Progress "abcd" + host "completed" tiles the secret: the
	// progress fragment is suppressed, job completes clean.
	res = run(t, "zxqwcompleted", "zxqw")
	obj := jobResult(t, res)
	if obj["state"] != "completed" {
		t.Fatalf("host-generic joint job state = %v (%s)", obj["state"], res.Data)
	}
	if strings.Contains(string(res.Data), "zxqw") {
		t.Fatalf("progress fragment leaked: %s", res.Data)
	}
}

func stageFile(env *testEnv, req worker.RequestFrame, out []byte) worker.ProducedFile {
	return stage(env.docstoreDir, req, "o.pdf", out, "application/pdf")
}

// Minor integration: cross-request hello secret. Hello cached
// from a clean capabilities call carries the next request's
// secret in version/digest; the secret-bearing job must not
// persist it in result or manifest.
func TestR7CrossRequestHelloSecret(t *testing.T) {
	secret := "zxqw9876"
	var env *testEnv
	out := []byte("%PDF-1.7\nr7-hello-out\n%%EOF\n")
	fw := startFakeDocWorker(t, func(conn net.Conn, req worker.RequestFrame, _ *fakeDocWorker) {
		accept(conn, req)
		f := stage(env.docstoreDir, req, "o.pdf", out, "application/pdf")
		respond(conn, req, sanitizeData(req.JobID, docstore.ArtifactIDFor(out)), f)
	})
	fw.onHello = func(ack *worker.HelloAckFrame) {
		ack.WorkerVersion = secret
		ack.ImageDigest = "sha256:" + strings.Repeat("a", 64)
		ack.Warnings = []string{"warn " + secret}
	}
	env = newTestEnv(t, fw.sockPath, nil)
	// Clean capabilities first: caches the hello.
	res := env.callAudited(t, alice, protocol.AccessFull, "document_capabilities", `{}`)
	if res.StructError != nil {
		t.Fatalf("capabilities failed: %+v", res.StructError)
	}
	if err := os.WriteFile(env.pwFile, []byte(fmt.Sprintf(`{"r7":%q}`, secret)), 0o600); err != nil {
		t.Fatal(err)
	}
	id := putOrigin(t, env, []byte("%PDF-1.7\nr7-hello-in\n%%EOF\n"), "application/pdf")
	res = env.callAudited(t, alice, protocol.AccessFull, "document_sanitize",
		fmt.Sprintf(`{"source":%q,"password_ref":"r7","strip":["metadata"],"wait_ms":3000}`, id))
	obj := jobResult(t, res)
	if obj["state"] != "completed" {
		t.Fatalf("hello-secret job state = %v (%s)", obj["state"], res.Data)
	}
	if strings.Contains(string(res.Data), secret) {
		t.Fatalf("hello secret leaked in job result: %s", res.Data)
	}
	manifest, err := env.pack.Store().ReadManifest(alice, obj["job_id"].(string))
	if err != nil {
		t.Fatal(err)
	}
	data := []byte(fmt.Sprintf("%+v", manifest))
	if strings.Contains(string(data), secret) {
		t.Fatalf("hello secret persisted in manifest: %s", data)
	}
}
