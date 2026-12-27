//go:build linux

package docpack

import (
	"fmt"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/deepyeet/remote-mcp/internal/docstore"
	"github.com/deepyeet/remote-mcp/internal/protocol"
	"github.com/deepyeet/remote-mcp/internal/worker"
)

// Blocking: whole-leaf tiling is unbounded in count, for
// progress+host joint checks and host leaves alone; subfragment
// tiling stays bounded so generic vocabulary cannot tile by
// coincidence. Host inventory covers JSON keys and value ranges.
func TestR8WholeLeafTilingAndHostInventory(t *testing.T) {
	eo := docstore.ExecutedOn{DeploymentProfile: "vm-doc", Arch: "amd64"}
	host := HostGenericLeaves("document_sanitize", "", "job1", eo)
	// Progress a,b,c,d (whole leaves) + host "completed": five
	// whole fragments, past the old 4-fragment cap.
	san := secretSan("abcdcompleted")
	if !san.SecretSplitJointChannelsHost(
		[][]string{{"a", "b", "c", "d"}}, nil, [][]string{host}) {
		t.Fatal("progress whole fragments + host completed not joint")
	}
	// Host alone: queued+working+completed+false+0, five whole
	// leaves past the old 3-fragment cap.
	if !secretSan("queuedworkingcompletedfalse0").
		HostGenericWholeOrSplit("document_sanitize", "", "", eo) {
		t.Fatal("host whole-leaf tiling missed")
	}
	// Handled subfragment tiling past the cap is coincidence,
	// not a leak: five padded handled subfragments plus a host
	// whole leaf. (Unhandled worker subfragments are uncapped
	// since round 10: the same leaves unhandled are a
	// deliberate encoding and do flag.)
	sub := secretSan("abcdefgh")
	if sub.SecretSplitJointChannelsHost(
		[][]string{{"z"}}, [][]string{{"xa", "xb", "xc", "xd", "xe"}},
		[][]string{{"fgh"}}) {
		t.Fatal("handled subfragment coincidence tiling flagged")
	}
	if !sub.SecretSplitJointChannelsHost(
		[][]string{{"xa", "xb", "xc", "xd", "xe"}}, nil,
		[][]string{{"fgh"}}) {
		t.Fatal("unhandled worker subfragment tiling missed")
	}
	if !sub.SecretSplitJointChannelsHost(
		[][]string{{"a", "b", "c", "d", "e"}}, nil,
		[][]string{{"fgh"}}) {
		t.Fatal("whole-leaf tiling past cap missed")
	}
	// Complete host inventory: keys, version 4, sha256,
	// timestamp year, capabilities keys.
	for _, secret := range []string{
		"state", "version", "job_id", "needs_review",
		"review_count", "executed_on", "created_at",
		"updated_at", "started_at", "completed_at", "4",
		"sha256", "2026", "worker_ok", "heavy_slots",
		"light_slots", "limits", "max_input_bytes",
		"error_code", "retry_after_ms", "schema_version",
		"manifest_artifact_id", "result_truncated",
		"deployment_profile", "document_access",
		"stateversion", "job_idstate4",
		"needs_reviewfalse", "created_at2026",
	} {
		if !secretSan(secret).HostGenericWholeOrSplit(
			"document_sanitize", "", "", eo) {
			t.Fatalf("host inventory missed secret %q", secret)
		}
	}
	// Ordinary secrets are not refused by vocabulary
	// coincidence.
	for _, secret := range []string{
		"abcd1234", "correcthorsebatterystaple", "hunter2x",
	} {
		if secretSan(secret).HostGenericWholeOrSplit(
			"document_sanitize", "", "", eo) {
			t.Fatalf("generic vocabulary coincidence refused %q", secret)
		}
	}
}

// Major: deep prose 2-3 char fragments.
func TestR8DeepProseShortFragments(t *testing.T) {
	prose := strings.Repeat("the quick brown fox jumps over the lazy dog ", 40)
	cases := []struct {
		secret string
		leaves []string
	}{
		{"abcd1234", []string{prose + "ab" + prose, "cd1234"}},
		{"abcd1234", []string{prose + "abc" + prose, "d1234"}},
		{"abcompleted1234xyz", []string{prose + "ab" + prose, "completed1234xyz"}},
		{"abccompleted1234xyz", []string{prose + "abc" + prose, "completed1234xyz"}},
		// Tiny sentinel, genuinely deep padding.
		{"ab12", []string{prose + "ab" + prose, "12"}},
	}
	for _, tc := range cases {
		groups := make([][]string, len(tc.leaves))
		for i, l := range tc.leaves {
			groups[i] = []string{l}
		}
		if !secretSan(tc.secret).SplitAcrossChannels(groups...) {
			t.Errorf("deep prose short fragment missed: %q", tc.secret)
		}
	}
	// Schema vocabulary still does not tile a tiny sentinel.
	if NewSanitizer([]string{"a.pdf"}).SplitJointChannels(
		[][]string{{"out.pdf", "application/pdf", "output"}},
		[][]string{{"state", "completed", "false"}},
	) {
		t.Fatal("benign vocabulary tiled tiny sentinel")
	}
}

// Major: tiling DP CPU is charged; a 4096-char sentinel with
// dense fragment availability fails closed quickly.
func TestR8TilingDPCPUBound4096(t *testing.T) {
	secret := strings.Repeat("abcd", 1024) // 4096 chars
	var leaves []string
	for i := 0; i < 64; i++ {
		leaves = append(leaves,
			strings.Repeat("abcd", 256+i),
			strings.Repeat("bcda", 128+i),
			strings.Repeat("ab", 512+i),
		)
	}
	start := time.Now()
	if !secretSan(secret).SplitAcrossChannels(leaves) {
		t.Fatal("dense 4096 sentinel should fail closed or tile")
	}
	if elapsed := time.Since(start); elapsed > 10*time.Second {
		t.Fatalf("4096 sentinel tiling took %v", elapsed)
	}
	// Repetitive sentinel, many substring-dense leaves.
	start = time.Now()
	var dense []string
	for i := 0; i < 200; i++ {
		dense = append(dense, strings.Repeat("a", 1000+i))
	}
	if !secretSan(strings.Repeat("a", 4096)).SplitAcrossChannels(dense) {
		t.Fatal("repetitive 4096 sentinel should fail closed")
	}
	if elapsed := time.Since(start); elapsed > 10*time.Second {
		t.Fatalf("repetitive 4096 tiling took %v", elapsed)
	}
}

// Major: spaced host paths.
func TestR8SpacedHostPath(t *testing.T) {
	for _, text := range []string{
		"see / home / alice / docs for it",
		"path home / alice / docs here",
		"open / etc / passwd now",
		"at / home today",
		`C : \ Users \ alice \ docs`,
		"under ~ / alice / docs",
		"escape . . / secret here",
		"dir alice \\ docs \\ file",
		"see / srv / data / file",
	} {
		if !ContainsHostPath(text) {
			t.Errorf("spaced host path missed: %q", text)
		}
	}
	for _, text := range []string{
		"and / or either way",
		"the date is 12 / 25 / 2026 today",
		"ratio 16 / 9 and 4 / 3",
		"yes / no / maybe",
		"input / output / error handling",
		"see https://example.com/docs/guide for details",
		"ordinary prose about documents and pages",
	} {
		if ContainsHostPath(text) {
			t.Errorf("benign text flagged as spaced path: %q", text)
		}
	}
}

// Major: Cyrillic lowercase homoglyphs and rapidocr tiny
// language names.
func TestR8CyrillicLowercaseAndRapidOCRLanguages(t *testing.T) {
	if got := foldPathObfuscation("вкмнт"); got != "bkmht" {
		t.Fatalf("Cyrillic lowercase fold = %q", got)
	}
	if !ContainsHostPath("path /нome/alice/docs") {
		t.Fatal("Cyrillic н host path missed")
	}
	blocked := []map[string]any{
		{"engine": "ghosтscript"},
		{"engine": "мineru"},
		{"engine": "miнeru"},
		{"allow_ghosтscript_fallback": true},
		{"use_мineru": true},
		{"engine": "rapidocr_tiny", "language": "ch"},
		{"engine": "rapidocr_tiny", "language": "japan"},
		{"engine": "rapidocr_tiny", "language": "chinese_cht"},
		{"engine": "rapidocr_tiny", "language": "korean"},
		{"engine": "rapidocr_tiny", "languages": []any{"en", "ch"}},
	}
	for _, args := range blocked {
		if CheckStaticPolicy("document_pipeline", args, RouterPolicy{}) == nil {
			t.Errorf("policy bypass: %v", args)
		}
	}
	allowed := []map[string]any{
		{"engine": "rapidocr_tiny", "language": "en"},
		{"engine": "rapidocr_small", "language": "ch"},
		{"engine": "rapidocr_small", "language": "japan"},
		{"engine": "tesseract", "language": "ch"},
	}
	for _, args := range allowed {
		if se := CheckStaticPolicy("document_pipeline", args, RouterPolicy{}); se != nil {
			t.Errorf("benign args blocked: %v (%v)", args, se)
		}
	}
}

// Major/minor: failJob retry echo, SafeGenericError single
// char, capabilities keys.
func TestR8RetryGenericErrorCapabilitiesKeys(t *testing.T) {
	// Retry 1000 is not echoed when it is or completes the
	// secret.
	for _, secret := range []string{"1000", "100", "queuefull1000"} {
		san := secretSan(secret)
		retry, ok := san.SafeRetryAfterMs("queue_full",
			"document worker queue is full", 1000)
		if ok && (retry == 1000 ||
			san.ContainsSentinelNormalized(fmt.Sprint(retry))) {
			t.Fatalf("retry echo for secret %q: %d", secret, retry)
		}
	}
	if retry, ok := secretSan("abcd1234").SafeRetryAfterMs(
		"queue_full", "document worker queue is full", 1000); !ok || retry != 1000 {
		t.Fatalf("benign retry changed: %d %v", retry, ok)
	}
	// Single-character secrets: no generic error leaf contains
	// the character.
	for _, secret := range []string{
		"e", "a", "i", "o", "u", "t", "s", "r", "n", "l",
		"0", "1", "x", "q", "z",
	} {
		se := secretSan(secret).SafeGenericError("validation_failed")
		for _, leaf := range []string{se.ErrorCode, se.Error, se.NextAction} {
			if strings.Contains(leaf, secret) {
				t.Fatalf("generic error leaf %q carries secret %q", leaf, secret)
			}
		}
		if err := se.Validate(); err != nil {
			t.Fatalf("generic error invalid for %q: %v", secret, err)
		}
	}
	// Capabilities keys are exposed leaves.
	payload := map[string]any{
		"worker_ok": true, "heavy_slots": 1,
		"limits": map[string]any{"max_input_bytes": 1},
	}
	keys := ValueKeys(payload)
	for _, secret := range []string{
		"worker_ok", "heavy_slots", "limits",
		"workerokheavyslots", "limitsmaxinputbytes",
	} {
		san := NewSanitizer([]string{secret})
		if !san.HostLeavesWholeOrSplit(keys) {
			t.Fatalf("capabilities keys missed secret %q (keys %v)", secret, keys)
		}
	}
	if NewSanitizer([]string{"abcd1234"}).HostLeavesWholeOrSplit(keys) {
		t.Fatal("capabilities keys coincidence refused abcd1234")
	}
}

// Blocking integration: progress whole fragments a,b,c,d plus
// host "completed" suppress the completing frame; a secret
// equal to the failJob retry value is refused pre-submit and
// never echoed.
func TestR8AsyncWholeProgressAndRetrySecret(t *testing.T) {
	run := func(t *testing.T, secret string, stages []string) (protocol.Result, *testEnv) {
		var env *testEnv
		out := []byte("%PDF-1.7\nr8-out\n%%EOF\n")
		fw := startFakeDocWorker(t, func(conn net.Conn, req worker.RequestFrame, _ *fakeDocWorker) {
			accept(conn, req)
			for i, stage := range stages {
				_ = worker.WriteFrameStrict(conn, worker.ProgressFrame{
					Proto: 1, Type: "progress", RequestID: req.RequestID,
					Done: i + 1, Total: len(stages) + 1, Stage: stage,
				})
			}
			f := stageFile(env, req, out)
			respond(conn, req, sanitizeData(req.JobID, docstore.ArtifactIDFor(out)), f)
		})
		env = newTestEnv(t, fw.sockPath, nil)
		if err := os.WriteFile(env.pwFile,
			[]byte(fmt.Sprintf(`{"r8":%q}`, secret)), 0o600); err != nil {
			t.Fatal(err)
		}
		id := putOrigin(t, env, []byte("%PDF-1.7\nr8-in\n%%EOF\n"), "application/pdf")
		return env.callAudited(t, alice, protocol.AccessFull, "document_sanitize",
			fmt.Sprintf(`{"source":%q,"password_ref":"r8","strip":["metadata"],"wait_ms":3000}`, id)), env
	}
	// wxyzcompleted does not tile from host leaves alone
	// (four subfragments, past the host cap), so the job is
	// admitted; each progress whole fragment completes it
	// jointly with host subfragments plus "completed" within
	// the joint subfragment cap, so every progress stage is
	// suppressed to a generic stage and the job completes
	// without exposing a fragment. (The earlier
	// abcdcompleted secret now refuses pre-submit: ab+c+d
	// are three subfragments within the host cap under the
	// round-9 subfragment-only count.)
	res, env := run(t, "wxyzcompleted", []string{"w", "x", "y", "z"})
	obj := jobResult(t, res)
	if obj["state"] != "completed" ||
		strings.Contains(string(res.Data), "wxyzcompleted") {
		t.Fatalf("whole-progress job = %v (%s)", obj["state"], res.Data)
	}
	status := jobResult(t, env.callAudited(t, alice, protocol.AccessFull,
		"job_status", fmt.Sprintf(`{"job_id":%q}`, obj["job_id"])))
	switch status["stage"] {
	case "w", "x", "y", "z":
		t.Fatalf("progress fragment stage exposed: %v", status["stage"])
	}
	res, _ = run(t, "1000", []string{"working"})
	if res.StructError == nil {
		t.Fatalf("secret 1000 not refused: %s", res.Data)
	}
	if strings.Contains(res.StructError.Error, "1000") ||
		(res.StructError.RetryAfterMs != nil &&
			*res.StructError.RetryAfterMs == 1000) {
		t.Fatalf("refusal echoes retry secret: %+v", res.StructError)
	}
}
