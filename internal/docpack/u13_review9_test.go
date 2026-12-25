//go:build linux

package docpack

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/deepyeet/remote-mcp/internal/docstore"
	"github.com/deepyeet/remote-mcp/internal/protocol"
)

// Blocking B1: the host tiling cap counts subfragments only.
// Whole leaves tile in any count alongside a bounded number of
// subfragments carved out of longer leaves.
func TestR9SubfragmentCapCountsOnlySubfragments(t *testing.T) {
	eo := docstore.ExecutedOn{DeploymentProfile: "vm-doc", Arch: "amd64"}
	// Host alone: queued+working+completed+false are whole
	// leaves, comp is one subfragment of completed. Five
	// fragments total, one subfragment, within the host cap.
	if !secretSan("queuedworkingcompletedfalsecomp").
		HostGenericWholeOrSplit("document_sanitize", "", "", eo) {
		t.Fatal("host whole leaves + one subfragment missed")
	}
	// Host alone: job_id+state+version whole, comp subfragment.
	// Four fragments total past the old 3-fragment cap.
	if !secretSan("jobidstateversioncomp").
		HostGenericWholeOrSplit("document_sanitize", "", "", eo) {
		t.Fatal("host keys + one subfragment missed")
	}
	// Joint: progress whole leaves a,b,c,d plus host completed
	// whole and comp subfragment: six fragments, one
	// subfragment, within the joint cap.
	host := HostGenericLeaves("document_sanitize", "", "job1", eo)
	if !secretSan("abcdcompletedcomp").SecretSplitJointChannelsHost(
		[][]string{{"a", "b", "c", "d"}}, nil, [][]string{host}) {
		t.Fatal("joint whole leaves + one subfragment missed")
	}
	// Many handled subfragments remain coincidence: five
	// padded handled subfragments plus a whole leaf exceeds
	// the joint subfragment cap. Unhandled worker
	// subfragments are uncapped (round 10).
	if secretSan("abcdefgh").SecretSplitJointChannelsHost(
		[][]string{{"z"}}, [][]string{{"xa", "xb", "xc", "xd", "xe"}},
		[][]string{{"fgh"}}) {
		t.Fatal("five handled-subfragment coincidence tiling flagged")
	}
	if !secretSan("abcdefgh").SecretSplitJointChannelsHost(
		[][]string{{"xa", "xb", "xc", "xd", "xe"}}, nil,
		[][]string{{"fgh"}}) {
		t.Fatal("five unhandled worker subfragments missed")
	}
	// Host alone, four subfragments and no whole leaf exceeds
	// the host subfragment cap.
	if secretSan("compworkstatvers").
		HostGenericWholeOrSplit("document_sanitize", "", "", eo) {
		t.Fatal("four-subfragment host coincidence flagged")
	}
	// Cap boundaries: three subfragments plus whole leaves
	// tile host-alone; four subfragments plus whole leaves
	// tile jointly.
	if !secretSan("compworkstatfalse").
		HostGenericWholeOrSplit("document_sanitize", "", "", eo) {
		t.Fatal("three subfragments + whole leaf missed host-alone")
	}
	if !secretSan("compworkstatversfalse").SecretSplitJointChannelsHost(
		[][]string{{"false"}}, nil, [][]string{host}) {
		t.Fatal("four subfragments + whole leaf missed jointly")
	}
}

// Blocking B2: host value ranges past single digits and the
// complete Result/job/artifact key inventory. Version, done,
// total, review and page counts reach two and three digits, so
// a numeric secret in that range is echoed as a whole leaf even
// though it also occurs as a substring of a limit/retry leaf
// (10 in 1000, 12 in a limit, 20 in 2000, 100 in 1000), which
// the split check's single-leaf exemption used to skip.
func TestR9HostValueRangesAndKeys(t *testing.T) {
	eo := docstore.ExecutedOn{DeploymentProfile: "vm-doc", Arch: "amd64"}
	for _, secret := range []string{
		"10", "12", "20", "100", "22", "99", "101",
		"image", "artifact", "finished_at",
		"imageimages", "artifactartifacts",
		"state100", "version12", "completed20", "false100",
		"jobid10", "provide_password_ref", "job_status",
		"variant", "overlay", "preview", "contact_sheet",
		"diff", "render", "unflattened", "verify_render",
		"image/tiff", "image/gif", "job_cancelled",
	} {
		if !secretSan(secret).HostGenericWholeOrSplit(
			"document_sanitize", "", "", eo) {
			t.Errorf("host inventory missed secret %q", secret)
		}
	}
	for _, secret := range []string{
		"abcd1234", "correcthorsebatterystaple", "hunter2x",
	} {
		if secretSan(secret).HostGenericWholeOrSplit(
			"document_sanitize", "", "", eo) {
			t.Errorf("generic vocabulary coincidence refused %q", secret)
		}
	}
}

// Major M1: two-segment spaced paths have parity with their
// unspaced forms, across slash, backslash, UNC, dot-dot and
// $HOME spellings, without flagging prose pairs, dates or
// ratios.
func TestR9TwoSegmentSpacedPaths(t *testing.T) {
	for _, text := range []string{
		"see / alice / docs for it",
		"path alice / docs here",
		"open home / alice today",
		"open / home / alice today",
		"dir alice \\ docs here",
		"dir alice \\docs here",
		"dir alice\\ docs here",
		`share \\ server \ share here`,
		`share \ \ server \ share here`,
		`share \\server \ share here`,
		"escape .. secret here",
		`escape .. \ secret here`,
		"escape . . \\ secret here",
		"under $ HOME / alice today",
		"under $ HOME today",
		`under $ HOME \ alice today`,
		"under ${ HOME } / alice today",
		"under % USERPROFILE % \\ alice today",
		"under $env: HOME / alice today",
		"under ~ alice / docs today",
		"see / etc / passwd now",
		"path etc / passwd here",
		"see /alice / docs for it",
		"path alice/ docs here",
		"path alice /docs here",
		"under $HOME / alice today",
		"under ${HOME} / alice today",
	} {
		if !ContainsHostPath(text) {
			t.Errorf("two-segment spaced path missed: %q", text)
		}
	}
	for _, text := range []string{
		"and / or either way",
		"the date is 12 / 25 / 2026 today",
		"ratio 16 / 9 and 4 / 3",
		"yes / no / maybe",
		"input / output / error handling",
		"application / pdf document",
		"see https://example.com/docs/guide for details",
		"ordinary prose about documents and pages",
		"price is $ 5 today",
	} {
		if ContainsHostPath(text) {
			t.Errorf("benign text flagged as spaced path: %q", text)
		}
	}
}

// Major M2: Cyrillic г (r shape) and п (n shape) homoglyphs.
func TestR9CyrillicGhePeHomoglyphs(t *testing.T) {
	if got := foldPathObfuscation("гп"); got != "rn" {
		t.Fatalf("Cyrillic гп fold = %q", got)
	}
	if !ContainsHostPath("path /гoot/alice/docs") {
		t.Fatal("Cyrillic г host path missed")
	}
	blocked := []map[string]any{
		{"engine": "ghostscгipt"},
		{"engine": "miпeru"},
		{"use_гhostscript": true},
		{"allow_гhostscript_fallback": true},
		{"use_miпeru": true},
		{"engine": "гapidocr_tiny", "language": "ch"},
		{"engine": "ГHOSTSCRIPT"},
		{"engine": "MIПERU"},
		{"engine": "гapidocr_tiny", "language": "en"},
	}
	// rapidocr_tiny on en is allowed; drop it from blocked.
	blocked = blocked[:len(blocked)-1]
	for _, args := range blocked {
		if CheckStaticPolicy("document_pipeline", args, RouterPolicy{}) == nil {
			t.Errorf("policy bypass: %v", args)
		}
	}
	if se := CheckStaticPolicy("document_pipeline",
		map[string]any{"engine": "гapidocr_tiny", "language": "en"},
		RouterPolicy{}); se != nil {
		t.Errorf("rapidocr_tiny en blocked: %v", se)
	}
}

// Major M3: rapidocr_tiny language names include korea,
// native-script names as substrings, and language values nested
// in descendants of the engine-bearing object.
func TestR9RapidOCRTinyLanguages(t *testing.T) {
	blocked := []map[string]any{
		{"engine": "rapidocr_tiny", "language": "korea"},
		{"engine": "rapidocr_tiny", "language": "简体中文"},
		{"engine": "rapidocr_tiny", "language": "繁體中文"},
		{"engine": "rapidocr_tiny", "language": "中文简体"},
		{"engine": "rapidocr_tiny", "language": "日本語です"},
		{"engine": "rapidocr_tiny", "language": "한국어"},
		{"engine": "rapidocr_tiny", "language": "en",
			"options": map[string]any{"language": "ja"}},
		{"engine": "rapidocr_tiny", "language": "en",
			"options": map[string]any{
				"ocr": map[string]any{"lang": "korea"}}},
		{"engine": "rapidocr_tiny",
			"language": map[string]any{
				"primary": map[string]any{"code": "ja"}}},
		{"engine": "rapidocr_tiny",
			"languages": []any{map[string]any{"name": "中文"}}},
		{"steps": []any{
			map[string]any{"engine": "rapidocr_tiny", "language": "en",
				"nested": map[string]any{"locale": "zh"}},
		}},
	}
	for _, args := range blocked {
		if CheckStaticPolicy("document_pipeline", args, RouterPolicy{}) == nil {
			t.Errorf("rapidocr_tiny language bypass: %v", args)
		}
	}
	allowed := []map[string]any{
		{"engine": "rapidocr_tiny", "language": "en"},
		{"engine": "rapidocr_tiny", "language": "english"},
		{"engine": "rapidocr_small", "language": "korea"},
		{"steps": []any{
			map[string]any{"engine": "rapidocr_tiny", "language": "en"},
			map[string]any{"engine": "tesseract", "language": "ja"},
		}},
	}
	for _, args := range allowed {
		if se := CheckStaticPolicy("document_pipeline", args, RouterPolicy{}); se != nil {
			t.Errorf("benign args blocked: %v (%v)", args, se)
		}
	}
}

// Minor: deep single-character fragments. Decision: a lone
// digit buried at prose depth (>64 chars of padding) counts
// when the sentinel is longer than 6, mirroring the deep 2-3
// char rule; a deep lone letter does not, because benign prose
// contains most letters and would tile ordinary secrets by
// coincidence. Tiny sentinels need more than a deep lone
// character either way.
func TestR9DeepSingleCharFragment(t *testing.T) {
	prose := strings.Repeat("the quick brown fox jumps over the lazy dog ", 40)
	if !secretSan("abcd1234").SecretSplitAcrossChannels(
		[]string{prose + "1" + prose}, []string{"abcd"}, []string{"234"}) {
		t.Fatal("deep single-digit fragment missed")
	}
	if secretSan("abcd1234").SecretSplitAcrossChannels(
		[]string{prose + "a" + prose}, []string{"bcd1234"}) {
		t.Fatal("deep single letter flagged")
	}
	if secretSan("a123").SecretSplitAcrossChannels(
		[]string{prose + "a" + prose}, []string{"123"}) {
		t.Fatal("tiny sentinel deep single char flagged")
	}
	benign := strings.Repeat("the quick brown fox jumps over the lazy dog. ", 200)
	if secretSan("zzqq1234").SplitAcrossChannels(
		[]string{benign}, []string{benign}) {
		t.Fatal("benign large prose flagged as split")
	}
}

// Minor: capabilities limit alternatives stay inside the
// schema range. max_render_total_bytes caps at 2516582, so the
// safe alternative for a secret equal to the cap goes below it,
// never to 25165824; max_render_images is const 4, so no
// alternative exists when the secret carries 4.
func TestR9CapabilitiesLimitAlternatives(t *testing.T) {
	alt, ok := safeLimitLeaf(secretSan("2516582"),
		maxRenderTotalBytes, 1, maxRenderTotalBytes)
	if !ok || alt >= maxRenderTotalBytes || alt < 1 {
		t.Fatalf("render total alternative = %d ok=%v", alt, ok)
	}
	if _, ok := safeLimitLeaf(secretSan("4"),
		maxRenderImages, maxRenderImages, maxRenderImages); ok {
		t.Fatal("const limit alternative invented")
	}
	// The handler's own specs carry the schema ranges, so the
	// alternative it picks can never exceed the cap.
	env := newTestEnv(t, "", nil)
	specs := env.pack.capabilitiesLimitSpecs()
	if spec := specs["max_render_total_bytes"]; spec.max != maxRenderTotalBytes ||
		spec.v != maxRenderTotalBytes {
		t.Fatalf("render total spec = %+v", spec)
	}
	if spec := specs["max_render_images"]; spec.min != maxRenderImages ||
		spec.max != maxRenderImages {
		t.Fatalf("render images spec = %+v", spec)
	}
	// Integration: capabilities with a secret equal to the
	// render cap either returns schema-valid data with an
	// alternative below the cap or fails closed; it never
	// emits an over-cap alternative.
	res := env.pack.handleCapabilities(context.Background(),
		protocol.AccessRead, map[string]any{}, secretSan("2516582"))
	if res.StructError == nil {
		var payload struct {
			Limits struct {
				MaxRenderTotalBytes int64 `json:"max_render_total_bytes"`
				MaxRenderImages     int64 `json:"max_render_images"`
			} `json:"limits"`
		}
		if err := json.Unmarshal(res.Data, &payload); err != nil {
			t.Fatal(err)
		}
		if payload.Limits.MaxRenderTotalBytes >= maxRenderTotalBytes ||
			payload.Limits.MaxRenderTotalBytes < 1 {
			t.Fatalf("capabilities render total = %d",
				payload.Limits.MaxRenderTotalBytes)
		}
		if payload.Limits.MaxRenderImages != maxRenderImages {
			t.Fatalf("capabilities render images = %d",
				payload.Limits.MaxRenderImages)
		}
	}
}
