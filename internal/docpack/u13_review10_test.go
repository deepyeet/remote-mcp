//go:build linux

package docpack

import (
	"strings"
	"testing"

	"github.com/deepyeet/remote-mcp/internal/docstore"
)

// Blocking B1: the subfragment cap counts only handled/host
// subfragments. Unhandled worker subfragments are uncapped: a
// worker padding one secret character per leaf is encoding the
// secret deliberately, however many fragments it takes.
func TestR10UnhandledWorkerSubfragmentsUncapped(t *testing.T) {
	eo := docstore.ExecutedOn{DeploymentProfile: "vm-doc", Arch: "amd64"}
	host := HostGenericLeaves("document_sanitize", "", "job1", eo)
	// xa..xe (five unhandled subfragments) + host completed.
	if !secretSan("abcdecompleted").SecretSplitJointChannelsHost(
		[][]string{{"xa", "xb", "xc", "xd", "xe"}}, nil,
		[][]string{{"completed"}}) {
		t.Fatal("abcdecompleted xa..xe + completed missed")
	}
	if !secretSan("abcdecompleted").SecretSplitJointChannelsHost(
		[][]string{{"xa", "xb", "xc", "xd", "xe"}}, nil,
		[][]string{host}) {
		t.Fatal("abcdecompleted xa..xe + host inventory missed")
	}
	// q-padded single chars: qzxwv from qq/qz/qx/qw/qv-style
	// deep padding (qqq, qqz, qqx, qqw, qqv are all
	// subfragments) plus host completed.
	if !secretSan("qzxwvcompleted").SecretSplitJointChannelsHost(
		[][]string{{"qqq", "qqz", "qqx", "qqw", "qqv"}}, nil,
		[][]string{{"completed"}}) {
		t.Fatal("qzxwvcompleted qqq.. + completed missed")
	}
	// Many more unhandled fragments: ten padded chars.
	var leaves []string
	for _, c := range "abcdefghij" {
		leaves = append(leaves, "x"+string(c))
	}
	if !secretSan("abcdefghijcompleted").SecretSplitJointChannelsHost(
		[][]string{leaves}, nil, [][]string{{"completed"}}) {
		t.Fatal("ten unhandled subfragments missed")
	}
	// The same fragments in a handled channel remain capped
	// coincidence, and host subfragments alone remain capped.
	if secretSan("abcdecompleted").SecretSplitJointChannelsHost(
		[][]string{{"z"}}, [][]string{{"xa", "xb", "xc", "xd", "xe"}},
		[][]string{{"completed"}}) {
		t.Fatal("handled xa..xe coincidence flagged")
	}
	if secretSan("compworkstatvers").
		HostGenericWholeOrSplit("document_sanitize", "", "", eo) {
		t.Fatal("four host subfragments flagged host-alone")
	}
}

// Blocking B2: host inventory completeness -- exported_rel_path
// key, leading-zero timestamp components as exact range leaves,
// host hint prose (restart/delete/router hints), and numeric
// tiling across co-existing count fields (87654321).
func TestR10HostInventoryExportedLeadingZeroHintsNumeric(t *testing.T) {
	eo := docstore.ExecutedOn{DeploymentProfile: "vm-doc", Arch: "amd64"}
	for _, secret := range []string{
		"exported_rel_path", "exportedrelpathcompleted",
		"confirm_artifact_id", "idempotency_key",
		// Leading-zero exact range 00-09.
		"00", "01", "02", "03", "04", "05", "06", "07", "08", "09",
		"05completed", "00010203",
		// Hint prose, normalized.
		"restartlistingwithoutcursor",
		"deleteunusedartifactswithartifactmanage",
		"disableallowghostscriptfallbackintherequestorenableitinserverconfig",
		"useengineautorapidocrsmallrapidocrmediumortesseract",
		"verifythedeployedworkercontainerprofilematchesconfigjson",
		"verifymodelsmanifestsha256andrestartthedocumentworker",
		"retryafterbackofforuseasyncexecution",
		"retryorsplitthedocumentintosmallerranges",
		"uploadthedocumentorverifyartifactownership",
		"configurethereferencedkeyinpasswordrefsfile0600regularfile",
		"restartlistingwithoutcursorcompleted",
		// Numeric tiling across count fields.
		"87654321", "12345678", "87654321completed",
		"completed87654321",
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
	if !isCountRangeLeaf("00") || !isCountRangeLeaf("09") ||
		isCountRangeLeaf("010") || isCountRangeLeaf("101") {
		t.Fatal("leading-zero count range classification wrong")
	}
}

// Major M1: single-char spaced segments, unicode spaces, and
// spaced drive roots / double slashes have parity with their
// unspaced forms.
func TestR10SingleCharSpacedUnicodeDrivePaths(t *testing.T) {
	for _, text := range []string{
		"see / a / b for it",
		"path a / b here",
		"open / a / docs today",
		"dir alice / b here",
		"dir a \\ b here",
		"dir a \\ docs here",
		"dir alice \\ b here",
		"path a / b / c here",
		"drive C : Users here",
		"drive C: Users here",
		"drive C :Users here",
		"drive D : Data here",
		"drive E : Backup here",
		"share // a here",
		"share / / a here",
		"share // alice here",
		"share / / alice / docs here",
		"home / alice",
		"alice / docs",
		"/ alice / docs",
		"alice　/ docs",
		"C : Users",
		"C : Users / alice",
		"alice \\ docs",
		"/ a / b",
		"a / b",
	} {
		if !ContainsHostPath(text) {
			t.Errorf("spaced path missed: %q", text)
		}
	}
	for _, text := range []string{
		"and / or either way",
		"a / or either way",
		"and / b either way",
		"i / o and n / a",
		"the date is 12 / 25 / 2026 today",
		"ratio 16 / 9 and 1 / 2",
		"yes / no / maybe",
		"input / output / error handling",
		"application / pdf document",
		"see https://example.com/docs/guide for details",
		"ordinary prose about documents and pages",
		"the meeting is at 3:30",
		"note: see appendix",
		"price is $ 5 today",
	} {
		if ContainsHostPath(text) {
			t.Errorf("benign text flagged as spaced path: %q", text)
		}
	}
}

// Major M2: гs/use_гs and л/и/я/π homoglyphs under both
// readings (shape and transliteration).
func TestR10HomoglyphGsElIiYaPi(t *testing.T) {
	if got := foldPathObfuscation("л"); got != "n" {
		t.Fatalf("л primary fold = %q", got)
	}
	if got := foldPathObfuscationAlt("гs"); got != "gs" {
		t.Fatalf("гs alt fold = %q", got)
	}
	for _, text := range []string{
		"path /яoot/alice/docs",
		"path /иsr/bin/tool",
		"path /лib/tool",
		"path πath/to/file",
	} {
		if !ContainsHostPath(text) {
			t.Errorf("homoglyph host path missed: %q", text)
		}
	}
	blocked := []map[string]any{
		{"engine": "гs"},
		{"use_гs": true},
		{"allow_гs_fallback": true},
		{"engine": "miлeru"},
		{"engine": "docлing"},
		{"engine": "rapidocr_tiлy", "language": "ja"},
		{"engine": "mиneru"},
		{"engine": "minerи"},
		{"engine": "doclиng"},
		{"engine": "rapidocr_tиny", "language": "ja"},
		{"engine": "яapidocr_tiny", "language": "ja"},
		{"engine": "ghostscяipt"},
		{"engine": "mineяu"},
		{"engine": "miπeru"},
		{"engine": "docliπg"},
		{"engine": "ghostscriπt"},
		{"engine": "raπidocr_tiny", "language": "ja"},
		{"use_miлeru": true},
		{"use_docлing": true},
		{"engиne": "docling"},
	}
	for _, args := range blocked {
		if CheckStaticPolicy("document_pipeline", args, RouterPolicy{}) == nil {
			t.Errorf("policy bypass: %v", args)
		}
	}
	if got := canonicalEngineName("гs"); got != "ghostscript" {
		t.Fatalf("гs canonical = %q", got)
	}
	if got := canonicalEngineName("docлing"); got != "docling" {
		t.Fatalf("docлing canonical = %q", got)
	}
	// Benign rapidocr_tiny on en under a homoglyph spelling of
	// the variant still passes.
	if se := CheckStaticPolicy("document_pipeline",
		map[string]any{"engine": "rapidocr_tiлy", "language": "en"},
		RouterPolicy{}); se != nil {
		t.Errorf("rapidocr_tiлy en blocked: %v", se)
	}
}

// Major M3: unrecognized language keys, deep nesting behind
// en, and halfwidth/jamo/zhs/cn/wuu/nihon-go/hangeul/ja@JP
// language spellings.
func TestR10RapidOCRTinyLanguageKeysDeepSpellings(t *testing.T) {
	deep := map[string]any{"language": "ja"}
	for i := 0; i < 18; i++ {
		deep = map[string]any{"options": deep}
	}
	deepValue := map[string]any{"hint": "japanese"}
	for i := 0; i < 24; i++ {
		deepValue = map[string]any{"options": deepValue}
	}
	blocked := []map[string]any{
		{"engine": "rapidocr_tiny", "tongue": "ja"},
		{"engine": "rapidocr_tiny", "target_language": "ja"},
		{"engine": "rapidocr_tiny", "recognition_lang": "zh"},
		{"engine": "rapidocr_tiny", "document_locale": "ko"},
		{"engine": "rapidocr_tiny", "ocr_tongue": "japanese"},
		{"engine": "rapidocr_tiny", "x_hint": "ja"},
		{"engine": "rapidocr_tiny", "language": "en", "options": deep},
		{"engine": "rapidocr_tiny", "language": "en", "options": deepValue},
		{"engine": "rapidocr_tiny", "language": "ｶﾀｶﾅ"},
		{"engine": "rapidocr_tiny", "language": "ﾊﾝｸﾞﾙ"},
		{"engine": "rapidocr_tiny", "language": "ㄱㄴㄷ"},
		{"engine": "rapidocr_tiny", "language": "한"},
		{"engine": "rapidocr_tiny", "language": "zhs"},
		{"engine": "rapidocr_tiny", "language": "zht"},
		{"engine": "rapidocr_tiny", "language": "cn"},
		{"engine": "rapidocr_tiny", "language": "wuu"},
		{"engine": "rapidocr_tiny", "language": "nihon-go"},
		{"engine": "rapidocr_tiny", "language": "hangeul"},
		{"engine": "rapidocr_tiny", "language": "ja@JP"},
		{"engine": "rapidocr_tiny", "language": "zh@CN"},
		{"engine": "rapidocr_tiny", "language": "ko@KR"},
	}
	for _, args := range blocked {
		if CheckStaticPolicy("document_pipeline", args, RouterPolicy{}) == nil {
			t.Errorf("rapidocr_tiny language bypass: %v", args)
		}
	}
	allowed := []map[string]any{
		{"engine": "rapidocr_tiny", "language": "en"},
		{"engine": "rapidocr_tiny", "language": "en@US"},
		{"engine": "rapidocr_tiny", "language": "en", "mode": "auto"},
		{"engine": "rapidocr_tiny", "language": "english",
			"source": "sha256:" + strings.Repeat("a", 64)},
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
