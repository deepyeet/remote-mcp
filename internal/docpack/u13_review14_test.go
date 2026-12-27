//go:build linux

package docpack

import (
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// Blocking B1 (round 14): a split leaf whose first character is
// a combining mark composes with the preceding fragment. The
// mark leaf alone normalizes without its base, so pa +
// U+0308sswoerd9 never tiles the NFC secret in split, joint or
// host-joint checks unless normalization keeps the mark in a
// decomposed form both sides share.
func TestR14SplitLeadingCombiningMark(t *testing.T) {
	san := secretSan("pässwörd9")
	splits := map[string][]string{
		"mark-leaf":      {"pa", "\u0308sswörd9"},
		"mark-only-leaf": {"pa", "\u0308", "sswörd9"},
		"second-accent":  {"pä", "sswo", "\u0308rd9"},
		"single-base":    {"p", "a", "\u0308sswörd9"},
		"padded":         {"xxpa", "\u0308sswörd9xx"},
		"permuted":       {"\u0308sswörd9", "pa"},
	}
	for name, leaves := range splits {
		if !san.SplitAcrossChannels(leaves) {
			t.Errorf("%s: SplitAcrossChannels missed leading-mark split %q", name, leaves)
		}
	}
	if !san.SecretSplitJointChannels(
		[][]string{{"\u0308sswörd9"}}, [][]string{{"pa"}},
	) {
		t.Errorf("joint handled-preceding leading-mark split missed")
	}
	if !san.SecretSplitJointChannels(
		[][]string{{"pa"}}, [][]string{{"\u0308sswörd9"}},
	) {
		t.Errorf("joint handled-mark leading-mark split missed")
	}
	hostSan := secretSan("datässwörd9")
	if !hostSan.SecretSplitJointChannelsHost(
		[][]string{{"\u0308sswörd9"}}, nil, [][]string{{"data"}},
	) {
		t.Errorf("host-joint whole-host preceding fragment missed")
	}
	if !hostSan.SecretSplitJointChannelsHost(
		[][]string{{"\u0308sswörd9"}}, nil, [][]string{{"metadata"}},
	) {
		t.Errorf("host-joint host-subfragment preceding fragment missed")
	}
	multi := secretSan("a\u0308\u0301bcdef9")
	if !multi.SplitAcrossChannels([]string{"a", "\u0308\u0301bcdef9"}) {
		t.Errorf("multi-mark leading leaf missed")
	}
	if !multi.SplitAcrossChannels([]string{"a\u0308", "\u0301bcdef9"}) {
		t.Errorf("second-mark leading leaf missed")
	}
	hangul := secretSan("한글abc9")
	if !hangul.SplitAcrossChannels([]string{"\u1112", "\u1161\u11ab글abc9"}) {
		t.Errorf("hangul jamo split missed")
	}
	for name, leaves := range map[string][]string{
		"wrong-base":   {"px", "\u0308sswörd9"},
		"wrong-mark":   {"pa", "\u0301sswörd9"},
		"unaccented":   {"pa", "sswörd9"},
		"benign-prose": {"cafe", "\u0301document"},
	} {
		if san.SplitAcrossChannels(leaves) {
			t.Errorf("%s: benign split flagged %q", name, leaves)
		}
	}
	if hostSan.SecretSplitJointChannelsHost(
		[][]string{{"\u0301sswörd9"}}, nil, [][]string{{"metadata"}},
	) {
		t.Errorf("host-joint wrong-mark split flagged")
	}
	if san.SecretSplitJointChannels(
		[][]string{{"qqqq"}}, [][]string{{"pa"}, {"\u0308sswörd9"}},
	) {
		t.Errorf("handled-only leading-mark tiling flagged as joint")
	}
	cafeSan := secretSan("café9x")
	if !cafeSan.SplitAcrossChannels([]string{"cafe", "\u03019x"}) {
		t.Errorf("café leading-mark split missed")
	}
	if cafeSan.SplitAcrossChannels([]string{"cafe", "9x"}) {
		t.Errorf("unaccented cafe split flagged as café")
	}
}

// Blocking B2 (round 14): the artifact-id hex suffix is a cheap
// check, and the arbitrary-substring budget is per token with
// structural tokens scanned first under a global work cap, so
// filler tokens before the artifact token cannot starve it.
func TestR14ArtifactSuffixStarvation(t *testing.T) {
	secret := "outpdf"
	san := secretSan(secret)
	hx := hex.EncodeToString([]byte(secret))
	b64 := base64.StdEncoding.EncodeToString([]byte(secret))
	filler := strings.Repeat("abcd1234", 512)
	fillers := strings.Join([]string{filler, filler, filler, filler}, " ")
	artifact := "sha256:" + strings.Repeat("ab", 26) + hx
	cases := map[string]string{
		"artifact-after-filler":  filler + " " + artifact + " end",
		"bare-id-after-filler":   filler + " " + strings.Repeat("ab", 26) + hx + " end",
		"artifact-after-fillers": fillers + " " + artifact + " end",
		"structural-interior": fillers + " sha256:" +
			strings.Repeat("ab", 10) + hx + strings.Repeat("cd", 10) + " end",
		"job-interior": fillers + " job_" +
			strings.Repeat("ab", 10) + hx + strings.Repeat("cd", 10) + " end",
		"ordinary-substring": fillers + " " +
			strings.Repeat("z", 100) + b64 + strings.Repeat("z", 100) + " end",
		"many-ordinary-fillers": strings.Repeat(filler+" ", 12) +
			strings.Repeat("z", 100) + b64 + strings.Repeat("z", 100) + " end",
		"structural-fillers": strings.Repeat("job_"+filler+" ", 12) +
			"job_" + strings.Repeat("ab", 10) + hx + strings.Repeat("cd", 10) + " end",
		"plausible-pattern": strings.Repeat("b3V0cGRh", 100) + b64 +
			strings.Repeat("b3V0cGRh", 100) + " end",
	}
	for name, text := range cases {
		if got := san.SanitizeString(text, 0, "fallback"); got != "fallback" {
			t.Errorf("%s: SanitizeString kept secret after filler (len %d)", name, len(got))
		}
		if !san.ContainsSentinelNormalized(text) {
			t.Errorf("%s: ContainsSentinelNormalized missed secret after filler", name)
		}
		raw, _ := json.Marshal(map[string]any{"note": text, "state": "completed"})
		out, err := san.SanitizeWorkerJSON(raw, vocabulary{})
		if err != nil || (strings.Contains(string(out), hx) && strings.Contains(name, "artifact")) {
			t.Errorf("%s: JSON leaf echoed secret after filler: err=%v", name, err)
		}
	}
	if !san.ExactSentinelNormalized(filler + " " + artifact) {
		t.Errorf("ExactSentinelNormalized missed artifact suffix after filler")
	}
	benign := strings.Join([]string{
		filler, filler, filler, filler, filler, filler, filler, filler,
	}, " ") + " sha256:" + strings.Repeat("ab", 32) + " end"
	start := time.Now()
	if got := san.SanitizeString(benign, 0, "fallback"); got != benign {
		t.Errorf("benign filler+artifact redacted (len %d -> %d)", len(benign), len(got))
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("benign filler+artifact took %v (CPU bound)", elapsed)
	}
	if san.ContainsSentinelNormalized(benign) {
		t.Errorf("benign filler+artifact flagged as secret")
	}
}

func chunkEvery(s string, n int, sep string) string {
	var parts []string
	for i := 0; i < len(s); i += n {
		end := i + n
		if end > len(s) {
			end = len(s)
		}
		parts = append(parts, s[i:end])
	}
	return strings.Join(parts, sep)
}

// Blocking B3 (round 14): chunked encodings scan by work budget,
// not a 16-match cap, so benign chunked groups before the real
// chunked secret (or chunked host path) cannot starve it.
func TestR14ChunkedEncodingStarvation(t *testing.T) {
	secret := "outpdf"
	san := secretSan(secret)
	hx := hex.EncodeToString([]byte(secret))
	b64 := base64.StdEncoding.EncodeToString([]byte(secret))
	b32 := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte(secret))
	benignB64 := base64.StdEncoding.EncodeToString([]byte("hello!"))
	benignB32 := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte("hello!"))
	cases := map[string]string{
		"chunked-hex": strings.Repeat("ab cd ef 12 | ", 32) + chunkEvery(hx, 2, " "),
		"chunked-b64": strings.Repeat(chunkEvery(benignB64, 4, " ")+" | ", 32) +
			chunkEvery(b64, 4, " "),
		"chunked-b32": strings.Repeat(chunkEvery(benignB32, 4, " ")+" | ", 32) +
			chunkEvery(b32, 4, " "),
		"chunked-hex-dash": strings.Repeat("ab-cd-ef-12 | ", 40) + chunkEvery(hx, 2, "-"),
		"chunked-b32-padded": strings.Repeat(chunkEvery(benignB32, 4, " ")+" | ", 32) +
			"N52XI4DE-MY======",
		"chunked-hex-stream": strings.Repeat("ab cd ef 12 ", 32) + chunkEvery(hx, 2, " "),
		"chunked-b64-stream": strings.Repeat(chunkEvery(benignB64, 4, " ")+" ", 32) +
			chunkEvery(b64, 4, " "),
		"chunked-b32-stream": strings.Repeat(chunkEvery(benignB32, 4, " ")+" ", 32) +
			chunkEvery(b32, 4, " "),
	}
	for name, text := range cases {
		if !san.ContainsSentinelNormalized(text) {
			t.Errorf("%s: ContainsSentinelNormalized missed chunked secret after benign chunks", name)
		}
		if got := san.SanitizeString(text, 0, "fallback"); got != "fallback" {
			t.Errorf("%s: SanitizeString kept chunked secret after benign chunks: %q", name, got)
		}
	}
	pathHex := hex.EncodeToString([]byte("/home/user"))
	pathB64 := base64.StdEncoding.EncodeToString([]byte("/home/user"))
	for name, text := range map[string]string{
		"chunked-hex-path": strings.Repeat("ab cd ef 12 | ", 32) + chunkEvery(pathHex, 2, " "),
		"chunked-b64-path": strings.Repeat(chunkEvery(benignB64, 4, " ")+" | ", 32) +
			chunkEvery(pathB64, 4, " "),
	} {
		if !ContainsHostPath(text) {
			t.Errorf("%s: ContainsHostPath missed chunked path after benign chunks", name)
		}
	}
	benign := strings.Repeat("ab cd ef 12 | ", 2000) + chunkEvery(benignB64, 4, " ")
	start := time.Now()
	if san.ContainsSentinelNormalized(benign) {
		t.Errorf("benign chunked groups flagged as secret")
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("benign chunked groups took %v (CPU bound)", elapsed)
	}
	if ContainsHostPath(strings.Repeat("ab cd ef 12 | ", 200)) {
		t.Errorf("benign chunked hex flagged as host path")
	}
}

// Blocking B4 (round 14): every separator position up to 32 is
// tried in the cheap pass, not just the first, so a_b_c-<enc>
// and my_prefix-<enc> are the same glued echo as prefix-<enc>.
func TestR14SeparatorPositionsCheapPass(t *testing.T) {
	secret := "outpdf"
	san := secretSan(secret)
	b64 := base64.StdEncoding.EncodeToString([]byte(secret))
	hx := hex.EncodeToString([]byte(secret))
	filler := strings.Repeat("abcd1234", 512)
	glued := map[string]string{
		"a-b-c-b64":       "a_b_c-" + b64,
		"my-prefix-b64":   "my_prefix-" + b64,
		"a-b-c-d-e-b64":   "a_b_c_d_e-" + b64,
		"my-prefix-hex":   "my_prefix-" + hx,
		"sep-at-32":       strings.Repeat("a", 32) + "-" + b64,
		"seps-to-32":      strings.Repeat("ab_", 10) + "x-" + b64,
		"job-my-prefix":   "job_my_prefix-" + b64,
		"sha-my-prefix":   "sha256:my_prefix-" + b64,
		"a-b-c-plain":     "a_b_c-" + secret,
		"my-prefix-plain": "my_prefix-" + secret,
	}
	for name, enc := range glued {
		if got := san.SanitizeString("token "+enc+" end", 0, "fallback"); got != "fallback" {
			t.Errorf("%s: SanitizeString kept separator-glued secret: %q", name, got)
		}
		if !san.ContainsSentinelNormalized(enc) {
			t.Errorf("%s: ContainsSentinelNormalized missed separator-glued secret", name)
		}
		if !san.ExactSentinelNormalized(enc) {
			t.Errorf("%s: ExactSentinelNormalized missed separator-glued secret", name)
		}
		text := filler + " " + enc + " end"
		if got := san.SanitizeString(text, 0, "fallback"); got != "fallback" {
			t.Errorf("%s: SanitizeString kept separator-glued secret after filler", name)
		}
		raw, _ := json.Marshal(map[string]any{"note": enc, "state": "completed"})
		out, err := san.SanitizeWorkerJSON(raw, vocabulary{})
		if err != nil || strings.Contains(string(out), enc) {
			t.Errorf("%s: JSON leaf echoed separator-glued secret: err=%v", name, err)
		}
	}
	benignB64 := base64.StdEncoding.EncodeToString([]byte("hello!"))
	// Prose SanitizeString also runs the host-path detector,
	// which treats some glued encodings in prose as encoded
	// paths regardless of the secret (round 12), so the
	// benign prose guard uses the shape it passes.
	for _, text := range []string{
		"token a_b_c-" + benignB64 + " end",
	} {
		if got := san.SanitizeString(text, 0, "fallback"); got != text {
			t.Errorf("benign separator-glued text redacted: %q -> %q", text, got)
		}
	}
	for _, leaf := range []string{"a_b_c-" + benignB64, "my_prefix-" + benignB64, "a_b_c-hello"} {
		if san.ContainsSentinelNormalized(leaf) || san.ExactSentinelNormalized(leaf) {
			t.Errorf("benign separator-glued leaf flagged: %q", leaf)
		}
	}
}

// Benign split CPU guard: many accented leaves tile nothing and
// stay bounded under decomposed normalization.
func TestR14SplitBenignAccentedLeaves(t *testing.T) {
	san := secretSan("pässwörd9")
	leaves := make([]string, 0, 5000)
	for i := 0; i < 5000; i++ {
		leaves = append(leaves, "café document résumé")
	}
	start := time.Now()
	if san.SplitAcrossChannels(leaves) {
		t.Errorf("benign accented leaves flagged as split secret")
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("benign accented split check took %v (CPU bound)", elapsed)
	}
}
