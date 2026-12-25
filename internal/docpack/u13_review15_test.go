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

// Blocking B2 (round 15): plausible filler -- substrings whose
// first decoded byte could start the secret, so the prefilter
// passes and a full exact decode runs -- must be charged its
// actual candidate cost, with a per-token fair share and a
// global cap scaled to the input. Charging a flat 1024 per
// plausible candidate let twelve b3*4096 filler tokens (b3
// base64-decodes to a leading 'o') drain the global budget
// before a later substring secret, and let plausible filler
// inside a job_ token exhaust that token's budget before its
// structural interior secret.
func TestR15PlausibleFillerSubstringStarvation(t *testing.T) {
	secret := "outpdf"
	san := secretSan(secret)
	b64 := base64.StdEncoding.EncodeToString([]byte(secret))
	hx := hex.EncodeToString([]byte(secret))
	filler := strings.Repeat("b3", 4096)
	cases := map[string]string{
		"twelve-fillers-substring": strings.Repeat(filler+" ", 12) +
			strings.Repeat("z", 100) + b64 + strings.Repeat("z", 100) + " end",
		"twelve-fillers-hex-substring": strings.Repeat(filler+" ", 12) +
			strings.Repeat("z", 100) + hx + strings.Repeat("z", 100) + " end",
		"job-plausible-interior": "job_" + strings.Repeat("b3", 2000) +
			b64 + strings.Repeat("b3", 500) + " end",
		"job-plausible-interior-after-fillers": strings.Repeat(filler+" ", 12) +
			"job_" + strings.Repeat("b3", 2000) + b64 + strings.Repeat("cd", 10) + " end",
		"job-long-plausible-interior": "job_" + filler + b64 +
			strings.Repeat("b3", 100) + " end",
		"long-token-interior": filler + b64 + strings.Repeat("b3", 100) + " end",
	}
	for name, text := range cases {
		if !san.ContainsSentinelNormalized(text) {
			t.Errorf("%s: ContainsSentinelNormalized missed secret after plausible filler", name)
		}
		if got := san.SanitizeString(text, 0, "fallback"); got != "fallback" {
			t.Errorf("%s: SanitizeString kept secret after plausible filler (len %d)", name, len(got))
		}
	}
	benign := strings.Repeat(filler+" ", 12) +
		"sha256:" + strings.Repeat("ab", 32) + " end"
	start := time.Now()
	if san.ContainsSentinelNormalized(benign) {
		t.Errorf("benign plausible filler flagged as secret")
	}
	if got := san.SanitizeString(benign, 0, "fallback"); got != benign {
		t.Errorf("benign plausible filler redacted (len %d -> %d)", len(benign), len(got))
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("benign plausible filler took %v (CPU bound)", elapsed)
	}
}

// Blocking B3 (round 15): chunked-window scanning charges the
// actual window cost, so b3 chunks (plausible first decoded
// byte) before a chunked hex secret cannot drain the chunked
// budget at a flat 128 per window; and host-path chunked
// scanning slides sub-run windows over a continuous chunk
// stream, so ab cd ef 12 repeated past the whole-run decode
// cap cannot hide a chunked hex /home/user at the end.
func TestR15ChunkedPlausibleAndHostPathWindows(t *testing.T) {
	secret := "outpdf"
	san := secretSan(secret)
	hx := hex.EncodeToString([]byte(secret))
	cases := map[string]string{
		"b3-chunks-hex-secret": strings.Repeat("b3 ", 1000) + chunkEvery(hx, 2, " "),
		"b3-dash-chunks-hex-secret": strings.Repeat("b3-", 1000) +
			chunkEvery(hx, 2, "-"),
	}
	for name, text := range cases {
		if !san.ContainsSentinelNormalized(text) {
			t.Errorf("%s: ContainsSentinelNormalized missed chunked secret after b3 chunks", name)
		}
		if got := san.SanitizeString(text, 0, "fallback"); got != "fallback" {
			t.Errorf("%s: SanitizeString kept chunked secret after b3 chunks", name)
		}
	}
	pathHex := hex.EncodeToString([]byte("/home/user"))
	hostCases := map[string]string{
		"chunk-stream-hex-path": strings.Repeat("ab cd ef 12 ", 2500) +
			chunkEvery(pathHex, 2, " "),
		"chunk-stream-hex-path-dash": strings.Repeat("ab-cd-ef-12-", 2500) +
			chunkEvery(pathHex, 2, "-"),
	}
	for name, text := range hostCases {
		if !ContainsHostPath(text) {
			t.Errorf("%s: ContainsHostPath missed chunked path after chunk stream", name)
		}
	}
	benignChunks := strings.Repeat("b3 ", 1000) +
		chunkEvery(hex.EncodeToString([]byte("hello!")), 2, " ")
	benignHost := strings.Repeat("ab cd ef 12 ", 2500)
	start := time.Now()
	if san.ContainsSentinelNormalized(benignChunks) {
		t.Errorf("benign b3 chunks flagged as secret")
	}
	if ContainsHostPath(benignHost) {
		t.Errorf("benign chunk stream flagged as host path")
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("benign chunked streams took %v (CPU bound)", elapsed)
	}
}

// Blocking (round 15): candidate encoded lengths cover every
// spelling byte length between the NFC and NFD bounds, so a
// mixed NFC/NFD spelling of a many-accent secret -- byte
// length strictly between the raw and normalized lengths --
// is still an artifact-id hex suffix echo. The old
// hi-lo>8 shortcut kept only the two endpoint lengths.
func TestR15MixedNFCNFDCandidateLengths(t *testing.T) {
	secret := strings.Repeat("ä", 10) + strings.Repeat("x", 9)
	san := secretSan(secret)
	lengths := map[int]bool{}
	for _, n := range san.gluedCandidateLengths() {
		lengths[n] = true
	}
	// Raw NFC spelling is 29 bytes, decomposed norm is 39;
	// every mixed spelling length 29..41 (with separator
	// slack) contributes its hex length.
	for m := 29; m <= 41; m++ {
		if !lengths[2*m] {
			t.Errorf("candidate lengths missing hex length %d for spelling byte length %d", 2*m, m)
		}
	}
	for k := 0; k <= 10; k++ {
		mixed := strings.Repeat("ä", k) +
			strings.Repeat("a\u0308", 10-k) + strings.Repeat("x", 9)
		hx := hex.EncodeToString([]byte(mixed))
		artifact := "sha256:" + strings.Repeat("ab", 26) + hx
		if !san.ContainsSentinelNormalized(artifact) {
			t.Errorf("k=%d: ContainsSentinelNormalized missed mixed NFC/NFD artifact suffix", k)
		}
		if !san.ExactSentinelNormalized(artifact) {
			t.Errorf("k=%d: ExactSentinelNormalized missed mixed NFC/NFD artifact suffix", k)
		}
		if got := san.SanitizeString("token "+artifact+" end", 0, "fallback"); got != "fallback" {
			t.Errorf("k=%d: SanitizeString kept mixed NFC/NFD artifact suffix", k)
		}
	}
	mixed5 := strings.Repeat("ä", 5) + strings.Repeat("a\u0308", 5) +
		strings.Repeat("x", 9)
	b64 := base64.StdEncoding.EncodeToString([]byte(mixed5))
	interior := strings.Repeat("z", 20) + b64 + strings.Repeat("z", 20)
	if !san.ContainsSentinelNormalized(interior) {
		t.Errorf("ContainsSentinelNormalized missed mixed NFC/NFD base64 interior")
	}
	benignMixed := strings.Repeat("ä", 5) + strings.Repeat("a\u0308", 5) +
		strings.Repeat("y", 9)
	benign := "sha256:" + strings.Repeat("ab", 26) +
		hex.EncodeToString([]byte(benignMixed))
	start := time.Now()
	if san.ContainsSentinelNormalized(benign) || san.ExactSentinelNormalized(benign) {
		t.Errorf("benign mixed NFC/NFD artifact flagged as secret")
	}
	benignFiller := strings.Repeat("b3", 4096) + " " + benign + " end"
	if san.ContainsSentinelNormalized(benignFiller) {
		t.Errorf("benign plausible filler flagged for many-accent secret")
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("benign mixed NFC/NFD checks took %v (CPU bound)", elapsed)
	}
}

// The lean exact decoder must agree with the reference
// decoder on encodings, mutations and random alphabet
// tokens, for long and short sentinels alike.
func TestR15LeanExactDecodedSentinelAgreement(t *testing.T) {
	spellings := []string{
		"outpdf", "OUTPDF", "o.u.t.p.d.f", ".outpdf", "outpdf.",
		"hello!", "tmphostdocstore", "/tmp/host/docstore",
		"pässwörd9", "pa\u0308sswo\u0308rd9", "password9",
		strings.Repeat("ä", 5) + strings.Repeat("a\u0308", 5) + strings.Repeat("x", 9),
		"ab", "a-b", "a---b", "r7", "x",
	}
	var tokens []string
	for _, sp := range spellings {
		tokens = append(tokens,
			hex.EncodeToString([]byte(sp)),
			strings.ToUpper(hex.EncodeToString([]byte(sp))),
			base64.StdEncoding.EncodeToString([]byte(sp)),
			base64.RawStdEncoding.EncodeToString([]byte(sp)),
			base64.URLEncoding.EncodeToString([]byte(sp)),
			base64.RawURLEncoding.EncodeToString([]byte(sp)),
			base32.StdEncoding.EncodeToString([]byte(sp)),
			base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte(sp)),
			base32.HexEncoding.EncodeToString([]byte(sp)),
			base32.HexEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte(sp)),
			strings.ToLower(base32.StdEncoding.EncodeToString([]byte(sp))),
		)
	}
	// Mutations: truncation, extension, padding and
	// alphabet-family corruption of every encoding above.
	base := append([]string(nil), tokens...)
	for _, tok := range base {
		if len(tok) > 4 {
			tokens = append(tokens, tok[:len(tok)-1], tok[1:], tok+"A", tok+"=", tok+"==")
		}
		tokens = append(tokens, "x"+tok, tok+"x")
	}
	// Deterministic random alphabet tokens.
	alpha := "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=-_"
	seed := uint32(12345)
	next := func() uint32 { seed = seed*1664525 + 1013904223; return seed >> 16 }
	for i := 0; i < 4000; i++ {
		n := 4 + int(next()%37)
		var b strings.Builder
		for j := 0; j < n; j++ {
			b.WriteByte(alpha[next()%uint32(len(alpha))])
		}
		tokens = append(tokens, b.String())
	}
	for _, secret := range []string{
		"outpdf", "pässwörd9", "ab", "a---b",
		strings.Repeat("ä", 10) + strings.Repeat("x", 9),
	} {
		san := secretSan(secret)
		for _, tok := range tokens {
			for _, requireLong := range []bool{false, true} {
				lean := san.exactDecodedSentinel(tok, requireLong)
				slow := san.exactDecodedSentinelSlow(tok, requireLong)
				if lean != slow {
					t.Errorf("secret %q token %q requireLong=%v: lean=%v slow=%v",
						secret, tok, requireLong, lean, slow)
				}
			}
		}
	}
}

// Round 15 variants: structural plausible fillers, the JSON
// and exact-leaf channels, varied (non-repetitive) plausible
// filler, long base64/base32 host-path chunk streams, and a
// mixed NFC/NFD chunked secret behind b3 chunks.
func TestR15PlausibleVariantsAndChannels(t *testing.T) {
	secret := "outpdf"
	san := secretSan(secret)
	b64 := base64.StdEncoding.EncodeToString([]byte(secret))
	hx := hex.EncodeToString([]byte(secret))
	filler := strings.Repeat("b3", 4096)
	alpha := "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	var varied strings.Builder
	for i := 0; i < 2048; i++ {
		varied.WriteString("b3")
		varied.WriteByte(alpha[i%len(alpha)])
		varied.WriteByte(alpha[(i/len(alpha))%len(alpha)])
	}
	cases := map[string]string{
		"structural-fillers": strings.Repeat("job_"+filler+" ", 12) +
			strings.Repeat("z", 100) + b64 + strings.Repeat("z", 100) + " end",
		"sha-plausible-interior": "sha256:" + strings.Repeat("b3", 2000) +
			hx + strings.Repeat("cd", 10) + " end",
		"varied-plausible-fillers": strings.Repeat(varied.String()+" ", 4) +
			strings.Repeat("z", 100) + b64 + strings.Repeat("z", 100) + " end",
	}
	for name, text := range cases {
		if !san.ContainsSentinelNormalized(text) {
			t.Errorf("%s: ContainsSentinelNormalized missed secret", name)
		}
		raw, _ := json.Marshal(map[string]any{"note": text, "state": "completed"})
		out, err := san.SanitizeWorkerJSON(raw, vocabulary{})
		if err != nil || strings.Contains(string(out), b64) {
			t.Errorf("%s: JSON leaf echoed secret: err=%v", name, err)
		}
	}
	jobLeaf := "job_" + strings.Repeat("b3", 2000) + b64 + strings.Repeat("b3", 500)
	if !san.ExactSentinelNormalized(jobLeaf) {
		t.Errorf("ExactSentinelNormalized missed job plausible interior")
	}
	start := time.Now()
	if san.ContainsSentinelNormalized(varied.String() + " end") {
		t.Errorf("benign varied plausible filler flagged as secret")
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("benign varied plausible filler took %v (CPU bound)", elapsed)
	}

	pathB64 := base64.StdEncoding.EncodeToString([]byte("/home/user"))
	pathB32 := base32.StdEncoding.WithPadding(base32.NoPadding).
		EncodeToString([]byte("/home/user"))
	for name, text := range map[string]string{
		"b64-chunk-stream-path": strings.Repeat("aaaa ", 5000) +
			chunkEvery(pathB64, 4, " "),
		"b32-chunk-stream-path": strings.Repeat("aaaa ", 5000) +
			chunkEvery(pathB32, 4, " "),
	} {
		if !ContainsHostPath(text) {
			t.Errorf("%s: ContainsHostPath missed chunked path after chunk stream", name)
		}
	}
	start = time.Now()
	if ContainsHostPath(strings.Repeat("aaaa ", 5000)) {
		t.Errorf("benign aaaa chunk stream flagged as host path")
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("benign aaaa chunk stream took %v (CPU bound)", elapsed)
	}

	mixedSecret := strings.Repeat("ä", 10) + strings.Repeat("x", 9)
	mixedSan := secretSan(mixedSecret)
	mixed := strings.Repeat("ä", 5) + strings.Repeat("a\u0308", 5) +
		strings.Repeat("x", 9)
	mixedHex := hex.EncodeToString([]byte(mixed))
	chunkedMixed := strings.Repeat("b3 ", 1000) + chunkEvery(mixedHex, 2, " ")
	if !mixedSan.ContainsSentinelNormalized(chunkedMixed) {
		t.Errorf("ContainsSentinelNormalized missed mixed chunked hex after b3 chunks")
	}
	interiorMixed := strings.Repeat(strings.Repeat("c3a4", 2048)+" ", 4) +
		strings.Repeat("z", 20) + mixedHex + strings.Repeat("z", 20) + " end"
	if !mixedSan.ContainsSentinelNormalized(interiorMixed) {
		t.Errorf("ContainsSentinelNormalized missed mixed hex interior after plausible filler")
	}
}
