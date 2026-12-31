package docpack

import (
	"bytes"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"

	"github.com/deepyeet/remote-mcp/internal/docstore"
	"github.com/deepyeet/remote-mcp/internal/protocol"
	"github.com/deepyeet/remote-mcp/internal/worker"
)

var (
	// Logical artifact/manifest URIs are permitted; strip them before scanning for paths.
	reLogicalURI = regexp.MustCompile(`(?:artifact://sha256/[0-9a-f]{64}|manifest://job_[A-Za-z0-9_-]{8,64})`)
	// Web URLs are not host paths; stripped only when scanning document content.
	reWebURL = regexp.MustCompile(`(?i)\bhttps?://[a-z0-9][a-z0-9.-]*(?::[0-9]{1,5})?(?:/[^\s"'<>]*)?`)

	// Host-path & URI detectors (B2): file:// URIs, Windows drive and UNC,
	// tilde/$HOME, relative traversal, internal docstore/staging relative
	// paths, known POSIX root trees and arbitrary multi-segment POSIX paths
	// including punctuation and unicode. Used for every worker string.
	reFileURI           = regexp.MustCompile(`(?i)` + pathBoundary + `file:(?:[^\s]|$)`)
	reWinDrivePath      = regexp.MustCompile(pathBoundary + `(?:[A-Za-z]:(?:[/\\]|$|[^\p{L}\p{N}\s]|[A-Za-z0-9._~+-])|[A-Za-z][|:](?:[/\\]|[A-Za-z0-9._~+-]))`)
	reWinRootPath       = regexp.MustCompile(pathBoundary + `\\[\p{L}\p{N}._~+-]`)
	reUNCPath           = regexp.MustCompile(`\\\\(?:[?.]\\|[^\s/\\]+(?:[/\\]|$|[^\\p{L}\\p{N}._-]))`)
	reHomeRefPath       = regexp.MustCompile(pathBoundary + `(?:~(?:[/\\]|$|[^\p{L}\p{N}])|~[A-Za-z_][A-Za-z0-9._-]*(?:[/\\]|$|[^\p{L}\p{N}._-])|~[+-](?:[/\\]|$|[^\p{L}\p{N}])|\$(?:HOME|PWD|USER|USERPROFILE|APPDATA|LOCALAPPDATA|TEMP|TMP)(?:[/\\]|$|[^\p{L}\p{N}_])|\$\{[A-Za-z_][A-Za-z0-9_]*\}(?:[/\\]|$|[^\p{L}\p{N}])|\$env:[A-Za-z_][A-Za-z0-9_]*(?:[/\\]|$|[^\p{L}\p{N}])|%[A-Za-z_][A-Za-z0-9_]*%(?:[/\\]|$|[^\p{L}\p{N}]))`)
	reDotRelPath        = regexp.MustCompile(pathBoundary + `\.\.?[/\\]`)
	reInternalRelPath   = regexp.MustCompile(`(?i)` + pathBoundary + `(?:jobs[/\\](?:job_|sync_)|staging[/\\]|ingest-tmp[/\\]|state[/\\](?:jobs|grants|artifacts|tombstones|idempotency|corrupt)[/\\]|artifacts[/\\](?:sha256|manifests)[/\\]|\.(?:ssh|config|gemini|aws|gnupg|docker|kube)[/\\])`)
	reKnownPOSIXRoot    = regexp.MustCompile(pathBoundary + `/(?:home|Users|root|etc|var|tmp|run|proc|sys|dev|mnt|opt|usr|srv|bin|sbin|lib|lib64|boot|media|snap|nix|private|Volumes|Library|data|docstore|workspace|app)(?:/|$|[^\p{L}\p{N}])`)
	reMultiSegPOSIXPath = regexp.MustCompile(pathBoundary + `/(?:[^\s"'<>|;,\]\)}]+/)+[^\s"'<>|;,\]\)}]*`)

	// Strict-only detectors, for worker prose and metadata (never applied to
	// document content, where they would destroy ordinary text): any
	// absolute path, and any relative path naming a file.
	reAnyAbsPath  = regexp.MustCompile(pathBoundary + `/[\p{L}\p{N}._~%@+$-]`)
	reRelFilePath = regexp.MustCompile(`[\p{L}\p{N}_-][\p{L}\p{N}_.-]*[/\\][\p{L}\p{N}_./\\-]*\.[A-Za-z][A-Za-z0-9]{0,7}(?:$|[^\p{L}\p{N}_/])`)
	// A lone filename in prose/metadata is a single-segment relative
	// path (secret.txt, key.pem, .env) even without a separator.
	reSingleFileName = regexp.MustCompile(pathBoundary + `(?:\.env(?:\.[A-Za-z0-9_-]+)?|\.envrc|\.(?:ssh|aws|gnupg|kube|docker|config|azure|gcloud|gemini|git|svn|hg|netrc|npmrc|pypirc|htpasswd|bash_history|zsh_history|bashrc|zshrc|profile|credentials|keystore)|id_(?:rsa|dsa|ecdsa|ed25519)(?:_sk)?(?:\.pub)?|authorized_keys|known_hosts|(?:passwd|shadow|credentials?|htpasswd)(?:[._-][A-Za-z0-9_-]+|[0-9]+)?|(?:private|secret|access|refresh|api)[_-]?(?:key|token)|keystore|truststore|[\p{L}\p{N}_][\p{L}\p{N}_-]*\.(?:pdf|txt|md|json|ya?ml|toml|ini|cfg|conf|env|pem|key|crt|cer|der|p12|pfx|ppk|kdbx|asc|gpg|pgp|jks|keystore|docx?|xlsx?|pptx?|csv|tsv|png|jpe?g|gif|webp|tiff?|zip|tar|gz|log|db|sqlite3?|sh|py|go|js|ts|bak|old|orig|save|swp|tmp|dat|bin|wallet))(?:$|[^\p{L}\p{N}_.-])`)
	// Relative paths without a file extension: two or more separators
	// (foo/bar/baz), or a single separator joining path-like segments
	// (secrets/password, my_dir/file, dir2/file). Plain word pairs such
	// as and/or are filtered by benignRelPair below.
	reRelMultiPath = regexp.MustCompile(pathBoundary + `([\p{L}\p{N}._~+@-]{1,}(?:/[\p{L}\p{N}._~+@-]{1,}){2,})`)
	reRelPairPath  = regexp.MustCompile(pathBoundary + `([\p{L}\p{N}._~+@-]{1,})/([\p{L}\p{N}._~+@-]{1,})`)
	reRelWinPath   = regexp.MustCompile(`[\p{L}\p{N}._~+@-]{1,}\\[\p{L}\p{N}._~+@-]{1,}`)
	// Spaced paths: "/ home / alice / docs", "home / alice",
	// "/ alice / docs", "alice / docs", "alice \ docs",
	// "\\ server \ share", "C : \\ Users \\ alice", "~ / alice",
	// "$ HOME / alice", ".. secret", ". . \ secret". Spaces
	// around the separators must not hide a host path, and
	// two-segment spaced shapes have parity with their unspaced
	// forms (spaced host path, rounds 8-9). Generic spaced
	// shapes are validated in containsSpacedHostPath so prose
	// ("and / or", dates, ratios, media types) does not match.
	reSpacedKnownRoot = regexp.MustCompile(`(?i)(?:^|[^\p{L}\p{N}])(?:/\s*)?(?:home|Users|root|etc|var|tmp|run|proc|sys|dev|mnt|opt|usr|srv|bin|sbin|lib|lib64|boot|media|snap|nix|private|Volumes|Library|data|docstore|workspace|app)(?:\s*/\s*[\p{L}\p{N}._~+-]+){1,}`)
	reSpacedAbsRoot   = regexp.MustCompile(`(?i)(?:^|[^\p{L}\p{N}])/\s+(?:home|Users|root|etc|var|tmp|run|proc|sys|dev|mnt|opt|usr|srv|bin|sbin|lib|lib64|boot|media|snap|nix|private|Volumes|Library|data|docstore|workspace|app)(?:$|[^\p{L}\p{N}])`)
	reSpacedGeneric   = regexp.MustCompile(`(?:^|[^\p{L}\p{N}])/\s*([\p{L}\p{N}._~+-]{1,})\s*/\s*([\p{L}\p{N}._~+-]{1,})(?:\s*/\s*([\p{L}\p{N}._~+-]{1,}))?`)
	reSpacedRelPair   = regexp.MustCompile(`(?:^|[^\p{L}\p{N}])([\p{L}\p{N}._~+-]{1,})(\s*)/(\s*)([\p{L}\p{N}._~+-]{1,})`)
	reSpacedDouble    = regexp.MustCompile(`(?:^|[^\p{L}\p{N}])/\s*/\s*([\p{L}\p{N}._~+-]{1,})(?:\s*/\s*([\p{L}\p{N}._~+-]{1,}))?`)
	reSpacedDriveRoot = regexp.MustCompile(`(?:^|[^\p{L}\p{N}])(?:[A-Za-z]\s*:\s*(?i:Users|Windows|Program|home|root|etc|var|tmp|usr|opt|data|workspace|docstore|Library|Volumes|private|System|Applications)(?:$|[^\p{L}\p{N}])|[A-Z]\s+:\s*[A-Z][\p{L}\p{N}._~+-]+|[A-Z]\s*:\s+[A-Z][\p{L}\p{N}._~+-]+)`)
	reSpacedWinDrive  = regexp.MustCompile(`(?:^|[^\p{L}\p{N}])[A-Za-z]\s*:\s*[/\\]\s*[\p{L}\p{N}._~+-]+(?:\s*[/\\]\s*[\p{L}\p{N}._~+-]+)*`)
	reSpacedUNC       = regexp.MustCompile(`(?:^|[^\p{L}\p{N}])\\\s*\\\s*[\p{L}\p{N}._~+-]+(?:\s*[/\\]\s*[\p{L}\p{N}._~+-]+)*`)
	reSpacedHomeRef   = regexp.MustCompile(`(?:^|[^\p{L}\p{N}])(?:~\s*/\s*[\p{L}\p{N}._~+-]+|\$\s*(?:HOME|PWD|USER|USERPROFILE|APPDATA|LOCALAPPDATA|TEMP|TMP)(?:$|[^\p{L}\p{N}_])|\$\s*\{\s*[A-Za-z_][A-Za-z0-9_]*\s*\}|\$\s*(?i:env)\s*:\s*[A-Za-z_][A-Za-z0-9_]*|%\s*[A-Za-z_][A-Za-z0-9_]*\s*%)`)
	reSpacedDotRel    = regexp.MustCompile(`(?:^|[^\p{L}\p{N}])\.\s*\.(?:\s*[/\\]\s*[\p{L}\p{N}._~+-]+|\s+[\p{L}\p{N}._~+-]+)`)
	reSpacedBackslash = regexp.MustCompile(`[\p{L}\p{N}._~+-]{1,}\s+\\\s*[\p{L}\p{N}._~+-]{1,}(?:\s*\\\s*[\p{L}\p{N}._~+-]+)*|[\p{L}\p{N}._~+-]{1,}\s*\\\s+[\p{L}\p{N}._~+-]{1,}(?:\s*\\\s*[\p{L}\p{N}._~+-]+)*`)

	reSecretMarker = regexp.MustCompile(`(?i)(-----BEGIN\s+[A-Z ]*KEY|bearer\s+[A-Za-z0-9._~+/-]{8,})`)

	// Machine-shaped values that are kept as-is unless they are exactly a
	// sentinel (or embed a long one).
	reStructuralValue = regexp.MustCompile(`^(?:sha256:[0-9a-f]{64}|[0-9a-f]{64}|job_[A-Za-z0-9_-]{8,64}|snap_[A-Za-z0-9_-]{4,64}|artifact://sha256/[0-9a-f]{64}|manifest://job_[A-Za-z0-9_-]{8,64}|[0-9]{4}-[0-9]{2}-[0-9]{2}(?:T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?(?:Z|[+-][0-9]{2}:[0-9]{2}))?|application/(?:pdf|json|zip|octet-stream|vnd\.openxmlformats-officedocument\.[a-z.]{1,64})|image/(?:png|jpeg|webp|tiff|heic|gif|bmp)|text/(?:plain|markdown|csv|html))$`)
	reCurrencyCode    = regexp.MustCompile(`^[A-Z]{3}$`)
	reMediaType       = regexp.MustCompile(`^(?:application|audio|font|image|model|text|video)/[a-z0-9][a-z0-9.+-]{0,100}$`)
)

// pathBoundary is any punctuation/symbol/space (or start): a host path
// glued to prose by ! ? ) ] } . - _ ~ + @ % ^ & * etc. is still a host
// path (B2 round 3). Only a letter/digit directly before the path
// keeps it part of a larger word, and relative-path detectors cover
// that shape separately.
const pathBoundary = "(?:^|[^\\p{L}\\p{N}])"

// longSentinelRunes is the length above which a sentinel is specific enough
// to override the structural-value exemption by substring match.
const longSentinelRunes = 5

// contentKeys are response fields that carry the caller's own document
// content. Newlines are preserved and only offending lines are replaced.
var contentKeys = map[string]bool{
	"text": true, "markdown": true, "rows": true, "headers": true,
	"excerpt": true, "match_preview": true, "value": true,
	"display_value": true, "export_value": true,
}

// Sanitizer enforces B2, C-A2, M-20, and M5 across all worker-returned
// strings. It never substring-replaces a sentinel: a string (or, for
// document content, a line) containing one is replaced whole, so secrets of
// any length are covered. Build it fully before sharing across goroutines.
type Sanitizer struct {
	sentinels []string
	forms     []sentinelForm
}

// sentinelForm precomputes every derived form of a sentinel once at
// registration; recomputing lower/normalized forms per string per
// sentinel was quadratic CPU on worker payloads (round 4).
type sentinelForm struct {
	raw   string
	lower string
	norm  string
	runes int
	// secret marks password/form-field values (as opposed to
	// base host-path terms). Host-generic joint checks are
	// secret-only: generic host strings tiling a host path by
	// coincidence is not a leak, and checking it would refuse
	// every secret-bearing request (round 7).
	secret bool
}

// NewSanitizer builds a Sanitizer from configured host paths, form-field
// keys/values, password_ref names, and resolved secret values (any length).
func NewSanitizer(groups ...[]string) *Sanitizer {
	s := &Sanitizer{}
	s.Add(groups...)
	return s
}

// Add registers additional sensitive strings or host paths.
func (s *Sanitizer) Add(groups ...[]string) {
	s.add(false, groups...)
}

// AddSecretTerms registers password/form-field secret values.
func (s *Sanitizer) AddSecretTerms(groups ...[]string) {
	s.add(true, groups...)
}

func (s *Sanitizer) add(secret bool, groups ...[]string) {
	seen := map[string]bool{}
	for _, existing := range s.sentinels {
		seen[existing] = true
	}
	for _, grp := range groups {
		for _, item := range grp {
			// Register the NFC form: a secret supplied in
			// NFD (a + combining diaeresis) and an NFC echo
			// of it are the same secret (round 13).
			item = nfcString(item)
			if item == "" {
				continue
			}
			if seen[item] {
				// Upgrade an existing base term to secret.
				if secret {
					for i := range s.forms {
						if s.forms[i].raw == item {
							s.forms[i].secret = true
						}
					}
				}
				continue
			}
			seen[item] = true
			s.sentinels = append(s.sentinels, item)
			s.forms = append(s.forms, sentinelForm{
				raw: item, lower: strings.ToLower(item),
				norm: normalizeForSentinel(item), runes: utf8.RuneCountInString(item),
				secret: secret,
			})
		}
	}
}

// AddSecrets registers resolved ephemeral secrets and their ref names.
func (s *Sanitizer) AddSecrets(secrets worker.RequestSecrets) {
	for k, v := range secrets {
		// The ref name is an identifier, not the secret: whole
		// echo is still redacted, but it must not tile host
		// generic strings (r6 = r + 6 from amd64) and refuse
		// every request.
		s.Add([]string{k})
		s.AddSecretTerms([]string{v})
	}
}

// secretForms returns only the password/form-field forms marked
// via AddSecretTerms/AddSecrets. Production paths always mark
// secrets explicitly; a base-only sanitizer (host paths, ref
// names) has no secret to leak through host generic strings, so
// it returns none rather than treating base terms as secrets
// (secretForms comment, round 8).
func (s *Sanitizer) secretForms() []sentinelForm {
	var out []sentinelForm
	for _, f := range s.forms {
		if f.secret {
			out = append(out, f)
		}
	}
	return out
}

// secretOnly is a Sanitizer over secret forms only, for checks
// where base terms are legitimate echoes: the patched
// exported_rel_path is the caller-chosen relative path (itself
// a base sentinel from export_path), so only a whole secret
// inside it is a leak (round 11).
func (s *Sanitizer) secretOnly() *Sanitizer {
	return &Sanitizer{forms: s.secretForms()}
}

// ContainsSecretNormalized is ContainsSentinelNormalized over
// secret forms only.
func (s *Sanitizer) ContainsSecretNormalized(text string) bool {
	norm := normalizeForSentinel(text)
	if norm == "" {
		return false
	}
	for _, f := range s.secretForms() {
		if f.norm != "" && strings.Contains(norm, f.norm) {
			return true
		}
	}
	return false
}

// ExtractFormFieldSentinels collects BOTH keys AND string values from
// whitelisted form-field maps (values, records, field_overrides) at ANY
// length (1+ chars) so B1/B2/C-A2 redaction covers both map keys and short
// values. Also collects raw source/export paths and password_ref names.
func ExtractFormFieldSentinels(tool string, args map[string]any) []string {
	secret, other := ExtractFormFieldSentinelGroups(tool, args)
	return append(secret, other...)
}

// ExtractFormFieldSentinelGroups splits form-field sentinels
// into secret values (form keys/values) and other terms
// (password_ref names, source/export host paths). Only the
// secret group participates in host-generic joint checks.
func ExtractFormFieldSentinelGroups(tool string, args map[string]any) (secret, other []string) {
	var out []string
	var secretOut []string
	var walk func(path []string, key string, node any, inFormMap, inFieldOverrides bool)
	walk = func(path []string, key string, node any, inFormMap, inFieldOverrides bool) {
		if !inFormMap && isFormFieldMapPath(tool, path) {
			inFormMap = true
			// U2.7 C-A2 adjudication: document_pipeline
			// field_overrides are caller-supplied corrections to
			// extracted fields, intended to appear in the job
			// result/manifest. Numeric/money/date values and
			// short generic strings (a total of 1100.55, a
			// merchant of "Shop") cannot be meaningfully secret:
			// as secret sentinels they tile host-generic leaves
			// and refuse the job pre-submit, making total
			// correction unusable. Those values are exempt;
			// distinctive override values and every form_fill /
			// records value remain secret sentinels.
			inFieldOverrides = tool == "document_pipeline" &&
				strings.Join(path, ".") == "overrides.field_overrides"
		}
		switch v := node.(type) {
		case map[string]any:
			for k, val := range v {
				if inFormMap && k != "" &&
					!(inFieldOverrides && reFieldOverrideKey.MatchString(k)) {
					// Plain KV field names (total, merchant,
					// 0.date, ...) are schema vocabulary, not
					// secrets: as base sentinels they redact
					// the worker result's own field_name /
					// steps_total leaves and fail the job
					// off-contract. Arbitrary override keys
					// remain sentinels.
					out = append(out, k)
				}
				next := make([]string, len(path)+1)
				copy(next, path)
				next[len(path)] = k
				walk(next, k, val, inFormMap, inFieldOverrides)
			}
		case []any:
			childKey := ""
			if key == "sources" || key == "inputs" {
				childKey = "source"
			}
			for _, elem := range v {
				next := make([]string, len(path)+1)
				copy(next, path)
				next[len(path)] = "*"
				walk(next, childKey, elem, inFormMap, inFieldOverrides)
			}
		case json.Number:
			if inFormMap && !inFieldOverrides {
				secretOut = append(secretOut, v.String())
			}
		case string:
			if v == "" {
				return
			}
			if inFormMap {
				if !(inFieldOverrides && fieldOverrideValueExempt(v)) {
					secretOut = append(secretOut, v)
				}
				return
			}
			switch key {
			case "password_ref", "owner_password_ref", "export_path":
				out = append(out, v)
			case "source":
				if !reArtifactIDExact.MatchString(strings.TrimSpace(v)) {
					out = append(out, v)
				}
			}
		}
	}
	walk(nil, "", args, false, false)
	return secretOut, out
}

// reFieldOverrideKey matches the receipt-KV field names a
// field_override may target, optionally index-prefixed
// (worker/recipes/core_common.py KV_FIELDS).
var reFieldOverrideKey = regexp.MustCompile(
	`^(?:[0-9]+\.)?(?:merchant|date|currency|subtotal|tax_total|tax_8_pct|tax_10_pct|total|arithmetic_ok|masked_payment_hint|line_items)$`)

// reFieldOverrideNumeric matches values that are plainly a corrected
// amount/quantity/date: digits with optional sign, grouping, decimal,
// currency symbol/code, percent, or an ISO-like date/time. Such a
// field_override value is exempt from secret-sentinel treatment
// (U2.7 C-A2 adjudication above); anything with letters beyond a
// currency code, or a short generic word, is handled by length.
var reFieldOverrideNumeric = regexp.MustCompile(
	`^[+-]?[$€£¥]?[0-9][0-9,._:/ -]*%?$` +
		`|^[+-]?[0-9][0-9,._:/ -]*\s?(?:USD|EUR|GBP|JPY|CNY|HKD|TWD|dollars?|yen|yuan|euros?|pounds?)$` +
		`|^[0-9]{4}[-/][0-9]{1,2}[-/][0-9]{1,2}(?:[T ][0-9]{1,2}:[0-9]{2}(?::[0-9]{2})?)?$`)

// fieldOverrideValueExempt reports whether a field_overrides string
// value is a numeric/money/date correction or a short generic string
// (<= 6 runes, e.g. "Shop") that cannot carry secret entropy and
// would otherwise tile host-generic leaves. Distinctive values stay
// secret sentinels.
func fieldOverrideValueExempt(v string) bool {
	t := strings.TrimSpace(v)
	if t == "" {
		return true
	}
	if reFieldOverrideNumeric.MatchString(t) {
		return true
	}
	return utf8.RuneCountInString(t) <= 6
}

var (
	reUnicodeEscape = regexp.MustCompile(`\\u([0-9a-fA-F]{4})`)
	reUnicodeBrace  = regexp.MustCompile(`\\u\{([0-9a-fA-F]{1,6})\}`)
	reUnicodeLong   = regexp.MustCompile(`\\U([0-9a-fA-F]{8})`)
	reHexEscape     = regexp.MustCompile(`\\x([0-9a-fA-F]{2})`)
	rePctUnicode    = regexp.MustCompile(`(?i)%u([0-9a-f]{4})`)
	reHTMLEntity    = regexp.MustCompile(`(?i)&#(x[0-9a-f]+|[0-9]+);?`)
	reQuotedPrint   = regexp.MustCompile(`=([0-9A-Fa-f]{2})`)
)

// homoglyphFold maps lookalike letters/digits (Cyrillic, Greek,
// Armenian, Cherokee, small caps, modifier letters, accented Latin,
// math alphanumeric, circled/parenthesized/squared/regional forms)
// to their ASCII equivalents, so ghоstscript (Cyrillic o), dоcling,
// ｇｓ, 𝐠𝐬 and /hоme/user cannot bypass policy or path detection
// by spelling (engine homoglyph, round 7). Multi-rune folds
// (ae/oe/ss/ligatures) return a string.
var homoglyphRunes = map[rune]rune{
	// Cyrillic lookalikes.
	'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'у': 'y', 'х': 'x',
	// Lowercase counterparts of the uppercase Cyrillic
	// lookalikes below (small-caps shapes): в к м н т read as
	// b k m h t, so ghosтscript / мineru / нome cannot bypass
	// by case (Cyrillic lowercase homoglyphs, round 8).
	'в': 'b', 'к': 'k', 'м': 'm', 'н': 'h', 'т': 't',
	// г reads as r and п as n (gamma/pi shapes), so
	// ghostscгipt, miпeru and гapidocr_tiny fold to their
	// ASCII spellings; г in the g position (гhostscript)
	// folds to rhostscript, which the engine policy maps
	// back to ghostscript (Cyrillic г/п, round 9).
	'г': 'r', 'п': 'n', 'Г': 'R', 'П': 'N',
	// л reads as n (pi shape, miлeru / tiлy), и as u
	// (minerи), я as r (R shape, яapidocr, ghostscяipt) and
	// π as n (pi shape, miπeru, docliπg). Their other
	// readings (л=l in docлing, и=i in mиneru, π=p in
	// ghostscriπt, г=g in гs) are the alt fold below, checked
	// alongside this primary fold wherever policy or path
	// detection compares a name (homoglyphs, round 10).
	'л': 'n', 'Л': 'N', 'и': 'u', 'И': 'U',
	'я': 'r', 'Я': 'R', 'π': 'n', 'Π': 'N',
	'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M', 'Н': 'H', 'О': 'O',
	'Р': 'P', 'С': 'C', 'Т': 'T', 'Х': 'X', 'і': 'i', 'І': 'I', 'ї': 'i',
	'Ї': 'I', 'є': 'e', 'Є': 'E', 'ј': 'j', 'Ј': 'J', 'ѕ': 's', 'Ѕ': 'S',
	'һ': 'h', 'Һ': 'H', 'ԁ': 'd', 'ԝ': 'w', 'ԛ': 'q',
	// Greek lookalikes.
	'α': 'a', 'β': 'b', 'ε': 'e', 'η': 'n', 'ι': 'i', 'κ': 'k', 'μ': 'u',
	'ν': 'v', 'ο': 'o', 'ρ': 'p', 'τ': 't', 'υ': 'u', 'χ': 'x', 'ω': 'w',
	'Α': 'A', 'Β': 'B', 'Ε': 'E', 'Η': 'H', 'Ι': 'I', 'Κ': 'K', 'Μ': 'M',
	'Ν': 'N', 'Ο': 'O', 'Ρ': 'P', 'Τ': 'T', 'Χ': 'X', 'Ζ': 'Z', 'ϲ': 'c', 'Ϲ': 'C', 'ϳ': 'j',
	// Armenian / Cherokee lookalikes.
	'օ': 'o', 'Օ': 'O', 'ա': 'a', 'ե': 'e', 'ո': 'n', 'ս': 'u', 'ց': 'g',
	'Ꭺ': 'A', 'Ꭼ': 'E', 'Ꭵ': 'i', 'Ꭷ': 'k', 'Ꮇ': 'M', 'Ꮎ': 'O', 'Ꮐ': 'G',
	'Ꮜ': 'U', 'Ꮩ': 'V', 'Ꮪ': 'S', 'Ꮯ': 'C', 'Ꮲ': 'P', 'Ꮦ': 'T', 'Ꮾ': 'B',
	// Small caps.
	'ᴀ': 'a', 'ʙ': 'b', 'ᴄ': 'c', 'ᴅ': 'd', 'ᴇ': 'e', 'ꜰ': 'f', 'ɢ': 'g',
	'ʜ': 'h', 'ɪ': 'i', 'ᴊ': 'j', 'ᴋ': 'k', 'ʟ': 'l', 'ᴍ': 'm', 'ɴ': 'n',
	'ᴏ': 'o', 'ᴘ': 'p', 'ꞯ': 'q', 'ʀ': 'r', 'ꜱ': 's', 'ᴛ': 't', 'ᴜ': 'u',
	'ᴠ': 'v', 'ᴡ': 'w', 'ʏ': 'y', 'ᴢ': 'z',
	// Modifier letters.
	'ᵃ': 'a', 'ᵇ': 'b', 'ᶜ': 'c', 'ᵈ': 'd', 'ᵉ': 'e', 'ᶠ': 'f', 'ᵍ': 'g',
	'ʰ': 'h', 'ⁱ': 'i', 'ʲ': 'j', 'ᵏ': 'k', 'ˡ': 'l', 'ᵐ': 'm', 'ⁿ': 'n',
	'ᵒ': 'o', 'ᵖ': 'p', 'ʳ': 'r', 'ˢ': 's', 'ᵗ': 't', 'ᵘ': 'u', 'ᵛ': 'v',
	'ʷ': 'w', 'ˣ': 'x', 'ʸ': 'y', 'ᶻ': 'z', 'ᴬ': 'A', 'ᴮ': 'B', 'ᴰ': 'D',
	'ᴱ': 'E', 'ᴳ': 'G', 'ᴴ': 'H', 'ᴵ': 'I', 'ᴶ': 'J', 'ᴷ': 'K', 'ᴸ': 'L',
	'ᴹ': 'M', 'ᴺ': 'N', 'ᴼ': 'O', 'ᴾ': 'P', 'ᴿ': 'R', 'ᵀ': 'T', 'ᵁ': 'U',
	'ⱽ': 'V', 'ᵂ': 'W',
	// Accented / stroked Latin.
	'ø': 'o', 'Ø': 'O', 'đ': 'd', 'Đ': 'D', 'ł': 'l', 'Ł': 'L', 'ş': 's',
	'Ş': 'S', 'ğ': 'g', 'Ğ': 'G', 'ı': 'i', 'ŋ': 'n', 'Ŋ': 'N', 'ħ': 'h',
	'Ħ': 'H', 'ŧ': 't', 'Ŧ': 'T', 'ƒ': 'f', 'Ɩ': 'I', 'Ɨ': 'I', 'ƚ': 'l',
	'Ɵ': 'O', 'Ƣ': 'G', 'ƣ': 'g', 'Ƥ': 'P', 'ƥ': 'p', 'Ʀ': 'R', 'ƨ': 's',
	'Ʃ': 'S', 'ƪ': 's', 'ƫ': 't', 'Ƭ': 'T', 'ƭ': 't', 'Ʈ': 'T', 'Ư': 'U',
	'ư': 'u', 'Ʊ': 'U', 'Ʋ': 'V', 'Ƴ': 'Y', 'ƴ': 'y', 'Ƶ': 'Z', 'ƶ': 'z',
	'Ʒ': 'E', 'Ƹ': 'E', 'ƹ': 'e', 'ƺ': 'e', 'ƻ': 'e', 'Ƽ': 'S', 'ƽ': 's',
	'ƾ': 's', 'ƿ': 'w', 'ǀ': 'l', 'ǁ': 'l', 'ǂ': 'c', 'ǃ': 'l',
}

func homoglyphFold(r rune) (string, bool) {
	if v, ok := homoglyphRunes[r]; ok {
		return string(v), true
	}
	switch {
	case r >= 0x0300 && r <= 0x036F:
		return "", true // combining diacritic: dropped
	case r >= 0xFF01 && r <= 0xFF5E:
		return string(r - 0xFF01 + '!'), true
	case r == 0x3000 || r == 0x00A0 || r == 0x1680 ||
		(r >= 0x2000 && r <= 0x200A) || r == 0x202F ||
		r == 0x205F || r == 0x2028 || r == 0x2029 || r == 0x0085:
		// Unicode space separators (NBSP, em/en/thin/narrow
		// spaces, ideographic space, line/paragraph
		// separators, NEL) are spacing around path
		// separators too: "home\u00a0/\u00a0alice" and
		// "C\u2003:\u2003Users" must read as spaced paths,
		// and Go regexp \s is ASCII-only (unicode spaces,
		// round 10).
		return " ", true
	case r >= 0x24B6 && r <= 0x24CF: // circled A-Z
		return string('A' + (r - 0x24B6)), true
	case r >= 0x24D0 && r <= 0x24E9: // circled a-z
		return string('a' + (r - 0x24D0)), true
	case r >= 0x249C && r <= 0x24B5: // parenthesized a-z
		return string('a' + (r - 0x249C)), true
	case r >= 0x2460 && r <= 0x2468: // circled 1-9
		return string('1' + (r - 0x2460)), true
	case r == 0x24EA:
		return "0", true
	case r >= 0x1F130 && r <= 0x1F149: // squared A-Z
		return string('A' + (r - 0x1F130)), true
	case r >= 0x1F150 && r <= 0x1F169: // negative circled A-Z
		return string('A' + (r - 0x1F150)), true
	case r >= 0x1F170 && r <= 0x1F189: // negative squared A-Z
		return string('A' + (r - 0x1F170)), true
	case r >= 0x1F1E6 && r <= 0x1F1FF: // regional indicators
		return string('A' + (r - 0x1F1E6)), true
	case r >= 0x00C0 && r <= 0x00C5:
		return "A", true
	case r >= 0x00C8 && r <= 0x00CB:
		return "E", true
	case r >= 0x00CC && r <= 0x00CF:
		return "I", true
	case r >= 0x00D2 && r <= 0x00D6:
		return "O", true
	case r >= 0x00D9 && r <= 0x00DC:
		return "U", true
	case r >= 0x00E0 && r <= 0x00E5:
		return "a", true
	case r >= 0x00E8 && r <= 0x00EB:
		return "e", true
	case r >= 0x00EC && r <= 0x00EF:
		return "i", true
	case r >= 0x00F2 && r <= 0x00F6:
		return "o", true
	case r >= 0x00F9 && r <= 0x00FC:
		return "u", true
	case r == 0x00C6:
		return "AE", true
	case r == 0x00E6:
		return "ae", true
	case r == 0x0152:
		return "OE", true
	case r == 0x0153:
		return "oe", true
	case r == 0x00DF:
		return "ss", true
	case r == 0x00D0:
		return "D", true
	case r == 0x00F0:
		return "d", true
	case r == 0x00D1:
		return "N", true
	case r == 0x00F1:
		return "n", true
	case r == 0x00C7:
		return "C", true
	case r == 0x00E7:
		return "c", true
	case r == 0x00DD || r == 0x0178:
		return "Y", true
	case r == 0x00FD || r == 0x00FF:
		return "y", true
	case r == 0xFB00:
		return "ff", true
	case r == 0xFB01:
		return "fi", true
	case r == 0xFB02:
		return "fl", true
	case r == 0xFB03:
		return "ffi", true
	case r == 0xFB04:
		return "ffl", true
	case r >= 0x2070 && r <= 0x2079: // superscript digits (2071 is i)
		if r == 0x2071 {
			return "i", true
		}
		if r == 0x2070 {
			return "0", true
		}
		return string('0' + (r - 0x2070)), true
	case r >= 0x2080 && r <= 0x2089: // subscript digits
		return string('0' + (r - 0x2080)), true
	}
	// Math alphanumeric blocks: A-Z, a-z and (some) 0-9 runs.
	type mathBlock struct{ upper, lower, digit rune }
	for _, blk := range []mathBlock{
		{0x1D400, 0x1D41A, 0x1D7CE}, {0x1D434, 0x1D44E, 0},
		{0x1D468, 0x1D482, 0}, {0x1D49C, 0x1D4B6, 0},
		{0x1D4D0, 0x1D4EA, 0}, {0x1D504, 0x1D51E, 0},
		{0x1D538, 0x1D552, 0x1D7D8}, {0x1D56C, 0x1D586, 0},
		{0x1D5A0, 0x1D5BA, 0x1D7E2}, {0x1D5D4, 0x1D5EE, 0x1D7EC},
		{0x1D608, 0x1D622, 0}, {0x1D63C, 0x1D656, 0},
		{0x1D670, 0x1D68A, 0x1D7F6},
	} {
		if r >= blk.upper && r < blk.upper+26 {
			return string('A' + (r - blk.upper)), true
		}
		if r >= blk.lower && r < blk.lower+26 {
			return string('a' + (r - blk.lower)), true
		}
		if blk.digit != 0 && r >= blk.digit && r < blk.digit+10 {
			return string('0' + (r - blk.digit)), true
		}
	}
	return "", false
}

// foldPathObfuscation folds the unicode spellings a worker can hide a
// host path behind into their ASCII equivalents: fullwidth ASCII,
// homoglyph letters, slash/backslash/colon/tilde/dollar/percent/dot
// lookalikes, division and fraction slashes, and zero-width/format/
// bidi characters (which are dropped, so C<ZWSP>:\secret and
// /home<ZWJ>/user read plainly).
// altHomoglyphRunes are the second readings of ambiguous
// lookalikes: г is g in гs/use_гs (r in ghostscгipt), л is l
// in docлing (n in miлeru), и is i in mиneru (u in minerи),
// π is p in ghostscriπt (n in miπeru), and the older Cyrillic
// shape/transliteration pairs (н=n, в=v, с=s, р=r, у=u, х=h)
// likewise. A name is checked under both folds, so neither
// reading can bypass policy or path detection (round 10).
var altHomoglyphRunes = map[rune]rune{
	'г': 'g', 'Г': 'G', 'л': 'l', 'Л': 'L',
	'и': 'i', 'И': 'I', 'π': 'p', 'Π': 'P',
	'н': 'n', 'Н': 'N', 'в': 'v', 'В': 'V',
	'с': 's', 'С': 'S', 'р': 'r', 'Р': 'R',
	'у': 'u', 'У': 'U', 'х': 'h', 'Х': 'H',
}

func foldPathObfuscation(s string) string {
	return foldPathObfuscationMode(s, false, false)
}

// foldPathObfuscationAlt is foldPathObfuscation under the alt
// homoglyph readings above.
func foldPathObfuscationAlt(s string) string {
	return foldPathObfuscationMode(s, true, false)
}

// foldFullwidthOnly folds only fullwidth ASCII (and the
// ideographic space), preserving every other non-ASCII rune:
// ｐäｓｓｗöｒｄ９ reads as pässwörd9, where the full fold
// would also strip ä/ö to a/o and destroy a non-ASCII secret
// spelled with fullwidth letters around its accents (round 12).
func foldFullwidthOnly(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r >= 0xFF01 && r <= 0xFF5E:
			b.WriteRune(r - 0xFF01 + '!')
		case r == 0x3000:
			b.WriteByte(' ')
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// isAccentedLatin reports whether r is an accented/stroked
// Latin letter (ä, ö, é, ø, ł, ...). Such letters are part of
// a non-ASCII secret's spelling, not lookalikes to fold away.
func isAccentedLatin(r rune) bool {
	return (r >= 0x00C0 && r <= 0x00FF && r != 0x00D7 && r != 0x00F7) ||
		(r >= 0x0100 && r <= 0x024F) ||
		(r >= 0x1E00 && r <= 0x1EFF)
}

// foldPreservingAccents folds homoglyph/fullwidth lookalikes
// but preserves accented Latin letters, so рässwörd9 (Cyrillic
// р) reads as pässwörd9 instead of password9 (round 12).
func foldPreservingAccents(s string, alt bool) string {
	return foldPathObfuscationMode(s, alt, true)
}

func foldPathObfuscationMode(s string, alt, preserveAccents bool) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if preserveAccents && isAccentedLatin(r) {
			b.WriteRune(r)
			continue
		}
		if alt {
			if v, ok := altHomoglyphRunes[r]; ok {
				b.WriteRune(v)
				continue
			}
		}
		if folded, ok := homoglyphFold(r); ok {
			b.WriteString(folded)
			continue
		}
		switch {
		case unicode.Is(unicode.Cf, r) || r == 0x00AD || r == 0x180E ||
			(r >= 0x2060 && r <= 0x2064) || (r >= 0x202A && r <= 0x202E) ||
			(r >= 0x2066 && r <= 0x2069):
			// Zero-width / format / bidi controls: dropped.
		default:
			switch r {
			case '／', '∕', '╱', '⧸', '⁄', '÷', '⧶', '⹊', '⼃', 'ﹳ', '﹯', '⟋', '⫻':
				b.WriteByte('/')
			case '＼', '⧵', '╲', '﹨', '∖', '⧷', '⧹', '⟍':
				b.WriteByte('\\')
			case '⫽':
				b.WriteString("//")
			case '⑊':
				b.WriteString(`\\`)
			case '：', '∶', '꞉', '˸', '⦂', '﹕', '։':
				b.WriteByte(':')
			case '～', '﹋', '˜', '∼':
				b.WriteByte('~')
			case '％', '﹪':
				b.WriteByte('%')
			case '＄', '﹩':
				b.WriteByte('$')
			case '。', '․', '﹒', '｡', '·', '・':
				b.WriteByte('.')
			case '｜', '│', '┃', '╎', '╏':
				b.WriteByte('|')
			case '‐', '‑', '‒', '–', '—', '―', '−', '﹣', '－':
				b.WriteByte('-')
			case '‗', '﹍', '＿':
				b.WriteByte('_')
			case '＠', '﹫':
				b.WriteByte('@')
			default:
				b.WriteRune(r)
			}
		}
	}
	return b.String()
}

// stripQPSoftBreaks removes quoted-printable soft line
// breaks (=CRLF, =LF) before decoding, so an encoding split
// by a soft break -- even inside a hex pair --
// rejoins into the whole secret (round 13).
func stripQPSoftBreaks(s string) string {
	if !strings.Contains(s, "=") {
		return s
	}
	s = strings.ReplaceAll(s, "=\r\n", "")
	s = strings.ReplaceAll(s, "=\n", "")
	return s
}

// decodeQuotedPrintableBytes decodes =XX escapes as bytes, so
// a UTF-8 sequence spelled =C3=A4 reads as ä, not as the two
// Latin-1 runes Ã¤ a per-escape rune decode produces. Percent
// decoding (url.PathUnescape) is already byte-based; the
// pre-fold variant retained below is what lets p%C3%A4ssw%C3%B6rd9
// compare equal to a non-ASCII secret (round 12).
func decodeQuotedPrintableBytes(s string) string {
	s = stripQPSoftBreaks(s)
	if !strings.Contains(s, "=") {
		return s
	}
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s); {
		if s[i] == '=' && i+2 < len(s) &&
			isHexDigit(s[i+1]) && isHexDigit(s[i+2]) {
			n, err := strconv.ParseInt(s[i+1:i+3], 16, 32)
			if err == nil {
				b = append(b, byte(n))
				i += 3
				continue
			}
		}
		b = append(b, s[i])
		i++
	}
	return string(b)
}

// decodeHexEscapeBytes is decodeQuotedPrintableBytes for \xXX
// escapes: \xc3\xa4 is the UTF-8 spelling of ä.
func decodeHexEscapeBytes(s string) string {
	if !strings.Contains(s, `\x`) {
		return s
	}
	var b []byte
	last := 0
	for _, loc := range reHexEscape.FindAllStringSubmatchIndex(s, -1) {
		n, err := strconv.ParseInt(s[loc[2]:loc[3]], 16, 32)
		if err != nil {
			continue
		}
		b = append(b, s[last:loc[0]]...)
		b = append(b, byte(n))
		last = loc[1]
	}
	if last == 0 {
		return s
	}
	b = append(b, s[last:]...)
	return string(b)
}

func isHexDigit(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' ||
		c >= 'A' && c <= 'F'
}

// latin1Variant reads each byte as its Latin-1 rune: the
// spelling a lone =E4 / %E4 escape carries when it is not a
// UTF-8 byte sequence.
func latin1Variant(s string) string {
	var b strings.Builder
	b.Grow(len(s) * 2)
	for i := 0; i < len(s); i++ {
		b.WriteRune(rune(s[i]))
	}
	return b.String()
}

// decodePathObfuscation returns s plus bounded decodings of the
// encodings a worker can hide a host path or secret behind:
// percent-encoding (repeated, for multi-encoding), \uXXXX /
// \u{...} / \UXXXXXXXX / \xXX escapes, %uXXXX, HTML entities
// (with or without semicolon), quoted-printable =XX, and the
// unicode folding above. Percent/QP/\xXX decode as bytes, so
// UTF-8 sequences read as their runes, and the pre-fold
// decoded variant plus fullwidth-only and accent-preserving
// folds are retained, so a non-ASCII secret is not folded
// away before comparison (round 12). Scanning every variant
// keeps encoded UNC/file/home/drive paths from slipping past
// detectors written for the plain spelling (host path
// drive/unicode/zero-width/encoding, round 5).
func decodePathObfuscation(s string) []string {
	var variants []string
	seen := map[string]bool{}
	add := func(v string) {
		if v == "" || seen[v] {
			return
		}
		seen[v] = true
		variants = append(variants, v)
		// Retain the NFC twin: a decoding that yields the
		// NFD spelling of a non-ASCII secret (percent/QP/
		// HTML bytes for a + U+0308) must compare equal to
		// the NFC-registered sentinel (round 13).
		if n := nfcString(v); n != v && !seen[n] {
			seen[n] = true
			variants = append(variants, n)
		}
	}
	// addVariants retains v itself (the pre-fold decoded
	// spelling) plus the folds that preserve non-ASCII
	// accents: fullwidth-only and accent-preserving under
	// both homoglyph readings. Without them the full fold
	// turns pässwörd9 into password9 and a non-ASCII secret
	// behind percent/QP/HTML/fullwidth/homoglyph spelling
	// never compares equal (round 12).
	addVariants := func(v string) {
		add(v)
		add(foldFullwidthOnly(v))
		add(foldPreservingAccents(v, false))
		add(foldPreservingAccents(v, true))
	}
	addVariants(s)
	add(foldPathObfuscationAlt(s))
	cur := s
	curSeen := map[string]bool{s: true}
	for i := 0; i < 6; i++ {
		next := foldPathObfuscation(cur)
		next = html.UnescapeString(next)
		next = reHTMLEntity.ReplaceAllStringFunc(next, func(m string) string {
			sub := reHTMLEntity.FindStringSubmatch(m)
			if sub == nil {
				return m
			}
			var n int64
			var err error
			if len(sub[1]) > 0 && (sub[1][0] == 'x' || sub[1][0] == 'X') {
				n, err = strconv.ParseInt(sub[1][1:], 16, 32)
			} else {
				n, err = strconv.ParseInt(sub[1], 10, 32)
			}
			if err != nil || n < 0 || n > 0x10FFFF {
				return m
			}
			return string(rune(n))
		})
		for _, re := range []*regexp.Regexp{reUnicodeBrace, reUnicodeLong, reUnicodeEscape, rePctUnicode} {
			next = re.ReplaceAllStringFunc(next, func(m string) string {
				sub := re.FindStringSubmatch(m)
				if sub == nil {
					return m
				}
				n, err := strconv.ParseInt(sub[1], 16, 32)
				if err != nil || n < 0 || n > 0x10FFFF {
					return m
				}
				return string(rune(n))
			})
		}
		byteDecoded := false
		if hexDecoded := decodeHexEscapeBytes(next); hexDecoded != next {
			byteDecoded = true
			// Keep the per-escape rune reading too:
			// \xe4 alone is ä, not a UTF-8 byte.
			addVariants(reHexEscape.ReplaceAllStringFunc(next, func(m string) string {
				n, err := strconv.ParseInt(m[2:], 16, 32)
				if err != nil {
					return m
				}
				return string(rune(n))
			}))
			next = hexDecoded
		}
		if un, err := url.PathUnescape(next); err == nil && un != next {
			byteDecoded = true
			next = un
		}
		qpInput := stripQPSoftBreaks(next)
		if qpDecoded := decodeQuotedPrintableBytes(qpInput); qpDecoded != next {
			byteDecoded = true
			addVariants(reQuotedPrint.ReplaceAllStringFunc(qpInput, func(m string) string {
				n, err := strconv.ParseInt(m[1:], 16, 32)
				if err != nil {
					return m
				}
				return string(rune(n))
			}))
			next = qpDecoded
		}
		if byteDecoded && !utf8.ValidString(next) {
			// Byte escapes that are not UTF-8 are the
			// Latin-1 spelling (=E4, %E4): retain the
			// raw bytes and progress on the Latin-1
			// reading so its accents survive to compare.
			add(next)
			next = latin1Variant(next)
		}
		// Retain the pre-fold decoded variant before the
		// full fold strips its accents.
		addVariants(next)
		folded := foldPathObfuscation(next)
		add(folded)
		add(foldPathObfuscationAlt(next))
		if folded == cur || curSeen[folded] {
			break
		}
		curSeen[folded] = true
		cur = folded
	}
	if len(variants) == 0 {
		return []string{s}
	}
	return variants
}

// containsStrongHostPath is the detector set for decoded substrings
// of a larger token (glued/suffixed encodings): strong shapes only,
// so printable garbage from a misaligned decode of an ordinary
// word/hash does not false-positive on a weak rel pair or a
// one-character absolute segment.
var (
	reStrongAbsPath = regexp.MustCompile(pathBoundary + `/[\p{L}\p{N}._~%@+$-]{2,}`)
	reStrongRelPair = regexp.MustCompile(pathBoundary + `([\p{L}\p{N}._~+@-]{2,})/([\p{L}\p{N}._~+@-]{2,})`)
	reChunkedHex    = regexp.MustCompile(`(?:[0-9a-fA-F]{2,4}[: \-_./]){2,}[0-9a-fA-F]{2,4}`)
	reChunkedBase64 = regexp.MustCompile(`(?:[A-Za-z0-9+/]{4,}={0,2}[ \t\r\n\-_.:]+)+[A-Za-z0-9+/]{4,}={0,2}`)
	reChunkedBase32 = regexp.MustCompile(`(?:[A-Za-z2-7]{4,}={0,6}[-_.\s:]+)+[A-Za-z2-7]{2,}={0,6}`)
)

func containsStrongHostPath(cleaned string) bool {
	if reFileURI.MatchString(cleaned) || reWinDrivePath.MatchString(cleaned) ||
		reUNCPath.MatchString(cleaned) || reWinRootPath.MatchString(cleaned) ||
		reHomeRefPath.MatchString(cleaned) || reDotRelPath.MatchString(cleaned) ||
		reInternalRelPath.MatchString(cleaned) || reKnownPOSIXRoot.MatchString(cleaned) ||
		reMultiSegPOSIXPath.MatchString(cleaned) || reStrongAbsPath.MatchString(cleaned) ||
		reRelFilePath.MatchString(cleaned) || containsRelMultiPath(cleaned) ||
		containsSpacedHostPath(cleaned) ||
		reRelWinPath.MatchString(cleaned) || reSingleFileName.MatchString(cleaned) {
		return true
	}
	for _, m := range reStrongRelPair.FindAllStringSubmatch(cleaned, -1) {
		if !benignRelPair(m[1], m[2]) {
			return true
		}
	}
	return false
}

// scanDecodedBytes reports whether decoded bytes carry a host path
// in any printable run. Whole-token decodings use the full strict
// detector set; substrings recovered from glued/suffixed tokens
// use strong shapes only. Printable runs are re-scanned for a
// second encoding layer (double base64, base64-of-hex, ...), and
// UTF-16LE/BE text (printable byte + NUL) is folded first.
func scanDecodedBytes(raw []byte, depth int, strongOnly bool) bool {
	if len(raw) == 0 || len(raw) > 16384 {
		return false
	}
	// UTF-16 fold: strip NULs that alternate with printable bytes.
	if bytes.IndexByte(raw, 0) >= 0 {
		var folded []byte
		alt := 0
		for i, b := range raw {
			if b == 0 {
				alt++
				continue
			}
			_ = i
			folded = append(folded, b)
		}
		if alt >= 3 && len(folded) >= 3 && scanDecodedBytes(folded, depth, strongOnly) {
			return true
		}
	}
	start := -1
	flush := func(end int) bool {
		if start < 0 || end-start < 3 {
			// Short encoded path: base32/hex of "/a" decodes to
			// two bytes; whole-token decodings (not strong-only
			// glued scans) still count it (short sensitive
			// names, round 7).
			return !strongOnly && end-start == 2 && raw[start] == '/' &&
				((raw[start+1] >= 'a' && raw[start+1] <= 'z') ||
					(raw[start+1] >= 'A' && raw[start+1] <= 'Z') ||
					(raw[start+1] >= '0' && raw[start+1] <= '9'))
		}
		text := string(raw[start:end])
		if !utf8.ValidString(text) {
			// Trim invalid edge bytes from a misaligned decode.
			text = strings.Trim(text, "\x80\x81\x82\x83\x84\x85\x86\x87\x88\x89\x8a\x8b\x8c\x8d\x8e\x8f\x90\x91\x92\x93\x94\x95\x96\x97\x98\x99\x9a\x9b\x9c\x9d\x9e\x9f\xa0\xa1\xa2\xa3\xa4\xa5\xa6\xa7\xa8\xa9\xaa\xab\xac\xad\xae\xaf\xb0\xb1\xb2\xb3\xb4\xb5\xb6\xb7\xb8\xb9\xba\xbb\xbc\xbd\xbe\xbf\xc0\xc1\xc2\xc3\xc4\xc5\xc6\xc7\xc8\xc9\xca\xcb\xcc\xcd\xce\xcf\xd0\xd1\xd2\xd3\xd4\xd5\xd6\xd7\xd8\xd9\xda\xdb\xdc\xdd\xde\xdf\xe0\xe1\xe2\xe3\xe4\xe5\xe6\xe7\xe8\xe9\xea\xeb\xec\xed\xee\xef\xf0\xf1\xf2\xf3\xf4\xf5\xf6\xf7\xf8\xf9\xfa\xfb\xfc\xfd\xfe\xff")
			if len(text) < 3 || !utf8.ValidString(text) {
				return false
			}
		}
		for _, v := range decodePathObfuscation(text) {
			cleaned := reWebURL.ReplaceAllString(reLogicalURI.ReplaceAllString(v, ""), "")
			if !strings.ContainsAny(cleaned, `/\:.~$%`) {
				continue
			}
			if strongOnly {
				if containsStrongHostPath(cleaned) {
					return true
				}
			} else if matchesPathDetectorsRaw(cleaned) || reSingleFileName.MatchString(cleaned) {
				return true
			}
		}
		// Second encoding layer only when the run actually looks
		// encoded (a long token carrying digits/symbols), so
		// garbage decodings of ordinary words stay cheap.
		if depth < 2 && looksEncoded(text) && containsEncodedHostPathDepth(text, depth+1) {
			return true
		}
		return false
	}
	for i := 0; i < len(raw); i++ {
		b := raw[i]
		printable := (b >= 0x20 && b < 0x7f) || b == '\n' || b == '\t' || b == '\r'
		if b >= 0x80 {
			// Valid UTF-8 sequences are printable; invalid
			// bytes from a misaligned decode break the run
			// instead of poisoning it.
			if r, size := utf8.DecodeRune(raw[i:]); r != utf8.RuneError && size > 1 {
				printable = true
				if start < 0 {
					start = i
				}
				i += size - 1
				continue
			}
		}
		if printable && start < 0 {
			start = i
		}
		if !printable && start >= 0 {
			if flush(i) {
				return true
			}
			start = -1
		}
	}
	if start >= 0 {
		return flush(len(raw))
	}
	return false
}

// looksEncoded reports whether text carries a token that could be
// a second encoding layer: length 8+ with a digit or symbol.
func looksEncoded(text string) bool {
	run, digit := 0, false
	for i := 0; i < len(text); i++ {
		c := text[i]
		if _, ok := base64Sextet(c); ok {
			run++
			if (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '=' || c == '-' || c == '_' {
				digit = true
			}
			if run >= 8 && digit {
				return true
			}
			continue
		}
		run, digit = 0, false
	}
	return false
}

func base64Sextet(c byte) (byte, bool) {
	switch {
	case c >= 'A' && c <= 'Z':
		return c - 'A', true
	case c >= 'a' && c <= 'z':
		return c - 'a' + 26, true
	case c >= '0' && c <= '9':
		return c - '0' + 52, true
	case c == '+' || c == '-':
		return 62, true
	case c == '/' || c == '_':
		return 63, true
	case c == '=':
		return 0, true
	}
	return 0, false
}

// scanBase64Token decodes a base64/base64url token whole (short
// encodings included: L2V0Yw== is /etc) and, for longer tokens, at
// every group alignment, so a glued prefix or suffix
// (xxL2hvbWUvdXNlcg==yy, prefix_..._suffix) cannot hide the path
// (host path short/glued/suffixed encodings, round 6).
func scanBase64Token(tok string, depth int) bool {
	if len(tok) < 4 || len(tok) > 16384 {
		return false
	}
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding, base64.RawStdEncoding,
		base64.URLEncoding, base64.RawURLEncoding,
	} {
		if raw, err := enc.DecodeString(tok); err == nil && scanDecodedBytes(raw, depth, false) {
			return true
		}
	}
	if len(tok) < 8 {
		return false
	}
	if !strings.ContainsAny(tok, "0123456789+/=-_") {
		// Alpha-only long token is an ordinary word; an encoded
		// path core carries digits/symbols from its separators.
		return false
	}
	for residue := 0; residue < 4; residue++ {
		var stream []byte
		for i := residue; i+4 <= len(tok); i += 4 {
			var v [4]byte
			ok := true
			for j := 0; j < 4; j++ {
				sv, sok := base64Sextet(tok[i+j])
				if !sok {
					ok = false
					break
				}
				v[j] = sv
			}
			if !ok {
				break
			}
			pad := 0
			if tok[i+3] == '=' {
				pad++
			}
			if tok[i+2] == '=' {
				pad++
			}
			b := []byte{
				v[0]<<2 | v[1]>>4,
				v[1]<<4 | v[2]>>2,
				v[2]<<6 | v[3],
			}
			stream = append(stream, b[:3-pad]...)
		}
		if scanDecodedBytes(stream, depth, true) {
			return true
		}
	}
	return false
}

// scanHexRun decodes a hex run whole (short encodings included:
// 2f657463 is /etc) and at both parities, so glued hex prefix or
// suffix bytes (dead2f..., 2f...deadbeef) cannot hide the path.
func scanHexRun(tok string, depth int) bool {
	if len(tok) < 4 || len(tok) > 16384 {
		return false
	}
	if len(tok)%2 == 0 {
		if raw, err := hex.DecodeString(tok); err == nil && scanDecodedBytes(raw, depth, false) {
			return true
		}
	}
	if len(tok) < 6 {
		return false
	}
	for offset := 0; offset < 2; offset++ {
		var stream []byte
		for i := offset; i+2 <= len(tok); i += 2 {
			n, err := strconv.ParseUint(tok[i:i+2], 16, 8)
			if err != nil {
				break
			}
			stream = append(stream, byte(n))
		}
		if scanDecodedBytes(stream, depth, true) {
			return true
		}
	}
	return false
}

func base32Value(c byte) (byte, bool) {
	switch {
	case c >= 'A' && c <= 'Z':
		return c - 'A', true
	case c >= 'a' && c <= 'z':
		return c - 'a', true
	case c >= '2' && c <= '7':
		return c - '2' + 26, true
	case c == '=':
		return 0, true
	}
	return 0, false
}

// base32HexValue is the base32hex alphabet (0-9A-V), either case.
func base32HexValue(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'A' && c <= 'V':
		return c - 'A' + 10, true
	case c >= 'a' && c <= 'v':
		return c - 'a' + 10, true
	case c == '=':
		return 0, true
	}
	return 0, false
}

// scanBase32Token decodes a base32/base32hex token whole (short,
// lowercase and padded forms included: MFQWC is a/b, the lowercase
// form of F5UG63LFF52XGZLS is /home/user) and at every group
// alignment for glued/suffixed forms. Whole-token decodings use the
// full detector set when the token actually looks encoded (digit,
// padding, or all-uppercase); a lowercase alpha-only word only
// matches strong shapes, so ordinary prose does not false-positive
// (host path base32 dash/short, round 7).
func scanBase32Token(tok string, depth int) bool {
	if len(tok) < 4 || len(tok) > 16384 {
		return false
	}
	upper := strings.ToUpper(tok)
	looksEncoded := strings.ContainsAny(tok, "0123456789=") || tok == upper
	for _, enc := range []*base32.Encoding{
		base32.StdEncoding, base32.StdEncoding.WithPadding(base32.NoPadding),
		base32.HexEncoding, base32.HexEncoding.WithPadding(base32.NoPadding),
	} {
		if raw, err := enc.DecodeString(upper); err == nil &&
			scanDecodedBytes(raw, depth, !looksEncoded) {
			return true
		}
	}
	if len(tok) < 8 || !strings.ContainsAny(tok, "0123456789=") {
		return false
	}
	for _, value := range []func(byte) (byte, bool){base32Value, base32HexValue} {
		for residue := 0; residue < 8; residue++ {
			var stream []byte
			for i := residue; i+8 <= len(tok); i += 8 {
				var v [8]byte
				ok := true
				for j := 0; j < 8; j++ {
					sv, sok := value(tok[i+j])
					if !sok {
						ok = false
						break
					}
					v[j] = sv
				}
				if !ok {
					break
				}
				pad := 0
				for j := 7; j >= 0 && tok[i+j] == '='; j-- {
					pad++
				}
				b := []byte{
					v[0]<<3 | v[1]>>2,
					v[1]<<6 | v[2]<<1 | v[3]>>4,
					v[3]<<4 | v[4]>>1,
					v[4]<<7 | v[5]<<2 | v[6]>>3,
					v[6]<<5 | v[7],
				}
				n := 5
				switch pad {
				case 1:
					n = 4
				case 3:
					n = 3
				case 4:
					n = 2
				case 6:
					n = 1
				}
				stream = append(stream, b[:n]...)
			}
			if scanDecodedBytes(stream, depth, true) {
				return true
			}
		}
	}
	return false
}

// containsEncodedHostPath decodes base64/base64url/hex/base32
// tokens and reports whether any decodes to text carrying a host
// path, so L2hvbWUvdXNlcg== or 2f686f6d652f... cannot smuggle one
// past the plain-spelling detectors. Short, glued, suffixed,
// chunked and double encodings are covered (round 6); binary
// decodings (hashes) only match on strong printable path shapes.
func containsEncodedHostPath(s string) bool {
	return containsEncodedHostPathDepth(s, 0)
}

func containsEncodedHostPathDepth(s string, depth int) bool {
	if depth > 2 {
		return false
	}
	// Chunked encodings: hex byte/group pairs separated by
	// :/space/dash/underscore/dot/slash, whitespace/dash-separated
	// base64 groups, and dash-separated base32 groups
	// (F5UG-63LF-F52X-GZLS, 2f-68-6f-..., L2hv-bWUv-...).
	// Scanning is bounded by a work budget proportional to
	// the input, not a 16-match cap, so benign chunked groups
	// before a chunked host path cannot starve it (round 14):
	// matches of one regex are non-overlapping, so their
	// total length is at most the input length. A continuous
	// chunk stream longer than the whole-token decode cap
	// (ab cd ef 12 repeated 2500 times before the chunked hex
	// of /home/user) is scanned in sliding sub-run windows
	// of the joined stream, overlapping by half a window, so
	// any encoded path of at most the overlap length lies
	// whole in some window and total window work stays
	// linear in the input (round 15). The same windows cover
	// the interior of a single over-cap token run.
	chunkBudget := 32*len(s) + 1<<16
	scanWindowed := func(joined string, scan func(string, int) bool) bool {
		if len(joined) <= 16384 {
			if chunkBudget < len(joined) {
				return false
			}
			chunkBudget -= len(joined)
			return scan(joined, depth)
		}
		for start := 0; ; start += 4096 {
			end := start + 8192
			if end > len(joined) {
				end = len(joined)
			}
			if chunkBudget < end-start {
				return false
			}
			chunkBudget -= end - start
			if scan(joined[start:end], depth) {
				return true
			}
			if end == len(joined) {
				return false
			}
		}
	}
	sep := strings.NewReplacer(":", "", " ", "", "-", "", "_", "", ".", "", "/", "", "\t", "", "\r", "", "\n", "")
	for _, m := range reChunkedHex.FindAllString(s, -1) {
		if scanWindowed(sep.Replace(m), scanHexRun) {
			return true
		}
	}
	for _, m := range reChunkedBase64.FindAllString(s, -1) {
		chunks := strings.FieldsFunc(m, func(r rune) bool {
			return r == ' ' || r == '\t' || r == '\r' || r == '\n' ||
				r == '-' || r == '_' || r == '.' || r == ':'
		})
		joined := strings.Join(chunks, "")
		ok := len(chunks) >= 2
		for _, c := range chunks {
			if len(c)%4 != 0 {
				ok = false
				break
			}
		}
		// A long stream whose filler chunks are not whole
		// base64 groups still carries the path groups as a
		// contiguous joined substring at some alignment,
		// which the window residue scans recover.
		if (ok || len(joined) > 16384) && scanWindowed(joined, scanBase64Token) {
			return true
		}
	}
	for _, m := range reChunkedBase32.FindAllString(s, -1) {
		if scanWindowed(sep.Replace(m), scanBase32Token) {
			return true
		}
	}
	isB64 := func(c byte) bool {
		_, ok := base64Sextet(c)
		return ok
	}
	isHex := func(c byte) bool {
		return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
	}
	isB32 := func(c byte) bool {
		_, ok := base32Value(c)
		return ok
	}
	isB32Hex := func(c byte) bool {
		_, ok := base32HexValue(c)
		return ok
	}
	scanRuns := func(match func(byte) bool, minLen int, scan func(string, int) bool) bool {
		for i := 0; i < len(s); {
			if !match(s[i]) {
				i++
				continue
			}
			j := i
			for j < len(s) && match(s[j]) {
				j++
			}
			if j-i >= minLen && scanWindowed(s[i:j], scan) {
				return true
			}
			i = j
		}
		return false
	}
	if scanRuns(isB64, 4, scanBase64Token) ||
		scanRuns(isHex, 4, scanHexRun) ||
		scanRuns(isB32, 4, scanBase32Token) {
		return true
	}
	// Base32hex tokens carrying a 0/1/8/9 digit (which the standard
	// alphabet cannot spell) get their own run scan.
	return scanRuns(isB32Hex, 8, func(tok string, d int) bool {
		if !strings.ContainsAny(tok, "0189") {
			return false
		}
		return scanBase32Token(tok, d)
	})
}

// containsSpacedHostPath detects paths with whitespace around
// their separators. A known root or a drive/UNC/home/dot
// prefix is strong at any segment count; a generic spaced
// absolute or relative path needs two segments, none of them
// prose pair words or all numeric (dates, ratios and media
// types stay benign), matching the unspaced relative-pair
// detector (two-segment spaced paths, round 9). Single-char
// segments have parity with their unspaced forms (/ a / b,
// a / b, alice / b, a \\ b), a spaced drive colon names its
// root without a slash (C : Users, C: Users), and a spaced
// double slash is a UNC/POSIX root (// a, / / alice)
// (single-char spaced paths, round 10). Unicode spaces are
// folded to ASCII space before this runs.
func containsSpacedHostPath(cleaned string) bool {
	if reSpacedKnownRoot.MatchString(cleaned) ||
		reSpacedAbsRoot.MatchString(cleaned) ||
		reSpacedWinDrive.MatchString(cleaned) ||
		reSpacedUNC.MatchString(cleaned) ||
		reSpacedHomeRef.MatchString(cleaned) ||
		reSpacedDotRel.MatchString(cleaned) ||
		reSpacedDriveRoot.MatchString(cleaned) ||
		reSpacedBackslash.MatchString(cleaned) {
		return true
	}
	proseWord := func(seg string) bool {
		switch strings.ToLower(seg) {
		case "and", "or", "yes", "no", "true", "false", "input",
			"output", "in", "out", "on", "off", "up", "down",
			"left", "right", "before", "after", "read", "write":
			return true
		}
		return false
	}
	for _, m := range reSpacedDouble.FindAllStringSubmatch(cleaned, -1) {
		if isAllNumericSeg(m[1]) && (m[2] == "" || isAllNumericSeg(m[2])) {
			continue
		}
		if proseWord(m[1]) && m[2] == "" {
			continue
		}
		return true
	}
	for _, m := range reSpacedGeneric.FindAllStringSubmatch(cleaned, -1) {
		allNumeric := true
		benign := false
		for _, seg := range m[1:] {
			if seg == "" {
				continue
			}
			if !isAllNumericSeg(seg) {
				allNumeric = false
			}
			if proseWord(seg) {
				benign = true
			}
		}
		if !allNumeric && !benign {
			return true
		}
	}
	for _, m := range reSpacedRelPair.FindAllStringSubmatch(cleaned, -1) {
		if m[2] == "" && m[3] == "" {
			continue // unspaced pair: containsRelPairPath owns it
		}
		if isAllNumericSeg(m[1]) && isAllNumericSeg(m[4]) {
			continue
		}
		// A prose pair word beside a single-char segment is
		// prose (a / or, and / b); beside a longer segment it
		// is a path segment (alice / out).
		if (proseWord(m[1]) && utf8.RuneCountInString(m[4]) == 1) ||
			(proseWord(m[4]) && utf8.RuneCountInString(m[1]) == 1) {
			continue
		}
		if !benignRelPair(m[1], m[4]) {
			return true
		}
	}
	return false
}

func matchesPathDetectorsRaw(cleaned string) bool {
	return reFileURI.MatchString(cleaned) ||
		reWinDrivePath.MatchString(cleaned) ||
		reUNCPath.MatchString(cleaned) ||
		reWinRootPath.MatchString(cleaned) ||
		reHomeRefPath.MatchString(cleaned) ||
		reDotRelPath.MatchString(cleaned) ||
		reInternalRelPath.MatchString(cleaned) ||
		reKnownPOSIXRoot.MatchString(cleaned) ||
		reMultiSegPOSIXPath.MatchString(cleaned) ||
		reAnyAbsPath.MatchString(cleaned) ||
		reRelFilePath.MatchString(cleaned) ||
		containsRelMultiPath(cleaned) ||
		containsRelPairPath(cleaned) ||
		containsSpacedHostPath(cleaned) ||
		reRelWinPath.MatchString(cleaned)
}

// matchesPathDetectors applies the detectors used for every worker
// string, over the raw text and its bounded decodings.
func matchesPathDetectors(cleaned string) bool {
	for _, v := range decodePathObfuscation(cleaned) {
		if matchesPathDetectorsRaw(v) {
			return true
		}
	}
	return containsEncodedHostPath(cleaned)
}

func isAllNumericSeg(s string) bool {
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return s != ""
}

// containsRelMultiPath matches seg/seg/seg relative paths, excluding
// all-numeric shapes such as dates (2026/12/25).
func containsRelMultiPath(cleaned string) bool {
	for _, m := range reRelMultiPath.FindAllStringSubmatch(cleaned, -1) {
		allNumeric := true
		for _, seg := range strings.Split(m[1], "/") {
			if !isAllNumericSeg(seg) {
				allNumeric = false
				break
			}
		}
		if !allNumeric {
			return true
		}
	}
	return false
}

// benignRelPair reports whether a single-slash word pair is ordinary
// prose or a media type rather than a relative path (and/or, yes/no,
// application/pdf). Anything else shaped seg/seg in worker prose or
// metadata is treated as a relative host path (B2 round 2).
func benignRelPair(a, b string) bool {
	switch strings.ToLower(a) + "/" + strings.ToLower(b) {
	case "and/or", "yes/no", "true/false", "input/output", "in/out", "i/o", "n/a",
		"on/off", "up/down", "left/right", "before/after", "read/write",
		"application/pdf", "application/json", "application/zip",
		"application/octet-stream", "image/png", "image/jpeg",
		"image/webp", "image/tiff", "image/gif", "image/bmp",
		"text/plain", "text/markdown", "text/csv", "text/html":
		return true
	}
	// Media-type shape with a known top-level type is not a path.
	switch strings.ToLower(a) {
	case "application", "audio", "font", "image", "model", "text", "video":
		return reMediaType.MatchString(strings.ToLower(a) + "/" + strings.ToLower(b))
	}
	return false
}

func containsRelPairPath(cleaned string) bool {
	for _, m := range reRelPairPath.FindAllStringSubmatch(cleaned, -1) {
		if isAllNumericSeg(m[1]) && isAllNumericSeg(m[2]) {
			continue
		}
		if !benignRelPair(m[1], m[2]) {
			return true
		}
	}
	return false
}

// ContainsHostPath reports whether worker prose or metadata embeds a host
// filesystem path, relative staged/traversal path, Windows drive/UNC path,
// or file: URI. Web URLs are stripped first: https://host/a/b is a URL,
// not a host path (a sentinel embedded in one is still caught by the
// sentinel check, which runs on the unstripped text).
func ContainsHostPath(s string) bool {
	if s == "" {
		return false
	}
	for _, v := range decodePathObfuscation(s) {
		cleaned := reWebURL.ReplaceAllString(reLogicalURI.ReplaceAllString(v, ""), "")
		if matchesPathDetectorsRaw(cleaned) || reSingleFileName.MatchString(cleaned) {
			return true
		}
	}
	return containsEncodedHostPath(s)
}

func stripControl(s string, keepLines bool) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == utf8.RuneError {
			continue
		}
		if unicode.IsControl(r) {
			switch {
			case keepLines && (r == '\n' || r == '\t'):
				b.WriteRune(r)
			case !keepLines && (r == '\t' || r == '\n' || r == '\r'):
				b.WriteByte(' ')
			}
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func stripControlChars(s string) string {
	return strings.TrimSpace(stripControl(s, false))
}

// nfcString returns the NFC canonical composition of s. An
// NFD spelling of a non-ASCII secret (a + combining diaeresis
// U+0308 for ä) is the same secret as the NFC spelling;
// without composition the combining mark is dropped by
// normalization and the echo reads as a different, unaccented
// string that leaks (round 13). ASCII and already-NFC strings
// return unchanged without allocating.
func nfcString(s string) string {
	if !hasNonASCII(s) || norm.NFC.IsNormalString(s) {
		return s
	}
	return norm.NFC.String(s)
}

// lowerNFC is strings.ToLower over the NFC form, for exact
// sentinel comparisons against possibly-NFD echoes.
func lowerNFC(s string) string {
	return strings.ToLower(nfcString(s))
}

// normalizeForSentinel lowercases, canonically decomposes
// (NFD) and keeps only letters/digits/combining marks, so a
// secret split by spaces, punctuation, slashes or
// zero-width/control characters inside one string still
// matches (B2 round 2), an NFD spelling matches the
// registered NFC form (round 13), and a split leaf whose
// first character is a combining mark composes with the
// preceding fragment in split/joint/host-joint tiling: pa +
// U+0308sswoerd9 tiles pa+U+0308sswo+U+0308rd9, the
// decomposed secret, in every tiling channel at once
// (leading combining mark, round 14). Keeping the mark
// instead of dropping it also keeps accented and unaccented
// spellings distinct, and Hangul syllables decompose to
// their jamo the same way.
func normalizeForSentinel(s string) string {
	lowered := strings.ToLower(s)
	if hasNonASCII(lowered) {
		lowered = norm.NFD.String(lowered)
	}
	var b strings.Builder
	b.Grow(len(lowered))
	for _, r := range lowered {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || unicode.IsMark(r) {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// minNormalizedSentinel is the shortest normalized sentinel length for
// separator-insensitive matching; shorter secrets are matched exactly
// (substring) only, to avoid coincidental collisions.
const minNormalizedSentinel = 4

func (s *Sanitizer) containsSentinel(text string) bool {
	if s.containsSentinelPlain(text) {
		return true
	}
	return s.containsDecodedSentinel(text)
}

func (s *Sanitizer) containsSentinelPlain(text string) bool {
	low := lowerNFC(text)
	norm := ""
	for _, f := range s.forms {
		if strings.Contains(low, f.lower) {
			return true
		}
		if len(f.norm) >= minNormalizedSentinel {
			if norm == "" {
				norm = normalizeForSentinel(text)
			}
			if strings.Contains(norm, f.norm) {
				return true
			}
		}
	}
	return false
}

// containsDecodedSentinel reports whether text carries a whole
// sentinel behind a named encoding: percent-encoding, HTML
// entities, quoted-printable and unicode escapes (decoded by
// decodePathObfuscation, which also folds fullwidth/homoglyph
// spellings under both readings), or a base64/base64url
// (padded or not), hex, or base32/base32hex token (padded or
// not, either case, chunked forms included) whose canonical
// decoding is printable text containing the exact or normalized
// secret. Benign encoded non-secret text decodes to text without
// the secret and passes; ordinary words only match when their
// decoding is printable and actually carries the secret, and a
// short secret (normalized length below minNormalizedSentinel)
// inside a weak-shaped token (a plain lowercase word) must be
// the whole decoding, so coincidental garbage decodings of
// prose do not false-positive (encoded whole secret, round 11).
// Non-ASCII secrets survive decoding via the pre-fold and
// accent-preserving variants, and an encoding glued to a
// structural/separator prefix, one extra token character, or
// a longer token (artifact-id hex suffix) is the same echo
// under bounded substring decoding (round 12).
func (s *Sanitizer) containsDecodedSentinel(text string) bool {
	return s.containsDecodedSentinelMode(text, false)
}

func (s *Sanitizer) containsDecodedSentinelMode(text string, normalized bool) bool {
	if len(s.forms) == 0 || text == "" {
		return false
	}
	variants := []string{text}
	if strings.ContainsAny(text, "%&=\\") || hasNonASCII(text) {
		variants = decodePathObfuscation(text)
		for _, v := range variants {
			if v == text {
				continue
			}
			if normalized {
				if s.containsSentinelNormalizedPlain(v) {
					return true
				}
			} else if s.containsSentinelPlain(v) {
				return true
			}
		}
	}
	seen := map[string]bool{}
	for _, v := range variants {
		if seen[v] {
			continue
		}
		seen[v] = true
		if s.containsEncodedTokenSentinel(v) {
			return true
		}
	}
	return false
}

func hasNonASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return true
		}
	}
	return false
}

func hasNonASCIIBytes(b []byte) bool {
	for _, c := range b {
		if c >= 0x80 {
			return true
		}
	}
	return false
}

// decodedTextSentinel is the sentinel compare over decoded text:
// exact (case-insensitive) or normalized secret as a substring.
// strong marks a token that actually looks encoded (digits,
// padding, alphabet symbols, mixed case, hex); a weak token
// only matches a short secret when the decoding is exactly the
// secret, limiting false positives from prose words that happen
// to decode to printable garbage.
func (s *Sanitizer) decodedTextSentinel(decoded string, strong bool) bool {
	low := lowerNFC(decoded)
	norm := ""
	for _, f := range s.forms {
		exactSub := strings.Contains(low, f.lower)
		normSub := false
		if len(f.norm) >= minNormalizedSentinel {
			if norm == "" {
				norm = normalizeForSentinel(decoded)
			}
			normSub = strings.Contains(norm, f.norm)
		}
		if !exactSub && !normSub {
			continue
		}
		if strong || len(f.norm) >= minNormalizedSentinel ||
			low == f.lower || normalizedExactSpelling(decoded, f) {
			return true
		}
	}
	return false
}

// normalizedExactSpelling reports whether decoded is exactly
// the secret in normalized form. For a short secret the
// separators must be ordinary spelling separators, so garbage
// decodings like "x%+:#" (normalized "x") do not count as an
// exact spelling of a one-character secret.
func normalizedExactSpelling(decoded string, f sentinelForm) bool {
	decoded = nfcString(decoded)
	if f.norm == "" || normalizeForSentinel(decoded) != f.norm {
		return false
	}
	if len(f.norm) >= minNormalizedSentinel {
		return true
	}
	seps := 0
	for _, r := range decoded {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			continue
		}
		if !strings.ContainsRune("._-/ ", r) {
			return false
		}
		seps++
	}
	return seps <= 2
}

func printableDecodedText(raw []byte) (string, bool) {
	if len(raw) == 0 || !utf8.Valid(raw) {
		return "", false
	}
	text := string(raw)
	for _, r := range text {
		if r == '\n' || r == '\t' || r == '\r' {
			continue
		}
		if !unicode.IsPrint(r) {
			return "", false
		}
	}
	return text, true
}

func (s *Sanitizer) minDecodedSentinelBytes() int {
	min := 0
	for _, f := range s.forms {
		// The shortest exact spelling is the shorter of the
		// raw (NFC) and normalized (decomposed, round 14)
		// forms: an accented secret's decomposed norm is
		// longer than its raw bytes, and using it alone
		// would reject encodings of the raw spelling.
		n := len(f.norm)
		if n == 0 || len(f.raw) < n {
			n = len(f.raw)
		}
		if min == 0 || n < min {
			min = n
		}
	}
	return min
}

type decodedCandidate struct {
	text   string
	strong bool
}

// decodeEncodedToken returns the printable canonical decodings
// of one token under hex, base64/base64url and
// base32/base32hex. Canonical re-encoding must reproduce the
// token (modulo base32/hex case), so arbitrary prose words
// whose bytes merely parse do not qualify unless they are the
// exact encoding of their decoding.
func (s *Sanitizer) decodeEncodedToken(tok string) []decodedCandidate {
	min := s.minDecodedSentinelBytes()
	// A nopad encoding of a 1-2 byte secret is only 2-3
	// characters (YQ, YWI, ME, 61); the decoded-length guard
	// keeps short prose words out when every form is longer.
	if min == 0 || len(tok) < 2 || len(tok) > 1<<20 || len(tok)*3/4 < min {
		return nil
	}
	maxRaw := 0
	for _, f := range s.forms {
		if len(f.raw) > maxRaw {
			maxRaw = len(f.raw)
		}
	}
	var out []decodedCandidate
	add := func(raw []byte, strong bool) {
		if len(raw) < min {
			return
		}
		for _, f := range s.forms {
			if equalBytesString(raw, f.raw) {
				out = append(out, decodedCandidate{text: f.raw, strong: true})
				return
			}
		}
		if text, ok := printableDecodedText(raw); ok {
			// An encoding of the NFD bytes decodes to the
			// NFD spelling; compose it so it compares
			// equal to the NFC sentinel (round 13).
			out = append(out, decodedCandidate{text: nfcString(text), strong: strong})
			return
		}
		// Non-printable decoded bytes are an exact spelling
		// only when their NFC composition is the raw
		// sentinel (a control-bearing accented secret in
		// NFD form). That spelling is valid UTF-8, carries
		// non-ASCII bytes and is within a small factor of
		// the raw length; normalizing arbitrary decoded
		// garbage of any length per form was a CPU sink on
		// long filler tokens (round 15).
		if len(raw) <= 2*maxRaw+8 && utf8.Valid(raw) &&
			hasNonASCIIBytes(raw) {
			composed := nfcString(string(raw))
			for _, f := range s.forms {
				if composed == f.raw {
					out = append(out, decodedCandidate{text: f.raw, strong: true})
					return
				}
			}
		}
	}
	hasUpper, hasLower := false, false
	for i := 0; i < len(tok); i++ {
		switch {
		case tok[i] >= 'A' && tok[i] <= 'Z':
			hasUpper = true
		case tok[i] >= 'a' && tok[i] <= 'z':
			hasLower = true
		}
	}
	// Hex (a digit is required: a hex encoding of text always
	// carries digits, a plain a-f word does not qualify).
	if len(tok)%2 == 0 && len(tok) >= 2*min && isHexToken(tok) &&
		strings.ContainsAny(tok, "0123456789") {
		if raw, err := hex.DecodeString(tok); err == nil &&
			strings.EqualFold(hex.EncodeToString(raw), tok) {
			add(raw, true)
		}
	}
	// Base64 / base64url, padded or nopad.
	if len(tok)%4 != 1 && isBase64Token(tok) &&
		!(strings.ContainsAny(tok, "+/") && strings.ContainsAny(tok, "-_")) {
		strong := strings.ContainsAny(tok, "0123456789+/=-_") ||
			(hasUpper && hasLower)
		padded, rawEnc := base64.StdEncoding, base64.RawStdEncoding
		if strings.ContainsAny(tok, "-_") {
			padded, rawEnc = base64.URLEncoding, base64.RawURLEncoding
		}
		if strings.Contains(tok, "=") {
			if raw, err := padded.DecodeString(tok); err == nil &&
				padded.EncodeToString(raw) == tok {
				add(raw, strong)
			}
		} else if raw, err := rawEnc.DecodeString(tok); err == nil &&
			rawEnc.EncodeToString(raw) == tok {
			add(raw, strong)
		}
	}
	// Base32 / base32hex, padded or nopad, either case.
	if isBase32Token(tok) {
		upper := strings.ToUpper(tok)
		strong := strings.ContainsAny(tok, "0123456789=")
		for _, enc := range []*base32.Encoding{base32.StdEncoding, base32.HexEncoding} {
			if strings.Contains(tok, "=") {
				if raw, err := enc.DecodeString(upper); err == nil &&
					enc.EncodeToString(raw) == upper {
					add(raw, strong)
				}
			} else {
				nopad := enc.WithPadding(base32.NoPadding)
				if raw, err := nopad.DecodeString(upper); err == nil &&
					nopad.EncodeToString(raw) == upper {
					add(raw, strong)
				}
			}
		}
	}
	return out
}

func isHexToken(tok string) bool {
	for i := 0; i < len(tok); i++ {
		c := tok[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return len(tok) > 0
}

func isBase64Token(tok string) bool {
	pad := 0
	for i := 0; i < len(tok); i++ {
		c := tok[i]
		switch {
		case c == '=':
			pad++
			if pad > 2 {
				return false
			}
		case pad > 0:
			return false
		case c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' ||
			c >= '0' && c <= '9' || c == '+' || c == '/' || c == '-' || c == '_':
		default:
			return false
		}
	}
	return pad == 0 || len(tok)%4 == 0
}

func isBase32Token(tok string) bool {
	pad := 0
	for i := 0; i < len(tok); i++ {
		c := tok[i]
		switch {
		case c == '=':
			pad++
			if pad > 6 {
				return false
			}
		case pad > 0:
			return false
		case c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' ||
			c >= '0' && c <= '9':
		default:
			return false
		}
	}
	if pad > 0 {
		return len(tok)%8 == 0
	}
	switch len(tok) % 8 {
	case 0, 2, 4, 5, 7:
		return true
	}
	return false
}

func isEncodedTokenByte(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' ||
		c >= '0' && c <= '9' || c == '+' || c == '/' ||
		c == '=' || c == '-' || c == '_'
}

func (s *Sanitizer) encodedTokenSentinel(tok string) bool {
	for _, c := range s.decodeEncodedToken(tok) {
		if len(tok) < 4 {
			// A 2-3 character token is only an encoding
			// when it has an encoded shape (digits,
			// padding, mixed/upper case) and decodes
			// exactly to the secret; a lowercase prose
			// word like "me" is not base32 for "a".
			if !c.strong && tok != strings.ToUpper(tok) &&
				!strings.ContainsAny(tok, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") {
				continue
			}
			low := lowerNFC(c.text)
			for _, f := range s.forms {
				if low == f.lower || normalizedExactSpelling(c.text, f) {
					return true
				}
			}
			continue
		}
		if s.decodedTextSentinel(c.text, c.strong) {
			return true
		}
	}
	return false
}

// exactDecodedSentinelSlow is the reference exact check over
// the general token decoder. The lean exactDecodedSentinel
// below must agree with it; it remains the path for short
// tokens and sentinels whose raw form carries control or
// invalid bytes.
func (s *Sanitizer) exactDecodedSentinelSlow(sub string, requireLong bool) bool {
	for _, c := range s.decodeEncodedToken(sub) {
		if len(sub) < 4 && !c.strong && sub != strings.ToUpper(sub) &&
			!strings.ContainsAny(sub, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") {
			// Same short-token shape guard as
			// encodedTokenSentinel: a lowercase prose
			// word is not an encoding.
			continue
		}
		low := lowerNFC(c.text)
		for _, f := range s.forms {
			if requireLong && len(f.norm) < 4 {
				continue
			}
			if low == f.lower || normalizedExactSpelling(c.text, f) {
				return true
			}
		}
	}
	return false
}

// exactMatchState tracks one sentinel form against a decoded
// candidate spelling: the normalized sequence (letters/digits
// lowercased, separators skipped) and the exact lowercased
// spelling, in parallel. ASCII decoded text is decided
// byte-by-byte with early mismatch, so plausible filler whose
// first decoded byte could start the secret but whose second
// byte cannot (b3b3... base64-decodes to "ov..." for
// "outpdf") costs a prefix check, not a full multi-alphabet
// decode with re-encoding and normalization allocations.
// That constant factor is what lets the substring and
// chunked scans charge plausible candidates their actual
// cost and still scan past arbitrary plausible filler within
// a benign CPU bound (round 15).
type exactMatchState struct {
	form       sentinelForm
	normPos    int
	exactPos   int
	seps       int
	normAlive  bool
	exactAlive bool
	sepBad     bool
}

func (st *exactMatchState) alive() bool { return st.normAlive || st.exactAlive }

func (st *exactMatchState) matched() bool {
	if st.exactAlive && len(st.form.lower) > 0 &&
		st.exactPos == len(st.form.lower) {
		return true
	}
	if !st.normAlive || st.form.norm == "" ||
		st.normPos != len(st.form.norm) {
		return false
	}
	if len(st.form.norm) >= 4 {
		return true
	}
	// Short normalized spelling: ordinary separators only,
	// at most two (normalizedExactSpelling).
	return !st.sepBad && st.seps <= 2
}

func lowerASCIIByte(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		return c + 'a' - 'A'
	}
	return c
}

func isASCIIAlnumByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
		c >= '0' && c <= '9'
}

// feedExactMatchStates advances states over decoded data.
// With final=false the data is a decoded prefix: an
// incomplete trailing rune leaves states alive. fallback
// reports a non-ASCII rune reached with a state still alive:
// ASCII prefix matching cannot decide decomposition, case
// folding or mark ordering there, so the caller decides the
// full decoded text by normalization. A state killed by an
// ASCII prefix stays killed under full normalization, since
// later runes cannot change earlier normalized letters.
func feedExactMatchStates(states []exactMatchState, data []byte, final bool) (alive, fallback bool) {
	for i := 0; i < len(data); {
		c := data[i]
		if c < 0x80 {
			i++
			if c < 0x20 && c != '\n' && c != '\t' && c != '\r' || c == 0x7f {
				// Not printable decoded text; an exact
				// raw spelling with control bytes is
				// routed to the slow path by the caller.
				return false, false
			}
			any := false
			for j := range states {
				st := &states[j]
				if st.normAlive {
					if isASCIIAlnumByte(c) {
						if st.normPos >= len(st.form.norm) ||
							st.form.norm[st.normPos] != lowerASCIIByte(c) {
							st.normAlive = false
						} else {
							st.normPos++
						}
					} else {
						st.seps++
						if c != '.' && c != '_' && c != '-' &&
							c != '/' && c != ' ' {
							st.sepBad = true
						}
					}
				}
				if st.exactAlive {
					if st.exactPos >= len(st.form.lower) ||
						st.form.lower[st.exactPos] != lowerASCIIByte(c) {
						st.exactAlive = false
					} else {
						st.exactPos++
					}
				}
				if st.alive() {
					any = true
				}
			}
			if !any {
				return false, false
			}
			continue
		}
		r, size := utf8.DecodeRune(data[i:])
		if r == utf8.RuneError && size == 1 {
			if !final && !utf8.FullRune(data[i:]) {
				return true, false
			}
			return false, false
		}
		for j := range states {
			if states[j].alive() {
				return true, true
			}
		}
		return false, false
	}
	return true, false
}

func hexNibble(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

// decodeHexExact decodes a canonical hex token into buf. Any
// case is canonical; a digit is required, matching
// decodeEncodedToken (a plain a-f word is not hex text).
func decodeHexExact(sub string, buf []byte, requireDigit bool) ([]byte, bool) {
	if len(sub)%2 != 0 {
		return nil, false
	}
	buf = buf[:0]
	digit := false
	for i := 0; i < len(sub); i += 2 {
		hi, ok1 := hexNibble(sub[i])
		lo, ok2 := hexNibble(sub[i+1])
		if !ok1 || !ok2 {
			return nil, false
		}
		if sub[i] >= '0' && sub[i] <= '9' ||
			sub[i+1] >= '0' && sub[i+1] <= '9' {
			digit = true
		}
		buf = append(buf, hi<<4|lo)
	}
	if requireDigit && !digit {
		return nil, false
	}
	return buf, true
}

// decodeBase64Exact decodes a canonical base64/base64url
// token (padded or nopad, one alphabet family) into buf.
// Canonical means the unused bits of the final character are
// zero, which is exactly what re-encoding equality checked.
func decodeBase64Exact(sub string, buf []byte) ([]byte, bool) {
	if len(sub)%4 == 1 {
		return nil, false
	}
	pad := 0
	for pad < len(sub) && sub[len(sub)-1-pad] == '=' {
		pad++
	}
	if pad > 2 || pad > 0 && len(sub)%4 != 0 {
		return nil, false
	}
	data := sub[:len(sub)-pad]
	if len(data) == 0 {
		return nil, false
	}
	stdFam, urlFam := false, false
	for i := 0; i < len(data); i++ {
		switch c := data[i]; {
		case c == '+' || c == '/':
			stdFam = true
		case c == '-' || c == '_':
			urlFam = true
		case isASCIIAlnumByte(c):
		default:
			return nil, false
		}
	}
	if stdFam && urlFam {
		return nil, false
	}
	last, _ := base64Sextet(data[len(data)-1])
	switch {
	case pad == 2 || pad == 0 && len(data)%4 == 2:
		if last&0x0f != 0 {
			return nil, false
		}
	case pad == 1 || pad == 0 && len(data)%4 == 3:
		if last&0x03 != 0 {
			return nil, false
		}
	}
	buf = buf[:0]
	i := 0
	for ; i+4 <= len(data); i += 4 {
		v0, _ := base64Sextet(data[i])
		v1, _ := base64Sextet(data[i+1])
		v2, _ := base64Sextet(data[i+2])
		v3, _ := base64Sextet(data[i+3])
		buf = append(buf, v0<<2|v1>>4, v1<<4|v2>>2, v2<<6|v3)
	}
	switch len(data) - i {
	case 2:
		v0, _ := base64Sextet(data[i])
		v1, _ := base64Sextet(data[i+1])
		buf = append(buf, v0<<2|v1>>4)
	case 3:
		v0, _ := base64Sextet(data[i])
		v1, _ := base64Sextet(data[i+1])
		v2, _ := base64Sextet(data[i+2])
		buf = append(buf, v0<<2|v1>>4, v1<<4|v2>>2)
	}
	return buf, true
}

// decodeBase32Exact decodes a canonical base32/base32hex
// token (padded or nopad, either case) into buf. Leftover
// accumulator bits are the final character's unused bits and
// must be zero for a canonical encoding.
func decodeBase32Exact(sub string, hexAlphabet bool, buf []byte) ([]byte, bool) {
	pad := 0
	for pad < len(sub) && sub[len(sub)-1-pad] == '=' {
		pad++
	}
	if pad > 0 {
		if len(sub)%8 != 0 {
			return nil, false
		}
		switch pad {
		case 1, 3, 4, 6:
		default:
			return nil, false
		}
	} else {
		switch len(sub) % 8 {
		case 0, 2, 4, 5, 7:
		default:
			return nil, false
		}
	}
	data := sub[:len(sub)-pad]
	if len(data) == 0 {
		return nil, false
	}
	value := base32Value
	if hexAlphabet {
		value = base32HexValue
	}
	buf = buf[:0]
	acc, bits := 0, 0
	for i := 0; i < len(data); i++ {
		if data[i] == '=' {
			return nil, false
		}
		v, ok := value(data[i])
		if !ok {
			return nil, false
		}
		acc = acc<<5 | int(v)
		bits += 5
		if bits >= 8 {
			bits -= 8
			buf = append(buf, byte(acc>>bits))
			acc &= (1 << bits) - 1
		}
	}
	if acc != 0 {
		return nil, false
	}
	return buf, true
}

const (
	exactKindHex = iota
	exactKindBase64
	exactKindBase32
	exactKindBase32Hex
)

func decodeExactCandidate(sub string, kind int, buf []byte) ([]byte, bool) {
	switch kind {
	case exactKindHex:
		return decodeHexExact(sub, buf, true)
	case exactKindBase64:
		return decodeBase64Exact(sub, buf)
	case exactKindBase32:
		return decodeBase32Exact(sub, false, buf)
	default:
		return decodeBase32Exact(sub, true, buf)
	}
}

// decodeExactPrefix decodes the first sixteen characters of
// a longer candidate. Sixteen characters are whole groups in
// every alphabet (8 hex bytes, 12 base64 bytes, 10 base32
// bytes), so the prefix bytes are the candidate's first
// decoded bytes under that alphabet; padding inside the
// prefix of a longer candidate is not canonical in any
// alphabet and rejects it.
func decodeExactPrefix(sub string, kind int, buf []byte) ([]byte, bool) {
	p := sub[:16]
	switch kind {
	case exactKindHex:
		return decodeHexExact(p, buf, false)
	case exactKindBase64:
		if strings.Contains(p, "=") {
			return nil, false
		}
		return decodeBase64Exact(p, buf)
	case exactKindBase32:
		if strings.Contains(p, "=") {
			return nil, false
		}
		return decodeBase32Exact(p, false, buf)
	default:
		if strings.Contains(p, "=") {
			return nil, false
		}
		return decodeBase32Exact(p, true, buf)
	}
}

func equalBytesString(b []byte, s string) bool {
	if len(b) != len(s) {
		return false
	}
	for i := 0; i < len(b); i++ {
		if b[i] != s[i] {
			return false
		}
	}
	return true
}

// exactMatchTemplate builds the initial exact-match states
// for the eligible sentinel forms. ok=false when a form's
// raw spelling carries control or invalid bytes, which the
// lean matcher does not decide; callers use the slow path.
func (s *Sanitizer) exactMatchTemplate(requireLong bool) ([]exactMatchState, bool) {
	var template []exactMatchState
	for _, f := range s.forms {
		if requireLong && len(f.norm) < 4 {
			continue
		}
		if !utf8.ValidString(f.raw) {
			return nil, false
		}
		for i := 0; i < len(f.raw); i++ {
			if c := f.raw[i]; c < 0x20 && c != '\n' && c != '\t' &&
				c != '\r' || c == 0x7f {
				return nil, false
			}
		}
		template = append(template, exactMatchState{
			form: f, normAlive: true, exactAlive: true,
		})
	}
	return template, true
}

// feedExactMatchLimit feeds a decoded prefix rune by rune
// and returns the greatest decoded length a candidate
// starting with this prefix could have and still match:
// the index of the byte that kills every state, or
// aliveThrough when the prefix does not decide (states
// alive at the end, a non-ASCII rune needing full
// normalization, or an incomplete trailing rune). Every
// candidate length at one starting position shares the
// decoded prefix under an alphabet, so one limit decides
// them all: plausible filler whose second decoded byte
// already mismatches skips every candidate length at that
// position instead of decoding each one.
func feedExactMatchLimit(states []exactMatchState, data []byte) (limit int, aliveThrough bool) {
	for i := 0; i < len(data); {
		size := 1
		if data[i] >= 0x80 {
			r, sz := utf8.DecodeRune(data[i:])
			if r == utf8.RuneError && sz == 1 {
				if !utf8.FullRune(data[i:]) {
					return len(data), true
				}
				return i, false
			}
			size = sz
		}
		alive, fallback := feedExactMatchStates(states, data[i:i+size], true)
		if fallback {
			return len(data), true
		}
		if !alive {
			return i, false
		}
		i += size
	}
	return len(data), true
}

// decodedLenLower is a lower bound on the decoded byte
// length of a candidate of encoded length n under one
// alphabet, allowing for maximal padding.
func decodedLenLower(kind, n int) int {
	switch kind {
	case exactKindHex:
		return n / 2
	case exactKindBase64:
		if n%4 == 0 {
			return 3*n/4 - 2
		}
		return 6 * n / 8
	default:
		if n%8 == 0 {
			return 5*n/8 - 4
		}
		return 5 * n / 8
	}
}

// exactDecodedSentinel reports whether sub is one canonical
// encoding (hex/base64/base32, padded or not) decoding
// exactly to a sentinel, in exact or normalized spelling.
// requireLong limits the match to sentinels of at least four
// normalized bytes: an arbitrary substring of a hash that
// happens to spell a two-character secret in hex is
// coincidence, not an echo. The lean decoder agrees with
// exactDecodedSentinelSlow (compared directly in the round
// 15 tests) at a fraction of its cost, which is what makes
// actual-cost charging of plausible candidates affordable.
func (s *Sanitizer) exactDecodedSentinel(sub string, requireLong bool) bool {
	if len(sub) < 4 {
		return s.exactDecodedSentinelSlow(sub, requireLong)
	}
	if len(sub) > 1<<20 {
		return false
	}
	template, ok := s.exactMatchTemplate(requireLong)
	if !ok {
		return s.exactDecodedSentinelSlow(sub, requireLong)
	}
	if len(template) == 0 {
		return false
	}
	minBytes := s.minDecodedSentinelBytes()
	if minBytes == 0 || len(sub)*3/4 < minBytes {
		return false
	}
	var stateBuf [16]exactMatchState
	copyStates := func() []exactMatchState {
		if len(template) <= len(stateBuf) {
			states := stateBuf[:len(template)]
			copy(states, template)
			return states
		}
		return append([]exactMatchState(nil), template...)
	}
	var buf []byte
	for kind := exactKindHex; kind <= exactKindBase32Hex; kind++ {
		if len(sub) > 16 {
			prefix, ok := decodeExactPrefix(sub, kind, buf)
			if !ok {
				continue
			}
			buf = prefix
			if alive, _ := feedExactMatchStates(
				copyStates(), prefix, false); !alive {
				continue
			}
		}
		decoded, ok := decodeExactCandidate(sub, kind, buf)
		if !ok {
			continue
		}
		buf = decoded
		if len(decoded) < minBytes {
			continue
		}
		for _, st := range template {
			if equalBytesString(decoded, st.form.raw) {
				return true
			}
		}
		states := copyStates()
		alive, fallback := feedExactMatchStates(states, decoded, true)
		if fallback {
			if text, printable := printableDecodedText(decoded); printable {
				low := lowerNFC(text)
				for _, st := range template {
					if low == st.form.lower ||
						normalizedExactSpelling(text, st.form) {
						return true
					}
				}
			}
			continue
		}
		if !alive {
			continue
		}
		for j := range states {
			if states[j].matched() {
				return true
			}
		}
	}
	return false
}

// gluedCandidateLengths is the set of encoded lengths a whole
// sentinel can take (hex, base64 padded/raw, base32
// padded/raw), for every decoded byte length between the
// normalized and raw forms plus two separator bytes. Every
// length between the bounds participates, not just the
// endpoints: a mixed NFC/NFD spelling of a many-accent
// secret (some ä precomposed at two bytes, some decomposed
// at three) has a byte length strictly between the raw and
// normalized lengths, and its hex form as an artifact-id
// suffix is the same echo (mixed NFC/NFD lengths, round
// 15). Only sentinels of at least four normalized bytes
// participate in arbitrary substring decoding.
func (s *Sanitizer) gluedCandidateLengths() []int {
	set := map[int]bool{}
	for _, f := range s.forms {
		if len(f.norm) < 4 {
			continue
		}
		lo, hi := len(f.norm), len(f.raw)
		if lo > hi {
			lo, hi = hi, lo
		}
		hi += 2
		for n := lo; n <= hi; n++ {
			if n < 4 {
				continue
			}
			set[2*n] = true
			set[((n+2)/3)*4] = true
			set[(8*n+5)/6] = true
			set[((n+4)/5)*8] = true
			set[(8*n+4)/5] = true
		}
	}
	lengths := make([]int, 0, len(set))
	for n := range set {
		lengths = append(lengths, n)
	}
	sort.Ints(lengths)
	return lengths
}

// structuralGluedPrefixes are the machine-id prefixes an
// encoded secret can hide behind inside one token or leaf:
// job_b3V0cGRm, snap_b3V0cGRm and sha256:b3V0cGRm all carry
// the base64 of "outpdf" as their remainder (round 12).
var structuralGluedPrefixes = []string{"job_", "snap_", "sha256:"}

// encodedTokenRanges returns the [start,end) ranges of the
// encoded-alphabet tokens in text of at least minLen bytes.
func encodedTokenRanges(text string, minLen int) [][2]int {
	var ranges [][2]int
	for i := 0; i < len(text); {
		if !isEncodedTokenByte(text[i]) {
			i++
			continue
		}
		j := i
		for j < len(text) && isEncodedTokenByte(text[j]) {
			j++
		}
		if j-i >= minLen {
			ranges = append(ranges, [2]int{i, j})
		}
		i = j
	}
	return ranges
}

// cheapGluedEncodedTokenSentinel reports whether tok carries
// an encoded whole secret glued to other token characters by
// one of the cheap, fixed shapes: a structural prefix
// (job_/snap_/sha256:), a separator prefix at any separator
// position up to 32 (prefix-b3V0cGRm, a_b_c-b3V0cGRm,
// my_prefix-b3V0cGRm; round 14), a separator suffix, one
// extra character on either side (xb3V0cGRm, b3V0cGRmx), or
// an exact encoding as the token's prefix or suffix at a
// candidate encoded length (the artifact-id hex suffix
// sha256:<52 hex>6f7574706466; round 14). These checks are
// exempt from the arbitrary-substring budget and run over
// every token before any substring decoding, so a long
// filler token earlier in the text cannot starve them by
// exhausting the budget first (budget starvation, rounds
// 13-14). Their cost is a bounded number of
// whole-remainder decodings per token, linear in the input
// size.
func (s *Sanitizer) cheapGluedEncodedTokenSentinel(tok string, lengths []int) bool {
	if len(tok) < 3 || len(s.forms) == 0 {
		return false
	}
	// tried dedups the few strip candidates (the structural
	// and separator remainders of job_... are the same range).
	var tried [][2]int
	try := func(start, end int, exact bool) bool {
		if start < 0 || end > len(tok) || end-start < 2 {
			return false
		}
		for _, r := range tried {
			if r[0] == start && r[1] == end {
				return false
			}
		}
		tried = append(tried, [2]int{start, end})
		if exact {
			return s.exactDecodedSentinel(tok[start:end], false)
		}
		return s.encodedTokenSentinel(tok[start:end])
	}
	// Structural and separator prefixes: the remainder is
	// checked as a whole encoding, surrounding decoded text
	// included, exactly like an unglued token.
	lower := strings.ToLower(tok)
	for _, prefix := range structuralGluedPrefixes {
		if !strings.HasPrefix(lower, prefix) || len(tok) <= len(prefix) {
			continue
		}
		if try(len(prefix), len(tok), false) {
			return true
		}
		// Separator positions inside the structural
		// remainder (job_my_prefix-b3V0cGRm, and a long
		// remainder prefix whose separator sits past
		// position 32 of the whole token).
		for idx := len(prefix) + 1; idx < len(tok) && idx-len(prefix) <= 32; idx++ {
			if (tok[idx] == '-' || tok[idx] == '_') && try(idx+1, len(tok), false) {
				return true
			}
		}
	}
	// Every separator position up to 32, not just the first:
	// a_b_c-b3V0cGRm and my_prefix-b3V0cGRm hide the encoding
	// behind the last separator, and trying only the first
	// remainder (b_c-b3V0cGRm) decodes to garbage (round 14).
	for idx := 1; idx < len(tok) && idx <= 32; idx++ {
		if (tok[idx] == '-' || tok[idx] == '_') && try(idx+1, len(tok), false) {
			return true
		}
	}
	// Separator suffixes symmetrically (b3V0cGRm-my_suffix).
	for idx := len(tok) - 1; idx > 0 && len(tok)-idx <= 32; idx-- {
		if (tok[idx] == '-' || tok[idx] == '_') && try(0, idx, false) {
			return true
		}
	}
	// One character of glue on either side (or both): the
	// stripped token must decode exactly to the secret.
	for _, r := range [][2]int{{1, len(tok)}, {0, len(tok) - 1}, {1, len(tok) - 1}} {
		if try(r[0], r[1], true) {
			return true
		}
	}
	// Exact encoding as the token prefix or suffix at a
	// candidate encoded length: the artifact-id hex suffix
	// (sha256:<52 hex>6f7574706466) is a cheap fixed-shape
	// check, not arbitrary-substring work, so filler tokens
	// cannot starve it (round 14).
	for _, n := range lengths {
		if n < 6 || n >= len(tok) {
			continue
		}
		if try(0, n, true) || try(len(tok)-n, len(tok), true) {
			return true
		}
	}
	return false
}

// substringBudget is the global CPU cap for one
// arbitrary-substring pass, charged by the work actually
// done: a candidate substring costs a constant for the
// O(1) alphabet/prefix prefilter, plus its actual candidate
// cost (proportional to the candidate length) when the
// prefilter passes and the lean exact decode runs. A flat
// per-plausible charge starved the scan: twelve b3*4096
// filler tokens, every other substring of which is
// plausible for "outpdf", drained a fixed global pool
// before a later substring secret, and plausible filler
// inside a job_ token exhausted that token's budget before
// its interior secret (round 15). Each token instead gets
// a fair share proportional to its length and the candidate
// lengths, structural tokens scan first, and the global cap
// scales with the input size, so the full scan of every
// token fits by construction and total work stays linear
// in the input at the candidate-length constant.
type substringBudget struct {
	remaining int
}

func (b *substringBudget) charge(n int) bool {
	if b.remaining < n {
		b.remaining = 0
		return false
	}
	b.remaining -= n
	return true
}

// candidateCost is the actual-cost charge for one plausible
// candidate of encoded length n: the lean exact decode is
// linear in n with early prefix rejection.
func candidateCost(n int) int { return 8 + 4*n }

// candidateScanPerChar is the worst-case substring-scan
// charge per input character: every candidate length tried
// at every position, every candidate plausible, plus slack
// for the alphabet prefix counts.
func candidateScanPerChar(lengths []int) int {
	perChar := 16
	for _, n := range lengths {
		perChar += candidateCost(n)
		if perChar > 1<<40 {
			return 1 << 40
		}
	}
	return perChar
}

// mulCap multiplies with saturation, so budget arithmetic
// for an extreme sentinel or input cannot overflow into a
// negative cap that starves the scan it sizes.
func mulCap(a, b int) int {
	if a > 0 && b > (1<<62)/a {
		return 1 << 62
	}
	return a * b
}

// substringBudgetFor sizes the global cap to the input: the
// full candidate scan of every token in text fits, so
// filler tokens cannot starve a later token, while total
// charged work remains a constant multiple of the input.
func substringBudgetFor(textLen int, lengths []int) *substringBudget {
	return &substringBudget{
		remaining: 1<<20 + mulCap(textLen, candidateScanPerChar(lengths)),
	}
}

// chunkedBudgetFor sizes the chunked-encoding work budget
// to the input and candidate lengths: window starts are at
// most one per three input characters (shortest chunk plus
// separator) in each of the three chunk regex passes, each
// window charged its actual candidate cost, plus the
// whole/run joins charged by joined length.
func chunkedBudgetFor(textLen int, lengths []int) int {
	return 1<<16 + mulCap(textLen, 256+2*candidateScanPerChar(lengths))
}

// decodedFirstBytes is the set of first bytes an exact
// decoded spelling of a sentinel can start with: raw, lower,
// upper, normalized and decomposed spellings, plus the
// ordinary spelling separators a normalized spelling may
// lead with. It prefilters arbitrary-substring candidates:
// a substring whose every alphabet decoding starts with a
// byte outside this set cannot decode exactly to the
// secret, so filler tokens cost a prefix check per
// candidate instead of three decodings (round 14).
func (s *Sanitizer) decodedFirstBytes() [256]bool {
	var set [256]bool
	for _, c := range []byte{'.', '_', '-', '/', ' '} {
		set[c] = true
	}
	for _, f := range s.forms {
		if len(f.norm) < 4 {
			continue
		}
		for _, str := range []string{
			f.raw, f.lower, strings.ToUpper(f.raw),
			f.norm, strings.ToUpper(f.norm),
			norm.NFD.String(f.raw), norm.NFD.String(f.lower),
		} {
			if str != "" {
				set[str[0]] = true
			}
		}
	}
	return set
}

// plausibleDecodedPrefix reports whether sub could decode
// exactly to a sentinel under hex, base64/base64url or
// base32/base32hex, judged by the first decoded byte only.
// It is conservative: any alphabet reading whose first byte
// is a possible spelling start passes to the full exact
// decode, and short candidates always pass.
func plausibleDecodedPrefix(sub string, first *[256]bool) bool {
	if len(sub) < 2 {
		return true
	}
	if len(sub)%2 == 0 && isHexToken(sub) &&
		strings.ContainsAny(sub, "0123456789") {
		if v, err := strconv.ParseUint(sub[:2], 16, 8); err == nil && first[byte(v)] {
			return true
		}
	}
	if len(sub)%4 != 1 && isBase64Token(sub) && sub[0] != '=' && sub[1] != '=' {
		v0, ok0 := base64Sextet(sub[0])
		v1, ok1 := base64Sextet(sub[1])
		if ok0 && ok1 && first[v0<<2|v1>>4] {
			return true
		}
	}
	if isBase32Token(sub) && sub[0] != '=' && sub[1] != '=' {
		for _, value := range []func(byte) (byte, bool){base32Value, base32HexValue} {
			v0, ok0 := value(sub[0])
			v1, ok1 := value(sub[1])
			if ok0 && ok1 && first[v0<<3|v1>>2] {
				return true
			}
		}
	}
	return false
}

// substringGluedEncodedTokenSentinel reports whether an exact
// encoding of a whole secret sits as an arbitrary substring
// of tok. This is the expensive pass: it runs only after the
// cheap structural/separator/strip-one/prefix/suffix checks
// have covered every token. Plausible candidates are charged
// their actual candidate cost against a per-token fair share
// proportional to the token length and candidate lengths,
// under a global cap scaled to the input, so plausible
// filler -- in earlier tokens or inside this token ahead of
// a structural interior secret -- cannot starve the scan
// (rounds 12-15). Candidate alphabet validity is O(1) from
// prefix counts, the first-decoded-byte prefilter keeps
// implausible positions at a constant charge, and one
// decoded-prefix limit per starting position and alphabet
// skips every candidate length whose spelling would include
// the byte that already mismatches, so repetitive plausible
// filler costs a prefix check per position rather than a
// decode per candidate length. Tokens of any length scan in
// blocks of starting positions, so a secret in the interior
// of a long job_ token is reached without an unbounded
// prefix-count allocation. Repeated plausible substrings
// reuse the exact result from the pass cache. Arbitrary
// substrings must decode exactly to a sentinel of at least
// four normalized bytes.
func (s *Sanitizer) substringGluedEncodedTokenSentinel(tok string, lengths []int, budget *substringBudget, first *[256]bool, cache map[string]bool) bool {
	if len(tok) < 3 || len(s.forms) == 0 {
		return false
	}
	var usable []int
	maxN, minN := 0, 0
	for _, n := range lengths {
		if n >= 6 && n < len(tok) {
			usable = append(usable, n)
			if n > maxN {
				maxN = n
			}
			if minN == 0 || n < minN {
				minN = n
			}
		}
	}
	if len(usable) == 0 {
		return false
	}
	// Fair share: the full candidate scan of this token,
	// every candidate plausible, plus prefix-count work.
	// The scan charges the per-character candidate cost
	// once per starting position, which bounds the
	// candidate work at that position.
	perStart := candidateScanPerChar(usable)
	tokenWork := 1<<16 + mulCap(len(tok), perStart)
	countsWork := mulCap(5, len(tok)+mulCap(len(tok)/8192+1, maxN))
	if tokenWork < countsWork || !budget.charge(countsWork) {
		return false
	}
	tokenWork -= countsWork
	template, templateOK := s.exactMatchTemplate(true)
	if len(template) == 0 {
		templateOK = false
	}
	// Shortest decoded spelling each alphabet could produce
	// at a usable candidate length; a prefix limit below it
	// kills that alphabet at the position outright.
	minDecoded := [4]int{1 << 30, 1 << 30, 1 << 30, 1 << 30}
	for _, n := range usable {
		if n%2 == 0 && n/2 < minDecoded[exactKindHex] {
			minDecoded[exactKindHex] = n / 2
		}
		if n%4 != 1 {
			if m := decodedLenLower(exactKindBase64, n); m < minDecoded[exactKindBase64] {
				minDecoded[exactKindBase64] = m
			}
		}
		switch n % 8 {
		case 0, 2, 4, 5, 7:
			m := decodedLenLower(exactKindBase32, n)
			if m < minDecoded[exactKindBase32] {
				minDecoded[exactKindBase32] = m
			}
			if m < minDecoded[exactKindBase32Hex] {
				minDecoded[exactKindBase32Hex] = m
			}
		}
	}
	var stateBuf [16]exactMatchState
	copyStates := func() []exactMatchState {
		if len(template) <= len(stateBuf) {
			states := stateBuf[:len(template)]
			copy(states, template)
			return states
		}
		return append([]exactMatchState(nil), template...)
	}
	var buf []byte
	lastStart := len(tok) - minN + 1
	for blockStart := 0; blockStart < lastStart; blockStart += 8192 {
		blockEnd := blockStart + 8192
		if blockEnd > lastStart {
			blockEnd = lastStart
		}
		segEnd := blockEnd + maxN
		if segEnd > len(tok) {
			segEnd = len(tok)
		}
		seg := tok[blockStart:segEnd]
		// Alphabet prefix counts over the block segment:
		// hex, digit, base64, base32 (alphanumeric) and
		// padding characters.
		stride := len(seg) + 1
		counts := make([]int32, 5*stride)
		for i := 0; i < len(seg); i++ {
			for k := 0; k < 5; k++ {
				counts[k*stride+i+1] = counts[k*stride+i]
			}
			c := seg[i]
			switch {
			case c >= '0' && c <= '9':
				counts[i+1]++
				counts[stride+i+1]++
				counts[2*stride+i+1]++
				counts[3*stride+i+1]++
			case c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F':
				counts[i+1]++
				counts[2*stride+i+1]++
				counts[3*stride+i+1]++
			case c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z':
				counts[2*stride+i+1]++
				counts[3*stride+i+1]++
			case c == '+' || c == '/' || c == '-' || c == '_':
				counts[2*stride+i+1]++
			case c == '=':
				counts[4*stride+i+1]++
			}
		}
		count := func(k, start, end int) int {
			return int(counts[k*stride+end] - counts[k*stride+start])
		}
		plausibleAt := func(start, n int) bool {
			end := start + n
			if count(4, start, end) > 0 {
				// Padding placement rules are the full
				// token checks' business; padded
				// candidates are rare in filler.
				return plausibleDecodedPrefix(seg[start:end], first)
			}
			if n%2 == 0 && count(0, start, end) == n && count(1, start, end) > 0 {
				if v, err := strconv.ParseUint(seg[start:start+2], 16, 8); err == nil && first[byte(v)] {
					return true
				}
			}
			if n%4 != 1 && count(2, start, end) == n {
				v0, ok0 := base64Sextet(seg[start])
				v1, ok1 := base64Sextet(seg[start+1])
				if ok0 && ok1 && first[v0<<2|v1>>4] {
					return true
				}
			}
			switch n % 8 {
			case 0, 2, 4, 5, 7:
				if count(3, start, end) == n {
					for _, value := range []func(byte) (byte, bool){base32Value, base32HexValue} {
						v0, ok0 := value(seg[start])
						v1, ok1 := value(seg[start+1])
						if ok0 && ok1 && first[v0<<3|v1>>2] {
							return true
						}
					}
				}
			}
			return false
		}
		for start := blockStart; start < blockEnd; start++ {
			if tokenWork < perStart || !budget.charge(perStart) {
				return false
			}
			tokenWork -= perStart
			// Alphabets whose first decoded byte could
			// start a spelling at this position. No
			// plausible alphabet means no candidate
			// length here passes the prefilter.
			var kindPlausible [4]bool
			c0, c1 := tok[start], tok[start+1]
			if hi, ok1 := hexNibble(c0); ok1 {
				if lo, ok2 := hexNibble(c1); ok2 && first[hi<<4|lo] {
					kindPlausible[exactKindHex] = true
				}
			}
			if c0 != '=' && c1 != '=' {
				if v0, ok0 := base64Sextet(c0); ok0 {
					if v1, ok1 := base64Sextet(c1); ok1 && first[v0<<2|v1>>4] {
						kindPlausible[exactKindBase64] = true
					}
				}
				for _, kv := range []struct {
					kind  int
					value func(byte) (byte, bool)
				}{
					{exactKindBase32, base32Value},
					{exactKindBase32Hex, base32HexValue},
				} {
					if v0, ok0 := kv.value(c0); ok0 {
						if v1, ok1 := kv.value(c1); ok1 && first[v0<<3|v1>>2] {
							kindPlausible[kv.kind] = true
						}
					}
				}
			}
			anyPlausible := false
			for _, p := range kindPlausible {
				anyPlausible = anyPlausible || p
			}
			if !anyPlausible {
				continue
			}
			// Decoded-prefix limit per plausible alphabet:
			// candidates whose decoded spelling would
			// include the killing byte cannot match.
			var limits [4]int
			allDead := templateOK
			if templateOK {
				for kind := exactKindHex; kind <= exactKindBase32Hex; kind++ {
					limits[kind] = 1 << 30
					if !kindPlausible[kind] {
						continue
					}
					if start+16 <= len(tok) {
						if prefix, ok := decodeExactPrefix(tok[start:start+16], kind, buf); ok {
							buf = prefix
							if limit, aliveThrough := feedExactMatchLimit(copyStates(), prefix); !aliveThrough {
								limits[kind] = limit
							}
						}
					}
					if limits[kind] >= minDecoded[kind] {
						allDead = false
					}
				}
				if allDead {
					continue
				}
			}
			for _, n := range usable {
				if start+n > len(tok) {
					continue
				}
				if !plausibleAt(start-blockStart, n) {
					continue
				}
				if templateOK {
					dead := true
					for kind := exactKindHex; kind <= exactKindBase32Hex; kind++ {
						if kindPlausible[kind] &&
							decodedLenLower(kind, n) <= limits[kind] {
							dead = false
							break
						}
					}
					if dead {
						continue
					}
				}
				sub := tok[start : start+n]
				if hit, ok := cache[sub]; ok {
					if hit {
						return true
					}
					continue
				}
				hit := s.exactDecodedSentinel(sub, true)
				if len(cache) < 65536 {
					cache[sub] = hit
				}
				if hit {
					return true
				}
			}
		}
	}
	return false
}

// isStructuralToken reports whether a token range is
// machine-id shaped: a job_/snap_ token, a token behind a
// sha256: prefix, or an artifact-length hex token.
// Structural tokens scan first in the substring pass, so a
// secret in an artifact-shaped token is found before filler
// tokens spend the global work cap (round 14).
func isStructuralToken(text string, r [2]int) bool {
	tok := text[r[0]:r[1]]
	for _, prefix := range []string{"job_", "snap_"} {
		if len(tok) >= len(prefix) && strings.EqualFold(tok[:len(prefix)], prefix) {
			return true
		}
	}
	if r[0] >= len("sha256:") &&
		strings.EqualFold(text[r[0]-len("sha256:"):r[0]], "sha256:") {
		return true
	}
	return len(tok) == 64 && isHexToken(tok)
}

// substringEncodedPass runs the arbitrary-substring pass
// over every token range, structural tokens first, each
// token under its fair-share budget and all of them under
// the input-scaled global cap (rounds 14-15). The exact
// result cache is shared across tokens in the pass, so
// repetitive plausible filler decodes each distinct
// substring once.
func (s *Sanitizer) substringEncodedPass(text string, ranges [][2]int, lengths []int, budget *substringBudget) bool {
	if len(lengths) == 0 {
		return false
	}
	first := s.decodedFirstBytes()
	cache := map[string]bool{}
	for _, structural := range []bool{true, false} {
		for _, r := range ranges {
			if isStructuralToken(text, r) != structural {
				continue
			}
			if s.substringGluedEncodedTokenSentinel(text[r[0]:r[1]], lengths, budget, &first, cache) {
				return true
			}
			if budget.remaining <= 0 {
				return false
			}
		}
	}
	return false
}

// gluedEncodedTextSentinel checks every token in text for a
// glued encoded secret, plus a structural prefix glued to
// the whole text (sha256:b3V0cGRm, whose colon splits the
// token; sha256:my_prefix-b3V0cGRm and the artifact-id hex
// suffix behind sha256: are cheap checks on the remainder).
// The cheap pass covers all tokens before the budgeted
// arbitrary-substring pass, so filler cannot starve it
// (rounds 13-14).
func (s *Sanitizer) gluedEncodedTextSentinel(text string, lengths []int, budget *substringBudget) bool {
	lower := strings.ToLower(text)
	for _, prefix := range structuralGluedPrefixes {
		if strings.HasPrefix(lower, prefix) && len(text) > len(prefix) {
			remainder := text[len(prefix):]
			if s.encodedTokenSentinel(remainder) ||
				s.cheapGluedEncodedTokenSentinel(remainder, lengths) {
				return true
			}
		}
	}
	ranges := encodedTokenRanges(text, 3)
	for _, r := range ranges {
		if s.cheapGluedEncodedTokenSentinel(text[r[0]:r[1]], lengths) {
			return true
		}
	}
	return s.substringEncodedPass(text, ranges, lengths, budget)
}

// chunkedEncodedSentinel joins chunked encoding groups. The
// chunk regexes also swallow neighbouring prose words
// ("token cGFz c3dv ..."), so besides the whole match it tries
// maximal equal-length group runs (the shape chunked encodings
// actually take), with one group dropped from either end for a
// same-length prose word glued to the run, and a shorter final
// group attached. Every join charges its actual cost to the
// work budget, which is scaled to the input and candidate
// lengths: chunked scanning is bounded by total work
// proportional to the input, not by a match count, so benign
// or plausible chunked groups before the real one cannot
// starve it (rounds 14-15).
func (s *Sanitizer) chunkedEncodedSentinel(chunks []string, budget *int, lengths []int, first *[256]bool, cache map[string]bool) bool {
	if len(chunks) < 2 {
		return false
	}
	// Prefix joined lengths: join sizes are known before
	// allocating the joined string, so a huge chunk stream
	// does not allocate a whole-match join it will refuse.
	pref := make([]int, len(chunks)+1)
	for i, c := range chunks {
		pref[i+1] = pref[i] + len(c)
	}
	seen := map[[2]int]bool{}
	try := func(a, b int) bool {
		if b-a < 2 || seen[[2]int{a, b}] {
			return false
		}
		seen[[2]int{a, b}] = true
		joinedLen := pref[b] - pref[a]
		if joinedLen > 1<<20 {
			return false
		}
		cost := 8 + 4*joinedLen
		if *budget < cost {
			return false
		}
		*budget -= cost
		return s.encodedTokenSentinel(strings.Join(chunks[a:b], ""))
	}
	if try(0, len(chunks)) {
		return true
	}
	for a := 0; a < len(chunks); {
		b := a + 1
		for b < len(chunks) && len(chunks[b]) == len(chunks[a]) {
			b++
		}
		if b-a >= 2 {
			for _, r := range [][2]int{{a, b}, {a + 1, b}, {a, b - 1}, {a + 1, b - 1}} {
				if try(r[0], r[1]) {
					return true
				}
			}
			if b < len(chunks) && len(chunks[b]) < len(chunks[a]) &&
				(try(a, b+1) || try(a+1, b+1)) {
				return true
			}
		}
		a = b
	}
	// Sub-run windows: benign chunked groups and the secret
	// groups can merge into one continuous chunk stream
	// (ab cd ef 12 ... 6f 75 74 70 64 66), where no whole
	// match or equal-length run isolates the secret. Every
	// window whose joined length is a candidate encoded
	// length is tried exactly, prefiltered by its first
	// decoded byte and charged its actual candidate cost,
	// so plausible b3 chunks before a chunked hex secret
	// cannot drain the budget at a flat per-window charge
	// and the scan stays linear in the input (rounds 14-15).
	// Window ends are found by binary search over the prefix
	// lengths, so a long stream with many candidate lengths
	// does not rescan chunk lengths per start.
	for a := 0; a < len(chunks); a++ {
		if *budget < 8 {
			return false
		}
		*budget -= 8
		if !plausibleFirstTwo(chunks[a], first) {
			continue
		}
		for _, n := range lengths {
			target := pref[a] + n
			b := sort.SearchInts(pref, target)
			if b >= len(pref) || pref[b] != target || b-a < 2 {
				continue
			}
			cost := candidateCost(n)
			if *budget < cost {
				return false
			}
			*budget -= cost
			joined := strings.Join(chunks[a:b], "")
			if hit, ok := cache[joined]; ok {
				if hit {
					return true
				}
				continue
			}
			hit := s.exactDecodedSentinel(joined, false)
			if len(cache) < 8192 {
				cache[joined] = hit
			}
			if hit {
				return true
			}
		}
	}
	return false
}

// plausibleFirstTwo is the first-decoded-byte prefilter for a
// chunked window, judged from its first chunk alone: the
// window joins alphabet-valid chunks, so only the first two
// characters decide the first decoded byte under each
// alphabet reading.
func plausibleFirstTwo(chunk string, first *[256]bool) bool {
	if len(chunk) < 2 {
		return true
	}
	if v, err := strconv.ParseUint(chunk[:2], 16, 8); err == nil && first[byte(v)] {
		return true
	}
	if chunk[0] != '=' && chunk[1] != '=' {
		v0, ok0 := base64Sextet(chunk[0])
		v1, ok1 := base64Sextet(chunk[1])
		if ok0 && ok1 && first[v0<<2|v1>>4] {
			return true
		}
		for _, value := range []func(byte) (byte, bool){base32Value, base32HexValue} {
			w0, ok0 := value(chunk[0])
			w1, ok1 := value(chunk[1])
			if ok0 && ok1 && first[w0<<3|w1>>2] {
				return true
			}
		}
	}
	return false
}

// containsEncodedTokenSentinel scans every token (and chunked
// token group) in text for an encoded whole secret, including
// one glued to a structural/separator prefix, one extra token
// character, or a longer token such as an artifact id
// (bounded substring decoding, round 12; cheap checks pass
// over all tokens before substring decoding, round 13;
// artifact suffix cheap, per-token substring budget with
// structural tokens first, chunked scan by work budget,
// round 14; plausible candidates charged actual cost under
// input-scaled caps, round 15).
func (s *Sanitizer) containsEncodedTokenSentinel(text string) bool {
	lengths := s.gluedCandidateLengths()
	// Chunked work budget scaled to the input and candidate
	// lengths: matches of one regex are non-overlapping and
	// each match's joins and windows total a constant
	// multiple of its length at the candidate-length
	// constant, so the budget covers every match in the text
	// while keeping total work linear in the input.
	chunkBudget := chunkedBudgetFor(len(text), lengths)
	chunkCache := map[string]bool{}
	first := s.decodedFirstBytes()
	splitChunks := func(m string) []string {
		return strings.FieldsFunc(m, func(r rune) bool {
			return r == ' ' || r == '\t' || r == '\r' || r == '\n' ||
				r == '-' || r == '_' || r == '.' || r == ':' || r == '/'
		})
	}
	for _, m := range reChunkedHex.FindAllString(text, -1) {
		if s.chunkedEncodedSentinel(splitChunks(m), &chunkBudget, lengths, &first, chunkCache) {
			return true
		}
	}
	for _, m := range reChunkedBase64.FindAllString(text, -1) {
		chunks := strings.FieldsFunc(m, func(r rune) bool {
			return r == ' ' || r == '\t' || r == '\r' || r == '\n' ||
				r == '-' || r == '_' || r == '.' || r == ':'
		})
		if s.chunkedEncodedSentinel(chunks, &chunkBudget, lengths, &first, chunkCache) {
			return true
		}
	}
	for _, m := range reChunkedBase32.FindAllString(text, -1) {
		if s.chunkedEncodedSentinel(splitChunks(m), &chunkBudget, lengths, &first, chunkCache) {
			return true
		}
	}
	// Whole-token and cheap glued checks cover every token
	// before the arbitrary-substring pass: a 4096 char filler
	// token must not starve the structural/separator/
	// strip-one/artifact-suffix check of a glued secret that
	// follows it (rounds 13-14).
	ranges := encodedTokenRanges(text, 2)
	for _, r := range ranges {
		if s.encodedTokenSentinel(text[r[0]:r[1]]) {
			return true
		}
	}
	for _, r := range ranges {
		if s.cheapGluedEncodedTokenSentinel(text[r[0]:r[1]], lengths) {
			return true
		}
	}
	// Global cap scaled to the input: the full candidate
	// scan of every token in the text, plausible candidates
	// charged their actual cost, which structural tokens
	// spend first. Filler tokens therefore cannot starve a
	// later token of its scan, and total CPU stays linear
	// in the input at the candidate-length constant.
	budget := substringBudgetFor(len(text), lengths)
	return s.substringEncodedPass(text, ranges, lengths, budget)
}

// encodedExactSentinel reports whether the whole leaf is one
// encoded/folded spelling of a sentinel: percent, HTML entity,
// quoted-printable, unicode escape, fullwidth/homoglyph fold,
// a single hex/base64/base32 token decoding exactly to it, or
// that token glued to a structural/separator prefix, one
// extra character, or an artifact-id hex suffix (round 12).
func (s *Sanitizer) encodedExactSentinel(text string) bool {
	trimmed := strings.TrimSpace(text)
	if trimmed == "" || len(s.forms) == 0 {
		return false
	}
	if strings.ContainsAny(trimmed, "%&=\\") || hasNonASCII(trimmed) {
		for _, v := range decodePathObfuscation(trimmed) {
			if s.exactSentinelNormalizedPlain(v) ||
				s.exactGluedPlainSentinel(v) {
				return true
			}
		}
	}
	if s.exactGluedPlainSentinel(trimmed) {
		return true
	}
	if len(trimmed) < 4 && trimmed == strings.ToLower(trimmed) &&
		!strings.ContainsAny(trimmed, "0123456789=") {
		return false
	}
	for _, c := range s.decodeEncodedToken(trimmed) {
		low := lowerNFC(c.text)
		for _, f := range s.forms {
			if low == f.lower || normalizedExactSpelling(c.text, f) {
				return true
			}
		}
	}
	lengths := s.gluedCandidateLengths()
	budget := substringBudgetFor(len(trimmed), lengths)
	return s.gluedEncodedTextSentinel(trimmed, lengths, budget)
}

// exactGluedPlainSentinel reports whether text is a plain
// sentinel glued to a structural/separator prefix at any
// separator position up to 32 (a_b_c-outpdf, my_prefix-outpdf;
// round 14), a separator suffix, or one extra rune on either
// side: job_outpdf, prefix-outpdf and xoutpdfy are
// whole-secret leaves, as are their percent/QP/HTML/
// fullwidth/homoglyph spellings after decoding.
func (s *Sanitizer) exactGluedPlainSentinel(text string) bool {
	maxLen := 0
	for _, f := range s.forms {
		if len(f.raw) > maxLen {
			maxLen = len(f.raw)
		}
		if len(f.norm) > maxLen {
			maxLen = len(f.norm)
		}
	}
	// Glue is at most a 32-char separator prefix plus the
	// separator itself; a longer leaf cannot be a glued
	// whole secret, and normalizing it repeatedly is waste.
	if maxLen == 0 || len(text) > maxLen+34 {
		return false
	}
	lower := strings.ToLower(text)
	for _, prefix := range structuralGluedPrefixes {
		if !strings.HasPrefix(lower, prefix) || len(text) <= len(prefix) {
			continue
		}
		if s.exactSentinelNormalizedPlain(text[len(prefix):]) {
			return true
		}
		for idx := len(prefix) + 1; idx < len(text) && idx-len(prefix) <= 32; idx++ {
			if (text[idx] == '-' || text[idx] == '_') &&
				s.exactSentinelNormalizedPlain(text[idx+1:]) {
				return true
			}
		}
	}
	for idx := 1; idx < len(text) && idx <= 32; idx++ {
		if (text[idx] == '-' || text[idx] == '_') &&
			s.exactSentinelNormalizedPlain(text[idx+1:]) {
			return true
		}
	}
	for idx := len(text) - 1; idx > 0 && len(text)-idx <= 32; idx-- {
		if (text[idx] == '-' || text[idx] == '_') &&
			s.exactSentinelNormalizedPlain(text[:idx]) {
			return true
		}
	}
	if len(text) >= 3 {
		_, first := utf8.DecodeRuneInString(text)
		_, last := utf8.DecodeLastRuneInString(text)
		for _, v := range []string{
			text[first:], text[:len(text)-last],
			text[first : len(text)-last],
		} {
			if v != "" && s.exactSentinelNormalizedPlain(v) {
				return true
			}
		}
	}
	return false
}

// exactSentinel reports whether text equals a registered sentinel
// (case-insensitively), at any length. Schema-vocabulary and structural
// exemptions never apply to an exact sentinel (B2 round 2).
func (s *Sanitizer) exactSentinel(text string) bool {
	low := lowerNFC(text)
	for _, f := range s.forms {
		if low == f.lower {
			return true
		}
	}
	return false
}

// taggedLeaf is one normalized leaf plus whether its channel is
// already individually sanitized (handled: result JSON, warnings)
// or exposed without per-leaf redaction (unhandled: produced-file
// fields, metrics, error numbers, hello fields, progress, manifest).
// A split that tiles only inside handled leaves is redacted by that
// channel's own sanitizer; a split using any unhandled leaf leaks
// through a channel nothing else scrubs, so the joint check fails
// the whole output (blocking split secret every worker channel
// jointly, round 5).
type taggedLeaf struct {
	norm      string
	unhandled bool
	// capped marks a leaf whose subfragments count against
	// the tiling cap: handled (result JSON, warnings) and
	// host generic leaves, whose substrings are generic
	// vocabulary that can tile a secret by coincidence.
	// Unhandled worker leaves are uncapped: a worker that
	// pads one secret character per leaf (xa xb xc xd xe
	// completing abcde against host "completed") is encoding
	// the secret deliberately, however many fragments it
	// takes (cap only handled/host, round 10).
	capped bool
	// rangeAlt marks a host count-range alternative leaf
	// (version/done/total/review/page counts 0-100 and
	// leading-zero timestamp components 00-09): only one
	// value per field is exposed at a time, so the whole
	// inventory of counts is not simultaneously verbatim the
	// way keys and states are. But many numeric fields
	// co-exist in one response (version, done, total,
	// review_count, page, slots, timestamp components), so
	// range fragments tile under their own larger budget
	// instead of the letter-subfragment budget: 87654321 =
	// 87+65+43+21 across count fields is a leak, while
	// abcd1234 still needs four letter subfragments and does
	// not refuse by coincidence (rounds 8-10).
	rangeAlt bool
}

// isCountRangeLeaf reports whether leaf is a host count value
// in the version/count range inventory, including the
// leading-zero two-digit forms timestamp components take
// (00-09: month/day/hour/minute/second), which are exact
// leaves in their own right (leading-zero range, round 10).
func isCountRangeLeaf(leaf string) bool {
	n, err := strconv.Atoi(leaf)
	if err != nil || n < 0 || n > 100 {
		return false
	}
	return strconv.Itoa(n) == leaf ||
		(len(leaf) == 2 && leaf[0] == '0' && n <= 9)
}

// splitSentinelAcrossLeaves reports whether a sentinel is split across
// two or more leaves (keys, string, numeric or bool values): no single
// leaf contains it, but the leaves jointly carry it. Shapes caught:
// normalized concatenation in document order; whole leaves tiling it
// in any order; and padded fragments (xxabcdxx, 0001234) where a
// fragment of the secret sits inside a leaf with bounded padding on
// either side. Numeric/bool leaves participate, so a secret split as
// JSON numbers or string+number is caught (round 4 blocking).
// Adversarial leaf/fragment volume fails closed past hard caps so
// the check itself cannot be turned into a CPU sink.
func (s *Sanitizer) splitSentinelAcrossLeaves(leaves []string) bool {
	tagged := make([]taggedLeaf, len(leaves))
	for i, leaf := range leaves {
		tagged[i] = taggedLeaf{norm: normalizeForSentinel(leaf), unhandled: true}
	}
	return s.splitSentinelAcrossTagged(tagged)
}

// SecretSplitAcrossChannels is SplitAcrossChannels over secret
// forms only, for joint checks that include host generic leaves.
func (s *Sanitizer) SecretSplitAcrossChannels(groups ...[]string) bool {
	var tagged []taggedLeaf
	for _, g := range groups {
		for _, leaf := range g {
			tagged = append(tagged, taggedLeaf{norm: normalizeForSentinel(leaf), unhandled: true})
		}
	}
	return s.splitSentinelAcrossTaggedForms(tagged, s.secretForms())
}

// SecretSplitJointChannels is SplitJointChannels over secret
// forms only, for joint checks that include host generic leaves.
func (s *Sanitizer) SecretSplitJointChannels(unhandled, handled [][]string) bool {
	return s.SecretSplitJointChannelsHost(unhandled, handled, nil)
}

// SecretSplitJointChannelsHost additionally includes host
// generic leaves as handled fragments: a tiling must use a
// worker (unhandled) fragment. Whole-leaf fragments tile in
// any count (progress a+b+c+d plus host "completed" is a leak
// however many whole leaves it takes); the cap counts only
// subfragments carved out of longer handled/host leaves (at
// most 4), so generic vocabulary cannot tile by coincidence
// from many substrings, while unhandled worker subfragments
// are uncapped -- xa..xe completing abcde against host
// "completed" is a deliberate encoding, not coincidence
// (subfragment cap, rounds 8-10). Count-range fragments tile
// under a separate budget of 8 (see taggedLeaf.rangeAlt).
// SplitJointChannelsHost is SecretSplitJointChannelsHost over
// every registered form, for host-schema payloads checked
// against form-field keys as well as secret values.
func (s *Sanitizer) SplitJointChannelsHost(unhandled, handled, host [][]string) bool {
	return s.splitJointChannelsHostForms(unhandled, handled, host, s.forms)
}

func (s *Sanitizer) SecretSplitJointChannelsHost(unhandled, handled, host [][]string) bool {
	return s.splitJointChannelsHostForms(unhandled, handled, host, s.secretForms())
}

func (s *Sanitizer) splitJointChannelsHostForms(unhandled, handled, host [][]string, forms []sentinelForm) bool {
	var tagged []taggedLeaf
	for _, g := range unhandled {
		for _, leaf := range g {
			tagged = append(tagged, taggedLeaf{norm: normalizeForSentinel(leaf), unhandled: true})
		}
	}
	for _, g := range handled {
		for _, leaf := range g {
			tagged = append(tagged, taggedLeaf{
				norm: normalizeForSentinel(leaf), capped: true,
			})
		}
	}
	for _, g := range host {
		for _, leaf := range g {
			tagged = append(tagged, taggedLeaf{
				norm:     normalizeForSentinel(leaf),
				capped:   true,
				rangeAlt: isCountRangeLeaf(leaf),
			})
		}
	}
	return s.splitSentinelAcrossTaggedFormsMax(tagged, forms, 4, 8, 4)
}

// splitWork is the CPU budget for one split-secret check. The
// check scans every leaf for every sentinel; adversarial leaf/
// fragment volume (long sentinel, filler-run storms, substring-
// dense prose) must fail closed past a bounded amount of work
// instead of turning paddedFragments into a CPU sink (split CPU
// paddedFragments bound, round 7).
type splitWork struct {
	used     int
	exceeded bool
}

const splitWorkBudget = 16 << 20

func (w *splitWork) charge(n int) bool {
	if w.exceeded {
		return false
	}
	w.used += n
	if w.used > splitWorkBudget {
		w.exceeded = true
		return false
	}
	return true
}

func (s *Sanitizer) splitSentinelAcrossTagged(leaves []taggedLeaf) bool {
	return s.splitSentinelAcrossTaggedForms(leaves, s.forms)
}

func (s *Sanitizer) splitSentinelAcrossTaggedForms(leaves []taggedLeaf, forms []sentinelForm) bool {
	return s.splitSentinelAcrossTaggedFormsMax(leaves, forms, 0, 0, 0)
}

// maxFrag > 0 bounds the number of capped subfragments
// (proper substrings of handled/host leaves) a tiling may
// use; whole leaves and unhandled worker subfragments never
// count against it. maxRange > 0 likewise bounds count-range
// fragments (whole count/timestamp-component leaves) under
// their own budget, and maxCombined bounds capped+range
// fragments together, so abcd1234 (ab+c+d letter
// subfragments plus 12+34 count fragments) stays coincidence
// while 87654321 (87+65+43+21 count fragments alone) tiles. Host-generic joint checks use both:
// generic host vocabulary tiling a secret from many substring
// fragments is coincidence, not a leak channel, while a
// worker padding one character per unhandled leaf is a
// deliberate encoding and count fields co-exist in numbers
// (87654321 = 87+65+43+21). Whole leaves are unbounded in
// count: every such fragment was exposed verbatim as its own
// leaf, so a+b+c+d+completed, queued+working+completed+
// false+0, and those plus one subfragment (comp from
// completed) are leaks however many whole leaves they take
// (whole-leaf tiling, round 8; subfragment cap, rounds 9-10).
func (s *Sanitizer) splitSentinelAcrossTaggedFormsMax(leaves []taggedLeaf, forms []sentinelForm, maxFrag, maxRange, maxCombined int) bool {
	if len(forms) == 0 {
		return false
	}
	// Caps sized to the protocol, not below it: response data is
	// capped at 1 MiB and frames at 4 MiB, so a large legitimate
	// extraction (tens of thousands of table/search leaves, ~1 MiB
	// of text) must not fail closed on volume alone (split caps
	// large legitimate content, round 6). The tiling check below
	// is a bounded DP over fragment availability, so volume does
	// not turn it into a CPU sink; past these caps it still fails
	// closed.
	const maxLeaves = 1 << 20
	const maxNormTotal = 8 << 20
	if len(leaves) > maxLeaves {
		return true
	}
	work := &splitWork{}
	total := 0
	var concat, handledConcat strings.Builder
	anyUnhandled := false
	for _, leaf := range leaves {
		total += len(leaf.norm)
		if total > maxNormTotal {
			return true
		}
		concat.WriteString(leaf.norm)
		if leaf.unhandled {
			anyUnhandled = true
		} else {
			handledConcat.WriteString(leaf.norm)
		}
	}
	if !anyUnhandled {
		// Every leaf is individually sanitized by its channel;
		// that channel's own split check owns this case.
		return false
	}
	if !work.charge(total) {
		return true
	}
	joined := concat.String()
	handledJoined := handledConcat.String()
	for _, f := range forms {
		nf := f.norm
		if len(nf) < 2 {
			continue
		}
		if !work.charge(total + len(nf)*4) {
			return true
		}
		single := false
		for _, leaf := range leaves {
			if strings.Contains(leaf.norm, nf) {
				single = true
				break
			}
		}
		if single {
			continue
		}
		if len(nf) >= minNormalizedSentinel && strings.Contains(joined, nf) &&
			!strings.Contains(handledJoined, nf) {
			return true
		}
		sam, ok := buildSAM(nf, work)
		if !ok {
			return true
		}
		// Group identical leaves: occurrence intervals from one
		// copy cannot be reused, but identical copies each supply
		// their own intervals (split reuse false positive).
		type leafGroup struct {
			key       string
			unhandled bool
			capped    bool
			rangeAlt  bool
			copies    int
			intervals []fragInterval
		}
		groupsByKey := map[string]*leafGroup{}
		var groups []*leafGroup
		for _, leaf := range leaves {
			if leaf.norm == "" {
				continue
			}
			key := leaf.norm + "\x00"
			if leaf.unhandled {
				key += "u"
			} else {
				key += "h"
			}
			if leaf.capped {
				key += "c"
			}
			if leaf.rangeAlt {
				key += "r"
			}
			if g, ok := groupsByKey[key]; ok {
				g.copies++
				continue
			}
			intervals, ok := paddedFragmentIntervals(leaf.norm, nf, sam, work)
			if !ok {
				return true
			}
			if len(intervals) == 0 {
				// Still record the group so identical leaves
				// are not rescanned.
				g := &leafGroup{key: key, unhandled: leaf.unhandled, capped: leaf.capped, rangeAlt: leaf.rangeAlt, copies: 1}
				groupsByKey[key] = g
				continue
			}
			g := &leafGroup{key: key, unhandled: leaf.unhandled, capped: leaf.capped, rangeAlt: leaf.rangeAlt, copies: 1, intervals: intervals}
			groupsByKey[key] = g
			groups = append(groups, g)
		}
		if len(groups) == 0 {
			continue
		}
		var occs []fragOccurrence
		for _, g := range groups {
			for _, iv := range g.intervals {
				if !work.charge(len(iv.frag) + 16) {
					return true
				}
				occs = append(occs, fragOccurrence{
					frag: iv.frag, group: g.key, start: iv.start,
					end: iv.end, unhandled: g.unhandled, copies: g.copies,
					whole: iv.whole && !g.rangeAlt,
					// A whole count-range leaf tiles under
					// the range budget; a proper substring
					// of one is an ordinary capped
					// subfragment (see taggedLeaf).
					rangeWhole: iv.whole && g.rangeAlt,
					capped:     g.capped,
				})
			}
		}
		if fragmentsTileOccurrences(occs, nf, work, maxFrag, maxRange, maxCombined) {
			return true
		}
		if work.exceeded {
			return true
		}
	}
	return false
}

// SplitAcrossChannels is the cross-channel form: fragments spread
// over separate response channels (error message + hint, hello
// version + engine name, result JSON + produced labels) jointly
// carry a secret no single channel contains. Every group is treated
// as unhandled.
func (s *Sanitizer) SplitAcrossChannels(groups ...[]string) bool {
	var all []string
	for _, g := range groups {
		all = append(all, g...)
	}
	return s.splitSentinelAcrossLeaves(all)
}

// SplitJointChannels is the every-channel form: unhandled groups
// (produced all fields, metrics, error/ErrorData, hello, progress,
// manifest) are checked jointly with handled groups (parsed result
// JSON leaves). A tiling that uses any unhandled leaf fails; a
// tiling wholly inside handled leaves is left to that channel's
// redaction.
func (s *Sanitizer) SplitJointChannels(unhandled, handled [][]string) bool {
	var tagged []taggedLeaf
	for _, g := range unhandled {
		for _, leaf := range g {
			tagged = append(tagged, taggedLeaf{norm: normalizeForSentinel(leaf), unhandled: true})
		}
	}
	for _, g := range handled {
		for _, leaf := range g {
			tagged = append(tagged, taggedLeaf{norm: normalizeForSentinel(leaf)})
		}
	}
	return s.splitSentinelAcrossTagged(tagged)
}

// JSONLeaves parses raw JSON and returns every leaf (map keys and
// string/numeric/bool values) in sorted-key order. Split-secret
// checks must run on parsed leaves, not the raw JSON string: a
// fragment deep inside the raw text is invisible to bounded-padding
// fragment extraction, while its parsed leaf is not (parsed JSON
// leaves, round 5). Unparseable input falls back to the raw text as
// a single leaf.
func JSONLeaves(raw json.RawMessage) []string {
	if len(raw) == 0 {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var parsed any
	if err := dec.Decode(&parsed); err != nil {
		return []string{string(raw)}
	}
	var leaves []string
	collectLeaves(parsed, &leaves)
	return leaves
}

// ValueLeaves returns every leaf of an arbitrary JSON-marshalable
// value (manifest, ErrorData details, capabilities payload).
func ValueLeaves(v any) []string {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	return JSONLeaves(raw)
}

// ValueLeavesNoKeys is ValueLeaves without map keys, for
// host-schema-shaped values (manifest, capabilities payload) whose
// keys are fixed vocabulary, not worker-chosen data: including them
// lets schema key names tile a short sentinel with single letters
// from ordinary field names.
func ValueLeavesNoKeys(v any) []string {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var parsed any
	if err := dec.Decode(&parsed); err != nil {
		return nil
	}
	var leaves []string
	var walk func(node any)
	walk = func(node any) {
		switch n := node.(type) {
		case map[string]any:
			keys := make([]string, 0, len(n))
			for k := range n {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				walk(n[k])
			}
		case []any:
			for _, elem := range n {
				walk(elem)
			}
		case string:
			leaves = append(leaves, n)
		case json.Number:
			leaves = append(leaves, n.String())
		case bool:
			leaves = append(leaves, strconv.FormatBool(n))
		}
	}
	walk(parsed)
	return leaves
}

// ErrorLeaves returns every StructuredError field as a leaf,
// including error_code and retry_after_ms: a secret split between
// the message and the retry number (or wholly inside the number)
// must not survive (error RetryAfter, round 5).
func ErrorLeaves(se *worker.StructuredError) []string {
	if se == nil {
		return nil
	}
	leaves := []string{string(se.ErrorCode), se.Error, se.Hint, se.NextAction}
	if se.RetryAfterMs != nil {
		leaves = append(leaves, strconv.Itoa(*se.RetryAfterMs))
	}
	leaves = append(leaves, se.NeedsInput...)
	return leaves
}

// ErrorDataLeaves returns every ErrorData field, including the
// free-form details map leaves.
func ErrorDataLeaves(ed *worker.ErrorData) []string {
	if ed == nil {
		return nil
	}
	var leaves []string
	if ed.FailedIndex != nil {
		leaves = append(leaves, strconv.Itoa(*ed.FailedIndex))
	}
	leaves = append(leaves, ed.FailedOp)
	for _, n := range ed.UnusablePages {
		leaves = append(leaves, strconv.Itoa(n))
	}
	leaves = append(leaves, ed.MissingFields...)
	leaves = append(leaves, ed.ResidueChannels...)
	if ed.Partial != nil {
		leaves = append(leaves, strconv.FormatBool(*ed.Partial))
	}
	if ed.Details != nil {
		leaves = append(leaves, ValueLeaves(ed.Details)...)
	}
	return leaves
}

// ProducedLeaves returns every ProducedFile field (rel_path, sha256,
// bytes, media_type, role, retention, label) plus the declared
// total: fragments in any of them are exposed via outputs/manifest
// or the artifact id itself (produced all fields, round 5).
func ProducedLeaves(files []worker.ProducedFile, total *int64) []string {
	var leaves []string
	for _, pf := range files {
		leaves = append(leaves, pf.RelPath, pf.SHA256,
			strconv.FormatInt(pf.Bytes, 10), pf.MediaType,
			pf.Role, pf.Retention, pf.Label)
	}
	if total != nil {
		leaves = append(leaves, strconv.FormatInt(*total, 10))
	}
	return leaves
}

// MetricsLeaves returns both response metric numbers.
func MetricsLeaves(m *worker.ResponseMetrics) []string {
	if m == nil {
		return nil
	}
	var leaves []string
	if m.DurationMs != nil {
		leaves = append(leaves, strconv.FormatInt(*m.DurationMs, 10))
	}
	if m.PeakRSSBytes != nil {
		leaves = append(leaves, strconv.FormatInt(*m.PeakRSSBytes, 10))
	}
	return leaves
}

// HelloLeaves returns every hello_ack field: proto, type,
// worker_version, image_digest, deployment_profile, arch, slot
// counts, warnings, and every engine/model field including
// available/verified bools and model sha256 (hello all fields,
// round 5).
func HelloLeaves(ack *worker.HelloAckFrame) []string {
	if ack == nil {
		return nil
	}
	leaves := []string{
		strconv.Itoa(ack.Proto), ack.Type, ack.WorkerVersion,
		ack.ImageDigest, ack.DeploymentProfile, ack.Arch,
		strconv.Itoa(ack.HeavySlots), strconv.Itoa(ack.LightSlots),
	}
	leaves = append(leaves, ack.Warnings...)
	for _, e := range ack.Engines {
		leaves = append(leaves, e.Name, e.Version,
			strconv.FormatBool(e.Available), e.License)
	}
	for _, m := range ack.Models {
		leaves = append(leaves, m.Name, m.SHA256,
			strconv.FormatBool(m.Verified), m.License)
	}
	return leaves
}

// ProgressLeaves returns every progress frame field, including the
// done/total numbers (progress metrics, round 5).
func ProgressLeaves(pf worker.ProgressFrame) []string {
	return []string{
		strconv.Itoa(pf.Proto), pf.Type, pf.RequestID,
		strconv.Itoa(pf.Done), strconv.Itoa(pf.Total), pf.Stage,
	}
}

// ResponseChannelLeaves splits a worker response into unhandled
// channel groups (error, ErrorData, produced, metrics) and the
// handled result-JSON group, for SplitJointChannels.
func ResponseChannelLeaves(resp *worker.ResponseFrame) (unhandled, handled [][]string) {
	if resp == nil {
		return nil, nil
	}
	if resp.Error != nil {
		unhandled = append(unhandled, ErrorLeaves(resp.Error))
	}
	if resp.ErrorData != nil {
		unhandled = append(unhandled, ErrorDataLeaves(resp.ErrorData))
	}
	if len(resp.ProducedFiles) > 0 || resp.ProducedTotalBytes != nil {
		unhandled = append(unhandled, ProducedLeaves(resp.ProducedFiles, resp.ProducedTotalBytes))
	}
	if resp.Metrics != nil {
		unhandled = append(unhandled, MetricsLeaves(resp.Metrics))
	}
	if len(resp.Data) > 0 {
		handled = append(handled, JSONLeaves(resp.Data))
	}
	return unhandled, handled
}

// ManifestLeaves returns the worker-controlled manifest fields:
// image digest, input/output refs (id, sha, bytes, media, role,
// label), engine provenance, step peak RSS / confidence / error /
// warnings, review items, recipe and warnings. Host-generated
// fields (job id, timestamps, duration, step name/status) are not a
// worker channel and are excluded; including them lets ordinary
// timestamps and ids tile a sentinel coincidentally and exhaust
// the tiling budget on benign jobs.
func ManifestLeaves(m *docstore.Manifest) []string {
	if m == nil {
		return nil
	}
	leaves := []string{m.WorkerImageDigest, m.Recipe,
		m.ExecutedOn.DeploymentProfile, m.ExecutedOn.Arch,
		strconv.Itoa(m.SchemaVersion), m.JobID, m.Tool,
		m.ResumedFromJobID, m.CreatedAt, m.CompletedAt}
	for _, refs := range [][]docstore.ManifestArtifactRef{m.Inputs, m.Outputs} {
		for _, r := range refs {
			leaves = append(leaves, r.ArtifactID, r.SHA256,
				strconv.FormatInt(r.Bytes, 10), r.MediaType, r.Role, r.Label)
		}
	}
	for _, e := range m.Engines {
		leaves = append(leaves, e.Name, e.Version, e.Backend, e.ModelName, e.ModelSHA256)
	}
	for _, st := range m.Steps {
		leaves = append(leaves, st.StepID, st.Name, st.Status,
			st.StartedAt, st.FinishedAt,
			strconv.FormatInt(st.DurationMs, 10))
		leaves = append(leaves, st.InputArtifactIDs...)
		leaves = append(leaves, st.OutputArtifactIDs...)
		if st.PeakRSSBytes != nil {
			leaves = append(leaves, strconv.FormatInt(*st.PeakRSSBytes, 10))
		}
		leaves = append(leaves, JSONLeaves(st.ConfidenceSummary)...)
		leaves = append(leaves, st.ErrorCode)
		leaves = append(leaves, st.Warnings...)
	}
	for _, ri := range m.ReviewItems {
		leaves = append(leaves, ri.ItemID, ri.Stage, ri.Reason, ri.Severity,
			ri.SourceArtifactID, ri.OverlayArtifactID, ri.FieldName, ri.SuggestedAction)
		if ri.SourceIndex != nil {
			leaves = append(leaves, strconv.FormatInt(*ri.SourceIndex, 10))
		}
		if ri.Page != nil {
			leaves = append(leaves, strconv.FormatInt(*ri.Page, 10))
		}
		leaves = append(leaves, JSONLeaves(ri.CandidateQuad)...)
		leaves = append(leaves, JSONLeaves(ri.CandidateQuads)...)
		leaves = append(leaves, JSONLeaves(ri.ConfidenceSummary)...)
	}
	leaves = append(leaves, m.Warnings...)
	return leaves
}

// ManifestEnumLeaves returns the manifest leaves that pass through
// without per-string sanitization (artifact roles, review
// severities) for the whole-secret bool/enum check. Labels/media
// are sanitized before the manifest is built.
func ManifestEnumLeaves(m *docstore.Manifest) []string {
	if m == nil {
		return nil
	}
	var leaves []string
	for _, refs := range [][]docstore.ManifestArtifactRef{m.Inputs, m.Outputs} {
		for _, r := range refs {
			leaves = append(leaves, r.Role)
		}
	}
	for _, ri := range m.ReviewItems {
		leaves = append(leaves, ri.Severity)
	}
	return leaves
}

// ExtraResponseChannels returns the unhandled response channels
// other than the error itself (ErrorData, produced, metrics), for
// SanitizeWorkerErrorWithChannels without duplicating error leaves.
func ExtraResponseChannels(resp *worker.ResponseFrame) [][]string {
	if resp == nil {
		return nil
	}
	var groups [][]string
	if resp.ErrorData != nil {
		groups = append(groups, ErrorDataLeaves(resp.ErrorData))
	}
	if len(resp.ProducedFiles) > 0 || resp.ProducedTotalBytes != nil {
		groups = append(groups, ProducedLeaves(resp.ProducedFiles, resp.ProducedTotalBytes))
	}
	if resp.Metrics != nil {
		groups = append(groups, MetricsLeaves(resp.Metrics))
	}
	return groups
}

// ExactSentinelNormalized reports whether a leaf is exactly a whole
// sentinel in normalized form. Bool/enum leaves (partial=true,
// role=output, retention=derivative, media=application/pdf,
// available/verified) are exposed without per-string sanitization
// and schema-vocabulary exemptions must never cover an exact
// sentinel leaf (whole secret bool/enum leaves, round 6). Exact
// equality, not substring: a tiny sentinel a.pdf inside the benign
// media type application/pdf is not a whole-leaf leak.
func (s *Sanitizer) ExactSentinelNormalized(text string) bool {
	if s.exactSentinelNormalizedPlain(text) {
		return true
	}
	// A whole leaf that is one encoded/folded spelling of the
	// secret (base64, hex, base32, percent, HTML entity,
	// quoted-printable, fullwidth/homoglyph) is the same echo.
	return s.encodedExactSentinel(text)
}

func (s *Sanitizer) exactSentinelNormalizedPlain(text string) bool {
	if text == "" {
		return false
	}
	norm := normalizeForSentinel(text)
	low := lowerNFC(text)
	for _, f := range s.forms {
		if low == f.lower || (f.norm != "" && norm == f.norm) {
			return true
		}
	}
	return false
}

// WholeSecretInLeaves reports whether any leaf is exactly a whole
// sentinel (bool/enum/numeric leaves included).
func (s *Sanitizer) WholeSecretInLeaves(groups ...[]string) bool {
	for _, g := range groups {
		for _, leaf := range g {
			if s.ExactSentinelNormalized(leaf) {
				return true
			}
		}
	}
	return false
}

// WholeSecretInResponseNumbers reports whether a whole sentinel sits
// inside a response leaf that is exposed without per-string
// sanitization: every produced field (rel_path, sha256, bytes,
// media, role, retention, label), the declared total, metric
// numbers, and every ErrorData leaf including the partial bool. A
// split check alone misses these (single-leaf exemption), and the
// artifact id / byte counts / manifest fields / role / partial flag
// would echo it (whole secret bool/enum, rounds 6-7).
func (s *Sanitizer) WholeSecretInResponseNumbers(resp *worker.ResponseFrame) bool {
	if resp == nil {
		return false
	}
	for _, pf := range resp.ProducedFiles {
		// Label and media type are sanitized downstream
		// (staging); rel path, sha, bytes and the role/
		// retention enums persist as-is, so a whole secret
		// there fails before persist.
		for _, leaf := range []string{
			pf.RelPath, pf.SHA256, strconv.FormatInt(pf.Bytes, 10),
			pf.Role, pf.Retention,
		} {
			if s.ContainsSentinelNormalized(leaf) {
				return true
			}
		}
	}
	if resp.ErrorData != nil && resp.ErrorData.Partial != nil &&
		s.ExactSentinelNormalized(strconv.FormatBool(*resp.ErrorData.Partial)) {
		return true
	}
	if resp.ProducedTotalBytes != nil &&
		s.ContainsSentinelNormalized(strconv.FormatInt(*resp.ProducedTotalBytes, 10)) {
		return true
	}
	for _, leaf := range MetricsLeaves(resp.Metrics) {
		if s.ContainsSentinelNormalized(leaf) {
			return true
		}
	}
	return false
}

// WholeSecretInManifest reports whether any manifest leaf (digest,
// label, media, role, tool, recipe, executed_on, step status,
// timestamps, ids, bytes, duration, review fields) carries a whole
// sentinel. Manifest digest/label whole secrets were missed by the
// enum-only check (round 7).
func (s *Sanitizer) WholeSecretInManifest(m *docstore.Manifest) bool {
	for _, leaf := range ManifestLeaves(m) {
		if s.ContainsSentinelNormalized(leaf) {
			return true
		}
	}
	return false
}

// SanitizeManifest clears/remaps the manifest fields that can be
// safely altered (image digest, labels, media types, roles, recipe,
// executed_on alternatives, review severity/stage/reason) when they
// carry a sentinel, so a whole secret in the digest or an input
// label does not persist. Inevitable fields (tool, job id,
// timestamps, ids, step status) are left for WholeSecretInManifest
// to fail closed on.
func (s *Sanitizer) SanitizeManifest(m *docstore.Manifest) *docstore.Manifest {
	if m == nil {
		return nil
	}
	if s.ContainsSentinelNormalized(m.WorkerImageDigest) ||
		ContainsHostPath(m.WorkerImageDigest) {
		m.WorkerImageDigest = ""
	}
	if s.ContainsSentinelNormalized(m.Recipe) {
		m.Recipe = ""
	}
	m.ExecutedOn.Arch = s.safeEnumLeaf(m.ExecutedOn.Arch, "amd64", "arm64")
	m.ExecutedOn.DeploymentProfile = s.safeEnumLeaf(
		m.ExecutedOn.DeploymentProfile, "off", "vm-doc", "pi-doc")
	sanitizeRefs := func(refs []docstore.ManifestArtifactRef) {
		for i := range refs {
			if s.ContainsSentinelNormalized(refs[i].Label) ||
				ContainsHostPath(refs[i].Label) {
				refs[i].Label = ""
			}
			refs[i].MediaType = s.SanitizeMediaType(refs[i].MediaType)
			if s.ContainsSentinelNormalized(refs[i].Role) {
				refs[i].Role = s.safeEnumLeaf("artifact", "file", "data", "item")
			}
		}
	}
	sanitizeRefs(m.Inputs)
	sanitizeRefs(m.Outputs)
	engines := m.Engines[:0]
	for _, e := range m.Engines {
		if s.ContainsSentinelNormalized(e.Name) ||
			s.ContainsSentinelNormalized(e.Version) ||
			s.ContainsSentinelNormalized(e.ModelSHA256) {
			continue
		}
		if s.ContainsSentinelNormalized(e.Backend) {
			e.Backend = ""
		}
		if s.ContainsSentinelNormalized(e.ModelName) {
			e.ModelName = ""
		}
		engines = append(engines, e)
	}
	m.Engines = engines
	for i := range m.ReviewItems {
		ri := &m.ReviewItems[i]
		if s.ContainsSentinelNormalized(ri.Severity) {
			ri.Severity = s.safeEnumLeaf("low", "medium", "high", "critical", "info")
		}
		if s.ContainsSentinelNormalized(ri.Stage) {
			ri.Stage = s.SanitizeStage(ri.Stage)
		}
		if s.ContainsSentinelNormalized(ri.Reason) {
			ri.Reason = s.safeFallback("review", "check", "inspect", "verify")
		}
		if s.ContainsSentinelNormalized(ri.FieldName) {
			ri.FieldName = ""
		}
		if s.ContainsSentinelNormalized(ri.SuggestedAction) {
			ri.SuggestedAction = ""
		}
		if s.ContainsSentinelNormalized(ri.ItemID) {
			ri.ItemID = s.safeFallback("item", "review", "entry", "r1")
		}
	}
	m.Warnings = s.SanitizeWarnings(m.Warnings)
	return m
}

// HostGenericLeaves returns the complete inventory of
// host-generated leaves that accompany worker progress and
// terminal output: every JSON key of the Result envelope
// (data, image, images, resource_links, error, struct_error),
// job_status (single and list), async tool output, job_cancel,
// artifact_manage (including the artifact summary), document_
// capabilities, structured errors and the manifest, plus the
// value ranges those fields take (states, stages, bools,
// version/done/total/review/page/slot/render counts, retry
// values, limit defaults, timestamp years, sha256/job prefixes,
// enum values, tool/recipe names, error codes and generic
// error prose). Version increments on every transition and
// progress update and done/total/review counts reach two and
// three digits in ordinary jobs, so counts 10-100 are leaves
// in their own right: a secret "10" is echoed as a whole
// version/count leaf even though it also occurs inside the
// "1000" retry leaf, which the split check's single-leaf
// substring exemption would otherwise skip (host value ranges,
// round 9). Larger numbers tile from the digit/count leaves.
// A worker fragment that completes a split secret against one
// of these known strings is a leak even though no second
// worker leaf carries the other fragment, and a secret that is
// itself one of these leaves (state, version, job_id,
// needs_review, review_count, executed_on, created_at, "4",
// "100", "image", "sha256", "2026", worker_ok, heavy_slots,
// limits) is echoed by every response (host inventory,
// rounds 7-9). Repeated leaves (false for partial and
// needs_review, 0/1 counts, sha256 key and prefix) appear as
// many times as a normal response repeats them, so whole-leaf
// tiling can use each copy once.
func HostGenericLeaves(tool, recipe, jobID string, executedOn docstore.ExecutedOn) []string {
	leaves := []string{
		jobID, tool, recipe,
		executedOn.DeploymentProfile, executedOn.Arch,
		// JSON keys: job_status / async output / job_cancel.
		"job_id", "state", "version", "tool", "recipe", "done",
		"total", "stage", "partial", "needs_review",
		"review_count", "review_items", "outputs",
		"output_artifact_id", "manifest_artifact_id",
		"result_artifact_id", "result", "result_truncated",
		"truncation", "reason", "unit", "original_size",
		"returned_size", "artifact_id", "executed_on",
		"deployment_profile", "arch", "created_at",
		"updated_at", "started_at", "completed_at", "error",
		"jobs", "next_cursor", "already_terminal",
		"killed_worker_pg", "exported_rel_path",
		"confirm_artifact_id", "idempotency_key",
		// JSON keys: structured error.
		"error_code", "hint", "next_action", "retry_after_ms",
		"needs_input", "struct_error", "ok", "_ack",
		// JSON keys: manifest.
		"schema_version", "resumed_from_job_id",
		"worker_image_digest", "inputs", "engines", "steps",
		"warnings", "sha256", "bytes", "media_type", "role",
		"label", "name", "backend", "model_name",
		"model_sha256", "step_id", "status", "finished_at",
		"duration_ms",
		"peak_rss_bytes", "input_artifact_ids",
		"output_artifact_ids", "confidence_summary",
		"item_id", "severity", "source_artifact_id",
		"source_index", "page", "overlay_artifact_id",
		"candidate_quad", "candidate_quads", "classical",
		"docaligner", "field_name", "suggested_action",
		// JSON keys: capabilities.
		"worker_ok", "document_access", "heavy_slots",
		"light_slots", "models", "limits", "max_input_bytes",
		"max_docstore_bytes", "max_principal_bytes",
		"max_job_output_bytes", "sync_timeout_ms",
		"max_wait_ms", "max_render_images",
		"max_render_total_bytes", "image_digest", "license",
		"available", "verified",
		// JSON keys: artifact_manage / render wrapper / Result
		// envelope (data, image, images, resource_links).
		"action", "docstore_used_bytes", "docstore_quota_bytes",
		"artifact", "artifacts", "retention", "pinned",
		"expires_at", "lineage_parents", "source_job_id",
		"deleted", "blob_unlinked", "freed_bytes",
		"rendered_count", "total_image_bytes",
		"render_artifact_ids", "uri", "mime_type", "size_bytes",
		"data", "image", "images", "resource_links",
		// States, stages and step statuses.
		"queued", "working", "completed", "failed",
		"cancelled", "processing", "done", "partial",
		"skipped", "running", "active", "pending", "busy",
		"in_progress", "step_1", "manifest",
		// Bools and small counts: version reaches 4 in a
		// normal lifecycle (queued/working/progress/completed)
		// and keeps incrementing past 9 with progress updates;
		// done/total/review/page/slot/render counts likewise.
		// Counts 10-100 are appended below (round 9).
		"true", "false",
		"0", "1", "2", "3", "4", "5", "6", "7", "8", "9",
		// Retry values and limit defaults.
		"1000", "2000", "5000", "25000", "20000", "2516582",
		"262144", "268435456", "536870912", "16106127360",
		// Timestamp years and id prefixes.
		"2024", "2025", "2026", "2027", "2028", "2029",
		"2030", "job", "artifact", "sha256",
		// Enum values.
		"off", "vm-doc", "pi-doc", "amd64", "arm64", "read",
		"full", "input", "output", "variant", "sidecar",
		"overlay", "preview", "contact_sheet", "diff", "render",
		"unflattened", "verify_render", "derivative", "origin",
		"read_cache", "ephemeral_sensitive", "blocking",
		"warning", "untrusted_document_text",
		"inline_result_budget", "bytes", "list", "info",
		"delete", "gc_cache", "job_cancelled",
		"application/pdf", "application/octet-stream",
		"application/json", "image/png", "image/jpeg",
		"image/webp", "image/tiff", "image/gif", "image/bmp",
		"image/heic", "image/heif", "text/plain",
		"text/markdown", "text/csv", "text/html",
		// Tool and recipe names.
		"document_capabilities", "document_compare",
		"document_extract", "document_find",
		"document_inspect", "document_ocr",
		"document_pipeline", "document_redact",
		"document_render", "document_sanitize",
		"document_search", "document_transform", "form_fill",
		"form_inspect", "image_process", "image_stitch",
		"job_cancel", "job_status", "scan_process",
		"corpus_ingest", "artifact_manage",
		"receipt_archive", "photo_scan", "searchable_pdf",
		"tax_evidence_pack", "publish_clean", "book_scan",
		"stitch_and_ocr", "form_fill_batch", "image_batch",
		"filing_proposal",
		// Generic error prose and next actions.
		"document operation failed", "operation failed",
		"request failed", "unable to complete request",
		"processing failed", "failed", "job did not finish",
		"job could not run", "could not finish", "did not run",
		"not done", "stopped", "halted",
		"document worker failed without a structured error",
		"worker output failed sanitization",
		"worker output failed manifest sanitization",
		"document worker queue is full",
		"document worker is unavailable",
		"document worker failed unexpectedly",
		"job deadline exceeded while waiting for a worker slot",
		"failed acquiring worker slot",
		"failed preparing job scratch directory",
		"docstore or principal quota exceeded while committing outputs",
		"aggregate staged output buffering limit reached",
		"worker returned off-contract completed output",
		"pagination cursor expired or parameters changed",
		"pagination cursor has expired or parameters changed",
		"docstore or principal quota exceeded",
		"arguments failed worker safety validation",
		"artifact not found", "job not found",
		"authenticated principal is missing",
		"failed cancelling job", "failed deleting artifact",
		"failed encoding capabilities", "failed listing jobs",
		"failed listing artifacts", "failed reading submitted job",
		"failed formatting job status",
		"failed formatting async tool output",
		"idempotency_key reused with different canonical arguments",
		"invalid list parameters", "invalid pagination cursor",
		"invalid principal", "job submission rejected",
		"referenced artifact or job not found",
		"tool arguments exceed maximum size",
		"unknown document tool", "unsupported document tool",
		"unsupported artifact_manage action",
		"retry_later", "fix_arguments", "list_tools",
		"check_capabilities", "manage_artifacts", "list_jobs",
		"list_artifacts", "authenticate",
		"request_document_access", "retry", "check_input",
		"provide_password_ref", "job_status",
		// Host hint and error prose (handlers, router,
		// staging, protocol): every fixed hint/message the
		// host can emit is an exposed leaf, so a secret equal
		// to its normalized form (restartlistingwithoutcursor,
		// deleteunusedartifactswithartifactmanage, the router
		// hints) is echoed verbatim (hint prose, round 10).
		"Restart listing without cursor.",
		"Delete unused artifacts with artifact_manage.",
		"Disable allow_ghostscript_fallback in the request or enable it in server config.",
		"Use engine auto, rapidocr_small, rapidocr_medium, or tesseract.",
		"Verify the deployed worker container profile matches config.json.",
		"Verify models/MANIFEST.sha256 and restart the document worker.",
		"Retry after backoff or use async execution.",
		"Retry or split the document into smaller ranges.",
		"Upload the document or verify artifact ownership.",
		"Upload the file via /docstore/v1/artifacts or place a regular single-link file inside an allowed root.",
		"Configure the referenced key in password_refs_file (0600 regular file).",
		"Call tools/list for available tools.",
		"Check required fields, enum values, bounds, and disallowed extra properties.",
		"Pass a single JSON object without duplicate keys matching the tool input schema.",
		"Pass both artifact_id and confirm_artifact_id with the same sha256:... value.",
		"The off-contract output was withheld; retry later.",
		"This principal's document_access does not permit this tool.",
		"Use a fresh idempotency_key for new parameters.",
		"Verify the artifact_id belongs to this principal.",
		"The document pack registry and access control are live, but the worker dispatch lands in a later unit; retry after the worker is deployed.",
		"document worker is not available on this instance yet",
		"arguments are not a valid JSON object",
		"arguments failed JSON Schema 2020-12 validation",
		"arguments failed safety conditional check",
		"confirm_artifact_id must exactly equal artifact_id",
		"document pack is shutting down",
		"document tool output failed schema validation",
		"document worker handshake was repeatedly invalidated",
		"document worker handshake is missing",
		"document worker queue is full or insufficient sync budget remains",
		"document worker request failed",
		"document worker deployment_profile does not match server config",
		"document_render artifact_id is not an input of this request",
		"document_render exceeded 2.4 MiB total image byte cap",
		"document_render exceeded maximum 4 images cap",
		"document_render inline images exceed 2.4 MiB total cap",
		"document_render output is not an inlineable raster image",
		"document_render produced an unreferenced staged output",
		"document_render produced duplicate staged outputs",
		"document_render produced no images",
		"document_render render_artifact_ids contains duplicates",
		"document_render rendered_count does not match render_artifact_ids",
		"document_render total_image_bytes does not match staged image bytes",
		"export destination already exists",
		"export destination already exists or violates export root confinement",
		"export path violates export_roots confinement",
		"failed canonicalizing completed result",
		"failed committing job outputs",
		"failed encoding artifact_manage output",
		"failed encoding cancel result",
		"failed encoding exported result",
		"failed encoding job list",
		"failed encoding worker args",
		"failed ingesting source document",
		"failed inspecting artifact",
		"failed retrieving job status",
		"failed running artifact garbage collection",
		"invalid document_render response payload",
		"job outputs including spilled result exceed size cap",
		"no output artifact available to export",
		"operation cancelled",
		"operation deadline exceeded",
		"operation deadline exceeded during source preflight",
		"referenced artifact not found",
		"rendered image artifact has no lineage to this request's inputs",
		"rendered image artifact not available in docstore",
		"requested password_ref could not be resolved",
		"source artifact not found",
		"source exceeds input size cap or docstore quota",
		"source path is not a regular file",
		"source path is outside configured allowed_roots or violates link policy",
		"tool schema is unavailable",
		"unknown job state",
		"worker returned non-object result",
		"ghostscript fallback is disabled by instance policy",
		"ghostscript engine is disabled by instance policy",
		"docling engine is disabled on this instance",
		"mineru engine is disabled on this instance",
		"semantic search engine is disabled on this instance",
		"semantic search is disabled on this instance",
		"outbound URL fetch is disabled on this instance",
		"rapidocr_tiny is forbidden for Japanese, Chinese, or auto language OCR",
		"requested engine is not advertised by document worker",
		"requested engine is unavailable in document worker",
		"required worker model failed integrity verification",
		"config allows ghostscript fallback but worker does not advertise ghostscript",
		"worker advertises docling while disabled by server policy",
		"worker advertises mineru while disabled by server policy",
		"unverified worker model detected",
		"docstore root is unavailable for staging verification",
		"failed inspecting staged output descriptor",
		"failed reading staged output file from descriptor",
		"invalid or duplicate staged output path",
		"invalid staged output role",
		"invalid staging directory identifier",
		"produced file count exceeds limit",
		"produced outputs exceed size cap",
		"staged output failed sha256 verification",
		"staged output file rejected by openat2 confinement",
		"staged output is not a regular file",
		"staged output must not be hardlinked",
		"staged output size does not match frame declaration or cap",
		"worker job directory is missing or failed confinement check",
		"worker jobs directory failed confinement check",
		"worker staging directory is missing or failed confinement check",
		"document pack is Linux-only",
		// Repeated inevitable leaves: partial and
		// needs_review are both false, counts repeat, and
		// sha256 is both a key and an artifact-id prefix.
		"false", "0", "1", "sha256", "job_id", "state",
		"artifact_id", "executed_on", "created_at",
	}
	// Two- and three-digit counts: version past 9, done/total
	// pages or items, review_count, page/source_index and
	// timestamp month/day/hour/minute/second components all
	// take these values as whole leaves (round 9). The
	// leading-zero forms 00-09 are exact timestamp-component
	// leaves too (round 10).
	for n := 0; n <= 9; n++ {
		leaves = append(leaves, "0"+strconv.Itoa(n))
	}
	for n := 10; n <= 100; n++ {
		leaves = append(leaves, strconv.Itoa(n))
	}
	leaves = append(leaves, protocol.ErrorCodes...)
	return leaves
}

// leavesWholeOrSplit reports whether leaves alone carry a whole
// sentinel from forms or tile one between themselves: whole
// leaves in any count plus at most 3 capped subfragments and
// at most 8 count-range fragments. Whole echo
// means a leaf IS the secret (false,
// completed, state); a short secret occurring as a substring of
// generic vocabulary (q in queued, password in
// password_required) is coincidence.
func (s *Sanitizer) leavesWholeOrSplit(leaves []string, forms []sentinelForm) bool {
	for _, leaf := range leaves {
		norm := normalizeForSentinel(leaf)
		for _, f := range forms {
			if f.norm != "" && norm == f.norm {
				return true
			}
		}
	}
	var tagged []taggedLeaf
	for _, leaf := range leaves {
		tagged = append(tagged, taggedLeaf{
			norm:      normalizeForSentinel(leaf),
			unhandled: true,
			capped:    true,
			rangeAlt:  isCountRangeLeaf(leaf),
		})
	}
	return s.splitSentinelAcrossTaggedFormsMax(tagged, forms, 3, 8, 4)
}

// HostGenericWholeOrSplit reports whether the inevitable host
// generic leaves alone carry a whole secret or tile one between
// themselves (secret "false", "0", "completed", "state", "4",
// "sha256", "2026", queued+working+completed+false+0): no
// worker output can avoid echoing it, so the request must be
// refused before dispatch/submit.
func (s *Sanitizer) HostGenericWholeOrSplit(tool, recipe, jobID string, executedOn docstore.ExecutedOn) bool {
	return s.leavesWholeOrSplit(
		HostGenericLeaves(tool, recipe, jobID, executedOn),
		s.secretForms())
}

// HostLeavesWholeOrSplit is leavesWholeOrSplit over every
// registered form, for host-schema payloads (capabilities keys)
// checked against form-field sentinels as well as secrets.
func (s *Sanitizer) HostLeavesWholeOrSplit(leaves []string) bool {
	return s.leavesWholeOrSplit(leaves, s.forms)
}

// ValueKeys returns every map key in a JSON-marshalable value,
// recursively, in sorted order per map. Host-schema keys are
// exposed leaves too: a secret equal to worker_ok, heavy_slots
// or limits is echoed by the capabilities payload even though
// no value carries it (capabilities keys, round 8).
func ValueKeys(v any) []string {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var parsed any
	if err := dec.Decode(&parsed); err != nil {
		return nil
	}
	var keys []string
	var walk func(node any)
	walk = func(node any) {
		switch n := node.(type) {
		case map[string]any:
			sorted := make([]string, 0, len(n))
			for k := range n {
				sorted = append(sorted, k)
			}
			sort.Strings(sorted)
			for _, k := range sorted {
				keys = append(keys, k)
				walk(n[k])
			}
		case []any:
			for _, elem := range n {
				walk(elem)
			}
		}
	}
	walk(parsed)
	return keys
}

// ContainsSentinelNormalized reports whether text carries a whole
// sentinel in normalized (separator-insensitive) form at any length.
// It guards numeric/bool/enum leaves (retry_after_ms, metrics,
// progress done/total, produced bytes/sha, hello slots/digest) that
// per-string sanitizers never see: a whole secret in one such leaf
// is a leak even though no split is involved.
func (s *Sanitizer) ContainsSentinelNormalized(text string) bool {
	if s.containsSentinelNormalizedPlain(text) {
		return true
	}
	// Encoded/folded whole secret in the leaf is the same echo
	// (round 11): decode before comparing, at this function's
	// any-length normalized semantics.
	return s.containsDecodedSentinelMode(text, true)
}

func (s *Sanitizer) containsSentinelNormalizedPlain(text string) bool {
	if text == "" {
		return false
	}
	norm := normalizeForSentinel(text)
	low := lowerNFC(text)
	for _, f := range s.forms {
		if strings.Contains(low, f.lower) {
			return true
		}
		if f.norm != "" && strings.Contains(norm, f.norm) {
			return true
		}
	}
	return false
}

// isFillerPad reports whether pad is filler: a repeated character
// or a short repeated pattern (xxxx, xyxyxy, 0000).
func isFillerPad(pad string) bool {
	if len(pad) <= 1 {
		return true
	}
	for period := 1; period <= 4 && period < len(pad); period++ {
		ok := true
		for i := period; i < len(pad); i++ {
			if pad[i] != pad[i-period] {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}

const (
	fragNormal = iota
	fragEdge
	fragFillerRun
)

// fragInterval is one qualifying fragment occurrence in a leaf.
// whole marks a fragment that is the entire leaf, exposed
// verbatim; anything else is a subfragment carved out of a
// longer leaf, which generic vocabulary can supply by
// coincidence and is therefore count-bounded in host joint
// checks (round 8).
type fragInterval struct {
	frag       string
	start, end int
	whole      bool
}

// fragOccurrence is a fragment interval plus its leaf group:
// identical leaves are copies of one group, and intervals used
// from a group must be assignable to distinct copies without
// overlap (split reuse false positive, round 7).
type fragOccurrence struct {
	frag      string
	group     string
	start     int
	end       int
	unhandled bool
	copies    int
	whole     bool
	// rangeWhole is a whole count-range leaf (range budget);
	// capped marks a handled/host leaf whose proper-substring
	// fragments count against the subfragment cap. Unhandled
	// worker subfragments are uncapped (round 10).
	rangeWhole bool
	capped     bool
}

// samState is one suffix-automaton state over the normalized
// sentinel, so every leaf is scanned once in O(len(leaf)) for all
// fragment lengths instead of expanding every start position with
// substring searches (split CPU, round 7).
type samState struct {
	next   map[byte]int
	link   int
	length int
}

func buildSAM(nf string, work *splitWork) ([]samState, bool) {
	if len(nf) > 65536 || !work.charge(len(nf)*8) {
		return nil, false
	}
	states := make([]samState, 1, 2*len(nf)+1)
	states[0] = samState{next: map[byte]int{}, link: -1}
	last := 0
	for i := 0; i < len(nf); i++ {
		c := nf[i]
		cur := len(states)
		states = append(states, samState{
			next: map[byte]int{}, link: 0, length: states[last].length + 1,
		})
		p := last
		for p != -1 {
			if _, ok := states[p].next[c]; ok {
				break
			}
			states[p].next[c] = cur
			p = states[p].link
		}
		if p == -1 {
			states[cur].link = 0
		} else {
			q := states[p].next[c]
			if states[p].length+1 == states[q].length {
				states[cur].link = q
			} else {
				clone := len(states)
				if !work.charge(len(states[q].next)*16 + 16) {
					return nil, false
				}
				cloneNext := make(map[byte]int, len(states[q].next))
				for k, v := range states[q].next {
					cloneNext[k] = v
				}
				states = append(states, samState{
					next: cloneNext, link: states[q].link,
					length: states[p].length + 1,
				})
				for p != -1 && states[p].next[c] == q {
					states[p].next[c] = clone
					p = states[p].link
				}
				states[q].link = clone
				states[cur].link = clone
			}
		}
		last = cur
	}
	return states, true
}

// paddedFragmentIntervals returns every qualifying proper-fragment
// occurrence of nf in leaf n. Bounds (rounds 5-8): prose padding
// of any depth for fragments of 2+ (deep prose fragments,
// including 2-3 char fragments buried in prose; tiny sentinels
// need genuinely deep padding so schema vocabulary such as
// application/pdf does not tile them), short-
// sentinel padding up to 256, filler padding (repeated char or
// pattern) for single/short fragments at any leaf length,
// fragments at the edge of an arbitrarily long leaf, and fragments
// adjacent to a long filler run deep inside a leaf. Bounds keep
// ordinary prose/schema vocabulary from tiling coincidentally:
// single letters count only filler-padded or in a short leaf, tiny
// sentinels need close/filler/edge fragments, and padded fragments
// of a long sentinel must be a substantial slice of it. Work is
// charged to the shared split budget; exceeding it fails closed.
func paddedFragmentIntervals(n, nf string, sam []samState, work *splitWork) ([]fragInterval, bool) {
	if n == "" || len(nf) < 2 {
		return nil, true
	}
	if !work.charge(len(n) * 2) {
		return nil, false
	}
	// Filler-pad queries in O(1): cumulative period-mismatch counts
	// for periods 1..4, so checking a pad never rescans it (the
	// old per-candidate pad scan was quadratic on long leaves).
	var mismatch [5][]int32
	if len(n) > 64 {
		if !work.charge(len(n) * 8) {
			return nil, false
		}
		for period := 1; period <= 4; period++ {
			cum := make([]int32, len(n)+1)
			for i := 0; i < len(n); i++ {
				cum[i+1] = cum[i]
				if i >= period && n[i] != n[i-period] {
					cum[i+1]++
				}
			}
			mismatch[period] = cum
		}
	}
	isFillerRange := func(a, b int) bool {
		if b-a <= 1 {
			return true
		}
		if mismatch[1] == nil {
			return isFillerPad(n[a:b])
		}
		for period := 1; period <= 4 && period < b-a; period++ {
			cum := mismatch[period]
			if cum[b]-cum[a+period] == 0 {
				return true
			}
		}
		return false
	}
	// Long filler-run boundaries.
	runBounds := map[int]bool{}
	for i := 0; i < len(n); {
		j := i + 1
		for j < len(n) && n[j] == n[i] {
			j++
		}
		if j-i >= 8 {
			runBounds[i] = true
			runBounds[j] = true
		}
		i = j
	}
	qualifies := func(start, end, mode int) bool {
		fragLen := end - start
		if fragLen <= 0 || fragLen >= len(nf) {
			return false
		}
		padBefore, padAfter := start, len(n)-end
		filler := mode == fragFillerRun ||
			(((start == 0 || isFillerRange(0, start)) &&
				(end == len(n) || isFillerRange(end, len(n)))) &&
				(start > 0 || end < len(n)))
		if fragLen == 1 {
			// Deep single-char decision (round 9): a lone
			// digit buried at prose depth (>64 chars of
			// padding on a side) counts when the sentinel is
			// longer than 6, mirroring the deep 2-3 char rule
			// below; a digit is not prose vocabulary, so its
			// burial is a padding signal. A deep lone letter
			// does not count: every paragraph contains most
			// letters, so counting it would tile ordinary
			// secrets (and letter-only host-path sentinels)
			// out of benign prose. Tiny sentinels likewise
			// need more than a deep lone character.
			deep := len(nf) > 6 && (padBefore > 64 || padAfter > 64) &&
				n[start] >= '0' && n[start] <= '9'
			if len(nf) > 12 && len(n) > 1 && mode != fragFillerRun && !filler && !deep {
				// Single-char substrings of short generic leaves
				// (c from vm-doc, d from amd64) tile long secrets
				// by coincidence; whole-leaf, filler and deep
				// single chars still count.
				return false
			}
			switch {
			case mode == fragFillerRun:
				return true
			case filler && (mode == fragEdge || (padBefore >= 2 && padAfter >= 2)):
				return true
			case len(n) <= 5 && len(nf) > 6:
				return true
			case deep:
				return true
			}
			return false
		}
		if fragLen == 2 || fragLen == 3 {
			// Deep prose 2-3 char fragments (round 8): a short
			// fragment buried at any prose depth counts when
			// the sentinel is long enough that tiling the rest
			// is itself evidence; tiny sentinels need deep
			// padding (>64 on a side) so ordinary schema
			// vocabulary does not tile them by coincidence.
			if len(nf) > 6 || padBefore > 64 || padAfter > 64 {
				return true
			}
		}
		if len(nf) <= 6 && fragLen < len(n) && mode != fragFillerRun && !filler &&
			fragLen*2 < len(n) &&
			(padBefore > 4 || padAfter > 4 || mode == fragEdge) {
			// Tiny sentinels tile coincidentally from ordinary
			// vocabulary at wide prose padding or as a leaf-edge
			// prefix (ap from application/pdf); close, filler
			// and mostly-fragment forms still count.
			return false
		}
		if fragLen < len(n) && len(nf) > 12 && fragLen*8 < len(nf) {
			// Padded fragments of a long sentinel must be a
			// substantial slice of it; filler/edge forms may
			// be half that size, deliberate padding being a
			// stronger signal than a prose substring.
			if !((mode != fragNormal || filler) && fragLen*16 >= len(nf)) {
				return false
			}
		}
		if mode != fragNormal {
			return true
		}
		switch {
		case padBefore <= 16 && padAfter <= 16:
			return true
		case fragLen*2 >= len(n):
			// Mostly-fragment leaf, any length.
			return true
		case len(nf) <= 12 && padBefore <= 256 && padAfter <= 256:
			// Short sentinel, padded fragment.
			return true
		case fragLen >= 4:
			// Substantial fragment at any prose depth: padding
			// past 1024 chars is still padding (deep prose
			// padding, round 7).
			return true
		case filler && padBefore <= 1024 && padAfter <= 1024:
			return true
		}
		return false
	}
	var out []fragInterval
	kept := map[string]int{}
	add := func(start, end int) {
		frag := n[start:end]
		// Map hashing of the fragment is charged by length:
		// many long qualifying fragments in a repetitive leaf
		// must fail closed, not hash quadratically for free
		// (tiling DP CPU, round 8).
		if !work.charge(len(frag)*2 + 16) {
			return
		}
		// Cap kept occurrences per fragment at twice the most
		// times it could be used tiling nf; more copies of the
		// same fragment in one leaf cannot change the verdict.
		capKept := 2 * (len(nf) / len(frag))
		if capKept < 2 {
			capKept = 2
		}
		if kept[frag] >= capKept {
			return
		}
		kept[frag]++
		out = append(out, fragInterval{frag: frag, start: start, end: end})
	}
	minFrag := 2
	if len(nf) > 12 {
		minFrag = (len(nf) + 15) / 16
		if minFrag < 2 {
			minFrag = 2
		}
	}
	state, matchLen := 0, 0
	wholeLeaf := false
	for i := 0; i < len(n); i++ {
		c := n[i]
		if next, ok := sam[state].next[c]; ok {
			state = next
			matchLen++
		} else {
			for state != -1 {
				if next, ok := sam[state].next[c]; ok {
					matchLen = sam[state].length + 1
					state = next
					break
				}
				state = sam[state].link
			}
			if state == -1 {
				state, matchLen = 0, 0
				continue
			}
		}
		if i == len(n)-1 && matchLen >= len(n) && len(n) < len(nf) {
			wholeLeaf = true
		}
		longest := matchLen
		if longest > len(nf)-1 {
			longest = len(nf) - 1
		}
		if longest < 1 {
			continue
		}
		// Candidate lengths: 1 (single-char rules), 2-3 (deep
		// prose short fragments) plus every length at/above
		// the substantial-fragment floor. The candidate loop
		// itself is charged per length examined.
		if !work.charge(longest*4 + 16) {
			return nil, false
		}
		for fragLen := 1; fragLen <= longest; fragLen++ {
			if fragLen > 3 && fragLen < minFrag {
				continue
			}
			end := i + 1
			start := end - fragLen
			if wholeLeaf && start == 0 && end == len(n) {
				continue
			}
			modes := []int{fragNormal}
			if start == 0 || end == len(n) {
				modes = append(modes, fragEdge)
			}
			if runBounds[start] || runBounds[end] {
				modes = append(modes, fragFillerRun)
			}
			for _, mode := range modes {
				if qualifies(start, end, mode) {
					add(start, end)
					break
				}
			}
			if work.exceeded {
				return nil, false
			}
		}
	}
	if wholeLeaf {
		// Whole leaf is a proper fragment of the sentinel.
		out = append([]fragInterval{{frag: n, start: 0, end: len(n), whole: true}}, out...)
	}
	return out, true
}

// paddedFragments is the distinct-fragment form, kept for callers
// that only need availability.
func paddedFragments(n, nf string) []string {
	work := &splitWork{}
	sam, ok := buildSAM(nf, work)
	if !ok {
		return nil
	}
	intervals, ok := paddedFragmentIntervals(n, nf, sam, work)
	if !ok {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, iv := range intervals {
		if !seen[iv.frag] {
			seen[iv.frag] = true
			out = append(out, iv.frag)
		}
	}
	return out
}

// fragmentsTileOccurrences reports whether occurrence intervals
// tile nf in order using at least two fragments, at least one from
// an unhandled leaf, without reusing an occurrence: intervals
// taken from one leaf group must be assignable to distinct copies
// of that leaf with no overlap on any copy. A single exposed "ab"
// therefore does not tile "abab" by reuse, and "ab"+"a"+"b" from
// the same two bytes does not tile it either, while two "ab"
// leaves or one leaf carrying both halves padded apart do (split
// reuse false positive, round 7).
//
// maxFrag > 0 bounds the capped subfragment count of a
// tiling (handled/host substrings only; unhandled worker
// subfragments are uncapped) and maxRange > 0 bounds
// count-range fragments; whole leaves never count against
// either and tile in any count (rounds 8-10).
//
// Every stage is charged to the shared work budget by the work
// it actually does -- fragment hashing by length, reachability
// transitions by substring length, DFS nodes by memo-key and
// overlap-check size -- so a 4096-char sentinel with dense
// fragment availability fails closed instead of turning the
// tiling DP into an uncharged CPU sink (round 8).
func fragmentsTileOccurrences(occs []fragOccurrence, nf string, work *splitWork, maxFrag, maxRange, maxCombined int) bool {
	byFrag := map[string][]int{}
	// Fragment classes: 0 = capped subfragment, 1 = free
	// (whole leaf or unhandled worker subfragment), 2 =
	// count-range whole leaf.
	// avail[frag][unhandled][class]
	avail := map[string][2][3]bool{}
	classOf := func(occ fragOccurrence) int {
		switch {
		case occ.rangeWhole:
			return 2
		case occ.whole || !occ.capped:
			return 1
		default:
			return 0
		}
	}
	lengthSet := map[int]bool{}
	for i, occ := range occs {
		if !work.charge(len(occ.frag)*2 + 16) {
			return true
		}
		byFrag[occ.frag] = append(byFrag[occ.frag], i)
		a := avail[occ.frag]
		u := 0
		if occ.unhandled {
			u = 1
		}
		a[u][classOf(occ)] = true
		avail[occ.frag] = a
		lengthSet[len(occ.frag)] = true
	}
	lengths := make([]int, 0, len(lengthSet))
	for l := range lengthSet {
		lengths = append(lengths, l)
	}
	sort.Ints(lengths)
	// The chosen bucket caps the total fragment count at 2
	// (only "at least two fragments" matters); the subfragment
	// bucket counts subfragments exactly up to maxFrag, since
	// whole leaves never count against the cap (round 9).
	// Without a cap the subfragment bucket saturates at 1.
	subCap := 1
	if maxFrag > 0 {
		subCap = maxFrag
	}
	rangeCap := 1
	if maxRange > 0 {
		rangeCap = maxRange
	}
	// Reachability ignoring reuse first: if no tiling exists even
	// with unlimited reuse, the exact search cannot find one.
	// State: position, usedUnhandled, subfragment count, chosen
	// bucket. Only fragment lengths that actually occur are
	// tried, and each substring lookup is charged by length.
	if !work.charge((len(nf) + 1) * (subCap + 1) * (rangeCap + 1) * 12) {
		return true
	}
	stride := 2 * (subCap + 1) * (rangeCap + 1) * 3
	reachable := make([]bool, (len(nf)+1)*stride)
	reachAt := func(pos, usedU, subCount, rangeCount, chosen int) int {
		return pos*stride + ((usedU*(subCap+1)+subCount)*(rangeCap+1)+rangeCount)*3 + chosen
	}
	reachable[reachAt(0, 0, 0, 0, 0)] = true
	for pos := 0; pos < len(nf); pos++ {
		for usedU := 0; usedU < 2; usedU++ {
			for subCount := 0; subCount <= subCap; subCount++ {
				for rangeCount := 0; rangeCount <= rangeCap; rangeCount++ {
					for chosen := 0; chosen <= 2; chosen++ {
						if !reachable[reachAt(pos, usedU, subCount, rangeCount, chosen)] {
							continue
						}
						for _, l := range lengths {
							if l > len(nf)-pos || (pos == 0 && l == len(nf)) {
								continue
							}
							if !work.charge(l + 16) {
								return true
							}
							a, ok := avail[nf[pos:pos+l]]
							if !ok {
								continue
							}
							nextChosen := chosen + 1
							if nextChosen > 2 {
								nextChosen = 2
							}
							for u := 0; u < 2; u++ {
								for class := 0; class < 3; class++ {
									if !a[u][class] {
										continue
									}
									nextSub, nextRange := subCount, rangeCount
									switch class {
									case 0:
										nextSub++
									case 2:
										nextRange++
									}
									if maxFrag > 0 && nextSub > maxFrag {
										continue
									}
									if maxRange > 0 && nextRange > maxRange {
										continue
									}
									if maxCombined > 0 && nextSub+nextRange > maxCombined {
										continue
									}
									if nextSub > subCap {
										nextSub = subCap
									}
									if nextRange > rangeCap {
										nextRange = rangeCap
									}
									reachable[reachAt(pos+l, usedU|u, nextSub, nextRange, nextChosen)] = true
								}
							}
						}
					}
				}
			}
		}
	}
	possible := false
	for subCount := 0; subCount <= subCap; subCount++ {
		for rangeCount := 0; rangeCount <= rangeCap; rangeCount++ {
			if reachable[reachAt(len(nf), 1, subCount, rangeCount, 2)] {
				possible = true
			}
		}
	}
	if !possible {
		return false
	}
	used := map[int]int{}
	usedByGroup := map[string][]fragOccurrence{}
	failed := map[string]bool{}
	// Longest fragments first: a real tiling is usually found
	// without exploring the composition space.
	descLengths := make([]int, len(lengths))
	for i, l := range lengths {
		descLengths[len(lengths)-1-i] = l
	}
	var dfs func(pos, usedU, subCount, rangeCount, chosen int) bool
	dfs = func(pos, usedU, subCount, rangeCount, chosen int) bool {
		if pos == len(nf) {
			return usedU == 1 && chosen >= 2
		}
		if !work.charge(32 + len(used)*16) {
			return true // fail closed
		}
		// Memo key over the used occurrence multiset.
		keys := make([]int, 0, len(used))
		for idx, cnt := range used {
			if cnt > 0 {
				keys = append(keys, idx)
			}
		}
		sort.Ints(keys)
		var kb strings.Builder
		fmt.Fprintf(&kb, "%d/%d/%d/%d/%d", pos, usedU, subCount, rangeCount, chosen)
		for _, idx := range keys {
			fmt.Fprintf(&kb, "/%d:%d", idx, used[idx])
		}
		memoKey := kb.String()
		if !work.charge(len(memoKey) * 2) {
			return true
		}
		if failed[memoKey] {
			return false
		}
		for _, l := range descLengths {
			if l > len(nf)-pos || (pos == 0 && l == len(nf)) {
				continue
			}
			nextCountsFor := func(occ fragOccurrence) (int, int) {
				switch classOf(occ) {
				case 0:
					return subCount + 1, rangeCount
				case 2:
					return subCount, rangeCount + 1
				default:
					return subCount, rangeCount
				}
			}
			if !work.charge(l + 16) {
				return true
			}
			frag := nf[pos : pos+l]
			for _, idx := range byFrag[frag] {
				occ := occs[idx]
				nextSub, nextRange := nextCountsFor(occ)
				if maxFrag > 0 && nextSub > maxFrag {
					continue
				}
				if maxRange > 0 && nextRange > maxRange {
					continue
				}
				if maxCombined > 0 && nextSub+nextRange > maxCombined {
					continue
				}
				if used[idx] >= occ.copies {
					continue
				}
				if !work.charge(16 + len(usedByGroup[occ.group])*16) {
					return true
				}
				// Overlap depth of intervals taken from this
				// leaf group must not exceed its copy count.
				groupUsed := usedByGroup[occ.group]
				depthOK := true
				// Max overlap including the candidate, sampled
				// at interval starts.
				points := []int{occ.start}
				for _, gu := range groupUsed {
					points = append(points, gu.start)
				}
				for _, pt := range points {
					depth := 0
					if occ.start <= pt && pt < occ.end {
						depth++
					}
					for _, gu := range groupUsed {
						if gu.start <= pt && pt < gu.end {
							depth++
						}
					}
					if depth > occ.copies {
						depthOK = false
						break
					}
				}
				if !depthOK {
					continue
				}
				used[idx]++
				usedByGroup[occ.group] = append(groupUsed, occ)
				nextChosen := chosen + 1
				if nextChosen > 2 {
					nextChosen = 2
				}
				nextU := usedU
				if occ.unhandled {
					nextU = 1
				}
				if dfs(pos+l, nextU, nextSub, nextRange, nextChosen) {
					return true
				}
				used[idx]--
				usedByGroup[occ.group] = groupUsed
				if work.exceeded {
					return true
				}
			}
		}
		failed[memoKey] = true
		return false
	}
	return dfs(0, 0, 0, 0, 0)
}

// exactOrLongSentinel is the sentinel test for machine-shaped values, where
// a 1-4 character substring match would be coincidental.
func (s *Sanitizer) exactOrLongSentinel(text string) bool {
	low := lowerNFC(text)
	for _, f := range s.forms {
		if low == f.lower || (f.runes >= longSentinelRunes && strings.Contains(low, f.lower)) {
			return true
		}
	}
	norm := normalizeForSentinel(text)
	for _, f := range s.forms {
		if len(f.norm) >= minNormalizedSentinel && strings.Contains(norm, f.norm) {
			return true
		}
	}
	return false
}

// ContainsForbidden reports whether worker prose or metadata contains a
// host path, secret marker, or any registered sentinel of any length.
func (s *Sanitizer) ContainsForbidden(text string) bool {
	if text == "" {
		return false
	}
	return ContainsHostPath(text) || reSecretMarker.MatchString(text) || s.containsSentinel(text)
}

// sanitizeContent keeps document text layout, replacing only lines that
// carry a secret or host path. A sentinel spanning lines redacts it all.
func (s *Sanitizer) sanitizeContent(raw string) string {
	redacted := s.safeRedacted()
	lines := strings.Split(stripControl(raw, true), "\n")
	for i, line := range lines {
		cleaned := reWebURL.ReplaceAllString(reLogicalURI.ReplaceAllString(line, ""), "")
		if matchesPathDetectors(cleaned) || reSecretMarker.MatchString(line) || s.containsSentinel(line) {
			lines[i] = redacted
		}
	}
	out := strings.Join(lines, "\n")
	if s.containsSentinel(strings.ReplaceAll(out, redacted, "")) {
		return redacted
	}
	return out
}

// safeFallback picks the first candidate that does not itself echo
// a sentinel or a host path. Fallback strings are host generic
// strings: when the secret equals the fallback ("processing",
// "unknown", "[redacted]", "application/octet-stream",
// "document operation failed"), returning it verbatim is the leak
// (false defaults/fallbacks, round 7).
func (s *Sanitizer) safeFallback(candidates ...string) string {
	for _, c := range candidates {
		if c == "" {
			return ""
		}
		if !s.ContainsSentinelNormalized(c) && !ContainsHostPath(c) {
			return c
		}
	}
	for _, c := range []string{
		"[redacted]", "[removed]", "[withheld]", "redacted", "removed",
		"withheld", "omitted", "processing", "unknown", "x", "y", "z",
	} {
		if !s.ContainsSentinelNormalized(c) && !ContainsHostPath(c) {
			return c
		}
	}
	return ""
}

// safeRedacted is safeFallback for redaction markers.
func (s *Sanitizer) safeRedacted() string {
	return s.safeFallback("[redacted]", "[removed]", "[withheld]",
		"redacted", "removed", "withheld", "omitted")
}

// safeBoolLeaf flips a bool default that would echo a "true"/"false"
// sentinel; ok is false when both bool spellings are sentinels and
// no safe bool exists.
func (s *Sanitizer) safeBoolLeaf(v bool) (bool, bool) {
	if !s.ExactSentinelNormalized(strconv.FormatBool(v)) {
		return v, true
	}
	if !s.ExactSentinelNormalized(strconv.FormatBool(!v)) {
		return !v, true
	}
	return v, false
}

// SafeGenericError builds a generic structured error whose code,
// message and next_action are all chosen to not echo a sentinel.
// Every protocol error code is a candidate and the message set
// spans disjoint letter sets, so even a single-character secret
// ("e", "a") has a combination that nowhere contains it:
// timeout + "job did not finish" + no next_action carries
// neither (SafeGenericError single char, round 8). NextAction
// may be empty; the schema does not require it.
func (s *Sanitizer) SafeGenericError(preferredCode string) *protocol.StructuredError {
	codes := []string{preferredCode}
	for _, c := range protocol.ErrorCodes {
		if c != preferredCode {
			codes = append(codes, c)
		}
	}
	messages := []string{
		"document operation failed", "operation failed",
		"request failed", "unable to complete request",
		"processing failed", "failed", "job did not finish",
		"job could not run", "could not finish", "did not run",
		"not done", "stopped", "halted", "x", "y", "z", "q",
	}
	nexts := []string{
		"retry_later", "fix_arguments", "retry", "check_input", "",
	}
	// Choose a code/message/next_action combination that neither
	// whole-carries the secret nor tiles it across its own
	// leaves (fallbacks, round 7).
	for _, code := range codes {
		if !protocol.ValidErrorCode(code) || s.ContainsSentinelNormalized(code) {
			continue
		}
		for _, msg := range messages {
			if s.ContainsSentinelNormalized(msg) {
				continue
			}
			for _, next := range nexts {
				if next != "" && s.ContainsSentinelNormalized(next) {
					continue
				}
				leaves := []string{code, msg}
				if next != "" {
					leaves = append(leaves, next)
				}
				if s.SplitAcrossChannels(leaves) {
					continue
				}
				return &protocol.StructuredError{
					ErrorCode:  code,
					Error:      msg,
					NextAction: next,
				}
			}
		}
	}
	// Every generic combination carries or tiles the secret.
	// Callers on secret-bearing paths refuse earlier via
	// HostGenericWholeOrSplit, so this is unreachable there;
	// pick the combination with the fewest carrying leaves
	// rather than a fixed echo.
	best := &protocol.StructuredError{
		ErrorCode: "timeout", Error: "job did not finish",
	}
	bestCarry := 3
	for _, code := range codes {
		if !protocol.ValidErrorCode(code) {
			continue
		}
		for _, msg := range messages {
			carry := 0
			if s.ContainsSentinelNormalized(code) {
				carry++
			}
			if s.ContainsSentinelNormalized(msg) {
				carry++
			}
			if carry < bestCarry {
				bestCarry = carry
				best = &protocol.StructuredError{
					ErrorCode: code, Error: msg,
				}
			}
		}
	}
	return best
}

// SafeRetryAfterMs picks a retry_after_ms value near the
// preferred one that neither whole-carries a sentinel nor tiles
// one together with the error code/message leaves. ok=false
// means omit retry_after_ms entirely: persisting the preferred
// 1000 when the secret is "1000" (or tiles with the code) is
// the echo, however generic the message replacement is
// (failJob retry echo, round 8).
func (s *Sanitizer) SafeRetryAfterMs(code, msg string, preferred int) (int, bool) {
	if preferred <= 0 {
		return 0, false
	}
	candidates := []int{
		preferred, preferred + 1, preferred - 1,
		1000, 1001, 999, 2000, 2001, 1999, 5000, 5001, 4999,
		3000, 7000, 1234, 4321,
	}
	seen := map[int]bool{}
	for _, cand := range candidates {
		if cand <= 0 || cand > 3600000 || seen[cand] {
			continue
		}
		seen[cand] = true
		leaf := strconv.Itoa(cand)
		if s.ContainsSentinelNormalized(leaf) {
			continue
		}
		if s.SplitAcrossChannels([]string{code, msg, leaf}) {
			continue
		}
		return cand, true
	}
	return 0, false
}

func (s *Sanitizer) SanitizeString(raw string, maxRunes int, fallback string) string {
	if fallback != "" {
		fallback = s.safeFallback(fallback)
	}
	if !utf8.ValidString(raw) {
		return fallback
	}
	if s.ContainsForbidden(raw) {
		return fallback
	}
	clean := stripControlChars(raw)
	if clean == "" {
		return fallback
	}
	if s.ContainsForbidden(clean) {
		return fallback
	}
	if maxRunes > 0 && utf8.RuneCountInString(clean) > maxRunes {
		out, _, _ := worker.TruncateUTF8(clean, maxRunes)
		if s.ContainsForbidden(out) {
			return fallback
		}
		return out
	}
	return clean
}

// SanitizeStage sanitizes a worker progress stage string (M5).
func (s *Sanitizer) SanitizeStage(stage string) string {
	return s.SanitizeString(stage, 64, s.safeFallback(
		"processing", "working", "running", "active", "pending",
		"busy", "in_progress"))
}

// SanitizeProducedLabel sanitizes a worker-supplied produced file label (M5).
func (s *Sanitizer) SanitizeProducedLabel(label string) string {
	if label == "" {
		return ""
	}
	if s.ContainsForbidden(label) {
		return ""
	}
	clean := docstore.SanitizeFilenameLabel(stripControlChars(label))
	if clean == "" || s.ContainsForbidden(clean) {
		return ""
	}
	return clean
}

// SanitizeMediaType keeps a well-formed worker media type that carries no
// sentinel; anything else becomes application/octet-stream (M5).
func (s *Sanitizer) SanitizeMediaType(mt string) string {
	if reStructuralValue.MatchString(mt) && strings.Contains(mt, "/") && !strings.Contains(mt, "://") {
		if !s.exactOrLongSentinel(mt) {
			return mt
		}
	} else if reMediaType.MatchString(mt) && !s.containsSentinel(mt) {
		return mt
	}
	return s.safeFallback("application/octet-stream",
		"application/x-octet-stream", "application/unknown",
		"application/binary", "text/plain")
}

// SanitizeWorkerError converts a worker.StructuredError into a contract-valid,
// B2/C-A2/M-20 sanitized protocol.StructuredError.
// SanitizeWorkerErrorWithChannels is SanitizeWorkerError plus the
// other worker channels that arrived with the error (ErrorData,
// data, produced, metrics): a secret split between the error and
// any of them, or between error fields and retry_after_ms, yields
// the generic error.
func (s *Sanitizer) SanitizeWorkerErrorWithChannels(se *worker.StructuredError, extraUnhandled, handled [][]string) *protocol.StructuredError {
	return s.sanitizeWorkerError(se, extraUnhandled, handled)
}

func (s *Sanitizer) SanitizeWorkerError(se *worker.StructuredError) *protocol.StructuredError {
	return s.sanitizeWorkerError(se, nil, nil)
}

func (s *Sanitizer) sanitizeWorkerError(se *worker.StructuredError, extraUnhandled, handled [][]string) *protocol.StructuredError {
	if se == nil {
		out := s.SafeGenericError("worker_crashed")
		out.Error = s.safeFallback(
			"document worker failed without a structured error",
			"document operation failed", "operation failed")
		return out
	}
	code := string(se.ErrorCode)
	if !protocol.ValidErrorCode(code) || s.ContainsSentinelNormalized(code) {
		code = s.SafeGenericError("worker_crashed").ErrorCode
	}
	unhandled := append([][]string{ErrorLeaves(se)}, extraUnhandled...)
	// Whole secret in a bool/enum leaf of an accompanying channel
	// (ErrorData partial, produced role/retention, manifest digest/
	// label, hello bool) is a leak the split check's single-leaf
	// exemption misses; the generic replacement itself must not
	// echo a sentinel that equals its code/message/next_action.
	whole := s.WholeSecretInLeaves(extraUnhandled...)
	if !whole {
		for _, group := range extraUnhandled {
			for _, leaf := range group {
				if s.ContainsSentinelNormalized(leaf) &&
					(leaf == "true" || leaf == "false" ||
						s.ExactSentinelNormalized(leaf)) {
					whole = true
				}
			}
		}
	}
	if s.SplitJointChannels(unhandled, handled) || whole {
		out := s.SafeGenericError(code)
		return out
	}
	msg := s.SanitizeString(se.Error, 1024, "document operation failed")
	if msg == "" {
		msg = s.SafeGenericError(code).Error
	}
	hint := ""
	if se.Hint != "" {
		hint = s.SanitizeString(se.Hint, 512, "")
	}
	nextAction := ""
	if se.NextAction != "" {
		nextAction = s.SanitizeString(se.NextAction, 128, "")
	}
	var retry *int
	if se.RetryAfterMs != nil && *se.RetryAfterMs >= 0 && *se.RetryAfterMs <= 3600000 &&
		!s.ContainsSentinelNormalized(strconv.Itoa(*se.RetryAfterMs)) {
		v := *se.RetryAfterMs
		retry = &v
	}
	var needsInput []string
	if code == "needs_input" || code == "password_required" {
		for _, item := range se.NeedsInput {
			clean := s.SanitizeString(item, 128, "")
			if clean != "" {
				needsInput = append(needsInput, clean)
			}
		}
		if code == "needs_input" && len(needsInput) == 0 {
			needsInput = []string{s.safeFallback("input", "value", "field", "data")}
		}
	}
	out := &protocol.StructuredError{
		ErrorCode:    code,
		Error:        msg,
		Hint:         hint,
		NextAction:   nextAction,
		RetryAfterMs: retry,
		NeedsInput:   needsInput,
	}
	if err := out.Validate(); err != nil {
		return s.SafeGenericError(code)
	}
	return out
}

// SanitizeWarnings filters/redacts warnings, deduplicating and capping at 64.
func (s *Sanitizer) SanitizeWarnings(warnings []string) []string {
	if s.splitSentinelAcrossLeaves(warnings) {
		return []string{}
	}
	out := make([]string, 0, len(warnings))
	seen := map[string]bool{}
	for _, w := range warnings {
		clean := s.SanitizeString(w, worker.MaxWarningCodepoints, "")
		if clean == "" || seen[clean] {
			continue
		}
		seen[clean] = true
		out = append(out, clean)
		if len(out) >= worker.MaxWarningsCount {
			break
		}
	}
	return out
}

// safeEnumLeaf picks the first enum value that does not itself
// carry a whole sentinel, so resetting arch/profile cannot echo a
// secret that equals (or sits inside) the default (amd64/off).
// When every alternative is a sentinel there is no safe enum
// value: return "" and let schema validation fail closed rather
// than echo one of them (capabilities alternatives, round 7).
func (s *Sanitizer) safeEnumLeaf(values ...string) string {
	for _, v := range values {
		if v != "" && !s.ContainsSentinelNormalized(v) {
			return v
		}
	}
	return ""
}

// safeSlotLeaf is safeEnumLeaf for slot counts: resetting to 0
// must not echo a "0" sentinel, and 1 must not echo a "1" sentinel
// either, so search a small range for a safe count.
func (s *Sanitizer) safeSlotLeaf(v int) int {
	return s.safeSlotLeafWithin(v, 64)
}

func (s *Sanitizer) safeSlotLeafWithin(v, max int) int {
	for _, cand := range slotCandidates(v, max) {
		if !s.ContainsSentinelNormalized(strconv.Itoa(cand)) {
			return cand
		}
	}
	return v
}

func slotCandidates(v, max int) []int {
	seen := map[int]bool{}
	var out []int
	add := func(c int) {
		if c >= 0 && c <= max && !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	add(v)
	for i := 0; i <= max; i++ {
		add(i)
	}
	return out
}

// SanitizeHelloAck sanitizes worker capability strings before exposing them (M5).
// Every hello field participates in the split check (proto, type,
// image_digest, deployment_profile, arch, slot counts, engine/model
// bools and model sha256 included), and a split resets every
// worker-controlled field, not just version/engines/models: arch,
// image_digest and slot counts are exposed in capabilities and the
// digest lands in manifests (hello all fields, round 5).
func (s *Sanitizer) SanitizeHelloAck(ack *worker.HelloAckFrame) *worker.HelloAckFrame {
	if ack == nil {
		return nil
	}
	cp := *ack
	if s.splitSentinelAcrossLeaves(HelloLeaves(ack)) {
		cp.WorkerVersion = s.safeFallback("unknown", "unavailable", "worker", "version")
		cp.ImageDigest = ""
		cp.Arch = s.safeEnumLeaf("amd64", "arm64")
		cp.DeploymentProfile = s.safeEnumLeaf("off", "vm-doc", "pi-doc")
		cp.HeavySlots = s.safeSlotLeaf(0)
		cp.LightSlots = s.safeSlotLeaf(0)
		cp.Warnings = []string{}
		cp.Engines = nil
		cp.Models = nil
		return &cp
	}
	cp.WorkerVersion = s.SanitizeString(cp.WorkerVersion, 64, s.safeFallback("unknown", "unavailable", "worker", "version"))
	if cp.ImageDigest != "" && (s.ContainsSentinelNormalized(cp.ImageDigest) || s.ContainsForbidden(cp.ImageDigest)) {
		cp.ImageDigest = ""
	}
	if cp.Arch != "amd64" && cp.Arch != "arm64" || s.ContainsSentinelNormalized(cp.Arch) {
		cp.Arch = s.safeEnumLeaf("amd64", "arm64")
	}
	if cp.DeploymentProfile != "vm-doc" && cp.DeploymentProfile != "pi-doc" && cp.DeploymentProfile != "off" ||
		s.ContainsSentinelNormalized(cp.DeploymentProfile) {
		cp.DeploymentProfile = s.safeEnumLeaf("off", "vm-doc", "pi-doc")
	}
	if s.ContainsSentinelNormalized(strconv.Itoa(cp.HeavySlots)) {
		cp.HeavySlots = s.safeSlotLeaf(0)
	}
	if s.ContainsSentinelNormalized(strconv.Itoa(cp.LightSlots)) {
		cp.LightSlots = s.safeSlotLeaf(0)
	}
	cp.Warnings = s.SanitizeWarnings(cp.Warnings)
	if len(cp.Engines) > 0 {
		engs := make([]worker.EngineCapability, 0, len(cp.Engines))
		for _, e := range cp.Engines {
			ce := e
			// Whole secret in the available bool leaf: drop the
			// engine rather than echo the bool (round 6).
			if s.ExactSentinelNormalized(strconv.FormatBool(ce.Available)) {
				continue
			}
			ce.Name = s.SanitizeString(ce.Name, 64, "")
			if ce.Name == "" {
				continue
			}
			if ce.Version != "" {
				ce.Version = s.SanitizeString(ce.Version, 64, "")
			}
			if ce.License != "" {
				ce.License = s.SanitizeString(ce.License, 64, "")
			}
			engs = append(engs, ce)
		}
		cp.Engines = mergeDuplicateEngines(engs)
	}
	if len(cp.Models) > 0 {
		mods := make([]worker.ModelCapability, 0, len(cp.Models))
		for _, m := range cp.Models {
			cm := m
			if s.ExactSentinelNormalized(strconv.FormatBool(cm.Verified)) {
				continue
			}
			cm.Name = s.SanitizeString(cm.Name, 128, "")
			if cm.Name == "" {
				continue
			}
			if s.ContainsSentinelNormalized(cm.SHA256) {
				continue
			}
			if cm.License != "" {
				cm.License = s.SanitizeString(cm.License, 64, "")
			}
			mods = append(mods, cm)
		}
		cp.Models = mergeDuplicateModels(mods)
	}
	return &cp
}

// vocabulary is the static set of property names and, per property key,
// the enum/const strings that key's subschema declares. The exemption
// is key-aware: an enum value declared for one key (say state=
// "completed") is worker-chosen data under any other key, and no
// exemption ever applies to an exact sentinel (B2 round 2).
type vocabulary struct {
	keys        map[string]bool
	valuesByKey map[string]map[string]bool
}

func schemaVocabulary(raw []byte) (vocabulary, error) {
	v := vocabulary{keys: map[string]bool{}, valuesByKey: map[string]map[string]bool{}}
	var root any
	if err := json.Unmarshal(raw, &root); err != nil {
		return v, err
	}
	defs := map[string]any{}
	if m, ok := root.(map[string]any); ok {
		if d, ok := m["$defs"].(map[string]any); ok {
			defs = d
		}
	}
	// collectEnum gathers enum/const strings from a property subschema,
	// resolving local $refs, without descending into nested properties
	// (those values belong to the nested keys).
	var collectEnum func(node any, out map[string]bool, depth int)
	collectEnum = func(node any, out map[string]bool, depth int) {
		if depth > 16 {
			return
		}
		switch n := node.(type) {
		case map[string]any:
			if ref, ok := n["$ref"].(string); ok {
				if name := ref[strings.LastIndex(ref, "/")+1:]; defs[name] != nil {
					collectEnum(defs[name], out, depth+1)
				}
			}
			if c, ok := n["const"].(string); ok {
				out[c] = true
			}
			if enum, ok := n["enum"].([]any); ok {
				for _, e := range enum {
					if str, ok := e.(string); ok {
						out[str] = true
					}
				}
			}
			for k, child := range n {
				if k == "properties" || k == "$defs" {
					continue
				}
				collectEnum(child, out, depth+1)
			}
		case []any:
			for _, child := range n {
				collectEnum(child, out, depth+1)
			}
		}
	}
	var walk func(node any)
	walk = func(node any) {
		switch n := node.(type) {
		case map[string]any:
			if props, ok := n["properties"].(map[string]any); ok {
				for k, propSchema := range props {
					v.keys[k] = true
					vals := map[string]bool{}
					collectEnum(propSchema, vals, 0)
					if len(vals) > 0 {
						if v.valuesByKey[k] == nil {
							v.valuesByKey[k] = map[string]bool{}
						}
						for val := range vals {
							v.valuesByKey[k][val] = true
						}
					}
				}
			}
			for _, child := range n {
				walk(child)
			}
		case []any:
			for _, child := range n {
				walk(child)
			}
		}
	}
	walk(root)
	return v, nil
}

// SanitizeWorkerJSON sanitizes every string leaf and every non-schema map
// key inside worker ResponseFrame.Data (M5). Values are exempt only when
// they are static schema vocabulary for their key or strictly
// machine-shaped, and never when they equal a sentinel; the caller
// revalidates the result against the output schema, so a redaction that
// breaks a pattern fails closed.
func (s *Sanitizer) SanitizeWorkerJSON(raw json.RawMessage, vocab vocabulary) (json.RawMessage, error) {
	if len(raw) == 0 {
		return raw, nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var parsed any
	if err := dec.Decode(&parsed); err != nil {
		return nil, err
	}
	// A secret split across leaves survives per-leaf checks; detect it
	// on the normalized concatenation and redact every leaf. A whole
	// secret inside a numeric/bool leaf or a map key also forces
	// redaction: per-leaf string sanitization never sees those, so
	// {"a":12345678} would otherwise echo a numeric secret verbatim
	// (parsed JSON leaves, round 5).
	var leaves []string
	collectLeaves(parsed, &leaves)
	force := s.splitSentinelAcrossLeaves(leaves)
	if !force {
		var typed []string
		collectTypedLeaves(parsed, &typed)
		for _, leaf := range typed {
			if s.ContainsSentinelNormalized(leaf) {
				force = true
				break
			}
		}
	}
	out := s.walkJSON(vocab, "", parsed, force)
	// Force-redaction flips bool leaves to false and numeric
	// leaves to 0, which themselves echo a "false"/"0" sentinel,
	// and a whole secret in an enum/bool leaf must never survive
	// (round 6): fail closed instead of returning it.
	var typedOut []string
	collectTypedLeaves(out, &typedOut)
	for _, leaf := range typedOut {
		if s.ContainsSentinelNormalized(leaf) {
			return nil, fmt.Errorf("worker output typed leaf carries a sentinel")
		}
	}
	var leavesOut []string
	collectLeaves(out, &leavesOut)
	if s.WholeSecretInLeaves(leavesOut) {
		return nil, fmt.Errorf("worker output leaf is a whole sentinel")
	}
	return json.Marshal(out)
}

func collectLeaves(node any, out *[]string) {
	switch v := node.(type) {
	case map[string]any:
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			*out = append(*out, k)
			collectLeaves(v[k], out)
		}
	case []any:
		for _, elem := range v {
			collectLeaves(elem, out)
		}
	case string:
		*out = append(*out, v)
	case json.Number:
		*out = append(*out, v.String())
	case bool:
		if v {
			*out = append(*out, "true")
		} else {
			*out = append(*out, "false")
		}
	case float64:
		*out = append(*out, strconv.FormatFloat(v, 'f', -1, 64))
	}
}

// collectTypedLeaves returns numeric/bool leaves: the leaves
// walkJSON does not string-sanitize. Map keys are excluded;
// walkJSON already redacts non-vocabulary and exact-sentinel keys.
func collectTypedLeaves(node any, out *[]string) {
	switch v := node.(type) {
	case map[string]any:
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			collectTypedLeaves(v[k], out)
		}
	case []any:
		for _, elem := range v {
			collectTypedLeaves(elem, out)
		}
	case json.Number:
		*out = append(*out, v.String())
	case bool:
		*out = append(*out, strconv.FormatBool(v))
	case float64:
		*out = append(*out, strconv.FormatFloat(v, 'f', -1, 64))
	}
}

func (s *Sanitizer) walkJSON(vocab vocabulary, key string, node any, forceRedact bool) any {
	switch v := node.(type) {
	case map[string]any:
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		out := make(map[string]any, len(v))
		redacted := 0
		for _, k := range keys {
			ck := k
			if forceRedact && k != "" && !vocab.keys[k] {
				redacted++
				ck = s.safeRedacted()
				if redacted > 1 {
					ck = fmt.Sprintf("%s_%d", s.safeRedacted(), redacted)
				}
			} else if reArtifactIDExact.MatchString(k) && s.containsDecodedSentinel(k) {
				// Artifact-id keys are exempt from the
				// plain substring check (a hash containing
				// a short secret by coincidence is not an
				// echo), but never from the decoded check:
				// a hex suffix encoding the whole secret
				// (sha256:<52 hex>6f7574706466 for "outpdf")
				// is the echo (round 12).
				redacted++
				ck = s.safeRedacted()
				if redacted > 1 {
					ck = fmt.Sprintf("%s_%d", s.safeRedacted(), redacted)
				}
			} else if (!vocab.keys[k] || s.exactSentinel(k)) && !reArtifactIDExact.MatchString(k) &&
				(s.ContainsForbidden(k) || stripControlChars(k) != k) {
				redacted++
				ck = s.safeRedacted()
				if redacted > 1 {
					ck = fmt.Sprintf("%s_%d", s.safeRedacted(), redacted)
				}
			}
			out[ck] = s.walkJSON(vocab, k, v[k], forceRedact)
		}
		return out
	case []any:
		if key == "warnings" || key == "remaining_warnings" {
			if forceRedact {
				return []string{}
			}
			strs := make([]string, 0, len(v))
			for _, elem := range v {
				if str, ok := elem.(string); ok {
					strs = append(strs, str)
				}
			}
			return s.SanitizeWarnings(strs)
		}
		out := make([]any, len(v))
		for i, elem := range v {
			out[i] = s.walkJSON(vocab, key, elem, forceRedact)
		}
		return out
	case string:
		if forceRedact && v != "" {
			return s.safeRedacted()
		}
		return s.sanitizeLeaf(vocab, key, v)
	case json.Number:
		if forceRedact {
			return json.Number("0")
		}
		return node
	case bool:
		if forceRedact {
			return false
		}
		return node
	default:
		return node
	}
}

func (s *Sanitizer) sanitizeLeaf(vocab vocabulary, key, v string) string {
	if v == "" {
		return v
	}
	structural := reStructuralValue.MatchString(v) || (key == "currency" && reCurrencyCode.MatchString(v))
	if !structural && (key == "cursor" || key == "next_cursor" || key == "ref") {
		_, err := worker.DecodeCursor(v, time.Unix(0, 0))
		structural = err == nil
	}
	// Vocabulary/structural exemptions never cover an encoded
	// or folded whole secret: a hex leaf that is the secret in
	// hex, or a cursor token whose decoding carries it, is the
	// echo the exemption would otherwise pass (round 11).
	if vocab.valuesByKey[key][v] && !s.exactSentinel(v) ||
		structural && !s.exactOrLongSentinel(v) {
		if s.containsDecodedSentinel(v) {
			return s.safeRedacted()
		}
		return v
	}
	switch {
	case contentKeys[key]:
		return s.sanitizeContent(v)
	case key == "stage":
		return s.SanitizeStage(v)
	case key == "label" || key == "filename":
		if clean := s.SanitizeProducedLabel(v); clean != "" {
			return clean
		}
		return s.safeRedacted()
	default:
		return s.SanitizeString(v, 0, s.safeRedacted())
	}
}
