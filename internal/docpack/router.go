package docpack

import (
	"encoding/json"
	"strings"

	"github.com/deepyeet/remote-mcp/internal/protocol"
	"github.com/deepyeet/remote-mcp/internal/worker"
)

// RouterPolicy captures the config flags enforced by the Go policy router
// (plan section 5.3).
type RouterPolicy struct {
	AllowGhostscriptFallback bool
	EnableDocling            bool
	EnableMineru             bool
	EnableSemanticSearch     bool
	EnableURLFetch           bool
}

var syncReadTools = map[string]bool{
	"document_inspect": true,
	"document_find":    true,
	"document_search":  true,
	"document_extract": true,
	"document_render":  true,
	"document_compare": true,
	"form_inspect":     true,
}

var asyncMutatingTools = map[string]bool{
	"scan_process":       true,
	"image_process":      true,
	"image_stitch":       true,
	"document_ocr":       true,
	"document_transform": true,
	"form_fill":          true,
	"document_redact":    true,
	"document_sanitize":  true,
	"document_pipeline":  true,
	"corpus_ingest":      true,
}

// IsSyncReadTool reports whether tool is one of the 7 sync worker-dispatched read tools.
func IsSyncReadTool(tool string) bool { return syncReadTools[tool] }

// IsAsyncTool reports whether tool is one of the 10 durable async tools.
func IsAsyncTool(tool string) bool { return asyncMutatingTools[tool] }

// SlotFor returns "light" or "heavy" for a worker-dispatched tool (plan section 5.2,
// matching RequestFrame.Validate rules in internal/worker/proto.go).
func SlotFor(tool string, args map[string]any) string {
	if syncReadTools[tool] || tool == "document_sanitize" {
		return "light"
	}
	if tool == "document_transform" {
		if ops, ok := args["ops"].([]any); ok {
			for _, rawOp := range ops {
				if m, ok := rawOp.(map[string]any); ok {
					switch m["op"] {
					case "optimize", "rasterize", "watermark_image", "convert":
						return "heavy"
					}
				}
			}
		}
		return "light"
	}
	return "heavy"
}

var engineRequestKeys = map[string]bool{
	"engine":           true,
	"ocr_engine":       true,
	"stitch_engine":    true,
	"backend":          true,
	"pdfa_backend":     true,
	"fallback_backend": true,
	"layout_engine":    true,
}

var ghostscriptBoolKeys = map[string]bool{
	"allow_ghostscript_fallback": true,
	"use_ghostscript":            true,
	"ghostscript_fallback":       true,
}

// truthyPolicyValue accepts bool, truthy/choice strings, nonzero
// numbers and nested enabled/choice objects or lists: a policy
// flag smuggled as "true"/"yes"/1, a choice value ("auto",
// "always", "force", the engine name itself), a fullwidth or
// homoglyph spelling (ｔｒｕｅ, truе), or {"enabled":true} must
// not bypass the bool checks if it reaches the router
// (bool keys choice/truthy, round 7).
func truthyPolicyValue(v any) bool {
	return truthyPolicyValueDepth(v, 0)
}

func truthyPolicyValueDepth(v any, depth int) bool {
	if depth > 8 {
		return false
	}
	switch t := v.(type) {
	case bool:
		return t
	case string:
		folded := strings.ToLower(strings.TrimSpace(foldPathObfuscation(t)))
		folded = strings.Trim(folded, " \t\r\n.![](){}'\"`")
		switch folded {
		case "true", "yes", "on", "1", "enabled", "enable", "allow",
			"allowed", "always", "auto", "force", "forced",
			"required", "prefer", "preferred", "y", "t", "ok",
			"✓", "✔", "☑", "fallback",
			// Choice values naming the engine itself.
			"ghostscript", "gs", "docling", "mineru", "magic-pdf",
			"magic_pdf", "magicpdf", "semantic", "semantic_search",
			"semanticsearch", "url_fetch", "fetch_url", "urlfetch",
			"fetchurl":
			return true
		}
		// Numeric strings: "01", "1.0", "-1", "+2", "1e0".
		if f, err := parsePolicyNumber(folded); err == nil && f != 0 {
			return true
		}
		// A choice string naming a known engine family under an
		// alias spelling (ghost-script-v2, ｄｏｃｌｉｎｇ).
		canon := canonicalEngineName(t)
		for _, root := range []string{"ghostscript", "docling", "mineru", "semantic"} {
			if engineFamily(canon, root) {
				return true
			}
		}
	case json.Number:
		f, err := t.Float64()
		return err == nil && f != 0
	case float64:
		return t != 0
	case int64:
		return t != 0
	case int:
		return t != 0
	case []any:
		for _, e := range t {
			if truthyPolicyValueDepth(e, depth+1) {
				return true
			}
		}
	case map[string]any:
		for k, val := range t {
			lk := normalizePolicyKey(k)
			switch lk {
			case "enabled", "enable", "allow", "allowed", "active",
				"value", "choice", "selected", "mode", "method",
				"name", "id", "type", "engine", "backend",
				"provider", "parser", "fallback", "use", "via":
				if truthyPolicyValueDepth(val, depth+1) {
					return true
				}
			default:
				// {"ghostscript": true} style nested flag.
				if isGhostscriptBoolKey(lk) || isDoclingBoolKey(lk) ||
					isMineruBoolKey(lk) || isSemanticBoolKey(lk) ||
					isURLFetchBoolKey(lk) {
					if truthyPolicyValueDepth(val, depth+1) {
						return true
					}
				}
			}
		}
	}
	return false
}

func parsePolicyNumber(s string) (float64, error) {
	// strconv without importing it into router.go's small import
	// set is not possible; use json.Number as the parser.
	return json.Number(s).Float64()
}

// extractEngineNames pulls engine names out of string, list and
// object values under an engine key: {"engines":["ghostscript"]} and
// {"engine":{"name":"ghostscript"}} are requests too (round 4).
func extractEngineNames(v any, out *[]string, depth int) {
	if depth > 8 {
		return
	}
	switch t := v.(type) {
	case string:
		if t != "" {
			*out = append(*out, t)
		}
	case []any:
		for _, e := range t {
			extractEngineNames(e, out, depth+1)
		}
	case map[string]any:
		for k, val := range t {
			lk := normalizePolicyKey(k)
			if lk == "name" || lk == "id" || lk == "type" ||
				lk == "choice" || lk == "value" || lk == "selected" ||
				lk == "mode" || lk == "method" || lk == "fallback" ||
				lk == "use" || lk == "via" || lk == "tool" ||
				isEngineRequestKey(lk) {
				extractEngineNames(val, out, depth+1)
			}
		}
	}
}

// normalizePolicyKey folds fullwidth/unicode spellings of a key to
// ASCII lowercase, so ｅｎｇｉｎｅ / allow＿ｇｈｏｓｔｓｃｒｉｐｔ
// cannot bypass policy by spelling (fullwidth bool keys, round 6).
func normalizePolicyKey(k string) string {
	return strings.ToLower(foldPathObfuscation(strings.TrimSpace(k)))
}

var languageKeys = map[string]bool{
	"languages": true, "language": true, "lang": true, "langs": true,
	"language_codes": true, "language_code": true, "lang_code": true,
	"ocr_languages": true, "ocr_language": true, "ocr_lang": true,
	"locale": true, "locales": true, "locale_code": true,
	"script": true, "writing_system": true,
}

// CheckStaticPolicy enforces config-level policy invariants recursively across
// top-level args AND all nested pipeline/transform/op steps (B4) BEFORE any
// source ingest, password resolution, or worker dispatch (M2).
func CheckStaticPolicy(tool string, args map[string]any, policy RouterPolicy) *protocol.StructuredError {
	var walk func(path []string, node any, parentLangs any) *protocol.StructuredError
	walk = func(path []string, node any, parentLangs any) *protocol.StructuredError {
		if isFormFieldMapPath(tool, path) {
			return nil
		}
		switch v := node.(type) {
		case map[string]any:
			langs := parentLangs
			for k, val := range v {
				if languageKeys[normalizePolicyKey(k)] {
					langs = val
				}
			}
			engineLangs := engineLanguageValues(tool, path, v, langs)
			for k, val := range v {
				kl := normalizePolicyKey(k)
				if isGhostscriptBoolKey(kl) {
					if truthyPolicyValue(val) && !policy.AllowGhostscriptFallback {
						return &protocol.StructuredError{
							ErrorCode:  "missing_dependency",
							Error:      "ghostscript fallback is disabled by instance policy",
							Hint:       "Disable allow_ghostscript_fallback in the request or enable it in server config.",
							NextAction: "fix_arguments",
						}
					}
				}
				if isDoclingBoolKey(kl) && truthyPolicyValue(val) && !policy.EnableDocling {
					return &protocol.StructuredError{
						ErrorCode:  "missing_dependency",
						Error:      "docling engine is disabled on this instance",
						NextAction: "fix_arguments",
					}
				}
				if isMineruBoolKey(kl) && truthyPolicyValue(val) && !policy.EnableMineru {
					return &protocol.StructuredError{
						ErrorCode:  "missing_dependency",
						Error:      "mineru engine is disabled on this instance",
						NextAction: "fix_arguments",
					}
				}
				if isEngineRequestKey(kl) {
					var names []string
					extractEngineNames(val, &names, 0)
					for _, eng := range names {
						if se := checkStaticEngineName(eng, engineLangs, policy); se != nil {
							return se
						}
					}
				}
				if isSemanticBoolKey(kl) && !policy.EnableSemanticSearch {
					if truthyPolicyValue(val) {
						return &protocol.StructuredError{
							ErrorCode:  "missing_dependency",
							Error:      "semantic search is disabled on this instance",
							NextAction: "fix_arguments",
						}
					}
				}
				if isURLFetchBoolKey(kl) && !policy.EnableURLFetch {
					if truthyPolicyValue(val) {
						return &protocol.StructuredError{
							ErrorCode:  "validation_failed",
							Error:      "outbound URL fetch is disabled on this instance",
							NextAction: "fix_arguments",
						}
					}
				}
				next := make([]string, len(path)+1)
				copy(next, path)
				next[len(path)] = k
				if se := walk(next, val, langs); se != nil {
					return se
				}
			}
		case []any:
			for _, elem := range v {
				next := make([]string, len(path)+1)
				copy(next, path)
				next[len(path)] = "*"
				if se := walk(next, elem, parentLangs); se != nil {
					return se
				}
			}
		}
		return nil
	}
	return walk(nil, args, nil)
}

// compactName lowercases and drops every separator, so ghost-script,
// ghost_script, ghost script and ghostscript compare equal.
// Fullwidth spellings fold to ASCII first.
func compactName(name string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(foldPathObfuscation(name))) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// leetCompactName is compactName over a leetspeak folding
// (0->o, 1->i, 3->e, 4->a, 5->s, 7->t, 8->b, 9->g, @->a, $->s,
// !->i, |->l), so gh0stscript / d0cling / m1neru / 9hostscript
// name their engine too (engine homoglyph, round 7). The plain
// compact form is always checked as well, so version digits in
// gs10 / ps2pdf keep their original meaning.
func leetCompactName(name string) string {
	folded := foldPathObfuscation(name)
	var b strings.Builder
	for _, r := range folded {
		switch r {
		case '0':
			b.WriteRune('o')
		case '1':
			b.WriteRune('i')
		case '3':
			b.WriteRune('e')
		case '4', '@':
			b.WriteRune('a')
		case '5', '$':
			b.WriteRune('s')
		case '7':
			b.WriteRune('t')
		case '8':
			b.WriteRune('b')
		case '9':
			b.WriteRune('g')
		case '!':
			b.WriteRune('i')
		case '|':
			b.WriteRune('l')
		case '€':
			b.WriteRune('e')
		case '£':
			b.WriteRune('l')
		case '¥':
			b.WriteRune('y')
		case '¢':
			b.WriteRune('c')
		default:
			b.WriteRune(r)
		}
	}
	return compactName(b.String())
}

// engineHelpers maps helper binaries (the engine under another
// name) to their engine family. Versioned spellings are matched by
// stripping version suffixes before lookup, so ps2pdf2, ps2pdf-v2,
// ocrmypdf16, gsdll64c and eps2eps2 cannot bypass policy by adding
// a version to a helper name (engine versioned helpers, round 5).
var engineHelpers = map[string]string{
	"gsdll": "ghostscript", "gsdll32": "ghostscript", "gsdll64": "ghostscript",
	"gsdll32c": "ghostscript", "gsdll64c": "ghostscript",
	"gswin32": "ghostscript", "gswin64": "ghostscript",
	"gswin32c": "ghostscript", "gswin64c": "ghostscript",
	"ps2pdf": "ghostscript", "ps2pdfwr": "ghostscript",
	"ps2pdf12": "ghostscript", "ps2pdf13": "ghostscript", "ps2pdf14": "ghostscript",
	"pdf2ps": "ghostscript", "eps2eps": "ghostscript", "ps2eps": "ghostscript",
	"ps2epsi": "ghostscript", "ps2ascii": "ghostscript", "pdf2dsc": "ghostscript",
	"dvipdf": "ghostscript", "gsdj": "ghostscript", "gsos2": "ghostscript",
	"gsc": "ghostscript", "gsbj": "ghostscript", "gsnd": "ghostscript",
	"gslp": "ghostscript", "printafm": "ghostscript", "pf2afm": "ghostscript",
	"ocrmypdf": "ghostscript", "ghostpdl": "ghostscript", "gpcl6": "ghostscript",
	"doclingserve": "docling", "doclingcore": "docling",
	"doclingparse": "docling", "doclingjobkit": "docling",
	"mineruapi": "mineru", "magicpdfapi": "mineru",
	"minerucli": "mineru", "mineruvlm": "mineru", "magicpdfcli": "mineru",
	"sentencetransformers": "semantic", "vectorsearch": "semantic",
	"rapidocronnxruntime": "rapidocr", "rapidocrpaddle": "rapidocr",
	"rapidocrtorch": "rapidocr", "rapidocropenvino": "rapidocr",
	"tesseractocr": "tesseract", "pytesseract": "tesseract",
}

// stripVersionSuffix removes trailing version markers from a compact
// name: digits, a trailing v, and win32/win64/c executable suffixes.
func stripVersionSuffix(compact string) string {
	for {
		trimmed := strings.TrimRight(compact, "0123456789")
		trimmed = strings.TrimSuffix(trimmed, "v")
		trimmed = strings.TrimSuffix(trimmed, "win32")
		trimmed = strings.TrimSuffix(trimmed, "win64")
		if trimmed == compact || trimmed == "" {
			return compact
		}
		compact = trimmed
	}
}

func helperFamily(compact string) (string, bool) {
	if fam, ok := engineHelpers[compact]; ok {
		return fam, true
	}
	if fam, ok := engineHelpers[stripVersionSuffix(compact)]; ok {
		return fam, true
	}
	// Helper plus a role suffix: ocrmypdf-api, ps2pdf-cli, gsdll64c
	// (compact forms), docling-serve already prefix-matches docling.
	for helper, fam := range engineHelpers {
		if strings.HasPrefix(compact, helper) {
			rest := compact[len(helper):]
			switch rest {
			case "api", "cli", "serve", "server", "core", "wr", "c",
				"win32", "win64", "win32c", "win64c":
				return fam, true
			}
			if stripVersionSuffix(rest) == "" && rest != "" {
				return fam, true
			}
		}
	}
	// Helper embedded in a longer name: myps2pdf, use-ocrmypdf2,
	// xocrmypdf name their engine too (embedded aliases, round 6).
	// Longest helper wins for determinism; short helpers (gsc)
	// only match at an edge, where the prefix rule above or a
	// tail check here applies.
	best, bestFam := "", ""
	stripped := stripVersionSuffix(compact)
	for helper, fam := range engineHelpers {
		if len(helper) >= 5 && (strings.Contains(compact, helper) ||
			strings.Contains(stripped, helper)) && len(helper) > len(best) {
			best, bestFam = helper, fam
		}
		if strings.HasSuffix(compact, helper) && len(helper) > len(best) {
			best, bestFam = helper, fam
		}
	}
	if best != "" {
		return bestFam, true
	}
	return "", false
}

// canonicalEngineName normalizes an engine name for policy comparison.
// Separators/case are folded and known aliases map to the canonical
// engine family with a normalized suffix: gs / gs10 / gswin64c /
// ghost-script-v2 -> ghostscript[_v2], docling2 / docling-v2 ->
// docling_v2, mineru2.0 -> mineru_v2_0, magic-pdf -> mineru,
// semanticsearch -> semantic_search, rapid-ocr-tiny / rapidocrtiny ->
// rapidocr_tiny, tesseract-ocr -> tesseract. Suffixes glued straight
// onto the family name (no separator), family names embedded in a
// longer name, command strings (python -m docling, gs -dBATCH),
// paths, quoted names and versioned helper binaries must not bypass
// policy (B4 rounds 3-5).
func canonicalEngineName(name string) string {
	base := strings.TrimSpace(foldPathObfuscation(name))
	base = strings.Trim(base, "'\"`")
	// Environment assignment prefix: GS=ghostscript, ENGINE=gs.
	if i := strings.Index(base, "="); i > 0 {
		if prefix := base[:i]; !strings.ContainsAny(prefix, " /\\") {
			base = strings.TrimSpace(base[i+1:])
			base = strings.Trim(base, "'\"`")
		}
	}
	// Command string: scan tokens for a known engine/helper, so
	// "python3 -m docling", "uvx mineru-api" and "gs -dBATCH" name
	// the engine they invoke. The first token is the fallback.
	if tokens := strings.FieldsFunc(base, func(r rune) bool {
		return r == ' ' || r == '\t' || r == ';' || r == '|' || r == '&'
	}); len(tokens) > 1 {
		for _, tok := range tokens {
			tok = strings.Trim(tok, "'\"`")
			switch strings.ToLower(tok) {
			case "python", "python3", "uvx", "npx", "env", "node", "-m", "--":
				continue
			}
			if strings.HasPrefix(tok, "-") {
				continue
			}
			cand := canonicalEngineName(tok)
			for _, root := range []string{"ghostscript", "docling", "mineru",
				"semantic", "rapidocr", "tesseract", "paddleocr"} {
				if engineFamily(cand, root) {
					return cand
				}
			}
		}
		base = tokens[0]
	}
	// Engine values that are paths name the binary at the leaf:
	// /usr/bin/ghostscript, C:\gs\bin\gswin64c.exe, ./docling.
	if i := strings.LastIndexAny(base, "/\\"); i >= 0 {
		base = base[i+1:]
	}
	low := strings.ToLower(strings.TrimSpace(base))
	low = strings.Trim(low, "'\"`")
	for {
		trimmed := low
		for _, ext := range []string{".exe", ".dll", ".so", ".dylib", ".bat", ".cmd", ".sh", ".py", ".jar"} {
			trimmed = strings.TrimSuffix(trimmed, ext)
		}
		if trimmed == low {
			break
		}
		low = trimmed
	}
	// Versioned shared libs: libgs.so.10, libtesseract.so.5.
	if i := strings.Index(low, ".so."); i > 0 {
		low = low[:i]
	}
	if strings.HasPrefix(low, "lib") {
		rest := low[3:]
		for _, root := range []string{"gs", "ghostscript", "tesseract",
			"docling", "mineru", "rapidocr", "paddleocr", "semantic"} {
			if strings.HasPrefix(rest, root) {
				low = rest
				break
			}
		}
	}
	low = strings.NewReplacer("-", "_", ".", "_", " ", "_", "/", "_").Replace(low)
	for strings.Contains(low, "__") {
		low = strings.ReplaceAll(low, "__", "_")
	}
	low = strings.Trim(low, "_")
	compact := compactName(low)
	leetCompact := leetCompactName(low)
	family := func(root, rest string) string {
		if rest == "" {
			return root
		}
		return root + "_" + rest
	}
	// suffixOf normalizes a remainder after a family root: a glued
	// version (v2, 2, 10) becomes v<digits>, anything else is kept
	// verbatim so distinct variants stay distinct for merging.
	suffixOf := func(rest string) string {
		if rest == "" {
			return ""
		}
		if rest[0] >= '0' && rest[0] <= '9' {
			return "v" + rest
		}
		return rest
	}
	rapidSuffix := func(rest string) string {
		rest = suffixOf(rest)
		// rapidocrtinyv2 / rapidocr_tiny_onnx -> rapidocr_tiny_*,
		// so the tiny language rule sees the variant boundary
		// whatever tail follows the variant name.
		for _, variant := range []string{"tiny", "small", "medium", "large"} {
			if strings.HasPrefix(rest, variant) && len(rest) > len(variant) {
				tail := rest[len(variant):]
				if tail[0] >= '0' && tail[0] <= '9' {
					tail = "v" + tail
				}
				return variant + "_" + tail
			}
		}
		return rest
	}
	// Family root anywhere in the compact name: my-ghostscript,
	// fallback-docling, ocr-rapidocr-tiny name their engine too.
	type rootRule struct{ root, mapped string }
	for _, rule := range []rootRule{
		{"ghostscript", "ghostscript"},
		{"rhostscript", "ghostscript"}, // гhostscript: г folds to r
		{"magicpdf", "mineru"},
		{"docling", "docling"},
		{"mineru", "mineru"},
		{"miheru", "mineru"}, // miнeru: Cyrillic н for n
		{"rapidocr", "rapidocr"},
		{"paddleocr", "paddleocr"},
		{"ppocr", "paddleocr"},
		{"semantic", "semantic"},
		{"pytesseract", "tesseract"},
		{"tesseract", "tesseract"},
	} {
		// Homoglyph spellings already folded into compact;
		// leetspeak spellings (gh0stscript) only appear in
		// leetCompact. Either naming the family counts, with
		// the suffix taken from the form that matched.
		matchCompact := compact
		i := strings.Index(compact, rule.root)
		if i < 0 {
			i = strings.Index(leetCompact, rule.root)
			matchCompact = leetCompact
		}
		if i >= 0 {
			compact = matchCompact
			rest := compact[i+len(rule.root):]
			if rule.mapped == "rapidocr" {
				// Variant before the family name: tinyrapidocr,
				// tiny-rapidocr (tail form, round 6).
				prefix := compact[:i]
				for _, variant := range []string{"tiny", "small", "medium", "large"} {
					if strings.HasSuffix(prefix, variant) {
						if rest == "" {
							return "rapidocr_" + variant
						}
						return "rapidocr_" + variant + "_" + rapidSuffix(rest)
					}
				}
				return family("rapidocr", rapidSuffix(rest))
			}
			if rule.root == "pytesseract" {
				return "tesseract"
			}
			switch rest {
			case "ocr", "serve", "server", "core", "api", "cli",
				"parse", "jobkit", "vlm", "onnxruntime", "paddle",
				"torch", "openvino":
				// Helper role suffix: tesseract-ocr,
				// docling-serve, mineru-api name the plain
				// engine family.
				return rule.mapped
			}
			return family(rule.mapped, suffixOf(rest))
		}
	}
	// gs glued to affix words: fallbackgs, gsfallback, enablegs,
	// enginegs, withgs (embedded/tail/glued aliases, round 6).
	if gsAffixCompact(compact) || gsAffixCompact(leetCompact) {
		return "ghostscript"
	}
	// gs as a token or glued version/win form: gs, gs10, gs_v2,
	// fallback_gs, use_gs_v2, gswin64c, gsx.
	if compact == "gs" || strings.HasPrefix(low, "gs_") ||
		(len(compact) > 2 && strings.HasPrefix(compact, "gs") &&
			((compact[2] >= '0' && compact[2] <= '9') ||
				strings.HasPrefix(compact, "gswin") || strings.HasPrefix(compact, "gsx"))) {
		rest := suffixOf(strings.TrimPrefix(compact, "gs"))
		rest = strings.TrimPrefix(rest, "win")
		return family("ghostscript", rest)
	}
	for _, tok := range strings.Split(low, "_") {
		if tok == "gs" || strings.HasPrefix(tok, "gswin") ||
			(len(tok) > 2 && strings.HasPrefix(tok, "gs") && tok[2] >= '0' && tok[2] <= '9') {
			return "ghostscript"
		}
	}
	if fam, ok := helperFamily(compact); ok {
		return fam
	}
	if fam, ok := helperFamily(leetCompact); ok {
		return fam
	}
	return low
}

// engineFamily reports whether a canonical engine name is root or a
// root_<suffix> variant.
func engineFamily(canonical, root string) bool {
	return canonical == root || strings.HasPrefix(canonical, root+"_")
}

// gsAffixCompact reports whether a compact name is "gs" glued to
// affix words on either side: fallbackgs, gsfallback, enablegs,
// allowgsfallback2, enablegsfallbackx, enginegs, withgs.
func gsAffixCompact(c string) bool {
	stripWords := func(s string, words []string, prefix bool) string {
		for {
			changed := false
			for _, w := range words {
				if prefix && strings.HasPrefix(s, w) && len(s) > len(w) {
					s = s[len(w):]
					changed = true
				}
				if !prefix && strings.HasSuffix(s, w) && len(s) > len(w) {
					s = s[:len(s)-len(w)]
					changed = true
				}
			}
			if !changed {
				return s
			}
		}
	}
	c = stripVersionSuffix(c)
	c = strings.TrimSuffix(c, "x")
	c = stripWords(c, []string{
		"enable", "enabled", "allow", "use", "using", "with",
		"fallback", "engine", "ocr", "pdf", "my",
	}, true)
	c = stripWords(c, []string{
		"fallback", "enabled", "enable", "engine", "version",
		"win32", "win64", "win32c", "win64c", "c", "x",
	}, false)
	c = stripVersionSuffix(c)
	return c == "gs"
}

// isGhostscriptBoolKey matches ghostscript fallback flags under alias
// spellings (allow_gs_fallback, use_ghost_script, gs_fallback, ...),
// including embedded/tail/glued/fullwidth forms (round 6).
func isGhostscriptBoolKey(kl string) bool {
	if ghostscriptBoolKeys[normalizePolicyKey(kl)] {
		return true
	}
	c := compactName(kl)
	// rhostscript is гhostscript after the Cyrillic г->r fold
	// (round 9).
	return strings.Contains(c, "ghostscript") ||
		strings.Contains(c, "rhostscript") ||
		strings.Contains(leetCompactName(kl), "ghostscript") ||
		gsAffixCompact(c)
}

// isSemanticBoolKey matches semantic-search flags under alias spellings.
func isSemanticBoolKey(kl string) bool {
	c := compactName(kl)
	return strings.Contains(c, "semantic") ||
		strings.Contains(leetCompactName(kl), "semantic") ||
		strings.Contains(c, "vectorsearch") ||
		strings.Contains(c, "embeddingsearch")
}

// isEngineBoolKey matches enable/use-style bool flags for an engine
// family under embedded/tail/glued/fullwidth spellings:
// enable_docling, use_docling, docling_enabled, magic_pdf_enabled,
// xenable_mineru_y. A bare family key ({"docling": true}) counts;
// metadata keys (docling_model, docling_timeout) do not.
func isEngineBoolKey(kl string, roots ...string) bool {
	c := compactName(kl)
	leet := leetCompactName(kl)
	for _, root := range roots {
		if c == root || leet == root {
			return true
		}
		if !strings.Contains(c, root) && !strings.Contains(leet, root) {
			continue
		}
		for _, affix := range []string{
			"enable", "use", "using", "allow", "fallback",
			"activate", "active", "flag", "mode", "choice",
			"selected", "prefer", "preferred", "force",
			"required", "always", "auto", "on", "yes",
		} {
			if strings.Contains(c, affix) || strings.Contains(leet, affix) {
				return true
			}
		}
	}
	return false
}

func isDoclingBoolKey(kl string) bool {
	return isEngineBoolKey(kl, "docling")
}

func isMineruBoolKey(kl string) bool {
	return isEngineBoolKey(kl, "mineru", "magicpdf")
}

// isURLFetchBoolKey matches URL-fetch flags under embedded/tail/
// glued/fullwidth spellings: enable_url_fetch_x, fetch_url_enabled,
// allowfetchurl.
func isURLFetchBoolKey(kl string) bool {
	c := compactName(kl)
	for _, frag := range []string{
		"urlfetch", "fetchurl", "remotefetch", "fetchremote",
		"webfetch", "fetchweb", "downloadurl", "urldownload",
		"remoteurl", "urlremote",
	} {
		if strings.Contains(c, frag) {
			return true
		}
	}
	return false
}

// isEngineRequestKey matches keys that carry an engine/backend choice,
// including suffixed spellings (fallback_engine, pdf_backend,
// search_engine, layout_provider, ...). Form-field maps are excluded
// by the caller before this is consulted.
func isEngineRequestKey(kl string) bool {
	if engineRequestKeys[normalizePolicyKey(kl)] {
		return true
	}
	c := compactName(kl)
	switch c {
	case "fallback", "choice", "mode", "method", "strategy",
		"tool", "use", "using", "via", "selected", "selection",
		"option", "preferred", "preference", "implementation",
		"driver", "processor", "converter", "ocr":
		return true
	}
	for _, suffix := range []string{
		"engine", "backend", "provider", "parser", "choice",
		"mode", "method", "strategy", "tool", "implementation",
		"driver", "processor", "converter", "fallback",
	} {
		if c == suffix || c == suffix+"s" {
			return true
		}
		if strings.HasSuffix(c, suffix) && len(c) > len(suffix) {
			return true
		}
		if strings.HasSuffix(c, suffix+"s") && len(c) > len(suffix)+1 {
			return true
		}
		// engine_name / backend_id / parser_type / choice_value
		// spellings.
		for _, tail := range []string{"name", "id", "type", "value"} {
			if c == suffix+tail || strings.HasSuffix(c, suffix+tail) {
				return true
			}
		}
	}
	return false
}

func checkStaticEngineName(engine string, langs any, policy RouterPolicy) *protocol.StructuredError {
	low := canonicalEngineName(engine)
	switch {
	case engineFamily(low, "rapidocr_tiny"):
		if hasCJKOrAutoLanguage(langs) {
			return &protocol.StructuredError{
				ErrorCode:  "validation_failed",
				Error:      "rapidocr_tiny is forbidden for Japanese, Chinese, or auto language OCR",
				Hint:       "Use engine auto, rapidocr_small, rapidocr_medium, or tesseract.",
				NextAction: "fix_arguments",
			}
		}
	case engineFamily(low, "ghostscript"):
		if !policy.AllowGhostscriptFallback {
			return &protocol.StructuredError{
				ErrorCode:  "missing_dependency",
				Error:      "ghostscript engine is disabled by instance policy",
				NextAction: "fix_arguments",
			}
		}
	case engineFamily(low, "docling"):
		if !policy.EnableDocling {
			return &protocol.StructuredError{
				ErrorCode:  "missing_dependency",
				Error:      "docling engine is disabled on this instance",
				NextAction: "fix_arguments",
			}
		}
	case engineFamily(low, "mineru"):
		if !policy.EnableMineru {
			return &protocol.StructuredError{
				ErrorCode:  "missing_dependency",
				Error:      "mineru engine is disabled on this instance",
				NextAction: "fix_arguments",
			}
		}
	case engineFamily(low, "semantic"):
		if !policy.EnableSemanticSearch {
			return &protocol.StructuredError{
				ErrorCode:  "missing_dependency",
				Error:      "semantic search engine is disabled on this instance",
				NextAction: "fix_arguments",
			}
		}
	}
	return nil
}

// policyAllowsEngine reports whether config policy permits an advertised engine.
func policyAllowsEngine(name string, policy RouterPolicy) bool {
	// "en" keeps the rapidocr_tiny language rule out of this check.
	return checkStaticEngineName(name, []any{"en"}, policy) == nil
}

// ApplyPolicyToHello returns a copy of hello in which engines disabled by
// config are marked unavailable, so neither dispatch checks nor
// capabilities treat a worker advertisement as overriding policy (B4).
// Duplicate advertisements of the same canonical engine are merged
// with Available = AND, so a second "ghostscript: available" entry
// cannot override an unavailable/policy-disabled one (B4 round 2).
func ApplyPolicyToHello(hello *worker.HelloAckFrame, policy RouterPolicy) *worker.HelloAckFrame {
	if hello == nil {
		return nil
	}
	cp := *hello
	cp.Engines = mergeDuplicateEngines(hello.Engines)
	for i := range cp.Engines {
		if !policyAllowsEngine(cp.Engines[i].Name, policy) {
			cp.Engines[i].Available = false
		}
	}
	cp.Models = mergeDuplicateModels(hello.Models)
	return &cp
}

func mergeDuplicateEngines(in []worker.EngineCapability) []worker.EngineCapability {
	out := make([]worker.EngineCapability, 0, len(in))
	index := map[string]int{}
	for _, e := range in {
		key := canonicalEngineName(e.Name)
		if i, ok := index[key]; ok {
			out[i].Available = out[i].Available && e.Available
			continue
		}
		index[key] = len(out)
		out = append(out, e)
	}
	return out
}

func mergeDuplicateModels(in []worker.ModelCapability) []worker.ModelCapability {
	out := make([]worker.ModelCapability, 0, len(in))
	index := map[string]int{}
	for _, m := range in {
		key := canonicalEngineName(m.Name)
		if i, ok := index[key]; ok {
			out[i].Verified = out[i].Verified && m.Verified
			continue
		}
		index[key] = len(out)
		out = append(out, m)
	}
	return out
}

// ValidateHelloAgainstConfig verifies a worker hello_ack frame is compatible
// with the instance's configured deployment_profile (B4).
func ValidateHelloAgainstConfig(hello *worker.HelloAckFrame, profile protocol.DeploymentProfile) *protocol.StructuredError {
	if hello == nil {
		return &protocol.StructuredError{
			ErrorCode:  "worker_unavailable",
			Error:      "document worker handshake is missing",
			NextAction: "retry_later",
		}
	}
	if profile.Valid() && profile != protocol.ProfileOff && hello.DeploymentProfile != string(profile) {
		return &protocol.StructuredError{
			ErrorCode:  "worker_crashed",
			Error:      "document worker deployment_profile does not match server config",
			Hint:       "Verify the deployed worker container profile matches config.json.",
			NextAction: "check_capabilities",
		}
	}
	return nil
}

// CheckHelloPolicy validates all top-level and nested engine/ghostscript
// requests and required models against a fresh worker HelloAckFrame (B4).
func CheckHelloPolicy(tool string, args map[string]any, hello *worker.HelloAckFrame) *protocol.StructuredError {
	if hello == nil {
		return nil
	}
	var walk func(path []string, node any, parentLangs any) *protocol.StructuredError
	walk = func(path []string, node any, parentLangs any) *protocol.StructuredError {
		if isFormFieldMapPath(tool, path) {
			return nil
		}
		switch v := node.(type) {
		case map[string]any:
			langs := parentLangs
			for k, val := range v {
				if languageKeys[normalizePolicyKey(k)] {
					langs = val
				}
			}
			engineLangs := engineLanguageValues(tool, path, v, langs)
			for k, val := range v {
				kl := normalizePolicyKey(k)
				if isGhostscriptBoolKey(kl) {
					if truthyPolicyValue(val) {
						if se := checkHelloEngine("ghostscript", hello, true); se != nil {
							return se
						}
					}
				}
				if isDoclingBoolKey(kl) && truthyPolicyValue(val) {
					if se := checkHelloEngine("docling", hello, true); se != nil {
						return se
					}
				}
				if isMineruBoolKey(kl) && truthyPolicyValue(val) {
					if se := checkHelloEngine("mineru", hello, true); se != nil {
						return se
					}
				}
				if isEngineRequestKey(kl) {
					var names []string
					extractEngineNames(val, &names, 0)
					for _, eng := range names {
						if eng == "auto" {
							continue
						}
						if engineFamily(canonicalEngineName(eng), "rapidocr_tiny") && hasCJKOrAutoLanguage(engineLangs) {
							return &protocol.StructuredError{
								ErrorCode:  "validation_failed",
								Error:      "rapidocr_tiny is forbidden for Japanese, Chinese, or auto language OCR",
								Hint:       "Use engine auto, rapidocr_small, rapidocr_medium, or tesseract.",
								NextAction: "fix_arguments",
							}
						}
						if se := checkHelloEngine(eng, hello, requiresAdvertisement(eng)); se != nil {
							return se
						}
					}
				}
				next := make([]string, len(path)+1)
				copy(next, path)
				next[len(path)] = k
				if se := walk(next, val, langs); se != nil {
					return se
				}
			}
		case []any:
			for _, elem := range v {
				next := make([]string, len(path)+1)
				copy(next, path)
				next[len(path)] = "*"
				if se := walk(next, elem, parentLangs); se != nil {
					return se
				}
			}
		}
		return nil
	}
	if se := walk(nil, args, nil); se != nil {
		return se
	}

	recipe, _ := args["recipe"].(string)
	for _, m := range hello.Models {
		if !m.Verified && toolUsesModel(tool, recipe, m.Name) {
			return &protocol.StructuredError{
				ErrorCode:  "model_missing",
				Error:      "required worker model failed integrity verification",
				Hint:       "Verify models/MANIFEST.sha256 and restart the document worker.",
				NextAction: "check_capabilities",
			}
		}
	}
	return nil
}

// CheckPolicy enforces both static config policy and live hello_ack capability
// checks across top-level and nested arguments (B4).
func CheckPolicy(tool string, args map[string]any, policy RouterPolicy, hello *worker.HelloAckFrame) *protocol.StructuredError {
	if se := CheckStaticPolicy(tool, args, policy); se != nil {
		return se
	}
	return CheckHelloPolicy(tool, args, hello)
}

// engineLanguageValues returns every language value that can
// govern an engine named in the map at path: the inherited or
// sibling language plus language values nested in descendants
// of that map ({"engine":"rapidocr_tiny","language":"en",
// "options":{"language":"ja"}}). A descendant CJK language
// cannot hide behind a sibling "en" (nested descendant
// language, round 9). Sibling steps are not descendants, so a
// later tesseract/ja step does not block an earlier tiny/en
// step. Form-field maps are excluded.
func engineLanguageValues(tool string, path []string, node map[string]any, inherited any) []any {
	var out []any
	if inherited != nil {
		out = append(out, inherited)
	}
	var walk func(path []string, node any, depth int)
	walk = func(path []string, node any, depth int) {
		if depth > 16 || isFormFieldMapPath(tool, path) {
			return
		}
		switch v := node.(type) {
		case map[string]any:
			for k, val := range v {
				if languageKeys[normalizePolicyKey(k)] {
					out = append(out, val)
				}
				next := make([]string, len(path)+1)
				copy(next, path)
				next[len(path)] = k
				walk(next, val, depth+1)
			}
		case []any:
			for _, elem := range v {
				next := make([]string, len(path)+1)
				copy(next, path)
				next[len(path)] = "*"
				walk(next, elem, depth+1)
			}
		}
	}
	walk(path, node, 0)
	return out
}

func hasCJKOrAutoLanguage(raw any) bool {
	if raw == nil {
		return true // default auto
	}
	var codes []string
	var collect func(v any, depth int)
	collect = func(v any, depth int) {
		if depth > 8 {
			return
		}
		switch t := v.(type) {
		case string:
			for _, part := range strings.FieldsFunc(t, func(r rune) bool {
				return r == ',' || r == ';' || r == ' ' || r == '+' ||
					r == '/' || r == '|' || r == ':'
			}) {
				codes = append(codes, part)
			}
		case []any:
			for _, e := range t {
				collect(e, depth+1)
			}
		case map[string]any:
			// Nested descendant language objects:
			// {"primary":{"code":"ja"}}, {"name":"中文"} and
			// {"ja":true} all name their language somewhere
			// in the subtree, so collect keys and values
			// recursively (nested language, round 9).
			for k, val := range t {
				collect(k, depth+1)
				collect(val, depth+1)
			}
		}
	}
	collect(raw, 0)
	if len(codes) == 0 {
		return true
	}
	for _, c := range codes {
		// Fullwidth/homoglyph language values (ｊａ－ＪＰ, ｊｐｎ,
		// аuto) fold to ASCII before comparison; native names
		// and script tags name CJK too (fullwidth language,
		// round 7).
		l := strings.ToLower(strings.TrimSpace(foldPathObfuscation(c)))
		l = strings.ReplaceAll(l, "_", "-")
		l = strings.ReplaceAll(l, ".", "-")
		// Native-script names as substrings: 简体中文, 繁體中文,
		// 中文简体 and 日本語です name CJK however they are
		// compounded, as does any kana/han/hangul spelling of
		// a language value (native script substrings, round 9).
		for _, r := range l {
			if (r >= 0x3040 && r <= 0x30FF) || // hiragana/katakana
				(r >= 0x3400 && r <= 0x9FFF) || // han
				(r >= 0x1100 && r <= 0x11FF) || // hangul jamo
				(r >= 0xAC00 && r <= 0xD7AF) { // hangul syllables
				return true
			}
		}
		for _, name := range []string{
			"japanese", "chinese", "korean", "korea", "mandarin",
			"cantonese", "japan", "china", "zhongwen", "nihongo",
			"hangul", "putonghua", "guoyu", "huayu",
		} {
			if strings.Contains(l, name) {
				return true
			}
		}
		switch l {
		case "auto", "auto-detect", "autodetect", "*", "und", "detect",
			"hans", "hant", "jpan", "kore",
			// RapidOCR/PaddleOCR language names (rounds 8-9):
			// ch, japan, korea/korean and chinese_cht are the
			// engine's own spellings, not ISO codes.
			"ch", "nippon", "cht", "simplified-chinese",
			"traditional-chinese":
			return true
		}
		base := l
		if i := strings.Index(base, "-"); i > 0 {
			base = base[:i]
		}
		switch base {
		case "ja", "jpn", "jp", "zh", "zho", "chi", "cmn", "yue",
			"ko", "kor", "hans", "hant", "jpan", "kore",
			"ch", "japan", "china", "cht":
			return true
		}
		if strings.HasPrefix(l, "chi-") || l == "chi-sim" || l == "chi-tra" {
			return true
		}
		// Script subtag anywhere: und-Jpan, zh-Hans, ko-Kore.
		for _, part := range strings.Split(l, "-") {
			switch part {
			case "hans", "hant", "jpan", "kore":
				return true
			}
		}
	}
	return false
}

func checkHelloEngine(requested string, hello *worker.HelloAckFrame, requirePresent bool) *protocol.StructuredError {
	if len(hello.Engines) == 0 {
		if requirePresent {
			return &protocol.StructuredError{
				ErrorCode:  "missing_dependency",
				Error:      "requested engine is unavailable in document worker",
				NextAction: "check_capabilities",
			}
		}
		return nil
	}
	reqLow := canonicalEngineName(requested)
	matched := false
	for _, e := range hello.Engines {
		eLow := canonicalEngineName(e.Name)
		// Exact canonical match only: a generic "rapidocr"
		// advertisement must not satisfy rapidocr_tiny/small, and a
		// family advertisement must not satisfy a versioned request
		// (rapidocr prefix minor, round 3).
		if eLow == reqLow {
			matched = true
			// Fail closed on duplicate advertisements: any matching
			// unavailable entry makes the engine unavailable.
			if !e.Available {
				return &protocol.StructuredError{
					ErrorCode:  "missing_dependency",
					Error:      "requested engine is unavailable in document worker",
					NextAction: "check_capabilities",
				}
			}
		}
	}
	if matched {
		return nil
	}
	if requirePresent {
		return &protocol.StructuredError{
			ErrorCode:  "missing_dependency",
			Error:      "requested engine is not advertised by document worker",
			NextAction: "check_capabilities",
		}
	}
	return nil
}

func requiresAdvertisement(engine string) bool {
	low := canonicalEngineName(engine)
	for _, prefix := range []string{"ghostscript", "docling", "mineru", "semantic", "rapidocr", "tesseract"} {
		if engineFamily(low, prefix) {
			return true
		}
	}
	return false
}

func toolUsesModel(tool, recipe, modelName string) bool {
	low := compactName(modelName)
	switch tool {
	case "document_ocr":
		return strings.Contains(low, "rapidocr") || strings.Contains(low, "ocr")
	case "scan_process":
		return strings.Contains(low, "docaligner") || strings.Contains(low, "docquad") || strings.Contains(low, "uvdoc")
	case "document_pipeline":
		switch recipe {
		case "receipt_archive", "tax_evidence_pack", "book_scan", "stitch_and_ocr":
			return strings.Contains(low, "rapidocr") || strings.Contains(low, "ocr") ||
				strings.Contains(low, "docaligner") || strings.Contains(low, "docquad") || strings.Contains(low, "uvdoc")
		case "searchable_pdf":
			return strings.Contains(low, "rapidocr") || strings.Contains(low, "ocr")
		case "photo_scan":
			return strings.Contains(low, "docaligner") || strings.Contains(low, "docquad") || strings.Contains(low, "uvdoc")
		}
	}
	return false
}

// CapabilityWarnings cross-checks config policy against hello_ack capabilities
// (plan section 3.4, B4).
func CapabilityWarnings(policy RouterPolicy, hello *worker.HelloAckFrame) []string {
	if hello == nil {
		return []string{"worker_unavailable"}
	}
	var out []string
	if policy.AllowGhostscriptFallback {
		found := false
		for _, e := range hello.Engines {
			if engineFamily(canonicalEngineName(e.Name), "ghostscript") && e.Available {
				found = true
				break
			}
		}
		if !found {
			out = append(out, "config allows ghostscript fallback but worker does not advertise ghostscript")
		}
	}
	if !policy.EnableDocling {
		for _, e := range hello.Engines {
			if c := canonicalEngineName(e.Name); engineFamily(c, "docling") && e.Available {
				out = append(out, "worker advertises docling while disabled by server policy")
				break
			}
		}
	}
	if !policy.EnableMineru {
		for _, e := range hello.Engines {
			if c := canonicalEngineName(e.Name); engineFamily(c, "mineru") && e.Available {
				out = append(out, "worker advertises mineru while disabled by server policy")
				break
			}
		}
	}
	for _, m := range hello.Models {
		if !m.Verified {
			out = append(out, "unverified worker model detected")
			break
		}
	}
	return out
}
