// Package worker defines the v1 Unix domain socket wire protocol frames,
// length-prefixed framing codec, RFC 8785-compatible canonical JSON & SHA-256
// hashing, CRC-32/IEEE state envelope verification, versioned cursor/hit_ref
// codec with params_hash & kind binding, structured error validation, defaults
// normalization, runtime safety conditionals, and canonical coordinate/page/
// timestamp/path validators shared between Go and the Python worker.
//
// ENFORCEMENT GATE (NOT ADVISORY): JSON Schema 2020-12 plus runtime validation
// in this package is a mandatory fail-closed enforcement gate on both Go and
// Python sides; violations MUST be rejected before execution or persistence.
//
// Runtime code in this package uses the Go standard library only.
package worker

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"math"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	// ProtoVersion is the exact wire protocol version required on all frames.
	ProtoVersion = 1
	// MaxFrameBytes is the maximum allowed wire frame UTF-8 JSON payload size (4 MiB).
	MaxFrameBytes = 4 << 20
	// MaxWorkerArgsBytes is the maximum compact UTF-8 JSON byte size of RequestFrame.args (512 KiB).
	MaxWorkerArgsBytes = 512 << 10
	// MaxResponseDataBytes is the maximum compact UTF-8 JSON byte size of ResponseFrame.data (1 MiB).
	MaxResponseDataBytes = 1 << 20
	// MaxErrorDataBytes is the maximum compact UTF-8 JSON byte size of ResponseFrame.error_data (64 KiB).
	MaxErrorDataBytes = 64 << 10
	// MaxInlineResultBytes is the maximum compact UTF-8 JSON byte size of inline job_status.result (256 KiB).
	MaxInlineResultBytes = 256 << 10
	// MaxProducedFiles is the maximum number of staged files per response frame.
	MaxProducedFiles = 256
	// MaxProducedTotalBytes is the protocol hard cap on total produced bytes per response (1 GiB).
	MaxProducedTotalBytes = 1 << 30
	// MaxAckFieldCodepoints is the UTF-8 safe per-field truncation budget for ConvertAck scalar strings.
	MaxAckFieldCodepoints = 200
	// MaxWarningsCount is the maximum number of warnings in a frame/response.
	MaxWarningsCount = 64
	// MaxWarningCodepoints is the maximum Unicode codepoint length of a single warning string.
	MaxWarningCodepoints = 512
	// MaxProgressFramesPerJob is the hard cap on progress frames emitted per job.
	MaxProgressFramesPerJob = 200
	// ProgressMaxHz is the maximum progress emission frequency.
	ProgressMaxHz = 2
	// HeartbeatIntervalSec is the maximum interval between worker heartbeats.
	HeartbeatIntervalSec = 15
	// MaxJSONDepth is the shared maximum JSON container nesting depth enforced iteratively
	// across all parsers, canonicalizers, scanners, normalizers, frames, cursors, and state records.
	// Deepest legitimate payload across all 21 tools + state envelopes is ~8-10 levels; 32 gives >3x headroom.
	MaxJSONDepth = 32
	// MaxKnownFieldPaths caps KnownFieldPaths output (R7): branching shared/cyclic
	// in-memory structures can otherwise mint exponentially many distinct paths
	// within the depth cap. Beyond the cap the result is a partial (fail-closed
	// for phantom checks) set of at most this many paths.
	MaxKnownFieldPaths = 100000
	// ReadDeadlineSec is the Go async socket read deadline for detecting wedged workers.
	ReadDeadlineSec = 30
)

// Sentinel errors returned by protocol codecs and validators.
var (
	ErrFrameEmpty           = errors.New("frame length is zero")
	ErrFrameTooLarge        = errors.New("frame exceeds MaxFrameBytes")
	ErrArgsTooLarge         = errors.New("request args exceeds MaxWorkerArgsBytes")
	ErrDataTooLarge         = errors.New("response data exceeds MaxResponseDataBytes")
	ErrErrorDataTooLarge    = errors.New("response error_data exceeds MaxErrorDataBytes")
	ErrInlineResultTooLarge = errors.New("completed job result exceeds MaxInlineResultBytes")
	ErrTooManyFiles         = errors.New("produced_files exceeds MaxProducedFiles")
	ErrInvalidProto         = errors.New("unsupported protocol version")
	ErrInvalidFrame         = errors.New("invalid worker frame")
	ErrMaxDepthExceeded     = errors.New("JSON nesting depth exceeds MaxJSONDepth")
	ErrDuplicateJSONKey     = errors.New("duplicate JSON object key")
	ErrLoneSurrogate        = errors.New("lone UTF-16 surrogate forbidden")
	ErrCursorStale          = errors.New("cursor_stale")
	ErrInvalidCursor        = errors.New("invalid cursor token")
	ErrInvalidErrorCode     = errors.New("invalid error_code")
	ErrInvalidPageRange     = errors.New("invalid page range")
	ErrInvalidCoordinates   = errors.New("invalid coordinates")
	ErrInvalidRelPath       = errors.New("invalid exported_rel_path")
	ErrInvalidTimestamp     = errors.New("invalid RFC 3339 timestamp")
	ErrSecretViolation      = errors.New("secret policy violation")
	ErrHostPathSmuggling    = errors.New("host filesystem path forbidden in worker args")
	ErrPreviewGateFailed    = errors.New("preview gate failed")
	ErrPreviewBindMismatch  = errors.New("preview binding hash mismatch")
	ErrInvalidStateRecord   = errors.New("invalid state record envelope")
	ErrCRCMismatch          = errors.New("state record CRC-32/IEEE mismatch")
	ErrSafetyConditional    = errors.New("tool input safety conditional failed")
)

// wrapFrameDepthError adds the ErrInvalidFrame context sentinel to a depth
// error crossing a frame boundary, preserving ErrMaxDepthExceeded (and any
// other sentinel already in the chain) via dual %w wrapping (R7), mirroring
// the cursor/state-record dual wrapping from R6. Non-depth errors and
// already-frame-wrapped errors pass through unchanged.
func wrapFrameDepthError(err error) error {
	if err != nil && errors.Is(err, ErrMaxDepthExceeded) && !errors.Is(err, ErrInvalidFrame) {
		return fmt.Errorf("%w: %w", ErrInvalidFrame, err)
	}
	return err
}

var (
	reArtifactID       = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	reSHA256Hex        = regexp.MustCompile(`^[0-9a-f]{64}$`)
	reCRC32Hex         = regexp.MustCompile(`^[0-9a-f]{8}$`)
	reRequestID        = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
	reJobID            = regexp.MustCompile(`^job_[A-Za-z0-9_-]{8,64}$`)
	reSnapshotID       = regexp.MustCompile(`^snap_[A-Za-z0-9_-]{4,64}$`)
	rePrincipalHash    = regexp.MustCompile(`^[0-9a-f]{16,64}$`)
	rePasswordRef      = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
	reIdempotencyKey   = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
	reRelStagingPath   = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]*(/[A-Za-z0-9_][A-Za-z0-9._-]*)*$`)
	reExportedRelPath  = regexp.MustCompile(`^[A-Za-z0-9_]([A-Za-z0-9._ -]*[A-Za-z0-9_-])?(/[A-Za-z0-9_]([A-Za-z0-9._ -]*[A-Za-z0-9_-])?)*$`)
	reLabel            = regexp.MustCompile(`^[^/\\\x00-\x1f\x7f]+$`)
	reQuadOverrideKey  = regexp.MustCompile(`^(sha256:[0-9a-f]{64}|0|[1-9][0-9]{0,3})$`)
	reTruncatedField   = regexp.MustCompile(`^[A-Za-z_]([A-Za-z0-9_-]*[A-Za-z0-9_])?(\[[0-9]+\])*(\.[A-Za-z_]([A-Za-z0-9_-]*[A-Za-z0-9_])?(\[[0-9]+\])*)*$`)
	reCursorToken      = regexp.MustCompile(`^v1:[A-Za-z0-9_-]+$`)
	rePageRangeGrammar = regexp.MustCompile(`^[1-9][0-9]*(-([1-9][0-9]*)?)?(,[1-9][0-9]*(-([1-9][0-9]*)?)?)*$`)
	reWinDrivePrefix   = regexp.MustCompile(`^[A-Za-z]:[/\\]`)
	rePhash            = regexp.MustCompile(`^[0-9a-f]{16,64}$`)
	reCurrencyISO4217  = regexp.MustCompile(`^[A-Z]{3}$`)
	reTimestampRFC3339 = regexp.MustCompile(`^((000[1-9]|00[1-9][0-9]|0[1-9][0-9]{2}|[1-9][0-9]{3})-((0[13578]|1[02])-(0[1-9]|[12][0-9]|3[01])|(0[469]|11)-(0[1-9]|[12][0-9]|30)|02-(0[1-9]|1[0-9]|2[0-8]))|([0-9]{2}(0[48]|[2468][048]|[13579][26])|(0[48]|[2468][048]|[13579][26])00)-02-29)T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](\.[0-9]{1,9})?(Z|[+-]([01][0-9]|2[0-3]):[0-5][0-9])$`)
)

// ErrorCode is the exact 29-value machine-routable error code enum (Plan 4.2).
type ErrorCode string

var validErrorCodes = map[ErrorCode]struct{}{
	"encrypted_pdf":         {},
	"password_required":     {},
	"password_wrong":        {},
	"xfa_form":              {},
	"signed_form_protected": {},
	"unsupported_format":    {},
	"missing_dependency":    {},
	"model_missing":         {},
	"low_confidence_review": {},
	"no_document":           {},
	"output_exists":         {},
	"path_outside_roots":    {},
	"queue_full":            {},
	"worker_unavailable":    {},
	"worker_crashed":        {},
	"worker_restarted":      {},
	"resource_limit":        {},
	"budget_exceeded":       {},
	"timeout":               {},
	"cancelled":             {},
	"validation_failed":     {},
	"redaction_residue":     {},
	"form_field_unknown":    {},
	"form_value_invalid":    {},
	"unmapped_glyphs":       {},
	"signature_invalid":     {},
	"duplicate_of":          {},
	"cursor_stale":          {},
	"needs_input":           {},
}

var allMCPTools = map[string]struct{}{
	"document_capabilities": {},
	"document_inspect":      {},
	"document_find":         {},
	"document_search":       {},
	"document_extract":      {},
	"document_render":       {},
	"document_compare":      {},
	"form_inspect":          {},
	"scan_process":          {},
	"image_process":         {},
	"image_stitch":          {},
	"document_ocr":          {},
	"document_transform":    {},
	"form_fill":             {},
	"document_redact":       {},
	"document_sanitize":     {},
	"document_pipeline":     {},
	"corpus_ingest":         {},
	"artifact_manage":       {},
	"job_status":            {},
	"job_cancel":            {},
}

var asyncTools = map[string]struct{}{
	"scan_process":       {},
	"image_process":      {},
	"image_stitch":       {},
	"document_ocr":       {},
	"document_transform": {},
	"form_fill":          {},
	"document_redact":    {},
	"document_sanitize":  {},
	"document_pipeline":  {},
	"corpus_ingest":      {},
}

var workerSyncLightTools = map[string]struct{}{
	"document_inspect": {},
	"document_find":    {},
	"document_search":  {},
	"document_extract": {},
	"document_render":  {},
	"document_compare": {},
	"form_inspect":     {},
}

var workerHeavyAsyncTools = map[string]struct{}{
	"scan_process":      {},
	"image_process":     {},
	"image_stitch":      {},
	"document_ocr":      {},
	"form_fill":         {},
	"document_redact":   {},
	"document_pipeline": {},
	"corpus_ingest":     {},
}

var workerSecretForbiddenTools = map[string]struct{}{
	"document_compare": {},
	"scan_process":     {},
	"image_process":    {},
	"image_stitch":     {},
	"corpus_ingest":    {},
}

// forbiddenInlineSecretKeys are normalized keys rejected anywhere outside
// whitelisted document form-field-name maps (B4). Normalization lowercases
// ASCII and drops EVERY non-alphanumeric character, so snake_case,
// camelCase, kebab-case, dot-case, slash/colon/plus/at-sign forms match
// identically (apiKey, api_key, api-key, api/key, api:key, accessToken).
var forbiddenInlineSecretKeys = map[string]struct{}{
	"password":      {},
	"passwords":     {},
	"passwd":        {},
	"secret":        {},
	"secrets":       {},
	"userpassword":  {},
	"ownerpassword": {},
	"pdfpassword":   {},
	"passphrase":    {},
	"token":         {},
	"accesstoken":   {},
	"refreshtoken":  {},
	"authtoken":     {},
	"bearertoken":   {},
	"apikey":        {},
	"privatekey":    {},
	"clientsecret":  {},
	"credential":    {},
	"credentials":   {},
	"signedurl":     {},
}

// normalizeSecretKey lowercases ASCII letters and drops every
// non-alphanumeric character (R8): any separator is equivalent, so no
// separator choice can smuggle a secret key past the matcher.
func normalizeSecretKey(k string) string {
	var b strings.Builder
	b.Grow(len(k))
	for _, r := range k {
		if r >= 'A' && r <= 'Z' {
			r += 'a' - 'A'
		}
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// secretKeyTokens splits a key into lowercase word tokens on ANY
// non-alphanumeric separator and on camelCase/acronym boundaries (R8), so
// aws_secret_access_key, awsSecretAccessKey, AWS-Secret-Access-Key, and
// aws/secret:access+key tokenize identically.
func secretKeyTokens(k string) []string {
	var tokens []string
	var cur []rune
	runes := []rune(k)
	flush := func() {
		if len(cur) > 0 {
			tokens = append(tokens, strings.ToLower(string(cur)))
			cur = nil
		}
	}
	for i, r := range runes {
		if !isUpper(r) && !isLowerOrDigit(r) {
			flush()
			continue
		}
		if len(cur) > 0 {
			prev := runes[i-1]
			// lower/digit -> Upper boundary (apiKey), acronym -> word
			// boundary (APIKey -> API, Key).
			if (isLowerOrDigit(prev) && isUpper(r)) ||
				(isUpper(prev) && isUpper(r) && i+1 < len(runes) && isLower(runes[i+1])) {
				flush()
			}
		}
		cur = append(cur, r)
	}
	flush()
	return tokens
}

func isUpper(r rune) bool { return r >= 'A' && r <= 'Z' }
func isLower(r rune) bool { return r >= 'a' && r <= 'z' }
func isLowerOrDigit(r rune) bool {
	return isLower(r) || (r >= '0' && r <= '9')
}

// isForbiddenSecretKey reports whether an args key is secret-bearing under
// token/substring matching (R5-4/R6/R7), closing exact-match bypasses such as
// aws_secret_access_key, pwd, bearer, session_cookie, my_password_ref,
// PasswordRef, password_ref_value, the concatenated/compound variants
// mytoken, sessiontoken, usertoken, token2, pwd2, ssh_key, gpg_key,
// rsa_key, key_material, master_keys, session_keys, auth_keys, passcode,
// pass_code, db_pass, seed_phrase, private_seed, and the R7 families:
// mnemonic/seed compounds (mnemonic, mnemonic_phrase, wallet_seed,
// seed_words), recovery/backup/auth/verification codes (recovery_code,
// backup_code, auth_code, verification_code), pin/otp/totp/mfa, key
// containers (key_file, keystore, key_pair), qualified keys
// (aes/hmac/tls/ssl/dsa/ecdsa/ed25519/cert/client/db/database/root/admin/
// service key), and jwt. The only sanctioned secret-bearing keys are the
// exact snake_case password_ref / owner_password_ref, which the caller
// whitelists before consulting this matcher; every other key that merely
// contains a secret token is rejected.
// Judgment calls (R7): session_id and csrf/xsrf ARE banned in protocol args.
// No schema property uses either name (property audit in tests: only
// password_ref, owner_password_ref, and the frame-level secrets map are
// flagged), a session id is a credential-equivalent bearer value rather than
// a correlation id (request_id/job_id are the sanctioned correlation ids),
// and a csrf value is an anti-forgery secret; document form fields named
// session_id/csrf remain available inside the whitelisted form-field maps.
// Bounded closure (R8): instead of enumerating qualifiers forever, ANY
// compound key whose final word token is key/keys is banned except the
// exact public_key, idempotency_key, and sort_key; any compound ending in
// code/codes is banned except exact error_code, language_code, and
// time_code; and any compound ending in pass or auth is banned
// (db_pass, user_pass, basic_auth, user_auth). Tokens psk, pem, keychain,
// and dsn are banned anywhere (wifi_psk, cert_pem, keychain_entry,
// database_dsn), as are the compounds connection_string, database_url,
// presigned_url, signed_url, magic_link, reset_link, and security_answer
// in any separator/camel form. Bare seed/pass/auth/session/master/backup/
// recovery/verification/cert/key/keys/code stay legitimate (random seed,
// backup_enabled, verification_report, pinned, client_keyboard), as do
// tokenizer/tokenize/keywords/monkey/barcode/author: word-final means a
// final word token, never a bare substring of a longer word.
// NON-EXHAUSTIVE BY DESIGN: this denylist is defense-in-depth only. It
// sits behind the closed tool schemas (additionalProperties:false), which
// reject every undeclared arg key whether or not this matcher recognizes
// it; a novel secret-bearing name slipping past the denylist is still
// rejected by schema validation, and the denylist must never be treated
// as the primary gate or as proof a key is safe.
func isForbiddenSecretKey(k string) bool {
	if _, banned := forbiddenInlineSecretKeys[normalizeSecretKey(k)]; banned {
		return true
	}
	tokens := secretKeyTokens(k)
	norm := normalizeSecretKey(k)
	// Bounded word-final closure (R8): compound keys ending in key/keys,
	// code/codes, pass, or auth, with only the exact sanctioned
	// exceptions. A trailing digit run (api_key2, login_code2) does not
	// escape the rule; bare key/code/pass/auth (single token) stay legal.
	if len(tokens) >= 2 {
		final := strings.TrimRight(tokens[len(tokens)-1], "0123456789")
		switch final {
		case "key", "keys":
			switch norm {
			case "publickey", "idempotencykey", "sortkey":
			default:
				return true
			}
		case "code", "codes":
			switch norm {
			case "errorcode", "languagecode", "timecode":
			default:
				return true
			}
		case "pass", "auth":
			return true
		}
	}
	for i, tok := range tokens {
		switch tok {
		case "password", "passwords", "passwd", "passphrase", "passcode",
			"secret", "secrets", "token", "tokens",
			"credential", "credentials", "bearer", "cookie", "cookies",
			"pwd", "authorization", "apikey", "privatekey",
			"mnemonic", "mnemonics", "otp", "totp", "mfa", "jwt",
			"csrf", "xsrf", "pin", "pins", "passkey", "passkeys", "2fa",
			"keystore", "keypair", "keyfile", "keyring", "sessionid",
			"psk", "pem", "keychain", "dsn":
			return true
		case "key", "keys":
			if i > 0 {
				switch tokens[i-1] {
				case "api", "private", "secret", "access", "signing",
					"encryption", "auth", "session", "master",
					"ssh", "gpg", "pgp", "rsa",
					"aes", "hmac", "tls", "ssl", "dsa", "ecdsa", "ed25519",
					"ed448", "x25519", "cert", "certificate", "client",
					"db", "database", "root", "admin", "service",
					"decryption", "wallet", "vault", "kms":
					return true
				}
			}
			// key_material / key_file / key_store / key_pair / key_ring:
			// the material/container itself carries the secret.
			if i+1 < len(tokens) {
				switch tokens[i+1] {
				case "material", "file", "store", "pair", "ring":
					return true
				}
			}
		}
		// Numbered secret slots tokenize as one token (token2, pwd2,
		// tokens3, pin2, otp2): a secret stem plus a pure digit suffix.
		if stem := strings.TrimRight(tok, "0123456789"); stem != tok {
			switch stem {
			case "token", "tokens", "pwd", "pin", "otp", "totp", "mfa", "jwt", "csrf",
				"psk", "pem", "keychain", "dsn":
				return true
			}
		}
		// Three-token compounds (one_time_code, two_factor_code); bare
		// time_code stays legitimate (media timecode).
		if i+2 < len(tokens) &&
			((tok == "one" && tokens[i+1] == "time") || (tok == "two" && tokens[i+1] == "factor")) {
			switch tokens[i+2] {
			case "code", "codes", "pin", "auth":
				return true
			}
		}
		// Secret compounds whose parts are individually benign
		// (pass_code, db_pass, seed_phrase, private_seed, recovery_code,
		// verification_code, session_id, wallet_seed).
		if i+1 < len(tokens) {
			switch tok + "_" + tokens[i+1] {
			case "pass_code", "db_pass", "database_pass",
				"seed_phrase", "seed_word", "seed_words", "seed_key", "seed_keys",
				"private_seed", "mnemonic_seed", "recovery_seed", "recovery_phrase",
				"wallet_seed", "master_seed", "root_seed", "backup_seed",
				"recovery_code", "recovery_codes", "recovery_key", "recovery_keys",
				"recovery_mnemonic",
				"backup_code", "backup_codes", "backup_key", "backup_keys",
				"backup_mnemonic",
				"auth_code", "auth_codes", "authenticator_code", "authentication_code",
				"verification_code", "verification_codes", "verify_code",
				"confirmation_code",
				"pin_code", "pin_number", "otp_code", "totp_code", "mfa_code",
				"sms_code",
				"session_id", "session_ids", "account_key", "account_keys",
				"connection_string", "connection_strings",
				"database_url", "database_urls",
				"presigned_url", "presigned_urls",
				"signed_url", "signed_urls",
				"magic_link", "magic_links",
				"reset_link", "reset_links",
				"security_answer", "security_answers":
				return true
			}
		}
	}
	// Separator/camel-free concatenations (mypasswordref, awssecretaccesskey,
	// sessioncookie, sshkey, masterkeys, keymaterial, passcode, seedphrase,
	// privateseed, mnemonicphrase, recoverycode, verificationcode, keystore)
	// have no token boundaries to split on; substring-match the unambiguous
	// secret stems on the normalized form.
	for _, stem := range []string{
		"password", "passwd", "passphrase", "passcode", "secret", "credential",
		"bearer", "cookie", "authorization", "apikey", "privatekey",
		"accesskey", "signingkey", "encryptionkey",
		"sshkey", "gpgkey", "pgpkey", "rsakey",
		"masterkey", "sessionkey", "authkey", "keymaterial",
		"accesstoken", "refreshtoken", "authtoken",
		"seedphrase", "seedwords", "privateseed", "walletseed", "masterseed",
		"recoveryseed", "backupseed",
		"mnemonic", "recoverycode", "backupcode", "authcode",
		"authenticatorcode", "verificationcode",
		"keyfile", "keystore", "keypair", "keyring",
		"sessionid", "keychain",
		"connectionstring", "databaseurl", "presignedurl",
		"magiclink", "resetlink", "securityanswer",
	} {
		if strings.Contains(norm, stem) {
			return true
		}
	}
	// Word-final suffixes (mytoken, sessiontoken, usertoken, mytoken2,
	// mypwd, mydbpass, userotp, myjwt, mycsrf, myclientkey, aeskeys): the
	// stem must end the key (optionally followed by digits or a plural s),
	// so tokenizer/tokenize/tokenization, dbpassage, and
	// client_keyboard/service_keyboard are not false positives. Bare "pin"
	// is deliberately not a suffix (spin/hairpin); only the unambiguous
	// userpin/mypin/accountpin/loginpin forms match.
	trimmed := strings.TrimRight(norm, "0123456789")
	singular := strings.TrimSuffix(trimmed, "s")
	for _, suffix := range []string{
		"token", "tokens", "pwd", "dbpass", "databasepass",
		"otp", "totp", "mfa", "jwt", "csrf", "xsrf",
		"userpin", "mypin", "accountpin", "loginpin",
		"aeskey", "hmackey", "tlskey", "sslkey", "dsakey", "ecdsakey",
		"ed25519key", "ed448key", "x25519key", "certkey", "certificatekey",
		"clientkey", "dbkey", "databasekey", "rootkey", "adminkey", "servicekey",
		"decryptionkey", "walletkey", "vaultkey", "kmskey", "onetimecode",
		"psk", "pem", "dsn",
	} {
		if strings.HasSuffix(trimmed, suffix) || strings.HasSuffix(singular, suffix) {
			return true
		}
	}
	return false
}

// canonicalSetFields are order-insensitive array fields sorted and deduplicated
// by canonical element UTF-8 bytes during canonical hashing (B2).
var canonicalSetFields = map[string]struct{}{
	"include":     {},
	"strip":       {},
	"variants":    {},
	"sidecars":    {},
	"languages":   {},
	"categories":  {},
	"field_names": {},
}

var validProducedRoles = map[string]struct{}{
	"output":        {},
	"variant":       {},
	"sidecar":       {},
	"overlay":       {},
	"preview":       {},
	"contact_sheet": {},
	"diff":          {},
	"render":        {},
	"manifest":      {},
	"unflattened":   {},
	"verify_render": {},
}

var validRetentions = map[string]struct{}{
	"origin":              {},
	"derivative":          {},
	"read_cache":          {},
	"ephemeral_sensitive": {},
}

// WorkerToolNames returns the sorted exact 17-tool WorkerToolName enum (B6).
func WorkerToolNames() []string {
	out := make([]string, 0, 17)
	for k := range workerSyncLightTools {
		out = append(out, k)
	}
	for k := range workerHeavyAsyncTools {
		out = append(out, k)
	}
	out = append(out, "document_sanitize", "document_transform")
	sort.Strings(out)
	return out
}

// IsWorkerTool reports whether tool is one of the 17 worker-dispatched tools.
func IsWorkerTool(tool string) bool {
	if _, ok := workerSyncLightTools[tool]; ok {
		return true
	}
	if _, ok := workerHeavyAsyncTools[tool]; ok {
		return true
	}
	return tool == "document_sanitize" || tool == "document_transform"
}

// ValidErrorCode reports whether code is one of the 29 frozen Plan 4.2 error codes.
func ValidErrorCode(code string) bool {
	_, ok := validErrorCodes[ErrorCode(code)]
	return ok
}

// ValidateTimestampRFC3339 validates strict RFC 3339 timestamps identically to
// envelope.schema.json#/$defs/TimestampRFC3339 and Python validate_timestamp_rfc3339 (B1).
func ValidateTimestampRFC3339(s string) error {
	if strings.ContainsAny(s, "\r\n") || !reTimestampRFC3339.MatchString(s) {
		return fmt.Errorf("%w: %q", ErrInvalidTimestamp, s)
	}
	if _, err := time.Parse(time.RFC3339Nano, s); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidTimestamp, err)
	}
	return nil
}

func runeLen(s string) int {
	return utf8.RuneCountInString(s)
}

func validateLabel(s string) bool {
	if s == "." || s == ".." || strings.ContainsAny(s, "\r\n") {
		return false
	}
	n := runeLen(s)
	return n >= 1 && n <= 256 && reLabel.MatchString(s)
}

func validateWarnings(warnings []string) error {
	if len(warnings) > MaxWarningsCount {
		return fmt.Errorf("%w: warnings exceed %d items", ErrInvalidFrame, MaxWarningsCount)
	}
	seen := make(map[string]struct{}, len(warnings))
	for i, w := range warnings {
		n := runeLen(w)
		if n == 0 || n > MaxWarningCodepoints {
			return fmt.Errorf("%w: warnings[%d] length must be 1..%d codepoints", ErrInvalidFrame, i, MaxWarningCodepoints)
		}
		if _, dup := seen[w]; dup {
			return fmt.Errorf("%w: duplicate warning %q", ErrInvalidFrame, w)
		}
		seen[w] = struct{}{}
	}
	return nil
}

// TruncateUTF8 safely truncates s to at most maxCodepoints Unicode codepoints
// INCLUSIVE of the appended U+2026 ("…") ellipsis (R5-b): when truncated, the
// returned string is (maxCodepoints-1) codepoints of s plus "…", so it always
// fits a schema maxLength == maxCodepoints field (e.g. MaxAckFieldCodepoints).
// Edge budgets: maxCodepoints <= 0 returns "" (truncated=true iff s non-empty;
// the ellipsis itself would exceed a zero budget), maxCodepoints == 1 returns
// "…" alone. Never splits a multi-byte UTF-8 sequence (M3). Invalid UTF-8
// bytes are sanitized to U+FFFD, one replacement per invalid byte (R6), so
// the result is always valid UTF-8 that fits the budget and can enter
// CanonicalJSON/schema validation; a genuine U+FFFD is preserved as-is.
// The returned total counts sanitized codepoints (invalid byte = 1),
// matching Python truncate_utf8's lone-surrogate handling. The truncated
// flag reports ONLY budget truncation (codepoints dropped to fit
// maxCodepoints, ellipsis appended or zero-budget empty result);
// sanitization alone does not set it, so invalid input that fits the
// budget returns (sanitized, false, total) even though bytes changed (R7).
func TruncateUTF8(s string, maxCodepoints int) (string, bool, int) {
	if maxCodepoints < 0 {
		maxCodepoints = 0
	}
	// Sanitize while counting; retain only the first maxCodepoints
	// codepoints, which is all either return path can emit.
	var kept strings.Builder
	total := 0
	for len(s) > 0 {
		r, size := utf8.DecodeRuneInString(s)
		s = s[size:]
		total++
		if total <= maxCodepoints {
			if r == utf8.RuneError && size == 1 {
				kept.WriteRune(utf8.RuneError)
			} else {
				kept.WriteRune(r)
			}
		}
	}
	if total <= maxCodepoints {
		return kept.String(), false, total
	}
	if maxCodepoints == 0 {
		return "", true, total
	}
	// kept holds maxCodepoints sanitized codepoints; drop the last one to
	// make room for the ellipsis inside the budget.
	sanitized := kept.String()
	keep := maxCodepoints - 1
	count := 0
	for idx := range sanitized {
		if count == keep {
			return sanitized[:idx] + "…", true, total
		}
		count++
	}
	return sanitized + "…", true, total
}

// --- Canonical JSON & Byte-Exact Cross-Language Hashing (B2) ---

// formatCanonicalFloat64 formats a finite float64 using RFC 8785 (JCS) shortest
// decimal representation so Go and Python emit byte-identical numbers.
func formatCanonicalFloat64(f float64) (string, error) {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return "", fmt.Errorf("%w: non-finite float forbidden", ErrInvalidFrame)
	}
	if f == 0 {
		return "0", nil
	}
	neg := f < 0
	abs := math.Abs(f)
	// strconv.FormatFloat with 'e' and prec -1 uses Ryu shortest exact decimal.
	sci := strconv.FormatFloat(abs, 'e', -1, 64)
	eIdx := strings.IndexByte(sci, 'e')
	mant := sci[:eIdx]
	exp, err := strconv.Atoi(sci[eIdx+1:])
	if err != nil {
		return "", err
	}
	digits := strings.ReplaceAll(mant, ".", "")
	digits = strings.TrimRight(digits, "0")
	if digits == "" {
		return "0", nil
	}
	var out string
	if exp >= 21 || exp < -6 {
		var m string
		if len(digits) == 1 {
			m = digits
		} else {
			m = digits[:1] + "." + digits[1:]
		}
		if exp >= 0 {
			out = fmt.Sprintf("%se+%d", m, exp)
		} else {
			out = fmt.Sprintf("%se-%d", m, -exp)
		}
	} else if exp < 0 {
		out = "0." + strings.Repeat("0", -exp-1) + digits
	} else if exp+1 >= len(digits) {
		out = digits + strings.Repeat("0", exp+1-len(digits))
	} else {
		out = digits[:exp+1] + "." + digits[exp+1:]
	}
	if neg {
		return "-" + out, nil
	}
	return out, nil
}

func writeCanonicalString(buf *bytes.Buffer, s string) error {
	if !utf8.ValidString(s) {
		return fmt.Errorf("%w: invalid UTF-8 string", ErrInvalidFrame)
	}
	buf.WriteByte('"')
	for _, r := range s {
		if r >= 0xD800 && r <= 0xDFFF {
			return fmt.Errorf("%w: rune U+%04X", ErrLoneSurrogate, r)
		}
		switch r {
		case '"':
			buf.WriteString(`\"`)
		case '\\':
			buf.WriteString(`\\`)
		case '\b':
			buf.WriteString(`\b`)
		case '\f':
			buf.WriteString(`\f`)
		case '\n':
			buf.WriteString(`\n`)
		case '\r':
			buf.WriteString(`\r`)
		case '\t':
			buf.WriteString(`\t`)
		default:
			if r < 0x20 {
				fmt.Fprintf(buf, `\u%04x`, r)
			} else {
				// Emit raw UTF-8 including <, >, &, CJK, emoji (NO HTML escaping, NO NFC mutation).
				buf.WriteRune(r)
			}
		}
	}
	buf.WriteByte('"')
	return nil
}

// checkMaxJSONDepthRaw iteratively scans raw UTF-8 JSON bytes and rejects container
// nesting deeper than maxDepth BEFORE invoking json.Decoder (zero recursion hazard) (R4-3).
func checkMaxJSONDepthRaw(data []byte, maxDepth int) error {
	depth := 0
	inStr := false
	escaped := false
	for i := 0; i < len(data); i++ {
		c := data[i]
		if inStr {
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
			} else if c == '"' {
				inStr = false
			}
			continue
		}
		switch c {
		case '"':
			inStr = true
		case '{', '[':
			depth++
			if depth > maxDepth {
				return fmt.Errorf("%w: depth %d > %d", ErrMaxDepthExceeded, depth, maxDepth)
			}
		case '}', ']':
			if depth > 0 {
				depth--
			}
		}
	}
	return nil
}

// checkMaxDepthValue iteratively checks the JSON container nesting depth of
// an in-memory Go value (explicit DFS stack, zero recursion hazard) (R4-3).
// It walks typed containers generically via reflection (R5-3): maps, slices,
// arrays, structs (respecting json tags: "-" and empty omitempty fields are
// not emitted, anonymous struct fields flatten into the parent object), and
// pointers/interfaces (transparent, as in encoding/json). []byte marshals as
// a base64 string scalar; json.RawMessage embeds raw JSON whose own container
// depth counts cumulatively; time.Time and encoding.TextMarshaler values
// marshal as string scalars. Cycles must pass through a container to repeat,
// and every container level increments depth, so cyclic values reject at
// maxDepth+1 instead of looping. Custom json.Marshaler output depth cannot
// be known statically; writeCanonicalValue re-checks the decoded generic
// form cumulatively, so marshaler-emitted nesting is bounded too.
func checkMaxDepthValue(root any, maxDepth int) error {
	type frame struct {
		val   reflect.Value
		depth int // enclosing container depth
	}
	stack := []frame{{val: reflect.ValueOf(root), depth: 0}}
	for len(stack) > 0 {
		top := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		v := top.val
		if !v.IsValid() {
			continue
		}
		// json.RawMessage embeds raw JSON: count its container depth
		// cumulatively against the enclosing depth.
		if v.Type() == reflect.TypeOf(json.RawMessage{}) {
			raw := v.Bytes()
			if len(bytes.TrimSpace(raw)) > 0 {
				if err := checkMaxJSONDepthRaw(raw, maxDepth-top.depth); err != nil {
					return err
				}
			}
			continue
		}
		if v.Type() == reflect.TypeOf(time.Time{}) {
			continue
		}
		if v.CanInterface() {
			if _, isText := v.Interface().(interface{ MarshalText() ([]byte, error) }); isText {
				continue
			}
		}
		switch v.Kind() {
		case reflect.Interface, reflect.Pointer:
			if v.IsNil() {
				continue
			}
			stack = append(stack, frame{val: v.Elem(), depth: top.depth})
		case reflect.Map:
			d := top.depth + 1
			if d > maxDepth {
				return fmt.Errorf("%w: depth %d > %d", ErrMaxDepthExceeded, d, maxDepth)
			}
			iter := v.MapRange()
			for iter.Next() {
				stack = append(stack, frame{val: iter.Value(), depth: d})
			}
		case reflect.Slice, reflect.Array:
			if v.Type().Elem().Kind() == reflect.Uint8 {
				continue // []byte -> base64 string scalar
			}
			d := top.depth + 1
			if d > maxDepth {
				return fmt.Errorf("%w: depth %d > %d", ErrMaxDepthExceeded, d, maxDepth)
			}
			for i := 0; i < v.Len(); i++ {
				stack = append(stack, frame{val: v.Index(i), depth: d})
			}
		case reflect.Struct:
			d := top.depth + 1
			if d > maxDepth {
				return fmt.Errorf("%w: depth %d > %d", ErrMaxDepthExceeded, d, maxDepth)
			}
			t := v.Type()
			for i := 0; i < t.NumField(); i++ {
				sf := t.Field(i)
				tag := sf.Tag.Get("json")
				name, opts, _ := strings.Cut(tag, ",")
				if name == "-" {
					continue
				}
				fv := v.Field(i)
				if sf.Anonymous && name == "" {
					// encoding/json flattens anonymous struct (or
					// pointer-to-struct) fields into the parent object.
					inner := fv
					for inner.Kind() == reflect.Pointer {
						if inner.IsNil() {
							break
						}
						inner = inner.Elem()
					}
					if inner.IsValid() && inner.Kind() == reflect.Struct &&
						inner.Type() != reflect.TypeOf(time.Time{}) {
						stack = append(stack, frame{val: fv, depth: d - 1})
						continue
					}
				}
				if sf.PkgPath != "" {
					continue // unexported, not marshaled
				}
				if strings.Contains(","+opts+",", ",omitempty,") && isEmptyJSONValue(fv) {
					continue
				}
				stack = append(stack, frame{val: fv, depth: d})
			}
		default:
			// Scalars (string/bool/numbers) and non-JSON kinds (chan/func/
			// complex, rejected later by the writer) add no container depth.
			continue
		}
	}
	return nil
}

// isEmptyJSONValue mirrors encoding/json omitempty emptiness.
func isEmptyJSONValue(v reflect.Value) bool {
	switch v.Kind() {
	case reflect.Array, reflect.Map, reflect.Slice, reflect.String:
		return v.Len() == 0
	case reflect.Bool:
		return !v.Bool()
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return v.Int() == 0
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		return v.Uint() == 0
	case reflect.Float32, reflect.Float64:
		return v.Float() == 0
	case reflect.Interface, reflect.Pointer:
		return v.IsNil()
	}
	return false
}

// genericJSONValue converts a typed Go container (map/slice/struct/pointer)
// to its generic JSON form (map[string]any / []any / scalar with json.Number
// leaves) via CanonicalJSON, so generic-only walkers (canonicalizeNode, the
// worker-args secret/path scan) cannot be bypassed by typed nesting (R5-3/4).
func genericJSONValue(v any) (any, error) {
	b, err := CanonicalJSON(v)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var generic any
	if err := dec.Decode(&generic); err != nil {
		return nil, err
	}
	return generic, nil
}

// isTypedJSONContainer reports whether v is a non-generic container that
// generic walkers would otherwise skip. []string counts (R6): exempting it
// let bare host-path strings hide in a typed slice under a generic key and
// made sources/inputs as []string fail the []any artifact-id check instead
// of being scanned like their JSON form.
func isTypedJSONContainer(v any) bool {
	switch v.(type) {
	case nil, bool, string, int, int64, int32, uint64, float64, float32,
		json.Number, map[string]any, []any:
		return false
	}
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Map, reflect.Slice, reflect.Array, reflect.Struct, reflect.Pointer:
		return true
	}
	return false
}

// genericizeTypedJSONValue converts a typed Go value (typed string/bool/
// number, []string, map[string]string, struct, pointer, json.RawMessage,
// []byte, ...) to its generic JSON form, reporting whether conversion
// happened. Exact generic JSON types pass through unchanged. Walkers that
// pattern-match on generic types (worker-args scan, canonicalizeNode) run
// values through this first so typed inputs are judged exactly like their
// JSON encoding: sources []string validates as an artifact-id array, a
// typed string source/password_ref/path is checked as a string, and no
// typed container can smuggle secret keys or host paths past the scan (R6).
func genericizeTypedJSONValue(v any) (any, bool, error) {
	switch v.(type) {
	case nil, bool, string, int, int64, float64, json.Number,
		map[string]any, []any:
		return v, false, nil
	}
	generic, err := genericJSONValue(v)
	if err != nil {
		return nil, false, err
	}
	return generic, true, nil
}

// CanonicalJSON serializes v to deterministic compact UTF-8 JSON bytes identical
// across Go and Python: no HTML escaping, raw UTF-8 byte-preserving, UTF-8 sorted
// keys, exact int64 integers, RFC 8785 float64 formatting, NaN/Inf/lone-surrogate/over-depth rejected (B2/R4-3).
func CanonicalJSON(v any) ([]byte, error) {
	if err := checkMaxDepthValue(v, MaxJSONDepth); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	if err := writeCanonicalValue(&buf, v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func writeCanonicalValue(buf *bytes.Buffer, v any) error {
	return writeCanonicalValueDepth(buf, v, 0)
}

// writeCanonicalValueDepth is writeCanonicalValue with cumulative container
// depth threading (R5-3): generic containers and the typed/marshaler
// fallback's decoded generic form are depth-checked against MaxJSONDepth at
// their actual nesting position, so writer recursion is bounded by
// MaxJSONDepth even for custom json.Marshaler output that the static
// reflection walk cannot foresee.
func writeCanonicalValueDepth(buf *bytes.Buffer, v any, depth int) error {
	switch tv := v.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		if tv {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case string:
		return writeCanonicalString(buf, tv)
	case int:
		buf.WriteString(strconv.FormatInt(int64(tv), 10))
	case int64:
		buf.WriteString(strconv.FormatInt(tv, 10))
	case int32:
		buf.WriteString(strconv.FormatInt(int64(tv), 10))
	case uint64:
		if tv > math.MaxInt64 {
			return fmt.Errorf("%w: integer exceeds signed int64", ErrInvalidFrame)
		}
		buf.WriteString(strconv.FormatUint(tv, 10))
	case float64:
		s, err := formatCanonicalFloat64(tv)
		if err != nil {
			return err
		}
		buf.WriteString(s)
	case float32:
		s, err := formatCanonicalFloat64(float64(tv))
		if err != nil {
			return err
		}
		buf.WriteString(s)
	case json.Number:
		raw := strings.TrimSpace(tv.String())
		if !strings.ContainsAny(raw, ".eE") {
			i64, err := strconv.ParseInt(raw, 10, 64)
			if err != nil {
				return fmt.Errorf("%w: integer %s exceeds signed int64", ErrInvalidFrame, raw)
			}
			if i64 == 0 {
				buf.WriteByte('0')
			} else {
				buf.WriteString(strconv.FormatInt(i64, 10))
			}
			return nil
		}
		f, err := strconv.ParseFloat(raw, 64)
		if err != nil {
			return fmt.Errorf("%w: invalid number %q: %w", ErrInvalidFrame, raw, err)
		}
		s, err := formatCanonicalFloat64(f)
		if err != nil {
			return err
		}
		buf.WriteString(s)
	case []any:
		if depth+1 > MaxJSONDepth {
			return fmt.Errorf("%w: depth %d > %d", ErrMaxDepthExceeded, depth+1, MaxJSONDepth)
		}
		buf.WriteByte('[')
		for i, elem := range tv {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonicalValueDepth(buf, elem, depth+1); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case []string:
		if depth+1 > MaxJSONDepth {
			return fmt.Errorf("%w: depth %d > %d", ErrMaxDepthExceeded, depth+1, MaxJSONDepth)
		}
		buf.WriteByte('[')
		for i, elem := range tv {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonicalString(buf, elem); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case map[string]any:
		if depth+1 > MaxJSONDepth {
			return fmt.Errorf("%w: depth %d > %d", ErrMaxDepthExceeded, depth+1, MaxJSONDepth)
		}
		keys := make([]string, 0, len(tv))
		for k := range tv {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonicalString(buf, k); err != nil {
				return err
			}
			buf.WriteByte(':')
			if err := writeCanonicalValueDepth(buf, tv[k], depth+1); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	default:
		// Fallback for structs/typed containers/marshalers: round-trip
		// through json.Number decoder and write the generic form at the
		// same cumulative depth (the generic root occupies v's position).
		b, err := json.Marshal(v)
		if err != nil {
			return err
		}
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.UseNumber()
		var generic any
		if err := dec.Decode(&generic); err != nil {
			return err
		}
		return writeCanonicalValueDepth(buf, generic, depth)
	}
	return nil
}

func normalizeSourceString(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 7 && strings.EqualFold(s[:7], "sha256:") {
		return "sha256:" + strings.ToLower(s[7:])
	}
	for len(s) > 1 && strings.HasSuffix(s, "/") {
		s = s[:len(s)-1]
	}
	return s
}

func canonicalizeNode(key string, node any) (any, error) {
	switch tv := node.(type) {
	case map[string]any:
		out := make(map[string]any, len(tv))
		for k, rawVal := range tv {
			// Typed values canonicalize as their JSON encoding (R6):
			// sources/inputs []string and typed-string source normalize
			// and hash identically to the equivalent []any/string form.
			val, _, err := genericizeTypedJSONValue(rawVal)
			if err != nil {
				return nil, err
			}
			if k == "source" || k == "template_artifact_id" || k == "preview_artifact_id" {
				if s, ok := val.(string); ok {
					out[k] = normalizeSourceString(s)
					continue
				}
			}
			if k == "sources" || k == "inputs" {
				if arr, ok := val.([]any); ok {
					normArr := make([]any, len(arr))
					for i, rawElem := range arr {
						e, _, err := genericizeTypedJSONValue(rawElem)
						if err != nil {
							return nil, err
						}
						if s, ok := e.(string); ok {
							normArr[i] = normalizeSourceString(s)
						} else {
							ce, err := canonicalizeNode("", e)
							if err != nil {
								return nil, err
							}
							normArr[i] = ce
						}
					}
					out[k] = normArr
					continue
				}
			}
			cv, err := canonicalizeNode(k, val)
			if err != nil {
				return nil, err
			}
			out[k] = cv
		}
		return out, nil
	case []any:
		if key == "sources" || key == "inputs" {
			// Reached when a typed []string sources/inputs genericized
			// into []any under its key (R6): normalize like the map form.
			res := make([]any, len(tv))
			for i, rawElem := range tv {
				elem, _, err := genericizeTypedJSONValue(rawElem)
				if err != nil {
					return nil, err
				}
				if s, ok := elem.(string); ok {
					res[i] = normalizeSourceString(s)
					continue
				}
				ce, err := canonicalizeNode("", elem)
				if err != nil {
					return nil, err
				}
				res[i] = ce
			}
			return res, nil
		}
		if _, isSet := canonicalSetFields[key]; isSet {
			type itemPair struct {
				raw []byte
				val any
			}
			seen := map[string]struct{}{}
			pairs := make([]itemPair, 0, len(tv))
			for _, elem := range tv {
				ce, err := canonicalizeNode("", elem)
				if err != nil {
					return nil, err
				}
				cb, err := CanonicalJSON(ce)
				if err != nil {
					return nil, err
				}
				k := string(cb)
				if _, dup := seen[k]; dup {
					continue
				}
				seen[k] = struct{}{}
				pairs = append(pairs, itemPair{raw: cb, val: ce})
			}
			sort.Slice(pairs, func(i, j int) bool {
				return bytes.Compare(pairs[i].raw, pairs[j].raw) < 0
			})
			res := make([]any, len(pairs))
			for i, p := range pairs {
				res[i] = p.val
			}
			return res, nil
		}
		res := make([]any, len(tv))
		for i, elem := range tv {
			ce, err := canonicalizeNode("", elem)
			if err != nil {
				return nil, err
			}
			res[i] = ce
		}
		return res, nil
	default:
		generic, changed, err := genericizeTypedJSONValue(node)
		if err != nil {
			return nil, err
		}
		if changed {
			return canonicalizeNode(key, generic)
		}
		return node, nil
	}
}

// ComputeCanonicalHashBytes returns the exact canonical JSON bytes and lowercase
// SHA-256 hex digest for params (materializing tool defaults when tool != "",
// stripping control keys cursor/wait_ms/_ack/idempotency_key, normalizing sources,
// and sorting/deduplicating canonical set fields) (B2).
func ComputeCanonicalHashBytes(tool string, params map[string]any) ([]byte, string, error) {
	if err := checkMaxDepthValue(params, MaxJSONDepth); err != nil {
		return nil, "", err
	}
	cleaned := make(map[string]any, len(params))
	for k, v := range params {
		switch k {
		case "cursor", "wait_ms", "_ack", "idempotency_key":
			continue
		default:
			cleaned[k] = v
		}
	}
	if tool != "" {
		norm, err := NormalizeToolArgs(tool, cleaned)
		if err != nil {
			return nil, "", err
		}
		delete(norm, "wait_ms")
		cleaned = norm
	}
	canon, err := canonicalizeNode("", cleaned)
	if err != nil {
		return nil, "", err
	}
	raw, err := CanonicalJSON(canon)
	if err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(raw)
	return raw, hex.EncodeToString(sum[:]), nil
}

// ComputeCanonicalHash returns the lowercase SHA-256 hex digest for (tool, params) (B2).
func ComputeCanonicalHash(tool string, params map[string]any) (string, error) {
	_, digest, err := ComputeCanonicalHashBytes(tool, params)
	return digest, err
}

// ComputeCursorParamsHash returns the canonical SHA-256 hex digest of query parameters
// excluding pagination/control keys (M11/B2).
func ComputeCursorParamsHash(params map[string]any) (string, error) {
	return ComputeCanonicalHash("", params)
}

// ComputeCursorParamsHashForTool materializes tool defaults before computing params_hash (B2).
func ComputeCursorParamsHashForTool(tool string, params map[string]any) (string, error) {
	return ComputeCanonicalHash(tool, params)
}

// CanonicalJSONOfRaw parses strict UTF-8 JSON (rejecting non-RFC8259 whitespace,
// lone surrogates, duplicate keys, non-finite floats, and int64 overflow) and returns
// its lexeme-independent CanonicalJSON UTF-8 bytes (B1).
func CanonicalJSONOfRaw(raw []byte) ([]byte, error) {
	if err := checkStrictJSONRaw(raw); err != nil {
		return nil, wrapFrameDepthError(err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var val any
	if err := dec.Decode(&val); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidFrame, err)
	}
	return CanonicalJSON(val)
}

// ComputePreviewBindingHash returns the canonical SHA-256 binding digest tying a
// document_redact preview artifact to its exact source + scope + dpi + re_ocr +
// MANDATORY non-empty validated & normalized targets (B3).
// Equivalent raw target forms (e.g. omitted vs explicit expand_pt/case_sensitive/
// whole_word or reordered pii categories/field_names) normalize identically and
// produce the exact same hash; missing or altered targets fail verification.
func ComputePreviewBindingHash(sourceArtifactID string, scope string, dpi int, reOCR bool, targets []any) (string, error) {
	if !reArtifactID.MatchString(sourceArtifactID) {
		return "", fmt.Errorf("%w: invalid source_artifact_id", ErrPreviewGateFailed)
	}
	if scope == "" {
		scope = "affected_pages"
	}
	if scope != "affected_pages" && scope != "all_pages" {
		return "", fmt.Errorf("%w: invalid scope %q", ErrPreviewGateFailed, scope)
	}
	if dpi == 0 {
		dpi = 300
	}
	if dpi < 72 || dpi > 600 {
		return "", fmt.Errorf("%w: dpi %d out of range 72..600", ErrPreviewGateFailed, dpi)
	}
	normTargets, err := normalizeAndValidateRedactTargets(targets)
	if err != nil {
		return "", err
	}
	obj := map[string]any{
		"source_artifact_id": sourceArtifactID,
		"scope":              scope,
		"dpi":                dpi,
		"re_ocr":             reOCR,
		"targets":            normTargets,
	}
	return ComputeCanonicalHash("", obj)
}

// VerifyPreviewBinding checks that previewBindingHash matches the exact canonical digest.
func VerifyPreviewBinding(expectedHash, actualHash string) error {
	if !reSHA256Hex.MatchString(expectedHash) || !reSHA256Hex.MatchString(actualHash) {
		return fmt.Errorf("%w: malformed preview_binding_hash", ErrPreviewBindMismatch)
	}
	if subtle.ConstantTimeCompare([]byte(expectedHash), []byte(actualHash)) != 1 {
		return fmt.Errorf("%w: preview does not match apply args", ErrPreviewBindMismatch)
	}
	return nil
}

// VerifyPreviewBindingForArgs recomputes the normalized preview binding hash from
// apply arguments and verifies it against expectedHash in constant time (B3).
func VerifyPreviewBindingForArgs(expectedHash, sourceArtifactID, scope string, dpi int, reOCR bool, targets []any) error {
	actual, err := ComputePreviewBindingHash(sourceArtifactID, scope, dpi, reOCR, targets)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrPreviewBindMismatch, err)
	}
	return VerifyPreviewBinding(expectedHash, actual)
}

// ComputePublishCleanBindingHash returns the canonical SHA-256 preview binding hash
// for document_pipeline(recipe="publish_clean") redaction (B3):
//   - Binds the exact ordered normalized inputs (ArtifactID list): swapping, adding,
//     or removing any input invalidates verification.
//   - Requires non-empty validated & normalized redact_targets.
//   - Participates overrides (quad_overrides/field_overrides) in the binding hash so
//     overrides can NEVER silently bypass preview approval.
func ComputePublishCleanBindingHash(inputs []string, redactTargets []any, overrides map[string]any) (string, error) {
	if len(inputs) == 0 || len(inputs) > 200 {
		return "", fmt.Errorf("%w: publish_clean binding requires 1..200 inputs", ErrPreviewGateFailed)
	}
	normInputs := make([]any, len(inputs))
	for i, in := range inputs {
		ns := normalizeSourceString(in)
		if !reArtifactID.MatchString(ns) {
			return "", fmt.Errorf("%w: inputs[%d] must be valid ArtifactID", ErrPreviewGateFailed, i)
		}
		normInputs[i] = ns
	}
	normTargets, err := normalizeAndValidateRedactTargets(redactTargets)
	if err != nil {
		return "", err
	}
	obj := map[string]any{
		"recipe":         "publish_clean",
		"inputs":         normInputs,
		"redact_targets": normTargets,
	}
	if len(overrides) > 0 {
		if err := validatePipelineOverrides(overrides); err != nil {
			return "", fmt.Errorf("%w: %w", ErrPreviewGateFailed, err)
		}
		obj["overrides"] = cloneDefaultVal(overrides)
	}
	return ComputeCanonicalHash("", obj)
}

// VerifyPublishCleanBinding verifies expectedHash against publish_clean apply inputs,
// normalized redact_targets, and overrides (B3).
func VerifyPublishCleanBinding(expectedHash string, inputs []string, redactTargets []any, overrides map[string]any) error {
	actual, err := ComputePublishCleanBindingHash(inputs, redactTargets, overrides)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrPreviewBindMismatch, err)
	}
	return VerifyPreviewBinding(expectedHash, actual)
}

// StoredPreviewBinding mirrors artifact.schema.json#/$defs/StoredPreviewBinding.
// Stored server-side on the ephemeral_sensitive preview ArtifactGrantRecord keyed by
// preview_artifact_id; apply/publish_clean MUST look up this record by preview_artifact_id
// and NEVER trust a client-supplied preview_binding_hash without stored comparison (R4-1).
type StoredPreviewBinding struct {
	Tool               string         `json:"tool"`
	PreviewArtifactID  string         `json:"preview_artifact_id"`
	PreviewBindingHash string         `json:"preview_binding_hash"`
	SourceArtifactID   string         `json:"source_artifact_id,omitempty"`
	Inputs             []string       `json:"inputs,omitempty"`
	Scope              string         `json:"scope,omitempty"`
	DPI                int            `json:"dpi,omitempty"`
	ReOCR              bool           `json:"re_ocr,omitempty"`
	Targets            []any          `json:"targets"`
	Overrides          map[string]any `json:"overrides,omitempty"`
}

// ValidateStoredPreviewBinding validates a server-stored preview binding record and
// verifies its stored preview_binding_hash matches its own stored target parameters.
func ValidateStoredPreviewBinding(b StoredPreviewBinding) error {
	if !reArtifactID.MatchString(b.PreviewArtifactID) {
		return fmt.Errorf("%w: stored preview_artifact_id invalid", ErrPreviewBindMismatch)
	}
	if !reSHA256Hex.MatchString(b.PreviewBindingHash) {
		return fmt.Errorf("%w: stored preview_binding_hash invalid", ErrPreviewBindMismatch)
	}
	switch b.Tool {
	case "document_redact":
		if len(b.Inputs) > 0 || len(b.Overrides) > 0 {
			return fmt.Errorf("%w: document_redact stored binding forbids inputs/overrides", ErrPreviewBindMismatch)
		}
		computed, err := ComputePreviewBindingHash(b.SourceArtifactID, b.Scope, b.DPI, b.ReOCR, b.Targets)
		if err != nil {
			return fmt.Errorf("%w: stored document_redact binding invalid: %w", ErrPreviewBindMismatch, err)
		}
		return VerifyPreviewBinding(b.PreviewBindingHash, computed)
	case "document_pipeline":
		if b.SourceArtifactID != "" || b.Scope != "" || b.DPI != 0 || b.ReOCR {
			return fmt.Errorf("%w: document_pipeline stored binding forbids document_redact fields", ErrPreviewBindMismatch)
		}
		computed, err := ComputePublishCleanBindingHash(b.Inputs, b.Targets, b.Overrides)
		if err != nil {
			return fmt.Errorf("%w: stored document_pipeline binding invalid: %w", ErrPreviewBindMismatch, err)
		}
		return VerifyPreviewBinding(b.PreviewBindingHash, computed)
	default:
		return fmt.Errorf("%w: unknown stored preview binding tool %q", ErrPreviewBindMismatch, b.Tool)
	}
}

// VerifyApplyAgainstStoredPreviewBinding performs full server-side verification for
// document_redact(mode="apply"): looks up the stored binding by preview_artifact_id,
// verifies stored record integrity, compares clientHash to stored hash, and verifies
// EVERY identifying field (source_artifact_id, scope, dpi, re_ocr, normalized targets)
// matches the stored binding exactly (R4-1).
func VerifyApplyAgainstStoredPreviewBinding(
	store map[string]StoredPreviewBinding,
	previewArtifactID string,
	clientHash string,
	sourceArtifactID string,
	scope string,
	dpi int,
	reOCR bool,
	targets []any,
) error {
	if !reArtifactID.MatchString(previewArtifactID) {
		return fmt.Errorf("%w: invalid preview_artifact_id", ErrPreviewBindMismatch)
	}
	if !reSHA256Hex.MatchString(clientHash) {
		return fmt.Errorf("%w: missing or malformed preview_binding_hash", ErrPreviewBindMismatch)
	}
	stored, ok := store[previewArtifactID]
	if !ok {
		return fmt.Errorf("%w: unknown preview_artifact_id %q", ErrPreviewBindMismatch, previewArtifactID)
	}
	if stored.Tool != "document_redact" || stored.PreviewArtifactID != previewArtifactID {
		return fmt.Errorf("%w: stored binding tool/id mismatch", ErrPreviewBindMismatch)
	}
	if err := ValidateStoredPreviewBinding(stored); err != nil {
		return err
	}
	if err := VerifyPreviewBinding(stored.PreviewBindingHash, clientHash); err != nil {
		return err
	}
	if scope == "" {
		scope = "affected_pages"
	}
	if dpi == 0 {
		dpi = 300
	}
	storedScope := stored.Scope
	if storedScope == "" {
		storedScope = "affected_pages"
	}
	storedDPI := stored.DPI
	if storedDPI == 0 {
		storedDPI = 300
	}
	if stored.SourceArtifactID != sourceArtifactID || storedScope != scope || storedDPI != dpi || stored.ReOCR != reOCR {
		return fmt.Errorf("%w: apply target identifying field mismatch against stored preview binding", ErrPreviewBindMismatch)
	}
	normReqTargets, err := normalizeAndValidateRedactTargets(targets)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrPreviewBindMismatch, err)
	}
	normStoredTargets, err := normalizeAndValidateRedactTargets(stored.Targets)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrPreviewBindMismatch, err)
	}
	reqTBytes, err := CanonicalJSON(normReqTargets)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrPreviewBindMismatch, err)
	}
	storedTBytes, err := CanonicalJSON(normStoredTargets)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrPreviewBindMismatch, err)
	}
	if subtle.ConstantTimeCompare(reqTBytes, storedTBytes) != 1 {
		return fmt.Errorf("%w: normalized apply targets do not match stored preview targets", ErrPreviewBindMismatch)
	}
	return VerifyPreviewBindingForArgs(stored.PreviewBindingHash, sourceArtifactID, scope, dpi, reOCR, targets)
}

// VerifyPublishCleanAgainstStoredPreviewBinding performs full server-side verification
// for document_pipeline(recipe="publish_clean") redaction: looks up stored binding by
// preview_artifact_id, verifies stored integrity, compares clientHash to stored hash,
// and verifies ordered inputs, normalized redact_targets, and overrides match exactly (R4-1).
func VerifyPublishCleanAgainstStoredPreviewBinding(
	store map[string]StoredPreviewBinding,
	previewArtifactID string,
	clientHash string,
	inputs []string,
	redactTargets []any,
	overrides map[string]any,
) error {
	if !reArtifactID.MatchString(previewArtifactID) {
		return fmt.Errorf("%w: invalid preview_artifact_id", ErrPreviewBindMismatch)
	}
	if !reSHA256Hex.MatchString(clientHash) {
		return fmt.Errorf("%w: missing or malformed preview_binding_hash", ErrPreviewBindMismatch)
	}
	stored, ok := store[previewArtifactID]
	if !ok {
		return fmt.Errorf("%w: unknown preview_artifact_id %q", ErrPreviewBindMismatch, previewArtifactID)
	}
	if stored.Tool != "document_pipeline" || stored.PreviewArtifactID != previewArtifactID {
		return fmt.Errorf("%w: stored binding tool/id mismatch", ErrPreviewBindMismatch)
	}
	if err := ValidateStoredPreviewBinding(stored); err != nil {
		return err
	}
	if err := VerifyPreviewBinding(stored.PreviewBindingHash, clientHash); err != nil {
		return err
	}
	if len(stored.Inputs) != len(inputs) {
		return fmt.Errorf("%w: publish_clean inputs count mismatch against stored preview", ErrPreviewBindMismatch)
	}
	for i := range inputs {
		if normalizeSourceString(inputs[i]) != normalizeSourceString(stored.Inputs[i]) {
			return fmt.Errorf("%w: publish_clean inputs[%d] mismatch against stored preview", ErrPreviewBindMismatch, i)
		}
	}
	return VerifyPublishCleanBinding(stored.PreviewBindingHash, inputs, redactTargets, overrides)
}

func normalizeAndValidateRedactTargets(targets []any) ([]any, error) {
	if len(targets) == 0 || len(targets) > 200 {
		return nil, fmt.Errorf("%w: targets must be non-empty array (1..200)", ErrPreviewGateFailed)
	}
	cloned := make([]any, len(targets))
	for i, raw := range targets {
		m, ok := raw.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("%w: targets[%d] must be object", ErrPreviewGateFailed, i)
		}
		cp := cloneDefaultVal(m).(map[string]any)
		kind, ok := cp["kind"].(string)
		if !ok {
			return nil, fmt.Errorf("%w: targets[%d].kind must be string", ErrPreviewGateFailed, i)
		}
		switch kind {
		case "text":
			q, ok := cp["query"].(string)
			if !ok || runeLen(q) == 0 || runeLen(q) > 256 {
				return nil, fmt.Errorf("%w: targets[%d].query must be 1..256 chars", ErrPreviewGateFailed, i)
			}
			if cs, has := cp["case_sensitive"]; has {
				if _, ok := cs.(bool); !ok {
					return nil, fmt.Errorf("%w: targets[%d].case_sensitive must be bool", ErrPreviewGateFailed, i)
				}
			}
			if ww, has := cp["whole_word"]; has {
				if _, ok := ww.(bool); !ok {
					return nil, fmt.Errorf("%w: targets[%d].whole_word must be bool", ErrPreviewGateFailed, i)
				}
			}
		case "regex":
			pat, ok := cp["pattern"].(string)
			if !ok || runeLen(pat) == 0 || runeLen(pat) > 256 {
				return nil, fmt.Errorf("%w: targets[%d].pattern must be 1..256 chars", ErrPreviewGateFailed, i)
			}
			if cs, has := cp["case_sensitive"]; has {
				if _, ok := cs.(bool); !ok {
					return nil, fmt.Errorf("%w: targets[%d].case_sensitive must be bool", ErrPreviewGateFailed, i)
				}
			}
		case "pii":
			cats, ok := cp["categories"].([]any)
			if !ok || len(cats) == 0 {
				return nil, fmt.Errorf("%w: targets[%d].categories must be non-empty array", ErrPreviewGateFailed, i)
			}
			for j, c := range cats {
				cs, ok := c.(string)
				if !ok || cs == "" {
					return nil, fmt.Errorf("%w: targets[%d].categories[%d] must be non-empty string", ErrPreviewGateFailed, i, j)
				}
			}
		case "bbox":
			if _, err := extractStrictPageInt(cp["page"]); err != nil {
				return nil, fmt.Errorf("%w: targets[%d].page: %w", ErrPreviewGateFailed, i, err)
			}
			rr, ok := cp["rect"].([]any)
			if !ok {
				return nil, fmt.Errorf("%w: targets[%d].rect must be 4-element array", ErrPreviewGateFailed, i)
			}
			if err := ValidateRectSlice(rr); err != nil {
				return nil, fmt.Errorf("%w: targets[%d].rect: %w", ErrPreviewGateFailed, i, err)
			}
		case "field":
			fns, ok := cp["field_names"].([]any)
			if !ok || len(fns) == 0 {
				return nil, fmt.Errorf("%w: targets[%d].field_names must be non-empty array", ErrPreviewGateFailed, i)
			}
			for j, f := range fns {
				fs, ok := f.(string)
				if !ok || runeLen(fs) == 0 || runeLen(fs) > 256 {
					return nil, fmt.Errorf("%w: targets[%d].field_names[%d] invalid", ErrPreviewGateFailed, i, j)
				}
			}
		default:
			return nil, fmt.Errorf("%w: targets[%d] unknown kind %q", ErrPreviewGateFailed, i, kind)
		}
		if ep, has := cp["expand_pt"]; has {
			f, err := asFiniteFloat(ep)
			if err != nil || f < 0 || f > 36 {
				return nil, fmt.Errorf("%w: targets[%d].expand_pt must be number 0..36", ErrPreviewGateFailed, i)
			}
		}
		if pg, has := cp["pages"]; has {
			ps, ok := pg.(string)
			if !ok || ValidatePageRange(ps) != nil {
				return nil, fmt.Errorf("%w: targets[%d].pages invalid", ErrPreviewGateFailed, i)
			}
		}
		cloned[i] = cp
	}
	materializeRedactTargets(cloned)
	return cloned, nil
}

// StructuredError matches schemas/v1/error.schema.json#/$defs/StructuredError.
type StructuredError struct {
	ErrorCode    ErrorCode `json:"error_code"`
	Error        string    `json:"error"`
	Hint         string    `json:"hint,omitempty"`
	NextAction   string    `json:"next_action,omitempty"`
	RetryAfterMs *int      `json:"retry_after_ms,omitempty"`
	NeedsInput   []string  `json:"needs_input,omitempty"`
}

// Validate checks that StructuredError conforms strictly to error.schema.json.
func (e StructuredError) Validate() error {
	if !ValidErrorCode(string(e.ErrorCode)) {
		return fmt.Errorf("%w: %q", ErrInvalidErrorCode, e.ErrorCode)
	}
	if n := runeLen(e.Error); n == 0 || n > 1024 {
		return fmt.Errorf("%w: error message must be 1..1024 codepoints", ErrInvalidFrame)
	}
	if runeLen(e.Hint) > 512 {
		return fmt.Errorf("%w: hint exceeds 512 codepoints", ErrInvalidFrame)
	}
	if runeLen(e.NextAction) > 128 {
		return fmt.Errorf("%w: next_action exceeds 128 codepoints", ErrInvalidFrame)
	}
	if e.RetryAfterMs != nil && (*e.RetryAfterMs < 0 || *e.RetryAfterMs > 3600000) {
		return fmt.Errorf("%w: retry_after_ms out of bounds", ErrInvalidFrame)
	}
	if e.ErrorCode == "needs_input" && len(e.NeedsInput) == 0 {
		return fmt.Errorf("%w: error_code=needs_input requires needs_input list", ErrInvalidFrame)
	}
	if e.ErrorCode != "needs_input" && e.ErrorCode != "password_required" && len(e.NeedsInput) > 0 {
		return fmt.Errorf("%w: needs_input is only valid for needs_input or password_required", ErrInvalidFrame)
	}
	if len(e.NeedsInput) > 32 {
		return fmt.Errorf("%w: needs_input exceeds 32 items", ErrInvalidFrame)
	}
	seen := make(map[string]struct{}, len(e.NeedsInput))
	for _, f := range e.NeedsInput {
		if n := runeLen(f); n == 0 || n > 128 {
			return fmt.Errorf("%w: needs_input item must be 1..128 codepoints", ErrInvalidFrame)
		}
		if _, dup := seen[f]; dup {
			return fmt.Errorf("%w: duplicate needs_input item %q", ErrInvalidFrame, f)
		}
		seen[f] = struct{}{}
	}
	return nil
}

// TruncationMeta mirrors envelope.schema.json#/$defs/TruncationMeta.
type TruncationMeta struct {
	Truncated       bool     `json:"truncated"`
	Reason          string   `json:"reason"`
	Unit            string   `json:"unit"`
	OriginalSize    int64    `json:"original_size"`
	ReturnedSize    int64    `json:"returned_size"`
	TruncatedFields []string `json:"truncated_fields,omitempty"`
	ArtifactID      string   `json:"artifact_id,omitempty"`
	Cursor          string   `json:"cursor,omitempty"`
}

// Validate checks TruncationMeta coherence (returned_size < original_size,
// field_limit => truncated_fields required & unique valid field names,
// inline_result_budget => artifact_id required).
func (tm TruncationMeta) Validate() error {
	return tm.ValidateWithFields(nil)
}

// ValidateWithFields validates TruncationMeta and, when knownFields != nil, ensures
// every entry in truncated_fields is an actual dotted field path in the parent
// object (no phantom entries). knownFields must contain every dotted path
// present in the parent, including intermediate paths (e.g. "metadata" and
// "metadata.title"); an entry naming a deep path whose full path is absent
// ("a.b.c" when only "a" exists) is phantom and rejected (R5-a).
func (tm TruncationMeta) ValidateWithFields(knownFields map[string]struct{}) error {
	if !tm.Truncated {
		return fmt.Errorf("%w: truncation.truncated must be true", ErrInvalidFrame)
	}
	switch tm.Reason {
	case "field_limit", "aggregate_budget", "item_limit", "inline_result_budget":
	default:
		return fmt.Errorf("%w: invalid truncation reason %q", ErrInvalidFrame, tm.Reason)
	}
	switch tm.Unit {
	case "bytes", "codepoints", "items":
	default:
		return fmt.Errorf("%w: invalid truncation unit %q", ErrInvalidFrame, tm.Unit)
	}
	if tm.OriginalSize < 1 || tm.ReturnedSize < 0 || tm.ReturnedSize >= tm.OriginalSize {
		return fmt.Errorf("%w: truncation requires 0 <= returned_size < original_size", ErrInvalidFrame)
	}
	if tm.Reason == "field_limit" && len(tm.TruncatedFields) == 0 {
		return fmt.Errorf("%w: truncation reason=field_limit requires non-empty truncated_fields", ErrInvalidFrame)
	}
	if tm.TruncatedFields != nil {
		if len(tm.TruncatedFields) == 0 || len(tm.TruncatedFields) > 64 {
			return fmt.Errorf("%w: truncated_fields must have 1..64 items when present", ErrInvalidFrame)
		}
		seen := make(map[string]struct{}, len(tm.TruncatedFields))
		for _, f := range tm.TruncatedFields {
			n := runeLen(f)
			if n < 1 || n > 128 || strings.ContainsAny(f, "\r\n") || !reTruncatedField.MatchString(f) {
				return fmt.Errorf("%w: invalid truncated_fields entry %q", ErrInvalidFrame, f)
			}
			if _, dup := seen[f]; dup {
				return fmt.Errorf("%w: duplicate truncated_fields entry %q", ErrInvalidFrame, f)
			}
			seen[f] = struct{}{}
			if knownFields != nil {
				if _, exists := knownFields[f]; !exists {
					return fmt.Errorf("%w: phantom truncated_fields entry %q not present in object", ErrInvalidFrame, f)
				}
			}
		}
	}
	if tm.Reason == "inline_result_budget" {
		if !reArtifactID.MatchString(tm.ArtifactID) {
			return fmt.Errorf("%w: inline_result_budget requires artifact_id", ErrInvalidFrame)
		}
		if tm.Unit != "bytes" || tm.ReturnedSize != 0 || tm.OriginalSize <= MaxInlineResultBytes {
			return fmt.Errorf("%w: inline_result_budget requires unit=bytes, returned_size=0, original_size>%d", ErrInvalidFrame, MaxInlineResultBytes)
		}
	}
	if tm.ArtifactID != "" && !reArtifactID.MatchString(tm.ArtifactID) {
		return fmt.Errorf("%w: invalid truncation.artifact_id", ErrInvalidFrame)
	}
	if tm.Cursor != "" && !reCursorToken.MatchString(tm.Cursor) {
		return fmt.Errorf("%w: invalid truncation.cursor", ErrInvalidFrame)
	}
	return nil
}

// ValidateTruncatedEnvelope enforces parent-level truncation coherence (R4-9):
// truncated=false forbids truncation metadata; truncated=true requires valid TruncationMeta.
func ValidateTruncatedEnvelope(truncated bool, tm *TruncationMeta, knownFields map[string]struct{}) error {
	if !truncated {
		if tm != nil {
			return fmt.Errorf("%w: truncation metadata forbidden when truncated=false", ErrInvalidFrame)
		}
		return nil
	}
	if tm == nil {
		return fmt.Errorf("%w: truncated=true requires truncation metadata", ErrInvalidFrame)
	}
	return tm.ValidateWithFields(knownFields)
}

// knownPathIdentity identifies a live container for ancestor-cycle
// detection in KnownFieldPaths (R7). Ancestors stay reachable for the whole
// traversal, so their addresses cannot be reused by another container.
type knownPathIdentity struct {
	kind   reflect.Kind
	typ    string
	ptr    uintptr
	length int
}

func containerIdentity(v any) (knownPathIdentity, bool) {
	if v == nil {
		return knownPathIdentity{}, false
	}
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Map, reflect.Slice:
		if rv.IsNil() {
			return knownPathIdentity{}, false
		}
		return knownPathIdentity{kind: rv.Kind(), typ: rv.Type().String(), ptr: rv.Pointer(), length: rv.Len()}, true
	case reflect.Pointer:
		if rv.IsNil() {
			return knownPathIdentity{}, false
		}
		return knownPathIdentity{kind: rv.Kind(), typ: rv.Type().String(), ptr: rv.Pointer()}, true
	}
	return knownPathIdentity{}, false
}

// knownPathChildren enumerates the JSON-object/array children of one
// container level without expanding the whole subtree, so shared/cyclic
// typed containers are walked by identity instead of being genericized into
// an exponentially expanded tree copy (R7). visit returns false to stop
// enumeration (path cap reached). A nil error with no children means the
// value is a scalar in JSON form.
func knownPathChildren(value any, visit func(key string, index int, child any) bool) {
	switch node := value.(type) {
	case map[string]any:
		for k, v := range node {
			if !visit(k, -1, v) {
				return
			}
		}
		return
	case []any:
		for i, elem := range node {
			if !visit("", i, elem) {
				return
			}
		}
		return
	case []string:
		for i := range node {
			if !visit("", i, node[i]) {
				return
			}
		}
		return
	}
	if !isTypedJSONContainer(value) {
		return
	}
	// Custom marshalers own their JSON shape; genericize that one node
	// (depth-bounded by CanonicalJSON). Text marshalers are string scalars.
	if _, isText := value.(interface{ MarshalText() ([]byte, error) }); isText {
		return
	}
	if _, isMarshaler := value.(json.Marshaler); isMarshaler {
		if generic, err := genericJSONValue(value); err == nil {
			knownPathChildren(generic, visit)
		}
		return
	}
	rv := reflect.ValueOf(value)
	for rv.Kind() == reflect.Pointer || rv.Kind() == reflect.Interface {
		if rv.IsNil() {
			return
		}
		rv = rv.Elem()
	}
	switch rv.Kind() {
	case reflect.Map:
		if rv.Type().Key().Kind() != reflect.String {
			// Non-string-key maps have no JSON object form; genericize
			// (CanonicalJSON rejects or converts) as a fallback.
			if generic, err := genericJSONValue(value); err == nil {
				knownPathChildren(generic, visit)
			}
			return
		}
		iter := rv.MapRange()
		for iter.Next() {
			if !visit(iter.Key().String(), -1, iter.Value().Interface()) {
				return
			}
		}
	case reflect.Slice, reflect.Array:
		if rv.Type().Elem().Kind() == reflect.Uint8 {
			return // []byte is a base64 string scalar
		}
		for i := 0; i < rv.Len(); i++ {
			if !visit("", i, rv.Index(i).Interface()) {
				return
			}
		}
	case reflect.Struct:
		if rv.Type() == reflect.TypeOf(time.Time{}) {
			return
		}
		t := rv.Type()
		for i := 0; i < t.NumField(); i++ {
			sf := t.Field(i)
			name, opts, _ := strings.Cut(sf.Tag.Get("json"), ",")
			if name == "-" {
				continue
			}
			fv := rv.Field(i)
			if sf.Anonymous && name == "" {
				inner := fv
				for inner.Kind() == reflect.Pointer {
					if inner.IsNil() {
						break
					}
					inner = inner.Elem()
				}
				if inner.IsValid() && inner.Kind() == reflect.Struct && inner.Type() != reflect.TypeOf(time.Time{}) {
					// Anonymous structs flatten into the parent object:
					// their fields are children at this same path. The
					// visit key "" with index -2 marks a flattened field
					// container whose own children splice in here; the
					// caller handles it by re-enumerating at this path.
					if !visit("", -2, fv.Interface()) {
						return
					}
					continue
				}
			}
			if sf.PkgPath != "" {
				continue
			}
			if name == "" {
				name = sf.Name
			}
			if strings.Contains(","+opts+",", ",omitempty,") && isEmptyJSONValue(fv) {
				continue
			}
			if !visit(name, -1, fv.Interface()) {
				return
			}
		}
	default:
		if generic, err := genericJSONValue(value); err == nil {
			knownPathChildren(generic, visit)
		}
	}
}

// KnownFieldPaths returns every field path present in obj (intermediate
// paths included), for use as TruncationMeta.ValidateWithFields knownFields
// so deep truncated_fields entries are phantom-checked against the full
// path, not only the top segment (R5-a). Array elements contribute both
// indexed paths (items[0], items[0].title, matrix[0][1].text) and generic
// element paths with array levels elided (items.title, matrix.text), so a
// field_limit entry may name either one element's field or the field across
// elements (R6); the truncated_fields pattern accepts exactly these forms.
// Traversal is iterative and stops descending at MaxJSONDepth container
// depth, so deeply nested values terminate instead of overflowing the
// stack; paths at the depth boundary are still included. Cyclic and
// branching shared structures are bounded two ways (R7): a container that
// is already an ancestor of itself (by identity) is not descended into
// again -- its path is included, its repeated subtree is not -- while a
// container shared between siblings is walked under each sibling; and the
// result is capped at MaxKnownFieldPaths paths, beyond which traversal
// stops and returns the partial set (fail-closed for phantom checks).
// Typed containers (map[string]string, []map[string]any, structs) are
// walked level-by-level by identity, matching the worker-args scan.
func KnownFieldPaths(obj map[string]any) map[string]struct{} {
	out := map[string]struct{}{}
	type frame struct {
		indexed  string // path with [i] array indices
		generic  string // path with array levels elided
		value    any
		depth    int // container depth of value if it is a container
		identity knownPathIdentity
		hasID    bool
		exit     bool // pop identity from the ancestor set
	}
	ancestors := map[knownPathIdentity]struct{}{}
	if id, ok := containerIdentity(obj); ok {
		ancestors[id] = struct{}{}
	}
	capped := false
	addPath := func(path string) bool {
		if _, exists := out[path]; exists {
			return true
		}
		if len(out) >= MaxKnownFieldPaths {
			capped = true
			return false
		}
		out[path] = struct{}{}
		return true
	}
	var stack []frame
	push := func(indexed, generic string, value any, depth int) bool {
		if !addPath(indexed) || !addPath(generic) {
			return false
		}
		id, hasID := containerIdentity(value)
		stack = append(stack, frame{indexed: indexed, generic: generic, value: value, depth: depth, identity: id, hasID: hasID})
		return true
	}
	for k, v := range obj {
		if !push(k, k, v, 2) {
			return out
		}
	}
	for len(stack) > 0 && !capped {
		top := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if top.exit {
			delete(ancestors, top.identity)
			continue
		}
		if top.depth > MaxJSONDepth {
			continue
		}
		if top.hasID {
			if _, isAncestor := ancestors[top.identity]; isAncestor {
				continue // cycle: path already recorded, do not re-descend
			}
			ancestors[top.identity] = struct{}{}
			stack = append(stack, frame{identity: top.identity, hasID: true, exit: true})
		}
		// Enumerate children; flattened anonymous-struct containers
		// (index -2) splice their fields in at this same path, which may
		// itself contain flattened containers, so loop over a worklist.
		type splice struct {
			value any
			depth int
		}
		work := []splice{{value: top.value, depth: top.depth}}
		seenSplice := map[knownPathIdentity]struct{}{}
		for len(work) > 0 && !capped {
			cur := work[len(work)-1]
			work = work[:len(work)-1]
			if id, ok := containerIdentity(cur.value); ok {
				if _, seen := seenSplice[id]; seen {
					continue // flattened-container cycle: fields already spliced
				}
				seenSplice[id] = struct{}{}
			}
			knownPathChildren(cur.value, func(key string, index int, child any) bool {
				switch {
				case index == -2:
					work = append(work, splice{value: child, depth: cur.depth})
					return true
				case index >= 0:
					return push(fmt.Sprintf("%s[%d]", top.indexed, index), top.generic, child, cur.depth+1)
				default:
					return push(top.indexed+"."+key, top.generic+"."+key, child, cur.depth+1)
				}
			})
		}
	}
	return out
}

// Frame is implemented by all 10 worker UDS wire frame types.
type Frame interface {
	FrameType() string
	ProtocolVersion() int
	Validate() error
}

// EngineCapability mirrors worker_frames.schema.json#/$defs/EngineCapability.
type EngineCapability struct {
	Name      string `json:"name"`
	Version   string `json:"version,omitempty"`
	Available bool   `json:"available"`
	License   string `json:"license,omitempty"`
}

// ModelCapability mirrors worker_frames.schema.json#/$defs/ModelCapability.
type ModelCapability struct {
	Name     string `json:"name"`
	SHA256   string `json:"sha256"`
	Verified bool   `json:"verified"`
	License  string `json:"license,omitempty"`
}

// ProducedFile mirrors worker_frames.schema.json#/$defs/ProducedFile.
type ProducedFile struct {
	RelPath   string `json:"rel_path"`
	SHA256    string `json:"sha256"`
	Bytes     int64  `json:"bytes"`
	MediaType string `json:"media_type"`
	Role      string `json:"role,omitempty"`
	Retention string `json:"retention,omitempty"`
	Label     string `json:"label,omitempty"`
}

// RequestSecrets maps opaque password_ref -> resolved secret string (B3).
// Values are NON-LOGGABLE and delivered strictly via anonymous os.pipe() FD.
type RequestSecrets map[string]string

// ResponseMetrics mirrors worker_frames.schema.json#/$defs/ResponseMetrics.
type ResponseMetrics struct {
	DurationMs   *int64 `json:"duration_ms,omitempty"`
	PeakRSSBytes *int64 `json:"peak_rss_bytes,omitempty"`
}

// ErrorData mirrors worker_frames.schema.json#/$defs/ErrorData (M2).
type ErrorData struct {
	FailedIndex     *int           `json:"failed_index,omitempty"`
	FailedOp        string         `json:"failed_op,omitempty"`
	UnusablePages   []int          `json:"unusable_pages,omitempty"`
	MissingFields   []string       `json:"missing_fields,omitempty"`
	ResidueChannels []string       `json:"residue_channels,omitempty"`
	Partial         *bool          `json:"partial,omitempty"`
	Details         map[string]any `json:"details,omitempty"`
}

// MarshalJSON preserves explicit non-nil empty slices/maps ([] / {}) while omitting nil fields,
// matching Python empty-collection byte parity identically (R4-7).
func (ed ErrorData) MarshalJSON() ([]byte, error) {
	m := map[string]any{}
	if ed.FailedIndex != nil {
		m["failed_index"] = *ed.FailedIndex
	}
	if ed.FailedOp != "" {
		m["failed_op"] = ed.FailedOp
	}
	if ed.UnusablePages != nil {
		m["unusable_pages"] = ed.UnusablePages
	}
	if ed.MissingFields != nil {
		m["missing_fields"] = ed.MissingFields
	}
	if ed.ResidueChannels != nil {
		m["residue_channels"] = ed.ResidueChannels
	}
	if ed.Partial != nil {
		m["partial"] = *ed.Partial
	}
	if ed.Details != nil {
		m["details"] = ed.Details
	}
	return CanonicalJSON(m)
}

// Validate validates ErrorData bounds.
func (ed ErrorData) Validate() error {
	if ed.FailedIndex != nil && *ed.FailedIndex < 0 {
		return fmt.Errorf("%w: error_data.failed_index negative", ErrInvalidFrame)
	}
	if runeLen(ed.FailedOp) > 64 {
		return fmt.Errorf("%w: error_data.failed_op exceeds 64 codepoints", ErrInvalidFrame)
	}
	if len(ed.UnusablePages) > 2000 {
		return fmt.Errorf("%w: error_data.unusable_pages exceeds 2000", ErrInvalidFrame)
	}
	for _, p := range ed.UnusablePages {
		if p < 1 || p > 1000000 {
			return fmt.Errorf("%w: error_data.unusable_pages invalid page %d", ErrInvalidFrame, p)
		}
	}
	if len(ed.MissingFields) > 64 {
		return fmt.Errorf("%w: error_data.missing_fields exceeds 64", ErrInvalidFrame)
	}
	for _, mf := range ed.MissingFields {
		if n := runeLen(mf); n < 1 || n > 128 {
			return fmt.Errorf("%w: error_data.missing_fields item must be 1..128 codepoints", ErrInvalidFrame)
		}
	}
	if len(ed.ResidueChannels) > 16 {
		return fmt.Errorf("%w: error_data.residue_channels exceeds 16", ErrInvalidFrame)
	}
	for _, rc := range ed.ResidueChannels {
		if n := runeLen(rc); n < 1 || n > 64 {
			return fmt.Errorf("%w: error_data.residue_channels item must be 1..64 codepoints", ErrInvalidFrame)
		}
	}
	if len(ed.Details) > 32 {
		return fmt.Errorf("%w: error_data.details exceeds 32 entries", ErrInvalidFrame)
	}
	for k, v := range ed.Details {
		switch tv := v.(type) {
		case string:
			if runeLen(tv) > 256 {
				return fmt.Errorf("%w: error_data.details[%q] exceeds 256 codepoints", ErrInvalidFrame, k)
			}
		case float64:
			if math.IsNaN(tv) || math.IsInf(tv, 0) {
				return fmt.Errorf("%w: error_data.details[%q] non-finite", ErrInvalidFrame, k)
			}
		case int, int64, bool:
		default:
			return fmt.Errorf("%w: error_data.details[%q] unsupported type", ErrInvalidFrame, k)
		}
	}
	return nil
}

// HelloFrame mirrors worker_frames.schema.json#/$defs/HelloFrame.
type HelloFrame struct {
	Proto         int    `json:"proto"`
	Type          string `json:"type"`
	ClientVersion string `json:"client_version,omitempty"`
}

func (f HelloFrame) FrameType() string    { return f.Type }
func (f HelloFrame) ProtocolVersion() int { return f.Proto }
func (f HelloFrame) Validate() error {
	if f.Proto != ProtoVersion {
		return fmt.Errorf("%w: got %d", ErrInvalidProto, f.Proto)
	}
	if f.Type != "hello" {
		return fmt.Errorf("%w: expected type hello, got %q", ErrInvalidFrame, f.Type)
	}
	if runeLen(f.ClientVersion) > 64 {
		return fmt.Errorf("%w: client_version exceeds 64 codepoints", ErrInvalidFrame)
	}
	return nil
}

// HelloAckFrame mirrors worker_frames.schema.json#/$defs/HelloAckFrame.
type HelloAckFrame struct {
	Proto             int                `json:"proto"`
	Type              string             `json:"type"`
	WorkerVersion     string             `json:"worker_version"`
	ImageDigest       string             `json:"image_digest,omitempty"`
	DeploymentProfile string             `json:"deployment_profile"`
	Arch              string             `json:"arch"`
	HeavySlots        int                `json:"heavy_slots"`
	LightSlots        int                `json:"light_slots"`
	Engines           []EngineCapability `json:"engines"`
	Models            []ModelCapability  `json:"models"`
	Warnings          []string           `json:"warnings,omitempty"`
}

func (f HelloAckFrame) MarshalJSON() ([]byte, error) {
	type alias HelloAckFrame
	if f.Warnings != nil && len(f.Warnings) == 0 {
		m := map[string]any{
			"proto":              f.Proto,
			"type":               f.Type,
			"worker_version":     f.WorkerVersion,
			"deployment_profile": f.DeploymentProfile,
			"arch":               f.Arch,
			"heavy_slots":        f.HeavySlots,
			"light_slots":        f.LightSlots,
			"engines":            f.Engines,
			"models":             f.Models,
			"warnings":           []string{},
		}
		if f.ImageDigest != "" {
			m["image_digest"] = f.ImageDigest
		}
		return json.Marshal(m)
	}
	return json.Marshal(alias(f))
}

func (f HelloAckFrame) FrameType() string    { return f.Type }
func (f HelloAckFrame) ProtocolVersion() int { return f.Proto }
func (f HelloAckFrame) Validate() error {
	if f.Proto != ProtoVersion {
		return fmt.Errorf("%w: got %d", ErrInvalidProto, f.Proto)
	}
	if f.Type != "hello_ack" {
		return fmt.Errorf("%w: expected type hello_ack, got %q", ErrInvalidFrame, f.Type)
	}
	if n := runeLen(f.WorkerVersion); n == 0 || n > 64 {
		return fmt.Errorf("%w: worker_version required (1..64 codepoints)", ErrInvalidFrame)
	}
	if f.ImageDigest != "" && !reArtifactID.MatchString(f.ImageDigest) {
		return fmt.Errorf("%w: invalid image_digest", ErrInvalidFrame)
	}
	if f.DeploymentProfile != "vm-doc" && f.DeploymentProfile != "pi-doc" && f.DeploymentProfile != "off" {
		return fmt.Errorf("%w: invalid deployment_profile %q", ErrInvalidFrame, f.DeploymentProfile)
	}
	if f.Arch != "amd64" && f.Arch != "arm64" {
		return fmt.Errorf("%w: invalid arch %q", ErrInvalidFrame, f.Arch)
	}
	if f.HeavySlots < 1 || f.HeavySlots > 4 {
		return fmt.Errorf("%w: heavy_slots out of range 1..4", ErrInvalidFrame)
	}
	if f.LightSlots < 1 || f.LightSlots > 8 {
		return fmt.Errorf("%w: light_slots out of range 1..8", ErrInvalidFrame)
	}
	if f.Engines == nil || len(f.Engines) > 64 {
		return fmt.Errorf("%w: engines required (<=64)", ErrInvalidFrame)
	}
	seenEngines := make(map[string]struct{}, len(f.Engines))
	for i, e := range f.Engines {
		if n := runeLen(e.Name); n == 0 || n > 64 {
			return fmt.Errorf("%w: engines[%d].name required (1..64 codepoints)", ErrInvalidFrame, i)
		}
		if _, dup := seenEngines[e.Name]; dup {
			return fmt.Errorf("%w: duplicate engine capability %q", ErrInvalidFrame, e.Name)
		}
		seenEngines[e.Name] = struct{}{}
		if e.Version != "" && runeLen(e.Version) > 64 {
			return fmt.Errorf("%w: engines[%d].version exceeds 64 codepoints", ErrInvalidFrame, i)
		}
		if e.License != "" && runeLen(e.License) > 64 {
			return fmt.Errorf("%w: engines[%d].license exceeds 64 codepoints", ErrInvalidFrame, i)
		}
	}
	if f.Models == nil || len(f.Models) > 64 {
		return fmt.Errorf("%w: models required (<=64)", ErrInvalidFrame)
	}
	seenModels := make(map[string]struct{}, len(f.Models))
	for i, m := range f.Models {
		if n := runeLen(m.Name); n == 0 || n > 128 || !reSHA256Hex.MatchString(m.SHA256) {
			return fmt.Errorf("%w: models[%d] invalid capability", ErrInvalidFrame, i)
		}
		if _, dup := seenModels[m.Name]; dup {
			return fmt.Errorf("%w: duplicate model capability %q", ErrInvalidFrame, m.Name)
		}
		seenModels[m.Name] = struct{}{}
		if m.License != "" && runeLen(m.License) > 64 {
			return fmt.Errorf("%w: models[%d].license exceeds 64 codepoints", ErrInvalidFrame, i)
		}
	}
	return validateWarnings(f.Warnings)
}

// HealthFrame is the Go -> worker health probe (M1). Strictly carries no ack fields.
type HealthFrame struct {
	Proto int    `json:"proto"`
	Type  string `json:"type"`
}

func (f HealthFrame) FrameType() string    { return f.Type }
func (f HealthFrame) ProtocolVersion() int { return f.Proto }
func (f HealthFrame) Validate() error {
	if f.Proto != ProtoVersion {
		return fmt.Errorf("%w: got %d", ErrInvalidProto, f.Proto)
	}
	if f.Type != "health" {
		return fmt.Errorf("%w: expected type health, got %q", ErrInvalidFrame, f.Type)
	}
	return nil
}

// HealthAckFrame is the worker -> Go health telemetry response (M1).
type HealthAckFrame struct {
	Proto      int      `json:"proto"`
	Type       string   `json:"type"`
	OK         bool     `json:"ok"`
	HeavyBusy  int      `json:"heavy_busy"`
	HeavySlots int      `json:"heavy_slots"`
	LightBusy  int      `json:"light_busy"`
	LightSlots int      `json:"light_slots"`
	QueueDepth *int     `json:"queue_depth,omitempty"`
	UptimeS    *int64   `json:"uptime_s,omitempty"`
	RSSBytes   *int64   `json:"rss_bytes,omitempty"`
	Warnings   []string `json:"warnings,omitempty"`
}

func (f HealthAckFrame) MarshalJSON() ([]byte, error) {
	type alias HealthAckFrame
	if f.Warnings != nil && len(f.Warnings) == 0 {
		m := map[string]any{
			"proto":       f.Proto,
			"type":        f.Type,
			"ok":          f.OK,
			"heavy_busy":  f.HeavyBusy,
			"heavy_slots": f.HeavySlots,
			"light_busy":  f.LightBusy,
			"light_slots": f.LightSlots,
			"warnings":    []string{},
		}
		if f.QueueDepth != nil {
			m["queue_depth"] = *f.QueueDepth
		}
		if f.UptimeS != nil {
			m["uptime_s"] = *f.UptimeS
		}
		if f.RSSBytes != nil {
			m["rss_bytes"] = *f.RSSBytes
		}
		return json.Marshal(m)
	}
	return json.Marshal(alias(f))
}

func (f HealthAckFrame) FrameType() string    { return f.Type }
func (f HealthAckFrame) ProtocolVersion() int { return f.Proto }
func (f HealthAckFrame) Validate() error {
	if f.Proto != ProtoVersion {
		return fmt.Errorf("%w: got %d", ErrInvalidProto, f.Proto)
	}
	if f.Type != "health_ack" {
		return fmt.Errorf("%w: expected type health_ack, got %q", ErrInvalidFrame, f.Type)
	}
	if f.HeavySlots < 1 || f.HeavySlots > 4 {
		return fmt.Errorf("%w: heavy_slots out of range 1..4", ErrInvalidFrame)
	}
	if f.LightSlots < 1 || f.LightSlots > 8 {
		return fmt.Errorf("%w: light_slots out of range 1..8", ErrInvalidFrame)
	}
	if f.HeavyBusy < 0 || f.HeavyBusy > f.HeavySlots {
		return fmt.Errorf("%w: heavy_busy (%d) exceeds heavy_slots (%d)", ErrInvalidFrame, f.HeavyBusy, f.HeavySlots)
	}
	if f.LightBusy < 0 || f.LightBusy > f.LightSlots {
		return fmt.Errorf("%w: light_busy (%d) exceeds light_slots (%d)", ErrInvalidFrame, f.LightBusy, f.LightSlots)
	}
	if f.QueueDepth != nil && *f.QueueDepth < 0 {
		return fmt.Errorf("%w: negative queue_depth", ErrInvalidFrame)
	}
	if f.UptimeS != nil && *f.UptimeS < 0 {
		return fmt.Errorf("%w: negative uptime_s", ErrInvalidFrame)
	}
	if f.RSSBytes != nil && *f.RSSBytes < 0 {
		return fmt.Errorf("%w: negative rss_bytes", ErrInvalidFrame)
	}
	return validateWarnings(f.Warnings)
}

// RequestFrame mirrors worker_frames.schema.json#/$defs/RequestFrame (B3, B4, B6).
type RequestFrame struct {
	Proto         int             `json:"proto"`
	Type          string          `json:"type"`
	RequestID     string          `json:"request_id"`
	JobID         string          `json:"job_id,omitempty"`
	Tool          string          `json:"tool"`
	Slot          string          `json:"slot"`
	Args          json.RawMessage `json:"args"`
	DeadlineMs    int             `json:"deadline_ms"`
	PrincipalHash string          `json:"principal_hash,omitempty"`
	// CorpusGrants is the host-supplied current grant set for
	// corpus reconcile (corpus_ingest / corpus document_search
	// only). Nil means not supplied; an empty non-nil slice is
	// authoritative (purge everything indexed).
	CorpusGrants          *[]string      `json:"corpus_grants,omitempty"`
	CorpusGrantsTruncated bool           `json:"corpus_grants_truncated,omitempty"`
	Secrets               RequestSecrets `json:"secrets,omitempty"`
}

func (f RequestFrame) FrameType() string    { return f.Type }
func (f RequestFrame) ProtocolVersion() int { return f.Proto }
func (f RequestFrame) Validate() error {
	if f.Proto != ProtoVersion {
		return fmt.Errorf("%w: got %d", ErrInvalidProto, f.Proto)
	}
	if f.Type != "request" {
		return fmt.Errorf("%w: expected type request, got %q", ErrInvalidFrame, f.Type)
	}
	if !reRequestID.MatchString(f.RequestID) {
		return fmt.Errorf("%w: invalid request_id", ErrInvalidFrame)
	}
	if !IsWorkerTool(f.Tool) {
		return fmt.Errorf("%w: tool %q is not a valid 17-tool WorkerToolName", ErrInvalidFrame, f.Tool)
	}
	if f.Slot != "light" && f.Slot != "heavy" {
		return fmt.Errorf("%w: invalid slot %q", ErrInvalidFrame, f.Slot)
	}
	if _, isSync := workerSyncLightTools[f.Tool]; isSync {
		if f.JobID != "" {
			return fmt.Errorf("%w: sync tool %q must not carry job_id", ErrInvalidFrame, f.Tool)
		}
		if f.Slot != "light" {
			return fmt.Errorf("%w: sync tool %q requires slot=light", ErrInvalidFrame, f.Tool)
		}
		if f.DeadlineMs < 100 || f.DeadlineMs > 25000 {
			return fmt.Errorf("%w: sync tool %q deadline_ms must be 100..25000", ErrInvalidFrame, f.Tool)
		}
	} else {
		if !reJobID.MatchString(f.JobID) {
			return fmt.Errorf("%w: async tool %q requires valid job_id", ErrInvalidFrame, f.Tool)
		}
		if f.DeadlineMs < 1000 || f.DeadlineMs > 3600000 {
			return fmt.Errorf("%w: async tool %q deadline_ms must be 1000..3600000", ErrInvalidFrame, f.Tool)
		}
		if f.Tool == "document_sanitize" && f.Slot != "light" {
			return fmt.Errorf("%w: document_sanitize requires slot=light", ErrInvalidFrame)
		}
		if _, isHeavy := workerHeavyAsyncTools[f.Tool]; isHeavy && f.Slot != "heavy" {
			return fmt.Errorf("%w: tool %q requires slot=heavy", ErrInvalidFrame, f.Tool)
		}
	}
	if f.PrincipalHash != "" && !rePrincipalHash.MatchString(f.PrincipalHash) {
		return fmt.Errorf("%w: invalid principal_hash", ErrInvalidFrame)
	}
	if f.CorpusGrants != nil || f.CorpusGrantsTruncated {
		if f.Tool != "corpus_ingest" && f.Tool != "document_search" {
			return fmt.Errorf("%w: corpus_grants on non-corpus tool", ErrInvalidFrame)
		}
		if f.PrincipalHash == "" {
			return fmt.Errorf("%w: corpus_grants without principal_hash", ErrInvalidFrame)
		}
		grants := []string{}
		if f.CorpusGrants != nil {
			grants = *f.CorpusGrants
		}
		if len(grants) > 20000 {
			return fmt.Errorf("%w: corpus_grants exceeds 20000", ErrInvalidFrame)
		}
		seen := make(map[string]bool, len(grants))
		for _, g := range grants {
			if !reArtifactID.MatchString(g) || seen[g] {
				return fmt.Errorf("%w: invalid corpus_grants entry", ErrInvalidFrame)
			}
			seen[g] = true
		}
		if f.CorpusGrantsTruncated &&
			(f.CorpusGrants == nil || len(grants) != 20000) {
			// Host invariant: truncated means the set exceeded
			// the cap, so the prefix is exactly cap-sized. A
			// truncated flag without that prefix is a broken
			// frame, not a smaller authoritative set.
			return fmt.Errorf("%w: corpus_grants_truncated without full prefix", ErrInvalidFrame)
		}
	}
	if !isJSONObject(f.Args) {
		return fmt.Errorf("%w: args must be a JSON object", ErrInvalidFrame)
	}
	if err := checkStrictJSONRaw(f.Args); err != nil {
		return wrapFrameDepthError(err)
	}
	dec := json.NewDecoder(bytes.NewReader(f.Args))
	dec.UseNumber()
	var argsMap map[string]any
	if err := dec.Decode(&argsMap); err != nil {
		return fmt.Errorf("%w: invalid args JSON: %w", ErrInvalidFrame, err)
	}
	if (f.CorpusGrants != nil || f.CorpusGrantsTruncated) &&
		f.Tool == "document_search" && argsMap["scope"] != "corpus" {
		return fmt.Errorf("%w: corpus_grants on non-corpus search", ErrInvalidFrame)
	}
	// Enforce normalized-args invariants directly on RequestFrame (B1/B4):
	// 1. Recursive null rejection (outside whitelisted form field maps)
	// 2. Context-aware worker scan (secrets, camelCase secrets, exact artifact_id(s),
	//    bare paths, non-string path values, quad_overrides keys+quads)
	// 3. Runtime safety conditionals & strict pipeline types
	// 4. Canonical JSON size of normalized args <= MaxWorkerArgsBytes (512 KiB)
	if err := ValidateWorkerArgs(f.Tool, argsMap, f.Secrets); err != nil {
		return wrapFrameDepthError(err)
	}
	if err := ValidateToolInputSafety(f.Tool, argsMap); err != nil {
		return wrapFrameDepthError(err)
	}
	normArgs, err := NormalizeToolArgs(f.Tool, argsMap)
	if err != nil {
		return wrapFrameDepthError(err)
	}
	canonBytes, err := CanonicalJSON(normArgs)
	if err != nil {
		return wrapFrameDepthError(err)
	}
	if len(canonBytes) > MaxWorkerArgsBytes {
		return fmt.Errorf("%w: %d > %d", ErrArgsTooLarge, len(canonBytes), MaxWorkerArgsBytes)
	}
	return nil
}

// ValidateWorkerArgs is the complete direct-API args gate (R8), matching
// Python validate_worker_args: secrets map parity, context-aware inline
// secret & host path rejection (allowing legitimate form field names
// inside form_fill.values/records, pipeline form_fill_batch records, and
// field_overrides), ValidateToolInputSafety for EVERY tool (not only the
// whitelist-bearing form_fill/document_pipeline), and the canonical-JSON
// size cap on normalized args. Callers using it directly get the same
// verdict as RequestFrame.Validate; NormalizeToolArgs alone is NOT a
// substitute (see its doc). The secret-key denylist inside is
// non-exhaustive defense-in-depth behind the closed tool schemas.
func ValidateWorkerArgs(tool string, args map[string]any, secrets map[string]string) error {
	if err := checkMaxDepthValue(args, MaxJSONDepth); err != nil {
		return err
	}
	if !IsWorkerTool(tool) {
		return fmt.Errorf("%w: unknown worker tool %q", ErrInvalidFrame, tool)
	}
	if _, forbidden := workerSecretForbiddenTools[tool]; forbidden && len(secrets) > 0 {
		return fmt.Errorf("%w: tool %q forbids secrets", ErrSecretViolation, tool)
	}
	if secrets != nil {
		if len(secrets) == 0 || len(secrets) > 16 {
			return fmt.Errorf("%w: secrets map must have 1..16 entries when present", ErrSecretViolation)
		}
		for ref, val := range secrets {
			if !rePasswordRef.MatchString(ref) {
				return fmt.Errorf("%w: invalid secret ref key %q", ErrSecretViolation, ref)
			}
			if n := runeLen(val); n == 0 || n > 512 {
				return fmt.Errorf("%w: secret value for %q must be 1..512 codepoints", ErrSecretViolation, ref)
			}
		}
	}

	referencedRefs := map[string]struct{}{}
	scanner := &workerArgsScanner{tool: tool, refs: referencedRefs}
	if tool == "document_pipeline" {
		if rawRecipe, present := args["recipe"]; present {
			if generic, _, err := genericizeTypedJSONValue(rawRecipe); err == nil {
				scanner.recipe, _ = generic.(string)
			}
		}
	}
	if err := scanner.scan(scanStateRoot, args); err != nil {
		return err
	}

	if len(referencedRefs) == 0 {
		if len(secrets) > 0 {
			return fmt.Errorf("%w: unreferenced secrets provided when args contain no password_ref", ErrSecretViolation)
		}
	} else {
		if _, forbidden := workerSecretForbiddenTools[tool]; forbidden {
			return fmt.Errorf("%w: tool %q does not allow password_ref", ErrSecretViolation, tool)
		}
		for ref := range referencedRefs {
			if _, ok := secrets[ref]; !ok {
				return fmt.Errorf("%w: missing secret for referenced password_ref %q", ErrSecretViolation, ref)
			}
		}
		for ref := range secrets {
			if _, ok := referencedRefs[ref]; !ok {
				return fmt.Errorf("%w: unreferenced secret %q must not be delivered to worker", ErrSecretViolation, ref)
			}
		}
	}
	if err := ValidateToolInputSafety(tool, args); err != nil {
		return err
	}
	normArgs, err := NormalizeToolArgs(tool, args)
	if err != nil {
		return err
	}
	canonBytes, err := CanonicalJSON(normArgs)
	if err != nil {
		return err
	}
	if len(canonBytes) > MaxWorkerArgsBytes {
		return fmt.Errorf("%w: %d > %d", ErrArgsTooLarge, len(canonBytes), MaxWorkerArgsBytes)
	}
	return nil
}

// formScanState is the structural position of a node during the worker-args
// secret/path scan and the nested-null walk (R7). The form-field whitelist
// is exact-case and shape-aware: it is entered ONLY through the exact keys
// below, only at the exact structural position, and only with the exact
// container shape, so case variants (Values, RECORDS, Params, Overrides),
// array wrapping (values:[{...}], params:[{records:...}],
// overrides:[{field_overrides:...}]), map-for-array substitution
// (records:{...}), and double array wrapping (records:[[{...}]]) can never
// smuggle secret-named keys past the scan. Any other shape is scanned as
// ordinary protocol args (and rejected by safety validation where the
// schema shape is mandatory).
type formScanState int

const (
	scanStateNormal            formScanState = iota
	scanStateRoot                            // args object itself
	scanStatePipelineParams                  // document_pipeline params object (exact key, map shape)
	scanStatePipelineOverrides               // document_pipeline overrides object (exact key, map shape)
	scanStateFormFieldMap                    // FieldValueMap: values / records[i] (1..500 scalar entries)
	scanStateFieldOverridesMap               // pipeline field_overrides (1..200 scalar entries)
	scanStateFormRecords                     // records array: exactly one array level of FieldValueMaps
)

// formChildState returns the scan state for a map entry value, enforcing the
// whitelisted shapes. strictShape=true (secret scan) rejects a whitelisted
// key carrying the wrong container shape outright; strictShape=false (null
// walk) demotes wrong shapes to ordinary scanning, where explicit nulls in
// them are still rejected.
func formChildState(tool, recipe string, state formScanState, key string, val any, strictShape bool) (formScanState, error) {
	shapeErr := func(want string) (formScanState, error) {
		if strictShape {
			return scanStateNormal, fmt.Errorf("%w: %s must be %s", ErrSafetyConditional, key, want)
		}
		return scanStateNormal, nil
	}
	switch state {
	case scanStateRoot:
		if tool == "form_fill" && key == "values" {
			if _, ok := val.(map[string]any); !ok {
				return shapeErr("an object (field-name map), not an array or scalar")
			}
			return scanStateFormFieldMap, nil
		}
		if tool == "form_fill" && key == "records" {
			if _, ok := val.([]any); !ok {
				return shapeErr("an array of field-name maps, not an object or scalar")
			}
			return scanStateFormRecords, nil
		}
		if tool == "document_pipeline" && key == "params" {
			if _, ok := val.(map[string]any); ok {
				return scanStatePipelineParams, nil
			}
			return scanStateNormal, nil
		}
		if tool == "document_pipeline" && key == "overrides" {
			if _, ok := val.(map[string]any); ok {
				return scanStatePipelineOverrides, nil
			}
			return scanStateNormal, nil
		}
	case scanStatePipelineParams:
		// params.records is a field-name map array only for the
		// form_fill_batch recipe; for any other recipe it is an unknown
		// param and is scanned as ordinary args.
		if key == "records" && recipe == "form_fill_batch" {
			if _, ok := val.([]any); !ok {
				return shapeErr("an array of field-name maps, not an object or scalar")
			}
			return scanStateFormRecords, nil
		}
	case scanStatePipelineOverrides:
		if key == "field_overrides" {
			if _, ok := val.(map[string]any); !ok {
				return shapeErr("an object (field-name map), not an array or scalar")
			}
			return scanStateFieldOverridesMap, nil
		}
	}
	return scanStateNormal, nil
}

func looksLikeHostPath(s string) bool {
	if s == "" {
		return false
	}
	sl := strings.ToLower(s)
	if strings.ContainsRune(s, 0) || strings.HasPrefix(s, "/") || strings.HasPrefix(s, "~/") || strings.HasPrefix(s, `\`) || strings.HasPrefix(sl, "file://") || reWinDrivePrefix.MatchString(s) {
		return true
	}
	if strings.Contains(s, "/") || strings.Contains(s, `\`) {
		for _, seg := range strings.Split(strings.ReplaceAll(s, `\`, "/"), "/") {
			if seg == ".." {
				return true
			}
		}
	}
	return false
}

func isPathBearingKey(kl string) bool {
	kn := normalizeSecretKey(kl)
	switch kn {
	case "path", "filepath", "filename", "exportpath", "exportedpath", "dirpath", "directory":
		return true
	}
	return strings.HasSuffix(kl, "_path") || strings.HasSuffix(kl, "_dir") || strings.HasSuffix(kl, "_file") ||
		strings.HasSuffix(kn, "filepath") || strings.HasSuffix(kn, "filename") || strings.HasSuffix(kn, "exportpath")
}

func validateQuadOverridesMap(raw any) error {
	m, ok := raw.(map[string]any)
	if !ok || len(m) == 0 || len(m) > 200 {
		return fmt.Errorf("%w: quad_overrides must be non-empty object (1..200 entries)", ErrInvalidFrame)
	}
	for k, val := range m {
		if strings.ContainsAny(k, "\r\n") || !reQuadOverrideKey.MatchString(k) {
			return fmt.Errorf("%w: invalid quad_overrides key %q", ErrInvalidFrame, k)
		}
		if err := validateQuadAny(val); err != nil {
			return fmt.Errorf("%w: quad_overrides[%q]: %w", ErrInvalidCoordinates, k, err)
		}
	}
	return nil
}

func validateQuadAny(val any) error {
	ptsRaw, ok := val.([]any)
	if !ok || len(ptsRaw) != 4 {
		return fmt.Errorf("quad must have 4 [x,y] points")
	}
	var quad [4][2]float64
	for i, ptRaw := range ptsRaw {
		pt, ok := ptRaw.([]any)
		if !ok || len(pt) != 2 {
			return fmt.Errorf("quad[%d] must have 2 coordinates", i)
		}
		x, err := asFiniteFloat(pt[0])
		if err != nil {
			return fmt.Errorf("quad[%d][0]: %w", i, err)
		}
		y, err := asFiniteFloat(pt[1])
		if err != nil {
			return fmt.Errorf("quad[%d][1]: %w", i, err)
		}
		quad[i] = [2]float64{x, y}
	}
	return ValidateQuad(quad)
}

type workerArgsScanner struct {
	tool   string
	recipe string // document_pipeline recipe (exact string), for params.records gating
	refs   map[string]struct{}
}

func (sc *workerArgsScanner) scan(state formScanState, node any) error {
	switch v := node.(type) {
	case map[string]any:
		// Inside a whitelisted form/field-name map: keys are document field
		// names (not protocol secrets), values MUST be scalars
		// (string|number|bool|null), never nested objects smuggling secrets.
		if state == scanStateFormFieldMap || state == scanStateFieldOverridesMap {
			maxEntries := 500
			if state == scanStateFieldOverridesMap {
				maxEntries = 200
			}
			if len(v) == 0 || len(v) > maxEntries {
				return fmt.Errorf("%w: form field map must have 1..%d entries", ErrSafetyConditional, maxEntries)
			}
			for k, rawVal := range v {
				val, _, err := genericizeTypedJSONValue(rawVal)
				if err != nil {
					return err
				}
				switch tv := val.(type) {
				case nil, string, int, int64, bool:
				case float64:
					if math.IsNaN(tv) || math.IsInf(tv, 0) {
						return fmt.Errorf("%w: non-finite number in form field map key %q", ErrInvalidFrame, k)
					}
				case json.Number:
					if _, err := CanonicalJSON(tv); err != nil {
						return err
					}
				default:
					return fmt.Errorf("%w: non-scalar value in form field map key %q", ErrSecretViolation, k)
				}
			}
			return nil
		}
		for k, rawVal := range v {
			// Typed values are judged as their JSON encoding (R6):
			// sources []string is an artifact-id array, a typed string
			// source/password_ref/path is a string, quad_overrides as a
			// typed map is an object; none may bypass the checks below.
			val, _, err := genericizeTypedJSONValue(rawVal)
			if err != nil {
				return err
			}
			kl := strings.ToLower(k)
			// Exact legitimate ref keys (must be snake_case password_ref / owner_password_ref)
			if k == "password_ref" || k == "owner_password_ref" {
				s, ok := val.(string)
				if !ok || !rePasswordRef.MatchString(s) {
					return fmt.Errorf("%w: invalid %s value", ErrSecretViolation, k)
				}
				sc.refs[s] = struct{}{}
				continue
			}
			// Token/substring secret key check (catches apiKey, accessToken,
			// clientSecret, privateKey, userPassword, api-key, and the R5-4
			// bypasses aws_secret_access_key, pwd, bearer, session_cookie,
			// my_password_ref, PasswordRef) (B4d/R5-4).
			if isForbiddenSecretKey(k) {
				return fmt.Errorf("%w: inline secret key %q is forbidden in args", ErrSecretViolation, k)
			}
			// Path-bearing keys: reject non-string values AND host-path/slash strings (B4c).
			if isPathBearingKey(kl) {
				s, ok := val.(string)
				if !ok {
					return fmt.Errorf("%w: path-bearing key %q must not carry non-string value in worker args", ErrHostPathSmuggling, k)
				}
				if kl == "export_path" || looksLikeHostPath(s) || strings.ContainsAny(s, `/\`) {
					return fmt.Errorf("%w: key %q cannot carry host path in worker args", ErrHostPathSmuggling, k)
				}
			}
			// Exact artifact_id + source + *_artifact_id (B4a).
			if kl == "artifact_id" || kl == "source" || strings.HasSuffix(kl, "_artifact_id") {
				s, ok := val.(string)
				if !ok || !reArtifactID.MatchString(s) {
					return fmt.Errorf("%w: key %q must be normalized ArtifactID in worker args", ErrHostPathSmuggling, k)
				}
				continue
			}
			// Exact artifact_ids + sources + inputs + *_artifact_ids (B4a).
			if kl == "artifact_ids" || kl == "sources" || kl == "inputs" || strings.HasSuffix(kl, "_artifact_ids") {
				arr, ok := val.([]any)
				if !ok || len(arr) == 0 {
					return fmt.Errorf("%w: key %q must be non-empty array of ArtifactID", ErrHostPathSmuggling, k)
				}
				for i, elem := range arr {
					s, ok := elem.(string)
					if !ok || !reArtifactID.MatchString(s) {
						return fmt.Errorf("%w: %s[%d] must be normalized ArtifactID in worker args", ErrHostPathSmuggling, k, i)
					}
				}
				continue
			}
			// quad_overrides key + convex CW TL-start quad validation (B4e).
			if kl == "quad_overrides" {
				if err := validateQuadOverridesMap(val); err != nil {
					return err
				}
				continue
			}
			childState, err := formChildState(sc.tool, sc.recipe, state, k, val, true)
			if err != nil {
				return err
			}
			if err := sc.scan(childState, val); err != nil {
				return err
			}
		}
	case []any:
		if state == scanStateFormRecords {
			// Exactly one array level of field-name maps (R7): a nested
			// array element ([[{...}]]) or scalar element is a shape
			// violation, never a whitelisted map.
			if len(v) == 0 || len(v) > 500 {
				return fmt.Errorf("%w: records must be an array of 1..500 field-name maps", ErrSafetyConditional)
			}
			for i, rawElem := range v {
				elem, _, err := genericizeTypedJSONValue(rawElem)
				if err != nil {
					return err
				}
				if _, ok := elem.(map[string]any); !ok {
					return fmt.Errorf("%w: records[%d] must be an object (field-name map), not an array or scalar", ErrSafetyConditional, i)
				}
				if err := sc.scan(scanStateFormFieldMap, elem); err != nil {
					return err
				}
			}
			return nil
		}
		for _, elem := range v {
			if err := sc.scan(scanStateNormal, elem); err != nil {
				return err
			}
		}
	case string:
		// Bare host-path values anywhere outside whitelisted form field maps (B4b).
		if looksLikeHostPath(v) {
			return fmt.Errorf("%w: bare host path value %q forbidden in worker args", ErrHostPathSmuggling, v)
		}
	default:
		// Typed values (map[string]string, []string, []map[string]any,
		// structs, typed strings) must not bypass the secret/path scan:
		// convert to generic JSON form and rescan at the same state
		// (R5-4/R6). Exact generic scalars need no scan.
		generic, changed, err := genericizeTypedJSONValue(node)
		if err != nil {
			return err
		}
		if changed {
			return sc.scan(state, generic)
		}
	}
	return nil
}

// AcceptedFrame mirrors worker_frames.schema.json#/$defs/AcceptedFrame.
type AcceptedFrame struct {
	Proto     int    `json:"proto"`
	Type      string `json:"type"`
	RequestID string `json:"request_id"`
	Slot      string `json:"slot"`
	WorkerPID *int   `json:"worker_pid,omitempty"`
}

func (f AcceptedFrame) FrameType() string    { return f.Type }
func (f AcceptedFrame) ProtocolVersion() int { return f.Proto }
func (f AcceptedFrame) Validate() error {
	if f.Proto != ProtoVersion {
		return fmt.Errorf("%w: got %d", ErrInvalidProto, f.Proto)
	}
	if f.Type != "accepted" {
		return fmt.Errorf("%w: expected type accepted, got %q", ErrInvalidFrame, f.Type)
	}
	if !reRequestID.MatchString(f.RequestID) {
		return fmt.Errorf("%w: invalid request_id", ErrInvalidFrame)
	}
	if f.Slot != "light" && f.Slot != "heavy" {
		return fmt.Errorf("%w: invalid slot %q", ErrInvalidFrame, f.Slot)
	}
	if f.WorkerPID != nil && *f.WorkerPID < 1 {
		return fmt.Errorf("%w: worker_pid must be >= 1", ErrInvalidFrame)
	}
	return nil
}

// HeartbeatFrame mirrors worker_frames.schema.json#/$defs/HeartbeatFrame.
type HeartbeatFrame struct {
	Proto     int    `json:"proto"`
	Type      string `json:"type"`
	RequestID string `json:"request_id"`
	TsMs      *int64 `json:"ts_ms,omitempty"`
	RSSBytes  *int64 `json:"rss_bytes,omitempty"`
}

func (f HeartbeatFrame) FrameType() string    { return f.Type }
func (f HeartbeatFrame) ProtocolVersion() int { return f.Proto }
func (f HeartbeatFrame) Validate() error {
	if f.Proto != ProtoVersion {
		return fmt.Errorf("%w: got %d", ErrInvalidProto, f.Proto)
	}
	if f.Type != "heartbeat" {
		return fmt.Errorf("%w: expected type heartbeat, got %q", ErrInvalidFrame, f.Type)
	}
	if !reRequestID.MatchString(f.RequestID) {
		return fmt.Errorf("%w: invalid request_id", ErrInvalidFrame)
	}
	if f.TsMs != nil && *f.TsMs < 0 {
		return fmt.Errorf("%w: negative ts_ms", ErrInvalidFrame)
	}
	if f.RSSBytes != nil && *f.RSSBytes < 0 {
		return fmt.Errorf("%w: negative rss_bytes", ErrInvalidFrame)
	}
	return nil
}

// ProgressFrame mirrors worker_frames.schema.json#/$defs/ProgressFrame.
type ProgressFrame struct {
	Proto     int    `json:"proto"`
	Type      string `json:"type"`
	RequestID string `json:"request_id"`
	Done      int    `json:"done"`
	Total     int    `json:"total"`
	Stage     string `json:"stage"`
}

func (f ProgressFrame) FrameType() string    { return f.Type }
func (f ProgressFrame) ProtocolVersion() int { return f.Proto }
func (f ProgressFrame) Validate() error {
	if f.Proto != ProtoVersion {
		return fmt.Errorf("%w: got %d", ErrInvalidProto, f.Proto)
	}
	if f.Type != "progress" {
		return fmt.Errorf("%w: expected type progress, got %q", ErrInvalidFrame, f.Type)
	}
	if !reRequestID.MatchString(f.RequestID) {
		return fmt.Errorf("%w: invalid request_id", ErrInvalidFrame)
	}
	if f.Done < 0 || f.Total < 0 {
		return fmt.Errorf("%w: done/total must be >= 0", ErrInvalidFrame)
	}
	if f.Done > f.Total {
		return fmt.Errorf("%w: progress done (%d) must be <= total (%d)", ErrInvalidFrame, f.Done, f.Total)
	}
	if n := runeLen(f.Stage); n == 0 || n > 64 {
		return fmt.Errorf("%w: stage must be 1..64 codepoints", ErrInvalidFrame)
	}
	return nil
}

// ResponseFrame mirrors worker_frames.schema.json#/$defs/ResponseFrame (M2).
type ResponseFrame struct {
	Proto              int              `json:"proto"`
	Type               string           `json:"type"`
	RequestID          string           `json:"request_id"`
	OK                 bool             `json:"ok"`
	Data               json.RawMessage  `json:"data,omitempty"`
	Error              *StructuredError `json:"error,omitempty"`
	ErrorData          *ErrorData       `json:"error_data,omitempty"`
	ProducedFiles      []ProducedFile   `json:"produced_files,omitempty"`
	ProducedTotalBytes *int64           `json:"produced_total_bytes,omitempty"`
	Metrics            *ResponseMetrics `json:"metrics,omitempty"`
}

func (f ResponseFrame) FrameType() string    { return f.Type }
func (f ResponseFrame) ProtocolVersion() int { return f.Proto }
func (f ResponseFrame) Validate() error {
	if f.Proto != ProtoVersion {
		return fmt.Errorf("%w: got %d", ErrInvalidProto, f.Proto)
	}
	if f.Type != "response" {
		return fmt.Errorf("%w: expected type response, got %q", ErrInvalidFrame, f.Type)
	}
	if !reRequestID.MatchString(f.RequestID) {
		return fmt.Errorf("%w: invalid request_id", ErrInvalidFrame)
	}
	if f.OK {
		if f.Error != nil || f.ErrorData != nil {
			return fmt.Errorf("%w: response ok=true must not include error or error_data", ErrInvalidFrame)
		}
		if len(f.Data) == 0 {
			return fmt.Errorf("%w: response ok=true requires data", ErrInvalidFrame)
		}
	} else {
		if f.Error == nil {
			return fmt.Errorf("%w: response ok=false requires error", ErrInvalidFrame)
		}
		if len(f.Data) > 0 {
			return fmt.Errorf("%w: response ok=false must not include data", ErrInvalidFrame)
		}
	}
	if len(f.Data) > 0 {
		if !isJSONObject(f.Data) {
			return fmt.Errorf("%w: response data must be a JSON object", ErrInvalidFrame)
		}
		canonData, err := CanonicalJSONOfRaw(f.Data)
		if err != nil {
			return fmt.Errorf("%w: invalid response data JSON: %w", ErrInvalidFrame, err)
		}
		if len(canonData) > MaxResponseDataBytes {
			return fmt.Errorf("%w: %d > %d", ErrDataTooLarge, len(canonData), MaxResponseDataBytes)
		}
	}
	if f.ErrorData != nil {
		if err := f.ErrorData.Validate(); err != nil {
			return err
		}
		edCanon, err := CanonicalJSON(f.ErrorData)
		if err != nil {
			return fmt.Errorf("%w: canonical error_data: %w", ErrInvalidFrame, err)
		}
		if len(edCanon) > MaxErrorDataBytes {
			return fmt.Errorf("%w: %d > %d", ErrErrorDataTooLarge, len(edCanon), MaxErrorDataBytes)
		}
	}
	if f.ProducedFiles != nil && len(f.ProducedFiles) == 0 {
		return fmt.Errorf("%w: produced_files must be non-empty when present", ErrInvalidFrame)
	}
	if len(f.ProducedFiles) > 0 {
		if len(f.ProducedFiles) > MaxProducedFiles {
			return fmt.Errorf("%w: %d > %d", ErrTooManyFiles, len(f.ProducedFiles), MaxProducedFiles)
		}
		if f.ProducedTotalBytes == nil {
			return fmt.Errorf("%w: produced_files requires produced_total_bytes", ErrInvalidFrame)
		}
		seenPaths := make(map[string]struct{}, len(f.ProducedFiles))
		var total int64
		for i, pf := range f.ProducedFiles {
			if !reRelStagingPath.MatchString(pf.RelPath) || runeLen(pf.RelPath) > 512 {
				return fmt.Errorf("%w: produced_files[%d].rel_path invalid", ErrInvalidFrame, i)
			}
			if _, dup := seenPaths[pf.RelPath]; dup {
				return fmt.Errorf("%w: duplicate produced_files rel_path %q", ErrInvalidFrame, pf.RelPath)
			}
			seenPaths[pf.RelPath] = struct{}{}
			if !reSHA256Hex.MatchString(pf.SHA256) {
				return fmt.Errorf("%w: produced_files[%d].sha256 invalid", ErrInvalidFrame, i)
			}
			if pf.Bytes < 0 {
				return fmt.Errorf("%w: produced_files[%d].bytes negative", ErrInvalidFrame, i)
			}
			if pf.Bytes > MaxProducedTotalBytes-total {
				return fmt.Errorf("%w: produced_files total bytes overflow", ErrInvalidFrame)
			}
			total += pf.Bytes
			if n := runeLen(pf.MediaType); n < 3 || n > 128 {
				return fmt.Errorf("%w: produced_files[%d].media_type invalid", ErrInvalidFrame, i)
			}
			if pf.Role != "" {
				if _, ok := validProducedRoles[pf.Role]; !ok {
					return fmt.Errorf("%w: produced_files[%d].role invalid", ErrInvalidFrame, i)
				}
			}
			if pf.Retention != "" {
				if _, ok := validRetentions[pf.Retention]; !ok {
					return fmt.Errorf("%w: produced_files[%d].retention invalid", ErrInvalidFrame, i)
				}
			}
			if pf.Label != "" && !validateLabel(pf.Label) {
				return fmt.Errorf("%w: produced_files[%d].label invalid", ErrInvalidFrame, i)
			}
		}
		if *f.ProducedTotalBytes != total {
			return fmt.Errorf("%w: produced_total_bytes (%d) != sum(produced_files.bytes) (%d)", ErrInvalidFrame, *f.ProducedTotalBytes, total)
		}
		if total > MaxProducedTotalBytes {
			return fmt.Errorf("%w: produced_total_bytes exceeds cap", ErrInvalidFrame)
		}
	} else {
		if f.ProducedFiles != nil {
			return fmt.Errorf("%w: produced_files must be omitted when empty", ErrInvalidFrame)
		}
		if f.ProducedTotalBytes != nil {
			return fmt.Errorf("%w: produced_total_bytes forbidden when produced_files absent", ErrInvalidFrame)
		}
	}
	if f.Error != nil {
		if err := f.Error.Validate(); err != nil {
			return err
		}
	}
	if f.Metrics != nil {
		if f.Metrics.DurationMs != nil && *f.Metrics.DurationMs < 0 {
			return fmt.Errorf("%w: negative duration_ms", ErrInvalidFrame)
		}
		if f.Metrics.PeakRSSBytes != nil && *f.Metrics.PeakRSSBytes < 0 {
			return fmt.Errorf("%w: negative peak_rss_bytes", ErrInvalidFrame)
		}
	}
	return nil
}

// CancelFrame mirrors worker_frames.schema.json#/$defs/CancelFrame.
type CancelFrame struct {
	Proto     int    `json:"proto"`
	Type      string `json:"type"`
	RequestID string `json:"request_id"`
	Reason    string `json:"reason,omitempty"`
}

func (f CancelFrame) FrameType() string    { return f.Type }
func (f CancelFrame) ProtocolVersion() int { return f.Proto }
func (f CancelFrame) Validate() error {
	if f.Proto != ProtoVersion {
		return fmt.Errorf("%w: got %d", ErrInvalidProto, f.Proto)
	}
	if f.Type != "cancel" {
		return fmt.Errorf("%w: expected type cancel, got %q", ErrInvalidFrame, f.Type)
	}
	if !reRequestID.MatchString(f.RequestID) {
		return fmt.Errorf("%w: invalid request_id", ErrInvalidFrame)
	}
	if runeLen(f.Reason) > 256 {
		return fmt.Errorf("%w: reason exceeds 256 codepoints", ErrInvalidFrame)
	}
	return nil
}

func isJSONObject(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) < 2 || trimmed[0] != '{' || trimmed[len(trimmed)-1] != '}' {
		return false
	}
	return json.Valid(trimmed)
}

// checkNoLoneSurrogatesInJSON scans raw JSON bytes for \uD800..\uDFFF escape sequences
// and rejects unpaired (lone) UTF-16 surrogates identically to Python (M4).
func checkNoLoneSurrogatesInJSON(data []byte) error {
	inStr := false
	for i := 0; i < len(data); i++ {
		c := data[i]
		if !inStr {
			if c == '"' {
				inStr = true
			}
			continue
		}
		if c == '"' {
			inStr = false
			continue
		}
		if c != '\\' {
			continue
		}
		if i+1 >= len(data) {
			return fmt.Errorf("%w: truncated escape", ErrInvalidFrame)
		}
		if data[i+1] != 'u' {
			i++
			continue
		}
		if i+6 > len(data) {
			return fmt.Errorf("%w: truncated \\u escape", ErrInvalidFrame)
		}
		val, err := strconv.ParseUint(string(data[i+2:i+6]), 16, 16)
		if err != nil {
			return fmt.Errorf("%w: invalid \\u escape", ErrInvalidFrame)
		}
		if val >= 0xDC00 && val <= 0xDFFF {
			return fmt.Errorf("%w: unpaired low surrogate \\u%04x", ErrLoneSurrogate, val)
		}
		if val >= 0xD800 && val <= 0xDBFF {
			// Must be immediately followed by a valid low surrogate \uDC00..\uDFFF.
			if i+12 > len(data) || data[i+6] != '\\' || data[i+7] != 'u' {
				return fmt.Errorf("%w: unpaired high surrogate \\u%04x", ErrLoneSurrogate, val)
			}
			low, err := strconv.ParseUint(string(data[i+8:i+12]), 16, 16)
			if err != nil || low < 0xDC00 || low > 0xDFFF {
				return fmt.Errorf("%w: unpaired high surrogate \\u%04x", ErrLoneSurrogate, val)
			}
			i += 11
			continue
		}
		i += 5
	}
	return nil
}

// checkStrictJSONRaw verifies valid UTF-8, no lone UTF-16 surrogates, no duplicate
// keys at any depth, finite numbers / signed int64 bounds for integers, and no trailing tokens.
func checkStrictJSONRaw(data []byte) error {
	if !utf8.Valid(data) {
		return fmt.Errorf("%w: invalid UTF-8", ErrInvalidFrame)
	}
	if err := checkMaxJSONDepthRaw(data, MaxJSONDepth); err != nil {
		return err
	}
	if err := checkNoLoneSurrogatesInJSON(data); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := walkJSONValue(dec); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return fmt.Errorf("%w: trailing data after JSON value", ErrInvalidFrame)
	}
	return nil
}

func walkJSONValue(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidFrame, err)
	}
	switch tv := tok.(type) {
	case json.Number:
		raw := tv.String()
		if !strings.ContainsAny(raw, ".eE") {
			if _, err := strconv.ParseInt(raw, 10, 64); err != nil {
				return fmt.Errorf("%w: integer %s exceeds signed int64", ErrInvalidFrame, raw)
			}
		} else {
			f, err := strconv.ParseFloat(raw, 64)
			if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
				return fmt.Errorf("%w: float %s overflows or is non-finite", ErrInvalidFrame, raw)
			}
		}
		return nil
	case json.Delim:
		switch tv {
		case '{':
			seen := map[string]struct{}{}
			for dec.More() {
				keyTok, err := dec.Token()
				if err != nil {
					return fmt.Errorf("%w: %w", ErrInvalidFrame, err)
				}
				key, ok := keyTok.(string)
				if !ok {
					return fmt.Errorf("%w: expected string object key", ErrInvalidFrame)
				}
				if _, dup := seen[key]; dup {
					return fmt.Errorf("%w: %q", ErrDuplicateJSONKey, key)
				}
				seen[key] = struct{}{}
				if err := walkJSONValue(dec); err != nil {
					return err
				}
			}
			if _, err := dec.Token(); err != nil {
				return fmt.Errorf("%w: %w", ErrInvalidFrame, err)
			}
		case '[':
			for dec.More() {
				if err := walkJSONValue(dec); err != nil {
					return err
				}
			}
			if _, err := dec.Token(); err != nil {
				return fmt.Errorf("%w: %w", ErrInvalidFrame, err)
			}
		}
	}
	return nil
}

var jsonUnmarshalerType = reflect.TypeOf((*json.Unmarshaler)(nil)).Elem()

type exactStructField struct {
	typ      reflect.Type
	required bool
}

// collectExactStructFields returns the exact JSON field names encoding/json
// will populate for struct type t (json tag name, or Go field name when no
// tag name is given; anonymous struct fields flatten). A field is required
// when its tag carries no omitempty: every struct decoded through
// decodeStrictJSON mirrors a schema object whose non-omitempty fields are
// in the schema required set, and zero values mask missing required fields
// whose zero is itself valid (truncation.returned_size=0,
// engines[].available=false, produced_files[].bytes=0) (R6-B1).
func collectExactStructFields(t reflect.Type, out map[string]exactStructField) {
	for i := 0; i < t.NumField(); i++ {
		sf := t.Field(i)
		name, opts, _ := strings.Cut(sf.Tag.Get("json"), ",")
		if name == "-" {
			continue
		}
		if sf.Anonymous && name == "" {
			inner := sf.Type
			for inner.Kind() == reflect.Pointer {
				inner = inner.Elem()
			}
			if inner.Kind() == reflect.Struct && inner != reflect.TypeOf(time.Time{}) {
				collectExactStructFields(inner, out)
				continue
			}
		}
		if sf.PkgPath != "" {
			continue // unexported, not populated by encoding/json
		}
		if name == "" {
			name = sf.Name
		}
		required := !strings.Contains(","+opts+",", ",omitempty,")
		out[name] = exactStructField{typ: sf.Type, required: required}
	}
}

// checkExactStructKeys audits raw JSON against the destination type BEFORE
// struct decoding (R6-B1). encoding/json matches object keys to struct
// fields case-insensitively and with Unicode simple folding (STAGE, ſtage,
// and oK all populate stage/ok) even under DisallowUnknownFields, and when
// an exact key and a fold variant both appear the later one silently wins
// in either order. The schemas (additionalProperties:false, exact required
// names) and the Python validators accept only exact keys, so every struct
// decode path (frames and their nested engine/model/produced-file/error/
// error-data/metrics objects, cursor payload, truncation meta, structured
// error, stored preview binding) must reject non-exact keys, fold-duplicate
// keys, missing required fields, and explicit nulls in typed positions
// here, before the decoder can fold or zero-mask them. Free-form subtrees
// (any, map[string]any values, json.RawMessage args/data, secrets map
// values' keys) are not struct-shaped and are left to their own validators;
// shape mismatches (object where a slice belongs, etc.) are left for the
// decoder's type error.
func checkExactStructKeys(raw []byte, dst any) error {
	if dst == nil {
		return fmt.Errorf("%w: decode destination is nil", ErrInvalidFrame)
	}
	return auditExactKeys(json.RawMessage(raw), reflect.TypeOf(dst), "")
}

func auditExactKeys(raw json.RawMessage, t reflect.Type, path string) error {
	if t == nil {
		return nil
	}
	// Free-form / self-decoding destinations own their key semantics.
	if t == reflect.TypeOf(json.RawMessage{}) || t.Kind() == reflect.Interface {
		return nil
	}
	if reflect.PointerTo(t).Implements(jsonUnmarshalerType) {
		return nil
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil // decoder reports the syntax error
	}
	where := path
	if where == "" {
		where = "$"
	}
	if bytes.Equal(trimmed, []byte("null")) {
		return fmt.Errorf("%w: %s must not be null", ErrInvalidFrame, where)
	}
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
		if t == reflect.TypeOf(json.RawMessage{}) || t.Kind() == reflect.Interface {
			return nil
		}
		if reflect.PointerTo(t).Implements(jsonUnmarshalerType) {
			return nil
		}
	}
	switch t.Kind() {
	case reflect.Struct:
		if t == reflect.TypeOf(time.Time{}) {
			return nil
		}
		if trimmed[0] != '{' {
			return nil // decoder reports the type error
		}
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(trimmed, &obj); err != nil {
			return nil // decoder reports the syntax/type error
		}
		fields := map[string]exactStructField{}
		collectExactStructFields(t, fields)
		for k := range obj {
			if _, ok := fields[k]; !ok {
				return fmt.Errorf("%w: %s: unknown or non-exact field %q (struct keys must match json tags exactly; case/unicode-fold variants and fold-duplicates are forbidden)", ErrInvalidFrame, where, k)
			}
		}
		for name, f := range fields {
			rawVal, present := obj[name]
			if !present {
				if f.required {
					return fmt.Errorf("%w: %s: missing required field %q", ErrInvalidFrame, where, name)
				}
				continue
			}
			childPath := name
			if path != "" {
				childPath = path + "." + name
			}
			if err := auditExactKeys(rawVal, f.typ, childPath); err != nil {
				return err
			}
		}
		return nil
	case reflect.Slice, reflect.Array:
		if t.Elem().Kind() == reflect.Uint8 {
			return nil // []byte is a base64 string scalar in JSON
		}
		if trimmed[0] != '[' {
			return nil
		}
		var arr []json.RawMessage
		if err := json.Unmarshal(trimmed, &arr); err != nil {
			return nil
		}
		for i, elem := range arr {
			if err := auditExactKeys(elem, t.Elem(), fmt.Sprintf("%s[%d]", path, i)); err != nil {
				return err
			}
		}
		return nil
	case reflect.Map:
		if trimmed[0] != '{' {
			return nil
		}
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(trimmed, &obj); err != nil {
			return nil
		}
		for k, rawVal := range obj {
			childPath := k
			if path != "" {
				childPath = path + "." + k
			}
			if err := auditExactKeys(rawVal, t.Elem(), childPath); err != nil {
				return err
			}
		}
		return nil
	default:
		return nil
	}
}

func decodeStrictJSON(data []byte, dst any) error {
	if err := checkStrictJSONRaw(data); err != nil {
		return err
	}
	if err := checkExactStructKeys(data, dst); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidFrame, err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return fmt.Errorf("%w: trailing data after JSON value", ErrInvalidFrame)
	}
	return nil
}

// requireNestedObjectKeys raw-presence-checks required keys inside each
// object element of a nested array field (R5-1). Go struct zero values mask
// missing required nested fields whose zero value is itself valid
// (engines[].available=false, models[].verified=false,
// produced_files[].bytes=0), so presence must be checked on the raw JSON
// before struct decoding, mirroring the Python/schema required sets.
// Explicit false/0 values are present and accept. Shape mismatches
// (non-array field, non-object element) are left for decodeStrictJSON to
// reject with its type error.
func requireNestedObjectKeys(rawMap map[string]json.RawMessage, field string, keys ...string) error {
	raw, ok := rawMap[field]
	if !ok {
		return nil
	}
	var arr []map[string]json.RawMessage
	if err := json.Unmarshal(raw, &arr); err != nil {
		return nil
	}
	for i, item := range arr {
		for _, k := range keys {
			if _, present := item[k]; !present {
				return fmt.Errorf("%w: %s[%d] missing required field %q", ErrInvalidFrame, field, i, k)
			}
		}
	}
	return nil
}

func requireKeys(rawMap map[string]json.RawMessage, keys ...string) error {
	for _, k := range keys {
		if _, ok := rawMap[k]; !ok {
			return fmt.Errorf("%w: missing required field %q", ErrInvalidFrame, k)
		}
	}
	return nil
}

// rejectNullsRecursive rejects explicit JSON null anywhere in a frame structure
// EXCEPT inside whitelisted nullable data containers ("args", "data") where inner
// form values / metadata fields may legitimately be null (M4).
func rejectNullsRecursive(raw json.RawMessage, allowNullSubtree bool, path string) error {
	trimmed := bytes.TrimSpace(raw)
	if bytes.Equal(trimmed, []byte("null")) {
		if !allowNullSubtree {
			return fmt.Errorf("%w: field %q must not be null", ErrInvalidFrame, path)
		}
		return nil
	}
	if len(trimmed) == 0 {
		return nil
	}
	if trimmed[0] == '{' {
		var m map[string]json.RawMessage
		if err := json.Unmarshal(trimmed, &m); err != nil {
			return fmt.Errorf("%w: %w", ErrInvalidFrame, err)
		}
		for k, v := range m {
			childAllow := allowNullSubtree
			childPath := k
			if path != "" {
				childPath = path + "." + k
			}
			if path == "" && (k == "args" || k == "data") {
				// Top-level args/data themselves cannot be null, only nullable leaves inside them.
				if bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
					return fmt.Errorf("%w: field %q must not be null", ErrInvalidFrame, k)
				}
				childAllow = true
			}
			if err := rejectNullsRecursive(v, childAllow, childPath); err != nil {
				return err
			}
		}
	} else if trimmed[0] == '[' {
		var arr []json.RawMessage
		if err := json.Unmarshal(trimmed, &arr); err != nil {
			return fmt.Errorf("%w: %w", ErrInvalidFrame, err)
		}
		for i, v := range arr {
			if err := rejectNullsRecursive(v, allowNullSubtree, fmt.Sprintf("%s[%d]", path, i)); err != nil {
				return err
			}
		}
	}
	return nil
}

// rejectEmptyDisallowedOptionalsInFrame rejects explicitly present empty strings
// ("") or empty arrays ([]) on optional frame fields whose JSON Schema requires
// minLength >= 1 or minItems >= 1, closing Go omitempty zero-value blind spots (M1).
func rejectEmptyDisallowedOptionalsInFrame(frameType string, rawMap map[string]json.RawMessage) error {
	checkNonEmptyStr := func(m map[string]json.RawMessage, keys ...string) error {
		for _, k := range keys {
			v, ok := m[k]
			if !ok {
				continue
			}
			var s string
			if err := json.Unmarshal(v, &s); err == nil && s == "" {
				return fmt.Errorf("%w: optional field %q must not be empty string", ErrInvalidFrame, k)
			}
		}
		return nil
	}
	checkNonEmptyArr := func(m map[string]json.RawMessage, keys ...string) error {
		for _, k := range keys {
			v, ok := m[k]
			if !ok {
				continue
			}
			var arr []json.RawMessage
			if err := json.Unmarshal(v, &arr); err == nil && len(arr) == 0 {
				return fmt.Errorf("%w: optional field %q must not be empty array", ErrInvalidFrame, k)
			}
		}
		return nil
	}
	switch frameType {
	case "hello":
		return checkNonEmptyStr(rawMap, "client_version")
	case "hello_ack":
		if err := checkNonEmptyStr(rawMap, "image_digest"); err != nil {
			return err
		}
		if rawEngs, ok := rawMap["engines"]; ok {
			var arr []map[string]json.RawMessage
			if err := json.Unmarshal(rawEngs, &arr); err == nil {
				for _, item := range arr {
					if err := checkNonEmptyStr(item, "version", "license"); err != nil {
						return err
					}
				}
			}
		}
		if rawMods, ok := rawMap["models"]; ok {
			var arr []map[string]json.RawMessage
			if err := json.Unmarshal(rawMods, &arr); err == nil {
				for _, item := range arr {
					if err := checkNonEmptyStr(item, "license"); err != nil {
						return err
					}
				}
			}
		}
	case "request":
		if err := checkNonEmptyStr(rawMap, "job_id", "principal_hash"); err != nil {
			return err
		}
	case "cancel":
		return checkNonEmptyStr(rawMap, "reason")
	case "response":
		if err := checkNonEmptyArr(rawMap, "produced_files"); err != nil {
			return err
		}
		if rawErr, ok := rawMap["error"]; ok {
			var em map[string]json.RawMessage
			if err := json.Unmarshal(rawErr, &em); err == nil {
				if err := checkNonEmptyStr(em, "hint", "next_action"); err != nil {
					return err
				}
				if err := checkNonEmptyArr(em, "needs_input"); err != nil {
					return err
				}
			}
		}
		if rawED, ok := rawMap["error_data"]; ok {
			var edm map[string]json.RawMessage
			if err := json.Unmarshal(rawED, &edm); err == nil {
				if err := checkNonEmptyStr(edm, "failed_op"); err != nil {
					return err
				}
			}
		}
		if rawPFs, ok := rawMap["produced_files"]; ok {
			var arr []map[string]json.RawMessage
			if err := json.Unmarshal(rawPFs, &arr); err == nil {
				for _, item := range arr {
					if err := checkNonEmptyStr(item, "role", "retention", "label"); err != nil {
						return err
					}
				}
			}
		}
	}
	return nil
}

// EncodeFrame validates and encodes a Frame to CanonicalJSON UTF-8 bytes (byte-identical
// to Python encode_frame), enforcing MaxWorkerArgsBytes, MaxResponseDataBytes,
// MaxErrorDataBytes, and MaxFrameBytes (B1).
func EncodeFrame(f Frame) ([]byte, error) {
	if f == nil {
		return nil, fmt.Errorf("%w: nil frame", ErrInvalidFrame)
	}
	if err := f.Validate(); err != nil {
		return nil, wrapFrameDepthError(err)
	}
	payload, err := CanonicalJSON(f)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidFrame, err)
	}
	if len(payload) == 0 {
		return nil, ErrFrameEmpty
	}
	if len(payload) > MaxFrameBytes {
		return nil, fmt.Errorf("%w: %d > %d", ErrFrameTooLarge, len(payload), MaxFrameBytes)
	}
	// Encode/decode symmetry (R5-c): never emit bytes DecodeFrame would
	// reject. Present-but-empty optional fields that decode rejects
	// (rejectEmptyDisallowedOptionalsInFrame: empty optional strings,
	// produced_files=[], error.needs_input=[]) cannot be represented
	// distinctly from absent in Go structs (omitempty omits empty strings;
	// empty produced_files/needs_input are rejected by Validate), and
	// warnings=[] is schema-valid (WarningsList has no minItems; see the
	// hello_ack_empty_allowed_collections_valid vector) — so the round-trip
	// check is the generic guarantee that encode output is always a
	// decode-valid, schema-valid frame, including future frame fields.
	if _, err := DecodeFrame(payload); err != nil {
		return nil, fmt.Errorf("%w: encode produced decode-invalid frame: %w", ErrInvalidFrame, err)
	}
	return payload, nil
}

// DecodeFrame strictly parses and validates a single UTF-8 JSON frame payload.
// A blank payload (empty or RFC 8259 whitespace only) is ErrFrameEmpty,
// matching Python decode_frame's FrameEmptyError (R6); clean EOF at a
// ReadFrame header boundary remains io.EOF.
func DecodeFrame(payload []byte) (Frame, error) {
	if len(bytes.Trim(payload, " \t\r\n")) == 0 {
		return nil, ErrFrameEmpty
	}
	if len(payload) > MaxFrameBytes {
		return nil, fmt.Errorf("%w: %d > %d", ErrFrameTooLarge, len(payload), MaxFrameBytes)
	}
	if err := checkStrictJSONRaw(payload); err != nil {
		return nil, wrapFrameDepthError(err)
	}
	if err := rejectNullsRecursive(payload, false, ""); err != nil {
		return nil, err
	}

	var rawMap map[string]json.RawMessage
	if err := decodeStrictJSON(payload, &rawMap); err != nil {
		return nil, err
	}
	if rawMap == nil {
		return nil, fmt.Errorf("%w: expected JSON object", ErrInvalidFrame)
	}
	if err := requireKeys(rawMap, "proto", "type"); err != nil {
		return nil, err
	}
	var protoVer int
	if err := json.Unmarshal(rawMap["proto"], &protoVer); err != nil {
		return nil, fmt.Errorf("%w: invalid proto field", ErrInvalidFrame)
	}
	if protoVer != ProtoVersion {
		return nil, fmt.Errorf("%w: got %d", ErrInvalidProto, protoVer)
	}
	var frameType string
	if err := json.Unmarshal(rawMap["type"], &frameType); err != nil {
		return nil, fmt.Errorf("%w: invalid type field", ErrInvalidFrame)
	}
	if err := rejectEmptyDisallowedOptionalsInFrame(frameType, rawMap); err != nil {
		return nil, err
	}

	switch frameType {
	case "hello":
		var f HelloFrame
		if err := decodeStrictJSON(payload, &f); err != nil {
			return nil, err
		}
		if err := f.Validate(); err != nil {
			return nil, err
		}
		return f, nil
	case "hello_ack":
		if err := requireKeys(rawMap, "worker_version", "deployment_profile", "arch", "heavy_slots", "light_slots", "engines", "models"); err != nil {
			return nil, err
		}
		// Nested required presence (R5-1): EngineCapability{name,available},
		// ModelCapability{name,sha256,verified} — audit of all nested
		// required fields; name/sha256 also fail Validate when missing,
		// available/verified are zero-value-masked without this check.
		if err := requireNestedObjectKeys(rawMap, "engines", "name", "available"); err != nil {
			return nil, err
		}
		if err := requireNestedObjectKeys(rawMap, "models", "name", "sha256", "verified"); err != nil {
			return nil, err
		}
		var f HelloAckFrame
		if err := decodeStrictJSON(payload, &f); err != nil {
			return nil, err
		}
		if err := f.Validate(); err != nil {
			return nil, err
		}
		return f, nil
	case "health":
		var f HealthFrame
		if err := decodeStrictJSON(payload, &f); err != nil {
			return nil, err
		}
		if err := f.Validate(); err != nil {
			return nil, err
		}
		return f, nil
	case "health_ack":
		if err := requireKeys(rawMap, "ok", "heavy_busy", "heavy_slots", "light_busy", "light_slots"); err != nil {
			return nil, err
		}
		var f HealthAckFrame
		if err := decodeStrictJSON(payload, &f); err != nil {
			return nil, err
		}
		if err := f.Validate(); err != nil {
			return nil, err
		}
		return f, nil
	case "request":
		if err := requireKeys(rawMap, "request_id", "tool", "slot", "args", "deadline_ms"); err != nil {
			return nil, err
		}
		var f RequestFrame
		if err := decodeStrictJSON(payload, &f); err != nil {
			return nil, err
		}
		if err := f.Validate(); err != nil {
			return nil, err
		}
		return f, nil
	case "accepted":
		if err := requireKeys(rawMap, "request_id", "slot"); err != nil {
			return nil, err
		}
		var f AcceptedFrame
		if err := decodeStrictJSON(payload, &f); err != nil {
			return nil, err
		}
		if err := f.Validate(); err != nil {
			return nil, err
		}
		return f, nil
	case "heartbeat":
		if err := requireKeys(rawMap, "request_id"); err != nil {
			return nil, err
		}
		var f HeartbeatFrame
		if err := decodeStrictJSON(payload, &f); err != nil {
			return nil, err
		}
		if err := f.Validate(); err != nil {
			return nil, err
		}
		return f, nil
	case "progress":
		if err := requireKeys(rawMap, "request_id", "done", "total", "stage"); err != nil {
			return nil, err
		}
		var f ProgressFrame
		if err := decodeStrictJSON(payload, &f); err != nil {
			return nil, err
		}
		if err := f.Validate(); err != nil {
			return nil, err
		}
		return f, nil
	case "response":
		if err := requireKeys(rawMap, "request_id", "ok"); err != nil {
			return nil, err
		}
		// Nested required presence (R5-1): ProducedFile{rel_path,sha256,
		// bytes,media_type} — bytes=0 is zero-value-masked without this
		// check (missing bytes with produced_total_bytes=0 was coherent).
		// ErrorData/ResponseMetrics have no required fields; StructuredError
		// {error_code,error} missing fields already fail Validate.
		if err := requireNestedObjectKeys(rawMap, "produced_files", "rel_path", "sha256", "bytes", "media_type"); err != nil {
			return nil, err
		}
		var f ResponseFrame
		if err := decodeStrictJSON(payload, &f); err != nil {
			return nil, err
		}
		if err := f.Validate(); err != nil {
			return nil, err
		}
		return f, nil
	case "cancel":
		if err := requireKeys(rawMap, "request_id"); err != nil {
			return nil, err
		}
		var f CancelFrame
		if err := decodeStrictJSON(payload, &f); err != nil {
			return nil, err
		}
		if err := f.Validate(); err != nil {
			return nil, err
		}
		return f, nil
	default:
		return nil, fmt.Errorf("%w: unknown frame type %q", ErrInvalidFrame, frameType)
	}
}

// WriteFrame writes a 4-byte big-endian length-prefixed frame to w.
func WriteFrame(w io.Writer, f Frame) error {
	payload, err := EncodeFrame(f)
	if err != nil {
		return err
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(payload)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err = w.Write(payload)
	return err
}

// ReadFrame reads a 4-byte big-endian length-prefixed frame from r.
// Rejects length == 0 and length > MaxFrameBytes BEFORE allocating or reading the body.
func ReadFrame(r io.Reader) (Frame, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 {
		return nil, ErrFrameEmpty
	}
	if n > MaxFrameBytes {
		return nil, fmt.Errorf("%w: header declares %d bytes", ErrFrameTooLarge, n)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return DecodeFrame(buf)
}

// CursorPayload mirrors schemas/v1/cursor_ref.schema.json#/$defs/CursorPayload (M11).
type CursorPayload struct {
	V          int         `json:"v"`
	Kind       string      `json:"kind"`
	ArtifactID string      `json:"artifact_id,omitempty"`
	SnapshotID string      `json:"snapshot_id,omitempty"`
	ParamsHash string      `json:"params_hash,omitempty"`
	Page       *int        `json:"page,omitempty"`
	BBox       *[4]float64 `json:"bbox,omitempty"`
	Offset     *int64      `json:"offset,omitempty"`
	Exp        int64       `json:"exp"`
}

// Validate checks structural and per-kind requirements of CursorPayload (excluding expiry).
func (c CursorPayload) Validate() error {
	if c.V != 1 {
		return fmt.Errorf("%w: unsupported cursor version %d", ErrInvalidCursor, c.V)
	}
	if c.Exp < 1 {
		return fmt.Errorf("%w: exp must be >= 1", ErrInvalidCursor)
	}
	if c.ArtifactID != "" && !reArtifactID.MatchString(c.ArtifactID) {
		return fmt.Errorf("%w: invalid artifact_id", ErrInvalidCursor)
	}
	if c.SnapshotID != "" && !reSnapshotID.MatchString(c.SnapshotID) {
		return fmt.Errorf("%w: invalid snapshot_id", ErrInvalidCursor)
	}
	if c.ParamsHash != "" && !reSHA256Hex.MatchString(c.ParamsHash) {
		return fmt.Errorf("%w: invalid params_hash", ErrInvalidCursor)
	}
	if c.Page != nil && (*c.Page < 1 || *c.Page > 1000000) {
		return fmt.Errorf("%w: page must be 1..1000000", ErrInvalidCursor)
	}
	if c.BBox != nil {
		if err := ValidateRect(*c.BBox); err != nil {
			return fmt.Errorf("%w: %w", ErrInvalidCursor, err)
		}
	}
	if c.Offset != nil && *c.Offset < 0 {
		return fmt.Errorf("%w: offset must be >= 0", ErrInvalidCursor)
	}
	switch c.Kind {
	case "extract":
		if c.ArtifactID == "" || c.Offset == nil || c.ParamsHash == "" {
			return fmt.Errorf("%w: extract cursor requires artifact_id, offset, and params_hash", ErrInvalidCursor)
		}
	case "search":
		if c.Offset == nil || c.ParamsHash == "" || (c.ArtifactID == "" && c.SnapshotID == "") {
			return fmt.Errorf("%w: search cursor requires offset, params_hash, and artifact_id or snapshot_id", ErrInvalidCursor)
		}
	case "corpus":
		if c.SnapshotID == "" || c.Offset == nil || c.ParamsHash == "" {
			return fmt.Errorf("%w: corpus cursor requires snapshot_id, offset, and params_hash", ErrInvalidCursor)
		}
	case "artifact_list", "job_list":
		if c.Offset == nil || c.ParamsHash == "" {
			return fmt.Errorf("%w: %s cursor requires offset and params_hash", ErrInvalidCursor, c.Kind)
		}
		if c.Page != nil || c.BBox != nil {
			return fmt.Errorf("%w: %s cursor forbids page and bbox", ErrInvalidCursor, c.Kind)
		}
	case "hit_ref":
		if c.ArtifactID == "" || c.Page == nil {
			return fmt.Errorf("%w: hit_ref requires artifact_id and page", ErrInvalidCursor)
		}
		if c.Offset != nil {
			return fmt.Errorf("%w: hit_ref forbids offset", ErrInvalidCursor)
		}
	default:
		return fmt.Errorf("%w: unknown cursor kind %q", ErrInvalidCursor, c.Kind)
	}
	return nil
}

// EncodeCursor validates and encodes a CursorPayload into "v1:<unpadded base64url(JSON)>".
func EncodeCursor(c CursorPayload) (string, error) {
	if err := c.Validate(); err != nil {
		return "", err
	}
	raw, err := CanonicalJSON(c)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrInvalidCursor, err)
	}
	tok := "v1:" + base64.RawURLEncoding.EncodeToString(raw)
	if len(tok) > 4096 {
		return "", fmt.Errorf("%w: token exceeds 4096 bytes", ErrInvalidCursor)
	}
	return tok, nil
}

// DecodeCursor validates, decodes, and checks expiry of an opaque v1 cursor/ref token.
func DecodeCursor(token string, now time.Time) (CursorPayload, error) {
	return DecodeCursorStrict(token, "", now, "")
}

// DecodeCursorWithParams verifies expiry and optional params_hash binding.
func DecodeCursorWithParams(token string, now time.Time, expectedParamsHash string) (CursorPayload, error) {
	return DecodeCursorStrict(token, "", now, expectedParamsHash)
}

// DecodeCursorStrict verifies token format, exact bbox length 4, kind discrimination
// (when expectedKind != ""), expiry, and optional params_hash binding.
func DecodeCursorStrict(token string, expectedKind string, now time.Time, expectedParamsHash string) (CursorPayload, error) {
	var zero CursorPayload
	if len(token) < 5 || len(token) > 4096 || strings.ContainsAny(token, "\r\n") || !reCursorToken.MatchString(token) {
		return zero, fmt.Errorf("%w: malformed token format", ErrInvalidCursor)
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(token, "v1:"))
	if err != nil {
		return zero, fmt.Errorf("%w: invalid base64url: %w", ErrInvalidCursor, err)
	}
	if err := checkStrictJSONRaw(raw); err != nil {
		return zero, fmt.Errorf("%w: %w", ErrInvalidCursor, err)
	}
	if err := rejectNullsRecursive(raw, false, ""); err != nil {
		return zero, fmt.Errorf("%w: %w", ErrInvalidCursor, err)
	}
	// Check exact bbox length == 4 (Go's json.Unmarshal into [4]float64 silently pads/truncates!).
	var rawMap map[string]json.RawMessage
	if err := decodeStrictJSON(raw, &rawMap); err != nil {
		return zero, fmt.Errorf("%w: %w", ErrInvalidCursor, err)
	}
	// Reject explicitly empty optional string fields ("" vs absent parity) (M1).
	for _, optKey := range []string{"artifact_id", "snapshot_id", "params_hash"} {
		if rawVal, has := rawMap[optKey]; has {
			var s string
			if err := json.Unmarshal(rawVal, &s); err == nil && s == "" {
				return zero, fmt.Errorf("%w: field %q must not be empty string", ErrInvalidCursor, optKey)
			}
		}
	}
	if rawBBox, hasBBox := rawMap["bbox"]; hasBBox {
		var slice []json.RawMessage
		if err := json.Unmarshal(rawBBox, &slice); err != nil || len(slice) != 4 {
			return zero, fmt.Errorf("%w: bbox must be array of exact length 4", ErrInvalidCursor)
		}
	}
	var payload CursorPayload
	if err := decodeStrictJSON(raw, &payload); err != nil {
		return zero, fmt.Errorf("%w: %w", ErrInvalidCursor, err)
	}
	if err := payload.Validate(); err != nil {
		return zero, err
	}
	if expectedKind != "" && payload.Kind != expectedKind {
		return zero, fmt.Errorf("%w: expected kind %q, got %q", ErrInvalidCursor, expectedKind, payload.Kind)
	}
	if payload.Exp <= now.Unix() {
		return zero, fmt.Errorf("%w: expired at %d (now %d)", ErrCursorStale, payload.Exp, now.Unix())
	}
	if expectedParamsHash != "" {
		if subtle.ConstantTimeCompare([]byte(payload.ParamsHash), []byte(expectedParamsHash)) != 1 {
			return zero, fmt.Errorf("%w: params_hash mismatch", ErrCursorStale)
		}
	}
	return payload, nil
}

// DecodeHitRef decodes a cursor token and verifies kind == "hit_ref".
func DecodeHitRef(token string, now time.Time) (CursorPayload, error) {
	return DecodeCursorStrict(token, "hit_ref", now, "")
}

// ValidatePageRange checks 1-indexed page-range syntax and semantic ordering (start <= end).
func ValidatePageRange(s string) error {
	return ValidatePageRangeInDoc(s, 0)
}

// ValidatePageRangeInDoc checks 1-indexed page-range syntax, start <= end, and optional pageCount bound (M5).
func ValidatePageRangeInDoc(s string, pageCount int) error {
	if len(s) == 0 || len(s) > 256 || strings.ContainsAny(s, "\r\n") || !rePageRangeGrammar.MatchString(s) {
		return fmt.Errorf("%w: %q", ErrInvalidPageRange, s)
	}
	for _, seg := range strings.Split(s, ",") {
		parts := strings.Split(seg, "-")
		start, err := strconv.Atoi(parts[0])
		if err != nil || start < 1 || start > 1000000 {
			return fmt.Errorf("%w: invalid start page in %q", ErrInvalidPageRange, seg)
		}
		if pageCount > 0 && start > pageCount {
			return fmt.Errorf("%w: start page %d exceeds page_count %d", ErrInvalidPageRange, start, pageCount)
		}
		if len(parts) == 2 && parts[1] != "" {
			end, err := strconv.Atoi(parts[1])
			if err != nil || end < start || end > 1000000 {
				return fmt.Errorf("%w: invalid end page in %q", ErrInvalidPageRange, seg)
			}
			if pageCount > 0 && end > pageCount {
				return fmt.Errorf("%w: end page %d exceeds page_count %d", ErrInvalidPageRange, end, pageCount)
			}
		}
	}
	return nil
}

// ValidateRect checks canonical [x0, y0, x1, y1]: finite, non-negative, x0 < x1, y0 < y1.
func ValidateRect(r [4]float64) error {
	for _, v := range r {
		if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
			return fmt.Errorf("%w: rect values must be finite and >= 0", ErrInvalidCoordinates)
		}
	}
	if r[0] >= r[2] || r[1] >= r[3] {
		return fmt.Errorf("%w: rect requires x0 < x1 and y0 < y1", ErrInvalidCoordinates)
	}
	return nil
}

// ValidateRectSlice validates a dynamic []any rect ensuring exact length 4, numeric (non-bool), finite >= 0, x0 < x1, y0 < y1 (B5).
func ValidateRectSlice(raw []any, bounds ...float64) error {
	if len(raw) != 4 {
		return fmt.Errorf("%w: rect must have exact length 4", ErrInvalidCoordinates)
	}
	var r [4]float64
	for i, elem := range raw {
		switch tv := elem.(type) {
		case float64:
			r[i] = tv
		case int:
			r[i] = float64(tv)
		case int64:
			r[i] = float64(tv)
		case json.Number:
			f, err := tv.Float64()
			if err != nil {
				return fmt.Errorf("%w: rect[%d] invalid number", ErrInvalidCoordinates, i)
			}
			r[i] = f
		default:
			return fmt.Errorf("%w: rect[%d] must be a number (not bool/string/null)", ErrInvalidCoordinates, i)
		}
	}
	if len(bounds) == 2 {
		return ValidateRectInBounds(r, bounds[0], bounds[1])
	}
	return ValidateRect(r)
}

// ValidateRectInBounds additionally checks r fits inside [0..width, 0..height] (M5).
func ValidateRectInBounds(r [4]float64, width, height float64) error {
	if err := ValidateRect(r); err != nil {
		return err
	}
	if math.IsNaN(width) || math.IsInf(width, 0) || width <= 0 || math.IsNaN(height) || math.IsInf(height, 0) || height <= 0 {
		return fmt.Errorf("%w: bounds must be finite and > 0", ErrInvalidCoordinates)
	}
	if r[2] > width || r[3] > height {
		return fmt.Errorf("%w: rect exceeds page/image bounds (%v x %v)", ErrInvalidCoordinates, width, height)
	}
	return nil
}

// ValidateQuad checks canonical strictly convex clockwise TL-start [[x,y]x4] in top-left origin coordinates (M5).
func ValidateQuad(q [4][2]float64) error {
	for _, pt := range q {
		for _, v := range pt {
			if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
				return fmt.Errorf("%w: quad coordinates must be finite and >= 0", ErrInvalidCoordinates)
			}
		}
	}
	for i := 0; i < 4; i++ {
		for j := i + 1; j < 4; j++ {
			if q[i][0] == q[j][0] && q[i][1] == q[j][1] {
				return fmt.Errorf("%w: quad contains duplicate point", ErrInvalidCoordinates)
			}
		}
	}
	for i := 0; i < 4; i++ {
		p0 := q[i]
		p1 := q[(i+1)%4]
		p2 := q[(i+2)%4]
		cross := (p1[0]-p0[0])*(p2[1]-p1[1]) - (p1[1]-p0[1])*(p2[0]-p1[0])
		if !(cross > 0) {
			return fmt.Errorf("%w: quad must be strictly convex and clockwise in top-left coordinates", ErrInvalidCoordinates)
		}
	}
	s0 := q[0][0] + q[0][1]
	for i := 1; i < 4; i++ {
		if s0 > q[i][0]+q[i][1] {
			return fmt.Errorf("%w: quad must start at top-left corner (TL, TR, BR, BL)", ErrInvalidCoordinates)
		}
	}
	if !(q[0][0] < q[1][0] && q[0][1] < q[3][1]) {
		return fmt.Errorf("%w: quad start point fails TL ordering (requires x0 < x1 and y0 < y3)", ErrInvalidCoordinates)
	}
	return nil
}

// ValidateQuadInBounds additionally checks every quad vertex lies within [0..width, 0..height] (M5).
func ValidateQuadInBounds(q [4][2]float64, width, height float64) error {
	if err := ValidateQuad(q); err != nil {
		return err
	}
	if math.IsNaN(width) || math.IsInf(width, 0) || width <= 0 || math.IsNaN(height) || math.IsInf(height, 0) || height <= 0 {
		return fmt.Errorf("%w: bounds must be finite and > 0", ErrInvalidCoordinates)
	}
	for _, pt := range q {
		if pt[0] > width || pt[1] > height {
			return fmt.Errorf("%w: quad vertex exceeds image bounds (%v x %v)", ErrInvalidCoordinates, width, height)
		}
	}
	return nil
}

// ValidateExportedRelPath checks normalized relative export paths (M6).
func ValidateExportedRelPath(p string) error {
	n := runeLen(p)
	if n == 0 || n > 512 || strings.ContainsAny(p, "\r\n") {
		return fmt.Errorf("%w: length must be 1..512 codepoints without newlines", ErrInvalidRelPath)
	}
	if strings.ContainsRune(p, 0) || strings.Contains(p, `\`) || strings.Contains(p, ":") {
		return fmt.Errorf("%w: forbidden character in %q", ErrInvalidRelPath, p)
	}
	if strings.HasPrefix(p, "/") || strings.HasSuffix(p, "/") || strings.Contains(p, "//") {
		return fmt.Errorf("%w: must be normalized relative path without leading/trailing/empty slashes", ErrInvalidRelPath)
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("%w: forbidden segment %q", ErrInvalidRelPath, seg)
		}
		if strings.HasSuffix(seg, ".") || strings.HasSuffix(seg, " ") {
			return fmt.Errorf("%w: trailing dot/space forbidden in segment %q", ErrInvalidRelPath, seg)
		}
	}
	if !reExportedRelPath.MatchString(p) {
		return fmt.Errorf("%w: invalid characters in %q", ErrInvalidRelPath, p)
	}
	return nil
}

func extractStrictPageInt(v any) (int, error) {
	switch tv := v.(type) {
	case int:
		if tv < 1 || tv > 1000000 {
			return 0, fmt.Errorf("page out of range")
		}
		return tv, nil
	case int64:
		if tv < 1 || tv > 1000000 {
			return 0, fmt.Errorf("page out of range")
		}
		return int(tv), nil
	case json.Number:
		raw := tv.String()
		if strings.ContainsAny(raw, ".eE") {
			return 0, fmt.Errorf("page must be exact integer, not float %q", raw)
		}
		i, err := strconv.Atoi(raw)
		if err != nil || i < 1 || i > 1000000 {
			return 0, fmt.Errorf("page out of range")
		}
		return i, nil
	case float64:
		if math.IsNaN(tv) || math.IsInf(tv, 0) || math.Trunc(tv) != tv || tv < 1 || tv > 1000000 {
			return 0, fmt.Errorf("page must be integer 1..1000000")
		}
		return int(tv), nil
	default:
		return 0, fmt.Errorf("page must be integer (not bool/string/null)")
	}
}

// ValidatePublishCleanPreviewGate semantically enforces the B4/B5 ALL-bbox preview gate
// with strict bool type checking (rejecting non-bools like 1, "true", [], nil).
func ValidatePublishCleanPreviewGate(params map[string]any) error {
	if params == nil {
		return nil
	}
	explicitOnly := false
	if rawExp, present := params["explicit_bboxes_only"]; present {
		b, ok := rawExp.(bool)
		if !ok {
			return fmt.Errorf("%w: explicit_bboxes_only must be boolean", ErrPreviewGateFailed)
		}
		explicitOnly = b
	}
	var previewID string
	if rawPrev, present := params["preview_artifact_id"]; present {
		s, ok := rawPrev.(string)
		if !ok {
			return fmt.Errorf("%w: preview_artifact_id must be string", ErrPreviewGateFailed)
		}
		previewID = s
	}
	rawTargets, hasTargets := params["redact_targets"]
	if !hasTargets {
		if explicitOnly {
			return fmt.Errorf("%w: explicit_bboxes_only=true requires non-empty redact_targets", ErrPreviewGateFailed)
		}
		return nil
	}
	targets, ok := rawTargets.([]any)
	if !ok || len(targets) == 0 {
		return fmt.Errorf("%w: redact_targets must be a non-empty array", ErrPreviewGateFailed)
	}
	allBbox := true
	for i, item := range targets {
		m, ok := item.(map[string]any)
		if !ok {
			return fmt.Errorf("%w: redact_targets[%d] must be an object", ErrPreviewGateFailed, i)
		}
		kind, ok := m["kind"].(string)
		if !ok {
			return fmt.Errorf("%w: redact_targets[%d].kind must be string", ErrPreviewGateFailed, i)
		}
		if kind != "bbox" {
			allBbox = false
			continue
		}
		if _, err := extractStrictPageInt(m["page"]); err != nil {
			return fmt.Errorf("%w: redact_targets[%d].page: %w", ErrPreviewGateFailed, i, err)
		}
		rawRect, ok := m["rect"].([]any)
		if !ok {
			return fmt.Errorf("%w: redact_targets[%d].rect must be array", ErrPreviewGateFailed, i)
		}
		if err := ValidateRectSlice(rawRect); err != nil {
			return fmt.Errorf("%w: redact_targets[%d]: %w", ErrPreviewGateFailed, i, err)
		}
	}
	if explicitOnly {
		if !allBbox {
			return fmt.Errorf("%w: explicit_bboxes_only=true requires ALL redact_targets to have kind='bbox'", ErrPreviewGateFailed)
		}
		return nil
	}
	if !reArtifactID.MatchString(previewID) {
		return fmt.Errorf("%w: publish_clean redaction requires preview_artifact_id unless explicit_bboxes_only=true with all bbox targets", ErrPreviewGateFailed)
	}
	rawHash, hasHash := params["preview_binding_hash"]
	hashStr, okH := rawHash.(string)
	if !hasHash || !okH || !reSHA256Hex.MatchString(hashStr) {
		return fmt.Errorf("%w: publish_clean redaction requires preview_binding_hash unless explicit_bboxes_only=true with all bbox targets", ErrPreviewGateFailed)
	}
	return nil
}

// validateFieldValueMapShape enforces the FieldValueMap schema shape
// (1..maxEntries entries, field names 1..256 codepoints, scalar values with
// strings <= 4096 codepoints) on a genericized value (R7). Typed containers
// are judged as their JSON form, so map[string]string values and
// []map[string]any records validate like their generic equivalents, while
// array-wrapped maps and map-for-array substitutions reject.
func validateFieldValueMapShape(raw any, ctx string, maxEntries int) error {
	generic, _, err := genericizeTypedJSONValue(raw)
	if err != nil {
		return fmt.Errorf("%w: %s: %w", ErrSafetyConditional, ctx, err)
	}
	m, ok := generic.(map[string]any)
	if !ok {
		return fmt.Errorf("%w: %s must be an object (field-name map), not an array or scalar", ErrSafetyConditional, ctx)
	}
	if len(m) == 0 || len(m) > maxEntries {
		return fmt.Errorf("%w: %s must have 1..%d entries", ErrSafetyConditional, ctx, maxEntries)
	}
	for k, rawVal := range m {
		if n := runeLen(k); n < 1 || n > 256 {
			return fmt.Errorf("%w: %s field name %q must be 1..256 codepoints", ErrSafetyConditional, ctx, k)
		}
		val, _, err := genericizeTypedJSONValue(rawVal)
		if err != nil {
			return fmt.Errorf("%w: %s[%q]: %w", ErrSafetyConditional, ctx, k, err)
		}
		switch tv := val.(type) {
		case nil, bool, int, int64:
		case string:
			if runeLen(tv) > 4096 {
				return fmt.Errorf("%w: %s[%q] exceeds 4096 codepoints", ErrSafetyConditional, ctx, k)
			}
		case float64:
			if math.IsNaN(tv) || math.IsInf(tv, 0) {
				return fmt.Errorf("%w: %s[%q] non-finite", ErrSafetyConditional, ctx, k)
			}
		case json.Number:
			if _, err := CanonicalJSON(tv); err != nil {
				return fmt.Errorf("%w: %s[%q]: %w", ErrSafetyConditional, ctx, k, err)
			}
		default:
			return fmt.Errorf("%w: %s[%q] must be scalar (string|number|bool|null)", ErrSafetyConditional, ctx, k)
		}
	}
	return nil
}

// validateFormRecordsShape enforces records = exactly one array level of
// 1..500 FieldValueMaps (R7).
func validateFormRecordsShape(raw any, ctx string) error {
	generic, _, err := genericizeTypedJSONValue(raw)
	if err != nil {
		return fmt.Errorf("%w: %s: %w", ErrSafetyConditional, ctx, err)
	}
	arr, ok := generic.([]any)
	if !ok {
		return fmt.Errorf("%w: %s must be an array of field-name maps, not an object or scalar", ErrSafetyConditional, ctx)
	}
	if len(arr) == 0 || len(arr) > 500 {
		return fmt.Errorf("%w: %s must have 1..500 records", ErrSafetyConditional, ctx)
	}
	for i, elem := range arr {
		if err := validateFieldValueMapShape(elem, fmt.Sprintf("%s[%d]", ctx, i), 500); err != nil {
			return err
		}
	}
	return nil
}

// ValidateToolInputSafety enforces runtime safety conditionals identically to Python (Major).
func ValidateToolInputSafety(tool string, args map[string]any) error {
	switch tool {
	case "document_redact":
		mode, _ := args["mode"].(string)
		if mode != "preview" && mode != "apply" {
			return fmt.Errorf("%w: document_redact requires mode preview|apply", ErrSafetyConditional)
		}
		explicitOnly := false
		if rawExp, present := args["explicit_bboxes_only"]; present {
			b, ok := rawExp.(bool)
			if !ok {
				return fmt.Errorf("%w: explicit_bboxes_only must be boolean", ErrSafetyConditional)
			}
			explicitOnly = b
		}
		targets, ok := args["targets"].([]any)
		if !ok || len(targets) == 0 {
			return fmt.Errorf("%w: document_redact requires non-empty targets", ErrSafetyConditional)
		}
		allBbox := true
		for i, item := range targets {
			m, ok := item.(map[string]any)
			if !ok {
				return fmt.Errorf("%w: targets[%d] must be object", ErrSafetyConditional, i)
			}
			kind, _ := m["kind"].(string)
			if kind != "bbox" {
				allBbox = false
				continue
			}
			if _, err := extractStrictPageInt(m["page"]); err != nil {
				return fmt.Errorf("%w: targets[%d].page: %w", ErrSafetyConditional, i, err)
			}
			rr, ok := m["rect"].([]any)
			if !ok {
				return fmt.Errorf("%w: targets[%d].rect invalid", ErrSafetyConditional, i)
			}
			if err := ValidateRectSlice(rr); err != nil {
				return fmt.Errorf("%w: targets[%d].rect: %w", ErrSafetyConditional, i, err)
			}
		}
		if explicitOnly && !allBbox {
			return fmt.Errorf("%w: explicit_bboxes_only=true requires all targets to be bbox", ErrSafetyConditional)
		}
		if mode == "apply" && !explicitOnly {
			prev, _ := args["preview_artifact_id"].(string)
			if !reArtifactID.MatchString(prev) {
				return fmt.Errorf("%w: document_redact apply requires preview_artifact_id", ErrSafetyConditional)
			}
			pbh, _ := args["preview_binding_hash"].(string)
			if !reSHA256Hex.MatchString(pbh) {
				return fmt.Errorf("%w: document_redact apply requires preview_binding_hash", ErrSafetyConditional)
			}
		}
	case "document_pipeline":
		if err := ValidatePipelineArgs(args); err != nil {
			return fmt.Errorf("%w: %w", ErrSafetyConditional, err)
		}
	case "artifact_manage":
		action, _ := args["action"].(string)
		aid, _ := args["artifact_id"].(string)
		cid, _ := args["confirm_artifact_id"].(string)
		if action == "info" && !reArtifactID.MatchString(aid) {
			return fmt.Errorf("%w: artifact_manage info requires valid artifact_id", ErrSafetyConditional)
		}
		if action == "delete" {
			if !reArtifactID.MatchString(aid) || !reArtifactID.MatchString(cid) || aid != cid {
				return fmt.Errorf("%w: artifact_manage delete requires matching artifact_id and confirm_artifact_id", ErrSafetyConditional)
			}
		}
	case "form_fill":
		// Unknown-key safety (R7): form_fill input is a closed object
		// (additionalProperties:false); any key outside the exact schema
		// set -- including case variants such as Values/RECORDS riding
		// alongside valid keys -- rejects, so no second, unvalidated
		// field-name map can hide in the args.
		for k := range args {
			switch k {
			case "source", "values", "template_artifact_id", "records",
				"appearance_strategy", "flatten", "allow_invalidate_signatures",
				"render_verify", "password_ref", "idempotency_key", "wait_ms", "_ack":
			default:
				return fmt.Errorf("%w: form_fill unknown field %q", ErrSafetyConditional, k)
			}
		}
		_, hasSrc := args["source"]
		_, hasVal := args["values"]
		_, hasTpl := args["template_artifact_id"]
		_, hasRec := args["records"]
		single := hasSrc && hasVal && !hasTpl && !hasRec
		batch := hasTpl && hasRec && !hasSrc && !hasVal
		if !single && !batch {
			return fmt.Errorf("%w: form_fill requires (source+values) XOR (template_artifact_id+records)", ErrSafetyConditional)
		}
		if single {
			if err := validateFieldValueMapShape(args["values"], "form_fill.values", 500); err != nil {
				return err
			}
		} else {
			if err := validateFormRecordsShape(args["records"], "form_fill.records"); err != nil {
				return err
			}
		}
		if raw, present := args["appearance_strategy"]; present {
			generic, _, err := genericizeTypedJSONValue(raw)
			if err != nil {
				return fmt.Errorf("%w: form_fill.appearance_strategy: %w", ErrSafetyConditional, err)
			}
			if strat, ok := generic.(string); !ok || (strat != "auto_cjk" && strat != "overlay_flatten" && strat != "need_appearances") {
				return fmt.Errorf("%w: form_fill.appearance_strategy invalid", ErrSafetyConditional)
			}
		}
		for _, boolKey := range []string{"flatten", "allow_invalidate_signatures", "render_verify", "_ack"} {
			if raw, present := args[boolKey]; present {
				generic, _, err := genericizeTypedJSONValue(raw)
				if err != nil {
					return fmt.Errorf("%w: form_fill.%s: %w", ErrSafetyConditional, boolKey, err)
				}
				if _, ok := generic.(bool); !ok {
					return fmt.Errorf("%w: form_fill.%s must be boolean", ErrSafetyConditional, boolKey)
				}
			}
		}
		if raw, present := args["wait_ms"]; present {
			generic, _, err := genericizeTypedJSONValue(raw)
			if err != nil {
				return fmt.Errorf("%w: form_fill.wait_ms: %w", ErrSafetyConditional, err)
			}
			waitMs, ok := asInt64Strict(generic)
			if !ok || waitMs < 0 || waitMs > 20000 {
				return fmt.Errorf("%w: form_fill.wait_ms must be integer 0..20000", ErrSafetyConditional)
			}
		}
		if raw, present := args["idempotency_key"]; present {
			generic, _, err := genericizeTypedJSONValue(raw)
			if err != nil {
				return fmt.Errorf("%w: form_fill.idempotency_key: %w", ErrSafetyConditional, err)
			}
			if ik, ok := generic.(string); !ok || !reIdempotencyKey.MatchString(ik) {
				return fmt.Errorf("%w: form_fill.idempotency_key invalid", ErrSafetyConditional)
			}
		}
	case "document_search":
		scope, _ := args["scope"].(string)
		_, hasSrc := args["source"]
		if scope == "document" && !hasSrc {
			return fmt.Errorf("%w: document_search scope=document requires source", ErrSafetyConditional)
		}
		if scope == "corpus" && hasSrc {
			return fmt.Errorf("%w: document_search scope=corpus forbids source", ErrSafetyConditional)
		}
	case "document_extract":
		format, _ := args["format"].(string)
		if format == "" {
			format = "json"
		}
		if incRaw, hasInc := args["include"]; hasInc {
			arr, ok := incRaw.([]any)
			if !ok || len(arr) == 0 {
				return fmt.Errorf("%w: document_extract include must be non-empty array", ErrSafetyConditional)
			}
			for _, item := range arr {
				s, _ := item.(string)
				if format == "markdown" && (s == "images" || s == "attachments") {
					return fmt.Errorf("%w: format=markdown forbids include %q", ErrSafetyConditional, s)
				}
				if format == "rows" && s != "tables" {
					return fmt.Errorf("%w: format=rows allows include=['tables'] only, got %q", ErrSafetyConditional, s)
				}
			}
		}
	}
	return nil
}

// validatePipelineOverrides strictly validates PipelineOverrides ({quad_overrides, field_overrides}) (B3).
func validatePipelineOverrides(ov map[string]any) error {
	for k := range ov {
		if k != "quad_overrides" && k != "field_overrides" {
			return fmt.Errorf("unknown overrides field %q", k)
		}
	}
	if rawQ, hasQ := ov["quad_overrides"]; hasQ {
		if err := validateQuadOverridesMap(rawQ); err != nil {
			return err
		}
	}
	if rawF, hasF := ov["field_overrides"]; hasF {
		fm, ok := rawF.(map[string]any)
		if !ok || len(fm) == 0 || len(fm) > 200 {
			return fmt.Errorf("field_overrides must be non-empty object (1..200)")
		}
		for fk, fv := range fm {
			if n := runeLen(fk); n < 1 || n > 128 || strings.ContainsAny(fk, "\r\n") {
				return fmt.Errorf("invalid field_overrides key %q", fk)
			}
			switch tv := fv.(type) {
			case nil, bool, int, int64:
			case string:
				if runeLen(tv) > 4096 {
					return fmt.Errorf("field_overrides[%q] exceeds 4096 codepoints", fk)
				}
			case float64:
				if math.IsNaN(tv) || math.IsInf(tv, 0) {
					return fmt.Errorf("field_overrides[%q] non-finite", fk)
				}
			case json.Number:
				if _, err := CanonicalJSON(tv); err != nil {
					return fmt.Errorf("field_overrides[%q]: %w", fk, err)
				}
			default:
				return fmt.Errorf("field_overrides[%q] must be scalar (string|number|bool|null)", fk)
			}
		}
	}
	return nil
}

// pipelineRecipeAllowedParams mirrors schemas/v1/tools/document_pipeline.schema.json (R4-4).
var pipelineRecipeAllowedParams = map[string]map[string]struct{}{
	"receipt_archive":   {"languages": {}, "output_type": {}, "variants": {}, "dewarp": {}, "dewarp_engine": {}, "extract_kv": {}, "assemble_pdf": {}, "contact_sheet": {}, "mask_card_digits": {}},
	"photo_scan":        {"variants": {}, "dewarp": {}, "dewarp_engine": {}, "assemble_pdf": {}, "enhance_color": {}, "contact_sheet": {}},
	"searchable_pdf":    {"languages": {}, "engine": {}, "ocr_mode": {}, "output_type": {}, "sidecars": {}, "mask_card_digits": {}},
	"tax_evidence_pack": {"languages": {}, "date_from": {}, "date_to": {}, "label": {}, "detect_duplicates": {}, "include_originals_index": {}, "output_type": {}},
	"publish_clean":     {"strip": {}, "optimize_profile": {}, "linearize": {}, "redact_targets": {}, "preview_artifact_id": {}, "preview_binding_hash": {}, "explicit_bboxes_only": {}},
	"book_scan":         {"languages": {}, "dewarp": {}, "dewarp_engine": {}, "split_two_up": {}, "detect_blank_pages": {}, "variants": {}, "output_type": {}},
	"stitch_and_ocr":    {"stitch_mode": {}, "ordered": {}, "stitch_engine": {}, "languages": {}, "extract_kv": {}, "output_type": {}},
	"form_fill_batch":   {"template_artifact_id": {}, "records": {}, "appearance_strategy": {}, "flatten": {}, "allow_invalidate_signatures": {}, "render_verify": {}},
	"image_batch":       {"ops": {}, "preserve_icc": {}, "contact_sheet": {}},
	"filing_proposal":   {"languages": {}, "existing_folders": {}, "naming_pattern": {}, "check_duplicates": {}, "ocr_as_needed": {}},
}

var pipelineParamEnums = map[string]map[string]struct{}{
	"output_type":      {"pdfa-2b": {}, "pdf": {}},
	"dewarp":           {"auto": {}, "off": {}, "force": {}},
	"dewarp_engine":    {"legacy": {}, "elastic": {}, "fragment": {}},
	"ocr_mode":         {"skip_text": {}, "redo_ocr": {}, "force_ocr": {}},
	"optimize_profile": {"lossless": {}, "balanced": {}, "compact": {}},
	"stitch_mode":      {"long_receipt": {}, "document_tile": {}, "panorama": {}},
	"stitch_engine":    {"constrained": {}, "opencv_scans": {}},
}

// ValidatePipelineArgs enforces strict typing, closed per-recipe params, enums,
// overrides, and publish_clean preview gate identically to Python & schema (B3/R4-4).
func ValidatePipelineArgs(args map[string]any) error {
	// Closed top-level object (R7, mirroring form_fill unknown-key safety):
	// case variants such as Params/Overrides riding alongside valid keys
	// reject instead of hiding a second field-name map.
	for k := range args {
		switch k {
		case "recipe", "inputs", "params", "overrides", "resume_from_job",
			"password_ref", "idempotency_key", "wait_ms", "_ack":
		default:
			return fmt.Errorf("document_pipeline unknown field %q", k)
		}
	}
	recipe, ok := args["recipe"].(string)
	if !ok {
		return fmt.Errorf("document_pipeline requires string recipe")
	}
	allowedParams, valid := pipelineRecipeAllowedParams[recipe]
	if !valid {
		return fmt.Errorf("unknown pipeline recipe %q", recipe)
	}
	rawInputs, hasInputs := args["inputs"]
	if !hasInputs {
		return fmt.Errorf("document_pipeline requires inputs array")
	}
	inputsArr, ok := rawInputs.([]any)
	if !ok || len(inputsArr) == 0 || len(inputsArr) > 200 {
		return fmt.Errorf("document_pipeline inputs must be non-empty array (1..200)")
	}
	for i, item := range inputsArr {
		s, ok := item.(string)
		if !ok || runeLen(s) == 0 || runeLen(s) > 4096 || strings.ContainsAny(s, "\x00\r\n") {
			return fmt.Errorf("document_pipeline inputs[%d] must be valid SourceRef string", i)
		}
	}
	if rawOv, hasOv := args["overrides"]; hasOv {
		ov, ok := rawOv.(map[string]any)
		if !ok {
			return fmt.Errorf("document_pipeline overrides must be object")
		}
		if err := validatePipelineOverrides(ov); err != nil {
			return err
		}
	}
	rawP, hasP := args["params"]
	if (recipe == "form_fill_batch" || recipe == "image_batch") && !hasP {
		return fmt.Errorf("recipe %q requires params", recipe)
	}
	if !hasP {
		return nil
	}
	pm, ok := rawP.(map[string]any)
	if !ok {
		return fmt.Errorf("document_pipeline params must be object")
	}
	for k := range pm {
		if _, ok := allowedParams[k]; !ok {
			return fmt.Errorf("recipe %q unknown param %q", recipe, k)
		}
	}
	// Check boolean/string defaults & enum sets strictly (never int/str/list for bool) (R4-4).
	if pdefs, ok := pipelineParamsDefaults[recipe]; ok {
		for k, defVal := range pdefs {
			rawVal, present := pm[k]
			if !present {
				continue
			}
			switch defVal.(type) {
			case bool:
				if _, ok := rawVal.(bool); !ok {
					return fmt.Errorf("params.%s must be boolean", k)
				}
			case string:
				s, ok := rawVal.(string)
				if !ok || s == "" {
					return fmt.Errorf("params.%s must be non-empty string", k)
				}
				if enums, hasEnum := pipelineParamEnums[k]; hasEnum {
					if _, validE := enums[s]; !validE {
						return fmt.Errorf("params.%s invalid enum %q", k, s)
					}
				}
				if recipe == "stitch_and_ocr" && k == "extract_kv" && s != "none" && s != "receipt" {
					return fmt.Errorf("params.extract_kv invalid enum %q", s)
				}
			}
		}
	}
	switch recipe {
	case "publish_clean":
		if err := ValidatePublishCleanPreviewGate(pm); err != nil {
			return err
		}
		if rawStrip, has := pm["strip"]; has {
			arr, ok := rawStrip.([]any)
			if !ok || len(arr) == 0 {
				return fmt.Errorf("publish_clean params.strip must be non-empty array of strings")
			}
			for i, elem := range arr {
				if s, ok := elem.(string); !ok || s == "" {
					return fmt.Errorf("publish_clean params.strip[%d] must be non-empty string", i)
				}
			}
		}
	case "form_fill_batch":
		if err := validateFormRecordsShape(pm["records"], "form_fill_batch params.records"); err != nil {
			return err
		}
	case "image_batch":
		ops, ok := pm["ops"].([]any)
		if !ok || len(ops) == 0 || len(ops) > 32 {
			return fmt.Errorf("image_batch params.ops must be non-empty array (1..32)")
		}
		for i, op := range ops {
			om, ok := op.(map[string]any)
			if !ok {
				return fmt.Errorf("image_batch params.ops[%d] must be object", i)
			}
			if s, ok := om["op"].(string); !ok || s == "" {
				return fmt.Errorf("image_batch params.ops[%d].op must be string", i)
			}
		}
	}
	return nil
}

// --- State Record Envelope CRC-32/IEEE & Discriminated Runtime Validation (B2/B3) ---

// ComputeStateRecordCRC32 computes the 8-char lowercase hex CRC-32/IEEE checksum
// (poly 0xEDB88320, reflected in/out, init 0xFFFFFFFF, xorout 0xFFFFFFFF) over
// CanonicalJSON({"schema_version": schemaVersion, "record_type": recordType, "version": version, "payload": payload}).
func ComputeStateRecordCRC32(schemaVersion int, recordType string, version int64, payload any) (string, error) {
	covered := map[string]any{
		"schema_version": schemaVersion,
		"record_type":    recordType,
		"version":        version,
		"payload":        payload,
	}
	raw, err := CanonicalJSON(covered)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%08x", crc32.ChecksumIEEE(raw)), nil
}

func checkStrictObjectKeys(m map[string]any, required []string, allowed map[string]struct{}, ctx string) error {
	for _, r := range required {
		if _, ok := m[r]; !ok {
			return fmt.Errorf("%w: %s missing required field %q", ErrInvalidStateRecord, ctx, r)
		}
	}
	for k := range m {
		if _, ok := allowed[k]; !ok {
			return fmt.Errorf("%w: %s unknown field %q", ErrInvalidStateRecord, ctx, k)
		}
	}
	return nil
}

func asFiniteFloat(v any) (float64, error) {
	switch tv := v.(type) {
	case int:
		return float64(tv), nil
	case int64:
		return float64(tv), nil
	case float64:
		if math.IsNaN(tv) || math.IsInf(tv, 0) {
			return 0, fmt.Errorf("non-finite float")
		}
		return tv, nil
	case json.Number:
		s := tv.String()
		if !strings.ContainsAny(s, ".eE") {
			i64, err := strconv.ParseInt(s, 10, 64)
			if err != nil {
				return 0, fmt.Errorf("integer %s exceeds signed int64", s)
			}
			return float64(i64), nil
		}
		f, err := strconv.ParseFloat(s, 64)
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			return 0, fmt.Errorf("non-finite number %q", s)
		}
		return f, nil
	default:
		return 0, fmt.Errorf("expected finite number (not bool/string/null)")
	}
}

func asInt64Strict(v any) (int64, bool) {
	switch tv := v.(type) {
	case int:
		return int64(tv), true
	case int64:
		return tv, true
	case json.Number:
		s := tv.String()
		if strings.ContainsAny(s, ".eE") {
			return 0, false
		}
		n, err := strconv.ParseInt(s, 10, 64)
		return n, err == nil
	default:
		return 0, false
	}
}

// ValidateStateRecordEnvelope enforces B3 + M13: strict JSON, CRC-32/IEEE verification,
// discriminated payload schema validation per record_type, and envelope/payload version coherence.
func ValidateStateRecordEnvelope(raw []byte) error {
	if err := checkStrictJSONRaw(raw); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidStateRecord, err)
	}
	if err := rejectNullsRecursive(raw, false, ""); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidStateRecord, err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var envMap map[string]any
	if err := dec.Decode(&envMap); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidStateRecord, err)
	}
	allowedEnv := map[string]struct{}{
		"schema_version": {}, "record_type": {}, "version": {}, "crc32": {}, "payload": {},
	}
	if err := checkStrictObjectKeys(envMap, []string{"schema_version", "record_type", "version", "crc32", "payload"}, allowedEnv, "StateRecordEnvelope"); err != nil {
		return err
	}
	sv, ok := asInt64Strict(envMap["schema_version"])
	if !ok || sv != 1 {
		return fmt.Errorf("%w: schema_version must be 1", ErrInvalidStateRecord)
	}
	ver, ok := asInt64Strict(envMap["version"])
	if !ok || ver < 1 {
		return fmt.Errorf("%w: version must be >= 1", ErrInvalidStateRecord)
	}
	rt, ok := envMap["record_type"].(string)
	if !ok {
		return fmt.Errorf("%w: record_type must be string", ErrInvalidStateRecord)
	}
	gotCRC, ok := envMap["crc32"].(string)
	if !ok || !reCRC32Hex.MatchString(gotCRC) {
		return fmt.Errorf("%w: crc32 must be 8 lowercase hex chars", ErrInvalidStateRecord)
	}
	pm, ok := envMap["payload"].(map[string]any)
	if !ok {
		return fmt.Errorf("%w: payload must be JSON object", ErrInvalidStateRecord)
	}

	// Verify CRC-32/IEEE over canonical envelope metadata + payload.
	wantCRC, err := ComputeStateRecordCRC32(int(sv), rt, ver, pm)
	if err != nil {
		return fmt.Errorf("%w: compute crc32: %w", ErrInvalidStateRecord, err)
	}
	if subtle.ConstantTimeCompare([]byte(gotCRC), []byte(wantCRC)) != 1 {
		return fmt.Errorf("%w: got %s, want %s", ErrCRCMismatch, gotCRC, wantCRC)
	}

	// Enforce strict discriminated payload schema + version coherence.
	switch rt {
	case "job":
		return validateJobPayload(pm, ver)
	case "artifact":
		return validateArtifactPayload(pm)
	case "artifact_grant":
		return validateArtifactGrantPayload(pm)
	case "artifact_tombstone":
		return validateArtifactTombstonePayload(pm)
	case "idempotency":
		return validateIdempotencyPayload(pm)
	default:
		return fmt.Errorf("%w: unknown record_type %q", ErrInvalidStateRecord, rt)
	}
}

func validateExecutedOnMap(raw any) error {
	m, ok := raw.(map[string]any)
	if !ok {
		return fmt.Errorf("%w: executed_on must be object", ErrInvalidStateRecord)
	}
	if err := checkStrictObjectKeys(m, []string{"deployment_profile", "arch"}, map[string]struct{}{"deployment_profile": {}, "arch": {}}, "ExecutedOn"); err != nil {
		return err
	}
	dp, _ := m["deployment_profile"].(string)
	if dp != "vm-doc" && dp != "pi-doc" && dp != "off" {
		return fmt.Errorf("%w: invalid executed_on.deployment_profile %q", ErrInvalidStateRecord, dp)
	}
	arch, _ := m["arch"].(string)
	if arch != "amd64" && arch != "arm64" {
		return fmt.Errorf("%w: invalid executed_on.arch %q", ErrInvalidStateRecord, arch)
	}
	return nil
}

func validateJobOutputRefMap(raw any, idx int) error {
	m, ok := raw.(map[string]any)
	if !ok {
		return fmt.Errorf("%w: outputs[%d] must be object", ErrInvalidStateRecord, idx)
	}
	allowed := map[string]struct{}{"artifact_id": {}, "role": {}, "media_type": {}, "bytes": {}, "label": {}}
	if err := checkStrictObjectKeys(m, []string{"artifact_id", "role", "media_type", "bytes"}, allowed, "JobOutputRef"); err != nil {
		return err
	}
	if aid, ok := m["artifact_id"].(string); !ok || !reArtifactID.MatchString(aid) {
		return fmt.Errorf("%w: outputs[%d].artifact_id invalid", ErrInvalidStateRecord, idx)
	}
	if role, ok := m["role"].(string); !ok {
		return fmt.Errorf("%w: outputs[%d].role must be string", ErrInvalidStateRecord, idx)
	} else if _, valid := validProducedRoles[role]; !valid {
		return fmt.Errorf("%w: outputs[%d].role invalid %q", ErrInvalidStateRecord, idx, role)
	}
	if mt, ok := m["media_type"].(string); !ok || runeLen(mt) < 3 || runeLen(mt) > 128 {
		return fmt.Errorf("%w: outputs[%d].media_type invalid", ErrInvalidStateRecord, idx)
	}
	if b, ok := asInt64Strict(m["bytes"]); !ok || b < 0 {
		return fmt.Errorf("%w: outputs[%d].bytes invalid", ErrInvalidStateRecord, idx)
	}
	if rawLbl, has := m["label"]; has {
		if lbl, ok := rawLbl.(string); !ok || !validateLabel(lbl) {
			return fmt.Errorf("%w: outputs[%d].label invalid", ErrInvalidStateRecord, idx)
		}
	}
	return nil
}

// ValidateConfidenceSummary validates envelope.schema.json#/$defs/ConfidenceSummary
// field-by-field (closed object, stage 1..64 codepoints, calibration_status enum,
// score finite non-bool number 0..1, components map <= 32 of bool|finite number|string<=128) (R4-2).
func ValidateConfidenceSummary(raw any) error {
	m, ok := raw.(map[string]any)
	if !ok {
		return fmt.Errorf("%w: confidence_summary must be object", ErrInvalidFrame)
	}
	allowed := map[string]struct{}{
		"stage": {}, "calibration_status": {}, "score": {}, "components": {},
	}
	for _, req := range []string{"stage", "calibration_status", "score", "components"} {
		if _, has := m[req]; !has {
			return fmt.Errorf("%w: confidence_summary missing required field %q", ErrInvalidFrame, req)
		}
	}
	for k := range m {
		if _, ok := allowed[k]; !ok {
			return fmt.Errorf("%w: confidence_summary unknown field %q", ErrInvalidFrame, k)
		}
	}
	stage, ok := m["stage"].(string)
	if !ok || runeLen(stage) < 1 || runeLen(stage) > 64 {
		return fmt.Errorf("%w: confidence_summary.stage must be string 1..64 codepoints", ErrInvalidFrame)
	}
	cal, ok := m["calibration_status"].(string)
	if !ok || (cal != "calibrated" && cal != "uncalibrated") {
		return fmt.Errorf("%w: confidence_summary.calibration_status must be calibrated|uncalibrated", ErrInvalidFrame)
	}
	score, err := asFiniteFloat(m["score"])
	if err != nil || score < 0.0 || score > 1.0 {
		return fmt.Errorf("%w: confidence_summary.score must be finite number in [0, 1]", ErrInvalidFrame)
	}
	comp, ok := m["components"].(map[string]any)
	if !ok || len(comp) > 32 {
		return fmt.Errorf("%w: confidence_summary.components must be object (<=32 properties)", ErrInvalidFrame)
	}
	for ck, cv := range comp {
		switch tv := cv.(type) {
		case bool:
		case string:
			if runeLen(tv) > 128 {
				return fmt.Errorf("%w: confidence_summary.components[%q] exceeds 128 codepoints", ErrInvalidFrame, ck)
			}
		default:
			if _, err := asFiniteFloat(cv); err != nil {
				return fmt.Errorf("%w: confidence_summary.components[%q] must be number|bool|string<=128", ErrInvalidFrame, ck)
			}
		}
	}
	return nil
}

func validateReviewItemMap(raw any, idx int) error {
	m, ok := raw.(map[string]any)
	if !ok {
		return fmt.Errorf("%w: review_items[%d] must be object", ErrInvalidStateRecord, idx)
	}
	allowed := map[string]struct{}{
		"item_id": {}, "stage": {}, "reason": {}, "severity": {},
		"source_artifact_id": {}, "source_index": {}, "page": {},
		"overlay_artifact_id": {}, "candidate_quad": {},
		"candidate_quads": {}, "field_name": {},
		"confidence_summary": {}, "suggested_action": {},
	}
	if err := checkStrictObjectKeys(m, []string{"item_id", "stage", "reason", "severity"}, allowed, "ReviewItem"); err != nil {
		return err
	}
	if s, ok := m["item_id"].(string); !ok || runeLen(s) < 1 || runeLen(s) > 128 {
		return fmt.Errorf("%w: review_items[%d].item_id invalid", ErrInvalidStateRecord, idx)
	}
	if s, ok := m["stage"].(string); !ok || runeLen(s) < 1 || runeLen(s) > 64 {
		return fmt.Errorf("%w: review_items[%d].stage invalid", ErrInvalidStateRecord, idx)
	}
	if s, ok := m["reason"].(string); !ok || runeLen(s) < 1 || runeLen(s) > 512 {
		return fmt.Errorf("%w: review_items[%d].reason invalid", ErrInvalidStateRecord, idx)
	}
	if sev, ok := m["severity"].(string); !ok || (sev != "blocking" && sev != "warning") {
		return fmt.Errorf("%w: review_items[%d].severity invalid", ErrInvalidStateRecord, idx)
	}
	for _, ak := range []string{"source_artifact_id", "overlay_artifact_id"} {
		if rawA, has := m[ak]; has {
			if a, ok := rawA.(string); !ok || !reArtifactID.MatchString(a) {
				return fmt.Errorf("%w: review_items[%d].%s invalid", ErrInvalidStateRecord, idx, ak)
			}
		}
	}
	if rawSI, has := m["source_index"]; has {
		if si, ok := asInt64Strict(rawSI); !ok || si < 0 {
			return fmt.Errorf("%w: review_items[%d].source_index invalid", ErrInvalidStateRecord, idx)
		}
	}
	if rawPg, has := m["page"]; has {
		if pg, ok := asInt64Strict(rawPg); !ok || pg < 1 || pg > 1000000 {
			return fmt.Errorf("%w: review_items[%d].page invalid", ErrInvalidStateRecord, idx)
		}
	}
	if rawQ, has := m["candidate_quad"]; has {
		if err := validateQuadAny(rawQ); err != nil {
			return fmt.Errorf("%w: review_items[%d].candidate_quad: %w", ErrInvalidStateRecord, idx, err)
		}
	}
	if rawCQs, has := m["candidate_quads"]; has {
		cqs, ok := rawCQs.(map[string]any)
		if !ok || len(cqs) < 1 || len(cqs) > 2 {
			return fmt.Errorf("%w: review_items[%d].candidate_quads invalid", ErrInvalidStateRecord, idx)
		}
		for label, rawQ := range cqs {
			if label != "classical" && label != "docaligner" {
				return fmt.Errorf("%w: review_items[%d].candidate_quads invalid", ErrInvalidStateRecord, idx)
			}
			if err := validateQuadAny(rawQ); err != nil {
				return fmt.Errorf("%w: review_items[%d].candidate_quads.%s: %w", ErrInvalidStateRecord, idx, label, err)
			}
		}
	}
	if rawFN, has := m["field_name"]; has {
		if s, ok := rawFN.(string); !ok || runeLen(s) < 1 || runeLen(s) > 128 {
			return fmt.Errorf("%w: review_items[%d].field_name invalid", ErrInvalidStateRecord, idx)
		}
	}
	if rawCS, has := m["confidence_summary"]; has {
		if err := ValidateConfidenceSummary(rawCS); err != nil {
			return fmt.Errorf("%w: review_items[%d]: %w", ErrInvalidStateRecord, idx, err)
		}
	}
	if rawSA, has := m["suggested_action"]; has {
		if s, ok := rawSA.(string); !ok || runeLen(s) < 1 || runeLen(s) > 256 {
			return fmt.Errorf("%w: review_items[%d].suggested_action invalid", ErrInvalidStateRecord, idx)
		}
	}
	return nil
}

func validateStructuredErrorMap(raw any) error {
	m, ok := raw.(map[string]any)
	if !ok {
		return fmt.Errorf("%w: error must be object", ErrInvalidStateRecord)
	}
	allowed := map[string]struct{}{
		"error_code": {}, "error": {}, "hint": {}, "next_action": {}, "retry_after_ms": {}, "needs_input": {},
	}
	if err := checkStrictObjectKeys(m, []string{"error_code", "error"}, allowed, "StructuredError"); err != nil {
		return err
	}
	b, err := CanonicalJSON(m)
	if err != nil {
		return fmt.Errorf("%w: error: %w", ErrInvalidStateRecord, err)
	}
	var se StructuredError
	if err := decodeStrictJSON(b, &se); err != nil {
		return fmt.Errorf("%w: error: %w", ErrInvalidStateRecord, err)
	}
	// Reject empty optional string/slice fields explicitly present in m.
	for _, sk := range []string{"hint", "next_action"} {
		if rawV, has := m[sk]; has {
			if s, ok := rawV.(string); !ok || s == "" {
				return fmt.Errorf("%w: error.%s must be non-empty string", ErrInvalidStateRecord, sk)
			}
		}
	}
	if rawNI, has := m["needs_input"]; has {
		if arr, ok := rawNI.([]any); !ok || len(arr) == 0 {
			return fmt.Errorf("%w: error.needs_input must be non-empty array", ErrInvalidStateRecord)
		}
	}
	if err := se.Validate(); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidStateRecord, err)
	}
	return nil
}

func parseTimestampTime(s string) (time.Time, error) {
	if err := ValidateTimestampRFC3339(s); err != nil {
		return time.Time{}, err
	}
	return time.Parse(time.RFC3339Nano, s)
}

func validateJobPayload(pm map[string]any, envVersion int64) error {
	state, ok := pm["state"].(string)
	if !ok {
		return fmt.Errorf("%w: job payload missing string state", ErrInvalidStateRecord)
	}
	pVer, ok := asInt64Strict(pm["version"])
	if !ok || pVer < 1 {
		return fmt.Errorf("%w: job payload missing integer version", ErrInvalidStateRecord)
	}
	if pVer != envVersion {
		return fmt.Errorf("%w: envelope version (%d) != job payload version (%d)", ErrInvalidStateRecord, envVersion, pVer)
	}
	jobID, ok := pm["job_id"].(string)
	if !ok || !reJobID.MatchString(jobID) {
		return fmt.Errorf("%w: job payload invalid job_id", ErrInvalidStateRecord)
	}
	tool, ok := pm["tool"].(string)
	if !ok {
		return fmt.Errorf("%w: job payload missing tool", ErrInvalidStateRecord)
	}
	if _, isAsync := asyncTools[tool]; !isAsync {
		return fmt.Errorf("%w: job tool %q must be an AsyncToolName", ErrInvalidStateRecord, tool)
	}
	if err := validateRecipeCoherence(tool, pm); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidStateRecord, err)
	}
	if ph, ok := pm["principal_hash"].(string); !ok || !rePrincipalHash.MatchString(ph) {
		return fmt.Errorf("%w: job payload invalid principal_hash", ErrInvalidStateRecord)
	}
	if stg, ok := pm["stage"].(string); !ok || runeLen(stg) < 1 || runeLen(stg) > 64 {
		return fmt.Errorf("%w: job payload invalid stage", ErrInvalidStateRecord)
	}
	if rawIK, has := pm["idempotency_key"]; has {
		if ik, ok := rawIK.(string); !ok || !reIdempotencyKey.MatchString(ik) {
			return fmt.Errorf("%w: job payload invalid idempotency_key", ErrInvalidStateRecord)
		}
	}
	if rawCAH, has := pm["canonical_args_hash"]; has {
		if cah, ok := rawCAH.(string); !ok || !reSHA256Hex.MatchString(cah) {
			return fmt.Errorf("%w: job payload invalid canonical_args_hash", ErrInvalidStateRecord)
		}
	}
	if rawEO, has := pm["executed_on"]; has {
		if err := validateExecutedOnMap(rawEO); err != nil {
			return err
		}
	}

	parsedTS := map[string]time.Time{}
	for _, tsKey := range []string{"created_at", "updated_at", "started_at", "completed_at"} {
		if rawTS, has := pm[tsKey]; has {
			ts, ok := rawTS.(string)
			if !ok {
				return fmt.Errorf("%w: job payload invalid %s", ErrInvalidStateRecord, tsKey)
			}
			pt, err := parseTimestampTime(ts)
			if err != nil {
				return fmt.Errorf("%w: job payload invalid %s: %w", ErrInvalidStateRecord, tsKey, err)
			}
			parsedTS[tsKey] = pt
		}
	}
	// Timestamp monotonicity checks (M3).
	if ct, okC := parsedTS["created_at"]; okC {
		if ut, okU := parsedTS["updated_at"]; okU && ut.Before(ct) {
			return fmt.Errorf("%w: job updated_at precedes created_at", ErrInvalidStateRecord)
		}
		if st, okS := parsedTS["started_at"]; okS {
			if st.Before(ct) {
				return fmt.Errorf("%w: job started_at precedes created_at", ErrInvalidStateRecord)
			}
			if ut, okU := parsedTS["updated_at"]; okU && ut.Before(st) {
				return fmt.Errorf("%w: job updated_at precedes started_at", ErrInvalidStateRecord)
			}
		}
		if fin, okF := parsedTS["completed_at"]; okF {
			if fin.Before(ct) {
				return fmt.Errorf("%w: job completed_at precedes created_at", ErrInvalidStateRecord)
			}
			if st, okS := parsedTS["started_at"]; okS && fin.Before(st) {
				return fmt.Errorf("%w: job completed_at precedes started_at", ErrInvalidStateRecord)
			}
			if ut, okU := parsedTS["updated_at"]; okU && ut.Before(fin) {
				return fmt.Errorf("%w: job updated_at precedes completed_at", ErrInvalidStateRecord)
			}
		}
	}

	done, okD := asInt64Strict(pm["done"])
	total, okT := asInt64Strict(pm["total"])
	if !okD || !okT || done < 0 || total < 0 || done > total {
		return fmt.Errorf("%w: job payload invalid done/total", ErrInvalidStateRecord)
	}

	baseAllowed := map[string]struct{}{
		"job_id": {}, "state": {}, "version": {}, "tool": {}, "recipe": {},
		"principal_hash": {}, "created_at": {}, "updated_at": {},
		"done": {}, "total": {}, "stage": {},
		"idempotency_key": {}, "canonical_args_hash": {}, "executed_on": {},
	}
	copyAllowed := func(extra ...string) map[string]struct{} {
		m := make(map[string]struct{}, len(baseAllowed)+len(extra))
		for k := range baseAllowed {
			m[k] = struct{}{}
		}
		for _, e := range extra {
			m[e] = struct{}{}
		}
		return m
	}

	switch state {
	case "queued":
		if done != 0 {
			return fmt.Errorf("%w: queued job requires done=0", ErrInvalidStateRecord)
		}
		return checkStrictObjectKeys(pm,
			[]string{"job_id", "state", "version", "tool", "principal_hash", "created_at", "updated_at", "done", "total", "stage"},
			baseAllowed, "JobRecordQueued")
	case "working":
		if pVer < 2 {
			return fmt.Errorf("%w: working job requires version >= 2", ErrInvalidStateRecord)
		}
		return checkStrictObjectKeys(pm,
			[]string{"job_id", "state", "version", "tool", "principal_hash", "created_at", "updated_at", "started_at", "done", "total", "stage"},
			copyAllowed("started_at"), "JobRecordWorking")
	case "completed":
		if pVer < 2 {
			return fmt.Errorf("%w: completed job requires version >= 2", ErrInvalidStateRecord)
		}
		if err := checkStrictObjectKeys(pm,
			[]string{"job_id", "state", "version", "tool", "principal_hash", "created_at", "updated_at", "started_at", "completed_at", "done", "total", "stage", "partial", "needs_review", "review_count", "outputs", "review_items"},
			copyAllowed("started_at", "completed_at", "partial", "needs_review", "review_count", "review_items", "output_artifact_id", "manifest_artifact_id", "result_artifact_id", "result", "outputs"),
			"JobRecordCompleted"); err != nil {
			return err
		}
		partial, okP := pm["partial"].(bool)
		if !okP {
			return fmt.Errorf("%w: completed job partial must be bool", ErrInvalidStateRecord)
		}
		if !partial && total > 0 && done != total {
			return fmt.Errorf("%w: non-partial completed job requires done == total (%d != %d)", ErrInvalidStateRecord, done, total)
		}
		needsReview, okNR := pm["needs_review"].(bool)
		if !okNR {
			return fmt.Errorf("%w: completed job needs_review must be bool", ErrInvalidStateRecord)
		}
		reviewCount, okRC := asInt64Strict(pm["review_count"])
		if !okRC || reviewCount < 0 {
			return fmt.Errorf("%w: completed job review_count must be integer >= 0", ErrInvalidStateRecord)
		}
		revItems, okRI := pm["review_items"].([]any)
		if !okRI || len(revItems) > 256 {
			return fmt.Errorf("%w: completed job review_items must be array <= 256", ErrInvalidStateRecord)
		}
		for i, ri := range revItems {
			if err := validateReviewItemMap(ri, i); err != nil {
				return err
			}
		}
		// Review coherence (M3).
		if (len(revItems) < 256 && reviewCount != int64(len(revItems))) || (len(revItems) == 256 && reviewCount < 256) {
			return fmt.Errorf("%w: review_count (%d) incoherent with len(review_items) (%d)", ErrInvalidStateRecord, reviewCount, len(revItems))
		}
		if needsReview != (reviewCount > 0) {
			return fmt.Errorf("%w: needs_review (%v) incoherent with review_count (%d)", ErrInvalidStateRecord, needsReview, reviewCount)
		}
		outs, okOuts := pm["outputs"].([]any)
		if !okOuts || len(outs) > 256 {
			return fmt.Errorf("%w: completed job outputs must be array <= 256", ErrInvalidStateRecord)
		}
		for i, o := range outs {
			if err := validateJobOutputRefMap(o, i); err != nil {
				return err
			}
		}
		for _, ak := range []string{"output_artifact_id", "manifest_artifact_id"} {
			if rawA, has := pm[ak]; has {
				if a, ok := rawA.(string); !ok || !reArtifactID.MatchString(a) {
					return fmt.Errorf("%w: completed job invalid %s", ErrInvalidStateRecord, ak)
				}
			}
		}
		// Strict XOR: inline result XOR result_artifact_id (B2).
		rawRes, hasRes := pm["result"]
		rawResArt, hasResArt := pm["result_artifact_id"]
		if hasRes == hasResArt {
			return fmt.Errorf("%w: completed job requires exactly one of result or result_artifact_id (mutually exclusive)", ErrInvalidStateRecord)
		}
		if hasRes {
			resObj, ok := rawRes.(map[string]any)
			if !ok {
				return fmt.Errorf("%w: completed job result must be JSON object", ErrInvalidStateRecord)
			}
			canonRes, err := CanonicalJSON(resObj)
			if err != nil {
				return fmt.Errorf("%w: completed job result canonical JSON: %w", ErrInvalidStateRecord, err)
			}
			if len(canonRes) > MaxInlineResultBytes {
				return fmt.Errorf("%w: %d > %d", ErrInlineResultTooLarge, len(canonRes), MaxInlineResultBytes)
			}
			// Durable inline result inner validation (R6-B2): the stored
			// result must be a faithful per-tool CompletedOutput (exact
			// required/allowed keys, types, enums, ranges, coherence,
			// result.job_id == record job_id), exactly as job_status
			// enforces on read. A garbage object that merely satisfies
			// XOR + size must never persist or reload as completed.
			if err := validateCompletedToolResultShape(tool, jobID, resObj); err != nil {
				return fmt.Errorf("%w: completed job result: %w", ErrInvalidStateRecord, err)
			}
		}
		if hasResArt {
			if a, ok := rawResArt.(string); !ok || !reArtifactID.MatchString(a) {
				return fmt.Errorf("%w: completed job invalid result_artifact_id", ErrInvalidStateRecord)
			}
		}
		var resObj map[string]any
		if hasRes {
			resObj, _ = rawRes.(map[string]any)
		}
		if err := validateCompletedParentResultCoherence(tool, pm, resObj); err != nil {
			return fmt.Errorf("%w: %w", ErrInvalidStateRecord, err)
		}
		return nil
	case "failed":
		if pVer < 2 {
			return fmt.Errorf("%w: failed job requires version >= 2", ErrInvalidStateRecord)
		}
		if err := checkStrictObjectKeys(pm,
			[]string{"job_id", "state", "version", "tool", "principal_hash", "created_at", "updated_at", "completed_at", "done", "total", "stage", "partial", "error"},
			copyAllowed("started_at", "completed_at", "partial", "outputs", "error"),
			"JobRecordFailed"); err != nil {
			return err
		}
		if _, ok := pm["partial"].(bool); !ok {
			return fmt.Errorf("%w: failed job partial must be bool", ErrInvalidStateRecord)
		}
		if rawOuts, has := pm["outputs"]; has {
			outs, ok := rawOuts.([]any)
			if !ok || len(outs) > 256 {
				return fmt.Errorf("%w: failed job outputs must be array <= 256", ErrInvalidStateRecord)
			}
			for i, o := range outs {
				if err := validateJobOutputRefMap(o, i); err != nil {
					return err
				}
			}
		}
		return validateStructuredErrorMap(pm["error"])
	case "cancelled":
		if pVer < 2 {
			return fmt.Errorf("%w: cancelled job requires version >= 2", ErrInvalidStateRecord)
		}
		if err := checkStrictObjectKeys(pm,
			[]string{"job_id", "state", "version", "tool", "principal_hash", "created_at", "updated_at", "completed_at", "done", "total", "stage"},
			copyAllowed("started_at", "completed_at", "reason"),
			"JobRecordCancelled"); err != nil {
			return err
		}
		if rawR, has := pm["reason"]; has {
			if r, ok := rawR.(string); !ok || runeLen(r) < 1 || runeLen(r) > 256 {
				return fmt.Errorf("%w: cancelled job reason must be 1..256 codepoints", ErrInvalidStateRecord)
			}
		}
		return nil
	default:
		return fmt.Errorf("%w: unknown job state %q", ErrInvalidStateRecord, state)
	}
}

func validateArtifactPayload(pm map[string]any) error {
	allowed := map[string]struct{}{
		"artifact_id": {}, "bytes": {}, "media_type": {}, "refcount": {},
		"created_at": {}, "page_count": {}, "width_px": {}, "height_px": {},
	}
	if err := checkStrictObjectKeys(pm, []string{"artifact_id", "bytes", "media_type", "refcount", "created_at"}, allowed, "ArtifactRecord"); err != nil {
		return err
	}
	if aid, ok := pm["artifact_id"].(string); !ok || !reArtifactID.MatchString(aid) {
		return fmt.Errorf("%w: invalid artifact_id", ErrInvalidStateRecord)
	}
	if b, ok := asInt64Strict(pm["bytes"]); !ok || b < 0 {
		return fmt.Errorf("%w: invalid bytes", ErrInvalidStateRecord)
	}
	if mt, ok := pm["media_type"].(string); !ok || runeLen(mt) < 3 || runeLen(mt) > 128 {
		return fmt.Errorf("%w: invalid media_type", ErrInvalidStateRecord)
	}
	if rc, ok := asInt64Strict(pm["refcount"]); !ok || rc < 0 {
		return fmt.Errorf("%w: invalid refcount", ErrInvalidStateRecord)
	}
	if ts, ok := pm["created_at"].(string); !ok || ValidateTimestampRFC3339(ts) != nil {
		return fmt.Errorf("%w: invalid created_at", ErrInvalidStateRecord)
	}
	for _, dimKey := range []string{"page_count", "width_px", "height_px"} {
		if rawV, has := pm[dimKey]; has {
			if n, ok := asInt64Strict(rawV); !ok || n < 1 {
				return fmt.Errorf("%w: invalid %s (must be integer >= 1)", ErrInvalidStateRecord, dimKey)
			}
		}
	}
	return nil
}

func validateArtifactGrantPayload(pm map[string]any) error {
	allowed := map[string]struct{}{
		"artifact_id": {}, "principal_hash": {}, "bytes": {}, "media_type": {},
		"retention": {}, "pinned": {}, "created_at": {}, "expires_at": {},
		"lineage_parents": {}, "source_job_id": {}, "label": {},
		"preview_binding_hash": {}, "preview_binding": {},
	}
	if err := checkStrictObjectKeys(pm, []string{"artifact_id", "principal_hash", "bytes", "media_type", "retention", "created_at"}, allowed, "ArtifactGrantRecord"); err != nil {
		return err
	}
	if aid, ok := pm["artifact_id"].(string); !ok || !reArtifactID.MatchString(aid) {
		return fmt.Errorf("%w: invalid artifact_id", ErrInvalidStateRecord)
	}
	if ph, ok := pm["principal_hash"].(string); !ok || !rePrincipalHash.MatchString(ph) {
		return fmt.Errorf("%w: invalid principal_hash", ErrInvalidStateRecord)
	}
	if b, ok := asInt64Strict(pm["bytes"]); !ok || b < 0 {
		return fmt.Errorf("%w: invalid bytes", ErrInvalidStateRecord)
	}
	if mt, ok := pm["media_type"].(string); !ok || runeLen(mt) < 3 || runeLen(mt) > 128 {
		return fmt.Errorf("%w: invalid media_type", ErrInvalidStateRecord)
	}
	if ret, ok := pm["retention"].(string); !ok {
		return fmt.Errorf("%w: invalid retention", ErrInvalidStateRecord)
	} else if _, valid := validRetentions[ret]; !valid {
		return fmt.Errorf("%w: unknown retention %q", ErrInvalidStateRecord, ret)
	}
	if rawPin, has := pm["pinned"]; has {
		if _, ok := rawPin.(bool); !ok {
			return fmt.Errorf("%w: pinned must be bool", ErrInvalidStateRecord)
		}
	}
	ct, err := parseTimestampTime(fmt.Sprint(pm["created_at"]))
	if _, ok := pm["created_at"].(string); !ok || err != nil {
		return fmt.Errorf("%w: invalid created_at", ErrInvalidStateRecord)
	}
	if rawExp, has := pm["expires_at"]; has {
		es, ok := rawExp.(string)
		if !ok {
			return fmt.Errorf("%w: invalid expires_at", ErrInvalidStateRecord)
		}
		et, err := parseTimestampTime(es)
		if err != nil || et.Before(ct) {
			return fmt.Errorf("%w: invalid expires_at", ErrInvalidStateRecord)
		}
	}
	if rawLP, has := pm["lineage_parents"]; has {
		arr, ok := rawLP.([]any)
		if !ok || len(arr) > 256 {
			return fmt.Errorf("%w: lineage_parents must be array <= 256", ErrInvalidStateRecord)
		}
		for i, elem := range arr {
			if s, ok := elem.(string); !ok || !reArtifactID.MatchString(s) {
				return fmt.Errorf("%w: lineage_parents[%d] invalid ArtifactID", ErrInvalidStateRecord, i)
			}
		}
	}
	if rawSJ, has := pm["source_job_id"]; has {
		if sj, ok := rawSJ.(string); !ok || !reJobID.MatchString(sj) {
			return fmt.Errorf("%w: invalid source_job_id", ErrInvalidStateRecord)
		}
	}
	if rawLbl, has := pm["label"]; has {
		if lbl, ok := rawLbl.(string); !ok || !validateLabel(lbl) {
			return fmt.Errorf("%w: invalid label", ErrInvalidStateRecord)
		}
	}
	if rawPBH, has := pm["preview_binding_hash"]; has {
		if pbh, ok := rawPBH.(string); !ok || !reSHA256Hex.MatchString(pbh) {
			return fmt.Errorf("%w: invalid preview_binding_hash", ErrInvalidStateRecord)
		}
	}
	if rawPB, has := pm["preview_binding"]; has {
		pbm, ok := rawPB.(map[string]any)
		if !ok {
			return fmt.Errorf("%w: preview_binding must be object", ErrInvalidStateRecord)
		}
		pbBytes, err := CanonicalJSON(pbm)
		if err != nil {
			return fmt.Errorf("%w: preview_binding: %w", ErrInvalidStateRecord, err)
		}
		var sb StoredPreviewBinding
		if err := decodeStrictJSON(pbBytes, &sb); err != nil {
			return fmt.Errorf("%w: preview_binding: %w", ErrInvalidStateRecord, err)
		}
		if err := ValidateStoredPreviewBinding(sb); err != nil {
			return fmt.Errorf("%w: preview_binding: %w", ErrInvalidStateRecord, err)
		}
		if sb.PreviewArtifactID != pm["artifact_id"] {
			return fmt.Errorf("%w: preview_binding.preview_artifact_id != grant artifact_id", ErrInvalidStateRecord)
		}
		if pbh, ok := pm["preview_binding_hash"].(string); ok && pbh != sb.PreviewBindingHash {
			return fmt.Errorf("%w: preview_binding_hash mismatch with preview_binding", ErrInvalidStateRecord)
		}
	}
	return nil
}

func validateArtifactTombstonePayload(pm map[string]any) error {
	allowed := map[string]struct{}{
		"artifact_id": {}, "principal_hash": {}, "deleted_at": {}, "blob_unlinked": {}, "reason": {},
	}
	if err := checkStrictObjectKeys(pm, []string{"artifact_id", "principal_hash", "deleted_at", "blob_unlinked"}, allowed, "ArtifactTombstoneRecord"); err != nil {
		return err
	}
	if aid, ok := pm["artifact_id"].(string); !ok || !reArtifactID.MatchString(aid) {
		return fmt.Errorf("%w: invalid artifact_id", ErrInvalidStateRecord)
	}
	if ph, ok := pm["principal_hash"].(string); !ok || !rePrincipalHash.MatchString(ph) {
		return fmt.Errorf("%w: invalid principal_hash", ErrInvalidStateRecord)
	}
	if ts, ok := pm["deleted_at"].(string); !ok || ValidateTimestampRFC3339(ts) != nil {
		return fmt.Errorf("%w: invalid deleted_at", ErrInvalidStateRecord)
	}
	if _, ok := pm["blob_unlinked"].(bool); !ok {
		return fmt.Errorf("%w: blob_unlinked must be bool", ErrInvalidStateRecord)
	}
	if rawR, has := pm["reason"]; has {
		r, ok := rawR.(string)
		if !ok || (r != "explicit_delete" && r != "ttl_reap" && r != "preview_consumed" && r != "quota_gc") {
			return fmt.Errorf("%w: invalid tombstone reason %v", ErrInvalidStateRecord, rawR)
		}
	}
	return nil
}

func validateIdempotencyPayload(pm map[string]any) error {
	allowed := map[string]struct{}{
		"principal_hash": {}, "tool": {}, "idempotency_key": {}, "canonical_args_hash": {},
		"job_id": {}, "created_at": {}, "expires_at": {},
	}
	if err := checkStrictObjectKeys(pm, []string{"principal_hash", "tool", "idempotency_key", "canonical_args_hash", "job_id", "created_at", "expires_at"}, allowed, "IdempotencyRecord"); err != nil {
		return err
	}
	if ph, ok := pm["principal_hash"].(string); !ok || !rePrincipalHash.MatchString(ph) {
		return fmt.Errorf("%w: invalid principal_hash", ErrInvalidStateRecord)
	}
	if tool, ok := pm["tool"].(string); !ok {
		return fmt.Errorf("%w: invalid tool", ErrInvalidStateRecord)
	} else if _, isAsync := asyncTools[tool]; !isAsync {
		return fmt.Errorf("%w: invalid async tool %q", ErrInvalidStateRecord, tool)
	}
	if ik, ok := pm["idempotency_key"].(string); !ok || !reIdempotencyKey.MatchString(ik) {
		return fmt.Errorf("%w: invalid idempotency_key", ErrInvalidStateRecord)
	}
	if cah, ok := pm["canonical_args_hash"].(string); !ok || !reSHA256Hex.MatchString(cah) {
		return fmt.Errorf("%w: invalid canonical_args_hash", ErrInvalidStateRecord)
	}
	if jid, ok := pm["job_id"].(string); !ok || !reJobID.MatchString(jid) {
		return fmt.Errorf("%w: invalid job_id", ErrInvalidStateRecord)
	}
	cs, okC := pm["created_at"].(string)
	es, okE := pm["expires_at"].(string)
	if !okC || !okE {
		return fmt.Errorf("%w: created_at and expires_at must be strings", ErrInvalidStateRecord)
	}
	ct, err := parseTimestampTime(cs)
	if err != nil {
		return fmt.Errorf("%w: invalid created_at", ErrInvalidStateRecord)
	}
	et, err := parseTimestampTime(es)
	if err != nil || et.Before(ct) {
		return fmt.Errorf("%w: invalid expires_at (must be >= created_at)", ErrInvalidStateRecord)
	}
	return nil
}

// ValidateJobStatusOutput performs strict discriminated 5-branch validation of
// job_status.schema.json#/$defs/output (ListJobsOutput, SingleJobPending,
// SingleJobCompleted, SingleJobFailed, SingleJobCancelled), rejecting cross-branch
// field leakage and enforcing spill (>256KiB), progress, and review coherence (R4-6).
func ValidateJobStatusOutput(raw []byte) error {
	if err := checkStrictJSONRaw(raw); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidFrame, err)
	}
	if err := rejectNullsRecursive(raw, false, ""); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidFrame, err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidFrame, err)
	}
	// Branch 1: ListJobsOutput
	if rawJobs, isList := m["jobs"]; isList {
		if err := checkStrictObjectKeys(m, []string{"jobs"}, map[string]struct{}{
			"jobs": {}, "next_cursor": {}, "executed_on": {},
		}, "ListJobsOutput"); err != nil {
			return fmt.Errorf("%w: %w", ErrInvalidFrame, err)
		}
		if rawNC, has := m["next_cursor"]; has {
			if nc, ok := rawNC.(string); !ok || !reCursorToken.MatchString(nc) {
				return fmt.Errorf("%w: invalid next_cursor", ErrInvalidFrame)
			}
		}
		if rawEO, has := m["executed_on"]; has {
			if err := validateExecutedOnMap(rawEO); err != nil {
				return fmt.Errorf("%w: %w", ErrInvalidFrame, err)
			}
		}
		arr, ok := rawJobs.([]any)
		if !ok || len(arr) > 200 {
			return fmt.Errorf("%w: jobs must be array <= 200", ErrInvalidFrame)
		}
		itemAllowed := map[string]struct{}{
			"job_id": {}, "state": {}, "version": {}, "tool": {}, "recipe": {},
			"done": {}, "total": {}, "stage": {}, "partial": {},
			"needs_review": {}, "review_count": {}, "output_artifact_id": {},
			"created_at": {}, "updated_at": {},
		}
		itemReq := []string{"job_id", "state", "version", "tool", "done", "total", "stage", "partial", "needs_review", "review_count", "created_at", "updated_at"}
		for i, item := range arr {
			jm, ok := item.(map[string]any)
			if !ok {
				return fmt.Errorf("%w: jobs[%d] must be object", ErrInvalidFrame, i)
			}
			if err := checkStrictObjectKeys(jm, itemReq, itemAllowed, "JobListItem"); err != nil {
				return fmt.Errorf("%w: jobs[%d]: %w", ErrInvalidFrame, i, err)
			}
			if jid, ok := jm["job_id"].(string); !ok || !reJobID.MatchString(jid) {
				return fmt.Errorf("%w: jobs[%d] invalid job_id", ErrInvalidFrame, i)
			}
			st, ok := jm["state"].(string)
			if !ok || (st != "queued" && st != "working" && st != "completed" && st != "failed" && st != "cancelled") {
				return fmt.Errorf("%w: jobs[%d] invalid state", ErrInvalidFrame, i)
			}
			if v, ok := asInt64Strict(jm["version"]); !ok || v < 1 {
				return fmt.Errorf("%w: jobs[%d] invalid version", ErrInvalidFrame, i)
			}
			tool, ok := jm["tool"].(string)
			if !ok {
				return fmt.Errorf("%w: jobs[%d] invalid tool", ErrInvalidFrame, i)
			}
			if _, isAsync := asyncTools[tool]; !isAsync {
				return fmt.Errorf("%w: jobs[%d] non-async tool %q", ErrInvalidFrame, i, tool)
			}
			if err := validateRecipeCoherence(tool, jm); err != nil {
				return fmt.Errorf("%w: jobs[%d]: %w", ErrInvalidFrame, i, err)
			}
			done, okD := asInt64Strict(jm["done"])
			total, okT := asInt64Strict(jm["total"])
			if !okD || !okT || done < 0 || total < 0 || done > total || (st == "queued" && done != 0) {
				return fmt.Errorf("%w: jobs[%d] invalid done/total", ErrInvalidFrame, i)
			}
			if stg, ok := jm["stage"].(string); !ok || runeLen(stg) < 1 || runeLen(stg) > 64 {
				return fmt.Errorf("%w: jobs[%d] invalid stage", ErrInvalidFrame, i)
			}
			if _, ok := jm["partial"].(bool); !ok {
				return fmt.Errorf("%w: jobs[%d] partial must be bool", ErrInvalidFrame, i)
			}
			nr, okNR := jm["needs_review"].(bool)
			rc, okRC := asInt64Strict(jm["review_count"])
			if !okNR || !okRC || rc < 0 || nr != (rc > 0) {
				return fmt.Errorf("%w: jobs[%d] incoherent needs_review/review_count", ErrInvalidFrame, i)
			}
			if rawOA, has := jm["output_artifact_id"]; has {
				if oa, ok := rawOA.(string); !ok || !reArtifactID.MatchString(oa) {
					return fmt.Errorf("%w: jobs[%d] invalid output_artifact_id", ErrInvalidFrame, i)
				}
			}
			cs, okC := jm["created_at"].(string)
			us, okU := jm["updated_at"].(string)
			if !okC || !okU {
				return fmt.Errorf("%w: jobs[%d] invalid timestamps", ErrInvalidFrame, i)
			}
			ct, err := parseTimestampTime(cs)
			if err != nil {
				return fmt.Errorf("%w: jobs[%d] invalid created_at", ErrInvalidFrame, i)
			}
			ut, err := parseTimestampTime(us)
			if err != nil || ut.Before(ct) {
				return fmt.Errorf("%w: jobs[%d] invalid updated_at", ErrInvalidFrame, i)
			}
		}
		return nil
	}

	// Single-job discriminated branches (queued/working, completed, failed, cancelled)
	state, ok := m["state"].(string)
	if !ok {
		return fmt.Errorf("%w: job_status output missing state", ErrInvalidFrame)
	}
	jobID, okJID := m["job_id"].(string)
	if !okJID || !reJobID.MatchString(jobID) {
		return fmt.Errorf("%w: job_status invalid job_id", ErrInvalidFrame)
	}
	ver, okV := asInt64Strict(m["version"])
	if !okV || ver < 1 {
		return fmt.Errorf("%w: job_status invalid version", ErrInvalidFrame)
	}
	toolName, okTool := m["tool"].(string)
	if !okTool {
		return fmt.Errorf("%w: job_status missing tool", ErrInvalidFrame)
	}
	if _, isAsync := asyncTools[toolName]; !isAsync {
		return fmt.Errorf("%w: job_status tool %q must be AsyncToolName", ErrInvalidFrame, toolName)
	}
	if err := validateRecipeCoherence(toolName, m); err != nil {
		return err
	}
	if stg, ok := m["stage"].(string); !ok || runeLen(stg) < 1 || runeLen(stg) > 64 {
		return fmt.Errorf("%w: job_status invalid stage", ErrInvalidFrame)
	}
	if rawEO, has := m["executed_on"]; has {
		if err := validateExecutedOnMap(rawEO); err != nil {
			return fmt.Errorf("%w: %w", ErrInvalidFrame, err)
		}
	}
	done, okD := asInt64Strict(m["done"])
	total, okT := asInt64Strict(m["total"])
	if !okD || !okT || done < 0 || total < 0 || done > total {
		return fmt.Errorf("%w: job_status invalid done/total", ErrInvalidFrame)
	}

	switch state {
	case "queued", "working":
		if state == "queued" && done != 0 {
			return fmt.Errorf("%w: queued job_status requires done=0", ErrInvalidFrame)
		}
		if state == "working" && ver < 2 {
			return fmt.Errorf("%w: working job_status requires version >= 2", ErrInvalidFrame)
		}
		if err := checkStrictObjectKeys(m,
			[]string{"job_id", "state", "version", "tool", "done", "total", "stage"},
			map[string]struct{}{"job_id": {}, "state": {}, "version": {}, "tool": {}, "recipe": {}, "done": {}, "total": {}, "stage": {}, "executed_on": {}},
			"SingleJobPending"); err != nil {
			return fmt.Errorf("%w: %w", ErrInvalidFrame, err)
		}
		return nil
	case "completed":
		if ver < 2 {
			return fmt.Errorf("%w: completed job_status requires version >= 2", ErrInvalidFrame)
		}
		if err := checkStrictObjectKeys(m,
			[]string{"job_id", "state", "version", "tool", "done", "total", "stage", "partial", "needs_review", "review_count", "outputs", "review_items"},
			map[string]struct{}{
				"job_id": {}, "state": {}, "version": {}, "tool": {}, "recipe": {},
				"done": {}, "total": {}, "stage": {}, "partial": {},
				"output_artifact_id": {}, "manifest_artifact_id": {},
				"needs_review": {}, "review_count": {}, "outputs": {}, "review_items": {},
				"result": {}, "result_truncated": {}, "result_artifact_id": {},
				"truncation": {}, "executed_on": {},
			}, "SingleJobCompleted"); err != nil {
			return fmt.Errorf("%w: %w", ErrInvalidFrame, err)
		}
		partial, okP := m["partial"].(bool)
		if !okP {
			return fmt.Errorf("%w: completed job_status partial must be bool", ErrInvalidFrame)
		}
		if !partial && total > 0 && done != total {
			return fmt.Errorf("%w: non-partial completed job_status requires done == total", ErrInvalidFrame)
		}
		nr, okNR := m["needs_review"].(bool)
		rc, okRC := asInt64Strict(m["review_count"])
		ri, okRI := m["review_items"].([]any)
		if !okNR || !okRC || !okRI || rc < 0 || len(ri) > 256 {
			return fmt.Errorf("%w: completed job_status invalid review fields", ErrInvalidFrame)
		}
		for i, item := range ri {
			if err := validateReviewItemMap(item, i); err != nil {
				return fmt.Errorf("%w: %w", ErrInvalidFrame, err)
			}
		}
		if (len(ri) < 256 && rc != int64(len(ri))) || (len(ri) == 256 && rc < 256) || nr != (rc > 0) {
			return fmt.Errorf("%w: completed job_status incoherent needs_review/review_count/review_items", ErrInvalidFrame)
		}
		outs, okOuts := m["outputs"].([]any)
		if !okOuts || len(outs) > 256 {
			return fmt.Errorf("%w: completed job_status outputs must be array <= 256", ErrInvalidFrame)
		}
		for i, o := range outs {
			if err := validateJobOutputRefMap(o, i); err != nil {
				return fmt.Errorf("%w: %w", ErrInvalidFrame, err)
			}
		}
		for _, ak := range []string{"output_artifact_id", "manifest_artifact_id"} {
			if rawA, has := m[ak]; has {
				if a, ok := rawA.(string); !ok || !reArtifactID.MatchString(a) {
					return fmt.Errorf("%w: completed job_status invalid %s", ErrInvalidFrame, ak)
				}
			}
		}
		truncFlag := false
		if rawTF, hasTF := m["result_truncated"]; hasTF {
			b, ok := rawTF.(bool)
			if !ok {
				return fmt.Errorf("%w: result_truncated must be bool", ErrInvalidFrame)
			}
			truncFlag = b
		}
		rawRes, hasRes := m["result"]
		rawArt, hasArt := m["result_artifact_id"]
		rawTM, hasTM := m["truncation"]
		if truncFlag {
			if hasRes || !hasArt || !hasTM {
				return fmt.Errorf("%w: result_truncated=true requires result_artifact_id+truncation and forbids result", ErrInvalidFrame)
			}
			artID, ok := rawArt.(string)
			if !ok || !reArtifactID.MatchString(artID) {
				return fmt.Errorf("%w: invalid result_artifact_id", ErrInvalidFrame)
			}
			tmBytes, err := CanonicalJSON(rawTM)
			if err != nil {
				return err
			}
			var tm TruncationMeta
			if err := decodeStrictJSON(tmBytes, &tm); err != nil {
				return err
			}
			if err := tm.Validate(); err != nil {
				return err
			}
			if tm.Reason != "inline_result_budget" || tm.Unit != "bytes" || tm.ReturnedSize != 0 || tm.OriginalSize <= MaxInlineResultBytes || tm.ArtifactID != artID {
				return fmt.Errorf("%w: spill truncation incoherent with inline_result_budget cap or result_artifact_id", ErrInvalidFrame)
			}
			if err := validateCompletedParentResultCoherence(toolName, m, nil); err != nil {
				return err
			}
			return nil
		}
		if !hasRes || hasArt || hasTM {
			return fmt.Errorf("%w: non-truncated completed job_status requires result and forbids result_artifact_id/truncation", ErrInvalidFrame)
		}
		resObj, ok := rawRes.(map[string]any)
		if !ok {
			return fmt.Errorf("%w: completed job_status result must be object", ErrInvalidFrame)
		}
		if err := validateCompletedToolResultShape(toolName, jobID, resObj); err != nil {
			return fmt.Errorf("%w: %w", ErrInvalidFrame, err)
		}
		if err := validateCompletedParentResultCoherence(toolName, m, resObj); err != nil {
			return err
		}
		canonRes, err := CanonicalJSON(resObj)
		if err != nil {
			return err
		}
		if len(canonRes) > MaxInlineResultBytes {
			return fmt.Errorf("%w: %d > %d", ErrInlineResultTooLarge, len(canonRes), MaxInlineResultBytes)
		}
		return nil
	case "failed":
		if ver < 2 {
			return fmt.Errorf("%w: failed job_status requires version >= 2", ErrInvalidFrame)
		}
		if err := checkStrictObjectKeys(m,
			[]string{"job_id", "state", "version", "tool", "done", "total", "stage", "partial", "error"},
			map[string]struct{}{
				"job_id": {}, "state": {}, "version": {}, "tool": {}, "recipe": {},
				"done": {}, "total": {}, "stage": {}, "partial": {},
				"outputs": {}, "error": {}, "executed_on": {},
			}, "SingleJobFailed"); err != nil {
			return fmt.Errorf("%w: %w", ErrInvalidFrame, err)
		}
		if _, ok := m["partial"].(bool); !ok {
			return fmt.Errorf("%w: failed job_status partial must be bool", ErrInvalidFrame)
		}
		if rawOuts, has := m["outputs"]; has {
			outs, ok := rawOuts.([]any)
			if !ok || len(outs) > 256 {
				return fmt.Errorf("%w: failed job_status outputs must be array <= 256", ErrInvalidFrame)
			}
			for i, o := range outs {
				if err := validateJobOutputRefMap(o, i); err != nil {
					return fmt.Errorf("%w: %w", ErrInvalidFrame, err)
				}
			}
		}
		if err := validateStructuredErrorMap(m["error"]); err != nil {
			return fmt.Errorf("%w: %w", ErrInvalidFrame, err)
		}
		return nil
	case "cancelled":
		if ver < 2 {
			return fmt.Errorf("%w: cancelled job_status requires version >= 2", ErrInvalidFrame)
		}
		if err := checkStrictObjectKeys(m,
			[]string{"job_id", "state", "version", "tool", "done", "total", "stage"},
			map[string]struct{}{
				"job_id": {}, "state": {}, "version": {}, "tool": {}, "recipe": {},
				"done": {}, "total": {}, "stage": {}, "reason": {}, "executed_on": {},
			}, "SingleJobCancelled"); err != nil {
			return fmt.Errorf("%w: %w", ErrInvalidFrame, err)
		}
		if rawR, has := m["reason"]; has {
			if r, ok := rawR.(string); !ok || runeLen(r) < 1 || runeLen(r) > 256 {
				return fmt.Errorf("%w: cancelled job_status reason must be 1..256 codepoints", ErrInvalidFrame)
			}
		}
		return nil
	default:
		return fmt.Errorf("%w: unknown job_status state %q", ErrInvalidFrame, state)
	}
}

// toolDefaults holds schema-declared default values per MCP tool (M12).
var toolDefaults = map[string]map[string]any{
	"document_capabilities": {"include_models": true, "include_licenses": false},
	"document_inspect":      {},
	"document_find":         {"max_hits": 50},
	"document_search":       {"hidden_text_policy": "strip_and_flag", "limit": 20},
	"document_extract":      {"include": []any{"text"}, "format": "json", "hidden_text_policy": "strip_and_flag", "max_bytes": 131072},
	"document_render":       {"dpi": 150, "contact_sheet": false, "max_images": 4},
	"document_compare":      {},
	"form_inspect":          {"detect_flat_labels": false, "verify_signatures": true},
	"scan_process":          {"variants": []any{"archival_color"}, "dewarp": "auto", "dewarp_engine": "legacy", "assemble_pdf": true, "wait_ms": 0},
	"image_process":         {"preserve_icc": true, "wait_ms": 0},
	"image_stitch":          {"ordered": true, "engine": "constrained", "wait_ms": 0},
	"document_ocr":          {"languages": []any{"auto"}, "engine": "auto", "mode": "skip_text", "output_type": "pdfa-2b", "extract_kv": "none", "mask_card_digits": true, "wait_ms": 0},
	"document_transform":    {"dry_run": false, "wait_ms": 0},
	"form_fill":             {"appearance_strategy": "auto_cjk", "flatten": false, "allow_invalidate_signatures": false, "render_verify": true, "wait_ms": 0},
	"document_redact":       {"explicit_bboxes_only": false, "scope": "affected_pages", "dpi": 300, "re_ocr": true, "wait_ms": 0},
	"document_sanitize":     {"dry_run": false, "wait_ms": 0},
	"document_pipeline":     {"wait_ms": 0},
	"corpus_ingest":         {"ocr_as_needed": false, "time_budget_ms": 120000, "wait_ms": 0},
	"artifact_manage":       {"limit": 50},
	"job_status":            {"wait_ms": 0, "limit": 50},
	"job_cancel":            {},
}

func cloneDefaultVal(v any) any {
	switch tv := v.(type) {
	case []any:
		cp := make([]any, len(tv))
		for i, e := range tv {
			cp[i] = cloneDefaultVal(e)
		}
		return cp
	case map[string]any:
		cp := make(map[string]any, len(tv))
		for k, e := range tv {
			cp[k] = cloneDefaultVal(e)
		}
		return cp
	default:
		return v
	}
}

// rejectNestedNullsInArgs rejects explicit nulls everywhere except as
// FieldValue leaves inside a whitelisted form-field map reached through the
// exact-case, shape-aware state machine (R7): values:{field:null} and
// records:[{field:null}] are legitimate, while Values:{field:null},
// values:[{field:null}], records:{field:null}, and
// records:[[{field:null}]] are ordinary args and their nulls reject.
func rejectNestedNullsInArgs(tool, recipe string, state formScanState, node any) error {
	generic, _, err := genericizeTypedJSONValue(node)
	if err != nil {
		return err
	}
	switch tv := generic.(type) {
	case map[string]any:
		if state == scanStateFormFieldMap || state == scanStateFieldOverridesMap {
			// Form/field value maps explicitly allow null values per FieldValue schema.
			return nil
		}
		for k, v := range tv {
			if v == nil {
				return fmt.Errorf("%w: explicit null forbidden for non-nullable field %q", ErrInvalidFrame, k)
			}
			gv, _, err := genericizeTypedJSONValue(v)
			if err != nil {
				return err
			}
			childState, err := formChildState(tool, recipe, state, k, gv, false)
			if err != nil {
				return err
			}
			if err := rejectNestedNullsInArgs(tool, recipe, childState, gv); err != nil {
				return err
			}
		}
	case []any:
		for _, elem := range tv {
			if elem == nil {
				return fmt.Errorf("%w: explicit null forbidden in array", ErrInvalidFrame)
			}
			ge, _, err := genericizeTypedJSONValue(elem)
			if err != nil {
				return err
			}
			elemState := scanStateNormal
			if state == scanStateFormRecords {
				if _, ok := ge.(map[string]any); ok {
					elemState = scanStateFormFieldMap
				}
			}
			if err := rejectNestedNullsInArgs(tool, recipe, elemState, ge); err != nil {
				return err
			}
		}
	}
	return nil
}

// Nested schema defaults tables (exact parity with bundled input schemas & Python worker/proto.py).
var redactTargetDefaults = map[string]map[string]any{
	"text":  {"case_sensitive": false, "whole_word": false, "expand_pt": 3},
	"regex": {"case_sensitive": true, "expand_pt": 3},
	"pii":   {"expand_pt": 3},
	"bbox":  {"expand_pt": 3},
	"field": {"expand_pt": 3},
}

var imageProcessOpDefaults = map[string]map[string]any{
	"resize":           {"fit": "inside", "allow_upscale": false},
	"rotate":           {"expand": true},
	"thumbnail":        {"format": "jpeg", "quality": 85},
	"contact_sheet":    {"columns": 4, "thumb_max_edge": 320, "padding_px": 8, "include_labels": true},
	"phash":            {"algorithm": "phash", "hash_size": 8},
	"blur_region":      {"radius": 12, "method": "gaussian"},
	"strip_metadata":   {"keep_icc": true, "keep_orientation": false},
	"optimize_for_llm": {"max_edge": 1568, "max_bytes": 524288, "format": "jpeg", "quality": 82},
}

var documentTransformOpDefaults = map[string]map[string]any{
	"merge":        {"preserve_bookmarks": true},
	"resize":       {"scale_mode": "fit"},
	"watermark":    {"opacity": 0.25, "angle_deg": 45, "font_size_pt": 48, "position": "diagonal"},
	"bates":        {"prefix": "", "suffix": "", "start_number": 1, "digits": 6, "position": "bottom_right", "font_size_pt": 10},
	"n_up":         {"paper_size": "auto", "orientation": "auto", "margin_pt": 18},
	"booklet":      {"paper_size": "auto", "binding": "left"},
	"encrypt":      {"algorithm": "aes256", "allow_print": true, "allow_copy": false},
	"optimize":     {"profile": "lossless", "recompress_streams": true},
	"convert":      {"dpi": 150, "allow_ghostscript_fallback": false},
	"check_repair": {"repair": true, "strict": false},
}

var pipelineParamsDefaults = map[string]map[string]any{
	"receipt_archive":   {"output_type": "pdfa-2b", "dewarp": "auto", "dewarp_engine": "legacy", "extract_kv": true, "assemble_pdf": true, "contact_sheet": true, "mask_card_digits": true},
	"photo_scan":        {"dewarp": "auto", "dewarp_engine": "legacy", "assemble_pdf": true, "enhance_color": true, "contact_sheet": true},
	"searchable_pdf":    {"ocr_mode": "skip_text", "output_type": "pdfa-2b", "mask_card_digits": true},
	"tax_evidence_pack": {"detect_duplicates": true, "include_originals_index": true, "output_type": "pdfa-2b"},
	"publish_clean":     {"optimize_profile": "lossless", "linearize": true, "explicit_bboxes_only": false},
	"book_scan":         {"dewarp": "auto", "dewarp_engine": "legacy", "split_two_up": false, "detect_blank_pages": true, "output_type": "pdfa-2b"},
	"stitch_and_ocr":    {"stitch_mode": "long_receipt", "ordered": true, "stitch_engine": "constrained", "extract_kv": "receipt", "output_type": "pdfa-2b"},
	"form_fill_batch":   {"flatten": false, "allow_invalidate_signatures": false, "render_verify": true},
	"image_batch":       {"preserve_icc": true, "contact_sheet": false},
	"filing_proposal":   {"check_duplicates": true, "ocr_as_needed": true},
}

func applyDefaultsMap(m map[string]any, defs map[string]any) {
	for k, v := range defs {
		if _, has := m[k]; !has {
			m[k] = cloneDefaultVal(v)
		}
	}
}

func materializeRedactTargets(targets []any) {
	for _, item := range targets {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		kind, _ := m["kind"].(string)
		if defs, ok := redactTargetDefaults[kind]; ok {
			applyDefaultsMap(m, defs)
		}
	}
}

func materializeImageOps(ops []any) {
	for _, item := range ops {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		op, _ := m["op"].(string)
		if defs, ok := imageProcessOpDefaults[op]; ok {
			applyDefaultsMap(m, defs)
		}
	}
}

func materializeTransformOps(ops []any) {
	for _, item := range ops {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		op, _ := m["op"].(string)
		if defs, ok := documentTransformOpDefaults[op]; ok {
			applyDefaultsMap(m, defs)
		}
		if op == "bookmarks" {
			if bms, ok := m["bookmarks"].([]any); ok {
				for _, bm := range bms {
					if bmMap, ok := bm.(map[string]any); ok {
						if _, has := bmMap["level"]; !has {
							bmMap["level"] = 0
						}
					}
				}
			}
		} else if op == "page_labels" {
			if lbls, ok := m["labels"].([]any); ok {
				for _, lbl := range lbls {
					if lblMap, ok := lbl.(map[string]any); ok {
						if _, has := lblMap["start_number"]; !has {
							lblMap["start_number"] = 1
						}
					}
				}
			}
		}
	}
}

// NormalizeToolArgs is NOT a standalone validator: it materializes
// defaults and rejects explicit nulls only. It does not scan for inline
// secrets or host paths, does not enforce safety conditionals or closed
// unknown-key sets, and does not check the args size cap, so its success
// must never gate execution. Run ValidateWorkerArgs (or full frame
// validation) for the safety verdict; normalization is one step inside it.
//
// NormalizeToolArgs materializes all top-level and nested schema-declared defaults
// (including conditional document_extract format=='rows' -> include=['tables'],
// document_redact targets[], document_transform ops[], image_process ops[], and
// document_pipeline recipe params), rejects explicit null recursively, and is idempotent (M12/M4).
func NormalizeToolArgs(tool string, raw map[string]any) (map[string]any, error) {
	if err := checkMaxDepthValue(raw, MaxJSONDepth); err != nil {
		return nil, err
	}
	defs, ok := toolDefaults[tool]
	if !ok {
		return nil, fmt.Errorf("%w: unknown tool %q", ErrInvalidFrame, tool)
	}
	recipe := ""
	if tool == "document_pipeline" {
		if rawRecipe, present := raw["recipe"]; present {
			if generic, _, err := genericizeTypedJSONValue(rawRecipe); err == nil {
				recipe, _ = generic.(string)
			}
		}
	}
	if err := rejectNestedNullsInArgs(tool, recipe, scanStateRoot, raw); err != nil {
		return nil, err
	}
	out := make(map[string]any, len(raw)+len(defs))
	for k, v := range raw {
		out[k] = cloneDefaultVal(v)
	}
	for k, defVal := range defs {
		if _, present := out[k]; !present {
			// Conditional default for document_extract: format=='rows' defaults include to ['tables'].
			if tool == "document_extract" && k == "include" {
				if fmtVal, _ := out["format"].(string); fmtVal == "rows" {
					out["include"] = []any{"tables"}
					continue
				}
			}
			out[k] = cloneDefaultVal(defVal)
		}
	}
	switch tool {
	case "document_redact":
		if targets, ok := out["targets"].([]any); ok {
			materializeRedactTargets(targets)
		}
	case "image_process":
		if ops, ok := out["ops"].([]any); ok {
			materializeImageOps(ops)
		}
	case "document_transform":
		if ops, ok := out["ops"].([]any); ok {
			materializeTransformOps(ops)
		}
	case "document_pipeline":
		recipe, _ := out["recipe"].(string)
		// B3: absent params, empty {}, and explicit-defaults params MUST normalize identically
		// for every recipe with optional params (all recipes except form_fill_batch & image_batch).
		if _, hasParams := out["params"]; !hasParams {
			if recipe != "form_fill_batch" && recipe != "image_batch" {
				if _, known := pipelineParamsDefaults[recipe]; known {
					out["params"] = map[string]any{}
				}
			}
		}
		if params, ok := out["params"].(map[string]any); ok {
			if pdefs, ok := pipelineParamsDefaults[recipe]; ok {
				applyDefaultsMap(params, pdefs)
			}
			if recipe == "publish_clean" {
				if rt, ok := params["redact_targets"].([]any); ok {
					materializeRedactTargets(rt)
				}
			} else if recipe == "image_batch" {
				if ops, ok := params["ops"].([]any); ok {
					materializeImageOps(ops)
				}
			}
		}
	}
	return out, nil
}

type completedResultShape struct {
	required []string
	allowed  map[string]struct{}
}

func makeKeySet(keys ...string) map[string]struct{} {
	m := make(map[string]struct{}, len(keys))
	for _, k := range keys {
		m[k] = struct{}{}
	}
	return m
}

// asyncCompletedResultShapes mirrors each async tool's CompletedOutput required and
// allowed properties from schemas/v1/tools/<tool>.schema.json#/$defs/CompletedOutput (R4-6).
var asyncCompletedResultShapes = map[string]completedResultShape{
	"scan_process": {
		required: []string{"job_id", "state", "variant_artifact_ids", "review_count", "needs_review", "review_items", "confidence_summary"},
		allowed:  makeKeySet("confidence_summary", "executed_on", "job_id", "needs_review", "output_artifact_id", "review_count", "review_items", "state", "variant_artifact_ids"),
	},
	"image_process": {
		required: []string{"job_id", "state", "processed_count", "failed_count", "outputs"},
		allowed:  makeKeySet("executed_on", "failed_count", "job_id", "manifest_artifact_id", "outputs", "processed_count", "state"),
	},
	"image_stitch": {
		required: []string{"job_id", "state", "seam_count", "max_seam_error_px", "needs_review", "alignment_report"},
		allowed:  makeKeySet("alignment_report", "executed_on", "job_id", "max_seam_error_px", "needs_review", "output_artifact_id", "review_overlay_artifact_id", "seam_count", "state"),
	},
	"document_ocr": {
		required: []string{"job_id", "state", "pdfa_verdict", "confidence_summary", "needs_review", "sidecar_artifact_ids", "content_warning", "review_items"},
		allowed:  makeKeySet("confidence_summary", "content_warning", "executed_on", "extracted_fields", "job_id", "needs_review", "output_artifact_id", "pdfa_verdict", "review_items", "sidecar_artifact_ids", "state"),
	},
	"document_transform": {
		required: []string{"job_id", "state", "dry_run", "page_count_before", "page_count_after", "bytes_before", "bytes_after", "op_report"},
		allowed:  makeKeySet("bytes_after", "bytes_before", "dry_run", "executed_on", "exported_rel_path", "job_id", "op_report", "output_artifact_id", "page_count_after", "page_count_before", "state"),
	},
	"form_fill": {
		required: []string{"job_id", "state", "verify_passed", "filled_count", "missing_fields", "unmapped_glyphs", "needs_review", "warnings"},
		allowed:  makeKeySet("executed_on", "filled_count", "job_id", "missing_fields", "needs_review", "output_artifact_id", "state", "unflattened_artifact_id", "unmapped_glyphs", "verify_passed", "verify_render_artifact_id", "warnings"),
	},
	"document_redact": {
		required: []string{"job_id", "state", "mode", "redacted_regions", "verification_passed", "verification_report"},
		allowed:  makeKeySet("executed_on", "job_id", "mode", "output_artifact_id", "preview_artifact_id", "preview_binding_hash", "preview_deleted", "redacted_regions", "state", "verification_passed", "verification_report"),
	},
	"document_sanitize": {
		required: []string{"job_id", "state", "removed_counts", "remaining_warnings", "sanitize_note"},
		allowed:  makeKeySet("executed_on", "job_id", "output_artifact_id", "remaining_warnings", "removed_counts", "sanitize_note", "state"),
	},
	"document_pipeline": {
		required: []string{"job_id", "state", "recipe", "partial", "steps_done", "steps_total", "needs_review", "review_items", "content_warning"},
		allowed:  makeKeySet("contact_sheet_artifact_id", "content_warning", "executed_on", "job_id", "manifest_artifact_id", "needs_review", "output_artifact_id", "partial", "recipe", "review_items", "state", "steps_done", "steps_total"),
	},
	"corpus_ingest": {
		required: []string{"job_id", "state", "snapshot_id", "indexed_count", "skipped_count", "error_count", "corpus_coverage_pct", "unindexed_reasons"},
		allowed:  makeKeySet("corpus_coverage_pct", "error_count", "executed_on", "indexed_count", "job_id", "next_cursor", "skipped_count", "snapshot_id", "state", "unindexed_reasons"),
	},
}

// --- CompletedOutput inner-field validation (R5-2) ---
//
// validateCompletedToolResultShape validates every inner field of a
// completed job_status result against the originating tool's CompletedOutput
// schema semantics (types, enums, ranges, array item shapes, artifact-id
// patterns, and cross-field coherence), not only required/allowed keys.
// Hand-written per-tool validators are used instead of a runtime JSON Schema
// engine because this package is Go-stdlib-only at runtime (jsonschema-go is
// a test-only dependency) and worker/proto.py is likewise stdlib-only; the
// shared testdata vectors plus the schema-vs-shape drift tests keep the
// hand validators honest against schemas/v1/tools/*.schema.json.

var validPipelineRecipes = map[string]struct{}{
	"receipt_archive": {}, "photo_scan": {}, "searchable_pdf": {},
	"tax_evidence_pack": {}, "publish_clean": {}, "book_scan": {},
	"stitch_and_ocr": {}, "form_fill_batch": {}, "image_batch": {},
	"filing_proposal": {},
}

func resErr(ctx, field, msg string) error {
	return fmt.Errorf("%w: %s.%s %s", ErrInvalidFrame, ctx, field, msg)
}

func resBool(m map[string]any, ctx, field string) (bool, error) {
	v, ok := m[field].(bool)
	if !ok {
		return false, resErr(ctx, field, "must be bool")
	}
	return v, nil
}

func resOptBool(m map[string]any, ctx, field string) error {
	if raw, has := m[field]; has {
		if _, ok := raw.(bool); !ok {
			return resErr(ctx, field, "must be bool")
		}
	}
	return nil
}

func resInt(m map[string]any, ctx, field string, min, max int64) (int64, error) {
	v, ok := asInt64Strict(m[field])
	if !ok || v < min || v > max {
		return 0, resErr(ctx, field, fmt.Sprintf("must be integer in [%d,%d]", min, max))
	}
	return v, nil
}

func resOptInt(m map[string]any, ctx, field string, min, max int64) error {
	if _, has := m[field]; has {
		_, err := resInt(m, ctx, field, min, max)
		return err
	}
	return nil
}

func resNum(m map[string]any, ctx, field string, min, max float64) (float64, error) {
	v, err := asFiniteFloat(m[field])
	if err != nil || v < min || v > max {
		return 0, resErr(ctx, field, fmt.Sprintf("must be finite number in [%v,%v]", min, max))
	}
	return v, nil
}

func resOptNum(m map[string]any, ctx, field string, min, max float64) error {
	if _, has := m[field]; has {
		_, err := resNum(m, ctx, field, min, max)
		return err
	}
	return nil
}

func resEnum(m map[string]any, ctx, field string, allowed ...string) (string, error) {
	s, ok := m[field].(string)
	if !ok {
		return "", resErr(ctx, field, "must be string enum")
	}
	for _, a := range allowed {
		if s == a {
			return s, nil
		}
	}
	return "", resErr(ctx, field, fmt.Sprintf("invalid enum value %q", s))
}

func resStrLen(m map[string]any, ctx, field string, min, max int) (string, error) {
	s, ok := m[field].(string)
	if !ok || runeLen(s) < min || runeLen(s) > max {
		return "", resErr(ctx, field, fmt.Sprintf("must be string %d..%d codepoints", min, max))
	}
	return s, nil
}

func resOptStrLen(m map[string]any, ctx, field string, min, max int) error {
	if _, has := m[field]; has {
		_, err := resStrLen(m, ctx, field, min, max)
		return err
	}
	return nil
}

func resOptArtifactID(m map[string]any, ctx, field string) error {
	if raw, has := m[field]; has {
		if s, ok := raw.(string); !ok || !reArtifactID.MatchString(s) {
			return resErr(ctx, field, "must be ArtifactID")
		}
	}
	return nil
}

func resOptExecutedOn(m map[string]any, ctx string) error {
	if raw, has := m["executed_on"]; has {
		if err := validateExecutedOnMap(raw); err != nil {
			return resErr(ctx, "executed_on", "invalid")
		}
	}
	return nil
}

// resArtifactIDMap validates an enum-keyed ArtifactID map (variant/sidecar).
func resArtifactIDMap(m map[string]any, ctx, field string, allowedKeys map[string]struct{}) error {
	raw, ok := m[field].(map[string]any)
	if !ok {
		return resErr(ctx, field, "must be object")
	}
	for k, v := range raw {
		if _, ok := allowedKeys[k]; !ok {
			return resErr(ctx, field, fmt.Sprintf("unknown key %q", k))
		}
		if s, ok := v.(string); !ok || !reArtifactID.MatchString(s) {
			return resErr(ctx, field, fmt.Sprintf("[%q] must be ArtifactID", k))
		}
	}
	return nil
}

// resEnumIntMap validates an enum-keyed non-negative integer map and returns
// the sum of its values (removed_counts / unindexed_reasons).
func resEnumIntMap(m map[string]any, ctx, field string, allowedKeys map[string]struct{}) (int64, error) {
	raw, ok := m[field].(map[string]any)
	if !ok {
		return 0, resErr(ctx, field, "must be object")
	}
	var sum int64
	for k, v := range raw {
		if _, ok := allowedKeys[k]; !ok {
			return 0, resErr(ctx, field, fmt.Sprintf("unknown key %q", k))
		}
		n, ok := asInt64Strict(v)
		if !ok || n < 0 {
			return 0, resErr(ctx, field, fmt.Sprintf("[%q] must be integer >= 0", k))
		}
		sum += n
	}
	return sum, nil
}

// resReviewItems validates review_items (<=256 ReviewItem) and returns count.
func resReviewItems(m map[string]any, ctx string) (int, error) {
	arr, ok := m["review_items"].([]any)
	if !ok || len(arr) > 256 {
		return 0, resErr(ctx, "review_items", "must be array <= 256")
	}
	for i, item := range arr {
		if err := validateReviewItemMap(item, i); err != nil {
			return 0, fmt.Errorf("%w: %s.review_items[%d] invalid: %w", ErrInvalidFrame, ctx, i, err)
		}
	}
	return len(arr), nil
}

// resWarningsList validates a WarningsList field (<=64 unique 1..512 strings).
func resWarningsList(m map[string]any, ctx, field string) error {
	arr, ok := m[field].([]any)
	if !ok {
		return resErr(ctx, field, "must be array")
	}
	strs := make([]string, len(arr))
	for i, e := range arr {
		s, ok := e.(string)
		if !ok {
			return resErr(ctx, field, fmt.Sprintf("[%d] must be string", i))
		}
		strs[i] = s
	}
	if err := validateWarnings(strs); err != nil {
		return resErr(ctx, field, "invalid WarningsList")
	}
	return nil
}

// resStringArray validates an array of strings with per-item max length.
func resStringArray(m map[string]any, ctx, field string, maxItems, maxLen int) error {
	arr, ok := m[field].([]any)
	if !ok || len(arr) > maxItems {
		return resErr(ctx, field, fmt.Sprintf("must be array <= %d", maxItems))
	}
	for i, e := range arr {
		if s, ok := e.(string); !ok || runeLen(s) > maxLen {
			return resErr(ctx, field, fmt.Sprintf("[%d] must be string <= %d codepoints", i, maxLen))
		}
	}
	return nil
}

func resContentWarning(m map[string]any, ctx string) error {
	if s, ok := m["content_warning"].(string); !ok || s != "untrusted_document_text" {
		return resErr(ctx, "content_warning", "must be 'untrusted_document_text'")
	}
	return nil
}

func validateScanCompleted(m map[string]any) error {
	ctx := "scan_process.CompletedOutput"
	if err := resOptArtifactID(m, ctx, "output_artifact_id"); err != nil {
		return err
	}
	if err := resArtifactIDMap(m, ctx, "variant_artifact_ids",
		makeKeySet("archival_color", "enhanced_gray", "bw_sauvola", "rectified_raw")); err != nil {
		return err
	}
	rc, err := resInt(m, ctx, "review_count", 0, math.MaxInt64)
	if err != nil {
		return err
	}
	nr, err := resBool(m, ctx, "needs_review")
	if err != nil {
		return err
	}
	n, err := resReviewItems(m, ctx)
	if err != nil {
		return err
	}
	if (n < 256 && rc != int64(n)) || (n == 256 && rc < 256) || nr != (rc > 0) {
		return resErr(ctx, "review_count", "incoherent with needs_review/review_items")
	}
	return resOptExecutedOn(m, ctx)
}

func validateImageProcessCompleted(m map[string]any) error {
	ctx := "image_process.CompletedOutput"
	processed, err := resInt(m, ctx, "processed_count", 0, math.MaxInt64)
	if err != nil {
		return err
	}
	failed, err := resInt(m, ctx, "failed_count", 0, math.MaxInt64)
	if err != nil {
		return err
	}
	if err := resOptArtifactID(m, ctx, "manifest_artifact_id"); err != nil {
		return err
	}
	outs, ok := m["outputs"].([]any)
	if !ok || len(outs) > 100 {
		return resErr(ctx, "outputs", "must be array <= 100")
	}
	var okCount, failCount int64
	seenIdx := map[int64]struct{}{}
	for i, raw := range outs {
		item, ok := raw.(map[string]any)
		if !ok {
			return resErr(ctx, "outputs", fmt.Sprintf("[%d] must be object", i))
		}
		ictx := fmt.Sprintf("%s.outputs[%d]", ctx, i)
		if err := checkStrictObjectKeys(item,
			[]string{"source_index", "source_artifact_id", "ok"},
			makeKeySet("source_index", "source_artifact_id", "ok", "output_artifact_id",
				"media_type", "width_px", "height_px", "bytes", "phash", "error"),
			"ImageOutputItem"); err != nil {
			return err
		}
		idx, err := resInt(item, ictx, "source_index", 0, math.MaxInt64)
		if err != nil {
			return err
		}
		if _, dup := seenIdx[idx]; dup {
			return resErr(ictx, "source_index", "duplicate")
		}
		seenIdx[idx] = struct{}{}
		if s, ok := item["source_artifact_id"].(string); !ok || !reArtifactID.MatchString(s) {
			return resErr(ictx, "source_artifact_id", "must be ArtifactID")
		}
		okFlag, err := resBool(item, ictx, "ok")
		if err != nil {
			return err
		}
		if err := resOptArtifactID(item, ictx, "output_artifact_id"); err != nil {
			return err
		}
		if err := resOptStrLen(item, ictx, "media_type", 3, 128); err != nil {
			return err
		}
		if err := resOptInt(item, ictx, "width_px", 1, math.MaxInt64); err != nil {
			return err
		}
		if err := resOptInt(item, ictx, "height_px", 1, math.MaxInt64); err != nil {
			return err
		}
		if err := resOptInt(item, ictx, "bytes", 0, math.MaxInt64); err != nil {
			return err
		}
		if rawPh, has := item["phash"]; has {
			if s, ok := rawPh.(string); !ok || !rePhash.MatchString(s) {
				return resErr(ictx, "phash", "must be 16..64 lowercase hex")
			}
		}
		if rawErr, has := item["error"]; has {
			if err := validateStructuredErrorMap(rawErr); err != nil {
				return resErr(ictx, "error", "invalid StructuredError")
			}
		}
		if okFlag {
			okCount++
			if _, has := item["output_artifact_id"]; !has {
				return resErr(ictx, "output_artifact_id", "required when ok=true")
			}
		} else {
			failCount++
			if _, has := item["error"]; !has {
				return resErr(ictx, "error", "required when ok=false")
			}
		}
	}
	if processed != okCount || failed != failCount {
		return resErr(ctx, "processed_count", "incoherent with outputs ok/failed counts")
	}
	return resOptExecutedOn(m, ctx)
}

func validateImageStitchCompleted(m map[string]any) error {
	ctx := "image_stitch.CompletedOutput"
	if err := resOptArtifactID(m, ctx, "output_artifact_id"); err != nil {
		return err
	}
	if err := resOptArtifactID(m, ctx, "review_overlay_artifact_id"); err != nil {
		return err
	}
	seamCount, err := resInt(m, ctx, "seam_count", 0, math.MaxInt64)
	if err != nil {
		return err
	}
	maxErr, err := resNum(m, ctx, "max_seam_error_px", 0, math.MaxFloat64)
	if err != nil {
		return err
	}
	if _, err := resBool(m, ctx, "needs_review"); err != nil {
		return err
	}
	rep, ok := m["alignment_report"].(map[string]any)
	if !ok {
		return resErr(ctx, "alignment_report", "must be object")
	}
	rctx := ctx + ".alignment_report"
	if err := checkStrictObjectKeys(rep,
		[]string{"engine_used", "output_width_px", "output_height_px", "pairs"},
		makeKeySet("engine_used", "output_width_px", "output_height_px", "pairs", "warnings"),
		"AlignmentReport"); err != nil {
		return err
	}
	if _, err := resEnum(rep, rctx, "engine_used", "constrained", "opencv_scans"); err != nil {
		return err
	}
	if _, err := resInt(rep, rctx, "output_width_px", 1, 100000); err != nil {
		return err
	}
	if _, err := resInt(rep, rctx, "output_height_px", 1, 100000); err != nil {
		return err
	}
	if _, has := rep["warnings"]; has {
		if err := resWarningsList(rep, rctx, "warnings"); err != nil {
			return err
		}
	}
	pairs, ok := rep["pairs"].([]any)
	if !ok || len(pairs) > 20 {
		return resErr(rctx, "pairs", "must be array <= 20")
	}
	for i, raw := range pairs {
		pair, ok := raw.(map[string]any)
		if !ok {
			return resErr(rctx, "pairs", fmt.Sprintf("[%d] must be object", i))
		}
		pctx := fmt.Sprintf("%s.pairs[%d]", rctx, i)
		if err := checkStrictObjectKeys(pair,
			[]string{"pair_index", "inlier_ratio", "seam_error_px", "accepted"},
			makeKeySet("pair_index", "inlier_ratio", "seam_error_px", "overlap_px", "accepted"),
			"SeamPairReport"); err != nil {
			return err
		}
		if _, err := resInt(pair, pctx, "pair_index", 0, math.MaxInt64); err != nil {
			return err
		}
		if _, err := resNum(pair, pctx, "inlier_ratio", 0, 1); err != nil {
			return err
		}
		se, err := resNum(pair, pctx, "seam_error_px", 0, math.MaxFloat64)
		if err != nil {
			return err
		}
		if se > maxErr+1e-9 {
			return resErr(ctx, "max_seam_error_px", "below a pair seam_error_px")
		}
		if err := resOptInt(pair, pctx, "overlap_px", 0, math.MaxInt64); err != nil {
			return err
		}
		if _, err := resBool(pair, pctx, "accepted"); err != nil {
			return err
		}
	}
	if seamCount != int64(len(pairs)) {
		return resErr(ctx, "seam_count", "incoherent with alignment_report.pairs length")
	}
	if len(pairs) == 0 && maxErr != 0 {
		return resErr(ctx, "max_seam_error_px", "must be 0 with no pairs")
	}
	return resOptExecutedOn(m, ctx)
}

func validateExtractedReceiptFields(raw any, ctx string) error {
	m, ok := raw.(map[string]any)
	if !ok {
		return resErr(ctx, "extracted_fields", "must be object")
	}
	ectx := ctx + ".extracted_fields"
	if err := checkStrictObjectKeys(m, nil,
		makeKeySet("merchant", "date", "currency", "subtotal", "tax_total",
			"tax_8_pct", "tax_10_pct", "total", "arithmetic_ok",
			"masked_payment_hint", "line_items"),
		"ExtractedReceiptFields"); err != nil {
		return err
	}
	if err := resOptStrLen(m, ectx, "merchant", 0, 256); err != nil {
		return err
	}
	if rawDate, has := m["date"]; has {
		s, ok := rawDate.(string)
		if !ok || !validDateYMD(s) {
			return resErr(ectx, "date", "must be valid YYYY-MM-DD date")
		}
	}
	if rawCur, has := m["currency"]; has {
		if s, ok := rawCur.(string); !ok || !reCurrencyISO4217.MatchString(s) {
			return resErr(ectx, "currency", "must be uppercase ISO 4217 code")
		}
	}
	for _, f := range []string{"subtotal", "tax_total", "tax_8_pct", "tax_10_pct", "total"} {
		if err := resOptNum(m, ectx, f, -math.MaxFloat64, math.MaxFloat64); err != nil {
			return err
		}
	}
	if err := resOptBool(m, ectx, "arithmetic_ok"); err != nil {
		return err
	}
	if err := resOptStrLen(m, ectx, "masked_payment_hint", 0, 64); err != nil {
		return err
	}
	if rawItems, has := m["line_items"]; has {
		items, ok := rawItems.([]any)
		if !ok || len(items) > 200 {
			return resErr(ectx, "line_items", "must be array <= 200")
		}
		for i, rawItem := range items {
			item, ok := rawItem.(map[string]any)
			if !ok {
				return resErr(ectx, "line_items", fmt.Sprintf("[%d] must be object", i))
			}
			ictx := fmt.Sprintf("%s.line_items[%d]", ectx, i)
			if err := checkStrictObjectKeys(item, []string{"description"},
				makeKeySet("description", "quantity", "unit_price", "amount", "tax_rate_pct"),
				"ReceiptLineItem"); err != nil {
				return err
			}
			if _, err := resStrLen(item, ictx, "description", 0, 256); err != nil {
				return err
			}
			for _, f := range []string{"quantity", "unit_price", "amount"} {
				if err := resOptNum(item, ictx, f, -math.MaxFloat64, math.MaxFloat64); err != nil {
					return err
				}
			}
			if err := resOptNum(item, ictx, "tax_rate_pct", 0, 100); err != nil {
				return err
			}
		}
	}
	return nil
}

// validDateYMD mirrors envelope DateYMD (Gregorian YYYY-MM-DD, years
// 0001..9999, exact leap-year Feb 29).
func validDateYMD(s string) bool {
	if len(s) != 10 || s[4] != '-' || s[7] != '-' {
		return false
	}
	for i, c := range s {
		if i == 4 || i == 7 {
			continue
		}
		if c < '0' || c > '9' {
			return false
		}
	}
	year, _ := strconv.Atoi(s[0:4])
	if year < 1 {
		return false
	}
	_, err := time.Parse("2006-01-02", s)
	return err == nil
}

func validateOCRCompleted(m map[string]any) error {
	ctx := "document_ocr.CompletedOutput"
	if err := resOptArtifactID(m, ctx, "output_artifact_id"); err != nil {
		return err
	}
	if _, err := resEnum(m, ctx, "pdfa_verdict", "pass", "fail", "not_checked", "not_requested"); err != nil {
		return err
	}
	nr, err := resBool(m, ctx, "needs_review")
	if err != nil {
		return err
	}
	if err := resArtifactIDMap(m, ctx, "sidecar_artifact_ids",
		makeKeySet("txt", "json", "hocr", "alto", "tsv")); err != nil {
		return err
	}
	if rawEF, has := m["extracted_fields"]; has {
		if err := validateExtractedReceiptFields(rawEF, ctx); err != nil {
			return err
		}
	}
	if err := resContentWarning(m, ctx); err != nil {
		return err
	}
	n, err := resReviewItems(m, ctx)
	if err != nil {
		return err
	}
	if nr != (n > 0) {
		return resErr(ctx, "needs_review", "incoherent with review_items")
	}
	return resOptExecutedOn(m, ctx)
}

func validateTransformCompleted(m map[string]any) error {
	ctx := "document_transform.CompletedOutput"
	dryRun, err := resBool(m, ctx, "dry_run")
	if err != nil {
		return err
	}
	if err := resOptArtifactID(m, ctx, "output_artifact_id"); err != nil {
		return err
	}
	if rawPath, has := m["exported_rel_path"]; has {
		if s, ok := rawPath.(string); !ok || ValidateExportedRelPath(s) != nil {
			return resErr(ctx, "exported_rel_path", "invalid")
		}
	}
	for _, f := range []string{"page_count_before", "page_count_after", "bytes_before", "bytes_after"} {
		if _, err := resInt(m, ctx, f, 0, math.MaxInt64); err != nil {
			return err
		}
	}
	if dryRun {
		if _, has := m["output_artifact_id"]; has {
			return resErr(ctx, "output_artifact_id", "forbidden when dry_run=true")
		}
		if _, has := m["exported_rel_path"]; has {
			return resErr(ctx, "exported_rel_path", "forbidden when dry_run=true")
		}
	}
	rep, ok := m["op_report"].([]any)
	if !ok || len(rep) > 32 {
		return resErr(ctx, "op_report", "must be array <= 32")
	}
	seenIdx := map[int64]struct{}{}
	for i, raw := range rep {
		item, ok := raw.(map[string]any)
		if !ok {
			return resErr(ctx, "op_report", fmt.Sprintf("[%d] must be object", i))
		}
		ictx := fmt.Sprintf("%s.op_report[%d]", ctx, i)
		if err := checkStrictObjectKeys(item, []string{"index", "op", "status"},
			makeKeySet("index", "op", "status", "pages_affected", "note"),
			"OpReportEntry"); err != nil {
			return err
		}
		idx, err := resInt(item, ictx, "index", 0, math.MaxInt64)
		if err != nil {
			return err
		}
		if _, dup := seenIdx[idx]; dup {
			return resErr(ictx, "index", "duplicate")
		}
		seenIdx[idx] = struct{}{}
		if _, err := resStrLen(item, ictx, "op", 1, 64); err != nil {
			return err
		}
		status, err := resEnum(item, ictx, "status", "applied", "dry_run", "skipped")
		if err != nil {
			return err
		}
		if dryRun && status == "applied" {
			return resErr(ictx, "status", "applied forbidden when dry_run=true")
		}
		if err := resOptInt(item, ictx, "pages_affected", 0, math.MaxInt64); err != nil {
			return err
		}
		if err := resOptStrLen(item, ictx, "note", 0, 512); err != nil {
			return err
		}
	}
	return resOptExecutedOn(m, ctx)
}

func validateFormFillCompleted(m map[string]any) error {
	ctx := "form_fill.CompletedOutput"
	for _, f := range []string{"output_artifact_id", "unflattened_artifact_id", "verify_render_artifact_id"} {
		if err := resOptArtifactID(m, ctx, f); err != nil {
			return err
		}
	}
	if _, err := resBool(m, ctx, "verify_passed"); err != nil {
		return err
	}
	if _, err := resInt(m, ctx, "filled_count", 0, math.MaxInt64); err != nil {
		return err
	}
	if err := resStringArray(m, ctx, "missing_fields", 500, 256); err != nil {
		return err
	}
	if err := resStringArray(m, ctx, "unmapped_glyphs", 256, 32); err != nil {
		return err
	}
	if _, err := resBool(m, ctx, "needs_review"); err != nil {
		return err
	}
	if err := resWarningsList(m, ctx, "warnings"); err != nil {
		return err
	}
	return resOptExecutedOn(m, ctx)
}

func validateRedactCompleted(m map[string]any) error {
	ctx := "document_redact.CompletedOutput"
	mode, err := resEnum(m, ctx, "mode", "preview", "apply")
	if err != nil {
		return err
	}
	for _, f := range []string{"output_artifact_id", "preview_artifact_id"} {
		if err := resOptArtifactID(m, ctx, f); err != nil {
			return err
		}
	}
	if rawHash, has := m["preview_binding_hash"]; has {
		if s, ok := rawHash.(string); !ok || !reSHA256Hex.MatchString(s) {
			return resErr(ctx, "preview_binding_hash", "must be SHA-256 hex")
		}
	}
	if err := resOptBool(m, ctx, "preview_deleted"); err != nil {
		return err
	}
	if _, err := resInt(m, ctx, "redacted_regions", 0, math.MaxInt64); err != nil {
		return err
	}
	verified, err := resBool(m, ctx, "verification_passed")
	if err != nil {
		return err
	}
	// Schema allOf coherence: apply requires output + verification_passed;
	// preview requires preview artifact + binding hash.
	if mode == "apply" {
		if _, has := m["output_artifact_id"]; !has {
			return resErr(ctx, "output_artifact_id", "required when mode=apply")
		}
		if !verified {
			return resErr(ctx, "verification_passed", "must be true when mode=apply")
		}
	} else {
		if _, has := m["preview_artifact_id"]; !has {
			return resErr(ctx, "preview_artifact_id", "required when mode=preview")
		}
		if _, has := m["preview_binding_hash"]; !has {
			return resErr(ctx, "preview_binding_hash", "required when mode=preview")
		}
	}
	rep, ok := m["verification_report"].(map[string]any)
	if !ok {
		return resErr(ctx, "verification_report", "must be object")
	}
	rctx := ctx + ".verification_report"
	if err := checkStrictObjectKeys(rep,
		[]string{"channels_checked", "residue_count", "detector_rerun_hits", "mask_uniform", "outside_ssim_min"},
		makeKeySet("channels_checked", "residue_count", "detector_rerun_hits", "mask_uniform", "outside_ssim_min", "affected_pages"),
		"VerificationReport"); err != nil {
		return err
	}
	channels, ok := rep["channels_checked"].([]any)
	if !ok || len(channels) > 16 {
		return resErr(rctx, "channels_checked", "must be array <= 16")
	}
	validChannels := makeKeySet("body_text", "split_tj", "ocr_layer", "info_dict",
		"xmp_metadata", "outlines", "embedded_files", "annotations",
		"acroform_values", "thumbnails", "incremental_history")
	seenCh := map[string]struct{}{}
	for i, rawCh := range channels {
		s, ok := rawCh.(string)
		if !ok {
			return resErr(rctx, "channels_checked", fmt.Sprintf("[%d] must be string enum", i))
		}
		if _, ok := validChannels[s]; !ok {
			return resErr(rctx, "channels_checked", fmt.Sprintf("[%d] invalid channel %q", i, s))
		}
		if _, dup := seenCh[s]; dup {
			return resErr(rctx, "channels_checked", fmt.Sprintf("duplicate channel %q", s))
		}
		seenCh[s] = struct{}{}
	}
	residue, err := resInt(rep, rctx, "residue_count", 0, math.MaxInt64)
	if err != nil {
		return err
	}
	hits, err := resInt(rep, rctx, "detector_rerun_hits", 0, math.MaxInt64)
	if err != nil {
		return err
	}
	maskUniform, err := resBool(rep, rctx, "mask_uniform")
	if err != nil {
		return err
	}
	if _, err := resNum(rep, rctx, "outside_ssim_min", 0, 1); err != nil {
		return err
	}
	if rawPages, has := rep["affected_pages"]; has {
		pages, ok := rawPages.([]any)
		if !ok || len(pages) > 2000 {
			return resErr(rctx, "affected_pages", "must be array <= 2000")
		}
		for i, rawPg := range pages {
			if pg, ok := asInt64Strict(rawPg); !ok || pg < 1 || pg > 1000000 {
				return resErr(rctx, "affected_pages", fmt.Sprintf("[%d] must be page number 1..1000000", i))
			}
		}
	}
	if verified && (residue != 0 || hits != 0 || !maskUniform) {
		return resErr(ctx, "verification_passed",
			"incoherent with verification_report residue/hits/mask_uniform")
	}
	return resOptExecutedOn(m, ctx)
}

func validateSanitizeCompleted(m map[string]any) error {
	ctx := "document_sanitize.CompletedOutput"
	if err := resOptArtifactID(m, ctx, "output_artifact_id"); err != nil {
		return err
	}
	if _, err := resEnumIntMap(m, ctx, "removed_counts",
		makeKeySet("javascript", "openaction", "metadata", "xmp", "attachments",
			"embedded_files", "annotations", "thumbnails", "outlines",
			"acroform", "hidden_layers")); err != nil {
		return err
	}
	if err := resWarningsList(m, ctx, "remaining_warnings"); err != nil {
		return err
	}
	if s, ok := m["sanitize_note"].(string); !ok || s != "sanitize_is_not_redaction" {
		return resErr(ctx, "sanitize_note", "must be 'sanitize_is_not_redaction'")
	}
	return resOptExecutedOn(m, ctx)
}

func validatePipelineCompleted(m map[string]any) error {
	ctx := "document_pipeline.CompletedOutput"
	recipe, ok := m["recipe"].(string)
	if !ok {
		return resErr(ctx, "recipe", "must be string recipe enum")
	}
	if _, ok := validPipelineRecipes[recipe]; !ok {
		return resErr(ctx, "recipe", fmt.Sprintf("invalid recipe %q", recipe))
	}
	if _, err := resBool(m, ctx, "partial"); err != nil {
		return err
	}
	for _, f := range []string{"output_artifact_id", "manifest_artifact_id", "contact_sheet_artifact_id"} {
		if err := resOptArtifactID(m, ctx, f); err != nil {
			return err
		}
	}
	done, err := resInt(m, ctx, "steps_done", 0, math.MaxInt64)
	if err != nil {
		return err
	}
	total, err := resInt(m, ctx, "steps_total", 0, math.MaxInt64)
	if err != nil {
		return err
	}
	if done > total {
		return resErr(ctx, "steps_done", "exceeds steps_total")
	}
	nr, err := resBool(m, ctx, "needs_review")
	if err != nil {
		return err
	}
	n, err := resReviewItems(m, ctx)
	if err != nil {
		return err
	}
	if nr != (n > 0) {
		return resErr(ctx, "needs_review", "incoherent with review_items")
	}
	if err := resContentWarning(m, ctx); err != nil {
		return err
	}
	return resOptExecutedOn(m, ctx)
}

func validateCorpusCompleted(m map[string]any) error {
	ctx := "corpus_ingest.CompletedOutput"
	if s, ok := m["snapshot_id"].(string); !ok || !reSnapshotID.MatchString(s) {
		return resErr(ctx, "snapshot_id", "must be SnapshotID")
	}
	if _, err := resInt(m, ctx, "indexed_count", 0, math.MaxInt64); err != nil {
		return err
	}
	skipped, err := resInt(m, ctx, "skipped_count", 0, math.MaxInt64)
	if err != nil {
		return err
	}
	if _, err := resInt(m, ctx, "error_count", 0, math.MaxInt64); err != nil {
		return err
	}
	if _, err := resNum(m, ctx, "corpus_coverage_pct", 0, 100); err != nil {
		return err
	}
	sum, err := resEnumIntMap(m, ctx, "unindexed_reasons",
		makeKeySet("encrypted", "unsupported_format", "scanned_no_ocr", "corrupt",
			"budget_exhausted", "duplicate", "size_limit"))
	if err != nil {
		return err
	}
	if sum != skipped {
		return resErr(ctx, "skipped_count", "incoherent with unindexed_reasons sum")
	}
	if rawCursor, has := m["next_cursor"]; has {
		if s, ok := rawCursor.(string); !ok || runeLen(s) < 5 || runeLen(s) > 4096 || !reCursorToken.MatchString(s) {
			return resErr(ctx, "next_cursor", "must be CursorToken")
		}
	}
	return resOptExecutedOn(m, ctx)
}

func validateCompletedToolResultShape(toolName, parentJobID string, resObj map[string]any) error {
	shape, ok := asyncCompletedResultShapes[toolName]
	if !ok {
		return fmt.Errorf("unknown async tool %q for completed job_status result", toolName)
	}
	if err := checkStrictObjectKeys(resObj, shape.required, shape.allowed, toolName+".CompletedOutput"); err != nil {
		return err
	}
	if s, ok := resObj["state"].(string); !ok || s != "completed" {
		return fmt.Errorf("completed job_status result.state must be 'completed'")
	}
	if jid, ok := resObj["job_id"].(string); !ok || jid != parentJobID {
		return fmt.Errorf("completed job_status result.job_id must match parent job_id")
	}
	if cs, hasCS := resObj["confidence_summary"]; hasCS {
		if err := ValidateConfidenceSummary(cs); err != nil {
			return err
		}
	}
	// Inner-field validation per originating tool (R5-2).
	switch toolName {
	case "scan_process":
		return validateScanCompleted(resObj)
	case "image_process":
		return validateImageProcessCompleted(resObj)
	case "image_stitch":
		return validateImageStitchCompleted(resObj)
	case "document_ocr":
		return validateOCRCompleted(resObj)
	case "document_transform":
		return validateTransformCompleted(resObj)
	case "form_fill":
		return validateFormFillCompleted(resObj)
	case "document_redact":
		return validateRedactCompleted(resObj)
	case "document_sanitize":
		return validateSanitizeCompleted(resObj)
	case "document_pipeline":
		return validatePipelineCompleted(resObj)
	case "corpus_ingest":
		return validateCorpusCompleted(resObj)
	}
	return fmt.Errorf("unknown async tool %q for completed job_status result", toolName)
}

// validateRecipeCoherence enforces recipe only for document_pipeline
// (required, valid RecipeName enum) and forbids it on every other tool
// (R5-d). Applies to job_status (single + list item) and job state records.
func validateRecipeCoherence(tool string, parent map[string]any) error {
	rawRecipe, has := parent["recipe"]
	if tool != "document_pipeline" {
		if has {
			return fmt.Errorf("%w: recipe only coherent for document_pipeline, not %q", ErrInvalidFrame, tool)
		}
		return nil
	}
	if !has {
		return fmt.Errorf("%w: document_pipeline requires recipe", ErrInvalidFrame)
	}
	recipe, ok := rawRecipe.(string)
	if !ok {
		return fmt.Errorf("%w: recipe must be string recipe enum", ErrInvalidFrame)
	}
	if _, ok := validPipelineRecipes[recipe]; !ok {
		return fmt.Errorf("%w: invalid recipe %q", ErrInvalidFrame, recipe)
	}
	return nil
}

// validateCompletedParentResultCoherence enforces parent/result coherence
// for a completed job (R5-d): pipeline result.recipe equals parent recipe;
// parent output/manifest artifact ids equal the result's when both present
// and appear in outputs[] when outputs is non-empty; duplicate
// (artifact_id, role) outputs entries reject; parent needs_review /
// review_count / partial / executed_on agree with the result's when the
// result carries them. Parent output_artifact_id may exist without a result
// output_artifact_id (derived from outputs[], e.g. pipeline records), and
// outputs may be empty while the result carries an output id, so neither
// presence direction is required.
func validateCompletedParentResultCoherence(tool string, parent, result map[string]any) error {
	if tool == "document_pipeline" && result != nil {
		parentRecipe, _ := parent["recipe"].(string)
		resultRecipe, _ := result["recipe"].(string)
		if resultRecipe != parentRecipe {
			return fmt.Errorf("%w: result.recipe %q != parent recipe %q", ErrInvalidFrame, resultRecipe, parentRecipe)
		}
	}
	// outputs duplicate (artifact_id, role) check.
	outputIDs := map[string]struct{}{}
	if rawOuts, has := parent["outputs"]; has {
		if outs, ok := rawOuts.([]any); ok {
			seen := map[string]struct{}{}
			for _, raw := range outs {
				if item, ok := raw.(map[string]any); ok {
					aid, _ := item["artifact_id"].(string)
					role, _ := item["role"].(string)
					key := aid + "\x00" + role
					if _, dup := seen[key]; dup {
						return fmt.Errorf("%w: duplicate outputs entry artifact_id=%q role=%q", ErrInvalidFrame, aid, role)
					}
					seen[key] = struct{}{}
					outputIDs[aid] = struct{}{}
				}
			}
		}
	}
	for _, field := range []string{"output_artifact_id", "manifest_artifact_id"} {
		parentVal, parentHas := parent[field].(string)
		if !parentHas {
			continue
		}
		if result != nil {
			if resultVal, resultHas := result[field].(string); resultHas && resultVal != parentVal {
				return fmt.Errorf("%w: parent %s %q != result %s %q", ErrInvalidFrame, field, parentVal, field, resultVal)
			}
		}
		// output_artifact_id is the primary job output and must appear in
		// outputs[] when that list is non-empty; manifest_artifact_id need
		// not (valid pipeline records carry a manifest outside outputs[]).
		if field == "output_artifact_id" && len(outputIDs) > 0 {
			if _, inOutputs := outputIDs[parentVal]; !inOutputs {
				return fmt.Errorf("%w: parent %s %q not present in outputs", ErrInvalidFrame, field, parentVal)
			}
		}
	}
	if result == nil {
		return nil
	}
	if parentNR, ok := parent["needs_review"].(bool); ok {
		if resultNR, ok := result["needs_review"].(bool); ok && resultNR != parentNR {
			return fmt.Errorf("%w: parent needs_review %v != result needs_review %v", ErrInvalidFrame, parentNR, resultNR)
		}
	}
	if parentRC, ok := asInt64Strict(parent["review_count"]); ok {
		if resultRC, ok := asInt64Strict(result["review_count"]); ok && resultRC != parentRC {
			return fmt.Errorf("%w: parent review_count %d != result review_count %d", ErrInvalidFrame, parentRC, resultRC)
		}
	}
	if parentPartial, ok := parent["partial"].(bool); ok {
		if resultPartial, ok := result["partial"].(bool); ok && resultPartial != parentPartial {
			return fmt.Errorf("%w: parent partial %v != result partial %v", ErrInvalidFrame, parentPartial, resultPartial)
		}
	}
	if parentEO, ok := parent["executed_on"].(map[string]any); ok {
		if resultEO, ok := result["executed_on"].(map[string]any); ok {
			if parentEO["deployment_profile"] != resultEO["deployment_profile"] ||
				parentEO["arch"] != resultEO["arch"] {
				return fmt.Errorf("%w: parent executed_on != result executed_on", ErrInvalidFrame)
			}
		}
	}
	return nil
}
