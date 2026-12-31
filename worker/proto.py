r"""Worker UDS wire protocol v1 codec, RFC 8785-compatible canonical JSON &
SHA-256 hashing, CRC-32/IEEE state envelope verification, versioned cursor
codec, defaults normalization, runtime safety conditionals, and canonical
validators.

ENFORCEMENT GATE (NOT ADVISORY): JSON Schema 2020-12 plus runtime validation
in this module is a mandatory fail-closed enforcement gate on both Go and
Python sides; violations MUST be rejected before execution or persistence.

Stdlib-only Python mirror of internal/worker/proto.go governed by schemas/v1/*.
Parity guarantees (B1-B5, M4):
  - Unicode codepoint length checks (len(str) == Go utf8.RuneCountInString)
  - Strict regex anchors (\A...\Z so trailing '\n' is rejected identically to Go ^...$)
  - Exact Gregorian RFC 3339 timestamp validation (years 0001..9999, no leap second 60)
  - Byte-exact CanonicalJSON & SHA-256 hash (raw UTF-8, no HTML escaping, RFC 8785 floats)
  - Lexeme-independent size accounting on CanonicalJSON of parsed+normalized objects
  - Strict RFC 8259 whitespace (' ', '\t', '\r', '\n' only) and signed int64 bounds
  - CRC-32/IEEE (poly 0xEDB88320) over CanonicalJSON({schema_version, record_type, version, payload})
  - Duplicate JSON object keys, lone UTF-16 surrogates, NaN/Infinity, 1e400 overflow,
    and signed int64 overflow rejected identically to Go
  - Explicit null rejected recursively on non-nullable fields
"""

from __future__ import annotations

import base64
import copy
import datetime
import hashlib
import hmac
import json
import math
import re
import struct
import time
import zlib
from typing import Any, BinaryIO, Mapping, Sequence

PROTO_VERSION = 1
MAX_FRAME_BYTES = 4 << 20  # 4 MiB (wire UTF-8 JSON payload bytes)
MAX_WORKER_ARGS_BYTES = 512 << 10  # 512 KiB (compact UTF-8 JSON bytes)
MAX_RESPONSE_DATA_BYTES = 1 << 20  # 1 MiB (compact UTF-8 JSON bytes)
MAX_ERROR_DATA_BYTES = 64 << 10  # 64 KiB (compact UTF-8 JSON bytes)
MAX_INLINE_RESULT_BYTES = 256 << 10  # 256 KiB (compact UTF-8 JSON bytes)
MAX_PRODUCED_FILES = 256
MAX_PRODUCED_TOTAL_BYTES = 1 << 30  # 1 GiB
MAX_ACK_FIELD_CODEPOINTS = 200
MAX_WARNINGS_COUNT = 64
MAX_WARNING_CODEPOINTS = 512
MAX_PROGRESS_FRAMES_PER_JOB = 200
PROGRESS_MAX_HZ = 2
HEARTBEAT_INTERVAL_SEC = 15
MAX_JSON_DEPTH = 32  # Shared max JSON container nesting depth (identical to Go MaxJSONDepth)
MAX_KNOWN_FIELD_PATHS = 100000  # known_field_paths output cap (R7, identical to Go MaxKnownFieldPaths)
READ_DEADLINE_SEC = 30

_INT64_MIN = -(1 << 63)
_INT64_MAX = (1 << 63) - 1

ERROR_CODES: frozenset[str] = frozenset(
    {
        "encrypted_pdf",
        "password_required",
        "password_wrong",
        "xfa_form",
        "signed_form_protected",
        "unsupported_format",
        "missing_dependency",
        "model_missing",
        "low_confidence_review",
        "no_document",
        "output_exists",
        "path_outside_roots",
        "queue_full",
        "worker_unavailable",
        "worker_crashed",
        "worker_restarted",
        "resource_limit",
        "budget_exceeded",
        "timeout",
        "cancelled",
        "validation_failed",
        "redaction_residue",
        "form_field_unknown",
        "form_value_invalid",
        "unmapped_glyphs",
        "signature_invalid",
        "duplicate_of",
        "cursor_stale",
        "needs_input",
    }
)

TOOL_NAMES: frozenset[str] = frozenset(
    {
        "document_capabilities",
        "document_inspect",
        "document_find",
        "document_search",
        "document_extract",
        "document_render",
        "document_compare",
        "form_inspect",
        "scan_process",
        "image_process",
        "image_stitch",
        "document_ocr",
        "document_transform",
        "form_fill",
        "document_redact",
        "document_sanitize",
        "document_pipeline",
        "corpus_ingest",
        "artifact_manage",
        "job_status",
        "job_cancel",
    }
)

ASYNC_TOOL_NAMES: frozenset[str] = frozenset(
    {
        "scan_process",
        "image_process",
        "image_stitch",
        "document_ocr",
        "document_transform",
        "form_fill",
        "document_redact",
        "document_sanitize",
        "document_pipeline",
        "corpus_ingest",
    }
)

WORKER_SYNC_LIGHT_TOOLS: frozenset[str] = frozenset(
    {
        "document_inspect",
        "document_find",
        "document_search",
        "document_extract",
        "document_render",
        "document_compare",
        "form_inspect",
    }
)

WORKER_HEAVY_ASYNC_TOOLS: frozenset[str] = frozenset(
    {
        "scan_process",
        "image_process",
        "image_stitch",
        "document_ocr",
        "form_fill",
        "document_redact",
        "document_pipeline",
        "corpus_ingest",
    }
)

# Exact 17-tool WorkerToolName enum (B6).
WORKER_TOOL_NAMES: frozenset[str] = (
    WORKER_SYNC_LIGHT_TOOLS
    | WORKER_HEAVY_ASYNC_TOOLS
    | frozenset({"document_sanitize", "document_transform"})
)

WORKER_SECRET_FORBIDDEN_TOOLS: frozenset[str] = frozenset(
    {
        "document_compare",
        "scan_process",
        "image_process",
        "image_stitch",
        "corpus_ingest",
    }
)

FORBIDDEN_INLINE_SECRET_KEYS: frozenset[str] = frozenset(
    {
        "password",
        "passwords",
        "passwd",
        "secret",
        "secrets",
        "userpassword",
        "ownerpassword",
        "pdfpassword",
        "passphrase",
        "token",
        "accesstoken",
        "refreshtoken",
        "authtoken",
        "bearertoken",
        "apikey",
        "privatekey",
        "clientsecret",
        "credential",
        "credentials",
        "signedurl",
    }
)


def _normalize_secret_key(k: str) -> str:
    """Lowercase ASCII and drop EVERY non-alphanumeric character (R8), so
    any separator choice matches identically and cannot smuggle a secret
    key past the matcher."""
    out = []
    for ch in k:
        if "A" <= ch <= "Z":
            ch = ch.lower()
        if ("a" <= ch <= "z") or ("0" <= ch <= "9"):
            out.append(ch)
    return "".join(out)


def _secret_key_tokens(k: str) -> list[str]:
    """Split a key into lowercase word tokens on ANY non-alphanumeric
    separator and on camelCase/acronym boundaries (R8), so
    aws_secret_access_key, awsSecretAccessKey, AWS-Secret-Access-Key, and
    aws/secret:access+key tokenize identically."""
    tokens: list[str] = []
    cur: list[str] = []

    def flush() -> None:
        if cur:
            tokens.append("".join(cur).lower())
            cur.clear()

    for i, ch in enumerate(k):
        if not (("a" <= ch <= "z") or ("A" <= ch <= "Z") or ("0" <= ch <= "9")):
            flush()
            continue
        if cur:
            prev = k[i - 1]
            if (("a" <= prev <= "z") or ("0" <= prev <= "9")) and ("A" <= ch <= "Z"):
                flush()
            elif (
                ("A" <= prev <= "Z")
                and ("A" <= ch <= "Z")
                and i + 1 < len(k)
                and ("a" <= k[i + 1] <= "z")
            ):
                flush()
        cur.append(ch)
    flush()
    return tokens


_SECRET_TOKENS = frozenset(
    {
        "password", "passwords", "passwd", "passphrase", "passcode",
        "secret", "secrets", "token", "tokens",
        "credential", "credentials", "bearer", "cookie", "cookies",
        "pwd", "authorization", "apikey", "privatekey",
        "mnemonic", "mnemonics", "otp", "totp", "mfa", "jwt",
        "csrf", "xsrf", "pin", "pins", "passkey", "passkeys", "2fa",
        "keystore", "keypair", "keyfile", "keyring", "sessionid",
        "psk", "pem", "keychain", "dsn",
    }
)
_SECRET_KEY_QUALIFIERS = frozenset(
    {
        "api", "private", "secret", "access", "signing", "encryption",
        "auth", "session", "master", "ssh", "gpg", "pgp", "rsa",
        "aes", "hmac", "tls", "ssl", "dsa", "ecdsa", "ed25519",
        "ed448", "x25519", "cert", "certificate", "client",
        "db", "database", "root", "admin", "service",
        "decryption", "wallet", "vault", "kms",
    }
)
_SECRET_KEY_FOLLOWERS = frozenset({"material", "file", "store", "pair", "ring"})
_SECRET_COMPOUNDS = frozenset(
    {
        "pass_code", "db_pass", "database_pass",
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
        "security_answer", "security_answers",
    }
)
_SECRET_STEMS = (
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
)
_SECRET_SUFFIXES = (
    "token", "tokens", "pwd", "dbpass", "databasepass",
    "otp", "totp", "mfa", "jwt", "csrf", "xsrf",
    "userpin", "mypin", "accountpin", "loginpin",
    "aeskey", "hmackey", "tlskey", "sslkey", "dsakey", "ecdsakey",
    "ed25519key", "ed448key", "x25519key", "certkey", "certificatekey",
    "clientkey", "dbkey", "databasekey", "rootkey", "adminkey", "servicekey",
    "decryptionkey", "walletkey", "vaultkey", "kmskey", "onetimecode",
    "psk", "pem", "dsn",
)
_SECRET_NUMBERED_STEMS = frozenset(
    {"token", "tokens", "pwd", "pin", "otp", "totp", "mfa", "jwt", "csrf",
     "psk", "pem", "keychain", "dsn"}
)


def _is_forbidden_secret_key(k: str) -> bool:
    """Token/substring secret-bearing key matcher (R5-4/R6/R7), closing
    exact-match bypasses such as aws_secret_access_key, pwd, bearer,
    session_cookie, my_password_ref, PasswordRef, password_ref_value, the
    concatenated/compound variants mytoken, sessiontoken, usertoken, token2,
    pwd2, ssh_key, gpg_key, rsa_key, key_material, master_keys, session_keys,
    auth_keys, passcode, pass_code, db_pass, seed_phrase, private_seed, and
    the R7 families: mnemonic/seed compounds (mnemonic, mnemonic_phrase,
    wallet_seed, seed_words), recovery/backup/auth/verification codes
    (recovery_code, backup_code, auth_code, verification_code),
    pin/otp/totp/mfa, key containers (key_file, keystore, key_pair),
    qualified keys (aes/hmac/tls/ssl/dsa/ecdsa/ed25519/cert/client/db/
    database/root/admin/service key), and jwt. The only sanctioned
    secret-bearing keys are exact snake_case password_ref /
    owner_password_ref, whitelisted by the caller before this matcher.
    Judgment calls (R7): session_id and csrf/xsrf ARE banned in protocol
    args. No schema property uses either name (property audit in tests: only
    password_ref, owner_password_ref, and the frame-level secrets map are
    flagged), a session id is a credential-equivalent bearer value rather
    than a correlation id (request_id/job_id are the sanctioned correlation
    ids), and a csrf value is an anti-forgery secret; document form fields
    named session_id/csrf remain available inside the whitelisted form-field
    maps. Bare seed/pass/auth/session/master/backup/recovery/verification/
    cert/key stay legitimate (random seed, backup_enabled,
    verification_report, pinned, client_keyboard), as do
    tokenizer/tokenize/keywords/monkey/barcode/author.
    Bounded closure (R8): ANY compound key whose final word token is
    key/keys is banned except exact public_key, idempotency_key, and
    sort_key; any compound ending in code/codes is banned except exact
    error_code, language_code, and time_code; any compound ending in
    pass or auth is banned (db_pass, basic_auth). Tokens psk, pem,
    keychain, and dsn are banned anywhere, as are connection_string,
    database_url, presigned_url, signed_url, magic_link, reset_link, and
    security_answer in any separator/camel form. Bare key/keys/code/pass/
    auth stay legitimate; word-final means a final word token, never a
    bare substring of a longer word.
    NON-EXHAUSTIVE BY DESIGN: this denylist is defense-in-depth only,
    behind the closed tool schemas (additionalProperties:false), which
    reject every undeclared arg key whether or not this matcher
    recognizes it. It must never be treated as the primary gate or as
    proof a key is safe."""
    if _normalize_secret_key(k) in FORBIDDEN_INLINE_SECRET_KEYS:
        return True
    tokens = _secret_key_tokens(k)
    norm = _normalize_secret_key(k)
    # Bounded word-final closure (R8); trailing digits do not escape it.
    if len(tokens) >= 2:
        final = tokens[-1].rstrip("0123456789")
        if final in ("key", "keys") and norm not in (
            "publickey", "idempotencykey", "sortkey"
        ):
            return True
        if final in ("code", "codes") and norm not in (
            "errorcode", "languagecode", "timecode"
        ):
            return True
        if final in ("pass", "auth"):
            return True
    for i, tok in enumerate(tokens):
        if tok in _SECRET_TOKENS:
            return True
        if tok in ("key", "keys"):
            if i > 0 and tokens[i - 1] in _SECRET_KEY_QUALIFIERS:
                return True
            # key_material / key_file / key_store / key_pair / key_ring.
            if i + 1 < len(tokens) and tokens[i + 1] in _SECRET_KEY_FOLLOWERS:
                return True
        # Numbered secret slots tokenize as one token (token2, pwd2, pin2).
        stem = tok.rstrip("0123456789")
        if stem != tok and stem in _SECRET_NUMBERED_STEMS:
            return True
        # Three-token compounds (one_time_code, two_factor_code); bare
        # time_code stays legitimate (media timecode).
        if i + 2 < len(tokens) and (
            (tok == "one" and tokens[i + 1] == "time")
            or (tok == "two" and tokens[i + 1] == "factor")
        ) and tokens[i + 2] in ("code", "codes", "pin", "auth"):
            return True
        # Secret compounds whose parts are individually benign.
        if i + 1 < len(tokens) and f"{tok}_{tokens[i + 1]}" in _SECRET_COMPOUNDS:
            return True
    # Separator/camel-free concatenations have no token boundaries;
    # substring-match the unambiguous secret stems.
    if any(stem in norm for stem in _SECRET_STEMS):
        return True
    # Word-final suffixes (mytoken, userotp, myjwt, myclientkey, aeskeys):
    # the stem must end the key (optionally followed by digits or a plural
    # s), so tokenizer/tokenize, dbpassage, and client_keyboard pass. Bare
    # "pin" is not a suffix (spin/hairpin); only userpin/mypin/etc. match.
    trimmed = norm.rstrip("0123456789")
    singular = trimmed[:-1] if trimmed.endswith("s") else trimmed
    return trimmed.endswith(_SECRET_SUFFIXES) or singular.endswith(_SECRET_SUFFIXES)


CANONICAL_SET_FIELDS: frozenset[str] = frozenset(
    {
        "include",
        "strip",
        "variants",
        "sidecars",
        "languages",
        "categories",
        "field_names",
    }
)

PRODUCED_ROLES: frozenset[str] = frozenset(
    {
        "output",
        "variant",
        "sidecar",
        "overlay",
        "preview",
        "contact_sheet",
        "diff",
        "render",
        "manifest",
        "unflattened",
        "verify_render",
    }
)

RETENTION_CLASSES: frozenset[str] = frozenset(
    {"origin", "derivative", "read_cache", "ephemeral_sensitive"}
)

# All regexes use \A...\Z (never $) so trailing '\n' is strictly rejected identically to Go (B1/M4).
_RE_ARTIFACT_ID = re.compile(r"\Asha256:[0-9a-f]{64}\Z")
_RE_SHA256_HEX = re.compile(r"\A[0-9a-f]{64}\Z")
_RE_CRC32_HEX = re.compile(r"\A[0-9a-f]{8}\Z")
_RE_REQUEST_ID = re.compile(r"\A[A-Za-z0-9._:-]{1,128}\Z")
_RE_JOB_ID = re.compile(r"\Ajob_[A-Za-z0-9_-]{8,64}\Z")
_RE_SNAPSHOT_ID = re.compile(r"\Asnap_[A-Za-z0-9_-]{4,64}\Z")
_RE_PRINCIPAL_HASH = re.compile(r"\A[0-9a-f]{16,64}\Z")
_RE_PASSWORD_REF = re.compile(r"\A[A-Za-z0-9._:-]{1,128}\Z")
_RE_IDEMPOTENCY_KEY = re.compile(r"\A[A-Za-z0-9._:-]{1,128}\Z")
_RE_REL_STAGING_PATH = re.compile(
    r"\A[A-Za-z0-9_][A-Za-z0-9._-]*(/[A-Za-z0-9_][A-Za-z0-9._-]*)*\Z"
)
_RE_EXPORTED_REL_PATH = re.compile(
    r"\A[A-Za-z0-9_]([A-Za-z0-9._ -]*[A-Za-z0-9_-])?"
    r"(/[A-Za-z0-9_]([A-Za-z0-9._ -]*[A-Za-z0-9_-])?)*\Z"
)
_RE_LABEL = re.compile(r"\A[^/\\\x00-\x1f\x7f]+\Z")
_RE_QUAD_OVERRIDE_KEY = re.compile(r"\A(sha256:[0-9a-f]{64}|0|[1-9][0-9]{0,3})\Z")
_RE_TRUNCATED_FIELD = re.compile(
    r"\A[A-Za-z_]([A-Za-z0-9_-]*[A-Za-z0-9_])?(\[[0-9]+\])*"
    r"(\.[A-Za-z_]([A-Za-z0-9_-]*[A-Za-z0-9_])?(\[[0-9]+\])*)*\Z"
)
_RE_CURSOR_TOKEN = re.compile(r"\Av1:[A-Za-z0-9_-]+\Z")
_RE_PAGE_RANGE = re.compile(
    r"\A[1-9][0-9]*(-([1-9][0-9]*)?)?(,[1-9][0-9]*(-([1-9][0-9]*)?)?)*\Z"
)
_RE_WIN_DRIVE = re.compile(r"\A[A-Za-z]:[/\\]")
_RE_TIMESTAMP_RFC3339 = re.compile(
    r"\A((000[1-9]|00[1-9][0-9]|0[1-9][0-9]{2}|[1-9][0-9]{3})-"
    r"((0[13578]|1[02])-(0[1-9]|[12][0-9]|3[01])|"
    r"(0[469]|11)-(0[1-9]|[12][0-9]|30)|"
    r"02-(0[1-9]|1[0-9]|2[0-8]))|"
    r"([0-9]{2}(0[48]|[2468][048]|[13579][26])|"
    r"(0[48]|[2468][048]|[13579][26])00)-02-29)"
    r"T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](\.[0-9]{1,9})?"
    r"(Z|[+-]([01][0-9]|2[0-3]):[0-5][0-9])\Z"
)


class ProtocolError(ValueError):
    """Base exception for wire framing, validation, and codec errors."""


class FrameEmptyError(ProtocolError):
    """Frame length is 0."""


class FrameTooLargeError(ProtocolError):
    """Frame exceeds MAX_FRAME_BYTES."""


class ArgsTooLargeError(ProtocolError):
    """Request args exceeds MAX_WORKER_ARGS_BYTES."""


class DataTooLargeError(ProtocolError):
    """Response data exceeds MAX_RESPONSE_DATA_BYTES."""


class ErrorDataTooLargeError(ProtocolError):
    """Response error_data exceeds MAX_ERROR_DATA_BYTES."""


class TooManyFilesError(ProtocolError):
    """produced_files exceeds MAX_PRODUCED_FILES."""


class InvalidProtoError(ProtocolError):
    """Frame proto != PROTO_VERSION."""


class DuplicateJSONKeyError(ProtocolError):
    """JSON object contains duplicate keys."""


class MaxDepthExceededError(ProtocolError):
    """JSON nesting depth exceeds MAX_JSON_DEPTH (32)."""


class LoneSurrogateError(ProtocolError):
    """Lone UTF-16 surrogate code point forbidden."""


class InvalidTimestampError(ProtocolError):
    """Invalid strict RFC 3339 timestamp."""


class CursorStaleError(ProtocolError):
    """Cursor token expired, snapshot drifted, or params_hash mismatched (error_code: cursor_stale)."""


class InvalidCursorError(ProtocolError):
    """Malformed or structurally invalid cursor/hit_ref token."""


class InvalidErrorCodeError(ProtocolError):
    """error_code is not in the frozen 29-value enum."""


class SecretViolationError(ProtocolError):
    """Inline secret smuggling or password_ref/secrets parity violation (B3/B4)."""


class HostPathSmugglingError(ProtocolError):
    """Host filesystem path smuggled in worker-bound args (B3/B4)."""


class PreviewGateError(ProtocolError):
    """publish_clean / document_redact preview gate violation (B4/B5)."""


class PreviewBindingError(ProtocolError):
    """Preview binding hash mismatch."""


class SafetyConditionalError(ProtocolError):
    """Tool input safety conditional failed."""


class InvalidStateRecordError(ProtocolError):
    """Invalid discriminated StateRecordEnvelope (B3/M13)."""


class CRCMismatchError(InvalidStateRecordError):
    """CRC-32/IEEE checksum mismatch on StateRecordEnvelope (B3)."""


class InlineResultTooLargeError(InvalidStateRecordError):
    """Completed job inline result exceeds MAX_INLINE_RESULT_BYTES (256 KiB)."""


def _is_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and _INT64_MIN <= v <= _INT64_MAX


def _is_num(v: Any) -> bool:
    if isinstance(v, bool):
        return False
    if isinstance(v, int):
        return _INT64_MIN <= v <= _INT64_MAX
    return isinstance(v, float) and math.isfinite(v)


def _strict_pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise DuplicateJSONKeyError(f"duplicate JSON key: {k!r}")
        out[k] = v
    return out


def _reject_nonfinite_json(val: str) -> Any:
    raise ProtocolError(f"non-finite JSON constant forbidden: {val!r}")


def _checked_int(s: str) -> int:
    v = int(s)
    if v < _INT64_MIN or v > _INT64_MAX:
        raise ProtocolError(f"integer {s} exceeds signed int64 bounds")
    return v


def _checked_float(s: str) -> float:
    v = float(s)
    if not math.isfinite(v):
        raise ProtocolError(f"float {s} overflows or is non-finite")
    return v


def _check_no_lone_surrogates(node: Any, err_cls: type[ProtocolError]) -> None:
    if isinstance(node, str):
        for ch in node:
            cp = ord(ch)
            if 0xD800 <= cp <= 0xDFFF:
                raise err_cls(f"lone UTF-16 surrogate U+{cp:04X} forbidden")
    elif isinstance(node, dict):
        for k, v in node.items():
            _check_no_lone_surrogates(k, err_cls)
            _check_no_lone_surrogates(v, err_cls)
    elif isinstance(node, list):
        for elem in node:
            _check_no_lone_surrogates(elem, err_cls)


_JSON_WS = " \t\r\n"

_DEPTH_ERROR_CLASSES: dict[type[ProtocolError], type[ProtocolError]] = {}


def _depth_error(err_cls: type[ProtocolError], depth: int, max_depth: int) -> ProtocolError:
    """Depth error carrying BOTH the caller's context class and
    MaxDepthExceededError (R6), mirroring Go's dual %w wrapping
    (errors.Is(err, ErrInvalidCursor) && errors.Is(err, ErrMaxDepthExceeded)).
    A context-free call raises plain MaxDepthExceededError."""
    msg = f"JSON nesting depth {depth} exceeds MAX_JSON_DEPTH ({max_depth})"
    if err_cls is ProtocolError or err_cls is MaxDepthExceededError:
        return MaxDepthExceededError(msg)
    if issubclass(err_cls, MaxDepthExceededError):
        return err_cls(msg)
    dual = _DEPTH_ERROR_CLASSES.get(err_cls)
    if dual is None:
        dual = type(
            f"{err_cls.__name__}MaxDepthExceededError",
            (err_cls, MaxDepthExceededError),
            {"__module__": __name__},
        )
        _DEPTH_ERROR_CLASSES[err_cls] = dual
    return dual(msg)


def _check_max_json_depth_raw(
    text: str, max_depth: int = MAX_JSON_DEPTH, err_cls: type[ProtocolError] = MaxDepthExceededError
) -> None:
    """Iteratively scan raw JSON text and reject nesting > max_depth BEFORE json.loads
    so over-depth input always raises ProtocolError (never RecursionError) (R4-3)."""
    depth = 0
    in_str = False
    escaped = False
    for ch in text:
        if in_str:
            if escaped:
                escaped = False
                continue
            if ch == "\\":
                escaped = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch in "{[":
            depth += 1
            if depth > max_depth:
                raise _depth_error(err_cls, depth, max_depth)
        elif ch in "}]":
            if depth > 0:
                depth -= 1


def _check_max_depth_value(
    root: Any, max_depth: int = MAX_JSON_DEPTH, err_cls: type[ProtocolError] = MaxDepthExceededError
) -> None:
    """Iteratively check nesting depth of an in-memory Python value (explicit stack, zero RecursionError) (R4-3)."""
    stack: list[tuple[Any, int]] = [(root, 0)]
    while stack:
        val, depth = stack.pop()
        if isinstance(val, dict):
            d = depth + 1
            if d > max_depth:
                raise _depth_error(err_cls, d, max_depth)
            for child in val.values():
                stack.append((child, d))
        elif isinstance(val, (list, tuple, set, frozenset)):
            d = depth + 1
            if d > max_depth:
                raise _depth_error(err_cls, d, max_depth)
            for child in val:
                stack.append((child, d))


def strict_json_loads(raw: bytes, err_cls: type[ProtocolError] = ProtocolError) -> Any:
    """Parse UTF-8 JSON strictly: RFC 8259 whitespace only (' ', '\\t', '\\r', '\\n'),
    MAX_JSON_DEPTH=32 enforced iteratively before parsing (never RecursionError),
    no duplicate keys, no lone surrogates, no NaN/Inf/1e400, signed int64 bounds, no trailing data."""
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise err_cls(f"invalid UTF-8: {exc}") from exc
    _check_max_json_depth_raw(text, MAX_JSON_DEPTH, err_cls)
    stripped = text.lstrip(_JSON_WS)
    if not stripped:
        raise err_cls("empty JSON input")
    decoder = json.JSONDecoder(
        object_pairs_hook=_strict_pairs_hook,
        parse_constant=_reject_nonfinite_json,
        parse_int=_checked_int,
        parse_float=_checked_float,
    )
    try:
        obj, end = decoder.raw_decode(stripped)
    except ProtocolError as exc:
        if err_cls is ProtocolError or isinstance(exc, err_cls):
            raise
        raise err_cls(str(exc)) from exc
    except json.JSONDecodeError as exc:
        raise err_cls(f"invalid JSON: {exc}") from exc
    if stripped[end:].strip(_JSON_WS):
        raise err_cls("trailing data after JSON value")
    _check_no_lone_surrogates(obj, LoneSurrogateError if err_cls is ProtocolError else err_cls)
    return obj


def canonical_json_of_raw(raw: bytes) -> bytes:
    """Parse strict UTF-8 JSON and return lexeme-independent CanonicalJSON UTF-8 bytes (B1)."""
    obj = strict_json_loads(raw, ProtocolError)
    return canonical_json(obj)


def _reject_nulls_recursive(
    node: Any, allow_null_subtree: bool, path: str, err_cls: type[ProtocolError] = ProtocolError
) -> None:
    if node is None:
        if not allow_null_subtree:
            raise err_cls(f"field {path!r} must not be null")
        return
    if isinstance(node, dict):
        for k, v in node.items():
            child_path = f"{path}.{k}" if path else k
            child_allow = allow_null_subtree
            if not path and k in ("args", "data"):
                if v is None:
                    raise err_cls(f"field {k!r} must not be null")
                child_allow = True
            _reject_nulls_recursive(v, child_allow, child_path, err_cls)
    elif isinstance(node, list):
        for i, elem in enumerate(node):
            _reject_nulls_recursive(elem, allow_null_subtree, f"{path}[{i}]", err_cls)


def _check_keys(
    obj: Mapping[str, Any],
    required: set[str],
    allowed: set[str],
    ctx: str,
    err_cls: type[ProtocolError] = ProtocolError,
) -> None:
    if not isinstance(obj, dict):
        raise err_cls(f"{ctx}: expected JSON object")
    keys = set(obj.keys())
    missing = required - keys
    if missing:
        raise err_cls(f"{ctx}: missing required fields {sorted(missing)}")
    extra = keys - allowed
    if extra:
        raise err_cls(f"{ctx}: unknown fields {sorted(extra)}")
    for k, v in obj.items():
        if v is None:
            raise err_cls(f"{ctx}: field {k!r} must not be null")


def validate_timestamp_rfc3339(s: Any) -> None:
    """Validate strict RFC 3339 timestamp identically to Go and envelope.schema.json (B1)."""
    if not isinstance(s, str) or "\r" in s or "\n" in s or not _RE_TIMESTAMP_RFC3339.match(s):
        raise InvalidTimestampError(f"invalid RFC 3339 timestamp: {s!r}")
    # Also parse via stdlib datetime (handles 1..6 frac digits; pad/truncate sub-microsecond safely).
    iso = s[:-1] + "+00:00" if s.endswith("Z") else s
    if "." in iso:
        dot = iso.index(".")
        tz_pos = max(iso.rfind("+"), iso.rfind("-"))
        frac = iso[dot + 1 : tz_pos]
        iso = iso[: dot + 1] + (frac[:6].ljust(6, "0")) + iso[tz_pos:]
    try:
        datetime.datetime.fromisoformat(iso)
    except ValueError as exc:
        raise InvalidTimestampError(f"invalid RFC 3339 timestamp {s!r}: {exc}") from exc


def _validate_label(s: Any) -> bool:
    return (
        isinstance(s, str)
        and 1 <= len(s) <= 256
        and s not in (".", "..")
        and "\r" not in s
        and "\n" not in s
        and bool(_RE_LABEL.match(s))
    )


def _validate_warnings(warnings: Any) -> None:
    if not isinstance(warnings, list) or len(warnings) > MAX_WARNINGS_COUNT:
        raise ProtocolError(f"warnings must be list of <= {MAX_WARNINGS_COUNT} items")
    seen: set[str] = set()
    for i, w in enumerate(warnings):
        if not isinstance(w, str) or not (1 <= len(w) <= MAX_WARNING_CODEPOINTS):
            raise ProtocolError(
                f"warnings[{i}] length must be 1..{MAX_WARNING_CODEPOINTS} codepoints"
            )
        if w in seen:
            raise ProtocolError(f"duplicate warning {w!r}")
        seen.add(w)


def truncate_utf8(s: str, max_codepoints: int) -> tuple[str, bool, int]:
    """UTF-8 safe truncation to at most max_codepoints codepoints INCLUSIVE
    of the appended '…' (U+2026) ellipsis (R5-b): when truncated, returns
    (max_codepoints - 1) codepoints of s plus '…', so the result always fits
    a schema maxLength == max_codepoints field. Edge budgets:
    max_codepoints <= 0 returns "" (truncated iff s non-empty; the ellipsis
    itself would exceed a zero budget), max_codepoints == 1 returns "…"
    alone (M3). Lone UTF-16 surrogates are sanitized to U+FFFD, one
    replacement per surrogate (R6), so the result is always encodable
    UTF-8 that fits the budget, matching Go TruncateUTF8's invalid-byte
    handling; a genuine U+FFFD is preserved as-is. The truncated flag
    reports ONLY budget truncation (codepoints dropped to fit
    max_codepoints, ellipsis appended or zero-budget empty result);
    sanitization alone does not set it, so lone-surrogate input that fits
    the budget returns (sanitized, False, total) even though the string
    changed (R7)."""
    if max_codepoints < 0:
        max_codepoints = 0
    s = "".join("\ufffd" if 0xD800 <= ord(ch) <= 0xDFFF else ch for ch in s)
    orig = len(s)
    if orig <= max_codepoints:
        return s, False, orig
    if max_codepoints == 0:
        return "", True, orig
    return s[: max_codepoints - 1] + "…", True, orig


# --- Canonical JSON & Byte-Exact Cross-Language Hashing (B2) ---


def _format_canonical_float(f: float) -> str:
    if not math.isfinite(f):
        raise ProtocolError("non-finite float forbidden")
    if f == 0.0:
        return "0"
    neg = f < 0.0
    abs_f = abs(f)
    s = repr(abs_f)
    if "e" in s or "E" in s:
        mant, exp_str = s.lower().split("e", 1)
        exp = int(exp_str)
    else:
        mant = s
        exp = 0
    if "." in mant:
        int_part, frac_part = mant.split(".", 1)
        raw_digits = int_part + frac_part
        exp += len(int_part) - 1
    else:
        raw_digits = mant
        exp += len(raw_digits) - 1
    stripped_left = raw_digits.lstrip("0")
    if not stripped_left:
        return "0"
    exp -= len(raw_digits) - len(stripped_left)
    digits = stripped_left.rstrip("0")
    if exp >= 21 or exp < -6:
        m = digits if len(digits) == 1 else f"{digits[0]}.{digits[1:]}"
        out = f"{m}e+{exp}" if exp >= 0 else f"{m}e-{abs(exp)}"
    elif exp < 0:
        out = "0." + ("0" * (-exp - 1)) + digits
    elif exp + 1 >= len(digits):
        out = digits + ("0" * (exp + 1 - len(digits)))
    else:
        out = digits[: exp + 1] + "." + digits[exp + 1 :]
    return ("-" + out) if neg else out


def _escape_canonical_str(s: str) -> str:
    parts = ['"']
    for ch in s:
        cp = ord(ch)
        if 0xD800 <= cp <= 0xDFFF:
            raise LoneSurrogateError(f"lone UTF-16 surrogate U+{cp:04X} forbidden")
        if ch == '"':
            parts.append('\\"')
        elif ch == "\\":
            parts.append("\\\\")
        elif ch == "\b":
            parts.append("\\b")
        elif ch == "\f":
            parts.append("\\f")
        elif ch == "\n":
            parts.append("\\n")
        elif ch == "\r":
            parts.append("\\r")
        elif ch == "\t":
            parts.append("\\t")
        elif cp < 0x20:
            parts.append(f"\\u{cp:04x}")
        else:
            # Raw UTF-8 (no HTML escaping of <, >, &, no NFC/NFD normalization).
            parts.append(ch)
    parts.append('"')
    return "".join(parts)


def canonical_json(v: Any) -> bytes:
    """Serialize v to deterministic compact UTF-8 JSON bytes identical to Go CanonicalJSON (B2/R4-3)."""
    _check_max_depth_value(v, MAX_JSON_DEPTH)
    return _canonical_str(v).encode("utf-8")


def _canonical_str(v: Any) -> str:
    if v is None:
        return "null"
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, int):
        if v < _INT64_MIN or v > _INT64_MAX:
            raise ProtocolError(f"integer {v} exceeds signed int64")
        return str(v)
    if isinstance(v, float):
        return _format_canonical_float(v)
    if isinstance(v, str):
        return _escape_canonical_str(v)
    if isinstance(v, (list, tuple)):
        return "[" + ",".join(_canonical_str(e) for e in v) + "]"
    if isinstance(v, dict):
        for k in v:
            if not isinstance(k, str):
                raise ProtocolError("object keys must be strings")
        items = sorted(v.items(), key=lambda kv: kv[0].encode("utf-8"))
        return "{" + ",".join(f"{_escape_canonical_str(k)}:{_canonical_str(val)}" for k, val in items) + "}"
    raise ProtocolError(f"unsupported type for canonical JSON: {type(v).__name__}")


def _normalize_source_str(s: str) -> str:
    s = s.strip()
    if len(s) >= 7 and s[:7].lower() == "sha256:":
        return "sha256:" + s[7:].lower()
    while len(s) > 1 and s.endswith("/"):
        s = s[:-1]
    return s


def _canonicalize_node(key: str, node: Any) -> Any:
    if isinstance(node, dict):
        out: dict[str, Any] = {}
        for k, val in node.items():
            if k in ("source", "template_artifact_id", "preview_artifact_id") and isinstance(val, str):
                out[k] = _normalize_source_str(val)
            elif k in ("sources", "inputs") and isinstance(val, (list, tuple)):
                # Typed tuple sources/inputs normalize and hash identically
                # to the equivalent list form (R6), as Go []string does.
                out[k] = [
                    _normalize_source_str(e) if isinstance(e, str) else _canonicalize_node("", e)
                    for e in val
                ]
            else:
                out[k] = _canonicalize_node(k, val)
        return out
    if isinstance(node, (list, tuple)):
        if key in ("sources", "inputs"):
            return [
                _normalize_source_str(e) if isinstance(e, str) else _canonicalize_node("", e)
                for e in node
            ]
        if key in CANONICAL_SET_FIELDS:
            seen: set[bytes] = set()
            pairs: list[tuple[bytes, Any]] = []
            for elem in node:
                ce = _canonicalize_node("", elem)
                cb = canonical_json(ce)
                if cb in seen:
                    continue
                seen.add(cb)
                pairs.append((cb, ce))
            pairs.sort(key=lambda pair: pair[0])
            return [p[1] for p in pairs]
        return [_canonicalize_node("", e) for e in node]
    return node


def compute_canonical_hash_bytes(tool: str, params: Mapping[str, Any]) -> tuple[bytes, str]:
    """Return (canonical_utf8_bytes, sha256_hex) identical to Go ComputeCanonicalHashBytes (B2/R4-3)."""
    _check_max_depth_value(params, MAX_JSON_DEPTH)
    cleaned = {
        k: v
        for k, v in params.items()
        if k not in ("cursor", "wait_ms", "_ack", "idempotency_key")
    }
    if tool:
        cleaned = normalize_tool_args(tool, cleaned)
        cleaned.pop("wait_ms", None)
    canon = _canonicalize_node("", cleaned)
    raw = canonical_json(canon)
    return raw, hashlib.sha256(raw).hexdigest()


def compute_canonical_hash(tool: str, params: Mapping[str, Any]) -> str:
    """Return lowercase SHA-256 hex digest identical to Go ComputeCanonicalHash (B2)."""
    _, digest = compute_canonical_hash_bytes(tool, params)
    return digest


def compute_cursor_params_hash(params: Mapping[str, Any], tool: str = "") -> str:
    """Compute canonical SHA-256 hex digest of query parameters excluding pagination/control keys (M11/B2)."""
    return compute_canonical_hash(tool, params)


def _normalize_and_validate_redact_targets(targets: Any) -> list[dict[str, Any]]:
    if not isinstance(targets, (list, tuple)) or not (1 <= len(targets) <= 200):
        raise PreviewGateError("targets must be non-empty array (1..200)")
    cloned: list[dict[str, Any]] = []
    for i, raw in enumerate(targets):
        if not isinstance(raw, dict):
            raise PreviewGateError(f"targets[{i}] must be object")
        cp = copy.deepcopy(raw)
        kind = cp.get("kind")
        if not isinstance(kind, str):
            raise PreviewGateError(f"targets[{i}].kind must be string")
        if kind == "text":
            q = cp.get("query")
            if not isinstance(q, str) or not (1 <= len(q) <= 256):
                raise PreviewGateError(f"targets[{i}].query must be 1..256 chars")
            if "case_sensitive" in cp and not isinstance(cp["case_sensitive"], bool):
                raise PreviewGateError(f"targets[{i}].case_sensitive must be bool")
            if "whole_word" in cp and not isinstance(cp["whole_word"], bool):
                raise PreviewGateError(f"targets[{i}].whole_word must be bool")
        elif kind == "regex":
            pat = cp.get("pattern")
            if not isinstance(pat, str) or not (1 <= len(pat) <= 256):
                raise PreviewGateError(f"targets[{i}].pattern must be 1..256 chars")
            if "case_sensitive" in cp and not isinstance(cp["case_sensitive"], bool):
                raise PreviewGateError(f"targets[{i}].case_sensitive must be bool")
        elif kind == "pii":
            cats = cp.get("categories")
            if not isinstance(cats, list) or len(cats) == 0:
                raise PreviewGateError(f"targets[{i}].categories must be non-empty array")
            for j, c in enumerate(cats):
                if not isinstance(c, str) or not c:
                    raise PreviewGateError(f"targets[{i}].categories[{j}] invalid")
        elif kind == "bbox":
            pg = cp.get("page")
            if not _is_int(pg) or not (1 <= pg <= 1000000):
                raise PreviewGateError(f"targets[{i}].page must be integer 1..1000000")
            if "rect" not in cp:
                raise PreviewGateError(f"targets[{i}] missing rect")
            try:
                validate_rect(cp["rect"])
            except ProtocolError as exc:
                raise PreviewGateError(f"targets[{i}].rect: {exc}") from exc
        elif kind == "field":
            fns = cp.get("field_names")
            if not isinstance(fns, list) or len(fns) == 0:
                raise PreviewGateError(f"targets[{i}].field_names must be non-empty array")
            for j, fn in enumerate(fns):
                if not isinstance(fn, str) or not (1 <= len(fn) <= 256):
                    raise PreviewGateError(f"targets[{i}].field_names[{j}] invalid")
        else:
            raise PreviewGateError(f"targets[{i}] unknown kind {kind!r}")
        if "expand_pt" in cp:
            ep = cp["expand_pt"]
            if not _is_num(ep) or not (0 <= ep <= 36):
                raise PreviewGateError(f"targets[{i}].expand_pt must be number 0..36")
        if "pages" in cp:
            try:
                validate_page_range(cp["pages"])
            except ProtocolError as exc:
                raise PreviewGateError(f"targets[{i}].pages: {exc}") from exc
        cloned.append(cp)
    _materialize_redact_targets(cloned)
    return cloned


def compute_preview_binding_hash(
    source_artifact_id: str,
    scope: str,
    dpi: int,
    re_ocr: bool,
    targets: Sequence[Any],
) -> str:
    """Compute canonical SHA-256 preview binding hash over normalized mandatory targets (B3)."""
    if not isinstance(source_artifact_id, str) or not _RE_ARTIFACT_ID.match(source_artifact_id):
        raise PreviewGateError("invalid source_artifact_id")
    if not scope:
        scope = "affected_pages"
    if scope not in ("affected_pages", "all_pages"):
        raise PreviewGateError(f"invalid scope {scope!r}")
    if dpi == 0:
        dpi = 300
    if not _is_int(dpi) or not (72 <= dpi <= 600) or not isinstance(re_ocr, bool):
        raise PreviewGateError("dpi must be int 72..600 and re_ocr must be bool")
    norm_targets = _normalize_and_validate_redact_targets(targets)
    return compute_canonical_hash(
        "",
        {
            "source_artifact_id": source_artifact_id,
            "scope": scope,
            "dpi": dpi,
            "re_ocr": re_ocr,
            "targets": norm_targets,
        },
    )


def verify_preview_binding(expected_hash: str, actual_hash: str) -> None:
    if (
        not isinstance(expected_hash, str)
        or not isinstance(actual_hash, str)
        or not _RE_SHA256_HEX.match(expected_hash)
        or not _RE_SHA256_HEX.match(actual_hash)
    ):
        raise PreviewBindingError("malformed preview_binding_hash")
    if not hmac.compare_digest(expected_hash, actual_hash):
        raise PreviewBindingError("preview_binding_hash does not match apply args")


def verify_preview_binding_for_args(
    expected_hash: str,
    source_artifact_id: str,
    scope: str,
    dpi: int,
    re_ocr: bool,
    targets: Sequence[Any],
) -> None:
    """Recompute normalized preview binding hash from apply args and verify in constant time (B3)."""
    try:
        actual = compute_preview_binding_hash(source_artifact_id, scope, dpi, re_ocr, targets)
    except ProtocolError as exc:
        raise PreviewBindingError(str(exc)) from exc
    verify_preview_binding(expected_hash, actual)


def compute_publish_clean_binding_hash(
    inputs: Sequence[str],
    redact_targets: Sequence[Any],
    overrides: Mapping[str, Any] | None = None,
) -> str:
    """Compute canonical SHA-256 preview binding hash for publish_clean (B3):
    binds ordered normalized inputs + mandatory normalized redact_targets + overrides."""
    if not isinstance(inputs, (list, tuple)) or not (1 <= len(inputs) <= 200):
        raise PreviewGateError("publish_clean binding requires 1..200 inputs")
    norm_inputs: list[str] = []
    for i, item in enumerate(inputs):
        if not isinstance(item, str):
            raise PreviewGateError(f"inputs[{i}] must be string ArtifactID")
        ns = _normalize_source_str(item)
        if not _RE_ARTIFACT_ID.match(ns):
            raise PreviewGateError(f"inputs[{i}] must be valid ArtifactID")
        norm_inputs.append(ns)
    norm_targets = _normalize_and_validate_redact_targets(redact_targets)
    obj: dict[str, Any] = {
        "recipe": "publish_clean",
        "inputs": norm_inputs,
        "redact_targets": norm_targets,
    }
    if overrides is not None and len(overrides) > 0:
        try:
            _validate_pipeline_overrides(overrides)
        except ProtocolError as exc:
            raise PreviewGateError(str(exc)) from exc
        obj["overrides"] = copy.deepcopy(dict(overrides))
    return compute_canonical_hash("", obj)


def verify_publish_clean_binding(
    expected_hash: str,
    inputs: Sequence[str],
    redact_targets: Sequence[Any],
    overrides: Mapping[str, Any] | None = None,
) -> None:
    try:
        actual = compute_publish_clean_binding_hash(inputs, redact_targets, overrides)
    except ProtocolError as exc:
        raise PreviewBindingError(str(exc)) from exc
    verify_preview_binding(expected_hash, actual)


def validate_stored_preview_binding(b: Any) -> None:
    """Validate a server-stored preview binding record (artifact.schema.json#/$defs/StoredPreviewBinding) (R4-1)."""
    if not isinstance(b, dict):
        raise PreviewBindingError("stored preview_binding must be object")
    _check_keys(
        b,
        {"tool", "preview_artifact_id", "preview_binding_hash", "targets"},
        {
            "tool",
            "preview_artifact_id",
            "preview_binding_hash",
            "source_artifact_id",
            "inputs",
            "scope",
            "dpi",
            "re_ocr",
            "targets",
            "overrides",
        },
        "StoredPreviewBinding",
        PreviewBindingError,
    )
    if not isinstance(b["preview_artifact_id"], str) or not _RE_ARTIFACT_ID.match(b["preview_artifact_id"]):
        raise PreviewBindingError("stored preview_artifact_id invalid")
    if not isinstance(b["preview_binding_hash"], str) or not _RE_SHA256_HEX.match(b["preview_binding_hash"]):
        raise PreviewBindingError("stored preview_binding_hash invalid")
    tool = b["tool"]
    if tool == "document_redact":
        if "inputs" in b or "overrides" in b:
            raise PreviewBindingError("document_redact stored binding forbids inputs/overrides")
        for req in ("source_artifact_id", "scope", "dpi", "re_ocr"):
            if req not in b:
                raise PreviewBindingError(f"document_redact stored binding missing {req}")
        try:
            computed = compute_preview_binding_hash(
                b["source_artifact_id"], b["scope"], b["dpi"], b["re_ocr"], b["targets"]
            )
        except ProtocolError as exc:
            raise PreviewBindingError(f"stored document_redact binding invalid: {exc}") from exc
        verify_preview_binding(b["preview_binding_hash"], computed)
    elif tool == "document_pipeline":
        for forb in ("source_artifact_id", "scope", "dpi", "re_ocr"):
            if forb in b:
                raise PreviewBindingError(f"document_pipeline stored binding forbids {forb}")
        if "inputs" not in b:
            raise PreviewBindingError("document_pipeline stored binding missing inputs")
        try:
            computed = compute_publish_clean_binding_hash(
                b["inputs"], b["targets"], b.get("overrides")
            )
        except ProtocolError as exc:
            raise PreviewBindingError(f"stored document_pipeline binding invalid: {exc}") from exc
        verify_preview_binding(b["preview_binding_hash"], computed)
    else:
        raise PreviewBindingError(f"unknown stored preview binding tool: {tool!r}")


def verify_apply_against_stored_preview_binding(
    store: Mapping[str, Mapping[str, Any]],
    preview_artifact_id: str,
    client_hash: str,
    source_artifact_id: str,
    scope: str,
    dpi: int,
    re_ocr: bool,
    targets: Sequence[Any],
) -> None:
    """Server-side lookup and verification for document_redact(mode='apply') (R4-1)."""
    if not isinstance(preview_artifact_id, str) or not _RE_ARTIFACT_ID.match(preview_artifact_id):
        raise PreviewBindingError("invalid preview_artifact_id")
    if not isinstance(client_hash, str) or not _RE_SHA256_HEX.match(client_hash):
        raise PreviewBindingError("missing or malformed preview_binding_hash")
    stored = store.get(preview_artifact_id)
    if stored is None:
        raise PreviewBindingError(f"unknown preview_artifact_id: {preview_artifact_id!r}")
    if stored.get("tool") != "document_redact" or stored.get("preview_artifact_id") != preview_artifact_id:
        raise PreviewBindingError("stored binding tool/id mismatch")
    validate_stored_preview_binding(stored)
    verify_preview_binding(stored["preview_binding_hash"], client_hash)
    eff_scope = scope or "affected_pages"
    eff_dpi = 300 if dpi == 0 else dpi
    stored_scope = stored.get("scope") or "affected_pages"
    stored_dpi = 300 if stored.get("dpi", 0) == 0 else stored["dpi"]
    if (
        stored.get("source_artifact_id") != source_artifact_id
        or stored_scope != eff_scope
        or stored_dpi != eff_dpi
        or stored.get("re_ocr") is not re_ocr
    ):
        raise PreviewBindingError("apply target identifying field mismatch against stored preview binding")
    try:
        norm_req = _normalize_and_validate_redact_targets(targets)
        norm_stored = _normalize_and_validate_redact_targets(stored["targets"])
    except ProtocolError as exc:
        raise PreviewBindingError(str(exc)) from exc
    if not hmac.compare_digest(canonical_json(norm_req), canonical_json(norm_stored)):
        raise PreviewBindingError("normalized apply targets do not match stored preview targets")
    verify_preview_binding_for_args(
        stored["preview_binding_hash"], source_artifact_id, eff_scope, eff_dpi, re_ocr, targets
    )


def verify_publish_clean_against_stored_preview_binding(
    store: Mapping[str, Mapping[str, Any]],
    preview_artifact_id: str,
    client_hash: str,
    inputs: Sequence[str],
    redact_targets: Sequence[Any],
    overrides: Mapping[str, Any] | None = None,
) -> None:
    """Server-side lookup and verification for document_pipeline(recipe='publish_clean') (R4-1)."""
    if not isinstance(preview_artifact_id, str) or not _RE_ARTIFACT_ID.match(preview_artifact_id):
        raise PreviewBindingError("invalid preview_artifact_id")
    if not isinstance(client_hash, str) or not _RE_SHA256_HEX.match(client_hash):
        raise PreviewBindingError("missing or malformed preview_binding_hash")
    stored = store.get(preview_artifact_id)
    if stored is None:
        raise PreviewBindingError(f"unknown preview_artifact_id: {preview_artifact_id!r}")
    if stored.get("tool") != "document_pipeline" or stored.get("preview_artifact_id") != preview_artifact_id:
        raise PreviewBindingError("stored binding tool/id mismatch")
    validate_stored_preview_binding(stored)
    verify_preview_binding(stored["preview_binding_hash"], client_hash)
    stored_inputs = stored.get("inputs", [])
    if len(stored_inputs) != len(inputs) or any(
        _normalize_source_str(a) != _normalize_source_str(b) for a, b in zip(inputs, stored_inputs)
    ):
        raise PreviewBindingError("publish_clean inputs mismatch against stored preview")
    verify_publish_clean_binding(stored["preview_binding_hash"], inputs, redact_targets, overrides)


def is_valid_error_code(code: Any) -> bool:
    return isinstance(code, str) and code in ERROR_CODES


def validate_structured_error(err: Mapping[str, Any]) -> None:
    _check_keys(
        err,
        required={"error_code", "error"},
        allowed={"error_code", "error", "hint", "next_action", "retry_after_ms", "needs_input"},
        ctx="StructuredError",
    )
    code = err["error_code"]
    if not is_valid_error_code(code):
        raise InvalidErrorCodeError(f"invalid error_code: {code!r}")
    msg = err["error"]
    if not isinstance(msg, str) or not (1 <= len(msg) <= 1024):
        raise ProtocolError("StructuredError.error must be 1..1024 codepoints")
    if "hint" in err:
        if not isinstance(err["hint"], str) or not (1 <= len(err["hint"]) <= 512):
            raise ProtocolError("StructuredError.hint must be 1..512 codepoints")
    if "next_action" in err:
        if not isinstance(err["next_action"], str) or not (1 <= len(err["next_action"]) <= 128):
            raise ProtocolError("StructuredError.next_action must be 1..128 codepoints")
    if "retry_after_ms" in err:
        v = err["retry_after_ms"]
        if not _is_int(v) or not (0 <= v <= 3600000):
            raise ProtocolError("StructuredError.retry_after_ms out of range")
    if code == "needs_input" and "needs_input" not in err:
        raise ProtocolError("error_code=needs_input requires needs_input list")
    if code not in ("needs_input", "password_required") and "needs_input" in err:
        raise ProtocolError("needs_input only allowed for needs_input or password_required")
    if "needs_input" in err:
        items = err["needs_input"]
        if not isinstance(items, list) or not (1 <= len(items) <= 32):
            raise ProtocolError("StructuredError.needs_input must be list of 1..32 strings")
        seen: set[str] = set()
        for item in items:
            if not isinstance(item, str) or not (1 <= len(item) <= 128) or item in seen:
                raise ProtocolError("StructuredError.needs_input item invalid or duplicate")
            seen.add(item)


def validate_truncation_meta(
    tm: Mapping[str, Any], known_fields: set[str] | frozenset[str] | None = None
) -> None:
    _check_keys(
        tm,
        required={"truncated", "reason", "unit", "original_size", "returned_size"},
        allowed={
            "truncated",
            "reason",
            "unit",
            "original_size",
            "returned_size",
            "truncated_fields",
            "artifact_id",
            "cursor",
        },
        ctx="TruncationMeta",
    )
    if tm["truncated"] is not True:
        raise ProtocolError("truncation.truncated must be true")
    if tm["reason"] not in ("field_limit", "aggregate_budget", "item_limit", "inline_result_budget"):
        raise ProtocolError(f"invalid truncation reason: {tm['reason']!r}")
    if tm["unit"] not in ("bytes", "codepoints", "items"):
        raise ProtocolError(f"invalid truncation unit: {tm['unit']!r}")
    orig = tm["original_size"]
    ret = tm["returned_size"]
    if not _is_int(orig) or not _is_int(ret) or orig < 1 or ret < 0 or ret >= orig:
        raise ProtocolError("truncation requires 0 <= returned_size < original_size")
    if tm["reason"] == "field_limit" and "truncated_fields" not in tm:
        raise ProtocolError("truncation reason=field_limit requires non-empty truncated_fields")
    if "truncated_fields" in tm:
        tfs = tm["truncated_fields"]
        if not isinstance(tfs, list) or not (1 <= len(tfs) <= 64):
            raise ProtocolError("truncated_fields must be array of 1..64 strings")
        seen_tf: set[str] = set()
        for f in tfs:
            if (
                not isinstance(f, str)
                or not (1 <= len(f) <= 128)
                or "\r" in f
                or "\n" in f
                or not _RE_TRUNCATED_FIELD.match(f)
            ):
                raise ProtocolError(f"invalid truncated_fields entry {f!r}")
            if f in seen_tf:
                raise ProtocolError(f"duplicate truncated_fields entry {f!r}")
            seen_tf.add(f)
            if known_fields is not None and f not in known_fields:
                # Exact dotted-path membership (R5-a): known_fields must
                # contain every dotted path present in the parent, including
                # intermediate paths; "a.b.c" with only "a" known is phantom.
                raise ProtocolError(f"phantom truncated_fields entry {f!r} not present in object")
    if tm["reason"] == "inline_result_budget":
        if (
            "artifact_id" not in tm
            or not isinstance(tm["artifact_id"], str)
            or not _RE_ARTIFACT_ID.match(tm["artifact_id"])
        ):
            raise ProtocolError("inline_result_budget requires valid artifact_id")
        if tm["unit"] != "bytes" or ret != 0 or orig <= MAX_INLINE_RESULT_BYTES:
            raise ProtocolError(
                f"inline_result_budget requires unit='bytes', returned_size=0, original_size>{MAX_INLINE_RESULT_BYTES}"
            )
    if "artifact_id" in tm and (
        not isinstance(tm["artifact_id"], str) or not _RE_ARTIFACT_ID.match(tm["artifact_id"])
    ):
        raise ProtocolError("invalid truncation.artifact_id")
    if "cursor" in tm and (
        not isinstance(tm["cursor"], str) or not _RE_CURSOR_TOKEN.match(tm["cursor"])
    ):
        raise ProtocolError("invalid truncation.cursor")


def validate_truncated_envelope(
    truncated: Any,
    tm: Mapping[str, Any] | None,
    known_fields: set[str] | frozenset[str] | None = None,
) -> None:
    """Enforce parent-level truncation coherence (R4-9):
    truncated=False forbids truncation metadata; truncated=True requires valid TruncationMeta."""
    if not isinstance(truncated, bool):
        raise ProtocolError("truncated flag must be bool")
    if not truncated:
        if tm is not None:
            raise ProtocolError("truncation metadata forbidden when truncated=False")
        return
    if tm is None:
        raise ProtocolError("truncated=True requires truncation metadata")
    validate_truncation_meta(tm, known_fields=known_fields)


def known_field_paths(obj: Mapping[str, Any]) -> set[str]:
    """Every field path present in obj (intermediate paths included), for
    validate_truncation_meta known_fields so deep truncated_fields entries
    are phantom-checked against the full path, not only the top segment
    (R5-a). Array elements contribute both indexed paths (items[0],
    items[0].title, matrix[0][1].text) and generic element paths with array
    levels elided (items.title, matrix.text), so a field_limit entry may
    name either one element's field or the field across elements (R6); the
    truncated_fields pattern accepts exactly these forms. Traversal is
    iterative and stops descending at MAX_JSON_DEPTH container depth, so
    deeply nested values terminate instead of raising RecursionError; paths
    at the depth boundary are still included. Cyclic and branching shared
    structures are bounded two ways (R7): a container that is already an
    ancestor of itself (by identity) is not descended into again -- its
    path is included, its repeated subtree is not -- while a container
    shared between siblings is walked under each sibling; and the result
    is capped at MAX_KNOWN_FIELD_PATHS paths, beyond which traversal stops
    and returns the partial set (fail-closed for phantom checks)."""
    out: set[str] = set()
    ancestors: set[int] = {id(obj)}
    capped = False

    def add_path(path: str) -> bool:
        nonlocal capped
        if path in out:
            return True
        if len(out) >= MAX_KNOWN_FIELD_PATHS:
            capped = True
            return False
        out.add(path)
        return True

    # (indexed path, generic path, value, container depth, is_exit_marker)
    stack: list[tuple[str, str, Any, int, bool]] = []

    def push(indexed: str, generic: str, value: Any, depth: int) -> bool:
        if not add_path(indexed) or not add_path(generic):
            return False
        stack.append((indexed, generic, value, depth, False))
        return True

    for k, v in obj.items():
        if isinstance(k, str):
            if not push(k, k, v, 2):
                return out
    while stack and not capped:
        indexed, generic, value, depth, is_exit = stack.pop()
        if is_exit:
            ancestors.discard(id(value))
            continue
        if depth > MAX_JSON_DEPTH:
            continue
        if isinstance(value, (dict, list, tuple)):
            if id(value) in ancestors:
                continue  # cycle: path already recorded, do not re-descend
            ancestors.add(id(value))
            stack.append((indexed, generic, value, depth, True))
        if isinstance(value, dict):
            for k, v in value.items():
                if isinstance(k, str):
                    if not push(f"{indexed}.{k}", f"{generic}.{k}", v, depth + 1):
                        break
        elif isinstance(value, (list, tuple)):
            for i, elem in enumerate(value):
                if not push(f"{indexed}[{i}]", generic, elem, depth + 1):
                    break
    return out


def _validate_error_data(ed: Any) -> None:
    _check_keys(
        ed,
        required=set(),
        allowed={
            "failed_index",
            "failed_op",
            "unusable_pages",
            "missing_fields",
            "residue_channels",
            "partial",
            "details",
        },
        ctx="ErrorData",
    )
    if "failed_index" in ed and (not _is_int(ed["failed_index"]) or ed["failed_index"] < 0):
        raise ProtocolError("error_data.failed_index invalid")
    if "failed_op" in ed and (
        not isinstance(ed["failed_op"], str) or not (1 <= len(ed["failed_op"]) <= 64)
    ):
        raise ProtocolError("error_data.failed_op invalid")
    if "unusable_pages" in ed:
        ups = ed["unusable_pages"]
        if not isinstance(ups, list) or len(ups) > 2000:
            raise ProtocolError("error_data.unusable_pages invalid")
        for p in ups:
            if not _is_int(p) or not (1 <= p <= 1000000):
                raise ProtocolError("error_data.unusable_pages item invalid")
    if "missing_fields" in ed:
        mf = ed["missing_fields"]
        if not isinstance(mf, list) or len(mf) > 64 or not all(isinstance(x, str) and 1 <= len(x) <= 128 for x in mf):
            raise ProtocolError("error_data.missing_fields invalid")
    if "residue_channels" in ed:
        rc = ed["residue_channels"]
        if not isinstance(rc, list) or len(rc) > 16 or not all(isinstance(x, str) and 1 <= len(x) <= 64 for x in rc):
            raise ProtocolError("error_data.residue_channels invalid")
    if "partial" in ed and not isinstance(ed["partial"], bool):
        raise ProtocolError("error_data.partial must be bool")
    if "details" in ed:
        det = ed["details"]
        if not isinstance(det, dict) or len(det) > 32:
            raise ProtocolError("error_data.details invalid")
        for k, v in det.items():
            if isinstance(v, str):
                if len(v) > 256:
                    raise ProtocolError(f"error_data.details[{k!r}] too long")
            elif isinstance(v, bool) or _is_num(v):
                pass
            else:
                raise ProtocolError(f"error_data.details[{k!r}] unsupported type")
    encoded = canonical_json(ed)
    if len(encoded) > MAX_ERROR_DATA_BYTES:
        raise ErrorDataTooLargeError(f"error_data exceeds {MAX_ERROR_DATA_BYTES} bytes")


def _validate_produced_file(pf: Any, idx: int) -> None:
    _check_keys(
        pf,
        required={"rel_path", "sha256", "bytes", "media_type"},
        allowed={"rel_path", "sha256", "bytes", "media_type", "role", "retention", "label"},
        ctx=f"produced_files[{idx}]",
    )
    rp = pf["rel_path"]
    if not isinstance(rp, str) or len(rp) > 512 or not _RE_REL_STAGING_PATH.match(rp):
        raise ProtocolError(f"produced_files[{idx}].rel_path invalid")
    if not isinstance(pf["sha256"], str) or not _RE_SHA256_HEX.match(pf["sha256"]):
        raise ProtocolError(f"produced_files[{idx}].sha256 invalid")
    if not _is_int(pf["bytes"]) or pf["bytes"] < 0:
        raise ProtocolError(f"produced_files[{idx}].bytes invalid")
    mt = pf["media_type"]
    if not isinstance(mt, str) or not (3 <= len(mt) <= 128):
        raise ProtocolError(f"produced_files[{idx}].media_type invalid")
    if "role" in pf and (not isinstance(pf["role"], str) or pf["role"] not in PRODUCED_ROLES):
        raise ProtocolError(f"produced_files[{idx}].role invalid")
    if "retention" in pf and (
        not isinstance(pf["retention"], str) or pf["retention"] not in RETENTION_CLASSES
    ):
        raise ProtocolError(f"produced_files[{idx}].retention invalid")
    if "label" in pf and not _validate_label(pf["label"]):
        raise ProtocolError(f"produced_files[{idx}].label invalid")


# Form-field whitelist states (R7): the whitelist is exact-case and
# shape-aware, entered ONLY through the exact keys below, only at the exact
# structural position, and only with the exact container shape, so case
# variants (Values, RECORDS, Params, Overrides), array wrapping
# (values:[{...}], params:[{records:...}], overrides:[{field_overrides:...}]),
# map-for-array substitution (records:{...}), and double array wrapping
# (records:[[{...}]]) can never smuggle secret-named keys past the scan.
# Any other shape is scanned as ordinary protocol args (and rejected by
# safety validation where the schema shape is mandatory). Mirrors Go
# formScanState/formChildState.
_SCAN_NORMAL = "normal"
_SCAN_ROOT = "root"
_SCAN_PIPELINE_PARAMS = "pipeline_params"
_SCAN_PIPELINE_OVERRIDES = "pipeline_overrides"
_SCAN_FORM_FIELD_MAP = "form_field_map"  # values / records[i], 1..500 entries
_SCAN_FIELD_OVERRIDES_MAP = "field_overrides_map"  # 1..200 entries
_SCAN_FORM_RECORDS = "form_records"  # exactly one array level of field maps


def _form_child_state(
    tool: str, recipe: str, state: str, key: str, val: Any, strict_shape: bool
) -> str:
    """Scan state for a map entry value, enforcing whitelisted shapes.
    strict_shape=True (secret scan) raises on a whitelisted key carrying the
    wrong container shape; strict_shape=False (null walk) demotes wrong
    shapes to ordinary scanning, where explicit nulls still reject."""

    def shape_err(want: str) -> str:
        if strict_shape:
            raise SafetyConditionalError(f"{key} must be {want}")
        return _SCAN_NORMAL

    if state == _SCAN_ROOT:
        if tool == "form_fill" and key == "values":
            if not isinstance(val, dict):
                return shape_err("an object (field-name map), not an array or scalar")
            return _SCAN_FORM_FIELD_MAP
        if tool == "form_fill" and key == "records":
            if not isinstance(val, (list, tuple)):
                return shape_err("an array of field-name maps, not an object or scalar")
            return _SCAN_FORM_RECORDS
        if tool == "document_pipeline" and key == "params":
            return _SCAN_PIPELINE_PARAMS if isinstance(val, dict) else _SCAN_NORMAL
        if tool == "document_pipeline" and key == "overrides":
            return _SCAN_PIPELINE_OVERRIDES if isinstance(val, dict) else _SCAN_NORMAL
    elif state == _SCAN_PIPELINE_PARAMS:
        # params.records is a field-name map array only for form_fill_batch;
        # for any other recipe it is an unknown param scanned as ordinary args.
        if key == "records" and recipe == "form_fill_batch":
            if not isinstance(val, (list, tuple)):
                return shape_err("an array of field-name maps, not an object or scalar")
            return _SCAN_FORM_RECORDS
    elif state == _SCAN_PIPELINE_OVERRIDES:
        if key == "field_overrides":
            if not isinstance(val, dict):
                return shape_err("an object (field-name map), not an array or scalar")
            return _SCAN_FIELD_OVERRIDES_MAP
    return _SCAN_NORMAL


def _looks_like_host_path(s: str) -> bool:
    if not s:
        return False
    sl = s.lower()
    if (
        "\x00" in s
        or s.startswith("/")
        or s.startswith("~/")
        or s.startswith("\\")
        or sl.startswith("file://")
        or _RE_WIN_DRIVE.match(s)
    ):
        return True
    if "/" in s or "\\" in s:
        for seg in s.replace("\\", "/").split("/"):
            if seg == "..":
                return True
    return False


def _is_path_bearing_key(kl: str) -> bool:
    kn = _normalize_secret_key(kl)
    if kn in ("path", "filepath", "filename", "exportpath", "exportedpath", "dirpath", "directory"):
        return True
    return (
        kl.endswith("_path")
        or kl.endswith("_dir")
        or kl.endswith("_file")
        or kn.endswith("filepath")
        or kn.endswith("filename")
        or kn.endswith("exportpath")
    )


def _validate_quad_overrides_map(raw: Any) -> None:
    if not isinstance(raw, dict) or not (1 <= len(raw) <= 200):
        raise ProtocolError("quad_overrides must be non-empty object (1..200 entries)")
    for k, val in raw.items():
        if not isinstance(k, str) or "\r" in k or "\n" in k or not _RE_QUAD_OVERRIDE_KEY.match(k):
            raise ProtocolError(f"invalid quad_overrides key {k!r}")
        validate_quad(val)


def _scan_worker_args_node(
    tool: str, recipe: str, state: str, node: Any, refs: set[str]
) -> None:
    if isinstance(node, dict):
        if state in (_SCAN_FORM_FIELD_MAP, _SCAN_FIELD_OVERRIDES_MAP):
            # Whitelisted form/field-name map: keys are document field
            # names, values MUST be scalars, never nested smuggling objects.
            max_entries = 200 if state == _SCAN_FIELD_OVERRIDES_MAP else 500
            if not (1 <= len(node) <= max_entries):
                raise SafetyConditionalError(
                    f"form field map must have 1..{max_entries} entries"
                )
            for k, val in node.items():
                if val is not None and not (isinstance(val, (str, bool)) or _is_num(val)):
                    raise SecretViolationError(
                        f"non-scalar or invalid value in form field map key {k!r}"
                    )
            return
        for k, val in node.items():
            kl = k.lower()
            if k in ("password_ref", "owner_password_ref"):
                if not isinstance(val, str) or not _RE_PASSWORD_REF.match(val):
                    raise SecretViolationError(f"invalid {k} value")
                refs.add(val)
                continue
            if _is_forbidden_secret_key(k):
                raise SecretViolationError(f"inline secret key {k!r} forbidden in args")
            if _is_path_bearing_key(kl):
                if not isinstance(val, str):
                    raise HostPathSmugglingError(
                        f"path-bearing key {k!r} must not carry non-string value in worker args"
                    )
                if kl == "export_path" or _looks_like_host_path(val) or "/" in val or "\\" in val:
                    raise HostPathSmugglingError(f"key {k!r} cannot carry host path in worker args")
            if kl == "artifact_id" or kl == "source" or kl.endswith("_artifact_id"):
                if not isinstance(val, str) or not _RE_ARTIFACT_ID.match(val):
                    raise HostPathSmugglingError(
                        f"key {k!r} must be normalized ArtifactID in worker args"
                    )
                continue
            if kl in ("artifact_ids", "sources", "inputs") or kl.endswith("_artifact_ids"):
                # Typed tuple sources/inputs scan as their JSON array form
                # (R6), as Go []string does; set/frozenset stay rejected
                # (unordered, and canonical_json does not support them).
                if not isinstance(val, (list, tuple)) or len(val) == 0:
                    raise HostPathSmugglingError(f"key {k!r} must be non-empty array of ArtifactID")
                for i, elem in enumerate(val):
                    if not isinstance(elem, str) or not _RE_ARTIFACT_ID.match(elem):
                        raise HostPathSmugglingError(
                            f"{k}[{i}] must be normalized ArtifactID in worker args"
                        )
                continue
            if kl == "quad_overrides":
                _validate_quad_overrides_map(val)
                continue
            child_state = _form_child_state(tool, recipe, state, k, val, True)
            _scan_worker_args_node(tool, recipe, child_state, val, refs)
    elif isinstance(node, (list, tuple)):
        if state == _SCAN_FORM_RECORDS:
            # Exactly one array level of field-name maps (R7): a nested
            # array element ([[{...}]]) or scalar element is a shape
            # violation, never a whitelisted map. Tuples are the Python
            # typed form of the JSON array and remain legitimate here.
            if not (1 <= len(node) <= 500):
                raise SafetyConditionalError(
                    "records must be an array of 1..500 field-name maps"
                )
            for i, elem in enumerate(node):
                if not isinstance(elem, dict):
                    raise SafetyConditionalError(
                        f"records[{i}] must be an object (field-name map), "
                        "not an array or scalar"
                    )
                _scan_worker_args_node(tool, recipe, _SCAN_FORM_FIELD_MAP, elem, refs)
            return
        # Tuples scan as their JSON array form (R6): a secret key or host
        # path nested in a tuple must not bypass the scan merely because
        # canonical_json would encode the tuple as an array.
        for elem in node:
            _scan_worker_args_node(tool, recipe, _SCAN_NORMAL, elem, refs)
    elif isinstance(node, str):
        if _looks_like_host_path(node):
            raise HostPathSmugglingError(f"bare host path value {node!r} forbidden in worker args")
    elif node is None or isinstance(node, (bool, int, float)):
        pass
    else:
        # set/frozenset/bytes/non-dict mappings and other typed values have
        # no canonical JSON form here; fail closed instead of skipping
        # their contents in the scan (R6).
        raise SecretViolationError(
            f"unsupported typed value {type(node).__name__} in worker args"
        )


def validate_worker_args(
    tool: str, args: Mapping[str, Any], secrets: Mapping[str, Any] | None
) -> None:
    """Complete direct-API args gate, matching Go ValidateWorkerArgs:
    secrets parity, max depth, safety conditionals for every tool,
    canonical normalized size cap, and context-aware inline secret / host
    path rejection. The secret-key denylist is non-exhaustive
    defense-in-depth behind the closed tool schemas, never the primary
    gate; normalize_tool_args alone is not a substitute."""
    _check_max_depth_value(args, MAX_JSON_DEPTH)
    if tool not in WORKER_TOOL_NAMES:
        raise ProtocolError(f"unknown worker tool: {tool!r}")
    if tool in WORKER_SECRET_FORBIDDEN_TOOLS and secrets is not None:
        raise SecretViolationError(f"tool {tool!r} forbids secrets")
    if secrets is not None:
        if not isinstance(secrets, dict) or not (1 <= len(secrets) <= 16):
            raise SecretViolationError("secrets must be an object with 1..16 entries")
        for ref, val in secrets.items():
            if not isinstance(ref, str) or not _RE_PASSWORD_REF.match(ref):
                raise SecretViolationError(f"invalid secret ref key {ref!r}")
            if not isinstance(val, str) or not (1 <= len(val) <= 512):
                raise SecretViolationError(f"secret value for {ref!r} must be 1..512 codepoints")

    refs: set[str] = set()
    recipe = ""
    if tool == "document_pipeline" and isinstance(args.get("recipe"), str):
        recipe = args["recipe"]
    _scan_worker_args_node(tool, recipe, _SCAN_ROOT, args, refs)

    if not refs:
        if secrets:
            raise SecretViolationError(
                "unreferenced secrets provided when args contain no password_ref"
            )
    else:
        if tool in WORKER_SECRET_FORBIDDEN_TOOLS:
            raise SecretViolationError(f"tool {tool!r} does not allow password_ref")
        if not secrets:
            raise SecretViolationError(f"missing secrets for referenced password_ref(s): {sorted(refs)}")
        missing = refs - set(secrets.keys())
        if missing:
            raise SecretViolationError(f"missing secret(s) for referenced password_ref: {sorted(missing)}")
        extra = set(secrets.keys()) - refs
        if extra:
            raise SecretViolationError(f"unreferenced secret(s) forbidden: {sorted(extra)}")

    validate_tool_input_safety(tool, args)
    norm_args = normalize_tool_args(tool, args)
    args_bytes = canonical_json(norm_args)
    if len(args_bytes) > MAX_WORKER_ARGS_BYTES:
        raise ArgsTooLargeError(f"request.args exceeds MAX_WORKER_ARGS_BYTES ({len(args_bytes)})")


def validate_frame(frame: Mapping[str, Any]) -> None:
    """Strictly validate any of the 10 v1 worker wire frame types."""
    if not isinstance(frame, dict):
        raise ProtocolError("frame must be a JSON object")
    _check_max_depth_value(frame, MAX_JSON_DEPTH)
    _reject_nulls_recursive(frame, False, "", ProtocolError)
    if "proto" not in frame or "type" not in frame:
        raise ProtocolError("frame missing proto or type")
    proto = frame["proto"]
    if not _is_int(proto) or proto != PROTO_VERSION:
        raise InvalidProtoError(f"unsupported proto version: {proto!r}")
    ftype = frame["type"]
    if not isinstance(ftype, str):
        raise ProtocolError("frame type must be string")

    if ftype == "hello":
        _check_keys(frame, {"proto", "type"}, {"proto", "type", "client_version"}, "HelloFrame")
        if "client_version" in frame:
            cv = frame["client_version"]
            if not isinstance(cv, str) or not (1 <= len(cv) <= 64):
                raise ProtocolError("client_version invalid")
        return

    if ftype == "hello_ack":
        _check_keys(
            frame,
            {
                "proto",
                "type",
                "worker_version",
                "deployment_profile",
                "arch",
                "heavy_slots",
                "light_slots",
                "engines",
                "models",
            },
            {
                "proto",
                "type",
                "worker_version",
                "image_digest",
                "deployment_profile",
                "arch",
                "heavy_slots",
                "light_slots",
                "engines",
                "models",
                "warnings",
            },
            "HelloAckFrame",
        )
        wv = frame["worker_version"]
        if not isinstance(wv, str) or not (1 <= len(wv) <= 64):
            raise ProtocolError("worker_version invalid")
        if "image_digest" in frame:
            if not isinstance(frame["image_digest"], str) or not _RE_ARTIFACT_ID.match(
                frame["image_digest"]
            ):
                raise ProtocolError("image_digest invalid")
        if frame["deployment_profile"] not in ("vm-doc", "pi-doc", "off"):
            raise ProtocolError("deployment_profile invalid")
        if frame["arch"] not in ("amd64", "arm64"):
            raise ProtocolError("arch invalid")
        if not _is_int(frame["heavy_slots"]) or not (1 <= frame["heavy_slots"] <= 4):
            raise ProtocolError("heavy_slots out of range 1..4")
        if not _is_int(frame["light_slots"]) or not (1 <= frame["light_slots"] <= 8):
            raise ProtocolError("light_slots out of range 1..8")
        engines = frame["engines"]
        if not isinstance(engines, list) or len(engines) > 64:
            raise ProtocolError("engines must be list <=64")
        seen_eng: set[str] = set()
        for i, eng in enumerate(engines):
            _check_keys(
                eng,
                {"name", "available"},
                {"name", "version", "available", "license"},
                f"engines[{i}]",
            )
            if not isinstance(eng["name"], str) or not (1 <= len(eng["name"]) <= 64):
                raise ProtocolError(f"engines[{i}].name invalid")
            if eng["name"] in seen_eng:
                raise ProtocolError(f"duplicate engine capability {eng['name']!r}")
            seen_eng.add(eng["name"])
            if not isinstance(eng["available"], bool):
                raise ProtocolError(f"engines[{i}].available must be bool")
            if "version" in eng and (
                not isinstance(eng["version"], str) or not (1 <= len(eng["version"]) <= 64)
            ):
                raise ProtocolError(f"engines[{i}].version invalid")
            if "license" in eng and (
                not isinstance(eng["license"], str) or not (1 <= len(eng["license"]) <= 64)
            ):
                raise ProtocolError(f"engines[{i}].license invalid")
        models = frame["models"]
        if not isinstance(models, list) or len(models) > 64:
            raise ProtocolError("models must be list <=64")
        seen_mod: set[str] = set()
        for i, mod in enumerate(models):
            _check_keys(
                mod,
                {"name", "sha256", "verified"},
                {"name", "sha256", "verified", "license"},
                f"models[{i}]",
            )
            if not isinstance(mod["name"], str) or not (1 <= len(mod["name"]) <= 128):
                raise ProtocolError(f"models[{i}].name invalid")
            if mod["name"] in seen_mod:
                raise ProtocolError(f"duplicate model capability {mod['name']!r}")
            seen_mod.add(mod["name"])
            if not isinstance(mod["sha256"], str) or not _RE_SHA256_HEX.match(mod["sha256"]):
                raise ProtocolError(f"models[{i}].sha256 invalid")
            if not isinstance(mod["verified"], bool):
                raise ProtocolError(f"models[{i}].verified must be bool")
            if "license" in mod and (
                not isinstance(mod["license"], str) or not (1 <= len(mod["license"]) <= 64)
            ):
                raise ProtocolError(f"models[{i}].license invalid")
        if "warnings" in frame:
            _validate_warnings(frame["warnings"])
        return

    if ftype == "health":
        _check_keys(frame, {"proto", "type"}, {"proto", "type"}, "HealthFrame")
        return

    if ftype == "health_ack":
        _check_keys(
            frame,
            {"proto", "type", "ok", "heavy_busy", "heavy_slots", "light_busy", "light_slots"},
            {
                "proto",
                "type",
                "ok",
                "heavy_busy",
                "heavy_slots",
                "light_busy",
                "light_slots",
                "queue_depth",
                "uptime_s",
                "rss_bytes",
                "warnings",
            },
            "HealthAckFrame",
        )
        if not isinstance(frame["ok"], bool):
            raise ProtocolError("health_ack.ok must be bool")
        hs = frame["heavy_slots"]
        ls = frame["light_slots"]
        hb = frame["heavy_busy"]
        lb = frame["light_busy"]
        if not _is_int(hs) or not (1 <= hs <= 4):
            raise ProtocolError("health_ack.heavy_slots out of range 1..4")
        if not _is_int(ls) or not (1 <= ls <= 8):
            raise ProtocolError("health_ack.light_slots out of range 1..8")
        if not _is_int(hb) or not (0 <= hb <= hs):
            raise ProtocolError("health_ack.heavy_busy exceeds heavy_slots")
        if not _is_int(lb) or not (0 <= lb <= ls):
            raise ProtocolError("health_ack.light_busy exceeds light_slots")
        for k in ("queue_depth", "uptime_s", "rss_bytes"):
            if k in frame and (not _is_int(frame[k]) or frame[k] < 0):
                raise ProtocolError(f"health_ack.{k} must be non-negative int")
        if "warnings" in frame:
            _validate_warnings(frame["warnings"])
        return

    if ftype == "request":
        _check_keys(
            frame,
            {"proto", "type", "request_id", "tool", "slot", "args", "deadline_ms"},
            {
                "proto",
                "type",
                "request_id",
                "job_id",
                "tool",
                "slot",
                "args",
                "deadline_ms",
                "principal_hash",
                "corpus_grants",
                "corpus_grants_truncated",
                "secrets",
            },
            "RequestFrame",
        )
        if not isinstance(frame["request_id"], str) or not _RE_REQUEST_ID.match(
            frame["request_id"]
        ):
            raise ProtocolError("request_id invalid")
        tool = frame["tool"]
        if not isinstance(tool, str) or tool not in WORKER_TOOL_NAMES:
            raise ProtocolError(f"tool {tool!r} is not in 17-tool WorkerToolName enum")
        slot = frame["slot"]
        if slot not in ("light", "heavy"):
            raise ProtocolError(f"invalid slot: {slot!r}")
        dm = frame["deadline_ms"]
        if not _is_int(dm):
            raise ProtocolError("deadline_ms must be int")
        if tool in WORKER_SYNC_LIGHT_TOOLS:
            if "job_id" in frame:
                raise ProtocolError(f"sync tool {tool!r} must not carry job_id")
            if slot != "light":
                raise ProtocolError(f"sync tool {tool!r} requires slot='light'")
            if not (100 <= dm <= 25000):
                raise ProtocolError(f"sync tool {tool!r} deadline_ms must be 100..25000")
        else:
            if (
                "job_id" not in frame
                or not isinstance(frame["job_id"], str)
                or not _RE_JOB_ID.match(frame["job_id"])
            ):
                raise ProtocolError(f"async tool {tool!r} requires valid job_id")
            if not (1000 <= dm <= 3600000):
                raise ProtocolError(f"async tool {tool!r} deadline_ms must be 1000..3600000")
            if tool == "document_sanitize" and slot != "light":
                raise ProtocolError("document_sanitize requires slot='light'")
            if tool in WORKER_HEAVY_ASYNC_TOOLS and slot != "heavy":
                raise ProtocolError(f"tool {tool!r} requires slot='heavy'")
        if "principal_hash" in frame and (
            not isinstance(frame["principal_hash"], str)
            or not _RE_PRINCIPAL_HASH.match(frame["principal_hash"])
        ):
            raise ProtocolError("principal_hash invalid")
        if "corpus_grants" in frame or (
            "corpus_grants_truncated" in frame
        ):
            # Grant set is corpus-reconcile input only: it must
            # ride a principal-scoped corpus tool frame, bounded
            # so the frame/child budgets hold.
            if tool not in ("corpus_ingest", "document_search") or (
                tool == "document_search"
                and isinstance(frame.get("args"), dict)
                and frame["args"].get("scope") != "corpus"
            ):
                raise ProtocolError(
                    "corpus_grants on non-corpus tool")
            if "principal_hash" not in frame:
                raise ProtocolError(
                    "corpus_grants without principal_hash")
            grants = frame.get("corpus_grants")
            if "corpus_grants" in frame:
                # Present means a real list: null is not absence,
                # and entry types are checked before the duplicate
                # set so an unhashable entry is a ProtocolError,
                # never a TypeError escaping the gate.
                if (
                    not isinstance(grants, list)
                    or len(grants) > 20000
                    or any(
                        not isinstance(g, str)
                        or not _RE_ARTIFACT_ID.match(g)
                        for g in grants
                    )
                    or len(set(grants)) != len(grants)
                ):
                    raise ProtocolError("corpus_grants invalid")
            if "corpus_grants_truncated" in frame and not isinstance(
                frame["corpus_grants_truncated"], bool
            ):
                raise ProtocolError(
                    "corpus_grants_truncated invalid")
            if frame.get("corpus_grants_truncated") is True and (
                not isinstance(grants, list) or len(grants) != 20000
            ):
                # Host invariant: truncated means the set exceeded
                # the cap, so the prefix is exactly cap-sized. A
                # truncated flag without that prefix is a broken
                # frame, not a smaller authoritative set.
                raise ProtocolError(
                    "corpus_grants_truncated without full prefix")
        if not isinstance(frame["args"], dict):
            raise ProtocolError("request.args must be JSON object")
        validate_worker_args(tool, frame["args"], frame.get("secrets"))
        return

    if ftype == "accepted":
        _check_keys(
            frame,
            {"proto", "type", "request_id", "slot"},
            {"proto", "type", "request_id", "slot", "worker_pid"},
            "AcceptedFrame",
        )
        if not isinstance(frame["request_id"], str) or not _RE_REQUEST_ID.match(
            frame["request_id"]
        ):
            raise ProtocolError("request_id invalid")
        if frame["slot"] not in ("light", "heavy"):
            raise ProtocolError(f"invalid slot: {frame['slot']!r}")
        if "worker_pid" in frame and (
            not _is_int(frame["worker_pid"]) or frame["worker_pid"] < 1
        ):
            raise ProtocolError("worker_pid must be >= 1")
        return

    if ftype == "heartbeat":
        _check_keys(
            frame,
            {"proto", "type", "request_id"},
            {"proto", "type", "request_id", "ts_ms", "rss_bytes"},
            "HeartbeatFrame",
        )
        if not isinstance(frame["request_id"], str) or not _RE_REQUEST_ID.match(
            frame["request_id"]
        ):
            raise ProtocolError("request_id invalid")
        for k in ("ts_ms", "rss_bytes"):
            if k in frame and (not _is_int(frame[k]) or frame[k] < 0):
                raise ProtocolError(f"heartbeat.{k} must be >= 0")
        return

    if ftype == "progress":
        _check_keys(
            frame,
            {"proto", "type", "request_id", "done", "total", "stage"},
            {"proto", "type", "request_id", "done", "total", "stage"},
            "ProgressFrame",
        )
        if not isinstance(frame["request_id"], str) or not _RE_REQUEST_ID.match(
            frame["request_id"]
        ):
            raise ProtocolError("request_id invalid")
        if not _is_int(frame["done"]) or frame["done"] < 0:
            raise ProtocolError("progress.done must be >= 0")
        if not _is_int(frame["total"]) or frame["total"] < 0:
            raise ProtocolError("progress.total must be >= 0")
        if frame["done"] > frame["total"]:
            raise ProtocolError(
                f"progress.done ({frame['done']}) must be <= progress.total ({frame['total']})"
            )
        st = frame["stage"]
        if not isinstance(st, str) or not (1 <= len(st) <= 64):
            raise ProtocolError("progress.stage must be 1..64 codepoints")
        return

    if ftype == "response":
        _check_keys(
            frame,
            {"proto", "type", "request_id", "ok"},
            {
                "proto",
                "type",
                "request_id",
                "ok",
                "data",
                "error",
                "error_data",
                "produced_files",
                "produced_total_bytes",
                "metrics",
            },
            "ResponseFrame",
        )
        if not isinstance(frame["request_id"], str) or not _RE_REQUEST_ID.match(
            frame["request_id"]
        ):
            raise ProtocolError("request_id invalid")
        ok = frame["ok"]
        if not isinstance(ok, bool):
            raise ProtocolError("response.ok must be bool")
        if ok:
            if "error" in frame or "error_data" in frame:
                raise ProtocolError("response ok=true must not include error or error_data")
            if "data" not in frame:
                raise ProtocolError("response ok=true requires data")
        else:
            if "error" not in frame:
                raise ProtocolError("response ok=false requires error")
            if "data" in frame:
                raise ProtocolError("response ok=false must not include data")
        if "data" in frame:
            if not isinstance(frame["data"], dict):
                raise ProtocolError("response.data must be JSON object")
            data_bytes = canonical_json(frame["data"])
            if len(data_bytes) > MAX_RESPONSE_DATA_BYTES:
                raise DataTooLargeError(
                    f"response.data exceeds MAX_RESPONSE_DATA_BYTES ({len(data_bytes)})"
                )
        if "error_data" in frame:
            _validate_error_data(frame["error_data"])
        if "produced_files" in frame:
            pfs = frame["produced_files"]
            if not isinstance(pfs, list) or len(pfs) == 0:
                raise ProtocolError("response.produced_files must be non-empty list when present")
            if len(pfs) > MAX_PRODUCED_FILES:
                raise TooManyFilesError(
                    f"produced_files exceeds MAX_PRODUCED_FILES ({len(pfs)})"
                )
            if "produced_total_bytes" not in frame:
                raise ProtocolError("produced_files requires produced_total_bytes")
            ptb = frame["produced_total_bytes"]
            if not _is_int(ptb) or not (0 <= ptb <= MAX_PRODUCED_TOTAL_BYTES):
                raise ProtocolError("produced_total_bytes out of bounds")
            seen_paths: set[str] = set()
            total = 0
            for idx, pf in enumerate(pfs):
                _validate_produced_file(pf, idx)
                rp = pf["rel_path"]
                if rp in seen_paths:
                    raise ProtocolError(f"duplicate produced_files rel_path: {rp!r}")
                seen_paths.add(rp)
                total += pf["bytes"]
            if total != ptb:
                raise ProtocolError(
                    f"produced_total_bytes ({ptb}) != sum(produced_files.bytes) ({total})"
                )
        elif "produced_total_bytes" in frame:
            raise ProtocolError("produced_total_bytes forbidden when produced_files absent")
        if "error" in frame:
            validate_structured_error(frame["error"])
        if "metrics" in frame:
            m = frame["metrics"]
            _check_keys(m, set(), {"duration_ms", "peak_rss_bytes"}, "ResponseMetrics")
            for k in ("duration_ms", "peak_rss_bytes"):
                if k in m and (not _is_int(m[k]) or m[k] < 0):
                    raise ProtocolError(f"metrics.{k} must be >= 0")
        return

    if ftype == "cancel":
        _check_keys(
            frame,
            {"proto", "type", "request_id"},
            {"proto", "type", "request_id", "reason"},
            "CancelFrame",
        )
        if not isinstance(frame["request_id"], str) or not _RE_REQUEST_ID.match(
            frame["request_id"]
        ):
            raise ProtocolError("request_id invalid")
        if "reason" in frame:
            r = frame["reason"]
            if not isinstance(r, str) or not (1 <= len(r) <= 256):
                raise ProtocolError("cancel.reason must be 1..256 codepoints")
        return

    raise ProtocolError(f"unknown frame type: {ftype!r}")


def encode_frame(frame: Mapping[str, Any]) -> bytes:
    """Validate and encode a frame to CanonicalJSON UTF-8 bytes (byte-identical to Go EncodeFrame) (B1).

    Encode/decode symmetry (R5-c): the encoded bytes must themselves pass
    decode_frame, so encode never emits a frame decode would reject
    (present-but-empty optional fields are already rejected by
    validate_frame's presence-aware checks; warnings=[] is schema-valid —
    WarningsList has no minItems)."""
    validate_frame(frame)
    payload = canonical_json(frame)
    if len(payload) == 0:
        raise FrameEmptyError("empty frame payload")
    if len(payload) > MAX_FRAME_BYTES:
        raise FrameTooLargeError(f"frame exceeds MAX_FRAME_BYTES ({len(payload)})")
    decode_frame(payload)
    return payload


def decode_frame(payload: bytes) -> dict[str, Any]:
    """Strictly decode and validate a single UTF-8 JSON frame payload.

    A blank payload (empty or RFC 8259 whitespace only) is FrameEmptyError,
    matching Go DecodeFrame's ErrFrameEmpty (R6); clean EOF at a read_frame
    header boundary remains None.
    """
    if not payload.strip(b" \t\r\n"):
        raise FrameEmptyError("empty frame payload")
    if len(payload) > MAX_FRAME_BYTES:
        raise FrameTooLargeError(f"frame exceeds MAX_FRAME_BYTES ({len(payload)})")
    obj = strict_json_loads(payload, ProtocolError)
    validate_frame(obj)
    return obj


def pack_frame(frame: Mapping[str, Any]) -> bytes:
    """Encode frame with 4-byte big-endian uint32 length prefix."""
    payload = encode_frame(frame)
    return struct.pack(">I", len(payload)) + payload


def unpack_frame(buf: bytes) -> tuple[dict[str, Any], bytes]:
    """Unpack one length-prefixed frame from bytes, returning (frame, remaining)."""
    if len(buf) < 4:
        raise EOFError("truncated frame header")
    (length,) = struct.unpack(">I", buf[:4])
    if length == 0:
        raise FrameEmptyError("frame length is zero")
    if length > MAX_FRAME_BYTES:
        raise FrameTooLargeError(f"header declares {length} > {MAX_FRAME_BYTES}")
    if len(buf) < 4 + length:
        raise EOFError("truncated frame body")
    return decode_frame(buf[4 : 4 + length]), buf[4 + length :]


def write_frame(stream: BinaryIO, frame: Mapping[str, Any]) -> None:
    """Write a 4-byte big-endian length-prefixed frame to a binary stream."""
    stream.write(pack_frame(frame))


def _read_exact(stream: BinaryIO, n: int) -> bytes:
    chunks: list[bytes] = []
    remaining = n
    while remaining > 0:
        chunk = stream.read(remaining)
        if not chunk:
            if not chunks:
                return b""
            raise EOFError(f"unexpected EOF: wanted {n} bytes, got {n - remaining}")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def read_frame(stream: BinaryIO) -> dict[str, Any] | None:
    """Read a length-prefixed frame from a binary stream.

    Returns None on clean EOF at header boundary.
    Rejects length == 0 and length > MAX_FRAME_BYTES BEFORE reading body.
    """
    hdr = _read_exact(stream, 4)
    if hdr == b"":
        return None
    if len(hdr) < 4:
        raise EOFError("truncated frame header")
    (length,) = struct.unpack(">I", hdr)
    if length == 0:
        raise FrameEmptyError("frame length is zero")
    if length > MAX_FRAME_BYTES:
        raise FrameTooLargeError(f"header declares {length} > {MAX_FRAME_BYTES}")
    body = _read_exact(stream, length)
    if len(body) < length:
        raise EOFError("truncated frame body")
    return decode_frame(body)


def validate_cursor_payload(payload: Mapping[str, Any]) -> None:
    _check_keys(
        payload,
        required={"v", "kind", "exp"},
        allowed={
            "v",
            "kind",
            "artifact_id",
            "snapshot_id",
            "params_hash",
            "page",
            "bbox",
            "offset",
            "exp",
        },
        ctx="CursorPayload",
        err_cls=InvalidCursorError,
    )
    if not _is_int(payload["v"]) or payload["v"] != 1:
        raise InvalidCursorError(f"unsupported cursor version: {payload['v']!r}")
    if not _is_int(payload["exp"]) or payload["exp"] < 1:
        raise InvalidCursorError("cursor exp must be integer >= 1")
    if "artifact_id" in payload:
        aid = payload["artifact_id"]
        if not isinstance(aid, str) or not _RE_ARTIFACT_ID.match(aid):
            raise InvalidCursorError("cursor artifact_id invalid")
    if "snapshot_id" in payload:
        sid = payload["snapshot_id"]
        if not isinstance(sid, str) or not _RE_SNAPSHOT_ID.match(sid):
            raise InvalidCursorError("cursor snapshot_id invalid")
    if "params_hash" in payload:
        ph = payload["params_hash"]
        if not isinstance(ph, str) or not _RE_SHA256_HEX.match(ph):
            raise InvalidCursorError("cursor params_hash invalid")
    if "page" in payload:
        pg = payload["page"]
        if not _is_int(pg) or not (1 <= pg <= 1000000):
            raise InvalidCursorError("cursor page out of range")
    if "bbox" in payload:
        try:
            validate_rect(payload["bbox"])
        except ProtocolError as exc:
            raise InvalidCursorError(str(exc)) from exc
    if "offset" in payload:
        off = payload["offset"]
        if not _is_int(off) or off < 0:
            raise InvalidCursorError("cursor offset must be >= 0")

    kind = payload["kind"]
    if kind == "extract":
        if "artifact_id" not in payload or "offset" not in payload or "params_hash" not in payload:
            raise InvalidCursorError("extract cursor requires artifact_id, offset, and params_hash")
    elif kind == "search":
        if (
            "offset" not in payload
            or "params_hash" not in payload
            or ("artifact_id" not in payload and "snapshot_id" not in payload)
        ):
            raise InvalidCursorError(
                "search cursor requires offset, params_hash, and artifact_id or snapshot_id"
            )
    elif kind == "corpus":
        if "snapshot_id" not in payload or "offset" not in payload or "params_hash" not in payload:
            raise InvalidCursorError("corpus cursor requires snapshot_id, offset, and params_hash")
    elif kind in ("artifact_list", "job_list"):
        if "offset" not in payload or "params_hash" not in payload:
            raise InvalidCursorError(f"{kind} cursor requires offset and params_hash")
        if "page" in payload or "bbox" in payload:
            raise InvalidCursorError(f"{kind} cursor forbids page and bbox")
    elif kind == "hit_ref":
        if "artifact_id" not in payload or "page" not in payload:
            raise InvalidCursorError("hit_ref requires artifact_id and page")
        if "offset" in payload:
            raise InvalidCursorError("hit_ref forbids offset")
    else:
        raise InvalidCursorError(f"unknown cursor kind: {kind!r}")


def encode_cursor(payload: Mapping[str, Any]) -> str:
    """Validate and encode a cursor/hit_ref payload to 'v1:<unpadded base64url(JSON)>'."""
    validate_cursor_payload(payload)
    raw = canonical_json(payload)
    token = "v1:" + base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    if len(token) > 4096:
        raise InvalidCursorError("encoded cursor token exceeds 4096 bytes")
    return token


def decode_cursor(
    token: str,
    now: float | None = None,
    expected_params_hash: str | None = None,
    expected_kind: str | None = None,
) -> dict[str, Any]:
    """Validate, decode, check kind/expiry/params_hash of an opaque v1 cursor/ref token."""
    if (
        not isinstance(token, str)
        or not (5 <= len(token) <= 4096)
        or "\r" in token
        or "\n" in token
        or not _RE_CURSOR_TOKEN.match(token)
    ):
        raise InvalidCursorError("malformed cursor token")
    b64 = token[3:]
    padded = b64 + ("=" * ((4 - len(b64) % 4) % 4))
    try:
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
    except Exception as exc:
        raise InvalidCursorError(f"invalid base64url: {exc}") from exc
    obj = strict_json_loads(raw, InvalidCursorError)
    _reject_nulls_recursive(obj, False, "", InvalidCursorError)
    validate_cursor_payload(obj)
    if expected_kind and obj["kind"] != expected_kind:
        raise InvalidCursorError(f"expected cursor kind {expected_kind!r}, got {obj['kind']!r}")
    now_s = int(time.time()) if now is None else int(now)
    if obj["exp"] <= now_s:
        raise CursorStaleError(f"cursor expired at {obj['exp']} (now {now_s})")
    if expected_params_hash:
        actual = obj.get("params_hash", "")
        if not hmac.compare_digest(actual, expected_params_hash):
            raise CursorStaleError("cursor params_hash mismatch")
    return obj


def decode_hit_ref(token: str, now: float | None = None) -> dict[str, Any]:
    """Decode cursor token and assert kind == 'hit_ref'."""
    return decode_cursor(token, now=now, expected_kind="hit_ref")


def validate_page_range(spec: str, page_count: int = 0) -> None:
    """Validate 1-indexed page-range grammar, start <= end, and optional page_count bound (M5)."""
    if (
        not isinstance(spec, str)
        or not (1 <= len(spec) <= 256)
        or "\r" in spec
        or "\n" in spec
        or not _RE_PAGE_RANGE.match(spec)
    ):
        raise ProtocolError(f"invalid page range: {spec!r}")
    for seg in spec.split(","):
        parts = seg.split("-")
        start = int(parts[0])
        if not (1 <= start <= 1000000):
            raise ProtocolError(f"page out of range in {seg!r}")
        if page_count > 0 and start > page_count:
            raise ProtocolError(f"start page {start} exceeds page_count {page_count}")
        if len(parts) == 2 and parts[1] != "":
            end = int(parts[1])
            if end < start or end > 1000000:
                raise ProtocolError(f"invalid page range bounds in {seg!r}")
            if page_count > 0 and end > page_count:
                raise ProtocolError(f"end page {end} exceeds page_count {page_count}")


def validate_rect(
    rect: Sequence[float], bounds: tuple[float, float] | None = None
) -> None:
    """Validate canonical [x0, y0, x1, y1] (exact length 4, non-bool finite >= 0, x0 < x1, y0 < y1) (B5/M5)."""
    if not isinstance(rect, (list, tuple)) or len(rect) != 4:
        raise ProtocolError("rect must have exact length 4")
    for v in rect:
        if not _is_num(v) or v < 0:
            raise ProtocolError("rect values must be finite non-bool numbers >= 0")
    if rect[0] >= rect[2] or rect[1] >= rect[3]:
        raise ProtocolError("rect requires x0 < x1 and y0 < y1")
    if bounds is not None:
        w, h = bounds
        if not _is_num(w) or not _is_num(h) or w <= 0 or h <= 0:
            raise ProtocolError("bounds must be finite and > 0")
        if rect[2] > w or rect[3] > h:
            raise ProtocolError(f"rect exceeds bounds ({w} x {h})")


def validate_quad(
    quad: Sequence[Sequence[float]], bounds: tuple[float, float] | None = None
) -> None:
    """Validate canonical strictly convex clockwise TL-start [[x,y]x4] in top-left origin coords (M5)."""
    if not isinstance(quad, (list, tuple)) or len(quad) != 4:
        raise ProtocolError("quad must have exactly 4 [x, y] points")
    pts: list[tuple[float, float]] = []
    for pt in quad:
        if not isinstance(pt, (list, tuple)) or len(pt) != 2:
            raise ProtocolError("quad point must have 2 coordinates")
        x, y = pt[0], pt[1]
        if not _is_num(x) or not _is_num(y) or x < 0 or y < 0:
            raise ProtocolError("quad coordinates must be finite non-bool numbers >= 0")
        pts.append((float(x), float(y)))
    if len(set(pts)) != 4:
        raise ProtocolError("quad contains duplicate points")
    for i in range(4):
        p0 = pts[i]
        p1 = pts[(i + 1) % 4]
        p2 = pts[(i + 2) % 4]
        cross = (p1[0] - p0[0]) * (p2[1] - p1[1]) - (p1[1] - p0[1]) * (p2[0] - p1[0])
        if not (cross > 0.0):
            raise ProtocolError(
                "quad must be strictly convex and clockwise in top-left coordinates"
            )
    s0 = pts[0][0] + pts[0][1]
    for i in range(1, 4):
        if s0 > pts[i][0] + pts[i][1]:
            raise ProtocolError("quad must start at top-left corner (TL, TR, BR, BL)")
    if not (pts[0][0] < pts[1][0] and pts[0][1] < pts[3][1]):
        raise ProtocolError("quad start point fails TL ordering (requires x0 < x1 and y0 < y3)")
    if bounds is not None:
        w, h = bounds
        if not _is_num(w) or not _is_num(h) or w <= 0 or h <= 0:
            raise ProtocolError("bounds must be finite and > 0")
        for x, y in pts:
            if x > w or y > h:
                raise ProtocolError(f"quad vertex exceeds bounds ({w} x {h})")


def validate_exported_rel_path(path: str) -> None:
    """Validate normalized relative export path (M6)."""
    if not isinstance(path, str) or not (1 <= len(path) <= 512) or "\r" in path or "\n" in path:
        raise ProtocolError("exported_rel_path length must be 1..512 codepoints without newlines")
    if "\x00" in path or "\\" in path or ":" in path:
        raise ProtocolError(f"forbidden character in exported_rel_path: {path!r}")
    if path.startswith("/") or path.endswith("/") or "//" in path:
        raise ProtocolError(f"exported_rel_path must be normalized relative path: {path!r}")
    for seg in path.split("/"):
        if seg in ("", ".", ".."):
            raise ProtocolError(f"forbidden segment {seg!r} in exported_rel_path")
        if seg.endswith(".") or seg.endswith(" "):
            raise ProtocolError(f"trailing dot/space forbidden in segment {seg!r}")
    if not _RE_EXPORTED_REL_PATH.match(path):
        raise ProtocolError(f"invalid characters in exported_rel_path: {path!r}")


def validate_publish_clean_preview_gate(params: Mapping[str, Any] | None) -> None:
    """Semantically enforce the B4/B5 ALL-bbox preview gate with strict bool type checking."""
    if params is None:
        return
    if not isinstance(params, dict):
        raise PreviewGateError("publish_clean params must be object")
    explicit_only = False
    if "explicit_bboxes_only" in params:
        raw_exp = params["explicit_bboxes_only"]
        if not isinstance(raw_exp, bool):
            raise PreviewGateError("explicit_bboxes_only must be boolean (not int/str/list/None)")
        explicit_only = raw_exp
    preview_id = ""
    if "preview_artifact_id" in params:
        raw_prev = params["preview_artifact_id"]
        if not isinstance(raw_prev, str):
            raise PreviewGateError("preview_artifact_id must be string")
        preview_id = raw_prev
    has_targets = "redact_targets" in params

    if not has_targets:
        if explicit_only:
            raise PreviewGateError("explicit_bboxes_only=true requires non-empty redact_targets")
        return
    targets = params["redact_targets"]
    if not isinstance(targets, list) or len(targets) == 0:
        raise PreviewGateError("redact_targets must be a non-empty array")
    all_bbox = True
    for i, item in enumerate(targets):
        if not isinstance(item, dict):
            raise PreviewGateError(f"redact_targets[{i}] must be an object")
        kind = item.get("kind")
        if not isinstance(kind, str):
            raise PreviewGateError(f"redact_targets[{i}].kind must be string")
        if kind != "bbox":
            all_bbox = False
            continue
        pg = item.get("page")
        if not _is_int(pg) or not (1 <= pg <= 1000000):
            raise PreviewGateError(f"redact_targets[{i}].page must be integer 1..1000000")
        if "rect" not in item:
            raise PreviewGateError(f"redact_targets[{i}] missing rect")
        try:
            validate_rect(item["rect"])
        except ProtocolError as exc:
            raise PreviewGateError(f"redact_targets[{i}]: {exc}") from exc
    if explicit_only:
        if not all_bbox:
            raise PreviewGateError(
                "explicit_bboxes_only=true requires ALL redact_targets to have kind='bbox'"
            )
        return
    if not _RE_ARTIFACT_ID.match(preview_id):
        raise PreviewGateError(
            "publish_clean redaction requires preview_artifact_id unless explicit_bboxes_only=true with all bbox targets"
        )
    pbh = params.get("preview_binding_hash")
    if not isinstance(pbh, str) or not _RE_SHA256_HEX.match(pbh):
        raise PreviewGateError(
            "publish_clean redaction requires preview_binding_hash unless explicit_bboxes_only=true with all bbox targets"
        )


def _validate_field_value_map_shape(raw: Any, ctx: str, max_entries: int) -> None:
    """FieldValueMap schema shape (R7): 1..max_entries entries, field names
    1..256 codepoints, scalar values with strings <= 4096 codepoints.
    Array-wrapped maps and map-for-array substitutions reject."""
    if not isinstance(raw, dict):
        raise SafetyConditionalError(
            f"{ctx} must be an object (field-name map), not an array or scalar"
        )
    if not (1 <= len(raw) <= max_entries):
        raise SafetyConditionalError(f"{ctx} must have 1..{max_entries} entries")
    for k, val in raw.items():
        if not isinstance(k, str) or not (1 <= len(k) <= 256):
            raise SafetyConditionalError(f"{ctx} field name {k!r} must be 1..256 codepoints")
        if val is None or isinstance(val, bool):
            continue
        if isinstance(val, str):
            if len(val) > 4096:
                raise SafetyConditionalError(f"{ctx}[{k!r}] exceeds 4096 codepoints")
        elif _is_num(val):
            continue
        else:
            raise SafetyConditionalError(f"{ctx}[{k!r}] must be scalar (string|number|bool|null)")


def _validate_form_records_shape(raw: Any, ctx: str) -> None:
    """records = exactly one array level of 1..500 FieldValueMaps (R7).
    A tuple is the Python typed form of the JSON array."""
    if not isinstance(raw, (list, tuple)):
        raise SafetyConditionalError(
            f"{ctx} must be an array of field-name maps, not an object or scalar"
        )
    if not (1 <= len(raw) <= 500):
        raise SafetyConditionalError(f"{ctx} must have 1..500 records")
    for i, elem in enumerate(raw):
        _validate_field_value_map_shape(elem, f"{ctx}[{i}]", 500)


def validate_tool_input_safety(tool: str, args: Mapping[str, Any]) -> None:
    """Enforce runtime safety conditionals identically to Go ValidateToolInputSafety."""
    if tool == "document_redact":
        mode = args.get("mode")
        if mode not in ("preview", "apply"):
            raise SafetyConditionalError("document_redact requires mode preview|apply")
        explicit_only = False
        if "explicit_bboxes_only" in args:
            if not isinstance(args["explicit_bboxes_only"], bool):
                raise SafetyConditionalError("explicit_bboxes_only must be boolean")
            explicit_only = args["explicit_bboxes_only"]
        targets = args.get("targets")
        if not isinstance(targets, list) or len(targets) == 0:
            raise SafetyConditionalError("document_redact requires non-empty targets")
        all_bbox = True
        for i, item in enumerate(targets):
            if not isinstance(item, dict):
                raise SafetyConditionalError(f"targets[{i}] must be object")
            if item.get("kind") != "bbox":
                all_bbox = False
                continue
            pg = item.get("page")
            if not _is_int(pg) or not (1 <= pg <= 1000000):
                raise SafetyConditionalError(f"targets[{i}].page invalid")
            try:
                validate_rect(item.get("rect"))  # type: ignore[arg-type]
            except ProtocolError as exc:
                raise SafetyConditionalError(f"targets[{i}].rect: {exc}") from exc
        if explicit_only and not all_bbox:
            raise SafetyConditionalError("explicit_bboxes_only=true requires all targets to be bbox")
        if mode == "apply" and not explicit_only:
            prev = args.get("preview_artifact_id")
            if not isinstance(prev, str) or not _RE_ARTIFACT_ID.match(prev):
                raise SafetyConditionalError("document_redact apply requires preview_artifact_id")
            pbh = args.get("preview_binding_hash")
            if not isinstance(pbh, str) or not _RE_SHA256_HEX.match(pbh):
                raise SafetyConditionalError("document_redact apply requires preview_binding_hash")
    elif tool == "document_pipeline":
        try:
            validate_pipeline_args(args)
        except ProtocolError as exc:
            raise SafetyConditionalError(str(exc)) from exc
    elif tool == "artifact_manage":
        action = args.get("action")
        aid = args.get("artifact_id")
        cid = args.get("confirm_artifact_id")
        if action == "info" and (not isinstance(aid, str) or not _RE_ARTIFACT_ID.match(aid)):
            raise SafetyConditionalError("artifact_manage info requires valid artifact_id")
        if action == "delete":
            if (
                not isinstance(aid, str)
                or not isinstance(cid, str)
                or not _RE_ARTIFACT_ID.match(aid)
                or aid != cid
            ):
                raise SafetyConditionalError(
                    "artifact_manage delete requires matching artifact_id and confirm_artifact_id"
                )
    elif tool == "form_fill":
        # Unknown-key safety (R7): form_fill input is a closed object
        # (additionalProperties:false); any key outside the exact schema
        # set -- including case variants such as Values/RECORDS riding
        # alongside valid keys -- rejects, so no second, unvalidated
        # field-name map can hide in the args.
        for k in args:
            if k not in (
                "source", "values", "template_artifact_id", "records",
                "appearance_strategy", "flatten", "allow_invalidate_signatures",
                "render_verify", "password_ref", "idempotency_key", "wait_ms", "_ack",
            ):
                raise SafetyConditionalError(f"form_fill unknown field {k!r}")
        has_src = "source" in args
        has_val = "values" in args
        has_tpl = "template_artifact_id" in args
        has_rec = "records" in args
        single = has_src and has_val and not has_tpl and not has_rec
        batch = has_tpl and has_rec and not has_src and not has_val
        if not single and not batch:
            raise SafetyConditionalError(
                "form_fill requires (source+values) XOR (template_artifact_id+records)"
            )
        if single:
            _validate_field_value_map_shape(args["values"], "form_fill.values", 500)
        else:
            _validate_form_records_shape(args["records"], "form_fill.records")
        if "appearance_strategy" in args and args["appearance_strategy"] not in (
            "auto_cjk", "overlay_flatten", "need_appearances",
        ):
            raise SafetyConditionalError("form_fill.appearance_strategy invalid")
        for bool_key in ("flatten", "allow_invalidate_signatures", "render_verify", "_ack"):
            if bool_key in args and not isinstance(args[bool_key], bool):
                raise SafetyConditionalError(f"form_fill.{bool_key} must be boolean")
        if "wait_ms" in args and (
            not _is_int(args["wait_ms"]) or not (0 <= args["wait_ms"] <= 20000)
        ):
            raise SafetyConditionalError("form_fill.wait_ms must be integer 0..20000")
        if "idempotency_key" in args and (
            not isinstance(args["idempotency_key"], str)
            or not _RE_IDEMPOTENCY_KEY.match(args["idempotency_key"])
        ):
            raise SafetyConditionalError("form_fill.idempotency_key invalid")
    elif tool == "document_search":
        scope = args.get("scope")
        has_src = "source" in args
        if scope == "document" and not has_src:
            raise SafetyConditionalError("document_search scope=document requires source")
        if scope == "corpus" and has_src:
            raise SafetyConditionalError("document_search scope=corpus forbids source")
    elif tool == "document_extract":
        fmt = args.get("format", "json")
        if "include" in args:
            inc = args["include"]
            if not isinstance(inc, list) or len(inc) == 0:
                raise SafetyConditionalError("document_extract include must be non-empty array")
            for item in inc:
                if fmt == "markdown" and item in ("images", "attachments"):
                    raise SafetyConditionalError(f"format=markdown forbids include {item!r}")
                if fmt == "rows" and item != "tables":
                    raise SafetyConditionalError(f"format=rows allows include=['tables'] only, got {item!r}")


def _validate_pipeline_overrides(ov: Any) -> None:
    if not isinstance(ov, dict):
        raise SafetyConditionalError("document_pipeline overrides must be object")
    for k in ov:
        if k not in ("quad_overrides", "field_overrides"):
            raise SafetyConditionalError(f"unknown overrides field {k!r}")
    if "quad_overrides" in ov:
        _validate_quad_overrides_map(ov["quad_overrides"])
    if "field_overrides" in ov:
        fm = ov["field_overrides"]
        if not isinstance(fm, dict) or not (1 <= len(fm) <= 200):
            raise SafetyConditionalError("field_overrides must be non-empty object (1..200)")
        for fk, fv in fm.items():
            if not isinstance(fk, str) or not (1 <= len(fk) <= 128) or "\r" in fk or "\n" in fk:
                raise SafetyConditionalError(f"invalid field_overrides key {fk!r}")
            if fv is None or isinstance(fv, bool):
                continue
            if isinstance(fv, str):
                if len(fv) > 4096:
                    raise SafetyConditionalError(f"field_overrides[{fk!r}] exceeds 4096 codepoints")
            elif _is_num(fv):
                continue
            else:
                raise SafetyConditionalError(f"field_overrides[{fk!r}] must be scalar")


_PIPELINE_RECIPE_ALLOWED_PARAMS: dict[str, frozenset[str]] = {
    "receipt_archive": frozenset(
        {"languages", "output_type", "variants", "dewarp", "dewarp_engine", "extract_kv", "assemble_pdf", "contact_sheet", "mask_card_digits"}
    ),
    "photo_scan": frozenset({"variants", "dewarp", "dewarp_engine", "assemble_pdf", "enhance_color", "contact_sheet"}),
    "searchable_pdf": frozenset({"languages", "engine", "ocr_mode", "output_type", "sidecars", "mask_card_digits"}),
    "tax_evidence_pack": frozenset(
        {"languages", "date_from", "date_to", "label", "detect_duplicates", "include_originals_index", "output_type"}
    ),
    "publish_clean": frozenset(
        {"strip", "optimize_profile", "linearize", "redact_targets", "preview_artifact_id", "preview_binding_hash", "explicit_bboxes_only"}
    ),
    "book_scan": frozenset(
        {"languages", "dewarp", "dewarp_engine", "split_two_up", "detect_blank_pages", "variants", "output_type"}
    ),
    "stitch_and_ocr": frozenset(
        {"stitch_mode", "ordered", "stitch_engine", "languages", "extract_kv", "output_type"}
    ),
    "form_fill_batch": frozenset(
        {"template_artifact_id", "records", "appearance_strategy", "flatten", "allow_invalidate_signatures", "render_verify"}
    ),
    "image_batch": frozenset({"ops", "preserve_icc", "contact_sheet"}),
    "filing_proposal": frozenset(
        {"languages", "existing_folders", "naming_pattern", "check_duplicates", "ocr_as_needed"}
    ),
}

_PIPELINE_PARAM_ENUMS: dict[str, frozenset[str]] = {
    "output_type": frozenset({"pdfa-2b", "pdf"}),
    "dewarp": frozenset({"auto", "off", "force"}),
    "dewarp_engine": frozenset({"legacy", "elastic", "fragment"}),
    "ocr_mode": frozenset({"skip_text", "redo_ocr", "force_ocr"}),
    "optimize_profile": frozenset({"lossless", "balanced", "compact"}),
    "stitch_mode": frozenset({"long_receipt", "document_tile", "panorama"}),
    "stitch_engine": frozenset({"constrained", "opencv_scans"}),
}


def validate_pipeline_args(args: Mapping[str, Any]) -> None:
    """Enforce strict typing, closed per-recipe params, enums, overrides,
    and publish_clean preview gate identically to Go ValidatePipelineArgs (B3/R4-4)."""
    # Closed top-level object (R7, mirroring form_fill unknown-key safety):
    # case variants such as Params/Overrides riding alongside valid keys
    # reject instead of hiding a second field-name map.
    for k in args:
        if k not in (
            "recipe", "inputs", "params", "overrides", "resume_from_job",
            "password_ref", "idempotency_key", "wait_ms", "_ack",
        ):
            raise SafetyConditionalError(f"document_pipeline unknown field {k!r}")
    recipe = args.get("recipe")
    if not isinstance(recipe, str) or recipe not in _PIPELINE_RECIPE_ALLOWED_PARAMS:
        raise SafetyConditionalError(f"unknown or non-string pipeline recipe {recipe!r}")
    if "inputs" not in args:
        raise SafetyConditionalError("document_pipeline requires inputs array")
    inputs = args["inputs"]
    if not isinstance(inputs, list) or not (1 <= len(inputs) <= 200):
        raise SafetyConditionalError("document_pipeline inputs must be non-empty list (1..200)")
    for i, item in enumerate(inputs):
        if (
            not isinstance(item, str)
            or not (1 <= len(item) <= 4096)
            or "\x00" in item
            or "\r" in item
            or "\n" in item
        ):
            raise SafetyConditionalError(f"document_pipeline inputs[{i}] must be valid SourceRef string")
    if "overrides" in args:
        _validate_pipeline_overrides(args["overrides"])
    has_p = "params" in args
    if recipe in ("form_fill_batch", "image_batch") and not has_p:
        raise SafetyConditionalError(f"recipe {recipe!r} requires params")
    if not has_p:
        return
    pm = args["params"]
    if not isinstance(pm, dict):
        raise SafetyConditionalError("document_pipeline params must be object")
    allowed = _PIPELINE_RECIPE_ALLOWED_PARAMS[recipe]
    for k in pm:
        if k not in allowed:
            raise SafetyConditionalError(f"recipe {recipe!r} unknown param {k!r}")
    for k, def_val in _PIPELINE_PARAMS_DEFAULTS[recipe].items():
        if k not in pm:
            continue
        raw_val = pm[k]
        if isinstance(def_val, bool):
            if not isinstance(raw_val, bool):
                raise SafetyConditionalError(f"params.{k} must be boolean")
        elif isinstance(def_val, str):
            if not isinstance(raw_val, str) or not raw_val:
                raise SafetyConditionalError(f"params.{k} must be non-empty string")
            if k in _PIPELINE_PARAM_ENUMS and raw_val not in _PIPELINE_PARAM_ENUMS[k]:
                raise SafetyConditionalError(f"params.{k} invalid enum {raw_val!r}")
            if recipe == "stitch_and_ocr" and k == "extract_kv" and raw_val not in ("none", "receipt"):
                raise SafetyConditionalError(f"params.extract_kv invalid enum {raw_val!r}")
    if recipe == "publish_clean":
        validate_publish_clean_preview_gate(pm)
        if "strip" in pm:
            st = pm["strip"]
            if not isinstance(st, list) or len(st) == 0 or not all(isinstance(x, str) and x for x in st):
                raise SafetyConditionalError("publish_clean params.strip must be non-empty list of strings")
    elif recipe == "form_fill_batch":
        _validate_form_records_shape(pm.get("records"), "form_fill_batch params.records")
    elif recipe == "image_batch":
        ops = pm.get("ops")
        if not isinstance(ops, list) or not (1 <= len(ops) <= 32):
            raise SafetyConditionalError("image_batch params.ops must be non-empty list (1..32)")
        for i, op in enumerate(ops):
            if not isinstance(op, dict) or not isinstance(op.get("op"), str) or not op["op"]:
                raise SafetyConditionalError(f"image_batch params.ops[{i}] invalid")


# --- State Record Envelope CRC-32/IEEE & Discriminated Runtime Validation (B2/B3) ---


def compute_state_record_crc32(
    schema_version: int, record_type: str, version: int, payload: Mapping[str, Any]
) -> str:
    """Compute 8-char lowercase hex CRC-32/IEEE (poly 0xEDB88320, reflected, init/xorout 0xFFFFFFFF)
    over CanonicalJSON({schema_version, record_type, version, payload})."""
    covered = {
        "schema_version": schema_version,
        "record_type": record_type,
        "version": version,
        "payload": payload,
    }
    raw = canonical_json(covered)
    return f"{zlib.crc32(raw) & 0xFFFFFFFF:08x}"


def _parse_timestamp_dt(s: Any) -> datetime.datetime:
    validate_timestamp_rfc3339(s)
    iso = s[:-1] + "+00:00" if s.endswith("Z") else s
    if "." in iso:
        dot = iso.index(".")
        tz_pos = max(iso.rfind("+"), iso.rfind("-"))
        frac = iso[dot + 1 : tz_pos]
        iso = iso[: dot + 1] + (frac[:6].ljust(6, "0")) + iso[tz_pos:]
    return datetime.datetime.fromisoformat(iso)


def _validate_executed_on(raw: Any) -> None:
    _check_keys(
        raw,
        {"deployment_profile", "arch"},
        {"deployment_profile", "arch"},
        "ExecutedOn",
        InvalidStateRecordError,
    )
    if raw["deployment_profile"] not in ("vm-doc", "pi-doc", "off"):
        raise InvalidStateRecordError("invalid executed_on.deployment_profile")
    if raw["arch"] not in ("amd64", "arm64"):
        raise InvalidStateRecordError("invalid executed_on.arch")


def _validate_job_output_ref(raw: Any, idx: int) -> None:
    _check_keys(
        raw,
        {"artifact_id", "role", "media_type", "bytes"},
        {"artifact_id", "role", "media_type", "bytes", "label"},
        f"outputs[{idx}]",
        InvalidStateRecordError,
    )
    if not isinstance(raw["artifact_id"], str) or not _RE_ARTIFACT_ID.match(raw["artifact_id"]):
        raise InvalidStateRecordError(f"outputs[{idx}].artifact_id invalid")
    if raw["role"] not in PRODUCED_ROLES:
        raise InvalidStateRecordError(f"outputs[{idx}].role invalid")
    if not isinstance(raw["media_type"], str) or not (3 <= len(raw["media_type"]) <= 128):
        raise InvalidStateRecordError(f"outputs[{idx}].media_type invalid")
    if not _is_int(raw["bytes"]) or raw["bytes"] < 0:
        raise InvalidStateRecordError(f"outputs[{idx}].bytes invalid")
    if "label" in raw and not _validate_label(raw["label"]):
        raise InvalidStateRecordError(f"outputs[{idx}].label invalid")


def validate_confidence_summary(raw: Any) -> None:
    """Validate envelope.schema.json#/$defs/ConfidenceSummary field-by-field (R4-2)."""
    _check_keys(
        raw,
        {"stage", "calibration_status", "score", "components"},
        {"stage", "calibration_status", "score", "components"},
        "ConfidenceSummary",
        ProtocolError,
    )
    stage = raw["stage"]
    if not isinstance(stage, str) or not (1 <= len(stage) <= 64):
        raise ProtocolError("confidence_summary.stage must be string 1..64 codepoints")
    cal = raw["calibration_status"]
    if not isinstance(cal, str) or cal not in ("calibrated", "uncalibrated"):
        raise ProtocolError("confidence_summary.calibration_status must be calibrated|uncalibrated")
    score = raw["score"]
    if not _is_num(score) or not (0.0 <= float(score) <= 1.0):
        raise ProtocolError("confidence_summary.score must be finite number in [0, 1]")
    comp = raw["components"]
    if not isinstance(comp, dict) or len(comp) > 32:
        raise ProtocolError("confidence_summary.components must be object (<=32 properties)")
    for ck, cv in comp.items():
        if isinstance(cv, bool):
            continue
        if isinstance(cv, str):
            if len(cv) > 128:
                raise ProtocolError(f"confidence_summary.components[{ck!r}] exceeds 128 codepoints")
        elif _is_num(cv):
            continue
        else:
            raise ProtocolError(
                f"confidence_summary.components[{ck!r}] must be number|bool|string<=128"
            )


def _validate_review_item(raw: Any, idx: int) -> None:
    _check_keys(
        raw,
        {"item_id", "stage", "reason", "severity"},
        {
            "item_id",
            "stage",
            "reason",
            "severity",
            "source_artifact_id",
            "source_index",
            "page",
            "overlay_artifact_id",
            "candidate_quad",
            "candidate_quads",
            "field_name",
            "confidence_summary",
            "suggested_action",
        },
        f"review_items[{idx}]",
        InvalidStateRecordError,
    )
    if not isinstance(raw["item_id"], str) or not (1 <= len(raw["item_id"]) <= 128):
        raise InvalidStateRecordError(f"review_items[{idx}].item_id invalid")
    if not isinstance(raw["stage"], str) or not (1 <= len(raw["stage"]) <= 64):
        raise InvalidStateRecordError(f"review_items[{idx}].stage invalid")
    if not isinstance(raw["reason"], str) or not (1 <= len(raw["reason"]) <= 512):
        raise InvalidStateRecordError(f"review_items[{idx}].reason invalid")
    if raw["severity"] not in ("blocking", "warning"):
        raise InvalidStateRecordError(f"review_items[{idx}].severity invalid")
    for ak in ("source_artifact_id", "overlay_artifact_id"):
        if ak in raw and (not isinstance(raw[ak], str) or not _RE_ARTIFACT_ID.match(raw[ak])):
            raise InvalidStateRecordError(f"review_items[{idx}].{ak} invalid")
    if "source_index" in raw and (not _is_int(raw["source_index"]) or raw["source_index"] < 0):
        raise InvalidStateRecordError(f"review_items[{idx}].source_index invalid")
    if "page" in raw and (not _is_int(raw["page"]) or not (1 <= raw["page"] <= 1000000)):
        raise InvalidStateRecordError(f"review_items[{idx}].page invalid")
    if "candidate_quad" in raw:
        try:
            validate_quad(raw["candidate_quad"])
        except ProtocolError as exc:
            raise InvalidStateRecordError(f"review_items[{idx}].candidate_quad: {exc}") from exc
    if "candidate_quads" in raw:
        cq = raw["candidate_quads"]
        if (
            not isinstance(cq, dict)
            or not (1 <= len(cq) <= 2)
            or not set(cq) <= {"classical", "docaligner"}
        ):
            raise InvalidStateRecordError(
                f"review_items[{idx}].candidate_quads invalid"
            )
        for label, quad in cq.items():
            try:
                validate_quad(quad)
            except ProtocolError as exc:
                raise InvalidStateRecordError(
                    f"review_items[{idx}].candidate_quads.{label}: {exc}"
                ) from exc
    if "field_name" in raw and (not isinstance(raw["field_name"], str) or not (1 <= len(raw["field_name"]) <= 128)):
        raise InvalidStateRecordError(f"review_items[{idx}].field_name invalid")
    if "confidence_summary" in raw:
        try:
            validate_confidence_summary(raw["confidence_summary"])
        except ProtocolError as exc:
            raise InvalidStateRecordError(f"review_items[{idx}]: {exc}") from exc
    if "suggested_action" in raw and (
        not isinstance(raw["suggested_action"], str) or not (1 <= len(raw["suggested_action"]) <= 256)
    ):
        raise InvalidStateRecordError(f"review_items[{idx}].suggested_action invalid")


def _validate_job_payload(pm: Mapping[str, Any], env_version: int) -> None:
    if not isinstance(pm, dict):
        raise InvalidStateRecordError("job payload must be object")
    state = pm.get("state")
    if not isinstance(state, str):
        raise InvalidStateRecordError("job payload missing string state")
    p_ver = pm.get("version")
    if not _is_int(p_ver) or p_ver < 1:
        raise InvalidStateRecordError("job payload missing integer version")
    if p_ver != env_version:
        raise InvalidStateRecordError(
            f"envelope version ({env_version}) != job payload version ({p_ver})"
        )
    if not isinstance(pm.get("job_id"), str) or not _RE_JOB_ID.match(pm["job_id"]):
        raise InvalidStateRecordError("job payload invalid job_id")
    if pm.get("tool") not in ASYNC_TOOL_NAMES:
        raise InvalidStateRecordError(f"job tool {pm.get('tool')!r} must be AsyncToolName")
    try:
        _validate_recipe_coherence(pm["tool"], pm)
    except ProtocolError as exc:
        raise InvalidStateRecordError(str(exc)) from None
    if not isinstance(pm.get("principal_hash"), str) or not _RE_PRINCIPAL_HASH.match(
        pm["principal_hash"]
    ):
        raise InvalidStateRecordError("job payload invalid principal_hash")
    if not isinstance(pm.get("stage"), str) or not (1 <= len(pm["stage"]) <= 64):
        raise InvalidStateRecordError("job payload invalid stage")
    if "idempotency_key" in pm and (
        not isinstance(pm["idempotency_key"], str) or not _RE_IDEMPOTENCY_KEY.match(pm["idempotency_key"])
    ):
        raise InvalidStateRecordError("job payload invalid idempotency_key")
    if "canonical_args_hash" in pm and (
        not isinstance(pm["canonical_args_hash"], str)
        or not _RE_SHA256_HEX.match(pm["canonical_args_hash"])
    ):
        raise InvalidStateRecordError("job payload invalid canonical_args_hash")
    if "executed_on" in pm:
        _validate_executed_on(pm["executed_on"])

    parsed_ts: dict[str, datetime.datetime] = {}
    for ts_key in ("created_at", "updated_at", "started_at", "completed_at"):
        if ts_key in pm:
            try:
                parsed_ts[ts_key] = _parse_timestamp_dt(pm[ts_key])
            except InvalidTimestampError as exc:
                raise InvalidStateRecordError(f"job payload invalid {ts_key}: {exc}") from exc
    if "created_at" in parsed_ts:
        ct = parsed_ts["created_at"]
        if "updated_at" in parsed_ts and parsed_ts["updated_at"] < ct:
            raise InvalidStateRecordError("job updated_at precedes created_at")
        if "started_at" in parsed_ts:
            st = parsed_ts["started_at"]
            if st < ct:
                raise InvalidStateRecordError("job started_at precedes created_at")
            if "updated_at" in parsed_ts and parsed_ts["updated_at"] < st:
                raise InvalidStateRecordError("job updated_at precedes started_at")
        if "completed_at" in parsed_ts:
            fin = parsed_ts["completed_at"]
            if fin < ct:
                raise InvalidStateRecordError("job completed_at precedes created_at")
            if "started_at" in parsed_ts and fin < parsed_ts["started_at"]:
                raise InvalidStateRecordError("job completed_at precedes started_at")
            if "updated_at" in parsed_ts and parsed_ts["updated_at"] < fin:
                raise InvalidStateRecordError("job updated_at precedes completed_at")

    done, total = pm.get("done"), pm.get("total")
    if not _is_int(done) or not _is_int(total) or done < 0 or total < 0 or done > total:
        raise InvalidStateRecordError("job payload invalid done/total")

    base_allowed = {
        "job_id",
        "state",
        "version",
        "tool",
        "recipe",
        "principal_hash",
        "created_at",
        "updated_at",
        "done",
        "total",
        "stage",
        "idempotency_key",
        "canonical_args_hash",
        "executed_on",
    }
    if state == "queued":
        if done != 0:
            raise InvalidStateRecordError("queued job requires done=0")
        _check_keys(
            pm,
            {
                "job_id",
                "state",
                "version",
                "tool",
                "principal_hash",
                "created_at",
                "updated_at",
                "done",
                "total",
                "stage",
            },
            base_allowed,
            "JobRecordQueued",
            InvalidStateRecordError,
        )
    elif state == "working":
        if p_ver < 2:
            raise InvalidStateRecordError("working job requires version >= 2")
        _check_keys(
            pm,
            {
                "job_id",
                "state",
                "version",
                "tool",
                "principal_hash",
                "created_at",
                "updated_at",
                "started_at",
                "done",
                "total",
                "stage",
            },
            base_allowed | {"started_at"},
            "JobRecordWorking",
            InvalidStateRecordError,
        )
    elif state == "completed":
        if p_ver < 2:
            raise InvalidStateRecordError("completed job requires version >= 2")
        _check_keys(
            pm,
            {
                "job_id",
                "state",
                "version",
                "tool",
                "principal_hash",
                "created_at",
                "updated_at",
                "started_at",
                "completed_at",
                "done",
                "total",
                "stage",
                "partial",
                "needs_review",
                "review_count",
                "outputs",
                "review_items",
            },
            base_allowed
            | {
                "started_at",
                "completed_at",
                "partial",
                "needs_review",
                "review_count",
                "review_items",
                "output_artifact_id",
                "manifest_artifact_id",
                "result_artifact_id",
                "result",
                "outputs",
            },
            "JobRecordCompleted",
            InvalidStateRecordError,
        )
        partial = pm["partial"]
        if not isinstance(partial, bool):
            raise InvalidStateRecordError("completed job partial must be bool")
        if not partial and total > 0 and done != total:
            raise InvalidStateRecordError(
                f"non-partial completed job requires done == total ({done} != {total})"
            )
        needs_review = pm["needs_review"]
        if not isinstance(needs_review, bool):
            raise InvalidStateRecordError("completed job needs_review must be bool")
        review_count = pm["review_count"]
        if not _is_int(review_count) or review_count < 0:
            raise InvalidStateRecordError("completed job review_count must be int >= 0")
        rev_items = pm["review_items"]
        if not isinstance(rev_items, list) or len(rev_items) > 256:
            raise InvalidStateRecordError("completed job review_items must be list <= 256")
        for i, ri in enumerate(rev_items):
            _validate_review_item(ri, i)
        if (len(rev_items) < 256 and review_count != len(rev_items)) or (
            len(rev_items) == 256 and review_count < 256
        ):
            raise InvalidStateRecordError("review_count incoherent with review_items length")
        if needs_review != (review_count > 0):
            raise InvalidStateRecordError("needs_review incoherent with review_count")
        outs = pm["outputs"]
        if not isinstance(outs, list) or len(outs) > 256:
            raise InvalidStateRecordError("completed job outputs must be list <= 256")
        for i, o in enumerate(outs):
            _validate_job_output_ref(o, i)
        for ak in ("output_artifact_id", "manifest_artifact_id"):
            if ak in pm and (not isinstance(pm[ak], str) or not _RE_ARTIFACT_ID.match(pm[ak])):
                raise InvalidStateRecordError(f"completed job invalid {ak}")
        has_res = "result" in pm
        has_res_art = "result_artifact_id" in pm
        if has_res == has_res_art:
            raise InvalidStateRecordError(
                "completed job requires exactly one of result or result_artifact_id (mutually exclusive)"
            )
        if has_res:
            if not isinstance(pm["result"], dict):
                raise InvalidStateRecordError("completed job result must be object")
            res_bytes = canonical_json(pm["result"])
            if len(res_bytes) > MAX_INLINE_RESULT_BYTES:
                raise InlineResultTooLargeError(
                    f"completed job result exceeds MAX_INLINE_RESULT_BYTES ({len(res_bytes)})"
                )
            # Durable inline result inner validation (R6-B2): the stored
            # result must be a faithful per-tool CompletedOutput (exact
            # required/allowed keys, types, enums, ranges, coherence,
            # result.job_id == record job_id), exactly as job_status
            # enforces on read. A garbage object that merely satisfies
            # XOR + size must never persist or reload as completed.
            try:
                _validate_completed_tool_result_shape(pm["tool"], pm["job_id"], pm["result"])
            except ProtocolError as exc:
                raise InvalidStateRecordError(f"completed job result: {exc}") from exc
        if has_res_art:
            if not isinstance(pm["result_artifact_id"], str) or not _RE_ARTIFACT_ID.match(
                pm["result_artifact_id"]
            ):
                raise InvalidStateRecordError("completed job invalid result_artifact_id")
        try:
            _validate_completed_parent_result_coherence(
                pm["tool"], pm, pm["result"] if has_res else None
            )
        except ProtocolError as exc:
            raise InvalidStateRecordError(str(exc)) from None
    elif state == "failed":
        if p_ver < 2:
            raise InvalidStateRecordError("failed job requires version >= 2")
        _check_keys(
            pm,
            {
                "job_id",
                "state",
                "version",
                "tool",
                "principal_hash",
                "created_at",
                "updated_at",
                "completed_at",
                "done",
                "total",
                "stage",
                "partial",
                "error",
            },
            base_allowed | {"started_at", "completed_at", "partial", "outputs", "error"},
            "JobRecordFailed",
            InvalidStateRecordError,
        )
        if not isinstance(pm["partial"], bool):
            raise InvalidStateRecordError("failed job partial must be bool")
        if "outputs" in pm:
            outs = pm["outputs"]
            if not isinstance(outs, list) or len(outs) > 256:
                raise InvalidStateRecordError("failed job outputs must be list <= 256")
            for i, o in enumerate(outs):
                _validate_job_output_ref(o, i)
        try:
            validate_structured_error(pm["error"])
        except ProtocolError as exc:
            raise InvalidStateRecordError(f"failed job error: {exc}") from exc
    elif state == "cancelled":
        if p_ver < 2:
            raise InvalidStateRecordError("cancelled job requires version >= 2")
        _check_keys(
            pm,
            {
                "job_id",
                "state",
                "version",
                "tool",
                "principal_hash",
                "created_at",
                "updated_at",
                "completed_at",
                "done",
                "total",
                "stage",
            },
            base_allowed | {"started_at", "completed_at", "reason"},
            "JobRecordCancelled",
            InvalidStateRecordError,
        )
        if "reason" in pm and (
            not isinstance(pm["reason"], str) or not (1 <= len(pm["reason"]) <= 256)
        ):
            raise InvalidStateRecordError("cancelled job reason must be 1..256 codepoints")
    else:
        raise InvalidStateRecordError(f"unknown job state: {state!r}")


def validate_state_record_envelope(raw: bytes) -> None:
    """Enforce B2/B3 + M13: strict JSON, CRC-32/IEEE check, full discriminated payload schema, and version coherence."""
    obj = strict_json_loads(raw, InvalidStateRecordError)
    _reject_nulls_recursive(obj, False, "", InvalidStateRecordError)
    _check_keys(
        obj,
        required={"schema_version", "record_type", "version", "crc32", "payload"},
        allowed={"schema_version", "record_type", "version", "crc32", "payload"},
        ctx="StateRecordEnvelope",
        err_cls=InvalidStateRecordError,
    )
    sv = obj["schema_version"]
    ver = obj["version"]
    rt = obj["record_type"]
    got_crc = obj["crc32"]
    pm = obj["payload"]
    if not _is_int(sv) or sv != 1:
        raise InvalidStateRecordError("schema_version must be 1")
    if not _is_int(ver) or ver < 1:
        raise InvalidStateRecordError("version must be >= 1")
    if not isinstance(rt, str):
        raise InvalidStateRecordError("record_type must be string")
    if not isinstance(got_crc, str) or not _RE_CRC32_HEX.match(got_crc):
        raise InvalidStateRecordError("crc32 must be 8 lowercase hex chars")
    if not isinstance(pm, dict):
        raise InvalidStateRecordError("payload must be object")

    want_crc = compute_state_record_crc32(sv, rt, ver, pm)
    if not hmac.compare_digest(got_crc, want_crc):
        raise CRCMismatchError(f"CRC-32/IEEE mismatch: got {got_crc}, want {want_crc}")

    if rt == "job":
        _validate_job_payload(pm, ver)
    elif rt == "artifact":
        _check_keys(
            pm,
            {"artifact_id", "bytes", "media_type", "refcount", "created_at"},
            {
                "artifact_id",
                "bytes",
                "media_type",
                "refcount",
                "created_at",
                "page_count",
                "width_px",
                "height_px",
            },
            "ArtifactRecord",
            InvalidStateRecordError,
        )
        if not isinstance(pm["artifact_id"], str) or not _RE_ARTIFACT_ID.match(pm["artifact_id"]):
            raise InvalidStateRecordError("invalid artifact_id")
        if not _is_int(pm["bytes"]) or pm["bytes"] < 0:
            raise InvalidStateRecordError("invalid bytes")
        if not isinstance(pm["media_type"], str) or not (3 <= len(pm["media_type"]) <= 128):
            raise InvalidStateRecordError("invalid media_type")
        if not _is_int(pm["refcount"]) or pm["refcount"] < 0:
            raise InvalidStateRecordError("invalid refcount")
        try:
            validate_timestamp_rfc3339(pm["created_at"])
        except InvalidTimestampError as exc:
            raise InvalidStateRecordError(str(exc)) from exc
        for dim_key in ("page_count", "width_px", "height_px"):
            if dim_key in pm and (not _is_int(pm[dim_key]) or pm[dim_key] < 1):
                raise InvalidStateRecordError(f"invalid {dim_key}")
    elif rt == "artifact_grant":
        _check_keys(
            pm,
            {"artifact_id", "principal_hash", "bytes", "media_type", "retention", "created_at"},
            {
                "artifact_id",
                "principal_hash",
                "bytes",
                "media_type",
                "retention",
                "pinned",
                "created_at",
                "expires_at",
                "lineage_parents",
                "source_job_id",
                "label",
                "preview_binding_hash",
                "preview_binding",
            },
            "ArtifactGrantRecord",
            InvalidStateRecordError,
        )
        if not isinstance(pm["artifact_id"], str) or not _RE_ARTIFACT_ID.match(pm["artifact_id"]):
            raise InvalidStateRecordError("invalid artifact_id")
        if not isinstance(pm["principal_hash"], str) or not _RE_PRINCIPAL_HASH.match(
            pm["principal_hash"]
        ):
            raise InvalidStateRecordError("invalid principal_hash")
        if not _is_int(pm["bytes"]) or pm["bytes"] < 0:
            raise InvalidStateRecordError("invalid bytes")
        if not isinstance(pm["media_type"], str) or not (3 <= len(pm["media_type"]) <= 128):
            raise InvalidStateRecordError("invalid media_type")
        if pm["retention"] not in RETENTION_CLASSES:
            raise InvalidStateRecordError("invalid retention")
        if "pinned" in pm and not isinstance(pm["pinned"], bool):
            raise InvalidStateRecordError("pinned must be bool")
        try:
            ct = _parse_timestamp_dt(pm["created_at"])
        except InvalidTimestampError as exc:
            raise InvalidStateRecordError(str(exc)) from exc
        if "expires_at" in pm:
            try:
                et = _parse_timestamp_dt(pm["expires_at"])
            except InvalidTimestampError as exc:
                raise InvalidStateRecordError(str(exc)) from exc
            if et < ct:
                raise InvalidStateRecordError("expires_at precedes created_at")
        if "lineage_parents" in pm:
            lp = pm["lineage_parents"]
            if not isinstance(lp, list) or len(lp) > 256:
                raise InvalidStateRecordError("lineage_parents must be list <= 256")
            for i, elem in enumerate(lp):
                if not isinstance(elem, str) or not _RE_ARTIFACT_ID.match(elem):
                    raise InvalidStateRecordError(f"lineage_parents[{i}] invalid ArtifactID")
        if "source_job_id" in pm and (
            not isinstance(pm["source_job_id"], str) or not _RE_JOB_ID.match(pm["source_job_id"])
        ):
            raise InvalidStateRecordError("invalid source_job_id")
        if "label" in pm and not _validate_label(pm["label"]):
            raise InvalidStateRecordError("invalid label")
        if "preview_binding_hash" in pm and (
            not isinstance(pm["preview_binding_hash"], str)
            or not _RE_SHA256_HEX.match(pm["preview_binding_hash"])
        ):
            raise InvalidStateRecordError("invalid preview_binding_hash")
        if "preview_binding" in pm:
            try:
                validate_stored_preview_binding(pm["preview_binding"])
            except PreviewBindingError as exc:
                raise InvalidStateRecordError(f"preview_binding: {exc}") from exc
            if pm["preview_binding"]["preview_artifact_id"] != pm["artifact_id"]:
                raise InvalidStateRecordError(
                    "preview_binding.preview_artifact_id != grant artifact_id"
                )
            if (
                "preview_binding_hash" in pm
                and pm["preview_binding_hash"] != pm["preview_binding"]["preview_binding_hash"]
            ):
                raise InvalidStateRecordError("preview_binding_hash mismatch with preview_binding")
    elif rt == "artifact_tombstone":
        _check_keys(
            pm,
            {"artifact_id", "principal_hash", "deleted_at", "blob_unlinked"},
            {"artifact_id", "principal_hash", "deleted_at", "blob_unlinked", "reason"},
            "ArtifactTombstoneRecord",
            InvalidStateRecordError,
        )
        if not isinstance(pm["artifact_id"], str) or not _RE_ARTIFACT_ID.match(pm["artifact_id"]):
            raise InvalidStateRecordError("invalid artifact_id")
        if not isinstance(pm["principal_hash"], str) or not _RE_PRINCIPAL_HASH.match(
            pm["principal_hash"]
        ):
            raise InvalidStateRecordError("invalid principal_hash")
        if not isinstance(pm["blob_unlinked"], bool):
            raise InvalidStateRecordError("blob_unlinked must be bool")
        try:
            validate_timestamp_rfc3339(pm["deleted_at"])
        except InvalidTimestampError as exc:
            raise InvalidStateRecordError(str(exc)) from exc
        if "reason" in pm and pm["reason"] not in (
            "explicit_delete",
            "ttl_reap",
            "preview_consumed",
            "quota_gc",
        ):
            raise InvalidStateRecordError(f"invalid tombstone reason: {pm['reason']!r}")
    elif rt == "idempotency":
        _check_keys(
            pm,
            {
                "principal_hash",
                "tool",
                "idempotency_key",
                "canonical_args_hash",
                "job_id",
                "created_at",
                "expires_at",
            },
            {
                "principal_hash",
                "tool",
                "idempotency_key",
                "canonical_args_hash",
                "job_id",
                "created_at",
                "expires_at",
            },
            "IdempotencyRecord",
            InvalidStateRecordError,
        )
        if not isinstance(pm["principal_hash"], str) or not _RE_PRINCIPAL_HASH.match(
            pm["principal_hash"]
        ):
            raise InvalidStateRecordError("invalid principal_hash")
        if pm["tool"] not in ASYNC_TOOL_NAMES:
            raise InvalidStateRecordError("invalid async tool")
        if not isinstance(pm["idempotency_key"], str) or not _RE_IDEMPOTENCY_KEY.match(
            pm["idempotency_key"]
        ):
            raise InvalidStateRecordError("invalid idempotency_key")
        if not isinstance(pm["canonical_args_hash"], str) or not _RE_SHA256_HEX.match(
            pm["canonical_args_hash"]
        ):
            raise InvalidStateRecordError("invalid canonical_args_hash")
        if not isinstance(pm["job_id"], str) or not _RE_JOB_ID.match(pm["job_id"]):
            raise InvalidStateRecordError("invalid job_id")
        try:
            ct = _parse_timestamp_dt(pm["created_at"])
            et = _parse_timestamp_dt(pm["expires_at"])
        except InvalidTimestampError as exc:
            raise InvalidStateRecordError(str(exc)) from exc
        if et < ct:
            raise InvalidStateRecordError("idempotency expires_at precedes created_at")
    else:
        raise InvalidStateRecordError(f"unknown record_type: {rt!r}")


def validate_job_status_output(raw: bytes) -> None:
    """Strict discriminated 5-branch validation of job_status.schema.json#/$defs/output
    (ListJobsOutput, SingleJobPending, SingleJobCompleted, SingleJobFailed, SingleJobCancelled),
    rejecting cross-branch field leakage and enforcing spill (>256KiB), progress, and review coherence (R4-6)."""
    obj = strict_json_loads(raw, ProtocolError)
    _reject_nulls_recursive(obj, False, "", ProtocolError)
    if not isinstance(obj, dict):
        raise ProtocolError("job_status output must be JSON object")
    if "jobs" in obj:
        _check_keys(obj, {"jobs"}, {"jobs", "next_cursor", "executed_on"}, "ListJobsOutput")
        if "next_cursor" in obj and (
            not isinstance(obj["next_cursor"], str) or not _RE_CURSOR_TOKEN.match(obj["next_cursor"])
        ):
            raise ProtocolError("invalid next_cursor")
        if "executed_on" in obj:
            try:
                _validate_executed_on(obj["executed_on"])
            except ProtocolError as exc:
                raise ProtocolError(str(exc)) from exc
        jobs = obj["jobs"]
        if not isinstance(jobs, list) or len(jobs) > 200:
            raise ProtocolError("jobs must be list <= 200")
        item_req = {
            "job_id", "state", "version", "tool", "done", "total", "stage",
            "partial", "needs_review", "review_count", "created_at", "updated_at",
        }
        item_allowed = item_req | {"recipe", "output_artifact_id"}
        for i, jm in enumerate(jobs):
            _check_keys(jm, item_req, item_allowed, f"jobs[{i}]")
            if not isinstance(jm["job_id"], str) or not _RE_JOB_ID.match(jm["job_id"]):
                raise ProtocolError(f"jobs[{i}] invalid job_id")
            st = jm["state"]
            if st not in ("queued", "working", "completed", "failed", "cancelled"):
                raise ProtocolError(f"jobs[{i}] invalid state")
            if not _is_int(jm["version"]) or jm["version"] < 1:
                raise ProtocolError(f"jobs[{i}] invalid version")
            if jm["tool"] not in ASYNC_TOOL_NAMES:
                raise ProtocolError(f"jobs[{i}] non-async tool")
            try:
                _validate_recipe_coherence(jm["tool"], jm)
            except ProtocolError as exc:
                raise ProtocolError(f"jobs[{i}]: {exc}") from None
            done, total = jm["done"], jm["total"]
            if not _is_int(done) or not _is_int(total) or done < 0 or total < 0 or done > total or (st == "queued" and done != 0):
                raise ProtocolError(f"jobs[{i}] invalid done/total")
            if not isinstance(jm["stage"], str) or not (1 <= len(jm["stage"]) <= 64):
                raise ProtocolError(f"jobs[{i}] invalid stage")
            if not isinstance(jm["partial"], bool):
                raise ProtocolError(f"jobs[{i}] partial must be bool")
            nr, rc = jm["needs_review"], jm["review_count"]
            if not isinstance(nr, bool) or not _is_int(rc) or rc < 0 or nr != (rc > 0):
                raise ProtocolError(f"jobs[{i}] incoherent needs_review/review_count")
            if "output_artifact_id" in jm and (
                not isinstance(jm["output_artifact_id"], str)
                or not _RE_ARTIFACT_ID.match(jm["output_artifact_id"])
            ):
                raise ProtocolError(f"jobs[{i}] invalid output_artifact_id")
            ct = _parse_timestamp_dt(jm["created_at"])
            ut = _parse_timestamp_dt(jm["updated_at"])
            if ut < ct:
                raise ProtocolError(f"jobs[{i}] updated_at precedes created_at")
        return

    state = obj.get("state")
    if not isinstance(state, str):
        raise ProtocolError("job_status output missing state")
    job_id = obj.get("job_id")
    if not isinstance(job_id, str) or not _RE_JOB_ID.match(job_id):
        raise ProtocolError("job_status invalid job_id")
    ver = obj.get("version")
    if not _is_int(ver) or ver < 1:
        raise ProtocolError("job_status invalid version")
    tool = obj.get("tool")
    if tool not in ASYNC_TOOL_NAMES:
        raise ProtocolError("job_status tool must be AsyncToolName")
    _validate_recipe_coherence(tool, obj)
    if not isinstance(obj.get("stage"), str) or not (1 <= len(obj["stage"]) <= 64):
        raise ProtocolError("job_status invalid stage")
    if "executed_on" in obj:
        try:
            _validate_executed_on(obj["executed_on"])
        except ProtocolError as exc:
            raise ProtocolError(str(exc)) from exc
    done, total = obj.get("done"), obj.get("total")
    if not _is_int(done) or not _is_int(total) or done < 0 or total < 0 or done > total:
        raise ProtocolError("job_status invalid done/total")

    if state in ("queued", "working"):
        if state == "queued" and done != 0:
            raise ProtocolError("queued job_status requires done=0")
        if state == "working" and ver < 2:
            raise ProtocolError("working job_status requires version >= 2")
        _check_keys(
            obj,
            {"job_id", "state", "version", "tool", "done", "total", "stage"},
            {"job_id", "state", "version", "tool", "recipe", "done", "total", "stage", "executed_on"},
            "SingleJobPending",
        )
        return

    if state == "completed":
        if ver < 2:
            raise ProtocolError("completed job_status requires version >= 2")
        _check_keys(
            obj,
            {
                "job_id", "state", "version", "tool", "done", "total", "stage",
                "partial", "needs_review", "review_count", "outputs", "review_items",
            },
            {
                "job_id", "state", "version", "tool", "recipe", "done", "total", "stage",
                "partial", "output_artifact_id", "manifest_artifact_id", "needs_review",
                "review_count", "outputs", "review_items", "result", "result_truncated",
                "result_artifact_id", "truncation", "executed_on",
            },
            "SingleJobCompleted",
        )
        partial = obj["partial"]
        if not isinstance(partial, bool):
            raise ProtocolError("completed job_status partial must be bool")
        if not partial and total > 0 and done != total:
            raise ProtocolError("non-partial completed job_status requires done == total")
        nr, rc, ri = obj["needs_review"], obj["review_count"], obj["review_items"]
        if not isinstance(nr, bool) or not _is_int(rc) or rc < 0 or not isinstance(ri, list) or len(ri) > 256:
            raise ProtocolError("completed job_status invalid review fields")
        for i, item in enumerate(ri):
            try:
                _validate_review_item(item, i)
            except ProtocolError as exc:
                raise ProtocolError(str(exc)) from exc
        if (len(ri) < 256 and rc != len(ri)) or (len(ri) == 256 and rc < 256) or nr != (rc > 0):
            raise ProtocolError("completed job_status incoherent needs_review/review_count/review_items")
        outs = obj["outputs"]
        if not isinstance(outs, list) or len(outs) > 256:
            raise ProtocolError("completed job_status outputs must be list <= 256")
        for i, o in enumerate(outs):
            try:
                _validate_job_output_ref(o, i)
            except ProtocolError as exc:
                raise ProtocolError(str(exc)) from exc
        for ak in ("output_artifact_id", "manifest_artifact_id"):
            if ak in obj and (not isinstance(obj[ak], str) or not _RE_ARTIFACT_ID.match(obj[ak])):
                raise ProtocolError(f"completed job_status invalid {ak}")
        trunc_flag = False
        if "result_truncated" in obj:
            if not isinstance(obj["result_truncated"], bool):
                raise ProtocolError("result_truncated must be bool")
            trunc_flag = obj["result_truncated"]
        has_res = "result" in obj
        has_art = "result_artifact_id" in obj
        has_tm = "truncation" in obj
        if trunc_flag:
            if has_res or not has_art or not has_tm:
                raise ProtocolError(
                    "result_truncated=true requires result_artifact_id+truncation and forbids result"
                )
            art_id = obj["result_artifact_id"]
            if not isinstance(art_id, str) or not _RE_ARTIFACT_ID.match(art_id):
                raise ProtocolError("invalid result_artifact_id")
            validate_truncation_meta(obj["truncation"])
            tm = obj["truncation"]
            if (
                tm["reason"] != "inline_result_budget"
                or tm["unit"] != "bytes"
                or tm["returned_size"] != 0
                or tm["original_size"] <= MAX_INLINE_RESULT_BYTES
                or tm.get("artifact_id") != art_id
            ):
                raise ProtocolError(
                    "spill truncation incoherent with inline_result_budget cap or result_artifact_id"
                )
            _validate_completed_parent_result_coherence(tool, obj, None)
            return
        if not has_res or has_art or has_tm:
            raise ProtocolError(
                "non-truncated completed job_status requires result and forbids result_artifact_id/truncation"
            )
        if not isinstance(obj["result"], dict):
            raise ProtocolError("completed job_status result must be object")
        _validate_completed_tool_result_shape(tool, job_id, obj["result"])
        _validate_completed_parent_result_coherence(tool, obj, obj["result"])
        res_bytes = canonical_json(obj["result"])
        if len(res_bytes) > MAX_INLINE_RESULT_BYTES:
            raise InlineResultTooLargeError(
                f"completed job_status result exceeds MAX_INLINE_RESULT_BYTES ({len(res_bytes)})"
            )
        return

    if state == "failed":
        if ver < 2:
            raise ProtocolError("failed job_status requires version >= 2")
        _check_keys(
            obj,
            {"job_id", "state", "version", "tool", "done", "total", "stage", "partial", "error"},
            {
                "job_id", "state", "version", "tool", "recipe", "done", "total", "stage",
                "partial", "outputs", "error", "executed_on",
            },
            "SingleJobFailed",
        )
        if not isinstance(obj["partial"], bool):
            raise ProtocolError("failed job_status partial must be bool")
        if "outputs" in obj:
            outs = obj["outputs"]
            if not isinstance(outs, list) or len(outs) > 256:
                raise ProtocolError("failed job_status outputs must be list <= 256")
            for i, o in enumerate(outs):
                try:
                    _validate_job_output_ref(o, i)
                except ProtocolError as exc:
                    raise ProtocolError(str(exc)) from exc
        validate_structured_error(obj["error"])
        return

    if state == "cancelled":
        if ver < 2:
            raise ProtocolError("cancelled job_status requires version >= 2")
        _check_keys(
            obj,
            {"job_id", "state", "version", "tool", "done", "total", "stage"},
            {
                "job_id", "state", "version", "tool", "recipe", "done", "total", "stage",
                "reason", "executed_on",
            },
            "SingleJobCancelled",
        )
        if "reason" in obj and (
            not isinstance(obj["reason"], str) or not (1 <= len(obj["reason"]) <= 256)
        ):
            raise ProtocolError("cancelled job_status reason invalid")
        return

    raise ProtocolError(f"unknown job_status state: {state!r}")


_TOOL_DEFAULTS: dict[str, dict[str, Any]] = {
    "document_capabilities": {"include_models": True, "include_licenses": False},
    "document_inspect": {},
    "document_find": {"max_hits": 50},
    "document_search": {"hidden_text_policy": "strip_and_flag", "limit": 20},
    "document_extract": {
        "include": ["text"],
        "format": "json",
        "hidden_text_policy": "strip_and_flag",
        "max_bytes": 131072,
    },
    "document_render": {"dpi": 150, "contact_sheet": False, "max_images": 4},
    "document_compare": {},
    "form_inspect": {"detect_flat_labels": False, "verify_signatures": True},
    "scan_process": {
        "variants": ["archival_color"],
        "dewarp": "auto",
        "dewarp_engine": "legacy",
        "assemble_pdf": True,
        "wait_ms": 0,
    },
    "image_process": {"preserve_icc": True, "wait_ms": 0},
    "image_stitch": {"ordered": True, "engine": "constrained", "wait_ms": 0},
    "document_ocr": {
        "languages": ["auto"],
        "engine": "auto",
        "mode": "skip_text",
        "output_type": "pdfa-2b",
        "extract_kv": "none",
        "mask_card_digits": True,
        "wait_ms": 0,
    },
    "document_transform": {"dry_run": False, "wait_ms": 0},
    "form_fill": {
        "appearance_strategy": "auto_cjk",
        "flatten": False,
        "allow_invalidate_signatures": False,
        "render_verify": True,
        "wait_ms": 0,
    },
    "document_redact": {
        "explicit_bboxes_only": False,
        "scope": "affected_pages",
        "dpi": 300,
        "re_ocr": True,
        "wait_ms": 0,
    },
    "document_sanitize": {"dry_run": False, "wait_ms": 0},
    "document_pipeline": {"wait_ms": 0},
    "corpus_ingest": {"ocr_as_needed": False, "time_budget_ms": 120000, "wait_ms": 0},
    "artifact_manage": {"limit": 50},
    "job_status": {"wait_ms": 0, "limit": 50},
    "job_cancel": {},
}


def _reject_nested_nulls_in_args(tool: str, recipe: str, state: str, node: Any) -> None:
    """Explicit nulls reject everywhere except as FieldValue leaves inside a
    whitelisted form-field map reached through the exact-case, shape-aware
    state machine (R7): values:{field:None} and records:[{field:None}] are
    legitimate, while Values:{field:None}, values:[{field:None}],
    records:{field:None}, and records:[[{field:None}]] are ordinary args
    and their nulls reject."""
    if isinstance(node, dict):
        if state in (_SCAN_FORM_FIELD_MAP, _SCAN_FIELD_OVERRIDES_MAP):
            return
        for k, v in node.items():
            if v is None:
                raise ProtocolError(f"explicit null forbidden for non-nullable field {k!r}")
            child_state = _form_child_state(tool, recipe, state, k, v, False)
            _reject_nested_nulls_in_args(tool, recipe, child_state, v)
    elif isinstance(node, (list, tuple)):
        for elem in node:
            if elem is None:
                raise ProtocolError("explicit null forbidden in array")
            elem_state = _SCAN_NORMAL
            if state == _SCAN_FORM_RECORDS and isinstance(elem, dict):
                elem_state = _SCAN_FORM_FIELD_MAP
            _reject_nested_nulls_in_args(tool, recipe, elem_state, elem)


_REDACT_TARGET_DEFAULTS: dict[str, dict[str, Any]] = {
    "text": {"case_sensitive": False, "whole_word": False, "expand_pt": 3},
    "regex": {"case_sensitive": True, "expand_pt": 3},
    "pii": {"expand_pt": 3},
    "bbox": {"expand_pt": 3},
    "field": {"expand_pt": 3},
}

_IMAGE_PROCESS_OP_DEFAULTS: dict[str, dict[str, Any]] = {
    "resize": {"fit": "inside", "allow_upscale": False},
    "rotate": {"expand": True},
    "thumbnail": {"format": "jpeg", "quality": 85},
    "contact_sheet": {"columns": 4, "thumb_max_edge": 320, "padding_px": 8, "include_labels": True},
    "phash": {"algorithm": "phash", "hash_size": 8},
    "blur_region": {"radius": 12, "method": "gaussian"},
    "strip_metadata": {"keep_icc": True, "keep_orientation": False},
    "optimize_for_llm": {"max_edge": 1568, "max_bytes": 524288, "format": "jpeg", "quality": 82},
}

_DOCUMENT_TRANSFORM_OP_DEFAULTS: dict[str, dict[str, Any]] = {
    "merge": {"preserve_bookmarks": True},
    "resize": {"scale_mode": "fit"},
    "watermark": {"opacity": 0.25, "angle_deg": 45, "font_size_pt": 48, "position": "diagonal"},
    "bates": {
        "prefix": "",
        "suffix": "",
        "start_number": 1,
        "digits": 6,
        "position": "bottom_right",
        "font_size_pt": 10,
    },
    "n_up": {"paper_size": "auto", "orientation": "auto", "margin_pt": 18},
    "booklet": {"paper_size": "auto", "binding": "left"},
    "encrypt": {"algorithm": "aes256", "allow_print": True, "allow_copy": False},
    "optimize": {"profile": "lossless", "recompress_streams": True},
    "convert": {"dpi": 150, "allow_ghostscript_fallback": False},
    "check_repair": {"repair": True, "strict": False},
}

_PIPELINE_PARAMS_DEFAULTS: dict[str, dict[str, Any]] = {
    "receipt_archive": {
        "output_type": "pdfa-2b",
        "dewarp": "auto",
        "dewarp_engine": "legacy",
        "extract_kv": True,
        "assemble_pdf": True,
        "contact_sheet": True,
        "mask_card_digits": True,
    },
    "photo_scan": {
        "dewarp": "auto",
        "dewarp_engine": "legacy",
        "assemble_pdf": True,
        "enhance_color": True,
        "contact_sheet": True,
    },
    "searchable_pdf": {
        "ocr_mode": "skip_text",
        "output_type": "pdfa-2b",
        "mask_card_digits": True,
    },
    "tax_evidence_pack": {
        "detect_duplicates": True,
        "include_originals_index": True,
        "output_type": "pdfa-2b",
    },
    "publish_clean": {
        "optimize_profile": "lossless",
        "linearize": True,
        "explicit_bboxes_only": False,
    },
    "book_scan": {
        "dewarp": "auto",
        "dewarp_engine": "legacy",
        "split_two_up": False,
        "detect_blank_pages": True,
        "output_type": "pdfa-2b",
    },
    "stitch_and_ocr": {
        "stitch_mode": "long_receipt",
        "ordered": True,
        "stitch_engine": "constrained",
        "extract_kv": "receipt",
        "output_type": "pdfa-2b",
    },
    "form_fill_batch": {
        "flatten": False,
        "allow_invalidate_signatures": False,
        "render_verify": True,
    },
    "image_batch": {"preserve_icc": True, "contact_sheet": False},
    "filing_proposal": {"check_duplicates": True, "ocr_as_needed": True},
}


def _apply_defaults_map(target: dict[str, Any], defs: Mapping[str, Any]) -> None:
    for k, v in defs.items():
        if k not in target:
            target[k] = copy.deepcopy(v)


def _materialize_redact_targets(targets: list[Any]) -> None:
    for item in targets:
        if isinstance(item, dict):
            kind = item.get("kind")
            if isinstance(kind, str) and kind in _REDACT_TARGET_DEFAULTS:
                _apply_defaults_map(item, _REDACT_TARGET_DEFAULTS[kind])


def _materialize_image_ops(ops: list[Any]) -> None:
    for item in ops:
        if isinstance(item, dict):
            op = item.get("op")
            if isinstance(op, str) and op in _IMAGE_PROCESS_OP_DEFAULTS:
                _apply_defaults_map(item, _IMAGE_PROCESS_OP_DEFAULTS[op])


def _materialize_transform_ops(ops: list[Any]) -> None:
    for item in ops:
        if isinstance(item, dict):
            op = item.get("op")
            if isinstance(op, str) and op in _DOCUMENT_TRANSFORM_OP_DEFAULTS:
                _apply_defaults_map(item, _DOCUMENT_TRANSFORM_OP_DEFAULTS[op])
            if op == "bookmarks" and isinstance(item.get("bookmarks"), list):
                for bm in item["bookmarks"]:
                    if isinstance(bm, dict) and "level" not in bm:
                        bm["level"] = 0
            elif op == "page_labels" and isinstance(item.get("labels"), list):
                for lbl in item["labels"]:
                    if isinstance(lbl, dict) and "start_number" not in lbl:
                        lbl["start_number"] = 1


def normalize_tool_args(tool: str, raw: Mapping[str, Any]) -> dict[str, Any]:
    """NOT a standalone validator: materialize defaults and reject
    explicit nulls only. This does not scan for inline secrets or host
    paths, enforce safety conditionals or closed unknown-key sets, or
    check the args size cap, so its success must never gate execution;
    run validate_worker_args (or full frame validation) for the verdict.

    Materialize all top-level and nested schema-declared defaults (incl. document_extract
    format=='rows' -> include=['tables'], document_redact targets[], document_transform ops[],
    image_process ops[], and document_pipeline recipe params), enforce MAX_JSON_DEPTH,
    reject explicit nulls recursively, and remain idempotent (M12/M4/R4-3)."""
    _check_max_depth_value(raw, MAX_JSON_DEPTH)
    if tool not in _TOOL_DEFAULTS:
        raise ProtocolError(f"unknown tool: {tool!r}")
    recipe = ""
    if tool == "document_pipeline" and isinstance(raw.get("recipe"), str):
        recipe = raw["recipe"]
    _reject_nested_nulls_in_args(tool, recipe, _SCAN_ROOT, raw)
    out: dict[str, Any] = {k: copy.deepcopy(v) for k, v in raw.items()}
    for k, def_val in _TOOL_DEFAULTS[tool].items():
        if k not in out:
            if tool == "document_extract" and k == "include" and out.get("format") == "rows":
                out["include"] = ["tables"]
                continue
            out[k] = copy.deepcopy(def_val)
    if tool == "document_redact" and isinstance(out.get("targets"), list):
        _materialize_redact_targets(out["targets"])
    elif tool == "image_process" and isinstance(out.get("ops"), list):
        _materialize_image_ops(out["ops"])
    elif tool == "document_transform" and isinstance(out.get("ops"), list):
        _materialize_transform_ops(out["ops"])
    elif tool == "document_pipeline":
        recipe = out.get("recipe")
        # B3: absent params, empty {}, and explicit-defaults params MUST normalize identically
        # for every recipe with optional params (all recipes except form_fill_batch & image_batch).
        if (
            "params" not in out
            and isinstance(recipe, str)
            and recipe not in ("form_fill_batch", "image_batch")
            and recipe in _PIPELINE_PARAMS_DEFAULTS
        ):
            out["params"] = {}
        params = out.get("params")
        if isinstance(recipe, str) and isinstance(params, dict):
            if recipe in _PIPELINE_PARAMS_DEFAULTS:
                _apply_defaults_map(params, _PIPELINE_PARAMS_DEFAULTS[recipe])
            if recipe == "publish_clean" and isinstance(params.get("redact_targets"), list):
                _materialize_redact_targets(params["redact_targets"])
            elif recipe == "image_batch" and isinstance(params.get("ops"), list):
                _materialize_image_ops(params["ops"])
    return out


_ASYNC_COMPLETED_RESULT_SHAPES: dict[str, tuple[frozenset[str], frozenset[str]]] = {
    "scan_process": (
        frozenset({"job_id", "state", "variant_artifact_ids", "review_count", "needs_review", "review_items", "confidence_summary"}),
        frozenset({"confidence_summary", "executed_on", "job_id", "needs_review", "output_artifact_id", "review_count", "review_items", "state", "variant_artifact_ids"}),
    ),
    "image_process": (
        frozenset({"job_id", "state", "processed_count", "failed_count", "outputs"}),
        frozenset({"executed_on", "failed_count", "job_id", "manifest_artifact_id", "outputs", "processed_count", "state"}),
    ),
    "image_stitch": (
        frozenset({"job_id", "state", "seam_count", "max_seam_error_px", "needs_review", "alignment_report"}),
        frozenset({"alignment_report", "executed_on", "job_id", "max_seam_error_px", "needs_review", "output_artifact_id", "review_overlay_artifact_id", "seam_count", "state"}),
    ),
    "document_ocr": (
        frozenset({"job_id", "state", "pdfa_verdict", "confidence_summary", "needs_review", "sidecar_artifact_ids", "content_warning", "review_items"}),
        frozenset({"confidence_summary", "content_warning", "executed_on", "extracted_fields", "job_id", "needs_review", "output_artifact_id", "pdfa_verdict", "review_items", "sidecar_artifact_ids", "state"}),
    ),
    "document_transform": (
        frozenset({"job_id", "state", "dry_run", "page_count_before", "page_count_after", "bytes_before", "bytes_after", "op_report"}),
        frozenset({"bytes_after", "bytes_before", "dry_run", "executed_on", "exported_rel_path", "job_id", "op_report", "output_artifact_id", "page_count_after", "page_count_before", "state"}),
    ),
    "form_fill": (
        frozenset({"job_id", "state", "verify_passed", "filled_count", "missing_fields", "unmapped_glyphs", "needs_review", "warnings"}),
        frozenset({"executed_on", "filled_count", "job_id", "missing_fields", "needs_review", "output_artifact_id", "state", "unflattened_artifact_id", "unmapped_glyphs", "verify_passed", "verify_render_artifact_id", "warnings"}),
    ),
    "document_redact": (
        frozenset({"job_id", "state", "mode", "redacted_regions", "verification_passed", "verification_report"}),
        frozenset({"executed_on", "job_id", "mode", "output_artifact_id", "preview_artifact_id", "preview_binding_hash", "preview_deleted", "redacted_regions", "state", "verification_passed", "verification_report"}),
    ),
    "document_sanitize": (
        frozenset({"job_id", "state", "removed_counts", "remaining_warnings", "sanitize_note"}),
        frozenset({"executed_on", "job_id", "output_artifact_id", "remaining_warnings", "removed_counts", "sanitize_note", "state"}),
    ),
    "document_pipeline": (
        frozenset({"job_id", "state", "recipe", "partial", "steps_done", "steps_total", "needs_review", "review_items", "content_warning"}),
        frozenset({"contact_sheet_artifact_id", "content_warning", "executed_on", "job_id", "manifest_artifact_id", "needs_review", "output_artifact_id", "partial", "recipe", "review_items", "state", "steps_done", "steps_total"}),
    ),
    "corpus_ingest": (
        frozenset({"job_id", "state", "snapshot_id", "indexed_count", "skipped_count", "error_count", "corpus_coverage_pct", "unindexed_reasons"}),
        frozenset({"corpus_coverage_pct", "error_count", "executed_on", "indexed_count", "job_id", "next_cursor", "skipped_count", "snapshot_id", "state", "unindexed_reasons"}),
    ),
}


# --- CompletedOutput inner-field validation (R5-2) ---
#
# _validate_completed_tool_result_shape validates every inner field of a
# completed job_status result against the originating tool's CompletedOutput
# schema semantics (types, enums, ranges, array item shapes, artifact-id
# patterns, and cross-field coherence), not only required/allowed keys.
# Hand-written per-tool validators are used instead of a runtime JSON Schema
# engine because worker/proto.py is stdlib-only (jsonschema is a test-only
# dependency) and the Go package is likewise stdlib-only at runtime; the
# shared testdata vectors plus schema-vs-shape drift tests keep the hand
# validators honest against schemas/v1/tools/*.schema.json.

_PIPELINE_RECIPES = frozenset(
    {
        "receipt_archive", "photo_scan", "searchable_pdf", "tax_evidence_pack",
        "publish_clean", "book_scan", "stitch_and_ocr", "form_fill_batch",
        "image_batch", "filing_proposal",
    }
)
_RE_PHASH = re.compile(r"\A[0-9a-f]{16,64}\Z")
_RE_CURRENCY = re.compile(r"\A[A-Z]{3}\Z")


def _res_err(ctx: str, field: str, msg: str) -> ProtocolError:
    return ProtocolError(f"{ctx}.{field} {msg}")


def _res_bool(m: Mapping[str, Any], ctx: str, field: str) -> bool:
    v = m.get(field)
    if not isinstance(v, bool):
        raise _res_err(ctx, field, "must be bool")
    return v


def _res_opt_bool(m: Mapping[str, Any], ctx: str, field: str) -> None:
    if field in m and not isinstance(m[field], bool):
        raise _res_err(ctx, field, "must be bool")


def _res_int(m: Mapping[str, Any], ctx: str, field: str, lo: int, hi: int) -> int:
    v = m.get(field)
    if not _is_int(v) or not (lo <= v <= hi):
        raise _res_err(ctx, field, f"must be integer in [{lo},{hi}]")
    return v


def _res_opt_int(m: Mapping[str, Any], ctx: str, field: str, lo: int, hi: int) -> None:
    if field in m:
        _res_int(m, ctx, field, lo, hi)


def _res_num(m: Mapping[str, Any], ctx: str, field: str, lo: float, hi: float) -> float:
    v = m.get(field)
    if not _is_num(v) or not (lo <= float(v) <= hi):
        raise _res_err(ctx, field, f"must be finite number in [{lo},{hi}]")
    return float(v)


def _res_opt_num(m: Mapping[str, Any], ctx: str, field: str, lo: float, hi: float) -> None:
    if field in m:
        _res_num(m, ctx, field, lo, hi)


def _res_enum(m: Mapping[str, Any], ctx: str, field: str, allowed: tuple[str, ...]) -> str:
    v = m.get(field)
    if not isinstance(v, str) or v not in allowed:
        raise _res_err(ctx, field, f"invalid enum value {v!r}")
    return v


def _res_str_len(m: Mapping[str, Any], ctx: str, field: str, lo: int, hi: int) -> str:
    v = m.get(field)
    if not isinstance(v, str) or not (lo <= len(v) <= hi):
        raise _res_err(ctx, field, f"must be string {lo}..{hi} codepoints")
    return v


def _res_opt_str_len(m: Mapping[str, Any], ctx: str, field: str, lo: int, hi: int) -> None:
    if field in m:
        _res_str_len(m, ctx, field, lo, hi)


def _res_opt_artifact_id(m: Mapping[str, Any], ctx: str, field: str) -> None:
    if field in m and (not isinstance(m[field], str) or not _RE_ARTIFACT_ID.match(m[field])):
        raise _res_err(ctx, field, "must be ArtifactID")


def _res_opt_executed_on(m: Mapping[str, Any], ctx: str) -> None:
    if "executed_on" in m:
        try:
            _validate_executed_on(m["executed_on"])
        except ProtocolError:
            raise _res_err(ctx, "executed_on", "invalid") from None


def _res_artifact_id_map(
    m: Mapping[str, Any], ctx: str, field: str, allowed_keys: frozenset[str]
) -> None:
    raw = m.get(field)
    if not isinstance(raw, dict):
        raise _res_err(ctx, field, "must be object")
    for k, v in raw.items():
        if k not in allowed_keys:
            raise _res_err(ctx, field, f"unknown key {k!r}")
        if not isinstance(v, str) or not _RE_ARTIFACT_ID.match(v):
            raise _res_err(ctx, field, f"[{k!r}] must be ArtifactID")


def _res_enum_int_map(
    m: Mapping[str, Any], ctx: str, field: str, allowed_keys: frozenset[str]
) -> int:
    raw = m.get(field)
    if not isinstance(raw, dict):
        raise _res_err(ctx, field, "must be object")
    total = 0
    for k, v in raw.items():
        if k not in allowed_keys:
            raise _res_err(ctx, field, f"unknown key {k!r}")
        if not _is_int(v) or v < 0:
            raise _res_err(ctx, field, f"[{k!r}] must be integer >= 0")
        total += v
    return total


def _res_review_items(m: Mapping[str, Any], ctx: str) -> int:
    arr = m.get("review_items")
    if not isinstance(arr, list) or len(arr) > 256:
        raise _res_err(ctx, "review_items", "must be array <= 256")
    for i, item in enumerate(arr):
        try:
            _validate_review_item(item, i)
        except ProtocolError as exc:
            raise _res_err(ctx, "review_items", f"[{i}] invalid: {exc}") from None
    return len(arr)


def _res_warnings_list(m: Mapping[str, Any], ctx: str, field: str) -> None:
    arr = m.get(field)
    if not isinstance(arr, list):
        raise _res_err(ctx, field, "must be array")
    try:
        _validate_warnings(arr)
    except ProtocolError:
        raise _res_err(ctx, field, "invalid WarningsList") from None


def _res_string_array(
    m: Mapping[str, Any], ctx: str, field: str, max_items: int, max_len: int
) -> None:
    arr = m.get(field)
    if not isinstance(arr, list) or len(arr) > max_items:
        raise _res_err(ctx, field, f"must be array <= {max_items}")
    for i, e in enumerate(arr):
        if not isinstance(e, str) or len(e) > max_len:
            raise _res_err(ctx, field, f"[{i}] must be string <= {max_len} codepoints")


def _res_content_warning(m: Mapping[str, Any], ctx: str) -> None:
    if m.get("content_warning") != "untrusted_document_text":
        raise _res_err(ctx, "content_warning", "must be 'untrusted_document_text'")


def _validate_scan_completed(m: Mapping[str, Any]) -> None:
    ctx = "scan_process.CompletedOutput"
    _res_opt_artifact_id(m, ctx, "output_artifact_id")
    _res_artifact_id_map(
        m, ctx, "variant_artifact_ids",
        frozenset({"archival_color", "enhanced_gray", "bw_sauvola", "rectified_raw"}),
    )
    rc = _res_int(m, ctx, "review_count", 0, _INT64_MAX)
    nr = _res_bool(m, ctx, "needs_review")
    n = _res_review_items(m, ctx)
    if (n < 256 and rc != n) or (n == 256 and rc < 256) or nr != (rc > 0):
        raise _res_err(ctx, "review_count", "incoherent with needs_review/review_items")
    _res_opt_executed_on(m, ctx)


def _validate_image_process_completed(m: Mapping[str, Any]) -> None:
    ctx = "image_process.CompletedOutput"
    processed = _res_int(m, ctx, "processed_count", 0, _INT64_MAX)
    failed = _res_int(m, ctx, "failed_count", 0, _INT64_MAX)
    _res_opt_artifact_id(m, ctx, "manifest_artifact_id")
    outs = m.get("outputs")
    if not isinstance(outs, list) or len(outs) > 100:
        raise _res_err(ctx, "outputs", "must be array <= 100")
    ok_count = fail_count = 0
    seen_idx: set[int] = set()
    for i, item in enumerate(outs):
        if not isinstance(item, dict):
            raise _res_err(ctx, "outputs", f"[{i}] must be object")
        ictx = f"{ctx}.outputs[{i}]"
        _check_keys(
            item,
            {"source_index", "source_artifact_id", "ok"},
            {"source_index", "source_artifact_id", "ok", "output_artifact_id",
             "media_type", "width_px", "height_px", "bytes", "phash", "error"},
            "ImageOutputItem",
        )
        idx = _res_int(item, ictx, "source_index", 0, _INT64_MAX)
        if idx in seen_idx:
            raise _res_err(ictx, "source_index", "duplicate")
        seen_idx.add(idx)
        if not isinstance(item["source_artifact_id"], str) or not _RE_ARTIFACT_ID.match(
            item["source_artifact_id"]
        ):
            raise _res_err(ictx, "source_artifact_id", "must be ArtifactID")
        ok_flag = _res_bool(item, ictx, "ok")
        _res_opt_artifact_id(item, ictx, "output_artifact_id")
        _res_opt_str_len(item, ictx, "media_type", 3, 128)
        _res_opt_int(item, ictx, "width_px", 1, _INT64_MAX)
        _res_opt_int(item, ictx, "height_px", 1, _INT64_MAX)
        _res_opt_int(item, ictx, "bytes", 0, _INT64_MAX)
        if "phash" in item and (
            not isinstance(item["phash"], str) or not _RE_PHASH.match(item["phash"])
        ):
            raise _res_err(ictx, "phash", "must be 16..64 lowercase hex")
        if "error" in item:
            try:
                validate_structured_error(item["error"])
            except ProtocolError:
                raise _res_err(ictx, "error", "invalid StructuredError") from None
        if ok_flag:
            ok_count += 1
            if "output_artifact_id" not in item:
                raise _res_err(ictx, "output_artifact_id", "required when ok=true")
        else:
            fail_count += 1
            if "error" not in item:
                raise _res_err(ictx, "error", "required when ok=false")
    if processed != ok_count or failed != fail_count:
        raise _res_err(ctx, "processed_count", "incoherent with outputs ok/failed counts")
    _res_opt_executed_on(m, ctx)


def _validate_image_stitch_completed(m: Mapping[str, Any]) -> None:
    ctx = "image_stitch.CompletedOutput"
    _res_opt_artifact_id(m, ctx, "output_artifact_id")
    _res_opt_artifact_id(m, ctx, "review_overlay_artifact_id")
    seam_count = _res_int(m, ctx, "seam_count", 0, _INT64_MAX)
    max_err = _res_num(m, ctx, "max_seam_error_px", 0, math.inf)
    _res_bool(m, ctx, "needs_review")
    rep = m.get("alignment_report")
    if not isinstance(rep, dict):
        raise _res_err(ctx, "alignment_report", "must be object")
    rctx = ctx + ".alignment_report"
    _check_keys(
        rep,
        {"engine_used", "output_width_px", "output_height_px", "pairs"},
        {"engine_used", "output_width_px", "output_height_px", "pairs", "warnings"},
        "AlignmentReport",
    )
    _res_enum(rep, rctx, "engine_used", ("constrained", "opencv_scans"))
    _res_int(rep, rctx, "output_width_px", 1, 100000)
    _res_int(rep, rctx, "output_height_px", 1, 100000)
    if "warnings" in rep:
        _res_warnings_list(rep, rctx, "warnings")
    pairs = rep.get("pairs")
    if not isinstance(pairs, list) or len(pairs) > 20:
        raise _res_err(rctx, "pairs", "must be array <= 20")
    for i, pair in enumerate(pairs):
        if not isinstance(pair, dict):
            raise _res_err(rctx, "pairs", f"[{i}] must be object")
        pctx = f"{rctx}.pairs[{i}]"
        _check_keys(
            pair,
            {"pair_index", "inlier_ratio", "seam_error_px", "accepted"},
            {"pair_index", "inlier_ratio", "seam_error_px", "overlap_px", "accepted"},
            "SeamPairReport",
        )
        _res_int(pair, pctx, "pair_index", 0, _INT64_MAX)
        _res_num(pair, pctx, "inlier_ratio", 0, 1)
        se = _res_num(pair, pctx, "seam_error_px", 0, math.inf)
        if se > max_err + 1e-9:
            raise _res_err(ctx, "max_seam_error_px", "below a pair seam_error_px")
        _res_opt_int(pair, pctx, "overlap_px", 0, _INT64_MAX)
        _res_bool(pair, pctx, "accepted")
    if seam_count != len(pairs):
        raise _res_err(ctx, "seam_count", "incoherent with alignment_report.pairs length")
    if not pairs and max_err != 0:
        raise _res_err(ctx, "max_seam_error_px", "must be 0 with no pairs")
    _res_opt_executed_on(m, ctx)


def _valid_date_ymd(s: Any) -> bool:
    """Mirror envelope DateYMD (Gregorian YYYY-MM-DD, years 0001..9999,
    exact leap-year Feb 29)."""
    if not isinstance(s, str) or len(s) != 10 or s[4] != "-" or s[7] != "-":
        return False
    if not (s[:4].isdigit() and s[5:7].isdigit() and s[8:].isdigit()):
        return False
    if int(s[:4]) < 1:
        return False
    try:
        datetime.date(int(s[:4]), int(s[5:7]), int(s[8:]))
    except ValueError:
        return False
    return True


def _validate_extracted_receipt_fields(raw: Any, ctx: str) -> None:
    if not isinstance(raw, dict):
        raise _res_err(ctx, "extracted_fields", "must be object")
    ectx = ctx + ".extracted_fields"
    _check_keys(
        raw,
        set(),
        {"merchant", "date", "currency", "subtotal", "tax_total", "tax_8_pct",
         "tax_10_pct", "total", "arithmetic_ok", "masked_payment_hint", "line_items"},
        "ExtractedReceiptFields",
    )
    _res_opt_str_len(raw, ectx, "merchant", 0, 256)
    if "date" in raw and not _valid_date_ymd(raw["date"]):
        raise _res_err(ectx, "date", "must be valid YYYY-MM-DD date")
    if "currency" in raw and (
        not isinstance(raw["currency"], str) or not _RE_CURRENCY.match(raw["currency"])
    ):
        raise _res_err(ectx, "currency", "must be uppercase ISO 4217 code")
    for f in ("subtotal", "tax_total", "tax_8_pct", "tax_10_pct", "total"):
        _res_opt_num(raw, ectx, f, -math.inf, math.inf)
    _res_opt_bool(raw, ectx, "arithmetic_ok")
    _res_opt_str_len(raw, ectx, "masked_payment_hint", 0, 64)
    if "line_items" in raw:
        items = raw["line_items"]
        if not isinstance(items, list) or len(items) > 200:
            raise _res_err(ectx, "line_items", "must be array <= 200")
        for i, item in enumerate(items):
            if not isinstance(item, dict):
                raise _res_err(ectx, "line_items", f"[{i}] must be object")
            ictx = f"{ectx}.line_items[{i}]"
            _check_keys(
                item,
                {"description"},
                {"description", "quantity", "unit_price", "amount", "tax_rate_pct"},
                "ReceiptLineItem",
            )
            _res_str_len(item, ictx, "description", 0, 256)
            for f in ("quantity", "unit_price", "amount"):
                _res_opt_num(item, ictx, f, -math.inf, math.inf)
            _res_opt_num(item, ictx, "tax_rate_pct", 0, 100)


def _validate_ocr_completed(m: Mapping[str, Any]) -> None:
    ctx = "document_ocr.CompletedOutput"
    _res_opt_artifact_id(m, ctx, "output_artifact_id")
    _res_enum(m, ctx, "pdfa_verdict", ("pass", "fail", "not_checked", "not_requested"))
    nr = _res_bool(m, ctx, "needs_review")
    _res_artifact_id_map(
        m, ctx, "sidecar_artifact_ids", frozenset({"txt", "json", "hocr", "alto", "tsv"})
    )
    if "extracted_fields" in m:
        _validate_extracted_receipt_fields(m["extracted_fields"], ctx)
    _res_content_warning(m, ctx)
    n = _res_review_items(m, ctx)
    if nr != (n > 0):
        raise _res_err(ctx, "needs_review", "incoherent with review_items")
    _res_opt_executed_on(m, ctx)


def _validate_transform_completed(m: Mapping[str, Any]) -> None:
    ctx = "document_transform.CompletedOutput"
    dry_run = _res_bool(m, ctx, "dry_run")
    _res_opt_artifact_id(m, ctx, "output_artifact_id")
    if "exported_rel_path" in m:
        try:
            validate_exported_rel_path(m["exported_rel_path"])
        except ProtocolError:
            raise _res_err(ctx, "exported_rel_path", "invalid") from None
    for f in ("page_count_before", "page_count_after", "bytes_before", "bytes_after"):
        _res_int(m, ctx, f, 0, _INT64_MAX)
    if dry_run:
        if "output_artifact_id" in m:
            raise _res_err(ctx, "output_artifact_id", "forbidden when dry_run=true")
        if "exported_rel_path" in m:
            raise _res_err(ctx, "exported_rel_path", "forbidden when dry_run=true")
    rep = m.get("op_report")
    if not isinstance(rep, list) or len(rep) > 32:
        raise _res_err(ctx, "op_report", "must be array <= 32")
    seen_idx: set[int] = set()
    for i, item in enumerate(rep):
        if not isinstance(item, dict):
            raise _res_err(ctx, "op_report", f"[{i}] must be object")
        ictx = f"{ctx}.op_report[{i}]"
        _check_keys(
            item,
            {"index", "op", "status"},
            {"index", "op", "status", "pages_affected", "note"},
            "OpReportEntry",
        )
        idx = _res_int(item, ictx, "index", 0, _INT64_MAX)
        if idx in seen_idx:
            raise _res_err(ictx, "index", "duplicate")
        seen_idx.add(idx)
        _res_str_len(item, ictx, "op", 1, 64)
        status = _res_enum(item, ictx, "status", ("applied", "dry_run", "skipped"))
        if dry_run and status == "applied":
            raise _res_err(ictx, "status", "applied forbidden when dry_run=true")
        _res_opt_int(item, ictx, "pages_affected", 0, _INT64_MAX)
        _res_opt_str_len(item, ictx, "note", 0, 512)
    _res_opt_executed_on(m, ctx)


def _validate_form_fill_completed(m: Mapping[str, Any]) -> None:
    ctx = "form_fill.CompletedOutput"
    for f in ("output_artifact_id", "unflattened_artifact_id", "verify_render_artifact_id"):
        _res_opt_artifact_id(m, ctx, f)
    _res_bool(m, ctx, "verify_passed")
    _res_int(m, ctx, "filled_count", 0, _INT64_MAX)
    _res_string_array(m, ctx, "missing_fields", 500, 256)
    _res_string_array(m, ctx, "unmapped_glyphs", 256, 32)
    _res_bool(m, ctx, "needs_review")
    _res_warnings_list(m, ctx, "warnings")
    _res_opt_executed_on(m, ctx)


def _validate_redact_completed(m: Mapping[str, Any]) -> None:
    ctx = "document_redact.CompletedOutput"
    mode = _res_enum(m, ctx, "mode", ("preview", "apply"))
    for f in ("output_artifact_id", "preview_artifact_id"):
        _res_opt_artifact_id(m, ctx, f)
    if "preview_binding_hash" in m and (
        not isinstance(m["preview_binding_hash"], str)
        or not _RE_SHA256_HEX.match(m["preview_binding_hash"])
    ):
        raise _res_err(ctx, "preview_binding_hash", "must be SHA-256 hex")
    _res_opt_bool(m, ctx, "preview_deleted")
    _res_int(m, ctx, "redacted_regions", 0, _INT64_MAX)
    verified = _res_bool(m, ctx, "verification_passed")
    if mode == "apply":
        if "output_artifact_id" not in m:
            raise _res_err(ctx, "output_artifact_id", "required when mode=apply")
        if not verified:
            raise _res_err(ctx, "verification_passed", "must be true when mode=apply")
    else:
        if "preview_artifact_id" not in m:
            raise _res_err(ctx, "preview_artifact_id", "required when mode=preview")
        if "preview_binding_hash" not in m:
            raise _res_err(ctx, "preview_binding_hash", "required when mode=preview")
    rep = m.get("verification_report")
    if not isinstance(rep, dict):
        raise _res_err(ctx, "verification_report", "must be object")
    rctx = ctx + ".verification_report"
    _check_keys(
        rep,
        {"channels_checked", "residue_count", "detector_rerun_hits",
         "mask_uniform", "outside_ssim_min"},
        {"channels_checked", "residue_count", "detector_rerun_hits",
         "mask_uniform", "outside_ssim_min", "affected_pages"},
        "VerificationReport",
    )
    channels = rep.get("channels_checked")
    if not isinstance(channels, list) or len(channels) > 16:
        raise _res_err(rctx, "channels_checked", "must be array <= 16")
    valid_channels = frozenset(
        {"body_text", "split_tj", "ocr_layer", "info_dict", "xmp_metadata",
         "outlines", "embedded_files", "annotations", "acroform_values",
         "thumbnails", "incremental_history"}
    )
    seen_ch: set[str] = set()
    for i, ch in enumerate(channels):
        if not isinstance(ch, str) or ch not in valid_channels:
            raise _res_err(rctx, "channels_checked", f"[{i}] invalid channel {ch!r}")
        if ch in seen_ch:
            raise _res_err(rctx, "channels_checked", f"duplicate channel {ch!r}")
        seen_ch.add(ch)
    residue = _res_int(rep, rctx, "residue_count", 0, _INT64_MAX)
    hits = _res_int(rep, rctx, "detector_rerun_hits", 0, _INT64_MAX)
    mask_uniform = _res_bool(rep, rctx, "mask_uniform")
    _res_num(rep, rctx, "outside_ssim_min", 0, 1)
    if "affected_pages" in rep:
        pages = rep["affected_pages"]
        if not isinstance(pages, list) or len(pages) > 2000:
            raise _res_err(rctx, "affected_pages", "must be array <= 2000")
        for i, pg in enumerate(pages):
            if not _is_int(pg) or not (1 <= pg <= 1000000):
                raise _res_err(rctx, "affected_pages", f"[{i}] must be page number 1..1000000")
    if verified and (residue != 0 or hits != 0 or not mask_uniform):
        raise _res_err(
            ctx, "verification_passed",
            "incoherent with verification_report residue/hits/mask_uniform",
        )
    _res_opt_executed_on(m, ctx)


def _validate_sanitize_completed(m: Mapping[str, Any]) -> None:
    ctx = "document_sanitize.CompletedOutput"
    _res_opt_artifact_id(m, ctx, "output_artifact_id")
    _res_enum_int_map(
        m, ctx, "removed_counts",
        frozenset({"javascript", "openaction", "metadata", "xmp", "attachments",
                   "embedded_files", "annotations", "thumbnails", "outlines",
                   "acroform", "hidden_layers"}),
    )
    _res_warnings_list(m, ctx, "remaining_warnings")
    if m.get("sanitize_note") != "sanitize_is_not_redaction":
        raise _res_err(ctx, "sanitize_note", "must be 'sanitize_is_not_redaction'")
    _res_opt_executed_on(m, ctx)


def _validate_pipeline_completed(m: Mapping[str, Any]) -> None:
    ctx = "document_pipeline.CompletedOutput"
    recipe = m.get("recipe")
    if not isinstance(recipe, str) or recipe not in _PIPELINE_RECIPES:
        raise _res_err(ctx, "recipe", f"invalid recipe {recipe!r}")
    _res_bool(m, ctx, "partial")
    for f in ("output_artifact_id", "manifest_artifact_id", "contact_sheet_artifact_id"):
        _res_opt_artifact_id(m, ctx, f)
    done = _res_int(m, ctx, "steps_done", 0, _INT64_MAX)
    total = _res_int(m, ctx, "steps_total", 0, _INT64_MAX)
    if done > total:
        raise _res_err(ctx, "steps_done", "exceeds steps_total")
    nr = _res_bool(m, ctx, "needs_review")
    n = _res_review_items(m, ctx)
    if nr != (n > 0):
        raise _res_err(ctx, "needs_review", "incoherent with review_items")
    _res_content_warning(m, ctx)
    _res_opt_executed_on(m, ctx)


def _validate_corpus_completed(m: Mapping[str, Any]) -> None:
    ctx = "corpus_ingest.CompletedOutput"
    if not isinstance(m.get("snapshot_id"), str) or not _RE_SNAPSHOT_ID.match(m["snapshot_id"]):
        raise _res_err(ctx, "snapshot_id", "must be SnapshotID")
    _res_int(m, ctx, "indexed_count", 0, _INT64_MAX)
    skipped = _res_int(m, ctx, "skipped_count", 0, _INT64_MAX)
    _res_int(m, ctx, "error_count", 0, _INT64_MAX)
    _res_num(m, ctx, "corpus_coverage_pct", 0, 100)
    total = _res_enum_int_map(
        m, ctx, "unindexed_reasons",
        frozenset({"encrypted", "unsupported_format", "scanned_no_ocr", "corrupt",
                   "budget_exhausted", "duplicate", "size_limit"}),
    )
    if total != skipped:
        raise _res_err(ctx, "skipped_count", "incoherent with unindexed_reasons sum")
    if "next_cursor" in m and (
        not isinstance(m["next_cursor"], str)
        or not (5 <= len(m["next_cursor"]) <= 4096)
        or not _RE_CURSOR_TOKEN.match(m["next_cursor"])
    ):
        raise _res_err(ctx, "next_cursor", "must be CursorToken")
    _res_opt_executed_on(m, ctx)


_COMPLETED_VALIDATORS = {
    "scan_process": _validate_scan_completed,
    "image_process": _validate_image_process_completed,
    "image_stitch": _validate_image_stitch_completed,
    "document_ocr": _validate_ocr_completed,
    "document_transform": _validate_transform_completed,
    "form_fill": _validate_form_fill_completed,
    "document_redact": _validate_redact_completed,
    "document_sanitize": _validate_sanitize_completed,
    "document_pipeline": _validate_pipeline_completed,
    "corpus_ingest": _validate_corpus_completed,
}


def _validate_completed_tool_result_shape(
    tool_name: str, parent_job_id: str, res_obj: Mapping[str, Any]
) -> None:
    shape = _ASYNC_COMPLETED_RESULT_SHAPES.get(tool_name)
    if shape is None:
        raise ProtocolError(f"unknown async tool {tool_name!r} for completed job_status result")
    req, allowed = shape
    _check_keys(res_obj, req, allowed, f"{tool_name}.CompletedOutput")
    if res_obj.get("state") != "completed":
        raise ProtocolError("completed job_status result.state must be 'completed'")
    if res_obj.get("job_id") != parent_job_id:
        raise ProtocolError("completed job_status result.job_id must match parent job_id")
    if "confidence_summary" in res_obj:
        validate_confidence_summary(res_obj["confidence_summary"])
    # Inner-field validation per originating tool (R5-2).
    _COMPLETED_VALIDATORS[tool_name](res_obj)


def _validate_recipe_coherence(tool: str, parent: Mapping[str, Any]) -> None:
    """Recipe only for document_pipeline (required, valid RecipeName enum);
    forbidden on every other tool (R5-d). Applies to job_status (single +
    list item) and job state records."""
    if tool != "document_pipeline":
        if "recipe" in parent:
            raise ProtocolError(f"recipe only coherent for document_pipeline, not {tool!r}")
        return
    if "recipe" not in parent:
        raise ProtocolError("document_pipeline requires recipe")
    recipe = parent["recipe"]
    if not isinstance(recipe, str) or recipe not in _PIPELINE_RECIPES:
        raise ProtocolError(f"invalid recipe {recipe!r}")


def _validate_completed_parent_result_coherence(
    tool: str,
    parent: Mapping[str, Any],
    result: Mapping[str, Any] | None,
) -> None:
    """Parent/result coherence for a completed job (R5-d): pipeline
    result.recipe equals parent recipe; parent output/manifest artifact ids
    equal the result's when both present, and parent output_artifact_id
    appears in outputs[] when outputs is non-empty (manifest need not —
    valid pipeline records carry a manifest outside outputs[]); duplicate
    (artifact_id, role) outputs entries reject; parent needs_review /
    review_count / partial / executed_on agree with the result's when the
    result carries them. Parent output_artifact_id may exist without a
    result output_artifact_id (derived from outputs[]), and outputs may be
    empty while the result carries an output id, so neither presence
    direction is required."""
    if tool == "document_pipeline" and result is not None:
        if result.get("recipe") != parent.get("recipe"):
            raise ProtocolError(
                f"result.recipe {result.get('recipe')!r} != parent recipe {parent.get('recipe')!r}"
            )
    output_ids: set[str] = set()
    outs = parent.get("outputs")
    if isinstance(outs, list):
        seen: set[tuple[Any, Any]] = set()
        for item in outs:
            if isinstance(item, dict):
                key = (item.get("artifact_id"), item.get("role"))
                if key in seen:
                    raise ProtocolError(
                        f"duplicate outputs entry artifact_id={key[0]!r} role={key[1]!r}"
                    )
                seen.add(key)
                if isinstance(item.get("artifact_id"), str):
                    output_ids.add(item["artifact_id"])
    for field in ("output_artifact_id", "manifest_artifact_id"):
        parent_val = parent.get(field)
        if not isinstance(parent_val, str):
            continue
        if result is not None:
            result_val = result.get(field)
            if isinstance(result_val, str) and result_val != parent_val:
                raise ProtocolError(f"parent {field} {parent_val!r} != result {field} {result_val!r}")
        if field == "output_artifact_id" and output_ids and parent_val not in output_ids:
            raise ProtocolError(f"parent {field} {parent_val!r} not present in outputs")
    if result is None:
        return
    if isinstance(parent.get("needs_review"), bool) and isinstance(
        result.get("needs_review"), bool
    ):
        if result["needs_review"] != parent["needs_review"]:
            raise ProtocolError("parent needs_review != result needs_review")
    if _is_int(parent.get("review_count")) and _is_int(result.get("review_count")):
        if result["review_count"] != parent["review_count"]:
            raise ProtocolError("parent review_count != result review_count")
    if isinstance(parent.get("partial"), bool) and isinstance(result.get("partial"), bool):
        if result["partial"] != parent["partial"]:
            raise ProtocolError("parent partial != result partial")
    parent_eo = parent.get("executed_on")
    result_eo = result.get("executed_on")
    if isinstance(parent_eo, dict) and isinstance(result_eo, dict):
        if (
            parent_eo.get("deployment_profile") != result_eo.get("deployment_profile")
            or parent_eo.get("arch") != result_eo.get("arch")
        ):
            raise ProtocolError("parent executed_on != result executed_on")
