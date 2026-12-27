"""document_inspect op plus the shared read-ops core (U2.2).

The other U2.2 modules (find/search/extract/render/compare) load this
module as their core library; it is the single place that resolves
artifact ids to blob paths, sniffs magic bytes, opens PDFs/images,
applies the fail-closed encrypted/damaged/XFA gates (signed is
allowed for reads, refused for mutation only), and
classifies hidden text char-by-char. Keeping those invariants in one
file means a policy change (e.g. the signed-document gate) is one
edit, reviewed once, instead of six diverging copies.

Fail-closed policy (plan U2.2 invariants + unit brief):
- Sources must be artifact ids (``sha256:<64hex>``); Go normalizes
  host paths to artifact ids before dispatch, so anything else is
  refused here rather than resolved against the filesystem. The blob
  is located at ``artifacts_dir/sha256/<2hex>/<hash>`` (the docstore
  layout), symlinks in any component are refused, and the content
  hash is verified against the artifact id before any parser runs.
- Encrypted PDFs: inspect classifies them (``encrypted_pdf`` /
  ``decrypt_first``) without leaking content; content ops require a
  password delivered via ``ctx.secrets`` (keyed by ``password_ref``)
  and fail with ``password_required`` / ``password_wrong``.
- Damaged PDFs (pikepdf cannot open, qpdf syntax check reports
  reconstruction/recovery, missing %%EOF, pdfium disagrees on page
  count): inspect classifies ``damaged_pdf`` / ``repair_first``;
  content ops refuse with ``unsupported_format``. Parser repair is
  never silently trusted for extracted text.
- Signed PDFs (a real signature dictionary -- non-zero ``/Contents``
  plus a well-formed ``/ByteRange`` inside the file -- reachable from
  an AcroForm field tree, a widget annotation with deep ``/Parent``
  inheritance, or ``/Perms``; the scan is uncapped and cycle-safe.
  An empty placeholder field, zero-filled ``/Contents``, malformed
  ``/ByteRange``, or ``/SigFlags`` alone is NOT signed): inspect
  reports ``has_signatures`` and read
  ops (inspect/find/search/extract/render/compare) ALLOW signed
  documents. Policy adjudicated by the coordinator per plan Q-06/M-12:
  refusal (``signed_form_protected``) applies to mutation only
  (form_fill/transform/redact/sanitize in later units must call
  ``require_content_access(..., mutation=True)``), never to reads.
- XFA: inspect reports ``has_xfa``; text ops refuse ``xfa_form``
  (the XFA dataset is a hidden-text channel we do not extract).
- Hidden text (render mode 3/7, text whose colour matches its
  paint-order background -- near-white on light strips,
  white-on-black survives -- off the CropBox-intersect-MediaBox
  visible box, clipped away by the active clip path, covered by
  a later opaque fill/image/shading, alpha < 0.05, effective
  sub-1pt or singular-matrix glyphs under Tm/cm/Tz, hidden OCG
  -- including ``BaseState /OFF``, usage ``ViewState /OFF`` and
  zoom ranges excluding 1.0, and text inside Form XObjects,
  attributed char-by-char in shown order, with the paint-order
  walk always running -- plus annotation/attachment/form-value/
  bookmark/metadata/EXIF channels) is stripped and flagged by
  default. Majority-clipped chars strip and partially clipped /
  partially covered chars are flagged but kept; strokes count
  as cover only by union sampling (a single thin rule or
  strikethrough covers a small fraction of a glyph bbox and
  keeps the text unflagged, a hatch of >=3 thin strokes
  covering >=25% flag-keeps, stacked thin strokes covering
  >=90% strip, fix6 B1 / fix7 item 3) and never as
  background, and fills behind text are
  background, so table rules, shaded headers and highlights
  survive. The frozen channel enum has no clip/cover value, so
  clip reports as ``off_cropbox`` and cover as
  ``tr3_invisible`` with the mechanism in the finding note.
  (``strip_and_flag``); ``include_flagged`` keeps it in the output
  but still emits findings with ``stripped: false``. When OCG
  attribution cannot account for all hidden text (form cycle,
  unresolved marker, unalignable strings) the page is stripped
  whole rather than leaking under a false ``stripped`` claim.
  Every text-bearing output carries
  ``content_warning: "untrusted_document_text"``.

Only synthetic fixtures are used in tests; nothing here reads host
paths, executes document JavaScript/actions, or follows embedded
file/attachment content.
"""

# NOTE: no `from __future__ import annotations` in this module.
# The supervisor child loads op modules via spec_from_file_location
# without registering them in sys.modules, and dataclass processing
# of string annotations looks the module up in sys.modules and
# crashes. Runtime-evaluated annotations avoid that path.
import bisect
import ctypes
import hashlib
import re
import sys
import time
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

OP_SPEC = {"tool": "document_inspect", "slot": "light"}

# --- supervisor/proto imports (package layout or flat layout) -------
_HERE = Path(__file__).resolve().parent
for _p in (str(_HERE.parent.parent), str(_HERE.parent)):
    if _p not in sys.path:
        sys.path.insert(0, _p)
try:
    from worker import proto as _proto
except ImportError:  # flat layout: worker/ itself on sys.path
    import proto as _proto  # type: ignore[no-redef]

# OpError identity matters: the supervisor child runs supervisor.py as
# __main__ and catches __main__.OpError around run(ctx). Importing
# worker.supervisor here would load a second copy of the module whose
# OpError is a different class, so every structured error would
# degrade to worker_crashed. Prefer the __main__ class when present
# (supervisor child), fall back to the package import (tests/tools).
import __main__ as _main_module

if hasattr(_main_module, "OpError") and hasattr(_main_module, "OpContext"):
    OpError = _main_module.OpError
else:
    try:
        from worker.supervisor import OpError
    except ImportError:
        from supervisor import OpError  # type: ignore[no-redef]

CONTENT_WARNING = "untrusted_document_text"
MAX_INPUT_BYTES = 256 << 20  # plan max_input_bytes default
MAX_PAGES = 2000  # pages_summary / page_diffs schema cap
MAX_CHARS_PER_PAGE = 2_000_000
MAX_FINDINGS = 256
# Hard cap on pixels any op may decode/convert in one image/frame.
# Checked from the image header BEFORE exif_transpose/convert/load
# allocates a bitmap (render/compare); inspect only reads headers
# for frames above the cap and warns instead of decoding them.
MAX_DECODE_PIXELS = 40_000_000
CURSOR_TTL_SEC = 3600
_ARTIFACT_RE = re.compile(r"\Asha256:[0-9a-f]{64}\Z")
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def clean_text(value: Any, limit: int) -> str:
    """Stringify untrusted document text, strip controls, cap length."""
    if value is None:
        return ""
    text = value if isinstance(value, str) else str(value)
    text = _CONTROL_RE.sub("", text)
    return text[:limit]


# --- PII categories (schema names) ------------------------------------
# document_find mode=pii query categories are the schema names
# card_number/ssn/phone/email/bank_account/my_number/all (plus the
# legacy aliases card/ipv4/ipv6). Detection and preview masking
# share the same candidate patterns so a value find can locate is a
# value the preview masker hides, including dotted separator
# variants (4111.1111.1111.1111, 123.45.6789, 1234.5678.9018,
# dotted IBAN), continuous separator-free forms (SSN 123456789,
# US/JP phone 4155550132 / 09012345678, ABA routing+account as one
# digit run), IPv6, and grouped values split across lines (a card
# wrapped over two PDF lines must not leak through a diff/preview
# that joins the lines). Detection additionally validates
# checksums where one exists (card Luhn, IBAN mod-97, ABA
# routing); masking is deliberately broader (a card-like run is
# masked even if Luhn fails).

PII_CATEGORIES = (
    "card_number", "ssn", "phone", "email", "bank_account",
    "my_number", "ipv4", "ipv6",
)
PII_ALIASES = {"card": "card_number"}

# Boundaries that keep a candidate from being a substring of a longer
# digit/separator run (e.g. my_number must not match the first 12
# digits of a 16-digit card, card must not match inside a longer
# grouped number).
_NOT_DIGIT_RUN_BEFORE = r"(?<!\d)"
_NOT_DIGIT_RUN_AFTER = r"(?!\d)"
# Group separator, including a line wrap: split-line values are
# still one value when lines are joined for a diff/preview.
# Repeated spaces/tabs are one separator too (a card typeset as
# "4111  1111\t1111 1111" is still one card), bounded so a wide
# table gutter does not join unrelated columns.
# A trailing space/tab before the line wrap is still one
# separator ("4111 \n1111 ..." leaked its first group when only
# the bare newline form was recognised, fix6 major).
_SEP = (
    r"(?:[ ]{1,4}(?:\r?\n[ \t]{0,8})?"
    r"|\t{1,4}(?:\r?\n[ \t]{0,8})?"
    r"|[.\-/_]|\r?\n[ \t]{0,8})"
)
_SEP_OPT = "(?:" + _SEP + ")?"
# Phone group separator: the [ .-] class plus a line wrap with
# optional trailing space, same split-line reasoning as _SEP.
_PSEP = r"(?:[ .-]|[ ]{1,4}\r?\n[ \t]{0,8}|\r?\n[ \t]{0,8})"
_PSEP_OPT = "(?:" + _PSEP + ")?"

# (category, pattern, validator) -- validator names are resolved in
# _pii_candidate_ok; a "value" group, when present, is the span.
_PII_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    ("email", re.compile(
        r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,255}"
        r"\.[A-Za-z]{2,}"), "any"),
    ("bank_account", re.compile(
        r"(?<![A-Za-z0-9])[A-Za-z]{2}\d{2}"
        r"(?:[ .-]?[A-Za-z0-9]{4}){2,7}"
        r"(?:[ .-]?[A-Za-z0-9]{1,3})?(?![A-Za-z0-9])"), "iban"),
    ("card_number", re.compile(
        _NOT_DIGIT_RUN_BEFORE
        + r"(?:\d{4}(?:" + _SEP + r"\d{4}){3}|\d{4}" + _SEP
        + r"\d{6}" + _SEP + r"\d{4,5})"
        + _NOT_DIGIT_RUN_AFTER), "luhn"),
    ("card_number", re.compile(
        r"(?<![0-9A-Za-z])(?:\d" + _SEP_OPT + r"){12,18}\d"
        r"(?![0-9A-Za-z])"), "luhn"),
    ("my_number", re.compile(
        _NOT_DIGIT_RUN_BEFORE + r"\d{4}" + _SEP + r"\d{4}" + _SEP
        + r"\d{4}" + _NOT_DIGIT_RUN_AFTER), "any"),
    ("my_number", re.compile(
        r"(?<![0-9A-Za-z])\d{12}(?![0-9A-Za-z])"), "any"),
    ("ssn", re.compile(
        _NOT_DIGIT_RUN_BEFORE + r"\d{3}" + _SEP + r"\d{2}" + _SEP
        + r"\d{4}" + _NOT_DIGIT_RUN_AFTER), "any"),
    # Continuous SSN: a standalone 9-digit run. Alphanumeric
    # boundaries keep it out of longer ids/hex strings; a labeled
    # ABA routing number of the same span wins on priority.
    ("ssn", re.compile(
        r"(?<![0-9A-Za-z])\d{9}(?![0-9A-Za-z])"), "any"),
    ("bank_account", re.compile(
        _NOT_DIGIT_RUN_BEFORE
        + r"(?:\d{4}" + _SEP + r"\d{3}" + _SEP + r"\d{7}|\d{3}"
        + _SEP + r"\d{7})"
        + _NOT_DIGIT_RUN_AFTER), "any"),
    # ABA routing + account, separated: the account part may itself
    # be grouped (021000021 1234 5678); the span must cover every
    # group or the tail groups leak past the mask. The pattern
    # allows an over-long account so masking covers it whole;
    # detection still requires a plausible account length plus the
    # routing checksum (see _pii_candidate_ok).
    ("bank_account", re.compile(
        _NOT_DIGIT_RUN_BEFORE + r"\d{9}" + _SEP
        + r"(?:\d" + _SEP_OPT + r"){3,23}\d"
        + _NOT_DIGIT_RUN_AFTER), "aba"),
    # ABA routing + account as one continuous digit run
    # (02100002112345678): longer than a card, or card-length with
    # a valid routing checksum. Same-span card candidates are
    # resolved by checksum validity, then priority.
    ("bank_account", re.compile(
        r"(?<![0-9A-Za-z])\d{13,33}(?![0-9A-Za-z])"), "aba"),
    # Labeled routing number alone (the account is usually labeled
    # separately and covered by the account pattern below).
    ("bank_account", re.compile(
        r"(?i)(?:routing|aba)(?:\s*(?:number|no\.?|#))?"
        r"[^\dA-Za-z]{0,12}(?P<value>\d{9})(?!\d)"), "aba9"),
    ("bank_account", re.compile(
        r"(?i)(?:bank\s+account|account|acct)"
        r"(?:\s*(?:number|no\.?|#))?[^\dA-Za-z]{0,12}"
        r"(?P<value>\d(?:[ .-]?\d){5,16})"
        r"|口座(?:番号)?[^\dA-Za-z]{0,12}"
        r"(?P<value2>\d(?:[ .-]?\d){5,16})"
        r"(?!\d)"), "labeled"),
    # US phone, grouped and half-continuous: (415)5550132,
    # (415) 5550132, 415-5550132, 415555-0132 all leak if only the
    # fully grouped 415-555-0132 form is recognised.
    ("phone", re.compile(
        r"(?<!\d)(?:\+1" + _PSEP_OPT + r"|1" + _PSEP + r")?"
        r"(?:\(\d{3}\)" + _PSEP_OPT + r"\d{3}" + _PSEP_OPT
        + r"\d{4}|\d{3}" + _PSEP + r"\d{3}" + _PSEP_OPT
        + r"\d{4}|\d{3}" + _PSEP + r"\d{7}|\d{6}" + _PSEP
        + r"\d{4})(?!\d)"), "any"),
    # Parenthesised JP forms: +81 (90) 1234-5678 (trunk 0 dropped
    # or kept inside the parentheses) and 090(1234)5678.
    ("phone", re.compile(
        r"(?<![0-9A-Za-z+])\+81" + _PSEP_OPT
        + r"\(0?[1-9]\d{0,3}\)" + _PSEP_OPT + r"\d{3,4}"
        + _PSEP_OPT + r"\d{4}(?!\d)"), "jp_phone"),
    ("phone", re.compile(
        r"(?<!\d)0\d{1,4}\(\d{1,4}\)\d{4}(?!\d)"), "jp_phone"),
    # Continuous US phone: 10 digits (area code cannot start 0/1,
    # which keeps JP 0-prefixed numbers unambiguous) or 11 with a
    # leading 1, optionally +-prefixed.
    ("phone", re.compile(
        r"(?<![0-9A-Za-z+])(?:\+1[2-9]\d{9}|1[2-9]\d{9}|[2-9]\d{9})"
        r"(?![0-9A-Za-z])"), "any"),
    ("phone", re.compile(
        _NOT_DIGIT_RUN_BEFORE
        + r"(?:0\d{1,4}" + _SEP + r"\d{1,4}" + _SEP
        + r"\d{4}|0\d{3}" + _SEP + r"\d{3}" + _SEP + r"\d{3}"
        # Half-continuous JP: 090-12345678 / 090 12345678 /
        # 03-12345678 (area code, separator, subscriber run).
        + r"|0\d{1,4}" + _PSEP + r"\d{7,8})"
        + _NOT_DIGIT_RUN_AFTER), "jp_phone"),
    # +81 grouped: +81 90-1234-5678, +81-90-1234-5678,
    # +81 3-1234-5678, +81 90-12345678. The digit-count validator
    # (11/12 including the country code) rejects short matches.
    ("phone", re.compile(
        r"(?<![0-9A-Za-z+])\+81" + _PSEP_OPT + r"[1-9]\d{0,3}"
        r"(?:" + _PSEP + r"\d{1,4}){0,2}" + _PSEP
        + r"\d{4}(?!\d)"), "jp_phone"),
    ("phone", re.compile(
        r"(?<![0-9A-Za-z+])\+81" + _PSEP_OPT + r"[1-9]\d"
        + _PSEP + r"\d{8}(?!\d)"),
        "jp_phone"),
    # Continuous JP phone: 0-prefixed 10/11 digits (0312345678,
    # 09012345678) or +81 with the leading 0 dropped.
    ("phone", re.compile(
        r"(?<![0-9A-Za-z+])(?:\+81[1-9]\d{8,9}|0\d{9,10})"
        r"(?![0-9A-Za-z])"), "jp_phone"),
    ("ipv4", re.compile(
        r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}"
        r"(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"), "any"),
    # IPv6: compressed (::) forms, full 8-group form, and the
    # IPv4-tail form; _pii_candidate_ok parses the candidate with
    # ipaddress so times (12:34:56), MACs and C++ :: scopes are
    # not masked/found.
    ("ipv6", re.compile(
        r"(?<![0-9A-Za-z:.])[0-9A-Fa-f:]*::[0-9A-Fa-f:.]*"
        r"(?:%[A-Za-z0-9_.\-]+)?(?![0-9A-Za-z:.])"), "ipv6"),
    ("ipv6", re.compile(
        r"(?<![0-9A-Za-z:.])(?:[0-9A-Fa-f]{1,4}:){7}"
        r"[0-9A-Fa-f]{1,4}(?![0-9A-Za-z:.])"), "ipv6"),
    ("ipv6", re.compile(
        r"(?<![0-9A-Za-z:.])(?:[0-9A-Fa-f]{1,4}:){6}"
        r"(?:\d{1,3}\.){3}\d{1,3}(?![0-9A-Za-z:.])"), "ipv6"),
]

_PII_PRIORITY = {
    "email": 0, "bank_account": 1, "card_number": 2, "my_number": 3,
    "ssn": 4, "phone": 5, "ipv4": 6, "ipv6": 7,
}


def _luhn_ok(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        value = int(ch)
        if i % 2 == 1:
            value *= 2
            if value > 9:
                value -= 9
        total += value
    return bool(digits) and total % 10 == 0


def _iban_ok(value: str) -> bool:
    compact = re.sub(r"[^A-Za-z0-9]", "", value).upper()
    if not (15 <= len(compact) <= 34):
        return False
    if not re.fullmatch(r"[A-Z]{2}\d{2}[A-Z0-9]+", compact):
        return False
    rearranged = compact[4:] + compact[:4]
    numeric = "".join(
        str(int(ch, 36)) if ch.isalpha() else ch for ch in rearranged
    )
    return int(numeric) % 97 == 1


def _aba_checksum_ok(routing: str) -> bool:
    total = sum(
        int(d) * w for d, w in zip(routing, (3, 7, 1, 3, 7, 1, 3, 7, 1))
    )
    return len(routing) == 9 and total % 10 == 0


def _aba_ok(value: str) -> bool:
    digits = re.sub(r"\D", "", value)
    # Routing (9) + account (4..17); an over-long account is
    # masked whole but is not a detection hit.
    if not (13 <= len(digits) <= 26):
        return False
    return _aba_checksum_ok(digits[:9])


def _ipv6_ok(value: str) -> bool:
    import ipaddress

    if not any(ch in "0123456789abcdefABCDEF" for ch in value):
        return False
    try:
        ipaddress.IPv6Address(value.split("%", 1)[0])
    except ValueError:
        return False
    return True


def _known_card_iin(digits: str) -> bool:
    """True for a card length + known issuer prefix (IIN).

    A Luhn-valid number with a known IIN is a card even when its
    first 9 digits coincidentally satisfy the ABA routing
    checksum (378282246310005 Amex, 6759649826438453 Maestro);
    without the IIN check the ABA candidate wins dedup on
    category priority and card_number find returns nothing.
    """
    n = len(digits)
    if digits.startswith("4"):
        return n in (13, 16, 19)
    if digits[:2] in ("34", "37"):
        return n == 15
    if digits[:2] in ("36", "38", "39") or digits.startswith("30"):
        return n == 14
    if digits[:2] == "35":
        return n == 16
    if digits[:2] == "62":
        return 16 <= n <= 19
    if digits.startswith(("6011", "65")) or (
            digits[:3].isdigit() and 644 <= int(digits[:3]) <= 649):
        return n in (16, 19)
    if digits[:2].isdigit() and (
            51 <= int(digits[:2]) <= 55
            or 22 <= int(digits[:2]) <= 27):
        return n == 16
    if digits[:4] in ("5018", "5020", "5038", "5893", "6304",
                      "6759", "6761", "6762", "6763"):
        return 12 <= n <= 19
    return False


def _amount_shape_ok(value: str, after: str) -> bool:
    """True when a candidate's shape is a plausible money amount.

    A currency marker alone never excludes (fix5 B1): a card
    grouping (4111 1111 1111 1111), a dashed SSN/phone shape
    (123-45-6789, 415-555-0132, 090-1234-5678), a slash/underscore
    grouping, or a Luhn-valid 13-19 digit run is PII however it is
    decorated ($4111..., USD 4111..., 4111... dollars,
    4111111111111111.00). Plausible amounts are a plain integer of
    at most 12 digits, a comma/space thousands grouping
    (1,234,567,890 / 1 234 567), or either with exactly two
    decimal cents ($123456789.00).
    """
    text = value.strip().strip("()")
    if not text or any(ch in text for ch in "-/_"):
        return False
    digits = re.sub(r"\D", "", text)
    if 13 <= len(digits) <= 19 and _luhn_ok(digits):
        return False
    # Decimal cents inside the candidate or immediately after it.
    cents_after = bool(re.match(r"\.\d{2}(?!\d)", after))
    if "." in text:
        if text.count(".") != 1:
            return False  # dotted SSN/phone/card grouping
        int_part, _, frac = text.partition(".")
        if len(frac) != 2 or not frac.isdigit():
            return False
        text = int_part
    elif cents_after:
        pass  # integer part is the candidate; cents follow
    elif re.match(r"[.,]\d", after):
        # Thousands/decimal continuation that is not cents: only a
        # short leading group of a grouped amount qualifies
        # (1,234,...); a full-length candidate followed by ,5 is
        # a list item, not an amount piece.
        if not (text.isdigit() and len(text) <= 3):
            return False
    if "," in text:
        # Proper comma thousands grouping only.
        if not re.fullmatch(r"\d{1,3}(,\d{3})+", text):
            return False
        return len(digits) <= 12
    groups = re.split(r"[ \t]+", text)
    if len(groups) > 1:
        # Space thousands grouping (1 234 567); card 4-4-4-4 and
        # phone/SSN groupings do not match this shape.
        if not (groups[0].isdigit() and 1 <= len(groups[0]) <= 3
                and all(g.isdigit() and len(g) == 3
                        for g in groups[1:])):
            return False
        return len(digits) <= 12
    return text.isdigit() and len(text) <= 12


def _pii_excluded(text: str, start: int, end: int, category: str) -> bool:
    """Currency amounts and datetimes are not PII (over-masking).

    $123456789.00 is an amount, not an SSN; 2026 12 25 14 30 45
    is a grouped datetime, not a 14-digit card. The exclusion is
    shape-gated (fix5 B1): the marker (currency symbol/code,
    trailing currency word, decimal/thousands continuation) only
    excludes a candidate whose own shape is a plausible amount
    (see ``_amount_shape_ok``) or a strict grouped datetime, so
    decorating a card/SSN/phone with $/USD/dollars/.00 no longer
    bypasses masking or find. Excluded candidates still occupy
    their span during dedup so a sub-span pattern cannot
    mask/find a piece of the amount or datetime. A standalone
    9-digit order number stays an SSN candidate (accepted
    tradeoff).
    """
    if category not in ("card_number", "ssn", "phone",
                        "bank_account", "my_number"):
        return False
    value = text[start:end]
    before = text[max(0, start - 5):start]
    after = text[end:end + 12]
    # Grouped datetime shape first: YYYY MM DD [HH MM [SS]] with
    # plausible components, as the whole candidate or as the
    # tail of one (candidate starting at the month group). The
    # strict shape (year + valid month/day/time groups) is what
    # distinguishes it from a dashed/spaced PII grouping.
    groups = re.split(r"[ .\-\t/_]+", value.strip())
    if (len(groups) >= 3 and len(groups[0]) == 4
            and groups[0].isdigit() and 1900 <= int(groups[0]) <= 2100
            and all(g.isdigit() and len(g) <= 2 for g in groups[1:])):
        parts = [int(g) for g in groups[1:]]
        limits = (12, 31, 23, 59, 59)
        if all(0 <= v <= lim for v, lim in zip(parts, limits)):
            return True
    if (groups and len(groups[0]) <= 2 and groups[0].isdigit()
            and re.search(r"(?:19|20)\d{2}[ .\-]$", before)):
        return True
    marker = (
        re.search(r"[$\u00a5\u20ac\u00a3\uffe5]\s?$", before)
        or re.search(r"(?i)(?:USD|JPY|EUR|GBP)\s?$", before)
        or re.match(r"\s?(?:\u5186|dollars?|yen|euros?|pounds?)\b",
                    after, re.IGNORECASE)
        or re.match(r"[.,]\d", after)
        or (value[:1].isdigit()
            and value.count(".") + value.count(",") == 1
            and re.search(r"[.,]\d{2}$", value))
        or re.search(r"\d[.,]$", before)
    )
    if not marker:
        return False
    if re.search(r"\d[.,]$", before) and not re.match(r"[.,]\d", after):
        # Tail of a grouped amount (the ,890 in 1,234,567,890):
        # a plain digit group of at most 12 digits; card/dashed/
        # Luhn shapes still fail the amount-shape gate.
        return _amount_shape_ok(value, after)
    return _amount_shape_ok(value, after)


def _pii_candidate_ok(validator: str, value: str, *, for_mask: bool) -> bool:
    if validator == "luhn":
        digits = re.sub(r"\D", "", value)
        if not (13 <= len(digits) <= 19):
            return False
        if any(ch in value for ch in "/_"):
            return _luhn_ok(digits)
        return for_mask or _luhn_ok(digits)
    if validator == "iban":
        compact = re.sub(r"[^A-Za-z0-9]", "", value)
        if not (15 <= len(compact) <= 34):
            return False
        return for_mask or _iban_ok(value)
    if validator == "aba":
        digits = re.sub(r"\D", "", value)
        if not (13 <= len(digits) <= 33):
            return False
        return for_mask or _aba_ok(value)
    if validator == "aba9":
        digits = re.sub(r"\D", "", value)
        if len(digits) != 9:
            return False
        return for_mask or _aba_checksum_ok(digits)
    if validator == "jp_phone":
        digits = re.sub(r"\D", "", value)
        if value.startswith("+81"):
            # 11/12 normally; 13 when the trunk 0 is kept inside
            # parentheses (+81 (090) 1234-5678).
            return len(digits) in (11, 12) or (
                len(digits) == 13 and "(0" in value)
        return len(digits) in (10, 11)
    if validator == "ipv6":
        return _ipv6_ok(value)
    return True


def _pii_candidates_window(
    text: str, categories: Iterable[str], *, for_mask: bool,
    deadline: Any = None,
) -> tuple[list[tuple[int, int, str]], list[tuple[int, int]]]:
    """(spans, occupied) for one window.

    ``occupied`` is every dedup-accepted span, including
    checksum-invalid and amount/datetime-excluded candidates
    that occupy their span without being reported. The windowed
    caller needs it to anchor the next window's scan phase
    (fix6 B4).
    """
    wanted = {PII_ALIASES.get(c, c) for c in categories}
    # (start, end, category, valid) -- checksum-invalid candidates
    # still occupy their span during dedup so a sub-span pattern
    # (my_number inside an invalid-Luhn card, phone inside an
    # invalid IBAN) is not reported as a different category.
    found: list[tuple[int, int, str, bool, int]] = []
    # Generate every category even for a single-category query:
    # adjacent separated numbers are distinct values, so patterns
    # cannot use separator lookarounds to exclude sub-spans (the
    # first 12 digits of a card look like a my_number). Longest-
    # span dedup across all categories resolves that, then the
    # wanted categories are filtered out of the accepted spans.
    for category, pattern, validator in _PII_PATTERNS:
        if deadline is not None:
            deadline.check()
        match_count = 0
        for match in pattern.finditer(text):
            match_count += 1
            if deadline is not None and match_count % 1024 == 0:
                deadline.check()
            value_group = next(
                (name for name in ("value", "value2")
                 if name in pattern.groupindex and match.group(name)),
                None,
            )
            if value_group:
                start, end = match.span(value_group)
            else:
                start, end = match.span()
            if end <= start:
                continue
            valid = _pii_candidate_ok(
                validator, text[start:end], for_mask=for_mask)
            if (validator == "luhn" and not valid and for_mask
                    and any(ch in text[start:end] for ch in "/_")):
                # Slash/underscore groupings are date/identifier
                # shaped (2026/12/25 must survive): only a
                # Luhn-valid 4-4-4-4 is a card, and a non-Luhn
                # slash grouping must not occupy the span either.
                continue
            if _pii_excluded(text, start, end, category):
                # Amount/datetime: occupy the span (so sub-spans
                # stay unmasked) but never report or mask it.
                found.append((start, end, category, False, 0))
                continue
            if valid or validator in ("luhn", "iban", "aba", "aba9"):
                # Dedup strength: a known-IIN Luhn-valid card
                # beats an ABA-checksum coincidence; a
                # phone-shaped span beats a generic bank-account
                # shape (415-5550132 is a phone, not a JP account
                # number); a labeled bank value beats both shapes.
                digits = re.sub(r"\D", "", text[start:end])
                strength = 0
                if valid and validator in ("iban", "aba"):
                    strength = 1
                if valid and category == "phone":
                    strength = 2
                if valid and validator in ("aba9", "labeled"):
                    strength = 2
                if (category == "card_number" and _luhn_ok(digits)
                        and _known_card_iin(digits)):
                    strength = 3
                found.append((start, end, category, valid, strength))
    # Longest span wins at a given start; at the same span a
    # checksum-valid candidate beats an invalid one (a Luhn-valid
    # card is not hidden by a same-length continuous ABA candidate
    # whose routing checksum fails, and vice versa), then category
    # priority breaks remaining ties (a 16-digit card is not also
    # a my_number/phone hit).
    found.sort(key=lambda s: (s[0], -(s[1] - s[0]), not s[3], -s[4],
                              _PII_PRIORITY.get(s[2], 99)))
    accepted: list[tuple[int, int, str, bool, int]] = []
    occupied_until = -1
    for start, end, category, valid, strength in found:
        if start < occupied_until:
            continue
        accepted.append((start, end, category, valid, strength))
        occupied_until = end
    out = [
        (start, end, category)
        for start, end, category, valid, _strength in accepted
        if valid and category in wanted
    ]
    # Multi-category: when the accepted category is not the one
    # queried, an identical-span valid candidate in a wanted
    # category is still a hit under its true category (a card
    # whose digits also satisfy ABA, a phone that also matches a
    # generic account shape). Identical span only: a sub-span
    # (my_number inside a card) is not a second hit, and a query
    # covering the accepted category already has its one hit.
    for start, end, category, valid, _strength in accepted:
        if not valid or category in wanted:
            continue
        for c_start, c_end, c_category, c_valid, _s in found:
            if (c_valid and c_start == start and c_end == end
                    and c_category in wanted):
                out.append((start, end, c_category))
                break
    out.sort()
    occupied = [(start, end) for start, end, _c, _v, _s in accepted]
    return out, occupied


def _pii_candidates(
    text: str, categories: Iterable[str], *, for_mask: bool,
    deadline: Any = None,
) -> list[tuple[int, int, str]]:
    """PII spans with bounded scanning cost (fix5 M1).

    Several patterns backtrack quadratically over a long digit
    run (100k digits took ~4.6s in mask_pii). Long text is
    scanned in overlapping windows (8192-char core, 1024-char
    overlap for label/boundary context); a span is accepted only
    from the window whose core contains its start, so boundary
    context is always present and total cost is linear in text
    length. Deadline checks run per window and inside the
    pattern loop, so masking fails closed on timeout rather than
    hanging past the op deadline.

    Phase anchoring (fix6 B4): a window whose segment starts
    mid-token finds a phase-shifted tiling of repetitive text
    ("4111 1111 1111 1111 " * 5000 shifted by half a card at
    every 8192 boundary, orphaning 7 cards). The true tiling is
    known from the previous window's occupied spans: when an
    occupied span crosses the segment start, the segment starts
    at that span's end instead, so finditer tiling resumes in
    the true phase. A span starting in the core is then found
    exactly as the unwindowed scan finds it.
    """
    if len(text) <= 16384:
        spans, _occupied = _pii_candidates_window(
            text, categories, for_mask=for_mask, deadline=deadline)
        return spans
    core_size, overlap = 8192, 1024
    accepted: list[tuple[int, int, str]] = []
    seen: set[tuple[int, int, str]] = set()
    occupied_until = 0
    for core_start in range(0, len(text), core_size):
        if deadline is not None:
            deadline.check()
        core_end = min(len(text), core_start + core_size)
        seg_lo = max(0, core_start - overlap, occupied_until)
        seg_hi = min(len(text), core_end + overlap)
        spans, occupied = _pii_candidates_window(
            text[seg_lo:seg_hi], categories, for_mask=for_mask,
            deadline=deadline)
        for occ_start, occ_end in occupied:
            occ_start += seg_lo
            occ_end += seg_lo
            if core_start <= occ_start < core_end:
                occupied_until = max(occupied_until, occ_end)
        for start, end, category in spans:
            start += seg_lo
            end += seg_lo
            if not (core_start <= start < core_end):
                continue
            if core_end < len(text) and end > core_end + overlap // 2:
                continue  # truncated context; next window decides
            key = (start, end, category)
            if key not in seen:
                seen.add(key)
                accepted.append(key)
    accepted.sort()
    out: list[tuple[int, int, str]] = []
    occupied_until = -1
    for start, end, category in accepted:
        if start < occupied_until and not (
                out and start == out[-1][0] and end == out[-1][1]):
            continue  # cross-window overlap: earlier span wins
        out.append((start, end, category))
        occupied_until = max(occupied_until, end)
    return out


def pii_spans(
    text: str, categories: Iterable[str], deadline: Any = None
) -> list[tuple[int, int, str]]:
    """Validated PII spans for document_find mode=pii."""
    return _pii_candidates(
        text, categories, for_mask=False, deadline=deadline)


def _pii_replacement(category: str, value: str) -> str:
    digits = re.sub(r"\D", "", value)
    if category == "email" and "@" in value:
        return value[0] + "***@" + value.split("@", 1)[1]
    if category in ("card_number", "bank_account") and len(digits) >= 4:
        return "****" + digits[-4:]
    if category == "ssn":
        return "***-**-****"
    if category == "phone":
        return "***-***-****"
    if category == "ipv4":
        return "***.***.***.***"
    if category == "ipv6":
        return "****:****:****"
    return "****"


def _mask_spans(
    text: str, spans: list[tuple[int, int, str]]
) -> tuple[str, list[tuple[int, int]]]:
    """Mask spans; also map each original char to its masked span.

    Every character inside a masked span maps to the whole
    replacement, so a preview window anchored inside a PII value
    still covers the replacement instead of a shifted offset.
    """
    out: list[str] = []
    char_map: list[tuple[int, int]] = [(0, 0)] * len(text)
    cursor = 0
    masked_len = 0
    for start, end, category in spans:
        if start > cursor:
            out.append(text[cursor:start])
            for i in range(cursor, start):
                char_map[i] = (masked_len + (i - cursor),
                               masked_len + (i - cursor) + 1)
            masked_len += start - cursor
        replacement = _pii_replacement(category, text[start:end])
        out.append(replacement)
        for i in range(start, end):
            char_map[i] = (masked_len, masked_len + len(replacement))
        masked_len += len(replacement)
        cursor = end
    if cursor < len(text):
        out.append(text[cursor:])
        for i in range(cursor, len(text)):
            char_map[i] = (masked_len + (i - cursor),
                           masked_len + (i - cursor) + 1)
    return "".join(out), char_map


def mask_pii(text: str, deadline: Any = None) -> str:
    """Mask PII in previews/excerpts/labels/diffs.

    Covers every schema category plus IPv4/IPv6, in
    dotted/dashed/spaced/continuous and split-line variants.
    Callers must mask BEFORE slicing a
    preview/excerpt/section/diff to length, or a value straddling
    the slice boundary leaks its unmasked prefix; callers that
    slice around a match offset must use ``masked_window`` so the
    offset is mapped through the (length-changing) mask.
    """
    spans = _pii_candidates(
        text, PII_CATEGORIES, for_mask=True, deadline=deadline)
    return _mask_spans(text, spans)[0]


def masked_window(
    text: str, start: int, end: int, *, context: int, limit: int,
    deadline: Any = None,
) -> str:
    """Masked excerpt around text[start:end] with mapped offsets.

    Masking changes lengths (a grouped card becomes ****1111, an
    email shrinks), so slicing the masked string at the original
    offsets shifts the window and can drop the match or expose
    text the mask was meant to cover. A margined segment is
    masked whole (any PII overlapping the window is intact inside
    it) and the match span is mapped through the mask and through
    control-character stripping.
    """
    seg_lo = max(0, start - 512)
    seg_hi = min(len(text), end + 512)
    segment = text[seg_lo:seg_hi]
    cleaned_chars: list[str] = []
    cleaned_origin: list[int] = []  # cleaned index -> segment index
    for i, ch in enumerate(segment):
        if _CONTROL_RE.match(ch):
            continue
        cleaned_chars.append(ch)
        cleaned_origin.append(i)
    cleaned = "".join(cleaned_chars)
    spans = _pii_candidates(
        cleaned, PII_CATEGORIES, for_mask=True, deadline=deadline)
    masked, char_map = _mask_spans(cleaned, spans)
    rel_start, rel_end = start - seg_lo, end - seg_lo
    inside = [i for i, origin in enumerate(cleaned_origin)
              if rel_start <= origin < rel_end]
    if inside:
        masked_start = char_map[inside[0]][0]
        masked_end = char_map[inside[-1]][1]
    else:
        masked_start = masked_end = min(len(masked), max(0, rel_start))
    lo = max(0, masked_start - context)
    hi = min(len(masked), masked_end + context)
    if hi - lo > limit:
        hi = lo + limit
    return masked[lo:hi].strip()[:limit]


# --- artifact resolution ---------------------------------------------

@dataclass
class SourceBlob:
    artifact_id: str
    path: Path
    size: int


def resolve_source(ctx: Any, source: Any) -> SourceBlob:
    if not isinstance(source, str) or not _ARTIFACT_RE.match(source):
        raise OpError(
            "validation_failed",
            "source must be an artifact_id (sha256:<64hex>); "
            "host paths are normalized by the host before dispatch",
        )
    digest = source[len("sha256:"):]
    artifacts_dir = Path(ctx.artifacts_dir)
    path = artifacts_dir / "sha256" / digest[:2] / digest
    # Refuse symlinks in every component below artifacts_dir so a
    # swapped blob cannot redirect the worker outside the mount.
    cursor = artifacts_dir
    for part in ("sha256", digest[:2], digest):
        cursor = cursor / part
        if cursor.is_symlink():
            raise OpError("path_outside_roots", "artifact blob path is a symlink")
    try:
        st = path.stat()
    except OSError:
        raise OpError("validation_failed", "artifact not found in docstore") from None
    if not path.is_file():
        raise OpError("validation_failed", "artifact is not a regular file")
    if st.st_size > MAX_INPUT_BYTES:
        raise OpError("resource_limit", "artifact exceeds the 256 MiB input cap")
    # Verify content addressing before any parser touches the bytes.
    hasher = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            hasher.update(chunk)
    if hasher.hexdigest() != digest:
        raise OpError(
            "validation_failed", "artifact content does not match its artifact_id"
        )
    return SourceBlob(artifact_id=source, path=path, size=st.st_size)


def password_for(ctx: Any, args: dict[str, Any]) -> str | None:
    """Resolve ``password_ref`` fail-closed, exact key only.

    The supervisor/proto parity gate delivers secrets keyed by the
    exact ref, so a mismatched ref must never fall back to "the one
    secret that was delivered" (that would open a document with a
    credential the caller referenced for something else), and a
    delivered secret with no ref in args is unreferenced and must
    not be used either.
    """
    ref = args.get("password_ref")
    secrets = getattr(ctx, "secrets", {}) or {}
    if ref:
        if ref in secrets:
            return secrets[ref]
        raise OpError(
            "password_required",
            "password_ref could not be resolved to a delivered secret",
            hint="provide_password_ref",
        )
    if secrets:
        raise OpError(
            "password_required",
            "a secret was delivered without a password_ref; refusing "
            "to use an unreferenced secret",
            hint="provide_password_ref",
        )
    return None


def sniff(path: Path) -> tuple[str, str]:
    """Magic-byte sniffing; extensions are never trusted.

    Returns (kind, media_type) with kind in {"pdf", "image", "unknown"}.
    """
    with path.open("rb") as fh:
        head = fh.read(32)
    if head.startswith(b"%PDF-"):
        return "pdf", "application/pdf"
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image", "image/png"
    if head.startswith(b"\xff\xd8\xff"):
        return "image", "image/jpeg"
    if head.startswith((b"GIF87a", b"GIF89a")):
        return "image", "image/gif"
    if head[:4] == b"RIFF" and head[8:12] == b"WEBP":
        return "image", "image/webp"
    if head.startswith((b"II*\x00", b"MM\x00*")):
        return "image", "image/tiff"
    if head.startswith(b"BM"):
        return "image", "image/bmp"
    if head[4:8] == b"ftyp" and head[8:12] in (
        b"heic", b"heix", b"hevc", b"mif1", b"msf1", b"heim",
    ):
        return "image", "image/heic"
    return "unknown", "application/octet-stream"


def parse_pages(spec: Any, page_count: int) -> list[int]:
    """Expand a 1-indexed page-range spec; default is every page."""
    if spec is None:
        return list(range(1, page_count + 1))
    try:
        _proto.validate_page_range(spec, page_count)
    except Exception:
        raise OpError(
            "validation_failed", "pages range is invalid or exceeds page_count"
        ) from None
    pages: list[int] = []
    seen: set[int] = set()
    for seg in str(spec).split(","):
        if "-" in seg:
            start_s, _, end_s = seg.partition("-")
            start, end = int(start_s), int(end_s) if end_s else page_count
        else:
            start = end = int(seg)
        for page in range(start, end + 1):
            if page not in seen:
                seen.add(page)
                pages.append(page)
    return pages


def hit_ref(artifact_id: str, page: int, bbox: list[float]) -> str:
    return _proto.encode_cursor(
        {
            "v": 1,
            "kind": "hit_ref",
            "artifact_id": artifact_id,
            "page": page,
            "bbox": [round(float(v), 2) for v in bbox],
            "exp": int(time.time()) + CURSOR_TTL_SEC,
        }
    )


def decode_ref(ref: Any, artifact_id: str) -> dict[str, Any]:
    try:
        payload = _proto.decode_hit_ref(ref)
    except Exception:
        raise OpError("cursor_stale", "ref is malformed or expired") from None
    if payload.get("artifact_id") != artifact_id:
        raise OpError("validation_failed", "ref belongs to a different artifact")
    return payload


def validate_ref_bounds(
    payload: dict[str, Any], doc: "OpenDoc"
) -> tuple[int, list[float] | None]:
    """Validate a hit ref against this document's page bounds.

    The token layer only knows page is 1..1000000 and bbox is a
    well-formed rect; a ref naming page 999 of a 3-page document
    (or a bbox outside the page) must fail with a structured
    validation_failed here, not an IndexError/worker_crashed when
    extract/render index geometry[page - 1].
    """
    page = payload.get("page")
    if (
        not isinstance(page, int) or isinstance(page, bool)
        or not (1 <= page <= doc.page_count)
        or (doc.geometry and page > len(doc.geometry))
    ):
        raise OpError(
            "validation_failed",
            f"ref page {page!r} is outside this document's "
            f"1..{doc.page_count} pages",
        )
    bbox = payload.get("bbox")
    if bbox is not None:
        geom = doc.geometry[page - 1] if doc.geometry else None
        bounds = (geom.width_pt, geom.height_pt) if geom else None
        try:
            _proto.validate_rect(bbox, bounds)
        except Exception:
            raise OpError(
                "validation_failed",
                "ref bbox is outside the page bounds",
            ) from None
        bbox = [float(v) for v in bbox]
    return page, bbox


def validate_region_bounds(region: Any, geom: "PageGeom") -> list[float]:
    """Region rect must lie inside the page's canonical bounds."""
    try:
        _proto.validate_rect(region, (geom.width_pt, geom.height_pt))
    except Exception:
        raise OpError(
            "validation_failed", "region is not a valid rect inside the page"
        ) from None
    return [float(v) for v in region]


def cursor_offset(
    cursor: Any, kind: str, tool: str, args: dict[str, Any], artifact_id: str
) -> int:
    if not cursor:
        return 0
    params_hash = _proto.compute_cursor_params_hash(args, tool)
    try:
        payload = _proto.decode_cursor(
            cursor, expected_kind=kind, expected_params_hash=params_hash
        )
    except Exception:
        raise OpError(
            "cursor_stale", "cursor is expired or does not match these parameters"
        ) from None
    if payload.get("artifact_id") not in (None, artifact_id):
        raise OpError("cursor_stale", "cursor belongs to a different artifact")
    return int(payload.get("offset", 0))


def make_cursor(
    kind: str, tool: str, args: dict[str, Any], artifact_id: str, offset: int
) -> str:
    return _proto.encode_cursor(
        {
            "v": 1,
            "kind": kind,
            "artifact_id": artifact_id,
            "offset": offset,
            "params_hash": _proto.compute_cursor_params_hash(args, tool),
            "exp": int(time.time()) + CURSOR_TTL_SEC,
        }
    )


def truncation_meta(reason: str, original: int, returned: int, unit: str = "items",
                    fields: list[str] | None = None) -> dict[str, Any]:
    meta: dict[str, Any] = {
        "truncated": True,
        "reason": reason,
        "unit": unit,
        "original_size": max(original, returned + 1),
        "returned_size": returned,
    }
    if fields:
        meta["truncated_fields"] = fields
    return meta


class Deadline:
    def __init__(self, ctx: Any) -> None:
        ms = int(getattr(ctx, "deadline_ms", 25000) or 25000)
        # Reserve a slice for serialization/return; the supervisor
        # killpg deadline is the hard backstop either way.
        self.end = time.monotonic() + max(1.0, ms / 1000.0 - 1.0)

    def check(self) -> None:
        if time.monotonic() > self.end:
            raise OpError("timeout", "operation deadline exceeded")


# --- document model ---------------------------------------------------

@dataclass
class Char:
    ch: str
    bbox: list[float]  # canonical top-left-origin points
    channel: str | None  # hidden channel, None when visible
    font_size: float = 0.0
    # Deferred paint classification (clip/cover/background):
    pdf_bbox: tuple = ()  # (left, bottom, right, top) user space
    fill_rgba: tuple = (0, 0, 0, 255)
    stroke_rgba: tuple = (0, 0, 0, 255)
    render_mode: int | None = None
    channel_note: str = ""


@dataclass
class Line:
    page: int
    chars: list[Char]

    def text(self, include_hidden: bool) -> str:
        return "".join(
            c.ch for c in self.chars if include_hidden or c.channel is None
        ).strip()

    @property
    def visible_text(self) -> str:
        return self.text(False)

    @property
    def hidden_text(self) -> str:
        return "".join(c.ch for c in self.chars if c.channel is not None).strip()

    def bbox(self, include_hidden: bool, page_w: float, page_h: float) -> list[float]:
        chosen = [c for c in self.chars if include_hidden or c.channel is None]
        if not chosen:
            chosen = self.chars
        if not chosen:
            return [0.0, 0.0, 1.0, 1.0]
        x0 = min(c.bbox[0] for c in chosen)
        y0 = min(c.bbox[1] for c in chosen)
        x1 = max(c.bbox[2] for c in chosen)
        y1 = max(c.bbox[3] for c in chosen)
        return clamp_bbox([x0, y0, x1, y1], page_w, page_h)

    @property
    def font_size(self) -> float:
        return max((c.font_size for c in self.chars), default=0.0)


def clamp_bbox(bbox: list[float], page_w: float, page_h: float) -> list[float]:
    x0 = min(max(float(bbox[0]), 0.0), max(page_w - 1.0, 0.0))
    y0 = min(max(float(bbox[1]), 0.0), max(page_h - 1.0, 0.0))
    x1 = min(max(float(bbox[2]), x0 + 0.01), max(page_w, x0 + 0.01))
    y1 = min(max(float(bbox[3]), y0 + 0.01), max(page_h, y0 + 0.01))
    return [round(x0, 2), round(y0, 2), round(x1, 2), round(y1, 2)]


@dataclass
class PageGeom:
    page: int
    width_pt: float
    height_pt: float
    rotation: int = 0
    # Effective visible box: CropBox intersected with MediaBox.
    cropbox: tuple[float, float, float, float] = (0.0, 0.0, 0.0, 0.0)
    mediabox: tuple[float, float, float, float] = (0.0, 0.0, 0.0, 0.0)
    image_count: int = 0


@dataclass
class OpenDoc:
    blob: SourceBlob
    kind: str  # pdf | image | unknown
    media_type: str
    page_count: int = 1
    encrypted: bool = False
    locked: bool = False  # encrypted and not opened (inspect only)
    damaged: bool = False
    signed: bool = False
    docmdp: bool = False
    has_forms: bool = False
    has_xfa: bool = False
    has_javascript: bool = False
    geometry: list[PageGeom] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)
    image_size: tuple[int, int] | None = None
    image_frames: list[tuple[int, int]] = field(default_factory=list)
    exif_text: dict[str, str] = field(default_factory=dict)
    _pdf: Any = None  # pikepdf handle
    _pdfium: Any = None
    _password: str | None = None
    _page_cache: dict[int, list[Line]] = field(default_factory=dict)
    _findings_cache: dict[int, list[dict[str, Any]]] = field(default_factory=dict)
    _fail_closed_pages: set[int] = field(default_factory=set)

    def close(self) -> None:
        for handle in (self._pdfium, self._pdf):
            try:
                if handle is not None:
                    handle.close()
            except Exception:
                pass
        self._pdfium = self._pdf = None

    def __enter__(self) -> "OpenDoc":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    def warn(self, warning: str) -> None:
        warning = clean_text(warning, 512)
        if warning and warning not in self.warnings and len(self.warnings) < 64:
            self.warnings.append(warning)

    # -- gates ---------------------------------------------------------
    def require_content_access(
        self, *, text_op: bool = True, mutation: bool = False
    ) -> None:
        """Fail-closed gate for every content-bearing op.

        Signed documents are ALLOWED for reads (coordinator policy
        per plan Q-06/M-12); only a mutation op
        (``mutation=True``: form_fill/transform/redact/sanitize)
        refuses them with ``signed_form_protected``.
        """
        if self.kind == "unknown":
            raise OpError(
                "unsupported_format",
                "unrecognized file format (magic-byte sniffing failed)",
            )
        if self.locked:
            raise OpError(
                "password_required",
                "document is encrypted; a password_ref is required",
                hint="provide_password_ref",
            )
        if self.damaged:
            raise OpError(
                "unsupported_format",
                "document is damaged; refusing to trust parser repair",
                hint="repair_first",
            )
        if mutation and self.signed:
            raise OpError(
                "signed_form_protected",
                "document carries a digital signature; mutation ops "
                "refuse signed documents so a signature is never "
                "silently invalidated (read ops are allowed)",
            )
        if text_op and self.has_xfa:
            raise OpError(
                "xfa_form",
                "document contains XFA; text extraction from the XFA "
                "dataset is refused",
            )

    # -- text ----------------------------------------------------------
    def page_lines(self, page: int, deadline: Deadline | None = None) -> list[Line]:
        if page in self._page_cache:
            return self._page_cache[page]
        lines: list[Line] = []
        findings: list[dict[str, Any]] = []
        if self.kind == "pdf" and self._pdfium is not None:
            lines, findings = _pdf_page_lines(self, page, deadline)
        self._page_cache[page] = lines
        self._findings_cache[page] = findings
        return lines

    def page_findings(
        self, page: int, stripped: bool, deadline: Deadline | None = None
    ) -> list[dict[str, Any]]:
        self.page_lines(page, deadline)
        out = []
        for finding in self._findings_cache.get(page, []):
            entry = dict(finding)
            if entry.pop("_keep_stripped", False):
                pass  # partial clip/cover: flagged, not stripped
            else:
                entry["stripped"] = stripped
            out.append(entry)
        return out

    def visible_page_text(self, page: int, deadline: Deadline | None = None) -> str:
        return "\n".join(
            line.visible_text
            for line in self.page_lines(page, deadline)
            if line.visible_text
        )


def _pdfium_open(doc: OpenDoc) -> None:
    import pypdfium2 as pdfium

    try:
        doc._pdfium = pdfium.PdfDocument(
            str(doc.blob.path), password=doc._password or None
        )
    except Exception:
        doc.damaged = True
        doc.warn("pdfium_could_not_open_document")
        return
    if len(doc._pdfium) != doc.page_count:
        doc.damaged = True
        doc.warn("parser_page_count_mismatch")


def _scan_for_encrypt(path: Path) -> bool:
    needle = b"/Encrypt"
    tail = b""
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            if needle in tail + chunk:
                return True
            tail = chunk[-len(needle):]
    return False


def _has_eof(path: Path, size: int) -> bool:
    with path.open("rb") as fh:
        fh.seek(max(0, size - 2048))
        return b"%%EOF" in fh.read()


_DAMAGE_MARKERS = (
    "file is damaged",
    "reconstruct",
    "recover",
    "unable to",
    "can't find startxref",
    "expected endstream",
    "expected endobj",
    "eof after",
)


def open_document(
    ctx: Any, source: Any, args: dict[str, Any], *, for_inspect: bool = False
) -> OpenDoc:
    blob = resolve_source(ctx, source)
    kind, media_type = sniff(blob.path)
    doc = OpenDoc(blob=blob, kind=kind, media_type=media_type)
    # Validate password_ref/secret parity fail-closed for every
    # kind, not only PDFs (a mismatched ref must not be ignored
    # just because this artifact turned out to be an image).
    password_for(ctx, args)
    if kind == "image":
        _open_image(doc)
        return doc
    if kind != "pdf":
        doc.page_count = 1
        doc.warn("unrecognized_format")
        return doc

    import pikepdf

    password = password_for(ctx, args)
    doc._password = password
    if not _has_eof(blob.path, blob.size):
        doc.damaged = True
        doc.warn("missing_eof_marker")
    try:
        pdf = pikepdf.Pdf.open(str(blob.path), password=password or "")
    except pikepdf.PasswordError:
        doc.encrypted = True
        doc.locked = True
        doc.page_count = _locked_page_count(blob.path)
        doc.warn("encrypted_password_required")
        if for_inspect:
            return doc
        raise OpError(
            "password_wrong" if password else "password_required",
            "document is encrypted and the supplied password did not open it"
            if password
            else "document is encrypted; a password_ref is required",
            hint="provide_password_ref",
        ) from None
    except Exception:
        doc.damaged = True
        doc.encrypted = _scan_for_encrypt(blob.path)
        doc.page_count = 1
        doc.warn("pdf_parser_could_not_open_document")
        if for_inspect:
            return doc
        raise OpError(
            "unsupported_format",
            "document is damaged; refusing to trust parser repair",
            hint="repair_first",
        ) from None

    doc._pdf = pdf
    doc.encrypted = bool(pdf.is_encrypted)
    doc.page_count = len(pdf.pages)
    if doc.page_count < 1:
        doc.damaged = True
        doc.warn("pdf_has_no_pages")
        doc.page_count = 1
    # qpdf syntax check: reconstruction/recovery warnings mean the
    # bytes on disk are damaged even though qpdf rebuilt a usable
    # tree. Never echo the warning text (it embeds stream reprs).
    try:
        issues = pdf.check_pdf_syntax() or []
    except Exception:
        issues = []
    severe = [
        i for i in issues
        if any(marker in str(i).lower() for marker in _DAMAGE_MARKERS)
    ]
    if severe:
        doc.damaged = True
        doc.warn("pdf_syntax_damage_detected")
    elif issues:
        doc.warn("pdf_syntax_warnings_present")

    _pdf_structure(doc)
    if not doc.damaged:
        _pdfium_open(doc)
    return doc


def _locked_page_count(path: Path) -> int:
    """Best-effort /Count scan for a locked PDF (schema requires >=1).

    The trailer is usually unencrypted; when the count cannot be
    found we return 1 and inspect adds a page_count_unknown warning
    rather than presenting a guess as fact.
    """
    best = 0
    pattern = re.compile(rb"/Type\s*/Pages\b[^>]{0,200}?/Count\s+(\d+)")
    tail = b""
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            for match in pattern.finditer(tail + chunk):
                best = max(best, int(match.group(1)))
            tail = chunk[-256:]
    return best if 1 <= best <= 1_000_000 else 1


def _exif_orientation(img: Any) -> int:
    """EXIF orientation tag (274) of the current frame, 0 if none."""
    try:
        value = img.getexif().get(274)
        return int(value) if value is not None else 0
    except Exception:
        return 0


def _open_image(doc: OpenDoc) -> None:
    """Header-only image open: every frame is a page.

    Multipage TIFF/GIF frames are enumerated (seek + header size,
    no pixel decode) so page_count, geometry and pages_summary all
    describe the same frames render can produce. Frames above the
    decode cap are reported with a warning and are not verified by
    decoding; render/compare refuse them before convert.

    Frame sizes are POST-EXIF-transpose: render/compare apply
    ``ImageOps.exif_transpose``, so a 4000x3000 photo with
    orientation 6 is a 3000x4000 page. Reporting the stored size
    made geometry/pages_summary describe a different rectangle
    than the rendered image and region/ref bounds validation
    accept/reject against the wrong axes. Orientations 5-8 swap
    width and height; the pixel count (decode cap) is unchanged.
    """
    from PIL import Image

    # Pillow's own bomb guard stays above our decode cap so header
    # inspection of a large image still works; the binding cap is
    # MAX_DECODE_PIXELS, enforced before any convert/load.
    Image.MAX_IMAGE_PIXELS = 200_000_000
    try:
        # Integrity check first: Pillow verify() must be called
        # directly after open(); seeking frames first raises
        # RuntimeError and would mark every image damaged.
        with Image.open(doc.blob.path) as img:
            width, height = int(img.size[0]), int(img.size[1])
            if width * height <= MAX_DECODE_PIXELS:
                img.verify()
        with Image.open(doc.blob.path) as img:
            frames: list[tuple[int, int]] = []
            n_frames = int(getattr(img, "n_frames", 1) or 1)
            if n_frames > MAX_PAGES:
                doc.warn("image_frames_truncated_at_2000")
                n_frames = MAX_PAGES
            for index in range(n_frames):
                img.seek(index)
                width, height = int(img.size[0]), int(img.size[1])
                if _exif_orientation(img) in (5, 6, 7, 8):
                    width, height = height, width
                frames.append((width, height))
            img.seek(0)
            doc.image_frames = frames
            doc.image_size = frames[0]
            doc.page_count = len(frames)
            if any(w * h > MAX_DECODE_PIXELS for w, h in frames):
                doc.warn("image_frame_exceeds_decode_pixel_cap")
        with Image.open(doc.blob.path) as img:
            exif = {}
            try:
                raw_exif = img.getexif()
                for tag_id, value in list(raw_exif.items())[:64]:
                    text = clean_text(value, 512)
                    if text:
                        exif[f"exif_{tag_id}"] = text
            except Exception:
                pass
            doc.exif_text = exif
            info = {}
            for key, value in list(img.info.items())[:32]:
                if isinstance(value, (str, int, float)):
                    text = clean_text(value, 512)
                    if text:
                        info[clean_text(key, 64)] = text
            doc.metadata = info
    except Exception:
        doc.damaged = True
        doc.warn("image_could_not_be_decoded")
        doc.page_count = 1
        doc.image_frames = []
        return
    doc.geometry = [
        PageGeom(
            page=index + 1,
            width_pt=float(width),
            height_pt=float(height),
            cropbox=(0.0, 0.0, float(width), float(height)),
            image_count=1,
        )
        for index, (width, height) in enumerate(doc.image_frames)
    ]
    if doc.page_count > 1:
        doc.warn("multipage_image_frames_are_pages")


def _name(value: Any) -> str:
    text = str(value)
    return text[1:] if text.startswith("/") else text


def _scalar_text(value: Any) -> str:
    """Text of a scalar PDF value; "" for dicts/arrays/streams.

    pikepdf strings are NOT Python ``str`` (``isinstance(v, str)``
    is False for a form field ``/V``), so an isinstance check
    silently drops every real form value. Signature dictionaries
    are deliberately not stringified: their ``/Contents`` must
    never leak into a preview/finding.
    """
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    try:
        import pikepdf

        if isinstance(value, pikepdf.String):
            return str(value)
        if isinstance(value, pikepdf.Name):
            return _name(value)
    except Exception:
        pass
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("utf-8", "replace")
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    return ""


def _byte_range_well_formed(value: Any, file_size: int) -> bool:
    """ByteRange must be exactly [a, b, c, d] covering real bytes.

    Integers only (bool/float/str rejected; integral Decimal from
    pikepdf accepted), both segments non-empty, second segment
    starting at or after the end of the first (the gap holds the
    /Contents hex string), and the covered range inside the file.
    A placeholder ([0, 0, 0, 0]), a negative/overlapping range, or
    a range past EOF is not a real signature, whatever /Type says.
    """
    if value is None:
        return False
    try:
        parts = list(value)
    except Exception:
        return False
    if len(parts) != 4:
        return False
    numbers: list[int] = []
    for part in parts:
        if isinstance(part, bool) or isinstance(part, (float, str, bytes)):
            return False
        if isinstance(part, int):
            numbers.append(part)
        else:
            # pikepdf may surface PDF numbers as Decimal; a
            # Decimal with a negative exponent came from a PDF
            # real (100.0), which is not an integer ByteRange.
            from decimal import Decimal

            if isinstance(part, Decimal) and part.as_tuple().exponent < 0:
                return False
            try:
                as_int = int(part)
            except Exception:
                return False
            if as_int != part:
                return False
            numbers.append(as_int)
    a, b, c, d = numbers
    if a < 0 or b <= 0 or d <= 0:
        return False
    if c < a + b:
        return False
    if file_size > 0 and c + d > file_size:
        return False
    return True


def _is_real_signature(value: Any, file_size: int = 0) -> bool:
    """True only for a real signature dictionary, not a placeholder.

    An unsigned signature field has no ``/V`` or a placeholder dict
    whose ``/Contents`` is empty/zero-filled (reserved space) and
    whose ``/ByteRange`` is absent, all zeros, or malformed. A
    real signature has non-zero ``/Contents`` bytes plus a
    well-formed ``/ByteRange`` covering real file bytes; /Type,
    /Filter, /SubFilter, or /SigFlags alone prove nothing.
    """
    if value is None:
        return False
    try:
        contents = value.get("/Contents")
        if contents is None:
            return False
        if isinstance(contents, (bytes, bytearray)):
            raw = bytes(contents)
        elif isinstance(contents, str):
            raw = contents.encode("latin-1", "replace")
        else:
            raw = bytes(contents)  # pikepdf String: raw bytes
        if not raw or not any(raw):
            return False
        return _byte_range_well_formed(
            value.get("/ByteRange"), file_size)
    except Exception:
        return False


def _obj_key(obj: Any) -> tuple[int, int] | None:
    """Cycle-detection key: objgen for indirect objects, else None.

    Direct objects cannot form a cycle without passing through an
    indirect object, so they need no visited entry (and pikepdf
    wrappers for them have no stable identity to key on).
    """
    try:
        objgen = obj.objgen
    except Exception:
        return None
    if objgen and tuple(objgen) != (0, 0):
        return (int(objgen[0]), int(objgen[1]))
    return None


def _chain_info(
    node: Any, file_size: int,
    cache: dict[tuple[int, int], tuple[str, bool | None]],
) -> tuple[str, bool | None]:
    """(nearest /FT, nearest /V is real) along the /Parent chain.

    Per-node inheritance: /FT and /V are inheritable field
    attributes and the nearest definition of each wins
    independently. A placeholder /V on a nearer node shadows a
    real signature /V on an ancestor, and a nearer /FT /Tx
    shadows an ancestor /Sig; combining any /FT found along the
    chain with any real /V found along it falsely signed fields
    whose effective type/value pair was never Sig+real. The
    second element is None when no node in the chain defines /V
    at all, so callers can tell "no value" from "placeholder".

    Cycle-safe and uncapped (a widget may inherit /FT and /V from
    an ancestor far beyond any fixed depth cap), with path
    compression in ``cache`` so a deep chain shared by many
    widgets is walked once, not once per widget. Cycle nodes are
    not cached under a shared pair: in a cycle the nearest
    definition depends on the entry point, so each queried node
    is resolved in its own nearest-first order.
    """
    path: list[Any] = []
    path_keys: list[tuple[int, int] | None] = []
    seen: set[tuple[int, int]] = set()
    current = node
    terminal: tuple[str, bool | None] = ("", None)
    cycle = False
    while current is not None:
        key = _obj_key(current)
        if key is not None:
            if key in cache:
                terminal = cache[key]
                break
            if key in seen:
                cycle = True
                break
            seen.add(key)
        path.append(current)
        path_keys.append(key)
        try:
            current = current.get("/Parent")
        except Exception:
            break
    if cycle:
        # ``path`` is every reachable node once, nearest first
        # (prefix, then the cycle in entry order); the first /FT
        # and first /V in that order are this node's effective
        # pair. Other cycle members resolve differently, so
        # nothing here is cached.
        field_type = ""
        value_state: bool | None = None
        for entry in path:
            try:
                if not field_type:
                    field_type = _name(entry.get("/FT", ""))
                if value_state is None:
                    value = entry.get("/V")
                    if value is not None:
                        value_state = _is_real_signature(
                            value, file_size)
            except Exception:
                continue
            if field_type and value_state is not None:
                break
        return (field_type, value_state)
    info = terminal
    for entry, key in zip(reversed(path), reversed(path_keys)):
        try:
            own_type = _name(entry.get("/FT", ""))
            own_value = entry.get("/V")
        except Exception:
            own_type, own_value = "", None
        info = (
            own_type or info[0],
            _is_real_signature(own_value, file_size)
            if own_value is not None else info[1],
        )
        if key is not None:
            cache[key] = info
    return info


def _node_is_signed(
    node: Any, inherited_type: str, inherited_value: Any,
    file_size: int,
    cache: dict[tuple[int, int], tuple[str, bool | None]],
) -> bool:
    """Sig field/widget check with inheritance (deep).

    Two inheritance paths reach a node -- the AcroForm /Kids tree
    (``inherited_type``/``inherited_value``, already nearest-wins
    along that path) and the node's own /Parent chain -- and each
    is evaluated as its own per-node (FT, V) pair. Cross-combining
    /FT from one path with /V from the other would sign a field
    whose effective pair on neither path is Sig+real.
    """
    if inherited_type == "Sig" and _is_real_signature(
            inherited_value, file_size):
        return True
    chain_type, chain_value = _chain_info(node, file_size, cache)
    return chain_type == "Sig" and chain_value is True


def _signature_scan(doc: OpenDoc) -> bool:
    """Accurate has_signatures: fields + widget annots + /Perms.

    ``/SigFlags`` alone proves nothing (placeholder forms set it),
    and a signature widget may exist only as a page annotation
    (not in ``/AcroForm /Fields``), inherit ``/FT``/``/V`` from a
    deep ``/Parent`` chain, or sit deep in the field /Kids tree
    past any list cap. The scan is therefore uncapped (no depth
    or count limit that could hide a signature), iterative, and
    cycle-safe via visited objgens; it early-exits on the first
    real signature dictionary and builds no field list.
    """
    pdf = doc._pdf
    if pdf is None:
        return False
    file_size = doc.blob.size
    try:
        perms = pdf.Root.get("/Perms")
        if perms is not None:
            for _key, value in perms.items():
                if _is_real_signature(value, file_size):
                    return True
    except Exception:
        pass
    # AcroForm field tree: iterative DFS, inherited /FT and /V.
    try:
        acro = pdf.Root.get("/AcroForm")
        roots = list(acro.get("/Fields", [])) if acro is not None else []
    except Exception:
        roots = []
    # Visited is keyed by the inherited (FT, V-state) pair as well
    # as the node: the same node reached under a Tx parent and
    # under a Sig parent with a real /V has a different effective
    # pair on each path, and skipping the second visit would miss
    # the signature. The pair space is finite, so Kids cycles
    # still terminate.
    visited: set[tuple[Any, str, bool | None]] = set()
    chain_cache: dict[tuple[int, int], tuple[str, bool | None]] = {}
    stack: list[tuple[Any, str, Any]] = [
        (field, "", None) for field in roots
    ]
    while stack:
        node, inherited_type, inherited_value = stack.pop()
        key = _obj_key(node)
        if key is not None:
            visit = (
                key, inherited_type,
                None if inherited_value is None else _is_real_signature(
                    inherited_value, file_size),
            )
            if visit in visited:
                continue
            visited.add(visit)
        try:
            field_type = _name(node.get("/FT", "")) or inherited_type
            value = node.get("/V")
            if value is None:
                value = inherited_value
            kids = node.get("/Kids")
        except Exception:
            continue
        if field_type == "Sig" and _is_real_signature(value, file_size):
            return True
        # A field node may itself be a widget whose /Parent chain
        # carries the signature (merged field/widget dictionaries).
        if _node_is_signed(node, field_type, value, file_size, chain_cache):
            return True
        if kids is not None:
            try:
                for kid in kids:
                    stack.append((kid, field_type, value))
            except Exception:
                continue
    # Page widget annotations (may not be in /AcroForm at all).
    seen_annots: set[tuple[int, int]] = set()
    for page in pdf.pages:
        try:
            annots = page.get("/Annots")
            if annots is None:
                continue
            for annot in annots:
                key = _obj_key(annot)
                if key is not None:
                    if key in seen_annots:
                        continue
                    seen_annots.add(key)
                try:
                    subtype = _name(annot.get("/Subtype", ""))
                except Exception:
                    subtype = ""
                if subtype != "Widget":
                    continue
                if _node_is_signed(annot, "", None, file_size, chain_cache):
                    return True
        except Exception:
            continue
    return False


def _normalize_box(raw: Any) -> tuple[float, float, float, float] | None:
    """PDF rect -> (x0, y0, x1, y1) with x0<x1, y0<y1, finite.

    Rect corners may be given in any diagonal order; non-finite or
    degenerate boxes are invalid, not silently defaulted.
    """
    try:
        values = [float(v) for v in raw]
    except Exception:
        return None
    if len(values) != 4:
        return None
    import math

    if not all(math.isfinite(v) for v in values):
        return None
    x0, x1 = min(values[0], values[2]), max(values[0], values[2])
    y0, y1 = min(values[1], values[3]), max(values[1], values[3])
    if x1 <= x0 or y1 <= y0:
        return None
    return (x0, y0, x1, y1)


def _page_resources(page: Any) -> Any:
    """Page /Resources, inheriting from the /Pages ancestor chain.

    Resources is an inheritable page attribute; pikepdf's
    page.get("/Resources") does not walk /Parent, so a page whose
    Properties/XObject dictionaries live on an ancestor would
    otherwise look resource-free (and OCG attribution would miss).
    An explicit (even empty) page /Resources wins.
    """
    node = page
    seen: set[tuple[int, int]] = set()
    while node is not None:
        key = _obj_key(node)
        if key is not None:
            if key in seen:
                return None
            seen.add(key)
        try:
            resources = node.get("/Resources")
            if resources is not None:
                return resources
            node = node.get("/Parent")
        except Exception:
            return None
    return None


def _pdf_structure(doc: OpenDoc) -> None:
    pdf = doc._pdf
    root = pdf.Root
    # Forms / signatures / XFA
    acro = root.get("/AcroForm")
    fields: list[dict[str, Any]] = []
    if acro is not None:
        doc.has_xfa = acro.get("/XFA") is not None
        fields = form_fields(doc)
        doc.has_forms = bool(fields)
    perms = root.get("/Perms")
    if perms is not None and perms.get("/DocMDP") is not None:
        doc.docmdp = True
    # Accurate scan (annots + fields + DocMDP, real sig dict only);
    # /SigFlags and empty placeholder fields do not count.
    doc.signed = _signature_scan(doc)
    if doc.signed:
        doc.warn("signed_document_reads_allowed_mutation_refused")
    # JavaScript presence (never executed; flagged for inspect).
    names = root.get("/Names")
    if names is not None and names.get("/JavaScript") is not None:
        doc.has_javascript = True
    open_action = root.get("/OpenAction")
    if open_action is not None:
        try:
            if _name(open_action.get("/S", "")) == "JavaScript":
                doc.has_javascript = True
        except Exception:
            pass
    if doc.has_javascript:
        doc.warn("javascript_present_not_executed")
    # Metadata (untrusted; capped and control-stripped).
    metadata: dict[str, Any] = {}
    try:
        for key, value in pdf.docinfo.items():
            text = clean_text(value, 2048)
            if text:
                metadata[clean_text(_name(key), 64)] = text
    except Exception:
        pass
    try:
        with pdf.open_metadata() as meta:
            for key, value in list(meta.items())[:64]:
                text = clean_text(value, 2048)
                if text:
                    metadata.setdefault(clean_text(key, 64), text)
    except Exception:
        pass
    doc.metadata = dict(list(metadata.items())[:128])
    # Page geometry: effective visible box is CropBox intersected
    # with MediaBox (pdfium renders exactly that intersection).
    # A CropBox extending past the MediaBox must not inflate the
    # reported size, canonical coordinates, or off-page hidden
    # classification; an empty intersection is a damaged page box.
    geometry: list[PageGeom] = []
    for index, page in enumerate(pdf.pages, start=1):
        media = None
        crop = None
        try:
            media = _normalize_box(page.mediabox)
        except Exception:
            media = None
        try:
            crop = _normalize_box(page.cropbox)
        except Exception:
            crop = None
        if media is None and crop is None:
            doc.warn("page_box_unreadable_defaulted")
            media = crop = (0.0, 0.0, 612.0, 792.0)
        elif media is None:
            media = crop
        elif crop is None:
            crop = media
        assert media is not None and crop is not None
        effective = (
            max(crop[0], media[0]), max(crop[1], media[1]),
            min(crop[2], media[2]), min(crop[3], media[3]),
        )
        if effective[2] <= effective[0] or effective[3] <= effective[1]:
            effective = (0.0, 0.0, 612.0, 792.0)
            doc.damaged = True
            doc.warn("page_box_invalid")
        try:
            # pikepdf rotation resolves /Rotate inheritance.
            rotation = int(page.rotation) % 360
        except Exception:
            rotation = 0
        if rotation not in (0, 90, 180, 270):
            rotation = 0
            doc.warn("page_rotation_invalid_defaulted")
        width = effective[2] - effective[0]
        height = effective[3] - effective[1]
        if rotation in (90, 270):
            width, height = height, width
        geometry.append(
            PageGeom(
                page=index,
                width_pt=round(width, 2),
                height_pt=round(height, 2),
                rotation=rotation,
                cropbox=effective,
                mediabox=media,
                image_count=_page_image_count(page),
            )
        )
    doc.geometry = geometry


def _page_image_count(page: Any) -> int:
    count = 0
    try:
        resources = _page_resources(page)
        xobjects = resources.get("/XObject") if resources is not None else None
        if xobjects is not None:
            for _key, obj in xobjects.items():
                try:
                    if _name(obj.get("/Subtype", "")) == "Image":
                        count += 1
                except Exception:
                    continue
    except Exception:
        return 0
    return count


def form_fields(doc: OpenDoc) -> list[dict[str, Any]]:
    """Flatten AcroForm fields: name/type/value presence/widget rect."""
    if doc._pdf is None:
        return []
    acro = doc._pdf.Root.get("/AcroForm")
    if acro is None:
        return []
    out: list[dict[str, Any]] = []

    def walk(
        field: Any, prefix: str, inherited_type: str, depth: int,
        inherited_value: Any = None,
    ) -> None:
        if depth > 16 or len(out) >= 2000:
            return
        try:
            title = clean_text(_scalar_text(field.get("/T", "")), 256)
            name = f"{prefix}.{title}" if prefix and title else (title or prefix)
            field_type = _name(field.get("/FT", "")) or inherited_type
            value = field.get("/V")
            if value is None:
                value = inherited_value
            kids = field.get("/Kids")
            rect = field.get("/Rect")
            page_ref = field.get("/P")
            if field_type or rect is not None:
                out.append(
                    {
                        "name": name,
                        "field_type": field_type,
                        "has_value": value is not None,
                        # pikepdf String is not str: _scalar_text
                        # is what makes real form values visible
                        # (and keeps sig dicts unstringified).
                        "value": clean_text(_scalar_text(value), 512),
                        "_sig_value": value if field_type == "Sig" else None,
                        "rect": [float(v) for v in rect]
                        if rect is not None and len(rect) == 4
                        else None,
                        "page_objgen": page_ref.objgen
                        if page_ref is not None
                        else None,
                    }
                )
            if kids is not None:
                for kid in kids:
                    walk(kid, name, field_type, depth + 1, value)
        except Exception:
            return

    try:
        for top_field in acro.get("/Fields", []):
            walk(top_field, "", "", 0)
    except Exception:
        pass
    return out


def outline_entries(doc: OpenDoc) -> list[dict[str, Any]]:
    if doc._pdf is None:
        return []
    page_by_objgen = {}
    for index, page in enumerate(doc._pdf.pages, start=1):
        try:
            page_by_objgen[page.objgen] = index
        except Exception:
            pass
    out: list[dict[str, Any]] = []

    def walk(items: Iterable[Any], level: int) -> None:
        for item in items:
            if len(out) >= 500:
                return
            page = 1
            try:
                dest = item.destination
                if dest is not None and len(dest) > 0:
                    page = page_by_objgen.get(dest[0].objgen, 1)
            except Exception:
                pass
            title = clean_text(getattr(item, "title", ""), 512)
            if title:
                out.append(
                    {"title": title, "start_page": page, "level": min(level, 10)}
                )
            try:
                walk(item.children, level + 1)
            except Exception:
                pass

    try:
        with doc._pdf.open_outline() as outline:
            walk(outline.root, 1)
    except Exception:
        return []
    return out


def annotations(doc: OpenDoc) -> list[dict[str, Any]]:
    if doc._pdf is None:
        return []
    out: list[dict[str, Any]] = []
    for index, page in enumerate(doc._pdf.pages, start=1):
        try:
            annots = page.get("/Annots")
            if annots is None:
                continue
            for annot in annots:
                if len(out) >= 2000:
                    return out
                subtype = _name(annot.get("/Subtype", ""))
                contents = clean_text(_scalar_text(annot.get("/Contents", "")), 2048)
                uri = ""
                action = annot.get("/A")
                if action is not None:
                    uri = clean_text(_scalar_text(action.get("/URI", "")), 2048)
                rect = annot.get("/Rect")
                try:
                    flags = int(annot.get("/F", 0) or 0)
                except Exception:
                    flags = 0
                # Annot flags: 1 invisible, 2 hidden, 32 NoView.
                hidden = bool(flags & 0b100011)
                oc = annot.get("/OC")
                if oc is not None and _ocg_visible(
                        oc, _ocg_config(doc)) is not True:
                    hidden = True
                out.append(
                    {
                        "page": index,
                        "subtype": subtype,
                        "contents": contents,
                        "uri": uri,
                        "hidden": hidden,
                        "rect": [float(v) for v in rect]
                        if rect is not None and len(rect) == 4
                        else None,
                    }
                )
        except Exception:
            continue
    return out


def attachment_names(doc: OpenDoc) -> list[str]:
    if doc._pdf is None:
        return []
    names: list[str] = []
    try:
        root = doc._pdf.Root
        embedded = None
        name_dict = root.get("/Names")
        if name_dict is not None:
            embedded = name_dict.get("/EmbeddedFiles")
        if embedded is not None:
            flat = list(embedded.get("/Names", []))
            for i in range(0, len(flat) - 1, 2):
                text = clean_text(_scalar_text(flat[i]), 512)
                if text:
                    names.append(text)
        af = root.get("/AF")
        if af is not None:
            for spec in af:
                text = clean_text(_scalar_text(spec.get("/F", "")), 512)
                if text and text not in names:
                    names.append(text)
    except Exception:
        pass
    return names[:256]


def channel_findings(
    doc: OpenDoc, *, stripped_channels: set[str]
) -> list[dict[str, Any]]:
    """Non-page hidden channels: annotation/attachment/form/bookmark/etc."""
    findings: list[dict[str, Any]] = []

    def add(channel: str, count: int, note: str, page: int | None = None) -> None:
        if count <= 0 or len(findings) >= MAX_FINDINGS:
            return
        entry: dict[str, Any] = {
            "channel": channel,
            "stripped": channel in stripped_channels,
            "char_count": count,
            "note": clean_text(note, 256),
        }
        if page:
            entry["page"] = page
        findings.append(entry)

    if doc.kind == "image":
        add(
            "exif",
            sum(len(v) for v in doc.exif_text.values()),
            "EXIF text present",
        )
        return findings
    if doc.kind != "pdf" or doc._pdf is None:
        return findings
    annots = annotations(doc)
    add(
        "annotation",
        sum(len(a["contents"]) for a in annots),
        "annotation contents present",
    )
    add(
        "attachment",
        sum(len(n) for n in attachment_names(doc)),
        "embedded file attachments present (names only, content never read)",
    )
    add(
        "form_value",
        sum(len(f["value"]) for f in form_fields(doc)),
        "form field values present",
    )
    add(
        "bookmark",
        sum(len(e["title"]) for e in outline_entries(doc)),
        "bookmark titles present",
    )
    add(
        "metadata",
        sum(len(str(v)) for v in doc.metadata.values()),
        "document metadata present",
    )
    if doc.has_javascript:
        add("annotation", 1, "javascript action present, never executed")
    return findings


def _canonical_point(
    x: float, y: float, geom: PageGeom
) -> tuple[float, float]:
    """PDF bottom-left point -> canonical top-left post-rotation point."""
    cx0, cy0, cx1, cy1 = geom.cropbox
    cw, ch = cx1 - cx0, cy1 - cy0
    rx, ry = x - cx0, y - cy0
    if geom.rotation == 90:
        return (ry, rx)
    if geom.rotation == 180:
        return (cw - rx, ry)
    if geom.rotation == 270:
        return (ch - ry, cw - rx)
    return (rx, ch - ry)


def canonical_rect(
    rect: list[float], geom: PageGeom
) -> list[float]:
    """Convert a PDF [x0,y0,x1,y1] bottom-left rect to canonical."""
    ax, ay = _canonical_point(rect[0], rect[1], geom)
    bx, by = _canonical_point(rect[2], rect[3], geom)
    return clamp_bbox(
        [min(ax, bx), min(ay, by), max(ax, bx), max(ay, by)],
        geom.width_pt,
        geom.height_pt,
    )


def _ocg_config(doc: OpenDoc) -> dict[str, Any]:
    """Optional-content default state: BaseState + ON/OFF lists.

    With ``BaseState /OFF`` every OCG not named in ``/ON`` is OFF
    (the old code only looked at the ``/OFF`` list, so a whole
    BaseState-OFF layer leaked as visible text). ``/OFF`` wins
    over ``/ON`` when an OCG is listed in both (fail closed), and
    a usage ``ViewState /OFF`` wins over both lists.
    """
    cached = getattr(doc, "_ocg_config_cache", None)
    if cached is not None:
        return cached
    config: dict[str, Any] = {
        "states": {}, "base_on": True, "has_ocprops": False,
    }
    if doc._pdf is not None:
        try:
            ocprops = doc._pdf.Root.get("/OCProperties")
            if ocprops is not None:
                config["has_ocprops"] = True
                default = ocprops.get("/D")
                base_state = ""
                on_gens: set = set()
                off_gens: set = set()
                listed: list[Any] = []
                if default is not None:
                    base_state = _name(default.get("/BaseState", ""))
                    for key, target in (("/ON", on_gens),
                                        ("/OFF", off_gens)):
                        entries = default.get(key)
                        if entries is not None:
                            for obj in entries:
                                target.add(obj.objgen)
                                listed.append(obj)
                base_on = base_state != "OFF"
                config["base_on"] = base_on
                states: dict[Any, bool] = {}
                all_ocgs = ocprops.get("/OCGs")
                if all_ocgs is not None:
                    for obj in all_ocgs:
                        states[obj.objgen] = base_on
                        listed.append(obj)
                for gen in on_gens:
                    states[gen] = True
                for gen in off_gens:
                    states[gen] = False
                for obj in listed:
                    if _ocg_view_state_off(obj):
                        states[obj.objgen] = False
                config["states"] = states
        except Exception:
            # Unreadable OCProperties: assume something may be OFF
            # so attribution runs and fails closed, never leaks.
            config = {"states": {}, "base_on": False,
                      "has_ocprops": True}
    doc._ocg_config_cache = config  # type: ignore[attr-defined]
    return config


def _ocg_view_state_off(obj: Any) -> bool:
    """True when usage hides an OCG from a normal-zoom viewer.

    ``/Usage << /View << /ViewState /OFF >> >>`` hides the layer
    in a viewer even when the default configuration leaves it ON
    (no /OFF list entry, BaseState /ON), so it must count as OFF
    for hidden-text purposes regardless of the ON/OFF lists.
    The same holds for a ``/Zoom`` magnification range that
    excludes 1.0 (``/min 2.0`` or ``/max 0.5``; min inclusive,
    max exclusive, defaults 0/infinity): at normal zoom the
    layer is not displayed. ``/Print`` or ``/Export`` OFF alone
    is NOT hidden here -- a screen-only layer is visible to a
    reader and extraction is a view-like read; a print-only
    layer already carries ViewState OFF.
    """
    try:
        usage = obj.get("/Usage")
        if usage is None:
            return False
        view = usage.get("/View")
        state = view.get("/ViewState") if view is not None else None
        if state is None:
            state = usage.get("/ViewState")
        if state is not None and _name(state) == "OFF":
            return True
        zoom = usage.get("/Zoom")
        if zoom is not None:
            low = zoom.get("/min")
            if low is None:
                low = zoom.get("/Min")
            high = zoom.get("/max")
            if high is None:
                high = zoom.get("/Max")
            if low is not None and float(low) > 1.0:
                return True
            if high is not None and 0 < float(high) <= 1.0:
                return True
        return False
    except Exception:
        return False


def _ocg_visible(
    obj: Any, config: dict[str, Any], depth: int = 0,
    seen: frozenset = frozenset(),
) -> bool | None:
    """Visibility of an OCG / OCMD / visibility expression.

    Returns None when it cannot be resolved; callers treat text
    under an unresolved optional-content marker as hidden
    (fail closed) rather than visible.
    """
    if obj is None or depth > 32:
        return None
    try:
        import pikepdf

        if isinstance(obj, pikepdf.Array):
            # Visibility expression: [/And|/Or|/Not operands...]
            if len(obj) == 0:
                return None
            operator = _name(obj[0])
            values = [
                _ocg_visible(item, config, depth + 1, seen)
                for item in obj[1:]
            ]
            if operator == "Not" and len(values) == 1:
                return None if values[0] is None else not values[0]
            if operator == "And" and values:
                if any(v is False for v in values):
                    return False
                return None if any(v is None for v in values) else True
            if operator == "Or" and values:
                if any(v is True for v in values):
                    return True
                return None if any(v is None for v in values) else False
            return None
        key = _obj_key(obj)
        if key is not None and key in seen:
            return None
        if key is not None:
            seen = seen | {key}
        states = config["states"]
        try:
            objgen = obj.objgen
        except Exception:
            objgen = None
        type_name = ""
        try:
            type_name = _name(obj.get("/Type", ""))
        except Exception:
            pass
        # OCMD: policy over member OCGs, or a /VE expression.
        ocgs = None
        try:
            ocgs = obj.get("/OCGs")
        except Exception:
            pass
        if type_name == "OCMD" or ocgs is not None:
            try:
                ve = obj.get("/VE")
            except Exception:
                ve = None
            if ve is not None:
                return _ocg_visible(ve, config, depth + 1, seen)
            if ocgs is None:
                return None
            items = list(ocgs) if isinstance(
                ocgs, pikepdf.Array) else [ocgs]
            values = [
                _ocg_visible(item, config, depth + 1, seen)
                for item in items
            ]
            try:
                policy = _name(obj.get("/P", "")) or "AnyOn"
            except Exception:
                policy = "AnyOn"
            if policy == "AnyOn":
                if any(v is True for v in values):
                    return True
                return None if any(v is None for v in values) else False
            if policy == "AnyOff":
                if any(v is False for v in values):
                    return True
                return None if any(v is None for v in values) else False
            if policy == "AllOn":
                if any(v is False for v in values):
                    return False
                return None if any(v is None for v in values) else True
            if policy == "AllOff":
                if any(v is True for v in values):
                    return False
                return None if any(v is None for v in values) else True
            return None
        if _ocg_view_state_off(obj):
            return False
        if objgen in states:
            return states[objgen]
        if type_name == "OCG" or (objgen and tuple(objgen) != (0, 0)):
            # Unlisted OCG: the BaseState applies to it. An
            # anonymous direct dict that is not an OCG/OCMD is
            # unresolved (fail closed), not visible by default.
            return bool(config["base_on"]) if config[
                "has_ocprops"] else True
        return None
    except Exception:
        return None


# --- paint-order geometry (clip / cover / background) ---------------
# The frozen HiddenTextFinding channel enum has no clip/cover
# value (tr3_invisible, white_on_white, off_cropbox, hidden_ocg,
# metadata, bookmark, annotation, attachment, form_value, exif).
# Clip-hidden text therefore reports as off_cropbox and
# cover-hidden text as tr3_invisible, with the mechanism named in
# the finding note; adding clip_hidden/cover_hidden channels is a
# schema change for the freeze owner, recorded in the state doc.


def _mat_point(mat: tuple, x: float, y: float) -> tuple[float, float]:
    a, b, c, d, e, f = mat
    return (a * x + c * y + e, b * x + d * y + f)


def _mat_compose(outer: tuple, inner: tuple) -> tuple:
    """Matrix applying ``inner`` first, then ``outer``."""
    a1, b1, c1, d1, e1, f1 = inner
    a2, b2, c2, d2, e2, f2 = outer
    return (
        a2 * a1 + c2 * b1,
        b2 * a1 + d2 * b1,
        a2 * c1 + c2 * d1,
        b2 * c1 + d2 * d1,
        a2 * e1 + c2 * f1 + e2,
        b2 * e1 + d2 * f1 + f2,
    )


def _polys_from_subpaths(subpaths: list) -> tuple:
    """Subpaths -> ((points, bbox, is_axis_rect), ...)."""
    polys = []
    for points in subpaths:
        if len(points) < 3:
            continue
        xs = [pt[0] for pt in points]
        ys = [pt[1] for pt in points]
        bbox = (min(xs), min(ys), max(xs), max(ys))
        is_rect = (
            len(points) == 4
            and len({round(x, 6) for x in xs}) == 2
            and len({round(y, 6) for y in ys}) == 2
        )
        polys.append((tuple(points), bbox, is_rect))
    return tuple(polys)


def _point_in_polys(x: float, y: float, polys: tuple,
                    even_odd: bool) -> bool:
    """Point in a (possibly multi-subpath) filled/clip path."""
    if not polys:
        return False
    crossings = 0
    winding = 0
    for points, bbox, is_rect in polys:
        if is_rect:
            inside = bbox[0] <= x <= bbox[2] and bbox[1] <= y <= bbox[3]
            if even_odd:
                crossings += 1 if inside else 0
            elif inside:
                winding += 1
            continue
        if not (bbox[0] <= x <= bbox[2] and bbox[1] <= y <= bbox[3]):
            continue
        count = len(points)
        for i in range(count):
            x1, y1 = points[i]
            x2, y2 = points[(i + 1) % count]
            if (y1 > y) != (y2 > y):
                x_cross = x1 + (y - y1) * (x2 - x1) / (y2 - y1)
                if x_cross > x:
                    crossings += 1
                    winding += 1 if y2 > y1 else -1
    return (crossings % 2 == 1) if even_odd else winding != 0


def _in_clip_layers(x: float, y: float, layers: tuple) -> bool:
    return all(
        _point_in_polys(x, y, polys, even_odd)
        for polys, even_odd in layers
    )


def _sample_fraction(bbox: tuple, predicate: Any,
                     steps: int = 7) -> float:
    """Fraction of a char bbox satisfying predicate, steps x steps.

    Steps shrink when many candidate fills overlap the char
    (fix5 M1): 49 samples x hundreds of polygon fills per char
    was a perf DoS; with >128 candidates the centre sample plus
    the deadline check inside the predicate bound the cost.
    """
    x0, y0, x1, y1 = bbox
    if x1 <= x0 or y1 <= y0 or steps <= 1:
        return 1.0 if predicate((x0 + x1) / 2, (y0 + y1) / 2) else 0.0
    hits = 0
    for i in range(steps):
        x = x0 + (i + 0.5) * (x1 - x0) / steps
        for j in range(steps):
            y = y0 + (j + 0.5) * (y1 - y0) / steps
            if predicate(x, y):
                hits += 1
    return hits / (steps * steps)


def _luminance(rgb: tuple) -> float:
    def channel(value: float) -> float:
        value = min(1.0, max(0.0, value))
        return (value / 12.92 if value <= 0.04045
                else ((value + 0.055) / 1.055) ** 2.4)

    r, g, b = (channel(c) for c in rgb[:3])
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def _contrast(rgb_a: tuple, rgb_b: tuple) -> float:
    lum_a, lum_b = _luminance(rgb_a), _luminance(rgb_b)
    hi, lo = max(lum_a, lum_b), min(lum_a, lum_b)
    return (hi + 0.05) / (lo + 0.05)


def _ocg_scan(
    doc: OpenDoc, page: int, deadline: Deadline | None = None
) -> dict[str, Any]:
    """Paint-order walk: shown strings + fills/images in order.

    Walks the page content stream and, recursively, every Form
    XObject invoked with ``Do`` (inheriting the caller's OC stack
    and graphics state, honoring the form's own ``/OC``, its
    ``/Matrix`` and its ``/BBox`` clip), tracking BDC/EMC
    optional-content nesting, the q/Q graphics-state stack, CTM
    (``cm``), clip paths (``W``/``W*`` applied at the next
    painting operator, including ``n``), fill colour/alpha
    (colour operators, ``gs`` ExtGState ca/BM/SMask), and every
    opaque fill / image / shading in paint order. Shown strings
    carry their clip layers and paint order so the caller can
    decide, per character bbox: clipped away (majority clipped
    strips, partial flags), covered by a later opaque fill
    (fully covered strips, partial flags), or painted on a
    background whose colour makes the text invisible
    (white-on-white strips, white-on-black survives). Every
    stroke is recorded as a filled band along its path (fix5
    B3, fix6 B1): cover is decided by union sampling over all
    later bands, so one thin table rule/strikethrough (small
    bbox fraction) keeps text while stacked 1.9pt hatch strokes
    covering >=90% strip it. Strokes are never background;
    fills painted before the text are background, never cover
    (shaded header rows, highlights, watermarks behind text
    survive).
    Shown strings are decoded through the current font encoding
    (WinAnsi/Differences/ToUnicode, fix5 B5) and carry any
    enclosing /ActualText, /Alt or /E marked-content substitution
    (fix5 B4).

    ``complete`` is False when the walk could not account for
    everything (unparseable stream, form cycle/depth/budget,
    missing XObject, unresolved OC marker): callers must then
    fail closed instead of claiming the hidden text was
    stripped. The walk always runs for PDF pages: skipping it
    when the default configuration has no OFF OCG leaked usage
    ``ViewState /OFF``, zoom-excluded layers, OCMD policies over
    ON layers, unresolved markers, form ``/OC``, and every
    clip/cover/background hiding mechanism above.
    """
    config = _ocg_config(doc)
    result: dict[str, Any] = {
        "shown": [], "fills": [], "complete": True,
        "potential_hidden": False, "marked_findings": [],
    }
    if doc._pdf is None:
        return result
    import pikepdf

    shown: list[dict[str, Any]] = result["shown"]
    fills: list[dict[str, Any]] = result["fills"]
    state = {"complete": True, "potential": False, "visited": 0,
             "order": 0, "marked_id": 0,
             "shown_actual_ids": set(), "shown_alt_ids": set()}
    font_cache: dict[Any, Any] = {}
    parse_cache: dict[Any, Any] = {}

    def parse(obj: Any) -> Any:
        key = _obj_key(obj)
        if key is not None and key in parse_cache:
            return parse_cache[key]
        instructions = pikepdf.parse_content_stream(obj)
        if key is not None:
            parse_cache[key] = instructions
        return instructions

    def lookup(resources: Any, kind: str, name: str) -> Any:
        try:
            table = resources.get(kind) if resources is not None else None
            if table is None:
                return None
            for key, obj in table.items():
                if str(key) == name:
                    return obj
        except Exception:
            return None
        return None

    def num(value: Any, default: float = 0.0) -> float:
        try:
            return float(value)
        except Exception:
            return default

    def oc_state(stack: list) -> str:
        values = [
            entry.get("oc", True) if isinstance(entry, dict) else entry
            for entry in stack
        ]
        if any(v is False for v in values):
            return "off"
        if any(v is None for v in values):
            return "unresolved"
        return "on"

    def cover_strength(color: Any, alpha: float, blend: str) -> float:
        """How completely a later paint hides what is under it.

        Normal blend at alpha >= 0.8 is an opaque cover (fix5 M2:
        0.89/0.85 black flag-kept the secret before); Multiply
        with black (or Screen with white) hides at any alpha
        because the result no longer depends on the text under
        it. Genuinely translucent paint (alpha <= 0.5, light
        colour) stays below the opaque line and flag-keeps.
        """
        alpha = min(1.0, max(0.0, alpha))
        if blend in ("Normal", "Compatible", ""):
            return alpha
        if color is None:
            return alpha * 0.5  # blend result unprovable: flag-keep
        lum = _luminance(color)
        if blend in ("Multiply", "Darken"):
            return alpha * (1.0 - lum)
        if blend in ("Screen", "Lighten"):
            return alpha * lum
        return alpha * 0.5

    def record_fill(gs: dict, polys: tuple, even_odd: bool,
                    color: Any, alpha: float, kind: str,
                    oc_stack: list, stroke_width: float = 0.0) -> None:
        if not polys:
            return
        oc = oc_state(oc_stack)
        if oc == "off":
            return  # does not paint: neither cover nor background
        if len(fills) >= 50000:
            state["complete"] = False
            state["potential"] = True
            return
        if alpha <= 0.02:
            return  # effectively transparent: neither cover nor bg
        state["order"] += 1
        strength = cover_strength(color, alpha, gs["blend"])
        if gs["smask"]:
            # ExtGState soft mask: shape unmodelled, flag-keep.
            strength = min(strength, 0.5)
        opaque = strength >= 0.8
        xs = [poly[1][0] for poly in polys] + [poly[1][2] for poly in polys]
        ys = [poly[1][1] for poly in polys] + [poly[1][3] for poly in polys]
        fills.append({
            "order": state["order"], "polys": polys,
            "even_odd": even_odd, "color": color, "alpha": alpha,
            "kind": kind, "oc": oc, "opaque": opaque,
            "strength": strength, "blend": gs["blend"],
            "clip": gs["clip"],
            "stroke_width": stroke_width,
            "bbox": (min(xs), min(ys), max(xs), max(ys)),
        })

    def eval_function(func: Any, inputs: list) -> Any:
        """Evaluate a PDF tint-transform function (types 0/2/3).

        Returns output components in the alternate colourspace,
        or None when the function is unmodelled (type 4
        PostScript calculator, malformed dictionaries). Used to
        approximate Separation/DeviceN spot colours (fix5 M5): a
        dark spot band behind white text is a background, not a
        white-on-white strip.
        """
        try:
            ftype = int(func.get("/FunctionType", -1))
            domain = [num(v) for v in (func.get("/Domain") or [])]
            clamped = []
            for i, value in enumerate(inputs):
                lo = domain[2 * i] if 2 * i < len(domain) else 0.0
                hi = domain[2 * i + 1] if 2 * i + 1 < len(domain) else 1.0
                clamped.append(min(hi, max(lo, value)))
            if ftype == 2:
                c0 = [num(v) for v in (func.get("/C0") or [0])]
                c1 = [num(v) for v in (func.get("/C1") or [1])]
                exponent = num(func.get("/N"), 1.0)
                t = clamped[0] if clamped else 0.0
                factor = t ** exponent if t >= 0 else 0.0
                return [
                    a + factor * (b - a)
                    for a, b in zip(c0, c1)
                ]
            if ftype == 3:
                functions = list(func.get("/Functions") or [])
                bounds = [num(v) for v in (func.get("/Bounds") or [])]
                encode = [num(v) for v in (func.get("/Encode") or [])]
                t = clamped[0] if clamped else 0.0
                index = 0
                while index < len(bounds) and t > bounds[index]:
                    index += 1
                if index >= len(functions):
                    return None
                lo = bounds[index - 1] if index else (
                    domain[0] if domain else 0.0)
                hi = bounds[index] if index < len(bounds) else (
                    domain[1] if len(domain) > 1 else 1.0)
                e_lo = encode[2 * index] if 2 * index < len(encode) else 0.0
                e_hi = (encode[2 * index + 1]
                        if 2 * index + 1 < len(encode) else 1.0)
                frac = (t - lo) / (hi - lo) if hi > lo else 0.0
                return eval_function(
                    functions[index], [e_lo + frac * (e_hi - e_lo)])
            if ftype == 0:
                sizes = [int(v) for v in (func.get("/Size") or [])]
                bps = int(func.get("/BitsPerSample", 8))
                range_vals = [num(v) for v in (func.get("/Range") or [])]
                encode = [num(v) for v in (func.get("/Encode") or [])]
                if not sizes or bps not in (1, 2, 4, 8, 16, 32):
                    return None
                data = func.read_bytes()
                if len(data) > 4_194_304:
                    return None
                indices = []
                for i, size in enumerate(sizes):
                    lo = domain[2 * i] if 2 * i < len(domain) else 0.0
                    hi = (domain[2 * i + 1]
                          if 2 * i + 1 < len(domain) else 1.0)
                    e_lo = (encode[2 * i]
                            if 2 * i < len(encode) else 0.0)
                    e_hi = (encode[2 * i + 1]
                            if 2 * i + 1 < len(encode) else size - 1)
                    value = clamped[i] if i < len(clamped) else lo
                    frac = (value - lo) / (hi - lo) if hi > lo else 0.0
                    pos = e_lo + frac * (e_hi - e_lo)
                    indices.append(
                        min(size - 1, max(0, int(round(pos)))))
                sample_index = 0
                multiplier = 1
                for i, index in enumerate(indices):
                    sample_index += index * multiplier
                    multiplier *= sizes[i]
                n_out = max(1, len(range_vals) // 2)
                max_sample = float((1 << bps) - 1)
                out = []
                for j in range(n_out):
                    bit_pos = (sample_index * n_out + j) * bps
                    byte_pos, bit_off = divmod(bit_pos, 8)
                    if bps == 8:
                        sample = data[byte_pos]
                    elif bps == 16:
                        sample = (data[byte_pos] << 8) | data[byte_pos + 1]
                    elif bps == 32:
                        sample = int.from_bytes(
                            data[byte_pos:byte_pos + 4], "big")
                    else:
                        shift = 8 - bps - bit_off
                        sample = (data[byte_pos] >> shift) & int(max_sample)
                    lo = range_vals[2 * j]
                    hi = range_vals[2 * j + 1]
                    out.append(lo + (sample / max_sample) * (hi - lo))
                return out
        except Exception:
            return None
        return None

    def colorspace_desc(resources: Any, target: Any) -> tuple:
        """Colourspace descriptor for sc/scn operand conversion."""
        if target is None:
            return ("unknown",)
        if isinstance(target, pikepdf.Name) or isinstance(target, str):
            base = _name(target)
            if base in ("DeviceGray", "G", "CalGray"):
                return ("gray",)
            if base in ("DeviceRGB", "RGB", "CalRGB"):
                return ("rgb",)
            if base in ("DeviceCMYK", "CMYK"):
                return ("cmyk",)
            if base == "Pattern":
                return ("pattern", None)
            found = lookup(resources, "/ColorSpace", "/" + base)
            if found is None:
                return ("unknown",)
            return colorspace_desc(resources, found)
        try:
            if len(target) == 0:
                return ("unknown",)
            family = _name(target[0])
            if family == "ICCBased":
                alternate = _name(target[1].get("/Alternate", ""))
                return (colorspace_desc(resources, "/" + alternate)
                        if alternate else ("unknown",))
            if family in ("CalRGB", "DeviceRGB"):
                return ("rgb",)
            if family in ("CalGray", "DeviceGray"):
                return ("gray",)
            if family == "DeviceCMYK":
                return ("cmyk",)
            if family == "Lab":
                return ("lab",)
            if family == "Separation" and len(target) >= 4:
                return ("separation",
                        colorspace_desc(resources, target[2]),
                        target[3])
            if family == "DeviceN" and len(target) >= 4:
                return ("devicen",
                        colorspace_desc(resources, target[2]),
                        target[3], len(target[1]))
            if family in ("Indexed", "I") and len(target) >= 4:
                lookup_data = target[3]
                if isinstance(lookup_data, pikepdf.String):
                    raw = bytes(lookup_data)
                else:
                    raw = lookup_data.read_bytes()
                return ("indexed",
                        colorspace_desc(resources, target[1]), raw)
            if family == "Pattern":
                underlying = (colorspace_desc(resources, target[1])
                              if len(target) > 1 else None)
                return ("pattern", underlying)
        except Exception:
            pass
        return ("unknown",)

    def color_from_components(desc: tuple, values: list) -> Any:
        kind = desc[0]
        if kind == "gray" and values:
            gray = min(1.0, max(0.0, values[0]))
            return (gray, gray, gray)
        if kind == "rgb" and len(values) >= 3:
            return tuple(min(1.0, max(0.0, v)) for v in values[:3])
        if kind == "cmyk" and len(values) >= 4:
            c, m, y, k = (min(1.0, max(0.0, v)) for v in values[:4])
            return ((1 - c) * (1 - k), (1 - m) * (1 - k),
                    (1 - y) * (1 - k))
        if kind == "lab" and len(values) >= 3:
            lightness, a_axis, b_axis = values[:3]
            fy = (lightness + 16.0) / 116.0
            fx = fy + a_axis / 500.0
            fz = fy - b_axis / 200.0

            def inv(t: float) -> float:
                return t ** 3 if t ** 3 > 0.008856 else (t - 16 / 116) / 7.787

            x_val, y_val, z_val = (0.95047 * inv(fx), inv(fy),
                                   1.08883 * inv(fz))
            rgb = (
                3.2406 * x_val - 1.5372 * y_val - 0.4986 * z_val,
                -0.9689 * x_val + 1.8758 * y_val + 0.0415 * z_val,
                0.0557 * x_val - 0.2040 * y_val + 1.0570 * z_val,
            )
            return tuple(
                min(1.0, max(0.0, (
                    1.055 * c ** (1 / 2.4) - 0.055
                    if c > 0.0031308 else 12.92 * c)))
                for c in rgb)
        if kind == "separation" and values:
            out = eval_function(desc[2], [values[0]])
            return (color_from_components(desc[1], out)
                    if out is not None else None)
        if kind == "devicen" and values:
            out = eval_function(desc[2], values[:desc[3]])
            return (color_from_components(desc[1], out)
                    if out is not None else None)
        if kind == "indexed" and values:
            base_desc, raw = desc[1], desc[2]
            n_comp = {"gray": 1, "rgb": 3, "cmyk": 4}.get(base_desc[0])
            if not n_comp:
                return None
            index = int(values[0]) * n_comp
            if index < 0 or index + n_comp > len(raw):
                return None
            return color_from_components(
                base_desc, [b / 255.0 for b in raw[index:index + n_comp]])
        return None

    def color_from_operands(desc: Any, operands: Any) -> Any:
        if isinstance(desc, str):  # legacy kind string
            desc = (desc,)
        values = [num(v) for v in operands
                  if not isinstance(v, pikepdf.Name)]
        if any(isinstance(v, pikepdf.Name) for v in operands):
            return None  # pattern name: tile colour unknown
        return color_from_components(desc, values)

    _GLYPH_UNICODE = {
        "Euro": "\u20ac", "bullet": "\u2022", "quotedblleft": "\u201c",
        "quotedblright": "\u201d", "quoteleft": "\u2018",
        "quoteright": "\u2019", "endash": "\u2013",
        "emdash": "\u2014", "fi": "\ufb01", "fl": "\ufb02",
        "ffi": "\ufb03", "ffl": "\ufb04", "ff": "\ufb00",
        "space": " ", "hyphen": "-", "minus": "\u2212",
        "ellipsis": "\u2026", "dagger": "\u2020",
        "daggerdbl": "\u2021", "perthousand": "\u2030",
        "guilsinglleft": "\u2039", "guilsinglright": "\u203a",
        "quotedblbase": "\u201e", "quotesinglbase": "\u201a",
        "trademark": "\u2122", "copyright": "\u00a9",
        "registered": "\u00ae", "degree": "\u00b0",
        "plusminus": "\u00b1", "multiply": "\u00d7",
        "divide": "\u00f7", "nbspace": "\u00a0",
        "softHyphen": "\u00ad", "Lslash": "\u0141",
        "lslash": "\u0142", "OE": "\u0152", "oe": "\u0153",
        "Scaron": "\u0160", "scaron": "\u0161",
        "Ydieresis": "\u0178", "Zcaron": "\u017d",
        "zcaron": "\u017e", "florin": "\u0192",
        "circumflex": "\u02c6", "tilde": "\u02dc",
        "macron": "\u00af", "acute": "\u00b4",
        "cedilla": "\u00b8", "dieresis": "\u00a8",
        "ring": "\u02da", "ogonek": "\u02db",
        "breve": "\u02d8", "dotaccent": "\u02d9",
        "hungarumlaut": "\u02dd",
    }

    def glyph_unicode(name: str) -> str:
        name = name.split(".", 1)[0]
        if name in _GLYPH_UNICODE:
            return _GLYPH_UNICODE[name]
        if len(name) == 1:
            return name
        if name.startswith("uni") and len(name) >= 7:
            try:
                return "".join(
                    chr(int(name[i:i + 4], 16))
                    for i in range(3, len(name) - 3, 4))
            except ValueError:
                return ""
        if name.startswith("u") and len(name) >= 5:
            try:
                return chr(int(name[1:], 16))
            except ValueError:
                return ""
        return ""

    def font_info(resources: Any, font_name: Any) -> Any:
        """Encoding/ToUnicode info for a font resource (cached)."""
        if not font_name:
            return None
        font = lookup(resources, "/Font", str(font_name))
        if font is None:
            return None
        key = _obj_key(font)
        cache_key = key if key is not None else id(font)
        if cache_key in font_cache:
            return font_cache[cache_key]
        info: dict[str, Any] = {
            "base": "", "differences": {}, "tounicode": None,
            "code_len": 1, "base_font": "",
            "differences_codes": set(), "embedded": False,
        }
        try:
            info["base_font"] = _name(font.get("/BaseFont", ""))
            info["embedded"] = font.get("/FontDescriptor") is not None
            if _name(font.get("/Subtype", "")) == "Type0":
                info["code_len"] = 2
            encoding = font.get("/Encoding")
            if isinstance(encoding, pikepdf.Name):
                info["base"] = _name(encoding)
            elif encoding is not None:
                info["base"] = _name(encoding.get("/BaseEncoding", ""))
                differences = encoding.get("/Differences")
                if differences is not None:
                    code = 0
                    for item in differences:
                        if isinstance(item, pikepdf.Name):
                            # Every listed code is recorded, even
                            # when its glyph name is unparseable
                            # (/g104): such a code's glyph is not
                            # the base-encoding char, so it must
                            # yield no definite char (fix7 item 4a).
                            info["differences_codes"].add(code)
                            text = glyph_unicode(_name(item))
                            if text:
                                info["differences"][code] = text
                            code += 1
                        else:
                            code = int(item)
            tounicode = font.get("/ToUnicode")
            if tounicode is not None:
                cmap = tounicode.read_bytes().decode("latin-1")
                mapping: dict[int, str] = {}
                code_len = info["code_len"]

                def hex_text(hex_digits: str) -> str:
                    raw = bytes.fromhex(hex_digits)
                    try:
                        return raw.decode("utf-16-be")
                    except Exception:
                        return raw.decode("latin-1", "replace")

                # Section-aware parse (fix6 B3): scanning the
                # whole CMap for <src> <dst> pairs and
                # <lo> <hi> <dst> triples cross-matches adjacent
                # bfchar entries as bogus ranges, corrupting the
                # mapping (hello->SECCR decoded as fcjjR, never
                # aligned, and leaked unflagged).
                def note_code(src: str) -> None:
                    nonlocal code_len
                    if len(src) % 2 == 0:
                        code_len = max(code_len, len(src) // 2)

                for section in re.findall(
                        r"beginbfchar(.*?)endbfchar", cmap, re.S):
                    for src, dst in re.findall(
                            r"<([0-9A-Fa-f]+)>\s*"
                            r"<([0-9A-Fa-f]+)>", section):
                        note_code(src)
                        mapping[int(src, 16)] = hex_text(dst)
                for section in re.findall(
                        r"beginbfrange(.*?)endbfrange", cmap, re.S):
                    for lo, hi, array in re.findall(
                            r"<([0-9A-Fa-f]+)>\s*"
                            r"<([0-9A-Fa-f]+)>\s*\[([^\]]*)\]",
                            section):
                        note_code(lo)
                        start_code = int(lo, 16)
                        for offset, dst in enumerate(re.findall(
                                r"<([0-9A-Fa-f]+)>", array)):
                            mapping[start_code + offset] = \
                                hex_text(dst)
                    section = re.sub(
                        r"<[0-9A-Fa-f]+>\s*<[0-9A-Fa-f]+>\s*"
                        r"\[[^\]]*\]", "", section)
                    for lo, hi, dst in re.findall(
                            r"<([0-9A-Fa-f]+)>\s*"
                            r"<([0-9A-Fa-f]+)>\s*"
                            r"<([0-9A-Fa-f]+)>", section):
                        note_code(lo)
                        start_code, end_code = \
                            int(lo, 16), int(hi, 16)
                        base_text = hex_text(dst)
                        if end_code - start_code > 65536 \
                                or end_code < start_code \
                                or not base_text:
                            continue
                        for offset in range(
                                end_code - start_code + 1):
                            mapping[start_code + offset] = (
                                base_text[:-1]
                                + chr(ord(base_text[-1]) + offset))
                if not mapping:
                    # No sections (malformed CMap): fall back to
                    # bare pairs outside the codespace range.
                    body = re.sub(
                        r"begincodespacerange.*?"
                        r"endcodespacerange", "", cmap, flags=re.S)
                    for src, dst in re.findall(
                            r"<([0-9A-Fa-f]+)>\s*"
                            r"<([0-9A-Fa-f]+)>", body):
                        note_code(src)
                        mapping[int(src, 16)] = hex_text(dst)
                if mapping:
                    info["tounicode"] = mapping
                    info["code_len"] = code_len
        except Exception:
            pass
        font_cache[cache_key] = info
        return info

    _STANDARD14_TEXT = {
        "Courier", "Courier-Bold", "Courier-Oblique",
        "Courier-BoldOblique", "Helvetica", "Helvetica-Bold",
        "Helvetica-Oblique", "Helvetica-BoldOblique",
        "Times-Roman", "Times-Bold", "Times-Italic",
        "Times-BoldItalic",
    }
    _SYMBOL_BASE_FONTS = {"Symbol", "SymbolMT", "ZapfDingbats"}

    def definite_char(info: dict, code: int) -> Any:
        """Glyph-consistent char for a code, or None (fix6 B3).

        A definite char exists only when the declared encoding
        determines the glyph: a named base encoding
        (WinAnsi/MacRoman/Standard) for a single-byte code, or
        the builtin encoding of a non-embedded standard-14 text
        font with no declared base encoding (fix7 item 1).
        Identity/CID codes (CJK) give no definite char, so
        their ToUnicode mappings are never second-guessed.
        Neither do Symbol/ZapfDingbats BaseFonts even under a
        WinAnsiEncoding declaration -- their glyphs are Greek /
        dingbats, not the WinAnsi letters (fix7 item 4b) -- nor
        any code listed in Differences, parseable glyph name or
        not (/g104): the Differences entry replaces the glyph,
        so the base-encoding char is not what is shown and a
        legit remap must not false-strip (fix7 item 4a).
        """
        if info["code_len"] != 1 or code > 255:
            return None
        base_font = info.get("base_font", "")
        if "+" in base_font:
            base_font = base_font.split("+", 1)[1]
        if base_font in _SYMBOL_BASE_FONTS:
            return None
        if code in info.get("differences_codes", ()):
            return None
        base = info["base"]
        codec = {"WinAnsiEncoding": "cp1252",
                 "MacRomanEncoding": "mac_roman"}.get(base)
        if codec:
            char = bytes([code]).decode(codec, "replace")
            return char if char != "\ufffd" else None
        if base in ("StandardEncoding", "MacExpertEncoding") \
                and 32 <= code < 127:
            return chr(code)
        if not base and not info.get("embedded") \
                and base_font in _STANDARD14_TEXT \
                and 32 <= code < 127:
            # No /Encoding (or an Encoding dict with no
            # /BaseEncoding): a standard-14 text font's builtin
            # encoding maps printable ASCII codes to themselves,
            # so a ToUnicode remap of "hello" is still provable.
            # Embedded/subset fonts are excluded: their codes
            # need not follow the builtin encoding.
            return chr(code)
        return None

    _EXPANSIONS = {
        "\ufb00": "ff", "\ufb01": "fi", "\ufb02": "fl",
        "\ufb03": "ffi", "\ufb04": "ffl", "\u0152": "OE",
        "\u0153": "oe", "\u00c6": "AE", "\u00e6": "ae",
        "\u00df": "ss",
    }

    def remap_kind(definite: Any, mapped: str) -> Any:
        """ToUnicode remap classification (fix6 B3, fix7 item 1).

        Glyphs "hello" with ToUnicode h->S, e->E, l->C, o->R
        extract as "SECCR" with no finding: the extracted text
        is not what the page shows. When the declared encoding
        gives a definite alphabetic char and ToUnicode maps it
        to a different alphabetic text, the remapped positions
        strip ("strip"). A definite alphabetic glyph mapped to
        non-alphabetic text (hello -> 51223, hello -> bullet /
        euro / section signs) is likewise not what the page
        shows, but digits/symbols are also what legit symbol
        and dingbat fonts extract, so those positions are kept
        and flagged instead of stripped ("flag"). Ligature and
        accented expansions (fi, OE, e+combining acute) are
        equivalent, not remaps; CJK/symbol/Differences codes
        have no definite char and never reach here.
        """
        if not definite or not mapped or definite == mapped:
            return None
        if _EXPANSIONS.get(definite) == mapped:
            return None
        if unicodedata.normalize("NFKD", definite) == \
                unicodedata.normalize("NFKD", mapped):
            return None
        if not any(c.isalpha() for c in definite):
            return None
        if any(c.isalpha() for c in mapped):
            return "strip"
        return "flag"

    def decode_shown_pair(
            operand: Any, resources: Any, gs: dict) -> tuple:
        """(mapped, glyph, remap, flag) indices for a Tj operand.

        ``mapped`` is the ToUnicode extraction text, ``glyph``
        the glyph-consistent text from the declared encoding,
        ``remap`` the positions in ``mapped`` whose ToUnicode
        value is a different alphabetic text than a definite
        alphabetic glyph char (strip, fix6 B3), and ``flag``
        the positions mapped to non-alphabetic text instead
        (kept and flagged, fix7 item 1).
        """
        text = decode_shown(operand, resources, gs)
        try:
            raw = bytes(operand)
        except Exception:
            return text, text, [], []
        info = font_info(resources, gs.get("font"))
        if info is None or not info["tounicode"]:
            return text, text, [], []
        mapping = info["tounicode"]
        code_len = info["code_len"]
        glyph_parts: list[str] = []
        remap: list[int] = []
        flag: list[int] = []
        pos = 0
        for i in range(0, len(raw) - code_len + 1, code_len):
            code = int.from_bytes(raw[i:i + code_len], "big")
            definite = definite_char(info, code)
            mapped = mapping.get(code)
            if mapped is None:
                mapped = definite or ""
            kind = remap_kind(definite, mapped)
            if kind == "strip":
                remap.extend(range(pos, pos + len(mapped)))
            elif kind == "flag":
                flag.extend(range(pos, pos + len(mapped)))
            glyph_parts.append(definite if definite else mapped)
            pos += len(mapped)
        return text, "".join(glyph_parts), remap, flag

    def decode_shown(operand: Any, resources: Any, gs: dict) -> str:
        """Decode a Tj operand through the current font (fix5 B5).

        pikepdf ``str(operand)`` decodes PDFDocEncoding, so a
        WinAnsi euro/bullet/quote byte became a different
        character than pdfium extracts and the alignment needle
        never matched, fail-closing the whole page. Decode via
        ToUnicode, then Differences, then the named base encoding
        (WinAnsi = cp1252, MacRoman), falling back to pikepdf's
        decoding for Standard/PDFDoc/builtin encodings.
        """
        try:
            raw = bytes(operand)
        except Exception:
            return str(operand)
        info = font_info(resources, gs.get("font"))
        if info is None:
            return str(operand)
        if info["tounicode"]:
            mapping = info["tounicode"]
            code_len = info["code_len"]
            out = []
            for i in range(0, len(raw) - code_len + 1, code_len):
                code = int.from_bytes(raw[i:i + code_len], "big")
                mapped = mapping.get(code)
                if mapped is None:
                    # Partial ToUnicode: fall back to the
                    # glyph-consistent char instead of dropping
                    # the code from the alignment needle.
                    mapped = definite_char(info, code) or ""
                out.append(mapped)
            return "".join(out)
        base = info["base"]
        if base in ("Identity-H", "Identity-V"):
            return raw.decode("utf-16-be", "replace")
        codec = {"WinAnsiEncoding": "cp1252",
                 "MacRomanEncoding": "mac_roman"}.get(base)
        differences = info["differences"]
        if codec and not differences:
            return raw.decode(codec, "replace")
        if codec or differences:
            out = []
            for byte in raw:
                if byte in differences:
                    out.append(differences[byte])
                elif codec:
                    out.append(bytes([byte]).decode(codec, "replace"))
                else:
                    out.append(bytes([byte]).decode("cp1252", "replace"))
            return "".join(out)
        return str(operand)

    def stream_samples(obj: Any) -> Any:
        """(data, width, height, bpc, decode) for an image stream."""
        try:
            width = int(obj.get("/Width", 0) or 0)
            height = int(obj.get("/Height", 0) or 0)
            bpc = int(obj.get("/BitsPerComponent", 1) or 1)
            decode = [num(v) for v in (obj.get("/Decode") or [])]
            if width <= 0 or height <= 0 or width * height > 4_194_304:
                return None
            data = obj.read_bytes()
            if len(data) > 16_777_216:
                return None
            return data, width, height, bpc, decode
        except Exception:
            return None

    def mask_painted_fraction(obj: Any) -> Any:
        """Fraction of an ImageMask stream that paints, or None."""
        samples = stream_samples(obj)
        if samples is None:
            return None
        data, width, height, _bpc, decode = samples
        stride = (width + 7) // 8
        painted = 0
        total = width * height
        invert = len(decode) >= 2 and decode[0] > decode[1]
        for row in range(height):
            chunk = data[row * stride:(row + 1) * stride]
            bits = sum(bin(byte).count("1") for byte in chunk)
            # Padding bits in the last byte are not pixels.
            excess = stride * 8 - width
            if excess and chunk:
                bits -= bin(chunk[-1] & ((1 << excess) - 1)).count("1")
            painted += bits
        fraction = painted / total if total else 0.0
        return 1.0 - fraction if invert else fraction

    def image_alpha(target: Any) -> tuple:
        """(alpha factor, colour override) for an image XObject.

        Models /SMask, ImageMask, /Mask image and colour-key
        /Mask transparency (fix5 M2/M5) instead of the old
        hardcoded 0.5: a uniformly opaque mask is opaque (cover
        strips), a uniformly transparent one does not paint, and
        a partial/unprovable mask flag-keeps at 0.5. ImageMask
        paints in the current fill colour, returned as the
        colour override marker ``"fill"``.
        """
        try:
            if bool(target.get("/ImageMask")):
                fraction = mask_painted_fraction(target)
                if fraction is None:
                    return 0.5, "fill"
                if fraction >= 0.999:
                    return 1.0, "fill"
                if fraction <= 0.001:
                    return 0.0, "fill"
                return 0.5, "fill"
            smask = target.get("/SMask")
            if smask is not None:
                samples = stream_samples(smask)
                if samples is None:
                    return 0.5, None
                data, width, height, bpc, decode = samples
                count = width * height
                if bpc == 8 and len(data) >= count:
                    values = data[:count]
                    lo, hi = min(values), max(values)
                    if len(decode) >= 2 and decode[0] > decode[1]:
                        lo, hi = 255 - hi, 255 - lo
                    if lo >= 204:  # alpha >= 0.8 everywhere
                        return 1.0, None
                    if hi <= 13:  # alpha <= 0.05 everywhere
                        return 0.0, None
                    return 0.5, None
                return 0.5, None
            mask = target.get("/Mask")
            if mask is not None:
                if isinstance(mask, pikepdf.Array):
                    # Colour-key mask: transparent where every
                    # component is inside its [min max] range.
                    samples = stream_samples(target)
                    if samples is None:
                        return 0.5, None
                    data, width, height, bpc, _decode = samples
                    ranges = [int(v) for v in mask]
                    n_comp = len(ranges) // 2
                    if bpc != 8 or not n_comp or width * height > 262144:
                        return 0.5, None
                    transparent = 0
                    total = width * height
                    for pixel in range(total):
                        base = pixel * n_comp
                        if base + n_comp > len(data):
                            return 0.5, None
                        if all(ranges[2 * c] <= data[base + c]
                               <= ranges[2 * c + 1]
                               for c in range(n_comp)):
                            transparent += 1
                    if transparent >= total:
                        return 0.0, None
                    if transparent == 0:
                        return 1.0, None
                    return 0.5, None
                # /Mask image: 1 bits are masked out (transparent).
                fraction = mask_painted_fraction(mask)
                if fraction is None:
                    return 0.5, None
                if fraction >= 0.999:
                    return 0.0, None
                if fraction <= 0.001:
                    return 1.0, None
                return 0.5, None
        except Exception:
            return 0.5, None
        return 1.0, None

    def inline_mask_fraction(inline: Any) -> Any:
        """Painted fraction of an inline ImageMask, or None.

        pikepdf's PdfInlineImage.read_bytes() raises for inline
        images (fix6 major: opaque and clear inline masks both
        fell back to flag-keep at 0.5), so decode the raw bytes
        here: no filter, Flate, ASCIIHex, ASCII85 and RunLength
        are modelled; anything else is unprovable (None).
        Padding bits and an inverted /Decode are honoured, like
        mask_painted_fraction for XObject masks.
        """
        try:
            width = int(getattr(inline, "width", 0) or 0)
            height = int(getattr(inline, "height", 0) or 0)
            if width <= 0 or height <= 0 \
                    or width * height > 4_194_304:
                return None
            data = inline.read_raw_bytes()
            filters = [str(f) for f in (inline.filters or [])]
            for name in filters:
                if name in ("/FlateDecode", "/Fl"):
                    import zlib
                    data = zlib.decompressobj().decompress(data)
                elif name in ("/ASCIIHexDecode", "/AHx"):
                    digits = re.sub(rb"[^0-9A-Fa-f]", b"",
                                    data.split(b">")[0])
                    if len(digits) % 2:
                        digits += b"0"
                    data = bytes.fromhex(digits.decode("ascii"))
                elif name in ("/ASCII85Decode", "/A85"):
                    import base64
                    body = re.sub(rb"\s", b"", data)
                    body = body.removeprefix(b"<~")
                    body = body.split(b"~>")[0]
                    data = base64.a85decode(body, adobe=False)
                elif name in ("/RunLengthDecode", "/RL"):
                    out = bytearray()
                    i = 0
                    while i < len(data) and data[i] != 128:
                        length = data[i]
                        i += 1
                        if length < 128:
                            out += data[i:i + length + 1]
                            i += length + 1
                        else:
                            out += data[i:i + 1] * (257 - length)
                            i += 1
                    data = bytes(out)
                else:
                    return None
            stride = (width + 7) // 8
            if len(data) < stride * height:
                return None
            decode = []
            try:
                decode = [num(v) for v in
                          (inline.obj.get("/Decode") or [])]
            except Exception:
                decode = []
            invert = len(decode) >= 2 and decode[0] > decode[1]
            painted = 0
            for row in range(height):
                chunk = data[row * stride:(row + 1) * stride]
                bits = sum(bin(byte).count("1") for byte in chunk)
                excess = stride * 8 - width
                if excess and chunk:
                    bits -= bin(
                        chunk[-1] & ((1 << excess) - 1)).count("1")
                painted += bits
            fraction = painted / (width * height)
            return 1.0 - fraction if invert else fraction
        except Exception:
            return None

    def walk(
        instructions: Any, resources: Any, oc_stack: list,
        form_stack: tuple, depth: int, gs: dict,
    ) -> None:
        stack = list(oc_stack)
        gs_stack: list[dict] = []
        subpaths: list[list[tuple[float, float]]] = []
        subpath_closed: list[bool] = []
        current: tuple[float, float] | None = None
        pending_clips: list[bool] = []

        def pt(x: float, y: float) -> tuple[float, float]:
            return _mat_point(gs["ctm"], x, y)

        def apply_pending_clip() -> None:
            nonlocal pending_clips
            if pending_clips:
                polys = _polys_from_subpaths(subpaths)
                gs["clip"] = gs["clip"] + tuple(
                    (polys, even_odd) for even_odd in pending_clips)
                pending_clips = []

        def record_stroke() -> None:
            """Record a stroke as a filled band (fix5 B3, fix6 B1).

            A 60w stroke over text hides it as surely as a filled
            rect. Thin strokes are recorded too: one 1.9pt rule
            covers only a small fraction of a glyph bbox under
            union sampling (table rules, underlines and
            strikethrough keep their text), but twelve stacked
            1.9pt hatch strokes over 12pt text cover >=90% and
            strip -- the old width<2pt early return leaked that
            silently. The band is the union of per-segment
            rectangles (square caps cover joins); a path too
            complex to band segment-by-segment fails closed as
            its bounding box. Dashed strokes cover only part of
            the band, so they flag-keep at half strength. Width 0
            is a device hairline, modelled as 1pt.
            """
            a, b, c, d, _e, _f = gs["ctm"]
            scale = (((a * a + b * b) ** 0.5)
                     + ((c * c + d * d) ** 0.5)) / 2.0
            width = gs.get("line_width", 1.0) * scale
            if width < 0 or not subpaths:
                return
            if width == 0:
                width = 1.0
            half = width / 2.0
            bands: list[list[tuple[float, float]]] = []
            segments = 0
            for points, closed in zip(subpaths, subpath_closed):
                pairs = list(zip(points, points[1:]))
                if closed and len(points) > 2:
                    pairs.append((points[-1], points[0]))
                for (x1, y1), (x2, y2) in pairs:
                    segments += 1
                    dx, dy = x2 - x1, y2 - y1
                    length = (dx * dx + dy * dy) ** 0.5
                    if length <= 0:
                        continue
                    ux, uy = dx / length, dy / length
                    nx, ny = -uy * half, ux * half
                    bands.append([
                        (x1 - ux * half + nx, y1 - uy * half + ny),
                        (x2 + ux * half + nx, y2 + uy * half + ny),
                        (x2 + ux * half - nx, y2 + uy * half - ny),
                        (x1 - ux * half - nx, y1 - uy * half - ny),
                    ])
            if not bands:
                return
            if segments > 1024:
                xs = [pt_[0] for path in subpaths for pt_ in path]
                ys = [pt_[1] for path in subpaths for pt_ in path]
                bands = [[
                    (min(xs) - half, min(ys) - half),
                    (max(xs) + half, min(ys) - half),
                    (max(xs) + half, max(ys) + half),
                    (min(xs) - half, max(ys) + half),
                ]]
                state["potential"] = True
            alpha = gs["stroke_alpha"] * (0.5 if gs.get("dash") else 1.0)
            record_fill(
                gs, _polys_from_subpaths(bands), False,
                gs["stroke"], alpha, "stroke", stack,
                stroke_width=width)

        for operands, operator in instructions:
            state["visited"] += 1
            if state["visited"] > 4_000_000:
                state["complete"] = False
                state["potential"] = True
                return
            if deadline is not None and state["visited"] % 4096 == 0:
                deadline.check()
            op = str(operator)
            if op == "q":
                gs_stack.append(dict(gs))
            elif op == "Q":
                if gs_stack:
                    gs.clear()
                    gs.update(gs_stack.pop())
                else:
                    state["complete"] = False
                    state["potential"] = True
            elif op == "cm" and len(operands) >= 6:
                matrix = tuple(num(v) for v in operands[:6])
                gs["ctm"] = _mat_compose(gs["ctm"], matrix)
            elif op == "gs" and operands:
                ext = lookup(resources, "/ExtGState", str(operands[0]))
                if ext is not None:
                    try:
                        if ext.get("/ca") is not None:
                            gs["fill_alpha"] = num(ext.get("/ca"), 1.0)
                        if ext.get("/CA") is not None:
                            gs["stroke_alpha"] = num(ext.get("/CA"), 1.0)
                        blend = ext.get("/BM")
                        if blend is not None:
                            if isinstance(blend, pikepdf.Array) \
                                    and len(blend) > 0:
                                blend = blend[0]
                            gs["blend"] = _name(blend) or "Normal"
                        smask = ext.get("/SMask")
                        gs["smask"] = smask is not None \
                            and _name(smask) != "None"
                        if ext.get("/LW") is not None:
                            gs["line_width"] = num(ext.get("/LW"), 1.0)
                        dash = ext.get("/D")
                        if dash is not None and len(dash) > 0:
                            gs["dash"] = len(dash[0]) > 0
                    except Exception:
                        state["potential"] = True
            elif op == "m" and len(operands) >= 2:
                current = pt(num(operands[0]), num(operands[1]))
                subpaths.append([current])
                subpath_closed.append(False)
            elif op == "l" and len(operands) >= 2:
                current = pt(num(operands[0]), num(operands[1]))
                if not subpaths:
                    subpaths.append([])
                    subpath_closed.append(False)
                subpaths[-1].append(current)
            elif op in ("c", "v", "y") and len(operands) >= 4:
                values = [num(v) for v in operands]
                if op == "c" and len(values) >= 6:
                    p1, p2, p3 = (pt(values[0], values[1]),
                                  pt(values[2], values[3]),
                                  pt(values[4], values[5]))
                elif op == "v":
                    p1 = current or pt(values[0], values[1])
                    p2, p3 = pt(values[0], values[1]), \
                        pt(values[2], values[3])
                else:
                    p1 = pt(values[0], values[1])
                    p3 = pt(values[2], values[3])
                    p2 = p3
                p0 = current or p1
                if not subpaths:
                    subpaths.append([p0])
                    subpath_closed.append(False)
                for step in range(1, 13):
                    t = step / 12
                    mt = 1 - t
                    subpaths[-1].append((
                        mt ** 3 * p0[0] + 3 * mt * mt * t * p1[0]
                        + 3 * mt * t * t * p2[0] + t ** 3 * p3[0],
                        mt ** 3 * p0[1] + 3 * mt * mt * t * p1[1]
                        + 3 * mt * t * t * p2[1] + t ** 3 * p3[1],
                    ))
                current = p3
            elif op == "h":
                if subpaths and subpaths[-1]:
                    current = subpaths[-1][0]
                    subpath_closed[-1] = True
            elif op == "re" and len(operands) >= 4:
                x, y, w, h = (num(v) for v in operands[:4])
                subpaths.append([
                    pt(x, y), pt(x + w, y), pt(x + w, y + h),
                    pt(x, y + h),
                ])
                subpath_closed.append(True)
                current = pt(x, y)
            elif op in ("W", "W*"):
                pending_clips.append(op == "W*")
            elif op in ("f", "F", "f*", "B", "B*", "b", "b*"):
                record_fill(
                    gs, _polys_from_subpaths(subpaths),
                    op in ("f*", "B*", "b*"), gs["fill"],
                    gs["fill_alpha"], "fill", stack)
                if op in ("B", "B*", "b", "b*"):
                    if op in ("b", "b*") and subpath_closed:
                        subpath_closed = [True] * len(subpath_closed)
                    record_stroke()
                apply_pending_clip()
                subpaths = []
                subpath_closed = []
                current = None
            elif op in ("S", "s", "n"):
                if op in ("S", "s"):
                    if op == "s" and subpath_closed:
                        subpath_closed = [True] * len(subpath_closed)
                    record_stroke()
                apply_pending_clip()
                subpaths = []
                subpath_closed = []
                current = None
            elif op == "w" and operands:
                gs["line_width"] = num(operands[0], 1.0)
            elif op == "d" and operands:
                try:
                    gs["dash"] = len(operands[0]) > 0
                except Exception:
                    gs["dash"] = False
            elif op == "Tf" and len(operands) >= 2:
                gs["font"] = str(operands[0])
                gs["font_size"] = num(operands[1])
            elif op == "Tr" and operands:
                # Text render mode persists across BT/ET; shown
                # entries carry it so an invisible reprint cannot
                # resurrect covered text (fix6 major).
                gs["render_mode"] = int(num(operands[0]))
            elif op == "BT":
                gs["tm_scale"] = 1.0
            elif op == "Tm" and len(operands) >= 6:
                gs["tm_scale"] = (
                    num(operands[2]) ** 2
                    + num(operands[3]) ** 2) ** 0.5
            elif op == "Tz" and operands:
                gs["tz"] = num(operands[0], 100.0)
            elif op == "sh":
                # Shading paints the current clip area; colour is
                # gradient-dependent, so unknown (cover if opaque,
                # unknown background if behind text).
                if gs["clip"]:
                    layer_polys = gs["clip"][-1][0]
                    record_fill(gs, layer_polys, False, None,
                                gs["fill_alpha"], "shading", stack)
                else:
                    geom = doc.geometry[page - 1] if doc.geometry else None
                    box = geom.cropbox if geom else (0, 0, 612, 792)
                    rect = [(box[0], box[1]), (box[2], box[1]),
                            (box[2], box[3]), (box[0], box[3])]
                    record_fill(gs, _polys_from_subpaths([rect]),
                                False, None, gs["fill_alpha"],
                                "shading", stack)
            elif op == "g" and operands:
                gray = min(1.0, max(0.0, num(operands[0])))
                gs["fill"] = (gray, gray, gray)
                gs["fill_cs"] = ("gray",)
            elif op == "G" and operands:
                gray = min(1.0, max(0.0, num(operands[0])))
                gs["stroke"] = (gray, gray, gray)
                gs["stroke_cs"] = ("gray",)
            elif op == "rg" and len(operands) >= 3:
                gs["fill"] = tuple(
                    min(1.0, max(0.0, num(v))) for v in operands[:3])
                gs["fill_cs"] = ("rgb",)
            elif op == "RG" and len(operands) >= 3:
                gs["stroke"] = tuple(
                    min(1.0, max(0.0, num(v))) for v in operands[:3])
                gs["stroke_cs"] = ("rgb",)
            elif op == "k" and len(operands) >= 4:
                gs["fill"] = color_from_operands("cmyk", operands)
                gs["fill_cs"] = ("cmyk",)
            elif op == "K" and len(operands) >= 4:
                gs["stroke"] = color_from_operands("cmyk", operands)
                gs["stroke_cs"] = ("cmyk",)
            elif op == "cs" and operands:
                gs["fill_cs"] = colorspace_desc(
                    resources, operands[0])
                gs["fill"] = None
            elif op == "CS" and operands:
                gs["stroke_cs"] = colorspace_desc(
                    resources, operands[0])
                gs["stroke"] = None
            elif op in ("sc", "scn"):
                gs["fill"] = color_from_operands(gs["fill_cs"], operands)
            elif op in ("SC", "SCN"):
                gs["stroke"] = color_from_operands(
                    gs["stroke_cs"], operands)
            elif op == "BDC":
                visible: bool | None = True
                prop = operands[1] if len(operands) >= 2 else None
                if isinstance(prop, pikepdf.Name):
                    prop = lookup(resources, "/Properties", str(prop))
                if len(operands) >= 2 and str(operands[0]) == "/OC":
                    visible = (
                        _ocg_visible(prop, config)
                        if prop is not None else None
                    )
                    if visible is None:
                        state["potential"] = True
                entry: dict[str, Any] = {"oc": visible, "local": True}
                if prop is not None:
                    try:
                        for key, field_name in (
                                ("/ActualText", "actual"),
                                ("/Alt", "alt"), ("/E", "e")):
                            value = prop.get(key)
                            if value is not None:
                                text = _scalar_text(value)
                                if text:
                                    state["marked_id"] += 1
                                    entry[field_name] = text
                                    entry[field_name + "_id"] = \
                                        state["marked_id"]
                    except Exception:
                        pass
                stack.append(entry)
            elif op == "BMC":
                stack.append({"oc": True, "local": True})
            elif op == "DP":
                # Marked-content point: /Span << /ActualText
                # (SECRET) >> DP carries substitution text with
                # no shown glyphs. pdfium does not extract it,
                # but its presence is a hidden channel and must
                # be flagged, not silent (fix6 major).
                prop = operands[1] if len(operands) >= 2 else None
                if isinstance(prop, pikepdf.Name):
                    prop = lookup(resources, "/Properties", str(prop))
                if prop is not None:
                    try:
                        for key, field_name in (
                                ("/ActualText", "actual"),
                                ("/Alt", "alt"), ("/E", "e")):
                            value = prop.get(key)
                            if value is not None:
                                text = _scalar_text(value)
                                if text:
                                    result["marked_findings"].append({
                                        "kind": field_name,
                                        "text": text,
                                    })
                    except Exception:
                        pass
            elif op == "EMC":
                if stack:
                    popped = stack.pop()
                    if isinstance(popped, dict) and popped.get("local"):
                        # Marked content with no shown glyphs:
                        # pdfium does not extract it, but the
                        # substitution text is a hidden channel
                        # and is flagged (fix5 B4).
                        for field_name in ("actual", "alt", "e"):
                            marked_id = popped.get(field_name + "_id")
                            seen = (state["shown_actual_ids"]
                                    if field_name == "actual"
                                    else state["shown_alt_ids"])
                            if (popped.get(field_name)
                                    and marked_id not in seen):
                                result["marked_findings"].append({
                                    "kind": field_name,
                                    "text": popped[field_name],
                                })
                else:
                    state["complete"] = False
            elif op == "Do" and operands:
                target = lookup(
                    resources, "/XObject", str(operands[0]))
                if target is None:
                    # A missing XObject might be a form carrying
                    # hidden text we cannot account for.
                    state["complete"] = False
                    state["potential"] = True
                    continue
                try:
                    subtype = _name(target.get("/Subtype", ""))
                except Exception:
                    subtype = ""
                xobject_oc: bool | None = True
                try:
                    oc_entry = target.get("/OC")
                except Exception:
                    oc_entry = None
                if oc_entry is not None:
                    xobject_oc = _ocg_visible(oc_entry, config)
                    if xobject_oc is None:
                        state["potential"] = True
                if subtype == "Image":
                    rect = [pt(0, 0), pt(1, 0), pt(1, 1), pt(0, 1)]
                    factor, override = image_alpha(target)
                    record_fill(
                        gs, _polys_from_subpaths([rect]), False,
                        gs["fill"] if override == "fill" else None,
                        gs["fill_alpha"] * factor, "image",
                        stack + [{"oc": xobject_oc}])
                    continue
                if subtype == "PS":
                    continue
                if subtype != "Form":
                    state["complete"] = False
                    state["potential"] = True
                    continue
                key = _obj_key(target)
                if depth >= 64 or (key is not None
                                   and key in form_stack):
                    state["complete"] = False
                    state["potential"] = True
                    continue
                try:
                    form_instructions = parse(target)
                except Exception:
                    state["complete"] = False
                    state["potential"] = True
                    continue
                try:
                    form_resources = target.get("/Resources")
                except Exception:
                    form_resources = None
                form_gs = dict(gs)
                try:
                    matrix = target.get("/Matrix")
                    if matrix is not None and len(matrix) >= 6:
                        form_gs["ctm"] = _mat_compose(
                            gs["ctm"],
                            tuple(num(v) for v in matrix[:6]))
                except Exception:
                    state["potential"] = True
                try:
                    bbox = target.get("/BBox")
                    if bbox is not None and len(bbox) >= 4:
                        bx0, by0, bx1, by1 = (
                            num(v) for v in bbox[:4])
                        corners = [
                            _mat_point(form_gs["ctm"], bx0, by0),
                            _mat_point(form_gs["ctm"], bx1, by0),
                            _mat_point(form_gs["ctm"], bx1, by1),
                            _mat_point(form_gs["ctm"], bx0, by1),
                        ]
                        # The form BBox is a clip boundary.
                        form_gs["clip"] = gs["clip"] + (
                            (_polys_from_subpaths([corners]), False),)
                except Exception:
                    state["potential"] = True
                walk(
                    form_instructions,
                    form_resources if form_resources is not None
                    else resources,
                    stack + [{"oc": xobject_oc}],
                    form_stack + ((key,) if key is not None else ()),
                    depth + 1,
                    form_gs,
                )
            elif op in ("INLINE IMAGE", "EI"):
                # pikepdf yields the operator as "INLINE IMAGE"
                # (fix5 B2: the old op == "EI" branch was dead, so
                # inline-image covers/backgrounds were invisible
                # to the walk). Inline ImageMask samples are
                # modelled like XObject masks (fix6 major):
                # opaque strips, clear is inert, partial or
                # unprovable flag-keeps at 0.5 in the fill colour.
                rect = [pt(0, 0), pt(1, 0), pt(1, 1), pt(0, 1)]
                factor, color = 1.0, None
                try:
                    inline = operands[0] if operands else None
                    if inline is not None and bool(
                            getattr(inline, "image_mask", False)):
                        color = gs["fill"]
                        fraction = inline_mask_fraction(inline)
                        factor = (0.5 if fraction is None
                                  else 1.0 if fraction >= 0.999
                                  else 0.0 if fraction <= 0.001
                                  else 0.5)
                except Exception:
                    factor, color = 0.5, None
                record_fill(gs, _polys_from_subpaths([rect]), False,
                            color, gs["fill_alpha"] * factor,
                            "image", stack)
            elif op in ("Tj", "TJ", chr(39), chr(34)):
                parts: list[str] = []
                glyph_parts: list[str] = []
                remap_indices: list[int] = []
                flag_indices: list[int] = []
                offset = 0
                for operand in operands:
                    strings = []
                    if isinstance(operand, pikepdf.String):
                        strings = [operand]
                    elif isinstance(operand, pikepdf.Array):
                        strings = [
                            item for item in operand
                            if isinstance(item, pikepdf.String)]
                    for string in strings:
                        mapped, glyph, remap, flag = \
                            decode_shown_pair(string, resources, gs)
                        parts.append(mapped)
                        glyph_parts.append(glyph)
                        remap_indices.extend(
                            offset + index for index in remap)
                        flag_indices.extend(
                            offset + index for index in flag)
                        offset += len(mapped)
                text = "".join(parts)
                state["order"] += 1
                if text.strip():
                    hidden = oc_state(stack) != "on"
                    if hidden:
                        state["potential"] = True
                    entry = {
                        "text": text, "hidden_ocg": hidden,
                        "clip": gs["clip"], "order": state["order"],
                        # Colour/mode/alpha of this showing: a
                        # reprint resurrects covered text only
                        # when the reprint itself is visible
                        # (fix6 major).
                        "fill": gs["fill"], "stroke": gs["stroke"],
                        "fill_alpha": gs["fill_alpha"],
                        "stroke_alpha": gs["stroke_alpha"],
                        "render_mode": gs.get("render_mode", 0),
                        "blend": gs["blend"], "smask": gs["smask"],
                        # Effective size incl. Tm/CTM scale and
                        # Tz squeeze, for reprint visibility.
                        "font_size": (
                            gs.get("font_size", 0.0)
                            * gs.get("tm_scale", 1.0)
                            * (((gs["ctm"][0] ** 2
                                 + gs["ctm"][1] ** 2) ** 0.5
                                + (gs["ctm"][2] ** 2
                                   + gs["ctm"][3] ** 2) ** 0.5)
                               / 2.0)
                            * min(1.0, abs(gs.get("tz", 100.0))
                                  / 100.0)),
                        "glyph_text": "".join(glyph_parts),
                        "remap_indices": remap_indices,
                        "flag_indices": flag_indices,
                    }
                    for field_name in ("actual", "alt", "e"):
                        for level in reversed(stack):
                            if isinstance(level, dict) \
                                    and level.get(field_name):
                                entry[field_name] = level[field_name]
                                entry[field_name + "_id"] = \
                                    level.get(field_name + "_id")
                                break
                    if entry.get("actual_id") is not None:
                        state["shown_actual_ids"].add(entry["actual_id"])
                    for field_name in ("alt", "e"):
                        marked_id = entry.get(field_name + "_id")
                        if marked_id is not None:
                            if marked_id in state["shown_alt_ids"]:
                                entry.pop(field_name, None)
                            else:
                                state["shown_alt_ids"].add(marked_id)
                    shown.append(entry)

    pdf_page = doc._pdf.pages[page - 1]
    initial_gs = {
        "ctm": (1.0, 0.0, 0.0, 1.0, 0.0, 0.0), "clip": (),
        "fill": (0.0, 0.0, 0.0), "stroke": (0.0, 0.0, 0.0),
        "fill_cs": ("gray",), "stroke_cs": ("gray",),
        "fill_alpha": 1.0, "stroke_alpha": 1.0,
        "blend": "Normal", "smask": False,
        "line_width": 1.0, "dash": False, "render_mode": 0,
        "tm_scale": 1.0, "tz": 100.0,
        "font": None, "font_size": 0.0,
    }
    try:
        walk(parse(pdf_page), _page_resources(pdf_page), [], (), 0,
             initial_gs)
    except OpError:
        raise
    except Exception:
        state["complete"] = False
        state["potential"] = True
    result["complete"] = state["complete"]
    result["potential_hidden"] = state["potential"]
    return result


def _ocg_hidden_occurrences(
    doc: OpenDoc, page: int
) -> list[tuple[str, int]]:
    scan = _ocg_scan(doc, page)
    return [
        (entry["text"], index)
        for index, entry in enumerate(scan["shown"])
        if entry["hidden_ocg"]
    ]


def _pdf_page_lines(
    doc: OpenDoc, page: int, deadline: Deadline | None
) -> tuple[list[Line], list[dict[str, Any]]]:
    import pypdfium2.raw as raw

    geom = doc.geometry[page - 1]
    pdfium_page = doc._pdfium[page - 1]
    textpage = pdfium_page.get_textpage()
    try:
        count = textpage.count_chars()
        if count > MAX_CHARS_PER_PAGE:
            raise OpError(
                "resource_limit", "page text exceeds the per-page character cap"
            )
        lines: list[Line] = []
        current: list[Char] = []
        mode_cache: dict[int, int | None] = {}
        keepalive: list[Any] = []

        def flush() -> None:
            if current:
                lines.append(Line(page=page, chars=list(current)))
                current.clear()

        for i in range(count):
            if deadline is not None and i % 4096 == 0:
                deadline.check()
            code = raw.FPDFText_GetUnicode(textpage.raw, i)
            ch = chr(code) if code else ""
            if ch in ("\r", "\n"):
                flush()
                continue
            if not ch or ch == "\x00":
                continue
            left, bottom, right, top = textpage.get_charbox(i)
            # Render mode via the owning text object (None for
            # generated chars such as inserted spaces/newlines).
            mode: int | None = None
            try:
                obj = textpage.get_textobj(i)
            except Exception:
                obj = None
            if obj is not None:
                key = ctypes.cast(obj.raw, ctypes.c_void_p).value or 0
                if key not in mode_cache:
                    keepalive.append(obj)
                    try:
                        mode_cache[key] = int(
                            raw.FPDFTextObj_GetTextRenderMode(obj.raw)
                        )
                    except Exception:
                        mode_cache[key] = None
                mode = mode_cache[key]
            r = ctypes.c_uint()
            g = ctypes.c_uint()
            b = ctypes.c_uint()
            a = ctypes.c_uint()
            raw.FPDFText_GetFillColor(
                textpage.raw, i,
                ctypes.byref(r), ctypes.byref(g), ctypes.byref(b), ctypes.byref(a),
            )
            sr = ctypes.c_uint()
            sg = ctypes.c_uint()
            sb = ctypes.c_uint()
            sa = ctypes.c_uint()
            try:
                raw.FPDFText_GetStrokeColor(
                    textpage.raw, i,
                    ctypes.byref(sr), ctypes.byref(sg),
                    ctypes.byref(sb), ctypes.byref(sa),
                )
            except Exception:
                sr.value = sg.value = sb.value = 0
                sa.value = 255
            font_size = float(raw.FPDFText_GetFontSize(textpage.raw, i) or 0.0)
            # FPDFText_GetFontSize is the Tf size only: it ignores
            # the text matrix (Tm), the CTM (cm) and horizontal
            # scaling (Tz). A 12pt font under a 0.01 Tm is 0.12pt
            # on the page (hidden), an 8pt font under a 4x Tm is a
            # 32pt heading, and Tz 1 squeezes 12pt text to a 0.12pt
            # wide sliver. The per-char text matrix carries all
            # three: its c/d column is the vertical scale, a/b the
            # horizontal (Tz included). Effective size is what
            # heading detection and the sub-1pt hidden check mean.
            effective_size = font_size
            horizontal_size = font_size
            singular = False
            try:
                matrix = raw.FS_MATRIX()
                if raw.FPDFText_GetMatrix(textpage.raw, i, matrix):
                    v_scale = (matrix.c ** 2 + matrix.d ** 2) ** 0.5
                    h_scale = (matrix.a ** 2 + matrix.b ** 2) ** 0.5
                    effective_size = font_size * v_scale
                    horizontal_size = font_size * h_scale
                    # Singular/degenerate text matrix (1 1 1 1 Tm):
                    # both scales look healthy but the glyph axes
                    # are parallel, collapsing glyph area to a line.
                    # |det|/(h*v) is |sin| of the axis angle; a
                    # legit italic/rotated matrix keeps it near 1.
                    determinant = matrix.a * matrix.d - matrix.b * matrix.c
                    if h_scale <= 0 or v_scale <= 0 or (
                            abs(determinant) < 0.05 * h_scale * v_scale):
                        singular = True
            except Exception:
                pass
            cx0, cy0, cx1, cy1 = geom.cropbox
            channel: str | None = None
            channel_note = ""
            # Render modes: 0 fill, 1 stroke, 2 fill+stroke,
            # 3 invisible, 4 fill+clip, 5 stroke+clip,
            # 6 fill+stroke+clip, 7 clip-only (paints nothing).
            # Colour/alpha/clip/cover classification is deferred
            # to the paint-order phase below: near-white text is
            # hidden only against a light background, and clip /
            # cover geometry comes from the content walk.
            if right <= cx0 or left >= cx1 or top <= cy0 or bottom >= cy1:
                channel = "off_cropbox"
                channel_note = "text outside the visible CropBox"
            elif ch.strip() and mode in (3, 7):
                channel = "tr3_invisible"
                channel_note = "text render mode 3/7 paints nothing"
            elif ch.strip() and singular:
                channel = "tr3_invisible"
                channel_note = "singular text matrix collapses glyphs"
            elif ch.strip() and font_size > 0 and (
                    effective_size < 1.0 or horizontal_size < 1.0):
                channel = "tr3_invisible"
                channel_note = "effective font size below 1pt"
            if channel and not ch.strip():
                channel = None  # whitespace carries no hidden payload
                channel_note = ""
            ax, ay = _canonical_point(left, bottom, geom)
            bx, by = _canonical_point(right, top, geom)
            bbox = [
                min(ax, bx), min(ay, by), max(ax, bx), max(ay, by),
            ]
            current.append(
                Char(ch=ch, bbox=bbox, channel=channel,
                     font_size=effective_size,
                     pdf_bbox=(left, bottom, right, top),
                     fill_rgba=(r.value, g.value, b.value, a.value),
                     stroke_rgba=(sr.value, sg.value, sb.value, sa.value),
                     render_mode=mode, channel_note=channel_note)
            )
        flush()
    finally:
        textpage.close()
        pdfium_page.close()

    # Paint-order phase: align shown strings to the pdfium char
    # stream sequentially (whitespace-insensitive, encoding-folded)
    # and classify each aligned char against its clip layers,
    # later opaque fills/strokes (cover), and earlier fills
    # (background). Sequential consumption strips the occurrence
    # actually shown hidden; counting against lines misattributes
    # identical strings. Identical reprints pdfium deduplicates
    # to one instance are attributed to the visible copy (fix5
    # M3) instead of fail-closing the page.
    scan = _ocg_scan(doc, page, deadline)
    fills = scan["fills"]
    # Merge consecutive shown strings sharing one /ActualText
    # sequence: pdfium emits the substitution once for the whole
    # marked sequence, however many Tj operators it contains.
    shown: list[dict[str, Any]] = []
    for entry in scan["shown"]:
        if (shown and entry.get("actual_id") is not None
                and shown[-1].get("actual_id") == entry["actual_id"]):
            offset = len(shown[-1]["text"])
            shown[-1]["text"] += entry["text"]
            shown[-1]["glyph_text"] = shown[-1].get(
                "glyph_text", "") + entry.get("glyph_text", "")
            shown[-1]["remap_indices"] = shown[-1].get(
                "remap_indices", []) + [
                    offset + index
                    for index in entry.get("remap_indices", [])]
            shown[-1]["flag_indices"] = shown[-1].get(
                "flag_indices", []) + [
                    offset + index
                    for index in entry.get("flag_indices", [])]
        else:
            shown.append(dict(entry))

    partial_chars: dict[tuple[str, str], dict[int, Char]] = {}
    partial_extra: dict[tuple[str, str], int] = {}

    def add_partial(channel: str, note: str, chars: Any = (),
                    extra: int = 0) -> None:
        key = (channel, note)
        bucket = partial_chars.setdefault(key, {})
        for char in chars:
            bucket[id(char)] = char
        if extra:
            partial_extra[key] = partial_extra.get(key, 0) + extra

    for marked in scan.get("marked_findings", []):
        kind = {"actual": "/ActualText", "alt": "/Alt",
                "e": "/E"}.get(marked["kind"], marked["kind"])
        add_partial(
            "tr3_invisible",
            f"{kind} marked content with no shown glyphs; "
            "substitution text flagged, not extracted",
            extra=len(marked["text"]))

    # Spatial pruning (fix5 M1): grid-index fills by bbox so a
    # char only tests fills that can overlap it; page-sized
    # fills are always candidates.
    fill_grid: dict[tuple[int, int], list[dict]] = {}
    huge_fills: list[dict] = []
    if len(fills) > 200:
        for fill in fills:
            fx0, fy0, fx1, fy1 = fill["bbox"]
            if fx1 - fx0 > 1024 or fy1 - fy0 > 1024:
                huge_fills.append(fill)
                continue
            for gx in range(int(fx0 // 128), int(fx1 // 128) + 1):
                for gy in range(int(fy0 // 128), int(fy1 // 128) + 1):
                    fill_grid.setdefault((gx, gy), []).append(fill)

    def candidates_for(bbox: tuple) -> list:
        if not fills:
            return []
        if not fill_grid and not huge_fills:
            return [
                f for f in fills
                if f["bbox"][2] >= bbox[0] and f["bbox"][0] <= bbox[2]
                and f["bbox"][3] >= bbox[1] and f["bbox"][1] <= bbox[3]
            ]
        seen: dict[int, dict] = {id(f): f for f in huge_fills}
        for gx in range(int(bbox[0] // 128), int(bbox[2] // 128) + 1):
            for gy in range(int(bbox[1] // 128),
                            int(bbox[3] // 128) + 1):
                for fill in fill_grid.get((gx, gy), []):
                    seen[id(fill)] = fill
        return sorted(
            (f for f in seen.values()
             if f["bbox"][2] >= bbox[0] and f["bbox"][0] <= bbox[2]
             and f["bbox"][3] >= bbox[1] and f["bbox"][1] <= bbox[3]),
            key=lambda f: f["order"])

    test_counter = [0]

    def fill_contains(fill: dict, x: float, y: float) -> bool:
        test_counter[0] += 1
        if deadline is not None and test_counter[0] % 8192 == 0:
            deadline.check()
        bbox = fill["bbox"]
        return (
            bbox[0] <= x <= bbox[2] and bbox[1] <= y <= bbox[3]
            and _point_in_polys(x, y, fill["polys"], fill["even_odd"])
            and _in_clip_layers(x, y, fill["clip"])
        )

    def sample_steps(count: int) -> int:
        return 7 if count <= 24 else 3 if count <= 128 else 1

    def background_at(candidates: list, order: int,
                      cx: float, cy: float) -> tuple:
        """Composited background before paint ``order`` at a point.

        Earlier fills covering the point composite over the
        default white page in paint order; strokes are never
        background. Returns (rgb, unknown_solid,
        unknown_unresolved): a solid fill of unknown colour
        (image/pattern/shading) and an unresolved-OC fill that
        might or might not paint.
        """
        background = (1.0, 1.0, 1.0)
        unknown_solid = False
        unknown_unresolved = False
        for fill in candidates:
            if fill["order"] >= order:
                continue
            if fill["kind"] == "stroke":
                continue  # ruling bands are not background
            if not fill_contains(fill, cx, cy):
                continue
            if fill["oc"] == "unresolved":
                unknown_unresolved = True
                continue
            if fill["color"] is None:
                if fill["alpha"] >= 0.5:
                    unknown_solid = True
                elif fill["alpha"] > 0.05:
                    unknown_unresolved = True
                continue
            alpha = min(1.0, max(0.0, fill["alpha"]))
            blend = fill.get("blend", "Normal")
            color = fill["color"]
            if blend == "Multiply":
                blended = tuple(
                    background[i] * color[i] for i in range(3))
            elif blend == "Screen":
                blended = tuple(
                    1 - (1 - background[i]) * (1 - color[i])
                    for i in range(3))
            elif blend == "Darken":
                blended = tuple(
                    min(background[i], color[i]) for i in range(3))
            elif blend == "Lighten":
                blended = tuple(
                    max(background[i], color[i]) for i in range(3))
            elif blend in ("Normal", "Compatible", ""):
                blended = color
            else:
                if alpha >= 0.5:
                    unknown_solid = True
                continue
            background = tuple(
                alpha * blended[i] + (1 - alpha) * background[i]
                for i in range(3))
            if alpha >= 0.9 and blend in ("Normal", "Compatible", ""):
                unknown_solid = False
                unknown_unresolved = False
        return background, unknown_solid, unknown_unresolved

    def entry_visible(entry: dict, char: Char,
                      candidates: list) -> bool:
        """Is this showing itself visible at the char position?

        Used for reprint resurrection (fix6 major): a white-on-
        white or render-mode-3 re-show must not resurrect text
        an earlier cover hid, while a white reprint on the black
        cover rect is genuinely visible. Colour/mode/alpha come
        from the shown entry, background from paint order before
        the reprint. Blend mode is part of visibility (fix7
        item 5): white under Multiply on a black cover paints
        black, and black under Screen on white paints white --
        both are invisible re-shows and must not resurrect the
        covered text under a false "visible copy kept" note.
        Unprovable colour (pattern/soft mask) or an unmodelled
        blend mode does not resurrect.
        """
        mode = entry.get("render_mode", 0)
        if mode in (3, 7) or entry.get("smask"):
            return False
        if 0 < entry.get("font_size", 0) < 1.0:
            return False
        channels = []
        if mode in (0, 2, 4, 6):
            channels.append((entry.get("fill"),
                             entry.get("fill_alpha", 1.0)))
        if mode in (1, 2, 5, 6):
            channels.append((entry.get("stroke"),
                             entry.get("stroke_alpha", 1.0)))
        bbox = char.pdf_bbox or (0.0, 0.0, 0.0, 0.0)
        background, unknown_solid, unknown_unresolved = \
            background_at(candidates, entry["order"],
                          (bbox[0] + bbox[2]) / 2,
                          (bbox[1] + bbox[3]) / 2)
        blend = entry.get("blend", "Normal")
        for color, alpha in channels:
            if color is None or alpha < 0.05:
                continue
            alpha = min(1.0, max(0.0, alpha))
            if blend == "Multiply":
                blended = tuple(
                    background[i] * color[i] for i in range(3))
            elif blend == "Screen":
                blended = tuple(
                    1 - (1 - background[i]) * (1 - color[i])
                    for i in range(3))
            elif blend == "Darken":
                blended = tuple(
                    min(background[i], color[i]) for i in range(3))
            elif blend == "Lighten":
                blended = tuple(
                    max(background[i], color[i]) for i in range(3))
            elif blend == "Difference":
                blended = tuple(
                    abs(background[i] - color[i]) for i in range(3))
            elif blend in ("Normal", "Compatible", ""):
                blended = color
            else:
                # Unmodelled blend (Overlay, Hue, ...): the
                # painted result is unprovable, so this channel
                # cannot prove the reprint visible.
                continue
            effective = tuple(
                alpha * blended[i] + (1 - alpha) * background[i]
                for i in range(3))
            if _contrast(effective, background) >= 1.45:
                return True
            if unknown_solid and not unknown_unresolved \
                    and blend in ("Normal", "Compatible", "") \
                    and _luminance(color) > 0.5:
                return True  # light text over unknown solid
        return False

    def classify_paint(char: Char, entry: Any,
                       candidates: list) -> None:
        if char.channel is not None or not char.ch.strip():
            return
        bbox = char.pdf_bbox or (0.0, 0.0, 0.0, 0.0)
        if entry is not None and entry["clip"]:
            visible = _sample_fraction(
                bbox,
                lambda x, y: _in_clip_layers(x, y, entry["clip"]),
                steps=sample_steps(len(entry["clip"]) * 8))
            if visible <= 0.5:
                # Fully clipped, or majority clipped: strip.
                char.channel = "off_cropbox"
                char.channel_note = (
                    "text clipped away by the active clip path "
                    "(reported as off_cropbox; the frozen channel "
                    "enum has no clip value)")
                return
            if visible < 0.9:
                add_partial(
                    "off_cropbox",
                    "text partially clipped by the clip path; "
                    "majority visible, kept and flagged", [char])
        if entry is not None and candidates:
            later = [
                f for f in candidates
                if f["order"] > entry["order"]
                and f["bbox"][2] >= bbox[0] and f["bbox"][0] <= bbox[2]
                and f["bbox"][3] >= bbox[1] and f["bbox"][1] <= bbox[3]
            ]
            opaque = [f for f in later if f["opaque"]]
            if opaque:
                covered = _sample_fraction(
                    bbox,
                    lambda x, y: any(
                        fill_contains(f, x, y) for f in opaque),
                    steps=sample_steps(len(opaque)))
                if covered >= 0.9:
                    char.channel = "tr3_invisible"
                    char.channel_note = (
                        "text covered by a later opaque fill/image/"
                        "stroke (reported as tr3_invisible; the "
                        "frozen channel enum has no cover value)")
                    return
                # A single thin stroke through/above/below
                # glyphs (strikethrough, underline, table rule)
                # is typography, not a cover event: below half
                # coverage by thin strokes alone it neither
                # strips nor flags (fix6 B1). But a partial
                # hatch -- at least three thin strokes together
                # covering at least a quarter of the glyph bbox
                # (4x 1.9pt at 3pt pitch, 12x 0.5pt at 1pt pitch
                # over 12pt text) -- is a cover event even below
                # half coverage, and flag-keeps (fix7 item 3).
                # One/two strokes (strike+underline, grid borders
                # at cell edges, ruled lines) stay unflagged:
                # they cannot reach three contributing strokes
                # at >=25% coverage.
                thin = [
                    f for f in opaque
                    if f["kind"] == "stroke"
                    and f.get("stroke_width", 0) < 2.5
                ]
                thin_strokes_only = len(thin) == len(opaque)
                if covered >= 0.25 and not (
                        thin_strokes_only and covered < 0.5):
                    add_partial(
                        "tr3_invisible",
                        "text partially covered by a later "
                        "opaque fill; kept and flagged", [char])
                elif thin_strokes_only and len(thin) >= 3:
                    # Finer union sample than the 7x7 cover
                    # sample: 0.5pt bands alias against it and
                    # can read below 25% while truly covering
                    # half the bbox. Count distinct contributing
                    # strokes and union hits together, stopping
                    # once the hatch verdict is decided either
                    # way.
                    contributors: set[int] = set()
                    steps = 15
                    total = steps * steps
                    hits = 0
                    seen = 0
                    x0, y0, x1, y1 = bbox
                    for j in range(steps):
                        y = y0 + (j + 0.5) * (y1 - y0) / steps
                        for i in range(steps):
                            x = x0 + (i + 0.5) * (x1 - x0) / steps
                            seen += 1
                            hit = False
                            for fill in thin:
                                if fill_contains(fill, x, y):
                                    hit = True
                                    contributors.add(id(fill))
                            if hit:
                                hits += 1
                            if len(contributors) >= 3 and \
                                    hits >= 0.25 * total:
                                break
                            if hits + (total - seen) < \
                                    0.25 * total:
                                break
                        if len(contributors) >= 3 and \
                                hits >= 0.25 * total:
                            break
                        if hits + (total - seen) < 0.25 * total:
                            break
                    if len(contributors) >= 3 and \
                            hits >= 0.25 * total:
                        add_partial(
                            "tr3_invisible",
                            "text partially covered by stacked "
                            "thin strokes (hatch); kept and "
                            "flagged", [char])
            translucent = [
                f for f in later
                if not f["opaque"] and f.get("strength", 0) >= 0.25
            ]
            if translucent:
                covered = _sample_fraction(
                    bbox,
                    lambda x, y: any(
                        fill_contains(f, x, y) for f in translucent),
                    steps=sample_steps(len(translucent)))
                if covered >= 0.5:
                    add_partial(
                        "tr3_invisible",
                        "text under a later translucent fill; "
                        "kept and flagged", [char])
        # Background: composite earlier fills covering the char
        # centre over the default white page, in paint order.
        # A shaded header row / highlight / watermark behind the
        # text is background; a dark band makes white text
        # visible, white-on-white (or near-white, or any colour
        # matching its background) is hidden. Contrast below
        # 1.45 against the composited background strips (0.94
        # gray on white is ~1.24); 1.45-2.0 keeps but flags
        # low contrast (0.80 gray on white is ~1.61).
        if entry is not None and candidates:
            background, unknown_solid, unknown_unresolved = \
                background_at(candidates, entry["order"],
                              (bbox[0] + bbox[2]) / 2,
                              (bbox[1] + bbox[3]) / 2)
        else:
            background = (1.0, 1.0, 1.0)
            unknown_solid = unknown_unresolved = False
        mode = char.render_mode
        fill_paints = mode is None or mode in (0, 2, 4, 6)
        stroke_paints = mode in (1, 2, 5, 6)
        channels = []
        if fill_paints:
            channels.append(char.fill_rgba)
        if stroke_paints:
            channels.append(char.stroke_rgba)
        if not channels:
            channels = [char.fill_rgba]
        best_contrast = 0.0
        for rgba in channels:
            alpha = rgba[3] / 255.0
            if alpha < 0.05:
                continue
            effective = tuple(
                alpha * (rgba[i] / 255.0)
                + (1 - alpha) * background[i] for i in range(3))
            best_contrast = max(
                best_contrast, _contrast(effective, background))
        if best_contrast >= 1.45:
            if best_contrast < 2.0 and not unknown_solid:
                add_partial(
                    "white_on_white",
                    "low-contrast text kept and flagged "
                    "(contrast 1.45-2.0 against its background)",
                    [char])
            return  # a painting channel is visibly distinct
        # No painting channel is visible against the background.
        if all(rgba[3] < 13 for rgba in channels):
            char.channel = "tr3_invisible"
            char.channel_note = "text alpha below 0.05"
        elif unknown_solid and not unknown_unresolved:
            # Solid fill of unknown colour behind light text
            # (image/pattern/shading/spot colour we cannot
            # resolve): keep and flag rather than strip a legit
            # white-on-photo header (fix5 M5). No fill at all
            # still strips as white-on-white below.
            add_partial(
                "white_on_white",
                "light text over a solid background of unknown "
                "colour (image/pattern/shading); kept and flagged",
                [char])
        elif unknown_solid or unknown_unresolved:
            char.channel = "white_on_white"
            char.channel_note = (
                "light text over a background that cannot be "
                "proven dark (unresolved optional content)")
        elif _luminance(background) > 0.5:
            char.channel = "white_on_white"
            char.channel_note = (
                "near-white text on a light background")
        else:
            char.channel = "tr3_invisible"
            char.channel_note = (
                "text colour matches its dark background")

    _FOLD_MAP = {
        "\u201c": '"', "\u201d": '"', "\u201e": '"',
        "\u00ab": '"', "\u00bb": '"', "\u2039": '"',
        "\u203a": '"', "\u2018": "'", "\u2019": "'",
        "\u201a": "'", "\u0060": "'", "\u00b4": "'",
        "\u2013": "-", "\u2014": "-", "\u2015": "-",
        "\u2212": "-", "\u00ad": "", "\u2022": "*",
        "\u00b7": "*", "\u2219": "*", "\u2027": "*",
        "\u00a0": "", "\u200b": "", "\ufeff": "",
    }

    def fold(text: str) -> str:
        """Alignment fold: encoding/punctuation equivalence.

        WinAnsi vs PDFDocEncoding punctuation (euro, bullet,
        curly quotes, en dash), ligatures and diacritic
        composition must not make a shown string unplaceable
        (fix5 B5); folding both sides the same way keeps the
        needle match honest without loosening identity.
        """
        out = []
        for ch in text:
            if ch.isspace():
                continue
            if 0x80 <= ord(ch) <= 0x9F:
                # Raw WinAnsi byte surfacing as a C1 control on
                # one side and as bullet/euro/quote on the other
                # (no-encoding font, fix6 B2): fold through
                # cp1252 so the needle can align.
                ch = bytes([ord(ch)]).decode("cp1252", "replace")
            decomposed = unicodedata.normalize("NFKD", ch)
            for part in decomposed:
                if unicodedata.combining(part):
                    continue
                out.append(_FOLD_MAP.get(part, part))
        return "".join(out)

    flat = [
        char for line in lines for char in line.chars
        if not char.ch.isspace()
    ]
    norm_parts = [fold(char.ch) for char in flat]
    normalized = "".join(norm_parts)
    norm_start: list[int] = []
    offset = 0
    for part in norm_parts:
        norm_start.append(offset)
        offset += len(part)
    cursor_char = 0
    cursor_norm = 0
    marked = 0
    unplaced_hidden = 0
    visible_unplaced = False
    aligned: set[int] = set()
    history: list[dict[str, Any]] = []
    aligned_entries: list[dict[str, Any]] = []
    # Cover potential for the unplaced-string fail-close: any
    # later non-stroke fill, a thick stroke, or a cluster of
    # overlapping thin strokes (stacked hatch, fix6 B1). Lone
    # thin table rules are not cover potential -- recording
    # them as fills must not make every ruled page fail-close
    # on an alignment gap.
    potential_orders = [
        f["order"] for f in fills
        if f["kind"] != "stroke" or f.get("stroke_width", 0) >= 2.5
    ]
    thin_strokes = [
        f for f in fills
        if f["kind"] == "stroke" and f["opaque"]
        and f.get("stroke_width", 0) < 2.5
    ]
    if len(thin_strokes) > 2000:
        potential_orders.extend(f["order"] for f in thin_strokes)
    else:
        for i, first in enumerate(thin_strokes):
            neighbours = 0
            fx0, fy0, fx1, fy1 = first["bbox"]
            first_area = max(1.0, (fx1 - fx0) * (fy1 - fy0))
            for second in thin_strokes[i + 1:]:
                sx0, sy0, sx1, sy1 = second["bbox"]
                overlap = (
                    max(0.0, min(fx1, sx1) - max(fx0, sx0))
                    * max(0.0, min(fy1, sy1) - max(fy0, sy0)))
                second_area = max(
                    1.0, (sx1 - sx0) * (sy1 - sy0))
                if overlap >= 0.25 * min(first_area, second_area):
                    neighbours += 1
                    if neighbours >= 3:
                        potential_orders.append(first["order"])
                        potential_orders.append(second["order"])
                        break
    max_fill_order = max(potential_orders, default=0)
    any_potential = any(
        entry["hidden_ocg"] or entry["clip"]
        or max_fill_order > entry["order"]
        for entry in shown
    )

    def find_needle(needle: str) -> Any:
        """Locate needle at/after the cursor; return (chars, end)."""
        search_from = cursor_norm
        while True:
            pos = normalized.find(needle, search_from)
            if pos < 0:
                return None
            char_index = bisect.bisect_right(norm_start, pos) - 1
            if char_index < 0:
                char_index = 0
            if char_index >= cursor_char:
                end_pos = pos + len(needle)
                char_end = bisect.bisect_left(norm_start, end_pos)
                if char_end <= char_index:
                    char_end = char_index + 1
                return flat[char_index:char_end], char_end, end_pos
            search_from = pos + 1

    def entry_candidates(chars: list) -> list:
        boxes = [c.pdf_bbox for c in chars if c.pdf_bbox]
        if not boxes or not fills:
            return []
        return candidates_for((
            min(b[0] for b in boxes), min(b[1] for b in boxes),
            max(b[2] for b in boxes), max(b[3] for b in boxes)))

    def classify_chars(chars: list, entry: dict) -> None:
        candidates = entry_candidates(chars)
        for index, char in enumerate(chars):
            if deadline is not None and index % 128 == 0:
                deadline.check()
            classify_paint(char, entry, candidates)

    def flag_actual(chars: list) -> None:
        """Flag /ActualText, even when shown glyphs are stripped.

        White-shown glyphs under an /ActualText substitution
        strip as white-on-white; the partial finding alone would
        reconcile away and the substitution would be silent
        (fix6 major). Stripped chars carry the mechanism in
        their own note too.
        """
        add_partial(
            "tr3_invisible",
            "/ActualText substitution differs from shown "
            "glyphs; shown text returned, substitution "
            "flagged and not extracted", chars)
        for char in chars:
            if char.channel and "ActualText" not in char.channel_note:
                char.channel_note += (
                    "; /ActualText substitution also flagged, "
                    "not extracted")

    def flag_expansions(entry: dict, chars: list,
                        glyph_needle: str) -> None:
        for field_name, label in (("alt", "/Alt"), ("e", "/E")):
            expansion = entry.get(field_name)
            if expansion and fold(expansion) != glyph_needle:
                # /Alt and /E do not reach pdfium extraction
                # (verified), but the expansion is a hidden
                # channel and is flagged (fix5 B4), including
                # when nested around an /ActualText sequence
                # (fix6 major).
                add_partial(
                    "tr3_invisible",
                    f"{label} expansion differs from shown "
                    "glyphs; flagged, not extracted",
                    extra=len(expansion))

    def remap_targets(entry: dict, chars: list,
                      indices: list) -> list:
        """Aligned chars for remap/flag positions in entry text."""
        text = entry["text"]
        ordinals: dict[int, int] = {}
        ordinal = 0
        for index, char in enumerate(text):
            if not char.isspace():
                ordinals[index] = ordinal
                ordinal += 1
        if len(chars) == ordinal:
            return [chars[ordinals[index]] for index in indices
                    if index in ordinals]
        return list(chars)

    def strip_remapped(entry: dict, chars: list) -> None:
        """Strip ToUnicode-remapped chars, keep the rest (fix6 B3).

        Only the remapped positions strip when they correspond
        1:1 to aligned chars; uncertain correspondence strips
        the whole run rather than presenting remapped text.
        """
        indices = entry.get("remap_indices") or []
        if not indices:
            return
        for char in remap_targets(entry, chars, indices):
            if char.channel is None:
                char.channel = "tr3_invisible"
                char.channel_note = (
                    "ToUnicode mapping disagrees with the glyph "
                    "encoding (alphabetic remap); remapped text "
                    "stripped and flagged")
            elif "ToUnicode" not in char.channel_note:
                char.channel_note += (
                    "; ToUnicode alphabetic remap also flagged")

    def flag_remapped(entry: dict, chars: list) -> None:
        """Flag-keep alpha glyphs mapped to non-alpha (fix7 1).

        The extracted digits/symbols stay in the output (legit
        symbol fonts extract exactly that); the finding says
        the ToUnicode text is not what the glyphs show. Chars
        already stripped by another mechanism carry the
        mechanism in their own note instead.
        """
        indices = entry.get("flag_indices") or []
        if not indices:
            return
        targets = remap_targets(entry, chars, indices)
        add_partial(
            "tr3_invisible",
            "ToUnicode mapping disagrees with the glyph "
            "encoding (alphabetic glyph mapped to "
            "non-alphabetic text); kept and flagged", targets)
        for char in targets:
            if char.channel is not None \
                    and "ToUnicode" not in char.channel_note:
                char.channel_note += (
                    "; ToUnicode non-alphabetic remap also flagged")

    for entry in shown:
        if deadline is not None:
            deadline.check()
        glyph_needle = fold(entry["text"])
        if not glyph_needle:
            continue
        actual = entry.get("actual")
        if actual and fold(actual) != glyph_needle:
            # /ActualText substitution (fix5 B4): pdfium emits
            # the substitution, not the shown glyphs. Align on
            # the substitution, classify those chars, then
            # rewrite them to the shown glyph text so the
            # substitution never reaches extraction; flag it.
            found = find_needle(fold(actual))
            if found is not None:
                chars, char_end, end_pos = found
                aligned.update(id(char) for char in chars)
                if entry["hidden_ocg"]:
                    for char in chars:
                        if char.channel is None:
                            char.channel = "hidden_ocg"
                            char.channel_note = (
                                "text in an optional-content group "
                                "that is OFF or hidden at normal zoom")
                        marked += 1
                else:
                    classify_chars(chars, entry)
                glyph_text = entry.get("glyph_text") or entry["text"]
                for index, char in enumerate(chars):
                    char.ch = glyph_text if index == 0 else ""
                flag_actual(chars)
                flag_expansions(entry, chars, glyph_needle)
                if entry.get("remap_indices"):
                    add_partial(
                        "tr3_invisible",
                        "ToUnicode mapping disagrees with the glyph "
                        "encoding (alphabetic remap); glyph text "
                        "returned, remap flagged", chars)
                if entry.get("flag_indices"):
                    add_partial(
                        "tr3_invisible",
                        "ToUnicode mapping disagrees with the glyph "
                        "encoding (alphabetic glyph mapped to "
                        "non-alphabetic text); glyph text "
                        "returned, remap flagged", chars)
                history.append({"needle": glyph_needle, "chars": chars,
                                "entry": entry})
                aligned_entries.append(
                    {"entry": entry, "chars": chars,
                     "needle": glyph_needle})
                cursor_char, cursor_norm = char_end, end_pos
                continue
            # pdfium did not substitute here: fall through to the
            # glyph needle and flag the difference if it places.
        found = find_needle(glyph_needle)
        remap_fallback = False
        if found is None and (entry.get("remap_indices")
                              or entry.get("flag_indices")):
            # pdfium extracted the glyph-consistent text despite
            # the remapping ToUnicode: align on that and flag
            # the remap without stripping honest glyphs.
            glyph_text = entry.get("glyph_text") or ""
            if glyph_text and fold(glyph_text) != glyph_needle:
                found = find_needle(fold(glyph_text))
                remap_fallback = found is not None
        if found is None:
            prior = next(
                (item for item in reversed(history)
                 if item["needle"] == glyph_needle), None)
            if prior is not None:
                # Identical reprint pdfium deduplicated to the
                # first instance (fix5 M3): the visible copy on
                # top satisfies extraction. Resurrect chars the
                # first instance lost to cover/clip/OCG unless
                # the reprint itself is covered/clipped or itself
                # invisible (white-on-white, render mode 3/7,
                # alpha, sub-1pt: fix6 major -- an invisible
                # re-show resurrecting covered text leaked it
                # under a false "visible copy kept" note); flag
                # the cover event instead of fail-closing.
                chars = prior["chars"]
                if entry["hidden_ocg"]:
                    add_partial(
                        "hidden_ocg",
                        "hidden duplicate of visible text at the "
                        "same position; visible copy kept and "
                        "flagged", chars)
                    continue
                candidates = entry_candidates(chars)
                opaque_later = [
                    f for f in candidates
                    if f["opaque"] and f["order"] > entry["order"]
                ]
                resurrected = []
                invisible_kept = []
                for char in chars:
                    visible = entry_visible(entry, char, candidates)
                    if char.channel is None:
                        if visible:
                            resurrected.append(char)
                        else:
                            invisible_kept.append(char)
                        continue
                    note = char.channel_note or ""
                    if not any(word in note for word in (
                            "covered", "clipped", "optional-content",
                            "near-white", "matches its dark",
                            "render mode", "alpha below",
                            "singular", "below 1pt")):
                        continue
                    if not visible:
                        if "re-shown copy is itself invisible" \
                                not in note:
                            char.channel_note = note + (
                                "; identical re-shown copy is "
                                "itself invisible, so the text "
                                "remains stripped")
                        continue
                    bbox = char.pdf_bbox or (0.0, 0.0, 0.0, 0.0)
                    if entry["clip"] and _sample_fraction(
                            bbox,
                            lambda x, y: _in_clip_layers(
                                x, y, entry["clip"])) <= 0.5:
                        continue
                    if opaque_later and _sample_fraction(
                            bbox,
                            lambda x, y: any(
                                fill_contains(f, x, y)
                                for f in opaque_later),
                            steps=sample_steps(len(opaque_later))) >= 0.9:
                        continue
                    char.channel = None
                    char.channel_note = ""
                    resurrected.append(char)
                if invisible_kept:
                    add_partial(
                        "tr3_invisible",
                        "invisible duplicate of visible text at "
                        "the same position; visible copy kept and "
                        "flagged", invisible_kept)
                if resurrected:
                    add_partial(
                        "tr3_invisible",
                        "identical text re-shown over an earlier "
                        "instance; visible copy kept and the "
                        "cover/reprint event flagged", resurrected)
                    strip_remapped(entry, chars)
                    flag_remapped(entry, chars)
                    aligned_entries.append(
                        {"entry": entry, "chars": chars,
                         "needle": glyph_needle})
                continue
            if entry["hidden_ocg"]:
                unplaced_hidden += len(glyph_needle)
            elif any_potential:
                # A visible string we cannot place makes the
                # sequential alignment unreliable for the
                # identical hidden strings after it.
                visible_unplaced = True
            continue
        chars, char_end, end_pos = found
        aligned.update(id(char) for char in chars)
        if entry["hidden_ocg"]:
            for char in chars:
                if char.channel is None:
                    char.channel = "hidden_ocg"
                    char.channel_note = (
                        "text in an optional-content group that "
                        "is OFF or hidden at normal zoom")
                marked += 1
        else:
            classify_chars(chars, entry)
            if actual and fold(actual) != glyph_needle:
                flag_actual(chars)
            flag_expansions(entry, chars, glyph_needle)
            if remap_fallback:
                add_partial(
                    "tr3_invisible",
                    "ToUnicode mapping disagrees with the glyph "
                    "encoding (alphabetic remap); glyph text "
                    "returned, remap flagged", chars)
            else:
                strip_remapped(entry, chars)
                flag_remapped(entry, chars)
        history.append({"needle": glyph_needle, "chars": chars,
                        "entry": entry})
        aligned_entries.append(
            {"entry": entry, "chars": chars, "needle": glyph_needle})
        cursor_char, cursor_norm = char_end, end_pos
    # Chars no shown string accounted for (annotation appearance
    # text, alignment gaps) still get the default-background
    # colour/alpha decision: white-on-white must not leak just
    # because the walk could not place the string.
    for index, char in enumerate(flat):
        if deadline is not None and index % 4096 == 0:
            deadline.check()
        if id(char) not in aligned:
            classify_paint(char, None, [])

    # Text-over-text cover (fix5 B3, fix6 major): large opaque
    # glyphs painted after earlier text, whose bbox covers >=90%
    # of an earlier char, hide it (72pt XXXXXX over 12pt secret)
    # when >=24pt and >=2.5x the earlier font. Below that strip
    # threshold (23-29pt over 12pt, ratio <2.5) the cover was
    # silent: later glyphs >=18pt and >=1.5x overlapping >=50%
    # of an earlier char/entry now flag-keep it. Same-size
    # double-strike (bold-fake, offset <1pt) and diacritic
    # composition have font ratio ~1 and never cover or flag;
    # light watermark glyphs (luminance > 0.6) do not either.
    covers = []
    for item in aligned_entries:
        chars = [c for c in item["chars"]
                 if c.channel is None and c.pdf_bbox]
        if not chars:
            continue
        font_size = max(c.font_size for c in chars)
        if font_size < 18:
            continue
        dark = [
            c for c in chars
            if c.fill_rgba[3] >= 204
            and _luminance(tuple(v / 255.0 for v in c.fill_rgba[:3])) <= 0.6
        ]
        if len(dark) < len(chars) / 2:
            continue
        boxes = [c.pdf_bbox for c in chars]
        covers.append({
            "order": item["entry"]["order"], "needle": item["needle"],
            "font_size": font_size,
            "bbox": (min(b[0] for b in boxes), min(b[1] for b in boxes),
                     max(b[2] for b in boxes), max(b[3] for b in boxes)),
        })
    if covers:
        checked = 0
        for item in aligned_entries:
            entry_boxes = [c.pdf_bbox for c in item["chars"]
                           if c.pdf_bbox]
            entry_bbox = None
            if entry_boxes:
                entry_bbox = (
                    min(b[0] for b in entry_boxes),
                    min(b[1] for b in entry_boxes),
                    max(b[2] for b in entry_boxes),
                    max(b[3] for b in entry_boxes))
            for char in item["chars"]:
                if char.channel is not None or not char.pdf_bbox:
                    continue
                checked += 1
                if deadline is not None and checked % 4096 == 0:
                    deadline.check()
                x0, y0, x1, y1 = char.pdf_bbox
                area = max(0.0, x1 - x0) * max(0.0, y1 - y0)
                if area <= 0 or char.font_size <= 0:
                    continue
                for cover in covers:
                    if cover["order"] <= item["entry"]["order"]:
                        continue
                    if cover["needle"] == item["needle"]:
                        continue
                    ratio = cover["font_size"] / char.font_size
                    if ratio < 1.5:
                        continue
                    cx0, cy0, cx1, cy1 = cover["bbox"]
                    if cx1 < x0 or cx0 > x1 or cy1 < y0 or cy0 > y1:
                        continue
                    overlap = (
                        max(0.0, min(x1, cx1) - max(x0, cx0))
                        * max(0.0, min(y1, cy1) - max(y0, cy0)))
                    entry_overlap_frac = 0.0
                    if entry_bbox is not None:
                        ex0, ey0, ex1, ey1 = entry_bbox
                        entry_area = ((ex1 - ex0) * (ey1 - ey0))
                        entry_overlap = (
                            max(0.0, min(ex1, cx1) - max(ex0, cx0))
                            * max(0.0, min(ey1, cy1) - max(ey0, cy0)))
                        if entry_area > 0:
                            entry_overlap_frac = \
                                entry_overlap / entry_area
                    if (cover["font_size"] >= 24 and ratio >= 2.5
                            and (overlap >= 0.9 * area
                                 or entry_overlap_frac >= 0.9)):
                        char.channel = "tr3_invisible"
                        char.channel_note = (
                            "text covered by later large glyphs "
                            "(reported as tr3_invisible; the frozen "
                            "channel enum has no cover value)")
                        break
                    if overlap >= 0.5 * area \
                            or entry_overlap_frac >= 0.5:
                        add_partial(
                            "tr3_invisible",
                            "text under later larger glyphs below "
                            "the cover-strip threshold; kept and "
                            "flagged", [char])

    fail_closed = (
        (not scan["complete"] and scan["potential_hidden"])
        or unplaced_hidden > 0 or visible_unplaced
    )
    if fail_closed:
        doc._fail_closed_pages.add(page)
        # Attribution could not account for all hidden text
        # (form cycle/depth, unparseable stream, unresolved OC
        # marker, unalignable strings). Strip the whole page
        # rather than leak hidden text under a finding that
        # falsely claims it was stripped.
        for line in lines:
            for char in line.chars:
                if char.channel is None and char.ch.strip():
                    char.channel = "hidden_ocg"
                    char.channel_note = (
                        "optional-content attribution incomplete; "
                        "page text stripped fail-closed")
                    marked += 1
    counts: dict[tuple[str, str], int] = {}
    for line in lines:
        for char in line.chars:
            if char.channel and char.ch.strip():
                note = char.channel_note or (
                    f"hidden text channel {char.channel}")
                key = (char.channel, note)
                counts[key] = counts.get(key, 0) + 1
    findings = [
        {
            "channel": channel,
            "page": page,
            "char_count": n,
            "note": note[:256],
        }
        for (channel, note), n in sorted(counts.items())
    ]
    # Partial findings reconcile against the final char state:
    # a partially clipped/covered char later stripped by another
    # mechanism (or the fail-closed sweep) is not "kept", so its
    # stripped:false finding must not survive (fix5 minor).
    for (channel, note), bucket in sorted(partial_chars.items()):
        kept = sum(1 for char in bucket.values()
                   if char.channel is None)
        total = kept + partial_extra.get((channel, note), 0)
        if total > 0:
            findings.append({
                "channel": channel,
                "page": page,
                "char_count": total,
                "note": note[:256],
                "stripped": False,
                "_keep_stripped": True,
            })
    for (channel, note), extra in sorted(partial_extra.items()):
        if (channel, note) not in partial_chars and extra > 0:
            findings.append({
                "channel": channel,
                "page": page,
                "char_count": extra,
                "note": note[:256],
                "stripped": False,
                "_keep_stripped": True,
            })
    return lines, findings

# --- document_inspect --------------------------------------------------

def _page_kind(geom: PageGeom, visible_chars: int, has_hidden: bool) -> str:
    if visible_chars > 0 and geom.image_count > 0:
        return "hybrid"
    if visible_chars > 0:
        return "native"
    if geom.image_count > 0:
        return "scanned"
    return "blank"


def run(ctx: Any) -> dict[str, Any]:
    args = ctx.args or {}
    deadline = Deadline(ctx)
    with open_document(ctx, args.get("source"), args, for_inspect=True) as doc:
        pages_summary: list[dict[str, Any]] = []
        has_hidden = False
        total_visible = 0
        kinds: list[str] = []
        if doc.kind == "pdf" and not doc.locked and not doc.damaged:
            for geom in doc.geometry[:MAX_PAGES]:
                deadline.check()
                lines = doc.page_lines(geom.page, deadline)
                visible = sum(len(line.visible_text) for line in lines)
                page_hidden = bool(doc._findings_cache.get(geom.page))
                has_hidden = has_hidden or page_hidden
                total_visible += visible
                kind = _page_kind(geom, visible, page_hidden)
                kinds.append(kind)
                pages_summary.append(
                    {
                        "page": geom.page,
                        "width_pt": geom.width_pt,
                        "height_pt": geom.height_pt,
                        "kind": kind,
                        "char_count": visible,
                        "image_count": geom.image_count,
                        "has_hidden_text": page_hidden,
                        "rotation_deg": geom.rotation,
                    }
                )
            if doc.page_count > MAX_PAGES:
                doc.warn("pages_summary_truncated_at_2000")
            # Non-page channels that carry text a reader may not see.
            channel_names = {
                f["channel"]
                for f in channel_findings(doc, stripped_channels=set())
            }
            if channel_names & {"annotation", "attachment", "form_value"}:
                has_hidden = True
        elif doc.kind == "image" and doc.image_frames:
            # One summary entry per frame/page, not just page 1.
            for index, (width, height) in enumerate(
                doc.image_frames[:MAX_PAGES], start=1
            ):
                pages_summary.append(
                    {
                        "page": index,
                        "width_pt": float(width),
                        "height_pt": float(height),
                        "width_px": width,
                        "height_px": height,
                        "kind": "image",
                        "char_count": 0,
                        "image_count": 1,
                        "has_hidden_text": bool(doc.exif_text) and index == 1,
                        "rotation_deg": 0,
                    }
                )
            has_hidden = bool(doc.exif_text)
            kinds = ["image"]

        if doc.kind == "pdf" and doc.locked:
            doc_class, route = "encrypted_pdf", "decrypt_first"
            if doc.page_count == 1:
                doc.warn("page_count_unknown_encrypted")
        elif doc.kind == "pdf" and doc.damaged:
            doc_class, route = "damaged_pdf", "repair_first"
        elif doc.kind == "image":
            if doc.damaged:
                doc_class, route = "unknown", "render_inspect"
            elif doc.media_type in ("image/jpeg", "image/heic"):
                doc_class, route = "photo_image", "scan_and_ocr"
            else:
                doc_class, route = "raster_image", "render_inspect"
        elif doc.kind == "pdf":
            if kinds and all(k == "scanned" for k in kinds):
                doc_class, route = "scanned_pdf", "ocr_required"
            elif "hybrid" in kinds or ("scanned" in kinds and total_visible > 0):
                doc_class, route = "hybrid_pdf", "extract_native"
            elif total_visible > 0:
                doc_class, route = "born_digital_pdf", "extract_native"
            else:
                doc_class, route = "born_digital_pdf", "render_inspect"
            if doc.has_xfa:
                route = "form_inspect"
            elif doc.encrypted:
                # Opened with a supplied password; class stays content
                # based, encrypted flag carries the protection state.
                pass
        else:
            doc_class, route = "unknown", "render_inspect"

        data = {
            "artifact_id": doc.blob.artifact_id,
            "media_type": doc.media_type,
            "bytes": doc.blob.size,
            "page_count": doc.page_count,
            "doc_class": doc_class,
            "encrypted": doc.encrypted,
            "has_forms": doc.has_forms,
            "has_xfa": doc.has_xfa,
            "has_signatures": doc.signed,
            "has_hidden_text": has_hidden,
            "recommended_route": route,
            "pages_summary": pages_summary,
            # Metadata is a preview surface: PII in a title or
            # author field is masked like every other preview
            # (fix5 M6), never returned raw.
            "metadata": {} if (doc.locked or doc.damaged) else {
                key: mask_pii(str(value), deadline)
                if isinstance(value, str) else value
                for key, value in doc.metadata.items()
            },
            "content_warning": CONTENT_WARNING,
            "warnings": doc.warnings,
        }
        return {"data": data}
