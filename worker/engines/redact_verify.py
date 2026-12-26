"""Redaction residue verification battery (U3.3, plan v3 B-08).

Pure verification over a candidate output PDF: this module never
decides what to redact and never trusts the builder. It checks the
11 schema sentinel channels (body_text, split_tj, ocr_layer,
info_dict, xmp_metadata, outlines, embedded_files, annotations,
acroform_values, thumbnails, incremental_history -- the plan's 10
channels with split-TJ promoted from subchannel to channel, matching
the frozen VerificationReport enum) by four independent routes:

1. Extracted text via pypdfium2 (every page, hidden text included:
   pdfium extraction does not honour render mode 3 invisibility for
   the text page) and via Poppler ``pdftotext`` when the binary is
   present (it is in the worker image).
2. Byte search over the raw output and over a decompressed
   serialization (``qpdf --qdf`` when present, otherwise a pikepdf
   save with streams decompressed and object streams disabled --
   the same streams qdf would expose), for every needle in UTF-8,
   UTF-16BE and UTF-16LE, in hex-string and octal-escaped literal
   form, plus a split-halves check for long needles (a token split
   across two TJ strings must not survive as halves) and
   split-form patterns (whitespace / line-break hyphenation
   between characters). Hex/octal runs in stream bytes, string
   values, and the decompressed serialization are decoded in
   place, so encoded forms compose with case-insensitive and
   whole-word semantics instead of needing exact encoded forms
   of every case variant. Needle haystacks include string
   values, Name values, dict keys, sibling-joined container
   strings/names/keys, content operands, and every stream's
   binary bytes whole, one stream at a time; a stream or walk
   that cannot be scanned whole is truncation residue.
3. Detector re-run: caller-supplied regex patterns and PII
   detector over the extracted text AND over every string/Name/
   key/sibling-joined haystack and content operand in the
   reachable graph, and over every stream's binary bytes whole
   (text-like decodings whole; binary decodings via their
   plausible text runs, so pixel/font byte digit runs do not
   read as PII), in original and whitespace-collapsed/
   dehyphenated form. The graph walk follows /Parent, /P, /Pg
   back-references: an orphan structure parent or page
   reachable only through one is still residue.
4. Clean object inventory: no document-level hidden channel keys
   (Info/XMP, Outlines, Names/EmbeddedFiles, AcroForm,
   OCProperties, OpenAction, AA, AF, Perms, JavaScript), no
   page-level Annots/Thumb/Metadata/PieceInfo/AA/AF, and none of
   PieceInfo/Metadata/OC/ActualText/Alt/E/OPI (or the other
   hidden-channel keys in ``_ANY_FORBIDDEN``) anywhere in the
   reachable graph or in inline marked-content property dicts,
   plus a single-revision check (exactly one %%EOF / startxref
   tail, i.e. no incremental history).

Mask uniformity (variance == 0, all black inside each burned
region) and outside-mask SSIM (>= 0.995) are computed from the
before/after page rasters the builder supplies.

Needles are sensitive matched strings: they live in memory only,
are never logged, and the report carries counts only.
"""

from __future__ import annotations

import io
import math
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any, Callable, Iterable, Sequence

CHANNELS = (
    "body_text",
    "split_tj",
    "ocr_layer",
    "info_dict",
    "xmp_metadata",
    "outlines",
    "embedded_files",
    "annotations",
    "acroform_values",
    "thumbnails",
    "incremental_history",
)

# Root/catalog keys that must not exist in a fresh rebuild, mapped
# to the sentinel channel they would leak through.
_ROOT_FORBIDDEN = {
    "/Metadata": "xmp_metadata",
    "/Outlines": "outlines",
    "/AcroForm": "acroform_values",
    "/OCProperties": "ocr_layer",
    "/OCGs": "ocr_layer",
    "/VE": "ocr_layer",
    "/OpenAction": "annotations",
    "/AA": "annotations",
    "/AF": "embedded_files",
    "/Perms": "acroform_values",
    "/JavaScript": "annotations",
}
# Page keys that must not exist on any output page.
_PAGE_FORBIDDEN = {
    "/Annots": "annotations",
    "/Thumb": "thumbnails",
    "/Metadata": "xmp_metadata",
    "/PieceInfo": "info_dict",
    "/AA": "annotations",
    "/AF": "embedded_files",
}
# Keys forbidden on ANY reachable dictionary: hidden-text and
# metadata carriers wherever they hang (page, form/image XObject,
# pattern, ExtGState, structure element, property list...), not
# just at page/catalog level. /OC anywhere means optional content
# survived into a document with no OCProperties to govern it.
_ANY_FORBIDDEN = {
    "/JS": "annotations",
    "/JavaScript": "annotations",
    "/EmbeddedFile": "embedded_files",
    "/EmbeddedFiles": "embedded_files",
    "/Filespec": "embedded_files",
    "/PieceInfo": "info_dict",
    "/Metadata": "xmp_metadata",
    "/OC": "ocr_layer",
    "/OCProperties": "ocr_layer",
    "/ActualText": "body_text",
    "/Alt": "body_text",
    "/E": "body_text",
    "/OPI": "embedded_files",
    "/AA": "annotations",
    "/AF": "embedded_files",
    "/Annots": "annotations",
    "/Thumb": "thumbnails",
    "/StructParents": "body_text",
    "/StructParent": "body_text",
    "/StructTreeRoot": "body_text",
    "/MarkInfo": "body_text",
    "/CreationDate": "info_dict",
    "/ModDate": "info_dict",
    "/OpenAction": "annotations",
    "/AcroForm": "acroform_values",
    "/Outlines": "outlines",
    "/Names": "embedded_files",
    "/Collection": "embedded_files",
    "/Perms": "acroform_values",
    "/SpiderInfo": "info_dict",
    "/Legal": "info_dict",
}

_MAX_WALK_STEPS = 500_000
# Graph text extraction caps. Stream bytes are processed whole,
# one stream at a time (never head-truncated, never accumulated
# across streams): a single stream over the per-stream cap, an
# unreadable stream, or any walk/text truncation is reported as
# truncated and verification fails closed on it, because a
# truncated haystack proves nothing about the unscanned tail.
_MAX_STREAM_BYTES = 128 << 20
_MAX_GRAPH_TEXT_CHARS = 16 << 20
# String values under these keys are structural (font CID system,
# language tag, default appearance, binary id), not document text:
# detectors do not run over them, or every Type0 font's
# Registry/Ordering would be a regex/PII hit.
_STRUCTURAL_STRING_KEYS = {"/Registry", "/Ordering", "/Lang", "/DA", "/ID"}
# Parent/page back-references (/Parent, /P, /Pg) are followed by
# the verifier (an orphan structure parent or page reachable only
# through one is still residue; the visited-objgen set breaks
# cycles) and stripped by the builder from copied pages, so the
# surviving graph never carries them.


class ResidueError(RuntimeError):
    """Verification found residue; caller fails closed."""

    def __init__(self, report: dict[str, Any], detail: str) -> None:
        super().__init__(detail)
        self.report = report
        self.detail = detail


# --- extra PII detectors (schema categories the read core lacks) ----
#
# passport / address / dob are in the frozen PiiCategory enum but
# not in inspect.py's masker set. These detectors are deliberately
# over-broad (over-redaction is the safe failure): every ISO/US/JP
# date counts as dob, labeled passport/address values count whole,
# and common passport/street shapes count unlabeled. The same
# functions run at location time and at detector re-run time so the
# proof is self-consistent; they are not a claim of complete PII
# coverage (documented residual in the U3.3 state checkpoint).

_DOB_PATTERNS = (
    re.compile(r"(?<!\d)(?:19|20)\d{2}[-/.](?:0?[1-9]|1[0-2])[-/.]"
               r"(?:0?[1-9]|[12]\d|3[01])(?!\d)"),
    re.compile(r"(?<!\d)(?:0?[1-9]|1[0-2])[-/.](?:0?[1-9]|[12]\d|3[01])"
               r"[-/.](?:19|20)\d{2}(?!\d)"),
    re.compile(r"(?<!\d)(?:19|20)\d{2}年(?:0?[1-9]|1[0-2])月"
               r"(?:0?[1-9]|[12]\d|3[01])日"),
    re.compile(r"(?i)\b(?:jan|feb|mar|apr|may|jun|jul|aug|sep|sept|oct|"
               r"nov|dec)[a-z]*\.?\s+(?:0?[1-9]|[12]\d|3[01])(?:st|nd|rd|th)?"
               r",?\s+(?:19|20)\d{2}\b"),
)
_PASSPORT_PATTERNS = (
    re.compile(r"(?i)(?:passport|旅券|护照|護照)(?:\s*(?:number|no\.?|#))?"
               r"[^0-9A-Za-z]{0,12}(?P<value>[A-Za-z0-9][A-Za-z0-9-]{5,14})"),
    re.compile(r"(?<![0-9A-Za-z])[A-Z]{1,2}\d{6,9}(?![0-9A-Za-z])"),
)
_ADDRESS_PATTERNS = (
    re.compile(r"(?i)(?:address|住所|地址)\s*[:：]\s*(?P<value>[^\n]{4,120})"),
    re.compile(r"(?<!\d)\d{1,6}\s+(?:[A-Z][A-Za-z0-9.'-]*\s+){0,4}"
               r"(?:Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Drive|Dr|"
               r"Lane|Ln|Court|Ct|Place|Pl|Way|Terrace|Ter|Circle|Cir|"
               r"Highway|Hwy|Parkway|Pkwy)\b\.?"
               r"(?:\s*,\s*[A-Za-z .'-]+)?"
               r"(?:\s*,\s*[A-Z]{2}\s+\d{5}(?:-\d{4})?)?"),
    re.compile(r"〒\d{3}-\d{4}[^\n]{0,60}"),
)

EXTRA_PII_CATEGORIES = ("passport", "address", "dob")


def extra_pii_spans(
    text: str, categories: Iterable[str]
) -> list[tuple[int, int, str]]:
    """Spans for passport/address/dob in ``text``."""
    wanted = set(categories)
    patterns: list[tuple[str, re.Pattern[str]]] = []
    if "dob" in wanted:
        patterns += [("dob", p) for p in _DOB_PATTERNS]
    if "passport" in wanted:
        patterns += [("passport", p) for p in _PASSPORT_PATTERNS]
    if "address" in wanted:
        patterns += [("address", p) for p in _ADDRESS_PATTERNS]
    spans: list[tuple[int, int, str]] = []
    for category, pattern in patterns:
        for match in pattern.finditer(text):
            start, end = match.span()
            if "value" in pattern.groupindex and match.group("value"):
                start, end = match.span("value")
            if end > start:
                spans.append((start, end, category))
    spans.sort()
    out: list[tuple[int, int, str]] = []
    occupied = -1
    for start, end, category in spans:
        if start < occupied:
            continue
        out.append((start, end, category))
        occupied = end
    return out


# --- decoding / normalization helpers ---------------------------------
#
# Shared by location (worker/ops/redact.py) and verification so the
# two sides search the same decoded forms: a needle hidden as a
# hex string, an octal-escaped literal, UTF-16LE bytes, a case
# variant, or split by whitespace/hyphenation must be found by
# both, or the proof is weaker than the leak.


_HYPHEN_WS_RE = re.compile(r"-[ \t\r\n\f\v]+")
_WS_RUN_RE = re.compile(r"\s+")
_COLLAPSE_NEEDED_RE = re.compile(r"[^\S ]|\s\s|^\s|\s$")


def dehyphenate(text: str) -> str:
    """Join end-of-line hyphenation: ``SEC-\\nRET`` -> ``SECRET``.

    Also drops soft hyphens and treats unicode hyphens as ``-``.
    A hyphen followed by any whitespace run is a line-break
    hyphen for this purpose (fail-closed: ``well- known`` joins).
    """
    if "\u00ad" in text:
        text = text.replace("\u00ad", "")
    for ch in ("\u2010", "\u2011", "\u2212"):
        if ch in text:
            text = text.replace(ch, "-")
    if "-" in text:
        text = _HYPHEN_WS_RE.sub("", text)
    return text


def normalize_collapse(text: str) -> str:
    """Dehyphenated, whitespace runs collapsed to one space."""
    text = dehyphenate(text)
    if not _COLLAPSE_NEEDED_RE.search(text):
        return text
    return _WS_RUN_RE.sub(" ", text).strip()


def normalize_compact(text: str) -> str:
    """Dehyphenated, all whitespace removed (split-token form)."""
    text = dehyphenate(text)
    if not _WS_RUN_RE.search(text):
        return text
    return _WS_RUN_RE.sub("", text)


def decode_variants(raw: bytes) -> list[str]:
    """Text decodings of raw PDF string/stream bytes.

    PDF text strings are PDFDocEncoding or UTF-16BE, but a carrier
    can stash UTF-8 or UTF-16LE bytes in a string or stream where
    the spec decoding yields gibberish; every plausible decoding
    is a haystack. Latin-1 is the byte-preserving fallback.
    """
    out: list[str] = []
    seen: set[str] = set()

    def add(text: str) -> None:
        text = text.replace("\x00", "").replace("\ufeff", "")
        if text and text not in seen:
            seen.add(text)
            out.append(text)

    if raw.startswith((b"\xfe\xff", b"\xff\xfe")):
        add(raw.decode("utf-16", "ignore"))
    add(raw.decode("utf-8", "ignore"))
    # UTF-16 without a BOM only when the null-byte pattern says so;
    # otherwise every ASCII string decodes to printable CJK
    # gibberish that detectors would run over.
    if len(raw) >= 4:
        even_nulls = raw[0::2].count(0) / max(1, len(raw[0::2]))
        odd_nulls = raw[1::2].count(0) / max(1, len(raw[1::2]))
        if odd_nulls > 0.3 and even_nulls < 0.1:
            add(raw.decode("utf-16-le", "ignore"))
        if even_nulls > 0.3 and odd_nulls < 0.1:
            add(raw.decode("utf-16-be", "ignore"))
    # Latin-1 is byte-preserving: detectors and needle search over
    # binary stream bytes see every ASCII byte in place, whatever
    # surrounds it. Added unconditionally (dedup drops it when it
    # coincides with the UTF-8 decoding).
    add(raw.decode("latin-1", "ignore"))
    return out


_CASEFOLD_EXPANSION_CHARS = "ßẞﬀﬁﬂﬃﬄﬅﬆ"
_CASEFOLD_EXPANSION_SUBS = ("ss", "ff", "fi", "fl", "st")


def casefold_expansion_risk(haystack: str, needle: str) -> bool:
    """True when IGNORECASE regex would miss a casefold match.

    Casefold expands ß->ss and ligatures (ﬀ->ff ...); regex
    IGNORECASE does not. Only then is a casefolded copy of the
    haystack worth building.
    """
    folded = needle.casefold()
    if not any(sub in folded for sub in _CASEFOLD_EXPANSION_SUBS):
        return False
    return any(ch in haystack for ch in _CASEFOLD_EXPANSION_CHARS)


def split_needle_pattern(
    needle: str, whole_word: bool, casefold: bool
) -> re.Pattern[str]:
    """Pattern matching a needle split by whitespace/hyphenation.

    Equivalent to searching the whitespace-collapsed/compact
    haystack forms, without building those copies of a large
    binary haystack: non-whole-word allows whitespace or
    line-break hyphenation between characters (compact form);
    whole-word allows only hyphenation splits and whitespace
    for needle spaces, with word boundaries (collapsed form).
    """
    flags = re.IGNORECASE if casefold else 0
    if not needle.strip():
        return re.compile(r"(?!)")
    if whole_word:
        parts = [
            r"\s+" if ch.isspace() else re.escape(ch)
            for ch in needle.strip()
        ]
        return re.compile(
            r"(?<![0-9A-Za-z_])"
            + r"(?:-\s+|\u00ad)?".join(parts)
            + r"(?![0-9A-Za-z_])",
            flags,
        )
    parts = [re.escape(ch) for ch in needle if not ch.isspace()]
    return re.compile(
        r"(?:\s|-\s+|\u00ad)*".join(parts), flags
    )


def needle_byte_forms(needle: str) -> list[bytes]:
    """Encoded byte forms a needle can hide in inside a PDF.

    Plain UTF-8 / UTF-16BE / UTF-16LE, hex-string form (upper,
    lower, space-separated byte pairs), and fully octal-escaped
    literal-string form. Partially-escaped literals and inline
    dict strings are covered by content-operand parsing, which
    decodes string operands properly.
    """
    forms: list[bytes] = []
    seen: set[bytes] = set()
    raw = needle.encode("utf-8", "ignore")
    candidates = [
        raw,
        needle.encode("utf-16-be", "ignore"),
        needle.encode("utf-16-le", "ignore"),
    ]
    if raw:
        hexed = raw.hex()
        candidates.append(hexed.upper().encode("ascii"))
        candidates.append(hexed.encode("ascii"))
        candidates.append(
            " ".join(
                hexed[i:i + 2] for i in range(0, len(hexed), 2)
            ).upper().encode("ascii")
        )
        candidates.append(
            "".join(f"\\{byte:03o}" for byte in raw).encode("ascii")
        )
    for form in candidates:
        if form and form not in seen:
            seen.add(form)
            forms.append(form)
    return forms


# --- encoded-run decoding ---------------------------------------------
#
# Generating encoded forms of a needle cannot compose with case
# insensitivity or whole-word boundaries (the hex encoding of a
# case variant is a different byte string), and partial escapes
# (\123ECRET, <53 45 43...>, spaced hex pairs, bare hex runs in a
# binary stream) defeat exact-form search. Instead the haystack
# is decoded: hex-string, spaced/bare hex-run, and octal/literal
# escape runs are replaced in place by their decoded text, so
# surrounding bytes keep their word-boundary meaning and the
# ordinary casefold / whole-word / detector search then composes
# over the decoded form. Transforms iterate (hex decoding can
# reveal octal escapes and vice versa), bounded rounds.

_PRINTABLE_RUN_RE = re.compile(
    r"[\x09\x0a\x0b\x0c\x0d\x20-\x7e\xa0"
    r"\u3000-\u30ff\u3400-\u9fff\uf900-\ufaff]{4,}"
)
_HEX_RUN_RE = re.compile(
    r"<(?![<])\s*(?P<hexstr>[0-9A-Fa-f][0-9A-Fa-f\s]*?)>"
    r"|(?<![0-9A-Za-z])(?P<spaced>[0-9A-Fa-f]{2}"
    r"(?:\s[0-9A-Fa-f]{2}){3,})(?![0-9A-Za-z])"
    r"|(?<![0-9A-Za-z])(?P<bare>[0-9A-Fa-f]{8,})(?![0-9A-Za-z])"
)
# Octal/literal escapes decode only in text context: a run of
# escapes, or a single escape flanked by word/delimiter
# characters. A lone backslash byte inside binary data (raster
# pixels, font programs) is not an escape and must not turn the
# whole stream into a transformed variant.
_ESCAPE_RUN_RE = re.compile(r"(?:\\[0-7]{1,3}){2,}")
_ESCAPE_SINGLE_RE = re.compile(
    r"(?<=[\s(\[<\"'])\\([0-7]{1,3})(?=[A-Za-z0-9])"
    r"|(?<=[A-Za-z0-9])\\([0-7]{1,3})(?=[A-Za-z0-9\s)\]>\"'])"
    r"|(?<=[\s(\[<\"'])\\([nrtbf()\\])(?=[A-Za-z0-9\s)\]])"
)
_ESCAPE_CHARS = {
    "n": "\n", "r": "\r", "t": "\t", "b": "\b", "f": "\f",
    "(": "(", ")": ")", "\\": "\\",
}
_PLAUSIBLE_DECODED_RE = re.compile(
    rb"[\x09\x0a\x0d\x20-\x7e\x00]+\Z"
)


def _plausible_decoded_text(raw: bytes) -> str | None:
    """Decoded text if ``raw`` plausibly is text, else None.

    Hex runs occur naturally in binary data; only a run decoding
    to printable text (UTF-8, or ASCII/UTF-16 with nulls) is an
    encoded-form carrier. Implausible runs stay untransformed.
    """
    if not raw:
        return None
    try:
        text = raw.decode("utf-8")
        if all(ch.isprintable() or ch in "\r\n\t" for ch in text):
            return text
    except UnicodeDecodeError:
        pass
    if _PLAUSIBLE_DECODED_RE.match(raw):
        printable = sum(1 for byte in raw if byte not in (0,))
        if printable * 2 >= len(raw):
            return raw.decode("latin-1").replace("\x00", "")
    return None


def _decoded_hex_text(hex_text: str) -> str | None:
    compact = re.sub(r"\s+", "", hex_text)
    if len(compact) < 4:
        return None
    if len(compact) % 2:
        compact += "0"
    try:
        raw = bytes.fromhex(compact)
    except ValueError:
        return None
    return _plausible_decoded_text(raw)


def _escape_decode(text: str) -> tuple[str, bool]:
    changed = False

    def run_sub(match: re.Match[str]) -> str:
        nonlocal changed
        raw = bytes(
            int(part, 8) & 0xFF
            for part in re.findall(r"\\([0-7]{1,3})", match.group(0))
        )
        decoded = _plausible_decoded_text(raw)
        if decoded is None:
            return match.group(0)
        changed = True
        return decoded

    text = _ESCAPE_RUN_RE.sub(run_sub, text)

    def single_sub(match: re.Match[str]) -> str:
        nonlocal changed
        octal = match.group(1) or match.group(2)
        if octal is not None:
            char = chr(int(octal, 8) & 0xFF)
            if not (char.isprintable() or char in "\r\n\t"):
                return match.group(0)
        else:
            char = _ESCAPE_CHARS[match.group(3)]
        changed = True
        return char

    text = _ESCAPE_SINGLE_RE.sub(single_sub, text)
    return text, changed


def _decoded_runs_from_text(text: str) -> list[str]:
    """In-place decoded variants of hex/octal runs in ``text``.

    Encoded forms are printable ASCII, so transforms run only
    inside printable runs (binary bytes around them are copied
    through untouched, and a stream with no plausible encoded
    run produces no variant at all).
    """
    out: list[str] = []
    current = text
    for _ in range(3):
        parts: list[str] = []
        cursor = 0
        changed = False
        for match in _PRINTABLE_RUN_RE.finditer(current):
            run = match.group(0)
            if len(run) < 6:
                continue
            transformed = run
            run_changed = False
            if "\\" in transformed:
                transformed, escape_changed = _escape_decode(
                    transformed
                )
                run_changed = run_changed or escape_changed

            def hex_sub(hex_match: re.Match[str]) -> str:
                nonlocal run_changed
                hex_text = (
                    hex_match.group("hexstr")
                    or hex_match.group("spaced")
                    or hex_match.group("bare")
                )
                if hex_match.group("bare") and len(hex_text) % 2:
                    return hex_match.group(0)
                decoded = _decoded_hex_text(hex_text)
                if decoded is None:
                    return hex_match.group(0)
                run_changed = True
                return decoded

            transformed = _HEX_RUN_RE.sub(hex_sub, transformed)
            if not run_changed:
                continue
            changed = True
            parts.append(current[cursor:match.start()])
            parts.append(transformed)
            cursor = match.end()
        if not changed:
            break
        parts.append(current[cursor:])
        current = "".join(parts)
        if current not in out:
            out.append(current)
    return out

def decoded_run_texts(raw: bytes) -> list[str]:
    """Decoded hex/octal-run variants of raw bytes (latin-1 base)."""
    return _decoded_runs_from_text(raw.decode("latin-1", "ignore"))


def stream_haystacks(raw: bytes) -> list[str]:
    """Every haystack form of one stream's whole decoded bytes.

    Plain decodings (UTF-8 / UTF-16 / byte-preserving latin-1)
    plus hex/octal-run-decoded variants of each, so detectors and
    needle search run over binary stream bytes whole and encoded
    forms compose with case/whole-word semantics.
    """
    out: list[str] = []
    seen: set[str] = set()
    variants = decode_variants(raw)
    for variant in variants:
        if variant and variant not in seen:
            seen.add(variant)
            out.append(variant)
    # Encoded runs are ASCII: decode them from the byte-preserving
    # latin-1 form (and a UTF-16 form when present, where the run
    # bytes are null-interleaved), not from every decoding.
    bases = [raw.decode("latin-1", "ignore")]
    for variant in variants:
        if variant not in bases and "\x00" not in variant:
            # A UTF-16 decoding differs from both UTF-8 and
            # latin-1; identify it by re-decoding is overkill --
            # any variant that is not a prefix-form of the others
            # still gets run decoding when it is much shorter
            # than the byte length (UTF-16 halves it).
            if len(variant) * 2 <= len(raw) + 2 and len(raw) >= 4:
                bases.append(variant)
    for base in bases:
        for text in _decoded_runs_from_text(base):
            if text and text not in seen:
                seen.add(text)
                out.append(text)
    return out


_NONPRINTABLE_RUN_RE = re.compile(
    r"[^\x09\x0a\x0b\x0c\x0d\x20-\x7e\xa0"
    r"\u3000-\u30ff\u3400-\u9fff\uf900-\ufaff]+"
)


def _is_pixel_triplet_run(run: str) -> bool:
    """Grayscale-RGB pixel bytes: every triplet one repeated char.

    A digit run like ``000000000000222`` in a raster stream is
    dark-gray pixels, not a bank account. Real text does not
    consist solely of same-char triplets.
    """
    if len(run) < 6 or len(run) % 3:
        return False
    return all(
        run[i] == run[i + 1] == run[i + 2]
        for i in range(0, len(run), 3)
    )


def plausible_text_runs(
    text: str,
) -> list[tuple[int, str]]:
    """(offset, run) printable runs that plausibly are text.

    Detector haystacks from binary bytes are built from these:
    a regex/PII match inside binary data is printable text, and
    pixel-byte digit runs must not read as PII. Needle search
    still runs over the whole binary bytes.
    """
    out: list[tuple[int, str]] = []
    for match in _PRINTABLE_RUN_RE.finditer(text):
        run = match.group(0)
        if not any(ch.isalnum() for ch in run):
            continue
        if _is_pixel_triplet_run(run.strip()):
            continue
        if len(set(run.strip())) == 1:
            continue
        out.append((match.start(), run))
    return out


def _is_text_like(text: str) -> bool:
    if not text:
        return False
    nonprintable = sum(
        len(match.group(0))
        for match in _NONPRINTABLE_RUN_RE.finditer(text)
    )
    return nonprintable <= 0.15 * len(text)


def stream_detector_haystacks(
    raw: bytes, variants: list[str] | None = None
) -> list[str]:
    """Detector forms of one stream's whole binary bytes.

    Text-like decodings are searched whole; binary decodings
    contribute their plausible text runs joined (a detector
    match in binary data is printable text; pixel/font byte
    digit runs are not PII/regex residue). Encoded forms are
    included via the decoded-run variants.
    """
    out: list[str] = []
    seen: set[str] = set()
    for variant in (
        variants if variants is not None else stream_haystacks(raw)
    ):
        if _is_text_like(variant):
            text = variant
        else:
            runs = plausible_text_runs(variant)
            if not runs:
                continue
            text = "\n\x00\n".join(run for _off, run in runs)
        if text and text not in seen:
            seen.add(text)
            out.append(text)
    return out


def raw_stream_haystacks(
    stream: Any, need_detector: bool = True
) -> dict[str, list[str]] | None:
    """Haystacks for one stream object, whole; None = truncation.

    Returns ``{"needle": [...], "detector": [...]}``: needle
    search over the whole binary bytes, detectors over text-like
    decodings whole and plausible text runs of binary decodings.
    None (unreadable, or over the per-stream cap) means the
    stream could not be scanned whole: callers fail closed
    (verification residue / burn the copied page) rather than
    trusting a head-truncated scan.
    """
    try:
        length = stream.get("/Length")
        if length is not None and int(length) > _MAX_STREAM_BYTES:
            return None
    except Exception:
        pass
    try:
        raw = stream.read_bytes()
    except Exception:
        return None
    if len(raw) > _MAX_STREAM_BYTES:
        return None
    needle_haystacks = stream_haystacks(raw)
    return {
        "needle": needle_haystacks,
        "detector": (
            stream_detector_haystacks(raw, needle_haystacks)
            if need_detector else []
        ),
    }


# --- scalar / sibling haystacks ---------------------------------------
#
# A token split across sibling strings/names -- [(SEC)(RET)], a
# dict's string values, /SEC /RET name values, dict keys -- is in
# no single string value. Every container therefore contributes
# joined haystacks (keys, scalar values, and key/value
# interleaved, with and without spaces), and Name values and
# dict keys are haystacks in their own right (qpdf decodes #xx
# name escapes on read, so the semantic name is what is seen).


def scalar_text(obj: Any) -> str | None:
    """Semantic text of a String/Name scalar, else None."""
    import pikepdf

    if isinstance(obj, pikepdf.String):
        try:
            return str(obj)
        except Exception:
            return None
    if isinstance(obj, pikepdf.Name):
        text = str(obj)
        return text[1:] if text.startswith("/") else text
    return None


def sibling_join_texts(
    pairs: list[tuple[str | None, str | None, bool]],
) -> list[tuple[str, bool]]:
    """Joined haystacks for one container's scalar children.

    ``pairs`` is (key_text, scalar_value_text, detector_ok) per
    child in container order (key None for arrays). Returns
    (text, detector_ok) joins: keys, values, and interleaved,
    concatenated and space-joined. Detector joins exclude
    structural values (detector_ok False); needle joins include
    everything.

    Dict key order is not semantic (qpdf does not preserve the
    author's order), so dict joins are generated in stored,
    key-sorted, and both reverse orders: a token split across
    values labeled /A, /B (or /Part1, /Part2) joins correctly
    whatever order the parser hands back. Array order is
    semantic and is joined as stored only.
    """
    orders: list[list[tuple[str | None, str | None, bool]]] = [pairs]
    if any(key for key, _v, _d in pairs):
        by_key = sorted(pairs, key=lambda pair: pair[0] or "")
        orders.extend([by_key, list(reversed(pairs)),
                       list(reversed(by_key))])
    out: list[tuple[str, bool]] = []
    seen: set[tuple[str, bool]] = set()
    seen_orders: set[tuple[tuple[str | None, str | None], ...]] = set()
    for order in orders:
        order_key = tuple((k, v) for k, v, _d in order)
        if order_key in seen_orders:
            continue
        seen_orders.add(order_key)
        sequences: list[list[tuple[str, bool]]] = [
            [(k, True) for k, _v, _d in order if k],
            [(v, d) for _k, v, d in order if v],
        ]
        interleaved: list[tuple[str, bool]] = []
        for key, value, detector_ok in order:
            if key:
                interleaved.append((key, True))
            if value:
                interleaved.append((value, detector_ok))
        sequences.append(interleaved)
        for sequence in sequences:
            if len(sequence) < 2:
                continue
            for separator in ("", " "):
                joined = separator.join(
                    text for text, _d in sequence
                )
                entry = (joined, False)
                if joined and entry not in seen:
                    seen.add(entry)
                    out.append(entry)
                detector_parts = [
                    text for text, ok in sequence if ok
                ]
                if len(detector_parts) >= 2:
                    joined_det = separator.join(detector_parts)
                    entry = (joined_det, True)
                    if joined_det and entry not in seen:
                        seen.add(entry)
                        out.append(entry)
    return out


def _operand_strings(obj: Any, out: list[str], names: set[str],
                     carrier: list[bool],
                     name_texts: list[str] | None = None) -> None:
    """Collect string/name operands recursively from one operand.

    Name operands and inline-dict keys are collected as haystack
    texts too (a token can hide as /SECRET or split across name
    operands), not just as resource-reference names.
    """
    import pikepdf

    if isinstance(obj, pikepdf.String):
        try:
            out.append(str(obj))
        except Exception:
            pass
        try:
            for variant in decode_variants(bytes(obj)):
                if variant not in out:
                    out.append(variant)
        except Exception:
            pass
    elif isinstance(obj, pikepdf.Name):
        names.add(str(obj))
        if name_texts is not None:
            text = scalar_text(obj)
            if text:
                name_texts.append(text)
    elif isinstance(obj, pikepdf.Dictionary):
        for key, value in obj.items():
            if str(key) in _ANY_FORBIDDEN:
                carrier[0] = True
            if name_texts is not None:
                key_text = str(key)
                name_texts.append(
                    key_text[1:]
                    if key_text.startswith("/") else key_text
                )
            _operand_strings(value, out, names, carrier, name_texts)
    elif isinstance(obj, pikepdf.Array):
        for value in obj:
            _operand_strings(value, out, names, carrier, name_texts)


def content_stream_info(stream: Any) -> dict[str, Any]:
    """Parse one content stream: names, string operands, carriers.

    ``names`` is every Name operand (resource references included,
    over-approximate on purpose). ``texts`` is each string operand
    decoded (hex/octal literal forms are decoded by pikepdf's
    parser) plus the operands joined with and without spaces, so
    a token split across TJ strings is one haystack. ``carrier``
    is True when inline marked content carries ActualText/Alt/E/
    OC or another forbidden key, or an /OC BDC/DP operator runs:
    such a page cannot be copied safely. ``parse_failed`` means
    the stream could not be parsed at all (also not copyable).
    """
    import pikepdf

    info: dict[str, Any] = {
        "names": set(), "texts": [], "strings": [],
        "carrier": False, "parse_failed": False,
    }
    try:
        instructions = pikepdf.parse_content_stream(stream)
    except Exception:
        info["parse_failed"] = True
        info["carrier"] = True
        return info
    strings: list[str] = []
    name_texts: list[str] = []
    carrier = [False]
    for operands, operator in instructions:
        op = str(operator)
        operand_list = list(operands)
        if op in ("BDC", "DP") and operand_list and (
            str(operand_list[0]) == "/OC"
        ):
            carrier[0] = True
        for operand in operand_list:
            _operand_strings(
                operand, strings, info["names"], carrier, name_texts
            )
    info["carrier"] = carrier[0]
    info["strings"] = [s for s in strings if s]
    texts = list(dict.fromkeys(s for s in strings if s))
    if len(texts) > 1:
        texts.append("".join(texts))
        texts.append(" ".join(texts))
    # Name operands / inline keys individually and joined (split
    # across sibling name operands), kept separate from the string
    # joins so resource names do not break a split-TJ token.
    unique_names = list(dict.fromkeys(t for t in name_texts if t))
    texts.extend(unique_names)
    if len(unique_names) > 1:
        texts.append("".join(unique_names))
        texts.append(" ".join(unique_names))
    info["texts"] = texts
    return info


def extract_graph_texts(start_nodes: Sequence[Any]) -> dict[str, Any]:
    """All text hiding in a reachable object graph.

    Returns ``texts`` (needle haystacks: string values in every
    decoding, Name values, dict keys, sibling-joined strings/
    names/keys, content string/name operands), ``detector_texts``
    (the subset regex/PII detectors may run over: the same minus
    structural string values), ``raw_stream_objs`` (stream objects
    for whole-binary-byte haystack processing by the caller, one
    stream at a time via :func:`raw_stream_haystacks` -- stream
    bytes are never head-truncated or accumulated), and
    ``truncated`` / ``text_truncated`` when a cap or an unreadable
    node cut the walk short. Parent/page back-references
    (/Parent, /P, /Pg) are followed: an orphan structure parent
    or page reachable only through one is still residue, and the
    visited-objgen set breaks the cycles.
    """
    import pikepdf

    texts: list[str] = []
    detector_texts: list[str] = []
    raw_stream_objs: list[Any] = []
    seen_texts: set[str] = set()
    seen_detector: set[str] = set()
    seen_stream_ids: set[int] = set()
    total_chars = 0
    truncated = False
    text_truncated = False

    def add_text(
        text: str, detector: bool, _depth: int = 0
    ) -> None:
        nonlocal total_chars, truncated, text_truncated
        if not text:
            return
        if text not in seen_texts:
            if total_chars + len(text) > _MAX_GRAPH_TEXT_CHARS:
                truncated = True
                text_truncated = True
                return
            seen_texts.add(text)
            total_chars += len(text)
            texts.append(text)
        if detector and text not in seen_detector:
            seen_detector.add(text)
            detector_texts.append(text)
        if _depth < 2 and len(text) <= (1 << 20):
            for variant in _decoded_runs_from_text(text):
                add_text(variant, detector, _depth + 1)

    def add_siblings(
        pairs: list[tuple[str | None, str | None, bool]],
    ) -> None:
        for text, detector in sibling_join_texts(pairs):
            add_text(text, detector)

    seen_objgens: set[tuple[int, int]] = set()
    content_info_cache: dict[int, dict[str, Any]] = {}

    def cached_content_info(stream: Any) -> dict[str, Any]:
        key = id(stream)
        if key not in content_info_cache:
            content_info_cache[key] = content_stream_info(stream)
        return content_info_cache[key]

    def add_sibling_stream_joins(
        children: list[tuple[Any, bool]],
    ) -> None:
        sequences: list[list[str]] = []
        for child, content_context in children:
            if isinstance(child, pikepdf.Stream):
                subtype = str(child.get("/Subtype", ""))
                obj_type = str(child.get("/Type", ""))
                if content_context or subtype in (
                    "/Form", "/Pattern",
                ) or obj_type == "/Pattern":
                    strings = cached_content_info(child)["strings"]
                    if strings:
                        sequences.append(strings)
        if len(sequences) < 2:
            return
        flat = [text for seq in sequences for text in seq]
        if len(flat) >= 2:
            add_text("".join(flat), True)
            add_text(" ".join(flat), True)
    # Stack entries: (obj, context_key, is_content_stream)
    stack: list[tuple[Any, str, bool]] = [
        (node, "", False) for node in start_nodes if node is not None
    ]
    steps = 0
    while stack:
        steps += 1
        if steps > _MAX_WALK_STEPS:
            truncated = True
            text_truncated = True
            break
        obj, context_key, is_content = stack.pop()
        try:
            og = obj.objgen
        except Exception:
            og = (0, 0)
        if og != (0, 0):
            if og in seen_objgens:
                continue
            seen_objgens.add(og)
        try:
            if isinstance(obj, pikepdf.String):
                structural = context_key in _STRUCTURAL_STRING_KEYS
                try:
                    add_text(str(obj), not structural)
                except Exception:
                    truncated = True
                    text_truncated = True
                try:
                    for variant in decode_variants(bytes(obj)):
                        add_text(variant, not structural)
                except Exception:
                    truncated = True
                    text_truncated = True
            elif isinstance(obj, pikepdf.Name):
                text = scalar_text(obj)
                if text:
                    add_text(text, True)
                    add_text("/" + text, True)
            elif isinstance(obj, (pikepdf.Stream, pikepdf.Dictionary)):
                if isinstance(obj, pikepdf.Stream):
                    if id(obj) not in seen_stream_ids:
                        seen_stream_ids.add(id(obj))
                        raw_stream_objs.append(obj)
                    subtype = str(obj.get("/Subtype", ""))
                    obj_type = str(obj.get("/Type", ""))
                    content_like = is_content or subtype in (
                        "/Form", "/Pattern",
                    ) or obj_type == "/Pattern"
                    if content_like:
                        info = cached_content_info(obj)
                        for text in info["texts"]:
                            add_text(text, True)
                        if info["parse_failed"]:
                            truncated = True
                            text_truncated = True
                items = [(str(k), v) for k, v in obj.items()]
                pairs: list[tuple[str | None, str | None, bool]] = []
                for key, value in items:
                    key_text = (
                        key[1:] if key.startswith("/") else key
                    )
                    add_text(key_text, True)
                    add_text(key, True)
                    pairs.append((
                        key_text,
                        scalar_text(value),
                        key not in _STRUCTURAL_STRING_KEYS,
                    ))
                add_siblings(pairs)
                add_sibling_stream_joins([
                    (
                        value,
                        key in ("/Contents", "/CharProcs")
                        or context_key == "/CharProcs",
                    )
                    for key, value in items
                ])
                for key, value in items:
                    stack.append((
                        value, key,
                        key == "/Contents"
                        or context_key == "/CharProcs",
                    ))
            elif isinstance(obj, pikepdf.Array):
                children = list(obj)
                add_siblings([
                    (None, scalar_text(child), True)
                    for child in children
                ])
                add_sibling_stream_joins([
                    (
                        child,
                        context_key in ("/Contents", "/CharProcs"),
                    )
                    for child in children
                ])
                for value in children:
                    stack.append((value, context_key, is_content))
        except Exception:
            # An unreadable node means the haystack set is
            # incomplete: truncation, not a clean bill.
            truncated = True
            text_truncated = True
            continue
    return {
        "texts": texts,
        "detector_texts": detector_texts,
        "raw_stream_objs": raw_stream_objs,
        "truncated": truncated,
        "text_truncated": text_truncated,
    }


# --- text extraction routes ------------------------------------------


def extract_text_pdfium(data: bytes) -> list[str]:
    """Per-page extracted text (hidden render-mode text included)."""
    import pypdfium2 as pdfium

    pages: list[str] = []
    doc = pdfium.PdfDocument(data)
    try:
        for index in range(len(doc)):
            page = doc[index]
            try:
                textpage = page.get_textpage()
                try:
                    pages.append(textpage.get_text_range() or "")
                finally:
                    textpage.close()
            finally:
                page.close()
    finally:
        doc.close()
    return pages


def extract_text_pdftotext(data: bytes, tmp_dir: Path | None) -> str | None:
    """Poppler route; None when the binary is absent (worker image
    ships it; the pdfium route still runs)."""
    binary = shutil.which("pdftotext")
    if not binary:
        return None
    try:
        proc = subprocess.run(
            [binary, "-layout", "-enc", "UTF-8", "-", "-"],
            input=data,
            capture_output=True,
            timeout=120,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0:
        return None
    return proc.stdout.decode("utf-8", "replace")


def decompressed_bytes(data: bytes, tmp_dir: Path | None) -> bytes:
    """qdf-equivalent decompressed serialization for byte search.

    Uses ``qpdf --qdf`` when available; otherwise pikepdf re-save
    with stream compression off and object streams disabled, which
    exposes the same decoded stream bytes to the search.
    """
    qpdf = shutil.which("qpdf")
    if qpdf and tmp_dir is not None:
        tmp_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        src = tmp_dir / "redact-verify-in.pdf"
        dst = tmp_dir / "redact-verify-qdf.pdf"
        try:
            src.write_bytes(data)
            proc = subprocess.run(
                [qpdf, "--qdf", "--object-streams=disable",
                 str(src), str(dst)],
                capture_output=True,
                timeout=120,
                check=False,
            )
            if proc.returncode in (0, 3) and dst.is_file():
                return dst.read_bytes()
        except (OSError, subprocess.TimeoutExpired):
            pass
        finally:
            for path in (src, dst):
                try:
                    path.unlink()
                except OSError:
                    pass
    import pikepdf

    with pikepdf.open(io.BytesIO(data)) as pdf:
        buf = io.BytesIO()
        pdf.save(
            buf,
            compress_streams=False,
            object_stream_mode=pikepdf.ObjectStreamMode.disable,
            stream_decode_level=pikepdf.StreamDecodeLevel.generalized,
        )
        return buf.getvalue()


# --- object inventory -------------------------------------------------


def object_inventory(data: bytes) -> dict[str, int]:
    """Count forbidden hidden-channel objects per sentinel channel.

    Zero everywhere is required. The walk is over the reachable
    graph from the catalog plus every page dict; exceeding the
    step cap counts as residue (a truncated inventory proves
    nothing).
    """
    import pikepdf

    counts = {channel: 0 for channel in CHANNELS}
    with pikepdf.open(io.BytesIO(data)) as pdf:
        root = pdf.Root
        for key, channel in _ROOT_FORBIDDEN.items():
            if key in root:
                counts[channel] += 1
        names = root.get("/Names")
        if names is not None:
            try:
                if "/EmbeddedFiles" in names or "/JavaScript" in names:
                    counts["embedded_files"] += 1
                else:
                    counts["embedded_files"] += 1
            except Exception:
                counts["embedded_files"] += 1
        # Document Info must be absent or empty in a fresh rebuild.
        try:
            info = pdf.docinfo
            if info is not None and len(list(info.keys())) > 0:
                counts["info_dict"] += len(list(info.keys()))
        except Exception:
            counts["info_dict"] += 1
        if pdf.is_encrypted:
            counts["info_dict"] += 1
        page_ids: set[tuple[int, int]] = set()
        for page in pdf.pages:
            try:
                page_ids.add(page.objgen)
            except Exception:
                pass
            for key, channel in _PAGE_FORBIDDEN.items():
                if key in page:
                    counts[channel] += 1
        # Reachable-graph walk for anywhere-forbidden keys and
        # typed hidden-channel streams/dicts. Content streams are
        # also parsed: inline marked-content property dicts
        # (ActualText/Alt/E) and /OC operators live inside stream
        # bytes, invisible to the dict walk.
        seen: set[tuple[int, int]] = set()
        stack: list[tuple[Any, str, bool]] = [(root, "", False)]
        steps = 0
        while stack:
            steps += 1
            if steps > _MAX_WALK_STEPS:
                counts["body_text"] += 1
                break
            obj, context_key, is_content = stack.pop()
            try:
                og = obj.objgen
            except Exception:
                og = (0, 0)
            if og != (0, 0):
                if og in seen:
                    continue
                seen.add(og)
            if isinstance(obj, (pikepdf.Dictionary, pikepdf.Stream)):
                obj_type = str(obj.get("/Type", ""))
                subtype = str(obj.get("/Subtype", ""))
                if obj_type == "/Metadata" or subtype == "/XML":
                    counts["xmp_metadata"] += 1
                if obj_type == "/EmbeddedFile":
                    counts["embedded_files"] += 1
                if obj_type in ("/OCG", "/OCMD"):
                    counts["ocr_layer"] += 1
                if "/Usage" in obj and "/Name" in obj:
                    counts["ocr_layer"] += 1
                if obj_type == "/Annot" or (
                    subtype in ("/Text", "/FreeText", "/FileAttachment",
                                "/Widget", "/Link", "/Stamp")
                    and "/Rect" in obj
                ):
                    counts["annotations"] += 1
                if "/FT" in obj and "/T" in obj:
                    counts["acroform_values"] += 1
                if isinstance(obj, pikepdf.Stream) and (
                    is_content or subtype in ("/Form", "/Pattern")
                    or obj_type == "/Pattern"
                ):
                    info = content_stream_info(obj)
                    if info["carrier"] or info["parse_failed"]:
                        counts["body_text"] += 1
                for key, value in obj.items():
                    key = str(key)
                    # Resource entry names are arbitrary names, not
                    # hidden-channel keys: a font named /E inside
                    # /Resources/Font is not expansion text.
                    if not context_key.startswith("/Resources/"):
                        channel = _ANY_FORBIDDEN.get(key)
                        if channel:
                            counts[channel] += 1
                    # /Parent, /P, /Pg are followed, not skipped:
                    # an orphan structure parent / page reachable
                    # only through a back-reference is still
                    # residue (visited set breaks cycles).
                    child_context = key
                    if context_key == "/Resources":
                        child_context = "/Resources" + key
                    stack.append((
                        value, child_context,
                        key == "/Contents"
                        or context_key == "/CharProcs",
                    ))
            elif isinstance(obj, pikepdf.Array):
                for value in obj:
                    stack.append((value, context_key, is_content))
    # Incremental history: a fresh single-revision file has exactly
    # one %%EOF and one startxref. Extra revisions mean superseded
    # objects (the incremental_update sentinel channel) survive.
    eof_count = data.count(b"%%EOF")
    xref_count = data.count(b"startxref")
    if eof_count != 1 or xref_count != 1:
        counts["incremental_history"] += max(eof_count, xref_count) - 1
    return counts


# --- raster checks ------------------------------------------------------


def mask_uniform(image: Any, rects_px: Sequence[Sequence[float]]) -> bool:
    """Every burned region interior is uniformly black (variance 0)."""
    width, height = image.size
    for rect in rects_px:
        x0 = max(0, int(math.floor(rect[0])) + 1)
        y0 = max(0, int(math.floor(rect[1])) + 1)
        x1 = min(width, int(math.ceil(rect[2])) - 1)
        y1 = min(height, int(math.ceil(rect[3])) - 1)
        if x1 <= x0 or y1 <= y0:
            continue
        crop = image.crop((x0, y0, x1, y1)).convert("RGB")
        extrema = crop.getextrema()
        if any(lo != 0 or hi != 0 for lo, hi in extrema):
            return False
    return True


def outside_ssim(
    before: Any,
    after: Any,
    rects_px: Sequence[Sequence[float]],
) -> float:
    """SSIM of the page raster outside the burned regions.

    Pure-PIL implementation on a downscaled grayscale pair (the
    worker test venv has no numpy pin); identical outside pixels
    give exactly 1.0. Masked pixels are excluded from every sum.
    """
    if before.size != after.size:
        return 0.0
    width, height = before.size
    scale = 1.0
    if max(width, height) > 640:
        scale = 640.0 / max(width, height)
        size = (max(1, int(width * scale)), max(1, int(height * scale)))
        b_img = before.convert("L").resize(size)
        a_img = after.convert("L").resize(size)
    else:
        b_img = before.convert("L")
        a_img = after.convert("L")
    w, h = b_img.size
    masked = bytearray(w * h)
    for rect in rects_px:
        x0 = max(0, int(rect[0] * scale) - 2)
        y0 = max(0, int(rect[1] * scale) - 2)
        x1 = min(w, int(math.ceil(rect[2] * scale)) + 2)
        y1 = min(h, int(math.ceil(rect[3] * scale)) + 2)
        for y in range(y0, y1):
            base = y * w
            for x in range(x0, x1):
                masked[base + x] = 1
    b_px = b_img.tobytes()
    a_px = a_img.tobytes()
    n = 0
    sum_b = sum_a = sum_bb = sum_aa = sum_ba = 0.0
    for i in range(w * h):
        if masked[i]:
            continue
        bv = float(b_px[i])
        av = float(a_px[i])
        n += 1
        sum_b += bv
        sum_a += av
        sum_bb += bv * bv
        sum_aa += av * av
        sum_ba += bv * av
    if n == 0:
        return 1.0
    mu_b = sum_b / n
    mu_a = sum_a / n
    var_b = max(0.0, sum_bb / n - mu_b * mu_b)
    var_a = max(0.0, sum_aa / n - mu_a * mu_a)
    cov = sum_ba / n - mu_b * mu_a
    c1 = (0.01 * 255) ** 2
    c2 = (0.03 * 255) ** 2
    numerator = (2 * mu_b * mu_a + c1) * (2 * cov + c2)
    denominator = (mu_b * mu_b + mu_a * mu_a + c1) * (var_b + var_a + c2)
    if denominator == 0:
        return 1.0
    return max(0.0, min(1.0, numerator / denominator))


# --- full battery -------------------------------------------------------


def verify_output(
    data: bytes,
    *,
    needles: Sequence[str],
    word_needles: Sequence[str] = (),
    insensitive_needles: Sequence[str] = (),
    word_insensitive_needles: Sequence[str] = (),
    regex_finders: Sequence[Callable[[str], Sequence[Any]]] = (),
    pii_detector: Callable[[str], Sequence[Any]] | None = None,
    affected_pages: Sequence[int] = (),
    page_rasters: Sequence[tuple[Any, Any, Sequence[Sequence[float]]]] = (),
    raster_checks: Sequence[tuple[bool, float]] = (),
    tmp_dir: Path | None = None,
) -> dict[str, Any]:
    """Run the residue battery; return the VerificationReport dict.

    Raises ResidueError (carrying the report) on any residue,
    detector hit, non-uniform mask, or outside SSIM < 0.995.
    ``page_rasters`` entries are (before_image, after_image,
    mask_rects_px) for affected pages; ``raster_checks`` entries
    are precomputed (mask_uniform, outside_ssim) per affected
    page (the op computes them inline to bound memory).
    ``word_needles`` (whole_word text targets) count only as
    standalone words, never as substrings of larger words.
    ``insensitive_needles`` / ``word_insensitive_needles`` are the
    subsets from case-insensitive targets, searched casefolded;
    every needle is also searched whitespace-collapsed and
    dehyphenated (whole-word needles: collapsed only, so word
    boundaries survive) over extracted text, every string, Name
    value, dict key, sibling-joined container text, and content
    operand in the graph, over every stream's binary bytes whole
    (detectors included; an unscannable/truncated stream or walk
    is residue), and over hex/octal-run-decoded forms of the
    streams and the decompressed serialization, so encoded forms
    compose with case and whole-word semantics.
    """
    import pikepdf

    page_texts = extract_text_pdfium(data)
    joined_text = "\n".join(page_texts)
    poppler_text = extract_text_pdftotext(data, tmp_dir)
    decompressed = decompressed_bytes(data, tmp_dir)
    inventory = object_inventory(data)

    transforms = {
        "identity": lambda t: t,
        "collapse": normalize_collapse,
        "compact": normalize_compact,
    }

    def variant_tuples(
        texts: Iterable[str],
    ) -> list[list[Any]]:
        # [kind, text, None] entries (third slot unused).
        out: list[list[Any]] = []
        seen: set[tuple[str, str]] = set()
        for text in texts:
            collapse = normalize_collapse(text)
            for kind, variant in (
                ("identity", text),
                ("collapse", collapse),
                # Compact is collapse with spaces removed.
                ("compact", collapse.replace(" ", "")),
            ):
                if variant and (kind, variant) not in seen:
                    seen.add((kind, variant))
                    out.append([kind, variant, None])
        return out

    def count_in_variants(
        needle: str,
        casefold: bool,
        whole_word: bool,
        variants: list[list[Any]],
    ) -> int:
        hits = 0
        for entry in variants:
            kind, haystack = entry[0], entry[1]
            if whole_word and kind == "compact":
                continue
            variant_needle = transforms[kind](needle)
            if not variant_needle:
                continue
            if whole_word:
                if casefold and casefold_expansion_risk(
                    haystack, variant_needle
                ):
                    pattern = re.compile(
                        r"(?<![0-9A-Za-z_])"
                        + re.escape(variant_needle.casefold())
                        + r"(?![0-9A-Za-z_])"
                    )
                    hits += len(pattern.findall(haystack.casefold()))
                    continue
                pattern = re.compile(
                    r"(?<![0-9A-Za-z_])"
                    + re.escape(variant_needle)
                    + r"(?![0-9A-Za-z_])",
                    re.IGNORECASE if casefold else 0,
                )
                hits += len(pattern.findall(haystack))
            elif casefold:
                # Regex search, not a casefolded copy of a
                # potentially multi-megabyte binary haystack
                # (casefold-expansion characters excepted).
                if casefold_expansion_risk(haystack, variant_needle):
                    hits += haystack.casefold().count(
                        variant_needle.casefold()
                    )
                else:
                    hits += len(re.findall(
                        re.escape(variant_needle), haystack,
                        re.IGNORECASE,
                    ))
            else:
                hits += haystack.count(variant_needle)
        return hits

    def detector_count(texts: Iterable[str]) -> int:
        hits = 0
        seen: set[str] = set()
        for text in texts:
            if not text or text in seen:
                continue
            for variant in (text, normalize_collapse(text)):
                if not variant or variant in seen:
                    continue
                seen.add(variant)
                for finder in regex_finders:
                    hits += len(list(finder(variant)))
                if pii_detector is not None:
                    hits += len(list(pii_detector(variant)))
        return hits

    insensitive = {n for n in insensitive_needles if n}
    word_insensitive = {n for n in word_insensitive_needles if n}
    needle_specs = [
        (needle, needle in insensitive, False)
        for needle in sorted({n for n in needles if n})
    ] + [
        (needle, needle in word_insensitive, True)
        for needle in sorted({n for n in word_needles if n})
    ]

    # Graph walk plus whole-binary-stream processing, one stream
    # at a time while the document is open: detectors and needle
    # search run over every stream's bytes whole (image/font/
    # binary included, hex/octal runs decoded), and a stream that
    # cannot be scanned whole is residue, not a silent truncation.
    raw_residue = 0
    raw_detector_hits = 0
    with pikepdf.open(io.BytesIO(data)) as pdf:
        starts: list[Any] = [pdf.Root]
        try:
            starts.append(pdf.docinfo)
        except Exception:
            pass
        graph = extract_graph_texts(starts)
        need_detector = bool(regex_finders) or pii_detector is not None
        for stream in graph["raw_stream_objs"]:
            haystacks = raw_stream_haystacks(
                stream, need_detector=need_detector
            )
            if haystacks is None:
                raw_residue += 1
                continue
            for needle, casefold, whole_word in needle_specs:
                pattern = split_needle_pattern(
                    needle, whole_word, casefold
                )
                for haystack in haystacks["needle"]:
                    if casefold and casefold_expansion_risk(
                        haystack, needle
                    ):
                        folded_pattern = split_needle_pattern(
                            needle.casefold(), whole_word, False
                        )
                        raw_residue += len(folded_pattern.findall(
                            haystack.casefold()
                        ))
                    else:
                        raw_residue += len(pattern.findall(haystack))
            if need_detector:
                raw_detector_hits += detector_count(
                    haystacks["detector"]
                )

    extracted = [joined_text]
    if poppler_text is not None:
        extracted.append(poppler_text)
    extracted_variants = list(extracted)
    for text in extracted:
        extracted_variants.extend(_decoded_runs_from_text(text))
    variant_haystacks = variant_tuples(
        dict.fromkeys(extracted_variants + graph["texts"])
    )
    # Decoded-run forms of the decompressed serialization cover
    # encoded needles outside reachable streams (unreferenced
    # objects, dict hex/octal strings) with case/whole-word
    # semantics composed, which exact byte forms cannot. Plain
    # forms there are covered by the byte-form search below
    # (whole-word: boundary byte regex), so the whole qdf text
    # is not re-searched as a haystack.
    decompressed_variants = variant_tuples(
        decoded_run_texts(decompressed)
    )

    residue = raw_residue
    if graph["truncated"]:
        residue += 1

    def count_needle(needle: str, casefold: bool,
                     whole_word: bool) -> int:
        hits = count_in_variants(
            needle, casefold, whole_word, variant_haystacks
        )
        hits += count_in_variants(
            needle, casefold, whole_word, decompressed_variants
        )
        # Split-form search over the serializations: whitespace /
        # line-break hyphenation between needle characters (the
        # collapse/compact forms) in places the graph walk cannot
        # reach (unreferenced objects). Whole-word allows only
        # hyphenation splits and whitespace for needle spaces, so
        # space-split letters are not a standalone word.
        if whole_word:
            parts = [
                rb"\s+" if ch.isspace()
                else re.escape(ch.encode("utf-8", "ignore"))
                for ch in needle.strip()
            ]
            split_pattern = re.compile(
                rb"(?<![0-9A-Za-z_])"
                + rb"(?:-\s+)?".join(parts)
                + rb"(?![0-9A-Za-z_])",
                re.IGNORECASE if casefold else 0,
            )
            hits += len(split_pattern.findall(data))
            hits += len(split_pattern.findall(decompressed))
            for encoding in ("utf-16-be", "utf-16-le"):
                form = needle.encode(encoding, "ignore")
                if not form:
                    continue
                pattern = re.compile(
                    rb"(?<![0-9A-Za-z_])" + re.escape(form)
                    + rb"(?![0-9A-Za-z_])",
                    re.IGNORECASE if casefold else 0,
                )
                hits += len(pattern.findall(data))
                hits += len(pattern.findall(decompressed))
            return hits
        if len(needle) < 2:
            return hits
        compact_chars = [
            re.escape(ch.encode("utf-8", "ignore"))
            for ch in needle if not ch.isspace()
        ]
        if compact_chars:
            split_pattern = re.compile(
                rb"(?:\s|-\s+)*".join(compact_chars),
                re.IGNORECASE if casefold else 0,
            )
            hits += len(split_pattern.findall(decompressed))
        for form in needle_byte_forms(needle):
            hits += data.count(form)
            hits += decompressed.count(form)
        if casefold and len(needle) >= 4:
            lowered = needle.encode("utf-8", "ignore").lower()
            if lowered:
                hits += data.lower().count(lowered)
                hits += decompressed.lower().count(lowered)
        if len(needle) >= 12:
            half = len(needle) // 2
            head = needle[:half].encode()
            tail = needle[half:].encode()
            if decompressed.count(head) and decompressed.count(tail):
                hits += 1
        return hits

    for needle, casefold, whole_word in needle_specs:
        residue += count_needle(needle, casefold, whole_word)
    residue += sum(inventory.values())

    detector_hits = raw_detector_hits + detector_count(
        extracted_variants + graph["detector_texts"]
    )

    uniform = True
    ssim_min = 1.0
    for before, after, rects in page_rasters:
        if not mask_uniform(after, rects):
            uniform = False
        ssim_min = min(ssim_min, outside_ssim(before, after, rects))
    for page_uniform, page_ssim in raster_checks:
        if not page_uniform:
            uniform = False
        ssim_min = min(ssim_min, page_ssim)

    report: dict[str, Any] = {
        "channels_checked": list(CHANNELS),
        "residue_count": int(residue),
        "detector_rerun_hits": int(detector_hits),
        "mask_uniform": bool(uniform),
        "outside_ssim_min": round(float(ssim_min), 6),
        "affected_pages": [int(p) for p in affected_pages],
    }
    problems = []
    if residue:
        problems.append(f"residue_count={residue}")
    if detector_hits:
        problems.append(f"detector_rerun_hits={detector_hits}")
    if not uniform:
        problems.append("mask not uniform")
    if ssim_min < 0.995:
        problems.append(f"outside_ssim_min={ssim_min:.6f} < 0.995")
    if problems:
        raise ResidueError(
            report, "redaction residue proof failed: " + ", ".join(problems)
        )
    return report
