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
   across two TJ strings must not survive as halves). Needles from
   case-insensitive targets are also searched casefolded, and every
   needle is searched whitespace-collapsed and dehyphenated over
   the text haystacks, so a survivor split by line breaks, extra
   spaces, or end-of-line hyphenation still counts.
3. Detector re-run: caller-supplied regex patterns and PII detector
   over the extracted text AND over every string value, content
   string operand (hex/octal decoded by the content parser), and
   text-like stream in the reachable graph, in original and
   whitespace-collapsed/dehyphenated form.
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
# Graph text extraction caps. A stream larger than the text cap is
# still byte-searched whole (needle encodings); only its decoded
# text variants / detector haystack are truncated to the head,
# where embedded metadata (EXIF/XMP) lives.
_MAX_STREAM_TEXT_BYTES = 4 << 20
_MAX_GRAPH_TEXT_CHARS = 16 << 20
_MAX_RAW_STREAM_BYTES = 64 << 20
# String values under these keys are structural (font CID system,
# language tag, default appearance, binary id), not document text:
# detectors do not run over them, or every Type0 font's
# Registry/Ordering would be a regex/PII hit.
_STRUCTURAL_STRING_KEYS = {"/Registry", "/Ordering", "/Lang", "/DA", "/ID"}
# Traversal must not follow parent/page back-references (cycles,
# and the catalog is not part of a copied page's graph).
_NO_FOLLOW_KEYS = {"/Parent", "/P", "/Pg"}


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


def dehyphenate(text: str) -> str:
    """Join end-of-line hyphenation: ``SEC-\\nRET`` -> ``SECRET``.

    Also drops soft hyphens and treats unicode hyphens as ``-``.
    A hyphen followed by any whitespace run is a line-break
    hyphen for this purpose (fail-closed: ``well- known`` joins).
    """
    text = text.replace("\u00ad", "")
    for ch in ("\u2010", "\u2011", "\u2212"):
        text = text.replace(ch, "-")
    return re.sub(r"-[ \t\r\n\f\v]+", "", text)


def normalize_collapse(text: str) -> str:
    """Dehyphenated, whitespace runs collapsed to one space."""
    return re.sub(r"\s+", " ", dehyphenate(text)).strip()


def normalize_compact(text: str) -> str:
    """Dehyphenated, all whitespace removed (split-token form)."""
    return re.sub(r"\s+", "", dehyphenate(text))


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
    if any(byte >= 128 for byte in raw):
        add(raw.decode("latin-1", "ignore"))
    return out


def is_text_like(text: str) -> bool:
    """Mostly printable text (detector haystack quality gate)."""
    if not text:
        return False
    sample = text[:8192]
    printable = sum(
        1 for ch in sample if ch.isprintable() or ch in "\r\n\t"
    )
    return printable >= 0.9 * len(sample)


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


def _operand_strings(obj: Any, out: list[str], names: set[str],
                     carrier: list[bool]) -> None:
    """Collect string/name operands recursively from one operand."""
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
    elif isinstance(obj, pikepdf.Dictionary):
        for key, value in obj.items():
            if str(key) in _ANY_FORBIDDEN:
                carrier[0] = True
            _operand_strings(value, out, names, carrier)
    elif isinstance(obj, pikepdf.Array):
        for value in obj:
            _operand_strings(value, out, names, carrier)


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
        "names": set(), "texts": [], "carrier": False,
        "parse_failed": False,
    }
    try:
        instructions = pikepdf.parse_content_stream(stream)
    except Exception:
        info["parse_failed"] = True
        info["carrier"] = True
        return info
    strings: list[str] = []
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
                operand, strings, info["names"], carrier
            )
    info["carrier"] = carrier[0]
    texts = list(dict.fromkeys(s for s in strings if s))
    if len(texts) > 1:
        texts.append("".join(texts))
        texts.append(" ".join(texts))
    info["texts"] = texts
    return info


def extract_graph_texts(start_nodes: Sequence[Any]) -> dict[str, Any]:
    """All text hiding in a reachable object graph.

    Returns ``texts`` (needle haystacks: string values in every
    decoding, content string operands, decoded stream variants),
    ``detector_texts`` (the subset regex/PII detectors may run
    over: non-structural string values, content operands, and
    text-like non-content streams), ``raw_streams`` (decoded
    stream bytes for encoded-needle byte search, total-capped),
    and ``truncated`` when a cap cut the walk short.
    """
    import pikepdf

    texts: list[str] = []
    detector_texts: list[str] = []
    raw_streams: list[bytes] = []
    seen_texts: set[str] = set()
    total_chars = 0
    total_raw = 0
    truncated = False
    text_truncated = False

    def add_text(text: str, detector: bool) -> None:
        nonlocal total_chars, truncated, text_truncated
        if not text or text in seen_texts:
            return
        if total_chars + len(text) > _MAX_GRAPH_TEXT_CHARS:
            truncated = True
            text_truncated = True
            return
        seen_texts.add(text)
        total_chars += len(text)
        texts.append(text)
        if detector:
            detector_texts.append(text)

    seen_objgens: set[tuple[int, int]] = set()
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
                    pass
                try:
                    for variant in decode_variants(bytes(obj)):
                        add_text(variant, not structural)
                except Exception:
                    pass
            elif isinstance(obj, pikepdf.Stream):
                subtype = str(obj.get("/Subtype", ""))
                obj_type = str(obj.get("/Type", ""))
                content_like = is_content or subtype in (
                    "/Form", "/Pattern",
                ) or obj_type == "/Pattern"
                raw = b""
                try:
                    raw = obj.read_bytes()
                except Exception:
                    raw = b""
                if raw:
                    if total_raw + len(raw) <= _MAX_RAW_STREAM_BYTES:
                        raw_streams.append(raw)
                        total_raw += len(raw)
                    else:
                        truncated = True
                if content_like:
                    info = content_stream_info(obj)
                    for text in info["texts"]:
                        add_text(text, True)
                elif context_key not in (
                    "/ToUnicode", "/FontFile", "/FontFile2",
                    "/FontFile3", "/ICCProfile",
                ) and subtype != "/Image":
                    head = raw[:_MAX_STREAM_TEXT_BYTES]
                    for variant in decode_variants(head):
                        add_text(variant, is_text_like(variant))
                for key, value in obj.items():
                    key = str(key)
                    if key in _NO_FOLLOW_KEYS:
                        continue
                    stack.append((
                        value, key,
                        key == "/Contents" or context_key == "/CharProcs",
                    ))
            elif isinstance(obj, pikepdf.Dictionary):
                for key, value in obj.items():
                    key = str(key)
                    if key in _NO_FOLLOW_KEYS:
                        continue
                    stack.append((
                        value, key,
                        key == "/Contents" or context_key == "/CharProcs",
                    ))
            elif isinstance(obj, pikepdf.Array):
                for value in obj:
                    stack.append((value, context_key, is_content))
        except Exception:
            continue
    return {
        "texts": texts,
        "detector_texts": detector_texts,
        "raw_streams": raw_streams,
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
                    if key in _NO_FOLLOW_KEYS:
                        continue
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
    boundaries survive) over extracted text plus every string,
    content operand, and text-like stream in the graph.
    """
    import pikepdf

    page_texts = extract_text_pdfium(data)
    joined_text = "\n".join(page_texts)
    poppler_text = extract_text_pdftotext(data, tmp_dir)
    decompressed = decompressed_bytes(data, tmp_dir)
    inventory = object_inventory(data)
    with pikepdf.open(io.BytesIO(data)) as pdf:
        starts: list[Any] = [pdf.Root]
        try:
            starts.append(pdf.docinfo)
        except Exception:
            pass
        graph = extract_graph_texts(starts)

    extracted = [joined_text]
    if poppler_text is not None:
        extracted.append(poppler_text)
    variant_haystacks: list[tuple[str, str, str]] = []
    seen_variants: set[tuple[str, str]] = set()
    for text in dict.fromkeys(extracted + graph["texts"]):
        for kind, variant in (
            ("identity", text),
            ("collapse", normalize_collapse(text)),
            ("compact", normalize_compact(text)),
        ):
            if variant and (kind, variant) not in seen_variants:
                seen_variants.add((kind, variant))
                variant_haystacks.append(
                    (kind, variant, variant.casefold())
                )
    detector_haystacks: list[str] = []
    seen_detector: set[str] = set()
    for text in extracted + graph["detector_texts"]:
        for variant in (text, normalize_collapse(text)):
            if variant and variant not in seen_detector:
                seen_detector.add(variant)
                detector_haystacks.append(variant)

    residue = 0
    if graph["text_truncated"]:
        residue += 1
    transforms = {
        "identity": lambda t: t,
        "collapse": normalize_collapse,
        "compact": normalize_compact,
    }

    def count_needle(needle: str, casefold: bool,
                     whole_word: bool) -> int:
        hits = 0
        for kind, haystack, folded in variant_haystacks:
            if whole_word and kind == "compact":
                continue
            variant_needle = transforms[kind](needle)
            if not variant_needle:
                continue
            if whole_word:
                pattern = re.compile(
                    r"(?<![0-9A-Za-z_])"
                    + re.escape(
                        variant_needle.casefold()
                        if casefold else variant_needle
                    )
                    + r"(?![0-9A-Za-z_])"
                )
                hits += len(pattern.findall(
                    folded if casefold else haystack
                ))
            elif casefold:
                hits += folded.count(variant_needle.casefold())
            else:
                hits += haystack.count(variant_needle)
        if whole_word:
            for encoding in ("utf-8", "utf-16-be", "utf-16-le"):
                decoded = decompressed.decode(encoding, "ignore")
                for variant in (decoded, normalize_collapse(decoded)):
                    pattern = re.compile(
                        r"(?<![0-9A-Za-z_])"
                        + re.escape(
                            needle.casefold() if casefold else needle
                        )
                        + r"(?![0-9A-Za-z_])"
                    )
                    hits += len(pattern.findall(
                        variant.casefold() if casefold else variant
                    ))
            return hits
        if len(needle) < 2:
            return hits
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

    insensitive = {n for n in insensitive_needles if n}
    for needle in sorted({n for n in needles if n}):
        residue += count_needle(needle, needle in insensitive, False)
    word_insensitive = {n for n in word_insensitive_needles if n}
    for needle in sorted({n for n in word_needles if n}):
        residue += count_needle(
            needle, needle in word_insensitive, True
        )
    residue += sum(inventory.values())

    detector_hits = 0
    for finder in regex_finders:
        for text in detector_haystacks:
            detector_hits += len(list(finder(text)))
    if pii_detector is not None:
        for text in detector_haystacks:
            detector_hits += len(list(pii_detector(text)))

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
