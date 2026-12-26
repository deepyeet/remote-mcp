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
   the same streams qdf would expose), for every needle in UTF-8
   and UTF-16BE, plus a split-halves check for long needles (a
   token split across two TJ strings must not survive as halves).
3. Detector re-run: caller-supplied regex patterns and PII detector
   over the extracted text.
4. Clean object inventory: no document-level hidden channel keys
   (Info/XMP, Outlines, Names/EmbeddedFiles, AcroForm,
   OCProperties, OpenAction, AA, AF, Perms, JavaScript) and no
   page-level Annots/Thumb/Metadata/PieceInfo/AA/AF anywhere in
   the reachable graph, plus a single-revision check (exactly one
   %%EOF / startxref tail, i.e. no incremental history).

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
# Keys forbidden on ANY reachable dictionary.
_ANY_FORBIDDEN = {
    "/JS": "annotations",
    "/JavaScript": "annotations",
    "/EmbeddedFile": "embedded_files",
    "/Filespec": "embedded_files",
}

_MAX_WALK_STEPS = 500_000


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
        # typed hidden-channel streams/dicts.
        seen: set[tuple[int, int]] = set()
        stack: list[Any] = [root]
        steps = 0
        while stack:
            steps += 1
            if steps > _MAX_WALK_STEPS:
                counts["body_text"] += 1
                break
            obj = stack.pop()
            try:
                og = obj.objgen
            except Exception:
                og = (0, 0)
            if og != (0, 0):
                if og in seen:
                    continue
                seen.add(og)
            if isinstance(obj, pikepdf.Dictionary):
                obj_type = str(obj.get("/Type", ""))
                subtype = str(obj.get("/Subtype", ""))
                if obj_type == "/Metadata" or subtype == "/XML":
                    counts["xmp_metadata"] += 1
                if obj_type == "/EmbeddedFile":
                    counts["embedded_files"] += 1
                if obj_type == "/Annot" or (
                    subtype in ("/Text", "/FreeText", "/FileAttachment",
                                "/Widget", "/Link", "/Stamp")
                    and "/Rect" in obj
                ):
                    counts["annotations"] += 1
                if "/FT" in obj and "/T" in obj:
                    counts["acroform_values"] += 1
                for key, value in obj.items():
                    channel = _ANY_FORBIDDEN.get(str(key))
                    if channel:
                        counts[channel] += 1
                    stack.append(value)
            elif isinstance(obj, pikepdf.Array):
                stack.extend(list(obj))
            elif isinstance(obj, pikepdf.Stream):
                # Stream dict keys ride on the stream object itself.
                obj_type = str(obj.get("/Type", ""))
                subtype = str(obj.get("/Subtype", ""))
                if obj_type == "/Metadata" or subtype == "/XML":
                    counts["xmp_metadata"] += 1
                if obj_type == "/EmbeddedFile":
                    counts["embedded_files"] += 1
                for key, value in obj.items():
                    channel = _ANY_FORBIDDEN.get(str(key))
                    if channel:
                        counts[channel] += 1
                    stack.append(value)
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
    """
    unique_needles = sorted({n for n in needles if n})
    page_texts = extract_text_pdfium(data)
    joined_text = "\n".join(page_texts)
    poppler_text = extract_text_pdftotext(data, tmp_dir)
    decompressed = decompressed_bytes(data, tmp_dir)
    inventory = object_inventory(data)

    residue = 0
    # Needle routes: extracted text (pdfium + poppler), raw bytes,
    # decompressed bytes; UTF-8 + UTF-16BE; split halves for long
    # needles in decompressed bytes. Single-character needles are
    # counted in extracted text only (raw-byte search for one
    # letter is meaningless); location already burned every page
    # containing them, so any extracted survivor is residue.
    haystacks_text = [joined_text]
    if poppler_text is not None:
        haystacks_text.append(poppler_text)
    for needle in unique_needles:
        for haystack in haystacks_text:
            residue += haystack.count(needle)
        if len(needle) < 2:
            continue
        for encoding in ("utf-8", "utf-16-be"):
            encoded = needle.encode(encoding, "ignore")
            if encoded:
                residue += data.count(encoded)
                residue += decompressed.count(encoded)
        if len(needle) >= 12:
            half = len(needle) // 2
            head = needle[:half].encode()
            tail = needle[half:].encode()
            if decompressed.count(head) and decompressed.count(tail):
                residue += 1
    # Whole-word needles: standalone-word matches in extracted
    # text and in decompressed bytes decoded both ways (covers
    # metadata/attachment/annotation survivors).
    decompressed_texts = [
        decompressed.decode("utf-8", "ignore"),
        decompressed.decode("utf-16-be", "ignore"),
    ]
    for needle in sorted({n for n in word_needles if n}):
        pattern = re.compile(
            r"(?<![0-9A-Za-z_])" + re.escape(needle)
            + r"(?![0-9A-Za-z_])"
        )
        for haystack in haystacks_text + decompressed_texts:
            residue += len(pattern.findall(haystack))
    residue += sum(inventory.values())

    detector_hits = 0
    for finder in regex_finders:
        for text in haystacks_text:
            detector_hits += len(list(finder(text)))
    if pii_detector is not None:
        for text in haystacks_text:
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
