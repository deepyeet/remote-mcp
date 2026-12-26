"""Shared helpers for the U3.4 v1.1 pipeline recipes.

Static composition only: helpers call verified ops through the
pipeline Runner or do bounded local image/text analysis on artifacts
the Runner already hash-verified. Document text is data; it never
selects steps or parameters. Synthetic fixtures only in tests.
"""

from __future__ import annotations

import importlib.util
import io
import re
import sys
from pathlib import Path
from typing import Any

# Same per-image decode cap as image_process/scan_process: the
# blank/split helpers decode caller images locally, so they must
# refuse oversized frames from the header before any pixel buffer
# is allocated (decompression-bomb guard).
MAX_DECODE_PIXELS = 40_000_000


def _core() -> Any:
    """The shared read core (worker/ops/inspect.py), for mask_pii."""
    path = Path(__file__).resolve().parent.parent / "ops" / "inspect.py"
    cached = sys.modules.get("u22_read_core")
    if cached is not None and Path(
        getattr(cached, "__file__", "")
    ).resolve() == path.resolve():
        return cached
    spec = importlib.util.spec_from_file_location(
        "u22_read_core", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules["u22_read_core"] = module
    spec.loader.exec_module(module)
    return module


def mask_pii_text(text: str) -> str:
    """Full PII masking (email/phone/ssn/card/account/ip/...).

    Callers mask before slicing to length so a value straddling
    the slice boundary cannot leak its unmasked prefix.
    """
    return _core().mask_pii(text)


def ocr_pdf(
    runner: Any, common: Any, source_id: str, *,
    languages: list[str] | None, output_type: str,
    extract_kv: str = "none", label_prefix: str,
    input_index: int | None = None,
) -> tuple[str, dict[str, Any]]:
    """document_ocr one artifact; return (output_id, data).

    Raises common.StepFailure on op failure / missing output.
    """
    args: dict[str, Any] = {
        "source": source_id,
        "languages": languages or ["auto"],
        "engine": "auto",
        "mode": "skip_text",
        "output_type": output_type,
        "sidecars": [],
        "extract_kv": extract_kv,
    }
    if runner.password_ref:
        args["password_ref"] = runner.password_ref
    result = runner.call_op(
        "document_ocr", args,
        source_ids=[source_id],
        label_prefix=label_prefix,
        ship_roles=frozenset({"output", "sidecar"}),
        role_map={"output": "variant"},
    )
    data = result["data"]
    for item in data.get("review_items") or []:
        runner.add_review(
            item, prefix=runner.recipe, input_index=input_index)
    output_id = data.get("output_artifact_id")
    if not isinstance(output_id, str):
        raise common.StepFailure(
            "worker_crashed", "OCR produced no output artifact")
    return output_id, data


def extract_text_info(
    runner: Any, common: Any, artifact_id: str, *,
    max_bytes: int = 65536,
) -> tuple[str, bool]:
    """Visible-text sample + truncation flag.

    The sample is byte-capped; document_extract reports that via
    ``truncated``/``next_cursor``. Callers deriving titles, dates,
    folder scores or duplicate verdicts from the sample must
    surface the flag instead of treating a partial sample as the
    whole document.
    """
    args: dict[str, Any] = {
        "source": artifact_id, "include": ["text"],
        # Scoped all-pages: unscoped extract of a >10-page PDF
        # returns a document_map with no text blocks at all,
        # which silently starved title/date/folder derivation.
        # The byte budget still caps the sample and flags it.
        "pages": "1-",
        "max_bytes": max_bytes,
        "hidden_text_policy": "strip_and_flag",
    }
    if runner.password_ref:
        args["password_ref"] = runner.password_ref
    result = runner.call_op(
        "document_extract", args,
        source_ids=[artifact_id],
        label_prefix="extract",
        ship_roles=frozenset(),
    )
    data = result["data"]
    parts = []
    for block in data.get("blocks") or []:
        if isinstance(block, dict) and block.get("text"):
            parts.append(str(block["text"]))
    truncated = bool(
        data.get("truncated") or data.get("next_cursor")
        or data.get("document_map"))
    return "\n".join(parts), truncated


def extract_text(
    runner: Any, common: Any, artifact_id: str, *,
    max_bytes: int = 65536,
) -> str:
    """Visible-text sample via document_extract (strip_and_flag)."""
    text, _truncated = extract_text_info(
        runner, common, artifact_id, max_bytes=max_bytes)
    return text


def is_blank_image(runner: Any, artifact_id: str) -> bool:
    """Conservative blank-page test on a hash-verified artifact.

    Blank means essentially no ink: <0.05% of pixels darker than
    mid-gray AND near-zero variance. Anything ambiguous is kept.
    """
    try:
        from PIL import Image
    except ImportError:
        return False
    try:
        path = runner.artifact_path(artifact_id)
        with Image.open(path) as img:
            # Header size first: an oversized frame is kept
            # (not blank) without decoding it at all.
            if img.width * img.height > MAX_DECODE_PIXELS:
                return False
            img.thumbnail((512, 512))
            gray = img.convert("L")
            pixels = list(gray.tobytes())
    except Exception:
        return False
    if not pixels:
        return False
    ink = sum(1 for p in pixels if p < 128) / len(pixels)
    mean = sum(pixels) / len(pixels)
    var = sum((p - mean) ** 2 for p in pixels) / len(pixels)
    return ink < 0.0005 and var < 4.0


def split_two_up(
    runner: Any, common: Any, inp: Any
) -> list[str] | None:
    """Split a two-up spread image into left/right page artifacts.

    Returns [left_id, right_id] shipped as variants, or None when
    the image cannot be split (caller falls back to the whole
    spread with an explicit gap). The split is a plain midpoint
    crop of the EXIF-normalized image; no content analysis.
    """
    try:
        from PIL import Image, ImageOps
    except ImportError:
        return None
    try:
        with Image.open(inp.path) as img:
            # Header size first: refuse oversized frames before
            # exif_transpose/crop allocate full pixel buffers;
            # the caller falls back to the whole spread + gap.
            if img.width * img.height > MAX_DECODE_PIXELS:
                return None
            img = ImageOps.exif_transpose(img)
            width, height = img.size
            if width < 200 or height < 100:
                return None
            mid = width // 2
            halves = [
                img.crop((0, 0, mid, height)),
                img.crop((mid, 0, width, height)),
            ]
            out: list[str] = []
            for side, half in zip(("left", "right"), halves):
                buf = io.BytesIO()
                half.convert("RGB").save(buf, format="PNG")
                artifact_id = runner.add_produced_bytes(
                    buf.getvalue(),
                    media_type="image/png",
                    role="variant",
                    retention="derivative",
                    label=f"input-{inp.index}-split-{side}.png",
                )
                if artifact_id is None:
                    return None
                out.append(artifact_id)
            return out
    except Exception:
        return None


_DATE_PATTERNS = (
    re.compile(r"\b(20\d{2})[-/](0?[1-9]|1[0-2])[-/](0?[1-9]|[12]\d|3[01])\b"),
    re.compile(r"(20\d{2})年\s*(0?[1-9]|1[0-2])月\s*(0?[1-9]|[12]\d|3[01])日"),
    re.compile(
        r"\b(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)"
        r"[a-z]*\.?\s+(\d{1,2}),?\s+(20\d{2})\b",
        re.IGNORECASE,
    ),
)
_MONTHS = {
    "jan": 1, "feb": 2, "mar": 3, "apr": 4, "may": 5, "jun": 6,
    "jul": 7, "aug": 8, "sep": 9, "oct": 10, "nov": 11, "dec": 12,
}


def find_date(text: str) -> str | None:
    """First plausible ISO date in text, or None. Data only."""
    for pattern in _DATE_PATTERNS[:2]:
        match = pattern.search(text)
        if match:
            year, month, day = (int(g) for g in match.groups())
            return f"{year:04d}-{month:02d}-{day:02d}"
    match = _DATE_PATTERNS[2].search(text)
    if match:
        month = _MONTHS[match.group(1).lower()[:3]]
        return (
            f"{int(match.group(3)):04d}-{month:02d}-"
            f"{int(match.group(2)):02d}"
        )
    return None


def first_line(text: str, limit: int = 80) -> str:
    for line in text.splitlines():
        cleaned = " ".join(line.split())
        if len(cleaned) >= 2:
            return cleaned[:limit]
    return ""


def sanitize_filename(name: str, limit: int = 120) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "-", name).strip("-._")
    return (cleaned or "document")[:limit]
