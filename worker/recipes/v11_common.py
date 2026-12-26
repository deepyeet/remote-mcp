"""Shared helpers for the U3.4 v1.1 pipeline recipes.

Static composition only: helpers call verified ops through the
pipeline Runner or do bounded local image/text analysis on artifacts
the Runner already hash-verified. Document text is data; it never
selects steps or parameters. Synthetic fixtures only in tests.
"""

from __future__ import annotations

import io
import re
from typing import Any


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


def extract_text(
    runner: Any, common: Any, artifact_id: str, *,
    max_bytes: int = 65536,
) -> str:
    """Visible-text sample via document_extract (strip_and_flag)."""
    args: dict[str, Any] = {
        "source": artifact_id, "include": ["text"],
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
    parts = []
    for block in result["data"].get("blocks") or []:
        if isinstance(block, dict) and block.get("text"):
            parts.append(str(block["text"]))
    return "\n".join(parts)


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
            gray = img.convert("L")
            gray.thumbnail((512, 512))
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
