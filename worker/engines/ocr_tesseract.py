"""Tesseract 5.3.0 opt-in engine (U2.4).

Locked guardrail (maintainer default-lock): Tesseract is default OFF under
``engine: "auto"`` -- RapidOCR PP-OCRv6-small is the sole primary.
Tesseract runs only on explicit ``engine: "tesseract"``, an explicit
vertical-Japanese request (``jpn_vert`` / ``jpn-vert`` language), or
an explicit cross-check. In cross-check mode it never silently
overwrites RapidOCR totals/dates: any total/date discrepancy is
reported for review routing, and the RapidOCR fields stand.

This module is the direct subprocess wrapper (TSV word boxes grouped
into lines) used for cross-checks and explicit trials. The
``document_ocr`` op's primary Tesseract path goes through OCRmyPDF's
builtin tesseract engine (same pinned binary/traineddata) so the
text layer geometry and PDF/A conversion stay in one pipeline.
"""

from __future__ import annotations

import csv
import io
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

# Frozen on tune (U2.0c calibration): uniform block of text, the
# receipt layout. Changing this requires tune evidence, never
# held-out tuning.
PSM = 6

# Requested language token -> tesseract traineddata name. Only the
# pinned Debian traineddata set ships (eng/jpn/jpn_vert/chi_sim/
# chi_tra); anything else fails closed instead of guessing.
LANGUAGE_MAP = {
    "en": "eng",
    "eng": "eng",
    "ja": "jpn",
    "jpn": "jpn",
    "jpn_vert": "jpn_vert",
    "jpn-vert": "jpn_vert",
    "ja-vertical": "jpn_vert",
    "zh": "chi_sim",
    "zh-hans": "chi_sim",
    "chi_sim": "chi_sim",
    "zh-hant": "chi_tra",
    "chi_tra": "chi_tra",
}


class MissingDependency(RuntimeError):
    """Tesseract binary or traineddata unavailable."""


class OcrTimeout(RuntimeError):
    """Tesseract exceeded its deadline budget (classified
    ``timeout``, never ``missing_dependency``)."""


def tesseract_languages(requested: list[str] | None) -> list[str]:
    """Map requested languages to traineddata names (deduped, ordered).

    ``auto`` maps to eng+jpn+chi_sim only when Tesseract was explicitly
    selected -- the caller decides opt-in; this function never decides
    to run Tesseract by itself.
    """
    if not requested or requested == ["auto"]:
        return ["eng", "jpn", "chi_sim"]
    out: list[str] = []
    for token in requested:
        key = str(token).strip().lower()
        if key == "auto":
            continue
        mapped = LANGUAGE_MAP.get(key)
        if mapped is None:
            # Primary-subtag fallback: ja-JP -> jpn, zh-TW -> chi_tra.
            primary = key.split("-")[0]
            if key.startswith("zh-") and any(
                part in key for part in ("hant", "tw", "hk", "mo")
            ):
                mapped = "chi_tra"
            else:
                mapped = LANGUAGE_MAP.get(primary)
        if mapped is None:
            raise MissingDependency(
                f"no pinned tesseract traineddata for language {token!r}"
            )
        if mapped not in out:
            out.append(mapped)
    return out or ["eng"]


def is_vertical_request(requested: list[str] | None) -> bool:
    return any(
        str(t).strip().lower() in ("jpn_vert", "jpn-vert", "ja-vertical")
        for t in (requested or [])
    )


def available() -> bool:
    return shutil.which("tesseract") is not None


def ocr_image_tsv(
    image_path: Path,
    languages: list[str],
    *,
    timeout_sec: float = 120.0,
    tmp_dir: Path | None = None,
    page: int = 1,
) -> list[dict[str, Any]]:
    """OCR one page image with Tesseract TSV output -> lines.

    Words are grouped by (block, paragraph, line); line score is the
    mean word confidence / 100. No shell; TMPDIR is confined to the
    job tmp dir when given.
    """
    binary = shutil.which("tesseract")
    if binary is None:
        raise MissingDependency("tesseract binary is not installed")
    langs = tesseract_languages(languages)
    env = dict(os.environ)
    if tmp_dir is not None:
        env["TMPDIR"] = str(tmp_dir)
    env.setdefault("OMP_THREAD_LIMIT", "1")
    argv = [
        binary,
        str(image_path),
        "stdout",
        "-l",
        "+".join(langs),
        "--psm",
        str(PSM),
        "tsv",
    ]
    try:
        from engines._proc import run_group
    except ImportError:  # package layout
        from worker.engines._proc import run_group  # type: ignore[no-redef]
    try:
        proc = run_group(argv, timeout_sec=max(0.05, timeout_sec), env=env)
    except subprocess.TimeoutExpired as exc:
        raise OcrTimeout("tesseract timed out") from exc
    except OSError as exc:
        raise MissingDependency("tesseract could not be executed") from exc
    if proc.returncode != 0:
        raise MissingDependency(
            "tesseract failed (missing traineddata or unreadable image)"
        )
    return parse_tsv(proc.stdout.decode("utf-8", "replace"), page=page)


def parse_tsv(tsv_text: str, page: int = 1) -> list[dict[str, Any]]:
    """Group Tesseract TSV words into lines (pure; unit-tested)."""
    reader = csv.DictReader(io.StringIO(tsv_text), delimiter="\t")
    grouped: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
    order: list[tuple[str, str, str]] = []
    for row in reader:
        try:
            if int(row.get("level") or 0) != 5:
                continue
            conf = float(row.get("conf") or -1)
            text = (row.get("text") or "").strip()
            if not text or conf < 0:
                continue
            word = {
                "text": text,
                "conf": conf,
                "left": float(row.get("left") or 0),
                "top": float(row.get("top") or 0),
                "width": float(row.get("width") or 0),
                "height": float(row.get("height") or 0),
            }
        except (TypeError, ValueError):
            continue
        key = (
            row.get("block_num") or "0",
            row.get("par_num") or "0",
            row.get("line_num") or "0",
        )
        if key not in grouped:
            grouped[key] = []
            order.append(key)
        grouped[key].append(word)
    lines: list[dict[str, Any]] = []
    for key in order:
        words = grouped[key]
        # CJK words join without spaces; Latin words with spaces.
        joined = ""
        for word in words:
            if joined and not _is_cjk(joined[-1]) and not _is_cjk(word["text"][0]):
                joined += " "
            joined += word["text"]
        lines.append(
            {
                "text": joined,
                "score": sum(w["conf"] for w in words) / len(words) / 100.0,
                "page": page,
                "bbox": [
                    min(w["left"] for w in words),
                    min(w["top"] for w in words),
                    max(w["left"] + w["width"] for w in words),
                    max(w["top"] + w["height"] for w in words),
                ],
            }
        )
    lines.sort(key=lambda ln: (round(ln["bbox"][1] / 12), ln["bbox"][0]))
    return lines


def _is_cjk(ch: str) -> bool:
    return (
        "\u3040" <= ch <= "\u30ff"
        or "\u4e00" <= ch <= "\u9fff"
        or "\uac00" <= ch <= "\ud7a3"
    )


def cross_check(
    primary_lines: list[dict[str, Any]],
    tesseract_lines: list[dict[str, Any]],
    language: str | None = "auto",
) -> dict[str, Any]:
    """Compare RapidOCR (primary) vs Tesseract receipt fields.

    Returns ``{discrepancies: [...], primary_total, primary_date,
    tesseract_total, tesseract_date}``. The primary fields always
    stand; a discrepancy is a review-routing signal, never an
    overwrite.
    """
    # Import here to keep this module importable without the KV
    # engine in minimal contexts; both ship together in U2.4.
    try:
        from worker.engines import receipt_kv
    except ImportError:  # flat layout (worker/ on sys.path)
        from engines import receipt_kv  # type: ignore[no-redef]

    primary = receipt_kv.extract_kv(primary_lines, language)
    other = receipt_kv.extract_kv(tesseract_lines, language)
    discrepancies: list[str] = []
    for field in ("total", "date"):
        p_val = primary["fields"].get(field)
        t_val = other["fields"].get(field)
        if p_val is not None and t_val is not None and p_val != t_val:
            discrepancies.append(f"{field}_discrepancy")
        elif p_val is None and t_val is not None:
            discrepancies.append(f"{field}_only_in_tesseract")
    return {
        "discrepancies": discrepancies,
        "primary_total": primary["fields"].get("total"),
        "primary_date": primary["fields"].get("date"),
        "tesseract_total": other["fields"].get("total"),
        "tesseract_date": other["fields"].get("date"),
    }
