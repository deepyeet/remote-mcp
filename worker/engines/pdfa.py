"""PDF/A conversion + advisory verdicts via OCRmyPDF internal (U2.4).

Locked guardrails (maintainer default-lock):

- OCRmyPDF runs Ghostscript-free: ``--pdfa-backend internal``
  (pikepdf.pdfa), ``--jobs 1``, ``TMPDIR`` inside the job tmp dir,
  ``--rasterizer pypdfium`` (never Ghostscript), ``-O0`` (no
  pngquant/jbig2/unpaper optimization chain -- unpaper is absent from
  the default image because Debian unpaper pulls GPL x264/x265).
  Verified on the pinned build (OCRmyPDF 17.15.1, image
  ``remote-mcp-doc-worker:u21b-73089fe``, no ``gs``/``unpaper``):
  scanned PDF -> PDF/A-2b succeeds and ``pikepdf.pdfa.check`` passes;
  a born-digital PDF with an unembedded Type 1 font fails internal
  conversion honestly (``not_checked``, exit 10) instead of
  fabricating a pass.
- If OCRmyPDF is unavailable, or internal conversion cannot produce
  PDF/A for this input (the step that would need Ghostscript),
  ``pdfa-2b`` fails closed with ``MissingDependency`` and
  ``output_type: "pdf"`` keeps working. A pass is never fabricated.
- Every PDF/A output is checked with ``pikepdf.pdfa.check(pdf, "2b")``
  and reported honestly (``pass`` / ``fail`` / ``not_checked``;
  ``not_checked`` is never promoted to ``pass``). Until U2.0c proves
  veraPDF 2b agreement, the claim vocabulary is ``claim_unverified``:
  a pikepdf advisory pass is NOT a veraPDF-verified PDF/A-2b claim,
  and the op review-routes it as such.
"""

from __future__ import annotations

import io
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Callable

CLAIM_UNVERIFIED = "claim_unverified"


class MissingDependency(RuntimeError):
    """OCRmyPDF unavailable or PDF/A step needs an absent dependency."""


class OcrTimeout(RuntimeError):
    """OCRmyPDF exceeded the job deadline budget (classified
    ``timeout``, never ``missing_dependency``)."""


class PdfaConversionFailed(MissingDependency):
    """Internal backend could not confirm PDF/A for this input."""


def _ocrmypdf_binary() -> str | None:
    found = shutil.which("ocrmypdf")
    if found:
        return found
    # Venv layout (host tests): the console script sits beside the
    # interpreter even when the venv bin dir is not on PATH.
    sibling = Path(sys.executable).parent / "ocrmypdf"
    return str(sibling) if sibling.is_file() else None


def ocrmypdf_available() -> bool:
    return _ocrmypdf_binary() is not None


def pdfa_claim(data: bytes) -> str | None:
    """XMP pdfaid claim in the file, e.g. ``2B``; None if unclaimed."""
    m = re.search(
        rb"<pdfaid:part>(\d)</pdfaid:part>\s*"
        rb"<pdfaid:conformance>([ABU])</pdfaid:conformance>",
        data,
    )
    if not m:
        return None
    return f"{m.group(1).decode()}{m.group(2).decode()}"


def check_pdfa(data: bytes) -> dict[str, Any]:
    """Advisory pikepdf.pdfa check. Returns verdict + findings.

    Verdict is one of ``pass`` / ``fail`` / ``not_checked`` exactly as
    pikepdf reports it; any checker error is ``not_checked`` (never
    ``pass``). ``claim`` is the file's own XMP claim and
    ``claim_status`` is always ``claim_unverified`` pre-U2.0c.
    """
    verdict = "not_checked"
    findings: list[dict[str, str]] = []
    try:
        import pikepdf
        import pikepdf.pdfa as pdfa

        with pikepdf.open(io.BytesIO(data)) as pdf:
            report = pdfa.check(pdf, "2b")
            verdict = str(report.verdict)
            if verdict not in ("pass", "fail", "not_checked"):
                verdict = "not_checked"
            findings = [
                {"rule": str(f.rule)[:128], "kind": str(f.kind)[:64]}
                for f in report.findings[:32]
            ]
    except Exception:
        verdict = "not_checked"
        findings = []
    return {
        "verdict": verdict,
        "findings": findings,
        "claim": pdfa_claim(data),
        "claim_status": CLAIM_UNVERIFIED,
        "validator": "pikepdf.pdfa",
        "verapdf_verified": False,
    }


def run_ocrmypdf(
    *,
    input_path: Path,
    output_path: Path,
    tmp_dir: Path,
    mode: str,
    output_type: str,
    ocr_engine: str,
    languages: list[str],
    plugin_path: Path | None = None,
    extra_env: dict[str, str] | None = None,
    image_dpi: int | None = None,
    timeout_sec: float = 600.0,
    on_poll: Callable[[], None] | None = None,
) -> None:
    """Run OCRmyPDF Ghostscript-free. Raises MissingDependency.

    ``mode`` is the frozen tool mode (skip_text/redo_ocr/force_ocr);
    ``output_type`` is pdfa-2b or pdf; ``ocr_engine`` is rapidocr
    (our pinned plugin) or tesseract (builtin, explicit opt-in only
    -- the op decides, this runner never selects tesseract itself).
    """
    binary = _ocrmypdf_binary()
    if binary is None:
        raise MissingDependency("ocrmypdf is not installed")
    tmp_dir.mkdir(parents=True, exist_ok=True)
    argv = [
        binary,
        "--jobs", "1",
        "--pdfa-backend", "internal",
        "--rasterizer", "pypdfium",
        "--output-type", "pdfa-2" if output_type == "pdfa-2b" else "pdf",
        "--optimize", "0",
        "--ocr-engine", ocr_engine,
        "--language", "+".join(languages) if languages else "eng",
        "--quiet",
    ]
    if mode == "skip_text":
        argv.append("--skip-text")
    elif mode == "redo_ocr":
        argv.append("--redo-ocr")
    elif mode == "force_ocr":
        argv.append("--force-ocr")
    else:
        raise ValueError(f"unknown ocr mode: {mode!r}")
    if plugin_path is not None:
        argv += ["--plugin", str(plugin_path)]
    if image_dpi:
        argv += ["--image-dpi", str(int(image_dpi))]
    argv += [str(input_path), str(output_path)]

    env = dict(os.environ)
    env["TMPDIR"] = str(tmp_dir)
    # Offline by construction: force (never setdefault -- a hostile
    # or stale parent env must not re-enable downloads/network).
    env["HF_HUB_OFFLINE"] = "1"
    env["TRANSFORMERS_OFFLINE"] = "1"
    env["HF_HUB_DISABLE_TELEMETRY"] = "1"
    if extra_env:
        env.update(extra_env)
    try:
        from engines._proc import run_group
    except ImportError:  # package layout
        from worker.engines._proc import run_group  # type: ignore[no-redef]
    try:
        proc = run_group(
            argv,
            timeout_sec=max(0.05, timeout_sec),
            env=env,
            cwd=str(tmp_dir),
            on_poll=on_poll,
        )
    except subprocess.TimeoutExpired as exc:
        raise OcrTimeout("ocrmypdf timed out") from exc
    except OSError as exc:
        raise MissingDependency("ocrmypdf could not be executed") from exc
    if proc.returncode != 0 or not output_path.is_file():
        stderr = proc.stderr.decode("utf-8", "replace")
        if output_type == "pdfa-2b" and (
            "PdfaConversionFailed" in stderr
            or "could not produce PDF/A" in stderr
            or "Ghostscript" in stderr
        ):
            raise PdfaConversionFailed(
                "pdfa-2b internal conversion could not confirm PDF/A "
                "for this input without Ghostscript; retry with "
                "output_type pdf"
            )
        # Never echo subprocess output (may contain document text or
        # host paths); report only the exit class.
        raise MissingDependency(
            f"ocrmypdf failed with exit code {proc.returncode}"
        )
