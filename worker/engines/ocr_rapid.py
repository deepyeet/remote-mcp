"""RapidOCR PP-OCRv6 primary engine + OCRmyPDF plugin (U2.4).

Locked defaults (maintainer default-lock, Plan v3): PP-OCRv6-small det/rec +
PP-OCRv4 cls (``ch_ppocr_mobile_v2.0_cls_mobile.onnx``) at
``limit_side_len=736, box_thresh=0.5, unclip_ratio=1.6``. Models are
loaded ONLY from the read-only models mount, SHA-256 verified against
the pins below (bound to ``deploy/doc-worker/models/MANIFEST.sha256``
for small/cls) before any execution; a missing or mismatched model
fails closed (``ModelMissing``), never a runtime download. Zero
standalone dict/font files: the dictionary is embedded in the rec
ONNX.

``rapidocr_tiny`` is hard-rejected for ja/zh/auto (its registry
language list excludes Japanese; the plan forbids zh/auto too) --
enforced in ``check_router`` before any model resolution, and the
frozen tool schema does not even offer a tiny engine.
``rapidocr_medium`` is explicit escalation only: its pins are known
(U0.4 prototype) but the models are not in the v1.0 manifest/mount,
so medium fails closed ``model_missing`` until a manifest bump ships
them -- it never downloads.

OCRmyPDF integration: this module doubles as an OCRmyPDF plugin
(``--plugin <this file>``). The builtin OCRmyPDF RapidOCR engine is
deliberately NOT used: it downloads models on first use, skips the
cls model, and uses different detection parameters than the locked
defaults. The plugin receives its configuration via environment
(``REMOTE_MCP_OCR_MODELS_DIR``, ``REMOTE_MCP_OCR_ENGINE_SIZE``,
``REMOTE_MCP_OCR_LINES_DIR``) set by ``worker/ops/ocr.py``; per-page
lines are written as JSON into the lines dir (inside the job tmp dir)
so the op can run receipt KV / sidecars / confidence on exactly the
lines that were grafted into the PDF text layer.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path
from typing import Any

# Locked detection parameters (U2.0b heldout_v2 evidence).
LIMIT_SIDE_LEN = 736
BOX_THRESH = 0.5
UNCLIP_RATIO = 1.6
INTRA_OP_THREADS = 4

# filename -> sha256. Small/cls are bound in MANIFEST.sha256; medium
# pins come from the U0.4 prototype registry (not shipped in v1.0).
MODEL_PINS: dict[str, dict[str, tuple[str, str]]] = {
    "small": {
        "det": (
            "PP-OCRv6_det_small.onnx",
            "090f04abcd9d9a7498bc4ebf677e4cb9bdce1fe4197ddb7e529f1ef44e1ff94f",
        ),
        "rec": (
            "PP-OCRv6_rec_small.onnx",
            "6f327246b50388f3c176ae304bd95767ea6dc0c9ae92153ef8cbe210b3c14884",
        ),
    },
    "medium": {
        "det": (
            "PP-OCRv6_det_medium.onnx",
            "92078b7355007ccfffcd4c8cd441a3afd4538904d06881b29a155e1e679907c2",
        ),
        "rec": (
            "PP-OCRv6_rec_medium.onnx",
            "eef444829dbbe18d7fea59a3f6eb75647518d2b3a9568d27c92e42940204894b",
        ),
    },
}
CLS_PIN = (
    "ch_ppocr_mobile_v2.0_cls_mobile.onnx",
    "e47acedf663230f8863ff1ab0e64dd2d82b838fceb5957146dab185a89d6215c",
)
TINY_FORBIDDEN_LANGS = frozenset({"ja", "zh", "auto"})


class RouterReject(ValueError):
    """Engine/language combination forbidden by the locked router."""


class ModelMissing(RuntimeError):
    """Pinned model absent or hash-mismatched in the models mount."""


def normalize_language(language: str | None) -> str:
    if not language:
        return "auto"
    primary = re.split(r"[-_]", str(language).strip().lower())[0]
    aliases = {"jpn": "ja", "eng": "en", "chi": "zh", "zho": "zh"}
    primary = aliases.get(primary, primary)
    return primary if primary in ("ja", "zh", "en", "auto") else "auto"


def check_router(model_size: str, languages: list[str] | str | None) -> None:
    """Hard-reject tiny for ja/zh/auto; unknown sizes reject too."""
    if model_size == "tiny":
        langs = [languages] if isinstance(languages, str) else (languages or ["auto"])
        for lang in langs:
            if normalize_language(lang) in TINY_FORBIDDEN_LANGS:
                raise RouterReject(
                    "rapidocr_tiny hard-rejected for ja/zh/auto language OCR"
                )
        raise RouterReject("rapidocr_tiny is not a v1.0 engine")
    if model_size not in MODEL_PINS:
        raise RouterReject(f"unknown rapidocr model size: {model_size!r}")


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def resolve_models(models_dir: Path, size: str = "small") -> dict[str, Path]:
    """Resolve + hash-verify det/rec/cls from the models mount only.

    Symlinked model files are refused (hash-to-file binding: the
    manifest filename is the only name a model may be served under).
    """
    if size not in MODEL_PINS:
        raise RouterReject(f"unknown rapidocr model size: {size!r}")
    # Refuse symlinked components anywhere in the models-dir path,
    # not just the final model file: a symlinked directory would
    # silently redirect the hash-verified mount elsewhere.
    cursor = Path(models_dir)
    parts = cursor.parts
    probe = Path(parts[0]) if parts else cursor
    for part in parts[1:]:
        probe = probe / part
        if probe.is_symlink():
            raise ModelMissing("models dir path contains a symlink")
    if cursor.is_symlink():
        raise ModelMissing("models dir path contains a symlink")
    paths: dict[str, Path] = {}
    wanted = dict(MODEL_PINS[size])
    wanted["cls"] = CLS_PIN
    for role, (filename, sha) in wanted.items():
        candidate = Path(models_dir) / filename
        try:
            present = candidate.is_file() and not candidate.is_symlink()
        except OSError:
            present = False
        if not present:
            raise ModelMissing(
                f"rapidocr {size} {role} model not in models mount"
            )
        try:
            digest = _sha256_file(candidate)
        except OSError as exc:
            raise ModelMissing(
                f"rapidocr {size} {role} model unreadable"
            ) from exc
        if digest != sha:
            raise ModelMissing(
                f"rapidocr {size} {role} model hash mismatch"
            )
        paths[role] = candidate
    return paths


def make_engine(models_dir: Path, size: str = "small") -> Any:
    """Build a RapidOCR engine on the pinned, verified models."""
    paths = resolve_models(Path(models_dir), size)
    try:
        from rapidocr import RapidOCR
    except ImportError as exc:
        raise ModelMissing("rapidocr package is not installed") from exc
    params = {
        "Global.log_level": "error",
        "Det.model_path": str(paths["det"]),
        "Rec.model_path": str(paths["rec"]),
        "Cls.model_path": str(paths["cls"]),
        "Det.limit_side_len": LIMIT_SIDE_LEN,
        "Det.box_thresh": BOX_THRESH,
        "Det.unclip_ratio": UNCLIP_RATIO,
        "EngineConfig.onnxruntime.intra_op_num_threads": INTRA_OP_THREADS,
        "EngineConfig.onnxruntime.inter_op_num_threads": 1,
    }
    return RapidOCR(params=params)


def ocr_image(engine: Any, image: Any, page: int = 1) -> list[dict[str, Any]]:
    """OCR one page image (numpy HxWx3 RGB or PIL Image) -> lines.

    Lines carry ``text``, ``score``, ``page`` (1-indexed) and ``bbox``
    [x0, y0, x1, y1] in image pixels, sorted in reading order.
    RapidOCR expects BGR-ordered arrays (cv2 convention).
    """
    import numpy as np

    if hasattr(image, "convert"):  # PIL Image
        arr = np.asarray(image.convert("RGB"))
    else:
        arr = np.asarray(image)
    if arr.ndim == 2:
        arr = np.stack([arr] * 3, axis=-1)
    result = engine(arr[:, :, ::-1].copy())
    lines: list[dict[str, Any]] = []
    if result is None or not getattr(result, "txts", None):
        return lines
    for box, text, score in zip(result.boxes, result.txts, result.scores):
        xs = [float(p[0]) for p in box]
        ys = [float(p[1]) for p in box]
        lines.append(
            {
                "text": str(text),
                "score": float(score),
                "page": page,
                "bbox": [min(xs), min(ys), max(xs), max(ys)],
            }
        )
    lines.sort(key=lambda ln: (round(ln["bbox"][1] / 12), ln["bbox"][0]))
    return lines


# -- OCRmyPDF plugin ---------------------------------------------------
# Imported by OCRmyPDF via --plugin when the op runs the pipeline.
# Configuration arrives via environment; lines are reported back as
# per-page JSON in REMOTE_MCP_OCR_LINES_DIR.

_PLUGIN_ENGINE: Any = None
_MASK_FN: Any = None


def _mask_card_lines(lines: list[dict[str, Any]]) -> list[dict[str, Any]]:
    # Load the sibling receipt_kv by path: the OCRmyPDF plugin
    # subprocess imports this file by path, so the worker package is
    # not necessarily on sys.path there. Split-line masking (B2)
    # applies to the grafted text layer exactly as to sidecars.
    global _MASK_FN
    if _MASK_FN is None:
        import importlib.util

        spec = importlib.util.spec_from_file_location(
            "remote_mcp_receipt_kv", Path(__file__).with_name("receipt_kv.py")
        )
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        _MASK_FN = module.mask_card_lines
    return _MASK_FN(lines)


def _plugin_engine() -> Any:
    global _PLUGIN_ENGINE
    if _PLUGIN_ENGINE is None:
        models_dir = os.environ.get("REMOTE_MCP_OCR_MODELS_DIR", "")
        size = os.environ.get("REMOTE_MCP_OCR_ENGINE_SIZE", "small")
        if not models_dir:
            raise ModelMissing("REMOTE_MCP_OCR_MODELS_DIR is not set")
        _PLUGIN_ENGINE = make_engine(Path(models_dir), size)
    return _PLUGIN_ENGINE


def _report_lines(page_number: int, lines: list[dict[str, Any]]) -> None:
    lines_dir = os.environ.get("REMOTE_MCP_OCR_LINES_DIR", "")
    if not lines_dir:
        return
    target = Path(lines_dir) / f"page-{page_number + 1:04d}.json"
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(lines, ensure_ascii=False), encoding="utf-8")
    tmp.replace(target)


try:  # Only present when OCRmyPDF imports this file as a plugin.
    from ocrmypdf import hookimpl as _hookimpl
    from ocrmypdf.models.ocr_element import (
        BoundingBox as _BoundingBox,
    )
    from ocrmypdf.models.ocr_element import (
        OcrClass as _OcrClass,
    )
    from ocrmypdf.models.ocr_element import (
        OcrElement as _OcrElement,
    )
    from ocrmypdf.pluginspec import OcrEngine as _OcrEngine
    from ocrmypdf.pluginspec import (
        OrientationConfidence as _OrientationConfidence,
    )
except Exception:  # pragma: no cover - op-side import without plugin
    _hookimpl = None  # type: ignore[assignment]


if _hookimpl is not None:

    class _RapidOcrEngine(_OcrEngine):  # type: ignore[valid-type,misc]
        """RapidOCR (locked small/cls params) as an OCRmyPDF engine."""

        @staticmethod
        def version() -> str:
            return "rapidocr-ppocrv6-small"

        @staticmethod
        def creator_tag(options: Any) -> str:
            # Boring metadata: engine/model provenance
            # lives in confidence_summary.components + job manifest,
            # not in the output PDF creator tag.
            return "OCR"

        def __str__(self) -> str:
            return "RapidOCR PP-OCRv6 (pinned, locked params)"

        @staticmethod
        def languages(options: Any) -> set[str]:
            # The PP-OCRv6 rec model reads ja/zh/en; language codes are
            # the tesseract-style tokens the op passes via -l.
            return {"eng", "jpn", "chi_sim", "chi_tra"}

        @staticmethod
        def get_orientation(input_file: Path, options: Any) -> Any:
            # No orientation measurement: the cls model handles line
            # orientation; page rotation is the caller's/scan stage's
            # job. Confidence 0 keeps --rotate-pages from acting.
            return _OrientationConfidence(angle=0, confidence=0.0)

        @staticmethod
        def supports_generate_ocr() -> bool:
            return True

        @staticmethod
        def generate_ocr(
            input_file: Path, options: Any, page_number: int = 0
        ) -> tuple[Any, str]:
            from PIL import Image

            with Image.open(input_file) as img:
                width, height = img.size
                lines = ocr_image(
                    _plugin_engine(), img, page=page_number + 1
                )
            # Card digits masked everywhere by default, including
            # the grafted text layer and the reported lines
            # (split-line forms included). Explicit per-call opt-out
            # (mask_card_digits=false) arrives via env; extracted
            # fields stay masked in receipt_kv regardless.
            if os.environ.get(
                "REMOTE_MCP_OCR_MASK_CARD_DIGITS", "1"
            ) != "0":
                lines = _mask_card_lines(lines)
            _report_lines(page_number, lines)
            children = []
            for line in lines:
                x0, y0, x1, y1 = line["bbox"]
                word = _OcrElement(
                    ocr_class=_OcrClass.WORD,
                    bbox=_BoundingBox(x0, y0, x1, y1),
                    text=line["text"],
                    confidence=line["score"] * 100.0,
                )
                children.append(
                    _OcrElement(
                        ocr_class=_OcrClass.LINE,
                        bbox=_BoundingBox(x0, y0, x1, y1),
                        children=[word],
                    )
                )
            page = _OcrElement(
                ocr_class=_OcrClass.PAGE,
                bbox=_BoundingBox(0, 0, float(width), float(height)),
                children=[
                    _OcrElement(
                        ocr_class=_OcrClass.PARAGRAPH,
                        bbox=_BoundingBox(0, 0, float(width), float(height)),
                        children=children,
                    )
                ]
                if children
                else [],
                page_number=page_number,
            )
            text = "\n".join(line["text"] for line in lines)
            return page, text

        @staticmethod
        def generate_hocr(
            input_file: Path,
            output_hocr: Path,
            output_text: Path,
            options: Any,
        ) -> None:
            page, text = _RapidOcrEngine.generate_ocr(input_file, options)
            output_text.write_text(text, encoding="utf-8")
            words = []
            for para in page.children:
                for line in para.children:
                    for word in line.children:
                        b = word.bbox
                        words.append(
                            "<span class='ocrx_word' title='bbox "
                            f"{int(b.left)} {int(b.top)} {int(b.right)} "
                            f"{int(b.bottom)}; x_wconf "
                            f"{int(word.confidence or 0)}'>"
                            f"{_xml_escape(word.text)}</span>"
                        )
            output_hocr.write_text(
                "<html><body><div class='ocr_page' title='bbox 0 0 "
                f"{int(page.bbox.right)} {int(page.bbox.bottom)}'>"
                + " ".join(words)
                + "</div></body></html>",
                encoding="utf-8",
            )

        @staticmethod
        def generate_pdf(
            input_file: Path,
            output_pdf: Path,
            output_text: Path,
            options: Any,
        ) -> None:
            raise NotImplementedError(
                "generate_ocr is the supported RapidOCR plugin path"
            )

    def _xml_escape(text: str) -> str:
        return (
            text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        )

    @_hookimpl(tryfirst=True)
    def get_ocr_engine(options: Any) -> Any:
        # tryfirst + env gate: the builtin rapidocr plugin also
        # answers --ocr-engine rapidocr, but it downloads models and
        # ignores the locked params/cls. Ours must win deterministically
        # when the op selected it, and stay out of the way otherwise.
        if os.environ.get("REMOTE_MCP_OCR_PLUGIN") != "1":
            return None
        return _RapidOcrEngine()
