"""OCR candidate comparison + receipt KV prototype (U0.4 P0-2).

Candidates: RapidOCR PP-OCRv6 tiny / small / medium (ONNX Runtime).
Model artifacts are pinned by URL + SHA-256 from RapidOCR 3.10.1's own
default_models.yaml registry (v3.10.0 model release); small det/rec and
the PP-OCRv5 cls model are bundled in the pinned wheel and hash-verified
in place, tiny/medium are fetched once into a transient cache, verified,
then run offline. No model-hosting endpoint is trusted at run time: a
hash mismatch fails closed. Tesseract is not installed on juju-vm and
OCRmyPDF needs it, so that candidate is documented as unavailable, not
silently dropped. EasyOCR/PaddleOCR-direct are ledger-rejected.

Router guard (plan invariant): PP-OCRv6-tiny is hard-rejected for
ja/zh/auto -- its registry supported-language list does not include
japanese, and the plan forbids it for zh/auto as well. The guard is
enforced here and unit-tested; tiny is still measured on en (and, for
evidence only, zh is not run through tiny because the router would
never route it there in production).
"""
from __future__ import annotations

import hashlib
import re
import urllib.request
from pathlib import Path

CACHE = Path(__file__).resolve().parent / ".model-cache"

# Pinned from rapidocr 3.10.1 default_models.yaml (model release v3.10.0).
MODEL_PINS = {
    "tiny": {
        "det": ("https://www.modelscope.cn/models/RapidAI/RapidOCR/resolve/"
                "v3.10.0/onnx/PP-OCRv6/det/PP-OCRv6_det_tiny.onnx",
                "f42c0fbd294d95eac1a550e131b277dac97462c8025fa4b6c3cec1b7894bd3d5"),
        "rec": ("https://www.modelscope.cn/models/RapidAI/RapidOCR/resolve/"
                "v3.10.0/onnx/PP-OCRv6/rec/PP-OCRv6_rec_tiny.onnx",
                "e16e242de5937ad92609223f19bc2aff3727ee40b095f996907c24749bad251b"),
    },
    "small": {
        "det": (None, "090f04abcd9d9a7498bc4ebf677e4cb9bdce1fe4197ddb7e529f1ef44e1ff94f"),
        "rec": (None, "6f327246b50388f3c176ae304bd95767ea6dc0c9ae92153ef8cbe210b3c14884"),
    },
    "medium": {
        "det": ("https://www.modelscope.cn/models/RapidAI/RapidOCR/resolve/"
                "v3.10.0/onnx/PP-OCRv6/det/PP-OCRv6_det_medium.onnx",
                "92078b7355007ccfffcd4c8cd441a3afd4538904d06881b29a155e1e679907c2"),
        "rec": ("https://www.modelscope.cn/models/RapidAI/RapidOCR/resolve/"
                "v3.10.0/onnx/PP-OCRv6/rec/PP-OCRv6_rec_medium.onnx",
                "eef444829dbbe18d7fea59a3f6eb75647518d2b3a9568d27c92e42940204894b"),
    },
}
CLS_PIN_SHA256 = "e47acedf663230f8863ff1ab0e64dd2d82b838fceb5957146dab185a89d6215c"
TINY_FORBIDDEN_LANGS = {"ja", "zh", "auto"}


class RouterReject(ValueError):
    pass


def check_router(model_size: str, language: str) -> None:
    if model_size == "tiny" and language in TINY_FORBIDDEN_LANGS:
        raise RouterReject(
            f"rapidocr_tiny hard-rejected for language {language!r}")


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _bundled_model(filename: str) -> Path:
    import rapidocr

    return Path(rapidocr.__file__).resolve().parent / "models" / filename


def model_paths(size: str) -> dict[str, Path]:
    """Resolve det/rec/cls paths, fetching pinned artifacts if needed and
    verifying SHA-256 before any execution (fail closed on mismatch)."""
    paths: dict[str, Path] = {}
    for role in ("det", "rec"):
        url, sha = MODEL_PINS[size][role]
        if url is None:
            path = _bundled_model(f"PP-OCRv6_{role}_{size}.onnx")
        else:
            CACHE.mkdir(parents=True, exist_ok=True)
            path = CACHE / f"PP-OCRv6_{role}_{size}.onnx"
            if not path.exists() or _sha256(path) != sha:
                tmp = path.with_suffix(".part")
                with urllib.request.urlopen(url, timeout=120) as resp, \
                        open(tmp, "wb") as fh:
                    while chunk := resp.read(1 << 20):
                        fh.write(chunk)
                if _sha256(tmp) != sha:
                    tmp.unlink(missing_ok=True)
                    raise RuntimeError(f"model hash mismatch for {url}")
                tmp.rename(path)
        if _sha256(path) != sha:
            raise RuntimeError(f"bundled model hash mismatch: {path}")
        paths[role] = path
    cls = _bundled_model("ch_ppocr_mobile_v2.0_cls_mobile.onnx")
    if _sha256(cls) != CLS_PIN_SHA256:
        raise RuntimeError(f"cls model hash mismatch: {cls}")
    paths["cls"] = cls
    return paths


def make_engine(size: str = "small", limit_side_len: int = 736,
                box_thresh: float = 0.5, unclip_ratio: float = 1.6):
    from rapidocr import RapidOCR

    paths = model_paths(size)
    params = {
        "Global.log_level": "error",
        "Det.model_path": str(paths["det"]),
        "Rec.model_path": str(paths["rec"]),
        "Cls.model_path": str(paths["cls"]),
        "Det.limit_side_len": limit_side_len,
        "Det.box_thresh": box_thresh,
        "Det.unclip_ratio": unclip_ratio,
        "EngineConfig.onnxruntime.intra_op_num_threads": 4,
        "EngineConfig.onnxruntime.inter_op_num_threads": 1,
    }
    return RapidOCR(params=params)


def ocr_lines(engine, img) -> list[dict]:
    """img is RGB uint8; RapidOCR expects BGR-ordered arrays as from
    cv2.imread, but text detection/recognition is channel-order tolerant
    for grayscale-ish documents. We pass RGB flipped to BGR to match the
    engine's training convention exactly."""
    result = engine(img[:, :, ::-1].copy())
    lines = []
    if result is None or not getattr(result, "txts", None):
        return lines
    for box, text, score in zip(result.boxes, result.txts, result.scores):
        lines.append({"text": text, "score": float(score),
                      "y": float(box[:, 1].mean()),
                      "x": float(box[:, 0].min())})
    lines.sort(key=lambda line: (round(line["y"] / 12), line["x"]))
    return lines


DATE_RE = re.compile(r"(20\d{2})[-/](\d{1,2})[-/](\d{1,2})")
NUMBER_RE = re.compile(r"(\d[\d,]*)\s*(?:JPY|CNY|USD|円|元)?\s*$")
TOTAL_LABELS = ("合計", "总计", "TOTAL")
TAX_LABELS = ("消費税", "税额", "TAX")
# Frozen on tune: below this line score, a field is review-routed.
FIELD_SCORE_FLOOR = 0.80


def _trailing_number(text: str) -> int | None:
    m = NUMBER_RE.search(text.replace("，", ","))
    if not m:
        return None
    try:
        return int(m.group(1).replace(",", ""))
    except ValueError:
        return None


def extract_kv(lines: list[dict], language: str) -> dict:
    """Receipt KV with arithmetic validation. Any doubt routes to review
    so a wrong total/date is never emitted confidently."""
    date = total = tax = None
    date_score = total_score = 0.0
    items: list[int] = []
    merchant = lines[0]["text"] if lines else None
    for line in lines:
        text = line["text"].replace(" ", "")
        if date is None:
            m = DATE_RE.search(text)
            if m:
                date = (f"{int(m.group(1)):04d}-{int(m.group(2)):02d}-"
                        f"{int(m.group(3)):02d}")
                date_score = line["score"]
                continue
        if any(label in text for label in TOTAL_LABELS):
            value = _trailing_number(text)
            if value is not None:
                total, total_score = value, line["score"]
            continue
        if any(label in text for label in TAX_LABELS):
            value = _trailing_number(text)
            if value is not None:
                tax = value
            continue
        value = _trailing_number(text)
        if value is not None and not DATE_RE.search(text):
            items.append(value)
    subtotal = sum(items) if items else None
    arithmetic_ok = None
    if None not in (total, tax, subtotal):
        rates = (0.08, 0.10) if language == "ja" else (0.10,)
        arithmetic_ok = bool(
            total - tax == subtotal
            and any(abs(tax - round(subtotal * r)) <= 1 for r in rates))
    review_reasons = []
    if date is None:
        review_reasons.append("date_missing")
    if total is None:
        review_reasons.append("total_missing")
    if arithmetic_ok is False:
        review_reasons.append("arithmetic_mismatch")
    if date is not None and date_score < FIELD_SCORE_FLOOR:
        review_reasons.append("date_low_score")
    if total is not None and total_score < FIELD_SCORE_FLOOR:
        review_reasons.append("total_low_score")
    return {"merchant": merchant, "date": date, "total": total, "tax": tax,
            "subtotal_items": subtotal, "item_count": len(items),
            "arithmetic_ok": arithmetic_ok,
            "action": "review" if review_reasons else "extract",
            "review_reasons": review_reasons,
            "date_score": round(date_score, 4),
            "total_score": round(total_score, 4)}
