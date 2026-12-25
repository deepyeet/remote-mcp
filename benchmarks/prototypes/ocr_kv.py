"""OCR candidate comparison + receipt KV prototype (U0.4 P0-2).

Candidates: RapidOCR PP-OCRv6 tiny / small / medium (ONNX Runtime).
Model artifacts are pinned by URL + SHA-256 from RapidOCR 3.10.1's own
default_models.yaml registry (v3.10.0 model release); small det/rec are
bundled in the pinned wheel and hash-verified in place, tiny/medium are
fetched once into a transient cache, verified, then run offline. The cls
(textline-orientation) model bundled in the wheel is
``ch_ppocr_mobile_v2.0_cls_mobile.onnx`` -- a PP-OCRv4 artifact (registry
path ``onnx/PP-OCRv4/cls/...``), NOT PP-OCRv5 and not part of PP-OCRv6,
which ships no cls model. Earlier U0.4 text mislabelled it PP-OCRv5; the
U0.1 ledger entry carried the same mislabel and has since been renamed
``rapidocr-ppocrv4-cls`` on main (still gated, no pins recorded). No
model-hosting endpoint is trusted at run time: a hash mismatch fails
closed. Tesseract is not installed on juju-vm and OCRmyPDF needs it, so
that candidate is documented as unavailable, not silently dropped.
EasyOCR/PaddleOCR-direct are ledger-rejected.

Router guard (plan invariant): PP-OCRv6-tiny is hard-rejected for
ja/zh/auto -- its registry supported-language list does not include
japanese, and the plan forbids it for zh/auto as well. The guard is
enforced inside make_engine (language parameter, default "auto", so a
bare tiny request fails closed) and unit-tested; tiny is still measured
on en (zh is not run through tiny because the router would never route
it there in production).
"""
from __future__ import annotations

import datetime
import hashlib
import re
import urllib.request
from decimal import Decimal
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
# PP-OCRv4 cls artifact bundled in the rapidocr 3.10.1 wheel:
# ch_ppocr_mobile_v2.0_cls_mobile.onnx (see module docstring).
CLS_PIN_SHA256 = "e47acedf663230f8863ff1ab0e64dd2d82b838fceb5957146dab185a89d6215c"
CLS_MODEL_PROVENANCE = "PP-OCRv4 ch_ppocr_mobile_v2.0_cls_mobile"
TINY_FORBIDDEN_LANGS = {"ja", "zh", "auto"}


class RouterReject(ValueError):
    pass


def normalize_language(language: str | None) -> str:
    """ja-JP -> ja, zh-Hant -> zh, None/''/unknown -> auto (fail closed
    for tiny: an undeclared language is treated as auto)."""
    if not language:
        return "auto"
    primary = re.split(r"[-_]", str(language).strip().lower())[0]
    return primary if primary in ("ja", "zh", "en", "auto") else "auto"


def check_router(model_size: str, language: str | None) -> None:
    lang = normalize_language(language)
    if model_size == "tiny" and lang in TINY_FORBIDDEN_LANGS:
        raise RouterReject(
            f"rapidocr_tiny hard-rejected for language {lang!r}")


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


def make_engine(size: str = "small", language: str | None = "auto",
                limit_side_len: int = 736, box_thresh: float = 0.5,
                unclip_ratio: float = 1.6):
    """Build an OCR engine. The tiny router guard is enforced here, before
    any model resolution/download: tiny with ja/zh/auto (the default) is
    rejected, so callers must declare an explicitly allowed language."""
    check_router(size, language)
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


# --- Receipt KV -------------------------------------------------------
# Invariant: zero wrong-confident. Any ambiguity (multiple distinct
# totals/dates, ambiguous numeric date, missing tax/items so arithmetic
# cannot be validated, cash/change disagreement, low field score) routes
# to review instead of emitting a confident field.

DATE_YMD_RE = re.compile(
    r"(20\d{2})[-/.年](\d{1,2})[-/.月](\d{1,2})日?")
DATE_AMBIG_RE = re.compile(r"\b(\d{1,2})[-/](\d{1,2})[-/](20\d{2})\b")
# Trailing amount: optional sign/parens, thousands separators, optional
# decimal part, optional currency marker on either side. A bare percent
# is not an amount (handled by caller).
AMOUNT_RE = re.compile(
    r"(?P<neg>-|\()?\s*(?:[$¥￥€£]|JPY|CNY|USD|RMB)?\s*"
    r"(?P<num>\d{1,3}(?:,\d{3})+(?:\.\d{1,2})?|\d+(?:\.\d{1,2})?)"
    r"\s*(?:JPY|CNY|USD|RMB|円|元|ドル)?\s*(?(neg)\))?\s*$")
NUMBER_ONLY_RE = re.compile(
    r"^\s*(?:[$¥￥€£]|JPY|CNY|USD|RMB)?\s*"
    r"-?\d[\d,]*(?:\.\d{1,2})?\s*"
    r"(?:JPY|CNY|USD|RMB|円|元)?\s*$")

TOTAL_LABELS = ("合計金額", "合計", "总计", "總計", "应付金额", "應付金額",
                "GRANDTOTAL", "TOTALDUE", "AMOUNTDUE", "BALANCEDUE",
                "TOTAL")
SUBTOTAL_LABELS = ("小計", "小计", "SUBTOTAL")
TAX_LABELS = ("消費税等", "消費税", "税额", "稅額", "税金", "TAX", "VAT",
              "GST")
CASH_LABELS = ("お預かり", "お預り", "預り金", "现金", "現金", "CASH",
               "TENDERED", "AMOUNTTENDERED")
CHANGE_LABELS = ("お釣り", "おつり", "找零", "找錢", "CHANGE")
PAYMENT_LABELS = ("クレジット", "カード", "信用卡", "CREDITCARD", "VISA",
                  "MASTERCARD", "PAYMENT", "支払方法")
# Frozen on tune: below this line score, a field is review-routed.
FIELD_SCORE_FLOOR = 0.80


def _compact(text: str) -> str:
    return re.sub(r"\s+", "", text).replace("，", ",").replace("．", ".")


def _amount(text: str) -> Decimal | None:
    """Trailing amount of a compacted line, or None. Percents are not
    amounts."""
    if text.endswith("%"):
        return None
    m = AMOUNT_RE.search(text)
    if not m:
        return None
    try:
        value = Decimal(m.group("num").replace(",", ""))
    except Exception:
        return None
    if m.group("neg"):
        value = -value
    return value


def _label_kind(compact_upper: str) -> str | None:
    """Classify a compacted, upper-cased line by its label. Subtotal is
    checked before total (SUBTOTAL contains TOTAL); tax-rate/taxable
    lines are not tax amounts."""
    if any(label in compact_upper for label in SUBTOTAL_LABELS):
        return "subtotal"
    if any(label in compact_upper for label in CHANGE_LABELS):
        return "change"
    if any(label in compact_upper for label in CASH_LABELS):
        return "cash"
    if any(label in compact_upper for label in TOTAL_LABELS):
        return "total"
    if "TAXABLE" in compact_upper or "TAXRATE" in compact_upper \
            or "税率" in compact_upper:
        return "other"
    if any(label in compact_upper for label in TAX_LABELS):
        return "tax"
    if any(label in compact_upper for label in PAYMENT_LABELS):
        return "payment"
    return None


def _join_split_lines(lines: list[dict]) -> list[dict]:
    """Join a label-only line with a following number-only line (OCR
    detection commonly splits 'TOTAL' and '10,394' into two boxes, on
    the same row or stacked). The joined score is the weaker of the
    two, so a low-confidence half still review-routes the field."""
    joined: list[dict] = []
    i = 0
    while i < len(lines):
        line = lines[i]
        compact = _compact(line["text"])
        kind = _label_kind(compact.upper())
        if kind in ("total", "tax", "subtotal", "cash", "change") \
                and _amount(compact) is None and i + 1 < len(lines):
            nxt = lines[i + 1]
            if NUMBER_ONLY_RE.match(_compact(nxt["text"])):
                joined.append({
                    "text": line["text"] + " " + nxt["text"],
                    "score": min(line["score"], nxt["score"]),
                    "y": line.get("y", 0), "x": line.get("x", 0),
                    "joined": True})
                i += 2
                continue
        joined.append(line)
        i += 1
    return joined


def _parse_dates(compact: str) -> tuple[list[str], bool, bool]:
    """Return (valid ISO dates, saw_invalid_calendar_date,
    saw_ambiguous_numeric_date) for one compacted line."""
    dates: list[str] = []
    invalid = False
    for m in DATE_YMD_RE.finditer(compact):
        try:
            dates.append(datetime.date(int(m.group(1)), int(m.group(2)),
                                       int(m.group(3))).isoformat())
        except ValueError:
            invalid = True
    ambiguous = False
    if not dates and not invalid:
        for m in DATE_AMBIG_RE.finditer(compact):
            a, b, year = int(m.group(1)), int(m.group(2)), int(m.group(3))
            # a/b/year with both <= 12 cannot be resolved MDY vs DMY
            # without guessing; one side > 12 resolves it.
            try:
                if a > 12 and b <= 12:
                    dates.append(datetime.date(year, b, a).isoformat())
                elif b > 12 and a <= 12:
                    dates.append(datetime.date(year, a, b).isoformat())
                elif a <= 12 and b <= 12:
                    ambiguous = True
                else:
                    invalid = True
            except ValueError:
                invalid = True
    return dates, invalid, ambiguous


def _num_out(value: Decimal | None):
    if value is None:
        return None
    return int(value) if value == value.to_integral_value() \
        else float(value.quantize(Decimal("0.01")))


def extract_kv(lines: list[dict], language: str) -> dict:
    """Receipt KV with arithmetic validation. Any doubt routes to review
    so a wrong total/date is never emitted confidently."""
    lang = normalize_language(language)
    lines = _join_split_lines(lines)
    merchant = lines[0]["text"] if lines else None
    dates: list[tuple[str, float]] = []
    date_invalid = date_ambiguous = False
    totals: list[tuple[Decimal, float]] = []
    taxes: list[Decimal] = []
    subtotals: list[Decimal] = []
    cash = change = None
    items: list[Decimal] = []
    for line in lines:
        compact = _compact(line["text"])
        upper = compact.upper()
        found, invalid, ambiguous = _parse_dates(compact)
        date_invalid = date_invalid or invalid
        date_ambiguous = date_ambiguous or ambiguous
        for d in found:
            dates.append((d, line["score"]))
        if found or invalid or ambiguous:
            continue
        kind = _label_kind(upper)
        value = _amount(compact)
        if kind == "total":
            if value is not None:
                totals.append((value, line["score"]))
            continue
        if kind == "tax":
            if value is not None:
                taxes.append(value)
            continue
        if kind == "subtotal":
            if value is not None:
                subtotals.append(value)
            continue
        if kind == "cash":
            if value is not None:
                cash = value
            continue
        if kind == "change":
            if value is not None:
                change = value
            continue
        if kind in ("payment", "other"):
            continue
        if value is not None and re.search(r"[^\d,.\-]", compact):
            # Item line: has a name plus a trailing amount. A bare
            # number with no label/name is not counted as an item
            # (it may be a quantity, phone fragment, or split total
            # whose label was missed -- all review-worthy, not items).
            items.append(value)

    review_reasons: list[str] = []

    distinct_dates = sorted({d for d, _s in dates})
    date = distinct_dates[0] if len(distinct_dates) == 1 else None
    date_score = max((s for d, s in dates if d == date), default=0.0)
    if date_invalid:
        review_reasons.append("date_invalid")
    if date_ambiguous or len(distinct_dates) > 1:
        review_reasons.append("date_ambiguous")
    if date is None and not (date_invalid or date_ambiguous) \
            and len(distinct_dates) <= 1:
        review_reasons.append("date_missing")

    distinct_totals = sorted({v for v, _s in totals})
    total = distinct_totals[0] if len(distinct_totals) == 1 else None
    total_score = max((s for v, s in totals if v == total), default=0.0)
    if len(distinct_totals) > 1:
        review_reasons.append("total_ambiguous")
    elif total is None:
        review_reasons.append("total_missing")

    distinct_taxes = sorted(set(taxes))
    tax = distinct_taxes[0] if len(distinct_taxes) == 1 else None
    if len(distinct_taxes) > 1:
        review_reasons.append("tax_ambiguous")
    elif tax is None and total is not None:
        # Without a tax line the arithmetic identity cannot be checked;
        # a confident total would rest on the label alone.
        review_reasons.append("tax_missing")

    subtotal = sum(items) if items else None
    if subtotals and subtotal is not None \
            and any(abs(s - subtotal) > 1 for s in subtotals):
        review_reasons.append("subtotal_mismatch")
    if total is not None and tax is not None and subtotal is None:
        review_reasons.append("items_missing")

    arithmetic_ok = None
    if None not in (total, tax, subtotal):
        tol = Decimal(1) if all(
            v == v.to_integral_value()
            for v in (total, tax, subtotal)) else Decimal("0.02")
        arithmetic_ok = abs((total - tax) - subtotal) <= tol
        if arithmetic_ok and lang == "ja":
            # JP consumption-tax rates are the only ones this prototype
            # asserts; other jurisdictions' rates vary, so only the
            # identity total - tax == items is checked there.
            arithmetic_ok = any(
                abs(tax - (subtotal * Decimal(str(r))).quantize(
                    Decimal(1))) <= 1 for r in (0.08, 0.10))
        if not arithmetic_ok:
            review_reasons.append("arithmetic_mismatch")

    if cash is not None and change is not None and total is not None:
        if abs((cash - change) - total) > 1:
            review_reasons.append("cash_change_mismatch")
    if date is not None and date_score < FIELD_SCORE_FLOOR:
        review_reasons.append("date_low_score")
    if total is not None and total_score < FIELD_SCORE_FLOOR:
        review_reasons.append("total_low_score")

    return {"merchant": merchant, "date": date,
            "total": _num_out(total), "tax": _num_out(tax),
            "subtotal_items": _num_out(subtotal),
            "item_count": len(items),
            "total_candidates": [_num_out(v) for v in distinct_totals],
            "date_candidates": distinct_dates,
            "cash": _num_out(cash), "change": _num_out(change),
            "arithmetic_ok": arithmetic_ok,
            "action": "review" if review_reasons else "extract",
            "review_reasons": review_reasons,
            "date_score": round(date_score, 4),
            "total_score": round(total_score, 4)}
