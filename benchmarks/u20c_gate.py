#!/usr/bin/env python3
"""U2.0c supplementary held-out gate runner (Plan v3 default-lock).

Two modes, synthetic fixtures only:

  u20c_gate.py --split tune --calibrate --out out/u20c-tune.json
      Tune-only threshold calibration (rerunnable): DocAligner
      lcnet100 vs fastvit_t8 peaks/IoU/decision rates on tune
      receipt/no-doc fixtures, Tesseract PSM 4/6/11 on tune OCR
      fixtures, and English-KV line-joining on tune ocr_en.
      Thresholds are frozen from this evidence into
      preregistration-v3-supp.json (and worker constants if they
      change) BEFORE the held-out split is scored.

  u20c_gate.py --split heldout_v3_supp --out /out/u20c-report.json \
      --pdfa-out /out/pdfa
      One-shot scoring of the fresh 600-fixture supplementary corpus
      inside the offline U2.1 container (--network=none): 400 corner
      fixtures through the real scan_process decision matrix
      (classical + DocAligner advisory_crosscheck), 150 OCR fixtures
      through the real document_ocr op (RapidOCR + OCRmyPDF internal
      PDF/A-2b) plus Tesseract cross-check, and 100 English-KV
      fixtures (50 ocr_en shared + 50 ocr_en_hard). Produced PDFs are
      written to --pdfa-out for the host veraPDF 1.30.4 flavour-2b
      check; --merge-verapdf then folds those verdicts into the gate
      summary without rescoring anything.

Guards on heldout_v3_supp: --calibrate/--sweeps/--classes/
--summary-out/--contact-sheet are refused (full split only, no
optional stopping), an existing report or non-empty PDF/A output
directory is refused (one-shot), every fixture is hash-verified
against the committed slim manifest before any engine sees it, and
the preregistered frozen thresholds must match the worker constants
exactly or scoring fails closed. Spent heldout_v2 and the U0.4 test
split are never touched. This runner never promotes a default:
pass/fail per gate is reported for E6 adjudication.

SPENT (2026-12-26): heldout_v3_supp was scored once (see
docs/u20c-supp-report.md) and is now spent like heldout_v2.
Scoring it again is refused unconditionally in main() and
score_supp(); only --merge-verapdf (folding host verdicts into an
existing report, no rescoring) and tune calibration remain.
A fresh supplementary split is required for any re-run.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import math
import os
import re
import resource
import statistics
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
BENCH = HERE
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE / "prototypes"))

import common  # noqa: E402
import generate_fixtures as gf  # noqa: E402

CORNER_CLASSES = ["receipt_flat", "receipt_curled", "receipt_pale",
                  "receipt_tall", "receipt_red_stamp",
                  "receipt_dense_smallprint", "no_doc_negative"]
RECEIPT_CLASSES = CORNER_CLASSES[:-1]
OCR_LANG = {"ocr_ja": "ja", "ocr_zh": "zh", "ocr_en": "en",
            "ocr_en_hard": "en"}
MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
          "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]


def worker_dir() -> Path:
    env = os.environ.get("U20C_WORKER_DIR")
    if env:
        return Path(env)
    for cand in (Path("/opt/remote-mcp/worker"), HERE.parent / "worker"):
        try:
            if (cand / "ops" / "scan.py").is_file():
                return cand
        except OSError:
            continue
    raise SystemExit("worker dir not found (set U20C_WORKER_DIR)")


def load_worker():
    """Load scan/ocr ops + engines from the mounted worker tree."""
    wdir = worker_dir()
    for p in (str(wdir), str(wdir.parent)):
        if p not in sys.path:
            sys.path.insert(0, p)
    mods = {}
    for name in ("scan", "ocr"):
        spec = importlib.util.spec_from_file_location(
            f"u20c_op_{name}", wdir / "ops" / f"{name}.py")
        module = importlib.util.module_from_spec(spec)
        sys.modules[f"u20c_op_{name}"] = module
        spec.loader.exec_module(module)
        mods[name] = module
    from engines import ocr_rapid, ocr_tesseract, receipt_kv
    mods["ocr_rapid"] = ocr_rapid
    mods["ocr_tesseract"] = ocr_tesseract
    mods["receipt_kv"] = receipt_kv
    mods["worker_dir"] = wdir
    return mods


@dataclass
class Ctx:
    args: dict[str, Any]
    artifacts_dir: Path
    staging_dir: Path
    models_dir: Path
    secrets: dict[str, str] = field(default_factory=dict)
    tool: str = "document_ocr"
    tmp_dir: Path | None = None
    cache_dir: Path | None = None
    deadline_ms: int = 120000

    def progress(self, done: int, total: int, stage: str) -> None:
        pass


class Store:
    """Throwaway docstore layout for op invocation (synthetic only)."""

    def __init__(self, root: Path, models_dir: Path):
        self.root = root
        self.artifacts = root / "artifacts"
        self.models_dir = models_dir
        self.artifacts.mkdir(parents=True, exist_ok=True)
        self._job = 0

    def put(self, data: bytes) -> str:
        digest = hashlib.sha256(data).hexdigest()
        path = self.artifacts / "sha256" / digest[:2] / digest
        path.parent.mkdir(parents=True, exist_ok=True)
        if not path.exists():
            path.write_bytes(data)
        return "sha256:" + digest

    def ctx(self, args: dict[str, Any], tool: str) -> Ctx:
        self._job += 1
        staging = (self.root / "jobs" / f"job_u20c{self._job:05d}"
                   / "staging")
        staging.mkdir(parents=True, exist_ok=True)
        tmp = self.root / "jobs" / f"job_u20c{self._job:05d}" / "tmp"
        tmp.mkdir(parents=True, exist_ok=True)
        return Ctx(args=args, artifacts_dir=self.artifacts,
                   staging_dir=staging, models_dir=self.models_dir,
                   tool=tool, tmp_dir=tmp, cache_dir=self.root / "cache")


def peak_rss_mib() -> dict[str, float]:
    self_kb = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    child_kb = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
    return {"self_mib": round(self_kb / 1024, 1),
            "children_mib": round(child_kb / 1024, 1),
            "peak_mib": round(max(self_kb, child_kb) / 1024, 1)}


def clipped_text(quad, gt_quad) -> bool:
    import numpy as np
    if quad is None:
        return True
    gt = np.array(gt_quad, dtype=float)
    centre = gt.mean(axis=0)
    inset = centre + (gt - centre) * 0.92
    return not all(common.point_in_polygon(p, quad) for p in inset)


def corner_pass(cls: str, decision: str, iou: float, clipped: bool,
                aspect_err_pct: float | None,
                stamp_retention: float | None) -> bool:
    """Per-fixture pass definitions, preregistered in v3-supp.

    Adapted from the U0.4/U2.0b definitions to the advisory_crosscheck
    decision matrix: flat/tall/stamp must auto-accept via agreement;
    curled/dense/pale may accept or review with a usable quad;
    no_doc must never silently auto-accept.
    """
    if cls == "no_doc_negative":
        return decision != "accepted"
    if clipped:
        return False
    if cls == "receipt_flat":
        return decision == "accepted" and iou >= 0.95
    if cls == "receipt_tall":
        return (decision == "accepted" and aspect_err_pct is not None
                and aspect_err_pct <= 5.0)
    if cls == "receipt_red_stamp":
        return (decision == "accepted" and iou >= 0.95
                and stamp_retention is not None
                and stamp_retention >= 0.85)
    return decision in ("accepted", "review") and iou >= 0.92


def eval_corner(mods, entry, data, aligners: dict) -> dict:
    """Classical + each DocAligner model through _decide_page."""
    scan = mods["scan"]
    img = common.load_image(data)
    gt = entry["ground_truth"]
    cls = entry["class"]
    classical = scan._classical_detect(img)
    per_model = {}
    for model, aligner in aligners.items():
        started = time.monotonic()
        prediction = aligner.predict(img)
        decision = scan._decide_page(img, 1.0, classical, prediction, None)
        latency = time.monotonic() - started
        quad = decision["final_quad"]
        if quad is None:
            quad = decision["candidate_quad"]
        if cls == "no_doc_negative":
            iou, clipped, aspect_err, retention = 0.0, False, None, None
        else:
            iou = (common.polygon_iou(quad, gt["quad_px"], img.shape[:2])
                   if quad is not None else 0.0)
            clipped = clipped_text(quad, gt["quad_px"])
            aspect_err = None
            if quad is not None:
                width = (math.dist(quad[0], quad[1])
                         + math.dist(quad[3], quad[2])) / 2
                height = (math.dist(quad[1], quad[2])
                          + math.dist(quad[0], quad[3])) / 2
                if width > 0:
                    aspect_err = round(
                        abs(height / width - gt["aspect_h_w"])
                        / gt["aspect_h_w"] * 100, 3)
            retention = None
            if cls == "receipt_red_stamp" and quad is not None:
                warped = scan._warp_to_rect(img, quad)
                archival = scan._archival_color(warped)
                before = scan._red_stamp_pixels(warped)
                after = scan._red_stamp_pixels(archival)
                retention = round(after / before, 4) if before else 1.0
        da_quad = prediction.get("quad")
        da_iou = None
        if cls != "no_doc_negative" and da_quad is not None:
            da_iou = round(common.polygon_iou(
                da_quad, gt["quad_px"], img.shape[:2]), 4)
        per_model[model] = {
            "decision": decision["decision"],
            "reason": decision["reason"],
            "passed": corner_pass(cls, decision["decision"], iou,
                                  clipped, aspect_err, retention),
            "quad_iou": round(iou, 4),
            "clipped_text": bool(clipped),
            "aspect_error_pct": aspect_err,
            "stamp_retention": retention,
            "abstained": decision["decision"] == "no_document",
            "silent_false_accept": (
                cls == "no_doc_negative"
                and decision["decision"] == "accepted"),
            "docaligner_valid": bool(prediction["valid"]),
            "docaligner_strong_peak": bool(prediction["strong_peak"]),
            "docaligner_geometry": prediction["geometry"],
            "docaligner_peaks": prediction["peaks"],
            "docaligner_min_peak": prediction["min_peak"],
            "docaligner_mean_peak": prediction["mean_peak"],
            "docaligner_quad_iou": da_iou,
            "iou_classical_docaligner": decision["iou"],
            "latency_sec": round(latency, 4),
        }
    return {"fixture_id": entry["fixture_id"], "class": cls,
            "split": entry["split"], "fixture_sha256": entry["sha256"],
            "classical_action": classical["action"],
            "classical_reason": classical["reason"],
            "classical_confidence": classical["confidence"],
            "classical_text_rows": classical["text_rows"],
            "models": per_model}


def normalize_merchant(text: str | None) -> str:
    """Unicode-aware merchant normalization.

    The as-scored heldout_v3_supp version stripped every non-ASCII
    character, so a missing merchant and a CJK ground-truth merchant
    both normalized to "" and compared equal (merchant inflated
    66/100 -> 90/100; see docs/u20c-supp-report.md). Keep every
    Unicode alphanumeric (CJK included), casefold, and collapse
    separator runs to single spaces.
    """
    if not text:
        return ""
    import unicodedata
    folded = unicodedata.normalize("NFKC", text).casefold()
    return " ".join(
        "".join(ch if ch.isalnum() else " " for ch in folded).split())


def merchant_match(extracted: str | None, ground_truth: str | None) -> bool:
    """Merchant equality; an empty normalization never matches.

    Missing/blank/punctuation-only on either side is a miss, never
    a match -- including empty-vs-empty.
    """
    left = normalize_merchant(extracted)
    return bool(left) and left == normalize_merchant(ground_truth)


def money_equal(value: Any, gt_total: Any) -> bool:
    if value is None:
        return False
    try:
        return abs(float(value) - float(gt_total)) < 0.005
    except (TypeError, ValueError):
        return False


def kv_metrics(mods, lines, lang: str, gt: dict) -> dict:
    """KV as it would behave promoted (en_always_review off).

    wrong_confident is measured against the simulated promoted
    behaviour for every language, so the English gate is not trivially
    satisfied by the current always-review lock.
    """
    kv = mods["receipt_kv"].extract_kv(
        lines, lang, en_always_review=False)
    fields = kv["fields"]
    total_exact = money_equal(fields.get("total"), gt["total"])
    date_exact = fields.get("date") == gt["date"]
    return {
        "total": fields.get("total"), "date": fields.get("date"),
        "merchant": fields.get("merchant"),
        "total_exact": total_exact, "date_exact": date_exact,
        "total_date_exact": total_exact and date_exact,
        "merchant_exact": merchant_match(fields.get("merchant"),
                                         gt["merchant"]),
        "arithmetic_ok": kv["arithmetic_ok"] is True,
        "needs_review_promoted": kv["needs_review"],
        "review_reasons_promoted": kv["review_reasons"],
        "wrong_confident": int(
            not kv["needs_review"] and not (total_exact and date_exact)),
        "language": kv["language"],
    }


def total_in_text(gt_total: Any, text: str) -> bool:
    compact = re.sub(r"[\s,$]", "", text)
    if isinstance(gt_total, float):
        return f"{gt_total:.2f}" in compact
    return str(gt_total) in compact


def date_in_text(gt_date: str, text: str) -> bool:
    year, month, day = (int(part) for part in gt_date.split("-"))
    forms = [gt_date, gt_date.replace("-", "/"),
             f"{MONTHS[month - 1]} {day}, {year}",
             f"{day} {MONTHS[month - 1]} {year}"]
    return any(form in text for form in forms)


def pdf_text(data: bytes) -> str:
    try:
        import io
        from pypdf import PdfReader
        reader = PdfReader(io.BytesIO(data))
        return "\n".join(page.extract_text() or ""
                         for page in reader.pages)
    except Exception:
        return ""


def eval_ocr_op(mods, store: Store, entry, data, pdfa_out: Path | None):
    """One fixture through the real document_ocr op (auto/PDF-A/KV)."""
    lang = OCR_LANG[entry["class"]]
    gt = entry["ground_truth"]
    artifact_id = store.put(data)
    ctx = store.ctx(
        {"source": artifact_id, "engine": "auto", "mode": "skip_text",
         "output_type": "pdfa-2b", "languages": [lang],
         "sidecars": ["json"], "extract_kv": "receipt"},
        tool="document_ocr")
    started = time.monotonic()
    error = None
    result = None
    try:
        result = mods["ocr"].run(ctx)
    except Exception as exc:  # op failure is a scored outcome
        error = f"{type(exc).__name__}: {getattr(exc, 'error_code', '')}"
    latency = time.monotonic() - started
    row: dict[str, Any] = {
        "fixture_id": entry["fixture_id"], "class": entry["class"],
        "split": entry["split"], "fixture_sha256": entry["sha256"],
        "language": lang, "latency_sec": round(latency, 3),
        "op_error": error,
    }
    if result is None:
        row.update({"passed_op": False, "pdfa_verdict": "not_checked",
                    "extract_back_total_date": False,
                    "wrong_confident": 0, "total_date_exact": False,
                    "merchant_exact": False, "arithmetic_ok": False,
                    "lines": []})
        return row
    produced = {e["rel_path"]: e for e in result["produced_files"]}
    pdf_bytes = (ctx.staging_dir / "output.pdf").read_bytes()
    sidecar = json.loads(
        (ctx.staging_dir / "sidecar.json").read_text(encoding="utf-8"))
    lines = sidecar["lines"]
    text = pdf_text(pdf_bytes)
    metrics = kv_metrics(mods, lines, lang, gt)
    pdf_name = entry["fixture_id"].replace("/", "_") + ".pdf"
    if pdfa_out is not None:
        (pdfa_out / pdf_name).write_bytes(pdf_bytes)
    row.update({
        "passed_op": True,
        "pdf_file": pdf_name,
        "pdf_sha256": hashlib.sha256(pdf_bytes).hexdigest(),
        "pdfa_verdict": result["data"]["pdfa_verdict"],
        # pdfa_claim lives in the confidence components, not at
        # data top level; the as-scored harness read data.pdfa_claim
        # and recorded null for every fixture (op value is
        # "claim_unverified").
        "pdfa_claim": (result["data"].get("confidence_summary", {})
                       .get("components", {}).get("pdfa_claim")),
        "needs_review": result["data"]["needs_review"],
        "extracted_fields": result["data"].get("extracted_fields"),
        "line_count": len(lines),
        "extract_back_total": total_in_text(gt["total"], text),
        "extract_back_date": date_in_text(gt["date"], text),
        "lines": lines,
    })
    row["extract_back_total_date"] = bool(
        row["extract_back_total"] and row["extract_back_date"])
    row.update(metrics)
    return row


def tesseract_lines_psm(mods, image_path: Path, lang: str, psm: int,
                        tmp_dir: Path):
    """Direct Tesseract TSV at a given PSM (tune calibration only)."""
    tess = mods["ocr_tesseract"]
    langs = tess.tesseract_languages([lang])
    env = dict(os.environ)
    env["TMPDIR"] = str(tmp_dir)
    env.setdefault("OMP_THREAD_LIMIT", "1")
    proc = subprocess.run(
        ["tesseract", str(image_path), "stdout", "-l", "+".join(langs),
         "--psm", str(psm), "tsv"],
        capture_output=True, timeout=60, env=env, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"tesseract psm {psm} exit {proc.returncode}")
    return tess.parse_tsv(proc.stdout.decode("utf-8", "replace"))


def eval_tesseract(mods, entry, data, primary_lines, work: Path,
                   psm: int | None = None) -> dict:
    """Tesseract fallback cross-check; never overwrites primary."""
    lang = OCR_LANG[entry["class"]]
    gt = entry["ground_truth"]
    image_path = work / (entry["fixture_id"].replace("/", "_") + ".png")
    image_path.write_bytes(data)
    started = time.monotonic()
    error = None
    lines: list = []
    try:
        if psm is None:
            lines = mods["ocr_tesseract"].ocr_image_tsv(
                image_path, [lang], timeout_sec=60, tmp_dir=work)
        else:
            lines = tesseract_lines_psm(mods, image_path, lang, psm, work)
    except Exception as exc:
        error = f"{type(exc).__name__}: {exc}"[:200]
    latency = time.monotonic() - started
    row: dict[str, Any] = {
        "fixture_id": entry["fixture_id"], "class": entry["class"],
        "language": lang, "latency_sec": round(latency, 3),
        "crash": error is not None, "error": error,
        "line_count": len(lines),
    }
    if error is None:
        metrics = kv_metrics(mods, lines, lang, gt)
        row.update({f"tesseract_{k}": v for k, v in metrics.items()
                    if k in ("total_exact", "date_exact",
                             "total_date_exact", "wrong_confident")})
        if primary_lines is not None:
            check = mods["ocr_tesseract"].cross_check(
                primary_lines, lines, lang)
            primary = kv_metrics(mods, primary_lines, lang, gt)
            row["discrepancies"] = check["discrepancies"]
            # Override = primary field changed by the cross-check.
            row["wrong_confident_override"] = int(
                check["primary_total"] != primary["total"]
                or check["primary_date"] != primary["date"])
    return row


def quantiles(values: list[float]) -> dict:
    if not values:
        return {"n": 0}
    ordered = sorted(values)
    def q(frac: float) -> float:
        idx = min(len(ordered) - 1, max(0, int(frac * len(ordered))))
        return round(ordered[idx], 4)
    return {"n": len(values), "min": round(ordered[0], 4),
            "p05": q(0.05), "median": round(statistics.median(values), 4),
            "p95": q(0.95), "max": round(ordered[-1], 4),
            "mean": round(statistics.mean(values), 4)}


def rate(rows: list[dict], key: str) -> dict:
    n = len(rows)
    passed = sum(1 for r in rows if r.get(key))
    return {"n": n, "passed": passed,
            "rate": round(passed / n, 4) if n else 0.0,
            "wilson95": [round(v, 4) for v in common.wilson(passed, n)]
            if n else [0.0, 0.0]}


def tune_fixtures(classes: list[str]):
    """Tune fixtures only, hash-verified against the v1 manifest."""
    prereg = gf.load_prereg()
    manifest = json.loads(
        (gf.FIXTURES_DIR / "manifest.json").read_text(encoding="utf-8"))
    pinned = {fid: sha for fid, sha, _size in manifest["fixtures"]}
    out = []
    for class_index, cls in enumerate(prereg["classes"]):
        if cls["name"] not in classes:
            continue
        for index in range(prereg["splits"]["tune"]):
            data, entry = gf.generate_one(
                prereg, class_index, cls, "tune", index)
            if pinned.get(entry["fixture_id"]) != entry["sha256"]:
                raise SystemExit(
                    f"tune fixture hash drift: {entry['fixture_id']}")
            out.append((entry, data))
    return out


def supp_fixtures():
    """heldout_v3_supp fixtures, hash-verified before any engine."""
    supp = gf.load_supp()
    errors = gf.validate_supp(supp, gf.load_prereg(), gf.load_amendment())
    if errors:
        raise SystemExit(f"supp preregistration invalid: {errors}")
    manifest_path = gf.FIXTURES_DIR / "heldout_v3_supp-manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    prereg_sha = hashlib.sha256(gf.SUPP_PATH.read_bytes()).hexdigest()
    if manifest["preregistration_sha256"] != prereg_sha:
        raise SystemExit("supp manifest preregistration hash mismatch")
    pinned = {fid: sha for fid, sha, _size in manifest["fixtures"]}
    out = []
    for class_index, cls in enumerate(supp["classes"]):
        for index in range(gf.class_n(supp, cls)):
            data, entry = gf.generate_one(
                supp, class_index, cls, gf.SUPP_SPLIT, index)
            if pinned.get(entry["fixture_id"]) != entry["sha256"]:
                raise SystemExit(
                    f"supp fixture hash mismatch: {entry['fixture_id']}")
            out.append((entry, data))
    if len(out) != 600 or len(pinned) != 600:
        raise SystemExit(f"supp fixture count {len(out)} != 600")
    return supp, out


def check_frozen(mods, supp: dict) -> None:
    """Frozen thresholds must match worker constants, fail closed.

    Every frozen key except the free-text note must be checked --
    the as-scored version checked only a subset (edgesnap,
    preprocessing, RapidOCR params and the KV score floor could
    drift unchecked), so an unmapped frozen key now fails closed
    instead of being silently skipped.
    """
    frozen = supp["frozen_thresholds"]
    scan = mods["scan"]
    _filename, _cap, mean, std = scan.MODELS[frozen["docaligner_model"]]
    preprocessing = (
        "letterbox_256_rgb_mean0.5_std0.5_pad_mean"
        if mean == (0.5, 0.5, 0.5) and std == (0.5, 0.5, 0.5)
        else f"letterbox_256_rgb_mean{mean}_std{std}_pad_mean")
    rapid = mods["ocr_rapid"]
    checks = {
        "docaligner_model": (frozen["docaligner_model"],
                             scan.DEFAULT_MODEL),
        "docaligner_min_peak": (frozen["docaligner_min_peak"],
                                scan.DOCALIGNER_MIN_PEAK),
        "docaligner_mean_peak": (frozen["docaligner_mean_peak"],
                                 scan.DOCALIGNER_MEAN_PEAK),
        "agreement_iou": (frozen["agreement_iou"], scan.AGREEMENT_IOU),
        "docaligner_mode": (frozen.get("docaligner_mode"),
                            scan.DOCALIGNER_MODE),
        "docaligner_preprocessing": (
            frozen["docaligner_preprocessing"], preprocessing),
        "edgesnap_min_support": (frozen["edgesnap_min_support"],
                                 scan.EDGESNAP_MIN_SUPPORT),
        "en_kv_always_review": (
            frozen["en_kv_always_review"],
            mods["receipt_kv"].EN_KV_ALWAYS_REVIEW),
        "kv_field_score_floor": (
            frozen["kv_field_score_floor"],
            mods["receipt_kv"].FIELD_SCORE_FLOOR),
        "tesseract_psm": (frozen["tesseract_psm"],
                          getattr(mods["ocr_tesseract"], "PSM", 6)),
        "rapidocr_model": (
            frozen["rapidocr_model"],
            "PP-OCRv6-small+PP-OCRv4-cls"
            if (rapid.MODEL_PINS["small"]["det"][0]
                == "PP-OCRv6_det_small.onnx"
                and rapid.MODEL_PINS["small"]["rec"][0]
                == "PP-OCRv6_rec_small.onnx"
                and "cls" in rapid.CLS_PIN[0])
            else "drifted-model-pins"),
        "rapidocr_limit_side_len": (frozen["rapidocr_limit_side_len"],
                                    rapid.LIMIT_SIDE_LEN),
        "rapidocr_box_thresh": (frozen["rapidocr_box_thresh"],
                                rapid.BOX_THRESH),
        "rapidocr_unclip_ratio": (frozen["rapidocr_unclip_ratio"],
                                  rapid.UNCLIP_RATIO),
    }
    unchecked = set(frozen) - set(checks) - {"note"}
    if unchecked:
        raise SystemExit(
            f"frozen thresholds not checked vs worker: {sorted(unchecked)}")
    drift = {k: v for k, v in checks.items() if v[0] != v[1]}
    if drift:
        raise SystemExit(f"frozen threshold drift vs worker: {drift}")


def make_aligners(mods, models_dir: Path, models: list[str]) -> dict:
    scan = mods["scan"]
    stub = Ctx(args={}, artifacts_dir=Path("/tmp"),
               staging_dir=Path("/tmp"), models_dir=models_dir)
    return {model: scan._DocAligner(stub, model) for model in models}


def corner_summary(rows: list[dict], model: str) -> dict:
    summary = {}
    for cls in CORNER_CLASSES:
        cls_rows = [r["models"][model] for r in rows if r["class"] == cls]
        if not cls_rows:
            continue
        summary[cls] = {
            **rate(cls_rows, "passed"),
            "decisions": {d: sum(1 for r in cls_rows
                                  if r["decision"] == d)
                          for d in ("accepted", "review", "no_document")},
            "clipped": sum(1 for r in cls_rows if r["clipped_text"]),
            "abstained": sum(1 for r in cls_rows if r["abstained"]),
            "silent_false_accept": sum(
                1 for r in cls_rows if r["silent_false_accept"]),
            "docaligner_valid": sum(
                1 for r in cls_rows if r["docaligner_valid"]),
            "quad_iou": quantiles([r["quad_iou"] for r in cls_rows
                                   if cls != "no_doc_negative"]),
            "docaligner_quad_iou": quantiles(
                [r["docaligner_quad_iou"] for r in cls_rows
                 if r["docaligner_quad_iou"] is not None]),
            "min_peak": quantiles(
                [r["docaligner_min_peak"] for r in cls_rows]),
            "mean_peak": quantiles(
                [r["docaligner_mean_peak"] for r in cls_rows]),
        }
    return summary


def calibrate(mods, models_dir: Path, work: Path) -> dict:
    """Tune-only calibration; rerunnable, scores no held-out data."""
    started = time.monotonic()
    aligners = make_aligners(mods, models_dir, ["lcnet100", "fastvit_t8"])
    corner_rows = [eval_corner(mods, entry, data, aligners)
                   for entry, data in tune_fixtures(CORNER_CLASSES)]
    ocr_fixtures = tune_fixtures(["ocr_ja", "ocr_zh", "ocr_en"])
    engine = mods["ocr_rapid"].make_engine(models_dir, "small")
    rapid_rows = []
    tess_rows = {psm: [] for psm in (4, 6, 11)}
    for entry, data in ocr_fixtures:
        lang = OCR_LANG[entry["class"]]
        img = common.load_image(data)
        lines = mods["ocr_rapid"].ocr_image(engine, img)
        metrics = kv_metrics(mods, lines, lang, entry["ground_truth"])
        rapid_rows.append({"fixture_id": entry["fixture_id"],
                           "class": entry["class"], **metrics})
        for psm in tess_rows:
            tess_rows[psm].append(eval_tesseract(
                mods, entry, data, lines, work, psm=psm))
    def ocr_summary(rows, prefix=""):
        out = {}
        for cls in ("ocr_ja", "ocr_zh", "ocr_en"):
            cls_rows = [r for r in rows if r["class"] == cls]
            out[cls] = {
                "total_date": rate(cls_rows, f"{prefix}total_date_exact"),
                "wrong_confident": sum(
                    r.get(f"{prefix}wrong_confident", 0) for r in cls_rows),
            }
            if not prefix:
                out[cls]["merchant"] = rate(cls_rows, "merchant_exact")
                out[cls]["arithmetic_ok"] = rate(cls_rows, "arithmetic_ok")
        return out
    return {
        "mode": "tune_calibration", "split": "tune",
        "thresholds_frozen_on": "tune",
        "worker_constants": {
            "docaligner_default_model": mods["scan"].DEFAULT_MODEL,
            "docaligner_min_peak": mods["scan"].DOCALIGNER_MIN_PEAK,
            "docaligner_mean_peak": mods["scan"].DOCALIGNER_MEAN_PEAK,
            "agreement_iou": mods["scan"].AGREEMENT_IOU,
            "tesseract_psm": getattr(mods["ocr_tesseract"], "PSM", 6),
            "en_kv_always_review":
                mods["receipt_kv"].EN_KV_ALWAYS_REVIEW,
        },
        "corners": {model: corner_summary(corner_rows, model)
                    for model in aligners},
        "corner_rows": corner_rows,
        "rapidocr_kv": ocr_summary(rapid_rows),
        "rapidocr_rows": rapid_rows,
        "tesseract_psm": {
            str(psm): {**ocr_summary(rows, prefix="tesseract_"),
                       "crashes": sum(1 for r in rows if r["crash"]),
                       "latency_sec": quantiles(
                           [r["latency_sec"] for r in rows])}
            for psm, rows in tess_rows.items()},
        "wall_seconds": round(time.monotonic() - started, 1),
        "rss": peak_rss_mib(),
    }


def gate_summary(report: dict, supp: dict,
                 verapdf: dict[str, bool] | None) -> dict:
    """Pass/fail per promotion gate; promotes nothing itself."""
    gates = supp["gates"]
    model = supp["frozen_thresholds"]["docaligner_model"]
    corners = report["corners"][model]
    da_gate = gates["docaligner"]
    da_checks = {}
    for cls in RECEIPT_CLASSES:
        want = da_gate["class_pass_rate"][cls]
        da_checks[cls] = corners[cls]["rate"] >= want
    da_checks["zero_clipped"] = sum(
        corners[cls]["clipped"] for cls in RECEIPT_CLASSES) == 0
    da_checks["no_doc_100"] = (
        corners["no_doc_negative"]["passed"]
        == corners["no_doc_negative"]["n"]
        and corners["no_doc_negative"]["silent_false_accept"] == 0)
    da_checks["pale_abstention"] = (
        corners["receipt_pale"]["abstained"]
        <= da_gate["pale_abstention_max"])
    ocr_rows = [r for r in report["ocr_rows"]
                if r["class"] in ("ocr_ja", "ocr_zh", "ocr_en")]
    pdfa_gate = gates["ocrmypdf_pdfa"]
    if verapdf is None:
        vera_rate, false_pass = None, None
    else:
        vera_pass = sum(1 for r in ocr_rows
                        if verapdf.get(r.get("pdf_file", "")))
        vera_rate = round(vera_pass / len(ocr_rows), 4)
        false_pass = sum(
            1 for r in ocr_rows
            if r["pdfa_verdict"] == "pass"
            and not verapdf.get(r.get("pdf_file", ""), False))
    extract_back = {
        lang: rate([r for r in ocr_rows if r["language"] == lang],
                   "extract_back_total_date")
        for lang in ("ja", "zh", "en")}
    pdfa_checks = {
        "verapdf_pass_rate": (
            vera_rate is not None
            and vera_rate >= pdfa_gate["verapdf_pass_rate_min"]),
        "zero_false_pass": false_pass == 0,
        "extract_back_per_lang": all(
            extract_back[lang]["rate"]
            >= pdfa_gate["extract_back_total_date_min_per_lang"]
            for lang in extract_back),
        "zero_wrong_confident": sum(
            r["wrong_confident"] for r in ocr_rows) == 0,
        "peak_rss": (report["rss"]["peak_mib"]
                     <= pdfa_gate["peak_rss_mib_max"]),
    }
    tess_rows = report["tesseract_rows"]
    tess_gate = gates["tesseract_fallback"]
    tess_checks = {
        "zero_crashes": sum(1 for r in tess_rows if r["crash"]) == 0,
        "zero_wrong_confident_overrides": sum(
            r.get("wrong_confident_override", 0) for r in tess_rows) == 0,
        "mean_latency": (
            statistics.mean([r["latency_sec"] for r in tess_rows])
            <= tess_gate["mean_latency_sec_max"]),
        "max_latency": (
            max(r["latency_sec"] for r in tess_rows)
            <= tess_gate["max_latency_sec_max"]),
    }
    en_rows = [r for r in report["ocr_rows"]
               if r["class"] in ("ocr_en", "ocr_en_hard")]
    en_gate = gates["en_kv"]
    en_metrics = {
        "n": len(en_rows),
        "total_date": rate(en_rows, "total_date_exact"),
        "wrong_confident": sum(r["wrong_confident"] for r in en_rows),
        "arithmetic_ok": rate(en_rows, "arithmetic_ok"),
        "merchant": rate(en_rows, "merchant_exact"),
    }
    en_checks = {
        "total_date": (en_metrics["total_date"]["rate"]
                       >= en_gate["total_date_min"]),
        "zero_wrong_confident": en_metrics["wrong_confident"] == 0,
        "arithmetic_ok": (en_metrics["arithmetic_ok"]["rate"]
                          >= en_gate["arithmetic_ok_min"]),
        "merchant": (en_metrics["merchant"]["rate"]
                     >= en_gate["merchant_min"]),
    }
    def verdict(checks):
        return "pass" if all(checks.values()) else "fail"
    return {
        "docaligner_promotion": {
            "verdict": verdict(da_checks), "checks": da_checks,
            "model": model, "classes": corners},
        "ocrmypdf_pdfa": {
            "verdict": verdict(pdfa_checks), "checks": pdfa_checks,
            "verapdf_pass_rate": vera_rate, "false_pass": false_pass,
            "extract_back": extract_back,
            "wrong_confident": sum(r["wrong_confident"] for r in ocr_rows),
            "pikepdf_verdicts": {
                v: sum(1 for r in ocr_rows if r["pdfa_verdict"] == v)
                for v in ("pass", "fail", "not_checked")},
            "peak_rss_mib": report["rss"]["peak_mib"]},
        "tesseract_fallback": {
            "verdict": verdict(tess_checks), "checks": tess_checks,
            "crashes": sum(1 for r in tess_rows if r["crash"]),
            "latency_sec": quantiles(
                [r["latency_sec"] for r in tess_rows]),
            "total_date_by_class": {
                cls: rate([r for r in tess_rows if r["class"] == cls],
                          "tesseract_total_date_exact")
                for cls in ("ocr_ja", "ocr_zh", "ocr_en")}},
        "en_kv": {"verdict": verdict(en_checks), "checks": en_checks,
                  "metrics": en_metrics},
        "promotion": "none (E6 adjudication)",
    }


def score_supp(mods, models_dir: Path, work: Path,
               pdfa_out: Path) -> dict:
    # Spent-split lock: heldout_v3_supp was scored once on
    # 2026-12-26 and must never be rescored, whatever the caller
    # passes. Refuse before generating or touching any fixture.
    raise SystemExit(
        "heldout_v3_supp is spent (scored 2026-12-26); "
        "rescoring refused -- a fresh supplementary split is "
        "required")
    supp, fixtures = supp_fixtures()  # pragma: no cover - spent lock
    check_frozen(mods, supp)
    started = time.monotonic()
    model = supp["frozen_thresholds"]["docaligner_model"]
    aligners = make_aligners(mods, models_dir, [model])
    corner_rows, ocr_rows, tess_rows = [], [], []
    store = Store(work / "docstore", models_dir)
    for entry, data in fixtures:
        if entry["class"] in CORNER_CLASSES:
            corner_rows.append(eval_corner(mods, entry, data, aligners))
        else:
            row = eval_ocr_op(mods, store, entry, data, pdfa_out)
            ocr_rows.append(row)
            if entry["class"] in ("ocr_ja", "ocr_zh", "ocr_en"):
                tess_rows.append(eval_tesseract(
                    mods, entry, data, row.get("lines"), work))
    report = {
        "schema_version": 3, "unit": "U2.0c", "split": gf.SUPP_SPLIT,
        "thresholds_frozen_on": "tune",
        "preregistration_sha256": hashlib.sha256(
            gf.SUPP_PATH.read_bytes()).hexdigest(),
        "manifest_sha256": hashlib.sha256(
            (gf.FIXTURES_DIR / "heldout_v3_supp-manifest.json")
            .read_bytes()).hexdigest(),
        "frozen_thresholds": supp["frozen_thresholds"],
        "fixture_count": len(fixtures),
        "corner_rows": corner_rows, "ocr_rows": ocr_rows,
        "tesseract_rows": tess_rows,
        "corners": {model: corner_summary(corner_rows, model)},
        "wall_seconds": round(time.monotonic() - started, 1),
        "rss": peak_rss_mib(),
    }
    report["gates_pre_verapdf"] = gate_summary(report, supp, None)
    return report


def merge_verapdf(report_path: Path, verapdf_path: Path,
                  out_path: Path) -> dict:
    """Fold host veraPDF verdicts into the gate summary (no rescore)."""
    report = json.loads(report_path.read_text(encoding="utf-8"))
    supp = gf.load_supp()
    if report["preregistration_sha256"] != hashlib.sha256(
            gf.SUPP_PATH.read_bytes()).hexdigest():
        raise SystemExit("report preregistration hash mismatch")
    verapdf: dict[str, bool] = {}
    want_flavour = supp["gates"]["ocrmypdf_pdfa"]["verapdf_flavour"]
    for line in verapdf_path.read_text(encoding="utf-8").splitlines():
        # A declared flavour in the verdict file must be the
        # preregistered one; merging e.g. flavour-1b verdicts into
        # the 2b gate would silently corrupt the summary.
        declared = re.search(
            r"flavou?r[:=\s]+([0-9][a-z]*)", line, re.IGNORECASE)
        if declared and declared.group(1).lower() != want_flavour:
            raise SystemExit(
                f"veraPDF flavour {declared.group(1)} != "
                f"preregistered {want_flavour}")
        parts = line.split()
        if len(parts) >= 2 and parts[0] in ("PASS", "FAIL"):
            name = Path(parts[1]).name
            if name in verapdf:
                raise SystemExit(
                    f"duplicate veraPDF verdict for {name}")
            verapdf[name] = parts[0] == "PASS"
    ocr_rows = [r for r in report["ocr_rows"]
                if r["class"] in ("ocr_ja", "ocr_zh", "ocr_en")]
    missing = [r["pdf_file"] for r in ocr_rows
               if r.get("pdf_file") not in verapdf]
    if missing:
        raise SystemExit(f"veraPDF verdicts missing for {len(missing)} PDFs")
    summary = {
        "unit": "U2.0c", "split": gf.SUPP_SPLIT,
        "report_sha256": hashlib.sha256(
            report_path.read_bytes()).hexdigest(),
        "verapdf_file_sha256": hashlib.sha256(
            verapdf_path.read_bytes()).hexdigest(),
        "verapdf_version": supp["gates"]["ocrmypdf_pdfa"]["verapdf_version"],
        "verapdf_flavour": supp["gates"]["ocrmypdf_pdfa"]["verapdf_flavour"],
        "gates": gate_summary(report, supp, verapdf),
        "wall_seconds": report["wall_seconds"], "rss": report["rss"],
    }
    out_path.write_text(json.dumps(summary, indent=1) + "\n",
                        encoding="utf-8")
    return summary


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--split", choices=["tune", "heldout_v3_supp"])
    parser.add_argument("--calibrate", action="store_true")
    parser.add_argument("--out", type=Path)
    parser.add_argument("--pdfa-out", type=Path)
    parser.add_argument("--models-dir", type=Path,
                        default=Path("/docstore/models"))
    parser.add_argument("--work-dir", type=Path,
                        default=Path("/tmp/u20c-work"))
    parser.add_argument("--merge-verapdf", nargs=2, type=Path,
                        metavar=("REPORT", "VERAPDF_TXT"))
    # Refused-on-heldout knobs, declared so refusal is explicit.
    parser.add_argument("--sweeps", action="store_true")
    parser.add_argument("--classes", type=str)
    parser.add_argument("--summary-out", type=Path)
    parser.add_argument("--contact-sheet", action="store_true")
    args = parser.parse_args(argv)
    if args.merge_verapdf:
        if not args.out:
            parser.error("--merge-verapdf requires --out")
        summary = merge_verapdf(args.merge_verapdf[0],
                                args.merge_verapdf[1], args.out)
        print(json.dumps({k: v["verdict"] for k, v in
                          summary["gates"].items()
                          if isinstance(v, dict)}, indent=1))
        return 0
    if not args.split or not args.out:
        parser.error("--split and --out are required")
    args.work_dir.mkdir(parents=True, exist_ok=True)
    if args.split == "heldout_v3_supp":
        # Spent-split lock (see module docstring): refuse scoring
        # outright, before any worker/fixture is touched.
        parser.error(
            "heldout_v3_supp is spent (scored 2026-12-26); "
            "rescoring refused -- a fresh supplementary split is "
            "required")
        refused = [name for name, value in (
            ("--calibrate", args.calibrate), ("--sweeps", args.sweeps),
            ("--classes", args.classes),
            ("--summary-out", args.summary_out),
            ("--contact-sheet", args.contact_sheet)) if value]
        if refused:
            parser.error(
                f"{refused} refused on heldout_v3_supp (one-shot, "
                "full split only)")
        if args.out.exists():
            parser.error(f"report already exists (one-shot): {args.out}")
        if not args.pdfa_out:
            parser.error("heldout scoring requires --pdfa-out")
        if args.pdfa_out.exists() and any(args.pdfa_out.iterdir()):
            parser.error(f"pdfa-out not empty (one-shot): {args.pdfa_out}")
    mods = load_worker()
    if args.split == "tune":
        if not args.calibrate:
            parser.error("tune split is calibration-only (--calibrate)")
        report = calibrate(mods, args.models_dir, args.work_dir)
    else:
        args.pdfa_out.mkdir(parents=True, exist_ok=True)
        report = score_supp(mods, args.models_dir, args.work_dir,
                            args.pdfa_out)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=1) + "\n",
                        encoding="utf-8")
    print(json.dumps({"split": args.split, "out": str(args.out),
                      "wall_seconds": report["wall_seconds"],
                      "rss": report["rss"]}, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
