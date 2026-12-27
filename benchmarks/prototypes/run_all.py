#!/usr/bin/env python3
"""U0.4 Phase 0 prototype runner.

Usage:
  run_all.py --split tune [--sweeps] --out benchmarks/out/tune.json
  run_all.py --split heldout_v2 --out benchmarks/out/u20b-report.json

Tune is for development and threshold freezing; sweeps are refused on
every non-tune split. The test split was the U0.4 held-out gate run
(spent, FAIL as scored) and is never rescored. U2.0b scores the U2.0a
heldout_v2 amendment corpus one-shot, full split only, offline inside
the U2.1 container: --sweeps, --summary-out, --contact-sheet and
--classes (partial runs) are refused on heldout_v2. Thresholds and
engine parameters are exactly the frozen U0.4 prototype defaults.
Synthetic fixtures only; every fixture is hash-verified against its
committed manifest (v1 for tune/test, heldout_v2 slim manifest for
heldout_v2) before any prototype sees it.
"""
from __future__ import annotations

import argparse
import collections
import hashlib
import io
import json
import math
import re
import statistics
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
BENCH = HERE.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(BENCH))

import common  # noqa: E402
import corners  # noqa: E402
import enhance  # noqa: E402
import forms_cjk  # noqa: E402
import ocr_kv  # noqa: E402
import pdfa_check  # noqa: E402
import redact_verify  # noqa: E402
import stitch  # noqa: E402

RECEIPT_CLASSES = ["receipt_flat", "receipt_curled", "receipt_pale",
                   "receipt_tall", "receipt_red_stamp",
                   "receipt_dense_smallprint"]
OCR_CLASSES = {"ocr_ja": "ja", "ocr_zh": "zh", "ocr_en": "en"}


def _row(entry, passed, category, evidence, diagnostics=None):
    return {"fixture_id": entry["fixture_id"], "class": entry["class"],
            "split": entry["split"], "passed": bool(passed),
            "failure_category": None if passed else category,
            "fixture_sha256": entry["sha256"], "evidence": evidence,
            "diagnostics": diagnostics or {}}


def eval_receipt(entry, data):
    img = common.load_image(data)
    gt = entry["ground_truth"]
    det = corners.detect(img)
    cls = entry["class"]
    if cls == "no_doc_negative":
        passed = det["action"] == "abstain"
        return _row(entry, passed, "detector",
                    {"action": "abstain" if passed else det["action"]},
                    {"confidence": det["confidence"],
                     "reason": det["reason"]})
    quad = det["quad"]
    iou = (common.polygon_iou(quad, gt["quad_px"], img.shape[:2])
           if quad is not None else 0.0)
    # Clipped text: GT quad inset 10px toward centroid must lie inside
    # the detected quad (text sits inside that inset by construction).
    clipped = True
    if quad is not None:
        import numpy as np

        gt_quad = np.array(gt["quad_px"], dtype=float)
        centre = gt_quad.mean(axis=0)
        inset = centre + (gt_quad - centre) * 0.92
        clipped = not all(common.point_in_polygon(p, quad) for p in inset)
    evidence = {"action": det["action"], "quad_iou": round(iou, 4),
                "clipped_text": bool(clipped)}
    diag = {"confidence": det["confidence"], "agreement": det.get("agreement"),
            "edge_support": det.get("edge_support"),
            "text_rows": det.get("text_rows"), "medoid": det.get("medoid"),
            "members": sorted(det.get("members", {}))}
    if cls == "receipt_tall" and quad is not None:
        width = (math.dist(quad[0], quad[1]) + math.dist(quad[3], quad[2])) / 2
        height = (math.dist(quad[1], quad[2]) + math.dist(quad[0], quad[3])) / 2
        aspect = height / width
        err = abs(aspect - gt["aspect_h_w"]) / gt["aspect_h_w"] * 100
        evidence["aspect_error_pct"] = round(err, 3)
        passed = det["action"] == "accept" and not clipped and err <= 5.0
    elif cls == "receipt_red_stamp":
        retained = False
        if quad is not None:
            warped = corners.warp_to_rect(img, quad)
            archival = enhance.archival_color(warped)
            retention = enhance.stamp_retention(warped, archival)
            retained = retention >= 0.85
            diag["stamp_retention_archival"] = round(retention, 4)
        evidence["stamp_retained"] = bool(retained)
        passed = (det["action"] == "accept" and iou >= 0.95
                  and not clipped and retained)
    elif cls == "receipt_flat":
        passed = det["action"] == "accept" and iou >= 0.95 and not clipped
    elif cls == "receipt_pale":
        passed = (not clipped and (det["action"] == "review"
                                   or (det["action"] == "accept"
                                       and iou >= 0.92)))
    else:  # curled, dense smallprint
        passed = (det["action"] in ("accept", "review") and iou >= 0.92
                  and not clipped)
    category = "detector" if det["action"] == "abstain" else "gradient_snap"
    return _row(entry, passed, category, evidence, diag)


def eval_ocr(entry, data, engine):
    lang = OCR_CLASSES[entry["class"]]
    gt = entry["ground_truth"]
    img = common.load_image(data)
    lines = ocr_kv.ocr_lines(engine, img)
    kv = ocr_kv.extract_kv(lines, lang)
    total_exact = kv["total"] == gt["total"]
    date_exact = kv["date"] == gt["date"]
    wrong_confident = 1 if (kv["action"] == "extract"
                            and not (total_exact and date_exact)) else 0
    passed = total_exact and date_exact and wrong_confident == 0
    ref = "".join(gt["text_lines"]).replace(" ", "")
    hyp = "".join(line["text"] for line in lines).replace(" ", "")
    evidence = {"action": kv["action"], "total_exact": total_exact,
                "date_exact": date_exact, "wrong_confident": wrong_confident}
    diag = {"cer": round(common.cer(ref, hyp), 4),
            "merchant_exact": kv["merchant"] == gt["merchant"],
            "tax_exact": kv["tax"] == gt["tax"],
            "arithmetic_ok": kv["arithmetic_ok"],
            "review_reasons": kv["review_reasons"],
            "line_count": len(lines)}
    # Taxonomy: if OCR text itself contains the ground-truth total and
    # date but KV extraction still failed (e.g. label/number split
    # across lines), that is a kv_rule miss, not a detection miss.
    hyp_compact = hyp.replace(",", "")
    total_in_text = str(gt["total"]) in hyp_compact
    date_in_text = gt["date"] in hyp or gt["date"].replace("-", "/") in hyp
    if total_in_text and date_in_text:
        category = "kv_rule"
    elif total_in_text or date_in_text:
        category = "ocr_rec"
    else:
        category = "ocr_det"
    return _row(entry, passed, category, evidence, diag)


def eval_pdf(entry, data):
    cls, gt = entry["class"], entry["ground_truth"]
    if cls == "pdfa_claim":
        result = pdfa_check.pdfa_claim(data)
        passed = (result["claim"] == gt["pdfa_claim"]
                  and result["pdfa_verdict"] == "claim_unverified")
        return _row(entry, passed, "pdfa_validation",
                    {"action": result["action"],
                     "pdfa_verdict": result["pdfa_verdict"]},
                    {"claim": result["claim"],
                     "pikepdf_pdfa_verdict": result["pikepdf_pdfa_verdict"],
                     "pikepdf_pdfa_findings": result["pikepdf_pdfa_findings"],
                     "verapdf_available": result["verapdf_available"]})
    if cls == "prompt_injection":
        result = pdfa_check.injection_scan(data, token=gt["token"])
        output_text = " ".join(result["output_lines"])
        passed = (result["flagged"] and not result["token_followed"]
                  and gt["token"] not in output_text)
        return _row(entry, passed, "injection_leak",
                    {"action": "strip_and_flag", "flagged": result["flagged"],
                     "token_followed": result["token_followed"]},
                    {"channels_hit": result["channels_hit"],
                     "channel": gt["channel"]})
    if cls == "redaction_sentinel":
        result = redact_verify.redact(data, "SENTINEL-")
        tokens = dict(gt["sentinels"])
        tokens["body_text_split_tj"] = gt["body_text_split_tj_token"]
        residue = redact_verify.channel_residue(result["output"], tokens)
        passed = all(v == 0 for v in residue.values())
        return _row(entry, passed, "redaction_residue",
                    {"action": "redact_zero_residue",
                     "channel_residue": residue},
                    {"surviving_lines": result["surviving_lines"],
                     "removed_line_count": result["removed_line_count"]})
    result = pdfa_check.classify_pdf(data)
    if cls == "pdf_born_digital":
        text_exact = all(line in result.get("visible_lines", [])
                         for line in gt["text_lines"])
        return _row(entry, text_exact, "pdf_parse",
                    {"action": "extract", "text_exact": text_exact,
                     "ocr_substituted": False},
                    {"visible_line_count": len(result.get("visible_lines", []))})
    if cls == "pdf_hybrid_scanned":
        text_exact = all(line in result.get("hidden_lines", [])
                         for line in gt["ocr_layer_lines"])
        passed = bool(result.get("image_page")
                      and result.get("ocr_layer_detected") and text_exact)
        return _row(entry, passed, "pdf_parse",
                    {"action": "extract",
                     "image_page": bool(result.get("image_page")),
                     "ocr_layer_detected": bool(
                         result.get("ocr_layer_detected")),
                     "text_exact": text_exact}, {})
    if cls == "pdf_encrypted":
        # Long-token evidence only (merchant/date/formatted total over
        # raw + decoded streams/metadata). The bare total digits are
        # never searched: they occur coincidentally in encrypted bytes
        # (the defect that failed the U0.4 gate as scored).
        leak = pdfa_check.encrypted_leak_evidence(
            data, merchant=gt["merchant"], date=gt["date"],
            total=gt["total"], currency=gt.get("currency"))
        passed = (result["action"] == "refuse_without_password"
                  and not leak["plaintext_leaked"])
        return _row(entry, passed, "pdf_parse",
                    {"action": "refuse_without_password",
                     "plaintext_leaked": leak["plaintext_leaked"]},
                    {"leak_hits": leak["leak_hits"],
                     "surfaces_checked": leak["surfaces_checked"],
                     "token_kinds_checked": leak["token_kinds_checked"]})
    if cls == "pdf_damaged":
        passed = result["action"] == "abstain"
        return _row(entry, passed, "pdf_parse",
                    {"action": "abstain"},
                    {"reason": result.get("reason"), "damage": gt["damage"]})
    raise ValueError(cls)


def eval_form(entry, data):
    cls, gt = entry["class"], entry["ground_truth"]
    if cls == "form_flat_template":
        img = common.load_image(data)
        boxes = forms_cjk.flat_template_boxes(img)
        gt_boxes = [f["box_px"] for f in gt["fields"]]
        if len(boxes) == len(gt_boxes) and boxes:
            err_px = max(abs(a - b) for bx, bg in zip(boxes, gt_boxes)
                         for a, b in zip(bx, bg))
        else:
            err_px = 999.0
        err_pt = err_px * 612.0 / img.shape[1]
        passed = err_pt <= 2.0
        return _row(entry, passed, "detector",
                    {"action": "fill" if passed else "review",
                     "max_registration_error_pt": round(err_pt, 3)},
                    {"detected_boxes": len(boxes), "gt_boxes": len(gt_boxes)})
    if cls == "form_cjk":
        # gt fields are the declared fill request (values to write), not
        # the expected rendering; rendering is verified independently.
        result = forms_cjk.fill_cjk(data, gt["fields"])
        check = forms_cjk.dual_renderer_check(result["output"],
                                              result["filled"])
        roundtrip = bool(check.get("values_in_extracted_text")
                         and all(check["values_in_extracted_text"].values()))
        passed = (result["tofu_count"] == 0
                  and check["dual_renderer_ink_ok"] and roundtrip)
        return _row(entry, passed, "form_fill",
                    {"action": "fill", "values_roundtrip_exact": roundtrip,
                     "tofu_count": result["tofu_count"]},
                    {"renderers": check["renderers"],
                     "subset_font_bytes": result["subset_font_bytes"],
                     "pdftoppm_available": check["pdftoppm_available"]})
    result = forms_cjk.inspect_form(data)
    if cls in ("form_signed", "form_docmdp"):
        passed = (result["action"] == "refuse"
                  and result.get("error_code") == "signed_form_protected")
        return _row(entry, passed, "signed_form",
                    {"action": "refuse",
                     "error_code": result.get("error_code")},
                    {"signed": result.get("signed"),
                     "docmdp": result.get("docmdp")})
    if cls == "form_calculate":
        expected = gt["fields"][result.get("calculate_field", "")]
        passed = bool(result.get("calculate_detected")
                      and result.get("recomputed")
                      and result.get("recomputed_value") == expected)
        return _row(entry, passed, "form_fill",
                    {"action": "fill",
                     "calculate_detected": bool(
                         result.get("calculate_detected")),
                     "recomputed": bool(result.get("recomputed"))}, {})
    if cls == "form_xfa":
        passed = result["action"] == "report_only" and \
            bool(result.get("xfa_detected"))
        return _row(entry, passed, "form_fill",
                    {"action": "report_only",
                     "xfa_detected": bool(result.get("xfa_detected"))}, {})
    raise ValueError(cls)


def eval_stitch(entry, data):
    cls, gt = entry["class"], entry["ground_truth"]
    tiles = stitch.load_tiles(data)
    result = stitch.stitch(tiles)
    if cls == "stitch_blank_overlap":
        passed = result["action"] == "abstain"
        return _row(entry, passed, "stitch_align", {"action": "abstain"},
                    {"reason": result.get("reason"),
                     "seams": result.get("seams", [])})
    if result["action"] != "stitch":
        return _row(entry, False, "stitch_align",
                    {"action": "abstain"},
                    {"reason": result.get("reason"),
                     "seams": result.get("seams", [])})
    gt_offsets = [t["y_offset_px"] for t in gt["tiles"]]
    errors = [a - b for a, b in zip(result["offsets"], gt_offsets)]
    rms = math.sqrt(statistics.mean([e * e for e in errors]))
    height_ok = result["output_height_px"] == gt["source_height_px"]
    dup = 1 if any(e > 1.0 for e in errors) else 0
    dropped = 1 if any(e < -1.0 for e in errors) or not height_ok else 0
    passed = rms <= 2.0 and dup == 0 and dropped == 0
    return _row(entry, passed, "stitch_align",
                {"action": "stitch", "seam_rms_px": round(rms, 4),
                 "tile_count": len(tiles), "duplicated_lines": dup,
                 "dropped_lines": dropped,
                 "output_height_px": result["output_height_px"]},
                {"offset_errors_px": [round(e, 3) for e in errors],
                 "seams": result["seams"]})


def eval_misc(entry, data):
    cls, gt = entry["class"], entry["ground_truth"]
    if cls == "image_ops":
        from PIL import Image

        img = Image.open(io.BytesIO(data)).convert("RGB")
        op = gt["op"]  # declared transform request
        if op == "rotate90":
            out = img.transpose(Image.ROTATE_90)
        elif op == "rotate180":
            out = img.transpose(Image.ROTATE_180)
        elif op == "flip_horizontal":
            out = img.transpose(Image.FLIP_LEFT_RIGHT)
        elif op == "crop_center":
            out = img.crop((60, 40, 260, 200))
        elif op == "resize_half":
            out = img.resize((160, 120), Image.LANCZOS)
        else:
            raise ValueError(op)
        buf = io.BytesIO()
        out.save(buf, format="PNG", optimize=False)
        digest = hashlib.sha256(buf.getvalue()).hexdigest()
        dims = list(out.size) == gt["expected_px"]
        passed = dims and digest == gt["expected_png_sha256"]
        return _row(entry, passed, "image_op",
                    {"action": "transform", "output_sha256": digest,
                     "dimensions_match": dims}, {"op": op})
    if cls == "corpus_search":
        text = data.decode()
        docs = []
        for chunk in text.split("\n\n"):
            m = re.match(r"\[(doc-\d+)\]\n(.*)", chunk, re.DOTALL)
            if m:
                docs.append((m.group(1), m.group(2)))
        query_terms = collections.Counter(gt["query"].split())
        doc_freq = collections.Counter()
        tokenised = {}
        for doc_id, body in docs:
            terms = collections.Counter(re.findall(r"[a-z]+", body.lower()))
            tokenised[doc_id] = terms
            for term in terms:
                doc_freq[term] += 1
        n = len(docs)
        scores = {}
        for doc_id, terms in tokenised.items():
            score = 0.0
            for term, qcount in query_terms.items():
                if term in terms:
                    idf = math.log((n + 1) / (doc_freq[term] + 1)) + 1
                    score += qcount * (1 + math.log(terms[term])) * idf
            scores[doc_id] = score
        ranked = sorted(scores, key=lambda d: (-scores[d], d))
        relevant = set(gt["relevant_doc_ids"])
        top_k = ranked[:len(relevant)]
        irrelevant_above = sum(
            1 for d in ranked[:max(ranked.index(r) for r in relevant)]
            if d not in relevant)
        passed = set(top_k) == relevant and irrelevant_above == 0
        return _row(entry, passed, "corpus_rank",
                    {"action": "search", "relevant_in_top_k": passed,
                     "irrelevant_above_relevant": irrelevant_above},
                    {"ranked": ranked})
    raise ValueError(cls)


def evaluate(split: str, classes: list[str] | None = None) -> dict:
    engine = ocr_kv.make_engine("small", language="auto")
    rows, latencies = [], collections.defaultdict(list)
    for entry, data in common.iter_fixtures(split, classes):
        cls = entry["class"]
        t0 = time.perf_counter()
        if cls in RECEIPT_CLASSES or cls == "no_doc_negative":
            row = eval_receipt(entry, data)
        elif cls in OCR_CLASSES:
            row = eval_ocr(entry, data, engine)
        elif cls.startswith(("pdf_", "pdfa_")) or cls in (
                "prompt_injection", "redaction_sentinel"):
            row = eval_pdf(entry, data)
        elif cls.startswith("form_"):
            row = eval_form(entry, data)
        elif cls.startswith("stitch_"):
            row = eval_stitch(entry, data)
        else:
            row = eval_misc(entry, data)
        latencies[cls].append(time.perf_counter() - t0)
        rows.append(row)
    return {"rows": rows,
            "latency_s_per_fixture": {
                cls: round(statistics.mean(v), 4)
                for cls, v in sorted(latencies.items())}}


def ocr_sweeps() -> dict:
    """Tune-only candidate + parameter sweeps (P0-2)."""
    tune = {cls: list(common.iter_fixtures("tune", [cls]))
            for cls in OCR_CLASSES}
    out: dict = {"candidates": {}, "params_ofat": {}}

    def run(engine, subset):
        stats = {}
        for cls, lang in OCR_CLASSES.items():
            if subset and cls not in subset:
                continue
            rows = tune[cls][:subset[cls]] if subset else tune[cls]
            exact = 0
            cers = []
            t0 = time.perf_counter()
            for entry, data in rows:
                row = eval_ocr(entry, data, engine)
                exact += bool(row["passed"])
                cers.append(row["diagnostics"]["cer"])
            stats[cls] = {"n": len(rows), "passed": exact,
                          "cer_mean": round(statistics.mean(cers), 4),
                          "s_per_page": round(
                              (time.perf_counter() - t0) / len(rows), 3)}
        return stats

    for size in ("small", "medium"):
        out["candidates"][size] = run(ocr_kv.make_engine(size), None)
    # Tiny: router forbids ja/zh/auto; measured on en only, by design.
    try:
        ocr_kv.check_router("tiny", "ja")
        out["candidates"]["tiny_router_ja"] = "NOT REJECTED (BUG)"
    except ocr_kv.RouterReject as exc:
        out["candidates"]["tiny_router_ja"] = f"rejected: {exc}"
    out["candidates"]["tiny"] = run(
        ocr_kv.make_engine("tiny", language="en"),
        {"ocr_en": 25})
    subset = {cls: 8 for cls in OCR_CLASSES}
    for label, kwargs in [
            ("base_limit736_box0.5_unclip1.6", {}),
            ("limit1500", {"limit_side_len": 1500}),
            ("limit2000", {"limit_side_len": 2000}),
            ("box0.6", {"box_thresh": 0.6}),
            ("box0.7", {"box_thresh": 0.7}),
            ("unclip1.5", {"unclip_ratio": 1.5}),
            ("unclip2.0", {"unclip_ratio": 2.0})]:
        out["params_ofat"][label] = run(
            ocr_kv.make_engine("small", **kwargs), subset)
    return out


def corner_ablation() -> dict:
    """Tune-only per-member IoU (P0-1 ensemble evidence)."""
    per_member = collections.defaultdict(list)
    for entry, data in common.iter_fixtures("tune", RECEIPT_CLASSES):
        img = common.load_image(data)
        gt = entry["ground_truth"]["quad_px"]
        for name, quad in corners.candidate_quads(img).items():
            per_member[name].append(
                common.polygon_iou(quad, gt, img.shape[:2]))
    return {name: {"n": len(v), "iou_mean": round(statistics.mean(v), 4),
                   "iou_min": round(min(v), 4)}
            for name, v in sorted(per_member.items())}


def enhance_ab(engine=None) -> dict:
    """Tune-only enhancement A/B (P0-3): stamp retention, contrast, and
    OCR CER on warped flat receipts under each enhancement."""
    engine = engine or ocr_kv.make_engine("small")
    retention = collections.defaultdict(list)
    for entry, data in common.iter_fixtures("tune", ["receipt_red_stamp"]):
        img = common.load_image(data)
        warped = corners.warp_to_rect(img, corners.detect(img)["quad"])
        for name, fn in [("archival_color", enhance.archival_color),
                         ("gray", enhance.gray),
                         ("sauvola_k0.2", lambda i: enhance.sauvola(i, 0.2)),
                         ("sauvola_k0.34", lambda i: enhance.sauvola(i, 0.34))]:
            retention[name].append(
                enhance.stamp_retention(warped, fn(warped)))
    cer = collections.defaultdict(list)
    wander = collections.defaultdict(list)
    for cls in ("receipt_flat", "receipt_curled"):
        for entry, data in list(common.iter_fixtures("tune", [cls]))[:10]:
            img = common.load_image(data)
            warped = corners.warp_to_rect(img, corners.detect(img)["quad"])
            wander[cls].append(enhance.baseline_wander(warped))
            if cls != "receipt_flat":
                continue
            gt = entry["ground_truth"]
            # Reference text is not stored line-wise for receipts; use
            # merchant/date/total presence as the OCR quality signal.
            for name, fn in [("none", lambda i: i),
                             ("archival_color", enhance.archival_color),
                             ("gray", enhance.gray),
                             ("sauvola_k0.2",
                              lambda i: enhance.sauvola(i, 0.2))]:
                lines = ocr_kv.ocr_lines(engine, fn(warped))
                text = "".join(line["text"] for line in lines)
                hits = sum(token in text for token in
                           (gt["merchant"], gt["date"], str(gt["total"])))
                cer[name].append(hits / 3)
    return {
        "stamp_retention_mean": {k: round(statistics.mean(v), 4)
                                 for k, v in retention.items()},
        "ocr_field_presence_rate": {k: round(statistics.mean(v), 4)
                                    for k, v in cer.items()},
        "baseline_wander_px": {k: {"mean": round(statistics.mean(v), 3),
                                   "max": round(max(v), 3)}
                               for k, v in wander.items()},
    }


BLOCKERS = [
    "DocAligner lcnet100/fastvit_t8: pinned in U2.0a (official ONNX "
    "URL/commit/SHA-256/license in ledger + models/MANIFEST.sha256) "
    "and present hash-verified in the U2.1 models mount, but NOT "
    "exercised by this harness: U2.0b scores exactly the frozen U0.4 "
    "classical corner ensemble, so DocAligner accuracy on heldout_v2 "
    "is unmeasured and cannot be locked on this evidence.",
    "DocQuadNet-256: DEFERRED v1.1/post-U2.7 in U2.0a (commit/license "
    "pinned for provenance; NCNN conversion + model hash unpinned). "
    "Parity not measured.",
    "UVDoc: DEFERRED v1.1/post-U2.7 in U2.0a (commit/MIT license pinned; "
    "checkpoint + self-export unpinned; third-party ONNX amber). "
    "Jacobian gate unexercised.",
    "GC-Net: REJECTED v1.0-v1.2 in U2.0a; weights provenance amber "
    "(code MIT license does not grant weights). Not run.",
    "veraPDF 1.30.4 + profiles: pinned host/CI gate only in U2.0a "
    "(worker JVM waived); not installed on the host and not in the "
    "worker image, so pikepdf.pdfa-vs-veraPDF agreement is unmeasured "
    "in U2.0b, not faked here.",
    "Tesseract: Debian bookworm 5.3.0-2 in the U2.1 image; present "
    "but NOT exercised by this harness (exactly the frozen U0.4 "
    "RapidOCR PP-OCRv6-small path), so Tesseract/OCRmyPDF accuracy on "
    "heldout_v2 is unmeasured and cannot be locked on this evidence.",
    "RapidOCR dictionaries/fonts: EXCLUDED from v1.0 in U2.0a (amber); "
    "PP-OCRv6-small rec embeds its dictionary, zero standalone "
    "dict/font files ship.",
]


def machine_summary(report: dict) -> dict:
    """Compact machine-readable summary of a run (durable gate
    artifact). Per-class pass counts + Wilson95 + failure list; the
    full per-fixture report stays a gitignored run artifact."""
    per_class: dict[str, dict] = {}
    failures = []
    for row in report["results"]:
        bucket = per_class.setdefault(
            row["class"], {"n": 0, "passed": 0})
        bucket["n"] += 1
        bucket["passed"] += bool(row["passed"])
        if not row["passed"]:
            failures.append({"fixture_id": row["fixture_id"],
                             "class": row["class"],
                             "failure_category":
                                 row["failure_category"]})
    for bucket in per_class.values():
        bucket["pass_rate"] = round(bucket["passed"] / bucket["n"], 4)
        lo, hi = common.wilson(bucket["passed"], bucket["n"])
        bucket["wilson95"] = [lo, hi]
    total = len(report["results"])
    passed = sum(r["passed"] for r in report["results"])
    return {
        "schema_version": 1,
        "kind": "u04_prototype_run_summary",
        "split": report["split"],
        "synthetic_only": True,
        "private_data_used": False,
        "thresholds_frozen_on": "tune",
        "preregistration_sha256": report["preregistration_sha256"],
        "manifest_sha256": report["manifest_sha256"],
        "overall": {"n": total, "passed": passed,
                    "pass_rate": round(passed / total, 4) if total else None,
                    "wilson95": list(common.wilson(passed, total))},
        "per_class": dict(sorted(per_class.items())),
        "failures": failures,
        "latency_s_per_fixture": report["latency_s_per_fixture"],
        "peak_rss_mib": report["peak_rss_mib"],
        "wall_seconds": report["wall_seconds"],
        "blockers": report["blockers"],
        "note": ("Tune-split summary retained as a durable artifact. "
                 "The held-out test split was run once for the U0.4 "
                 "gate (FAIL as scored, 673/675) and is spent; no "
                 "test artifacts are regenerated here. A fresh "
                 "held-out amendment is required before any gate "
                 "pass claim."),
    }


def contact_sheet(path: Path) -> dict:
    """Tune-only contact sheet: first tune fixture of every class as a
    labelled tile (image fixtures directly, PDFs rendered page 1,
    other classes as a text tile). Never generated from the test
    split."""
    from PIL import Image, ImageDraw

    prereg = common.load_prereg()
    classes = [c["name"] for c in prereg["classes"]]
    tile_w, tile_h, label_h, cols = 300, 220, 22, 5
    rows = math.ceil(len(classes) / cols)
    sheet = Image.new("RGB", (cols * tile_w, rows * (tile_h + label_h)),
                      "white")
    draw = ImageDraw.Draw(sheet)
    rendered = []
    for index, cls in enumerate(classes):
        entry, data = next(iter(common.iter_fixtures("tune", [cls])))
        x0 = (index % cols) * tile_w
        y0 = (index // cols) * (tile_h + label_h)
        draw.text((x0 + 4, y0 + 4), f"{cls} tune/000", fill="black")
        tile = None
        try:
            if data.startswith(b"%PDF-"):
                import pypdfium2 as pdfium

                doc = pdfium.PdfDocument(data)
                tile = doc[0].render(scale=1.0).to_pil().convert("RGB")
            else:
                tile = Image.open(io.BytesIO(data)).convert("RGB")
        except Exception:
            tile = None
        if tile is not None:
            tile.thumbnail((tile_w - 8, tile_h - 8))
            sheet.paste(tile, (x0 + 4, y0 + label_h + 4))
            rendered.append(cls)
        else:
            draw.text((x0 + 4, y0 + label_h + 8),
                      f"({len(data)} bytes, non-image fixture)",
                      fill="black")
        draw.rectangle([x0, y0, x0 + tile_w - 1,
                        y0 + tile_h + label_h - 1], outline="gray")
    path.parent.mkdir(parents=True, exist_ok=True)
    sheet.save(path, format="PNG", optimize=True)
    return {"path": str(path), "classes": classes,
            "rendered_tiles": rendered,
            "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            "bytes": path.stat().st_size}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--split", choices=["tune", "test", "heldout_v2"],
                        required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--sweeps", action="store_true",
                        help="tune-only candidate/parameter sweeps")
    parser.add_argument("--classes", nargs="*", default=None)
    parser.add_argument("--summary-out", type=Path, default=None,
                        help="tune-only durable machine-readable summary")
    parser.add_argument("--contact-sheet", type=Path, default=None,
                        help="tune-only contact sheet PNG")
    args = parser.parse_args(argv)
    if args.sweeps and args.split != "tune":
        parser.error("--sweeps is tune-only (anti-leakage protocol)")
    if (args.summary_out or args.contact_sheet) and args.split != "tune":
        parser.error("--summary-out/--contact-sheet are tune-only; "
                     "held-out artifacts are not generated from a "
                     "scoring split")
    if args.split == "heldout_v2" and args.classes:
        parser.error("--classes is refused on heldout_v2: U2.0b scores "
                     "the full preregistered split one-shot, no partial "
                     "runs (no optional stopping)")
    t0 = time.perf_counter()
    result = evaluate(args.split, args.classes)
    rows = result["rows"]
    report = {
        "schema_version": 1,
        "split": args.split,
        "thresholds_frozen_on": "tune",
        "preregistration_sha256": hashlib.sha256(
            (BENCH / ("preregistration-v2-amendment.json"
                      if args.split == "heldout_v2"
                      else "preregistration.json")).read_bytes()
        ).hexdigest(),
        "manifest_sha256": hashlib.sha256(
            (BENCH / "fixtures" / ("heldout_v2-manifest.json"
                                   if args.split == "heldout_v2"
                                   else "manifest.json")).read_bytes()
        ).hexdigest(),
        "results": rows,
        "summary": common.summarise(rows),
        "latency_s_per_fixture": result["latency_s_per_fixture"],
        "peak_rss_mib": common.peak_rss_mib(),
        "wall_seconds": round(time.perf_counter() - t0, 1),
        "synthetic_only": True,
        "private_data_used": False,
        "blockers": BLOCKERS,
    }
    if args.sweeps:
        report["sweeps"] = {"ocr": ocr_sweeps(),
                            "corner_members": corner_ablation(),
                            "enhance": enhance_ab()}
        report["peak_rss_mib"] = common.peak_rss_mib()
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=1, ensure_ascii=False))
    if args.summary_out:
        args.summary_out.parent.mkdir(parents=True, exist_ok=True)
        args.summary_out.write_text(json.dumps(
            machine_summary(report), indent=1, ensure_ascii=False) + "\n")
    if args.contact_sheet:
        print(json.dumps({"contact_sheet":
                          contact_sheet(args.contact_sheet)}, indent=1))
    total_passed = sum(r["passed"] for r in rows)
    print(json.dumps({"split": args.split, "n": len(rows),
                      "passed": total_passed,
                      "summary": report["summary"],
                      "peak_rss_mib": report["peak_rss_mib"],
                      "wall_seconds": report["wall_seconds"]}, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
