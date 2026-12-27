"""U2.0c gate harness tests. Synthetic/unit only; no held-out scoring.

The heldout_v3_supp corpus itself is never scored here: tests cover
preregistration validation, pass definitions, gate arithmetic on
fabricated rows, and the one-shot CLI guards.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

BENCH = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BENCH))
sys.path.insert(0, str(BENCH / "prototypes"))

import generate_fixtures as gf  # noqa: E402
import u20c_gate as gate  # noqa: E402


def test_supp_preregistration_valid_and_disjoint():
    supp = gf.load_supp()
    assert gf.validate_supp(supp, gf.load_prereg(),
                            gf.load_amendment()) == []
    assert sum(gf.SUPP_CLASS_N.values()) == 600
    assert supp["frozen_thresholds"]["en_kv_always_review"] is True


def test_supp_manifest_matches_preregistration():
    manifest = json.loads(
        (gf.FIXTURES_DIR / "heldout_v3_supp-manifest.json")
        .read_text(encoding="utf-8"))
    assert manifest["fixture_count"] == 600
    assert len(manifest["fixtures"]) == 600
    import hashlib
    assert manifest["preregistration_sha256"] == hashlib.sha256(
        gf.SUPP_PATH.read_bytes()).hexdigest()


def test_corner_pass_definitions():
    assert gate.corner_pass("receipt_flat", "accepted", 0.96, False,
                            None, None)
    assert not gate.corner_pass("receipt_flat", "review", 0.99, False,
                                None, None)
    assert gate.corner_pass("receipt_pale", "review", 0.93, False,
                            None, None)
    assert not gate.corner_pass("receipt_pale", "no_document", 0.0,
                                True, None, None)
    assert gate.corner_pass("receipt_tall", "accepted", 0.9, False,
                            4.0, None)
    assert not gate.corner_pass("receipt_tall", "accepted", 0.99,
                                False, 6.0, None)
    assert gate.corner_pass("receipt_red_stamp", "accepted", 0.96,
                            False, None, 0.9)
    assert not gate.corner_pass("receipt_red_stamp", "accepted", 0.96,
                                False, None, 0.5)
    # no_doc: review candidate is safe, silent accept never passes.
    assert gate.corner_pass("no_doc_negative", "review", 0.0, False,
                            None, None)
    assert gate.corner_pass("no_doc_negative", "no_document", 0.0,
                            False, None, None)
    assert not gate.corner_pass("no_doc_negative", "accepted", 0.0,
                                False, None, None)
    # Clipped text fails every receipt class.
    assert not gate.corner_pass("receipt_curled", "accepted", 0.99,
                                True, None, None)


def _fabricated_report():
    corners = {}
    for cls in gate.CORNER_CLASSES:
        n = 100 if cls == "no_doc_negative" else 50
        corners[cls] = {
            "n": n, "passed": n, "rate": 1.0, "wilson95": [0.9, 1.0],
            "decisions": {"accepted": n, "review": 0, "no_document": 0},
            "clipped": 0, "abstained": 0, "silent_false_accept": 0,
            "docaligner_valid": n, "quad_iou": {}, "docaligner_quad_iou": {},
            "min_peak": {}, "mean_peak": {},
        }
    ocr_rows = []
    for cls, lang in (("ocr_ja", "ja"), ("ocr_zh", "zh"),
                      ("ocr_en", "en"), ("ocr_en_hard", "en")):
        for i in range(50):
            ocr_rows.append({
                "class": cls, "language": lang,
                "pdf_file": f"{cls}_{i}.pdf", "pdfa_verdict": "pass",
                "extract_back_total_date": True, "wrong_confident": 0,
                "total_date_exact": True, "arithmetic_ok": True,
                "merchant_exact": True,
            })
    tess_rows = [{"class": cls, "crash": False, "latency_sec": 0.2,
                  "wrong_confident_override": 0,
                  "tesseract_total_date_exact": True}
                 for cls in ("ocr_ja", "ocr_zh", "ocr_en")
                 for _ in range(50)]
    return {"corners": {"lcnet100": corners}, "ocr_rows": ocr_rows,
            "tesseract_rows": tess_rows,
            "rss": {"peak_mib": 900.0}, "wall_seconds": 1.0}


def test_gate_summary_all_pass_and_verapdf_false_pass():
    supp = gf.load_supp()
    report = _fabricated_report()
    verapdf = {r["pdf_file"]: True for r in report["ocr_rows"]}
    summary = gate.gate_summary(report, supp, verapdf)
    assert summary["docaligner_promotion"]["verdict"] == "pass"
    assert summary["ocrmypdf_pdfa"]["verdict"] == "pass"
    assert summary["tesseract_fallback"]["verdict"] == "pass"
    assert summary["en_kv"]["verdict"] == "pass"
    assert summary["promotion"].startswith("none")
    # One veraPDF failure where pikepdf said pass = false pass gate fail.
    verapdf["ocr_en_0.pdf"] = False
    summary = gate.gate_summary(report, supp, verapdf)
    assert summary["ocrmypdf_pdfa"]["false_pass"] == 1
    assert summary["ocrmypdf_pdfa"]["verdict"] == "fail"
    # Pre-veraPDF summary can never pass the PDF/A gate.
    summary = gate.gate_summary(report, supp, None)
    assert summary["ocrmypdf_pdfa"]["verdict"] == "fail"


def test_heldout_cli_guards(tmp_path):
    out = tmp_path / "report.json"
    with pytest.raises(SystemExit):
        gate.main(["--split", "heldout_v3_supp", "--calibrate",
                   "--out", str(out), "--pdfa-out", str(tmp_path / "pdfa")])
    with pytest.raises(SystemExit):
        gate.main(["--split", "heldout_v3_supp", "--sweeps",
                   "--out", str(out), "--pdfa-out", str(tmp_path / "pdfa")])
    out.write_text("{}", encoding="utf-8")
    with pytest.raises(SystemExit):
        gate.main(["--split", "heldout_v3_supp",
                   "--out", str(out), "--pdfa-out", str(tmp_path / "pdfa")])


def test_merchant_normalization_and_money():
    assert gate.normalize_merchant("SUPP  Lantern-Co!") == "supp lantern co"
    assert gate.money_equal(1234, 1234)
    assert gate.money_equal(12.34, 12.34)
    assert not gate.money_equal(12.35, 12.34)
    assert gate.date_in_text("2026-01-05", "Jan 5, 2026 total")
    assert gate.total_in_text(1234, "TOTAL 1,234 USD")


def test_merchant_normalization_unicode_and_empty_never_matches():
    # As-scored bug: non-ASCII was stripped, so a missing merchant
    # matched a CJK ground-truth merchant (both normalized empty),
    # inflating heldout_v3_supp merchant 66/100 -> 90/100.
    assert gate.normalize_merchant("合成茶屋") == "合成茶屋"
    assert gate.normalize_merchant("ＴＵＮＥ　茶屋!") == "tune 茶屋"
    assert gate.merchant_match("合成茶屋", "合成茶屋")
    assert gate.merchant_match("TUNE 茶屋", "tune-茶屋")
    assert not gate.merchant_match(None, "合成茶屋")
    assert not gate.merchant_match("", "合成茶屋")
    assert not gate.merchant_match("0000000", "合成茶屋")
    assert not gate.merchant_match("!!!", "合成茶屋")
    # Empty normalization never matches, even empty-vs-empty.
    assert not gate.merchant_match(None, None)
    assert not gate.merchant_match("", "")
    assert not gate.merchant_match("!!!", "???")


def test_spent_split_scoring_refused(tmp_path):
    # heldout_v3_supp was scored once (2026-12-26) and is spent:
    # plain scoring (not just calibration/subset knobs) is refused
    # before any worker or fixture is touched.
    with pytest.raises(SystemExit):
        gate.main(["--split", "heldout_v3_supp",
                   "--out", str(tmp_path / "fresh.json"),
                   "--pdfa-out", str(tmp_path / "pdfa")])
    with pytest.raises(SystemExit, match="spent"):
        gate.score_supp({}, tmp_path, tmp_path, tmp_path / "pdfa")


def test_check_frozen_covers_every_frozen_key():
    # Fake worker modules carrying exactly the preregistered
    # constants: check passes; drifting any previously-unchecked
    # key (edgesnap, preprocessing, RapidOCR params, KV floor)
    # or adding an unmapped frozen key fails closed.
    import copy
    from types import SimpleNamespace as NS

    supp = gf.load_supp()
    mods = {
        "scan": NS(
            DEFAULT_MODEL="lcnet100", DOCALIGNER_MIN_PEAK=0.35,
            DOCALIGNER_MEAN_PEAK=0.5, AGREEMENT_IOU=0.92,
            DOCALIGNER_MODE="advisory_crosscheck",
            EDGESNAP_MIN_SUPPORT=0.2,
            MODELS={"lcnet100": ("f.onnx", "cap",
                                 (0.5, 0.5, 0.5), (0.5, 0.5, 0.5))}),
        "receipt_kv": NS(EN_KV_ALWAYS_REVIEW=True,
                         FIELD_SCORE_FLOOR=0.8),
        "ocr_tesseract": NS(PSM=6),
        "ocr_rapid": NS(
            LIMIT_SIDE_LEN=736, BOX_THRESH=0.5, UNCLIP_RATIO=1.6,
            MODEL_PINS={"small": {
                "det": ("PP-OCRv6_det_small.onnx", "x"),
                "rec": ("PP-OCRv6_rec_small.onnx", "y")}},
            CLS_PIN=("ch_ppocr_mobile_v2.0_cls_mobile.onnx", "z")),
    }
    gate.check_frozen(mods, supp)
    for key, bad in (("edgesnap_min_support", 0.3),
                     ("docaligner_preprocessing", "squash"),
                     ("rapidocr_limit_side_len", 640),
                     ("rapidocr_box_thresh", 0.6),
                     ("rapidocr_unclip_ratio", 2.0),
                     ("kv_field_score_floor", 0.7)):
        drifted = copy.deepcopy(supp)
        drifted["frozen_thresholds"][key] = bad
        with pytest.raises(SystemExit):
            gate.check_frozen(mods, drifted)
    unmapped = copy.deepcopy(supp)
    unmapped["frozen_thresholds"]["new_threshold"] = 1
    with pytest.raises(SystemExit, match="not checked"):
        gate.check_frozen(mods, unmapped)


def test_merge_verapdf_duplicate_and_flavour_refused(tmp_path):
    import hashlib

    report = _fabricated_report()
    report["preregistration_sha256"] = hashlib.sha256(
        gf.SUPP_PATH.read_bytes()).hexdigest()
    report_path = tmp_path / "report.json"
    report_path.write_text(json.dumps(report), encoding="utf-8")
    rows = [r for r in report["ocr_rows"]
            if r["class"] in ("ocr_ja", "ocr_zh", "ocr_en")]
    good = "".join(f"PASS {r['pdf_file']}\n" for r in rows)
    vera = tmp_path / "vera.txt"
    vera.write_text(good, encoding="utf-8")
    summary = gate.merge_verapdf(report_path, vera,
                                 tmp_path / "summary.json")
    assert summary["gates"]["ocrmypdf_pdfa"]["verdict"] == "pass"
    # Duplicate verdict (even agreeing) is refused.
    vera.write_text(good + f"FAIL {rows[0]['pdf_file']}\n",
                    encoding="utf-8")
    with pytest.raises(SystemExit, match="duplicate"):
        gate.merge_verapdf(report_path, vera, tmp_path / "s2.json")
    # A declared non-preregistered flavour is refused.
    vera.write_text("flavour: 1b\n" + good, encoding="utf-8")
    with pytest.raises(SystemExit, match="flavour"):
        gate.merge_verapdf(report_path, vera, tmp_path / "s3.json")
    vera.write_text("flavour: 2b\n" + good, encoding="utf-8")
    gate.merge_verapdf(report_path, vera, tmp_path / "s4.json")
