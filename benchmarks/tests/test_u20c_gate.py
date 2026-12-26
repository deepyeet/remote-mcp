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
