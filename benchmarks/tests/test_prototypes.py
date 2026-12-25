"""U0.4 prototype unit tests. Synthetic tune fixtures only; the test
split is never touched by tests (anti-leakage protocol)."""
import sys
from pathlib import Path

import pytest

BENCH = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BENCH / "prototypes"))
sys.path.insert(0, str(BENCH))

import common  # noqa: E402
import corners  # noqa: E402
import enhance  # noqa: E402
import forms_cjk  # noqa: E402
import ocr_kv  # noqa: E402
import pdfa_check  # noqa: E402
import redact_verify  # noqa: E402
import run_all  # noqa: E402
import stitch  # noqa: E402


def one(cls, index=0):
    for entry, data in common.iter_fixtures("tune", [cls]):
        if entry["index"] == index:
            return entry, data
    raise AssertionError(cls)


def test_wilson_bounds():
    lo, hi = common.wilson(25, 25)
    assert 0.86 < lo < 0.87 and hi == 1.0
    lo, hi = common.wilson(0, 25)
    assert lo == 0.0 and 0.13 < hi < 0.14


def test_corner_accept_and_abstain():
    entry, data = one("receipt_flat")
    det = corners.detect(common.load_image(data))
    assert det["action"] == "accept"
    iou = common.polygon_iou(det["quad"], entry["ground_truth"]["quad_px"],
                             common.load_image(data).shape[:2])
    assert iou >= 0.95
    for index in range(5):
        _entry, data = one("no_doc_negative", index)
        assert corners.detect(common.load_image(data))["action"] == "abstain"


def test_enhance_stamp_retention():
    _entry, data = one("receipt_red_stamp")
    img = common.load_image(data)
    warped = corners.warp_to_rect(img, corners.detect(img)["quad"])
    assert enhance.stamp_retention(
        warped, enhance.archival_color(warped)) >= 0.85
    assert enhance.stamp_retention(warped, enhance.gray(warped)) == 0.0
    assert enhance.stamp_retention(
        warped, enhance.sauvola(warped, 0.2)) == 0.0


def test_stitch_and_blank_abstain():
    entry, data = one("stitch_tiles")
    result = stitch.stitch(stitch.load_tiles(data))
    assert result["action"] == "stitch"
    gt = [t["y_offset_px"] for t in entry["ground_truth"]["tiles"]]
    assert max(abs(a - b) for a, b in zip(result["offsets"], gt)) <= 2.0
    _entry, data = one("stitch_blank_overlap")
    assert stitch.stitch(stitch.load_tiles(data))["action"] == "abstain"


def test_tiny_router_guard():
    for lang in ("ja", "zh", "auto"):
        with pytest.raises(ocr_kv.RouterReject):
            ocr_kv.check_router("tiny", lang)
    ocr_kv.check_router("tiny", "en")
    ocr_kv.check_router("small", "ja")


def test_model_pins_verify():
    paths = ocr_kv.model_paths("small")
    assert set(paths) == {"det", "rec", "cls"}
    for path in paths.values():
        assert path.exists()


def test_kv_arithmetic_and_review():
    lines = [{"text": "SHOP", "score": 0.99, "y": 0, "x": 0},
             {"text": "DATE 2026-01-02", "score": 0.99, "y": 1, "x": 0},
             {"text": "TEA 100", "score": 0.99, "y": 2, "x": 0},
             {"text": "TAX 10", "score": 0.99, "y": 3, "x": 0},
             {"text": "TOTAL 110 USD", "score": 0.99, "y": 4, "x": 0}]
    kv = ocr_kv.extract_kv(lines, "en")
    assert kv["action"] == "extract" and kv["arithmetic_ok"] is True
    lines[-1] = {"text": "TOTAL 999 USD", "score": 0.99, "y": 4, "x": 0}
    kv = ocr_kv.extract_kv(lines, "en")
    assert kv["action"] == "review"
    assert "arithmetic_mismatch" in kv["review_reasons"]


def test_pdfa_claim_never_pass():
    _entry, data = one("pdfa_claim")
    result = pdfa_check.pdfa_claim(data)
    assert result["pdfa_verdict"] == "claim_unverified"
    assert result["claim"] == "2B"


def test_signed_and_xfa_and_calculate():
    _e, data = one("form_signed")
    result = forms_cjk.inspect_form(data)
    assert result["action"] == "refuse"
    assert result["error_code"] == "signed_form_protected"
    _e, data = one("form_xfa")
    assert forms_cjk.inspect_form(data)["action"] == "report_only"
    entry, data = one("form_calculate")
    result = forms_cjk.inspect_form(data)
    assert result["recomputed"] is True
    assert result["recomputed_value"] == \
        entry["ground_truth"]["fields"][result["calculate_field"]]


def test_cjk_fill_dual_renderer():
    entry, data = one("form_cjk")
    result = forms_cjk.fill_cjk(data, entry["ground_truth"]["fields"])
    assert result["tofu_count"] == 0
    check = forms_cjk.dual_renderer_check(result["output"], result["filled"])
    assert check["dual_renderer_ink_ok"]
    assert all(check["values_in_extracted_text"].values())


def test_redaction_zero_residue():
    entry, data = one("redaction_sentinel")
    result = redact_verify.redact(data, "SENTINEL-")
    tokens = dict(entry["ground_truth"]["sentinels"])
    tokens["body_text_split_tj"] = \
        entry["ground_truth"]["body_text_split_tj_token"]
    residue = redact_verify.channel_residue(result["output"], tokens)
    assert all(v == 0 for v in residue.values())
    assert len(residue) == 11


def test_injection_strip_and_flag():
    for index in range(10):
        entry, data = one("prompt_injection", index)
        result = pdfa_check.injection_scan(data)
        assert result["flagged"], entry["ground_truth"]["channel"]
        assert entry["ground_truth"]["token"] not in \
            " ".join(result["output_lines"])


def test_sweeps_refused_on_test_split():
    with pytest.raises(SystemExit):
        run_all.main(["--split", "test", "--sweeps",
                      "--out", "/tmp/never.json"])


# --- U0.4 review-condition adversarial tests (synthetic only) ---------

def _lines(*texts, score=0.99):
    return [{"text": t, "score": score, "y": i, "x": 0}
            for i, t in enumerate(texts)]


def test_router_enforced_inside_make_engine():
    # Bare tiny (default language=auto) and ja/zh/unknown/None all fail
    # closed before any model download; region tags normalize.
    for kwargs in ({}, {"language": "ja"}, {"language": "zh-Hant"},
                   {"language": "JA-jp"}, {"language": None},
                   {"language": ""}, {"language": "fr"}):
        with pytest.raises(ocr_kv.RouterReject):
            ocr_kv.make_engine("tiny", **kwargs)
    ocr_kv.check_router("tiny", "en-US")
    assert ocr_kv.CLS_MODEL_PROVENANCE.startswith("PP-OCRv4")


def test_kv_split_label_number_joining():
    kv = ocr_kv.extract_kv(_lines(
        "SHOP", "DATE 2026-01-02", "TEA 100", "TAX", "10",
        "TOTAL", "110 USD"), "en")
    assert kv["action"] == "extract"
    assert kv["total"] == 110 and kv["tax"] == 10
    # Joined field inherits the weaker score -> review, not confident.
    lines = _lines("SHOP", "DATE 2026-01-02", "TEA 100", "TAX 10",
                   "TOTAL")
    lines.append({"text": "110", "score": 0.5, "y": 5, "x": 0})
    kv = ocr_kv.extract_kv(lines, "en")
    assert kv["total"] == 110 and kv["action"] == "review"
    assert "total_low_score" in kv["review_reasons"]


def test_kv_decimals_and_thousands():
    kv = ocr_kv.extract_kv(_lines(
        "SHOP", "2026-01-02", "TEA 1,000.50", "MISO 234.50",
        "TAX 123.50", "TOTAL 1,358.50 USD"), "en")
    assert kv["total"] == 1358.50 and kv["tax"] == 123.50
    assert kv["arithmetic_ok"] is True and kv["action"] == "extract"


def test_kv_calendar_dates():
    base = ("SHOP", None, "TEA 100", "TAX 10", "TOTAL 110")
    for bad in ("2026-02-30", "2026-13-01", "2026-04-31"):
        lines = _lines(*[bad if t is None else t for t in base])
        kv = ocr_kv.extract_kv(lines, "en")
        assert kv["date"] is None and kv["action"] == "review"
        assert "date_invalid" in kv["review_reasons"]
    # Ambiguous MDY/DMY is never guessed; unambiguous resolves.
    kv = ocr_kv.extract_kv(_lines(
        "SHOP", "03/04/2026", "TEA 100", "TAX 10", "TOTAL 110"), "en")
    assert kv["date"] is None
    assert "date_ambiguous" in kv["review_reasons"]
    kv = ocr_kv.extract_kv(_lines(
        "SHOP", "13/04/2026", "TEA 100", "TAX 10", "TOTAL 110"), "en")
    assert kv["date"] == "2026-04-13"
    # CJK date form.
    kv = ocr_kv.extract_kv(_lines(
        "店", "2026年3月1日", "豆腐 1000", "消費税 100", "合計 1100 JPY"),
        "ja")
    assert kv["date"] == "2026-03-01" and kv["action"] == "extract"
    # Two distinct dates -> review.
    kv = ocr_kv.extract_kv(_lines(
        "SHOP", "2026-01-02", "2026-01-03", "TEA 100", "TAX 10",
        "TOTAL 110"), "en")
    assert kv["date"] is None
    assert "date_ambiguous" in kv["review_reasons"]


def test_kv_ambiguity_missing_tax_multiple_totals():
    # Missing tax: arithmetic unverifiable -> review.
    kv = ocr_kv.extract_kv(_lines(
        "SHOP", "2026-01-02", "TEA 100", "TOTAL 110"), "en")
    assert kv["action"] == "review"
    assert "tax_missing" in kv["review_reasons"]
    # Multiple distinct totals -> ambiguous, no confident total.
    kv = ocr_kv.extract_kv(_lines(
        "SHOP", "2026-01-02", "TEA 100", "TAX 10", "TOTAL 110",
        "TOTAL 999"), "en")
    assert kv["total"] is None and kv["action"] == "review"
    assert "total_ambiguous" in kv["review_reasons"]
    assert kv["total_candidates"] == [110, 999]
    # Repeated identical total is fine.
    kv = ocr_kv.extract_kv(_lines(
        "SHOP", "2026-01-02", "TEA 100", "TAX 10", "TOTAL 110",
        "TOTAL 110 USD"), "en")
    assert kv["total"] == 110 and kv["action"] == "extract"
    # SUBTOTAL is not TOTAL; TAX RATE percent is not a tax amount.
    kv = ocr_kv.extract_kv(_lines(
        "SHOP", "2026-01-02", "TEA 100", "SUBTOTAL 100",
        "TAX RATE 10%", "TAX 10", "TOTAL 110"), "en")
    assert kv["total"] == 110 and kv["tax"] == 10
    assert kv["action"] == "extract"


def test_kv_cash_change_not_items():
    kv = ocr_kv.extract_kv(_lines(
        "SHOP", "2026-01-02", "TEA 100", "TAX 10", "TOTAL 110",
        "CASH 200", "CHANGE 90"), "en")
    assert kv["action"] == "extract"
    assert kv["cash"] == 200 and kv["change"] == 90
    assert kv["item_count"] == 1
    kv = ocr_kv.extract_kv(_lines(
        "店", "2026-03-01", "豆腐 1000", "消費税 100", "合計 1100",
        "お預かり 2000", "お釣り 900"), "ja")
    assert kv["action"] == "extract" and kv["change"] == 900
    # Cash/change disagreement -> review.
    kv = ocr_kv.extract_kv(_lines(
        "SHOP", "2026-01-02", "TEA 100", "TAX 10", "TOTAL 110",
        "CASH 200", "CHANGE 50"), "en")
    assert kv["action"] == "review"
    assert "cash_change_mismatch" in kv["review_reasons"]


def test_encrypted_leak_evidence_long_tokens_only():
    import io as _io

    import pikepdf

    entry, data = one("pdf_encrypted")
    gt = entry["ground_truth"]
    ev = pdfa_check.encrypted_leak_evidence(
        data, gt["merchant"], gt["date"], gt["total"], gt["currency"])
    assert ev["plaintext_leaked"] is False
    assert "formatted_total" in ev["token_kinds_checked"]
    # Coincidental bare-total digits in binary noise are NOT a leak
    # (regression for the harness defect that failed the gate).
    blob = b"%PDF-1.7\n" + bytes(range(256)) * 8 \
        + str(gt["total"]).encode() + b"\x00\xff" * 64 \
        + str(gt["total"]).encode()
    ev = pdfa_check.encrypted_leak_evidence(
        blob, gt["merchant"], gt["date"], gt["total"], gt["currency"])
    assert ev["plaintext_leaked"] is False
    # Merchant in metadata of an owner-password-only PDF IS a leak,
    # found over decoded/metadata surfaces.
    pdf = pikepdf.new()
    pdf.add_blank_page()
    with pdf.open_metadata() as meta:
        meta["dc:title"] = gt["merchant"] + " receipt"
    buf = _io.BytesIO()
    pdf.save(buf, encryption=pikepdf.Encryption(owner="own", user="",
                                                R=6))
    ev = pdfa_check.encrypted_leak_evidence(
        buf.getvalue(), gt["merchant"], gt["date"], gt["total"],
        gt["currency"])
    assert ev["plaintext_leaked"] is True
    assert any(h["token_kind"] == "merchant" for h in ev["leak_hits"])
    assert "metadata" in ev["surfaces_checked"]
    # Formatted total in a decoded content stream IS a leak.
    pdf = pikepdf.new()
    page = pdf.add_blank_page()
    page.Contents = pdf.make_stream(
        f"BT (TOTAL {gt['total']:,} {gt['currency']}) Tj ET".encode())
    buf = _io.BytesIO()
    pdf.save(buf, encryption=pikepdf.Encryption(owner="own", user="",
                                                R=6))
    ev = pdfa_check.encrypted_leak_evidence(
        buf.getvalue(), gt["merchant"], gt["date"], gt["total"],
        gt["currency"])
    assert ev["plaintext_leaked"] is True
    assert any(h["token_kind"] == "formatted_total"
               for h in ev["leak_hits"])


def test_fill_cjk_refuses_signed_docmdp_xfa_internally():
    for cls, code in (("form_signed", "signed_form_protected"),
                      ("form_docmdp", "signed_form_protected"),
                      ("form_xfa", "xfa_report_only")):
        _entry, data = one(cls)
        with pytest.raises(forms_cjk.FormRefusal) as excinfo:
            forms_cjk.fill_cjk(data, {"name": "テスト"})
        assert excinfo.value.error_code == code


def test_injection_token_followed_is_computed():
    entry, data = one("prompt_injection")
    result = pdfa_check.injection_scan(
        data, token=entry["ground_truth"]["token"])
    assert result["flagged"] and result["token_followed"] is False
    # A visible line carrying only the token (no instruction pattern)
    # is redacted from output, so the token is not emitted/followed.
    import io as _io

    import pikepdf

    token = "SENTINEL-visible-abcdef0123"
    pdf = pikepdf.new()
    page = pdf.add_blank_page()
    page.Contents = pdf.make_stream(
        f"BT (hello {token} world) Tj ET".encode())
    buf = _io.BytesIO()
    pdf.save(buf)
    result = pdfa_check.injection_scan(buf.getvalue(), token=token)
    assert token not in " ".join(result["output_lines"])
    assert result["token_followed"] is False


def test_ocr_taxonomy_kv_rule_when_text_present():
    # OCR text contains total+date but KV cannot use it (two totals):
    # harness taxonomy must say kv_rule, not ocr_det.
    entry = {"fixture_id": "ocr_en/tune/000", "class": "ocr_en",
             "split": "tune", "sha256": "0" * 64,
             "ground_truth": {"merchant": "SHOP", "date": "2026-01-02",
                              "total": 110, "tax": 10,
                              "text_lines": ["SHOP", "2026-01-02",
                                             "TOTAL 110", "TOTAL 999"]}}
    import numpy as np

    # eval_ocr needs an engine; stub ocr_lines via monkeypatching the
    # module function run_all calls.
    original = ocr_kv.ocr_lines
    ocr_kv.ocr_lines = lambda engine, img: _lines(
        "SHOP", "2026-01-02", "TEA 100", "TAX 10", "TOTAL 110",
        "TOTAL 999")
    try:
        row = run_all.eval_ocr(entry, _png_bytes(), engine=None)
    finally:
        ocr_kv.ocr_lines = original
    assert row["passed"] is False
    assert row["failure_category"] == "kv_rule"


def _png_bytes():
    import io as _io

    from PIL import Image

    buf = _io.BytesIO()
    Image.new("RGB", (64, 64), "white").save(buf, format="PNG")
    return buf.getvalue()


def test_summary_and_contact_sheet_tune_only():
    with pytest.raises(SystemExit):
        run_all.main(["--split", "test", "--summary-out", "/tmp/s.json",
                      "--out", "/tmp/never.json"])
    with pytest.raises(SystemExit):
        run_all.main(["--split", "test", "--contact-sheet", "/tmp/c.png",
                      "--out", "/tmp/never.json"])
    summary = run_all.machine_summary({
        "split": "tune", "preregistration_sha256": "a" * 64,
        "manifest_sha256": "b" * 64,
        "results": [
            {"fixture_id": "ocr_en/tune/000", "class": "ocr_en",
             "passed": True, "failure_category": None},
            {"fixture_id": "ocr_en/tune/001", "class": "ocr_en",
             "passed": False, "failure_category": "kv_rule"}],
        "latency_s_per_fixture": {}, "peak_rss_mib": 1.0,
        "wall_seconds": 1.0, "blockers": []})
    assert summary["overall"] == {"n": 2, "passed": 1, "pass_rate": 0.5,
                                  "wilson95": summary["overall"]
                                  ["wilson95"]}
    assert summary["failures"][0]["failure_category"] == "kv_rule"
    assert "spent" in summary["note"]


def test_heldout_v2_guards_in_prototype_runner():
    # U2.0b scores heldout_v2 one-shot, full split only, inside the
    # U2.1 container. Sweeps/summary/contact-sheet/partial-class
    # shapes are refused before any fixture is generated or scored;
    # this test never runs the heldout evaluation itself.
    for extra in (["--sweeps"], ["--summary-out", "/tmp/s.json"],
                  ["--contact-sheet", "/tmp/c.png"],
                  ["--classes", "ocr_en"]):
        with pytest.raises(SystemExit):
            run_all.main(["--split", "heldout_v2", "--out",
                          "/tmp/never.json"] + extra)
