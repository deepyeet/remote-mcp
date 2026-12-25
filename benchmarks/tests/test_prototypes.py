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
