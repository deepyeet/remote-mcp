"""U2.4 document_ocr tests: RapidOCR + OCRmyPDF internal + KV.

Synthetic fixtures only. Integration tests skip when the pinned
models mount / OCRmyPDF / fonts are unavailable (host venv); they run
for real in the doc-worker container and on vm-host where the models
mount exists. Tesseract explicit-path test asserts the honest
missing_dependency on hosts without tesseract and runs for real in
the container.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import sys
from pathlib import Path

import pytest

WORKER_DIR = Path(__file__).resolve().parents[1]
REPO_DIR = WORKER_DIR.parent
sys.path.insert(0, str(WORKER_DIR))

from engines import ocr_rapid, ocr_tesseract, pdfa, receipt_kv  # noqa: E402
from ops import ocr as ocr_op  # noqa: E402


def lines(*texts, score=0.99):
    return [{"text": t, "score": score} for t in texts]


# -- receipt KV --------------------------------------------------------


def test_kv_ja_confident_when_reconciled():
    kv = receipt_kv.extract_kv(
        lines(
            "テスト商店", "2026年12月26日", "りんご 500", "みかん 500",
            "小計 1000", "消費税 100", "合計 1100", "現金 2000", "お釣り 900",
        ),
        "ja",
    )
    assert kv["needs_review"] is False
    assert kv["fields"]["total"] == 1100
    assert kv["fields"]["date"] == "2026-12-26"
    assert kv["fields"]["arithmetic_ok"] is True
    assert kv["fields"]["currency"] == "JPY"


def test_kv_ja_tax_inclusive_and_per_rate():
    kv = receipt_kv.extract_kv(
        lines(
            "テスト商店", "2026年12月26日", "りんご 550", "みかん 550",
            "小計 1100", "内消費税 100", "合計 1100",
        ),
        "ja",
    )
    assert kv["needs_review"] is False
    assert kv["fields"]["arithmetic_ok"] is True

    kv = receipt_kv.extract_kv(
        lines(
            "テスト商店", "令和8年12月26日", "食品 1080", "雑貨 1100",
            "8%対象 1000", "10%対象 1000", "8%消費税 80", "10%消費税 100",
            "合計 2180",
        ),
        "ja",
    )
    assert kv["fields"]["date"] == "2026-12-26"
    assert kv["fields"]["tax_8_pct"] == 80
    assert kv["fields"]["tax_10_pct"] == 100
    assert kv["fields"]["tax_total"] == 180
    assert kv["fields"]["arithmetic_ok"] is True


def test_kv_zh_confident_when_reconciled():
    kv = receipt_kv.extract_kv(
        lines(
            "测试商店", "2026-12-26", "苹果 50", "香蕉 50",
            "小计 100", "税额 10", "总计 110",
        ),
        "zh",
    )
    assert kv["needs_review"] is False
    assert kv["fields"]["total"] == 110
    assert kv["fields"]["currency"] == "CNY"


def test_kv_en_always_review_with_line_joining():
    # Description/amount split boxes + two-line merchant + split
    # TOTAL box: the joining tuned for U2.0c must reconcile the
    # arithmetic, yet en_kv_always_review keeps it in review.
    kv = receipt_kv.extract_kv(
        lines(
            "SYNTHETIC", "MARKET", "123 Main Street", "Dec 26, 2026",
            "Apples", "5.00", "Bread", "5.00",
            "SUBTOTAL 10.00", "TAX 1.00", "TOTAL", "11.00",
        ),
        "en",
    )
    assert kv["fields"]["merchant"] == "SYNTHETIC MARKET"
    assert kv["fields"]["date"] == "2026-12-26"
    assert kv["fields"]["total"] == 11
    assert kv["fields"]["arithmetic_ok"] is True
    assert kv["needs_review"] is True
    assert kv["review_reasons"] == ["en_kv_unpromoted"]


@pytest.mark.parametrize(
    "texts,lang,reason",
    [
        # Arithmetic mismatch: never confident (wrong_confident == 0).
        (("テスト商店", "2026年12月26日", "りんご 500", "消費税 100",
          "合計 9999"), "ja", "arithmetic_mismatch"),
        # Ambiguous totals.
        (("テスト商店", "2026年12月26日", "りんご 500", "消費税 50",
          "合計 550", "合計 650"), "ja", "total_ambiguous"),
        # Missing tax: identity cannot be checked.
        (("テスト商店", "2026年12月26日", "りんご 500", "合計 550"),
         "ja", "tax_missing"),
        # Missing items.
        (("テスト商店", "2026年12月26日", "消費税 50", "合計 550"),
         "ja", "items_missing"),
        # Ambiguous numeric date.
        (("テスト商店", "12/11/2026", "りんご 500", "消費税 50",
          "合計 550"), "ja", "date_ambiguous"),
        # Cash/change disagreement.
        (("テスト商店", "2026年12月26日", "りんご 500", "消費税 50",
          "合計 550", "現金 1000", "お釣り 100"), "ja",
         "cash_change_mismatch"),
    ],
)
def test_kv_review_routing(texts, lang, reason):
    kv = receipt_kv.extract_kv(lines(*texts), lang)
    assert kv["needs_review"] is True
    assert reason in kv["review_reasons"]


def test_kv_low_score_review_routes():
    kv = receipt_kv.extract_kv(
        lines(
            "テスト商店", "2026年12月26日", "りんご 500", "消費税 50",
            "合計 550", score=0.5,
        ),
        "ja",
    )
    assert kv["needs_review"] is True
    assert "total_low_score" in kv["review_reasons"]


def test_kv_card_digits_masked_everywhere():
    kv = receipt_kv.extract_kv(
        lines(
            "SYNTHETIC MARKET", "2026-12-26", "Apples 5.00",
            "TAX 0.50", "TOTAL 5.50", "VISA 4242 4242 4242 4242",
        ),
        "en",
    )
    blob = json.dumps(kv["fields"])
    assert "4242" not in blob
    assert kv["fields"]["masked_payment_hint"] == "card:****"
    assert receipt_kv.mask_card_digits("x 4242424242424242 y") == "x **** y"
    assert receipt_kv.mask_card_digits("**** 4242") == "****"


# -- engine router / models --------------------------------------------


@pytest.mark.parametrize("lang", ["ja", "zh", "auto", None])
def test_tiny_hard_rejected(lang):
    with pytest.raises(ocr_rapid.RouterReject):
        ocr_rapid.check_router("tiny", lang)


def test_medium_fails_closed_without_manifest_models(tmp_path):
    with pytest.raises(ocr_rapid.ModelMissing):
        ocr_rapid.resolve_models(tmp_path, "medium")


def test_small_model_hash_mismatch_fails_closed(tmp_path):
    for role in ("det", "rec"):
        name = ocr_rapid.MODEL_PINS["small"][role][0]
        (tmp_path / name).write_bytes(b"not the pinned model")
    (tmp_path / ocr_rapid.CLS_PIN[0]).write_bytes(b"nope")
    with pytest.raises(ocr_rapid.ModelMissing):
        ocr_rapid.resolve_models(tmp_path, "small")


def test_locked_rapidocr_params():
    assert ocr_rapid.LIMIT_SIDE_LEN == 736
    assert ocr_rapid.BOX_THRESH == 0.5
    assert ocr_rapid.UNCLIP_RATIO == 1.6


def test_rapidocr_creator_tag_is_boring():
    # output PDF creator tag is generic; engine/model
    # provenance lives in confidence_summary + job manifest. The
    # engine class only exists when OCRmyPDF imports the plugin,
    # so this skips on hosts without OCRmyPDF (venv route) and
    # runs in the doc-worker container.
    pytest.importorskip("ocrmypdf")
    assert ocr_rapid._RapidOcrEngine.creator_tag(None) == "OCR"


# -- tesseract opt-in ----------------------------------------------------


def test_tesseract_language_map_and_vertical():
    assert ocr_tesseract.tesseract_languages(["ja"]) == ["jpn"]
    assert ocr_tesseract.tesseract_languages(["jpn-vert"]) == ["jpn_vert"]
    assert ocr_tesseract.tesseract_languages(["zh-Hant"]) == ["chi_tra"]
    assert ocr_tesseract.is_vertical_request(["jpn-vert"]) is True
    assert ocr_tesseract.is_vertical_request(["ja"]) is False
    with pytest.raises(ocr_tesseract.MissingDependency):
        ocr_tesseract.tesseract_languages(["ko"])


def test_tesseract_tsv_parse_and_cross_check_never_overwrites():
    tsv = (
        "level\tpage_num\tblock_num\tpar_num\tline_num\tword_num\t"
        "left\ttop\twidth\theight\tconf\ttext\n"
        "5\t1\t1\t1\t1\t1\t10\t10\t50\t20\t95\tTOTAL\n"
        "5\t1\t1\t1\t1\t2\t70\t10\t50\t20\t90\t999\n"
    )
    parsed = ocr_tesseract.parse_tsv(tsv)
    assert parsed[0]["text"] == "TOTAL 999"
    primary = lines(
        "テスト商店", "2026年12月26日", "りんご 500", "消費税 50", "合計 550"
    )
    other = lines(
        "テスト商店", "2026年12月26日", "りんご 500", "消費税 50", "合計 999"
    )
    result = ocr_tesseract.cross_check(primary, other, "ja")
    assert result["primary_total"] == 550
    assert result["tesseract_total"] == 999
    assert "total_discrepancy" in result["discrepancies"]


# -- pdfa advisory -------------------------------------------------------


def test_pdfa_check_claim_unverified_never_fabricates_pass():
    import pikepdf

    pdf = pikepdf.new()
    pdf.add_blank_page(page_size=(612, 792))
    buf = io.BytesIO()
    pdf.save(buf)
    check = pdfa.check_pdfa(buf.getvalue())
    assert check["claim_status"] == "claim_unverified"
    assert check["verapdf_verified"] is False
    assert check["verdict"] in ("pass", "fail", "not_checked")
    # A plain unclaimed PDF must not be reported as a verified pass
    # claim: claim is None and status stays claim_unverified.
    assert check["claim"] is None


def test_ocrmypdf_missing_is_missing_dependency(tmp_path, monkeypatch):
    monkeypatch.setattr(pdfa, "_ocrmypdf_binary", lambda: None)
    with pytest.raises(pdfa.MissingDependency):
        pdfa.run_ocrmypdf(
            input_path=tmp_path / "in.pdf",
            output_path=tmp_path / "out.pdf",
            tmp_dir=tmp_path,
            mode="skip_text",
            output_type="pdfa-2b",
            ocr_engine="rapidocr",
            languages=["eng"],
        )


# -- op integration (synthetic) ------------------------------------------

CJK_FONTS = [
    "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
    "/usr/share/fonts/truetype/noto/NotoSansCJK-Regular.ttc",
]
EN_FONTS = [
    "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
    "/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf",
]


def _models_dir() -> Path | None:
    env = os.environ.get("REMOTE_MCP_TEST_MODELS_DIR")
    candidates = [Path(env)] if env else []
    candidates.append(
        Path.home() / ".local/share/remote-mcp/docstore/models"
    )
    candidates.append(Path("/docstore/models"))
    for candidate in candidates:
        try:
            ocr_rapid.resolve_models(candidate, "small")
            return candidate
        except Exception:
            continue
    return None


def _font(paths, size=44):
    from PIL import ImageFont

    for path in paths:
        if Path(path).is_file():
            return ImageFont.truetype(path, size)
    return None


def _receipt_image(texts, font_paths):
    from PIL import Image, ImageDraw

    font = _font(font_paths)
    if font is None:
        pytest.skip("no suitable synthetic-fixture font")
    img = Image.new("RGB", (900, 120 + 110 * len(texts)), "white")
    draw = ImageDraw.Draw(img)
    for i, text in enumerate(texts):
        draw.text((80, 60 + i * 110), text, fill="black", font=font)
    buf = io.BytesIO()
    img.save(buf, format="PNG", dpi=(300, 300))
    return buf.getvalue()


class _Ctx:
    pass


def _make_ctx(tmp_path, data: bytes, args: dict, models_dir=None):
    digest = hashlib.sha256(data).hexdigest()
    art_dir = tmp_path / "artifacts" / "sha256" / digest[:2]
    art_dir.mkdir(parents=True)
    (art_dir / digest).write_bytes(data)
    job = tmp_path / "jobs" / "job_test1234"
    (job / "staging").mkdir(parents=True)
    (job / "tmp").mkdir(parents=True)
    ctx = _Ctx()
    ctx.args = {"source": "sha256:" + digest, **args}
    ctx.secrets = {}
    ctx.staging_dir = job / "staging"
    ctx.tmp_dir = job / "tmp"
    ctx.artifacts_dir = tmp_path / "artifacts"
    ctx.models_dir = models_dir or (tmp_path / "models")
    ctx.cache_dir = tmp_path / "cache"
    ctx.deadline_ms = 300_000
    ctx.progress = lambda done, total, stage: None
    return ctx


def _validate_output_schema(data: dict):
    from jsonschema import Draft202012Validator

    schema = json.loads(
        (
            REPO_DIR
            / "schemas/v1/bundled/document_ocr.output.schema.json"
        ).read_text(encoding="utf-8")
    )
    errors = list(Draft202012Validator(schema).iter_errors(data))
    assert errors == [], [e.message for e in errors]


def _require_integration():
    models = _models_dir()
    if models is None:
        pytest.skip("pinned RapidOCR models mount unavailable")
    if not pdfa.ocrmypdf_available():
        pytest.skip("ocrmypdf unavailable")
    return models


def test_op_ja_receipt_image_pdfa_claim_unverified(tmp_path):
    models = _require_integration()
    data = _receipt_image(
        ["テスト商店", "2026年12月26日", "りんご 500", "みかん 500",
         "小計 1000", "消費税 100", "合計 1100"],
        CJK_FONTS,
    )
    ctx = _make_ctx(
        tmp_path, data,
        {"languages": ["ja"], "engine": "auto", "mode": "skip_text",
         "output_type": "pdfa-2b", "sidecars": ["txt", "json", "hocr"],
         "extract_kv": "receipt"},
        models_dir=models,
    )
    result = ocr_op.run(ctx)
    out = result["data"]
    _validate_output_schema(out)
    # Tesseract default OFF under auto.
    assert out["confidence_summary"]["components"]["tesseract_used"] is False
    assert out["confidence_summary"]["components"]["pdfa_claim"] == (
        "claim_unverified"
    )
    assert out["confidence_summary"]["components"]["verapdf_verified"] is False
    assert out["pdfa_verdict"] in ("pass", "fail", "not_checked")
    assert any(
        "claim_unverified" in item["reason"] for item in out["review_items"]
    )
    assert out["extracted_fields"]["total"] == 1100
    assert out["extracted_fields"]["date"] == "2026-12-26"
    # Searchable text layer with geometry: extract-back finds the total.
    produced = {p["rel_path"]: p for p in result["produced_files"]}
    pdf_bytes = (ctx.staging_dir / "output.pdf").read_bytes()
    assert hashlib.sha256(pdf_bytes).hexdigest() == produced["output.pdf"]["sha256"]
    text_lines = ocr_op._born_digital_lines(pdf_bytes)
    assert any("1100" in ln["text"] for ln in text_lines)
    assert set(out["sidecar_artifact_ids"]) == {"txt", "json", "hocr"}


def test_op_en_scanned_pdf_always_review(tmp_path):
    models = _require_integration()
    from PIL import Image

    png = _receipt_image(
        ["SYNTHETIC MARKET", "Dec 26, 2026", "Apples 5.00",
         "Bread 5.00", "SUBTOTAL 10.00", "TAX 1.00", "TOTAL 11.00"],
        EN_FONTS,
    )
    buf = io.BytesIO()
    Image.open(io.BytesIO(png)).save(buf, format="PDF", resolution=300.0)
    ctx = _make_ctx(
        tmp_path, buf.getvalue(),
        {"languages": ["en"], "engine": "auto", "output_type": "pdf",
         "extract_kv": "receipt", "sidecars": ["txt"]},
        models_dir=models,
    )
    out = ocr_op.run(ctx)["data"]
    _validate_output_schema(out)
    assert out["pdfa_verdict"] == "not_requested"
    assert out["needs_review"] is True
    assert any(
        "en_kv_unpromoted" in item["reason"] for item in out["review_items"]
    )


def test_op_zh_receipt_image(tmp_path):
    models = _require_integration()
    data = _receipt_image(
        ["测试商店", "2026-12-26", "苹果 50", "香蕉 50",
         "小计 100", "税额 10", "总计 110"],
        CJK_FONTS,
    )
    ctx = _make_ctx(
        tmp_path, data,
        {"languages": ["zh"], "engine": "rapidocr_small",
         "output_type": "pdf", "extract_kv": "receipt"},
        models_dir=models,
    )
    out = ocr_op.run(ctx)["data"]
    _validate_output_schema(out)
    assert out["extracted_fields"]["total"] == 110


def _born_digital_pdf(text="SYNTHETIC MARKET TOTAL 11.00"):
    import pikepdf
    from pikepdf import Dictionary, Name

    pdf = pikepdf.new()
    page = pdf.add_blank_page(page_size=(612, 792))
    font = pdf.make_indirect(
        Dictionary(
            Type=Name("/Font"), Subtype=Name("/Type1"),
            BaseFont=Name("/Helvetica"),
            Encoding=Name("/WinAnsiEncoding"),
        )
    )
    page.Resources = Dictionary(Font=Dictionary(F1=font))
    page.Contents = pdf.make_stream(
        f"BT /F1 24 Tf 72 720 Td ({text}) Tj ET".encode()
    )
    buf = io.BytesIO()
    pdf.save(buf)
    return buf.getvalue()


def test_op_born_digital_skip_text_pdf(tmp_path):
    models = _require_integration()
    ctx = _make_ctx(
        tmp_path, _born_digital_pdf(),
        {"languages": ["en"], "mode": "skip_text", "output_type": "pdf",
         "sidecars": ["txt"]},
        models_dir=models,
    )
    out = ocr_op.run(ctx)["data"]
    _validate_output_schema(out)
    assert out["pdfa_verdict"] == "not_requested"
    sidecar = (ctx.staging_dir / "sidecar.txt").read_text(encoding="utf-8")
    assert "SYNTHETIC" in sidecar


def test_op_born_digital_pdfa_unembedded_font_fails_closed(tmp_path):
    # Internal backend cannot confirm PDF/A for an unembedded Type 1
    # font without Ghostscript: pdfa-2b fails closed
    # missing_dependency, never a fabricated pass. output_type pdf
    # keeps working (previous test).
    models = _require_integration()
    ctx = _make_ctx(
        tmp_path, _born_digital_pdf(),
        {"languages": ["en"], "mode": "skip_text",
         "output_type": "pdfa-2b"},
        models_dir=models,
    )
    with pytest.raises(Exception) as excinfo:
        ocr_op.run(ctx)
    assert getattr(excinfo.value, "error_code", None) == "missing_dependency"


def test_op_tesseract_explicit_path(tmp_path):
    data = _receipt_image(
        ["SYNTHETIC MARKET", "TOTAL 11.00"], EN_FONTS
    )
    ctx = _make_ctx(
        tmp_path, data,
        {"languages": ["en"], "engine": "tesseract",
         "output_type": "pdf", "extract_kv": "receipt"},
        models_dir=_models_dir() or tmp_path,
    )
    if not ocr_tesseract.available():
        with pytest.raises(Exception) as excinfo:
            ocr_op.run(ctx)
        assert getattr(excinfo.value, "error_code", None) == (
            "missing_dependency"
        )
        return
    if not pdfa.ocrmypdf_available():
        pytest.skip("ocrmypdf unavailable")
    out = ocr_op.run(ctx)["data"]
    _validate_output_schema(out)
    assert out["confidence_summary"]["components"]["tesseract_used"] is True


def test_op_rejects_host_path_symlink_and_hash_mismatch(tmp_path):
    models = _models_dir() or tmp_path
    ctx = _make_ctx(
        tmp_path, b"%PDF-1.4 fake", {"output_type": "pdf"},
        models_dir=models,
    )
    ctx.args["source"] = "/etc/passwd"
    with pytest.raises(Exception) as excinfo:
        ocr_op.run(ctx)
    assert getattr(excinfo.value, "error_code", None) == "path_outside_roots"

    # Symlinked artifact blob is refused.
    data = _born_digital_pdf()
    ctx = _make_ctx(
        tmp_path / "b", data, {"output_type": "pdf"}, models_dir=models
    )
    digest = ctx.args["source"].split(":", 1)[1]
    blob = ctx.artifacts_dir / "sha256" / digest[:2] / digest
    target = tmp_path / "elsewhere.pdf"
    target.write_bytes(data)
    blob.unlink()
    blob.symlink_to(target)
    with pytest.raises(Exception) as excinfo:
        ocr_op.run(ctx)
    assert getattr(excinfo.value, "error_code", None) == "path_outside_roots"

    # Hash mismatch is refused.
    ctx = _make_ctx(
        tmp_path / "c", data, {"output_type": "pdf"}, models_dir=models
    )
    digest = ctx.args["source"].split(":", 1)[1]
    blob = ctx.artifacts_dir / "sha256" / digest[:2] / digest
    blob.write_bytes(b"%PDF-1.4 tampered")
    with pytest.raises(Exception) as excinfo:
        ocr_op.run(ctx)
    assert getattr(excinfo.value, "error_code", None) == "validation_failed"


def test_op_medium_explicit_escalation_model_missing(tmp_path):
    data = _receipt_image(["SYNTHETIC MARKET"], EN_FONTS)
    ctx = _make_ctx(
        tmp_path, data,
        {"engine": "rapidocr_medium", "output_type": "pdf"},
        models_dir=tmp_path / "empty-models",
    )
    (tmp_path / "empty-models").mkdir()
    with pytest.raises(Exception) as excinfo:
        ocr_op.run(ctx)
    assert getattr(excinfo.value, "error_code", None) == "model_missing"


def test_sidecar_formats_mask_card_digits():
    sample = [
        {"text": "VISA 4242 4242 4242 4242", "score": 0.9, "page": 1,
         "bbox": [0, 0, 100, 20]},
        {"text": "TOTAL 11.00", "score": 0.99, "page": 1,
         "bbox": [0, 30, 100, 50]},
    ]
    for kind in ("txt", "json", "hocr", "alto", "tsv"):
        payload, _media = ocr_op._sidecar_bytes(kind, sample)
        assert b"4242" not in payload, kind
        assert b"TOTAL" in payload, kind


def test_op_encrypted_pdf_password_via_secrets(tmp_path):
    models = _require_integration()
    import pikepdf

    with pikepdf.open(io.BytesIO(_born_digital_pdf())) as pdf:
        buf = io.BytesIO()
        pdf.save(
            buf,
            encryption=pikepdf.Encryption(
                user="synthetic-pw", owner="synthetic-owner"
            ),
        )
    data = buf.getvalue()
    # No password_ref: password_required, no echo.
    ctx = _make_ctx(
        tmp_path, data, {"output_type": "pdf"}, models_dir=models
    )
    with pytest.raises(Exception) as excinfo:
        ocr_op.run(ctx)
    assert getattr(excinfo.value, "error_code", None) == "password_required"
    # With the secret delivered by ref: completes; password never in
    # the result payload.
    ctx = _make_ctx(
        tmp_path / "b", data,
        {"output_type": "pdf", "password_ref": "pw1"},
        models_dir=models,
    )
    ctx.secrets = {"pw1": "synthetic-pw"}
    result = ocr_op.run(ctx)
    _validate_output_schema(result["data"])
    assert "synthetic-pw" not in json.dumps(result["data"])


def test_op_signed_pdf_fails_closed(tmp_path):
    models = _models_dir() or tmp_path
    import pikepdf
    from pikepdf import Dictionary, Name

    with pikepdf.open(io.BytesIO(_born_digital_pdf())) as pdf:
        pdf.Root.AcroForm = pdf.make_indirect(
            Dictionary(SigFlags=3, Fields=[])
        )
        pdf.Root.Perms = pdf.make_indirect(
            Dictionary(DocMDP=pdf.make_indirect(Dictionary()))
        )
        buf = io.BytesIO()
        pdf.save(buf)
    ctx = _make_ctx(
        tmp_path, buf.getvalue(), {"output_type": "pdf"},
        models_dir=models,
    )
    with pytest.raises(Exception) as excinfo:
        ocr_op.run(ctx)
    assert getattr(excinfo.value, "error_code", None) == (
        "signed_form_protected"
    )


def test_op_card_digits_not_in_text_layer(tmp_path):
    models = _require_integration()
    data = _receipt_image(
        ["SYNTHETIC MARKET", "TOTAL 11.00", "VISA 4242 4242 4242 4242"],
        EN_FONTS,
    )
    ctx = _make_ctx(
        tmp_path, data,
        {"languages": ["en"], "output_type": "pdf",
         "sidecars": ["txt", "json"], "extract_kv": "receipt"},
        models_dir=models,
    )
    result = ocr_op.run(ctx)
    assert "4242" not in json.dumps(result["data"])
    pdf_bytes = (ctx.staging_dir / "output.pdf").read_bytes()
    text_lines = ocr_op._born_digital_lines(pdf_bytes)
    assert not any("4242" in ln["text"] for ln in text_lines)
    for name in ("sidecar.txt", "sidecar.json"):
        assert "4242" not in (ctx.staging_dir / name).read_text(
            encoding="utf-8"
        )


# -- U2.4 fix round regressions ---------------------------------------
# B1 en_kv_always_review bypass / B2 card masking / B3 signed
# fail-open / M1 fabricated score / M2 wrong-confident KV /
# M3 geometry cap / M4 deadline / M5 plaintext persistence / minors.


def _en_receipt(extra_head=(), extra_tail=()):
    return lines(
        *extra_head, "SYNTHETIC MARKET", "2026-12-26", "Apples 5.00",
        "Bread 5.00", "SUBTOTAL 10.00", "TAX 1.00", "TOTAL 11.00",
        *extra_tail,
    )


@pytest.mark.parametrize(
    "head,tail",
    [
        (("北京餐厅",), ()),
        (("ラーメン屋",), ()),
        ((), ("ありがとうございました",)),
        (("北京餐厅",), ("谢谢",)),
    ],
)
def test_b1_en_receipt_cjk_merchant_footer_still_en_review(head, tail):
    kv = receipt_kv.extract_kv(_en_receipt(head, tail), "auto")
    assert kv["language"] == "en"
    assert kv["needs_review"] is True
    assert "en_kv_unpromoted" in kv["review_reasons"]


@pytest.mark.parametrize("asserted", ["ja", "zh"])
def test_b1_explicit_cjk_assertion_on_latin_receipt_reviews(asserted):
    kv = receipt_kv.extract_kv(_en_receipt(), asserted)
    assert kv["needs_review"] is True
    assert "language_script_mismatch" in kv["review_reasons"]
    assert "en_kv_unpromoted" in kv["review_reasons"]


@pytest.mark.parametrize(
    "text",
    [
        "VISA ending in 9876", "VISA 4242", "x4242", "xx4242",
        "*4242", "**** 4242", "4242.4242.4242.4242",
        "4242/4242/4242/4242", "4242–4242–4242–4242",
        "4242—4242—4242—4242", "123456789012",
        "3782 822463 10005", "Card number: 4242",
        "last 4 digits 9876", "尾号9876",
    ],
)
def test_b2_card_tail_and_grouped_forms_masked(text):
    masked = receipt_kv.mask_card_digits(text)
    assert not any(ch.isdigit() for ch in masked), (text, masked)


@pytest.mark.parametrize(
    "text",
    [
        "TOTAL 1,234.56", "TOTAL 1100", "2026-12-26",
        "Order 12345678", "Apples 2x500", "CARD TOTAL 1100",
        "SUBTOTAL 10.00",
    ],
)
def test_b2_totals_dates_order_numbers_survive(text):
    assert receipt_kv.mask_card_digits(text) == text


def test_b2_split_line_pan_masked_in_sidecars():
    sample = [
        {"text": "4242 4242", "score": 0.9, "page": 1,
         "bbox": [0, 0, 100, 20]},
        {"text": "4242 4242", "score": 0.9, "page": 1,
         "bbox": [0, 30, 100, 50]},
        {"text": "VISA ending in", "score": 0.9, "page": 1,
         "bbox": [0, 60, 100, 80]},
        {"text": "9876", "score": 0.9, "page": 1,
         "bbox": [0, 90, 100, 110]},
        {"text": "TOTAL 11.00", "score": 0.99, "page": 1,
         "bbox": [0, 120, 100, 140]},
    ]
    for kind in ("txt", "json", "hocr", "alto", "tsv"):
        payload, _media = ocr_op._sidecar_bytes(kind, sample)
        assert b"4242" not in payload, kind
        assert b"9876" not in payload, kind
        assert b"TOTAL" in payload, kind
    kv = receipt_kv.extract_kv(
        lines("SYNTHETIC MARKET", "2026-12-26", "Apples 5.00",
              "TAX 0.50", "TOTAL 5.50", "4242 4242", "4242 4242"),
        "en",
    )
    assert "4242" not in json.dumps(kv["fields"])
    assert kv["fields"]["masked_payment_hint"] == "card:****"


def test_b2_born_digital_text_layer_rebuilt_masked():
    data = _born_digital_pdf("VISA 4242 4242 4242 4242 TOTAL 11.00")
    assert ocr_op._output_has_card_digits(data) is True
    rebuilt = ocr_op._rebuild_masked_pdf(
        data, ocr_op._born_digital_lines(data)
    )
    assert ocr_op._output_has_card_digits(rebuilt) is False
    text = " ".join(
        ln["text"] for ln in ocr_op._born_digital_lines(rebuilt)
    )
    assert "4242" not in text
    assert "TOTAL" in text


def test_b2_op_skip_text_born_digital_pan_not_in_derivative(tmp_path):
    models = _require_integration()
    ctx = _make_ctx(
        tmp_path,
        _born_digital_pdf("VISA 4242 4242 4242 4242 TOTAL 11.00"),
        {"languages": ["en"], "mode": "skip_text",
         "output_type": "pdf", "sidecars": ["txt"],
         "extract_kv": "receipt"},
        models_dir=models,
    )
    result = ocr_op.run(ctx)
    assert "4242" not in json.dumps(result["data"])
    pdf_bytes = (ctx.staging_dir / "output.pdf").read_bytes()
    assert not any(
        "4242" in ln["text"]
        for ln in ocr_op._born_digital_lines(pdf_bytes)
    )
    assert "4242" not in (ctx.staging_dir / "sidecar.txt").read_text()
    assert any(
        "card_digits_masked" in item["reason"]
        for item in result["data"]["review_items"]
    )
    # M5: job tmp holds no plaintext/intermediates afterwards.
    assert list(ctx.tmp_dir.iterdir()) == []


def test_b2_op_tesseract_graft_pan_not_in_derivative(tmp_path):
    if not ocr_tesseract.available() or not pdfa.ocrmypdf_available():
        pytest.skip("tesseract/ocrmypdf unavailable on this host")
    data = _receipt_image(
        ["SYNTHETIC MARKET", "TOTAL 11.00", "VISA 4242 4242 4242 4242"],
        EN_FONTS,
    )
    ctx = _make_ctx(
        tmp_path, data,
        {"languages": ["en"], "engine": "tesseract",
         "output_type": "pdf", "sidecars": ["txt"],
         "extract_kv": "receipt"},
        models_dir=_models_dir() or tmp_path,
    )
    result = ocr_op.run(ctx)
    assert "4242" not in json.dumps(result["data"])
    pdf_bytes = (ctx.staging_dir / "output.pdf").read_bytes()
    assert not any(
        "4242" in ln["text"]
        for ln in ocr_op._born_digital_lines(pdf_bytes)
    )
    assert "4242" not in (ctx.staging_dir / "sidecar.txt").read_text()
    assert list(ctx.tmp_dir.iterdir()) == []


def _pdf_with_acroform(build):
    import pikepdf

    with pikepdf.open(io.BytesIO(_born_digital_pdf())) as pdf:
        build(pdf)
        buf = io.BytesIO()
        pdf.save(buf)
    return buf.getvalue()


def test_b3_nested_kids_signature_detected():
    import pikepdf
    from pikepdf import Dictionary, Name

    def build(pdf):
        sig = pdf.make_indirect(Dictionary(
            Type=Name("/Sig"), ByteRange=[0, 10, 20, 30],
            Contents=b"synthetic",
        ))
        kid = pdf.make_indirect(Dictionary(T="sig1"))
        parent = pdf.make_indirect(Dictionary(
            FT=Name("/Sig"), V=sig, Kids=[kid], T="sig",
        ))
        pdf.Root.AcroForm = pdf.make_indirect(
            Dictionary(Fields=[parent])
        )

    data = _pdf_with_acroform(build)
    with pikepdf.open(io.BytesIO(data)) as pdf:
        assert ocr_op._is_signed(pdf) is True


def test_b3_malformed_sigflags_fails_closed():
    from pikepdf import Dictionary

    def build(pdf):
        pdf.Root.AcroForm = pdf.make_indirect(
            Dictionary(SigFlags="not-a-number", Fields=[])
        )

    data = _pdf_with_acroform(build)
    import pikepdf

    with pikepdf.open(io.BytesIO(data)) as pdf:
        with pytest.raises(Exception) as excinfo:
            ocr_op._is_signed(pdf)
    assert getattr(excinfo.value, "error_code", None) == (
        "signed_form_protected"
    )


def test_b3_byterange_dict_anywhere_and_unsigned_field_ok():
    import pikepdf
    from pikepdf import Dictionary, Name

    def build_sig(pdf):
        pdf.Root.SyntheticSig = pdf.make_indirect(Dictionary(
            Type=Name("/Sig"), ByteRange=[0, 1, 2, 3],
            Contents=b"x", Filter=Name("/Adobe.PPKLite"),
        ))

    with pikepdf.open(io.BytesIO(_pdf_with_acroform(build_sig))) as pdf:
        assert ocr_op._is_signed(pdf) is True

    def build_unsigned(pdf):
        field = pdf.make_indirect(
            Dictionary(FT=Name("/Tx"), T="name", V="synthetic")
        )
        pdf.Root.AcroForm = pdf.make_indirect(
            Dictionary(SigFlags=0, Fields=[field])
        )

    with pikepdf.open(
        io.BytesIO(_pdf_with_acroform(build_unsigned))
    ) as pdf:
        assert ocr_op._is_signed(pdf) is False


def test_m1_tesseract_pdf_scores_are_real_tsv(tmp_path):
    if not ocr_tesseract.available() or not pdfa.ocrmypdf_available():
        pytest.skip("tesseract/ocrmypdf unavailable on this host")
    from PIL import Image

    png = _receipt_image(
        ["SYNTHETIC MARKET", "Dec 26, 2026", "Apples 5.00",
         "TAX 0.50", "TOTAL 5.50"],
        EN_FONTS,
    )
    buf = io.BytesIO()
    Image.open(io.BytesIO(png)).save(buf, format="PDF", resolution=300.0)
    ctx = _make_ctx(
        tmp_path, buf.getvalue(),
        {"languages": ["en"], "engine": "tesseract",
         "output_type": "pdf", "sidecars": ["json"],
         "extract_kv": "receipt"},
        models_dir=_models_dir() or tmp_path,
    )
    out = ocr_op.run(ctx)["data"]
    components = out["confidence_summary"]["components"]
    assert components["ocr_ran"] is True
    assert components["tesseract_used"] is True
    # Real TSV confidence, not the fabricated born-digital 1.0.
    assert out["confidence_summary"]["score"] < 1.0
    sidecar = json.loads((ctx.staging_dir / "sidecar.json").read_text())
    assert sidecar["lines"]
    assert all(ln["score"] < 1.0 for ln in sidecar["lines"])


def test_m1_born_digital_skip_text_ocr_ran_false(tmp_path):
    models = _require_integration()
    ctx = _make_ctx(
        tmp_path, _born_digital_pdf(),
        {"languages": ["en"], "mode": "skip_text",
         "output_type": "pdf"},
        models_dir=models,
    )
    out = ocr_op.run(ctx)["data"]
    assert out["confidence_summary"]["components"]["ocr_ran"] is False
    assert list(ctx.tmp_dir.iterdir()) == []


@pytest.mark.parametrize(
    "texts,lang,reason",
    [
        # Off-by-one yen total: exact integer tolerance.
        (("テスト商店", "2026年12月26日", "りんご 500", "消費税 50",
          "合計 551"), "ja", "arithmetic_mismatch"),
        # 税抜 total is not the tax-inclusive total.
        (("テスト商店", "2026年12月26日", "りんご 500", "消費税 50",
          "合計（税抜） 500"), "ja", "total_missing"),
        # 内消費税 pins the inclusive identity; exclusive-only
        # reconciliation must not pass.
        (("テスト商店", "2026年12月26日", "りんご 500", "内消費税 50",
          "合計 550"), "ja", "arithmetic_mismatch"),
        # Both per-rate taxes, no bases, implied bases inconsistent.
        (("テスト商店", "2026年12月26日", "食品 1100", "8%消費税 80",
          "10%消費税 100", "合計 1100"), "ja", "arithmetic_mismatch"),
        # zh tax-rate sanity (50% tax reconciles arithmetically).
        (("测试商店", "2026-12-26", "苹果 100", "税额 50", "总计 150"),
         "zh", "tax_rate_implausible"),
        # Printed 税率 does not reconcile.
        (("测试商店", "2026-12-26", "苹果 100", "税率 13%",
          "税额 6", "总计 106"), "zh", "tax_rate_implausible"),
        # qty x unit != line amount.
        (("テスト商店", "2026年12月26日", "りんご 2 x 300 500",
          "消費税 50", "合計 550"), "ja", "qty_unit_mismatch"),
        # Future / pre-2000 dates review-route.
        (("テスト商店", "2029年12月26日", "りんご 500", "消費税 50",
          "合計 550"), "ja", "date_out_of_range"),
        (("テスト商店", "1999年12月26日", "りんご 500", "消費税 50",
          "合計 550"), "ja", "date_out_of_range"),
    ],
)
def test_m2_kv_wrong_confident_regressions(texts, lang, reason):
    kv = receipt_kv.extract_kv(lines(*texts), lang)
    assert kv["needs_review"] is True
    assert reason in kv["review_reasons"]


def test_m2_both_rates_no_base_consistent_still_confident():
    kv = receipt_kv.extract_kv(
        lines("テスト商店", "2026年12月26日", "食品 1080", "雑貨 1100",
              "8%消費税 80", "10%消費税 100", "合計 2180"),
        "ja",
    )
    assert kv["needs_review"] is False


@pytest.mark.parametrize(
    "low_line,reason",
    [
        ("小計 1000", "subtotal_low_score"),
        ("消費税 100", "tax_low_score"),
        ("現金 2000", "cash_low_score"),
        ("お釣り 900", "change_low_score"),
    ],
)
def test_m2_subtotal_tax_cash_score_floors(low_line, reason):
    texts = ["テスト商店", "2026年12月26日", "りんご 500", "みかん 500",
             "小計 1000", "消費税 100", "合計 1100", "現金 2000",
             "お釣り 900"]
    sample = [
        {"text": t, "score": 0.5 if t == low_line else 0.99}
        for t in texts
    ]
    kv = receipt_kv.extract_kv(sample, "ja")
    assert kv["needs_review"] is True
    assert reason in kv["review_reasons"]


def test_m2_merchant_slogan_not_joined():
    kv = receipt_kv.extract_kv(
        lines("テスト商店", "ありがとうございました", "2026年12月26日",
              "りんご 500", "消費税 50", "合計 550"),
        "ja",
    )
    assert kv["fields"]["merchant"] == "テスト商店"
    kv = receipt_kv.extract_kv(
        lines("SYNTHETIC MARKET", "Fresh Quality Daily!",
              "2026-12-26", "Apples 5.00", "TAX 0.50", "TOTAL 5.50"),
        "en",
    )
    assert kv["fields"]["merchant"] == "SYNTHETIC MARKET"


def test_m3_page_geometry_cap():
    import pikepdf

    pdf = pikepdf.new()
    pdf.add_blank_page(page_size=(6000, 6000))
    buf = io.BytesIO()
    pdf.save(buf)
    with pytest.raises(Exception) as excinfo:
        ocr_op._prepare_pdf(None, buf.getvalue(), None)
    assert getattr(excinfo.value, "error_code", None) == "resource_limit"
    # Dimension under cap but rendered pixels over cap.
    pdf = pikepdf.new()
    pdf.add_blank_page(page_size=(4000, 4000))
    buf = io.BytesIO()
    pdf.save(buf)
    with pytest.raises(Exception) as excinfo:
        ocr_op._prepare_pdf(None, buf.getvalue(), None)
    assert getattr(excinfo.value, "error_code", None) == "resource_limit"


def test_m4_process_group_kill_and_tesseract_timeout_class(
    tmp_path, monkeypatch
):
    import subprocess
    import time

    from engines._proc import run_group

    pid_file = tmp_path / "child.pid"
    started = time.monotonic()
    with pytest.raises(subprocess.TimeoutExpired):
        run_group(
            ["sh", "-c",
             f"sleep 30 & echo $! > {pid_file}; wait"],
            timeout_sec=0.5,
        )
    assert time.monotonic() - started < 10
    child_pid = int(pid_file.read_text())
    with pytest.raises(ProcessLookupError):
        os.kill(child_pid, 0)

    fake = tmp_path / "tesseract"
    fake.write_text("#!/bin/sh\nsleep 30\n")
    fake.chmod(0o755)
    monkeypatch.setattr(
        ocr_tesseract.shutil, "which", lambda name: str(fake)
    )
    with pytest.raises(ocr_tesseract.OcrTimeout):
        ocr_tesseract.ocr_image_tsv(
            tmp_path / "x.png", ["en"], timeout_sec=0.3,
            tmp_dir=tmp_path,
        )


def test_m4_per_page_budget_decrement(tmp_path):
    import time

    ctx = _make_ctx(
        tmp_path, b"fake", {"output_type": "pdf"},
        models_dir=tmp_path,
    )
    with pytest.raises(Exception) as excinfo:
        ocr_op._tesseract_lines(
            ctx, b"fake", "image", ["en"],
            deadline_end=time.monotonic() - 1,
        )
    assert getattr(excinfo.value, "error_code", None) == "timeout"


def test_m5_tmp_wiped_on_failure(tmp_path):
    ctx = _make_ctx(
        tmp_path, _born_digital_pdf(),
        {"languages": ["fr"], "output_type": "pdf"},
        models_dir=_models_dir() or tmp_path,
    )
    (ctx.tmp_dir / "input.pdf").write_bytes(b"plaintext")
    nested = ctx.tmp_dir / "ocrmypdf-tmp"
    nested.mkdir()
    (nested / "page.png").write_bytes(b"plaintext")
    with pytest.raises(Exception):
        ocr_op.run(ctx)
    assert list(ctx.tmp_dir.iterdir()) == []


@pytest.mark.parametrize("engine", ["auto", "tesseract"])
def test_minor_fr_consistent_missing_dependency(tmp_path, engine):
    ctx = _make_ctx(
        tmp_path, _born_digital_pdf(),
        {"languages": ["fr"], "engine": engine, "output_type": "pdf"},
        models_dir=_models_dir() or tmp_path,
    )
    with pytest.raises(Exception) as excinfo:
        ocr_op.run(ctx)
    assert getattr(excinfo.value, "error_code", None) == (
        "missing_dependency"
    )


def test_minor_duplicate_date_no_duplicate_reasons():
    kv = receipt_kv.extract_kv(
        lines("テスト商店", "2026年12月26日", "2026年12月26日",
              "りんご 500", "消費税 50", "合計 550"),
        "ja",
    )
    assert kv["needs_review"] is False
    assert len(kv["review_reasons"]) == len(set(kv["review_reasons"]))


def test_minor_model_dir_symlink_component_refused(tmp_path):
    real = tmp_path / "real-models"
    real.mkdir()
    link = tmp_path / "link-models"
    link.symlink_to(real, target_is_directory=True)
    with pytest.raises(ocr_rapid.ModelMissing):
        ocr_rapid.resolve_models(link, "small")
    nested_link = tmp_path / "a"
    nested_link.symlink_to(real, target_is_directory=True)
    with pytest.raises(ocr_rapid.ModelMissing):
        ocr_rapid.resolve_models(nested_link / "sub", "small")


def test_minor_pdfa_env_forces_offline(tmp_path, monkeypatch):
    fake = tmp_path / "ocrmypdf"
    env_out = tmp_path / "env.txt"
    fake.write_text(
        "#!/bin/sh\n"
        f"printf '%s %s' \"$HF_HUB_OFFLINE\" "
        f"\"$TRANSFORMERS_OFFLINE\" > {env_out}\n"
        "for last; do :; done\n"
        "printf 'pdf' > \"$last\"\n"
    )
    fake.chmod(0o755)
    monkeypatch.setattr(pdfa, "_ocrmypdf_binary", lambda: str(fake))
    monkeypatch.setenv("HF_HUB_OFFLINE", "0")
    monkeypatch.setenv("TRANSFORMERS_OFFLINE", "0")
    pdfa.run_ocrmypdf(
        input_path=tmp_path / "in.pdf",
        output_path=tmp_path / "out.pdf",
        tmp_dir=tmp_path,
        mode="skip_text",
        output_type="pdf",
        ocr_engine="rapidocr",
        languages=["eng"],
    )
    assert env_out.read_text() == "1 1"


# -- U2.4 round-2 review regressions ----------------------------------
# B2 masking grammar + container-complete derivative detection,
# B1 Latin-label/dollar and simplified-Chinese evidence, M3 raw
# mediabox/400-dpi caps, M2 residuals. Synthetic only.


@pytest.mark.parametrize(
    "text",
    [
        "4242,4242,4242,4242",          # comma grouped
        "4242_4242_4242_4242",          # underscore grouped
        "4242:4242:4242:4242",          # colon grouped
        "4242\t4242\t4242\t4242",       # tab grouped
        "4242\u00a04242\u00a04242\u00a04242",  # NBSP grouped
        "4242\u00b74242\u00b74242\u00b74242",  # middle-dot grouped
        "4242  4242  4242  4242",       # double-space
        "4242 - 4242 - 4242 - 4242",    # spaced dash
        "424242 424242 4242",           # 6-6-4 grouping
        "42424 24242 424242",           # non-4 grouping
        "4242 42 42 4242 4242",         # mixed grouping
        "VISA4242",                     # brand adjacent to tail
        "VISA4242424242424242",         # brand adjacent to PAN
        "4242424242424242USD",          # suffix adjacent to PAN
        "4242 4242 4242 4242USD",       # suffix adjacent, grouped
        "4242;4242;4242;4242",
        "4242|4242|4242|4242",
    ],
)
def test_b2_round2_masking_grammar(text):
    masked = receipt_kv.mask_card_digits(text)
    assert not any(ch.isdigit() for ch in masked), (text, masked)
    assert receipt_kv.has_card_digits(text) is True


@pytest.mark.parametrize(
    "texts",
    [
        ("42424242", "42424242"),       # split-line 8/8
        ("4242 42", "42 4242 4242"),    # split-line mixed grouping
        ("4242,4242", "4242,4242"),     # split-line comma grouped
    ],
)
def test_b2_round2_split_line_forms_masked(texts):
    sample = [
        {"text": t, "score": 0.9, "page": 1, "bbox": [0, 0, 100, 20]}
        for t in texts
    ]
    for kind in ("txt", "json", "hocr", "alto", "tsv"):
        payload, _media = ocr_op._sidecar_bytes(kind, sample)
        assert b"4242" not in payload, kind
    masked = receipt_kv.mask_card_lines(sample)
    assert all(
        not any(ch.isdigit() for ch in ln["text"]) for ln in masked
    )


@pytest.mark.parametrize(
    "text",
    [
        "TOTAL 1,234.56",
        "TOTAL 1,234,567,890.12",
        "2026-12-26",
        "2026-12-26 12:34:56",
        "2026-12-26 1100",
        "D:20261226025114+00'00",
        "02:51:14.580223",
        "Order 12345678",
        "TOTAL 1100",
    ],
)
def test_b2_round2_totals_dates_short_order_survive(text):
    assert receipt_kv.mask_card_digits(text) == text


def test_b2_round2_twelve_digit_order_masks_privacy_safe():
    # Accepted/documented overmasking: a bare 12-digit order number
    # is indistinguishable from a 12-digit PAN and masks.
    assert receipt_kv.mask_card_digits("Order 123456789012") == "Order ****"


def _pdf_with_mutation(mutate):
    import pikepdf

    pdf = pikepdf.new()
    page = pdf.add_blank_page(page_size=(612, 792))
    mutate(pdf, page)
    buf = io.BytesIO()
    pdf.save(buf)
    return buf.getvalue()


_PAN = "4242 4242 4242 4242"


def _mut_annot_ap(pdf, page):
    from pikepdf import Dictionary, Name

    ap = pdf.make_stream(f"BT ({_PAN}) Tj ET".encode())
    ap.Type = Name("/XObject")
    ap.Subtype = Name("/Form")
    ap.BBox = [0, 0, 100, 20]
    annot = pdf.make_indirect(Dictionary(
        Type=Name("/Annot"), Subtype=Name("/Text"),
        Rect=[0, 0, 100, 20], AP=Dictionary(N=ap),
    ))
    page.Annots = [annot]


def _mut_embedded_file(pdf, page):
    from pikepdf import Dictionary, Name

    ef = pdf.make_stream(f"card {_PAN}".encode())
    ef.Type = Name("/EmbeddedFile")
    filespec = pdf.make_indirect(Dictionary(
        Type=Name("/Filespec"), F="x.txt", EF=Dictionary(F=ef),
    ))
    pdf.Root.Names = Dictionary(
        EmbeddedFiles=Dictionary(Names=["x.txt", filespec])
    )


def _mut_js_action(pdf, page):
    from pikepdf import Dictionary, Name

    pdf.Root.OpenAction = Dictionary(
        S=Name("/JavaScript"), JS=f"var x={_PAN!r};"
    )


def _mut_js_stream(pdf, page):
    from pikepdf import Dictionary, Name

    stream = pdf.make_stream(f"var x={_PAN!r};".encode())
    pdf.Root.OpenAction = Dictionary(S=Name("/JavaScript"), JS=stream)


def _mut_acroform_dv(pdf, page):
    from pikepdf import Dictionary, Name

    # Direct (non-indirect) AcroForm with a direct field /DV.
    pdf.Root.AcroForm = Dictionary(
        Fields=[Dictionary(T="f", FT=Name("/Tx"), DV=_PAN)]
    )


def _mut_structure_alt(pdf, page):
    from pikepdf import Dictionary, Name

    pdf.Root.StructTreeRoot = Dictionary(
        K=[Dictionary(S=Name("/P"), Alt=_PAN, ActualText=_PAN)]
    )


def _mut_piece_info(pdf, page):
    from pikepdf import Dictionary

    pdf.Root.PieceInfo = Dictionary(App=Dictionary(Private=_PAN))


@pytest.mark.parametrize(
    "mutate",
    [
        _mut_annot_ap, _mut_embedded_file, _mut_js_action,
        _mut_js_stream, _mut_acroform_dv, _mut_structure_alt,
        _mut_piece_info,
    ],
)
def test_b2_round2_derivative_containers_detected_and_rebuilt(mutate):
    data = _pdf_with_mutation(mutate)
    assert ocr_op._output_has_card_digits(data) is True
    rebuilt = ocr_op._rebuild_masked_pdf(
        data, [{"text": "TOTAL 11.00", "score": 0.99, "page": 1}]
    )
    # Rebuild + reverify fail-closed: no PAN anywhere in the result.
    assert ocr_op._output_has_card_digits(rebuilt) is False
    assert _PAN.encode() not in rebuilt
    assert b"4242" not in rebuilt


def test_b2_round2_clean_derivative_not_flagged():
    def clean(pdf, page):
        from pikepdf import Dictionary

        pdf.Root.PieceInfo = Dictionary(
            App=Dictionary(Private="TOTAL 1100")
        )
        # Content-stream coordinates are digit groups, not text.
        page.Contents = pdf.make_stream(
            b"q 612.00 0 0 792.00 0 0 cm Q BT (TOTAL 11.00) Tj ET"
        )

    assert ocr_op._output_has_card_digits(_pdf_with_mutation(clean)) is False


def test_b1_round2_latin_label_dollar_forces_en_despite_kana_footer():
    # 33 kana vs 15 Latin letters: volume must not flip this to ja.
    sample = lines(
        "SHOPS", "2026-12-26", "A 5.00", "B 5.00",
        "TAX $1.00", "TOTAL $11.00", "あ" * 33,
    )
    assert receipt_kv.script_counts(sample) == (15, 33, 0)
    for asserted in ("auto", "ja", "zh"):
        kv = receipt_kv.extract_kv(sample, asserted)
        assert kv["language"] == "en", asserted
        assert kv["needs_review"] is True
        assert "en_kv_unpromoted" in kv["review_reasons"]


def test_b1_round2_simplified_chinese_labels_asserted_ja_reviews_zh():
    kv = receipt_kv.extract_kv(
        lines("测试商店", "2026-12-26", "苹果 500", "小计 500",
              "税额 50", "总计 550"),
        "ja",
    )
    assert kv["language"] == "zh"
    assert kv["needs_review"] is True
    assert "language_script_mismatch" in kv["review_reasons"]
    assert kv["fields"]["currency"] == "CNY"


def test_b1_round2_han_only_ambiguous_currency_reviews():
    # Shared han forms only, no kana, no currency marker: ja/JPY
    # vs zh/CNY is unsettled and must not emit confident JPY.
    sample = lines(
        "商店", "2026-12-26", "食品 500", "小計 500", "税金 50",
        "合計 550",
    )
    for asserted in ("ja", "auto"):
        kv = receipt_kv.extract_kv(sample, asserted)
        assert kv["needs_review"] is True, asserted
        assert "language_script_ambiguous" in kv["review_reasons"]
    # A distinguishing currency marker settles it.
    kv = receipt_kv.extract_kv(
        lines("商店", "2026-12-26", "食品 500円", "小計 500円",
              "消費税 50円", "合計 550円"),
        "ja",
    )
    assert kv["needs_review"] is False
    assert kv["fields"]["currency"] == "JPY"


def test_m3_round2_raw_mediabox_userunit_and_400dpi_caps():
    import pikepdf
    from pikepdf import Dictionary, Name

    def make(width, height, user_unit=None, image=None):
        pdf = pikepdf.new()
        page = pdf.add_blank_page(page_size=(width, height))
        if user_unit is not None:
            page.UserUnit = user_unit
        if image is not None:
            stream = pdf.make_stream(b"\x00" * 16)
            stream.Type = Name("/XObject")
            stream.Subtype = Name("/Image")
            stream.Width, stream.Height = image
            stream.ColorSpace = Name("/DeviceGray")
            stream.BitsPerComponent = 8
            page.Resources = Dictionary(
                XObject=Dictionary(Im0=stream)
            )
        buf = io.BytesIO()
        pdf.save(buf)
        return buf.getvalue()

    def refused(data):
        with pytest.raises(Exception) as excinfo:
            ocr_op._prepare_pdf(None, data, None)
        assert getattr(excinfo.value, "error_code", None) == (
            "resource_limit"
        )

    # UserUnit cannot shrink the raster cap.
    refused(make(4000, 4000, user_unit=0.1))
    # At cap at 400 dpi passes; one point wider is over the pixel
    # cap at 400 dpi though it would pass at 300 dpi.
    ocr_op._prepare_pdf(None, make(1440, 1350), None)
    refused(make(1441, 1350))
    # Embedded image XObject pixel cap (at cap passes).
    ocr_op._prepare_pdf(None, make(612, 792, image=(8000, 7500)), None)
    refused(make(612, 792, image=(10000, 7000)))


def test_m2_round2_ex_tax_subtotal_equals_total_reviews():
    kv = receipt_kv.extract_kv(
        lines("テスト商店", "2026年12月26日", "りんご 550",
              "税抜小計 550", "消費税 50", "合計 550"),
        "ja",
    )
    assert kv["needs_review"] is True
    assert "subtotal_ex_tax_equals_total" in kv["review_reasons"]


@pytest.mark.parametrize(
    "extra,reason",
    [
        (("現金 500",), "cash_less_than_total"),
        (("お釣り 450",), "change_without_cash"),
        (("現金 1000", "現金 2000", "お釣り 1450"), "cash_ambiguous"),
        (("現金 2000", "お釣り 1450", "お釣り 450"), "change_ambiguous"),
    ],
)
def test_m2_round2_cash_change_residuals(extra, reason):
    kv = receipt_kv.extract_kv(
        lines("テスト商店", "2026年12月26日", "りんご 500",
              "消費税 50", "合計 550", *extra),
        "ja",
    )
    assert kv["needs_review"] is True
    assert reason in kv["review_reasons"]


def test_m2_round2_per_rate_bases_sum_checked():
    bad = receipt_kv.extract_kv(
        lines("テスト商店", "2026年12月26日", "食品 1080",
              "雑貨 1100", "8%対象 500", "10%対象 500",
              "8%消費税 40", "10%消費税 50", "合計 2180"),
        "ja",
    )
    assert bad["needs_review"] is True
    assert "tax_base_mismatch" in bad["review_reasons"]
    good = receipt_kv.extract_kv(
        lines("テスト商店", "2026年12月26日", "食品 1080",
              "雑貨 1100", "8%対象 1000", "10%対象 1000",
              "8%消費税 80", "10%消費税 100", "合計 2180"),
        "ja",
    )
    assert good["needs_review"] is False


# -- U2.4 round-3 review regressions ----------------------------------
# Principled masking separator grammar, B1 currency/Latin-label/
# trad-simp evidence, recursive joined container scan. Synthetic.


@pytest.mark.parametrize(
    "text",
    [
        "4242－4242－4242－4242",   # fullwidth hyphen
        "4242．4242．4242．4242",   # fullwidth full stop
        "4242／4242／4242／4242",   # fullwidth slash
        "4242~4242=4242―4242",
        "4242●4242∙4242●4242",
        "4242---4242---4242---4242",
        "4242          4242          4242          4242",
        "4242 - - - 4242 - - - 4242",
        "4242#4242@4242+4242",
        "4242^4242&4242(4242",
        "4242[4242?4242!4242",
        '4242"4242`4242$4242',
        "4242%4242<4242>4242",
        "4242{4242}4242|4242",
        "4242\u200d4242\u20604242\ufeff4242",  # ZWJ / WJ / BOM
        "4242x4242x4242x4242",
        "4242o4242o4242o4242",
        "4242X4242O4242x4242",
        "4242*4242*4242*4242",
        "4242 **** 4242",           # partial-mask, 8 digits echo
        "4242 xxxx xxxx 4242",
        "4242 oooo 4242",
        "**** 4242 4242",
        "4242 ****",
        "oooo 4242",
    ],
)
def test_b2_round3_masking_separator_grammar(text):
    masked = receipt_kv.mask_card_digits(text)
    assert not any(ch.isdigit() for ch in masked), (text, masked)
    assert receipt_kv.has_card_digits(text) is True


@pytest.mark.parametrize(
    "text",
    [
        "TOTAL 1,234.56",
        "TOTAL 1,234,567,890.12",
        "TOTAL 1.234.567.890,12",
        "2026-12-26",
        "2026-12-26 03:00:36+00:00",
        "D:20261226030036+00'00",
        "1100 (2026-12-26)",
        "TEL 03-1234-5678",
        "TEL +81-90-1234-5678",
        "Order 12345678",
        "TOTAL 1100",
        "Apples 2x500",
    ],
)
def test_b2_round3_totals_dates_money_tel_short_order_survive(text):
    assert receipt_kv.mask_card_digits(text) == text


def test_b2_round3_split_line_exotic_separator_masked():
    sample = [
        {"text": "4242#4242", "score": 0.9, "page": 1},
        {"text": "4242#4242", "score": 0.9, "page": 1},
    ]
    for kind in ("txt", "json", "hocr", "alto", "tsv"):
        payload, _media = ocr_op._sidecar_bytes(kind, sample)
        assert b"4242" not in payload, kind


@pytest.mark.parametrize(
    "texts,lang,currency",
    [
        # ja labels, foreign currency evidence.
        (("テスト商店", "2026年12月26日", "りんご 500", "消費税 50",
          "合計 HK$550"), "ja", "HKD"),
        (("テスト商店", "2026年12月26日", "りんご 500", "消費税 50",
          "合計 €550"), "ja", "EUR"),
        (("テスト商店", "2026年12月26日", "りんご 500", "消費税 50",
          "合計 £550"), "ja", "GBP"),
        (("テスト商店", "2026年12月26日", "りんご 500", "消費税 50",
          "合計 $550"), "ja", "USD"),
        (("テスト商店", "2026年12月26日", "りんご 500", "消費税 50",
          "合計 550元"), "ja", "CNY"),
        # zh labels, Japanese currency evidence.
        (("测试商店", "2026-12-26", "苹果 500", "税额 50",
          "总计 550円"), "zh", "JPY"),
        (("测试商店", "2026-12-26", "苹果 50", "税额 10",
          "总计 NT$60"), "zh", "TWD"),
        # en labels, non-USD currency evidence.
        (("SHOP", "2026-12-26", "A 5.00", "TAX 1.00",
          "TOTAL HK$6.00"), "auto", "HKD"),
        (("SHOP", "2026-12-26", "A 5.00", "TAX 1.00",
          "TOTAL ¥600"), "auto", None),
    ],
)
def test_b1_round3_currency_mismatch_review_forces(texts, lang, currency):
    kv = receipt_kv.extract_kv(lines(*texts), lang)
    assert kv["needs_review"] is True
    assert "currency_language_mismatch" in kv["review_reasons"]
    assert kv["fields"].get("currency") == currency


def test_b1_round3_latin_label_forces_en_regardless_currency_footer():
    # No dollar amount, ¥ currency, kana footer: Latin labels alone
    # force en/review, never confident ja/JPY.
    sample = lines(
        "テスト商店", "2026年12月26日", "りんご 500円",
        "SUBTOTAL 500円", "TAX 50円", "TOTAL 550円", "あ" * 33,
    )
    for asserted in ("auto", "ja", "zh"):
        kv = receipt_kv.extract_kv(sample, asserted)
        assert kv["language"] == "en", asserted
        assert kv["needs_review"] is True
        assert "en_kv_unpromoted" in kv["review_reasons"]


@pytest.mark.parametrize(
    "extra",
    ["稅金 50", "優惠 50", "會員 50", "價格 500", "數量 1",
     "營業時間", "歡迎光臨"],
)
def test_b1_round3_traditional_decisive_asserted_ja_reviews_zh(extra):
    kv = receipt_kv.extract_kv(
        lines("商店", "2026-12-26", "食品 500", extra, "合計 550"),
        "ja",
    )
    assert kv["language"] == "zh", extra
    assert kv["needs_review"] is True
    assert "language_script_mismatch" in kv["review_reasons"]


@pytest.mark.parametrize(
    "extra",
    ["价格 500", "数量 1", "营业时间", "欢迎光临", "优惠 50", "会员 50"],
)
def test_b1_round3_simplified_decisive_asserted_ja_reviews_zh(extra):
    kv = receipt_kv.extract_kv(
        lines("商店", "2026-12-26", "食品 500", extra, "合计 550"),
        "ja",
    )
    assert kv["language"] == "zh", extra
    assert kv["needs_review"] is True
    assert "language_script_mismatch" in kv["review_reasons"]


def _mut_nested_array_strings(pdf, page):
    from pikepdf import Dictionary

    pdf.Root.PieceInfo = Dictionary(App=Dictionary(
        Private=[["4242", ["4242"]], Dictionary(X="4242"), "4242"]
    ))


def _mut_dict_value_strings(pdf, page):
    from pikepdf import Dictionary

    pdf.Root.PieceInfo = Dictionary(App=Dictionary(
        A="4242", B="4242", C="4242", D="4242"
    ))


def _mut_name_values(pdf, page):
    from pikepdf import Dictionary, Name

    pdf.Root.PieceInfo = Dictionary(App=Dictionary(
        Private=[Name("/4242")] * 4
    ))


def _mut_int_array(pdf, page):
    from pikepdf import Dictionary

    pdf.Root.PieceInfo = Dictionary(App=Dictionary(
        Private=[4242, 4242, 4242, 4242]
    ))


def _mut_int_dict_values(pdf, page):
    from pikepdf import Dictionary

    pdf.Root.PieceInfo = Dictionary(App=Dictionary(
        A=4242, B=4242, C=4242, D=4242
    ))


def _mut_real_array(pdf, page):
    from decimal import Decimal

    from pikepdf import Dictionary

    pdf.Root.PieceInfo = Dictionary(App=Dictionary(
        Private=[Decimal("42.42")] * 4
    ))


def _mut_mixed_tokens(pdf, page):
    from pikepdf import Dictionary, Name

    pdf.Root.PieceInfo = Dictionary(App=Dictionary(
        Private=["4242", 4242, Name("/4242"), "4242"]
    ))


def _mut_content_comment(pdf, page):
    page.Contents = pdf.make_stream(f"% {_PAN}\nq Q".encode())


def _mut_content_numeric(pdf, page):
    page.Contents = pdf.make_stream(b"4242 4242 4242 4242 re f")


def _mut_content_numeric_across_ops(pdf, page):
    page.Contents = pdf.make_stream(b"4242 4242 m 4242 4242 l S")


def _mut_form_comment(pdf, page):
    from pikepdf import Dictionary, Name

    ap = pdf.make_stream(f"% {_PAN}\nBT (TOTAL 11.00) Tj ET".encode())
    ap.Type = Name("/XObject")
    ap.Subtype = Name("/Form")
    ap.BBox = [0, 0, 100, 20]
    annot = pdf.make_indirect(Dictionary(
        Type=Name("/Annot"), Subtype=Name("/Text"),
        Rect=[0, 0, 100, 20], AP=Dictionary(N=ap),
    ))
    page.Annots = [annot]


def _mut_form_numeric(pdf, page):
    from pikepdf import Dictionary, Name

    ap = pdf.make_stream(b"4242 4242 4242 4242 re f")
    ap.Type = Name("/XObject")
    ap.Subtype = Name("/Form")
    ap.BBox = [0, 0, 100, 20]
    annot = pdf.make_indirect(Dictionary(
        Type=Name("/Annot"), Subtype=Name("/Text"),
        Rect=[0, 0, 100, 20], AP=Dictionary(N=ap),
    ))
    page.Annots = [annot]


@pytest.mark.parametrize(
    "mutate",
    [
        _mut_nested_array_strings, _mut_dict_value_strings,
        _mut_name_values, _mut_int_array, _mut_int_dict_values,
        _mut_real_array, _mut_mixed_tokens, _mut_content_comment,
        _mut_content_numeric, _mut_content_numeric_across_ops,
        _mut_form_comment, _mut_form_numeric,
    ],
)
def test_b2_round3_joined_container_scan_detected_and_rebuilt(mutate):
    data = _pdf_with_mutation(mutate)
    assert ocr_op._output_has_card_digits(data) is True
    rebuilt = ocr_op._rebuild_masked_pdf(
        data, [{"text": "TOTAL 11.00", "score": 0.99, "page": 1}]
    )
    assert ocr_op._output_has_card_digits(rebuilt) is False
    assert b"4242" not in rebuilt


def test_b2_round3_clean_geometry_and_widths_not_flagged():
    def clean(pdf, page):
        from pikepdf import Dictionary

        # FontBBox/Widths/coordinate digit sequences are geometry,
        # not a split PAN (PAN-length + Luhn/uniform distinction).
        pdf.Root.PieceInfo = Dictionary(App=Dictionary(
            FontBBox=[-621, -394, 2800, 1347],
            Widths=[600] * 20,
            Private="TOTAL 1100",
        ))
        page.Contents = pdf.make_stream(
            b"q 612.00 0 0 792.00 0 0 cm Q "
            b"BT /F1 24 Tf 72 720 Td (TOTAL 11.00) Tj ET"
        )

    assert ocr_op._output_has_card_digits(_pdf_with_mutation(clean)) is False


def test_b2_round3_image_raster_bytes_documented_residual():
    # Image/SMask raster bytes are visual content and are not
    # text-scanned (state doc residual); their dictionaries are.
    def image(pdf, page):
        from pikepdf import Dictionary, Name

        stream = pdf.make_stream(_PAN.encode())
        stream.Type = Name("/XObject")
        stream.Subtype = Name("/Image")
        stream.Width = 10
        stream.Height = 10
        stream.ColorSpace = Name("/DeviceRGB")
        stream.BitsPerComponent = 8
        page.Resources = Dictionary(XObject=Dictionary(Im0=stream))

    assert ocr_op._output_has_card_digits(_pdf_with_mutation(image)) is False


# -- U2.4 round-4 review regressions ----------------------------------
# B1 han-only bare yen ambiguity, digit-adjacent ISO codes, Latin
# label evidence from the compacted classification extractor,
# currency words; B2 repeated-separator placeholder flanks, TEL
# word boundary, container keys joined with values, begincmap
# exemption only for actual /ToUnicode streams; capped stream
# decompression. Synthetic only.


def test_b1_round4_han_only_bare_yen_ambiguous_ja_and_auto():
    # Bare ¥ is JPY-or-CNY: it does not settle han-only ja vs zh.
    sample = lines(
        "商店", "2026-12-26", "食品 500", "税金 50", "合計 ¥550",
    )
    for asserted in ("ja", "auto"):
        kv = receipt_kv.extract_kv(sample, asserted)
        assert kv["needs_review"] is True, asserted
        assert "language_script_ambiguous" in kv["review_reasons"]


@pytest.mark.parametrize(
    "total_line,currency",
    [
        ("合計 550USD", "USD"),       # digit-adjacent ISO suffix
        ("合計 USD550", "USD"),       # digit-adjacent ISO prefix
        ("合計550EUR", "EUR"),
        ("合計 550 euros", "EUR"),
        ("合計 550 euro", "EUR"),
        ("合計 550 yuan", "CNY"),
        ("合計 550 HK dollars", "HKD"),
        ("合計 HKD 550", "HKD"),
        ("合計 550 Taiwan dollars", "TWD"),
        ("合計 550 US dollars", "USD"),
        ("合計 550 U.S. dollars", "USD"),
        ("合計 550 pounds", "GBP"),
        ("合計 550 pound sterling", "GBP"),
    ],
)
def test_b1_round4_iso_digit_adjacent_and_currency_words(
    total_line, currency
):
    kv = receipt_kv.extract_kv(
        lines("テスト商店", "2026年12月26日", "りんご 500",
              "消費税 50", total_line),
        "ja",
    )
    assert kv["needs_review"] is True, total_line
    assert "currency_language_mismatch" in kv["review_reasons"]
    assert kv["fields"].get("currency") == currency
    assert kv["fields"].get("total") == 550


def test_b1_round4_yen_word_mismatches_zh_consistent_ja():
    kv = receipt_kv.extract_kv(
        lines("测试商店", "2026-12-26", "苹果 500", "税额 50",
              "总计 550 yen"),
        "zh",
    )
    assert "currency_language_mismatch" in kv["review_reasons"]
    assert kv["fields"].get("currency") == "JPY"
    kv = receipt_kv.extract_kv(
        lines("テスト商店", "2026年12月26日", "りんご 500",
              "消費税 50", "合計 550 yen"),
        "ja",
    )
    assert kv["needs_review"] is False
    assert kv["fields"].get("currency") == "JPY"


@pytest.mark.parametrize(
    "tax_line,total_line",
    [
        ("TAX50", "TOTAL550"),            # digit-adjacent
        ("TAXES 50", "TOTALS 550"),       # plurals
        ("T A X 50", "T O T A L 550"),    # spaced
        ("VAT 50", "AMOUNT DUE 550"),     # VAT / AMOUNT DUE
        ("SALES TAX 50", "GRAND TOTAL 550"),
        ("SUBTOTALS 500", "TOTAL 550"),
    ],
)
def test_b1_round4_latin_label_extractor_forms_force_en(
    tax_line, total_line
):
    # Kana footer volume must not flip these to confident ja: the
    # evidence comes from the same compacted label classification
    # the extractor itself uses.
    sample = lines(
        "テスト商店", "2026年12月26日", "りんご 500",
        tax_line, total_line, "あ" * 33,
    )
    for asserted in ("auto", "ja", "zh"):
        kv = receipt_kv.extract_kv(sample, asserted)
        assert kv["language"] == "en", (tax_line, asserted)
        assert kv["needs_review"] is True
        assert "en_kv_unpromoted" in kv["review_reasons"]


@pytest.mark.parametrize(
    "text",
    [
        "#### 4242 4242",
        "---- 4242 4242",
        "···· 4242 4242",
        ".... 4242 4242",
        "____ 4242 4242",
        "＊＊＊＊ 4242 4242",          # fullwidth, NFKC
        "ＸＸＸＸ 4242 4242",          # fullwidth placeholder letters
        "4242 4242 ####",
        "4242 4242 ----",
        "4242 #### 4242",
        "4242----4242",
        "4242ＸＸ4242",
        "- - - 4242 4242",
        "****          4242 4242",    # wider flank gap
        "**** ---------------- 4242 4242",
        "#### 4242",
        "＊＊＊＊ 4242",
        "HOTEL 1234 5678 9012",       # TEL is not a word here
        "INTEL 1234 5678 9012",
    ],
)
def test_b2_round4_placeholder_flank_and_tel_boundary(text):
    masked = receipt_kv.mask_card_digits(text)
    assert not any(ch.isdigit() for ch in masked), (text, masked)
    assert receipt_kv.has_card_digits(text) is True


@pytest.mark.parametrize(
    "text",
    [
        "TEL 1234 5678 9012",
        "TELEPHONE 1234 5678 9012",
        "PHONE 1234 5678 9012",
        "TEL 03-1234-5678",
        "TOTAL .... 1100",   # dotted leader before a total
        "TOTAL 1100",
        "Order 12345678",
    ],
)
def test_b2_round4_tel_and_leaders_survive(text):
    assert receipt_kv.mask_card_digits(text) == text


def _mut_nested_key_value(pdf, page):
    from pikepdf import Dictionary, Name

    inner = Dictionary()
    inner[Name("/4242")] = ["4242", "4242"]
    outer = Dictionary()
    outer[Name("/4242")] = inner
    pdf.Root.PieceInfo = Dictionary(App=outer)


def _mut_key_value_pairs(pdf, page):
    from pikepdf import Dictionary, Name

    first = Dictionary()
    first[Name("/4242")] = "4242"
    second = Dictionary()
    second[Name("/4242")] = "4242"
    pdf.Root.PieceInfo = Dictionary(App=[first, second])


def _mut_fake_begincmap(pdf, page):
    from pikepdf import Dictionary

    # begincmap marker in an embedded stream earns no exemption:
    # only an actual /ToUnicode reference does.
    stream = pdf.make_stream(
        b"begincmap card 4242-4242-4242-4242 endcmap"
    )
    pdf.Root.PieceInfo = Dictionary(App=Dictionary(Private=stream))


@pytest.mark.parametrize(
    "mutate",
    [_mut_nested_key_value, _mut_key_value_pairs, _mut_fake_begincmap],
)
def test_b2_round4_container_keys_and_fake_cmap_rebuilt(mutate):
    data = _pdf_with_mutation(mutate)
    assert ocr_op._output_has_card_digits(data) is True
    rebuilt = ocr_op._rebuild_masked_pdf(
        data, [{"text": "TOTAL 11.00", "score": 0.99, "page": 1}]
    )
    assert ocr_op._output_has_card_digits(rebuilt) is False
    assert b"4242" not in rebuilt


def test_b2_round4_actual_tounicode_cmap_exempt_raw_scan():
    # The same hyphenated digit text inside a stream actually
    # referenced by /ToUnicode is token-scanned only (structured
    # CMap codes are not text); the fake-marker case above is not.
    def real_cmap(pdf, page):
        from pikepdf import Dictionary, Name

        cmap = pdf.make_stream(
            b"begincmap 4242-4242-4242-4242 endcmap"
        )
        font = pdf.make_indirect(Dictionary(
            Type=Name("/Font"), Subtype=Name("/Type0"),
            BaseFont=Name("/X"), Encoding=Name("/Identity-H"),
            ToUnicode=cmap,
        ))
        page.Resources = Dictionary(Font=Dictionary(F1=font))
        page.Contents = pdf.make_stream(b"BT (TOTAL 11.00) Tj ET")

    assert ocr_op._output_has_card_digits(
        _pdf_with_mutation(real_cmap)
    ) is False


def test_resource_round4_zero_stream_capped_decompression():
    # 80 MB of zeros compress to ~78 KB: decoding must stop at
    # the inspect bound without materializing the expansion, and
    # fail closed to the rebuild path which drops the stream.
    import tracemalloc
    import zlib

    def zero80(pdf, page):
        from pikepdf import Dictionary, Name

        comp = zlib.compressobj(9)
        raw = b"".join(
            [comp.compress(b"\x00" * 1_000_000) for _ in range(80)]
            + [comp.flush()]
        )
        stream = pdf.make_stream(b"")
        stream.write(raw, filter=Name("/FlateDecode"))
        pdf.Root.PieceInfo = Dictionary(App=Dictionary(Private=stream))

    data = _pdf_with_mutation(zero80)
    assert len(data) < 200_000
    tracemalloc.start()
    try:
        flagged = ocr_op._output_has_card_digits(data)
        _current, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert flagged is True
    # Bounded by the 16 MB inspect cap plus chunk overhead, far
    # below the 80 MB expansion.
    assert peak < 40_000_000, peak
    rebuilt = ocr_op._rebuild_masked_pdf(
        data, [{"text": "TOTAL 11.00", "score": 0.99, "page": 1}]
    )
    assert ocr_op._output_has_card_digits(rebuilt) is False


def test_resource_round4_capped_decode_filters_and_predictor():
    import base64
    import zlib

    cap = ocr_op._MAX_STREAM_INSPECT_BYTES
    payload = b"TOTAL 11.00 " * 100
    assert ocr_op._decode_filter(
        "/FlateDecode", zlib.compress(payload), None, cap
    ) == payload
    assert ocr_op._decode_filter(
        "/ASCIIHexDecode", payload.hex().encode() + b">", None, cap
    ) == payload
    assert ocr_op._decode_filter(
        "/ASCII85Decode", base64.a85encode(payload), None, cap
    ) == payload
    short = b"TOTAL 11.00"
    run_length = bytes([len(short) - 1]) + short + bytes([128])
    assert ocr_op._decode_filter(
        "/RunLengthDecode", run_length, None, cap
    ) == short
    # PNG predictor (Up filter) round-trip.
    rows = [bytes([2]) + bytes([1, 2, 3, 4]),
            bytes([2]) + bytes([1, 1, 1, 1])]

    class _Parms(dict):
        pass

    assert ocr_op._apply_predictor(
        b"".join(rows), _Parms({"/Predictor": 12, "/Columns": 4})
    ) == bytes([1, 2, 3, 4, 2, 3, 4, 5])
    # Unsupported filter and over-cap expansion fail closed.
    assert ocr_op._decode_filter(
        "/LZWDecode", b"\x80\x0b\x60", None, cap
    ) is None
    assert ocr_op._decode_filter(
        "/FlateDecode", zlib.compress(b"\x00" * (cap + 1)), None, cap
    ) is None


# -- U2.4 round-5 review regressions ----------------------------------
# Decoder trailing bytes after EOD fail closed; currency evidence
# \s* multiword names; placeholder single/mixed flank + short
# filler window + suffix + split-line, no last-4 echo. Synthetic.


def test_decoder_round5_trailing_bytes_after_eod_fail_closed():
    import zlib

    cap = ocr_op._MAX_STREAM_INSPECT_BYTES
    payload = b"TOTAL 11.00"
    raw_obj = zlib.compressobj(wbits=-zlib.MAX_WBITS)
    raw_deflate = raw_obj.compress(payload) + raw_obj.flush()
    run_length = bytes([len(payload) - 1]) + payload + bytes([128])
    ascii_hex = payload.hex().encode() + b">"
    cases = [
        ("/FlateDecode", zlib.compress(payload)),
        ("/FlateDecode", raw_deflate),
        ("/RunLengthDecode", run_length),
        ("/ASCIIHexDecode", ascii_hex),
    ]
    for name, encoded in cases:
        assert ocr_op._decode_filter(name, encoded, None, cap) == payload
        # Whitespace-only trailing bytes after EOD are inert.
        assert ocr_op._decode_filter(
            name, encoded + b" \t\r\n\x00\x0c", None, cap
        ) == payload, name
        # Any non-whitespace trailing byte fails closed: it is
        # invisible to a decoder that stops at EOD, so inspection
        # cannot prove the retained stream card-free.
        for junk in (b"4242424242424242", b"x", b" 4242 "):
            assert ocr_op._decode_filter(
                name, encoded + junk, None, cap
            ) is None, (name, junk)
    # A concatenated second Flate stream is trailing junk too.
    assert ocr_op._decode_filter(
        "/FlateDecode",
        zlib.compress(payload) + zlib.compress(b"4242"),
        None, cap,
    ) is None


@pytest.mark.parametrize(
    "filter_name,encoded",
    [
        ("/FlateDecode", None),      # filled below (zlib)
        ("/RunLengthDecode", None),
        ("/ASCIIHexDecode", None),
    ],
)
def test_decoder_round5_trailing_junk_stream_rebuilt(
    filter_name, encoded
):
    import zlib

    payload = b"TOTAL 11.00"
    if filter_name == "/FlateDecode":
        encoded = zlib.compress(payload)
    elif filter_name == "/RunLengthDecode":
        encoded = bytes([len(payload) - 1]) + payload + bytes([128])
    else:
        encoded = payload.hex().encode() + b">"
    encoded += b" 4242 4242 4242 4242"

    # compress_streams=False: a default pikepdf save would decode
    # and recompress an ASCIIHex stream, dropping the trailing
    # junk itself before inspection ever sees it.
    import pikepdf
    from pikepdf import Dictionary, Name

    pdf = pikepdf.new()
    pdf.add_blank_page(page_size=(612, 792))
    stream = pdf.make_stream(b"")
    stream.write(encoded, filter=Name(filter_name))
    pdf.Root.PieceInfo = Dictionary(App=Dictionary(Private=stream))
    buf = io.BytesIO()
    pdf.save(buf, compress_streams=False)
    data = buf.getvalue()
    assert ocr_op._output_has_card_digits(data) is True
    rebuilt = ocr_op._rebuild_masked_pdf(
        data, [{"text": "TOTAL 11.00", "score": 0.99, "page": 1}]
    )
    assert ocr_op._output_has_card_digits(rebuilt) is False
    assert b"4242" not in rebuilt


@pytest.mark.parametrize(
    "total_line,currency",
    [
        ("合計 550 poundssterling", "GBP"),
        ("合計 550 poundsterling", "GBP"),
        ("合計 550 BritishPounds", "GBP"),
        ("合計 550 Britishpoundssterling", "GBP"),
        ("合計 550 NewTaiwandollars", "TWD"),
        ("合計 550 UnitedStatesdollars", "USD"),
        ("合計 550 HongKongdollars", "HKD"),
    ],
)
def test_b1_round5_currency_multiword_no_space_kana_footer(
    total_line, currency
):
    # \s* multiword currency names are evidence even with a kana
    # footer volume that would otherwise settle ja/JPY.
    sample = lines(
        "テスト商店", "2026年12月26日", "りんご 500",
        "消費税 50", total_line, "あ" * 33,
    )
    for asserted in ("ja", "auto"):
        kv = receipt_kv.extract_kv(sample, asserted)
        assert kv["needs_review"] is True, (total_line, asserted)
        assert "currency_language_mismatch" in kv["review_reasons"]
        assert kv["fields"].get("currency") == currency
        assert kv["fields"].get("total") == 550


@pytest.mark.parametrize(
    "text",
    [
        # Single mask glyph/letter flank, >= 8 digits, prefix.
        "* 4242 4242", "● 4242 4242", "• 4242 4242",
        "x 4242 4242", "o 4242 4242", "*42424242", "x42424242",
        # Mixed mask runs, prefix.
        "*● 4242 4242", "●• 4242 4242", "x* 4242 4242",
        "*x 4242 4242", "xo 4242 4242", "*●•xo 4242 4242",
        "* ● x o 4242 4242",
        # Single/mixed suffix flank.
        "4242 4242 *", "4242 4242 ●", "4242 4242 •",
        "4242 4242 x", "4242 4242 o", "4242 4242 *●",
        "4242 4242 ●•", "4242 4242 xo", "4242 4242 *x",
        "42424242*", "42424242x",
        # Short filler window between flank and digits.
        "**** no. 4242 4242", "* no. 4242 4242",
        "**** card number 4242 4242", "4242 4242 no. ****",
        "4242 4242 no. *",
        # Last-4 tails with single/mixed runs and filler: the
        # last 4 must never echo.
        "**** no. 4242", "4242 no. ****", "*x4242", "●x4242",
        "4242 *", "4242 ●", "4242 •", "4242 x", "4242 xo",
        # Internal single placeholder letter joins the groups.
        "4242x4242", "4242 x 4242", "4242o4242",
    ],
)
def test_b2_round5_placeholder_single_mixed_flank_filler(text):
    masked = receipt_kv.mask_card_digits(text)
    assert not any(ch.isdigit() for ch in masked), (text, masked)
    assert "4242" not in masked
    assert receipt_kv.has_card_digits(text) is True


@pytest.mark.parametrize(
    "text",
    [
        "box 4242 4242",          # word-internal x/o is no flank
        "box 4242",
        "4242 4242 xylophone",    # letter run into a word
        "TOTAL 1100",
        "TOTAL .... 1100",
        "Order 12345678",
        "Apples 2x500",
        "*42",                    # single mask char needs 4 digits
        "x42",
    ],
)
def test_b2_round5_placeholder_survivors(text):
    assert receipt_kv.mask_card_digits(text) == text


@pytest.mark.parametrize(
    "texts",
    [
        ("* 4242", "4242"),               # split-line >= 8, flank
        ("● 4242", "4242"),
        ("**** no.", "4242 4242"),        # split-line filler
        ("4242", "4242 *"),               # split-line suffix
        ("4242 4242", "no. ****"),
        ("*● 4242", "4242"),
    ],
)
def test_b2_round5_placeholder_split_line_masked(texts):
    sample = [
        {"text": t, "score": 0.9, "page": 1} for t in texts
    ]
    masked = receipt_kv.mask_card_lines(sample)
    assert len(masked) == len(texts)
    for line in masked:
        assert not any(ch.isdigit() for ch in line["text"]), masked
        assert "4242" not in line["text"]
    for kind in ("txt", "json"):
        payload, _media = ocr_op._sidecar_bytes(kind, sample)
        assert b"4242" not in payload, kind


# -- U2.4 round-6 decoder hang regressions ---------------------------
# A Flate stream decoding to more than the 1 MiB output chunk with
# any trailing byte after end-of-stream hung _decode_filter: once a
# call hit the output limit, CPython reports the trailing bytes in
# both unused_data and unconsumed_tail at eof, and the loop refed
# unconsumed_tail to the finished decoder forever. The loop now
# checks decoder.eof before refeeding, breaks on no progress, and
# drains buffered output with decompress(b"") when the input was
# fully consumed before the output was. Synthetic.


def _round6_flate(payload, raw):
    import zlib

    if not raw:
        return zlib.compress(payload)
    obj = zlib.compressobj(wbits=-zlib.MAX_WBITS)
    return obj.compress(payload) + obj.flush()


@pytest.mark.parametrize("raw", [False, True])
@pytest.mark.parametrize(
    "payload",
    [
        # Hang shape: unconsumed_tail still held input (incl. the
        # trailing bytes) when the 1 MiB chunk filled.
        b"A" * ((1 << 20) + 100),
        # Buffered-output shape: input fully consumed while more
        # than a chunk of output remained inside the decoder.
        b"TOTAL 11.00 " * 100000,
    ],
)
def test_decoder_round6_flate_over_1mib_trailing_no_hang(raw, payload):
    cap = ocr_op._MAX_STREAM_INSPECT_BYTES
    assert len(payload) > (1 << 20)
    encoded = _round6_flate(payload, raw)
    # No trailing bytes and whitespace-only trailing bytes decode
    # to the exact payload (whitespace stays inert).
    assert ocr_op._decode_filter(
        "/FlateDecode", encoded, None, cap
    ) == payload
    assert ocr_op._decode_filter(
        "/FlateDecode", encoded + b" \t\r\n\x00\x0c", None, cap
    ) == payload
    # A trailing PAN and a concatenated second stream fail closed.
    assert ocr_op._decode_filter(
        "/FlateDecode", encoded + b"4242424242424242", None, cap
    ) is None
    assert ocr_op._decode_filter(
        "/FlateDecode",
        encoded + _round6_flate(b"4242", raw),
        None, cap,
    ) is None
    # Truncated and empty input terminate fail-closed (the
    # no-progress guard), never spin.
    assert ocr_op._decode_filter(
        "/FlateDecode", encoded[:10], None, cap
    ) is None
    assert ocr_op._decode_filter("/FlateDecode", b"", None, cap) is None


def test_decoder_round6_flate_over_1mib_predictor_trailing():
    cap = ocr_op._MAX_STREAM_INSPECT_BYTES
    columns, rows = 1024, 1100
    # PNG predictor (per-row filter byte 0 = None) and TIFF
    # horizontal differencing, both decoding past 1 MiB before
    # the predictor is reversed.
    cases = [
        (
            (b"\x00" + b"B" * columns) * rows,
            {"/Predictor": 12, "/Columns": columns},
            b"B" * (columns * rows),
        ),
        (
            (bytes([65]) + b"\x00" * (columns - 1)) * rows,
            {"/Predictor": 2, "/Columns": columns},
            b"A" * (columns * rows),
        ),
    ]
    for pre_predictor, parms, expected in cases:
        assert len(pre_predictor) > (1 << 20)
        for raw in (False, True):
            encoded = _round6_flate(pre_predictor, raw)
            assert ocr_op._decode_filter(
                "/FlateDecode", encoded + b" \n", parms, cap
            ) == expected
            assert ocr_op._decode_filter(
                "/FlateDecode",
                encoded + b"4242424242424242",
                parms, cap,
            ) is None
            assert ocr_op._decode_filter(
                "/FlateDecode",
                encoded + _round6_flate(b"4242", raw),
                parms, cap,
            ) is None


@pytest.mark.parametrize(
    "trailing,flagged",
    [
        (b" \t\r\n", False),          # whitespace trailing: inert
        (b"4242424242424242", True),  # trailing PAN: fail closed
        (None, True),                 # concatenated second stream
    ],
)
def test_decoder_round6_pieceinfo_over_1mib_trailing_rebuilt(
    trailing, flagged
):
    # Op level: a >1 MiB decoded PieceInfo Flate stream must not
    # hang derivative inspection; non-whitespace trailing bytes
    # flag it and the rebuild drops it clean.
    import pikepdf
    from pikepdf import Dictionary, Name

    payload = b"A" * ((1 << 20) + 100)
    encoded = _round6_flate(payload, raw=False)
    if trailing is None:
        trailing = _round6_flate(b"4242", raw=False)
    pdf = pikepdf.new()
    pdf.add_blank_page(page_size=(612, 792))
    stream = pdf.make_stream(b"")
    stream.write(encoded + trailing, filter=Name("/FlateDecode"))
    pdf.Root.PieceInfo = Dictionary(App=Dictionary(Private=stream))
    buf = io.BytesIO()
    pdf.save(buf, compress_streams=False)
    data = buf.getvalue()
    assert ocr_op._output_has_card_digits(data) is flagged
    if flagged:
        rebuilt = ocr_op._rebuild_masked_pdf(
            data,
            [{"text": "TOTAL 11.00", "score": 0.99, "page": 1}],
        )
        assert ocr_op._output_has_card_digits(rebuilt) is False
        assert b"4242" not in rebuilt


# -- U2.0c card-detector false-fire regressions -----------------------
# Clean OCRmyPDF PDF/A output was rebuilt (dropping PDF/A metadata,
# veraPDF 0/150 on heldout_v3_supp) because bare-number runs joined
# across unrelated containers looked like PANs. Bisected on
# tune/synthetic only; each mechanism below is pinned, and PAN
# forms that must still detect/rebuild are pinned beside them.


def test_u20c_geometry_and_widths_runs_not_card():
    run = ocr_op._run_has_card
    # Contents Length 77 + MediaBox [0 0 134.4 172.8]
    # (560x720@300dpi) = "770013441728", 12-digit Luhn-valid.
    assert not run([("number", "77"), ("number", "0"),
                    ("number", "0"), ("real", "1344"),
                    ("real", "1728")])
    # Embedded-font Widths: uniform 3-digit glyph widths, one
    # Luhn-valid join included.
    assert not run([("number", w) for w in
                    ("519", "586", "741", "566")])
    assert not run([("number", w) for w in
                    ("322", "572", "728", "622")])
    # FontBBox with negative metrics: sign is not stripped into a
    # uniform 4-digit run.
    assert ocr_op._number_token(-1002) == ("break", "")
    assert not ocr_op._joined_tokens_has_card(
        [ocr_op._number_token(v)
         for v in (-1002, -1048, 2928, 1808)])


def test_u20c_bare_number_pan_still_detected():
    run = ocr_op._run_has_card
    assert run([("number", "4242")] * 4)
    assert run([("real", "4242")] * 4)  # [42.42] * 4
    assert run([("number", "4242424242424242")])
    # Mixed-length integer groups, Luhn-valid (424242 424242 4242).
    assert run([("number", "424242"), ("number", "424242"),
                ("number", "4242")])


def test_u20c_clean_pdfa_shaped_pdf_not_flagged_pan_flagged():
    from decimal import Decimal

    from pikepdf import Dictionary

    def clean(pdf, page):
        # PDF/A-shaped structure: fractional MediaBox, CJK
        # FontBBox with negative metrics, glyph Widths.
        page.MediaBox = [0, 0, Decimal("134.4"), Decimal("172.8")]
        pdf.Root.PieceInfo = Dictionary(App=Dictionary(
            FontBBox=[-1002, -1048, 2928, 1808],
            Widths=[519, 586, 741, 566, 322, 572, 728, 622],
            Private="TOTAL 8.37",
        ))

    assert ocr_op._output_has_card_digits(
        _pdf_with_mutation(clean)) is False

    def pan(pdf, page):
        pdf.Root.PieceInfo = Dictionary(App=Dictionary(
            Private=[4242, 4242, 4242, 4242]))

    data = _pdf_with_mutation(pan)
    assert ocr_op._output_has_card_digits(data) is True
    rebuilt = ocr_op._rebuild_masked_pdf(
        data, [{"text": "TOTAL 8.37", "score": 0.99, "page": 1}])
    assert ocr_op._output_has_card_digits(rebuilt) is False
    assert b"4242" not in rebuilt


def test_u20c_tofu_merchant_tail_not_masked():
    # CJK merchant in a Latin font OCRs as tofu ("Oo000"): a
    # pure-letter placeholder run needs an exactly-4 tail, and
    # glyph runs keep the 2-4 digit tail.
    assert receipt_kv.mask_card_digits("Oo000") == "Oo000"
    assert receipt_kv.mask_card_digits("xx123") == "xx123"
    assert receipt_kv.mask_card_digits("xx4242") == "****"
    assert receipt_kv.mask_card_digits("**** 123") == "****"
    assert receipt_kv.mask_card_digits("*x123") == "****"
    assert receipt_kv.mask_card_digits("Oo 4242 4242") == "****"


def _receipt_560x720(pan: bool) -> bytes:
    from PIL import Image, ImageDraw

    font = _font(EN_FONTS, size=28)
    if font is None:
        pytest.skip("no suitable synthetic-fixture font")
    img = Image.new("RGB", (560, 720), "white")
    draw = ImageDraw.Draw(img)
    lines = ["SUPP LANTERN CO", "2026-01-05", "Tea 3.50",
             "Cake 4.25", "Subtotal 7.75", "Tax 0.62",
             "TOTAL 8.37"]
    if pan:
        lines.append("4242 4242 4242 4242")
    for i, text in enumerate(lines):
        draw.text((40, 40 + i * 70), text, fill="black", font=font)
    buf = io.BytesIO()
    img.save(buf, format="PNG", dpi=(300, 300))
    return buf.getvalue()


def test_u20c_op_clean_pdfa_not_rebuilt_pan_rebuilt(tmp_path):
    # The exact gate geometry (560x720@300dpi): clean output must
    # keep its OCRmyPDF PDF/A structure (advisory verdict pass,
    # XMP pdfaid claim preserved, no masked rebuild); a PAN
    # receipt must still be detected and rebuilt/masked with no
    # card digits in the derivative text layer.
    models = _require_integration()
    for engine in ("auto", "tesseract"):
        if engine == "tesseract" and not ocr_tesseract.available():
            continue
        ctx = _make_ctx(
            tmp_path / f"clean-{engine}", _receipt_560x720(False),
            {"languages": ["en"], "engine": engine,
             "mode": "skip_text", "output_type": "pdfa-2b",
             "sidecars": ["json"], "extract_kv": "receipt"},
            models_dir=models,
        )
        out = ocr_op.run(ctx)["data"]
        comp = out["confidence_summary"]["components"]
        pdf_bytes = (ctx.staging_dir / "output.pdf").read_bytes()
        assert comp["card_text_layer_masked"] is False, engine
        assert out["pdfa_verdict"] == "pass", engine
        assert comp["pdfa_claim"] == "claim_unverified"
        assert b"<pdfaid:part>2</pdfaid:part>" in pdf_bytes
        assert out["extracted_fields"]["total"] == 8.37
        assert out["extracted_fields"]["date"] == "2026-01-05"
        assert any("8.37" in ln["text"] for ln in
                   ocr_op._born_digital_lines(pdf_bytes))

        ctx = _make_ctx(
            tmp_path / f"pan-{engine}", _receipt_560x720(True),
            {"languages": ["en"], "engine": engine,
             "mode": "skip_text", "output_type": "pdfa-2b",
             "sidecars": ["json"], "extract_kv": "receipt"},
            models_dir=models,
        )
        out = ocr_op.run(ctx)["data"]
        comp = out["confidence_summary"]["components"]
        pdf_bytes = (ctx.staging_dir / "output.pdf").read_bytes()
        lines = ocr_op._born_digital_lines(pdf_bytes)
        # RapidOCR plugin pre-masks the graft; tesseract graft is
        # detected and rebuilt. Either way no PAN ships.
        assert comp["card_text_layer_masked"] is True or any(
            "****" in ln["text"] for ln in lines), engine
        assert not any("4242" in ln["text"] for ln in lines)
        assert ocr_op._output_has_card_digits(pdf_bytes) is False


def test_u20c_long_metric_array_and_encoding_cmap_not_card():
    # CJK font /W array: ~100 CID/width values contain a
    # Luhn-valid canonical window by chance; long stretches are
    # metric arrays, not bare-number PAN evidence. A short
    # stretch with the same window still detects.
    widths = [("number", str(v)) for v in (
        [1, 1, 224, 14, 14, 347, 17, 23, 555, 25, 26, 555]
        + [1461, 1461, 1000, 1463, 1463, 1000, 1465, 1465, 1000]
        + [32, 32, 0, 43, 43, 535, 49, 49, 633, 58, 58, 531])]
    assert not ocr_op._canonical_number_subrun(widths)
    assert ocr_op._canonical_number_subrun(
        [("number", "4242")] * 4)

    # /Encoding CMap (begincidchar table) referenced from a font
    # is a glyph-mapping table, not text; the same table in an
    # unreferenced/embedded stream is still scanned.
    def encoding_cmap(pdf, page):
        from pikepdf import Dictionary, Name

        cmap = pdf.make_stream(
            b"/CIDInit /ProcSet findresource begin\nbegincmap\n"
            b"3 begincidchar\n<0000> 32\n<0001> 20220\n"
            b"<0002> 9792\nendcidchar\nendcmap\n"
        )
        font = pdf.make_indirect(Dictionary(
            Type=Name("/Font"), Subtype=Name("/Type0"),
            BaseFont=Name("/X"), Encoding=cmap,
        ))
        page.Resources = Dictionary(Font=Dictionary(F1=font))
        page.Contents = pdf.make_stream(b"BT (TOTAL 11.00) Tj ET")

    assert ocr_op._output_has_card_digits(
        _pdf_with_mutation(encoding_cmap)) is False


# -- live OCR progress + mask_card_digits opt-out ---


def test_u_ds3_run_group_on_poll_fires_and_drains():
    import subprocess

    from engines._proc import run_group

    ticks = []
    proc = run_group(
        ["sh", "-c", "sleep 0.35; echo hello; echo oops >&2"],
        timeout_sec=5,
        on_poll=lambda: ticks.append(1),
        poll_interval_sec=0.05,
    )
    assert len(ticks) >= 2
    assert proc.returncode == 0
    assert proc.stdout == b"hello\n"
    assert proc.stderr == b"oops\n"
    # A raising poll callback must not orphan or fail the child.
    def bad_poll():
        raise RuntimeError("synthetic poll bug")

    proc = run_group(
        ["sh", "-c", "sleep 0.2; echo ok"],
        timeout_sec=5,
        on_poll=bad_poll,
        poll_interval_sec=0.05,
    )
    assert proc.stdout == b"ok\n"
    assert subprocess.TimeoutExpired is not None


def test_u_ds3_run_group_on_poll_timeout_kills_group(tmp_path):
    import subprocess
    import time

    from engines._proc import run_group

    pid_file = tmp_path / "child.pid"
    ticks = []
    started = time.monotonic()
    with pytest.raises(subprocess.TimeoutExpired):
        run_group(
            ["sh", "-c",
             f"sleep 30 & echo $! > {pid_file}; wait"],
            timeout_sec=0.4,
            on_poll=lambda: ticks.append(1),
            poll_interval_sec=0.05,
        )
    assert time.monotonic() - started < 10
    assert ticks
    child_pid = int(pid_file.read_text())
    with pytest.raises(ProcessLookupError):
        os.kill(child_pid, 0)


def _multi_page_pdf(page_count):
    import pikepdf

    pdf = pikepdf.new()
    for _ in range(page_count):
        pdf.add_blank_page(page_size=(612, 792))
    buf = io.BytesIO()
    pdf.save(buf)
    return buf.getvalue()


_U_DS3_PAGE_TEXTS = [
    ["SYNTHETIC MARKET", "Dec 26, 2026"],
    ["Apples 5.00", "TAX 0.50"],
    ["TOTAL 5.50", "Order 123456789012",
     "VISA 4242 4242 4242 4242"],
]


def _install_fake_ocrmypdf(monkeypatch, captured):
    def fake_run_ocrmypdf(**kwargs):
        captured.update(kwargs)
        lines_dir = Path(kwargs["extra_env"]["REMOTE_MCP_OCR_LINES_DIR"])
        for page_no, texts in enumerate(_U_DS3_PAGE_TEXTS, start=1):
            page_lines = [
                {"text": text, "score": 0.99, "page": page_no,
                 "bbox": [0, i * 30, 300, i * 30 + 20]}
                for i, text in enumerate(texts)
            ]
            (lines_dir / f"page-{page_no:04d}.json").write_text(
                json.dumps(page_lines), encoding="utf-8"
            )
            if kwargs.get("on_poll") is not None:
                kwargs["on_poll"]()
        kwargs["output_path"].write_bytes(
            _born_digital_pdf("Order 123456789012")
        )

    monkeypatch.setattr(pdfa, "run_ocrmypdf", fake_run_ocrmypdf)
    monkeypatch.setattr(
        ocr_rapid, "resolve_models", lambda *a, **k: None
    )


def _run_fake_ocr(tmp_path, monkeypatch, extra_args):
    captured = {}
    _install_fake_ocrmypdf(monkeypatch, captured)
    progress = []
    ctx = _make_ctx(
        tmp_path, _multi_page_pdf(3),
        {"languages": ["en"], "output_type": "pdf",
         "sidecars": ["txt", "json", "hocr", "alto", "tsv"],
         "extract_kv": "receipt", **extra_args},
    )
    ctx.progress = lambda d, t, s: progress.append((d, t, s))
    result = ocr_op.run(ctx)
    return ctx, result, captured, progress


def test_u_ds3_rapid_progress_and_mask_opt_out(tmp_path, monkeypatch):
    ctx, result, captured, progress = _run_fake_ocr(
        tmp_path, monkeypatch, {"mask_card_digits": False}
    )
    # Per-page progress, clamped to page_count-1 while OCRmyPDF
    # runs, then full on completion; total constant, monotonic.
    assert progress == [
        (0, 3, "ocr"), (1, 3, "ocr"), (2, 3, "ocr"), (3, 3, "ocr"),
    ]
    assert captured["extra_env"][
        "REMOTE_MCP_OCR_MASK_CARD_DIGITS"] == "0"
    out = result["data"]
    comp = out["confidence_summary"]["components"]
    assert comp["mask_card_digits"] is False
    assert comp["card_text_layer_masked"] is False
    # 12-digit synthetic order number preserved in the PDF text
    # layer and every sidecar.
    pdf_bytes = (ctx.staging_dir / "output.pdf").read_bytes()
    assert any(
        "123456789012" in ln["text"]
        for ln in ocr_op._born_digital_lines(pdf_bytes)
    )
    for kind in ("txt", "json", "hocr", "alto", "tsv"):
        payload = (ctx.staging_dir / f"sidecar.{kind}").read_bytes()
        assert b"123456789012" in payload, kind
    # extracted_fields remains always masked.
    blob = json.dumps(out["extracted_fields"])
    assert "4242" not in blob
    assert out["extracted_fields"]["masked_payment_hint"] == "card:****"


def test_u_ds3_mask_default_true_zero_regression(tmp_path, monkeypatch):
    ctx, result, captured, progress = _run_fake_ocr(
        tmp_path, monkeypatch, {}
    )
    assert progress == [
        (0, 3, "ocr"), (1, 3, "ocr"), (2, 3, "ocr"), (3, 3, "ocr"),
    ]
    assert captured["extra_env"][
        "REMOTE_MCP_OCR_MASK_CARD_DIGITS"] == "1"
    out = result["data"]
    comp = out["confidence_summary"]["components"]
    assert comp["mask_card_digits"] is True
    # Unmasked derivative (fake plugin) is detected and rebuilt.
    assert comp["card_text_layer_masked"] is True
    pdf_bytes = (ctx.staging_dir / "output.pdf").read_bytes()
    assert not any(
        "123456789012" in ln["text"]
        for ln in ocr_op._born_digital_lines(pdf_bytes)
    )
    for kind in ("txt", "json", "hocr", "alto", "tsv"):
        payload = (ctx.staging_dir / f"sidecar.{kind}").read_bytes()
        assert b"123456789012" not in payload, kind
        assert b"4242" not in payload, kind
    assert "4242" not in json.dumps(out["extracted_fields"])


def test_u_ds3_mask_card_digits_non_bool_rejected(tmp_path):
    ctx = _make_ctx(
        tmp_path, _born_digital_pdf(),
        {"output_type": "pdf", "mask_card_digits": "false"},
    )
    with pytest.raises(Exception) as excinfo:
        ocr_op.run(ctx)
    assert getattr(excinfo.value, "error_code", None) == (
        "validation_failed"
    )


def test_u_ds3_sidecar_opt_out_preserves_verbatim():
    sample = [
        {"text": "Order 123456789012", "score": 0.9, "page": 1,
         "bbox": [0, 0, 100, 20]},
    ]
    for kind in ("txt", "json", "hocr", "alto", "tsv"):
        payload, _media = ocr_op._sidecar_bytes(
            kind, sample, mask_card_digits=False
        )
        assert b"123456789012" in payload, kind
        payload, _media = ocr_op._sidecar_bytes(kind, sample)
        assert b"123456789012" not in payload, kind


def test_u_ds3_tesseract_progress_no_fake_ticks(tmp_path, monkeypatch):
    captured = {}

    def fake_run_ocrmypdf(**kwargs):
        captured.update(kwargs)
        kwargs["output_path"].write_bytes(
            _born_digital_pdf("SYNTHETIC TOTAL 5.50")
        )

    monkeypatch.setattr(pdfa, "run_ocrmypdf", fake_run_ocrmypdf)
    monkeypatch.setattr(ocr_tesseract, "available", lambda: True)
    monkeypatch.setattr(
        ocr_tesseract, "tesseract_languages", lambda langs: ["eng"]
    )
    monkeypatch.setattr(
        ocr_op, "_tesseract_lines",
        lambda *a, **k: [
            {"text": "SYNTHETIC TOTAL 5.50", "score": 0.9,
             "page": 1, "bbox": [0, 0, 100, 20]},
        ],
    )
    progress = []
    ctx = _make_ctx(
        tmp_path, _multi_page_pdf(2),
        {"languages": ["en"], "engine": "tesseract",
         "mode": "force_ocr", "output_type": "pdf"},
    )
    ctx.progress = lambda d, t, s: progress.append((d, t, s))
    ocr_op.run(ctx)
    # No per-page ticks during OCRmyPDF; ocr_tsv step after it,
    # total constant at page_count.
    assert captured["on_poll"] is None
    assert progress == [
        (0, 2, "ocr"), (1, 2, "ocr_tsv"), (2, 2, "ocr"),
    ]


def test_u_ds3_rapid_plugin_env_gates_masking(tmp_path, monkeypatch):
    pytest.importorskip("ocrmypdf")
    from PIL import Image

    img_path = tmp_path / "page.png"
    Image.new("RGB", (200, 100), "white").save(img_path)
    monkeypatch.setattr(
        ocr_rapid, "_plugin_engine", lambda: object()
    )
    monkeypatch.setattr(
        ocr_rapid, "ocr_image",
        lambda engine, img, page=1: [
            {"text": "Order 123456789012", "score": 0.99,
             "page": page, "bbox": [0, 0, 100, 20]},
        ],
    )
    reported = []
    monkeypatch.setattr(
        ocr_rapid, "_report_lines",
        lambda page_number, lines: reported.append(lines),
    )
    monkeypatch.setenv("REMOTE_MCP_OCR_MASK_CARD_DIGITS", "0")
    _page, text = ocr_rapid._RapidOcrEngine.generate_ocr(
        img_path, None, page_number=0
    )
    assert "123456789012" in text
    assert "123456789012" in reported[-1][0]["text"]
    monkeypatch.setenv("REMOTE_MCP_OCR_MASK_CARD_DIGITS", "1")
    _page, text = ocr_rapid._RapidOcrEngine.generate_ocr(
        img_path, None, page_number=0
    )
    assert "123456789012" not in text
    assert "****" in text
    monkeypatch.delenv("REMOTE_MCP_OCR_MASK_CARD_DIGITS")
    _page, text = ocr_rapid._RapidOcrEngine.generate_ocr(
        img_path, None, page_number=0
    )
    assert "123456789012" not in text


def test_u_ds5_normalize_ocr_metadata_boring():
    """R2-M1: OCR output metadata carries no OCRmyPDF/Tesseract/
    pikepdf version strings or date stamps; Creator/Producer are
    generic, pdfaid claim and text layer survive."""
    import pikepdf

    pdf = pikepdf.open(io.BytesIO(_born_digital_pdf()))
    with pdf.open_metadata(set_pikepdf_as_editor=False) as meta:
        meta["xmp:CreatorTool"] = "OCRmyPDF 16.0.0 / Tesseract 5.3"
        meta["pdf:Producer"] = "pikepdf 10.19.0"
        meta["xmp:CreateDate"] = "2026-12-27T10:00:00+09:00"
        meta["xmp:ModifyDate"] = "2026-12-27T10:01:00+09:00"
        meta["xmp:MetadataDate"] = "2026-12-27T10:02:00+09:00"
        meta["pdfaid:part"] = "2"
        meta["pdfaid:conformance"] = "B"
    pdf.docinfo["/Creator"] = "OCRmyPDF 16.0.0"
    pdf.docinfo["/Producer"] = "Tesseract 5.3.0"
    pdf.docinfo["/CreationDate"] = "D:20261227100000+09\'00\'"
    pdf.docinfo["/ModDate"] = "D:20261227100100+09\'00\'"
    buf = io.BytesIO()
    pdf.save(buf)
    stamped = buf.getvalue()
    assert b"OCRmyPDF" in stamped  # fixture really is stamped

    out = ocr_op._normalize_ocr_metadata(stamped)
    for needle in (
        b"OCRmyPDF", b"Tesseract", b"pikepdf",
        b"CreationDate", b"ModDate", b"CreateDate",
        b"ModifyDate", b"MetadataDate", b"20261227",
        b"2026-12-27",
    ):
        assert needle not in out, needle
    assert b">2</pdfaid:part>" in out
    assert b">B</pdfaid:conformance>" in out
    with pikepdf.open(io.BytesIO(out)) as check:
        assert str(check.docinfo["/Creator"]) == "OCR"
        assert str(check.docinfo["/Producer"]) == "OCR"
        assert "/CreationDate" not in check.docinfo
        assert "/ModDate" not in check.docinfo
    lines = ocr_op._born_digital_lines(out)
    assert any("SYNTHETIC MARKET" in ln["text"] for ln in lines), lines
    # Deterministic: normalizing again is a fixed point.
    assert ocr_op._normalize_ocr_metadata(out) == out
