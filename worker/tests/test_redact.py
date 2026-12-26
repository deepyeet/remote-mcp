"""U3.3 document_redact tests. Synthetic sentinel fixtures only.

The sentinel fixture plants one distinct token per schema channel
(body_text, split_tj, ocr_layer, info_dict, xmp_metadata,
outlines, embedded_files, annotations, acroform_values,
thumbnails, incremental_history) and the redaction must prove
zero residue for every token across raw bytes, qdf-decompressed
bytes, and extracted text -- not merely report a clean report.
No private documents; every fixture is generated in-test.
"""

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import os
import re
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

WORKER_DIR = Path(__file__).resolve().parents[1]
REPO = WORKER_DIR.parent
for _p in (str(REPO), str(WORKER_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import registry  # noqa: E402


def _load(name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


redact = _load("test_op_redact", WORKER_DIR / "ops" / "redact.py")
verify_engine = _load(
    "test_redact_verify", WORKER_DIR / "engines" / "redact_verify.py"
)

TOKENS = {
    "body_text": "SENTINELBODY7f3a91",
    "split_tj": "SENTINELSPLIT8b2c44",
    "ocr_layer": "SENTINELOCR51d0e7",
    "info_dict": "SENTINELINFOa91c02",
    "xmp_metadata": "SENTINELXMP3e77b1",
    "outlines": "SENTINELOUTLINEc4d815",
    "embedded_files": "SENTINELEMBED90ab3f",
    "annotations": "SENTINELANNOT6f1e29",
    "acroform_values": "SENTINELFIELDd2086a",
    "thumbnails": "SENTINELTHUMB47c9d0",
    "incremental_history": "SENTINELINCRb5a731",
}


def _font(pdf):
    from pikepdf import Dictionary, Name

    return pdf.make_indirect(Dictionary(
        Type=Name("/Font"), Subtype=Name("/Type1"),
        BaseFont=Name("/Helvetica"), Encoding=Name("/WinAnsiEncoding"),
    ))


def _text_page(pdf, lines: list[str]):
    from pikepdf import Dictionary

    page = pdf.add_blank_page(page_size=(612, 792))
    page.Resources = Dictionary(Font=Dictionary(F1=_font(pdf)))
    ops = ["BT /F1 14 Tf 72 720 Td 22 TL"]
    for line in lines:
        safe = line.replace("\\", "\\\\").replace("(", "\\(").replace(
            ")", "\\)"
        )
        ops.append(f"({safe}) Tj T*")
    ops.append("ET")
    page.Contents = pdf.make_stream("\n".join(ops).encode())
    return page


def born_pdf(lines: list[str]) -> bytes:
    import pikepdf

    pdf = pikepdf.new()
    _text_page(pdf, lines)
    buf = io.BytesIO()
    pdf.save(buf)
    return buf.getvalue()


def _append_incremental_revision(data: bytes, info_title: str) -> bytes:
    """Append a second revision whose /Info supersedes the base.

    The base revision (with its own Info token) remains in the
    file bytes: the incremental_history sentinel channel.
    """
    import pikepdf

    with pikepdf.open(io.BytesIO(data)) as pdf:
        root_num = pdf.Root.objgen[0]
        max_num = max(obj.objgen[0] for obj in pdf.objects)
    prev = int(re.findall(rb"startxref\s+(\d+)", data)[-1])
    new_num = max_num + 1
    offset = len(data)
    revision = (
        f"{new_num} 0 obj\n"
        f"<< /Title ({info_title}) "
        f"/Producer (synthetic fixture) >>\n"
        f"endobj\n"
    ).encode()
    xref_offset = offset + len(revision)
    xref = (
        f"xref\n{new_num} 1\n{offset:010d} 00000 n \n"
        f"trailer\n<< /Size {new_num + 1} /Root {root_num} 0 R "
        f"/Info {new_num} 0 R /Prev {prev} >>\n"
        f"startxref\n{xref_offset}\n%%EOF\n"
    ).encode()
    return data + revision + xref


def sentinel_pdf() -> bytes:
    """One page carrying all 11 sentinel channels."""
    import pikepdf
    from pikepdf import Array, Dictionary, Name

    pdf = pikepdf.new()
    page = pdf.add_blank_page(page_size=(612, 792))
    page.Resources = Dictionary(Font=Dictionary(F1=_font(pdf)))
    split = TOKENS["split_tj"]
    half = len(split) // 2
    main = pdf.make_stream((
        "BT /F1 14 Tf 72 720 Td 22 TL\n"
        "(Synthetic redaction fixture) Tj T*\n"
        f"(Visible body token {TOKENS['body_text']}) Tj T*\n"
        f"[({split[:half]}) 120 ({split[half:]})] TJ T*\n"
        "(Ordinary synthetic line that must survive.) Tj T*\n"
        "ET"
    ).encode())
    ocr = pdf.make_stream((
        "BT 3 Tr /F1 14 Tf 72 600 Td "
        f"(OCR layer {TOKENS['ocr_layer']}) Tj ET"
    ).encode())
    page.Contents = Array([main, ocr])
    # XMP first (open_metadata syncs docinfo title on close),
    # then Info (base revision) so each channel keeps its token.
    with pdf.open_metadata() as meta:
        meta["dc:title"] = TOKENS["xmp_metadata"]
    pdf.docinfo["/Title"] = f"Redaction {TOKENS['incremental_history']}"
    # Outline.
    with pdf.open_outline() as outline:
        outline.root.append(
            pikepdf.OutlineItem(TOKENS["outlines"], 0)
        )
    # Embedded file.
    pdf.attachments["synthetic-note.txt"] = (
        f"embedded synthetic payload {TOKENS['embedded_files']}\n"
        .encode()
    )
    # Annotation + AcroForm widget field with a value.
    annot = pdf.make_indirect(Dictionary(
        Type=Name("/Annot"), Subtype=Name("/Text"),
        Rect=Array([480, 720, 500, 740]),
        Contents=TOKENS["annotations"],
    ))
    field = pdf.make_indirect(Dictionary(
        Type=Name("/Annot"), Subtype=Name("/Widget"),
        FT=Name("/Tx"), T="synthetic_field",
        V=TOKENS["acroform_values"],
        Rect=Array([56, 120, 320, 142]), F=4,
    ))
    page.Annots = Array([annot, field])
    pdf.Root.AcroForm = pdf.make_indirect(Dictionary(
        Fields=Array([field]), DA="/Helv 11 Tf 0 g",
    ))
    # Thumbnail image stream carrying the token in its raster.
    thumb_token = TOKENS["thumbnails"].encode()
    raster = (b"\xff\x00\x00" * 30)[:90 - len(thumb_token)] + thumb_token
    assert len(raster) == 90
    thumb = pdf.make_stream(raster)
    thumb.Type = Name("/XObject")
    thumb.Subtype = Name("/Image")
    thumb.Width = 10
    thumb.Height = 3
    thumb.ColorSpace = Name("/DeviceRGB")
    thumb.BitsPerComponent = 8
    page.Thumb = thumb
    buf = io.BytesIO()
    # Uncompressed streams: every sentinel is byte-searchable in
    # the source, matching the benchmark fixture construction.
    pdf.save(buf, compress_streams=False)
    # Active /Info carries info_dict; base carries incremental.
    return _append_incremental_revision(
        buf.getvalue(), f"Redaction {TOKENS['info_dict']}"
    )


class _Ctx:
    pass


def models_dir() -> Path:
    env = os.environ.get("REMOTE_MCP_TEST_MODELS_DIR")
    candidates = [Path(env)] if env else []
    candidates.append(
        Path.home() / ".local/share/remote-mcp/docstore/models"
    )
    candidates.append(Path("/docstore/models"))
    for candidate in candidates:
        if candidate.exists() and list(candidate.rglob("*det*.onnx")):
            return candidate
    return Path("/nonexistent-models")


def make_ctx(tmp_path: Path, data: bytes, args: dict):
    digest = hashlib.sha256(data).hexdigest()
    dest = tmp_path / "artifacts" / "sha256" / digest[:2]
    dest.mkdir(parents=True, exist_ok=True)
    (dest / digest).write_bytes(data)
    job = tmp_path / "jobs" / "job_test1234"
    (job / "staging").mkdir(parents=True, exist_ok=True)
    (job / "tmp").mkdir(parents=True, exist_ok=True)
    ctx = _Ctx()
    ctx.args = {"source": "sha256:" + digest, **args}
    ctx.secrets = {}
    ctx.staging_dir = job / "staging"
    ctx.tmp_dir = job / "tmp"
    ctx.artifacts_dir = tmp_path / "artifacts"
    ctx.models_dir = models_dir()
    ctx.cache_dir = tmp_path / "cache"
    ctx.deadline_ms = 300_000
    ctx.progress = lambda done, total, stage: None
    return ctx, "sha256:" + digest


def produced_bytes(ctx, result) -> bytes:
    entry = result["produced_files"][0]
    raw = (ctx.staging_dir / entry["rel_path"]).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == entry["sha256"]
    return raw


def error_code_of(fn) -> str:
    with pytest.raises(Exception) as excinfo:
        fn()
    return getattr(excinfo.value, "error_code", "")


def validate_output(data: dict) -> None:
    from jsonschema import Draft202012Validator

    schema = json.loads(
        (REPO / "schemas/v1/bundled/document_redact.output.schema.json")
        .read_text(encoding="utf-8")
    )
    errors = list(Draft202012Validator(schema).iter_errors(data))
    assert errors == [], [e.message for e in errors]


def assert_tokens_absent(data: bytes, tmp_path: Path) -> None:
    decompressed = verify_engine.decompressed_bytes(data, tmp_path)
    extracted = "\n".join(verify_engine.extract_text_pdfium(data))
    poppler = verify_engine.extract_text_pdftotext(data, tmp_path) or ""
    for channel, token in TOKENS.items():
        assert token.encode() not in data, channel
        assert token.encode("utf-16-be") not in data, channel
        assert token.encode() not in decompressed, channel
        assert token not in extracted, channel
        assert token not in poppler, channel
    inventory = verify_engine.object_inventory(data)
    assert inventory == {c: 0 for c in verify_engine.CHANNELS}, inventory
    assert data.count(b"%%EOF") == 1


# --- registry / sentinel proof ---------------------------------------


def test_registry_discovers_redact_heavy():
    specs = registry.discover_ops(WORKER_DIR / "ops")
    assert specs["document_redact"].slot == "heavy"
    assert specs["document_redact"].module == "redact"


def test_sentinel_all_channels_zero_residue(tmp_path):
    data = sentinel_pdf()
    # Every sentinel really is planted in the source bytes.
    for channel, token in TOKENS.items():
        if channel == "split_tj":
            half = len(token) // 2
            assert token[:half].encode() in data
            assert token[half:].encode() in data
        else:
            # pikepdf writes some Info strings as UTF-16BE.
            assert (
                token.encode() in data
                or token.encode("utf-16-be") in data
            ), channel
    targets = [
        {"kind": "text", "query": TOKENS["body_text"]},
        {"kind": "text", "query": TOKENS["split_tj"]},
        {"kind": "text", "query": TOKENS["ocr_layer"]},
        {"kind": "field", "field_names": ["synthetic_field"]},
    ]
    ctx, _ = make_ctx(tmp_path, data, {
        "mode": "preview", "targets": targets, "re_ocr": False,
    })
    result = redact.run(ctx)
    validate_output(result["data"])
    assert result["data"]["verification_passed"] is True
    report = result["data"]["verification_report"]
    assert report["channels_checked"] == list(verify_engine.CHANNELS)
    assert report["residue_count"] == 0
    assert report["detector_rerun_hits"] == 0
    assert report["mask_uniform"] is True
    assert report["outside_ssim_min"] >= 0.995
    assert report["affected_pages"] == [1]
    assert result["data"]["redacted_regions"] >= 3
    entry = result["produced_files"][0]
    assert entry["role"] == "preview"
    assert entry["retention"] == "ephemeral_sensitive"
    assert_tokens_absent(produced_bytes(ctx, result), tmp_path)


def test_preview_apply_binding_gate(tmp_path):
    data = born_pdf(["Public", "Secret TOKENAPPLY123", "Keep"])
    targets = [{"kind": "text", "query": "TOKENAPPLY123"}]
    ctx, _ = make_ctx(tmp_path, data, {
        "mode": "preview", "targets": targets, "re_ocr": False,
    })
    preview_result = redact.run(ctx)
    preview = preview_result["data"]
    preview_bytes = produced_bytes(ctx, preview_result)
    # Apply without preview refuses.
    ctx2, _ = make_ctx(tmp_path / "b", data, {
        "mode": "apply", "targets": targets, "re_ocr": False,
    })
    assert error_code_of(lambda: redact.run(ctx2)) == "validation_failed"
    # Apply with a wrong hash refuses.
    ctx3, _ = make_ctx(tmp_path / "c", data, {
        "mode": "apply", "targets": targets, "re_ocr": False,
        "preview_artifact_id": preview["preview_artifact_id"],
        "preview_binding_hash": "0" * 64,
    })
    assert error_code_of(lambda: redact.run(ctx3)) == "validation_failed"
    # Apply with altered targets refuses (binding mismatch).
    ctx4, _ = make_ctx(tmp_path / "d", data, {
        "mode": "apply",
        "targets": [{"kind": "text", "query": "TOKENAPPLY124"}],
        "re_ocr": False,
        "preview_artifact_id": preview["preview_artifact_id"],
        "preview_binding_hash": preview["preview_binding_hash"],
    })
    assert error_code_of(lambda: redact.run(ctx4)) == "validation_failed"
    # Correct apply succeeds and reports preview consumption.
    ctx5, _ = make_ctx(tmp_path / "e", data, {
        "mode": "apply", "targets": targets, "re_ocr": False,
        "preview_artifact_id": preview["preview_artifact_id"],
        "preview_binding_hash": preview["preview_binding_hash"],
    })
    result = redact.run(ctx5)
    validate_output(result["data"])
    assert result["data"]["preview_deleted"] is True
    assert result["produced_files"][0]["retention"] == "derivative"
    assert b"TOKENAPPLY123" not in produced_bytes(ctx5, result)
    # Preview bytes differ from apply bytes: identical bytes could
    # never be re-granted derivative after the ephemeral preview
    # grant (docstore retention-class rule), so the preview carries
    # a trailing ephemeral marker comment.
    assert preview_bytes != produced_bytes(ctx5, result)
    assert preview["preview_artifact_id"] != (
        result["data"]["output_artifact_id"]
    )


def test_whole_word_substring_survivor_is_not_residue(tmp_path):
    # whole_word CAT burns the standalone word; CATCH on the copied
    # page is not residue and must not fail the proof.
    import pikepdf as _pikepdf
    pdf = _pikepdf.new()
    _text_page(pdf, ["the CAT sat"])
    _text_page(pdf, ["a CATCH phrase"])
    buf = io.BytesIO()
    pdf.save(buf)
    ctx, _ = make_ctx(tmp_path, buf.getvalue(), {
        "mode": "preview",
        "targets": [{
            "kind": "text", "query": "CAT", "whole_word": True,
            "pages": "1",
        }],
        "re_ocr": False,
    })
    result = redact.run(ctx)
    assert result["data"]["verification_report"]["residue_count"] == 0
    assert result["data"]["verification_report"]["affected_pages"] == [1]


def test_explicit_bbox_apply_without_preview(tmp_path):
    data = born_pdf(["Public line", "Cover this area please"])
    ctx, _ = make_ctx(tmp_path, data, {
        "mode": "apply",
        "targets": [{
            "kind": "bbox", "page": 1, "rect": [60, 80, 320, 110],
            "expand_pt": 0,
        }],
        "explicit_bboxes_only": True,
        "re_ocr": False,
    })
    result = redact.run(ctx)
    validate_output(result["data"])
    assert result["data"]["redacted_regions"] == 1
    # expand_pt below the plan floor is raised to 3 pt.
    assert redact._expand_pt({"expand_pt": 0}) == 3.0
    assert redact._expand_pt({"expand_pt": 10}) == 10.0


# --- target kinds ------------------------------------------------------


def test_regex_and_pii_targets_detector_rerun(tmp_path):
    data = born_pdf([
        "Contact synthetic.user@example.com today",
        "Card 4111 1111 1111 1111 on file",
        "SSN 123-45-6789 and DOB 1990-01-15",
        "Passport No: X1234567 issued",
        "Ref ZX-98765 keep other text",
    ])
    ctx, _ = make_ctx(tmp_path, data, {
        "mode": "preview",
        "targets": [
            {"kind": "pii", "categories": [
                "email", "card_number", "ssn", "dob", "passport",
            ]},
            {"kind": "regex", "pattern": r"ZX-\d+"},
        ],
        "re_ocr": False,
    })
    result = redact.run(ctx)
    assert result["data"]["verification_report"][
        "detector_rerun_hits"
    ] == 0
    out = produced_bytes(ctx, result)
    for needle in (
        b"synthetic.user@example.com", b"4111", b"123-45-6789",
        b"1990-01-15", b"X1234567", b"ZX-98765",
    ):
        assert needle not in out
        assert needle not in verify_engine.decompressed_bytes(
            out, tmp_path
        )


def test_pii_all_and_address(tmp_path):
    data = born_pdf([
        "Address: 123 Synthetic Street, Exampletown, WA 98075",
        "Call 415-555-0132 or mail a.b@example.org",
    ])
    ctx, _ = make_ctx(tmp_path, data, {
        "mode": "preview",
        "targets": [{"kind": "pii", "categories": ["all"]}],
        "re_ocr": False,
    })
    result = redact.run(ctx)
    out = produced_bytes(ctx, result)
    assert b"123 Synthetic Street" not in out
    assert b"415-555-0132" not in out
    assert b"a.b@example.org" not in out


def test_unknown_field_and_no_match_text_fail_closed(tmp_path):
    data = born_pdf(["Only public text"])
    ctx, _ = make_ctx(tmp_path, data, {
        "mode": "preview",
        "targets": [{"kind": "field", "field_names": ["nope"]}],
        "re_ocr": False,
    })
    assert error_code_of(lambda: redact.run(ctx)) == "form_field_unknown"
    ctx2, _ = make_ctx(tmp_path / "b", data, {
        "mode": "preview",
        "targets": [{"kind": "text", "query": "NOTPRESENT123"}],
        "re_ocr": False,
    })
    assert error_code_of(lambda: redact.run(ctx2)) == "validation_failed"
    assert list(ctx2.staging_dir.iterdir()) == []


def test_metadata_only_text_target_matches_and_strips(tmp_path):
    import pikepdf

    pdf = pikepdf.new()
    _text_page(pdf, ["Public body only"])
    pdf.docinfo["/Title"] = "METADATAONLYTOKEN99"
    buf = io.BytesIO()
    pdf.save(buf)
    ctx, _ = make_ctx(tmp_path, buf.getvalue(), {
        "mode": "preview",
        "targets": [{"kind": "text", "query": "METADATAONLYTOKEN99"}],
        "re_ocr": False,
    })
    result = redact.run(ctx)
    assert result["data"]["redacted_regions"] == 0
    assert b"METADATAONLYTOKEN99" not in produced_bytes(ctx, result)


# --- scope / promotion ---------------------------------------------------


def two_page_pdf() -> bytes:
    import pikepdf
    from pikepdf import Array, Dictionary, Name

    pdf = pikepdf.new()
    _text_page(pdf, ["Page one TOKENPAGEONE1", "keep one"])
    page2 = _text_page(pdf, ["Page two public", "keep two"])
    annot = pdf.make_indirect(Dictionary(
        Type=Name("/Annot"), Subtype=Name("/Text"),
        Rect=Array([480, 720, 500, 740]),
        Contents="PAGE2ANNOTTOKEN",
    ))
    page2.Annots = Array([annot])
    pdf.docinfo["/Title"] = "TWOPAGEMETATOKEN"
    buf = io.BytesIO()
    pdf.save(buf)
    return buf.getvalue()


def test_unaffected_page_copied_and_stripped(tmp_path):
    ctx, _ = make_ctx(tmp_path, two_page_pdf(), {
        "mode": "preview",
        "targets": [{"kind": "text", "query": "TOKENPAGEONE1"}],
        "re_ocr": False,
    })
    result = redact.run(ctx)
    report = result["data"]["verification_report"]
    assert report["affected_pages"] == [1]
    out = produced_bytes(ctx, result)
    extracted = verify_engine.extract_text_pdfium(out)
    assert len(extracted) == 2
    # Copied page keeps its text layer; affected page is raster.
    assert "Page two public" in extracted[1]
    assert "TOKENPAGEONE1" not in "\n".join(extracted)
    assert b"PAGE2ANNOTTOKEN" not in out
    assert b"TWOPAGEMETATOKEN" not in out
    inventory = verify_engine.object_inventory(out)
    assert inventory == {c: 0 for c in verify_engine.CHANNELS}


def test_all_pages_scope_rasterizes_everything(tmp_path):
    ctx, _ = make_ctx(tmp_path, two_page_pdf(), {
        "mode": "preview",
        "targets": [{"kind": "text", "query": "TOKENPAGEONE1"}],
        "scope": "all_pages",
        "re_ocr": False,
    })
    result = redact.run(ctx)
    assert result["data"]["verification_report"][
        "affected_pages"
    ] == [1, 2]
    out = produced_bytes(ctx, result)
    assert "Page two public" not in "\n".join(
        verify_engine.extract_text_pdfium(out)
    )


def test_pages_restriction_residue_fails_closed(tmp_path):
    import pikepdf

    pdf = pikepdf.new()
    _text_page(pdf, ["Shared SHAREDTOKEN777 here"])
    _text_page(pdf, ["Also SHAREDTOKEN777 there"])
    buf = io.BytesIO()
    pdf.save(buf)
    ctx, _ = make_ctx(tmp_path, buf.getvalue(), {
        "mode": "preview",
        "targets": [{
            "kind": "text", "query": "SHAREDTOKEN777", "pages": "1",
        }],
        "re_ocr": False,
    })
    assert error_code_of(lambda: redact.run(ctx)) == "redaction_residue"
    assert list(ctx.staging_dir.iterdir()) == []


# --- refusal / verification battery -------------------------------------


def test_signed_document_refused(tmp_path):
    import pikepdf
    from pikepdf import Array, Dictionary, Name

    pdf = pikepdf.new()
    page = _text_page(pdf, ["Signed TOKEN SIGNEDTOKEN1"])
    sig_value = pdf.make_indirect(Dictionary(
        Type=Name("/Sig"), Filter=Name("/Adobe.PPKLite"),
        ByteRange=Array([0, 10, 20, 10]),
        Contents=b"\x01\x02\x03\x04" * 8,
    ))
    field = pdf.make_indirect(Dictionary(
        Type=Name("/Annot"), Subtype=Name("/Widget"),
        FT=Name("/Sig"), T="Signature1", V=sig_value,
        Rect=Array([56, 120, 320, 142]),
    ))
    page.Annots = Array([field])
    pdf.Root.AcroForm = pdf.make_indirect(Dictionary(
        Fields=Array([field]), SigFlags=3,
    ))
    pdf.Root.Perms = pdf.make_indirect(Dictionary(DocMDP=sig_value))
    buf = io.BytesIO()
    pdf.save(buf)
    ctx, _ = make_ctx(tmp_path, buf.getvalue(), {
        "mode": "preview",
        "targets": [{"kind": "text", "query": "SIGNEDTOKEN1"}],
        "re_ocr": False,
    })
    assert error_code_of(lambda: redact.run(ctx)) == (
        "signed_form_protected"
    )


def test_verify_engine_rejects_unredacted_and_tampered(tmp_path):
    data = born_pdf(["Secret VERIFYTOKEN123 here"])
    with pytest.raises(verify_engine.ResidueError):
        verify_engine.verify_output(
            data, needles=["VERIFYTOKEN123"], tmp_dir=tmp_path,
        )
    from PIL import Image

    before = Image.new("RGB", (100, 100), (255, 255, 255))
    after = before.copy()
    # Non-uniform mask interior.
    after.putpixel((50, 50), (255, 255, 255))
    assert verify_engine.mask_uniform(
        after, [[40, 40, 60, 60]]
    ) is False
    # Outside-mask change drops SSIM below the gate.
    tampered = Image.new("RGB", (100, 100), (0, 0, 0))
    assert verify_engine.outside_ssim(
        before, tampered, [[40, 40, 60, 60]]
    ) < 0.995
    assert verify_engine.outside_ssim(
        before, before.copy(), [[40, 40, 60, 60]]
    ) == 1.0


def test_re_ocr_grafts_post_burn_text_only(tmp_path):
    if not list(models_dir().rglob("*det*.onnx")):
        pytest.skip("pinned RapidOCR models mount unavailable")
    data = born_pdf([
        "Synthetic market receipt",
        "Secret OCRTOKEN456789 here",
        "Total due eleven dollars",
    ])
    ctx, _ = make_ctx(tmp_path, data, {
        "mode": "preview",
        "targets": [{"kind": "text", "query": "OCRTOKEN456789"}],
        "re_ocr": True,
    })
    result = redact.run(ctx)
    out = produced_bytes(ctx, result)
    extracted = "\n".join(verify_engine.extract_text_pdfium(out))
    assert "OCRTOKEN456789" not in extracted
    # Post-burn OCR recovered surrounding public text (loose:
    # OCR spelling of synthetic lines may vary).
    assert "Synthetic" in extracted or "market" in extracted


def test_re_ocr_without_models_fails_closed(tmp_path):
    data = born_pdf(["Secret NOMODELTOKEN1 here"])
    ctx, _ = make_ctx(tmp_path, data, {
        "mode": "preview",
        "targets": [{"kind": "text", "query": "NOMODELTOKEN1"}],
        "re_ocr": True,
    })
    ctx.models_dir = tmp_path / "no-models"
    assert error_code_of(lambda: redact.run(ctx)) == "model_missing"
