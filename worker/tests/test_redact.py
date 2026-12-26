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


# --- U3.3 review regressions (probes 1-4; probe 5 is Go-side) --------


def _assert_absent_everywhere(data: bytes, tokens, tmp_path) -> None:
    decompressed = verify_engine.decompressed_bytes(data, tmp_path)
    extracted = "\n".join(verify_engine.extract_text_pdfium(data))
    for token in tokens:
        assert token.encode() not in data, token
        assert token.encode() not in decompressed, token
        assert token not in extracted, token
    inventory = verify_engine.object_inventory(data)
    assert inventory == {c: 0 for c in verify_engine.CHANNELS}, inventory


def test_probe1_copied_page_deep_clean(tmp_path):
    """Unused resources pruned; PieceInfo/Metadata/OPI/ActualText/
    Alt/E stripped anywhere in the copied graph; page stays copied."""
    import pikepdf
    from pikepdf import Dictionary, Name

    pdf = pikepdf.new()
    _text_page(pdf, ["Page one DEEPCLEANTOKEN1", "keep one"])
    page2 = _text_page(pdf, ["placeholder"])
    tokens = [
        "DEEPCLEANTOKEN1", "PIECEINFOTOKEN2", "METADATATOKEN3",
        "OPITOKEN4", "ACTUALTOKEN5", "ALTTOKEN6", "ETOKEN7",
        "PROPTOKEN8", "UNUSEDGSTOKEN9", "PAGEPIECETOKEN0",
    ]
    meta = pdf.make_stream(b"<x:xmpmeta>METADATATOKEN3</x:xmpmeta>")
    meta.Type = Name("/Metadata")
    meta.Subtype = Name("/XML")
    used_form = pdf.make_stream(
        b"BT /F1 12 Tf 0 20 Td (form public) Tj ET"
    )
    used_form.Type = Name("/XObject")
    used_form.Subtype = Name("/Form")
    used_form.BBox = pikepdf.Array([0, 0, 100, 50])
    used_form.Resources = Dictionary(Font=Dictionary(F1=_font(pdf)))
    used_form.PieceInfo = Dictionary(
        App=Dictionary(Private="PIECEINFOTOKEN2")
    )
    used_form.Metadata = meta
    used_form.OPI = Dictionary(F="OPITOKEN4")
    used_form["/ActualText"] = "ACTUALTOKEN5"
    used_form["/Alt"] = "ALTTOKEN6"
    used_form["/E"] = "ETOKEN7"
    image = pdf.make_stream(b"\xff\x00\x00" * 4)
    image.Type = Name("/XObject")
    image.Subtype = Name("/Image")
    image.Width = 2
    image.Height = 2
    image.ColorSpace = Name("/DeviceRGB")
    image.BitsPerComponent = 8
    image.OPI = Dictionary(F="OPITOKEN4")
    image.Metadata = meta
    # Unreferenced carriers: hex-encoded target in an unused form,
    # a soft-mask form under an unused ExtGState, unused Properties.
    unused_form = pdf.make_stream(
        b"BT <" + b"DEEPCLEANTOKEN1".hex().upper().encode()
        + b"> Tj ET"
    )
    unused_form.Type = Name("/XObject")
    unused_form.Subtype = Name("/Form")
    unused_form.BBox = pikepdf.Array([0, 0, 100, 50])
    unused_form.PieceInfo = Dictionary(
        App=Dictionary(Private="PIECEINFOTOKEN2")
    )
    smask_form = pdf.make_stream(b"BT (UNUSEDGSTOKEN9) Tj ET")
    smask_form.Type = Name("/XObject")
    smask_form.Subtype = Name("/Form")
    smask_form.BBox = pikepdf.Array([0, 0, 100, 50])
    page2.Resources = Dictionary(
        Font=Dictionary(F1=_font(pdf)),
        XObject=Dictionary(
            UsedForm=used_form, UsedImage=image,
            UnusedForm=unused_form,
        ),
        ExtGState=Dictionary(
            GSUnused=Dictionary(
                Type=Name("/ExtGState"), CA=0.5,
                SMask=Dictionary(
                    S=Name("/Luminosity"), G=smask_form
                ),
            )
        ),
        Properties=Dictionary(
            P1=Dictionary(ActualText="PROPTOKEN8", MCID=0),
            PUnused=Dictionary(ActualText="PROPTOKEN8"),
        ),
    )
    page2.Contents = pdf.make_stream(
        b"/Span /P1 BDC BT /F1 14 Tf 72 720 Td "
        b"(Page two public) Tj ET EMC "
        b"q 100 0 0 50 72 600 cm /UsedForm Do Q "
        b"q 50 0 0 50 72 500 cm /UsedImage Do Q"
    )
    page2.PieceInfo = Dictionary(
        App=Dictionary(Private="PAGEPIECETOKEN0")
    )
    page2.Metadata = meta
    buf = io.BytesIO()
    pdf.save(buf, compress_streams=False)

    ctx, _ = make_ctx(tmp_path, buf.getvalue(), {
        "mode": "preview",
        "targets": [{"kind": "text", "query": "DEEPCLEANTOKEN1"}],
        "re_ocr": False,
    })
    result = redact.run(ctx)
    # Page 2 was deep-cleaned and copied, not rasterized.
    assert result["data"]["verification_report"][
        "affected_pages"
    ] == [1]
    out = produced_bytes(ctx, result)
    extracted = verify_engine.extract_text_pdfium(out)
    assert "Page two public" in extracted[1]
    _assert_absent_everywhere(out, tokens, tmp_path)


def test_probe1_carrier_pages_promoted(tmp_path):
    """Inline ActualText and nested /OC carriers rasterize."""
    import pikepdf
    from pikepdf import Dictionary, Name

    def build(kind: str) -> bytes:
        pdf = pikepdf.new()
        _text_page(pdf, ["Page one CARRIERTOKEN1"])
        page2 = _text_page(pdf, ["placeholder"])
        if kind == "inline":
            page2.Contents = pdf.make_stream(
                b"/Span << /ActualText (INLINETOKEN2) >> BDC "
                b"BT /F1 14 Tf 72 720 Td (Page two public) Tj "
                b"ET EMC"
            )
        else:
            form = pdf.make_stream(
                b"BT /F1 12 Tf 0 20 Td (OCTOKEN3) Tj ET"
            )
            form.Type = Name("/XObject")
            form.Subtype = Name("/Form")
            form.BBox = pikepdf.Array([0, 0, 200, 50])
            form.Resources = Dictionary(
                Font=Dictionary(F1=_font(pdf))
            )
            form.OC = Dictionary(
                Type=Name("/OCG"), Name="hidden layer"
            )
            page2.Resources = Dictionary(
                Font=Dictionary(F1=_font(pdf)),
                XObject=Dictionary(LayerForm=form),
            )
            page2.Contents = pdf.make_stream(
                b"BT /F1 14 Tf 72 720 Td (Page two public) Tj ET "
                b"q 200 0 0 50 72 600 cm /LayerForm Do Q"
            )
        buf = io.BytesIO()
        pdf.save(buf, compress_streams=False)
        return buf.getvalue()

    for kind, token in (("inline", "INLINETOKEN2"),
                        ("oc", "OCTOKEN3")):
        ctx, _ = make_ctx(tmp_path / kind, build(kind), {
            "mode": "preview",
            "targets": [{"kind": "text", "query": "CARRIERTOKEN1"}],
            "re_ocr": False,
        })
        result = redact.run(ctx)
        assert result["data"]["verification_report"][
            "affected_pages"
        ] == [1, 2], kind
        out = produced_bytes(ctx, result)
        _assert_absent_everywhere(
            out, ["CARRIERTOKEN1", token], tmp_path
        )


def test_probe1_inherited_resources_materialized_and_pruned(tmp_path):
    import pikepdf
    from pikepdf import Dictionary, Name

    pdf = pikepdf.new()
    _text_page(pdf, ["Page one INHERITTOKEN1"])
    page2 = _text_page(pdf, ["placeholder"])
    unused = pdf.make_stream(b"BT (INHERITTOKEN1) Tj ET")
    unused.Type = Name("/XObject")
    unused.Subtype = Name("/Form")
    unused.BBox = pikepdf.Array([0, 0, 100, 50])
    # Resources live on the Pages node; page 2 inherits them.
    pdf.Root.Pages.Resources = Dictionary(
        Font=Dictionary(F1=_font(pdf)),
        XObject=Dictionary(UnusedForm=unused),
    )
    del page2.Resources
    page2.Contents = pdf.make_stream(
        b"BT /F1 14 Tf 72 720 Td (Inherited public) Tj ET"
    )
    buf = io.BytesIO()
    pdf.save(buf, compress_streams=False)
    ctx, _ = make_ctx(tmp_path, buf.getvalue(), {
        "mode": "preview",
        "targets": [{"kind": "text", "query": "INHERITTOKEN1"}],
        "re_ocr": False,
    })
    result = redact.run(ctx)
    assert result["data"]["verification_report"][
        "affected_pages"
    ] == [1]
    out = produced_bytes(ctx, result)
    assert "Inherited public" in verify_engine.extract_text_pdfium(
        out
    )[1]
    _assert_absent_everywhere(out, ["INHERITTOKEN1"], tmp_path)


def _custom_string_pdf(page1_lines, custom_value: str) -> bytes:
    import pikepdf
    from pikepdf import Dictionary, Name

    pdf = pikepdf.new()
    _text_page(pdf, page1_lines)
    page2 = _text_page(pdf, ["Page two public"])
    form = pdf.make_stream(b"BT /F1 12 Tf 0 20 Td (form) Tj ET")
    form.Type = Name("/XObject")
    form.Subtype = Name("/Form")
    form.BBox = pikepdf.Array([0, 0, 100, 50])
    form.Resources = Dictionary(Font=Dictionary(F1=_font(pdf)))
    form.CustomNote = custom_value
    page2.Resources = Dictionary(
        Font=Dictionary(F1=_font(pdf)),
        XObject=Dictionary(UsedForm=form),
    )
    page2.Contents = pdf.make_stream(
        b"BT /F1 14 Tf 72 720 Td (Page two public) Tj ET "
        b"q 100 0 0 50 72 600 cm /UsedForm Do Q"
    )
    buf = io.BytesIO()
    pdf.save(buf, compress_streams=False)
    return buf.getvalue()


def test_probe2_locate_always_searches_graph(tmp_path):
    """Regex/PII/text second occurrences in the graph are found
    even when page text already matched (or never did)."""
    # Regex: page match + different graph-only match on copied page.
    data = _custom_string_pdf(["Ref ZX-11111 here"], "note ZX-22222")
    ctx, _ = make_ctx(tmp_path / "regex", data, {
        "mode": "preview",
        "targets": [{"kind": "regex", "pattern": r"ZX-\d+"}],
        "re_ocr": False,
    })
    result = redact.run(ctx)
    assert result["data"]["verification_report"][
        "affected_pages"
    ] == [1, 2]
    _assert_absent_everywhere(
        produced_bytes(ctx, result), ["ZX-11111", "ZX-22222"],
        tmp_path,
    )
    # PII: graph-only email, no page-text hit at all.
    data = _custom_string_pdf(
        ["Only public text"], "mail graph.only@example.org"
    )
    ctx, _ = make_ctx(tmp_path / "pii", data, {
        "mode": "preview",
        "targets": [{"kind": "pii", "categories": ["email"]}],
        "re_ocr": False,
    })
    result = redact.run(ctx)
    assert result["data"]["verification_report"][
        "affected_pages"
    ] == [2]
    _assert_absent_everywhere(
        produced_bytes(ctx, result), ["graph.only@example.org"],
        tmp_path,
    )
    # Text: case-variant second occurrence in the graph.
    data = _custom_string_pdf(
        ["Secret GRAPHSECRET99 here"], "graphsecret99"
    )
    ctx, _ = make_ctx(tmp_path / "text", data, {
        "mode": "preview",
        "targets": [{"kind": "text", "query": "GRAPHSECRET99"}],
        "re_ocr": False,
    })
    result = redact.run(ctx)
    assert result["data"]["verification_report"][
        "affected_pages"
    ] == [1, 2]
    out = produced_bytes(ctx, result)
    assert b"graphsecret99" not in out.lower()


def _carrier_doc(payload: bytes | str, *, stream: bool) -> bytes:
    import pikepdf

    pdf = pikepdf.new()
    page = _text_page(pdf, ["Only public text"])
    if stream:
        page.CustomStream = pdf.make_stream(payload)  # type: ignore[arg-type]
    else:
        page.CustomNote = payload
    buf = io.BytesIO()
    pdf.save(buf, compress_streams=False)
    return buf.getvalue()


def test_probe3_verify_decodes_encoded_needles(tmp_path):
    needle = "ENCODEDSECRET42"
    cases = {
        "hex": (
            _carrier_doc(
                needle.encode().hex().upper().encode(), stream=True
            ),
            {},
        ),
        "octal": (
            _carrier_doc(
                "".join(
                    f"\\{byte:03o}" for byte in needle.encode()
                ).encode(),
                stream=True,
            ),
            {},
        ),
        "utf16le": (
            _carrier_doc(needle.encode("utf-16-le"), stream=True),
            {},
        ),
        "casefold": (
            _carrier_doc(needle.lower(), stream=False),
            {"insensitive_needles": [needle]},
        ),
        "whitespace": (
            _carrier_doc("ENCODED   SECRET42\n", stream=False),
            {},
        ),
        "dehyphenated": (
            _carrier_doc("ENCODED-\nSECRET42", stream=False),
            {},
        ),
        "compact": (
            _carrier_doc("ENCODEDSECRET 42", stream=False),
            {},
        ),
    }
    # Whitespace/compact needles are the spaced form.
    spaced = "ENCODED SECRET42"
    for name, (data, kwargs) in cases.items():
        use_needle = spaced if name in ("whitespace", "compact") \
            else needle
        if name == "dehyphenated":
            use_needle = needle
        with pytest.raises(verify_engine.ResidueError):
            verify_engine.verify_output(
                data, needles=[use_needle], tmp_dir=tmp_path,
                **kwargs,
            )
    # Control: clean document passes with the same needle absent.
    clean = born_pdf(["Only public text"])
    report = verify_engine.verify_output(
        clean, needles=[needle], tmp_dir=tmp_path
    )
    assert report["residue_count"] == 0


def test_probe3_locate_whitespace_and_hyphenation(tmp_path):
    for name, lines, query in (
        ("space", ["SECRET", "TOKENXYZ", "keep"], "SECRET TOKENXYZ"),
        ("hyphen", ["SEC-", "RETTOKENXYZ", "keep"], "SECRETTOKENXYZ"),
    ):
        ctx, _ = make_ctx(tmp_path / name, born_pdf(lines), {
            "mode": "preview",
            "targets": [{"kind": "text", "query": query}],
            "re_ocr": False,
        })
        result = redact.run(ctx)
        assert result["data"]["redacted_regions"] >= 1, name
        out = produced_bytes(ctx, result)
        extracted = "\n".join(
            verify_engine.extract_text_pdfium(out)
        )
        assert "SECRET" not in extracted, name
        assert "TOKENXYZ" not in extracted, name


def test_probe4_detectors_over_streams_and_strings(tmp_path):
    import pikepdf

    pdf = pikepdf.new()
    page = _text_page(pdf, ["Only public text"])
    page.CustomNote = "ref ZX-98765"
    page.CustomStream = pdf.make_stream(
        b"contact stream.only@example.org for details"
    )
    buf = io.BytesIO()
    pdf.save(buf, compress_streams=False)
    with pytest.raises(verify_engine.ResidueError) as excinfo:
        verify_engine.verify_output(
            buf.getvalue(),
            needles=[],
            regex_finders=[
                lambda text: [
                    (m.start(), m.end())
                    for m in re.finditer(r"ZX-\d+", text)
                ]
            ],
            pii_detector=lambda text: [
                (m.start(), m.end(), "email")
                for m in re.finditer(
                    r"[\w.]+@example\.org", text
                )
            ],
            tmp_dir=tmp_path,
        )
    assert excinfo.value.report["detector_rerun_hits"] > 0
    # Control: detectors over a clean document stay silent.
    report = verify_engine.verify_output(
        born_pdf(["Only public text"]),
        needles=[],
        regex_finders=[
            lambda text: [
                (m.start(), m.end())
                for m in re.finditer(r"ZX-\d+", text)
            ]
        ],
        tmp_dir=tmp_path,
    )
    assert report["detector_rerun_hits"] == 0


# --- U3.3 round-2 review regressions ----------------------------------
#
# 1 strip/follow Parent/P/Pg; 2 detectors over binary stream
# bytes whole, truncation fails; 3 sibling string joined
# haystacks; 4 Name values/keys haystacks; 5 encoded forms
# compose with case/whole-word via decoded hex/octal runs;
# 6 shared Resources union across copied pages.


def test_round2_parent_p_pg_stripped_and_followed(tmp_path):
    import pikepdf
    from pikepdf import Array, Dictionary, Name

    pdf = pikepdf.new()
    page1 = _text_page(pdf, ["Page one BACKREFTOKEN1"])
    page2 = _text_page(pdf, ["Page two public"])
    struct = pdf.make_indirect(Dictionary(
        Type=Name("/StructElem"), Alt="BACKREFTOKEN1",
    ))
    field_parent = pdf.make_indirect(Dictionary(
        FT=Name("/Tx"), T="parent_field", V="BACKREFTOKEN2",
    ))
    # Back-references from a surviving dict on the copied page:
    # following them would pull the structure parent, the field
    # parent, and page 1 itself into the fresh document.
    page2.Custom = Dictionary(
        P=struct, Pg=page1.obj, Parent=field_parent,
    )
    buf = io.BytesIO()
    pdf.save(buf, compress_streams=False)

    ctx, _ = make_ctx(tmp_path, buf.getvalue(), {
        "mode": "preview",
        "targets": [{"kind": "text", "query": "BACKREFTOKEN1"}],
        "re_ocr": False,
    })
    result = redact.run(ctx)
    # Page 2 copied (back-refs stripped), not burned.
    assert result["data"]["verification_report"][
        "affected_pages"
    ] == [1]
    out = produced_bytes(ctx, result)
    assert "Page two public" in verify_engine.extract_text_pdfium(
        out
    )[1]
    _assert_absent_everywhere(
        out, ["BACKREFTOKEN1", "BACKREFTOKEN2"], tmp_path
    )

    # The verifier follows back-references: an orphan page and a
    # structure parent reachable only via /Pg and /P are residue.
    pdf = pikepdf.new()
    page = _text_page(pdf, ["Only public text"])
    orphan = pdf.make_indirect(Dictionary(
        Type=Name("/Page"),
        MediaBox=Array([0, 0, 612, 792]),
        Contents=pdf.make_stream(b"BT (ORPHANTOKEN9) Tj ET"),
    ))
    struct = pdf.make_indirect(Dictionary(
        Type=Name("/StructElem"), Alt="ORPHANTOKEN9",
    ))
    page.Custom = Dictionary(Pg=orphan, P=struct)
    buf = io.BytesIO()
    pdf.save(buf, compress_streams=False)
    with pytest.raises(verify_engine.ResidueError):
        verify_engine.verify_output(
            buf.getvalue(), needles=["ORPHANTOKEN9"],
            tmp_dir=tmp_path,
        )
    inventory = verify_engine.object_inventory(buf.getvalue())
    assert inventory["body_text"] > 0, inventory


def test_round2_detectors_binary_stream_whole_and_truncation(
    tmp_path, monkeypatch
):
    import pikepdf
    from pikepdf import Dictionary, Name

    pdf = pikepdf.new()
    _text_page(pdf, ["Page one public"])
    page2 = _text_page(pdf, ["Page two public"])
    # PII text buried in binary image-stream bytes past the old
    # 4 MiB head-truncation point.
    payload = (
        b"\x00\xff" * 2_200_000
        + b" contact binary.only@example.org "
        + b"\x00\xff" * 1024
    )
    image = pdf.make_stream(payload)
    image.Type = Name("/XObject")
    image.Subtype = Name("/Image")
    image.Width = 2
    image.Height = 2
    image.ColorSpace = Name("/DeviceRGB")
    image.BitsPerComponent = 8
    page2.Resources = Dictionary(
        Font=Dictionary(F1=_font(pdf)),
        XObject=Dictionary(Im1=image),
    )
    page2.Contents = pdf.make_stream(
        b"BT /F1 14 Tf 72 720 Td (Page two public) Tj ET "
        b"q 50 0 0 50 72 500 cm /Im1 Do Q"
    )
    buf = io.BytesIO()
    pdf.save(buf, compress_streams=False)
    data = buf.getvalue()

    # Detector re-run over the binary bytes whole.
    with pytest.raises(verify_engine.ResidueError) as excinfo:
        verify_engine.verify_output(
            data, needles=[],
            pii_detector=lambda text: [
                (m.start(), m.end(), "email")
                for m in re.finditer(
                    r"[\w.]+@example\.org", text
                )
            ],
            tmp_dir=tmp_path,
        )
    assert excinfo.value.report["detector_rerun_hits"] > 0

    # Location burns the copied page carrying it.
    ctx, _ = make_ctx(tmp_path, data, {
        "mode": "preview",
        "targets": [{"kind": "pii", "categories": ["email"]}],
        "re_ocr": False,
    })
    result = redact.run(ctx)
    assert result["data"]["verification_report"][
        "affected_pages"
    ] == [2]
    out = produced_bytes(ctx, result)
    assert b"binary.only@example.org" not in (
        verify_engine.decompressed_bytes(out, tmp_path)
    )

    # A stream that cannot be scanned whole is truncation
    # residue, never a silent head scan.
    pdf = pikepdf.new()
    page = _text_page(pdf, ["Only public text"])
    page.CustomStream = pdf.make_stream(b"x" * 4096)
    buf = io.BytesIO()
    pdf.save(buf, compress_streams=False)
    monkeypatch.setattr(verify_engine, "_MAX_STREAM_BYTES", 1024)
    with pytest.raises(verify_engine.ResidueError):
        verify_engine.verify_output(
            buf.getvalue(), needles=["NOTPRESENT123"],
            tmp_dir=tmp_path,
        )


def test_round2_sibling_string_joined_haystacks(tmp_path):
    import pikepdf
    from pikepdf import Array, Dictionary

    # Text token split across sibling strings in an array.
    pdf = pikepdf.new()
    _text_page(pdf, ["Page one SIBLINGTOKEN7"])
    page2 = _text_page(pdf, ["Page two public"])
    page2.CustomArray = Array(["SIBLING", "TOKEN7"])
    buf = io.BytesIO()
    pdf.save(buf, compress_streams=False)
    ctx, _ = make_ctx(tmp_path / "text", buf.getvalue(), {
        "mode": "preview",
        "targets": [{"kind": "text", "query": "SIBLINGTOKEN7"}],
        "re_ocr": False,
    })
    result = redact.run(ctx)
    assert result["data"]["verification_report"][
        "affected_pages"
    ] == [1, 2]
    _assert_absent_everywhere(
        produced_bytes(ctx, result), ["SIBLINGTOKEN7"], tmp_path
    )
    # Verification alone also sees the joined sibling form.
    with pytest.raises(verify_engine.ResidueError):
        verify_engine.verify_output(
            buf.getvalue(), needles=["SIBLINGTOKEN7"],
            tmp_dir=tmp_path,
        )

    # Regex value split across sibling dict string values.
    pdf = pikepdf.new()
    _text_page(pdf, ["Ref ZX-11111 here"])
    page2 = _text_page(pdf, ["Page two public"])
    page2.Custom = Dictionary(A="ZX-", B="22222")
    buf = io.BytesIO()
    pdf.save(buf, compress_streams=False)
    ctx, _ = make_ctx(tmp_path / "regex", buf.getvalue(), {
        "mode": "preview",
        "targets": [{"kind": "regex", "pattern": r"ZX-\d+"}],
        "re_ocr": False,
    })
    result = redact.run(ctx)
    assert result["data"]["verification_report"][
        "affected_pages"
    ] == [1, 2]
    _assert_absent_everywhere(
        produced_bytes(ctx, result), ["ZX-11111", "ZX-22222"],
        tmp_path,
    )


def test_round2_name_values_and_keys_haystacks(tmp_path):
    import pikepdf
    from pikepdf import Dictionary, Name

    # Token as a Name value and as a dict key on the copied page.
    pdf = pikepdf.new()
    _text_page(pdf, ["Page one NAMETOKEN8"])
    page2 = _text_page(pdf, ["Page two public"])
    page2.CustomName = Name("/NAMETOKEN8")
    custom = Dictionary()
    custom["/KEYTOKEN9"] = 1
    page2.Custom = custom
    buf = io.BytesIO()
    pdf.save(buf, compress_streams=False)
    ctx, _ = make_ctx(tmp_path / "text", buf.getvalue(), {
        "mode": "preview",
        "targets": [
            {"kind": "text", "query": "NAMETOKEN8"},
            {"kind": "text", "query": "KEYTOKEN9"},
        ],
        "re_ocr": False,
    })
    result = redact.run(ctx)
    assert result["data"]["verification_report"][
        "affected_pages"
    ] == [1, 2]
    _assert_absent_everywhere(
        produced_bytes(ctx, result),
        ["NAMETOKEN8", "KEYTOKEN9"], tmp_path,
    )
    with pytest.raises(verify_engine.ResidueError):
        verify_engine.verify_output(
            buf.getvalue(), needles=["KEYTOKEN9"],
            tmp_dir=tmp_path,
        )

    # Regex value as a Name operand/value.
    pdf = pikepdf.new()
    _text_page(pdf, ["Ref ZX-11111 here"])
    page2 = _text_page(pdf, ["Page two public"])
    page2.CustomName = Name("/ZX-22222")
    buf = io.BytesIO()
    pdf.save(buf, compress_streams=False)
    ctx, _ = make_ctx(tmp_path / "regex", buf.getvalue(), {
        "mode": "preview",
        "targets": [{"kind": "regex", "pattern": r"ZX-\d+"}],
        "re_ocr": False,
    })
    result = redact.run(ctx)
    assert result["data"]["verification_report"][
        "affected_pages"
    ] == [1, 2]


def test_round2_encoded_forms_compose_case_whole_word(tmp_path):
    needle = "ENCODEDSECRET42"
    lower_hex = needle.lower().encode().hex().encode()
    mixed_hex = " ".join(
        f"{byte:02x}" if i % 2 else f"{byte:02X}"
        for i, byte in enumerate(needle.encode())
    ).encode()
    cases = {
        # Hex encoding of a case variant (case-insensitive).
        "hex_case_variant": b"\x00\xff<" + lower_hex + b">\x00",
        # Mixed-case hex digits with whitespace in the hex string.
        "hex_mixed_spaced": b"<" + mixed_hex + b">",
        # Partial octal escape composed with literal text.
        "octal_partial": b"(\\105NCODEDSECRET42)",
        # Bare hex run in binary bytes.
        "bare_hex": (
            b"\x00\xff" + needle.encode().hex().encode() + b"\xff\x00"
        ),
        # Spaced hex pairs, lower case.
        "spaced_hex": " ".join(
            f"{byte:02x}" for byte in needle.lower().encode()
        ).encode(),
        # Octal run decoding to a case variant.
        "octal_case_variant": "".join(
            f"\\{byte:03o}" for byte in needle.lower().encode()
        ).encode(),
    }
    for name, payload in cases.items():
        data = _carrier_doc(payload, stream=True)
        with pytest.raises(verify_engine.ResidueError):
            verify_engine.verify_output(
                data, needles=[needle],
                insensitive_needles=[needle], tmp_dir=tmp_path,
            )
        # Whole-word composes too: the decoded form is a
        # standalone word between binary delimiters.
        with pytest.raises(verify_engine.ResidueError):
            verify_engine.verify_output(
                data, needles=[], word_needles=[needle],
                word_insensitive_needles=[needle],
                tmp_dir=tmp_path,
            )
    # Control: encoded substring of a larger word is not
    # whole-word residue.
    data = _carrier_doc(
        b"<" + b"XENCODEDSECRET42Y".hex().encode() + b">",
        stream=True,
    )
    report = verify_engine.verify_output(
        data, needles=[], word_needles=[needle],
        word_insensitive_needles=[needle], tmp_dir=tmp_path,
    )
    assert report["residue_count"] == 0

    # Location: whole-word case-insensitive target whose only
    # copied-page occurrence is hex-encoded lower case.
    import pikepdf

    pdf = pikepdf.new()
    _text_page(pdf, ["Page one public"])
    page2 = _text_page(pdf, ["Page two public"])
    token = "WHOLEHEXTOKEN5"
    page2.CustomStream = pdf.make_stream(
        b"\x00\xff <" + token.lower().encode().hex().encode()
        + b"> \xff\x00"
    )
    buf = io.BytesIO()
    pdf.save(buf, compress_streams=False)
    ctx, _ = make_ctx(tmp_path / "locate", buf.getvalue(), {
        "mode": "preview",
        "targets": [{
            "kind": "text", "query": token, "whole_word": True,
        }],
        "re_ocr": False,
    })
    result = redact.run(ctx)
    assert result["data"]["verification_report"][
        "affected_pages"
    ] == [2]
    _assert_absent_everywhere(
        produced_bytes(ctx, result), [token], tmp_path
    )


def test_round2_shared_resources_union_across_pages(tmp_path):
    import pikepdf
    from pikepdf import Dictionary, Name

    def form(pdf, text):
        stream = pdf.make_stream(
            f"BT /F1 12 Tf 0 20 Td ({text}) Tj ET".encode()
        )
        stream.Type = Name("/XObject")
        stream.Subtype = Name("/Form")
        stream.BBox = pikepdf.Array([0, 0, 200, 50])
        stream.Resources = Dictionary(
            Font=Dictionary(F1=_font(pdf))
        )
        return stream

    # One Resources dict shared by two copied pages, each using
    # a different form entry; pruning must keep the union.
    pdf = pikepdf.new()
    _text_page(pdf, ["Page one SHAREDTOKEN1"])
    page2 = _text_page(pdf, ["placeholder"])
    page3 = _text_page(pdf, ["placeholder"])
    shared = pdf.make_indirect(Dictionary(
        Font=Dictionary(F1=_font(pdf)),
        XObject=Dictionary(
            UsedForm2=form(pdf, "Form two public"),
            UsedForm3=form(pdf, "Form three public"),
            UnusedForm=form(pdf, "SHAREDTOKEN1"),
        ),
    ))
    for page, form_name, label in (
        (page2, "UsedForm2", "Page two public"),
        (page3, "UsedForm3", "Page three public"),
    ):
        page.Resources = shared
        page.Contents = pdf.make_stream(
            f"BT /F1 14 Tf 72 720 Td ({label}) Tj ET "
            f"q 200 0 0 50 72 600 cm /{form_name} Do Q".encode()
        )
    buf = io.BytesIO()
    pdf.save(buf, compress_streams=False)
    ctx, _ = make_ctx(tmp_path / "resources", buf.getvalue(), {
        "mode": "preview",
        "targets": [{"kind": "text", "query": "SHAREDTOKEN1"}],
        "re_ocr": False,
    })
    result = redact.run(ctx)
    assert result["data"]["verification_report"][
        "affected_pages"
    ] == [1]
    out = produced_bytes(ctx, result)
    extracted = verify_engine.extract_text_pdfium(out)
    assert "Page two public" in extracted[1], extracted
    assert "Page three public" in extracted[2], extracted
    with pikepdf.open(io.BytesIO(out)) as out_pdf:
        for index in (1, 2):
            xobject = out_pdf.pages[index].Resources.XObject
            assert "/UsedForm2" in xobject, list(xobject.keys())
            assert "/UsedForm3" in xobject, list(xobject.keys())
            assert "/UnusedForm" not in xobject
    _assert_absent_everywhere(out, ["SHAREDTOKEN1"], tmp_path)

    # One category dict shared under different Resources dicts,
    # each page using a different entry name.
    pdf = pikepdf.new()
    _text_page(pdf, ["Page one SHAREDTOKEN2"])
    page2 = _text_page(pdf, ["placeholder"])
    page3 = _text_page(pdf, ["placeholder"])
    shared_font = pdf.make_indirect(Dictionary(
        F1=_font(pdf), F2=_font(pdf), FUnused=_font(pdf),
    ))
    for page, font_name, label in (
        (page2, "F1", "Page two public"),
        (page3, "F2", "Page three public"),
    ):
        page.Resources = Dictionary(Font=shared_font)
        page.Contents = pdf.make_stream(
            f"BT /{font_name} 14 Tf 72 720 Td ({label}) Tj ET"
            .encode()
        )
    buf = io.BytesIO()
    pdf.save(buf, compress_streams=False)
    ctx, _ = make_ctx(tmp_path / "category", buf.getvalue(), {
        "mode": "preview",
        "targets": [{"kind": "text", "query": "SHAREDTOKEN2"}],
        "re_ocr": False,
    })
    result = redact.run(ctx)
    assert result["data"]["verification_report"][
        "affected_pages"
    ] == [1]
    out = produced_bytes(ctx, result)
    extracted = verify_engine.extract_text_pdfium(out)
    assert "Page two public" in extracted[1], extracted
    assert "Page three public" in extracted[2], extracted
    with pikepdf.open(io.BytesIO(out)) as out_pdf:
        for index in (1, 2):
            font = out_pdf.pages[index].Resources.Font
            assert "/F1" in font and "/F2" in font, list(font.keys())
            assert "/FUnused" not in font


def test_round2_sibling_streams_and_encoded_string_value(tmp_path):
    import pikepdf
    from pikepdf import Array

    # Token split across sibling content streams of the copied
    # page, and hex-encoded as a plain string value.
    pdf = pikepdf.new()
    _text_page(pdf, ["Page one STREAMTOKEN3"])
    page2 = _text_page(pdf, ["placeholder"])
    page2.Contents = Array([
        pdf.make_stream(
            b"BT /F1 14 Tf 72 720 Td (Page two public) Tj "
            b"(STREAM) Tj ET"
        ),
        pdf.make_stream(b"BT /F1 14 Tf 72 690 Td (TOKEN3) Tj ET"),
    ])
    page2.CustomNote = b"STRINGTOKEN4".hex()
    buf = io.BytesIO()
    pdf.save(buf, compress_streams=False)
    ctx, _ = make_ctx(tmp_path, buf.getvalue(), {
        "mode": "preview",
        "targets": [
            {"kind": "text", "query": "STREAMTOKEN3"},
            {"kind": "text", "query": "STRINGTOKEN4"},
        ],
        "re_ocr": False,
    })
    result = redact.run(ctx)
    assert result["data"]["verification_report"][
        "affected_pages"
    ] == [1, 2]
    _assert_absent_everywhere(
        produced_bytes(ctx, result),
        ["STREAMTOKEN3", "STRINGTOKEN4"], tmp_path,
    )
    with pytest.raises(verify_engine.ResidueError):
        verify_engine.verify_output(
            buf.getvalue(), needles=["STRINGTOKEN4"],
            tmp_dir=tmp_path,
        )
