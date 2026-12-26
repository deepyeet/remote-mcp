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
        # Not bare b"4111": it is a substring of /Length values.
        b"synthetic.user@example.com", b"4111 1111", b"123-45-6789",
        b"1990-01-15", b"X1234567", b"ZX-98765",
    ):
        assert needle not in out
        assert needle not in verify_engine.decompressed_bytes(
            out, tmp_path
        )
    assert "4111" not in "\n".join(
        verify_engine.extract_text_pdfium(out)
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
    even when page text already matched (or never did).

    Structural round: the graph-only occurrence sits in a
    custom form-dict key, so the allowlist strips it and the
    page copies instead of burning whole; absence is still
    proved. A graph-only text target still counts as matched
    (no typo failure) even though its carrier is stripped.
    """
    # Regex: page match + different graph-only match, stripped.
    data = _custom_string_pdf(["Ref ZX-11111 here"], "note ZX-22222")
    ctx, _ = make_ctx(tmp_path / "regex", data, {
        "mode": "preview",
        "targets": [{"kind": "regex", "pattern": r"ZX-\d+"}],
        "re_ocr": False,
    })
    result = redact.run(ctx)
    assert result["data"]["verification_report"][
        "affected_pages"
    ] == [1]
    _assert_absent_everywhere(
        produced_bytes(ctx, result), ["ZX-11111", "ZX-22222"],
        tmp_path,
    )
    # PII: graph-only email, no page-text hit at all; stripped.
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
    ] == []
    _assert_absent_everywhere(
        produced_bytes(ctx, result), ["graph.only@example.org"],
        tmp_path,
    )
    # Text: case-variant second occurrence in the graph, stripped.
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
    ] == [1]
    out = produced_bytes(ctx, result)
    assert b"graphsecret99" not in out.lower()
    # Text only in the stripped graph carrier: matched, not a typo.
    data = _custom_string_pdf(
        ["Only public text"], "GRAPHONLYTOKEN5"
    )
    ctx, _ = make_ctx(tmp_path / "graphonly", data, {
        "mode": "preview",
        "targets": [{"kind": "text", "query": "GRAPHONLYTOKEN5"}],
        "re_ocr": False,
    })
    result = redact.run(ctx)
    assert result["data"]["verification_report"][
        "affected_pages"
    ] == []
    _assert_absent_everywhere(
        produced_bytes(ctx, result), ["GRAPHONLYTOKEN5"], tmp_path
    )


def _carrier_doc(payload: bytes | str, *, stream: bool) -> bytes:
    """Payload in an allowlisted carrier (image XObject stream
    bytes, or an Indexed colorspace lookup string), so verify
    tests exercise needle/detector detection rather than the
    inventory allowlist rejecting a custom key."""
    import pikepdf
    from pikepdf import Array, Dictionary, Name

    pdf = pikepdf.new()
    page = _text_page(pdf, ["Only public text"])
    if stream:
        image = pdf.make_stream(payload)  # type: ignore[arg-type]
        image.Type = Name("/XObject")
        image.Subtype = Name("/Image")
        image.Width = 10
        image.Height = 3
        image.ColorSpace = Name("/DeviceRGB")
        image.BitsPerComponent = 8
        page.Resources.XObject = Dictionary(Im1=image)
    else:
        page.Resources.ColorSpace = Dictionary(CS1=Array([
            Name("/Indexed"), Name("/DeviceRGB"), 255,
            pikepdf.String(str(payload).encode("latin-1")),
        ]))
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

    # Text token split across sibling strings in a custom array:
    # allowlist strips the carrier, page copies, token absent.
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
    ] == [1]
    _assert_absent_everywhere(
        produced_bytes(ctx, result), ["SIBLINGTOKEN7"], tmp_path
    )
    # Verification alone also sees the joined sibling form.
    with pytest.raises(verify_engine.ResidueError):
        verify_engine.verify_output(
            buf.getvalue(), needles=["SIBLINGTOKEN7"],
            tmp_dir=tmp_path,
        )

    # Regex value split across sibling custom dict values: stripped.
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
    ] == [1]
    _assert_absent_everywhere(
        produced_bytes(ctx, result), ["ZX-11111", "ZX-22222"],
        tmp_path,
    )


def test_round2_name_values_and_keys_haystacks(tmp_path):
    import pikepdf
    from pikepdf import Dictionary, Name

    # Token as a custom Name value and dict key: stripped, copied.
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
    ] == [1]
    _assert_absent_everywhere(
        produced_bytes(ctx, result),
        ["NAMETOKEN8", "KEYTOKEN9"], tmp_path,
    )
    with pytest.raises(verify_engine.ResidueError):
        verify_engine.verify_output(
            buf.getvalue(), needles=["KEYTOKEN9"],
            tmp_dir=tmp_path,
        )

    # Regex value as a custom Name value: stripped, copied.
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
    ] == [1]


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
    # copied-page occurrence is hex-encoded lower case in an
    # allowlisted image stream: the page burns whole.
    import pikepdf
    from pikepdf import Dictionary, Name

    pdf = pikepdf.new()
    _text_page(pdf, ["Page one public"])
    page2 = _text_page(pdf, ["Page two public"])
    token = "WHOLEHEXTOKEN5"
    image = pdf.make_stream(
        b"\x00\xff <" + token.lower().encode().hex().encode()
        + b"> \xff\x00"
    )
    image.Type = Name("/XObject")
    image.Subtype = Name("/Image")
    image.Width = 10
    image.Height = 3
    image.ColorSpace = Name("/DeviceRGB")
    image.BitsPerComponent = 8
    page2.Resources.XObject = Dictionary(Im1=image)
    page2.Contents = pdf.make_stream(
        b"q 10 0 0 3 72 600 cm /Im1 Do Q "
        b"BT /F1 14 Tf 72 720 Td (Page two public) Tj ET"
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


# --- U3.3 structural round regressions -------------------------------
#
# Allowlist copied page dicts/streams (strip unknown custom),
# narrow structural exemption, compact detectors, recursive
# joins / encoded decoders as backstop. Each case is a leak the
# denylist round allowed: unknown custom carriers copied
# verbatim, card numbers exempted by /Ordering//DA, spaced PII
# invisible to detectors, tokens split across nested containers
# or transport-encoded in surviving carriers.


def _lookup_carrier_pdf(page1_lines, payload: str) -> bytes:
    """Page 2 with ``payload`` in an allowlisted Indexed
    colorspace lookup string, referenced from content."""
    import pikepdf
    from pikepdf import Array, Dictionary, Name

    pdf = pikepdf.new()
    _text_page(pdf, page1_lines)
    page2 = _text_page(pdf, ["Page two public"])
    page2.Resources.ColorSpace = Dictionary(CS1=Array([
        Name("/Indexed"), Name("/DeviceRGB"), 255,
        pikepdf.String(payload.encode("latin-1")),
    ]))
    page2.Contents = pdf.make_stream(
        b"/CS1 cs 0 scn BT /F1 14 Tf 72 720 Td "
        b"(Page two public) Tj ET"
    )
    buf = io.BytesIO()
    pdf.save(buf, compress_streams=False)
    return buf.getvalue()


def test_structural_allowlist_strips_unknown_custom(tmp_path):
    import pikepdf
    from pikepdf import Array, Dictionary, Name

    pdf = pikepdf.new()
    _text_page(pdf, ["Page one ALLOWTOKEN1"])
    page2 = _text_page(pdf, ["Page two public"])
    # Unknown custom keys at every level of the copied graph,
    # carrying the target and unrelated hidden text alike.
    page2.VendorData = Dictionary(
        Note="ALLOWTOKEN1", Deep=Dictionary(Note2="UNRELATEDHIDDEN1")
    )
    page2.Lang = "UNRELATEDHIDDEN2"
    font = page2.Resources.Font.F1
    font.CustomNote = "UNRELATEDHIDDEN3"
    font.DA = "UNRELATEDHIDDEN4"
    font.CharSet = "UNRELATEDHIDDEN5"
    page2.Resources.CustomCategory = Dictionary(
        X="UNRELATEDHIDDEN6"
    )
    form = pdf.make_stream(b"BT /F1 12 Tf 0 20 Td (form) Tj ET")
    form.Type = Name("/XObject")
    form.Subtype = Name("/Form")
    form.BBox = Array([0, 0, 100, 50])
    form.Resources = Dictionary(Font=Dictionary(F1=_font(pdf)))
    form.CustomNote = "UNRELATEDHIDDEN7"
    form.Name = Name("/UNRELATEDHIDDEN8")
    image = pdf.make_stream(b"\xff\x00\x00" * 4)
    image.Type = Name("/XObject")
    image.Subtype = Name("/Image")
    image.Width = 2
    image.Height = 2
    image.ColorSpace = Name("/DeviceRGB")
    image.BitsPerComponent = 8
    image.CustomNote = "UNRELATEDHIDDEN9"
    image.Alternates = Array([Dictionary(
        Image=image, DefaultForPrinting=True,
    )])
    extgstate = Dictionary(
        Type=Name("/ExtGState"), CA=0.5,
        BM=Array([Name("/Normal"), Name("/Multiply")]),
        CustomNote="UNRELATEDHIDDEN10",
    )
    page2.Resources.XObject = Dictionary(
        UsedForm=form, Im1=image,
    )
    page2.Resources.ExtGState = Dictionary(GS1=extgstate)
    page2.Contents = pdf.make_stream(
        b"/GS1 gs BT /F1 14 Tf 72 720 Td (Page two public) Tj ET "
        b"q 100 0 0 50 72 600 cm /UsedForm Do Q "
        b"q 2 0 0 2 72 500 cm /Im1 Do Q"
    )
    buf = io.BytesIO()
    pdf.save(buf, compress_streams=False)
    ctx, _ = make_ctx(tmp_path, buf.getvalue(), {
        "mode": "preview",
        "targets": [{"kind": "text", "query": "ALLOWTOKEN1"}],
        "re_ocr": False, "dpi": 150,
    })
    result = redact.run(ctx)
    # Stripped, not burned: page 2 copies with its text layer.
    assert result["data"]["verification_report"][
        "affected_pages"
    ] == [1]
    out = produced_bytes(ctx, result)
    assert "Page two public" in verify_engine.extract_text_pdfium(
        out
    )[1]
    _assert_absent_everywhere(
        out,
        ["ALLOWTOKEN1"] + [
            f"UNRELATEDHIDDEN{i}" for i in range(1, 11)
        ],
        tmp_path,
    )
    with pikepdf.open(io.BytesIO(out)) as out_pdf:
        page = out_pdf.pages[1]
        assert "/VendorData" not in page
        assert "/Lang" not in page
        assert "/CustomCategory" not in page.Resources
        assert "/CustomNote" not in page.Resources.Font.F1
        assert "/DA" not in page.Resources.Font.F1
        form_out = page.Resources.XObject.UsedForm
        assert "/CustomNote" not in form_out
        assert "/Name" not in form_out
        image_out = page.Resources.XObject.Im1
        assert "/CustomNote" not in image_out
        assert "/Alternates" not in image_out
        assert "/CustomNote" not in page.Resources.ExtGState.GS1
    # Verifier inventory alone flags unknown custom keys/kinds.
    inventory = verify_engine.object_inventory(buf.getvalue())
    assert sum(inventory.values()) > 0
    with pytest.raises(verify_engine.ResidueError):
        verify_engine.verify_output(
            buf.getvalue(), needles=[], tmp_dir=tmp_path,
        )


def test_structural_exemption_narrowed(tmp_path):
    import pikepdf
    from pikepdf import Dictionary

    # Unit: only exact Registry/Ordering in CIDSystemInfo exempt.
    assert verify_engine.structural_string(
        "cid_system_info", "/Registry", "Adobe"
    )
    assert verify_engine.structural_string(
        "cid_system_info", "/Ordering", "Identity"
    )
    for kind, key, value in (
        ("cid_system_info", "/Ordering", "4111111111111111"),
        ("cid_system_info", "/Registry", "4111111111111111"),
        ("font", "/DA", "4111111111111111"),
        ("page", "/Lang", "4111111111111111"),
        ("font", "/ID", "4111111111111111"),
        ("", "/Ordering", "Identity"),
    ):
        assert not verify_engine.structural_string(kind, key, value)

    card = "4111111111111111"
    # Card only in /Ordering: invalid structural value promotes
    # the page to raster; the card does not copy.
    pdf = pikepdf.new()
    _text_page(pdf, ["Page one public"])
    page2 = _text_page(pdf, ["Page two public"])
    page2.Resources.Font.F1.CIDSystemInfo = Dictionary(
        Registry="Adobe", Ordering=card, Supplement=0,
    )
    buf = io.BytesIO()
    pdf.save(buf, compress_streams=False)
    ctx, _ = make_ctx(tmp_path / "ordering", buf.getvalue(), {
        "mode": "preview",
        "targets": [{"kind": "pii", "categories": ["card_number"]}],
        "re_ocr": False, "dpi": 150,
    })
    result = redact.run(ctx)
    assert result["data"]["verification_report"][
        "affected_pages"
    ] == [2]
    _assert_absent_everywhere(
        produced_bytes(ctx, result), [card], tmp_path
    )
    # Card in /DA//Lang//ID custom slots: stripped, page copies.
    pdf = pikepdf.new()
    _text_page(pdf, ["Page one public"])
    page2 = _text_page(pdf, ["Page two public"])
    page2.Lang = card
    page2.Resources.Font.F1.DA = card
    page2.Resources.Font.F1.ID = card
    buf = io.BytesIO()
    pdf.save(buf, compress_streams=False)
    ctx, _ = make_ctx(tmp_path / "custom", buf.getvalue(), {
        "mode": "preview",
        "targets": [{"kind": "pii", "categories": ["card_number"]}],
        "re_ocr": False, "dpi": 150,
    })
    result = redact.run(ctx)
    assert result["data"]["verification_report"][
        "affected_pages"
    ] == []
    _assert_absent_everywhere(
        produced_bytes(ctx, result), [card], tmp_path
    )
    # Legit CIDSystemInfo copies untouched.
    pdf = pikepdf.new()
    _text_page(pdf, ["Page one STRUCTTOKEN1"])
    page2 = _text_page(pdf, ["Page two public"])
    page2.Resources.Font.F1.CIDSystemInfo = Dictionary(
        Registry="Adobe", Ordering="Identity", Supplement=0,
    )
    buf = io.BytesIO()
    pdf.save(buf, compress_streams=False)
    ctx, _ = make_ctx(tmp_path / "legit", buf.getvalue(), {
        "mode": "preview",
        "targets": [{"kind": "text", "query": "STRUCTTOKEN1"}],
        "re_ocr": False, "dpi": 150,
    })
    result = redact.run(ctx)
    assert result["data"]["verification_report"][
        "affected_pages"
    ] == [1]
    assert "Page two public" in verify_engine.extract_text_pdfium(
        produced_bytes(ctx, result)
    )[1]


def test_structural_compact_detectors(tmp_path):
    # Unit: targeted compact form joins spaced PII shapes.
    assert verify_engine.detector_compact(
        "john @ example . com"
    ) == "john@example.com"
    assert verify_engine.detector_compact(
        "1 2 3 - 4 5 - 6 7 8 9"
    ) == "123456789"
    assert "AB1234567" in verify_engine.detector_compact(
        "ref AB 1234567 end"
    )
    assert verify_engine.detector_compact(
        "2026 - 01 - 15"
    ) == "20260115"
    # Spaced PII in an allowlisted carrier on the copied page:
    # detector compact form matches, page burns whole.
    data = _lookup_carrier_pdf(
        ["Page one public"],
        "mail john @ example . com ssn 1 2 3 - 4 5 - 6 7 8 9",
    )
    ctx, _ = make_ctx(tmp_path / "carrier", data, {
        "mode": "preview",
        "targets": [{"kind": "pii", "categories": ["email", "ssn"]}],
        "re_ocr": False, "dpi": 150,
    })
    result = redact.run(ctx)
    assert result["data"]["verification_report"][
        "affected_pages"
    ] == [2]
    _assert_absent_everywhere(
        produced_bytes(ctx, result),
        ["john @ example", "john@example.com"],
        tmp_path,
    )
    # Regex over spaced digits in the carrier.
    data = _lookup_carrier_pdf(
        ["Ref ZX-11111 here"], "code 4 1 1 1 1 1 1 1",
    )
    ctx, _ = make_ctx(tmp_path / "regex", data, {
        "mode": "preview",
        "targets": [
            {"kind": "regex", "pattern": r"ZX-\d+"},
            {"kind": "regex", "pattern": r"\d{8}"},
        ],
        "re_ocr": False, "dpi": 150,
    })
    result = redact.run(ctx)
    assert result["data"]["verification_report"][
        "affected_pages"
    ] == [1, 2]
    # Verifier detector re-run alone sees the compact form.
    with pytest.raises(verify_engine.ResidueError):
        verify_engine.verify_output(
            _lookup_carrier_pdf(
                ["Page one public"], "john @ example . com",
            ),
            needles=[],
            pii_detector=lambda text: [
                (m.start(), m.end(), "email")
                for m in re.finditer(
                    r"[\w.]+@example\.com", text
                )
            ],
            tmp_dir=tmp_path,
        )


def test_structural_recursive_joins_backstop(tmp_path):
    import pikepdf
    from pikepdf import Array, Dictionary, Name

    # Token split across DeviceN colorant names (nested arrays
    # and dicts, structural names intervening): recursive
    # distinctive join matches, copied page burns.
    pdf = pikepdf.new()
    _text_page(pdf, ["Page one SECRETTOKEN9x7"])
    page2 = _text_page(pdf, ["Page two public"])
    tint = Dictionary(
        FunctionType=2, Domain=Array([0, 1]),
        C0=Array([0, 0, 0, 0]), C1=Array([1, 0, 0, 0]), N=1,
    )
    colorspace = Array([
        Name("/DeviceN"), Array([Name("/All")]),
        Name("/DeviceCMYK"), tint,
        Dictionary(Colorants=Dictionary(
            A=Array([
                Name("/Separation"), Name("/SECRETTO"),
                Name("/DeviceCMYK"), tint,
            ]),
            B=Array([
                Name("/Separation"), Name("/KEN9x7"),
                Name("/DeviceCMYK"), tint,
            ]),
        )),
    ])
    page2.Resources.ColorSpace = Dictionary(CS1=colorspace)
    page2.Contents = pdf.make_stream(
        b"/CS1 cs 0.5 scn BT /F1 14 Tf 72 720 Td "
        b"(Page two public) Tj ET"
    )
    buf = io.BytesIO()
    pdf.save(buf, compress_streams=False)
    ctx, _ = make_ctx(tmp_path / "devicen", buf.getvalue(), {
        "mode": "preview",
        "targets": [{"kind": "text", "query": "SECRETTOKEN9x7"}],
        "re_ocr": False, "dpi": 150,
    })
    result = redact.run(ctx)
    assert result["data"]["verification_report"][
        "affected_pages"
    ] == [1, 2]
    _assert_absent_everywhere(
        produced_bytes(ctx, result),
        ["SECRETTOKEN9x7", "SECRETTO", "KEN9x7"],
        tmp_path,
    )
    # Numeric code-point array in an allowlisted slot (/Decode).
    pdf = pikepdf.new()
    _text_page(pdf, ["Page one SECRETTOKEN9x7"])
    page2 = _text_page(pdf, ["Page two public"])
    image = pdf.make_stream(b"\xff\x00\x00" * 4)
    image.Type = Name("/XObject")
    image.Subtype = Name("/Image")
    image.Width = 2
    image.Height = 2
    image.ColorSpace = Name("/DeviceRGB")
    image.BitsPerComponent = 8
    image.Decode = Array(list(b"SECRETTOKEN9x7"))
    page2.Resources.XObject = Dictionary(Im1=image)
    page2.Contents = pdf.make_stream(
        b"BT /F1 14 Tf 72 720 Td (Page two public) Tj ET "
        b"q 2 0 0 2 72 500 cm /Im1 Do Q"
    )
    buf = io.BytesIO()
    pdf.save(buf, compress_streams=False)
    ctx, _ = make_ctx(tmp_path / "numeric", buf.getvalue(), {
        "mode": "preview",
        "targets": [{"kind": "text", "query": "SECRETTOKEN9x7"}],
        "re_ocr": False, "dpi": 150,
    })
    result = redact.run(ctx)
    assert result["data"]["verification_report"][
        "affected_pages"
    ] == [1, 2]
    # Verifier alone: nested custom split + numeric codes.
    pdf = pikepdf.new()
    page = _text_page(pdf, ["Only public text"])
    page.VendorData = Dictionary(
        A=Dictionary(X="SECRETTO"),
        B=Array([Array(["KEN9x7"])]),
    )
    buf = io.BytesIO()
    pdf.save(buf, compress_streams=False)
    with pytest.raises(verify_engine.ResidueError):
        verify_engine.verify_output(
            buf.getvalue(), needles=["SECRETTOKEN9x7"],
            tmp_dir=tmp_path,
        )
    # Surviving half in a glyph name, other half stripped with
    # its custom carrier: page burns rather than leaking half.
    pdf = pikepdf.new()
    _text_page(pdf, ["Page one SECRETTOKEN9x7"])
    page2 = _text_page(pdf, ["Page two public"])
    page2.Resources.Font.F1.Encoding = Dictionary(
        Type=Name("/Encoding"),
        Differences=Array([0, Name("/SECRETTO")]),
    )
    page2.VendorData = Dictionary(B="KEN9x7")
    buf = io.BytesIO()
    pdf.save(buf, compress_streams=False)
    ctx, _ = make_ctx(tmp_path / "half", buf.getvalue(), {
        "mode": "preview",
        "targets": [{"kind": "text", "query": "SECRETTOKEN9x7"}],
        "re_ocr": False, "dpi": 150,
    })
    result = redact.run(ctx)
    assert result["data"]["verification_report"][
        "affected_pages"
    ] == [1, 2]
    _assert_absent_everywhere(
        produced_bytes(ctx, result), ["SECRETTO"], tmp_path
    )


def test_structural_encoded_decoders_backstop(tmp_path):
    import base64

    secret = "SECRETTOKEN9x7"
    raw = secret.encode()
    cases = {
        "base64": base64.b64encode(raw).decode(),
        "double_base64": base64.b64encode(
            base64.b64encode(raw)
        ).decode(),
        "base32": base64.b32encode(raw).decode(),
        "percent": "".join(f"%{byte:02X}" for byte in raw),
        "quoted_printable": "".join(
            f"={byte:02X}" for byte in raw
        ),
        "html_entities": "".join(f"&#{byte};" for byte in raw),
        "unicode_escapes": "".join(
            f"\\u{byte:04x}" for byte in raw
        ),
        "hex_separated": ":".join(f"{byte:02x}" for byte in raw),
        "decimal_codes": " ".join(str(byte) for byte in raw),
        "base64_of_hex": base64.b64encode(
            raw.hex().encode()
        ).decode(),
    }
    for name, payload in cases.items():
        # Allowlisted carrier: decoder backstop matches, page
        # burns, encoded form absent from the output.
        data = _lookup_carrier_pdf(
            [f"Page one {secret}"], payload,
        )
        ctx, _ = make_ctx(tmp_path / name, data, {
            "mode": "preview",
            "targets": [{"kind": "text", "query": secret}],
            "re_ocr": False, "dpi": 150,
        })
        result = redact.run(ctx)
        assert result["data"]["verification_report"][
            "affected_pages"
        ] == [1, 2], name
        _assert_absent_everywhere(
            produced_bytes(ctx, result), [secret, payload],
            tmp_path,
        )
        # Verifier alone also decodes it.
        with pytest.raises(verify_engine.ResidueError):
            verify_engine.verify_output(
                data, needles=[secret], tmp_dir=tmp_path,
            )
    # Base64 split across sibling strings joins, then decodes.
    import pikepdf
    from pikepdf import Array, Dictionary, Name

    encoded = base64.b64encode(raw).decode()
    half = len(encoded) // 2
    pdf = pikepdf.new()
    _text_page(pdf, [f"Page one {secret}"])
    page2 = _text_page(pdf, ["Page two public"])
    page2.Resources.ColorSpace = Dictionary(CS1=Array([
        Name("/Indexed"), Name("/DeviceRGB"), 255,
        pikepdf.String(encoded[:half].encode()),
    ]))
    page2.Resources.ExtGState = Dictionary(GS1=Dictionary(
        Type=Name("/ExtGState"), CA=0.5,
    ))
    page2.VendorData = Dictionary(B=encoded[half:])
    buf = io.BytesIO()
    pdf.save(buf, compress_streams=False)
    # Second half is in a stripped custom carrier; the surviving
    # base64 half alone must not copy either (half-token burn
    # via the decoded needle halves is not applicable, so this
    # asserts the strip + absence of the full encoded form).
    ctx, _ = make_ctx(tmp_path / "split", buf.getvalue(), {
        "mode": "preview",
        "targets": [{"kind": "text", "query": secret}],
        "re_ocr": False, "dpi": 150,
    })
    result = redact.run(ctx)
    out = produced_bytes(ctx, result)
    assert encoded.encode() not in out
    assert secret.encode() not in out


def test_structural_unknown_stream_and_enum_promote(tmp_path):
    import pikepdf
    from pikepdf import Dictionary, Name

    # Unknown XObject subtype referenced from content: raster
    # promotion preserves rendering, payload does not copy.
    pdf = pikepdf.new()
    _text_page(pdf, ["Page one STREAMTOKEN8"])
    page2 = _text_page(pdf, ["Page two public"])
    stream = pdf.make_stream(b"payload STREAMTOKEN8")
    stream.Type = Name("/XObject")
    stream.Subtype = Name("/CustomThing")
    page2.Resources.XObject = Dictionary(X1=stream)
    page2.Contents = pdf.make_stream(
        b"q /X1 Do Q BT /F1 14 Tf 72 720 Td "
        b"(Page two public) Tj ET"
    )
    buf = io.BytesIO()
    pdf.save(buf, compress_streams=False)
    ctx, _ = make_ctx(tmp_path / "subtype", buf.getvalue(), {
        "mode": "preview",
        "targets": [{"kind": "text", "query": "STREAMTOKEN8"}],
        "re_ocr": False, "dpi": 150,
    })
    result = redact.run(ctx)
    assert result["data"]["verification_report"][
        "affected_pages"
    ] == [1, 2]
    _assert_absent_everywhere(
        produced_bytes(ctx, result), ["STREAMTOKEN8"], tmp_path
    )
    # Invalid enum value in an allowlisted slot (blend mode).
    pdf = pikepdf.new()
    _text_page(pdf, ["Page one ENUMTOKEN9"])
    page2 = _text_page(pdf, ["Page two public"])
    page2.Resources.ExtGState = Dictionary(GS1=Dictionary(
        Type=Name("/ExtGState"), BM=Name("/ENUMTOKEN9"),
    ))
    page2.Contents = pdf.make_stream(
        b"/GS1 gs BT /F1 14 Tf 72 720 Td (Page two public) Tj ET"
    )
    buf = io.BytesIO()
    pdf.save(buf, compress_streams=False)
    ctx, _ = make_ctx(tmp_path / "enum", buf.getvalue(), {
        "mode": "preview",
        "targets": [{"kind": "text", "query": "ENUMTOKEN9"}],
        "re_ocr": False, "dpi": 150,
    })
    result = redact.run(ctx)
    assert result["data"]["verification_report"][
        "affected_pages"
    ] == [1, 2]
    _assert_absent_everywhere(
        produced_bytes(ctx, result), ["ENUMTOKEN9"], tmp_path
    )


# --- U3.3 findings 1-7 (doc-u33 e36a862 re-review) -------------------


def test_finding1_allowlisted_value_types(tmp_path):
    import pikepdf
    from pikepdf import Array, Dictionary, Name, String

    # Unit: a string/array/dict in a numeric/name/enum slot is
    # invalid, however allowlisted its key is.
    for kind, key, value in (
        ("page", "/Rotate", String("SECRETROTATE")),
        ("page", "/MediaBox", Array([String("SECRETBOX")])),
        ("page", "/UserUnit", Dictionary(X=String("SECRETUU"))),
        ("font", "/BaseFont", String("SECRETBF")),
        ("font", "/Encoding", String("SECRETENC")),
        ("font", "/Widths", Array([String("SECRETW")])),
        ("font", "/FirstChar", String("SECRETFC")),
        ("image", "/Width", String("SECRETWID")),
        ("image", "/ColorSpace", String("SECRETCS")),
        ("image", "/Decode", Array([String("SECRETDEC")])),
        ("extgstate", "/CA", String("SECRETCA")),
        ("extgstate", "/Font", Array([String("SECRETF"), 12])),
        ("resources", "/ProcSet", Array([Name("/SECRETPS")])),
        ("group", "/CS", String("SECRETGCS")),
        ("decodeparms", "/Predictor", String("SECRETPRED")),
        ("function", "/Domain", Array([String("SECRETDOM")])),
        ("cid_system_info", "/Supplement", String("SECRETSUP")),
        ("property_list", "/MCID", String("SECRETM")),
        ("font_descriptor", "/Flags", String("SECRETFLAG")),
        ("encoding", "/Differences", Array([String("SECRETDIFF")])),
        ("page", "/Contents", String("SECRETCONTENTS")),
        ("font", "/FontDescriptor", String("SECRETfd")),
    ):
        assert not verify_engine.value_ok(kind, key, value), (
            kind, key,
        )
    # Legitimate typed values still pass, including a resource
    # colorspace name and positional colorspace arrays.
    for kind, key, value in (
        ("page", "/Rotate", 90),
        ("page", "/MediaBox", Array([0, 0, 612, 792])),
        ("font", "/BaseFont", Name("/Helvetica-Bold")),
        ("font", "/Widths", Array([500, 600])),
        ("image", "/ColorSpace", Name("/CS1")),
        ("image", "/ColorSpace", Array([
            Name("/Indexed"), Name("/DeviceRGB"), 255,
            String(b"\x00\x00\x00"),
        ])),
        ("resources", "/ProcSet", Array([
            Name("/PDF"), Name("/Text"),
        ])),
        ("extgstate", "/BM", Array([
            Name("/Normal"), Name("/Multiply"),
        ])),
    ):
        assert verify_engine.value_ok(kind, key, value), (kind, key)
    # Every allowlisted key has a type spec or enum/bool table.
    for kind, keys in verify_engine._KIND_KEYS.items():
        for key in keys:
            assert (
                key in verify_engine._STREAM_KEYS
                or (kind, key) in verify_engine._ENUM_NAME_VALUES
                or (kind, key) in verify_engine._ENUM_INT_VALUES
                or (kind, key) in verify_engine._BOOL_KEYS
                or (kind, key) in verify_engine._VALUE_TYPES
                or key in ("/Registry", "/Ordering",
                           "/UseBlackPtComp")
            ), (kind, key)

    # Builder: wrong-typed carriers on the copied page promote
    # it to raster; the unrelated hidden text does not copy.
    pdf = pikepdf.new()
    _text_page(pdf, ["Page one VALUETOKEN1"])
    page2 = _text_page(pdf, ["Page two public"])
    page2.Rotate = String("UNRELATEDTYPE1")
    page2.Resources.ProcSet = Array([Name("/UNRELATEDTYPE2")])
    font = page2.Resources.Font.F1
    font.BaseFont = String("UNRELATEDTYPE3")
    font.Widths = Array([String("UNRELATEDTYPE4")])
    page2.Resources.Font.F2 = String("UNRELATEDTYPE5")
    buf = io.BytesIO()
    pdf.save(buf, compress_streams=False)
    assert sum(
        verify_engine.object_inventory(buf.getvalue()).values()
    ) > 0
    ctx, _ = make_ctx(tmp_path, buf.getvalue(), {
        "mode": "preview",
        "targets": [{"kind": "text", "query": "VALUETOKEN1"}],
        "re_ocr": False, "dpi": 150,
    })
    result = redact.run(ctx)
    assert result["data"]["verification_report"][
        "affected_pages"
    ] == [1, 2]
    _assert_absent_everywhere(
        produced_bytes(ctx, result),
        ["VALUETOKEN1"] + [
            f"UNRELATEDTYPE{i}" for i in range(1, 6)
        ],
        tmp_path,
    )


def test_finding2_inline_dict_allowlist(tmp_path):
    import pikepdf

    pdf = pikepdf.new()
    _text_page(pdf, ["Page one public"])
    cases = {
        "custom_dict": (
            b"/Span << /Custom (HIDDENINLINE1) >> BDC "
            b"BT /F1 14 Tf (hi) Tj ET EMC", True,
        ),
        "mcid_string": (
            b"/Span << /MCID (HIDDENINLINE2) >> BDC "
            b"BT /F1 14 Tf (hi) Tj ET EMC", True,
        ),
        "custom_tag": (
            b"/CustomTag << /MCID 0 >> BDC "
            b"BT /F1 14 Tf (hi) Tj ET EMC", True,
        ),
        "unknown_operator": (
            b"BT /F1 14 Tf (hi) Tj ET HIDDENOP", True,
        ),
        "inline_image_custom": (
            b"q 10 0 0 10 0 0 cm BI /W 1 /H 1 /CS /RGB "
            b"/BPC 8 /Custom (HIDDENINLINE3) ID \xff\x00\x00 "
            b"EI Q", True,
        ),
        "inline_image_bad_type": (
            b"BI /W (HIDDENINLINE4) /H 1 /CS /RGB /BPC 8 "
            b"ID \xff\x00\x00 EI", True,
        ),
        "legit_mcid": (
            b"/Span << /MCID 0 >> BDC "
            b"BT /F1 14 Tf (hi) Tj ET EMC", False,
        ),
        "legit_artifact": (
            b"/Artifact << /Type /Pagination "
            b"/Subtype /Header /Attached [/Top /Bottom] >> BDC "
            b"BT /F1 14 Tf (hi) Tj ET EMC", False,
        ),
        "legit_inline_image": (
            b"q 10 0 0 10 0 0 cm BI /W 1 /H 1 /CS /RGB "
            b"/BPC 8 ID \xff\x00\x00 EI Q", False,
        ),
    }
    for name, (content, carrier) in cases.items():
        info = verify_engine.content_stream_info(
            pdf.make_stream(content)
        )
        assert info["carrier"] is carrier, name

    # Builder: inline custom dict on the copied page burns it.
    pdf = pikepdf.new()
    _text_page(pdf, ["Page one INLINETOKEN1"])
    page2 = _text_page(pdf, ["Page two public"])
    page2.Contents = pdf.make_stream(
        b"/Span << /Custom (UNRELATEDINLINE) /Lang (en) >> BDC "
        b"BT /F1 14 Tf 72 720 Td (Page two public) Tj ET EMC"
    )
    buf = io.BytesIO()
    pdf.save(buf, compress_streams=False)
    ctx, _ = make_ctx(tmp_path / "carrier", buf.getvalue(), {
        "mode": "preview",
        "targets": [{"kind": "text", "query": "INLINETOKEN1"}],
        "re_ocr": False, "dpi": 150,
    })
    result = redact.run(ctx)
    assert result["data"]["verification_report"][
        "affected_pages"
    ] == [1, 2]
    _assert_absent_everywhere(
        produced_bytes(ctx, result),
        ["INLINETOKEN1", "UNRELATEDINLINE"],
        tmp_path,
    )
    # Legitimate marked content copies with its text layer.
    pdf = pikepdf.new()
    _text_page(pdf, ["Page one INLINETOKEN1"])
    page2 = _text_page(pdf, ["Page two public"])
    page2.Contents = pdf.make_stream(
        b"/Artifact << /Type /Pagination /Subtype /Header >> "
        b"BDC BT /F1 14 Tf 72 720 Td (Page two public) Tj ET EMC"
    )
    buf = io.BytesIO()
    pdf.save(buf, compress_streams=False)
    ctx, _ = make_ctx(tmp_path / "legit", buf.getvalue(), {
        "mode": "preview",
        "targets": [{"kind": "text", "query": "INLINETOKEN1"}],
        "re_ocr": False, "dpi": 150,
    })
    result = redact.run(ctx)
    assert result["data"]["verification_report"][
        "affected_pages"
    ] == [1]
    assert "Page two public" in verify_engine.extract_text_pdfium(
        produced_bytes(ctx, result)
    )[1]


def test_finding3_context_caches(tmp_path):
    import pikepdf
    from pikepdf import Dictionary, Name

    # Shared stream first as image XObject, then as page
    # Contents: the content context must be examined (inline
    # custom dict carrier), not served from the image context.
    pdf = pikepdf.new()
    page = _text_page(pdf, ["public"])
    stream = pdf.make_stream(
        b"/Span << /Custom (HIDDENCTX1) >> BDC "
        b"BT /F1 14 Tf (hi) Tj ET EMC"
    )
    stream.Type = Name("/XObject")
    stream.Subtype = Name("/Image")
    stream.Width = 1
    stream.Height = 1
    stream.ColorSpace = Name("/DeviceRGB")
    stream.BitsPerComponent = 8
    page.Resources.XObject = Dictionary(Im1=stream)
    page.Contents = stream
    buf = io.BytesIO()
    pdf.save(buf, compress_streams=False)
    inventory = verify_engine.object_inventory(buf.getvalue())
    assert sum(inventory.values()) > 0, inventory

    # Builder walk cache: same shared dict first as a page
    # Group (valid), then as an ExtGState SMask (invalid /S).
    pdf = pikepdf.new()
    _text_page(pdf, ["public"])
    shared = pdf.make_indirect(Dictionary(
        S=Name("/Transparency"), CS=Name("/DeviceRGB"),
    ))
    walk = redact._CopiedPageWalk(False)
    walk.visit_node(shared, "/Group", None, parent_kind="page")
    assert not walk.carrier
    walk.visit_node(
        shared, "/SMask", None, parent_kind="extgstate",
    )
    assert walk.carrier

    # Builder end to end: shared Group/SMask dict burns page 2.
    pdf = pikepdf.new()
    _text_page(pdf, ["Page one CTXTOKEN1"])
    page2 = _text_page(pdf, ["Page two public"])
    shared = pdf.make_indirect(Dictionary(
        S=Name("/Transparency"), CS=Name("/DeviceRGB"),
    ))
    page2.Group = shared
    page2.Resources.ExtGState = Dictionary(GS1=Dictionary(
        Type=Name("/ExtGState"), CA=0.5, SMask=shared,
    ))
    page2.Contents = pdf.make_stream(
        b"/GS1 gs BT /F1 14 Tf 72 720 Td "
        b"(Page two public) Tj ET"
    )
    buf = io.BytesIO()
    pdf.save(buf, compress_streams=False)
    ctx, _ = make_ctx(tmp_path, buf.getvalue(), {
        "mode": "preview",
        "targets": [{"kind": "text", "query": "CTXTOKEN1"}],
        "re_ocr": False, "dpi": 150,
    })
    result = redact.run(ctx)
    assert result["data"]["verification_report"][
        "affected_pages"
    ] == [1, 2]


def test_finding4_encoded_gaps(tmp_path):
    import base64
    import codecs

    secret = "SECRETTOKEN9x7"
    raw = secret.encode()

    def b58encode(data: bytes) -> str:
        alphabet = verify_engine._BASE58_ALPHABET
        number = int.from_bytes(data, "big")
        out = ""
        while number:
            number, remainder = divmod(number, 58)
            out = alphabet[remainder] + out
        return out

    encoded_b64 = base64.b64encode(raw).decode()
    cases = {
        "b64_spaced": " ".join(
            encoded_b64[i:i + 4]
            for i in range(0, len(encoded_b64), 4)
        ),
        "b64_short_lines": "\n".join(
            encoded_b64[i:i + 4]
            for i in range(0, len(encoded_b64), 4)
        ),
        "b32_lower": base64.b32encode(raw).decode().lower(),
        "b32_spaced": " ".join(
            base64.b32encode(raw).decode()[i:i + 8]
            for i in range(
                0, len(base64.b32encode(raw)), 8
            )
        ),
        "ascii85": base64.a85encode(raw).decode(),
        "base85": base64.b85encode(raw).decode(),
        "base58": b58encode(raw),
        "html_single": "SECRETTOKEN9&#120;7",
        "unicode_brace": "".join(
            "\\u{%x}" % byte for byte in raw
        ),
        "octal_list": " ".join("%o" % byte for byte in raw),
        "decimal_semicolon": ";".join(
            str(byte) for byte in raw
        ),
        "decimal_dash": "-".join(str(byte) for byte in raw),
        "hex_comma": ",".join("%02x" % byte for byte in raw),
        "qp_soft": "SECRETTOK=\nEN9x7",
        "rot13": codecs.encode(secret, "rot_13"),
        "reversed": secret[::-1],
        "name_escape": "SECRETTO#4bEN9x7",
        "utf7": "+" + base64.b64encode(
            secret.encode("utf-16-be")
        ).decode().rstrip("=") + "-",
        "binary_codes": " ".join(
            format(byte, "08b") for byte in raw
        ),
        "hex_odd_bare": raw.hex() + "0",
        "punycode": "xn--" + (
            secret + "-\u00e9"
        ).encode("punycode").decode(),
    }
    for name, payload in cases.items():
        variants, truncated = (
            verify_engine._decoded_runs_status(
                "x " + payload + " y"
            )
        )
        assert not truncated, name
        assert any(secret in variant for variant in variants), (
            name, variants,
        )

    # A single printable run over the large-text threshold
    # decodes without recursing into the large-text branch.
    big_secret = secret + "A"
    big_run = base64.b64encode(
        big_secret.encode()
    ).decode() * 40000
    variants, truncated = verify_engine._decoded_runs_status(
        "\x01" * 1000 + big_run
    )
    assert any(big_secret in variant for variant in variants)

    # Decoy encoded runs exhausting the variant cap are
    # truncation (fail closed), not a silent partial scan.
    decoys = "\x00".join(
        base64.b64encode(
            f"DECOY{i}XXXX".encode()
        ).decode()
        for i in range(400)
    )
    variants, truncated = verify_engine._decoded_runs_status(
        decoys + "\x01" * 300000
    )
    assert truncated

    # Carrier end to end for a representative subset.
    for name in ("b64_spaced", "ascii85", "rot13"):
        data = _lookup_carrier_pdf(
            [f"Page one {secret}"], cases[name],
        )
        ctx, _ = make_ctx(tmp_path / name, data, {
            "mode": "preview",
            "targets": [{"kind": "text", "query": secret}],
            "re_ocr": False, "dpi": 150,
        })
        result = redact.run(ctx)
        assert result["data"]["verification_report"][
            "affected_pages"
        ] == [1, 2], name
        _assert_absent_everywhere(
            produced_bytes(ctx, result),
            [secret, cases[name]],
            tmp_path,
        )


def test_finding5_compact_dob(tmp_path):
    for text in (
        "1990-01-15", "1990 - 01 - 15", "1990 01 15",
        "19900115", "01/15/1990", "01 / 15 / 1990",
        "01151990", "15011990", "15 Jan 1990",
        "15-01-1990", "1990 . 01 . 15",
    ):
        assert verify_engine.extra_pii_spans(
            text, ["dob"]
        ), text
    # The compact form detector_compact produces from a
    # separated date is itself a DOB.
    assert verify_engine.extra_pii_spans(
        verify_engine.detector_compact("2026 - 01 - 15"),
        ["dob"],
    )

    # Spaced and compact DOB in an allowlisted carrier burn
    # the copied page under a dob target.
    for name, payload in (
        ("spaced", "dob 1990 01 15"),
        ("compact", "dob 19900115"),
        ("separated", "dob 1990 - 01 - 15"),
    ):
        data = _lookup_carrier_pdf(["Page one public"], payload)
        ctx, _ = make_ctx(tmp_path / name, data, {
            "mode": "preview",
            "targets": [{
                "kind": "pii", "categories": ["dob"],
            }],
            "re_ocr": False, "dpi": 150,
        })
        result = redact.run(ctx)
        assert result["data"]["verification_report"][
            "affected_pages"
        ] == [2], name

    # Spaced DOB in visible page text locates and burns.
    data = born_pdf(["Born 1990 - 01 - 15 here"])
    ctx, _ = make_ctx(tmp_path / "page", data, {
        "mode": "preview",
        "targets": [{"kind": "pii", "categories": ["dob"]}],
        "re_ocr": False, "dpi": 150,
    })
    result = redact.run(ctx)
    assert result["data"]["verification_report"][
        "affected_pages"
    ] == [1]


def test_finding6_join_caps_fail_closed(tmp_path):
    import pikepdf
    from pikepdf import Array, Dictionary, Name

    # Token halves in the middle of two >8192-element glyph
    # sequences: the sequence cap must fail closed (burn /
    # truncation residue), not drop the middle silently.
    pdf = pikepdf.new()
    _text_page(pdf, ["Page one SECRETTOKEN9x7"])
    page2 = _text_page(pdf, ["Page two public"])

    def differences(half: str):
        return Dictionary(
            Type=Name("/Encoding"),
            Differences=Array(
                [0]
                + [Name("/g")] * 5000
                + [Name("/" + half)]
                + [Name("/g")] * 5000
            ),
        )

    font1 = _font(pdf)
    font1.Encoding = differences("SECRETTO")
    font2 = _font(pdf)
    font2.Encoding = differences("KEN9x7")
    page2.Resources.Font = Dictionary(F1=font1, F2=font2)
    page2.Contents = pdf.make_stream(
        b"BT /F1 14 Tf 72 720 Td (Page two public) Tj "
        b"/F2 14 Tf ET"
    )
    buf = io.BytesIO()
    pdf.save(buf, compress_streams=False)
    data = buf.getvalue()
    with pikepdf.open(io.BytesIO(data)) as opened:
        graph = verify_engine.extract_graph_texts(
            verify_engine.graph_start_nodes(opened)
        )
    assert graph["truncated"]
    with pytest.raises(verify_engine.ResidueError):
        verify_engine.verify_output(
            data, needles=["SECRETTOKEN9x7"], tmp_dir=tmp_path,
        )
    ctx, _ = make_ctx(tmp_path, data, {
        "mode": "preview",
        "targets": [{"kind": "text", "query": "SECRETTOKEN9x7"}],
        "re_ocr": False, "dpi": 150,
    })
    result = redact.run(ctx)
    assert result["data"]["verification_report"][
        "affected_pages"
    ] == [1, 2]
    _assert_absent_everywhere(
        produced_bytes(ctx, result),
        ["SECRETTOKEN9x7", "SECRETTO", "KEN9x7"],
        tmp_path,
    )


def _orphan_pdf() -> bytes:
    """Single-revision PDF with unreferenced orphan objects."""
    content = b"BT /F1 14 Tf 72 720 Td (public) Tj ET"
    orphan_stream = b"ORPHANSTREAM 4111111111111111"
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        (
            b"<< /Type /Page /Parent 2 0 R "
            b"/MediaBox [0 0 612 792] "
            b"/Resources << /Font << /F1 4 0 R >> >> "
            b"/Contents 5 0 R >>"
        ),
        (
            b"<< /Type /Font /Subtype /Type1 "
            b"/BaseFont /Helvetica "
            b"/Encoding /WinAnsiEncoding >>"
        ),
        b"<< /Length %d >>\nstream\n%s\nendstream" % (
            len(content), content,
        ),
        (
            b"<< /Type /EmbeddedFile "
            b"/Note (ORPHANTOKEN 4111111111111111) >>"
        ),
        (
            b"<< /Length %d /Type /Metadata /Subtype /XML >>"
            b"\nstream\n%s\nendstream"
            % (len(orphan_stream), orphan_stream)
        ),
    ]
    out = bytearray(b"%PDF-1.4\n")
    offsets = []
    for index, body in enumerate(objects, start=1):
        offsets.append(len(out))
        out += b"%d 0 obj\n%s\nendobj\n" % (index, body)
    xref_at = len(out)
    out += b"xref\n0 %d\n" % (len(objects) + 1)
    out += b"0000000000 65535 f \n"
    for offset in offsets:
        out += b"%010d 00000 n \n" % offset
    ident = b"0123456789abcdef" * 2
    out += (
        b"trailer\n<< /Size %d /Root 1 0 R "
        b"/ID [<%s><%s>] /Custom (TRAILERTOKEN) >>\n"
        b"startxref\n%d\n%%%%EOF\n"
        % (len(objects) + 1, ident, ident, xref_at)
    )
    return bytes(out)


def test_finding7_orphan_verify(tmp_path):
    data = _orphan_pdf()
    inventory = verify_engine.object_inventory(data)
    assert sum(inventory.values()) > 0, inventory
    assert inventory["embedded_files"] > 0
    assert inventory["xmp_metadata"] > 0
    # Detector re-run covers orphan strings/streams, not just
    # the reachable graph.
    with pytest.raises(verify_engine.ResidueError):
        verify_engine.verify_output(
            data,
            needles=[],
            pii_detector=lambda text: [
                (0, 1, "card")
            ] if "4111111111111111" in text else [],
            tmp_dir=tmp_path,
        )
    # Junk after %%EOF and before the header is residue.
    clean = born_pdf(["public"])
    assert sum(
        verify_engine.object_inventory(
            clean + b"trailing junk"
        ).values()
    ) > 0
    assert sum(
        verify_engine.object_inventory(
            b"junk" + clean
        ).values()
    ) > 0

    # Builder: a target occurring only in an orphan counts as
    # matched and is stripped by the fresh rebuild; the public
    # page copies and no orphan/trailer token survives.
    ctx, _ = make_ctx(tmp_path, data, {
        "mode": "preview",
        "targets": [{"kind": "text", "query": "ORPHANTOKEN"}],
        "re_ocr": False, "dpi": 150,
    })
    result = redact.run(ctx)
    assert result["data"]["verification_report"][
        "affected_pages"
    ] == []
    _assert_absent_everywhere(
        produced_bytes(ctx, result),
        ["ORPHANTOKEN", "ORPHANSTREAM", "TRAILERTOKEN"],
        tmp_path,
    )


# --- blocker round: OCR-locate image/textless, NFKC -------------------
#
# Image/textless pages: text that exists only as pixels was
# invisible to page-text/graph location and to the residue proof,
# so a text target matched elsewhere, a regex target, or a PII
# target with no text-layer hit copied a scanned secret untouched
# (and publish_clean published it). NFKC: fullwidth/ligature/
# circled spellings were invisible to haystack, needle, pattern,
# and detector matching alike.


def _fw(text: str) -> str:
    """ASCII printable -> fullwidth, space -> ideographic space."""
    return "".join(
        chr(0x3000) if ch == " "
        else chr(ord(ch) + 0xFEE0) if "!" <= ch <= "~"
        else ch
        for ch in text
    )


def _image_page(pdf, lines: list[str]):
    """A scanned-style page: text exists only as image pixels."""
    from pikepdf import Dictionary, Name
    from PIL import Image, ImageDraw, ImageFont

    img = Image.new("RGB", (1700, 2200), "white")
    draw = ImageDraw.Draw(img)
    try:
        font = ImageFont.load_default(size=64)
    except TypeError:
        font = ImageFont.load_default()
    y = 200
    for line in lines:
        draw.text((150, y), line, fill="black", font=font)
        y += 200
    page = pdf.add_blank_page(page_size=(612, 792))
    stream = pdf.make_stream(img.tobytes())
    stream.Type = Name("/XObject")
    stream.Subtype = Name("/Image")
    stream.Width = 1700
    stream.Height = 2200
    stream.ColorSpace = Name("/DeviceRGB")
    stream.BitsPerComponent = 8
    page.Resources = Dictionary(XObject=Dictionary(Im1=stream))
    page.Contents = pdf.make_stream(
        b"q 612 0 0 792 0 0 cm /Im1 Do Q"
    )
    return page


def _scanned_pdf(lines: list[str]) -> bytes:
    import pikepdf

    pdf = pikepdf.new()
    _image_page(pdf, lines)
    buf = io.BytesIO()
    pdf.save(buf)
    return buf.getvalue()


def test_blocker_ocr_locate_image_page_text_regex_pii(tmp_path):
    if models_dir() == Path("/nonexistent-models"):
        pytest.skip("pinned RapidOCR models mount unavailable")
    data = _scanned_pdf([
        "Public scanned page",
        "Secret TOKENIMAGE123",
        "Card 4111 1111 1111 1111",
        "Ref ZX-98765",
    ])
    ctx, _ = make_ctx(tmp_path, data, {
        "mode": "preview",
        "targets": [
            {"kind": "text", "query": "TOKENIMAGE123"},
            {"kind": "regex", "pattern": r"ZX-\d+"},
            {"kind": "pii", "categories": ["card_number"]},
        ],
        "re_ocr": True,
    })
    result = redact.run(ctx)
    validate_output(result["data"])
    assert result["data"]["verification_report"][
        "affected_pages"
    ] == [1]
    assert result["data"]["redacted_regions"] >= 3
    out = produced_bytes(ctx, result)
    extracted = "\n".join(verify_engine.extract_text_pdfium(out))
    # The public line survives in the post-burn OCR graft; the
    # burned lines do not reappear in any text channel.
    assert "Public scanned page" in extracted
    for token in ("TOKENIMAGE123", "4111", "ZX-98765"):
        assert token not in extracted
        assert token.encode() not in out
        assert token.encode() not in (
            verify_engine.decompressed_bytes(out, tmp_path)
        )


def test_blocker_ocr_locate_mixed_and_restriction(tmp_path):
    if models_dir() == Path("/nonexistent-models"):
        pytest.skip("pinned RapidOCR models mount unavailable")
    import pikepdf

    pdf = pikepdf.new()
    _text_page(pdf, ["Public text TOKENMIXED123"])
    _image_page(pdf, ["Public scanned", "Secret TOKENMIXED123"])
    buf = io.BytesIO()
    pdf.save(buf)
    data = buf.getvalue()
    # Matched in page text AND pixels: both pages burn.
    ctx, _ = make_ctx(tmp_path, data, {
        "mode": "preview",
        "targets": [{"kind": "text", "query": "TOKENMIXED123"}],
        "re_ocr": False,
    })
    result = redact.run(ctx)
    assert result["data"]["verification_report"][
        "affected_pages"
    ] == [1, 2]
    # A pages restriction does not license publishing the pixel
    # copy on the excluded page.
    ctx2, _ = make_ctx(tmp_path / "b", data, {
        "mode": "preview",
        "targets": [{
            "kind": "text", "query": "TOKENMIXED123", "pages": "1",
        }],
        "re_ocr": False,
    })
    assert error_code_of(lambda: redact.run(ctx2)) == (
        "redaction_residue"
    )


def test_blocker_image_page_ocr_unavailable_burns_whole(tmp_path):
    # No models + re_ocr off: the image page cannot be examined,
    # so it burns whole instead of copying unexamined pixels.
    # A PII target (no-match is a no-op in text channels) must
    # not publish the scanned card.
    data = _scanned_pdf([
        "Public scanned page", "Card 4111 1111 1111 1111",
    ])
    ctx, _ = make_ctx(tmp_path, data, {
        "mode": "preview",
        "targets": [{"kind": "pii", "categories": ["card_number"]}],
        "re_ocr": False,
    })
    ctx.models_dir = Path("/nonexistent-models")
    result = redact.run(ctx)
    assert result["data"]["verification_report"][
        "affected_pages"
    ] == [1]
    out = produced_bytes(ctx, result)
    import pikepdf

    with pikepdf.open(io.BytesIO(out)) as pdf:
        image = pdf.pages[0].Resources.XObject.Im1
        assert set(image.read_bytes()) == {0}


def _unicode_text_pdf(lines: list[str]) -> bytes:
    """Page text in a Type0/ToUnicode font (fullwidth-capable)."""
    import pikepdf
    from pikepdf import Dictionary, Name

    pdf = pikepdf.new()
    page = pdf.add_blank_page(page_size=(612, 792))
    chars = set("".join(lines))
    cmap = pdf.make_stream(redact._tounicode_cmap(chars))
    descendant = pdf.make_indirect(Dictionary(
        Type=Name("/Font"), Subtype=Name("/CIDFontType2"),
        BaseFont=Name("/SyntheticUnicode"),
        CIDSystemInfo=Dictionary(
            Registry="Adobe", Ordering="Identity", Supplement=0
        ),
        DW=1000,
    ))
    font = pdf.make_indirect(Dictionary(
        Type=Name("/Font"), Subtype=Name("/Type0"),
        BaseFont=Name("/SyntheticUnicode"),
        Encoding=Name("/Identity-H"),
        DescendantFonts=pikepdf.Array([descendant]),
        ToUnicode=cmap,
    ))
    page.Resources = Dictionary(Font=Dictionary(F1=font))
    ops = []
    y = 720
    for line in lines:
        hex_text = "".join(f"{ord(ch):04X}" for ch in line)
        ops.append(
            f"BT /F1 14 Tf 72 {y} Td <{hex_text}> Tj ET"
        )
        y -= 24
    page.Contents = pdf.make_stream("\n".join(ops).encode())
    buf = io.BytesIO()
    pdf.save(buf)
    return buf.getvalue()


def test_blocker_nfkc_haystack_needle_detectors(tmp_path):
    # Unit level: spans map back to original coordinates in both
    # directions, ligatures included.
    assert redact._spans_in_text(
        "x " + _fw("SECRET123") + " y", "SECRET123", True, False
    ) == [(2, 11)]
    assert redact._spans_in_text(
        "x SECRET123 y", _fw("SECRET123"), True, False
    ) == [(2, 11)]
    assert redact._spans_in_text(
        "the \ufb01le token", "file", True, False
    ) == [(4, 7)]
    assert verify_engine.extra_pii_spans(
        _fw("DOB 1990-01-15"), ["dob"]
    ) == [(4, 14, "dob")]
    # Page level: fullwidth token/email/card in the text layer,
    # ASCII query + PII detectors; fullwidth regex pattern
    # against an ASCII reference line.
    data = _unicode_text_pdf([
        _fw("Secret SECRETNFKC123"),
        _fw("Mail john@example.com"),
        _fw("Card 4111 1111 1111 1111"),
        "Ref ZX-98765 keep",
        "Public line",
    ])
    ctx, _ = make_ctx(tmp_path, data, {
        "mode": "preview",
        "targets": [
            {"kind": "text", "query": "SECRETNFKC123"},
            {"kind": "regex", "pattern": _fw("ZX-") + r"\d+"},
            {"kind": "pii", "categories": ["email", "card_number"]},
        ],
        "re_ocr": False,
    })
    result = redact.run(ctx)
    assert result["data"]["redacted_regions"] >= 4
    out = produced_bytes(ctx, result)
    extracted = "\n".join(verify_engine.extract_text_pdfium(out))
    for token in (
        "SECRETNFKC123", "john@example.com", "4111", "ZX-98765",
    ):
        assert token not in extracted
        assert _fw(token) not in extracted
    # Verify level: a fullwidth carrier is residue for an ASCII
    # needle, an ASCII carrier is residue for a fullwidth
    # needle, and a fullwidth email trips the PII detector.
    carrier = _carrier_doc(
        _fw("ENCODEDSECRET42").encode("utf-8"), stream=True
    )
    with pytest.raises(verify_engine.ResidueError):
        verify_engine.verify_output(
            carrier, needles=["ENCODEDSECRET42"], tmp_dir=tmp_path
        )
    carrier_ascii = _carrier_doc(
        b"ENCODEDSECRET42", stream=True
    )
    with pytest.raises(verify_engine.ResidueError):
        verify_engine.verify_output(
            carrier_ascii,
            needles=[_fw("ENCODEDSECRET42")],
            tmp_dir=tmp_path,
        )
    carrier_email = _carrier_doc(
        _fw("john@example.com").encode("utf-8"), stream=True
    )
    with pytest.raises(verify_engine.ResidueError):
        verify_engine.verify_output(
            carrier_email,
            needles=[],
            pii_detector=lambda text: redact._pii_spans(
                text, ["email"], None
            ),
            tmp_dir=tmp_path,
        )


# --- blocker round 2: native image, context visited, Type3,
# --- unicodedata NFKC sets, jamo/kana clusters -------------------
#
# Native image: the page render cannot see a tiny/clipped/
# covered/off-page image, but a copied page carries its pixels
# intact, so render-OCR alone published the secret. Context
# visited: the content scan keyed visited by stream alone, so a
# form first drawn under clean resources masked the same form
# under resources where its names resolve to an image. Type3:
# glyphs are arbitrary content streams, yet a Type3 page with
# extractable text was never OCR-located. NFKC sets: the
# hand-enumerated compatibility ranges missed mathematical
# alphanumerics and thousands of other NFKC-changing characters.
# Clusters: span mapping normalized per base+combining-mark, so
# jamo sequences and halfwidth kana+dakuten never composed.


def _native_image_pdf(draw: bytes, line: str) -> bytes:
    """Public text page + a native image drawn per ``draw``."""
    import pikepdf
    from pikepdf import Dictionary, Name
    from PIL import Image, ImageDraw, ImageFont

    img = Image.new("RGB", (1700, 300), "white")
    draw_img = ImageDraw.Draw(img)
    try:
        font = ImageFont.load_default(size=64)
    except TypeError:
        font = ImageFont.load_default()
    draw_img.text((50, 100), line, fill="black", font=font)
    pdf = pikepdf.new()
    page = _text_page(pdf, ["Public page"])
    stream = pdf.make_stream(img.tobytes())
    stream.Type = Name("/XObject")
    stream.Subtype = Name("/Image")
    stream.Width = 1700
    stream.Height = 300
    stream.ColorSpace = Name("/DeviceRGB")
    stream.BitsPerComponent = 8
    page.Resources.XObject = Dictionary(Im1=stream)
    page.Contents = pdf.make_stream(
        b"BT /F1 14 Tf 72 720 Td (Public page) Tj ET " + draw
    )
    buf = io.BytesIO()
    pdf.save(buf)
    return buf.getvalue()


def test_blocker2_native_image_ocr_burns_whole(tmp_path):
    if models_dir() == Path("/nonexistent-models"):
        pytest.skip("pinned RapidOCR models mount unavailable")
    # Tiny placement: render OCR cannot read the card, and a
    # PII target with no text hit used to copy the native
    # image untouched.
    data = _native_image_pdf(
        b"q 17 0 0 3 72 600 cm /Im1 Do Q",
        "Card 4111 1111 1111 1111",
    )
    ctx, _ = make_ctx(tmp_path, data, {
        "mode": "preview",
        "targets": [{"kind": "pii", "categories": ["card_number"]}],
        "re_ocr": False,
    })
    result = redact.run(ctx)
    assert result["data"]["verification_report"][
        "affected_pages"
    ] == [1]
    out = produced_bytes(ctx, result)
    with __import__("pikepdf").open(io.BytesIO(out)) as pdf:
        image = pdf.pages[0].Resources.XObject.Im1
        # Burned raster, not the 1700x300 native image.
        assert (int(image.Width), int(image.Height)) != (1700, 300)
    # Off-page placement: the token exists only in native
    # pixels; native OCR matches it (previously no-match).
    data = _native_image_pdf(
        b"q 612 0 0 108 0 -200 cm /Im1 Do Q",
        "Secret TOKENNATIVE123",
    )
    ctx2, _ = make_ctx(tmp_path / "b", data, {
        "mode": "preview",
        "targets": [{"kind": "text", "query": "TOKENNATIVE123"}],
        "re_ocr": False,
    })
    result2 = redact.run(ctx2)
    assert result2["data"]["verification_report"][
        "affected_pages"
    ] == [1]
    extracted = "\n".join(
        verify_engine.extract_text_pdfium(
            produced_bytes(ctx2, result2)
        )
    )
    assert "TOKENNATIVE123" not in extracted


def test_blocker2_context_visited_and_type3_scan():
    import pikepdf
    from pikepdf import Array, Dictionary, Name

    def form(pdf, content, resources=None):
        stream = pdf.make_stream(content)
        stream.Type = Name("/XObject")
        stream.Subtype = Name("/Form")
        stream.BBox = Array([0, 0, 612, 792])
        if resources is not None:
            stream.Resources = resources
        return stream

    def image(pdf):
        stream = pdf.make_stream(bytes([255] * 30))
        stream.Type = Name("/XObject")
        stream.Subtype = Name("/Image")
        stream.Width = 10
        stream.Height = 1
        stream.ColorSpace = Name("/DeviceRGB")
        stream.BitsPerComponent = 8
        return stream

    # Same inner form under clean then image resources (and
    # the reverse): both orders must see the image context.
    for content in (b"/FmA Do /FmB Do", b"/FmB Do /FmA Do"):
        pdf = pikepdf.new()
        inner = form(pdf, b"/Im1 Do")
        clean = form(pdf, b"0 0 10 10 re f")
        fm_a = form(pdf, b"/Fm Do", Dictionary(
            XObject=Dictionary(Fm=inner, Im1=clean)
        ))
        fm_b = form(pdf, b"/Fm Do", Dictionary(
            XObject=Dictionary(Fm=inner, Im1=image(pdf))
        ))
        page = pdf.add_blank_page(page_size=(612, 792))
        page.Resources = Dictionary(
            XObject=Dictionary(FmA=fm_a, FmB=fm_b)
        )
        page.Contents = pdf.make_stream(content)
        scan = redact._page_ocr_scan(
            SimpleNamespace(_pdf=pdf), 1, "Public text"
        )
        assert scan["needs_ocr"] is True
        assert len(scan["images"]) == 1
    # Type3 selected alongside extractable text, and a Type3
    # CharProc drawing an image: both need OCR examination.
    for glyph_content, glyph_resources in (
        (b"1000 0 0 0 1000 1000 d1 0 0 1000 1000 re f",
         Dictionary()),
        (b"1000 0 0 0 1000 1000 d1 "
         b"q 1000 0 0 1000 0 0 cm /Im1 Do Q", None),
    ):
        pdf = pikepdf.new()
        if glyph_resources is None:
            glyph_resources = Dictionary(
                XObject=Dictionary(Im1=image(pdf))
            )
        glyph = pdf.make_stream(glyph_content)
        font_t3 = pdf.make_indirect(Dictionary(
            Type=Name("/Font"), Subtype=Name("/Type3"),
            Name=Name("/FT3"),
            FontBBox=Array([0, 0, 1000, 1000]),
            FontMatrix=Array([0.001, 0, 0, 0.001, 0, 0]),
            CharProcs=Dictionary(A=glyph),
            Encoding=Dictionary(
                Type=Name("/Encoding"),
                Differences=Array([65, Name("/A")]),
            ),
            FirstChar=65, LastChar=65, Widths=Array([1000]),
            Resources=glyph_resources,
        ))
        page = pdf.add_blank_page(page_size=(612, 792))
        page.Resources = Dictionary(Font=Dictionary(
            F1=_font(pdf), FT3=font_t3
        ))
        page.Contents = pdf.make_stream(
            b"BT /F1 14 Tf 72 720 Td (Public) Tj ET "
            b"BT /FT3 48 Tf 72 600 Td (A) Tj ET"
        )
        scan = redact._page_ocr_scan(
            SimpleNamespace(_pdf=pdf), 1, "Public A"
        )
        assert scan["type3"] is True
        assert scan["needs_ocr"] is True


def test_blocker2_type3_charproc_image_burns(tmp_path):
    if models_dir() == Path("/nonexistent-models"):
        pytest.skip("pinned RapidOCR models mount unavailable")
    import pikepdf
    from pikepdf import Array, Dictionary, Name
    from PIL import Image, ImageDraw, ImageFont

    img = Image.new("RGB", (1700, 300), "white")
    draw_img = ImageDraw.Draw(img)
    try:
        font = ImageFont.load_default(size=64)
    except TypeError:
        font = ImageFont.load_default()
    draw_img.text(
        (50, 100), "Card 4111 1111 1111 1111",
        fill="black", font=font,
    )
    pdf = pikepdf.new()
    stream = pdf.make_stream(img.tobytes())
    stream.Type = Name("/XObject")
    stream.Subtype = Name("/Image")
    stream.Width = 1700
    stream.Height = 300
    stream.ColorSpace = Name("/DeviceRGB")
    stream.BitsPerComponent = 8
    # Glyph draws the card image tiny; page text is public.
    glyph = pdf.make_stream(
        b"1000 0 0 0 1000 1000 d1 "
        b"q 100 0 0 18 0 0 cm /Im1 Do Q"
    )
    font_t3 = pdf.make_indirect(Dictionary(
        Type=Name("/Font"), Subtype=Name("/Type3"),
        Name=Name("/FT3"),
        FontBBox=Array([0, 0, 1000, 1000]),
        FontMatrix=Array([0.001, 0, 0, 0.001, 0, 0]),
        CharProcs=Dictionary(A=glyph),
        Encoding=Dictionary(
            Type=Name("/Encoding"),
            Differences=Array([65, Name("/A")]),
        ),
        FirstChar=65, LastChar=65, Widths=Array([1000]),
        Resources=Dictionary(XObject=Dictionary(Im1=stream)),
    ))
    page = pdf.add_blank_page(page_size=(612, 792))
    page.Resources = Dictionary(Font=Dictionary(
        F1=_font(pdf), FT3=font_t3
    ))
    page.Contents = pdf.make_stream(
        b"BT /F1 14 Tf 72 720 Td (Public page) Tj ET "
        b"BT /FT3 48 Tf 72 600 Td (A) Tj ET"
    )
    buf = io.BytesIO()
    pdf.save(buf)
    ctx, _ = make_ctx(tmp_path, buf.getvalue(), {
        "mode": "preview",
        "targets": [{"kind": "pii", "categories": ["card_number"]}],
        "re_ocr": False,
    })
    result = redact.run(ctx)
    assert result["data"]["verification_report"][
        "affected_pages"
    ] == [1]


def test_blocker2_unicodedata_nfkc_sets(tmp_path):
    # Mathematical digits/letters, parenthesized CJK, segmented
    # digits: NFKC-changing characters the hand ranges missed.
    math_card = "".join(
        chr(0x1D7CE + int(d)) if d.isdigit() else d
        for d in "4111 1111 1111 1111"
    )
    assert verify_engine.compat_present(math_card)
    assert verify_engine.compat_present("\u32a9")  # parenthesized
    assert verify_engine.compat_present("\U0001fbf0")  # segmented
    assert verify_engine.nfkc("x" * 5000 + math_card).endswith(
        "4111 1111 1111 1111"
    )
    assert redact._spans_in_text(
        "x " + "".join(
            chr(0x1D400 + ord(c) - ord("A")) for c in "SECRET"
        ) + " y",
        "SECRET", True, False,
    ) == [(2, 8)]
    # Plausible runs: a math-digit card inside binary stream
    # bytes is a detector haystack, and direct verify fails.
    runs = verify_engine.plausible_text_runs(
        "\x00\x01" + math_card + "\x02\x03"
    )
    assert any(math_card in run for _off, run in runs)
    carrier = _carrier_doc(math_card.encode("utf-8"), stream=True)
    with pytest.raises(verify_engine.ResidueError):
        verify_engine.verify_output(
            carrier, needles=[],
            pii_detector=lambda text: redact._pii_spans(
                text, ["card_number"], None
            ),
            tmp_dir=tmp_path,
        )


def test_blocker2_jamo_kana_clusters(tmp_path):
    # Jamo sequence vs syllable, both directions, span-mapped
    # to the whole cluster.
    assert redact._spans_in_text(
        "x \u1100\u1161\u11a8 y", "\uac01", True, False
    ) == [(2, 5)]
    assert redact._spans_in_text(
        "x \uac01 y", "\u1100\u1161\u11a8", True, False
    ) == [(2, 3)]
    assert redact._spans_in_text(
        "x \uac00\u11a8 y", "\uac01", True, False
    ) == [(2, 4)]
    assert redact._spans_in_text(
        "x \u3131\u314f y", "\uac00", True, False
    ) == [(2, 4)]
    # Halfwidth kana + halfwidth dakuten, kana + spacing
    # dakuten, kana + combining dakuten.
    assert redact._spans_in_text(
        "x \uff76\uff9e y", "\u30ac", True, False
    ) == [(2, 4)]
    assert redact._spans_in_text(
        "x \u304b\u309b y", "\u304c", True, False
    ) == [(2, 4)]
    assert redact._spans_in_text(
        "x \u304b\u3099 y", "\u304c", True, False
    ) == [(2, 4)]
    # Page level: a jamo-spelled token located by its syllable
    # spelling.
    jamo_token = "\u1107\u1175\u1106\u1175\u11af"
    data = _unicode_text_pdf([
        "Secret " + jamo_token,
        "Public line",
    ])
    ctx, _ = make_ctx(tmp_path, data, {
        "mode": "preview",
        "targets": [{"kind": "text", "query": "\ube44\ubc00"}],
        "re_ocr": False,
    })
    result = redact.run(ctx)
    assert result["data"]["verification_report"][
        "affected_pages"
    ] == [1]
    extracted = "\n".join(verify_engine.extract_text_pdfium(
        produced_bytes(ctx, result)
    ))
    assert jamo_token not in extracted
    assert "\ube44\ubc00" not in extracted


# --- blocker round 3: direct fingerprint, unresolved burn,
# --- verified exemption, tiled native OCR, id caches,
# --- NFKC composition/triplet -----------------------------------
#
# Direct fingerprint: the (category, name, entry-type)
# fingerprint collided a direct Type1 font dict with a direct
# Type3 font dict (and direct ExtGState SMask groups), so a
# form first drawn under clean direct resources masked the
# same form under image-bearing ones. Unresolved: a clean
# render/native OCR copied a page whose content scan could
# not resolve a carrier. Exemption: line-text equality let a
# tiny native image survive when the render matched a
# duplicate line elsewhere. Tile: one OCR pass over a large
# native image is candidate-capped. Id cache: native OCR
# lines cached by wrapper id() outlived the wrapper. NFKC:
# greedy pairwise clusters split before a character
# decomposing to a combining mark; triplet dominance dropped
# padded secrets whole; plausible runs broke at Hangul/jamo/
# halfwidth-kana/combining marks.


def test_blocker3_direct_resources_fingerprint():
    import pikepdf
    from pikepdf import Array, Dictionary, Name

    def form(pdf, content, resources=None):
        stream = pdf.make_stream(content)
        stream.Type = Name("/XObject")
        stream.Subtype = Name("/Form")
        stream.BBox = Array([0, 0, 612, 792])
        if resources is not None:
            stream.Resources = resources
        return stream

    def image(pdf):
        stream = pdf.make_stream(bytes([255] * 30))
        stream.Type = Name("/XObject")
        stream.Subtype = Name("/Image")
        stream.Width = 10
        stream.Height = 1
        stream.ColorSpace = Name("/DeviceRGB")
        stream.BitsPerComponent = 8
        return stream

    # Direct Font dicts: Type1 vs Type3 (CharProc image).
    for content in (b"/FmA Do /FmB Do", b"/FmB Do /FmA Do"):
        pdf = pikepdf.new()
        glyph = pdf.make_stream(
            b"1000 0 0 0 1000 1000 d1 "
            b"q 1000 0 0 1000 0 0 cm /Im1 Do Q"
        )
        type3 = Dictionary(
            Type=Name("/Font"), Subtype=Name("/Type3"),
            Name=Name("/FT3"),
            FontBBox=Array([0, 0, 1000, 1000]),
            FontMatrix=Array([0.001, 0, 0, 0.001, 0, 0]),
            CharProcs=Dictionary(A=glyph),
            Encoding=Dictionary(
                Type=Name("/Encoding"),
                Differences=Array([65, Name("/A")]),
            ),
            FirstChar=65, LastChar=65, Widths=Array([1000]),
            Resources=Dictionary(
                XObject=Dictionary(Im1=image(pdf))
            ),
        )
        plain = Dictionary(
            Type=Name("/Font"), Subtype=Name("/Type1"),
            BaseFont=Name("/Helvetica"),
        )
        inner = form(pdf, b"BT /F1 48 Tf 0 0 Td (A) Tj ET")
        fm_a = form(pdf, b"/Fm Do", Dictionary(
            XObject=Dictionary(Fm=inner),
            Font=Dictionary(F1=plain),
        ))
        fm_b = form(pdf, b"/Fm Do", Dictionary(
            XObject=Dictionary(Fm=inner),
            Font=Dictionary(F1=type3),
        ))
        assert redact._resources_fingerprint(
            fm_a.Resources
        ) != redact._resources_fingerprint(fm_b.Resources)
        page = pdf.add_blank_page(page_size=(612, 792))
        page.Resources = Dictionary(
            XObject=Dictionary(FmA=fm_a, FmB=fm_b)
        )
        page.Contents = pdf.make_stream(content)
        scan = redact._page_ocr_scan(
            SimpleNamespace(_pdf=pdf), 1, "Public"
        )
        assert scan["needs_ocr"] is True
        assert scan["type3"] is True
        assert len(scan["images"]) == 1
    # Direct ExtGState dicts: SMask group clean vs image.
    for content in (b"/FmA Do /FmB Do", b"/FmB Do /FmA Do"):
        pdf = pikepdf.new()
        clean = form(pdf, b"0 0 10 10 re f")
        img_form = form(
            pdf, b"/Im1 Do",
            Dictionary(XObject=Dictionary(Im1=image(pdf))),
        )
        inner = form(pdf, b"/GS1 gs 0 0 10 10 re f")

        def gs(group):
            return Dictionary(SMask=Dictionary(
                S=Name("/Luminosity"), G=group,
            ))

        fm_a = form(pdf, b"/Fm Do", Dictionary(
            XObject=Dictionary(Fm=inner),
            ExtGState=Dictionary(GS1=gs(clean)),
        ))
        fm_b = form(pdf, b"/Fm Do", Dictionary(
            XObject=Dictionary(Fm=inner),
            ExtGState=Dictionary(GS1=gs(img_form)),
        ))
        page = pdf.add_blank_page(page_size=(612, 792))
        page.Resources = Dictionary(
            XObject=Dictionary(FmA=fm_a, FmB=fm_b)
        )
        page.Contents = pdf.make_stream(content)
        scan = redact._page_ocr_scan(
            SimpleNamespace(_pdf=pdf), 1, "Public"
        )
        assert scan["needs_ocr"] is True
        assert len(scan["images"]) == 1


def test_blocker3_unresolved_burns_whole(tmp_path):
    if models_dir() == Path("/nonexistent-models"):
        pytest.skip("pinned RapidOCR models mount unavailable")
    import pikepdf

    pdf = pikepdf.new()
    page = _text_page(pdf, ["Public page"])
    page.Contents = pdf.make_stream(
        b"BT /F1 14 Tf 72 720 Td (Public page) Tj ET "
        b"/Missing Do"
    )
    _text_page(pdf, ["Secret TOKENUNRESOLVED1"])
    buf = io.BytesIO()
    pdf.save(buf)
    data = buf.getvalue()
    # Clean render OCR does not prove the unresolved page
    # clean: it burns whole alongside the matched page.
    ctx, _ = make_ctx(tmp_path, data, {
        "mode": "preview",
        "targets": [{"kind": "text", "query": "TOKENUNRESOLVED1"}],
        "re_ocr": False,
    })
    result = redact.run(ctx)
    assert result["data"]["verification_report"][
        "affected_pages"
    ] == [1, 2]
    out = produced_bytes(ctx, result)
    with pikepdf.open(io.BytesIO(out)) as out_pdf:
        image = out_pdf.pages[0].Resources.XObject.Im1
        assert set(image.read_bytes()) == {0}
    # A pages restriction excluding the unresolved page fails.
    ctx2, _ = make_ctx(tmp_path / "b", data, {
        "mode": "preview",
        "targets": [{
            "kind": "text", "query": "TOKENUNRESOLVED1",
            "pages": "2",
        }],
        "re_ocr": False,
    })
    assert error_code_of(lambda: redact.run(ctx2)) == (
        "redaction_residue"
    )


def test_blocker3_exemption_requires_placement(tmp_path):
    if models_dir() == Path("/nonexistent-models"):
        pytest.skip("pinned RapidOCR models mount unavailable")
    import pikepdf
    from pikepdf import Dictionary, Name
    from PIL import Image, ImageDraw, ImageFont

    # Born-digital card line (render OCR matches and burns it)
    # plus the same card as a tiny native image in a corner.
    # Line-text equality used to exempt the native match; the
    # tiny placement is outside the burn, so the page must
    # burn whole.
    img = Image.new("RGB", (1700, 300), "white")
    draw_img = ImageDraw.Draw(img)
    try:
        font = ImageFont.load_default(size=64)
    except TypeError:
        font = ImageFont.load_default()
    draw_img.text(
        (50, 100), "Card 4111 1111 1111 1111",
        fill="black", font=font,
    )
    pdf = pikepdf.new()
    page = _text_page(pdf, [
        "Card 4111 1111 1111 1111", "Public page",
    ])
    stream = pdf.make_stream(img.tobytes())
    stream.Type = Name("/XObject")
    stream.Subtype = Name("/Image")
    stream.Width = 1700
    stream.Height = 300
    stream.ColorSpace = Name("/DeviceRGB")
    stream.BitsPerComponent = 8
    page.Resources.XObject = Dictionary(Im1=stream)
    page.Contents = pdf.make_stream(
        b"BT /F1 14 Tf 72 720 Td 22 TL "
        b"(Card 4111 1111 1111 1111) Tj T* (Public page) Tj ET "
        b"q 85 0 0 15 72 72 cm /Im1 Do Q"
    )
    buf = io.BytesIO()
    pdf.save(buf)
    ctx, _ = make_ctx(tmp_path, buf.getvalue(), {
        "mode": "preview",
        "targets": [{"kind": "pii", "categories": ["card_number"]}],
        "re_ocr": False,
    })
    result = redact.run(ctx)
    out = produced_bytes(ctx, result)
    with pikepdf.open(io.BytesIO(out)) as out_pdf:
        image = out_pdf.pages[0].Resources.XObject.Im1
        assert set(image.read_bytes()) == {0}


def test_blocker3_native_ocr_tiles(tmp_path):
    from PIL import Image

    calls = []

    class FakeModule:
        @staticmethod
        def ocr_image(engine, image, page=1):
            calls.append(image.size)
            return [{
                "text": "TOKEN", "score": 0.9, "page": page,
                "bbox": [100.0, 100.0, 200.0, 120.0],
            }]

    image = Image.new("RGB", (4000, 3000), "white")
    lines = redact._ocr_native_image(
        FakeModule, object(), image, 1
    )
    assert calls
    assert all(
        width <= redact._NATIVE_TILE
        and height <= redact._NATIVE_TILE
        for width, height in calls
    )
    assert len(calls) == (
        len(redact._tile_starts(4000))
        * len(redact._tile_starts(3000))
    )
    # Tile-local bboxes are offset into native coordinates,
    # including the end-anchored last tile.
    assert max(line["bbox"][0] for line in lines) == (
        4000 - redact._NATIVE_TILE + 100
    )
    assert max(line["bbox"][1] for line in lines) == (
        3000 - redact._NATIVE_TILE + 100
    )
    # Small images keep the single-pass path.
    calls.clear()
    redact._ocr_native_image(
        FakeModule, object(),
        Image.new("RGB", (1700, 2200), "white"), 1,
    )
    assert calls == [(1700, 2200)]


def test_blocker3_large_native_image_burns(tmp_path):
    if models_dir() == Path("/nonexistent-models"):
        pytest.skip("pinned RapidOCR models mount unavailable")
    import pikepdf
    from pikepdf import Dictionary, Name
    from PIL import Image, ImageDraw, ImageFont

    img = Image.new("RGB", (3400, 2400), "white")
    draw_img = ImageDraw.Draw(img)
    try:
        font = ImageFont.load_default(size=96)
    except TypeError:
        font = ImageFont.load_default()
    draw_img.text(
        (2200, 2100), "Card 4111 1111 1111 1111",
        fill="black", font=font,
    )
    pdf = pikepdf.new()
    page = _text_page(pdf, ["Public page"])
    stream = pdf.make_stream(img.tobytes())
    stream.Type = Name("/XObject")
    stream.Subtype = Name("/Image")
    stream.Width = 3400
    stream.Height = 2400
    stream.ColorSpace = Name("/DeviceRGB")
    stream.BitsPerComponent = 8
    page.Resources.XObject = Dictionary(Im1=stream)
    page.Contents = pdf.make_stream(
        b"BT /F1 14 Tf 72 720 Td (Public page) Tj ET "
        b"q 34 0 0 24 72 600 cm /Im1 Do Q"
    )
    buf = io.BytesIO()
    pdf.save(buf)
    ctx, _ = make_ctx(tmp_path, buf.getvalue(), {
        "mode": "preview",
        "targets": [{"kind": "pii", "categories": ["card_number"]}],
        "re_ocr": False,
    })
    result = redact.run(ctx)
    assert result["data"]["verification_report"][
        "affected_pages"
    ] == [1]
    out = produced_bytes(ctx, result)
    with pikepdf.open(io.BytesIO(out)) as out_pdf:
        image = out_pdf.pages[0].Resources.XObject.Im1
        assert set(image.read_bytes()) == {0}


def test_blocker3_inline_images_cached_by_pixels(tmp_path):
    if models_dir() == Path("/nonexistent-models"):
        pytest.skip("pinned RapidOCR models mount unavailable")
    import pikepdf
    from PIL import Image, ImageDraw, ImageFont

    def inline_page(pdf, line):
        img = Image.new("RGB", (1700, 300), "white")
        draw_img = ImageDraw.Draw(img)
        try:
            font = ImageFont.load_default(size=64)
        except TypeError:
            font = ImageFont.load_default()
        draw_img.text((50, 100), line, fill="black", font=font)
        page = _text_page(pdf, ["Public page"])
        page.Contents = pdf.make_stream(
            b"BT /F1 14 Tf 72 720 Td (Public page) Tj ET "
            b"q 85 0 0 15 72 600 cm "
            b"BI /W 1700 /H 300 /CS /RGB /BPC 8 ID "
            + img.tobytes() + b" EI Q"
        )
        return page

    pdf = pikepdf.new()
    inline_page(pdf, "Public inline line")
    inline_page(pdf, "Card 4111 1111 1111 1111")
    buf = io.BytesIO()
    pdf.save(buf)
    ctx, _ = make_ctx(tmp_path, buf.getvalue(), {
        "mode": "preview",
        "targets": [{"kind": "pii", "categories": ["card_number"]}],
        "re_ocr": False,
    })
    result = redact.run(ctx)
    # Only the card page burns; the clean inline page is not
    # served the card page's cached lines or vice versa.
    assert result["data"]["verification_report"][
        "affected_pages"
    ] == [2]


def test_blocker3_deferred_direct_category_union():
    from pikepdf import Dictionary, Name

    def font_dict():
        return Dictionary(
            Type=Name("/Font"), Subtype=Name("/Type1"),
            BaseFont=Name("/Helvetica"),
        )

    resources = Dictionary(Font=Dictionary(
        F1=font_dict(), F2=font_dict(), F3=font_dict(),
    ))
    walk = redact._CopiedPageWalk(mutate=True)
    walk._visit_resources(resources, {"Font": {"/F1"}}, None)
    walk._visit_resources(resources, {"Font": {"/F2"}}, None)
    walk.finish()
    assert set(resources.Font.keys()) == {"/F1", "/F2"}


def test_blocker3_nfkc_composition_and_triplet(tmp_path):
    import unicodedata

    # Character decomposing to a combining mark between a
    # starter and a combining mark: whole-string NFKC
    # composes starter+mark; the mapped form must too.
    text = "a\uff9e\u0300"
    folded, starts, ends = verify_engine.nfkc_with_map(text)
    assert folded == unicodedata.normalize("NFKC", text)
    assert redact._spans_in_text(
        "x " + text + " y", "\u00e0\u3099", True, False
    ) == [(2, 5)]
    # Long combining sequence past the old 64-char cap.
    long_text = "e" + "\u0327" * 65 + "\u0301"
    assert verify_engine.nfkc_with_map(long_text)[0] == (
        unicodedata.normalize("NFKC", long_text)
    )
    # Plausible runs: composition participants are runs.
    for sample in (
        "\uac00\ub098\ub2e4\ub77c",
        "\u1100\u1161\u1102\u1161",
        "\uff76\uff9e\uff77\uff9e",
        "cafe\u0301secret",
    ):
        runs = verify_engine.plausible_text_runs(
            "\x00" + sample + "\x01"
        )
        assert any(sample in run for _off, run in runs), sample
    # Triplet dominance: repeat-group padding does not drop
    # the padded value; a pure triplet run salvages nothing.
    padded_card = "X" * 40 + "4111111111111111" + "Y" * 40
    runs = verify_engine.plausible_text_runs(
        "\x00" + padded_card + "\x01"
    )
    assert any(
        "4111111111111111" in run for _off, run in runs
    )
    padded_text = "X" * 40 + " SECRET TOKEN123 " + "Y" * 40
    runs = verify_engine.plausible_text_runs(
        "\x00" + padded_text + "\x01"
    )
    assert any("SECRET TOKEN123" in run for _off, run in runs)
    assert verify_engine.plausible_text_runs(
        "\x00" + "000111222333444555" + "\x01"
    ) == []
    # Padded card in a binary stream is detector residue.
    carrier = _carrier_doc(
        ("\x00\x01" + padded_card + "\x02\x03").encode("latin-1"),
        stream=True,
    )
    with pytest.raises(verify_engine.ResidueError):
        verify_engine.verify_output(
            carrier, needles=[],
            pii_detector=lambda text: redact._pii_spans(
                text, ["card_number"], None
            ),
            tmp_dir=tmp_path,
        )
    # Whole-token triplet carriers still decode.
    decoded, changed = verify_engine._reversed_decode(
        "AAABBBCCCDDD"
    )
    assert changed and decoded == "DDDCCCBBBAAA"


# --- blocker round 4: fingerprint cache/deadline, CharProcs
# --- any font, category-scoped pruning, Contents array
# --- state, tile offset/fragment, image cap early, triplet
# --- caps fail closed ---------------------------------------
#
# Fingerprint: recomputed per nested draw with no deadline
# check. CharProcs: only /Type3 fonts were scanned, so a
# subtype-spoofed font copied CharProc image pixels.
# Pruning: referenced names were a union across categories,
# so a selected font /F1 kept an unreferenced XObject /F1.
# Contents: graphics state reset per array element, recording
# identity placements. Tile: boundary fragments were kept as
# lines (and could beat the whole line in dedupe). Image
# cap: distinct images accumulated unbounded before the cap
# check, and pixel accounting happened after decode. Triplet:
# salvage caps (64k run, 8 layers, 1MB salvaged) silently
# dropped padded secrets.


def test_blocker4_fingerprint_cache_and_deadline():
    import pikepdf
    from pikepdf import Array, Dictionary, Name

    pdf = pikepdf.new()
    page = pdf.add_blank_page(page_size=(612, 792))
    image = pdf.make_stream(bytes([200]) * 300)
    image.Type = Name("/XObject")
    image.Subtype = Name("/Image")
    image.Width = 10
    image.Height = 10
    image.ColorSpace = Name("/DeviceRGB")
    image.BitsPerComponent = 8
    form = pdf.make_stream(b"q 10 0 0 10 0 0 cm /Im1 Do Q")
    form.Type = Name("/XObject")
    form.Subtype = Name("/Form")
    form.BBox = Array([0, 0, 10, 10])
    resources = Dictionary(
        Font=Dictionary(**{
            f"F{i}": Dictionary(
                Type=Name("/Font"), Subtype=Name("/Type1"),
                BaseFont=Name("/Helvetica"),
            ) for i in range(400)
        }),
        XObject=Dictionary(Im1=image, Fm1=form),
    )
    page.Resources = resources
    page.Contents = pdf.make_stream(b"/Fm1 Do " * 200)

    calls = []
    original = redact._object_fingerprint

    def counting(value, budget, depth=0, deadline=None):
        if depth == 0:
            calls.append(1)
        return original(value, budget, depth, deadline)

    redact._object_fingerprint = counting
    try:
        scan = redact._page_ocr_scan(
            SimpleNamespace(_pdf=pdf), 1, "Public"
        )
    finally:
        redact._object_fingerprint = original
    assert len(scan["images"]) == 1
    # One fingerprint for the shared direct resources dict,
    # not one per draw.
    assert len(calls) == 1

    # Deadline is checked inside the scan/fingerprint and a
    # timeout propagates instead of becoming a sentinel.
    class Timeout(Exception):
        error_code = "timeout"

    class ExpiredDeadline:
        def check(self):
            raise Timeout()

    with pytest.raises(Timeout):
        redact._page_ocr_scan(
            SimpleNamespace(_pdf=pdf), 1, "Public",
            ExpiredDeadline(),
        )
    with pytest.raises(Timeout):
        redact._resources_fingerprint(
            resources, {}, ExpiredDeadline()
        )


def test_blocker4_charprocs_any_font():
    import pikepdf
    from pikepdf import Dictionary, Name

    for subtype in ("/Type1", "/TrueType", "/Type0", None):
        pdf = pikepdf.new()
        page = pdf.add_blank_page(page_size=(612, 792))
        image = pdf.make_stream(bytes([200]) * 300)
        image.Type = Name("/XObject")
        image.Subtype = Name("/Image")
        image.Width = 10
        image.Height = 10
        image.ColorSpace = Name("/DeviceRGB")
        image.BitsPerComponent = 8
        glyph = pdf.make_stream(
            b"q 10 0 0 10 0 0 cm /Im1 Do Q"
        )
        font = Dictionary(
            Type=Name("/Font"), BaseFont=Name("/Helvetica"),
            CharProcs=Dictionary(A=glyph),
        )
        if subtype is not None:
            font.Subtype = Name(subtype)
        page.Resources = Dictionary(
            Font=Dictionary(F1=pdf.make_indirect(font)),
            XObject=Dictionary(Im1=image),
        )
        page.Contents = pdf.make_stream(
            b"BT /F1 14 Tf 72 720 Td (Public) Tj ET"
        )
        scan = redact._page_ocr_scan(
            SimpleNamespace(_pdf=pdf), 1, "Public"
        )
        assert scan["needs_ocr"] is True, subtype
        assert scan["type3"] is True, subtype
        assert len(scan["images"]) == 1, subtype
    # Descendant font carrying CharProcs.
    pdf = pikepdf.new()
    page = pdf.add_blank_page(page_size=(612, 792))
    image = pdf.make_stream(bytes([200]) * 300)
    image.Type = Name("/XObject")
    image.Subtype = Name("/Image")
    image.Width = 10
    image.Height = 10
    image.ColorSpace = Name("/DeviceRGB")
    image.BitsPerComponent = 8
    glyph = pdf.make_stream(b"q 10 0 0 10 0 0 cm /Im1 Do Q")
    descendant = Dictionary(
        Type=Name("/Font"), Subtype=Name("/CIDFontType2"),
        BaseFont=Name("/Helvetica"),
        CharProcs=Dictionary(A=glyph),
    )
    font = Dictionary(
        Type=Name("/Font"), Subtype=Name("/Type0"),
        BaseFont=Name("/Helvetica"),
        DescendantFonts=pikepdf.Array([descendant]),
    )
    page.Resources = Dictionary(
        Font=Dictionary(F1=pdf.make_indirect(font)),
        XObject=Dictionary(Im1=image),
    )
    page.Contents = pdf.make_stream(
        b"BT /F1 14 Tf 72 720 Td (Public) Tj ET"
    )
    scan = redact._page_ocr_scan(
        SimpleNamespace(_pdf=pdf), 1, "Public"
    )
    assert scan["type3"] is True
    assert len(scan["images"]) == 1


def test_blocker4_category_scoped_pruning():
    import pikepdf
    from pikepdf import Dictionary, Name

    def image(pdf):
        stream = pdf.make_stream(bytes([200]) * 300)
        stream.Type = Name("/XObject")
        stream.Subtype = Name("/Image")
        stream.Width = 10
        stream.Height = 10
        stream.ColorSpace = Name("/DeviceRGB")
        stream.BitsPerComponent = 8
        return stream

    # Same name, different categories: selecting font /F1
    # must not keep the unreferenced XObject /F1; drawing
    # XObject /Im1 must not keep the unreferenced font /Im1.
    pdf = pikepdf.new()
    page = pdf.add_blank_page(page_size=(612, 792))
    page.Resources = Dictionary(
        Font=Dictionary(
            F1=_font(pdf),
            Im1=Dictionary(
                Type=Name("/Font"), Subtype=Name("/Type1"),
                BaseFont=Name("/Courier"),
            ),
        ),
        XObject=Dictionary(F1=image(pdf), Im1=image(pdf)),
    )
    page.Contents = pdf.make_stream(
        b"BT /F1 14 Tf 72 720 Td (Public) Tj ET "
        b"q 10 0 0 10 72 72 cm /Im1 Do Q"
    )
    redact._scan_copied_page(page, mutate=True)
    assert set(page.Resources.Font.keys()) == {"/F1"}
    assert set(page.Resources.XObject.keys()) == {"/Im1"}

    # Same dict object serving two categories: slots are
    # category-scoped and pruning unions them once, so the
    # referenced font survives and the unreferenced entry
    # is pruned (not intersection-pruned away).
    pdf = pikepdf.new()
    page = pdf.add_blank_page(page_size=(612, 792))
    shared = Dictionary(
        F1=_font(pdf), Secret=image(pdf),
    )
    page.Resources = Dictionary(Font=shared, XObject=shared)
    page.Contents = pdf.make_stream(
        b"BT /F1 14 Tf 72 720 Td (Public) Tj ET"
    )
    redact._scan_copied_page(page, mutate=True)
    assert set(page.Resources.Font.keys()) == {"/F1"}

    # Entry-referenced ColorSpace (no content operator names
    # it) survives in its own category.
    pdf = pikepdf.new()
    page = pdf.add_blank_page(page_size=(612, 792))
    img = image(pdf)
    img.ColorSpace = Name("/Cs1")
    page.Resources = Dictionary(
        Font=Dictionary(F1=_font(pdf)),
        XObject=Dictionary(Im1=img),
        ColorSpace=Dictionary(
            Cs1=pikepdf.Array([
                Name("/ICCBased"),
                pdf.make_stream(b"profile"),
            ]),
            CsSecret=pikepdf.Array([
                Name("/ICCBased"),
                pdf.make_stream(b"secret-profile"),
            ]),
        ),
    )
    page.Contents = pdf.make_stream(
        b"BT /F1 14 Tf 72 720 Td (Public) Tj ET "
        b"q 10 0 0 10 72 72 cm /Im1 Do Q"
    )
    redact._scan_copied_page(page, mutate=True)
    assert set(page.Resources.ColorSpace.keys()) == {"/Cs1"}


def test_blocker4_contents_array_state():
    import pikepdf
    from pikepdf import Array, Dictionary, Name

    pdf = pikepdf.new()
    page = pdf.add_blank_page(page_size=(612, 792))
    image = pdf.make_stream(bytes([200]) * 300)
    image.Type = Name("/XObject")
    image.Subtype = Name("/Image")
    image.Width = 10
    image.Height = 10
    image.ColorSpace = Name("/DeviceRGB")
    image.BitsPerComponent = 8
    page.Resources = Dictionary(
        Font=Dictionary(F1=_font(pdf)),
        XObject=Dictionary(Im1=image),
    )
    # q + tiny cm in element 1, Do + Q in element 2: the
    # placement is the tiny matrix, and the array balances.
    page.Contents = Array([
        pdf.make_stream(b"q 0.01 0 0 0.01 72 72 cm"),
        pdf.make_stream(
            b"/Im1 Do Q BT /F1 14 Tf (Public) Tj ET"
        ),
    ])
    scan = redact._page_ocr_scan(
        SimpleNamespace(_pdf=pdf), 1, "Public"
    )
    assert scan["unresolved"] is False
    placements = [
        placement
        for values in scan["placements"].values()
        for placement in values
    ]
    assert placements == [(0.01, 0.0, 0.0, 0.01, 72.0, 72.0)]


def test_blocker4_tile_fragment_and_offset():
    from PIL import Image

    # Whole line in the strip pass, fragments in tiles: the
    # strip line wins and fragments are dropped. The fake
    # reads the drawn line's visible bbox in each tile/strip,
    # returning fragment text when the tile clips it.
    class StripModule:
        @staticmethod
        def ocr_image(engine, image, page=1):
            bbox = image.convert("L").point(
                lambda value: 255 if value < 128 else 0
            ).getbbox()
            if bbox is None:
                return []
            whole = (bbox[2] - bbox[0]) >= 1000
            return [{
                "text": (
                    "Card 4111 1111 1111 1111"
                    if whole else "4111 1111"
                ),
                "score": 0.9 if whole else 0.95,
                "page": page,
                "bbox": [float(value) for value in bbox],
            }]

    from PIL import ImageDraw

    native = Image.new("RGB", (4000, 3000), "white")
    ImageDraw.Draw(native).rectangle(
        [1000, 100, 1999, 139], fill="black"
    )
    lines = redact._ocr_native_image(
        StripModule, object(), native, 1,
    )
    assert any(
        line["text"] == "Card 4111 1111 1111 1111"
        and line["bbox"] == [1000.0, 100.0, 2000.0, 140.0]
        for line in lines
    )
    assert not any(
        line["text"] == "4111 1111" for line in lines
    )

    # Fragment in every tile and strip (clipped in both
    # axes past the strips): fail closed.
    class FragmentModule:
        @staticmethod
        def ocr_image(engine, image, page=1):
            return [{
                "text": "4111 1111 1111", "score": 0.9,
                "page": page,
                "bbox": [
                    0.0, 0.0,
                    float(image.size[0]),
                    float(image.size[1]),
                ],
            }]

    with pytest.raises(ValueError):
        redact._ocr_native_image(
            FragmentModule, object(),
            Image.new("RGB", (4000, 3000), "white"), 1,
        )


def test_blocker4_image_cap_early():
    import pikepdf
    from pikepdf import Dictionary, Name

    pdf = pikepdf.new()
    page = pdf.add_blank_page(page_size=(612, 792))
    xobjects = {}
    for i in range(500):
        stream = pdf.make_stream(bytes([200]) * 300)
        stream.Type = Name("/XObject")
        stream.Subtype = Name("/Image")
        stream.Width = 10
        stream.Height = 10
        stream.ColorSpace = Name("/DeviceRGB")
        stream.BitsPerComponent = 8
        xobjects[f"Im{i}"] = stream
    page.Resources = Dictionary(XObject=Dictionary(**xobjects))
    page.Contents = pdf.make_stream(b" ".join(
        f"/Im{i} Do".encode() for i in range(500)
    ))
    scan = redact._page_ocr_scan(
        SimpleNamespace(_pdf=pdf), 1, "Public"
    )
    assert scan["image_cap"] is True
    assert len(scan["images"]) == (
        redact._MAX_NATIVE_IMAGES_PER_PAGE
    )
    # Header dims are read without decoding.
    assert redact._native_image_dims(
        xobjects["Im0"]
    ) == (10, 10)


def test_blocker4_triplet_caps_fail_closed(tmp_path):
    card = "4111111111111111"
    # Alternating padding past the old 8-layer strip cap.
    layers = "".join(chr(65 + i) * 30 for i in range(12))
    padded = layers + card + layers[::-1]
    runs, truncated = verify_engine.plausible_text_runs_status(
        "\x00" + padded + "\x01"
    )
    assert truncated is False
    assert any(card in run for _off, run in runs)
    # Run past the 64k salvage cap: truncation, not silence.
    big = "X" * 70000 + card + "Y" * 70000
    runs, truncated = verify_engine.plausible_text_runs_status(
        "\x00" + big + "\x01"
    )
    assert truncated is True
    # PII spans over a large truncated haystack fail closed
    # with a whole-text span.
    spans = redact._pii_spans(
        "\x00" + big + "\x01", ["card_number"], None
    )
    assert spans and spans[0][0] == 0
    # A padded card past the cap in a binary stream is
    # detector residue in verification.
    carrier = _carrier_doc(
        ("\x00\x01" + big + "\x02\x03").encode("latin-1"),
        stream=True,
    )
    with pytest.raises(verify_engine.ResidueError):
        verify_engine.verify_output(
            carrier, needles=[],
            pii_detector=lambda text: redact._pii_spans(
                text, ["card_number"], None
            ),
            tmp_dir=tmp_path,
        )


# --- blocker round 5: triplet salvage any run/threshold 1,
# --- CharProcs resources per node + non-Type3 strip, tile
# --- fragment proof/dedupe, inline CS attribution, deadline
# --- caps -----------------------------------------------------
#
# Triplet: salvage waited for triplet dominance and the PII
# padded trigger waited for 21 repeats, so short/diluted
# repeat padding around a card or encoded carrier copied.
# CharProcs: glyphs from every descendant node were scanned
# under the first Resources in the tree, and a non-Type3
# font Resources dict was keep-all visited into the copy.
# Tile: a short edge fragment was assumed whole in the
# neighbouring tile, and substring+row-overlap dedupe dropped
# fragments as duplicates of different lines. Inline CS:
# array-form colour spaces were not attributed, so the base
# entry was pruned. Deadline: graph/verify/copied-page walks
# and several caps ran with no deadline check at all.


def test_blocker5_triplet_salvage_any_run():
    import base64

    card = "4111111111111111"
    for pad in (1, 2, 3, 10):
        padded = "X" * pad + card + "Y" * pad
        spans = redact._pii_spans(
            padded, ["card_number"], None
        )
        assert spans == [(pad, pad + len(card), "card_number")], pad
    diluted = (
        "Public text here " * 20 + "XX" + card + "YY"
        + " more public " * 20
    )
    assert redact._pii_spans(
        diluted, ["card_number"], None
    )
    # A numeric token is not padding: stripping its digit
    # repeat group must not manufacture a phone boundary.
    assert redact._pii_spans(
        "q 612.0000792.0000 cm", ["phone"], None
    ) == []
    encoded = base64.b64encode(
        b"SECRETTOKEN123456"
    ).decode()
    for pad in (2, 10):
        padded = "X" * pad + encoded + "Y" * pad
        for text in (padded, "public " + padded + " text"):
            variants, truncated = (
                verify_engine._decoded_runs_status(text)
            )
            assert any(
                "SECRETTOKEN123456" in variant
                for variant in variants
            ), (pad, text)
    # Pure triplet pixels still salvage nothing.
    assert verify_engine.plausible_text_runs(
        "\x00" + "000111222333444555" + "\x01"
    ) == []


def test_blocker5_charprocs_per_node_and_non_type3_strip():
    import pikepdf
    from pikepdf import Array, Dictionary, Name

    def image(pdf):
        stream = pdf.make_stream(bytes([200]) * 300)
        stream.Type = Name("/XObject")
        stream.Subtype = Name("/Image")
        stream.Width = 10
        stream.Height = 10
        stream.ColorSpace = Name("/DeviceRGB")
        stream.BitsPerComponent = 8
        return stream

    # Descendant glyph resolves against descendant Resources,
    # not the parent clean Resources.
    pdf = pikepdf.new()
    page = pdf.add_blank_page(page_size=(612, 792))
    clean, secret = image(pdf), image(pdf)
    glyph = pdf.make_stream(b"q 10 0 0 10 0 0 cm /Im1 Do Q")
    descendant = Dictionary(
        Type=Name("/Font"), Subtype=Name("/CIDFontType2"),
        BaseFont=Name("/Helvetica"),
        CharProcs=Dictionary(A=glyph),
        Resources=Dictionary(XObject=Dictionary(Im1=secret)),
    )
    font = Dictionary(
        Type=Name("/Font"), Subtype=Name("/Type0"),
        BaseFont=Name("/Helvetica"),
        DescendantFonts=Array([descendant]),
        Resources=Dictionary(XObject=Dictionary(Im1=clean)),
    )
    page.Resources = Dictionary(
        Font=Dictionary(F1=pdf.make_indirect(font)),
        XObject=Dictionary(Im1=clean),
    )
    page.Contents = pdf.make_stream(
        b"BT /F1 14 Tf (Public) Tj ET"
    )
    scan = redact._page_ocr_scan(
        SimpleNamespace(_pdf=pdf), 1, "Public"
    )
    assert [im.objgen for im in scan["images"]] == [
        secret.objgen
    ]
    # Non-Type3 CharProcs/Resources strip from the copy at
    # every node; an unreferenced image there does not copy.
    redact._scan_copied_page(page, mutate=True)
    copied_font = page.Resources["/Font"]["/F1"]
    copied_desc = copied_font["/DescendantFonts"][0]
    assert "/Resources" not in copied_font
    assert "/CharProcs" not in copied_desc
    assert "/Resources" not in copied_desc
    pdf = pikepdf.new()
    page = pdf.add_blank_page(page_size=(612, 792))
    font = Dictionary(
        Type=Name("/Font"), Subtype=Name("/Type1"),
        BaseFont=Name("/Helvetica"),
        Resources=Dictionary(
            XObject=Dictionary(ImSecret=image(pdf))
        ),
    )
    page.Resources = Dictionary(
        Font=Dictionary(F1=pdf.make_indirect(font))
    )
    page.Contents = pdf.make_stream(
        b"BT /F1 14 Tf (Public) Tj ET"
    )
    redact._scan_copied_page(page, mutate=True)
    assert "/Resources" not in page.Resources["/Font"]["/F1"]


def test_blocker5_tile_fragment_proof_and_dedupe():
    from PIL import Image

    # Short fragment touching a tile edge, read whole
    # nowhere: unproven at any width, strips included.
    class FragmentModule:
        calls = 0

        @staticmethod
        def ocr_image(engine, image, page=1):
            FragmentModule.calls += 1
            if FragmentModule.calls == 1:
                return [{
                    "text": "4111 1111", "score": 0.9,
                    "page": page,
                    "bbox": [1336.0, 100.0, 1536.0, 140.0],
                }]
            return []

    with pytest.raises(ValueError):
        redact._ocr_native_image(
            FragmentModule, object(),
            Image.new("RGB", (4000, 3000), "white"), 1,
        )
    # Substring plus row overlap is not proof: a fragment
    # beside (not contained in) a whole line whose text
    # contains it is kept, then fails fragment proof.
    class AdjacentModule:
        calls = 0

        @staticmethod
        def ocr_image(engine, image, page=1):
            AdjacentModule.calls += 1
            if AdjacentModule.calls == 1:
                return [
                    {
                        "text": "Card 4111 1111 1111 1111",
                        "score": 0.9, "page": page,
                        "bbox": [100.0, 100.0, 900.0, 140.0],
                    },
                    {
                        "text": "4111 1111", "score": 0.9,
                        "page": page,
                        "bbox": [1336.0, 100.0, 1536.0, 140.0],
                    },
                ]
            return []

    with pytest.raises(ValueError):
        redact._ocr_native_image(
            AdjacentModule, object(),
            Image.new("RGB", (4000, 3000), "white"), 1,
        )


def test_blocker5_inline_cs_attribution():
    import pikepdf
    from pikepdf import Array, Dictionary, Name

    pdf = pikepdf.new()
    page = pdf.add_blank_page(page_size=(612, 792))
    page.Resources = Dictionary(
        Font=Dictionary(F1=_font(pdf)),
        ColorSpace=Dictionary(
            Cs1=Array([
                Name("/ICCBased"), pdf.make_stream(b"profile"),
            ]),
            CsSecret=Array([
                Name("/ICCBased"), pdf.make_stream(b"secret"),
            ]),
        ),
    )
    page.Contents = pdf.make_stream(
        b"BT /F1 14 Tf (Public) Tj ET "
        b"q 10 0 0 10 0 0 cm "
        b"BI /W 1 /H 1 /CS [/Indexed /Cs1 255 <00>] "
        b"/BPC 8 ID \x00 EI Q"
    )
    info = verify_engine.content_stream_info(page.Contents)
    assert info["names_by_category"]["ColorSpace"] == {"/Cs1"}
    redact._scan_copied_page(page, mutate=True)
    assert set(page.Resources["/ColorSpace"].keys()) == {"/Cs1"}
    # cs operator array forms attribute their base too;
    # built-in names attribute nothing.
    assert verify_engine.colorspace_ref_names(
        Array([Name("/Separation"), Name("/Spot"),
               Name("/Cs1"), Name("/DeviceGray")])
    ) == {"/Cs1"}
    assert verify_engine.colorspace_ref_names(
        Name("/DeviceRGB")
    ) == set()


def test_blocker5_deadline_caps(tmp_path):
    class Timeout(Exception):
        error_code = "timeout"

    class ExpiredDeadline:
        def check(self):
            raise Timeout()

    expired = ExpiredDeadline()
    data = born_pdf(["Only public text"])
    with pytest.raises(Timeout):
        verify_engine.verify_output(
            data, needles=[], tmp_dir=tmp_path,
            deadline=expired,
        )
    with pytest.raises(Timeout):
        verify_engine.extract_graph_texts([], expired)
    with pytest.raises(Timeout):
        verify_engine.object_inventory(data, expired)
    import pikepdf

    pdf = pikepdf.new()
    page = _text_page(pdf, ["Public"])
    with pytest.raises(Timeout):
        redact._scan_copied_page(
            page, mutate=False, deadline=expired
        )
    with pytest.raises(Timeout):
        verify_engine.content_stream_info(
            page.Contents, expired
        )
    # CharProcs node cap: a descendant chain past the cap is
    # unresolved (burns whole), not unbounded enumeration.
    from pikepdf import Array, Dictionary, Name

    node = Dictionary(
        Type=Name("/Font"), Subtype=Name("/CIDFontType2"),
        BaseFont=Name("/Helvetica"),
    )
    for _ in range(80):
        node = Dictionary(
            Type=Name("/Font"), Subtype=Name("/Type0"),
            BaseFont=Name("/Helvetica"),
            DescendantFonts=Array([node]),
        )
    state = redact._new_scan_state()
    redact._font_charproc_glyphs(node, state)
    assert state["unresolved"] is True
