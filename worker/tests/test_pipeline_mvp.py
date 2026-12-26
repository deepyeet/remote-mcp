"""U2.6 document_pipeline MVP tests. Synthetic fixtures only.

Every input is generated in-test (born-digital receipt PDFs, drawn
receipt photos, metadata/JS-bearing PDFs) in a throwaway docstore
layout; no private receipts or documents. OCR-backed tests run for
real when the pinned RapidOCR models + OCRmyPDF are present and
skip honestly otherwise; scan/publish/resume/override logic is
exercised without models via quad overrides and born-digital PDFs.
Completed outputs are validated against the frozen bundled schema.
"""

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import os
import sys
from pathlib import Path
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


pipeline = _load("test_op_pipeline", WORKER_DIR / "ops" / "pipeline.py")
common = _load(
    "u26_core_common", WORKER_DIR / "recipes" / "core_common.py"
)


# --- synthetic fixtures ---------------------------------------------------


def born_pdf(lines: list[str], *, title: str | None = None,
             javascript: bool = False) -> bytes:
    import pikepdf
    from pikepdf import Dictionary, Name

    pdf = pikepdf.new()
    page = pdf.add_blank_page(page_size=(612, 792))
    font = pdf.make_indirect(Dictionary(
        Type=Name("/Font"), Subtype=Name("/Type1"),
        BaseFont=Name("/Helvetica"), Encoding=Name("/WinAnsiEncoding"),
    ))
    page.Resources = Dictionary(Font=Dictionary(F1=font))
    ops = ["BT /F1 14 Tf 72 720 Td 20 TL"]
    for line in lines:
        safe = line.replace("\\", "\\\\").replace("(", "\\(").replace(
            ")", "\\)"
        )
        ops.append(f"({safe}) Tj T*")
    ops.append("ET")
    page.Contents = pdf.make_stream("\n".join(ops).encode())
    if title:
        with pdf.open_metadata() as meta:
            meta["dc:title"] = title
        pdf.docinfo["/Title"] = title
    if javascript:
        pdf.Root.OpenAction = pdf.make_indirect(Dictionary(
            S=Name("/JavaScript"),
            JS=pdf.make_stream(b"app.alert('synthetic');"),
        ))
    buf = io.BytesIO()
    pdf.save(buf)
    return buf.getvalue()


def receipt_pdf(merchant="SYNTHETIC MARKET", date_line="Dec 26, 2026",
                total="11.00", extra=None) -> bytes:
    lines = [
        merchant, date_line, "Apples 5.00", "Bread 5.00",
        "SUBTOTAL 10.00", "TAX 1.00", f"TOTAL {total}",
    ]
    if extra:
        lines.extend(extra)
    return born_pdf(lines)


def receipt_photo() -> tuple[bytes, list[list[float]]]:
    """Drawn receipt photo + quad override (no model dependence)."""
    import cv2
    import numpy as np

    img = np.zeros((1100, 900, 3), np.uint8)
    img[:] = (70, 60, 55)
    quad = np.array(
        [[220, 140], [700, 110], [740, 940], [180, 980]], np.float32
    )
    cv2.fillPoly(img, [quad.astype(np.int32)], (250, 250, 246))
    for i in range(12):
        y = 230 + i * 55
        x = 280
        while x < 620:
            seg = 14 + (x * 7 + i * 13) % 22
            cv2.rectangle(img, (x, y), (x + seg, y + 16), (30, 30, 30), -1)
            x += seg + 10
    ok, buf = cv2.imencode(".png", cv2.cvtColor(img, cv2.COLOR_RGB2BGR))
    assert ok
    return buf.tobytes(), [[float(x), float(y)] for x, y in quad]


def nodoc_photo() -> bytes:
    import numpy as np
    from PIL import Image

    img = np.zeros((600, 800, 3), np.uint8)
    img[:] = (90, 90, 90)
    buf = io.BytesIO()
    Image.fromarray(img).save(buf, format="PNG")
    return buf.getvalue()


class _Ctx:
    pass


def make_ctx(tmp_path: Path, blobs: list[bytes], args: dict,
             models_dir: Path | None = None,
             job_id: str = "job_test1234"):
    ids = []
    for data in blobs:
        digest = hashlib.sha256(data).hexdigest()
        dest = tmp_path / "artifacts" / "sha256" / digest[:2]
        dest.mkdir(parents=True, exist_ok=True)
        (dest / digest).write_bytes(data)
        ids.append("sha256:" + digest)
    job = tmp_path / "jobs" / job_id
    (job / "staging").mkdir(parents=True, exist_ok=True)
    (job / "tmp").mkdir(parents=True, exist_ok=True)
    ctx = _Ctx()
    ctx.args = {**args, "inputs": ids}
    ctx.secrets = {}
    ctx.staging_dir = job / "staging"
    ctx.tmp_dir = job / "tmp"
    ctx.artifacts_dir = tmp_path / "artifacts"
    ctx.models_dir = models_dir or (tmp_path / "models")
    ctx.cache_dir = tmp_path / "cache"
    ctx.deadline_ms = 300_000
    ctx.progress = lambda done, total, stage: None
    return ctx, ids


def models_dir() -> Path | None:
    env = os.environ.get("REMOTE_MCP_TEST_MODELS_DIR")
    candidates = [Path(env)] if env else []
    candidates.append(
        Path.home() / ".local/share/remote-mcp/docstore/models"
    )
    candidates.append(Path("/docstore/models"))
    for candidate in candidates:
        det = list(candidate.rglob("*det*.onnx")) if candidate.exists() \
            else []
        if det:
            return candidate
    return None


def require_ocr() -> Path:
    models = models_dir()
    if models is None:
        pytest.skip("pinned RapidOCR models mount unavailable")
    import shutil

    if shutil.which("ocrmypdf") is None:
        # The doc-worker venv provides it; host python may not.
        try:
            import ocrmypdf  # noqa: F401
        except ImportError:
            pytest.skip("ocrmypdf unavailable")
    return models


def validate_output(data: dict) -> None:
    from jsonschema import Draft202012Validator

    schema = json.loads(
        (REPO / "schemas/v1/bundled/document_pipeline.output.schema.json")
        .read_text(encoding="utf-8")
    )
    errors = list(Draft202012Validator(schema).iter_errors(data))
    assert errors == [], [e.message for e in errors]


def manifest_of(ctx, result) -> dict:
    entry = next(
        p for p in result["produced_files"] if p["role"] == "manifest"
    )
    raw = (ctx.staging_dir / entry["rel_path"]).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == entry["sha256"]
    return json.loads(raw)


def assert_produced_hygiene(ctx, result) -> None:
    rels = [p["rel_path"] for p in result["produced_files"]]
    assert len(rels) == len(set(rels))
    for entry in result["produced_files"]:
        path = ctx.staging_dir / entry["rel_path"]
        assert path.is_file() and not path.is_symlink()
        assert hashlib.sha256(path.read_bytes()).hexdigest() == (
            entry["sha256"]
        )
        assert entry["role"] in common.ROLE_PRIORITY
    # Pipeline intermediates are wiped after the job.
    assert not (ctx.tmp_dir / "pipeline").exists()


def error_code_of(fn) -> str:
    with pytest.raises(Exception) as excinfo:
        fn()
    return getattr(excinfo.value, "error_code", "")


# --- registry / static graphs / validation --------------------------------


def test_registry_discovers_pipeline_heavy():
    specs = registry.discover_ops(WORKER_DIR / "ops")
    assert specs["document_pipeline"].slot == "heavy"


def test_static_step_graphs_declared():
    for recipe in pipeline.CORE_RECIPES:
        module = pipeline._recipe_module(recipe)
        assert module.STEPS
        for step in module.STEPS:
            assert set(step) <= {"step_id", "name", "tools"}
            for tool in step["tools"]:
                assert tool in common.TOOL_MODULES


def test_v11_recipe_fails_closed(tmp_path):
    ctx, _ = make_ctx(
        tmp_path, [receipt_pdf()], {"recipe": "book_scan"}
    )
    assert error_code_of(lambda: pipeline.run(ctx)) == (
        "missing_dependency"
    )


def test_unknown_recipe_and_params_rejected(tmp_path):
    ctx, _ = make_ctx(tmp_path, [receipt_pdf()], {"recipe": "nope"})
    assert error_code_of(lambda: pipeline.run(ctx)) == "validation_failed"
    ctx, _ = make_ctx(
        tmp_path, [receipt_pdf()],
        {"recipe": "photo_scan", "params": {"languages": ["en"]}},
    )
    assert error_code_of(lambda: pipeline.run(ctx)) == "validation_failed"


def test_host_path_input_rejected(tmp_path):
    ctx, _ = make_ctx(tmp_path, [receipt_pdf()],
                      {"recipe": "publish_clean"})
    ctx.args["inputs"] = ["/etc/passwd"]
    assert error_code_of(lambda: pipeline.run(ctx)) == "validation_failed"


def test_publish_clean_redact_targets_fail_closed(tmp_path):
    for params in (
        {"redact_targets": [{"kind": "bbox", "page": 1,
                             "rect": [0, 0, 10, 10]}],
         "explicit_bboxes_only": True},
        {"redact_targets": [{"kind": "text", "query": "TOTAL"}],
         "preview_artifact_id": "sha256:" + "0" * 64,
         "preview_binding_hash": "0" * 64},
    ):
        ctx, _ = make_ctx(
            tmp_path, [receipt_pdf()],
            {"recipe": "publish_clean", "params": params},
        )
        assert error_code_of(lambda: pipeline.run(ctx)) == (
            "missing_dependency"
        )
        assert list(ctx.staging_dir.iterdir()) == []


# --- publish_clean ----------------------------------------------------------


def test_publish_clean_strips_and_verifies(tmp_path):
    data = born_pdf(
        ["SYNTHETIC MARKET", "TOTAL 11.00"],
        title="Synthetic Secret Title", javascript=True,
    )
    ctx, _ = make_ctx(tmp_path, [data], {"recipe": "publish_clean"})
    result = pipeline.run(ctx)
    out = result["data"]
    validate_output(out)
    assert_produced_hygiene(ctx, result)
    assert out["partial"] is False
    assert out["steps_done"] == out["steps_total"] == 6
    manifest = manifest_of(ctx, result)
    sanitize = manifest["per_input"][0]["sanitize"]
    assert sanitize["removed_counts"]["metadata"] >= 1
    assert sanitize["removed_counts"]["xmp"] >= 1
    assert sanitize["note"] == "sanitize_is_not_redaction"
    assert manifest["per_input"][0]["verify"]["page_count_after"] == 1
    output_entry = next(
        p for p in result["produced_files"] if p["role"] == "output"
    )
    cleaned = (ctx.staging_dir / output_entry["rel_path"]).read_bytes()
    assert b"Synthetic Secret Title" not in cleaned
    assert b"app.alert" not in cleaned
    assert str(tmp_path) not in json.dumps(manifest)


def test_publish_clean_image_gap_partial(tmp_path):
    photo, _quad = receipt_photo()
    ctx, _ = make_ctx(
        tmp_path, [receipt_pdf(), photo], {"recipe": "publish_clean"}
    )
    result = pipeline.run(ctx)
    out = result["data"]
    validate_output(out)
    assert out["partial"] is True
    manifest = manifest_of(ctx, result)
    assert manifest["gaps"][0]["error_code"] == "unsupported_format"
    assert manifest["gaps"][0]["input_index"] == 1
    assert any(
        "gap[unsupported_format]" in item["reason"]
        for item in out["review_items"]
    )


# --- photo_scan ---------------------------------------------------------------


def test_photo_scan_quad_override_and_contact_sheet(tmp_path):
    photo, quad = receipt_photo()
    ctx, ids = make_ctx(tmp_path, [photo], {"recipe": "photo_scan"})
    ctx.args["overrides"] = {"quad_overrides": {ids[0]: quad}}
    result = pipeline.run(ctx)
    out = result["data"]
    validate_output(out)
    assert_produced_hygiene(ctx, result)
    assert out["partial"] is False
    assert out["contact_sheet_artifact_id"]
    manifest = manifest_of(ctx, result)
    assert manifest["per_input"][0]["status"] == "completed"
    assert manifest["quad_override_keys_used"] == [ids[0]]


def test_photo_scan_partial_batch(tmp_path):
    photo, quad = receipt_photo()
    ctx, ids = make_ctx(tmp_path, [photo, nodoc_photo()],
                        {"recipe": "photo_scan"})
    ctx.args["overrides"] = {"quad_overrides": {ids[0]: quad}}
    result = pipeline.run(ctx)
    out = result["data"]
    validate_output(out)
    assert out["partial"] is True
    assert out["output_artifact_id"]
    manifest = manifest_of(ctx, result)
    assert manifest["gaps"]
    assert manifest["per_input"][1]["status"] in (
        "failed", "needs_review"
    )


def test_photo_scan_all_bad_fails(tmp_path):
    ctx, _ = make_ctx(tmp_path, [nodoc_photo()],
                      {"recipe": "photo_scan"},
                      models_dir=models_dir())
    assert error_code_of(lambda: pipeline.run(ctx)) in (
        "no_document", "low_confidence_review", "model_missing",
    )


def test_unused_quad_override_is_gap_not_silent(tmp_path):
    photo, quad = receipt_photo()
    ctx, ids = make_ctx(tmp_path, [photo], {"recipe": "photo_scan"})
    ctx.args["overrides"] = {
        "quad_overrides": {ids[0]: quad, "7": quad}
    }
    result = pipeline.run(ctx)
    assert result["data"]["partial"] is True
    manifest = manifest_of(ctx, result)
    assert any(
        "does not match any pipeline input" in gap["message"]
        for gap in manifest["gaps"]
    )


# --- receipt_archive / searchable_pdf (OCR-backed) ---------------------------


def test_receipt_archive_pdf_kv_and_field_override(tmp_path):
    models = require_ocr()
    data = receipt_pdf(extra=["VISA **** 4242"])
    ctx, _ = make_ctx(
        tmp_path, [data],
        {"recipe": "receipt_archive",
         "params": {"languages": ["en"], "output_type": "pdf"}},
        models_dir=models,
    )
    result = pipeline.run(ctx)
    out = result["data"]
    validate_output(out)
    assert_produced_hygiene(ctx, result)
    assert out["contact_sheet_artifact_id"]
    # EN KV is locked always-review until U2.0c.
    assert out["needs_review"] is True
    assert any(
        "en_kv_unpromoted" in item["reason"]
        for item in out["review_items"]
    )
    manifest = manifest_of(ctx, result)
    fields = manifest["per_input"][0]["extracted_fields"]
    assert fields["total"] == 11.0
    assert fields["date"] == "2026-12-26"
    assert "4242" not in json.dumps(manifest)
    assert "4242" not in json.dumps(out)

    # Human correction of merchant+date+total resolves EN review.
    ctx2, _ = make_ctx(
        tmp_path, [data],
        {"recipe": "receipt_archive",
         "params": {"languages": ["en"], "output_type": "pdf"},
         "overrides": {"field_overrides": {
             "merchant": "Synthetic Market",
             "date": "2026-12-26",
             "total": 11.0,
         }}},
        models_dir=models, job_id="job_test5678",
    )
    result2 = pipeline.run(ctx2)
    assert not any(
        "en_kv_unpromoted" in item["reason"]
        for item in result2["data"]["review_items"]
    )
    manifest2 = manifest_of(ctx2, result2)
    assert len(manifest2["field_overrides_applied"]) == 3


def test_receipt_archive_partial_batch(tmp_path):
    models = require_ocr()
    ctx, _ = make_ctx(
        tmp_path, [receipt_pdf(), b"not a document at all"],
        {"recipe": "receipt_archive",
         "params": {"languages": ["en"], "output_type": "pdf"}},
        models_dir=models,
    )
    result = pipeline.run(ctx)
    out = result["data"]
    validate_output(out)
    assert out["partial"] is True
    assert out["output_artifact_id"]
    manifest = manifest_of(ctx, result)
    assert manifest["gaps"][0]["input_index"] == 1
    assert manifest["gaps"][0]["error_code"] == "unsupported_format"


def test_searchable_pdf_born_digital_sidecar(tmp_path):
    models = require_ocr()
    ctx, _ = make_ctx(
        tmp_path, [born_pdf(["SYNTHETIC MARKET", "TOTAL 11.00"])],
        {"recipe": "searchable_pdf",
         "params": {"languages": ["en"], "output_type": "pdf",
                    "sidecars": ["txt"]}},
        models_dir=models,
    )
    result = pipeline.run(ctx)
    out = result["data"]
    validate_output(out)
    assert_produced_hygiene(ctx, result)
    assert out["partial"] is False
    manifest = manifest_of(ctx, result)
    assert manifest["per_input"][0]["searchable_text_chars_sampled"] > 0
    assert manifest["per_input"][0]["sidecar_artifact_ids"].get("txt")
    assert any(
        p["role"] == "sidecar" for p in result["produced_files"]
    )


def test_ambiguous_field_override_not_applied(tmp_path):
    models = require_ocr()
    ctx, _ = make_ctx(
        tmp_path,
        [receipt_pdf(), receipt_pdf(merchant="OTHER SHOP")],
        {"recipe": "receipt_archive",
         "params": {"languages": ["en"], "output_type": "pdf"},
         "overrides": {"field_overrides": {"total": 99.0}}},
        models_dir=models,
    )
    result = pipeline.run(ctx)
    assert result["data"]["partial"] is True
    manifest = manifest_of(ctx, result)
    assert manifest["field_overrides_applied"] == []
    assert any(
        "ambiguous" in gap["message"] for gap in manifest["gaps"]
    )
    # Indexed form applies to exactly one receipt.
    ctx2, _ = make_ctx(
        tmp_path,
        [receipt_pdf(), receipt_pdf(merchant="OTHER SHOP")],
        {"recipe": "receipt_archive",
         "params": {"languages": ["en"], "output_type": "pdf"},
         "overrides": {"field_overrides": {"1.total": 99.0}}},
        models_dir=models, job_id="job_test5678",
    )
    result2 = pipeline.run(ctx2)
    manifest2 = manifest_of(ctx2, result2)
    assert manifest2["field_overrides_applied"][0]["input_index"] == 1
    assert manifest2["per_input"][1]["extracted_fields"]["total"] == 99.0


# --- tax_evidence_pack --------------------------------------------------------


def test_tax_pack_duplicate_pairing_and_index(tmp_path):
    models = require_ocr()
    same_a = receipt_pdf()
    same_b = receipt_pdf(merchant="SYNTHETIC MARKET STORE")
    template = receipt_pdf(date_line="Nov 1, 2026", total="22.00")
    ctx, _ = make_ctx(
        tmp_path, [same_a, same_b, same_a, template],
        {"recipe": "tax_evidence_pack",
         "params": {"languages": ["en"], "output_type": "pdf",
                    "label": "Synthetic 2026"}},
        models_dir=models,
    )
    result = pipeline.run(ctx)
    out = result["data"]
    validate_output(out)
    assert_produced_hygiene(ctx, result)
    manifest = manifest_of(ctx, result)
    relations = {
        (r["left_index"], r["right_index"]): r["relation"]
        for r in manifest["duplicates"]
    }
    assert relations[(0, 1)] == "same_purchase_pair"
    assert relations[(0, 2)] == "exact_duplicate"
    assert relations.get((0, 3)) == "same_template"
    assert manifest["excluded_exact_duplicate_indices"] == [2]
    assert manifest["included_indices"] == [0, 1, 3]
    assert any(
        "exact_duplicate_excluded" in item["reason"]
        for item in out["review_items"]
    )
    assert any(
        "same_purchase_pair" in item["reason"]
        for item in out["review_items"]
    )
    # Index page + 3 evidence pages.
    import pikepdf

    entry = next(
        p for p in result["produced_files"] if p["role"] == "output"
    )
    with pikepdf.open(ctx.staging_dir / entry["rel_path"]) as pdf:
        assert len(pdf.pages) == 4


def test_tax_pack_date_filter_and_gap_draft(tmp_path):
    models = require_ocr()
    in_range = receipt_pdf()
    out_range = receipt_pdf(date_line="Jan 5, 2025")
    ctx, _ = make_ctx(
        tmp_path, [in_range, out_range, b"junk bytes"],
        {"recipe": "tax_evidence_pack",
         "params": {"languages": ["en"], "output_type": "pdf",
                    "date_from": "2026-01-01",
                    "date_to": "2026-12-31"}},
        models_dir=models,
    )
    result = pipeline.run(ctx)
    out = result["data"]
    validate_output(out)
    assert out["partial"] is True  # junk input gap
    manifest = manifest_of(ctx, result)
    assert manifest["excluded_date_range_indices"] == [1]
    assert manifest["included_indices"] == [0]
    assert manifest["per_input"][1]["status"] == "excluded_date_range"


# --- review-resume --------------------------------------------------------------


def write_parent_manifest(tmp_path, job_id, recipe, input_ids):
    dest = tmp_path / "artifacts" / "manifests"
    dest.mkdir(parents=True, exist_ok=True)
    (dest / f"{job_id}.json").write_text(json.dumps({
        "schema_version": 1,
        "job_id": job_id,
        "tool": "document_pipeline",
        "recipe": recipe,
        "inputs": [
            {"artifact_id": aid, "role": "origin"} for aid in input_ids
        ],
        "outputs": [],
    }), encoding="utf-8")


def test_resume_parent_hash_match(tmp_path):
    photo, quad = receipt_photo()
    ctx, ids = make_ctx(tmp_path, [photo], {"recipe": "photo_scan"})
    write_parent_manifest(tmp_path, "job_parent123", "photo_scan", ids)
    ctx.args["resume_from_job"] = "job_parent123"
    ctx.args["overrides"] = {"quad_overrides": {ids[0]: quad}}
    result = pipeline.run(ctx)
    validate_output(result["data"])
    manifest = manifest_of(ctx, result)
    assert manifest["resumed_from_job_id"] == "job_parent123"


def test_resume_mismatch_rejected(tmp_path):
    photo, quad = receipt_photo()
    other, _ = receipt_photo()
    ctx, ids = make_ctx(tmp_path, [photo], {"recipe": "photo_scan"})
    # Parent ran on different inputs.
    write_parent_manifest(
        tmp_path, "job_parent123", "photo_scan",
        ["sha256:" + hashlib.sha256(other + b"x").hexdigest()],
    )
    ctx.args["resume_from_job"] = "job_parent123"
    ctx.args["overrides"] = {"quad_overrides": {ids[0]: quad}}
    assert error_code_of(lambda: pipeline.run(ctx)) == "validation_failed"
    # Parent recipe mismatch.
    write_parent_manifest(
        tmp_path, "job_parent456", "receipt_archive", ids
    )
    ctx.args["resume_from_job"] = "job_parent456"
    assert error_code_of(lambda: pipeline.run(ctx)) == "validation_failed"
    # Missing parent manifest.
    ctx.args["resume_from_job"] = "job_missing99"
    assert error_code_of(lambda: pipeline.run(ctx)) == "validation_failed"


def test_duplicate_pairing_unit():
    records = [
        {"index": 0, "artifact_id": "sha256:" + "a" * 64,
         "fields": {"merchant": "Shop", "date": "2026-12-26",
                    "total": 11.0, "currency": "USD"},
         "output_id": None},
        {"index": 1, "artifact_id": "sha256:" + "b" * 64,
         "fields": {"merchant": "Totally Different",
                    "date": "2026-12-26", "total": 11.0,
                    "currency": "USD"},
         "output_id": None},
        {"index": 2, "artifact_id": "sha256:" + "c" * 64,
         "fields": {"merchant": "Shop", "date": "2026-11-01",
                    "total": 5.0, "currency": "USD"},
         "output_id": None},
    ]
    relations = {
        (r["left_index"], r["right_index"]): r["relation"]
        for r in common.pair_duplicates(records)
    }
    assert relations[(0, 1)] == "possible_same_purchase"
    assert relations[(0, 2)] == "same_template"


def test_receipt_archive_image_scan_ocr(tmp_path):
    models = require_ocr()
    from PIL import Image, ImageDraw, ImageFont

    font_path = "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"
    if not Path(font_path).is_file():
        pytest.skip("no synthetic-fixture font")
    font = ImageFont.truetype(font_path, 40)
    img = Image.new("RGB", (1000, 1200), (70, 60, 55))
    draw = ImageDraw.Draw(img)
    draw.rectangle([150, 100, 850, 1100], fill=(250, 250, 246))
    lines = [
        "SYNTHETIC MARKET", "Dec 26, 2026", "Apples 5.00",
        "Bread 5.00", "SUBTOTAL 10.00", "TAX 1.00", "TOTAL 11.00",
    ]
    for i, line in enumerate(lines):
        draw.text((220, 180 + i * 110), line, fill="black", font=font)
    buf = io.BytesIO()
    img.save(buf, format="PNG", dpi=(300, 300))
    quad = [[150, 100], [850, 100], [850, 1100], [150, 1100]]
    ctx, ids = make_ctx(
        tmp_path, [buf.getvalue()],
        {"recipe": "receipt_archive",
         "params": {"languages": ["en"], "output_type": "pdf"}},
        models_dir=models,
    )
    ctx.args["overrides"] = {"quad_overrides": {ids[0]: quad}}
    result = pipeline.run(ctx)
    out = result["data"]
    validate_output(out)
    assert_produced_hygiene(ctx, result)
    assert out["output_artifact_id"]
    manifest = manifest_of(ctx, result)
    assert manifest["per_input"][0]["variant_artifact_ids"]
    assert manifest["per_input"][0]["scan"]["decision"] == "accepted"
