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


def make_runner(tmp_path: Path, *, overrides=None, blobs=None):
    ctx, ids = make_ctx(
        tmp_path, blobs or [receipt_pdf()], {"recipe": "photo_scan"}
    )
    runner = common.Runner(
        ctx,
        recipe="photo_scan",
        input_ids=ids,
        params={},
        params_public={},
        overrides=overrides or {},
        password_ref=None,
        resume_from_job=None,
        steps=({"step_id": "scan", "name": "scan", "tools": ()},),
    )
    return ctx, ids, runner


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
    # v1.1 recipes landed in U3.4; book_scan on a PDF input gaps
    # unsupported_format (page photos required), never silently
    # succeeds. Full v1.1 coverage: test_corpus_v11.py.
    ctx, _ = make_ctx(
        tmp_path, [receipt_pdf()], {"recipe": "book_scan"}
    )
    assert error_code_of(lambda: pipeline.run(ctx)) == (
        "unsupported_format"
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


def test_publish_clean_redact_targets_burn_and_verify(tmp_path):
    # U3.3 wiring: redact_targets run the document_redact fresh
    # rebuild per input before sanitize. The pipeline preview
    # binding itself is verified Go-side (stored record); the
    # worker recipe mechanically previews+applies per input.
    models = require_ocr()
    data = born_pdf(
        ["SYNTHETIC MARKET", "Secret PUBLISH TOKEN 998877", "TOTAL 11.00"],
        title="Synthetic Secret Title", javascript=True,
    )
    params = {
        "redact_targets": [{"kind": "text", "query": "998877"}],
        "preview_artifact_id": "sha256:" + "0" * 64,
        "preview_binding_hash": "0" * 64,
    }
    ctx, _ = make_ctx(
        tmp_path, [data],
        {"recipe": "publish_clean", "params": params},
        models_dir=models,
    )
    result = pipeline.run(ctx)
    out = result["data"]
    validate_output(out)
    assert_produced_hygiene(ctx, result)
    assert out["partial"] is False
    manifest = manifest_of(ctx, result)
    redact_info = manifest["per_input"][0]["redact"]
    assert redact_info["verification_passed"] is True
    assert redact_info["residue_count"] == 0
    assert redact_info["redacted_regions"] >= 1
    output_entry = next(
        p for p in result["produced_files"] if p["role"] == "output"
    )
    cleaned = (ctx.staging_dir / output_entry["rel_path"]).read_bytes()
    assert b"998877" not in cleaned
    assert b"Synthetic Secret Title" not in cleaned
    assert b"app.alert" not in cleaned
    # The mechanical per-input preview is never shipped.
    assert all(
        p["role"] != "preview" for p in result["produced_files"]
    )


def test_publish_clean_explicit_bbox_redact(tmp_path):
    models = require_ocr()
    params = {
        "redact_targets": [{"kind": "bbox", "page": 1,
                            "rect": [60, 60, 320, 110]}],
        "explicit_bboxes_only": True,
    }
    ctx, _ = make_ctx(
        tmp_path, [receipt_pdf()],
        {"recipe": "publish_clean", "params": params},
        models_dir=models,
    )
    result = pipeline.run(ctx)
    validate_output(result["data"])
    assert result["data"]["partial"] is False
    manifest = manifest_of(ctx, result)
    assert manifest["per_input"][0]["redact"][
        "verification_passed"
    ] is True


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


def write_parent_manifest(tmp_path, job_id, recipe, input_ids,
                          mutate=None):
    dest = tmp_path / "artifacts" / "manifests"
    dest.mkdir(parents=True, exist_ok=True)
    manifest = {
        "schema_version": 1,
        "job_id": job_id,
        "tool": "document_pipeline",
        "recipe": recipe,
        "inputs": [
            {"artifact_id": aid, "role": "origin"} for aid in input_ids
        ],
        "outputs": [{
            "artifact_id": input_ids[0],
            "sha256": input_ids[0].split(":", 1)[1],
            "bytes": 1,
            "media_type": "application/pdf",
            "role": "output",
            "label": "output.pdf",
        }],
    }
    if mutate is not None:
        mutate(manifest)
    (dest / f"{job_id}.json").write_text(
        json.dumps(manifest), encoding="utf-8"
    )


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


# --- U2.6 review fix round: B1 cap reserve, R1/R2/R3/R5 -------------------


def test_produced_cap_reserve_partial_completion_over_240(
    tmp_path, monkeypatch
):
    """B1 threshold: >240 produced completes partial, never fails at
    the essential output/contact/manifest, with one aggregated gap."""
    ctx, _ids = make_ctx(
        tmp_path, [receipt_pdf()], {"recipe": "receipt_archive"}
    )
    captured: dict[str, Any] = {}

    def stub_run(runner, common_module):
        shipped: list[str] = []
        dropped: list[str] = []
        with runner.step("process_inputs"):
            for i in range(245):
                data = f"variant-{i}".encode()
                artifact_id = (
                    "sha256:" + hashlib.sha256(data).hexdigest()
                )
                result_id = runner.add_produced_bytes(
                    data,
                    media_type="text/plain",
                    role="variant",
                    retention="derivative",
                    label=f"variant-{i}.txt",
                )
                (shipped if result_id else dropped).append(artifact_id)
            captured["shipped"] = shipped
            captured["dropped"] = dropped
            # Single-source assemble fallback shape: the output and
            # contact sheet are artifacts the cap already dropped.
            runner.set_input(
                0, status="completed", output_id=dropped[0],
                extra={
                    "variant_artifact_ids": {
                        "kept": shipped[0], "dropped": dropped[2],
                    },
                    "sidecar_artifact_ids": {"txt": dropped[3]},
                },
            )
            runner.add_review(
                {
                    "item_id": "overlay-check",
                    "stage": "process_inputs",
                    "reason": "check the overlay",
                    "severity": "warning",
                    "overlay_artifact_id": dropped[4],
                },
                prefix="stub",
                input_index=0,
            )
        return {
            "output_artifact_id": dropped[0],
            "contact_sheet_artifact_id": dropped[1],
        }

    stub = SimpleNamespace(
        STEPS=(
            {"step_id": "process_inputs", "name": "stub", "tools": ()},
        ),
        run=stub_run,
    )
    monkeypatch.setattr(
        pipeline, "_recipe_module", lambda recipe: stub
    )
    result = pipeline.run(ctx)
    out = result["data"]
    validate_output(out)
    assert_produced_hygiene(ctx, result)
    assert out["partial"] is True
    assert out["needs_review"] is True
    # 237 variants + rescued output + rescued contact + manifest.
    assert len(result["produced_files"]) == (
        common.MAX_PRODUCED_FILES
    )
    roles = [p["role"] for p in result["produced_files"]]
    assert roles.count("variant") == 237
    assert roles.count("output") == 1
    assert roles.count("contact_sheet") == 1
    assert roles.count("manifest") == 1
    produced_ids = {
        "sha256:" + p["sha256"] for p in result["produced_files"]
    }
    assert out["output_artifact_id"] in produced_ids
    assert out["contact_sheet_artifact_id"] in produced_ids
    assert out["manifest_artifact_id"] in produced_ids

    manifest = manifest_of(ctx, result)
    assert manifest["partial"] is True
    cap_gaps = [
        gap for gap in manifest["gaps"]
        if gap["step"] == "produced_cap"
    ]
    assert len(cap_gaps) == 1
    assert "6 non-essential" in cap_gaps[0]["message"]
    assert cap_gaps[0]["error_code"] == "resource_limit"
    assert any(
        "produced_cap_dropped" in item["reason"]
        for item in out["review_items"]
    )
    dropped_ids = [
        entry["artifact_id"]
        for entry in manifest["produced_cap_dropped"]
    ]
    assert dropped_ids == captured["dropped"][2:]
    assert out["output_artifact_id"] not in dropped_ids
    assert out["contact_sheet_artifact_id"] not in dropped_ids
    # Prune/mark: dropped references do not dangle as if shipped.
    per_input = manifest["per_input"][0]
    assert per_input["output_artifact_ids"] == [
        out["output_artifact_id"]
    ]
    assert per_input["variant_artifact_ids"] == {
        "kept": captured["shipped"][0]
    }
    assert per_input["dropped_variant_artifact_ids"] == {
        "dropped": captured["dropped"][2]
    }
    assert per_input["sidecar_artifact_ids"] == {}
    assert per_input["dropped_sidecar_artifact_ids"] == {
        "txt": captured["dropped"][3]
    }
    overlay_item = next(
        item for item in manifest["review_items"]
        if "overlay-check" in item["item_id"]
    )
    assert "overlay_artifact_id" not in overlay_item
    assert overlay_item["dropped_overlay_artifact_id"] == (
        captured["dropped"][4]
    )
    assert manifest["output_artifact_id"] == (
        out["output_artifact_id"]
    )
    assert manifest["contact_sheet_artifact_id"] == (
        out["contact_sheet_artifact_id"]
    )


def test_conflicting_field_overrides_gap_not_last_wins(tmp_path):
    _ctx, ids, runner = make_runner(tmp_path)
    runner.overrides = {"field_overrides": {
        "0.total": 22.0, f"{ids[0]}.total": 33.0,
    }}
    fields = {0: {
        "merchant": "SYNTHETIC MARKET", "date": "2026-12-26",
        "total": 11.0, "currency": "USD",
    }}
    reviews = {0: [{
        "reason": "en_kv_unpromoted", "field_name": "total",
    }]}
    common.apply_field_overrides(runner, fields, reviews)
    assert fields[0]["total"] == 11.0
    assert runner.field_overrides_applied == []
    assert reviews[0]  # not cleared by a conflicting override
    assert runner.partial is True
    assert any(
        "conflicting field overrides" in gap["message"]
        for gap in runner.gaps
    )
    # The same value via both key forms applies exactly once.
    _ctx2, ids2, runner2 = make_runner(tmp_path / "second")
    runner2.overrides = {"field_overrides": {
        "0.total": 22.0, f"{ids2[0]}.total": "22.00",
    }}
    fields2 = {0: {"total": 11.0, "currency": "USD"}}
    common.apply_field_overrides(runner2, fields2, {0: []})
    assert fields2[0]["total"] == 22
    assert len(runner2.field_overrides_applied) == 1
    assert runner2.gaps == []


def test_conflicting_quad_overrides_gap_not_last_wins(tmp_path):
    quad_a = [[0.0, 0.0], [10.0, 0.0], [10.0, 10.0], [0.0, 10.0]]
    quad_b = [[1.0, 1.0], [9.0, 1.0], [9.0, 9.0], [1.0, 9.0]]
    _ctx, ids, runner = make_runner(tmp_path)
    runner.overrides = {
        "quad_overrides": {ids[0]: quad_a, "0": quad_b}
    }
    assert runner.quad_override_for(runner.inputs[0]) is None
    runner.finish_overrides(
        quad_applicable=True, field_applicable=False
    )
    assert len(runner.gaps) == 1
    assert "conflicting quad overrides" in runner.gaps[0]["message"]
    assert runner.partial is True
    # Identical quads via both keys apply, with no gap.
    _ctx2, ids2, runner2 = make_runner(tmp_path / "second")
    runner2.overrides = {
        "quad_overrides": {ids2[0]: quad_a, "0": quad_a}
    }
    assert runner2.quad_override_for(runner2.inputs[0]) == quad_a
    runner2.finish_overrides(
        quad_applicable=True, field_applicable=False
    )
    assert runner2.gaps == []


def test_tax_exact_duplicate_exclusion_requires_included_same_artifact():
    def record(index, artifact, output):
        return {
            "index": index,
            "artifact_id": "sha256:" + artifact * 64,
            "fields": None,
            "output_id": (
                "sha256:" + output * 64 if output else None
            ),
        }

    # Same output, different originals: distinct evidence, retained.
    relations = common.pair_duplicates([
        record(0, "a", "f"), record(1, "b", "f"),
    ])
    assert relations[0]["relation"] == "exact_duplicate"
    assert relations[0]["basis"] == "same_output"
    excluded, decisions = common.exact_duplicate_exclusions(
        relations, candidate_indices={0, 1}
    )
    assert excluded == set()
    assert decisions[0]["action"] == "retained"
    assert decisions[0]["reason"] == (
        "same_output_not_same_artifact"
    )

    # Same artifact, earliest copy unusable: the first usable copy
    # is retained, only the next one is excluded.
    relations = common.pair_duplicates([
        record(0, "a", None), record(1, "a", "e"),
        record(2, "a", "e"),
    ])
    assert all(r["basis"] == "exact_hash" for r in relations)
    excluded, decisions = common.exact_duplicate_exclusions(
        relations, candidate_indices={1, 2}
    )
    assert excluded == {2}
    by_pair = {
        (d["left_index"], d["right_index"]): d for d in decisions
    }
    assert by_pair[(0, 1)]["reason"] == "earlier_not_included"
    assert by_pair[(1, 2)]["action"] == "excluded"

    # Same artifact, earliest included: later copies excluded.
    excluded, _decisions = common.exact_duplicate_exclusions(
        relations, candidate_indices={0, 1, 2}
    )
    assert excluded == {1, 2}

    # Earlier copy excluded by date range does not justify
    # excluding the next copy; a still-later copy duplicates the
    # retained one and is excluded.
    excluded, decisions = common.exact_duplicate_exclusions(
        relations,
        candidate_indices={1, 2},
        already_excluded_indices={0},
    )
    assert excluded == {2}
    assert any(
        d["action"] == "retained"
        and d["reason"] == "earlier_not_included"
        for d in decisions
    )


def test_resume_parent_requires_schema_version_and_outputs(tmp_path):
    photo, quad = receipt_photo()
    ctx, ids = make_ctx(tmp_path, [photo], {"recipe": "photo_scan"})
    ctx.args["resume_from_job"] = "job_parent123"
    ctx.args["overrides"] = {"quad_overrides": {ids[0]: quad}}

    def drop(key):
        return lambda manifest: manifest.pop(key, None)

    def set_key(key, value):
        return lambda manifest: manifest.__setitem__(key, value)

    for mutate in (
        drop("schema_version"),
        set_key("schema_version", 2),
        set_key("schema_version", "1"),
        set_key("schema_version", True),
        drop("outputs"),
        set_key("outputs", []),
        set_key("outputs", [{}]),
        set_key("outputs", [{"artifact_id": "not-an-artifact"}]),
        set_key("outputs", "output.pdf"),
        drop("inputs"),
    ):
        write_parent_manifest(
            tmp_path, "job_parent123", "photo_scan", ids,
            mutate=mutate,
        )
        assert error_code_of(
            lambda: pipeline.run(ctx)
        ) == "validation_failed"


def test_call_op_cleans_step_staging_after_store_copy(
    tmp_path, monkeypatch
):
    ctx, ids, runner = make_runner(tmp_path)
    payload = b"synthetic-output"

    def stub_run(sub_ctx):
        (sub_ctx.staging_dir / "out.bin").write_bytes(payload)
        (sub_ctx.tmp_dir / "secret.txt").write_bytes(b"plaintext")
        return {
            "data": {"ok": True},
            "produced_files": [{
                "rel_path": "out.bin",
                "sha256": hashlib.sha256(payload).hexdigest(),
                "bytes": len(payload),
                "media_type": "application/octet-stream",
                "role": "variant",
                "retention": "derivative",
                "label": "out.bin",
            }],
        }

    monkeypatch.setattr(
        common, "load_op",
        lambda tool: SimpleNamespace(run=stub_run),
    )
    result = runner.call_op(
        "document_inspect", {}, source_ids=ids,
        label_prefix="test",
    )
    assert result["produced"][0]["shipped"] is True
    assert Path(result["produced"][0]["path"]).read_bytes() == payload
    steps_root = ctx.tmp_dir / "pipeline" / "steps"
    assert list(steps_root.iterdir()) == []

    def failing_run(sub_ctx):
        (sub_ctx.staging_dir / "out.bin").write_bytes(payload)
        (sub_ctx.tmp_dir / "secret.txt").write_bytes(b"plaintext")
        raise common.StepFailure("validation_failed", "synthetic")

    monkeypatch.setattr(
        common, "load_op",
        lambda tool: SimpleNamespace(run=failing_run),
    )
    assert error_code_of(lambda: runner.call_op(
        "document_inspect", {}, source_ids=ids,
        label_prefix="test",
    )) == "validation_failed"
    assert list(steps_root.iterdir()) == []


# --- blocker round: publish_clean targeted contract -------------------
#
# Targeted publish_clean is all-or-nothing: a failed/non-PDF input
# must not ship as a partial batch around the failure, a batch
# target may match in some inputs only, and a text/regex target
# matching in no input fails as a likely typo. Image/textless
# inputs are OCR-located (or burned whole) by the redact step.


def _scanned_pdf(lines: list[str]) -> bytes:
    import pikepdf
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
    pdf = pikepdf.new()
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
    buf = io.BytesIO()
    pdf.save(buf)
    return buf.getvalue()


def test_blocker_publish_clean_scanned_input_ocr_located(tmp_path):
    models = require_ocr()
    data = _scanned_pdf([
        "Public scanned page",
        "Secret TOKENPUBLISH123",
        "Card 4111 1111 1111 1111",
    ])
    params = {
        "redact_targets": [
            {"kind": "text", "query": "TOKENPUBLISH123"},
            {"kind": "pii", "categories": ["card_number"]},
        ],
    }
    ctx, _ = make_ctx(
        tmp_path, [data],
        {"recipe": "publish_clean", "params": params},
        models_dir=models,
    )
    result = pipeline.run(ctx)
    validate_output(result["data"])
    assert result["data"]["partial"] is False
    manifest = manifest_of(ctx, result)
    redact_info = manifest["per_input"][0]["redact"]
    assert redact_info["verification_passed"] is True
    assert redact_info["ocr_locate_pages"] == 1
    assert redact_info["redacted_regions"] >= 2
    output_entry = next(
        p for p in result["produced_files"] if p["role"] == "output"
    )
    cleaned = (ctx.staging_dir / output_entry["rel_path"]).read_bytes()
    assert b"TOKENPUBLISH123" not in cleaned
    assert b"4111" not in cleaned


def test_blocker_publish_clean_batch_target_matches_some(tmp_path):
    models = require_ocr()
    params = {
        "redact_targets": [
            {"kind": "text", "query": "TOKENBATCH123"},
        ],
    }
    ctx, _ = make_ctx(
        tmp_path,
        [
            born_pdf(["Public one", "Secret TOKENBATCH123"]),
            born_pdf(["Public two only"]),
        ],
        {"recipe": "publish_clean", "params": params},
        models_dir=models,
    )
    result = pipeline.run(ctx)
    validate_output(result["data"])
    # The non-matching input is not excluded: both inputs ship,
    # complete and not partial.
    assert result["data"]["partial"] is False
    manifest = manifest_of(ctx, result)
    assert len(manifest["per_input"]) == 2
    assert all(
        entry["redact"]["verification_passed"]
        for entry in manifest["per_input"]
    )
    output_entry = next(
        p for p in result["produced_files"] if p["role"] == "output"
    )
    cleaned = (ctx.staging_dir / output_entry["rel_path"]).read_bytes()
    assert b"TOKENBATCH123" not in cleaned


def test_blocker_publish_clean_target_matches_none_fails(tmp_path):
    models = require_ocr()
    params = {
        "redact_targets": [
            {"kind": "text", "query": "TOKENTYPO123"},
        ],
    }
    ctx, _ = make_ctx(
        tmp_path, [born_pdf(["Public only"])],
        {"recipe": "publish_clean", "params": params},
        models_dir=models,
    )
    assert error_code_of(lambda: pipeline.run(ctx)) == (
        "validation_failed"
    )


def test_blocker_publish_clean_targeted_failure_all_or_nothing(
    tmp_path,
):
    models = require_ocr()
    photo, _quad = receipt_photo()
    params = {
        "redact_targets": [
            {"kind": "text", "query": "TOKENBATCH123"},
        ],
    }
    # A non-PDF input cannot be redacted: targeted publish must
    # fail whole, not ship the PDF input as a partial batch.
    ctx, _ = make_ctx(
        tmp_path,
        [born_pdf(["Secret TOKENBATCH123"]), photo],
        {"recipe": "publish_clean", "params": params},
        models_dir=models,
    )
    assert error_code_of(lambda: pipeline.run(ctx)) == (
        "unsupported_format"
    )
    # A per-input redaction failure (unknown field) likewise
    # fails the whole targeted job.
    ctx2, _ = make_ctx(
        tmp_path / "b",
        [born_pdf(["Public"]), born_pdf(["Public two"])],
        {
            "recipe": "publish_clean",
            "params": {
                "redact_targets": [
                    {"kind": "field", "field_name": "NoSuchField"},
                ],
            },
        },
        models_dir=models,
    )
    assert error_code_of(lambda: pipeline.run(ctx2)) == (
        "validation_failed"
    )


def test_add_review_forwards_candidate_quads():
    """photo_scan / receipt_archive share Runner.add_review;
    labeled candidate_quads survive forwarding, unknown labels and
    malformed quads are dropped, never forwarded."""
    runner = object.__new__(common.Runner)
    runner.recipe = "photo_scan"
    runner.review_items = []
    runner._review_ids = set()
    runner.review_dropped = 0
    quad = [[10, 10], [110, 10], [110, 210], [10, 210]]
    runner.add_review(
        {
            "item_id": "scan-0-1", "stage": "corners",
            "reason": "corner_disagreement", "severity": "blocking",
            "candidate_quad": quad,
            "candidate_quads": {
                "classical": quad,
                "docaligner": quad,
                "other": quad,
            },
        },
        prefix="photo_scan",
        input_index=0,
    )
    item = runner.review_items[0]
    expected = [[float(x), float(y)] for x, y in quad]
    assert item["candidate_quads"] == {
        "classical": expected, "docaligner": expected,
    }
    runner.add_review(
        {
            "item_id": "scan-1-1", "stage": "corners",
            "reason": "corner_disagreement", "severity": "blocking",
            "candidate_quads": {"classical": [[1, 2]], "other": quad},
        },
        prefix="receipt_archive",
        input_index=1,
    )
    assert "candidate_quads" not in runner.review_items[1]


# --- scaled monotonic progress + mask forwarding ---


def test_u_ds3_runner_progress_monotonic_scaled(tmp_path, monkeypatch):
    """Sub-op ticks map into the step window; total is steps*100
    constant, done never regresses (Go Store.Progress rejects
    regression/total shrink), stage never contains a slash."""
    ctx, ids = make_ctx(
        tmp_path, [receipt_pdf(), receipt_pdf()],
        {"recipe": "searchable_pdf"},
    )
    progress = []
    ctx.progress = lambda d, t, s: progress.append((d, t, s))
    steps = (
        {"step_id": "inspect", "name": "inspect", "tools": ()},
        {"step_id": "ocr", "name": "ocr", "tools": ()},
        {"step_id": "validate", "name": "validate", "tools": ()},
        {"step_id": "assemble", "name": "assemble", "tools": ()},
    )
    runner = common.Runner(
        ctx, recipe="searchable_pdf", input_ids=ids, params={},
        params_public={}, overrides={}, password_ref=None,
        resume_from_job=None, steps=steps,
    )

    def stub_run(sub_ctx):
        # Per-page OCR ticks, including a regression attempt and a
        # slash-bearing stage that must be cleaned.
        sub_ctx.progress(0, 3, "ocr")
        sub_ctx.progress(1, 3, "ocr")
        sub_ctx.progress(2, 3, "ocr")
        sub_ctx.progress(1, 3, "ocr/regress")
        sub_ctx.progress(3, 3, "ocr")
        return {"data": {"ok": True}, "produced_files": []}

    monkeypatch.setattr(
        common, "load_op",
        lambda tool: SimpleNamespace(run=stub_run),
    )
    with runner.step("inspect"):
        pass
    with runner.step("ocr"):
        for index in (0, 1):
            runner.call_op(
                "document_ocr", {}, source_ids=[ids[index]],
                label_prefix=f"input-{index}-ocr",
                item_index=index, item_count=2,
            )
    with runner.step("validate"):
        pass
    with runner.step("assemble"):
        pass

    totals = {total for _done, total, _stage in progress}
    assert totals == {400}
    dones = [done for done, _total, _stage in progress]
    assert dones == sorted(dones), progress
    assert dones[-1] == 400
    assert all("/" not in stage for _d, _t, stage in progress)
    # OCR visibly advanced inside its step window (100..200):
    # item 0 ticks land at 116/133/150, item 1 at 166/183/199.
    ocr_dones = [
        done for done, _t, stage in progress
        if stage.startswith("searchable_pdf-document_ocr")
    ]
    assert 116 in ocr_dones and 150 in ocr_dones
    assert 199 in ocr_dones
    assert max(ocr_dones) < 200


def test_u_ds3_pipeline_params_mask_defaults_and_validation(tmp_path):
    for recipe in ("receipt_archive", "searchable_pdf"):
        params, _public = pipeline._validate_params(recipe, {})
        assert params["mask_card_digits"] is True, recipe
        params, _public = pipeline._validate_params(
            recipe, {"mask_card_digits": False}
        )
        assert params["mask_card_digits"] is False, recipe
        with pytest.raises(Exception) as excinfo:
            pipeline._validate_params(
                recipe, {"mask_card_digits": "false"}
            )
        assert getattr(excinfo.value, "error_code", None) == (
            "validation_failed"
        )


class _FakeStep:
    status = "completed"

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class _FakeRunner:
    """Minimal runner stub capturing recipe -> document_ocr args."""

    def __init__(self, params):
        self.params = params
        self.inputs = [
            SimpleNamespace(index=0, artifact_id="sha256:" + "a" * 64)
        ]
        self.password_ref = None
        self.calls = []

    def step(self, step_id):
        return _FakeStep()

    def call_op(self, tool, args, **kwargs):
        self.calls.append((tool, dict(args), kwargs))
        return {
            "data": {
                "output_artifact_id": "sha256:" + "b" * 64,
                "review_items": [],
                "sidecar_artifact_ids": {},
                "pdfa_verdict": "not_requested",
                "needs_review": False,
            },
            "produced": [],
        }

    def set_input(self, index, **kwargs):
        pass

    def add_review(self, item, **kwargs):
        pass

    def warn(self, warning):
        pass

    def promote_role(self, artifact_id, role):
        pass

    def finish_overrides(self, **kwargs):
        pass

    def dominant_error(self):
        return "worker_crashed"


def test_u_ds3_searchable_pdf_forwards_mask_card_digits():
    module = _load(
        "u_ds3_core_searchable_pdf",
        WORKER_DIR / "recipes" / "core_searchable_pdf.py",
    )
    fake_common = SimpleNamespace(
        StepFailure=common.StepFailure,
        inspect_artifact=lambda runner, aid, label_prefix: {},
        extract_text_chars=lambda runner, aid: 10,
        merge_pdfs=lambda runner, ids, **k: ids[0],
    )
    base = {"engine": "auto", "ocr_mode": "skip_text",
            "output_type": "pdf"}
    for params, expected in (
        ({**base, "mask_card_digits": False}, False),
        (dict(base), True),
    ):
        runner = _FakeRunner(params)
        module.run(runner, fake_common)
        ocr_calls = [c for c in runner.calls
                     if c[0] == "document_ocr"]
        assert len(ocr_calls) == 1
        assert ocr_calls[0][1]["mask_card_digits"] is expected
        assert ocr_calls[0][2]["item_index"] == 0
        assert ocr_calls[0][2]["item_count"] == 1


def test_u_ds3_receipt_archive_forwards_mask_card_digits():
    module = _load(
        "u_ds3_core_receipt_archive",
        WORKER_DIR / "recipes" / "core_receipt_archive.py",
    )
    captured = {}

    def fake_process(runner, inp, **kwargs):
        captured.update(kwargs)
        return {
            "index": inp.index, "status": "completed",
            "output_id": "sha256:" + "b" * 64, "variant_ids": {},
            "fields": None, "ocr_reviews": [],
            "scan_summary": None, "ocr_summary": None,
        }

    fake_common = SimpleNamespace(
        StepFailure=common.StepFailure,
        process_receipt_input=fake_process,
        apply_field_overrides=lambda *a: None,
        flush_ocr_reviews=lambda *a, **k: None,
        merge_pdfs=lambda runner, ids, **k: ids[0],
        contact_sheet=lambda runner, aid, label: None,
    )
    base = {"output_type": "pdf", "extract_kv": False,
            "dewarp": "auto", "dewarp_engine": "legacy",
            "assemble_pdf": True, "contact_sheet": False}
    for params, expected in (
        ({**base, "mask_card_digits": False}, False),
        (dict(base), True),
    ):
        captured.clear()
        runner = _FakeRunner(params)
        module.run(runner, fake_common)
        assert captured["mask_card_digits"] is expected


def test_u_ds5_runner_stages_match_go_regex_receipt_slice(
        tmp_path, monkeypatch):
    """B1+M1: every Runner stage matches Go reStage
    ^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$ (a ":" stage made
    Store.Progress drop the whole update), and a single-input
    receipt_archive scan (first half of the input slice) leaves
    the second half for OCR ticks to strictly advance done."""
    import re

    stage_re = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
    photo, _quad = receipt_photo()
    ctx, ids = make_ctx(
        tmp_path, [photo], {"recipe": "receipt_archive"})
    progress = []
    ctx.progress = lambda d, t, st: progress.append((d, t, st))
    steps = (
        {"step_id": "process_inputs", "name": "process",
         "tools": ()},
    )
    runner = common.Runner(
        ctx, recipe="receipt_archive", input_ids=ids, params={},
        params_public={}, overrides={}, password_ref=None,
        resume_from_job=None, steps=steps,
    )

    def stub_run(tool):
        def run(sub_ctx):
            if tool == "scan_process":
                sub_ctx.progress(0, 1, "scan")
                # Colon/slash sub-stages must sanitize to "-".
                sub_ctx.progress(1, 1, "scan:done/now")
                return {
                    "data": {
                        "review_items": [],
                        "variant_artifact_ids": {
                            "archival_color": ids[0],
                        },
                        "output_artifact_id": ids[0],
                    },
                    "produced_files": [],
                }
            assert tool == "document_ocr", tool
            for done in (0, 1, 2, 4):
                sub_ctx.progress(done, 4, "ocr")
            return {
                "data": {
                    "output_artifact_id": ids[0],
                    "review_items": [],
                    "extracted_fields": None,
                    "pdfa_verdict": "not_requested",
                    "needs_review": False,
                },
                "produced_files": [],
            }
        return SimpleNamespace(run=run)

    monkeypatch.setattr(common, "load_op", stub_run)
    with runner.step("process_inputs"):
        result = common.process_receipt_input(
            runner, runner.inputs[0], step_id="process_inputs",
            languages=["en"], output_type="pdf", extract_kv=False,
            variants=[], dewarp="auto",
        )
    assert result["status"] == "completed", result
    assert progress, "no progress emitted"
    for _done, _total, stage in progress:
        assert stage_re.match(stage), stage
    dones = [done for done, _t, _s in progress]
    assert dones == sorted(dones), progress
    scan_dones = [
        done for done, _t, stage in progress
        if stage.startswith("receipt_archive-scan_process")
    ]
    ocr_dones = [
        done for done, _t, stage in progress
        if stage == "receipt_archive-document_ocr-ocr"
    ]
    # Scan saturates its half at 50; OCR then strictly advances
    # through the second half instead of sitting at the cap.
    assert max(scan_dones) == 50, progress
    assert ocr_dones == [50, 62, 75, 99], progress
    assert all(
        b > a for a, b in zip(ocr_dones, ocr_dones[1:])), progress
    assert "receipt_archive-process_inputs" in {
        stage for _d, _t, stage in progress}
    assert (
        "receipt_archive-scan_process-scan-done-now"
        in {stage for _d, _t, stage in progress})


def test_dewarp_engine_param_defaults_and_validation():
    for recipe in ("receipt_archive", "photo_scan", "book_scan"):
        params, _public = pipeline._validate_params(recipe, {})
        assert params["dewarp_engine"] == "legacy", recipe
        params, _public = pipeline._validate_params(
            recipe, {"dewarp_engine": "elastic"}
        )
        assert params["dewarp_engine"] == "elastic", recipe
        with pytest.raises(Exception) as excinfo:
            pipeline._validate_params(
                recipe, {"dewarp_engine": "neural"}
            )
        assert getattr(excinfo.value, "error_code", None) == (
            "validation_failed"
        ), recipe
    with pytest.raises(Exception):
        pipeline._validate_params(
            "tax_evidence_pack", {"dewarp_engine": "elastic"}
        )


class _ScanRunner(_FakeRunner):
    """Runner stub whose inputs are images and whose scan/OCR calls
    return completed shapes, capturing every call."""

    def __init__(self, params):
        super().__init__(params)
        self.inputs = [SimpleNamespace(
            index=0, artifact_id="sha256:" + "a" * 64,
            media_type="image/png",
        )]
        self.extras = {}
        self.manifest_path = None

    def set_input(self, index, **kwargs):
        if kwargs.get("extra"):
            self.extras.setdefault(index, {}).update(kwargs["extra"])

    def quad_override_for(self, inp):
        return None

    def add_gap(self, **kwargs):
        pass

    def finish_overrides(self, **kwargs):
        pass

    def call_op(self, tool, args, **kwargs):
        self.calls.append((tool, dict(args), kwargs))
        return {
            "data": {
                "output_artifact_id": "sha256:" + "b" * 64,
                "variant_artifact_ids": {
                    "archival_color": "sha256:" + "b" * 64,
                },
                "review_items": [],
                "sidecar_artifact_ids": {},
                "pdfa_verdict": "not_requested",
                "needs_review": False,
            },
            "produced": (
                [{"role": "manifest", "path": str(self.manifest_path)}]
                if tool == "scan_process" and self.manifest_path
                else []
            ),
        }


def _scan_calls(runner):
    return [c for c in runner.calls if c[0] == "scan_process"]


def test_receipt_archive_forwards_dewarp_engine():
    module = _load(
        "core_receipt_archive_dewarp",
        WORKER_DIR / "recipes" / "core_receipt_archive.py",
    )
    captured = {}

    def fake_process(runner, inp, **kwargs):
        captured.update(kwargs)
        return {
            "index": inp.index, "status": "completed",
            "output_id": "sha256:" + "b" * 64, "variant_ids": {},
            "fields": None, "ocr_reviews": [],
            "scan_summary": None, "ocr_summary": None,
        }

    fake_common = SimpleNamespace(
        StepFailure=common.StepFailure,
        process_receipt_input=fake_process,
        apply_field_overrides=lambda *a: None,
        flush_ocr_reviews=lambda *a, **k: None,
        merge_pdfs=lambda runner, ids, **k: ids[0],
        contact_sheet=lambda runner, aid, label: None,
    )
    params = {
        "output_type": "pdf", "extract_kv": False, "dewarp": "auto",
        "dewarp_engine": "fragment", "assemble_pdf": True,
        "contact_sheet": False,
    }
    module.run(_FakeRunner(params), fake_common)
    assert captured["dewarp_engine"] == "fragment"
    assert captured["report_dewarp"] is True


def test_process_receipt_input_forwards_engine_and_summary(tmp_path):
    manifest = {
        "dewarp_engine": "elastic",
        "pages": [{
            "decision": "accepted", "quad_source": "override",
            "dewarp_effective": "off",
            "dewarp_reason": "layout_unsupported",
            "dewarp": {
                "engine": "elastic", "mode": "auto", "applied": False,
                "abstained": True, "reason": "layout_unsupported",
                "detail": "coverage/gap_too_wide",
                "twist_before": 0.19, "twist_after": None,
            },
        }],
    }
    manifest_path = tmp_path / "scan-manifest.json"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

    class Runner(_ScanRunner):
        def call_op(self, tool, args, **kwargs):
            result = super().call_op(tool, args, **kwargs)
            if tool == "scan_process":
                result["produced"] = [{
                    "role": "manifest", "path": str(manifest_path),
                }]
            return result

    for engine in ("elastic", "legacy"):
        runner = Runner({})
        inp = runner.inputs[0]
        result = common.process_receipt_input(
            runner, inp, step_id="process_inputs", languages=["auto"],
            output_type="pdf", extract_kv=False,
            variants=["archival_color"], dewarp="auto",
            dewarp_engine=engine, report_dewarp=True,
        )
        assert _scan_calls(runner)[0][1]["dewarp_engine"] == engine
        summary = result["scan_summary"]
        assert summary["dewarp_engine"] == "elastic"
        assert summary["dewarp_applied"] is False
        assert summary["dewarp_reason"] == "layout_unsupported"
    # Default is legacy: tax_evidence_pack, which never passes an
    # engine, scans with legacy.
    runner = Runner({})
    result = common.process_receipt_input(
        runner, runner.inputs[0], step_id="process_inputs",
        languages=["auto"], output_type="pdf", extract_kv=True,
        variants=["archival_color"], dewarp="auto",
    )
    assert _scan_calls(runner)[0][1]["dewarp_engine"] == "legacy"
    # Without report_dewarp the summary keeps its old keys exactly,
    # so tax_evidence_pack output is unchanged.
    assert set(result["scan_summary"]) == {
        "decision", "quad_source", "dewarp_effective",
    }


def _declined_manifest(tmp_path) -> Path:
    manifest = {
        "dewarp_engine": "elastic",
        "pages": [{
            "decision": "accepted", "quad_source": "override",
            "dewarp_effective": "off",
            "dewarp_reason": "layout_unsupported",
            "dewarp": {
                "engine": "elastic", "mode": "auto", "applied": False,
                "abstained": True, "reason": "layout_unsupported",
                "detail": "coverage/gap_too_wide",
                "twist_before": 0.19, "twist_after": None,
            },
        }],
    }
    path = tmp_path / "scan-manifest.json"
    path.write_text(json.dumps(manifest), encoding="utf-8")
    return path


def test_photo_scan_forwards_dewarp_engine(tmp_path):
    module = _load(
        "core_photo_scan_dewarp",
        WORKER_DIR / "recipes" / "core_photo_scan.py",
    )
    fake_common = SimpleNamespace(
        StepFailure=common.StepFailure,
        scan_dewarp_summary=common.scan_dewarp_summary,
        merge_pdfs=lambda runner, ids, **k: ids[0],
        contact_sheet=lambda runner, aid, label: None,
    )
    params = {
        "dewarp": "auto", "dewarp_engine": "elastic",
        "assemble_pdf": True, "enhance_color": True,
        "contact_sheet": False,
    }
    runner = _ScanRunner(params)
    runner.manifest_path = _declined_manifest(tmp_path)
    module.run(runner, fake_common)
    assert _scan_calls(runner)[0][1]["dewarp_engine"] == "elastic"
    # A declined page reports engine/applied/reason per input.
    assert runner.extras[0]["scan"] == {
        "dewarp_engine": "elastic", "dewarp_applied": False,
        "dewarp_reason": "layout_unsupported",
    }


def test_book_scan_forwards_dewarp_engine(tmp_path):
    module = _load(
        "v11_book_scan_dewarp",
        WORKER_DIR / "recipes" / "v11_book_scan.py",
    )
    fake_common = SimpleNamespace(
        StepFailure=common.StepFailure,
        scan_dewarp_summary=common.scan_dewarp_summary,
        merge_pdfs=lambda runner, ids, **k: ids[0],
        pdf_page_count=lambda runner, aid: 1,
    )
    params = {
        "dewarp": "auto", "dewarp_engine": "fragment",
        "split_two_up": False, "detect_blank_pages": False,
        "output_type": "pdf",
    }
    runner = _ScanRunner(params)
    runner.manifest_path = _declined_manifest(tmp_path)
    module.run(runner, fake_common)
    assert _scan_calls(runner)[0][1]["dewarp_engine"] == "fragment"
    assert runner.extras[0]["scan"] == [{
        "page": 1, "dewarp_engine": "elastic",
        "dewarp_applied": False,
        "dewarp_reason": "layout_unsupported",
    }]
