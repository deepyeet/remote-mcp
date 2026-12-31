"""U2.3 scan_process tests. Synthetic fixtures only.

Every image is generated in-test (flat / curled-sim / pale / tall /
red-stamp / no-doc) and stored in a throwaway docstore layout
(``artifacts/sha256/<2hex>/<hash>``); no private or downloaded
fixtures. DocAligner is exercised through an injected predictor
double for the agreement/disagreement/abstain matrix, plus a
real-model test that runs only when the pinned models are present
(``REMOTE_MCP_TEST_MODELS_DIR`` or the local docstore models dir)
and skips otherwise. Completed outputs are validated against the
frozen bundled output schema.
"""

from __future__ import annotations

import ast
import hashlib
import importlib.util
import io
import json
import math
import os
import platform
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import cv2
import numpy as np
import pikepdf
import pytest
from PIL import Image

WORKER_DIR = Path(__file__).resolve().parents[1]
REPO = WORKER_DIR.parent
for _p in (str(REPO), str(WORKER_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import registry  # noqa: E402
from worker.supervisor import OpError  # noqa: E402


def _load_op(name: str) -> Any:
    spec = importlib.util.spec_from_file_location(
        f"test_op_{name}", WORKER_DIR / "ops" / f"{name}.py"
    )
    module = importlib.util.module_from_spec(spec)
    sys.modules[f"test_op_{name}"] = module
    spec.loader.exec_module(module)
    return module


scan = _load_op("scan")


# --- synthetic fixtures -------------------------------------------------
def receipt_image(
    pale: bool = False,
    stamp: bool = False,
    tall: bool = False,
    curled: bool = False,
) -> tuple[np.ndarray, np.ndarray]:
    """RGB receipt photo + ground-truth quad (TL,TR,BR,BL)."""
    height, width = (1400, 900) if tall else (1100, 900)
    img = np.zeros((height, width, 3), np.uint8)
    img[:] = (70, 60, 55)
    quad = np.array(
        [[220, 140], [700, 110], [740, height - 160], [180, height - 120]],
        np.float32,
    )
    cv2.fillPoly(img, [quad.astype(np.int32)], (250, 250, 246))
    ink = (220, 220, 215) if pale else (30, 30, 30)
    # Glyph-sized segments per text row (the classical glyph-row
    # evidence counts small components, not full-width rules).
    for i in range(20):
        y = 230 + i * 70
        if y > height - 220:
            break
        x = 280
        while x < 620:
            seg = 14 + (x * 7 + i * 13) % 22
            cv2.rectangle(img, (x, y), (x + seg, y + 11), ink, -1)
            x += seg + 10
        x = 300
        while x < 500:
            seg = 12 + (x * 5 + i * 11) % 18
            cv2.rectangle(img, (x, y + 28), (x + seg, y + 38), ink, -1)
            x += seg + 9
    if stamp:
        cv2.circle(img, (600, height - 300), 55, (200, 30, 30), 10)
        cv2.circle(img, (600, height - 300), 30, (200, 30, 30), 6)
    if curled:
        # Vertical shading bands + slight horizontal sway, the
        # synthetic curl the classical ensemble was tuned against.
        shade = np.linspace(0.82, 1.0, width, dtype=np.float32)
        wave = 0.06 * np.sin(np.linspace(0, 6.28, width, dtype=np.float32))
        factor = (shade + wave)[None, :, None]
        img = np.clip(img.astype(np.float32) * factor, 0, 255).astype(np.uint8)
    return img, quad


def nodoc_image(kind: str = "shapes") -> np.ndarray:
    if kind == "noise":
        return np.random.default_rng(7).integers(
            0, 255, (1100, 900, 3), dtype=np.uint8
        )
    img = np.zeros((1100, 900, 3), np.uint8)
    for y in range(1100):
        img[y, :] = (y * 255 // 1100, 120, 200 - y * 150 // 1100)
    cv2.circle(img, (450, 550), 220, (240, 240, 240), -1)
    cv2.rectangle(img, (100, 100), (350, 300), (20, 20, 20), -1)
    return img


def png_bytes(img: np.ndarray) -> bytes:
    buf = io.BytesIO()
    Image.fromarray(img).save(buf, format="PNG")
    return buf.getvalue()


@dataclass
class Ctx:
    args: dict[str, Any]
    artifacts_dir: Path
    staging_dir: Path
    models_dir: Path
    secrets: dict[str, str] = field(default_factory=dict)
    tool: str = "scan_process"
    tmp_dir: Path | None = None
    cache_dir: Path | None = None
    deadline_ms: int = 25000

    def progress(self, done: int, total: int, stage: str) -> None:
        pass


class Store:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.artifacts = root / "artifacts"
        self.models = root / "models"
        self.artifacts.mkdir(parents=True)
        self.models.mkdir(parents=True)
        self._job = 0

    def put(self, data: bytes) -> str:
        digest = hashlib.sha256(data).hexdigest()
        path = self.artifacts / "sha256" / digest[:2] / digest
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return "sha256:" + digest

    def ctx(self, args: dict[str, Any], models_dir: Path | None = None) -> Ctx:
        self._job += 1
        staging = (
            self.root / "jobs" / f"job_test{self._job:04d}" / "staging"
        )
        staging.mkdir(parents=True)
        return Ctx(
            args=args,
            artifacts_dir=self.artifacts,
            staging_dir=staging,
            models_dir=models_dir or self.models,
            tmp_dir=self.root / "tmp",
            cache_dir=self.root / "cache",
        )


@pytest.fixture()
def store(tmp_path: Path) -> Store:
    return Store(tmp_path)


def predictor_for(quad: Any, peaks=(0.92, 0.93, 0.94, 0.91)):
    def predict(img: np.ndarray) -> dict:
        return scan.make_prediction(quad, list(peaks))

    return predict


def weak_predictor(img: np.ndarray) -> dict:
    return scan.make_prediction(
        [[200, 100], [700, 100], [700, 900], [200, 900]],
        [0.05, 0.04, 0.06, 0.05],
    )


def validate_completed(data: dict) -> None:
    from jsonschema import Draft202012Validator

    import proto

    schema = json.loads(
        (REPO / "schemas/v1/bundled/scan_process.output.schema.json")
        .read_text(encoding="utf-8")
    )
    errors = list(Draft202012Validator(schema).iter_errors(data))
    assert not errors, [e.message for e in errors]
    # The hand-written proto validator must agree with the schema.
    proto._validate_completed_tool_result_shape(
        "scan_process", data["job_id"], data
    )


def manifest_of(result: dict, ctx: Ctx) -> dict:
    for entry in result["produced_files"]:
        if entry["rel_path"] == "scan-manifest.json":
            return json.loads(
                (ctx.staging_dir / entry["rel_path"]).read_text()
            )
    raise AssertionError("no manifest produced")


def produced_bytes(result: dict, ctx: Ctx, rel_path: str) -> bytes:
    return (ctx.staging_dir / rel_path).read_bytes()


# --- registry -----------------------------------------------------------
def test_registry_discovers_scan_heavy() -> None:
    ops = registry.discover_ops(WORKER_DIR / "ops")
    assert "scan_process" in ops
    assert ops["scan_process"].slot == "heavy"
    assert ops["scan_process"].module == "scan"


# --- agreement / accept ---------------------------------------------------
def test_flat_agreement_accepts_and_assembles_pdf(store: Store) -> None:
    img, quad = receipt_image()
    source = store.put(png_bytes(img))
    ctx = store.ctx({"sources": [source], "profile": "receipt"})
    result = scan.run(ctx, predictor=predictor_for(quad))
    data = result["data"]
    validate_completed(data)
    assert data["state"] == "completed"
    assert data["needs_review"] is False
    assert data["review_items"] == []
    assert set(data["variant_artifact_ids"]) == {"archival_color"}
    assert data["output_artifact_id"] == data["variant_artifact_ids"][
        "archival_color"
    ]
    pdf = produced_bytes(result, ctx, "variant-archival_color.pdf")
    assert pdf.startswith(b"%PDF-")
    with pikepdf.open(io.BytesIO(pdf)) as doc:
        assert len(doc.pages) == 1
        box = doc.pages[0].mediabox
        ratio = float(box[2]) / float(box[3])
    # Quad is ~510x830 px: tall aspect preserved.
    assert 0.55 < ratio < 0.68
    manifest = manifest_of(result, ctx)
    assert manifest["docaligner"]["mode"] == "advisory_crosscheck"
    assert manifest["docaligner"]["model"] == "docaligner-lcnet100"
    assert manifest["dewarp_effective"] == "off"
    page = manifest["pages"][0]
    assert page["decision"] == "accepted"
    assert page["iou_classical_docaligner"] >= 0.92
    assert page["docaligner"]["peaks"]
    assert page["quality"]["ink_contrast"] > 50


def test_curled_sim_accepts_or_reviews_safely(store: Store) -> None:
    img, quad = receipt_image(curled=True)
    source = store.put(png_bytes(img))
    ctx = store.ctx({"sources": [source], "profile": "receipt"})
    result = scan.run(ctx, predictor=predictor_for(quad))
    validate_completed(result["data"])
    page = manifest_of(result, ctx)["pages"][0]
    assert page["decision"] in ("accepted", "review")
    if page["decision"] == "accepted":
        assert result["data"]["variant_artifact_ids"]


def test_tall_receipt_aspect_preserved(store: Store) -> None:
    img, quad = receipt_image(tall=True)
    source = store.put(png_bytes(img))
    ctx = store.ctx({"sources": [source], "profile": "receipt"})
    result = scan.run(ctx, predictor=predictor_for(quad))
    assert result["data"]["needs_review"] is False
    pdf = produced_bytes(result, ctx, "variant-archival_color.pdf")
    with pikepdf.open(io.BytesIO(pdf)) as doc:
        box = doc.pages[0].mediabox
        ratio = float(box[2]) / float(box[3])
    assert ratio < 0.5  # ~510x1150 quad


def test_red_stamp_retained_in_archival(store: Store) -> None:
    img, quad = receipt_image(stamp=True)
    source = store.put(png_bytes(img))
    ctx = store.ctx({
        "sources": [source], "profile": "receipt",
        "variants": ["archival_color", "bw_sauvola"],
        "assemble_pdf": False,
    })
    result = scan.run(ctx, predictor=predictor_for(quad))
    assert result["data"]["needs_review"] is False
    page = manifest_of(result, ctx)["pages"][0]
    assert page["quality"]["red_stamp_pixels_warped"] > 500
    assert page["quality"]["stamp_retention"] >= 0.85
    # Sauvola derivative is a grayscale PNG, never the master.
    sauvola = produced_bytes(result, ctx, "variant-bw_sauvola.png")
    with Image.open(io.BytesIO(sauvola)) as pil:
        assert pil.mode == "L"
        values = set(np.asarray(pil).ravel().tolist())
    assert values <= {0, 255}


def test_all_variants_and_multi_source_pdf(store: Store) -> None:
    img, quad = receipt_image()
    s1 = store.put(png_bytes(img))
    img2, _ = receipt_image(stamp=True)
    s2 = store.put(png_bytes(img2))
    ctx = store.ctx({
        "sources": [s1, s2], "profile": "form",
        "variants": ["rectified_raw", "bw_sauvola", "enhanced_gray",
                     "archival_color"],
    })
    result = scan.run(ctx, predictor=predictor_for(quad))
    data = result["data"]
    validate_completed(data)
    assert set(data["variant_artifact_ids"]) == {
        "archival_color", "enhanced_gray", "bw_sauvola", "rectified_raw"
    }
    for variant in data["variant_artifact_ids"]:
        pdf = produced_bytes(result, ctx, f"variant-{variant}.pdf")
        with pikepdf.open(io.BytesIO(pdf)) as doc:
            assert len(doc.pages) == 2
    roles = {e["rel_path"]: e["role"] for e in result["produced_files"]}
    assert roles["scan-manifest.json"] == "manifest"
    assert roles["variant-archival_color.pdf"] == "variant"


def test_assemble_pdf_false_single_image(store: Store) -> None:
    img, quad = receipt_image()
    source = store.put(png_bytes(img))
    ctx = store.ctx({
        "sources": [source], "profile": "photo", "assemble_pdf": False,
    })
    result = scan.run(ctx, predictor=predictor_for(quad))
    data = produced_bytes(result, ctx, "variant-archival_color.jpg")
    assert data.startswith(b"\xff\xd8\xff")
    entry = next(
        e for e in result["produced_files"]
        if e["rel_path"] == "variant-archival_color.jpg"
    )
    assert entry["media_type"] == "image/jpeg"
    assert entry["retention"] == "derivative"


def test_deterministic_output(store: Store) -> None:
    img, quad = receipt_image(stamp=True)
    source = store.put(png_bytes(img))
    ids = []
    for _ in range(2):
        ctx = store.ctx({"sources": [source], "profile": "receipt"})
        result = scan.run(ctx, predictor=predictor_for(quad))
        ids.append(result["data"]["output_artifact_id"])
    assert ids[0] == ids[1]


# --- abstention / review matrix -------------------------------------------
def test_pale_classical_abstain_docaligner_candidate_reviews(
    store: Store,
) -> None:
    img, quad = receipt_image(pale=True)
    source = store.put(png_bytes(img))
    ctx = store.ctx({"sources": [source], "profile": "receipt"})
    result = scan.run(ctx, predictor=predictor_for(quad))
    data = result["data"]
    validate_completed(data)
    # Never unilateral auto-crop: review + overlay, no variant page.
    assert data["needs_review"] is True
    assert data["variant_artifact_ids"] == {}
    assert "output_artifact_id" not in data
    item = data["review_items"][0]
    assert item["reason"] == (
        "pale_or_classical_abstain_docaligner_candidate"
    )
    assert item["candidate_quad"]
    assert item["overlay_artifact_id"].startswith("sha256:")
    overlay = produced_bytes(result, ctx, "overlay-000-01.png")
    assert overlay.startswith(b"\x89PNG")
    entry = next(
        e for e in result["produced_files"] if e["role"] == "overlay"
    )
    assert entry["retention"] == "ephemeral_sensitive"
    assert "sha256:" + entry["sha256"] == item["overlay_artifact_id"]


def test_disagreement_vetoes_classical_crop(store: Store) -> None:
    img, quad = receipt_image()
    shifted = quad + np.array([150, 0], np.float32)
    source = store.put(png_bytes(img))
    ctx = store.ctx({"sources": [source], "profile": "receipt"})
    result = scan.run(ctx, predictor=predictor_for(shifted))
    data = result["data"]
    validate_completed(data)
    assert data["needs_review"] is True
    assert data["variant_artifact_ids"] == {}
    assert data["review_items"][0]["reason"] == "corner_disagreement"
    page = manifest_of(result, ctx)["pages"][0]
    assert page["iou_classical_docaligner"] < 0.92
    assert page["classical"]["quad"]
    assert page["docaligner"]["quad"]
    # both labeled quads ride the review item, matching the
    # manifest, so the chosen one copies verbatim into
    # quad_overrides (no manual quad derivation).
    item = data["review_items"][0]
    assert item["candidate_quads"]["classical"] == page["classical"]["quad"]
    assert item["candidate_quads"]["docaligner"] == page["docaligner"]["quad"]
    assert item["suggested_action"] == (
        "inspect overlay (green=classical, magenta=docaligner) and "
        "resubmit chosen quad from candidate_quads via quad_overrides"
    )


def test_disagreement_resubmit_docaligner_quad_accepts(
    store: Store,
) -> None:
    """resubmitting candidate_quads.docaligner via
    quad_overrides accepts that quad verbatim."""
    img, quad = receipt_image()
    shifted = quad + np.array([150, 0], np.float32)
    source = store.put(png_bytes(img))
    ctx = store.ctx({"sources": [source], "profile": "receipt"})
    result = scan.run(ctx, predictor=predictor_for(shifted))
    item = result["data"]["review_items"][0]
    chosen = item["candidate_quads"]["docaligner"]
    ctx = store.ctx({
        "sources": [source], "profile": "receipt",
        "quad_overrides": {source: chosen},
    })
    result = scan.run(ctx, predictor=predictor_for(shifted))
    data = result["data"]
    validate_completed(data)
    assert data["needs_review"] is False
    assert data["variant_artifact_ids"]
    page = manifest_of(result, ctx)["pages"][0]
    assert page["decision"] == "accepted"
    assert page["reason"] == "quad_override"
    assert page["final_quad"] == chosen


def test_weak_peak_vetoes_classical_crop(store: Store) -> None:
    img, _quad = receipt_image()
    source = store.put(png_bytes(img))
    ctx = store.ctx({"sources": [source], "profile": "receipt"})
    result = scan.run(ctx, predictor=weak_predictor)
    data = result["data"]
    assert data["needs_review"] is True
    assert data["variant_artifact_ids"] == {}
    assert data["review_items"][0]["reason"] == "docaligner_weak_peak"


def test_no_doc_abstains(store: Store) -> None:
    for kind in ("shapes", "noise"):
        source = store.put(png_bytes(nodoc_image(kind)))
        ctx = store.ctx({"sources": [source], "profile": "receipt"})
        with pytest.raises(OpError) as exc:
            scan.run(ctx, predictor=weak_predictor)
        assert exc.value.error_code == "no_document"


def test_mixed_batch_accepted_plus_nodoc_reviews(store: Store) -> None:
    img, quad = receipt_image()
    s1 = store.put(png_bytes(img))
    s2 = store.put(png_bytes(nodoc_image()))
    calls = {"n": 0}

    def predict(image: np.ndarray) -> dict:
        calls["n"] += 1
        if calls["n"] == 1:
            return scan.make_prediction(quad, [0.92, 0.93, 0.94, 0.91])
        return weak_predictor(image)

    ctx = store.ctx({"sources": [s1, s2], "profile": "receipt"})
    result = scan.run(ctx, predictor=predict)
    data = result["data"]
    validate_completed(data)
    assert data["needs_review"] is True
    assert data["variant_artifact_ids"]
    assert data["review_items"][0]["reason"] == "no_document"
    assert data["review_items"][0]["source_index"] == 1
    pdf = produced_bytes(result, ctx, "variant-archival_color.pdf")
    with pikepdf.open(io.BytesIO(pdf)) as doc:
        assert len(doc.pages) == 1


# --- quad overrides ---------------------------------------------------------
def test_quad_override_accepts_without_docaligner(store: Store) -> None:
    img, quad = receipt_image(pale=True)
    source = store.put(png_bytes(img))

    def exploding(image: np.ndarray) -> dict:
        raise AssertionError("predictor must not run for overrides")

    ctx = store.ctx({
        "sources": [source], "profile": "receipt",
        "quad_overrides": {source: quad.tolist()},
    })
    result = scan.run(ctx, predictor=exploding)
    assert result["data"]["needs_review"] is False
    page = manifest_of(result, ctx)["pages"][0]
    assert page["reason"] == "quad_override"


def test_quad_override_index_key_and_validation(store: Store) -> None:
    img, quad = receipt_image()
    source = store.put(png_bytes(img))
    ctx = store.ctx({
        "sources": [source], "profile": "receipt",
        "quad_overrides": {"0": quad.tolist()},
    })
    assert scan.run(ctx, predictor=weak_predictor)["data"][
        "needs_review"
    ] is False
    # Non-convex / wrong winding is rejected, never reordered.
    bad = [quad[0].tolist(), quad[2].tolist(),
           quad[1].tolist(), quad[3].tolist()]
    ctx = store.ctx({
        "sources": [source], "profile": "receipt",
        "quad_overrides": {"0": bad},
    })
    with pytest.raises(OpError) as exc:
        scan.run(ctx, predictor=weak_predictor)
    assert exc.value.error_code == "validation_failed"
    # Unknown override key fails closed.
    ctx = store.ctx({
        "sources": [source], "profile": "receipt",
        "quad_overrides": {"5": quad.tolist()},
    })
    with pytest.raises(OpError) as exc:
        scan.run(ctx, predictor=weak_predictor)
    assert exc.value.error_code == "validation_failed"


# --- fail-closed gates -------------------------------------------------------
def test_model_missing_and_hash_mismatch(store: Store) -> None:
    img, _quad = receipt_image()
    source = store.put(png_bytes(img))
    ctx = store.ctx({"sources": [source], "profile": "receipt"})
    with pytest.raises(OpError) as exc:
        scan.run(ctx)  # empty models dir
    assert exc.value.error_code == "model_missing"
    # A present but wrong-hash model file is also model_missing.
    (store.models / "lcnet100_h_e_bifpn_256_fp32.onnx").write_bytes(b"fake")
    ctx = store.ctx({"sources": [source], "profile": "receipt"})
    with pytest.raises(OpError) as exc:
        scan.run(ctx)
    assert exc.value.error_code == "model_missing"


def test_source_gates(store: Store) -> None:
    img, quad = receipt_image()
    source = store.put(png_bytes(img))
    # Host paths are refused: artifact ids only.
    ctx = store.ctx({"sources": ["/etc/passwd"], "profile": "receipt"})
    with pytest.raises(OpError) as exc:
        scan.run(ctx, predictor=predictor_for(quad))
    assert exc.value.error_code == "validation_failed"
    # Hash mismatch blob.
    digest = source[len("sha256:"):]
    blob = store.artifacts / "sha256" / digest[:2] / digest
    blob.write_bytes(b"tampered")
    ctx = store.ctx({"sources": [source], "profile": "receipt"})
    with pytest.raises(OpError) as exc:
        scan.run(ctx, predictor=predictor_for(quad))
    assert exc.value.error_code == "validation_failed"
    # Symlinked blob.
    blob.unlink()
    real = store.root / "real.png"
    real.write_bytes(png_bytes(img))
    blob.symlink_to(real)
    ctx = store.ctx({"sources": [source], "profile": "receipt"})
    with pytest.raises(OpError) as exc:
        scan.run(ctx, predictor=predictor_for(quad))
    assert exc.value.error_code == "path_outside_roots"


def test_unsupported_and_locked_gates(store: Store) -> None:
    img, quad = receipt_image()
    source = store.put(png_bytes(img))
    pdf_source = store.put(b"%PDF-1.7\n%fake\n")
    ctx = store.ctx({"sources": [pdf_source], "profile": "receipt"})
    with pytest.raises(OpError) as exc:
        scan.run(ctx, predictor=predictor_for(quad))
    assert exc.value.error_code == "unsupported_format"
    # profile "book" landed in U3.4: same geometry gates, scans.
    ctx = store.ctx({"sources": [source], "profile": "book"})
    result = scan.run(ctx, predictor=predictor_for(quad))
    assert result["data"]["state"] == "completed"
    # dewarp="force" no longer fails missing_dependency;
    # on a flat receipt both force and auto keep the page intact.
    flat_img, flat_quad = _flat_upright_receipt()
    flat_source = store.put(png_bytes(flat_img))
    ctx_off = store.ctx({
        "sources": [flat_source], "profile": "receipt", "dewarp": "off",
        "quad_overrides": {flat_source: flat_quad.tolist()},
    })
    res_off = scan.run(ctx_off, predictor=weak_predictor)
    ctx_force = store.ctx({
        "sources": [flat_source], "profile": "receipt", "dewarp": "force",
        "quad_overrides": {flat_source: flat_quad.tolist()},
    })
    res_force = scan.run(ctx_force, predictor=weak_predictor)
    validate_completed(res_force["data"])
    manifest_force = manifest_of(res_force, ctx_force)
    assert manifest_force["dewarp_requested"] == "force"
    assert manifest_force["dewarp_effective"] == "off"
    page_force = manifest_force["pages"][0]
    assert page_force["dewarp_effective"] == "off"
    assert page_force["dewarp_reason"] == "rejected_keep_better"
    assert page_force["quad_source"] == "quad_override"
    # Never degrades a flat page: output matches dewarp="off".
    assert (
        res_force["data"]["output_artifact_id"]
        == res_off["data"]["output_artifact_id"]
    )
    ctx_auto = store.ctx({
        "sources": [flat_source], "profile": "receipt", "dewarp": "auto",
        "quad_overrides": {flat_source: flat_quad.tolist()},
    })
    res_auto = scan.run(ctx_auto, predictor=weak_predictor)
    validate_completed(res_auto["data"])
    manifest_auto = manifest_of(res_auto, ctx_auto)
    assert manifest_auto["dewarp_requested"] == "auto"
    assert manifest_auto["dewarp_effective"] == "off"
    page_auto = manifest_auto["pages"][0]
    assert page_auto["dewarp_effective"] == "off"
    assert page_auto["dewarp_reason"] == "below_threshold"
    assert res_auto["data"]["confidence_summary"]["components"][
        "pages_dewarped"
    ] == 0


def test_heatmap_decode_weak_and_valid() -> None:
    heat = np.zeros((1, 4, 128, 128), np.float32)
    for channel, (y, x) in enumerate(
        [(20, 30), (20, 90), (100, 90), (100, 30)]
    ):
        heat[0, channel, y, x] = 0.9
    pred = scan._decode_heatmap(heat, (1100, 900))
    assert pred["valid"] is True
    assert pred["min_peak"] == pytest.approx(0.9)
    heat[0, 0] = 0.1
    pred = scan._decode_heatmap(heat, (1100, 900))
    assert pred["valid"] is False
    assert pred["reason"] == "weak_peak"


# --- real pinned model (only when present in this environment) -------------
def _real_models_dir() -> Path | None:
    env = os.environ.get("REMOTE_MCP_TEST_MODELS_DIR")
    candidates = [Path(env)] if env else []
    candidates.append(
        Path.home() / ".local/share/remote-mcp/docstore/models"
    )
    for candidate in candidates:
        if (candidate / "lcnet100_h_e_bifpn_256_fp32.onnx").is_file():
            return candidate
    return None


@pytest.mark.skipif(
    _real_models_dir() is None,
    reason="pinned DocAligner models not present in this environment",
)
@pytest.mark.parametrize("model_name", ["lcnet100", "fastvit_t8"])
def test_real_docaligner_matrix(store: Store, model_name: str) -> None:
    models = _real_models_dir()
    img, _quad = receipt_image()
    source = store.put(png_bytes(img))
    ctx = store.ctx(
        {"sources": [source], "profile": "receipt"}, models_dir=models
    )
    result = scan.run(ctx, model_name=model_name)
    validate_completed(result["data"])
    assert result["data"]["needs_review"] is False
    manifest = manifest_of(result, ctx)
    assert manifest["docaligner"]["model_verified"] is True
    assert manifest["pages"][0]["iou_classical_docaligner"] >= 0.92

    pale, _ = receipt_image(pale=True)
    source = store.put(png_bytes(pale))
    ctx = store.ctx(
        {"sources": [source], "profile": "receipt"}, models_dir=models
    )
    result = scan.run(ctx, model_name=model_name)
    assert result["data"]["needs_review"] is True
    assert result["data"]["variant_artifact_ids"] == {}

    source = store.put(png_bytes(nodoc_image()))
    ctx = store.ctx(
        {"sources": [source], "profile": "receipt"}, models_dir=models
    )
    with pytest.raises(OpError) as exc:
        scan.run(ctx, model_name=model_name)
    assert exc.value.error_code == "no_document"


def test_supervisor_child_loads_op_and_preserves_operror(
    store: Store,
) -> None:
    """The supervisor child loads ops by file path with supervisor.py
    as __main__; structured errors must keep their error_code
    (OpError identity) instead of degrading to worker_crashed."""
    import subprocess

    img, quad = receipt_image()
    source = store.put(png_bytes(img))

    def child(args: dict) -> dict:
        ctx = store.ctx(args)
        request = {
            "tool": "scan_process", "slot": "heavy", "module": "scan",
            "module_path": str(WORKER_DIR / "ops" / "scan.py"),
            "args": args,
            "staging_dir": str(ctx.staging_dir),
            "tmp_dir": str(store.root / "tmp"),
            "artifacts_dir": str(store.artifacts),
            "models_dir": str(store.models),
            "cache_dir": str(store.root / "cache"),
            "deadline_ms": 25000,
        }
        proc = subprocess.run(
            [sys.executable, str(WORKER_DIR / "supervisor.py"), "--child"],
            input=json.dumps(request) + "\n",
            capture_output=True, text=True, timeout=60,
        )
        lines = [ln for ln in proc.stdout.splitlines() if ln.strip()]
        return json.loads(lines[-1])

    ok = child({
        "sources": [source], "profile": "receipt",
        "quad_overrides": {source: quad.tolist()},
    })
    assert ok["kind"] == "result"
    validate_completed(ok["data"])
    assert ok["produced_files"]
    # profile "book" landed in U3.4 (was missing_dependency in
    # U2.3); without a quad override/model it may abstain, but it
    # must not fail missing_dependency.
    book = child({"sources": [source], "profile": "book"})
    assert book.get("error_code") != "missing_dependency"


# --- U2.3 fix round: review majors M1-M3 + minors ----------------------
def doc_image_quad(
    quad: Any, pale: bool = False
) -> np.ndarray:
    """Synthetic document photo with an exact ground-truth quad."""
    img = np.zeros((1100, 900, 3), np.uint8)
    img[:] = (70, 60, 55)
    cv2.fillPoly(img, [np.asarray(quad, np.int32)], (250, 250, 246))
    ink = (220, 220, 215) if pale else (30, 30, 30)
    x0, y0 = np.min(quad, axis=0)
    x1, y1 = np.max(quad, axis=0)
    y = int(y0 + 60)
    while y < y1 - 40:
        x = int(x0 + 30)
        while x < x1 - 60:
            cv2.rectangle(img, (x, y), (x + 16, y + 11), ink, -1)
            x += 26
        y += 55
    return img


GEOMETRY_QUADS = {
    # Tall receipt, aspect 6: outside the classical 4.6 gate.
    "tall_ratio_6": [[375, 100], [525, 100], [525, 1000], [375, 1000]],
    # Full-frame: area ~0.97, outside the classical 0.88 gate.
    "full_frame": [[10, 10], [890, 10], [890, 1090], [10, 1090]],
    # Wide document, aspect ~0.21: below the classical 0.45 gate.
    "wide": [[100, 400], [800, 400], [800, 550], [100, 550]],
}


@pytest.mark.parametrize("name", sorted(GEOMETRY_QUADS))
@pytest.mark.parametrize("pale", [False, True])
def test_strong_peak_geometry_reviews_not_no_document(
    store: Store, name: str, pale: bool
) -> None:
    """M1: strong-peak (0.88) exact prediction + classical abstain
    is needs_review with candidate quad + overlay, never an
    auto-crop and never no_document -- including low-contrast."""
    quad = GEOMETRY_QUADS[name]
    source = store.put(png_bytes(doc_image_quad(quad, pale=pale)))
    ctx = store.ctx({"sources": [source], "profile": "receipt"})
    result = scan.run(
        ctx, predictor=predictor_for(quad, peaks=(0.88, 0.88, 0.88, 0.88))
    )
    data = result["data"]
    validate_completed(data)
    assert data["needs_review"] is True
    assert data["variant_artifact_ids"] == {}
    item = data["review_items"][0]
    assert item["reason"] == "docaligner_geometry_review_candidate"
    assert item["candidate_quad"] == [
        [float(x), float(y)] for x, y in quad
    ]
    overlay = produced_bytes(result, ctx, "overlay-000-01.png")
    assert overlay.startswith(b"\x89PNG")
    page = manifest_of(result, ctx)["pages"][0]
    assert page["decision"] == "review"
    assert page["docaligner"]["geometry"] == "relaxed_review"
    assert page["docaligner"]["strong_peak"] is True
    assert page["docaligner"]["review_candidate"] is True
    assert page["docaligner"]["valid"] is False
    assert page["candidate_quad"] == item["candidate_quad"]


def test_mixed_batch_geometry_review_item_preserved(store: Store) -> None:
    """M1: an accepted page plus a tall-geometry review page
    completes with the variant for the accepted page only."""
    img, quad = receipt_image()
    s1 = store.put(png_bytes(img))
    tall = GEOMETRY_QUADS["tall_ratio_6"]
    s2 = store.put(png_bytes(doc_image_quad(tall)))
    calls = {"n": 0}

    def predict(image: np.ndarray) -> dict:
        calls["n"] += 1
        target = quad if calls["n"] == 1 else tall
        return scan.make_prediction(target, [0.92, 0.93, 0.94, 0.91])

    ctx = store.ctx({"sources": [s1, s2], "profile": "receipt"})
    result = scan.run(ctx, predictor=predict)
    data = result["data"]
    validate_completed(data)
    assert data["needs_review"] is True
    assert data["variant_artifact_ids"]
    item = data["review_items"][0]
    assert item["source_index"] == 1
    assert item["reason"] == "docaligner_geometry_review_candidate"
    assert item["candidate_quad"]
    pdf = produced_bytes(result, ctx, "variant-archival_color.pdf")
    with pikepdf.open(io.BytesIO(pdf)) as doc:
        assert len(doc.pages) == 1


def test_weak_or_beyond_relaxed_geometry_stays_no_document(
    store: Store,
) -> None:
    """M1 boundary: weak peaks on both detectors, and strong
    peaks with geometry beyond even the relaxed bounds (aspect
    12.5 > 8), remain no_document."""
    tall = GEOMETRY_QUADS["tall_ratio_6"]
    source = store.put(png_bytes(doc_image_quad(tall)))
    ctx = store.ctx({"sources": [source], "profile": "receipt"})
    with pytest.raises(OpError) as exc:
        scan.run(ctx, predictor=weak_predictor)
    assert exc.value.error_code == "no_document"
    sliver = [[410, 50], [490, 50], [490, 1050], [410, 1050]]
    ctx = store.ctx({"sources": [source], "profile": "receipt"})
    with pytest.raises(OpError) as exc:
        scan.run(ctx, predictor=predictor_for(sliver))
    assert exc.value.error_code == "no_document"
    # Heatmap decode classifies the same tall quad as a review
    # candidate, not invalid_quad.
    heat = np.zeros((1, 4, 128, 128), np.float32)
    for channel, (y, x) in enumerate(
        [(12, 53), (12, 74), (116, 74), (116, 53)]
    ):
        heat[0, channel, y, x] = 0.88
    pred = scan._decode_heatmap(heat, (1100, 900))
    assert pred["valid"] is False
    assert pred["review_candidate"] is True
    assert pred["geometry"] == "relaxed_review"
    assert pred["reason"] == "geometry_review_candidate"


def test_border_touching_agreement_reviews_not_accepts(
    store: Store,
) -> None:
    """M2: agreement on a border-touching quad routes to review;
    the classical touches_border flag alone also vetoes accept."""
    quad = [[0, 140], [700, 110], [740, 940], [0, 980]]
    img = doc_image_quad(quad)
    source = store.put(png_bytes(img))
    ctx = store.ctx({"sources": [source], "profile": "receipt"})
    result = scan.run(ctx, predictor=predictor_for(quad))
    data = result["data"]
    validate_completed(data)
    assert data["needs_review"] is True
    assert data["variant_artifact_ids"] == {}
    assert data["review_items"][0]["reason"] == "border_touching"
    assert data["review_items"][0]["candidate_quad"]
    page = manifest_of(result, ctx)["pages"][0]
    assert page["touches_border"] is True
    assert page["iou_classical_docaligner"] >= 0.92
    # Unit: classical flag vetoes even when the prediction is inset.
    flat, flat_quad = receipt_image()
    classical = scan._classical_detect(flat)
    classical["touches_border"] = True
    decision = scan._decide_page(
        flat, 1.0, classical,
        scan.make_prediction(flat_quad, [0.92, 0.93, 0.94, 0.91]),
        None,
    )
    assert decision["decision"] == "review"
    assert decision["reason"] == "border_touching"


def test_override_tl_start_and_sane_bounds(store: Store) -> None:
    """M3: cyclic rotations, slivers, boolean/non-finite/string
    coordinates and out-of-bounds aspect are rejected; full-frame
    and tall human overrides (wider than classical) are accepted."""
    img, quad = receipt_image()
    source = store.put(png_bytes(img))
    points = quad.tolist()
    bad_quads = [
        points[1:] + points[:1],          # TR start
        points[2:] + points[:2],          # BR start
        points[3:] + points[:3],          # BL start
        [[10, 500], [890, 500], [890, 524], [10, 524]],   # 880x24 sliver
        [[True, 100], [700, 100], [700, 900], [200, 900]],
        [[float("nan"), 100], [700, 100], [700, 900], [200, 900]],
        [[float("inf"), 100], [700, 100], [700, 900], [200, 900]],
        [["200", 100], [700, 100], [700, 900], [200, 900]],
        [[400, 50], [500, 50], [500, 1050], [400, 1050]],  # aspect 10
        [[400, 400], [500, 400], [500, 600], [400, 600]],  # area ~2%
    ]
    for bad in bad_quads:
        ctx = store.ctx({
            "sources": [source], "profile": "receipt",
            "quad_overrides": {"0": bad},
        })
        with pytest.raises(OpError) as exc:
            scan.run(ctx, predictor=weak_predictor)
        assert exc.value.error_code == "validation_failed", bad
    for good in (
        [[5, 5], [895, 5], [895, 1095], [5, 1095]],        # full-frame
        GEOMETRY_QUADS["tall_ratio_6"],                     # tall ratio 6
    ):
        ctx = store.ctx({
            "sources": [source], "profile": "receipt",
            "quad_overrides": {"0": good},
        })
        result = scan.run(ctx, predictor=weak_predictor)
        assert result["data"]["needs_review"] is False


def test_malformed_args_structured_validation(store: Store) -> None:
    """Minor: malformed args fail validation_failed, never crash."""
    img, quad = receipt_image()
    source = store.put(png_bytes(img))
    bad_args = [
        {"sources": [source], "profile": "receipt",
         "quad_overrides": {"²": quad.tolist()}},
        {"sources": [source], "profile": "receipt",
         "quad_overrides": {0: quad.tolist()}},
        {"sources": [source], "profile": "receipt",
         "quad_overrides": {"0": None}},
        {"sources": [source], "profile": "receipt",
         "variants": [["archival_color"]]},
        {"sources": [source], "profile": "receipt", "variants": [123]},
        {"sources": [source], "profile": ["receipt"]},
        {"sources": [source], "profile": "receipt", "wait_ms": True},
        {"sources": [source], "profile": "receipt", "wait_ms": "10"},
        {"sources": [source], "profile": "receipt",
         "idempotency_key": "bad key!"},
        {"sources": [source], "profile": "receipt", "_ack": "yes"},
    ]
    for args in bad_args:
        ctx = store.ctx(args)
        with pytest.raises(OpError) as exc:
            scan.run(ctx, predictor=predictor_for(quad))
        assert exc.value.error_code == "validation_failed", args
    with pytest.raises(OpError) as exc:
        scan._validate_args([("sources", [source])])
    assert exc.value.error_code == "validation_failed"


def test_nan_heatmap_and_peaks_never_strong(store: Store) -> None:
    """Minor: NaN/Inf heatmap peaks fail the isfinite gate and
    provenance stays finite JSON."""
    heat = np.zeros((1, 4, 128, 128), np.float32)
    heat[0, 0, 20, 30] = float("nan")
    pred = scan._decode_heatmap(heat, (1100, 900))
    assert pred["valid"] is False
    assert pred["strong_peak"] is False
    assert pred["reason"] == "nonfinite_peak"
    assert all(np.isfinite(pred["peaks"]))
    json.dumps(pred["peaks"])
    heat[0, 0, 20, 30] = float("inf")
    assert scan._decode_heatmap(heat, (1100, 900))["valid"] is False
    # NaN-peak predictor on a classical-valid page reviews (weak
    # veto); on a no-doc page it stays no_document. Neither crashes.
    img, quad = receipt_image()
    source = store.put(png_bytes(img))

    def nan_predictor(image: np.ndarray) -> dict:
        return scan.make_prediction(quad, [float("nan")] * 4)

    ctx = store.ctx({"sources": [source], "profile": "receipt"})
    result = scan.run(ctx, predictor=nan_predictor)
    assert result["data"]["review_items"][0]["reason"] == (
        "docaligner_weak_peak"
    )
    json.dumps(manifest_of(result, ctx))
    source = store.put(png_bytes(nodoc_image()))
    ctx = store.ctx({"sources": [source], "profile": "receipt"})
    with pytest.raises(OpError) as exc:
        scan.run(ctx, predictor=nan_predictor)
    assert exc.value.error_code == "no_document"


def test_deadline_checks_review_path_and_short_deadline(
    store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Minor: the review/overlay stage checks the deadline, and a
    short deadline actually binds."""
    img, quad = receipt_image(pale=True)
    source = store.put(png_bytes(img))
    state = {"expired": False}
    real_decide = scan._decide_page

    def decide_then_expire(*args: Any, **kwargs: Any) -> dict:
        decision = real_decide(*args, **kwargs)
        state["expired"] = True
        return decision

    class StubDeadline:
        def __init__(self, ctx: Any) -> None:
            pass

        def check(self) -> None:
            if state["expired"]:
                raise OpError("timeout", "operation deadline exceeded")

    monkeypatch.setattr(scan, "_decide_page", decide_then_expire)
    monkeypatch.setattr(scan, "_Deadline", StubDeadline)
    ctx = store.ctx({"sources": [source], "profile": "receipt"})
    with pytest.raises(OpError) as exc:
        scan.run(ctx, predictor=predictor_for(quad))
    assert exc.value.error_code == "timeout"
    monkeypatch.undo()
    ctx = store.ctx({"sources": [source], "profile": "receipt"})
    ctx.deadline_ms = 1
    with pytest.raises(OpError) as exc:
        scan.run(ctx, predictor=predictor_for(quad))
    assert exc.value.error_code == "timeout"


def test_overlay_label_strip_does_not_obscure_top_edge() -> None:
    """Minor: the overlay label sits in a padded strip above the
    image; the original top row is preserved verbatim."""
    img = np.zeros((200, 300, 3), np.uint8)
    img[0, :] = (250, 250, 246)
    img[1:, :] = (70, 60, 55)
    quad = [[60, 40], [240, 40], [240, 160], [60, 160]]
    overlay = scan._overlay_png(
        img, 1.0, quad, None, "border_touching", {"reason": "x"}
    )
    with Image.open(io.BytesIO(overlay)) as pil:
        assert pil.size == (300, 230)
        arr = np.asarray(pil)
        provenance = json.loads(pil.text["scan_process_provenance"])
    assert (arr[30, :] == (250, 250, 246)).all()
    assert provenance == {"reason": "x"}


def test_provenance_never_truncates_mid_json() -> None:
    """Minor: over-long provenance becomes a hash + sidecar
    pointer, still valid JSON. Provenance is manifest/overlay-only
    now, so the helper is unit-tested directly and
    via the overlay PNG chunk it still feeds."""
    subject = {
        "profile": "receipt",
        "variant": "archival_color",
        # 200 sources: full JSON exceeds even the overlay's
        # 8000-char provenance limit, so every field truncates
        # to the hash + sidecar pointer.
        "sources": ["sha256:" + "ab" * 32] * 200,
        "docaligner_mode": "advisory_crosscheck",
    }
    full = json.dumps(subject, sort_keys=True, separators=(",", ":"))
    digest = hashlib.sha256(full.encode("utf-8")).hexdigest()
    for limit in (1000, 4000, 8000):
        text = scan._provenance_text(subject, limit)
        assert len(text) <= limit
        parsed = json.loads(text)
        assert parsed["truncated"] is True
        assert parsed["sha256"] == digest
        assert parsed["pointer"] == "scan-manifest.json"
        assert parsed["profile"] == "receipt"
        assert parsed["variant"] == "archival_color"
    assert scan._provenance_text({"a": 1}, 1000) == '{"a":1}'
    # The internal overlay PNG keeps its provenance chunk.
    img = np.zeros((200, 300, 3), np.uint8)
    quad = [[60, 40], [240, 40], [240, 160], [60, 160]]
    overlay = scan._overlay_png(
        img, 1.0, quad, None, "corner_disagreement", subject
    )
    with Image.open(io.BytesIO(overlay)) as pil:
        parsed = json.loads(pil.text["scan_process_provenance"])
    assert parsed["truncated"] is True
    assert parsed["sha256"] == digest
    assert parsed["pointer"] == "scan-manifest.json"


def test_scan_pdf_metadata_is_boring() -> None:
    """scan PDF/PNG deliverables carry generic metadata
    only; provenance (hashes/engine/profile) is manifest-only."""
    img, _quad = receipt_image()
    encoded = scan._encode_page(img, "archival_color", None)
    pdf = scan._assemble_pdf([encoded], "archival_color")
    # Deterministic: identical inputs, byte-identical PDF.
    assert pdf == scan._assemble_pdf([encoded], "archival_color")
    with pikepdf.open(io.BytesIO(pdf)) as doc:
        assert str(doc.docinfo["/Title"]) == "Scanned Document"
        assert str(doc.docinfo["/Creator"]) == "Document Scanner"
        assert str(doc.docinfo["/Producer"]) == "Document Scanner"
        for absent in (
            "/Subject", "/Author", "/Keywords",
            "/CreationDate", "/ModDate",
        ):
            assert absent not in doc.docinfo
        with doc.open_metadata() as meta:
            assert meta["dc:title"] == "Scanned Document"
            assert meta["xmp:CreatorTool"] == "Document Scanner"
            assert meta["pdf:Producer"] == "Document Scanner"
            for absent in (
                "dc:description", "xmp:CreateDate",
                "xmp:ModifyDate", "xmp:MetadataDate",
            ):
                assert absent not in meta
    for forbidden in (
        b"sha256:", b"docaligner", b"remote-mcp", b"U2.3",
        b"archival_color", b"dewarp_effective",
    ):
        assert forbidden not in pdf
    # Lone bw_sauvola PNG: no variant text chunk, dpi only.
    png, media_type, _w, _h = scan._encode_page(img, "bw_sauvola", None)
    assert media_type == "image/png"
    assert b"scan_process_variant" not in png
    with Image.open(io.BytesIO(png)) as pil:
        assert "scan_process_variant" not in pil.text
        dpi = pil.info["dpi"]
    assert abs(dpi[0] - scan.PDF_DPI) < 1
    assert abs(dpi[1] - scan.PDF_DPI) < 1


def test_assemble_pdf_false_overridden_is_disclosed(
    store: Store,
) -> None:
    """Minor: assemble_pdf=false with >1 accepted page assembles
    a PDF and discloses the override in result + manifest."""
    img, quad = receipt_image()
    s1 = store.put(png_bytes(img))
    img2, _ = receipt_image(stamp=True)
    s2 = store.put(png_bytes(img2))
    ctx = store.ctx({
        "sources": [s1, s2], "profile": "receipt",
        "assemble_pdf": False,
    })
    result = scan.run(ctx, predictor=predictor_for(quad))
    data = result["data"]
    validate_completed(data)
    assert produced_bytes(
        result, ctx, "variant-archival_color.pdf"
    ).startswith(b"%PDF-")
    note = data["confidence_summary"]["components"]["assemble_pdf_note"]
    assert "overridden" in note and "2 accepted" in note
    manifest = manifest_of(result, ctx)
    assert manifest["assemble_pdf_requested"] is False
    assert manifest["assemble_pdf_effective"] is True
    assert manifest["assemble_pdf_note"] == note


def test_lone_image_dpi_and_icc_guard(store: Store) -> None:
    """Minors: lone-image variants carry 300 dpi; a bogus source
    ICC profile is dropped, a valid one is propagated."""
    from PIL import ImageCms

    img, quad = receipt_image()
    source = store.put(png_bytes(img))
    ctx = store.ctx({
        "sources": [source], "profile": "receipt",
        "variants": ["archival_color", "bw_sauvola"],
        "assemble_pdf": False,
    })
    result = scan.run(ctx, predictor=predictor_for(quad))
    jpg = produced_bytes(result, ctx, "variant-archival_color.jpg")
    with Image.open(io.BytesIO(jpg)) as pil:
        assert pil.info["dpi"] == (300, 300)
    png = produced_bytes(result, ctx, "variant-bw_sauvola.png")
    with Image.open(io.BytesIO(png)) as pil:
        assert abs(pil.info["dpi"][0] - 300) < 1
    # Bogus ICC embedded in the source must not propagate.
    buf = io.BytesIO()
    Image.fromarray(img).save(
        buf, format="PNG", icc_profile=b"bogus" * 40
    )
    source = store.put(buf.getvalue())
    ctx = store.ctx({
        "sources": [source], "profile": "receipt",
        "assemble_pdf": False,
    })
    result = scan.run(ctx, predictor=predictor_for(quad))
    jpg = produced_bytes(result, ctx, "variant-archival_color.jpg")
    with Image.open(io.BytesIO(jpg)) as pil:
        assert not pil.info.get("icc_profile")
    # A structurally valid profile does propagate to colour pages.
    profile = ImageCms.ImageCmsProfile(
        ImageCms.createProfile("sRGB")
    ).tobytes()
    buf = io.BytesIO()
    Image.fromarray(img).save(buf, format="PNG", icc_profile=profile)
    source = store.put(buf.getvalue())
    ctx = store.ctx({
        "sources": [source], "profile": "receipt",
        "assemble_pdf": False,
    })
    result = scan.run(ctx, predictor=predictor_for(quad))
    jpg = produced_bytes(result, ctx, "variant-archival_color.jpg")
    with Image.open(io.BytesIO(jpg)) as pil:
        assert pil.info.get("icc_profile") == profile
    assert scan._valid_icc_profile(b"bogus" * 40) is None
    assert scan._valid_icc_profile(profile) == profile


def test_duplicate_source_override_semantics(store: Store) -> None:
    """Minor (documented semantics): an artifact-id override
    applies to every duplicate occurrence; an index override
    applies only to that occurrence."""
    img, quad = receipt_image(pale=True)
    source = store.put(png_bytes(img))

    def exploding(image: np.ndarray) -> dict:
        raise AssertionError("predictor must not run for overrides")

    ctx = store.ctx({
        "sources": [source, source], "profile": "receipt",
        "quad_overrides": {source: quad.tolist()},
    })
    result = scan.run(ctx, predictor=exploding)
    assert result["data"]["needs_review"] is False
    pages = manifest_of(result, ctx)["pages"]
    assert [p["reason"] for p in pages] == ["quad_override"] * 2
    # Index override covers only occurrence 0; occurrence 1 goes
    # through detection and reviews on the weak peak veto.
    ctx = store.ctx({
        "sources": [source, source], "profile": "receipt",
        "quad_overrides": {"0": quad.tolist()},
    })
    calls = {"n": 0}

    def weak(image: np.ndarray) -> dict:
        calls["n"] += 1
        return weak_predictor(image)

    result = scan.run(ctx, predictor=weak)
    assert calls["n"] == 1
    assert result["data"]["needs_review"] is True
    assert result["data"]["review_items"][0]["source_index"] == 1


def test_docaligner_predict_letterbox_fake_session():
    """U2.0c letterbox preprocessing, exercised without a model.

    A fake ONNX session captures the input tensor and returns a
    heatmap with known peaks. For a tall 512x256 image the
    letterbox scale is 0.5, the resized image occupies columns
    64..192 of the 256x256 canvas, pad columns are the
    normalization mean (exactly zero after 0.5/0.5 normalization),
    and the decoded quad is unmapped back to full-resolution
    coordinates.
    """
    captured = {}

    class FakeSession:
        def run(self, _outputs, feeds):
            captured["tensor"] = feeds["input"]
            heat = np.zeros((1, 4, 128, 128), dtype=np.float32)
            # TL/TR/BR/BL cells: letterbox (80,16)/(176,16)/
            # (176,240)/(80,240) at heatmap half resolution.
            for channel, (cy, cx) in enumerate(
                    ((8, 40), (8, 88), (120, 88), (120, 40))):
                heat[0, channel, cy, cx] = 0.9
            return [heat]

    aligner = scan._DocAligner.__new__(scan._DocAligner)
    aligner.model_name = "lcnet100"
    _filename, _cap, aligner.mean, aligner.std = scan.MODELS["lcnet100"]
    assert aligner.mean == aligner.std == (0.5, 0.5, 0.5)
    aligner.input_name = "input"
    aligner.session = FakeSession()

    img = np.full((512, 256, 3), 255, dtype=np.uint8)
    prediction = aligner.predict(img)

    tensor = captured["tensor"]
    assert tensor.shape == (1, 3, 256, 256)
    # Pad columns normalize to exactly zero; image columns (white)
    # normalize to +1 under mean/std 0.5.
    assert np.all(tensor[:, :, :, :64] == 0)
    assert np.all(tensor[:, :, :, 192:] == 0)
    assert np.allclose(tensor[:, :, :, 64:192], 1.0)
    # Quad unmapped: (letterbox - offset) / scale, centroid-exact.
    expected = [[33, 33], [225, 33], [225, 481], [33, 481]]
    assert prediction["valid"] is True
    assert prediction["peaks"] == [0.9, 0.9, 0.9, 0.9]
    for got, want in zip(prediction["quad"], expected):
        assert got == pytest.approx(want, abs=1.5)


# --- twist/clip quality + classical baseline dewarp -----------
def _flat_upright_receipt(
    bow_amplitude_px: float = 0.0,
    heavy_border_px: int = 0,
) -> tuple[np.ndarray, np.ndarray]:
    """Synthetic 1100x900 upright receipt photo with optional smooth
    parabolic vertical bow and/or heavy dark ink on the outer edge."""
    height, width = 1100, 900
    pw, ph = 540, 940
    page = np.full((ph, pw, 3), (250, 250, 246), dtype=np.uint8)
    for i in range(13):
        y = 70 + i * 65
        x = 50
        while x < pw - 60:
            seg = 14 + (x * 7 + i * 13) % 22
            cv2.rectangle(page, (x, y), (x + seg, y + 11), (30, 30, 30), -1)
            x += seg + 10
    if bow_amplitude_px != 0.0:
        u = np.linspace(-1.0, 1.0, pw, dtype=np.float32)
        bow = float(bow_amplitude_px) * (u * u)
        mx = np.ascontiguousarray(
            np.broadcast_to(
                np.arange(pw, dtype=np.float32)[None, :], (ph, pw)
            )
        )
        my = np.ascontiguousarray(
            np.arange(ph, dtype=np.float32)[:, None] - bow[None, :]
        )
        page = cv2.remap(
            page, mx, my,
            interpolation=cv2.INTER_LINEAR,
            borderMode=cv2.BORDER_REPLICATE,
        )
    if heavy_border_px > 0:
        b = int(heavy_border_px)
        page[:b, :] = (20, 20, 20)
        page[-b:, :] = (20, 20, 20)
        page[:, :b] = (20, 20, 20)
        page[:, -b:] = (20, 20, 20)
    img = np.zeros((height, width, 3), dtype=np.uint8)
    img[:] = (70, 60, 55)
    x0, y0 = 180, 80
    img[y0:y0 + ph, x0:x0 + pw] = page
    quad = np.array(
        [[x0, y0], [x0 + pw, y0], [x0 + pw, y0 + ph], [x0, y0 + ph]],
        dtype=np.float32,
    )
    return img, quad


def test_curled_receipt_auto_dewarp_and_off_metrics(store: Store) -> None:
    """parabolic vertical bow (18 px on 1100 px tall page)
    is straightened by classical baseline dewarp under auto, and
    measured without modification under off."""
    img, quad = _flat_upright_receipt(bow_amplitude_px=18.0)
    source = store.put(png_bytes(img))
    # auto mode: dewarps and meets keep-better reduction gate.
    ctx_auto = store.ctx({
        "sources": [source], "profile": "receipt", "dewarp": "auto",
    })
    res_auto = scan.run(ctx_auto, predictor=predictor_for(quad))
    data_auto = res_auto["data"]
    validate_completed(data_auto)
    assert data_auto["needs_review"] is False
    manifest_auto = manifest_of(res_auto, ctx_auto)
    assert manifest_auto["dewarp_requested"] == "auto"
    assert manifest_auto["dewarp_effective"] == "classical_baseline"
    page_auto = manifest_auto["pages"][0]
    assert page_auto["dewarp_effective"] == "classical_baseline"
    assert page_auto["dewarp_reason"] == "applied"
    assert page_auto["quad_source"] in ("classical", "docaligner")
    before = page_auto["dewarp_metrics"]["before"]
    after = page_auto["dewarp_metrics"]["after"]
    assert after is not None
    assert after["baseline_max_dev_px"] <= 0.75 * before["baseline_max_dev_px"]
    assert page_auto["quality"]["baseline_max_dev_px"] == (
        after["baseline_max_dev_px"]
    )
    assert page_auto["quality"]["twist_score"] == after["twist_score"]
    comps_auto = data_auto["confidence_summary"]["components"]
    assert comps_auto["dewarp_effective"] == "classical_baseline"
    assert comps_auto["pages_dewarped"] == 1
    assert comps_auto["max_twist_score"] == after["twist_score"]

    # off mode on the same curled receipt: no dewarp, twist_score > 0.2.
    ctx_off = store.ctx({
        "sources": [source], "profile": "receipt", "dewarp": "off",
    })
    res_off = scan.run(ctx_off, predictor=predictor_for(quad))
    data_off = res_off["data"]
    validate_completed(data_off)
    manifest_off = manifest_of(res_off, ctx_off)
    assert manifest_off["dewarp_requested"] == "off"
    assert manifest_off["dewarp_effective"] == "off"
    page_off = manifest_off["pages"][0]
    assert page_off["dewarp_effective"] == "off"
    assert page_off["dewarp_reason"] == "disabled"
    assert page_off["dewarp_metrics"]["after"] is None
    assert page_off["quality"]["twist_score"] > 0.2
    comps_off = data_off["confidence_summary"]["components"]
    assert comps_off["dewarp_effective"] == "off"
    assert comps_off["pages_dewarped"] == 0
    assert comps_off["max_twist_score"] > 0.2


def test_border_clip_warning_and_clean_control(store: Store) -> None:
    """heavy dark ink along outer 4 px edge sets
    border_ink_clipped=True and pages_clip_warning=1; a clean edge
    stays False / 0."""
    clean_img, clean_quad = _flat_upright_receipt(heavy_border_px=0)
    clean_src = store.put(png_bytes(clean_img))
    ctx_clean = store.ctx({
        "sources": [clean_src], "profile": "receipt",
        "quad_overrides": {clean_src: clean_quad.tolist()},
    })
    res_clean = scan.run(ctx_clean, predictor=weak_predictor)
    validate_completed(res_clean["data"])
    page_clean = manifest_of(res_clean, ctx_clean)["pages"][0]
    assert page_clean["quality"]["border_ink_clipped"] is False
    assert page_clean["quality"]["edge_ink_ratio"] < (
        scan.BORDER_CLIP_INK_RATIO_WARN
    )
    assert res_clean["data"]["confidence_summary"]["components"][
        "pages_clip_warning"
    ] == 0

    clipped_img, clipped_quad = _flat_upright_receipt(heavy_border_px=4)
    clipped_src = store.put(png_bytes(clipped_img))
    ctx_clipped = store.ctx({
        "sources": [clipped_src], "profile": "receipt",
        "quad_overrides": {clipped_src: clipped_quad.tolist()},
    })
    res_clipped = scan.run(ctx_clipped, predictor=weak_predictor)
    validate_completed(res_clipped["data"])
    page_clipped = manifest_of(res_clipped, ctx_clipped)["pages"][0]
    assert page_clipped["quality"]["border_ink_clipped"] is True
    assert page_clipped["quality"]["edge_ink_ratio"] >= (
        scan.BORDER_CLIP_INK_RATIO_WARN
    )
    assert res_clipped["data"]["confidence_summary"]["components"][
        "pages_clip_warning"
    ] == 1


def test_dewarp_insufficient_text_lines_and_review_page_fields(
    store: Store,
) -> None:
    """blank pages report insufficient_text_lines and
    review pages record quad_source=none, dewarp_effective=off,
    dewarp_reason=not_accepted."""
    blank = np.full((600, 400, 3), (250, 250, 246), dtype=np.uint8)
    out, info = scan._dewarp_classical_baseline(blank, "auto")
    assert out is blank
    assert info["dewarp_effective"] == "off"
    assert info["dewarp_reason"] == "insufficient_text_lines"
    assert info["before"]["text_line_count"] == 0
    assert info["after"] is None

    pale_img, pale_quad = receipt_image(pale=True)
    pale_src = store.put(png_bytes(pale_img))
    ctx = store.ctx({"sources": [pale_src], "profile": "receipt"})
    res = scan.run(ctx, predictor=predictor_for(pale_quad))
    validate_completed(res["data"])
    page = manifest_of(res, ctx)["pages"][0]
    assert page["decision"] == "review"
    assert page["quad_source"] == "none"
    assert page["dewarp_effective"] == "off"
    assert page["dewarp_reason"] == "not_accepted"
    assert "dewarp_metrics" not in page


# --- opt-in dewarp engines: dispatch and reporting --------------------
def _page_crop(bow_amplitude_px: float = 0.0) -> np.ndarray:
    """The 540x940 page area of _flat_upright_receipt."""
    img, _quad = _flat_upright_receipt(
        bow_amplitude_px=bow_amplitude_px
    )
    return img[80:80 + 940, 180:180 + 540].copy()


def _sheared_page(deg: float) -> np.ndarray:
    page = _page_crop(0.0)
    height, width = page.shape[:2]
    xs = np.arange(width, dtype=np.float64)
    dy = math.tan(math.radians(deg)) * (xs - width / 2.0)
    map_x = np.ascontiguousarray(
        np.broadcast_to(xs.astype(np.float32)[None, :], (height, width))
    )
    map_y = np.ascontiguousarray(
        (np.arange(height, dtype=np.float64)[:, None]
         - dy[None, :]).astype(np.float32)
    )
    return cv2.remap(
        page, map_x, map_y, interpolation=cv2.INTER_LINEAR,
        borderMode=cv2.BORDER_REPLICATE,
    )


def _dense_a_page() -> np.ndarray:
    """Dense two-column bent page: 14 px text, 4 px row gaps, 35%
    empty centre, bent 10 px per 1000 px of width."""
    width, height = 1000, 1600
    img = np.full((height, width, 3), 250, dtype=np.uint8)
    y = int(round(0.08 * height))
    row = 0
    while y + 14 <= int(round(0.92 * height)):
        for cx0, cx1 in ((0.06, 0.325), (0.675, 0.94)):
            x = int(round(cx0 * width))
            x_end = int(round(cx1 * width))
            seg_no = 0
            while x < x_end:
                seg = max(6, int(round(
                    (0.010 + 0.003 * ((x // 7 + row * 13 + seg_no * 7) % 3))
                    * width
                )))
                x2 = min(x_end, x + seg)
                cv2.rectangle(img, (x, y), (x2, y + 13), (30, 30, 30), -1)
                x = x2 + max(3, int(round(0.007 * width)))
                seg_no += 1
        y += 18
        row += 1
    xs = np.arange(width, dtype=np.float64)
    u = 2.0 * xs / (width - 1) - 1.0
    amp = (10.0 / 1000.0 * width) / 0.4704
    dy = amp * u * u
    map_x = np.ascontiguousarray(
        np.broadcast_to(xs.astype(np.float32)[None, :], (height, width))
    )
    map_y = np.ascontiguousarray(
        (np.arange(height, dtype=np.float64)[:, None]
         - dy[None, :]).astype(np.float32)
    )
    return cv2.remap(
        img, map_x, map_y, interpolation=cv2.INTER_LINEAR,
        borderMode=cv2.BORDER_REPLICATE,
    )


def _dense_b_page() -> np.ndarray:
    """Glyph-segment rows with three full-width headers over two
    narrow columns, bowed 14.4 px at the edges."""
    width, height, bow = 800, 1120, 14.4
    img = np.full((height, width, 3), (250, 250, 246), np.uint8)
    glyph = max(8, int(round(0.018 * width)))
    pitch = int(round(2.4 * glyph))
    seg_w = max(8, int(round(0.022 * width)))
    gap = max(4, int(round(0.010 * width)))
    y = int(0.08 * height)
    row = 0
    while y < 0.92 * height:
        spans = ((0.08, 0.93),) if row < 3 else ((0.08, 0.28),
                                                  (0.61, 0.74))
        for lo, hi in spans:
            x = int(lo * width)
            while x + seg_w <= int(hi * width):
                u = 2.0 * (x + seg_w / 2.0) / width - 1.0
                yy = int(round(y + bow * u * u))
                cv2.rectangle(
                    img, (x, yy), (x + seg_w, yy + glyph), (30, 30, 30), -1
                )
                x += seg_w + gap
        row += 1
        y += pitch
    return img


def _matrix_pages() -> dict:
    return {
        "bow": _page_crop(18.0),
        "flat": _page_crop(0.0),
        "blank": np.full((940, 540, 3), (250, 250, 246), np.uint8),
        "skew_0.9": _sheared_page(0.9),
        "skew_2": _sheared_page(2.0),
        "dense_a": _dense_a_page(),
        "dense_b": _dense_b_page(),
    }


# (page, engine) -> {mode: (reason, detail)} for auto/force.  Mode
# off is disabled for every row.
_MATRIX = {
    ("bow", "legacy"): {"auto": ("applied", ""),
                        "force": ("applied", "")},
    ("bow", "fragment"): {"auto": ("applied", ""),
                          "force": ("applied", "")},
    ("bow", "elastic"): {"auto": ("applied", ""),
                         "force": ("applied", "")},
    ("flat", "legacy"): {"auto": ("below_threshold", ""),
                         "force": ("rejected_keep_better", "")},
    ("flat", "fragment"): {"auto": ("below_threshold", ""),
                           "force": ("rejected_keep_better", "gain")},
    ("flat", "elastic"): {
        "auto": ("insufficient_text_lines", "fragments/no_wide"),
        "force": ("insufficient_text_lines", "fragments/no_wide"),
    },
    ("blank", "legacy"): {"auto": ("insufficient_text_lines", ""),
                          "force": ("insufficient_text_lines", "")},
    ("blank", "fragment"): {"auto": ("insufficient_text_lines", "ink"),
                            "force": ("insufficient_text_lines", "ink")},
    ("blank", "elastic"): {
        "auto": ("insufficient_text_lines", "ink/ink_low"),
        "force": ("insufficient_text_lines", "ink/ink_low"),
    },
    ("skew_0.9", "legacy"): {"auto": ("below_threshold", ""),
                             "force": ("applied", "")},
    ("skew_0.9", "fragment"): {"auto": ("applied", ""),
                               "force": ("applied", "")},
    ("skew_0.9", "elastic"): {"auto": ("applied", ""),
                              "force": ("applied", "")},
    ("skew_2", "legacy"): {"auto": ("applied", ""),
                           "force": ("applied", "")},
    ("skew_2", "fragment"): {"auto": ("applied", ""),
                             "force": ("applied", "")},
    ("skew_2", "elastic"): {"auto": ("applied", ""),
                            "force": ("applied", "")},
    ("dense_a", "legacy"): {"auto": ("insufficient_text_lines", ""),
                            "force": ("insufficient_text_lines", "")},
    ("dense_a", "fragment"): {"auto": ("applied", ""),
                              "force": ("applied", "")},
    ("dense_a", "elastic"): {
        "auto": ("layout_unsupported", "coverage/gap_too_wide"),
        "force": ("layout_unsupported", "coverage/gap_too_wide"),
    },
    ("dense_b", "legacy"): {"auto": ("below_threshold", ""),
                            "force": ("applied", "")},
    ("dense_b", "fragment"): {"auto": ("applied", ""),
                              "force": ("applied", "")},
    ("dense_b", "elastic"): {
        "auto": ("layout_unsupported", "coverage/u_body_low"),
        "force": ("layout_unsupported", "coverage/u_body_low"),
    },
}
_ENGINE_LABELS = {
    "legacy": "classical_baseline",
    "elastic": "elastic",
    "fragment": "fragment",
}


def test_dewarp_engine_behaviour_matrix() -> None:
    pages = _matrix_pages()
    for (page_name, engine), by_mode in _MATRIX.items():
        page = pages[page_name]
        for mode in ("off", "auto", "force"):
            out, record = scan._dewarp_page(
                page, mode, engine, lambda: None
            )
            if mode == "off":
                reason, detail = "disabled", ""
            else:
                reason, detail = by_mode[mode]
            where = (page_name, engine, mode)
            assert record["reason"] == reason, where
            assert record["detail"] == detail, where
            assert record["engine"] == engine, where
            assert record["mode"] == mode, where
            applied = reason == "applied"
            assert record["applied"] is applied, where
            assert record["abstained"] is (
                not applied
                and reason not in ("disabled", "below_threshold")
            ), where
            assert record["dewarp_effective"] == (
                _ENGINE_LABELS[engine] if applied else "off"
            ), where
            if not applied:
                # A declined page is the input object itself.
                assert out is page, where
                assert record["twist_after"] is None, where
            else:
                assert out.shape == page.shape, where
                assert out.dtype == page.dtype, where
                before, after = (
                    record["twist_before"], record["twist_after"]
                )
                assert (before is None and after is None) or (
                    before is not None and after is not None
                    and after <= before
                ), where
            # One metrics shape for every engine, yardstick-measured.
            assert set(record["before"]) == {
                "text_line_count", "baseline_max_dev_px",
                "baseline_curl_px", "baseline_skew_deg", "twist_score",
            }, where
            if record["after"] is not None:
                assert set(record["after"]) == set(record["before"]), where
            # The manifest object mirrors the record and serializes.
            assert record["dewarp"] == {
                "engine": engine, "mode": mode, "applied": applied,
                "abstained": record["abstained"], "reason": reason,
                "detail": detail,
                "twist_before": record["twist_before"],
                "twist_after": record["twist_after"],
            }, where
            json.dumps({
                "dewarp": record["dewarp"],
                "before": record["before"], "after": record["after"],
            })
    # Dense A fragment applied with no yardstick lines either side:
    # both twist values are null, never a fabricated flat zero.
    _out, record = scan._dewarp_page(
        pages["dense_a"], "auto", "fragment", lambda: None
    )
    assert record["applied"] is True
    assert record["twist_before"] is None
    assert record["twist_after"] is None


def test_legacy_golden_bow_page_output_hash() -> None:
    if platform.machine() not in ("x86_64", "AMD64"):
        pytest.skip("golden hash recorded on amd64")
    if cv2.__version__ != "5.1.0" or np.__version__ != "2.5.5":
        pytest.skip(
            "golden hash recorded with OpenCV 5.1.0 / NumPy 2.5.5"
        )
    out, record = scan._dewarp_page(
        _page_crop(18.0), "auto", "legacy", lambda: None
    )
    assert record["applied"] is True
    assert hashlib.sha256(out.tobytes()).hexdigest() == (
        "ba8066a0f5738873f7ae3c8ebfb2d5faf174c698d74c0d8b04c01b3c047b442f"
    )


def _stub_engine(monkeypatch, func) -> None:
    monkeypatch.setattr(
        scan, "_load_dewarp_engine", lambda engine: func
    )


def test_page_guard_refuses_worse_or_lineless_page(monkeypatch) -> None:
    page = _page_crop(18.0)
    worse = _page_crop(36.0)
    _stub_engine(monkeypatch, lambda img, mode, check=None: (
        worse,
        {"dewarp_effective": "elastic", "dewarp_reason": "applied",
         "detail": "", "before": {}, "after": {}},
    ))
    out, record = scan._dewarp_page(page, "auto", "elastic", lambda: None)
    assert out is page
    assert record["applied"] is False
    assert record["abstained"] is True
    assert record["reason"] == "rejected_keep_better"
    assert record["detail"] == "page_twist"
    assert record["dewarp_effective"] == "off"
    assert record["twist_after"] is None
    # The refused page's yardstick metrics are published as after.
    assert record["after"]["baseline_max_dev_px"] > (
        record["before"]["baseline_max_dev_px"]
    )

    blank = np.full_like(page, 250)
    _stub_engine(monkeypatch, lambda img, mode, check=None: (
        blank,
        {"dewarp_effective": "fragment", "dewarp_reason": "applied",
         "detail": "", "before": {}, "after": {}},
    ))
    out, record = scan._dewarp_page(
        page, "auto", "fragment", lambda: None
    )
    assert out is page
    assert record["reason"] == "rejected_keep_better"
    assert record["detail"] == "page_twist"
    assert record["after"]["text_line_count"] == 0


def test_engine_contract_violations_raise(monkeypatch) -> None:
    page = _page_crop(18.0)
    # Declined but returned a different object.
    _stub_engine(monkeypatch, lambda img, mode, check=None: (
        img.copy(),
        {"dewarp_effective": "off",
         "dewarp_reason": "insufficient_text_lines", "detail": "ink",
         "before": {}, "after": None},
    ))
    with pytest.raises(RuntimeError):
        scan._dewarp_page(page, "auto", "elastic", lambda: None)
    # Applied but shape changed.
    _stub_engine(monkeypatch, lambda img, mode, check=None: (
        img[:-1],
        {"dewarp_effective": "elastic", "dewarp_reason": "applied",
         "detail": "", "before": {}, "after": {}},
    ))
    with pytest.raises(RuntimeError):
        scan._dewarp_page(page, "auto", "elastic", lambda: None)


def test_published_reason_detail_table() -> None:
    pub = scan._published_reason_detail
    cases = [
        # (engine, info, expected)
        ("elastic", {"dewarp_reason": "applied", "detail": ""},
         ("applied", "")),
        ("fragment", {"dewarp_reason": "disabled", "detail": ""},
         ("disabled", "")),
        ("elastic", {"dewarp_reason": "below_threshold",
                     "detail": "threshold",
                     "diagnostics": {"failed_check": "below_rung"}},
         ("below_threshold", "")),
        ("fragment", {"dewarp_reason": "below_threshold", "detail": ""},
         ("below_threshold", "")),
    ]
    for detail in ("size", "ink", "fragments", "rows"):
        cases.append((
            "fragment",
            {"dewarp_reason": "insufficient_text_lines",
             "detail": detail},
            ("insufficient_text_lines", detail),
        ))
    for detail in ("coverage", "links", "residual", "fit"):
        cases.append((
            "elastic",
            {"dewarp_reason": "insufficient_text_lines",
             "detail": detail},
            ("layout_unsupported", detail),
        ))
    for detail in (
        "geometry", "gain", "p90", "skew", "lines", "sharpness",
        "projection", "after_ink", "after_fragments", "after_coverage",
        "after_links", "after_residual", "after_rows", "after_fit",
    ):
        cases.append((
            "fragment",
            {"dewarp_reason": "rejected_keep_better", "detail": detail},
            ("rejected_keep_better", detail),
        ))
    # Elastic failed-check suffixes.
    cases += [
        ("elastic", {"dewarp_reason": "insufficient_text_lines",
                     "detail": "links",
                     "diagnostics": {"failed_check": "extrap_step"}},
         ("layout_unsupported", "links/extrap_step")),
        ("elastic", {"dewarp_reason": "rejected_keep_better",
                     "detail": "geometry",
                     "diagnostics": {"failed_check": "jacobian_min"}},
         ("rejected_keep_better", "geometry/jacobian_min")),
        ("elastic", {"dewarp_reason": "rejected_keep_better",
                     "detail": "after_links",
                     "diagnostics": {
                         "failed_check": "after_heldout_tight_ratio"}},
         ("rejected_keep_better", "after_links/heldout_tight_ratio")),
        ("elastic", {"dewarp_reason": "rejected_keep_better",
                     "detail": "gain",
                     "diagnostics": {"failed_check": "gain"}},
         ("rejected_keep_better", "gain")),
        # Unknown detail: engine reason kept, published as is.
        ("elastic", {"dewarp_reason": "insufficient_text_lines",
                     "detail": "some_new_stage"},
         ("insufficient_text_lines", "some_new_stage")),
        # fit is an elastic-only layout detail.
        ("fragment", {"dewarp_reason": "insufficient_text_lines",
                      "detail": "fit"},
         ("insufficient_text_lines", "fit")),
    ]
    for engine, info, expected in cases:
        assert pub(engine, info) == expected, (engine, info)


def test_unlisted_detail_published_and_job_succeeds(monkeypatch) -> None:
    page = _page_crop(18.0)
    _stub_engine(monkeypatch, lambda img, mode, check=None: (
        img,
        {"dewarp_effective": "off",
         "dewarp_reason": "insufficient_text_lines",
         "detail": "some_new_stage", "before": {}, "after": None},
    ))
    out, record = scan._dewarp_page(page, "auto", "elastic", lambda: None)
    assert out is page
    assert record["reason"] == "insufficient_text_lines"
    assert record["detail"] == "some_new_stage"
    json.dumps(record["dewarp"])


def _engine_detail_literals(path: Path) -> dict:
    """Literal detail vocabulary in one engine module, by context."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    found = {"abstain": set(), "info": set(), "keep_better": set()}
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and isinstance(
            node.value, ast.Tuple
        ) and node.value.elts and isinstance(
            node.value.elts[0], ast.Constant
        ) and isinstance(node.value.elts[0].value, str):
            for target in node.targets:
                if isinstance(target, ast.Subscript) and isinstance(
                    target.slice, ast.Constant
                ) and target.slice.value == "abstain":
                    found["abstain"].add(node.value.elts[0].value)
        if isinstance(node, ast.Call) and isinstance(
            node.func, ast.Name
        ) and node.func.id in ("_Abstain",) and node.args and isinstance(
            node.args[0], ast.Constant
        ):
            found["abstain"].add(node.args[0].value)
        if isinstance(node, ast.Call) and isinstance(
            node.func, ast.Name
        ) and node.func.id in ("_info", "info") and len(node.args) >= 3 \
                and isinstance(node.args[2], ast.Constant) \
                and isinstance(node.args[2].value, str):
            found["info"].add(node.args[2].value)
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and "keep_better" in node.name:
            for sub in ast.walk(node):
                if isinstance(sub, ast.Return) and isinstance(
                    sub.value, ast.Constant
                ) and isinstance(sub.value.value, str) and sub.value.value:
                    found["keep_better"].add(sub.value.value)
    return found


def test_detail_table_covers_both_engines() -> None:
    table = scan._DEWARP_DETAIL_TABLE
    all_details = set().union(*table.values())
    for name in ("dewarp_elastic.py", "dewarp_fragment.py"):
        found = _engine_detail_literals(
            WORKER_DIR / "engines" / name
        )
        assert found["abstain"], name
        assert found["abstain"] <= table["insufficient_text_lines"], (
            name, found["abstain"]
        )
        # after_<stage> forms of every abstain stage are covered.
        assert {
            "after_" + stage for stage in found["abstain"]
        } <= table["rejected_keep_better"], (name, found["abstain"])
        assert found["info"] <= all_details, (name, found["info"])
        assert found["keep_better"] <= table["rejected_keep_better"], (
            name, found["keep_better"]
        )


def test_import_failure_is_missing_dependency_no_fallback(
    monkeypatch,
) -> None:
    page = _page_crop(18.0)
    for key in ("worker.engines.dewarp_elastic",
                "engines.dewarp_elastic"):
        monkeypatch.setitem(sys.modules, key, None)

    def no_legacy(img, mode):
        raise AssertionError("legacy must not run as a fallback")

    monkeypatch.setattr(scan, "_dewarp_classical_baseline", no_legacy)
    with pytest.raises(OpError) as excinfo:
        scan._dewarp_page(page, "auto", "elastic", lambda: None)
    assert excinfo.value.error_code == "missing_dependency"
    assert "elastic" in str(excinfo.value)


def test_engine_exception_propagates_no_fallback(monkeypatch) -> None:
    page = _page_crop(18.0)

    def no_legacy(img, mode):
        raise AssertionError("legacy must not run as a fallback")

    monkeypatch.setattr(scan, "_dewarp_classical_baseline", no_legacy)
    for exc in (RuntimeError("boom"), ImportError("inner import")):
        def raiser(img, mode, check=None, _exc=exc):
            raise _exc

        _stub_engine(monkeypatch, raiser)
        with pytest.raises(type(exc)):
            scan._dewarp_page(page, "auto", "fragment", lambda: None)


def test_legacy_and_off_work_with_engines_unimportable(
    monkeypatch,
) -> None:
    page = _page_crop(18.0)
    for engine in ("elastic", "fragment"):
        for prefix in ("worker.engines.", "engines."):
            monkeypatch.setitem(
                sys.modules, prefix + "dewarp_" + engine, None
            )
    out, record = scan._dewarp_page(page, "auto", "legacy", lambda: None)
    assert record["applied"] is True
    assert out is not page
    out, record = scan._dewarp_page(page, "off", "elastic", lambda: None)
    assert out is page
    assert record["reason"] == "disabled"
    assert record["engine"] == "elastic"
    assert record["twist_before"] > 0.2


@pytest.mark.parametrize("engine", ["elastic", "fragment"])
@pytest.mark.parametrize("code", ["timeout", "cancelled"])
def test_deadline_and_cancel_mid_engine(engine: str, code: str) -> None:
    page = _page_crop(18.0)

    def check() -> None:
        raise OpError(code, "operation interrupted")

    with pytest.raises(OpError) as excinfo:
        scan._dewarp_page(page, "auto", engine, check)
    assert excinfo.value.error_code == code


def test_validate_args_dewarp_engine() -> None:
    base = {"sources": ["sha256:" + "1" * 64], "profile": "receipt"}
    assert scan._validate_args(dict(base))["dewarp_engine"] == "legacy"
    assert scan._validate_args(
        {**base, "dewarp_engine": "elastic"}
    )["dewarp_engine"] == "elastic"
    with pytest.raises(OpError) as excinfo:
        scan._validate_args({**base, "dewarp_engine": "neural"})
    assert excinfo.value.error_code == "validation_failed"
    with pytest.raises(OpError):
        scan._dewarp_page(
            _page_crop(0.0), "auto", "neural", lambda: None
        )


def _bow_source(store: Store) -> tuple:
    img, quad = _flat_upright_receipt(bow_amplitude_px=18.0)
    return store.put(png_bytes(img)), quad.tolist()


@pytest.mark.parametrize("engine", ["legacy", "elastic", "fragment"])
def test_job_three_pages_mixed_reason(store: Store, engine: str) -> None:
    bow_src, bow_quad = _bow_source(store)
    blank_img = np.full((1100, 900, 3), (250, 250, 246), np.uint8)
    blank_src = store.put(png_bytes(blank_img))
    blank_quad = [[180, 80], [720, 80], [720, 1020], [180, 1020]]
    pale_img, pale_quad = receipt_image(pale=True)
    pale_src = store.put(png_bytes(pale_img))
    ctx = store.ctx({
        "sources": [bow_src, blank_src, pale_src],
        "profile": "receipt",
        "dewarp_engine": engine,
        "quad_overrides": {bow_src: bow_quad, blank_src: blank_quad},
    })
    result = scan.run(ctx, predictor=predictor_for(pale_quad))
    validate_completed(result["data"])
    manifest = manifest_of(result, ctx)
    json.dumps(manifest)
    assert manifest["dewarp_engine"] == engine
    assert manifest["dewarp_effective"] == _ENGINE_LABELS[engine]
    comps = result["data"]["confidence_summary"]["components"]
    assert comps["pages_total"] == 3
    assert comps["pages_accepted"] == 2
    assert comps["pages_review"] == 1
    assert comps["pages_dewarped"] == 1
    assert comps["pages_dewarp_abstained"] == 1
    assert comps["dewarp_effective"] == _ENGINE_LABELS[engine]
    assert comps["dewarp_engine"] == engine
    assert comps["dewarp_reason"] == "mixed"
    pages = manifest["pages"]
    assert pages[0]["dewarp"]["applied"] is True
    assert pages[1]["dewarp"]["abstained"] is True
    assert pages[2]["dewarp"]["reason"] == "not_accepted"
    assert pages[2]["dewarp"]["twist_before"] is None
    assert "dewarp_metrics" not in pages[2]


@pytest.mark.parametrize("engine", ["legacy", "elastic", "fragment"])
def test_job_two_bow_pages_and_review_only(
    store: Store, engine: str
) -> None:
    bow_src, bow_quad = _bow_source(store)
    ctx = store.ctx({
        "sources": [bow_src, bow_src], "profile": "receipt",
        "dewarp_engine": engine,
        "quad_overrides": {bow_src: bow_quad},
    })
    result = scan.run(ctx, predictor=weak_predictor)
    comps = result["data"]["confidence_summary"]["components"]
    assert comps["pages_dewarped"] == 2
    assert comps["pages_dewarp_abstained"] == 0
    assert comps["dewarp_reason"] == "applied"
    assert comps["dewarp_effective"] == _ENGINE_LABELS[engine]
    json.dumps(manifest_of(result, ctx))

    pale_img, pale_quad = receipt_image(pale=True)
    pale_src = store.put(png_bytes(pale_img))
    ctx = store.ctx({
        "sources": [pale_src], "profile": "receipt",
        "dewarp_engine": engine,
    })
    result = scan.run(ctx, predictor=predictor_for(pale_quad))
    comps = result["data"]["confidence_summary"]["components"]
    assert comps["pages_dewarped"] == 0
    assert comps["pages_dewarp_abstained"] == 0
    assert comps["dewarp_effective"] == "off"
    assert comps["dewarp_reason"] == "not_accepted"
    page = manifest_of(result, ctx)["pages"][0]
    assert "dewarp_metrics" not in page
    assert page["dewarp"]["engine"] == engine
    json.dumps(manifest_of(result, ctx))


@pytest.mark.parametrize("engine", ["elastic", "fragment"])
def test_job_off_with_optin_engine_reports_twist(
    store: Store, engine: str
) -> None:
    bow_src, bow_quad = _bow_source(store)
    ctx = store.ctx({
        "sources": [bow_src], "profile": "receipt", "dewarp": "off",
        "dewarp_engine": engine,
        "quad_overrides": {bow_src: bow_quad},
    })
    result = scan.run(ctx, predictor=weak_predictor)
    manifest = manifest_of(result, ctx)
    json.dumps(manifest)
    assert manifest["dewarp_engine"] == engine
    assert manifest["dewarp_effective"] == "off"
    page = manifest["pages"][0]
    assert page["dewarp"]["reason"] == "disabled"
    assert page["dewarp"]["engine"] == engine
    assert page["dewarp"]["twist_before"] > 0.2
    assert page["dewarp"]["twist_after"] is None
    assert page["dewarp_metrics"]["after"] is None
    assert page["quality"]["twist_score"] > 0.2
    comps = result["data"]["confidence_summary"]["components"]
    assert comps["dewarp_reason"] == "disabled"
    assert comps["pages_dewarp_abstained"] == 0


def test_declined_bent_page_quality_twist_nonzero(store: Store) -> None:
    img = _dense_b_page()
    src = store.put(png_bytes(img))
    height, width = img.shape[:2]
    quad = [[0, 0], [width, 0], [width, height], [0, height]]
    ctx = store.ctx({
        "sources": [src], "profile": "receipt",
        "dewarp_engine": "elastic",
        "quad_overrides": {src: quad},
    })
    result = scan.run(ctx, predictor=weak_predictor)
    page = manifest_of(result, ctx)["pages"][0]
    assert page["dewarp"]["applied"] is False
    assert page["dewarp"]["reason"] == "layout_unsupported"
    assert page["quality"]["twist_score"] > 0
    assert page["dewarp"]["twist_before"] == (
        page["quality"]["twist_score"]
    )


def test_legacy_omitted_and_explicit_identical(store: Store) -> None:
    bow_src, bow_quad = _bow_source(store)
    runs = []
    for extra in ({}, {"dewarp_engine": "legacy"}):
        ctx = store.ctx({
            "sources": [bow_src], "profile": "receipt",
            "quad_overrides": {bow_src: bow_quad}, **extra,
        })
        result = scan.run(ctx, predictor=weak_predictor)
        manifest = manifest_of(result, ctx)
        pdf = produced_bytes(result, ctx, "variant-archival_color.pdf")
        runs.append((result, manifest, pdf))
    (res_a, man_a, pdf_a), (res_b, man_b, pdf_b) = runs
    assert pdf_a == pdf_b
    for manifest in (man_a, man_b):
        manifest.pop("dewarp_engine")
        for page in manifest["pages"]:
            page.pop("dewarp")
    assert man_a == man_b
    comps = []
    for result in (res_a, res_b):
        comp = dict(
            result["data"]["confidence_summary"]["components"]
        )
        for key in ("dewarp_engine", "pages_dewarp_abstained",
                    "dewarp_reason"):
            comp.pop(key)
        comps.append(comp)
    assert comps[0] == comps[1]


@pytest.mark.parametrize("engine", ["elastic", "fragment"])
def test_job_quality_twist_is_delivered_page(
    store: Store, engine: str
) -> None:
    bow_src, bow_quad = _bow_source(store)
    ctx = store.ctx({
        "sources": [bow_src], "profile": "receipt",
        "dewarp_engine": engine,
        "quad_overrides": {bow_src: bow_quad},
    })
    result = scan.run(ctx, predictor=weak_predictor)
    page = manifest_of(result, ctx)["pages"][0]
    assert page["dewarp"]["applied"] is True
    assert page["quality"]["twist_score"] == (
        page["dewarp"]["twist_after"]
    )
    assert page["quality"]["twist_score"] < (
        page["dewarp"]["twist_before"]
    )
    comps = result["data"]["confidence_summary"]["components"]
    assert comps["max_twist_score"] == page["quality"]["twist_score"]


def test_job_page_guard_reports_input_twist(
    store: Store, monkeypatch
) -> None:
    _stub_engine(monkeypatch, lambda img, mode, check=None: (
        np.full_like(img, 250),
        {"dewarp_effective": "elastic", "dewarp_reason": "applied",
         "detail": "", "before": {}, "after": {}},
    ))
    bow_src, bow_quad = _bow_source(store)
    ctx = store.ctx({
        "sources": [bow_src], "profile": "receipt",
        "dewarp_engine": "elastic",
        "quad_overrides": {bow_src: bow_quad},
    })
    result = scan.run(ctx, predictor=weak_predictor)
    page = manifest_of(result, ctx)["pages"][0]
    assert page["dewarp"]["reason"] == "rejected_keep_better"
    assert page["dewarp"]["detail"] == "page_twist"
    assert page["quality"]["twist_score"] == (
        page["dewarp"]["twist_before"]
    )
    comps = result["data"]["confidence_summary"]["components"]
    assert comps["pages_dewarped"] == 0
    assert comps["pages_dewarp_abstained"] == 1
    assert comps["dewarp_effective"] == "off"
    assert comps["max_twist_score"] == page["quality"]["twist_score"]


def test_job_passes_deadline_check_to_engine(
    store: Store, monkeypatch
) -> None:
    seen = {}

    def stub(img, mode, check=None):
        seen["check"] = check
        return img, {
            "dewarp_effective": "off",
            "dewarp_reason": "insufficient_text_lines",
            "detail": "ink", "before": {}, "after": None,
        }

    _stub_engine(monkeypatch, stub)
    bow_src, bow_quad = _bow_source(store)
    ctx = store.ctx({
        "sources": [bow_src], "profile": "receipt",
        "dewarp_engine": "fragment",
        "quad_overrides": {bow_src: bow_quad},
    })
    scan.run(ctx, predictor=weak_predictor)
    check = seen["check"]
    assert isinstance(getattr(check, "__self__", None), scan._Deadline)
    check()  # within budget: does not raise


def test_job_reason_over_accepted_and_max_twist(store: Store) -> None:
    bow_src, bow_quad = _bow_source(store)
    pale_img, pale_quad = receipt_image(pale=True)
    pale_src = store.put(png_bytes(pale_img))
    ctx = store.ctx({
        "sources": [bow_src, bow_src, pale_src],
        "profile": "receipt", "dewarp_engine": "elastic",
        "quad_overrides": {bow_src: bow_quad},
    })
    result = scan.run(ctx, predictor=predictor_for(pale_quad))
    comps = result["data"]["confidence_summary"]["components"]
    assert comps["pages_accepted"] == 2
    assert comps["pages_review"] == 1
    assert comps["dewarp_reason"] == "applied"

    # Higher-twist page first: max_twist_score is the maximum over
    # accepted pages, not the last page's value.
    blank_img = np.full((1100, 900, 3), (250, 250, 246), np.uint8)
    blank_src = store.put(png_bytes(blank_img))
    blank_quad = [[180, 80], [720, 80], [720, 1020], [180, 1020]]
    ctx = store.ctx({
        "sources": [bow_src, blank_src], "profile": "receipt",
        "dewarp": "off",
        "quad_overrides": {bow_src: bow_quad, blank_src: blank_quad},
    })
    result = scan.run(ctx, predictor=weak_predictor)
    pages = manifest_of(result, ctx)["pages"]
    comps = result["data"]["confidence_summary"]["components"]
    assert pages[0]["quality"]["twist_score"] > 0.2
    assert pages[1]["quality"]["twist_score"] == 0.0
    assert comps["max_twist_score"] == (
        pages[0]["quality"]["twist_score"]
    )
