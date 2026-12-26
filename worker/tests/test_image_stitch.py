"""U3.1 image_process + image_stitch tests. Synthetic fixtures only.

Every image is generated in-test and stored in a throwaway docstore
layout (``artifacts/sha256/<2hex>/<hash>``); no private receipts or
downloaded fixtures. Completed outputs are validated against the
frozen bundled output schemas and the hand-written proto validators.
"""

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import os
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
from engines import exiftool_pool, stitcher  # noqa: E402
from worker.supervisor import OpError  # noqa: E402


def _load_op(name: str) -> Any:
    spec = importlib.util.spec_from_file_location(
        f"test_op_{name}", WORKER_DIR / "ops" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[f"test_op_{name}"] = module
    spec.loader.exec_module(module)
    return module


image_process = _load_op("image_process")
image_stitch = _load_op("image_stitch")


# --- synthetic fixtures -------------------------------------------------
def receipt_canvas(width: int = 600, height: int = 1800,
                   seed: int = 7) -> np.ndarray:
    """White tall receipt with unique glyph-segment rows."""
    rng = np.random.default_rng(seed)
    img = np.full((height, width, 3), 250, np.uint8)
    y = 40
    row = 0
    while y < height - 60:
        x = 60
        while x < width - 140:
            seg = int(rng.integers(18, 70))
            cv2.rectangle(img, (x, y), (x + seg, y + 14), (25, 25, 25), -1)
            x += seg + int(rng.integers(10, 30))
        if row % 5 == 4:
            cv2.circle(img, (width - 90, y + 7), 22, (190, 40, 40), 5)
        y += int(rng.integers(52, 78))
        row += 1
    return img


def photo_image(width: int = 480, height: int = 360,
                seed: int = 3) -> np.ndarray:
    rng = np.random.default_rng(seed)
    img = np.zeros((height, width, 3), np.uint8)
    for yy in range(height):
        img[yy, :] = (yy * 255 // height, 110, 200 - yy * 120 // height)
    for _ in range(14):
        cx, cy = int(rng.integers(30, width - 30)), int(
            rng.integers(30, height - 30))
        colour = tuple(int(c) for c in rng.integers(0, 255, 3))
        cv2.circle(img, (cx, cy), int(rng.integers(12, 46)), colour, -1)
    return img


def png_bytes(img: np.ndarray, **kwargs: Any) -> bytes:
    buf = io.BytesIO()
    Image.fromarray(img).save(buf, format="PNG", **kwargs)
    return buf.getvalue()


def jpeg_bytes(img: np.ndarray, **kwargs: Any) -> bytes:
    buf = io.BytesIO()
    Image.fromarray(img).save(buf, format="JPEG", quality=92, **kwargs)
    return buf.getvalue()


def fake_icc() -> bytes:
    data = bytearray(256)
    data[0:4] = (256).to_bytes(4, "big")
    data[12:16] = b"mntr"
    data[36:40] = b"acsp"
    return bytes(data)


@dataclass
class Ctx:
    args: dict[str, Any]
    artifacts_dir: Path
    staging_dir: Path
    models_dir: Path
    secrets: dict[str, str] = field(default_factory=dict)
    tool: str = "image_process"
    tmp_dir: Path | None = None
    cache_dir: Path | None = None
    deadline_ms: int = 60000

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

    def ctx(self, args: dict[str, Any], tool: str = "image_process") -> Ctx:
        self._job += 1
        staging = self.root / "jobs" / f"job_test{self._job:04d}" / "staging"
        staging.mkdir(parents=True)
        return Ctx(args=args, artifacts_dir=self.artifacts,
                   staging_dir=staging, models_dir=self.models,
                   tmp_dir=self.root / "tmp",
                   cache_dir=self.root / "cache", tool=tool)


@pytest.fixture()
def store(tmp_path: Path) -> Store:
    return Store(tmp_path)


def validate_completed(tool: str, data: dict) -> None:
    from jsonschema import Draft202012Validator

    import proto

    schema = json.loads(
        (REPO / f"schemas/v1/bundled/{tool}.output.schema.json")
        .read_text(encoding="utf-8"))
    errors = list(Draft202012Validator(schema).iter_errors(data))
    assert not errors, [e.message for e in errors]
    proto._validate_completed_tool_result_shape(tool, data["job_id"], data)


def produced_map(result: dict, ctx: Ctx) -> dict[str, bytes]:
    return {entry["rel_path"]: (ctx.staging_dir / entry["rel_path"])
            .read_bytes() for entry in result["produced_files"]}


def run_process(store: Store, sources: list[str], ops: list[dict],
                **extra: Any) -> tuple[dict, Ctx]:
    ctx = store.ctx({"sources": sources, "ops": ops, **extra})
    return image_process.run(ctx), ctx


def run_stitch(store: Store, sources: list[str], mode: str = "long_receipt",
               **extra: Any) -> tuple[dict, Ctx]:
    ctx = store.ctx({"sources": sources, "mode": mode, **extra},
                    tool="image_stitch")
    return image_stitch.run(ctx), ctx


# --- registry -------------------------------------------------------------
def test_registry_discovers_both_heavy() -> None:
    ops = registry.discover_ops(WORKER_DIR / "ops")
    assert ops["image_process"].slot == "heavy"
    assert ops["image_process"].module == "image_process"
    assert ops["image_stitch"].slot == "heavy"
    assert ops["image_stitch"].module == "image_stitch"


# --- image_process: basic ops ---------------------------------------------
def test_convert_and_resize(store: Store) -> None:
    source = store.put(png_bytes(photo_image()))
    result, ctx = run_process(store, [source], [
        {"op": "resize", "width": 240, "fit": "inside"},
        {"op": "convert", "format": "jpeg", "quality": 85},
    ])
    data = result["data"]
    validate_completed("image_process", data)
    assert data["processed_count"] == 1 and data["failed_count"] == 0
    out = data["outputs"][0]
    assert out["media_type"] == "image/jpeg"
    assert (out["width_px"], out["height_px"]) == (240, 180)
    files = produced_map(result, ctx)
    assert files["image-000.jpg"].startswith(b"\xff\xd8\xff")
    manifest = json.loads(files["image-process-manifest.json"])
    assert manifest["schema"] == "image_process.manifest.v1"
    assert manifest["exiftool"] in ("available", "unavailable")
    assert data["manifest_artifact_id"].startswith("sha256:")


def test_resize_fit_modes(store: Store) -> None:
    source = store.put(png_bytes(photo_image(400, 200)))
    cases = [
        ({"op": "resize", "width": 100, "height": 100, "fit": "cover"},
         (100, 100)),
        ({"op": "resize", "width": 100, "height": 100, "fit": "contain"},
         (100, 100)),
        ({"op": "resize", "width": 100, "height": 100, "fit": "fill"},
         (100, 100)),
        ({"op": "resize", "width": 100, "height": 100, "fit": "inside"},
         (100, 50)),
        ({"op": "resize", "width": 100, "height": 100, "fit": "outside"},
         (200, 100)),
        # No upscale by default.
        ({"op": "resize", "width": 800, "fit": "inside"}, (400, 200)),
        ({"op": "resize", "width": 800, "fit": "inside",
          "allow_upscale": True}, (800, 400)),
    ]
    for op, expected in cases:
        result, _ = run_process(store, [source], [op])
        out = result["data"]["outputs"][0]
        assert (out["width_px"], out["height_px"]) == expected, op


def test_crop_rotate_blur(store: Store) -> None:
    img = photo_image(300, 300)
    source = store.put(png_bytes(img))
    result, ctx = run_process(store, [source], [
        {"op": "crop", "rect": [50, 50, 250, 200]},
        {"op": "blur_region", "rect": [0, 0, 100, 75],
         "method": "pixelate", "radius": 10},
    ])
    out = result["data"]["outputs"][0]
    assert (out["width_px"], out["height_px"]) == (200, 150)
    produced = np.asarray(Image.open(
        io.BytesIO(produced_map(result, ctx)["image-000.png"])))
    # Outside the blurred rect the crop is pixel-exact.
    assert np.array_equal(produced[100:, 150:], img[150:200, 200:250])
    # Inside, pixelation changed the pixels.
    assert not np.array_equal(produced[:75, :100], img[50:125, 50:150])

    result, _ = run_process(store, [source], [
        {"op": "rotate", "angle": 90, "expand": True}])
    out = result["data"]["outputs"][0]
    assert (out["width_px"], out["height_px"]) == (300, 300)
    result, _ = run_process(store, [source], [
        {"op": "crop", "rect": [0, 0, 200, 100]},
        {"op": "rotate", "angle": 90, "expand": True}])
    out = result["data"]["outputs"][0]
    assert (out["width_px"], out["height_px"]) == (100, 200)


def test_thumbnail_and_optimize_byte_cap(store: Store) -> None:
    noise = np.random.default_rng(11).integers(
        0, 255, (900, 1200, 3), dtype=np.uint8)
    source = store.put(png_bytes(noise))
    result, _ = run_process(store, [source], [
        {"op": "thumbnail", "max_edge": 128, "format": "jpeg"}])
    out = result["data"]["outputs"][0]
    assert max(out["width_px"], out["height_px"]) == 128
    assert out["media_type"] == "image/jpeg"

    result, _ = run_process(store, [source], [
        {"op": "optimize_for_llm", "max_edge": 1024, "max_bytes": 16384,
         "format": "jpeg", "quality": 82}])
    out = result["data"]["outputs"][0]
    assert out["bytes"] <= 16384
    assert max(out["width_px"], out["height_px"]) <= 1024


def test_phash_algorithms(store: Store) -> None:
    a = store.put(png_bytes(photo_image(seed=3)))
    b = store.put(png_bytes(photo_image(seed=3)))
    c = store.put(png_bytes(photo_image(seed=99)))
    hashes = {}
    for label, source in (("a", a), ("b", b), ("c", c)):
        result, _ = run_process(store, [source], [
            {"op": "phash", "algorithm": "phash", "hash_size": 8}])
        hashes[label] = result["data"]["outputs"][0]["phash"]
    assert len(hashes["a"]) == 16
    assert hashes["a"] == hashes["b"]
    assert hashes["a"] != hashes["c"]
    for algorithm in ("dhash", "ahash"):
        result, _ = run_process(store, [a], [
            {"op": "phash", "algorithm": algorithm, "hash_size": 16}])
        assert len(result["data"]["outputs"][0]["phash"]) == 64


def test_convert_pdf(store: Store) -> None:
    source = store.put(png_bytes(photo_image(600, 900)))
    result, ctx = run_process(store, [source], [
        {"op": "convert", "format": "pdf"}])
    out = result["data"]["outputs"][0]
    assert out["media_type"] == "application/pdf"
    pdf = produced_map(result, ctx)["image-000.pdf"]
    assert pdf.startswith(b"%PDF-")
    with pikepdf.open(io.BytesIO(pdf)) as doc:
        assert len(doc.pages) == 1


# --- image_process: EXIF / ICC / strip --------------------------------------
def test_single_exif_orient(store: Store) -> None:
    img = np.zeros((100, 200, 3), np.uint8)
    img[:, :100] = (220, 30, 30)
    img[:, 100:] = (30, 30, 220)
    exif = Image.Exif()
    exif[274] = 6  # rotate 90 CW for display
    source = store.put(jpeg_bytes(img, exif=exif.tobytes()))
    result, ctx = run_process(store, [source], [
        {"op": "convert", "format": "png"}])
    out = result["data"]["outputs"][0]
    assert (out["width_px"], out["height_px"]) == (100, 200)
    manifest = json.loads(
        produced_map(result, ctx)["image-process-manifest.json"])
    assert manifest["items"][0]["source"]["orientation"] == 6


def test_icc_preserved_and_stripped(store: Store) -> None:
    icc = fake_icc()
    source = store.put(png_bytes(photo_image(), icc_profile=icc))
    result, ctx = run_process(store, [source], [
        {"op": "convert", "format": "png"}])
    out_png = produced_map(result, ctx)["image-000.png"]
    with Image.open(io.BytesIO(out_png)) as pil:
        assert pil.info.get("icc_profile") == icc

    result, ctx = run_process(store, [source], [
        {"op": "strip_metadata", "keep_icc": False},
        {"op": "convert", "format": "png"}])
    out_png = produced_map(result, ctx)["image-000.png"]
    with Image.open(io.BytesIO(out_png)) as pil:
        assert not pil.info.get("icc_profile")

    result, ctx = run_process(
        store, [source], [{"op": "convert", "format": "png"}],
        preserve_icc=False)
    out_png = produced_map(result, ctx)["image-000.png"]
    with Image.open(io.BytesIO(out_png)) as pil:
        assert not pil.info.get("icc_profile")


def test_strip_metadata_removes_exif(store: Store) -> None:
    exif = Image.Exif()
    exif[271] = "SyntheticMake"
    exif[272] = "SyntheticModel"
    exif[36867] = "2026:12:26 00:00:00"
    source = store.put(jpeg_bytes(photo_image(), exif=exif.tobytes()))
    result, ctx = run_process(store, [source], [
        {"op": "strip_metadata"}, {"op": "convert", "format": "jpeg"}])
    out_jpeg = produced_map(result, ctx)["image-000.jpg"]
    with Image.open(io.BytesIO(out_jpeg)) as pil:
        tags = dict(pil.getexif())
    assert 271 not in tags and 272 not in tags and 36867 not in tags


def test_exiftool_pool_fake_binary(tmp_path: Path) -> None:
    script = tmp_path / "exiftool"
    script.write_text(
        "#!/usr/bin/env python3\n"
        "import sys, json\n"
        "for line in sys.stdin:\n"
        "    line = line.rstrip('\\n')\n"
        "    if line == '-execute':\n"
        "        print(json.dumps([{'SourceFile': 'x',"
        " 'EXIF:Make': 'Fake', 'GPS:GPSLatitude': 1}]))\n"
        "        print('{ready}')\n"
        "        sys.stdout.flush()\n"
        "    elif line == 'False':\n"
        "        break\n")
    script.chmod(0o755)
    pool = exiftool_pool.ExifToolPool(binary=str(script))
    assert pool.available()
    assert pool.tag_names(tmp_path / "whatever.jpg") == [
        "EXIF:Make", "GPS:GPSLatitude"]
    assert pool.sensitive_residue(tmp_path / "whatever.jpg") == [
        "GPS:GPSLatitude"]
    proc = pool._proc
    pool.close()
    assert proc is not None and proc.poll() is not None
    assert not pool.available()
    pool.close()  # idempotent
    with pytest.raises(exiftool_pool.ExifToolError):
        pool.execute(["-json\n-evil"])
    missing = exiftool_pool.ExifToolPool(binary="/nonexistent/exiftool")
    assert not missing.available()


# --- image_process: batch semantics -----------------------------------------
def test_contact_sheet_partial(store: Store) -> None:
    sources = [store.put(png_bytes(photo_image(seed=s))) for s in (1, 2, 3)]
    bad = store.put(b"not an image at all")
    result, ctx = run_process(store, sources + [bad], [
        {"op": "contact_sheet", "columns": 2, "thumb_max_edge": 160}])
    data = result["data"]
    validate_completed("image_process", data)
    assert data["processed_count"] == 3 and data["failed_count"] == 1
    sheet_ids = {o["output_artifact_id"] for o in data["outputs"][:3]}
    assert len(sheet_ids) == 1
    assert data["outputs"][3]["ok"] is False
    files = produced_map(result, ctx)
    assert "contact-sheet.png" in files
    with Image.open(io.BytesIO(files["contact-sheet.png"])) as pil:
        assert pil.size[0] > 320 and pil.size[1] > 320


def test_partial_and_all_fail(store: Store) -> None:
    good = store.put(png_bytes(photo_image()))
    bad = store.put(b"\x89PNG\r\n\x1a\n corrupt")
    result, _ = run_process(store, [good, bad], [
        {"op": "convert", "format": "jpeg"}])
    data = result["data"]
    validate_completed("image_process", data)
    assert (data["processed_count"], data["failed_count"]) == (1, 1)
    assert data["outputs"][1]["error"]["error_code"] in (
        "validation_failed", "unsupported_format")

    ctx = store.ctx({"sources": [bad],
                     "ops": [{"op": "convert", "format": "jpeg"}]})
    with pytest.raises(OpError):
        image_process.run(ctx)


def test_unsupported_and_validation_gates(store: Store) -> None:
    pdf = store.put(b"%PDF-1.7 synthetic")
    heic = store.put(b"\x00\x00\x00\x18ftypheic" + b"\x00" * 32)
    good = store.put(png_bytes(photo_image()))
    result, _ = run_process(store, [good, pdf, heic], [
        {"op": "convert", "format": "png"}])
    codes = [o.get("error", {}).get("error_code")
             for o in result["data"]["outputs"]]
    assert codes == [None, "unsupported_format", "unsupported_format"]

    for args in (
        {"sources": ["/etc/passwd"], "ops": [{"op": "phash"}]},
        {"sources": [good], "ops": [{"op": "nope"}]},
        {"sources": [good], "ops": [{"op": "convert", "format": "gif"}]},
        {"sources": [good], "ops": [{"op": "resize"}]},
        {"sources": [good], "ops": [{"op": "contact_sheet"},
                                    {"op": "phash"}]},
        {"sources": [], "ops": [{"op": "phash"}]},
        {"sources": [good], "ops": [{"op": "crop",
                                     "rect": [10, 10, 5, 20]}]},
    ):
        ctx = store.ctx(args)
        with pytest.raises(OpError) as excinfo:
            image_process.run(ctx)
        assert excinfo.value.error_code == "validation_failed", args


def test_hash_mismatch_and_symlink(store: Store) -> None:
    source = store.put(png_bytes(photo_image()))
    digest = source[len("sha256:"):]
    path = store.artifacts / "sha256" / digest[:2] / digest
    path.write_bytes(png_bytes(photo_image(seed=42)))
    good = store.put(png_bytes(photo_image(seed=5)))
    result, _ = run_process(store, [good, source], [
        {"op": "convert", "format": "png"}])
    assert result["data"]["outputs"][1]["error"]["error_code"] == \
        "validation_failed"

    target = store.put(png_bytes(photo_image(seed=6)))
    tdigest = target[len("sha256:"):]
    tpath = store.artifacts / "sha256" / tdigest[:2] / tdigest
    real = tpath.read_bytes()
    tpath.unlink()
    elsewhere = store.root / "elsewhere.png"
    elsewhere.write_bytes(real)
    os.symlink(elsewhere, tpath)
    result, _ = run_process(store, [good, target], [
        {"op": "convert", "format": "png"}])
    assert result["data"]["outputs"][1]["error"]["error_code"] == \
        "path_outside_roots"


def test_determinism(store: Store) -> None:
    source = store.put(png_bytes(photo_image()))
    shas = []
    for _ in range(2):
        result, _ = run_process(store, [source], [
            {"op": "resize", "width": 200},
            {"op": "convert", "format": "jpeg", "quality": 88}])
        shas.append([e["sha256"] for e in result["produced_files"]])
    assert shas[0] == shas[1]


# --- image_stitch -----------------------------------------------------------
def receipt_tiles(store: Store, canvas: np.ndarray | None = None,
                  tile_h: int = 700, step: int = 550) -> tuple[list[str], np.ndarray]:
    canvas = receipt_canvas() if canvas is None else canvas
    sources = []
    y = 0
    while True:
        tile = canvas[y:y + tile_h]
        sources.append(store.put(png_bytes(tile)))
        if y + tile_h >= canvas.shape[0]:
            break
        y += step
    return sources, canvas


def test_stitch_long_receipt_exact(store: Store) -> None:
    sources, canvas = receipt_tiles(store)
    assert len(sources) == 3
    result, ctx = run_stitch(store, sources)
    data = result["data"]
    validate_completed("image_stitch", data)
    assert data["needs_review"] is False
    assert data["seam_count"] == 2
    assert data["max_seam_error_px"] <= 2.0
    report = data["alignment_report"]
    assert report["engine_used"] == "constrained"
    assert report["output_width_px"] == canvas.shape[1]
    assert report["output_height_px"] == canvas.shape[0]
    assert all(p["accepted"] for p in report["pairs"])
    assert all(p["overlap_px"] == 150 for p in report["pairs"])
    stitched = np.asarray(Image.open(
        io.BytesIO(produced_map(result, ctx)["stitched.png"])))
    assert stitched.shape == canvas.shape
    # Exact-slice overlap: seam blend of identical pixels is exact.
    assert np.array_equal(stitched, canvas)


def test_stitch_blank_overlap_abstains(store: Store) -> None:
    upper = np.full((700, 600, 3), 250, np.uint8)
    lower = np.full((700, 600, 3), 250, np.uint8)
    rng = np.random.default_rng(5)
    for img, y_range in ((upper, range(40, 420, 60)),
                         (lower, range(320, 660, 60))):
        for y in y_range:
            x = 60
            while x < 420:
                seg = int(rng.integers(20, 70))
                cv2.rectangle(img, (x, y), (x + seg, y + 14),
                              (25, 25, 25), -1)
                x += seg + 18
    sources = [store.put(png_bytes(upper)), store.put(png_bytes(lower))]
    result, ctx = run_stitch(store, sources)
    data = result["data"]
    validate_completed("image_stitch", data)
    assert data["needs_review"] is True
    assert "output_artifact_id" not in data
    assert data["review_overlay_artifact_id"].startswith("sha256:")
    assert data["alignment_report"]["pairs"][0]["accepted"] is False
    files = produced_map(result, ctx)
    assert "stitch-review-overlay.png" in files
    assert "stitched.png" not in files


def test_stitch_unrelated_tiles_abstain(store: Store) -> None:
    sources = [store.put(png_bytes(photo_image(600, 700, seed=1))),
               store.put(png_bytes(photo_image(600, 700, seed=2)))]
    result, _ = run_stitch(store, sources, mode="document_tile")
    assert result["data"]["needs_review"] is True
    assert "output_artifact_id" not in result["data"]


def test_stitch_document_tile_dx_shift(store: Store) -> None:
    canvas = receipt_canvas(width=700, height=1250)
    upper = canvas[0:700, 0:600]
    lower = canvas[550:1250, 20:620]
    sources = [store.put(png_bytes(upper)), store.put(png_bytes(lower))]
    result, ctx = run_stitch(store, sources, mode="document_tile")
    data = result["data"]
    validate_completed("image_stitch", data)
    assert data["needs_review"] is False, data["alignment_report"]
    assert data["alignment_report"]["output_height_px"] == 1250
    assert data["alignment_report"]["output_width_px"] == 620


def test_stitch_panorama(store: Store) -> None:
    canvas = receipt_canvas(width=1800, height=600)
    # Rotate the receipt texture into a wide scene.
    sources = []
    x = 0
    while True:
        sources.append(store.put(png_bytes(canvas[:, x:x + 700])))
        if x + 700 >= canvas.shape[1]:
            break
        x += 550
    result, ctx = run_stitch(store, sources, mode="panorama")
    data = result["data"]
    validate_completed("image_stitch", data)
    assert data["needs_review"] is False, data["alignment_report"]
    assert data["alignment_report"]["output_width_px"] == 1800
    assert data["alignment_report"]["output_height_px"] == 600


def test_stitch_unordered(store: Store) -> None:
    sources, canvas = receipt_tiles(store)
    shuffled = [sources[2], sources[0], sources[1]]
    result, _ = run_stitch(store, shuffled, ordered=False)
    data = result["data"]
    validate_completed("image_stitch", data)
    assert data["needs_review"] is False, data["alignment_report"]
    assert data["alignment_report"]["output_height_px"] == canvas.shape[0]
    assert "sources_reordered_by_alignment" in \
        data["alignment_report"].get("warnings", [])


def test_stitch_opencv_scans_engine(store: Store) -> None:
    sources, canvas = receipt_tiles(store)
    result, _ = run_stitch(store, sources, engine="opencv_scans")
    data = result["data"]
    validate_completed("image_stitch", data)
    assert data["alignment_report"]["engine_used"] == "opencv_scans"
    assert "output_artifact_id" in data
    assert data["needs_review"] is False


def test_stitch_opencv_scans_blank_still_reviews(store: Store) -> None:
    blank_a = np.full((700, 600, 3), 250, np.uint8)
    blank_b = np.full((700, 600, 3), 250, np.uint8)
    sources = [store.put(png_bytes(blank_a)), store.put(png_bytes(blank_b))]
    result, _ = run_stitch(store, sources, engine="opencv_scans")
    data = result["data"]
    validate_completed("image_stitch", data)
    # SCANS must never silently ship a blank-overlap composition.
    assert data["needs_review"] is True
    assert "review_overlay_artifact_id" in data


def test_stitch_validation_gates(store: Store) -> None:
    source = store.put(png_bytes(photo_image()))
    for args in (
        {"sources": [source], "mode": "long_receipt"},
        {"sources": [source, source], "mode": "diagonal"},
        {"sources": [source, source], "mode": "panorama",
         "engine": "magic"},
        {"sources": [source, "/tmp/x.png"], "mode": "panorama"},
        {"sources": [source, source], "mode": "panorama",
         "ordered": "yes"},
    ):
        ctx = store.ctx(args, tool="image_stitch")
        with pytest.raises(OpError) as excinfo:
            image_stitch.run(ctx)
        assert excinfo.value.error_code == "validation_failed", args

    pdf = store.put(b"%PDF-1.7 synthetic")
    ctx = store.ctx({"sources": [source, pdf], "mode": "long_receipt"},
                    tool="image_stitch")
    with pytest.raises(OpError) as excinfo:
        image_stitch.run(ctx)
    assert excinfo.value.error_code == "unsupported_format"


def test_stitcher_engine_units() -> None:
    # DP seam prefers the blank row.
    cost = np.full((20, 30), 100.0)
    cost[7, :] = 0.0
    seam = stitcher._dp_seam_rows(cost)
    assert np.all(seam == 7)
    # Height guard.
    tile = np.full((100, 100, 3), 255, np.uint8)
    with pytest.raises(stitcher.StitchError) as excinfo:
        stitcher._compose([tile, tile], [(0, 0), (0, 100_001)])
    assert excinfo.value.error_code == "resource_limit"
    # align_pair on exact slices recovers the offset.
    canvas = receipt_canvas(height=1250)
    pair = stitcher.align_pair(canvas[0:700], canvas[550:1250])
    assert pair["accepted"] and pair["dy_int"] == 550
    assert pair["peak_ncc"] >= 0.98
    assert pair["seam_error_px"] <= 2.0
    # Blank pair abstains at engine level.
    blank = np.full((700, 600, 3), 250, np.uint8)
    pair = stitcher.align_pair(blank, blank)
    assert not pair["accepted"]


def test_stitch_determinism(store: Store) -> None:
    sources, _ = receipt_tiles(store)
    shas = []
    for _ in range(2):
        result, _ = run_stitch(store, sources)
        shas.append([e["sha256"] for e in result["produced_files"]])
    # Derivatives are deterministic: identical inputs produce
    # identical bytes (provenance carries no job_id/timestamp).
    assert shas[0] == shas[1] and len(shas[0]) == 1
