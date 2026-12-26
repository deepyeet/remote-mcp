"""image_stitch op (U3.1): constrained tile stitching with abstention.

Modes: ``long_receipt`` / ``document_tile`` (vertical chain) and
``panorama`` (horizontal chain), 2..20 sources, ordered by default;
``ordered: false`` searches for a chain order (capped at 10 tiles).
Engines: ``constrained`` (default; NCC + affine-partial/ECC
refinement + DP blank-row seam, abstains on blank/repetitive
overlap) and ``opencv_scans`` (OpenCV Stitcher SCANS composition;
the constrained aligner still runs for the alignment report and
review routing because SCANS cannot abstain).

Abstention is a completed job with ``needs_review: true``, a
review overlay artifact marking the failed seam pair, and no
``output_artifact_id`` -- never a fabricated seam. A successful
stitch whose pairs all pass the frozen gates completes with
``needs_review: false``. With ``opencv_scans``, a composition is
trusted as the output only when the constrained gates also pass
*and* its dimensions match the constrained geometry within the
2 px seam gate (SCANS may crop, scale, or collapse duplicates);
on a geometry mismatch or SCANS failure the constrained
composition ships and ``engine_used`` says so. When the
constrained gates abstain, a geometrically sane SCANS composition
is review material only: it ships red-marked as the
``review_overlay_artifact_id`` with ``needs_review: true`` and no
``output_artifact_id``, never as a consumable output.

Sources are artifact-id only, symlink components refused, content
hash verified before decode, single EXIF orient into canonical
pixel space, ICC of the first tile preserved when structurally
valid. Output is PNG (lossless; seams must not gain JPEG ringing)
with the 100_000 px dimension guard enforced by the engine.

Only synthetic fixtures are used in tests; no private receipts.
"""

from __future__ import annotations

import hashlib
import io
import json
import math
import os
import re
import sys
import time
from pathlib import Path
from typing import Any

OP_SPEC = {"tool": "image_stitch", "slot": "heavy"}

_HERE = Path(__file__).resolve().parent
_WORKER_DIR = _HERE.parent
for _p in (str(_WORKER_DIR), str(_WORKER_DIR.parent)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

try:
    from engines import exiftool_pool, stitcher
except ImportError:  # package layout
    from worker.engines import exiftool_pool, stitcher  # type: ignore[no-redef]

import __main__ as _main_module

if hasattr(_main_module, "OpError") and hasattr(_main_module, "OpContext"):
    OpError = _main_module.OpError
else:
    try:
        from worker.supervisor import OpError
    except ImportError:
        from supervisor import OpError  # type: ignore[no-redef]

MAX_INPUT_BYTES = 256 << 20
MAX_SOURCES = 20
MAX_DECODE_PIXELS = 40_000_000
MAX_TOTAL_PIXELS = 240_000_000

_ARTIFACT_RE = re.compile(r"\Asha256:[0-9a-f]{64}\Z")
_JOB_RE = re.compile(r"\Ajob_[A-Za-z0-9_-]{8,64}\Z")
_IDEMPOTENCY_RE = re.compile(r"\A[A-Za-z0-9._:-]{1,128}\Z")
_MODES = ("long_receipt", "document_tile", "panorama")
_ENGINES = ("constrained", "opencv_scans")


def _fail(code: str, message: str, hint: str | None = None) -> None:
    raise OpError(code, message, hint=hint)


class _Deadline:
    def __init__(self, ctx: Any) -> None:
        raw = getattr(ctx, "deadline_ms", 25000)
        if isinstance(raw, bool) or not isinstance(raw, (int, float)) \
                or not math.isfinite(raw) or raw <= 0:
            raw = 25000
        budget = float(raw) / 1000.0
        reserve = min(1.0, budget * 0.1)
        self.end = time.monotonic() + max(0.0, budget - reserve)

    def check(self) -> None:
        if time.monotonic() > self.end:
            _fail("timeout", "operation deadline exceeded")


def _job_id(ctx: Any) -> str:
    name = Path(ctx.staging_dir).parent.name
    if _JOB_RE.match(name):
        return name
    _fail("worker_crashed", "job id unavailable from staging layout")


def _resolve_source(ctx: Any, artifact_id: str) -> Path:
    digest = artifact_id[len("sha256:"):]
    artifacts_dir = Path(ctx.artifacts_dir)
    path = artifacts_dir / "sha256" / digest[:2] / digest
    cursor = artifacts_dir
    for part in ("sha256", digest[:2], digest):
        cursor = cursor / part
        if cursor.is_symlink():
            _fail("path_outside_roots", "artifact blob path is a symlink")
    try:
        st = path.stat()
    except OSError:
        _fail("validation_failed", "artifact not found in docstore")
    if not path.is_file():
        _fail("validation_failed", "artifact is not a regular file")
    if st.st_size > MAX_INPUT_BYTES:
        _fail("resource_limit", "artifact exceeds the 256 MiB input cap")
    hasher = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            hasher.update(chunk)
    if hasher.hexdigest() != digest:
        _fail("validation_failed",
              "artifact content does not match its artifact_id")
    return path


def _sniff(path: Path) -> str:
    with path.open("rb") as fh:
        head = fh.read(32)
    if head.startswith(b"%PDF-"):
        return "pdf"
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if head.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if head.startswith((b"GIF87a", b"GIF89a")):
        return "image/gif"
    if head[:4] == b"RIFF" and head[8:12] == b"WEBP":
        return "image/webp"
    if head.startswith((b"II*\x00", b"MM\x00*")):
        return "image/tiff"
    if head.startswith(b"BM"):
        return "image/bmp"
    if head[4:8] == b"ftyp" and head[8:12] in (
        b"heic", b"heix", b"hevc", b"mif1", b"msf1", b"heim",
    ):
        return "image/heic"
    return "unknown"


def _validate_args(args: Any) -> dict[str, Any]:
    if not isinstance(args, dict) or not all(
            isinstance(k, str) for k in args):
        _fail("validation_failed", "image_stitch arguments must be an object")
    allowed = {"sources", "mode", "ordered", "engine",
               "idempotency_key", "wait_ms", "_ack"}
    if set(args) - allowed:
        _fail("validation_failed", "unknown image_stitch arguments")
    if "idempotency_key" in args:
        key = args["idempotency_key"]
        if not isinstance(key, str) or not _IDEMPOTENCY_RE.match(key):
            _fail("validation_failed", "idempotency_key is invalid")
    if "wait_ms" in args:
        wait = args["wait_ms"]
        if isinstance(wait, bool) or not isinstance(wait, int) \
                or not 0 <= wait <= 20000:
            _fail("validation_failed", "wait_ms must be an integer 0..20000")
    if "_ack" in args and not isinstance(args["_ack"], bool):
        _fail("validation_failed", "_ack must be boolean")
    sources = args.get("sources")
    if not isinstance(sources, list) \
            or not 2 <= len(sources) <= MAX_SOURCES \
            or not all(isinstance(s, str) for s in sources):
        _fail("validation_failed", "sources must be 2..20 artifact ids")
    for source in sources:
        if not _ARTIFACT_RE.match(source):
            _fail(
                "validation_failed",
                "source must be an artifact_id (sha256:<64hex>); "
                "host paths are normalized by the host before dispatch",
            )
    mode = args.get("mode")
    if mode not in _MODES:
        _fail("validation_failed", "mode is not a stitch mode")
    ordered = args.get("ordered", True)
    if not isinstance(ordered, bool):
        _fail("validation_failed", "ordered must be boolean")
    engine = args.get("engine", "constrained")
    if engine not in _ENGINES:
        _fail("validation_failed", "engine is not a stitch engine")
    return {"sources": sources, "mode": mode, "ordered": ordered,
            "engine": engine}


def _decode_tile(ctx: Any, artifact_id: str) -> tuple[Any, bytes | None]:
    """One tile -> (RGB uint8 array EXIF-normalized, valid ICC|None)."""
    import numpy as np
    from PIL import Image, ImageOps

    path = _resolve_source(ctx, artifact_id)
    kind = _sniff(path)
    if kind == "pdf":
        _fail("unsupported_format", "image_stitch takes images, not PDFs",
              hint="render PDF pages first, then stitch the images")
    if kind == "image/heic":
        _fail("unsupported_format",
              "HEIC decoding is not pinned in the worker image",
              hint="convert to JPEG/PNG before upload")
    if not kind.startswith("image/"):
        _fail("unsupported_format", "source is not a supported image")
    Image.MAX_IMAGE_PIXELS = 200_000_000
    try:
        pil = Image.open(path)
    except Exception:
        _fail("validation_failed", "source image could not be decoded")
    with pil:
        width, height = pil.size
        if width < 1 or height < 1:
            _fail("validation_failed", "source image is empty")
        if width * height > MAX_DECODE_PIXELS:
            _fail("resource_limit", "image exceeds the decode pixel cap")
        icc = exiftool_pool.valid_icc_profile(pil.info.get("icc_profile"))
        try:
            pil.seek(0)
            frame = ImageOps.exif_transpose(pil)
            frame.load()
        except Exception:
            _fail("validation_failed", "source image could not be decoded")
        if frame.mode in ("RGBA", "LA") or (
                frame.mode == "P" and "transparency" in frame.info):
            rgba = frame.convert("RGBA")
            background = Image.new("RGB", rgba.size, (255, 255, 255))
            background.paste(rgba, mask=rgba.split()[3])
            frame = background
        elif frame.mode.startswith("I;16") or frame.mode == "I":
            arr = np.asarray(frame).astype(np.uint32)
            arr = np.clip(arr >> 8, 0, 255).astype(np.uint8)
            frame = Image.fromarray(arr).convert("RGB")
        elif frame.mode != "RGB":
            frame = frame.convert("RGB")
        return np.asarray(frame).copy(), icc


def _encode_png(img: Any, icc: bytes | None,
                provenance: dict[str, Any]) -> bytes:
    from PIL import Image
    from PIL.PngImagePlugin import PngInfo

    info = PngInfo()
    text = json.dumps(provenance, sort_keys=True, separators=(",", ":"))
    if len(text) > 8000:
        text = json.dumps(
            {"schema": provenance.get("schema"),
             "provenance_sha256": hashlib.sha256(
                 text.encode("utf-8")).hexdigest()},
            sort_keys=True)
    info.add_text("image_stitch_provenance", text)
    buf = io.BytesIO()
    kwargs: dict[str, Any] = {"format": "PNG", "pnginfo": info,
                              "optimize": True}
    if icc:
        kwargs["icc_profile"] = icc
    Image.fromarray(img).save(buf, **kwargs)
    return buf.getvalue()


def _produced(ctx: Any, name: str, data: bytes, media_type: str,
              role: str, retention: str = "derivative") -> dict[str, Any]:
    staging = Path(ctx.staging_dir)
    staging.mkdir(parents=True, exist_ok=True, mode=0o700)
    target = staging / name
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    return {
        "rel_path": name,
        "sha256": hashlib.sha256(data).hexdigest(),
        "bytes": len(data),
        "media_type": media_type,
        "role": role,
        "retention": retention,
        "label": name,
    }


def _pair_reports(pairs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    reports = []
    for pair in pairs:
        reports.append({
            "pair_index": int(pair["pair_index"]),
            "inlier_ratio": float(pair["inlier_ratio"]),
            "seam_error_px": float(pair["seam_error_px"]),
            "overlap_px": int(pair["overlap_px"]),
            "accepted": bool(pair["accepted"]),
        })
    return reports


def _scans_geometry_sane(scanned: Any, tiles: list[Any]) -> bool:
    """Loose bounds for a review-only SCANS composition.

    A composition taller/wider than every tile stacked end to end,
    or collapsed below half the smallest tile, is not a plausible
    stitch of these sources at all and is discarded rather than
    shown for review.
    """
    height, width = scanned.shape[:2]
    return (
        height <= sum(t.shape[0] for t in tiles) + 4
        and width <= sum(t.shape[1] for t in tiles) + 4
        and height >= max(1, min(t.shape[0] for t in tiles) // 2)
        and width >= max(1, min(t.shape[1] for t in tiles) // 2)
    )


def _mark_review(image: Any) -> Any:
    """Copy with a red inset border: visibly not a trusted output."""
    marked = image.copy()
    border = max(1, min(4, marked.shape[0] // 2, marked.shape[1] // 2))
    marked[:border, :] = (220, 30, 30)
    marked[-border:, :] = (220, 30, 30)
    marked[:, :border] = (220, 30, 30)
    marked[:, -border:] = (220, 30, 30)
    return marked


def run(ctx: Any) -> dict[str, Any]:
    args = _validate_args(ctx.args or {})
    deadline = _Deadline(ctx)
    job_id = _job_id(ctx)
    sources = args["sources"]

    tiles = []
    icc: bytes | None = None
    total_pixels = 0
    for index, artifact_id in enumerate(sources):
        deadline.check()
        if hasattr(ctx, "progress"):
            ctx.progress(index, len(sources), "image_stitch")
        tile, tile_icc = _decode_tile(ctx, artifact_id)
        if index == 0:
            icc = tile_icc
        total_pixels += tile.shape[0] * tile.shape[1]
        if total_pixels > MAX_TOTAL_PIXELS:
            _fail("resource_limit", "batch decoded pixels exceed cap")
        tiles.append(tile)

    try:
        result = stitcher.stitch_images(
            tiles, mode=args["mode"], ordered=args["ordered"],
            deadline_check=deadline.check)
    except stitcher.StitchError as exc:
        _fail(exc.error_code, exc.message)

    warnings: list[str] = []
    if len(set(sources)) < len(sources):
        warnings.append("duplicate_sources_in_chain")
    if not args["ordered"] and result["order"] != list(range(len(tiles))):
        warnings.append("sources_reordered_by_alignment")
    pairs = _pair_reports(result["pairs"])
    max_seam_error = max(
        (p["seam_error_px"] for p in pairs), default=0.0)
    produced: list[dict[str, Any]] = []
    # engine_used names the engine whose composition actually
    # ships (or is shown for review), never merely the requested
    # one: a SCANS failure/geometry mismatch falls back to the
    # constrained composition and says so.
    engine_used = "constrained"
    data: dict[str, Any] = {
        "job_id": job_id,
        "state": "completed",
        "seam_count": len(pairs),
        "max_seam_error_px": float(max_seam_error),
        "needs_review": False,
        "alignment_report": {
            "engine_used": engine_used,
            "output_width_px": int(result["output_width_px"]),
            "output_height_px": int(result["output_height_px"]),
            "pairs": pairs,
        },
    }

    image = result["image"]
    review_image = None
    if args["engine"] == "opencv_scans":
        deadline.check()
        ordered_tiles = [tiles[i] for i in result["order"]]
        try:
            scanned = stitcher.stitch_opencv_scans(ordered_tiles)
        except stitcher.StitchError as exc:
            _fail(exc.error_code, exc.message)
        if scanned is None:
            warnings.append(
                "opencv_scans_failed_constrained_result_used"
                if image is not None
                else "opencv_scans_failed_no_composition")
        elif result["action"] == "stitch":
            # Geometry check: SCANS may crop, scale, or collapse
            # duplicates. Its composition is trusted as the output
            # only when its dimensions match the constrained
            # geometry within the seam gate; otherwise the
            # constrained composition ships instead.
            delta_w = abs(int(scanned.shape[1])
                          - int(result["output_width_px"]))
            delta_h = abs(int(scanned.shape[0])
                          - int(result["output_height_px"]))
            if delta_w <= 2 and delta_h <= 2:
                image = scanned
                engine_used = "opencv_scans"
                data["alignment_report"]["output_width_px"] = int(
                    scanned.shape[1])
                data["alignment_report"]["output_height_px"] = int(
                    scanned.shape[0])
                data["max_seam_error_px"] = float(max(
                    max_seam_error, delta_w, delta_h))
            else:
                warnings.append(
                    "opencv_scans_geometry_mismatch_constrained_used")
        elif _scans_geometry_sane(scanned, ordered_tiles):
            # SCANS composed what the constrained gates reject.
            # That composition is review material only: it ships
            # as the review overlay artifact (red-marked), never
            # as output_artifact_id, so a caller ignoring
            # needs_review cannot consume an untrusted seam.
            review_image = _mark_review(scanned)
            engine_used = "opencv_scans"
            data["needs_review"] = True
            warnings.append(
                "opencv_scans_review_only_constrained_abstain:"
                + str(result["reason"]))
        else:
            warnings.append("opencv_scans_geometry_insane_discarded")
    data["alignment_report"]["engine_used"] = engine_used

    if image is not None:
        provenance = {
            "schema": "image_stitch.provenance.v1",
            "mode": args["mode"],
            "engine": engine_used,
            "requested_engine": args["engine"],
            "sources": sources,
            "order": result["order"],
            "pairs": [
                {k: pair[k] for k in (
                    "pair_index", "peak_ncc", "margin", "overlap_px",
                    "inlier_ratio", "seam_error_px", "accepted",
                    "reason")}
                for pair in result["pairs"]
            ],
        }
        png = _encode_png(image, icc, provenance)
        entry = _produced(ctx, "stitched.png", png, "image/png", "output")
        produced.append(entry)
        data["output_artifact_id"] = "sha256:" + entry["sha256"]
    else:
        data["needs_review"] = True
        warnings.append("stitch_abstained:" + str(result["reason"]))

    if data["needs_review"]:
        if review_image is not None:
            overlay = review_image
            overlay_name = "stitch-review-scans.png"
            overlay_provenance = {
                "schema": "image_stitch.review_scans.v1",
                "reason": result["reason"],
                "failed_pair": result["failed_pair"],
                "order": result["order"],
                "review_width_px": int(overlay.shape[1]),
                "review_height_px": int(overlay.shape[0]),
            }
        else:
            overlay = stitcher.review_overlay(
                tiles, result["order"], result["failed_pair"])
            overlay_name = "stitch-review-overlay.png"
            overlay_provenance = {
                "schema": "image_stitch.review_overlay.v1",
                "reason": result["reason"],
                "failed_pair": result["failed_pair"],
                "order": result["order"],
            }
        overlay_png = _encode_png(overlay, None, overlay_provenance)
        entry = _produced(
            ctx, overlay_name, overlay_png, "image/png", "overlay")
        produced.append(entry)
        data["review_overlay_artifact_id"] = "sha256:" + entry["sha256"]

    if warnings:
        data["alignment_report"]["warnings"] = list(
            dict.fromkeys(warnings))[:64]
    return {"data": data, "produced_files": produced}
