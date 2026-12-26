"""image_process op (U3.1): batch image ops with per-item results.

Plan v3 invariants and how they land here:

- Single EXIF orient: every source is transposed exactly once into
  EXIF-normalized pixel space (the canonical coordinate system for
  crop/blur rects); derivatives are encoded from decoded pixels
  only, so no source EXIF/GPS/XMP bytes are copied. A requested
  ``keep_orientation`` therefore writes Orientation=1 (normal),
  never the original tag (which would double-rotate viewers).
- ICC preserved: a structurally valid source ICC profile (see
  ``engines.exiftool_pool.valid_icc_profile``) is re-embedded when
  ``preserve_icc`` (default true) and no ``strip_metadata`` op with
  ``keep_icc: false`` overrides it. Bogus profiles are dropped.
- Stay-open ExifTool (``engines.exiftool_pool``) is used when the
  binary is present to inventory source tag *names* (never values)
  into the manifest and to verify strip residue on produced files;
  it is closed in a ``finally`` before the child returns/recycles.
  The U2.1-owned worker image does not ship exiftool/libvips yet,
  so absence is recorded honestly in the manifest
  (``exiftool: "unavailable"``) and Pillow-native pixel-only
  encoding is the strip mechanism. HEIC sources fail per-item
  ``unsupported_format`` (no libheif decode pinned in the image);
  nothing here shells out to ImageMagick or fetches URLs.
- Batch semantics: sources are artifact-id only (host paths are
  normalized by Go before dispatch), symlink components refused,
  content hash verified before decode. Per-item failures
  (unsupported/corrupt/oversize) complete the job with
  ``failed_count`` and a structured per-item error; a batch where
  every item fails fails the job with the first item's error code.
- ``contact_sheet`` aggregates the whole batch into one sheet and
  must be the sole op; every included source's output item points
  at the same sheet artifact. ``phash`` records the hash of the
  image at its position in the op pipeline. ``optimize_for_llm``
  resizes at its position and its byte cap is enforced at final
  encode. Encode settings (convert/thumbnail/optimize format and
  quality) are last-wins; the default format preserves the source
  format (jpeg/png/webp/tiff, else png).

Only synthetic fixtures are used in tests.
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

OP_SPEC = {"tool": "image_process", "slot": "heavy"}

_HERE = Path(__file__).resolve().parent
_WORKER_DIR = _HERE.parent
for _p in (str(_WORKER_DIR), str(_WORKER_DIR.parent)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

try:
    from engines import exiftool_pool
except ImportError:  # package layout
    from worker.engines import exiftool_pool  # type: ignore[no-redef]

# OpError identity: prefer the supervisor child's __main__ class
# (scan.py pattern); a second import would degrade structured
# errors to worker_crashed.
import __main__ as _main_module

if hasattr(_main_module, "OpError") and hasattr(_main_module, "OpContext"):
    OpError = _main_module.OpError
else:
    try:
        from worker.supervisor import OpError
    except ImportError:
        from supervisor import OpError  # type: ignore[no-redef]

MAX_INPUT_BYTES = 256 << 20
MAX_SOURCES = 100
MAX_DECODE_PIXELS = 40_000_000
MAX_TOTAL_PIXELS = 400_000_000
MAX_OUTPUT_PIXELS = 100_000_000
MAX_OUTPUT_DIM = 30000
MAX_PRODUCED_BYTES = 512 << 20
PDF_DPI = 300

_ARTIFACT_RE = re.compile(r"\Asha256:[0-9a-f]{64}\Z")
_JOB_RE = re.compile(r"\Ajob_[A-Za-z0-9_-]{8,64}\Z")
_IDEMPOTENCY_RE = re.compile(r"\A[A-Za-z0-9._:-]{1,128}\Z")
_HEX_RE = re.compile(r"\A#[0-9A-Fa-f]{6}\Z")

_FORMAT_MEDIA = {
    "jpeg": "image/jpeg", "png": "image/png", "webp": "image/webp",
    "tiff": "image/tiff", "pdf": "application/pdf",
}
_FORMAT_EXT = {
    "jpeg": "jpg", "png": "png", "webp": "webp",
    "tiff": "tif", "pdf": "pdf",
}


def _fail(code: str, message: str, hint: str | None = None) -> None:
    raise OpError(code, message, hint=hint)


class _ItemError(Exception):
    def __init__(self, code: str, message: str,
                 hint: str | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.hint = hint

    def structured(self) -> dict[str, Any]:
        out: dict[str, Any] = {"error_code": self.code, "error": self.message}
        if self.hint:
            out["hint"] = self.hint
        return out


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


class _Source:
    def __init__(self, artifact_id: str, path: Path, size: int) -> None:
        self.artifact_id = artifact_id
        self.path = path
        self.size = size


def _resolve_source(ctx: Any, artifact_id: str) -> _Source:
    digest = artifact_id[len("sha256:"):]
    artifacts_dir = Path(ctx.artifacts_dir)
    path = artifacts_dir / "sha256" / digest[:2] / digest
    cursor = artifacts_dir
    for part in ("sha256", digest[:2], digest):
        cursor = cursor / part
        if cursor.is_symlink():
            raise _ItemError(
                "path_outside_roots", "artifact blob path is a symlink")
    try:
        st = path.stat()
    except OSError:
        raise _ItemError(
            "validation_failed", "artifact not found in docstore")
    if not path.is_file():
        raise _ItemError(
            "validation_failed", "artifact is not a regular file")
    if st.st_size > MAX_INPUT_BYTES:
        raise _ItemError(
            "resource_limit", "artifact exceeds the 256 MiB input cap")
    hasher = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            hasher.update(chunk)
    if hasher.hexdigest() != digest:
        raise _ItemError(
            "validation_failed",
            "artifact content does not match its artifact_id")
    return _Source(artifact_id, path, st.st_size)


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


# --- args validation ---------------------------------------------------
_OP_FIELDS: dict[str, dict[str, Any]] = {
    "convert": {"format": ("jpeg", "png", "webp", "tiff", "pdf"),
                "quality": (1, 100), "lossless": bool, "strip_alpha": bool},
    "resize": {"width": (1, 20000), "height": (1, 20000),
               "fit": ("contain", "cover", "fill", "inside", "outside"),
               "allow_upscale": bool},
    "crop": {"rect": "rect"},
    "rotate": {"angle": (-360, 360), "expand": bool, "background": "hex"},
    "thumbnail": {"max_edge": (16, 2048),
                  "format": ("jpeg", "png", "webp"), "quality": (1, 100)},
    "contact_sheet": {"columns": (1, 10), "thumb_max_edge": (64, 1024),
                      "padding_px": (0, 64), "include_labels": bool},
    "phash": {"algorithm": ("phash", "dhash", "ahash"),
              "hash_size": (8, 16)},
    "blur_region": {"rect": "rect", "radius": (1, 100),
                    "method": ("gaussian", "pixelate")},
    "strip_metadata": {"keep_icc": bool, "keep_orientation": bool},
    "optimize_for_llm": {"max_edge": (256, 4096),
                         "max_bytes": (16384, 2516582),
                         "format": ("jpeg", "webp", "png"),
                         "quality": (40, 95)},
}
_OP_REQUIRED = {
    "convert": ("format",), "crop": ("rect",), "rotate": ("angle",),
    "thumbnail": ("max_edge",), "blur_region": ("rect",),
}


def _validate_op(op: Any) -> dict[str, Any]:
    if not isinstance(op, dict) or not all(
            isinstance(k, str) for k in op):
        _fail("validation_failed", "each op must be an object")
    name = op.get("op")
    if name not in _OP_FIELDS:
        _fail("validation_failed", "unknown image op")
    fields = _OP_FIELDS[name]
    unknown = set(op) - {"op"} - set(fields)
    if unknown:
        _fail("validation_failed", f"unknown {name} op fields")
    for required in _OP_REQUIRED.get(name, ()):
        if required not in op:
            _fail("validation_failed", f"{name} op requires {required}")
    if name == "resize" and "width" not in op and "height" not in op:
        _fail("validation_failed", "resize op requires width or height")
    for key, value in op.items():
        if key == "op":
            continue
        rule = fields[key]
        if rule is bool:
            if not isinstance(value, bool):
                _fail("validation_failed", f"{name}.{key} must be boolean")
        elif rule == "rect":
            if not isinstance(value, list) or len(value) != 4 or any(
                    isinstance(v, bool) or not isinstance(v, (int, float))
                    or not math.isfinite(v) or v < 0 for v in value):
                _fail("validation_failed",
                      f"{name}.rect must be [x0,y0,x1,y1] finite >= 0")
            if not (value[0] < value[2] and value[1] < value[3]):
                _fail("validation_failed", f"{name}.rect is empty")
        elif rule == "hex":
            if not isinstance(value, str) or not _HEX_RE.match(value):
                _fail("validation_failed",
                      f"{name}.background must be #RRGGBB")
        elif isinstance(rule, tuple) and rule and isinstance(rule[0], str):
            if value not in rule:
                _fail("validation_failed", f"{name}.{key} is not allowed")
        elif isinstance(rule, tuple):
            lo, hi = rule
            if name == "phash" and key == "hash_size":
                if value not in (8, 16) or isinstance(value, bool):
                    _fail("validation_failed", "phash.hash_size must be 8 or 16")
            elif isinstance(value, bool) \
                    or not isinstance(value, (int, float)) \
                    or not math.isfinite(value) or not lo <= value <= hi:
                _fail("validation_failed",
                      f"{name}.{key} out of range {lo}..{hi}")
    return dict(op)


def _validate_args(args: Any) -> dict[str, Any]:
    if not isinstance(args, dict) or not all(
            isinstance(k, str) for k in args):
        _fail("validation_failed", "image_process arguments must be an object")
    allowed = {"sources", "ops", "preserve_icc", "idempotency_key",
               "wait_ms", "_ack"}
    if set(args) - allowed:
        _fail("validation_failed", "unknown image_process arguments")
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
    preserve_icc = args.get("preserve_icc", True)
    if not isinstance(preserve_icc, bool):
        _fail("validation_failed", "preserve_icc must be boolean")
    sources = args.get("sources")
    if not isinstance(sources, list) \
            or not 1 <= len(sources) <= MAX_SOURCES \
            or not all(isinstance(s, str) for s in sources):
        _fail("validation_failed", "sources must be 1..100 artifact ids")
    for source in sources:
        if not _ARTIFACT_RE.match(source):
            _fail(
                "validation_failed",
                "source must be an artifact_id (sha256:<64hex>); "
                "host paths are normalized by the host before dispatch",
            )
    raw_ops = args.get("ops")
    if not isinstance(raw_ops, list) or not 1 <= len(raw_ops) <= 32:
        _fail("validation_failed", "ops must be 1..32 operations")
    ops = [_validate_op(op) for op in raw_ops]
    if any(op["op"] == "contact_sheet" for op in ops) and len(ops) != 1:
        _fail(
            "validation_failed",
            "contact_sheet aggregates the batch and must be the sole op",
        )
    return {"sources": sources, "ops": ops, "preserve_icc": preserve_icc}


# --- image helpers ------------------------------------------------------
def _rect_pixels(rect: list, width: int, height: int,
                 warnings: list[str]) -> tuple[int, int, int, int]:
    x0, y0, x1, y1 = (int(round(float(v))) for v in rect)
    cx0, cy0 = max(0, min(x0, width)), max(0, min(y0, height))
    cx1, cy1 = max(0, min(x1, width)), max(0, min(y1, height))
    if (cx0, cy0, cx1, cy1) != (x0, y0, x1, y1):
        warnings.append("rect_clamped_to_image_bounds")
    if cx1 <= cx0 or cy1 <= cy0:
        raise _ItemError(
            "validation_failed", "rect does not intersect the image")
    return cx0, cy0, cx1, cy1


def _check_output_size(width: int, height: int) -> None:
    if width < 1 or height < 1 or width > MAX_OUTPUT_DIM \
            or height > MAX_OUTPUT_DIM \
            or width * height > MAX_OUTPUT_PIXELS:
        raise _ItemError(
            "resource_limit", "output image exceeds size caps")


def _resize(img: Any, op: dict[str, Any]) -> Any:
    from PIL import Image

    width, height = img.size
    target_w = int(op["width"]) if "width" in op else None
    target_h = int(op["height"]) if "height" in op else None
    fit = op.get("fit", "inside")
    allow_upscale = bool(op.get("allow_upscale", False))
    ratios = []
    if target_w:
        ratios.append(target_w / width)
    if target_h:
        ratios.append(target_h / height)
    if fit == "fill":
        new_w = target_w or width
        new_h = target_h or height
        if not allow_upscale:
            new_w, new_h = min(new_w, width), min(new_h, height)
        _check_output_size(new_w, new_h)
        return img.resize((new_w, new_h), Image.LANCZOS)
    scale = max(ratios) if fit in ("cover", "outside") else min(ratios)
    if not allow_upscale:
        scale = min(scale, 1.0)
    new_w = max(1, int(round(width * scale)))
    new_h = max(1, int(round(height * scale)))
    _check_output_size(new_w, new_h)
    resized = img.resize((new_w, new_h), Image.LANCZOS)
    if fit == "cover" and target_w and target_h:
        box_w, box_h = min(target_w, new_w), min(target_h, new_h)
        left = (new_w - box_w) // 2
        top = (new_h - box_h) // 2
        return resized.crop((left, top, left + box_w, top + box_h))
    if fit == "contain" and target_w and target_h:
        box_w = target_w if allow_upscale else min(target_w, width)
        box_h = target_h if allow_upscale else min(target_h, height)
        _check_output_size(box_w, box_h)
        background = (0, 0, 0, 0) if img.mode == "RGBA" else (255, 255, 255)
        canvas = Image.new(img.mode, (box_w, box_h), background)
        canvas.paste(resized, ((box_w - new_w) // 2, (box_h - new_h) // 2),
                     resized if img.mode == "RGBA" else None)
        return canvas
    return resized


def _phash(img: Any, algorithm: str, hash_size: int) -> str:
    import numpy as np
    from PIL import Image

    gray = img.convert("L")
    if algorithm == "ahash":
        small = np.asarray(
            gray.resize((hash_size, hash_size), Image.LANCZOS),
            dtype=np.float64)
        bits = small > small.mean()
    elif algorithm == "dhash":
        small = np.asarray(
            gray.resize((hash_size + 1, hash_size), Image.LANCZOS),
            dtype=np.float64)
        bits = small[:, 1:] > small[:, :-1]
    else:  # phash: DCT low-frequency block vs its median
        size = hash_size * 4
        small = np.asarray(
            gray.resize((size, size), Image.LANCZOS), dtype=np.float64)
        n = size
        k = np.arange(n)
        basis = np.cos((2 * k[:, None] + 1) * k[None, :] * math.pi / (2 * n))
        basis[:, 0] *= 1.0 / math.sqrt(2)
        dct = basis.T @ small @ basis
        block = dct[:hash_size, :hash_size]
        bits = block > np.median(block)
    value = 0
    for bit in bits.ravel():
        value = (value << 1) | int(bool(bit))
    return format(value, "0{}x".format(hash_size * hash_size // 4))


def _encode(img: Any, fmt: str, quality: int | None, lossless: bool,
            icc: bytes | None, strip_alpha: bool,
            keep_orientation: bool) -> bytes:
    from PIL import Image

    work = img
    if fmt == "pdf":
        return _encode_pdf(work, quality or 92, icc)
    if fmt == "jpeg" or strip_alpha:
        if work.mode in ("RGBA", "LA", "PA") or (
                work.mode == "P" and "transparency" in work.info):
            rgba = work.convert("RGBA")
            background = Image.new("RGB", rgba.size, (255, 255, 255))
            background.paste(rgba, mask=rgba.split()[3])
            work = background
        elif work.mode != "RGB":
            work = work.convert("RGB")
    kwargs: dict[str, Any] = {}
    if icc and fmt in ("jpeg", "png", "webp", "tiff"):
        kwargs["icc_profile"] = icc
    if keep_orientation and fmt in ("jpeg", "png", "webp", "tiff"):
        exif = Image.Exif()
        exif[274] = 1  # Orientation: normal (pixels already transposed)
        kwargs["exif"] = exif.tobytes()
    buf = io.BytesIO()
    if fmt == "jpeg":
        work.save(buf, format="JPEG", quality=quality or 92,
                  subsampling=1, **kwargs)
    elif fmt == "png":
        work.save(buf, format="PNG", optimize=True, **kwargs)
    elif fmt == "webp":
        if lossless:
            work.save(buf, format="WEBP", lossless=True, **kwargs)
        else:
            work.save(buf, format="WEBP", quality=quality or 92, **kwargs)
    elif fmt == "tiff":
        work.save(buf, format="TIFF", compression="tiff_lzw", **kwargs)
    else:  # pragma: no cover - validated upstream
        raise _ItemError("validation_failed", f"unsupported format {fmt}")
    return buf.getvalue()


def _encode_pdf(img: Any, quality: int, icc: bytes | None) -> bytes:
    """Single-page PDF; JPEG stream embedded without recompression."""
    import pikepdf
    from PIL import Image

    width, height = img.size
    jpeg = _encode(img, "jpeg", quality, False, icc, True, False)
    pdf = pikepdf.Pdf.new()
    stream = pdf.make_stream(jpeg)
    stream.Type = pikepdf.Name("/XObject")
    stream.Subtype = pikepdf.Name("/Image")
    stream.Width = width
    stream.Height = height
    stream.ColorSpace = pikepdf.Name("/DeviceRGB")
    stream.BitsPerComponent = 8
    stream.Filter = pikepdf.Name("/DCTDecode")
    page_w = width * 72.0 / PDF_DPI
    page_h = height * 72.0 / PDF_DPI
    page = pdf.add_blank_page(page_size=(page_w, page_h))
    page.Resources = pikepdf.Dictionary(
        XObject=pikepdf.Dictionary(Im0=stream))
    page.Contents = pdf.make_stream(
        ("q %.4f 0 0 %.4f 0 0 cm /Im0 Do Q" % (page_w, page_h))
        .encode("ascii"))
    pdf.docinfo["/Title"] = "image_process"
    pdf.docinfo["/Creator"] = "remote-mcp image_process (U3.1)"
    pdf.docinfo["/Producer"] = "remote-mcp image_process (U3.1)"
    pdf.docinfo["/CreationDate"] = "D:19700101000000Z"
    pdf.docinfo["/ModDate"] = "D:19700101000000Z"
    buf = io.BytesIO()
    pdf.save(buf, deterministic_id=True, compress_streams=True)
    pdf.close()
    return buf.getvalue()


def _produced(ctx: Any, name: str, data: bytes, media_type: str,
              role: str) -> dict[str, Any]:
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
        "retention": "derivative",
        "label": name,
    }


# --- per-source pipeline -------------------------------------------------
def _decode(ctx: Any, artifact_id: str) -> dict[str, Any]:
    """Resolve + decode one source to EXIF-normalized pixels."""
    from PIL import Image, ImageOps

    blob = _resolve_source(ctx, artifact_id)
    kind = _sniff(blob.path)
    if kind == "pdf":
        raise _ItemError(
            "unsupported_format", "image_process takes images, not PDFs",
            hint="render PDF pages first, then process the images")
    if kind == "image/heic":
        raise _ItemError(
            "unsupported_format",
            "HEIC decoding is not pinned in the worker image",
            hint="convert to JPEG/PNG before upload")
    if not kind.startswith("image/"):
        raise _ItemError(
            "unsupported_format", "source is not a supported image")
    Image.MAX_IMAGE_PIXELS = 200_000_000
    try:
        pil = Image.open(blob.path)
    except Exception:
        raise _ItemError(
            "validation_failed", "source image could not be decoded")
    with pil:
        frames = int(getattr(pil, "n_frames", 1) or 1)
        width, height = pil.size
        if width < 1 or height < 1:
            raise _ItemError("validation_failed", "source image is empty")
        if width * height > MAX_DECODE_PIXELS:
            raise _ItemError(
                "resource_limit", "image exceeds the decode pixel cap")
        icc = exiftool_pool.valid_icc_profile(pil.info.get("icc_profile"))
        orientation = None
        try:
            orientation = pil.getexif().get(274)
        except Exception:
            orientation = None
        try:
            pil.seek(0)
            img = ImageOps.exif_transpose(pil)
            img.load()
        except Exception:
            raise _ItemError(
                "validation_failed", "source image could not be decoded")
        # Detach from the file; normalize mode, preserving alpha.
        if img.mode in ("RGBA", "LA", "PA") or (
                img.mode == "P" and "transparency" in img.info):
            img = img.convert("RGBA")
        elif img.mode.startswith("I;16") or img.mode == "I":
            import numpy as np

            arr = np.asarray(img).astype(np.uint32)
            arr = np.clip(arr >> 8, 0, 255).astype(np.uint8)
            img = Image.fromarray(arr).convert("RGB")
        elif img.mode != "RGB":
            img = img.convert("RGB")
        img = img.copy()
        # Pillow carries icc_profile/exif in .info through copy and
        # resize, and encoders re-embed them implicitly; clear it so
        # ICC/exif only ever reach an output via explicit kwargs.
        img.info = {}
    warnings = []
    if frames > 1:
        warnings.append("multi_frame_source_first_frame_only")
    return {
        "image": img, "media_type": kind, "icc": icc,
        "orientation": orientation if isinstance(orientation, int) else None,
        "frames": frames, "warnings": warnings,
        "source_width": width, "source_height": height,
        "path": blob.path,
    }


def _apply_ops(decoded: dict[str, Any], ops: list[dict[str, Any]],
               preserve_icc: bool, deadline: _Deadline) -> dict[str, Any]:
    from PIL import Image, ImageDraw, ImageFilter

    img = decoded["image"]
    warnings = list(decoded["warnings"])
    fmt = {"image/jpeg": "jpeg", "image/png": "png",
           "image/webp": "webp", "image/tiff": "tiff"}.get(
               decoded["media_type"], "png")
    quality: int | None = None
    lossless = False
    strip_alpha = False
    keep_icc = preserve_icc
    keep_orientation = False
    phash_value: str | None = None
    byte_cap: int | None = None

    for op in ops:
        deadline.check()
        name = op["op"]
        if name == "convert":
            fmt = op["format"]
            if "quality" in op:
                quality = int(op["quality"])
            lossless = bool(op.get("lossless", lossless))
            strip_alpha = bool(op.get("strip_alpha", strip_alpha))
        elif name == "resize":
            img = _resize(img, op)
        elif name == "crop":
            rect = _rect_pixels(op["rect"], img.size[0], img.size[1],
                                 warnings)
            img = img.crop(rect)
        elif name == "rotate":
            background = op.get("background", "#FFFFFF")
            fill = tuple(int(background[i:i + 2], 16) for i in (1, 3, 5))
            if img.mode == "RGBA":
                fill = fill + (255,)
            img = img.rotate(
                float(op["angle"]),
                expand=bool(op.get("expand", True)),
                resample=Image.BICUBIC, fillcolor=fill)
            _check_output_size(img.size[0], img.size[1])
        elif name == "thumbnail":
            img = _resize(img, {"width": int(op["max_edge"]),
                                "height": int(op["max_edge"]),
                                "fit": "inside", "allow_upscale": False})
            fmt = op.get("format", "jpeg")
            quality = int(op.get("quality", 85))
        elif name == "phash":
            phash_value = _phash(
                img, op.get("algorithm", "phash"),
                int(op.get("hash_size", 8)))
        elif name == "blur_region":
            rect = _rect_pixels(op["rect"], img.size[0], img.size[1],
                                 warnings)
            region = img.crop(rect)
            radius = float(op.get("radius", 12))
            if op.get("method", "gaussian") == "pixelate":
                block = max(2, int(round(radius)))
                small = region.resize(
                    (max(1, region.size[0] // block),
                     max(1, region.size[1] // block)),
                    Image.BOX)
                region = small.resize(region.size, Image.NEAREST)
            else:
                region = region.filter(
                    ImageFilter.GaussianBlur(radius=radius))
            img = img.copy()
            img.paste(region, rect[:2])
        elif name == "strip_metadata":
            if not bool(op.get("keep_icc", True)):
                keep_icc = False
            keep_orientation = bool(op.get("keep_orientation", False))
        elif name == "optimize_for_llm":
            max_edge = int(op.get("max_edge", 1568))
            img = _resize(img, {"width": max_edge, "height": max_edge,
                                "fit": "inside", "allow_upscale": False})
            fmt = op.get("format", "jpeg")
            quality = int(op.get("quality", 82))
            byte_cap = int(op.get("max_bytes", 524288))
        else:  # pragma: no cover - validated upstream
            raise _ItemError("validation_failed", f"unknown op {name}")

    icc = decoded["icc"] if keep_icc else None
    data = _encode(img, fmt, quality, lossless, icc, strip_alpha,
                   keep_orientation)
    out_width, out_height = img.size
    if byte_cap is not None and len(data) > byte_cap:
        data, out_width, out_height = _fit_byte_cap(
            img, fmt, quality or 82, lossless, icc, strip_alpha,
            keep_orientation, byte_cap, deadline)
        if (out_width, out_height) != img.size:
            warnings.append("optimize_byte_cap_shrunk_dimensions")
    return {
        "data": data, "format": fmt, "media_type": _FORMAT_MEDIA[fmt],
        "width": out_width, "height": out_height,
        "phash": phash_value, "warnings": warnings,
        "icc_preserved": bool(icc) and fmt != "pdf",
    }


def _fit_byte_cap(img: Any, fmt: str, quality: int, lossless: bool,
                  icc: bytes | None, strip_alpha: bool,
                  keep_orientation: bool, byte_cap: int,
                  deadline: _Deadline) -> tuple[bytes, int, int]:
    """Shrink quality, then dimensions, until the encode fits.

    Every encode setting from the pipeline (ICC, strip_alpha,
    keep_orientation, lossless) is preserved on every retry -- the
    byte cap must not silently drop the Orientation=1 tag or
    reintroduce alpha. Returns (data, width, height) of the encode
    that actually fits, so callers report true dimensions.
    Dimension shrinking has no 256 px floor: it continues (with a
    byte-ratio-scaled step) until the cap fits or the image is 1x1.
    """
    from PIL import Image

    work = img
    q = quality
    while True:
        deadline.check()
        data = _encode(work, fmt, q, lossless, icc, strip_alpha,
                       keep_orientation)
        if len(data) <= byte_cap:
            return data, work.size[0], work.size[1]
        if fmt in ("jpeg", "webp") and not lossless and q > 40:
            q = max(40, q - 10)
            continue
        if work.size == (1, 1):
            raise _ItemError(
                "resource_limit",
                "cannot fit image within optimize_for_llm max_bytes")
        # Scale by the byte overage (bytes ~ area for noisy
        # content), clamped so each step makes real progress
        # without overshooting into a needlessly tiny image.
        ratio = math.sqrt(byte_cap / len(data))
        factor = max(0.5, min(0.85, ratio))
        new_w = max(1, int(work.size[0] * factor))
        new_h = max(1, int(work.size[1] * factor))
        if (new_w, new_h) == work.size:
            new_w = max(1, work.size[0] - 1)
            new_h = max(1, work.size[1] - 1)
        work = work.resize((new_w, new_h), Image.LANCZOS)


def _contact_sheet(decoded_items: list[tuple[int, dict[str, Any]]],
                   op: dict[str, Any]) -> tuple[bytes, int, int]:
    from PIL import Image, ImageDraw, ImageFont

    columns = int(op.get("columns", 4))
    thumb = int(op.get("thumb_max_edge", 320))
    padding = int(op.get("padding_px", 8))
    labels = bool(op.get("include_labels", True))
    label_h = 18 if labels else 0
    rows = math.ceil(len(decoded_items) / columns)
    cell_w, cell_h = thumb, thumb + label_h
    sheet_w = columns * cell_w + padding * (columns + 1)
    sheet_h = rows * cell_h + padding * (rows + 1)
    _check_output_size(sheet_w, sheet_h)
    sheet = Image.new("RGB", (sheet_w, sheet_h), (255, 255, 255))
    draw = ImageDraw.Draw(sheet)
    font = ImageFont.load_default()
    for pos, (source_index, decoded) in enumerate(decoded_items):
        row, col = divmod(pos, columns)
        x = padding + col * (cell_w + padding)
        y = padding + row * (cell_h + padding)
        tile = _resize(decoded["image"].convert("RGB"),
                       {"width": thumb, "height": thumb, "fit": "inside",
                        "allow_upscale": False})
        sheet.paste(tile, (x + (cell_w - tile.size[0]) // 2,
                           y + (thumb - tile.size[1]) // 2))
        draw.rectangle([x, y, x + cell_w - 1, y + thumb - 1],
                       outline=(160, 160, 160))
        if labels:
            draw.text((x + 4, y + thumb + 3), f"#{source_index}",
                      fill=(0, 0, 0), font=font)
    buf = io.BytesIO()
    sheet.save(buf, format="PNG", optimize=True)
    return buf.getvalue(), sheet_w, sheet_h


def run(ctx: Any) -> dict[str, Any]:
    args = _validate_args(ctx.args or {})
    deadline = _Deadline(ctx)
    job_id = _job_id(ctx)
    sources, ops = args["sources"], args["ops"]
    contact = ops[0] if ops[0]["op"] == "contact_sheet" else None
    strip_requested = any(op["op"] == "strip_metadata" for op in ops)

    pool = exiftool_pool.ExifToolPool()
    exiftool_available = pool.available()
    outputs: list[dict[str, Any]] = []
    manifest_items: list[dict[str, Any]] = []
    produced: list[dict[str, Any]] = []
    produced_bytes = 0
    total_pixels = 0
    sheet_items: list[tuple[int, dict[str, Any]]] = []
    sheet_pending: list[int] = []  # output positions awaiting the sheet

    try:
        for index, artifact_id in enumerate(sources):
            deadline.check()
            if hasattr(ctx, "progress"):
                ctx.progress(index, len(sources), "image_process")
            item: dict[str, Any] = {
                "source_index": index,
                "source_artifact_id": artifact_id,
                "ok": False,
            }
            manifest_item: dict[str, Any] = {
                "source_index": index,
                "source_artifact_id": artifact_id,
                "ok": False,
            }
            produced_name: str | None = None
            entry_appended = False
            try:
                decoded = _decode(ctx, artifact_id)
                total_pixels += decoded["image"].size[0] \
                    * decoded["image"].size[1]
                if total_pixels > MAX_TOTAL_PIXELS:
                    raise _ItemError(
                        "resource_limit",
                        "batch decoded pixels exceed cap")
                manifest_item["source"] = {
                    "media_type": decoded["media_type"],
                    "width_px": decoded["source_width"],
                    "height_px": decoded["source_height"],
                    "orientation": decoded["orientation"],
                    "icc_present": decoded["icc"] is not None,
                    "frames": decoded["frames"],
                }
                if pool.available():
                    try:
                        manifest_item["source"]["metadata_tags"] = \
                            pool.tag_names(decoded["path"])
                    except exiftool_pool.ExifToolError:
                        manifest_item["source"]["metadata_tags"] = None
                if contact is not None:
                    thumb = int(contact.get("thumb_max_edge", 320))
                    tile = _resize(
                        decoded["image"],
                        {"width": thumb, "height": thumb,
                         "fit": "inside", "allow_upscale": False})
                    if tile.mode == "RGBA":
                        from PIL import Image as _Image
                        bg = _Image.new("RGB", tile.size, (255, 255, 255))
                        bg.paste(tile, mask=tile.split()[3])
                        tile = bg
                    decoded = {**decoded, "image": tile}
                    sheet_items.append((index, decoded))
                    sheet_pending.append(len(outputs))
                    item["ok"] = True
                    manifest_item["ok"] = True
                    manifest_item["warnings"] = decoded["warnings"]
                else:
                    result = _apply_ops(
                        decoded, ops, args["preserve_icc"], deadline)
                    data = result["data"]
                    if produced_bytes + len(data) > MAX_PRODUCED_BYTES:
                        raise _ItemError(
                            "resource_limit",
                            "batch produced bytes exceed cap")
                    name = "image-{:03d}.{}".format(
                        index, _FORMAT_EXT[result["format"]])
                    produced_name = name
                    entry = _produced(
                        ctx, name, data, result["media_type"], "output")
                    if strip_requested:
                        # Per-item residue verification: a residue
                        # hit, or ExifTool itself failing, fails
                        # this item only (its produced file is
                        # removed below), never the whole batch.
                        if not pool.available():
                            manifest_item["strip_residue_check"] = \
                                "unavailable"
                        else:
                            try:
                                residue = pool.sensitive_residue(
                                    Path(ctx.staging_dir) / name)
                            except exiftool_pool.ExifToolError:
                                manifest_item["strip_residue_check"] = \
                                    "error"
                                raise _ItemError(
                                    "validation_failed",
                                    "strip_metadata residue check "
                                    "could not be completed")
                            if residue:
                                manifest_item["strip_residue_check"] = \
                                    "failed"
                                manifest_item["strip_residue_tags"] = \
                                    residue[:8]
                                raise _ItemError(
                                    "validation_failed",
                                    "strip_metadata residue check "
                                    "failed: " + ",".join(residue[:8]))
                            manifest_item["strip_residue_check"] = \
                                "passed"
                    produced.append(entry)
                    entry_appended = True
                    produced_bytes += len(data)
                    item.update({
                        "ok": True,
                        "output_artifact_id": "sha256:" + entry["sha256"],
                        "media_type": result["media_type"],
                        "width_px": result["width"],
                        "height_px": result["height"],
                        "bytes": len(data),
                    })
                    if result["phash"]:
                        item["phash"] = result["phash"]
                    manifest_item.update({
                        "ok": True,
                        "output_artifact_id": item["output_artifact_id"],
                        "media_type": result["media_type"],
                        "width_px": result["width"],
                        "height_px": result["height"],
                        "bytes": len(data),
                        "icc_preserved": result["icc_preserved"],
                        "warnings": result["warnings"],
                    })
                    if result["phash"]:
                        manifest_item["phash"] = result["phash"]
            except _ItemError as exc:
                item["error"] = exc.structured()
                manifest_item["error"] = exc.structured()
                if produced_name is not None and not entry_appended:
                    # A failed item ships nothing: remove its staged
                    # file (e.g. strip residue) so no orphan output
                    # can be ingested for a failed source.
                    try:
                        (Path(ctx.staging_dir)
                         / produced_name).unlink(missing_ok=True)
                    except OSError:
                        pass
            outputs.append(item)
            manifest_items.append(manifest_item)

        if contact is not None and sheet_items:
            deadline.check()
            data, sheet_w, sheet_h = _contact_sheet(sheet_items, contact)
            if produced_bytes + len(data) > MAX_PRODUCED_BYTES:
                _fail("resource_limit", "batch produced bytes exceed cap")
            entry = _produced(ctx, "contact-sheet.png", data,
                              "image/png", "contact_sheet")
            produced.append(entry)
            produced_bytes += len(data)
            sheet_id = "sha256:" + entry["sha256"]
            for pos in sheet_pending:
                outputs[pos].update({
                    "output_artifact_id": sheet_id,
                    "media_type": "image/png",
                    "width_px": sheet_w,
                    "height_px": sheet_h,
                    "bytes": len(data),
                })
                manifest_items[pos].update({
                    "output_artifact_id": sheet_id,
                    "media_type": "image/png",
                    "width_px": sheet_w,
                    "height_px": sheet_h,
                    "bytes": len(data),
                })
    finally:
        # Stay-open ExifTool closed before recycle, always.
        pool.close()

    processed = sum(1 for o in outputs if o["ok"])
    failed = len(outputs) - processed
    if processed == 0:
        first = outputs[0]["error"]
        _fail(first["error_code"],
              "all {} image_process sources failed; first: {}".format(
                  len(outputs), first["error"]),
              hint=first.get("hint"))

    manifest = {
        "schema": "image_process.manifest.v1",
        "ops": ops,
        "preserve_icc": args["preserve_icc"],
        "exiftool": "available" if exiftool_available else "unavailable",
        "processed_count": processed,
        "failed_count": failed,
        "items": manifest_items,
    }
    manifest_data = json.dumps(
        manifest, sort_keys=True, separators=(",", ":")).encode("utf-8")
    manifest_entry = _produced(
        ctx, "image-process-manifest.json", manifest_data,
        "application/json", "manifest")
    produced.append(manifest_entry)

    # Dedupe identical produced content (Go manifest refs are unique
    # by artifact id; first role wins). Outputs may share an id.
    seen: set[str] = set()
    deduped = []
    for entry in produced:
        if entry["sha256"] in seen:
            continue
        seen.add(entry["sha256"])
        deduped.append(entry)

    return {
        "data": {
            "job_id": job_id,
            "state": "completed",
            "processed_count": processed,
            "failed_count": failed,
            "outputs": outputs,
            "manifest_artifact_id": "sha256:" + manifest_entry["sha256"],
        },
        "produced_files": deduped,
    }
