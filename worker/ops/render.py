"""document_render op (U2.2): page/region rendering with hard caps.

Caps (plan U2.2 + Go render collector): at most 4 images, at most
2.4 MiB total raw bytes, DPI at most 300. The MediaBox pixel count
is pre-checked before pdfium allocates a bitmap, so a hostile page
box cannot force a giant allocation; output is then re-encoded
(PNG -> JPEG quality steps -> downscale steps) until it fits the
byte cap, and refused with ``resource_limit`` if it still does not.
Rendering is single-threaded pypdfium2. Signed documents are
allowed (reads; mutation-only refusal per plan Q-06/M-12);
encrypted/damaged documents fail closed via the shared core gate.
The pixel pre-check bounds the ACTUAL bitmap pdfium will allocate:
for a rotated page a region render still allocates the whole page
(crop happens in image space), so the region size must not be
used as the pre-check size there.
"""

from __future__ import annotations

import hashlib
import importlib.util
import io
import sys
from pathlib import Path
from typing import Any

OP_SPEC = {"tool": "document_render", "slot": "light"}


def _load_core() -> Any:
    cached = sys.modules.get("u22_read_core")
    if cached is not None:
        return cached
    spec = importlib.util.spec_from_file_location(
        "u22_read_core", Path(__file__).with_name("inspect.py")
    )
    module = importlib.util.module_from_spec(spec)
    sys.modules["u22_read_core"] = module
    spec.loader.exec_module(module)
    return module


core = _load_core()
OpError = core.OpError

MAX_IMAGES = 4
MAX_TOTAL_BYTES = 2_516_582  # 2.4 MiB, schema maximum
MAX_PIXELS_PER_PAGE = 40_000_000
MAX_PIXELS_TOTAL = 80_000_000


def _encode_png(image: Any, page: int) -> bytes:
    from PIL.PngImagePlugin import PngInfo

    info = PngInfo()
    # Page marker also guarantees distinct bytes (hence distinct
    # artifact ids) for identical blank pages; the Go collector
    # rejects duplicate render ids.
    info.add_text("Page", str(page))
    buf = io.BytesIO()
    image.save(buf, format="PNG", pnginfo=info, optimize=True)
    return buf.getvalue()


def _encode_jpeg(image: Any, page: int, quality: int) -> bytes:
    buf = io.BytesIO()
    image.convert("RGB").save(buf, format="JPEG", quality=quality)
    data = buf.getvalue()
    comment = f"page={page}".encode()
    segment = b"\xff\xfe" + (len(comment) + 2).to_bytes(2, "big") + comment
    return data[:2] + segment + data[2:]


def _fit_caps(images: list[tuple[int, Any]]) -> list[tuple[int, bytes, str]]:
    """Encode images so the total fits MAX_TOTAL_BYTES, or refuse."""
    encoded = [(page, _encode_png(img, page), "image/png")
               for page, img in images]
    if sum(len(data) for _p, data, _m in encoded) <= MAX_TOTAL_BYTES:
        return encoded
    for quality in (85, 70, 55, 40):
        encoded = [(page, _encode_jpeg(img, page, quality), "image/jpeg")
                   for page, img in images]
        if sum(len(data) for _p, data, _m in encoded) <= MAX_TOTAL_BYTES:
            return encoded
    from PIL import Image

    scaled = images
    for _step in range(6):
        next_scaled = []
        for page, img in scaled:
            width, height = img.size
            if width <= 64 or height <= 64:
                raise OpError(
                    "resource_limit",
                    "rendered images cannot fit the 2.4 MiB total cap",
                )
            next_scaled.append(
                (page, img.resize(
                    (max(1, int(width * 0.75)), max(1, int(height * 0.75))),
                    Image.LANCZOS,
                ))
            )
        scaled = next_scaled
        encoded = [(page, _encode_jpeg(img, page, 55), "image/jpeg")
                   for page, img in scaled]
        if sum(len(data) for _p, data, _m in encoded) <= MAX_TOTAL_BYTES:
            return encoded
    raise OpError(
        "resource_limit", "rendered images cannot fit the 2.4 MiB total cap"
    )


def _contact_sheet(images: list[tuple[int, Any]]) -> tuple[int, Any]:
    from PIL import Image

    if len(images) == 1:
        return images[0]
    cols = 2 if len(images) > 1 else 1
    rows = (len(images) + cols - 1) // cols
    cell_w = max(img.size[0] for _p, img in images)
    cell_h = max(img.size[1] for _p, img in images)
    # Bound the sheet itself before allocating.
    if cell_w * cols * cell_h * rows > MAX_PIXELS_PER_PAGE:
        scale = (MAX_PIXELS_PER_PAGE / (cell_w * cols * cell_h * rows)) ** 0.5
        cell_w = max(1, int(cell_w * scale))
        cell_h = max(1, int(cell_h * scale))
        images = [
            (page, img.resize((cell_w, cell_h), Image.LANCZOS))
            for page, img in images
        ]
    sheet = Image.new("RGB", (cell_w * cols, cell_h * rows), "white")
    for index, (_page, img) in enumerate(images):
        x = (index % cols) * cell_w
        y = (index // cols) * cell_h
        sheet.paste(img.convert("RGB"), (x, y))
    return (images[0][0], sheet)


def _render_pdf_pages(
    doc: Any, pages: list[int], dpi: int, region: Any, deadline: Any
) -> list[tuple[int, Any]]:
    scale = dpi / 72.0
    total_pixels = 0
    rendered: list[tuple[int, Any]] = []
    for page_no in pages:
        deadline.check()
        geom = doc.geometry[page_no - 1]
        if region is not None and geom.rotation == 0:
            # pdfium crop margins shrink the allocated bitmap to
            # the region itself.
            width_pt = float(region[2]) - float(region[0])
            height_pt = float(region[3]) - float(region[1])
        else:
            # No region, or a rotated page: the allocated bitmap
            # is the WHOLE page (region crop is in image space
            # after rendering), so pre-check the whole page.
            width_pt, height_pt = geom.width_pt, geom.height_pt
        if region is not None:
            region_w = float(region[2]) - float(region[0])
            region_h = float(region[3]) - float(region[1])
            if region_w <= 0 or region_h <= 0:
                raise OpError(
                    "validation_failed", "region is not a valid rect"
                )
        pixels = int(width_pt * scale) * int(height_pt * scale)
        if pixels > MAX_PIXELS_PER_PAGE or width_pt <= 0 or height_pt <= 0:
            raise OpError(
                "resource_limit",
                "page box at requested DPI exceeds the render pixel cap; "
                "lower dpi or render a region",
            )
        total_pixels += pixels
        if total_pixels > MAX_PIXELS_TOTAL:
            raise OpError(
                "resource_limit", "total render pixels exceed the cap"
            )
        pdfium_page = doc._pdfium[page_no - 1]
        try:
            crop = (0.0, 0.0, 0.0, 0.0)
            if region is not None:
                # Canonical top-left region -> pdfium crop margins
                # (left, bottom, right, top) in points, rotation 0
                # geometry; rotated pages render whole-page then
                # crop in image space below for correctness.
                if geom.rotation == 0:
                    crop = (
                        float(region[0]),
                        geom.height_pt - float(region[3]),
                        geom.width_pt - float(region[2]),
                        float(region[1]),
                    )
            bitmap = pdfium_page.render(scale=scale, crop=crop)
            image = bitmap.to_pil().convert("RGB")
            if region is not None and geom.rotation != 0:
                x0 = int(float(region[0]) * scale)
                y0 = int(float(region[1]) * scale)
                x1 = int(float(region[2]) * scale)
                y1 = int(float(region[3]) * scale)
                image = image.crop((
                    max(0, x0), max(0, y0),
                    min(image.size[0], x1), min(image.size[1], y1),
                ))
                if image.size[0] < 1 or image.size[1] < 1:
                    raise OpError(
                        "validation_failed", "region is outside the page"
                    )
            rendered.append((page_no, image))
        finally:
            pdfium_page.close()
    return rendered


def _render_image(
    doc: Any, pages: list[int], region: Any, deadline: Any
) -> list[tuple[int, Any]]:
    """Render image frames (frame = page), decode-capped pre-convert.

    The header size of each requested frame is checked against
    the decode cap BEFORE exif_transpose/convert allocates a
    bitmap; a JPEG draft decode is attempted first so a large
    photo can still render downscaled, and anything still above
    the cap after draft is refused with ``resource_limit``
    instead of being converted and thumbnailed after the fact.
    """
    from PIL import Image, ImageOps

    rendered: list[tuple[int, Any]] = []
    total_pixels = 0
    with Image.open(doc.blob.path) as img:
        for page_no in pages:
            deadline.check()
            img.seek(page_no - 1)
            width, height = img.size
            if width * height > core.MAX_DECODE_PIXELS and region is None:
                # Draft decode only without a region: region
                # coordinates are in full-size post-transpose
                # pixels, and cropping a draft-downscaled bitmap
                # at those coordinates returns the wrong rectangle
                # (or a clamped sliver) instead of refusing.
                try:
                    img.draft("RGB", (8000, 8000))
                except Exception:
                    pass
                width, height = img.size
            if width * height > core.MAX_DECODE_PIXELS:
                raise OpError(
                    "resource_limit",
                    "image frame exceeds the decode pixel cap; "
                    "refusing to convert it",
                )
            total_pixels += width * height
            if total_pixels > MAX_PIXELS_TOTAL:
                raise OpError(
                    "resource_limit", "total render pixels exceed the cap"
                )
            image = ImageOps.exif_transpose(img).convert("RGB")
            if region is not None:
                x0, y0, x1, y1 = (int(float(v)) for v in region)
                image = image.crop((
                    max(0, x0), max(0, y0),
                    min(image.size[0], x1), min(image.size[1], y1),
                ))
                if image.size[0] < 1 or image.size[1] < 1:
                    raise OpError(
                        "validation_failed", "region is outside the image"
                    )
            rendered.append((page_no, image))
    return rendered


def run(ctx: Any) -> dict[str, Any]:
    args = ctx.args or {}
    deadline = core.Deadline(ctx)
    dpi = int(args.get("dpi", 150))
    if not (72 <= dpi <= 300):
        raise OpError("validation_failed", "dpi must be 72..300")
    max_images = int(args.get("max_images", 4))
    if not (1 <= max_images <= MAX_IMAGES):
        raise OpError("validation_failed", "max_images must be 1..4")
    contact_sheet = bool(args.get("contact_sheet", False))

    with core.open_document(ctx, args.get("source"), args) as doc:
        doc.require_content_access(text_op=False)
        artifact_id = doc.blob.artifact_id
        region = args.get("region")
        if args.get("ref"):
            ref = core.decode_ref(args["ref"], artifact_id)
            # Structured bounds check: a ref naming a page/bbox
            # outside this document fails validation_failed here,
            # not an IndexError in the renderer.
            ref_page, ref_bbox = core.validate_ref_bounds(ref, doc)
            pages = [ref_page]
            if region is None:
                region = ref_bbox
        elif args.get("pages"):
            pages = core.parse_pages(args["pages"], doc.page_count)
        else:
            pages = list(range(1, min(doc.page_count, max_images) + 1))
        if region is not None:
            try:
                core._proto.validate_rect(region)
            except Exception:
                raise OpError(
                    "validation_failed", "region is not a valid rect"
                ) from None
            # Structured bounds validation for images too, against
            # post-EXIF-transpose geometry: an out-of-bounds image
            # region previously fell through to a silently clamped
            # crop instead of validation_failed.
            if doc.geometry:
                for page_no in pages:
                    region = core.validate_region_bounds(
                        region, doc.geometry[page_no - 1])
        if len(pages) > max_images and not contact_sheet:
            raise OpError(
                "resource_limit",
                f"requested {len(pages)} pages exceeds max_images "
                f"{max_images} (cap {MAX_IMAGES}); select fewer pages "
                "or use contact_sheet",
            )
        if contact_sheet and len(pages) > 16:
            raise OpError(
                "resource_limit", "contact_sheet is capped at 16 pages"
            )

        if doc.kind == "pdf":
            images = _render_pdf_pages(doc, pages, dpi, region, deadline)
        else:
            images = _render_image(doc, pages, region, deadline)
        if contact_sheet:
            images = [_contact_sheet(images)]
        encoded = _fit_caps(images)

        staging = Path(ctx.staging_dir)
        produced = []
        render_ids = []
        total_bytes = 0
        for index, (page, data, media_type) in enumerate(encoded, start=1):
            ext = "png" if media_type == "image/png" else "jpg"
            rel_path = f"render-{index}.{ext}"
            (staging / rel_path).write_bytes(data)
            digest = hashlib.sha256(data).hexdigest()
            produced.append({
                "rel_path": rel_path,
                "sha256": digest,
                "bytes": len(data),
                "media_type": media_type,
                "role": "contact_sheet" if contact_sheet else "render",
                "retention": "read_cache",
                "label": rel_path,
            })
            render_ids.append("sha256:" + digest)
            total_bytes += len(data)
        if len(set(render_ids)) != len(render_ids):
            raise OpError(
                "worker_crashed", "render produced duplicate image bytes"
            )
        return {
            "data": {
                "artifact_id": artifact_id,
                "rendered_count": len(render_ids),
                "total_image_bytes": total_bytes,
                "render_artifact_ids": render_ids,
            },
            "produced_files": produced,
        }
