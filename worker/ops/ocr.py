"""document_ocr op (U2.4): RapidOCR primary, Tesseract opt-in, PDF/A.

Pipeline: resolve the source artifact (artifact-id only, symlink
refusal, SHA-256 verify) -> OCRmyPDF Ghostscript-free
(``--pdfa-backend internal``, ``--rasterizer pypdfium``, ``--jobs 1``,
TMPDIR in the job tmp dir) with either our pinned RapidOCR plugin
(PP-OCRv6-small + PP-OCRv4 cls, locked params; medium only on
explicit request) or, only on explicit ``engine: "tesseract"`` /
vertical-Japanese request, OCRmyPDF's builtin Tesseract engine ->
advisory ``pikepdf.pdfa.check`` verdict (``claim_unverified`` until
U2.0c; never a verified PDF/A-2b pass claim, ``not_checked`` never
promoted to ``pass``) -> arithmetic-validated receipt KV with
mandatory review routing (``wrong_confident == 0``;
``en_kv_always_review: true`` locked until U2.0c) -> sidecars with
card digits masked.

Tesseract is default OFF under ``engine: "auto"``. The frozen input
schema has no ``cross_check`` field; cross-check lives in
``worker/engines/ocr_tesseract.cross_check`` for U2.0c/U2.6 and never
overwrites RapidOCR totals/dates. Vertical Japanese is requested via
the ``jpn-vert`` language token (schema-valid LanguageCode).

Passwords arrive only via ``ctx.secrets`` keyed by ``password_ref``
(C-A2: never argv, files, results, or logs). Encrypted sources are
decrypted to a 0600 copy inside the job tmp dir for OCRmyPDF; signed
documents fail closed (OCR would invalidate the signature).
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import re
import shutil
import sys
import time
import unicodedata
import zlib
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape as _xml_escape

OP_SPEC = {"tool": "document_ocr", "slot": "heavy"}

_HERE = Path(__file__).resolve().parent
_WORKER_DIR = _HERE.parent
for _p in (str(_WORKER_DIR), str(_WORKER_DIR.parent)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

try:
    from engines import ocr_rapid, ocr_tesseract, pdfa, receipt_kv
except ImportError:  # package layout
    from worker.engines import (  # type: ignore[no-redef]
        ocr_rapid,
        ocr_tesseract,
        pdfa,
        receipt_kv,
    )


def _op_error(code: str, message: str, hint: str | None = None) -> Exception:
    try:
        from supervisor import OpError
    except Exception:
        try:
            from worker.supervisor import OpError  # type: ignore[no-redef]
        except Exception:

            class OpError(Exception):  # type: ignore[no-redef]
                def __init__(self, error_code, message, hint=None):
                    super().__init__(message)
                    self.error_code = error_code
                    self.message = message
                    self.hint = hint

    return OpError(code, message, hint=hint)


def _fail(code: str, message: str, hint: str | None = None):
    raise _op_error(code, message, hint)


_ARTIFACT_RE = re.compile(r"\Asha256:([0-9a-f]{64})\Z")
_JOB_RE = re.compile(r"\Ajob_[A-Za-z0-9_-]{8,64}\Z")
_MAX_INPUT_BYTES = 256 * 1024 * 1024
_MAX_PAGES = 200
_MAX_IMAGE_PIXELS = 60_000_000
# M3 page geometry caps, checked before any rasterization
# (OCRmyPDF force_ocr / tesseract render / rebuild). Round 2: the
# cap is computed on the RAW mediabox at the maximum raster DPI
# any path uses (OCRmyPDF force-OCR rasterizes at 400 dpi), and
# UserUnit can only grow the capped size, never shrink it -- a
# 4000pt page with UserUnit 0.1 still rasterizes from its raw
# mediabox, so it is refused. Embedded image XObjects are capped
# by pixel count too. Our own renders run at 300 dpi, below the
# cap scale, so a page admitted by the cap renders within it.
_MAX_PAGE_DIM_PT = 5000.0
_MAX_RENDER_PIXELS = 60_000_000
_MAX_RASTER_DPI = 400.0
_CAP_SCALE = _MAX_RASTER_DPI / 72.0
_RENDER_SCALE = 300.0 / 72.0
_ENGINES = ("auto", "rapidocr_small", "rapidocr_medium", "tesseract")
_MODES = ("skip_text", "redo_ocr", "force_ocr")
_SIDECARS = ("txt", "json", "hocr", "alto", "tsv")


def _job_id(ctx: Any) -> str:
    name = Path(ctx.staging_dir).parent.name
    if _JOB_RE.match(name):
        return name
    _fail("worker_crashed", "job id unavailable from staging layout")


def _resolve_artifact(ctx: Any, source: Any) -> bytes:
    """Artifact-id only; symlink refusal; SHA-256 verify; size cap."""
    if not isinstance(source, str):
        _fail("validation_failed", "source must be an artifact id")
    m = _ARTIFACT_RE.match(source)
    if not m:
        _fail(
            "path_outside_roots",
            "source is not an artifact id; host paths are not accepted "
            "by the worker",
        )
    digest = m.group(1)
    base = Path(ctx.artifacts_dir)
    path = base / "sha256" / digest[:2] / digest
    cursor = base
    for part in ("sha256", digest[:2], digest):
        cursor = cursor / part
        if cursor.is_symlink():
            _fail("path_outside_roots", "source artifact path is symlinked")
    if not path.is_file():
        _fail("validation_failed", "source artifact not found")
    size = path.stat().st_size
    if size > _MAX_INPUT_BYTES:
        _fail("resource_limit", "source artifact exceeds size cap")
    hasher = hashlib.sha256()
    chunks: list[bytes] = []
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            hasher.update(chunk)
            chunks.append(chunk)
    if hasher.hexdigest() != digest:
        _fail("validation_failed", "source artifact hash mismatch")
    return b"".join(chunks)


def _sniff(data: bytes) -> str:
    if data.startswith(b"%PDF-"):
        return "pdf"
    if data.startswith(b"\xff\xd8\xff"):
        return "image"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image"
    if data[:4] in (b"II*\x00", b"MM\x00*"):
        return "image"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "image"
    if data[:6] in (b"GIF87a", b"GIF89a"):
        return "image"
    if data.startswith(b"BM"):
        return "image"
    return "unknown"


def _password(ctx: Any, args: dict[str, Any]) -> str | None:
    ref = args.get("password_ref")
    if ref is None:
        return None
    secrets = getattr(ctx, "secrets", None) or {}
    if ref not in secrets:
        _fail(
            "password_required",
            "password for the referenced password_ref was not delivered",
            hint="provide_password_ref",
        )
    return secrets[ref]


def _prepare_pdf(
    ctx: Any, data: bytes, password: str | None
) -> tuple[bytes, int, bool]:
    """Validate PDF, refuse signed, decrypt to bytes if needed.

    Returns (pdf_bytes_for_ocrmypdf, page_count, was_encrypted).
    """
    try:
        import pikepdf
    except ImportError:
        _fail("missing_dependency", "pikepdf is not installed")
    try:
        pdf = pikepdf.open(io.BytesIO(data), password=password or "")
    except pikepdf.PasswordError:
        if password:
            _fail("password_wrong", "supplied password does not open the document")
        _fail(
            "password_required",
            "document is encrypted; a password_ref is required",
            hint="provide_password_ref",
        )
    except Exception:
        _fail("unsupported_format", "source is not a readable PDF")
    with pdf:
        page_count = len(pdf.pages)
        if page_count == 0:
            _fail("unsupported_format", "PDF has no pages")
        if page_count > _MAX_PAGES:
            _fail("resource_limit", "PDF exceeds page cap")
        _check_page_geometry(pdf)
        if _is_signed(pdf):
            _fail(
                "signed_form_protected",
                "document is signed; OCR would invalidate the signature",
            )
        encrypted = bool(pdf.is_encrypted)
        if encrypted:
            buf = io.BytesIO()
            pdf.save(buf)
            return buf.getvalue(), page_count, True
        return data, page_count, False


def _check_page_geometry(pdf: Any) -> None:
    """M3: raw mediabox dimension + raster-pixel caps per page,
    plus embedded image XObject pixel caps."""
    for page in pdf.pages:
        try:
            box = page.mediabox
            raw_width = abs(float(box[2]) - float(box[0]))
            raw_height = abs(float(box[3]) - float(box[1]))
            # A CropBox larger than the MediaBox rasterizes larger.
            crop = page.cropbox
            raw_width = max(
                raw_width, abs(float(crop[2]) - float(crop[0]))
            )
            raw_height = max(
                raw_height, abs(float(crop[3]) - float(crop[1]))
            )
            user_unit = float(page.get("/UserUnit", 1) or 1)
        except Exception:
            _fail("unsupported_format", "PDF page geometry is unreadable")
        if not (0 < user_unit <= 100):
            _fail("resource_limit", "PDF page UserUnit out of range")
        if raw_width <= 0 or raw_height <= 0:
            _fail("unsupported_format", "PDF page geometry is empty")
        # UserUnit cannot shrink the raster cap: cap on
        # raw * max(1, UserUnit) at the max raster DPI (400).
        scale = max(1.0, user_unit)
        width = raw_width * scale
        height = raw_height * scale
        if width > _MAX_PAGE_DIM_PT or height > _MAX_PAGE_DIM_PT:
            _fail("resource_limit", "PDF page dimension exceeds cap")
        pixels = (width * _CAP_SCALE) * (height * _CAP_SCALE)
        if pixels > _MAX_RENDER_PIXELS:
            _fail("resource_limit", "PDF page rendered pixels exceed cap")
    _check_image_xobjects(pdf)


def _check_image_xobjects(pdf: Any) -> None:
    """M3: every embedded image XObject (page image, annotation
    appearance, form XObject, SMask -- all are indirect streams in
    ``pdf.objects``) is pixel-capped before any decoder runs."""
    import pikepdf

    for obj in pdf.objects:
        if not isinstance(obj, pikepdf.Stream):
            continue
        if str(obj.get("/Subtype")) != "/Image":
            continue
        try:
            width = int(obj.get("/Width"))
            height = int(obj.get("/Height"))
        except Exception:
            _fail(
                "unsupported_format",
                "embedded image dimensions are unreadable",
            )
        if width <= 0 or height <= 0:
            _fail(
                "unsupported_format",
                "embedded image dimensions are empty",
            )
        if width * height > _MAX_RENDER_PIXELS:
            _fail(
                "resource_limit",
                "embedded image pixels exceed cap",
            )


def _check_pdf_bytes_geometry(data: bytes) -> None:
    """Geometry caps for a derivative/input byte string; unreadable
    geometry fails closed as resource_limit (never rasterize a
    page whose size cannot be proven within cap)."""
    try:
        import pikepdf

        with pikepdf.open(io.BytesIO(data)) as pdf:
            _check_page_geometry(pdf)
    except Exception as exc:
        if getattr(exc, "error_code", None):
            raise
        _fail("resource_limit", "PDF page geometry exceeds cap")


def _signed_malformed():
    _fail(
        "signed_form_protected",
        "document signature structure is malformed; refusing OCR "
        "(fail closed)",
    )


def _is_signed(pdf: Any) -> bool:
    """B3: signed detection fails closed.

    Recursive AcroForm field walk with inherited /FT and /V (nested
    Kids signature fields), page annotation widgets with /Parent
    inheritance, /Perms DocMDP/UR3, SigFlags, and any signature
    dictionary carrying /ByteRange anywhere in the file. Malformed
    signature structures (e.g. non-integer SigFlags, non-dict
    fields, cycles) raise signed_form_protected instead of being
    treated as unsigned.
    """
    import pikepdf

    def is_dict(obj: Any) -> bool:
        return isinstance(obj, pikepdf.Dictionary)

    def sig_value_signed(value: Any) -> bool:
        # Non-dict values are ordinary field values (text fields);
        # only a signature dictionary proves signing. A /Sig field
        # with a non-dict value is handled by the caller.
        if value is None or not is_dict(value):
            return False
        return (
            "/ByteRange" in value
            or "/Contents" in value
            or str(value.get("/Type")) == "/Sig"
        )

    try:
        root = pdf.Root
        if not is_dict(root):
            _signed_malformed()
        perms = root.get("/Perms")
        if perms is not None:
            if not is_dict(perms):
                _signed_malformed()
            if "/DocMDP" in perms or "/UR3" in perms:
                return True
        acro = root.get("/AcroForm")
        if acro is not None:
            if not is_dict(acro):
                _signed_malformed()
            sig_flags = acro.get("/SigFlags")
            if sig_flags is not None:
                # bool is not a valid SigFlags either.
                if isinstance(sig_flags, bool):
                    _signed_malformed()
                try:
                    flags = int(sig_flags)
                except Exception:
                    _signed_malformed()
                if str(sig_flags).strip() not in (str(flags), f"+{flags}"):
                    # e.g. a float/string that int() coerced.
                    if not isinstance(sig_flags, int):
                        _signed_malformed()
                if flags != 0:
                    return True
            fields = acro.get("/Fields")
            if fields is not None:
                if not isinstance(fields, pikepdf.Array):
                    _signed_malformed()
                stack = [
                    (field, None, None, 0, frozenset())
                    for field in fields
                ]
                while stack:
                    field, inh_ft, inh_v, depth, path = stack.pop()
                    if depth > 32 or not is_dict(field):
                        _signed_malformed()
                    objgen = field.objgen
                    if objgen != (0, 0):
                        if objgen in path:
                            _signed_malformed()
                        path = path | {objgen}
                    ft = field.get("/FT", inh_ft)
                    value = field.get("/V", inh_v)
                    if sig_value_signed(value):
                        return True
                    if str(ft) == "/Sig" and value is not None:
                        if not is_dict(value):
                            _signed_malformed()
                        return True
                    kids = field.get("/Kids")
                    if kids is not None:
                        if not isinstance(kids, pikepdf.Array):
                            _signed_malformed()
                        for kid in kids:
                            stack.append(
                                (kid, ft, value, depth + 1, path)
                            )
        # Annotation widgets (incl. orphan sig widgets) with
        # /Parent-chain inheritance of /FT and /V.
        for page in pdf.pages:
            annots = page.get("/Annots")
            if annots is None:
                continue
            if not isinstance(annots, pikepdf.Array):
                _signed_malformed()
            for annot in annots:
                if not is_dict(annot):
                    _signed_malformed()
                ft = value = None
                node: Any = annot
                seen: set = set()
                while node is not None:
                    if not is_dict(node):
                        _signed_malformed()
                    if node.objgen != (0, 0):
                        if node.objgen in seen:
                            _signed_malformed()
                        seen.add(node.objgen)
                    if ft is None:
                        ft = node.get("/FT")
                    if value is None:
                        value = node.get("/V")
                    node = node.get("/Parent")
                    if len(seen) > 32:
                        _signed_malformed()
                if sig_value_signed(value):
                    return True
                if str(ft) == "/Sig" and value is not None:
                    if not is_dict(value):
                        _signed_malformed()
                    return True
        # Any signature dictionary with /ByteRange anywhere.
        for obj in pdf.objects:
            if is_dict(obj) and "/ByteRange" in obj and (
                "/Contents" in obj
                or "/Filter" in obj
                or str(obj.get("/Type")) == "/Sig"
            ):
                return True
    except Exception as exc:
        if getattr(exc, "error_code", None):
            raise
        _signed_malformed()
    return False


def _image_info(data: bytes) -> tuple[int, int, int | None]:
    """(width, height, dpi) with pixel cap; fail closed on bad image."""
    try:
        from PIL import Image
    except ImportError:
        _fail("missing_dependency", "Pillow is not installed")
    try:
        with Image.open(io.BytesIO(data)) as img:
            width, height = img.size
            dpi = None
            raw_dpi = img.info.get("dpi")
            if raw_dpi:
                try:
                    dpi = int(round(float(raw_dpi[0])))
                except (TypeError, ValueError, IndexError):
                    dpi = None
            img.verify()
    except Exception:
        _fail("unsupported_format", "source image is not readable")
    if width * height > _MAX_IMAGE_PIXELS or width <= 0 or height <= 0:
        _fail("resource_limit", "image exceeds pixel cap")
    if dpi is not None and not (50 <= dpi <= 1200):
        dpi = None
    return width, height, dpi


def _born_digital_lines(data: bytes) -> list[dict[str, Any]]:
    """Text lines from an existing text layer (skip_text pages).

    Score 1.0: this is the document's own text, not OCR. Used for KV
    and sidecars when no OCR ran on a page.
    """
    lines: list[dict[str, Any]] = []
    try:
        import pypdfium2 as pdfium
    except ImportError:
        return lines
    try:
        doc = pdfium.PdfDocument(data)
    except Exception:
        return lines
    try:
        for page_index in range(min(len(doc), _MAX_PAGES)):
            page = doc[page_index]
            try:
                textpage = page.get_textpage()
                text = textpage.get_text_range()
            except Exception:
                continue
            for raw in text.splitlines():
                stripped = raw.strip()
                if stripped:
                    lines.append(
                        {
                            "text": stripped,
                            "score": 1.0,
                            "page": page_index + 1,
                            "bbox": [0.0, 0.0, 0.0, 0.0],
                        }
                    )
    finally:
        doc.close()
    return lines


def _write_tmp(ctx: Any, name: str, data: bytes) -> Path:
    tmp = Path(ctx.tmp_dir)
    tmp.mkdir(parents=True, exist_ok=True, mode=0o700)
    target = tmp / name
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    return target


def _produced(ctx: Any, name: str, data: bytes, media_type: str, role: str):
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


def _masked_lines(lines: list[dict[str, Any]]) -> list[dict[str, Any]]:
    # Split-line forms included (B2).
    return receipt_kv.mask_card_lines(lines)


def _wipe_job_tmp(ctx: Any) -> None:
    """M5: delete every sensitive file in the job tmp dir.

    Decrypted plaintext, OCRmyPDF intermediates, page renders and
    reported lines must not persist past the op, on success or
    failure. Produced artifacts live in staging, never here.
    Symlinks are unlinked, never followed.
    """
    raw = getattr(ctx, "tmp_dir", None)
    if not raw:
        return
    tmp_dir = Path(raw)
    try:
        resolved = tmp_dir.resolve()
    except OSError:
        return
    if len(resolved.parts) < 3 or resolved == Path.home():
        return
    try:
        children = list(tmp_dir.iterdir())
    except OSError:
        return
    for child in children:
        try:
            if child.is_symlink() or child.is_file():
                child.unlink()
            elif child.is_dir():
                shutil.rmtree(child)
        except OSError:
            continue


def _sidecar_bytes(
    kind: str,
    lines: list[dict[str, Any]],
    *,
    mask_card_digits: bool = True,
) -> tuple[bytes, str]:
    """Sidecar artifact bytes.

    Card digits are masked in every format by default; explicit
    per-call opt-out (``mask_card_digits=False``) preserves lines
    verbatim. ``extracted_fields`` stays masked regardless.
    """
    masked = _masked_lines(lines) if mask_card_digits else lines
    if kind == "txt":
        text = "\n".join(str(ln["text"]) for ln in masked)
        return (text + "\n" if text else "").encode("utf-8"), "text/plain"
    if kind == "json":
        payload = {
            "content_warning": "untrusted_document_text",
            "lines": [
                {
                    "text": ln["text"],
                    "score": round(float(ln.get("score", 0.0)), 4),
                    "page": int(ln.get("page", 1)),
                    "bbox": [round(float(v), 1) for v in ln.get("bbox", [0, 0, 0, 0])],
                }
                for ln in masked
            ],
        }
        return (
            json.dumps(payload, ensure_ascii=False).encode("utf-8"),
            "application/json",
        )
    if kind == "tsv":
        rows = ["page\tleft\ttop\tright\tbottom\tconf\ttext"]
        for ln in masked:
            x0, y0, x1, y1 = (ln.get("bbox") or [0, 0, 0, 0])[:4]
            rows.append(
                f"{int(ln.get('page', 1))}\t{x0:.0f}\t{y0:.0f}\t{x1:.0f}\t"
                f"{y1:.0f}\t{float(ln.get('score', 0)) * 100:.0f}\t{ln['text']}"
            )
        return ("\n".join(rows) + "\n").encode("utf-8"), "text/tab-separated-values"
    if kind == "hocr":
        words = []
        for ln in masked:
            x0, y0, x1, y1 = (ln.get("bbox") or [0, 0, 0, 0])[:4]
            words.append(
                "<span class='ocr_line' title='bbox "
                f"{int(x0)} {int(y0)} {int(x1)} {int(y1)}'>"
                "<span class='ocrx_word' title='bbox "
                f"{int(x0)} {int(y0)} {int(x1)} {int(y1)}; x_wconf "
                f"{int(float(ln.get('score', 0)) * 100)}'>"
                f"{_xml_escape(str(ln['text']))}</span></span>"
            )
        doc = (
            "<!DOCTYPE html><html><head><title>OCR</title>"
            "<meta name='ocr-system' content='remote-mcp document_ocr'/>"
            "</head><body><div class='ocr_page'>"
            + "\n".join(words)
            + "</div></body></html>"
        )
        return doc.encode("utf-8"), "text/html"
    if kind == "alto":
        strings = []
        for ln in masked:
            x0, y0, x1, y1 = (ln.get("bbox") or [0, 0, 0, 0])[:4]
            strings.append(
                f'<String CONTENT="{_xml_escape(str(ln["text"]), {chr(34): "&quot;"})}" '
                f'HPOS="{int(x0)}" VPOS="{int(y0)}" '
                f'WIDTH="{max(0, int(x1 - x0))}" HEIGHT="{max(0, int(y1 - y0))}" '
                f'WC="{float(ln.get("score", 0)):.2f}"/>'
            )
        doc = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<alto xmlns="http://www.loc.gov/standards/alto/ns-v4#">'
            "<Layout><Page><PrintSpace><TextBlock><TextLine>"
            + "".join(strings)
            + "</TextLine></TextBlock></PrintSpace></Page></Layout></alto>"
        )
        return doc.encode("utf-8"), "application/xml"
    _fail("validation_failed", f"unknown sidecar kind: {kind}")


# Streams larger than this cannot be proven card-free by inspection
# and force the rebuild path (which drops them) instead of being
# skipped fail-open. The bound applies to the DECODED size and is
# enforced during decompression, before allocation: a tiny
# compressed stream expanding to 80 MB of zeros is cut off at the
# cap and fails closed, never materialized in full (round 4;
# pikepdf read_bytes() has no size cap, so decoding is done here).
_MAX_STREAM_INSPECT_BYTES = 16_000_000


def _apply_predictor(data: bytes, parms: Any) -> bytes | None:
    """Reverse a Flate/LZW DecodeParms predictor; None = fail
    closed. Input is already cap-bounded, output is no larger."""
    try:
        predictor = int(parms.get("/Predictor") or 1)
        columns = int(parms.get("/Columns") or 1)
        colors = int(parms.get("/Colors") or 1)
        bpc = int(parms.get("/BitsPerComponent") or 8)
    except Exception:
        return None
    if predictor == 1:
        return data
    if columns <= 0 or colors <= 0 or bpc <= 0:
        return None
    row_size = (colors * columns * bpc + 7) // 8
    bpp = max(1, (colors * bpc + 7) // 8)
    if predictor == 2:  # TIFF horizontal differencing (8 bpc)
        if bpc != 8 or len(data) % row_size:
            return None
        out = bytearray(data)
        for row in range(0, len(out), row_size):
            for i in range(row + bpp, row + row_size):
                out[i] = (out[i] + out[i - bpp]) & 0xFF
        return bytes(out)
    if 10 <= predictor <= 15:  # PNG row filters
        stride = row_size + 1
        if len(data) % stride:
            return None
        out = bytearray()
        prev = bytearray(row_size)
        for row in range(0, len(data), stride):
            kind = data[row]
            cur = bytearray(data[row + 1:row + stride])
            if kind == 0:
                pass
            elif kind == 1:
                for i in range(bpp, row_size):
                    cur[i] = (cur[i] + cur[i - bpp]) & 0xFF
            elif kind == 2:
                for i in range(row_size):
                    cur[i] = (cur[i] + prev[i]) & 0xFF
            elif kind == 3:
                for i in range(row_size):
                    left = cur[i - bpp] if i >= bpp else 0
                    cur[i] = (cur[i] + (left + prev[i]) // 2) & 0xFF
            elif kind == 4:
                for i in range(row_size):
                    a = cur[i - bpp] if i >= bpp else 0
                    b = prev[i]
                    c = prev[i - bpp] if i >= bpp else 0
                    pa, pb, pc = abs(b - c), abs(a - c), abs(a + b - 2 * c)
                    pred = a if pa <= pb and pa <= pc else (
                        b if pb <= pc else c
                    )
                    cur[i] = (cur[i] + pred) & 0xFF
            else:
                return None
            out.extend(cur)
            prev = cur
        return bytes(out)
    return None


# PDF whitespace bytes (ISO 32000 Table 1): the only bytes allowed
# after a filter's end-of-data marker.
_PDF_WHITESPACE = b"\x00\t\n\x0c\r "


def _trailing_after_eod(rest: bytes) -> bool:
    """True when non-whitespace bytes follow an end-of-data
    marker (round 5). Such trailing bytes are invisible to a
    decoder that stops at EOD -- a PAN appended after a Flate /
    RunLength / ASCIIHex terminator would survive inspection
    while remaining in the retained stream -- so the stage
    fails closed (None) and the caller rebuilds without it."""
    return bool(rest.strip(_PDF_WHITESPACE))


def _decode_filter(
    name: str, data: bytes, parms: Any, cap: int
) -> bytes | None:
    """One filter stage decoded under ``cap``; None = over cap,
    corrupt, non-whitespace trailing bytes after the filter's
    end-of-data marker, or an unsupported filter (fail closed
    to rebuild). The decoded-size bound is checked
    before/without allocating the full expansion."""
    if name in ("/FlateDecode", "/Fl"):
        for wbits in (zlib.MAX_WBITS, -zlib.MAX_WBITS):
            # Chunked output: accumulate at most cap + one chunk,
            # so an expansion bomb is cut off at the bound instead
            # of materializing (an 80 MB zero stream stops here).
            decoder = zlib.decompressobj(wbits)
            out = bytearray()
            pending = data
            try:
                while True:
                    chunk = decoder.decompress(pending, 1 << 20)
                    out.extend(chunk)
                    if len(out) > cap:
                        return None
                    if decoder.eof:
                        # Stop before refeeding unconsumed_tail:
                        # once a prior call hit the 1 MiB output
                        # limit, CPython reports the trailing
                        # bytes after end-of-stream in BOTH
                        # unused_data and unconsumed_tail, and
                        # feeding them back to a finished decoder
                        # returns no output with the same tail
                        # forever (appending to unused_data each
                        # time) -- a >1 MiB decoded stream with
                        # any trailing byte hung inspection.
                        break
                    tail = decoder.unconsumed_tail
                    if not chunk and tail == pending:
                        # No progress: no output produced and no
                        # input consumed (truncated stream, or
                        # empty input with nothing buffered).
                        # Break to the not-eof handling below
                        # instead of spinning on the same bytes.
                        break
                    # pending may become b"" while a full chunk
                    # was returned: the decoder can still hold
                    # buffered output, drained by decompress(b"")
                    # on the next pass until eof/no-progress.
                    pending = tail
            except zlib.error:
                continue
            if not decoder.eof:
                # Truncated stream (or wrong wbits: try raw).
                if wbits == zlib.MAX_WBITS and not out:
                    continue
                return None
            if _trailing_after_eod(decoder.unused_data) or (
                _trailing_after_eod(decoder.unconsumed_tail)
            ):
                # Bytes after the zlib/raw-deflate end-of-stream
                # (incl. a concatenated second stream) are not
                # part of the decoded content inspection sees.
                # unused_data is the canonical trailing record;
                # unconsumed_tail duplicates it in the
                # output-limited case above, and checking both
                # keeps any after-EOD byte fail-closed.
                return None
            if parms is not None:
                return _apply_predictor(bytes(out), parms)
            return bytes(out)
        return None
    if name in ("/ASCIIHexDecode", "/AHx"):
        head, sep, rest = data.partition(b">")
        if sep and _trailing_after_eod(rest):
            return None
        body = re.sub(rb"\s+", b"", head)
        if len(body) % 2:
            body += b"0"
        if len(body) // 2 > cap:
            return None
        try:
            return bytes.fromhex(body.decode("ascii"))
        except (ValueError, UnicodeDecodeError):
            return None
    if name in ("/ASCII85Decode", "/A85"):
        # Output is at most 4/5 of the input: bound before decode.
        if len(data) > (cap + 1) * 5 // 4 + 16:
            return None
        body = data.strip()
        try:
            if body.startswith(b"<~"):
                out = base64.a85decode(body, adobe=True)
            else:
                out = base64.a85decode(
                    body.removesuffix(b"~>"), adobe=False
                )
        except ValueError:
            return None
        return out if len(out) <= cap else None
    if name in ("/RunLengthDecode", "/RL"):
        out = bytearray()
        i = 0
        while i < len(data):
            length = data[i]
            i += 1
            if length == 128:
                if _trailing_after_eod(data[i:]):
                    return None
                break
            if length < 128:
                take = length + 1
                if len(out) + take > cap or i + take > len(data):
                    return None
                out.extend(data[i:i + take])
                i += take
            else:
                if i >= len(data):
                    return None
                take = 257 - length
                if len(out) + take > cap:
                    return None
                out.extend(data[i:i + 1] * take)
                i += 1
        return bytes(out)
    # LZW/DCT/CCITT/JBIG2/JPX/Crypt and anything unknown: cannot
    # prove the decoded size within the bound here, fail closed.
    return None


def _read_stream_capped(
    obj: Any, cap: int = _MAX_STREAM_INSPECT_BYTES
) -> bytes | None:
    """Decoded stream bytes under ``cap``, or None to fail closed
    (over cap, corrupt, unsupported filter). The raw (compressed)
    allocation is bounded by the declared /Length check first."""
    try:
        declared = int(obj.get("/Length") or 0)
    except Exception:
        return None
    if declared > cap:
        return None
    filter_obj = obj.get("/Filter")
    if filter_obj is None:
        names: list[str] = []
    elif isinstance(filter_obj, list) or type(
        filter_obj
    ).__name__ == "Array":
        names = [str(item) for item in filter_obj]
    else:
        names = [str(filter_obj)]
    parms_obj = obj.get("/DecodeParms")
    if parms_obj is None:
        parms_obj = obj.get("/DP")
    if parms_obj is None:
        parms: list[Any] = [None] * len(names)
    elif type(parms_obj).__name__ == "Array":
        parms = list(parms_obj)
        parms += [None] * (len(names) - len(parms))
    else:
        parms = [parms_obj] + [None] * (len(names) - 1)
    try:
        data = obj.read_raw_bytes()
    except Exception:
        return None
    if len(data) > cap:
        return None
    if not data:
        return b""
    for name, stage_parms in zip(names, parms):
        decoded = _decode_filter(name, data, stage_parms, cap)
        if decoded is None:
            return None
        data = decoded
    return data


def _text_has_card(text: str) -> bool:
    # Null-stripped form catches UTF-16BE/LE raw encodings, where
    # every ASCII digit/separator is preceded by a NUL byte.
    return receipt_kv.has_card_digits(text) or receipt_kv.has_card_digits(
        text.replace("\x00", "")
    )


def _bytes_has_card(raw: bytes) -> bool:
    return _text_has_card(raw.decode("latin-1", "ignore")) or _text_has_card(
        raw.decode("utf-8", "ignore")
    )


def _luhn_ok(digits: str) -> bool:
    total = 0
    for idx, ch in enumerate(reversed(digits)):
        value = int(ch)
        if idx % 2 == 1:
            value *= 2
            if value > 9:
                value -= 9
        total += value
    return bool(digits) and total % 10 == 0


# A leaf token is (kind, text): string/name/comment text as-is,
# number/real digit string, or a break marker (operator/bool/null).
_Token = tuple[str, str]


def _number_token(value: Any) -> _Token:
    """(kind, digit string) of an int/real value. Integral values
    are "number" tokens (4242, 4242.0 -> "4242"); non-integral
    reals are "real" tokens with the decimal point removed
    (42.42 -> "4242", 190.24 -> "19024"). The distinction keeps
    content-stream geometry reals (Td/Tz/Tf operands) out of the
    canonical bare-integer PAN subrun scan. A negative value is a
    break token, never a PAN group: PAN groups are non-negative,
    while font metrics are not -- U2.0c tune, the embedded CJK
    font's FontBBox [-1002, -1048, 2928, 1808] joined sign-stripped
    into a uniform 4-digit run and false-fired on every clean
    RapidOCR PDF/A output. Residual: a PAN group disguised as a
    negative bare number evades the bare-number scans (text scans
    still apply)."""
    text = str(value).strip()
    if text.startswith("-"):
        return ("break", "")
    text = text.lstrip("+")
    if "." in text:
        int_part, _, frac_part = text.partition(".")
        if frac_part.strip("0"):
            digits = (int_part + frac_part).lstrip("0") or "0"
            return ("real", digits)
        text = int_part
    return ("number", text.lstrip("0") or "0")


def _token_digits(token: _Token) -> str:
    kind, text = token
    if kind in ("number", "real"):
        return text
    return "".join(ch for ch in text if ch.isdecimal())


def _piece_is_text(text: str) -> bool:
    """A string/name piece is text, not glyph codes.

    CID-font content strings are 2-byte glyph IDs full of control
    bytes; joined as latin-1 they form digit candidates
    (U2.0c tune ja: "*\\x11+,-./0123" from glyph IDs false-fired
    on clean PDF/A output). A piece carrying Cc controls other
    than tab/newline is glyph/binary data, not a text piece.
    Residual: a PAN whose separator is a control byte inside a
    content-stream string evades the joined scan (born-digital
    line extraction and direct string-object checks still apply).
    """
    return not any(
        unicodedata.category(ch) == "Cc" and ch not in "\t\n\r"
        for ch in text
    )


def _token_is_digit_bearing(token: _Token) -> bool:
    kind, text = token
    if kind in ("number", "real"):
        return True
    if kind == "break":
        return False
    if not _piece_is_text(text):
        return False
    # Letters other than mask placeholders x/o break a run;
    # digit/separator/placeholder-only tokens continue it.
    # NFKC first so fullwidth Ｘ/Ｏ count as placeholders.
    return not any(
        unicodedata.category(ch).startswith("L") and ch not in "xXoO"
        for ch in unicodedata.normalize("NFKC", text)
    )


def _canonical_number_subrun(tokens: list[_Token]) -> bool:
    """A PAN split into bare numbers among other numbers: a
    contiguous subsequence of 4-8 digit number tokens totalling
    12-19 digits and Luhn-valid (ISO/IEC 7812). Geometry/font
    metric arrays (MediaBox, FontBBox, Widths, coordinates) are
    ubiquitous digit sequences; Luhn + canonical grouping is what
    distinguishes a split PAN from them without a key allowlist.
    Only short stretches (<= 8 number tokens) are scanned: a long
    stretch is a metric/coordinate array (U2.0c tune: the CJK
    font /W array's ~100 CID/width values contain a Luhn-valid
    4-digit-group window by chance, false-firing on every clean
    ja/zh PDF/A output), and a PAN-sized window inside it is not
    evidence. Residual: a PAN split among more than 8 bare
    numbers, or inside a long numeric array, evades this scan."""
    numbers = [t for t in tokens if t[0] == "number"]
    # Only contiguous in the original token sequence: rebuild
    # maximal number-only stretches first.
    stretches: list[list[_Token]] = []
    current: list[_Token] = []
    for token in tokens:
        if token[0] == "number":
            current.append(token)
        elif current:
            stretches.append(current)
            current = []
    if current:
        stretches.append(current)
    del numbers
    for stretch in stretches:
        if len(stretch) > 8:
            continue
        for lo in range(len(stretch)):
            digits = ""
            for hi in range(lo, min(len(stretch), lo + 5)):
                token_digits = stretch[hi][1]
                if not 4 <= len(token_digits) <= 8:
                    break
                digits += token_digits
                if len(digits) > 19:
                    break
                if len(digits) >= 12 and _luhn_ok(digits):
                    return True
    return False


def _run_has_card(tokens: list[_Token]) -> bool:
    """Card digits in one maximal digit-bearing token run."""
    if not tokens:
        return False
    total_digits = sum(len(_token_digits(t)) for t in tokens)
    has_text = any(
        t[0] in ("string", "name", "comment", "key") for t in tokens
    )
    if has_text and total_digits >= 8:
        # Text-anchored join: the round-3 text grammar decides
        # (money/date/TEL survivors included).
        joined = " ".join(t[1] for t in tokens)
        if _text_has_card(joined):
            return True
    if all(t[0] in ("number", "real") for t in tokens):
        digits = "".join(t[1] for t in tokens)
        # Bare-number PAN evidence must be grouped like a PAN, not
        # merely Luhn-coincidental geometry. U2.0c false-fire:
        # clean OCRmyPDF PDF/A output joined (values projection)
        # the page Contents stream Length 77, MediaBox origin 0 0 and the
        # 560x720@300dpi page size reals 134.4/172.8 into the run
        # [77, 0, 0, 1344, 1728] = "770013441728", 12 digits and
        # Luhn-valid by construction for every fixture, forcing
        # the masked rebuild (and PDF/A failure) on clean output.
        # So: PAN-sized grouping only, mirroring the canonical
        # subrun rule. Uniform groups of >= 4 digits (4242x4,
        # 42.42x4, a single 12-19 digit number) always count;
        # mixed-length groups count only when every token is an
        # integer of 4-8 digits and the join is Luhn-valid. A
        # mixed run containing reals (decimal geometry), 0/1-digit
        # origin tokens, or 2-3 digit tokens is not PAN evidence:
        # embedded-font Widths/W arrays are runs of uniform
        # 3-digit glyph widths (519 586 741 566 = 12 digits,
        # sometimes Luhn-valid), indistinguishable from a PAN
        # split into 3-digit bare numbers. Residual: a PAN split
        # into bare-number groups of < 4 digits, or mixed-length
        # groups including a real, can evade this branch
        # (text/canonical scans still apply).
        uniform = (
            len({len(t[1]) for t in tokens}) == 1
            and len(tokens[0][1]) >= 4
        )
        integer_luhn = (
            all(t[0] == "number" and 4 <= len(t[1]) <= 8
                for t in tokens)
            and _luhn_ok(digits)
        )
        if 12 <= len(digits) <= 19 and (uniform or integer_luhn):
            return True
    return _canonical_number_subrun(tokens)


def _joined_tokens_has_card(tokens: list[_Token]) -> bool:
    """Recursive joined scan over a container's leaf tokens
    (round 3): string/name/comment text joined across nested
    arrays/dict values, plus digit-bearing token runs mixing
    strings, names and int/real values, plus canonical bare-
    number subruns across operator/break boundaries."""
    text_pieces = [
        t[1]
        for t in tokens
        if t[0] in ("string", "name", "comment", "key")
        and _piece_is_text(t[1])
    ]
    if text_pieces and _text_has_card(" ".join(text_pieces)):
        return True
    run: list[_Token] = []
    for token in tokens:
        if _token_is_digit_bearing(token):
            run.append(token)
            continue
        if _run_has_card(run):
            return True
        run = []
    if _run_has_card(run):
        return True
    # Bare numbers split across operators/breaks (content stream
    # "4242 4242 m 4242 4242 l"): canonical Luhn subrun over the
    # number sequence bounded by letter-bearing text tokens.
    bounded: list[_Token] = []
    for token in tokens:
        if token[0] == "number" or token[0] == "break":
            bounded.append(token)
            continue
        if _canonical_number_subrun(
            [t for t in bounded if t[0] == "number"]
        ):
            return True
        bounded = []
    return _canonical_number_subrun(
        [t for t in bounded if t[0] == "number"]
    )


def _container_tokens_has_card(tokens: list[_Token]) -> bool:
    """Joined scan over a container's leaf tokens in three
    projections (round 4): the full traversal with dictionary
    keys interleaved with values (PAN split across keys/values),
    values only (PAN split across dict values, whose keys would
    otherwise break the join), and keys only, recursively (PAN
    split across nested keys)."""
    if _joined_tokens_has_card(tokens):
        return True
    values = [t for t in tokens if t[0] != "key"]
    if _joined_tokens_has_card(values):
        return True
    keys = [("name", t[1]) for t in tokens if t[0] == "key"]
    return _joined_tokens_has_card(keys)


def _content_tokens(raw: bytes) -> list[_Token]:
    """Tokenize a content/Form stream: literal/hex string
    operands, name operands, numeric operands, and % comments
    are value tokens; operators/words are breaks. Inline-image
    (BI/ID/EI) raster bytes are skipped -- visual content, the
    same documented residual as image XObjects."""
    text = raw.decode("latin-1", "ignore")
    tokens: list[_Token] = []
    i, n = 0, len(text)
    inline_image = False
    while i < n:
        ch = text[i]
        if ch in " \t\r\n\f\x00":
            i += 1
            continue
        if ch == "%":
            end = text.find("\n", i)
            if end < 0:
                end = n
            tokens.append(("comment", text[i + 1:end]))
            i = end
            continue
        if ch == "(":
            depth = 1
            j = i + 1
            body: list[str] = []
            while j < n and depth:
                c = text[j]
                if c == "\\" and j + 1 < n:
                    nxt = text[j + 1]
                    if nxt in "01234567":
                        k = j + 1
                        while (
                            k < n and k < j + 4 and text[k] in "01234567"
                        ):
                            k += 1
                        body.append(
                            chr(int(text[j + 1:k], 8) & 0xFF)
                        )
                        j = k
                        continue
                    body.append(
                        {"n": "\n", "r": "\r", "t": "\t"}.get(
                            nxt, nxt
                        )
                    )
                    j += 2
                    continue
                if c == "(":
                    depth += 1
                elif c == ")":
                    depth -= 1
                    if not depth:
                        j += 1
                        break
                body.append(c)
                j += 1
            tokens.append(("string", "".join(body)))
            i = j
            continue
        if ch == "<" and not text.startswith("<<", i):
            end = text.find(">", i)
            if end < 0:
                break
            compact = re.sub(r"\s+", "", text[i + 1:end])
            if len(compact) % 2:
                compact += "0"
            try:
                decoded = bytes.fromhex(compact).decode("latin-1")
            except ValueError:
                decoded = ""
            tokens.append(("string", decoded))
            i = end + 1
            continue
        if text.startswith("<<", i) or text.startswith(">>", i):
            tokens.append(("break", ""))
            i += 2
            continue
        if ch in "[]{}":
            # Array delimiters do not break a TJ operand run.
            tokens.append(("string", ""))
            i += 1
            continue
        if ch == "/":
            match = re.match(r"/([^\s/\[\]{}()<>%]+)", text[i:])
            if match:
                name = re.sub(
                    r"#([0-9A-Fa-f]{2})",
                    lambda m: chr(int(m.group(1), 16)),
                    match.group(1),
                )
                tokens.append(("name", name))
                i += match.end()
                continue
            i += 1
            continue
        match = re.match(r"[+-]?(?:\d+\.\d*|\.\d+|\d+)", text[i:])
        if match and (
            i + match.end() >= n
            or text[i + match.end()] in " \t\r\n\f\x00/[]{}()<>%"
        ):
            tokens.append(_number_token(match.group(0)))
            i += match.end()
            continue
        match = re.match(r"[^\s/\[\]{}()<>%]+", text[i:])
        if not match:
            i += 1
            continue
        word = match.group(0)
        i += match.end()
        if word == "BI":
            inline_image = True
        elif word == "ID" and inline_image:
            # Skip raster bytes up to the EI operator.
            ei = re.search(r"(?<=[\s])EI(?=[\s/\[\]{}()<>%]|$)",
                           text[i:])
            tokens.append(("break", ""))
            if ei is None:
                break
            i += ei.end()
            inline_image = False
            continue
        tokens.append(("break", ""))
    return tokens


def _stream_text_has_card(
    raw: bytes, *, raw_allowed: bool = True, tounicode: bool = False
) -> bool:
    """Card digits in a decoded stream (round 3).

    Raw text scan (metadata XMP, embedded files, JavaScript)
    plus a tokenized scan of every stream: string/hex operands,
    name operands, numeric operands and % comments, joined
    across operators. Content/Form/Pattern streams pass
    ``raw_allowed=False`` -- their coordinate operands are digit
    groups that are not text, and the token scan's pure-number
    rules (PAN length + Luhn/uniform grouping) distinguish a
    split PAN from coordinates. A stream actually referenced by a
    /ToUnicode or /Encoding key and carrying the begincmap marker
    is a structured glyph-mapping table, not a text container:
    it is not scanned at all (its bfchar/cidchar entries join
    into a digit candidate under both the raw and token scans;
    U2.0c tune: the CJK font's /Encoding CMap begincidchar table
    false-fired on every clean ja/zh PDF/A output). Documented
    residual, same class as binary font programs: card digits
    hidden inside a referenced CMap table evade this scan (its
    dictionary is still walked). Round 4: the
    begincmap marker alone earns no exemption -- an embedded file
    or metadata stream that merely contains the word begincmap is
    raw-scanned like any other text. A binary stream (font program,
    ICC profile, CIDToGIDMap, embedded binary file) is not a text
    container: glyph/profile bytes join into digit candidates
    under the text grammar, so binary streams are not scanned
    (documented residual; their dictionaries are still walked)."""
    if tounicode and b"begincmap" in raw[:8192]:
        return False
    if raw_allowed:
        if not _is_text_like(raw):
            return False
        if _bytes_has_card(raw):
            return True
    return _joined_tokens_has_card(_content_tokens(raw))


def _is_text_like(raw: bytes) -> bool:
    """UTF-8/ASCII text (or UTF-16 with NUL interleaving), as
    opposed to a binary program/profile stream."""
    if not raw:
        return True
    sample = raw[:65536]
    try:
        text = sample.decode("utf-8")
    except UnicodeDecodeError:
        # UTF-16BE/LE: one byte lane mostly NUL, the other text.
        for null_lane, text_lane in (
            (sample[0::2], sample[1::2]),
            (sample[1::2], sample[0::2]),
        ):
            if not null_lane or not text_lane:
                continue
            null_ratio = null_lane.count(0) / len(null_lane)
            printable = sum(
                1 for c in text_lane if 32 <= c < 127 or c in (9, 10, 13)
            ) / len(text_lane)
            if null_ratio > 0.4 and printable > 0.9:
                return True
        return False
    controls = sum(
        1
        for ch in text
        if unicodedata.category(ch) == "Cc" and ch not in "\t\n\r\f"
    )
    return controls / max(1, len(text)) < 0.02


def _output_has_card_digits(data: bytes) -> bool:
    """B2 round 3: container card-digit detection.

    Walks EVERY dictionary, array, string, name, number and
    stream in the derivative -- no key allowlist -- and, for
    every container, recursively joins its leaf string/name/
    int/real tokens in traversal order, dictionary KEYS included
    interleaved with their values (round 4: a PAN split across
    keys and values, or across nested keys, is caught), so card
    digits split across nested arrays, dict keys/values, name
    objects or numeric values are caught and force the
    rebuild+reverify path, as
    are annotation /AP form XObjects, embedded files, JavaScript
    actions, direct AcroForm /DV, structure /Alt//ActualText and
    /PieceInfo. Content/Form streams are token-scanned including
    % comments and numeric operands. Documented residuals:
    image XObject / SMask / inline-image raster bytes, binary
    program/profile streams (font, ICC, CIDToGIDMap, embedded
    binary files) and referenced /ToUnicode//Encoding CMap tables
    are not text-scanned (their dictionaries are);
    a PAN split into bare numbers is distinguished from
    geometry/font metrics by PAN-sized grouping (uniform >= 4
    digits, or 4-8 digit integer groups, Luhn) over short
    stretches only, so a bare-number split into < 4-digit groups,
    a negative group, a mixed real group, or a window inside a
    long numeric array can evade (U2.0c: the looser rules
    false-fired on clean OCRmyPDF PDF/A output -- Contents
    Length + fractional MediaBox, glyph Widths, negative
    FontBBox, CJK /W array -- and forced the rebuild on every
    receipt);
    object/xref streams are exempt from stream inspection (their
    contents are the very objects being walked). Stream decoding
    is size-capped during decompression (_read_stream_capped):
    a stream whose decoded size exceeds the inspect bound, or
    whose filter cannot be decoded under the bound, fails closed
    without materializing the expansion. Anything unreadable,
    over-deep or too large to inspect fails closed (True)."""
    lines = _born_digital_lines(data)
    masked = receipt_kv.mask_card_lines(lines)
    if [ln["text"] for ln in masked] != [ln["text"] for ln in lines]:
        return True
    try:
        import pikepdf
    except ImportError:
        return True
    try:
        with pikepdf.open(io.BytesIO(data)) as pdf:
            # Page content streams are token-scanned only (above).
            content_objgens: set[tuple[int, int]] = set()
            for page in pdf.pages:
                contents = page.get("/Contents")
                if isinstance(contents, pikepdf.Array):
                    content_objgens.update(
                        item.objgen for item in contents
                    )
                elif contents is not None:
                    content_objgens.add(contents.objgen)

            # Streams actually referenced by a /ToUnicode or
            # /Encoding key (round 4, extended U2.0c): only these
            # earn the CMap raw-scan exemption; a begincmap marker
            # anywhere else does not.
            tounicode_objgens: set[tuple[int, int]] = set()
            seen_refs: set[tuple[int, int]] = set()
            ref_stack: list[Any] = [pdf.trailer, *pdf.objects]
            while ref_stack:
                ref_obj = ref_stack.pop()
                ref_gen = getattr(ref_obj, "objgen", (0, 0))
                if ref_gen != (0, 0):
                    if ref_gen in seen_refs:
                        continue
                    seen_refs.add(ref_gen)
                if isinstance(
                    ref_obj, (pikepdf.Dictionary, pikepdf.Stream)
                ):
                    for ref_key, ref_value in ref_obj.items():
                        if str(ref_key) in ("/ToUnicode", "/Encoding"):
                            target_gen = getattr(
                                ref_value, "objgen", (0, 0)
                            )
                            if target_gen != (0, 0):
                                tounicode_objgens.add(target_gen)
                        ref_stack.append(ref_value)
                elif isinstance(ref_obj, pikepdf.Array):
                    ref_stack.extend(ref_obj)

            memo: dict[tuple[int, int], list[_Token] | None] = {}

            def leaf_tokens(
                obj: Any, depth: int, stack: frozenset
            ) -> list[_Token] | None:
                """Recursive leaf tokens of a container subtree;
                None = too large/cyclic, fail closed."""
                if depth > 64:
                    return None
                objgen = getattr(obj, "objgen", (0, 0))
                if objgen != (0, 0):
                    if objgen in stack:
                        return [("break", "")]
                    if objgen in memo:
                        return memo[objgen]
                    stack = stack | {objgen}
                result: list[_Token] | None
                if isinstance(obj, (pikepdf.Dictionary, pikepdf.Stream)):
                    result = []
                    for key, value in obj.items():
                        # Keys are leaf tokens too, interleaved
                        # with values in traversal order (round 4).
                        key_name = re.sub(
                            r"#([0-9A-Fa-f]{2})",
                            lambda m: chr(int(m.group(1), 16)),
                            str(key).lstrip("/"),
                        )
                        result.append(("key", key_name))
                        sub = leaf_tokens(value, depth + 1, stack)
                        if sub is None:
                            result = None
                            break
                        result.extend(sub)
                        if len(result) > 200_000:
                            result = None
                            break
                elif isinstance(obj, pikepdf.Array):
                    result = []
                    for item in obj:
                        sub = leaf_tokens(item, depth + 1, stack)
                        if sub is None:
                            result = None
                            break
                        result.extend(sub)
                        if len(result) > 200_000:
                            result = None
                            break
                elif isinstance(obj, pikepdf.String):
                    result = [("string", str(obj))]
                elif isinstance(obj, pikepdf.Name):
                    name = str(obj).lstrip("/")
                    name = re.sub(
                        r"#([0-9A-Fa-f]{2})",
                        lambda m: chr(int(m.group(1), 16)),
                        name,
                    )
                    result = [("name", name)]
                elif isinstance(obj, bool) or obj is None:
                    result = [("break", "")]
                elif isinstance(obj, (int, float)) or type(
                    obj
                ).__name__ == "Decimal":
                    result = [_number_token(obj)]
                else:
                    result = [("break", "")]
                if objgen != (0, 0):
                    memo[objgen] = result
                return result

            visited: set[tuple[int, int]] = set()
            stack: list[tuple[Any, int]] = [(pdf.trailer, 0)]
            stack.extend((obj, 0) for obj in pdf.objects)
            while stack:
                obj, depth = stack.pop()
                if depth > 64:
                    return True
                objgen = getattr(obj, "objgen", (0, 0))
                if objgen != (0, 0):
                    if objgen in visited:
                        continue
                    visited.add(objgen)
                if isinstance(obj, pikepdf.Stream):
                    subtype = str(obj.get("/Subtype"))
                    obj_type = str(obj.get("/Type"))
                    if subtype != "/Image" and obj_type not in (
                        "/ObjStm",
                        "/XRef",
                    ):
                        raw = _read_stream_capped(obj)
                        if raw is None:
                            # Over the decoded-size bound, corrupt,
                            # or an unsupported filter: fail closed
                            # to the rebuild path, which drops it.
                            return True
                        raw_allowed = (
                            subtype not in ("/Form", "/Pattern")
                            and objgen not in content_objgens
                        )
                        if _stream_text_has_card(
                            raw,
                            raw_allowed=raw_allowed,
                            tounicode=objgen in tounicode_objgens,
                        ):
                            return True
                if isinstance(obj, (pikepdf.Dictionary, pikepdf.Stream)):
                    # Keys+values traversal, values-only and
                    # keys-only joined projections (round 4).
                    tokens = leaf_tokens(obj, depth, frozenset())
                    if tokens is None or _container_tokens_has_card(
                        tokens
                    ):
                        return True
                    for key, value in obj.items():
                        if _text_has_card(str(key)):
                            return True
                        stack.append((value, depth + 1))
                elif isinstance(obj, pikepdf.Array):
                    tokens = leaf_tokens(obj, depth, frozenset())
                    if tokens is None or _container_tokens_has_card(
                        tokens
                    ):
                        return True
                    stack.extend((item, depth + 1) for item in obj)
                elif isinstance(obj, pikepdf.String):
                    if _text_has_card(str(obj)) or _bytes_has_card(
                        bytes(obj)
                    ):
                        return True
                elif isinstance(obj, pikepdf.Name):
                    if _text_has_card(str(obj)):
                        return True
                elif isinstance(obj, bool) or obj is None:
                    pass
                elif isinstance(obj, (int, float)) or type(
                    obj
                ).__name__ == "Decimal":
                    if _joined_tokens_has_card([_number_token(obj)]):
                        return True
    except Exception:
        # Unreadable output cannot be proven card-free: fail closed
        # by forcing the rebuild path, which itself fails closed
        # if it cannot produce a clean derivative.
        return True
    return False


def _normalize_ocr_metadata(data: bytes) -> bytes:
    """Boring PDF metadata for OCR output.

    OCRmyPDF stamps Creator/Producer with OCRmyPDF/Tesseract/
    pikepdf versions plus Creation/Mod/XMP dates. Replace with a
    generic "OCR", drop the dates (and XMP history), and re-save
    with a deterministic ID. The text layer and any pdfaid
    part/conformance claim are preserved untouched; provenance
    belongs in the manifest, not the PDF. Failure fails closed:
    shipping version-stamped output silently is the bug.
    """
    try:
        import pikepdf
    except ImportError:
        _fail("missing_dependency", "pikepdf is not installed")
    try:
        with pikepdf.open(io.BytesIO(data)) as pdf:
            if "/Metadata" in pdf.Root:
                with pdf.open_metadata(
                    set_pikepdf_as_editor=False
                ) as meta:
                    for key in (
                        "xmp:CreateDate",
                        "xmp:ModifyDate",
                        "xmp:MetadataDate",
                        "xmpMM:History",
                    ):
                        meta.pop(key, None)
                    if "xmp:CreatorTool" in meta:
                        meta["xmp:CreatorTool"] = "OCR"
                    if "pdf:Producer" in meta:
                        meta["pdf:Producer"] = "OCR"
                # pikepdf's XMP writer stamps x:xmptk="pikepdf";
                # scrub the toolkit attribute in the raw packet.
                metadata = pdf.Root.Metadata
                raw_xmp = metadata.read_bytes()
                cleaned_xmp = re.sub(
                    rb'x:xmptk="[^"]*"', b'x:xmptk="OCR"', raw_xmp
                )
                if cleaned_xmp != raw_xmp:
                    metadata.write(cleaned_xmp)
            for key in ("/CreationDate", "/ModDate"):
                if key in pdf.docinfo:
                    del pdf.docinfo[key]
            pdf.docinfo["/Creator"] = "OCR"
            pdf.docinfo["/Producer"] = "OCR"
            buf = io.BytesIO()
            pdf.save(buf, deterministic_id=True)
            return buf.getvalue()
    except Exception as exc:
        if getattr(exc, "error_code", None):
            raise
        _fail(
            "worker_crashed",
            "OCR output metadata normalization failed",
        )


def _rebuild_masked_pdf(data: bytes, lines: list[dict[str, Any]]) -> bytes:
    """B2: strip the retained/grafted text layer and regraft only
    card-masked lines over a raster of each page.

    Used when the OCRmyPDF output text layer (tesseract graft or
    born-digital skip_text retention) contains card digits that
    cannot be edited in place reliably. Metadata/annotations/form
    values are dropped with the old structure. Non-ASCII lines are
    omitted from the regraft (sidecars/KV still carry them masked);
    the caller discloses the rebuild as a review item. Any failure
    fails closed -- a full PAN is never shipped in the derivative.
    """
    try:
        import pikepdf
        import pypdfium2 as pdfium
        from pikepdf import Dictionary, Name
    except ImportError:
        _fail(
            "unsupported_format",
            "card digits in text layer cannot be masked reliably",
        )
    masked = receipt_kv.mask_card_lines(lines)
    # Regrafting only the ASCII fragments of CJK lines can leave a
    # column of bare date/amount fragments whose joined digits look
    # like a PAN candidate to the reverify pass. If that happens,
    # drop purely numeric fragments from the regraft (sidecars/KV
    # still carry them masked) so reverify proves the derivative
    # clean instead of failing the op.
    ascii_fragments = [
        str(ln.get("text", "")).encode("latin-1", "ignore").decode(
            "latin-1"
        ).strip()
        for ln in masked
    ]
    drop_numeric_fragments = _text_has_card(" ".join(ascii_fragments))
    # M3: raw-mediabox/400-dpi + image XObject caps before raster.
    _check_pdf_bytes_geometry(data)
    try:
        doc = pdfium.PdfDocument(data)
    except Exception:
        _fail(
            "unsupported_format",
            "card digits in text layer cannot be masked reliably",
        )
    out = pikepdf.new()
    try:
        for index in range(len(doc)):
            page = doc[index]
            width_pt, height_pt = page.get_size()
            if (
                width_pt > _MAX_PAGE_DIM_PT
                or height_pt > _MAX_PAGE_DIM_PT
                or (width_pt * _CAP_SCALE)
                * (height_pt * _CAP_SCALE)
                > _MAX_RENDER_PIXELS
            ):
                _fail("resource_limit", "PDF page geometry exceeds cap")
            bitmap = page.render(scale=_RENDER_SCALE)
            image = bitmap.to_pil().convert("RGB")
            img_buf = io.BytesIO()
            image.save(img_buf, format="JPEG", quality=90)
            img_bytes = img_buf.getvalue()
            image_obj = out.make_stream(img_bytes)
            image_obj.Type = Name("/XObject")
            image_obj.Subtype = Name("/Image")
            image_obj.Width = image.width
            image_obj.Height = image.height
            image_obj.ColorSpace = Name("/DeviceRGB")
            image_obj.BitsPerComponent = 8
            image_obj.Filter = Name("/DCTDecode")
            font = out.make_indirect(
                Dictionary(
                    Type=Name("/Font"),
                    Subtype=Name("/Type1"),
                    BaseFont=Name("/Helvetica"),
                    Encoding=Name("/WinAnsiEncoding"),
                )
            )
            content = [
                f"q {width_pt:.2f} 0 0 {height_pt:.2f} 0 0 cm "
                "/Im0 Do Q".encode()
            ]
            y = height_pt - 36.0
            for line in masked:
                if int(line.get("page", 1)) != index + 1:
                    continue
                text = str(line.get("text", ""))
                ascii_text = text.encode("latin-1", "ignore").decode(
                    "latin-1"
                ).strip()
                if not ascii_text or y < 24:
                    continue
                if drop_numeric_fragments and not re.search(
                    r"[A-Za-z*]", ascii_text
                ):
                    continue
                escaped = (
                    ascii_text.replace("\\", "\\\\")
                    .replace("(", "\\(")
                    .replace(")", "\\)")
                )
                content.append(
                    f"BT /F1 10 Tf 3 Tr 36 {y:.1f} Td "
                    f"({escaped}) Tj ET".encode("latin-1")
                )
                y -= 14.0
            new_page = out.add_blank_page(
                page_size=(float(width_pt), float(height_pt))
            )
            new_page.Resources = Dictionary(
                XObject=Dictionary(Im0=image_obj),
                Font=Dictionary(F1=font),
            )
            new_page.Contents = out.make_stream(b"\n".join(content))
        buf = io.BytesIO()
        out.save(buf)
        rebuilt = buf.getvalue()
    except Exception as exc:
        if getattr(exc, "error_code", None):
            raise
        _fail(
            "unsupported_format",
            "card digits in text layer cannot be masked reliably",
        )
    finally:
        doc.close()
    if _output_has_card_digits(rebuilt):
        _fail(
            "unsupported_format",
            "card digits in text layer cannot be masked reliably",
        )
    return rebuilt


def _review_item(
    item_id: str, stage: str, reason: str, severity: str = "blocking",
    field_name: str | None = None, page: int | None = None,
) -> dict[str, Any]:
    item: dict[str, Any] = {
        "item_id": item_id[:128],
        "stage": stage[:64],
        "reason": reason[:512],
        "severity": severity,
    }
    if field_name:
        item["field_name"] = field_name[:128]
    if page:
        item["page"] = page
    return item


def run(ctx: Any) -> dict[str, Any]:
    try:
        return _run(ctx)
    finally:
        # M5: decrypted plaintext and every job-tmp intermediate
        # are deleted on completion and on failure alike.
        _wipe_job_tmp(ctx)


def _run(ctx: Any) -> dict[str, Any]:
    started = time.monotonic()
    args = dict(ctx.args or {})
    engine_req = args.get("engine", "auto")
    mode = args.get("mode", "skip_text")
    output_type = args.get("output_type", "pdfa-2b")
    languages = args.get("languages") or ["auto"]
    sidecars = args.get("sidecars") or []
    extract_kv = args.get("extract_kv", "none")
    mask_card_digits = args.get("mask_card_digits", True)

    if not isinstance(mask_card_digits, bool):
        _fail("validation_failed", "mask_card_digits must be boolean")
    if engine_req not in _ENGINES:
        # Includes any rapidocr_tiny smuggling attempt: tiny is not in
        # the frozen enum and is hard-rejected for ja/zh/auto.
        _fail("validation_failed", f"unsupported ocr engine: {engine_req!r}")
    if mode not in _MODES:
        _fail("validation_failed", f"unsupported ocr mode: {mode!r}")
    if output_type not in ("pdfa-2b", "pdf"):
        _fail("validation_failed", f"unsupported output_type: {output_type!r}")
    if not isinstance(languages, list) or not languages:
        _fail("validation_failed", "languages must be a non-empty list")
    if not isinstance(sidecars, list):
        _fail("validation_failed", "sidecars must be a list")
    for kind in sidecars:
        if kind not in _SIDECARS:
            _fail("validation_failed", f"unsupported sidecar: {kind!r}")
    if extract_kv not in ("none", "receipt"):
        _fail("validation_failed", f"unsupported extract_kv: {extract_kv!r}")
    if not all(isinstance(ln, str) for ln in languages):
        _fail("validation_failed", "languages must be strings")

    # Supported languages only, consistently on every engine: an
    # unsupported language (e.g. fr) is missing_dependency whether
    # the caller picked rapidocr or tesseract -- never a silent
    # fallback to eng on one path and an error on the other.
    for token in languages:
        key = str(token).strip().lower()
        primary = key.split("-")[0].split("_")[0]
        if key not in ocr_tesseract.LANGUAGE_MAP and primary not in (
            "auto", "en", "ja", "zh", "eng", "jpn", "chi",
        ):
            _fail(
                "missing_dependency",
                f"no pinned OCR language support for {token!r}",
                hint="check_capabilities",
            )

    # Engine routing (locked): auto/small -> RapidOCR small primary;
    # medium explicit escalation only; tesseract explicit only
    # (engine token or vertical-Japanese language request).
    vertical = ocr_tesseract.is_vertical_request(languages)
    if engine_req == "tesseract" or vertical:
        engine_kind = "tesseract"
        model_size = None
    elif engine_req == "rapidocr_medium":
        engine_kind = "rapidocr"
        model_size = "medium"
    else:
        engine_kind = "rapidocr"
        model_size = "small"
    if engine_kind == "rapidocr":
        try:
            ocr_rapid.check_router(model_size, languages)
            # Fail fast on missing/unverified models before OCRmyPDF.
            ocr_rapid.resolve_models(Path(ctx.models_dir), model_size)
        except ocr_rapid.RouterReject as exc:
            _fail("validation_failed", str(exc))
        except ocr_rapid.ModelMissing as exc:
            _fail("model_missing", str(exc), hint="check_capabilities")
    else:
        if not ocr_tesseract.available():
            _fail(
                "missing_dependency",
                "tesseract binary is not installed",
                hint="check_capabilities",
            )
        try:
            tess_langs = ocr_tesseract.tesseract_languages(languages)
        except ocr_tesseract.MissingDependency as exc:
            _fail("missing_dependency", str(exc), hint="check_capabilities")

    data = _resolve_artifact(ctx, args.get("source"))
    kind = _sniff(data)
    if kind == "unknown":
        _fail("unsupported_format", "source is not a PDF or supported image")
    password = _password(ctx, args)
    image_dpi = None
    if kind == "pdf":
        pdf_bytes, page_count, _encrypted = _prepare_pdf(ctx, data, password)
        input_name = "input.pdf"
        input_bytes = pdf_bytes
    else:
        if password:
            _fail("validation_failed", "password_ref given for an image source")
        _w, _h, image_dpi = _image_info(data)
        page_count = 1
        input_name = "input.img"
        input_bytes = data
    ctx.progress(0, page_count, "ocr")

    tmp_dir = Path(ctx.tmp_dir)
    tmp_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    input_path = _write_tmp(ctx, input_name, input_bytes)
    output_path = tmp_dir / "output.pdf"
    lines_dir = tmp_dir / "lines"
    lines_dir.mkdir(parents=True, exist_ok=True, mode=0o700)

    if engine_kind == "rapidocr":
        ocr_engine = "rapidocr"
        # Language tokens for OCRmyPDF validation; the rec model
        # itself is multilingual (ja/zh/en).
        try:
            ocr_langs = ocr_tesseract.tesseract_languages(languages)
        except ocr_tesseract.MissingDependency as exc:
            _fail("missing_dependency", str(exc), hint="check_capabilities")
        ocr_langs = [ln for ln in ocr_langs if ln != "jpn_vert"] or ["eng"]
        plugin_path = _WORKER_DIR / "engines" / "ocr_rapid.py"
        extra_env = {
            "REMOTE_MCP_OCR_PLUGIN": "1",
            "REMOTE_MCP_OCR_MODELS_DIR": str(ctx.models_dir),
            "REMOTE_MCP_OCR_ENGINE_SIZE": model_size,
            "REMOTE_MCP_OCR_LINES_DIR": str(lines_dir),
            "REMOTE_MCP_OCR_MASK_CARD_DIGITS": (
                "1" if mask_card_digits else "0"
            ),
        }
    else:
        ocr_engine = "tesseract"
        ocr_langs = tess_langs
        plugin_path = None
        extra_env = {}

    deadline_ms = int(getattr(ctx, "deadline_ms", 0) or 0)
    # One budget for the whole op (M4): OCRmyPDF and every
    # per-page tesseract TSV call draw down the same deadline.
    if deadline_ms > 0:
        deadline_end = started + deadline_ms / 1000.0 - 5.0
    else:
        deadline_end = started + 600.0
    timeout_sec = deadline_end - time.monotonic()
    if timeout_sec <= 0.05:
        _fail("timeout", "operation deadline exceeded before OCR")

    # Live per-page progress: RapidOCR reports each
    # finished page atomically as lines/page-*.json, so poll those
    # while OCRmyPDF runs, clamped to page_count - 1 until PDF/A
    # assembly finishes. Tesseract has no per-page artifact during
    # OCRmyPDF; never fabricate progress for it.
    on_poll = None
    if engine_kind == "rapidocr":
        last_done = 0

        def _poll_rapid_progress() -> None:
            nonlocal last_done
            # .json.tmp does not match page-*.json; only atomically
            # finished pages count.
            done = sum(1 for _ in lines_dir.glob("page-*.json"))
            clamped = min(done, max(0, page_count - 1))
            if clamped > last_done:
                last_done = clamped
                ctx.progress(last_done, page_count, "ocr")

        on_poll = _poll_rapid_progress
    try:
        pdfa.run_ocrmypdf(
            input_path=input_path,
            output_path=output_path,
            tmp_dir=tmp_dir,
            mode=mode,
            output_type=output_type,
            ocr_engine=ocr_engine,
            languages=ocr_langs,
            plugin_path=plugin_path,
            extra_env=extra_env,
            image_dpi=(image_dpi or 300) if kind == "image" else None,
            timeout_sec=timeout_sec,
            on_poll=on_poll,
        )
    except pdfa.OcrTimeout:
        _fail("timeout", "operation deadline exceeded during OCR")
    except pdfa.MissingDependency as exc:
        _fail("missing_dependency", str(exc), hint="check_capabilities")
    if engine_kind == "rapidocr":
        ctx.progress(page_count, page_count, "ocr")

    output_bytes = _normalize_ocr_metadata(output_path.read_bytes())

    # Lines + ocr_ran accuracy (M1): plugin-reported pages are the
    # pages RapidOCR actually OCR'd (a reported empty page still
    # counts as OCR ran); tesseract pages get real TSV scores,
    # never the graft re-read as born-digital score 1.0. Born-
    # digital lines (score 1.0, the document's own text) supplement
    # only pages OCR did not touch under skip_text.
    plugin_files = sorted(lines_dir.glob("page-*.json"))
    plugin_pages: set[int] = set()
    lines: list[dict[str, Any]] = []
    for page_file in plugin_files:
        m = re.search(r"page-(\d+)\.json$", page_file.name)
        if m:
            plugin_pages.add(int(m.group(1)))
        try:
            lines.extend(json.loads(page_file.read_text(encoding="utf-8")))
        except (OSError, ValueError):
            continue
    input_born: list[dict[str, Any]] = (
        _born_digital_lines(input_bytes) if kind == "pdf" else []
    )
    born_pages = {int(ln.get("page", 1)) for ln in input_born}
    if engine_kind == "tesseract":
        if kind == "image" or mode == "force_ocr":
            ocr_pages = set(range(1, page_count + 1))
        elif mode == "redo_ocr":
            ocr_pages = set(range(1, page_count + 1))
        else:  # skip_text: OCR only pages without a text layer
            ocr_pages = set(range(1, page_count + 1)) - born_pages
        ocr_ran = bool(ocr_pages)
        tsv_lines: list[dict[str, Any]] = []
        if ocr_pages:
            # OCRmyPDF is done; the per-page TSV pass is the last
            # step. Keep total == page_count constant (Go
            # Store.Progress rejects total shrink / done regression).
            ctx.progress(
                max(0, page_count - 1), page_count, "ocr_tsv"
            )
            tsv_lines = _tesseract_lines(
                ctx, input_bytes, kind, languages, deadline_end,
                pages=ocr_pages,
            )
            ctx.progress(page_count, page_count, "ocr")
        else:
            ctx.progress(page_count, page_count, "ocr")
        if tsv_lines:
            lines = tsv_lines
        elif ocr_pages:
            # TSV produced nothing (blank page or TSV failure):
            # fall back to the graft text with score 0.0 -- never
            # fabricated born-digital 1.0 for OCR'd pages.
            graft = _born_digital_lines(output_bytes)
            lines = [
                {**ln, "score": 0.0}
                for ln in graft
                if int(ln.get("page", 1)) in ocr_pages
            ]
        lines = lines + [
            ln for ln in input_born
            if int(ln.get("page", 1)) not in ocr_pages
        ]
        lines.sort(key=lambda ln: int(ln.get("page", 1)))
    else:
        ocr_ran = bool(plugin_files)
        lines = lines + [
            ln for ln in input_born
            if int(ln.get("page", 1)) not in plugin_pages
        ]
        lines.sort(key=lambda ln: int(ln.get("page", 1)))

    # B2: never ship card digits in the derivative text layer,
    # unless the caller explicitly opted out per call
    # (mask_card_digits=false, private archives). extracted_fields
    # remains always masked in receipt_kv either way.
    card_layer_masked = False
    if mask_card_digits and _output_has_card_digits(output_bytes):
        output_bytes = _normalize_ocr_metadata(
            _rebuild_masked_pdf(output_bytes, lines)
        )
        card_layer_masked = True

    # PDF/A verdict (advisory; claim_unverified until U2.0c).
    review_items: list[dict[str, Any]] = []
    if output_type == "pdfa-2b":
        check = pdfa.check_pdfa(output_bytes)
        pdfa_verdict = check["verdict"]
        review_items.append(
            _review_item(
                "pdfa-claim",
                "pdfa",
                "pdfa_claim_unverified: pikepdf.pdfa advisory verdict "
                f"{pdfa_verdict}; veraPDF-verified PDF/A-2b claim is "
                "gated on U2.0c",
                severity="warning" if pdfa_verdict == "pass" else "blocking",
            )
        )
    else:
        check = {"verdict": "not_requested", "claim_status": pdfa.CLAIM_UNVERIFIED}
        pdfa_verdict = "not_requested"

    if card_layer_masked:
        review_items.append(
            _review_item(
                "card-text-layer-masked",
                "ocr",
                "card_digits_masked: retained/grafted text layer "
                "contained card digits; derivative rebuilt with a "
                "masked text layer (metadata/annotations dropped)",
                severity="warning",
            )
        )
    if not lines:
        review_items.append(
            _review_item(
                "ocr-no-text",
                "ocr",
                "no_text_found: no OCR or text-layer lines were produced",
            )
        )

    extracted_fields = None
    kv_language = None
    if extract_kv == "receipt":
        primary_lang = next(
            (ln for ln in languages if str(ln).lower() != "auto"), "auto"
        )
        kv = receipt_kv.extract_kv(lines, primary_lang)
        extracted_fields = kv["fields"]
        kv_language = kv["language"]
        for reason in kv["review_reasons"]:
            review_items.append(
                _review_item(
                    f"kv-{reason}",
                    "kv",
                    f"receipt_kv_review: {reason}",
                    field_name=_kv_field_for_reason(reason),
                )
            )

    produced = [_produced(ctx, "output.pdf", output_bytes, "application/pdf", "output")]
    sidecar_ids: dict[str, str] = {}
    for sidecar in sidecars:
        payload, media = _sidecar_bytes(
            sidecar, lines, mask_card_digits=mask_card_digits
        )
        entry = _produced(
            ctx, f"sidecar.{sidecar}", payload, media, "sidecar"
        )
        produced.append(entry)
        sidecar_ids[sidecar] = "sha256:" + entry["sha256"]

    mean_score = (
        sum(float(ln.get("score", 0.0)) for ln in lines) / len(lines)
        if lines
        else 0.0
    )
    components: dict[str, Any] = {
        "engine": engine_req,
        "engine_used": engine_kind,
        "tesseract_used": engine_kind == "tesseract",
        "mode": mode,
        "output_type": output_type,
        "pages": page_count,
        "lines": len(lines),
        "ocr_ran": ocr_ran,
        "card_text_layer_masked": card_layer_masked,
        "mask_card_digits": mask_card_digits,
        "pdfa_verdict": pdfa_verdict,
        "pdfa_claim": pdfa.CLAIM_UNVERIFIED,
        "pdfa_validator": "pikepdf.pdfa",
        "verapdf_verified": False,
        "en_kv_always_review": receipt_kv.EN_KV_ALWAYS_REVIEW,
    }
    if model_size:
        components["model"] = f"rapidocr-ppocrv6-{model_size}+ppocrv4-cls"
        components["limit_side_len"] = ocr_rapid.LIMIT_SIDE_LEN
        components["box_thresh"] = ocr_rapid.BOX_THRESH
        components["unclip_ratio"] = ocr_rapid.UNCLIP_RATIO
    if kv_language:
        components["kv_language"] = kv_language

    data_out: dict[str, Any] = {
        "job_id": _job_id(ctx),
        "state": "completed",
        "output_artifact_id": "sha256:" + produced[0]["sha256"],
        "pdfa_verdict": pdfa_verdict,
        "confidence_summary": {
            "stage": "ocr",
            "calibration_status": "uncalibrated",
            "score": round(max(0.0, min(1.0, mean_score)), 4),
            "components": components,
        },
        "needs_review": bool(review_items),
        "sidecar_artifact_ids": sidecar_ids,
        "content_warning": "untrusted_document_text",
        "review_items": review_items[:256],
    }
    if extracted_fields is not None:
        data_out["extracted_fields"] = extracted_fields
    return {"data": data_out, "produced_files": produced}


def _kv_field_for_reason(reason: str) -> str | None:
    if reason.startswith("total") or reason.startswith("arithmetic"):
        return "total"
    if reason.startswith("date"):
        return "date"
    if reason.startswith("merchant"):
        return "merchant"
    if reason.startswith("tax"):
        return "tax_total"
    if reason.startswith("currency"):
        return "currency"
    if reason.startswith("items") or reason.startswith("item"):
        return "line_items"
    if reason.startswith("subtotal"):
        return "subtotal"
    return None


def _tesseract_lines(
    ctx: Any,
    input_bytes: bytes,
    kind: str,
    languages: list[str],
    deadline_end: float,
    pages: set[int] | None = None,
) -> list[dict[str, Any]]:
    """Direct Tesseract TSV lines with real scores (M1).

    Per-page timeout draws down the shared op deadline (M4);
    page geometry is capped before rasterizing (M3); a tesseract
    timeout is classified ``timeout``, not missing_dependency.
    """
    tmp_dir = Path(ctx.tmp_dir)
    lines: list[dict[str, Any]] = []

    def remaining() -> float:
        budget = deadline_end - time.monotonic()
        if budget <= 0.05:
            _fail("timeout", "operation deadline exceeded during OCR")
        return budget

    try:
        if kind == "image":
            path = _write_tmp(ctx, "tess-input.img", input_bytes)
            return ocr_tesseract.ocr_image_tsv(
                path, languages, timeout_sec=remaining(),
                tmp_dir=tmp_dir,
            )
        import pypdfium2 as pdfium

        # M3: raw-mediabox/400-dpi + image XObject caps pre-render.
        _check_pdf_bytes_geometry(input_bytes)
        doc = pdfium.PdfDocument(input_bytes)
        try:
            for index in range(min(len(doc), _MAX_PAGES)):
                if pages is not None and (index + 1) not in pages:
                    continue
                page = doc[index]
                width_pt, height_pt = page.get_size()
                if (
                    width_pt > _MAX_PAGE_DIM_PT
                    or height_pt > _MAX_PAGE_DIM_PT
                    or (width_pt * _CAP_SCALE)
                    * (height_pt * _CAP_SCALE)
                    > _MAX_RENDER_PIXELS
                ):
                    _fail(
                        "resource_limit",
                        "PDF page geometry exceeds cap",
                    )
                bitmap = page.render(scale=_RENDER_SCALE)
                image = bitmap.to_pil()
                path = tmp_dir / f"tess-page-{index + 1:04d}.png"
                image.save(path)
                lines.extend(
                    ocr_tesseract.ocr_image_tsv(
                        path,
                        languages,
                        timeout_sec=remaining(),
                        tmp_dir=tmp_dir,
                        page=index + 1,
                    )
                )
        finally:
            doc.close()
    except ocr_tesseract.OcrTimeout:
        _fail("timeout", "operation deadline exceeded during OCR")
    except ocr_tesseract.MissingDependency as exc:
        _fail("missing_dependency", str(exc), hint="check_capabilities")
    except Exception as exc:
        if getattr(exc, "error_code", None):
            raise
        return lines
    return lines
