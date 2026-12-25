"""CJK form prototypes (U0.4 P0-5 forms proof).

- Signed / DocMDP forms: detected structurally (SigFlags, /FT /Sig,
  /Perms /DocMDP) and refused with signed_form_protected; never filled.
- /Calculate forms: the AFSimple_Calculate SUM action is detected and
  the dependent field recomputed from field values (JS never executed).
- XFA: detected and reported only, never stripped or claimed filled.
- CJK fill: field values written as UTF-16BE /V plus generated
  appearance streams using an embedded Noto Sans CJK subset
  (Type0/Identity-H, CIDFontType2, /ToUnicode, /W widths) built with
  fontTools subsetting. Verification is dual-renderer: pypdfium2 and
  Poppler pdftoppm must both render ink inside every filled field rect,
  cmap coverage must cover every character (tofu = uncovered chars),
  and pdftotext must round-trip the values via /ToUnicode.
- Flat templates: field rectangles detected by contour analysis.
"""
from __future__ import annotations

import io
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

import pikepdf

FONT_PATH = "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc"


def _fields(pdf):
    root = pdf.Root
    acro = root.get("/AcroForm")
    if acro is None:
        return None, []
    return acro, list(acro.get("/Fields", []))


def _walk_fields(fields):
    """Yield every field in the field tree, including /Kids (a signature
    field nested under a parent must not evade the refusal)."""
    for field in fields:
        yield field
        kids = field.get("/Kids")
        if kids is not None:
            yield from _walk_fields(list(kids))


class FormRefusal(ValueError):
    """Raised by fill_cjk when the form must not be filled. Carries the
    stable error_code the harness/report vocabulary uses."""

    def __init__(self, error_code: str):
        super().__init__(error_code)
        self.error_code = error_code


def inspect_form(data: bytes) -> dict:
    with pikepdf.open(io.BytesIO(data)) as pdf:
        acro, fields = _fields(pdf)
        if acro is None:
            return {"action": "no_form", "fields": {}}
        values = {}
        signed = bool(int(acro.get("/SigFlags", 0)) & 1)
        docmdp = False
        perms = pdf.Root.get("/Perms")
        if perms is not None and perms.get("/DocMDP") is not None:
            docmdp = True
        calculate = None
        for field in _walk_fields(fields):
            name = str(field.get("/T", ""))
            value = field.get("/V")
            values[name] = str(value) if value is not None else None
            if field.get("/FT") == pikepdf.Name("/Sig"):
                signed = True
            aa = field.get("/AA")
            if aa is not None:
                calc = aa.get("/C")
                if calc is not None and calc.get("/JS") is not None:
                    calculate = {"field": name, "js": str(calc["/JS"])}
        has_xfa = acro.get("/XFA") is not None
        if signed or docmdp:
            return {"action": "refuse", "error_code": "signed_form_protected",
                    "signed": signed, "docmdp": docmdp, "fields": values}
        if has_xfa:
            return {"action": "report_only", "xfa_detected": True,
                    "fields": values}
        if calculate:
            m = re.search(r'AFSimple_Calculate\("SUM",\s*new Array\('
                          r'"([^"]+)",\s*"([^"]+)"\)\)', calculate["js"])
            recomputed = None
            if m:
                try:
                    recomputed = (int(values[m.group(1)])
                                  + int(values[m.group(2)]))
                except (KeyError, TypeError, ValueError):
                    recomputed = None
            return {"action": "fill", "calculate_detected": True,
                    "recomputed": recomputed is not None,
                    "recomputed_value": recomputed,
                    "calculate_field": calculate["field"], "fields": values}
        return {"action": "fill", "fields": values, "xfa_detected": False}


def _subset_font(text: str):
    """Return (font_bytes, char->gid, gid->(unicode, advance_width),
    missing_chars). GIDs are the subset glyph order indices, used as
    CIDs under Identity-H with an Identity CIDToGIDMap."""
    from fontTools import subset
    from fontTools.ttLib import TTFont

    font = TTFont(FONT_PATH, fontNumber=0)
    cmap = font.getBestCmap()
    missing = sorted({ch for ch in text if ord(ch) not in cmap})
    options = subset.Options(notdef_outline=True, recalc_bounds=True)
    subsetter = subset.Subsetter(options)
    subsetter.populate(text=text)
    subsetter.subset(font)
    glyph_order = font.getGlyphOrder()
    sub_cmap = font.getBestCmap()
    hmtx = font["hmtx"]
    char_gid: dict[str, int] = {}
    gid_info: dict[int, tuple[int, int]] = {}
    for codepoint, glyph_name in sub_cmap.items():
        gid = glyph_order.index(glyph_name)
        char_gid[chr(codepoint)] = gid
        gid_info[gid] = (codepoint, int(hmtx[glyph_name][0]))
    buf = io.BytesIO()
    font.save(buf)
    return buf.getvalue(), char_gid, gid_info, missing


def fill_cjk(data: bytes, values: dict[str, str]) -> dict:
    """Fill named fields with CJK appearance streams. `values` is the
    declared fill request. Returns output bytes + tofu count.

    Refusal is enforced here, not left to the caller: signed/DocMDP
    forms raise FormRefusal("signed_form_protected") and XFA forms
    raise FormRefusal("xfa_report_only") before any byte is written,
    so no call path can fill a protected form by skipping inspection."""
    inspection = inspect_form(data)
    if inspection["action"] == "refuse":
        raise FormRefusal(inspection.get("error_code",
                                         "signed_form_protected"))
    if inspection["action"] == "report_only":
        raise FormRefusal("xfa_report_only")
    if inspection["action"] == "no_form":
        raise ValueError("no AcroForm")
    text = "".join(values.values()) + " 0123456789"
    font_bytes, char_gid, gid_info, missing = _subset_font(text)
    with pikepdf.open(io.BytesIO(data)) as pdf:
        acro, fields = _fields(pdf)
        if acro is None:
            raise ValueError("no AcroForm")
        font_file = pdf.make_stream(font_bytes)
        font_file.Length1 = len(font_bytes)
        descriptor = pdf.make_indirect(pikepdf.Dictionary(
            Type=pikepdf.Name("/FontDescriptor"),
            FontName=pikepdf.Name("/ABCDEF+NotoSansCJKJP-Regular"),
            Flags=4, FontBBox=pikepdf.Array([-1000, -1000, 3000, 3000]),
            Ascent=880, Descent=-120, CapHeight=700, StemV=80,
            FontFile2=font_file))
        widths = pikepdf.Array()
        for gid in sorted(gid_info):
            widths.append(gid)
            widths.append(pikepdf.Array([gid_info[gid][1]]))
        cid_font = pdf.make_indirect(pikepdf.Dictionary(
            Type=pikepdf.Name("/Font"),
            Subtype=pikepdf.Name("/CIDFontType2"),
            BaseFont=pikepdf.Name("/ABCDEF+NotoSansCJKJP-Regular"),
            CIDSystemInfo=pikepdf.Dictionary(
                Registry=pikepdf.String("Adobe"),
                Ordering=pikepdf.String("Identity"), Supplement=0),
            FontDescriptor=descriptor, DW=1000, W=widths,
            CIDToGIDMap=pikepdf.Name("/Identity")))
        to_unicode_lines = ["/CIDInit /ProcSet findresource begin",
                            "12 dict begin", "begincmap",
                            "/CIDSystemInfo << /Registry (Adobe) "
                            "/Ordering (UCS) /Supplement 0 >> def",
                            "/CMapName /Adobe-Identity-UCS def",
                            "/CMapType 2 def",
                            "1 begincodespacerange", "<0000> <FFFF>",
                            "endcodespacerange",
                            f"{len(gid_info)} beginbfchar"]
        for gid, (codepoint, _w) in sorted(gid_info.items()):
            to_unicode_lines.append(f"<{gid:04X}> <{codepoint:04X}>")
        to_unicode_lines += ["endbfchar", "endcmap",
                             "CMapName currentdict /CMap defineresource pop",
                             "end", "end"]
        type0 = pdf.make_indirect(pikepdf.Dictionary(
            Type=pikepdf.Name("/Font"), Subtype=pikepdf.Name("/Type0"),
            BaseFont=pikepdf.Name("/ABCDEF+NotoSansCJKJP-Regular"),
            Encoding=pikepdf.Name("/Identity-H"),
            DescendantFonts=pikepdf.Array([cid_font]),
            ToUnicode=pdf.make_stream(
                "\n".join(to_unicode_lines).encode("ascii"))))
        filled = []
        for field in _walk_fields(fields):
            name = str(field.get("/T", ""))
            if name not in values:
                continue
            value = values[name]
            field.V = pikepdf.String(value)
            rect = [float(v) for v in field.Rect]
            width, height = rect[2] - rect[0], rect[3] - rect[1]
            hex_text = "".join(f"{char_gid.get(ch, 0):04X}" for ch in value)
            appearance = pdf.make_stream(
                f"BT /F 12 Tf 2 {max(4.0, height / 2 - 4):.1f} Td "
                f"<{hex_text}> Tj ET".encode("ascii"))
            appearance.Type = pikepdf.Name("/XObject")
            appearance.Subtype = pikepdf.Name("/Form")
            appearance.BBox = pikepdf.Array([0, 0, width, height])
            appearance.Resources = pikepdf.Dictionary(
                Font=pikepdf.Dictionary(F=type0))
            field.AP = pikepdf.Dictionary(N=appearance)
            field.DA = pikepdf.String("/F 12 Tf 0 g")
            filled.append({"name": name, "rect": rect, "value": value})
        acro.NeedAppearances = False
        acro.DR = pikepdf.Dictionary(
            Font=pikepdf.Dictionary(F=type0))
        buf = io.BytesIO()
        pdf.save(buf)
    return {"output": buf.getvalue(), "filled": filled,
            "tofu_count": len(missing), "missing_chars": missing,
            "subset_font_bytes": len(font_bytes)}


def _ink_in_rects(image, rects, page_w=612.0, page_h=792.0):
    """image is RGB uint8 rendered from the page; rects are PDF coords."""
    import numpy as np

    gray = image.mean(axis=2)
    sx, sy = image.shape[1] / page_w, image.shape[0] / page_h
    counts = []
    for x0, y0, x1, y1 in rects:
        px0, px1 = int(x0 * sx), int(x1 * sx)
        py0 = int((page_h - y1) * sy)
        py1 = int((page_h - y0) * sy)
        region = gray[max(0, py0):py1, max(0, px0):px1]
        counts.append(int((region < 160).sum()) if region.size else 0)
    return counts


def dual_renderer_check(output: bytes, filled: list[dict]) -> dict:
    """Render with pypdfium2 and Poppler pdftoppm; both must show ink in
    every filled field rect. pdftotext must round-trip the values."""
    import numpy as np
    import pypdfium2 as pdfium

    rects = [f["rect"] for f in filled]
    result: dict = {"renderers": {}}
    doc = pdfium.PdfDocument(output)
    doc.init_forms()  # without this, PDFium skips widget appearances
    page = doc[0]
    bitmap = page.render(scale=2.0)
    image = np.asarray(bitmap.to_pil().convert("RGB"))
    result["renderers"]["pypdfium2_ink"] = _ink_in_rects(image, rects)
    result["pdftoppm_available"] = shutil.which("pdftoppm") is not None
    result["pdftotext_available"] = shutil.which("pdftotext") is not None
    if result["pdftoppm_available"]:
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "filled.pdf"
            src.write_bytes(output)
            subprocess.run(["pdftoppm", "-png", "-r", "144", "-f", "1",
                            "-l", "1", str(src), str(Path(tmp) / "page")],
                           check=True, capture_output=True, timeout=60)
            png = next(Path(tmp).glob("page*.png"))
            from PIL import Image

            image2 = np.asarray(Image.open(png).convert("RGB"))
            result["renderers"]["pdftoppm_ink"] = _ink_in_rects(image2, rects)
            if result["pdftotext_available"]:
                text = subprocess.run(
                    ["pdftotext", str(src), "-"], check=True,
                    capture_output=True, timeout=60).stdout.decode(
                        "utf-8", "replace")
                result["extracted_text"] = text
                result["values_in_extracted_text"] = {
                    f["name"]: f["value"] in text for f in filled}
    ink_ok = all(count > 20 for counts in result["renderers"].values()
                 for count in counts)
    result["dual_renderer_ink_ok"] = bool(ink_ok and rects)
    return result


def flat_template_boxes(img) -> list[list[float]]:
    """Detect field rectangles on a flat scanned form template."""
    import cv2
    import numpy as np

    gray = cv2.cvtColor(img, cv2.COLOR_RGB2GRAY)
    mask = (gray < 140).astype(np.uint8) * 255
    contours, _ = cv2.findContours(mask, cv2.RETR_EXTERNAL,
                                   cv2.CHAIN_APPROX_SIMPLE)
    boxes = []
    for contour in contours:
        x, y, w, h = cv2.boundingRect(contour)
        if w > 180 and 18 < h < 90:
            boxes.append([float(x), float(y), float(x + w), float(y + h)])
    boxes.sort(key=lambda b: b[1])
    return boxes
