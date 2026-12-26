"""CJK Type0 appearance generation for form filling (U3.2).

Field appearances are generated, never delegated to a viewer
(``NeedAppearances`` is only used when the caller explicitly selects
that strategy): text is laid out into the widget rectangle and drawn
with an embedded, subsetted Noto Sans CJK font as a Type0 /
Identity-H composite font (CIDFontType2 descendant, Identity
CIDToGIDMap, ``/W`` widths, ``/ToUnicode`` CMap), so both PDFium and
Poppler render the same glyphs and text extraction round-trips the
value. Subset naming follows the OFL convention: a six-letter tag,
``+``, then the original PostScript name (``ABCDEF+NotoSansCJK...``);
the tag is derived deterministically from the subset text so the
same fill produces the same font name.

Font discovery is fail-closed: ``REMOTE_MCP_CJK_FONT`` override, then
the models mount, then the standard system Noto Sans CJK locations.
No font is ever downloaded. When no CJK font is available, WinAnsi
(ASCII/Latin-1) values fall back to the non-embedded Helvetica base-14
font, and anything else raises :class:`FontMissing` instead of
rendering tofu. Characters the selected face does not cover raise
:class:`UnmappedGlyphs` for the same reason: a filled form with
``.notdef`` boxes is a defective output, not a partial success.
"""

from __future__ import annotations

import hashlib
import io
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

_FONT_CANDIDATES = (
    "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
    "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.otf",
    "/usr/share/fonts/truetype/noto/NotoSansCJK-Regular.ttc",
    "/usr/share/fonts/noto-cjk/NotoSansCJK-Regular.ttc",
    "/usr/share/fonts/google-noto-cjk/NotoSansCJK-Regular.ttc",
    "/usr/share/fonts/opentype/noto/NotoSansCJKjp-Regular.otf",
    "/usr/share/fonts/opentype/noto/NotoSansCJKsc-Regular.otf",
)


class FontMissing(Exception):
    """No usable CJK font for text that needs one."""


class UnmappedGlyphs(Exception):
    def __init__(self, chars: list[str]):
        super().__init__("unmapped glyphs: " + "".join(chars))
        self.chars = chars


def find_cjk_font(models_dir: Any = None) -> Path | None:
    override = os.environ.get("REMOTE_MCP_CJK_FONT", "").strip()
    if override:
        # An explicit override is authoritative: a missing override
        # fails closed instead of silently using a different font.
        path = Path(override)
        return path if path.is_file() else None
    candidates: list[Path] = []
    if models_dir:
        base = Path(models_dir)
        candidates += [
            base / "NotoSansCJK-Regular.ttc",
            base / "NotoSansCJK-Regular.otf",
            base / "fonts" / "NotoSansCJK-Regular.ttc",
        ]
    candidates += [Path(p) for p in _FONT_CANDIDATES]
    for path in candidates:
        try:
            if path.is_file() and not path.is_symlink():
                return path
            if path.is_file():
                return path
        except OSError:
            continue
    return None


def needs_cjk_font(text: str) -> bool:
    """True when WinAnsi/Helvetica cannot represent the text."""
    try:
        text.encode("cp1252")
        return False
    except UnicodeEncodeError:
        return True


@dataclass
class Subset:
    font_bytes: bytes
    char_cid: dict[str, int]
    cid_info: dict[int, tuple[int, int]]  # cid -> (codepoint, width/1000em)
    base_name: str
    ascent: int
    descent: int
    bbox: tuple[int, int, int, int]

    def width(self, text: str, size: float) -> float:
        total = 0
        for ch in text:
            cid = self.char_cid.get(ch)
            total += self.cid_info[cid][1] if cid in self.cid_info else 1000
        return total * size / 1000.0


def _script_preference(text: str) -> str:
    if any("\u3040" <= ch <= "\u30ff" for ch in text):
        return "JP"
    if any("\uac00" <= ch <= "\ud7a3" for ch in text):
        return "KR"
    return ""


def _load_face(font_path: Path, text: str):
    """Pick the TTC face covering the most of ``text`` (script tie-break)."""
    from fontTools.ttLib import TTFont

    wanted = {ord(ch) for ch in text if ch not in "\r\n\t"}
    preference = _script_preference(text)
    best = None  # (coverage, preference_hit, -index, font)
    index = 0
    while index < 16:
        try:
            font = TTFont(str(font_path), fontNumber=index, lazy=True)
        except Exception:
            break
        try:
            cmap = font.getBestCmap() or {}
            coverage = len(wanted & set(cmap))
            name = ""
            try:
                name = font["name"].getDebugName(6) or ""
            except Exception:
                name = ""
            pref = 1 if preference and preference in name.upper() else 0
            candidate = (coverage, pref, -index, font)
            if best is None or candidate[:3] > best[:3]:
                if best is not None:
                    best[3].close()
                best = candidate
            else:
                font.close()
        except Exception:
            font.close()
        index += 1
        if font_path.suffix.lower() != ".ttc":
            break
    if best is None:
        raise FontMissing(f"could not load font {font_path.name}")
    return best[3]


def subset_font(text: str, font_path: Path) -> Subset:
    """Subset ``font_path`` to ``text``; CIDs are subset glyph indices."""
    try:
        from fontTools import subset
    except Exception as exc:
        raise FontMissing("fontTools is not available for CJK subsetting") \
            from exc
    # Always include space and digits so comb/number layout and any
    # viewer-side editing of the filled field keep working glyphs,
    # plus "*" so password masking always has its mask glyph (the
    # caller masks password values before subsetting, so the tables
    # carry the mask, never the password's own character set).
    glyph_text = "".join(sorted(set(text) | set(" 0123456789.,-+*")))
    font = _load_face(font_path, glyph_text)
    try:
        cmap = font.getBestCmap() or {}
        missing = sorted(
            {ch for ch in text if ch not in "\r\n\t" and ord(ch) not in cmap}
        )
        if missing:
            raise UnmappedGlyphs(missing)
        upem = int(font["head"].unitsPerEm) or 1000
        hhea = font["hhea"]
        ascent = round(int(hhea.ascent) * 1000 / upem)
        descent = round(int(hhea.descent) * 1000 / upem)
        head = font["head"]
        bbox = tuple(
            round(int(v) * 1000 / upem)
            for v in (head.xMin, head.yMin, head.xMax, head.yMax)
        )
        ps_name = ""
        try:
            ps_name = font["name"].getDebugName(6) or ""
        except Exception:
            ps_name = ""
        ps_name = re.sub(r"[^A-Za-z0-9-]", "", ps_name) or "NotoSansCJK"
        options = subset.Options(notdef_outline=True, recalc_bounds=True)
        subsetter = subset.Subsetter(options)
        subsetter.populate(text=glyph_text)
        subsetter.subset(font)
        glyph_order = font.getGlyphOrder()
        sub_cmap = font.getBestCmap() or {}
        hmtx = font["hmtx"]
        char_cid: dict[str, int] = {}
        cid_info: dict[int, tuple[int, int]] = {}
        for codepoint, glyph_name in sub_cmap.items():
            gid = glyph_order.index(glyph_name)
            char_cid[chr(codepoint)] = gid
            advance = int(hmtx[glyph_name][0])
            cid_info[gid] = (codepoint, round(advance * 1000 / upem))
        buf = io.BytesIO()
        font.save(buf)
        font_bytes = buf.getvalue()
    finally:
        font.close()
    digest = hashlib.sha256(
        (ps_name + "\0" + glyph_text).encode("utf-8")
    ).digest()
    tag = "".join(chr(ord("A") + b % 26) for b in digest[:6])
    return Subset(
        font_bytes=font_bytes,
        char_cid=char_cid,
        cid_info=cid_info,
        base_name=f"{tag}+{ps_name}",
        ascent=ascent,
        descent=descent,
        bbox=bbox,  # type: ignore[arg-type]
    )


def _to_unicode_cmap(subset: Subset) -> bytes:
    lines = [
        "/CIDInit /ProcSet findresource begin",
        "12 dict begin",
        "begincmap",
        "/CIDSystemInfo << /Registry (Adobe) /Ordering (UCS) "
        "/Supplement 0 >> def",
        "/CMapName /Adobe-Identity-UCS def",
        "/CMapType 2 def",
        "1 begincodespacerange",
        "<0000> <FFFF>",
        "endcodespacerange",
    ]
    items = sorted(subset.cid_info.items())
    for start in range(0, len(items), 100):  # bfchar block limit
        chunk = items[start:start + 100]
        lines.append(f"{len(chunk)} beginbfchar")
        for cid, (codepoint, _width) in chunk:
            if codepoint > 0xFFFF:
                cp = codepoint - 0x10000
                encoded = f"{0xD800 + (cp >> 10):04X}{0xDC00 + (cp & 0x3FF):04X}"
            else:
                encoded = f"{codepoint:04X}"
            lines.append(f"<{cid:04X}> <{encoded}>")
        lines.append("endbfchar")
    lines += ["endcmap", "CMapName currentdict /CMap defineresource pop",
              "end", "end"]
    return "\n".join(lines).encode("ascii")


def build_type0_font(pdf: Any, subset: Subset) -> Any:
    """Embed ``subset`` in ``pdf`` as Type0/Identity-H; return font dict."""
    import pikepdf

    font_file = pdf.make_stream(subset.font_bytes)
    font_file.Length1 = len(subset.font_bytes)
    descriptor = pdf.make_indirect(pikepdf.Dictionary(
        Type=pikepdf.Name("/FontDescriptor"),
        FontName=pikepdf.Name("/" + subset.base_name),
        Flags=4,
        FontBBox=pikepdf.Array(list(subset.bbox)),
        Ascent=subset.ascent,
        Descent=subset.descent,
        CapHeight=700,
        StemV=80,
        FontFile2=font_file,
    ))
    widths = pikepdf.Array()
    for cid in sorted(subset.cid_info):
        widths.append(cid)
        widths.append(pikepdf.Array([subset.cid_info[cid][1]]))
    cid_font = pdf.make_indirect(pikepdf.Dictionary(
        Type=pikepdf.Name("/Font"),
        Subtype=pikepdf.Name("/CIDFontType2"),
        BaseFont=pikepdf.Name("/" + subset.base_name),
        CIDSystemInfo=pikepdf.Dictionary(
            Registry=pikepdf.String("Adobe"),
            Ordering=pikepdf.String("Identity"),
            Supplement=0,
        ),
        FontDescriptor=descriptor,
        DW=1000,
        W=widths,
        CIDToGIDMap=pikepdf.Name("/Identity"),
    ))
    return pdf.make_indirect(pikepdf.Dictionary(
        Type=pikepdf.Name("/Font"),
        Subtype=pikepdf.Name("/Type0"),
        BaseFont=pikepdf.Name("/" + subset.base_name),
        Encoding=pikepdf.Name("/Identity-H"),
        DescendantFonts=pikepdf.Array([cid_font]),
        ToUnicode=pdf.make_stream(_to_unicode_cmap(subset)),
    ))


def helvetica_font(pdf: Any) -> Any:
    import pikepdf

    return pdf.make_indirect(pikepdf.Dictionary(
        Type=pikepdf.Name("/Font"),
        Subtype=pikepdf.Name("/Type1"),
        BaseFont=pikepdf.Name("/Helvetica"),
        Encoding=pikepdf.Name("/WinAnsiEncoding"),
    ))


def _helvetica_width(text: str, size: float) -> float:
    total = 0.0
    for ch in text:
        if ch in " ilj.,:;'|!":
            total += 0.28
        elif ch in "mwMW":
            total += 0.86
        elif ch.isupper():
            total += 0.67
        elif ch.isdigit():
            total += 0.556
        else:
            total += 0.52
    return total * size


def parse_da(da: str) -> tuple[float, tuple[float, ...]]:
    """``/DA`` -> (font size or 0 for auto, fill color operands)."""
    size = 0.0
    match = re.search(r"([\d.]+)\s+Tf", da or "")
    if match:
        try:
            size = float(match.group(1))
        except ValueError:
            size = 0.0
    color: tuple[float, ...] = (0.0,)
    match = re.search(
        r"([\d.]+)\s+([\d.]+)\s+([\d.]+)\s+rg", da or ""
    )
    if match:
        color = tuple(float(g) for g in match.groups())
    else:
        match = re.search(r"([\d.]+)\s+g\b", da or "")
        if match:
            color = (float(match.group(1)),)
    return size, color


def _color_op(color: tuple[float, ...]) -> str:
    if len(color) == 3:
        return f"{color[0]:.3f} {color[1]:.3f} {color[2]:.3f} rg"
    return f"{color[0] if color else 0:.3f} g"


def _wrap(
    text: str, max_width: float, measure: Callable[[str], float]
) -> list[str]:
    lines: list[str] = []
    for paragraph in text.split("\n"):
        if not paragraph:
            lines.append("")
            continue
        current = ""
        for ch in paragraph:
            trial = current + ch
            if current and measure(trial) > max_width:
                # Prefer breaking at the last space when one is near.
                if " " in current and ch != " ":
                    head, _, tail = current.rpartition(" ")
                    if head and measure(tail + ch) <= max_width:
                        lines.append(head)
                        current = tail + ch
                        continue
                lines.append(current.rstrip())
                current = "" if ch == " " else ch
            else:
                current = trial
        lines.append(current.rstrip())
    return lines or [""]


def text_appearance(
    pdf: Any,
    *,
    text: str,
    width: float,
    height: float,
    font_obj: Any,
    subset: Subset | None,
    da_size: float = 0.0,
    color: tuple[float, ...] = (0.0,),
    align: int = 0,
    multiline: bool = False,
    comb_cells: int = 0,
    background: tuple[float, ...] | None = (1.0,),
    border: tuple[float, ...] | None = None,
) -> Any:
    """Build a widget normal-appearance Form XObject for ``text``.

    Coordinates are appearance space: origin at the widget rect's
    lower-left, ``width`` x ``height`` points. Single-line text
    shrinks to fit rather than overflowing; multiline text wraps
    (CJK breaks between any characters) and shrinks until it fits
    the height, with a 4pt floor below which overflow is clipped by
    the BBox instead of silently spilling.
    """
    import pikepdf

    def measure(s: str, size: float) -> float:
        if subset is not None:
            return subset.width(s, size)
        return _helvetica_width(s, size)

    def encode(s: str) -> str:
        if subset is not None:
            return "<" + "".join(
                f"{subset.char_cid.get(ch, 0):04X}" for ch in s
            ) + ">"
        raw = s.encode("cp1252", "replace")
        escaped = raw.replace(b"\\", b"\\\\").replace(b"(", b"\\(") \
            .replace(b")", b"\\)")
        return "(" + escaped.decode("latin-1") + ")"

    ops: list[str] = []
    if background is not None:
        ops.append(_color_op(background).replace(" rg", " rg")
                   .replace(" g", " g"))
        ops.append(f"0 0 {width:.2f} {height:.2f} re f")
    if border is not None:
        stroke = _color_op(border).replace(" rg", " RG").replace(" g", " G")
        ops.append(stroke)
        ops.append("1 w")
        ops.append(f"0.5 0.5 {max(width - 1, 0):.2f} "
                   f"{max(height - 1, 0):.2f} re S")

    pad = 2.0
    if comb_cells > 0:
        size = da_size if da_size > 0 else min(height * 0.65, 14.0)
        cell_w = width / comb_cells
        size = min(size, cell_w * 0.9, height * 0.8)
        size = max(size, 4.0)
        if border is not None:
            ops.append("0.5 w")
            for i in range(1, comb_cells):
                ops.append(f"{i * cell_w:.2f} 0 m {i * cell_w:.2f} "
                           f"{height:.2f} l S")
        baseline = max((height - size) / 2 + size * 0.18, 1.0)
        ops.append(_color_op(color))
        for i, ch in enumerate(text[:comb_cells]):
            x = i * cell_w + max((cell_w - measure(ch, size)) / 2, 0)
            ops.append(
                f"BT /F {size:.2f} Tf {x:.2f} {baseline:.2f} Td "
                f"{encode(ch)} Tj ET"
            )
    elif multiline or "\n" in text:
        size = da_size if da_size > 0 else 11.0
        size = min(size, max(height - 2 * pad, 4.0))
        while size > 4.0:
            lines = _wrap(text, width - 2 * pad,
                          lambda s, sz=size: measure(s, sz))
            if len(lines) * size * 1.25 <= height - pad:
                break
            size -= 0.5
        lines = _wrap(text, width - 2 * pad,
                      lambda s, sz=size: measure(s, sz))
        leading = size * 1.25
        y = height - pad - size
        ops.append(_color_op(color))
        for line in lines:
            if y < -size:
                break
            if line:
                x = pad
                if align == 1:
                    x = max((width - measure(line, size)) / 2, pad)
                elif align == 2:
                    x = max(width - pad - measure(line, size), pad)
                ops.append(
                    f"BT /F {size:.2f} Tf {x:.2f} {y:.2f} Td "
                    f"{encode(line)} Tj ET"
                )
            y -= leading
    else:
        size = da_size if da_size > 0 else min(height * 0.65, 12.0)
        size = max(min(size, height * 0.85), 4.0)
        while size > 4.0 and measure(text, size) > width - 2 * pad:
            size -= 0.5
        baseline = max((height - size) / 2 + size * 0.18, 1.0)
        x = pad
        if align == 1:
            x = max((width - measure(text, size)) / 2, pad)
        elif align == 2:
            x = max(width - pad - measure(text, size), pad)
        ops.append(_color_op(color))
        if text:
            ops.append(
                f"BT /F {size:.2f} Tf {x:.2f} {baseline:.2f} Td "
                f"{encode(text)} Tj ET"
            )

    stream = pdf.make_stream("\n".join(ops).encode("latin-1", "replace"))
    stream.Type = pikepdf.Name("/XObject")
    stream.Subtype = pikepdf.Name("/Form")
    stream.BBox = pikepdf.Array([0, 0, width, height])
    stream.Resources = pikepdf.Dictionary(
        Font=pikepdf.Dictionary(F=font_obj)
    )
    return stream


def mark_appearance(
    pdf: Any,
    *,
    kind: str,  # "check" | "radio" | "off"
    width: float,
    height: float,
    background: tuple[float, ...] | None = (1.0,),
    border: tuple[float, ...] | None = None,
) -> Any:
    """Checkbox/radio on/off appearance drawn with vector strokes.

    Vector marks render identically in PDFium and Poppler and need no
    ZapfDingbats encoding assumptions.
    """
    import pikepdf

    ops: list[str] = []
    if background is not None:
        ops.append(_color_op(background))
        ops.append(f"0 0 {width:.2f} {height:.2f} re f")
    if border is not None:
        ops.append(_color_op(border).replace(" rg", " RG")
                   .replace(" g", " G"))
        ops.append("1 w")
        ops.append(f"0.5 0.5 {max(width - 1, 0):.2f} "
                   f"{max(height - 1, 0):.2f} re S")
    ops.append("0 g")
    if kind == "check":
        w = max(min(width, height) * 0.14, 1.2)
        ops.append(f"{w:.2f} w 1 J 1 j")
        ops.append(
            f"{width * 0.18:.2f} {height * 0.48:.2f} m "
            f"{width * 0.42:.2f} {height * 0.22:.2f} l "
            f"{width * 0.84:.2f} {height * 0.82:.2f} l S"
        )
    elif kind == "radio":
        cx, cy = width / 2, height / 2
        r = min(width, height) * 0.28
        k = 0.5523 * r
        ops.append(
            f"{cx + r:.2f} {cy:.2f} m "
            f"{cx + r:.2f} {cy + k:.2f} {cx + k:.2f} {cy + r:.2f} "
            f"{cx:.2f} {cy + r:.2f} c "
            f"{cx - k:.2f} {cy + r:.2f} {cx - r:.2f} {cy + k:.2f} "
            f"{cx - r:.2f} {cy:.2f} c "
            f"{cx - r:.2f} {cy - k:.2f} {cx - k:.2f} {cy - r:.2f} "
            f"{cx:.2f} {cy - r:.2f} c "
            f"{cx + k:.2f} {cy - r:.2f} {cx + r:.2f} {cy - k:.2f} "
            f"{cx + r:.2f} {cy:.2f} c f"
        )
    stream = pdf.make_stream("\n".join(ops).encode("ascii"))
    stream.Type = pikepdf.Name("/XObject")
    stream.Subtype = pikepdf.Name("/Form")
    stream.BBox = pikepdf.Array([0, 0, width, height])
    stream.Resources = pikepdf.Dictionary()
    return stream
