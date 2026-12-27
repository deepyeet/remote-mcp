"""Redaction residue verification battery (U3.3, plan v3 B-08).

Pure verification over a candidate output PDF enforcing the
Two-Layer Inverted Proof (maintainer adjudication 2026-12-27):

- Layer 1 (Class-1 non-visual/structural/auxiliary/hidden carriers):
  strict proven-clean allowlist shared with the builder
  (worker/ops/redact.py). PDF Names/keys, /Indexed lookup tables,
  CMap grammar, PostScript Type-4 Function tokens, FontFile/ICC
  headers + zero trailing junk + clean metadata tables, and hidden
  content operators (3 Tr except canonical post-burn re_ocr,
  |Tf| < 1 pt, ca/CA == 0, non-empty % comments, non-text string
  operands) all fail closed (promote to raster / redaction_residue).
- Layer 2 (Class-2 visible body text): deterministic Tier-1 exact,
  NFKC/composition-cluster, collapsed/dehyphenated/compact matching
  plus unpadded exact-boundary canonical transport decoders bounded
  to depth <= 2 (depth-3 canonical decodability and all caps fail
  closed). No enumerative padding salvage, cipher guessers, or
  silent slicing caps.
- 11 frozen sentinel channels checked via pypdfium2 + pdftotext,
  raw + qdf-decompressed byte search, detector re-run, clean object
  inventory (incl. orphans & single-revision %%EOF/startxref),
  mask uniformity (variance == 0), and outside-mask SSIM >= 0.995.

Needles live in memory only and are never logged.
"""

from __future__ import annotations

import base64
import binascii
import io
import math
import re
import shutil
import struct
import subprocess
import sys
import unicodedata
from pathlib import Path
from typing import Any, Callable, Iterable, Sequence

CHANNELS = (
    "body_text",
    "split_tj",
    "ocr_layer",
    "info_dict",
    "xmp_metadata",
    "outlines",
    "embedded_files",
    "annotations",
    "acroform_values",
    "thumbnails",
    "incremental_history",
)

# Root/catalog keys that must not exist in a fresh rebuild, mapped
# to the sentinel channel they would leak through.
_ROOT_FORBIDDEN = {
    "/Metadata": "xmp_metadata",
    "/Outlines": "outlines",
    "/AcroForm": "acroform_values",
    "/OCProperties": "ocr_layer",
    "/OCGs": "ocr_layer",
    "/VE": "ocr_layer",
    "/OpenAction": "annotations",
    "/AA": "annotations",
    "/AF": "embedded_files",
    "/Perms": "acroform_values",
    "/JavaScript": "annotations",
}
# Page keys that must not exist on any output page.
_PAGE_FORBIDDEN = {
    "/Annots": "annotations",
    "/Thumb": "thumbnails",
    "/Metadata": "xmp_metadata",
    "/PieceInfo": "info_dict",
    "/AA": "annotations",
    "/AF": "embedded_files",
}
# Keys forbidden on ANY reachable dictionary: hidden-text and
# metadata carriers wherever they hang (page, form/image XObject,
# pattern, ExtGState, structure element, property list...), not
# just at page/catalog level. /OC anywhere means optional content
# survived into a document with no OCProperties to govern it.
_ANY_FORBIDDEN = {
    "/JS": "annotations",
    "/JavaScript": "annotations",
    "/EmbeddedFile": "embedded_files",
    "/EmbeddedFiles": "embedded_files",
    "/Filespec": "embedded_files",
    "/PieceInfo": "info_dict",
    "/Metadata": "xmp_metadata",
    "/OC": "ocr_layer",
    "/OCProperties": "ocr_layer",
    "/ActualText": "body_text",
    "/Alt": "body_text",
    "/E": "body_text",
    "/OPI": "embedded_files",
    "/AA": "annotations",
    "/AF": "embedded_files",
    "/Annots": "annotations",
    "/Thumb": "thumbnails",
    "/StructParents": "body_text",
    "/StructParent": "body_text",
    "/StructTreeRoot": "body_text",
    "/MarkInfo": "body_text",
    "/CreationDate": "info_dict",
    "/ModDate": "info_dict",
    "/OpenAction": "annotations",
    "/AcroForm": "acroform_values",
    "/Outlines": "outlines",
    "/Names": "embedded_files",
    "/Collection": "embedded_files",
    "/Perms": "acroform_values",
    "/SpiderInfo": "info_dict",
    "/Legal": "info_dict",
}

_MAX_WALK_STEPS = 500_000


def _check_deadline(deadline: Any) -> None:
    if deadline is not None:
        deadline.check()


# Built-in colour-space names (and inline-image abbreviations)
# are never ColorSpace resource references: attributing them
# would keep a same-named unreferenced entry alive.
_BUILTIN_COLORSPACES = {
    "/DeviceGray", "/DeviceRGB", "/DeviceCMYK", "/Pattern",
    "/CalGray", "/CalRGB", "/Lab", "/ICCBased", "/Indexed",
    "/I", "/Separation", "/DeviceN", "/G", "/RGB", "/CMYK",
}


def colorspace_ref_names(value: Any) -> set[str]:
    """ColorSpace resource names a colour-space value references.

    A name value is a resource reference unless it is a
    built-in/abbreviation. Array forms reference their base:
    [/Indexed /Cs1 ...], [/Pattern /Cs1],
    [/Separation /Name /Cs1 tint],
    [/DeviceN [/A] /Cs1 tint], recursively for nested
    bases ([/Indexed [/Pattern /Cs1] ...]). Attributing
    only the plain-name form pruned the base entry an inline
    image or cs operator actually draws with.
    """
    import pikepdf

    if isinstance(value, pikepdf.Name):
        name = str(value)
        return set() if name in _BUILTIN_COLORSPACES else {name}
    if isinstance(value, pikepdf.Array):
        parts = list(value)
        if len(parts) > 1 and str(parts[0]) in (
            "/Indexed", "/I", "/Pattern",
        ):
            return colorspace_ref_names(parts[1])
        if len(parts) > 2 and str(parts[0]) in (
            "/Separation", "/DeviceN",
        ):
            return colorspace_ref_names(parts[2])
    return set()
# Graph text extraction caps. Stream bytes are processed whole,
# one stream at a time (never head-truncated, never accumulated
# across streams): a single stream over the per-stream cap, an
# unreadable stream, or any walk/text truncation is reported as
# truncated and verification fails closed on it, because a
# truncated haystack proves nothing about the unscanned tail.
_MAX_STREAM_BYTES = 128 << 20
_MAX_GRAPH_TEXT_CHARS = 16 << 20
# Structural string exemption, narrowed to exact values in exact
# context: only a CIDSystemInfo Registry of "Adobe" and a known
# CID Ordering are exempt from detectors. /Lang, /DA, /ID and any
# other Registry/Ordering value are ordinary haystacks (and the
# copied-page allowlist strips /Lang, /DA, /ID outright; an
# unknown Ordering promotes its page to raster). A blanket
# key-based exemption let a card number hide in /Ordering or /DA.
_KNOWN_CID_ORDERINGS = {
    "Identity", "UCS", "Adobe-Identity",
    "GB1", "GB-EUC", "GBpc-EUC", "GBK-EUC", "GBKp-EUC", "GBK2K",
    "UniGB-UCS2", "UniGB-UTF16", "UniGB-UTF32",
    "CNS1", "B5pc", "ETen-B5", "ETenms-B5", "CNS-EUC",
    "UniCNS-UCS2", "UniCNS-UTF16", "UniCNS-UTF32",
    "Japan1", "90ms-RKSJ", "90msp-RKSJ", "90pv-RKSJ", "Add-RKSJ",
    "Add-H", "Add-V", "EUC-H", "EUC-V", "Ext-RKSJ", "Ext-H",
    "Ext-V", "H", "V", "UniJIS-UCS2", "UniJIS-UTF16",
    "UniJIS-UTF32", "UniJIS2004-UTF16", "UniJIS2004-UTF32",
    "Korea1", "KSC-EUC", "KSCms-UHC", "KSCms-UHC-HW",
    "UniKS-UCS2", "UniKS-UTF16", "UniKS-UTF32",
}


def structural_string(parent_kind: str, key: str, value: Any) -> bool:
    """True only for exact structural values in exact context."""
    if parent_kind != "cid_system_info" or not isinstance(value, str):
        return False
    if key == "/Registry":
        return value == "Adobe"
    if key == "/Ordering":
        return value in _KNOWN_CID_ORDERINGS
    return False


# --- copied-page allowlist -------------------------------------------
#
# Structural fix for the denylist treadmill: a copied page graph
# keeps only known PDF dict/stream kinds and, per kind, only the
# standard keys that kind needs to render. Unknown custom keys
# (vendor dicts, /Lang, /DA, /ID, /CharSet, /Style, /Name,
# /HalftoneName, /Alternates, /Ref, dates, ...) are stripped by
# the builder and counted as residue by the verifier inventory;
# an unknown dict/stream kind in a surviving slot, an external
# stream file (/F), or an invalid enum/structural value promotes
# the page to raster in the builder (rendering preserved) and is
# residue in the verifier. Arbitrary entry names are allowed only
# where the spec makes the dict a name table (resource categories,
# CharProcs, DeviceN Colorants, mixing-hint tables); entry names
# remain needle/detector haystacks.

_STREAM_KEYS = {"/Length", "/Filter", "/DecodeParms"}
_FONT_SUBTYPES = {
    "/Type1", "/MMType1", "/Type3", "/TrueType", "/Type0",
    "/CIDFontType0", "/CIDFontType2",
}
_RESOURCE_CATEGORY_KEYS = {
    "/Font", "/XObject", "/ExtGState", "/ColorSpace", "/Pattern",
    "/Shading", "/Properties",
}
_ARBITRARY_ENTRY_KINDS = {
    "resource_category", "charprocs", "colorants", "solidities",
    "dotgain",
}
_KIND_KEYS: dict[str, set[str]] = {
    "catalog": {"/Type", "/Pages"},
    "pages": {
        "/Type", "/Parent", "/Kids", "/Count", "/MediaBox",
        "/CropBox", "/Resources", "/Rotate",
    },
    "page": {
        "/Type", "/Parent", "/Contents", "/Resources", "/MediaBox",
        "/CropBox", "/BleedBox", "/TrimBox", "/ArtBox", "/Rotate",
        "/UserUnit", "/Group",
    },
    "resources": _RESOURCE_CATEGORY_KEYS | {"/ProcSet"},
    "font": {
        "/Type", "/Subtype", "/BaseFont", "/Encoding", "/FirstChar",
        "/LastChar", "/Widths", "/FontDescriptor", "/ToUnicode",
        "/DescendantFonts", "/CIDSystemInfo", "/DW", "/DW2", "/W",
        "/W2", "/CIDToGIDMap", "/FontBBox", "/FontMatrix",
        "/CharProcs", "/Resources",
    },
    "font_descriptor": {
        "/Type", "/FontName", "/FontWeight", "/Flags", "/FontBBox",
        "/ItalicAngle", "/Ascent", "/Descent", "/Leading",
        "/CapHeight", "/XHeight", "/StemV", "/StemH", "/AvgWidth",
        "/MaxWidth", "/MissingWidth", "/FontFile", "/FontFile2",
        "/FontFile3",
    },
    "cid_system_info": {"/Registry", "/Ordering", "/Supplement"},
    "encoding": {"/Type", "/BaseEncoding", "/Differences"},
    "cmap": _STREAM_KEYS | {
        "/Type", "/CIDSystemInfo", "/WMode", "/UseCMap",
    },
    "content": _STREAM_KEYS | {
        "/Type", "/Subtype", "/FormType", "/BBox", "/Matrix",
        "/Resources", "/Group",
    },
    "form": _STREAM_KEYS | {
        "/Type", "/Subtype", "/FormType", "/BBox", "/Matrix",
        "/Resources", "/Group",
    },
    "image": _STREAM_KEYS | {
        "/Type", "/Subtype", "/Width", "/Height", "/ColorSpace",
        "/BitsPerComponent", "/Intent", "/ImageMask", "/Mask",
        "/SMask", "/SMaskInData", "/Decode", "/Interpolate",
    },
    "pattern_tiling": _STREAM_KEYS | {
        "/Type", "/PatternType", "/TilingType", "/BBox", "/XStep",
        "/YStep", "/Resources", "/Matrix",
    },
    "shading_pattern": {
        "/Type", "/PatternType", "/Shading", "/Matrix", "/ExtGState",
    },
    "shading": _STREAM_KEYS | {
        "/ShadingType", "/ColorSpace", "/Background", "/BBox",
        "/AntiAlias", "/Coords", "/Domain", "/Extend", "/Function",
        "/VerticesPerRow", "/BitsPerCoordinate", "/BitsPerComponent",
        "/BitsPerFlag", "/Decode",
    },
    "extgstate": {
        "/Type", "/LW", "/LC", "/LJ", "/ML", "/D", "/RI", "/OP",
        "/op", "/OPM", "/Font", "/BG", "/BG2", "/UCR", "/UCR2",
        "/TR", "/TR2", "/HT", "/HTP", "/FL", "/SM", "/SA", "/BM",
        "/SMask", "/CA", "/ca", "/AIS", "/TK", "/UseBlackPtComp",
    },
    "colorspace_dict": {
        "/WhitePoint", "/BlackPoint", "/Gamma", "/Matrix", "/Range",
    },
    "icc": _STREAM_KEYS | {"/Type", "/N", "/Alternate", "/Range"},
    "devicen_attrs": {
        "/Subtype", "/Colorants", "/Process", "/MixingHints",
    },
    "process": {"/ColorSpace", "/Components"},
    "mixing_hints": {"/Solidities", "/PrintingOrder", "/DotGain"},
    "function": _STREAM_KEYS | {
        "/FunctionType", "/Domain", "/Range", "/C0", "/C1", "/N",
        "/Encode", "/Decode", "/Size", "/BitsPerSample", "/Order",
        "/Bounds", "/Functions",
    },
    "halftone": _STREAM_KEYS | {
        "/Type", "/HalftoneType", "/Frequency", "/Angle",
        "/SpotFunction", "/Width", "/Height", "/Thresholds",
        "/Xsquare", "/Ysquare",
    },
    "smask": {"/Type", "/S", "/BC", "/G", "/TR"},
    "group": {"/Type", "/S", "/CS", "/I", "/K"},
    "decodeparms": {
        "/Predictor", "/Colors", "/BitsPerComponent", "/Columns",
        "/EarlyChange", "/K", "/EndOfLine", "/EncodedByteAlign",
        "/Rows", "/EndOfBlock", "/DamagedRowsBeforeError",
        "/BlackIs1", "/ColorTransform", "/JBIG2Globals",
    },
    "property_list": {
        "/MCID", "/Type", "/Subtype", "/BBox", "/Attached",
    },
    "font_file": _STREAM_KEYS | {
        "/Type", "/Subtype", "/Length1", "/Length2", "/Length3",
    },
    "indexed_lookup": set(_STREAM_KEYS),
    "generic_stream": set(_STREAM_KEYS),
}
_INTENTS = {
    "/AbsoluteColorimetric", "/RelativeColorimetric", "/Saturation",
    "/Perceptual",
}
_BLEND_MODES = {
    "/Normal", "/Compatible", "/Multiply", "/Screen", "/Overlay",
    "/Darken", "/Lighten", "/ColorDodge", "/ColorBurn", "/HardLight",
    "/SoftLight", "/Difference", "/Exclusion", "/Hue", "/Saturation",
    "/Color", "/Luminosity",
}
_COLORSPACE_NAMES = {
    "/DeviceGray", "/DeviceRGB", "/DeviceCMYK", "/CalGray",
    "/CalRGB", "/Lab", "/ICCBased", "/Indexed", "/Separation",
    "/DeviceN", "/Pattern",
}
_ENCODING_NAMES = {
    "/WinAnsiEncoding", "/MacRomanEncoding", "/MacExpertEncoding",
    "/StandardEncoding", "/PDFDocEncoding", "/Identity-H",
    "/Identity-V", "/GB-EUC-H", "/GB-EUC-V", "/GBpc-EUC-H",
    "/GBpc-EUC-V", "/GBK-EUC-H", "/GBK-EUC-V", "/GBKp-EUC-H",
    "/GBKp-EUC-V", "/GBK2K-H", "/GBK2K-V", "/UniGB-UCS2-H",
    "/UniGB-UCS2-V", "/UniGB-UTF16-H", "/UniGB-UTF16-V",
    "/UniGB-UTF32-H", "/UniGB-UTF32-V", "/B5pc-H", "/B5pc-V",
    "/HKscs-B5-H", "/HKscs-B5-V", "/ETen-B5-H", "/ETen-B5-V",
    "/ETenms-B5-H", "/ETenms-B5-V", "/CNS-EUC-H", "/CNS-EUC-V",
    "/UniCNS-UCS2-H", "/UniCNS-UCS2-V", "/UniCNS-UTF16-H",
    "/UniCNS-UTF16-V", "/UniCNS-UTF32-H", "/UniCNS-UTF32-V",
    "/83pv-RKSJ-H", "/90ms-RKSJ-H", "/90ms-RKSJ-V", "/90msp-RKSJ-H",
    "/90msp-RKSJ-V", "/90pv-RKSJ-H", "/90pv-RKSJ-V", "/Add-RKSJ-H",
    "/Add-RKSJ-V", "/Add-H", "/Add-V", "/EUC-H", "/EUC-V",
    "/Ext-RKSJ-H", "/Ext-RKSJ-V", "/Ext-H", "/Ext-V", "/H", "/V",
    "/UniJIS-UCS2-H", "/UniJIS-UCS2-V", "/UniJIS-UCS2-HW-H",
    "/UniJIS-UCS2-HW-V", "/UniJIS-UTF16-H", "/UniJIS-UTF16-V",
    "/UniJIS-UTF32-H", "/UniJIS-UTF32-V", "/UniJIS2004-UTF16-H",
    "/UniJIS2004-UTF16-V", "/UniJIS2004-UTF32-H",
    "/UniJIS2004-UTF32-V", "/KSC-EUC-H", "/KSC-EUC-V",
    "/KSCms-UHC-H", "/KSCms-UHC-V", "/KSCms-UHC-HW-H",
    "/KSCms-UHC-HW-V", "/UniKS-UCS2-H", "/UniKS-UCS2-V",
    "/UniKS-UTF16-H", "/UniKS-UTF16-V", "/UniKS-UTF32-H",
    "/UniKS-UTF32-V",
}
_ENUM_NAME_VALUES: dict[tuple[str, str], set[str]] = {
    ("catalog", "/Type"): {"/Catalog"},
    ("pages", "/Type"): {"/Pages"},
    ("page", "/Type"): {"/Page"},
    ("font", "/Type"): {"/Font"},
    ("font", "/Subtype"): set(_FONT_SUBTYPES),
    ("font_descriptor", "/Type"): {"/FontDescriptor"},
    ("encoding", "/Type"): {"/Encoding"},
    ("encoding", "/BaseEncoding"): {
        "/WinAnsiEncoding", "/MacRomanEncoding", "/MacExpertEncoding",
        "/StandardEncoding",
    },
    ("cmap", "/Type"): {"/CMap"},
    ("form", "/Type"): {"/XObject"},
    ("form", "/Subtype"): {"/Form"},
    ("content", "/Type"): {"/XObject"},
    ("content", "/Subtype"): {"/Form"},
    ("image", "/Type"): {"/XObject"},
    ("image", "/Subtype"): {"/Image"},
    ("image", "/Intent"): set(_INTENTS),
    ("pattern_tiling", "/Type"): {"/Pattern"},
    ("shading_pattern", "/Type"): {"/Pattern"},
    ("extgstate", "/Type"): {"/ExtGState"},
    ("extgstate", "/RI"): set(_INTENTS),
    ("extgstate", "/BM"): set(_BLEND_MODES),
    ("group", "/Type"): {"/Group"},
    ("group", "/S"): {"/Transparency"},
    ("smask", "/Type"): {"/Mask"},
    ("smask", "/S"): {"/Alpha", "/Luminosity"},
    ("halftone", "/Type"): {"/Halftone"},
    ("devicen_attrs", "/Subtype"): {"/DeviceN"},
    ("font_file", "/Subtype"): {
        "/Type1C", "/CIDFontType0C", "/OpenType",
    },
    ("property_list", "/Attached"): {"/Top", "/Bottom"},
    ("property_list", "/Type"): {
        "/Pagination", "/Layout", "/Page", "/Background", "/MCR",
    },
    ("property_list", "/Subtype"): {
        "/Header", "/Footer", "/Watermark",
    },
    ("font_file", "/Type"): {"/FontFile"},
    ("icc", "/Type"): {"/ICCBased"},
}
_ENUM_INT_VALUES: dict[tuple[str, str], set[int]] = {
    ("pattern_tiling", "/PatternType"): {1},
    ("shading_pattern", "/PatternType"): {2},
    ("pattern_tiling", "/TilingType"): {1, 2, 3},
    ("form", "/FormType"): {1},
    ("content", "/FormType"): {1},
    ("shading", "/ShadingType"): {1, 2, 3, 4, 5, 6, 7},
    ("function", "/FunctionType"): {0, 2, 3, 4},
    ("halftone", "/HalftoneType"): {1, 5, 6, 10, 16},
    ("image", "/SMaskInData"): {0, 1, 2},
    ("cmap", "/WMode"): {0, 1},
}
_BOOL_KEYS = {
    ("image", "/ImageMask"), ("image", "/Interpolate"),
    ("shading", "/AntiAlias"), ("extgstate", "/OP"),
    ("extgstate", "/op"), ("extgstate", "/SA"),
    ("extgstate", "/AIS"), ("extgstate", "/TK"),
    ("group", "/I"), ("group", "/K"),
    ("decodeparms", "/EndOfLine"),
    ("decodeparms", "/EncodedByteAlign"),
    ("decodeparms", "/EndOfBlock"),
    ("decodeparms", "/BlackIs1"),
}
_FILTER_NAMES = {
    "/ASCIIHexDecode", "/ASCII85Decode", "/LZWDecode",
    "/FlateDecode", "/RunLengthDecode", "/CCITTFaxDecode",
    "/JBIG2Decode", "/DCTDecode", "/JPXDecode", "/Crypt",
}
_PROCSET_NAMES = {"/PDF", "/Text", "/ImageB", "/ImageC", "/ImageI"}
_BASE14_FONT_NAMES = {
    "/Courier", "/Courier-Bold", "/Courier-Oblique",
    "/Courier-BoldOblique", "/Helvetica", "/Helvetica-Bold",
    "/Helvetica-Oblique", "/Helvetica-BoldOblique",
    "/Times-Roman", "/Times-Bold", "/Times-Italic",
    "/Times-BoldItalic", "/Symbol", "/ZapfDingbats",
}
_STRUCTURE_TAGS = {
    "/Document", "/Part", "/Art", "/Sect", "/Div", "/BlockQuote",
    "/Caption", "/TOC", "/TOCI", "/Index", "/NonStruct",
    "/Private", "/P", "/H", "/H1", "/H2", "/H3", "/H4", "/H5",
    "/H6", "/L", "/LI", "/Lbl", "/LBody", "/Table", "/TR",
    "/TH", "/TD", "/THead", "/TBody", "/TFoot", "/Span",
    "/Quote", "/Note", "/Reference", "/BibEntry", "/Code",
    "/Link", "/Annot", "/Ruby", "/RB", "/RT", "/RP",
    "/Warichu", "/WT", "/WP", "/Figure", "/Formula", "/Form",
    "/Artifact",
}
_SPOT_FUNCTION_NAMES = {
    "/SimpleDot", "/InvertedSimpleDot", "/DoubleDot",
    "/InvertedDoubleDot", "/CosineDot", "/Double",
    "/InvertedDouble", "/Line", "/LineX", "/LineY", "/Round",
    "/Ellipse", "/EllipseA", "/InvertedEllipseA", "/EllipseB",
    "/InvertedEllipseB", "/EllipseC", "/InvertedEllipseC",
    "/Square", "/Cross", "/Rhomboid", "/Diamond",
}
_BUILTIN_PDF_NAMES = (
    _BUILTIN_COLORSPACES
    | _COLORSPACE_NAMES
    | _ENCODING_NAMES
    | _FILTER_NAMES
    | _INTENTS
    | _BLEND_MODES
    | _PROCSET_NAMES
    | _SPOT_FUNCTION_NAMES
    | _STRUCTURE_TAGS
    | _BASE14_FONT_NAMES
    | _FONT_SUBTYPES
    | {
        "/All", "/None", "/Identity", "/Default", "/ON", "/OFF",
        "/Top", "/Bottom", "/Transparency", "/Alpha",
        "/Luminosity", "/Pagination", "/Layout", "/Page",
        "/Background", "/MCR", "/Header", "/Footer",
        "/Watermark", "/Type1C", "/CIDFontType0C", "/OpenType",
        "/Catalog", "/Pages", "/Font", "/FontDescriptor",
        "/Encoding", "/CMap", "/XObject", "/Form", "/Image",
        "/Pattern", "/ExtGState", "/Group", "/Mask", "/Halftone",
        "/FontFile", "/ICCBased", "/XRef", "/RedactOCR",
        "/.notdef",
    }
)
_FONT_NAME_RE = re.compile(
    r"\A(?:[A-Z]{6}\+)?[A-Za-z][A-Za-z0-9._-]{0,47}\Z"
)
_SHORT_STRUCTURAL_NAME_RE = re.compile(
    r"\A[A-Za-z_][A-Za-z0-9_.-]{0,15}\Z"
)
_SHORT_ID_DIGITS_RE = re.compile(
    r"\A[A-Za-z_]{1,8}[0-9]{1,4}(?:_[0-9]{1,4})?\Z"
)
_NAME_VALUE_RE = _SHORT_STRUCTURAL_NAME_RE


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    total = float(len(text))
    return -sum(
        (c / total) * math.log2(c / total) for c in counts.values()
    )


_NONFONT_LOWER_RE = re.compile(r"\A[a-z][a-z_.-]{0,15}\Z")
_NONFONT_GLYPH_CODE_RE = re.compile(
    r"\A(?:uni[0-9A-F]{4}(?:\.[a-z0-9_]+)?|u[0-9A-F]{4,5}"
    r"|gid[0-9]{1,5}|afii[0-9]{5})\Z"
)
_NONFONT_CAMEL_RE = re.compile(r"\A[A-Z][a-z]{0,8}(?:[A-Z][a-z]{1,8})?\Z")
_FONT_UPPER_DIGIT_ALLOW_RE = re.compile(
    r"\A(?:UTF|UCS|ISO|JIS|GB|CNS|W|MT|PS)[0-9]{1,4}\Z"
)


def _has_opaque_name_segment(body: str, *, is_font: bool) -> bool:
    """True when a PDF Name body looks opaque/encoded/padded."""
    if not body or "#" in body or "%" in body:
        return True
    check = body[7:] if (
        is_font and len(body) > 7 and body[6] == "+"
        and body[:6].isupper() and body[:6].isalpha()
    ) else body
    if not check:
        return True
    if not is_font:
        # Strict non-font structural identifier allowlist:
        # short prefix+digits (/F1, /Im0, /GS1, /T1_0, /FT3),
        # standard glyph code (/uni0041, /gid0001), simple
        # lowercase (/space, /periodcentered), or <=12-char
        # TitleCase/2-word CamelCase (/Spot, /UsedForm).
        if _SHORT_ID_DIGITS_RE.match(check):
            return False
        if _NONFONT_GLYPH_CODE_RE.match(check):
            return False
        if _NONFONT_LOWER_RE.match(check):
            if len(check) >= 8 and check[0] == check[1]:
                return True
            if len(check) >= 8 and re.search(r"[^aeiouy_.-]{6,}", check):
                return True
            return False
        if len(check) <= 12 and _NONFONT_CAMEL_RE.match(check):
            return False
        return True
    # Font names (/BaseFont, /FontName): check both per-segment and
    # whole font body (after subset prefix) so hyphen-split flanked
    # encodings like /xU0VDUkV-Ux-y fail closed.
    flat = re.sub(r"[-._]", "", check)
    if not flat:
        return True
    if any(c.isupper() for c in flat) and flat[0].islower():
        return True
    if len(flat) >= 12 and all(c in "0123456789abcdefABCDEF" for c in flat):
        return True
    if len(flat) >= 8 and flat.isdigit():
        return True
    if (
        len(flat) >= 10
        and any(c.isupper() for c in flat)
        and any(c.islower() for c in flat)
        and any(c.isdigit() for c in flat)
        and not re.match(r"\A[A-Za-z]+[0-9]{1,3}\Z", flat)
    ):
        return True
    hyphen_parts = check.split("-")
    if len(hyphen_parts) >= 3 and any(
        len(p) <= 2 and any(c.islower() for c in p)
        for p in hyphen_parts[1:]
    ):
        return True
    segs = [s for s in re.split(r"[-._+]", check) if s]
    for seg in segs:
        n = len(seg)
        if n >= 12 and all(c in "0123456789abcdefABCDEF" for c in seg):
            return True
        if n >= 8 and seg.isdigit():
            return True
        up, lo, dg = (
            any(c.isupper() for c in seg),
            any(c.islower() for c in seg),
            any(c.isdigit() for c in seg),
        )
        if n >= 10 and all(c.isupper() or c.isdigit() for c in seg):
            return True
        if n >= 4 and up and dg and not lo and not (
            _FONT_UPPER_DIGIT_ALLOW_RE.match(seg)
        ):
            return True
        if n >= 4 and up and lo and dg and not re.match(
            r"\A[A-Z][a-z]{2,15}[0-9]{1,3}\Z", seg
        ):
            return True
        if n >= 10 and (
            (seg[0] == seg[1] and seg[0].isalpha())
            or (seg[-1] == seg[-2] and (seg[-1].isupper() or dg))
        ):
            return True
    if len(flat) >= 12:
        lo_to_up = sum(
            1 for a, b in zip(flat, flat[1:])
            if a.islower() and b.isupper()
        )
        vowels = sum(1 for c in flat.lower() if c in "aeiouy")
        if _shannon_entropy(flat) >= 3.7 and (
            lo_to_up >= 5 or vowels < 0.18 * len(flat)
        ):
            return True
    return False


def proven_clean_name(
    value: Any, *, allow_font_name: bool = False
) -> bool:
    """Class-1 structural Name allowlist (builder + verifier)."""
    import pikepdf

    if isinstance(value, pikepdf.Name):
        raw = str(value)
    elif isinstance(value, str):
        raw = value if value.startswith("/") else "/" + value
    else:
        return False
    if len(raw) < 2 or "#" in raw or "%" in raw:
        return False
    if raw in _BUILTIN_PDF_NAMES:
        return True
    body = raw[1:]
    if allow_font_name:
        if not _FONT_NAME_RE.match(body):
            return False
        return not _has_opaque_name_segment(body, is_font=True)
    if not _SHORT_STRUCTURAL_NAME_RE.match(body):
        return False
    return not _has_opaque_name_segment(body, is_font=False)


_HEX_ASCII_BYTES = set(b"0123456789abcdefABCDEF")


def is_proven_clean_structural_run(
    run: bytes, *, min_len: int = 10
) -> bool:
    """True only for monotonic/periodic/constant palette bytes."""
    if len(run) < min_len:
        return True
    if len(set(run)) == 1:
        return True
    # Pure ASCII hex runs that are not constant (e.g. "34313131...")
    # are never proven-clean color ramps.
    if all(b in _HEX_ASCII_BYTES for b in run):
        return False
    for stride in (1, 3, 4):
        if all(run[i] == run[i % stride] for i in range(len(run))):
            return True
    for stride in (1, 3, 4):
        if len(run) < stride * 3:
            continue
        channels = [run[offset::stride] for offset in range(stride)]
        if all(
            all(a <= b for a, b in zip(ch, ch[1:])) for ch in channels
        ) or all(
            all(a >= b for a, b in zip(ch, ch[1:])) for ch in channels
        ):
            return True
    return False


_INDEXED_PRINTABLE_RUN_RE = re.compile(rb"[\x09\x0a\x0d\x20-\x7e]{10,}")


def indexed_lookup_ok(raw: bytes) -> bool:
    """Class-1 /Indexed lookup allowlist (<= 1024 B, clean runs)."""
    if not raw or len(raw) > 1024:
        return False
    for match in _INDEXED_PRINTABLE_RUN_RE.finditer(raw):
        if not is_proven_clean_structural_run(match.group(0)):
            return False
    return True


def indexed_lookup_stream_ok(stream: Any) -> bool:
    try:
        length = stream.get("/Length")
        if length is not None and int(length) > 1024:
            return False
        raw = stream.read_bytes()
    except Exception:
        return False
    return indexed_lookup_ok(raw)


def allowed_keys(kind: str | None) -> set[str] | None:
    """Allowlisted keys for ``kind``; None = arbitrary entry names."""
    if kind in _ARBITRARY_ENTRY_KINDS:
        return None
    return _KIND_KEYS.get(kind or "", set())


def _classify_dict_inner(
    obj: Any, context_key: str = "", parent_kind: str = ""
) -> str | None:
    """Allowlist kind of a dict/stream, or None if unknown/custom.

    ``context_key`` is the key (or pseudo-context from
    :func:`array_element_context`) the object hangs under;
    ``parent_kind`` is the containing dict's kind. Context wins
    for typeless standard dicts (Resources, CIDSystemInfo,
    DecodeParms, shading/function/halftone, property lists);
    Type/Subtype classify the rest. An unknown Type/Subtype in a
    surviving slot is None: the builder promotes the page to
    raster rather than copying a carrier it cannot classify.
    """
    import pikepdf

    is_stream = isinstance(obj, pikepdf.Stream)
    obj_type = str(obj.get("/Type", ""))
    subtype = str(obj.get("/Subtype", ""))
    pseudo = {
        "/__colorspace_dict": "colorspace_dict",
        "/__icc": "icc",
        "/__lookup_stream": "indexed_lookup",
        "/__tint_function": "function",
        "/__devicen_attrs": "devicen_attrs",
        "/__alt_colorspace": None,
        "/__base_colorspace": None,
    }
    if context_key in pseudo:
        return pseudo[context_key]
    if context_key == "/Resources":
        return "resources"
    if parent_kind == "resources" and (
        context_key in _RESOURCE_CATEGORY_KEYS
    ):
        return "resource_category"
    if context_key == "/CharProcs":
        return "charprocs"
    if context_key == "/Colorants":
        return "colorants"
    if context_key == "/Solidities":
        return "solidities"
    if context_key == "/DotGain":
        return "dotgain"
    if context_key == "/CIDSystemInfo":
        return "cid_system_info"
    if context_key == "/FontDescriptor":
        return "font_descriptor"
    if context_key == "/Encoding":
        return "cmap" if is_stream else "encoding"
    if context_key == "/ToUnicode":
        return "cmap" if is_stream else None
    if context_key == "/UseCMap":
        return "cmap" if is_stream else None
    if context_key == "/Group":
        return "group"
    if context_key == "/SMask":
        return "image" if is_stream else "smask"
    if context_key == "/Mask":
        return "image" if is_stream else None
    if context_key == "/DecodeParms":
        return "decodeparms"
    if context_key == "/Contents":
        return "content" if is_stream else None
    if parent_kind == "charprocs":
        return "content" if is_stream else None
    if context_key in ("/FontFile", "/FontFile2", "/FontFile3"):
        return "font_file" if is_stream else None
    if context_key in ("/JBIG2Globals", "/Thresholds", "/CIDToGIDMap"):
        return "generic_stream" if is_stream else None
    if context_key == "/G" and parent_kind == "smask":
        return "form" if is_stream else None
    if context_key in (
        "/TR", "/TR2", "/BG", "/BG2", "/UCR", "/UCR2",
        "/SpotFunction", "/Function", "/Functions",
    ):
        return "function"
    if context_key == "/HT":
        return "halftone"
    if context_key == "/Shading":
        return "shading"
    if context_key == "/ExtGState" and parent_kind == "shading_pattern":
        return "extgstate"
    if context_key == "/Process":
        return "process"
    if context_key == "/MixingHints":
        return "mixing_hints"
    if parent_kind == "resource_category":
        if context_key == "/Font":
            return "font"
        if context_key == "/XObject":
            if subtype == "/Form":
                return "form"
            if subtype == "/Image":
                return "image"
            return None
        if context_key == "/ExtGState":
            return "extgstate"
        if context_key == "/ColorSpace":
            return "icc" if is_stream else "colorspace_dict"
        if context_key == "/Pattern":
            return "pattern_tiling" if is_stream else "shading_pattern"
        if context_key == "/Shading":
            return "shading"
        if context_key == "/Properties":
            return "property_list"
    if context_key == "/DescendantFonts":
        return "font"
    if context_key == "/Font" and parent_kind == "extgstate":
        return "font"
    if context_key == "/Kids":
        return "page" if obj_type in ("", "/Page") else "pages"
    if context_key == "/Pages":
        return "pages"
    if obj_type == "/Catalog":
        return "catalog"
    if obj_type == "/Pages":
        return "pages"
    if obj_type == "/Page":
        return "page"
    if obj_type == "/Font" or subtype in _FONT_SUBTYPES:
        return "font"
    if obj_type == "/FontDescriptor":
        return "font_descriptor"
    if obj_type == "/ExtGState":
        return "extgstate"
    if obj_type == "/Group":
        return "group"
    if obj_type == "/Mask":
        return "smask"
    if obj_type == "/Halftone":
        return "halftone"
    if obj_type == "/Pattern":
        return "pattern_tiling" if is_stream else "shading_pattern"
    if obj_type == "/XObject" or subtype in ("/Form", "/Image"):
        if subtype == "/Form":
            return "form"
        if subtype == "/Image":
            return "image"
        return None
    if obj_type == "/CMap":
        return "cmap"
    if obj_type == "/Encoding":
        return "encoding"
    return None


# Kinds that must be streams / must be plain dictionaries. A
# stream where a dictionary belongs (or the reverse) is a value
# of the wrong type in an allowlisted slot: its dict keys may
# look allowlisted while its stream bytes (or missing bytes)
# carry the payload. Function/shading/halftone may be either.
_STREAM_KINDS = {
    "cmap", "content", "form", "image", "pattern_tiling", "icc",
    "font_file", "indexed_lookup", "generic_stream",
}
_DICT_KINDS = {
    "catalog", "pages", "page", "resources", "resource_category",
    "charprocs", "colorants", "solidities", "dotgain", "font",
    "font_descriptor", "cid_system_info", "encoding", "extgstate",
    "colorspace_dict", "devicen_attrs", "process", "mixing_hints",
    "smask", "group", "decodeparms", "property_list",
    "shading_pattern",
}


def classify_dict(
    obj: Any, context_key: str = "", parent_kind: str = ""
) -> str | None:
    """Allowlist kind, with stream/dictionary type enforced."""
    import pikepdf

    kind = _classify_dict_inner(obj, context_key, parent_kind)
    if kind is None:
        return None
    is_stream = isinstance(obj, pikepdf.Stream)
    if kind in _STREAM_KINDS and not is_stream:
        return None
    if kind in _DICT_KINDS and is_stream:
        return None
    return kind


def array_element_context(
    parent_kind: str, context_key: str, array_obj: Any, index: int
) -> tuple[str, str]:
    """(context_key, parent_kind) for one array element.

    Most arrays pass their key through (Contents streams,
    DescendantFonts, Function/TR/HT/DecodeParms elements, Kids).
    ColorSpace arrays are positional: the first element names the
    family and later elements are a dict, ICC/lookup stream, tint
    function, DeviceN attrs, or an alternate/base colorspace.
    """
    if context_key in (
        "/ColorSpace", "/CS", "/Alternate", "/__alt_colorspace",
        "/__base_colorspace",
    ) or (
        parent_kind in ("process",) and context_key == "/ColorSpace"
    ):
        try:
            family = str(array_obj[0]) if len(array_obj) else ""
        except Exception:
            family = ""
        if index == 0:
            return context_key, parent_kind
        if family in ("/CalGray", "/CalRGB", "/Lab"):
            return "/__colorspace_dict", "colorspace_array"
        if family == "/ICCBased":
            return "/__icc", "colorspace_array"
        if family == "/Indexed":
            if index == 1:
                return "/__base_colorspace", "colorspace_array"
            return "/__lookup_stream", "colorspace_array"
        if family in ("/Separation", "/DeviceN"):
            if index == 2:
                return "/__alt_colorspace", "colorspace_array"
            if index == 3:
                return "/__tint_function", "colorspace_array"
            if index == 4:
                return "/__devicen_attrs", "colorspace_array"
            return context_key, parent_kind
        if family == "/Pattern":
            return "/__base_colorspace", "colorspace_array"
        return context_key, parent_kind
    return context_key, parent_kind


# --- allowlisted-slot value types -----------------------------------
#
# Key allowlisting alone is not structural: a string in a numeric
# slot (/Rotate (SECRET), /Widths [(SECRET)], /BaseFont (SECRET),
# /ProcSet [/SECRET]) is an allowlisted key carrying arbitrary
# hidden text that matches no target. Every allowlisted
# (kind, key) therefore also has a value type; a value of the
# wrong type promotes the page to raster in the builder and is
# residue in the verifier. The only string-valued slots in the
# whole allowlist are CIDSystemInfo Registry/Ordering (exact
# values) and the Indexed colorspace lookup (a binary table,
# validated by indexed_lookup_ok); every other string is invalid.


def _is_num(value: Any) -> bool:
    if isinstance(value, bool):
        return False
    if isinstance(value, int):
        return True
    try:
        number = float(value)
    except (TypeError, ValueError):
        return False
    # Decimal/float from pikepdf; reject strings that float()
    # would parse and non-finite values.
    return type(value).__name__ in ("float", "Decimal") and (
        number == number and abs(number) != float("inf")
    )


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_name(
    value: Any, allowed: set[str] | None = None,
    *, allow_font_name: bool = False,
) -> bool:
    import pikepdf

    if not isinstance(value, pikepdf.Name):
        return False
    if allowed is not None:
        return str(value) in allowed
    return proven_clean_name(value, allow_font_name=allow_font_name)


def _is_string(value: Any) -> bool:
    import pikepdf

    return isinstance(value, (pikepdf.String, str))


def _is_dict(value: Any) -> bool:
    import pikepdf

    return isinstance(value, pikepdf.Dictionary) and not isinstance(
        value, pikepdf.Stream
    )


def _is_stream(value: Any) -> bool:
    import pikepdf

    return isinstance(value, pikepdf.Stream)


def _array_items(value: Any) -> list[Any] | None:
    import pikepdf

    if isinstance(value, pikepdf.Array):
        return list(value)
    return None


def _num_array(
    value: Any, lengths: set[int] | None = None
) -> bool:
    items = _array_items(value)
    return (
        items is not None
        and (lengths is None or len(items) in lengths)
        and all(_is_num(item) for item in items)
    )


def _function_value(value: Any) -> bool:
    """Function dict/stream, array of them, or Identity/Default."""
    if _is_dict(value) or _is_stream(value):
        return True
    if _is_name(value, {"/Identity", "/Default"}):
        return True
    items = _array_items(value)
    return items is not None and all(
        _is_dict(item) or _is_stream(item)
        or _is_name(item, {"/Identity", "/Default"})
        for item in items
    )


def _colorspace_value(value: Any, depth: int = 0) -> bool:
    """Colorspace name (standard or resource name) or positional
    colorspace array, validated element by element."""
    if depth > 8:
        return False
    if _is_name(value):
        # A resource-entry name (/CS1) or a standard family name;
        # the name itself remains a needle/detector haystack.
        return True
    items = _array_items(value)
    if not items or not _is_name(items[0], _COLORSPACE_NAMES):
        return False
    family = str(items[0])
    if family in ("/DeviceGray", "/DeviceRGB", "/DeviceCMYK"):
        return len(items) == 1
    if family in ("/CalGray", "/CalRGB", "/Lab"):
        return len(items) == 2 and _is_dict(items[1])
    if family == "/ICCBased":
        return len(items) == 2 and _is_stream(items[1])
    if family == "/Indexed":
        if not (
            len(items) == 4
            and _colorspace_value(items[1], depth + 1)
            and _is_int(items[2]) and 0 <= items[2] <= 255
        ):
            return False
        if _is_string(items[3]):
            try:
                raw = (
                    bytes(items[3])
                    if not isinstance(items[3], str)
                    else items[3].encode("latin-1")
                )
            except Exception:
                return False
            return indexed_lookup_ok(raw)
        if _is_stream(items[3]):
            return indexed_lookup_stream_ok(items[3])
        return False
    if family == "/Separation":
        return (
            len(items) == 4
            and _is_name(items[1])
            and _colorspace_value(items[2], depth + 1)
            and _function_value(items[3])
        )
    if family == "/DeviceN":
        colorants = _array_items(items[1]) if len(items) >= 2 else None
        return (
            len(items) in (4, 5)
            and colorants is not None
            and all(_is_name(item) for item in colorants)
            and _colorspace_value(items[2], depth + 1)
            and _function_value(items[3])
            and (len(items) == 4 or _is_dict(items[4]))
        )
    if family == "/Pattern":
        return len(items) == 1 or (
            len(items) == 2
            and _colorspace_value(items[1], depth + 1)
        )
    return False


def _typed_value(spec: str, value: Any) -> bool:
    """Check ``value`` against one value-type spec token."""
    if spec == "num":
        return _is_num(value)
    if spec == "pos_num":
        return _is_num(value) and float(value) > 0
    if spec == "int":
        return _is_int(value)
    if spec == "pos_int":
        return _is_int(value) and value > 0
    if spec == "nonneg_int":
        return _is_int(value) and value >= 0
    if spec == "int01":
        return _is_int(value) and value in (0, 1)
    if spec == "bool":
        return isinstance(value, bool)
    if spec == "name_pattern":
        return _is_name(value)
    if spec == "font_name":
        return _is_name(value, allow_font_name=True)
    if spec == "opacity":
        return _is_num(value) and 0.0 < float(value) <= 1.0
    if spec == "dict":
        return _is_dict(value)
    if spec == "stream":
        return _is_stream(value)
    if spec == "dict_or_stream":
        return _is_dict(value) or _is_stream(value)
    if spec == "num_array":
        return _num_array(value)
    if spec == "num3":
        return _num_array(value, {3})
    if spec == "num4":
        return _num_array(value, {4})
    if spec == "num6":
        return _num_array(value, {6})
    if spec == "num9":
        return _num_array(value, {9})
    if spec == "num_or_num3":
        return _is_num(value) or _num_array(value, {3})
    if spec == "int_array":
        items = _array_items(value)
        return items is not None and all(
            _is_int(item) for item in items
        )
    if spec == "pos_int_array":
        items = _array_items(value)
        return items is not None and all(
            _is_int(item) and item > 0 for item in items
        )
    if spec == "bool_array":
        items = _array_items(value)
        return items is not None and all(
            isinstance(item, bool) for item in items
        )
    if spec == "name_pattern_array":
        items = _array_items(value)
        return items is not None and all(
            _is_name(item) for item in items
        )
    if spec == "procset":
        items = _array_items(value)
        return items is not None and all(
            _is_name(item, _PROCSET_NAMES) for item in items
        )
    if spec == "dict_array":
        items = _array_items(value)
        return items is not None and all(
            _is_dict(item) for item in items
        )
    if spec == "stream_array":
        items = _array_items(value)
        return items is not None and all(
            _is_stream(item) for item in items
        )
    if spec == "stream_or_stream_array":
        return _is_stream(value) or _typed_value(
            "stream_array", value
        )
    if spec == "function":
        return _function_value(value)
    if spec == "function_array":
        items = _array_items(value)
        return items is not None and all(
            _is_dict(item) or _is_stream(item) for item in items
        )
    if spec == "colorspace":
        return _colorspace_value(value)
    if spec == "encoding":
        return (
            _is_name(value, _ENCODING_NAMES)
            or _is_dict(value) or _is_stream(value)
        )
    if spec == "cmap_ref":
        return _is_name(value, _ENCODING_NAMES) or _is_stream(value)
    if spec == "cidtogidmap":
        return _is_stream(value) or _is_name(value, {"/Identity"})
    if spec == "mask":
        return _is_stream(value) or _num_array(value)
    if spec == "smask_image":
        return _is_stream(value) or _is_name(value, {"/None"})
    if spec == "smask_extgstate":
        return _is_dict(value) or _is_name(value, {"/None"})
    if spec == "halftone_ref":
        return (
            _is_dict(value) or _is_stream(value)
            or _is_name(value, {"/Default"})
        )
    if spec == "spot_function":
        return _function_value(value) or _is_name(
            value, _SPOT_FUNCTION_NAMES
        )
    if spec == "dash":
        items = _array_items(value)
        return (
            items is not None and len(items) == 2
            and _num_array(items[0]) and _is_num(items[1])
        )
    if spec == "extgstate_font":
        items = _array_items(value)
        return (
            items is not None and len(items) == 2
            and _is_dict(items[0]) and _is_num(items[1])
            and abs(float(items[1])) >= 1.0
        )
    if spec == "differences":
        items = _array_items(value)
        return items is not None and all(
            (_is_int(item) and 0 <= item <= 65535)
            or _is_name(item)
            for item in items
        )
    if spec == "widths_w":
        # CID /W and /W2: numbers and flat number arrays only.
        items = _array_items(value)
        return items is not None and all(
            _is_num(item) or _num_array(item) for item in items
        )
    if spec == "filter":
        if _is_name(value, _FILTER_NAMES):
            return True
        items = _array_items(value)
        return items is not None and all(
            _is_name(item, _FILTER_NAMES) for item in items
        )
    if spec == "decodeparms":
        if value is None or _is_dict(value):
            return True
        items = _array_items(value)
        return items is not None and all(
            item is None or _is_dict(item) for item in items
        )
    if spec == "rotate":
        return _is_int(value) and value % 90 == 0
    if spec == "bpc":
        return _is_int(value) and value in (1, 2, 4, 8, 16)
    if spec == "char_code":
        return _is_int(value) and 0 <= value <= 65535
    if spec == "lc_lj":
        return _is_int(value) and value in (0, 1, 2)
    if spec == "icc_n":
        return _is_int(value) and value in (1, 3, 4)
    if spec == "bits_per_sample":
        return _is_int(value) and value in (1, 2, 4, 8, 16, 32)
    if spec == "function_order":
        return _is_int(value) and value in (1, 3)
    return False


# Value type per allowlisted (kind, key). Enum-name, enum-int and
# boolean slots are checked from their tables above; every other
# allowlisted key must appear here, and a key with no spec is
# invalid rather than unchecked.
_VALUE_TYPES: dict[tuple[str, str], str] = {
    ("catalog", "/Pages"): "dict",
    ("pages", "/Parent"): "dict",
    ("pages", "/Kids"): "dict_array",
    ("pages", "/Count"): "nonneg_int",
    ("pages", "/MediaBox"): "num4",
    ("pages", "/CropBox"): "num4",
    ("pages", "/Resources"): "dict",
    ("pages", "/Rotate"): "rotate",
    ("page", "/Parent"): "dict",
    ("page", "/Contents"): "stream_or_stream_array",
    ("page", "/Resources"): "dict",
    ("page", "/MediaBox"): "num4",
    ("page", "/CropBox"): "num4",
    ("page", "/BleedBox"): "num4",
    ("page", "/TrimBox"): "num4",
    ("page", "/ArtBox"): "num4",
    ("page", "/Rotate"): "rotate",
    ("page", "/UserUnit"): "pos_num",
    ("page", "/Group"): "dict",
    ("resources", "/Font"): "dict",
    ("resources", "/XObject"): "dict",
    ("resources", "/ExtGState"): "dict",
    ("resources", "/ColorSpace"): "dict",
    ("resources", "/Pattern"): "dict",
    ("resources", "/Shading"): "dict",
    ("resources", "/Properties"): "dict",
    ("resources", "/ProcSet"): "procset",
    ("font", "/BaseFont"): "font_name",
    ("font", "/Encoding"): "encoding",
    ("font", "/FirstChar"): "char_code",
    ("font", "/LastChar"): "char_code",
    ("font", "/Widths"): "num_array",
    ("font", "/FontDescriptor"): "dict",
    ("font", "/ToUnicode"): "stream",
    ("font", "/DescendantFonts"): "dict_array",
    ("font", "/CIDSystemInfo"): "dict",
    ("font", "/DW"): "num",
    ("font", "/DW2"): "num_array",
    ("font", "/W"): "widths_w",
    ("font", "/W2"): "widths_w",
    ("font", "/CIDToGIDMap"): "cidtogidmap",
    ("font", "/FontBBox"): "num4",
    ("font", "/FontMatrix"): "num6",
    ("font", "/CharProcs"): "dict",
    ("font", "/Resources"): "dict",
    ("font_descriptor", "/FontName"): "font_name",
    ("font_descriptor", "/FontWeight"): "num",
    ("font_descriptor", "/Flags"): "int",
    ("font_descriptor", "/FontBBox"): "num4",
    ("font_descriptor", "/ItalicAngle"): "num",
    ("font_descriptor", "/Ascent"): "num",
    ("font_descriptor", "/Descent"): "num",
    ("font_descriptor", "/Leading"): "num",
    ("font_descriptor", "/CapHeight"): "num",
    ("font_descriptor", "/XHeight"): "num",
    ("font_descriptor", "/StemV"): "num",
    ("font_descriptor", "/StemH"): "num",
    ("font_descriptor", "/AvgWidth"): "num",
    ("font_descriptor", "/MaxWidth"): "num",
    ("font_descriptor", "/MissingWidth"): "num",
    ("font_descriptor", "/FontFile"): "stream",
    ("font_descriptor", "/FontFile2"): "stream",
    ("font_descriptor", "/FontFile3"): "stream",
    ("cid_system_info", "/Supplement"): "nonneg_int",
    ("encoding", "/Differences"): "differences",
    ("cmap", "/CIDSystemInfo"): "dict",
    ("cmap", "/UseCMap"): "cmap_ref",
    ("content", "/BBox"): "num4",
    ("content", "/Matrix"): "num6",
    ("content", "/Resources"): "dict",
    ("content", "/Group"): "dict",
    ("form", "/BBox"): "num4",
    ("form", "/Matrix"): "num6",
    ("form", "/Resources"): "dict",
    ("form", "/Group"): "dict",
    ("image", "/Width"): "pos_int",
    ("image", "/Height"): "pos_int",
    ("image", "/ColorSpace"): "colorspace",
    ("image", "/BitsPerComponent"): "bpc",
    ("image", "/Mask"): "mask",
    ("image", "/SMask"): "smask_image",
    ("image", "/Decode"): "num_array",
    ("pattern_tiling", "/BBox"): "num4",
    ("pattern_tiling", "/XStep"): "num",
    ("pattern_tiling", "/YStep"): "num",
    ("pattern_tiling", "/Resources"): "dict",
    ("pattern_tiling", "/Matrix"): "num6",
    ("shading_pattern", "/Shading"): "dict_or_stream",
    ("shading_pattern", "/Matrix"): "num6",
    ("shading_pattern", "/ExtGState"): "dict",
    ("shading", "/ColorSpace"): "colorspace",
    ("shading", "/Background"): "num_array",
    ("shading", "/BBox"): "num4",
    ("shading", "/Coords"): "num_array",
    ("shading", "/Domain"): "num_array",
    ("shading", "/Extend"): "bool_array",
    ("shading", "/Function"): "function",
    ("shading", "/VerticesPerRow"): "pos_int",
    ("shading", "/BitsPerCoordinate"): "pos_int",
    ("shading", "/BitsPerComponent"): "pos_int",
    ("shading", "/BitsPerFlag"): "pos_int",
    ("shading", "/Decode"): "num_array",
    ("extgstate", "/LW"): "num",
    ("extgstate", "/LC"): "lc_lj",
    ("extgstate", "/LJ"): "lc_lj",
    ("extgstate", "/ML"): "num",
    ("extgstate", "/D"): "dash",
    ("extgstate", "/OPM"): "int01",
    ("extgstate", "/Font"): "extgstate_font",
    ("extgstate", "/BG"): "function",
    ("extgstate", "/BG2"): "function",
    ("extgstate", "/UCR"): "function",
    ("extgstate", "/UCR2"): "function",
    ("extgstate", "/TR"): "function",
    ("extgstate", "/TR2"): "function",
    ("extgstate", "/HT"): "halftone_ref",
    ("extgstate", "/HTP"): "bool",
    ("extgstate", "/FL"): "num",
    ("extgstate", "/SM"): "num",
    ("extgstate", "/SMask"): "smask_extgstate",
    ("extgstate", "/CA"): "opacity",
    ("extgstate", "/ca"): "opacity",
    ("colorspace_dict", "/WhitePoint"): "num3",
    ("colorspace_dict", "/BlackPoint"): "num3",
    ("colorspace_dict", "/Gamma"): "num_or_num3",
    ("colorspace_dict", "/Matrix"): "num9",
    ("colorspace_dict", "/Range"): "num4",
    ("icc", "/N"): "icc_n",
    ("icc", "/Alternate"): "colorspace",
    ("icc", "/Range"): "num_array",
    ("devicen_attrs", "/Colorants"): "dict",
    ("devicen_attrs", "/Process"): "dict",
    ("devicen_attrs", "/MixingHints"): "dict",
    ("process", "/ColorSpace"): "colorspace",
    ("process", "/Components"): "name_pattern_array",
    ("mixing_hints", "/Solidities"): "dict",
    ("mixing_hints", "/PrintingOrder"): "name_pattern_array",
    ("mixing_hints", "/DotGain"): "dict",
    ("function", "/Domain"): "num_array",
    ("function", "/Range"): "num_array",
    ("function", "/C0"): "num_array",
    ("function", "/C1"): "num_array",
    ("function", "/N"): "num",
    ("function", "/Encode"): "num_array",
    ("function", "/Decode"): "num_array",
    ("function", "/Size"): "pos_int_array",
    ("function", "/BitsPerSample"): "bits_per_sample",
    ("function", "/Order"): "function_order",
    ("function", "/Bounds"): "num_array",
    ("function", "/Functions"): "function_array",
    ("halftone", "/Frequency"): "num",
    ("halftone", "/Angle"): "num",
    ("halftone", "/SpotFunction"): "spot_function",
    ("halftone", "/Width"): "pos_int",
    ("halftone", "/Height"): "pos_int",
    ("halftone", "/Thresholds"): "stream",
    ("halftone", "/Xsquare"): "int",
    ("halftone", "/Ysquare"): "int",
    ("smask", "/BC"): "num_array",
    ("smask", "/G"): "stream",
    ("smask", "/TR"): "function",
    ("group", "/CS"): "colorspace",
    ("decodeparms", "/Predictor"): "int",
    ("decodeparms", "/Colors"): "pos_int",
    ("decodeparms", "/BitsPerComponent"): "pos_int",
    ("decodeparms", "/Columns"): "pos_int",
    ("decodeparms", "/EarlyChange"): "int01",
    ("decodeparms", "/K"): "int",
    ("decodeparms", "/Rows"): "pos_int",
    ("decodeparms", "/DamagedRowsBeforeError"): "nonneg_int",
    ("decodeparms", "/ColorTransform"): "int01",
    ("decodeparms", "/JBIG2Globals"): "stream",
    ("property_list", "/MCID"): "nonneg_int",
    ("property_list", "/BBox"): "num4",
    ("font_file", "/Length1"): "nonneg_int",
    ("font_file", "/Length2"): "nonneg_int",
    ("font_file", "/Length3"): "nonneg_int",
}


def entry_value_ok(
    kind: str, context_key: str, value: Any
) -> bool:
    """Value type of one arbitrary-name-table entry.

    Resource category entries, CharProcs, DeviceN Colorants,
    Solidities and DotGain entries have arbitrary names, but
    their values still have exactly one structural type; a
    string entry in any of them is a hidden-text carrier.
    """
    if kind == "resource_category":
        if context_key in ("/Font", "/ExtGState", "/Properties"):
            return _is_dict(value)
        if context_key == "/XObject":
            return _is_stream(value)
        if context_key == "/ColorSpace":
            return (
                _colorspace_value(value)
                or _is_dict(value) or _is_stream(value)
            )
        if context_key in ("/Pattern", "/Shading"):
            return _is_dict(value) or _is_stream(value)
        return False
    if kind == "charprocs":
        return _is_stream(value)
    if kind == "colorants":
        return _colorspace_value(value)
    if kind == "solidities":
        return _is_num(value)
    if kind == "dotgain":
        return _is_dict(value) or _is_stream(value)
    return False


def value_ok(
    kind: str, key: str, value: Any, context_key: str = ""
) -> bool:
    """False for external-stream refs and invalid enum/structural
    values in an allowlisted slot (builder: promote to raster;
    verifier: residue). A value of the wrong type for its slot
    is invalid, not ordinary."""
    import pikepdf

    if key in ("/F", "/FFilter", "/FDecodeParms"):
        return False
    if kind in _ARBITRARY_ENTRY_KINDS:
        return entry_value_ok(kind, context_key, value)
    if key == "/Length":
        return _is_int(value) and value >= 0
    if key == "/Filter":
        return _typed_value("filter", value)
    if key == "/DecodeParms":
        return _typed_value("decodeparms", value)
    enum_names = _ENUM_NAME_VALUES.get((kind, key))
    if enum_names is not None:
        if isinstance(value, pikepdf.Array):
            # Only /BM and artifact /Attached may be arrays of
            # enum names.
            if (kind, key) not in (
                ("extgstate", "/BM"),
                ("property_list", "/Attached"),
            ):
                return False
            return all(
                isinstance(item, pikepdf.Name)
                and str(item) in enum_names
                for item in value
            )
        return (
            isinstance(value, pikepdf.Name)
            and str(value) in enum_names
        )
    enum_ints = _ENUM_INT_VALUES.get((kind, key))
    if enum_ints is not None:
        return (
            isinstance(value, int) and not isinstance(value, bool)
            and value in enum_ints
        )
    if (kind, key) in _BOOL_KEYS:
        return isinstance(value, bool)
    if kind == "cid_system_info" and key in ("/Registry", "/Ordering"):
        if not _is_string(value):
            return False
        text = scalar_text(value)
        if text is None and isinstance(value, str):
            text = value
        if key == "/Registry":
            return text == "Adobe"
        return text in _KNOWN_CID_ORDERINGS
    if key == "/UseBlackPtComp":
        return str(value) in ("/ON", "/OFF", "/Default")
    spec = _VALUE_TYPES.get((kind, key))
    if spec is None:
        # No type spec: not an allowlisted slot we understand.
        # Unchecked is how string carriers survived, so fail.
        return False
    return _typed_value(spec, value)


# Parent/page back-references (/Parent, /P, /Pg) are followed by
# the verifier (an orphan structure parent or page reachable only
# through one is still residue; the visited-objgen set breaks
# cycles) and stripped by the builder from copied pages, so the
# surviving graph never carries them.


# --- Class-1 auxiliary stream validators -----------------------------
#
# Non-content, non-image streams on a copied page MUST satisfy a
# strict, O(N) structural grammar. Any stream failing validation
# promotes the page to raster in the builder and emits
# redaction_residue in the verifier.

_CMAP_KEYWORDS = {
    "/CIDInit", "/ProcSet", "/CIDSystemInfo", "/Registry",
    "/Ordering", "/Supplement", "/CMapName", "/CMapType",
    "/WMode", "/CMap", "/Adobe-Identity-UCS",
}
_CMAP_OPERATORS = {
    "CMapName", "findresource", "begin", "end", "dict", "def",
    "currentdict", "defineresource", "pop", "dup", "begincmap",
    "endcmap", "begincodespacerange", "endcodespacerange",
    "beginbfchar", "endbfchar", "beginbfrange", "endbfrange",
    "begincidchar", "endcidchar", "begincidrange", "endcidrange",
    "beginnotdefchar", "endnotdefchar", "beginnotdefrange",
    "endnotdefrange", "usecmap", "usefont",
    "beginrearrangedfont", "endrearrangedfont",
    "beginusematrix", "endusematrix",
}
_CMAP_TOKEN_RE = re.compile(
    r"<<|>>|\[|\]|<[0-9A-Fa-f\s]*>|\((?:\\.|[^\\()])*\)"
    r"|/[A-Za-z0-9_.+-]+|[+-]?\d+|[^\s\[\]<>()/]+"
)
_CMAP_DSC_COMMENT_RE = re.compile(
    r"\A(?:!PS-Adobe-[0-9.]+(?:\s+Resource-CMap)?"
    r"|%(?:EndComments|EOF|EndResource))\Z"
)
_TYPE4_FUNCTION_OPS = {
    "abs", "add", "atan", "ceiling", "cos", "cvi", "cvr", "div",
    "exp", "floor", "idiv", "ln", "log", "mod", "mul", "neg",
    "round", "sin", "sqrt", "sub", "truncate", "and", "bitshift",
    "eq", "false", "ge", "gt", "le", "lt", "ne", "not", "or",
    "true", "xor", "if", "ifelse", "copy", "dup", "exch",
    "index", "pop", "roll",
}
_TYPE4_NUM_RE = re.compile(
    r"\A[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?\Z"
)
_META_TRANSPORT_RE = re.compile(
    r"(?:%[0-9A-Fa-f]{2}){2,}"
    r"|(?:=[0-9A-Fa-f]{2}){2,}"
    r"|(?:&(?:#[0-9]+|[A-Za-z][A-Za-z0-9]*);){2,}"
    r"|(?:\\(?:u\{[0-9A-Fa-f]+\}|u[0-9A-Fa-f]{4}|x[0-9A-Fa-f]{2})){2,}"
    r"|(?:[0-9A-Fa-f]{2}[:\-_.,;|]){3,}[0-9A-Fa-f]{2}"
    r"|(?:0[xX][0-9A-Fa-f]{2}[\s,;]+){3,}0[xX][0-9A-Fa-f]{2}"
    r"|(?:(?<![0-9A-Fa-f])[0-9A-Fa-f]{2}\s+){4,}[0-9A-Fa-f]{2}(?![0-9A-Fa-f])"
)
_ICC_ALLOWED_ALNUM_RE = re.compile(
    r"\A(?:IEC\d{4,5}(?:-[0-9.]+)?|ISO\d+(?:-\d+)?|v\d+(?:\.\d+)*"
    r"|D\d{2}|P[1-9]|BT\.\d+|Rec\.\d+|ITU-R|sRGB|RGB\d*|CMYK\d*"
    r"|v[24]|19\d\d|20\d\d|[0-9]+(?:\.[0-9]+)+)\Z"
)
_URL_RE = re.compile(r"\Ahttps?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]+\Z")
_ICC_STANDARD_TAGS = {
    "desc", "cprt", "wtpt", "bkpt", "rXYZ", "gXYZ", "bXYZ",
    "rTRC", "gTRC", "bTRC", "kTRC", "chad", "chrm", "dmnd",
    "dmdd", "vued", "view", "lumi", "meas", "tech", "A2B0",
    "A2B1", "A2B2", "B2A0", "B2A1", "B2A2", "gamt", "clrt",
    "clro", "cicp", "mmod", "ndin", "vcgt", "B2D0", "B2D1",
    "B2D2", "B2D3", "D2B0", "D2B1", "D2B2", "D2B3", "calt",
    "resp", "pseq", "psid", "rig0", "rig2", "ncl2", "bfd ",
}
_ICC_TEXT_TAGS = {"desc", "cprt", "dmnd", "dmdd", "vued"}
_ICC_BINARY_TYPES = {
    b"XYZ ", b"curv", b"para", b"sf32", b"sig ", b"mft1", b"mft2",
    b"mAB ", b"mBA ", b"view", b"meas", b"chrm", b"cicp", b"vcgt",
    b"ndin", b"mmod", b"clrt", b"clro", b"ncl2", b"data", b"pseq",
    b"psid", b"rcs2", b"uf32", b"ui16", b"ui08", b"s15 ",
}
_SFNT_STANDARD_TAGS = {
    "cmap", "head", "hhea", "hmtx", "maxp", "name", "OS/2",
    "post", "cvt ", "fpgm", "glyf", "loca", "prep", "gasp",
    "VORG", "EBDT", "EBLC", "EBSC", "CBDT", "CBLC", "sbix",
    "BASE", "GDEF", "GPOS", "GSUB", "JSTF", "MATH", "STAT",
    "hdmx", "kern", "LTSH", "MERG", "PCLT", "VDMX", "vhea",
    "vmtx", "avar", "cvar", "fvar", "gvar", "HVAR", "MVAR",
    "VVAR", "COLR", "CPAL", "feat", "morx", "mort", "prop",
    "opbd", "lcar", "trak", "bsln", "just", "ankr", "kerx",
    "ltag",
}


_SPACED_B64_META_RE = re.compile(
    r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{4}(?:\s+[A-Za-z0-9+/]{4}){2,}"
    r"(?:\s+[A-Za-z0-9+/]{2,4}={0,2})?"
)
_ICC_CAMEL_ALLOW = {
    "sRGB", "DisplayP3", "ProPhoto", "ColorMatch", "DeviceRGB",
    "DeviceCMYK", "DeviceGray", "iPhone", "MacOS", "macOS", "OpenType",
}


def _is_proven_clean_metadata_text(
    text: str, *, max_len: int = 512, strict_icc: bool = False
) -> bool:
    """Reject opaque/encoded/padded/high-entropy metadata strings."""
    if len(text) > max_len or any(
        not (ch.isprintable() or ch in "\r\n\t") for ch in text
    ):
        return False
    if _META_TRANSPORT_RE.search(text):
        return False
    for m in _SPACED_B64_META_RE.finditer(text):
        compact = re.sub(r"\s+", "", m.group(0))
        if any(c.isdigit() or c in "+/=" for c in compact) or (
            any(c.isupper() for c in compact)
            and any(c.islower() for c in compact)
            and _base64_decoded(compact) is not None
        ):
            return False
    for raw_tok in text.split():
        if _URL_RE.match(raw_tok):
            if any(
                len(p) >= 16 and (
                    all(c in "0123456789abcdefABCDEF" for c in p)
                    or (
                        any(c.isupper() for c in p)
                        and any(c.islower() for c in p)
                        and any(c.isdigit() for c in p)
                    )
                )
                for p in re.split(r"[/=?&#-]", raw_tok)
            ):
                return False
            continue
        if not strict_icc and len(set(raw_tok)) == 1 and raw_tok[0] in "-=_":
            continue
        if len(raw_tok) >= 6:
            lead = len(raw_tok) - len(raw_tok.lstrip("!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~"))
            trail = len(raw_tok) - len(raw_tok.rstrip("!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~"))
            if lead >= 2 or trail >= 2:
                el, er = raw_tok[:lead], raw_tok[len(raw_tok) - trail:] if trail else ""
                ok_l = not el or set(el) <= set("(\"'")
                ok_r = not er or set(er) <= set(")\"'.,;:")
                if not (ok_l and ok_r):
                    return False
            if (
                lead == 1 and trail == 1 and raw_tok[0] not in ("(", '"', "'")
                and raw_tok[-1] not in (")", '"', "'", ".", ",", ";", ":")
            ):
                return False
        if sum(1 for c in raw_tok if c in "!#$%&*+<=>?@^`~|") >= 2:
            return False
        tok = raw_tok.strip(".,;:()\"'")
        if not tok or (strict_icc and _ICC_ALLOWED_ALNUM_RE.match(tok)):
            continue
        if not strict_icc:
            if proven_clean_name(tok, allow_font_name=True):
                continue
            if ";" in tok and all(
                not part or re.match(r"\A[0-9]+(?:\.[0-9]+)*\Z", part)
                or proven_clean_name(part, allow_font_name=True)
                for part in tok.split(";")
            ):
                continue
        n = len(tok)
        if n >= 8 and (
            all(c in "0123456789abcdefABCDEF" for c in tok) or tok.isdigit()
        ):
            return False
        up, lo, dg = (
            any(c.isupper() for c in tok),
            any(c.islower() for c in tok),
            any(c.isdigit() for c in tok),
        )
        if n >= 8 and (
            _base64_decoded(tok) is not None or _base32_decoded(tok) is not None
        ) and (
            dg or any(c in "+/=_-" for c in tok) or tok.isupper()
            or (any(c.isupper() for c in tok[1:]) and lo)
        ):
            return False
        if n >= 8 and up and lo and dg and not re.match(
            r"\A[A-Za-z]+[0-9]+(?:\.[0-9]+)*\Z", tok
        ):
            return False
        if n >= 8 and (
            (tok[0] == tok[1] and tok[0].isalnum())
            or (tok[-1] == tok[-2] and (tok[-1].isupper() or dg))
        ):
            return False
        vowels = sum(1 for c in tok.lower() if c in "aeiouy")
        if strict_icc:
            # Inverted allowlist for ICC desc/cprt/dmnd/dmdd/vued tokens:
            # only known ICC identifiers, CamelCase names, or normal words.
            if tok in _ICC_CAMEL_ALLOW or _ICC_ALLOWED_ALNUM_RE.match(tok):
                continue
            if not re.match(r"\A[A-Za-z]+(?:-[A-Za-z]+)*\Z", tok):
                return False
            if n >= 6 and tok.isupper():
                return False
            if any(c.isupper() for c in tok[1:]) and lo and "-" not in tok:
                return False
            if n >= 6 and (
                vowels < 0.22 * n
                or bool(re.search(r"[^aeiouyAEIOUY]{5,}", tok))
            ):
                return False
            if n >= 8 and (
                (tok[0] == tok[1])
                or (tok[-1] == tok[-2] and tok[-1].isupper())
            ):
                return False
            continue
        else:
            if n >= 12 and _shannon_entropy(tok) >= 3.8 and (
                dg or sum(
                    1 for a, b in zip(tok, tok[1:])
                    if a.isalpha() and b.isalpha() and a.isupper() != b.isupper()
                ) >= 4
            ):
                return False
            if n >= 10 and tok.isupper() and tok.isalpha() and (
                vowels < 0.20 * n or bool(re.search(r"[^AEIOUY]{5,}", tok))
            ):
                return False
    return True


def _covered_gaps_zero(raw: bytes, covered: list[tuple[int, int]]) -> bool:
    covered.sort()
    cursor = 0
    for s, e in covered:
        if s > cursor and any(b != 0 for b in raw[cursor:s]):
            return False
        cursor = max(cursor, e)
    return not any(b != 0 for b in raw[cursor:])


_CMAP_SECTION_BEGIN = {
    "begincodespacerange": "codespacerange",
    "beginbfchar": "bfchar",
    "beginbfrange": "bfrange",
    "begincidchar": "cidchar",
    "begincidrange": "cidrange",
    "beginnotdefchar": "notdefchar",
    "beginnotdefrange": "notdefrange",
}
_CMAP_SECTION_END = {
    "end" + v: v for v in _CMAP_SECTION_BEGIN.values()
}


def validate_cmap_stream(stream: Any, deadline: Any = None) -> bool:
    """Class-1 strict CMap section state-machine validator."""
    _check_deadline(deadline)
    try:
        length = stream.get("/Length")
        if length is not None and int(length) > (4 << 20):
            return False
        raw = stream.read_bytes()
        text = raw.decode("ascii")
    except Exception:
        return False
    if not raw or len(raw) > (4 << 20) or any(
        (ord(c) < 32 and c not in "\t\r\n") or ord(c) > 126 for c in text
    ):
        return False
    cleaned: list[str] = []
    for idx, line in enumerate(text.splitlines()):
        if idx % 1024 == 0:
            _check_deadline(deadline)
        in_str, esc, cut = 0, False, -1
        for pos, ch in enumerate(line):
            if esc:
                esc = False
            elif ch == "\\" and in_str:
                esc = True
            elif ch == "(":
                in_str += 1
            elif ch == ")" and in_str:
                in_str -= 1
            elif ch == "%" and not in_str:
                cut = pos
                break
        if cut >= 0:
            body = line[cut + 1:].strip()
            if body and (len(body) > 32 or not _CMAP_DSC_COMMENT_RE.match(body)):
                return False
            line = line[:cut]
        cleaned.append(line)
    tokens = _CMAP_TOKEN_RE.findall("\n".join(cleaned))
    if not tokens:
        return False
    has_begin = has_end = False
    d_depth = a_depth = 0
    section: str | None = None
    slot_idx = 0
    cmap_name_seen = False
    prev = ""
    prev_was_int = False
    for idx, tok in enumerate(tokens):
        if idx % 2048 == 0:
            _check_deadline(deadline)
        if section is not None:
            if tok in _CMAP_SECTION_END:
                if _CMAP_SECTION_END[tok] != section or a_depth != 0 or slot_idx != 0:
                    return False
                section = None
                prev, prev_was_int = tok, False
                continue
            if tok == "[":
                if section != "bfrange" or slot_idx != 2 or a_depth != 0:
                    return False
                a_depth = 1
                prev, prev_was_int = tok, False
                continue
            if tok == "]":
                if section != "bfrange" or a_depth != 1:
                    return False
                a_depth = 0
                slot_idx = 0
                prev, prev_was_int = tok, False
                continue
            if tok.startswith("<") and tok.endswith(">"):
                inner = re.sub(r"\s+", "", tok[1:-1])
                if not inner or len(inner) % 2:
                    return False
                nbytes = len(inner) // 2
                if section == "codespacerange":
                    if not 1 <= nbytes <= 4:
                        return False
                    slot_idx = (slot_idx + 1) % 2
                elif section == "bfchar":
                    if slot_idx == 0:
                        if not 1 <= nbytes <= 4:
                            return False
                        slot_idx = 1
                    else:
                        if not 2 <= nbytes <= 8 or nbytes % 2:
                            return False
                        slot_idx = 0
                elif section == "bfrange":
                    if a_depth == 1:
                        if not 2 <= nbytes <= 8 or nbytes % 2:
                            return False
                    elif slot_idx in (0, 1):
                        if not 1 <= nbytes <= 4:
                            return False
                        slot_idx += 1
                    else:
                        if not 2 <= nbytes <= 8 or nbytes % 2:
                            return False
                        slot_idx = 0
                elif section in ("cidchar", "notdefchar"):
                    if slot_idx != 0 or not 1 <= nbytes <= 4:
                        return False
                    slot_idx = 1
                elif section in ("cidrange", "notdefrange"):
                    if slot_idx not in (0, 1) or not 1 <= nbytes <= 4:
                        return False
                    slot_idx += 1
                prev, prev_was_int = tok, False
                continue
            if re.match(r"\A\d+\Z", tok):
                val = int(tok)
                if not 0 <= val <= 65535:
                    return False
                if section in ("cidchar", "notdefchar") and slot_idx == 1:
                    slot_idx = 0
                elif section in ("cidrange", "notdefrange") and slot_idx == 2:
                    slot_idx = 0
                else:
                    return False
                prev, prev_was_int = tok, True
                continue
            return False

        # Outside section (header/footer)
        if tok == "<<":
            d_depth += 1
            prev, prev_was_int = tok, False
        elif tok == ">>":
            d_depth -= 1
            if d_depth < 0:
                return False
            prev, prev_was_int = tok, False
        elif tok.startswith("<") and tok.endswith(">"):
            # Hex strings forbidden outside CMap data sections.
            return False
        elif tok.startswith("(") and tok.endswith(")"):
            inner = tok[1:-1]
            if not (
                (prev == "/Registry" and inner == "Adobe")
                or (prev == "/Ordering" and inner in _KNOWN_CID_ORDERINGS)
            ):
                return False
            prev, prev_was_int = tok, False
        elif tok.startswith("/"):
            if tok in _CMAP_KEYWORDS:
                pass
            elif prev == "/CMapName" and not cmap_name_seen and proven_clean_name(
                tok, allow_font_name=True
            ):
                cmap_name_seen = True
            elif prev == "/UseCMap" and tok in _ENCODING_NAMES:
                pass
            else:
                return False
            prev, prev_was_int = tok, False
        elif tok in _CMAP_SECTION_BEGIN:
            if not prev_was_int or not has_begin or d_depth != 0:
                return False
            section = _CMAP_SECTION_BEGIN[tok]
            slot_idx = 0
            prev, prev_was_int = tok, False
        elif tok in _CMAP_OPERATORS:
            if tok in _CMAP_SECTION_END:
                return False
            has_begin = has_begin or tok == "begincmap"
            has_end = has_end or tok == "endcmap"
            prev, prev_was_int = tok, False
        elif re.match(r"\A\d+\Z", tok):
            if not 0 <= int(tok) <= 65535:
                return False
            prev, prev_was_int = tok, True
        else:
            return False
    return (
        has_begin and has_end and section is None
        and d_depth == 0 and a_depth == 0
    )


def validate_function_stream(stream: Any, deadline: Any = None) -> bool:
    """Class-1 strict PostScript Type-4 Function token allowlist."""
    _check_deadline(deadline)
    try:
        ftype = stream.get("/FunctionType")
        length = stream.get("/Length")
        if not _is_int(ftype) or int(ftype) != 4 or (
            length is not None and int(length) > (256 << 10)
        ):
            return False
        raw = stream.read_bytes()
        text = raw.decode("ascii")
    except Exception:
        return False
    if not raw or len(raw) > (256 << 10) or any(c in text for c in "%()<>[]/") or any(
        (ord(c) < 32 and c not in "\t\r\n") or ord(c) > 126 for c in text
    ):
        return False
    tokens = re.findall(r"\{|\}|[^\s{}]+", text)
    if len(tokens) < 2 or tokens[0] != "{" or tokens[-1] != "}":
        return False
    depth = 0
    for idx, tok in enumerate(tokens):
        if idx % 2048 == 0:
            _check_deadline(deadline)
        if tok == "{":
            depth += 1
        elif tok == "}":
            depth -= 1
            if depth < 0 or (depth == 0 and idx != len(tokens) - 1):
                return False
        elif tok not in _TYPE4_FUNCTION_OPS and not _TYPE4_NUM_RE.match(tok):
            return False
    return depth == 0


def _icc_extract_text(payload: bytes) -> list[str] | None:
    if len(payload) < 8:
        return None
    tsig = payload[:4]
    if tsig == b"text":
        try:
            return [payload[8:].rstrip(b"\x00").decode("ascii")]
        except UnicodeDecodeError:
            return None
    if tsig == b"desc":
        if len(payload) < 12:
            return None
        asc_len = struct.unpack(">I", payload[8:12])[0]
        if 12 + asc_len > len(payload):
            return None
        try:
            strings = [payload[12:12 + asc_len].rstrip(b"\x00").decode("ascii")]
        except UnicodeDecodeError:
            return None
        pos = 12 + asc_len
        if pos + 8 <= len(payload):
            u_cnt = struct.unpack(">I", payload[pos + 4:pos + 8])[0]
            pos += 8
            if u_cnt > 0:
                if pos + u_cnt * 2 > len(payload):
                    return None
                try:
                    strings.append(
                        payload[pos:pos + u_cnt * 2].decode("utf-16-be").rstrip("\x00")
                    )
                except UnicodeDecodeError:
                    return None
                pos += u_cnt * 2
            if pos + 70 <= len(payload):
                sc_len = min(payload[pos + 2], 67)
                pos += 3
                sc = payload[pos:pos + sc_len].rstrip(b"\x00")
                if sc:
                    strings.append(sc.decode("latin-1"))
                if any(b != 0 for b in payload[pos + sc_len:pos + 67]):
                    return None
                pos += 67
        return None if any(b != 0 for b in payload[pos:]) else strings
    if tsig == b"mluc":
        if len(payload) < 16:
            return None
        rcnt, rsz = struct.unpack(">II", payload[8:16])
        hdr_end = 16 + rcnt * rsz
        if rsz < 12 or rcnt > 64 or hdr_end > len(payload):
            return None
        strings, covered = [], [(0, hdr_end)]
        for i in range(rcnt):
            slen, soff = struct.unpack(">II", payload[20 + i * rsz:28 + i * rsz])
            if soff < hdr_end or soff + slen > len(payload) or slen % 2:
                return None
            try:
                strings.append(
                    payload[soff:soff + slen].decode("utf-16-be").rstrip("\x00")
                )
            except UnicodeDecodeError:
                return None
            covered.append((soff, soff + slen))
        return strings if _covered_gaps_zero(payload, covered) else None
    return None


_ICC_DEVICE_CLASSES = {
    b"scnr", b"mntr", b"prtr", b"link", b"spac", b"abst", b"nmcl",
}
_ICC_COLOR_SPACES = {
    b"XYZ ", b"Lab ", b"Luv ", b"YCbr", b"Yxy ", b"RGB ", b"GRAY",
    b"HSV ", b"HLS ", b"CMYK", b"CMY ",
}
_ICC_PLATFORMS = {b"\x00\x00\x00\x00", b"APPL", b"MSFT", b"SGI ", b"SUNW"}
_ICC_4CC_RE = re.compile(rb"\A(?:\x00{4}|[\x20-\x7e]{4})\Z")
_ICC_PRINTABLE8_RE = re.compile(rb"[\x20-\x7e]{8,}")


def _icc_binary_tag_ok(payload: bytes) -> bool:
    if len(payload) < 8:
        return False
    tsig = payload[:4]
    if tsig not in _ICC_BINARY_TYPES:
        return False
    if payload[4:8] != b"\x00\x00\x00\x00":
        return False
    if tsig == b"XYZ " and len(payload) != 20:
        return False
    if tsig == b"sig " and len(payload) != 12:
        return False
    if tsig == b"sf32" and (len(payload) - 8) % 4 != 0:
        return False
    if tsig == b"para" and len(payload) not in (16, 24, 28, 32, 40):
        return False
    if tsig == b"curv":
        if len(payload) < 12:
            return False
        cnt = struct.unpack(">I", payload[8:12])[0]
        if len(payload) != 12 + cnt * 2:
            return False
    if tsig == b"chrm":
        if len(payload) < 12:
            return False
        ch_cnt = struct.unpack(">H", payload[8:10])[0]
        if len(payload) != 12 + ch_cnt * 8:
            return False
    return not any(
        not is_proven_clean_structural_run(m.group(0), min_len=8)
        for m in _ICC_PRINTABLE8_RE.finditer(payload[4:])
    )


def _extract_icc_tables(raw: bytes) -> list[str] | None:
    if len(raw) < 132 or len(raw) > (4 << 20):
        return None
    if struct.unpack(">I", raw[0:4])[0] != len(raw) or raw[36:40] != b"acsp":
        return None
    # Validate structured 128-byte ICC header fields + zero reserved bytes 100..127.
    if (
        raw[100:128] != b"\x00" * 28
        or raw[10:12] != b"\x00\x00"
        or raw[8] not in (2, 4)
        or raw[12:16] not in _ICC_DEVICE_CLASSES
        or raw[16:20] not in _ICC_COLOR_SPACES
        or raw[20:24] not in (b"XYZ ", b"Lab ")
        or raw[40:44] not in _ICC_PLATFORMS
        or not _ICC_4CC_RE.match(raw[4:8])
        or not _ICC_4CC_RE.match(raw[48:52])
        or not _ICC_4CC_RE.match(raw[52:56])
        or not _ICC_4CC_RE.match(raw[80:84])
        or struct.unpack(">I", raw[64:68])[0] not in (0, 1, 2, 3)
    ):
        return None
    yr, mo, dy, hr, mn, sc = struct.unpack(">6H", raw[24:36])
    if not (
        0 <= yr <= 2100 and 0 <= mo <= 12 and 0 <= dy <= 31
        and 0 <= hr <= 23 and 0 <= mn <= 59 and 0 <= sc <= 59
    ):
        return None
    # Reject any opaque printable run >= 8 B in non-4CC header spans.
    for span in (raw[44:68], raw[68:100]):
        if any(
            not is_proven_clean_structural_run(m.group(0), min_len=8)
            for m in _ICC_PRINTABLE8_RE.finditer(span)
        ):
            return None
    tcnt = struct.unpack(">I", raw[128:132])[0]
    tend = 132 + tcnt * 12
    if tcnt > 256 or tend > len(raw):
        return None
    covered: list[tuple[int, int]] = [(0, tend)]
    texts: list[str] = []
    for i in range(tcnt):
        base = 132 + i * 12
        try:
            sig = raw[base:base + 4].decode("ascii")
        except UnicodeDecodeError:
            return None
        off, sz = struct.unpack(">II", raw[base + 4:base + 12])
        if sig not in _ICC_STANDARD_TAGS or off < tend or sz < 4 or off + sz > len(raw):
            return None
        covered.append((off, min(len(raw), (off + sz + 3) & ~3)))
        payload = raw[off:off + sz]
        if sig in _ICC_TEXT_TAGS:
            strings = _icc_extract_text(payload)
            if strings is None or not all(
                _is_proven_clean_metadata_text(t, max_len=512, strict_icc=True)
                for t in strings
            ):
                return None
            texts.extend(strings)
        elif not _icc_binary_tag_ok(payload):
            return None
    return texts if _covered_gaps_zero(raw, covered) else None


def validate_icc_stream(stream: Any, deadline: Any = None) -> bool:
    """Class-1 ICC profile header, bounds, trailing-junk & text check."""
    _check_deadline(deadline)
    try:
        length = stream.get("/Length")
        if length is not None and int(length) > (4 << 20):
            return False
        raw = stream.read_bytes()
    except Exception:
        return False
    return _extract_icc_tables(raw) is not None


_POST_GLYPH_RE = re.compile(r"\A[A-Za-z._][A-Za-z0-9._-]{0,31}\Z")
_SFNT_WORD_OPAQUE_RE = re.compile(
    rb"[A-Z]{8,}|[a-z]{8,}|[A-Z][a-z]{7,}|[A-Za-z0-9._+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"
)
_SFNT_HINT_OUTLINE_TAGS = {"glyf", "fpgm", "prep", "gvar", "cvt "}


def _is_clean_post_glyph_name(name: str) -> bool:
    if not name or not _POST_GLYPH_RE.match(name):
        return False
    if proven_clean_name(name, allow_font_name=False):
        return True
    # Standard AGL / OpenType glyph names (e.g. Acircumflexhookabove,
    # uniFEAE.fina.longstart, guillemotleft.case, f_f_i).
    parts = [p for p in name.split(".") if p]
    if not parts:
        return False
    for p in parts:
        if _NONFONT_GLYPH_CODE_RE.match(p):
            continue
        if re.match(r"\A[A-Za-z][a-z_]{0,24}\Z", p):
            continue
        if re.match(r"\A[A-Za-z]{1,4}[0-9]{1,5}\Z", p):
            continue
        return False
    return True


def _validate_post_table(tbl: bytes) -> list[str] | None:
    if len(tbl) < 32:
        return None
    ver = tbl[:4]
    if ver in (b"\x00\x01\x00\x00", b"\x00\x03\x00\x00"):
        return [] if len(tbl) == 32 else None
    if ver == b"\x00\x02\x50\x00":
        if len(tbl) < 34:
            return None
        ng = struct.unpack(">H", tbl[32:34])[0]
        return [] if len(tbl) == 34 + ng else None
    if ver == b"\x00\x02\x00\x00":
        if len(tbl) < 34:
            return None
        ng = struct.unpack(">H", tbl[32:34])[0]
        pos = 34 + ng * 2
        if pos > len(tbl):
            return None
        gnames: list[str] = []
        while pos < len(tbl):
            slen = tbl[pos]
            if slen == 0 and all(b == 0 for b in tbl[pos:]) and len(tbl) - pos <= 3:
                break
            pos += 1
            if pos + slen > len(tbl):
                return None
            try:
                gname = tbl[pos:pos + slen].decode("ascii")
            except UnicodeDecodeError:
                return None
            if not _is_clean_post_glyph_name(gname):
                return None
            gnames.append(gname)
            pos += slen
        return gnames
    return None


def _extract_font_tables(stream: Any, raw: bytes) -> list[str] | None:
    """Validate TrueType SFNT container strictly to EOF; fail closed on CFF/Type1."""
    if len(raw) < 16 or len(raw) > (32 << 20):
        return None
    if raw[:4] not in (b"\x00\x01\x00\x00", b"true"):
        # Raw CFF (/Type1C, /CIDFontType0C) and Type1 (/FontFile)
        # fail closed to raster (preserving crisp vector copy on
        # standard embedded TrueType /FontFile2 + Base-14 fonts).
        return None
    nt = struct.unpack(">H", raw[4:6])[0]
    dend = 12 + nt * 16
    if not 1 <= nt <= 64 or dend > len(raw):
        return None
    covered: list[tuple[int, int]] = [(0, dend)]
    max_end = dend
    tables: dict[str, bytes] = {}
    for i in range(nt):
        b = 12 + i * 16
        try:
            tag = raw[b:b + 4].decode("ascii")
        except UnicodeDecodeError:
            return None
        _chk, off, ln = struct.unpack(">III", raw[b + 4:b + 16])
        if (
            tag not in _SFNT_STANDARD_TAGS or tag in tables
            or off < dend or off + ln > len(raw)
        ):
            return None
        aend = min(len(raw), (off + ln + 3) & ~3)
        covered.append((off, aend))
        max_end = max(max_end, aend)
        tables[tag] = raw[off:off + ln]
    if len(raw) - max_end > 3 or not _covered_gaps_zero(raw, covered):
        return None
    # Require core TrueType structural tables with valid head magic & loca/glyf bounds.
    head = tables.get("head")
    maxp = tables.get("maxp")
    if head is None or len(head) != 54 or maxp is None or len(maxp) < 6:
        return None
    if struct.unpack(">I", head[12:16])[0] != 0x5F0F3CF5:
        return None
    if "hhea" not in tables or "hmtx" not in tables:
        return None
    num_glyphs = struct.unpack(">H", maxp[4:6])[0]
    loc_fmt = struct.unpack(">h", head[50:52])[0]
    if loc_fmt not in (0, 1):
        return None
    if "glyf" in tables:
        loca = tables.get("loca")
        glyf = tables["glyf"]
        if loca is None:
            return None
        expected_loca = (num_glyphs + 1) * (2 if loc_fmt == 0 else 4)
        if len(loca) != expected_loca:
            return None
        offsets = [
            (struct.unpack(">H", loca[k * 2:k * 2 + 2])[0] * 2)
            if loc_fmt == 0
            else struct.unpack(">I", loca[k * 4:k * 4 + 4])[0]
            for k in range(num_glyphs + 1)
        ]
        if offsets[0] != 0 or offsets[-1] > len(glyf) or any(
            a > b for a, b in zip(offsets, offsets[1:])
        ):
            return None
        if any(b != 0 for b in glyf[offsets[-1]:]):
            return None
    texts: list[str] = []
    if "name" in tables:
        tbl = tables["name"]
        ln = len(tbl)
        if ln < 6:
            return None
        fmt, cnt, soff = struct.unpack(">HHH", tbl[:6])
        hdr_end = 6 + cnt * 12
        if fmt not in (0, 1) or hdr_end > ln or soff < hdr_end or soff > ln:
            return None
        name_cov: list[tuple[int, int]] = [(0, hdr_end)]
        if fmt == 1:
            if hdr_end + 2 > ln:
                return None
            lt_cnt = struct.unpack(">H", tbl[hdr_end:hdr_end + 2])[0]
            lt_end = hdr_end + 2 + lt_cnt * 4
            if lt_end > soff:
                return None
            name_cov.append((hdr_end, lt_end))
            for k in range(lt_cnt):
                l_len, l_off = struct.unpack(
                    ">HH", tbl[hdr_end + 2 + k * 4:hdr_end + 6 + k * 4]
                )
                if soff + l_off + l_len > ln:
                    return None
                name_cov.append((soff + l_off, soff + l_off + l_len))
        for r in range(cnt):
            plat, _, _, _, slen, roff = struct.unpack(
                ">HHHHHH", tbl[6 + r * 12:18 + r * 12]
            )
            if soff + roff + slen > ln:
                return None
            name_cov.append((soff + roff, soff + roff + slen))
            sb = tbl[soff + roff:soff + roff + slen]
            try:
                txt = sb.decode("utf-16-be" if plat in (0, 3) else "latin-1")
            except UnicodeDecodeError:
                return None
            if not _is_proven_clean_metadata_text(txt, max_len=8192):
                return None
            texts.append(txt)
        if not _covered_gaps_zero(tbl, name_cov):
            return None
    if "post" in tables:
        gnames = _validate_post_table(tables["post"])
        if gnames is None:
            return None
        texts.extend(gnames)
    for tag, tbl in tables.items():
        if tag in ("name", "post"):
            continue
        if tag in _SFNT_HINT_OUTLINE_TAGS:
            for m in _SFNT_WORD_OPAQUE_RE.finditer(tbl):
                if len(set(m.group(0))) > 2:
                    return None
        else:
            for m in _ICC_PRINTABLE8_RE.finditer(tbl):
                if not is_proven_clean_structural_run(m.group(0), min_len=8):
                    return None
    return texts


def validate_font_stream(stream: Any, deadline: Any = None) -> bool:
    """Class-1 FontFile/FontFile2/FontFile3 header, bounds & text check."""
    _check_deadline(deadline)
    try:
        length = stream.get("/Length")
        if length is not None and int(length) > (32 << 20):
            return False
        raw = stream.read_bytes()
    except Exception:
        return False
    return _extract_font_tables(stream, raw) is not None


def auxiliary_stream_ok(
    kind: str, stream: Any, deadline: Any = None
) -> bool:
    """Class-1 allowlist for non-content, non-image streams."""
    if kind == "cmap":
        return validate_cmap_stream(stream, deadline)
    if kind == "function":
        return validate_function_stream(stream, deadline)
    if kind == "icc":
        return validate_icc_stream(stream, deadline)
    if kind == "font_file":
        return validate_font_stream(stream, deadline)
    if kind == "indexed_lookup":
        return indexed_lookup_stream_ok(stream)
    return False


class ResidueError(RuntimeError):
    """Verification found residue; caller fails closed."""

    def __init__(self, report: dict[str, Any], detail: str) -> None:
        super().__init__(detail)
        self.report = report
        self.detail = detail


# --- extra PII detectors (schema categories the read core lacks) ----
#
# passport / address / dob are in the frozen PiiCategory enum but
# not in inspect.py's masker set. These detectors are deliberately
# over-broad (over-redaction is the safe failure): every ISO/US/JP
# date counts as dob, labeled passport/address values count whole,
# and common passport/street shapes count unlabeled. The same
# functions run at location time and at detector re-run time so the
# proof is self-consistent; they are not a claim of complete PII
# coverage (documented residual in the U3.3 state checkpoint).

_DOB_PATTERNS = (
    # Separated forms, with optional spaces around the separator
    # ("1990 - 01 - 15", "01 / 15 / 1990") or spaces alone
    # ("1990 01 15"): detector_compact joins digit groups, so a
    # separated date compacted to 19900115 must still be a DOB
    # (compact forms below), and the identity form must match
    # before compaction ever runs.
    re.compile(r"(?<!\d)(?:19|20)\d{2}\s*[-/. ]\s*"
               r"(?:0?[1-9]|1[0-2])\s*[-/. ]\s*"
               r"(?:0?[1-9]|[12]\d|3[01])(?!\d)"),
    re.compile(r"(?<!\d)(?:0?[1-9]|1[0-2])\s*[-/. ]\s*"
               r"(?:0?[1-9]|[12]\d|3[01])\s*[-/. ]\s*"
               r"(?:19|20)\d{2}(?!\d)"),
    re.compile(r"(?<!\d)(?:0?[1-9]|[12]\d|3[01])\s*[-/. ]\s*"
               r"(?:0?[1-9]|1[0-2])\s*[-/. ]\s*"
               r"(?:19|20)\d{2}(?!\d)"),
    # Compact forms: YYYYMMDD, MMDDYYYY and DDMMYYYY. The
    # month/day fields are range-checked so an arbitrary
    # 8-digit number is not automatically a date, but every
    # plausible compact date is (over-broad is the safe side,
    # matching the separated patterns above).
    re.compile(r"(?<!\d)(?:19|20)\d{2}(?:0[1-9]|1[0-2])"
               r"(?:0[1-9]|[12]\d|3[01])(?!\d)"),
    re.compile(r"(?<!\d)(?:0[1-9]|1[0-2])"
               r"(?:0[1-9]|[12]\d|3[01])(?:19|20)\d{2}(?!\d)"),
    re.compile(r"(?<!\d)(?:0[1-9]|[12]\d|3[01])"
               r"(?:0[1-9]|1[0-2])(?:19|20)\d{2}(?!\d)"),
    re.compile(r"(?<!\d)(?:19|20)\d{2}年(?:0?[1-9]|1[0-2])月"
               r"(?:0?[1-9]|[12]\d|3[01])日"),
    re.compile(r"(?i)\b(?:jan|feb|mar|apr|may|jun|jul|aug|sep|sept|oct|"
               r"nov|dec)[a-z]*\.?\s+(?:0?[1-9]|[12]\d|3[01])(?:st|nd|rd|th)?"
               r",?\s+(?:19|20)\d{2}\b"),
    re.compile(r"(?i)\b(?:jan|feb|mar|apr|may|jun|jul|aug|sep|sept|oct|"
               r"nov|dec)[a-z]*\.?[-\s]+(?:0?[1-9]|[12]\d|3[01])"
               r"(?:st|nd|rd|th)?[-\s,]+(?:19|20)\d{2}\b"),
    re.compile(r"(?i)(?<!\d)(?:0?[1-9]|[12]\d|3[01])"
               r"(?:st|nd|rd|th)?[-\s]+"
               r"(?:jan|feb|mar|apr|may|jun|jul|aug|sep|sept|oct|"
               r"nov|dec)[a-z]*\.?[-\s,]+(?:19|20)\d{2}\b"),
)
_PASSPORT_PATTERNS = (
    re.compile(r"(?i)(?:passport|旅券|护照|護照)(?:\s*(?:number|no\.?|#))?"
               r"[^0-9A-Za-z]{0,12}(?P<value>[A-Za-z0-9][A-Za-z0-9-]{5,14})"),
    re.compile(r"(?<![0-9A-Za-z])[A-Z]{1,2}\d{6,9}(?![0-9A-Za-z])"),
)
_ADDRESS_PATTERNS = (
    re.compile(r"(?i)(?:address|住所|地址)\s*[:：]\s*(?P<value>[^\n]{4,120})"),
    re.compile(r"(?<!\d)\d{1,6}\s+(?:[A-Z][A-Za-z0-9.'-]*\s+){0,4}"
               r"(?:Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Drive|Dr|"
               r"Lane|Ln|Court|Ct|Place|Pl|Way|Terrace|Ter|Circle|Cir|"
               r"Highway|Hwy|Parkway|Pkwy)\b\.?"
               r"(?:\s*,\s*[A-Za-z .'-]+)?"
               r"(?:\s*,\s*[A-Z]{2}\s+\d{5}(?:-\d{4})?)?"),
    re.compile(r"〒\d{3}-\d{4}[^\n]{0,60}"),
)

EXTRA_PII_CATEGORIES = ("passport", "address", "dob")


def extra_pii_spans(
    text: str, categories: Iterable[str],
    deadline: Any = None,
) -> list[tuple[int, int, str]]:
    """Spans for passport/address/dob in ``text``.

    Patterns run over the raw text and its NFKC form (spans
    mapped back to original coordinates), so a fullwidth date,
    passport value, or street address is a hit exactly as its
    ASCII form is.
    """
    wanted = set(categories)
    patterns: list[tuple[str, re.Pattern[str]]] = []
    if "dob" in wanted:
        patterns += [("dob", p) for p in _DOB_PATTERNS]
    if "passport" in wanted:
        patterns += [("passport", p) for p in _PASSPORT_PATTERNS]
    if "address" in wanted:
        patterns += [("address", p) for p in _ADDRESS_PATTERNS]
    spans: list[tuple[int, int, str]] = []
    forms = [(text, None, None)]
    folded, starts, ends = nfkc_with_map(text)
    if folded != text:
        forms.append((folded, starts, ends))
    for form, form_starts, form_ends in forms:
        for category, pattern in patterns:
            _check_deadline(deadline)
            for match in pattern.finditer(form):
                start, end = match.span()
                if "value" in pattern.groupindex and (
                    match.group("value")
                ):
                    start, end = match.span("value")
                if end <= start:
                    continue
                if form_starts is not None and form_ends is not None:
                    start = form_starts[start]
                    end = form_ends[end - 1]
                spans.append((start, end, category))
    spans.sort()
    out: list[tuple[int, int, str]] = []
    occupied = -1
    for start, end, category in spans:
        if start < occupied:
            continue
        out.append((start, end, category))
        occupied = end
    return out


# --- decoding / normalization helpers ---------------------------------
#
# Shared by location (worker/ops/redact.py) and verification so the
# two sides search the same decoded forms: a needle hidden as a
# hex string, an octal-escaped literal, UTF-16LE bytes, a case
# variant, or split by whitespace/hyphenation must be found by
# both, or the proof is weaker than the leak.
#
# Compatibility equivalence is part of that contract: a needle,
# haystack, regex pattern, or PII value written with fullwidth
# characters, ligatures, circled/superscript digits, halfwidth
# kana, or an ideographic space is the same text as its ASCII /
# composed form to every reader, so every normalization below is
# NFKC-based and callers additionally search the identity-spacing
# NFKC form of each haystack with the NFKC form of each needle /
# detector. Searching only the raw form let a fullwidth card
# number / email / token copy straight through text, regex, and
# PII targets alike.


# Characters whose NFKC form differs from themselves, derived
# from unicodedata at import rather than hand-enumerated ranges:
# the hand list missed thousands of compatibility spellings a
# carrier can use (mathematical alphanumerics, parenthesized
# CJK, segmented digits, Arabic presentation forms, ...), so a
# large haystack spelled only with those was treated as already
# normalized and never searched in NFKC form. Combining marks
# and composition participants whose own NFKC form is identity
# (Hangul jamo/syllables, kana) are included because they change
# the normalization of their neighbours. Used to gate building
# an NFKC copy of a multi-megabyte binary haystack: text with
# none of these is already its own NFKC form, and normalizing
# raster-derived megabytes repeatedly (collapse + compact +
# detector variants of the same haystack) was the dominant
# verification cost.


def _char_class_ranges(codepoints: Any) -> str:
    """Regex character-class body for a codepoint iterable."""
    points = sorted(set(codepoints))
    spans: list[tuple[int, int]] = []
    start = prev = points[0]
    for point in points[1:]:
        if point == prev + 1:
            prev = point
            continue
        spans.append((start, prev))
        start = prev = point
    spans.append((start, prev))

    def esc(point: int) -> str:
        if point <= 0xFF:
            return f"\\x{point:02x}"
        if point <= 0xFFFF:
            return f"\\u{point:04x}"
        return f"\\U{point:08x}"

    return "".join(
        esc(low) if low == high else f"{esc(low)}-{esc(high)}"
        for low, high in spans
    )


def _nfkc_changing_codepoints() -> list[int]:
    # Cached on sys: the worker loads this module under several
    # names in one process, and deriving the set costs ~0.15 s
    # of unicodedata calls per load.
    cache_key = (
        "_remote_mcp_nfkc_changing_"
        + unicodedata.unidata_version
    )
    cached = getattr(sys, cache_key, None)
    if cached is not None:
        return list(cached)
    points = [
        point for point in range(0x110000)
        if unicodedata.normalize("NFKC", chr(point)) != chr(point)
        or unicodedata.combining(chr(point))
    ]
    setattr(sys, cache_key, tuple(points))
    return points


_NFKC_CHANGING = _nfkc_changing_codepoints()
# Composition participants with identity NFKC forms: conjoining
# and extended jamo, Hangul syllables (LV + trailing jamo), and
# kana (base + combining/spacing dakuten).
_COMPOSITION_RANGES = (
    (0x1100, 0x11FF), (0x3040, 0x30FF), (0x31F0, 0x31FF),
    (0xA960, 0xA97F), (0xAC00, 0xD7A3), (0xD7B0, 0xD7FF),
)
_COMPAT_CHARS = frozenset(
    chr(point)
    for point in _NFKC_CHANGING + [
        point
        for low, high in _COMPOSITION_RANGES
        for point in range(low, high + 1)
    ]
)


_COMPAT_CACHE: dict[int, tuple[str, bool]] = {}


def compat_present(text: str) -> bool:
    """True if ``text`` may contain NFKC-changing characters.

    Set disjointness, not a regex character class: the derived
    set has thousands of codepoints in hundreds of ranges, and
    a class scan over a multi-megabyte raster haystack cost
    over a second per call.
    """
    if text.isascii():
        return False
    if len(text) < 4096:
        return not _COMPAT_CHARS.isdisjoint(text)
    hit = _COMPAT_CACHE.get(id(text))
    if hit is not None and hit[0] is text:
        return hit[1]
    result = not _COMPAT_CHARS.isdisjoint(text)
    if len(_COMPAT_CACHE) > 256:
        _COMPAT_CACHE.clear()
    _COMPAT_CACHE[id(text)] = (text, result)
    return result


# Identity-keyed cache for large haystacks: the same string
# object flows through collapse, compact, detector-compact, and
# detector variants within one verification, and re-normalizing
# megabytes per variant dominated the battery. Bounded by total
# cached characters; a hit requires object identity, so a
# recycled id can never serve a stale result.
_NFKC_CACHE: dict[int, tuple[str, str]] = {}
_NFKC_CACHE_CHARS = 0
_NFKC_CACHE_MAX_CHARS = 32 << 20


# Spacing dakuten/handakuten after kana: whole-string NFKC
# turns U+309B into space + combining mark, so a kana spelled
# with the spacing mark never composes to its voiced form even
# though every reader sees the voiced kana. Rewriting the
# spacing mark to the combining mark (same length, so origin
# maps are unaffected) when it follows kana makes the cluster
# compose exactly like the combining/halfwidth spellings.
_SPACING_DAKUTEN_RE = re.compile(
    "(?<=[\u3040-\u30ff\u31f0-\u31ff\uff66-\uff9d])"
    "([\u309b\u309c])"
)


def _compose_spacing_dakuten(text: str) -> str:
    if "\u309b" not in text and "\u309c" not in text:
        return text
    return _SPACING_DAKUTEN_RE.sub(
        lambda match: (
            "\u3099" if match.group(1) == "\u309b" else "\u309a"
        ),
        text,
    )


def _nfkc_exact(text: str) -> str:
    return unicodedata.normalize(
        "NFKC", _compose_spacing_dakuten(text)
    )


def nfkc(text: str) -> str:
    """NFKC form; ASCII / compat-free text is unchanged."""
    global _NFKC_CACHE_CHARS
    if text.isascii():
        return text
    if len(text) < 4096:
        # Needles, queries, and patterns are small: exact NFKC
        # regardless of the haystack gate ranges.
        return _nfkc_exact(text)
    if len(text) > 2_000_000:
        # Raster-scale haystack: normalizing tens of millions of
        # pixel-derived characters per variant dominated the
        # battery, and a real compatibility-spelled carrier in
        # such a stream still surfaces in the smaller haystacks
        # (plausible text runs, content operands, graph strings,
        # decoded runs) and in exact fullwidth byte forms. The
        # identity/collapse/compact searches over the whole
        # haystack still run; only the compatibility transform
        # of the whole raster is bounded.
        return text
    if not compat_present(text):
        return text
    hit = _NFKC_CACHE.get(id(text))
    if hit is not None and hit[0] is text:
        return hit[1]
    result = _nfkc_exact(text)
    if _NFKC_CACHE_CHARS + len(text) > _NFKC_CACHE_MAX_CHARS:
        _NFKC_CACHE.clear()
        _NFKC_CACHE_CHARS = 0
    _NFKC_CACHE[id(text)] = (text, result)
    _NFKC_CACHE_CHARS += len(text)
    return result


_CHAR_NFKC_CACHE: dict[str, str] = {}


def _char_nfkc(ch: str) -> str:
    hit = _CHAR_NFKC_CACHE.get(ch)
    if hit is None:
        if len(_CHAR_NFKC_CACHE) > 8192:
            _CHAR_NFKC_CACHE.clear()
        hit = unicodedata.normalize("NFKC", ch)
        _CHAR_NFKC_CACHE[ch] = hit
    return hit


def _hangul_composable(prev_tail: str, next_first: str) -> bool:
    """True if a Hangul jamo/syllable at the segment tail can
    compose with ``next_first`` (L+V, LV+T, incl. L+V+T where
    the tail normalizes to the LV syllable first). Conservative:
    a false positive only widens the origin span."""
    ln = ord(next_first)
    if not 0x1160 <= ln <= 0x11FF:
        return False
    last = None
    for ch in unicodedata.normalize("NFC", prev_tail):
        if not unicodedata.combining(ch):
            last = ch
    if last is None:
        return False
    lo = ord(last)
    if 0x1100 <= lo <= 0x115F and 0x1160 <= ln <= 0x11A7:
        return True
    return (
        0xAC00 <= lo <= 0xD7A3
        and (lo - 0xAC00) % 28 == 0
        and 0x11A8 <= ln <= 0x11FF
    )


def nfkc_with_map(
    text: str,
) -> tuple[str, list[int], list[int]]:
    """NFKC form plus per-character origin (start, end) maps.

    Normalization is per composition segment so the result is
    exactly whole-string NFKC while every output character
    still maps back to the original character span it came
    from -- a span found in the NFKC form localizes to the
    original character boxes, fullwidth or ligatured source
    included. A segment boundary is safe only before a
    character whose own NFKC decomposition begins with a
    starter (combining class 0) that cannot Hangul-compose
    with the segment tail: canonical ordering and composition
    never cross such a starter, while every other character
    (combining marks, characters decomposing to a leading
    mark such as halfwidth dakuten, jamo sequences, kana plus
    dakuten) stays in the segment. The previous greedy
    pairwise test -- join iff normalizing cluster+next differs
    from the parts -- broke exactly there: ``a`` + halfwidth
    dakuten (decomposes to a combining mark, no pairwise
    interaction) + combining grave split before the dakuten,
    so the grave never composed with the ``a`` the way
    whole-string NFKC composes it, and a span search for the
    composed form missed. There is no segment length cap: a
    combining sequence longer than the old 64-character cap
    reorders/composes across the cap boundary too.
    """
    if text.isascii():
        return text, list(range(len(text))), [
            i + 1 for i in range(len(text))
        ]
    text = _compose_spacing_dakuten(text)
    out: list[str] = []
    starts: list[int] = []
    ends: list[int] = []
    if not text:
        return "", [], []
    decomps = [_char_nfkc(ch) for ch in text]
    start = 0
    prev_tail = decomps[0][-16:]
    for idx in range(1, len(text) + 1):
        boundary = idx == len(text)
        if not boundary:
            decomp = decomps[idx]
            boundary = bool(
                decomp
                and not unicodedata.combining(decomp[0])
                and not _hangul_composable(prev_tail, decomp[0])
            )
        if boundary:
            segment_form = unicodedata.normalize(
                "NFKC", text[start:idx]
            )
            for ch in segment_form:
                out.append(ch)
                starts.append(start)
                ends.append(idx)
            start = idx
            prev_tail = (
                decomps[idx][-16:] if idx < len(text) else ""
            )
        else:
            prev_tail = (prev_tail + decomps[idx])[-16:]
    return "".join(out), starts, ends


def fullwidth_form(text: str) -> str:
    """ASCII printable characters mapped to fullwidth forms.

    The inverse direction of :func:`nfkc` for byte-form search: a
    needle stored as fullwidth UTF-8/UTF-16 bytes in a place the
    graph walk cannot reach is still found by exact byte search.
    """
    out = []
    for ch in text:
        code = ord(ch)
        if ch == " ":
            out.append(chr(0x3000))
        elif 0x21 <= code <= 0x7E:
            out.append(chr(code + 0xFEE0))
        else:
            out.append(ch)
    return "".join(out)


_HYPHEN_WS_RE = re.compile(r"-[ \t\r\n\f\v]+")
_WS_RUN_RE = re.compile(r"\s+")
_COLLAPSE_NEEDED_RE = re.compile(r"[^\S ]|\s\s|^\s|\s$")


def dehyphenate(text: str) -> str:
    """Join end-of-line hyphenation: ``SEC-\\nRET`` -> ``SECRET``.

    Also drops soft hyphens and treats unicode hyphens as ``-``.
    A hyphen followed by any whitespace run is a line-break
    hyphen for this purpose (fail-closed: ``well- known`` joins).
    """
    if "\u00ad" in text:
        text = text.replace("\u00ad", "")
    for ch in ("\u2010", "\u2011", "\u2212"):
        if ch in text:
            text = text.replace(ch, "-")
    if "-" in text:
        text = _HYPHEN_WS_RE.sub("", text)
    return text


def normalize_collapse(text: str) -> str:
    """NFKC, dehyphenated, whitespace runs collapsed to one space."""
    text = dehyphenate(nfkc(text))
    if not _COLLAPSE_NEEDED_RE.search(text):
        return text
    return _WS_RUN_RE.sub(" ", text).strip()


def normalize_compact(text: str) -> str:
    """NFKC, dehyphenated, all whitespace removed (split-token)."""
    text = dehyphenate(nfkc(text))
    if not _WS_RUN_RE.search(text):
        return text
    return _WS_RUN_RE.sub("", text)


_DETECTOR_COMPACT_SUBS = (
    # Spaced digit groups: "4 1 1 1 ...", "4111 1111", SSN/phone
    # groups, and digit separators a regex/PII pattern written for
    # the compact form would otherwise miss.
    (re.compile(r"(?<=[0-9])[\s_-]+(?=[0-9])"), ""),
    (re.compile(r"(?<=\+)\s+(?=[0-9])"), ""),
    (re.compile(r"(?<=[0-9])\s+(?=[.)])"), ""),
    (re.compile(r"(?<=[(])\s+(?=[0-9])"), ""),
    # Spaced email: "john @ example . com".
    (re.compile(r"(?<=[0-9A-Za-z._%+-])\s+(?=@)"), ""),
    (re.compile(r"(?<=@)\s+(?=[0-9A-Za-z])"), ""),
    (re.compile(r"(?<=[0-9A-Za-z])\s+(?=\.\s*[A-Za-z]{2,}\b)"), ""),
    (re.compile(r"(?<=\.)\s+(?=[A-Za-z]{2,}\b)"), ""),
    # Spaced passport: "AB 1234567" (boundary kept so a preceding
    # word is not glued onto the value).
    (re.compile(r"(?<![0-9A-Za-z])([A-Z]{1,2})\s+(?=[0-9]{6,9}(?![0-9]))"),
     r"\1"),
)


def detector_compact(text: str) -> str:
    """Compact form for detector re-runs (regex/PII).

    Targeted, not all-whitespace removal: digit groups, spaced
    email punctuation, and a spaced passport prefix join, while
    ordinary word spacing (which address/name patterns need, and
    which keeps unrelated numbers in different words apart) is
    preserved. Identity and collapse forms still run alongside.
    """
    text = dehyphenate(nfkc(text))
    for _ in range(3):
        before = text
        for pattern, replacement in _DETECTOR_COMPACT_SUBS:
            text = pattern.sub(replacement, text)
        if text == before:
            break
    return text


def decode_variants(raw: bytes) -> list[str]:
    """Text decodings of raw PDF string/stream bytes."""
    out: list[str] = []
    seen: set[str] = set()

    def add(text: str) -> None:
        if "\x00" in text:
            text = text.replace("\x00", "")
        if "\ufeff" in text:
            text = text.replace("\ufeff", "")
        if text and text not in seen:
            seen.add(text)
            out.append(text)

    if raw.startswith((b"\xfe\xff", b"\xff\xfe")):
        add(raw.decode("utf-16", "ignore"))
    add(raw.decode("utf-8", "ignore"))
    # UTF-16 without a BOM only when the null-byte pattern says so.
    # Fast pre-check avoids slicing 12+ MB copies on non-UTF-16 streams.
    if len(raw) >= 4 and raw.count(0) * 10 >= len(raw):
        half = max(1, len(raw) // 2)
        even_nulls = raw[0::2].count(0) / half
        odd_nulls = raw[1::2].count(0) / half
        if odd_nulls > 0.3 and even_nulls < 0.1:
            add(raw.decode("utf-16-le", "ignore"))
        if even_nulls > 0.3 and odd_nulls < 0.1:
            add(raw.decode("utf-16-be", "ignore"))
    add(raw.decode("latin-1", "ignore"))
    return out


_CASEFOLD_EXPANSION_CHARS = "ßẞﬀﬁﬂﬃﬄﬅﬆ"
_CASEFOLD_EXPANSION_SUBS = ("ss", "ff", "fi", "fl", "st")


def casefold_expansion_risk(haystack: str, needle: str) -> bool:
    """True when IGNORECASE regex would miss a casefold match.

    Casefold expands ß->ss and ligatures (ﬀ->ff ...); regex
    IGNORECASE does not. Only then is a casefolded copy of the
    haystack worth building.
    """
    folded = needle.casefold()
    if not any(sub in folded for sub in _CASEFOLD_EXPANSION_SUBS):
        return False
    return any(ch in haystack for ch in _CASEFOLD_EXPANSION_CHARS)


class _FastSplitMatcher:
    """Drop-in `.search()` wrapper preserving memchr prefix acceleration
    under case-insensitive ASCII searches (~10x faster on 25 MB rasters)."""

    __slots__ = ("_patterns",)

    def __init__(self, patterns: tuple[re.Pattern[Any], ...]) -> None:
        self._patterns = patterns

    def search(self, text: Any) -> re.Match[Any] | None:
        for pat in self._patterns:
            m = pat.search(text)
            if m is not None:
                return m
        return None


def split_needle_pattern(
    needle: str, whole_word: bool, casefold: bool
) -> Any:
    """Pattern matching a needle split by whitespace/hyphenation."""
    flags = re.IGNORECASE if casefold else 0
    if not needle.strip():
        return re.compile(r"(?!)")
    if whole_word:
        chars = list(needle.strip())
        parts = [
            r"\s+" if ch.isspace() else re.escape(ch)
            for ch in chars
        ]
        if (
            casefold and chars and chars[0].isascii()
            and chars[0].isalpha()
        ):
            sep = r"(?:-\s+|\u00ad)?"
            tail = (
                (sep + sep.join(parts[1:])) if len(parts) > 1 else ""
            )
            return _FastSplitMatcher((
                re.compile(
                    r"(?<![0-9A-Za-z_])" + re.escape(chars[0].upper())
                    + (f"(?i:{tail})" if tail else "")
                    + r"(?![0-9A-Za-z_])"
                ),
                re.compile(
                    r"(?<![0-9A-Za-z_])" + re.escape(chars[0].lower())
                    + (f"(?i:{tail})" if tail else "")
                    + r"(?![0-9A-Za-z_])"
                ),
            ))
        return re.compile(
            r"(?<![0-9A-Za-z_])"
            + r"(?:-\s+|\u00ad)?".join(parts)
            + r"(?![0-9A-Za-z_])",
            flags,
        )
    chars = [ch for ch in needle if not ch.isspace()]
    parts = [re.escape(ch) for ch in chars]
    if (
        casefold and chars and chars[0].isascii()
        and chars[0].isalpha()
    ):
        sep = r"(?:\s|-\s+|\u00ad)*"
        tail = (sep + sep.join(parts[1:])) if len(parts) > 1 else ""
        return _FastSplitMatcher((
            re.compile(
                re.escape(chars[0].upper())
                + (f"(?i:{tail})" if tail else "")
            ),
            re.compile(
                re.escape(chars[0].lower())
                + (f"(?i:{tail})" if tail else "")
            ),
        ))
    return re.compile(
        r"(?:\s|-\s+|\u00ad)*".join(parts), flags
    )


def needle_byte_forms(needle: str) -> list[bytes]:
    """Encoded byte forms a needle can hide in inside a PDF.

    Plain UTF-8 / UTF-16BE / UTF-16LE, hex-string form (upper,
    lower, space-separated byte pairs), and fully octal-escaped
    literal-string form. Partially-escaped literals and inline
    dict strings are covered by content-operand parsing, which
    decodes string operands properly. The NFKC form of the
    needle and its fullwidth form are included as plain UTF-8
    too: compatibility equivalence must hold in raw bytes the
    graph walk cannot reach, not only in decoded haystacks.
    Hex/octal/UTF-16 encodings of a compatibility variant are
    double-encoded forms the decoded-run and graph haystacks
    already unwrap before NFKC search, and tripling every byte
    form tripled the raw byte-count cost over multi-megabyte
    serializations.
    """
    forms: list[bytes] = []
    seen: set[bytes] = set()
    candidates: list[bytes] = []
    for index, variant in enumerate(dict.fromkeys(
        (
            needle, nfkc(needle), fullwidth_form(nfkc(needle)),
            # Decomposed spelling (jamo sequence, kana +
            # dakuten, base + combining marks) in raw bytes.
            unicodedata.normalize("NFD", nfkc(needle)),
        )
    )):
        raw = variant.encode("utf-8", "ignore")
        candidates.append(raw)
        if index == 0:
            candidates.extend([
                variant.encode("utf-16-be", "ignore"),
                variant.encode("utf-16-le", "ignore"),
            ])
        if raw and index == 0:
            hexed = raw.hex()
            candidates.append(hexed.upper().encode("ascii"))
            candidates.append(hexed.encode("ascii"))
            candidates.append(
                " ".join(
                    hexed[i:i + 2] for i in range(0, len(hexed), 2)
                ).upper().encode("ascii")
            )
            candidates.append(
                "".join(
                    f"\\{byte:03o}" for byte in raw
                ).encode("ascii")
            )
    for form in candidates:
        if form and form not in seen:
            seen.add(form)
            forms.append(form)
    return forms


# --- encoded-run decoding ---------------------------------------------
#
# Generating encoded forms of a needle cannot compose with case
# insensitivity or whole-word boundaries (the hex encoding of a
# case variant is a different byte string), and partial escapes
# (\123ECRET, <53 45 43...>, spaced hex pairs, bare hex runs in a
# binary stream) defeat exact-form search. Instead the haystack
# is decoded: hex-string, spaced/bare hex-run, and octal/literal
# escape runs are replaced in place by their decoded text, so
# surrounding bytes keep their word-boundary meaning and the
# ordinary casefold / whole-word / detector search then composes
# over the decoded form. Transforms iterate (hex decoding can
# reveal octal escapes and vice versa), bounded rounds.

# Plausible-text character set: ASCII printable, CJK/kana, and
# the detector-relevant unicodedata-derived NFKC-changing
# characters
# (fullwidth/halfwidth, ligatures, enclosed and mathematical
# alphanumerics, parenthesized/squared CJK, segmented digits,
# presentation forms, ...), so a compatibility-spelled value
# inside binary stream bytes is a plausible text run its NFKC
# detector form can match, not nonprintable noise the detector
# haystack drops. The previous hand-enumerated ranges missed
# e.g. mathematical digits, so a card number spelled with them
# in a stream was invisible to the detectors even though its
# NFKC form is plain ASCII. Composition participants are
# included as contiguous ranges (conjoining/extended jamo,
# Hangul syllables, halfwidth kana incl. dakuten): excluding
# them made a Hangul/jamo/halfwidth-kana value in binary
# stream bytes invisible to regex/PII detectors -- the run
# broke at every syllable and no plausible run survived.
# Combining marks stay out of the regex set (thousands of
# ranges blew the scan budget); plausible_text_runs instead
# expands/merges runs across adjacent marks, so a composed
# value (e + combining acute) is one run again.
_PRINTABLE_CODEPOINTS = (
    list(range(0x09, 0x0E)) + list(range(0x20, 0x7F)) + [0xA0]
    + list(range(0x1100, 0x1200))
    + list(range(0x3000, 0x3100)) + list(range(0x31F0, 0x3200))
    + list(range(0x3400, 0xA000))
    + list(range(0xA960, 0xA980))
    + list(range(0xAC00, 0xD800))
    + list(range(0xFF66, 0xFFA0))
    + [
        # Detector-relevant compatibility spellings only:
        # characters whose NFKC form is ASCII (mathematical
        # alphanumerics, fullwidth, ligatures, enclosed ASCII,
        # segmented digits, ...) or that are numeric in their
        # own right. The full derived set made the run regex
        # scan of raster-scale haystacks several times slower
        # and blew the regex budget; graph/needle NFKC search
        # still uses the full unicodedata-derived set, so a
        # non-ASCII compatibility token in a stream is covered
        # there, just not as a detector plausible run.
        point for point in _NFKC_CHANGING
        if not unicodedata.combining(chr(point))
        and (
            unicodedata.normalize(
                "NFKC", chr(point)
            ).isascii()
            or unicodedata.category(chr(point))
            in ("Nd", "No", "Nl")
        )
    ]
)
_PRINTABLE_CHARS = _char_class_ranges(_PRINTABLE_CODEPOINTS)
_PRINTABLE_DELETE_TABLE = {
    point: None for point in _PRINTABLE_CODEPOINTS
}
_PRINTABLE_RUN_RE = re.compile("[" + _PRINTABLE_CHARS + "]{4,}")
_LATIN1_PRINTABLE_CHARS = _char_class_ranges(
    [p for p in _PRINTABLE_CODEPOINTS if p <= 0xFF]
)
_LATIN1_PRINTABLE_RUN_RE = re.compile(
    "[" + _LATIN1_PRINTABLE_CHARS + "]{4,}"
)
_ASCII_RUN4_RE = re.compile(r"[\x09\x0a\x0d\x20-\x7e]{4,}")
_HEX_RUN_RE = re.compile(
    r"<(?![<])\s*(?P<hexstr>[0-9A-Fa-f][0-9A-Fa-f\s]*?)>"
    r"|(?<![0-9A-Za-z])(?P<spaced>[0-9A-Fa-f]{2}"
    r"(?:\s[0-9A-Fa-f]{2}){3,})(?![0-9A-Za-z])"
    r"|(?<![0-9A-Za-z])(?P<bare>[0-9A-Fa-f]{6,})(?![0-9A-Za-z])"
)
# Octal/literal escapes decode only in text context: a run of
# escapes, or a single escape flanked by word/delimiter
# characters. A lone backslash byte inside binary data (raster
# pixels, font programs) is not an escape and must not turn the
# whole stream into a transformed variant.
_ESCAPE_RUN_RE = re.compile(r"(?:\\[0-7]{1,3}){2,}")
_ESCAPE_SINGLE_RE = re.compile(
    r"(?<=[\s(\[<\"'])\\([0-7]{1,3})(?=[A-Za-z0-9])"
    r"|(?<=[A-Za-z0-9])\\([0-7]{1,3})(?=[A-Za-z0-9\s)\]>\"'])"
    r"|(?<=[\s(\[<\"'])\\([nrtbf()\\])(?=[A-Za-z0-9\s)\]])"
)
_ESCAPE_CHARS = {
    "n": "\n", "r": "\r", "t": "\t", "b": "\b", "f": "\f",
    "(": "(", ")": ")", "\\": "\\",
}
_PLAUSIBLE_DECODED_RE = re.compile(
    rb"[\x09\x0a\x0d\x20-\x7e\x00]+\Z"
)


def _plausible_decoded_text(raw: bytes) -> str | None:
    """Decoded text if ``raw`` plausibly is text, else None.

    Hex runs occur naturally in binary data; only a run decoding
    to printable text (UTF-8, or ASCII/UTF-16 with nulls) is an
    encoded-form carrier. Implausible runs stay untransformed.
    """
    if not raw:
        return None
    try:
        text = raw.decode("utf-8")
        if all(ch.isprintable() or ch in "\r\n\t" for ch in text):
            return text
    except UnicodeDecodeError:
        pass
    if _PLAUSIBLE_DECODED_RE.match(raw):
        printable = sum(1 for byte in raw if byte not in (0,))
        if printable * 2 >= len(raw):
            return raw.decode("latin-1").replace("\x00", "")
    return None


def _decoded_hex_text(hex_text: str) -> str | None:
    compact = re.sub(r"\s+", "", hex_text)
    if len(compact) < 4:
        return None
    if len(compact) % 2:
        compact += "0"
    try:
        raw = bytes.fromhex(compact)
    except ValueError:
        return None
    return _plausible_decoded_text(raw)


# Tier-1 unpadded canonical transport decoders (Decision 2),
# bounded strictly to depth <= 2: hex/octal escapes, base64,
# base32, percent-encoding, quoted-printable, HTML/unicode
# escapes, separated/0x hex bytes, and PDF #xx name escapes.
# Every transform is plausibility-gated (decoded bytes must read
# as text; base64/base32 must re-encode canonically); depth-3
# nesting fails closed.
_PERCENT_RUN_RE = re.compile(r"(?:%[0-9A-Fa-f]{2}){2,}")
_PERCENT_SINGLE_RE = re.compile(
    r"(?<=[0-9A-Za-z])%([0-9A-Fa-f]{2})(?=[0-9A-Za-z])"
    r"|(?<![0-9A-Za-z])%([0-9A-Fa-f]{2})(?=[0-9A-Za-z]{2,})"
    r"|(?<=[0-9A-Za-z]{2})%([0-9A-Fa-f]{2})(?![0-9A-Za-z])"
)
_QP_RUN_RE = re.compile(r"(?:=[0-9A-Fa-f]{2}){2,}")
_QP_SINGLE_RE = re.compile(
    r"(?<=[0-9A-Za-z])=([0-9A-Fa-f]{2})(?=[0-9A-Za-z])"
    r"|(?<![0-9A-Za-z])=([0-9A-Fa-f]{2})(?=[0-9A-Za-z]{2,})"
    r"|(?<=[0-9A-Za-z]{2})=([0-9A-Fa-f]{2})(?![0-9A-Za-z])"
)
_HTML_ENTITY_RE = re.compile(
    r"(?:&(?:#(?:[0-9]{1,7}|[xX][0-9A-Fa-f]{1,6})"
    r"|[A-Za-z][A-Za-z0-9]{1,31});){2,}"
)
_HTML_ENTITY_SINGLE_RE = re.compile(
    r"(?<=[0-9A-Za-z])&(#(?:[0-9]{1,7}|[xX][0-9A-Fa-f]{1,6})"
    r"|[A-Za-z][A-Za-z0-9]{1,31});(?=[0-9A-Za-z])"
    r"|(?<![0-9A-Za-z])&(#(?:[0-9]{1,7}|[xX][0-9A-Fa-f]{1,6}));"
    r"(?=[0-9A-Za-z]{2,})"
    r"|(?<=[0-9A-Za-z]{2})&(#(?:[0-9]{1,7}|[xX][0-9A-Fa-f]{1,6}));"
    r"(?![0-9A-Za-z])"
)
_UNICODE_ESCAPE_RE = re.compile(
    r"(?:\\u\{[0-9A-Fa-f]{1,6}\}|\\U\{[0-9A-Fa-f]{1,6}\}"
    r"|\\u[0-9A-Fa-f]{4}|\\U[0-9A-Fa-f]{8}"
    r"|\\x[0-9A-Fa-f]{2}){2,}"
)
_UNICODE_SINGLE_RE = re.compile(
    r"(?<=[0-9A-Za-z])(?:\\u\{([0-9A-Fa-f]{1,6})\}"
    r"|\\u([0-9A-Fa-f]{4})|\\U([0-9A-Fa-f]{8})"
    r"|\\x([0-9A-Fa-f]{2}))(?=[0-9A-Za-z])"
)
_HEX_SEPARATED_RE = re.compile(
    r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}[:\-_.,;|]){3,}"
    r"[0-9A-Fa-f]{2}(?![0-9A-Fa-f])"
)
_HEX_0X_RE = re.compile(
    r"(?:0[xX][0-9A-Fa-f]{2}(?:\s*[,;]\s*|\s+)){3,}"
    r"0[xX][0-9A-Fa-f]{2}"
)
_BASE64_BLOCK_RE = re.compile(
    r"(?<![A-Za-z0-9+/=])(?:[A-Za-z0-9+/]{4,}={0,2}[ \t]*\r?\n){1,}"
    r"[A-Za-z0-9+/]{2,}={0,2}(?![A-Za-z0-9+/=])"
)
_BASE64_SPACED_RE = re.compile(
    r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/]{4}"
    r"(?:[ \t]+[A-Za-z0-9+/]{4})+"
    r"(?:[ \t]+[A-Za-z0-9+/]{2,3}={0,2})?"
    r"(?![A-Za-z0-9+/=_-])"
)
_BASE64_SHORT_RE = re.compile(
    r"(?<![A-Za-z0-9+/=_-])"
    r"(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=|"
    r"[A-Za-z0-9+/]{4,7}={0,2})"
    r"(?![A-Za-z0-9+/=_-])"
)
_BASE64_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/=_-]{8,}"
    r"(?![A-Za-z0-9+/=_-])"
)
_BASE32_TOKEN_RE = re.compile(
    r"(?<![A-Za-z2-7=])[A-Za-z2-7]{8,}={0,6}(?![A-Za-z2-7=])"
)
_BASE32_SPACED_RE = re.compile(
    r"(?<![A-Za-z2-7=])[A-Za-z2-7]{8}"
    r"(?:[ \t]+[A-Za-z2-7]{8})*"
    r"(?:[ \t]+[A-Za-z2-7]{2,7}={0,6})?"
    r"(?![A-Za-z2-7=])"
)
# PDF name #xx escapes outside a parsed content stream (raw
# stream bytes, decompressed serialization): /SEC#52ET.
_NAME_ESCAPE_RE = re.compile(
    r"(?<=[0-9A-Za-z])#([0-9A-Fa-f]{2})(?=[0-9A-Za-z])"
    r"|(?<=/)#([0-9A-Fa-f]{2})(?=[0-9A-Za-z]{2,})"
    r"|(?<=[0-9A-Za-z]{2})#([0-9A-Fa-f]{2})(?![0-9A-Za-z])"
)


def _decoded_bytes_text(raw: bytes) -> str | None:
    return _plausible_decoded_text(raw)


def _base64_decoded(token: str) -> str | None:
    compact = re.sub(r"\s+", "", token)
    if len(compact) < 4 or len(compact) % 4 == 1:
        return None
    if compact.count("=") > 2 or (
        "=" in compact and not compact.endswith("=")
        and not compact.endswith("==")
    ):
        return None
    normalized = compact.replace("-", "+").replace("_", "/")
    padded = normalized + "=" * (-len(normalized) % 4)
    try:
        raw = base64.b64decode(padded, validate=True)
    except (binascii.Error, ValueError):
        return None
    if len(raw) < 3:
        return None
    if base64.b64encode(raw).decode("ascii").rstrip("=") != (
        normalized.rstrip("=")
    ):
        return None
    return _decoded_bytes_text(raw)


def _base32_decoded(token: str) -> str | None:
    compact = re.sub(r"\s+", "", token).upper()
    if len(compact) < 8:
        return None
    padded = compact + "=" * (-len(compact) % 8)
    try:
        raw = base64.b32decode(padded)
    except (binascii.Error, ValueError):
        return None
    if len(raw) < 3:
        return None
    if base64.b32encode(raw).decode("ascii").rstrip("=") != (
        compact.rstrip("=")
    ):
        return None
    return _decoded_bytes_text(raw)


def _tier1_decode_once(text: str) -> tuple[str, bool]:
    """One simultaneous pass of ALL Tier-1 unpadded canonical decoders.

    Merges PDF hex/octal escapes and transport decoders into a single
    simultaneous pass against the pass input so side-by-side depth-1
    hex + depth-2 percent (%2520) unwrap in 2 passes instead of
    false-triggering depth-3 truncation, while true depth-3 chains
    always require 3 passes and fail closed.
    """
    qp_unwrapped = False
    if "=\n" in text or "=\r\n" in text:
        joined = re.sub(
            r"(?<=[\x21-\x3c\x3e-\x7e])=\r?\n(?=[\x21-\x7e])", "", text
        )
        if joined != text:
            text = joined
            qp_unwrapped = True

    # (start, end, priority, replacement) — lower priority wins ties.
    edits: list[tuple[int, int, int, str]] = []

    if "\\" in text:
        for m in _ESCAPE_RUN_RE.finditer(text):
            raw = bytes(
                int(part, 8) & 0xFF
                for part in re.findall(r"\\([0-7]{1,3})", m.group(0))
            )
            dec = _plausible_decoded_text(raw)
            if dec is not None and dec != m.group(0):
                edits.append((m.start(), m.end(), 0, dec))
        for m in _ESCAPE_SINGLE_RE.finditer(text):
            octal = m.group(1) or m.group(2)
            if octal is not None:
                ch = chr(int(octal, 8) & 0xFF)
                if not (ch.isprintable() or ch in "\r\n\t"):
                    continue
            else:
                ch = _ESCAPE_CHARS[m.group(3)]
            edits.append((m.start(), m.end(), 1, ch))
        for m in _UNICODE_ESCAPE_RE.finditer(text):
            chars: list[str] = []
            ok = True
            for esc in re.findall(
                r"\\u\{([0-9A-Fa-f]{1,6})\}|\\U\{([0-9A-Fa-f]{1,6})\}"
                r"|\\u([0-9A-Fa-f]{4})|\\U([0-9A-Fa-f]{8})|\\x([0-9A-Fa-f]{2})",
                m.group(0),
            ):
                code = int(next(g for g in esc if g), 16)
                if code > 0x10FFFF or not (
                    chr(code).isprintable() or chr(code) in "\r\n\t"
                ):
                    ok = False
                    break
                chars.append(chr(code))
            if ok and chars:
                joined = "".join(chars)
                try:
                    joined = joined.encode(
                        "utf-16-be", "surrogatepass"
                    ).decode("utf-16-be")
                except (UnicodeError, ValueError):
                    pass
                edits.append((m.start(), m.end(), 0, joined))
        for m in _UNICODE_SINGLE_RE.finditer(text):
            code = int(next(g for g in m.groups() if g), 16)
            if code <= 0x10FFFF and (
                chr(code).isprintable() or chr(code) in "\r\n\t"
            ):
                edits.append((m.start(), m.end(), 1, chr(code)))

    for m in _HEX_RUN_RE.finditer(text):
        hex_text = (
            m.group("hexstr") or m.group("spaced") or m.group("bare")
        )
        dec = _decoded_hex_text(hex_text)
        if dec is not None and dec != m.group(0):
            edits.append((m.start(), m.end(), 1, dec))

    def add_hex_bytes(pattern: re.Pattern[str], prio: int = 1) -> None:
        for m in pattern.finditer(text):
            hex_text = re.sub(r"[^0-9A-Fa-f]", "", m.group(0))
            if len(hex_text) % 2:
                continue
            try:
                decoded = _decoded_bytes_text(bytes.fromhex(hex_text))
            except ValueError:
                continue
            if decoded is not None and decoded != m.group(0):
                edits.append((m.start(), m.end(), prio, decoded))

    def add_single_hex(pattern: re.Pattern[str], prio: int = 2) -> None:
        for m in pattern.finditer(text):
            decoded = _decoded_bytes_text(
                bytes([int(next(g for g in m.groups() if g), 16)])
            )
            if decoded is not None and decoded != m.group(0):
                edits.append((m.start(), m.end(), prio, decoded))

    if "&" in text:
        import html.entities

        for pat in (_HTML_ENTITY_RE, _HTML_ENTITY_SINGLE_RE):
            for m in pat.finditer(text):
                chars = []
                ok = True
                for numeric, named in re.findall(
                    r"&(?:#([0-9]{1,7}|[xX][0-9A-Fa-f]{1,6})|([A-Za-z][A-Za-z0-9]{1,31}));",
                    m.group(0),
                ):
                    if named:
                        dec = html.entities.html5.get(named + ";")
                        if dec is None or not all(
                            c.isprintable() or c in "\r\n\t" for c in dec
                        ):
                            ok = False
                            break
                        chars.append(dec)
                    else:
                        code = (
                            int(numeric[1:], 16)
                            if numeric[:1] in ("x", "X") else int(numeric)
                        )
                        if code > 0x10FFFF or not (
                            chr(code).isprintable() or chr(code) in "\r\n\t"
                        ):
                            ok = False
                            break
                        chars.append(chr(code))
                if ok and chars:
                    edits.append((m.start(), m.end(), 0, "".join(chars)))

    if "%" in text:
        add_hex_bytes(_PERCENT_RUN_RE, 0)
        add_single_hex(_PERCENT_SINGLE_RE, 1)
    if "=" in text:
        add_hex_bytes(_QP_RUN_RE, 0)
        add_single_hex(_QP_SINGLE_RE, 1)
    if "#" in text:
        add_single_hex(_NAME_ESCAPE_RE, 1)
    add_hex_bytes(_HEX_SEPARATED_RE, 1)
    if "0x" in text or "0X" in text:
        for m in _HEX_0X_RE.finditer(text):
            decoded = _decoded_bytes_text(bytes(
                int(p, 16) for p in re.findall(r"0[xX]([0-9A-Fa-f]{2})", m.group(0))
            ))
            if decoded is not None:
                edits.append((m.start(), m.end(), 1, decoded))

    for pat, dec in (
        (_BASE64_SPACED_RE, _base64_decoded),
        (_BASE64_BLOCK_RE, _base64_decoded),
        (_BASE64_TOKEN_RE, _base64_decoded),
        (_BASE32_SPACED_RE, _base32_decoded),
        (_BASE32_TOKEN_RE, _base32_decoded),
    ):
        for m in pat.finditer(text):
            decoded = dec(m.group(0))
            if decoded is not None and decoded != m.group(0):
                edits.append((m.start(), m.end(), 3, decoded))
    for m in _BASE64_SHORT_RE.finditer(text):
        tok = m.group(0)
        if any(c.isdigit() or c in "+/=" for c in tok):
            decoded = _base64_decoded(tok)
            if decoded is not None and decoded != tok:
                edits.append((m.start(), m.end(), 3, decoded))

    if not edits:
        return text, qp_unwrapped
    edits.sort(key=lambda e: (e[0], -(e[1] - e[0]), e[2]))
    parts: list[str] = []
    cursor = 0
    for start, end, _prio, repl in edits:
        if start < cursor:
            continue
        parts.append(text[cursor:start])
        parts.append(repl)
        cursor = end
    parts.append(text[cursor:])
    return "".join(parts), True


def _transform_printable_runs(
    text: str, transform: Callable[[str], tuple[str, bool]],
    deadline: Any = None,
) -> str:
    parts: list[str] = []
    cursor = 0
    changed = False
    for match_index, match in enumerate(
        _ASCII_RUN4_RE.finditer(text)
    ):
        if match_index % 64 == 0:
            _check_deadline(deadline)
        run = match.group(0)
        if len(run) < 4 or _is_pixel_triplet_run(run.strip()):
            continue
        transformed, run_changed = transform(run)
        if not run_changed:
            continue
        changed = True
        parts.append(text[cursor:match.start()])
        parts.append(transformed)
        cursor = match.end()
    if not changed:
        return text
    parts.append(text[cursor:])
    return "".join(parts)


_MAX_TRANSPORT_DEPTH = 2
_REPEAT_GROUP_RE = re.compile(r"(.)\1+", re.DOTALL)


def _decoded_large_run(
    run: str, deadline: Any = None
) -> tuple[list[str], bool]:
    """Tier-1 canonical decoding for one large printable run (depth <= 2)."""
    if len(run) > (4 << 20):
        return [], True
    out: list[str] = []
    seen = {run}
    current = run
    for _depth in range(_MAX_TRANSPORT_DEPTH):
        _check_deadline(deadline)
        candidate, changed = _tier1_decode_once(current)
        if not changed or candidate in seen:
            return out, False
        seen.add(candidate)
        out.append(candidate)
        current = candidate
    _check_deadline(deadline)
    candidate, changed = _tier1_decode_once(current)
    if changed and candidate not in seen:
        return out, True
    return out, False


def _decoded_runs_status(
    text: str, deadline: Any = None,
) -> tuple[list[str], bool]:
    """Layer-2 deterministic Tier-1 canonical transport decoding.

    Unpadded exact-boundary canonical transport decoders only,
    merged into one simultaneous pass per nesting level and bounded
    to depth <= 2 (depth-3 canonical decodability and every cap fail
    closed with truncated=True). No lossy ratio/length skips on
    >262 KiB texts.
    """
    _check_deadline(deadline)
    if len(text) > 262_144:
        # Lossless compaction of long runs of \xff and \x00 (strictly
        # outside _ASCII_RUN4_RE [\x09\x0a\x0d\x20-\x7e]): preserves
        # every ASCII run byte-for-byte while avoiding scanning 25 MB
        # of white raster background in Python regex.
        scan_text = text
        if "\xff" * 512 in scan_text:
            scan_text = scan_text.replace("\xff" * 512, "\xff")
        if "\x00" * 512 in scan_text:
            scan_text = scan_text.replace("\x00" * 512, "\x00")
        out: list[str] = []
        seen: set[str] = set()
        seen_runs: set[str] = set()
        total = 0
        decoded_candidates = 0
        truncated = False
        for idx, match in enumerate(_ASCII_RUN4_RE.finditer(scan_text)):
            if idx % 256 == 0:
                _check_deadline(deadline)
            run = match.group(0).strip()
            if len(run) < 4 or _is_pixel_triplet_run(run):
                continue
            if run in seen_runs:
                continue
            seen_runs.add(run)
            if len(run) > 262_144:
                variants, run_truncated = _decoded_large_run(
                    run, deadline
                )
            else:
                # Probe depth-1 directly: ordinary non-encoded ASCII
                # runs decode to nothing and do not consume the
                # decoded-candidate budget; every decoded run DOES.
                d1, changed1 = _tier1_decode_once(run)
                if not changed1 or d1 == run:
                    continue
                variants = [d1]
                run_truncated = False
                d2, changed2 = _tier1_decode_once(d1)
                if changed2 and d2 != d1 and d2 != run:
                    variants.append(d2)
                    d3, changed3 = _tier1_decode_once(d2)
                    if changed3 and d3 not in (run, d1, d2):
                        run_truncated = True
            decoded_candidates += 1
            if decoded_candidates > 512:
                return out, True
            truncated = truncated or run_truncated
            for variant in variants:
                if variant in seen:
                    continue
                seen.add(variant)
                out.append(variant)
                total += len(variant)
                if len(out) >= 256 or total > (4 << 20):
                    return out, True
        return out, truncated
    out = []
    seen = {text}
    current = text
    for _depth in range(_MAX_TRANSPORT_DEPTH):
        _check_deadline(deadline)
        candidate = _transform_printable_runs(
            current, _tier1_decode_once, deadline
        )
        if candidate == current or candidate in seen:
            return out, False
        seen.add(candidate)
        out.append(candidate)
        current = candidate
    # Depth-3 probe: still canonically decodable -> fail closed.
    _check_deadline(deadline)
    candidate = _transform_printable_runs(
        current, _tier1_decode_once, deadline
    )
    if candidate != current and candidate not in seen:
        return out, True
    return out, False


def _decoded_runs_from_text(
    text: str, deadline: Any = None
) -> list[str]:
    return _decoded_runs_status(text, deadline)[0]


def decoded_run_texts(raw: bytes) -> list[str]:
    """Decoded Tier-1 transport-run variants of raw bytes."""
    return _decoded_runs_from_text(raw.decode("latin-1", "ignore"))


def decoded_run_texts_status(
    raw: bytes, deadline: Any = None,
) -> tuple[list[str], bool]:
    return _decoded_runs_status(
        raw.decode("latin-1", "ignore"), deadline
    )


def _stream_haystacks_status(
    raw: bytes, deadline: Any = None,
) -> tuple[list[str], bool]:
    """Whole-stream plain + Tier-1 decoded-run haystacks."""
    out: list[str] = []
    seen: set[str] = set()
    truncated = False
    variants = decode_variants(raw)
    for variant in variants:
        if variant and variant not in seen:
            seen.add(variant)
            out.append(variant)
    # Reuse the latin-1 decoding when raw has no NUL bytes (avoids
    # allocating a second 25 MB latin-1 string copy).
    latin1 = (
        variants[-1] if (variants and b"\x00" not in raw)
        else raw.decode("latin-1", "ignore")
    )
    bases = [latin1]
    for variant in variants:
        if variant not in bases and "\x00" not in variant:
            if len(variant) * 2 <= len(raw) + 2 and len(raw) >= 4:
                bases.append(variant)
    for base in bases:
        _check_deadline(deadline)
        decoded, base_truncated = _decoded_runs_status(
            base, deadline
        )
        truncated = truncated or base_truncated
        for text in decoded:
            if text and text not in seen:
                seen.add(text)
                out.append(text)
    return out, truncated


def stream_haystacks(raw: bytes) -> list[str]:
    return _stream_haystacks_status(raw)[0]


def _is_pixel_triplet_run(run: str) -> bool:
    """Grayscale-RGB pixel bytes: exact or dominant same-char triplets."""
    if len(run) < 6:
        return False
    if len(run) % 3 == 0 and (run[0::3] == run[1::3] == run[2::3]):
        return True
    if len(run) < 48:
        return False
    covered = sum(
        len(match.group(0))
        for match in _REPEAT_GROUP_RE.finditer(run)
        if len(match.group(0)) >= 3
    )
    return covered > 0.75 * len(run)


def _is_mark(ch: str) -> bool:
    return bool(
        unicodedata.combining(ch)
        or unicodedata.category(ch).startswith("M")
        or ch in ("\u200c", "\u200d")
    )


_MAX_PLAUSIBLE_RUNS = 65_536
_MAX_PLAUSIBLE_CHARS = 16 << 20


def plausible_text_runs_status(
    text: str, deadline: Any = None,
) -> tuple[list[tuple[int, str]], bool]:
    """Simple O(N) printable-run extraction with fail-closed caps."""
    truncated = False
    spans: list[list[int]] = []
    _check_deadline(deadline)
    run_re = (
        _LATIN1_PRINTABLE_RUN_RE
        if text and max(text) <= "\xff" else _PRINTABLE_RUN_RE
    )
    for idx, match in enumerate(run_re.finditer(text)):
        if idx % 1024 == 0:
            _check_deadline(deadline)
        start, end = match.start(), match.end()
        expanded = 0
        while (
            start > 0 and expanded < 1024
            and _is_mark(text[start - 1])
        ):
            start -= 1
            expanded += 1
        if (
            expanded >= 1024 and start > 0
            and _is_mark(text[start - 1])
        ):
            truncated = True
        expanded = 0
        while (
            end < len(text) and expanded < 1024
            and _is_mark(text[end])
        ):
            end += 1
            expanded += 1
        if (
            expanded >= 1024 and end < len(text)
            and _is_mark(text[end])
        ):
            truncated = True
        if spans and start <= spans[-1][1]:
            spans[-1][1] = max(spans[-1][1], end)
        else:
            spans.append([start, end])
    out: list[tuple[int, str]] = []
    total_chars = 0
    for idx, (start, end) in enumerate(spans):
        if idx % 1024 == 0:
            _check_deadline(deadline)
        run = text[start:end]
        if not any(ch.isalnum() for ch in run):
            continue
        stripped = run.strip()
        if len(set(stripped)) <= 1 or _is_pixel_triplet_run(stripped):
            continue
        total_chars += len(run)
        if (
            len(out) >= _MAX_PLAUSIBLE_RUNS
            or total_chars > _MAX_PLAUSIBLE_CHARS
        ):
            return out, True
        out.append((start, run))
    return out, truncated


def plausible_text_runs(
    text: str, deadline: Any = None
) -> list[tuple[int, str]]:
    return plausible_text_runs_status(text, deadline)[0]


def _is_text_like(text: str) -> bool:
    if not text:
        return False
    if len(text) > 131072:
        chunk = 32768
        mid = len(text) // 2 - chunk // 2
        text = (
            text[:chunk] + text[mid:mid + chunk] + text[-chunk:]
        )
    nonprintable = len(text.translate(_PRINTABLE_DELETE_TABLE))
    return nonprintable <= 0.15 * len(text)


def stream_detector_haystacks_status(
    raw: bytes, variants: list[str] | None = None,
    deadline: Any = None,
) -> tuple[list[str], bool]:
    """Detector forms of one stream's whole binary bytes."""
    out: list[str] = []
    seen: set[str] = set()
    truncated = False
    for variant in (
        variants if variants is not None
        else _stream_haystacks_status(raw, deadline)[0]
    ):
        _check_deadline(deadline)
        if _is_text_like(variant):
            text = variant
        else:
            runs, runs_truncated = plausible_text_runs_status(
                variant, deadline
            )
            truncated = truncated or runs_truncated
            if not runs:
                continue
            text = "\n\x00\n".join(run for _off, run in runs)
        if text and text not in seen:
            seen.add(text)
            out.append(text)
    return out, truncated


def stream_detector_haystacks(
    raw: bytes, variants: list[str] | None = None,
    deadline: Any = None,
) -> list[str]:
    return stream_detector_haystacks_status(
        raw, variants, deadline
    )[0]


def raw_stream_haystacks(
    stream: Any, need_detector: bool = True,
    deadline: Any = None,
    stream_kind: str = "",
    raw: bytes | None = None,
) -> dict[str, list[str]] | None:
    """Haystacks for one stream object, whole; None = truncation."""
    if raw is None:
        try:
            length = stream.get("/Length")
            if length is not None and int(length) > _MAX_STREAM_BYTES:
                return None
        except Exception:
            pass
        try:
            raw = stream.read_bytes()
        except Exception:
            return None
    if len(raw) > _MAX_STREAM_BYTES:
        return None
    _check_deadline(deadline)
    needle_haystacks, truncated = _stream_haystacks_status(
        raw, deadline
    )
    if truncated:
        return None
    detector_haystacks: list[str] = []
    if need_detector:
        detector_haystacks, detector_truncated = (
            stream_detector_haystacks_status(
                raw, needle_haystacks, deadline
            )
        )
        if detector_truncated:
            return None
    return {
        "needle": needle_haystacks,
        "detector": detector_haystacks,
    }


# --- scalar / sibling haystacks ---------------------------------------
#
# A token split across sibling strings/names -- [(SEC)(RET)], a
# dict's string values, /SEC /RET name values, dict keys -- is in
# no single string value. Every container therefore contributes
# joined haystacks (keys, scalar values, and key/value
# interleaved, with and without spaces), and Name values and
# dict keys are haystacks in their own right (qpdf decodes #xx
# name escapes on read, so the semantic name is what is seen).


def scalar_text(obj: Any) -> str | None:
    """Semantic text of a String/Name scalar, else None."""
    import pikepdf

    if isinstance(obj, pikepdf.String):
        try:
            return str(obj)
        except Exception:
            return None
    if isinstance(obj, pikepdf.Name):
        text = str(obj)
        return text[1:] if text.startswith("/") else text
    return None


def sibling_join_texts(
    pairs: list[tuple[str | None, str | None, bool]],
) -> list[tuple[str, bool]]:
    """Joined haystacks for one container's scalar children.

    ``pairs`` is (key_text, scalar_value_text, detector_ok) per
    child in container order (key None for arrays). Returns
    (text, detector_ok) joins: keys, values, and interleaved,
    concatenated and space-joined. Detector joins exclude
    structural values (detector_ok False); needle joins include
    everything.

    Dict key order is not semantic (qpdf does not preserve the
    author's order), so dict joins are generated in stored,
    key-sorted, and both reverse orders: a token split across
    values labeled /A, /B (or /Part1, /Part2) joins correctly
    whatever order the parser hands back. Array order is
    semantic and is joined as stored only.
    """
    orders: list[list[tuple[str | None, str | None, bool]]] = [pairs]
    if any(key for key, _v, _d in pairs):
        by_key = sorted(pairs, key=lambda pair: pair[0] or "")
        orders.extend([by_key, list(reversed(pairs)),
                       list(reversed(by_key))])
    out: list[tuple[str, bool]] = []
    seen: set[tuple[str, bool]] = set()
    seen_orders: set[tuple[tuple[str | None, str | None], ...]] = set()
    for order in orders:
        order_key = tuple((k, v) for k, v, _d in order)
        if order_key in seen_orders:
            continue
        seen_orders.add(order_key)
        sequences: list[list[tuple[str, bool]]] = [
            [(k, True) for k, _v, _d in order if k],
            [(v, d) for _k, v, d in order if v],
        ]
        interleaved: list[tuple[str, bool]] = []
        for key, value, detector_ok in order:
            if key:
                interleaved.append((key, True))
            if value:
                interleaved.append((value, detector_ok))
        sequences.append(interleaved)
        for sequence in sequences:
            if len(sequence) < 2:
                continue
            for separator in ("", " "):
                variants = [
                    ([text for text, _d in sequence], False),
                    (
                        [text for text, ok in sequence if ok],
                        True,
                    ),
                ]
                for parts, detector_ok in variants:
                    if len(parts) < 2:
                        continue
                    # Chunk very long joins with a wide element
                    # overlap instead of materializing one huge
                    # string or silently dropping the middle: a
                    # token split across chunk-boundary elements
                    # (even split into many small pieces) is
                    # contiguous in some chunk.
                    chunks: list[list[str]] = []
                    if sum(len(part) for part in parts) <= (
                        256 << 10
                    ):
                        chunks.append(parts)
                    else:
                        start = 0
                        while start < len(parts):
                            end = start
                            size = 0
                            while end < len(parts) and (
                                size + len(parts[end])
                                <= (64 << 10)
                                or end == start
                            ):
                                size += len(parts[end])
                                end += 1
                            chunks.append(parts[start:end])
                            if end >= len(parts):
                                break
                            start = max(
                                start + 1, end - 4096
                            )
                    for chunk in chunks:
                        if len(chunk) < 2:
                            continue
                        joined = separator.join(chunk)
                        entry = (joined, detector_ok)
                        if joined and entry not in seen:
                            seen.add(entry)
                            out.append(entry)
    return out


_RECURSIVE_JOIN_MAX_CHARS = 256 << 10
_RECURSIVE_JOIN_CHUNK_CHARS = 64 << 10
# Overlap in elements, wide enough that a token split into many
# small pieces across a chunk boundary is whole in some chunk.
_RECURSIVE_JOIN_OVERLAP = 4096
# Structural vocabulary filtered out of the distinctive join
# variant: dict keys, enum/standard names, and single characters
# sit between the halves of a token split across nested
# containers (DeviceN colorants: /Separation /SEC /DeviceCMYK
# ... /Separation /RET), so the all-elements join never has the
# halves contiguous. The distinctive join keeps only scalars
# that are not PDF structure, where the halves are adjacent.
_DISTINCTIVE_STOPWORDS = (
    {key[1:] for keys in _KIND_KEYS.values() for key in keys}
    | {name[1:] for names in _ENUM_NAME_VALUES.values()
       for name in names}
    | {name[1:] for name in _COLORSPACE_NAMES}
    | {name[1:] for name in _ENCODING_NAMES}
    | {name[1:] for name in _BLEND_MODES}
    | {name[1:] for name in _INTENTS}
    | {name[1:] for name in _FONT_SUBTYPES}
    | set(_KNOWN_CID_ORDERINGS)
    | {
        "Adobe", "All", "None", "Identity", "Default", "True",
        "False", "PDF", "Text", "ImageB", "ImageC", "ImageI",
        "Helvetica", "Helvetica-Bold", "Helvetica-Oblique",
        "Helvetica-BoldOblique", "Times-Roman", "Times-Bold",
        "Times-Italic", "Times-BoldItalic", "Courier",
        "Courier-Bold", "Courier-Oblique", "Courier-BoldOblique",
        "Symbol", "ZapfDingbats", "WinAnsiEncoding",
        "MacRomanEncoding", "StandardEncoding", "PDFDocEncoding",
        "Separation", "DeviceN", "ICCBased", "Indexed", "Pattern",
        "CalGray", "CalRGB", "Lab", "Transparency", "Alpha",
        "Luminosity", "Artifact", "Span", "Figure", "Top",
        "Bottom", "Length", "Filter", "DecodeParms", "FlateDecode",
        "ASCIIHexDecode", "ASCII85Decode", "LZWDecode",
        "RunLengthDecode", "CCITTFaxDecode", "JBIG2Decode",
        "DCTDecode", "JPXDecode", "Crypt",
    }
)


def join_texts_from_sequences(
    sequences: Iterable[Sequence[str]],
) -> list[str]:
    """Recursive joined haystacks from flattened scalar sequences.

    Each sequence is a container subtree's scalar texts (keys,
    string/Name values, content operands) in depth-first order.
    A token split across nested containers -- [[SEC],[RET]],
    {A:{X:SEC},B:{Y:RET}}, DeviceN colorant names -- is in no
    single string and no one-level sibling join; the flattened
    join is. A distinctive variant (structural vocabulary and
    single characters filtered out) joins halves separated by
    intervening keys/enum names. Long sequences join in
    overlapping chunks so a split crossing a chunk boundary is
    still one haystack without materializing an unbounded join.
    """
    out: list[str] = []
    seen: set[str] = set()
    variants: list[list[str]] = []
    for sequence in sequences:
        variants.append(list(sequence))
        distinctive = [
            text for text in sequence
            if len(text) > 1 and text not in _DISTINCTIVE_STOPWORDS
        ]
        if 2 <= len(distinctive) < len(sequence):
            variants.append(distinctive)
    for sequence in variants:
        seq = [text for text in sequence if text]
        if len(seq) < 2:
            continue
        total = sum(len(text) for text in seq)
        chunks: list[list[str]] = []
        if total <= _RECURSIVE_JOIN_MAX_CHARS:
            chunks.append(seq)
        else:
            start = 0
            while start < len(seq):
                end = start
                size = 0
                while end < len(seq) and (
                    size + len(seq[end])
                    <= _RECURSIVE_JOIN_CHUNK_CHARS
                    or end == start
                ):
                    size += len(seq[end])
                    end += 1
                chunks.append(seq[start:end])
                if end >= len(seq):
                    break
                start = max(start + 1, end - _RECURSIVE_JOIN_OVERLAP)
        for chunk in chunks:
            if len(chunk) < 2:
                continue
            # No space-joined variant: collapse/compact haystack
            # forms and detector_compact already cover spaced
            # splits, and the extra join doubles haystack volume.
            joined = "".join(chunk)
            if joined and joined not in seen:
                seen.add(joined)
                out.append(joined)
    return out


_CONTENT_OPERATORS = {
    "q", "Q", "cm", "w", "J", "j", "M", "d", "ri", "i", "gs",
    "m", "l", "c", "v", "y", "h", "re", "S", "s", "f", "F",
    "f*", "B", "B*", "b", "b*", "n", "W", "W*", "BT", "ET",
    "Tc", "Tw", "Tz", "TL", "Tf", "Tr", "Ts", "Td", "TD", "Tm",
    "T*", "Tj", "TJ", "'", '"', "d0", "d1", "CS", "cs", "SC",
    "SCN", "sc", "scn", "G", "g", "RG", "rg", "K", "k", "sh",
    "BI", "ID", "EI", "INLINE IMAGE", "Do", "MP", "DP", "BMC",
    "BDC", "EMC", "BX", "EX",
}
_TEXT_SHOW_OPERATORS = {"Tj", "TJ", "'", '"'}
_PDF_DELIMS = set(b"()<>[]{}/% \t\r\n\f\x00")


def _content_stream_has_comment(raw: bytes) -> bool:
    """True when decoded PDF content stream bytes contain a non-empty % comment."""
    n = len(raw)
    i = 0
    in_bi = False
    while i < n:
        b = raw[i]
        if b == 0x28:  # '(' literal string
            depth = 1
            i += 1
            while i < n and depth > 0:
                c = raw[i]
                if c == 0x5C:  # '\\'
                    i += 2
                    continue
                if c == 0x28:
                    depth += 1
                elif c == 0x29:
                    depth -= 1
                i += 1
            continue
        if b == 0x3C:  # '<' hex string or '<<' dict
            if i + 1 < n and raw[i + 1] == 0x3C:
                i += 2
                continue
            i += 1
            while i < n and raw[i] != 0x3E:
                i += 1
            i += 1
            continue
        if b == 0x2F:  # '/' PDF Name token (never match /BI or /ID as operators)
            i += 1
            while i < n and raw[i] not in _PDF_DELIMS:
                i += 1
            continue
        if b == 0x25:  # '%' comment outside strings/names/inline-image data
            j = i + 1
            while j < n and raw[j] not in (0x0A, 0x0D):
                j += 1
            if raw[i + 1:j].strip():
                return True
            i = j + 1
            continue
        if (
            not in_bi
            and b == 0x42 and i + 1 < n and raw[i + 1] == 0x49
            and (i == 0 or raw[i - 1] in _PDF_DELIMS)
            and (i + 2 == n or raw[i + 2] in _PDF_DELIMS)
        ):
            in_bi = True
            i += 2
            continue
        if (
            in_bi
            and b == 0x49 and i + 1 < n and raw[i + 1] == 0x44
            and (i == 0 or raw[i - 1] in _PDF_DELIMS)
            and (i + 2 == n or raw[i + 2] in _PDF_DELIMS)
        ):
            # Skip binary inline image payload until whitespace+EI+delim.
            # Unmatched ID (no closing EI) fails closed.
            j = i + 3
            found = -1
            while j < n:
                k = raw.find(b"EI", j)
                if k < 0:
                    break
                if (
                    raw[k - 1] in (0x20, 0x09, 0x0A, 0x0D, 0x0C, 0x00)
                    and (k + 2 == n or raw[k + 2] in _PDF_DELIMS)
                ):
                    found = k + 2
                    break
                j = k + 2
            if found < 0:
                return True
            in_bi = False
            i = found
            continue
        i += 1
    return in_bi


def _inline_dict_ok(obj: Any) -> bool:
    """Inline marked-content property dict allowlist."""
    allowed = allowed_keys("property_list") or set()
    try:
        items = [(str(k), v) for k, v in obj.items()]
    except Exception:
        return False
    return all(
        key in allowed
        and key not in _ANY_FORBIDDEN
        and value_ok("property_list", key, value)
        for key, value in items
    )


def _inline_image_ok(image: Any) -> bool:
    """Inline image dict allowlist (expanded keys/values)."""
    obj = getattr(image, "obj", None)
    if obj is None:
        return False
    allowed = (
        (allowed_keys("image") or set())
        | {"/Filter", "/DecodeParms", "/Length"}
    )
    try:
        items = [(str(k), v) for k, v in obj.items()]
    except Exception:
        return False
    for key, value in items:
        if key not in allowed or key in _ANY_FORBIDDEN:
            return False
        if key == "/DecodeParms":
            dicts = (
                [value] if _is_dict(value)
                else _array_items(value) or []
            )
            for parms in dicts:
                if parms is None:
                    continue
                if not _is_dict(parms):
                    return False
                parm_allowed = (
                    allowed_keys("decodeparms") or set()
                )
                for parm_key, parm_value in parms.items():
                    parm_key = str(parm_key)
                    if parm_key not in parm_allowed or not (
                        value_ok(
                            "decodeparms", parm_key, parm_value
                        )
                    ):
                        return False
            continue
        if not value_ok("image", key, value):
            return False
    return True


def _operand_strings(obj: Any, out: list[str], names: set[str],
                     carrier: list[bool],
                     name_texts: list[str] | None = None,
                     depth: int = 0,
                     allow_dict: bool = False,
                     allow_string: bool = True) -> None:
    """Collect string/name operands recursively and check Class-1 rules."""
    import pikepdf

    if depth > 32:
        carrier[0] = True
        return
    if isinstance(obj, pikepdf.String):
        if not allow_string:
            carrier[0] = True
        try:
            out.append(str(obj))
        except Exception:
            pass
        try:
            for variant in decode_variants(bytes(obj)):
                if variant not in out:
                    out.append(variant)
        except Exception:
            pass
    elif isinstance(obj, pikepdf.Name):
        names.add(str(obj))
        if not proven_clean_name(obj, allow_font_name=False):
            carrier[0] = True
        if name_texts is not None:
            text = scalar_text(obj)
            if text:
                name_texts.append(text)
    elif isinstance(obj, pikepdf.Dictionary):
        if not allow_dict:
            carrier[0] = True
        for key, value in obj.items():
            if str(key) in _ANY_FORBIDDEN:
                carrier[0] = True
            if name_texts is not None:
                key_text = str(key)
                name_texts.append(
                    key_text[1:]
                    if key_text.startswith("/") else key_text
                )
            _operand_strings(
                value, out, names, carrier, name_texts,
                depth + 1, allow_string=allow_string,
            )
    elif isinstance(obj, pikepdf.Array):
        for value in obj:
            _operand_strings(
                value, out, names, carrier, name_texts,
                depth + 1, allow_string=allow_string,
            )


def content_stream_info(
    stream: Any, deadline: Any = None,
    *, allow_re_ocr_tr3: bool = False,
) -> dict[str, Any]:
    """Parse one content stream: names, string operands, Class-1 carriers."""
    import pikepdf

    info: dict[str, Any] = {
        "names": set(), "texts": [], "strings": [],
        "name_texts": [], "carrier": False, "parse_failed": False,
        "truncated": False,
        "names_by_category": {
            category: set() for category in (
                "Font", "XObject", "ExtGState", "ColorSpace",
                "Pattern", "Shading", "Properties",
            )
        },
    }
    _check_deadline(deadline)
    carrier = [False]
    try:
        raw_bytes = stream.read_bytes()
        if _content_stream_has_comment(raw_bytes):
            carrier[0] = True
    except Exception:
        carrier[0] = True
    try:
        instructions = pikepdf.parse_content_stream(stream)
    except Exception:
        info["parse_failed"] = True
        info["carrier"] = True
        return info
    strings: list[str] = []
    name_texts: list[str] = []
    for index, (operands, operator) in enumerate(instructions):
        if index % 1024 == 0:
            _check_deadline(deadline)
        if index > _MAX_WALK_STEPS:
            info["truncated"] = True
            carrier[0] = True
            break
        op = str(operator)
        operand_list = list(operands)
        if op not in _CONTENT_OPERATORS:
            carrier[0] = True
        if op == "Tr":
            if (
                len(operand_list) != 1
                or not _is_int(operand_list[0])
                or not 0 <= int(operand_list[0]) <= 7
                or (int(operand_list[0]) == 3 and not allow_re_ocr_tr3)
            ):
                carrier[0] = True
        elif op == "Tf":
            if (
                len(operand_list) != 2
                or not isinstance(operand_list[0], pikepdf.Name)
                or not _is_num(operand_list[1])
                or abs(float(operand_list[1])) < 1.0
            ):
                carrier[0] = True
        by_category = info["names_by_category"]

        def _ref(category: str, value: Any) -> None:
            if isinstance(value, pikepdf.Name):
                by_category[category].add(str(value))

        if operand_list:
            if op == "Tf":
                _ref("Font", operand_list[0])
            elif op == "Do":
                _ref("XObject", operand_list[0])
            elif op == "gs":
                _ref("ExtGState", operand_list[0])
            elif op in ("cs", "CS"):
                for ref in colorspace_ref_names(operand_list[0]):
                    by_category["ColorSpace"].add(ref)
            elif op in ("scn", "SCN", "sc", "SC"):
                for operand in operand_list:
                    _ref("Pattern", operand)
            elif op == "sh":
                _ref("Shading", operand_list[0])
            elif op in ("BDC", "DP", "MP"):
                if len(operand_list) > 1:
                    _ref("Properties", operand_list[1])
        validated_dict = None
        if op in ("BMC", "BDC", "DP", "MP"):
            if not operand_list or str(
                operand_list[0]
            ) not in _STRUCTURE_TAGS:
                carrier[0] = True
            if op in ("BDC", "DP", "MP") and len(operand_list) > 1:
                properties = operand_list[1]
                if isinstance(properties, pikepdf.Dictionary):
                    if _inline_dict_ok(properties):
                        validated_dict = properties
                    else:
                        carrier[0] = True
                elif not _is_name(properties):
                    carrier[0] = True
        allow_str = op in _TEXT_SHOW_OPERATORS
        for operand in operand_list:
            if type(operand).__name__ == "PdfInlineImage":
                if not _inline_image_ok(operand):
                    carrier[0] = True
                image_obj = getattr(operand, "obj", None)
                if image_obj is not None:
                    for cs_key in ("/CS", "/ColorSpace"):
                        if cs_key in image_obj:
                            for ref in colorspace_ref_names(
                                image_obj[cs_key]
                            ):
                                by_category[
                                    "ColorSpace"
                                ].add(ref)
                    stack = [image_obj]
                    while stack:
                        node = stack.pop()
                        if isinstance(
                            node, pikepdf.Dictionary
                        ):
                            for key, value in node.items():
                                key_text = str(key)
                                name_texts.append(
                                    key_text[1:]
                                    if key_text.startswith("/")
                                    else key_text
                                )
                                stack.append(value)
                        elif isinstance(node, pikepdf.Array):
                            stack.extend(list(node))
                        else:
                            _operand_strings(
                                node, strings, info["names"],
                                carrier, name_texts,
                                allow_string=True,
                            )
                continue
            _operand_strings(
                operand, strings, info["names"], carrier,
                name_texts,
                allow_dict=operand is validated_dict,
                allow_string=allow_str,
            )
    info["carrier"] = carrier[0]
    info["strings"] = [s for s in strings if s]
    info["name_texts"] = list(
        dict.fromkeys(t for t in name_texts if t)
    )
    if (
        len(info["strings"]) > 8192
        or len(info["name_texts"]) > 8192
        or sum(len(s) for s in info["strings"]) > (1 << 20)
    ):
        info["truncated"] = True
        info["carrier"] = True
    texts = list(dict.fromkeys(s for s in strings if s))
    if len(texts) > 1 and not info["truncated"]:
        texts.append("".join(texts))
        texts.append(" ".join(texts))
    # Name operands / inline keys individually and joined (split
    # across sibling name operands), kept separate from the string
    # joins so resource names do not break a split-TJ token.
    unique_names = list(dict.fromkeys(t for t in name_texts if t))
    texts.extend(unique_names)
    if len(unique_names) > 1 and not info["truncated"]:
        texts.append("".join(unique_names))
        texts.append(" ".join(unique_names))
    info["texts"] = texts
    return info


def graph_start_nodes(pdf: Any) -> list[Any]:
    """Start nodes covering the whole file, orphans included.

    Root and Info are not the file: an unreferenced indirect
    object (embedded file, metadata stream, page, custom dict)
    is invisible to a reachable-graph walk, and its strings and
    stream bytes were neither needle- nor detector-searched
    except as raw bytes. Every indirect object in the xref is
    therefore a start node, plus the trailer /ID and /Encrypt
    values. Object-stream and xref-stream containers are the
    exception: their contained objects are listed individually,
    and their own bytes are container syntax, not carriers.
    """
    starts: list[Any] = []
    try:
        starts.append(pdf.Root)
    except Exception:
        pass
    try:
        starts.append(pdf.docinfo)
    except Exception:
        pass
    try:
        trailer = pdf.trailer
        for key in ("/ID", "/Encrypt"):
            value = trailer.get(key)
            if value is not None:
                starts.append(value)
    except Exception:
        pass
    try:
        objects = list(pdf.objects)
    except Exception:
        objects = []
    for obj in objects:
        try:
            obj_type = str(obj.get("/Type", ""))
        except Exception:
            obj_type = ""
        if obj_type in ("/ObjStm", "/XRef"):
            continue
        starts.append(obj)
    return starts


def extract_graph_texts(
    start_nodes: Sequence[Any], deadline: Any = None
) -> dict[str, Any]:
    """All text hiding in a reachable object graph.

    Returns ``texts`` (needle haystacks: string values in every
    decoding, Name values, dict keys, sibling-joined strings/
    names/keys, content string/name operands), ``detector_texts``
    (the subset regex/PII detectors may run over: the same minus
    structural string values), ``raw_stream_objs`` (stream objects
    for whole-binary-byte haystack processing by the caller, one
    stream at a time via :func:`raw_stream_haystacks` -- stream
    bytes are never head-truncated or accumulated), and
    ``truncated`` / ``text_truncated`` when a cap or an unreadable
    node cut the walk short. Parent/page back-references
    (/Parent, /P, /Pg) are followed: an orphan structure parent
    or page reachable only through one is still residue. Visited
    and cache keys include the context (context key, parent kind,
    content-stream flag): the same indirect object reached first
    as an image and then as page content, or first in a
    structural-exempt slot and then in an ordinary one, must be
    re-examined in the second context, not served from the first
    context's cache entry.
    """
    import pikepdf

    _check_deadline(deadline)
    texts: list[str] = []
    detector_texts: list[str] = []
    raw_stream_objs: list[Any] = []
    stream_kinds: dict[Any, str] = {}
    seen_texts: set[str] = set()
    seen_detector: set[str] = set()
    seen_stream_ogs: set[tuple[int, int]] = set()
    total_chars = 0
    truncated = False
    text_truncated = False

    def add_text(
        text: str, detector: bool, _depth: int = 0
    ) -> None:
        nonlocal total_chars, truncated, text_truncated
        if not text:
            return
        if text not in seen_texts:
            if total_chars + len(text) > _MAX_GRAPH_TEXT_CHARS:
                truncated = True
                text_truncated = True
                return
            seen_texts.add(text)
            total_chars += len(text)
            texts.append(text)
        if detector and text not in seen_detector:
            seen_detector.add(text)
            detector_texts.append(text)
        if _depth == 0:
            variants, variants_truncated = _decoded_runs_status(
                text, deadline
            )
            if variants_truncated:
                truncated = True
                text_truncated = True
            for variant in variants:
                add_text(variant, detector, 1)

    def add_siblings(
        pairs: list[tuple[str | None, str | None, bool]],
    ) -> None:
        for text, detector in sibling_join_texts(pairs):
            add_text(text, detector)

    seen_contexts: set[tuple[Any, ...]] = set()
    # Keyed by objgen; direct streams (objgen 0) key by id with
    # the stream object held in the value so its id cannot be
    # reused by a different wrapper while the entry lives.
    content_info_cache: dict[Any, tuple[Any, dict[str, Any]]] = {}

    def cached_content_info(stream: Any) -> dict[str, Any]:
        try:
            og = stream.objgen
        except Exception:
            og = (0, 0)
        key = og if og != (0, 0) else ("id", id(stream))
        if key not in content_info_cache:
            content_info_cache[key] = (
                stream, content_stream_info(stream, deadline),
            )
        return content_info_cache[key][1]

    def add_sibling_stream_joins(
        children: list[tuple[Any, bool]],
    ) -> None:
        nonlocal truncated, text_truncated
        sequences: list[list[str]] = []
        for child, content_context in children:
            if isinstance(child, pikepdf.Stream):
                subtype = str(child.get("/Subtype", ""))
                obj_type = str(child.get("/Type", ""))
                if (
                    content_context
                    or subtype in ("/Form", "/Pattern")
                    or obj_type == "/Pattern"
                    or str(child.get("/PatternType", "")) == "1"
                ):
                    info = cached_content_info(child)
                    if info.get("truncated"):
                        truncated = True
                        text_truncated = True
                    strings = info["strings"]
                    if strings:
                        sequences.append(strings)
        if len(sequences) < 2:
            return
        flat = [text for seq in sequences for text in seq]
        if len(flat) >= 2:
            if sum(len(text) for text in flat) > (1 << 20):
                truncated = True
                text_truncated = True
                return
            add_text("".join(flat), True)
            add_text(" ".join(flat), True)
    # Stack entries: (obj, context_key, is_content_stream,
    # parent_kind). Parent kind drives the narrowed structural
    # exemption and allowlist classification of children.
    stack: list[tuple[Any, str, bool, str]] = [
        (node, "", False, "")
        for node in start_nodes if node is not None
    ]
    steps = 0
    while stack:
        steps += 1
        if steps % 1024 == 0:
            _check_deadline(deadline)
        if steps > _MAX_WALK_STEPS:
            truncated = True
            text_truncated = True
            break
        obj, context_key, is_content, parent_kind = stack.pop()
        try:
            og = obj.objgen
        except Exception:
            og = (0, 0)
        if og != (0, 0):
            seen_key = (og, context_key, parent_kind, is_content)
            if seen_key in seen_contexts:
                continue
            seen_contexts.add(seen_key)
        try:
            if isinstance(obj, pikepdf.String):
                structural = structural_string(
                    parent_kind, context_key, str(obj)
                )
                try:
                    add_text(str(obj), not structural)
                except Exception:
                    truncated = True
                    text_truncated = True
                try:
                    for variant in decode_variants(bytes(obj)):
                        add_text(variant, not structural)
                except Exception:
                    truncated = True
                    text_truncated = True
            elif isinstance(obj, pikepdf.Name):
                text = scalar_text(obj)
                if text:
                    add_text(text, True)
                    add_text("/" + text, True)
            elif isinstance(obj, (pikepdf.Stream, pikepdf.Dictionary)):
                kind = classify_dict(obj, context_key, parent_kind) or ""
                if isinstance(obj, pikepdf.Stream):
                    if kind:
                        skey = og if og != (0, 0) else ("id", id(obj))
                        prev_kind = stream_kinds.get(skey)
                        if prev_kind is None:
                            stream_kinds[skey] = kind
                        elif prev_kind != kind:
                            stream_kinds[skey] = ""
                    if og == (0, 0) or og not in seen_stream_ogs:
                        if og != (0, 0):
                            seen_stream_ogs.add(og)
                        raw_stream_objs.append(obj)
                    subtype = str(obj.get("/Subtype", ""))
                    obj_type = str(obj.get("/Type", ""))
                    content_like = (
                        is_content
                        or kind in ("content", "form", "pattern_tiling")
                        or subtype in ("/Form", "/Pattern")
                        or obj_type == "/Pattern"
                        or str(obj.get("/PatternType", "")) == "1"
                    )
                    if content_like:
                        info = cached_content_info(obj)
                        for text in info["texts"]:
                            add_text(text, True)
                        if info["parse_failed"] or info.get(
                            "truncated"
                        ):
                            truncated = True
                            text_truncated = True
                items = [(str(k), v) for k, v in obj.items()]
                pairs: list[tuple[str | None, str | None, bool]] = []
                for key, value in items:
                    key_text = (
                        key[1:] if key.startswith("/") else key
                    )
                    add_text(key_text, True)
                    add_text(key, True)
                    scalar = scalar_text(value)
                    pairs.append((
                        key_text,
                        scalar,
                        not structural_string(kind, key, scalar),
                    ))
                add_siblings(pairs)
                add_sibling_stream_joins([
                    (
                        value,
                        key in ("/Contents", "/CharProcs")
                        or context_key == "/CharProcs",
                    )
                    for key, value in items
                ])
                for key, value in items:
                    if kind == "resource_category":
                        # Entry value: context stays the category.
                        child_context, child_parent = (
                            context_key, kind,
                        )
                    elif kind == "colorants":
                        child_context, child_parent = (
                            "/ColorSpace", kind,
                        )
                    elif kind == "dotgain":
                        child_context, child_parent = (
                            "/Function", kind,
                        )
                    else:
                        child_context, child_parent = key, kind
                    stack.append((
                        value, child_context,
                        key == "/Contents"
                        or kind == "charprocs",
                        child_parent,
                    ))
            elif isinstance(obj, pikepdf.Array):
                children = list(obj)
                add_siblings([
                    (None, scalar_text(child), True)
                    for child in children
                ])
                add_sibling_stream_joins([
                    (
                        child,
                        context_key in ("/Contents", "/CharProcs"),
                    )
                    for child in children
                ])
                for index, value in enumerate(children):
                    child_context, child_parent = (
                        array_element_context(
                            parent_kind, context_key, obj, index
                        )
                    )
                    stack.append((
                        value, child_context, is_content,
                        child_parent,
                    ))
        except Exception:
            # An unreadable node means the haystack set is
            # incomplete: truncation, not a clean bill.
            truncated = True
            text_truncated = True
            continue

    # Recursive joins backstop: flattened scalar sequences per
    # container subtree (stored / key-sorted / reverse orders),
    # plus numeric-code arrays decoded as text. This catches a
    # token split across nested containers or encoded as code
    # points in a carrier the allowlist kept, where one-level
    # sibling joins cannot see it.
    join_cache: dict[
        tuple[Any, ...],
        tuple[list[tuple[str, bool]], list[int]],
    ] = {}
    join_visiting: set[tuple[int, int]] = set()
    join_steps = 0

    def cap_sequence(
        seq: list[tuple[str, bool]],
    ) -> list[tuple[str, bool]]:
        nonlocal truncated, text_truncated
        if len(seq) > 8192:
            # Dropping the middle silently would let a token
            # split across the dropped region pass unjoined.
            # The cap fails closed: truncation is residue.
            truncated = True
            text_truncated = True
            return seq[:4096] + seq[-4096:]
        return seq

    def collect(
        obj: Any, context_key: str, parent_kind: str,
        is_content: bool, depth: int,
    ) -> tuple[list[tuple[str, bool]], list[int]]:
        nonlocal join_steps, truncated, text_truncated
        if depth > 100:
            truncated = True
            text_truncated = True
            return [], []
        join_steps += 1
        if join_steps % 1024 == 0:
            _check_deadline(deadline)
        if join_steps > _MAX_WALK_STEPS:
            truncated = True
            text_truncated = True
            return [], []
        try:
            og = obj.objgen
        except Exception:
            og = (0, 0)
        cache_key = (og, context_key, parent_kind, is_content)
        if og != (0, 0):
            if cache_key in join_cache:
                return join_cache[cache_key]
            if og in join_visiting:
                return [], []
            join_visiting.add(og)
        seq: list[tuple[str, bool]] = []
        nums: list[int] = []
        try:
            if isinstance(obj, pikepdf.String):
                text = str(obj)
                seq = [(
                    text,
                    not structural_string(
                        parent_kind, context_key, text
                    ),
                )]
            elif isinstance(obj, pikepdf.Name):
                text = scalar_text(obj)
                seq = [(text, True)] if text else []
            elif isinstance(obj, bool):
                seq = []
            elif isinstance(obj, int):
                nums = [obj]
            elif isinstance(obj, pikepdf.Array):
                child_seqs: list[list[tuple[str, bool]]] = []
                for index, child in enumerate(list(obj)):
                    child_context, child_parent = (
                        array_element_context(
                            parent_kind, context_key, obj, index
                        )
                    )
                    child_seq, child_nums = collect(
                        child, child_context, child_parent,
                        is_content, depth + 1,
                    )
                    child_seqs.append(child_seq)
                    nums.extend(child_nums)
                if (
                    len(nums) >= 4
                    and all(32 <= n <= 126 for n in nums)
                    and not any(child_seqs)
                ):
                    decoded = "".join(chr(n) for n in nums)
                    if any(ch.isalpha() for ch in decoded):
                        add_text(decoded, True)
                        seq = [(decoded, True)]
                    else:
                        seq = []
                else:
                    seq = [
                        entry
                        for child_seq in child_seqs
                        for entry in child_seq
                    ]
                    for joined in join_texts_from_sequences([
                        [text for text, _d in seq],
                    ]):
                        add_text(joined, False)
                    for joined in join_texts_from_sequences([
                        [text for text, det in seq if det],
                    ]):
                        add_text(joined, True)
            elif isinstance(obj, (pikepdf.Stream, pikepdf.Dictionary)):
                kind = classify_dict(obj, context_key, parent_kind) or ""
                content_seq: list[tuple[str, bool]] = []
                if isinstance(obj, pikepdf.Stream):
                    subtype = str(obj.get("/Subtype", ""))
                    obj_type = str(obj.get("/Type", ""))
                    if (
                        is_content
                        or kind in ("content", "form", "pattern_tiling")
                        or subtype in ("/Form", "/Pattern")
                        or obj_type == "/Pattern"
                        or str(obj.get("/PatternType", "")) == "1"
                    ):
                        info = cached_content_info(obj)
                        if info.get("truncated") or info.get(
                            "parse_failed"
                        ):
                            truncated = True
                            text_truncated = True
                        content_seq = [
                            (text, True)
                            for text in (
                                info["strings"] + info["name_texts"]
                            )
                        ]
                keyed: list[
                    tuple[str, list[tuple[str, bool]]]
                ] = []
                for key, value in [
                    (str(k), v) for k, v in obj.items()
                ]:
                    key_text = (
                        key[1:] if key.startswith("/") else key
                    )
                    if kind == "resource_category":
                        child_context, child_parent = (
                            context_key, kind,
                        )
                    elif kind == "colorants":
                        child_context, child_parent = (
                            "/ColorSpace", kind,
                        )
                    elif kind == "dotgain":
                        child_context, child_parent = (
                            "/Function", kind,
                        )
                    else:
                        child_context, child_parent = key, kind
                    child_seq, _child_nums = collect(
                        value, child_context, child_parent,
                        key == "/Contents" or kind == "charprocs",
                        depth + 1,
                    )
                    keyed.append((
                        key_text,
                        [(key_text, True)] + child_seq,
                    ))
                orders = [
                    keyed,
                    sorted(keyed, key=lambda entry: entry[0]),
                    list(reversed(keyed)),
                    list(reversed(
                        sorted(keyed, key=lambda entry: entry[0])
                    )),
                ]
                sequences: list[list[tuple[str, bool]]] = []
                seen_orders: set[tuple[str, ...]] = set()
                for order in orders:
                    order_key = tuple(k for k, _s in order)
                    if order_key in seen_orders:
                        continue
                    seen_orders.add(order_key)
                    flat = [
                        entry
                        for _k, entry_seq in order
                        for entry in entry_seq
                    ]
                    sequences.append(content_seq + flat)
                    if content_seq:
                        sequences.append(flat + content_seq)
                for sequence in sequences:
                    for joined in join_texts_from_sequences([
                        [text for text, _d in sequence],
                    ]):
                        add_text(joined, False)
                    for joined in join_texts_from_sequences([
                        [text for text, det in sequence if det],
                    ]):
                        add_text(joined, True)
                seq = sequences[0] if sequences else content_seq
                nums = []
        except Exception:
            truncated = True
            text_truncated = True
            seq, nums = [], []
        finally:
            if og != (0, 0):
                join_visiting.discard(og)
        seq = cap_sequence(seq)
        if og != (0, 0):
            join_cache[cache_key] = (seq, nums)
        return seq, nums

    for node in start_nodes:
        if node is not None:
            collect(node, "", "", False, 0)
    return {
        "texts": texts,
        "detector_texts": detector_texts,
        "raw_stream_objs": raw_stream_objs,
        "stream_kinds": stream_kinds,
        "truncated": truncated,
        "text_truncated": text_truncated,
    }


# --- text extraction routes ------------------------------------------


def extract_text_pdfium(data: bytes) -> list[str]:
    """Per-page extracted text (hidden render-mode text included)."""
    import pypdfium2 as pdfium

    pages: list[str] = []
    doc = pdfium.PdfDocument(data)
    try:
        for index in range(len(doc)):
            page = doc[index]
            try:
                textpage = page.get_textpage()
                try:
                    pages.append(textpage.get_text_range() or "")
                finally:
                    textpage.close()
            finally:
                page.close()
    finally:
        doc.close()
    return pages


def extract_text_pdftotext(data: bytes, tmp_dir: Path | None) -> str | None:
    """Poppler route; None when the binary is absent (worker image
    ships it; the pdfium route still runs)."""
    binary = shutil.which("pdftotext")
    if not binary:
        return None
    try:
        proc = subprocess.run(
            [binary, "-layout", "-enc", "UTF-8", "-", "-"],
            input=data,
            capture_output=True,
            timeout=120,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0:
        return None
    return proc.stdout.decode("utf-8", "replace")


def decompressed_bytes(data: bytes, tmp_dir: Path | None) -> bytes:
    """qdf-equivalent decompressed serialization for byte search.

    Uses ``qpdf --qdf`` when available; otherwise pikepdf re-save
    with stream compression off and object streams disabled, which
    exposes the same decoded stream bytes to the search.
    """
    qpdf = shutil.which("qpdf")
    if qpdf and tmp_dir is not None:
        tmp_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        src = tmp_dir / "redact-verify-in.pdf"
        dst = tmp_dir / "redact-verify-qdf.pdf"
        try:
            src.write_bytes(data)
            proc = subprocess.run(
                [qpdf, "--qdf", "--object-streams=disable",
                 str(src), str(dst)],
                capture_output=True,
                timeout=120,
                check=False,
            )
            if proc.returncode in (0, 3) and dst.is_file():
                return dst.read_bytes()
        except (OSError, subprocess.TimeoutExpired):
            pass
        finally:
            for path in (src, dst):
                try:
                    path.unlink()
                except OSError:
                    pass
    import pikepdf

    with pikepdf.open(io.BytesIO(data)) as pdf:
        buf = io.BytesIO()
        pdf.save(
            buf,
            compress_streams=False,
            object_stream_mode=pikepdf.ObjectStreamMode.disable,
            stream_decode_level=pikepdf.StreamDecodeLevel.generalized,
        )
        return buf.getvalue()


# --- object inventory -------------------------------------------------


def _re_ocr_content_ogs(
    pdf: Any, affected_pages: Sequence[int] | None
) -> set[tuple[int, int]]:
    """Objgens of canonical post-burn re_ocr raster page contents."""
    import pikepdf

    allowed_pages = (
        {int(p) for p in affected_pages}
        if affected_pages else None
    )
    ogs: set[tuple[int, int]] = set()
    for page_no, page in enumerate(pdf.pages, start=1):
        if allowed_pages is not None and page_no not in allowed_pages:
            continue
        try:
            contents = page.get("/Contents")
            if not isinstance(contents, pikepdf.Stream):
                continue
            resources = page.get("/Resources")
            if not _is_dict(resources):
                continue
            if not set(str(k) for k in resources.keys()) <= {
                "/XObject", "/Font"
            }:
                continue
            xobjects = resources.get("/XObject")
            fonts = resources.get("/Font")
            if not _is_dict(xobjects) or not _is_dict(fonts):
                continue
            if list(str(k) for k in xobjects.keys()) != ["/Im1"]:
                continue
            if list(str(k) for k in fonts.keys()) != ["/F1"]:
                continue
            im = xobjects["/Im1"]
            font = fonts["/F1"]
            if (
                not isinstance(im, pikepdf.Stream)
                or str(im.get("/Subtype", "")) != "/Image"
                or str(im.get("/ColorSpace", "")) != "/DeviceRGB"
            ):
                continue
            if (
                not _is_dict(font)
                or str(font.get("/Subtype", "")) != "/Type0"
                or str(font.get("/BaseFont", "")) != "/RedactOCR"
                or str(font.get("/Encoding", "")) != "/Identity-H"
            ):
                continue
            descs = _array_items(font.get("/DescendantFonts"))
            if (
                descs is None or len(descs) != 1
                or not _is_dict(descs[0])
                or str(descs[0].get("/Subtype", "")) != "/CIDFontType2"
                or str(descs[0].get("/BaseFont", "")) != "/RedactOCR"
            ):
                continue
            raw = contents.read_bytes()
            if _content_stream_has_comment(raw):
                continue
            instrs = list(pikepdf.parse_content_stream(contents))
            if len(instrs) < 4:
                continue
            if [str(op) for _o, op in instrs[:4]] != ["q", "cm", "Do", "Q"]:
                continue
            if [str(o) for o in instrs[2][0]] != ["/Im1"]:
                continue
            # Remaining instructions must be strictly BT 3 Tr /F1 <sz>=4+ Tf
            # <tz> Tz 1 0 0 1 <x> <y> Tm <str> Tj ET groups (7 ops each).
            rest = instrs[4:]
            if len(rest) % 7 != 0:
                continue
            ok = True
            for i in range(0, len(rest), 7):
                block = rest[i:i + 7]
                if [str(op) for _o, op in block] != [
                    "BT", "Tr", "Tf", "Tz", "Tm", "Tj", "ET",
                ]:
                    ok = False
                    break
                tr_ops = list(block[1][0])
                tf_ops = list(block[2][0])
                if (
                    len(tr_ops) != 1 or not _is_int(tr_ops[0])
                    or int(tr_ops[0]) != 3
                    or len(tf_ops) != 2 or str(tf_ops[0]) != "/F1"
                    or not _is_num(tf_ops[1]) or float(tf_ops[1]) < 4.0
                ):
                    ok = False
                    break
            if ok and contents.objgen != (0, 0):
                ogs.add(contents.objgen)
        except Exception:
            continue
    return ogs


def object_inventory(
    data: bytes, deadline: Any = None,
    *, affected_pages: Sequence[int] | None = None,
) -> dict[str, int]:
    """Count forbidden hidden-channel objects per sentinel channel.

    Zero everywhere is required. The walk is over the reachable
    graph from the catalog plus every page dict, then over every
    unreferenced indirect object in the xref (an orphan embedded
    file / metadata stream / page / custom dict is residue in
    itself: a fresh rebuild has no orphans), with the trailer
    allowlisted (unknown trailer keys, a malformed /ID, /Prev
    incremental pointers) and junk before the header or after
    %%EOF counted. Exceeding the step cap counts as residue (a
    truncated inventory proves nothing). Visited keys include
    context, so a shared object is re-examined in each context
    it appears in.
    """
    import pikepdf

    _check_deadline(deadline)
    counts = {channel: 0 for channel in CHANNELS}
    if not data.startswith(b"%PDF-"):
        counts["body_text"] += 1
    with pikepdf.open(io.BytesIO(data)) as pdf:
        root = pdf.Root
        for key, channel in _ROOT_FORBIDDEN.items():
            if key in root:
                counts[channel] += 1
        names = root.get("/Names")
        if names is not None:
            try:
                if "/EmbeddedFiles" in names or "/JavaScript" in names:
                    counts["embedded_files"] += 1
                else:
                    counts["embedded_files"] += 1
            except Exception:
                counts["embedded_files"] += 1
        # Document Info must be absent or empty in a fresh rebuild.
        try:
            info = pdf.docinfo
            if info is not None and len(list(info.keys())) > 0:
                counts["info_dict"] += len(list(info.keys()))
        except Exception:
            counts["info_dict"] += 1
        if pdf.is_encrypted:
            counts["info_dict"] += 1
        # Trailer allowlist. The trailer is the xref stream dict
        # when the file uses xref streams, hence the stream keys.
        trailer_allowed = {
            "/Root", "/Info", "/ID", "/Size", "/Prev", "/Encrypt",
            "/XRefStm", "/W", "/Index", "/Filter", "/Length",
            "/DecodeParms", "/Type",
        }
        try:
            trailer_items = [
                (str(k), v) for k, v in pdf.trailer.items()
            ]
        except Exception:
            trailer_items = []
            counts["info_dict"] += 1
        for key, value in trailer_items:
            if key not in trailer_allowed:
                counts["body_text"] += 1
            elif key in ("/Prev", "/XRefStm"):
                counts["incremental_history"] += 1
            elif key == "/ID":
                items = _array_items(value)
                if (
                    items is None or len(items) != 2
                    or not all(_is_string(item) for item in items)
                    or not all(
                        len(bytes(item)) == 16
                        for item in items
                        if not isinstance(item, str)
                    )
                ):
                    counts["info_dict"] += 1
            elif key == "/Size" and not _is_int(value):
                counts["body_text"] += 1
            elif key == "/Type" and not _is_name(
                value, {"/XRef"}
            ):
                counts["body_text"] += 1
            elif key == "/Filter" and not _typed_value(
                "filter", value
            ):
                counts["body_text"] += 1
            elif key == "/DecodeParms" and not _typed_value(
                "decodeparms", value
            ):
                counts["body_text"] += 1
            elif key in ("/W", "/Index") and not _typed_value(
                "int_array", value
            ):
                counts["body_text"] += 1
            elif key == "/Length" and not _is_int(value):
                counts["body_text"] += 1
        page_ids: set[tuple[int, int]] = set()
        re_ocr_ogs = _re_ocr_content_ogs(pdf, affected_pages)
        for page in pdf.pages:
            try:
                page_ids.add(page.objgen)
            except Exception:
                pass
            for key, channel in _PAGE_FORBIDDEN.items():
                if key in page:
                    counts[channel] += 1
        # Reachable-graph walk for anywhere-forbidden keys, typed
        # hidden-channel streams/dicts, and the copied-page
        # allowlist: an unknown dict/stream kind, a non-allowlisted
        # (custom) key in a known kind, an external stream file,
        # or an invalid enum/structural value is residue, so the
        # proof does not depend on enumerating carrier keys.
        # Content streams are also parsed: inline marked-content
        # property dicts (ActualText/Alt/E) and /OC operators live
        # inside stream bytes, invisible to the dict walk.
        seen: set[tuple[Any, ...]] = set()
        reachable_ogs: set[tuple[int, int]] = set()
        try:
            info_og = pdf.docinfo.objgen
            if info_og != (0, 0):
                reachable_ogs.add(info_og)
        except Exception:
            pass
        # The orphan sentinel sits under the reachable stack: it
        # is processed only after the reachable walk drains, when
        # reachable_ogs is complete.
        stack: list[tuple[Any, str, bool, str]] = [
            ("__orphans__", "", False, ""),
            (root, "", False, ""),
        ]
        try:
            for key in ("/ID", "/Encrypt"):
                value = pdf.trailer.get(key)
                if value is not None:
                    stack.append((value, key, False, "trailer"))
        except Exception:
            counts["info_dict"] += 1
        steps = 0
        while stack:
            steps += 1
            if steps % 1024 == 0:
                _check_deadline(deadline)
            if steps > _MAX_WALK_STEPS:
                counts["body_text"] += 1
                break
            obj, context_key, is_content, parent_kind = stack.pop()
            if obj == "__orphans__":
                try:
                    all_objects = list(pdf.objects)
                except Exception:
                    counts["body_text"] += 1
                    continue
                for orphan in all_objects:
                    try:
                        orphan_og = orphan.objgen
                        orphan_type = str(
                            orphan.get("/Type", "")
                        )
                    except Exception:
                        counts["body_text"] += 1
                        continue
                    if orphan_type in ("/ObjStm", "/XRef"):
                        # Container streams: contained objects
                        # are listed individually. Their own
                        # dict keys still must be structural.
                        container_allowed = {
                            "/Type", "/N", "/First", "/Length",
                            "/Filter", "/DecodeParms", "/Extends",
                            "/Size", "/Root", "/Info", "/ID",
                            "/Prev", "/Encrypt", "/W", "/Index",
                        }
                        try:
                            for ckey in orphan.keys():
                                if str(ckey) not in (
                                    container_allowed
                                ):
                                    counts["body_text"] += 1
                        except Exception:
                            counts["body_text"] += 1
                        continue
                    if orphan_og in reachable_ogs:
                        continue
                    counts["body_text"] += 1
                    stack.append((orphan, "", False, ""))
                continue
            try:
                og = obj.objgen
            except Exception:
                og = (0, 0)
            if og != (0, 0):
                reachable_ogs.add(og)
                seen_key = (
                    og, context_key, parent_kind, is_content,
                )
                if seen_key in seen:
                    continue
                seen.add(seen_key)
            if isinstance(obj, (pikepdf.Dictionary, pikepdf.Stream)):
                obj_type = str(obj.get("/Type", ""))
                subtype = str(obj.get("/Subtype", ""))
                kind = classify_dict(obj, context_key, parent_kind)
                if kind is None:
                    counts["body_text"] += 1
                allowed = allowed_keys(kind)
                if obj_type == "/Metadata" or subtype == "/XML":
                    counts["xmp_metadata"] += 1
                if obj_type == "/EmbeddedFile":
                    counts["embedded_files"] += 1
                if obj_type in ("/OCG", "/OCMD"):
                    counts["ocr_layer"] += 1
                if "/Usage" in obj and "/Name" in obj:
                    counts["ocr_layer"] += 1
                if kind == "font" and subtype != "/Type3" and (
                    "/CharProcs" in obj or "/Resources" in obj
                ):
                    # Only Type3 glyphs render from CharProcs/
                    # font Resources; on any other font they
                    # are an unrendered carrier the builder
                    # strips, so their presence in the output
                    # is residue (pixels no proof OCRs).
                    counts["body_text"] += 1
                if obj_type == "/Annot" or (
                    subtype in ("/Text", "/FreeText", "/FileAttachment",
                                "/Widget", "/Link", "/Stamp")
                    and "/Rect" in obj
                ):
                    counts["annotations"] += 1
                if "/FT" in obj and "/T" in obj:
                    counts["acroform_values"] += 1
                if isinstance(obj, pikepdf.Stream) and (
                    is_content
                    or kind in ("content", "form", "pattern_tiling")
                    or subtype in ("/Form", "/Pattern")
                    or obj_type == "/Pattern"
                    or str(obj.get("/PatternType", "")) == "1"
                ):
                    info = content_stream_info(
                        obj, deadline,
                        allow_re_ocr_tr3=(og in re_ocr_ogs),
                    )
                    if (
                        info["carrier"] or info["parse_failed"]
                        or info.get("truncated")
                    ):
                        counts["body_text"] += 1
                elif isinstance(obj, pikepdf.Stream) and (
                    kind is not None
                    and kind not in ("image", "content", "form", "pattern_tiling")
                ):
                    if not auxiliary_stream_ok(kind, obj, deadline):
                        counts["body_text"] += 1
                for key, value in obj.items():
                    key = str(key)
                    if allowed is not None:
                        channel = _ANY_FORBIDDEN.get(key)
                        if channel:
                            counts[channel] += 1
                        elif kind is not None and key not in allowed:
                            counts["body_text"] += 1
                        elif kind is not None and not value_ok(
                            kind, key, value
                        ):
                            counts["body_text"] += 1
                    elif kind is not None and (
                        not proven_clean_name(
                            key, allow_font_name=False
                        )
                        or not entry_value_ok(
                            kind, context_key, value
                        )
                    ):
                        counts["body_text"] += 1
                    # /Parent, /P, /Pg are followed, not skipped:
                    # an orphan structure parent / page reachable
                    # only through a back-reference is still
                    # residue (visited set breaks cycles).
                    if kind == "resource_category":
                        child_context, child_parent = (
                            context_key, kind,
                        )
                    elif kind == "colorants":
                        child_context, child_parent = (
                            "/ColorSpace", kind,
                        )
                    elif kind == "dotgain":
                        child_context, child_parent = (
                            "/Function", kind,
                        )
                    else:
                        child_context, child_parent = key, kind or ""
                    stack.append((
                        value, child_context,
                        key == "/Contents"
                        or kind == "charprocs",
                        child_parent,
                    ))
            elif isinstance(obj, pikepdf.Array):
                for index, value in enumerate(list(obj)):
                    child_context, child_parent = (
                        array_element_context(
                            parent_kind, context_key, obj, index
                        )
                    )
                    stack.append((
                        value, child_context, is_content,
                        child_parent,
                    ))
    # Incremental history: a fresh single-revision file has exactly
    # one %%EOF and one startxref. Extra revisions mean superseded
    # objects (the incremental_update sentinel channel) survive.
    eof_count = data.count(b"%%EOF")
    xref_count = data.count(b"startxref")
    if eof_count != 1 or xref_count != 1:
        counts["incremental_history"] += max(eof_count, xref_count) - 1
    # Junk after %%EOF is an ungoverned carrier. The one allowed
    # trailing comment is the exact ephemeral-preview marker the
    # builder appends to preview bytes.
    eof_at = data.rfind(b"%%EOF")
    if eof_at >= 0:
        trailing = data[eof_at + len(b"%%EOF"):]
        marker = (
            b"\n% remote-mcp redaction preview "
            b"(ephemeral; not the apply output)\n"
        )
        if trailing.strip() and trailing not in (
            marker, b"\n" + marker,
        ):
            counts["body_text"] += 1
    return counts


# --- raster checks ------------------------------------------------------


def mask_uniform(image: Any, rects_px: Sequence[Sequence[float]]) -> bool:
    """Every burned region interior is uniformly black (variance 0)."""
    width, height = image.size
    for rect in rects_px:
        x0 = max(0, int(math.floor(rect[0])) + 1)
        y0 = max(0, int(math.floor(rect[1])) + 1)
        x1 = min(width, int(math.ceil(rect[2])) - 1)
        y1 = min(height, int(math.ceil(rect[3])) - 1)
        if x1 <= x0 or y1 <= y0:
            continue
        crop = image.crop((x0, y0, x1, y1)).convert("RGB")
        extrema = crop.getextrema()
        if any(lo != 0 or hi != 0 for lo, hi in extrema):
            return False
    return True


def outside_ssim(
    before: Any,
    after: Any,
    rects_px: Sequence[Sequence[float]],
) -> float:
    """SSIM of the page raster outside the burned regions.

    Pure-PIL implementation on a downscaled grayscale pair (the
    worker test venv has no numpy pin); identical outside pixels
    give exactly 1.0. Masked pixels are excluded from every sum.
    """
    if before.size != after.size:
        return 0.0
    width, height = before.size
    scale = 1.0
    if max(width, height) > 640:
        scale = 640.0 / max(width, height)
        size = (max(1, int(width * scale)), max(1, int(height * scale)))
        b_img = before.convert("L").resize(size)
        a_img = after.convert("L").resize(size)
    else:
        b_img = before.convert("L")
        a_img = after.convert("L")
    w, h = b_img.size
    masked = bytearray(w * h)
    for rect in rects_px:
        x0 = max(0, int(rect[0] * scale) - 2)
        y0 = max(0, int(rect[1] * scale) - 2)
        x1 = min(w, int(math.ceil(rect[2] * scale)) + 2)
        y1 = min(h, int(math.ceil(rect[3] * scale)) + 2)
        for y in range(y0, y1):
            base = y * w
            for x in range(x0, x1):
                masked[base + x] = 1
    b_px = b_img.tobytes()
    a_px = a_img.tobytes()
    try:
        import numpy as np

        keep = np.frombuffer(masked, dtype=np.uint8) == 0
        n = int(keep.sum())
        if n == 0:
            return 1.0
        bv = np.frombuffer(b_px, dtype=np.uint8)[keep].astype(np.float64)
        av = np.frombuffer(a_px, dtype=np.uint8)[keep].astype(np.float64)
        mu_b = float(bv.mean())
        mu_a = float(av.mean())
        var_b = max(0.0, float(((bv - mu_b) ** 2).mean()))
        var_a = max(0.0, float(((av - mu_a) ** 2).mean()))
        cov = float(((bv - mu_b) * (av - mu_a)).mean())
    except ImportError:
        n = 0
        sum_b = sum_a = sum_bb = sum_aa = sum_ba = 0.0
        for i in range(w * h):
            if masked[i]:
                continue
            bv_i = float(b_px[i])
            av_i = float(a_px[i])
            n += 1
            sum_b += bv_i
            sum_a += av_i
            sum_bb += bv_i * bv_i
            sum_aa += av_i * av_i
            sum_ba += bv_i * av_i
        if n == 0:
            return 1.0
        mu_b = sum_b / n
        mu_a = sum_a / n
        var_b = max(0.0, sum_bb / n - mu_b * mu_b)
        var_a = max(0.0, sum_aa / n - mu_a * mu_a)
        cov = sum_ba / n - mu_b * mu_a
    c1 = (0.01 * 255) ** 2
    c2 = (0.03 * 255) ** 2
    numerator = (2 * mu_b * mu_a + c1) * (2 * cov + c2)
    denominator = (mu_b * mu_b + mu_a * mu_a + c1) * (var_b + var_a + c2)
    if denominator == 0:
        return 1.0
    return max(0.0, min(1.0, numerator / denominator))


# --- full battery -------------------------------------------------------


def verify_output(
    data: bytes,
    *,
    needles: Sequence[str],
    word_needles: Sequence[str] = (),
    insensitive_needles: Sequence[str] = (),
    word_insensitive_needles: Sequence[str] = (),
    regex_finders: Sequence[Callable[[str], Sequence[Any]]] = (),
    pii_detector: Callable[[str], Sequence[Any]] | None = None,
    affected_pages: Sequence[int] = (),
    page_rasters: Sequence[tuple[Any, Any, Sequence[Sequence[float]]]] = (),
    raster_checks: Sequence[tuple[bool, float]] = (),
    tmp_dir: Path | None = None,
    deadline: Any = None,
) -> dict[str, Any]:
    """Run the residue battery; return the VerificationReport dict.

    Raises ResidueError (carrying the report) on any residue,
    detector hit, non-uniform mask, or outside SSIM < 0.995.
    ``page_rasters`` entries are (before_image, after_image,
    mask_rects_px) for affected pages; ``raster_checks`` entries
    are precomputed (mask_uniform, outside_ssim) per affected
    page (the op computes them inline to bound memory).
    ``word_needles`` (whole_word text targets) count only as
    standalone words, never as substrings of larger words.
    ``insensitive_needles`` / ``word_insensitive_needles`` are the
    subsets from case-insensitive targets, searched casefolded;
    every needle is also searched whitespace-collapsed and
    dehyphenated (whole-word needles: collapsed only, so word
    boundaries survive) over extracted text, every string, Name
    value, dict key, sibling-joined container text, and content
    operand in the graph, over every stream's binary bytes whole
    (detectors included; an unscannable/truncated stream or walk
    is residue), and over hex/octal-run-decoded forms of the
    streams and the decompressed serialization, so encoded forms
    compose with case and whole-word semantics.
    """
    import pikepdf

    _check_deadline(deadline)
    page_texts = extract_text_pdfium(data)
    joined_text = "\n".join(page_texts)
    poppler_text = extract_text_pdftotext(data, tmp_dir)
    decompressed = decompressed_bytes(data, tmp_dir)
    inventory = object_inventory(
        data, deadline,
        affected_pages=affected_pages or None,
    )

    transforms = {
        "identity": lambda t: t,
        "nfkc": nfkc,
        "collapse": normalize_collapse,
        "compact": normalize_compact,
    }

    def variant_tuples(
        texts: Iterable[str],
    ) -> list[list[Any]]:
        # [kind, text, None] entries (third slot unused).
        out: list[list[Any]] = []
        seen: set[tuple[str, str]] = set()
        for text in texts:
            collapse = normalize_collapse(text)
            entries = [
                ("identity", text),
                ("collapse", collapse),
                # Compact is collapse with spaces removed.
                ("compact", collapse.replace(" ", "")),
            ]
            folded = nfkc(text)
            if folded != text:
                # Identity-spacing compatibility form: collapse
                # would also normalize the spacing a whole-word
                # needle may legitimately distinguish.
                entries.append(("nfkc", folded))
            for kind, variant in entries:
                if variant and (kind, variant) not in seen:
                    seen.add((kind, variant))
                    out.append([kind, variant, None])
        return out

    def count_in_variants(
        needle: str,
        casefold: bool,
        whole_word: bool,
        variants: list[list[Any]],
    ) -> int:
        hits = 0
        for entry in variants:
            kind, haystack = entry[0], entry[1]
            if whole_word and kind == "compact":
                continue
            variant_needle = transforms[kind](needle)
            if not variant_needle:
                continue
            if whole_word:
                if casefold and casefold_expansion_risk(
                    haystack, variant_needle
                ):
                    pattern = re.compile(
                        r"(?<![0-9A-Za-z_])"
                        + re.escape(variant_needle.casefold())
                        + r"(?![0-9A-Za-z_])"
                    )
                    hits += len(pattern.findall(haystack.casefold()))
                    continue
                pattern = re.compile(
                    r"(?<![0-9A-Za-z_])"
                    + re.escape(variant_needle)
                    + r"(?![0-9A-Za-z_])",
                    re.IGNORECASE if casefold else 0,
                )
                hits += len(pattern.findall(haystack))
            elif casefold:
                # Regex search, not a casefolded copy of a
                # potentially multi-megabyte binary haystack
                # (casefold-expansion characters excepted).
                if casefold_expansion_risk(haystack, variant_needle):
                    hits += haystack.casefold().count(
                        variant_needle.casefold()
                    )
                else:
                    hits += len(re.findall(
                        re.escape(variant_needle), haystack,
                        re.IGNORECASE,
                    ))
            else:
                hits += haystack.count(variant_needle)
        return hits

    def detector_count(texts: Iterable[str]) -> int:
        hits = 0
        seen: set[str] = set()
        for text in texts:
            _check_deadline(deadline)
            if not text or text in seen:
                continue
            for variant in (
                text,
                nfkc(text),
                normalize_collapse(text),
                detector_compact(text),
            ):
                if not variant or variant in seen:
                    continue
                seen.add(variant)
                for finder in regex_finders:
                    hits += len(list(finder(variant)))
                if pii_detector is not None:
                    hits += len(list(pii_detector(variant)))
        return hits

    insensitive = {n for n in insensitive_needles if n}
    word_insensitive = {n for n in word_insensitive_needles if n}
    needle_specs = [
        (needle, needle in insensitive, False)
        for needle in sorted({n for n in needles if n})
    ] + [
        (needle, needle in word_insensitive, True)
        for needle in sorted({n for n in word_needles if n})
    ]

    # Graph walk plus whole-binary-stream processing, one stream
    # at a time while the document is open: detectors and needle
    # search run over every stream's bytes whole (image/font/
    # binary included, hex/octal runs decoded), and a stream that
    # cannot be scanned whole is residue, not a silent truncation.
    raw_residue = 0
    raw_detector_hits = 0
    validated_binary_payloads: list[bytes] = []
    with pikepdf.open(io.BytesIO(data)) as pdf:
        # Every indirect object is a start node: orphan objects
        # are needle/detector haystacks, not just raw bytes.
        graph = extract_graph_texts(
            graph_start_nodes(pdf), deadline
        )
        need_detector = bool(regex_finders) or pii_detector is not None
        stream_kinds = graph.get("stream_kinds", {})
        for stream in graph["raw_stream_objs"]:
            _check_deadline(deadline)
            try:
                sog = stream.objgen
            except Exception:
                sog = (0, 0)
            skey = sog if sog != (0, 0) else ("id", id(stream))
            skind = stream_kinds.get(skey, "")
            sraw_cached: bytes | None = None
            try:
                slen = stream.get("/Length")
                if slen is None or int(slen) <= _MAX_STREAM_BYTES:
                    sraw_cached = stream.read_bytes()
            except Exception:
                pass
            haystacks = raw_stream_haystacks(
                stream, need_detector=need_detector,
                deadline=deadline,
                stream_kind=skind,
                raw=sraw_cached,
            )
            if haystacks is None:
                raw_residue += 1
                continue
            if sraw_cached is not None and len(sraw_cached) > 65_536:
                # Stream already transport-decoded in raw_stream_haystacks;
                # skip duplicate ASCII-run rescan of the same large stream
                # inside decompressed_for_decode (exact byte + split search
                # still runs over full decompressed bytes).
                validated_binary_payloads.append(sraw_cached)
            for needle, casefold, whole_word in needle_specs:
                pattern = split_needle_pattern(
                    needle, whole_word, casefold
                )
                folded_needle = nfkc(needle)
                folded_pattern = (
                    split_needle_pattern(
                        folded_needle, whole_word, casefold
                    )
                    if folded_needle != needle else pattern
                )
                for haystack in haystacks["needle"]:
                    # Boolean per haystack: exact occurrence
                    # counts in a multi-megabyte raster stream
                    # are not worth a full findall scan; any
                    # hit is residue.
                    hit = False
                    if casefold and casefold_expansion_risk(
                        haystack, needle
                    ):
                        casefold_pattern = split_needle_pattern(
                            needle.casefold(), whole_word, False
                        )
                        hit = bool(casefold_pattern.search(
                            haystack.casefold()
                        ))
                    elif pattern.search(haystack):
                        hit = True
                    if not hit and folded_pattern is not pattern:
                        # Needle written fullwidth, haystack ASCII.
                        hit = bool(folded_pattern.search(haystack))
                    if not hit and compat_present(haystack):
                        # Haystack written fullwidth/ligatured,
                        # needle ASCII: search the NFKC copy.
                        # Gated so raster bytes are not normalized
                        # wholesale on every stream.
                        hit = bool(folded_pattern.search(
                            nfkc(haystack)
                        ))
                    if hit:
                        raw_residue += 1
            if need_detector:
                raw_detector_hits += detector_count(
                    haystacks["detector"]
                )

    extracted = [joined_text]
    if poppler_text is not None:
        extracted.append(poppler_text)
    extracted_variants = list(extracted)
    decoded_truncated = False
    for text in extracted:
        variants, variants_truncated = _decoded_runs_status(
            text, deadline
        )
        decoded_truncated = (
            decoded_truncated or variants_truncated
        )
        extracted_variants.extend(variants)
    variant_haystacks = variant_tuples(
        dict.fromkeys(extracted_variants + graph["texts"])
    )
    # Decoded-run forms of the decompressed serialization cover
    # encoded needles outside reachable streams (unreferenced
    # objects, dict hex/octal strings) with case/whole-word
    # semantics composed, which exact byte forms cannot. Plain
    # forms there are covered by the byte-form search below
    # (whole-word: boundary byte regex), so the whole qdf text
    # is not re-searched as a haystack.
    if validated_binary_payloads:
        spans_d: list[tuple[int, int]] = []
        for payload in validated_binary_payloads:
            idx_d = decompressed.find(payload)
            if idx_d >= 0:
                spans_d.append((idx_d, idx_d + len(payload)))
        if spans_d:
            spans_d.sort()
            parts_d: list[bytes] = []
            pos_d = 0
            for s_d, e_d in spans_d:
                if s_d > pos_d:
                    parts_d.append(decompressed[pos_d:s_d])
                    parts_d.append(b"\x00")
                pos_d = max(pos_d, e_d)
            parts_d.append(decompressed[pos_d:])
            decompressed_for_decode = b"".join(parts_d)
        else:
            decompressed_for_decode = decompressed
    else:
        decompressed_for_decode = decompressed
    decompressed_texts, decompressed_truncated = (
        decoded_run_texts_status(decompressed_for_decode, deadline)
    )
    decoded_truncated = (
        decoded_truncated or decompressed_truncated
    )
    decompressed_variants = variant_tuples(decompressed_texts)

    residue = raw_residue
    if graph["truncated"] or decoded_truncated:
        residue += 1

    def count_needle(needle: str, casefold: bool,
                     whole_word: bool) -> int:
        hits = count_in_variants(
            needle, casefold, whole_word, variant_haystacks
        )
        hits += count_in_variants(
            needle, casefold, whole_word, decompressed_variants
        )
        # Split-form search over the serializations: whitespace /
        # line-break hyphenation between needle characters (the
        # collapse/compact forms) in places the graph walk cannot
        # reach (unreferenced objects). Whole-word allows only
        # hyphenation splits and whitespace for needle spaces, so
        # space-split letters are not a standalone word. Every
        # byte pattern runs for the needle, its NFKC form, and
        # its fullwidth form, so compatibility equivalence holds
        # in the serializations too. Split-form patterns run for
        # the needle and NFKC forms only (a whitespace-split
        # fullwidth needle in raw bytes is covered by the graph
        # haystacks' collapse form; scanning multi-megabyte
        # serializations with a third split pattern per needle
        # was measurable), while plain byte forms and split
        # halves cover the fullwidth form.
        variants = list(dict.fromkeys(
            (needle, nfkc(needle), fullwidth_form(nfkc(needle)))
        ))
        split_variants = variants[:2] if len(variants) > 2 else variants
        if whole_word:
            for variant in split_variants:
                parts = [
                    rb"\s+" if ch.isspace()
                    else re.escape(ch.encode("utf-8", "ignore"))
                    for ch in variant.strip()
                ]
                if not parts:
                    continue
                split_pattern = re.compile(
                    rb"(?<![0-9A-Za-z_])"
                    + rb"(?:-\s+)?".join(parts)
                    + rb"(?![0-9A-Za-z_])",
                    re.IGNORECASE if casefold else 0,
                )
                hits += bool(split_pattern.search(data))
                hits += bool(split_pattern.search(decompressed))
                for encoding in ("utf-16-be", "utf-16-le"):
                    form = variant.encode(encoding, "ignore")
                    if not form:
                        continue
                    pattern = re.compile(
                        rb"(?<![0-9A-Za-z_])" + re.escape(form)
                        + rb"(?![0-9A-Za-z_])",
                        re.IGNORECASE if casefold else 0,
                    )
                    hits += bool(pattern.search(data))
                    hits += bool(pattern.search(decompressed))
            for variant in variants[len(split_variants):]:
                for encoding in ("utf-8", "utf-16-be", "utf-16-le"):
                    form = variant.encode(encoding, "ignore")
                    if not form:
                        continue
                    pattern = re.compile(
                        rb"(?<![0-9A-Za-z_])" + re.escape(form)
                        + rb"(?![0-9A-Za-z_])",
                        re.IGNORECASE if casefold else 0,
                    )
                    hits += bool(pattern.search(data))
                    hits += bool(pattern.search(decompressed))
            return hits
        if len(needle) < 2:
            return hits
        for variant in split_variants:
            vchars = [ch for ch in variant if not ch.isspace()]
            compact_chars = [
                re.escape(ch.encode("utf-8", "ignore"))
                for ch in vchars
            ]
            if compact_chars:
                if (
                    casefold and vchars and vchars[0].isascii()
                    and vchars[0].isalpha()
                ):
                    bsep = rb"(?:\s|-\s+)*"
                    btail = (
                        (bsep + bsep.join(compact_chars[1:]))
                        if len(compact_chars) > 1 else b""
                    )
                    hit_s = False
                    for first_ch in (vchars[0].upper(), vchars[0].lower()):
                        pat = re.compile(
                            re.escape(first_ch.encode("ascii"))
                            + (b"(?i:" + btail + b")" if btail else b"")
                        )
                        if pat.search(decompressed):
                            hit_s = True
                            break
                    hits += hit_s
                else:
                    split_pattern = re.compile(
                        rb"(?:\s|-\s+)*".join(compact_chars),
                        re.IGNORECASE if casefold else 0,
                    )
                    hits += bool(split_pattern.search(decompressed))
        for form in needle_byte_forms(needle):
            hits += data.count(form)
            hits += decompressed.count(form)
        if casefold and len(needle) >= 4:
            for variant in split_variants:
                lowered = variant.encode(
                    "utf-8", "ignore"
                ).lower()
                if lowered:
                    if variant[0].isascii() and variant[0].isalpha():
                        hits += bool(
                            re.search(
                                re.escape(variant[0].upper().encode("ascii"))
                                + b"(?i:" + re.escape(lowered[1:]) + b")",
                                data,
                            )
                            or re.search(
                                re.escape(variant[0].lower().encode("ascii"))
                                + b"(?i:" + re.escape(lowered[1:]) + b")",
                                data,
                            )
                        )
                    else:
                        hits += data.lower().count(lowered)
                        hits += decompressed.lower().count(lowered)
        if len(needle) >= 12:
            for variant in variants:
                half = len(variant) // 2
                head = variant[:half].encode()
                tail = variant[half:].encode()
                if head and tail and decompressed.count(head) and (
                    decompressed.count(tail)
                ):
                    hits += 1
                    break
        return hits

    for needle, casefold, whole_word in needle_specs:
        _check_deadline(deadline)
        residue += count_needle(needle, casefold, whole_word)
    residue += sum(inventory.values())

    detector_hits = raw_detector_hits + detector_count(
        extracted_variants + graph["detector_texts"]
    )

    uniform = True
    ssim_min = 1.0
    for before, after, rects in page_rasters:
        if not mask_uniform(after, rects):
            uniform = False
        ssim_min = min(ssim_min, outside_ssim(before, after, rects))
    for page_uniform, page_ssim in raster_checks:
        if not page_uniform:
            uniform = False
        ssim_min = min(ssim_min, page_ssim)

    report: dict[str, Any] = {
        "channels_checked": list(CHANNELS),
        "residue_count": int(residue),
        "detector_rerun_hits": int(detector_hits),
        "mask_uniform": bool(uniform),
        "outside_ssim_min": round(float(ssim_min), 6),
        "affected_pages": [int(p) for p in affected_pages],
    }
    problems = []
    if residue:
        problems.append(f"residue_count={residue}")
    if detector_hits:
        problems.append(f"detector_rerun_hits={detector_hits}")
    if not uniform:
        problems.append("mask not uniform")
    if ssim_min < 0.995:
        problems.append(f"outside_ssim_min={ssim_min:.6f} < 0.995")
    if problems:
        raise ResidueError(
            report, "redaction residue proof failed: " + ", ".join(problems)
        )
    return report
