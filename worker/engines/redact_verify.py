"""Redaction residue verification battery (U3.3, plan v3 B-08).

Pure verification over a candidate output PDF: this module never
decides what to redact and never trusts the builder. It checks the
11 schema sentinel channels (body_text, split_tj, ocr_layer,
info_dict, xmp_metadata, outlines, embedded_files, annotations,
acroform_values, thumbnails, incremental_history -- the plan's 10
channels with split-TJ promoted from subchannel to channel, matching
the frozen VerificationReport enum) by four independent routes:

1. Extracted text via pypdfium2 (every page, hidden text included:
   pdfium extraction does not honour render mode 3 invisibility for
   the text page) and via Poppler ``pdftotext`` when the binary is
   present (it is in the worker image).
2. Byte search over the raw output and over a decompressed
   serialization (``qpdf --qdf`` when present, otherwise a pikepdf
   save with streams decompressed and object streams disabled --
   the same streams qdf would expose), for every needle in UTF-8,
   UTF-16BE and UTF-16LE, in hex-string and octal-escaped literal
   form, plus a split-halves check for long needles (a token split
   across two TJ strings must not survive as halves) and
   split-form patterns (whitespace / line-break hyphenation
   between characters). Encoded runs in stream bytes, string
   values, and the decompressed serialization are decoded in
   place as a backstop -- hex/octal, base64/base32, percent,
   quoted-printable, HTML entities, unicode escapes, separated
   hex, decimal/U+ code lists; the decoder families branch
   (one run can be several encodings at once) and iterate, so
   double encoding unwraps -- and encoded forms compose with
   case-insensitive and whole-word semantics instead of needing
   exact encoded forms of every case variant. Needle haystacks
   include string values, Name values, dict keys, sibling- and
   recursively-joined container strings/names/keys (plus a
   distinctive join dropping structural vocabulary, so a token
   split across nested containers or DeviceN colorant names is
   contiguous), numeric code-point arrays, content operands,
   and every stream's
   binary bytes whole, one stream at a time; a stream or walk
   that cannot be scanned whole is truncation residue.
3. Detector re-run: caller-supplied regex patterns and PII
   detector over the extracted text AND over every string/Name/
   key/joined haystack and content operand in the
   reachable graph, and over every stream's binary bytes whole
   (text-like decodings whole; binary decodings via their
   plausible text runs, so pixel/font byte digit runs do not
   read as PII), in original and whitespace-collapsed/
   dehyphenated form and a compact form joining spaced digit
   groups, spaced email punctuation, and spaced passport
   prefixes. The structural exemption is narrow: only exact
   /Registry (Adobe) and known /Ordering values inside a
   CIDSystemInfo dict are detector-exempt; /Lang, /DA, /ID and
   arbitrary Registry/Ordering values are haystacks. The graph
   walk follows /Parent, /P, /Pg
   back-references: an orphan structure parent or page
   reachable only through one is still residue.
4. Clean object inventory: no document-level hidden channel keys
   (Info/XMP, Outlines, Names/EmbeddedFiles, AcroForm,
   OCProperties, OpenAction, AA, AF, Perms, JavaScript), no
   page-level Annots/Thumb/Metadata/PieceInfo/AA/AF, and none of
   PieceInfo/Metadata/OC/ActualText/Alt/E/OPI (or the other
   hidden-channel keys in ``_ANY_FORBIDDEN``) anywhere in the
   reachable graph or in inline marked-content property dicts,
   AND allowlist enforcement over the same classification the
   builder uses: an unclassifiable dict/stream kind, a
   non-allowlisted (unknown/custom) key in a known kind, or an
   invalid structural value (unknown enum, external stream
   reference) is residue, so a builder strip bug cannot pass
   verification by carrying an unknown custom channel,
   plus a single-revision check (exactly one %%EOF / startxref
   tail, i.e. no incremental history).

Mask uniformity (variance == 0, all black inside each burned
region) and outside-mask SSIM (>= 0.995) are computed from the
before/after page rasters the builder supplies.

Needles are sensitive matched strings: they live in memory only,
are never logged, and the report carries counts only.
"""

from __future__ import annotations

import base64
import binascii
import io
import math
import re
import shutil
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
_NAME_VALUE_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9+._-]{0,127}\Z")
# Stream filters a copied stream may declare. An unknown filter
# name is an unclassifiable carrier (its decoded bytes are what
# read_bytes returns, but a custom filter name can itself be the
# hidden text, and external-file filters are already refused).
_FILTER_NAMES = {
    "/ASCIIHexDecode", "/ASCII85Decode", "/LZWDecode",
    "/FlateDecode", "/RunLengthDecode", "/CCITTFaxDecode",
    "/JBIG2Decode", "/DCTDecode", "/JPXDecode", "/Crypt",
}
_PROCSET_NAMES = {"/PDF", "/Text", "/ImageB", "/ImageC", "/ImageI"}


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
        "/__lookup_stream": "generic_stream",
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
    "font_file", "generic_stream",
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
# searched as a haystack); every other string is invalid.

_SPOT_FUNCTION_NAMES = {
    "/SimpleDot", "/InvertedSimpleDot", "/DoubleDot",
    "/InvertedDoubleDot", "/CosineDot", "/Double",
    "/InvertedDouble", "/Line", "/LineX", "/LineY", "/Round",
    "/Ellipse", "/EllipseA", "/InvertedEllipseA", "/EllipseB",
    "/InvertedEllipseB", "/EllipseC", "/InvertedEllipseC",
    "/Square", "/Cross", "/Rhomboid", "/Diamond",
}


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


def _is_name(value: Any, allowed: set[str] | None = None) -> bool:
    import pikepdf

    if not isinstance(value, pikepdf.Name):
        return False
    if allowed is not None:
        return str(value) in allowed
    return bool(_NAME_VALUE_RE.match(str(value)[1:]))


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
        return (
            len(items) == 4
            and _colorspace_value(items[1], depth + 1)
            and _is_int(items[2]) and 0 <= items[2] <= 255
            and (_is_string(items[3]) or _is_stream(items[3]))
        )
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
    ("font", "/BaseFont"): "name_pattern",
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
    ("font_descriptor", "/FontName"): "name_pattern",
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
    ("extgstate", "/CA"): "num",
    ("extgstate", "/ca"): "num",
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
    """Text decodings of raw PDF string/stream bytes.

    PDF text strings are PDFDocEncoding or UTF-16BE, but a carrier
    can stash UTF-8 or UTF-16LE bytes in a string or stream where
    the spec decoding yields gibberish; every plausible decoding
    is a haystack. Latin-1 is the byte-preserving fallback.
    """
    out: list[str] = []
    seen: set[str] = set()

    def add(text: str) -> None:
        text = text.replace("\x00", "").replace("\ufeff", "")
        if text and text not in seen:
            seen.add(text)
            out.append(text)

    if raw.startswith((b"\xfe\xff", b"\xff\xfe")):
        add(raw.decode("utf-16", "ignore"))
    add(raw.decode("utf-8", "ignore"))
    # UTF-16 without a BOM only when the null-byte pattern says so;
    # otherwise every ASCII string decodes to printable CJK
    # gibberish that detectors would run over.
    if len(raw) >= 4:
        even_nulls = raw[0::2].count(0) / max(1, len(raw[0::2]))
        odd_nulls = raw[1::2].count(0) / max(1, len(raw[1::2]))
        if odd_nulls > 0.3 and even_nulls < 0.1:
            add(raw.decode("utf-16-le", "ignore"))
        if even_nulls > 0.3 and odd_nulls < 0.1:
            add(raw.decode("utf-16-be", "ignore"))
    # Latin-1 is byte-preserving: detectors and needle search over
    # binary stream bytes see every ASCII byte in place, whatever
    # surrounds it. Added unconditionally (dedup drops it when it
    # coincides with the UTF-8 decoding).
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


def split_needle_pattern(
    needle: str, whole_word: bool, casefold: bool
) -> re.Pattern[str]:
    """Pattern matching a needle split by whitespace/hyphenation.

    Equivalent to searching the whitespace-collapsed/compact
    haystack forms, without building those copies of a large
    binary haystack: non-whole-word allows whitespace or
    line-break hyphenation between characters (compact form);
    whole-word allows only hyphenation splits and whitespace
    for needle spaces, with word boundaries (collapsed form).
    """
    flags = re.IGNORECASE if casefold else 0
    if not needle.strip():
        return re.compile(r"(?!)")
    if whole_word:
        parts = [
            r"\s+" if ch.isspace() else re.escape(ch)
            for ch in needle.strip()
        ]
        return re.compile(
            r"(?<![0-9A-Za-z_])"
            + r"(?:-\s+|\u00ad)?".join(parts)
            + r"(?![0-9A-Za-z_])",
            flags,
        )
    parts = [re.escape(ch) for ch in needle if not ch.isspace()]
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
_PRINTABLE_RUN_RE = re.compile(
    "[" + _PRINTABLE_CHARS + "]{4,}"
)
_HEX_RUN_RE = re.compile(
    r"<(?![<])\s*(?P<hexstr>[0-9A-Fa-f][0-9A-Fa-f\s]*?)>"
    r"|(?<![0-9A-Za-z])(?P<spaced>[0-9A-Fa-f]{2}"
    r"(?:\s[0-9A-Fa-f]{2}){3,})(?![0-9A-Za-z])"
    r"|(?<![0-9A-Za-z])(?P<bare>[0-9A-Fa-f]{8,})(?![0-9A-Za-z])"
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


def _escape_decode(text: str) -> tuple[str, bool]:
    changed = False

    def run_sub(match: re.Match[str]) -> str:
        nonlocal changed
        raw = bytes(
            int(part, 8) & 0xFF
            for part in re.findall(r"\\([0-7]{1,3})", match.group(0))
        )
        decoded = _plausible_decoded_text(raw)
        if decoded is None:
            return match.group(0)
        changed = True
        return decoded

    text = _ESCAPE_RUN_RE.sub(run_sub, text)

    def single_sub(match: re.Match[str]) -> str:
        nonlocal changed
        octal = match.group(1) or match.group(2)
        if octal is not None:
            char = chr(int(octal, 8) & 0xFF)
            if not (char.isprintable() or char in "\r\n\t"):
                return match.group(0)
        else:
            char = _ESCAPE_CHARS[match.group(3)]
        changed = True
        return char

    text = _ESCAPE_SINGLE_RE.sub(single_sub, text)
    return text, changed


# Transport encodings beyond hex/octal, decoded in place as a
# backstop behind the copied-page allowlist: a needle/PII value
# stashed base64/base32, percent- or quoted-printable-encoded,
# as HTML/unicode escapes, separated hex bytes, or decimal/U+
# code points in a surviving carrier (content string, glyph
# names, lookup string, stream bytes) must still match. Every
# transform is plausibility-gated (decoded bytes must read as
# text; base64/base32 must re-encode canonically) and the
# pipeline iterates, so double encoding (base64 of hex, percent
# of base64, ...) unwraps layer by layer.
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
_DECIMAL_CODES_RE = re.compile(
    r"(?<![0-9])(?:[0-9]{2,3}"
    r"(?:\s*[,;:_/|\-]\s*|\s+)){4,}"
    r"[0-9]{2,3}(?![0-9])"
)
_UPLUS_CODES_RE = re.compile(
    r"(?:U\+[0-9A-Fa-f]{4,6}(?:\s*[,;]\s*|\s+|$)){3,}"
    r"U\+[0-9A-Fa-f]{4,6}"
)
_BASE64_BLOCK_RE = re.compile(
    r"(?<![A-Za-z0-9+/=])(?:[A-Za-z0-9+/]{4,}={0,2}[ \t]*\r?\n){1,}"
    r"[A-Za-z0-9+/]{2,}={0,2}(?![A-Za-z0-9+/=])"
)
# Base64/base32 split into whitespace-separated groups
# ("U0VD UkVU VE9L ..."), the form mail/news wrapping produces
# at short line widths and the form a carrier uses to break the
# single-token regex.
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
# ASCII85/base85/base58 tokens must carry punctuation (85s) or
# a digit+letter mix (58) so ordinary words are not decoded.
_ASCII85_TOKEN_RE = re.compile(
    r"<~[!-u]{8,}~>|(?<![!-u])[!-u]{8,}(?![!-u])"
)
_BASE85_TOKEN_RE = re.compile(
    r"(?<![0-9A-Za-z!#$%&()*+\-;<=>?@^_`{|}~])"
    r"[0-9A-Za-z!#$%&()*+\-;<=>?@^_`{|}~]{8,}"
    r"(?![0-9A-Za-z!#$%&()*+\-;<=>?@^_`{|}~])"
)
_BASE58_TOKEN_RE = re.compile(
    r"(?<![1-9A-HJ-NP-Za-km-z])[1-9A-HJ-NP-Za-km-z]{8,}"
    r"(?![1-9A-HJ-NP-Za-km-z])"
)
_UTF7_RE = re.compile(r"\+[A-Za-z0-9+/]{4,}-")
_PUNYCODE_RE = re.compile(
    r"(?<![A-Za-z0-9-])xn--[A-Za-z0-9-]{2,}(?![A-Za-z0-9-])",
    re.IGNORECASE,
)
# PDF name #xx escapes outside a parsed content stream (raw
# stream bytes, decompressed serialization): /SEC#52ET.
_NAME_ESCAPE_RE = re.compile(
    r"(?<=[0-9A-Za-z])#([0-9A-Fa-f]{2})(?=[0-9A-Za-z])"
    r"|(?<=/)#([0-9A-Fa-f]{2})(?=[0-9A-Za-z]{2,})"
    r"|(?<=[0-9A-Za-z]{2})#([0-9A-Fa-f]{2})(?![0-9A-Za-z])"
)
_OCTAL_CODES_RE = re.compile(
    r"(?<![0-9])(?:[0-7]{2,3}(?:\s*[,;]\s*|\s+)){4,}"
    r"[0-7]{2,3}(?![0-9])"
)
_BINARY_CODES_RE = re.compile(
    r"(?<![01])(?:[01]{8}(?:\s*[,;]\s*|\s+)){3,}[01]{8}(?![01])"
)
_MORSE_RE = re.compile(
    r"(?<![.\-])(?:[.\-]{1,5}(?:\s+|/)){4,}[.\-]{1,5}(?![.\-])"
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
    # Canonical re-encode: an ordinary word that happens to use
    # the base64 alphabet rarely round-trips to plausible text.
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


def _ascii85_decoded(token: str) -> str | None:
    compact = re.sub(r"\s+", "", token)
    adobe = compact.startswith("<~") and compact.endswith("~>")
    body = compact[2:-2] if adobe else compact
    if not 8 <= len(body) <= 8192 or not any(
        not ch.isalnum() and ch not in "+/=" for ch in body
    ):
        return None
    try:
        raw = base64.a85decode(body.encode("ascii"))
    except (binascii.Error, ValueError):
        return None
    if base64.a85encode(raw).decode("ascii") != body:
        return None
    return _decoded_bytes_text(raw)


def _base85_decoded(token: str) -> str | None:
    compact = re.sub(r"\s+", "", token)
    if not 8 <= len(compact) <= 8192 or not any(
        not ch.isalnum() for ch in compact
    ):
        return None
    try:
        raw = base64.b85decode(compact.encode("ascii"))
    except (binascii.Error, ValueError):
        return None
    if base64.b85encode(raw).decode("ascii") != compact:
        return None
    return _decoded_bytes_text(raw)


_BASE58_ALPHABET = (
    "123456789ABCDEFGHJKLMNPQRSTUVWXYZ"
    "abcdefghijkmnopqrstuvwxyz"
)


def _base58_decoded(token: str) -> str | None:
    if not 8 <= len(token) <= 1024 or not (
        any(ch.isdigit() for ch in token)
        and any(ch.isalpha() for ch in token)
    ):
        return None
    number = 0
    for ch in token:
        index = _BASE58_ALPHABET.find(ch)
        if index < 0:
            return None
        number = number * 58 + index
    raw = number.to_bytes(
        (number.bit_length() + 7) // 8, "big"
    ) if number else b""
    raw = b"\x00" * (len(token) - len(token.lstrip("1"))) + raw
    # Canonical re-encode.
    encoded = ""
    value = int.from_bytes(raw, "big") if raw else 0
    while value:
        value, remainder = divmod(value, 58)
        encoded = _BASE58_ALPHABET[remainder] + encoded
    encoded = "1" * (len(raw) - len(raw.lstrip(b"\x00"))) + encoded
    if encoded != token:
        return None
    return _decoded_bytes_text(raw)


def _utf7_decoded(token: str) -> str | None:
    body = token[1:-1]
    padded = body + "=" * (-len(body) % 4)
    try:
        raw = base64.b64decode(padded, validate=True)
        text = raw.decode("utf-16-be")
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return None
    if not text or not all(
        ch.isprintable() or ch in "\r\n\t" for ch in text
    ):
        return None
    return text


def _punycode_decoded(token: str) -> str | None:
    body = token[4:]
    try:
        text = body.encode("ascii").decode("punycode")
    except (UnicodeError, ValueError):
        return None
    if not text or not all(
        ch.isprintable() or ch in "\r\n\t" for ch in text
    ):
        return None
    try:
        if text.encode("punycode").decode("ascii").lower() != body.lower():
            return None
    except (UnicodeError, ValueError):
        return None
    return text


def _transport_decode(text: str) -> tuple[str, bool]:
    """One pass of transport-encoding decoders, in place."""
    changed = False

    def byte_run_sub(pattern: re.Pattern[str], group: int = 0):
        def sub(match: re.Match[str]) -> str:
            nonlocal changed
            hex_text = re.sub(
                r"[^0-9A-Fa-f]", "", match.group(group)
            )
            if len(hex_text) % 2:
                return match.group(0)
            try:
                raw = bytes.fromhex(hex_text)
            except ValueError:
                return match.group(0)
            decoded = _decoded_bytes_text(raw)
            if decoded is None:
                return match.group(0)
            changed = True
            return decoded

        return sub

    def html_sub(match: re.Match[str]) -> str:
        nonlocal changed
        import html.entities

        chars: list[str] = []
        for numeric, named in re.findall(
            r"&(?:#([0-9]{1,7}|[xX][0-9A-Fa-f]{1,6})"
            r"|([A-Za-z][A-Za-z0-9]{1,31}));",
            match.group(0),
        ):
            if named:
                decoded = html.entities.html5.get(named + ";")
                if decoded is None or not all(
                    ch.isprintable() or ch in "\r\n\t"
                    for ch in decoded
                ):
                    return match.group(0)
                chars.append(decoded)
            else:
                code = (
                    int(numeric[1:], 16)
                    if numeric[:1] in ("x", "X") else int(numeric)
                )
                if code > 0x10FFFF or not (
                    chr(code).isprintable() or chr(code) in "\r\n\t"
                ):
                    return match.group(0)
                chars.append(chr(code))
        changed = True
        return "".join(chars)

    if "&" in text:
        text = _HTML_ENTITY_RE.sub(html_sub, text)
        text = _HTML_ENTITY_SINGLE_RE.sub(html_sub, text)

    def unicode_sub(match: re.Match[str]) -> str:
        nonlocal changed
        chars: list[str] = []
        for esc in re.findall(
            r"\\u\{([0-9A-Fa-f]{1,6})\}|\\U\{([0-9A-Fa-f]{1,6})\}"
            r"|\\u([0-9A-Fa-f]{4})|\\U([0-9A-Fa-f]{8})"
            r"|\\x([0-9A-Fa-f]{2})",
            match.group(0),
        ):
            code = int(next(g for g in esc if g), 16)
            if code > 0x10FFFF or not (
                chr(code).isprintable() or chr(code) in "\r\n\t"
            ):
                return match.group(0)
            chars.append(chr(code))
        # Combine UTF-16 surrogate pairs from \uXXXX escapes.
        joined = "".join(chars)
        try:
            joined = joined.encode(
                "utf-16-be", "surrogatepass"
            ).decode("utf-16-be")
        except (UnicodeError, ValueError):
            pass
        changed = True
        return joined

    if "\\" in text:
        text = _UNICODE_ESCAPE_RE.sub(unicode_sub, text)

    def unicode_single_sub(match: re.Match[str]) -> str:
        nonlocal changed
        code = int(
            next(g for g in match.groups() if g), 16
        )
        if code > 0x10FFFF:
            return match.group(0)
        char = chr(code)
        if not (char.isprintable() or char in "\r\n\t"):
            return match.group(0)
        changed = True
        return char

    if "\\" in text:
        text = _UNICODE_SINGLE_RE.sub(unicode_single_sub, text)
    if "%" in text:
        text = _PERCENT_RUN_RE.sub(
            byte_run_sub(_PERCENT_RUN_RE), text
        )

    def percent_single_sub(match: re.Match[str]) -> str:
        nonlocal changed
        raw = bytes([int(
            next(g for g in match.groups() if g), 16
        )])
        decoded = _decoded_bytes_text(raw)
        if decoded is None:
            return match.group(0)
        changed = True
        return decoded

    if "%" in text:
        text = _PERCENT_SINGLE_RE.sub(percent_single_sub, text)
    # Quoted-printable soft line breaks join the split token.
    if "=\n" in text or "=\r\n" in text:
        joined = re.sub(r"=\r?\n", "", text)
        if joined != text:
            changed = True
            text = joined
    if "=" in text:
        text = _QP_RUN_RE.sub(byte_run_sub(_QP_RUN_RE), text)

    def qp_single_sub(match: re.Match[str]) -> str:
        nonlocal changed
        raw = bytes([int(
            next(g for g in match.groups() if g), 16
        )])
        decoded = _decoded_bytes_text(raw)
        if decoded is None:
            return match.group(0)
        changed = True
        return decoded

    if "=" in text:
        text = _QP_SINGLE_RE.sub(qp_single_sub, text)

    def generic_sub(decoder):
        def sub(match: re.Match[str]) -> str:
            nonlocal changed
            decoded = decoder(match.group(0))
            if decoded is None:
                return match.group(0)
            changed = True
            return decoded

        return sub

    if "+" in text:
        text = _UTF7_RE.sub(generic_sub(_utf7_decoded), text)
    if "xn--" in text:
        text = _PUNYCODE_RE.sub(
            generic_sub(_punycode_decoded), text
        )

    def name_escape_sub(match: re.Match[str]) -> str:
        nonlocal changed
        raw = bytes([int(
            next(g for g in match.groups() if g), 16
        )])
        decoded = _decoded_bytes_text(raw)
        if decoded is None:
            return match.group(0)
        changed = True
        return decoded

    if "#" in text:
        text = _NAME_ESCAPE_RE.sub(name_escape_sub, text)

    def separated_sub(match: re.Match[str]) -> str:
        nonlocal changed
        hex_text = re.sub(r"[^0-9A-Fa-f]", "", match.group(0))
        try:
            raw = bytes.fromhex(hex_text)
        except ValueError:
            return match.group(0)
        decoded = _decoded_bytes_text(raw)
        if decoded is None:
            return match.group(0)
        changed = True
        return decoded

    text = _HEX_SEPARATED_RE.sub(separated_sub, text)

    def hex0x_sub(match: re.Match[str]) -> str:
        nonlocal changed
        raw = bytes(
            int(part, 16)
            for part in re.findall(
                r"0[xX]([0-9A-Fa-f]{2})", match.group(0)
            )
        )
        decoded = _decoded_bytes_text(raw)
        if decoded is None:
            return match.group(0)
        changed = True
        return decoded

    if "0x" in text or "0X" in text:
        text = _HEX_0X_RE.sub(hex0x_sub, text)

    def base64_sub(match: re.Match[str]) -> str:
        nonlocal changed
        decoded = _base64_decoded(match.group(0))
        if decoded is None:
            return match.group(0)
        changed = True
        return decoded

    text = _BASE64_SPACED_RE.sub(base64_sub, text)
    text = _BASE64_BLOCK_RE.sub(base64_sub, text)
    # 85-family before single-token base64: an ascii85 token
    # contains base64-looking substrings whose short-token
    # decode would destroy it. Their decoders require
    # punctuation outside the base64 alphabet, so a plain
    # base64 token is not claimed by them.
    text = _ASCII85_TOKEN_RE.sub(
        generic_sub(_ascii85_decoded), text
    )
    text = _BASE85_TOKEN_RE.sub(
        generic_sub(_base85_decoded), text
    )
    text = _BASE64_TOKEN_RE.sub(base64_sub, text)

    def base64_short_sub(match: re.Match[str]) -> str:
        # Short tokens decode only with a digit/+// or padding,
        # so ordinary short words are not transformed.
        token = match.group(0)
        if not any(ch.isdigit() or ch in "+/=" for ch in token):
            return token
        return base64_sub(match)

    text = _BASE64_SHORT_RE.sub(base64_short_sub, text)

    def base32_sub(match: re.Match[str]) -> str:
        nonlocal changed
        decoded = _base32_decoded(match.group(0))
        if decoded is None:
            return match.group(0)
        changed = True
        return decoded

    text = _BASE32_SPACED_RE.sub(base32_sub, text)
    text = _BASE32_TOKEN_RE.sub(base32_sub, text)
    text = _BASE58_TOKEN_RE.sub(
        generic_sub(_base58_decoded), text
    )
    return text, changed


def _decimal_decode(text: str) -> tuple[str, bool]:
    """Decimal / U+ code-point lists, decoded in place.

    Separate branch from hex decoding: a spaced hex-pair run is
    also a list of decimal-looking numbers, and destructively
    applying one interpretation first would erase the other.
    """
    changed = False

    def decimal_sub(match: re.Match[str]) -> str:
        nonlocal changed
        codes = [
            int(part)
            for part in re.findall(r"[0-9]{2,3}", match.group(0))
        ]
        if len(codes) < 5 or any(
            code < 32 or code > 126 for code in codes
        ):
            return match.group(0)
        decoded = "".join(chr(code) for code in codes)
        if not any(ch.isalpha() for ch in decoded):
            return match.group(0)
        changed = True
        return decoded

    text = _DECIMAL_CODES_RE.sub(decimal_sub, text)

    def uplus_sub(match: re.Match[str]) -> str:
        nonlocal changed
        chars: list[str] = []
        for part in re.findall(
            r"U\+([0-9A-Fa-f]{4,6})", match.group(0)
        ):
            code = int(part, 16)
            if code > 0x10FFFF or not chr(code).isprintable():
                return match.group(0)
            chars.append(chr(code))
        changed = True
        return "".join(chars)

    text = _UPLUS_CODES_RE.sub(uplus_sub, text)
    return text, changed


def _hex_escape_decode(text: str) -> tuple[str, bool]:
    changed = False
    if "\\" in text:
        text, escape_changed = _escape_decode(text)
        changed = changed or escape_changed

    def hex_sub(hex_match: re.Match[str]) -> str:
        nonlocal changed
        hex_text = (
            hex_match.group("hexstr")
            or hex_match.group("spaced")
            or hex_match.group("bare")
        )
        # Odd-length hex pads the final nibble with 0, as a PDF
        # hex string does; _decoded_hex_text applies that pad.
        decoded = _decoded_hex_text(hex_text)
        if decoded is None:
            return hex_match.group(0)
        changed = True
        return decoded

    text = _HEX_RUN_RE.sub(hex_sub, text)
    return text, changed


_MORSE_MAP = {
    ".-": "A", "-...": "B", "-.-.": "C", "-..": "D", ".": "E",
    "..-.": "F", "--.": "G", "....": "H", "..": "I",
    ".---": "J", "-.-": "K", ".-..": "L", "--": "M",
    "-.": "N", "---": "O", ".--.": "P", "--.-": "Q",
    ".-.": "R", "...": "S", "-": "T", "..-": "U",
    "...-": "V", ".--": "W", "-..-": "X", "-.--": "Y",
    "--..": "Z", "-----": "0", ".----": "1", "..---": "2",
    "...--": "3", "....-": "4", ".....": "5", "-....": "6",
    "--...": "7", "---..": "8", "----.": "9",
}


def _octal_binary_decode(text: str) -> tuple[str, bool]:
    """Bare octal / binary / Morse code lists, in place.

    A separate branch from decimal codes: a spaced octal list
    is also decimal-looking, and destructively applying one
    interpretation first would erase the other.
    """
    changed = False

    def octal_sub(match: re.Match[str]) -> str:
        nonlocal changed
        codes = [
            int(part, 8)
            for part in re.findall(r"[0-7]{2,3}", match.group(0))
        ]
        if len(codes) < 5 or any(
            code < 32 or code > 126 for code in codes
        ):
            return match.group(0)
        decoded = "".join(chr(code) for code in codes)
        if not any(ch.isalpha() for ch in decoded):
            return match.group(0)
        changed = True
        return decoded

    text = _OCTAL_CODES_RE.sub(octal_sub, text)

    def binary_sub(match: re.Match[str]) -> str:
        nonlocal changed
        codes = [
            int(part, 2)
            for part in re.findall(r"[01]{8}", match.group(0))
        ]
        if any(code < 32 or code > 126 for code in codes):
            return match.group(0)
        decoded = "".join(chr(code) for code in codes)
        if not any(ch.isalpha() for ch in decoded):
            return match.group(0)
        changed = True
        return decoded

    text = _BINARY_CODES_RE.sub(binary_sub, text)

    def morse_sub(match: re.Match[str]) -> str:
        nonlocal changed
        parts = re.findall(r"[.\-]{1,5}", match.group(0))
        if len(parts) < 5 or any(
            part not in _MORSE_MAP for part in parts
        ):
            return match.group(0)
        changed = True
        return "".join(_MORSE_MAP[part] for part in parts)

    text = _MORSE_RE.sub(morse_sub, text)
    return text, changed


_TOKEN_TRANSFORM_RE = re.compile(r"[A-Za-z0-9]{8,}")


def _token_transform(
    text: str, transform: Callable[[str], str]
) -> tuple[str, bool]:
    """ROT13 / reversed variants of token-like carriers.

    Only gated tokens transform (all-caps/digit tokens, or a
    run that is one mixed token), so ordinary prose does not
    sprout transformed variants on every haystack.
    """
    stripped = text.strip()
    whole_token = bool(
        _TOKEN_TRANSFORM_RE.fullmatch(stripped)
        and any(ch.isalpha() for ch in stripped)
    )
    changed = False

    def sub(match: re.Match[str]) -> str:
        nonlocal changed
        token = match.group(0)
        letters = [ch for ch in token if ch.isalpha()]
        gated = whole_token or (
            len(token) >= 10
            and any(ch.isdigit() for ch in token)
            and letters
            and sum(ch.isupper() for ch in letters)
            >= 0.7 * len(letters)
        )
        if gated and not whole_token and (
            len(set(token)) < 6
            or _is_pixel_triplet_run(token)
        ):
            # Pixel-byte runs (repeated triplets, few distinct
            # characters) are raster noise, not encoded tokens;
            # transforming them floods the variant cap. A
            # haystack that is exactly one token is not a raster
            # run, though: a triplet-spelled or low-distinct
            # reversed/ROT13 token carrier must still decode.
            gated = False
        if not gated:
            return token
        decoded = transform(token)
        if decoded != token:
            changed = True
        return decoded

    return _TOKEN_TRANSFORM_RE.sub(sub, text), changed


def _rot13_decode(text: str) -> tuple[str, bool]:
    import codecs

    return _token_transform(
        text, lambda token: codecs.encode(token, "rot_13")
    )


def _reversed_decode(text: str) -> tuple[str, bool]:
    return _token_transform(text, lambda token: token[::-1])


def _transform_printable_runs(
    text: str, transform: Callable[[str], tuple[str, bool]]
) -> str:
    parts: list[str] = []
    cursor = 0
    changed = False
    for match in _PRINTABLE_RUN_RE.finditer(text):
        run = match.group(0)
        if len(run) < 6:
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


_DECODE_TRANSFORMS = (
    _hex_escape_decode, _transport_decode, _decimal_decode,
    _octal_binary_decode, _rot13_decode, _reversed_decode,
)


def _padded_token_interiors(text: str) -> list[str]:
    """Interiors of repeat/letter-padded tokens in text.

    Decode salvage candidates only: a carrier padded at a
    token edge (XX<enc>YY, X<enc>Y) decodes only
    once the padding is stripped, but salvaging every
    fragment between double letters in ordinary text
    recursed the decoder into thousands of fragments and
    flooded the variant cap into truncation. Candidates
    therefore require padding at both token edges, or a
    repeat group at one edge of a digit-bearing token;
    each interior layer is a candidate because the carrier
    itself may start/end with a repeat group.
    """
    out: list[str] = []
    seen: set[str] = set()
    tokens = [text.strip()]
    tokens.extend(match.group(0) for match in re.finditer(r"\S+", text))
    for token in tokens:
        if len(token) < 14 or len(token) > 262_144:
            # A raster-scale run is not a padded encoded
            # token; copying its interiors and decoding them
            # flooded the variant cap into truncation on
            # clean raster streams.
            continue
        head_repeat = token[0] == token[1]
        tail_repeat = token[-1] == token[-2]
        # A single letter flank is not padding evidence for
        # decoding: every joined haystack token starting and
        # ending with a letter around a digit would sprout an
        # interior, whose decoded variants sprout theirs,
        # flooding the variant cap into truncation on clean
        # documents. Repeat padding (one repeat up) is the
        # decode-salvage shape; the PII salvage keeps the
        # letter-flanked card shape separately.
        one_sided = (head_repeat or tail_repeat) and any(
            ch.isdigit() for ch in token
        )
        if not (
            (head_repeat and tail_repeat) or one_sided
        ):
            continue
        start, end = 0, len(token)
        while end - start >= 12:
            changed = False
            head = _REPEAT_GROUP_RE.match(token, start, end)
            if head and len(head.group(0)) >= 2 and not (
                token[start].isdigit()
                and head.end() < end
                and not (
                    token[head.end()].isalpha()
                    or token[head.end()].isspace()
                )
            ):
                start = head.end()
                changed = True
            elif (
                token[start].isalpha()
                and token[start + 1].isdigit()
            ):
                start += 1
                changed = True
            tail_start = end - 1
            while (
                tail_start > start
                and token[tail_start - 1] == token[end - 1]
            ):
                tail_start -= 1
            if (
                end - tail_start >= 2 and tail_start > start
                and not (
                    token[end - 1].isdigit()
                    and not (
                        token[tail_start - 1].isalpha()
                        or token[tail_start - 1].isspace()
                    )
                )
            ):
                end = tail_start
                changed = True
            elif (
                token[end - 1].isalpha()
                and token[end - 2].isdigit()
            ):
                end -= 1
                changed = True
            if not changed:
                break
            interior = token[start:end]
            if not interior or interior in seen:
                continue
            # Encoded carriers are encoded-looking; a raster
            # UTF-16 variant token with repeat edges is not,
            # and decoding its interior layers flooded the
            # variant cap into truncation.
            encoded_chars = len(interior) - len(
                interior.translate(_ENCODED_DELETE_TABLE)
            )
            if encoded_chars < 0.85 * len(interior):
                continue
            if _is_pixel_triplet_run(interior):
                # Triplet byte sequences are raster pixels,
                # not padded encoded carriers.
                continue
            if any(
                ord(ch) < 33 or ord(ch) > 126
                for ch in interior
            ):
                # Encoded carriers are printable ASCII; a
                # UTF-16 raster variant interior is not.
                continue
            covered = sum(
                len(match.group(0))
                for match in _REPEAT_GROUP_RE.finditer(interior)
                if len(match.group(0)) >= 3
            )
            if covered > 0.6 * len(interior):
                continue
            seen.add(interior)
            out.append(interior)
    return out

def _decoded_large_run(
    run: str, deadline: Any = None
) -> tuple[list[str], bool]:
    """Decoded variants of one printable run over the large-text
    threshold, without recursing into the large-text branch.

    A single run longer than the threshold (a huge encoded blob
    or one very long text line) used to recurse until the
    interpreter stack gave out. Transforms apply to the run
    directly; a run over the hard cap is truncation, so the
    caller fails closed instead of trusting a partial decode.
    """
    if len(run) > (4 << 20):
        return [], True
    out: list[str] = []
    seen = {run}
    frontier = [run]
    truncated = False
    for _depth in range(8):
        next_frontier: list[str] = []
        for current in frontier:
            _check_deadline(deadline)
            for transform in _DECODE_TRANSFORMS:
                candidate, changed = transform(current)
                if changed and candidate not in seen:
                    seen.add(candidate)
                    out.append(candidate)
                    next_frontier.append(candidate)
                    if len(out) >= 8:
                        return out, True
        if not next_frontier:
            break
        frontier = next_frontier
    else:
        truncated = bool(frontier)
    return out, truncated


# Encoded carriers are ASCII; counting unicode alphanumerics
# as encoded-looking recursed the decoder into CJK/math
# pixel runs of raster streams.
_ENCODED_DELETE_TABLE = {
    ord(ch): None
    for ch in (
        "0123456789"
        "abcdefghijklmnopqrstuvwxyz"
        "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
        "+/=_%\\&#;:.,- \t"
    )
}


def _decoded_runs_status(
    text: str, deadline: Any = None,
) -> tuple[list[str], bool]:
    """In-place decoded variants of encoded runs in ``text``.

    Encoded forms are printable ASCII, so transforms run only
    inside printable runs (binary bytes around them are copied
    through untouched, and a stream with no plausible encoded
    run produces no variant at all). Decoder families --
    hex/octal, transport (base64/base32/85/58, percent/QP,
    entities, unicode escapes, separated hex, UTF-7, punycode,
    name escapes), decimal/U+ codes, octal/binary/Morse lists,
    ROT13/reversed tokens -- branch
    instead of applying destructively in sequence, because one
    run can be several encodings at once (spaced hex pairs are
    also decimal-looking numbers); each branch then iterates,
    so double encoding unwraps layer by layer. Variant count
    is capped, and hitting a cap (or the depth limit with work
    remaining) is reported as truncation: a capped variant set
    proves nothing about the runs that were not decoded, so
    callers fail closed (burn / residue) rather than trusting
    the partial set. Planting enough decoy encoded runs to
    exhaust the cap before the real carrier must not work.
    """
    if len(text) > 262_144:
        # Large binary haystack (raster/font bytes): whole-text
        # variants would copy megabytes per branch. An encoded
        # carrier is an encoded-looking printable run; decode
        # those runs alone and return them as haystacks. Plain
        # whole-byte needle search still runs over the original
        # stream variant.
        out: list[str] = []
        seen: set[str] = set()
        seen_candidates: set[str] = set()
        total = 0
        truncated = False
        for match in _PRINTABLE_RUN_RE.finditer(text):
            _check_deadline(deadline)
            if match.end() - match.start() < 12:
                continue
            run = match.group(0).strip()
            if len(run) < 12:
                continue
            # Salvage applies to any run, not only a
            # triplet-dominated one: repeat padding diluted
            # in other text (or short padding) around an
            # encoded carrier must not exempt it, and the
            # whole run alone decodes to padding-corrupted
            # variants. A dominated run contributes pieces
            # only (raster bytes are not carriers); any other
            # run contributes itself plus its pieces.
            if _is_pixel_triplet_run(run):
                # Decode candidates from a dominated run are
                # the between-group pieces only: interior
                # layers of a raster scanline run are glyph
                # edge byte sequences whose decodings flood
                # the variant cap into truncation. Padded
                # carriers in ordinary text decode via
                # _padded_token_interiors instead.
                pieces, pieces_truncated = (
                    _triplet_run_pieces_status(
                        run, 0, deadline, interiors=False
                    )
                )
                truncated = truncated or pieces_truncated
                candidates = [piece for _off, piece in pieces]
            else:
                candidates = [run]
                candidates.extend(_padded_token_interiors(run))
            for candidate in candidates:
                candidate = candidate.strip()
                if len(candidate) < 12:
                    continue
                if candidate != run and any(
                    ch.isspace() for ch in candidate
                ) and not any(
                    ch.isdigit() for ch in candidate
                ):
                    # Prose pieces between double letters are
                    # not decode candidates; a spaced encoded
                    # carrier (spaced hex) carries digits.
                    continue
                if candidate in seen_candidates:
                    continue
                seen_candidates.add(candidate)
                encoded_chars = len(candidate) - len(
                    candidate.translate(_ENCODED_DELETE_TABLE)
                )
                if encoded_chars < 0.85 * len(candidate):
                    continue
                if len(candidate) > 262_144:
                    variants, run_truncated = (
                        _decoded_large_run(candidate, deadline)
                    )
                else:
                    variants, run_truncated = (
                        _decoded_runs_status(candidate, deadline)
                    )
                truncated = truncated or run_truncated
                for variant in variants:
                    if variant not in seen:
                        seen.add(variant)
                        out.append(variant)
                        total += len(variant)
                        if len(out) >= 256 or total > (4 << 20):
                            return out, True
        return out, truncated
    out: list[str] = []
    seen = {text}
    frontier = [text]
    max_variants = 32 if len(text) <= 65_536 else 8
    truncated = False
    _check_deadline(deadline)
    # Repeat-padded encoded carriers: transforms over the
    # whole text decode the padding into the carrier and miss
    # it, at any padding length. Padded-token interiors
    # decode on their own.
    for piece in _padded_token_interiors(text):
        piece = piece.strip()
        if len(piece) < 12 or piece in seen:
            continue
        if any(ch.isspace() for ch in piece) and not any(
            ch.isdigit() for ch in piece
        ):
            continue
        encoded_chars = len(piece) - len(
            piece.translate(_ENCODED_DELETE_TABLE)
        )
        if encoded_chars < 0.85 * len(piece):
            continue
        seen.add(piece)
        variants, piece_truncated = _decoded_runs_status(
            piece, deadline
        )
        truncated = truncated or piece_truncated
        for variant in variants:
            if variant not in seen:
                seen.add(variant)
                out.append(variant)
                if len(out) >= max_variants:
                    return out, True
    for _depth in range(8):
        next_frontier: list[str] = []
        for current in frontier:
            _check_deadline(deadline)
            for transform in _DECODE_TRANSFORMS:
                candidate = _transform_printable_runs(
                    current, transform
                )
                if candidate != current and candidate not in seen:
                    seen.add(candidate)
                    out.append(candidate)
                    next_frontier.append(candidate)
                    if len(out) >= max_variants:
                        return out, True
        if not next_frontier:
            break
        frontier = next_frontier
    else:
        truncated = bool(frontier)
    return out, truncated


def _decoded_runs_from_text(
    text: str, deadline: Any = None
) -> list[str]:
    return _decoded_runs_status(text, deadline)[0]


def decoded_run_texts(raw: bytes) -> list[str]:
    """Decoded hex/octal-run variants of raw bytes (latin-1 base)."""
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
    """Every haystack form of one stream's whole decoded bytes.

    Plain decodings (UTF-8 / UTF-16 / byte-preserving latin-1)
    plus hex/octal-run-decoded variants of each, so detectors and
    needle search run over binary stream bytes whole and encoded
    forms compose with case/whole-word semantics. Truncation
    (a decoded-variant cap was hit) is reported so callers can
    fail closed instead of trusting a partial variant set.
    """
    out: list[str] = []
    seen: set[str] = set()
    truncated = False
    variants = decode_variants(raw)
    for variant in variants:
        if variant and variant not in seen:
            seen.add(variant)
            out.append(variant)
    # Encoded runs are ASCII: decode them from the byte-preserving
    # latin-1 form (and a UTF-16 form when present, where the run
    # bytes are null-interleaved), not from every decoding.
    bases = [raw.decode("latin-1", "ignore")]
    for variant in variants:
        if variant not in bases and "\x00" not in variant:
            # A UTF-16 decoding differs from both UTF-8 and
            # latin-1; identify it by re-decoding is overkill --
            # any variant that is not a prefix-form of the others
            # still gets run decoding when it is much shorter
            # than the byte length (UTF-16 halves it).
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


_REPEAT_GROUP_RE = re.compile(r"(.)\1+", re.DOTALL)


def _is_pixel_triplet_run(run: str) -> bool:
    """Grayscale-RGB pixel bytes: same-char triplets dominate.

    A digit run like ``000000000000222`` in a raster stream is
    dark-gray pixels, not a bank account. Real text does not
    consist of same-char triplets; anti-aliased raster runs
    are triplet-dominated with occasional off-triplet
    characters, so dominance (not exact alignment) is the
    test -- exact alignment let those runs join into
    multi-megabyte detector haystacks that blew the regex
    time budget once the plausible set grew. Short runs are
    exempt: a real grouped card number is triplet-heavy.
    """
    if len(run) < 6:
        return False
    if len(run) % 3 == 0 and all(
        run[i] == run[i + 1] == run[i + 2]
        for i in range(0, len(run), 3)
    ):
        return True
    if len(run) < 24:
        return False
    covered = sum(
        len(match.group(0))
        for match in _REPEAT_GROUP_RE.finditer(run)
        if len(match.group(0)) >= 3
    )
    return covered > 0.6 * len(run)


def _triplet_run_pieces_status(
    run: str, base_offset: int = 0,
    deadline: Any = None, interiors: bool = True,
) -> tuple[list[tuple[int, str]], bool]:
    """Text pieces salvaged from a repeat-padded run.

    Dominance alone must not drop the whole run, and salvage
    must not wait for dominance either: padding a secret with
    repeated characters (XXSECRETYY, even one repeat on
    each side) defeats detector word boundaries in the whole
    run whether or not the padding dominates it, and diluting
    the padding in public text defeated the old
    triplet-dominated-only salvage. Every run therefore
    contributes the pieces between repeat groups of two or
    more (threshold: one repeat) and every edge-stripped
    interior layer, beside -- never instead of -- the whole
    run for non-dominated runs. A pure triplet run salvages
    nothing: a digit span indistinguishable from grayscale
    pixels remains a documented residual, covered by needle
    byte search; a triplet-spelled interior delimited by
    padding in a non-dominated run is text, not pixels, and
    is salvaged.

    Caps fail closed where they can hide a padded value: a
    triplet-dominated run over the 64k salvage cap, or
    salvaged material over the piece/total budgets, reports
    truncation instead of silently salvaging nothing/partial.
    Budgets scale with the run for ordinary text (pieces
    between double letters are O(run) and must not make a
    large text run unscannable); the edge-strip layer budget
    is what bounds alternating padding layers.
    """
    _check_deadline(deadline)
    dominated_run = _is_pixel_triplet_run(run.strip())
    if dominated_run and len(run) > 65536:
        return [], True
    groups = [
        (match.start(), match.end())
        for match in _REPEAT_GROUP_RE.finditer(run)
        if len(match.group(0)) >= 2
    ]
    if not groups:
        # One padding character on each side (X<card>Y):
        # no repeat group exists to split on, but a letter
        # flank defeats the detector boundary exactly as a
        # repeat does. Salvage the interior only for the
        # letter-flanked digit-bearing shape, so ordinary
        # words do not sprout interiors.
        stripped = run.strip()
        lead = len(run) - len(run.lstrip())
        if (
            len(stripped) >= 6
            and stripped[0].isalpha()
            and stripped[-1].isalpha()
            and any(ch.isdigit() for ch in stripped[1:-1])
            and not any(ch.isspace() for ch in stripped)
        ):
            return [(base_offset + lead + 1, stripped[1:-1])], False
        # A letter-flanked token diluted in public text has
        # no repeat group anywhere in the run; token salvage
        # still applies.
        token_pieces: list[tuple[int, str]] = []
        token_truncated = False
        if any(ch.isspace() for ch in run):
            for token_match in re.finditer(r"\S+", run):
                token = token_match.group(0)
                if len(token) < 6 or len(token) >= len(run):
                    continue
                if not (
                    token[0] == token[1]
                    or token[-1] == token[-2]
                    or (
                        token[0].isalpha()
                        and token[-1].isalpha()
                        and any(
                            ch.isdigit()
                            for ch in token[1:-1]
                        )
                    )
                ):
                    continue
                pieces, truncated = _triplet_run_pieces_status(
                    token, base_offset + token_match.start(),
                    deadline, interiors,
                )
                token_truncated = token_truncated or truncated
                token_pieces.extend(pieces)
        return token_pieces, token_truncated
    pieces: list[tuple[int, str]] = []
    seen: set[tuple[int, str]] = set()
    total_piece_chars = 0
    truncated = False
    piece_budget = max(262144, 2 * len(run))
    count_budget = max(4096, len(run) // 2)

    def add_piece(offset: int, piece: str) -> None:
        nonlocal total_piece_chars, truncated
        if truncated:
            return
        if (
            len(piece) < 4
            or not any(ch.isalnum() for ch in piece)
            or len(set(piece.strip())) <= 1
        ):
            return
        key = (offset, piece)
        if key in seen:
            return
        seen.add(key)
        pieces.append((base_offset + offset, piece))
        total_piece_chars += len(piece)
        if (
            len(pieces) > count_budget
            or total_piece_chars > piece_budget
        ):
            truncated = True

    # Pieces between consecutive repeat groups only for a
    # triplet-dominated run: in ordinary text those pieces
    # are fragments between double letters, and adding them
    # as detector/decode haystacks floods variant caps with
    # ROT13/reversed fragments until truncation fails the
    # whole proof. Padding in ordinary text is at a token
    # edge, where the interiors below isolate it.
    if dominated_run:
        # Between-group pieces split on triplet groups, as
        # before: splitting raster scanlines on every double
        # byte floods decode candidates.
        cursor = 0
        for group_start, group_end in (
            group for group in groups
            if group[1] - group[0] >= 3
        ):
            add_piece(cursor, run[cursor:group_start])
            if truncated:
                break
            cursor = group_end
        if not truncated:
            add_piece(cursor, run[cursor:])
    # Edge-stripped interiors, one per padding layer: repeat
    # groups at either edge strip iteratively (alternating
    # layers past any fixed layer cap), recording each
    # interior because the value itself may start/end with a
    # repeat group the next layer would eat (XXAAABBBCCCYY
    # and a card ending in 1111). Whitespace at the edges
    # is trimmed between layers.
    start = 0
    end = len(run)
    while start < end and run[start].isspace():
        start += 1
    while end > start and run[end - 1].isspace():
        end -= 1
    interior_budget = max(262144, 4 * len(run))
    interior_chars = 0
    while interiors and start < end and not truncated:
        changed = False
        head = _REPEAT_GROUP_RE.match(run, start, end)
        if head and len(head.group(0)) >= 2 and not (
            run[start].isdigit()
            and head.end() < end
            and not (
                run[head.end()].isalpha()
                or run[head.end()].isspace()
            )
        ):
            # A digit repeat group adjoining digits is part
            # of the number, not padding: stripping it
            # manufactures a detector boundary inside a
            # longer numeric token (612.0000792.0000 read as
            # a phone number).
            start = head.end()
            changed = True
        elif (
            end - start >= 6
            and run[start].isalpha()
            and run[start + 1].isdigit()
        ):
            # One padding letter (X<card>Y): no repeat group
            # on this edge, but the flank defeats the
            # detector boundary the same way.
            start += 1
            changed = True
        tail_start = end - 1
        while (
            tail_start > start
            and run[tail_start - 1] == run[end - 1]
        ):
            tail_start -= 1
        if (
            end - tail_start >= 2 and tail_start > start
            and not (
                run[end - 1].isdigit()
                and not (
                    run[tail_start - 1].isalpha()
                    or run[tail_start - 1].isspace()
                )
            )
        ):
            end = tail_start
            changed = True
        elif (
            end - start >= 6
            and run[end - 1].isalpha()
            and run[end - 2].isdigit()
        ):
            end -= 1
            changed = True
        while start < end and run[start].isspace():
            start += 1
        while end > start and run[end - 1].isspace():
            end -= 1
        if not changed:
            break
        interior = run[start:end]
        interior_chars += len(interior)
        if interior_chars > interior_budget:
            truncated = True
            break
        if dominated_run and _is_pixel_triplet_run(interior):
            continue
        add_piece(start, interior)
    # Token-level salvage: padding diluted in public text
    # (public XX<card>YY public) is internal to the run,
    # so run-edge stripping never reaches it and the pieces
    # between consecutive repeat groups shred a value that
    # contains its own repeat group. Each whitespace token
    # salvages on its own; tokens are strictly shorter than
    # a run containing spaces, so recursion terminates.
    if not truncated and any(ch.isspace() for ch in run):
        for token_match in re.finditer(r"\S+", run):
            token = token_match.group(0)
            if len(token) < 6 or len(token) >= len(run):
                continue
            if not (
                token[0] == token[1]
                or token[-1] == token[-2]
                or (
                    token[0].isalpha()
                    and token[-1].isalpha()
                    and any(
                        ch.isdigit() for ch in token[1:-1]
                    )
                )
            ):
                continue
            token_pieces, token_truncated = (
                _triplet_run_pieces_status(
                    token, base_offset + token_match.start(),
                    deadline, interiors,
                )
            )
            truncated = truncated or token_truncated
            for offset, piece in token_pieces:
                # add_piece offsets are run-relative; token
                # pieces already carry the absolute offset.
                add_piece(offset - base_offset, piece)
                if truncated:
                    break
            if truncated:
                break
    return pieces, truncated

def _triplet_run_pieces(
    run: str, base_offset: int = 0, deadline: Any = None
) -> list[tuple[int, str]]:
    return _triplet_run_pieces_status(
        run, base_offset, deadline
    )[0]


def _is_mark(ch: str) -> bool:
    return bool(
        unicodedata.combining(ch)
        or unicodedata.category(ch).startswith("M")
        or ch in ("\u200c", "\u200d")
    )


def plausible_text_runs_status(
    text: str, deadline: Any = None,
) -> tuple[list[tuple[int, str]], bool]:
    """(offset, run) printable runs that plausibly are text.

    Detector haystacks from binary bytes are built from these:
    a regex/PII match inside binary data is printable text, and
    pixel-byte digit runs must not read as PII. Needle search
    still runs over the whole binary bytes. Runs expand over
    adjacent combining marks and merge across mark-only gaps,
    so a composed value (``cafe`` + combining acute +
    ``secret``) is one run whose NFKC form composes, instead
    of two runs the detector join separates. A
    triplet-dominated run contributes its salvaged text
    pieces (see _triplet_run_pieces), not nothing; any other
    run contributes itself plus its salvaged pieces, because
    repeat padding diluted in public text defeats detector
    boundaries without dominating the run. The second
    return value is truncation: a salvage/expansion cap cut
    the run set short, so callers fail closed instead of
    trusting a partial detector haystack.
    """
    truncated = False
    spans: list[list[int]] = []
    _check_deadline(deadline)
    for match in _PRINTABLE_RUN_RE.finditer(text):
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
    for start, end in spans:
        _check_deadline(deadline)
        run = text[start:end]
        if not any(ch.isalnum() for ch in run):
            continue
        if _is_pixel_triplet_run(run.strip()):
            pieces, pieces_truncated = (
                _triplet_run_pieces_status(run, start, deadline)
            )
            truncated = truncated or pieces_truncated
            out.extend(pieces)
            continue
        if len(set(run.strip())) == 1:
            continue
        out.append((start, run))
        pieces, pieces_truncated = _triplet_run_pieces_status(
            run, start, deadline
        )
        truncated = truncated or pieces_truncated
        out.extend(
            piece for piece in pieces if piece[1] != run
        )
    return out, truncated


def plausible_text_runs(
    text: str, deadline: Any = None
) -> list[tuple[int, str]]:
    return plausible_text_runs_status(text, deadline)[0]


def _is_text_like(text: str) -> bool:
    if not text:
        return False
    if len(text) > 131072:
        # Sample start/middle/end: translating a raster-scale
        # variant whole cost ~1 s, and the verdict only picks
        # whole-text vs plausible-runs detector haystacks --
        # a value in an unsampled region is still a plausible
        # run, and a text-like verdict on a binary stream only
        # scans more, never less.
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
    """Detector forms of one stream's whole binary bytes.

    Text-like decodings are searched whole; binary decodings
    contribute their plausible text runs joined (a detector
    match in binary data is printable text; pixel/font byte
    digit runs are not PII/regex residue). Encoded forms are
    included via the decoded-run variants. A text-like
    decoding also contributes its salvaged plausible runs
    when filtering actually removed material: repeat-group
    padding around a card (``XXXX...4111...YYYY``) is
    text-like whole, where the padding defeats the detector
    boundary, but the salvaged interior run is the card
    standalone.
    """
    out: list[str] = []
    seen: set[str] = set()
    truncated = False
    for variant in (
        variants if variants is not None
        else _stream_haystacks_status(raw, deadline)[0]
    ):
        _check_deadline(deadline)
        texts: list[str] = []
        if _is_text_like(variant):
            texts.append(variant)
            # Salvaged plausible runs beside the whole text:
            # repeat-group padding defeats detector boundaries
            # in the whole form. Over the salvage cap the runs
            # are skipped only when no repeat-group padding is
            # present to defeat a boundary; padding past the
            # cap is truncation (fail closed), not a silent
            # partial haystack.
            if len(variant) <= (4 << 20):
                runs, runs_truncated = (
                    plausible_text_runs_status(variant, deadline)
                )
                truncated = truncated or runs_truncated
                # Salvaged pieces ride beside the whole text
                # whenever salvage produced anything beyond
                # the whole runs themselves: repeat padding
                # at any length (one repeat up) defeats
                # detector boundaries in the whole form, and
                # diluted padding leaves the salvaged size
                # near the variant length, so a size-ratio
                # gate dropped exactly those pieces.
                if len(runs) > 1 or (
                    runs and runs[0][1] != variant
                ):
                    texts.append(
                        "\n\x00\n".join(
                            run for _off, run in runs
                        )
                    )
            elif re.search(r"(.)\1{1,}", variant, re.DOTALL):
                truncated = True
        else:
            runs, runs_truncated = plausible_text_runs_status(
                variant, deadline
            )
            truncated = truncated or runs_truncated
            if not runs:
                continue
            texts.append(
                "\n\x00\n".join(run for _off, run in runs)
            )
        for text in texts:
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
) -> dict[str, list[str]] | None:
    """Haystacks for one stream object, whole; None = truncation.

    Returns ``{"needle": [...], "detector": [...]}``: needle
    search over the whole binary bytes, detectors over text-like
    decodings whole and plausible text runs of binary decodings.
    None (unreadable, or over the per-stream cap) means the
    stream could not be scanned whole: callers fail closed
    (verification residue / burn the copied page) rather than
    trusting a head-truncated scan.
    """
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
        # A decoded-variant cap cut the encoded-run scan short:
        # unscannable whole, same as an over-cap stream.
        return None
    detector_haystacks: list[str] = []
    if need_detector:
        detector_haystacks, detector_truncated = (
            stream_detector_haystacks_status(
                raw, needle_haystacks, deadline
            )
        )
        if detector_truncated:
            # A triplet-salvage cap cut the detector haystack
            # short (padded value past the cap): unscannable
            # whole, fail closed like any other truncation.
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


# Inline marked-content tags and content operators are allowlisted
# too: an inline property dict is not governed by the copied-graph
# dict allowlist (it lives inside stream bytes), so
# /Span << /Custom (SECRET) >> BDC copied with the page, and an
# inline image dict (BI ... ID) was not walked at all. A custom
# tag, an unknown operator, a non-property-list inline dict, or
# an inline image dict with unknown keys / wrong-typed values is
# a carrier: the page promotes to raster.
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
                     allow_dict: bool = False) -> None:
    """Collect string/name operands recursively from one operand.

    Name operands and inline-dict keys are collected as haystack
    texts too (a token can hide as /SECRET or split across name
    operands), not just as resource-reference names.
    """
    import pikepdf

    if depth > 32:
        carrier[0] = True
        return
    if isinstance(obj, pikepdf.String):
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
        if name_texts is not None:
            text = scalar_text(obj)
            if text:
                name_texts.append(text)
    elif isinstance(obj, pikepdf.Dictionary):
        if not allow_dict:
            # A dictionary operand anywhere but a validated
            # BDC/DP property list is an ungoverned carrier.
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
                depth + 1,
            )
    elif isinstance(obj, pikepdf.Array):
        for value in obj:
            _operand_strings(
                value, out, names, carrier, name_texts,
                depth + 1,
            )


def content_stream_info(
    stream: Any, deadline: Any = None
) -> dict[str, Any]:
    """Parse one content stream: names, string operands, carriers.

    ``names`` is every Name operand (resource references included,
    over-approximate on purpose). ``texts`` is each string operand
    decoded (hex/octal literal forms are decoded by pikepdf's
    parser) plus the operands joined with and without spaces, so
    a token split across TJ strings is one haystack. ``carrier``
    is True when inline marked content carries ActualText/Alt/E/
    OC or another forbidden key, an inline property dict is not
    exactly the property-list allowlist, a marked-content tag or
    content operator is not standard, an inline image dict has
    unknown keys or wrong-typed values, or an /OC BDC/DP
    operator runs: such a page cannot be copied safely.
    ``parse_failed`` means the stream could not be parsed at
    all (also not copyable). ``truncated`` means a cap cut the
    operand scan short; callers fail closed on it.
    """
    import pikepdf

    info: dict[str, Any] = {
        "names": set(), "texts": [], "strings": [],
        "name_texts": [], "carrier": False, "parse_failed": False,
        "truncated": False,
        # Operator-attributed resource references, per category:
        # pruning/survival is category-scoped, so a /F1 selected
        # with Tf must not keep an unreferenced XObject /F1 (its
        # pixels would copy unscanned) alive.
        "names_by_category": {
            category: set() for category in (
                "Font", "XObject", "ExtGState", "ColorSpace",
                "Pattern", "Shading", "Properties",
            )
        },
    }
    _check_deadline(deadline)
    try:
        instructions = pikepdf.parse_content_stream(stream)
    except Exception:
        info["parse_failed"] = True
        info["carrier"] = True
        return info
    strings: list[str] = []
    name_texts: list[str] = []
    carrier = [False]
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
        by_category = info["names_by_category"]

        def _ref(category: str, value: Any) -> None:
            if _is_name(value):
                by_category[category].add(str(value))

        if operand_list:
            if op == "Tf":
                _ref("Font", operand_list[0])
            elif op == "Do":
                _ref("XObject", operand_list[0])
            elif op == "gs":
                _ref("ExtGState", operand_list[0])
            elif op in ("cs", "CS"):
                # Name or array form: [/Indexed /Cs1 ...],
                # [/Pattern /Cs1], [/Separation /N /Cs1 t]
                # all reference the base ColorSpace entry;
                # built-in names reference nothing.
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
                # Includes /OC (optional content) and custom
                # tags whose RoleMap does not survive the rebuild.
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
        for operand in operand_list:
            if type(operand).__name__ == "PdfInlineImage":
                if not _inline_image_ok(operand):
                    carrier[0] = True
                image_obj = getattr(operand, "obj", None)
                if image_obj is not None:
                    # Collect dict keys/values as haystacks
                    # without re-flagging the validated dict
                    # (including its DecodeParms dict) as an
                    # ungoverned dictionary operand.
                    # Only the inline dict own /CS (or
                    # /ColorSpace) attributes a ColorSpace
                    # reference, in name or array form
                    # ([/Indexed /Cs1 ...] included); a /CS
                    # key nested in DecodeParms is not a
                    # colour-space reference and must not keep
                    # a same-named entry alive.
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
                            )
                continue
            _operand_strings(
                operand, strings, info["names"], carrier,
                name_texts,
                allow_dict=operand is validated_dict,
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
        if _depth < 2:
            variants, variants_truncated = _decoded_runs_status(
                text, deadline
            )
            if variants_truncated:
                truncated = True
                text_truncated = True
            for variant in variants:
                add_text(variant, detector, _depth + 1)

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
                if content_context or subtype in (
                    "/Form", "/Pattern",
                ) or obj_type == "/Pattern":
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
                    if og == (0, 0) or og not in seen_stream_ogs:
                        if og != (0, 0):
                            seen_stream_ogs.add(og)
                        raw_stream_objs.append(obj)
                    subtype = str(obj.get("/Subtype", ""))
                    obj_type = str(obj.get("/Type", ""))
                    content_like = is_content or subtype in (
                        "/Form", "/Pattern",
                    ) or obj_type == "/Pattern"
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
                    if is_content or subtype in (
                        "/Form", "/Pattern",
                    ) or obj_type == "/Pattern":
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


def object_inventory(
    data: bytes, deadline: Any = None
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
                    is_content or subtype in ("/Form", "/Pattern")
                    or obj_type == "/Pattern"
                ):
                    info = content_stream_info(obj, deadline)
                    if (
                        info["carrier"] or info["parse_failed"]
                        or info.get("truncated")
                    ):
                        counts["body_text"] += 1
                for key, value in obj.items():
                    key = str(key)
                    # Name-table entry names are arbitrary names,
                    # not hidden-channel keys: a font named /E
                    # inside /Resources/Font is not expansion text.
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
                        not _NAME_VALUE_RE.match(
                            key[1:]
                            if key.startswith("/") else key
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
    n = 0
    sum_b = sum_a = sum_bb = sum_aa = sum_ba = 0.0
    for i in range(w * h):
        if masked[i]:
            continue
        bv = float(b_px[i])
        av = float(a_px[i])
        n += 1
        sum_b += bv
        sum_a += av
        sum_bb += bv * bv
        sum_aa += av * av
        sum_ba += bv * av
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
    inventory = object_inventory(data, deadline)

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
    with pikepdf.open(io.BytesIO(data)) as pdf:
        # Every indirect object is a start node: orphan objects
        # are needle/detector haystacks, not just raw bytes.
        graph = extract_graph_texts(
            graph_start_nodes(pdf), deadline
        )
        need_detector = bool(regex_finders) or pii_detector is not None
        for stream in graph["raw_stream_objs"]:
            _check_deadline(deadline)
            haystacks = raw_stream_haystacks(
                stream, need_detector=need_detector,
                deadline=deadline,
            )
            if haystacks is None:
                raw_residue += 1
                continue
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
    decompressed_texts, decompressed_truncated = (
        decoded_run_texts_status(decompressed, deadline)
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
            compact_chars = [
                re.escape(ch.encode("utf-8", "ignore"))
                for ch in variant if not ch.isspace()
            ]
            if compact_chars:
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
