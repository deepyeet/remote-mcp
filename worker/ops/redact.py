"""document_redact op (U3.3): preview-first fresh-PDF rebuild.

Invariants (plan v3 B-08):

- Never black-box overlay, never edit in place. The output is a
  brand-new ``pikepdf.Pdf.new()``: no Info/XMP, Outlines,
  Attachments/AF, AcroForm, OCProperties, Thumb, JavaScript,
  OpenAction, or incremental history is copied, by construction.
- Affected pages are rasterized (pypdfium2 at ``dpi``), burned
  with uniform black regions expanded by at least 3 pt, and
  embedded as lossless Flate RGB image XObjects. Optional
  post-burn OCR (``re_ocr``, default true) runs ONLY on the burned
  raster and grafts an invisible text layer; OCR of the original
  never happens. ``re_ocr`` with affected pages and no verified
  RapidOCR models fails closed ``model_missing``.
- Unaffected pages (``scope=affected_pages``) are foreign-copied
  into the fresh document and deep-cleaned: unreferenced resource
  entries (every category, nested forms included) are pruned, and
  PieceInfo/Metadata/OPI/ActualText/Alt/E/AA/AF/Annots/Thumb and
  the other hidden-channel keys are stripped anywhere in the
  copied page graph, not just at page level. A page carrying
  optional content anywhere in its surviving graph, or inline
  marked-content ActualText/Alt/E/OC in a surviving content
  stream, is promoted to affected (rasterized): OC visibility
  cannot survive OCProperties removal, and inline property dicts
  cannot be stripped without rewriting content. A page whose
  surviving copied graph still contains a target match that page
  text location could not localize (hidden form text, a custom
  string, image-stream bytes) is burned whole rather than copied.
  ``scope=all_pages`` rasterizes every page.
- Target location searches visible AND hidden page text
  (whitespace-collapsed and dehyphenated forms included, mapped
  back to character boxes) and ALWAYS searches the whole
  document graph -- string values, content string operands with
  hex/octal decoding, and stream bytes in UTF-8/UTF-16BE/UTF-16LE
  -- for every text/regex/pii target, collecting every matched
  string as a verification needle, not just the first match of an
  otherwise-unmatched target. A text/regex target that matches
  nothing anywhere and a field target naming an unknown field
  fail closed (``validation_failed`` / ``form_field_unknown``):
  a typo must not silently publish. PII targets with no detector
  hits are a successful no-op for that target. A ``pages``
  restriction does not license residue elsewhere: the
  verification battery is global, so a match outside the
  restricted pages fails ``redaction_residue`` (remove the
  restriction to redact it).
- Preview-then-apply: ``preview`` produces the burned rebuild
  (plus a trailing PDF comment marking it ephemeral, so its
  artifact id can never collide with the apply output's
  derivative grant -- docstore refuses ephemeral->derivative
  re-grants of identical bytes) as an ``ephemeral_sensitive``
  artifact (1 h TTL) plus the canonical
  ``preview_binding_hash`` binding source, scope,
  dpi, re_ocr, and normalized targets. ``apply`` requires the
  preview id + hash unless ``explicit_bboxes_only`` with all-bbox
  targets; the Go handler additionally verifies the stored
  binding by preview id and hard-deletes the preview after a
  successful apply. This op recomputes the binding hash from the
  apply args and refuses a mismatch.
- Verification (worker/engines/redact_verify.py) runs before any
  file is produced: pypdfium2 + pdftotext extraction, raw and
  qdf-decompressed byte search (UTF-8/UTF-16BE/UTF-16LE, hex and
  octal forms, split halves), casefold / whitespace-collapsed /
  dehyphenated needle search and regex/PII detector re-run over
  extracted text plus graph strings, content operands, and
  text-like streams, clean object inventory (hidden-channel keys
  anywhere, inline marked content included), uniform mask,
  outside-mask SSIM >= 0.995. Any residue fails closed
  ``redaction_residue`` with counts only -- matched strings are
  never logged or returned.
- Signed/DocMDP documents refuse ``signed_form_protected`` (the
  frozen schema has no allow-invalidate parameter); XFA refuses
  ``xfa_form``. Encrypted input opened via ``password_ref``
  produces an unencrypted fresh rebuild (no encryption contract
  in the schema); passwords come only from ``ctx.secrets``.
- Synthetic fixtures only in tests; private documents stay
  inside the rootless worker per the U2.7 gate.
"""

from __future__ import annotations

import hashlib
import importlib.util
import io
import math
import os
import re
import sys
from pathlib import Path
from typing import Any

OP_SPEC = {"tool": "document_redact", "slot": "heavy"}

_HERE = Path(__file__).resolve().parent
_WORKER = _HERE.parent

MAX_PAGES = 2000
MAX_PIXELS_PER_PAGE = 120_000_000
MAX_REGIONS = 100_000
# Hidden-channel keys stripped anywhere in a copied page graph.
_STRIP_KEYS = {
    "/PieceInfo", "/Metadata", "/OPI", "/ActualText", "/Alt", "/E",
    "/AA", "/AF", "/Annots", "/Thumb", "/StructParents",
    "/StructParent", "/StructTreeRoot", "/MarkInfo",
    "/CreationDate", "/ModDate", "/OpenAction", "/JavaScript",
    "/JS", "/EmbeddedFiles", "/AcroForm", "/Outlines", "/Names",
    "/Collection", "/Perms", "/SpiderInfo", "/Legal", "/VP",
    "/SeparationInfo", "/PresSteps", "/Trans", "/Dur",
    "/TemplateInstantiated",
}
_PAGE_STRIP_KEYS = _STRIP_KEYS | {"/Tabs"}
# Optional-content carriers: stripping /OC would change visibility,
# so a surviving carrier promotes its page to raster instead.
_CARRIER_KEYS = {"/OC", "/OCProperties", "/OCGs", "/VE"}
_RESOURCE_CATEGORIES = (
    "Font", "XObject", "ExtGState", "ColorSpace", "Pattern",
    "Shading", "Properties",
)
_NO_FOLLOW_KEYS = {"/Parent", "/P", "/Pg"}
_MAX_WALK_STEPS = 500_000
_MAX_GRAPH_TEXT_CHARS = 16 << 20
_MAX_RAW_STREAM_BYTES = 128 << 20
PII_SCHEMA_CATEGORIES = (
    "card_number", "ssn", "phone", "email", "bank_account",
    "my_number", "passport", "address", "dob", "all",
)
_TARGET_KEYS = {
    "text": {"kind", "query", "case_sensitive", "whole_word",
             "pages", "expand_pt"},
    "regex": {"kind", "pattern", "case_sensitive", "pages",
              "expand_pt"},
    "pii": {"kind", "categories", "pages", "expand_pt"},
    "bbox": {"kind", "page", "rect", "expand_pt"},
    "field": {"kind", "field_names", "pages", "expand_pt"},
}
_ARG_KEYS = {
    "source", "mode", "targets", "preview_artifact_id",
    "preview_binding_hash", "explicit_bboxes_only", "scope",
    "dpi", "re_ocr", "password_ref", "idempotency_key",
    "wait_ms", "_ack",
}
_ARTIFACT_RE = re.compile(r"\Asha256:[0-9a-f]{64}\Z")
_JOB_RE = re.compile(r"\Ajob_[A-Za-z0-9_-]{8,64}\Z")


def _load(cache_key: str, path: Path) -> Any:
    cached = sys.modules.get(cache_key)
    if cached is not None and Path(
        getattr(cached, "__file__", "")
    ).resolve() == path.resolve():
        return cached
    spec = importlib.util.spec_from_file_location(cache_key, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"module {path.name} cannot be loaded")
    module = importlib.util.module_from_spec(spec)
    sys.modules[cache_key] = module
    spec.loader.exec_module(module)
    return module


def _core() -> Any:
    return _load("u22_read_core", _HERE / "inspect.py")


def _find() -> Any:
    return _load("u33_find_core", _HERE / "find.py")


def _proto() -> Any:
    return _load("u33_worker_proto", _WORKER / "proto.py")


def _verify_engine() -> Any:
    return _load(
        "u33_redact_verify", _WORKER / "engines" / "redact_verify.py"
    )


def _op_error(code: str, message: str, hint: str | None = None):
    try:
        from worker.supervisor import OpError
    except Exception:
        try:
            from supervisor import OpError  # type: ignore
        except Exception:
            class OpError(Exception):  # type: ignore
                def __init__(self, error_code, message, hint=None):
                    super().__init__(message)
                    self.error_code = error_code
                    self.message = message
                    self.hint = hint
    return OpError(code, message, hint=hint)


def _fail(code: str, message: str, hint: str | None = None):
    raise _op_error(code, message, hint)


def _job_id(ctx: Any) -> str:
    name = Path(ctx.staging_dir).parent.name
    if _JOB_RE.match(name):
        return name
    _fail("worker_crashed", "job id unavailable from staging layout")


# --- argument validation ----------------------------------------------


def _validate_targets(raw: Any) -> list[dict[str, Any]]:
    if not isinstance(raw, list) or not (1 <= len(raw) <= 200):
        _fail("validation_failed", "targets must be a list of 1..200")
    targets: list[dict[str, Any]] = []
    for index, target in enumerate(raw):
        if not isinstance(target, dict):
            _fail("validation_failed", f"targets[{index}] must be object")
        kind = target.get("kind")
        if kind not in _TARGET_KEYS:
            _fail(
                "validation_failed",
                f"targets[{index}].kind must be "
                "text|regex|pii|bbox|field",
            )
        unknown = sorted(set(target) - _TARGET_KEYS[kind])
        if unknown:
            _fail(
                "validation_failed",
                f"targets[{index}] does not accept: {', '.join(unknown)}",
            )
        expand = target.get("expand_pt", 3)
        if (
            isinstance(expand, bool)
            or not isinstance(expand, (int, float))
            or not math.isfinite(float(expand))
            or not (0 <= float(expand) <= 36)
        ):
            _fail(
                "validation_failed",
                f"targets[{index}].expand_pt must be number 0..36",
            )
        if kind == "text":
            query = target.get("query")
            if not isinstance(query, str) or not (1 <= len(query) <= 256):
                _fail(
                    "validation_failed",
                    f"targets[{index}].query must be 1..256 chars",
                )
            for key in ("case_sensitive", "whole_word"):
                if key in target and not isinstance(target[key], bool):
                    _fail(
                        "validation_failed",
                        f"targets[{index}].{key} must be boolean",
                    )
        elif kind == "regex":
            pattern = target.get("pattern")
            if not isinstance(pattern, str) or not (
                1 <= len(pattern) <= 256
            ):
                _fail(
                    "validation_failed",
                    f"targets[{index}].pattern must be 1..256 chars",
                )
            if "case_sensitive" in target and not isinstance(
                target["case_sensitive"], bool
            ):
                _fail(
                    "validation_failed",
                    f"targets[{index}].case_sensitive must be boolean",
                )
        elif kind == "pii":
            categories = target.get("categories")
            if (
                not isinstance(categories, list)
                or not (1 <= len(categories) <= 10)
                or any(c not in PII_SCHEMA_CATEGORIES for c in categories)
                or len(set(categories)) != len(categories)
            ):
                _fail(
                    "validation_failed",
                    f"targets[{index}].categories must be distinct "
                    "schema PII categories",
                )
        elif kind == "bbox":
            page = target.get("page")
            if (
                isinstance(page, bool)
                or not isinstance(page, int)
                or not (1 <= page <= 1_000_000)
            ):
                _fail(
                    "validation_failed",
                    f"targets[{index}].page must be integer >= 1",
                )
            rect = target.get("rect")
            if (
                not isinstance(rect, list)
                or len(rect) != 4
                or any(
                    isinstance(v, bool)
                    or not isinstance(v, (int, float))
                    or not math.isfinite(float(v))
                    or float(v) < 0
                    for v in rect
                )
                or not (float(rect[0]) < float(rect[2]))
                or not (float(rect[1]) < float(rect[3]))
            ):
                _fail(
                    "validation_failed",
                    f"targets[{index}].rect must be [x0,y0,x1,y1] "
                    "with x0<x1, y0<y1, all >= 0",
                )
        elif kind == "field":
            names = target.get("field_names")
            if (
                not isinstance(names, list)
                or not (1 <= len(names) <= 200)
                or any(
                    not isinstance(n, str) or not (1 <= len(n) <= 256)
                    for n in names
                )
                or len(set(names)) != len(names)
            ):
                _fail(
                    "validation_failed",
                    f"targets[{index}].field_names must be distinct "
                    "non-empty strings",
                )
        targets.append(dict(target))
    return targets


def _expand_pt(target: dict[str, Any]) -> float:
    # Plan invariant: at least 3 pt expansion, whatever was asked.
    return max(3.0, float(target.get("expand_pt", 3)))


def _pii_categories(target: dict[str, Any]) -> list[str]:
    core = _core()
    categories: list[str] = []
    for category in target["categories"]:
        if category == "all":
            categories.extend(core.PII_CATEGORIES)
            categories.extend(_verify_engine().EXTRA_PII_CATEGORIES)
        else:
            categories.append(category)
    return sorted(set(categories))


def _pii_spans(text: str, categories: list[str], deadline: Any):
    core = _core()
    engine = _verify_engine()
    core_cats = [c for c in categories if c in core.PII_CATEGORIES]
    spans: list[tuple[int, int, str]] = []
    if core_cats:
        spans.extend(core.pii_spans(text, core_cats, deadline))
    spans.extend(engine.extra_pii_spans(text, categories))
    spans.sort()
    out: list[tuple[int, int, str]] = []
    occupied = -1
    for start, end, category in spans:
        if start < occupied:
            continue
        out.append((start, end, category))
        occupied = end
    return out


# --- target location ----------------------------------------------------


def _line_text_chars(line: Any) -> tuple[str, list[Any]]:
    chars = list(line.chars)
    return "".join(c.ch for c in chars), chars


def _span_bbox(
    chars: list[Any], start: int, end: int, geom: Any
) -> list[float]:
    core = _core()
    chosen = chars[start:end] or chars[max(0, start - 1):start] or chars[:1]
    return core.clamp_bbox(
        [
            min(c.bbox[0] for c in chosen),
            min(c.bbox[1] for c in chosen),
            max(c.bbox[2] for c in chosen),
            max(c.bbox[3] for c in chosen),
        ],
        geom.width_pt,
        geom.height_pt,
    )


def _joined_page(
    lines: list[Any],
) -> tuple[str, list[tuple[int, int] | None], list[tuple[str, list[Any]]]]:
    line_data = [_line_text_chars(line) for line in lines]
    joined = "\n".join(text for text, _ in line_data)
    origin: list[tuple[int, int] | None] = []
    for line_index, (text, _chars) in enumerate(line_data):
        origin.extend((line_index, i) for i in range(len(text)))
        origin.append(None)
    return joined, origin, line_data


def _fragment_bboxes(
    span: tuple[int, int],
    origin: list[tuple[int, int] | None],
    line_data: list[tuple[str, list[Any]]],
    geom: Any,
) -> list[list[float]]:
    """One bbox per line fragment of a (possibly joined) span."""
    start, end = span
    fragments: dict[int, list[int]] = {}
    for i in range(start, min(end, len(origin))):
        entry = origin[i]
        if entry is None:
            continue
        fragments.setdefault(entry[0], []).append(entry[1])
    boxes = []
    for line_index in sorted(fragments):
        indices = fragments[line_index]
        chars = line_data[line_index][1]
        boxes.append(
            _span_bbox(chars, min(indices), max(indices) + 1, geom)
        )
    return boxes


def _word_boundary_ok(text: str, start: int, end: int) -> bool:
    def is_word(ch: str) -> bool:
        return ch.isalnum() or ch == "_"

    before = start > 0 and is_word(text[start - 1])
    after = end < len(text) and is_word(text[end])
    return not before and not after


def _text_spans(
    text: str, query: str, case_sensitive: bool, whole_word: bool
) -> list[tuple[int, int]]:
    find = _find()
    spans: list[tuple[int, int]] = []
    if case_sensitive:
        haystack, needle = text, query
        index_map = list(range(len(text)))
    else:
        haystack, index_map = find.casefold_map(text)
        needle = query.casefold()
    pos = 0
    while True:
        found = haystack.find(needle, pos)
        if found < 0:
            return spans
        span = find.folded_span(
            index_map, found, found + len(needle), len(text)
        )
        if span[1] > span[0] and (
            not whole_word or _word_boundary_ok(text, span[0], span[1])
        ):
            spans.append(span)
        pos = found + max(1, len(needle))


def _normalized_with_map(
    text: str, mode: str
) -> tuple[str, list[int]]:
    """Whitespace-collapsed/compact form plus origin index map.

    ``collapse``: dehyphenate, whitespace runs become one space.
    ``compact``: dehyphenate, whitespace removed entirely (a
    token split across lines/strings with no space). The map
    gives the original character behind each normalized one, so
    a normalized match localizes to character boxes.
    """
    out: list[str] = []
    index_map: list[int] = []
    i = 0
    pending_space: int | None = None
    while i < len(text):
        ch = text[i]
        if ch == "\u00ad":
            i += 1
            continue
        if ch in "\u2010\u2011\u2212":
            ch = "-"
        if ch == "-" and i + 1 < len(text) and text[i + 1].isspace():
            # End-of-line hyphenation: drop hyphen + whitespace.
            i += 1
            while i < len(text) and text[i].isspace():
                i += 1
            continue
        if ch.isspace():
            if mode == "collapse" and out and pending_space is None:
                pending_space = i
            i += 1
            continue
        if pending_space is not None:
            out.append(" ")
            index_map.append(pending_space)
            pending_space = None
        out.append(ch)
        index_map.append(i)
        i += 1
    return "".join(out), index_map


def _map_span(
    index_map: list[int], start: int, end: int, text_len: int
) -> tuple[int, int]:
    if not index_map or start >= len(index_map):
        return (text_len, text_len)
    orig_start = index_map[max(0, start)]
    orig_end = index_map[min(end, len(index_map)) - 1] + 1
    return (orig_start, max(orig_end, orig_start))


def _spans_in_text(
    text: str, query: str, case_sensitive: bool, whole_word: bool
) -> list[tuple[int, int]]:
    """Text-target spans: exact/casefold plus normalized forms."""
    engine = _verify_engine()
    find = _find()
    spans = list(_text_spans(text, query, case_sensitive, whole_word))
    modes = ["collapse"] if whole_word else ["collapse", "compact"]
    for mode in modes:
        normalized, index_map = _normalized_with_map(text, mode)
        needle = (
            engine.normalize_collapse(query)
            if mode == "collapse"
            else engine.normalize_compact(query)
        )
        if not needle or not normalized:
            continue
        if case_sensitive:
            haystack, folded_needle = normalized, needle
            fold_map = list(range(len(normalized)))
        else:
            haystack, fold_map = find.casefold_map(normalized)
            folded_needle = needle.casefold()
        pos = 0
        while True:
            found = haystack.find(folded_needle, pos)
            if found < 0:
                break
            norm_span = find.folded_span(
                fold_map, found, found + len(folded_needle),
                len(normalized),
            )
            span = _map_span(
                index_map, norm_span[0], norm_span[1], len(text)
            )
            if span[1] > span[0] and (
                not whole_word
                or _word_boundary_ok(text, span[0], span[1])
            ):
                spans.append(span)
            pos = found + max(1, len(folded_needle))
    return sorted(set(spans))


def _detector_spans_in_text(
    text: str,
    finder: Any,
) -> list[tuple[int, int]]:
    """Regex/PII spans over original + collapsed/dehyphenated."""
    spans = [(s, e) for s, e in finder(text) if e > s]
    normalized, index_map = _normalized_with_map(text, "collapse")
    if normalized and normalized != text:
        for s, e in finder(normalized):
            if e > s:
                spans.append(
                    _map_span(index_map, s, e, len(text))
                )
    return sorted(set(spans))


def _document_graph(doc: Any) -> dict[str, Any]:
    """Whole-graph texts/streams for always-on target search."""
    empty = {
        "texts": [], "detector_texts": [], "raw_streams": [],
        "truncated": False, "text_truncated": False,
    }
    pdf = doc._pdf
    if pdf is None:
        return empty
    starts: list[Any] = [pdf.Root]
    try:
        starts.append(pdf.docinfo)
    except Exception:
        pass
    return _verify_engine().extract_graph_texts(starts)


def _match_graph(
    targets: list[dict[str, Any]],
    regexes: dict[int, Any],
    graph: dict[str, Any],
    deadline: Any,
    *,
    page_no: int | None = None,
    page_count: int = 0,
) -> dict[str, Any]:
    """Match text/regex/pii targets over graph texts/streams.

    Used for the whole document graph (collect every needle,
    mark matched targets) and for one copied page's surviving
    graph (a match there must burn/promote the page). When
    ``page_no`` is given, targets whose ``pages`` restriction
    excludes that page are skipped: their residue elsewhere is
    the verification battery's to fail closed on.
    """
    core = _core()
    engine = _verify_engine()
    texts = graph.get("texts", [])
    detector_texts = graph.get("detector_texts", [])
    raw_streams = graph.get("raw_streams", [])
    # Precomputed variants: (kind, text) needle haystacks and
    # detector haystacks (identity + collapse).
    variant_texts: list[tuple[str, str]] = []
    seen_variants: set[tuple[str, str]] = set()
    for text in texts:
        for kind, variant in (
            ("identity", text),
            ("collapse", engine.normalize_collapse(text)),
            ("compact", engine.normalize_compact(text)),
        ):
            if variant and (kind, variant) not in seen_variants:
                seen_variants.add((kind, variant))
                variant_texts.append((kind, variant))
    detector_variants: list[str] = []
    seen_detector: set[str] = set()
    for text in detector_texts:
        for variant in (text, engine.normalize_collapse(text)):
            if variant and variant not in seen_detector:
                seen_detector.add(variant)
                detector_variants.append(variant)
    transforms = {
        "identity": lambda t: t,
        "collapse": engine.normalize_collapse,
        "compact": engine.normalize_compact,
    }

    matched: set[int] = set()
    needles: list[str] = []
    word_needles: list[str] = []
    insensitive: list[str] = []
    word_insensitive: list[str] = []

    def add_needle(value: str, whole_word: bool,
                   case_insensitive: bool) -> None:
        if not value or len(value) > 512:
            return
        if whole_word:
            if value not in word_needles:
                word_needles.append(value)
            if case_insensitive and value not in word_insensitive:
                word_insensitive.append(value)
        else:
            if value not in needles:
                needles.append(value)
            if case_insensitive and value not in insensitive:
                insensitive.append(value)

    for t_index, target in enumerate(targets):
        kind = target["kind"]
        if kind not in ("text", "regex", "pii"):
            continue
        if page_no is not None:
            pages = core.parse_pages(target.get("pages"), page_count)
            if page_no not in pages:
                continue
        deadline.check()
        if kind == "text":
            query = target["query"]
            case_sensitive = bool(target.get("case_sensitive", False))
            whole_word = bool(target.get("whole_word", False))
            found = False
            for v_kind, variant in variant_texts:
                if whole_word and v_kind == "compact":
                    continue
                needle = transforms[v_kind](query)
                if not needle:
                    continue
                haystack = (
                    variant if case_sensitive else variant.casefold()
                )
                folded_needle = (
                    needle if case_sensitive else needle.casefold()
                )
                if whole_word:
                    pattern = re.compile(
                        r"(?<![0-9A-Za-z_])"
                        + re.escape(folded_needle)
                        + r"(?![0-9A-Za-z_])"
                    )
                    hit = pattern.search(haystack)
                    if hit:
                        found = True
                        add_needle(
                            variant[hit.start():hit.end()],
                            True, not case_sensitive,
                        )
                elif folded_needle in haystack:
                    found = True
                    add_needle(query, False, not case_sensitive)
                if found and whole_word:
                    break
            if not found or not whole_word:
                # Encoded forms in raw stream bytes (hex/octal/
                # UTF-16LE/case variant) that text decoding of a
                # binary stream would miss.
                forms = engine.needle_byte_forms(query)
                lowered_query = query.encode(
                    "utf-8", "ignore"
                ).lower()
                for raw in raw_streams:
                    if whole_word:
                        for variant in engine.decode_variants(
                            raw[: 4 << 20]
                        ):
                            haystack = (
                                variant if case_sensitive
                                else variant.casefold()
                            )
                            needle = (
                                query if case_sensitive
                                else query.casefold()
                            )
                            if re.search(
                                r"(?<![0-9A-Za-z_])"
                                + re.escape(needle)
                                + r"(?![0-9A-Za-z_])",
                                haystack,
                            ):
                                found = True
                                add_needle(
                                    query, True, not case_sensitive
                                )
                                break
                    else:
                        if any(form in raw for form in forms):
                            found = True
                            add_needle(
                                query, False, not case_sensitive
                            )
                        elif (
                            not case_sensitive
                            and len(query) >= 4
                            and lowered_query in raw.lower()
                        ):
                            found = True
                            add_needle(
                                query, False, not case_sensitive
                            )
                    if found:
                        break
            if found:
                matched.add(t_index)
                add_needle(
                    query, whole_word, not case_sensitive
                )
        elif kind == "regex":
            finder = regexes[t_index].finditer
            for variant in detector_variants:
                for s, e in finder(variant):
                    if e > s:
                        matched.add(t_index)
                        add_needle(variant[s:e], False, False)
        else:
            categories = _pii_categories(target)
            for variant in detector_variants:
                for s, e, _cat in _pii_spans(
                    variant, categories, deadline
                ):
                    if e > s:
                        matched.add(t_index)
                        add_needle(variant[s:e], False, False)
    return {
        "matched": matched,
        "needles": needles,
        "word_needles": word_needles,
        "insensitive_needles": insensitive,
        "word_insensitive_needles": word_insensitive,
    }


def _is_dict_like(obj: Any) -> bool:
    import pikepdf

    return isinstance(obj, (pikepdf.Dictionary, pikepdf.Stream))


def _inherited_page_attr(page: Any, key: str) -> Any:
    """Page attribute from the page or its Pages ancestors."""
    node = page
    for _ in range(32):
        if node is None:
            return None
        try:
            value = node.get(key)
        except Exception:
            return None
        if value is not None:
            return value
        try:
            node = node.get("/Parent")
        except Exception:
            return None
    return None


class _CopiedPageWalk:
    """Surviving-graph walk of one page, scan or deep-clean.

    Scan mode (``mutate=False``) collects the texts/streams that
    would survive copying the page after deep-cleaning, and flags
    carriers (optional content, inline marked-content
    ActualText/Alt/E/OC, unparseable content) that must promote
    the page to raster. Mutate mode performs the deep-clean on a
    copied page: prune unreferenced resource entries in every
    category (nested form/pattern/Type3 scopes included) and
    strip hidden-channel keys anywhere in the graph. The same
    traversal drives both so scan and clean cannot drift.
    """

    def __init__(self, mutate: bool) -> None:
        self.mutate = mutate
        self.engine = _verify_engine()
        self.texts: list[str] = []
        self.detector_texts: list[str] = []
        self.raw_streams: list[bytes] = []
        self.carrier = False
        self.overflow = False
        self._seen_texts: set[str] = set()
        self._total_chars = 0
        self._total_raw = 0
        self._steps = 0
        self._visited: set[tuple[int, int]] = set()
        # Deferred resource pruning for shared (indirect) resource
        # or category dicts: key -> [category dict, names union].
        self._deferred: dict[Any, list[Any]] = {}

    # -- collection ---------------------------------------------------

    def _add_text(self, text: str, detector: bool = True) -> None:
        if not text or text in self._seen_texts:
            return
        if self._total_chars + len(text) > _MAX_GRAPH_TEXT_CHARS:
            self.overflow = True
            self.carrier = True
            return
        self._seen_texts.add(text)
        self._total_chars += len(text)
        self.texts.append(text)
        if detector:
            self.detector_texts.append(text)

    def _add_raw(self, raw: bytes) -> None:
        if not raw:
            return
        if self._total_raw + len(raw) > _MAX_RAW_STREAM_BYTES:
            self.overflow = True
            self.carrier = True
            return
        self._total_raw += len(raw)
        self.raw_streams.append(raw)

    def _step(self) -> bool:
        self._steps += 1
        if self._steps > _MAX_WALK_STEPS:
            self.overflow = True
            self.carrier = True
            return False
        return True

    # -- entry content association -------------------------------------

    @staticmethod
    def _entry_content(entry: Any) -> tuple[list[Any], Any]:
        """(content streams, own resources) for a resource entry."""
        import pikepdf

        if isinstance(entry, pikepdf.Stream):
            subtype = str(entry.get("/Subtype", ""))
            obj_type = str(entry.get("/Type", ""))
            if subtype in ("/Form", "/Pattern") or (
                obj_type == "/Pattern"
            ):
                return [entry], entry.get("/Resources")
            return [], None
        if _is_dict_like(entry):
            if "/CharProcs" in entry:
                charprocs = entry.get("/CharProcs")
                streams = (
                    list(charprocs.values())
                    if _is_dict_like(charprocs) else []
                )
                return streams, entry.get("/Resources")
            smask = entry.get("/SMask")
            if _is_dict_like(smask):
                form = smask.get("/G")
                if isinstance(form, pikepdf.Stream):
                    return [form], form.get("/Resources")
        return [], None

    # -- scope handling --------------------------------------------------

    def _parse_content(
        self, content_objs: list[Any]
    ) -> tuple[set[str], bool]:
        names: set[str] = set()
        parse_failed = False
        for stream in content_objs:
            info = self.engine.content_stream_info(stream)
            names.update(info["names"])
            for text in info["texts"]:
                self._add_text(text)
            if info["carrier"]:
                self.carrier = True
            if info["parse_failed"]:
                parse_failed = True
                self.overflow = True
        return names, parse_failed

    def visit_scope(
        self,
        content_objs: list[Any],
        resources: Any,
        inherited_resources: Any,
    ) -> None:
        if not self._step():
            return
        effective = (
            resources if resources is not None
            else inherited_resources
        )
        names, _failed = self._parse_content(content_objs)
        # Entries without their own Resources inherit this scope:
        # their content names also keep entries here alive.
        expanded: set[tuple[str, str, tuple[int, int]]] = set()
        while effective is not None and _is_dict_like(effective):
            added = False
            for category in _RESOURCE_CATEGORIES:
                sub = effective.get("/" + category)
                if not _is_dict_like(sub):
                    continue
                for entry_name, entry in list(sub.items()):
                    if entry_name not in names:
                        continue
                    try:
                        og = entry.objgen
                    except Exception:
                        og = (0, 0)
                    key = (category, entry_name, og)
                    if key in expanded:
                        continue
                    subcontent, subresources = self._entry_content(
                        entry
                    )
                    if subcontent and subresources is None:
                        expanded.add(key)
                        sub_names, _f = self._parse_content(
                            subcontent
                        )
                        if not sub_names <= names:
                            names.update(sub_names)
                            added = True
            if not added:
                break
        for stream in content_objs:
            self._visit_stream_dict(stream, effective)
        if resources is not None and _is_dict_like(resources):
            self._visit_resources(resources, names, effective)

    def _visit_resources(
        self, resources: Any, names: set[str], inherited: Any
    ) -> None:
        try:
            resources_og = resources.objgen
        except Exception:
            resources_og = (0, 0)
        for key in list(resources.keys()):
            if key in _STRIP_KEYS or key in _CARRIER_KEYS:
                if key in _CARRIER_KEYS:
                    self.carrier = True
                if self.mutate and key in resources:
                    del resources[key]
                continue
            if key[1:] in _RESOURCE_CATEGORIES:
                continue
            if key in _NO_FOLLOW_KEYS:
                continue
            self.visit_node(resources[key], key, inherited)
        for category in _RESOURCE_CATEGORIES:
            sub = resources.get("/" + category)
            if sub is None:
                continue
            if not _is_dict_like(sub):
                self.visit_node(sub, "/" + category, inherited)
                continue
            entries = list(sub.items())
            if self.mutate:
                unreferenced = [
                    name for name, _e in entries if name not in names
                ]
                if unreferenced:
                    try:
                        sub_og = sub.objgen
                    except Exception:
                        sub_og = (0, 0)
                    if resources_og != (0, 0):
                        defer_key: Any = (
                            "res", resources_og, category
                        )
                    elif sub_og != (0, 0):
                        defer_key = ("cat", sub_og)
                    else:
                        defer_key = None
                    if defer_key is None:
                        for name in unreferenced:
                            if name in sub:
                                del sub[name]
                    else:
                        slot = self._deferred.setdefault(
                            defer_key, [sub, set()]
                        )
                        slot[1].update(names)
            for entry_name, entry in entries:
                if entry_name in names:
                    self.visit_node(entry, "/" + category, inherited)

    def _visit_resources_all(
        self, resources: Any, inherited: Any
    ) -> None:
        """Resources with no known content scope: keep everything."""
        names: set[str] = set()
        if _is_dict_like(resources):
            for category in _RESOURCE_CATEGORIES:
                sub = resources.get("/" + category)
                if _is_dict_like(sub):
                    names.update(str(k) for k in sub.keys())
        self._visit_resources(resources, names, inherited)

    # -- generic graph ---------------------------------------------------

    def visit_node(
        self, obj: Any, context_key: str, inherited: Any
    ) -> None:
        if not self._step():
            return
        import pikepdf

        try:
            og = obj.objgen
        except Exception:
            og = (0, 0)
        if og != (0, 0):
            if og in self._visited:
                return
            self._visited.add(og)
        try:
            if isinstance(obj, pikepdf.String):
                structural = context_key in (
                    "/Registry", "/Ordering", "/Lang", "/DA", "/ID",
                )
                try:
                    self._add_text(str(obj), not structural)
                except Exception:
                    pass
                try:
                    for variant in self.engine.decode_variants(
                        bytes(obj)
                    ):
                        self._add_text(variant, not structural)
                except Exception:
                    pass
            elif isinstance(obj, pikepdf.Stream):
                self._visit_stream(obj, context_key, inherited)
            elif isinstance(obj, pikepdf.Dictionary):
                self._visit_dict(obj, context_key, inherited)
            elif isinstance(obj, pikepdf.Array):
                for value in obj:
                    self.visit_node(value, context_key, inherited)
        except Exception:
            # An unreadable node in a copied page is not provably
            # clean: promote/burn rather than copy it blind.
            self.carrier = True
            self.overflow = True

    def _walk_dict_keys(
        self, obj: Any, inherited: Any, skip_keys: set[str]
    ) -> None:
        if str(obj.get("/Type", "")) in ("/OCG", "/OCMD"):
            self.carrier = True
        if "/Usage" in obj and "/Name" in obj:
            # Typeless OCG definition (no /Type to classify by).
            self.carrier = True
        for key in list(obj.keys()):
            if key in skip_keys:
                continue
            if key in _STRIP_KEYS or key in _CARRIER_KEYS:
                if key in _CARRIER_KEYS:
                    self.carrier = True
                if self.mutate and key in obj:
                    del obj[key]
                continue
            if key in _NO_FOLLOW_KEYS:
                continue
            if key == "/Resources":
                resources = obj.get(key)
                if _is_dict_like(resources):
                    self._visit_resources_all(resources, inherited)
                continue
            self.visit_node(obj[key], key, inherited)

    def _visit_dict(
        self, obj: Any, context_key: str, inherited: Any
    ) -> None:
        if "/CharProcs" in obj:
            self._walk_dict_keys(
                obj, inherited, {"/CharProcs", "/Resources"}
            )
            streams, resources = self._entry_content(obj)
            self.visit_scope(streams, resources, inherited)
            return
        self._walk_dict_keys(obj, inherited, set())

    def _visit_stream_dict(self, stream: Any, inherited: Any) -> None:
        try:
            self._add_raw(stream.read_bytes())
        except Exception:
            self.carrier = True
            self.overflow = True
        self._walk_dict_keys(stream, inherited, {"/Resources"})

    def _visit_stream(
        self, obj: Any, context_key: str, inherited: Any
    ) -> None:
        subtype = str(obj.get("/Subtype", ""))
        obj_type = str(obj.get("/Type", ""))
        if subtype in ("/Form", "/Pattern") or (
            obj_type == "/Pattern"
        ) or context_key in ("/Contents", "/CharProcs"):
            self.visit_scope(
                [obj], obj.get("/Resources"), inherited
            )
            return
        try:
            raw = obj.read_bytes()
        except Exception:
            raw = b""
            self.carrier = True
            self.overflow = True
        self._add_raw(raw)
        if context_key not in (
            "/ToUnicode", "/FontFile", "/FontFile2", "/FontFile3",
            "/ICCProfile",
        ) and subtype != "/Image":
            head = raw[: 4 << 20]
            for variant in self.engine.decode_variants(head):
                self._add_text(
                    variant, self.engine.is_text_like(variant)
                )
        self._walk_dict_keys(obj, inherited, set())

    def finish(self) -> dict[str, Any]:
        if self.mutate:
            for sub, keep_names in self._deferred.values():
                for name in list(sub.keys()):
                    if name not in keep_names and name in sub:
                        del sub[name]
        return {
            "texts": self.texts,
            "detector_texts": self.detector_texts,
            "raw_streams": self.raw_streams,
            "carrier": self.carrier,
            "overflow": self.overflow,
            "truncated": self.overflow,
            "text_truncated": self.overflow,
        }


def _scan_copied_page(page: Any, mutate: bool = False) -> dict[str, Any]:
    """Scan (or deep-clean, ``mutate=True``) one page's graph.

    Page-level hidden channels are stripped/skipped, content and
    resources go through scope-aware pruning, and every other
    page key is walked generically. Inherited Resources are the
    effective scope when the page has none of its own.
    """
    import pikepdf

    walk = _CopiedPageWalk(mutate)
    contents = page.get("/Contents")
    content_objs: list[Any] = []
    if isinstance(contents, pikepdf.Array):
        content_objs = [
            item for item in contents
            if isinstance(item, pikepdf.Stream)
        ]
        if len(content_objs) != len(list(contents)):
            walk.carrier = True
            walk.overflow = True
    elif isinstance(contents, pikepdf.Stream):
        content_objs = [contents]
    elif contents is not None:
        walk.carrier = True
        walk.overflow = True
    resources = page.get("/Resources")
    inherited = None
    if resources is None:
        inherited = _inherited_page_attr(page, "/Resources")
    walk.visit_scope(content_objs, resources, inherited)
    for key in list(page.keys()):
        if key in ("/Contents", "/Resources", "/Parent"):
            continue
        if key in _PAGE_STRIP_KEYS or key in _CARRIER_KEYS:
            if key in _CARRIER_KEYS:
                walk.carrier = True
            if mutate and key in page:
                del page[key]
            continue
        if key in _NO_FOLLOW_KEYS:
            continue
        walk.visit_node(page[key], key, resources or inherited)
    return walk.finish()


def _locate(
    doc: Any,
    targets: list[dict[str, Any]],
    deadline: Any,
    allow_no_match: bool = False,
    scope: str = "affected_pages",
) -> tuple[dict[int, list[list[float]]], list[str], dict[str, Any]]:
    """Return (regions_by_page, needles, stats).

    Regions are canonical top-left points, already expanded.
    """
    core = _core()
    find = _find()
    regions: dict[int, list[list[float]]] = {}
    needles: list[str] = []
    word_needles: list[str] = []
    insensitive_needles: list[str] = []
    word_insensitive_needles: list[str] = []
    carrier_pages: list[int] = []
    matched_targets: set[int] = set()
    field_values: list[str] = []

    def add_needle(value: str, whole_word: bool = False,
                   case_insensitive: bool = False) -> None:
        if not value:
            return
        if whole_word:
            if value not in word_needles:
                word_needles.append(value)
            if case_insensitive and (
                value not in word_insensitive_needles
            ):
                word_insensitive_needles.append(value)
        else:
            if value not in needles:
                needles.append(value)
            if case_insensitive and value not in insensitive_needles:
                insensitive_needles.append(value)

    def merge_graph_match(match: dict[str, Any]) -> None:
        matched_targets.update(match["matched"])
        for value in match["needles"]:
            add_needle(
                value, False,
                value in match["insensitive_needles"],
            )
        for value in match["word_needles"]:
            add_needle(
                value, True,
                value in match["word_insensitive_needles"],
            )

    def add_region(page: int, bbox: list[float], expand: float) -> None:
        geom = doc.geometry[page - 1]
        expanded = core.clamp_bbox(
            [
                bbox[0] - expand,
                bbox[1] - expand,
                bbox[2] + expand,
                bbox[3] + expand,
            ],
            geom.width_pt,
            geom.height_pt,
        )
        regions.setdefault(page, []).append(expanded)
        if sum(len(v) for v in regions.values()) > MAX_REGIONS:
            _fail("resource_limit", "redaction region cap exceeded")

    # Field targets first: unknown field names fail closed.
    fields = core.form_fields(doc)
    page_by_objgen = {}
    if doc._pdf is not None:
        for index, page in enumerate(doc._pdf.pages, start=1):
            try:
                page_by_objgen[page.objgen] = index
            except Exception:
                pass
    for t_index, target in enumerate(targets):
        if target["kind"] != "field":
            continue
        pages = set(core.parse_pages(target.get("pages"), doc.page_count))
        for name in target["field_names"]:
            entries = [e for e in fields if e["name"] == name]
            if not entries:
                _fail(
                    "form_field_unknown",
                    "redact field target names a field that does "
                    "not exist in the document",
                )
            for entry in entries:
                page_no = page_by_objgen.get(entry["page_objgen"])
                if page_no is None or page_no not in pages:
                    continue
                if entry["value"]:
                    field_values.append(entry["value"])
                    needles.append(entry["value"])
                if entry["rect"]:
                    geom = doc.geometry[page_no - 1]
                    add_region(
                        page_no,
                        core.canonical_rect(entry["rect"], geom),
                        _expand_pt(target),
                    )
                    matched_targets.add(t_index)
                elif entry["value"]:
                    matched_targets.add(t_index)

    # Bbox targets.
    for t_index, target in enumerate(targets):
        if target["kind"] != "bbox":
            continue
        page_no = int(target["page"])
        if page_no > doc.page_count:
            _fail(
                "validation_failed",
                "bbox target page exceeds page_count",
            )
        geom = doc.geometry[page_no - 1]
        rect = [float(v) for v in target["rect"]]
        if rect[0] >= geom.width_pt or rect[1] >= geom.height_pt:
            _fail(
                "validation_failed",
                "bbox target rect is outside the page",
            )
        add_region(page_no, rect, _expand_pt(target))
        matched_targets.add(t_index)

    # Text / regex / pii over every page's joined lines (visible +
    # hidden), so split-line values and OCR-layer text locate.
    text_targets = [
        (i, t) for i, t in enumerate(targets)
        if t["kind"] in ("text", "regex", "pii")
    ]
    regexes: dict[int, Any] = {}
    for t_index, target in text_targets:
        if target["kind"] == "regex":
            pattern = target["pattern"]
            if not target.get("case_sensitive", True):
                pattern = "(?i)" + pattern
            regexes[t_index] = find.compile_regex(pattern)
            regexes[t_index].begin_op()
    if text_targets:
        for page_no in range(1, doc.page_count + 1):
            deadline.check()
            geom = doc.geometry[page_no - 1]
            lines = doc.page_lines(page_no, deadline)
            joined, origin, line_data = _joined_page(lines)
            if not joined.strip():
                continue
            for t_index, target in text_targets:
                pages = core.parse_pages(
                    target.get("pages"), doc.page_count
                )
                if page_no not in pages:
                    continue
                spans: list[tuple[int, int]] = []
                whole_word = (
                    target["kind"] == "text"
                    and bool(target.get("whole_word", False))
                )
                case_insensitive = (
                    target["kind"] == "text"
                    and not bool(target.get("case_sensitive", False))
                )
                if target["kind"] == "text":
                    spans = _spans_in_text(
                        joined,
                        target["query"],
                        bool(target.get("case_sensitive", False)),
                        whole_word,
                    )
                    if spans:
                        add_needle(
                            target["query"], whole_word,
                            case_insensitive,
                        )
                elif target["kind"] == "regex":
                    spans = _detector_spans_in_text(
                        joined, regexes[t_index].finditer
                    )
                else:
                    categories = _pii_categories(target)
                    spans = _detector_spans_in_text(
                        joined,
                        lambda text, c=categories: [
                            (a, b) for a, b, _cat in _pii_spans(
                                text, c, deadline
                            )
                        ],
                    )
                for span in spans:
                    matched = joined[span[0]:span[1]]
                    if matched.strip():
                        # whole_word targets prove absence as a
                        # standalone word; the same letters inside
                        # a larger surviving word are not residue.
                        add_needle(
                            matched, whole_word, case_insensitive
                        )
                    for bbox in _fragment_bboxes(
                        span, origin, line_data, geom
                    ):
                        add_region(page_no, bbox, _expand_pt(target))
                    matched_targets.add(t_index)

    # Always search the whole document graph for every
    # text/regex/pii target, matched on a page or not: a second
    # occurrence in metadata, an annotation, a form XObject, an
    # unreferenced resource, or a stream must become a needle the
    # proof covers, and a match only in stripped channels is a
    # real match (the fresh rebuild removes it).
    if text_targets:
        deadline.check()
        graph = _document_graph(doc)
        merge_graph_match(
            _match_graph(targets, regexes, graph, deadline)
        )

    # Surviving-graph scan of pages that would otherwise be
    # copied: carrier pages (optional content, inline marked
    # content) promote to raster; a target match in the surviving
    # graph that page text could not localize burns the page
    # whole rather than copying the carrier; an unscannable page
    # (overflow/parse failure) burns whole rather than copying
    # blind. Pages already carrying a region are rasterized and
    # their graph discarded, so they need no scan.
    if scope != "all_pages" and doc._pdf is not None:
        for page_no in range(1, doc.page_count + 1):
            if page_no in regions:
                continue
            deadline.check()
            scan = _scan_copied_page(
                doc._pdf.pages[page_no - 1], mutate=False
            )
            if scan["carrier"]:
                carrier_pages.append(page_no)
            burn_whole = bool(scan["overflow"])
            if text_targets:
                match = _match_graph(
                    targets, regexes, scan, deadline,
                    page_no=page_no, page_count=doc.page_count,
                )
                if match["matched"]:
                    merge_graph_match(match)
                    burn_whole = True
            if burn_whole:
                geom = doc.geometry[page_no - 1]
                add_region(
                    page_no,
                    [0.0, 0.0, geom.width_pt, geom.height_pt],
                    0.0,
                )

    for t_index, target in text_targets:
        if allow_no_match:
            break
        if target["kind"] in ("text", "regex") and (
            t_index not in matched_targets
        ):
            _fail(
                "validation_failed",
                "a text/regex redact target matched nothing in "
                "the document; refusing to publish on a possible "
                "typo",
                hint="check the target query/pattern and pages",
            )
    stats = {
        "matched_targets": len(matched_targets),
        "field_values": field_values,
        "word_needles": word_needles,
        "insensitive_needles": insensitive_needles,
        "word_insensitive_needles": word_insensitive_needles,
        "carrier_pages": carrier_pages,
    }
    return regions, needles, stats


def _merge_regions(
    regions: list[list[float]],
) -> list[list[float]]:
    merged: list[list[float]] = []
    for rect in sorted(regions, key=lambda r: (r[1], r[0], r[3], r[2])):
        placed = False
        for existing in merged:
            if (
                rect[0] <= existing[2]
                and rect[2] >= existing[0]
                and rect[1] <= existing[3]
                and rect[3] >= existing[1]
            ):
                existing[0] = min(existing[0], rect[0])
                existing[1] = min(existing[1], rect[1])
                existing[2] = max(existing[2], rect[2])
                existing[3] = max(existing[3], rect[3])
                placed = True
                break
        if not placed:
            merged.append(list(rect))
    # One more pass: growth may have bridged neighbours.
    changed = True
    while changed:
        changed = False
        out: list[list[float]] = []
        for rect in merged:
            placed = False
            for existing in out:
                if (
                    rect[0] <= existing[2]
                    and rect[2] >= existing[0]
                    and rect[1] <= existing[3]
                    and rect[3] >= existing[1]
                ):
                    existing[0] = min(existing[0], rect[0])
                    existing[1] = min(existing[1], rect[1])
                    existing[2] = max(existing[2], rect[2])
                    existing[3] = max(existing[3], rect[3])
                    placed = True
                    changed = True
                    break
            if not placed:
                out.append(list(rect))
        merged = out
    return merged


# --- rebuild --------------------------------------------------------------


def _render_page(doc: Any, page_no: int, dpi: int) -> Any:
    geom = doc.geometry[page_no - 1]
    scale = dpi / 72.0
    pixels = int(geom.width_pt * scale) * int(geom.height_pt * scale)
    if pixels > MAX_PIXELS_PER_PAGE or pixels <= 0:
        _fail(
            "resource_limit",
            "page at requested dpi exceeds the render pixel cap; "
            "lower dpi",
        )
    pdfium_page = doc._pdfium[page_no - 1]
    try:
        bitmap = pdfium_page.render(scale=scale)
        return bitmap.to_pil().convert("RGB")
    finally:
        pdfium_page.close()


def _ocr_lines(
    ctx: Any, image: Any, page_no: int
) -> list[dict[str, Any]]:
    engine_module = _load(
        "u33_ocr_rapid", _WORKER / "engines" / "ocr_rapid.py"
    )
    models_dir = Path(getattr(ctx, "models_dir", "") or "")
    try:
        engine = engine_module.make_engine(models_dir, "small")
    except Exception:
        _fail(
            "model_missing",
            "re_ocr requires the verified RapidOCR models; "
            "retry with re_ocr=false or restore the models mount",
        )
    return engine_module.ocr_image(engine, image, page=page_no)


def _tounicode_cmap(chars: set[str]) -> bytes:
    entries = []
    for ch in sorted(chars):
        code = ord(ch)
        if code > 0xFFFF:
            # CID is the low 16 bits; destination is the UTF-16BE
            # surrogate pair. Collisions across planes are possible
            # in theory; OCR output planes beyond BMP are vanishing
            # and extraction fidelity there is best-effort.
            cid = code & 0xFFFF
            dest = ch.encode("utf-16-be").hex().upper()
        else:
            cid = code
            dest = f"{code:04X}"
        entries.append((cid, dest))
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
    for i in range(0, len(entries), 100):
        chunk = entries[i:i + 100]
        lines.append(f"{len(chunk)} beginbfchar")
        for cid, dest in chunk:
            lines.append(f"<{cid:04X}> <{dest}>")
        lines.append("endbfchar")
    lines += [
        "endcmap",
        "CMapName currentdict /CMap defineresource pop",
        "end",
        "end",
    ]
    return "\n".join(lines).encode("ascii")


def _invisible_text_content(
    pdf: Any,
    lines: list[dict[str, Any]],
    geom: Any,
    image_size: tuple[int, int],
) -> tuple[bytes, Any] | None:
    """Invisible (Tr 3) OCR text layer content + font object."""
    import pikepdf
    from pikepdf import Dictionary, Name

    usable = [ln for ln in lines if str(ln.get("text", "")).strip()]
    if not usable:
        return None
    chars: set[str] = set()
    for line in usable:
        chars.update(str(line["text"]))
    cmap = pdf.make_stream(_tounicode_cmap(chars))
    descendant = pdf.make_indirect(Dictionary(
        Type=Name("/Font"),
        Subtype=Name("/CIDFontType2"),
        BaseFont=Name("/RedactOCR"),
        CIDSystemInfo=Dictionary(
            Registry="Adobe", Ordering="Identity", Supplement=0
        ),
        DW=1000,
    ))
    font = pdf.make_indirect(Dictionary(
        Type=Name("/Font"),
        Subtype=Name("/Type0"),
        BaseFont=Name("/RedactOCR"),
        Encoding=Name("/Identity-H"),
        DescendantFonts=pikepdf.Array([descendant]),
        ToUnicode=cmap,
    ))
    sx = geom.width_pt / image_size[0]
    sy = geom.height_pt / image_size[1]
    ops: list[str] = []
    for line in usable:
        text = str(line["text"])
        x0, y0, x1, y1 = [float(v) for v in line["bbox"]]
        size = max(4.0, (y1 - y0) * sy)
        width_pt = max(1.0, (x1 - x0) * sx)
        # Every glyph advances 1000 units: natural width is
        # len*size points; Tz squeezes/stretches to the OCR box.
        tz = 100.0 * width_pt / max(1.0, len(text) * size)
        tz = min(1000.0, max(1.0, tz))
        hex_text = "".join(
            f"{ord(ch) & 0xFFFF:04X}" for ch in text
        )
        x_pt = x0 * sx
        y_pt = geom.height_pt - y1 * sy
        ops.append(
            f"BT 3 Tr /F1 {size:.2f} Tf {tz:.1f} Tz "
            f"1 0 0 1 {x_pt:.2f} {y_pt:.2f} Tm <{hex_text}> Tj ET"
        )
    return ("\n".join(ops).encode("ascii"), font)


def redact_document(
    ctx: Any,
    *,
    source: Any,
    targets: list[dict[str, Any]],
    scope: str = "affected_pages",
    dpi: int = 300,
    re_ocr: bool = True,
    password_ref: str | None = None,
    allow_no_match: bool = False,
) -> dict[str, Any]:
    """Fresh-rebuild redaction; returns bytes + verification report.

    Shared by document_redact and the publish_clean recipe (whose
    preview gate is the pipeline binding, verified Go-side).
    """
    import pikepdf
    from pikepdf import Dictionary, Name
    from PIL import ImageDraw

    core = _core()
    engine = _verify_engine()
    deadline = core.Deadline(ctx)
    args: dict[str, Any] = {}
    if password_ref:
        args["password_ref"] = password_ref
    with core.open_document(ctx, source, args) as doc:
        if doc.kind != "pdf":
            _fail("unsupported_format", "redaction source must be a PDF")
        doc.require_content_access(mutation=True)
        if doc.page_count > MAX_PAGES:
            _fail("resource_limit", "document exceeds redaction page cap")
        if doc._pdfium is None:
            _fail(
                "unsupported_format",
                "document could not be rendered for redaction",
            )
        regions, needles, stats = _locate(
            doc, targets, deadline,
            allow_no_match=allow_no_match, scope=scope,
        )
        merged = {
            page: _merge_regions(rects)
            for page, rects in regions.items()
        }
        affected = sorted(merged)
        if scope == "all_pages":
            affected = list(range(1, doc.page_count + 1))
        else:
            # Carrier pages (optional content / inline marked
            # content in the surviving graph) cannot be copied
            # safely; rasterize them with no burn region unless
            # location already gave them one.
            affected = sorted(
                set(affected) | set(stats["carrier_pages"])
            )
        affected_set = set(affected)

        out = pikepdf.Pdf.new()
        # Per-page (mask_uniform, outside_ssim) computed while the
        # raster pair is in hand; retaining every before/after
        # image for a many-page document would blow worker memory.
        raster_checks: list[tuple[bool, float]] = []
        total_regions = 0
        for page_no in range(1, doc.page_count + 1):
            deadline.check()
            geom = doc.geometry[page_no - 1]
            if page_no not in affected_set:
                source_page = doc._pdf.pages[page_no - 1]
                out.pages.append(source_page)
                copied = out.pages[-1]
                # Foreign copy drops inherited page attributes;
                # materialize them so the copied page renders as
                # the source did, then deep-clean the whole graph
                # (prune unreferenced resources in every category,
                # strip hidden-channel keys anywhere).
                for key in (
                    "/Resources", "/MediaBox", "/CropBox", "/Rotate",
                ):
                    if key not in copied:
                        inherited = _inherited_page_attr(
                            source_page, key
                        )
                        if inherited is not None:
                            copied[key] = inherited
                _scan_copied_page(copied, mutate=True)
                try:
                    pikepdf.Page(copied).remove_unreferenced_resources()
                except Exception:
                    pass
                continue
            before = _render_page(doc, page_no, dpi)
            after = before.copy()
            draw = ImageDraw.Draw(after)
            rects_px: list[list[float]] = []
            sx = before.size[0] / geom.width_pt
            sy = before.size[1] / geom.height_pt
            for rect in merged.get(page_no, []):
                px = [
                    rect[0] * sx, rect[1] * sy,
                    rect[2] * sx, rect[3] * sy,
                ]
                rects_px.append(px)
                draw.rectangle(
                    [
                        math.floor(px[0]), math.floor(px[1]),
                        math.ceil(px[2]) - 1, math.ceil(px[3]) - 1,
                    ],
                    fill=(0, 0, 0),
                )
                total_regions += 1
            raster_checks.append((
                engine.mask_uniform(after, rects_px),
                engine.outside_ssim(before, after, rects_px),
            ))

            image_stream = out.make_stream(after.tobytes())
            image_stream.Type = Name("/XObject")
            image_stream.Subtype = Name("/Image")
            image_stream.Width = after.size[0]
            image_stream.Height = after.size[1]
            image_stream.ColorSpace = Name("/DeviceRGB")
            image_stream.BitsPerComponent = 8
            content_ops = [
                f"q {geom.width_pt:.2f} 0 0 {geom.height_pt:.2f} "
                f"0 0 cm /Im1 Do Q"
            ]
            resources = Dictionary(
                XObject=Dictionary(Im1=image_stream)
            )
            if re_ocr:
                lines = _ocr_lines(ctx, after, page_no)
                kept = []
                for line in lines:
                    lx0, ly0, lx1, ly1 = [
                        float(v) for v in line["bbox"]
                    ]
                    if any(
                        lx0 < r[2] and lx1 > r[0]
                        and ly0 < r[3] and ly1 > r[1]
                        for r in rects_px
                    ):
                        continue
                    kept.append(line)
                graft = _invisible_text_content(
                    out, kept, geom, after.size
                )
                if graft is not None:
                    text_ops, font = graft
                    content_ops.append(text_ops.decode("ascii"))
                    resources.Font = Dictionary(F1=font)
            page = out.make_indirect(Dictionary(
                Type=Name("/Page"),
                MediaBox=pikepdf.Array(
                    [0, 0, geom.width_pt, geom.height_pt]
                ),
                CropBox=pikepdf.Array(
                    [0, 0, geom.width_pt, geom.height_pt]
                ),
                Resources=resources,
                Contents=out.make_stream(
                    "\n".join(content_ops).encode("ascii")
                ),
            ))
            out.pages.append(pikepdf.Page(page))

        # Fresh document: no Info entries, no metadata stream.
        try:
            for key in list(out.docinfo.keys()):
                del out.docinfo[key]
        except Exception:
            pass
        buf = io.BytesIO()
        out.save(buf, compress_streams=True)
        data = buf.getvalue()

        # Detector re-run closures (regex + pii), respecting the
        # same semantics as location.
        find = _find()
        regex_finders = []
        pii_categories: list[str] = []
        for target in targets:
            if target["kind"] == "regex":
                pattern = target["pattern"]
                if not target.get("case_sensitive", True):
                    pattern = "(?i)" + pattern
                compiled = find.compile_regex(pattern)
                compiled.begin_op()
                regex_finders.append(
                    lambda text, c=compiled: [
                        (s, e) for s, e in c.finditer(text) if e > s
                    ]
                )
            elif target["kind"] == "pii":
                pii_categories.extend(_pii_categories(target))
        pii_detector = None
        if pii_categories:
            cats = sorted(set(pii_categories))
            pii_detector = lambda text: _pii_spans(  # noqa: E731
                text, cats, deadline
            )
        tmp_dir = Path(getattr(ctx, "tmp_dir", "") or "") or None
        try:
            report = engine.verify_output(
                data,
                needles=needles,
                word_needles=stats["word_needles"],
                insensitive_needles=stats["insensitive_needles"],
                word_insensitive_needles=(
                    stats["word_insensitive_needles"]
                ),
                regex_finders=regex_finders,
                pii_detector=pii_detector,
                affected_pages=affected,
                raster_checks=raster_checks,
                tmp_dir=tmp_dir,
            )
        except engine.ResidueError as exc:
            _fail(
                "redaction_residue",
                exc.detail
                + "; refusing to produce a redacted output that "
                "does not prove zero residue",
                hint="widen targets/scope or remove pages "
                "restrictions and retry",
            )
        return {
            "data": data,
            "redacted_regions": total_regions,
            "affected_pages": affected,
            "verification_report": report,
            "page_count": doc.page_count,
            "matched_targets": stats["matched_targets"],
        }


# --- op entry -------------------------------------------------------------


def _produced(
    ctx: Any, name: str, data: bytes, role: str, retention: str
) -> dict[str, Any]:
    staging = Path(ctx.staging_dir)
    staging.mkdir(parents=True, exist_ok=True, mode=0o700)
    target = staging / name
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(data)
    return {
        "rel_path": name,
        "sha256": hashlib.sha256(data).hexdigest(),
        "bytes": len(data),
        "media_type": "application/pdf",
        "role": role,
        "retention": retention,
        "label": name,
    }


def run(ctx: Any) -> dict[str, Any]:
    args = ctx.args or {}
    unknown = sorted(set(args) - _ARG_KEYS)
    if unknown:
        _fail(
            "validation_failed",
            f"document_redact does not accept: {', '.join(unknown)}",
        )
    for key in args:
        if "password" in key and not key.endswith("_ref"):
            _fail(
                "validation_failed",
                "inline passwords are forbidden; use password_ref",
            )
    mode = args.get("mode")
    if mode not in ("preview", "apply"):
        _fail("validation_failed", "mode must be preview|apply")
    source = args.get("source")
    if not isinstance(source, str) or not _ARTIFACT_RE.match(source):
        _fail(
            "path_outside_roots",
            "source must be an artifact id; host paths are not "
            "accepted by the worker",
        )
    targets = _validate_targets(args.get("targets"))
    scope = args.get("scope", "affected_pages")
    if scope not in ("affected_pages", "all_pages"):
        _fail(
            "validation_failed",
            "scope must be affected_pages|all_pages",
        )
    dpi = args.get("dpi", 300)
    if (
        isinstance(dpi, bool)
        or not isinstance(dpi, int)
        or not (150 <= dpi <= 600)
    ):
        _fail("validation_failed", "dpi must be integer 150..600")
    re_ocr = args.get("re_ocr", True)
    if not isinstance(re_ocr, bool):
        _fail("validation_failed", "re_ocr must be boolean")
    explicit_bboxes = args.get("explicit_bboxes_only", False)
    if not isinstance(explicit_bboxes, bool):
        _fail(
            "validation_failed",
            "explicit_bboxes_only must be boolean",
        )
    if explicit_bboxes and any(
        t["kind"] != "bbox" for t in targets
    ):
        _fail(
            "validation_failed",
            "explicit_bboxes_only requires every target kind=bbox",
        )
    proto = _proto()
    try:
        binding_hash = proto.compute_preview_binding_hash(
            source, scope, dpi, re_ocr, targets
        )
    except Exception:
        _fail("validation_failed", "targets failed binding validation")
    if mode == "apply" and not explicit_bboxes:
        preview_id = args.get("preview_artifact_id")
        supplied = args.get("preview_binding_hash")
        if not isinstance(preview_id, str) or not _ARTIFACT_RE.match(
            preview_id
        ):
            _fail(
                "validation_failed",
                "apply requires preview_artifact_id from a "
                "preview run (or explicit_bboxes_only)",
                hint="run mode=preview first",
            )
        if supplied != binding_hash:
            _fail(
                "validation_failed",
                "preview_binding_hash does not match the apply "
                "source/scope/dpi/re_ocr/targets; re-run preview",
                hint="run mode=preview first",
            )

    ctx.progress(1, 3, "locate")
    result = redact_document(
        ctx,
        source=source,
        targets=targets,
        scope=scope,
        dpi=dpi,
        re_ocr=re_ocr,
        password_ref=args.get("password_ref"),
    )
    ctx.progress(2, 3, "verify")
    data = result["data"]
    if mode == "preview":
        # Distinct bytes from the apply output (see module
        # docstring): identical bytes could never be re-granted
        # derivative after the ephemeral preview grant.
        preview_data = data + (
            b"\n% remote-mcp redaction preview "
            b"(ephemeral; not the apply output)\n"
        )
        produced = _produced(
            ctx, "preview.pdf", preview_data,
            "preview", "ephemeral_sensitive",
        )
        preview_id = "sha256:" + produced["sha256"]
        payload: dict[str, Any] = {
            "job_id": _job_id(ctx),
            "state": "completed",
            "mode": "preview",
            "preview_artifact_id": preview_id,
            "preview_binding_hash": binding_hash,
            "redacted_regions": result["redacted_regions"],
            "verification_passed": True,
            "verification_report": result["verification_report"],
        }
    else:
        produced = _produced(
            ctx, "output.pdf", data, "output", "derivative"
        )
        payload = {
            "job_id": _job_id(ctx),
            "state": "completed",
            "mode": "apply",
            "output_artifact_id": "sha256:" + produced["sha256"],
            "redacted_regions": result["redacted_regions"],
            "verification_passed": True,
            "verification_report": result["verification_report"],
        }
        if args.get("preview_artifact_id"):
            payload["preview_artifact_id"] = args["preview_artifact_id"]
            payload["preview_binding_hash"] = binding_hash
            # The Go handler hard-deletes the consumed preview
            # after this job commits; the flag records that
            # consumption contract (verified in Go tests/store).
            payload["preview_deleted"] = True
    ctx.progress(3, 3, "done")
    return {"data": payload, "produced_files": [produced]}
