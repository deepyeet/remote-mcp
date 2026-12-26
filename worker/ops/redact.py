"""document_redact op (U3.3): preview-first fresh-PDF rebuild.

Invariants (plan v3 B-08):

- Never black-box overlay, never edit in place. The output is a
  brand-new ``pikepdf.Pdf.new()``: no Info/XMP, Outlines,
  Attachments/AF, AcroForm, OCProperties, Thumb, JavaScript,
  OpenAction, or incremental history is copied, by construction.
- Affected pages are rasterized (pypdfium2 at ``dpi``), burned
  with uniform black regions expanded by at least 3 pt, and
  embedded as lossless Flate RGB image XObjects. Optional
  post-burn OCR (``re_ocr``, default true) grafts an invisible
  text layer from the burned raster only. ``re_ocr`` with
  affected pages and no verified RapidOCR models fails closed
  ``model_missing``.
- Image/textless/Type3 pages are OCR-located before any copy
  decision: a page that draws an image (inline, XObject,
  nested form/pattern/soft-mask/Type3 CharProc, annotation
  appearance), selects a Type3 font (glyphs are arbitrary
  content streams; extractable text proves nothing about what
  they draw), or has rendered content but no extractable text
  is rendered and OCR'd against every text/regex/PII target,
  burning the whole OCR line a match touches (and any
  low-confidence line, which cannot be proven clean). Drawn
  native images are additionally OCR'd at native resolution,
  because the render cannot see a tiny, clipped, covered, or
  off-page image whose pixels a copied page would carry
  intact (large native images in overlapping tiles, so
  detection candidate caps cannot hide small text); a native
  match or unexaminable native image burns the page whole
  unless every placement of the matched image maps the
  matched native line inside an existing burn region --
  line-text equality with a render line is not proof, since
  the render line can be a duplicate while the native image
  sits tiny outside the burn. Anything the content scan
  cannot resolve likewise burns whole (or fails under a
  pages restriction): a clean OCR does not prove an
  unresolved carrier clean. The
  content scan's visited key includes the
  resources context, so a form first drawn under clean
  resources is re-examined under resources where its names
  resolve to an image/Type3 font. Page text and the residue
  proof cannot see pixels, so without this a target matched
  elsewhere -- or a PII target with no text-layer hit --
  copied a scanned secret untouched. If OCR cannot run
  (models missing, render/engine failure) the page burns
  whole instead of copying blind; an OCR match outside a
  target's ``pages`` restriction fails ``redaction_residue``
  like text residue there. OCR of the original is
  location-only, in memory; the grafted text layer still
  comes from the burned raster only.
- Unaffected pages (``scope=affected_pages``) are foreign-copied
  into the fresh document and deep-cleaned STRUCTURALLY, by
  allowlist, not denylist: every dict/stream in the copied graph
  is classified (page, resources, font, form/image XObject,
  ExtGState, colorspace, function, ...) and only that kind's
  allowlisted keys survive -- unknown/custom keys (vendor data,
  /Lang, /DA, /ID, /CharSet, PieceInfo/Metadata/OPI/ActualText/
  Alt/E/AA/AF/Annots/Thumb and every other hidden-channel key)
  are stripped wherever they sit, because they are not on the
  list. A dict/stream that cannot be classified (unknown
  Type/Subtype), an allowlisted key with an invalid structural
  value (unknown enum name, non-Adobe /Registry, unknown CID
  /Ordering, external stream reference /F), or optional content
  anywhere in the surviving graph promotes the page to affected
  (rasterized) instead of copying an unclassifiable carrier.
  The structural exemption from detectors is correspondingly
  narrow: only exact /Registry (Adobe) and known /Ordering
  values inside a CIDSystemInfo dict are exempt; /Lang, /DA,
  /ID and arbitrary Registry/Ordering values are ordinary
  detector haystacks. Unreferenced resource
  entries (every category, nested forms included) are pruned --
  a Resources/category dict shared across scopes or copied pages
  keeps the union of every scope's referenced names, pruned once
  after the last copied page. Parent/page back-references
  (/Parent, /P, /Pg) are likewise stripped from the copied graph
  (the copied page's own /Parent, the new Pages node, excepted),
  never followed there: their targets are outside the surviving
  page and must not be pulled into the fresh document. A page carrying
  inline marked-content ActualText/Alt/E/OC in a surviving
  content stream is likewise promoted: OC visibility
  cannot survive OCProperties removal, and inline property dicts
  cannot be stripped without rewriting content. A page whose
  surviving copied graph still contains a target match that page
  text location could not localize (hidden form text, a custom
  string, image-stream bytes) is burned whole rather than copied;
  so is a page where half of a long needle survives in an
  allowlisted carrier after the other half's carrier was
  stripped (a mixed-case word merely containing the half as a
  substring does not burn).
  ``scope=all_pages`` rasterizes every page.
- Target location searches visible AND hidden page text
  (whitespace-collapsed and dehyphenated forms included, mapped
  back to character boxes) and ALWAYS searches the whole
  document graph -- string values, Name values, dict keys,
  sibling- and recursively-joined container strings/names/keys
  (including a distinctive join that drops structural vocabulary
  so a token split across e.g. DeviceN colorant names is still
  contiguous) and content-stream operands, numeric code-point
  arrays, and every
  stream's binary bytes whole (detectors included; an
  unscannable stream burns a copied page rather than being
  head-truncated) with encoded runs decoded in place as a
  backstop -- hex/octal, base64/base32, percent, quoted-
  printable, HTML entities, unicode escapes, separated hex,
  decimal/U+ code lists, branching so one run's several
  encodings all decode and double encoding unwraps -- so
  encoded forms compose with case and whole-word semantics.
  Regex/PII detectors additionally run over a compact form
  that joins spaced digit groups, spaced email punctuation,
  and spaced passport prefixes. Compatibility equivalence holds
  everywhere: haystacks, needles, regex patterns, and detectors
  all run in NFKC form alongside the raw form (fullwidth,
  ligature, circled/superscript, halfwidth, and ideographic-
  space spellings are the same text as their ASCII/composed
  equivalents; the compatibility set is derived from
  unicodedata, not hand-enumerated ranges, and span mapping
  is per composition cluster so Hangul jamo sequences and
  kana+dakuten spellings compose like their syllable/voiced
  forms), with page/OCR spans mapped back to original
  character coordinates --
  for every text/regex/pii target, collecting every matched
  string as a verification needle, not just the first match of an
  otherwise-unmatched target. A text/regex target that matches
  nothing anywhere and a field target naming an unknown field
  fail closed (``validation_failed`` / ``form_field_unknown``):
  a typo must not silently publish. PII targets with no detector
  hits (OCR location included) are a successful no-op for that
  target. A ``pages``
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
  octal forms, split halves, split-form patterns), needle search
  and regex/PII detector re-run over extracted text, graph
  strings/names/keys/sibling joins, content operands, and every
  stream's binary bytes whole (truncation is residue; the
  verifier follows /Parent, /P, /Pg back-references the builder
  strips), clean object inventory (hidden-channel keys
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
# Copied-page stripping is allowlist-based (see
# redact_verify.classify_dict / allowed_keys): every key not
# allowlisted for its dict kind -- hidden-channel keys
# (PieceInfo/Metadata/OPI/ActualText/Alt/E/AA/AF/Annots/Thumb/
# StructParents/...), dates, and unknown vendor/custom keys
# alike -- is stripped from the copied graph.
# Optional-content carriers: stripping /OC would change visibility,
# so a surviving carrier promotes its page to raster instead.
_CARRIER_KEYS = {"/OC", "/OCProperties", "/OCGs", "/VE"}
_RESOURCE_CATEGORIES = (
    "Font", "XObject", "ExtGState", "ColorSpace", "Pattern",
    "Shading", "Properties",
)
# Back-references are stripped from copied graphs (never
# followed there: the target is outside the surviving page), so
# a copied page cannot pull an orphan structure parent, field
# parent, or other page into the fresh document. The page's own
# /Parent is the exception: after foreign copy it is the new
# document's Pages node, set by pikepdf on append.
_NO_FOLLOW_KEYS = {"/Parent", "/P", "/Pg"}
_MAX_WALK_STEPS = 500_000
_MAX_GRAPH_TEXT_CHARS = 16 << 20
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
    # Internal only (not in the frozen schema, so the Go/proto
    # boundary rejects it from external callers): the
    # publish_clean recipe sets it per input, because batch
    # targets legitimately match in some inputs and not others.
    # The recipe enforces the batch-level typo guard itself --
    # a text/regex target matching in no input fails the job.
    "_allow_no_match",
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


# A PII span is printable text (digits, letters, separators,
# CJK labels); in a large binary haystack (raster/font bytes) it
# lies inside a printable run, and it cannot cross a
# non-printable byte in the identity form (separators are
# printable whitespace/punctuation; UTF-16 forms arrive as their
# own haystack variant). Scanning every PII pattern over
# megabytes of binary is the dominant detector cost, so large
# texts are scanned as their joined printable runs -- whole, no
# truncation -- with span offsets mapped back to the haystack.
_PII_LARGE_TEXT = 262_144
_PII_RUN_SEPARATOR = "\n\x00\n"


def _pii_spans(
    text: str,
    categories: list[str],
    deadline: Any,
    _joined: bool = False,
):
    # Repeat-group padding defeats detector boundaries in the
    # whole text at any size and any padding length from one
    # repeat up (XX...card...YY), so padded text also scans
    # its salvaged plausible runs; a salvage cap there fails
    # closed below.
    padded = bool(
        not _joined
        and re.search(r"(.)\1{1,}", text, re.DOTALL)
    )
    run_spans: list[tuple[int, int, str]] = []
    if (len(text) > _PII_LARGE_TEXT or padded) and not _joined:
        runs: list[tuple[int, int, int]] = []  # joined, orig, len
        parts: list[str] = []
        joined_len = 0
        plausible, plausible_truncated = (
            _verify_engine().plausible_text_runs_status(text, deadline)
        )
        if plausible_truncated:
            # A triplet-salvage cap cut the plausible-run set
            # short: the unscanned remainder may carry the
            # value, so report a whole-text span (burn/match)
            # instead of trusting the partial runs.
            return (
                [(0, len(text), categories[0])]
                if categories else []
            )
        for orig_start, run in plausible:
            if parts:
                joined_len += len(_PII_RUN_SEPARATOR)
            runs.append((joined_len, orig_start, len(run)))
            parts.append(run)
            joined_len += len(run)
        if not parts:
            if len(text) > _PII_LARGE_TEXT:
                return []
        joined = _PII_RUN_SEPARATOR.join(parts)
        if deadline is not None:
            deadline.check()
        spans: list[tuple[int, int, str]] = []
        seen: set[tuple[int, int, str]] = set()
        import bisect

        joined_starts = [entry[0] for entry in runs]

        def map_offset(offset: int) -> int:
            index = bisect.bisect_right(joined_starts, offset) - 1
            if index < 0:
                return offset
            joined_start, orig_start, run_len = runs[index]
            return orig_start + min(offset - joined_start, run_len)

        for start, end, category in (
            _pii_spans(joined, categories, deadline, _joined=True)
            if parts else []
        ):
            key = (map_offset(start), map_offset(end - 1) + 1, category)
            if key[1] > key[0] and key not in seen:
                seen.add(key)
                spans.append(key)
        spans.sort()
        out: list[tuple[int, int, str]] = []
        occupied = -1
        for start, end, category in spans:
            if start < occupied:
                continue
            out.append((start, end, category))
            occupied = end
        if len(text) > _PII_LARGE_TEXT:
            return out
        run_spans = out
    core = _core()
    engine = _verify_engine()
    core_cats = [c for c in categories if c in core.PII_CATEGORIES]
    spans: list[tuple[int, int, str]] = []
    if core_cats:
        spans.extend(core.pii_spans(text, core_cats, deadline))
    spans.extend(engine.extra_pii_spans(
        text, categories, deadline
    ))
    spans.extend(run_spans)
    spans.sort()
    out = []
    occupied = -1
    for start, end, category in spans:
        if start < occupied:
            continue
        out.append((start, end, category))
        occupied = end
    return out


class _RegexFinder:
    """A regex target compiled in raw and NFKC pattern forms.

    Compatibility equivalence applies to the pattern as well as
    the haystack: a pattern written with fullwidth literals or
    classes must match ASCII text, and an ASCII pattern must
    match fullwidth text (callers search the NFKC haystack form
    alongside the raw form). The NFKC pattern is an additional
    finder, never a replacement: if normalizing the pattern
    makes it uncompilable (a compatibility character as a class
    range endpoint), the raw pattern over the NFKC haystack
    still runs.
    """

    def __init__(self, pattern: str) -> None:
        find = _find()
        engine = _verify_engine()
        self._finders = [find.compile_regex(pattern)]
        folded = engine.nfkc(pattern)
        if folded != pattern:
            try:
                self._finders.append(find.compile_regex(folded))
            except Exception:
                pass

    def begin_op(self) -> None:
        for finder in self._finders:
            finder.begin_op()

    def finditer(self, text: str) -> list[tuple[int, int]]:
        spans: set[tuple[int, int]] = set()
        for finder in self._finders:
            spans.update(finder.finditer(text))
        return sorted(spans)


def _compile_regex_target(target: dict[str, Any]) -> _RegexFinder:
    pattern = target["pattern"]
    if not target.get("case_sensitive", True):
        pattern = "(?i)" + pattern
    finder = _RegexFinder(pattern)
    finder.begin_op()
    return finder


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


def _normalized_with_maps(
    text: str, mode: str
) -> tuple[str, list[int], list[int]]:
    """NFKC whitespace-collapsed/compact form plus origin maps.

    ``collapse``: dehyphenate, whitespace runs become one space.
    ``compact``: dehyphenate, whitespace removed entirely (a
    token split across lines/strings with no space). The text is
    NFKC-normalized first (fullwidth/ligature/circled forms are
    the same text as their ASCII/composed equivalents), and the
    maps give the original character span behind each normalized
    character, so a normalized match localizes to the original
    character boxes.
    """
    engine = _verify_engine()
    folded, starts, ends = engine.nfkc_with_map(text)
    out: list[str] = []
    out_starts: list[int] = []
    out_ends: list[int] = []
    i = 0
    pending_space: tuple[int, int] | None = None
    while i < len(folded):
        ch = folded[i]
        if ch == "\u00ad":
            i += 1
            continue
        if ch in "\u2010\u2011\u2212":
            ch = "-"
        if ch == "-" and i + 1 < len(folded) and (
            folded[i + 1].isspace()
        ):
            # End-of-line hyphenation: drop hyphen + whitespace.
            i += 1
            while i < len(folded) and folded[i].isspace():
                i += 1
            continue
        if ch.isspace():
            if mode == "collapse" and out and pending_space is None:
                pending_space = (starts[i], ends[i])
            i += 1
            continue
        if pending_space is not None:
            out.append(" ")
            out_starts.append(pending_space[0])
            out_ends.append(pending_space[1])
            pending_space = None
        out.append(ch)
        out_starts.append(starts[i])
        out_ends.append(ends[i])
        i += 1
    return "".join(out), out_starts, out_ends


def _map_span(
    index_map: list[int], start: int, end: int, text_len: int,
    ends: list[int] | None = None,
) -> tuple[int, int]:
    if not index_map or start >= len(index_map):
        return (text_len, text_len)
    orig_start = index_map[max(0, start)]
    last = min(end, len(index_map)) - 1
    orig_end = ends[last] if ends is not None else index_map[last] + 1
    return (orig_start, max(orig_end, orig_start))


def _spans_in_text(
    text: str, query: str, case_sensitive: bool, whole_word: bool
) -> list[tuple[int, int]]:
    """Text-target spans: exact/casefold, NFKC, normalized forms.

    The needle is NFKC-normalized for the NFKC/collapse/compact
    forms and the haystack likewise, so a fullwidth query finds
    ASCII text and an ASCII query finds fullwidth/ligatured text,
    with spans mapped back to original character coordinates.
    Case sensitivity still applies after NFKC.
    """
    engine = _verify_engine()
    find = _find()
    spans = list(_text_spans(text, query, case_sensitive, whole_word))
    folded, starts, ends = engine.nfkc_with_map(text)
    folded_query = engine.nfkc(query)
    if folded != text or folded_query != query:
        if case_sensitive:
            haystack, needle = folded, folded_query
            fold_map = list(range(len(folded)))
        else:
            haystack, fold_map = find.casefold_map(folded)
            needle = folded_query.casefold()
        pos = 0
        while needle:
            found = haystack.find(needle, pos)
            if found < 0:
                break
            fold_span = find.folded_span(
                fold_map, found, found + len(needle), len(folded)
            )
            span = _map_span(
                starts, fold_span[0], fold_span[1], len(text), ends
            )
            if span[1] > span[0] and (
                not whole_word
                or _word_boundary_ok(text, span[0], span[1])
            ):
                spans.append(span)
            pos = found + max(1, len(needle))
    modes = ["collapse"] if whole_word else ["collapse", "compact"]
    for mode in modes:
        normalized, index_map, end_map = _normalized_with_maps(
            text, mode
        )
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
                index_map, norm_span[0], norm_span[1], len(text),
                end_map,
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
    """Regex/PII spans over original + NFKC + collapsed + compact.

    Compact (all whitespace removed, mapped back to character
    boxes) catches spaced digit groups and spaced email
    punctuation on the page itself; the identity-spacing NFKC
    form catches fullwidth email/card/date/address values whose
    spacing a collapse would change; graph/verify detector
    re-runs use the targeted ``detector_compact`` form (also
    NFKC-based) alongside identity and NFKC forms.
    """
    engine = _verify_engine()
    spans = [(s, e) for s, e in finder(text) if e > s]
    folded, starts, ends = engine.nfkc_with_map(text)
    if folded != text:
        for s, e in finder(folded):
            if e > s:
                spans.append(
                    _map_span(starts, s, e, len(text), ends)
                )
    for mode in ("collapse", "compact"):
        normalized, index_map, end_map = _normalized_with_maps(
            text, mode
        )
        if normalized and normalized != text:
            for s, e in finder(normalized):
                if e > s:
                    spans.append(
                        _map_span(
                            index_map, s, e, len(text), end_map
                        )
                    )
    return sorted(set(spans))


def _document_graph(
    doc: Any, deadline: Any = None
) -> dict[str, Any]:
    """Whole-graph texts/streams for always-on target search.

    Every indirect object is a start node, orphans included: a
    target occurring only in an unreferenced object still counts
    as matched (the fresh rebuild strips it) and becomes a
    needle the residue proof covers.
    """
    empty = {
        "texts": [], "detector_texts": [], "raw_stream_objs": [],
        "truncated": False, "text_truncated": False,
    }
    pdf = doc._pdf
    if pdf is None:
        return empty
    engine = _verify_engine()
    return engine.extract_graph_texts(
        engine.graph_start_nodes(pdf), deadline
    )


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

    Every stream's binary bytes are searched whole, one stream
    at a time -- text targets (case/whole-word composed over
    hex/octal-run-decoded forms) and regex/PII detectors alike,
    image/font/binary streams included. A stream that cannot be
    scanned whole sets ``truncated``: a copied page then burns
    rather than trusting a head-truncated scan.
    """
    core = _core()
    engine = _verify_engine()
    texts = graph.get("texts", [])
    detector_texts = graph.get("detector_texts", [])
    transforms = {
        "identity": lambda t: t,
        "nfkc": engine.nfkc,
        "collapse": engine.normalize_collapse,
        "compact": engine.normalize_compact,
    }

    def variants_of(
        haystacks: list[str],
    ) -> list[tuple[str, str]]:
        out: list[tuple[str, str]] = []
        seen: set[tuple[str, str]] = set()
        for text in haystacks:
            deadline.check()
            collapse = engine.normalize_collapse(text)
            entries = [
                ("identity", text),
                ("collapse", collapse),
                ("compact", collapse.replace(" ", "")),
            ]
            folded = engine.nfkc(text)
            if folded != text:
                entries.append(("nfkc", folded))
            for kind, variant in entries:
                if variant and (kind, variant) not in seen:
                    seen.add((kind, variant))
                    out.append((kind, variant))
        return out

    def detector_variants_of(haystacks: list[str]) -> list[str]:
        out: list[str] = []
        seen: set[str] = set()
        for text in haystacks:
            deadline.check()
            if not text or text in seen:
                continue
            for variant in (
                text,
                engine.nfkc(text),
                engine.normalize_collapse(text),
                engine.detector_compact(text),
            ):
                if variant and variant not in seen:
                    seen.add(variant)
                    out.append(variant)
        return out

    variant_texts = variants_of(texts)
    detector_variants = detector_variants_of(detector_texts)

    matched: set[int] = set()
    needles: list[str] = []
    word_needles: list[str] = []
    insensitive: list[str] = []
    word_insensitive: list[str] = []
    needle_targets: dict[str, set[int]] = {}
    truncated = bool(graph.get("truncated"))

    def add_needle(value: str, whole_word: bool,
                   case_insensitive: bool,
                   t_index: int = -1) -> None:
        if not value or len(value) > 512:
            return
        if t_index >= 0:
            needle_targets.setdefault(value, set()).add(t_index)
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

    active: list[tuple[int, dict[str, Any]]] = []
    for t_index, target in enumerate(targets):
        if target["kind"] not in ("text", "regex", "pii"):
            continue
        if page_no is not None:
            pages = core.parse_pages(target.get("pages"), page_count)
            if page_no not in pages:
                continue
        active.append((t_index, target))

    def match_text(
        t_index: int,
        target: dict[str, Any],
        variants: list[tuple[str, str]],
    ) -> None:
        query = target["query"]
        case_sensitive = bool(target.get("case_sensitive", False))
        whole_word = bool(target.get("whole_word", False))
        for v_kind, variant in variants:
            if whole_word and v_kind == "compact":
                continue
            needle = transforms[v_kind](query)
            if not needle:
                continue
            flags = 0 if case_sensitive else re.IGNORECASE
            if not case_sensitive and engine.casefold_expansion_risk(
                variant, needle
            ):
                # ß/ligature expansion: search the casefolded
                # form (matched substring is then the folded
                # form, which the proof also searches folded).
                folded_variant = variant.casefold()
                folded_needle = needle.casefold()
                if whole_word:
                    hit = re.search(
                        r"(?<![0-9A-Za-z_])"
                        + re.escape(folded_needle)
                        + r"(?![0-9A-Za-z_])",
                        folded_variant,
                    )
                else:
                    hit = re.search(
                        re.escape(folded_needle), folded_variant
                    )
                if hit:
                    matched.add(t_index)
                    add_needle(
                        folded_variant[hit.start():hit.end()],
                        whole_word, True, t_index,
                    )
                    add_needle(query, whole_word, True, t_index)
                    return
                continue
            if whole_word:
                hit = re.search(
                    r"(?<![0-9A-Za-z_])"
                    + re.escape(needle)
                    + r"(?![0-9A-Za-z_])",
                    variant,
                    flags,
                )
                if hit:
                    matched.add(t_index)
                    add_needle(
                        variant[hit.start():hit.end()],
                        True, not case_sensitive, t_index,
                    )
                    add_needle(
                        query, True, not case_sensitive, t_index
                    )
                    return
            elif re.search(re.escape(needle), variant, flags):
                matched.add(t_index)
                add_needle(
                    query, False, not case_sensitive, t_index
                )
                return

    def match_detector(
        t_index: int,
        target: dict[str, Any],
        variants: list[str],
    ) -> None:
        if target["kind"] == "regex":
            finder = regexes[t_index].finditer
            for variant in variants:
                for s, e in finder(variant):
                    if e > s:
                        matched.add(t_index)
                        add_needle(variant[s:e], False, False, t_index)
        else:
            categories = _pii_categories(target)
            for variant in variants:
                for s, e, _cat in _pii_spans(
                    variant, categories, deadline
                ):
                    if e > s:
                        matched.add(t_index)
                        add_needle(variant[s:e], False, False, t_index)

    for t_index, target in active:
        deadline.check()
        if target["kind"] == "text":
            match_text(t_index, target, variant_texts)
        else:
            match_detector(t_index, target, detector_variants)

    # Whole binary stream bytes, one stream at a time.
    need_detector = any(
        target["kind"] != "text" for _i, target in active
    )
    for stream in graph.get("raw_stream_objs", []):
        deadline.check()
        haystacks = engine.raw_stream_haystacks(
            stream, need_detector=need_detector,
            deadline=deadline,
        )
        if haystacks is None:
            truncated = True
            continue
        if not active:
            continue
        stream_detector = detector_variants_of(
            haystacks["detector"]
        )
        for t_index, target in active:
            deadline.check()
            if target["kind"] == "text":
                if t_index in matched:
                    continue
                query = target["query"]
                case_sensitive = bool(
                    target.get("case_sensitive", False)
                )
                whole_word = bool(target.get("whole_word", False))
                pattern = engine.split_needle_pattern(
                    query, whole_word, not case_sensitive
                )
                folded_query = engine.nfkc(query)
                folded_pattern = (
                    engine.split_needle_pattern(
                        folded_query, whole_word,
                        not case_sensitive,
                    )
                    if folded_query != query else pattern
                )
                for haystack in haystacks["needle"]:
                    hit = None
                    hit_text = haystack
                    if not case_sensitive and (
                        engine.casefold_expansion_risk(
                            haystack, query
                        )
                    ):
                        folded = haystack.casefold()
                        hit = engine.split_needle_pattern(
                            query.casefold(), whole_word, False
                        ).search(folded)
                        hit_text = folded
                    if hit is None:
                        hit = pattern.search(haystack)
                        hit_text = haystack
                    if hit is None and folded_pattern is not pattern:
                        # Query written fullwidth, stream ASCII.
                        hit = folded_pattern.search(haystack)
                        hit_text = haystack
                    if hit is None and engine.compat_present(
                        haystack
                    ):
                        # Stream written fullwidth/ligatured,
                        # query ASCII: search the NFKC copy,
                        # gated so raster bytes are not
                        # normalized wholesale.
                        folded_haystack = engine.nfkc(haystack)
                        hit = folded_pattern.search(folded_haystack)
                        hit_text = folded_haystack
                    if hit:
                        matched.add(t_index)
                        add_needle(
                            hit_text[hit.start():hit.end()]
                            if whole_word else query,
                            whole_word, not case_sensitive, t_index,
                        )
                        add_needle(
                            query, whole_word, not case_sensitive,
                            t_index,
                        )
                        break
            else:
                match_detector(t_index, target, stream_detector)

    return {
        "matched": matched,
        "needles": needles,
        "word_needles": word_needles,
        "insensitive_needles": insensitive,
        "word_insensitive_needles": word_insensitive,
        "needle_targets": needle_targets,
        "truncated": truncated,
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
    apply the allowlist (``redact_verify.classify_dict`` /
    ``allowed_keys``) to every dict/stream in the graph: unknown
    custom keys are stripped, unknown dict/stream kinds and
    invalid enum/structural values are carriers that promote
    the page to raster. The same traversal drives both so scan
    and clean cannot drift. Each visit returns the surviving
    subtree's scalar sequence (keys, string/Name values, content
    operands) so recursive joined haystacks cover tokens split
    across nested containers.
    """

    def __init__(
        self,
        mutate: bool,
        deferred: dict[Any, list[Any]] | None = None,
        deadline: Any = None,
    ) -> None:
        self.mutate = mutate
        self.deadline = deadline
        self.engine = _verify_engine()
        self.texts: list[str] = []
        self.detector_texts: list[str] = []
        self.raw_stream_objs: list[Any] = []
        self.carrier = False
        self.overflow = False
        self._seen_texts: set[str] = set()
        self._seen_detector: set[str] = set()
        self._seen_stream_ogs: set[tuple[int, int]] = set()
        self._total_chars = 0
        self._steps = 0
        # Sequence cache keyed by object AND context (context
        # key, parent kind, inherited-resources identity): the
        # same shared dict/stream reached in a second context
        # must be re-walked under that context's allowlist and
        # scope, not served the first context's sequence (which
        # also skipped its strip/carrier checks in mutate mode).
        self._sequence_cache: dict[
            tuple[Any, ...], list[tuple[str, bool]]
        ] = {}
        self._visiting: set[tuple[int, int]] = set()
        # Deferred resource pruning, keyed by category-dict
        # identity: [category dict, names union]. A category dict
        # shared across scopes or across copied pages (same
        # Resources dict, or same category dict under different
        # Resources) must keep the union of every scope's names;
        # pruning per scope/page would delete entries another
        # scope/page still references. The caller may pass one
        # registry shared across all copied pages and prune once
        # at the end (see _prune_deferred).
        self._deferred: dict[Any, list[Any]] = (
            deferred if deferred is not None else {}
        )
        self._owns_deferred = deferred is None

    # -- collection ---------------------------------------------------

    def _add_text(
        self, text: str, detector: bool = True, _depth: int = 0
    ) -> None:
        if not text:
            return
        if text not in self._seen_texts:
            if (
                self._total_chars + len(text)
                > _MAX_GRAPH_TEXT_CHARS
            ):
                self.overflow = True
                self.carrier = True
                return
            self._seen_texts.add(text)
            self._total_chars += len(text)
            self.texts.append(text)
        if detector and text not in self._seen_detector:
            self._seen_detector.add(text)
            self.detector_texts.append(text)
        if _depth < 2:
            variants, variants_truncated = (
                self.engine._decoded_runs_status(text, self.deadline)
            )
            if variants_truncated:
                self.overflow = True
                self.carrier = True
            for variant in variants:
                self._add_text(variant, detector, _depth + 1)

    def _add_siblings(
        self,
        pairs: list[tuple[str | None, str | None, bool]],
    ) -> None:
        for text, detector in self.engine.sibling_join_texts(pairs):
            self._add_text(text, detector)

    def _add_recursive(
        self, sequences: list[list[tuple[str, bool]]]
    ) -> None:
        for sequence in sequences:
            for joined in self.engine.join_texts_from_sequences([
                [text for text, _det in sequence],
            ]):
                self._add_text(joined, False)
            for joined in self.engine.join_texts_from_sequences([
                [text for text, det in sequence if det],
            ]):
                self._add_text(joined, True)

    def _cap_sequence(
        self, seq: list[tuple[str, bool]],
    ) -> list[tuple[str, bool]]:
        if len(seq) > 8192:
            # The cap fails closed: dropping the middle silently
            # would let a token split across the dropped region
            # copy unjoined. Overflow burns the page whole.
            self.overflow = True
            self.carrier = True
            return seq[:4096] + seq[-4096:]
        return seq

    def _add_raw_obj(self, stream: Any) -> None:
        # Stream objects, not bytes: _match_graph processes each
        # stream's binary bytes whole, one at a time, and an
        # unscannable stream truncates (burns) instead of being
        # head-truncated here.
        try:
            og = stream.objgen
        except Exception:
            og = (0, 0)
        if og == (0, 0) or og not in self._seen_stream_ogs:
            if og != (0, 0):
                self._seen_stream_ogs.add(og)
            self.raw_stream_objs.append(stream)

    def _step(self) -> bool:
        self._steps += 1
        if self._steps % 1024 == 0 and self.deadline is not None:
            self.deadline.check()
        if self._steps > _MAX_WALK_STEPS:
            self.overflow = True
            self.carrier = True
            return False
        return True

    # -- entry content association -------------------------------------

    @staticmethod
    def _entry_contents(
        entry: Any,
    ) -> list[tuple[list[Any], Any]]:
        """[(content streams, own resources)] per node.

        A font entry is a tree: the selected Type0 node and
        each descendant node carry their own CharProcs and
        their own Resources, and glyph names resolve against
        the resources of the node that owns the glyph --
        never the first resources found in the tree. Only
        Type3 glyphs survive the copy (non-Type3 CharProcs/
        Resources are stripped), so only Type3 nodes
        contribute surviving content here; the OCR scan
        examines CharProcs on any font separately.
        """
        import pikepdf

        if isinstance(entry, pikepdf.Stream):
            subtype = str(entry.get("/Subtype", ""))
            obj_type = str(entry.get("/Type", ""))
            if subtype in ("/Form", "/Pattern") or (
                obj_type == "/Pattern"
            ):
                return [([entry], entry.get("/Resources"))]
            return []
        if not _is_dict_like(entry):
            return []
        out: list[tuple[list[Any], Any]] = []
        stack = [entry]
        seen: set[tuple[int, int]] = set()
        nodes = 0
        while stack and nodes < 64:
            node = stack.pop()
            if not _is_dict_like(node):
                continue
            nodes += 1
            try:
                og = node.objgen
            except Exception:
                og = (0, 0)
            if og != (0, 0):
                if og in seen:
                    continue
                seen.add(og)
            if str(node.get("/Subtype", "")) == "/Type3" and (
                "/CharProcs" in node
            ):
                charprocs = node.get("/CharProcs")
                streams = (
                    list(charprocs.values())
                    if _is_dict_like(charprocs) else []
                )
                out.append((streams, node.get("/Resources")))
            descendants = node.get("/DescendantFonts")
            if descendants is not None:
                try:
                    stack.extend(list(descendants))
                except Exception:
                    pass
        if out:
            return out
        smask = entry.get("/SMask")
        if _is_dict_like(smask):
            form = smask.get("/G")
            if isinstance(form, pikepdf.Stream):
                return [([form], form.get("/Resources"))]
        return []

    # -- scope handling --------------------------------------------------

    def _parse_content(
        self, content_objs: list[Any]
    ) -> tuple[dict[str, set[str]], bool, list[tuple[str, bool]]]:
        # Category-scoped referenced names: a name keeps alive
        # only entries in the category its operator references
        # (Tf -> Font, Do -> XObject, ...). The old union kept
        # an unreferenced XObject /F1 alive because a font /F1
        # was selected, copying its pixels unscanned.
        names: dict[str, set[str]] = {
            category: set() for category in _RESOURCE_CATEGORIES
        }
        parse_failed = False
        sequences: list[list[str]] = []
        sequence: list[tuple[str, bool]] = []
        for stream in content_objs:
            info = self.engine.content_stream_info(
                stream, self.deadline
            )
            for category, refs in info.get(
                "names_by_category", {}
            ).items():
                if category in names:
                    names[category].update(refs)
            for text in info["texts"]:
                self._add_text(text)
            if info.get("strings"):
                sequences.append(info["strings"])
            sequence.extend(
                (text, True)
                for text in info["strings"] + info["name_texts"]
            )
            if info["carrier"]:
                self.carrier = True
            if info["parse_failed"] or info.get("truncated"):
                parse_failed = True
                self.overflow = True
        # Token split across sibling content streams of one scope.
        if len(sequences) >= 2:
            flat = [text for seq in sequences for text in seq]
            if len(flat) >= 2:
                if sum(len(text) for text in flat) > (1 << 20):
                    self.overflow = True
                    self.carrier = True
                else:
                    self._add_text("".join(flat))
                    self._add_text(" ".join(flat))
        return names, parse_failed, sequence

    def visit_scope(
        self,
        content_objs: list[Any],
        resources: Any,
        inherited_resources: Any,
        scope_kind: str = "content",
    ) -> list[tuple[str, bool]]:
        if not self._step():
            return []
        import pikepdf

        for candidate in (resources, inherited_resources):
            if isinstance(candidate, pikepdf.Stream):
                # Resources must be a dictionary; a stream in
                # that slot carries bytes under allowlisted keys.
                self.carrier = True
                self.overflow = True
        effective = (
            resources if resources is not None
            else inherited_resources
        )
        names, _failed, sequence = self._parse_content(content_objs)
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
                    if entry_name not in names[category]:
                        continue
                    try:
                        og = entry.objgen
                    except Exception:
                        og = (0, 0)
                    key = (category, entry_name, og)
                    if key in expanded:
                        continue
                    contents = [
                        streams
                        for streams, subresources
                        in self._entry_contents(entry)
                        if streams and subresources is None
                    ]
                    if contents:
                        expanded.add(key)
                        sub_names, _f, sub_seq = self._parse_content(
                            [
                                stream
                                for streams in contents
                                for stream in streams
                            ]
                        )
                        sequence.extend(sub_seq)
                        for sub_category, refs in (
                            sub_names.items()
                        ):
                            if not refs <= names[sub_category]:
                                names[sub_category].update(refs)
                                added = True
            if not added:
                break
        for stream in content_objs:
            sequence.extend(
                self._visit_stream_dict(stream, effective, scope_kind)
            )
        # Inherited resources are scanned too (scan mode never
        # mutates the source; mutate mode sees them materialized
        # on the copied page): an invalid structural value or
        # carrier in an inherited font must promote the page,
        # not slip past scan and fail verification after copying.
        resources_to_visit = (
            resources if resources is not None else inherited_resources
        )
        if resources_to_visit is not None and not _is_dict_like(
            resources_to_visit
        ):
            self.carrier = True
            self.overflow = True
        elif resources_to_visit is not None and _is_dict_like(
            resources_to_visit
        ):
            sequence.extend(self._visit_resources(
                resources_to_visit, names, effective
            ))
        self._add_recursive([sequence])
        return self._cap_sequence(sequence)

    @staticmethod
    def _entry_resource_refs(
        entry: Any,
    ) -> dict[str, set[str]]:
        """Same-scope resource references from a surviving entry.

        An image/shading/pattern entry can reference a
        ColorSpace or Shading resource by name from its dict
        (``/ColorSpace /Cs1``, ``[/Indexed /Cs1 ...]``,
        ``/Shading /Sh1``) without any content operator naming
        it; category-scoped pruning must keep those alive in
        their own category, not via a name union.
        """
        import pikepdf

        refs: dict[str, set[str]] = {
            category: set() for category in _RESOURCE_CATEGORIES
        }

        def colorspace_ref(value: Any) -> None:
            refs["ColorSpace"].update(
                _verify_engine().colorspace_ref_names(value)
            )

        def walk(node: Any, depth: int) -> None:
            if depth > 4 or not _is_dict_like(node):
                return
            try:
                items = list(node.items())
            except Exception:
                return
            for key, value in items:
                if key in ("/Resources", "/CharProcs"):
                    # Own scope, visited separately.
                    continue
                if key == "/ColorSpace":
                    colorspace_ref(value)
                elif key == "/Shading":
                    if isinstance(value, pikepdf.Name):
                        refs["Shading"].add(str(value))
                    else:
                        walk(value, depth + 1)
                elif key in ("/SMask", "/Mask"):
                    walk(value, depth + 1)
                elif isinstance(value, pikepdf.Array):
                    # e.g. a ColorSpace-category entry that is
                    # itself [/Indexed /Cs1 ...], or
                    # /DescendantFonts [<<...>>].
                    colorspace_ref(value)
                    for item in value:
                        walk(item, depth + 1)

        if isinstance(entry, pikepdf.Array):
            colorspace_ref(entry)
        walk(entry, 0)
        return refs

    def _visit_resources(
        self, resources: Any,
        names_by_category: dict[str, set[str]], inherited: Any,
    ) -> list[tuple[str, bool]]:
        names: dict[str, set[str]] = {
            category: set(names_by_category.get(category, ()))
            for category in _RESOURCE_CATEGORIES
        }
        # Fixpoint: surviving entries referencing same-scope
        # ColorSpace/Shading resources keep those alive, and
        # newly surviving entries may reference more.
        if _is_dict_like(resources):
            for _round in range(16):
                added = False
                for category in _RESOURCE_CATEGORIES:
                    sub = resources.get("/" + category)
                    if not _is_dict_like(sub):
                        continue
                    for entry_name, entry in list(sub.items()):
                        if entry_name not in names[category]:
                            continue
                        for ref_category, refs in (
                            self._entry_resource_refs(entry).items()
                        ):
                            if not refs <= names[ref_category]:
                                names[ref_category].update(refs)
                                added = True
                if not added:
                    break
        sequence: list[tuple[str, bool]] = []
        pairs: list[tuple[str | None, str | None, bool]] = []
        allowed = self.engine.allowed_keys("resources") or set()
        for key in list(resources.keys()):
            if key in _CARRIER_KEYS:
                self.carrier = True
                if self.mutate and key in resources:
                    del resources[key]
                continue
            if key in _NO_FOLLOW_KEYS or key not in allowed:
                # Unknown custom Resources key: stripped, never
                # scanned as surviving.
                if self.mutate and key in resources:
                    del resources[key]
                continue
            key_text = key[1:] if key.startswith("/") else key
            self._add_text(key_text)
            self._add_text(key)
            if key[1:] in _RESOURCE_CATEGORIES:
                pairs.append((key_text, None, True))
                continue
            if not self.engine.value_ok(
                "resources", key, resources[key]
            ):
                # e.g. /ProcSet [/SECRET]: wrong-typed value in
                # an allowlisted Resources slot.
                self.carrier = True
                continue
            pairs.append((
                key_text,
                self.engine.scalar_text(resources[key]),
                True,
            ))
            sequence.append((key_text, True))
            sequence.extend(self.visit_node(
                resources[key], key, inherited,
                parent_kind="resources",
            ))
        self._add_siblings(pairs)
        for category in _RESOURCE_CATEGORIES:
            sub = resources.get("/" + category)
            if sub is None:
                continue
            if not _is_dict_like(sub):
                self.carrier = True
                continue
            import pikepdf

            if isinstance(sub, pikepdf.Stream):
                self.carrier = True
                continue
            entries = list(sub.items())
            # Surviving entry names are haystacks (a token can be
            # a resource name, or split across sibling names);
            # unreferenced entries are pruned, so they are not.
            entry_pairs: list[
                tuple[str | None, str | None, bool]
            ] = []
            for entry_name, entry in entries:
                if entry_name not in names[category]:
                    continue
                name_text = (
                    entry_name[1:]
                    if entry_name.startswith("/") else entry_name
                )
                self._add_text(name_text)
                self._add_text(entry_name)
                entry_pairs.append((
                    name_text,
                    self.engine.scalar_text(entry),
                    True,
                ))
            self._add_siblings(entry_pairs)
            if self.mutate:
                # Always defer, unioning names across every
                # scope and copied page that shares this dict.
                # Key by stable identity: an indirect category
                # dict by its objgen; a direct category dict by
                # its (indirect) parent Resources objgen +
                # category -- pikepdf wrappers for the same
                # direct dict have unstable id() across accesses,
                # and a direct dict cannot be shared between two
                # parents in the file. Both direct: find the
                # existing slot by underlying-object identity
                # (is_same_object_as) over the held wrappers --
                # keying by wrapper id split one dict into a
                # slot per scope, and pruning each slot in turn
                # deleted entries another scope still needed.
                try:
                    sub_og = sub.objgen
                except Exception:
                    sub_og = (0, 0)
                try:
                    resources_og = resources.objgen
                except Exception:
                    resources_og = (0, 0)
                # Slots are category-scoped: the same dict
                # object serving as two categories (or under
                # two Resources) gets one slot per category,
                # each holding only that category's referenced
                # names; _prune_deferred unions slots that
                # share one underlying dict before deleting.
                if sub_og != (0, 0):
                    defer_key: Any = ("cat", sub_og, category)
                    slot = self._deferred.setdefault(
                        defer_key, [sub, set(), category]
                    )
                elif resources_og != (0, 0):
                    defer_key = ("res", resources_og, category)
                    slot = self._deferred.setdefault(
                        defer_key, [sub, set(), category]
                    )
                else:
                    slot = None
                    for held in self._deferred.values():
                        if (
                            len(held) > 2
                            and held[2] == category
                            and _same_object(held[0], sub)
                        ):
                            slot = held
                            break
                    if slot is None:
                        slot = [sub, set(), category]
                        self._deferred[
                            ("direct-cat", object())
                        ] = slot
                slot[1].update(names[category])
            sequence.append((category, True))
            for entry_name, entry in entries:
                if entry_name in names[category]:
                    name_text = (
                        entry_name[1:]
                        if entry_name.startswith("/")
                        else entry_name
                    )
                    if not self.engine._NAME_VALUE_RE.match(
                        name_text
                    ) or not self.engine.entry_value_ok(
                        "resource_category",
                        "/" + category,
                        entry,
                    ):
                        # Surviving entry with a non-structural
                        # name or a wrong-typed value (a string
                        # font, a dict XObject): carrier.
                        self.carrier = True
                        continue
                    sequence.append((name_text, True))
                    sequence.extend(self.visit_node(
                        entry, "/" + category, inherited,
                        parent_kind="resource_category",
                    ))
        self._add_recursive([sequence])
        return self._cap_sequence(sequence)

    def _visit_resources_all(
        self, resources: Any, inherited: Any
    ) -> list[tuple[str, bool]]:
        """Resources with no known content scope: keep everything."""
        names: dict[str, set[str]] = {
            category: set() for category in _RESOURCE_CATEGORIES
        }
        if _is_dict_like(resources):
            for category in _RESOURCE_CATEGORIES:
                sub = resources.get("/" + category)
                if _is_dict_like(sub):
                    names[category].update(
                        str(k) for k in sub.keys()
                    )
        return self._visit_resources(resources, names, inherited)

    # -- generic graph ---------------------------------------------------

    def visit_node(
        self, obj: Any, context_key: str, inherited: Any,
        parent_kind: str = "", depth: int = 0,
    ) -> list[tuple[str, bool]]:
        if not self._step():
            return []
        if depth > 100:
            self.carrier = True
            self.overflow = True
            return []
        import pikepdf

        try:
            og = obj.objgen
        except Exception:
            og = (0, 0)
        # Inherited-resources identity is part of the context: a
        # shared form/Type3 scope under different inherited
        # resources keeps different entries alive. A direct
        # inherited dict has no stable identity (wrapper id can
        # be reused), so caching is bypassed for it.
        cacheable = True
        if inherited is None:
            inherited_key: Any = None
        else:
            try:
                inherited_og = inherited.objgen
            except Exception:
                inherited_og = (0, 0)
            if inherited_og != (0, 0):
                inherited_key = inherited_og
            else:
                inherited_key = None
                cacheable = False
        cache_key = (
            og, context_key, parent_kind, inherited_key,
        )
        if og != (0, 0):
            if cacheable and cache_key in self._sequence_cache:
                return self._sequence_cache[cache_key]
            if og in self._visiting:
                # Cycle through surviving keys (back-references
                # are stripped, so this is a custom loop): not
                # provably clean, promote rather than copy.
                self.carrier = True
                return []
            self._visiting.add(og)
        sequence: list[tuple[str, bool]] = []
        try:
            if isinstance(obj, pikepdf.String):
                structural = self.engine.structural_string(
                    parent_kind, context_key, str(obj)
                )
                try:
                    self._add_text(str(obj), not structural)
                    for variant in self.engine.decode_variants(
                        bytes(obj)
                    ):
                        self._add_text(variant, not structural)
                    sequence = [(str(obj), not structural)]
                except Exception:
                    self.carrier = True
                    self.overflow = True
            elif isinstance(obj, pikepdf.Name):
                text = self.engine.scalar_text(obj)
                if text:
                    self._add_text(text)
                    self._add_text("/" + text)
                    sequence = [(text, True)]
            elif isinstance(obj, pikepdf.Stream):
                sequence = self._visit_stream(
                    obj, context_key, inherited, parent_kind
                )
            elif isinstance(obj, pikepdf.Dictionary):
                sequence = self._visit_dict(
                    obj, context_key, inherited, parent_kind
                )
            elif isinstance(obj, pikepdf.Array):
                children = list(obj)
                self._add_siblings([
                    (None, self.engine.scalar_text(child), True)
                    for child in children
                ])
                child_sequences: list[list[tuple[str, bool]]] = []
                for index, value in enumerate(children):
                    child_context, child_parent = (
                        self.engine.array_element_context(
                            parent_kind, context_key, obj, index
                        )
                    )
                    child_sequences.append(self.visit_node(
                        value, child_context, inherited,
                        parent_kind=child_parent,
                        depth=depth + 1,
                    ))
                numeric = self._numeric_codes(obj)
                if numeric is not None and not any(child_sequences):
                    decoded = "".join(chr(n) for n in numeric)
                    if any(ch.isalpha() for ch in decoded):
                        self._add_text(decoded, True)
                        sequence = [(decoded, True)]
                else:
                    sequence = [
                        entry
                        for child_seq in child_sequences
                        for entry in child_seq
                    ]
                    self._add_recursive([sequence])
        except Exception:
            # An unreadable node in a copied page is not provably
            # clean: promote/burn rather than copy it blind.
            self.carrier = True
            self.overflow = True
            sequence = []
        finally:
            if og != (0, 0):
                self._visiting.discard(og)
        sequence = self._cap_sequence(sequence)
        if og != (0, 0) and cacheable:
            self._sequence_cache[cache_key] = sequence
        return sequence

    @staticmethod
    def _numeric_codes(obj: Any) -> list[int] | None:
        """Code points if ``obj`` is a pure numeric-code array."""
        import pikepdf

        codes: list[int] = []

        def walk(value: Any, depth: int) -> bool:
            if depth > 8:
                return False
            if isinstance(value, bool):
                return False
            if isinstance(value, int):
                codes.append(value)
                return True
            if isinstance(value, pikepdf.Array):
                return all(
                    walk(child, depth + 1) for child in list(value)
                )
            return False

        if not walk(obj, 0) or len(codes) < 4:
            return None
        if not all(32 <= code <= 126 for code in codes):
            return None
        return codes

    def _walk_dict_keys(
        self, obj: Any, inherited: Any, skip_keys: set[str],
        kind: str,
    ) -> list[tuple[str, bool]]:
        if str(obj.get("/Type", "")) in ("/OCG", "/OCMD"):
            self.carrier = True
        if "/Usage" in obj and "/Name" in obj:
            # Typeless OCG definition (no /Type to classify by).
            self.carrier = True
        allowed = self.engine.allowed_keys(kind)
        pairs: list[tuple[str | None, str | None, bool]] = []
        keyed: list[tuple[str, list[tuple[str, bool]]]] = []
        for key in list(obj.keys()):
            if key in skip_keys:
                continue
            if key in _CARRIER_KEYS:
                self.carrier = True
                if self.mutate and key in obj:
                    del obj[key]
                continue
            if key in _NO_FOLLOW_KEYS:
                # Strip, never follow: /Parent, /P, /Pg targets
                # are outside the surviving page graph and must
                # not be pulled into the fresh document.
                if self.mutate and key in obj:
                    del obj[key]
                continue
            if allowed is not None and key not in allowed:
                # Allowlist: unknown custom and hidden-channel
                # keys are stripped, not scanned as surviving.
                if self.mutate and key in obj:
                    del obj[key]
                continue
            if allowed is None and not (
                self.engine._NAME_VALUE_RE.match(
                    key[1:] if key.startswith("/") else key
                )
            ):
                # Arbitrary-name-table entry with a
                # non-structural name.
                self.carrier = True
                continue
            if not self.engine.value_ok(kind, key, obj[key]):
                # Invalid enum/structural value, wrong-typed
                # value, or external stream file in a surviving
                # slot: promote the page to raster rather than
                # copying it.
                self.carrier = True
                continue
            key_text = key[1:] if key.startswith("/") else key
            self._add_text(key_text)
            self._add_text(key)
            scalar = self.engine.scalar_text(obj[key])
            pairs.append((
                key_text,
                scalar,
                not self.engine.structural_string(kind, key, scalar),
            ))
            if key == "/Resources":
                resources = obj.get(key)
                child_seq: list[tuple[str, bool]] = []
                if _is_dict_like(resources):
                    child_seq = self._visit_resources_all(
                        resources, inherited
                    )
            elif kind == "colorants":
                child_seq = self.visit_node(
                    obj[key], "/ColorSpace", inherited,
                    parent_kind=kind,
                )
            elif kind == "dotgain":
                child_seq = self.visit_node(
                    obj[key], "/Function", inherited,
                    parent_kind=kind,
                )
            else:
                child_seq = self.visit_node(
                    obj[key], key, inherited, parent_kind=kind,
                )
            keyed.append((key_text, [(key_text, True)] + child_seq))
        self._add_siblings(pairs)
        orders = [
            keyed,
            sorted(keyed, key=lambda entry: entry[0]),
            list(reversed(keyed)),
            list(reversed(sorted(keyed, key=lambda entry: entry[0]))),
        ]
        sequences: list[list[tuple[str, bool]]] = []
        seen_orders: set[tuple[str, ...]] = set()
        for order in orders:
            order_key = tuple(k for k, _seq in order)
            if order_key in seen_orders:
                continue
            seen_orders.add(order_key)
            sequences.append([
                entry
                for _k, entry_seq in order
                for entry in entry_seq
            ])
        self._add_recursive(sequences)
        return self._cap_sequence(sequences[0]) if sequences else []

    def _visit_dict(
        self, obj: Any, context_key: str, inherited: Any,
        parent_kind: str = "",
    ) -> list[tuple[str, bool]]:
        kind = self.engine.classify_dict(obj, context_key, parent_kind)
        if kind is None:
            # Unknown/custom dict in a surviving slot.
            self.carrier = True
            return []
        subtype = str(obj.get("/Subtype", ""))
        if (
            (kind == "font" and subtype != "/Type3")
            or ("/CharProcs" in obj and kind != "font")
            or (
                kind == "font" and subtype == "/Type3"
                and "/CharProcs" not in obj
                and "/Resources" in obj
            )
        ):
            # Only Type3 glyphs render from CharProcs/font
            # Resources. On any other font they are an
            # unrendered carrier: strip both in the copy and
            # never keep-all visit the Resources (an
            # unreferenced image there copied unscanned by
            # OCR). The OCR scan still examines CharProcs
            # glyphs on any selected font before the copy
            # decision, per node resources.
            if self.mutate:
                for key in ("/CharProcs", "/Resources"):
                    if key in obj:
                        del obj[key]
            return self._walk_dict_keys(
                obj, inherited,
                {"/CharProcs", "/Resources"}, kind,
            )
        if "/CharProcs" in obj:
            sequence = self._walk_dict_keys(
                obj, inherited, {"/CharProcs", "/Resources"}, kind
            )
            charprocs = obj.get("/CharProcs")
            import pikepdf

            if not _is_dict_like(charprocs) or isinstance(
                charprocs, pikepdf.Stream
            ):
                self.carrier = True
                streams: list[Any] = []
            else:
                streams = list(charprocs.values())
                for entry_name in list(charprocs.keys()):
                    name_text = (
                        entry_name[1:]
                        if entry_name.startswith("/")
                        else entry_name
                    )
                    if not self.engine._NAME_VALUE_RE.match(
                        name_text
                    ) or not self.engine.entry_value_ok(
                        "charprocs", "/CharProcs",
                        charprocs[entry_name],
                    ):
                        self.carrier = True
                    self._add_text(name_text)
                    sequence.append((name_text, True))
            # This node own Resources scope its glyphs;
            # descendant nodes are visited (and scoped)
            # separately through DescendantFonts.
            sequence.extend(self.visit_scope(
                streams, obj.get("/Resources"), inherited,
                scope_kind="content",
            ))
            self._add_recursive([sequence])
            return self._cap_sequence(sequence)
        return self._walk_dict_keys(obj, inherited, set(), kind)

    def _visit_stream_dict(
        self, stream: Any, inherited: Any, kind: str
    ) -> list[tuple[str, bool]]:
        self._add_raw_obj(stream)
        skip = (
            {"/Resources"}
            if kind in ("form", "content", "pattern_tiling")
            else set()
        )
        return self._walk_dict_keys(stream, inherited, skip, kind)

    def _visit_stream(
        self, obj: Any, context_key: str, inherited: Any,
        parent_kind: str = "",
    ) -> list[tuple[str, bool]]:
        kind = self.engine.classify_dict(obj, context_key, parent_kind)
        if kind is None:
            # Unknown/custom stream in a surviving slot (e.g. an
            # XObject subtype that is neither Form nor Image):
            # promote to raster, preserving rendering.
            self.carrier = True
            self._add_raw_obj(obj)
            return []
        if kind in ("form", "pattern_tiling", "content"):
            return self.visit_scope(
                [obj], obj.get("/Resources"), inherited,
                scope_kind=kind,
            )
        # Binary bytes whole via _match_graph (detectors and
        # needle search, encoded runs decoded); no head-truncated
        # text variant and no text-like/subtype exemption.
        self._add_raw_obj(obj)
        return self._walk_dict_keys(obj, inherited, set(), kind)

    def finish(self) -> dict[str, Any]:
        if self.mutate and self._owns_deferred:
            _prune_deferred(self._deferred)
        return {
            "texts": self.texts,
            "detector_texts": self.detector_texts,
            "raw_stream_objs": self.raw_stream_objs,
            "carrier": self.carrier,
            "overflow": self.overflow,
            "truncated": self.overflow,
            "text_truncated": self.overflow,
        }


def _prune_deferred(deferred: dict[Any, list[Any]]) -> None:
    """Prune shared category dicts to their union of keep-names.

    Slots are category-scoped, but one underlying dict can
    hold several slots (shared across categories/scopes/
    pages): group slots by underlying-object identity and
    prune each dict once to the union of its slots' names --
    pruning slot by slot would delete entries another slot
    still references, and a name referenced only as a font
    must not keep a same-named entry in a distinct XObject
    dict alive.
    """
    groups: list[list[Any]] = []
    for slot in deferred.values():
        sub, keep_names = slot[0], slot[1]
        for group in groups:
            if _same_object(group[0], sub):
                group[1].update(keep_names)
                break
        else:
            groups.append([sub, set(keep_names)])
    for sub, keep_names in groups:
        for name in list(sub.keys()):
            if name not in keep_names and name in sub:
                del sub[name]


def _scan_copied_page(
    page: Any,
    mutate: bool = False,
    deferred: dict[Any, list[Any]] | None = None,
    deadline: Any = None,
) -> dict[str, Any]:
    """Scan (or deep-clean, ``mutate=True``) one page's graph.

    The page dict is allowlisted (``allowed_keys("page")``):
    unknown custom and hidden-channel page keys are
    stripped/skipped, content and resources go through
    scope-aware pruning, and every surviving page value is
    walked under the same allowlist. Inherited Resources are
    the effective scope when the page has none of its own.
    ``deferred`` is the shared-Resources pruning registry shared
    across all copied pages (pruned once by the caller to the
    union of keep-names); the page's own /Parent (the new Pages
    node after foreign copy) is kept, /P and /Pg are stripped.
    """
    import pikepdf

    walk = _CopiedPageWalk(mutate, deferred, deadline)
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
    sequence = walk.visit_scope(
        content_objs, resources, inherited, scope_kind="content"
    )
    pairs: list[tuple[str | None, str | None, bool]] = []
    allowed = walk.engine.allowed_keys("page") or set()
    for key in list(page.keys()):
        if key in ("/Contents", "/Resources", "/Parent"):
            continue
        if key in _CARRIER_KEYS:
            walk.carrier = True
            if mutate and key in page:
                del page[key]
            continue
        if key in _NO_FOLLOW_KEYS or key not in allowed:
            if mutate and key in page:
                del page[key]
            continue
        if not walk.engine.value_ok("page", key, page[key]):
            walk.carrier = True
            continue
        key_text = key[1:] if key.startswith("/") else key
        walk._add_text(key_text)
        walk._add_text(key)
        pairs.append((
            key_text,
            walk.engine.scalar_text(page[key]),
            True,
        ))
        sequence.append((key_text, True))
        sequence.extend(walk.visit_node(
            page[key], key, resources or inherited,
            parent_kind="page",
        ))
    walk._add_siblings(pairs)
    walk._add_recursive([sequence])
    return walk.finish()


def _half_occurrence_leaks(
    haystack: str, part: str, case_sensitive: bool
) -> bool:
    """True if ``part`` occurs as a leaked token half.

    Standalone occurrences leak. So do occurrences inside a
    larger all-caps/digit/underscore token (a glyph or colorant
    name carrying SECRETT inside SECRETTO) and digit halves
    inside a longer digit run. A half that is merely a
    substring of a larger mixed/lowercase alphabetic word
    ("INHERI" inside visible "Inherited") does not: that word
    is an ordinary survivor, not half a token.
    """
    if case_sensitive:
        text, needle = haystack, part
    else:
        text, needle = haystack.casefold(), part.casefold()
    pos = 0
    while True:
        found = text.find(needle, pos)
        if found < 0:
            return False
        end = found + len(needle)
        start = found
        while start > 0 and (
            haystack[start - 1].isalnum() or haystack[start - 1] == "_"
        ):
            start -= 1
        stop = end
        while stop < len(haystack) and (
            haystack[stop].isalnum() or haystack[stop] == "_"
        ):
            stop += 1
        containing = haystack[start:stop]
        if len(containing) <= len(part):
            return True
        if any(ch.isdigit() for ch in part):
            return True
        if containing == containing.upper() and any(
            ch.isalpha() for ch in containing
        ):
            return True
        pos = found + 1


def _surviving_half_leak(
    scan: dict[str, Any], halves: list[tuple[str, bool]],
    deadline: Any = None,
) -> bool:
    engine = _verify_engine()

    def leaks(text: str) -> bool:
        for part, case_sensitive in halves:
            if _half_occurrence_leaks(text, part, case_sensitive):
                return True
            folded_part = engine.nfkc(part)
            if folded_part != part and _half_occurrence_leaks(
                text, folded_part, case_sensitive
            ):
                return True
        if engine.compat_present(text):
            folded = engine.nfkc(text)
            for part, case_sensitive in halves:
                if _half_occurrence_leaks(
                    folded, engine.nfkc(part), case_sensitive
                ):
                    return True
        return False

    for text in scan.get("texts", []):
        if leaks(text):
            return True
    for stream in scan.get("raw_stream_objs", []):
        if deadline is not None:
            deadline.check()
        haystacks = engine.raw_stream_haystacks(
            stream, need_detector=False, deadline=deadline
        )
        if haystacks is None:
            return True
        for text in haystacks["needle"]:
            if leaks(text):
                return True
    return False


# --- OCR location for image / textless / Type3 pages ------------------
#
# Page text and the object graph cannot see text that exists only
# as pixels (a scanned page, an embedded screenshot), as Type3
# glyph content, or as vector outlines on a textless page. A
# text/regex/PII target that matched elsewhere -- or a PII
# target with no text-layer hit at all -- therefore used to copy
# such a page untouched and the residue proof, which also cannot
# see pixels, passed it. The contract now: every page that draws
# an image (inline, XObject, nested form/pattern/soft-mask/
# Type3 CharProc, annotation appearance), selects a Type3 font,
# or has rendered content but no extractable text is OCR-located
# against every text/regex/PII target before any copy/burn
# decision, burning the whole OCR line a match touches (OCR line
# boxes are not character boxes; proportional sub-boxes could
# under-burn), and every drawn native image is OCR'd at native
# resolution with a whole-page burn on match (the render cannot
# see tiny/clipped/covered/off-page pixels a copy would carry).
# If OCR cannot run (models missing, render or engine failure)
# the page burns whole instead of copying blind -- fail closed,
# visible in preview. Low-confidence OCR lines burn too: a
# misread secret is indistinguishable from a clean line at that
# confidence, so the proof cannot claim it clean.

_OCR_LOW_SCORE = 0.5


def _resource_entry(resources: Any, category: str, name: str) -> Any:
    try:
        table = resources.get("/" + category) if resources else None
        return table.get(name) if table is not None else None
    except Exception:
        return None


def _same_object(left: Any, right: Any) -> bool:
    """True identity for pikepdf wrappers (fresh wrapper per
    access, so ``is``/``id()`` never repeat for one direct
    object, and a freed wrapper's id can be reused by another).
    ``is_same_object_as`` compares the underlying object."""
    if left is right:
        return True
    try:
        return bool(left.is_same_object_as(right))
    except Exception:
        return False


_FINGERPRINT_UNIQUE = [0]


def _unique_fingerprint() -> Any:
    _FINGERPRINT_UNIQUE[0] += 1
    return ("unique", _FINGERPRINT_UNIQUE[0])


def _object_fingerprint(
    value: Any, budget: list[int], depth: int = 0,
    deadline: Any = None,
) -> Any:
    """Structural fingerprint of a direct PDF object.

    Indirect objects fingerprint by objgen (their content is
    fixed by identity). Direct dicts/arrays fingerprint
    recursively over every key/value, so a direct Type3 font
    dict and a direct Type1 font dict -- or direct ExtGState
    dicts whose SMask groups differ -- never collide the way
    the old (category, name, entry-type) fingerprint let them:
    a form first drawn under the clean direct dict masked the
    same form under the image-bearing one. Anything over the
    node/depth budget, unreadable, or unrecognized
    fingerprints as a fresh unique sentinel that equals
    nothing, forcing a rescan instead of a memo hit; ``id()``
    is never used (wrapper ids neither repeat nor stay unique
    after freeing).
    """
    import pikepdf

    if budget[0] <= 0 or depth > 32:
        return _unique_fingerprint()
    budget[0] -= 1
    if deadline is not None and budget[0] % 512 == 0:
        # Fingerprinting a large direct resources graph is
        # work the deadline must bound, not a free pass past
        # it; a timeout propagates (never a unique sentinel).
        deadline.check()
    try:
        og = value.objgen
    except Exception:
        og = (0, 0)
    if og != (0, 0):
        return ("indirect", og)
    try:
        if isinstance(value, pikepdf.Stream):
            try:
                declared = value.get("/Length")
                declared = (
                    int(declared) if declared is not None else None
                )
            except Exception:
                declared = None
            if declared is not None and declared > (1 << 20):
                return _unique_fingerprint()
            if deadline is not None:
                deadline.check()
            raw = value.read_raw_bytes()
            if len(raw) > (1 << 20):
                return _unique_fingerprint()
            return (
                "stream",
                tuple(sorted(
                    (str(key), _object_fingerprint(
                        item, budget, depth + 1, deadline
                    ))
                    for key, item in value.items()
                )),
                hashlib.sha256(raw).hexdigest(),
            )
        if isinstance(value, pikepdf.Dictionary):
            return ("dict", tuple(sorted(
                (str(key), _object_fingerprint(
                    item, budget, depth + 1, deadline
                ))
                for key, item in value.items()
            )))
        if isinstance(value, pikepdf.Array):
            return ("array", tuple(
                _object_fingerprint(
                    item, budget, depth + 1, deadline
                )
                for item in value
            ))
        if isinstance(value, pikepdf.Name):
            return ("name", str(value))
        if isinstance(value, pikepdf.String):
            return ("string", bytes(value))
    except Exception as exc:
        if getattr(exc, "error_code", None) == "timeout":
            raise
        return _unique_fingerprint()
    if value is None or isinstance(value, (bool, int, float)):
        return ("scalar", type(value).__name__, repr(value))
    # Decimal and any other scalar pikepdf hands back.
    return ("scalar", type(value).__name__, repr(value))


def _resources_fingerprint(
    resources: Any, state: dict[str, Any] | None = None,
    deadline: Any = None,
) -> Any:
    """Identity of the name-resolution context a stream runs in.

    Indirect resources are identified by objgen. Direct
    resources get a full structural fingerprint because
    pikepdf hands out a fresh wrapper object per access, so
    ``id()`` never repeats for the same direct dict -- and
    the same form stream drawn under two different direct
    resources dicts resolves its Do/Tf/gs names differently
    in each, including through direct entry dicts (a direct
    Type3 font, a direct ExtGState SMask group) whose
    contents the fingerprint must therefore cover whole.

    The fingerprint is cached per page scan by underlying-
    object identity (held wrappers, ``is_same_object_as``):
    recomputing it on every nested draw made a form drawn
    hundreds of times under one large direct resources dict
    re-walk and re-hash the whole graph per draw, with no
    deadline check inside -- a deadline/DoS hole. Identity
    caching is exact (same dict object, read-only scan), so
    even an over-budget fingerprint may be reused for the
    identical dict. The cached value is a digest, so memo-key
    hashing is O(1) instead of O(graph) per lookup.
    """
    if resources is None:
        return None
    try:
        og = resources.objgen
    except Exception:
        og = (0, 0)
    if og != (0, 0):
        return ("indirect", og)
    cache = (
        state.setdefault("fingerprint_cache", [])
        if state is not None else None
    )
    if cache is not None:
        for held, fingerprint in cache:
            if _same_object(held, resources):
                return fingerprint
    structural = _object_fingerprint(
        resources, [8192], deadline=deadline
    )
    fingerprint = (
        "direct",
        hashlib.sha256(repr(structural).encode()).hexdigest(),
    )
    if cache is not None and len(cache) < 128:
        cache.append((resources, fingerprint))
    return fingerprint


def _new_scan_state(deadline: Any = None) -> dict[str, Any]:
    return {
        "drawn_image": False,
        "type3": False,
        "unresolved": False,
        "image_cap": False,
        "deadline": deadline,
        "fingerprint_cache": [],
        "images": [],
        "image_keys": set(),
        "image_objects": [],
        "draw_counts": {},
        "placement_unknown": set(),
        "placements": {},
        "placement_valid": True,
        "mask_keys": {},
        "memo": {},
        "frames": [],
        "in_progress": set(),
        "steps": 0,
    }


def _image_key(state: dict[str, Any], entry: Any) -> Any:
    """Stable per-scan identity for a drawn native image.

    Indirect images key by objgen. Direct/inline images key
    by underlying-object identity searched over the objects
    the scan holds -- never ``id()``, whose wrapper neither
    repeats for the same image nor stays unique after the
    wrapper is freed.
    """
    import pikepdf

    if isinstance(entry, pikepdf.Stream):
        try:
            og = entry.objgen
        except Exception:
            og = (0, 0)
        if og != (0, 0):
            return ("xobject", og)
    for key, held in state["image_objects"]:
        if _same_object(held, entry):
            return key
    key = ("direct-image", object())
    state["image_objects"].append((key, entry))
    return key


def _touch_image(
    state: dict[str, Any], key: Any, placement_unknown: bool,
    placement: Any = None,
) -> None:
    state["draw_counts"][key] = (
        state["draw_counts"].get(key, 0) + 1
    )
    if placement_unknown:
        state["placement_unknown"].add(key)
        placement = None
    if placement is not None and state["placement_valid"]:
        state["placements"].setdefault(key, []).append(placement)
    for frame in state["frames"]:
        frame.add((key, placement))


def _collect_native_image(
    state: dict[str, Any], entry: Any,
    placement_unknown: bool = False,
    placement: Any = None,
) -> None:
    """Collect a drawn image XObject (and its SMask/Mask).

    Draw counts and placements are tracked per image
    (memoized form scans re-count and re-place their images
    on every draw) because a native OCR match is exempt from
    whole-page burn only when every placement of the image
    maps the matched native line inside a burn region; a
    repeated, tiny, pattern/annotation/Type3, or otherwise
    unplaced draw cannot prove that and burns whole.
    """
    import pikepdf

    key = _image_key(state, entry)
    _touch_image(state, key, placement_unknown, placement)
    for mask_key in state["mask_keys"].get(key, ()):
        _touch_image(
            state, mask_key, placement_unknown, placement
        )
    if key in state["image_keys"]:
        return
    if len(state["images"]) >= _MAX_NATIVE_IMAGES_PER_PAGE:
        # Cap early, at collection: a page drawing thousands
        # of distinct images must not accumulate them all
        # before the per-page cap check in the OCR pass.
        state["image_cap"] = True
        state["drawn_image"] = True
        return
    stack = [entry]
    mask_keys: list[Any] = []
    while stack:
        node = stack.pop()
        if not isinstance(node, pikepdf.Stream):
            continue
        node_key = _image_key(state, node)
        if node_key in state["image_keys"]:
            continue
        if len(state["images"]) >= _MAX_NATIVE_IMAGES_PER_PAGE:
            state["image_cap"] = True
            state["drawn_image"] = True
            break
        state["image_keys"].add(node_key)
        state["images"].append(node)
        if node is not entry:
            mask_keys.append(node_key)
            _touch_image(
                state, node_key, placement_unknown, placement
            )
        for mask_name in ("/SMask", "/Mask"):
            try:
                mask = node.get(mask_name)
            except Exception:
                mask = None
            if isinstance(mask, pikepdf.Stream):
                stack.append(mask)
    state["mask_keys"][key] = mask_keys


_IDENTITY_MATRIX = (1.0, 0.0, 0.0, 1.0, 0.0, 0.0)


def _matrix_compose(outer: Any, inner: Any) -> Any:
    """outer ∘ inner for PDF (a,b,c,d,e,f) matrices."""
    if outer is None or inner is None:
        return None
    oa, ob, oc, od, oe, of = outer
    ia, ib, ic, id_, ie, if_ = inner
    return (
        oa * ia + oc * ib,
        ob * ia + od * ib,
        oa * ic + oc * id_,
        ob * ic + od * id_,
        oa * ie + oc * if_ + oe,
        ob * ie + od * if_ + of,
    )


def _parse_matrix(value: Any) -> Any:
    try:
        numbers = [float(item) for item in value]
    except Exception:
        return None
    if len(numbers) != 6 or not all(
        math.isfinite(number) for number in numbers
    ):
        return None
    return tuple(numbers)


def _font_charproc_glyphs(
    font: Any, state: dict[str, Any],
) -> tuple[bool, list[tuple[Any, Any]]]:
    """(has CharProcs, [(glyph stream, node resources)]).

    CharProcs are scanned for ANY selected font, not only
    /Type3: a font dict declaring another subtype (or none)
    while carrying CharProcs glyph streams with drawn images
    copies those pixels intact, and the residue proof cannot
    see pixels -- subtype spoofing must not exempt them.
    Descendant fonts (Type0) are checked too, and each
    glyph resolves against the Resources of the node that
    owns it: collecting every glyph under the first
    Resources found in the tree scanned a descendant glyph
    under the parent clean resources while its own
    resources drew the secret image. Node/glyph counts are
    capped (over-cap is unresolved, burning whole) and the
    deadline is checked per node, so a crafted descendant
    tree cannot enumerate unbounded glyphs past it.
    """
    import pikepdf

    glyphs: list[tuple[Any, Any]] = []
    has_charprocs = False
    stack = [font]
    seen: set[tuple[int, int]] = set()
    nodes = 0
    deadline = state.get("deadline")
    while stack:
        if deadline is not None:
            deadline.check()
        node = stack.pop()
        nodes += 1
        if nodes > 64 or len(glyphs) > 4096:
            state["unresolved"] = True
            break
        if not _is_dict_like(node):
            state["unresolved"] = True
            continue
        try:
            og = node.objgen
        except Exception:
            og = (0, 0)
        if og != (0, 0):
            if og in seen:
                continue
            seen.add(og)
        try:
            node_resources = node.get("/Resources")
        except Exception:
            node_resources = None
            state["unresolved"] = True
        try:
            charprocs = node.get("/CharProcs")
        except Exception:
            charprocs = None
            state["unresolved"] = True
        if charprocs is not None:
            has_charprocs = True
            if not _is_dict_like(charprocs) or isinstance(
                charprocs, pikepdf.Stream
            ):
                state["unresolved"] = True
            else:
                try:
                    entries = list(charprocs.items())
                except Exception:
                    entries = []
                    state["unresolved"] = True
                if len(entries) > 4096:
                    state["unresolved"] = True
                    entries = entries[:4096]
                glyphs.extend(
                    (glyph, node_resources)
                    for _name, glyph in entries
                )
        try:
            descendants = node.get("/DescendantFonts")
        except Exception:
            descendants = None
        if descendants is not None:
            try:
                stack.extend(list(descendants)[:64])
                if len(list(descendants)) > 64:
                    state["unresolved"] = True
            except Exception:
                state["unresolved"] = True
    return has_charprocs, glyphs

def _content_scan(
    stream: Any, resources: Any, state: dict[str, Any],
    depth: int = 0, placement_unknown: bool = False,
    ctm: Any = _IDENTITY_MATRIX,
    ctm_stack: list[Any] | None = None,
) -> tuple[Any, list[Any]]:
    """Scan a content stream for pixel/outline text carriers.

    Records into ``state``: whether image pixels are drawn
    anywhere (inline, XObject, nested form/pattern/soft-mask/
    Type3 CharProc), every native image drawn (for OCR at
    native resolution -- the page render cannot see a tiny,
    clipped, covered, or off-page image whose pixels the
    copied page still carries), whether a Type3 font is
    selected (its glyphs are arbitrary content streams, so
    extractable text proves nothing about what they draw), and
    whether anything could not be resolved. Ordinary-content
    image draws also record their placement matrix (CTM at
    the Do, form Matrix composed in), so a native match can
    be verified against the burn regions instead of trusting
    line-text equality with the render OCR.

    The visited/memo key is (stream, resources context,
    placement, CTM, CTM stack): the same form stream drawn
    first under resources where its ``/Im1 Do`` resolves to a
    clean form and then under resources where ``/Im1`` is an
    image must be re-examined under the second context.
    Keying visited by stream alone let the first, clean
    context mask the second.

    Returns the outgoing (CTM, CTM stack): a page /Contents
    array is one logical stream, so graphics state carries
    across its elements -- ``q ... cm`` in element 1 places
    the ``Do`` in element 2, and the ``Q`` there balances it.
    Resetting state per element recorded identity placements
    (a tiny image mapped as full-page, inside a burn it
    escapes) and flagged balanced arrays unresolved. Nested
    form/CharProc/pattern/soft-mask scans start with an empty
    stack and their outgoing state is discarded (graphics
    state is saved/restored around them).
    """
    import pikepdf

    incoming_stack = list(ctm_stack or [])
    if depth > 16:
        state["unresolved"] = True
        state["drawn_image"] = True
        return ctm, incoming_stack
    if placement_unknown:
        ctm = None
        incoming_stack = [None] * len(incoming_stack)
    try:
        og = stream.objgen
    except Exception:
        og = (0, 0)
    # Direct streams do not occur in a parsed PDF (streams are
    # indirect); a synthetic one keys unique per scan so it is
    # always re-examined, never memo-masked by a reused id().
    stream_key = (
        og if og != (0, 0) else ("direct-stream", object())
    )
    deadline = state.get("deadline")
    memo_key = (
        stream_key,
        _resources_fingerprint(resources, state, deadline),
        placement_unknown, ctm, tuple(incoming_stack),
    )
    if memo_key in state["memo"]:
        # Drawn again under the same context: re-count its
        # images and re-record placements so both reflect
        # draws, not scans.
        frame, outgoing = state["memo"][memo_key]
        for key, placement in frame:
            _touch_image(
                state, key, placement_unknown, placement
            )
        return outgoing
    if memo_key in state["in_progress"]:
        # Recursive content: rendering is viewer-capped and the
        # scan cannot prove what it draws.
        state["unresolved"] = True
        return ctm, incoming_stack
    state["in_progress"].add(memo_key)
    frame: set = set()
    state["frames"].append(frame)
    cur_ctm = ctm
    stack: list[Any] = list(incoming_stack)
    try:
        if deadline is not None:
            deadline.check()
        try:
            instructions = pikepdf.parse_content_stream(stream)
        except Exception:
            state["unresolved"] = True
            state["drawn_image"] = True
            return cur_ctm, stack
        for operands, operator in instructions:
            state["steps"] += 1
            if deadline is not None and state["steps"] % 1024 == 0:
                deadline.check()
            if state["steps"] > _MAX_WALK_STEPS:
                state["unresolved"] = True
                state["drawn_image"] = True
                return cur_ctm, stack
            op = str(operator)
            operand_list = list(operands)
            if op == "q":
                stack.append(cur_ctm)
            elif op == "Q":
                if stack:
                    cur_ctm = stack.pop()
                else:
                    cur_ctm = None
                    state["unresolved"] = True
            elif op == "cm":
                matrix = _parse_matrix(operand_list)
                if matrix is None:
                    cur_ctm = None
                    state["unresolved"] = True
                else:
                    cur_ctm = _matrix_compose(cur_ctm, matrix)
            elif op == "INLINE IMAGE":
                state["drawn_image"] = True
                if operand_list:
                    inline = operand_list[0]
                    key = _image_key(state, inline)
                    _touch_image(
                        state, key, placement_unknown, cur_ctm
                    )
                    if key not in state["image_keys"]:
                        if len(state["images"]) >= (
                            _MAX_NATIVE_IMAGES_PER_PAGE
                        ):
                            # Cap early at collection, as
                            # for XObject images.
                            state["image_cap"] = True
                        else:
                            state["image_keys"].add(key)
                            state["images"].append(inline)
                else:
                    state["unresolved"] = True
            elif op == "Do" and operand_list:
                entry = _resource_entry(
                    resources, "XObject", str(operand_list[0])
                )
                if entry is None:
                    state["unresolved"] = True
                    state["drawn_image"] = True
                    continue
                try:
                    subtype = str(entry.get("/Subtype", ""))
                except Exception:
                    subtype = ""
                if subtype == "/Image":
                    state["drawn_image"] = True
                    _collect_native_image(
                        state, entry, placement_unknown, cur_ctm
                    )
                elif subtype == "/Form":
                    try:
                        own = entry.get("/Resources")
                    except Exception:
                        own = None
                    try:
                        form_matrix = entry.get("/Matrix")
                    except Exception:
                        form_matrix = None
                    if form_matrix is None:
                        inner_ctm = cur_ctm
                    else:
                        parsed = _parse_matrix(form_matrix)
                        if parsed is None:
                            state["unresolved"] = True
                        inner_ctm = _matrix_compose(
                            cur_ctm, parsed
                        )
                    _content_scan(
                        entry,
                        own if own is not None else resources,
                        state, depth + 1, placement_unknown,
                        inner_ctm,
                    )
                else:
                    state["unresolved"] = True
                    state["drawn_image"] = True
            elif op == "Tf" and operand_list:
                font = _resource_entry(
                    resources, "Font", str(operand_list[0])
                )
                if font is None:
                    state["unresolved"] = True
                    continue
                if not _is_dict_like(font):
                    state["unresolved"] = True
                    continue
                try:
                    subtype = str(font.get("/Subtype", ""))
                except Exception:
                    subtype = ""
                    state["unresolved"] = True
                has_charprocs, glyphs = (
                    _font_charproc_glyphs(font, state)
                )
                if subtype == "/Type3" or has_charprocs:
                    state["type3"] = True
                    for glyph, node_resources in glyphs:
                        if isinstance(glyph, pikepdf.Stream):
                            _content_scan(
                                glyph,
                                node_resources
                                if node_resources is not None
                                else resources,
                                state, depth + 1, True,
                            )
                        else:
                            state["unresolved"] = True
            elif op == "gs" and operand_list:
                state_entry = _resource_entry(
                    resources, "ExtGState", str(operand_list[0])
                )
                if state_entry is None:
                    state["unresolved"] = True
                    continue
                try:
                    mask = state_entry.get("/SMask")
                    group = mask.get("/G") if mask else None
                except Exception:
                    group = None
                    state["unresolved"] = True
                if group is not None:
                    try:
                        own = group.get("/Resources")
                    except Exception:
                        own = None
                    _content_scan(
                        group,
                        own if own is not None else resources,
                        state, depth + 1, True,
                    )
            elif op in ("scn", "SCN", "sc", "SC", "sh"):
                category = "Shading" if op == "sh" else "Pattern"
                for operand in operand_list:
                    if not isinstance(operand, pikepdf.Name):
                        continue
                    pattern = _resource_entry(
                        resources, category, str(operand)
                    )
                    if pattern is None:
                        if op == "sh":
                            state["unresolved"] = True
                        continue
                    if isinstance(pattern, pikepdf.Stream):
                        try:
                            own = pattern.get("/Resources")
                        except Exception:
                            own = None
                        _content_scan(
                            pattern,
                            own if own is not None else resources,
                            state, depth + 1, True,
                        )
                    elif _is_dict_like(pattern):
                        # Shading pattern dict: its /Shading
                        # may name a Shading resource stream.
                        try:
                            shading = pattern.get("/Shading")
                        except Exception:
                            shading = None
                        if isinstance(shading, pikepdf.Name):
                            shading = _resource_entry(
                                resources, "Shading",
                                str(shading),
                            )
                        if isinstance(shading, pikepdf.Stream):
                            try:
                                own = shading.get("/Resources")
                            except Exception:
                                own = None
                            _content_scan(
                                shading,
                                own if own is not None
                                else resources,
                                state, depth + 1, True,
                            )
    finally:
        state["in_progress"].discard(memo_key)
        state["frames"].pop()
        state["memo"][memo_key] = (frame, (cur_ctm, list(stack)))
    return cur_ctm, stack


def _page_ocr_scan(
    doc: Any, page_no: int, joined_text: str,
    deadline: Any = None,
) -> dict[str, Any]:
    """OCR examination needs for one page.

    ``needs_ocr``: a drawn image on any page (mixed
    born-digital + screenshot included), a selected Type3
    font (glyph content can draw anything regardless of the
    extractable text), anything unresolved, or any rendered
    content on a page with no extractable text (scanned page
    without an OCR layer, vector outlines). ``images`` are the
    native drawn images to OCR at native resolution.
    Thumbnails and unreferenced resources do not render into
    the output and do not count.
    """
    import pikepdf

    state = _new_scan_state(deadline)
    result = {
        "needs_ocr": False, "images": state["images"],
        "unresolved": False, "type3": False,
        "image_cap": False,
        "draw_counts": state["draw_counts"],
        "placement_unknown": state["placement_unknown"],
        "placements": state["placements"],
        "image_key": lambda entry: _image_key(state, entry),
    }
    if doc._pdf is None:
        result["needs_ocr"] = not joined_text.strip()
        return result
    page = doc._pdf.pages[page_no - 1]
    # Placement matrices are in unrotated page space with a
    # (0, 0) crop origin; a rotated/offset/UserUnit page
    # cannot map them to canonical burn regions, so no
    # placement is recorded and native matches burn whole.
    try:
        rotate = _inherited_page_attr(page, "/Rotate")
        rotate = int(rotate) if rotate is not None else 0
        box = _inherited_page_attr(page, "/CropBox")
        if box is None:
            box = _inherited_page_attr(page, "/MediaBox")
        origin = (
            (float(box[0]), float(box[1]))
            if box is not None else (0.0, 0.0)
        )
        user_unit = page.get("/UserUnit")
        user_unit = (
            float(user_unit) if user_unit is not None else 1.0
        )
        state["placement_valid"] = bool(
            rotate % 360 == 0
            and origin == (0.0, 0.0)
            and user_unit == 1.0
        )
    except Exception:
        state["placement_valid"] = False
    resources = page.get("/Resources")
    if resources is None:
        resources = _inherited_page_attr(page, "/Resources")
    contents = page.get("/Contents")
    content_streams: list[Any] = []
    malformed_contents = False
    if isinstance(contents, pikepdf.Array):
        content_streams = [
            item for item in contents
            if isinstance(item, pikepdf.Stream)
        ]
        malformed_contents = (
            len(content_streams) != len(list(contents))
        )
    elif isinstance(contents, pikepdf.Stream):
        content_streams = [contents]
    elif contents is not None:
        malformed_contents = True
    # /Contents array elements are one logical stream:
    # graphics state (CTM + q/Q stack) carries across them.
    ctm: Any = _IDENTITY_MATRIX
    ctm_stack: list[Any] = []
    for stream in content_streams:
        ctm, ctm_stack = _content_scan(
            stream, resources, state, ctm=ctm,
            ctm_stack=ctm_stack,
        )
    # Annotation appearances render into an affected page raster
    # (and are stripped from a copied page, but OCR location runs
    # before that decision and must not assume the copy path).
    try:
        annots = page.get("/Annots")
    except Exception:
        annots = None
    has_appearance = False
    if annots is not None:
        try:
            annot_list = list(annots)
        except Exception:
            annot_list = []
            state["unresolved"] = True
        if len(annot_list) > 1024:
            state["unresolved"] = True
            annot_list = annot_list[:1024]
        for annot in annot_list:
            if deadline is not None:
                deadline.check()
            try:
                appearance = annot.get("/AP")
            except Exception:
                continue
            if appearance is None:
                continue
            has_appearance = True
            stack = [appearance]
            appearance_nodes = 0
            while stack:
                appearance_nodes += 1
                if appearance_nodes > 4096:
                    state["unresolved"] = True
                    break
                node = stack.pop()
                if isinstance(node, pikepdf.Stream):
                    try:
                        own = node.get("/Resources")
                    except Exception:
                        own = None
                    _content_scan(
                        node,
                        own if own is not None else resources,
                        state, 0, True,
                    )
                elif isinstance(node, pikepdf.Dictionary):
                    try:
                        stack.extend(
                            value for _key, value in node.items()
                        )
                    except Exception:
                        state["unresolved"] = True
    result["unresolved"] = bool(
        state["unresolved"] or malformed_contents
    )
    result["type3"] = bool(state["type3"])
    result["image_cap"] = bool(state["image_cap"])
    result["needs_ocr"] = bool(
        state["drawn_image"]
        or state["type3"]
        or state["image_cap"]
        or result["unresolved"]
        or (
            not joined_text.strip()
            and (content_streams or has_appearance)
        )
    )
    return result


def _page_needs_ocr(
    doc: Any, page_no: int, joined_text: str,
    deadline: Any = None,
) -> bool:
    return bool(
        _page_ocr_scan(
            doc, page_no, joined_text, deadline
        )["needs_ocr"]
    )


# Native-image OCR bounds: a page drawing more/larger native
# images than this cannot be examined whole, so it burns whole
# (fail closed) instead of copying unexamined pixels.
_MAX_NATIVE_IMAGES_PER_PAGE = 64
_MAX_NATIVE_IMAGE_PIXELS = 64_000_000
_MAX_NATIVE_PIXELS_PER_PAGE = 256_000_000


def _native_image_dims(entry: Any) -> tuple[int, int] | None:
    """Declared (width, height) without decoding pixels.

    The cumulative per-page pixel cap is checked from the
    header before any decode: decoding first and accounting
    after let a page of many just-under-single-cap images
    burn decode time/memory past the page cap.
    """
    import pikepdf

    try:
        if isinstance(entry, pikepdf.Stream):
            width = entry.get("/Width")
            if width is None:
                width = entry.get("/W")
            height = entry.get("/Height")
            if height is None:
                height = entry.get("/H")
            return int(width), int(height)
        width = getattr(entry, "width", None)
        height = getattr(entry, "height", None)
        if width is not None and height is not None:
            return int(width), int(height)
        obj = getattr(entry, "obj", None)
        if obj is not None:
            width = obj.get("/Width", obj.get("/W"))
            height = obj.get("/Height", obj.get("/H"))
            return int(width), int(height)
    except Exception:
        return None
    return None


def _native_image_pil(entry: Any) -> Any:
    """PIL image for a native image XObject / inline image.

    Raises on anything undecodable; the caller burns the page
    whole rather than copying pixels it could not examine.
    """
    import pikepdf
    from PIL import Image

    if isinstance(entry, pikepdf.Stream):
        pdf_image = pikepdf.PdfImage(entry)
    else:
        pdf_image = entry
    width = int(pdf_image.width)
    height = int(pdf_image.height)
    if (
        width <= 0 or height <= 0
        or width * height > _MAX_NATIVE_IMAGE_PIXELS
    ):
        raise ValueError("native image size out of bounds")
    try:
        image = pdf_image.as_pil_image()
    except Exception:
        # as_pil_image routes through a temporary page and
        # refuses dimensions under 3pt; decode the samples
        # directly for the common modes.
        mode = str(pdf_image.mode)
        raw = pdf_image.read_bytes()
        image = Image.frombytes(mode, (width, height), raw)
    if image.mode in ("RGBA", "LA", "PA"):
        background = Image.new("RGB", image.size, "white")
        background.paste(image, mask=image.split()[-1])
        image = background
    elif image.mode != "RGB":
        image = image.convert("RGB")
    return image


# Native OCR tiling: RapidOCR detection is capped at 1000
# candidate boxes and runs at native scale, so one OCR pass
# over a large native image (a 6000x4000 scan, a long strip)
# can exhaust candidates/memory or miss small text among
# thousands of boxes. Large images OCR in overlapping tiles;
# the overlap keeps a line/token that crosses a tile boundary
# whole in at least one tile, and duplicate lines from the
# overlap are deduped by text + bbox overlap.
_NATIVE_TILE = 1536
_NATIVE_TILE_OVERLAP = 384
_MAX_NATIVE_TILES = 64


def _tile_starts(dim: int) -> list[int]:
    if dim <= _NATIVE_TILE:
        return [0]
    step = _NATIVE_TILE - _NATIVE_TILE_OVERLAP
    starts = list(range(0, dim - _NATIVE_TILE + 1, step))
    if starts[-1] != dim - _NATIVE_TILE:
        starts.append(dim - _NATIVE_TILE)
    return starts


def _ocr_native_image(
    module: Any, engine: Any, image: Any, page_no: int,
    deadline: Any = None,
) -> list[dict[str, Any]]:
    """OCR a native image, tiling large ones.

    Tile-boundary fragments fail closed: a line touching an
    interior tile/strip edge, at any width, may be a fragment
    of a longer line no tile read whole -- a short fragment
    is not proof the neighbouring tile read the line whole
    (it may have missed it), and matching only the fragment
    would miss the secret and copy the pixels. Such a line
    is proven only by a duplicate/fragment relationship
    with a line that does not touch an interior edge in
    that dimension: dedupe drops a fragment only when its
    text is a substring of the whole line AND its bbox is
    contained in the whole bbox (substring plus mere row
    overlap dropped distinct adjacent lines and let a
    clipped fragment pass as a duplicate of a different
    line), and prefers proven lines over edge-touching
    copies so placement verification checks the whole
    quad, not the fragment. Unproven fragments trigger
    full-width/full-height strip passes; a fragment still
    unproven after strips raises, and the caller burns the
    page whole. Found-line count is capped and dedupe is
    deadline-checked: OCR line floods must not turn the
    quadratic dedupe into a deadline hole.
    """
    width, height = image.size
    if width * height <= 4_000_000 and max(width, height) <= 3072:
        return module.ocr_image(engine, image, page=page_no)
    xs = _tile_starts(width)
    ys = _tile_starts(height)
    if len(xs) * len(ys) > _MAX_NATIVE_TILES:
        raise ValueError("native image tile cap")

    found: list[dict[str, Any]] = []

    def ocr_rect(
        left: int, top: int, right: int, bottom: int,
    ) -> None:
        if deadline is not None:
            deadline.check()
        tile = image.crop((left, top, right, bottom))
        for line in module.ocr_image(
            engine, tile, page=page_no
        ):
            x0, y0, x1, y1 = (
                float(value) for value in line["bbox"]
            )
            found.append({
                **line,
                "bbox": [
                    x0 + left, y0 + top,
                    x1 + left, y1 + top,
                ],
                "_src": (left, top, right, bottom),
            })
            if len(found) > 20000:
                raise ValueError("native image line cap")

    for top in ys:
        for left in xs:
            ocr_rect(
                left, top,
                min(width, left + _NATIVE_TILE),
                min(height, top + _NATIVE_TILE),
            )

    def line_key(line: dict[str, Any]) -> str:
        return " ".join(
            str(line.get("text", "")).split()
        ).casefold()

    def proven(line: dict[str, Any]) -> tuple[bool, bool]:
        x0, y0, x1, y1 = line["bbox"]
        left, top, right, bottom = line["_src"]
        return (
            (left == 0 or x0 > left + 2)
            and (right == width or x1 < right - 2),
            (top == 0 or y0 > top + 2)
            and (bottom == height or y1 < bottom - 2),
        )

    def contains(
        outer: list[float], inner: list[float],
        tolerance: float = 2.0,
    ) -> bool:
        return (
            outer[0] <= inner[0] + tolerance
            and outer[1] <= inner[1] + tolerance
            and outer[2] >= inner[2] - tolerance
            and outer[3] >= inner[3] - tolerance
        )

    def dedupe(
        lines: list[dict[str, Any]],
    ) -> list[dict[str, Any]]:
        # Proven lines first, then largest: a whole line
        # beats its fragments and edge-touching duplicates
        # regardless of score.
        ordered = sorted(
            lines,
            key=lambda item: (
                -sum(proven(item)),
                -(
                    (item["bbox"][2] - item["bbox"][0])
                    * (item["bbox"][3] - item["bbox"][1])
                ),
                -float(item.get("score", 0.0) or 0.0),
            ),
        )
        kept: list[dict[str, Any]] = []
        comparisons = 0
        for line in ordered:
            key = line_key(line)
            duplicate = False
            for other in kept:
                comparisons += 1
                if comparisons % 1024 == 0 and deadline:
                    deadline.check()
                other_key = line_key(other)
                if not key or key not in other_key:
                    continue
                if contains(other["bbox"], line["bbox"]):
                    duplicate = True
                    break
                if key == other_key and contains(
                    line["bbox"], other["bbox"]
                ):
                    duplicate = True
                    break
            if not duplicate:
                kept.append(line)
        return kept

    def fragments(
        lines: list[dict[str, Any]],
    ) -> tuple[bool, bool]:
        """(x-clipped, y-clipped) unproven fragment present."""
        x_clipped = False
        y_clipped = False
        for line in lines:
            if not any(
                ch.isalnum()
                for ch in str(line.get("text", ""))
            ):
                continue
            x_proven, y_proven = proven(line)
            x_clipped = x_clipped or not x_proven
            y_clipped = y_clipped or not y_proven
        return x_clipped, y_clipped

    kept = dedupe(found)
    strips_done: set[str] = set()
    while True:
        x_clipped, y_clipped = fragments(kept)
        if x_clipped and "x" not in strips_done:
            strips_done.add("x")
            for top in ys:
                ocr_rect(
                    0, top, width,
                    min(height, top + _NATIVE_TILE),
                )
            kept = dedupe(found)
            continue
        if y_clipped and "y" not in strips_done:
            strips_done.add("y")
            for left in xs:
                ocr_rect(
                    left, 0,
                    min(width, left + _NATIVE_TILE), height,
                )
            kept = dedupe(found)
            continue
        break
    x_clipped, y_clipped = fragments(kept)
    if x_clipped or y_clipped:
        raise ValueError("native image tile fragment")
    for line in kept:
        line.pop("_src", None)
    kept.sort(key=lambda item: (
        round(item["bbox"][1] / 12), item["bbox"][0]
    ))
    return kept

def _native_placement_bboxes(
    line: dict[str, Any], image_size: Any,
    placements: list[Any], page_height: float,
) -> list[list[float]] | None:
    """Canonical top-left bboxes of a native line at every
    placement of its image, or None if any placement is
    degenerate/unmappable."""
    width, height = image_size
    if width <= 0 or height <= 0 or not placements:
        return None
    try:
        x0, y0, x1, y1 = (
            float(value) for value in line["bbox"]
        )
    except Exception:
        return None
    corners = [
        (x0 / width, 1.0 - y0 / height),
        (x1 / width, 1.0 - y0 / height),
        (x0 / width, 1.0 - y1 / height),
        (x1 / width, 1.0 - y1 / height),
    ]
    boxes: list[list[float]] = []
    for placement in placements:
        if placement is None:
            return None
        a, b, c, d, e, f = placement
        if not all(math.isfinite(v) for v in placement):
            return None
        if a * d - b * c == 0:
            return None
        points = [
            (a * u + c * v + e, page_height - (b * u + d * v + f))
            for u, v in corners
        ]
        boxes.append([
            min(point[0] for point in points),
            min(point[1] for point in points),
            max(point[0] for point in points),
            max(point[1] for point in points),
        ])
    return boxes


def _bboxes_all_inside(
    boxes: list[list[float]] | None,
    rects: list[list[float]],
    expand_rects: bool = False,
) -> bool:
    """Every placement bbox inside some rect, with margin.

    Burn verification shrinks by the margin (the quad plus
    margin must fit the burn); render-line accounting expands
    the rect by the margin instead (the quad and the render
    bbox measure the same line, so they agree only within
    OCR box tolerance).
    """
    if not boxes or not rects:
        return False
    for box in boxes:
        margin = max(2.0, 0.15 * (box[3] - box[1]))
        if expand_rects:
            margin = -margin
        if not any(
            rect[0] <= box[0] - margin
            and rect[1] <= box[1] - margin
            and rect[2] >= box[2] + margin
            and rect[3] >= box[3] + margin
            for rect in rects
        ):
            return False
    return True


def _ocr_engine(ctx: Any, cache: dict[str, Any]) -> Any:
    """Cached RapidOCR engine, or None when models are unusable.

    One engine per redact job, shared by OCR location and the
    post-burn re-OCR graft; a creation failure is cached so a
    many-page scan does not retry model loading per page.
    """
    if "engine" in cache:
        return cache["engine"]
    engine_module = _load(
        "u33_ocr_rapid", _WORKER / "engines" / "ocr_rapid.py"
    )
    models_dir = Path(getattr(ctx, "models_dir", "") or "")
    try:
        engine = engine_module.make_engine(models_dir, "small")
    except Exception:
        cache["engine"] = None
        cache["failed"] = True
        return None
    cache["engine"] = engine
    cache["module"] = engine_module
    return engine


def _locate(
    doc: Any,
    targets: list[dict[str, Any]],
    deadline: Any,
    allow_no_match: bool = False,
    scope: str = "affected_pages",
    ctx: Any = None,
    dpi: int = 300,
    ocr_cache: dict[str, Any] | None = None,
) -> tuple[dict[int, list[list[float]]], list[str], dict[str, Any]]:
    """Return (regions_by_page, needles, stats).

    Regions are canonical top-left points, already expanded.
    """
    core = _core()
    regions: dict[int, list[list[float]]] = {}
    needles: list[str] = []
    word_needles: list[str] = []
    insensitive_needles: list[str] = []
    word_insensitive_needles: list[str] = []
    carrier_pages: list[int] = []
    ocr_pages: list[int] = []
    ocr_whole_burn_pages: list[int] = []
    native_image_pages: list[int] = []
    matched_targets: set[int] = set()
    field_values: list[str] = []
    # Needle -> page sets of the targets that produced it, so
    # the surviving-half burn respects pages restrictions.
    needle_pages: dict[str, list[set[int]]] = {}

    def add_needle(value: str, whole_word: bool = False,
                   case_insensitive: bool = False,
                   t_index: int = -1) -> None:
        if not value:
            return
        if t_index >= 0 and 0 <= t_index < len(targets):
            pages = set(core.parse_pages(
                targets[t_index].get("pages"), doc.page_count
            ))
            entries = needle_pages.setdefault(value, [])
            if pages not in entries:
                entries.append(pages)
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
        provenance = match.get("needle_targets", {})
        for value in match["needles"]:
            t_indexes = provenance.get(value) or [-1]
            for t_index in t_indexes:
                add_needle(
                    value, False,
                    value in match["insensitive_needles"],
                    t_index,
                )
        for value in match["word_needles"]:
            t_indexes = provenance.get(value) or [-1]
            for t_index in t_indexes:
                add_needle(
                    value, True,
                    value in match["word_insensitive_needles"],
                    t_index,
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
                    add_needle(entry["value"], t_index=t_index)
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
            regexes[t_index] = _compile_regex_target(target)
    page_texts: dict[int, str] = {}
    if text_targets:
        for page_no in range(1, doc.page_count + 1):
            deadline.check()
            geom = doc.geometry[page_no - 1]
            lines = doc.page_lines(page_no, deadline)
            joined, origin, line_data = _joined_page(lines)
            page_texts[page_no] = joined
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
                            case_insensitive, t_index,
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
                            matched, whole_word, case_insensitive,
                            t_index,
                        )
                    for bbox in _fragment_bboxes(
                        span, origin, line_data, geom
                    ):
                        add_region(page_no, bbox, _expand_pt(target))
                    matched_targets.add(t_index)

    # OCR location for image / textless / Type3 pages: pixels
    # and glyph outlines are invisible to page text and the
    # graph, so a target matched elsewhere (or a PII target
    # with no text hit) must not copy such a page blind. Every
    # needing page is rendered and OCR'd against every
    # text/regex/PII target; a match burns its whole OCR line.
    # Drawn native images are additionally OCR'd at native
    # resolution: the render cannot see a tiny, clipped,
    # covered, or off-page image, but a copied page carries
    # its pixels intact, so a native match (or an unexaminable
    # native image) burns the page whole. OCR unavailable or a
    # render/engine failure likewise burns the page whole
    # (fail closed, visible in preview) instead of publishing
    # unexamined pixels. A match on a page a target's pages
    # restriction excludes fails closed like text residue
    # outside the restriction: the restriction does not
    # license publishing the secret from pixels.
    if text_targets:
        cache = ocr_cache if ocr_cache is not None else {}
        for page_no in range(1, doc.page_count + 1):
            deadline.check()
            scan = _page_ocr_scan(
                doc, page_no, page_texts.get(page_no, ""),
                deadline,
            )
            if not scan["needs_ocr"]:
                continue
            ocr_pages.append(page_no)
            geom = doc.geometry[page_no - 1]
            relevant = [
                (t_index, target)
                for t_index, target in text_targets
                if page_no in core.parse_pages(
                    target.get("pages"), doc.page_count
                )
            ]
            image = None
            for try_dpi in dict.fromkeys(
                (max(dpi, 300), 300, 200, 150)
            ):
                scale = try_dpi / 72.0
                pixels = (
                    int(geom.width_pt * scale)
                    * int(geom.height_pt * scale)
                )
                if pixels <= 0 or pixels > MAX_PIXELS_PER_PAGE:
                    continue
                try:
                    image = _render_page(doc, page_no, try_dpi)
                except Exception:
                    image = None
                break
            lines = None
            engine = None
            if image is not None and ctx is not None:
                engine = _ocr_engine(ctx, cache)
                if engine is not None:
                    try:
                        lines = cache["module"].ocr_image(
                            engine, image, page=page_no
                        )
                    except Exception:
                        lines = None
            if lines is None:
                if not relevant:
                    _fail(
                        "redaction_residue",
                        "an image/textless page outside the "
                        "targets pages restriction could not be "
                        "OCR-examined; refusing to publish "
                        "unexamined pixels",
                        hint="restore the OCR models or remove "
                        "the pages restriction",
                    )
                add_region(
                    page_no,
                    [0.0, 0.0, geom.width_pt, geom.height_pt],
                    0.0,
                )
                ocr_whole_burn_pages.append(page_no)
                continue
            usable = [
                line for line in lines
                if str(line.get("text", "")).strip()
            ]
            joined_ocr = "\n".join(
                str(line["text"]) for line in usable
            )
            origin: list[int | None] = []
            for line_index, line in enumerate(usable):
                origin.extend(
                    [line_index] * len(str(line["text"]))
                )
                origin.append(None)
            sx = geom.width_pt / max(1, image.size[0])
            sy = geom.height_pt / max(1, image.size[1])

            def _line_key(text: str) -> str:
                return " ".join(text.split()).casefold()

            def burn_line(
                line: dict[str, Any], expand: float
            ) -> None:
                x0, y0, x1, y1 = (
                    float(v) for v in line["bbox"]
                )
                pad = max(2.0, (y1 - y0) * sy * 0.25)
                add_region(
                    page_no,
                    [x0 * sx, y0 * sy, x1 * sx, y1 * sy],
                    expand + pad,
                )

            for t_index, target in text_targets:
                if not joined_ocr.strip():
                    break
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
                        joined_ocr,
                        target["query"],
                        bool(target.get("case_sensitive", False)),
                        whole_word,
                    )
                elif target["kind"] == "regex":
                    spans = _detector_spans_in_text(
                        joined_ocr, regexes[t_index].finditer
                    )
                else:
                    categories = _pii_categories(target)
                    spans = _detector_spans_in_text(
                        joined_ocr,
                        lambda text, c=categories: [
                            (a, b) for a, b, _cat in _pii_spans(
                                text, c, deadline
                            )
                        ],
                    )
                if not spans:
                    continue
                if page_no not in core.parse_pages(
                    target.get("pages"), doc.page_count
                ):
                    _fail(
                        "redaction_residue",
                        "a redact target matches OCR text on a "
                        "page outside its pages restriction; "
                        "refusing to publish it from pixels",
                        hint="remove the pages restriction and "
                        "retry",
                    )
                if target["kind"] == "text":
                    add_needle(
                        target["query"], whole_word,
                        case_insensitive, t_index,
                    )
                for span in spans:
                    matched = joined_ocr[span[0]:span[1]]
                    if matched.strip():
                        add_needle(
                            matched, whole_word,
                            case_insensitive, t_index,
                        )
                    touched = {
                        origin[i]
                        for i in range(
                            span[0], min(span[1], len(origin))
                        )
                        if origin[i] is not None
                    }
                    for line_index in sorted(touched):
                        burn_line(
                            usable[line_index],
                            _expand_pt(target),
                        )
                    matched_targets.add(t_index)
            if relevant:
                # A low-confidence line may be a misread secret;
                # it cannot be proven clean, so it burns.
                expand = max(
                    _expand_pt(target) for _i, target in relevant
                )
                for line in usable:
                    try:
                        score = float(line.get("score", 1.0))
                    except (TypeError, ValueError):
                        score = 0.0
                    if score < _OCR_LOW_SCORE and any(
                        ch.isalnum()
                        for ch in str(line["text"])
                    ):
                        burn_line(line, expand)

            # Native-image OCR: the render above cannot see a
            # tiny/clipped/covered/off-page image, but the
            # copied page would carry its pixels intact.
            native_images = scan["images"]
            if native_images:
                native_image_pages.append(page_no)
                native_failed = (
                    len(native_images)
                    > _MAX_NATIVE_IMAGES_PER_PAGE
                    or scan.get("image_cap")
                    or engine is None
                )
                native_lines: list[dict[str, Any]] = []
                # Parallel to native_lines: (entry, image size)
                # so a matched/low-confidence line can be mapped
                # through its own image's placements.
                native_line_entries: list[Any] = []
                native_pixels = 0
                native_cache = cache.setdefault(
                    "native_lines", {}
                )
                if not native_failed:
                    for entry in native_images:
                        deadline.check()
                        try:
                            og = entry.objgen
                        except Exception:
                            og = (0, 0)
                        # Cache identity: indirect images by
                        # objgen; direct/inline images by pixel
                        # content hash after decode. Never id():
                        # the cache outlives the page scan, the
                        # entry wrapper is freed, and a later
                        # page's different image can reuse the
                        # id and inherit this image's OCR lines.
                        cache_key: Any = (
                            ("xobject", og) if og != (0, 0)
                            else None
                        )
                        # Pixel caps early, from the header,
                        # before cache/decode work.
                        dims = _native_image_dims(entry)
                        accounted = False
                        if dims is not None:
                            if (
                                dims[0] <= 0 or dims[1] <= 0
                                or dims[0] * dims[1]
                                > _MAX_NATIVE_IMAGE_PIXELS
                                or native_pixels
                                + dims[0] * dims[1]
                                > _MAX_NATIVE_PIXELS_PER_PAGE
                            ):
                                native_failed = True
                                break
                            native_pixels += dims[0] * dims[1]
                            accounted = True
                        if (
                            cache_key is not None
                            and cache_key in native_cache
                        ):
                            cached = native_cache[cache_key]
                            if cached is None:
                                native_failed = True
                                break
                            cached_size, cached_lines = cached
                            if not accounted:
                                native_pixels += (
                                    cached_size[0]
                                    * cached_size[1]
                                )
                                if (
                                    native_pixels
                                    > _MAX_NATIVE_PIXELS_PER_PAGE
                                ):
                                    native_failed = True
                                    break
                            native_lines.extend(cached_lines)
                            native_line_entries.extend(
                                [(entry, cached_size)]
                                * len(cached_lines)
                            )
                            continue
                        try:
                            native_image = _native_image_pil(
                                entry
                            )
                            if not accounted:
                                native_pixels += (
                                    native_image.size[0]
                                    * native_image.size[1]
                                )
                                if (
                                    native_pixels
                                    > _MAX_NATIVE_PIXELS_PER_PAGE
                                ):
                                    raise ValueError(
                                        "native pixel cap"
                                    )
                            if cache_key is None:
                                cache_key = (
                                    "pixels",
                                    native_image.size,
                                    hashlib.sha256(
                                        native_image.tobytes()
                                    ).hexdigest(),
                                )
                            if cache_key in native_cache:
                                cached = native_cache[cache_key]
                                if cached is None:
                                    native_failed = True
                                    break
                                _size, usable_native = cached
                            else:
                                found_lines = _ocr_native_image(
                                    cache["module"], engine,
                                    native_image, page_no,
                                    deadline,
                                )
                                usable_native = [
                                    line for line in found_lines
                                    if str(
                                        line.get("text", "")
                                    ).strip()
                                ]
                                native_cache[cache_key] = (
                                    native_image.size,
                                    usable_native,
                                )
                        except Exception as exc:
                            if getattr(
                                exc, "error_code", None
                            ) == "timeout":
                                raise
                            if cache_key is not None:
                                native_cache[cache_key] = None
                            native_failed = True
                            break
                        native_lines.extend(usable_native)
                        native_line_entries.extend(
                            [(entry, native_image.size)]
                            * len(usable_native)
                        )
                if native_failed:
                    if not relevant:
                        _fail(
                            "redaction_residue",
                            "a native image on a page outside "
                            "the targets pages restriction "
                            "could not be OCR-examined; "
                            "refusing to publish unexamined "
                            "pixels",
                            hint="restore the OCR models or "
                            "remove the pages restriction",
                        )
                    add_region(
                        page_no,
                        [0.0, 0.0, geom.width_pt,
                         geom.height_pt],
                        0.0,
                    )
                    if page_no not in ocr_whole_burn_pages:
                        ocr_whole_burn_pages.append(page_no)
                else:
                    joined_native = "\n".join(
                        str(line["text"])
                        for line in native_lines
                    )
                    native_origin: list[int | None] = []
                    for line_index, line in enumerate(
                        native_lines
                    ):
                        native_origin.extend(
                            [line_index]
                            * len(str(line["text"]))
                        )
                        native_origin.append(None)
                    # Verified exemption only: a native match
                    # avoids whole-page burn iff every placement
                    # of its image maps the matched native line
                    # inside an existing burn region. Line-text
                    # equality with a render-OCR matched line is
                    # NOT proof -- the render line can be a
                    # born-digital duplicate while the single
                    # native image sits tiny in a corner outside
                    # the burn, and the rasterized output would
                    # carry the tiny secret. Unplaced draws
                    # (pattern/annotation/Type3/soft-mask,
                    # rotated/offset page, degenerate matrix)
                    # have no placement to verify and burn
                    # whole, as does any placement whose line
                    # quad escapes the burns.
                    def native_line_bboxes(
                        line_index: int,
                    ) -> list[list[float]] | None:
                        entry, size = native_line_entries[
                            line_index
                        ]
                        key = scan["image_key"](entry)
                        if key in scan["placement_unknown"]:
                            return None
                        placements = scan["placements"].get(
                            key, []
                        )
                        if len(placements) != scan[
                            "draw_counts"
                        ].get(key, 0):
                            return None
                        return _native_placement_bboxes(
                            native_lines[line_index], size,
                            placements, geom.height_pt,
                        )

                    def native_line_burned(
                        line_index: int,
                    ) -> bool:
                        return _bboxes_all_inside(
                            native_line_bboxes(line_index),
                            regions.get(page_no, []),
                        )

                    native_burn = False
                    for t_index, target in text_targets:
                        if not joined_native.strip():
                            break
                        whole_word = (
                            target["kind"] == "text"
                            and bool(
                                target.get("whole_word", False)
                            )
                        )
                        case_insensitive = (
                            target["kind"] == "text"
                            and not bool(target.get(
                                "case_sensitive", False
                            ))
                        )
                        if target["kind"] == "text":
                            spans = _spans_in_text(
                                joined_native,
                                target["query"],
                                bool(target.get(
                                    "case_sensitive", False
                                )),
                                whole_word,
                            )
                        elif target["kind"] == "regex":
                            spans = _detector_spans_in_text(
                                joined_native,
                                regexes[t_index].finditer,
                            )
                        else:
                            categories = _pii_categories(
                                target
                            )
                            spans = _detector_spans_in_text(
                                joined_native,
                                lambda text, c=categories: [
                                    (a, b)
                                    for a, b, _cat
                                    in _pii_spans(
                                        text, c, deadline
                                    )
                                ],
                            )
                        if not spans:
                            continue
                        if page_no not in core.parse_pages(
                            target.get("pages"),
                            doc.page_count,
                        ):
                            _fail(
                                "redaction_residue",
                                "a redact target matches "
                                "native-image OCR text on a "
                                "page outside its pages "
                                "restriction; refusing to "
                                "publish it from pixels",
                                hint="remove the pages "
                                "restriction and retry",
                            )
                        if target["kind"] == "text":
                            add_needle(
                                target["query"], whole_word,
                                case_insensitive, t_index,
                            )
                        for span in spans:
                            matched = joined_native[
                                span[0]:span[1]
                            ]
                            if matched.strip():
                                add_needle(
                                    matched, whole_word,
                                    case_insensitive, t_index,
                                )
                        matched_targets.add(t_index)
                        touched_native = {
                            native_origin[i]
                            for span in spans
                            for i in range(
                                span[0],
                                min(
                                    span[1],
                                    len(native_origin),
                                ),
                            )
                            if native_origin[i] is not None
                        }
                        covered = bool(touched_native) and all(
                            native_line_burned(i)
                            for i in touched_native
                        )
                        if not covered:
                            native_burn = True
                    if relevant and not native_burn:
                        # A low-confidence native line may be
                        # a misread secret; it cannot be
                        # proven clean, so the page burns --
                        # unless every placement of the line is
                        # already burned, or maps inside a
                        # high-confidence render line with the
                        # same text (the same occurrence, proven
                        # by placement, not text equality alone).
                        render_rects: dict[str, list[Any]] = {}
                        for render_line in usable:
                            try:
                                render_score = float(
                                    render_line.get("score", 1.0)
                                )
                            except (TypeError, ValueError):
                                render_score = 0.0
                            if render_score < _OCR_LOW_SCORE:
                                continue
                            rx0, ry0, rx1, ry1 = (
                                float(v)
                                for v in render_line["bbox"]
                            )
                            render_rects.setdefault(
                                _line_key(str(
                                    render_line["text"]
                                )), []
                            ).append([
                                rx0 * sx, ry0 * sy,
                                rx1 * sx, ry1 * sy,
                            ])
                        for line_index, line in enumerate(
                            native_lines
                        ):
                            try:
                                score = float(
                                    line.get("score", 1.0)
                                )
                            except (TypeError, ValueError):
                                score = 0.0
                            if not (
                                score < _OCR_LOW_SCORE and any(
                                    ch.isalnum()
                                    for ch in str(line["text"])
                                )
                            ):
                                continue
                            if native_line_burned(line_index):
                                continue
                            if _bboxes_all_inside(
                                native_line_bboxes(line_index),
                                render_rects.get(
                                    _line_key(str(line["text"])),
                                    [],
                                ),
                                expand_rects=True,
                            ):
                                continue
                            native_burn = True
                            break
                    if native_burn:
                        # Native placement is not a burn
                        # region: the image may be drawn
                        # anywhere, repeatedly, or not
                        # visibly at all, so the page burns
                        # whole and its graph is discarded.
                        add_region(
                            page_no,
                            [0.0, 0.0, geom.width_pt,
                             geom.height_pt],
                            0.0,
                        )
                        if page_no not in ocr_whole_burn_pages:
                            ocr_whole_burn_pages.append(page_no)
            if scan["unresolved"]:
                # Anything the content scan could not resolve
                # (missing Do/Tf/gs entry, unknown XObject
                # subtype, recursive/over-deep/over-step
                # content, malformed Contents, unparseable
                # stream) may draw pixels the render OCR did
                # not account for. A clean render/native OCR
                # does not prove such a page clean: it burns
                # whole, or fails when a pages restriction
                # excludes it.
                if not relevant:
                    _fail(
                        "redaction_residue",
                        "a page outside the targets pages "
                        "restriction has unresolved content "
                        "that could not be examined; refusing "
                        "to publish it unexamined",
                        hint="remove the pages restriction "
                        "and retry",
                    )
                if page_no not in ocr_whole_burn_pages:
                    add_region(
                        page_no,
                        [0.0, 0.0, geom.width_pt,
                         geom.height_pt],
                        0.0,
                    )
                    ocr_whole_burn_pages.append(page_no)

    # Always search the whole document graph for every
    # text/regex/pii target, matched on a page or not: a second
    # occurrence in metadata, an annotation, a form XObject, an
    # unreferenced resource, or a stream must become a needle the
    # proof covers, and a match only in stripped channels is a
    # real match (the fresh rebuild removes it).
    if text_targets:
        deadline.check()
        graph = _document_graph(doc, deadline)
        merge_graph_match(
            _match_graph(targets, regexes, graph, deadline)
        )

    # Surviving-graph scan of pages that would otherwise be
    # copied: carrier pages (optional content, inline marked
    # content) promote to raster; a target match in the surviving
    # graph that page text could not localize burns the page
    # whole rather than copying the carrier; an unscannable page
    # (overflow/parse failure) burns whole rather than copying
    # blind. A surviving half of a long needle also burns the
    # page: the other half may have been in a stripped custom
    # carrier, and copying the surviving half (a glyph name, a
    # colorant name) would leak half the token even though the
    # full needle is absent. Pages already carrying a region
    # are rasterized and their graph discarded, so they need
    # no scan.
    if scope != "all_pages" and doc._pdf is not None:
        for page_no in range(1, doc.page_count + 1):
            if page_no in regions:
                continue
            deadline.check()
            scan = _scan_copied_page(
                doc._pdf.pages[page_no - 1], mutate=False,
                deadline=deadline,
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
                if match["truncated"]:
                    # A surviving stream could not be scanned
                    # whole: burn rather than copy it blind.
                    burn_whole = True
            # Surviving halves for this page, respecting the
            # pages restriction of every target that produced
            # the needle.
            halves: list[tuple[str, bool]] = []
            seen_halves: set[str] = set()
            for needle in needles:
                if len(needle) < 12:
                    continue
                provenance = needle_pages.get(needle)
                if provenance and not any(
                    page_no in pages for pages in provenance
                ):
                    continue
                half = len(needle) // 2
                for part in (needle[:half], needle[half:]):
                    if part and part not in seen_halves:
                        seen_halves.add(part)
                        halves.append((
                            part,
                            needle not in insensitive_needles,
                        ))
            if halves and not burn_whole:
                if _surviving_half_leak(scan, halves, deadline):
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
        "matched_target_indexes": sorted(matched_targets),
        "field_values": field_values,
        "word_needles": word_needles,
        "insensitive_needles": insensitive_needles,
        "word_insensitive_needles": word_insensitive_needles,
        "carrier_pages": carrier_pages,
        "ocr_pages": ocr_pages,
        "ocr_whole_burn_pages": ocr_whole_burn_pages,
        "native_image_pages": native_image_pages,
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
    ctx: Any, image: Any, page_no: int,
    cache: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    cache = cache if cache is not None else {}
    engine = _ocr_engine(ctx, cache)
    if engine is None:
        _fail(
            "model_missing",
            "re_ocr requires the verified RapidOCR models; "
            "retry with re_ocr=false or restore the models mount",
        )
    return cache["module"].ocr_image(engine, image, page=page_no)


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
        ocr_cache: dict[str, Any] = {}
        regions, needles, stats = _locate(
            doc, targets, deadline,
            allow_no_match=allow_no_match, scope=scope,
            ctx=ctx, dpi=dpi, ocr_cache=ocr_cache,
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
        # Shared-Resources pruning registry across every copied
        # page: category dicts shared between copied pages keep
        # the union of all pages' referenced names, pruned once
        # after the last copied page is deep-cleaned.
        shared_deferred: dict[Any, list[Any]] = {}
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
                # allowlist-strip unknown custom/hidden keys
                # anywhere).
                for key in (
                    "/Resources", "/MediaBox", "/CropBox", "/Rotate",
                ):
                    if key not in copied:
                        inherited = _inherited_page_attr(
                            source_page, key
                        )
                        if inherited is not None:
                            copied[key] = inherited
                cleaned = _scan_copied_page(
                    copied, mutate=True, deferred=shared_deferred,
                    deadline=deadline,
                )
                if cleaned["carrier"] or cleaned["overflow"]:
                    # Scan and mutate share one traversal, so a
                    # carrier here means the copied graph changed
                    # under us (shared/inherited objects): fail
                    # closed instead of copying it blind. The
                    # verification battery is the backstop, not
                    # the plan.
                    _fail(
                        "redaction_residue",
                        "copied page graph could not be "
                        "allowlist-cleaned; refusing to copy it",
                        hint="retry with scope=all_pages",
                    )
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
                lines = _ocr_lines(
                    ctx, after, page_no, cache=ocr_cache
                )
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

        _prune_deferred(shared_deferred)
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
        regex_finders = []
        pii_categories: list[str] = []
        for target in targets:
            if target["kind"] == "regex":
                compiled = _compile_regex_target(target)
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
                deadline=deadline,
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
            "matched_target_indexes": (
                stats["matched_target_indexes"]
            ),
            "ocr_pages": stats["ocr_pages"],
            "ocr_whole_burn_pages": stats["ocr_whole_burn_pages"],
            "native_image_pages": stats["native_image_pages"],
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
    allow_no_match = args.get("_allow_no_match", False)
    if not isinstance(allow_no_match, bool):
        _fail(
            "validation_failed",
            "_allow_no_match must be boolean",
        )
    result = redact_document(
        ctx,
        source=source,
        targets=targets,
        scope=scope,
        dpi=dpi,
        re_ocr=re_ocr,
        password_ref=args.get("password_ref"),
        allow_no_match=allow_no_match,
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
    if allow_no_match:
        # Internal recipe evidence (counts/indexes only, never
        # matched text); external outputs never carry these keys
        # because the frozen schema rejects the flag itself.
        payload["_matched_target_indexes"] = result[
            "matched_target_indexes"
        ]
        payload["_ocr_pages"] = result["ocr_pages"]
        payload["_ocr_whole_burn_pages"] = result[
            "ocr_whole_burn_pages"
        ]
        payload["_native_image_pages"] = result[
            "native_image_pages"
        ]
    ctx.progress(3, 3, "done")
    return {"data": payload, "produced_files": [produced]}
