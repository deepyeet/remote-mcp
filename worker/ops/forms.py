"""form_inspect / form_fill ops (U3.2, plan v3 M-12/Q-06).

Invariants:

- Signed/DocMDP/suspicious-signature documents are read freely
  (``form_inspect``) but ``form_fill`` refuses them fail-closed with
  ``signed_form_protected`` unless ``allow_invalidate_signatures:
  true``, which produces a derivative with the invalidation made
  explicit (see ``engines/sig_verify``) plus a warning. Signature
  fields/widgets are never flattened, even then. An unsigned
  signature placeholder (zero-filled ``/Contents``, ``/SigFlags``
  set) is not a signature and stays fillable.
- JavaScript is never executed. ``/Calculate`` fields are flagged;
  only the recognisable ``AFSimple_Calculate`` SUM/PRODUCT/AVG/MIN/
  MAX pattern is recomputed arithmetically from field values, in
  AcroForm ``/CO`` calculation order with each result feeding
  forward into chained calculations, any other calculation is left
  blank with ``needs_review`` rather than showing a stale total.
  Rich-text fields are flagged and their ``/RV`` is replaced by the
  plain value when filled. Password field values are masked in
  inspect output, in appearances, and before font subsetting, so
  the subset tables carry the ``*`` mask, not the password charset.
  ``need_appearances`` combined with flattening generates concrete
  appearances (there is no viewer left to regenerate them), and
  flattening a document with more than 2000 fields is refused
  rather than dropping the fields past the cap; inspect reports
  the true ``field_count`` so truncation is visible.
- CJK appearances are generated with an embedded subsetted Noto Sans
  CJK Type0/Identity-H font + ``/ToUnicode`` (``engines/
  cjk_appearance``); unmapped glyphs and a missing CJK font fail
  closed instead of rendering tofu. Comb, multiline, alignment,
  password masking, checkbox/radio on-states and choice
  export/display pairs are handled structurally.
- XFA (including hybrid XFA) is reported by inspect and refused by
  fill (``xfa_form``): filling only the AcroForm half would desync
  the XFA dataset. Flat (no-AcroForm) forms fill by printed label
  via ``engines/flat_form`` registration; residual > 2pt abstains.
- ``render_verify`` (default on) renders the output back with
  PDFium and checks ink/text inside every filled widget rectangle;
  the dual-renderer (PDFium + Poppler) proof lives in the test
  suite, per plan. Encryption of the source is preserved exactly.
- Sources are artifact IDs only, hash-verified before parsing;
  passwords come only from ``ctx.secrets`` via ``password_ref``.
"""

from __future__ import annotations

import hashlib
import heapq
import io
import math
import os
import re
import sys
from dataclasses import dataclass, field as dc_field
from pathlib import Path
from typing import Any

OP_SPEC = [
    {"tool": "form_inspect", "slot": "light"},
    {"tool": "form_fill", "slot": "heavy"},
]

_HERE = Path(__file__).resolve().parent
_WORKER_DIR = _HERE.parent
for _p in (str(_WORKER_DIR), str(_WORKER_DIR.parent)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

try:
    from engines import cjk_appearance, flat_form, sig_verify
except ImportError:  # package layout
    from worker.engines import (  # type: ignore[no-redef]
        cjk_appearance,
        flat_form,
        sig_verify,
    )

_ARTIFACT_RE = re.compile(r"\Asha256:([0-9a-f]{64})\Z")
_JOB_RE = re.compile(r"\Ajob_[A-Za-z0-9_-]{8,64}\Z")
_MAX_PAGES = 10000
_MAX_FIELDS = 2000

# Field flags (/Ff, 1-indexed bits in the PDF spec).
_FF_READ_ONLY = 1 << 0
_FF_REQUIRED = 1 << 1
_FF_MULTILINE = 1 << 12
_FF_PASSWORD = 1 << 13
_FF_RADIO = 1 << 15
_FF_PUSHBUTTON = 1 << 16
_FF_COMBO = 1 << 17
_FF_EDIT = 1 << 18
_FF_MULTI_SELECT = 1 << 21
_FF_COMB = 1 << 24
_FF_RICH_TEXT = 1 << 25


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


def _resolve_artifact(ctx: Any, source: Any) -> bytes:
    if not isinstance(source, str):
        _fail("validation_failed", "source must be an artifact id")
    match = _ARTIFACT_RE.match(source)
    if not match:
        _fail(
            "path_outside_roots",
            "source is not an artifact id; host paths are not accepted "
            "by the worker",
        )
    digest = match.group(1)
    base = Path(ctx.artifacts_dir)
    for path in (
        base / "sha256" / digest[:2] / digest,
        base / "sha256" / digest,
        base / digest,
    ):
        cursor, ok = base, True
        for part in path.relative_to(base).parts:
            cursor = cursor / part
            if cursor.is_symlink():
                ok = False
                break
        if not ok or not path.is_file():
            continue
        data = path.read_bytes()
        if hashlib.sha256(data).hexdigest() != digest:
            _fail("validation_failed", "artifact bytes do not match artifact id")
        return data
    _fail("validation_failed", "source artifact not found")


def _secret(ctx: Any, ref: Any) -> str:
    if not isinstance(ref, str) or not ref:
        _fail("validation_failed", "password_ref must be a non-empty string")
    secrets = getattr(ctx, "secrets", None) or {}
    if ref not in secrets:
        _fail(
            "password_required",
            "password for the referenced password_ref was not delivered",
            hint="provide_password_ref",
        )
    return secrets[ref]


def _produced(
    ctx: Any, name: str, data: bytes, media_type: str,
    role: str = "output", retention: str = "derivative",
) -> dict[str, Any]:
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


def _name(value: Any) -> str:
    text = str(value or "")
    return text[1:] if text.startswith("/") else text


def _text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    try:
        raw = bytes(value)
    except Exception:
        return str(value)
    if raw.startswith(b"\xfe\xff"):
        return raw[2:].decode("utf-16-be", "replace")
    return raw.decode("latin-1", "replace")


def _clean(text: str, limit: int) -> str:
    text = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", text)
    return text[:limit]


def _open_pdf(data: bytes, password: str | None, *, supplied: bool) -> Any:
    import pikepdf

    if not data.startswith(b"%PDF-"):
        _fail("unsupported_format", "source is not a PDF document")
    try:
        pdf = pikepdf.open(io.BytesIO(data), password=password or "")
    except pikepdf.PasswordError:
        if supplied:
            _fail("password_wrong", "supplied password does not open the document")
        _fail(
            "password_required",
            "document is encrypted; a password_ref is required",
            hint="provide_password_ref",
        )
    except Exception:
        _fail("unsupported_format", "source PDF could not be parsed")
    if len(pdf.pages) > _MAX_PAGES:
        pdf.close()
        _fail("resource_limit", "document exceeds page cap")
    return pdf


def _geoms(pdf: Any) -> list[dict[str, Any]]:
    geoms = []
    for page in pdf.pages:
        crop = [float(v) for v in page.cropbox]
        media = [float(v) for v in page.mediabox]
        box = (
            max(crop[0], media[0]), max(crop[1], media[1]),
            min(crop[2], media[2]), min(crop[3], media[3]),
        )
        if box[2] <= box[0] or box[3] <= box[1]:
            box = tuple(crop)  # type: ignore[assignment]
        rotation = int(page.rotation) % 360
        width, height = box[2] - box[0], box[3] - box[1]
        if rotation in (90, 270):
            width, height = height, width
        geoms.append({
            "cropbox": box, "rotation": rotation,
            "width_pt": width, "height_pt": height,
        })
    return geoms


def _canonical_bbox(
    rect: tuple[float, float, float, float], geom: dict[str, Any]
) -> list[float]:
    return flat_form._canonical_rect(rect, geom)


@dataclass
class Widget:
    node: Any
    page: int  # 0-indexed
    rect: tuple[float, float, float, float]
    on_state: str = ""


@dataclass
class Field:
    name: str
    ft: str
    node: Any
    widgets: list[Widget] = dc_field(default_factory=list)
    raw_widget_nodes: list[Any] = dc_field(default_factory=list)
    ff: int = 0
    value: Any = None
    options: list[tuple[str, str]] = dc_field(default_factory=list)
    max_len: int | None = None
    da: str = ""
    align: int = 0
    has_calculation: bool = False
    calc_js: str = ""
    calc_order: int | None = None  # index in AcroForm /CO, if listed

    @property
    def field_type(self) -> str:
        if self.ft == "Tx":
            return "text"
        if self.ft == "Sig":
            return "signature"
        if self.ft == "Ch":
            return "dropdown" if self.ff & _FF_COMBO else "listbox"
        if self.ft == "Btn":
            if self.ff & _FF_PUSHBUTTON:
                return "button"
            if self.ff & _FF_RADIO:
                return "radio"
            return "checkbox"
        return "text"


def _rect_of(node: Any) -> tuple[float, float, float, float] | None:
    try:
        raw = node.get("/Rect")
        if raw is None or len(raw) != 4:
            return None
        values = [float(v) for v in raw]
    except Exception:
        return None
    if not all(math.isfinite(v) for v in values):
        return None
    x0, x1 = min(values[0], values[2]), max(values[0], values[2])
    y0, y1 = min(values[1], values[3]), max(values[1], values[3])
    if x1 <= x0 or y1 <= y0:
        return None
    return (x0, y0, x1, y1)


def _on_state(widget: Any) -> str:
    try:
        ap = widget.get("/AP")
        normal = ap.get("/N") if ap is not None else None
        if normal is not None:
            for key in normal.keys():
                if _name(key) != "Off":
                    return _name(key)
    except Exception:
        pass
    return ""


def _collect_fields(pdf: Any) -> tuple[list[Field], bool, bool, int]:
    """(fields capped at _MAX_FIELDS, has_xfa, has_js_calc, total).

    ``total`` counts every terminal field even past the cap, so
    inspect can report the true ``field_count`` (greater than
    ``len(fields)`` flags truncation) and fill can refuse to flatten
    a document whose fields past the cap would be dropped.
    """
    root = pdf.Root
    acro = None
    try:
        acro = root.get("/AcroForm")
    except Exception:
        acro = None
    if acro is None:
        return [], False, False, 0
    has_xfa = False
    acro_da = ""
    calc_order: dict[tuple[int, int], int] = {}
    try:
        has_xfa = acro.get("/XFA") is not None
        acro_da = _text(acro.get("/DA", ""))
        co = acro.get("/CO")
        if co is not None:
            for index, entry in enumerate(co):
                try:
                    calc_order.setdefault(tuple(entry.objgen), index)
                except Exception:
                    continue
    except Exception:
        pass

    page_by_objgen: dict[tuple[int, int], int] = {}
    annot_page: dict[tuple[int, int], int] = {}
    for index, page in enumerate(pdf.pages):
        try:
            page_by_objgen[tuple(page.objgen)] = index
        except Exception:
            pass
        try:
            annots = page.get("/Annots")
            if annots is not None:
                for annot in annots:
                    try:
                        annot_page[tuple(annot.objgen)] = index
                    except Exception:
                        continue
        except Exception:
            continue

    def widget_for(node: Any) -> Widget | None:
        rect = _rect_of(node)
        if rect is None:
            return None
        page_index = None
        try:
            pref = node.get("/P")
            if pref is not None:
                page_index = page_by_objgen.get(tuple(pref.objgen))
        except Exception:
            page_index = None
        if page_index is None:
            try:
                page_index = annot_page.get(tuple(node.objgen))
            except Exception:
                page_index = None
        return Widget(
            node=node,
            page=page_index if page_index is not None else 0,
            rect=rect,
            on_state=_on_state(node),
        )

    fields: list[Field] = []
    field_total = 0
    has_js_calc = False
    try:
        roots = list(acro.get("/Fields", []))
    except Exception:
        roots = []
    visited: set[tuple[Any, str, str]] = set()
    stack: list[tuple[Any, str, str, int, str, int, Any]] = [
        (f, "", "", 0, acro_da, 0, None) for f in reversed(roots)
    ]
    while stack:
        node, prefix, inh_ft, inh_ff, inh_da, inh_q, inh_v = stack.pop()
        try:
            title = _text(node.get("/T", ""))
            name = f"{prefix}.{title}" if prefix and title else (title or prefix)
            ft = _name(node.get("/FT", "")) or inh_ft
            ff_raw = node.get("/Ff")
            ff = int(ff_raw) if ff_raw is not None else inh_ff
            da = _text(node.get("/DA", "")) or inh_da
            q_raw = node.get("/Q")
            align = int(q_raw) if q_raw is not None else inh_q
            value = node.get("/V")
            if value is None:
                value = inh_v
            kids = node.get("/Kids")
            kid_list = list(kids) if kids is not None else []
        except Exception:
            continue
        try:
            key = (tuple(node.objgen), name, ft)
        except Exception:
            key = (None, name, ft)
        if key[0] is not None and key[0] != (0, 0):
            if key in visited:
                continue
            visited.add(key)
        widget_kids, field_kids = [], []
        for kid in kid_list:
            try:
                kid_title = _text(kid.get("/T", ""))
                subtype = _name(kid.get("/Subtype", ""))
            except Exception:
                continue
            if subtype == "Widget" and not kid_title:
                widget_kids.append(kid)
            else:
                field_kids.append(kid)
        is_terminal = bool(ft) and not field_kids
        if is_terminal and name:
            field_total += 1
            calc_js = ""
            try:
                aa = node.get("/AA")
                calc = aa.get("/C") if aa is not None else None
                if calc is not None and calc.get("/JS") is not None:
                    calc_js = _text(calc.get("/JS"))
            except Exception:
                calc_js = ""
            co_index = None
            try:
                co_index = calc_order.get(tuple(node.objgen))
            except Exception:
                co_index = None
            if calc_js or co_index is not None:
                has_js_calc = True
            if len(fields) >= _MAX_FIELDS:
                # Past the cap: counted in field_total (and the calc
                # flag above) but not materialised. Terminal fields
                # have no field kids, so nothing else is skipped.
                continue
            options: list[tuple[str, str]] = []
            try:
                opt = node.get("/Opt")
                if opt is not None:
                    for item in opt:
                        try:
                            pair = list(item)
                            if len(pair) == 2 and not isinstance(
                                item, (str, bytes)
                            ):
                                options.append(
                                    (_text(pair[0]), _text(pair[1]))
                                )
                                continue
                        except Exception:
                            pass
                        text = _text(item)
                        options.append((text, text))
            except Exception:
                options = []
            max_len = None
            try:
                raw_max = node.get("/MaxLen")
                if raw_max is not None and int(raw_max) > 0:
                    max_len = int(raw_max)
            except Exception:
                max_len = None
            fld = Field(
                name=_clean(name, 256), ft=ft, node=node, ff=ff,
                value=value, options=options[:256], max_len=max_len,
                da=da, align=align,
                has_calculation=bool(calc_js or co_index is not None),
                calc_js=calc_js, calc_order=co_index,
            )
            own = widget_for(node)
            if own is not None:
                fld.widgets.append(own)
            # Track every raw widget node (including degenerate/zero-rect
            # widgets skipped by widget_for) so password /AP sanitisation
            # and flatten annotation pruning never leave them behind.
            try:
                is_own_widget = (
                    own is not None
                    or _name(node.get("/Subtype", "")) == "Widget"
                    or node.get("/Rect") is not None
                    or node.get("/AP") is not None
                )
            except Exception:
                is_own_widget = own is not None
            if is_own_widget:
                fld.raw_widget_nodes.append(node)
            for kid in widget_kids:
                fld.raw_widget_nodes.append(kid)
                widget = widget_for(kid)
                if widget is not None:
                    fld.widgets.append(widget)
            fields.append(fld)
        for kid in reversed(field_kids):
            stack.append((kid, name, ft, ff, da, align, value))
    return fields, has_xfa, has_js_calc, field_total


def _field_value_json(fld: Field) -> Any:
    value = fld.value
    if value is None or fld.ft == "Sig":
        return None
    if fld.field_type == "checkbox":
        return _name(value) not in ("", "Off")
    if fld.field_type == "radio":
        state = _name(value)
        return state if state and state != "Off" else None
    if fld.field_type == "button":
        return None
    try:
        items = list(value)
        if items and not isinstance(value, (str, bytes)):
            return _clean(_text(items[0]), 4096)
    except Exception:
        pass
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return _clean(str(value), 4096)
    text = _text(value)
    if text.startswith("/") and fld.ft in ("Ch", "Btn"):
        text = text[1:]
    return _clean(text, 4096) if text else None


def _inspect(ctx: Any, args: dict[str, Any]) -> dict[str, Any]:
    source = args.get("source")
    data = _resolve_artifact(ctx, source)
    ref = args.get("password_ref")
    password = _secret(ctx, ref) if ref is not None else None
    pdf = _open_pdf(data, password, supplied=ref is not None)
    try:
        geoms = _geoms(pdf)
        fields, has_xfa, has_js_calc, field_total = _collect_fields(pdf)
        report = sig_verify.scan(pdf, len(data))
        detect_flat = bool(args.get("detect_flat_labels", False))
        flat_candidates = []
        if detect_flat:
            try:
                flat_candidates = flat_form.detect_flat_candidates(
                    data, password=password, geoms=geoms, pdf=pdf,
                )
            except ValueError:
                _fail("resource_limit", "flat-form detection exceeded caps")
            except Exception:
                flat_candidates = []
        out_fields: list[dict[str, Any]] = []
        for fld in fields:
            if fld.widgets:
                widget = fld.widgets[0]
                page = widget.page + 1
                bbox = _canonical_bbox(widget.rect, geoms[widget.page])
            else:
                page, bbox = 1, [0.0, 0.0, 1.0, 1.0]
            value = _field_value_json(fld)
            if fld.ff & _FF_PASSWORD and isinstance(value, str) and value:
                # Inspect never echoes a password field's value; the
                # mask matches the appearance masking convention.
                value = "*" * len(value)
            entry: dict[str, Any] = {
                "name": fld.name,
                "field_type": fld.field_type,
                "page": page,
                "bbox": bbox,
                "value": value,
                "required": bool(fld.ff & _FF_REQUIRED),
                "read_only": bool(fld.ff & _FF_READ_ONLY),
            }
            if fld.options:
                entry["options"] = [
                    {"export_value": _clean(e, 256),
                     "display_value": _clean(d, 256)}
                    for e, d in fld.options
                ]
            elif fld.field_type in ("checkbox", "radio"):
                states = []
                for widget in fld.widgets:
                    state = widget.on_state or (
                        "Yes" if fld.field_type == "checkbox" else ""
                    )
                    if state and state not in states:
                        states.append(state)
                if states:
                    entry["options"] = [
                        {"export_value": s, "display_value": s}
                        for s in states
                    ]
            if fld.max_len is not None:
                entry["max_len"] = fld.max_len
            if fld.ft == "Tx":
                entry["is_comb"] = bool(fld.ff & _FF_COMB)
                entry["is_rich_text"] = bool(fld.ff & _FF_RICH_TEXT)
            if fld.has_calculation:
                entry["has_calculation"] = True
            out_fields.append(entry)
        known = {f["name"] for f in out_fields}
        for cand in flat_candidates:
            if cand.label in known or len(out_fields) >= _MAX_FIELDS:
                continue
            out_fields.append({
                "name": _clean(cand.label, 256),
                "field_type": "flat_label",
                "page": cand.page,
                "bbox": cand.bbox,
                "value": None,
                "required": False,
                "read_only": False,
            })
        if has_xfa and fields:
            form_type = "hybrid_xfa"
        elif has_xfa:
            form_type = "xfa"
        elif fields:
            form_type = "acroform"
        elif flat_candidates:
            form_type = "flat"
        else:
            form_type = "none"
        return {"data": {
            "artifact_id": source,
            "form_type": form_type,
            "has_xfa": has_xfa,
            "has_signatures": report.has_signatures,
            "docmdp_restricted": report.docmdp_restricted,
            "has_js_calculations": has_js_calc,
            # True total: > len(fields) flags the 2000-field cap
            # truncation instead of silently reporting the cap.
            "field_count": field_total + (len(out_fields) - len(fields)),
            "fields": out_fields,
            "signatures": report.signatures,
            "content_warning": "untrusted_document_text",
        }}
    finally:
        pdf.close()


# ---------------------------------------------------------------- fill

@dataclass
class _FillOutcome:
    data: bytes
    unflattened: bytes | None
    verify_png: bytes | None
    filled_count: int
    missing_fields: list[str]
    needs_review: bool
    warnings: list[str]
    verify_passed: bool


class _Warnings:
    def __init__(self) -> None:
        self.items: list[str] = []

    def add(self, warning: str) -> None:
        warning = _clean(warning, 512)
        if warning and warning not in self.items and len(self.items) < 64:
            self.items.append(warning)


def _mk_colors(widget: Any) -> tuple[Any, Any]:
    """(background, border) color tuples from widget /MK, or defaults."""
    background: Any = (1.0,)
    border: Any = None

    def convert(raw: Any) -> tuple[float, ...] | None:
        try:
            values = tuple(float(v) for v in raw)
        except Exception:
            return None
        if len(values) in (1, 3):
            return values
        if len(values) == 4:  # CMYK -> RGB approximation
            c, m, y, k = values
            return ((1 - c) * (1 - k), (1 - m) * (1 - k), (1 - y) * (1 - k))
        return None

    try:
        mk = widget.get("/MK")
        if mk is not None:
            if mk.get("/BG") is not None:
                background = convert(mk.get("/BG"))
            if mk.get("/BC") is not None:
                border = convert(mk.get("/BC"))
    except Exception:
        pass
    return background, border


def _format_number(value: float) -> str:
    if math.isfinite(value) and value == int(value) and abs(value) < 1e15:
        return str(int(value))
    return f"{value:.10f}".rstrip("0").rstrip(".")


def _parse_number(text: str) -> float | None:
    try:
        return float(text.replace(",", "").strip())
    except (ValueError, AttributeError):
        return None


_SIMPLE_CALC_RE = re.compile(
    r'\A\s*AFSimple_Calculate\(\s*"(SUM|PRODUCT|AVG|MIN|MAX)"\s*,\s*'
    r'(?:new\s+Array\(\s*("[^"]*"(?:\s*,\s*"[^"]*")*)\s*\)'
    r'|\[\s*("[^"]*"(?:\s*,\s*"[^"]*")*)\s*\])\s*\)\s*;?\s*\Z',
    re.DOTALL,
)


def _simple_calc_spec(js: str) -> tuple[str, list[str]] | None:
    """Parse a standalone AFSimple_Calculate into (op, input_names).

    Full-string anchored so compound/conditional JS surrounding an
    AFSimple_Calculate call fails closed instead of silently dropping
    extra logic.
    """
    match = _SIMPLE_CALC_RE.match(js or "")
    if not match:
        return None
    raw_args = match.group(2) if match.group(2) is not None else match.group(3)
    names = re.findall(r'"([^"]+)"', raw_args or "")
    if not names:
        return None
    return match.group(1), names


def _simple_calculation(
    js: str, values_by_name: dict[str, str]
) -> str | None:
    """Recompute a recognisable AFSimple_Calculate; never execute JS."""
    spec = _simple_calc_spec(js)
    if spec is None:
        return None
    op, names = spec
    numbers = []
    for name in names:
        number = _parse_number(values_by_name.get(name, ""))
        if number is None:
            return None
        numbers.append(number)
    if op == "SUM":
        result = sum(numbers)
    elif op == "PRODUCT":
        result = math.prod(numbers)
    elif op == "AVG":
        result = sum(numbers) / len(numbers)
    elif op == "MIN":
        result = min(numbers)
    else:
        result = max(numbers)
    return _format_number(result)


def _blank_calc_field(fld: Field, values_by_name: dict[str, str]) -> None:
    values_by_name.pop(fld.name, None)
    fld.value = None
    if "/V" in fld.node:
        del fld.node["/V"]
    for widget in fld.widgets:
        if "/AP" in widget.node:
            del widget.node["/AP"]


def _has_javascript(pdf: Any, fields: list[Field]) -> bool:
    try:
        root = pdf.Root
        names = root.get("/Names")
        if names is not None and names.get("/JavaScript") is not None:
            return True
        action = root.get("/OpenAction")
        if action is not None and _name(action.get("/S", "")) == "JavaScript":
            return True
    except Exception:
        pass
    for fld in fields:
        try:
            if fld.node.get("/AA") is not None:
                return True
        except Exception:
            continue
    return False


_stamp_counter = [0]


def _stamp(pdf: Any, page_index: int, appearance: Any, rect: tuple) -> None:
    """Draw a Form XObject appearance onto a page at ``rect``."""
    import pikepdf

    page = pdf.pages[page_index]
    try:
        resources = page.get("/Resources")
        if resources is None:
            resources = pikepdf.Dictionary()
            page.Resources = resources
        xobjects = resources.get("/XObject")
        if xobjects is None:
            xobjects = pikepdf.Dictionary()
            resources.XObject = xobjects
    except Exception:
        _fail("validation_failed", "page resources could not be updated")
    _stamp_counter[0] += 1
    name = f"RMFm{_stamp_counter[0]}"
    while f"/{name}" in xobjects:
        _stamp_counter[0] += 1
        name = f"RMFm{_stamp_counter[0]}"
    xobjects[pikepdf.Name("/" + name)] = appearance
    try:
        bbox = [float(v) for v in appearance.BBox]
    except Exception:
        bbox = [0.0, 0.0, rect[2] - rect[0], rect[3] - rect[1]]
    bw = max(bbox[2] - bbox[0], 0.01)
    bh = max(bbox[3] - bbox[1], 0.01)
    sx = (rect[2] - rect[0]) / bw
    sy = (rect[3] - rect[1]) / bh
    tx = rect[0] - bbox[0] * sx
    ty = rect[1] - bbox[1] * sy
    content = pdf.make_stream(
        f"q {sx:.5f} 0 0 {sy:.5f} {tx:.2f} {ty:.2f} cm "
        f"/{name} Do Q\n".encode("ascii")
    )
    existing = page.get("/Contents")
    if existing is None:
        page.Contents = content
    elif isinstance(existing, pikepdf.Array):
        existing.append(content)
    else:
        page.Contents = pikepdf.Array([existing, content])


def _save_pdf(pdf: Any) -> bytes:
    buf = io.BytesIO()
    try:
        if pdf.is_encrypted:
            pdf.save(buf, encryption=True)
        else:
            pdf.save(buf)
    except Exception as exc:
        _fail(
            "validation_failed",
            f"output could not be written ({type(exc).__name__})",
        )
    return buf.getvalue()


def _prepare_font(
    ctx: Any, pdf: Any, texts: list[str], warnings: _Warnings
) -> tuple[Any, Any]:
    """(font_obj, subset|None) for ``texts``; fail closed on tofu."""
    joined = "".join(texts)
    if not joined:
        return None, None
    font_path = cjk_appearance.find_cjk_font(getattr(ctx, "models_dir", None))
    if font_path is None:
        if cjk_appearance.needs_cjk_font(joined):
            _fail(
                "missing_dependency",
                "no Noto Sans CJK font available for CJK form values; "
                "refusing to render tofu",
                hint="install fonts-noto-cjk or set REMOTE_MCP_CJK_FONT",
            )
        warnings.add("cjk_font_unavailable_helvetica_fallback")
        return cjk_appearance.helvetica_font(pdf), None
    try:
        subset = cjk_appearance.subset_font(joined, font_path)
    except cjk_appearance.UnmappedGlyphs as exc:
        _fail(
            "unmapped_glyphs",
            "characters not covered by the CJK font: "
            + "".join(exc.chars[:32]),
        )
    except cjk_appearance.FontMissing as exc:
        _fail("missing_dependency", str(exc))
    return cjk_appearance.build_type0_font(pdf, subset), subset


def _register_dr_font(pdf: Any, font_obj: Any) -> None:
    import pikepdf

    try:
        acro = pdf.Root.get("/AcroForm")
        if acro is None or font_obj is None:
            return
        dr = acro.get("/DR")
        if dr is None:
            dr = pikepdf.Dictionary()
            acro.DR = dr
        fonts = dr.get("/Font")
        if fonts is None:
            fonts = pikepdf.Dictionary()
            dr.Font = fonts
        fonts.RMF1 = font_obj
    except Exception:
        pass


def _text_appearance_for(
    pdf: Any, fld: Field, widget: Widget, display: str,
    font_obj: Any, subset: Any,
) -> Any:
    da_size, color = cjk_appearance.parse_da(fld.da)
    background, border = _mk_colors(widget.node)
    masked = bool(fld.ff & _FF_PASSWORD)
    shown = "*" * len(display) if masked else display
    comb = fld.max_len if (fld.ff & _FF_COMB and fld.max_len) else 0
    return cjk_appearance.text_appearance(
        pdf,
        text=shown,
        width=widget.rect[2] - widget.rect[0],
        height=widget.rect[3] - widget.rect[1],
        font_obj=font_obj,
        subset=subset,
        da_size=da_size,
        color=color,
        align=fld.align if fld.align in (0, 1, 2) else 0,
        multiline=bool(fld.ff & _FF_MULTILINE),
        comb_cells=comb or 0,
        background=background,
        border=border,
    )


def _button_appearances(
    pdf: Any, fld: Field, widget: Widget, on_state: str
) -> None:
    """Ensure AP/N has on+off states, preserving existing artwork."""
    import pikepdf

    node = widget.node
    try:
        ap = node.get("/AP")
        normal = ap.get("/N") if ap is not None else None
        has_on = normal is not None and f"/{on_state}" in normal
        has_off = normal is not None and "/Off" in normal
    except Exception:
        ap, normal, has_on, has_off = None, None, False, False
    if has_on and has_off:
        return
    background, border = _mk_colors(node)
    width = widget.rect[2] - widget.rect[0]
    height = widget.rect[3] - widget.rect[1]
    kind = "radio" if fld.field_type == "radio" else "check"
    states = pikepdf.Dictionary()
    states[pikepdf.Name("/" + on_state)] = cjk_appearance.mark_appearance(
        pdf, kind=kind, width=width, height=height,
        background=background, border=border,
    )
    states.Off = cjk_appearance.mark_appearance(
        pdf, kind="off", width=width, height=height,
        background=background, border=border,
    )
    if ap is None:
        ap = pikepdf.Dictionary()
        node.AP = ap
    ap.N = states


def _verify_render(
    data: bytes,
    password: str | None,
    checks: list[dict[str, Any]],
    geoms: list[dict[str, Any]],
) -> tuple[bool, bytes | None, list[str]]:
    """PDFium render-back: ink in rect + text extraction round-trip."""
    if not checks:
        return True, None, []
    try:
        import pypdfium2 as pdfium
    except Exception:
        return False, None, ["render_verify_unavailable"]
    failures: list[str] = []
    png: bytes | None = None
    doc = pdfium.PdfDocument(data, password=password) if password \
        else pdfium.PdfDocument(data)
    try:
        try:
            doc.init_forms()
        except Exception:
            pass
        by_page: dict[int, list[dict[str, Any]]] = {}
        for check in checks:
            by_page.setdefault(check["page"], []).append(check)
        for page_index in sorted(by_page):
            page = doc[page_index]
            try:
                bitmap = page.render(scale=2.0)
                image = bitmap.to_pil().convert("RGB")
                if png is None:
                    buf = io.BytesIO()
                    image.save(buf, format="PNG")
                    png = buf.getvalue()
                text = ""
                try:
                    textpage = page.get_textpage()
                    try:
                        text = textpage.get_text_range(
                            0, textpage.count_chars()
                        )
                    finally:
                        textpage.close()
                except Exception:
                    text = ""
                normalized = re.sub(r"\s+", "", text)
                geom = geoms[page_index]
                sx = image.width / max(geom["width_pt"], 1.0)
                sy = image.height / max(geom["height_pt"], 1.0)
                gray = image.convert("L")
                for check in by_page[page_index]:
                    bbox = _canonical_bbox(check["rect"], geom)
                    x0 = max(int(bbox[0] * sx), 0)
                    y0 = max(int(bbox[1] * sy), 0)
                    x1 = min(int(bbox[2] * sx), image.width)
                    y1 = min(int(bbox[3] * sy), image.height)
                    ink = sum(
                        gray.crop((x0, y0, x1, y1)).histogram()[:160]
                    ) if x1 > x0 and y1 > y0 else 0
                    ok = ink > 20
                    # Widget appearance text is not page text for
                    # PDFium; extraction round-trip is only checked
                    # where text landed in page content (flat overlay
                    # / flattened). The Poppler pdftotext round-trip
                    # for widget appearances is proven in the
                    # dual-renderer test suite (plan U3.2).
                    expected = (check.get("text") or "") \
                        if check.get("page_content") else ""
                    if ok and expected:
                        if re.sub(r"\s+", "", expected) not in normalized:
                            ok = False
                            failures.append(
                                f"verify_text_not_extracted:{check['name']}"
                            )
                    if not ok and not any(
                        f.endswith(":" + check["name"]) for f in failures
                    ):
                        failures.append(f"verify_no_ink:{check['name']}")
            finally:
                page.close()
    except Exception:
        return False, png, ["render_verify_failed"]
    finally:
        doc.close()
    return not failures, png, failures


def _password_value_state(fld: Field) -> tuple[str, str]:
    """Classify a password field's ``/V`` as ``empty`` | ``text`` | ``invalid``.

    Empty ``pikepdf.String("")`` is treated identically to absent ``/V``;
    any non-String object (dict/stream/array/etc.) is ``invalid`` so
    flattening fails closed instead of stamping fabricated repr asterisks.
    """
    import pikepdf

    val = fld.value
    if val is None:
        return "empty", ""
    if isinstance(val, pikepdf.String):
        text = _clean(_text(val), 4096)
        return ("text", text) if text else ("empty", "")
    return "invalid", ""


def _flatten(
    pdf: Any, fields: list[Field], font_obj: Any, subset: Any,
    warnings: _Warnings,
) -> None:
    """Burn widget appearances into page content; /Sig never flattened."""
    import pikepdf

    flattened_widgets: set[tuple[int, int]] = set()
    for fld in fields:
        if fld.ft == "Sig":
            if fld.widgets or fld.raw_widget_nodes:
                warnings.add("signature_field_not_flattened")
            continue
        is_password = bool(fld.ff & _FF_PASSWORD)
        if is_password:
            pw_state, pw_text = _password_value_state(fld)
            if pw_state == "invalid":
                _fail(
                    "validation_failed",
                    f"unreadable password value for {fld.name!r}; "
                    "refusing to flatten",
                )
        else:
            pw_state, pw_text = "empty", ""
        for widget in fld.widgets:
            appearance = None
            if is_password:
                # Never stamp a pre-existing widget /AP for a password
                # field: a nonconforming or malicious producer may
                # store plaintext in /AP. Regenerate a masked
                # appearance from the current String /V (or discard /AP
                # when empty; fail closed on non-String /V above).
                had_ap = False
                try:
                    had_ap = widget.node.get("/AP") is not None
                except Exception:
                    had_ap = False
                if pw_state == "text":
                    if font_obj is None:
                        _fail(
                            "validation_failed",
                            "cannot regenerate masked appearance for "
                            f"password field {fld.name!r}",
                        )
                    appearance = _text_appearance_for(
                        pdf, fld, widget, pw_text, font_obj, subset
                    )
                    warnings.add(
                        f"password_field_flatten_regenerated_masked:{fld.name}"
                    )
                elif had_ap:
                    warnings.add(
                        f"password_field_untrusted_ap_discarded:{fld.name}"
                    )
            else:
                try:
                    ap = widget.node.get("/AP")
                    normal = ap.get("/N") if ap is not None else None
                    if normal is not None:
                        if isinstance(normal, pikepdf.Stream):
                            appearance = normal
                        else:
                            state = _name(widget.node.get("/AS", "Off"))
                            appearance = normal.get("/" + state)
                except Exception:
                    appearance = None
                if appearance is None:
                    # Generate from the current value so flattening an
                    # untouched-but-valued field does not lose its text.
                    # fld.value is kept current by _apply_plan / calc
                    # blanking, so this never burns a stale value.
                    current = _field_value_json(fld)
                    if isinstance(current, str) and current and fld.options:
                        # Choice /V stores the export value; burn display.
                        current = next(
                            (d for e, d in fld.options if e == current), current
                        )
                    if isinstance(current, str) and current and font_obj is not None:
                        appearance = _text_appearance_for(
                            pdf, fld, widget, current, font_obj, subset
                        )
                    elif current is True or (
                        fld.field_type == "radio" and current
                    ):
                        on_state = widget.on_state or "Yes"
                        if fld.field_type == "checkbox" or current == on_state:
                            background, border = _mk_colors(widget.node)
                            appearance = cjk_appearance.mark_appearance(
                                pdf,
                                kind="radio" if fld.field_type == "radio"
                                else "check",
                                width=widget.rect[2] - widget.rect[0],
                                height=widget.rect[3] - widget.rect[1],
                                background=background, border=border,
                            )
            if appearance is not None:
                _stamp(pdf, widget.page, appearance, widget.rect)
            try:
                og = tuple(widget.node.objgen)
                if og != (0, 0):
                    flattened_widgets.add(og)
            except Exception:
                pass
        # Also record all raw widget nodes (including degenerate/zero-rect
        # widgets skipped by widget_for) so they are pruned from page /Annots.
        for raw_w in fld.raw_widget_nodes:
            try:
                og = tuple(raw_w.objgen)
                if og != (0, 0):
                    flattened_widgets.add(og)
            except Exception:
                pass
    for page in pdf.pages:
        try:
            annots = page.get("/Annots")
            if annots is None:
                continue
            kept = []
            for a in annots:
                og = tuple(a.objgen)
                if og != (0, 0) and og in flattened_widgets:
                    continue
                if og == (0, 0) and _name(a.get("/Subtype", "")) == "Widget" \
                        and _name(a.get("/FT", "")) != "Sig":
                    continue
                kept.append(a)
            if kept:
                page.Annots = pikepdf.Array(kept)
            elif "/Annots" in page:
                del page["/Annots"]
        except Exception:
            continue
    sig_nodes = set()
    for fld in fields:
        if fld.ft == "Sig":
            try:
                sig_nodes.add(tuple(fld.node.objgen))
            except Exception:
                pass
            for widget in fld.widgets:
                try:
                    sig_nodes.add(tuple(widget.node.objgen))
                except Exception:
                    pass
    root = pdf.Root
    acro = root.get("/AcroForm")
    if acro is None:
        return
    if not sig_nodes:
        del root["/AcroForm"]
        return

    def prune(nodes: list[Any]) -> list[Any]:
        kept = []
        for node in nodes:
            try:
                kids = node.get("/Kids")
                kid_list = list(kids) if kids is not None else []
            except Exception:
                kid_list = []
            kept_kids = prune(kid_list) if kid_list else []
            try:
                own = tuple(node.objgen) in sig_nodes
            except Exception:
                own = False
            if own or kept_kids:
                if kid_list:
                    node.Kids = pikepdf.Array(kept_kids)
                kept.append(node)
        return kept

    try:
        acro.Fields = pikepdf.Array(prune(list(acro.get("/Fields", []))))
        acro.NeedAppearances = False
        if "/CO" in acro:
            del acro["/CO"]
    except Exception:
        pass


def _plan_value(
    fld: Field, raw: Any, warnings: _Warnings
) -> dict[str, Any]:
    """Validate one value against its field; return an apply plan."""
    import pikepdf

    if fld.ft == "Sig":
        _fail("form_value_invalid",
              f"signature field {fld.name!r} cannot be filled")
    if fld.field_type == "button":
        _fail("form_value_invalid",
              f"pushbutton field {fld.name!r} cannot be filled")
    if fld.ff & _FF_READ_ONLY:
        warnings.add(f"read_only_field_filled:{fld.name}")
    if raw is None:
        return {"field": fld, "kind": "clear", "display": ""}
    if fld.field_type == "text":
        if isinstance(raw, bool) or not isinstance(raw, (str, int, float)):
            _fail("form_value_invalid",
                  f"field {fld.name!r} expects a string or number")
        text = raw if isinstance(raw, str) else _format_number(float(raw))
        text = text.replace("\r\n", "\n").replace("\r", "\n")
        if fld.max_len is not None and len(text) > fld.max_len:
            _fail(
                "form_value_invalid",
                f"value for {fld.name!r} exceeds MaxLen {fld.max_len}; "
                "refusing to truncate",
            )
        if fld.ff & _FF_COMB and not fld.max_len:
            warnings.add(f"comb_without_maxlen:{fld.name}")
        if fld.ff & _FF_RICH_TEXT:
            warnings.add(f"rich_text_value_replaced_plain:{fld.name}")
        if fld.ff & _FF_PASSWORD:
            warnings.add(f"password_field_masked:{fld.name}")
        return {"field": fld, "kind": "text", "display": text,
                "value": pikepdf.String(text)}
    if fld.field_type == "checkbox":
        on_state = next(
            (w.on_state for w in fld.widgets if w.on_state), "Yes"
        )
        if isinstance(raw, bool):
            state = on_state if raw else "Off"
        elif isinstance(raw, str) and raw in (on_state, "Off"):
            state = raw
        elif isinstance(raw, str) and raw.lower() in ("true", "yes", "on"):
            state = on_state
        elif isinstance(raw, str) and raw.lower() in ("false", "no", "off"):
            state = "Off"
        else:
            _fail("form_value_invalid",
                  f"checkbox {fld.name!r} expects a boolean or on-state")
        return {"field": fld, "kind": "checkbox", "display": "",
                "state": state, "on_state": on_state}
    if fld.field_type == "radio":
        states = [w.on_state for w in fld.widgets if w.on_state]
        if isinstance(raw, str) and raw in states:
            return {"field": fld, "kind": "radio", "display": "",
                    "state": raw}
        if isinstance(raw, str) and raw == "Off":
            return {"field": fld, "kind": "radio", "display": "",
                    "state": "Off"}
        _fail(
            "form_value_invalid",
            f"radio {fld.name!r} expects one of {states or ['<no on-states>']}",
        )
    # dropdown / listbox: match export or display, store export.
    if isinstance(raw, bool) or not isinstance(raw, (str, int, float)):
        _fail("form_value_invalid",
              f"choice field {fld.name!r} expects a string")
    wanted = raw if isinstance(raw, str) else _format_number(float(raw))
    for index, (export, display) in enumerate(fld.options):
        if wanted in (export, display):
            return {"field": fld, "kind": "choice", "display": display,
                    "value": pikepdf.String(export), "index": index}
    if fld.ff & _FF_COMBO and fld.ff & _FF_EDIT:
        return {"field": fld, "kind": "choice", "display": wanted,
                "value": pikepdf.String(wanted), "index": None}
    _fail(
        "form_value_invalid",
        f"value for choice field {fld.name!r} is not one of its options",
    )
    raise AssertionError("unreachable")


def _apply_plan(
    pdf: Any, plan: dict[str, Any], *, strategy: str,
    font_obj: Any, subset: Any, checks: list[dict[str, Any]],
) -> None:
    import pikepdf

    fld: Field = plan["field"]
    node = fld.node
    kind = plan["kind"]
    if kind == "clear":
        fld.value = None
        if "/V" in node:
            del node["/V"]
        if "/RV" in node:
            del node["/RV"]
        for widget in fld.widgets:
            if fld.field_type in ("checkbox", "radio"):
                widget.node.AS = pikepdf.Name("/Off")
            elif "/AP" in widget.node:
                del widget.node["/AP"]
        return
    if kind in ("text", "choice"):
        node.V = plan["value"]
        fld.value = plan["value"]
        if "/RV" in node:
            del node["/RV"]
        if kind == "choice":
            if plan.get("index") is not None:
                node.I = pikepdf.Array([plan["index"]])
            elif "/I" in node:
                del node["/I"]
        display = plan["display"]
        da_size, color = cjk_appearance.parse_da(fld.da)
        node.DA = pikepdf.String(
            f"/RMF1 {da_size if da_size > 0 else 0:g} Tf "
            + (" ".join(f"{c:g}" for c in color)
               + (" rg" if len(color) == 3 else " g"))
        )
        for widget in fld.widgets:
            if strategy == "need_appearances":
                if "/AP" in widget.node:
                    del widget.node["/AP"]
            else:
                appearance = _text_appearance_for(
                    pdf, fld, widget, display, font_obj, subset
                )
                widget.node.AP = pikepdf.Dictionary(N=appearance)
            if display:
                checks.append({
                    "name": fld.name, "page": widget.page,
                    "rect": widget.rect,
                    "text": "" if fld.ff & _FF_PASSWORD else display,
                })
        return
    if kind == "checkbox":
        state, on_state = plan["state"], plan["on_state"]
        node.V = pikepdf.Name("/" + state)
        fld.value = node.V
        for widget in fld.widgets:
            _button_appearances(pdf, fld, widget, on_state)
            widget.node.AS = pikepdf.Name("/" + state)
            if state != "Off":
                checks.append({
                    "name": fld.name, "page": widget.page,
                    "rect": widget.rect, "text": "",
                })
        return
    if kind == "radio":
        state = plan["state"]
        node.V = pikepdf.Name("/" + state)
        fld.value = node.V
        for widget in fld.widgets:
            on_state = widget.on_state or "Yes"
            _button_appearances(pdf, fld, widget, on_state)
            widget.node.AS = pikepdf.Name(
                "/" + (state if state == on_state else "Off")
            )
            if state != "Off" and state == on_state:
                checks.append({
                    "name": fld.name, "page": widget.page,
                    "rect": widget.rect, "text": "",
                })
        return


def _fill_one(
    ctx: Any,
    data: bytes,
    values: dict[str, Any],
    *,
    password: str | None,
    supplied: bool,
    strategy: str,
    flatten: bool,
    allow_invalidate: bool,
    render_verify: bool,
) -> _FillOutcome:
    import pikepdf

    warnings = _Warnings()
    pdf = _open_pdf(data, password, supplied=supplied)
    try:
        geoms = _geoms(pdf)
        fields, has_xfa, _has_calc, field_total = _collect_fields(pdf)
        if has_xfa:
            _fail(
                "xfa_form",
                "document contains XFA; form_fill refuses XFA/hybrid "
                "forms instead of desyncing the XFA dataset",
            )
        report = sig_verify.scan(pdf, len(data))
        if report.protected:
            if not allow_invalidate:
                _fail(
                    "signed_form_protected",
                    "document is signed, DocMDP-certified, or carries "
                    "a suspicious signature dictionary; form_fill "
                    "refuses unless allow_invalidate_signatures is true",
                )
            cleared = sig_verify.strip_signatures(pdf)
            warnings.add(
                "signatures_invalidated_by_request"
                f" ({cleared} signature entries cleared; derivative only)"
            )
            # Rescan honestly: never ship a derivative that still
            # scans as signed (e.g. a bare signature dictionary the
            # strip could not neutralise).
            if sig_verify.scan(pdf, len(data)).protected:
                _fail(
                    "signed_form_protected",
                    "signature entries could not be fully "
                    "invalidated; refusing to ship a derivative that "
                    "still scans as signed",
                )
            # Field objects survive stripping; refresh cached values.
            fields, has_xfa, _has_calc, field_total = _collect_fields(pdf)
        if _has_javascript(pdf, fields):
            warnings.add("javascript_present_not_executed")

        checks: list[dict[str, Any]] = []
        missing: list[str] = []
        needs_review = False
        filled = 0
        unflattened: bytes | None = None
        do_flatten = flatten or strategy == "overlay_flatten"
        if do_flatten and field_total > _MAX_FIELDS:
            _fail(
                "resource_limit",
                f"document has {field_total} fields, over the "
                f"{_MAX_FIELDS}-field cap; refusing to flatten "
                "because fields past the cap would be dropped",
            )

        if not fields:
            # Flat form: fill by printed label.
            try:
                candidates = flat_form.detect_flat_candidates(
                    data, password=password, geoms=geoms, pdf=pdf,
                    include_abstained=True,
                )
            except ValueError:
                _fail("resource_limit", "flat-form detection exceeded caps")
            if not candidates:
                _fail(
                    "form_field_unknown",
                    "document has no AcroForm fields and no detectable "
                    "flat-form labels",
                )
            if strategy == "need_appearances":
                warnings.add("need_appearances_not_applicable_flat_overlay")
            by_label: dict[str, list[Any]] = {}
            for cand in candidates:
                by_label.setdefault(cand.label, []).append(cand)
                by_label.setdefault(cand.label.casefold(), []).append(cand)
            plans: list[tuple[Any, str]] = []
            for key, raw in values.items():
                matches = by_label.get(key) or by_label.get(
                    str(key).rstrip(":：").strip().casefold()
                )
                if not matches:
                    missing.append(str(key)[:256])
                    continue
                if isinstance(raw, bool) or not isinstance(
                    raw, (str, int, float)
                ):
                    _fail("form_value_invalid",
                          f"flat field {key!r} expects a string or number")
                text = raw if isinstance(raw, str) \
                    else _format_number(float(raw))
                unique = []
                seen_rects = set()
                for cand in matches:
                    marker = (cand.page, cand.pdf_rect)
                    if marker not in seen_rects:
                        seen_rects.add(marker)
                        unique.append(cand)
                if len(unique) > 1:
                    warnings.add(f"duplicate_flat_label:{key}")
                    needs_review = True
                for cand in unique:
                    if cand.abstained:
                        warnings.add(
                            f"flat_registration_abstained:{cand.label}"
                            f" (residual {cand.residual_pt}pt > 2pt)"
                        )
                        if cand.label not in missing:
                            missing.append(cand.label)
                        needs_review = True
                        continue
                    plans.append((cand, text))
            if not plans and not needs_review:
                _fail(
                    "form_field_unknown",
                    "no value key matches a flat-form label",
                )
            font_obj, subset = _prepare_font(
                ctx, pdf, [text for _c, text in plans], warnings
            )
            for cand, text in plans:
                rect = cand.pdf_rect
                appearance = cjk_appearance.text_appearance(
                    pdf, text=text,
                    width=rect[2] - rect[0], height=rect[3] - rect[1],
                    font_obj=font_obj, subset=subset,
                    background=None, border=None,
                )
                _stamp(pdf, cand.page - 1, appearance, rect)
                checks.append({
                    "name": cand.label, "page": cand.page - 1,
                    "rect": rect, "text": text, "page_content": True,
                })
                filled += 1
            warnings.add("flat_form_overlay_fill")
        else:
            by_name: dict[str, list[Field]] = {}
            for fld in fields:
                by_name.setdefault(fld.name, []).append(fld)
            plans = []
            for key, raw in values.items():
                matches = by_name.get(str(key))
                if not matches:
                    missing.append(str(key)[:256])
                    continue
                for fld in matches:
                    plans.append(_plan_value(fld, raw, warnings))
            if not plans:
                _fail(
                    "form_field_unknown",
                    "no value key matches a form field name",
                )
            # Calculation fields: recompute simple patterns from the
            # post-fill values; blank the rest for review.
            planned_names = {p["field"].name for p in plans}
            values_by_name: dict[str, str] = {}
            for fld in fields:
                current = _field_value_json(fld)
                if isinstance(current, str):
                    values_by_name[fld.name] = current
            for plan in plans:
                if plan["kind"] in ("text", "choice"):
                    values_by_name[plan["field"].name] = plan["display"]
                elif plan["kind"] == "clear":
                    values_by_name.pop(plan["field"].name, None)
            calc_plans = []
            # Calculation order: topological sort derived from recognised
            # AFSimple_Calculate inputs with AcroForm /CO order (then
            # tree order) as tie-breaker. Stale stored values of all
            # auto-computed calculation fields are evicted from
            # values_by_name before evaluation so no downstream calc can
            # ever consume a stale stored upstream value (even when /CO
            # is absent or incomplete). Cycles, ambiguous duplicate calc
            # names, explicit /CO order contradictions, and unrecognised
            # JS calcs fail closed (blanked + needs_review).
            calc_fields = [
                (idx, f) for idx, f in enumerate(fields) if f.has_calculation
            ]
            auto_calcs: list[tuple[int, Field]] = []
            for idx, fld in calc_fields:
                if fld.name in planned_names:
                    warnings.add(
                        f"calculation_field_set_directly:{fld.name}"
                    )
                    needs_review = True
                    continue
                auto_calcs.append((idx, fld))
            for _idx, fld in auto_calcs:
                values_by_name.pop(fld.name, None)

            name_counts: dict[str, int] = {}
            for _idx, fld in auto_calcs:
                name_counts[fld.name] = name_counts.get(fld.name, 0) + 1

            specs: dict[str, tuple[int, Field, list[str]]] = {}
            for idx, fld in auto_calcs:
                if name_counts[fld.name] > 1:
                    warnings.add(f"calculation_ambiguous_name:{fld.name}")
                    needs_review = True
                    _blank_calc_field(fld, values_by_name)
                    continue
                spec = _simple_calc_spec(fld.calc_js)
                if spec is None:
                    warnings.add(
                        "calculation_not_recomputed_js_not_executed:"
                        + fld.name
                    )
                    needs_review = True
                    _blank_calc_field(fld, values_by_name)
                    continue
                specs[fld.name] = (idx, fld, spec[1])

            # Kahn's topological sort over simple calculation nodes.
            simple_names = set(specs)
            dependents: dict[str, list[str]] = {n: [] for n in specs}
            in_degree: dict[str, int] = {}
            for name, (_idx, _fld, dep_names) in specs.items():
                calc_deps = list(dict.fromkeys(
                    d for d in dep_names if d in simple_names
                ))
                in_degree[name] = len(calc_deps)
                for dep in calc_deps:
                    dependents[dep].append(name)

            def _priority(name: str) -> tuple[bool, int, int, str]:
                idx, fld, _deps = specs[name]
                return (
                    fld.calc_order is None,
                    fld.calc_order if fld.calc_order is not None else 0,
                    idx,
                    name,
                )

            ready: list[tuple[bool, int, int, str]] = [
                _priority(n) for n, deg in in_degree.items() if deg == 0
            ]
            heapq.heapify(ready)
            eval_order: list[str] = []
            while ready:
                _u, _co, _idx, name = heapq.heappop(ready)
                eval_order.append(name)
                for dep_name in dependents[name]:
                    in_degree[dep_name] -= 1
                    if in_degree[dep_name] == 0:
                        heapq.heappush(ready, _priority(dep_name))

            # Any remaining node is part of or downstream of a cycle.
            visited_set = set(eval_order)
            for name in sorted(simple_names - visited_set):
                _idx, fld, _deps = specs[name]
                warnings.add(f"calculation_cycle_not_recomputed:{fld.name}")
                needs_review = True
                _blank_calc_field(fld, values_by_name)

            ancestors: dict[str, set[str]] = {}
            for name in eval_order:
                _idx, fld, dep_names = specs[name]
                anc: set[str] = set()
                for d in dep_names:
                    if d in specs:
                        anc.add(d)
                        anc.update(ancestors.get(d, ()))
                ancestors[name] = anc
                contradicted = any(
                    fld.calc_order is not None
                    and specs[a][1].calc_order is not None
                    and fld.calc_order < specs[a][1].calc_order
                    for a in anc
                )
                if contradicted:
                    warnings.add(
                        f"calculation_co_order_contradiction:{fld.name}"
                    )
                    needs_review = True
                    _blank_calc_field(fld, values_by_name)
                    continue
                recomputed = _simple_calculation(fld.calc_js, values_by_name)
                if recomputed is not None:
                    calc_plans.append(_plan_value(fld, recomputed, warnings))
                    values_by_name[fld.name] = recomputed
                    warnings.add(f"calculation_recomputed_simple:{fld.name}")
                else:
                    warnings.add(
                        "calculation_not_recomputed_js_not_executed:"
                        + fld.name
                    )
                    needs_review = True
                    _blank_calc_field(fld, values_by_name)
            all_plans = plans + calc_plans
            # Font subset covers filled displays plus existing values
            # that flattening may need to burn. Password displays are
            # masked before subsetting: the subset's cmap/ToUnicode
            # tables must contain the "*" mask glyph, never the
            # password's own character set.
            texts = [
                "*" * len(p["display"])
                if p["field"].ff & _FF_PASSWORD else p["display"]
                for p in all_plans if p["display"]
            ]
            # Always include "*" for untouched valued password fields so
            # pre-save masked /AP sanitisation has the mask glyph even
            # when flatten=False.
            for fld in fields:
                if (fld.ff & _FF_PASSWORD) and fld.name not in planned_names:
                    pw_state, pw_text = _password_value_state(fld)
                    if pw_state == "text":
                        texts.append("*" * len(pw_text))
            if do_flatten:
                for fld in fields:
                    if fld.ff & _FF_PASSWORD:
                        continue
                    if fld.ft == "Tx" or fld.field_type in (
                        "dropdown", "listbox"
                    ):
                        current = _field_value_json(fld)
                        if isinstance(current, str) and current:
                            if fld.options:
                                current = next(
                                    (d for e, d in fld.options
                                     if e == current),
                                    current,
                                )
                            texts.append(current)
            font_obj, subset = _prepare_font(ctx, pdf, texts, warnings)
            _register_dr_font(pdf, font_obj)
            apply_strategy = strategy
            if strategy == "need_appearances" and do_flatten:
                # Flattening burns appearances into page content, so
                # there is no viewer left to regenerate them: generate
                # concrete appearances (also in the unflattened copy)
                # instead of stamping the stale pre-fill value.
                apply_strategy = "auto_cjk"
                warnings.add(
                    "need_appearances_appearances_generated_for_flatten"
                )
            elif strategy == "need_appearances":
                warnings.add("need_appearances_viewer_regenerates")
                if any(cjk_appearance.needs_cjk_font(t) for t in texts):
                    warnings.add("need_appearances_cjk_viewer_dependent")
                    needs_review = True
            for plan in all_plans:
                _apply_plan(
                    pdf, plan, strategy=apply_strategy,
                    font_obj=font_obj, subset=subset, checks=checks,
                )
                filled += 1
            filled -= len(calc_plans)  # recomputed, not caller-filled
            acro = pdf.Root.get("/AcroForm")
            if acro is not None:
                try:
                    acro.NeedAppearances = strategy == "need_appearances" \
                        and not do_flatten
                except Exception:
                    pass
            # Required fields still empty after the fill.
            final_values = dict(values_by_name)
            for fld in fields:
                if not (fld.ff & _FF_REQUIRED) or fld.ft == "Sig":
                    continue
                if fld.name in planned_names:
                    plan = next(
                        p for p in plans if p["field"].name == fld.name
                    )
                    empty = plan["kind"] == "clear" or (
                        plan["kind"] in ("text", "choice")
                        and not plan["display"]
                    ) or plan.get("state") == "Off"
                else:
                    empty = not final_values.get(fld.name)
                if empty and fld.name not in missing:
                    missing.append(fld.name)
                    warnings.add(f"required_field_empty:{fld.name}")
            # Sanitise untouched password widget appearances (both flatten
            # and non-flatten, including degenerate/zero-rect widgets) so
            # a malicious pre-existing plaintext /AP cannot survive in
            # either the output or the unflattened companion.
            for fld in fields:
                if not (fld.ff & _FF_PASSWORD) or fld.name in planned_names:
                    continue
                pw_state, pw_text = _password_value_state(fld)
                valid_widget_ids = {id(w.node) for w in fld.widgets}
                for widget in fld.widgets:
                    if pw_state == "text" and font_obj is not None:
                        widget.node.AP = pikepdf.Dictionary(
                            N=_text_appearance_for(
                                pdf, fld, widget, pw_text,
                                font_obj, subset,
                            )
                        )
                    elif "/AP" in widget.node:
                        del widget.node["/AP"]
                        warnings.add(
                            f"password_field_untrusted_ap_discarded:{fld.name}"
                        )
                # Strip /AP from degenerate/zero-rect widgets and fld.node.
                for raw_w in list(fld.raw_widget_nodes) + [fld.node]:
                    if id(raw_w) in valid_widget_ids:
                        continue
                    try:
                        if "/AP" in raw_w:
                            del raw_w["/AP"]
                            warnings.add(
                                f"password_field_untrusted_ap_discarded:{fld.name}"
                            )
                    except Exception:
                        pass
            if do_flatten:
                unflattened = _save_pdf(pdf)
                _flatten(pdf, fields, font_obj, subset, warnings)
                for check in checks:
                    check["page_content"] = True
                warnings.add("form_flattened_signature_fields_excluded")

        if missing:
            needs_review = True
        out = _save_pdf(pdf)
        if render_verify:
            verify_passed, png, failures = _verify_render(
                out, password, checks, geoms
            )
            for failure in failures:
                warnings.add(failure)
            if not verify_passed:
                needs_review = True
        else:
            verify_passed, png = False, None
            warnings.add("render_verify_disabled")
        return _FillOutcome(
            data=out,
            unflattened=unflattened,
            verify_png=png,
            filled_count=filled,
            missing_fields=missing[:500],
            needs_review=needs_review,
            warnings=warnings.items,
            verify_passed=verify_passed,
        )
    finally:
        pdf.close()


def _fill(ctx: Any, args: dict[str, Any]) -> dict[str, Any]:
    strategy = args.get("appearance_strategy", "auto_cjk")
    if strategy not in ("auto_cjk", "overlay_flatten", "need_appearances"):
        _fail("validation_failed", f"unknown appearance_strategy {strategy!r}")
    flatten = bool(args.get("flatten", False))
    allow_invalidate = bool(args.get("allow_invalidate_signatures", False))
    render_verify = bool(args.get("render_verify", True))
    ref = args.get("password_ref")
    password = _secret(ctx, ref) if ref is not None else None

    single = "source" in args or "values" in args
    batch = "template_artifact_id" in args or "records" in args
    if single == batch:
        _fail(
            "validation_failed",
            "exactly one of (source + values) or "
            "(template_artifact_id + records) is required",
        )
    if single:
        source, records = args.get("source"), [args.get("values")]
    else:
        source, records = args.get("template_artifact_id"), args.get("records")
    if not isinstance(records, list) or not records or len(records) > 500:
        _fail("validation_failed", "records must be a list of 1..500 maps")
    for record in records:
        if not isinstance(record, dict) or not record or len(record) > 500:
            _fail("validation_failed", "each record must be a non-empty map")
    data = _resolve_artifact(ctx, source)

    outcomes: list[_FillOutcome] = []
    for index, record in enumerate(records):
        outcomes.append(_fill_one(
            ctx, data, record,
            password=password, supplied=ref is not None,
            strategy=strategy, flatten=flatten,
            allow_invalidate=allow_invalidate,
            render_verify=render_verify,
        ))
        try:
            ctx.progress(index + 1, len(records), "form_fill")
        except Exception:
            pass

    produced: list[dict[str, Any]] = []
    is_batch = len(outcomes) > 1
    for index, outcome in enumerate(outcomes, 1):
        name = f"record-{index:03d}.pdf" if is_batch else "output.pdf"
        produced.append(_produced(
            ctx, name, outcome.data, "application/pdf", role="output"
        ))
        if outcome.unflattened is not None:
            uname = f"record-{index:03d}-unflattened.pdf" if is_batch \
                else "unflattened.pdf"
            produced.append(_produced(
                ctx, uname, outcome.unflattened, "application/pdf",
                role="unflattened",
            ))
    verify_id = None
    for outcome in outcomes:
        if outcome.verify_png is not None:
            entry = _produced(
                ctx, "verify.png", outcome.verify_png, "image/png",
                role="verify_render", retention="ephemeral_sensitive",
            )
            produced.append(entry)
            verify_id = "sha256:" + entry["sha256"]
            break
    warnings = _Warnings()
    missing: list[str] = []
    for outcome in outcomes:
        for warning in outcome.warnings:
            warnings.add(warning)
        for name in outcome.missing_fields:
            if name not in missing:
                missing.append(name)
    if is_batch:
        warnings.add(f"batch_records_filled:{len(outcomes)}")
    data_out: dict[str, Any] = {
        "job_id": _job_id(ctx),
        "state": "completed",
        "output_artifact_id": "sha256:" + produced[0]["sha256"],
        "verify_passed": all(o.verify_passed for o in outcomes),
        "filled_count": sum(o.filled_count for o in outcomes),
        "missing_fields": missing[:500],
        "unmapped_glyphs": [],
        "needs_review": any(o.needs_review for o in outcomes),
        "warnings": warnings.items,
    }
    unflattened_entries = [
        p for p in produced if p["role"] == "unflattened"
    ]
    if unflattened_entries:
        data_out["unflattened_artifact_id"] = \
            "sha256:" + unflattened_entries[0]["sha256"]
    if verify_id is not None:
        data_out["verify_render_artifact_id"] = verify_id
    return {"data": data_out, "produced_files": produced}


def run(ctx: Any) -> dict[str, Any]:
    args = ctx.args or {}
    for key in args:
        if "password" in key and not key.endswith("_ref"):
            _fail(
                "validation_failed",
                "inline passwords are forbidden; use password_ref",
            )
    if ctx.tool == "form_inspect":
        return _inspect(ctx, args)
    if ctx.tool == "form_fill":
        return _fill(ctx, args)
    _fail("validation_failed", f"forms op does not implement {ctx.tool!r}")
