"""Structural signature / DocMDP analysis for form ops (U3.2, M-12/Q-06).

Verify-only, and honest about what "verify" means here: there is no
CMS/PKCS#7 chain validator in the worker image (no pyHanko pin), so a
structurally real signature is reported ``unverified_chain`` -- never
``valid``. What this module does establish, fail-closed:

- A *real* signature dictionary: non-zero ``/Contents`` bytes plus a
  well-formed ``/ByteRange`` covering real file bytes (the accurate
  definition U2.2 ``document_inspect`` adjudicated; ``/SigFlags`` or an
  empty placeholder field alone proves nothing, so an unsigned form
  awaiting signature stays fillable).
- A *suspicious* signature dictionary: non-zero ``/Contents`` whose
  ``/ByteRange`` is absent/malformed, or a well-formed ``/ByteRange``
  over zero-filled ``/Contents``. Reads report it ``invalid``;
  mutation refuses it (stricter than read reporting, matching the
  transform/sanitize mutation posture).
- ``/Perms`` presence (DocMDP certification or UR3 usage rights) is
  mutation-protected whatever the referenced dictionary looks like:
  rewriting the file invalidates the certification, and DocMDP
  permission 2/3 form-filling is only legal as an incremental update,
  which this worker never writes.

Mutation policy (``form_fill``): ``protected`` documents refuse with
``signed_form_protected`` unless the caller explicitly passes
``allow_invalidate_signatures: true``, in which case
:func:`strip_signatures` makes the invalidation explicit in the
derivative (``/Perms`` removed, signature values/appearances cleared,
bare/orphaned signature dictionary objects neutralised, signature
fields/widgets retained unflattened for re-signing) instead of
shipping a broken signature that still claims to be signed; the
caller rescans and refuses if anything still scans as protected.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

_PDF_DATE_RE = re.compile(
    r"\AD:(\d{4})(\d{2})?(\d{2})?(\d{2})?(\d{2})?(\d{2})?"
    r"(Z|[+-]\d{2}'\d{2}')?\Z"
)

_NON_SIG_ANNOT_SUBTYPES = frozenset({
    "Text", "Link", "FreeText", "Line", "Square", "Circle",
    "Polygon", "PolyLine", "Highlight", "Underline", "Squiggly",
    "StrikeOut", "Stamp", "Caret", "Ink", "Popup", "FileAttachment",
    "Sound", "Movie", "Widget", "Screen", "PrinterMark", "TrapNet",
    "Watermark", "3D", "Redact",
})


def _is_bare_sig_candidate(obj: Any) -> bool:
    """True when a dictionary is a candidate bare/orphaned signature dict.

    Matches any ``/Type /Sig`` or ``/Type /DocTimeStamp`` dictionary,
    any dictionary carrying ``/ByteRange`` (a signature-only PDF key),
    any dictionary carrying ``/Contents`` alongside signature keys
    (``/Filter``+``/SubFilter`` or ``/Reference``), or any untyped
    dictionary carrying ``/Contents`` unless it is a standard
    non-signature annotation subtype without signature keys.
    """
    obj_type = _name(obj.get("/Type", ""))
    if obj_type in ("Sig", "DocTimeStamp"):
        return True
    if "/ByteRange" in obj:
        return True
    if "/Contents" not in obj:
        return False
    has_sig_keys = (
        ("/Filter" in obj and "/SubFilter" in obj)
        or "/Reference" in obj
    )
    if has_sig_keys and _contents_state(obj) != "absent":
        return True
    if obj_type:
        return False
    subtype = _name(obj.get("/Subtype", ""))
    if subtype in _NON_SIG_ANNOT_SUBTYPES and not (
        "/Filter" in obj or "/SubFilter" in obj or "/Reference" in obj
    ):
        return False
    return True


def _iter_all_dicts(pdf: Any) -> list[Any]:
    """Return every indirect and nested direct Dictionary in ``pdf``.

    ``pikepdf.Pdf.objects`` yields only indirect xref objects; walking
    nested containers ensures inline (direct) bare signature dicts
    cannot evade ``scan()`` or ``strip_signatures()``.
    """
    import pikepdf

    out: list[Any] = []
    seen_indirect: set[tuple[int, int]] = set()
    stack: list[tuple[Any, int]] = []
    try:
        for obj in list(pdf.objects):
            stack.append((obj, 0))
    except Exception:
        pass
    try:
        stack.append((pdf.trailer, 0))
    except Exception:
        pass
    while stack:
        obj, depth = stack.pop()
        if depth > 64:
            continue
        key = _obj_key(obj)
        if key is not None:
            if key in seen_indirect:
                continue
            seen_indirect.add(key)
        if isinstance(obj, pikepdf.Stream):
            try:
                sd = obj.stream_dict
            except Exception:
                continue
            if isinstance(sd, pikepdf.Dictionary):
                out.append(sd)
                try:
                    for val in sd.values():
                        if isinstance(
                            val, (pikepdf.Dictionary, pikepdf.Array, pikepdf.Stream)
                        ):
                            stack.append((val, depth + 1))
                except Exception:
                    pass
            continue
        if isinstance(obj, pikepdf.Dictionary):
            out.append(obj)
            try:
                for val in obj.values():
                    if isinstance(
                        val, (pikepdf.Dictionary, pikepdf.Array, pikepdf.Stream)
                    ):
                        stack.append((val, depth + 1))
            except Exception:
                pass
            continue
        if isinstance(obj, pikepdf.Array):
            try:
                for val in obj:
                    if isinstance(
                        val, (pikepdf.Dictionary, pikepdf.Array, pikepdf.Stream)
                    ):
                        stack.append((val, depth + 1))
            except Exception:
                pass
    return out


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


def byte_range_well_formed(value: Any, file_size: int) -> bool:
    """Exactly ``[a, b, c, d]`` integers covering real file bytes."""
    if value is None:
        return False
    try:
        parts = list(value)
    except Exception:
        return False
    if len(parts) != 4:
        return False
    numbers: list[int] = []
    for part in parts:
        if isinstance(part, bool) or isinstance(part, (float, str, bytes)):
            return False
        if isinstance(part, int):
            numbers.append(part)
            continue
        from decimal import Decimal

        if isinstance(part, Decimal) and part.as_tuple().exponent < 0:
            return False
        try:
            as_int = int(part)
        except Exception:
            return False
        if as_int != part:
            return False
        numbers.append(as_int)
    a, b, c, d = numbers
    if a < 0 or b <= 0 or d <= 0 or c < a + b:
        return False
    if file_size > 0 and c + d > file_size:
        return False
    return True


def _contents_state(value: Any) -> str:
    """``absent`` | ``zero`` | ``nonzero`` for a signature ``/Contents``."""
    try:
        contents = value.get("/Contents") if value is not None else None
    except Exception:
        return "absent"
    if contents is None:
        return "absent"
    try:
        raw = contents.encode("latin-1", "replace") \
            if isinstance(contents, str) else bytes(contents)
    except Exception:
        return "absent"
    if not raw or not any(raw):
        return "zero"
    return "nonzero"


def classify_signature(value: Any, file_size: int) -> str:
    """``unsigned`` | ``real`` | ``suspicious`` for a candidate sig dict."""
    if value is None:
        return "unsigned"
    try:
        has_range = "/ByteRange" in value
    except Exception:
        return "unsigned"
    contents = _contents_state(value)
    if contents == "nonzero" and has_range and byte_range_well_formed(
        value.get("/ByteRange"), file_size
    ):
        return "real"
    if contents == "nonzero":
        # Signed-looking bytes with no usable ByteRange: tampered or
        # truncated signature. Never mutate over it silently.
        return "suspicious"
    if has_range and byte_range_well_formed(value.get("/ByteRange"), file_size):
        # A real byte range reserved over zero-filled contents is not
        # a placeholder shape (placeholders reserve [0 0 0 0]).
        return "suspicious"
    return "unsigned"


def docmdp_permission(sig: Any) -> int | None:
    """DocMDP ``/P`` (1/2/3) from ``/Reference`` transform params."""
    try:
        refs = sig.get("/Reference") if sig is not None else None
        if refs is None:
            return None
        for ref in refs:
            if _name(ref.get("/TransformMethod", "")) != "DocMDP":
                continue
            params = ref.get("/TransformParams")
            if params is None:
                continue
            perm = int(params.get("/P", 0))
            if perm in (1, 2, 3):
                return perm
    except Exception:
        return None
    return None


def pdf_date_to_rfc3339(value: Any) -> str | None:
    match = _PDF_DATE_RE.match(_text(value).strip())
    if not match:
        return None
    year, mon, day, hh, mm, ss, tz = match.groups()
    mon, day = mon or "01", day or "01"
    hh, mm, ss = hh or "00", mm or "00", ss or "00"
    if not (1 <= int(mon) <= 12 and 1 <= int(day) <= 31
            and int(hh) <= 23 and int(mm) <= 59 and int(ss) <= 60):
        return None
    if tz and tz != "Z":
        sign, th, tm = tz[0], tz[1:3], tz[4:6]
        offset = f"{sign}{th}:{tm}"
    else:
        offset = "Z"
    return f"{year}-{mon}-{day}T{hh}:{mm}:{min(int(ss), 59):02d}{offset}"


@dataclass
class SignatureReport:
    has_signatures: bool = False
    docmdp_restricted: bool = False
    docmdp_permission: int | None = None
    perms_present: bool = False
    suspicious: bool = False
    signatures: list[dict[str, Any]] = field(default_factory=list)

    @property
    def protected(self) -> bool:
        """Mutation must refuse (or explicitly invalidate) this doc."""
        return self.has_signatures or self.perms_present or self.suspicious


def _obj_key(obj: Any) -> tuple[int, int] | None:
    try:
        objgen = obj.objgen
    except Exception:
        return None
    if objgen and tuple(objgen) != (0, 0):
        return (int(objgen[0]), int(objgen[1]))
    return None


def _sig_entry(
    name: str, value: Any, file_size: int, *, is_docmdp: bool = False
) -> dict[str, Any]:
    state = classify_signature(value, file_size)
    perm = docmdp_permission(value)
    if state == "real":
        status = "docmdp_locked" if (is_docmdp and perm == 1) \
            else "unverified_chain"
    elif state == "suspicious":
        status = "invalid"
    else:
        status = "unsigned"
    entry: dict[str, Any] = {
        "field_name": (name or "signature")[:256],
        "signed": state == "real",
        "status": status,
    }
    signer = _text(value.get("/Name"))[:256] if value is not None else ""
    if signer:
        entry["signer_cn"] = signer
    signed_at = pdf_date_to_rfc3339(value.get("/M")) if value is not None \
        else None
    if signed_at:
        entry["signed_at"] = signed_at
    if perm is not None:
        entry["docmdp_permission"] = perm
    return entry


def scan(pdf: Any, file_size: int) -> SignatureReport:
    """Scan fields, widget annots, ``/Perms`` and bare objects.

    Uncapped and cycle-safe: a signature hidden deep in the field tree
    or behind a ``/Kids`` cycle must not evade the mutation gate.
    """
    report = SignatureReport()
    root = pdf.Root

    perms = None
    try:
        perms = root.get("/Perms")
    except Exception:
        perms = None
    if perms is not None:
        report.perms_present = True
        try:
            items = list(perms.items())
        except Exception:
            items = []
        for key, value in items:
            is_docmdp = _name(key) == "DocMDP"
            if is_docmdp:
                report.docmdp_restricted = True
                report.docmdp_permission = docmdp_permission(value)
            state = classify_signature(value, file_size)
            if state == "real":
                report.has_signatures = True
            elif state == "suspicious":
                report.suspicious = True
            # The DocMDP/UR3 dictionary usually also appears as a Sig
            # field value; the field walk below reports it by field
            # name, so only add a Perms entry when no field carries it
            # (decided after the walk via _perms_values).
            report.signatures.append(
                _sig_entry(_name(key), value, file_size, is_docmdp=is_docmdp)
            )

    # AcroForm field tree with inherited /FT, /V and dotted /T.
    seen_sig_values: set[tuple[int, int]] = set()
    field_entries: list[dict[str, Any]] = []
    try:
        acro = root.get("/AcroForm")
        roots = list(acro.get("/Fields", [])) if acro is not None else []
    except Exception:
        roots = []
    visited: set[tuple[Any, str, str]] = set()
    stack: list[tuple[Any, str, str, Any]] = [
        (f, "", "", None) for f in roots
    ]
    while stack:
        node, prefix, inherited_ft, inherited_v = stack.pop()
        try:
            title = _text(node.get("/T", ""))
            name = f"{prefix}.{title}" if prefix and title else (title or prefix)
            ft = _name(node.get("/FT", "")) or inherited_ft
            value = node.get("/V")
            if value is None:
                value = inherited_v
            kids = node.get("/Kids")
        except Exception:
            continue
        key = _obj_key(node)
        if key is not None:
            visit = (key, ft, classify_signature(value, file_size))
            if visit in visited:
                continue
            visited.add(visit)
        if ft == "Sig":
            state = classify_signature(value, file_size)
            if state == "real":
                report.has_signatures = True
            elif state == "suspicious":
                report.suspicious = True
            vkey = _obj_key(value) if value is not None else None
            if vkey is None or vkey not in seen_sig_values:
                if vkey is not None:
                    seen_sig_values.add(vkey)
                field_entries.append(
                    _sig_entry(name, value, file_size)
                )
        if kids is not None:
            try:
                for kid in kids:
                    stack.append((kid, name, ft, value))
            except Exception:
                continue

    # Page widget annotations not reachable from /AcroForm /Fields,
    # inheriting /FT//V//T through /Parent chains.
    seen_annots: set[tuple[int, int]] = set()
    try:
        pages = list(pdf.pages)
    except Exception:
        pages = []
    for page in pages:
        try:
            annots = page.get("/Annots")
            if annots is None:
                continue
            annot_list = list(annots)
        except Exception:
            continue
        for annot in annot_list:
            akey = _obj_key(annot)
            if akey is not None:
                if akey in seen_annots:
                    continue
                seen_annots.add(akey)
            try:
                if _name(annot.get("/Subtype", "")) != "Widget":
                    continue
            except Exception:
                continue
            ft, value, parts = "", None, []
            node, seen_chain = annot, set()
            while node is not None:
                nkey = _obj_key(node)
                if nkey is not None:
                    if nkey in seen_chain:
                        break
                    seen_chain.add(nkey)
                try:
                    if not ft:
                        ft = _name(node.get("/FT", ""))
                    if value is None and node.get("/V") is not None:
                        value = node.get("/V")
                    title = _text(node.get("/T", ""))
                    if title:
                        parts.append(title)
                    node = node.get("/Parent")
                except Exception:
                    break
            if ft != "Sig":
                continue
            state = classify_signature(value, file_size)
            if state == "real":
                report.has_signatures = True
            elif state == "suspicious":
                report.suspicious = True
            vkey = _obj_key(value) if value is not None else None
            name = ".".join(reversed(parts))
            already = any(
                e["field_name"] == name for e in field_entries
            ) if name else False
            if not already and (vkey is None or vkey not in seen_sig_values):
                if vkey is not None:
                    seen_sig_values.add(vkey)
                field_entries.append(_sig_entry(name, value, file_size))

    # Bare signature dictionaries reachable from nowhere above (both
    # indirect xref objects and inline/direct dictionaries nested inside
    # containers). Classifies any /Type /Sig or /Type /DocTimeStamp
    # object or either /ByteRange or /Contents alone (excluding ordinary
    # non-signature PDF objects like pages/annots).
    try:
        for obj in _iter_all_dicts(pdf):
            try:
                if not _is_bare_sig_candidate(obj):
                    continue
                state = classify_signature(obj, file_size)
                if state == "real":
                    report.has_signatures = True
                elif state == "suspicious":
                    report.suspicious = True
            except Exception:
                continue
    except Exception:
        pass

    # Merge: field entries first (named), then Perms entries whose
    # dictionary no field reported. Perms entries were provisionally
    # appended first; rebuild in field-first order, dropping a Perms
    # entry when a field entry carries the same signer/status/perm
    # and the Perms dict is the field's value (same object).
    perms_entries = report.signatures
    merged = list(field_entries)
    for entry in perms_entries:
        duplicate = any(
            e["signed"] == entry["signed"]
            and e["status"] in (entry["status"], "unverified_chain",
                                "docmdp_locked")
            and e.get("docmdp_permission") == entry.get("docmdp_permission")
            and entry["field_name"] in ("DocMDP", "UR3")
            and report.docmdp_restricted
            for e in field_entries
        )
        # Keep the certification visible even when a field carries the
        # same dictionary: docmdp_restricted/docmdp_permission on the
        # report carry it, and the field entry gains the permission.
        if duplicate:
            for e in merged:
                if entry.get("docmdp_permission") is not None and \
                        "docmdp_permission" not in e:
                    e["docmdp_permission"] = entry["docmdp_permission"]
                if entry["status"] == "docmdp_locked" and e["signed"]:
                    e["status"] = "docmdp_locked"
            continue
        merged.append(entry)
    report.signatures = merged[:64]
    return report


def strip_signatures(pdf: Any) -> int:
    """Explicitly invalidate signatures in a derivative.

    Removes ``/Perms``, clears ``/V`` and the normal appearance of
    every signature field/widget (fields and widgets themselves are
    retained, unflattened, ready for re-signing), neutralises every
    bare/orphaned signature dictionary object (including the former
    ``/V``/``/Perms`` dictionaries, which would otherwise survive as
    orphan objects and still scan as signed), and resets
    ``/SigFlags`` to reflect remaining signature fields. Returns the
    number of signature entries cleared. Callers rescan afterwards
    and refuse if the derivative still scans as protected.
    """
    cleared = 0
    counted_values: set[tuple[int, int]] = set()
    root = pdf.Root
    if "/Perms" in root:
        try:
            for value in root["/Perms"].values():
                vkey = _obj_key(value)
                if vkey is not None:
                    counted_values.add(vkey)
        except Exception:
            pass
        del root["/Perms"]
        cleared += 1
    sig_fields = 0
    try:
        acro = root.get("/AcroForm")
        roots = list(acro.get("/Fields", [])) if acro is not None else []
    except Exception:
        acro, roots = None, []
    visited: set[tuple[int, int]] = set()
    stack: list[tuple[Any, str]] = [(f, "") for f in roots]
    nodes: list[Any] = []
    while stack:
        node, inherited_ft = stack.pop()
        key = _obj_key(node)
        if key is not None:
            if key in visited:
                continue
            visited.add(key)
        try:
            ft = _name(node.get("/FT", "")) or inherited_ft
            kids = node.get("/Kids")
        except Exception:
            continue
        if ft == "Sig":
            sig_fields += 1
            nodes.append(node)
        if kids is not None:
            try:
                for kid in kids:
                    stack.append((kid, ft))
            except Exception:
                continue
    try:
        for page in pdf.pages:
            annots = page.get("/Annots")
            if annots is None:
                continue
            for annot in list(annots):
                try:
                    if _name(annot.get("/Subtype", "")) != "Widget":
                        continue
                    node, ft, seen, chain = annot, "", set(), []
                    while node is not None:
                        nkey = _obj_key(node)
                        if nkey is not None:
                            if nkey in seen:
                                break
                            seen.add(nkey)
                        chain.append(node)
                        if not ft:
                            ft = _name(node.get("/FT", ""))
                        node = node.get("/Parent")
                    if ft == "Sig":
                        # Clear /V//AP on the whole chain: the value
                        # may live on a parent field dictionary, not
                        # on the widget annotation itself.
                        nodes.extend(chain)
                except Exception:
                    continue
    except Exception:
        pass
    seen_nodes: set[tuple[int, int]] = set()
    for node in nodes:
        key = _obj_key(node)
        if key is not None:
            if key in seen_nodes:
                continue
            seen_nodes.add(key)
        try:
            if node.get("/V") is not None:
                vkey = _obj_key(node.get("/V"))
                if vkey is not None:
                    counted_values.add(vkey)
                del node["/V"]
                cleared += 1
            ap = node.get("/AP")
            if ap is not None and ap.get("/N") is not None:
                del ap["/N"]
                if len(ap) == 0:
                    del node["/AP"]
        except Exception:
            continue
    if acro is not None:
        try:
            # Bit 1: signatures exist (fields remain); bit 2 append-only
            # no longer applies to an explicitly invalidated derivative.
            acro.SigFlags = 1 if sig_fields else 0
        except Exception:
            pass
    # Bare signature dictionaries: orphan objects reachable from no
    # field/Perms entry, plus the former /V//Perms dictionaries just
    # unreferenced above. Left alone they survive the rewrite and a
    # rescan still reports the derivative as signed, so strip the
    # signature payload keys from every non-unsigned one. Unsigned
    # placeholders (zero-filled /Contents, [0 0 0 0] /ByteRange) are
    # retained untouched for re-signing.
    for obj in _iter_all_dicts(pdf):
        try:
            if not _is_bare_sig_candidate(obj):
                continue
            if classify_signature(obj, 0) == "unsigned":
                continue
            for key in (
                "/Contents", "/ByteRange", "/Reference", "/Name",
                "/M", "/Reason", "/Location", "/ContactInfo",
                "/Prop_Build",
            ):
                if key in obj:
                    del obj[key]
            okey = _obj_key(obj)
            if okey is None or okey not in counted_values:
                cleared += 1
                if okey is not None:
                    counted_values.add(okey)
        except Exception:
            continue
    return cleared
