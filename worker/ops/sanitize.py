"""document_sanitize op (U2.5).

Strips active content and hidden channels with pikepdf (including
``pikepdf.sanitize.Sanitizer``) from one artifact source. Invariants:

- Sanitize is NOT redaction: visible page content is untouched and
  the result carries ``sanitize_note: sanitize_is_not_redaction``.
- Signed / DocMDP documents fail closed (``signed_form_protected``);
  stripping would invalidate signatures. Detection is
  deliberately over-broad: ``/Perms``, non-zero ``/SigFlags``,
  or a ``/ByteRange`` key on any reachable dict counts as
  signed, even without ``/Type /Sig``/``/Contents``/``/Filter``;
  an unsigned placeholder (no ``/ByteRange`` anywhere,
  ``/SigFlags`` 0) is allowed.
- XFA is never silently stripped: requesting ``acroform`` strip on
  an XFA document fails with ``xfa_form``; otherwise XFA presence is
  reported in ``remaining_warnings``, with a specific warning that
  XFA scripts may remain when ``javascript`` strip is requested.
- Hidden (OFF) optional-content layers fail closed when
  ``hidden_layers`` strip is requested: removing the layer
  definitions would make hidden content visible. Hidden includes
  layers hidden only by a usage-application (``/AS``) dict or an
  OCG ``/Usage`` state of ``/OFF`` -- ``/View`` ``/ViewState``,
  ``/Print`` ``/PrintState``, or ``/Export`` ``/ExportState`` --
  even when the default config lists them ``/ON`` and they are
  visible on screen: stripping would make print/export-hidden
  content print and export (safe default: refuse). Membership
  dicts (OCMDs) are evaluated, not just scanned: a ``/VE``
  visibility expression is evaluated recursively (``/And`` /
  ``/Or`` / ``/Not`` over OCG states) and a ``/P`` policy over
  its ``/OCGs``; an expression/policy that is not visible, or
  that cannot be evaluated (unknown or malformed operand,
  operator, or referenced layer state), fails closed. OCGs and
  OCMDs are detected structurally (``/Usage`` / ``/VE`` /
  ``/OCGs``+``/P`` shape, or reference from ``/OCProperties``,
  a config ``/ON``/``/OFF``/``/AS`` list, an ``/OC`` entry, or
  a ``/Properties`` resource), so omitting ``/Type /OCG`` or
  ``/Type /OCMD`` does not evade the refusal. A layer the
  default config lists ``/ON`` is likewise hidden when an
  auto-executed action turns it off: a ``/SetOCGState`` action
  reachable from the catalog ``/OpenAction``, any ``/AA``
  additional-actions dict, or the document-level
  ``/Names/JavaScript`` name tree (following ``/Next``
  chains) whose ``/State`` lists the layer under ``/OFF``
  or ``/Toggle``, or
  whose ``/State``/``/Next``/``/AA`` chain cannot be evaluated
  (malformed state array, unknown mode, non-dict operand,
  malformed chain link), counts as hidden/unevaluable in the
  shared inventory, so both this strip and the transform
  rebuild gate refuse instead of exposing the content once
  ``/OCProperties`` is gone. An ``/ON``-only auto action hides
  nothing and passes; a click-only action (``/A``) is not
  auto-executed and does not make its layer hidden. Use
  redaction or rasterize-rebuild for hidden content.
  Auto-executed JavaScript (reachable from the catalog
  ``/OpenAction``, any ``/AA`` dict, or the document-level
  ``/Names/JavaScript`` name tree -- its scripts execute on
  open, seeded through nested ``/Kids`` -- through ``/Next``
  chains) coexisting with optional content is likewise
  hidden/unevaluable: arbitrary JavaScript cannot be
  evaluated, and ``getOCGs()[].state = false`` hides a
  default-``/ON`` layer. A malformed JavaScript name tree
  fails closed the same way. Auto JavaScript without
  optional content, and click-only JavaScript (``/A``), are
  unaffected. A ``/Next`` self-cycle is an unevaluable
  chain and counts the same way.
- Launch/URI/external actions and multimedia are stripped with
  ``javascript`` (active content), collection with
  ``attachments``/``embedded_files``, and search-index/web-capture
  data with ``metadata``. ``embedded_files`` also removes
  FileAttachment annotation shells in-channel, and ``metadata``
  removes object-level XMP in-channel (catalog XMP is the separate
  ``xmp`` channel); every such removal is disclosed in
  ``remaining_warnings`` with counts, and presence without the
  mapped channel is warned with counts. Over-strip of unrequested
  channels is disclosed in ``removed_counts`` and warnings.
  Malformed external actions -- a dict carrying a ``/GoToR``,
  ``/GoToE``, ``/SubmitForm``, ``/ImportData``, ``/URI``, or
  ``/Launch`` key with no ``/S`` -- count as external actions,
  are stripped by key under ``javascript``, and are warned
  when present, so the residue check never reports a false
  clean. Name trees (JavaScript, EmbeddedFiles) are walked
  through nested ``/Kids`` nodes iteratively with no depth
  cap (a 70-deep tree counts its entry in full; the step cap
  fails closed with ``resource_limit``). A cyclic or shared
  tree node counts its pairs once, never as an extra
  malformed entry; genuinely malformed branches count by
  their distinct malformed value. Attachment quantities are
  distinct filespec objects: ``attachments`` is the
  EmbeddedFiles name-tree set and ``embedded_files`` its
  union with ``/AF`` filespecs and FileAttachment ``/FS``
  filespecs, so a shared filespec counts once in both
  modules and nested trees count in full.
- Passwords come only from ``ctx.secrets`` (supervisor FD pipe keyed
  by ``password_ref``); inline passwords are rejected and passwords
  never reach argv, files, or results. Encryption is always
  preserved exactly (passwords, permissions, R -- including
  empty-user-password and user-only-password documents) via pikepdf
  ``encryption=True``; sanitize has no decrypt contract and never
  silently decrypts, grants permissions, or resets the owner.
- ``dry_run`` applies in memory, reports would-be counts, and
  produces no output artifact.
- JavaScript is one measured quantity: distinct script actions
  (``/S /JavaScript`` or any dict carrying ``/JS``), so a script in
  both the name tree and an action counts once and a ``/JS``
  without ``/S`` still counts. Associated files (``/AF``) are
  counted wherever they hang (catalog, page, annotation), and
  malformed action dicts carrying ``/URI``/``/Launch`` keys with
  no ``/S`` count as external actions and are stripped by key.
- Removed counts are measured before/after per channel over the
  whole reachable object graph (all locations: catalog, pages,
  annotations, fields, outlines, name trees, actions) and verified:
  a requested channel that still has residue after stripping fails
  closed instead of reporting success. The inventory and delete
  walks share a step cap (``_MAX_WALK_STEPS``); exceeding it fails
  closed with ``resource_limit`` rather than truncating the walk
  and undercounting residue or leaving keys behind.
"""

from __future__ import annotations

import hashlib
import io
import itertools
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

OP_SPEC = {"tool": "document_sanitize", "slot": "light"}

_ARTIFACT_RE = re.compile(r"\Asha256:([0-9a-f]{64})\Z")
_JOB_RE = re.compile(r"\Ajob_[A-Za-z0-9_-]{8,64}\Z")
_CHANNELS = (
    "javascript",
    "openaction",
    "metadata",
    "xmp",
    "attachments",
    "embedded_files",
    "annotations",
    "thumbnails",
    "outlines",
    "acroform",
    "hidden_layers",
)
# Step cap for every reachable-graph walk (inventory and the two
# delete walks). A walk that would exceed it fails closed with
# resource_limit: a truncated inventory undercounts hidden layers
# and residue, and a truncated delete leaves keys the truncated
# residue check then cannot see. Module-level so tests can
# monkeypatch it small instead of building a 500k-object PDF.
_MAX_WALK_STEPS = 500_000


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
    m = _ARTIFACT_RE.match(source)
    if not m:
        _fail(
            "path_outside_roots",
            "source is not an artifact id; host paths are not accepted by the worker",
        )
    digest = m.group(1)
    base = Path(ctx.artifacts_dir)
    for path in (
        base / "sha256" / digest[:2] / digest,
        base / "sha256" / digest,
        base / digest,
    ):
        cursor = base
        ok = True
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


def _sig_value_signed(value: Any) -> bool:
    try:
        return value is not None and "/ByteRange" in value
    except Exception:
        return False


def _is_signed(pdf: Any) -> bool:
    """Signed / DocMDP detection. An unsigned /Sig field (no value
    or no /ByteRange, /SigFlags 0) is allowed."""
    import pikepdf

    root = pdf.Root
    if "/Perms" in root:
        return True
    acro = root.get("/AcroForm")
    if acro is not None:
        try:
            if int(acro.get("/SigFlags", 0)) != 0:
                return True
        except Exception:
            return True
        # No step cap: a cap silently truncates the walk and a
        # signed field past it would be missed. Termination is
        # by visited set instead -- each indirect field is
        # checked once, so Kids cycles and shared subtrees
        # cannot loop or blow up, and direct fields form a
        # finite embedded tree. Distinct fields are bounded by
        # the object count the pdf.objects scan below already
        # walks uncapped.
        # /FT is inheritable: a kid widget may carry no /FT of
        # its own and inherit /Sig from its parent field, so the
        # effective field type propagates down the walk. And any
        # field/kid whose /V carries a /ByteRange is signed
        # regardless of /FT -- a typeless kid with a ByteRange-only
        # value (SigFlags 0, absent from /Annots) is a signature,
        # not a placeholder. A /V without /ByteRange stays an
        # unsigned placeholder and is allowed.
        stack = [(f, "") for f in acro.get("/Fields", [])]
        visited: set[tuple[int, int]] = set()
        while stack:
            field, inherited_ft = stack.pop()
            try:
                objgen = field.objgen
            except Exception:
                objgen = (0, 0)
            if objgen != (0, 0):
                if objgen in visited:
                    continue
                visited.add(objgen)
            try:
                effective_ft = str(field.get("/FT", "")) or inherited_ft
                if _sig_value_signed(field.get("/V")):
                    return True
                stack.extend(
                    (kid, effective_ft)
                    for kid in list(field.get("/Kids", []))
                )
            except Exception:
                continue
    for page in pdf.pages:
        # A malformed (non-array) /Annots must not crash the
        # check; the pdf.objects scan below still sees any
        # ByteRange dict it references.
        annots = page.get("/Annots")
        if not isinstance(annots, pikepdf.Array):
            continue
        for annot in list(annots):
            try:
                if _is_dict(annot) and _sig_value_signed(annot.get("/V")):
                    return True
            except Exception:
                continue
    for obj in pdf.objects:
        try:
            # In a valid PDF only signature dictionaries carry
            # /ByteRange; fail closed and treat any
            # ByteRange-bearing dict as signed, whatever /Type,
            # /Contents, or /Filter it omits.
            if isinstance(obj, pikepdf.Dictionary) and _sig_value_signed(obj):
                return True
        except Exception:
            continue
    return False


_EXTERNAL_ACTIONS = {"/URI", "/Launch", "/GoToR", "/GoToE", "/SubmitForm", "/ImportData"}
_MULTIMEDIA_ACTIONS = {"/Rendition", "/Movie", "/Sound", "/RichMediaExecute"}
_MEDIA_ANNOT_KEYS = ("/Movie", "/Sound", "/RichMediaContent", "/RichMediaSettings", "/3DD")


# Monotonic source of unique fallback keys for _obj_key. Never
# id(): a freed pikepdf wrapper's id can be reused by a different
# direct object, which would merge two distinct objects' keys.
_DIRECT_KEY_COUNTER = itertools.count(1)


def _obj_key(obj: Any) -> Any:
    """Identity key for counting distinct indirect/direct objects.

    Indirect objects key by objgen. Direct objects have no
    stable identity in pikepdf (each access wraps them anew),
    so they key by a bounded structural fingerprint: the same
    direct dict reached via ``/OC``, the walk, and a config
    list counts once, and a direct layer copy in a ``/VE``
    operand matches its identical listed copy. Distinct but
    identical direct dicts merge in the count only; hidden
    detection is unaffected (a merged hidden copy still marks
    the key hidden). Over-budget fingerprints fall back to a
    fresh counter value per call, which can only split a key
    (the same object keys differently on re-access), never
    merge two distinct objects.
    """
    import pikepdf

    try:
        og = obj.objgen
    except Exception:
        og = (0, 0)
    if og != (0, 0):
        return og
    budget = [1000]

    def fingerprint(node: Any, depth: int) -> Any:
        budget[0] -= 1
        if budget[0] < 0 or depth > 20:
            raise ValueError("fingerprint over budget")
        try:
            node_og = node.objgen
        except Exception:
            node_og = (0, 0)
        if node_og != (0, 0):
            return ("ref", node_og)
        if isinstance(node, (pikepdf.Dictionary, pikepdf.Stream)):
            return (
                "dict",
                tuple(
                    (key, fingerprint(node[key], depth + 1))
                    for key in sorted(node.keys())
                ),
            )
        if isinstance(node, pikepdf.Array):
            return (
                "array",
                tuple(
                    fingerprint(item, depth + 1)
                    for item in list(node)
                ),
            )
        return (type(node).__name__, repr(node))

    try:
        return ("direct", fingerprint(obj, 0))
    except Exception:
        return ("direct-fallback", next(_DIRECT_KEY_COUNTER))


_USAGE_STATES = (
    ("/View", "/ViewState"),
    ("/Print", "/PrintState"),
    ("/Export", "/ExportState"),
)
_USAGE_KEYS = frozenset({
    "/CreatorInfo", "/Language", "/Export", "/Zoom", "/Print",
    "/View", "/User", "/PageElement",
})
_OCG_KEYS = frozenset({"/Type", "/Name", "/Usage", "/Intent"})
_OCMD_KEYS = frozenset({"/Type", "/OCGs", "/P", "/VE"})
_CONFIG_KEYS = frozenset({
    "/BaseState", "/ON", "/OFF", "/AS", "/Order", "/RBGroups",
    "/Locked",
})


def _is_dict(obj: Any) -> bool:
    # Not duck-typing: every pikepdf Object exposes get/keys,
    # arrays and names included.
    import pikepdf

    return isinstance(obj, (pikepdf.Dictionary, pikepdf.Stream))


def _dict_keys(obj: Any) -> set[str]:
    try:
        return set(obj.keys())
    except Exception:
        return set()


def _usage_state_hidden(ocg: Any) -> bool:
    """True if an OCG's usage dict hides it in any state.

    ``/ViewState``, ``/PrintState``, and ``/ExportState`` are
    checked alike, with or without an ``/AS`` entry applying
    them: a layer visible on screen but ``/OFF`` for print or
    export would start printing/exporting if its definition
    were stripped, so the safe default is to refuse. A state
    that is present but not ``/ON`` (``/OFF`` or malformed),
    and a malformed usage dict, fail closed as hidden. A
    missing section or state defaults to ``/ON`` per spec.
    """
    try:
        if not _is_dict(ocg):
            return True
        usage = ocg.get("/Usage")
        if usage is None:
            return False
        if not _is_dict(usage):
            return True
        for section, state_key in _USAGE_STATES:
            entry = usage.get(section)
            if entry is None:
                continue
            if not _is_dict(entry):
                return True
            if state_key in entry and str(entry.get(state_key)) != "/ON":
                return True
        return False
    except Exception:
        return True


def _is_ocmd_like(obj: Any) -> bool:
    """Structural OCMD detection, ``/Type`` or not.

    A membership dict is the only dict carrying ``/VE``, and
    ``/OCGs`` is membership shape (extra keys do not evade
    it); the only other ``/OCGs`` carriers, ``/OCProperties``
    (``/OCGs`` + ``/D``) and ``/AS`` entries (``/OCGs`` +
    ``/Event``/``/Category``), do not match.
    """
    if not _is_dict(obj):
        return False
    try:
        if str(obj.get("/Type", "")) == "/OCMD":
            return True
        if "/VE" in obj:
            return True
        if "/OCGs" in obj and not (
            {"/D", "/Event", "/Category"} & _dict_keys(obj)
        ):
            return True
    except Exception:
        return False
    return False


def _is_ocg_like(obj: Any) -> bool:
    """Structural OCG detection, ``/Type`` or not.

    A recognized ``/Usage`` dict, or ``/Name`` + ``/Intent``
    outside a configuration dict, is layer shape. Name-only
    layers are caught by reference context instead (see
    ``_inventory``): ``/OCProperties``, config lists, ``/OC``,
    and ``/Properties`` resources.
    """
    if not _is_dict(obj) or _is_ocmd_like(obj):
        return False
    try:
        if str(obj.get("/Type", "")) == "/OCG":
            return True
        if "/Type" in obj:
            # A typed dict of another kind (image XObject with
            # /Name + rendering /Intent, annotation, ...) is not
            # a typeless layer.
            return False
        usage = obj.get("/Usage")
        if _is_dict(usage) and _dict_keys(usage) & _USAGE_KEYS:
            return True
        if (
            "/Name" in obj
            and "/Intent" in obj
            and "/Subtype" not in obj
            and not (_dict_keys(obj) & _CONFIG_KEYS)
        ):
            return True
    except Exception:
        return False
    return False


def _oc_property_kind(obj: Any) -> str | None:
    """Classify a ``/Properties`` resource value as OC or not.

    Property lists also carry marked-content dicts (``/MCID``,
    ``/ActualText``, ``/Lang``, artifact ``/Type``/``/Subtype``,
    ...); those stay. But in ``/Properties`` context any dict
    carrying an optional-content key is OC whatever else it
    carries: extra keys, or a ``/Type`` of some other kind, do
    not evade classification (a name-only layer with a stray
    key, or a usage-hidden layer typed as something else,
    would otherwise survive the strip uncounted -- residue
    the inventory also cannot see). Over-stripping a
    marked-content list that happens to carry ``/Name``,
    ``/Usage``, or ``/Intent`` is the fail-closed side and is
    counted in ``removed_counts``.
    """
    if _is_ocmd_like(obj):
        return "ocmd"
    if _is_ocg_like(obj):
        return "ocg"
    if not _is_dict(obj):
        return None
    keys = _dict_keys(obj)
    if keys & {"/OCGs", "/P", "/VE"}:
        # Membership shape even with extra keys that would make
        # the dict look like an /AS entry or /OCProperties
        # elsewhere, and even under a foreign /Type.
        return "ocmd"
    if keys & {"/Name", "/Usage", "/Intent"}:
        return "ocg"
    if keys - {"/Type"} and keys <= _OCMD_KEYS:
        return "ocmd"
    if keys - {"/Type"} and keys <= _OCG_KEYS:
        return "ocg"
    return None


def _as_ocgs(config: Any) -> tuple[list[Any], list[Any], bool]:
    """(hidden, referenced, malformed) from a config's ``/AS``.

    An ``/AS`` entry sets each listed OCG's state on its
    ``/Event`` (``/View``/``/Print``/``/Export``) from its usage
    dict: the category matching the event is decided by that
    state (already checked unconditionally by
    ``_usage_state_hidden``); any other category (Zoom,
    Language, User, ...) present in the usage dict can likewise
    hide the layer on that event, so it is treated as hidden
    (fail closed). A malformed entry -- unknown/missing event
    or category (a category that is not a known usage-dict
    category name, or not a name at all), non-dict OCG --
    hides its referenced OCGs, or is reported malformed when
    it references none.
    """
    import pikepdf

    hidden: list[Any] = []
    referenced: list[Any] = []
    malformed = False
    try:
        apps = config.get("/AS")
    except Exception:
        return hidden, referenced, True
    if apps is None:
        return hidden, referenced, False
    if not isinstance(apps, pikepdf.Array):
        return hidden, referenced, True
    for app in list(apps):
        if not _is_dict(app):
            malformed = True
            continue
        raw_ocgs = app.get("/OCGs")
        if _is_dict(raw_ocgs):
            ocgs = [raw_ocgs]
        elif isinstance(raw_ocgs, pikepdf.Array):
            ocgs = list(raw_ocgs)
        else:
            ocgs = []
            malformed = True
        dict_ocgs = [o for o in ocgs if _is_dict(o)]
        if len(dict_ocgs) != len(ocgs):
            malformed = True
        referenced.extend(dict_ocgs)
        event = str(app.get("/Event", ""))
        raw_categories = app.get("/Category")
        if isinstance(raw_categories, pikepdf.Array):
            categories = [str(c) for c in list(raw_categories)]
        elif raw_categories is not None and str(
            raw_categories
        ).startswith("/"):
            categories = [str(raw_categories)]
        else:
            categories = []
        if (
            event not in ("/View", "/Print", "/Export")
            or not categories
            or any(cat not in _USAGE_KEYS for cat in categories)
        ):
            # Unevaluable application: it may hide every layer it
            # references, on an event we cannot rule out.
            hidden.extend(dict_ocgs)
            if not dict_ocgs:
                malformed = True
            continue
        for ocg in dict_ocgs:
            if _usage_state_hidden(ocg):
                hidden.append(ocg)
                continue
            usage = ocg.get("/Usage")
            if usage is None:
                continue
            if not _is_dict(usage):
                hidden.append(ocg)
                continue
            if any(
                cat != event and cat in usage for cat in categories
            ):
                hidden.append(ocg)
    return hidden, referenced, malformed


def _eval_ve(expr: Any, ocg_state: Any) -> bool | None:
    """Evaluate a ``/VE`` visibility expression recursively.

    ``[/And|/Or operand...]`` / ``[/Not operand]`` where an
    operand is a nested expression array or an OCG whose state
    ``ocg_state`` knows. Returns True (visible), False (not
    visible), or None (unevaluable: malformed operator/arity,
    non-OCG or unknown-state operand, cycle, or depth/size
    overrun). Any unevaluable operand makes the whole
    expression unevaluable -- no dominance shortcut -- so the
    caller fails closed.
    """
    import pikepdf

    budget = [10000]

    def rec(node: Any, depth: int, path: list[Any]) -> bool | None:
        budget[0] -= 1
        if budget[0] < 0 or depth > 32:
            return None
        if not isinstance(node, pikepdf.Array):
            return None
        # Indirect arrays can contain themselves; direct ones
        # cannot cycle in a file, and the depth cap bounds them.
        if _obj_key(node) in path:
            return None
        items = list(node)
        if len(items) < 2:
            return None
        operator = str(items[0])
        if operator not in ("/And", "/Or", "/Not"):
            return None
        if operator == "/Not" and len(items) != 2:
            return None
        values: list[bool] = []
        for operand in items[1:]:
            budget[0] -= 1
            if budget[0] < 0:
                return None
            if isinstance(operand, pikepdf.Array):
                value = rec(operand, depth + 1, path + [_obj_key(node)])
            elif _is_dict(operand):
                value = ocg_state(operand)
            else:
                value = None
            if value is None:
                return None
            values.append(value)
        if operator == "/And":
            return all(values)
        if operator == "/Or":
            return any(values)
        return not values[0]

    return rec(expr, 0, [])


def _eval_ocmd_policy(ocmd: Any, ocg_state: Any) -> bool | None:
    """Evaluate an OCMD ``/P`` policy over its ``/OCGs``.

    True/False as in ``_eval_ve``; None when the policy is
    unknown, the layer list is missing/empty/malformed, or any
    referenced layer's state is unknown.
    """
    import pikepdf

    try:
        policy = str(ocmd.get("/P", "/AnyOn"))
        if policy not in ("/AnyOn", "/AllOn", "/AnyOff", "/AllOff"):
            return None
        raw_refs = ocmd.get("/OCGs")
        if _is_dict(raw_refs):
            refs = [raw_refs]
        elif isinstance(raw_refs, pikepdf.Array):
            refs = list(raw_refs)
        else:
            return None
        if not refs:
            return None
        states: list[bool] = []
        for ref in refs:
            if not _is_dict(ref):
                return None
            state = ocg_state(ref)
            if state is None:
                return None
            states.append(state)
    except Exception:
        return None
    if policy == "/AnyOn":
        return any(states)
    if policy == "/AllOn":
        return all(states)
    if policy == "/AnyOff":
        return any(not s for s in states)
    return all(not s for s in states)


def _ocmd_not_visible(ocmd: Any, ocg_state: Any) -> bool:
    """True if a membership dict hides content or is unevaluable.

    ``/VE`` and ``/P``+``/OCGs`` are both evaluated when both
    are present (spec gives ``/VE`` precedence, but a viewer
    that ignores it would apply the policy; fail closed on
    either). A membership dict with neither is unevaluable.
    """
    results: list[bool | None] = []
    try:
        if "/VE" in ocmd:
            results.append(_eval_ve(ocmd.get("/VE"), ocg_state))
        if "/OCGs" in ocmd or "/P" in ocmd:
            results.append(_eval_ocmd_policy(ocmd, ocg_state))
    except Exception:
        return True
    if not results:
        return True
    return any(result is not True for result in results)


def _is_file_attachment_shell(annot: Any) -> bool:
    try:
        return str(annot.get("/Subtype", "")) == "/FileAttachment"
    except Exception:
        return False


def _name_tree_pairs(
    node: Any,
) -> tuple[list[tuple[Any, Any]], list[Any]]:
    """(pairs, malformed values) for a name tree, /Kids included.

    Name trees nest through /Kids nodes carrying /Limits;
    reading only the root /Names silently drops nested
    JavaScript/EmbeddedFiles entries (and a /Kids-only root
    raised, counting a phantom single entry). The walk is
    iterative with no depth cap -- a 70-deep tree counts its
    entry in full -- and a step cap that fails closed with
    ``resource_limit``. A cyclic or shared node is visited
    once: its pairs are already counted, so revisiting it is
    not malformed and never inflates the count (one file in
    a cyclic tree counts one, not two). Genuinely malformed
    branches (non-dict node, non-array /Names or /Kids, an
    odd /Names unpaired key) are returned as malformed
    values so the caller counts each distinct one.
    """
    import pikepdf

    pairs: list[tuple[Any, Any]] = []
    malformed: list[Any] = []
    visited: set[tuple[int, int]] = set()
    stack: list[Any] = [node]
    steps = 0
    while stack:
        steps += 1
        if steps > _MAX_WALK_STEPS:
            _fail(
                "resource_limit",
                "name tree exceeds walk step cap; refusing to "
                "inventory a truncated tree",
            )
        current = stack.pop()
        if not _is_dict(current):
            malformed.append(current)
            continue
        try:
            og = current.objgen
        except Exception:
            og = (0, 0)
        if og != (0, 0):
            if og in visited:
                continue
            visited.add(og)
        try:
            leaf = current.get("/Names")
            if leaf is not None:
                if isinstance(leaf, pikepdf.Array):
                    items = list(leaf)
                    if len(items) % 2:
                        malformed.append(items[-1])
                    pairs.extend(
                        (items[i], items[i + 1])
                        for i in range(0, len(items) - 1, 2)
                    )
                else:
                    malformed.append(leaf)
            kids = current.get("/Kids")
            if kids is not None:
                if isinstance(kids, pikepdf.Array):
                    stack.extend(reversed(list(kids)))
                else:
                    malformed.append(kids)
        except Exception:
            malformed.append(current)
    return pairs, malformed


def _auto_action_oc_hidden(
    pdf: Any,
) -> tuple[list[Any], int, int]:
    """(hidden OCGs, unevaluable count, auto-JS count).

    A ``/SetOCGState`` action hides the layers its ``/State``
    array lists under ``/OFF`` or ``/Toggle`` (``/Toggle`` on a
    default-``/ON`` layer turns it off, and the net state after
    a toggle cannot be proven visible either way, so both fail
    closed). Only auto-executed actions count: those reachable
    from the catalog ``/OpenAction``, from any ``/AA``
    additional-actions dict in the reachable object graph, or
    from the document-level ``/Names/JavaScript`` name tree
    (its scripts execute when the document opens; values are
    seeded through nested ``/Kids``), following ``/Next``
    chains (dict or array) and nested ``/AA`` dicts. A
    click-only action (annotation/outline ``/A``) runs only
    on user interaction, so the layer is
    visible until then and is not hidden by it. An ``/ON``-only
    action hides nothing. Anything that cannot be evaluated --
    a missing/non-array/empty ``/State``, an unknown mode name,
    a mode with no operands, a non-dict operand, a ``/State``
    key on a non-``/SetOCGState`` action, a malformed ``/AA``
    dict or trigger value, a malformed ``/Next`` link, a
    malformed JavaScript name tree (non-dict ``/Names``
    container, malformed ``/Kids``/``/Names`` branch, odd
    unpaired entry, non-dict value), or a non-action
    ``/OpenAction`` (a destination is fine) -- counts as
    unevaluable so callers fail closed instead of
    assuming the chain leaves every layer visible. Shared or
    cyclic action dicts are evaluated once. The reachable-graph
    walk shares the inventory step cap and fails closed with
    ``resource_limit`` rather than truncating the seed search.
    Auto-executed JavaScript actions (``/S /JavaScript`` or
    any dict carrying ``/JS``, the measured JavaScript
    quantity) reachable the same way are counted distinctly:
    the caller treats them as hidden/unevaluable only when
    optional content coexists. A ``/Next`` link pointing at
    the action itself is a self-cycle and counts unevaluable
    instead of passing as an evaluated chain.
    """
    import pikepdf

    # Collect auto-action seeds: the catalog /OpenAction, every
    # /AA value in the reachable graph (catalog, pages,
    # annotations, fields, ...), and the document-level
    # /Names/JavaScript name-tree values (seeded below).
    aa_values: list[Any] = []
    visited: set[tuple[int, int]] = set()
    stack: list[Any] = [pdf.Root]
    if "/Info" in pdf.trailer:
        stack.append(pdf.trailer.Info)
    steps = 0
    while stack:
        steps += 1
        if steps > _MAX_WALK_STEPS:
            _fail(
                "resource_limit",
                "document object graph exceeds walk step cap; "
                "refusing to inventory a truncated graph",
            )
        obj = stack.pop()
        try:
            if isinstance(obj, (pikepdf.Dictionary, pikepdf.Stream)):
                og = obj.objgen
                if og != (0, 0):
                    if og in visited:
                        continue
                    visited.add(og)
                if "/AA" in obj:
                    aa_values.append(obj.get("/AA"))
                for key in list(obj.keys()):
                    stack.append(obj[key])
            elif isinstance(obj, pikepdf.Array):
                og = obj.objgen
                if og != (0, 0):
                    if og in visited:
                        continue
                    visited.add(og)
                stack.extend(list(obj))
        except Exception:
            continue

    hidden: list[Any] = []
    unevaluable = 0
    auto_js = 0
    action_stack: list[Any] = []

    def push_aa(value: Any) -> None:
        nonlocal unevaluable
        if not _is_dict(value):
            unevaluable += 1
            return
        for key in list(value.keys()):
            action_stack.append(value[key])

    root = pdf.Root
    if "/OpenAction" in root:
        open_action = root.get("/OpenAction")
        if isinstance(
            open_action, (pikepdf.Array, pikepdf.Name, pikepdf.String)
        ):
            pass  # A destination executes no action.
        elif _is_dict(open_action):
            action_stack.append(open_action)
        else:
            unevaluable += 1
    for value in aa_values:
        push_aa(value)
    # Document-level JavaScript: scripts in the
    # /Names/JavaScript name tree execute when the document
    # opens, so their values seed the same evaluation (nested
    # /Kids included, /Next//AA followed below). A malformed
    # tree cannot be proven to hold no document script and
    # counts unevaluable, distinct malformed objects as in
    # the inventory JavaScript count.
    names = root.get("/Names")
    if names is not None:
        if not _is_dict(names):
            unevaluable += 1
        elif "/JavaScript" in names:
            pairs, malformed = _name_tree_pairs(
                names.get("/JavaScript")
            )
            malformed_keys = {
                _obj_key(value) for value in malformed
            }
            for _key, value in pairs:
                if _is_dict(value):
                    action_stack.append(value)
                else:
                    malformed_keys.add(_obj_key(value))
            unevaluable += len(malformed_keys)

    seen_actions: set[tuple[int, int]] = set()
    steps = 0
    while action_stack:
        steps += 1
        if steps > _MAX_WALK_STEPS:
            _fail(
                "resource_limit",
                "auto-action chain exceeds walk step cap; "
                "refusing to inventory a truncated chain",
            )
        action = action_stack.pop()
        if not _is_dict(action):
            unevaluable += 1
            continue
        try:
            og = action.objgen
        except Exception:
            og = (0, 0)
        if og != (0, 0):
            if og in seen_actions:
                continue
            seen_actions.add(og)
        subtype = str(action.get("/S", ""))
        if subtype == "/JavaScript" or "/JS" in action:
            auto_js += 1
        if subtype == "/SetOCGState" or "/State" in action:
            if subtype != "/SetOCGState":
                # A /State array no viewer will apply as written
                # (missing or foreign /S): unevaluable, not
                # proof the layers stay visible.
                unevaluable += 1
            else:
                state = action.get("/State")
                if (
                    not isinstance(state, pikepdf.Array)
                    or not len(state)
                ):
                    unevaluable += 1
                else:
                    mode: str | None = None
                    operands = 0
                    bad = False
                    for item in list(state):
                        if isinstance(item, pikepdf.Name):
                            name = str(item)
                            if name not in ("/ON", "/OFF", "/Toggle"):
                                bad = True
                                mode = None
                                operands = 0
                                continue
                            if mode is not None and not operands:
                                bad = True
                            mode = name
                            operands = 0
                        elif _is_dict(item):
                            if mode is None:
                                bad = True
                                continue
                            operands += 1
                            if mode in ("/OFF", "/Toggle"):
                                hidden.append(item)
                        else:
                            bad = True
                    if mode is None or not operands:
                        bad = True
                    if bad:
                        unevaluable += 1
        if "/AA" in action:
            push_aa(action.get("/AA"))
        if "/Next" in action:
            nxt = action.get("/Next")
            if _is_dict(nxt):
                if og != (0, 0) and nxt.objgen == og:
                    # Self-cycle: the chain never terminates,
                    # so it cannot be proven to leave every
                    # layer visible.
                    unevaluable += 1
                else:
                    action_stack.append(nxt)
            elif isinstance(nxt, pikepdf.Array):
                self_cycle = False
                for entry in list(nxt):
                    if (
                        og != (0, 0)
                        and _is_dict(entry)
                        and entry.objgen == og
                    ):
                        self_cycle = True
                    else:
                        # Non-dict entries count unevaluable
                        # when popped.
                        action_stack.append(entry)
                if self_cycle:
                    unevaluable += 1
            else:
                unevaluable += 1
    return hidden, unevaluable, auto_js


def _inventory(pdf: Any) -> tuple[dict[str, int], dict[str, int]]:
    """Residue counts per channel plus sub-channel counts.

    Walks the reachable object graph from the catalog (and trailer
    Info) so actions/annotations/fields in every location are
    counted, not just the catalog and pages. Indirect objects are
    traversed once; orphaned objects that will not be written are
    not counted.
    """
    import pikepdf

    counts = {c: 0 for c in _CHANNELS}
    extra = {
        "launch_actions": 0, "uri_actions": 0, "external_actions": 0,
        "multimedia": 0, "collection": 0, "search_index": 0,
        "web_capture": 0, "xfa": 0, "hidden_off_layers": 0,
        "file_attachment_annotations": 0, "widget_annotations": 0,
        "additional_actions": 0, "oc_references": 0,
    }
    root = pdf.Root
    names = root.get("/Names")
    if "/OpenAction" in root:
        counts["openaction"] = 1
    if "/Collection" in root:
        extra["collection"] = 1
    if "/SpiderInfo" in root:
        extra["web_capture"] = 1
    # Accessing pdf.docinfo creates an empty trailer /Info when
    # absent; only read it when one actually exists, so a metadata
    # strip is not undone by the after-inventory.
    if "/Info" in pdf.trailer:
        counts["metadata"] += len(list(pdf.docinfo.keys()))
    if "/Metadata" in root:
        counts["xmp"] = 1
    # Name-tree based channels. Both trees nest through
    # /Kids; walk the whole tree, never just the root /Names.
    embedded_keys: set[Any] = set()
    if _is_dict(names):
        if "/JavaScript" in names:
            # One measured quantity: distinct script actions. The
            # reachable-graph walk below counts each action dict
            # once (by /S /JavaScript or a /JS key), including the
            # name-tree values it reaches, so pre-counting name-tree
            # entries here would double-count a script that is both
            # named and referenced as an action. Only name-tree
            # entries whose value is not a countable action dict
            # (malformed: no /JS, no /S) count here, as distinct
            # objects; each distinct malformed tree branch counts
            # by its malformed value (the strip deletes the whole
            # tree), unless that value is itself a countable
            # action dict the walk will count -- so one script
            # in a deep or cyclic tree counts exactly one.
            pairs, malformed = _name_tree_pairs(names.JavaScript)
            malformed_values: set[Any] = set()
            for value in [v for _k, v in pairs] + malformed:
                if not (
                    _is_dict(value)
                    and (
                        "/JS" in value
                        or str(value.get("/S", "")) == "/JavaScript"
                    )
                ):
                    malformed_values.add(_obj_key(value))
            counts["javascript"] += len(malformed_values)
        if "/EmbeddedFiles" in names:
            pairs, malformed = _name_tree_pairs(names.EmbeddedFiles)
            embedded_keys = {_obj_key(value) for _key, value in pairs}
            # Distinct malformed branches count by value: a
            # malformed leaf that is the filespec itself dedupes
            # against the paired entry, a dangling branch counts
            # once, and a cyclic/shared node adds nothing.
            embedded_keys.update(_obj_key(value) for value in malformed)
        if "/Renditions" in names:
            extra["multimedia"] += 1
    # Attachments are the distinct EmbeddedFiles name-tree
    # filespecs -- the same distinct-object quantity transform
    # measures, nested /Kids included. (Counting pikepdf
    # attachment names instead made attachments and
    # embedded_files disagree on nested/shared filespecs.)
    counts["attachments"] = len(embedded_keys)
    # Associated files (/AF) may hang off the catalog, a page, an
    # annotation, or any other dict; the walk below collects the
    # distinct filespecs wherever they appear (the strip
    # removes them all). FileAttachment shells contribute their
    # /FS filespec (or the shell itself when it has none), so a
    # shell pointing at an already-counted filespec does not
    # double-count that file.
    af_keys: set[Any] = set()
    shell_keys: set[Any] = set()
    # Pages: annotations, thumbnails. A malformed (non-array)
    # /Annots counts as one annotation presence: the strip
    # deletes it, so the removed count must include it rather
    # than silently counting zero.
    for page in pdf.pages:
        raw_annots = page.get("/Annots")
        if isinstance(raw_annots, pikepdf.Array):
            counts["annotations"] += len(list(raw_annots))
        elif raw_annots is not None:
            counts["annotations"] += 1
        if "/Thumb" in page:
            counts["thumbnails"] += 1
    # Outlines: count items, not just presence.
    if "/Outlines" in root:
        items = 0
        steps = 0
        seen_items: set[tuple[int, int]] = set()
        outlines_obj = root.get("/Outlines")
        stack = [
            outlines_obj.get("/First") if _is_dict(outlines_obj) else None
        ]
        while stack:
            steps += 1
            if steps > _MAX_WALK_STEPS:
                _fail(
                    "resource_limit",
                    "document outline exceeds walk step cap; "
                    "refusing to inventory a truncated outline",
                )
            item = stack.pop()
            if item is None:
                continue
            try:
                if item.objgen != (0, 0):
                    if item.objgen in seen_items:
                        continue
                    seen_items.add(item.objgen)
            except Exception:
                pass
            items += 1
            try:
                stack.append(item.get("/Next"))
                stack.append(item.get("/First"))
            except Exception:
                continue
        counts["outlines"] = max(1, items)
    # AcroForm fields / XFA.
    acro = root.get("/AcroForm")
    if acro is not None:
        if _is_dict(acro) and "/XFA" in acro:
            extra["xfa"] = 1
        fields = 0
        steps = 0
        seen_fields: set[tuple[int, int]] = set()
        raw_fields = acro.get("/Fields") if _is_dict(acro) else None
        stack = (
            list(raw_fields)
            if isinstance(raw_fields, pikepdf.Array)
            else []
        )
        if raw_fields is not None and not isinstance(
            raw_fields, pikepdf.Array
        ):
            fields = 1
        while stack:
            steps += 1
            if steps > _MAX_WALK_STEPS:
                _fail(
                    "resource_limit",
                    "document form fields exceed walk step cap; "
                    "refusing to inventory truncated fields",
                )
            field = stack.pop()
            try:
                if field.objgen != (0, 0):
                    if field.objgen in seen_fields:
                        continue
                    seen_fields.add(field.objgen)
            except Exception:
                pass
            fields += 1
            try:
                stack.extend(list(field.get("/Kids", [])))
            except Exception:
                continue
        counts["acroform"] = max(1, fields)
    # Optional content: OCGs, membership dicts, and every
    # mechanism that hides content. Hidden is the union of the
    # default config's /OFF list or /BaseState /OFF, an /AS
    # usage-application dict, an OCG /Usage View/Print/Export
    # state /OFF (these hide layers the config lists as /ON,
    # and print/export-hidden layers visible on screen), and a
    # membership dict whose /VE expression or /P policy is not
    # visible or cannot be evaluated. Detection is structural
    # (see _is_ocg_like/_is_ocmd_like) plus reference context
    # (/OCProperties, config /ON//OFF//AS lists, /OC entries,
    # /Properties resources), so typeless OCGs/OCMDs count.
    # The reachable-graph walk below registers candidates
    # outside /OCProperties; membership dicts are evaluated
    # after the walk, once every layer state is known.
    hidden_ids: set[Any] = set()
    ocmds: list[Any] = []
    ocmd_ids: set[Any] = set()
    candidate_ids: set[Any] = set()
    listed_ids: set[Any] = set()
    on_ids: set[Any] = set()
    off_ids: set[Any] = set()
    base_state = "/ON"
    config_malformed = False
    unevaluable = [0]
    ocproperties_present = "/OCProperties" in root

    def mark_unevaluable() -> None:
        unevaluable[0] += 1
        hidden_ids.add(("unevaluable", unevaluable[0]))

    def register_ocg(obj: Any) -> None:
        key = _obj_key(obj)
        candidate_ids.add(key)
        if _usage_state_hidden(obj):
            hidden_ids.add(key)

    def register_ocmd(obj: Any) -> None:
        key = _obj_key(obj)
        candidate_ids.add(key)
        if key not in ocmd_ids:
            ocmd_ids.add(key)
            ocmds.append(obj)
        if _usage_state_hidden(obj):
            hidden_ids.add(key)

    def register_oc_reference(obj: Any) -> None:
        # Reference context (/OC value, config list entry): a
        # dict carrying membership keys is an OCMD even with
        # extra keys that mimic an /AS entry elsewhere.
        if _is_ocmd_like(obj) or (
            _is_dict(obj) and ("/OCGs" in obj or "/P" in obj)
        ):
            register_ocmd(obj)
        else:
            register_ocg(obj)

    if ocproperties_present:
        ocp = root.get("/OCProperties")
        if not _is_dict(ocp):
            mark_unevaluable()
            config_malformed = True
        else:
            raw_ocgs = ocp.get("/OCGs")
            if raw_ocgs is None:
                ocg_list: list[Any] = []
            elif isinstance(raw_ocgs, pikepdf.Array):
                ocg_list = list(raw_ocgs)
            else:
                ocg_list = []
                mark_unevaluable()
                config_malformed = True
            for ocg in ocg_list:
                if _is_dict(ocg):
                    listed_ids.add(_obj_key(ocg))
                    register_oc_reference(ocg)
                else:
                    mark_unevaluable()
                    config_malformed = True
            default = ocp.get("/D")
            if default is not None and not _is_dict(default):
                mark_unevaluable()
                config_malformed = True
            elif default is not None:
                if "/BaseState" in default:
                    base_state = str(default.get("/BaseState"))
                    if base_state not in ("/ON", "/OFF", "/Unchanged"):
                        mark_unevaluable()
                        config_malformed = True
                for list_name, id_set in (
                    ("/ON", on_ids), ("/OFF", off_ids)
                ):
                    raw_list = default.get(list_name)
                    if raw_list is None:
                        continue
                    if not isinstance(raw_list, pikepdf.Array):
                        mark_unevaluable()
                        config_malformed = True
                        continue
                    for entry in list(raw_list):
                        if _is_dict(entry):
                            id_set.add(_obj_key(entry))
                            register_oc_reference(entry)
                        else:
                            mark_unevaluable()
                            config_malformed = True
                # An explicit /OFF entry hides even a layer the
                # /OCGs list omits; /BaseState /OFF hides every
                # listed layer not explicitly /ON. A layer in
                # both lists stays hidden (fail closed).
                hidden_ids.update(off_ids)
                if base_state == "/OFF":
                    for ocg in ocg_list:
                        if _is_dict(ocg) and (
                            _obj_key(ocg) not in on_ids
                        ):
                            hidden_ids.add(_obj_key(ocg))
                as_hidden, as_referenced, as_malformed = _as_ocgs(
                    default
                )
                for ocg in as_referenced:
                    register_oc_reference(ocg)
                for ocg in as_hidden:
                    hidden_ids.add(_obj_key(ocg))
                if as_malformed:
                    mark_unevaluable()
                    config_malformed = True

    def ocg_state(obj: Any) -> bool | None:
        """Known layer state for /VE and /P evaluation.

        True only for a layer known visible (explicitly /ON, or
        listed under /BaseState /ON, with no hiding usage/AS
        entry); False for a layer known hidden; None when the
        state cannot be established (unlisted layer,
        /BaseState /Unchanged without an /ON//OFF entry,
        malformed config, or a membership dict as operand), so
        evaluation fails closed.
        """
        if not _is_dict(obj) or _is_ocmd_like(obj):
            return None
        key = _obj_key(obj)
        if key in hidden_ids or key in off_ids:
            return False
        if _usage_state_hidden(obj):
            hidden_ids.add(key)
            candidate_ids.add(key)
            return False
        if key in on_ids:
            return True
        if key in listed_ids:
            if config_malformed:
                return None
            if base_state == "/ON":
                return True
            if base_state == "/OFF":
                return False
        return None
    # Reachable-graph walk for actions and hidden keys everywhere.
    # Stack entries carry an in-State flag: an OCG reached only
    # as a /SetOCGState /State operand is a reference to a layer
    # definition, not a definition itself, so it does not
    # register as a hidden_layers candidate from that context
    # (the definition registers via /OCProperties, /OC, or
    # /Properties; OFF/Toggle operands register as hidden via
    # _auto_action_oc_hidden below). Without this, stripping
    # visible layer definitions would leave the /ON action's
    # operand counted as residue and fail the strip.
    visited: set[tuple[int, int]] = set()
    stack: list[tuple[Any, bool]] = [(root, False)]
    if "/Info" in pdf.trailer:
        stack.append((pdf.trailer.Info, False))
    steps = 0
    while stack:
        steps += 1
        if steps > _MAX_WALK_STEPS:
            _fail(
                "resource_limit",
                "document object graph exceeds walk step cap; "
                "refusing to inventory a truncated graph",
            )
        obj, in_state = stack.pop()
        try:
            if isinstance(obj, (pikepdf.Dictionary, pikepdf.Stream)):
                og = obj.objgen
                if og != (0, 0):
                    if og in visited:
                        continue
                    visited.add(og)
                subtype = str(obj.get("/S", ""))
                # Distinct script actions: a /S /JavaScript action
                # or any dict carrying /JS (a /JS without /S is
                # still a script the strip removes). Indirect
                # actions are visited once, so a script referenced
                # from the name tree and an /A counts once.
                if subtype == "/JavaScript" or "/JS" in obj:
                    counts["javascript"] += 1
                external_keys = _dict_keys(obj) & _EXTERNAL_ACTIONS
                if subtype in _EXTERNAL_ACTIONS or external_keys:
                    # A well-formed external action (/S /GoToR,
                    # /SubmitForm, ...) or a malformed dict
                    # carrying an external action key with no
                    # /S at all (<< /GoToR ... >>, << /URI
                    # (...) >>): still external access, counted
                    # here and stripped by key below, so the
                    # residue check cannot report a false clean.
                    # The catalog /URI base dict counts too --
                    # the javascript strip removes it, disclosed.
                    extra["external_actions"] += 1
                    if subtype == "/Launch" or "/Launch" in obj:
                        extra["launch_actions"] += 1
                    if subtype == "/URI" or "/URI" in obj:
                        extra["uri_actions"] += 1
                if subtype in _MULTIMEDIA_ACTIONS:
                    extra["multimedia"] += 1
                if "/AF" in obj:
                    af_value = obj.get("/AF")
                    if isinstance(af_value, pikepdf.Array):
                        for filespec in list(af_value):
                            af_keys.add(_obj_key(filespec))
                    elif af_value is not None:
                        af_keys.add(_obj_key(af_value))
                annot_subtype = str(obj.get("/Subtype", ""))
                if annot_subtype == "/FileAttachment":
                    extra["file_attachment_annotations"] += 1
                    if "/FS" in obj:
                        shell_keys.add(_obj_key(obj.get("/FS")))
                    else:
                        shell_keys.add(("shell", _obj_key(obj)))
                if annot_subtype == "/Widget":
                    extra["widget_annotations"] += 1
                for key in _MEDIA_ANNOT_KEYS:
                    if key in obj and annot_subtype in (
                        "/Movie", "/Sound", "/RichMedia", "/3D", "/Screen",
                    ):
                        extra["multimedia"] += 1
                if "/AA" in obj:
                    extra["additional_actions"] += 1
                if "/PieceInfo" in obj:
                    counts["metadata"] += 1
                    try:
                        if "/SearchIndex" in obj.PieceInfo:
                            extra["search_index"] += 1
                    except Exception:
                        pass
                if "/OC" in obj and not in_state:
                    extra["oc_references"] += 1
                    # Reference context: an /OC value is an OCG
                    # or OCMD whatever its /Type says (or omits);
                    # a non-dict value is unevaluable.
                    oc_target = obj.get("/OC")
                    if _is_dict(oc_target):
                        register_oc_reference(oc_target)
                    else:
                        mark_unevaluable()
                if "/Properties" in obj and not in_state:
                    # Marked-content property lists: register
                    # only OCG/OCMD-shaped values, typeless
                    # included; /MCID etc. lists are not OC.
                    props = obj.get("/Properties")
                    if _is_dict(props):
                        for prop_key in list(props.keys()):
                            prop_value = props[prop_key]
                            kind = _oc_property_kind(prop_value)
                            if kind == "ocmd":
                                register_ocmd(prop_value)
                            elif kind == "ocg":
                                register_ocg(prop_value)
                if not in_state:
                    if _is_ocmd_like(obj):
                        register_ocmd(obj)
                    elif _is_ocg_like(obj):
                        register_ocg(obj)
                for key in list(obj.keys()):
                    if key == "/Metadata" and obj.objgen != root.objgen:
                        counts["metadata"] += 1
                    stack.append((
                        obj[key],
                        in_state or (
                            key == "/State"
                            and (
                                subtype == "/SetOCGState"
                                or "/S" not in obj
                            )
                        ),
                    ))
            elif isinstance(obj, pikepdf.Array):
                # Indirect arrays join the visited set: a cyclic
                # array (e.g. a self-referencing /VE) must
                # terminate the walk, not burn the step cap.
                og = obj.objgen
                if og != (0, 0):
                    if og in visited:
                        continue
                    visited.add(og)
                stack.extend((item, in_state) for item in list(obj))
        except Exception:
            continue
    # Auto-executed /SetOCGState actions (catalog /OpenAction,
    # any /AA, /Next chains) hide default-/ON layers under
    # /OFF or /Toggle; an unevaluable chain fails closed. This
    # is the same hidden quantity the transform rebuild gate
    # reads from this inventory, and it is registered before
    # membership evaluation so an OCMD over an action-hidden
    # layer evaluates not-visible too.
    auto_hidden, auto_unevaluable, auto_js = (
        _auto_action_oc_hidden(pdf)
    )
    for ocg in auto_hidden:
        register_oc_reference(ocg)
        hidden_ids.add(_obj_key(ocg))
    for _ in range(auto_unevaluable):
        mark_unevaluable()
    if auto_js and candidate_ids:
        # Auto-executed JavaScript coexisting with optional
        # content: arbitrary JS cannot be evaluated, and
        # getOCGs()[].state = false hides a default-/ON
        # layer, so the quantity is hidden/unevaluable.
        # Without optional content there is nothing for the
        # script to hide and it stays unaffected.
        mark_unevaluable()
    # Membership dicts hide content when their /VE visibility
    # expression or /P policy evaluates not-visible over the
    # known layer states -- or cannot be evaluated at all
    # (unknown/malformed operand, operator, policy, or layer
    # state); stripping /OC or the /Properties entry would
    # expose it, so both fail closed as hidden.
    for ocmd in ocmds:
        if _ocmd_not_visible(ocmd, ocg_state):
            hidden_ids.add(_obj_key(ocmd))
    counts["hidden_layers"] = len(candidate_ids)
    if ocproperties_present:
        counts["hidden_layers"] = max(1, counts["hidden_layers"])
    extra["hidden_off_layers"] = len(hidden_ids)
    counts["embedded_files"] = len(
        embedded_keys | af_keys | shell_keys
    )
    return counts, extra


def _counts(pdf: Any) -> dict[str, int]:
    return _inventory(pdf)[0]


def _delete_keys_everywhere(
    pdf: Any,
    keys: tuple[str, ...],
    skip_objgen: tuple[int, int] | None = None,
) -> int:
    """Delete ``keys`` from every reachable dictionary. Returns count.

    ``skip_objgen`` exempts one object (the catalog, whose
    ``/Metadata`` is the separate ``xmp`` channel) from deletion
    while still traversing its children.
    """
    import pikepdf

    removed = 0
    visited: set[tuple[int, int]] = set()
    stack: list[Any] = [pdf.Root]
    steps = 0
    while stack:
        steps += 1
        if steps > _MAX_WALK_STEPS:
            _fail(
                "resource_limit",
                "document object graph exceeds walk step cap; "
                "refusing a partial key delete",
            )
        obj = stack.pop()
        try:
            if isinstance(obj, (pikepdf.Dictionary, pikepdf.Stream)):
                og = obj.objgen
                if og != (0, 0):
                    if og in visited:
                        continue
                    visited.add(og)
                if skip_objgen is None or og != skip_objgen:
                    for key in keys:
                        if key in obj:
                            del obj[key]
                            removed += 1
                for key in list(obj.keys()):
                    stack.append(obj[key])
            elif isinstance(obj, pikepdf.Array):
                og = obj.objgen
                if og != (0, 0):
                    if og in visited:
                        continue
                    visited.add(og)
                stack.extend(list(obj))
        except Exception:
            continue
    return removed


def _delete_oc_property_lists(pdf: Any) -> int:
    """Delete OCG/OCMD entries from every ``/Properties`` resource.

    Covers page and form-XObject resources alike and typeless
    definitions (same classification as the inventory), while
    leaving marked-content property lists (``/MCID`` etc.) in
    place. Returns the number of entries removed.
    """
    import pikepdf

    removed = 0
    visited: set[tuple[int, int]] = set()
    stack: list[Any] = [pdf.Root]
    steps = 0
    while stack:
        steps += 1
        if steps > _MAX_WALK_STEPS:
            _fail(
                "resource_limit",
                "document object graph exceeds walk step cap; "
                "refusing a partial optional-content delete",
            )
        obj = stack.pop()
        try:
            if isinstance(obj, (pikepdf.Dictionary, pikepdf.Stream)):
                og = obj.objgen
                if og != (0, 0):
                    if og in visited:
                        continue
                    visited.add(og)
                if "/Properties" in obj:
                    props = obj.get("/Properties")
                    if _is_dict(props):
                        for prop_key in list(props.keys()):
                            if _oc_property_kind(
                                props[prop_key]
                            ) is not None:
                                del props[prop_key]
                                removed += 1
                for key in list(obj.keys()):
                    stack.append(obj[key])
            elif isinstance(obj, pikepdf.Array):
                og = obj.objgen
                if og != (0, 0):
                    if og in visited:
                        continue
                    visited.add(og)
                stack.extend(list(obj))
        except Exception:
            continue
    return removed


def _strip(pdf: Any, channels: set[str]) -> None:
    import pikepdf
    from pikepdf.sanitize import Sanitizer

    root = pdf.Root
    sanitizer = Sanitizer()
    use_sanitizer = False
    if "javascript" in channels:
        # Active content: JavaScript plus Launch/URI/external and
        # multimedia actions (disclosed with counts by the caller).
        sanitizer.remove_javascript()
        sanitizer.remove_external_access()
        sanitizer.remove_multimedia()
        use_sanitizer = True
    if "attachments" in channels or "embedded_files" in channels:
        sanitizer.remove_attachments()
        sanitizer.remove_collection()
        use_sanitizer = True
    if "annotations" in channels:
        sanitizer.remove_multimedia()
        use_sanitizer = True
    if "thumbnails" in channels:
        sanitizer.remove_thumbnails()
        use_sanitizer = True
    if "metadata" in channels:
        sanitizer.remove_private_app_data()
        sanitizer.remove_search_index()
        sanitizer.remove_web_capture()
        use_sanitizer = True
    if use_sanitizer:
        sanitizer.apply(pdf)

    if "javascript" in channels:
        names = root.get("/Names")
        if _is_dict(names) and "/JavaScript" in names:
            del names.JavaScript
        # Malformed actions the Sanitizer leaves behind: a /JS
        # without /S, and external action keys (/URI, /Launch,
        # /GoToR, /GoToE, /SubmitForm, /ImportData) with no /S
        # at all. Delete the keys wherever they appear (catalog
        # /URI included, counted in the inventory).
        _delete_keys_everywhere(
            pdf,
            (
                "/JS", "/URI", "/Launch", "/GoToR", "/GoToE",
                "/SubmitForm", "/ImportData",
            ),
        )
    if "openaction" in channels and "/OpenAction" in root:
        # Only the open action itself; /AA additional actions are
        # active content counted under javascript, not silently
        # removed here.
        del root.OpenAction
    if "metadata" in channels:
        if "/Info" in pdf.trailer:
            for key in list(pdf.docinfo.keys()):
                del pdf.docinfo[key]
            del pdf.trailer.Info
        _delete_keys_everywhere(pdf, ("/PieceInfo",))
        # Object-level XMP (page, image, annotation, ...) is counted
        # under metadata, so this channel strips it in-channel; only
        # the catalog /Metadata stays, as the separate xmp channel.
        _delete_keys_everywhere(
            pdf,
            ("/Metadata",),
            skip_objgen=(
                root.objgen if root.objgen != (0, 0) else None
            ),
        )
        if "/SpiderInfo" in root:
            del root.SpiderInfo
    if "xmp" in channels:
        # Root XMP plus object-level metadata streams (the latter
        # are counted under metadata; removal is disclosed).
        _delete_keys_everywhere(pdf, ("/Metadata",))
    if "attachments" in channels or "embedded_files" in channels:
        # /AF wherever it hangs (catalog, page, annotation, ...),
        # matching the inventory count.
        _delete_keys_everywhere(pdf, ("/AF",))
        names = root.get("/Names")
        if _is_dict(names) and "/EmbeddedFiles" in names:
            del names.EmbeddedFiles
        if "/Collection" in root:
            del root.Collection
        if "embedded_files" in channels:
            # embedded_files counts FileAttachment annotation
            # shells, so this channel removes the shells in-channel
            # (other annotations stay; the annotations over-strip
            # is disclosed in removed_counts). Attachments alone
            # leaves the shell, with a shells-remain warning.
            for page in pdf.pages:
                annots = page.get("/Annots")
                if not isinstance(annots, pikepdf.Array):
                    # Malformed /Annots stays (counted in the
                    # annotations channel, not shells).
                    continue
                kept = [
                    annot
                    for annot in list(annots)
                    if not _is_file_attachment_shell(annot)
                ]
                if len(kept) == len(list(annots)):
                    continue
                if kept:
                    page.Annots = kept
                elif "/Annots" in page:
                    del page.Annots
    if "annotations" in channels:
        for page in pdf.pages:
            if "/Annots" in page:
                del page.Annots
    if "thumbnails" in channels:
        for page in pdf.pages:
            if "/Thumb" in page:
                del page.Thumb
    if "outlines" in channels and "/Outlines" in root:
        del root.Outlines
    if "acroform" in channels and "/AcroForm" in root:
        del root.AcroForm
    if "hidden_layers" in channels:
        # Hidden/unevaluable layers were refused by the caller;
        # removing the definitions of visible layers keeps them
        # visible. Typeless OCG/OCMD definitions in /Properties
        # resources go too, not just /Type /OCG page entries.
        if "/OCProperties" in root:
            del root.OCProperties
        _delete_keys_everywhere(pdf, ("/OC",))
        _delete_oc_property_lists(pdf)
    # Orphaned stripped objects must not survive in the output file.
    pdf.remove_unreferenced_resources()


def _qpdf_check(ctx: Any, data: bytes) -> int | None:
    qpdf = shutil.which("qpdf")
    if not qpdf:
        return None
    tmp = Path(ctx.tmp_dir)
    tmp.mkdir(parents=True, exist_ok=True, mode=0o700)
    path = tmp / "qpdf-check.pdf"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    try:
        proc = subprocess.run(
            [qpdf, "--check", str(path)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=120,
            check=False,
        )
        return proc.returncode
    except (OSError, subprocess.TimeoutExpired):
        return None
    finally:
        try:
            path.unlink()
        except OSError:
            pass


def run(ctx: Any) -> dict[str, Any]:
    import pikepdf

    args = ctx.args or {}
    for key in args:
        if "password" in key and not key.endswith("_ref"):
            _fail("validation_failed", "inline passwords are forbidden; use password_ref")
    strip = args.get("strip") or []
    channels = set(strip)
    if not channels or not channels.issubset(set(_CHANNELS)):
        _fail("validation_failed", "strip must name known channels")
    dry_run = bool(args.get("dry_run", False))

    ref = args.get("password_ref")
    password = None
    if ref is not None:
        if not isinstance(ref, str) or not ref:
            _fail("validation_failed", "password_ref must be a non-empty string")
        secrets = getattr(ctx, "secrets", None) or {}
        if ref not in secrets:
            _fail(
                "password_required",
                "password for the referenced password_ref was not delivered",
                hint="provide_password_ref",
            )
        password = secrets[ref]

    data = _resolve_artifact(ctx, args.get("source"))
    if not data.startswith(b"%PDF-"):
        _fail("unsupported_format", "source is not a PDF document")
    try:
        pdf = pikepdf.open(io.BytesIO(data), password=password or "")
    except pikepdf.PasswordError:
        if ref is not None:
            _fail("password_wrong", "supplied password does not open the document")
        _fail(
            "password_required",
            "document is encrypted; a password_ref is required",
            hint="provide_password_ref",
        )
    except Exception:
        _fail("unsupported_format", "source PDF could not be parsed")
    if len(pdf.pages) > 10000:
        _fail("resource_limit", "document exceeds page cap")

    if _is_signed(pdf):
        _fail(
            "signed_form_protected",
            "document is signed or DocMDP-certified; sanitize would "
            "invalidate the signature and is refused",
        )
    before, extra_before = _inventory(pdf)
    if extra_before["xfa"] and "acroform" in channels:
        _fail(
            "xfa_form",
            "document contains XFA; acroform strip would silently "
            "destroy the form and is refused",
        )
    if "hidden_layers" in channels and extra_before["hidden_off_layers"] > 0:
        _fail(
            "validation_failed",
            f"document has {extra_before['hidden_off_layers']} hidden "
            "optional-content layers or membership dicts (OFF, "
            "print/export-hidden, hidden by an auto-executed "
            "/SetOCGState action or auto-executed JavaScript "
            "coexisting with optional content, or a visibility "
            "expression/policy that is not visible or cannot be "
            "evaluated); stripping "
            "layer definitions would make hidden content visible "
            "and is refused",
            hint="use document_redact or rasterize-rebuild for hidden content",
        )

    ctx.progress(1, 2, "strip")
    _strip(pdf, channels)
    after, extra_after = _inventory(pdf)

    # Residue: requested channels, plus sub-channels mapped to them.
    for channel in strip:
        if after[channel] > 0:
            _fail(
                "validation_failed",
                f"sanitize left residue in channel {channel}: "
                f"{after[channel]} remaining",
            )
    mapped_residue = []
    if "javascript" in channels:
        if extra_after["external_actions"] > 0:
            mapped_residue.append("external_actions")
        if extra_after["multimedia"] > 0:
            mapped_residue.append("multimedia")
    if channels & {"attachments", "embedded_files"}:
        if extra_after["collection"] > 0:
            mapped_residue.append("collection")
    if "metadata" in channels:
        if extra_after["search_index"] > 0:
            mapped_residue.append("search_index")
        if extra_after["web_capture"] > 0:
            mapped_residue.append("web_capture")
    if mapped_residue:
        _fail(
            "validation_failed",
            "sanitize left residue in: " + ", ".join(mapped_residue),
        )

    # Removed counts disclose over-strip of unrequested channels.
    removed: dict[str, int] = {}
    for channel in _CHANNELS:
        diff = before[channel] - after[channel]
        if channel in channels or diff > 0:
            removed[channel] = max(0, diff)

    warnings: list[str] = []
    for channel in _CHANNELS:
        if channel not in channels and after[channel] > 0:
            warnings.append(f"{channel}_present_not_stripped:{after[channel]}")
        if channel not in channels and removed.get(channel, 0) > 0:
            warnings.append(f"also_removed_{channel}:{removed[channel]}")
    # Sub-channel disclosure: removed with mapped channel, or present.
    subchannels = (
        ("external_actions", "javascript" in channels),
        ("launch_actions", "javascript" in channels),
        ("uri_actions", "javascript" in channels),
        ("multimedia", bool(channels & {"javascript", "annotations"})),
        ("collection", bool(channels & {"attachments", "embedded_files"})),
        ("search_index", "metadata" in channels),
        ("web_capture", "metadata" in channels),
    )
    for name, mapped in subchannels:
        diff = extra_before[name] - extra_after[name]
        if mapped and diff > 0:
            warnings.append(f"{name}_removed:{diff}")
        elif extra_after[name] > 0:
            warnings.append(f"{name}_present_not_stripped:{extra_after[name]}")
    if extra_before["xfa"]:
        if "javascript" in channels:
            warnings.append(
                "xfa_javascript_may_remain: XFA form scripts are not "
                "removed by the javascript channel"
            )
        warnings.append("xfa_present_not_stripped:1")
    if "hidden_layers" in channels:
        warnings.append(
            "optional-content operators in content streams are not "
            "rewritten; visible layer definitions were removed and "
            "hidden, print/export-hidden, or unevaluable layers "
            "would have been refused"
        )
    elif extra_after["hidden_off_layers"] > 0:
        warnings.append(
            f"hidden_off_layers_present_not_stripped:"
            f"{extra_after['hidden_off_layers']} (content hidden by "
            "layer visibility, print/export state, an auto-executed "
            "/SetOCGState action or auto-executed JavaScript "
            "coexisting with optional content, or a visibility "
            "expression/policy, not removed)"
        )
    if "annotations" in channels and after["acroform"] > 0:
        warnings.append(
            f"acroform_fields_remain_without_widget_annotations:"
            f"{after['acroform']}"
        )
    if "acroform" in channels and extra_after["widget_annotations"] > 0:
        warnings.append(
            f"widget_annotations_remain_without_acroform:"
            f"{extra_after['widget_annotations']}"
        )
    if (
        channels & {"attachments", "embedded_files"}
        and extra_after["file_attachment_annotations"] > 0
        and "annotations" not in channels
    ):
        warnings.append(
            f"file_attachment_annotation_shells_remain:"
            f"{extra_after['file_attachment_annotations']} "
            "(add embedded_files or annotations strip to remove "
            "the shells)"
        )
    if pdf.is_encrypted:
        warnings.append(
            "encryption_preserved: passwords, permissions and R unchanged"
        )
    warnings = sorted(set(warnings))[:64]

    buf = io.BytesIO()
    kwargs: dict[str, Any] = {"compress_streams": True}
    if pdf.is_encrypted:
        # Preserve exactly, including empty-user / user-only cases:
        # never re-encrypt with owner=user or default permissions.
        kwargs["encryption"] = True
    pdf.save(buf, **kwargs)
    out = buf.getvalue()
    if not pdf.is_encrypted:
        rc = _qpdf_check(ctx, out)
        if rc is not None and rc not in (0, 3):
            _fail("validation_failed", "qpdf --check rejected the output")
    ctx.progress(2, 2, "done")

    result: dict[str, Any] = {
        "job_id": _job_id(ctx),
        "state": "completed",
        "removed_counts": removed,
        "remaining_warnings": warnings,
        "sanitize_note": "sanitize_is_not_redaction",
    }
    if dry_run:
        return {"data": result}
    staging = Path(ctx.staging_dir)
    staging.mkdir(parents=True, exist_ok=True, mode=0o700)
    target = staging / "output.pdf"
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(out)
    produced = {
        "rel_path": "output.pdf",
        "sha256": hashlib.sha256(out).hexdigest(),
        "bytes": len(out),
        "media_type": "application/pdf",
        "role": "output",
        "retention": "derivative",
        "label": "output.pdf",
    }
    result["output_artifact_id"] = "sha256:" + produced["sha256"]
    return {"data": result, "produced_files": [produced]}
