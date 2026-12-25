"""document_transform op (U2.5).

Strict discriminated ``ops[]`` from the frozen U0.3 schema, applied
sequentially with pikepdf (qpdf) to artifact sources. Invariants:

- Sources are artifact IDs only (``sha256:<hex>``); Go normalizes host
  paths to artifacts before dispatch, so a path reaching the worker is
  a contract violation and fails closed. Blob bytes are hash-verified
  against the artifact ID before parsing.
- Signed / DocMDP documents fail closed (``signed_form_protected``):
  every transform rewrites the file and would invalidate signatures.
  There is no allow-invalidate escape hatch in the frozen schema.
  Detection is deliberately over-broad: ``/Perms``, non-zero
  ``/SigFlags``, or a ``/ByteRange`` key on any reachable dict
  (signature value, field/kid ``/V`` regardless of inheritable
  ``/FT``, annotation, or bare object) counts as signed, even
  without ``/Type /Sig``/``/Contents``/``/Filter``. An unsigned
  signature placeholder -- no ``/ByteRange`` anywhere and
  ``/SigFlags`` 0 -- is not a signature and is allowed.
- XFA / AcroForm: ops that would silently drop or destroy a form
  (merge/split/resize/n-up/booklet and most page ops on XFA)
  fail closed (``xfa_form`` /
  ``validation_failed``); in-place ops preserve the form, and annotation
  strip/flatten preserve form widget annotations. Reorder is
  done in place so fields and encryption survive. The merge form
  gate considers only the sources merge actually uses.
- Encryption is preserved exactly (passwords, ``/P`` permissions and
  ``R``) for every encrypted source -- including empty-user-password
  documents and merge inputs that are not the first source -- via
  pikepdf ``encryption=True`` (qpdf preserve-encryption), including
  for rebuilt documents, which are seeded from a serialized copy of
  an encrypted source. Encryption is only dropped/replaced by an
  explicit ``decrypt``/``encrypt`` op; a user-only password never
  silently grants permissions or resets the owner password. An
  ``encrypt`` op always requires a non-empty owner password (an
  empty user password with a non-empty owner is allowed).
- Passwords come only from ``ctx.secrets`` (delivered by the
  supervisor over the anonymous ``REMOTE_MCP_SECRET_FD`` pipe, keyed
  by ``password_ref``). Inline password fields in ops are rejected,
  and passwords are never placed in argv, files, or results. qpdf is
  invoked only as ``qpdf --check`` on a password-free temp copy.
- ``dry_run`` applies the full pipeline in memory, reports the page
  map / would-be bytes, and produces no output artifact.
- ``optimize`` is lossless-first; image recompression happens only
  for balanced/compact profiles with an explicit target, and
  transparency-bearing images (/SMask or /Mask) and images carrying
  a /Decode array are skipped untouched, disclosed: PIL applies
  /Decode when decoding, so recompressing while retaining /Decode
  would invert the pixels a second time.
- Rebuilt documents (merge/split/resize/n-up/booklet) drop
  /OCProperties, so hidden or unevaluable optional content (the
  sanitize ``hidden_layers`` quantity: OFF, usage/AS-hidden, a
  membership expression/policy not proven visible, or a
  default-/ON layer turned OFF/Toggle by an auto-executed
  /SetOCGState action reachable from the catalog /OpenAction,
  any /AA dict, or the document-level /Names/JavaScript name
  tree through /Next chains, unevaluable chains and malformed
  JavaScript name trees included, or auto-executed JavaScript
  (document-level name-tree scripts execute on open)
  coexisting with optional content -- arbitrary JS cannot
  be evaluated and
  getOCGs()[].state = false hides a default-/ON layer)
  fails closed instead of becoming visible in the output;
  visible-only layers (an /ON-only auto action included)
  are disclosed as not carried. Auto JavaScript without
  optional content and click-only JavaScript are unaffected.
- Name/number trees (/Kids nesting) and outlines are walked
  iteratively with a step cap that fails closed
  (``resource_limit``), never a silent depth truncation: a
  70-deep attachment tree counts its file, deep page labels
  carry, and a 1500-deep outline reads and writes in full
  (the outline writer is manual; pikepdf's truncates at 16).
- Merge carries page labels + metadata from the first source and
  bookmarks from all sources; split carries remapped labels,
  metadata, and in-part outlines into each part. Page-label
  number trees and EmbeddedFiles name trees are walked through
  nested ``/Kids`` nodes, label remapping honours ``/St``
  restarts with unchanged style, and the first source's label
  numbering continuing over merged-in pages is disclosed.
  Bookmarks whose destination does not resolve to a page in
  the document (missing, named-unresolvable, or a non-page
  action) are dropped and counted in the note, never
  retargeted to page 0; named destinations and ``/GoTo``
  actions resolve, orphaned outline siblings re-root as
  siblings, and a closed outline item's negative ``/Count``
  sign is preserved instead of silently reopening it.
  Anything else a rebuilt document drops (attachments, other
  doc-level features) is named in the op note -- one clause
  per drop -- on the plain path exactly as on the
  encrypted-seed path. Attachment counts are distinct
  filespec objects (name tree union ``/AF`` union
  FileAttachment shells), the sanitize ``embedded_files``
  quantity, reconciled with survival: page/annotation
  ``/AF``, a widget's ``/Parent`` field ``/AF``, and shells
  on included pages survive merge/split and are disclosed as
  carried, never counted as not carried; a page reached as a
  non-page (``/GoTo`` destination) still follows the page
  ``/AF`` rule on imposed pages. Op notes fit the schema's
  512-char limit by clause priority (disclosure clauses over
  descriptive ones, each drop named or counted in the
  omission marker), never by mid-word truncation; an
  over-long first clause is cut at a word boundary with an
  explicit truncation marker. A merge opens only the sources
  it uses: an unused signed, form, or encrypted source does
  not block it.
- Annotation flatten never burns hidden annotations into
  visible content: ``/F`` invisible/hidden/no-view bits, a
  malformed ``/F`` (fail closed), or an ``/OC`` layer not
  proven visible (OFF config, usage/AS state, membership
  expression/policy, auto-executed /SetOCGState OFF/Toggle,
  or auto-executed JavaScript coexisting with optional
  content) keep the annotation hidden, disclosed.
  Flattened annotations without the print flag (``/F`` bit
  value 4 clear) become printing content, disclosed.
  Appearance streams are placed by their ``/Matrix``-
  transformed ``/BBox`` under a collision-free resource
  name; ``/AP /N`` appearance-state subdictionaries use the
  ``/AS`` state or are kept unflattened, disclosed.
- ``encrypt`` denies every permission the schema does not expose
  (modify/annotation/form/assembly are always False); the op note
  states the full permission set.
"""

from __future__ import annotations

import hashlib
import io
import itertools
import math
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

OP_SPEC = {"tool": "document_transform", "slot": "light"}

_ARTIFACT_RE = re.compile(r"\Asha256:([0-9a-f]{64})\Z")
_JOB_RE = re.compile(r"\Ajob_[A-Za-z0-9_-]{8,64}\Z")
_MAX_PAGES = 10000
_MAX_TOTAL_PAGES = 10000
_MAX_PRODUCED_FILES = 256
_MAX_RENDER_PIXELS_TOTAL = 200_000_000
_MAX_RENDER_PIXELS_PAGE = 60_000_000
# Step cap for iterative tree/outline/graph walks. Depth itself
# is not capped (a 70-deep /Kids tree and a 1500-deep outline
# are legitimate); exceeding the step cap fails closed with
# resource_limit instead of silently truncating the walk.
_MAX_WALK_STEPS = 500_000
# document_transform output schema: op_report note maxLength.
_NOTE_LIMIT = 512
_PAPER = {
    "A4": (595.28, 841.89),
    "A3": (841.89, 1190.55),
    "A5": (420.94, 595.28),
    "Letter": (612.0, 792.0),
    "Legal": (612.0, 1008.0),
}


def _op_error(code: str, message: str, hint: str | None = None):
    # Import here so the module also loads in a bare test venv where
    # the supervisor package layout differs; fall back to a local
    # exception carrying the same fields.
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


def _fit_note(note: str, limit: int = _NOTE_LIMIT) -> str:
    """Fit an op note into the schema limit without silent loss.

    The schema caps the note at 512 chars; a plain ``[:512]``
    slice cut disclosures mid-word. If a note overflows, whole
    clauses are dropped by priority and the omission itself is
    disclosed with a count, never a mid-word cut. Disclosure
    clauses -- each not-carried drop is its own clause, so a
    drop is either named or counted in the omission marker,
    never lost as part of one giant list clause -- outrank
    accounting clauses (encryption preserved, attachments
    carried), which outrank purely descriptive clauses
    (labels/metadata/bookmarks carried, op summaries). A
    descriptive clause is therefore never kept while a drop
    clause that would have fit in its place is omitted. The
    first clause (pages a->b / op summary) always stays; if it
    alone exceeds the limit it is cut at a word boundary with
    an explicit ``...[truncated]`` marker. Fitting an
    already-fitted note (a clause appended after fitting)
    carries the prior omission count into the new marker
    instead of resetting it, so drops omitted by the first
    fit stay counted.
    """
    if len(note) <= limit:
        return note
    clauses = []
    prior_omitted = 0
    for clause in note.split("; "):
        if (
            clause.startswith("+")
            and clause.endswith(" clauses omitted")
            and clause[1:-len(" clauses omitted")].isdigit()
        ):
            prior_omitted += int(
                clause[1:-len(" clauses omitted")]
            )
        else:
            clauses.append(clause)
    if not clauses:
        return note[:limit]

    def priority(clause: str) -> int:
        text = clause.lower()
        if any(
            word in text
            for word in (
                "not carried", "not ", "dropped", "skipped", "hidden",
                "malformed", "truncated", "refused", "kept",
                "unflattened", "without", "unavailable", "omitted",
                "labels continue",
            )
        ):
            return 0
        if any(
            word in text
            for word in (
                "preserved", "carried (", "removed", "stripped",
                "continue", "disclosed", "encryption",
            )
        ):
            return 1
        return 2

    # The first clause (pages a->b / op summary) always stays.
    keep = [0]
    omitted = prior_omitted
    # Reserve room for the omission marker (its count is at
    # most the prior omissions plus every clause here).
    budget = limit - len(
        f"; +{prior_omitted + len(clauses)} clauses omitted"
    )
    used = len(clauses[0])
    for index in sorted(
        range(1, len(clauses)),
        key=lambda i: (priority(clauses[i]), i),
    ):
        extra = len(clauses[index]) + 2
        if used + extra <= budget:
            keep.append(index)
            used += extra
        else:
            omitted += 1
    fitted = "; ".join(clauses[i] for i in sorted(keep))
    if omitted:
        fitted += f"; +{omitted} clauses omitted"
    if len(fitted) > limit:
        # The first clause alone (plus any omission marker)
        # exceeds the limit -- including a single-clause note
        # with nothing omitted: cut it at a word boundary and
        # say so, keeping the omission count when there is one.
        suffix = " ...[truncated]"
        # Truncating the first clause discards every other kept
        # clause too; count them all in the omission marker.
        discarded = omitted + len(keep) - 1
        if discarded:
            suffix += f"; +{discarded} clauses omitted"
        head = clauses[0][: limit - len(suffix)]
        if " " in head:
            head = head.rsplit(" ", 1)[0]
        fitted = head + suffix
    return fitted


def _job_id(ctx: Any) -> str:
    # The child request carries no job_id field; the supervisor's
    # staging dir is jobs/<job_id>/staging, which is the only channel.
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
    candidates = [
        base / "sha256" / digest[:2] / digest,
        base / "sha256" / digest,
        base / digest,
    ]
    for path in candidates:
        # No symlink component may redirect the read.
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


def _sig_value_signed(value: Any) -> bool:
    """True when a value carries a ``/ByteRange`` key.

    Over-broad on purpose: any ByteRange-bearing dict is
    treated as a signature value, whatever else it omits.
    """
    try:
        return value is not None and "/ByteRange" in value
    except Exception:
        return False


def _is_signed(pdf: Any) -> bool:
    """Signed / DocMDP detection; any hit fails closed.

    An unsigned ``/Sig`` field (placeholder with no value, or a value
    without ``/ByteRange``, and ``/SigFlags`` 0) is allowed: nothing
    has been signed, so rewriting invalidates nothing.
    """
    import pikepdf

    root = pdf.Root
    if "/Perms" in root:  # DocMDP / UR3 certification permissions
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
        # check into worker_crashed; the pdf.objects scan below
        # still sees any ByteRange dict it references.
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


def _form_info(pdf: Any) -> tuple[int, bool]:
    """(AcroForm field count, has XFA). Empty AcroForm counts as 0."""
    import pikepdf

    acro = pdf.Root.get("/AcroForm")
    if acro is None:
        return 0, False
    if not _is_dict(acro):
        # Malformed AcroForm: treat as a form presence so the
        # drop gates fail closed instead of crashing.
        return 1, False
    has_xfa = "/XFA" in acro
    fields = 0
    raw_fields = acro.get("/Fields")
    stack = list(raw_fields) if isinstance(raw_fields, pikepdf.Array) else []
    if raw_fields is not None and not isinstance(raw_fields, pikepdf.Array):
        fields = 1
    seen = 0
    while stack and seen < 100000:
        seen += 1
        field = stack.pop()
        fields += 1
        try:
            stack.extend(list(field.get("/Kids", [])))
        except Exception:
            continue
    return fields, has_xfa


def _open_pdf(
    data: bytes, password: str | None, *, supplied: bool,
    check_signed: bool = True,
) -> Any:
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
        _fail("resource_limit", "document exceeds page cap")
    if check_signed and _is_signed(pdf):
        _fail(
            "signed_form_protected",
            "document is signed or DocMDP-certified; transform would "
            "invalidate the signature and is refused",
        )
    return pdf


def _parse_pages(spec: Any, count: int) -> list[int]:
    """PageRange grammar -> sorted unique 0-indexed pages."""
    if spec is None:
        return list(range(count))
    if not isinstance(spec, str) or not spec:
        _fail("validation_failed", "pages must be a page range string")
    out: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if "-" in part:
            lo_s, _, hi_s = part.partition("-")
            try:
                lo = int(lo_s)
                hi = int(hi_s) if hi_s else count
            except ValueError:
                _fail("validation_failed", f"invalid page range: {part!r}")
        else:
            try:
                lo = hi = int(part)
            except ValueError:
                _fail("validation_failed", f"invalid page range: {part!r}")
        if lo < 1 or hi < lo or hi > count:
            _fail(
                "validation_failed",
                f"page range {part!r} outside 1..{count}",
            )
        out.update(range(lo - 1, hi))
    if not out:
        _fail("validation_failed", "page selection is empty")
    return sorted(out)


def _visible_size(page: Any) -> tuple[float, float]:
    box = page.cropbox
    w = float(box[2]) - float(box[0])
    h = float(box[3]) - float(box[1])
    if int(page.rotation) % 180 == 90:
        return h, w
    return w, h


def _check_rect(rect: Any, page: Any) -> tuple[float, float, float, float]:
    if (
        not isinstance(rect, (list, tuple))
        or len(rect) != 4
        or any(isinstance(v, bool) or not isinstance(v, (int, float)) for v in rect)
        or any(not math.isfinite(float(v)) for v in rect)
    ):
        _fail("validation_failed", "rect must be [x0, y0, x1, y1] finite numbers")
    x0, y0, x1, y1 = (float(v) for v in rect)
    if not (0 <= x0 < x1 and 0 <= y0 < y1):
        _fail("validation_failed", "rect must satisfy 0 <= x0 < x1, 0 <= y0 < y1")
    w, h = _visible_size(page)
    if x1 > w + 1.0 or y1 > h + 1.0:
        _fail("validation_failed", "rect exceeds visible page bounds")
    return x0, y0, min(x1, w), min(y1, h)


def _pdf_string(text: str) -> bytes:
    raw = text.encode("latin-1", "replace")
    return b"(" + raw.replace(b"\\", b"\\\\").replace(b"(", b"\\(").replace(
        b")", b"\\)"
    ) + b")"


def _overlay_pdf(width: float, height: float, content: bytes) -> Any:
    import pikepdf

    pdf = pikepdf.Pdf.new()
    page = pdf.add_blank_page(page_size=(width, height))
    font = pdf.make_indirect(
        pikepdf.Dictionary(
            Type=pikepdf.Name.Font,
            Subtype=pikepdf.Name.Type1,
            BaseFont=pikepdf.Name.Helvetica,
            Encoding=pikepdf.Name.WinAnsiEncoding,
        )
    )
    gs = pdf.make_indirect(
        pikepdf.Dictionary(
            Type=pikepdf.Name.ExtGState, ca=1.0, CA=1.0
        )
    )
    page.Resources = pikepdf.Dictionary(
        Font=pikepdf.Dictionary(F1=font),
        ExtGState=pikepdf.Dictionary(GS1=gs),
    )
    page.Contents = pdf.make_stream(content)
    return pdf


def _stamp(page: Any, content_fn) -> None:
    """Overlay content_fn(width, height) -> bytes on a page.

    Rotation is flattened first so canonical top-left coordinates map
    directly; the visible page is unchanged.
    """
    page.flatten_rotation()
    box = page.cropbox
    w = float(box[2]) - float(box[0])
    h = float(box[3]) - float(box[1])
    overlay = _overlay_pdf(w, h, content_fn(w, h))
    # add_overlay aligns to the cropbox (verified by render test with
    # a non-zero crop origin), so canonical coordinates map directly.
    page.add_overlay(overlay.pages[0])


def _produced(ctx: Any, name: str, data: bytes, media_type: str) -> dict[str, Any]:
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
        "role": "output",
        "retention": "derivative",
        "label": name,
    }


def _qpdf_check(ctx: Any, data: bytes) -> int | None:
    """qpdf --check on a password-free temp copy; None if qpdf absent."""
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


class _State:
    """Working set: list of Pdf docs plus final-save options."""

    def __init__(self, docs: list[Any]):
        self.docs = docs
        self.save_kwargs: dict[str, Any] = {}
        # None = no explicit encrypt/decrypt op (preserve source
        # encryption exactly); False = explicit decrypt;
        # pikepdf.Encryption = explicit encrypt.
        self.encryption: Any = None
        self.preserve_encryption = False
        self.explicit_encryption_op = False
        self.source_encrypted = False
        self.source_form: list[tuple[int, bool]] = []
        self.opening_password: str | None = None
        self.keep_alive: list[Any] = []
        self.pdfa = False
        self.images: list[tuple[bytes, str]] | None = None

    @property
    def page_count(self) -> int:
        if self.images is not None:
            return len(self.images)
        return sum(len(d.pages) for d in self.docs)


def _is_dict(obj: Any) -> bool:
    import pikepdf

    return isinstance(obj, (pikepdf.Dictionary, pikepdf.Stream))


_DIRECT_KEY_COUNTER = itertools.count(1)


def _obj_key(obj: Any) -> Any:
    """Identity key for counting distinct objects (as in sanitize).

    Indirect objects key by objgen; direct objects key by a
    bounded structural fingerprint, so a shared filespec or a
    shared /AF array counts once wherever it is referenced.
    Over-budget fingerprints fall back to a fresh counter value
    per call, which can only split a key, never merge two
    distinct objects. Never id(): wrapper ids are reused.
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


def _tree_pairs_detailed(
    node: Any, leaf_key: str
) -> tuple[list[tuple[Any, Any]], list[Any]]:
    """((key, value) pairs, malformed values) for a name/number tree.

    Name trees (/Names leaves) and number trees (/Nums leaves,
    e.g. /PageLabels) nest through /Kids nodes carrying
    /Limits; reading only the root leaf silently drops every
    nested entry. The walk is iterative with no depth cap (a
    70-deep /Kids chain counts/carries in full) and a step cap
    that fails closed with ``resource_limit``. A cyclic or
    shared node is visited once -- its pairs are already
    counted, so revisiting it is not malformed and never
    double-counts. Genuinely malformed branches (non-dict node,
    non-array leaf//Kids, an odd leaf's unpaired key) are
    returned as distinct malformed values so callers count and
    disclose them instead of silently dropping them.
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
                "name/number tree exceeds walk step cap; "
                "refusing a truncated tree walk",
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
            leaf = current.get(leaf_key)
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


def _tree_pairs(node: Any, leaf_key: str) -> list[tuple[Any, Any]]:
    """(key, value) pairs of a name/number tree, /Kids included."""
    return _tree_pairs_detailed(node, leaf_key)[0]


def _resolve_dest(
    pdf: Any, dest: Any, page_index: dict[tuple[int, int], int]
) -> int | None:
    """0-indexed page for an explicit/named destination, or None.

    Named destinations resolve through the catalog /Dests dict
    and the /Names /Dests name tree (nested /Kids included);
    a destination dict unwraps its /D. Anything else -- a
    missing name, a remote page reference, a malformed value --
    is None, so the caller drops and discloses the bookmark
    instead of silently retargeting it to page 0.
    """
    import pikepdf

    seen_names: set[str] = set()
    for _ in range(16):
        if isinstance(dest, pikepdf.Array):
            if not len(dest):
                return None
            first = dest[0]
            if isinstance(first, int) and not isinstance(first, bool):
                return first if 0 <= first < len(pdf.pages) else None
            try:
                return page_index.get(first.objgen)
            except Exception:
                return None
        if _is_dict(dest):
            dest = dest.get("/D")
            continue
        if dest is None:
            return None
        # Name or string: a named destination.
        name = str(dest)
        if name in seen_names:
            return None
        seen_names.add(name)
        found: Any = None
        dests = pdf.Root.get("/Dests")
        if _is_dict(dests):
            for key in (name, name.lstrip("/"), "/" + name.lstrip("/")):
                if key in dests:
                    found = dests[key]
                    break
        if found is None:
            names = pdf.Root.get("/Names")
            tree = names.get("/Dests") if _is_dict(names) else None
            if tree is not None:
                for key, value in _tree_pairs(tree, "/Names"):
                    key_text = str(key)
                    if key_text in (name, name.lstrip("/")) or (
                        "/" + key_text.lstrip("/") == name
                    ):
                        found = value
                        break
        if found is None:
            return None
        dest = found
    return None


def _outline_entries_detailed(
    pdf: Any,
) -> tuple[list[tuple[str, int, int, bool]], int]:
    """(entries, dropped) for the outline, walked raw.

    Entries are (title, 0-indexed page, level, closed) for
    bookmarks whose destination resolves to a page in this
    document (explicit /Dest, named destination, or a /GoTo
    action). ``closed`` preserves the sign of the item's
    /Count (negative = closed subtree), so a carried outline
    does not silently reopen. Bookmarks with a missing
    destination, a non-page action (URI, JavaScript, GoToR,
    ...), or an unresolvable named destination are counted in
    ``dropped`` for disclosure -- never silently retargeted to
    page 0. Children of a dropped bookmark keep their level;
    _set_outline re-roots them.
    """
    entries: list[tuple[str, int, int, bool]] = []
    dropped = 0
    page_index = {p.objgen: i for i, p in enumerate(pdf.pages)}
    outlines = pdf.Root.get("/Outlines")
    if not _is_dict(outlines):
        return entries, dropped
    visited: set[tuple[int, int]] = set()
    # Iterative pre-order walk: a recursive walk hit the
    # interpreter recursion limit on a deep outline (1500
    # levels returned 995 entries with dropped=0 -- silent
    # truncation). Depth is uncapped; the step cap fails
    # closed with resource_limit. A cyclic/shared item is
    # counted once, never double-counted as dropped.
    stack: list[tuple[Any, int]] = [(outlines.get("/First"), 0)]
    steps = 0
    while stack:
        steps += 1
        if steps > _MAX_WALK_STEPS:
            _fail(
                "resource_limit",
                "document outline exceeds walk step cap; "
                "refusing a truncated outline",
            )
        item, level = stack.pop()
        if not _is_dict(item):
            if item is not None:
                dropped += 1
            continue
        try:
            og = item.objgen
        except Exception:
            og = (0, 0)
        if og != (0, 0):
            if og in visited:
                continue
            visited.add(og)
        page: int | None = None
        try:
            if "/Dest" in item:
                page = _resolve_dest(pdf, item.get("/Dest"), page_index)
            if page is None and "/A" in item:
                action = item.get("/A")
                if _is_dict(action) and str(action.get("/S", "")) == "/GoTo":
                    page = _resolve_dest(pdf, action.get("/D"), page_index)
        except Exception as exc:
            # A structured fail (resource_limit from a deep dest
            # tree) must propagate, not become a dropped bookmark;
            # a malformed destination is a dropped bookmark.
            if getattr(exc, "error_code", None) is not None:
                raise
            page = None
        if page is None:
            dropped += 1
        else:
            try:
                title = str(item.get("/Title", ""))
            except Exception:
                title = ""
            count = item.get("/Count")
            closed = (
                isinstance(count, int)
                and not isinstance(count, bool)
                and count < 0
            )
            entries.append((title, page, level, closed))
        # Children before siblings (pre-order): push Next first.
        try:
            stack.append((item.get("/Next"), level))
            stack.append((item.get("/First"), level + 1))
        except Exception:
            dropped += 1
    return entries, dropped


def _outline_entries(
    pdf: Any,
) -> list[tuple[str, int, int, bool]]:
    """(title, page, level, closed) flattened, destinations resolved."""
    return _outline_entries_detailed(pdf)[0]


def _set_outline(pdf: Any, entries: list[Any]) -> None:
    """Write the outline as raw dicts, iteratively.

    pikepdf's open_outline writer silently truncates nesting
    deeper than 16 levels, so a carried deep outline would
    lose entries with no disclosure; building the
    Parent/First/Last/Next/Prev/Count links directly carries
    any depth. Parent is the nearest preceding entry with a
    strictly smaller level; entries with no such predecessor
    are roots. Orphaned siblings re-rooted by a split (parent
    outside the part, e.g. levels [1, 1]) therefore stay
    siblings at the root instead of the second becoming a
    child of the first. Entries are (title, page, level) or
    (title, page, level, closed); a closed entry with children
    is written with a negative /Count (its descendant count),
    preserving the source outline's closed state instead of
    silently reopening it, and the root /Count is the number
    of visible (not closed-away) items.
    """
    import pikepdf

    if not entries:
        if "/Outlines" in pdf.Root:
            del pdf.Root.Outlines
        return
    if len(entries) > _MAX_WALK_STEPS:
        _fail(
            "resource_limit",
            "outline exceeds walk step cap; refusing to write "
            "a truncated outline",
        )
    normalized = [
        (
            entry[0],
            entry[1],
            entry[2],
            bool(entry[3]) if len(entry) > 3 else False,
        )
        for entry in entries
    ]
    entries = normalized
    # Tree shape first: parent index and ordered children.
    children: list[list[int]] = [[] for _ in entries]
    roots: list[int] = []
    stack: list[tuple[int, int]] = []  # (level, entry index)
    for index, (_title, page, level, _closed) in enumerate(entries):
        if not (0 <= page < len(pdf.pages)):
            _fail("validation_failed", "bookmark page out of range")
        level = max(0, int(level))
        while stack and stack[-1][0] >= level:
            stack.pop()
        parent = stack[-1][1] if stack else None
        if parent is None:
            roots.append(index)
        else:
            children[parent].append(index)
        stack.append((level, index))
    # Descendant counts: entries are pre-order, so children
    # follow their parent and reverse order counts them first.
    descendants = [0] * len(entries)
    for index in range(len(entries) - 1, -1, -1):
        descendants[index] = sum(
            1 + descendants[child] for child in children[index]
        )
    outlines = pdf.make_indirect(
        pikepdf.Dictionary(Type=pikepdf.Name.Outlines)
    )
    items = [
        pdf.make_indirect(
            pikepdf.Dictionary(
                Title=pikepdf.String(title),
                Dest=pikepdf.Array(
                    [pdf.pages[page].obj, pikepdf.Name.Fit]
                ),
            )
        )
        for title, page, _level, _closed in entries
    ]

    def link(siblings: list[int], parent_obj: Any) -> None:
        for position, index in enumerate(siblings):
            item = items[index]
            item.Parent = parent_obj
            if position:
                item.Prev = items[siblings[position - 1]]
            if position + 1 < len(siblings):
                item.Next = items[siblings[position + 1]]
            if children[index]:
                item.First = items[children[index][0]]
                item.Last = items[children[index][-1]]
                # Negative /Count = closed subtree; preserve
                # the source sign instead of reopening it.
                item.Count = (
                    -descendants[index]
                    if entries[index][3]
                    else descendants[index]
                )

    link(roots, outlines)
    for index, item in enumerate(items):
        if children[index]:
            link(children[index], item)
    outlines.First = items[roots[0]]
    outlines.Last = items[roots[-1]]
    # Root /Count is the number of visible items: descendants
    # of a closed item are not visible until it is opened.
    visible = 0
    visible_stack = list(roots)
    while visible_stack:
        index = visible_stack.pop()
        visible += 1
        if not entries[index][3]:
            visible_stack.extend(children[index])
    outlines.Count = visible
    pdf.Root.Outlines = outlines


def _copy_pages(pdf: Any, indices: list[int]) -> Any:
    import pikepdf

    new = pikepdf.Pdf.new()
    for i in indices:
        new.pages.append(pdf.pages[i])
    return new


_DOC_LEVEL_KEYS = (
    "/AcroForm", "/Names", "/Outlines", "/Metadata", "/OCProperties",
    "/OpenAction", "/AA", "/AF", "/PageLabels", "/ViewerPreferences",
    "/StructTreeRoot", "/MarkInfo", "/PieceInfo", "/Collection",
    "/SpiderInfo", "/Lang", "/PageMode", "/Threads", "/URI",
)


def _strip_doc_level(pdf: Any) -> int:
    """Drop document-level features from a rebuilt document.

    Rebuilt documents (merge/split/resize/n-up) historically dropped
    these; when the rebuilt document is seeded from an encrypted
    source copy to preserve encryption, the same features must not
    leak through from the seed. Returns how many keys were dropped
    so callers can disclose the over-strip in the op note.
    """
    dropped = 0
    for key in _DOC_LEVEL_KEYS:
        if key in pdf.Root:
            del pdf.Root[key]
            dropped += 1
    if "/Info" in pdf.trailer:
        del pdf.trailer.Info
        dropped += 1
    return dropped


def _page_label_entries_detailed(
    pdf: Any,
) -> tuple[list[tuple[int, dict[str, Any]]], int]:
    """(entries, malformed count) for the /PageLabels number tree.

    Entries are [(start_page, {S, P, St})] sorted by start.
    The tree nests through /Kids nodes at any depth; a flat or
    depth-capped /Nums read silently drops nested ranges, so
    merge/split would neither carry nor disclose those labels.
    Malformed branches and unusable entries (non-integer or
    negative start, non-dict entry, malformed /St) are counted
    for disclosure. A duplicate start page keeps the last
    entry (the effective label) and counts the superseded one
    as malformed -- sorting the raw pairs compared the entry
    dicts and raised TypeError on duplicates.
    """
    labels = pdf.Root.get("/PageLabels")
    if labels is None:
        return [], 0
    pairs, malformed_values = _tree_pairs_detailed(labels, "/Nums")
    malformed = len({_obj_key(value) for value in malformed_values})
    by_start: dict[int, dict[str, Any]] = {}
    for start_value, entry in pairs:
        try:
            if isinstance(start_value, bool) or not isinstance(
                start_value, int
            ):
                malformed += 1
                continue
            start = int(start_value)
            if start < 0 or not _is_dict(entry):
                malformed += 1
                continue
            parsed: dict[str, Any] = {}
            if "/S" in entry:
                parsed["S"] = str(entry.S)
            if "/P" in entry:
                parsed["P"] = str(entry.P)
            if "/St" in entry:
                st = entry.St
                if isinstance(st, bool) or not isinstance(st, int):
                    malformed += 1
                    continue
                parsed["St"] = int(st)
            if start in by_start:
                malformed += 1
            by_start[start] = parsed
        except Exception:
            malformed += 1
            continue
    return sorted(by_start.items()), malformed


def _page_label_entries(pdf: Any) -> list[tuple[int, dict[str, Any]]]:
    """Parsed /PageLabels number tree: [(start_page, {S, P, St})]."""
    return _page_label_entries_detailed(pdf)[0]


def _has_page_labels(pdf: Any) -> bool:
    return "/PageLabels" in pdf.Root


def _set_page_labels(pdf: Any, entries: list[tuple[int, dict[str, Any]]]) -> None:
    import pikepdf

    if not entries:
        return
    nums: list[Any] = []
    for start, parsed in entries:
        entry = pikepdf.Dictionary()
        if "S" in parsed:
            entry.S = pikepdf.Name(parsed["S"])
        if "P" in parsed:
            entry.P = pikepdf.String(parsed["P"])
        if "St" in parsed and "S" in parsed:
            entry.St = int(parsed["St"])
        nums.extend([int(start), entry])
    pdf.Root.PageLabels = pikepdf.Dictionary(Nums=pikepdf.Array(nums))


def _labels_for_group(
    entries: list[tuple[int, dict[str, Any]]], group: list[int]
) -> list[tuple[int, dict[str, Any]]]:
    """Label entries remapped onto a split part's page sequence.

    The effective label (style/prefix/start) at the group's first
    page becomes the part's first entry with /St advanced to that
    page; later entries inside the group shift by position, and a
    non-contiguous group restarts numbering at each jump so labels
    stay truthful per page.
    """
    if not entries or not group:
        return []

    def effective(page: int) -> dict[str, Any]:
        current: dict[str, Any] | None = None
        current_start = 0
        for start, parsed in entries:
            if start > page:
                break
            current, current_start = parsed, start
        if current is None:
            # Pages before the first entry use the spec default:
            # decimal from 1.
            return {"S": "/D", "St": page + 1}
        out = dict(current)
        if "S" in out:
            out["St"] = int(out.get("St", 1)) + (page - current_start)
        return out

    out: list[tuple[int, dict[str, Any]]] = []
    prev_page: int | None = None
    prev_effective: dict[str, Any] | None = None
    for pos, page in enumerate(group):
        eff = effective(page)
        contiguous = prev_page is not None and page == prev_page + 1
        style_changed = prev_effective is None or (
            eff.get("S"), eff.get("P")
        ) != (prev_effective.get("S"), prev_effective.get("P"))
        # A restart (or any /St jump) with unchanged style/prefix
        # is still a discontinuity: [(0,/D,St1),(2,/D,St1)] labels
        # pages 3-4 as 1,2, not 3,4. The same check covers a
        # first entry mid-document, where the pages before it use
        # the default decimal-from-1 and the entry restarts.
        st_discontinuity = (
            prev_effective is not None
            and "S" in eff
            and "S" in prev_effective
            and int(eff.get("St", 1))
            != int(prev_effective.get("St", 1)) + 1
        )
        if pos == 0 or style_changed or not contiguous or st_discontinuity:
            out.append((pos, eff))
        prev_page, prev_effective = page, eff
    return out


def _docinfo_entries(pdf: Any) -> dict[str, str]:
    """Docinfo key/value pairs; empty when no trailer /Info.

    Accessing pdf.docinfo creates an empty /Info when absent, so
    it is only read when one actually exists.
    """
    if "/Info" not in pdf.trailer:
        return {}
    out: dict[str, str] = {}
    for key in list(pdf.docinfo.keys()):
        try:
            out[key] = str(pdf.docinfo[key])
        except Exception:
            continue
    return out


def _has_metadata(pdf: Any) -> bool:
    return bool(_docinfo_entries(pdf)) or "/Metadata" in pdf.Root


def _carry_metadata(dst: Any, src: Any) -> bool:
    """Copy docinfo + XMP from src to dst. True if anything carried."""
    carried = False
    for key, value in _docinfo_entries(src).items():
        dst.docinfo[key] = value
        carried = True
    if "/Metadata" in src.Root:
        try:
            dst.Root.Metadata = dst.copy_foreign(src.Root.Metadata)
            carried = True
        except Exception:
            pass
    return carried


def _walk_dicts(pdf: Any):
    """Yield each reachable dict/stream once (indirect visited set).

    Exceeding the step cap fails closed with ``resource_limit``
    rather than silently truncating the inventory.
    """
    import pikepdf

    visited: set[tuple[int, int]] = set()
    stack: list[Any] = [pdf.Root]
    steps = 0
    while stack:
        steps += 1
        if steps > _MAX_WALK_STEPS:
            _fail(
                "resource_limit",
                "document object graph exceeds walk step cap; "
                "refusing a truncated inventory",
            )
        obj = stack.pop()
        try:
            if isinstance(obj, (pikepdf.Dictionary, pikepdf.Stream)):
                og = obj.objgen
                if og != (0, 0):
                    if og in visited:
                        continue
                    visited.add(og)
                yield obj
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


def _af_keys_of(obj: Any) -> set[Any]:
    """Distinct /AF filespec keys hanging off one dict."""
    import pikepdf

    keys: set[Any] = set()
    if _is_dict(obj) and "/AF" in obj:
        af_value = obj.get("/AF")
        if isinstance(af_value, pikepdf.Array):
            for filespec in list(af_value):
                keys.add(_obj_key(filespec))
        elif af_value is not None:
            keys.add(_obj_key(af_value))
    return keys


def _shell_key(annot: Any) -> Any:
    """Identity of a FileAttachment shell's file (sanitize quantity).

    The /FS filespec when present (so a shell pointing at an
    already-counted filespec counts once), else the shell
    itself.
    """
    if _is_dict(annot) and "/FS" in annot:
        return _obj_key(annot.get("/FS"))
    return ("shell", _obj_key(annot))


def _filespec_keys(
    pdf: Any,
) -> tuple[set[Any], set[Any], set[Any]]:
    """(name-tree, /AF, FileAttachment-shell keys), distinct objects.

    The name tree nests through /Kids at any depth; a flat or
    depth-capped /Names read counts nested attachments as
    zero, so a merge would drop them silently. Malformed tree
    branches count by their distinct malformed value, so a
    broken branch is disclosed, not dropped from the count; a
    cyclic/shared node counts its pairs once. Keys are
    distinct-object identities (_obj_key): a filespec shared
    by several names, several /AF arrays, a shell /FS, or any
    combination counts once -- the sanitize ``embedded_files``
    quantity, shells included (a shell-only attachment counts
    one here exactly as in sanitize).
    """
    name_tree: set[Any] = set()
    names = pdf.Root.get("/Names")
    if _is_dict(names) and "/EmbeddedFiles" in names:
        pairs, malformed = _tree_pairs_detailed(
            names.EmbeddedFiles, "/Names"
        )
        for _key, value in pairs:
            name_tree.add(_obj_key(value))
        for value in malformed:
            name_tree.add(_obj_key(value))
    af: set[Any] = set()
    shells: set[Any] = set()
    for obj in _walk_dicts(pdf):
        af.update(_af_keys_of(obj))
        if str(obj.get("/Subtype", "")) == "/FileAttachment":
            shells.add(_shell_key(obj))
    return name_tree, af, shells


def _attachment_keys(pdf: Any) -> set[Any]:
    """All distinct attachment keys (name tree + /AF + shells)."""
    name_tree, af, shells = _filespec_keys(pdf)
    return name_tree | af | shells


def _attachment_count(pdf: Any) -> int:
    """Distinct embedded/associated files, shells included."""
    return len(_attachment_keys(pdf))


def _carried_attachment_keys(
    pdf: Any,
    page_indices: list[int],
    *,
    exclude_annots: bool = False,
    collect_page_af: bool = True,
) -> set[Any]:
    """Attachment keys that survive copying the given pages.

    Page/annotation /AF and FileAttachment shells on included
    pages survive merge/split (the page dicts are copied), so
    counting them as not carried misstates the note. The walk
    follows everything reachable from the included pages --
    annotations, resources, XObjects -- and /Parent edges too:
    a widget annotation's /Parent field dict is copied with
    the page, so /AF hanging off the field carries. The only
    /Parent edges excluded are the page -> /Pages -> catalog
    chain, which leads back to the catalog, whose /AF and name
    tree do not carry. For imposed pages (resize/n-up) the
    page becomes a form XObject: annotations and the page's
    own /AF are dropped by as_form_xobject, so callers pass
    ``exclude_annots`` and ``collect_page_af=False``; /AF on
    resources/XObjects inside the page still carries. Every
    page's objgen is pre-marked before the walk, so a page
    first reached as a non-page -- a /GoTo destination, an
    annotation /P -- is still treated as a page: with
    ``collect_page_af=False`` its /AF is not collected just
    because the walk reached it before its own stack entry.
    A page dict outside this call's ``page_indices`` is never
    collected from or traversed into: a Link on an included
    page pointing at an excluded page (split), or on an
    unselected page pointing at a selected imposed page
    (resize), does not carry the target page's /AF or
    FileAttachment shells, which do not survive.
    """
    import pikepdf

    carried: set[Any] = set()
    visited: set[tuple[int, int]] = set()
    # Pre-marked page objgens (included pages included) and the
    # page -> /Pages -> catalog /Parent chain objgens.
    page_objgens: set[tuple[int, int]] = set()
    parent_chain: set[tuple[int, int]] = set()
    try:
        if pdf.Root.objgen != (0, 0):
            parent_chain.add(pdf.Root.objgen)
    except Exception:
        pass
    for page in pdf.pages:
        try:
            page_objgens.add(page.obj.objgen)
            node = page.obj
            seen_chain: set[tuple[int, int]] = set()
            while _is_dict(node) and "/Parent" in node:
                node = node.get("/Parent")
                if not _is_dict(node):
                    break
                og = node.objgen
                if og == (0, 0) or og in seen_chain:
                    break
                seen_chain.add(og)
                parent_chain.add(og)
        except Exception:
            continue
    included_objgens: set[tuple[int, int]] = set()
    for i in page_indices:
        try:
            og = pdf.pages[i].obj.objgen
        except Exception:
            continue
        if og != (0, 0):
            included_objgens.add(og)
    # (object, is_included_page) -- page /AF collection differs
    # for imposed pages.
    stack: list[tuple[Any, bool]] = [
        (pdf.pages[i].obj, True) for i in page_indices
    ]
    steps = 0
    while stack:
        steps += 1
        if steps > _MAX_WALK_STEPS:
            _fail(
                "resource_limit",
                "document object graph exceeds walk step cap; "
                "refusing a truncated inventory",
            )
        obj, is_page = stack.pop()
        try:
            if isinstance(obj, (pikepdf.Dictionary, pikepdf.Stream)):
                og = obj.objgen
                if og != (0, 0):
                    if og in visited:
                        continue
                    visited.add(og)
                # A page outside this call's page_indices is
                # not copied/imposed by this call: never
                # collect from it or traverse into it, however
                # it was reached (Link /Dest//GoTo, /P, /AA).
                if (
                    og != (0, 0)
                    and og in page_objgens
                    and og not in included_objgens
                ):
                    continue
                # A page reached as a non-page (GoTo dest, /P)
                # is still a page: its own /AF follows the
                # page rule, not the resource rule.
                if og in page_objgens:
                    is_page = True
                if collect_page_af or not is_page:
                    carried.update(_af_keys_of(obj))
                if (
                    not exclude_annots
                    and str(obj.get("/Subtype", ""))
                    == "/FileAttachment"
                ):
                    carried.add(_shell_key(obj))
                for key in list(obj.keys()):
                    if key == "/Parent":
                        # Follow /Parent (a widget's field dict
                        # carries with the page) except the
                        # page -> /Pages -> catalog chain.
                        parent = obj[key]
                        try:
                            parent_og = parent.objgen
                        except Exception:
                            parent_og = (0, 0)
                        if parent_og in parent_chain:
                            continue
                    if exclude_annots and key == "/Annots":
                        continue
                    stack.append((obj[key], False))
            elif isinstance(obj, pikepdf.Array):
                og = obj.objgen
                if og != (0, 0):
                    if og in visited:
                        continue
                    visited.add(og)
                stack.extend((item, False) for item in list(obj))
        except Exception:
            continue
    return carried


def _attachment_accounting(
    pdf: Any, carried: set[Any]
) -> tuple[int, int]:
    """(not_carried, carried) distinct attachment counts."""
    total = _attachment_keys(pdf)
    carried_count = len(total & carried)
    return len(total) - carried_count, carried_count


# Short names: the op note has a 512-char schema limit and a
# document carrying every feature must still disclose all of
# them in one note.
_DOC_LEVEL_NAMES = {
    "/Names": "name trees",
    "/OCProperties": "OC properties",
    "/OpenAction": "open action",
    "/AA": "AA actions",
    "/ViewerPreferences": "viewer prefs",
    "/StructTreeRoot": "struct tree",
    "/MarkInfo": "mark info",
    "/PieceInfo": "piece info",
    "/Collection": "collection",
    "/SpiderInfo": "web capture",
    "/Lang": "language",
    "/PageMode": "page mode",
    "/Threads": "threads",
    "/URI": "base URI",
}


def _other_doc_level_drops(pdfs: list[Any]) -> list[str]:
    """Doc-level features present that merge/split do not carry.

    Page labels, metadata, outlines, and attachments are handled
    (carried or disclosed) by the callers; AcroForm is gated before
    these ops run. Everything else present is named here so the
    drop is disclosed, never silent -- on the plain rebuilt path
    exactly as on the encrypted-seed path.
    """
    drops: list[str] = []
    for key, name in _DOC_LEVEL_NAMES.items():
        for pdf in pdfs:
            if key not in pdf.Root:
                continue
            if key == "/Names":
                # EmbeddedFiles is disclosed as attachments; other
                # name trees (JavaScript, ...) are a separate drop.
                try:
                    tree_keys = set(pdf.Root.Names.keys()) - {"/EmbeddedFiles"}
                except Exception:
                    tree_keys = {"/Names"}
                if not tree_keys:
                    continue
            if name not in drops:
                drops.append(name)
            break
    return drops


def _serialized_copy(state: Any, pdf: Any) -> Any:
    """Fresh copy of ``pdf`` (with prior ops) that keeps encryption.

    Serializing with ``encryption=True`` and reopening with the
    opening password yields a document whose owner password,
    permissions and R are still the source's, even when only the
    user (possibly empty) password is known.
    """
    import pikepdf

    buf = io.BytesIO()
    if pdf.is_encrypted:
        pdf.save(buf, encryption=True)
        return pikepdf.open(
            io.BytesIO(buf.getvalue()),
            password=state.opening_password or "",
        )
    pdf.save(buf)
    return pikepdf.open(io.BytesIO(buf.getvalue()))


def _encryption_params(pdf: Any) -> tuple[Any, Any]:
    """(R, allow) for comparing encrypted sources; (None, None) plain."""
    if not pdf.is_encrypted:
        return None, None
    allow = pdf.allow
    return pdf.encryption.R, (
        allow.accessibility, allow.extract, allow.modify_annotation,
        allow.modify_assembly, allow.modify_form, allow.modify_other,
        allow.print_lowres, allow.print_highres,
    )


def _op_merge(ctx, state, op, sources, passwords):
    indices = op.get("source_indices")
    if indices is None:
        indices = list(range(len(sources)))
    if len(indices) < 2:
        _fail("validation_failed", "merge requires at least two sources")
    import pikepdf

    srcs = []
    for idx in indices:
        if not isinstance(idx, int) or isinstance(idx, bool) or not (
            0 <= idx < len(sources)
        ):
            _fail("validation_failed", "merge source_index out of range")
        srcs.append(
            _open_pdf(sources[idx], passwords[idx][0], supplied=passwords[idx][1])
        )
    total = sum(len(src.pages) for src in srcs)
    if total > _MAX_TOTAL_PAGES:
        _fail("resource_limit", "merge would exceed total page cap")
    encrypted = [i for i, src in enumerate(srcs) if src.is_encrypted]
    # Seed the merged document from an encrypted source copy so
    # encryption=True preserves that source's passwords/permissions/R
    # exactly, whichever position it occupies. With an explicit
    # encrypt/decrypt op later in the sequence the final encryption
    # is that op's, so a plain seed is correct.
    if encrypted and not state.explicit_encryption_op:
        params = {_encryption_params(srcs[i]) for i in encrypted}
        if len(params) > 1:
            _fail(
                "validation_failed",
                "encrypted merge sources have different permissions/R; "
                "merging cannot preserve all of them",
                hint="add explicit encrypt or decrypt op",
            )
        merged = _serialized_copy(state, srcs[encrypted[0]])
        _strip_doc_level(merged)
        while len(merged.pages):
            del merged.pages[0]
        seed_note = (
            f"; encryption preserved from source {indices[encrypted[0]]}"
        )
        if len(encrypted) > 1:
            seed_note += "; other owner passwords dropped"
    else:
        merged = pikepdf.Pdf.new()
        seed_note = ""
    state.keep_alive.extend(srcs)
    entries: list[tuple[str, int, int, bool]] = []
    dropped_bookmarks = 0
    any_outline = False
    offset = 0
    for src in srcs:
        src_entries, src_dropped = _outline_entries_detailed(src)
        any_outline = any_outline or bool(src_entries or src_dropped)
        if op.get("preserve_bookmarks", True):
            dropped_bookmarks += src_dropped
            entries.extend(
                (t, p + offset, lvl, closed)
                for t, p, lvl, closed in src_entries
            )
        for page in src.pages:
            merged.pages.append(page)
        offset += len(src.pages)
    if entries:
        _set_outline(merged, entries)
    # Carry page labels + metadata from the first source (its page
    # indices are unchanged by the merge); disclose everything else
    # that is dropped, on the plain path exactly as on the
    # encrypted-seed path -- never a silent loss.
    all_first_labels, malformed_labels = _page_label_entries_detailed(
        srcs[0]
    )
    first_labels = [
        (start, parsed)
        for start, parsed in all_first_labels
        if start < len(srcs[0].pages)
    ]
    # Label ranges starting past the last page cannot carry;
    # count them with the malformed entries for disclosure
    # instead of dropping them silently.
    malformed_labels += len(all_first_labels) - len(first_labels)
    if first_labels:
        _set_page_labels(merged, first_labels)
    carried_metadata = _carry_metadata(merged, srcs[0])
    notes: list[str] = []
    carried = []
    if first_labels:
        carried.append("page labels")
    if carried_metadata:
        carried.append("metadata")
    if carried:
        notes.append(
            f"{' and '.join(carried)} carried from source {indices[0]}"
        )
    if entries:
        notes.append("bookmarks carried")
    if first_labels and len(srcs) > 1:
        # The first source's label ranges have no end page: its
        # numbering continues over the pages merged in from the
        # other sources instead of restarting at each source.
        notes.append(
            "labels continue over other sources"
        )
    # Attachment accounting reconciled with survival: page/
    # annotation /AF and FileAttachment shells on merged pages
    # are copied with the pages and disclosed as carried; only
    # the rest (name tree, catalog /AF, shells elsewhere) is
    # not carried.
    attachments_not_carried = 0
    attachments_carried = 0
    for src in srcs:
        not_count, carried_count = _attachment_accounting(
            src,
            _carried_attachment_keys(
                src, list(range(len(src.pages)))
            ),
        )
        attachments_not_carried += not_count
        attachments_carried += carried_count
    if attachments_carried:
        notes.append(
            f"page/annotation attachments carried "
            f"({attachments_carried})"
        )
    not_carried: list[str] = []
    if _has_page_labels(srcs[0]) and not first_labels:
        not_carried.append("page labels (no usable entries)")
    elif malformed_labels:
        not_carried.append(
            f"malformed page-label entries ({malformed_labels})"
        )
    if any(_has_page_labels(src) for src in srcs[1:]):
        not_carried.append("other-source page labels")
    if any(_has_metadata(src) for src in srcs[1:]):
        not_carried.append("other-source metadata")
    if attachments_not_carried:
        not_carried.append(f"attachments ({attachments_not_carried})")
    if dropped_bookmarks:
        not_carried.append(
            f"bookmarks with non-page destinations ({dropped_bookmarks})"
        )
    if not op.get("preserve_bookmarks", True) and any_outline:
        not_carried.append("outlines")
    not_carried.extend(_other_doc_level_drops(srcs))
    # One clause per drop: a single comma-joined list clause
    # that does not fit the note limit is omitted whole by
    # _fit_note (+1 clauses omitted for every drop), while
    # per-item clauses are named or counted individually.
    notes.extend(f"not carried: {item}" for item in not_carried)
    state.docs = [merged]
    state.preserve_encryption = bool(encrypted) and not state.explicit_encryption_op
    note = f"merged {len(indices)} sources{seed_note}"
    if notes:
        note += "; " + "; ".join(notes)
    return offset, note


def _op_split(ctx, state, op, sources, passwords):
    mode = op["mode"]
    # Compute every group first so resource caps fail before any
    # document is materialized.
    per_doc: list[tuple[Any, list[list[int]]]] = []
    total = 0
    file_count = 0
    for pdf in state.docs:
        count = len(pdf.pages)
        groups: list[list[int]] = []
        if mode == "by_pages":
            groups = [[i] for i in range(count)]
        elif mode == "by_ranges":
            groups = [
                _parse_pages(r, count) for r in op.get("ranges") or []
            ]
            if not groups:
                _fail("validation_failed", "split by_ranges requires ranges")
        elif mode == "every_n_pages":
            n = op.get("every_n")
            if not isinstance(n, int) or isinstance(n, bool) or n < 1:
                _fail("validation_failed", "split every_n_pages requires every_n")
            groups = [
                list(range(i, min(i + n, count))) for i in range(0, count, n)
            ]
        elif mode == "by_bookmarks":
            starts = sorted(
                {
                    p
                    for _, p, lvl, _closed in _outline_entries(pdf)
                    if lvl == 0
                }
            )
            if not starts:
                _fail(
                    "validation_failed",
                    "split by_bookmarks requires top-level bookmarks",
                )
            if starts[0] != 0:
                starts = [0] + starts
            for j, start in enumerate(starts):
                end = starts[j + 1] if j + 1 < len(starts) else count
                groups.append(list(range(start, end)))
        else:
            _fail("validation_failed", f"unknown split mode {mode!r}")
        per_doc.append((pdf, groups))
        file_count += len(groups)
        total += sum(len(g) for g in groups)
    if file_count > _MAX_PRODUCED_FILES:
        _fail("resource_limit", "split would exceed produced-file cap")
    if total > _MAX_TOTAL_PAGES:
        _fail("resource_limit", "split would exceed total page cap")
    new_docs: list[Any] = []
    carried_labels = False
    carried_metadata = False
    carried_outlines = False
    attachments_not_carried = 0
    attachments_carried = 0
    dropped_bookmarks = 0
    outside_bookmarks = 0
    unusable_labels = False
    malformed_labels = 0
    for pdf, groups in per_doc:
        label_entries, doc_malformed = _page_label_entries_detailed(pdf)
        malformed_labels += doc_malformed
        if _has_page_labels(pdf) and not label_entries:
            unusable_labels = True
        outline_entries, src_dropped = _outline_entries_detailed(pdf)
        dropped_bookmarks += src_dropped
        included = sorted({page for group in groups for page in group})
        outside_bookmarks += sum(
            1 for _t, page, _lvl, _closed in outline_entries
            if page not in set(included)
        )
        # Page/annotation /AF and shells on included pages
        # survive into their part; the rest does not carry.
        not_count, carried_count = _attachment_accounting(
            pdf, _carried_attachment_keys(pdf, included)
        )
        attachments_not_carried += not_count
        attachments_carried += carried_count
        for group in groups:
            if pdf.is_encrypted and not state.explicit_encryption_op:
                # Trimmed serialized copy: encryption, permissions
                # and R preserved exactly in every part.
                part = _serialized_copy(state, pdf)
                keep = set(group)
                for i in range(len(part.pages) - 1, -1, -1):
                    if i not in keep:
                        del part.pages[i]
                # Duplicated pages in a range cannot be expressed by
                # trimming; ranges are page sets, so this is exact.
                _strip_doc_level(part)
            else:
                part = _copy_pages(pdf, group)
            # Carry labels (remapped), metadata, and the outlines
            # that fall inside this part -- on the plain path
            # exactly as on the encrypted-seed path.
            part_labels = _labels_for_group(label_entries, group)
            if part_labels:
                _set_page_labels(part, part_labels)
                carried_labels = True
            if _carry_metadata(part, pdf):
                carried_metadata = True
            positions = {page: pos for pos, page in enumerate(group)}
            part_outlines = [
                (title, positions[page], level, closed)
                for title, page, level, closed in outline_entries
                if page in positions
            ]
            if part_outlines:
                _set_outline(part, part_outlines)
                carried_outlines = True
            new_docs.append(part)
    state.docs = new_docs
    note = f"split into {len(new_docs)} documents"
    carried = []
    if carried_labels:
        carried.append("page labels")
    if carried_metadata:
        carried.append("metadata")
    if carried_outlines:
        carried.append("outlines")
    if carried:
        note += f"; {', '.join(carried)} carried into each part"
    if attachments_carried:
        note += (
            f"; page/annotation attachments carried "
            f"({attachments_carried})"
        )
    not_carried: list[str] = []
    if attachments_not_carried:
        not_carried.append(f"attachments ({attachments_not_carried})")
    if dropped_bookmarks:
        not_carried.append(
            f"bookmarks with non-page destinations ({dropped_bookmarks})"
        )
    if outside_bookmarks:
        not_carried.append(
            f"bookmarks outside split parts ({outside_bookmarks})"
        )
    if unusable_labels:
        not_carried.append("page labels (no usable entries)")
    elif malformed_labels:
        not_carried.append(
            f"malformed page-label entries ({malformed_labels})"
        )
    not_carried.extend(
        _other_doc_level_drops([pdf for pdf, _ in per_doc])
    )
    # One clause per drop (see merge): named or counted
    # individually by _fit_note, never omitted as one list.
    for item in not_carried:
        note += f"; not carried: {item}"
    if any(d.is_encrypted for d in new_docs) and not state.explicit_encryption_op:
        note += "; encryption preserved in every part"
    return total, note


def _map_pages(state, op, fn):
    affected = 0
    for pdf in state.docs:
        for i in _parse_pages(op.get("pages"), len(pdf.pages)):
            fn(pdf, pdf.pages[i])
            affected += 1
    return affected


def _place_scaled(dest_pdf, sheet, src_page, cell, mode):
    """Place src_page as a form XObject fitted into cell (x, y, w, h),
    y measured from the bottom of the sheet."""
    import pikepdf

    x, y, cw, ch = cell
    sw, sh = _visible_size(src_page)
    if mode == "fill":
        scale = max(cw / sw, ch / sh)
    elif mode == "center":
        scale = 1.0
    else:  # fit
        scale = min(cw / sw, ch / sh)
    dw, dh = sw * scale, sh * scale
    dx = x + (cw - dw) / 2
    dy = y + (ch - dh) / 2
    form = dest_pdf.copy_foreign(src_page.as_form_xobject())
    bbox = [float(v) for v in form.BBox]
    resources = sheet.get("/Resources")
    if resources is None:
        sheet.Resources = pikepdf.Dictionary()
        resources = sheet.Resources
    xobjects = resources.get("/XObject")
    if xobjects is None:
        resources.XObject = pikepdf.Dictionary()
        xobjects = resources.XObject
    # Unique name: /Fm{count} overwrites an existing resource
    # when the sheet already carries e.g. /Fm1 as its only entry.
    existing_names = set(xobjects.keys())
    suffix = 0
    while f"/Fm{suffix}" in existing_names:
        suffix += 1
    name = f"/Fm{suffix}"
    xobjects[name] = form
    content = (
        f"q {scale:.6f} 0 0 {scale:.6f} "
        f"{dx - bbox[0] * scale:.4f} {dy - bbox[1] * scale:.4f} cm "
        f"{name} Do Q\n"
    ).encode()
    if "/Contents" in sheet:
        existing = sheet.Contents.read_bytes()
        sheet.Contents = dest_pdf.make_stream(existing + content)
    else:
        sheet.Contents = dest_pdf.make_stream(content)


def _rebuild_drops(
    pdf: Any, carried: set[Any]
) -> tuple[list[str], int, int]:
    """(drops, attachments not carried, attachments carried).

    Doc-level features a rebuilt document (resize/n-up) drops,
    with attachment counts reconciled against what actually
    survives on the copied/imposed pages (``carried`` keys
    from _carried_attachment_keys).
    """
    drops: list[str] = []
    if _has_page_labels(pdf):
        drops.append("page labels")
    if _has_metadata(pdf):
        drops.append("metadata")
    entries, dropped = _outline_entries_detailed(pdf)
    if entries or dropped:
        drops.append("outlines")
    not_carried, carried_count = _attachment_accounting(pdf, carried)
    drops.extend(_other_doc_level_drops([pdf]))
    return drops, not_carried, carried_count


def _rebuild_seed(state: Any, pdf: Any):
    """(dest, src, dropped) for ops that build a fresh document.

    Encrypted input with no explicit encrypt/decrypt op is seeded
    from a serialized copy so final ``encryption=True`` preserves
    passwords/permissions/R; document-level features are stripped
    from the seed (and counted for disclosure), matching what a
    fresh document would have dropped. ``src`` is a second copy
    whose pages are placed into ``dest``.
    """
    import pikepdf

    if pdf.is_encrypted and not state.explicit_encryption_op:
        dest = _serialized_copy(state, pdf)
        src = _serialized_copy(state, pdf)
        state.keep_alive.append(src)
        dropped = _strip_doc_level(dest)
        while len(dest.pages):
            del dest.pages[0]
        return dest, src, dropped
    return pikepdf.Pdf.new(), pdf, 0


def _op_resize(ctx, state, op, sources, passwords):
    size_name = op["paper_size"]
    if size_name == "custom":
        tw, th = float(op["width_pt"]), float(op["height_pt"])
        if not (72 <= tw <= 14400 and 72 <= th <= 14400):
            _fail("validation_failed", "custom paper size out of range")
    else:
        tw, th = _PAPER[size_name]
    mode = op.get("scale_mode", "fit")
    affected = 0
    dropped_names: list[str] = []
    attachments_not_carried = 0
    attachments_carried = 0
    new_docs = []
    for pdf in state.docs:
        selected = set(_parse_pages(op.get("pages"), len(pdf.pages)))
        # Unselected pages copy whole (annotations, page /AF,
        # shells survive); resized pages are form placements
        # (annotations and page /AF drop, resource /AF stays).
        carried = _carried_attachment_keys(
            pdf,
            [i for i in range(len(pdf.pages)) if i not in selected],
        ) | _carried_attachment_keys(
            pdf,
            sorted(selected),
            exclude_annots=True,
            collect_page_af=False,
        )
        drops, not_count, carried_count = _rebuild_drops(pdf, carried)
        attachments_not_carried += not_count
        attachments_carried += carried_count
        for name in drops:
            if name not in dropped_names:
                dropped_names.append(name)
        new, src, d = _rebuild_seed(state, pdf)
        for i, page in enumerate(src.pages):
            if i not in selected:
                new.pages.append(page)
                continue
            page.flatten_rotation()
            sheet = new.add_blank_page(page_size=(tw, th))
            _place_scaled(new, sheet, page, (0, 0, tw, th), mode)
            affected += 1
        new_docs.append(new)
    state.docs = new_docs
    note = "resized pages are form-XObject placements; annotations on resized pages are not carried"
    if attachments_not_carried:
        dropped_names.append(f"attachments ({attachments_not_carried})")
    # One clause per drop (see merge): named or counted
    # individually by _fit_note, never omitted as one list.
    for item in dropped_names:
        note += f"; not carried: {item}"
    if attachments_carried:
        note += f"; attachments carried ({attachments_carried})"
    if any(d.is_encrypted for d in new_docs):
        note += "; encryption preserved"
    return affected, note


def _op_n_up(ctx, state, op, sources, passwords, booklet=False):
    import pikepdf

    if booklet:
        per_sheet = 2
        margin = 0.0
    else:
        per_sheet = int(op["per_sheet"])
        margin = float(op.get("margin_pt", 18))
    cols = {2: (2, 1), 4: (2, 2), 6: (3, 2), 9: (3, 3), 16: (4, 4)}[per_sheet]
    new_docs = []
    sheets = 0
    dropped_names: list[str] = []
    attachments_not_carried = 0
    attachments_carried = 0
    for pdf in state.docs:
        # Imposed pages are form placements: annotations and
        # page /AF drop; resource/XObject /AF survives.
        carried = _carried_attachment_keys(
            pdf,
            list(range(len(pdf.pages))),
            exclude_annots=True,
            collect_page_af=False,
        )
        drops, not_count, carried_count = _rebuild_drops(pdf, carried)
        attachments_not_carried += not_count
        attachments_carried += carried_count
        for name in drops:
            if name not in dropped_names:
                dropped_names.append(name)
        count = len(pdf.pages)
        if booklet:
            padded = ((count + 3) // 4) * 4
            order: list[int | None] = []
            lo, hi = 0, padded - 1
            while lo < hi:
                order += [hi if hi < count else None, lo if lo < count else None]
                order += [
                    lo + 1 if lo + 1 < count else None,
                    hi - 1 if hi - 1 < count else None,
                ]
                lo += 2
                hi -= 2
        else:
            order = list(range(count))  # type: ignore[assignment]
        first_w, first_h = _visible_size(pdf.pages[0]) if count else (612, 792)
        paper = op.get("paper_size", "auto")
        if paper == "auto":
            pw, ph = first_w * cols[0], first_h * cols[1]
            if booklet:
                pw, ph = first_w * 2, first_h
        else:
            pw, ph = _PAPER[paper]
            orient = op.get("orientation", "auto")
            if orient == "landscape" or (orient == "auto" and cols[0] > cols[1]):
                pw, ph = max(pw, ph), min(pw, ph)
            elif orient == "portrait":
                pw, ph = min(pw, ph), max(pw, ph)
        new, src, _dropped_here = _rebuild_seed(state, pdf)
        for start in range(0, len(order), per_sheet):
            sheet = new.add_blank_page(page_size=(pw, ph))
            sheets += 1
            cw = (pw - margin * (cols[0] + 1)) / cols[0]
            ch = (ph - margin * (cols[1] + 1)) / cols[1]
            for j, idx in enumerate(order[start : start + per_sheet]):
                if idx is None:
                    continue
                page = src.pages[idx]
                page.flatten_rotation()
                col = j % cols[0]
                row = j // cols[0]
                x = margin + col * (cw + margin)
                y = ph - margin - (row + 1) * ch - row * margin
                binding = op.get("binding", "left") if booklet else "left"
                if booklet and binding == "right":
                    x = pw - x - cw
                _place_scaled(new, sheet, page, (x, y, cw, ch), "fit")
        new_docs.append(new)
    state.docs = new_docs
    note = "booklet imposition" if booklet else f"{per_sheet}-up imposition"
    note += "; annotations/form fields on imposed pages are not carried"
    if attachments_not_carried:
        dropped_names.append(f"attachments ({attachments_not_carried})")
    # One clause per drop (see merge): named or counted
    # individually by _fit_note, never omitted as one list.
    for item in dropped_names:
        note += f"; not carried: {item}"
    if attachments_carried:
        note += f"; attachments carried ({attachments_carried})"
    if any(d.is_encrypted for d in new_docs):
        note += "; encryption preserved"
    return sheets, note


def _op_watermark(ctx, state, op, sources, passwords):
    text = op["text"]
    opacity = float(op.get("opacity", 0.25))
    angle = float(op.get("angle_deg", 45))
    size = float(op.get("font_size_pt", 48))
    position = op.get("position", "diagonal")

    def content(w: float, h: float) -> bytes:
        if position == "top":
            cx, cy, ang = w / 2, h - size, 0.0
        elif position == "bottom":
            cx, cy, ang = w / 2, size, 0.0
        elif position == "center":
            cx, cy, ang = w / 2, h / 2, 0.0
        else:
            cx, cy, ang = w / 2, h / 2, angle
        rad = math.radians(ang)
        cos_a, sin_a = math.cos(rad), math.sin(rad)
        # Rough Helvetica advance width for centering.
        text_w = 0.55 * size * len(text)
        return (
            f"q /GS1 gs 0.5 g BT /F1 {size:.2f} Tf "
            f"{cos_a:.6f} {sin_a:.6f} {-sin_a:.6f} {cos_a:.6f} "
            f"{cx:.2f} {cy:.2f} Tm {-text_w / 2:.2f} {-size / 3:.2f} Td "
            .encode()
            + _pdf_string(text)
            + b" Tj ET Q"
        )

    # Opacity is baked via a dedicated ExtGState in the overlay; the
    # generic _overlay_pdf uses ca=1, so patch by stamping with a
    # custom overlay here instead of _stamp.
    affected = 0
    for pdf in state.docs:
        for i in _parse_pages(op.get("pages"), len(pdf.pages)):
            page = pdf.pages[i]
            page.flatten_rotation()
            box = page.cropbox
            w = float(box[2]) - float(box[0])
            h = float(box[3]) - float(box[1])
            overlay = _overlay_pdf(w, h, content(w, h))
            gs = overlay.pages[0].Resources.ExtGState.GS1
            gs.ca = opacity
            gs.CA = opacity
            page.add_overlay(overlay.pages[0])
            affected += 1
    note = "watermark text is WinAnsi; non-Latin glyphs are replaced"
    return affected, note


def _op_bates(ctx, state, op, sources, passwords):
    prefix = op.get("prefix", "")
    suffix = op.get("suffix", "")
    start = int(op.get("start_number", 1))
    digits = int(op.get("digits", 6))
    position = op.get("position", "bottom_right")
    size = float(op.get("font_size_pt", 10))
    counter = start
    affected = 0
    for pdf in state.docs:
        for i in _parse_pages(op.get("pages"), len(pdf.pages)):
            label = f"{prefix}{counter:0{digits}d}{suffix}"
            counter += 1

            def content(w: float, h: float, label=label) -> bytes:
                text_w = 0.55 * size * len(label)
                margin = 36.0
                x = {
                    "left": margin,
                    "center": (w - text_w) / 2,
                    "right": w - margin - text_w,
                }[position.rsplit("_", 1)[1]]
                y = h - margin if position.startswith("top") else margin
                return (
                    f"q 0 g BT /F1 {size:.2f} Tf {x:.2f} {y:.2f} Td ".encode()
                    + _pdf_string(label)
                    + b" Tj ET Q"
                )

            _stamp(pdf.pages[i], content)
            affected += 1
    return affected, f"bates {start}..{counter - 1}"


def _op_annotations(ctx, state, op, sources, passwords):
    import pikepdf

    action = op["action"]
    if action == "add_note":
        note = op["note"]
        pdf = state.docs[0]
        page_no = int(note["page"])
        if not (1 <= page_no <= len(pdf.pages)):
            _fail("validation_failed", "note page out of range")
        page = pdf.pages[page_no - 1]
        x0, y0, x1, y1 = _check_rect(note["rect"], page)
        page.flatten_rotation()
        box = page.cropbox
        h = float(box[3]) - float(box[1])
        rect = pikepdf.Array(
            [
                float(box[0]) + x0,
                float(box[1]) + (h - y1),
                float(box[0]) + x1,
                float(box[1]) + (h - y0),
            ]
        )
        annot = pdf.make_indirect(
            pikepdf.Dictionary(
                Type=pikepdf.Name.Annot,
                Subtype=pikepdf.Name.Text,
                Rect=rect,
                Contents=pikepdf.String(note["text"]),
                Open=False,
                F=4,
            )
        )
        annots = page.get("/Annots")
        if annots is None:
            page.Annots = pikepdf.Array([annot])
        elif isinstance(annots, pikepdf.Array):
            annots.append(annot)
        else:
            _fail(
                "validation_failed",
                "page /Annots is malformed (not an array); "
                "refusing to add a note annotation",
            )
        return 1, "note annotation added"
    affected = 0
    kept_widgets = 0
    hidden_kept = 0
    no_print_flattened = 0
    skipped_kept = 0
    links_dropped = 0
    malformed_kept = 0
    for pdf in state.docs:
        if action == "flatten":
            # pikepdf flatten_annotations is document-wide; page-scoped
            # flatten is refused rather than silently widened.
            if op.get("pages"):
                selected = _parse_pages(op["pages"], len(pdf.pages))
                if len(selected) != len(pdf.pages):
                    _fail(
                        "validation_failed",
                        "annotations flatten is document-wide; "
                        "omit pages or select all pages",
                    )
            (
                flattened, kept, kept_hidden, no_print, skipped,
                links, malformed,
            ) = _flatten_annotations(pdf)
            affected += flattened
            kept_widgets += kept
            hidden_kept += kept_hidden
            no_print_flattened += no_print
            skipped_kept += skipped
            links_dropped += links
            malformed_kept += malformed
        elif action == "strip":
            for i in _parse_pages(op.get("pages"), len(pdf.pages)):
                page = pdf.pages[i]
                if "/Annots" not in page:
                    continue
                raw_annots = page.get("/Annots")
                if not isinstance(raw_annots, pikepdf.Array):
                    # Malformed /Annots: keep it untouched and
                    # disclose, never crash or silently delete.
                    malformed_kept += 1
                    continue
                annots = list(raw_annots)
                widgets = [
                    a for a in annots
                    if _is_dict(a)
                    and str(a.get("/Subtype", "")) == "/Widget"
                ]
                malformed_entries = [
                    a for a in annots if not _is_dict(a)
                ]
                malformed_kept += len(malformed_entries)
                keep = widgets + malformed_entries
                affected += len(annots) - len(keep)
                kept_widgets += len(widgets)
                if keep:
                    # Preserve AcroForm widgets; stripping them
                    # would silently destroy the form.
                    page.Annots = pikepdf.Array(keep)
                else:
                    del page.Annots
        else:
            _fail("validation_failed", f"unknown annotations action {action!r}")
    note = f"annotations {action}: {affected} annotations affected"
    if kept_widgets:
        note += f"; {kept_widgets} form widget annotations preserved"
    if hidden_kept:
        note += (
            f"; {hidden_kept} hidden annotations kept hidden "
            "(not flattened into visible content)"
        )
    if no_print_flattened:
        # /F bit value 4 is the print flag: clear means the
        # annotation must not print. Flattening burns it into
        # page content, which does print -- disclose, never
        # silently change print behaviour.
        note += (
            f"; {no_print_flattened} annotations without the "
            "print flag (/F bit 4 clear) flattened into printing "
            "page content"
        )
    if skipped_kept:
        note += (
            f"; {skipped_kept} annotations kept unflattened "
            "(appearance stream missing, state-selected, or "
            "malformed)"
        )
    if links_dropped:
        # Flattening a Link burns its appearance and removes
        # the annotation; its action (URI/GoTo/...) does not
        # survive into page content -- disclose, never silent.
        note += (
            f"; {links_dropped} link annotations flattened; "
            "their actions (e.g. URI) are not carried"
        )
    if malformed_kept:
        note += (
            f"; {malformed_kept} malformed /Annots entries kept "
            "untouched"
        )
    return affected, note


def _oc_usage_hidden(ocg: Any) -> bool:
    """True if an OCG /Usage state hides it (view/print/export)."""
    if not _is_dict(ocg):
        return True
    usage = ocg.get("/Usage")
    if usage is None:
        return False
    if not _is_dict(usage):
        return True
    for section, state_key in (
        ("/View", "/ViewState"),
        ("/Print", "/PrintState"),
        ("/Export", "/ExportState"),
    ):
        entry = usage.get(section)
        if entry is None:
            continue
        if not _is_dict(entry):
            return True
        if state_key in entry and str(entry.get(state_key)) != "/ON":
            return True
    return False


def _oc_visible(
    pdf: Any,
    oc: Any,
    auto_hidden: Any = frozenset(),
    auto_unevaluable: bool = False,
) -> bool:
    """True only when an /OC OCG/OCMD is proven visible.

    Flattening burns an annotation into page content, which is
    visible on screen and in print, so anything not proven
    visible -- OFF in the default config, hidden by /BaseState,
    an /AS usage application, a /Usage view/print/export state,
    turned OFF/Toggle by an auto-executed /SetOCGState action
    (``auto_hidden`` keys / ``auto_unevaluable`` from the shared
    sanitize inventory helper), an OCMD /VE expression or /P
    policy that is not visible or cannot be evaluated, or no
    usable /OCProperties at all -- is treated as hidden and
    kept unflattened (fail closed).
    """
    import pikepdf

    if not _is_dict(oc):
        return False
    if auto_unevaluable or _obj_key(oc) in auto_hidden:
        return False
    ocp = pdf.Root.get("/OCProperties")
    if not _is_dict(ocp):
        return False
    listed: set[Any] = set()
    on_ids: set[Any] = set()
    off_ids: set[Any] = set()
    as_hidden: set[Any] = set()
    base_state = "/ON"
    malformed = False

    def collect(value: Any, into: set[Any]) -> None:
        nonlocal malformed
        if value is None:
            return
        if not isinstance(value, pikepdf.Array):
            malformed = True
            return
        for entry in list(value):
            if _is_dict(entry):
                into.add(_obj_key(entry))
            else:
                malformed = True

    collect(ocp.get("/OCGs"), listed)
    default = ocp.get("/D")
    if default is not None and not _is_dict(default):
        return False
    if _is_dict(default):
        if "/BaseState" in default:
            base_state = str(default.get("/BaseState"))
            if base_state not in ("/ON", "/OFF", "/Unchanged"):
                malformed = True
        collect(default.get("/ON"), on_ids)
        collect(default.get("/OFF"), off_ids)
        apps = default.get("/AS")
        if apps is not None:
            if not isinstance(apps, pikepdf.Array):
                malformed = True
            else:
                for app in list(apps):
                    if not _is_dict(app):
                        malformed = True
                        continue
                    raw = app.get("/OCGs")
                    refs = (
                        [raw] if _is_dict(raw)
                        else list(raw) if isinstance(raw, pikepdf.Array)
                        else []
                    )
                    if not refs:
                        malformed = True
                    event = str(app.get("/Event", ""))
                    raw_cats = app.get("/Category")
                    if isinstance(raw_cats, pikepdf.Array):
                        categories = [str(c) for c in list(raw_cats)]
                    elif raw_cats is not None and str(
                        raw_cats
                    ).startswith("/"):
                        categories = [str(raw_cats)]
                    else:
                        categories = []
                    usage_keys = {
                        "/CreatorInfo", "/Language", "/Export",
                        "/Zoom", "/Print", "/View", "/User",
                        "/PageElement",
                    }
                    unevaluable = (
                        event not in ("/View", "/Print", "/Export")
                        or not categories
                        or any(c not in usage_keys for c in categories)
                    )
                    for ref in refs:
                        if not _is_dict(ref):
                            malformed = True
                            continue
                        if unevaluable or _oc_usage_hidden(ref):
                            as_hidden.add(_obj_key(ref))
                            continue
                        usage = ref.get("/Usage")
                        if _is_dict(usage) and any(
                            c != event and c in usage
                            for c in categories
                        ):
                            as_hidden.add(_obj_key(ref))

    def ocg_state(obj: Any) -> bool | None:
        if not _is_dict(obj):
            return None
        if (
            str(obj.get("/Type", "")) == "/OCMD"
            or "/VE" in obj
            or "/OCGs" in obj
            or "/P" in obj
        ):
            return None
        key = _obj_key(obj)
        if (
            key in off_ids
            or key in as_hidden
            or key in auto_hidden
            or _oc_usage_hidden(obj)
        ):
            return False
        if key in on_ids:
            return True
        if key in listed and not malformed:
            if base_state == "/ON":
                return True
            if base_state == "/OFF":
                return False
        return None

    def eval_ve(expr: Any, depth: int = 0) -> bool | None:
        if depth > 32 or not isinstance(expr, pikepdf.Array):
            return None
        items = list(expr)
        if len(items) < 2:
            return None
        operator = str(items[0])
        if operator not in ("/And", "/Or", "/Not"):
            return None
        if operator == "/Not" and len(items) != 2:
            return None
        values: list[bool] = []
        for operand in items[1:]:
            if isinstance(operand, pikepdf.Array):
                value = eval_ve(operand, depth + 1)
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

    def eval_policy(ocmd: Any) -> bool | None:
        policy = str(ocmd.get("/P", "/AnyOn"))
        if policy not in ("/AnyOn", "/AllOn", "/AnyOff", "/AllOff"):
            return None
        raw = ocmd.get("/OCGs")
        refs = (
            [raw] if _is_dict(raw)
            else list(raw) if isinstance(raw, pikepdf.Array)
            else []
        )
        if not refs:
            return None
        states: list[bool] = []
        for ref in refs:
            state = ocg_state(ref)
            if state is None:
                return None
            states.append(state)
        if policy == "/AnyOn":
            return any(states)
        if policy == "/AllOn":
            return all(states)
        if policy == "/AnyOff":
            return any(not s for s in states)
        return all(not s for s in states)

    if (
        str(oc.get("/Type", "")) == "/OCMD"
        or "/VE" in oc
        or "/OCGs" in oc
        or "/P" in oc
    ):
        results: list[bool | None] = []
        if "/VE" in oc:
            results.append(eval_ve(oc.get("/VE")))
        if "/OCGs" in oc or "/P" in oc:
            results.append(eval_policy(oc))
        return bool(results) and all(r is True for r in results)
    return ocg_state(oc) is True


def _annot_flags(annot: Any) -> int | None:
    """Annotation /F flags; None when present but malformed."""
    if "/F" not in annot:
        return 0
    flags = annot.get("/F")
    if isinstance(flags, bool) or not isinstance(flags, int):
        return None
    return int(flags)


def _annot_hidden(
    pdf: Any,
    annot: Any,
    auto_hidden: Any = frozenset(),
    auto_unevaluable: bool = False,
) -> bool:
    """Hidden for flatten: /F bits, malformed /F, or /OC layer.

    /F bits: 1 invisible, 2 hidden, 32 no-view (256
    toggle-no-view only inverts no-view on mouse-over, so a
    no-view annotation is hidden in its normal state either
    way). A malformed /F fails closed as hidden instead of
    open as visible. An
    /OC optional-content entry that is not proven visible
    (OFF layer, auto-action-hidden, membership dict,
    unevaluable) is hidden: burning it into page content
    would expose it.
    """
    flags = _annot_flags(annot)
    if flags is None:
        return True
    if flags & (1 | 2 | 32):
        return True
    if "/OC" in annot and not _oc_visible(
        pdf, annot.get("/OC"), auto_hidden, auto_unevaluable
    ):
        return True
    return False


def _numbers(value: Any, count: int) -> list[float] | None:
    import pikepdf

    if not isinstance(value, pikepdf.Array) or len(value) != count:
        return None
    out: list[float] = []
    for item in list(value):
        if isinstance(item, bool) or not isinstance(item, (int, float)):
            return None
        number = float(item)
        if not math.isfinite(number):
            return None
        out.append(number)
    return out


def _burn_annotation(
    pdf: Any,
    page: Any,
    annot: Any,
    auto_hidden: Any = frozenset(),
    auto_unevaluable: bool = False,
) -> str:
    """Burn one visible annotation; "flattened"|"hidden"|"skipped".

    An appearance stream is placed by fitting its /Matrix-
    transformed /BBox into /Rect (the Do operator applies
    /Matrix itself, so the cm carries only the fit -- scaling
    from the raw BBox would double-apply the matrix). An
    /AP /N subdictionary is an appearance-state dict: the
    /AS-selected state is used, and without a usable /AS the
    annotation is skipped and kept, never drawn as a dict.
    The XObject resource name never overwrites an existing
    page resource. Annotations without any /AP get a
    synthesized appearance (bordered box + contents text);
    an /AP with no usable /N is skipped and kept.
    """
    import pikepdf

    rect = _numbers(annot.get("/Rect"), 4)
    if rect is None:
        return "skipped"
    x0, x1 = min(rect[0], rect[2]), max(rect[0], rect[2])
    y0, y1 = min(rect[1], rect[3]), max(rect[1], rect[3])
    if x1 <= x0 or y1 <= y0:
        return "skipped"
    if "/AP" not in annot:
        text = str(annot.get("/Contents", ""))[:200]
        box = page.cropbox
        w = float(box[2]) - float(box[0])
        h = float(box[3]) - float(box[1])
        rx0, ry0 = x0 - float(box[0]), y0 - float(box[1])
        rx1, ry1 = x1 - float(box[0]), y1 - float(box[1])

        def content(cw, ch, rx0=rx0, ry0=ry0, rx1=rx1, ry1=ry1, text=text):
            return (
                f"q 1 0.95 0.6 rg {rx0:.2f} {ry0:.2f} "
                f"{rx1 - rx0:.2f} {ry1 - ry0:.2f} re f "
                f"0 g BT /F1 9 Tf {rx0 + 2:.2f} {ry1 - 11:.2f} Td ".encode()
                + _pdf_string(text)
                + b" Tj ET Q"
            )

        overlay = _overlay_pdf(w, h, content(w, h))
        page.add_overlay(overlay.pages[0])
        return "flattened"
    ap = annot.get("/AP")
    if not _is_dict(ap) or "/N" not in ap:
        return "skipped"
    appearance = ap.get("/N")
    if isinstance(appearance, pikepdf.Stream):
        form = appearance
    elif _is_dict(appearance):
        state = str(annot.get("/AS", ""))
        form = appearance.get(state) if state.startswith("/") else None
        if not isinstance(form, pikepdf.Stream):
            return "skipped"
    else:
        return "skipped"
    if "/OC" in form and not _oc_visible(
        pdf, form.get("/OC"), auto_hidden, auto_unevaluable
    ):
        return "hidden"
    bbox = _numbers(form.get("/BBox"), 4)
    if bbox is None:
        return "skipped"
    matrix = (
        _numbers(form.get("/Matrix"), 6)
        if "/Matrix" in form
        else [1.0, 0.0, 0.0, 1.0, 0.0, 0.0]
    )
    if matrix is None:
        return "skipped"
    a, b, c, d, e, f = matrix
    corners = [
        (a * cx + c * cy + e, b * cx + d * cy + f)
        for cx in (bbox[0], bbox[2])
        for cy in (bbox[1], bbox[3])
    ]
    tx0 = min(p[0] for p in corners)
    tx1 = max(p[0] for p in corners)
    ty0 = min(p[1] for p in corners)
    ty1 = max(p[1] for p in corners)
    if tx1 <= tx0 or ty1 <= ty0:
        return "skipped"
    resources = page.get("/Resources")
    if resources is None:
        # Inheritable page attribute: pikepdf may resolve it
        # through the pages tree even when the page dict has
        # no /Resources of its own.
        try:
            resources = page.Resources
        except Exception:
            resources = None
    if resources is not None and not _is_dict(resources):
        return "skipped"
    # Copy the resource dicts before adding the appearance:
    # /Resources may be inherited from the pages tree or
    # shared with other pages, and mutating it in place could
    # overwrite another page's same-named XObject.
    copied = pikepdf.Dictionary()
    if resources is not None:
        for key in list(resources.keys()):
            copied[key] = resources[key]
    xobjects = copied.get("/XObject")
    if xobjects is not None and not _is_dict(xobjects):
        return "skipped"
    copied_xobjects = pikepdf.Dictionary()
    if xobjects is not None:
        for key in list(xobjects.keys()):
            copied_xobjects[key] = xobjects[key]
    copied.XObject = copied_xobjects
    page.Resources = copied
    xobjects = copied_xobjects
    existing_names = set(xobjects.keys())
    suffix = 0
    while f"/Annot{suffix}" in existing_names:
        suffix += 1
    name = f"/Annot{suffix}"
    xobjects[name] = form
    sx = (x1 - x0) / (tx1 - tx0)
    sy = (y1 - y0) / (ty1 - ty0)
    content = (
        f"q {sx:.6f} 0 0 {sy:.6f} "
        f"{x0 - tx0 * sx:.4f} {y0 - ty0 * sy:.4f} "
        f"cm {name} Do Q\n"
    ).encode()
    existing = b""
    if "/Contents" in page:
        contents = page.Contents
        if isinstance(contents, pikepdf.Stream):
            existing = contents.read_bytes()
        elif isinstance(contents, pikepdf.Array):
            existing = b"\n".join(
                part.read_bytes()
                for part in list(contents)
                if isinstance(part, pikepdf.Stream)
            )
        else:
            return "skipped"
    page.Contents = pdf.make_stream(existing + content)
    return "flattened"


def _flatten_annotations(
    pdf,
) -> tuple[int, int, int, int, int, int, int]:
    """Burn annotations into page content, then remove them.

    Hidden annotations (/F invisible/hidden/no-view, malformed
    /F, or an /OC layer not proven visible) are never burned
    into visible content: they stay as hidden annotations and
    are counted for disclosure. Form widgets are preserved.
    Annotations whose appearance cannot be drawn faithfully
    (state subdictionary without /AS, malformed /Rect, /BBox,
    or /Matrix) are kept unflattened and counted. A malformed
    /Annots (non-array, or non-dict entries) is kept untouched
    and counted, never a crash. Returns (flattened,
    kept_widgets, kept_hidden, no_print_flattened,
    kept_skipped, links_dropped, malformed_kept);
    no_print_flattened counts flattened annotations whose /F
    print bit (value 4) was clear, which page content now
    prints, and links_dropped counts flattened Link
    annotations whose action/destination does not survive --
    both disclosed by the caller.
    """
    import pikepdf

    # Layers an auto-executed /SetOCGState action turns
    # OFF/Toggle (shared sanitize inventory helper): an
    # annotation on such a layer is hidden in the viewer even
    # though the default config lists the layer /ON, so it
    # must not be burned into visible page content.
    auto_hidden, auto_unevaluable = _auto_oc_hidden(pdf)
    flattened = 0
    kept_widgets = 0
    kept_hidden = 0
    no_print_flattened = 0
    kept_skipped = 0
    links_dropped = 0
    malformed_kept = 0
    for page in pdf.pages:
        raw_annots = page.get("/Annots")
        if raw_annots is None:
            continue
        if not isinstance(raw_annots, pikepdf.Array):
            malformed_kept += 1
            continue
        all_annots = list(raw_annots)
        if not all_annots:
            continue
        keep: list[Any] = []
        candidates: list[Any] = []
        for annot in all_annots:
            if not _is_dict(annot):
                keep.append(annot)
                malformed_kept += 1
            elif str(annot.get("/Subtype", "")) == "/Widget":
                keep.append(annot)
                kept_widgets += 1
            elif _annot_hidden(
                pdf, annot, auto_hidden, auto_unevaluable
            ):
                keep.append(annot)
                kept_hidden += 1
            else:
                candidates.append(annot)
        if not candidates:
            continue
        page.flatten_rotation()
        for annot in candidates:
            outcome = _burn_annotation(
                pdf, page, annot, auto_hidden, auto_unevaluable
            )
            if outcome == "flattened":
                flattened += 1
                flags = _annot_flags(annot) or 0
                if not flags & 4:
                    no_print_flattened += 1
                if str(annot.get("/Subtype", "")) == "/Link" and (
                    "/A" in annot or "/PA" in annot or "/Dest" in annot
                ):
                    links_dropped += 1
            elif outcome == "hidden":
                keep.append(annot)
                kept_hidden += 1
            else:
                keep.append(annot)
                kept_skipped += 1
        if keep:
            page.Annots = pikepdf.Array(keep)
        elif "/Annots" in page:
            del page.Annots
    return (
        flattened, kept_widgets, kept_hidden,
        no_print_flattened, kept_skipped, links_dropped,
        malformed_kept,
    )


def _op_attachments(ctx, state, op, sources, passwords):
    from pikepdf.sanitize import Sanitizer

    action = op["action"]
    if action == "strip":
        import pikepdf

        removed = 0
        af_removed = 0
        shell_removed = 0
        shells_removed = 0
        total_removed = 0
        for pdf in state.docs:
            # Distinct filespec objects, nested name tree and
            # FileAttachment shells included: a filespec shared
            # by several names, /AF arrays, or a shell /FS
            # counts once (the sanitize embedded_files
            # quantity), and entries already counted as
            # attachments are not counted again as also-removed.
            name_tree_keys, af_keys, shell_keys = _filespec_keys(pdf)
            removed += len(name_tree_keys)
            af_removed += len(af_keys - name_tree_keys)
            shell_removed += len(
                shell_keys - name_tree_keys - af_keys
            )
            total_removed += len(
                name_tree_keys | af_keys | shell_keys
            )
            # /AF may hang off a page or annotation, not just the
            # catalog; delete it wherever it appears.
            af_holders = [obj for obj in _walk_dicts(pdf) if "/AF" in obj]
            Sanitizer().remove_attachments().apply(pdf)
            names = pdf.Root.get("/Names")
            if _is_dict(names) and "/EmbeddedFiles" in names:
                del names.EmbeddedFiles
            for holder in af_holders:
                if "/AF" in holder:
                    del holder.AF
            # FileAttachment shells: the Sanitizer strips /FS
            # but leaves the shell annotation (and the embedded
            # stream as an orphan). Remove the shells so a
            # shell-only attachment is actually stripped, and
            # purge orphans so no embedded bytes survive.
            for page in pdf.pages:
                raw_annots = page.get("/Annots")
                if not isinstance(raw_annots, pikepdf.Array):
                    continue
                annots = list(raw_annots)
                kept = [
                    annot for annot in annots
                    if not (
                        _is_dict(annot)
                        and str(annot.get("/Subtype", ""))
                        == "/FileAttachment"
                    )
                ]
                shells_removed += len(annots) - len(kept)
                if len(kept) == len(annots):
                    continue
                if kept:
                    page.Annots = pikepdf.Array(kept)
                elif "/Annots" in page:
                    del page.Annots
            pdf.remove_unreferenced_resources()
        note = (
            f"attachments stripped: {removed} attachments, "
            f"{af_removed} associated-file entries also removed"
        )
        if shell_removed:
            note += (
                f"; {shell_removed} FileAttachment shell "
                "attachments also removed"
            )
        if shells_removed:
            note += (
                f"; {shells_removed} FileAttachment annotation "
                "shells removed"
            )
        return total_removed, note
    if action == "add":
        data = _resolve_artifact(ctx, op["attachment_artifact_id"])
        name = op["name"]
        for pdf in state.docs:
            pdf.attachments[name] = data
        return len(state.docs), f"attachment added ({len(data)} bytes)"
    _fail("validation_failed", f"unknown attachments action {action!r}")


def _op_bookmarks(ctx, state, op, sources, passwords):
    action = op["action"]
    total = 0
    dropped = 0
    for pdf in state.docs:
        if action == "clear":
            _set_outline(pdf, [])
            if "/Outlines" in pdf.Root:
                del pdf.Root.Outlines
        elif action in ("set", "append"):
            entries = []
            if action == "append":
                entries, src_dropped = _outline_entries_detailed(pdf)
                dropped += src_dropped
            for item in op.get("items") or []:
                entries.append(
                    (item["title"], int(item["page"]) - 1, int(item.get("level", 0)))
                )
            _set_outline(pdf, entries)
            total += len(entries)
        else:
            _fail("validation_failed", f"unknown bookmarks action {action!r}")
    note = f"bookmarks {action}"
    if dropped:
        note += (
            f"; {dropped} existing bookmarks with non-page "
            "destinations dropped (not retargeted)"
        )
    return total, note


_LABEL_STYLES = {
    "decimal": "/D",
    "roman_upper": "/R",
    "roman_lower": "/r",
    "alpha_upper": "/A",
    "alpha_lower": "/a",
    "none": None,
}


def _op_labels(ctx, state, op, sources, passwords):
    import pikepdf

    for pdf in state.docs:
        nums: list[Any] = []
        seen: set[int] = set()
        for r in sorted(op["ranges"], key=lambda r: int(r["start_page"])):
            start = int(r["start_page"]) - 1
            if not (0 <= start < len(pdf.pages)):
                _fail("validation_failed", "label start_page out of range")
            if start in seen:
                _fail("validation_failed", "duplicate label start_page")
            seen.add(start)
            entry = pikepdf.Dictionary()
            style = _LABEL_STYLES[r["style"]]
            if style:
                entry.S = pikepdf.Name(style)
            if r.get("prefix"):
                entry.P = pikepdf.String(r["prefix"])
            if style:
                entry.St = int(r.get("start_number", 1))
            nums.extend([start, entry])
        pdf.Root.PageLabels = pikepdf.Dictionary(Nums=pikepdf.Array(nums))
    return len(op["ranges"]), "page labels set"


def _op_metadata(ctx, state, op, sources, passwords):
    import pikepdf

    field_map = {
        "title": "/Title",
        "author": "/Author",
        "subject": "/Subject",
        "keywords": "/Keywords",
        "creator": "/Creator",
        "producer": "/Producer",
    }
    xmp_map = {
        "title": "dc:title",
        "author": "dc:creator",
        "subject": "dc:description",
        "keywords": "pdf:Keywords",
        "creator": "xmp:CreatorTool",
    }
    for pdf in state.docs:
        for field in op.get("clear") or []:
            if field == "xmp":
                if "/Metadata" in pdf.Root:
                    del pdf.Root.Metadata
                continue
            key = field_map[field]
            if "/Info" in pdf.trailer and key in pdf.docinfo:
                del pdf.docinfo[key]
            if field in xmp_map and "/Metadata" in pdf.Root:
                with pdf.open_metadata(set_pikepdf_as_editor=False) as meta:
                    meta.pop(xmp_map[field], None)
        for field, value in (op.get("set") or {}).items():
            pdf.docinfo[field_map[field]] = value
            if field in xmp_map:
                with pdf.open_metadata(set_pikepdf_as_editor=False) as meta:
                    if field == "author":
                        meta[xmp_map[field]] = [value]
                    else:
                        meta[xmp_map[field]] = value
        # Clearing the last docinfo field must not leave an empty
        # trailer /Info behind.
        if "/Info" in pdf.trailer and not list(pdf.docinfo.keys()):
            del pdf.trailer.Info
    return len(state.docs), "metadata edited (docinfo + XMP kept in sync)"


def _recompress_images(
    pdf: Any, target_dpi: int | None, quality: int
) -> tuple[int, int, int]:
    """Balanced/compact only: downscale/re-encode image XObjects.

    Lossy and opt-in via profile; failures per image are skipped,
    never fatal, and counted in the op note by the caller. Images
    carrying transparency (/SMask soft mask or /Mask) are skipped
    untouched: JPEG re-encoding cannot represent the mask, and
    deleting it would silently destroy transparency. Images
    carrying a /Decode array are likewise skipped untouched:
    PIL applies /Decode when decoding, so writing the decoded
    pixels back while retaining /Decode would apply the mapping
    a second time and corrupt (e.g. double-invert) the image.
    Returns (recompressed, skipped_transparent, skipped_decode).
    """
    try:
        from PIL import Image
    except Exception:
        return 0, 0, 0
    done = 0
    skipped_transparent = 0
    skipped_decode = 0
    seen: set[tuple[int, int]] = set()
    for page in pdf.pages:
        page_w, _ = _visible_size(page)
        for _name, image in page.get_images().items():
            if image.objgen in seen:
                continue
            seen.add(image.objgen)
            if "/SMask" in image or "/Mask" in image:
                skipped_transparent += 1
                continue
            if "/Decode" in image:
                skipped_decode += 1
                continue
            try:
                pil = pikepdf_image(image).as_pil_image()
                if pil.mode not in ("RGB", "L"):
                    pil = pil.convert("RGB")
                if target_dpi:
                    # Approximate displayed width as the page width;
                    # images narrower than the page keep more pixels
                    # than strictly needed, never fewer.
                    max_px = int(page_w / 72.0 * target_dpi)
                    if pil.width > max_px > 0:
                        ratio = max_px / pil.width
                        pil = pil.resize(
                            (max_px, max(1, int(pil.height * ratio))),
                            Image.LANCZOS,
                        )
                buf = io.BytesIO()
                pil.save(buf, format="JPEG", quality=quality)
                data = buf.getvalue()
                if len(data) >= len(image.read_raw_bytes()):
                    continue
                image.write(
                    data,
                    filter=pikepdf_name("DCTDecode"),
                    decode_parms=None,
                )
                image.Width = pil.width
                image.Height = pil.height
                image.ColorSpace = pikepdf_name(
                    "DeviceRGB" if pil.mode == "RGB" else "DeviceGray"
                )
                image.BitsPerComponent = 8
                done += 1
            except Exception:
                continue
    return done, skipped_transparent, skipped_decode


def pikepdf_image(stream):
    import pikepdf

    return pikepdf.PdfImage(stream)


def pikepdf_name(name: str):
    import pikepdf

    return pikepdf.Name("/" + name)


def _op_optimize(ctx, state, op, sources, passwords):
    profile = op.get("profile", "lossless")
    recompressed = 0
    skipped_transparent = 0
    skipped_decode = 0
    for pdf in state.docs:
        pdf.remove_unreferenced_resources()
        if profile in ("balanced", "compact"):
            done, skipped, decode_skipped = _recompress_images(
                pdf,
                op.get("target_dpi") or (150 if profile == "balanced" else 110),
                int(op.get("jpeg_quality") or (80 if profile == "balanced" else 65)),
            )
            recompressed += done
            skipped_transparent += skipped
            skipped_decode += decode_skipped
    state.save_kwargs.update(
        compress_streams=True,
        recompress_flate=bool(op.get("recompress_streams", True)),
        object_stream_mode=_object_stream_mode("generate"),
    )
    if profile == "lossless":
        return state.page_count, "lossless optimize (streams + object streams, no image recompression)"
    note = f"{profile} optimize; {recompressed} images recompressed"
    if skipped_transparent:
        note += (
            f"; {skipped_transparent} transparent (SMask/Mask) images "
            "skipped to preserve transparency"
        )
    if skipped_decode:
        note += (
            f"; {skipped_decode} /Decode images skipped untouched "
            "(recompressing would double-apply /Decode)"
        )
    return state.page_count, note


def _object_stream_mode(name: str):
    import pikepdf

    return getattr(pikepdf.ObjectStreamMode, name)


def _op_check_repair(ctx, state, op, sources, passwords):
    repair = op.get("repair", True)
    strict = op.get("strict", False)
    notes = []
    for pdf in state.docs:
        if repair:
            pdf.fix_dangling_references()
            pdf.remove_unreferenced_resources()
        if pdf.is_encrypted:
            # Never write a decrypted copy to disk for qpdf.
            notes.append("qpdf skipped for encrypted document")
            continue
        buf = io.BytesIO()
        pdf.save(buf)
        rc = _qpdf_check(ctx, buf.getvalue())
        if rc is None:
            notes.append("qpdf unavailable; pikepdf rewrite only")
        elif rc == 0:
            notes.append("qpdf --check clean")
        elif rc == 3:
            notes.append("qpdf --check warnings")
            if strict:
                _fail("validation_failed", "qpdf --check reported warnings (strict)")
        else:
            _fail("validation_failed", "qpdf --check reported errors")
    return state.page_count, _fit_note("; ".join(sorted(set(notes))))


def _op_convert(ctx, state, op, sources, passwords):
    target = op["target"]
    if target == "pdf":
        state.save_kwargs.update(compress_streams=True)
        note = "rewritten as normalized PDF"
        if state.preserve_encryption:
            note += "; encryption preserved"
        return state.page_count, note
    if target == "pdfa-2b":
        if state.encryption or state.preserve_encryption:
            _fail(
                "validation_failed",
                "PDF/A output cannot be encrypted; add an explicit "
                "decrypt op before convert",
            )
        state.pdfa = True
        return state.page_count, "PDF/A-2b via pikepdf.pdfa (validated on save)"
    if target in ("images_png", "images_jpeg"):
        dpi = int(op.get("dpi", 150))
        if not (72 <= dpi <= 300):
            _fail("validation_failed", "dpi out of range")
        # Resource caps are checked from page geometry before any
        # rendering: produced files, per-page pixels, total pixels.
        total_pages = sum(len(pdf.pages) for pdf in state.docs)
        if total_pages > _MAX_PRODUCED_FILES:
            _fail("resource_limit", "render exceeds produced-file cap")
        total_pixels = 0
        for pdf in state.docs:
            for page in pdf.pages:
                w, h = _visible_size(page)
                pixels = int(w * dpi / 72.0) * int(h * dpi / 72.0)
                if pixels > _MAX_RENDER_PIXELS_PAGE:
                    _fail("resource_limit", "render page exceeds pixel cap")
                total_pixels += pixels
        if total_pixels > _MAX_RENDER_PIXELS_TOTAL:
            _fail("resource_limit", "render exceeds total pixel cap")
        try:
            import pypdfium2 as pdfium
        except Exception:
            _fail("missing_dependency", "pypdfium2 is not available")
        images: list[tuple[bytes, str]] = []
        for pdf in state.docs:
            buf = io.BytesIO()
            # Render from a decrypted in-memory copy; the images
            # themselves cannot carry PDF encryption (disclosed).
            pdf.save(buf, encryption=False)
            doc = pdfium.PdfDocument(buf.getvalue())
            try:
                for page in doc:
                    bitmap = page.render(scale=dpi / 72.0)
                    pil = bitmap.to_pil()
                    out = io.BytesIO()
                    if target == "images_png":
                        pil.save(out, format="PNG")
                        images.append((out.getvalue(), "image/png"))
                    else:
                        pil.convert("RGB").save(out, format="JPEG", quality=90)
                        images.append((out.getvalue(), "image/jpeg"))
            finally:
                doc.close()
        state.images = images
        note = f"rendered {len(images)} pages at {dpi} dpi"
        if state.source_encrypted and not state.explicit_encryption_op:
            note += "; rendered images are not encrypted"
        if any(_form_info(pdf)[0] for pdf in state.docs):
            note += "; form fields are rendered as appearance only, not carried"
        return len(images), note
    _fail("validation_failed", f"unknown convert target {target!r}")


_XFA_ALLOWED_OPS = {
    "encrypt", "decrypt", "linearize", "check_repair", "edit_metadata",
    "bookmarks", "labels", "attachments", "optimize",
}
_ACROFORM_DROP_OPS = {"merge", "split", "resize", "n_up", "booklet"}


def _form_gate(state: Any, op: dict[str, Any]) -> None:
    """Fail closed where an op would silently drop/destroy a form."""
    name = op.get("op")
    if name == "merge":
        # Only sources the merge actually uses can lose a form; an
        # unused form/XFA source must not block merging the rest.
        # Invalid indices are left for _op_merge to reject as
        # validation_failed, so the gate never crashes on them.
        indices = op.get("source_indices")
        if indices is None:
            infos = state.source_form
        elif isinstance(indices, (list, tuple)):
            seen: set[int] = set()
            infos = []
            for idx in indices:
                if (
                    isinstance(idx, int)
                    and not isinstance(idx, bool)
                    and 0 <= idx < len(state.source_form)
                    and idx not in seen
                ):
                    seen.add(idx)
                    infos.append(state.source_form[idx])
        else:
            infos = []
    else:
        infos = [_form_info(pdf) for pdf in state.docs]
    fields = sum(f for f, _ in infos)
    has_xfa = any(x for _, x in infos)
    if has_xfa:
        allowed = name in _XFA_ALLOWED_OPS or (
            name == "convert" and op.get("target") == "pdf"
        )
        if not allowed:
            _fail(
                "xfa_form",
                f"document contains XFA; op {name!r} would destroy or "
                "misrender the XFA form and is refused",
                hint="use an in-place op or flatten the XFA form first",
            )
        return
    if fields and name in _ACROFORM_DROP_OPS:
        _fail(
            "validation_failed",
            f"document has {fields} AcroForm fields; op {name!r} would "
            "silently drop the form and is refused",
            hint="strip/flatten the form first (document_sanitize acroform)",
        )


_SANITIZE_MODULE: Any = None


def _sanitize_module() -> Any:
    """Sanitize module, loaded as a sibling file.

    The supervisor loads each op module standalone by path, so
    a package import of the sibling is not guaranteed; loading
    ``sanitize.py`` next to this file works in both layouts.
    Reusing its inventory keeps the hidden-layer quantity
    identical to sanitize ``hidden_layers`` by construction.
    """
    global _SANITIZE_MODULE
    if _SANITIZE_MODULE is None:
        module = None
        try:
            import importlib.util

            sibling = Path(__file__).with_name("sanitize.py")
            spec = importlib.util.spec_from_file_location(
                "worker_op_sanitize_sibling", sibling
            )
            if spec is not None and spec.loader is not None:
                module = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(module)
        except Exception:
            module = None
        if module is None:
            try:
                from worker.ops import sanitize as module  # type: ignore
            except Exception:
                import sanitize as module  # type: ignore
        _SANITIZE_MODULE = module
    return _SANITIZE_MODULE


def _call_sanitize(fn: Any, pdf: Any) -> Any:
    try:
        return fn(_sanitize_module(), pdf)
    except Exception as exc:
        # Re-raise structured fails (resource_limit) in this
        # module's error type; anything else propagates.
        code = getattr(exc, "error_code", None)
        if code is not None:
            _fail(code, str(getattr(exc, "message", exc)),
                  hint=getattr(exc, "hint", None))
        raise


def _sanitize_inventory(pdf: Any) -> tuple[dict[str, int], dict[str, int]]:
    """Sanitize module's inventory (shared hidden quantity)."""
    return _call_sanitize(lambda module, p: module._inventory(p), pdf)


def _auto_oc_hidden(pdf: Any) -> tuple[set[Any], bool]:
    """(hidden layer keys, unevaluable) from auto actions.

    The sanitize inventory's /SetOCGState evaluation, shared
    so flatten keeps an auto-action-hidden annotation hidden
    under exactly the quantity the rebuild gate refuses.
    Auto-executed JavaScript folds into unevaluable: it is
    only consulted for an annotation/form carrying /OC, and
    arbitrary JS coexisting with optional content cannot be
    proven to leave that layer visible.
    """
    hidden, unevaluable, auto_js = _call_sanitize(
        lambda module, p: module._auto_action_oc_hidden(p), pdf
    )
    return (
        {_obj_key(obj) for obj in hidden},
        bool(unevaluable) or bool(auto_js),
    )


def _oc_gate(state: Any, op: dict[str, Any]) -> None:
    """Refuse rebuild ops that would expose hidden layers.

    Merge/split/resize/n-up/booklet build a fresh document
    without /OCProperties: content and annotations hidden by
    an OFF layer, a membership dict not proven visible, or an
    auto-executed /SetOCGState action (catalog /OpenAction,
    /AA, or document-level /Names/JavaScript name tree, /Next
    chains) turning a default-/ON layer OFF/Toggle, or
    auto-executed JavaScript (name-tree scripts execute on
    open; a malformed tree fails closed) coexisting with
    optional content -- the copied annotation's /OC would
    dangle and the
    content would become visible in the output, and
    disclosing "OC properties not carried" does not disclose
    that. The same hidden/unevaluable quantity sanitize
    refuses for ``hidden_layers`` is refused here;
    visible-only layers (an /ON-only auto action included)
    pass and are disclosed as not carried. For merge,
    state.docs holds only the sources the merge uses.
    """
    name = op.get("op")
    if name not in _ACROFORM_DROP_OPS:
        return
    hidden = 0
    for pdf in state.docs:
        _counts, extra = _sanitize_inventory(pdf)
        hidden += extra.get("hidden_off_layers", 0)
    if hidden:
        _fail(
            "validation_failed",
            f"document has {hidden} hidden optional-content "
            "layers or membership dicts (OFF, print/export-"
            "hidden, hidden by an auto-executed /SetOCGState "
            "action or auto-executed JavaScript coexisting with "
            "optional content, or a visibility expression/policy "
            "that is not visible or cannot be evaluated); "
            f"op {name!r} "
            "rebuilds the document without /OCProperties and "
            "would make hidden content visible, and is refused",
            hint="use document_redact or rasterize-rebuild for hidden content",
        )


def _apply_op(ctx, state, op, sources, passwords, index, total_ops):
    name = op.get("op")
    # Inline passwords are forbidden even if schema validation was
    # bypassed upstream; only *_ref keys may appear.
    for key in op:
        if "password" in key and not key.endswith("_ref"):
            _fail("validation_failed", "inline passwords are forbidden; use password_ref")
    if state.images is not None:
        _fail("validation_failed", "no ops may follow convert to images")
    _form_gate(state, op)
    _oc_gate(state, op)
    if name == "merge":
        if index != 0:
            _fail("validation_failed", "merge must be the first op")
        return _op_merge(ctx, state, op, sources, passwords)
    if name == "split":
        return _op_split(ctx, state, op, sources, passwords)
    if name == "reorder":
        order = [int(p) - 1 for p in op["order"]]
        if len(order) * len(state.docs) > _MAX_TOTAL_PAGES:
            _fail("resource_limit", "reorder would exceed total page cap")
        for pdf in state.docs:
            if any(not (0 <= i < len(pdf.pages)) for i in order):
                _fail("validation_failed", "reorder page out of range")
            # In place: AcroForm, document-level features and
            # encryption survive; duplicates are supported.
            pages = [pdf.pages[i] for i in order]
            while len(pdf.pages):
                del pdf.pages[0]
            for page in pages:
                pdf.pages.append(page)
        return len(order) * len(state.docs), "pages reordered in place"
    if name == "rotate":
        angle = int(op["angle"])
        return (
            _map_pages(state, op, lambda pdf, page: page.rotate(angle, relative=True)),
            f"rotated {angle} degrees",
        )
    if name == "crop":
        def crop(pdf, page):
            x0, y0, x1, y1 = _check_rect(op["rect"], page)
            page.flatten_rotation()
            box = page.cropbox
            h = float(box[3]) - float(box[1])
            import pikepdf

            page.CropBox = pikepdf.Array(
                [
                    float(box[0]) + x0,
                    float(box[1]) + (h - y1),
                    float(box[0]) + x1,
                    float(box[1]) + (h - y0),
                ]
            )

        return _map_pages(state, op, crop), "crop box set (content outside crop is hidden, not removed)"
    if name == "resize":
        return _op_resize(ctx, state, op, sources, passwords)
    if name == "bookmarks":
        return _op_bookmarks(ctx, state, op, sources, passwords)
    if name == "labels":
        return _op_labels(ctx, state, op, sources, passwords)
    if name == "annotations":
        return _op_annotations(ctx, state, op, sources, passwords)
    if name == "attachments":
        return _op_attachments(ctx, state, op, sources, passwords)
    if name == "watermark":
        return _op_watermark(ctx, state, op, sources, passwords)
    if name == "bates":
        return _op_bates(ctx, state, op, sources, passwords)
    if name == "n_up":
        return _op_n_up(ctx, state, op, sources, passwords)
    if name == "booklet":
        return _op_n_up(ctx, state, op, sources, passwords, booklet=True)
    if name == "encrypt":
        import pikepdf

        user = _secret(ctx, op["password_ref"])
        owner = (
            _secret(ctx, op["owner_password_ref"])
            if op.get("owner_password_ref")
            else user
        )
        if not owner:
            # Owner must be non-empty always, even when the user
            # password is non-empty: an empty owner password grants
            # owner access (full permissions) to anyone who opens
            # the file. An empty user password with a non-empty
            # owner (permissions-only encryption) stays allowed.
            _fail(
                "validation_failed",
                "encrypt requires a non-empty owner password; an "
                "empty owner password would grant owner access to "
                "anyone",
                hint="provide a non-empty owner_password_ref",
            )
        # Safe default: deny every permission the schema does not
        # expose. pikepdf.Permissions defaults modify_other,
        # modify_annotation, and modify_form to True, which would
        # silently grant modification the caller never asked for.
        allow = pikepdf.Permissions(
            print_lowres=bool(op.get("allow_print", True)),
            print_highres=bool(op.get("allow_print", True)),
            extract=bool(op.get("allow_copy", False)),
            accessibility=True,
            modify_annotation=False,
            modify_assembly=False,
            modify_form=False,
            modify_other=False,
        )
        r_value = 6 if op.get("algorithm", "aes256") == "aes256" else 4
        state.encryption = pikepdf.Encryption(
            owner=owner, user=user, R=r_value, allow=allow
        )
        state.preserve_encryption = False
        note = (
            f"encrypt {op.get('algorithm', 'aes256')} (R={r_value}, "
            f"allow_print={bool(op.get('allow_print', True))}, "
            f"allow_copy={bool(op.get('allow_copy', False))}, "
            "accessibility=True, modify/annotation/form/assembly=False) "
            "on save"
        )
        if state.source_encrypted:
            note += "; explicit encrypt replaces source encryption"
        return state.page_count, note
    if name == "decrypt":
        # The password was already used to open the source (see run);
        # verify it is the delivered secret, then save unencrypted.
        _secret(ctx, op["password_ref"])
        was = state.source_encrypted or any(
            pdf.is_encrypted for pdf in state.docs
        )
        state.encryption = False
        state.preserve_encryption = False
        return state.page_count, (
            "decrypted on save (explicit decrypt op; encryption and "
            "owner protection removed)"
            if was
            else "source was not encrypted"
        )
    if name == "optimize":
        return _op_optimize(ctx, state, op, sources, passwords)
    if name == "linearize":
        state.save_kwargs["linearize"] = True
        return state.page_count, "linearized on save"
    if name == "convert":
        if index != total_ops - 1:
            _fail("validation_failed", "convert must be the last op")
        return _op_convert(ctx, state, op, sources, passwords)
    if name == "edit_metadata":
        return _op_metadata(ctx, state, op, sources, passwords)
    if name == "check_repair":
        return _op_check_repair(ctx, state, op, sources, passwords)
    _fail("validation_failed", f"unknown transform op {name!r}")


def run(ctx: Any) -> dict[str, Any]:
    args = ctx.args or {}
    for key in args:
        if "password" in key and not key.endswith("_ref"):
            _fail("validation_failed", "inline passwords are forbidden; use password_ref")
    sources_arg = args.get("sources") or []
    ops = args.get("ops") or []
    if not sources_arg or not ops:
        _fail("validation_failed", "sources and ops are required")
    if len(ops) > 32:
        _fail("validation_failed", "too many ops")
    dry_run = bool(args.get("dry_run", False))

    # Password sequencing (fail closed on ambiguity):
    # - at most one decrypt and at most one encrypt op;
    # - decrypt must precede encrypt (encrypt-then-decrypt would
    #   make the decrypt password_ref ambiguous: source or new?);
    # - a top-level password_ref and a decrypt password_ref must
    #   agree, otherwise which password opens the source is unclear.
    # The opening password is the decrypt op's password_ref, else
    # the top-level password_ref. An encrypt op's password_ref is
    # never an opening password. Secrets come only from ctx.secrets.
    decrypt_ops = [
        op for op in ops if isinstance(op, dict) and op.get("op") == "decrypt"
    ]
    encrypt_ops = [
        op for op in ops if isinstance(op, dict) and op.get("op") == "encrypt"
    ]
    if len(decrypt_ops) > 1 or len(encrypt_ops) > 1:
        _fail(
            "validation_failed",
            "at most one decrypt and one encrypt op are allowed",
        )
    if decrypt_ops and encrypt_ops:
        names = [op.get("op") for op in ops if isinstance(op, dict)]
        if names.index("encrypt") < names.index("decrypt"):
            _fail(
                "validation_failed",
                "decrypt must precede encrypt; encrypt-then-decrypt "
                "password sequencing is ambiguous",
            )
    opening_ref = args.get("password_ref")
    if opening_ref is not None and (
        not isinstance(opening_ref, str) or not opening_ref
    ):
        _fail("validation_failed", "password_ref must be a non-empty string")
    if decrypt_ops:
        decrypt_ref = decrypt_ops[0].get("password_ref")
        if opening_ref is not None and decrypt_ref != opening_ref:
            _fail(
                "validation_failed",
                "top-level password_ref and decrypt password_ref differ; "
                "opening password is ambiguous",
            )
        opening_ref = decrypt_ref
    opening_password = (
        _secret(ctx, opening_ref) if opening_ref is not None else None
    )
    if len(sources_arg) > 100:
        _fail("resource_limit", "too many sources")

    source_bytes = [_resolve_artifact(ctx, s) for s in sources_arg]
    passwords = [(opening_password, opening_ref is not None)] * len(source_bytes)

    # Open only the sources the pipeline actually uses, up
    # front, so signed/DocMDP and encryption checks fail
    # closed before any op runs. A merge only rewrites the
    # sources it uses, so an unused signed, form-bearing, or
    # encrypted source must not block merging the rest (the
    # form gate likewise considers only used sources);
    # _op_merge re-checks the used sources itself. Merge
    # indices are validated before anything is opened, so an
    # invalid merge reports validation_failed instead of a
    # password error from a source it would never use.
    used: set[int] | None = None
    merge_indices: list[int] | None = None
    if isinstance(ops[0], dict) and ops[0].get("op") == "merge":
        indices = ops[0].get("source_indices")
        if indices is None:
            merge_indices = list(range(len(source_bytes)))
        elif isinstance(indices, (list, tuple)):
            merge_indices = list(indices)
        else:
            _fail("validation_failed", "merge source_index out of range")
        if len(merge_indices) < 2:
            _fail("validation_failed", "merge requires at least two sources")
        if any(
            not isinstance(idx, int)
            or isinstance(idx, bool)
            or not (0 <= idx < len(source_bytes))
            for idx in merge_indices
        ):
            _fail("validation_failed", "merge source_index out of range")
        used = set(merge_indices)
    docs_by_index: dict[int, Any] = {}
    for i, data in enumerate(source_bytes):
        if used is not None and i not in used:
            continue
        docs_by_index[i] = _open_pdf(
            data,
            opening_password,
            supplied=opening_ref is not None,
        )
    docs = [docs_by_index[i] for i in sorted(docs_by_index)]
    if merge_indices is not None:
        page_count_before = sum(
            len(docs_by_index[idx].pages) for idx in merge_indices
        )
        bytes_before = sum(len(source_bytes[idx]) for idx in merge_indices)
    else:
        page_count_before = sum(len(d.pages) for d in docs)
        bytes_before = sum(len(b) for b in source_bytes)
    if page_count_before > _MAX_TOTAL_PAGES and not (
        isinstance(ops[0], dict) and ops[0].get("op") == "merge"
    ):
        _fail("resource_limit", "sources exceed total page cap")
    if len(source_bytes) > 1 and not (
        isinstance(ops[0], dict) and ops[0].get("op") == "merge"
    ):
        _fail(
            "validation_failed",
            "multiple sources require merge as the first op",
        )
    state = _State(docs)
    state.opening_password = opening_password
    state.explicit_encryption_op = bool(decrypt_ops or encrypt_ops)
    state.source_encrypted = any(d.is_encrypted for d in docs)
    state.source_form = [
        _form_info(docs_by_index[i]) if i in docs_by_index else (0, False)
        for i in range(len(source_bytes))
    ]
    state.keep_alive.extend(docs)
    # Preserve source encryption exactly by default (any encrypted
    # source, empty user password included): final save uses
    # encryption=True and rebuilt documents are seeded from an
    # encrypted copy, so passwords/permissions/R never change and
    # a user-only password never grants or resets the owner.
    state.preserve_encryption = (
        state.source_encrypted and not state.explicit_encryption_op
    )

    op_report: list[dict[str, Any]] = []
    for index, op in enumerate(ops):
        if not isinstance(op, dict) or "op" not in op:
            _fail("validation_failed", "each op must be an object with an op field")
        pages_before_op = state.page_count
        affected, note = _apply_op(
            ctx, state, op, source_bytes, passwords, index, len(ops)
        )
        entry: dict[str, Any] = {
            "index": index,
            "op": str(op["op"])[:64],
            "status": "dry_run" if dry_run else "applied",
            "pages_affected": int(affected),
            "note": _fit_note(
                f"pages {pages_before_op}->{state.page_count}; {note}"
            ),
        }
        op_report.append(entry)
        ctx.progress(index + 1, len(ops), str(op["op"])[:64])

    # Final save (in memory first; dry_run discards the bytes).
    outputs: list[tuple[bytes, str, str]] = []  # data, name, media_type
    if state.images is not None:
        ext = "png" if state.images[0][1] == "image/png" else "jpg"
        for i, (data, media) in enumerate(state.images, 1):
            outputs.append((data, f"page-{i:04d}.{ext}", media))
    else:
        for i, pdf in enumerate(state.docs, 1):
            buf = io.BytesIO()
            kwargs = dict(state.save_kwargs)
            if state.encryption is not None:
                kwargs["encryption"] = state.encryption
            elif state.preserve_encryption:
                if not pdf.is_encrypted:
                    # Fail closed rather than silently dropping the
                    # source encryption on a rebuilt document.
                    _fail(
                        "validation_failed",
                        "encryption could not be preserved for a "
                        "rebuilt document",
                        hint="add explicit encrypt or decrypt op",
                    )
                kwargs["encryption"] = True
            try:
                if state.pdfa:
                    import pikepdf.pdfa as pdfa

                    pdfa.save(pdf, buf, "2b", **kwargs)
                else:
                    pdf.save(buf, **kwargs)
            except Exception as exc:
                _fail(
                    "validation_failed",
                    f"output could not be written ({type(exc).__name__})",
                )
            data = buf.getvalue()
            if not state.encryption and not state.preserve_encryption:
                rc = _qpdf_check(ctx, data)
                if rc is not None and rc not in (0, 3):
                    _fail("validation_failed", "qpdf --check rejected the output")
            name = "output.pdf" if len(state.docs) == 1 else f"output-{i:03d}.pdf"
            outputs.append((data, name, "application/pdf"))

    if state.preserve_encryption and state.images is None and op_report:
        if "encryption preserved" not in op_report[0]["note"]:
            op_report[0]["note"] = _fit_note(
                op_report[0]["note"]
                + "; encryption preserved"
            )
    bytes_after = sum(len(d) for d, _, _ in outputs)
    data_out: dict[str, Any] = {
        "job_id": _job_id(ctx),
        "state": "completed",
        "dry_run": dry_run,
        "page_count_before": page_count_before,
        "page_count_after": state.page_count,
        "bytes_before": bytes_before,
        "bytes_after": bytes_after,
        "op_report": op_report,
    }
    if dry_run:
        return {"data": data_out}
    produced = [
        _produced(ctx, name, data, media) for data, name, media in outputs
    ]
    data_out["output_artifact_id"] = "sha256:" + produced[0]["sha256"]
    return {"data": data_out, "produced_files": produced}
