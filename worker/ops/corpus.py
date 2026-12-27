"""corpus_ingest op + corpus-scope document_search (U3.4, M-10).

Ingests exclusively Go-owned principal artifacts: ``sources`` arrive
as artifact ids already normalized/ACL-checked by the Go host
(``allowed_roots`` paths are openat2-validated and ingested into the
docstore before dispatch); this op never reads host paths and there
is no container ``corpus_ro_roots`` bypass. The index is the calling
principal's own ``cache/corpus_<p_hash>.sqlite`` (see
``worker/engines/fts_index.py``); a missing/malformed principal hash
fails closed instead of using a shared corpus.

Only visible text is indexed. Hidden channels (invisible/white/
off-cropbox/OCG text, annotations, attachments, form values,
bookmarks, metadata, EXIF) are recorded as findings on the document
and reported by corpus search, but their text never enters the
index, so it cannot surface through an excerpt under either
``hidden_text_policy``. ``include_flagged`` therefore changes only
the findings' ``stripped`` flag, not what matches; that is deliberate
and stricter than document-scope search.

Coverage is exact: indexed/discovered pages summed over the whole
corpus, with per-document skip reasons (encrypted, unsupported,
scanned-without-OCR, corrupt, budget, duplicate, size limit).
``skipped_count`` is defined as the sum of ``unindexed_reasons``
(the Go/Python CompletedOutput coherence rule): a partially indexed
document counts in both ``indexed_count`` and ``skipped_count``, and
an error document counts in both ``error_count`` and
``skipped_count``. A document dropped by an index cap is recorded
``size_limit`` with its discovered pages so coverage keeps it in
the denominator; recording failures propagate, never swallowed.
Re-ingest re-extracts and refreshes stored content when its content
hash changed (identical hash = duplicate, snapshot stable), but
never downgrades a document to fewer indexed pages than it already
has (e.g. an OCR-upgraded document re-ingested without OCR).
``ocr_as_needed`` routes text-less documents through the verified
``document_ocr`` op in a private content-addressed store; if OCR is
unavailable the document is recorded ``scanned_no_ocr``, never
silently counted as indexed.

Cursors are snapshot-bound: ingest continuation and search
pagination both carry the snapshot id + params hash, and any
intervening corpus change fails the next page with ``cursor_stale``.

Purge path: artifact deletion / grant revocation / TTL expiry
is host-side and cannot reach this index, so every ingest AND
every corpus search first reconciles the index: the Go host
supplies the principal's current grant set in the request frame
(``corpus_grants``), and an indexed document outside that set
is purged even when its blob still exists for another
principal; a document whose blob no longer exists is purged
too (text, findings and FTS rows removed, one generation bump
per batch) instead of staying searchable forever. When the host
supplied no grant set the reconcile falls back to blob
existence only, and that fallback is skipped entirely when the
blob tree is absent, so a mis-mounted store can never purge
the whole corpus. A grant set truncated at the frame cap is a
prefix, never purge-by-absence authority and never a blob-only
fallback: search then serves only documents inside the prefix
(filtered in SQL, cursor bound to the prefix), and ingest
fails for a source outside the prefix, whose grant cannot be
proven either way. Ingest likewise fails for a source outside
an untruncated grant set instead of indexing it and relying on
a later purge. A malformed host grant set fails closed. A page
whose
visible text exceeds the per-page index cap is indexed truncated
and the document counts partial (``size_limit``) rather than
claiming exact coverage for text search cannot reach.
Search normalization is NFC + casefold end to end (index, query,
excerpt scan), so ``hit_count`` counts exactly the results the
caller can page through.
Synthetic fixtures only in tests.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import re
import shutil
import sys
import time
import unicodedata
from pathlib import Path
from types import SimpleNamespace
from typing import Any

OP_SPEC = {"tool": "corpus_ingest", "slot": "heavy"}

_HERE = Path(__file__).resolve().parent
for _p in (str(_HERE.parent.parent), str(_HERE.parent)):
    if _p not in sys.path:
        sys.path.insert(0, _p)
try:
    from worker import proto as _proto
except ImportError:  # flat layout
    import proto as _proto  # type: ignore[no-redef]

import __main__ as _main_module

if hasattr(_main_module, "OpError") and hasattr(_main_module, "OpContext"):
    OpError = _main_module.OpError
else:
    try:
        from worker.supervisor import OpError
    except ImportError:
        from supervisor import OpError  # type: ignore[no-redef]


def _load(path: Path, cache_key: str) -> Any:
    cached = sys.modules.get(cache_key)
    if cached is not None and Path(
        getattr(cached, "__file__", "")
    ).resolve() == path.resolve():
        return cached
    spec = importlib.util.spec_from_file_location(cache_key, path)
    if spec is None or spec.loader is None:
        raise OpError("missing_dependency", f"module {path.name} missing")
    module = importlib.util.module_from_spec(spec)
    sys.modules[cache_key] = module
    spec.loader.exec_module(module)
    return module


def _core() -> Any:
    return _load(_HERE / "inspect.py", "u22_read_core")


def _fts() -> Any:
    return _load(_HERE.parent / "engines" / "fts_index.py",
                 "u34_fts_index")


JOB_RE = re.compile(r"\Ajob_[A-Za-z0-9_-]{8,64}\Z")
MAX_SOURCES = 500
MAX_FINDINGS = 256


def _fail(code: str, message: str, hint: str | None = None) -> None:
    raise OpError(code, message, hint=hint)


def _principal(ctx: Any) -> str:
    ph = getattr(ctx, "principal_hash", "") or ""
    if not isinstance(ph, str) or not _fts().PRINCIPAL_RE.match(ph):
        _fail(
            "validation_failed",
            "principal identity is required for corpus access; "
            "refusing to use a shared corpus index",
        )
    return ph


def _job_id(ctx: Any) -> str:
    job_id = Path(ctx.staging_dir).parent.name
    if not JOB_RE.match(job_id):
        _fail("validation_failed", "corpus staging layout is invalid")
    return job_id


def _cursor_payload(
    cursor: Any, *, kind: str, tool: str, args: dict[str, Any],
    snapshot_id: str,
) -> int:
    """Validate a snapshot-bound cursor; return its offset."""
    if not cursor:
        return 0
    params_hash = _proto.compute_cursor_params_hash(args, tool)
    try:
        payload = _proto.decode_cursor(
            cursor, expected_kind=kind,
            expected_params_hash=params_hash,
        )
    except Exception:
        _fail(
            "cursor_stale",
            "cursor is expired or does not match these parameters",
        )
    if payload.get("snapshot_id") != snapshot_id:
        _fail(
            "cursor_stale",
            "corpus changed since this cursor was issued; "
            "restart pagination from the first page",
        )
    offset = payload.get("offset")
    if not isinstance(offset, int) or offset < 0:
        _fail("cursor_stale", "cursor offset is invalid")
    return offset


def _make_cursor(
    *, kind: str, tool: str, args: dict[str, Any],
    snapshot_id: str, offset: int,
) -> str:
    return _proto.encode_cursor({
        "v": 1,
        "kind": kind,
        "snapshot_id": snapshot_id,
        "offset": offset,
        "params_hash": _proto.compute_cursor_params_hash(args, tool),
        "exp": int(time.time()) + 3600,
    })


def _normalized_map(
    text: str,
) -> tuple[str, list[tuple[int, int]]]:
    """NFC+casefold text plus per-character original spans.

    Normalization composes (e + combining acute -> é) and expands
    (ß -> ss), so a normalized index is not an original index. Text
    is normalized cluster by cluster (a starter plus its combining
    marks, with Hangul jamo composition grouped) and every output
    character maps to the original cluster span it came from, so
    excerpt/bbox spans cover the full original grapheme.
    """
    clusters: list[tuple[int, int]] = []
    for index, char in enumerate(text):
        joins = bool(clusters) and (
            unicodedata.combining(char)
            or unicodedata.category(char).startswith("M")
            # Hangul: L jamo + V jamo, then + T jamo, compose
            # under NFC although all three are starters.
            or (
                "\u1160" <= char <= "\u11ff"
                and clusters[-1][1] == index
                and "\u1100" <= text[clusters[-1][0]] <= "\u11ff"
            )
            # Hangul: a precomposed LV syllable (no trailing
            # jamo) + T jamo also composes under NFC, although
            # the LV syllable is not itself a jamo. Without the
            # join, cluster-wise normalization diverges from the
            # whole-text index/query normalization.
            or (
                "\u11a8" <= char <= "\u11c2"
                and clusters[-1] == (index - 1, index)
                and "\uac00" <= text[index - 1] <= "\ud7a3"
                and (ord(text[index - 1]) - 0xAC00) % 28 == 0
            )
        )
        if joins:
            clusters[-1] = (clusters[-1][0], index + 1)
        else:
            clusters.append((index, index + 1))
    parts: list[str] = []
    spans: list[tuple[int, int]] = []
    normalize = _fts().normalize_text
    for start, end in clusters:
        folded = normalize(text[start:end])
        parts.append(folded)
        spans.extend([(start, end)] * len(folded))
    return "".join(parts), spans


def _record_or_raise(index: Any, **kwargs: Any) -> bool:
    """upsert_document, converting storage errors to OpError.

    Coverage records are never swallowed: if a skip/cap record
    cannot be stored, the ingest fails explicitly instead of
    reporting coverage that silently dropped the document.
    """
    try:
        return index.upsert_document(**kwargs)
    except Exception as exc:
        raise _as_op_error(exc) from exc


def _as_op_error(exc: Exception) -> Exception:
    """Index/storage failure -> OpError, busy stays retryable."""
    code = getattr(exc, "error_code", None)
    if isinstance(code, str) and code:
        return OpError(
            code, str(exc),
            retry_after_ms=getattr(exc, "retry_after_ms", None))
    text = str(exc).lower()
    if "locked" in text or "busy" in text:
        return OpError(
            "queue_full",
            "corpus index is busy; retry shortly",
            retry_after_ms=1000)
    return exc


# --- per-document extraction -----------------------------------------


def _page_entry(
    core: Any, doc: Any, page: int, geom: Any, deadline: Any,
    section: str,
) -> tuple[dict[str, Any] | None, str, list[dict[str, Any]], bool]:
    """Visible-text page entry + truncation flag.

    Returns (entry|None, section, findings, text_truncated). The
    index caps stored page text/lines; when a page exceeds those
    caps the stored copy is truncated explicitly here and the
    caller flags the document partial instead of the truncation
    happening silently inside the storage layer.
    """
    fts = _fts()
    findings = doc.page_findings(page, True, deadline)
    lines_out: list[dict[str, Any]] = []
    texts: list[str] = []
    truncated = False
    for line in doc.page_lines(page, deadline):
        visible = line.visible_text
        if not visible:
            continue
        if line.font_size >= 16:
            section = core.mask_pii(visible[:4096], deadline)[:256]
        texts.append(visible)
        if len(visible) > 4096:
            truncated = True
        if len(lines_out) < fts.MAX_LINES_PER_PAGE:
            lines_out.append({
                "text": visible[:4096],
                "bbox": line.bbox(
                    False, geom.width_pt, geom.height_pt),
                "section": section,
            })
        else:
            truncated = True
    if not texts:
        return None, section, findings, truncated
    text = "\n".join(texts)
    if len(text) > fts.MAX_PAGE_TEXT_CHARS:
        truncated = True
        text = text[:fts.MAX_PAGE_TEXT_CHARS]
    bbox = [
        min(item["bbox"][0] for item in lines_out),
        min(item["bbox"][1] for item in lines_out),
        max(item["bbox"][2] for item in lines_out),
        max(item["bbox"][3] for item in lines_out),
    ]
    return {
        "page": page,
        "section": section,
        "bbox": core.clamp_bbox(bbox, geom.width_pt, geom.height_pt),
        "basis": "native",
        "text": text,
        "lines": lines_out,
    }, section, findings, truncated


def _extract_native(
    ctx: Any, source: str, deadline: Any
) -> dict[str, Any]:
    """Open one artifact and extract visible text per page.

    Raises OpError with the frozen code the caller maps to a skip
    reason; never returns hidden text.
    """
    core = _core()
    with core.open_document(ctx, source, {}) as doc:
        doc.require_content_access()
        findings: list[dict[str, Any]] = []
        pages: list[dict[str, Any]] = []
        text_truncated = False
        if doc.kind == "pdf":
            section = ""
            for geom in doc.geometry:
                deadline.check()
                entry, section, page_findings, page_truncated = (
                    _page_entry(
                        core, doc, geom.page, geom, deadline, section)
                )
                findings.extend(page_findings)
                text_truncated = text_truncated or page_truncated
                if entry is not None:
                    pages.append(entry)
            findings.extend(core.channel_findings(
                doc,
                stripped_channels={
                    "annotation", "attachment", "form_value",
                    "bookmark", "metadata",
                },
            ))
            discovered = doc.page_count
        else:  # image: frames are pages, no native text
            discovered = doc.page_count
            findings.extend(core.channel_findings(
                doc, stripped_channels={"exif"}))
        return {
            "media_type": doc.media_type,
            "page_count": doc.page_count,
            "discovered_pages": discovered,
            "pages": pages,
            "findings": findings[:MAX_FINDINGS],
            "kind": doc.kind,
            "text_truncated": text_truncated,
        }


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _place_verified(src: Path, dest: Path, digest: str) -> bool:
    """Place ``src`` at content-addressed ``dest``, identity-checked.

    Store identity guard: an existing entry is reused only when
    it is a regular non-symlink file whose bytes hash to the
    digest in its name; a mismatched/symlinked entry is replaced
    atomically (tmp + rename) from the verified source, never
    trusted. Returns False when the source itself does not hash
    to ``digest``.
    """
    if src.is_symlink() or not src.is_file():
        return False
    if _file_sha256(src) != digest:
        return False
    for parent in (dest.parent.parent, dest.parent):
        if parent.is_symlink():
            return False
        parent.mkdir(parents=True, exist_ok=True)
    if dest.is_file() and not dest.is_symlink() and (
        _file_sha256(dest) == digest
    ):
        return True
    tmp = dest.with_name(dest.name + ".tmp")
    if tmp.is_symlink():
        tmp.unlink()
    shutil.copyfile(src, tmp)
    if _file_sha256(tmp) != digest:
        tmp.unlink(missing_ok=True)
        return False
    tmp.replace(dest)
    return True


def _ocr_pages(
    ctx: Any, source: str, deadline: Any
) -> tuple[list[dict[str, Any]], bool] | None:
    """OCR one artifact; return (text pages, text_truncated).

    The source is copied (hash-verified) into a private store
    under the job tmp dir so the OCR op resolves it exactly
    like a pipeline step; its output PDF is read back through
    the same visible-text extraction, basis ``ocr``. The
    truncation flag rides along: OCR pages over the per-page
    index cap are partial exactly like native pages, and
    dropping the flag claimed exact coverage for text search
    cannot reach.
    """
    core = _core()
    blob = core.resolve_source(ctx, source)
    store = Path(ctx.tmp_dir) / "corpus-ocr" / "store"
    digest = source[len("sha256:"):]
    dest = store / "sha256" / digest[:2] / digest
    if not _place_verified(Path(blob.path), dest, digest):
        return None
    job_id = _job_id(ctx)
    staging = (
        Path(ctx.tmp_dir) / "corpus-ocr" / "steps" / digest[:12]
        / job_id / "staging"
    )
    tmp = staging.parent / "tmp"
    staging.mkdir(parents=True, exist_ok=True)
    tmp.mkdir(parents=True, exist_ok=True)
    ocr = _load(_HERE / "ocr.py", "u24_op_ocr")
    sub_ctx = SimpleNamespace(
        tool="document_ocr",
        args={
            "source": source,
            "languages": ["auto"],
            "engine": "auto",
            "mode": "skip_text",
            "output_type": "pdf",
            "sidecars": [],
            "extract_kv": "none",
        },
        secrets={},
        staging_dir=staging,
        tmp_dir=tmp,
        artifacts_dir=store,
        models_dir=ctx.models_dir,
        cache_dir=ctx.cache_dir,
        deadline_ms=max(1000, int(getattr(ctx, "deadline_ms", 60000))),
        principal_hash=getattr(ctx, "principal_hash", ""),
        progress=lambda done, total, stage: None,
    )
    try:
        result = ocr.run(sub_ctx)
    except Exception:
        return None
    data = result.get("data") or {}
    output_id = data.get("output_artifact_id")
    produced = {
        entry.get("rel_path"): entry
        for entry in result.get("produced_files") or []
        if isinstance(entry, dict)
    }
    if not isinstance(output_id, str) or not produced:
        return None
    # Place the OCR output into the private store under its own id.
    out_digest = output_id[len("sha256:"):] \
        if output_id.startswith("sha256:") else ""
    placed = False
    for rel, entry in produced.items():
        if entry.get("sha256") != out_digest:
            continue
        src = staging / rel
        out_dest = store / "sha256" / out_digest[:2] / out_digest
        if not _place_verified(src, out_dest, out_digest):
            return None
        placed = True
    if not placed:
        return None
    read_ctx = SimpleNamespace(
        artifacts_dir=store,
        secrets={},
        deadline_ms=sub_ctx.deadline_ms,
    )
    extracted = _extract_native(read_ctx, output_id, deadline)
    pages = []
    for entry in extracted["pages"]:
        entry = dict(entry)
        entry["basis"] = "ocr"
        pages.append(entry)
    if not pages:
        return None
    return pages, bool(extracted.get("text_truncated"))


_SKIP_BY_CODE = {
    "password_required": "encrypted",
    "password_wrong": "encrypted",
    "encrypted_pdf": "encrypted",
    "unsupported_format": "unsupported_format",
    "xfa_form": "unsupported_format",
    "resource_limit": "size_limit",
    "path_outside_roots": "unsupported_format",
    "validation_failed": "corrupt",
    "no_document": "corrupt",
    "timeout": "budget_exhausted",
    "budget_exceeded": "budget_exhausted",
}


def _grant_state(
    ctx: Any,
) -> tuple[set[str] | None, bool]:
    """Validated host grant set: (ids, truncated).

    ``ids`` is None only when the host supplied no grant set at
    all (blob-existence fallback; the Go host always supplies
    one for corpus tools). Anything supplied but malformed --
    non-list, duplicate/malformed entries, a non-boolean
    truncated flag, or truncated with no prefix -- fails
    closed instead of degrading to the blob fallback, which
    would serve revoked documents whose blob still exists.
    """
    grants = getattr(ctx, "corpus_grants", None)
    truncated = getattr(ctx, "corpus_grants_truncated", False)
    if not isinstance(truncated, bool):
        _fail(
            "worker_unavailable",
            "corpus grant set is malformed; refusing corpus access",
        )
    if grants is None:
        if truncated:
            _fail(
                "worker_unavailable",
                "corpus grant set is truncated without a prefix; "
                "refusing corpus access",
            )
        return None, False
    if not isinstance(grants, (list, tuple)):
        _fail(
            "worker_unavailable",
            "corpus grant set is malformed; refusing corpus access",
        )
    grant_set: set[str] = set()
    for entry in grants:
        if not isinstance(entry, str) or not re.fullmatch(
            r"sha256:[0-9a-f]{64}", entry
        ) or entry in grant_set:
            _fail(
                "worker_unavailable",
                "corpus grant set is malformed; "
                "refusing corpus access",
            )
        grant_set.add(entry)
    return grant_set, truncated


def _check_ingest_grants(
    grant_set: set[str] | None, truncated: bool,
    sources: list[str],
) -> None:
    """Every ingest source must be grant-proven before indexing.

    Outside an untruncated set the source is not the caller's
    to index (revoked/expired, or a host ACL race): fail the
    ingest instead of indexing it and relying on a later
    purge to un-serve it. Outside a truncated prefix the grant
    cannot be proven either way, so fail resource_limit rather
    than guess. No grant set at all keeps the legacy
    host-ACL-only path.
    """
    if grant_set is None:
        return
    outside = [s for s in sources if s not in grant_set]
    if not outside:
        return
    if truncated:
        _fail(
            "resource_limit",
            "principal grant set exceeds the corpus frame cap "
            "and an ingest source is outside the supplied "
            "prefix; its grant cannot be proven",
        )
    _fail(
        "validation_failed",
        "corpus_ingest source is outside the principal's "
        "current grant set",
    )


def _purge_deleted(ctx: Any, index: Any) -> int:
    """Purge indexed documents the principal may no longer read.

    Grant-aware: when the host supplied the principal's current
    grant set (``ctx.corpus_grants``, untruncated), an indexed
    document outside the set is purged even if its blob still
    exists for another principal -- blob existence is not a
    grant. Independently, a document whose blob is gone (or
    replaced by a symlink, incl. a symlinked shard dir) is
    purged. A truncated prefix is not purge-by-absence
    authority (documents outside it may be granted beyond the
    cap; search filters to the prefix instead), and no grant
    set at all leaves the blob check as the fallback, skipped
    when the blob tree is absent so a mis-mounted artifacts
    dir cannot purge everything. A malformed grant set fails
    closed. The batch purges in one transaction/checkpoint.
    """
    grant_set, truncated = _grant_state(ctx)
    if truncated:
        grant_set = None  # prefix: filter/fail, never purge
    artifacts_dir = Path(ctx.artifacts_dir)
    blob_tree = (artifacts_dir / "sha256").is_dir() and not (
        artifacts_dir / "sha256").is_symlink()
    if grant_set is None and not blob_tree:
        return 0
    doomed = []
    for artifact_id in index.document_ids():
        if grant_set is not None and artifact_id not in grant_set:
            doomed.append(artifact_id)
            continue
        if blob_tree:
            digest = artifact_id[len("sha256:"):]
            shard = artifacts_dir / "sha256" / digest[:2]
            blob = shard / digest
            if (
                shard.is_symlink() or blob.is_symlink()
                or not blob.is_file()
            ):
                doomed.append(artifact_id)
    if not doomed:
        return 0
    try:
        return index.delete_documents(doomed)
    except Exception as exc:
        raise _as_op_error(exc) from exc


def run(ctx: Any) -> dict[str, Any]:
    """corpus_ingest: index sources into the principal's corpus."""
    args = ctx.args or {}
    if not isinstance(args, dict):
        _fail("validation_failed", "corpus_ingest args must be an object")
    unknown = sorted(set(args) - {
        "sources", "ocr_as_needed", "time_budget_ms", "cursor",
        "idempotency_key", "wait_ms", "_ack",
    })
    if unknown:
        _fail(
            "validation_failed",
            f"corpus_ingest does not accept: {', '.join(unknown)}",
        )
    sources = args.get("sources")
    if (
        not isinstance(sources, list)
        or not 1 <= len(sources) <= MAX_SOURCES
        or not all(
            isinstance(s, str)
            and re.fullmatch(r"sha256:[0-9a-f]{64}", s)
            for s in sources
        )
    ):
        _fail(
            "validation_failed",
            "sources must be 1..500 artifact ids; host paths are "
            "normalized by the host before dispatch",
        )
    ocr_as_needed = args.get("ocr_as_needed", False)
    if not isinstance(ocr_as_needed, bool):
        _fail("validation_failed", "ocr_as_needed must be boolean")
    budget_ms = args.get("time_budget_ms", 120000)
    if (
        isinstance(budget_ms, bool)
        or not isinstance(budget_ms, int)
        or not 1000 <= budget_ms <= 1800000
    ):
        _fail(
            "validation_failed",
            "time_budget_ms must be an integer 1000..1800000",
        )
    principal = _principal(ctx)
    # Grant-proven sources only, checked before the index is
    # opened so a refused ingest mutates nothing.
    grant_set, grants_truncated = _grant_state(ctx)
    _check_ingest_grants(grant_set, grants_truncated, sources)
    job_id = _job_id(ctx)
    core = _core()
    fts = _fts()
    deadline = core.Deadline(ctx)
    budget_end = time.monotonic() + budget_ms / 1000.0

    indexed = skipped = errors = 0
    reasons: dict[str, int] = {}
    next_cursor = None

    def add_reason(reason: str, count: int = 1) -> None:
        # Coherence invariant (Go/Python CompletedOutput):
        # skipped_count == sum(unindexed_reasons.values()) on every
        # path -- partial and error documents included. Every
        # reason therefore also counts as skipped; indexed_count
        # and error_count are orthogonal tallies.
        nonlocal skipped
        reasons[reason] = reasons.get(reason, 0) + count
        skipped += count

    try:
        index_ctx = fts.CorpusIndex(Path(ctx.cache_dir), principal)
    except Exception as exc:
        raise _as_op_error(exc) from exc
    with index_ctx as index:
        # Purge deleted artifacts before cursor validation: a
        # purge bumps the generation, so a pre-purge cursor is
        # correctly stale rather than paging a changed corpus.
        _purge_deleted(ctx, index)
        offset = _cursor_payload(
            args.get("cursor"), kind="corpus", tool="corpus_ingest",
            args=args, snapshot_id=index.snapshot_id(),
        )
        if offset > len(sources):
            _fail("cursor_stale", "cursor offset is beyond sources")
        seen: set[str] = set()
        pos = offset
        while pos < len(sources):
            source = sources[pos]
            if time.monotonic() > budget_end:
                remaining = len(sources) - pos
                add_reason("budget_exhausted", remaining)
                next_cursor = _make_cursor(
                    kind="corpus", tool="corpus_ingest", args=args,
                    snapshot_id=index.snapshot_id(), offset=pos,
                )
                break
            pos += 1
            ctx.progress(pos, len(sources), "corpus_ingest")
            if source in seen:
                # Repeated in this batch: counted once in coverage.
                add_reason("duplicate")
                continue
            seen.add(source)
            # An already-indexed document is re-extracted so a
            # changed content hash refreshes the stored pages and
            # findings; an identical hash is a duplicate no-op
            # (snapshot stable). Downgrade guards below keep a
            # re-ingest from ever losing indexed pages.
            existing = index.document(source)
            try:
                extracted = _extract_native(ctx, source, deadline)
            except OpError as exc:
                reason = _SKIP_BY_CODE.get(exc.error_code, "corrupt")
                add_reason(reason)
                if reason in ("corrupt", "unsupported_format"):
                    errors += 1
                if existing is not None and int(
                    existing["indexed_pages"]
                ) > 0:
                    # Never overwrite a good index with an error
                    # record; the failure is counted above and the
                    # stored coverage stays as it was.
                    continue
                # Record the skip so coverage stays honest for
                # unreadable docs. Encrypted PDFs still report a
                # page count via inspect mode; others floor at 1.
                # Neither the inspect nor the record is swallowed:
                # a failure to account for the document fails the
                # ingest instead of inflating coverage.
                page_count = 1
                media_type = "application/octet-stream"
                if reason == "encrypted":
                    with core.open_document(
                        ctx, source, {}, for_inspect=True
                    ) as locked:
                        page_count = max(1, locked.page_count)
                        media_type = locked.media_type
                _record_or_raise(
                    index,
                    artifact_id=source,
                    media_type=media_type,
                    page_count=page_count,
                    discovered_pages=page_count,
                    basis="native", skip_reason=reason,
                    findings=[], pages=[],
                )
                continue
            pages = extracted["pages"]
            discovered = extracted["discovered_pages"]
            basis = "native"
            skip_reason = None
            if len(pages) < discovered:
                if ocr_as_needed:
                    ocr_result = _ocr_pages(ctx, source, deadline)
                    if ocr_result:
                        ocr_pages, ocr_truncated = ocr_result
                        if ocr_truncated:
                            extracted["text_truncated"] = True
                        by_page = {p["page"]: p for p in pages}
                        for entry in ocr_pages:
                            by_page.setdefault(entry["page"], entry)
                        pages = [by_page[k] for k in sorted(by_page)]
                        basis = (
                            "hybrid"
                            if any(p["basis"] == "native" for p in pages)
                            and any(p["basis"] == "ocr" for p in pages)
                            else "ocr"
                        )
                if len(pages) < discovered:
                    skip_reason = "scanned_no_ocr"
            if skip_reason is None and extracted.get(
                "text_truncated"
            ):
                # Every page is present but at least one page's
                # stored text hit the per-page cap: partial, so
                # coverage/search honesty keeps the truncation
                # visible as size_limit instead of exact.
                skip_reason = "size_limit"
            if existing is not None and len(pages) < int(
                existing["indexed_pages"]
            ):
                # Downgrade guard: re-ingesting without OCR (or a
                # weaker extraction) must not lose indexed pages
                # an earlier ingest already stored.
                add_reason("duplicate")
                continue
            try:
                changed = index.upsert_document(
                    artifact_id=source,
                    media_type=extracted["media_type"],
                    page_count=extracted["page_count"],
                    discovered_pages=discovered,
                    basis=basis,
                    skip_reason=skip_reason,
                    findings=extracted["findings"],
                    pages=pages,
                )
            except Exception as exc:
                if getattr(exc, "error_code", None) != "resource_limit":
                    raise _as_op_error(exc) from exc
                # Cap path: record the dropped document size_limit
                # with its discovered pages so exact coverage keeps
                # it in the denominator. The zero-indexed record
                # is exempt from the indexed-document cap; if even
                # the coverage-record cap refuses it, that failure
                # propagates instead of being swallowed. An
                # already-indexed document keeps its stored record
                # rather than being replaced by the placeholder.
                if existing is None or int(
                    existing["indexed_pages"]
                ) == 0:
                    _record_or_raise(
                        index,
                        artifact_id=source,
                        media_type=extracted["media_type"],
                        page_count=extracted["page_count"],
                        discovered_pages=discovered,
                        basis=basis, skip_reason="size_limit",
                        findings=extracted["findings"], pages=[],
                    )
                add_reason("size_limit")
                continue
            if not changed:
                # Identical content hash: duplicate no-op, snapshot
                # and stored content untouched.
                add_reason("duplicate")
                continue
            if pages or discovered == 0:
                indexed += 1
            if skip_reason:
                # Partially indexed documents count here too (and
                # in indexed_count above); fully unindexed ones
                # count only here. Either way skipped == reasons.
                add_reason(skip_reason)
            elif not pages and discovered > 0:
                # Defensive: extraction produced no pages and no
                # reason; never emit skipped without a reason.
                add_reason("scanned_no_ocr")
        assert skipped == sum(reasons.values()), (
            "skipped_count must equal unindexed_reasons sum")
        data: dict[str, Any] = {
            "job_id": job_id,
            "state": "completed",
            "snapshot_id": index.snapshot_id(),
            "indexed_count": indexed,
            "skipped_count": skipped,
            "error_count": errors,
            "corpus_coverage_pct": index.coverage_pct(),
            "unindexed_reasons": reasons,
        }
        if next_cursor:
            data["next_cursor"] = next_cursor
    return {"data": data}


def corpus_search(ctx: Any, args: dict[str, Any]) -> dict[str, Any]:
    """document_search scope=corpus over the principal's index."""
    query = args.get("query", "")
    if not isinstance(query, str) or not (1 <= len(query) <= 256):
        _fail("validation_failed", "query must be 1..256 characters")
    limit = args.get("limit", 20)
    if (
        isinstance(limit, bool) or not isinstance(limit, int)
        or not 1 <= limit <= 100
    ):
        _fail("validation_failed", "limit must be an integer 1..100")
    policy = args.get("hidden_text_policy", "strip_and_flag")
    if policy not in ("strip_and_flag", "include_flagged"):
        _fail(
            "validation_failed",
            "hidden_text_policy must be strip_and_flag or "
            "include_flagged",
        )
    principal = _principal(ctx)
    # Truncated grant prefix: search serves only the prefix
    # (filtered in SQL). Validated before the index is touched
    # so a malformed set fails closed on every path, including
    # the absent-index one.
    grant_set, grants_truncated = _grant_state(ctx)
    allowed = grant_set if grants_truncated else None
    core = _core()
    fts = _fts()
    deadline = core.Deadline(ctx)
    # Same NFC + casefold normalization as the index, so the
    # excerpt scan locates exactly what search counted.
    needle = fts.normalize_text(query)

    # Search reconciles first (read-write): a deleted/revoked
    # document must stop being searchable on the next search,
    # not only on the next ingest. An absent index is an empty
    # corpus, never a silently created database.
    index_path = fts.db_path(Path(ctx.cache_dir), principal)
    if not index_path.is_file() or index_path.is_symlink():
        with fts.CorpusIndex(
            Path(ctx.cache_dir), principal, read_only=True
        ) as index:
            return _corpus_search_index(
                ctx, args, index, query, limit, policy, needle,
                deadline, allowed)
    try:
        index_ctx = fts.CorpusIndex(Path(ctx.cache_dir), principal)
    except Exception as exc:
        raise _as_op_error(exc) from exc
    with index_ctx as index:
        _purge_deleted(ctx, index)
        return _corpus_search_index(
            ctx, args, index, query, limit, policy, needle,
            deadline, allowed)


def _corpus_search_index(ctx, args, index, query, limit, policy,
                         needle, deadline, allowed=None):
    core = _core()
    fts = _fts()
    if True:
        snapshot = index.snapshot_id()
        # A truncated-prefix filter changes the reachable result
        # set without changing the index, so bind the cursor to
        # the prefix too: paging across a grant change is stale,
        # never a silent skip/duplicate over a different filter.
        cursor_snapshot = snapshot
        if allowed is not None:
            fingerprint = hashlib.sha256(
                (snapshot + "\n" + "\n".join(sorted(allowed)))
                .encode("utf-8")
            ).hexdigest()
            cursor_snapshot = f"snap_{fingerprint[:32]}"
        offset = _cursor_payload(
            args.get("cursor"), kind="search",
            tool="document_search", args=args,
            snapshot_id=cursor_snapshot,
        )
        try:
            total, rows = index.search(
                query, offset=offset, limit=limit,
                allowed_ids=allowed)
        except Exception as exc:
            raise _as_op_error(exc) from exc
        results: list[dict[str, Any]] = []
        findings: list[dict[str, Any]] = []
        seen_findings: set[str] = set()
        unusable: list[int] = []
        for row in rows:
            deadline.check()
            text = row["text"]
            haystack, spans = _normalized_map(text)
            found = haystack.find(needle)
            if found < 0:
                # Search instr-filters on the same normalization,
                # so this is unreachable unless the index and this
                # scan drift. Never drop the row: hit_count must
                # equal the reachable results. Fall back to the
                # page start for the excerpt window.
                orig_start, orig_end = 0, min(len(text), len(needle))
            else:
                orig_start = spans[found][0]
                orig_end = spans[found + len(needle) - 1][1]
            bbox = json.loads(row["bbox_json"])
            section = row["section"] or ""
            # Prefer the matching line's bbox/section when stored.
            try:
                lines = json.loads(row["lines_json"] or "[]")
            except ValueError:
                lines = []
            for line in lines:
                line_text = str(line.get("text") or "")
                if needle in fts.normalize_text(line_text):
                    if isinstance(line.get("bbox"), list):
                        bbox = line["bbox"]
                    if line.get("section"):
                        section = str(line["section"])[:256]
                    break
            excerpt = core.masked_window(
                text, orig_start, orig_end, context=80, limit=1024,
            )
            item: dict[str, Any] = {
                "artifact_id": row["artifact_id"],
                "page": int(row["page"]),
                "bbox": [float(v) for v in bbox],
                "excerpt": excerpt or "(match)",
                "basis": row["basis"],
                "confidence_summary": {
                    "stage": "search",
                    "calibration_status": "uncalibrated",
                    "score": 1.0,
                    "components": {
                        "exact_substring": True,
                        "corpus_snapshot": snapshot,
                    },
                },
                "ref": core.hit_ref(
                    row["artifact_id"], int(row["page"]),
                    [float(v) for v in bbox],
                ),
            }
            if section:
                item["section"] = core.mask_pii(section[:4096])[:256]
            results.append(item)
            if int(row["indexed_pages"]) < int(row["discovered_pages"]):
                for page in index.missing_pages(
                    row["artifact_id"],
                    int(row["discovered_pages"]),
                ):
                    if page not in unusable and len(unusable) < 2000:
                        unusable.append(page)
            try:
                doc_findings = json.loads(row["findings_json"] or "[]")
            except ValueError:
                doc_findings = []
            for entry in doc_findings:
                if not isinstance(entry, dict):
                    continue
                key = json.dumps(entry, sort_keys=True)
                if key in seen_findings or len(findings) >= MAX_FINDINGS:
                    continue
                seen_findings.add(key)
                entry = dict(entry)
                # Hidden text was never indexed; the flag reports
                # the caller's policy, matching stays visible-only.
                entry["stripped"] = policy == "strip_and_flag"
                findings.append(entry)
        returned_end = offset + len(rows)
        truncated = total > returned_end
        data: dict[str, Any] = {
            "hit_count": total,
            # Coverage describes the searchable (filtered) set,
            # not documents the prefix cannot prove a grant for.
            "corpus_coverage_pct": index.coverage_pct(allowed),
            "unusable_pages": unusable[:2000],
            "hidden_text_findings": findings[:MAX_FINDINGS],
            "results": results,
            "content_warning": core.CONTENT_WARNING,
            "truncated": truncated,
        }
        if truncated:
            data["next_cursor"] = _make_cursor(
                kind="search", tool="document_search", args=args,
                snapshot_id=cursor_snapshot, offset=returned_end,
            )
            data["truncation"] = core.truncation_meta(
                "item_limit", total, returned_end)
    return {"data": data}
