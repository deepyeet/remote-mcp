"""Shared runner for the U2.6 core ``document_pipeline`` recipes.

Recipes are strictly static declarative step graphs (see each
``core_*.py`` module's ``STEPS`` tuple): a recipe module names its
steps and the verified U2.2-U2.5 ops those steps compose, and this
runner executes exactly that graph. Document text is data only; it
is never interpreted as a step, parameter, or command.

Composition model: sub-ops resolve sources as artifact ids under
``ctx.artifacts_dir`` (read-only in production) and produce files in
their own staging dir. Intermediates therefore live in a private
content-addressed store under the job tmp dir
(``pipeline/store/sha256/<2hex>/<hash>``); a sub-op call whose
sources are all original inputs runs against the real artifacts
dir, and any call touching a derivative runs against the private
store (originals are copied in lazily, hash-verified). Each sub-op
gets an isolated staging/tmp pair whose staging parent is the job
id, matching the layout every U2.2-U2.5 op derives ``job_id`` from,
so e.g. ``document_ocr`` wiping its tmp dir can never touch the
pipeline store or a sibling step.

Partial batches are first-class: per-input failures become explicit
gaps (manifest ``gaps[]`` plus a blocking review item each) and the
usable remainder still ships with ``partial: true``. Nothing here
reads host paths, follows embedded content, or touches the network.
Synthetic fixtures only in tests; private receipts stay post-U2.7.
"""

from __future__ import annotations

import copy
import difflib
import hashlib
import importlib.util
import json
import math
import os
import re
import shutil
import sys
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Iterator

# OpError identity matters (see worker/ops/scan.py): the supervisor
# child runs supervisor.py as __main__ and catches __main__.OpError.
import __main__ as _main_module

if hasattr(_main_module, "OpError") and hasattr(_main_module, "OpContext"):
    OpError = _main_module.OpError
else:
    _HERE = Path(__file__).resolve().parent
    for _p in (str(_HERE.parent.parent), str(_HERE.parent)):
        if _p not in sys.path:
            sys.path.insert(0, _p)
    try:
        from worker.supervisor import OpError
    except ImportError:
        from supervisor import OpError  # type: ignore[no-redef]

ARTIFACT_RE = re.compile(r"\Asha256:[0-9a-f]{64}\Z")
JOB_RE = re.compile(r"\Ajob_[A-Za-z0-9_-]{8,64}\Z")
ERROR_CODES = frozenset({
    "encrypted_pdf", "password_required", "password_wrong", "xfa_form",
    "signed_form_protected", "unsupported_format", "missing_dependency",
    "model_missing", "low_confidence_review", "no_document",
    "output_exists", "path_outside_roots", "queue_full",
    "worker_unavailable", "worker_crashed", "worker_restarted",
    "resource_limit", "budget_exceeded", "timeout", "cancelled",
    "validation_failed", "redaction_residue", "form_field_unknown",
    "form_value_invalid", "unmapped_glyphs", "signature_invalid",
    "duplicate_of", "cursor_stale", "needs_input",
})
MAX_INPUT_BYTES = 256 << 20
MAX_PRODUCED_FILES = 240  # proto cap is 256; reserve headroom
MAX_PRODUCED_BYTES = 512 << 20  # Go MaxJobOutputBytes default
# B1: non-essential artifacts (variants, sidecars, overlays, renders)
# may never consume the last slots: one each is reserved for the final
# output, the contact sheet, and the pipeline manifest, plus byte
# headroom for the manifest/contact sheet. A batch that would produce
# more than the cap therefore completes partial with those three
# shipped instead of failing when the essential file arrives last.
ESSENTIAL_ROLES = frozenset({"output", "manifest", "contact_sheet"})
RESERVED_PRODUCED_FILES = len(ESSENTIAL_ROLES)
RESERVED_PRODUCED_BYTES = 16 << 20
MAX_REVIEW_ITEMS = 256
ROLE_PRIORITY = {
    "output": 0, "manifest": 1, "contact_sheet": 2, "variant": 3,
    "sidecar": 4, "overlay": 5, "preview": 5, "render": 6,
    "diff": 6, "unflattened": 6, "verify_render": 6,
}
TOOL_MODULES = {
    "document_inspect": "inspect",
    "document_extract": "extract",
    "document_render": "render",
    "document_compare": "compare",
    "scan_process": "scan",
    "document_ocr": "ocr",
    "document_transform": "transform",
    "document_sanitize": "sanitize",
    # v1.1 (U3.1-U3.4): modules land in their own units; a missing
    # module fails the step missing_dependency, never silently.
    "image_process": "image_process",
    "image_stitch": "image_stitch",
    "form_inspect": "forms",
    "form_fill": "forms",
    "document_redact": "redact",
    "corpus_ingest": "corpus",
    "document_search": "search",
    "document_find": "find",
}
KV_FIELDS = (
    "merchant", "date", "currency", "subtotal", "tax_total",
    "tax_8_pct", "tax_10_pct", "total", "arithmetic_ok",
    "masked_payment_hint",
)
_NUMERIC_KV = frozenset({
    "subtotal", "tax_total", "tax_8_pct", "tax_10_pct", "total",
})


def fail(code: str, message: str, hint: str | None = None) -> None:
    raise OpError(code, message, hint=hint)


class StepFailure(Exception):
    """A sub-op / step failure carrying a frozen v1 error code."""

    def __init__(self, error_code: str, message: str,
                 hint: str | None = None) -> None:
        if error_code not in ERROR_CODES:
            error_code = "worker_crashed"
        super().__init__(message)
        self.error_code = error_code
        self.message = str(message)[:512]
        self.hint = hint


def sniff_media(head: bytes) -> str:
    if head.startswith(b"%PDF-"):
        return "application/pdf"
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if head.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if head.startswith((b"GIF87a", b"GIF89a")):
        return "image/gif"
    if head[:4] == b"RIFF" and head[8:12] == b"WEBP":
        return "image/webp"
    if head.startswith((b"II*\x00", b"MM\x00*")):
        return "image/tiff"
    if head.startswith(b"BM"):
        return "image/bmp"
    if head[4:8] == b"ftyp" and head[8:12] in (
        b"heic", b"heix", b"hevc", b"mif1", b"msf1", b"heim",
    ):
        return "image/heic"
    return "application/octet-stream"


_CARD_CANDIDATE = re.compile(r"[0-9][0-9 .\-/]{6,}[0-9]")
_MASKED_TAIL = re.compile(r"(?:\*{2,}|x{2,}|X{2,})[ \-]?[0-9]{4}\b")


def mask_card_text(text: str) -> str:
    """Mask card-number-shaped digit runs in owner-facing strings
    (merchant, label, bookmark, index line). Privacy-safe overmasking
    of long digit runs is accepted, matching U2.4's posture."""

    def repl(m: re.Match) -> str:
        digits = sum(ch.isdigit() for ch in m.group(0))
        return "****" if digits >= 12 else m.group(0)

    return _MASKED_TAIL.sub("****", _CARD_CANDIDATE.sub(repl, text))


def clean_text(value: Any, limit: int, fallback: str = "") -> str:
    text = "".join(
        ch if ch.isprintable() else " " for ch in str(value or "")
    )
    text = mask_card_text(" ".join(text.split()))
    return text[:limit] or fallback


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _load_module(cache_key: str, path: Path) -> Any:
    cached = sys.modules.get(cache_key)
    if cached is not None and Path(
        getattr(cached, "__file__", "")
    ).resolve() == path.resolve():
        return cached
    spec = importlib.util.spec_from_file_location(cache_key, path)
    if spec is None or spec.loader is None:
        raise StepFailure("missing_dependency",
                          f"op module {path.name} cannot be loaded")
    module = importlib.util.module_from_spec(spec)
    sys.modules[cache_key] = module
    spec.loader.exec_module(module)
    return module


def load_op(tool: str) -> Any:
    stem = TOOL_MODULES.get(tool)
    if stem is None:
        raise StepFailure(
            "missing_dependency", f"tool {tool} is not composable"
        )
    path = Path(__file__).resolve().parent.parent / "ops" / f"{stem}.py"
    if not path.is_file():
        raise StepFailure(
            "missing_dependency",
            f"tool {tool} is not available in this worker build "
            f"(op module {stem}.py has not landed)",
        )
    return _load_module(f"u26_op_{stem}", path)


@dataclass
class InputRef:
    index: int
    artifact_id: str
    bytes: int
    media_type: str
    path: Path  # in the real artifacts dir (read-only)


@dataclass
class Produced:
    artifact_id: str
    rel_path: str
    sha256: str
    bytes: int
    media_type: str
    role: str
    retention: str
    label: str

    def entry(self) -> dict[str, Any]:
        return {
            "rel_path": self.rel_path,
            "sha256": self.sha256,
            "bytes": self.bytes,
            "media_type": self.media_type,
            "role": self.role,
            "retention": self.retention,
            "label": self.label,
        }

    def manifest_ref(self) -> dict[str, Any]:
        return {
            "artifact_id": self.artifact_id,
            "role": self.role,
            "media_type": self.media_type,
            "bytes": self.bytes,
            "label": self.label,
        }


@dataclass
class StepState:
    step_id: str
    name: str
    status: str = "completed"
    warnings: list[str] = field(default_factory=list)
    error_code: str | None = None
    input_ids: list[str] = field(default_factory=list)
    output_ids: list[str] = field(default_factory=list)
    started: float = 0.0
    duration_ms: int = 0

    def record(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "step_id": self.step_id,
            "name": self.name,
            "status": self.status,
            "duration_ms": self.duration_ms,
            "input_artifact_ids": list(dict.fromkeys(self.input_ids)),
            "output_artifact_ids": list(dict.fromkeys(self.output_ids)),
            "warnings": self.warnings[:32],
        }
        if self.error_code:
            out["error_code"] = self.error_code
        return out


class Runner:
    """Executes one recipe's static step graph for one job."""

    def __init__(
        self,
        ctx: Any,
        *,
        recipe: str,
        input_ids: list[str],
        params: dict[str, Any],
        params_public: dict[str, Any],
        overrides: dict[str, Any],
        password_ref: str | None,
        resume_from_job: str | None,
        steps: tuple[dict[str, Any], ...],
    ) -> None:
        self.ctx = ctx
        self.recipe = recipe
        self.params = params
        self.params_public = params_public
        self.overrides = overrides or {}
        self.password_ref = password_ref
        self.resume_from_job = resume_from_job
        self.steps_declared = steps
        self.job_id = Path(ctx.staging_dir).parent.name
        if not JOB_RE.match(self.job_id):
            fail("validation_failed", "pipeline staging layout is invalid")
        self.started = time.monotonic()
        deadline = getattr(ctx, "deadline_ms", None)
        self.deadline_ms = int(deadline) if deadline else 600_000
        self.inputs: list[InputRef] = [
            self._resolve_input(i, aid) for i, aid in enumerate(input_ids)
        ]
        self._original_ids = {inp.artifact_id for inp in self.inputs}
        self._tmp_root = Path(ctx.tmp_dir) / "pipeline"
        self._store = self._tmp_root / "store"
        self._seq = 0
        self.produced: dict[str, Produced] = {}  # sha256 -> entry
        self._produced_bytes = 0
        self.dropped_produced: dict[str, dict[str, Any]] = {}
        self._cap_gap: dict[str, Any] | None = None
        self._cap_review: dict[str, Any] | None = None
        self.review_items: list[dict[str, Any]] = []
        self._review_ids: set[str] = set()
        self.review_dropped = 0
        self.gaps: list[dict[str, Any]] = []
        self.warnings: list[str] = []
        self.partial_explicit = False
        self.step_records: dict[str, StepState] = {}
        self._step_order: list[str] = []
        self._current_step: StepState | None = None
        self._step_index = 0
        # Scaled progress: Go Store.Progress rejects
        # done regression and total shrink, so total is fixed at
        # steps*100 for the whole job and done only ever advances;
        # sub-op progress maps into the current step's 100-wide
        # window (capped at +99 until the step itself completes).
        self._progress_total = max(1, len(self.steps_declared)) * 100
        self._progress_done = 0
        self.per_input: list[dict[str, Any]] = [
            {
                "index": inp.index,
                "artifact_id": inp.artifact_id,
                "bytes": inp.bytes,
                "media_type": inp.media_type,
                "status": "pending",
                "output_artifact_ids": [],
                "gaps": [],
            }
            for inp in self.inputs
        ]
        self.quad_keys_used: set[str] = set()
        self._quad_conflicts_reported: set[tuple[str, str]] = set()
        self.field_overrides_applied: list[dict[str, Any]] = []
        self._field_overrides_consumed = False

    # -- inputs / store -------------------------------------------------

    def _resolve_input(self, index: int, artifact_id: str) -> InputRef:
        if not ARTIFACT_RE.match(artifact_id or ""):
            fail(
                "validation_failed",
                "pipeline inputs must be artifact ids; host paths are "
                "normalized by the supervisor before dispatch",
            )
        digest = artifact_id.split(":", 1)[1]
        root = Path(self.ctx.artifacts_dir)
        path = root / "sha256" / digest[:2] / digest
        for part in (root, root / "sha256", path.parent, path):
            if part.is_symlink() or not part.exists():
                fail("validation_failed",
                     f"pipeline input {index} is not available")
        if not path.is_file():
            fail("validation_failed",
                 f"pipeline input {index} is not a regular file")
        size = path.stat().st_size
        if size > MAX_INPUT_BYTES:
            fail("resource_limit",
                 f"pipeline input {index} exceeds the input size cap")
        if _sha256_file(path) != digest:
            fail("validation_failed",
                 f"pipeline input {index} failed hash verification")
        with path.open("rb") as fh:
            media = sniff_media(fh.read(64))
        return InputRef(index, artifact_id, size, media, path)

    def _store_path(self, digest: str) -> Path:
        return self._store / "sha256" / digest[:2] / digest

    def _ensure_in_store(self, artifact_id: str) -> Path:
        digest = artifact_id.split(":", 1)[1]
        dest = self._store_path(digest)
        if dest.is_file() and not dest.is_symlink():
            return dest
        src = None
        for inp in self.inputs:
            if inp.artifact_id == artifact_id:
                src = inp.path
                break
        if src is None:
            produced = self.produced.get(digest)
            if produced is not None:
                src = Path(self.ctx.staging_dir) / produced.rel_path
        if src is None or not src.is_file():
            raise StepFailure(
                "validation_failed",
                "intermediate artifact is not available to the pipeline",
            )
        dest.parent.mkdir(parents=True, exist_ok=True)
        tmp = dest.with_name(dest.name + ".part")
        h = hashlib.sha256()
        with src.open("rb") as fin, tmp.open("wb") as fout:
            for chunk in iter(lambda: fin.read(1 << 20), b""):
                h.update(chunk)
                fout.write(chunk)
        if h.hexdigest() != digest:
            tmp.unlink(missing_ok=True)
            raise StepFailure(
                "validation_failed",
                "intermediate artifact failed hash verification",
            )
        os.chmod(tmp, 0o600)
        os.replace(tmp, dest)
        return dest

    def artifact_path(self, artifact_id: str) -> Path:
        digest = artifact_id.split(":", 1)[1]
        stored = self._store_path(digest)
        if stored.is_file():
            return stored
        for inp in self.inputs:
            if inp.artifact_id == artifact_id:
                return inp.path
        produced = self.produced.get(digest)
        if produced is not None:
            return Path(self.ctx.staging_dir) / produced.rel_path
        raise StepFailure("validation_failed",
                          "artifact is not available to the pipeline")

    def cleanup(self) -> None:
        shutil.rmtree(self._tmp_root, ignore_errors=True)

    def remaining_ms(self) -> int:
        elapsed = int((time.monotonic() - self.started) * 1000)
        return self.deadline_ms - elapsed

    def _emit_progress(self, done: int, stage: str) -> None:
        done = min(
            self._progress_total,
            max(self._progress_done, int(done)),
        )
        self._progress_done = done
        try:
            self.ctx.progress(done, self._progress_total, stage[:64])
        except Exception:
            pass

    def progress(self, stage: str) -> None:
        self._emit_progress(self._step_index * 100, stage)

    # -- steps ----------------------------------------------------------

    @contextmanager
    def step(self, step_id: str) -> Iterator[StepState]:
        declared = {s["step_id"]: s for s in self.steps_declared}
        if step_id not in declared:
            raise StepFailure(
                "worker_crashed",
                f"recipe step {step_id} is not in the static graph",
            )
        state = StepState(step_id=step_id, name=declared[step_id]["name"])
        state.started = time.monotonic()
        self.step_records[step_id] = state
        self._step_order.append(step_id)
        self._step_index = [s["step_id"] for s in self.steps_declared].index(
            step_id
        )
        self._current_step = state
        # Stage charset must match Go reStage
        # ^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$: "-" separator, never ":".
        self.progress(f"{self.recipe}-{step_id}")
        try:
            yield state
        except StepFailure as exc:
            state.status = "failed"
            state.error_code = exc.error_code
            raise
        except OpError as exc:
            state.status = "failed"
            state.error_code = getattr(exc, "error_code", "worker_crashed")
            raise
        finally:
            state.duration_ms = int(
                (time.monotonic() - state.started) * 1000
            )
            self._current_step = None
            self._step_index += 1
            self.progress(f"{self.recipe}-{step_id}")

    def steps_done_total(self) -> tuple[int, int]:
        total = len(self.steps_declared)
        done = 0
        for declared in self.steps_declared:
            rec = self.step_records.get(declared["step_id"])
            if rec is not None and rec.status in (
                "completed", "partial", "skipped",
            ):
                done += 1
        return done, total

    @property
    def partial(self) -> bool:
        if self.partial_explicit or self.gaps:
            return True
        return any(
            rec.status in ("partial", "failed")
            for rec in self.step_records.values()
        )

    # -- review items / gaps / warnings ---------------------------------

    def warn(self, warning: str) -> None:
        text = clean_text(warning, 256)
        if text and text not in self.warnings and len(self.warnings) < 64:
            self.warnings.append(text)

    def add_review(
        self,
        item: dict[str, Any],
        *,
        prefix: str,
        input_index: int | None = None,
    ) -> None:
        raw_id = clean_text(item.get("item_id"), 80, "item")
        item_id = f"{prefix}-{raw_id}"[:128]
        if item_id in self._review_ids:
            suffix = 2
            while f"{item_id[:120]}-{suffix}" in self._review_ids:
                suffix += 1
            item_id = f"{item_id[:120]}-{suffix}"
        severity = item.get("severity")
        if severity not in ("blocking", "warning"):
            severity = "warning"
        out: dict[str, Any] = {
            "item_id": item_id,
            "stage": clean_text(item.get("stage"), 64, self.recipe),
            "reason": clean_text(item.get("reason"), 512, "needs review"),
            "severity": severity,
        }
        source_id = item.get("source_artifact_id")
        if isinstance(source_id, str) and ARTIFACT_RE.match(source_id):
            out["source_artifact_id"] = source_id
        if input_index is not None:
            out["source_index"] = input_index
        elif isinstance(item.get("source_index"), int):
            out["source_index"] = item["source_index"]
        if isinstance(item.get("page"), int) and item["page"] >= 1:
            out["page"] = item["page"]
        overlay = item.get("overlay_artifact_id")
        if isinstance(overlay, str) and ARTIFACT_RE.match(overlay):
            out["overlay_artifact_id"] = overlay
        quad = item.get("candidate_quad")
        if isinstance(quad, list) and len(quad) == 4:
            try:
                out["candidate_quad"] = [
                    [float(p[0]), float(p[1])] for p in quad
                ]
            except (TypeError, ValueError, IndexError):
                pass
        labeled = item.get("candidate_quads")
        if isinstance(labeled, dict):
            copied: dict[str, Any] = {}
            for label in ("classical", "docaligner"):
                label_quad = labeled.get(label)
                if isinstance(label_quad, list) and len(label_quad) == 4:
                    try:
                        copied[label] = [
                            [float(p[0]), float(p[1])]
                            for p in label_quad
                        ]
                    except (TypeError, ValueError, IndexError):
                        pass
            if copied:
                out["candidate_quads"] = copied
        if isinstance(item.get("field_name"), str):
            out["field_name"] = clean_text(item["field_name"], 64)
        summary = item.get("confidence_summary")
        if isinstance(summary, dict):
            out["confidence_summary"] = _clean_confidence(summary)
        if item.get("suggested_action"):
            out["suggested_action"] = clean_text(
                item["suggested_action"], 256
            )
        if len(self.review_items) >= MAX_REVIEW_ITEMS:
            self.review_dropped += 1
            return
        self._review_ids.add(item_id)
        self.review_items.append(out)

    def add_gap(
        self,
        *,
        step_id: str,
        error_code: str,
        message: str,
        input_index: int | None = None,
        hint: str | None = None,
    ) -> dict[str, Any]:
        if error_code not in ERROR_CODES:
            error_code = "worker_crashed"
        gap: dict[str, Any] = {
            "step": step_id,
            "error_code": error_code,
            "message": clean_text(message, 512, "step failed"),
        }
        if input_index is not None:
            gap["input_index"] = input_index
            gap["artifact_id"] = self.inputs[input_index].artifact_id
            self.per_input[input_index]["gaps"].append(gap)
        self.gaps.append(gap)
        where = (
            f"input {input_index}" if input_index is not None else "job"
        )
        self.add_review(
            {
                "item_id": f"gap-{step_id}-{len(self.gaps)}",
                "stage": step_id,
                "reason": (
                    f"gap[{error_code}] {where} step {step_id}: "
                    f"{gap['message']}"
                )[:512],
                "severity": "blocking",
                "suggested_action": clean_text(
                    hint or "review the gap, fix the input, and resume "
                    "from this job with overrides if applicable",
                    256,
                ),
            },
            prefix=self.recipe,
            input_index=input_index,
        )
        return gap

    # -- produced files ---------------------------------------------------

    def is_shipped(self, artifact_id: str) -> bool:
        return artifact_id.split(":", 1)[-1] in self.produced

    def _refresh_cap_gap(self) -> None:
        """One aggregated gap for every cap drop (never one per file,
        never a silent warning): its count/roles stay current as drops
        accumulate or are rescued into a reserved essential slot, and
        it disappears if every dropped artifact is later shipped."""
        if not self.dropped_produced:
            if self._cap_gap is not None:
                self.gaps = [
                    g for g in self.gaps if g is not self._cap_gap
                ]
                for rec in self.per_input:
                    rec["gaps"] = [
                        g for g in rec["gaps"]
                        if g is not self._cap_gap
                    ]
                self._cap_gap = None
            if self._cap_review is not None:
                self.review_items = [
                    item for item in self.review_items
                    if item is not self._cap_review
                ]
                self._review_ids.discard(
                    self._cap_review.get("item_id", "")
                )
                self._cap_review = None
            return
        by_role: dict[str, int] = {}
        for entry in self.dropped_produced.values():
            by_role[entry["role"]] = by_role.get(entry["role"], 0) + 1
        roles = ", ".join(
            f"{role} x{count}"
            for role, count in sorted(by_role.items())
        )
        message = (
            f"produced_cap_dropped: {len(self.dropped_produced)} "
            f"non-essential artifact(s) ({roles}) were not shipped "
            f"because the produced cap ({MAX_PRODUCED_FILES} files / "
            f"{MAX_PRODUCED_BYTES >> 20} MiB, with output, contact "
            "sheet, and manifest slots reserved) was reached; the "
            "job completes partial with the shipped output and the "
            "dropped artifact ids are listed in the manifest "
            "produced_cap_dropped"
        )
        if self._cap_gap is None:
            before = len(self.review_items)
            self._cap_gap = self.add_gap(
                step_id="produced_cap",
                error_code="resource_limit",
                message=message,
                hint="split the batch or reduce variants/sidecars "
                "to ship every artifact",
            )
            if len(self.review_items) > before:
                self._cap_review = self.review_items[-1]
        else:
            self._cap_gap["message"] = clean_text(message, 512)
            if self._cap_review is not None:
                self._cap_review["reason"] = (
                    "gap[resource_limit] job step produced_cap: "
                    f"{self._cap_gap['message']}"
                )[:512]

    def _record_cap_drop(
        self,
        *,
        digest: str,
        artifact_id: str,
        role: str,
        label: str,
        size: int,
        reason: str,
    ) -> None:
        existing = self.dropped_produced.get(digest)
        if existing is None:
            self.dropped_produced[digest] = {
                "artifact_id": artifact_id,
                "role": role,
                "roles": [role],
                "label": clean_text(label, 128, role),
                "bytes": size,
                "reason": reason,
            }
        elif role not in existing["roles"]:
            existing["roles"].append(role)
        self.warn(f"produced_cap_dropped:{role}")
        self._refresh_cap_gap()

    def _rel_path(self, label: str, digest: str) -> str:
        safe = re.sub(r"[^A-Za-z0-9._-]+", "-", label).strip(".-")
        if not safe:
            safe = "artifact"
        safe = safe[:96]
        taken = {p.rel_path for p in self.produced.values()}
        if safe not in taken:
            return safe
        stem, dot, ext = safe.rpartition(".")
        candidate = (
            f"{stem}-{digest[:8]}.{ext}" if dot and stem
            else f"{safe}-{digest[:8]}"
        )
        n = 2
        while candidate in taken:
            candidate = f"{safe}-{digest[:8]}-{n}"
            n += 1
        return candidate

    def add_produced_file(
        self,
        path: Path,
        *,
        media_type: str,
        role: str,
        retention: str,
        label: str,
        expected_sha256: str | None = None,
    ) -> str | None:
        """Ship one file to pipeline staging (deduped by content).

        Returns the artifact id, or None when a non-essential file is
        dropped at the produced cap (recorded in the aggregated
        produced_cap gap + manifest produced_cap_dropped, partial).
        Non-essential roles stop at the reserved output/contact-sheet/
        manifest slots; essential roles may use the full cap and
        raise resource_limit only beyond it.
        """
        digest = _sha256_file(path)
        if expected_sha256 is not None and digest != expected_sha256:
            raise StepFailure(
                "worker_crashed",
                "a sub-op produced file failed hash verification",
            )
        size = path.stat().st_size
        artifact_id = f"sha256:{digest}"
        existing = self.produced.get(digest)
        if existing is not None:
            if ROLE_PRIORITY.get(role, 9) < ROLE_PRIORITY.get(
                existing.role, 9
            ):
                existing.role = role
                existing.label = clean_text(label, 128, existing.label)
                if retention != "ephemeral_sensitive":
                    existing.retention = retention
            self._ensure_in_store(artifact_id)
            return artifact_id
        essential = role in ESSENTIAL_ROLES
        file_limit = (
            MAX_PRODUCED_FILES if essential
            else MAX_PRODUCED_FILES - RESERVED_PRODUCED_FILES
        )
        byte_limit = (
            MAX_PRODUCED_BYTES if essential
            else MAX_PRODUCED_BYTES - RESERVED_PRODUCED_BYTES
        )
        over_files = len(self.produced) >= file_limit
        over_bytes = self._produced_bytes + size > byte_limit
        if over_files or over_bytes:
            if essential:
                raise StepFailure(
                    "resource_limit",
                    "pipeline output exceeds the job output cap; "
                    "split the batch",
                )
            self._record_cap_drop(
                digest=digest,
                artifact_id=artifact_id,
                role=role,
                label=label,
                size=size,
                reason=(
                    "file_cap+byte_cap" if over_files and over_bytes
                    else "file_cap" if over_files else "byte_cap"
                ),
            )
            return None
        rel = self._rel_path(label, digest)
        dest = Path(self.ctx.staging_dir) / rel
        with path.open("rb") as fin, dest.open("xb") as fout:
            shutil.copyfileobj(fin, fout, 1 << 20)
        os.chmod(dest, 0o600)
        self.produced[digest] = Produced(
            artifact_id=artifact_id,
            rel_path=rel,
            sha256=digest,
            bytes=size,
            media_type=media_type,
            role=role,
            retention=retention,
            label=clean_text(label, 128, rel),
        )
        self._produced_bytes += size
        if self.dropped_produced.pop(digest, None) is not None:
            # Rescued into a reserved essential slot (or shipped on a
            # later attempt): no longer a drop.
            self._refresh_cap_gap()
        self._ensure_in_store(artifact_id)
        if self._current_step is not None:
            self._current_step.output_ids.append(artifact_id)
        return artifact_id

    def add_produced_bytes(
        self,
        data: bytes,
        *,
        media_type: str,
        role: str,
        retention: str,
        label: str,
    ) -> str | None:
        digest = hashlib.sha256(data).hexdigest()
        stored = self._store_path(digest)
        if not stored.is_file():
            stored.parent.mkdir(parents=True, exist_ok=True)
            tmp = stored.with_name(stored.name + ".part")
            tmp.write_bytes(data)
            os.chmod(tmp, 0o600)
            os.replace(tmp, stored)
        return self.add_produced_file(
            stored,
            media_type=media_type,
            role=role,
            retention=retention,
            label=label,
            expected_sha256=digest,
        )

    def promote_role(self, artifact_id: str, role: str) -> None:
        digest = artifact_id.split(":", 1)[1]
        entry = self.produced.get(digest)
        if entry is not None and ROLE_PRIORITY.get(role, 9) < (
            ROLE_PRIORITY.get(entry.role, 9)
        ):
            entry.role = role
            if entry.retention == "ephemeral_sensitive":
                entry.retention = "derivative"

    def ensure_shipped(
        self, artifact_id: str, *, role: str, label: str
    ) -> str:
        """Ship an essential artifact that an earlier step produced
        as a non-essential role (single-source assemble fallback,
        contact-sheet render) and the cap dropped, using its
        reserved slot. Already-shipped artifacts just promote."""
        if self.is_shipped(artifact_id):
            self.promote_role(artifact_id, role)
            return artifact_id
        digest = artifact_id.split(":", 1)[-1]
        dropped = self.dropped_produced.get(digest)
        path = self.artifact_path(artifact_id)
        with path.open("rb") as fh:
            media_type = sniff_media(fh.read(64))
        shipped = self.add_produced_file(
            path,
            media_type=media_type,
            role=role,
            retention="derivative",
            label=(dropped or {}).get("label") or label,
            expected_sha256=digest,
        )
        if shipped is None:
            raise StepFailure(
                "resource_limit",
                f"essential {role} artifact could not be shipped "
                "within the produced cap; split the batch",
            )
        self.promote_role(shipped, role)
        return shipped

    def produced_entries(self) -> list[dict[str, Any]]:
        return [
            p.entry()
            for p in sorted(
                self.produced.values(),
                key=lambda p: (ROLE_PRIORITY.get(p.role, 9), p.rel_path),
            )
        ]

    # -- sub-op calls -----------------------------------------------------

    def call_op(
        self,
        tool: str,
        args: dict[str, Any],
        *,
        source_ids: list[str],
        label_prefix: str,
        ship_roles: frozenset[str] | None = None,
        role_map: dict[str, str] | None = None,
        retention_map: dict[str, str] | None = None,
        item_index: int | None = None,
        item_count: int | None = None,
        window: tuple[float, float] = (0.0, 1.0),
    ) -> dict[str, Any]:
        """Run a sub-op, then delete its isolated step staging/tmp.

        ``window`` is the (lo, hi) fraction of this item slice of
        the step window the sub-op progress maps into, so sequential
        sub-ops for one item (scan then OCR) each advance visibly
        instead of the first saturating the slice.

        R5: once produced files are copied into the private store
        (and shipped copies into pipeline staging), the per-step
        staging/tmp duplicates -- decrypted plaintext, renders,
        intermediates -- must not accumulate for the whole job.
        Cleanup runs on success and failure alike; collected entries
        point at the store, never at step staging.
        """
        steps_root = self._tmp_root / "steps"
        before = (
            set(steps_root.iterdir()) if steps_root.is_dir() else set()
        )
        try:
            return self._call_op_inner(
                tool,
                args,
                source_ids=source_ids,
                label_prefix=label_prefix,
                ship_roles=ship_roles,
                role_map=role_map,
                retention_map=retention_map,
                item_index=item_index,
                item_count=item_count,
                window=window,
            )
        finally:
            if steps_root.is_dir():
                for child in steps_root.iterdir():
                    if child not in before:
                        shutil.rmtree(child, ignore_errors=True)

    def _call_op_inner(
        self,
        tool: str,
        args: dict[str, Any],
        *,
        source_ids: list[str],
        label_prefix: str,
        ship_roles: frozenset[str] | None = None,
        role_map: dict[str, str] | None = None,
        retention_map: dict[str, str] | None = None,
        item_index: int | None = None,
        item_count: int | None = None,
        window: tuple[float, float] = (0.0, 1.0),
    ) -> dict[str, Any]:
        """Run one verified sub-op in an isolated staging/tmp pair.

        ``ship_roles=None`` ships every produced file; otherwise only
        the named roles ship and the rest stay intermediate-only in
        the private store. Returns {data, produced:[{artifact_id,
        role, media_type, bytes, label, shipped, path}]}.
        """
        if self.remaining_ms() <= 2_000:
            raise StepFailure(
                "timeout", "pipeline deadline exhausted before "
                f"{tool} could run",
            )
        if self._current_step is not None:
            self._current_step.input_ids.extend(source_ids)
        if all(sid in self._original_ids for sid in source_ids):
            artifacts_dir = Path(self.ctx.artifacts_dir)
        else:
            for sid in source_ids:
                self._ensure_in_store(sid)
            artifacts_dir = self._store
        self._seq += 1
        base = (
            self._tmp_root / "steps" / f"{self._seq:04d}" / self.job_id
        )
        staging = base / "staging"
        tmp = base / "tmp"
        staging.mkdir(parents=True, exist_ok=True)
        tmp.mkdir(parents=True, exist_ok=True)

        def _sub_progress(
            sub_done: int, sub_total: int, sub_stage: str
        ) -> None:
            # Map sub-op progress into this step's 100-wide window,
            # subdivided across per-input items. Stage labels must
            # never contain "/" (docpack sanitize rejects it).
            frac = (
                min(sub_done, sub_total) / sub_total
                if sub_total > 0
                else 0.0
            )
            step_base = self._step_index * 100
            idx = item_index if item_index is not None else 0
            cnt = max(1, item_count if item_count is not None else 1)
            lo = min(1.0, max(0.0, float(window[0])))
            hi = min(1.0, max(lo, float(window[1])))
            within_step = min(
                99, int(100.0 * (idx + lo + (hi - lo) * frac) / cnt)
            )
            # Go reStage rejects ":" (and "/"); sanitize to "-"
            # so the whole progress update is not dropped.
            clean_sub = re.sub(
                r"[^A-Za-z0-9_.-]+", "-", str(sub_stage or "")
            ).strip("-")[:20].rstrip("-")
            stage = f"{self.recipe}-{tool}" + (
                f"-{clean_sub}" if clean_sub else ""
            )
            self._emit_progress(step_base + within_step, stage)

        sub_ctx = SimpleNamespace(
            tool=tool,
            args=args,
            secrets=getattr(self.ctx, "secrets", {}) or {},
            staging_dir=staging,
            tmp_dir=tmp,
            artifacts_dir=artifacts_dir,
            models_dir=self.ctx.models_dir,
            cache_dir=self.ctx.cache_dir,
            deadline_ms=max(1_000, self.remaining_ms() - 1_000),
            principal_hash=getattr(self.ctx, "principal_hash", ""),
            progress=_sub_progress,
        )
        module = load_op(tool)
        try:
            result = module.run(sub_ctx)
        except StepFailure:
            raise
        except Exception as exc:  # sub-op OpError classes vary by loader
            code = getattr(exc, "error_code", None)
            if isinstance(code, str) and code in ERROR_CODES:
                raise StepFailure(
                    code,
                    clean_text(getattr(exc, "message", str(exc)), 512,
                               f"{tool} failed"),
                    hint=getattr(exc, "hint", None),
                ) from None
            raise StepFailure(
                "worker_crashed",
                f"{tool} failed with {type(exc).__name__}",
            ) from None
        if not isinstance(result, dict) or not isinstance(
            result.get("data"), dict
        ):
            raise StepFailure("worker_crashed",
                              f"{tool} returned a malformed result")
        collected: list[dict[str, Any]] = []
        for entry in result.get("produced_files") or []:
            rel = entry.get("rel_path", "")
            if (
                not isinstance(rel, str) or not rel
                or rel.startswith("/") or ".." in Path(rel).parts
            ):
                raise StepFailure(
                    "worker_crashed",
                    f"{tool} produced an unsafe rel_path",
                )
            path = staging / rel
            if path.is_symlink() or not path.is_file():
                raise StepFailure(
                    "worker_crashed",
                    f"{tool} produced a missing or symlinked file",
                )
            digest = _sha256_file(path)
            if digest != entry.get("sha256") or (
                path.stat().st_size != entry.get("bytes")
            ):
                raise StepFailure(
                    "worker_crashed",
                    f"{tool} produced file failed hash/size verification",
                )
            artifact_id = f"sha256:{digest}"
            # Every produced file enters the private store so later
            # steps can compose it, shipped or not.
            stored = self._store_path(digest)
            if not stored.is_file():
                stored.parent.mkdir(parents=True, exist_ok=True)
                tmp_copy = stored.with_name(stored.name + ".part")
                shutil.copyfile(path, tmp_copy)
                os.chmod(tmp_copy, 0o600)
                os.replace(tmp_copy, stored)
            role = (role_map or {}).get(
                entry.get("role", ""), entry.get("role", "variant")
            )
            retention = (retention_map or {}).get(
                entry.get("retention", ""),
                entry.get("retention", "derivative"),
            )
            if retention == "origin":
                retention = "derivative"
            label = f"{label_prefix}-{entry.get('label') or rel}"
            shipped = False
            if ship_roles is None or entry.get("role") in ship_roles:
                shipped = self.add_produced_file(
                    stored,
                    media_type=entry.get(
                        "media_type", "application/octet-stream"
                    ),
                    role=role,
                    retention=retention,
                    label=label,
                    expected_sha256=digest,
                ) is not None
            collected.append({
                "artifact_id": artifact_id,
                "role": role,
                "media_type": entry.get("media_type"),
                "bytes": entry.get("bytes"),
                "label": clean_text(label, 128),
                "shipped": shipped,
                "path": stored,
            })
        return {"data": result["data"], "produced": collected}

    # -- per-input records --------------------------------------------------

    def set_input(
        self,
        index: int,
        *,
        status: str | None = None,
        output_id: str | None = None,
        extra: dict[str, Any] | None = None,
    ) -> None:
        rec = self.per_input[index]
        if status:
            rec["status"] = status
        if output_id and output_id not in rec["output_artifact_ids"]:
            rec["output_artifact_ids"].append(output_id)
        if extra:
            rec.update(extra)

    def dominant_error(self, fallback: str = "no_document") -> str:
        codes = [g["error_code"] for g in self.gaps]
        if not codes:
            return fallback
        return max(set(codes), key=codes.count)

    # -- overrides ----------------------------------------------------------

    def quad_override_for(
        self, inp: InputRef
    ) -> list[list[float]] | None:
        quads = (self.overrides.get("quad_overrides") or {})
        keys = (inp.artifact_id, str(inp.index))
        present = [key for key in keys if key in quads]
        if not present:
            return None
        self.quad_keys_used.update(present)
        if len(present) == 2 and quads[keys[0]] != quads[keys[1]]:
            # R2: artifact-id and index keys disagree -- never pick a
            # silent winner; neither quad is applied.
            conflict = (keys[0], keys[1])
            if conflict not in self._quad_conflicts_reported:
                self._quad_conflicts_reported.add(conflict)
                self.add_gap(
                    step_id="overrides",
                    error_code="validation_failed",
                    message=(
                        f"conflicting quad overrides for input "
                        f"{inp.index}: artifact-id and index keys "
                        "disagree; neither was applied"
                    ),
                    input_index=inp.index,
                    hint="resume with a single quad override per "
                    "input (artifact id or index, not both)",
                )
            return None
        return quads[present[0]]

    def finish_overrides(
        self, *, quad_applicable: bool, field_applicable: bool
    ) -> None:
        """Never silently ignore an override: anything not consumed
        becomes an explicit gap."""
        quads = self.overrides.get("quad_overrides") or {}
        for key in sorted(quads):
            if key in self.quad_keys_used:
                continue
            reason = (
                "quad override does not match any pipeline input"
                if quad_applicable
                else f"quad overrides do not apply to {self.recipe}"
            )
            self.add_gap(
                step_id="overrides",
                error_code="validation_failed",
                message=f"{reason} (key {clean_text(key, 80)})",
                hint="key quad_overrides by source artifact id or "
                "0-based input index and resume",
            )
        fields = self.overrides.get("field_overrides") or {}
        if fields and not field_applicable:
            self.add_gap(
                step_id="overrides",
                error_code="validation_failed",
                message=(
                    f"field overrides do not apply to {self.recipe} "
                    "without receipt KV extraction"
                ),
                hint="use receipt_archive or tax_evidence_pack with "
                "KV extraction to correct fields",
            )


def _clean_confidence(summary: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {
        "stage": clean_text(summary.get("stage"), 64, "pipeline"),
        "calibration_status": (
            summary.get("calibration_status")
            if summary.get("calibration_status")
            in ("calibrated", "uncalibrated")
            else "uncalibrated"
        ),
    }
    score = summary.get("score")
    if isinstance(score, (int, float)) and math.isfinite(score):
        out["score"] = min(1.0, max(0.0, float(score)))
    components = summary.get("components")
    if isinstance(components, dict):
        clean: dict[str, Any] = {}
        for key, value in list(components.items())[:32]:
            if isinstance(value, bool) or value is None:
                clean[clean_text(key, 64)] = value
            elif isinstance(value, (int, float)) and math.isfinite(value):
                clean[clean_text(key, 64)] = value
            elif isinstance(value, str):
                clean[clean_text(key, 64)] = clean_text(value, 128)
        out["components"] = clean
    return out


# -- field overrides ------------------------------------------------------


def _coerce_field(field_name: str, value: Any) -> Any:
    """Validate/coerce one human field override; raise ValueError."""
    if value is None:
        return None
    if field_name in _NUMERIC_KV:
        if isinstance(value, bool):
            raise ValueError("numeric field needs a number")
        if isinstance(value, str):
            value = float(value.replace(",", ""))
        if not isinstance(value, (int, float)) or not math.isfinite(value):
            raise ValueError("numeric field needs a finite number")
        return int(value) if float(value).is_integer() else float(value)
    if field_name == "arithmetic_ok":
        if not isinstance(value, bool):
            raise ValueError("arithmetic_ok needs a boolean")
        return value
    if field_name == "date":
        text = str(value)
        parsed = date.fromisoformat(text)  # ValueError on bad shape
        if parsed.isoformat() != text:
            raise ValueError("date must be YYYY-MM-DD")
        return text
    if field_name == "currency":
        text = str(value).strip().upper()
        if not re.fullmatch(r"[A-Z]{3}", text):
            raise ValueError("currency must be a 3-letter code")
        return text
    if field_name == "merchant":
        text = clean_text(value, 256)
        if not text:
            raise ValueError("merchant must not be empty")
        return text
    if field_name == "masked_payment_hint":
        return clean_text(value, 64) or None
    raise ValueError(f"unknown KV field {field_name}")


def apply_field_overrides(
    runner: Runner,
    fields_by_index: dict[int, dict[str, Any] | None],
    reviews_by_index: dict[int, list[dict[str, Any]]],
) -> None:
    """Apply human KV corrections and filter the review items they
    resolve. Key forms: ``total`` (single-KV batch only),
    ``<index>.total``, ``sha256:<hash>.total``. Anything ambiguous,
    unknown, invalid, or conflicting (R2: two key forms naming the
    same receipt field with different values) is an explicit gap,
    never a silent guess or last-wins. Identical values repeated
    across key forms apply once."""
    overrides = runner.overrides.get("field_overrides") or {}
    runner._field_overrides_consumed = True
    if not overrides:
        return
    kv_indices = [i for i, f in fields_by_index.items() if f is not None]
    overridden: dict[int, set[str]] = {}
    candidates: list[dict[str, Any]] = []
    for key in sorted(overrides):
        raw = overrides[key]
        index: int | None = None
        field_name: str | None = None
        form = "plain"
        m = re.fullmatch(r"(\d+)\.([a-z_0-9]+)", key)
        a = re.fullmatch(r"(sha256:[0-9a-f]{64})\.([a-z_0-9]+)", key)
        if m:
            index, field_name, form = int(m.group(1)), m.group(2), "index"
        elif a:
            field_name, form = a.group(2), "artifact"
            matches = [
                inp.index for inp in runner.inputs
                if inp.artifact_id == a.group(1)
            ]
            if len(matches) == 1:
                index = matches[0]
            # Zero or duplicate-artifact matches stay ambiguous:
            # never silently take the last matching input.
        elif re.fullmatch(r"[a-z_0-9]+", key):
            field_name = key
            if len(kv_indices) == 1:
                index = kv_indices[0]
        if field_name not in KV_FIELDS:
            runner.add_gap(
                step_id="overrides", error_code="validation_failed",
                message=f"field override {clean_text(key, 80)} names "
                "an unknown receipt field",
                hint="override one of: " + ", ".join(KV_FIELDS),
            )
            continue
        if index is None or fields_by_index.get(index) is None:
            runner.add_gap(
                step_id="overrides", error_code="validation_failed",
                message=(
                    f"field override {clean_text(key, 80)} is "
                    "ambiguous or matches no extracted receipt; "
                    "not applied"
                ),
                hint="key field_overrides as <index>.<field> or "
                "<artifact_id>.<field> in a multi-receipt batch",
            )
            continue
        try:
            value = _coerce_field(field_name, raw)
        except (ValueError, TypeError) as exc:
            runner.add_gap(
                step_id="overrides", error_code="validation_failed",
                message=f"field override {clean_text(key, 80)} "
                f"rejected: {exc}",
                input_index=index,
            )
            continue
        candidates.append({
            "input_index": index,
            "field": field_name,
            "key_form": form,
            "key": key,
            "value": value,
        })
    grouped: dict[tuple[int, str], list[dict[str, Any]]] = {}
    for candidate in candidates:
        grouped.setdefault(
            (candidate["input_index"], candidate["field"]), []
        ).append(candidate)
    for (index, field_name), group in grouped.items():
        distinct: list[Any] = []
        for candidate in group:
            value = candidate["value"]
            numeric = (
                isinstance(value, (int, float))
                and not isinstance(value, bool)
            )
            if not any(
                value == seen
                and (
                    type(value) is type(seen)
                    or (
                        numeric
                        and isinstance(seen, (int, float))
                        and not isinstance(seen, bool)
                    )
                )
                for seen in distinct
            ):
                distinct.append(candidate["value"])
        if len(distinct) > 1:
            runner.add_gap(
                step_id="overrides", error_code="validation_failed",
                message=(
                    f"conflicting field overrides for input {index} "
                    f"field {field_name} via keys "
                    + ", ".join(
                        clean_text(c["key"], 80) for c in group
                    )
                    + "; none was applied"
                ),
                input_index=index,
                hint="resume with a single value per receipt field",
            )
            continue
        fields = fields_by_index[index]
        assert fields is not None
        fields[field_name] = group[0]["value"]
        overridden.setdefault(index, set()).add(field_name)
        runner.field_overrides_applied.append({
            "input_index": index,
            "field": field_name,
            "key_form": group[0]["key_form"],
            "keys": [c["key"] for c in group],
            "value": group[0]["value"],
        })
    for index, names in overridden.items():
        fields = fields_by_index[index]
        assert fields is not None
        sub, tax, total = (
            fields.get("subtotal"), fields.get("tax_total"),
            fields.get("total"),
        )
        if all(isinstance(v, (int, float)) for v in (sub, tax, total)):
            tolerance = (
                0.51 if fields.get("currency") in ("JPY", "KRW")
                else 0.02
            )
            fields["arithmetic_ok"] = (
                abs(float(sub) + float(tax) - float(total)) <= tolerance
            )
        kept: list[dict[str, Any]] = []
        for item in reviews_by_index.get(index, []):
            reason = str(item.get("reason", ""))
            if item.get("field_name") in names:
                continue
            if "en_kv_unpromoted" in reason and {
                "merchant", "date", "total",
            } <= names:
                continue
            if (
                fields.get("arithmetic_ok") is True
                and "arithmetic" in reason
            ):
                continue
            kept.append(item)
        reviews_by_index[index] = kept


# -- duplicate pairing (US-03) ---------------------------------------------


def _norm_merchant(value: Any) -> str:
    text = clean_text(value, 256).casefold()
    return re.sub(r"[^0-9a-z\u3040-\u30ff\u4e00-\u9fff]+", "", text)


def _merchant_similar(a: str, b: str) -> bool:
    if not a or not b:
        return True  # one side missing: not evidence of difference
    if a in b or b in a:
        return True
    return difflib.SequenceMatcher(None, a, b).ratio() >= 0.8


def pair_duplicates(
    records: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Label duplicate relations across a batch. Never deletes:
    callers decide assembly inclusion and must disclose exclusions.

    records: {index, artifact_id, fields|None, output_id|None}
    """
    relations: list[dict[str, Any]] = []
    for i, left in enumerate(records):
        for right in records[i + 1:]:
            lf, rf = left.get("fields") or {}, right.get("fields") or {}
            same_artifact = (
                left["artifact_id"] == right["artifact_id"]
            )
            same_output = (
                left.get("output_id")
                and left["output_id"] == right.get("output_id")
            )
            if same_artifact or same_output:
                relation, similarity = "exact_duplicate", 1.0
            else:
                same_date = (
                    lf.get("date") and lf.get("date") == rf.get("date")
                )
                same_total = (
                    isinstance(lf.get("total"), (int, float))
                    and lf.get("total") == rf.get("total")
                )
                currency_ok = (
                    not lf.get("currency") or not rf.get("currency")
                    or lf["currency"] == rf["currency"]
                )
                lm = _norm_merchant(lf.get("merchant"))
                rm = _norm_merchant(rf.get("merchant"))
                if same_date and same_total and currency_ok:
                    if _merchant_similar(lm, rm):
                        relation, similarity = "same_purchase_pair", 0.9
                    else:
                        relation, similarity = "possible_same_purchase", 0.6
                elif lm and lm == rm and currency_ok and (
                    lf.get("date") or rf.get("date")
                ):
                    relation, similarity = "same_template", 0.5
                else:
                    continue
            relations.append({
                "left_index": left["index"],
                "right_index": right["index"],
                "relation": relation,
                "similarity": similarity,
                "basis": (
                    "exact_hash" if same_artifact
                    else "same_output" if same_output
                    else "ocr_kv"
                ),
            })
    return relations


def exact_duplicate_exclusions(
    relations: list[dict[str, Any]],
    *,
    candidate_indices: set[int],
    already_excluded_indices: set[int] | None = None,
) -> tuple[set[int], list[dict[str, Any]]]:
    """Decide which exact duplicates may leave pack assembly (R1).

    Exclusion requires BOTH the same-artifact basis (``exact_hash``;
    two different originals that merely produced identical output
    are distinct evidence and stay) AND an earlier copy that is
    itself included (a candidate with usable output, not already
    excluded by date range or as an earlier duplicate). Otherwise
    the later copy is retained -- excluding it could remove the
    only usable copy from the pack. Returns (excluded, decisions);
    each decision is {left_index, right_index, earlier_index,
    later_index, action: excluded|retained|already_excluded,
    reason}."""
    already = set(already_excluded_indices or set())
    excluded: set[int] = set()
    decisions: list[dict[str, Any]] = []
    exact = [
        rel for rel in relations
        if rel.get("relation") == "exact_duplicate"
    ]
    exact.sort(key=lambda rel: (
        max(rel["left_index"], rel["right_index"]),
        min(rel["left_index"], rel["right_index"]),
    ))
    for rel in exact:
        earlier = min(rel["left_index"], rel["right_index"])
        later = max(rel["left_index"], rel["right_index"])
        if later in already or later in excluded:
            action, reason = "already_excluded", (
                "later_already_excluded"
            )
        elif rel.get("basis") != "exact_hash":
            action, reason = (
                "retained", "same_output_not_same_artifact",
            )
        elif earlier not in candidate_indices or earlier in excluded:
            action, reason = "retained", "earlier_not_included"
        else:
            action, reason = (
                "excluded", "same_artifact_earlier_included",
            )
            excluded.add(later)
        decisions.append({
            "left_index": rel["left_index"],
            "right_index": rel["right_index"],
            "earlier_index": earlier,
            "later_index": later,
            "action": action,
            "reason": reason,
        })
    return excluded, decisions


# -- PDF helpers ------------------------------------------------------------


def pdf_page_count(runner: Runner, artifact_id: str) -> int | None:
    try:
        import pikepdf
    except ImportError:
        return None
    try:
        with pikepdf.open(runner.artifact_path(artifact_id)) as pdf:
            return len(pdf.pages)
    except Exception:
        return None


def _pdf_escape(text: str) -> bytes:
    raw = text.encode("cp1252", errors="replace")
    return raw.replace(b"\\", b"\\\\").replace(b"(", b"\\(").replace(
        b")", b"\\)"
    )


def make_index_pdf(title: str, lines: list[str]) -> bytes:
    """Generated evidence index (standard Helvetica, ASCII-safe).

    Non-Latin field values are noted as living in the manifest rather
    than rendered as tofu; the manifest is the traceability record.
    """
    import io

    import pikepdf
    from pikepdf import Dictionary, Name

    wrapped: list[str] = []
    for line in lines:
        text = clean_text(line, 400)
        while len(text) > 96:
            wrapped.append(text[:96])
            text = "    " + text[96:]
        wrapped.append(text)
    pdf = pikepdf.new()
    font = pdf.make_indirect(Dictionary(
        Type=Name("/Font"), Subtype=Name("/Type1"),
        BaseFont=Name("/Helvetica"), Encoding=Name("/WinAnsiEncoding"),
    ))
    per_page = 46
    pages = [
        wrapped[i:i + per_page]
        for i in range(0, max(1, len(wrapped)), per_page)
    ] or [[]]
    for page_no, chunk in enumerate(pages):
        page = pdf.add_blank_page(page_size=(612, 792))
        page.Resources = Dictionary(Font=Dictionary(F1=font))
        ops = [b"BT /F1 13 Tf 48 744 Td"]
        heading = title if page_no == 0 else f"{title} (continued)"
        ops.append(b"(" + _pdf_escape(clean_text(heading, 96)) + b") Tj")
        ops.append(b"ET BT /F1 9.5 Tf 48 716 Td 13 TL")
        for line in chunk:
            ops.append(b"(" + _pdf_escape(line) + b") Tj T*")
        ops.append(b"ET")
        page.Contents = pdf.make_stream(b"\n".join(ops))
    buf = io.BytesIO()
    pdf.save(buf)
    return buf.getvalue()


def merge_pdfs(
    runner: Runner,
    source_ids: list[str],
    *,
    bookmark_titles: list[str] | None = None,
    label: str = "merged.pdf",
) -> str:
    """Merge PDFs via document_transform (chunked at its 100-source
    cap), optionally setting one bookmark per source."""
    if not source_ids:
        raise StepFailure("no_document", "no PDFs to assemble")
    if len(source_ids) == 1 and not bookmark_titles:
        return source_ids[0]
    counts = [pdf_page_count(runner, sid) for sid in source_ids]
    titles = bookmark_titles
    if titles is not None and (
        len(titles) != len(source_ids) or any(c is None for c in counts)
    ):
        runner.warn("bookmark_offsets_unavailable")
        titles = None

    def merge_chunk(ids: list[str], ship: bool) -> str:
        result = runner.call_op(
            "document_transform",
            {
                "sources": ids,
                "ops": [{
                    "op": "merge",
                    "preserve_bookmarks": titles is None,
                }],
            },
            source_ids=ids,
            label_prefix="assemble",
            ship_roles=(
                frozenset({"output"}) if ship else frozenset()
            ),
            role_map={"output": "output" if ship else "variant"},
        )
        out = result["data"].get("output_artifact_id")
        if not isinstance(out, str):
            raise StepFailure("worker_crashed",
                              "merge produced no output artifact")
        if ship:
            for entry in result["produced"]:
                if entry["artifact_id"] == out:
                    entry["label"] = label
            runner.promote_role(out, "output")
        return out

    ids = list(source_ids)
    while len(ids) > 100:
        chunked: list[str] = []
        for i in range(0, len(ids), 50):
            part = ids[i:i + 50]
            chunked.append(
                part[0] if len(part) == 1 else merge_chunk(part, False)
            )
        ids = chunked
    if titles is None:
        return merge_chunk(ids, True)
    merged = merge_chunk(ids, False)
    bookmarks = []
    offset = 1
    for title, count in zip(titles, counts):
        bookmarks.append({
            "title": clean_text(title, 128, "Document"),
            "page": offset,
            "level": 0,
        })
        offset += int(count or 1)
    result = runner.call_op(
        "document_transform",
        {
            "sources": [merged],
            "ops": [{
                "op": "bookmarks", "action": "set",
                "items": bookmarks,
            }],
        },
        source_ids=[merged],
        label_prefix="assemble",
        ship_roles=frozenset({"output"}),
    )
    out = result["data"].get("output_artifact_id")
    if not isinstance(out, str):
        raise StepFailure("worker_crashed",
                          "bookmark step produced no output artifact")
    runner.promote_role(out, "output")
    return out


def contact_sheet(
    runner: Runner, source_id: str, *, label: str
) -> str | None:
    """Render a contact sheet of the assembled output (<=16 pages)."""
    count = pdf_page_count(runner, source_id)
    args: dict[str, Any] = {
        "source": source_id, "contact_sheet": True, "dpi": 100,
    }
    if count is not None:
        args["pages"] = f"1-{min(16, max(1, count))}"
        if count > 16:
            runner.warn("contact_sheet_truncated_16_pages")
            runner.add_review(
                {
                    "item_id": "contact-sheet-truncated",
                    "stage": "contact_sheet",
                    "reason": (
                        f"contact sheet shows the first 16 of {count} "
                        "pages; the full output artifact is complete"
                    ),
                    "severity": "warning",
                },
                prefix=runner.recipe,
            )
    result = runner.call_op(
        "document_render",
        args,
        source_ids=[source_id],
        label_prefix="contact-sheet",
        ship_roles=frozenset({"contact_sheet", "render"}),
        role_map={"render": "contact_sheet"},
        retention_map={"read_cache": "derivative"},
    )
    for entry in result["produced"]:
        if entry["role"] == "contact_sheet" and entry["shipped"]:
            runner.promote_role(entry["artifact_id"], "contact_sheet")
            return entry["artifact_id"]
    data_id = result["data"].get("output_artifact_id")
    if isinstance(data_id, str):
        runner.promote_role(data_id, "contact_sheet")
        return data_id
    return None


def inspect_artifact(
    runner: Runner, artifact_id: str, *, label_prefix: str
) -> dict[str, Any]:
    args: dict[str, Any] = {"source": artifact_id}
    if runner.password_ref:
        args["password_ref"] = runner.password_ref
    result = runner.call_op(
        "document_inspect", args,
        source_ids=[artifact_id], label_prefix=label_prefix,
        ship_roles=frozenset(),
    )
    return result["data"]


def extract_text_chars(runner: Runner, artifact_id: str) -> int:
    args: dict[str, Any] = {
        "source": artifact_id, "include": ["text"],
        "max_bytes": 32768,
    }
    if runner.password_ref:
        args["password_ref"] = runner.password_ref
    result = runner.call_op(
        "document_extract", args,
        source_ids=[artifact_id], label_prefix="validate",
        ship_roles=frozenset(),
    )
    total = 0
    for block in result["data"].get("blocks") or []:
        if isinstance(block, dict):
            total += len(str(block.get("text") or ""))
    return total


# -- shared receipt processing (receipt_archive / tax_evidence_pack) -------


def _dewarp_summary_fields(manifest: dict, page: dict) -> dict:
    page_dewarp = page.get("dewarp") or {}
    return {
        "dewarp_engine": page_dewarp.get(
            "engine", manifest.get("dewarp_engine")
        ),
        "dewarp_applied": page_dewarp.get("applied"),
        "dewarp_reason": page_dewarp.get(
            "reason", page.get("dewarp_reason")
        ),
    }


def scan_dewarp_summary(scan: dict) -> dict | None:
    """Engine/applied/reason from a scan result's manifest, or None.

    Recipes that do not ship the scan manifest copy this into their
    per-input record, so a declined page still reports why.  Only
    the first page is summarized, matching the receipt path; the
    full per-page record stays in the scan manifest.
    """
    for entry in scan.get("produced") or []:
        if entry.get("role") != "manifest":
            continue
        try:
            manifest = json.loads(
                Path(entry["path"]).read_text(encoding="utf-8")
            )
            pages = manifest.get("pages") or []
            if pages:
                return _dewarp_summary_fields(manifest, pages[0])
        except (OSError, ValueError, KeyError):
            return None
    return None


def process_receipt_input(
    runner: Runner,
    inp: InputRef,
    *,
    step_id: str,
    languages: list[str],
    output_type: str,
    extract_kv: bool,
    variants: list[str],
    dewarp: str,
    dewarp_engine: str = "legacy",
    report_dewarp: bool = False,
    profile: str = "receipt",
    mask_card_digits: bool = True,
) -> dict[str, Any]:
    """Scan (image) + OCR/KV (or OCR a PDF directly) for one input.

    Returns {status, output_id, variant_ids, fields, ocr_reviews,
    scan_summary, ocr_summary}. Per-input failures are recorded as
    gaps here; the caller decides batch-level partial/failure.
    """
    result: dict[str, Any] = {
        "index": inp.index,
        "status": "failed",
        "output_id": None,
        "variant_ids": {},
        "fields": None,
        "ocr_reviews": [],
        "scan_summary": None,
        "ocr_summary": None,
    }
    ocr_source: str | None = None
    ocr_window = (0.0, 1.0)
    if inp.media_type.startswith("image/"):
        # Scan took the first half of this input slice; OCR ticks
        # must still advance done in the second half.
        ocr_window = (0.5, 1.0)
        scan_args: dict[str, Any] = {
            "sources": [inp.artifact_id],
            "profile": profile,
            "variants": variants,
            "dewarp": dewarp,
            "dewarp_engine": dewarp_engine,
            "assemble_pdf": True,
        }
        quad = runner.quad_override_for(inp)
        if quad is not None:
            scan_args["quad_overrides"] = {inp.artifact_id: quad}
        try:
            scan = runner.call_op(
                "scan_process", scan_args,
                source_ids=[inp.artifact_id],
                label_prefix=f"input-{inp.index}-scan",
                ship_roles=frozenset({"variant", "overlay"}),
                item_index=inp.index,
                item_count=len(runner.inputs),
                window=(0.0, 0.5),
            )
        except StepFailure as exc:
            runner.add_gap(
                step_id=step_id, error_code=exc.error_code,
                message=exc.message, input_index=inp.index,
                hint=exc.hint,
            )
            runner.set_input(inp.index, status="failed")
            return result
        data = scan["data"]
        for item in data.get("review_items") or []:
            runner.add_review(
                item, prefix=f"{runner.recipe}-scan",
                input_index=inp.index,
            )
        variant_ids = data.get("variant_artifact_ids") or {}
        result["variant_ids"] = {
            k: v for k, v in variant_ids.items()
            if isinstance(v, str) and ARTIFACT_RE.match(v)
        }
        for entry in scan["produced"]:
            if entry["role"] == "manifest":
                try:
                    manifest = json.loads(
                        Path(entry["path"]).read_text(encoding="utf-8")
                    )
                    pages = manifest.get("pages") or []
                    if pages:
                        page = pages[0]
                        summary = {
                            "decision": page.get("decision"),
                            "quad_source": page.get("quad_source"),
                            "dewarp_effective": page.get(
                                "dewarp_effective"
                            ),
                        }
                        if report_dewarp:
                            summary.update(
                                _dewarp_summary_fields(manifest, page)
                            )
                        result["scan_summary"] = summary
                except (OSError, ValueError):
                    pass
        ocr_source = (
            result["variant_ids"].get("archival_color")
            or next(iter(result["variant_ids"].values()), None)
            or data.get("output_artifact_id")
        )
        if not ocr_source:
            runner.add_gap(
                step_id=step_id, error_code="low_confidence_review",
                message=(
                    "scan abstained: no accepted crop for this input; "
                    "review the overlay and resume with a quad "
                    "override"
                ),
                input_index=inp.index,
            )
            runner.set_input(inp.index, status="needs_review")
            result["status"] = "needs_review"
            return result
    elif inp.media_type == "application/pdf":
        ocr_source = inp.artifact_id
        result["scan_summary"] = {"decision": "pdf_input_scan_skipped"}
    else:
        runner.add_gap(
            step_id=step_id, error_code="unsupported_format",
            message=(
                f"input media type {inp.media_type} is not a receipt "
                "image or PDF"
            ),
            input_index=inp.index,
            hint="convert HEIC/other formats before archiving",
        )
        runner.set_input(inp.index, status="failed")
        return result

    ocr_args: dict[str, Any] = {
        "source": ocr_source,
        "languages": languages,
        "engine": "auto",
        "mode": "skip_text",
        "output_type": output_type,
        "sidecars": [],
        "extract_kv": "receipt" if extract_kv else "none",
        "mask_card_digits": mask_card_digits,
    }
    if runner.password_ref:
        ocr_args["password_ref"] = runner.password_ref
    try:
        ocr = runner.call_op(
            "document_ocr", ocr_args,
            source_ids=[ocr_source],
            label_prefix=f"input-{inp.index}-ocr",
            ship_roles=frozenset({"output", "sidecar"}),
            role_map={"output": "variant"},
            item_index=inp.index,
            item_count=len(runner.inputs),
            window=ocr_window,
        )
    except StepFailure as exc:
        runner.add_gap(
            step_id=step_id, error_code=exc.error_code,
            message=exc.message, input_index=inp.index, hint=exc.hint,
        )
        fallback = (
            result["variant_ids"].get("archival_color")
            or next(iter(result["variant_ids"].values()), None)
        )
        if fallback:
            result["output_id"] = fallback
            result["status"] = "partial"
            runner.set_input(
                inp.index, status="partial", output_id=fallback
            )
        else:
            runner.set_input(inp.index, status="failed")
        return result
    data = ocr["data"]
    result["output_id"] = data.get("output_artifact_id")
    fields = data.get("extracted_fields")
    if isinstance(fields, dict):
        result["fields"] = _clean_fields(fields)
    result["ocr_reviews"] = list(data.get("review_items") or [])
    result["ocr_summary"] = {
        "pdfa_verdict": data.get("pdfa_verdict"),
        "needs_review": bool(data.get("needs_review")),
    }
    result["status"] = "completed"
    runner.set_input(
        inp.index, status="completed", output_id=result["output_id"]
    )
    return result


def _clean_fields(fields: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for name in KV_FIELDS:
        value = fields.get(name)
        if name == "merchant" and isinstance(value, str):
            value = clean_text(value, 256) or None
        elif name == "masked_payment_hint" and isinstance(value, str):
            value = clean_text(value, 64) or None
        out[name] = value
    items = fields.get("line_items")
    if isinstance(items, list):
        cleaned = []
        for item in items[:64]:
            if isinstance(item, dict):
                cleaned.append({
                    "name": clean_text(item.get("name"), 128),
                    "qty": item.get("qty"),
                    "unit_price": item.get("unit_price"),
                    "amount": item.get("amount"),
                })
        out["line_items"] = cleaned
    return out


def flush_ocr_reviews(
    runner: Runner,
    results: list[dict[str, Any]],
    *,
    prefix: str,
) -> None:
    for res in results:
        for item in res.get("ocr_reviews") or []:
            runner.add_review(
                item, prefix=prefix, input_index=res["index"]
            )
        res["ocr_reviews"] = []


# -- manifest -----------------------------------------------------------------


def build_manifest_bytes(
    runner: Runner,
    *,
    output_artifact_id: str | None,
    contact_sheet_artifact_id: str | None,
    extra: dict[str, Any] | None = None,
) -> bytes:
    # B1 prune/mark: ids dropped at the produced cap must not dangle
    # as if shipped. References to them are pruned from output /
    # variant / sidecar / step / overlay fields and marked in
    # dropped_* fields plus the top-level produced_cap_dropped list.
    dropped_entries = [
        entry for digest, entry in runner.dropped_produced.items()
        if digest not in runner.produced
    ]
    dropped_ids = {entry["artifact_id"] for entry in dropped_entries}
    steps = []
    for declared in runner.steps_declared:
        rec = runner.step_records.get(declared["step_id"])
        if rec is None:
            steps.append({
                "step_id": declared["step_id"],
                "name": declared["name"],
                "status": "skipped",
                "duration_ms": 0,
                "input_artifact_ids": [],
                "output_artifact_ids": [],
                "warnings": [],
            })
        else:
            record = rec.record()
            pruned = [
                aid for aid in record["output_artifact_ids"]
                if aid in dropped_ids
            ]
            if pruned:
                record["output_artifact_ids"] = [
                    aid for aid in record["output_artifact_ids"]
                    if aid not in dropped_ids
                ]
                record["dropped_output_artifact_ids"] = pruned
            steps.append(record)
    per_input = copy.deepcopy(runner.per_input)
    for rec in per_input:
        pruned_outputs = [
            aid for aid in rec.get("output_artifact_ids") or []
            if aid in dropped_ids
        ]
        if pruned_outputs:
            rec["output_artifact_ids"] = [
                aid for aid in rec["output_artifact_ids"]
                if aid not in dropped_ids
            ]
            rec["dropped_output_artifact_ids"] = pruned_outputs
            if rec.get("status") == "completed":
                rec["status"] = "partial"
        for field_name, dropped_field in (
            ("variant_artifact_ids", "dropped_variant_artifact_ids"),
            ("sidecar_artifact_ids", "dropped_sidecar_artifact_ids"),
        ):
            mapping = rec.get(field_name)
            if isinstance(mapping, dict):
                pruned_map = {
                    key: aid for key, aid in mapping.items()
                    if aid in dropped_ids
                }
                if pruned_map:
                    rec[field_name] = {
                        key: aid for key, aid in mapping.items()
                        if aid not in dropped_ids
                    }
                    rec[dropped_field] = pruned_map
        if rec["status"] == "pending":
            rec["status"] = (
                "completed" if rec["output_artifact_ids"] else "failed"
            )
    review_items = copy.deepcopy(runner.review_items)
    for item in review_items:
        if item.get("overlay_artifact_id") in dropped_ids:
            item["dropped_overlay_artifact_id"] = item.pop(
                "overlay_artifact_id"
            )
    manifest: dict[str, Any] = {
        "schema": "document_pipeline.manifest.v1",
        "recipe": runner.recipe,
        "job_id": runner.job_id,
        "resumed_from_job_id": runner.resume_from_job,
        "partial": runner.partial,
        "inputs": [
            {
                "index": inp.index,
                "artifact_id": inp.artifact_id,
                "bytes": inp.bytes,
                "media_type": inp.media_type,
            }
            for inp in runner.inputs
        ],
        "params": runner.params_public,
        "steps": steps,
        "per_input": per_input,
        "gaps": runner.gaps,
        "review_items": review_items,
        "review_items_dropped": runner.review_dropped,
        "warnings": runner.warnings,
        "field_overrides_applied": runner.field_overrides_applied,
        "quad_override_keys_used": sorted(runner.quad_keys_used),
        "output_artifact_id": (
            None if output_artifact_id in dropped_ids
            else output_artifact_id
        ),
        "contact_sheet_artifact_id": (
            None if contact_sheet_artifact_id in dropped_ids
            else contact_sheet_artifact_id
        ),
        "outputs": [
            p.manifest_ref()
            for p in sorted(
                runner.produced.values(),
                key=lambda p: (ROLE_PRIORITY.get(p.role, 9), p.rel_path),
            )
        ],
        "content_warning": "untrusted_document_text",
    }
    if extra:
        manifest.update(extra)
    manifest["produced_cap_dropped"] = [
        {
            "artifact_id": entry["artifact_id"],
            "role": entry["role"],
            "roles": list(entry["roles"]),
            "label": entry["label"],
            "bytes": entry["bytes"],
            "reason": entry["reason"],
        }
        for entry in dropped_entries
    ]
    raw = json.dumps(
        manifest, ensure_ascii=False, sort_keys=True, indent=1
    ).encode("utf-8")
    if len(raw) > (4 << 20):
        # Fit by dropping line items first (largest optional payload).
        for rec in manifest["per_input"]:
            fields = rec.get("extracted_fields")
            if isinstance(fields, dict):
                fields.pop("line_items", None)
        raw = json.dumps(
            manifest, ensure_ascii=False, sort_keys=True, indent=1
        ).encode("utf-8")
    return raw
