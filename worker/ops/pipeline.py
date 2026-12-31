"""document_pipeline op (U2.6 core 5 + U3.4 v1.1 5 recipes).

Thin dispatcher over ``worker/recipes/core_*.py`` and
``worker/recipes/v11_*.py``. Each recipe is a strictly static
declarative step graph composing verified ops; document text is
data only and is never executed, interpreted as a step, or used to
select parameters. Recipes whose step tools have not landed in
this worker build (image_stitch/form_fill until U3.1/U3.2 merge)
gap/fail ``missing_dependency`` explicitly, never silently.

Review-resume: ``resume_from_job`` must name a completed parent
``document_pipeline`` job whose manifest recipe and ordered input
artifact ids exactly match this job (parent hash match). The Go
handler verifies the same invariant preflight; the worker re-verifies
against the parent manifest in the artifacts dir because the worker
never trusts its caller. ``overrides`` (quad/field) are applied by
the recipe and anything not consumed becomes an explicit gap.

publish_clean redact_targets run the U3.3 document_redact
fresh-PDF rebuild per input (preview binding verified Go-side).
Synthetic fixtures only in tests; private receipts stay post-U2.7.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import math
import re
import sys
from datetime import date
from pathlib import Path
from typing import Any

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

OP_SPEC = {"tool": "document_pipeline", "slot": "heavy"}

CORE_RECIPES = (
    "receipt_archive", "photo_scan", "searchable_pdf",
    "tax_evidence_pack", "publish_clean",
)
V11_RECIPES = (
    "book_scan", "stitch_and_ocr", "form_fill_batch",
    "image_batch", "filing_proposal",
)
MAX_INPUTS = 100
ARTIFACT_RE = re.compile(r"\Asha256:[0-9a-f]{64}\Z")
JOB_RE = re.compile(r"\Ajob_[A-Za-z0-9_-]{8,64}\Z")
PASSWORD_REF_RE = re.compile(r"\A[A-Za-z0-9._-]{1,128}\Z")

_LANGUAGES = {"auto", "ja", "en", "zh", "ko", "jpn", "eng", "chi_sim",
              "jpn-vert", "jpn_vert"}
_VARIANTS = {"archival_color", "enhanced_gray", "bw_sauvola",
             "rectified_raw"}
_STRIP = {
    "javascript", "openaction", "metadata", "xmp", "attachments",
    "embedded_files", "annotations", "thumbnails", "outlines",
    "acroform", "hidden_layers",
}
_SIDECARS = {"txt", "json", "hocr", "alto", "tsv"}
_ENGINES = {"auto", "rapidocr_small", "rapidocr_medium", "tesseract"}

# key -> (kind, default-or-None, enum-or-None). Defaults mirror
# worker/proto.py _PIPELINE_PARAMS_DEFAULTS; the supervisor passes
# raw args, so the pipeline materializes them itself.
_PARAM_SPECS: dict[str, dict[str, tuple[str, Any, Any]]] = {
    "receipt_archive": {
        "languages": ("languages", None, None),
        "output_type": ("enum", "pdfa-2b", {"pdfa-2b", "pdf"}),
        "variants": ("variants", None, None),
        "dewarp": ("enum", "auto", {"auto", "off", "force"}),
        "dewarp_engine": ("enum", "legacy",
                          {"legacy", "elastic", "fragment"}),
        "extract_kv": ("bool", True, None),
        "assemble_pdf": ("bool", True, None),
        "contact_sheet": ("bool", True, None),
        "mask_card_digits": ("bool", True, None),
    },
    "photo_scan": {
        "variants": ("variants", None, None),
        "dewarp": ("enum", "auto", {"auto", "off", "force"}),
        "dewarp_engine": ("enum", "legacy",
                          {"legacy", "elastic", "fragment"}),
        "assemble_pdf": ("bool", True, None),
        "enhance_color": ("bool", True, None),
        "contact_sheet": ("bool", True, None),
    },
    "searchable_pdf": {
        "languages": ("languages", None, None),
        "engine": ("enum", "auto", _ENGINES),
        "ocr_mode": ("enum", "skip_text",
                     {"skip_text", "redo_ocr", "force_ocr"}),
        "output_type": ("enum", "pdfa-2b", {"pdfa-2b", "pdf"}),
        "sidecars": ("sidecars", None, None),
        "mask_card_digits": ("bool", True, None),
    },
    "tax_evidence_pack": {
        "languages": ("languages", None, None),
        "date_from": ("date", None, None),
        "date_to": ("date", None, None),
        "label": ("label", None, None),
        "detect_duplicates": ("bool", True, None),
        "include_originals_index": ("bool", True, None),
        "output_type": ("enum", "pdfa-2b", {"pdfa-2b", "pdf"}),
    },
    "publish_clean": {
        "strip": ("strip", None, None),
        "optimize_profile": ("enum", "lossless",
                             {"lossless", "balanced", "compact"}),
        "linearize": ("bool", True, None),
        "redact_targets": ("redact_targets", None, None),
        "preview_artifact_id": ("artifact", None, None),
        "preview_binding_hash": ("binding", None, None),
        "explicit_bboxes_only": ("bool", False, None),
    },
    # v1.1 recipes (U3.4); defaults mirror proto.py
    # _PIPELINE_PARAMS_DEFAULTS.
    "book_scan": {
        "languages": ("languages", None, None),
        "dewarp": ("enum", "auto", {"auto", "off", "force"}),
        "dewarp_engine": ("enum", "legacy",
                          {"legacy", "elastic", "fragment"}),
        "split_two_up": ("bool", False, None),
        "detect_blank_pages": ("bool", True, None),
        "variants": ("variants", None, None),
        "output_type": ("enum", "pdfa-2b", {"pdfa-2b", "pdf"}),
    },
    "stitch_and_ocr": {
        "stitch_mode": ("enum", "long_receipt",
                        {"long_receipt", "document_tile", "panorama"}),
        "ordered": ("bool", True, None),
        "stitch_engine": ("enum", "constrained",
                          {"constrained", "opencv_scans"}),
        "languages": ("languages", None, None),
        "extract_kv": ("enum", "receipt", {"none", "receipt"}),
        "output_type": ("enum", "pdfa-2b", {"pdfa-2b", "pdf"}),
    },
    "form_fill_batch": {
        "template_artifact_id": ("artifact", None, None),
        "records": ("records", None, None),
        "appearance_strategy": (
            "enum", None,
            {"auto_cjk", "overlay_flatten", "need_appearances"},
        ),
        "flatten": ("bool", False, None),
        "allow_invalidate_signatures": ("bool", False, None),
        "render_verify": ("bool", True, None),
    },
    "image_batch": {
        "ops": ("image_ops", None, None),
        "preserve_icc": ("bool", True, None),
        "contact_sheet": ("bool", False, None),
    },
    "filing_proposal": {
        "languages": ("languages", None, None),
        "existing_folders": ("folders", None, None),
        "naming_pattern": ("pattern", None, None),
        "check_duplicates": ("bool", True, None),
        "ocr_as_needed": ("bool", True, None),
    },
}

_IMAGE_OPS = {
    "convert", "resize", "crop", "rotate", "thumbnail",
    "contact_sheet", "phash", "blur_region", "strip_metadata",
    "optimize_for_llm",
}
_REQUIRED_PARAMS = {
    "form_fill_batch": ("records",),
    "image_batch": ("ops",),
}


def _fail(code: str, message: str, hint: str | None = None) -> None:
    raise OpError(code, message, hint=hint)


def _load(cache_key: str, path: Path) -> Any:
    cached = sys.modules.get(cache_key)
    if cached is not None and Path(
        getattr(cached, "__file__", "")
    ).resolve() == path.resolve():
        return cached
    spec = importlib.util.spec_from_file_location(cache_key, path)
    if spec is None or spec.loader is None:
        _fail("missing_dependency", f"recipe module {path.name} missing")
    module = importlib.util.module_from_spec(spec)
    sys.modules[cache_key] = module
    spec.loader.exec_module(module)
    return module


def _common() -> Any:
    path = (
        Path(__file__).resolve().parent.parent
        / "recipes" / "core_common.py"
    )
    return _load("u26_core_common", path)


def _recipe_module(recipe: str) -> Any:
    prefix = "v11" if recipe in V11_RECIPES else "core"
    path = (
        Path(__file__).resolve().parent.parent
        / "recipes" / f"{prefix}_{recipe}.py"
    )
    return _load(f"u26_{prefix}_{recipe}", path)


def _validate_params(
    recipe: str, raw: Any
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Return (params with defaults, public manifest params).

    Public params minimize redact targets to kinds/pages/rects plus
    a query hash; binding hashes and query text never enter the
    manifest.
    """
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        _fail("validation_failed", "params must be an object")
    spec = _PARAM_SPECS[recipe]
    unknown = sorted(set(raw) - set(spec))
    if unknown:
        _fail(
            "validation_failed",
            f"params for {recipe} do not accept: {', '.join(unknown)}",
        )
    params: dict[str, Any] = {}
    for key, (kind, default, enum) in spec.items():
        if key not in raw or raw[key] is None:
            if default is not None:
                params[key] = default
            continue
        value = raw[key]
        if kind == "bool":
            if not isinstance(value, bool):
                _fail("validation_failed", f"params.{key} must be boolean")
        elif kind == "enum":
            if value not in enum:
                _fail("validation_failed",
                      f"params.{key} must be one of {sorted(enum)}")
        elif kind in ("languages", "variants", "strip", "sidecars"):
            allowed = {
                "languages": _LANGUAGES, "variants": _VARIANTS,
                "strip": _STRIP, "sidecars": _SIDECARS,
            }[kind]
            if (
                not isinstance(value, list) or not value
                or len(value) > 16
                or any(v not in allowed for v in value)
                or len(set(value)) != len(value)
            ):
                _fail(
                    "validation_failed",
                    f"params.{key} must be a non-empty list of "
                    f"{sorted(allowed)} without duplicates",
                )
            value = list(value)
        elif kind == "date":
            try:
                parsed = date.fromisoformat(str(value))
            except ValueError:
                _fail("validation_failed",
                      f"params.{key} must be YYYY-MM-DD")
            if parsed.isoformat() != value:
                _fail("validation_failed",
                      f"params.{key} must be YYYY-MM-DD")
        elif kind == "label":
            if not isinstance(value, str) or len(value) > 256:
                _fail("validation_failed",
                      "params.label must be a string up to 256 chars")
        elif kind == "artifact":
            if not isinstance(value, str) or not ARTIFACT_RE.match(value):
                _fail("validation_failed",
                      f"params.{key} must be an artifact id")
        elif kind == "binding":
            if not isinstance(value, str) or not re.fullmatch(
                r"[0-9a-f]{64}", value
            ):
                _fail("validation_failed",
                      "params.preview_binding_hash must be a sha256 hex")
        elif kind == "records":
            if (
                not isinstance(value, list)
                or not 1 <= len(value) <= 500
                or any(not isinstance(r, dict) or not r
                       or len(r) > 500 for r in value)
            ):
                _fail("validation_failed",
                      "params.records must be 1..500 non-empty "
                      "field-value objects")
            for record in value:
                for field_name, field_value in record.items():
                    if (
                        not isinstance(field_name, str)
                        or not 1 <= len(field_name) <= 256
                        or not isinstance(
                            field_value,
                            (str, int, float, bool, type(None)))
                        or (isinstance(field_value, str)
                            and len(field_value) > 4096)
                        or (isinstance(field_value, float)
                            and not math.isfinite(field_value))
                    ):
                        _fail("validation_failed",
                              "params.records values must be "
                              "scalars (strings up to 4096 chars)")
        elif kind == "image_ops":
            if (
                not isinstance(value, list)
                or not 1 <= len(value) <= 32
                or any(not isinstance(o, dict)
                       or o.get("op") not in _IMAGE_OPS
                       for o in value)
            ):
                _fail("validation_failed",
                      "params.ops must be 1..32 image ops")
        elif kind == "folders":
            if (
                not isinstance(value, list) or len(value) > 500
                or any(not isinstance(v, str)
                       or not 1 <= len(v) <= 256 for v in value)
            ):
                _fail("validation_failed",
                      "params.existing_folders must be up to 500 "
                      "folder names")
            value = list(value)
        elif kind == "pattern":
            if (
                not isinstance(value, str)
                or not 1 <= len(value) <= 128
                or any(c in value for c in "/\\\x00")
                or ".." in value
            ):
                _fail("validation_failed",
                      "params.naming_pattern must be a plain "
                      "filename pattern without path separators")
        elif kind == "redact_targets":
            if not isinstance(value, list) or not value or len(value) > 256:
                _fail("validation_failed",
                      "params.redact_targets must be a non-empty list")
            for target in value:
                if not isinstance(target, dict) or target.get("kind") not in (
                    "text", "regex", "pii", "bbox", "field",
                ):
                    _fail("validation_failed",
                          "redact target kind must be "
                          "text|regex|pii|bbox|field")
        params[key] = value
    for required in _REQUIRED_PARAMS.get(recipe, ()):
        if required not in params:
            _fail("validation_failed",
                  f"params.{required} is required for {recipe}")
    if recipe == "tax_evidence_pack":
        if params.get("date_from") and params.get("date_to") and (
            params["date_from"] > params["date_to"]
        ):
            _fail("validation_failed",
                  "params.date_from must not be after params.date_to")
    public = dict(params)
    if "preview_binding_hash" in public:
        public["preview_binding_hash"] = "(present)"
    if public.get("redact_targets"):
        minimized = []
        for target in public["redact_targets"]:
            entry = {"kind": target.get("kind")}
            if isinstance(target.get("page"), int):
                entry["page"] = target["page"]
            if isinstance(target.get("rect"), list):
                entry["rect"] = target["rect"]
            query = target.get("query")
            if isinstance(query, str):
                entry["query_sha256"] = hashlib.sha256(
                    query.encode("utf-8")
                ).hexdigest()
            minimized.append(entry)
        public["redact_targets"] = minimized
    if isinstance(public.get("label"), str):
        public["label"] = _common().clean_text(public["label"], 256)
    if isinstance(public.get("records"), list):
        # Record values are caller data; the manifest keeps only
        # the count and field names, never the values.
        field_names = sorted({
            name for record in public["records"]
            for name in record
        })[:128]
        public["records"] = {
            "count": len(public["records"]),
            "field_names": [
                _common().clean_text(name, 128)
                for name in field_names
            ],
        }
    if isinstance(public.get("existing_folders"), list):
        public["existing_folders"] = [
            _common().clean_text(name, 256)
            for name in public["existing_folders"][:500]
        ]
    if isinstance(public.get("naming_pattern"), str):
        public["naming_pattern"] = _common().clean_text(
            public["naming_pattern"], 128)
    return params, public


def _validate_overrides(raw: Any) -> dict[str, Any]:
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        _fail("validation_failed", "overrides must be an object")
    unknown = sorted(set(raw) - {"quad_overrides", "field_overrides"})
    if unknown:
        _fail("validation_failed",
              f"overrides do not accept: {', '.join(unknown)}")
    quads = raw.get("quad_overrides") or {}
    if not isinstance(quads, dict) or len(quads) > MAX_INPUTS:
        _fail("validation_failed", "quad_overrides must be an object")
    for key, quad in quads.items():
        if not isinstance(quad, list) or len(quad) != 4:
            _fail("validation_failed",
                  "each quad override needs exactly 4 points")
        for point in quad:
            if (
                not isinstance(point, list) or len(point) != 2
                or any(
                    not isinstance(v, (int, float))
                    or isinstance(v, bool) or not math.isfinite(v)
                    for v in point
                )
            ):
                _fail("validation_failed",
                      "quad override points must be finite [x, y] pairs")
    fields = raw.get("field_overrides") or {}
    if not isinstance(fields, dict) or len(fields) > 512:
        _fail("validation_failed", "field_overrides must be an object")
    for key, value in fields.items():
        if not isinstance(key, str) or len(key) > 160:
            _fail("validation_failed", "field override key too long")
        if isinstance(value, str) and len(value) > 4096:
            _fail("validation_failed", "field override value too long")
        if not isinstance(value, (str, int, float, bool, type(None))):
            _fail("validation_failed",
                  "field override values must be scalars")
        if isinstance(value, float) and not math.isfinite(value):
            _fail("validation_failed",
                  "field override values must be finite")
    return {"quad_overrides": quads, "field_overrides": fields}


def _verify_resume_parent(
    ctx: Any, resume_from_job: str, recipe: str, input_ids: list[str]
) -> None:
    """Parent hash match: completed parent manifest, same recipe,
    ordered input artifact ids identical. Generic failure only."""
    root = Path(ctx.artifacts_dir)
    path = root / "manifests" / f"{resume_from_job}.json"
    generic = (
        "resume_from_job does not name a completed document_pipeline "
        "job with the same recipe and inputs"
    )
    for part in (root, root / "manifests", path):
        if part.is_symlink() or not part.exists():
            _fail("validation_failed", generic,
                  hint="resume from the completed job that produced "
                  "the review items, with identical inputs")
    if not path.is_file() or path.stat().st_size > (8 << 20):
        _fail("validation_failed", generic)
    try:
        manifest = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        _fail("validation_failed", generic)
    if not isinstance(manifest, dict):
        _fail("validation_failed", generic)
    # R3: a completed parent job manifest (Go docstore shape) always
    # carries schema_version 1 and a non-empty outputs list of
    # artifact refs; a manifest without them is not a completed
    # pipeline job, whatever its recipe/inputs claim.
    outputs = manifest.get("outputs")
    outputs_ok = (
        isinstance(outputs, list)
        and bool(outputs)
        and all(
            isinstance(entry, dict)
            and isinstance(entry.get("artifact_id"), str)
            and ARTIFACT_RE.match(entry["artifact_id"])
            for entry in outputs
        )
    )
    if (
        type(manifest.get("schema_version")) is not int
        or manifest.get("schema_version") != 1
        or not outputs_ok
        or not isinstance(manifest.get("inputs"), list)
    ):
        _fail("validation_failed", generic,
              hint="resume from the completed job that produced "
              "the review items, with identical inputs")
    parent_inputs = []
    for entry in manifest.get("inputs") or []:
        if isinstance(entry, dict):
            parent_inputs.append(entry.get("artifact_id"))
        elif isinstance(entry, str):
            parent_inputs.append(entry)
    # Ordered unique inputs: the Go job manifest cannot repeat an
    # (artifact, role) ref, so duplicate batch inputs collapse to
    # first-seen order on both sides of the comparison.
    unique_inputs = list(dict.fromkeys(input_ids))
    if (
        manifest.get("job_id") != resume_from_job
        or manifest.get("tool") != "document_pipeline"
        or manifest.get("recipe") != recipe
        or parent_inputs != unique_inputs
    ):
        _fail("validation_failed", generic,
              hint="resume requires the same recipe and the same "
              "inputs in the same order as the parent job")


def run(ctx: Any) -> dict[str, Any]:
    args = ctx.args or {}
    if not isinstance(args, dict):
        _fail("validation_failed", "pipeline args must be an object")
    unknown = sorted(set(args) - {
        "recipe", "inputs", "params", "resume_from_job", "overrides",
        "password_ref", "idempotency_key", "wait_ms", "_ack",
    })
    if unknown:
        _fail("validation_failed",
              f"document_pipeline does not accept: {', '.join(unknown)}")
    recipe = args.get("recipe")
    if recipe not in CORE_RECIPES and recipe not in V11_RECIPES:
        _fail("validation_failed", f"unknown recipe {recipe!r}")
    inputs = args.get("inputs")
    if not isinstance(inputs, list) or not inputs:
        _fail("validation_failed", "inputs must be a non-empty list")
    if len(inputs) > MAX_INPUTS:
        _fail(
            "resource_limit",
            f"{recipe} accepts at most {MAX_INPUTS} inputs per job",
            hint="split the batch into multiple pipeline jobs",
        )
    for aid in inputs:
        if not isinstance(aid, str) or not ARTIFACT_RE.match(aid):
            _fail(
                "validation_failed",
                "inputs must be artifact ids; host paths are "
                "normalized by the supervisor before dispatch",
            )
    resume_from_job = args.get("resume_from_job")
    if resume_from_job is not None and (
        not isinstance(resume_from_job, str)
        or not JOB_RE.match(resume_from_job)
    ):
        _fail("validation_failed", "resume_from_job must be a job id")
    password_ref = args.get("password_ref")
    if password_ref is not None and (
        not isinstance(password_ref, str)
        or not PASSWORD_REF_RE.match(password_ref)
    ):
        _fail("validation_failed", "password_ref is malformed")
    params, params_public = _validate_params(recipe, args.get("params"))
    overrides = _validate_overrides(args.get("overrides"))
    if resume_from_job:
        _verify_resume_parent(ctx, resume_from_job, recipe, inputs)

    common = _common()
    module = _recipe_module(recipe)
    runner = common.Runner(
        ctx,
        recipe=recipe,
        input_ids=list(inputs),
        params=params,
        params_public=params_public,
        overrides=overrides,
        password_ref=password_ref,
        resume_from_job=resume_from_job,
        steps=module.STEPS,
    )
    try:
        try:
            outcome = module.run(runner, common)
        except common.StepFailure as exc:
            _fail(exc.error_code, exc.message, hint=exc.hint)
        output_id = outcome.get("output_artifact_id")
        contact_id = outcome.get("contact_sheet_artifact_id")
        if not isinstance(output_id, str) or not ARTIFACT_RE.match(
            output_id
        ):
            _fail("worker_crashed",
                  f"{recipe} produced no output artifact")
        # B1: essential artifacts ship through their reserved cap
        # slots even when an earlier step produced them as a
        # non-essential role and the cap dropped them (single-source
        # assemble fallback, contact-sheet render). Failure to ship
        # the output degrades to a shipped variant with an explicit
        # gap; failure to ship the contact sheet/manifest degrades
        # to partial completion without it -- never a lost job.
        try:
            output_id = runner.ensure_shipped(
                output_id, role="output", label="output.pdf",
            )
        except common.StepFailure as exc:
            runner.add_gap(
                step_id="output", error_code=exc.error_code,
                message=(
                    f"assembled output could not be shipped: "
                    f"{exc.message}; a shipped per-input artifact "
                    "is the output instead"
                ),
                hint=exc.hint,
            )
            shipped = list(runner.produced.values())
            fallback = next(
                (p for p in shipped
                 if p.media_type == "application/pdf"
                 and p.role in ("variant", "output")),
                next(
                    (p for p in shipped
                     if p.role in ("variant", "output")),
                    None,
                ),
            )
            if fallback is None:
                _fail(exc.error_code, exc.message, hint=exc.hint)
            output_id = fallback.artifact_id
            runner.promote_role(output_id, "output")
        if contact_id:
            try:
                contact_id = runner.ensure_shipped(
                    contact_id, role="contact_sheet",
                    label="contact-sheet.png",
                )
            except common.StepFailure as exc:
                runner.add_gap(
                    step_id="contact_sheet",
                    error_code=exc.error_code,
                    message=(
                        f"contact sheet could not be shipped: "
                        f"{exc.message}"
                    ),
                    hint=exc.hint,
                )
                contact_id = None
        manifest_bytes = common.build_manifest_bytes(
            runner,
            output_artifact_id=output_id,
            contact_sheet_artifact_id=contact_id,
            extra=outcome.get("extra_manifest"),
        )
        try:
            manifest_id = runner.add_produced_bytes(
                manifest_bytes,
                media_type="application/json",
                role="manifest",
                retention="derivative",
                label="pipeline-manifest.json",
            )
        except common.StepFailure as exc:
            manifest_id = None
            runner.add_gap(
                step_id="manifest", error_code=exc.error_code,
                message=(
                    f"pipeline manifest could not be shipped: "
                    f"{exc.message}; the output artifact remains "
                    "available"
                ),
                hint=exc.hint,
            )
        steps_done, steps_total = runner.steps_done_total()
        data: dict[str, Any] = {
            "job_id": runner.job_id,
            "state": "completed",
            "recipe": recipe,
            "partial": runner.partial,
            "output_artifact_id": output_id,
            "steps_done": steps_done,
            "steps_total": steps_total,
            "needs_review": bool(runner.review_items),
            "review_items": runner.review_items,
            "content_warning": "untrusted_document_text",
        }
        if manifest_id:
            data["manifest_artifact_id"] = manifest_id
        if contact_id:
            data["contact_sheet_artifact_id"] = contact_id
        return {"data": data, "produced_files": runner.produced_entries()}
    finally:
        runner.cleanup()
