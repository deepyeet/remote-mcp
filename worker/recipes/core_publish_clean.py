"""publish_clean: inspect -> redact gate -> sanitize -> optimize ->
verify -> assemble.

Redaction targets run the U3.3 document_redact fresh-PDF rebuild
per PDF input (preview then apply, or direct apply for
explicit_bboxes_only) before sanitize; the pipeline-level preview
binding is verified Go-side against the stored preview record
before dispatch. Targeted publish_clean is all-or-nothing: if
any input is not a PDF, any input's redaction or sanitize fails,
assembly fails, or verification finds a page-count change, the
whole job fails and nothing ships -- a partial cleaned set must
not be publishable as if it were the whole set, and an input
that could not be redacted (image/textless pages included:
document_redact OCR-locates them or burns them whole) must not
be silently dropped around. Batch targets legitimately match
in some inputs and not others, so per-input text/regex no-match
is allowed, but a text/regex target matching in NO input fails
the job (batch-level typo guard). Untargeted publish_clean keeps
the general partial-batch contract. Sanitize is not redaction
(U2.5). Static declarative step graph; document text is never
executed.
"""

from __future__ import annotations

from typing import Any

STEPS = (
    {"step_id": "inspect", "name": "inspect inputs",
     "tools": ("document_inspect",)},
    {"step_id": "redact", "name": "redact targets (fresh rebuild)",
     "tools": ("document_redact",)},
    {"step_id": "sanitize", "name": "sanitize per input",
     "tools": ("document_sanitize",)},
    {"step_id": "optimize", "name": "optimize + linearize",
     "tools": ("document_transform",)},
    {"step_id": "verify", "name": "verify cleaned output",
     "tools": ("document_inspect",)},
    {"step_id": "assemble", "name": "assemble cleaned PDF",
     "tools": ("document_transform",)},
)

DEFAULT_STRIP = [
    "javascript", "openaction", "metadata", "xmp", "attachments",
    "embedded_files", "thumbnails",
]


def run(runner: Any, common: Any) -> dict[str, Any]:
    params = runner.params
    with runner.step("inspect") as step:
        for inp in runner.inputs:
            if inp.media_type != "application/pdf":
                continue
            try:
                data = common.inspect_artifact(
                    runner, inp.artifact_id,
                    label_prefix=f"input-{inp.index}-inspect",
                )
                runner.set_input(inp.index, extra={
                    "inspect": {
                        "doc_class": data.get("doc_class"),
                        "page_count": data.get("page_count"),
                        "encrypted": bool(data.get("encrypted")),
                        "has_signatures": bool(
                            data.get("has_signatures")
                        ),
                        "has_hidden_text": bool(
                            data.get("has_hidden_text")
                        ),
                    },
                })
            except common.StepFailure as exc:
                runner.warn(
                    f"inspect_failed_input_{inp.index}:{exc.error_code}"
                )
                step.status = "partial"

    # Current artifact per input; redaction replaces it before
    # sanitize so sanitize/optimize only ever see the burned
    # fresh rebuild, never the original.
    current_ids = {inp.index: inp.artifact_id for inp in runner.inputs}
    redact_failed: set[int] = set()
    redacted_ok: set[int] = set()
    redact_targets = params.get("redact_targets")
    targeted = bool(redact_targets)
    with runner.step("redact") as step:
        targets = redact_targets
        if not targets:
            step.status = "skipped"
        else:
            explicit_bboxes = bool(
                params.get("explicit_bboxes_only")
            ) and all(t.get("kind") == "bbox" for t in targets)
            total_regions = 0
            matched_indexes: set[int] = set()
            failure_codes: list[str] = []
            for inp in runner.inputs:
                if inp.media_type != "application/pdf":
                    runner.add_gap(
                        step_id="redact",
                        error_code="unsupported_format",
                        message=(
                            "publish_clean redact_targets need a "
                            f"PDF input; input {inp.index} is "
                            f"{inp.media_type}; targeted "
                            "publish_clean is all-or-nothing"
                        ),
                        input_index=inp.index,
                        hint="convert images with photo_scan or "
                        "searchable_pdf first",
                    )
                    runner.set_input(inp.index, status="failed")
                    redact_failed.add(inp.index)
                    failure_codes.append("unsupported_format")
                    step.status = "partial"
                    continue
                base_args: dict[str, Any] = {
                    "source": inp.artifact_id,
                    "targets": targets,
                    "scope": "affected_pages",
                    "dpi": 300,
                    "re_ocr": True,
                    # Batch targets may match in some inputs
                    # only; the batch-level typo guard below
                    # replaces the per-input no-match failure.
                    "_allow_no_match": True,
                }
                if runner.password_ref:
                    base_args["password_ref"] = runner.password_ref
                try:
                    if explicit_bboxes:
                        apply_args = {
                            **base_args,
                            "mode": "apply",
                            "explicit_bboxes_only": True,
                        }
                    else:
                        # Mechanical per-input preview: the user
                        # approval gate is the pipeline preview
                        # binding verified Go-side; this preview
                        # binds this input's exact rebuild and is
                        # never shipped (private store only).
                        preview = runner.call_op(
                            "document_redact",
                            {**base_args, "mode": "preview"},
                            source_ids=[inp.artifact_id],
                            label_prefix=(
                                f"input-{inp.index}-redact-preview"
                            ),
                            ship_roles=frozenset(),
                        )
                        preview_data = preview["data"]
                        apply_args = {
                            **base_args,
                            "mode": "apply",
                            "preview_artifact_id": preview_data[
                                "preview_artifact_id"
                            ],
                            "preview_binding_hash": preview_data[
                                "preview_binding_hash"
                            ],
                        }
                    result = runner.call_op(
                        "document_redact",
                        apply_args,
                        source_ids=[inp.artifact_id],
                        label_prefix=f"input-{inp.index}-redact",
                        ship_roles=frozenset({"output"}),
                        role_map={"output": "variant"},
                    )
                except common.StepFailure as exc:
                    runner.add_gap(
                        step_id="redact",
                        error_code=exc.error_code,
                        message=(
                            f"redaction failed: {exc.message}; "
                            "targeted publish_clean is "
                            "all-or-nothing, nothing ships"
                        ),
                        input_index=inp.index,
                        hint=exc.hint,
                    )
                    runner.set_input(inp.index, status="failed")
                    redact_failed.add(inp.index)
                    failure_codes.append(exc.error_code)
                    step.status = "partial"
                    continue
                data = result["data"]
                output_id = data.get("output_artifact_id")
                if not isinstance(output_id, str) or not data.get(
                    "verification_passed"
                ):
                    runner.add_gap(
                        step_id="redact",
                        error_code="redaction_residue",
                        message=(
                            "redaction produced no verified "
                            "output; targeted publish_clean is "
                            "all-or-nothing, nothing ships"
                        ),
                        input_index=inp.index,
                    )
                    runner.set_input(inp.index, status="failed")
                    redact_failed.add(inp.index)
                    failure_codes.append("redaction_residue")
                    step.status = "partial"
                    continue
                current_ids[inp.index] = output_id
                redacted_ok.add(inp.index)
                total_regions += int(data.get("redacted_regions") or 0)
                matched_indexes.update(
                    index for index in (
                        data.get("_matched_target_indexes") or []
                    ) if isinstance(index, int)
                )
                report = data.get("verification_report") or {}
                runner.set_input(inp.index, extra={
                    "redact": {
                        "redacted_regions": data.get(
                            "redacted_regions"
                        ),
                        "verification_passed": True,
                        "residue_count": report.get("residue_count"),
                        "detector_rerun_hits": report.get(
                            "detector_rerun_hits"
                        ),
                        "affected_pages": report.get(
                            "affected_pages"
                        ),
                        "ocr_locate_pages": len(
                            data.get("_ocr_pages") or []
                        ),
                        "ocr_whole_burn_pages": len(
                            data.get("_ocr_whole_burn_pages") or []
                        ),
                        "native_image_pages": len(
                            data.get("_native_image_pages") or []
                        ),
                    },
                })
            if redact_failed:
                step.status = "failed"
                step.error_code = (
                    failure_codes[0]
                    if failure_codes else "redaction_residue"
                )
                raise common.StepFailure(
                    step.error_code,
                    "publish_clean redaction failed for "
                    f"{len(redact_failed)} of "
                    f"{len(runner.inputs)} inputs; targeted "
                    "publish_clean is all-or-nothing and "
                    "nothing ships",
                )
            unmatched = [
                index for index, target in enumerate(targets)
                if target.get("kind") in ("text", "regex")
                and index not in matched_indexes
            ]
            if unmatched:
                step.status = "failed"
                step.error_code = "validation_failed"
                raise common.StepFailure(
                    "validation_failed",
                    "a text/regex redact target matched in no "
                    "publish_clean input; refusing to publish "
                    "on a possible typo",
                    hint="check the target query/pattern and pages",
                )

    strip = params.get("strip") or list(DEFAULT_STRIP)
    cleaned: list[tuple[int, str]] = []
    with runner.step("sanitize") as step:
        for inp in runner.inputs:
            if inp.index in redact_failed:
                continue
            if inp.media_type != "application/pdf":
                runner.add_gap(
                    step_id="sanitize", error_code="unsupported_format",
                    message=(
                        f"publish_clean needs a PDF input; input "
                        f"{inp.index} is {inp.media_type}"
                    ),
                    input_index=inp.index,
                    hint="convert images with photo_scan or "
                    "searchable_pdf first",
                )
                runner.set_input(inp.index, status="failed")
                continue
            args: dict[str, Any] = {
                "source": current_ids[inp.index], "strip": strip,
            }
            # Redacted rebuilds are unencrypted; only unredacted
            # inputs still need the password for sanitize.
            if runner.password_ref and inp.index not in redacted_ok:
                args["password_ref"] = runner.password_ref
            try:
                result = runner.call_op(
                    "document_sanitize", args,
                    source_ids=[current_ids[inp.index]],
                    label_prefix=f"input-{inp.index}-sanitize",
                    ship_roles=frozenset({"output"}),
                    role_map={"output": "variant"},
                )
            except common.StepFailure as exc:
                runner.add_gap(
                    step_id="sanitize", error_code=exc.error_code,
                    message=exc.message, input_index=inp.index,
                    hint=exc.hint,
                )
                runner.set_input(inp.index, status="failed")
                continue
            data = result["data"]
            output_id = data.get("output_artifact_id")
            if not isinstance(output_id, str):
                runner.add_gap(
                    step_id="sanitize", error_code="worker_crashed",
                    message="sanitize produced no output artifact",
                    input_index=inp.index,
                )
                runner.set_input(inp.index, status="failed")
                continue
            cleaned.append((inp.index, output_id))
            runner.set_input(inp.index, extra={
                "sanitize": {
                    "strip": strip,
                    "removed_counts": data.get("removed_counts") or {},
                    "remaining_warnings": (
                        data.get("remaining_warnings") or []
                    ),
                    "note": "sanitize_is_not_redaction",
                },
            })
            for warning in data.get("remaining_warnings") or []:
                runner.add_review(
                    {
                        "item_id": f"sanitize-remaining-{inp.index}",
                        "stage": "sanitize",
                        "reason": (
                            "sanitize remaining warning: "
                            f"{common.clean_text(warning, 320)}"
                        ),
                        "severity": "warning",
                    },
                    prefix="publish-clean",
                    input_index=inp.index,
                )
        if len(cleaned) != len(runner.inputs):
            step.status = "partial"
            if targeted:
                raise common.StepFailure(
                    runner.dominant_error(),
                    "publish_clean sanitize failed for an "
                    "input; targeted publish_clean is "
                    "all-or-nothing and nothing ships",
                )
    if not cleaned:
        runner.finish_overrides(quad_applicable=False,
                                field_applicable=False)
        raise common.StepFailure(
            runner.dominant_error(),
            "publish_clean produced no usable output; see review "
            "items for per-input gaps",
        )

    optimized: list[tuple[int, str]] = []
    with runner.step("optimize") as step:
        ops: list[dict[str, Any]] = [
            {"op": "optimize", "profile": params["optimize_profile"]},
        ]
        if params["linearize"]:
            ops.append({"op": "linearize"})
        for index, source_id in cleaned:
            args = {"sources": [source_id], "ops": ops}
            if runner.password_ref and index not in redacted_ok:
                args["password_ref"] = runner.password_ref
            try:
                result = runner.call_op(
                    "document_transform", args,
                    source_ids=[source_id],
                    label_prefix=f"input-{index}-optimize",
                    ship_roles=frozenset({"output"}),
                    role_map={"output": "variant"},
                )
                output_id = result["data"].get("output_artifact_id")
                if not isinstance(output_id, str):
                    raise common.StepFailure(
                        "worker_crashed",
                        "optimize produced no output artifact",
                    )
                optimized.append((index, output_id))
                runner.set_input(
                    index, status="completed", output_id=output_id
                )
            except common.StepFailure as exc:
                runner.add_gap(
                    step_id="optimize", error_code=exc.error_code,
                    message=(
                        f"optimize failed: {exc.message}; sanitized "
                        "output kept"
                    ),
                    input_index=index, hint=exc.hint,
                )
                optimized.append((index, source_id))
                runner.set_input(
                    index, status="partial", output_id=source_id
                )
                step.status = "partial"

    with runner.step("verify") as step:
        for index, output_id in optimized:
            try:
                data = common.inspect_artifact(
                    runner, output_id,
                    label_prefix=f"input-{index}-verify",
                )
            except common.StepFailure as exc:
                if targeted:
                    raise common.StepFailure(
                        exc.error_code,
                        f"verify inspect failed: {exc.message}; "
                        "targeted publish_clean is "
                        "all-or-nothing and nothing ships",
                        hint=exc.hint,
                    ) from None
                runner.add_gap(
                    step_id="verify", error_code=exc.error_code,
                    message=f"verify inspect failed: {exc.message}",
                    input_index=index, hint=exc.hint,
                )
                step.status = "partial"
                continue
            before = (
                runner.per_input[index].get("inspect") or {}
            ).get("page_count")
            after = data.get("page_count")
            runner.set_input(index, extra={
                "verify": {
                    "page_count_before": before,
                    "page_count_after": after,
                    "has_signatures": bool(data.get("has_signatures")),
                    "has_hidden_text": bool(
                        data.get("has_hidden_text")
                    ),
                    "metadata_keys": sorted(
                        (data.get("metadata") or {}).keys()
                    ),
                },
            })
            if before is not None and after is not None and (
                before != after
            ):
                runner.add_gap(
                    step_id="verify", error_code="validation_failed",
                    message=(
                        f"page count changed during publish_clean: "
                        f"{before} -> {after}"
                    ),
                    input_index=index,
                )
                step.status = "partial"
                if targeted:
                    raise common.StepFailure(
                        "validation_failed",
                        "page count changed during targeted "
                        "publish_clean; nothing ships",
                    )
            if data.get("has_hidden_text") and (
                "hidden_layers" not in strip
            ):
                runner.add_review(
                    {
                        "item_id": f"hidden-text-remains-{index}",
                        "stage": "verify",
                        "reason": (
                            "hidden text remains in the cleaned "
                            "output; sanitize strip did not include "
                            "hidden_layers and sanitize is not "
                            "redaction"
                        ),
                        "severity": "warning",
                    },
                    prefix="publish-clean",
                    input_index=index,
                )

    with runner.step("assemble") as step:
        source_ids = [oid for _, oid in optimized]
        try:
            output_id = common.merge_pdfs(
                runner, source_ids,
                bookmark_titles=(
                    [f"Document {i + 1}" for i, _ in optimized]
                    if len(source_ids) > 1 else None
                ),
                label="publish-clean.pdf",
            )
        except common.StepFailure as exc:
            if targeted:
                raise common.StepFailure(
                    exc.error_code,
                    f"assembly failed: {exc.message}; targeted "
                    "publish_clean is all-or-nothing and "
                    "nothing ships",
                    hint=exc.hint,
                ) from None
            runner.add_gap(
                step_id="assemble", error_code=exc.error_code,
                message=f"assembly failed: {exc.message}; first "
                "cleaned document is the output",
                hint=exc.hint,
            )
            output_id = source_ids[0]
            step.status = "partial"
    runner.promote_role(output_id, "output")
    runner.finish_overrides(quad_applicable=False, field_applicable=False)
    return {"output_artifact_id": output_id}
