"""publish_clean: inspect -> redact gate -> sanitize -> optimize ->
verify -> assemble.

Redaction targets fail closed in U2.6: the redaction engine,
preview-binding consumption, and residue proof are U3.3/U3.5
(sentinel-gated), and silently publishing an unredacted file would
be the worst possible outcome. Sanitize is not redaction (U2.5).
Static declarative step graph; document text is never executed.
"""

from __future__ import annotations

from typing import Any

STEPS = (
    {"step_id": "inspect", "name": "inspect inputs",
     "tools": ("document_inspect",)},
    {"step_id": "redact", "name": "redaction gate (v1.1)",
     "tools": ()},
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

    with runner.step("redact") as step:
        if params.get("redact_targets"):
            step.status = "failed"
            step.error_code = "missing_dependency"
            raise common.StepFailure(
                "missing_dependency",
                "publish_clean redact_targets require the v1.1 "
                "document_redact engine (U3.3/U3.5 sentinel-gated); "
                "refusing to publish an unredacted file",
                hint="remove redact_targets to sanitize/optimize "
                "only, or wait for document_redact",
            )
        step.status = "skipped"

    strip = params.get("strip") or list(DEFAULT_STRIP)
    cleaned: list[tuple[int, str]] = []
    with runner.step("sanitize") as step:
        for inp in runner.inputs:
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
                "source": inp.artifact_id, "strip": strip,
            }
            if runner.password_ref:
                args["password_ref"] = runner.password_ref
            try:
                result = runner.call_op(
                    "document_sanitize", args,
                    source_ids=[inp.artifact_id],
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
            if runner.password_ref:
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
