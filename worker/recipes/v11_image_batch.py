"""image_batch (U3.4): apply one image op chain to many images.

Static step graph composing image_process (U3.1) once over the
whole batch (its per-source outputs report ok/error per input),
then an optional contact sheet. Per-image failures become gaps;
the batch completes partial with the successful outputs shipped
as variants and the first success as the pipeline output. Until
image_process lands the process step fails ``missing_dependency``
explicitly. Document text is data only.
"""

from __future__ import annotations

from typing import Any

STEPS = (
    {"step_id": "process", "name": "image_process batch",
     "tools": ("image_process",)},
    {"step_id": "contact_sheet", "name": "contact sheet",
     "tools": ("image_process", "document_render")},
)


def run(runner: Any, common: Any) -> dict[str, Any]:
    params = runner.params
    input_ids: list[str] = []
    for inp in runner.inputs:
        if not inp.media_type.startswith("image/"):
            runner.add_gap(
                step_id="process", error_code="unsupported_format",
                message=(
                    f"image_batch needs image inputs; input "
                    f"{inp.index} is {inp.media_type}"
                ),
                input_index=inp.index,
            )
            runner.set_input(inp.index, status="failed")
        else:
            input_ids.append(inp.artifact_id)
    if not input_ids:
        runner.finish_overrides(quad_applicable=False,
                                field_applicable=False)
        raise common.StepFailure(
            runner.dominant_error("unsupported_format"),
            "image_batch has no image inputs",
        )
    if len(input_ids) > 100:
        runner.finish_overrides(quad_applicable=False,
                                field_applicable=False)
        raise common.StepFailure(
            "resource_limit",
            "image_batch accepts at most 100 images per job",
        )

    with runner.step("process") as step:
        try:
            result = runner.call_op(
                "image_process",
                {
                    "sources": input_ids,
                    "ops": params["ops"],
                    "preserve_icc": params["preserve_icc"],
                },
                source_ids=input_ids,
                label_prefix="image-batch",
                ship_roles=frozenset(
                    {"output", "variant", "manifest"}),
                role_map={"output": "variant"},
            )
        except common.StepFailure as exc:
            runner.add_gap(
                step_id="process", error_code=exc.error_code,
                message=exc.message, hint=exc.hint,
            )
            step.status = "failed"
            runner.finish_overrides(quad_applicable=False,
                                    field_applicable=False)
            raise
        data = result["data"]
        outputs = data.get("outputs") or []
        by_source: dict[str, dict[str, Any]] = {}
        for entry in outputs:
            if isinstance(entry, dict) and isinstance(
                entry.get("source_artifact_id"), str
            ):
                by_source[entry["source_artifact_id"]] = entry
        completed: list[str] = []
        for inp in runner.inputs:
            entry = by_source.get(inp.artifact_id)
            if entry is None:
                if inp.media_type.startswith("image/"):
                    runner.add_gap(
                        step_id="process",
                        error_code="worker_crashed",
                        message=(
                            f"image_process reported no output "
                            f"for input {inp.index}"
                        ),
                        input_index=inp.index,
                    )
                    runner.set_input(inp.index, status="failed")
                    step.status = "partial"
                continue
            if entry.get("ok") and isinstance(
                entry.get("output_artifact_id"), str
            ):
                completed.append(entry["output_artifact_id"])
                runner.set_input(
                    inp.index, status="completed",
                    output_id=entry["output_artifact_id"],
                    extra={"image": {
                        "media_type": entry.get("media_type"),
                        "width_px": entry.get("width_px"),
                        "height_px": entry.get("height_px"),
                        "bytes": entry.get("bytes"),
                        "phash": entry.get("phash"),
                    }},
                )
            else:
                error = entry.get("error") or {}
                code = error.get("error_code") or "worker_crashed"
                runner.add_gap(
                    step_id="process", error_code=code,
                    message=(
                        f"image_process failed on input "
                        f"{inp.index}"
                    ),
                    input_index=inp.index,
                )
                runner.set_input(inp.index, status="failed")
                step.status = "partial"
        if not completed:
            # Fall back to shipped produced files if the op's
            # outputs list is thinner than its produced set.
            completed = [
                entry["artifact_id"]
                for entry in result["produced"]
                if entry["role"] in ("variant", "output")
            ]
        if not completed:
            runner.finish_overrides(quad_applicable=False,
                                    field_applicable=False)
            raise common.StepFailure(
                runner.dominant_error(),
                "image_batch produced no usable image",
            )
        output_id = completed[0]

    contact_id = None
    with runner.step("contact_sheet") as step:
        if not params["contact_sheet"]:
            step.status = "skipped"
        else:
            try:
                sheet = runner.call_op(
                    "image_process",
                    {
                        "sources": completed[:100],
                        "ops": [{"op": "contact_sheet"}],
                        "preserve_icc": params["preserve_icc"],
                    },
                    source_ids=completed[:100],
                    label_prefix="contact-sheet",
                    ship_roles=frozenset({"output", "variant"}),
                    role_map={"output": "contact_sheet",
                              "variant": "contact_sheet"},
                )
                for entry in sheet["produced"]:
                    if entry["shipped"]:
                        contact_id = entry["artifact_id"]
                        break
                if contact_id is None:
                    step.status = "partial"
            except common.StepFailure as exc:
                runner.add_gap(
                    step_id="contact_sheet",
                    error_code=exc.error_code,
                    message=f"contact sheet failed: {exc.message}",
                    hint=exc.hint,
                )
                step.status = "partial"
    runner.promote_role(output_id, "output")
    runner.finish_overrides(quad_applicable=False,
                            field_applicable=False)
    return {
        "output_artifact_id": output_id,
        "contact_sheet_artifact_id": contact_id,
        "extra_manifest": {
            "image_batch": {
                "processed": data.get("processed_count"),
                "failed": data.get("failed_count"),
                "outputs": completed,
            },
        },
    }
