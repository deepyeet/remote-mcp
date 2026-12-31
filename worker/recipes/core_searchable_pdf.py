"""searchable_pdf: inspect -> OCR (native bypass via skip_text) ->
validate extractable text -> assemble.

Static declarative step graph; document text is never executed.
"""

from __future__ import annotations

from typing import Any

STEPS = (
    {"step_id": "inspect", "name": "inspect inputs",
     "tools": ("document_inspect",)},
    {"step_id": "ocr", "name": "OCR / searchable PDF per input",
     "tools": ("document_ocr",)},
    {"step_id": "validate", "name": "validate searchable text",
     "tools": ("document_inspect", "document_extract")},
    {"step_id": "assemble", "name": "assemble searchable PDF",
     "tools": ("document_transform",)},
)


def run(runner: Any, common: Any) -> dict[str, Any]:
    params = runner.params
    inspections: dict[int, dict[str, Any]] = {}
    with runner.step("inspect") as step:
        for inp in runner.inputs:
            try:
                data = common.inspect_artifact(
                    runner, inp.artifact_id,
                    label_prefix=f"input-{inp.index}-inspect",
                )
                inspections[inp.index] = data
                runner.set_input(inp.index, extra={
                    "inspect": {
                        "doc_class": data.get("doc_class"),
                        "recommended_route": data.get(
                            "recommended_route"
                        ),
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
                # Inspect is advisory routing; OCR remains the gate.
                runner.warn(
                    f"inspect_failed_input_{inp.index}:{exc.error_code}"
                )
                step.status = "partial"

    completed: list[tuple[int, str]] = []
    sidecars: dict[int, dict[str, str]] = {}
    with runner.step("ocr") as step:
        for inp in runner.inputs:
            args: dict[str, Any] = {
                "source": inp.artifact_id,
                "languages": params.get("languages") or ["auto"],
                "engine": params["engine"],
                "mode": params["ocr_mode"],
                "output_type": params["output_type"],
                "sidecars": params.get("sidecars") or [],
                "extract_kv": "none",
                "mask_card_digits": params.get(
                    "mask_card_digits", True
                ),
            }
            if runner.password_ref:
                args["password_ref"] = runner.password_ref
            try:
                ocr = runner.call_op(
                    "document_ocr", args,
                    source_ids=[inp.artifact_id],
                    label_prefix=f"input-{inp.index}-ocr",
                    ship_roles=frozenset({"output", "sidecar"}),
                    role_map={"output": "variant"},
                    item_index=inp.index,
                    item_count=len(runner.inputs),
                )
            except common.StepFailure as exc:
                runner.add_gap(
                    step_id="ocr", error_code=exc.error_code,
                    message=exc.message, input_index=inp.index,
                    hint=exc.hint,
                )
                runner.set_input(inp.index, status="failed")
                continue
            data = ocr["data"]
            for item in data.get("review_items") or []:
                runner.add_review(
                    item, prefix="searchable-ocr",
                    input_index=inp.index,
                )
            output_id = data.get("output_artifact_id")
            if not isinstance(output_id, str):
                runner.add_gap(
                    step_id="ocr", error_code="worker_crashed",
                    message="OCR produced no output artifact",
                    input_index=inp.index,
                )
                runner.set_input(inp.index, status="failed")
                continue
            completed.append((inp.index, output_id))
            if isinstance(data.get("sidecar_artifact_ids"), dict):
                sidecars[inp.index] = data["sidecar_artifact_ids"]
            runner.set_input(
                inp.index, status="completed", output_id=output_id,
                extra={
                    "ocr": {
                        "pdfa_verdict": data.get("pdfa_verdict"),
                        "needs_review": bool(data.get("needs_review")),
                    },
                    "sidecar_artifact_ids": sidecars.get(inp.index, {}),
                },
            )
        if len(completed) != len(runner.inputs):
            step.status = "partial"
    if not completed:
        runner.finish_overrides(quad_applicable=False,
                                field_applicable=False)
        raise common.StepFailure(
            runner.dominant_error(),
            "searchable_pdf produced no usable output; see review "
            "items for per-input gaps",
        )

    with runner.step("validate") as step:
        for index, output_id in completed:
            try:
                chars = common.extract_text_chars(runner, output_id)
            except common.StepFailure as exc:
                runner.warn(
                    f"validate_extract_failed_input_{index}:"
                    f"{exc.error_code}"
                )
                step.status = "partial"
                continue
            runner.set_input(index, extra={
                "searchable_text_chars_sampled": chars,
            })
            if chars == 0:
                runner.add_review(
                    {
                        "item_id": f"searchable-text-missing-{index}",
                        "stage": "validate",
                        "reason": (
                            "searchable_text_missing: no extractable "
                            "text found in the OCR output sample; the "
                            "PDF may be image-only or blank"
                        ),
                        "severity": "warning",
                        "suggested_action": (
                            "check the source quality or rerun with "
                            "ocr_mode force_ocr"
                        ),
                    },
                    prefix="searchable-pdf",
                    input_index=index,
                )
                step.status = "partial"

    with runner.step("assemble") as step:
        source_ids = [oid for _, oid in completed]
        try:
            output_id = common.merge_pdfs(
                runner, source_ids,
                bookmark_titles=(
                    [f"Document {i + 1}" for i, _ in completed]
                    if len(source_ids) > 1 else None
                ),
                label="searchable.pdf",
            )
        except common.StepFailure as exc:
            runner.add_gap(
                step_id="assemble", error_code=exc.error_code,
                message=f"assembly failed: {exc.message}; first "
                "completed document is the output",
                hint=exc.hint,
            )
            output_id = source_ids[0]
            step.status = "partial"
    runner.promote_role(output_id, "output")
    runner.finish_overrides(quad_applicable=False, field_applicable=False)
    return {"output_artifact_id": output_id}
