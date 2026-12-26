"""form_fill_batch (U3.4): one template + N records -> filled PDFs.

Static step graph composing form_inspect (template sanity) and
form_fill batch mode (U3.2), then assembling the filled forms
into one PDF with per-record bookmarks. The template must be one
of the pipeline inputs (the Go host ACL-grants inputs; a bare
params.template_artifact_id naming a non-input is refused rather
than read without a grant). Record values never enter the
manifest (count + field names only, enforced in pipeline.py).
Until form_fill lands the fill step fails ``missing_dependency``
explicitly. Document text is data only.
"""

from __future__ import annotations

from typing import Any

STEPS = (
    {"step_id": "inspect", "name": "inspect form template",
     "tools": ("form_inspect",)},
    {"step_id": "fill", "name": "form_fill batch records",
     "tools": ("form_fill",)},
    {"step_id": "assemble", "name": "assemble filled forms",
     "tools": ("document_transform",)},
)


def run(runner: Any, common: Any) -> dict[str, Any]:
    params = runner.params
    records = params["records"]
    input_ids = [inp.artifact_id for inp in runner.inputs]
    template_id = params.get("template_artifact_id") or input_ids[0]
    if template_id not in input_ids:
        runner.finish_overrides(quad_applicable=False,
                                field_applicable=False)
        raise common.StepFailure(
            "validation_failed",
            "params.template_artifact_id must also be listed in "
            "inputs so the host grant covers it",
        )
    template_index = input_ids.index(template_id)

    with runner.step("inspect") as step:
        try:
            result = runner.call_op(
                "form_inspect",
                {"source": template_id},
                source_ids=[template_id],
                label_prefix="template-inspect",
                ship_roles=frozenset(),
            )
            data = result["data"]
            runner.set_input(template_index, extra={
                "form": {
                    "field_count": len(data.get("fields") or []),
                    "signed": bool(data.get("signed")
                                   or data.get("has_signatures")),
                    "has_xfa": bool(data.get("has_xfa")),
                },
            })
            if data.get("has_xfa"):
                runner.add_review(
                    {
                        "item_id": "template-xfa",
                        "stage": "inspect",
                        "reason": (
                            "template carries XFA; form_fill "
                            "refuses XFA filling and the batch "
                            "will gap"
                        ),
                        "severity": "blocking",
                    },
                    prefix="form-fill-batch",
                    input_index=template_index,
                )
                step.status = "partial"
        except common.StepFailure as exc:
            # Inspect is advisory; form_fill is the gate. A
            # missing form_inspect (pre-U3.2) must not mask the
            # fill step's own missing_dependency verdict.
            runner.warn(
                f"form_inspect_unavailable:{exc.error_code}")
            step.status = "partial"

    with runner.step("fill") as step:
        fill_args: dict[str, Any] = {
            "template_artifact_id": template_id,
            "records": records,
            "flatten": params["flatten"],
            "allow_invalidate_signatures": params[
                "allow_invalidate_signatures"],
            "render_verify": params["render_verify"],
        }
        if params.get("appearance_strategy"):
            fill_args["appearance_strategy"] = params[
                "appearance_strategy"]
        if runner.password_ref:
            fill_args["password_ref"] = runner.password_ref
        try:
            fill = runner.call_op(
                "form_fill", fill_args,
                source_ids=[template_id],
                label_prefix="form-fill",
                ship_roles=frozenset(
                    {"output", "variant", "unflattened",
                     "verify_render"}),
                role_map={"output": "variant"},
            )
        except common.StepFailure as exc:
            runner.add_gap(
                step_id="fill", error_code=exc.error_code,
                message=exc.message, input_index=template_index,
                hint=exc.hint,
            )
            step.status = "failed"
            runner.finish_overrides(quad_applicable=False,
                                    field_applicable=False)
            raise
        data = fill["data"]
        if data.get("missing_fields"):
            runner.add_review(
                {
                    "item_id": "missing-fields",
                    "stage": "fill",
                    "reason": (
                        "records reference fields the template "
                        "does not have: "
                        + ", ".join(
                            common.clean_text(str(name), 64)
                            for name in data["missing_fields"][:16]
                        )
                    ),
                    "severity": "warning",
                },
                prefix="form-fill-batch",
                input_index=template_index,
            )
            step.status = "partial"
        if data.get("unmapped_glyphs"):
            runner.add_review(
                {
                    "item_id": "unmapped-glyphs",
                    "stage": "fill",
                    "reason": (
                        "some record characters have no glyph in "
                        "the appearance font; check the verify "
                        "render before using the filled forms"
                    ),
                    "severity": "blocking",
                },
                prefix="form-fill-batch",
                input_index=template_index,
            )
            step.status = "partial"
        if data.get("needs_review") or not data.get(
            "verify_passed", True
        ):
            runner.add_review(
                {
                    "item_id": "fill-verify",
                    "stage": "fill",
                    "reason": (
                        "form_fill render verification did not "
                        "pass cleanly; inspect the verify render"
                    ),
                    "severity": "blocking",
                },
                prefix="form-fill-batch",
                input_index=template_index,
            )
            step.status = "partial"
        filled_ids = [
            entry["artifact_id"]
            for entry in fill["produced"]
            if entry["role"] in ("variant", "output")
            and entry.get("media_type") == "application/pdf"
        ]
        output_id = data.get("output_artifact_id")
        if isinstance(output_id, str) and output_id not in filled_ids:
            filled_ids.append(output_id)
        if not filled_ids:
            runner.finish_overrides(quad_applicable=False,
                                    field_applicable=False)
            raise common.StepFailure(
                "worker_crashed",
                "form_fill produced no filled form artifact",
            )
        runner.set_input(
            template_index, status="completed",
            extra={
                "filled_count": data.get("filled_count"),
                "records": len(records),
                "verify_passed": bool(data.get("verify_passed")),
            },
        )

    with runner.step("assemble") as step:
        if isinstance(output_id, str):
            # form_fill's own output artifact is authoritative
            # (merged batch or single form); per-record variants
            # remain shipped alongside it. Merging variants on
            # top would duplicate records if the output already
            # contains them.
            assembled = output_id
            step.status = "skipped"
        elif len(filled_ids) == 1:
            assembled = filled_ids[0]
            step.status = "skipped"
        else:
            try:
                assembled = common.merge_pdfs(
                    runner, filled_ids,
                    bookmark_titles=[
                        f"Record {i + 1}"
                        for i in range(len(filled_ids))
                    ],
                    label="form-fill-batch.pdf",
                )
            except common.StepFailure as exc:
                runner.add_gap(
                    step_id="assemble", error_code=exc.error_code,
                    message=(
                        f"assembly failed: {exc.message}; first "
                        "filled form is the output, the rest "
                        "remain shipped variants"
                    ),
                    hint=exc.hint,
                )
                assembled = filled_ids[0]
                step.status = "partial"
    runner.promote_role(assembled, "output")
    runner.finish_overrides(quad_applicable=False,
                            field_applicable=False)
    return {
        "output_artifact_id": assembled,
        "extra_manifest": {
            "form_fill_batch": {
                "template_artifact_id": template_id,
                "records": len(records),
                "filled_artifacts": len(filled_ids),
                "verify_passed": bool(data.get("verify_passed")),
            },
        },
    }
