"""photo_scan: document photo -> rectified variants -> PDF.

The frozen photo_scan params carry no OCR/language fields, so this
recipe deliberately does not OCR; searchable_pdf is the OCR route.
Static declarative step graph; document text is never executed.
"""

from __future__ import annotations

from typing import Any

STEPS = (
    {"step_id": "scan", "name": "scan_process per photo",
     "tools": ("scan_process",)},
    {"step_id": "assemble", "name": "assemble scanned PDF",
     "tools": ("document_transform",)},
    {"step_id": "contact_sheet", "name": "render contact sheet",
     "tools": ("document_render",)},
)


def run(runner: Any, common: Any) -> dict[str, Any]:
    params = runner.params
    variants = params.get("variants") or (
        ["archival_color"] if params["enhance_color"]
        else ["rectified_raw"]
    )
    if not params["enhance_color"] and "archival_color" in variants:
        runner.warn("enhance_color_false_but_archival_color_requested")
    completed: list[tuple[int, str]] = []
    with runner.step("scan") as step:
        for inp in runner.inputs:
            if not inp.media_type.startswith("image/"):
                runner.add_gap(
                    step_id="scan", error_code="unsupported_format",
                    message=(
                        f"photo_scan needs an image input; input "
                        f"{inp.index} is {inp.media_type}"
                    ),
                    input_index=inp.index,
                    hint="use searchable_pdf for PDF inputs",
                )
                runner.set_input(inp.index, status="failed")
                continue
            scan_args: dict[str, Any] = {
                "sources": [inp.artifact_id],
                "profile": "photo",
                "variants": variants,
                "dewarp": params["dewarp"],
                "dewarp_engine": params["dewarp_engine"],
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
                )
            except common.StepFailure as exc:
                runner.add_gap(
                    step_id="scan", error_code=exc.error_code,
                    message=exc.message, input_index=inp.index,
                    hint=exc.hint,
                )
                runner.set_input(inp.index, status="failed")
                continue
            data = scan["data"]
            summary = common.scan_dewarp_summary(scan)
            if summary is not None:
                runner.set_input(
                    inp.index, extra={"scan": summary}
                )
            for item in data.get("review_items") or []:
                runner.add_review(
                    item, prefix="photo-scan", input_index=inp.index
                )
            variant_ids = {
                k: v
                for k, v in (data.get("variant_artifact_ids") or {}).items()
                if isinstance(v, str)
            }
            primary = (
                variant_ids.get("archival_color")
                or next(
                    (variant_ids[v] for v in variants
                     if v in variant_ids),
                    None,
                )
                or data.get("output_artifact_id")
            )
            if not primary:
                runner.add_gap(
                    step_id="scan",
                    error_code="low_confidence_review",
                    message=(
                        "scan abstained: no accepted crop for this "
                        "photo; review the overlay and resume with a "
                        "quad override"
                    ),
                    input_index=inp.index,
                )
                runner.set_input(inp.index, status="needs_review")
                continue
            completed.append((inp.index, primary))
            runner.set_input(
                inp.index, status="completed", output_id=primary,
                extra={"variant_artifact_ids": variant_ids},
            )
        if len(completed) != len(runner.inputs):
            step.status = "partial"
    if not completed:
        runner.finish_overrides(quad_applicable=True,
                                field_applicable=False)
        raise common.StepFailure(
            runner.dominant_error(),
            "photo_scan produced no usable scan; see review items "
            "for per-input gaps",
        )
    with runner.step("assemble") as step:
        source_ids = [pid for _, pid in completed]
        if not params["assemble_pdf"] and len(source_ids) > 1:
            runner.warn("assemble_pdf_overridden_batch")
            runner.add_review(
                {
                    "item_id": "assemble-pdf-overridden",
                    "stage": "assemble",
                    "reason": (
                        "assemble_pdf=false cannot represent a "
                        f"{len(source_ids)}-photo batch as one output; "
                        "photos were merged and per-photo variants "
                        "remain in the manifest"
                    ),
                    "severity": "warning",
                },
                prefix="photo-scan",
            )
        try:
            output_id = common.merge_pdfs(
                runner, source_ids,
                bookmark_titles=(
                    [f"Photo {i + 1}" for i, _ in completed]
                    if len(source_ids) > 1 else None
                ),
                label="photo-scan.pdf",
            )
        except common.StepFailure as exc:
            runner.add_gap(
                step_id="assemble", error_code=exc.error_code,
                message=f"assembly failed: {exc.message}; first "
                "completed photo is the output",
                hint=exc.hint,
            )
            output_id = source_ids[0]
            step.status = "partial"
    runner.promote_role(output_id, "output")

    contact_id = None
    with runner.step("contact_sheet") as step:
        if not params["contact_sheet"]:
            step.status = "skipped"
        else:
            try:
                contact_id = common.contact_sheet(
                    runner, output_id, label="contact-sheet.png"
                )
            except common.StepFailure as exc:
                runner.add_gap(
                    step_id="contact_sheet", error_code=exc.error_code,
                    message=f"contact sheet failed: {exc.message}",
                    hint=exc.hint,
                )
                step.status = "partial"
    runner.finish_overrides(quad_applicable=True, field_applicable=False)
    return {
        "output_artifact_id": output_id,
        "contact_sheet_artifact_id": contact_id,
    }
