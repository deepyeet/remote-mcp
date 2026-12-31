"""receipt_archive (US-01): scan -> OCR/KV -> assemble -> contact sheet.

Static declarative step graph; document text is never executed.
Partial batches ship the usable receipts plus an explicit gap list.
"""

from __future__ import annotations

from typing import Any

STEPS = (
    {"step_id": "process_inputs", "name": "scan + OCR/KV per receipt",
     "tools": ("scan_process", "document_ocr")},
    {"step_id": "assemble", "name": "assemble searchable archive PDF",
     "tools": ("document_transform",)},
    {"step_id": "contact_sheet", "name": "render contact sheet",
     "tools": ("document_render",)},
)


def run(runner: Any, common: Any) -> dict[str, Any]:
    params = runner.params
    variants = params.get("variants") or ["archival_color",
                                           "enhanced_gray"]
    languages = params.get("languages") or ["auto"]
    results: list[dict[str, Any]] = []
    with runner.step("process_inputs") as step:
        for inp in runner.inputs:
            results.append(common.process_receipt_input(
                runner, inp,
                step_id="process_inputs",
                languages=languages,
                output_type=params["output_type"],
                extract_kv=params["extract_kv"],
                variants=variants,
                dewarp=params["dewarp"],
                dewarp_engine=params["dewarp_engine"],
                report_dewarp=True,
                mask_card_digits=params.get(
                    "mask_card_digits", True
                ),
            ))
        if any(r["status"] != "completed" for r in results):
            step.status = "partial"
    fields_by_index = {r["index"]: r["fields"] for r in results}
    reviews_by_index = {r["index"]: r["ocr_reviews"] for r in results}
    if params["extract_kv"]:
        common.apply_field_overrides(
            runner, fields_by_index, reviews_by_index
        )
        for res in results:
            res["fields"] = fields_by_index[res["index"]]
            res["ocr_reviews"] = reviews_by_index[res["index"]]
    common.flush_ocr_reviews(runner, results, prefix="receipt-ocr")
    for res in results:
        extra: dict[str, Any] = {}
        if res["fields"] is not None:
            extra["extracted_fields"] = res["fields"]
        if res["variant_ids"]:
            extra["variant_artifact_ids"] = res["variant_ids"]
        if res["scan_summary"]:
            extra["scan"] = res["scan_summary"]
        if res["ocr_summary"]:
            extra["ocr"] = res["ocr_summary"]
        if extra:
            runner.set_input(res["index"], extra=extra)

    completed = [r for r in results if r["output_id"]]
    if not completed:
        runner.finish_overrides(
            quad_applicable=True,
            field_applicable=params["extract_kv"],
        )
        raise common.StepFailure(
            runner.dominant_error(),
            "receipt_archive produced no usable receipt; see review "
            "items for per-input gaps",
        )
    with runner.step("assemble") as step:
        source_ids = [r["output_id"] for r in completed]
        titles = []
        for res in completed:
            fields = res["fields"] or {}
            suffix = fields.get("date") or ""
            titles.append(
                f"Receipt {res['index'] + 1}"
                + (f" - {suffix}" if suffix else "")
            )
        if not params["assemble_pdf"] and len(source_ids) > 1:
            runner.warn("assemble_pdf_overridden_batch")
            runner.add_review(
                {
                    "item_id": "assemble-pdf-overridden",
                    "stage": "assemble",
                    "reason": (
                        "assemble_pdf=false cannot represent a "
                        f"{len(source_ids)}-receipt batch as one "
                        "output; receipts were merged and per-receipt "
                        "artifacts remain in the manifest"
                    ),
                    "severity": "warning",
                },
                prefix="receipt-archive",
            )
        try:
            output_id = common.merge_pdfs(
                runner, source_ids,
                bookmark_titles=titles if len(source_ids) > 1 else None,
                label="receipt-archive.pdf",
            )
        except common.StepFailure as exc:
            runner.add_gap(
                step_id="assemble", error_code=exc.error_code,
                message=f"archive assembly failed: {exc.message}; "
                "first completed receipt is the output",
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
    runner.finish_overrides(
        quad_applicable=True, field_applicable=params["extract_kv"]
    )
    return {
        "output_artifact_id": output_id,
        "contact_sheet_artifact_id": contact_id,
    }
