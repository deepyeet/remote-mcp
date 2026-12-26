"""stitch_and_ocr (U3.4): overlapping tiles -> stitch -> OCR/KV.

Static step graph composing image_stitch (U3.1) then document_ocr.
Until image_stitch lands in this worker build the stitch step
fails ``missing_dependency`` explicitly; an abstaining stitch
(needs_review / no output) becomes a blocking review item with
the review overlay, never a silently partial OCR. Document text
is data only.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from typing import Any

STEPS = (
    {"step_id": "stitch", "name": "image_stitch tiles",
     "tools": ("image_stitch",)},
    {"step_id": "ocr", "name": "OCR stitched image",
     "tools": ("document_ocr",)},
    {"step_id": "validate", "name": "validate searchable text",
     "tools": ("document_extract",)},
)


def _v11() -> Any:
    path = Path(__file__).resolve().parent / "v11_common.py"
    cached = sys.modules.get("u34_v11_common")
    if cached is not None and Path(
        getattr(cached, "__file__", "")
    ).resolve() == path.resolve():
        return cached
    spec = importlib.util.spec_from_file_location(
        "u34_v11_common", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules["u34_v11_common"] = module
    spec.loader.exec_module(module)
    return module


def run(runner: Any, common: Any) -> dict[str, Any]:
    v11 = _v11()
    params = runner.params
    input_ids = [inp.artifact_id for inp in runner.inputs]
    if len(input_ids) < 2:
        runner.finish_overrides(quad_applicable=False,
                                field_applicable=False)
        raise common.StepFailure(
            "validation_failed",
            "stitch_and_ocr needs at least 2 overlapping tile "
            "inputs; use searchable_pdf for a single document",
        )
    if len(input_ids) > 20:
        runner.finish_overrides(quad_applicable=False,
                                field_applicable=False)
        raise common.StepFailure(
            "resource_limit",
            "stitch_and_ocr accepts at most 20 tiles per job; "
            "split the tile set",
        )
    for inp in runner.inputs:
        if not inp.media_type.startswith("image/"):
            runner.add_gap(
                step_id="stitch", error_code="unsupported_format",
                message=(
                    f"stitch_and_ocr needs image tiles; input "
                    f"{inp.index} is {inp.media_type}"
                ),
                input_index=inp.index,
            )
            runner.set_input(inp.index, status="failed")
    if runner.gaps:
        runner.finish_overrides(quad_applicable=False,
                                field_applicable=False)
        raise common.StepFailure(
            "unsupported_format",
            "stitch_and_ocr inputs must all be images",
        )

    with runner.step("stitch") as step:
        try:
            stitch = runner.call_op(
                "image_stitch",
                {
                    "sources": input_ids,
                    "mode": params["stitch_mode"],
                    "ordered": params["ordered"],
                    "engine": params["stitch_engine"],
                },
                source_ids=input_ids,
                label_prefix="stitch",
                ship_roles=frozenset(
                    {"output", "variant", "overlay",
                     "review_overlay"}),
                role_map={"output": "variant",
                          "review_overlay": "overlay"},
            )
        except common.StepFailure as exc:
            runner.add_gap(
                step_id="stitch", error_code=exc.error_code,
                message=exc.message, hint=exc.hint,
            )
            step.status = "failed"
            runner.finish_overrides(quad_applicable=False,
                                    field_applicable=False)
            raise
        data = stitch["data"]
        stitched_id = data.get("output_artifact_id")
        if data.get("needs_review") or not isinstance(
            stitched_id, str
        ):
            overlay = data.get("review_overlay_artifact_id")
            runner.add_review(
                {
                    "item_id": "stitch-abstained",
                    "stage": "stitch",
                    "reason": (
                        "image_stitch abstained: overlap or seam "
                        "quality is below the acceptance gate; "
                        "OCR was not run on a guessed stitch"
                    ),
                    "severity": "blocking",
                    "overlay_artifact_id": (
                        overlay if isinstance(overlay, str)
                        else None
                    ),
                    "suggested_action": (
                        "review the overlay, re-shoot with more "
                        "overlap, and resume"
                    ),
                },
                prefix="stitch-and-ocr",
            )
            step.status = "partial"
            runner.finish_overrides(quad_applicable=False,
                                    field_applicable=False)
            raise common.StepFailure(
                "low_confidence_review",
                "image_stitch abstained; see the review overlay",
            )
        runner.warn(
            f"stitch_seams_{data.get('seam_count')}"
            f"_max_error_px_{data.get('max_seam_error_px')}"
        )

    with runner.step("ocr") as step:
        extract_kv = (
            "receipt" if params["extract_kv"] == "receipt"
            else "none"
        )
        try:
            output_id, ocr_data = v11.ocr_pdf(
                runner, common, stitched_id,
                languages=params.get("languages"),
                output_type=params["output_type"],
                extract_kv=extract_kv,
                label_prefix="stitched-ocr",
            )
        except common.StepFailure as exc:
            runner.add_gap(
                step_id="ocr", error_code=exc.error_code,
                message=exc.message, hint=exc.hint,
            )
            step.status = "failed"
            runner.finish_overrides(
                quad_applicable=False,
                field_applicable=extract_kv == "receipt",
            )
            raise
        fields = ocr_data.get("extracted_fields")
        if extract_kv == "receipt" and isinstance(fields, dict):
            fields_by_index: dict[int, Any] = {0: fields}
            common.apply_field_overrides(
                runner, fields_by_index, {0: []})
            runner.set_input(
                0, extra={
                    "extracted_fields": fields_by_index[0]})
        for inp in runner.inputs:
            runner.set_input(inp.index, status="completed",
                             output_id=output_id)

    with runner.step("validate") as step:
        try:
            chars = common.extract_text_chars(runner, output_id)
        except common.StepFailure as exc:
            runner.warn(
                f"validate_extract_failed:{exc.error_code}")
            step.status = "partial"
            chars = -1
        if chars == 0:
            runner.add_review(
                {
                    "item_id": "searchable-text-missing",
                    "stage": "validate",
                    "reason": (
                        "no extractable text in the stitched OCR "
                        "output; the stitch may be blank or the "
                        "tiles unreadable"
                    ),
                    "severity": "warning",
                },
                prefix="stitch-and-ocr",
            )
            step.status = "partial"
    runner.promote_role(output_id, "output")
    runner.finish_overrides(
        quad_applicable=False,
        field_applicable=params["extract_kv"] == "receipt",
    )
    return {
        "output_artifact_id": output_id,
        "extra_manifest": {
            "stitch_and_ocr": {
                "tiles": len(input_ids),
                "stitched_artifact_id": stitched_id,
                "seam_count": data.get("seam_count"),
                "max_seam_error_px": data.get("max_seam_error_px"),
            },
        },
    }
