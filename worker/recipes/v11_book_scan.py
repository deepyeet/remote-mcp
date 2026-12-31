"""book_scan (U3.4): book page photos -> rectified -> OCR -> book PDF.

Static step graph: optional two-up spread split, blank-page
detection, scan_process profile=book per page, document_ocr per
accepted page, assemble in input order with page bookmarks.
Abstentions and blanks are explicit gaps/review items, never
silent drops. Document text is data only.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from typing import Any

STEPS = (
    {"step_id": "split", "name": "split two-up spreads",
     "tools": ()},
    {"step_id": "scan", "name": "scan_process book per page",
     "tools": ("scan_process",)},
    {"step_id": "ocr", "name": "OCR per accepted page",
     "tools": ("document_ocr",)},
    {"step_id": "assemble", "name": "assemble book PDF",
     "tools": ("document_transform",)},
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
    variants = params.get("variants") or ["archival_color"]

    # Page list: (input_index, artifact_id, quad_source_input|None)
    pages: list[tuple[int, str, Any]] = []
    with runner.step("split") as step:
        for inp in runner.inputs:
            if not inp.media_type.startswith("image/"):
                runner.add_gap(
                    step_id="split", error_code="unsupported_format",
                    message=(
                        f"book_scan needs page photos; input "
                        f"{inp.index} is {inp.media_type}"
                    ),
                    input_index=inp.index,
                    hint="use searchable_pdf for PDF inputs",
                )
                runner.set_input(inp.index, status="failed")
                step.status = "partial"
                continue
            if params["split_two_up"]:
                halves = v11.split_two_up(runner, common, inp)
                if halves:
                    pages.extend(
                        (inp.index, half, None) for half in halves)
                    continue
                runner.add_gap(
                    step_id="split",
                    error_code="low_confidence_review",
                    message=(
                        f"input {inp.index} could not be split "
                        "two-up; scanning the whole spread as one "
                        "page"
                    ),
                    input_index=inp.index,
                )
                step.status = "partial"
            pages.append((inp.index, inp.artifact_id, inp))
        if not params["split_two_up"]:
            step.status = "skipped" if pages else "partial"

    scanned: list[tuple[int, str]] = []
    scan_summaries: dict[int, list] = {}
    blank_pages: list[int] = []
    with runner.step("scan") as step:
        for page_no, (index, artifact_id, quad_inp) in enumerate(pages):
            if params["detect_blank_pages"] and v11.is_blank_image(
                runner, artifact_id
            ):
                blank_pages.append(page_no + 1)
                runner.add_review(
                    {
                        "item_id": f"blank-page-{page_no + 1}",
                        "stage": "scan",
                        "reason": (
                            f"page {page_no + 1} (input {index}) "
                            "detected blank and excluded from the "
                            "book PDF; resume with "
                            "detect_blank_pages=false to keep it"
                        ),
                        "severity": "warning",
                    },
                    prefix="book-scan", input_index=index,
                )
                step.status = "partial"
                continue
            scan_args: dict[str, Any] = {
                "sources": [artifact_id],
                "profile": "book",
                "variants": variants,
                "dewarp": params["dewarp"],
                "dewarp_engine": params["dewarp_engine"],
                "assemble_pdf": True,
            }
            if quad_inp is not None:
                quad = runner.quad_override_for(quad_inp)
                if quad is not None:
                    scan_args["quad_overrides"] = {artifact_id: quad}
            try:
                scan = runner.call_op(
                    "scan_process", scan_args,
                    source_ids=[artifact_id],
                    label_prefix=f"page-{page_no + 1}-scan",
                    ship_roles=frozenset({"variant", "overlay"}),
                )
            except common.StepFailure as exc:
                runner.add_gap(
                    step_id="scan", error_code=exc.error_code,
                    message=exc.message, input_index=index,
                    hint=exc.hint,
                )
                step.status = "partial"
                continue
            data = scan["data"]
            summary = common.scan_dewarp_summary(scan)
            if summary is not None:
                summary = {"page": page_no + 1, **summary}
                scan_summaries.setdefault(index, []).append(summary)
                runner.set_input(
                    index,
                    extra={"scan": list(scan_summaries[index])},
                )
            for item in data.get("review_items") or []:
                runner.add_review(
                    item, prefix="book-scan", input_index=index)
            variant_ids = {
                k: v
                for k, v in (data.get("variant_artifact_ids")
                             or {}).items()
                if isinstance(v, str)
            }
            primary = (
                variant_ids.get("archival_color")
                or next((variant_ids[v] for v in variants
                         if v in variant_ids), None)
                or data.get("output_artifact_id")
            )
            if not primary:
                runner.add_gap(
                    step_id="scan",
                    error_code="low_confidence_review",
                    message=(
                        f"scan abstained on page {page_no + 1} "
                        f"(input {index}); review the overlay and "
                        "resume with a quad override"
                    ),
                    input_index=index,
                )
                step.status = "partial"
                continue
            scanned.append((index, primary))
    if not scanned:
        runner.finish_overrides(quad_applicable=True,
                                field_applicable=False)
        raise common.StepFailure(
            runner.dominant_error(),
            "book_scan produced no usable page; see review items "
            "for per-page gaps",
        )

    completed: list[tuple[int, str]] = []
    with runner.step("ocr") as step:
        for page_no, (index, primary) in enumerate(scanned):
            try:
                output_id, data = v11.ocr_pdf(
                    runner, common, primary,
                    languages=params.get("languages"),
                    output_type=params["output_type"],
                    label_prefix=f"page-{page_no + 1}-ocr",
                    input_index=index,
                )
            except common.StepFailure as exc:
                runner.add_gap(
                    step_id="ocr", error_code=exc.error_code,
                    message=(
                        f"OCR failed on scanned page "
                        f"{page_no + 1}: {exc.message}; the "
                        "rectified scan is kept as that page"
                    ),
                    input_index=index, hint=exc.hint,
                )
                # Keep the scanned page image PDF if it is a PDF;
                # otherwise the page cannot join the book PDF.
                if common.pdf_page_count(runner, primary):
                    completed.append((index, primary))
                step.status = "partial"
                continue
            completed.append((index, output_id))
            runner.set_input(
                index, status="completed", output_id=output_id,
                extra={"ocr": {
                    "pdfa_verdict": data.get("pdfa_verdict"),
                    "needs_review": bool(data.get("needs_review")),
                }},
            )
    if not completed:
        runner.finish_overrides(quad_applicable=True,
                                field_applicable=False)
        raise common.StepFailure(
            runner.dominant_error(),
            "book_scan OCR produced no usable page",
        )

    with runner.step("assemble") as step:
        source_ids = [oid for _, oid in completed]
        try:
            output_id = common.merge_pdfs(
                runner, source_ids,
                bookmark_titles=(
                    [f"Page {i + 1}" for i in range(len(source_ids))]
                    if len(source_ids) > 1 else None
                ),
                label="book.pdf",
            )
        except common.StepFailure as exc:
            runner.add_gap(
                step_id="assemble", error_code=exc.error_code,
                message=f"assembly failed: {exc.message}; first "
                        "completed page is the output",
                hint=exc.hint,
            )
            output_id = source_ids[0]
            step.status = "partial"
    runner.promote_role(output_id, "output")
    runner.finish_overrides(quad_applicable=True,
                            field_applicable=False)
    return {
        "output_artifact_id": output_id,
        "extra_manifest": {
            "book_scan": {
                "pages_in": len(pages),
                "pages_scanned": len(scanned),
                "pages_in_book": len(completed),
                "blank_pages_excluded": blank_pages,
            },
        },
    }
