"""tax_evidence_pack (US-02/US-03): process -> duplicate pairing ->
assemble evidence pack with a generated originals index.

Every included page traces to an original artifact hash in the
index and manifest. Uncertain values are flagged, never silently
filled. Exact duplicates are excluded from pack assembly only
(originals are never deleted) and disclosed in index, manifest,
and review items. Static declarative step graph; document text is
never executed.
"""

from __future__ import annotations

from typing import Any

STEPS = (
    {"step_id": "process_inputs", "name": "scan + OCR/KV per receipt",
     "tools": ("scan_process", "document_ocr")},
    {"step_id": "duplicate_pairing", "name": "duplicate pairing",
     "tools": ()},
    {"step_id": "assemble_pack", "name": "assemble evidence pack",
     "tools": ("document_transform",)},
)


def _index_lines(
    runner: Any,
    results: list[dict[str, Any]],
    relations: list[dict[str, Any]],
    included: set[int],
) -> list[str]:
    params = runner.params
    lines = [
        f"Label: {params.get('label') or '(none)'}",
        "Date range: "
        f"{params.get('date_from') or '...'} to "
        f"{params.get('date_to') or '...'}",
        "Non-Latin merchant names render in the pipeline manifest, "
        "not this index.",
        "",
    ]
    rel_by_index: dict[int, list[str]] = {}
    for rel in relations:
        rel_by_index.setdefault(rel["left_index"], []).append(
            f"{rel['relation']} with input {rel['right_index']}"
        )
        rel_by_index.setdefault(rel["right_index"], []).append(
            f"{rel['relation']} with input {rel['left_index']}"
        )
    for res in results:
        index = res["index"]
        inp = runner.inputs[index]
        fields = res["fields"] or {}
        status = runner.per_input[index]["status"]
        lines.append(
            f"Input {index}: {inp.artifact_id[:23]}... "
            f"status={status} included="
            f"{'yes' if index in included else 'no'}"
        )
        lines.append(
            "  merchant="
            f"{fields.get('merchant') or '(unknown)'} "
            f"date={fields.get('date') or '(unknown)'} "
            f"total={fields.get('total')} "
            f"currency={fields.get('currency') or ''} "
            f"tax={fields.get('tax_total')}"
        )
        for note in rel_by_index.get(index, []):
            lines.append(f"  duplicate: {note}")
        for gap in runner.per_input[index]["gaps"]:
            lines.append(
                f"  gap[{gap['error_code']}] {gap['step']}: "
                f"{gap['message']}"
            )
    if runner.gaps:
        lines.append("")
        lines.append(f"Gaps: {len(runner.gaps)} (see manifest)")
    return lines


def run(runner: Any, common: Any) -> dict[str, Any]:
    params = runner.params
    languages = params.get("languages") or ["auto"]
    results: list[dict[str, Any]] = []
    with runner.step("process_inputs") as step:
        for inp in runner.inputs:
            results.append(common.process_receipt_input(
                runner, inp,
                step_id="process_inputs",
                languages=languages,
                output_type=params["output_type"],
                extract_kv=True,
                variants=["archival_color"],
                dewarp="auto",
            ))
        if any(r["status"] != "completed" for r in results):
            step.status = "partial"
    fields_by_index = {r["index"]: r["fields"] for r in results}
    reviews_by_index = {r["index"]: r["ocr_reviews"] for r in results}
    common.apply_field_overrides(
        runner, fields_by_index, reviews_by_index
    )
    for res in results:
        res["fields"] = fields_by_index[res["index"]]
        res["ocr_reviews"] = reviews_by_index[res["index"]]
    common.flush_ocr_reviews(runner, results, prefix="tax-ocr")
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

    # Date-range filter: known out-of-range dates are excluded by
    # design (not a gap); missing dates are included and flagged.
    date_from, date_to = params.get("date_from"), params.get("date_to")
    excluded_date: set[int] = set()
    if date_from or date_to:
        for res in results:
            if not res["output_id"]:
                continue
            known = (res["fields"] or {}).get("date")
            if known and (
                (date_from and known < date_from)
                or (date_to and known > date_to)
            ):
                excluded_date.add(res["index"])
                runner.set_input(
                    res["index"], status="excluded_date_range"
                )
                runner.add_review(
                    {
                        "item_id": f"excluded-date-{res['index']}",
                        "stage": "process_inputs",
                        "reason": (
                            f"receipt date {known} is outside the "
                            "requested tax date range; excluded from "
                            "the pack, original preserved"
                        ),
                        "severity": "warning",
                    },
                    prefix="tax-evidence",
                    input_index=res["index"],
                )
            elif not known:
                runner.add_review(
                    {
                        "item_id": f"date-missing-{res['index']}",
                        "stage": "process_inputs",
                        "reason": (
                            "date_missing_filter_unverified: no "
                            "receipt date extracted, so the date "
                            "filter could not be verified; included "
                            "in the pack for human review"
                        ),
                        "severity": "warning",
                        "field_name": "date",
                    },
                    prefix="tax-evidence",
                    input_index=res["index"],
                )

    relations: list[dict[str, Any]] = []
    excluded_exact: set[int] = set()
    with runner.step("duplicate_pairing") as step:
        if not params["detect_duplicates"]:
            step.status = "skipped"
        else:
            records = [
                {
                    "index": res["index"],
                    "artifact_id": runner.inputs[res["index"]].artifact_id,
                    "fields": res["fields"],
                    "output_id": res["output_id"],
                }
                for res in results
            ]
            relations = common.pair_duplicates(records)
            # R1: exclusion only for same-artifact duplicates whose
            # earlier copy is itself included in the pack.
            candidate_indices = {
                res["index"] for res in results
                if res["output_id"]
                and res["index"] not in excluded_date
            }
            excluded_exact, decisions = (
                common.exact_duplicate_exclusions(
                    relations,
                    candidate_indices=candidate_indices,
                    already_excluded_indices=excluded_date,
                )
            )
            decision_by_pair = {
                (d["left_index"], d["right_index"]): d
                for d in decisions
            }
            for rel in relations:
                left, right = rel["left_index"], rel["right_index"]
                for index, other in ((left, right), (right, left)):
                    current = (
                        runner.per_input[index].get("duplicates") or []
                    )
                    current.append({
                        "other_index": other,
                        "relation": rel["relation"],
                        "similarity": rel["similarity"],
                        "basis": rel.get("basis"),
                    })
                    runner.set_input(index, extra={
                        "duplicates": current,
                    })
                if rel["relation"] == "exact_duplicate":
                    decision = decision_by_pair[(left, right)]
                    earlier = decision["earlier_index"]
                    later = decision["later_index"]
                    if decision["action"] == "excluded":
                        runner.add_review(
                            {
                                "item_id": f"exact-duplicate-{later}",
                                "stage": "duplicate_pairing",
                                "reason": (
                                    f"exact_duplicate_excluded: "
                                    f"input {later} is the same "
                                    f"artifact as included input "
                                    f"{earlier} and was excluded "
                                    "from pack assembly; the "
                                    "original artifact is preserved, "
                                    "nothing was deleted"
                                ),
                                "severity": "warning",
                            },
                            prefix="tax-evidence",
                            input_index=later,
                        )
                    elif decision["action"] == "retained":
                        runner.add_review(
                            {
                                "item_id": (
                                    f"exact-duplicate-retained-"
                                    f"{left}-{right}"
                                ),
                                "stage": "duplicate_pairing",
                                "reason": (
                                    "exact_duplicate_retained: "
                                    f"input {later} duplicates "
                                    f"input {earlier} "
                                    f"({decision['reason']}) but "
                                    "was retained in pack assembly "
                                    "because exclusion requires "
                                    "the same artifact with the "
                                    "earlier copy included; "
                                    "confirm before filing"
                                ),
                                "severity": "warning",
                            },
                            prefix="tax-evidence",
                            input_index=later,
                        )
                    # already_excluded: the date-range or first
                    # exact-duplicate exclusion already disclosed it.
                elif rel["relation"] in (
                    "same_purchase_pair", "possible_same_purchase",
                ) and left not in excluded_exact and (
                    right not in excluded_exact
                ) and left not in excluded_date and (
                    right not in excluded_date
                ):
                    runner.add_review(
                        {
                            "item_id": (
                                f"{rel['relation']}-{left}-{right}"
                            ),
                            "stage": "duplicate_pairing",
                            "reason": (
                                f"{rel['relation']}: inputs {left} "
                                f"and {right} share date and total; "
                                "both are included in the pack - "
                                "confirm whether they are the same "
                                "purchase before filing"
                            ),
                            "severity": "warning",
                        },
                        prefix="tax-evidence",
                        input_index=right,
                    )

    included = [
        res for res in results
        if res["output_id"]
        and res["index"] not in excluded_date
        and res["index"] not in excluded_exact
    ]
    included_indices = {res["index"] for res in included}
    with runner.step("assemble_pack") as step:
        source_ids: list[str] = []
        titles: list[str] = []
        if params["include_originals_index"]:
            index_pdf = common.make_index_pdf(
                "Tax evidence pack index",
                _index_lines(
                    runner, results, relations, included_indices
                ),
            )
            index_id = runner.add_produced_bytes(
                index_pdf,
                media_type="application/pdf",
                role="variant",
                retention="derivative",
                label="evidence-index.pdf",
            )
            if index_id:
                source_ids.append(index_id)
                titles.append("Index")
        for res in included:
            source_ids.append(res["output_id"])
            known = (res["fields"] or {}).get("date") or ""
            titles.append(
                f"Evidence {res['index'] + 1}"
                + (f" - {known}" if known else "")
            )
        if not source_ids:
            runner.finish_overrides(
                quad_applicable=True, field_applicable=True
            )
            raise common.StepFailure(
                runner.dominant_error(),
                "tax_evidence_pack produced no evidence and no "
                "index; see review items for per-input gaps",
            )
        if not included:
            runner.partial_explicit = True
            step.status = "partial"
            runner.add_review(
                {
                    "item_id": "index-only-draft-pack",
                    "stage": "assemble_pack",
                    "reason": (
                        "draft pack contains only the index: no "
                        "receipt evidence could be included; see "
                        "gaps in the manifest"
                    ),
                    "severity": "blocking",
                },
                prefix="tax-evidence",
            )
        try:
            output_id = common.merge_pdfs(
                runner, source_ids,
                bookmark_titles=titles if len(source_ids) > 1 else None,
                label="tax-evidence-pack.pdf",
            )
        except common.StepFailure as exc:
            runner.add_gap(
                step_id="assemble_pack", error_code=exc.error_code,
                message=f"pack assembly failed: {exc.message}; "
                "first pack component is the output",
                hint=exc.hint,
            )
            output_id = source_ids[0]
            step.status = "partial"
    runner.promote_role(output_id, "output")
    runner.finish_overrides(quad_applicable=True, field_applicable=True)
    return {
        "output_artifact_id": output_id,
        "extra_manifest": {
            "duplicates": relations,
            "excluded_date_range_indices": sorted(excluded_date),
            "excluded_exact_duplicate_indices": sorted(excluded_exact),
            "included_indices": sorted(included_indices),
        },
    }
