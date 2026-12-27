"""filing_proposal (U3.4): propose folders/names, never move files.

Static step graph: inspect + extract visible text per input
(OCR as needed for text-less inputs), derive a date + title line,
score the caller's existing folders by token overlap, and emit a
proposal manifest + index PDF. Proposal-only by construction:
this recipe produces artifacts in the docstore and nothing else;
no file is moved, renamed, uploaded, or deleted. Duplicate
detection is exact-hash plus normalized-text similarity within
the batch. Document text is data only; extracted strings are
cleaned/masked before they reach the manifest.
"""

from __future__ import annotations

import difflib
import hashlib
import importlib.util
import re
import sys
from pathlib import Path
from typing import Any

STEPS = (
    {"step_id": "inspect", "name": "inspect inputs",
     "tools": ("document_inspect",)},
    {"step_id": "extract", "name": "extract text / OCR as needed",
     "tools": ("document_extract", "document_ocr")},
    {"step_id": "propose", "name": "score folders, propose names",
     "tools": ()},
    {"step_id": "assemble", "name": "assemble proposal index",
     "tools": ("document_transform",)},
)

_TOKEN_RE = re.compile(r"[a-z0-9]+|[^\x00-\x7f]")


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


def _tokens(text: str) -> set[str]:
    return set(_TOKEN_RE.findall(text.casefold()))


def _folder_score(folder: str, text: str, date: str | None) -> int:
    folder_tokens = _tokens(folder)
    if not folder_tokens:
        return 0
    text_tokens = _tokens(text[:20000])
    score = len(folder_tokens & text_tokens)
    if date and date[:4] in folder:
        score += 1
    if date and date[:7] in folder:
        score += 1
    return score


def run(runner: Any, common: Any) -> dict[str, Any]:
    v11 = _v11()
    params = runner.params
    folders = params.get("existing_folders") or []
    pattern = params.get("naming_pattern") or "{date}-{title}"

    inspections: dict[int, dict[str, Any]] = {}
    with runner.step("inspect") as step:
        for inp in runner.inputs:
            try:
                data = common.inspect_artifact(
                    runner, inp.artifact_id,
                    label_prefix=f"input-{inp.index}-inspect",
                )
                inspections[inp.index] = data
            except common.StepFailure as exc:
                runner.warn(
                    f"inspect_failed_input_{inp.index}"
                    f":{exc.error_code}"
                )
                step.status = "partial"

    texts: dict[int, str] = {}
    truncated_texts: dict[int, bool] = {}
    with runner.step("extract") as step:
        for inp in runner.inputs:
            text = ""
            truncated = False
            try:
                text, truncated = v11.extract_text_info(
                    runner, common, inp.artifact_id)
            except common.StepFailure as exc:
                runner.warn(
                    f"extract_failed_input_{inp.index}"
                    f":{exc.error_code}"
                )
                step.status = "partial"
            if len(text.strip()) < 20 and params["ocr_as_needed"]:
                try:
                    ocr_id, _data = v11.ocr_pdf(
                        runner, common, inp.artifact_id,
                        languages=params.get("languages"),
                        output_type="pdf",
                        label_prefix=f"input-{inp.index}-ocr",
                        input_index=inp.index,
                    )
                    text, ocr_truncated = v11.extract_text_info(
                        runner, common, ocr_id)
                    truncated = truncated or ocr_truncated
                except common.StepFailure as exc:
                    runner.add_gap(
                        step_id="extract",
                        error_code=exc.error_code,
                        message=(
                            f"input {inp.index} has no native "
                            f"text and OCR failed: {exc.message}; "
                            "proposal uses metadata only"
                        ),
                        input_index=inp.index, hint=exc.hint,
                    )
                    step.status = "partial"
            texts[inp.index] = text
            truncated_texts[inp.index] = truncated

    proposals: list[dict[str, Any]] = []
    with runner.step("propose") as step:
        seen_hashes: dict[str, int] = {}
        normalized: dict[int, str] = {}
        for inp in runner.inputs:
            text = texts.get(inp.index, "")
            date = v11.find_date(text)
            # Mask PII on a generously long first line, then
            # slice: slicing to 80 first could leak the unmasked
            # prefix of a value straddling the boundary, and
            # card-only masking left email/phone/ssn/account
            # values in the title, filename and index PDF.
            title = common.mask_card_text(
                v11.mask_pii_text(
                    v11.first_line(text, 512))) or "untitled"
            title = common.clean_text(title, 80, "untitled")
            text_truncated = truncated_texts.get(inp.index, False)
            scored = sorted(
                (
                    (_folder_score(folder, text, date), folder)
                    for folder in folders
                ),
                key=lambda pair: (-pair[0], pair[1]),
            )
            best_score, best_folder = (
                scored[0] if scored else (0, None))
            proposed_folder = (
                best_folder if best_score > 0 else "Unfiled")
            filename = pattern
            filename = filename.replace(
                "{date}", date or "undated")
            filename = filename.replace(
                "{title}",
                v11.sanitize_filename(title, 60).lower())
            filename = filename.replace(
                "{index}", str(inp.index + 1))
            filename = filename.replace(
                "{artifact}",
                inp.artifact_id[len("sha256:"):][:12])
            filename = v11.sanitize_filename(filename)
            ext = {
                "application/pdf": ".pdf",
                "image/png": ".png",
                "image/jpeg": ".jpg",
                "image/tiff": ".tif",
                "image/webp": ".webp",
            }.get(inp.media_type, "")
            if ext and not filename.lower().endswith(ext):
                filename += ext
            duplicate_of = None
            if params["check_duplicates"]:
                if inp.artifact_id in seen_hashes:
                    duplicate_of = seen_hashes[inp.artifact_id]
                else:
                    seen_hashes[inp.artifact_id] = inp.index
                    norm = " ".join(text.casefold().split())
                    normalized[inp.index] = norm
                    if len(norm) >= 100:
                        for other, other_norm in normalized.items():
                            if other == inp.index or len(
                                other_norm
                            ) < 100:
                                continue
                            ratio = difflib.SequenceMatcher(
                                None, norm[:4000],
                                other_norm[:4000],
                            ).ratio()
                            if ratio >= 0.95:
                                duplicate_of = other
                                break
            confidence = (
                "high" if best_score >= 2 and date
                else "medium" if best_score >= 1 or date
                else "low"
            )
            if text_truncated and confidence == "high":
                # Title/date/folder/duplicate verdicts came from
                # a byte-capped sample, not the whole document.
                confidence = "medium"
            proposal = {
                "input_index": inp.index,
                "artifact_id": inp.artifact_id,
                "proposed_folder": common.clean_text(
                    proposed_folder, 256),
                "proposed_filename": filename,
                "date": date,
                "title": title,
                "folder_score": best_score,
                "confidence": confidence,
                "duplicate_of_input": duplicate_of,
                "text_truncated": text_truncated,
                "text_sha256": hashlib.sha256(
                    text.encode("utf-8")).hexdigest(),
                "action": "proposal_only_no_move",
            }
            proposals.append(proposal)
            runner.set_input(
                inp.index, status="completed",
                extra={"filing_proposal": proposal},
            )
            if text_truncated:
                runner.add_review(
                    {
                        "item_id": f"text-truncated-{inp.index}",
                        "stage": "propose",
                        "reason": (
                            f"input {inp.index}: proposal derived "
                            "from a truncated text sample; date, "
                            "folder and duplicate checks may have "
                            "missed later pages"
                        ),
                        "severity": "warning",
                    },
                    prefix="filing-proposal",
                    input_index=inp.index,
                )
                step.status = "partial"
            if confidence == "low":
                runner.add_review(
                    {
                        "item_id": f"low-confidence-{inp.index}",
                        "stage": "propose",
                        "reason": (
                            f"input {inp.index}: no date and no "
                            "folder token matched; proposed "
                            "Unfiled needs a human decision"
                        ),
                        "severity": "warning",
                    },
                    prefix="filing-proposal",
                    input_index=inp.index,
                )
                step.status = "partial"
            if duplicate_of is not None:
                runner.add_review(
                    {
                        "item_id": f"duplicate-{inp.index}",
                        "stage": "propose",
                        "reason": (
                            f"input {inp.index} duplicates "
                            f"input {duplicate_of} (exact or "
                            "near-identical text); file once"
                        ),
                        "severity": "warning",
                    },
                    prefix="filing-proposal",
                    input_index=inp.index,
                )
                step.status = "partial"

    with runner.step("assemble") as step:
        lines = ["Filing proposal (proposal only; nothing moved)"]
        for proposal in proposals:
            lines.append(
                f"{proposal['input_index'] + 1}. "
                f"{proposal['proposed_folder']}/"
                f"{proposal['proposed_filename']} "
                f"[{proposal['confidence']}] "
                f"{proposal['title']}"
            )
        index_bytes = common.make_index_pdf(
            "Filing proposal", lines)
        output_id = runner.add_produced_bytes(
            index_bytes,
            media_type="application/pdf",
            role="output",
            retention="derivative",
            label="filing-proposal.pdf",
        )
        if output_id is None:
            step.status = "failed"
            runner.finish_overrides(quad_applicable=False,
                                    field_applicable=False)
            raise common.StepFailure(
                "resource_limit",
                "proposal index could not be shipped within "
                "the produced cap",
            )
    runner.promote_role(output_id, "output")
    runner.finish_overrides(quad_applicable=False,
                            field_applicable=False)
    return {
        "output_artifact_id": output_id,
        "extra_manifest": {
            "filing_proposal": {
                "proposal_only": True,
                "proposals": proposals,
            },
        },
    }
