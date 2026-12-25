"""document_search op (U2.2): document-scope search.

Corpus scope is U3.4 (per-principal FTS5); until it lands, corpus
search fails closed with ``missing_dependency`` rather than
returning an empty result set that looks like "no matches".
Hidden text follows ``hidden_text_policy`` (strip_and_flag default).
Signed documents are allowed (reads; mutation-only refusal per
plan Q-06/M-12). Section labels and excerpts are PII-masked
before slicing; casefold matches map back to original indices
(casefold expansion must not shift bboxes).
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from typing import Any

OP_SPEC = {"tool": "document_search", "slot": "light"}


def _load_sibling(name: str, module_name: str) -> Any:
    cached = sys.modules.get(module_name)
    if cached is not None:
        return cached
    spec = importlib.util.spec_from_file_location(
        module_name, Path(__file__).with_name(name)
    )
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    spec.loader.exec_module(module)
    return module


core = _load_sibling("inspect.py", "u22_read_core")
find = _load_sibling("find.py", "u22_read_find")
OpError = core.OpError


def run(ctx: Any) -> dict[str, Any]:
    args = ctx.args or {}
    deadline = core.Deadline(ctx)
    scope = args.get("scope", "document")
    if scope == "corpus":
        raise OpError(
            "missing_dependency",
            "corpus search is not available until the corpus index "
            "lands (U3.4); use scope=document",
        )
    if scope != "document":
        raise OpError("validation_failed", "scope must be document or corpus")
    if not args.get("source"):
        raise OpError(
            "validation_failed", "source is required for document-scope search"
        )
    query = args.get("query", "")
    if not isinstance(query, str) or not (1 <= len(query) <= 256):
        raise OpError("validation_failed", "query must be 1..256 characters")
    limit = int(args.get("limit", 20))
    policy = args.get("hidden_text_policy", "strip_and_flag")
    include_hidden = policy == "include_flagged"

    with core.open_document(ctx, args.get("source"), args) as doc:
        doc.require_content_access()
        artifact_id = doc.blob.artifact_id
        offset = core.cursor_offset(
            args.get("cursor"), "search", "document_search", args, artifact_id
        )
        results: list[dict[str, Any]] = []
        findings: list[dict[str, Any]] = []
        unusable: list[int] = []
        total = 0
        needle = query.casefold()

        if doc.kind == "pdf":
            section = ""
            for geom in doc.geometry:
                deadline.check()
                for entry in doc.page_findings(
                    geom.page, not include_hidden, deadline
                ):
                    if len(findings) < core.MAX_FINDINGS:
                        findings.append(entry)
                lines = doc.page_lines(geom.page, deadline)
                if not any(line.visible_text for line in lines):
                    unusable.append(geom.page)
                for line in lines:
                    if line.font_size >= 16 and line.visible_text:
                        section = core.mask_pii(line.visible_text[:4096], deadline)[:256]
                    if include_hidden:
                        chars = list(line.chars)
                        text = "".join(c.ch for c in chars)
                    else:
                        text, chars = find.visible_index_map(line)
                    if not text.strip():
                        continue
                    haystack, index_map = find.casefold_map(text)
                    start = 0
                    while True:
                        found = haystack.find(needle, start)
                        if found < 0:
                            break
                        end = found + len(needle)
                        orig_start, orig_end = find.folded_span(
                            index_map, found, end, len(text))
                        total += 1
                        if total > offset and len(results) < limit:
                            bbox = find.match_bbox(
                                chars, orig_start, orig_end, geom)
                            # Mask a margined segment whole, then
                            # slice with offsets mapped through
                            # the length-changing mask.
                            excerpt = core.masked_window(
                                text, orig_start, orig_end,
                                context=80, limit=1024,
                            )
                            item: dict[str, Any] = {
                                "artifact_id": artifact_id,
                                "page": geom.page,
                                "bbox": bbox,
                                "excerpt": excerpt or "(match)",
                                "basis": "native",
                                "confidence_summary": {
                                    "stage": "search",
                                    "calibration_status": "uncalibrated",
                                    "score": 1.0,
                                    "components": {"exact_substring": True},
                                },
                                "ref": core.hit_ref(artifact_id, geom.page, bbox),
                            }
                            if section:
                                item["section"] = section
                            results.append(item)
                        start = found + max(1, len(needle))
            for entry in core.channel_findings(
                doc,
                stripped_channels=set()
                if include_hidden
                else {"annotation", "attachment", "form_value",
                      "bookmark", "metadata"},
            ):
                if len(findings) < core.MAX_FINDINGS:
                    findings.append(entry)
        else:
            # Every image frame/page is unusable for native text.
            unusable = list(range(1, doc.page_count + 1))
            for entry in core.channel_findings(
                doc,
                stripped_channels=set() if include_hidden else {"exif"},
            ):
                if len(findings) < core.MAX_FINDINGS:
                    findings.append(entry)

        returned_end = offset + len(results)
        truncated = total > returned_end
        data: dict[str, Any] = {
            "hit_count": total,
            "unusable_pages": unusable[: core.MAX_PAGES],
            "hidden_text_findings": findings[: core.MAX_FINDINGS],
            "results": results,
            "content_warning": core.CONTENT_WARNING,
            "truncated": truncated,
        }
        if truncated:
            data["next_cursor"] = core.make_cursor(
                "search", "document_search", args, artifact_id, returned_end
            )
            data["truncation"] = core.truncation_meta(
                "item_limit", total, returned_end
            )
        return {"data": data}
