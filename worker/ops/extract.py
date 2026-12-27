"""document_extract op (U2.2): native text/layout/tables/metadata.

Hidden text is stripped and flagged by default; ``include_flagged``
keeps it in blocks but still reports findings. Unscoped extraction
of a >10-page document returns a ``document_map`` instead of dumping
every page (plan U2.2 invariant). Signed documents are allowed
(reads; mutation-only refusal per plan Q-06/M-12);
encrypted/damaged/XFA documents fail closed via the shared core
gate in inspect.py.

``max_bytes`` is a TOTAL response budget: the JSON sizes of
blocks + markdown + tables + hidden_text_findings together must
fit it (the one exception is a single first block larger than the
budget, returned whole so cursor pagination can progress; tables/
findings/markdown are trimmed around it). ``blocks`` is capped at
2000 in total across text/metadata/annotation/link/attachment/
caption blocks, not per source.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from typing import Any

OP_SPEC = {"tool": "document_extract", "slot": "light"}


def _load_core() -> Any:
    cached = sys.modules.get("u22_read_core")
    if cached is not None:
        return cached
    spec = importlib.util.spec_from_file_location(
        "u22_read_core", Path(__file__).with_name("inspect.py")
    )
    module = importlib.util.module_from_spec(spec)
    sys.modules["u22_read_core"] = module
    spec.loader.exec_module(module)
    return module


core = _load_core()
OpError = core.OpError

MAX_BLOCKS = 2000
MAX_TABLES = 200


def _json_size(value: Any) -> int:
    return len(json.dumps(value, ensure_ascii=False).encode("utf-8"))


def _list_json_size(sizes: list[int]) -> int:
    """Exact JSON size of a list from item sizes.

    _json_size uses json.dumps defaults, whose item separator is
    ", " (2 bytes); brackets plus 2*(n-1) separator bytes.
    """
    return 2 + sum(sizes) + 2 * max(0, len(sizes) - 1)


def _fit_list(items: list[Any], budget: int) -> tuple[list[Any], bool]:
    """Trim a list from the end until its JSON size fits budget.

    Separator accounting is exact: brackets plus ", " between
    items, not one byte per item or none (which let the total
    response exceed max_bytes by the separator bytes).
    """
    out = list(items)
    sizes = [_json_size(item) for item in out]
    total = _list_json_size(sizes)
    truncated = False
    while out and total > budget:
        total -= sizes.pop() + (2 if len(out) >= 2 else 0)
        out.pop()
        truncated = True
    return out, truncated


def _fit_tables(
    tables: list[dict[str, Any]], budget: int
) -> tuple[list[dict[str, Any]], bool]:
    """Trim tables (whole tables, then rows, then cells) to budget."""
    out = [
        {"page": t["page"], "rows": [list(row) for row in t["rows"]]}
        for t in tables
    ]
    truncated = False
    sizes = [_json_size(table) for table in out]
    total = _list_json_size(sizes)
    while len(out) > 1 and total > budget:
        total -= sizes.pop() + (2 if len(out) >= 2 else 0)
        out.pop()
        truncated = True
    if out and total > budget:
        truncated = True
        rows = out[0]["rows"]
        row_sizes = [_json_size(row) for row in rows]
        # Single-table list: brackets + table wrapper (whose own
        # "rows": [] brackets are counted in the wrapper size) +
        # row sizes + commas between rows.
        total = (
            2 + _json_size({"page": out[0]["page"], "rows": []})
            + sum(row_sizes) + 2 * max(0, len(rows) - 1)
        )
        while len(rows) > 1 and total > budget:
            total -= row_sizes.pop() + 2  # row plus ", " separator
            rows.pop()
        while rows and total > budget:
            if len(rows[0]) > 1:
                total -= _json_size(rows[0].pop()) + 2
            elif rows[0] and rows[0][0]:
                cell = rows[0][0]
                before = _json_size(rows[0])
                rows[0][0] = cell[: len(cell) // 2]
                # Exact JSON delta (escaping makes char-count
                # deltas wrong for quotes/backslashes/controls).
                total -= before - _json_size(rows[0])
            else:
                rows.pop()
                break
        if not rows:
            out = []
    return out, truncated


def _scrub_hidden_cell(
        text: str, hidden_strings: list[str],
        guarded: bool = False) -> str:
    """Remove hidden text from a table cell at character level.

    Exact substring removal misses hidden chars interleaved with
    visible chars in the same line (the cell then contains the
    hidden characters in order but not contiguously), and
    pdfplumber may insert spaces between them. After exact
    removal, remove each hidden string as a subsequence, bounded
    to a plausible span so a coincidental far-apart subsequence
    in an unrelated cell is not carved up.

    Encoding-tolerant (fix6 B2): a clipped cell whose hidden
    text starts with WinAnsi punctuation (bullet/euro/quote/en
    dash) renders in pdfplumber as a code form -- "(cid:149)
    SECRET", "95SECRET" -- so the punctuation needle never
    matches and the secret leaks through tables. The
    alphanumeric subsequence of the hidden string is scrubbed
    too, together with an adjacent code rendering of its
    non-alphanumeric characters. Legit cells with punctuation
    are unaffected unless they contain the hidden alphanumeric
    sequence itself within a plausible span.

    Position-aware (fix7 item 2): the caller passes only the
    hidden strings whose char bboxes overlap this cell, so a
    hidden "No" elsewhere on the page no longer carves a legit
    "North" cell down to "rth" (likewise SECRET/SECRETARY,
    12/1234, bullet-12/12.50). When the cell has no bbox and
    position cannot be proven, ``guarded`` restricts scrubbing
    to boundary-delimited occurrences: a match flanked by
    alphanumeric characters, or continuing a larger number
    (12 inside 12.50), is part of a legit longer token and is
    left intact.
    """
    def bounded(value: str, start: int, end: int,
                needle: str) -> bool:
        if start > 0 and value[start - 1].isalnum():
            return False
        if end < len(value) and value[end].isalnum():
            return False
        if needle and needle[-1].isdigit() \
                and end + 1 < len(value) and value[end] == "." \
                and value[end + 1].isdigit():
            return False
        if needle and needle[0].isdigit() and start >= 2 \
                and value[start - 1] == "." \
                and value[start - 2].isdigit():
            return False
        return True

    def code_renderings(char: str) -> list[str]:
        """Forms pdfplumber may render one punctuation char as."""
        forms = [char, f"(cid:{ord(char)})", str(ord(char)),
                 format(ord(char), "x"), format(ord(char), "02x")]
        try:
            byte = char.encode("cp1252")[0]
        except (UnicodeEncodeError, IndexError):
            byte = None
        if byte is not None:
            forms += [f"(cid:{byte})", str(byte),
                      format(byte, "x"), format(byte, "02x")]
        return sorted(set(forms), key=len, reverse=True)

    def scrub_subsequence(
            text: str, needle: list[str], max_span: int,
            renderings: list[str]) -> str:
        while True:
            # Find an occurrence within the span bound; a
            # coincidental early subsequence spanning too far
            # must not shield a later true occurrence.
            indices = []
            for start_at, char in enumerate(text):
                if char != needle[0]:
                    continue
                trial: list[int] = []
                pos = 0
                limit = min(len(text), start_at + max_span)
                for index in range(start_at, limit):
                    if pos < len(needle) \
                            and text[index] == needle[pos]:
                        trial.append(index)
                        pos += 1
                        if pos == len(needle):
                            break
                if pos == len(needle):
                    if guarded and not bounded(
                            text, trial[0], trial[-1] + 1,
                            "".join(needle)):
                        continue
                    indices = trial
                    break
            if not indices:
                return text
            drop = set(indices)
            # Code renderings of hidden punctuation sitting
            # immediately before/after/between the matched
            # alphanumeric chars are part of the hidden cell.
            for form in renderings:
                if not form or form.isalnum() and len(form) < 2:
                    continue
                start = indices[0] - len(form)
                if start >= 0 and text[start:indices[0]] == form \
                        and (start == 0
                             or not text[start - 1].isalnum()):
                    drop.update(range(start, indices[0]))
                    break
            for form in renderings:
                end = indices[-1] + 1 + len(form)
                if text[indices[-1] + 1:end] == form and (
                        end >= len(text)
                        or not text[end].isalnum()):
                    drop.update(range(indices[-1] + 1, end))
                    break
            for first, second in zip(indices, indices[1:]):
                gap = text[first + 1:second]
                if gap and gap in renderings:
                    drop.update(range(first + 1, second))
            text = "".join(
                char for index, char in enumerate(text)
                if index not in drop
            )

    for hidden in sorted(hidden_strings, key=len, reverse=True):
        if not hidden:
            continue
        if guarded:
            out: list[str] = []
            pos = 0
            while True:
                found_at = text.find(hidden, pos)
                if found_at < 0:
                    break
                if bounded(text, found_at,
                           found_at + len(hidden),
                           hidden):
                    out.append(text[pos:found_at])
                    pos = found_at + len(hidden)
                else:
                    out.append(text[pos:found_at + 1])
                    pos = found_at + 1
            text = "".join(out) + text[pos:]
        elif hidden in text:
            text = text.replace(hidden, "")
        needle = [c for c in hidden if not c.isspace()]
        if len(needle) >= 2:
            text = scrub_subsequence(
                text, needle, 3 * len(needle) + 4, [])
        alnum = [c for c in hidden if c.isalnum()]
        if len(alnum) >= 2 and alnum != needle:
            renderings: list[str] = []
            punct = 0
            for char in hidden:
                if not char.isalnum() and not char.isspace():
                    punct += 1
                    renderings.extend(code_renderings(char))
            text = scrub_subsequence(
                text, alnum,
                2 * len(alnum) + 12 * punct + 8,
                sorted(set(renderings), key=len, reverse=True))
    return " ".join(text.split())


def _document_map(doc: Any, deadline: Any) -> list[dict[str, Any]]:
    entries = core.outline_entries(doc)
    if entries:
        out = []
        for i, entry in enumerate(entries[:500]):
            # Mask before slicing: a title is a label, not content.
            item = {
                "title": core.mask_pii(entry["title"][:4096], deadline)[:512],
                "start_page": entry["start_page"],
            }
            if i + 1 < len(entries):
                item["end_page"] = max(
                    entry["start_page"], entries[i + 1]["start_page"] - 1
                )
            if entry.get("level"):
                item["level"] = entry["level"]
            out.append(item)
        return out
    out = []
    for geom in doc.geometry[:500]:
        deadline.check()
        title = ""
        for line in doc.page_lines(geom.page, deadline):
            if line.visible_text:
                title = core.mask_pii(line.visible_text[:4096], deadline)[:512]
                break
        out.append(
            {"title": title or f"Page {geom.page}", "start_page": geom.page,
             "end_page": geom.page, "level": 1}
        )
    return out


def _tables(doc: Any, pages: list[int],
            hidden_by_page: dict[int, list[tuple[str, Any]]],
            deadline: Any,
            region: list[float] | None = None,
            fail_closed_pages: Any = ()) -> list[dict[str, Any]]:
    """pdfplumber tables, hidden text scrubbed char-level per page.

    Tables obey the page scope (``pages``) and, when a region is
    given, the region: a cell is returned only when its bbox
    (pdfplumber top-left coordinates, the canonical space)
    intersects the region. Cells without a bbox cannot be proven
    inside and are excluded under a region. Returning the whole
    table for a region elsewhere leaked out-of-scope cells.

    Hidden scrubbing is position-aware (fix7 item 2): each
    hidden string carries the union bbox of its hidden chars
    (canonical top-left points, the pdfplumber cell space) and
    only scrubs cells it overlaps, so legit cells elsewhere on
    the page that merely contain the hidden string as a
    substring/subsequence (North, SECRETARY, 1234, 12.50) stay
    intact, while the hidden cell itself still scrubs every
    WinAnsi code rendering. A cell without a bbox falls back
    to boundary-guarded scrubbing.
    """
    try:
        import pdfplumber
    except ImportError:
        raise OpError("missing_dependency", "pdfplumber is not available") from None
    tables: list[dict[str, Any]] = []
    collected_chars = 0
    password = doc._password or ""
    try:
        with pdfplumber.open(str(doc.blob.path), password=password) as pdf:
            for page_no in pages:
                deadline.check()
                if page_no in fail_closed_pages:
                    # Page attribution failed closed and blocks
                    # are stripped whole; pdfplumber tables would
                    # re-leak the same text (fix5 B6), so the
                    # page contributes no tables at all.
                    continue
                if page_no > len(pdf.pages):
                    continue
                try:
                    found = pdf.pages[page_no - 1].find_tables() or []
                except Exception:
                    continue
                for table in found:
                    if len(tables) >= MAX_TABLES:
                        return tables
                    try:
                        raw = table.extract() or []
                        cell_rows = [row.cells for row in table.rows]
                    except Exception:
                        continue
                    rows: list[list[str]] = []
                    for row_index, raw_row in enumerate(raw[:2000]):
                        row = []
                        bboxes = (cell_rows[row_index]
                                  if row_index < len(cell_rows) else [])
                        for cell_index, cell in enumerate(
                                list(raw_row)[:128]):
                            bbox = (bboxes[cell_index]
                                    if cell_index < len(bboxes)
                                    else None)
                            if region is not None:
                                if bbox is None or (
                                        bbox[2] < region[0]
                                        or bbox[0] > region[2]
                                        or bbox[3] < region[1]
                                        or bbox[1] > region[3]):
                                    row.append("")
                                    continue
                            text = core.clean_text(cell or "", 4096)
                            entries = hidden_by_page.get(
                                page_no, [])
                            if bbox is None:
                                hidden = [s for s, _ in entries]
                                guarded = True
                            else:
                                hidden = [
                                    s for s, hb in entries
                                    if hb is None or (
                                        hb[0] <= bbox[2] + 0.5
                                        and hb[2] >= bbox[0] - 0.5
                                        and hb[1] <= bbox[3] + 0.5
                                        and hb[3] >= bbox[1] - 0.5)
                                ]
                                guarded = False
                            text = _scrub_hidden_cell(
                                text, hidden, guarded=guarded)
                            row.append(text[:4096])
                        if any(row):
                            rows.append(row)
                    if rows:
                        tables.append({"page": page_no, "rows": rows})
                        collected_chars += sum(
                            len(cell) for row in rows for cell in row
                        )
                        # Bound collection memory; the response
                        # budget trims further and flags truncated.
                        if collected_chars > 1_048_576:
                            return tables
    except OpError:
        raise
    except Exception:
        raise OpError(
            "unsupported_format", "table extraction failed on this document"
        ) from None
    return tables


def run(ctx: Any) -> dict[str, Any]:
    args = ctx.args or {}
    deadline = core.Deadline(ctx)
    fmt = args.get("format", "json")
    include = args.get("include")
    if include is None:
        include = ["tables"] if fmt == "rows" else ["text"]
    include = list(include)
    policy = args.get("hidden_text_policy", "strip_and_flag")
    include_hidden = policy == "include_flagged"
    max_bytes = min(524288, max(1024, int(args.get("max_bytes", 131072))))

    with core.open_document(ctx, args.get("source"), args) as doc:
        doc.require_content_access()
        artifact_id = doc.blob.artifact_id

        # Scope resolution: ref > pages > region-only > unscoped.
        ref_payload = None
        ref_page = None
        ref_bbox = None
        if args.get("ref"):
            ref_payload = core.decode_ref(args["ref"], artifact_id)
            ref_page, ref_bbox = core.validate_ref_bounds(
                ref_payload, doc)
        scoped = bool(args.get("pages") or ref_payload or args.get("region")
                      or args.get("cursor"))
        if doc.kind == "pdf" and not scoped and doc.page_count > 10:
            findings: list[dict[str, Any]] = []
            for geom in doc.geometry[: core.MAX_PAGES]:
                deadline.check()
                findings.extend(
                    doc.page_findings(geom.page, not include_hidden, deadline)
                )
                if len(findings) >= core.MAX_FINDINGS:
                    break
            # Total budget applies here too: findings + document_map.
            findings = findings[: core.MAX_FINDINGS]
            doc_map, map_cut = _fit_list(
                _document_map(doc, deadline),
                max(0, max_bytes - min(_json_size(findings),
                                        max_bytes // 4)),
            )
            findings, findings_cut = _fit_list(
                findings, max(0, max_bytes - _json_size(doc_map))
            )
            map_data: dict[str, Any] = {
                "artifact_id": artifact_id,
                "extracted_pages": [],
                "basis": "native" if doc.geometry else "none",
                "confidence_summary": {
                    "stage": "extract",
                    "calibration_status": "uncalibrated",
                    "score": 1.0,
                    "components": {"document_map": True,
                                   "page_count": doc.page_count},
                },
                "content_warning": core.CONTENT_WARNING,
                "hidden_text_findings": findings,
                "document_map": doc_map,
                "blocks": [],
                "tables": [],
                "truncated": bool(findings_cut or map_cut),
            }
            if map_data["truncated"]:
                map_data["truncation"] = core.truncation_meta(
                    "field_limit", len(doc_map) + 1, len(doc_map),
                    fields=["document_map", "hidden_text_findings"],
                )
            return {"data": map_data}

        if ref_payload:
            pages = [ref_page]
        elif args.get("pages"):
            pages = core.parse_pages(args["pages"], doc.page_count)
        else:
            pages = list(range(1, doc.page_count + 1))
        region = args.get("region") or ref_bbox
        if region is not None:
            try:
                core._proto.validate_rect(region)
            except Exception:
                raise OpError("validation_failed", "region is not a valid rect") from None
            # Validate against EVERY selected page, not just a
            # single-page scope: a region valid on page 1 but
            # outside a smaller page 2 (or a region-only extract
            # over the whole document) previously skipped bounds
            # validation entirely and silently filtered by a rect
            # that does not exist on those pages.
            if doc.geometry:
                for page_no in pages:
                    region = core.validate_region_bounds(
                        region, doc.geometry[page_no - 1])

        blocks: list[dict[str, Any]] = []
        blocks_capped = False
        findings: list[dict[str, Any]] = []
        findings_overflow = False
        hidden_by_page: dict[int, list[tuple[str, Any]]] = {}

        def collect_hidden(page_no: int) -> None:
            """Hidden runs with char bboxes for table scrub.

            Per-char hidden runs, not just the whole line: a
            fail-closed line merges visible and hidden chars
            ("ApplesCELLSECRET"), which never matches a table
            cell, while the hidden run ("CELLSECRET") does
            (fix5 B6). Each run carries the union bbox of its
            hidden chars so scrubbing is position-aware and
            legit cells elsewhere stay intact (fix7 item 2).
            """
            def union(chars: list) -> Any:
                boxes = [c.bbox for c in chars if c.bbox]
                if not boxes:
                    return None
                return [min(b[0] for b in boxes),
                        min(b[1] for b in boxes),
                        max(b[2] for b in boxes),
                        max(b[3] for b in boxes)]

            existing = hidden_by_page.setdefault(page_no, [])
            for line in doc.page_lines(page_no, deadline):
                if not line.hidden_text:
                    continue
                runs: list[tuple[str, Any]] = []
                run = ""
                run_chars: list = []
                for char in line.chars:
                    if char.channel is not None:
                        run += char.ch
                        run_chars.append(char)
                    elif run:
                        runs.append((run, union(run_chars)))
                        run = ""
                        run_chars = []
                if run:
                    runs.append((run, union(run_chars)))
                hidden_chars = [
                    c for c in line.chars if c.channel is not None]
                runs.append(
                    (line.hidden_text, union(hidden_chars)))
                for item in runs:
                    if item not in existing:
                        existing.append(item)

        pages_with_text = 0

        def add_block(block: dict[str, Any]) -> bool:
            """Append under the TOTAL blocks cap (all sources)."""
            nonlocal blocks_capped
            if len(blocks) >= MAX_BLOCKS:
                blocks_capped = True
                return False
            blocks.append(block)
            return True

        def extend_findings(new: list[dict[str, Any]]) -> None:
            nonlocal findings_overflow
            for entry in new:
                if len(findings) >= core.MAX_FINDINGS:
                    findings_overflow = True
                    return
                findings.append(entry)
        if doc.kind == "pdf" and ("text" in include or "layout" in include):
            for page_no in pages:
                deadline.check()
                geom = doc.geometry[page_no - 1]
                extend_findings(
                    doc.page_findings(page_no, not include_hidden, deadline)
                )
                page_has_text = False
                collect_hidden(page_no)
                for line in doc.page_lines(page_no, deadline):
                    text = line.text(include_hidden)
                    if not text:
                        continue
                    bbox = line.bbox(include_hidden, geom.width_pt, geom.height_pt)
                    if region is not None:
                        # Intersection, not center containment: a hit
                        # ref bbox covers only the matched span of a
                        # longer line.
                        if (bbox[2] < region[0] or bbox[0] > region[2]
                                or bbox[3] < region[1]
                                or bbox[1] > region[3]):
                            continue
                    page_has_text = True
                    kind = "heading" if line.font_size >= 16 else "paragraph"
                    if not add_block({
                        "page": page_no,
                        "kind": kind,
                        "text": text[:65536],
                        "basis": "native",
                        "bbox": bbox,
                        "confidence": 1.0,
                    }):
                        break
                if page_has_text:
                    pages_with_text += 1
                if blocks_capped:
                    break
        elif doc.kind == "pdf":
            for page_no in pages:
                extend_findings(
                    doc.page_findings(page_no, not include_hidden, deadline)
                )
                collect_hidden(page_no)

        # Non-page channels: included kinds become blocks, the rest
        # are stripped and flagged.
        stripped_channels: set[str] = set()
        # Metadata/attachments are document-level (page 1) blocks:
        # a restrictive page/region scope excludes them rather
        # than returning them for every scope.
        doc_level_in_scope = 1 in pages and region is None
        hidden_annots_excluded = 0
        hidden_annot_chars = 0
        if doc.kind == "pdf":
            if "metadata" in include and doc_level_in_scope:
                for key, value in list(doc.metadata.items())[:64]:
                    add_block({
                        "page": 1, "kind": "metadata",
                        "text": f"{key}: {value}"[:65536],
                        "basis": "metadata", "confidence": 1.0,
                    })
            else:
                stripped_channels.add("metadata")
            # Annotation/link blocks obey the page scope (and the
            # region, when the annotation has a rect): extracting
            # page 2 must not return page 1's annotations.
            page_scope = set(pages)

            def _annot_in_scope(annot: dict[str, Any]) -> bool:
                nonlocal hidden_annots_excluded, hidden_annot_chars
                if annot["page"] not in page_scope:
                    return False
                if annot.get("hidden") and not include_hidden:
                    # /F hidden/NoView/invisible or /OC off:
                    # excluded under strip_and_flag, returned only
                    # under include_flagged.
                    hidden_annots_excluded += 1
                    hidden_annot_chars += (
                        len(annot["contents"]) + len(annot["uri"]))
                    return False
                if region is not None:
                    if not annot["rect"]:
                        # No /Rect: cannot prove it is inside the
                        # region, so it is out of scope.
                        return False
                    geom = doc.geometry[annot["page"] - 1]
                    bbox = core.canonical_rect(annot["rect"], geom)
                    if (bbox[2] < region[0] or bbox[0] > region[2]
                            or bbox[3] < region[1]
                            or bbox[1] > region[3]):
                        return False
                return True

            if "annotations" in include:
                for annot in core.annotations(doc):
                    if annot["contents"] and _annot_in_scope(annot):
                        geom = doc.geometry[annot["page"] - 1]
                        block = {
                            "page": annot["page"], "kind": "annotation",
                            "text": annot["contents"][:65536],
                            "basis": "metadata", "confidence": 1.0,
                        }
                        if annot["rect"]:
                            block["bbox"] = core.canonical_rect(annot["rect"], geom)
                        add_block(block)
            else:
                stripped_channels.add("annotation")
            if "links" in include:
                for annot in core.annotations(doc):
                    if annot["uri"] and _annot_in_scope(annot):
                        add_block({
                            "page": annot["page"], "kind": "link",
                            "text": annot["uri"][:65536],
                            "basis": "metadata", "confidence": 1.0,
                        })
            if "attachments" in include and doc_level_in_scope:
                for name in core.attachment_names(doc):
                    add_block({
                        "page": 1, "kind": "attachment",
                        "text": name[:65536],
                        "basis": "metadata", "confidence": 1.0,
                    })
            else:
                stripped_channels.add("attachment")
            # Form values and bookmarks are never extracted here
            # (form_inspect is U3.2); they are flagged as stripped.
            stripped_channels.update({"form_value", "bookmark"})
            extend_findings(
                core.channel_findings(doc, stripped_channels=stripped_channels)
            )
            if hidden_annots_excluded and (
                    "annotations" in include or "links" in include):
                extend_findings([{
                    "channel": "annotation",
                    "stripped": True,
                    # char_count is characters, not annotations
                    # (fix5 minor); the annotation count is in
                    # the note.
                    "char_count": hidden_annot_chars,
                    "note": "hidden/NoView/OC-off annotations "
                            f"excluded under strip_and_flag "
                            f"({hidden_annots_excluded} annotations)",
                }])
        elif doc.kind == "image":
            if "metadata" in include and doc_level_in_scope:
                merged = dict(doc.metadata)
                merged.update(doc.exif_text)
                for key, value in list(merged.items())[:64]:
                    add_block({
                        "page": 1, "kind": "metadata",
                        "text": f"{key}: {value}"[:65536],
                        "basis": "metadata", "confidence": 1.0,
                    })
                extend_findings(
                    core.channel_findings(doc, stripped_channels=set())
                )
            else:
                extend_findings(
                    core.channel_findings(doc, stripped_channels={"exif"})
                )

        if doc.kind == "pdf" and "images" in include:
            for page_no in pages:
                geom = doc.geometry[page_no - 1]
                if geom.image_count:
                    add_block({
                        "page": page_no, "kind": "caption",
                        "text": f"{geom.image_count} embedded image(s) "
                                f"on page {page_no}",
                        "basis": "metadata", "confidence": 1.0,
                    })

        tables: list[dict[str, Any]] = []
        if doc.kind == "pdf" and ("tables" in include or fmt == "rows"):
            tables = _tables(
                doc, pages,
                {} if include_hidden else hidden_by_page, deadline,
                region=region,
                fail_closed_pages=(
                    () if include_hidden
                    else getattr(doc, "_fail_closed_pages", ())),
            )

        # TOTAL response budget: blocks + markdown + tables +
        # findings JSON sizes together fit max_bytes. Allocation:
        # first remaining block (progress guarantee) and its
        # markdown duplicate first, then findings, then tables,
        # then further blocks. A single oversized first block is
        # returned whole (never cut in half); everything else is
        # trimmed around it and flagged truncated.
        offset = core.cursor_offset(
            args.get("cursor"), "extract", "document_extract", args, artifact_id
        )
        total_blocks = len(blocks)
        if offset > total_blocks:
            raise OpError("cursor_stale", "cursor offset is beyond the result")

        def markdown_cost(block: dict[str, Any]) -> int:
            if fmt != "markdown":
                return 0
            chunk = ("# " if block["kind"] == "heading" else "") + block["text"]
            return _json_size(chunk) + 32  # page heading + joins

        first_cost = 0
        if offset < total_blocks:
            first_cost = _json_size(blocks[offset]) + markdown_cost(
                blocks[offset]
            )
        # Reserve the blocks list brackets (2 bytes) in the
        # findings/tables allocation so the exact total, separator
        # bytes included, fits max_bytes.
        findings, findings_cut = _fit_list(
            findings, max(0, max_bytes - first_cost - 2)
        )
        findings_truncated = findings_cut or findings_overflow
        tables, tables_truncated = _fit_tables(
            tables,
            max(0, max_bytes - first_cost - 2 - _json_size(findings)),
        )
        # Exact separator accounting: findings/tables JSON sizes
        # already include their brackets/commas; blocks add their
        # own brackets once and ", " per additional block.
        used = _json_size(findings) + _json_size(tables) + 2
        page_blocks: list[dict[str, Any]] = []
        next_offset = None
        for index in range(offset, total_blocks):
            cost = (
                _json_size(blocks[index]) + markdown_cost(blocks[index])
                + (2 if page_blocks else 0)
            )
            if page_blocks and used + cost > max_bytes:
                next_offset = index
                break
            page_blocks.append(blocks[index])
            used += cost
        truncated = bool(
            next_offset is not None or blocks_capped or tables_truncated
            or findings_truncated
        )

        basis = "native" if pages_with_text else "none"
        if pages_with_text and pages_with_text < len(pages):
            basis = "hybrid"
        data: dict[str, Any] = {
            "artifact_id": artifact_id,
            "extracted_pages": pages[: core.MAX_PAGES],
            "basis": basis,
            "confidence_summary": {
                "stage": "extract",
                "calibration_status": "uncalibrated",
                "score": 1.0 if pages_with_text else 0.0,
                "components": {
                    "pages_with_text": pages_with_text,
                    "pages_requested": len(pages),
                },
            },
            "content_warning": core.CONTENT_WARNING,
            "hidden_text_findings": findings,
            "blocks": page_blocks,
            "tables": tables,
            "truncated": truncated,
        }
        markdown_truncated = False
        if fmt == "markdown":
            md_lines: list[str] = []
            current_page = None
            for block in page_blocks:
                if block["page"] != current_page:
                    current_page = block["page"]
                    md_lines.append(f"\n## Page {current_page}\n")
                prefix = "# " if block["kind"] == "heading" else ""
                md_lines.append(prefix + block["text"])
            markdown = "\n".join(md_lines).strip()[:524288]
            # Enforce the total budget on the actual markdown
            # (page headings, join separators, JSON escaping),
            # trimming to the exact byte excess instead of halving.
            others = (
                _json_size(findings) + _json_size(tables)
                + _json_size(page_blocks)
            )
            budget_md = max_bytes - others
            if _json_size(markdown) > budget_md:
                markdown_truncated = True
                if budget_md < 2:
                    markdown = ""
                else:
                    lo, hi = 0, len(markdown)
                    while lo < hi:
                        mid = (lo + hi + 1) // 2
                        if _json_size(markdown[:mid]) <= budget_md:
                            lo = mid
                        else:
                            hi = mid - 1
                    markdown = markdown[:lo]
            data["markdown"] = markdown
            if markdown_truncated and not truncated:
                truncated = True
                data["truncated"] = True
        if next_offset is not None:
            data["next_cursor"] = core.make_cursor(
                "extract", "document_extract", args, artifact_id, next_offset
            )
            data["truncation"] = core.truncation_meta(
                "item_limit", total_blocks, offset + len(page_blocks)
            )
        elif truncated:
            cut_fields = [
                name for name, cut in (
                    ("tables", tables_truncated),
                    ("hidden_text_findings", findings_truncated),
                    ("markdown", markdown_truncated),
                    ("blocks", blocks_capped),
                ) if cut
            ]
            data["truncation"] = core.truncation_meta(
                "field_limit", len(page_blocks) + 1, len(page_blocks),
                fields=cut_fields or ["blocks"],
            )
        return {"data": data}
