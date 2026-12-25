"""document_compare op (U2.2): exact / phash / native PDF diff.

Sync, at most 8 sources (schema). Exact-hash comparison parses
nothing, so it works even for signed/encrypted/damaged artifacts;
phash and pdf_diff are reads, so signed documents are allowed
(mutation-only refusal per plan Q-06/M-12), while
encrypted/damaged documents fail closed via the shared gate.
Similarity is penalized for page-count mismatch: extra pages
score 0 in pdf_diff and the phash similarity is scaled by
min/max page count, so a 1-page doc is never a near-duplicate
of a 100-page doc sharing its first page. Diff text is
PII-masked before it is sliced to the byte cap.
OCR/KV ``same_purchase_pair`` is async pipeline work (U2.6), not here.
"""

from __future__ import annotations

import difflib
import hashlib
import importlib.util
import math
import sys
from pathlib import Path
from typing import Any

OP_SPEC = {"tool": "document_compare", "slot": "light"}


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

MAX_DIFF_PAGES_TOTAL = 200
MAX_DIFF_BYTES = 256 << 10


def phash_image(image: Any) -> int:
    """64-bit DCT perceptual hash of a PIL image."""
    gray = image.convert("L").resize((32, 32))
    get_pixels = getattr(gray, "get_flattened_data", None) or gray.getdata
    pixels = list(get_pixels())
    # 2D DCT-II, keep the low-frequency 8x8 block.
    cos_table = [
        [math.cos((2 * x + 1) * u * math.pi / 64.0) for x in range(32)]
        for u in range(8)
    ]
    coeffs: list[float] = []
    for v in range(8):
        for u in range(8):
            total = 0.0
            for y in range(32):
                row = pixels[y * 32:(y + 1) * 32]
                row_sum = sum(row[x] * cos_table[u][x] for x in range(32))
                total += row_sum * cos_table[v][y]
            coeffs.append(total)
    ordered = sorted(coeffs[1:])
    median = ordered[len(ordered) // 2]
    bits = 0
    for coeff in coeffs:
        bits = (bits << 1) | (1 if coeff > median else 0)
    return bits


def _first_page_image(doc: Any) -> Any | None:
    if doc.kind == "image":
        from PIL import Image, ImageOps

        with Image.open(doc.blob.path) as img:
            img.seek(0)
            # Decode cap from the header BEFORE convert; draft
            # decode (JPEG) first so large photos still hash.
            if img.size[0] * img.size[1] > core.MAX_DECODE_PIXELS:
                try:
                    img.draft("RGB", (512, 512))
                except Exception:
                    pass
            if img.size[0] * img.size[1] > core.MAX_DECODE_PIXELS:
                raise OpError(
                    "resource_limit",
                    "image frame exceeds the decode pixel cap; "
                    "refusing to convert it",
                )
            return ImageOps.exif_transpose(img).convert("RGB")
    if doc.kind == "pdf" and doc._pdfium is not None and doc.geometry:
        geom = doc.geometry[0]
        scale = min(1.0, 512.0 / max(geom.width_pt, geom.height_pt, 1.0))
        page = doc._pdfium[0]
        try:
            return page.render(scale=scale).to_pil().convert("RGB")
        finally:
            page.close()
    return None


def _page_image(doc: Any, page_no: int) -> Any | None:
    if doc.kind != "pdf" or doc._pdfium is None:
        return _first_page_image(doc) if page_no == 1 else None
    geom = doc.geometry[page_no - 1]
    scale = min(1.0, 256.0 / max(geom.width_pt, geom.height_pt, 1.0))
    page = doc._pdfium[page_no - 1]
    try:
        return page.render(scale=scale).to_pil().convert("RGB")
    finally:
        page.close()


def _relation(similarity: float, exact: bool) -> str:
    if exact:
        return "exact_duplicate"
    if similarity >= 0.95:
        return "near_duplicate"
    if similarity >= 0.70:
        return "same_template"
    if similarity >= 0.40:
        return "modified"
    return "unrelated"


def run(ctx: Any) -> dict[str, Any]:
    args = ctx.args or {}
    deadline = core.Deadline(ctx)
    sources = args.get("sources") or []
    mode = args.get("mode", "both")
    if not (2 <= len(sources) <= 8):
        raise OpError("validation_failed", "sources must contain 2..8 artifacts")
    if mode not in ("exact_phash", "pdf_diff", "both"):
        raise OpError("validation_failed", "unknown compare mode")

    docs: list[Any] = []
    try:
        for source in sources:
            docs.append(core.open_document(ctx, source, {}, for_inspect=True))
        # Exact-hash comparison parses nothing and is exempt from the
        # encrypted/damaged gate; phash/pdf_diff are not (signed is
        # allowed for reads). Gate only documents that participate
        # in a non-identical pair.
        gated = set()
        for i in range(len(docs)):
            for j in range(i + 1, len(docs)):
                if docs[i].blob.artifact_id != docs[j].blob.artifact_id:
                    gated.update((i, j))
        for index in sorted(gated):
            docs[index].require_content_access(text_op=(mode != "exact_phash"))

        pairs: list[dict[str, Any]] = []
        page_diffs: list[dict[str, Any]] = []
        diff_chunks: list[str] = []
        bases: set[str] = set()

        for i in range(len(docs)):
            for j in range(i + 1, len(docs)):
                deadline.check()
                left, right = docs[i], docs[j]
                exact = left.blob.artifact_id == right.blob.artifact_id
                if exact:
                    pairs.append({
                        "left_artifact_id": left.blob.artifact_id,
                        "right_artifact_id": right.blob.artifact_id,
                        "relation": "exact_duplicate",
                        "similarity": 1.0,
                        "basis": "sha256",
                    })
                    bases.add("sha256")
                    continue
                similarities: list[float] = []
                pair_bases: list[str] = []
                pair_header_added = False
                hamming: int | None = None
                if mode in ("exact_phash", "both"):
                    left_img = _first_page_image(left)
                    right_img = _first_page_image(right)
                    if left_img is not None and right_img is not None:
                        hamming = bin(
                            phash_image(left_img) ^ phash_image(right_img)
                        ).count("1")
                        # First-page phash must not call a 1-page
                        # doc a near-duplicate of a longer doc
                        # sharing page 1: scale by page-count ratio.
                        page_factor = min(
                            left.page_count, right.page_count
                        ) / max(left.page_count, right.page_count, 1)
                        similarities.append(
                            (1.0 - hamming / 64.0) * page_factor
                        )
                        pair_bases.append("phash")
                if mode in ("pdf_diff", "both") and left.kind == right.kind == "pdf":
                    if left.page_count + right.page_count > MAX_DIFF_PAGES_TOTAL:
                        raise OpError(
                            "resource_limit",
                            "pdf_diff is capped at 200 total pages per pair; "
                            "use exact_phash for larger documents",
                        )
                    text_similarities: list[float] = []
                    for page_no in range(
                        1, max(left.page_count, right.page_count) + 1
                    ):
                        deadline.check()
                        if page_no > left.page_count:
                            # Extra page scores 0 similarity: page
                            # count mismatch is penalized, not
                            # averaged away over common pages only.
                            text_similarities.append(0.0)
                            if i == 0 and j == 1:
                                added = sum(
                                    1 for line in right.page_lines(
                                        page_no, deadline)
                                    if line.visible_text
                                )
                                page_diffs.append(
                                    {"page": page_no, "status": "added",
                                     "added_lines": added,
                                     "removed_lines": 0}
                                )
                            continue
                        if page_no > right.page_count:
                            text_similarities.append(0.0)
                            if i == 0 and j == 1:
                                removed = sum(
                                    1 for line in left.page_lines(
                                        page_no, deadline)
                                    if line.visible_text
                                )
                                page_diffs.append(
                                    {"page": page_no, "status": "removed",
                                     "added_lines": 0,
                                     "removed_lines": removed}
                                )
                            continue
                        left_lines = [
                            line.visible_text
                            for line in left.page_lines(page_no, deadline)
                            if line.visible_text
                        ]
                        right_lines = [
                            line.visible_text
                            for line in right.page_lines(page_no, deadline)
                            if line.visible_text
                        ]
                        matcher = difflib.SequenceMatcher(
                            None, left_lines, right_lines, autojunk=False
                        )
                        text_similarities.append(matcher.ratio())
                        added = removed = 0
                        for tag, i1, i2, j1, j2 in matcher.get_opcodes():
                            if tag in ("replace", "delete"):
                                removed += i2 - i1
                            if tag in ("replace", "insert"):
                                added += j2 - j1
                        visual = None
                        left_page_img = _page_image(left, page_no)
                        right_page_img = _page_image(right, page_no)
                        if left_page_img is not None and right_page_img is not None:
                            dist = bin(
                                phash_image(left_page_img)
                                ^ phash_image(right_page_img)
                            ).count("1")
                            visual = round(1.0 - dist / 64.0, 4)
                        if left_lines == right_lines and (
                            visual is None or visual >= 0.98
                        ):
                            status = "identical"
                        elif left_lines != right_lines:
                            status = "text_changed"
                        else:
                            status = "layout_changed"
                        entry: dict[str, Any] = {
                            "page": page_no,
                            "status": status,
                            "added_lines": added,
                            "removed_lines": removed,
                        }
                        if visual is not None:
                            entry["visual_similarity"] = visual
                        # page_diffs describes the first pair in
                        # detail; later pairs contribute similarity.
                        if i == 0 and j == 1:
                            page_diffs.append(entry)
                        if status != "identical" and len(
                            "\n".join(diff_chunks)
                        ) < MAX_DIFF_BYTES:
                            # Mask the joined lines BEFORE diffing:
                            # a card split across two PDF lines
                            # ("4111 1111" / "1111 1111") is one
                            # value in the joined text, but after
                            # diffing each half sits on its own
                            # +/- line and no longer matches any
                            # PII pattern, so both halves leaked.
                            # Masking may merge the split lines;
                            # that only affects diff presentation,
                            # not the similarity computed above.
                            masked_left = (
                                core.mask_pii(
                                    "\n".join(left_lines), deadline).split("\n")
                                if left_lines else []
                            )
                            masked_right = (
                                core.mask_pii(
                                    "\n".join(right_lines), deadline).split("\n")
                                if right_lines else []
                            )
                            diff = difflib.unified_diff(
                                masked_left, masked_right,
                                fromfile=(
                                    f"left page {page_no} "
                                    f"(pair {i + 1}-{j + 1})"),
                                tofile=(
                                    f"right page {page_no} "
                                    f"(pair {i + 1}-{j + 1})"),
                                lineterm="",
                            )
                            if not pair_header_added:
                                # Every pair in diff.txt is
                                # labelled, not just the first.
                                diff_chunks.append(
                                    f"=== pair {i + 1}-{j + 1}: "
                                    f"sources {i + 1} and {j + 1} ===")
                                pair_header_added = True
                            # Mask each chunk BEFORE any slicing:
                            # slicing first can cut a card/SSN/IP
                            # at the cap and leak its prefix.
                            diff_chunks.append(
                                core.mask_pii("\n".join(diff), deadline)
                            )
                    if text_similarities:
                        similarities.append(
                            sum(text_similarities) / len(text_similarities)
                        )
                        pair_bases.append("pdf_text_diff")
                if not similarities:
                    raise OpError(
                        "unsupported_format",
                        "sources cannot be compared in this mode",
                    )
                # Pair basis names the component that determined the
                # (minimum) similarity; the pair schema has no mixed.
                worst_index = min(range(len(similarities)),
                                  key=lambda k: similarities[k])
                similarity = round(similarities[worst_index], 4)
                basis = pair_bases[worst_index]
                bases.add(basis)
                if len(pair_bases) > 1:
                    bases.add("mixed")
                pair: dict[str, Any] = {
                    "left_artifact_id": left.blob.artifact_id,
                    "right_artifact_id": right.blob.artifact_id,
                    "relation": _relation(similarity, False),
                    "similarity": similarity,
                    "basis": basis,
                }
                if hamming is not None:
                    pair["hamming_distance"] = hamming
                pairs.append(pair)

        worst = min(pairs, key=lambda p: p["similarity"])
        data: dict[str, Any] = {
            "relation": worst["relation"],
            "similarity": worst["similarity"],
            "basis": (
                next(iter(bases)) if len(bases) == 1
                else "mixed"
            ),
            "pairs": pairs,
            "page_diffs": page_diffs[: core.MAX_PAGES],
        }
        produced = []
        if diff_chunks:
            # Chunks were masked before slicing (above); slice the
            # masked text to the byte cap on a char boundary.
            diff_text = "\n".join(diff_chunks)
            diff_bytes = diff_text.encode("utf-8")[:MAX_DIFF_BYTES]
            diff_bytes = diff_bytes.decode(
                "utf-8", "ignore").encode("utf-8")
            staging = Path(ctx.staging_dir)
            (staging / "diff.txt").write_bytes(diff_bytes)
            digest = hashlib.sha256(diff_bytes).hexdigest()
            produced.append({
                "rel_path": "diff.txt",
                "sha256": digest,
                "bytes": len(diff_bytes),
                "media_type": "text/plain",
                "role": "diff",
                "retention": "read_cache",
                "label": "diff.txt",
            })
            data["diff_artifact_id"] = "sha256:" + digest
        result: dict[str, Any] = {"data": data}
        if produced:
            result["produced_files"] = produced
        return result
    finally:
        for doc in docs:
            doc.close()
