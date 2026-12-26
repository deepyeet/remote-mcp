"""Flat-form (no AcroForm) label/field detection and registration (U3.2).

A flat form is just printed labels and blank space: underscore runs,
ruled lines, empty outlined boxes, or a label ending in a colon with
room to its right. Detection combines PDFium character boxes (label
text and baselines) with a pikepdf content-stream walk (ruled lines
and box outlines, CTM-tracked). No OCR and no guessing beyond those
printed anchors: a candidate exists only where the page itself draws
the blank.

Registration residual is the vertical misregistration, in points,
between the fill anchor and the label baseline it was paired with,
beyond the anchor's expected offset (an underscore's top sits on the
baseline, a rule sits up to 2pt below it, a box contains it). Candidates whose
residual exceeds 2pt are *abstained*: inspect does not offer them as
fillable fields, and fill reports them for review instead of stamping
text at a misregistered position. That threshold is the plan v3
invariant, not a tuning knob.
"""

from __future__ import annotations

import io
import math
import re
from dataclasses import dataclass
from typing import Any

MAX_RESIDUAL_PT = 2.0
_MAX_CHARS_PER_PAGE = 200_000


@dataclass
class FlatCandidate:
    label: str
    page: int  # 1-indexed
    pdf_rect: tuple[float, float, float, float]  # user space x0,y0,x1,y1
    bbox: list[float]  # canonical top-left post-rotation CropBox points
    residual_pt: float
    kind: str  # underscore | ruled_line | box | colon

    @property
    def abstained(self) -> bool:
        return self.residual_pt > MAX_RESIDUAL_PT


def _clean_label(text: str) -> str:
    text = re.sub(r"[\x00-\x1f\x7f]+", " ", text)
    text = re.sub(r"\s+", " ", text).strip()
    text = text.rstrip(":：").strip()
    return text[:256]


def _canonical_rect(
    rect: tuple[float, float, float, float], geom: dict[str, Any]
) -> list[float]:
    cx0, cy0, cx1, cy1 = geom["cropbox"]
    cw, ch = cx1 - cx0, cy1 - cy0
    rotation = geom["rotation"] % 360

    def point(x: float, y: float) -> tuple[float, float]:
        rx, ry = x - cx0, y - cy0
        if rotation == 90:
            return (ry, rx)
        if rotation == 180:
            return (cw - rx, ry)
        if rotation == 270:
            return (ch - ry, cw - rx)
        return (rx, ch - ry)

    ax, ay = point(rect[0], rect[1])
    bx, by = point(rect[2], rect[3])
    width, height = geom["width_pt"], geom["height_pt"]
    x0 = min(max(min(ax, bx), 0.0), max(width - 1.0, 0.0))
    y0 = min(max(min(ay, by), 0.0), max(height - 1.0, 0.0))
    x1 = min(max(max(ax, bx), x0 + 0.01), max(width, x0 + 0.01))
    y1 = min(max(max(ay, by), y0 + 0.01), max(height, y0 + 0.01))
    return [round(x0, 2), round(y0, 2), round(x1, 2), round(y1, 2)]


@dataclass
class _Char:
    ch: str
    left: float
    bottom: float
    right: float
    top: float


def _page_chars(page: Any) -> list[_Char]:
    textpage = page.get_textpage()
    try:
        count = textpage.count_chars()
        if count > _MAX_CHARS_PER_PAGE:
            raise ValueError("page exceeds flat-form character cap")
        chars: list[_Char] = []
        for i in range(count):
            try:
                ch = textpage.get_text_range(i, 1)
                left, bottom, right, top = textpage.get_charbox(i)
            except Exception:
                continue
            if not ch or not all(
                math.isfinite(v) for v in (left, bottom, right, top)
            ):
                continue
            chars.append(_Char(ch, left, bottom, right, top))
        return chars
    finally:
        textpage.close()


def _lines(chars: list[_Char]) -> list[list[_Char]]:
    """Group chars into visual lines by baseline proximity."""
    ordered = sorted(chars, key=lambda c: (-c.bottom, c.left))
    lines: list[list[_Char]] = []
    for char in ordered:
        placed = False
        for line in lines:
            ref = line[0]
            if abs(char.bottom - ref.bottom) <= max(
                3.0, 0.4 * max(ref.top - ref.bottom, 1.0)
            ):
                line.append(char)
                placed = True
                break
        if not placed:
            lines.append([char])
    for line in lines:
        line.sort(key=lambda c: c.left)
    lines.sort(key=lambda line: -line[0].bottom)
    return lines


def _line_text(chars: list[_Char]) -> str:
    out: list[str] = []
    prev: _Char | None = None
    for char in chars:
        if prev is not None and char.left - prev.right > 4.0 \
                and out and not out[-1].endswith(" "):
            out.append(" ")
        out.append(char.ch)
        prev = char
    return "".join(out)


def _mat_mul(m: tuple, n: tuple) -> tuple:
    a, b, c, d, e, f = m
    g, h, i, j, k, l = n
    return (
        a * g + b * i, a * h + b * j,
        c * g + d * i, c * h + d * j,
        e * g + f * i + k, e * h + f * j + l,
    )


def _apply(m: tuple, x: float, y: float) -> tuple[float, float]:
    a, b, c, d, e, f = m
    return (a * x + c * y + e, b * x + d * y + f)


def _content_shapes(page: Any) -> list[tuple[str, tuple]]:
    """(kind, pdf_rect) for outlined boxes and horizontal rules."""
    import pikepdf

    shapes: list[tuple[str, tuple]] = []
    try:
        instructions = list(pikepdf.parse_content_stream(page))
    except Exception:
        return shapes
    ctm: tuple = (1.0, 0.0, 0.0, 1.0, 0.0, 0.0)
    stack: list[tuple] = []
    path: list[tuple[float, float]] = []
    rects: list[tuple] = []
    for operands, operator in instructions:
        op = str(operator)
        try:
            nums = [float(o) for o in operands]
        except Exception:
            nums = []
        if op == "q":
            stack.append(ctm)
        elif op == "Q":
            if stack:
                ctm = stack.pop()
        elif op == "cm" and len(nums) == 6:
            ctm = _mat_mul(tuple(nums), ctm)  # type: ignore[arg-type]
        elif op == "re" and len(nums) == 4:
            x, y, w, h = nums
            corners = [
                _apply(ctm, x, y), _apply(ctm, x + w, y + h),
                _apply(ctm, x + w, y), _apply(ctm, x, y + h),
            ]
            xs = [p[0] for p in corners]
            ys = [p[1] for p in corners]
            rects.append((min(xs), min(ys), max(xs), max(ys)))
        elif op == "m" and len(nums) == 2:
            path = [_apply(ctm, nums[0], nums[1])]
        elif op == "l" and len(nums) == 2:
            path.append(_apply(ctm, nums[0], nums[1]))
        elif op in ("S", "s", "B", "b", "f", "f*", "B*", "b*"):
            for rect in rects:
                w, h = rect[2] - rect[0], rect[3] - rect[1]
                if op in ("S", "s") and 60 <= w <= 1200 and 12 <= h <= 80:
                    shapes.append(("box", rect))
            rects = []
            if op in ("S", "s"):
                for (x0, y0), (x1, y1) in zip(path, path[1:]):
                    if abs(y1 - y0) <= 0.5 and abs(x1 - x0) >= 60:
                        shapes.append((
                            "ruled_line",
                            (min(x0, x1), min(y0, y1) + 2,
                             max(x0, x1), min(y0, y1) + 20),
                        ))
            path = []
        elif op == "n":
            path, rects = [], []
    return shapes


def detect_flat_candidates(
    data: bytes,
    *,
    password: str | None,
    geoms: list[dict[str, Any]],
    pdf: Any,
    include_abstained: bool = False,
) -> list[FlatCandidate]:
    """Detect flat candidates on every page of ``data``.

    ``geoms``/``pdf`` come from the caller's pikepdf open (cropbox,
    rotation, canonical size per page) so canonical bboxes match the
    rest of the document pack exactly.
    """
    import pypdfium2 as pdfium

    doc = pdfium.PdfDocument(data, password=password) if password \
        else pdfium.PdfDocument(data)
    candidates: list[FlatCandidate] = []
    try:
        for index in range(len(doc)):
            if index >= len(geoms):
                break
            geom = geoms[index]
            page = doc[index]
            try:
                chars = _page_chars(page)
            finally:
                page.close()
            lines = _lines(chars)
            page_candidates: list[FlatCandidate] = []

            def add(label, rect, residual, kind):
                if rect[2] - rect[0] < 24 or rect[3] - rect[1] < 8:
                    return
                page_candidates.append(FlatCandidate(
                    label=_clean_label(label),
                    page=index + 1,
                    pdf_rect=tuple(float(v) for v in rect),
                    bbox=_canonical_rect(rect, geom),
                    residual_pt=round(float(residual), 2),
                    kind=kind,
                ))

            # Underscore runs and colon labels from character lines.
            for line in lines:
                i = 0
                while i < len(line):
                    if line[i].ch in "_＿":
                        j = i
                        while j < len(line) and line[j].ch in "_＿":
                            j += 1
                        run = line[i:j]
                        width = run[-1].right - run[0].left
                        if len(run) >= 3 or width >= 40:
                            # Nearest label segment ending left of the
                            # blank, same line or vertically offset:
                            # a misregistered blank pairs with its
                            # label and then abstains on residual.
                            run_top = max(c.top for c in run)
                            best = None
                            for other in lines:
                                seg = [
                                    c for c in other
                                    if c.ch.strip()
                                    and c.ch not in "_\uff3f"
                                    and c.right <= run[0].left + 8
                                ]
                                if not seg:
                                    continue
                                baseline = max(c.bottom for c in seg)
                                if abs(baseline - run_top) > 12:
                                    continue
                                # Keep only the nearest segment on
                                # that line (chars after the last
                                # wide gap before the blank).
                                seg.sort(key=lambda c: c.left)
                                start = 0
                                for k in range(1, len(seg)):
                                    if seg[k].left - seg[k - 1].right > 24:
                                        start = k
                                seg = seg[start:]
                                score = abs(baseline - run_top)
                                if best is None or score < best[0]:
                                    best = (score, seg, baseline)
                            if best is not None:
                                residual, label_chars, _base = best
                                label = _line_text(label_chars)
                            else:
                                label, residual = "", 0.0
                            height = max(
                                run[0].top - run[0].bottom, 12.0
                            )
                            add(
                                label,
                                (run[0].left, run[0].bottom + 2,
                                 run[-1].right,
                                 run[0].bottom + 2 + height + 6),
                                residual,
                                "underscore",
                            )
                        i = j
                    else:
                        i += 1
                text = _line_text(line).rstrip()
                if text.endswith((":", "：")) and "_" not in text:
                    label = text
                    visible = [c for c in line if c.ch.strip()]
                    colon = visible[-1] if visible else line[-1]
                    # Room to the right, bounded by the cropbox edge.
                    right_edge = geom["cropbox"][2] - 36
                    rect = (
                        colon.right + 6,
                        colon.bottom - 2,
                        min(colon.right + 226, right_edge),
                        colon.bottom + 16,
                    )
                    if rect[2] - rect[0] >= 60:
                        add(label, rect, 0.0, "colon")

            # Ruled lines / outlined boxes from the content stream,
            # paired with the nearest label to their left (or above).
            try:
                shapes = _content_shapes(pdf.pages[index])
            except Exception:
                shapes = []
            flat_chars = [c for line in lines for c in line if c.ch.strip()]
            for kind, rect in shapes:
                left_label = [
                    c for c in flat_chars
                    if c.right <= rect[0] + 2
                    and rect[1] - 6 <= c.bottom <= rect[3] + 6
                ]
                above_label = [
                    c for c in flat_chars
                    if rect[3] < c.bottom <= rect[3] + 30
                    and c.left <= rect[0] + 40
                ]
                if left_label:
                    # Nearest contiguous label run ending at the blank.
                    left_label.sort(key=lambda c: c.left)
                    label = _line_text(left_label)
                    baseline = max(c.bottom for c in left_label)
                    if kind == "box":
                        residual = 0.0 if rect[1] <= baseline <= rect[3] \
                            else min(abs(baseline - rect[1]),
                                     abs(baseline - rect[3]))
                    else:  # ruled_line: rule sits at/below baseline
                        residual = max(
                            0.0, abs((rect[1] - 2) - baseline) - 2.0
                        )
                    add(label, rect, residual, kind)
                elif above_label:
                    above_label.sort(key=lambda c: c.left)
                    add(_line_text(above_label), rect, 0.0, kind)
                else:
                    add("", rect, 0.0, kind)

            # Dedupe overlapping candidates: underscore > ruled > box
            # > colon (printed blank beats inferred room).
            priority = {"underscore": 0, "ruled_line": 1, "box": 2,
                        "colon": 3}
            page_candidates.sort(key=lambda c: priority[c.kind])
            kept: list[FlatCandidate] = []
            for cand in page_candidates:
                overlap = False
                for other in kept:
                    ix = max(0.0, min(cand.pdf_rect[2], other.pdf_rect[2])
                             - max(cand.pdf_rect[0], other.pdf_rect[0]))
                    iy = max(0.0, min(cand.pdf_rect[3], other.pdf_rect[3])
                             - max(cand.pdf_rect[1], other.pdf_rect[1]))
                    inter = ix * iy
                    area = (cand.pdf_rect[2] - cand.pdf_rect[0]) * \
                        (cand.pdf_rect[3] - cand.pdf_rect[1])
                    other_area = (other.pdf_rect[2] - other.pdf_rect[0]) * \
                        (other.pdf_rect[3] - other.pdf_rect[1])
                    if area > 0 and inter / min(area, other_area) > 0.5:
                        overlap = True
                        break
                if not overlap:
                    kept.append(cand)
            kept.sort(key=lambda c: (-c.pdf_rect[1], c.pdf_rect[0]))
            for n, cand in enumerate(kept, 1):
                if not cand.label:
                    cand.label = f"flat_p{cand.page}_{n}"
            candidates.extend(kept)
    finally:
        doc.close()
    if not include_abstained:
        candidates = [c for c in candidates if not c.abstained]
    return candidates
