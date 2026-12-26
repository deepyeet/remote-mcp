"""Constrained stitcher engine (U3.1).

Ports and generalises the U0.4 prototype (``benchmarks/prototypes/
stitch.py``, thresholds frozen on tune, held-out stitch 50/50 with
blank-overlap abstention 100/100) to the Plan v3 contract:

- ``long_receipt`` / ``document_tile``: vertical tile chain;
  ``panorama``: horizontal chain (implemented by transposing into
  the same vertical solver, so one alignment core serves all modes).
- Alignment per consecutive pair: exhaustive normalised
  cross-correlation of the overlap band over the plausible offset
  range at a bounded search scale, parabolic sub-pixel refinement,
  a bounded horizontal-shift (affine-partial translation) search,
  and an OpenCV ECC translation refinement on the overlap band.
  ECC may only *refine* the NCC offset; a >2 px disagreement with
  an imperfect NCC peak abstains instead of trusting either.
- Abstention gates (frozen prototype thresholds): peak NCC
  >= 0.55, peak margin >= 0.01 unless peak >= 0.98, overlap
  gradient energy >= 0.5. Blank or repetitive overlap therefore
  abstains with a review overlay; it never fabricates a seam.
- Compositing uses a dynamic-programming seam through the overlap
  (minimum gradient/difference cost, |row step| <= 1 per column)
  with a short feather, so the seam preferentially runs through
  blank rows between text lines instead of cutting glyphs.
- Output guard: neither dimension may exceed 100_000 px (the
  frozen schema cap) and total output pixels are capped; exceeding
  either is a ``resource_limit`` failure, not a silent downscale.

``opencv_scans`` is available as an explicit alternative engine
(``cv2.Stitcher`` SCANS mode); it cannot abstain on blank overlap,
so the op layer still runs the constrained aligner for the
alignment report and review routing when it is selected.
"""

from __future__ import annotations

import math
from typing import Any, Callable

import cv2
import numpy as np

# Frozen on tune in U0.4 (see prototype header for rationale).
MIN_PEAK_NCC = 0.55
MIN_PEAK_MARGIN = 0.01
MARGIN_WAIVED_PEAK = 0.98
MIN_OVERLAP_ENERGY = 0.5
MAX_SEAM_ERROR_PX = 2.0
MAX_OUTPUT_DIM = 100_000
MAX_OUTPUT_PIXELS = 160_000_000
SEARCH_MAX_DIM = 1024
ORDER_SEARCH_MAX_DIM = 320
MAX_UNORDERED = 10


class StitchError(RuntimeError):
    """Engine failure carrying a frozen v1 error code."""

    def __init__(self, error_code: str, message: str) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.message = message


def _gray(img: np.ndarray) -> np.ndarray:
    return cv2.cvtColor(img, cv2.COLOR_RGB2GRAY).astype(np.float32)


def _ncc(a: np.ndarray, b: np.ndarray) -> float:
    x = a.ravel().astype(np.float64)
    y = b.ravel().astype(np.float64)
    x = x - x.mean()
    y = y - y.mean()
    denom = float(np.sqrt((x * x).sum() * (y * y).sum()))
    if denom < 1e-6:
        return 0.0
    return float((x * y).sum() / denom)


def _search_scale(shape: tuple[int, int], max_dim: int) -> float:
    h, w = shape
    return min(1.0, max_dim / max(h, w))


def _downscale(gray: np.ndarray, scale: float) -> np.ndarray:
    if scale >= 1.0:
        return gray
    h, w = gray.shape
    return cv2.resize(
        gray, (max(8, int(round(w * scale))),
               max(8, int(round(h * scale)))),
        interpolation=cv2.INTER_AREA,
    )


def _band_ncc(a: np.ndarray, b: np.ndarray, dy: int, dx: int) -> float:
    """NCC of a[dy:, :] against b[:h-dy, :] shifted horizontally by dx.

    ``dx > 0`` means the lower tile sits dx px to the right, so
    a's columns [dx:] align with b's columns [:w-dx].
    """
    h, w = a.shape
    overlap = h - dy
    if overlap < 8 or abs(dx) >= w - 8:
        return -2.0
    if dx >= 0:
        x = a[dy:, dx:]
        y = b[:overlap, :w - dx]
    else:
        x = a[dy:, :w + dx]
        y = b[:overlap, -dx:]
    if x.shape != y.shape or x.size < 64:
        return -2.0
    return _ncc(x, y)


def align_pair(
    upper: np.ndarray,
    lower: np.ndarray,
    *,
    max_dx: int | None = None,
    search_max_dim: int = SEARCH_MAX_DIM,
) -> dict[str, Any]:
    """Align ``lower`` below ``upper``; returns a pair report dict.

    Offsets are in full-resolution pixels of the upper tile's frame:
    the lower tile's top-left corner belongs at (dx, dy).
    """
    uh, uw = upper.shape[:2]
    lh, lw = lower.shape[:2]
    if max_dx is None:
        max_dx = min(128, uw // 8)
    # Tiles of different widths: compare on the common width.
    common_w = min(uw, lw)
    a_full = _gray(upper[:, :common_w])
    b_full = _gray(lower[:, :common_w])
    scale = _search_scale(a_full.shape, search_max_dim)
    a = _downscale(a_full, scale)
    b = _downscale(b_full, scale)
    # Lower tile may have a different height; search on its own scale
    # but dy is measured in upper-tile pixels.
    hs, ws = a.shape
    min_overlap = max(24, min(200, uh // 20))
    min_overlap_s = max(8, int(round(min_overlap * scale)))
    dy_lo = max(8, hs // 3)
    dy_hi = hs - min_overlap_s
    report: dict[str, Any] = {
        "dy": None, "dx": 0.0, "dy_int": None, "dx_int": 0,
        "peak_ncc": 0.0, "margin": 0.0, "overlap_energy": 0.0,
        "overlap_px": 0, "inlier_ratio": 0.0, "seam_error_px": 0.0,
        "accepted": False, "reason": "no_candidate_offset",
    }
    if dy_hi < dy_lo or b.shape[0] < min_overlap_s:
        return report

    scores: dict[int, float] = {}
    best_ncc, best_dy = -2.0, None
    for dy in range(dy_lo, dy_hi + 1):
        if dy >= b.shape[0]:
            break
        score = _band_ncc(a, b, dy, 0)
        scores[dy] = score
        if score > best_ncc:
            best_ncc, best_dy = score, dy
    if best_dy is None:
        return report

    # Horizontal shift search around the best dy, then re-refine dy
    # at the best dx (one alternation is enough for tile photos).
    max_dx_s = max(0, int(round(max_dx * scale)))
    best_dx = 0
    if max_dx_s > 0:
        for dx in range(-max_dx_s, max_dx_s + 1):
            if dx == 0:
                continue
            score = _band_ncc(a, b, best_dy, dx)
            if score > best_ncc:
                best_ncc, best_dx = score, dx
        if best_dx != 0:
            refined: dict[int, float] = {}
            for dy in range(dy_lo, dy_hi + 1):
                if dy >= b.shape[0]:
                    break
                refined[dy] = _band_ncc(a, b, dy, best_dx)
            cand_dy = max(refined, key=lambda d: refined[d])
            if refined[cand_dy] >= best_ncc:
                best_ncc, best_dy, scores = refined[cand_dy], cand_dy, refined

    rivals = [s for d, s in scores.items() if abs(d - best_dy) > 12]
    margin = best_ncc - (max(rivals) if rivals else 0.0)

    # Parabolic sub-pixel refinement (search scale).
    sub_dy = float(best_dy)
    if best_dy - 1 in scores and best_dy + 1 in scores:
        y0, y1, y2 = scores[best_dy - 1], scores[best_dy], scores[best_dy + 1]
        denom = y0 - 2 * y1 + y2
        if abs(denom) > 1e-9:
            sub_dy = best_dy + max(-1.0, min(1.0, 0.5 * (y0 - y2) / denom))

    # ECC translation refinement on the overlap band (search scale).
    ecc_dy = ecc_dx = None
    overlap_s = hs - best_dy
    try:
        template = a[best_dy:, :]
        target = b[:overlap_s, :]
        if best_dx >= 0:
            template = template[:, best_dx:]
            target = target[:, :ws - best_dx]
        else:
            template = template[:, :ws + best_dx]
            target = target[:, -best_dx:]
        if template.shape == target.shape and min(template.shape) >= 16:
            warp = np.eye(2, 3, dtype=np.float32)
            criteria = (cv2.TERM_CRITERIA_EPS | cv2.TERM_CRITERIA_COUNT,
                        50, 1e-6)
            _, warp = cv2.findTransformECC(
                template, target, warp, cv2.MOTION_TRANSLATION,
                criteria, None, 5,
            )
            # warp maps template coords to target coords; a positive
            # ty means target content sits lower, i.e. dy is larger.
            ecc_dx = float(warp[0, 2])
            ecc_dy = float(warp[1, 2])
            if not (math.isfinite(ecc_dx) and math.isfinite(ecc_dy)):
                ecc_dy = ecc_dx = None
    except cv2.error:
        ecc_dy = ecc_dx = None

    inv = 1.0 / scale
    dy_full = sub_dy * inv
    dx_full = best_dx * inv
    seam_error = abs(dy_full - round(dy_full))
    ecc_disagrees = False
    if ecc_dy is not None and ecc_dx is not None:
        ecc_dy_full = (best_dy + ecc_dy) * inv
        ecc_dx_full = (best_dx + ecc_dx) * inv
        disagreement = math.hypot(ecc_dy_full - dy_full,
                                  ecc_dx_full - dx_full)
        if disagreement <= MAX_SEAM_ERROR_PX:
            # Trust ECC's sub-pixel estimate inside the gate.
            dy_full, dx_full = ecc_dy_full, ecc_dx_full
            seam_error = math.hypot(dy_full - round(dy_full),
                                    dx_full - round(dx_full))
        elif best_ncc < MARGIN_WAIVED_PEAK:
            ecc_disagrees = True
            seam_error = disagreement

    dy_int = int(round(dy_full))
    dx_int = int(round(dx_full))
    overlap_px = max(0, uh - dy_int)

    # Overlap texture energy (full-res band, gradient magnitude).
    energy = 0.0
    if overlap_px > 0:
        band = b_full[:overlap_px, :]
        grad = np.hypot(
            cv2.Sobel(band, cv2.CV_32F, 1, 0, ksize=3),
            cv2.Sobel(band, cv2.CV_32F, 0, 1, ksize=3),
        )
        energy = float(grad.mean())

    # Inlier ratio: aligned overlap pixels agreeing within 20 levels.
    inlier = 0.0
    if overlap_px > 0 and abs(dx_int) < common_w:
        stride = max(1, common_w // 1024)
        if dx_int >= 0:
            x = a_full[dy_int:, dx_int::stride]
            y = b_full[:overlap_px, :common_w - dx_int:stride]
        else:
            x = a_full[dy_int:, :common_w + dx_int:stride]
            y = b_full[:overlap_px, -dx_int::stride]
        cols = min(x.shape[1], y.shape[1])
        if cols > 0 and x.shape[0] > 0:
            diff = np.abs(x[:, :cols] - y[:, :cols])
            inlier = float((diff <= 20).mean())

    accepted = True
    reason = "accepted"
    if best_ncc < MIN_PEAK_NCC:
        accepted, reason = False, "weak_overlap_correlation"
    elif margin < MIN_PEAK_MARGIN and best_ncc < MARGIN_WAIVED_PEAK:
        accepted, reason = False, "ambiguous_repetitive_overlap"
    elif energy < MIN_OVERLAP_ENERGY:
        accepted, reason = False, "blank_overlap"
    elif ecc_disagrees:
        accepted, reason = False, "ecc_disagreement"
    elif seam_error > MAX_SEAM_ERROR_PX:
        accepted, reason = False, "seam_error_too_large"

    report.update({
        "dy": dy_full, "dx": dx_full,
        "dy_int": dy_int, "dx_int": dx_int,
        "peak_ncc": round(float(best_ncc), 4),
        "margin": round(float(margin), 4),
        "overlap_energy": round(energy, 4),
        "overlap_px": int(overlap_px),
        "inlier_ratio": round(inlier, 4),
        "seam_error_px": round(float(seam_error), 4),
        "accepted": accepted, "reason": reason,
    })
    return report


def _dp_seam_rows(cost: np.ndarray) -> np.ndarray:
    """Min-cost row per column; row may step by at most 1 per column."""
    rows, cols = cost.shape
    dp = cost[:, 0].astype(np.float64).copy()
    back = np.zeros((rows, cols), dtype=np.int8)
    for c in range(1, cols):
        up = np.empty(rows)
        up[0] = np.inf
        up[1:] = dp[:-1]
        down = np.empty(rows)
        down[-1] = np.inf
        down[:-1] = dp[1:]
        stacked = np.stack([up, dp, down])
        choice = np.argmin(stacked, axis=0)
        back[:, c] = (choice - 1).astype(np.int8)
        dp = cost[:, c] + stacked[choice, np.arange(rows)]
    seam = np.zeros(cols, dtype=int)
    seam[-1] = int(np.argmin(dp))
    for c in range(cols - 1, 0, -1):
        seam[c - 1] = seam[c] + int(back[seam[c], c])
    return seam


def _compose(tiles: list[np.ndarray],
             offsets: list[tuple[int, int]]) -> np.ndarray:
    """Paste tiles at (x, y) offsets with DP seams in overlaps."""
    min_x = min(x for x, _ in offsets)
    min_y = min(y for _, y in offsets)
    width = max(x + t.shape[1] for t, (x, _) in zip(tiles, offsets)) - min_x
    height = max(y + t.shape[0] for t, (_, y) in zip(tiles, offsets)) - min_y
    if width > MAX_OUTPUT_DIM or height > MAX_OUTPUT_DIM:
        raise StitchError(
            "resource_limit",
            "stitched output exceeds the 100000 px dimension guard",
        )
    if width * height > MAX_OUTPUT_PIXELS:
        raise StitchError(
            "resource_limit", "stitched output exceeds the pixel cap")
    canvas = np.full((height, width, 3), 255, dtype=np.uint8)
    # First tile straight in; each later tile seams against the
    # canvas accumulated so far.
    x0, y0 = offsets[0][0] - min_x, offsets[0][1] - min_y
    canvas[y0:y0 + tiles[0].shape[0], x0:x0 + tiles[0].shape[1]] = tiles[0]
    placed_bottom = y0 + tiles[0].shape[0]
    for tile, (ox, oy) in zip(tiles[1:], offsets[1:]):
        x, y = ox - min_x, oy - min_y
        th, tw = tile.shape[:2]
        overlap_top = y
        overlap_bottom = min(placed_bottom, y + th)
        if overlap_bottom <= overlap_top:
            canvas[y:y + th, x:x + tw] = tile
            placed_bottom = max(placed_bottom, y + th)
            continue
        band_h = overlap_bottom - overlap_top
        canvas_band = canvas[overlap_top:overlap_bottom, x:x + tw]
        tile_band = tile[:band_h, :]
        # Seam cost: prefer rows where both images are flat and agree.
        gray_c = _gray(canvas_band)
        gray_t = _gray(tile_band)
        grad = np.hypot(
            cv2.Sobel(gray_t, cv2.CV_32F, 1, 0, ksize=3),
            cv2.Sobel(gray_t, cv2.CV_32F, 0, 1, ksize=3),
        )
        cost = grad + np.abs(gray_c - gray_t)
        # Keep the seam away from the very edges of the overlap.
        margin = min(8, band_h // 4)
        if margin > 0:
            cost[:margin, :] += 1e6
            cost[-margin:, :] += 1e6
        seam = _dp_seam_rows(cost)
        rows = np.arange(band_h)[:, None]
        feather = 2.0
        alpha = np.clip((rows - seam[None, :]) / feather + 0.5, 0.0, 1.0)
        blended = (
            canvas_band.astype(np.float32) * (1.0 - alpha[:, :, None])
            + tile_band.astype(np.float32) * alpha[:, :, None]
        )
        canvas[overlap_top:overlap_bottom, x:x + tw] = np.clip(
            blended, 0, 255).astype(np.uint8)
        if y + th > overlap_bottom:
            canvas[overlap_bottom:y + th, x:x + tw] = \
                tile[band_h:band_h + (y + th - overlap_bottom), :]
        placed_bottom = max(placed_bottom, y + th)
    return canvas


def _order_tiles(
    tiles: list[np.ndarray],
    deadline_check: Callable[[], None] | None,
) -> list[int] | None:
    """Greedy chain ordering for unordered vertical tiles."""
    n = len(tiles)
    edges: dict[tuple[int, int], dict[str, Any]] = {}
    for i in range(n):
        for j in range(n):
            if i == j:
                continue
            if deadline_check is not None:
                deadline_check()
            result = align_pair(
                tiles[i], tiles[j], search_max_dim=ORDER_SEARCH_MAX_DIM)
            if result["accepted"]:
                edges[(i, j)] = result
    # False edges happen on periodic receipt rows (a wrong pair can
    # pass the frozen gates at peak ~0.6 while true neighbours peak
    # ~0.97), so do not greedily take the first complete chain:
    # search all Hamiltonian paths (n <= MAX_UNORDERED) and keep the
    # one maximising (min peak, sum peak) along the chain.
    best: tuple[tuple[float, float], list[int]] | None = None

    def dfs(order: list[int], used: set[int], peaks: list[float]) -> None:
        nonlocal best
        if len(order) == n:
            score = (min(peaks), sum(peaks))
            if best is None or score > best[0]:
                best = (score, list(order))
            return
        # Prune: even perfect remaining edges cannot beat the best
        # chain minimum already found.
        if best is not None and peaks and min(peaks) < best[0][0]:
            return
        for j in range(n):
            if j in used or (order[-1], j) not in edges:
                continue
            dfs(order + [j], used | {j},
                peaks + [edges[(order[-1], j)]["peak_ncc"]])

    for start in range(n):
        dfs([start], {start}, [])
    return best[1] if best is not None else None


def stitch_images(
    images: list[np.ndarray],
    *,
    mode: str,
    ordered: bool = True,
    deadline_check: Callable[[], None] | None = None,
) -> dict[str, Any]:
    """Stitch RGB tiles; abstains (no image) on weak/blank overlap."""
    if len(images) < 2:
        raise StitchError("validation_failed", "need at least 2 tiles")
    if not ordered and len(images) > MAX_UNORDERED:
        raise StitchError(
            "resource_limit",
            "unordered stitch is capped at 10 tiles; order the sources",
        )
    panorama = mode == "panorama"
    tiles = [np.rot90(img, -1).copy() if panorama else img
             for img in images]

    order = list(range(len(tiles)))
    if not ordered:
        found = _order_tiles(tiles, deadline_check)
        if found is None:
            return {
                "action": "abstain", "reason": "unordered_chain_incomplete",
                "image": None, "pairs": [], "order": order,
                "failed_pair": None,
                "output_width_px": max(t.shape[1] for t in images),
                "output_height_px": sum(t.shape[0] for t in images),
            }
        order = found
    chain = [tiles[i] for i in order]

    pairs: list[dict[str, Any]] = []
    offsets: list[tuple[int, int]] = [(0, 0)]
    for i in range(1, len(chain)):
        if deadline_check is not None:
            deadline_check()
        result = align_pair(chain[i - 1], chain[i])
        result = dict(result)
        result["pair_index"] = i - 1
        pairs.append(result)
        if not result["accepted"]:
            est_h = offsets[-1][1] + chain[i - 1].shape[0] + sum(
                t.shape[0] for t in chain[i:])
            est_w = max(t.shape[1] for t in chain)
            if panorama:
                est_w, est_h = est_h, est_w
            return {
                "action": "abstain", "reason": result["reason"],
                "image": None, "pairs": pairs, "order": order,
                "failed_pair": i - 1,
                "output_width_px": min(est_w, MAX_OUTPUT_DIM),
                "output_height_px": min(est_h, MAX_OUTPUT_DIM),
            }
        prev_x, prev_y = offsets[-1]
        offsets.append((prev_x + result["dx_int"],
                        prev_y + result["dy_int"]))

    canvas = _compose(chain, offsets)
    if panorama:
        canvas = np.rot90(canvas, 1).copy()
    return {
        "action": "stitch", "reason": "accepted", "image": canvas,
        "pairs": pairs, "order": order, "failed_pair": None,
        "output_width_px": int(canvas.shape[1]),
        "output_height_px": int(canvas.shape[0]),
    }


def stitch_opencv_scans(images: list[np.ndarray]) -> np.ndarray | None:
    """OpenCV Stitcher SCANS composition, or None on any failure."""
    try:
        stitcher = cv2.Stitcher_create(cv2.Stitcher_SCANS)
        status, pano = stitcher.stitch(
            [cv2.cvtColor(img, cv2.COLOR_RGB2BGR) for img in images])
    except cv2.error:
        return None
    if status != cv2.Stitcher_OK or pano is None:
        return None
    if pano.shape[0] > MAX_OUTPUT_DIM or pano.shape[1] > MAX_OUTPUT_DIM \
            or pano.shape[0] * pano.shape[1] > MAX_OUTPUT_PIXELS:
        raise StitchError(
            "resource_limit",
            "stitched output exceeds the 100000 px dimension guard",
        )
    return cv2.cvtColor(pano, cv2.COLOR_BGR2RGB)


def review_overlay(
    images: list[np.ndarray],
    order: list[int],
    failed_pair: int | None,
) -> np.ndarray:
    """Contact-strip overlay marking the failed seam pair in red.

    Index pips (filled squares, count = position in chain + 1) label
    each tile without needing a font. This is a review artifact,
    never a claimed stitch.
    """
    strip_w = 480
    scaled = []
    for idx in order:
        img = images[idx]
        scale = strip_w / img.shape[1]
        scaled.append(cv2.resize(
            img, (strip_w, max(8, int(round(img.shape[0] * scale)))),
            interpolation=cv2.INTER_AREA))
    total_h = sum(t.shape[0] for t in scaled) + 8 * (len(scaled) + 1)
    if total_h > 8000:
        factor = 8000 / total_h
        scaled = [cv2.resize(
            t, (max(8, int(strip_w * factor)),
                max(8, int(t.shape[0] * factor))),
            interpolation=cv2.INTER_AREA) for t in scaled]
        strip_w = scaled[0].shape[1]
        total_h = sum(t.shape[0] for t in scaled) + 8 * (len(scaled) + 1)
    canvas = np.full((total_h, strip_w + 16, 3), 64, dtype=np.uint8)
    y = 8
    for pos, tile in enumerate(scaled):
        h, w = tile.shape[:2]
        canvas[y:y + h, 8:8 + w] = tile
        failed = failed_pair is not None and pos in (
            failed_pair, failed_pair + 1)
        colour = (220, 30, 30) if failed else (160, 160, 160)
        cv2.rectangle(canvas, (8, y), (8 + w - 1, y + h - 1), colour, 3)
        for pip in range(pos + 1):
            x = 14 + pip * 14
            if x + 10 < 8 + w:
                cv2.rectangle(canvas, (x, y + 6), (x + 10, y + 16),
                              colour, -1)
        y += h + 8
    return canvas
