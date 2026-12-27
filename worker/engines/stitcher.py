"""Constrained stitcher engine (U3.1).

Ports and generalises the U0.4 prototype (``benchmarks/prototypes/
stitch.py``, thresholds frozen on tune, held-out stitch 50/50 with
blank-overlap abstention 100/100) to the Plan v3 contract:

- ``long_receipt`` / ``document_tile``: vertical tile chain;
  ``panorama``: horizontal chain (implemented by transposing into
  the same vertical solver, so one alignment core serves all modes).
- Alignment per consecutive pair: exhaustive normalised
  cross-correlation over the full plausible offset window (dy from
  0 -- an exact duplicate / contained tile -- to a 24 px minimum
  overlap; dx over every shift keeping at least a third of the
  narrower tile overlapping), computed for all offsets at once via
  FFT cross-correlation plus integral-image local sums at a bounded
  search scale. Tiles may differ in height and width; the overlap
  rectangle is the geometric intersection, never a common-width
  crop. Parabolic sub-pixel refinement and an OpenCV ECC
  translation refinement follow; ECC may only *refine* the NCC
  offset, and a >2 px disagreement abstains at any peak height.
- Abstention gates (frozen prototype thresholds): peak NCC
  >= 0.55, peak margin >= 0.01, overlap gradient energy >= 0.5.
  The margin gate is waived for a near-perfect peak (>= 0.98) only
  when the margin is still measurably non-zero (> 0.002): an exact
  repetitive pattern peaks at 1.0 at several offsets with margin
  ~0, and waiving there would fabricate a seam at an arbitrary
  period. Blank or repetitive overlap therefore abstains with a
  review overlay; it never fabricates a seam.
- ``seam_error_px`` is alignment uncertainty, reported honestly:
  the larger of the sub-pixel rounding residual and the ECC/NCC
  estimator disagreement. A rejected pair has no trusted seam, so
  it reports at least ``UNKNOWN_SEAM_ERROR_PX`` (above the 2 px
  gate) instead of a misleading 0. Accepted pairs always report
  <= 2 px.
- Compositing uses a dynamic-programming seam through the overlap
  (minimum gradient/difference cost, |row step| <= 1 per column)
  with a short feather, so the seam preferentially runs through
  blank rows between text lines instead of cutting glyphs. A
  coverage mask ensures tile pixels landing where no earlier tile
  covered the canvas are pasted verbatim, never blended against
  the white canvas fill (unequal widths / dx shifts).
- Output guard: neither dimension may exceed 100_000 px (the
  frozen schema cap) and total output pixels are capped; exceeding
  either is a ``resource_limit`` failure, not a silent downscale.
  Abstention reports cap their estimated dimensions at the schema
  cap, and the review overlay is size-capped before any resize.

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
# The margin waiver never applies at margin ~0 (exact repetitive
# overlap): below this floor the offset is ambiguous however
# perfect the peak is.
WAIVED_MIN_MARGIN = 0.002
# Candidate selection penalises small overlaps: an NCC peak over a
# 24px band is a far noisier estimate than one over 550px, and at
# search scale a small false band can peak at 1.0 (downscale
# smoothing over mostly-blank rows) above the true large-overlap
# peak. Adjusted score = NCC - PENALTY * log2(max_overlap/overlap)
# per axis; gates still use the raw peak at the chosen offset.
OVERLAP_PENALTY = 0.015
MIN_OVERLAP_ENERGY = 0.5
MAX_SEAM_ERROR_PX = 2.0
# Rejected pairs report at least this: no trusted seam exists, so
# the error is unknown-but-above-gate, never 0.
UNKNOWN_SEAM_ERROR_PX = MAX_SEAM_ERROR_PX + 1.0
MIN_OVERLAP_PX = 24
MAX_OUTPUT_DIM = 100_000
MAX_OUTPUT_PIXELS = 160_000_000
SEARCH_MAX_DIM = 1024
ORDER_SEARCH_MAX_DIM = 320
MAX_UNORDERED = 10
MAX_OVERLAY_WIDTH = 496
MAX_OVERLAY_HEIGHT = 8000


class StitchError(RuntimeError):
    """Engine failure carrying a frozen v1 error code."""

    def __init__(self, error_code: str, message: str) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.message = message


def _gray(img: np.ndarray) -> np.ndarray:
    return cv2.cvtColor(img, cv2.COLOR_RGB2GRAY).astype(np.float32)


def _downscale(gray: np.ndarray, scale: float) -> np.ndarray:
    if scale >= 1.0:
        return gray
    h, w = gray.shape
    return cv2.resize(
        gray, (max(8, int(round(w * scale))),
               max(8, int(round(h * scale)))),
        interpolation=cv2.INTER_AREA,
    )


def _overlap_rect(
    ah: int, aw: int, bh: int, bw: int, dy: int, dx: int,
) -> tuple[int, int, int, int, int, int] | None:
    """Intersection rect for lower tile placed at (dx, dy).

    Returns (a_y0, a_y1, a_x0, a_x1, b_y0, b_x0): the a-side rect
    and the matching b-side origin. None when disjoint.
    """
    a_y0, a_y1 = max(0, dy), min(ah, dy + bh)
    a_x0, a_x1 = max(0, dx), min(aw, dx + bw)
    if a_y1 <= a_y0 or a_x1 <= a_x0:
        return None
    return a_y0, a_y1, a_x0, a_x1, a_y0 - dy, a_x0 - dx


def _band_ncc(a: np.ndarray, b: np.ndarray, dy: int, dx: int) -> float:
    """NCC of the geometric overlap of a and b placed at (dx, dy)."""
    rect = _overlap_rect(a.shape[0], a.shape[1],
                         b.shape[0], b.shape[1], dy, dx)
    if rect is None:
        return -2.0
    a_y0, a_y1, a_x0, a_x1, b_y0, b_x0 = rect
    h, w = a_y1 - a_y0, a_x1 - a_x0
    if h < 8 or w < 8:
        return -2.0
    x = a[a_y0:a_y1, a_x0:a_x1].ravel().astype(np.float64)
    y = b[b_y0:b_y0 + h, b_x0:b_x0 + w].ravel().astype(np.float64)
    x = x - x.mean()
    y = y - y.mean()
    denom = float(np.sqrt((x * x).sum() * (y * y).sum()))
    if denom < 1e-6:
        return -2.0
    return float((x * y).sum() / denom)


def _integral(x: np.ndarray) -> np.ndarray:
    return np.pad(x.astype(np.float64).cumsum(axis=0).cumsum(axis=1),
                  ((1, 0), (1, 0)))


def _rect_sums(integral: np.ndarray, y0: np.ndarray, y1: np.ndarray,
               x0: np.ndarray, x1: np.ndarray) -> np.ndarray:
    return (integral[y1, x1] - integral[y0, x1]
            - integral[y1, x0] + integral[y0, x0])


def _ncc_map(
    a: np.ndarray, b: np.ndarray,
    dy_values: np.ndarray, dx_values: np.ndarray,
    min_overlap_h: int, min_overlap_w: int,
) -> np.ndarray:
    """NCC for every (dy, dx) offset; -2 where invalid/blank.

    Cross terms come from one FFT convolution (a against reversed
    b); local sums from integral images. This is the same score
    ``_band_ncc`` computes per offset, for the whole window at
    once, which is what makes the widened window affordable.
    """
    ah, aw = a.shape
    bh, bw = b.shape
    shape = (ah + bh - 1, aw + bw - 1)
    conv = np.fft.irfft2(
        np.fft.rfft2(a, s=shape)
        * np.fft.rfft2(b[::-1, ::-1], s=shape),
        s=shape)
    ia, ia2 = _integral(a), _integral(a * a)
    ib, ib2 = _integral(b), _integral(b * b)

    scores = np.full((len(dy_values), len(dx_values)), -2.0,
                     dtype=np.float64)
    # Chunk over dy so the offset-grid temporaries stay bounded
    # even at the full 1024px search scale.
    for start in range(0, len(dy_values), 128):
        dy_block = dy_values[start:start + 128]
        dy_grid, dx_grid = np.meshgrid(dy_block, dx_values,
                                       indexing="ij")
        a_y0 = np.clip(dy_grid, 0, ah)
        a_y1 = np.clip(dy_grid + bh, 0, ah)
        a_x0 = np.clip(dx_grid, 0, aw)
        a_x1 = np.clip(dx_grid + bw, 0, aw)
        b_y0, b_y1 = a_y0 - dy_grid, a_y1 - dy_grid
        b_x0, b_x1 = a_x0 - dx_grid, a_x1 - dx_grid
        overlap_h = a_y1 - a_y0
        overlap_w = a_x1 - a_x0
        n = (overlap_h * overlap_w).astype(np.float64)
        cross = conv[dy_grid + bh - 1, dx_grid + bw - 1]
        sa = _rect_sums(ia, a_y0, a_y1, a_x0, a_x1)
        sa2 = _rect_sums(ia2, a_y0, a_y1, a_x0, a_x1)
        sb = _rect_sums(ib, b_y0, b_y1, b_x0, b_x1)
        sb2 = _rect_sums(ib2, b_y0, b_y1, b_x0, b_x1)
        block = scores[start:start + 128]
        with np.errstate(invalid="ignore", divide="ignore"):
            var_a = sa2 - sa * sa / n
            var_b = sb2 - sb * sb / n
            valid = (
                (overlap_h >= min_overlap_h)
                & (overlap_w >= min_overlap_w)
                & (n >= 64)
                & (var_a > 1e-6)
                & (var_b > 1e-6)
            )
            numer = cross - sa * sb / n
            denom = np.sqrt(
                np.maximum(var_a, 0.0) * np.maximum(var_b, 0.0))
            ok = valid & (denom > 1e-6)
            np.divide(numer, denom, out=block, where=ok)
            block[~ok] = -2.0
    return np.clip(scores, -1.0, 1.0)


def _parabolic(scores: np.ndarray, index: int, axis: int,
               fixed: int) -> float:
    """Sub-pixel peak offset along one axis of the score map."""
    def at(i: int) -> float:
        return float(scores[i, fixed] if axis == 0 else scores[fixed, i])

    size = scores.shape[axis]
    if index <= 0 or index >= size - 1:
        return float(index)
    y0, y1, y2 = at(index - 1), at(index), at(index + 1)
    if min(y0, y1, y2) <= -1.5:
        return float(index)
    denom = y0 - 2 * y1 + y2
    if abs(denom) <= 1e-9:
        return float(index)
    return index + max(-1.0, min(1.0, 0.5 * (y0 - y2) / denom))


def align_pair(
    upper: np.ndarray,
    lower: np.ndarray,
    *,
    max_dx: int | None = None,
    search_max_dim: int = SEARCH_MAX_DIM,
) -> dict[str, Any]:
    """Align ``lower`` below ``upper``; returns a pair report dict.

    Offsets are in full-resolution pixels of the upper tile's frame:
    the lower tile's top-left corner belongs at (dx, dy). dy ranges
    over [0, upper_h - MIN_OVERLAP_PX] (0 is an exact duplicate or
    contained tile); dx over every shift keeping a third of the
    narrower tile overlapping, unless ``max_dx`` caps it.
    """
    uh, uw = upper.shape[:2]
    lh, lw = lower.shape[:2]
    report: dict[str, Any] = {
        "dy": None, "dx": 0.0, "dy_int": None, "dx_int": 0,
        "peak_ncc": 0.0, "margin": 0.0, "overlap_energy": 0.0,
        "overlap_px": 0, "inlier_ratio": 0.0,
        "seam_error_px": UNKNOWN_SEAM_ERROR_PX,
        "accepted": False, "reason": "no_candidate_offset",
        "duplicate": False,
    }
    a_full = _gray(upper)
    b_full = _gray(lower)
    scale = min(1.0, search_max_dim / max(uh, uw, lh, lw))
    a = _downscale(a_full, scale)
    b = _downscale(b_full, scale)
    ah, aw = a.shape
    bh, bw = b.shape
    min_overlap_h = max(8, int(math.ceil(MIN_OVERLAP_PX * scale)))
    min_overlap_w_full = min(
        min(uw, lw), max(16, int(math.ceil(min(uw, lw) / 3))))
    min_overlap_w = min(
        min(aw, bw), max(8, int(math.ceil(min_overlap_w_full * scale))))
    if ah < min_overlap_h or bh < min_overlap_h:
        return report
    dy_values = np.arange(0, ah - min_overlap_h + 1)
    dx_lo, dx_hi = -(bw - min_overlap_w), aw - min_overlap_w
    if max_dx is not None:
        cap = int(round(max_dx * scale))
        dx_lo, dx_hi = max(dx_lo, -cap), min(dx_hi, cap)
    if dx_hi < dx_lo or len(dy_values) == 0:
        return report
    dx_values = np.arange(dx_lo, dx_hi + 1)

    scores = _ncc_map(a, b, dy_values, dx_values,
                      min_overlap_h, min_overlap_w)
    overlap_h = np.minimum(ah, dy_values + bh) - dy_values
    overlap_w = (np.minimum(aw, dx_values + bw)
                 - np.maximum(0, dx_values))
    penalty = OVERLAP_PENALTY * (
        np.log2(overlap_h.max() / np.maximum(overlap_h, 1))[:, None]
        + np.log2(overlap_w.max() / np.maximum(overlap_w, 1))[None, :])
    adjusted = np.where(scores > -1.5, scores - penalty, -2.0)
    best_flat = int(np.argmax(adjusted))
    best_i, best_j = np.unravel_index(best_flat, adjusted.shape)
    best_ncc = float(scores[best_i, best_j])
    if best_ncc <= -1.5:
        # Every candidate overlap is blank/constant: no offset can
        # be trusted, and there is no candidate to report.
        report["reason"] = "blank_overlap"
        return report
    best_dy = int(dy_values[best_i])
    best_dx = int(dx_values[best_j])

    # Margin against every rival outside the peak neighbourhood,
    # in both axes: repetitive content is ambiguous in dx as well
    # as dy, and a dy-only margin would miss it.
    dy_dist = np.abs(dy_values - best_dy)[:, None]
    dx_dist = np.abs(dx_values - best_dx)[None, :]
    rival_mask = (dy_dist > 12) | (dx_dist > 12)
    rivals = adjusted[rival_mask & (adjusted > -1.5)]
    margin = float(adjusted[best_i, best_j]) - (
        float(rivals.max()) if rivals.size else 0.0)
    # Exact ambiguity: a rival with comparable overlap area whose
    # raw peak matches the chosen peak (repetitive content) makes
    # the offset ambiguous however the penalty ranks them. A
    # small-overlap rival peaking equally is not ambiguity -- it
    # is the noisy-estimate case the penalty exists for.
    comparable = (
        rival_mask
        & (scores >= best_ncc - WAIVED_MIN_MARGIN)
        & (overlap_h[:, None] >= 0.5 * overlap_h[best_i])
        & (overlap_w[None, :] >= 0.5 * overlap_w[best_j]))
    exact_ambiguous = bool(comparable.any())
    if exact_ambiguous:
        raw_rivals = scores[rival_mask & (scores > -1.5)]
        raw_margin = best_ncc - (
            float(raw_rivals.max()) if raw_rivals.size else 0.0)
        margin = min(margin, raw_margin)

    # _parabolic returns an index-space position; dy_values are
    # consecutive from 0, dx_values consecutive from dx_lo.
    sub_dy = _parabolic(scores, best_i, 0, best_j) + float(dy_values[0])
    sub_dx = _parabolic(scores, best_j, 1, best_i) + float(dx_values[0])

    # ECC translation refinement on the overlap band (search scale).
    ecc_dy = ecc_dx = None
    rect = _overlap_rect(ah, aw, bh, bw, best_dy, best_dx)
    if rect is not None:
        a_y0, a_y1, a_x0, a_x1, b_y0, b_x0 = rect
        template = a[a_y0:a_y1, a_x0:a_x1]
        target = b[b_y0:b_y0 + (a_y1 - a_y0), b_x0:b_x0 + (a_x1 - a_x0)]
        if template.shape == target.shape and min(template.shape) >= 16:
            try:
                warp = np.eye(2, 3, dtype=np.float32)
                criteria = (cv2.TERM_CRITERIA_EPS
                            | cv2.TERM_CRITERIA_COUNT, 50, 1e-6)
                _, warp = cv2.findTransformECC(
                    template, target, warp, cv2.MOTION_TRANSLATION,
                    criteria, None, 5,
                )
                # warp maps template coords to target coords; a
                # positive ty means the target content sits lower,
                # i.e. the true dy is larger than the NCC offset.
                if math.isfinite(float(warp[0, 2])) \
                        and math.isfinite(float(warp[1, 2])):
                    ecc_dx = best_dx + float(warp[0, 2])
                    ecc_dy = best_dy + float(warp[1, 2])
            except cv2.error:
                ecc_dy = ecc_dx = None

    inv = 1.0 / scale
    dy_full, dx_full = sub_dy * inv, sub_dx * inv
    disagreement = 0.0
    ecc_disagrees = False
    if ecc_dy is not None and ecc_dx is not None:
        disagreement = math.hypot(ecc_dy - sub_dy,
                                  ecc_dx - sub_dx) * inv
        if disagreement <= MAX_SEAM_ERROR_PX:
            # Trust ECC's sub-pixel estimate inside the gate.
            dy_full, dx_full = ecc_dy * inv, ecc_dx * inv
        else:
            # No peak-height waiver: two estimators disagreeing by
            # more than the seam gate means the seam is untrusted,
            # however perfect the NCC peak looks.
            ecc_disagrees = True
    seam_error = max(
        math.hypot(dy_full - round(dy_full), dx_full - round(dx_full)),
        disagreement,
    )

    dy_int = int(round(dy_full))
    dx_int = int(round(dx_full))
    full_rect = _overlap_rect(uh, uw, lh, lw, dy_int, dx_int)
    overlap_px = 0
    energy = 0.0
    inlier = 0.0
    if full_rect is not None:
        a_y0, a_y1, a_x0, a_x1, b_y0, b_x0 = full_rect
        overlap_px = a_y1 - a_y0
        band = b_full[b_y0:b_y0 + overlap_px, b_x0:b_x0 + (a_x1 - a_x0)]
        if band.size:
            grad = np.hypot(
                cv2.Sobel(band, cv2.CV_32F, 1, 0, ksize=3),
                cv2.Sobel(band, cv2.CV_32F, 0, 1, ksize=3),
            )
            energy = float(grad.mean())
        stride = max(1, (a_x1 - a_x0) // 1024)
        x = a_full[a_y0:a_y1, a_x0:a_x1:stride]
        y = b_full[b_y0:b_y0 + overlap_px,
                   b_x0:b_x0 + (a_x1 - a_x0):stride]
        cols = min(x.shape[1], y.shape[1])
        rows = min(x.shape[0], y.shape[0])
        if cols > 0 and rows > 0:
            diff = np.abs(x[:rows, :cols] - y[:rows, :cols])
            inlier = float((diff <= 20).mean())

    margin_waived = (
        best_ncc >= MARGIN_WAIVED_PEAK and margin > WAIVED_MIN_MARGIN)
    accepted = True
    reason = "accepted"
    if best_ncc < MIN_PEAK_NCC:
        accepted, reason = False, "weak_overlap_correlation"
    elif exact_ambiguous or (
            margin < MIN_PEAK_MARGIN and not margin_waived):
        accepted, reason = False, "ambiguous_repetitive_overlap"
    elif energy < MIN_OVERLAP_ENERGY:
        accepted, reason = False, "blank_overlap"
    elif ecc_disagrees:
        accepted, reason = False, "ecc_disagreement"
    elif seam_error > MAX_SEAM_ERROR_PX:
        accepted, reason = False, "seam_error_too_large"
    if not accepted:
        seam_error = max(seam_error, UNKNOWN_SEAM_ERROR_PX)

    report.update({
        "dy": dy_full, "dx": dx_full,
        "dy_int": dy_int, "dx_int": dx_int,
        "peak_ncc": round(float(best_ncc), 4),
        "adjusted_peak": round(float(adjusted[best_i, best_j]), 4),
        "margin": round(float(margin), 4),
        "overlap_energy": round(energy, 4),
        "overlap_px": int(overlap_px),
        "inlier_ratio": round(min(1.0, max(0.0, inlier)), 4),
        "seam_error_px": round(float(seam_error), 4),
        "accepted": accepted, "reason": reason,
        "duplicate": bool(dy_int == 0 and dx_int == 0
                          and (uh, uw) == (lh, lw)),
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
    """Paste tiles at (x, y) offsets with DP seams in overlaps.

    A coverage mask tracks which canvas pixels an earlier tile
    actually painted. Tile pixels over uncovered canvas (unequal
    widths, dx shifts, a tile extending past its predecessor) are
    pasted verbatim; only covered pixels take part in the seam
    blend, so white canvas fill never bleeds into the output.
    """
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
    covered = np.zeros((height, width), dtype=bool)
    for tile, (ox, oy) in zip(tiles, offsets):
        x, y = ox - min_x, oy - min_y
        th, tw = tile.shape[:2]
        region = canvas[y:y + th, x:x + tw]
        region_covered = covered[y:y + th, x:x + tw]
        if not region_covered.any():
            region[:] = tile
            region_covered[:] = True
            continue
        rows_with_cover = np.flatnonzero(region_covered.any(axis=1))
        r0, r1 = int(rows_with_cover[0]), int(rows_with_cover[-1]) + 1
        # Rows outside the covered band are uncovered by definition.
        if r0 > 0:
            region[:r0] = tile[:r0]
        if r1 < th:
            region[r1:] = tile[r1:]
        canvas_band = region[r0:r1]
        tile_band = tile[r0:r1]
        band_covered = region_covered[r0:r1]
        band_h = r1 - r0
        gray_c = _gray(canvas_band)
        gray_t = _gray(tile_band)
        grad = np.hypot(
            cv2.Sobel(gray_t, cv2.CV_32F, 1, 0, ksize=3),
            cv2.Sobel(gray_t, cv2.CV_32F, 0, 1, ksize=3),
        )
        cost = grad + np.abs(gray_c - gray_t)
        cost[~band_covered] = 0.0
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
        region[r0:r1] = np.where(
            band_covered[:, :, None],
            np.clip(blended, 0, 255).astype(np.uint8),
            tile_band,
        )
        region_covered[:] = True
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
    # one maximising (min peak, sum peak) along the chain. With
    # large overlaps a tile also aligns exactly to the tile two
    # steps ahead (peak still 1.0 at doubled dy), so ties on peak
    # break toward the smallest total dy -- the maximal-overlap,
    # shortest-canvas chain -- instead of an arbitrary path that
    # duplicates content.
    best: tuple[tuple[float, float, float], list[int]] | None = None

    def dfs(order: list[int], used: set[int], peaks: list[float],
            total_dy: float) -> None:
        nonlocal best
        if len(order) == n:
            score = (min(peaks), sum(peaks), -total_dy)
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
            edge = edges[(order[-1], j)]
            dfs(order + [j], used | {j},
                peaks + [edge.get("adjusted_peak", edge["peak_ncc"])],
                total_dy + float(edge["dy_int"] or 0))

    for start in range(n):
        dfs([start], {start}, [], 0.0)
    return best[1] if best is not None else None


def _capped_dims(width: int, height: int) -> tuple[int, int]:
    """Clamp estimated dims into the frozen schema range 1..100000."""
    return (max(1, min(int(width), MAX_OUTPUT_DIM)),
            max(1, min(int(height), MAX_OUTPUT_DIM)))


def _estimated_dims(
    tiles: list[np.ndarray], panorama: bool,
) -> tuple[int, int]:
    """Would-be canvas bound for an abstention report, schema-capped."""
    if panorama:
        return _capped_dims(sum(t.shape[1] for t in tiles),
                            max(t.shape[0] for t in tiles))
    return _capped_dims(max(t.shape[1] for t in tiles),
                        sum(t.shape[0] for t in tiles))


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
            est_w, est_h = _estimated_dims(images, panorama)
            return {
                "action": "abstain", "reason": "unordered_chain_incomplete",
                "image": None, "pairs": [], "order": order,
                "failed_pair": None,
                "output_width_px": est_w,
                "output_height_px": est_h,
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
            est_w, est_h = _estimated_dims(images, panorama)
            return {
                "action": "abstain", "reason": result["reason"],
                "image": None, "pairs": pairs, "order": order,
                "failed_pair": i - 1,
                "output_width_px": est_w,
                "output_height_px": est_h,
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
    if status != cv2.Stitcher_OK or pano is None or pano.ndim != 3:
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
    never a claimed stitch. Each tile's scaled size is capped
    *before* resizing (per-tile height budget from the overlay
    height cap, width from the strip width), so an extreme-aspect
    tile (e.g. 10x40000) cannot force a multi-gigabyte resize.
    The result never exceeds MAX_OVERLAY_WIDTH x MAX_OVERLAY_HEIGHT.
    """
    n = len(order)
    gap = 8
    strip_w = MAX_OVERLAY_WIDTH - 16
    per_tile_h = max(8, (MAX_OVERLAY_HEIGHT - gap * (n + 1)) // max(1, n))
    scaled = []
    for idx in order:
        img = images[idx]
        scale = min(strip_w / img.shape[1], per_tile_h / img.shape[0])
        new_w = max(1, int(round(img.shape[1] * scale)))
        new_h = max(1, int(round(img.shape[0] * scale)))
        scaled.append(cv2.resize(
            img, (new_w, new_h), interpolation=cv2.INTER_AREA))
    total_h = sum(t.shape[0] for t in scaled) + gap * (n + 1)
    canvas_w = max(t.shape[1] for t in scaled) + 16
    canvas = np.full((total_h, canvas_w, 3), 64, dtype=np.uint8)
    y = gap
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
        y += h + gap
    return canvas
