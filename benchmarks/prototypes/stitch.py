"""Constrained vertical stitcher prototype (U0.4 P0-5 stitch proof).

Tiles are same-width vertical slices with unknown y offsets. Alignment
is by exhaustive normalised cross-correlation of the overlap band over
the plausible offset range, refined to sub-pixel by parabolic peak
interpolation, with an abstention gate: if the best overlap band is
near-blank (low ink/edge energy) or the correlation peak is weak /
ambiguous (second peak close to the first, repetitive line items), the
stitcher abstains instead of fabricating a seam. This is the
affine-partial + seam-RMS core of the plan's constrained stitcher;
OpenCV Stitcher SCANS is not used (it assumes a panorama graph and
cannot abstain on blank overlap).
"""
from __future__ import annotations

import io
import zipfile

import cv2
import numpy as np

# Frozen on tune. Margin only gates when the peak itself is imperfect:
# exact-slice overlaps have peak NCC 1.0 even when a periodic background
# makes a rival offset score close behind, while blank overlaps peak
# near 0. A margin-only gate abstained on 21/25 tune tile sets.
MIN_PEAK_NCC = 0.55
MIN_PEAK_MARGIN = 0.01
MARGIN_WAIVED_PEAK = 0.98
# Overlap texture gate is gradient energy, not text ink: a legit overlap
# can be blank paper over a textured background (alignable, tune min
# 1.87) while a blanked overlap band is solid (energy 0.0 on tune).
MIN_OVERLAP_ENERGY = 0.5


def load_tiles(data: bytes) -> list[np.ndarray]:
    tiles = []
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        for name in sorted(zf.namelist()):
            raw = np.frombuffer(zf.read(name), dtype=np.uint8)
            img = cv2.imdecode(raw, cv2.IMREAD_COLOR)
            if img is None:
                raise ValueError(f"undecodable tile {name}")
            tiles.append(cv2.cvtColor(img, cv2.COLOR_BGR2RGB))
    return tiles


def _gray(img: np.ndarray) -> np.ndarray:
    return cv2.cvtColor(img, cv2.COLOR_RGB2GRAY).astype(np.float32)


def align_pair(upper: np.ndarray, lower: np.ndarray) -> dict:
    """Find dy such that lower placed at y=dy aligns with upper.
    dy in [tile_h//3, tile_h-8]. Returns dy (float), peak NCC, margin,
    overlap ink fraction."""
    a, b = _gray(upper), _gray(lower)
    h = a.shape[0]
    best = (-2.0, None)
    scores: dict[int, float] = {}
    for dy in range(h // 3, h - 7):
        overlap = h - dy
        if overlap < 24:
            continue
        x = a[dy:, :].ravel()
        y = b[:overlap, :].ravel()
        x = x - x.mean()
        y = y - y.mean()
        denom = float(np.sqrt((x * x).sum() * (y * y).sum()))
        if denom < 1e-6:
            scores[dy] = 0.0
            continue
        ncc = float((x * y).sum() / denom)
        scores[dy] = ncc
        if ncc > best[0]:
            best = (ncc, dy)
    peak, dy = best
    if dy is None:
        return {"dy": None, "peak_ncc": 0.0, "margin": 0.0,
                "overlap_energy": 0.0}
    # Second peak at least 12px away (repetitive-line ambiguity check).
    rivals = [s for d, s in scores.items() if abs(d - dy) > 12]
    margin = peak - (max(rivals) if rivals else 0.0)
    # Parabolic sub-pixel refinement.
    sub = float(dy)
    if dy - 1 in scores and dy + 1 in scores:
        y0, y1, y2 = scores[dy - 1], scores[dy], scores[dy + 1]
        denom = (y0 - 2 * y1 + y2)
        if abs(denom) > 1e-9:
            sub = dy + 0.5 * (y0 - y2) / denom
    overlap = h - dy
    band = lower[:overlap, :]
    gray = _gray(band)
    grad = np.hypot(cv2.Sobel(gray, cv2.CV_32F, 1, 0, ksize=3),
                    cv2.Sobel(gray, cv2.CV_32F, 0, 1, ksize=3))
    energy = float(grad.mean())
    return {"dy": sub, "dy_int": dy, "peak_ncc": round(peak, 4),
            "margin": round(margin, 4), "overlap_energy": round(energy, 4)}


def stitch(tiles: list[np.ndarray]) -> dict:
    """Returns action stitch|abstain, offsets, seam diagnostics, and the
    composed image when stitching."""
    if len(tiles) < 2:
        return {"action": "abstain", "reason": "too_few_tiles"}
    offsets = [0.0]
    seams = []
    for i in range(1, len(tiles)):
        result = align_pair(tiles[i - 1], tiles[i])
        seams.append(result)
        if (result["dy"] is None or result["peak_ncc"] < MIN_PEAK_NCC
                or (result["margin"] < MIN_PEAK_MARGIN
                    and result["peak_ncc"] < MARGIN_WAIVED_PEAK)
                or result["overlap_energy"] < MIN_OVERLAP_ENERGY):
            return {"action": "abstain", "reason": "weak_or_blank_overlap",
                    "seams": seams, "failed_seam": i - 1}
        offsets.append(offsets[-1] + result["dy"])
    tile_h, tile_w = tiles[0].shape[:2]
    out_h = int(round(offsets[-1])) + tile_h
    canvas = np.full((out_h, tile_w, 3), 252, dtype=np.uint8)
    for tile, off in zip(tiles, offsets):
        y = int(round(off))
        canvas[y:y + tile_h] = tile
    return {"action": "stitch", "offsets": offsets, "seams": seams,
            "image": canvas, "output_height_px": out_h}
