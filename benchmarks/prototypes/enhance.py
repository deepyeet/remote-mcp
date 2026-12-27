"""Enhancement / dewarp A/B prototypes (U0.4 P0-3).

Candidates evaluated on synthetic tune fixtures:
  archival_color  luminance-ratio division by a large-kernel background
                  estimate; preserves hue (red stamps) -- the archival
                  master candidate.
  gray            plain grayscale (stamp hue destroyed by construction).
  sauvola         Sauvola binarisation via cv2.boxFilter, k in {0.2, 0.34};
                  derivative only, never the archival master.
UVDoc and GC-Net are NOT run: UVDoc is green/MIT in the ledger but has no
pinned checkpoint hash or conversion-script commit recorded, and GC-Net
weights provenance is amber/blocked. A classical curvature proxy (text-
line baseline wander in warped space) stands in for the dewarp gate so
the gate logic itself is exercised; see the U0.4 report blockers.
"""
from __future__ import annotations

import cv2
import numpy as np


def archival_color(img: np.ndarray) -> np.ndarray:
    """Divide by a heavily blurred luminance background estimate, per
    channel with a shared ratio so hue is preserved."""
    gray = cv2.cvtColor(img, cv2.COLOR_RGB2GRAY).astype(np.float32)
    k = max(31, (min(img.shape[:2]) // 8) | 1)
    background = cv2.GaussianBlur(gray, (k, k), 0)
    background = np.maximum(background, 1.0)
    ratio = np.clip(245.0 / background, 0.6, 2.2)
    out = img.astype(np.float32) * ratio[:, :, None]
    return np.clip(out, 0, 255).astype(np.uint8)


def gray(img: np.ndarray) -> np.ndarray:
    g = cv2.cvtColor(img, cv2.COLOR_RGB2GRAY)
    return cv2.cvtColor(g, cv2.COLOR_GRAY2RGB)


def sauvola(img: np.ndarray, k: float = 0.2, window: int = 25) -> np.ndarray:
    g = cv2.cvtColor(img, cv2.COLOR_RGB2GRAY).astype(np.float32)
    mean = cv2.boxFilter(g, -1, (window, window))
    sq_mean = cv2.boxFilter(g * g, -1, (window, window))
    std = np.sqrt(np.maximum(sq_mean - mean * mean, 0.0))
    thresh = mean * (1 + k * (std / 128.0 - 1))
    out = np.where(g < thresh, 0, 255).astype(np.uint8)
    return cv2.cvtColor(out, cv2.COLOR_GRAY2RGB)


def red_stamp_pixels(img: np.ndarray) -> int:
    """Strongly red pixels (stamp ink), the archival-retention signal."""
    r = img[:, :, 0].astype(np.int16)
    g = img[:, :, 1].astype(np.int16)
    b = img[:, :, 2].astype(np.int16)
    return int(((r > 110) & (r - g > 55) & (r - b > 55)).sum())


def stamp_retention(before: np.ndarray, after: np.ndarray) -> float:
    base = red_stamp_pixels(before)
    if base == 0:
        return 1.0
    return red_stamp_pixels(after) / base


def ink_contrast(img: np.ndarray) -> float:
    """p95-p5 luminance spread; a cheap legibility proxy."""
    g = cv2.cvtColor(img, cv2.COLOR_RGB2GRAY)
    return float(np.percentile(g, 95) - np.percentile(g, 5))


def baseline_wander(warped: np.ndarray) -> float:
    """Curvature proxy: pooled std-dev (px) of per-column ink centroid
    residuals within each text band, linearly detrended per band.
    On synthetic tune it barely separates flat (mean 1.57px) from
    curled (mean 0.96px) receipts -- the synthetic curl is a top-edge
    wave plus horizontal sway, so baselines stay near-straight. The
    dewarp gate therefore cannot be calibrated on this corpus; the
    recommendation is dewarp off/conservative for receipts until a
    pinned UVDoc and real curved samples exist."""
    g = cv2.cvtColor(warped, cv2.COLOR_RGB2GRAY)
    paper = float(np.percentile(g, 85))
    ink = (g < paper - 45).astype(np.float32)
    if ink.sum() < 200:
        return 0.0
    active = ink.sum(axis=1) > 0.02 * g.shape[1]
    bands, start = [], None
    for i, a in enumerate(active):
        if a and start is None:
            start = i
        if not a and start is not None:
            bands.append((start, i))
            start = None
    if start is not None:
        bands.append((start, len(active)))
    residuals = []
    for y0, y1 in bands:
        if not 4 <= y1 - y0 <= 60:
            continue
        sub = ink[y0:y1]
        mass = sub.sum(axis=0)
        ys = np.arange(y0, y1, dtype=np.float32)[:, None]
        centroid = np.where(mass > 2,
                            (sub * ys).sum(axis=0) / np.maximum(mass, 1),
                            np.nan)
        valid = centroid[~np.isnan(centroid)]
        if valid.size < 20:
            continue
        x = np.arange(valid.size, dtype=np.float64)
        coef = np.polyfit(x, valid, 1)
        residuals.extend((valid - np.polyval(coef, x)).tolist())
    return float(np.std(residuals)) if residuals else 0.0


# Above the tune flat max (1.85px); still not a calibrated dewarp gate,
# see baseline_wander. Dewarp stays off for receipts by default.
CURVATURE_GATE_PX = 2.2
