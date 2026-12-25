"""Classical corner-detection ensemble (U0.4 P0-1).

Model candidates (DocAligner lcnet100/fastvit_t8, DocQuadNet-256) are
green-tier in the license ledger but carry no pinned URL/commit/SHA-256
there, and their vendor packages download weights at runtime, which the
ledger forbids depending on. They are therefore NOT run in U0.4; see
docs/u04-prototype-report.md blockers. This module is the classical
ensemble + EdgeSnap refiner that Phase 2 would ship as the fallback and
abstention cross-check even if a model is pinned later.

Ensemble members (diverse failure modes, no learned weights):
  whiteness_otsu  min(R,G,B) Otsu threshold -> largest contour -> quad
  luminance_otsu  grayscale Otsu threshold -> largest contour -> quad
  whiteness_fixed fixed whiteness thresholds {205, 222, 236}
  canny_contour   Canny edges -> external contours -> quad
The medoid candidate (max mean IoU to the other members) is refined by
EdgeSnap: each edge line is offset along its normal to maximise mean
gradient magnitude sampled along the edge. Confidence combines member
agreement, edge support, interior text-row evidence and border contact;
low confidence routes to review, no plausible document abstains.
Thresholds below were frozen on the tune split only.
"""
from __future__ import annotations

import math

import cv2
import numpy as np

# Frozen on tune (see run_all --split tune output in the U0.4 report).
CONF_ACCEPT = 0.62
CONF_REVIEW = 0.38
EXPAND_PX = 1.5


def order_quad(pts) -> np.ndarray:
    pts = np.asarray(pts, dtype=np.float64).reshape(4, 2)
    centre = pts.mean(axis=0)
    angles = np.arctan2(pts[:, 1] - centre[1], pts[:, 0] - centre[0])
    ordered = pts[np.argsort(angles)]  # CCW starting near -pi
    # Rotate so index 0 is top-left (min x+y), preserving cyclic order.
    start = int(np.argmin(ordered.sum(axis=1)))
    ordered = np.roll(ordered, -start, axis=0)
    # Ensure TL,TR,BR,BL (clockwise in image coords): signed area > 0.
    area = 0.5 * np.sum(ordered[:, 0] * np.roll(ordered[:, 1], -1)
                        - np.roll(ordered[:, 0], -1) * ordered[:, 1])
    if area < 0:
        ordered = ordered[[0, 3, 2, 1]]
    return ordered


def quad_area(quad) -> float:
    q = np.asarray(quad, dtype=np.float64)
    return abs(0.5 * np.sum(q[:, 0] * np.roll(q[:, 1], -1)
                            - np.roll(q[:, 0], -1) * q[:, 1]))


def _valid_quad(quad, shape) -> bool:
    h, w = shape[:2]
    if quad is None or len(quad) != 4:
        return False
    frac = quad_area(quad) / float(h * w)
    if not 0.06 <= frac <= 0.88:
        return False
    q = order_quad(quad)
    sides = [float(np.linalg.norm(q[(i + 1) % 4] - q[i])) for i in range(4)]
    if min(sides) < 40:
        return False
    width = (sides[0] + sides[2]) / 2
    height = (sides[1] + sides[3]) / 2
    if width <= 0 or not 0.45 <= height / width <= 4.6:
        return False
    # Convexity: all cross products same sign.
    crosses = []
    for i in range(4):
        a = q[i] - q[i - 1]
        b = q[(i + 1) % 4] - q[i]
        crosses.append(a[0] * b[1] - a[1] * b[0])
    return all(c > 0 for c in crosses) or all(c < 0 for c in crosses)


def _quad_from_contour(contour):
    hull = cv2.convexHull(contour)
    peri = cv2.arcLength(hull, True)
    for eps in (0.01, 0.015, 0.02, 0.03, 0.04, 0.06):
        approx = cv2.approxPolyDP(hull, eps * peri, True)
        if len(approx) == 4:
            return order_quad(approx.reshape(4, 2))
    rect = cv2.minAreaRect(hull)
    return order_quad(cv2.boxPoints(rect))


def _largest_contour_quad(mask, shape):
    mask = cv2.morphologyEx(mask, cv2.MORPH_CLOSE,
                            np.ones((5, 5), np.uint8))
    mask = cv2.morphologyEx(mask, cv2.MORPH_OPEN,
                            np.ones((3, 3), np.uint8))
    contours, _ = cv2.findContours(mask, cv2.RETR_EXTERNAL,
                                   cv2.CHAIN_APPROX_SIMPLE)
    if not contours:
        return None
    contour = max(contours, key=cv2.contourArea)
    if cv2.contourArea(contour) < 0.05 * shape[0] * shape[1]:
        return None
    quad = _quad_from_contour(contour)
    return quad if _valid_quad(quad, shape) else None


def _otsu_quad(channel, shape, lo=170, hi=246):
    blur = cv2.GaussianBlur(channel, (5, 5), 0)
    thresh, _ = cv2.threshold(blur, 0, 255,
                              cv2.THRESH_BINARY + cv2.THRESH_OTSU)
    thresh = float(min(max(thresh, lo), hi))
    mask = (blur > thresh).astype(np.uint8) * 255
    return _largest_contour_quad(mask, shape)


def _canny_quad(gray, shape):
    edges = cv2.Canny(cv2.GaussianBlur(gray, (5, 5), 0), 40, 120)
    edges = cv2.dilate(edges, np.ones((3, 3), np.uint8), iterations=1)
    contours, _ = cv2.findContours(edges, cv2.RETR_EXTERNAL,
                                   cv2.CHAIN_APPROX_SIMPLE)
    best = None
    for contour in sorted(contours, key=cv2.contourArea, reverse=True)[:6]:
        if cv2.contourArea(contour) < 0.05 * shape[0] * shape[1]:
            continue
        quad = _quad_from_contour(contour)
        if _valid_quad(quad, shape):
            best = quad
            break
    return best


def candidate_quads(img: np.ndarray) -> dict[str, np.ndarray]:
    """img is RGB uint8. Returns {member_name: ordered quad}."""
    gray = cv2.cvtColor(img, cv2.COLOR_RGB2GRAY)
    whiteness = img.min(axis=2)
    out: dict[str, np.ndarray] = {}
    for name, quad in [
        ("whiteness_otsu", _otsu_quad(whiteness, img.shape)),
        ("luminance_otsu", _otsu_quad(gray, img.shape)),
        ("canny_contour", _canny_quad(gray, img.shape)),
    ]:
        if quad is not None:
            out[name] = quad
    blur = cv2.GaussianBlur(whiteness, (5, 5), 0)
    for t in (205, 222, 236):
        mask = (blur > t).astype(np.uint8) * 255
        quad = _largest_contour_quad(mask, img.shape)
        if quad is not None:
            out[f"whiteness_{t}"] = quad
    return out


def _iou(a, b, shape) -> float:
    masks = []
    for poly in (a, b):
        mask = np.zeros(shape[:2], dtype=np.uint8)
        cv2.fillPoly(mask, [np.round(poly).astype(np.int32)], 1)
        masks.append(mask.astype(bool))
    union = int((masks[0] | masks[1]).sum())
    return float((masks[0] & masks[1]).sum()) / union if union else 0.0


def _edge_support(img, quad) -> float:
    """Mean gradient magnitude along the quad perimeter, squashed to 0..1."""
    gray = cv2.cvtColor(img, cv2.COLOR_RGB2GRAY).astype(np.float32)
    gx = cv2.Sobel(gray, cv2.CV_32F, 1, 0, ksize=3)
    gy = cv2.Sobel(gray, cv2.CV_32F, 0, 1, ksize=3)
    mag = np.hypot(gx, gy)
    h, w = mag.shape
    vals = []
    for i in range(4):
        p0, p1 = quad[i], quad[(i + 1) % 4]
        for t in np.linspace(0.08, 0.92, 40):
            x, y = p0 + t * (p1 - p0)
            xi, yi = int(round(x)), int(round(y))
            if 0 <= xi < w and 0 <= yi < h:
                vals.append(float(mag[yi, xi]))
    if not vals:
        return 0.0
    return float(1.0 - math.exp(-np.mean(vals) / 220.0))


def _interior_text_rows(img, quad) -> int:
    """Count horizontal ink bands inside the quad (receipt text lines).

    Counted in warped-rectangle space: in image space a rotated receipt's
    text lines overlap in row projection and merge into one band."""
    warped = warp_to_rect(img, quad)
    gray = cv2.cvtColor(warped, cv2.COLOR_RGB2GRAY)
    # Ignore a border frame so background bleed at the quad edge and the
    # paper boundary itself do not count as ink.
    bh, bw = max(2, gray.shape[0] // 25), max(2, gray.shape[1] // 25)
    inner = gray[bh:-bh, bw:-bw] if gray.shape[0] > 2 * bh and \
        gray.shape[1] > 2 * bw else gray
    if inner.size == 0:
        return 0
    paper = float(np.percentile(inner, 85))
    # Glyph-sized components clustered by centroid y, at two ink depths.
    # Row projection alone fails on curled receipts (vertical shading
    # bands keep every warped row active), and a single ink threshold
    # fails either pale ink (needs paper-45) or curl shading over a dark
    # background (bands reach ~paper-90 and weld glyphs together; text
    # at paper-110 separates them again).
    best = 0
    for depth in (45, 110):
        ink = (inner < paper - depth).astype(np.uint8)
        count, _labels, stats, centroids = cv2.connectedComponentsWithStats(
            ink, connectivity=8)
        ys = []
        for i in range(1, count):
            _x, _y, w, h, area = stats[i]
            if 6 <= area <= 900 and 4 <= h <= 60 and 2 <= w <= 72 \
                    and area >= 0.12 * w * h:
                ys.append(float(centroids[i][1]))
        if len(ys) < 6:
            continue
        ys.sort()
        rows, last = 1, ys[0]
        for y in ys[1:]:
            if y - last > 9:
                rows += 1
                last = y
        best = max(best, rows)
    return best


def edge_snap(img, quad, search_px: int = 6) -> np.ndarray:
    """Offset each edge along its normal to the strongest gradient ridge,
    then intersect adjacent edge lines. Falls back to the input quad if
    the snapped quad is invalid."""
    gray = cv2.cvtColor(img, cv2.COLOR_RGB2GRAY).astype(np.float32)
    gx = cv2.Sobel(gray, cv2.CV_32F, 1, 0, ksize=3)
    gy = cv2.Sobel(gray, cv2.CV_32F, 0, 1, ksize=3)
    mag = cv2.GaussianBlur(np.hypot(gx, gy), (3, 3), 0)
    h, w = mag.shape
    centre = quad.mean(axis=0)
    lines = []  # (point, direction)
    for i in range(4):
        p0, p1 = quad[i].astype(np.float64), quad[(i + 1) % 4].astype(np.float64)
        direction = p1 - p0
        direction /= max(1e-9, np.linalg.norm(direction))
        normal = np.array([-direction[1], direction[0]])
        if np.dot(normal, (p0 + p1) / 2 - centre) < 0:
            normal = -normal  # outward
        best_off, best_score = 0.0, -1.0
        samples = [p0 + t * (p1 - p0) for t in np.linspace(0.1, 0.9, 33)]
        for off in range(-search_px, search_px + 1):
            vals = []
            for p in samples:
                x, y = p + off * normal
                xi, yi = int(round(x)), int(round(y))
                if 0 <= xi < w and 0 <= yi < h:
                    vals.append(float(mag[yi, xi]))
            if vals and np.mean(vals) > best_score:
                best_score, best_off = float(np.mean(vals)), float(off)
        lines.append(((p0 + p1) / 2 + best_off * normal, direction))
    snapped = []
    for i in range(4):
        (pa, da), (pb, db) = lines[i - 1], lines[i]
        mat = np.column_stack([da, -db])
        if abs(np.linalg.det(mat)) < 1e-9:
            return quad
        t = np.linalg.solve(mat, pb - pa)[0]
        snapped.append(pa + t * da)
    snapped = order_quad(np.array(snapped))
    return snapped if _valid_quad(snapped, img.shape) else quad


def detect(img: np.ndarray) -> dict:
    """Returns action accept|review|abstain, quad (or None), confidence,
    and diagnostics. img is RGB uint8."""
    h, w = img.shape[:2]
    candidates = candidate_quads(img)
    if not candidates:
        return {"action": "abstain", "quad": None, "confidence": 0.0,
                "members": {}, "reason": "no_candidate"}
    names = list(candidates)
    # Medoid by mean IoU to the other members.
    scores = {}
    for name in names:
        others = [n for n in names if n != name]
        scores[name] = (float(np.mean([_iou(candidates[name],
                                            candidates[o], img.shape)
                                       for o in others]))
                        if others else 1.0)
    best_name = max(scores, key=scores.get)
    quad = edge_snap(img, candidates[best_name])
    agree = float(np.mean([_iou(quad, candidates[n], img.shape) >= 0.90
                           for n in names]))
    support = _edge_support(img, quad)
    rows = _interior_text_rows(img, quad)
    touches = bool((quad[:, 0] < 3).any() or (quad[:, 0] > w - 4).any()
                   or (quad[:, 1] < 3).any() or (quad[:, 1] > h - 4).any())
    confidence = 0.45 * agree + 0.30 * support + 0.25 * min(1.0, rows / 6)
    if touches:
        confidence *= 0.45
    # Small outward expansion guards against text clipping; the IoU cost
    # at this size is ~1-2% and was accounted for on tune.
    centre = quad.mean(axis=0)
    expanded = quad + (quad - centre) / np.maximum(
        1e-9, np.linalg.norm(quad - centre, axis=1, keepdims=True)) * EXPAND_PX
    if rows < 2:
        action, reason = "abstain", "no_interior_text"
    elif confidence >= CONF_ACCEPT:
        action, reason = "accept", "confident"
    elif confidence >= CONF_REVIEW:
        action, reason = "review", "low_confidence"
    else:
        action, reason = "abstain", "very_low_confidence"
    return {"action": action, "quad": expanded, "confidence": round(confidence, 4),
            "members": {n: [[round(float(x), 1), round(float(y), 1)]
                            for x, y in candidates[n]] for n in names},
            "medoid": best_name, "agreement": round(agree, 3),
            "edge_support": round(support, 3), "text_rows": rows,
            "touches_border": touches, "reason": reason}


def warp_to_rect(img: np.ndarray, quad) -> np.ndarray:
    """Perspective-warp the quad to an upright rectangle (archival size)."""
    q = order_quad(quad).astype(np.float32)
    width = int(round(max(np.linalg.norm(q[1] - q[0]),
                          np.linalg.norm(q[2] - q[3]))))
    height = int(round(max(np.linalg.norm(q[3] - q[0]),
                           np.linalg.norm(q[2] - q[1]))))
    dst = np.array([[0, 0], [width - 1, 0], [width - 1, height - 1],
                    [0, height - 1]], dtype=np.float32)
    mat = cv2.getPerspectiveTransform(q, dst)
    return cv2.warpPerspective(img, mat, (width, height),
                               flags=cv2.INTER_LINEAR,
                               borderMode=cv2.BORDER_REPLICATE)
