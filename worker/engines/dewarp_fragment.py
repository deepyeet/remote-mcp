"""Receipt dewarp engine: fragment linking, joint page curve.

One fragment extractor and one joint page-curve fit measure
text-line baselines across the page.  All fragments share a
single polynomial field

    dy(u, v) = sum_{a=1..p, b=0..q} c_ab * u^a * v^b

with ``u``/``v`` normalised page coordinates.  There is no ``a = 0``
term, so the centre column does not move.  Output row ``y = b_i``
samples the input at ``b_i + dy(x, b_i)``, which is where that text
line sits in the input, so the line comes out horizontal.

Row linking: a first fit with a free offset per wide fragment
only sees slopes inside each column, so the height difference
between an item column and a price column across the empty gap is
guessed by carrying the curve across it, and a wrong guess still
looks straight column by column.  Fragments (plus short-price
anchors, which are too narrow to be wide fragments) are therefore
linked into rows across columns and refitted twice with one shared
offset per row, so a height step between columns shows up in the
residuals and the deviation metrics.  Coverage counts text only:
thin printed rules do not make a dense page look covered.  Pages
whose columns cannot be matched clearly abstain with ``links``.

Decisions are made at analysis scale (at most 1000 px wide) in
pkw (pixels per 1000 px of rectified page width) and degrees, so
they do not change with resolution or page length.  The full-size
page is rendered once, in 256-row bands, only after acceptance;
no full-page map is ever allocated.

``detail`` vocabulary: ``""`` (applied / below threshold /
disabled), the abstention reasons ``size``, ``ink``,
``fragments``, ``coverage``, ``links``, ``rows`` and ``residual``
(before measurement), ``geometry``, the keep-better checks
``gain``, ``p90``, ``skew``, ``lines``, ``sharpness`` and
``projection``, and ``after_<reason>`` when the trial (after)
measurement itself abstains for ``<reason>`` (so an after
measurement whose columns no longer match gives ``after_links``).
An after-abstention is a safe reject with ``after`` set to None;
it is never relabelled as a keep-better check that was not
measured.

numpy + cv2 only.  This module must not import ``worker.ops.scan``.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Any, Callable, Optional

import cv2
import numpy as np

_ANALYSIS_MAX_W = 1000
_MIN_DIM = 64
_BAND_ROWS = 256
_RUNGS = {"R1": (3.0, 0.6), "R2": (4.0, 0.8), "R3": (5.0, 1.0)}
_MODES = ("off", "auto", "force")


def _odd(n: float) -> int:
    """Round, then force odd (spec definition)."""
    return int(round(float(n))) | 1


def _zero_metrics() -> dict:
    return {
        "text_line_count": 0,
        "baseline_max_dev_px": 0.0,
        "baseline_curl_px": 0.0,
        "baseline_skew_deg": 0.0,
        "twist_score": 0.0,
        "dev_p50_pkw": 0.0,
        "dev_p90_pkw": 0.0,
    }


@dataclass
class _Frozen:
    """Extractor/fit parameters frozen between before and after.

    ``pitch`` is the row pitch ``P`` estimated by the before
    measurement's row linking; the after measurement reuses it
    instead of estimating its own.  It defaults to 0.0 (unknown)
    so existing constructions keep working.
    """

    threshold: float
    kx: int
    g: float
    p: int
    q: int
    u_lo: float
    u_hi: float
    v_lo: float
    v_hi: float
    pitch: float = 0.0


@dataclass
class _Measurement:
    metrics: dict
    rows: int
    sharpness: float
    projection: float
    frozen: _Frozen
    # dy in analysis pixels; callable (x, y) -> dy on arrays.
    field: Callable[[Any, Any], Any]
    # Row-linking diagnostics (internal; not part of ``info``):
    # kept rows that contain at least one anchor, and the final
    # candidate-pair count / tight-pair count of the links check.
    linked_anchor_rows: int = 0
    candidate_pairs: int = 0
    tight_pairs: int = 0


@dataclass
class _Abstain:
    detail: str


# ---------------------------------------------------------------- field


def _basis_terms(p: int, q: int) -> list:
    return [(a, b) for a in range(1, p + 1) for b in range(0, q + 1)]


def _poly(coeffs: np.ndarray, terms: list, u: Any, v: Any) -> Any:
    out = np.zeros(np.broadcast(u, v).shape, dtype=np.float64)
    for c, (a, b) in zip(coeffs, terms):
        if c != 0.0:
            out = out + c * np.power(u, a) * np.power(v, b)
    return out


def _poly_du(coeffs: np.ndarray, terms: list, u: Any, v: Any) -> Any:
    out = np.zeros(np.broadcast(u, v).shape, dtype=np.float64)
    for c, (a, b) in zip(coeffs, terms):
        if c != 0.0:
            out = out + c * a * np.power(u, a - 1) * np.power(v, b)
    return out


def _poly_dv(coeffs: np.ndarray, terms: list, u: Any, v: Any) -> Any:
    out = np.zeros(np.broadcast(u, v).shape, dtype=np.float64)
    for c, (a, b) in zip(coeffs, terms):
        if c != 0.0 and b >= 1:
            out = out + c * b * np.power(u, a) * np.power(v, b - 1)
    return out


class _Field:
    """dy in analysis pixels over analysis coordinates (x, y).

    ``v`` is clamped to the fitted range.  Beyond the fitted ``u``
    range the field continues in a straight line using the slope at
    the limit, so the polynomial cannot run away in blank margins.
    """

    def __init__(self, coeffs, terms, frozen: _Frozen, a_w: int, a_h: int):
        self.coeffs = np.asarray(coeffs, dtype=np.float64)
        self.terms = list(terms)
        self.frozen = frozen
        self.a_w = a_w
        self.a_h = a_h
        # Coefficient matrices for separable band evaluation:
        # _coef[b, a] = c_ab and _slope_coef[b, a] = a * c_ab, so
        # dy = sum_b v_c**b * P_b(u_c) with P_b(u) = sum_a c_ab*u**a
        # and the u-slope at a limit is sum_b v_c**b * S_b(u_limit)
        # with S_b(u) = sum_a a*c_ab*u**(a-1).
        self._p = max((a for a, _b in self.terms), default=0)
        self._q = max((b for _a, b in self.terms), default=0)
        self._coef = np.zeros((self._q + 1, self._p + 1),
                              dtype=np.float32)
        self._slope_coef = np.zeros_like(self._coef)
        for c, (a, b) in zip(self.coeffs, self.terms):
            self._coef[b, a] = np.float32(c)
            self._slope_coef[b, a] = np.float32(a * c)
        # Per-(width, scale) column factors, reused across bands.
        self._band_cache: dict = {}

    def _uv(self, x: Any, y: Any):
        u = 2.0 * np.asarray(x, dtype=np.float64) / (self.a_w - 1) - 1.0
        v = 2.0 * np.asarray(y, dtype=np.float64) / (self.a_h - 1) - 1.0
        return u, v

    def dy_uv(self, u: Any, v: Any) -> Any:
        f = self.frozen
        u = np.asarray(u, dtype=np.float64)
        v_c = np.clip(np.asarray(v, dtype=np.float64), f.v_lo, f.v_hi)
        u_c = np.clip(u, f.u_lo, f.u_hi)
        base = _poly(self.coeffs, self.terms, u_c, v_c)
        slope = _poly_du(self.coeffs, self.terms, u_c, v_c)
        return base + (u - u_c) * slope

    def d_dy_dy(self, u: Any, v: Any) -> Any:
        """Analytic d(dy)/dy at normalised (u, v); dy and y in
        analysis pixels, so dv/dy = 2/(Ha-1).  Outside the clamped
        v range the field is constant in v, hence derivative 0.
        The u-extrapolation term contributes through the v
        derivative of the slope at the u limit."""
        f = self.frozen
        u = np.asarray(u, dtype=np.float64)
        v = np.asarray(v, dtype=np.float64)
        u_c = np.clip(u, f.u_lo, f.u_hi)
        v_c = np.clip(v, f.v_lo, f.v_hi)
        # d/dv of _poly_du: sum c*a*b*u^(a-1)*v^(b-1)
        d_slope_dv = np.zeros(np.broadcast(u, v).shape, dtype=np.float64)
        for c, (a, b) in zip(self.coeffs, self.terms):
            if c != 0.0 and b >= 1:
                d_slope_dv = d_slope_dv + (
                    c * a * b * np.power(u_c, a - 1) * np.power(v_c, b - 1)
                )
        d_dy_dv = _poly_dv(self.coeffs, self.terms, u_c, v_c) + (
            u - u_c
        ) * d_slope_dv
        inside_v = (v >= f.v_lo) & (v <= f.v_hi)
        return np.where(inside_v, d_dy_dv, 0.0) * (2.0 / (self.a_h - 1))

    def __call__(self, x: Any, y: Any) -> Any:
        u, v = self._uv(x, y)
        return self.dy_uv(u, v)

    def _column_factors(self, width: int, scale: float):
        """Cached per-column factors for one render geometry.

        Returns (P, du_left, du_right, n_left, right_start,
        slope_left, slope_right): P[b, x] = P_b(u_c(x)) in
        float32; the slope vectors hold S_b at the u limits and
        are only needed for columns outside [u_lo, u_hi], which
        form a left segment [0, n_left) and a right segment
        [right_start, width) because u increases with x.
        du_* are (u - u_c) on those segments.
        """
        key = (width, scale)
        cached = self._band_cache.get(key)
        if cached is not None:
            return cached
        f = self.frozen
        xs = np.arange(width, dtype=np.float64)
        u = (2.0 * (xs * scale) / (self.a_w - 1) - 1.0)
        u32 = u.astype(np.float32)
        u_c = np.clip(u32, np.float32(f.u_lo), np.float32(f.u_hi))
        # U powers (p+1, width); row a is u_c**a.
        u_pow = np.empty((self._p + 1, width), dtype=np.float32)
        u_pow[0] = 1.0
        for a in range(1, self._p + 1):
            u_pow[a] = u_pow[a - 1] * u_c
        p_mat = self._coef @ u_pow
        n_left = int(np.searchsorted(u, f.u_lo, side="left"))
        right_start = int(np.searchsorted(u, f.u_hi, side="right"))

        def slope_vec(u_lim: float) -> np.ndarray:
            # S_b(u_lim) = sum_a a*c_ab*u_lim**(a-1); the a=0
            # coefficient is zero, so index a can hold u_lim**(a-1)
            # for a >= 1 with a dummy 0 at a = 0.
            powers = np.zeros(self._p + 1, dtype=np.float32)
            if self._p >= 1:
                powers[1] = 1.0
                for a in range(2, self._p + 1):
                    powers[a] = powers[a - 1] * np.float32(u_lim)
            return self._slope_coef @ powers

        cached = (
            p_mat,
            (u32 - u_c)[:n_left],
            (u32 - u_c)[right_start:],
            n_left,
            right_start,
            slope_vec(f.u_lo) if n_left else None,
            slope_vec(f.u_hi) if right_start < width else None,
        )
        self._band_cache[key] = cached
        return cached

    def map_y_band(self, y0: int, y1: int, width: int,
                   scale: float) -> np.ndarray:
        """float32 map_y for native rows [y0, y1) of a ``width``-wide
        page: map_y = y + dy(x*scale, y*scale)/scale.

        Same math as dy_uv, evaluated separably in float32: the
        band is V @ P with V[row, b] = v_c(row)**b and
        P[b, x] = P_b(u_c(x)), instead of a per-pixel polynomial.
        The straight-line u extrapolation slope is evaluated only
        for the columns outside [u_lo, u_hi] (one slope per row
        and side, at the clipped limit); interior columns need no
        slope term at all.
        """
        (p_mat, du_left, du_right, n_left, right_start,
         slope_left, slope_right) = self._column_factors(width, scale)
        f = self.frozen
        ys = np.arange(y0, y1, dtype=np.float64)
        v = (2.0 * (ys * scale) / (self.a_h - 1) - 1.0)
        v_c = np.clip(v, f.v_lo, f.v_hi).astype(np.float32)
        # V powers (band, q+1); column b is v_c**b.
        v_pow = np.empty((y1 - y0, self._q + 1), dtype=np.float32)
        v_pow[:, 0] = 1.0
        for b in range(1, self._q + 1):
            v_pow[:, b] = v_pow[:, b - 1] * v_c
        dy = v_pow @ p_mat
        if slope_left is not None:
            dy[:, :n_left] += np.outer(v_pow @ slope_left, du_left)
        if slope_right is not None:
            dy[:, right_start:] += np.outer(
                v_pow @ slope_right, du_right)
        if scale != 1.0:
            dy *= np.float32(1.0 / scale)
        dy += ys.astype(np.float32)[:, None]
        return np.ascontiguousarray(dy, dtype=np.float32)


def _geometry_ok(field_fn: Any, a_w: int) -> bool:
    """33 x 65 (u, v) grid over the whole page: Jacobian within
    [0.6, 1.6] and |dy| <= 0.06*A.  No clamping or damping."""
    us = np.linspace(-1.0, 1.0, 33)
    vs = np.linspace(-1.0, 1.0, 65)
    uu, vv = np.meshgrid(us, vs)
    dy = field_fn.dy_uv(uu, vv)
    if not np.all(np.isfinite(dy)):
        return False
    if float(np.max(np.abs(dy))) > 0.06 * a_w:
        return False
    jac = 1.0 + field_fn.d_dy_dy(uu, vv)
    return bool(np.all(jac >= 0.6) and np.all(jac <= 1.6))


# ------------------------------------------------------------- step 1: ink


def _ink_mask(gray_a: np.ndarray, threshold: Optional[float]):
    """Return (ink bool array, threshold used, border (bx, by)) or
    an _Abstain.  With a frozen threshold the Otsu step is skipped
    but the background estimate is recomputed on this image."""
    a_h, a_w = gray_a.shape[:2]
    k = _odd(a_w / 25.0)
    kernel = cv2.getStructuringElement(cv2.MORPH_RECT, (k, k))
    bg = cv2.morphologyEx(gray_a, cv2.MORPH_CLOSE, kernel)
    bg = cv2.GaussianBlur(bg, (k, k), 0)
    diff = np.clip(
        bg.astype(np.int32) - gray_a.astype(np.int32), 0, 255
    ).astype(np.uint8)
    bx = int(round(0.04 * a_w))
    by = int(round(0.04 * a_h))
    if bx > 0:
        diff[:, :bx] = 0
        diff[:, a_w - bx:] = 0
    if by > 0:
        diff[:by, :] = 0
        diff[a_h - by:, :] = 0
    inner = diff[by:a_h - by if by else a_h, bx:a_w - bx if bx else a_w]
    if inner.size == 0:
        return _Abstain("ink")
    if threshold is None:
        otsu_t, _ = cv2.threshold(
            inner, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU
        )
        threshold = float(min(45.0, max(12.0, float(otsu_t))))
    ink = diff > threshold
    inner_ink = ink[by:a_h - by if by else a_h,
                    bx:a_w - bx if bx else a_w]
    ratio = float(inner_ink.sum()) / float(inner_ink.size)
    if ratio < 0.003 or ratio > 0.35:
        return _Abstain("ink")
    # Drop frames, barcodes and photos: tiny specks and any
    # component taller than 0.06*A.  Wide thin rules stay.
    num, labels, stats, _ = cv2.connectedComponentsWithStats(
        ink.astype(np.uint8), connectivity=8
    )
    keep = np.zeros(num, dtype=bool)
    max_h = 0.06 * a_w
    for cid in range(1, num):
        area = int(stats[cid, cv2.CC_STAT_AREA])
        h = int(stats[cid, cv2.CC_STAT_HEIGHT])
        if area >= 6 and h <= max_h:
            keep[cid] = True
    ink = keep[labels]
    return ink, float(threshold), (bx, by)


# -------------------------------------------------------- step 2: fragments


@dataclass
class _Component:
    cid: int
    x0: int
    y0: int
    w: int
    h: int
    thickness: float
    slices: list  # (sx0, sx1) column ranges relative to x0


def _slice_ranges(width: int, target: float) -> list:
    n = max(1, int(round(width / max(1.0, target))))
    bounds = [int(round(i * width / n)) for i in range(n + 1)]
    return [
        (bounds[i], bounds[i + 1])
        for i in range(n)
        if bounds[i + 1] > bounds[i]
    ]


def _closed_components(ink: np.ndarray, kx: int, g: float, a_w: int):
    """Horizontally close ink (kernel height 1, so rows are never
    joined vertically) and describe each closed component."""
    closed = cv2.morphologyEx(
        ink.astype(np.uint8), cv2.MORPH_CLOSE,
        np.ones((1, kx), np.uint8),
    )
    num, labels, stats, _ = cv2.connectedComponentsWithStats(
        closed, connectivity=8
    )
    target = max(0.02 * a_w, 2.0 * g)
    comps = []
    for cid in range(1, num):
        x0 = int(stats[cid, cv2.CC_STAT_LEFT])
        y0 = int(stats[cid, cv2.CC_STAT_TOP])
        w = int(stats[cid, cv2.CC_STAT_WIDTH])
        h = int(stats[cid, cv2.CC_STAT_HEIGHT])
        slices = _slice_ranges(w, target)
        extents = []
        comp = labels[y0:y0 + h, x0:x0 + w] == cid
        for sx0, sx1 in slices:
            ys = np.nonzero(comp[:, sx0:sx1].any(axis=1))[0]
            if len(ys):
                extents.append(float(ys[-1] - ys[0] + 1))
        if not extents:
            continue
        comps.append(_Component(
            cid=cid, x0=x0, y0=y0, w=w, h=h,
            thickness=float(np.median(extents)), slices=slices,
        ))
    return labels, comps


def _weighted_median(values: np.ndarray, weights: np.ndarray) -> float:
    order = np.argsort(values, kind="stable")
    v = values[order]
    w = weights[order]
    cdf = np.cumsum(w)
    return float(v[int(np.searchsorted(cdf, 0.5 * cdf[-1]))])


def _estimate_g(comps: list, a_w: int) -> Optional[float]:
    wide = [c for c in comps if c.w >= 0.04 * a_w]
    if not wide:
        return None
    return _weighted_median(
        np.array([c.thickness for c in wide], dtype=np.float64),
        np.array([c.w for c in wide], dtype=np.float64),
    )


def _component_points(ink: np.ndarray, labels: np.ndarray, c) -> tuple:
    """Sample points of one closed component: for each slice with
    at least 4 original ink pixels of the component, the slice
    centre and the median ink y in that slice."""
    comp_ink = ink[c.y0:c.y0 + c.h, c.x0:c.x0 + c.w] & (
        labels[c.y0:c.y0 + c.h, c.x0:c.x0 + c.w] == c.cid
    )
    xs, ys = [], []
    for sx0, sx1 in c.slices:
        ink_ys = np.nonzero(comp_ink[:, sx0:sx1])[0]
        if len(ink_ys) >= 4:
            xs.append(c.x0 + (sx0 + sx1 - 1) / 2.0)
            ys.append(c.y0 + float(np.median(ink_ys)))
    return xs, ys


def _fragment_dict(c, xs: list, ys: list, anchor: bool) -> dict:
    return {
        "cid": c.cid, "x0": c.x0, "y0": c.y0, "w": c.w,
        "thickness": c.thickness, "anchor": anchor,
        "x": np.asarray(xs, dtype=np.float64),
        "y": np.asarray(ys, dtype=np.float64),
    }


def _fragments_and_anchors(ink: np.ndarray, labels: np.ndarray,
                           comps: list, g: float, a_w: int) -> tuple:
    """Kept wide fragments and short-price anchors.

    Wide fragments are the step 2 selection unchanged.  Anchors
    are components that are not wide fragments --
    typically a short price such as "12.50", narrower than the
    ``0.08*A`` wide minimum -- passing the same bounding-box
    height rule, with text-like thickness
    ``0.5*g <= thickness <= 1.6*g``, width at least
    ``max(0.02*A, 1.5*g)`` and at least one sample point.  The
    300 widest anchors are kept, ties broken by ``(y0, x0)`` as
    for wide fragments.  Anchors are evidence for row linking
    only: they do not count in ``n``, ``U``, ``V`` or the first
    fit.
    """
    kept = []
    for c in comps:
        if not (0.25 * g <= c.thickness <= 1.6 * g):
            continue
        if c.w < max(0.08 * a_w, 3.0 * g):
            continue
        if c.h > 2.0 * g + 0.08 * c.w:
            continue
        xs, ys = _component_points(ink, labels, c)
        if len(xs) < 4:
            continue
        kept.append(_fragment_dict(c, xs, ys, anchor=False))
    kept.sort(key=lambda f: (-f["w"], f["y0"], f["x0"]))
    kept = kept[:200]
    # Only the wide fragments actually kept are excluded from
    # anchors; a wide-eligible component dropped by the cap (or
    # for too few points) may still anchor a row.
    kept_cids = {f["cid"] for f in kept}
    kept.sort(key=lambda f: (f["y0"], f["x0"]))

    anchors = []
    for c in comps:
        if c.cid in kept_cids:
            continue
        if not (0.5 * g <= c.thickness <= 1.6 * g):
            continue
        if c.w < max(0.02 * a_w, 1.5 * g):
            continue
        if c.h > 2.0 * g + 0.08 * c.w:
            continue
        xs, ys = _component_points(ink, labels, c)
        if len(xs) < 1:
            continue
        anchors.append(_fragment_dict(c, xs, ys, anchor=True))
    anchors.sort(key=lambda f: (-f["w"], f["y0"], f["x0"]))
    anchors = anchors[:300]
    anchors.sort(key=lambda f: (f["y0"], f["x0"]))
    return kept, anchors


# ------------------------------------------------------------- step 3: fit


def _huber_weights(resid: np.ndarray, g: float) -> np.ndarray:
    delta = 0.15 * g
    abs_r = np.abs(resid)
    return np.where(
        abs_r <= delta, 1.0,
        delta / np.maximum(abs_r, 1e-12),
    )


def _basis_matrix(u: np.ndarray, v: np.ndarray, terms: list):
    basis = np.empty((len(u), len(terms)), dtype=np.float64)
    for j, (a, bb) in enumerate(terms):
        basis[:, j] = np.power(u, a) * np.power(v, bb)
    return basis


def _joint_fit(frags: list, p: int, q: int, g: float,
               a_w: int, a_h: int, rows=None):
    """Joint fit: one shared curve, one offset per group.

    With ``rows=None`` each fragment is its own group (free offset
    per fragment, the original fit 1).  With ``rows`` given -- a
    sequence with one row id per fragment -- fragments sharing a
    row id share a single offset ``b`` and a single ``v`` (the
    linked refits).  Row ids are normalised in order of first
    appearance, and the returned ``b`` array has one entry per
    row in that order (per fragment when ``rows`` is None).

    One unweighted solve, then five Huber rounds (spec step 3.5:
    repeat steps 2-4 for exactly five rounds).  Returns
    (coeffs, terms, b array, weighted RMS residual) or None if the
    normal equations are singular."""
    terms = _basis_terms(p, q)
    xs = np.concatenate([f["x"] for f in frags])
    ys = np.concatenate([f["y"] for f in frags])
    frag_idx = np.concatenate([
        np.full(len(f["x"]), i, dtype=np.int64)
        for i, f in enumerate(frags)
    ])
    if rows is None:
        row_of_frag = np.arange(len(frags), dtype=np.int64)
    else:
        if len(rows) != len(frags):
            raise ValueError("rows must have one row id per fragment")
        remap: dict = {}
        row_of_frag = np.empty(len(frags), dtype=np.int64)
        for i, row_id in enumerate(rows):
            if row_id not in remap:
                remap[row_id] = len(remap)
            row_of_frag[i] = remap[row_id]
    idx = row_of_frag[frag_idx]
    n_group = int(row_of_frag.max()) + 1 if len(frags) else 0
    u = 2.0 * xs / (a_w - 1) - 1.0
    # Start with v from each group's mean y (pooled over its
    # fragments' points; per fragment when rows is None).
    counts = np.bincount(idx, minlength=n_group).astype(np.float64)
    if np.any(counts <= 0):
        return None
    mean_y = np.bincount(idx, weights=ys, minlength=n_group) / counts
    v_i = 2.0 * mean_y / (a_h - 1) - 1.0
    weights = np.ones_like(ys)
    coeffs = np.zeros(len(terms), dtype=np.float64)
    b = mean_y.copy()
    for round_no in range(6):
        basis = _basis_matrix(u, v_i[idx], terms)
        # Remove b_i: subtract each group's weighted mean from y
        # and from every basis column.
        w_sum = np.bincount(idx, weights=weights, minlength=n_group)
        if np.any(w_sum <= 0):
            return None
        y_mean = np.bincount(
            idx, weights=weights * ys, minlength=n_group
        ) / w_sum
        basis_mean = np.empty((n_group, len(terms)), dtype=np.float64)
        for j in range(len(terms)):
            basis_mean[:, j] = np.bincount(
                idx, weights=weights * basis[:, j], minlength=n_group
            ) / w_sum
        x_dm = basis - basis_mean[idx]
        y_dm = ys - y_mean[idx]
        xw = x_dm * weights[:, None]
        xtwx = x_dm.T @ xw
        xtwy = xw.T @ y_dm
        ridge = 0.01 * float(np.trace(xtwx)) / len(terms)
        for j, term in enumerate(terms):
            if term != (1, 0):
                xtwx[j, j] += ridge
        try:
            coeffs = np.linalg.solve(xtwx, xtwy)
        except np.linalg.LinAlgError:
            return None
        if not np.all(np.isfinite(coeffs)):
            return None
        dy = basis @ coeffs
        b = np.bincount(
            idx, weights=weights * (ys - dy), minlength=n_group
        ) / w_sum
        v_i = 2.0 * b / (a_h - 1) - 1.0
        if round_no == 5:
            break
        weights = _huber_weights(ys - (b[idx] + dy), g)
    # Residual RMS of the returned model: rebuild the basis at
    # the final v_i (the last round solved with the previous
    # round's v_i, then moved b/v_i) and recompute the Huber
    # weights from the final residuals, instead of judging the
    # fit with the stale basis and weights it was solved under.
    basis = _basis_matrix(u, v_i[idx], terms)
    resid = ys - (b[idx] + (basis @ coeffs))
    weights = _huber_weights(resid, g)
    rms = float(np.sqrt(
        np.sum(weights * resid * resid) / np.sum(weights)
    ))
    return coeffs, terms, b, rms


def _model_order(frags: list, a_w: int, a_h: int, g: float = 0.0):
    """Step 4 table; first matching row wins, else None.

    Coverage ``U`` counts text only: only fragments
    with ``thickness >= 0.5*g`` contribute their x-span, so a thin
    printed rule cannot make a dense page look covered.  ``n``
    and ``V`` still use every wide fragment, and the bounds stay
    at 0.6 and 0.5.  With ``g`` unknown (0) every fragment counts,
    as before.
    """
    n = len(frags)
    covered = np.zeros(a_w, dtype=bool)
    for f in frags:
        if g > 0 and f.get("thickness", g) < 0.5 * g:
            continue
        covered[f["x0"]:min(a_w, f["x0"] + f["w"])] = True
    union = float(covered.sum()) / float(a_w)
    mean_y = [float(np.mean(f["y"])) for f in frags]
    spread = (max(mean_y) - min(mean_y)) / float(a_h) if mean_y else 0.0
    if n >= 8 and union >= 0.6 and spread >= 0.5:
        return (3, 2)
    if n >= 4 and union >= 0.5 and spread >= 0.25:
        return (2, 1)
    if n >= 2 and union >= 0.5:
        return (2, 0)
    return None


def _row_count(b: np.ndarray, g: float) -> int:
    ordered = np.sort(b)
    rows = 1
    for prev, cur in zip(ordered, ordered[1:]):
        if cur - prev > 0.6 * g:
            rows += 1
    return rows


# ------------------------------------------------- step 3b: row linking
#
# Combined fragment order throughout is wide
# fragments first (sorted by (y0, x0)), then anchors (same sort);
# "lowest index" tie-breaks refer to that order, so a wide
# fragment wins an exact tie over an anchor.


@dataclass
class _LinkedFit:
    coeffs: np.ndarray
    terms: list
    # One offset per kept row, aligned with ``groups``.
    row_b: np.ndarray
    rms: float
    pitch: float
    # Kept rows as lists of combined (wide + anchor) indices;
    # anchor-only rows are dropped, so every group contains at
    # least one wide fragment (index < n_wide).
    groups: list
    n_wide: int
    # Fragments actually fitted in fit 3: wide + linked anchors.
    fit_frags: list
    # (u_lo, u_hi, v_lo, v_hi) of the fit 3 points, or the frozen
    # ranges when measuring the after image.
    ranges: tuple
    # Final candidate pairs (diff, i, j) under fit 3 and how many
    # of them are tight (diff <= 0.15 * pitch).
    pairs: list
    tight_pairs: int


def _ranges_for_frags(frags: list, a_w: int, a_h: int) -> tuple:
    all_x = np.concatenate([f["x"] for f in frags])
    all_y = np.concatenate([f["y"] for f in frags])
    return (
        float(2.0 * all_x.min() / (a_w - 1) - 1.0),
        float(2.0 * all_x.max() / (a_w - 1) - 1.0),
        float(2.0 * all_y.min() / (a_h - 1) - 1.0),
        float(2.0 * all_y.max() / (a_h - 1) - 1.0),
    )


def _dy_extended(coeffs: np.ndarray, terms: list, u: Any, v: Any,
                 ranges: tuple) -> Any:
    """dy with the step 6 extension: v clamped to its fitted
    range, straight-line continuation beyond the u range using
    the slope at the limit.  Same math as _Field.dy_uv."""
    u_lo, u_hi, v_lo, v_hi = ranges
    u = np.asarray(u, dtype=np.float64)
    v_c = np.clip(np.asarray(v, dtype=np.float64), v_lo, v_hi)
    u_c = np.clip(u, u_lo, u_hi)
    base = _poly(coeffs, terms, u_c, v_c)
    slope = _poly_du(coeffs, terms, u_c, v_c)
    return base + (u - u_c) * slope


def _offsets(frags: list, coeffs: np.ndarray, terms: list,
             ranges: tuple, a_w: int, a_h: int) -> np.ndarray:
    """E3 step 2: b_i = median(y - dy(u, v_i)) per fragment,
    with the step 6 extension outside the fitted range.  v_i is
    taken from the mean y first, then recomputed once from b_i."""
    out = np.empty(len(frags), dtype=np.float64)
    for i, f in enumerate(frags):
        u = 2.0 * f["x"] / (a_w - 1) - 1.0
        v_i = 2.0 * float(np.mean(f["y"])) / (a_h - 1) - 1.0
        b_i = float(np.median(
            f["y"] - _dy_extended(coeffs, terms, u, v_i, ranges)))
        v_i = 2.0 * b_i / (a_h - 1) - 1.0
        out[i] = float(np.median(
            f["y"] - _dy_extended(coeffs, terms, u, v_i, ranges)))
    return out


def _pitch(wide: list, b_wide: np.ndarray, g: float) -> float:
    """E3 step 3: row pitch P.  For each wide fragment, the
    smallest |b_k - b_i| above 0.6*g among wide fragments
    overlapping it in x by at least half the narrower width;
    P is the median of those.  Fewer than 4 such fragments
    gives P = 2*g."""
    nearest = []
    for i, f in enumerate(wide):
        best = None
        for k, other in enumerate(wide):
            if k == i:
                continue
            overlap = (min(f["x0"] + f["w"], other["x0"] + other["w"])
                       - max(f["x0"], other["x0"]))
            if overlap < 0.5 * min(f["w"], other["w"]):
                continue
            diff = abs(float(b_wide[k] - b_wide[i]))
            if diff > 0.6 * g and (best is None or diff < best):
                best = diff
        if best is not None:
            nearest.append(best)
    if len(nearest) < 4:
        return 2.0 * g
    return float(np.median(nearest))


def _candidate_pairs(frags: list, b: np.ndarray, pitch: float) -> list:
    """E3 step 4: for each fragment j, the best fragment i ending
    at or left of j's start with |b_i - b_j| <= 0.5*P: smallest
    difference, then largest right end, then lowest index.
    Returns [(diff, i, j), ...] in j order; no candidate means
    no pair for that j."""
    pairs = []
    for j, f_j in enumerate(frags):
        best = None
        for i, f_i in enumerate(frags):
            if i == j or f_i["x0"] + f_i["w"] > f_j["x0"]:
                continue
            diff = abs(float(b[i] - b[j]))
            if diff > 0.5 * pitch:
                continue
            key = (diff, -(f_i["x0"] + f_i["w"]), i)
            if best is None or key < best[0]:
                best = (key, diff, i)
        if best is not None:
            pairs.append((best[1], best[2], j))
    return pairs


def _link_rows(frags: list, pairs: list, pitch: float) -> list:
    """E3 step 5: join rows through candidate pairs in increasing
    difference (ties by j's (y0, x0)) when the difference is at
    most 0.35*P and no two members of the joined row overlap in
    x.  Returns all rows (including anchor-only ones) as sorted
    index lists, ordered by their smallest index."""
    parent = list(range(len(frags)))
    members = {i: [i] for i in range(len(frags))}

    def find(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    def x_overlap(f: dict, other: dict) -> bool:
        return (max(f["x0"], other["x0"])
                < min(f["x0"] + f["w"], other["x0"] + other["w"]))

    ordered = sorted(
        pairs,
        key=lambda pair: (pair[0], frags[pair[2]]["y0"],
                          frags[pair[2]]["x0"], pair[2], pair[1]),
    )
    for diff, i, j in ordered:
        if diff > 0.35 * pitch:
            continue
        root_i, root_j = find(i), find(j)
        if root_i == root_j:
            continue
        if any(x_overlap(frags[a], frags[b_])
               for a in members[root_i] for b_ in members[root_j]):
            continue
        parent[root_j] = root_i
        members[root_i] = members[root_i] + members.pop(root_j)
    groups = [sorted(group) for group in members.values()]
    groups.sort(key=lambda group: group[0])
    return groups


def _linked_fit(wide: list, anchors: list, p: int, q: int,
                g: float, a_w: int, a_h: int,
                pitch: float = 0.0, ranges: Optional[tuple] = None):
    """E3 sequence: fit 1 (free offsets, wide only), link rows
    across columns, refit with one shared offset per row
    (fit 2), relink under fit 2 and refit again (fit 3, the
    final field), then the links check under fit 3.

    ``pitch`` > 0 freezes P (the after measurement); otherwise P
    is estimated once from fit 1 offsets and not recomputed.
    ``ranges`` freezes the u/v ranges used for the step 6
    extension (the after measurement); otherwise each fit uses
    the extremes of its own points.  Returns a _LinkedFit or an
    _Abstain ("residual" for a singular fit, "links" when the
    columns cannot be matched clearly)."""
    fit1 = _joint_fit(wide, p, q, g, a_w, a_h)
    if fit1 is None:
        return _Abstain("residual")
    coeffs, terms, _b, _rms = fit1
    combined = list(wide) + list(anchors)
    n_wide = len(wide)
    fit_ranges = ranges if ranges is not None else _ranges_for_frags(
        wide, a_w, a_h)
    offsets = _offsets(combined, coeffs, terms, fit_ranges, a_w, a_h)
    if pitch <= 0:
        pitch = _pitch(wide, offsets[:n_wide], g)

    result = None
    for _round in range(2):
        pairs = _candidate_pairs(combined, offsets, pitch)
        groups = [
            group for group in _link_rows(combined, pairs, pitch)
            if any(index < n_wide for index in group)
        ]
        # Fit fragments: wide plus linked anchors, in combined
        # order within each kind.  Anchor-only rows are dropped
        # above, so unlinked anchors never enter the refit.
        linked_anchors = sorted(
            index for group in groups for index in group
            if index >= n_wide)
        fit_frags = list(wide) + [combined[i] for i in linked_anchors]
        fit_index = {i: i for i in range(n_wide)}
        for pos, index in enumerate(linked_anchors):
            fit_index[index] = n_wide + pos
        # Order rows by their first fitted fragment so the row
        # ids handed to _joint_fit are already in first-appearance
        # order and its returned b aligns with ``groups``.
        groups.sort(key=lambda group: min(fit_index[i] for i in group))
        rows = [0] * len(fit_frags)
        for row_id, group in enumerate(groups):
            for index in group:
                rows[fit_index[index]] = row_id
        fit = _joint_fit(fit_frags, p, q, g, a_w, a_h, rows=rows)
        if fit is None:
            return _Abstain("residual")
        coeffs, terms, row_b, rms = fit
        fit_ranges = ranges if ranges is not None else (
            _ranges_for_frags(fit_frags, a_w, a_h))
        offsets = _offsets(
            combined, coeffs, terms, fit_ranges, a_w, a_h)
        result = _LinkedFit(
            coeffs=coeffs, terms=terms, row_b=row_b, rms=rms,
            pitch=pitch, groups=groups, n_wide=n_wide,
            fit_frags=fit_frags, ranges=fit_ranges,
            pairs=[], tight_pairs=0,
        )

    # E3 step 9: candidate pairs recomputed under fit 3 (the
    # offsets above already are).  At least 3 pairs with fewer
    # than 80% tight means the columns do not match clearly.
    pairs = _candidate_pairs(combined, offsets, pitch)
    tight = sum(1 for diff, _i, _j in pairs if diff <= 0.15 * pitch)
    result.pairs = pairs
    result.tight_pairs = tight
    if len(pairs) >= 3 and tight < 0.8 * len(pairs):
        return _Abstain("links")
    return result


# ---------------------------------------------------------- measurement


def _measure(gray_a: np.ndarray, *, scale: float, full_h: int,
             min_rows: int,
             frozen: Optional[_Frozen] = None):
    """Steps 1-7 on the analysis grey image.  Returns a
    _Measurement or an _Abstain(detail).  With ``frozen`` set (the
    after measurement) threshold, kx, g, (p, q), the u/v ranges
    and the row pitch are reused exactly, and the same row-linking
    sequence runs; an after links failure therefore surfaces as
    ``after_links`` at the entry point."""
    a_h, a_w = gray_a.shape[:2]
    ink_result = _ink_mask(
        gray_a, frozen.threshold if frozen else None
    )
    if isinstance(ink_result, _Abstain):
        return ink_result
    ink, threshold, (bx, by) = ink_result

    if frozen is not None:
        kx, g = frozen.kx, frozen.g
        labels, comps = _closed_components(ink, kx, g, a_w)
    else:
        kx = _odd(max(9.0, 0.02 * a_w))
        labels, comps = _closed_components(ink, kx, 0.01 * a_w, a_w)
        g_first = _estimate_g(comps, a_w)
        if g_first is None:
            return _Abstain("fragments")
        kx = _odd(min(61.0, max(9.0, 1.2 * g_first)))
        labels, comps = _closed_components(ink, kx, g_first, a_w)
        g = _estimate_g(comps, a_w)
        if g is None:
            return _Abstain("fragments")
    if g <= 0:
        return _Abstain("fragments")

    frags, anchors = _fragments_and_anchors(ink, labels, comps, g, a_w)
    if not frags:
        return _Abstain("fragments")

    if frozen is not None:
        p, q = frozen.p, frozen.q
    else:
        order = _model_order(frags, a_w, a_h, g)
        if order is None:
            return _Abstain("coverage")
        p, q = order

    # Fit 1, row linking and the shared-offset refits (fit 3 is
    # the final field).  Anchors do not count in n, U, V or fit 1;
    # they enter only through linked rows.
    linked = _linked_fit(
        frags, anchors, p, q, g, a_w, a_h,
        pitch=frozen.pitch if frozen is not None else 0.0,
        ranges=((frozen.u_lo, frozen.u_hi, frozen.v_lo, frozen.v_hi)
                if frozen is not None else None),
    )
    if isinstance(linked, _Abstain):
        return linked
    coeffs, terms = linked.coeffs, linked.terms
    b, rms = linked.row_b, linked.rms

    # Row count, residual limit, u/v ranges and step 7 metrics
    # all use fit 3, its points and its row offsets; metrics are
    # per row, no longer per fragment.
    rows = _row_count(b, g)
    if rows < min_rows:
        return _Abstain("rows")
    if rms > 0.35 * g:
        return _Abstain("residual")

    if frozen is not None:
        frozen_out = frozen
        if frozen_out.pitch <= 0:
            # A frozen set built before pitch existed: record the
            # pitch this measurement estimated.
            frozen_out = _Frozen(
                threshold=frozen.threshold, kx=frozen.kx, g=frozen.g,
                p=frozen.p, q=frozen.q,
                u_lo=frozen.u_lo, u_hi=frozen.u_hi,
                v_lo=frozen.v_lo, v_hi=frozen.v_hi,
                pitch=linked.pitch,
            )
    else:
        u_lo, u_hi, v_lo, v_hi = linked.ranges
        frozen_out = _Frozen(
            threshold=threshold, kx=kx, g=g, p=p, q=q,
            u_lo=u_lo, u_hi=u_hi, v_lo=v_lo, v_hi=v_hi,
            pitch=linked.pitch,
        )
    field_fn = _Field(coeffs, terms, frozen_out, a_w, a_h)

    # Step 7 metrics over the common u range, 24 points per row.
    us = np.linspace(frozen_out.u_lo, frozen_out.u_hi, 24)
    xs_eval = (us + 1.0) * (a_w - 1) / 2.0
    devs, curls, skews = [], [], []
    for b_i in b:
        v_i = 2.0 * b_i / (a_h - 1) - 1.0
        dy = field_fn.dy_uv(us, np.full_like(us, v_i))
        devs.append(float(np.max(np.abs(dy - np.mean(dy)))))
        slope, intercept = np.polyfit(xs_eval, dy, 1)
        curls.append(float(np.max(
            np.abs(dy - (slope * xs_eval + intercept))
        )))
        skews.append(math.degrees(math.atan(float(slope))))
    dev_med = float(np.median(devs))
    dev_p90 = float(np.percentile(devs, 90))
    dev_px = dev_med / scale
    metrics = {
        "text_line_count": int(rows),
        "baseline_max_dev_px": float(dev_px),
        "baseline_curl_px": float(np.median(curls)) / scale,
        "baseline_skew_deg": float(np.median(skews)),
        # Rounded to 4 dp like the legacy metrics: scan rounds
        # max_twist_score to 4 dp, and the two must agree exactly.
        "twist_score": round(
            float(min(1.0, dev_px / (0.025 * full_h))), 4),
        "dev_p50_pkw": dev_med * 1000.0 / a_w,
        "dev_p90_pkw": dev_p90 * 1000.0 / a_w,
    }

    sharpness = float(cv2.Laplacian(gray_a, cv2.CV_64F).var())
    inner_ink = ink[by:a_h - by if by else a_h,
                    bx:a_w - bx if bx else a_w]
    r = inner_ink.sum(axis=1).astype(np.float64)
    denom = float(np.sum(r) ** 2)
    projection = (
        float(np.sum(np.diff(r) ** 2)) / denom if denom > 0 else 0.0
    )
    return _Measurement(
        metrics=metrics, rows=int(rows), sharpness=sharpness,
        projection=projection, frozen=frozen_out, field=field_fn,
        linked_anchor_rows=sum(
            1 for group in linked.groups
            if any(index >= linked.n_wide for index in group)),
        candidate_pairs=len(linked.pairs),
        tight_pairs=linked.tight_pairs,
    )


# ------------------------------------------------------------ keep-better


def _first_keep_better_failure(before: _Measurement,
                               after: _Measurement,
                               mode: str) -> str:
    """First failing check name in spec order, or "" if all pass."""
    b, a = before.metrics, after.metrics
    if mode == "force":
        gain_ok = (
            a["dev_p50_pkw"] <= 0.90 * b["dev_p50_pkw"]
            and b["dev_p50_pkw"] - a["dev_p50_pkw"] >= 0.5
        )
    else:
        gain_ok = (
            a["dev_p50_pkw"] <= 0.67 * b["dev_p50_pkw"]
            and b["dev_p50_pkw"] - a["dev_p50_pkw"] >= 1.0
        )
    if not gain_ok:
        return "gain"
    if a["dev_p90_pkw"] > b["dev_p90_pkw"]:
        return "p90"
    if abs(a["baseline_skew_deg"]) > max(
        abs(b["baseline_skew_deg"]), 0.2
    ):
        return "skew"
    if a["text_line_count"] < max(2, 0.8 * b["text_line_count"]):
        return "lines"
    if after.sharpness < 0.70 * before.sharpness:
        return "sharpness"
    if after.projection < before.projection:
        return "projection"
    return ""


# ---------------------------------------------------------------- render


def _remap_banded(src: np.ndarray, field_fn: Any, scale: float,
                  check: Optional[Callable[[], None]]) -> np.ndarray:
    """Remap ``src`` with map_y = y + dy/s in 256-row bands.

    Coordinates handed to the field are analysis coordinates
    (native * scale); dy comes back in analysis pixels and is
    divided by ``scale`` for the native map.  At analysis scale
    scale == 1.  Never allocates a full-page map."""
    h, w = src.shape[:2]
    out = np.empty_like(src)
    xs = np.arange(w, dtype=np.float64)
    # map_x is the same x ramp for every band of a given height;
    # build each height once instead of per band.
    map_x_by_h: dict = {}
    map_y_band = getattr(field_fn, "map_y_band", None)
    for y0 in range(0, h, _BAND_ROWS):
        if check is not None:
            check()
        y1 = min(h, y0 + _BAND_ROWS)
        band_h = y1 - y0
        map_x = map_x_by_h.get(band_h)
        if map_x is None:
            map_x = np.ascontiguousarray(np.broadcast_to(
                np.arange(w, dtype=np.float32)[None, :],
                (band_h, w)))
            map_x_by_h[band_h] = map_x
        if map_y_band is not None:
            # Real field: separable float32 band evaluation.
            map_y = map_y_band(y0, y1, w, scale)
        else:
            # Generic callable field (tests): per-pixel evaluation.
            ys = np.arange(y0, y1, dtype=np.float64)
            xx, yy = np.meshgrid(xs, ys)
            dy = field_fn(xx * scale, yy * scale) / scale
            map_y = np.ascontiguousarray(yy + dy, dtype=np.float32)
        out[y0:y1] = cv2.remap(
            src, map_x, map_y,
            interpolation=cv2.INTER_LINEAR,
            borderMode=cv2.BORDER_REPLICATE,
        )
    return out


# ------------------------------------------------------------------ entry


def dewarp_fragment(rgb, mode, *, check=None, rung="R1",
                   want_field=False):
    """-> (image, info). mode: 'off' | 'auto' | 'force'.
    check: callable() or None."""
    if mode not in _MODES:
        raise ValueError("mode must be off|auto|force")
    if rung not in _RUNGS:
        raise ValueError("rung must be R1|R2|R3")
    img = np.asarray(rgb)
    if img.ndim not in (2, 3):
        raise ValueError("expected a 2D or 3D image array")
    full_h, full_w = img.shape[:2]

    def info(effective, reason, detail, before, after):
        return {
            "dewarp_effective": effective,
            "dewarp_reason": reason,
            "detail": detail,
            "before": before,
            "after": after,
        }

    # Measurement runs even for mode="off" so `before` holds what
    # was measured (decision table rows 1-2); the reason still
    # reports "disabled" first.  The row gate for off uses the
    # force minimum, the loosest measurement the spec defines.
    if full_w < _MIN_DIM or full_h < _MIN_DIM:
        if check is not None:
            check()
        if mode == "off":
            return rgb, info("off", "disabled", "",
                             _zero_metrics(), None)
        return rgb, info("off", "insufficient_text_lines", "size",
                         _zero_metrics(), None)

    if img.ndim == 2:
        gray = img
    elif img.shape[2] == 3:
        gray = cv2.cvtColor(img, cv2.COLOR_RGB2GRAY)
    elif img.shape[2] == 4:
        gray = cv2.cvtColor(img, cv2.COLOR_RGBA2GRAY)
    else:
        raise ValueError("expected 1, 3 or 4 channels")
    a_w = min(full_w, _ANALYSIS_MAX_W)
    scale = a_w / float(full_w)
    a_h = max(2, int(round(full_h * scale)))
    if scale < 1.0:
        gray_a = cv2.resize(
            gray, (a_w, a_h), interpolation=cv2.INTER_AREA
        )
    else:
        gray_a = gray
        a_h = full_h

    min_rows = 3 if mode == "auto" else 2
    before_m = _measure(
        gray_a, scale=scale, full_h=full_h, min_rows=min_rows
    )
    if check is not None:
        check()
    if mode == "off":
        before = (
            _zero_metrics() if isinstance(before_m, _Abstain)
            else before_m.metrics
        )
        return rgb, info("off", "disabled", "", before, None)
    if isinstance(before_m, _Abstain):
        return rgb, info(
            "off", "insufficient_text_lines", before_m.detail,
            _zero_metrics(), None,
        )
    before = before_m.metrics

    if mode == "auto":
        t_dev, t_skew = _RUNGS[rung]
        if not (
            before["dev_p50_pkw"] >= t_dev
            or abs(before["baseline_skew_deg"]) >= t_skew
        ):
            return rgb, info("off", "below_threshold", "",
                             before, None)

    if not _geometry_ok(before_m.field, a_w):
        return rgb, info("off", "rejected_keep_better", "geometry",
                         before, None)

    # Trial at analysis scale, then re-measure with frozen
    # parameters.  The after measurement uses min_rows=0 so a
    # collapsed row count is judged by the keep-better "lines"
    # check (row 5) rather than the abstention row.  If the after
    # measurement itself abstains there is no measured gain or
    # line count to report, so the reject carries the distinct
    # detail "after_<reason>" (see the module docstring for the
    # vocabulary) with after=None, instead of inventing a failed
    # keep-better check.
    trial = _remap_banded(gray_a, before_m.field, 1.0, check)
    after_m = _measure(
        trial, scale=scale, full_h=full_h, min_rows=0,
        frozen=before_m.frozen,
    )
    if check is not None:
        check()
    if isinstance(after_m, _Abstain):
        return rgb, info(
            "off", "rejected_keep_better",
            "after_" + after_m.detail, before, None)

    failure = _first_keep_better_failure(before_m, after_m, mode)
    if failure:
        return rgb, info("off", "rejected_keep_better", failure,
                         before, after_m.metrics)

    out = _remap_banded(img, before_m.field, scale, check)
    result = info(
        "fragment", "applied", "", before, after_m.metrics
    )
    if want_field:
        field_fn = before_m.field

        def field(x, y, _f=field_fn, _s=scale):
            """dy in native pixels at native coordinates (x, y)."""
            return _f(
                np.asarray(x, dtype=np.float64) * _s,
                np.asarray(y, dtype=np.float64) * _s,
            ) / _s

        result["field"] = field
    return out, result
