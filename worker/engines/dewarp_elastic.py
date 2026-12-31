"""Elastic mesh dewarp engine for receipt-like pages.

A thin-plate elastic 11x9 grid is fitted to slice fragments and
short-price anchors extracted from an illumination-normalized ink
mask, with row linking across columns, coverage and extrapolation
guards, and a shared keep-better gate on a trial warp.  The page is
rendered once, in 256-row bands, only after acceptance; no
full-page map is ever allocated.  Abstentions and rejections return
the exact input object: there is no fallback to another engine.

``numpy`` + ``cv2`` only.  This module must not import
``worker.ops.scan``.  All analysis runs at width
``A = min(W, 1000)`` and never upscales.
"""

from __future__ import annotations

import math
from typing import Any, Callable, Optional

import cv2
import numpy as np

_MODES = ("off", "auto", "force")
# Trigger ladder: rung -> (T_dev pkw, T_skew deg).
_RUNGS = {"R1": (3.0, 0.6), "R2": (4.0, 0.8), "R3": (5.0, 1.0)}
_GRID_N = 32
_ELASTIC_NY = 11
_ELASTIC_NX = 9
_BAND_ROWS = 256
_ANALYZE_MAX_W = 1000
_MIN_SIZE = 64
# ``off`` only measures: one measurable line is enough for real
# ``before`` metrics; auto/force keep their row gates.
_MIN_LINES = {"auto": 3, "force": 2, "off": 1}
# Extrapolation guard: abstain when the
# median linked row's end-to-end raw step exceeds half a row
# pitch (the linked item is then no longer the nearest item
# on the input image, so the link rests on extrapolation
# alone), provided at least this many rows were measured.
_EXTRAP_STEP_MAX_P = 0.50
# Second condition: between neighbouring
# rows of like layout, the signed end-to-end step may not
# change by more than half a row pitch.  A paper surface
# changes slowly from row to row, while a block linked one
# row over changes by about one pitch at its edge; the
# median above cannot see a mislink affecting only a few
# rows.  Rows count as like when their leftmost and
# rightmost fragment centres both agree within
# ``_EXTRAP_LIKE_TOL_A`` of the analysis width, and only
# neighbours within ``_EXTRAP_JUMP_SPAN_P`` pitches compare.
_EXTRAP_JUMP_MAX_P = 0.50
_EXTRAP_JUMP_SPAN_P = 8.0
_EXTRAP_LIKE_TOL_A = 0.03
_EXTRAP_MIN_ROWS = 3


def _odd(n: float) -> int:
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


def _diagnostics(shift_cap_pkw: float,
                 engine: str = "safe_legacy") -> dict:
    """Flat telemetry dict with identity/unreached defaults."""
    return {
        "engine": engine,
        "failed_stage": "",
        "failed_check": "",
        "n_wide": 0,
        "n_anchors": 0,
        "coverage_u": 0.0,
        "coverage_v": 0.0,
        "coverage_bands": 0,
        "dense_band_count": 0,
        "dense_band_frac": 0.0,
        "median_bridged_gap_frac": 0.0,
        "row_count": 0,
        "pitch_px": 0.0,
        "candidate_pairs": 0,
        "linked_pairs": 0,
        "p1_tight_ratio": 1.0,
        "tight_pairs": 0,
        "tight_pair_ratio": 1.0,
        "median_pair_diff_p": 0.0,
        "extrap_step_p": 0.0,
        "extrap_rows": 0,
        "extrap_jump_p": 0.0,
        "residual_rms_g": 0.0,
        "max_abs_dy_pkw": 0.0,
        "shift_cap_pkw": float(shift_cap_pkw),
        "min_jacobian": 1.0,
        "max_jacobian": 1.0,
    }


def _info(effective: str, reason: str, detail: str, before: dict,
          after: Optional[dict], diagnostics: dict) -> dict:
    return {
        "dewarp_effective": effective,
        "dewarp_reason": reason,
        "detail": detail,
        "before": before,
        "after": after,
        "diagnostics": diagnostics,
    }


def _to_gray(rgb: Any) -> np.ndarray:
    """2D gray / 3D RGB / RGBA uint8 -> 2D gray uint8 (no mutation)."""
    arr = np.asarray(rgb)
    if arr.dtype != np.uint8:
        arr = np.clip(arr, 0, 255).astype(np.uint8)
    if arr.ndim == 2:
        return np.ascontiguousarray(arr)
    if arr.ndim == 3 and arr.shape[2] == 1:
        return np.ascontiguousarray(arr[:, :, 0])
    if arr.ndim == 3 and arr.shape[2] in (3, 4):
        return cv2.cvtColor(
            np.ascontiguousarray(arr[:, :, :3]), cv2.COLOR_RGB2GRAY
        )
    raise ValueError("rgb must be a 2D gray or 3D RGB/RGBA array")


# --- shared primitives -------------------------------------------------

def _illumination_ink(gray_a: np.ndarray,
                      threshold: Optional[float] = None) -> dict:
    """Illumination-normalized ink mask + projection witness ``P``.

    Returns a dict with the component-filtered ``ink`` mask, the
    (possibly frozen) threshold ``t``, witness ``P``, ink ``ratio``
    and ``abstain`` as ``(stage, check)`` or ``None``.  ``P`` is
    computed from the inner ink *before* component filtering so it
    stays an independent witness of row structure.
    """
    ha, a = gray_a.shape[:2]
    k = _odd(a / 25.0)
    kernel = np.ones((k, k), np.uint8)
    bg = cv2.GaussianBlur(
        cv2.morphologyEx(gray_a, cv2.MORPH_CLOSE, kernel), (k, k), 0
    )
    diff = np.clip(
        bg.astype(np.int32) - gray_a.astype(np.int32), 0, 255
    ).astype(np.uint8)
    bx = int(round(0.04 * a))
    by = int(round(0.04 * ha))
    if by > 0:
        diff[:by, :] = 0
        diff[ha - by:, :] = 0
    if bx > 0:
        diff[:, :bx] = 0
        diff[:, a - bx:] = 0
    inner = diff[by:ha - by, bx:a - bx] if ha > 2 * by and a > 2 * bx \
        else diff
    if threshold is None:
        otsu_t, _ = cv2.threshold(
            inner, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU
        )
        t = float(np.clip(float(otsu_t), 12.0, 45.0))
    else:
        t = float(threshold)
    ink = diff > t
    ink_inner = ink[by:ha - by, bx:a - bx] if ha > 2 * by and a > 2 * bx \
        else ink
    ratio = float(ink_inner.mean()) if ink_inner.size else 0.0
    # Independent projection witness from pre-filter inner ink.
    r = ink_inner.sum(axis=1).astype(np.float64)
    denom = float(r.sum() ** 2)
    proj = float(np.sum(np.diff(r) ** 2)) / denom if denom > 0 else 0.0
    result = {"ink": ink, "t": t, "P": proj, "ratio": ratio,
              "abstain": None}
    if ratio < 0.003:
        result["abstain"] = ("ink", "ink_low")
        return result
    if ratio > 0.35:
        result["abstain"] = ("ink", "ink_high")
        return result
    # Drop specks and oversized blobs (8-connected, cropped stats).
    num, labels, stats, _ = cv2.connectedComponentsWithStats(
        ink.astype(np.uint8), connectivity=8
    )
    keep = np.zeros(num, dtype=bool)
    max_h = 0.08 * a
    for cid in range(1, num):
        area = int(stats[cid, cv2.CC_STAT_AREA])
        h = int(stats[cid, cv2.CC_STAT_HEIGHT])
        if area >= 6 and h <= max_h:
            keep[cid] = True
    result["ink"] = keep[labels]
    return result


# --- node-aligned grid, catastrophe guard, keep-better -----------------


def _catastrophe_check(dy_grid: np.ndarray, a: int, ha: int) -> dict:
    """Exact continuous guard on a node-aligned dy grid.

    Works for node-aligned grids of any size: the vertical edge factor is ``(rows - 1) /
    (Ha - 1)`` (31/(Ha-1) resp. 10/(Ha-1)).  Returns the failing
    sub-check (or ``None``) plus extrema.  Bilinear interpolation
    attains its vertical derivative extrema on grid edges, so
    edge Jacobians bound the whole page.
    """
    grid = np.asarray(dy_grid, dtype=np.float64)
    cap_a = min(0.12 * a, 0.15 * ha)
    extrema = {
        "max_abs_dy_pkw": 0.0,
        "shift_cap_pkw": float(cap_a * 1000.0 / a),
        "min_jacobian": 1.0,
        "max_jacobian": 1.0,
    }
    finite = np.isfinite(grid)
    if finite.any():
        extrema["max_abs_dy_pkw"] = float(
            np.max(np.abs(grid[finite])) * 1000.0 / a
        )
    jac = 1.0 + (grid[1:, :] - grid[:-1, :]) * (
        float(grid.shape[0] - 1) / float(max(1, ha - 1))
    )
    jac_finite = jac[np.isfinite(jac)]
    if jac_finite.size:
        extrema["min_jacobian"] = float(np.min(jac_finite))
        extrema["max_jacobian"] = float(np.max(jac_finite))
    if not finite.all():
        failed = "nonfinite"
    elif float(np.max(np.abs(grid))) > cap_a:
        failed = "shift_cap"
    elif extrema["min_jacobian"] < 0.70:
        failed = "jacobian_min"
    elif extrema["max_jacobian"] > 1.40:
        failed = "jacobian_max"
    else:
        failed = None
    return {"failed": failed, **extrema}


def _keep_better_failure(before: dict, after: dict, mode: str,
                         sharp_before: float, sharp_after: float,
                         p_before: float, p_after: float
                         ) -> Optional[str]:
    """Shared 6-check keep-better gate, exact evaluation order."""
    d_before = float(before["dev_p50_pkw"])
    d_after = float(after["dev_p50_pkw"])
    if mode == "force":
        gain_ok = d_after <= 0.90 * d_before \
            and (d_before - d_after) >= 0.5
    else:
        gain_ok = d_after <= 0.67 * d_before \
            and (d_before - d_after) >= 1.0
    if not gain_ok:
        return "gain"
    if float(after["dev_p90_pkw"]) > float(before["dev_p90_pkw"]):
        return "p90"
    if abs(float(after["baseline_skew_deg"])) > max(
            abs(float(before["baseline_skew_deg"])), 0.2):
        return "skew"
    if int(after["text_line_count"]) < max(
            2, int(0.80 * int(before["text_line_count"]))):
        return "lines"
    if sharp_after < 0.70 * sharp_before:
        return "sharpness"
    if p_after < 0.98 * p_before:
        return "projection"
    return None


# --- separable node-aligned evaluation / banded render -----------------

def _node_weights(coords: np.ndarray, dim: int,
                  nodes: int = _GRID_N) -> np.ndarray:
    """Bilinear hat weights mapping pixel coords to grid nodes.

    Node ``i`` sits exactly at ``i * (dim - 1) / (nodes - 1)``
    (node-aligned, no half-cell shift), so weight rows at node
    positions are exact unit vectors.  ``nodes`` defaults to the
    32-node safe-legacy axis; the elastic grid passes 9 (x) / 11
    (y).
    """
    pos = np.clip(
        np.asarray(coords, dtype=np.float64) / float(max(1, dim - 1))
        * float(nodes - 1),
        0.0, float(nodes - 1),
    )
    lo = np.minimum(np.floor(pos).astype(np.int64), nodes - 2)
    frac = pos - lo
    weights = np.zeros((pos.shape[0], nodes), dtype=np.float64)
    rows = np.arange(pos.shape[0])
    weights[rows, lo] += 1.0 - frac
    weights[rows, lo + 1] += frac
    return weights


def _eval_node_grid(grid: np.ndarray, x: Any, y: Any,
                    width: int, height: int) -> Any:
    """Exact node-aligned bilinear ``dy(x, y)`` for scalars/arrays."""
    x_arr = np.asarray(x, dtype=np.float64)
    y_arr = np.asarray(y, dtype=np.float64)
    scalar = x_arr.ndim == 0 and y_arr.ndim == 0
    x_b, y_b = np.broadcast_arrays(x_arr, y_arr)
    g = np.asarray(grid, dtype=np.float64)
    ny, nx = g.shape
    gx = np.clip(x_b / float(max(1, width - 1)) * (nx - 1),
                 0.0, float(nx - 1))
    gy = np.clip(y_b / float(max(1, height - 1)) * (ny - 1),
                 0.0, float(ny - 1))
    x0 = np.minimum(np.floor(gx).astype(np.int64), nx - 2)
    y0 = np.minimum(np.floor(gy).astype(np.int64), ny - 2)
    fx = gx - x0
    fy = gy - y0
    out = (
        g[y0, x0] * (1.0 - fx) * (1.0 - fy)
        + g[y0, x0 + 1] * fx * (1.0 - fy)
        + g[y0 + 1, x0] * (1.0 - fx) * fy
        + g[y0 + 1, x0 + 1] * fx * fy
    )
    return float(out) if scalar else out


def _render_banded(img: np.ndarray, grid: np.ndarray,
                   check: Optional[Callable] = None) -> np.ndarray:
    """Remap ``img`` by node-aligned ``grid`` dy in 256-row bands.

    ``dy_band = W_y @ grid @ W_x.T`` (float32 maps, INTER_LINEAR,
    BORDER_REPLICATE); ``check()`` runs before every band when
    given.  Never materializes a full-page float32 map.
    """
    height, width = img.shape[:2]
    grid64 = np.asarray(grid, dtype=np.float64)
    ny, nx = grid64.shape
    w_x = _node_weights(np.arange(width), width, nx)
    # Pre-multiply the column side once: (ny, width).
    grid_x = grid64 @ w_x.T
    map_x = np.ascontiguousarray(
        np.broadcast_to(
            np.arange(width, dtype=np.float32)[None, :],
            (min(_BAND_ROWS, height), width),
        )
    )
    out = np.empty_like(img)
    for y0 in range(0, height, _BAND_ROWS):
        if check is not None:
            check()
        y1 = min(height, y0 + _BAND_ROWS)
        w_y = _node_weights(np.arange(y0, y1), height, ny)
        dy_band = (w_y @ grid_x).astype(np.float32)
        # Maps are band-sized but source coordinates are absolute:
        # remap samples the full image, so dy reaching across a
        # band boundary is exact (identical to one-shot remap).
        map_y = np.ascontiguousarray(
            np.arange(y0, y1, dtype=np.float32)[:, None] + dy_band
        )
        out[y0:y1] = cv2.remap(
            img, map_x[:y1 - y0], map_y,
            interpolation=cv2.INTER_LINEAR,
            borderMode=cv2.BORDER_REPLICATE,
        )
    return out


# --- elastic engine ----------------------------------------------------
#
# Pure thin-plate elastic 11x9 grid.  Mechanism: illumination ink,
# slice-based curved-line fragments + short-price anchors, row-band
# coverage / dense / span gates, exact normal equations with
# Huber IRLS and zero-mean horizontal gauge, uncontaminated Pass-1
# link check, progressive cross-column linking (Pass 2/3), max
# bridged-gap gate, 2-fold held-out pair check, catastrophe guard,
# non-recursive trial and the shared 6-check keep-better gate.


def _elastic_basis(x: np.ndarray, y: np.ndarray, a: int,
                   ha: int) -> np.ndarray:
    """Bilinear basis ``B`` (N x 99, 4 nonzeros/row) at points.

    Normalized coordinates ``u01 = clip(x / (A - 1), 0, 1)``,
    ``v01 = clip(y / (Ha - 1), 0, 1)``; grid coords
    ``gx = u01 * (Nx - 1)``, ``gy = v01 * (Ny - 1)``.  Node
    ``(r, c)`` is column ``r * Nx + c`` of ``B`` and ``dy = B @ G``.
    """
    x = np.asarray(x, dtype=np.float64).ravel()
    y = np.asarray(y, dtype=np.float64).ravel()
    gx = np.clip(x / float(max(1, a - 1)), 0.0, 1.0) * (_ELASTIC_NX - 1)
    gy = np.clip(y / float(max(1, ha - 1)), 0.0, 1.0) * (_ELASTIC_NY - 1)
    x0 = np.minimum(np.floor(gx).astype(np.int64), _ELASTIC_NX - 2)
    y0 = np.minimum(np.floor(gy).astype(np.int64), _ELASTIC_NY - 2)
    fx = gx - x0
    fy = gy - y0
    basis = np.zeros((x.shape[0], _ELASTIC_NY * _ELASTIC_NX),
                     dtype=np.float64)
    rows = np.arange(x.shape[0])
    for dr, wr in ((0, 1.0 - fy), (1, fy)):
        for dc, wc in ((0, 1.0 - fx), (1, fx)):
            basis[rows, (y0 + dr) * _ELASTIC_NX + (x0 + dc)] += wr * wc
    return basis


_ELASTIC_R0: Optional[np.ndarray] = None


def _elastic_r0() -> np.ndarray:
    """Unscaled regularization ``R / s_data`` (B1 exact stencils).

    ``R = s_data * (0.015 D_xx^T D_xx + 0.060 D_yy^T D_yy
    + 0.060 D_xy^T D_xy + 0.008 D_y^T D_y
    + 10.0 D_gauge^T D_gauge + 1e-5 I)`` with unscaled integer /
    unit stencil entries; ``s_data`` is applied per IRLS round.
    """
    global _ELASTIC_R0
    if _ELASTIC_R0 is not None:
        return _ELASTIC_R0
    ny, nx = _ELASTIC_NY, _ELASTIC_NX
    m = ny * nx

    def node(r: int, c: int) -> int:
        return r * nx + c

    def stencil(rows_spec: list) -> np.ndarray:
        mat = np.zeros((len(rows_spec), m), dtype=np.float64)
        for i, entries in enumerate(rows_spec):
            for idx, val in entries:
                mat[i, idx] = val
        return mat

    d_xx = stencil([
        [(node(r, c - 1), 1.0), (node(r, c), -2.0),
         (node(r, c + 1), 1.0)]
        for r in range(ny) for c in range(1, nx - 1)
    ])  # 77 x 99
    d_yy = stencil([
        [(node(r - 1, c), 1.0), (node(r, c), -2.0),
         (node(r + 1, c), 1.0)]
        for r in range(1, ny - 1) for c in range(nx)
    ])  # 81 x 99
    d_xy = stencil([
        [(node(r, c), 1.0), (node(r, c + 1), -1.0),
         (node(r + 1, c), -1.0), (node(r + 1, c + 1), 1.0)]
        for r in range(ny - 1) for c in range(nx - 1)
    ])  # 80 x 99
    d_y = stencil([
        [(node(r, c), -1.0), (node(r + 1, c), 1.0)]
        for r in range(ny - 1) for c in range(nx)
    ])  # 90 x 99
    d_gauge = stencil([
        [(node(r, c), 1.0 / nx) for c in range(nx)]
        for r in range(ny)
    ])  # 11 x 99, row-mean = 0
    _ELASTIC_R0 = (
        0.015 * (d_xx.T @ d_xx)
        + 0.060 * (d_yy.T @ d_yy)
        + 0.060 * (d_xy.T @ d_xy)
        + 0.008 * (d_y.T @ d_y)
        + 10.0 * (d_gauge.T @ d_gauge)
        + 1e-5 * np.eye(m)
    )
    return _ELASTIC_R0


def _elastic_fit(frags: list, rows: Optional[list], g: float,
                 a: int, ha: int) -> Optional[dict]:
    """Huber-IRLS thin-plate fit over fragment slice points.

    ``frags`` are dicts with ``xs``/``ys`` point arrays; ``rows``
    groups fragment indices sharing one row offset ``b_r``
    (``None`` = singleton group per fragment).  Weights are
    linear Huber ``w = 1`` if ``|r| <= delta`` else
    ``delta / |r|`` with ``delta = 0.15 * g`` (``W = diag(w)``,
    no squared-weight ambiguity).  One unweighted round plus five
    Huber rounds; each round demeans ``B`` and ``y`` per group
    with weighted means and solves
    ``(B_dm^T diag(w) B_dm + R) G = B_dm^T (w * y_dm)``.
    Returns ``{"G", "b", "rms"}`` (``b`` per group, ``rms`` the
    final weighted RMS) or ``None`` on a singular / non-finite
    solve (the caller abstains ``(fit, singular)``).
    """
    if rows is None:
        rows = [[i] for i in range(len(frags))]
    xs_parts, ys_parts, group_parts = [], [], []
    for gi, group in enumerate(rows):
        for fi in group:
            xs_parts.append(np.asarray(frags[fi]["xs"], dtype=np.float64))
            ys_parts.append(np.asarray(frags[fi]["ys"], dtype=np.float64))
            group_parts.append(
                np.full(len(frags[fi]["xs"]), gi, dtype=np.int64)
            )
    if not xs_parts:
        return None
    x = np.concatenate(xs_parts)
    y = np.concatenate(ys_parts)
    group_id = np.concatenate(group_parts)
    if x.size == 0:
        return None
    n_groups = len(rows)
    group_idx = [np.nonzero(group_id == gi)[0]
                 for gi in range(n_groups)]
    if any(idx.size == 0 for idx in group_idx):
        return None
    b = np.array([float(np.mean(y[idx])) for idx in group_idx],
                 dtype=np.float64)
    w = np.ones(x.shape[0], dtype=np.float64)
    delta = 0.15 * float(g)
    r0 = _elastic_r0()
    grid = np.zeros((_ELASTIC_NY, _ELASTIC_NX), dtype=np.float64)
    resid = np.zeros_like(y)
    for _round in range(6):  # 1 unweighted + 5 Huber rounds
        basis = _elastic_basis(x, b[group_id], a, ha)
        basis_dm = basis.copy()
        y_dm = y.copy()
        for idx in group_idx:
            w_idx = w[idx]
            w_sum = float(w_idx.sum())
            if w_sum <= 0:
                return None
            basis_dm[idx] -= (w_idx @ basis[idx]) / w_sum
            y_dm[idx] -= float(w_idx @ y[idx]) / w_sum
        s_data = max(1.0, float(w.sum()) / 99.0)
        lhs = basis_dm.T @ (w[:, None] * basis_dm) + s_data * r0
        rhs = basis_dm.T @ (w * y_dm)
        try:
            g_vec = np.linalg.solve(lhs, rhs)
        except np.linalg.LinAlgError:
            return None
        if not np.all(np.isfinite(g_vec)):
            return None
        grid = g_vec.reshape(_ELASTIC_NY, _ELASTIC_NX)
        # Update row offsets under this grid, then residuals at
        # the updated offsets drive the next Huber weights.
        fitted = basis @ g_vec
        for gi, idx in enumerate(group_idx):
            w_idx = w[idx]
            b[gi] = float(w_idx @ (y[idx] - fitted[idx])
                          / w_idx.sum())
        basis_next = _elastic_basis(x, b[group_id], a, ha)
        resid = y - (b[group_id] + basis_next @ g_vec)
        abs_r = np.abs(resid)
        w = np.where(abs_r <= delta, 1.0,
                     delta / np.maximum(abs_r, 1e-12))
    if not (np.all(np.isfinite(grid)) and np.all(np.isfinite(b))):
        return None
    rms = float(np.sqrt(float(w @ (resid ** 2)) / float(w.sum())))
    return {"G": grid, "b": b, "rms": rms}


def _extract_components(ink: np.ndarray, kx: int, ds: int,
                        check: Optional[Callable] = None) -> list:
    """Slice-based curved-line fragments from a horizontal close.

    Each 8-connected component of ``MORPH_CLOSE(ink, (1, kx))`` is
    cropped to its bounding box and split into
    ``n_slices = max(1, round(w / ds))`` slices.  A slice records
    ``(x0 + median(ink_x), y0 + col_bot_med)`` over this
    component's original ink pixels when there are at least 4
    (median ink x, eliminating word-gap x-bias; ``col_bot_med``
    is the median over occupied columns of the bottom ink pixel,
    locking onto the shared typographic baseline across
    lowercase Latin, uppercase, digits and CJK instead of the
    ink centroid, which steps ~2.5 px between lowercase and
    digits), plus the closed pixels' vertical ``extent``.
    ``thickness`` is the median extent, ``extent_p90`` its 90th
    percentile.
    """
    closed = cv2.morphologyEx(
        ink.astype(np.uint8), cv2.MORPH_CLOSE,
        np.ones((1, kx), np.uint8),
    )
    num, labels, stats, _ = cv2.connectedComponentsWithStats(
        closed, connectivity=8
    )
    comps = []
    for cid in range(1, num):
        if check is not None and cid % 64 == 0:
            check()
        x0 = int(stats[cid, cv2.CC_STAT_LEFT])
        y0 = int(stats[cid, cv2.CC_STAT_TOP])
        w = int(stats[cid, cv2.CC_STAT_WIDTH])
        h = int(stats[cid, cv2.CC_STAT_HEIGHT])
        crop_closed = labels[y0:y0 + h, x0:x0 + w] == cid
        # Closing is extensive, so this component's original ink
        # pixels are exactly ink inside its closed mask.
        crop_ink = ink[y0:y0 + h, x0:x0 + w] & crop_closed
        n_slices = max(1, int(round(w / float(ds))))
        xs, ys, extents = [], [], []
        for k in range(n_slices):
            sx0 = int(round(k * w / n_slices))
            sx1 = int(round((k + 1) * w / n_slices))
            if sx1 <= sx0:
                continue
            closed_slice = crop_closed[:, sx0:sx1]
            rows_on = np.nonzero(closed_slice.any(axis=1))[0]
            if rows_on.size:
                extents.append(float(rows_on[-1] - rows_on[0] + 1))
            sl_i = crop_ink[:, sx0:sx1]
            ink_x = np.nonzero(sl_i)[1]
            if ink_x.size >= 4:
                cols = sl_i.any(axis=0)
                xs.append(x0 + sx0 + float(np.median(ink_x)))
                ys.append(y0 + float(np.median(
                    h - 1 - np.argmax(sl_i[::-1, cols], axis=0)
                )))
        if extents:
            thickness = float(np.median(extents))
            extent_p90 = float(np.percentile(extents, 90))
        else:
            thickness = 0.0
            extent_p90 = 0.0
        comps.append({
            "x0": x0, "y0": y0, "w": w, "h": h, "x1": x0 + w,
            "xs": np.asarray(xs, dtype=np.float64),
            "ys": np.asarray(ys, dtype=np.float64),
            "thickness": thickness,
            "extent_p90": extent_p90,
            # Original-ink fill: a solid rule is ~1.0, text
            # strokes are well under the 0.65 rule threshold
            # (the closed mask of a flat text row is a solid
            # bar and cannot discriminate the two).
            "fill_ratio": float(crop_ink.sum()) / float(max(1, w * h)),
            "mean_y": float(np.mean(ys)) if ys else y0 + h / 2.0,
        })
    return comps


def _estimate_g(comps: list, a: int) -> Optional[float]:
    """Rule-free glyph thickness ``g`` (width-weighted median).

    Thin solid horizontal rules (``w / thickness > 25`` and
    ``fill_ratio > 0.65``) are excluded so they cannot drag
    ``g`` down.  ``None`` when no component qualifies.
    """
    selected = [
        c for c in comps
        if c["w"] >= 0.04 * a and c["thickness"] > 3.0
        and not (c["w"] / max(1.0, c["thickness"]) > 25.0
                 and c["fill_ratio"] > 0.65)
    ]
    if not selected:
        return None
    selected.sort(key=lambda c: c["thickness"])
    total_w = float(sum(c["w"] for c in selected))
    acc = 0.0
    for comp in selected:
        acc += comp["w"]
        if acc >= 0.5 * total_w:
            g = float(comp["thickness"])
            return g if g > 0 else None
    return None


def _continuity_ok(comp: dict, g: float, ds: int) -> bool:
    """Bounded-step continuity between adjacent slice points."""
    xs, ys = comp["xs"], comp["ys"]
    if len(xs) < 2:
        return True
    dx = np.diff(xs)
    dy = np.abs(np.diff(ys))
    bound = np.maximum(0.75 * g, 0.30 * np.minimum(dx, 2.5 * ds))
    return bool(np.all(dy <= bound))


def _survival_filter(comps: list, g: float, ds: int,
                     a: int) -> tuple:
    """Split components into wide fragments and price anchors.

    Wide: thickness in ``[0.25g, 1.6g]``, ``extent_p90 <= 2.2g``,
    ``w >= max(0.08A, 4ds)`` (at least 4 slices), at least 4
    points, bounded-step continuity, ``h <= 2.5g + 0.25w``; up
    to 200 widest, tie-break ``(y0, x0)``.  Anchors: among
    non-wide components, thickness in ``[0.5g, 1.6g]``, same
    extent/height bounds, ``w >= max(0.02A, 1.5g)``, at least 1
    point, continuity; up to 300 widest.
    """
    def height_ok(c: dict) -> bool:
        return c["h"] <= 2.5 * g + 0.25 * c["w"]

    wide_eligible = [
        c for c in comps
        if 0.25 * g <= c["thickness"] <= 1.6 * g
        and c["extent_p90"] <= 2.2 * g
        and c["w"] >= max(0.08 * a, 4.0 * ds)
        and len(c["xs"]) >= 4
        and height_ok(c)
        and _continuity_ok(c, g, ds)
    ]
    wide_ids = {id(c) for c in wide_eligible}
    wide_eligible.sort(key=lambda c: (-c["w"], c["y0"], c["x0"]))
    wide = wide_eligible[:200]
    anchors = [
        c for c in comps
        if id(c) not in wide_ids
        and 0.5 * g <= c["thickness"] <= 1.6 * g
        and c["extent_p90"] <= 2.2 * g
        and c["w"] >= max(0.02 * a, 1.5 * g)
        and len(c["xs"]) >= 1
        and height_ok(c)
        and _continuity_ok(c, g, ds)
    ]
    anchors.sort(key=lambda c: (-c["w"], c["y0"], c["x0"]))
    return wide, anchors[:300]


def _elastic_coverage(wide: list, anchors: list, g: float, a: int,
                      ha: int) -> dict:
    """Row-band coverage / dense / span gate over fragments.

    Clusters text-like fragments (``thickness >= 0.5g``) into
    row bands by ``mean_y`` (new band when the gap exceeds
    ``max(6, 0.7g)``), merges x-intervals per band and abstains
    in order: ``n_low`` (fewer than 2 wide), ``u_body_low``
    (median band coverage ``U_body < 0.38``), ``dense_bands``
    (at least 4 dense bands and at least 30% of bands), then
    ``span_asymmetric``.
    """
    items = [c for c in list(wide) + list(anchors)
             if c["thickness"] >= 0.5 * g]
    items.sort(key=lambda c: (c["mean_y"], c["x0"]))
    bands: list = []
    prev_y = None
    gap = max(6.0, 0.7 * g)
    for comp in items:
        if prev_y is None or comp["mean_y"] - prev_y > gap:
            bands.append([])
        bands[-1].append(comp)
        prev_y = comp["mean_y"]
    u_rows = []
    dense_band_count = 0
    for band in bands:
        merged: list = []
        for lo, hi in sorted((c["x0"], c["x1"]) for c in band):
            if merged and lo <= merged[-1][1]:
                merged[-1][1] = max(merged[-1][1], hi)
            else:
                merged.append([lo, hi])
        u_row = sum(hi - lo for lo, hi in merged) / float(a)
        u_rows.append(u_row)
        max_gap_row = max(
            ((merged[k + 1][0] - merged[k][1]) / float(a)
             for k in range(len(merged) - 1)),
            default=0.0,
        )
        if (len(merged) >= 2 and u_row < 0.38
                and max_gap_row >= 0.28):
            dense_band_count += 1
    result = {
        "U_body": float(np.median(u_rows)) if u_rows else 0.0,
        "n_bands": len(bands),
        "dense_band_count": int(dense_band_count),
        "dense_band_frac": (dense_band_count / len(bands)
                            if bands else 0.0),
        "coverage_v": 0.0,
        "u_lo": 1.0,
        "u_hi": -1.0,
        "abstain": None,
    }
    if items:
        denom = float(max(1, a - 1))
        result["u_lo"] = 2.0 * min(c["x0"] for c in items) / denom - 1.0
        result["u_hi"] = (2.0 * max(c["x1"] - 1 for c in items)
                          / denom - 1.0)
        mean_ys = [c["mean_y"] for c in items]
        result["coverage_v"] = (max(mean_ys) - min(mean_ys)) / float(ha)
    if len(wide) < 2:
        result["abstain"] = ("coverage", "n_low")
    elif result["U_body"] < 0.38:
        result["abstain"] = ("coverage", "u_body_low")
    elif (result["dense_band_count"] >= 4
            and result["dense_band_frac"] >= 0.30):
        result["abstain"] = ("coverage", "dense_bands")
    elif result["u_lo"] > -0.30 or result["u_hi"] < 0.30:
        result["abstain"] = ("coverage", "span_asymmetric")
    return result


def _poly_basis(x: np.ndarray, b: Any, q: int, a: int,
                ha: int) -> np.ndarray:
    """Zero-mean quadratic Pass-1 basis ``Phi`` (N x n_terms).

    ``u = 2x / (A - 1) - 1``, ``v = 2b / (Ha - 1) - 1`` (``b``
    the fragment row offset, scalar or per-point array),
    ``u2 = u^2 - 1/3``.  Columns are ``[u, u2]``, plus
    ``[u*v, u2*v]`` when ``q >= 1``, plus ``[u*v^2, u2*v^2]``
    when ``q == 2``.
    """
    x = np.asarray(x, dtype=np.float64).ravel()
    u = 2.0 * x / float(max(1, a - 1)) - 1.0
    v = (2.0 * np.asarray(b, dtype=np.float64)
         / float(max(1, ha - 1)) - 1.0)
    u2 = u ** 2 - 1.0 / 3.0
    cols = [u, u2]
    if q >= 1:
        cols += [u * v, u2 * v]
    if q >= 2:
        cols += [u * v ** 2, u2 * v ** 2]
    return np.column_stack(cols)


def _poly_pass1(wide: list, g: float, a: int,
                ha: int) -> Optional[dict]:
    """Quadratic Pass-1 linking predictor (wide fragments only).

    Fits ``dy_1(u, v)`` (see ``_poly_basis``) by Huber IRLS
    (1 unweighted + 5 Huber rounds, ``delta = 0.15 * g``, linear
    ``W = diag(w)``, per-fragment mean elimination of the row
    offset ``b_i``).  ``q = 2`` if ``n_wide >= 6`` and the
    initial offset spread ``v_spread >= 0.35``, ``q = 1`` if
    ``n_wide >= 4`` and ``v_spread >= 0.20``, else ``q = 0``.
    Diagonal ridge is ``1e-6`` on ``[u, u2]``, ``1e-3 * s_p``
    on the ``v``-coupled terms and ``5e-3 * s_p`` on the
    ``v^2`` terms, ``s_p = max(1, sum(w) / n_terms)``.

    Unlike the elastic grid (``D_xx = 0`` forces zero curvature
    in unmeasured cells, so a ``short_price`` page with no wide
    fragments on the right half extrapolates the left slope
    linearly and shoots off), the quadratic carries measured
    left-column curvature smoothly across the empty right gap.
    Returns ``{"coeffs", "b", "q"}`` (``b`` per wide fragment)
    or ``None`` on a singular / non-finite solve.
    """
    if not wide:
        return None
    xs_parts, ys_parts, group_parts = [], [], []
    for gi, frag in enumerate(wide):
        xs_parts.append(np.asarray(frag["xs"], dtype=np.float64))
        ys_parts.append(np.asarray(frag["ys"], dtype=np.float64))
        group_parts.append(
            np.full(len(frag["xs"]), gi, dtype=np.int64)
        )
    x = np.concatenate(xs_parts)
    y = np.concatenate(ys_parts)
    group_id = np.concatenate(group_parts)
    if x.size == 0:
        return None
    n_wide = len(wide)
    group_idx = [np.nonzero(group_id == gi)[0]
                 for gi in range(n_wide)]
    if any(idx.size == 0 for idx in group_idx):
        return None
    b = np.array([float(np.mean(y[idx])) for idx in group_idx],
                 dtype=np.float64)
    v_spread = float(b.max() - b.min()) / float(ha) if ha else 0.0
    if n_wide >= 6 and v_spread >= 0.35:
        q = 2
    elif n_wide >= 4 and v_spread >= 0.20:
        q = 1
    else:
        q = 0
    n_terms = 2 + 2 * q
    w = np.ones(x.shape[0], dtype=np.float64)
    delta = 0.15 * float(g)
    coeffs = np.zeros(n_terms, dtype=np.float64)
    for _round in range(6):  # 1 unweighted + 5 Huber rounds
        phi = _poly_basis(x, b[group_id], q, a, ha)
        phi_dm = phi.copy()
        y_dm = y.copy()
        for idx in group_idx:
            w_idx = w[idx]
            w_sum = float(w_idx.sum())
            if w_sum <= 0:
                return None
            phi_dm[idx] -= (w_idx @ phi[idx]) / w_sum
            y_dm[idx] -= float(w_idx @ y[idx]) / w_sum
        s_p = max(1.0, float(w.sum()) / n_terms)
        ridge = np.full(n_terms, 1e-6, dtype=np.float64)
        if q >= 1:
            ridge[2:4] = 1e-3 * s_p
        if q >= 2:
            ridge[4:6] = 5e-3 * s_p
        lhs = phi_dm.T @ (w[:, None] * phi_dm) + np.diag(ridge)
        rhs = phi_dm.T @ (w * y_dm)
        try:
            coeffs = np.linalg.solve(lhs, rhs)
        except np.linalg.LinAlgError:
            return None
        if not np.all(np.isfinite(coeffs)):
            return None
        fitted = phi @ coeffs
        for gi, idx in enumerate(group_idx):
            w_idx = w[idx]
            b[gi] = float(w_idx @ (y[idx] - fitted[idx])
                          / w_idx.sum())
        phi_next = _poly_basis(x, b[group_id], q, a, ha)
        resid = y - (b[group_id] + phi_next @ coeffs)
        abs_r = np.abs(resid)
        w = np.where(abs_r <= delta, 1.0,
                     delta / np.maximum(abs_r, 1e-12))
    if not np.all(np.isfinite(b)):
        return None
    return {"coeffs": coeffs, "b": b, "q": q}


def _poly_offsets(frags: list, poly: dict, a: int,
                  ha: int) -> np.ndarray:
    """Row offset ``b_i`` of each fragment under ``dy_1``.

    Two fixed-point steps: ``b0 = median(y - dy_1(x, mean_y))``,
    then ``median(y - dy_1(x, b0))``.
    """
    offsets = np.zeros(len(frags), dtype=np.float64)
    for i, frag in enumerate(frags):
        xs, ys = frag["xs"], frag["ys"]
        dy = _poly_basis(xs, frag["mean_y"], poly["q"], a, ha) \
            @ poly["coeffs"]
        b0 = float(np.median(ys - dy))
        dy = _poly_basis(xs, b0, poly["q"], a, ha) @ poly["coeffs"]
        offsets[i] = float(np.median(ys - dy))
    return offsets


def _frag_offsets(frags: list, grid: np.ndarray, a: int,
                  ha: int) -> np.ndarray:
    """Row offset ``b_i`` of each fragment under grid ``G``.

    Two fixed-point steps: ``b = median(y - dy_G(x, mean_y))``,
    then ``median(y - dy_G(x, b))``.
    """
    offsets = np.zeros(len(frags), dtype=np.float64)
    for i, frag in enumerate(frags):
        xs, ys = frag["xs"], frag["ys"]
        dy = _eval_node_grid(grid, xs, np.full(xs.shape,
                                               frag["mean_y"]), a, ha)
        b = float(np.median(ys - dy))
        dy = _eval_node_grid(grid, xs, np.full(xs.shape, b), a, ha)
        offsets[i] = float(np.median(ys - dy))
    return offsets


def _candidate_pairs(frags: list, offsets: np.ndarray, a: int,
                     pitch: float) -> list:
    """Left-neighbor candidate pairs under the current offsets.

    For each fragment ``j`` (wide indexed before anchors), the
    closest fragment ``i`` entirely to its left with horizontal
    gap ``<= 0.55A`` and ``|b_i - b_j| <= 0.50P``; closest means
    smallest ``|b_i - b_j|``, tie-break largest ``x1_i``, then
    lowest index.
    """
    pairs = []
    for j, frag_j in enumerate(frags):
        best = None
        best_key = None
        for i, frag_i in enumerate(frags):
            if frag_i["x1"] > frag_j["x0"]:
                continue
            gap = frag_j["x0"] - frag_i["x1"]
            if gap > 0.55 * a:
                continue
            diff = abs(float(offsets[i]) - float(offsets[j]))
            if diff > 0.50 * pitch:
                continue
            key = (diff, -frag_i["x1"], i)
            if best_key is None or key < best_key:
                best_key = key
                best = {"i": i, "j": j, "diff": diff,
                        "gap": float(gap)}
        if best is not None:
            pairs.append(best)
    return pairs


def _link_groups(frags: list, pairs: list, pitch: float,
                 n_wide: int) -> tuple:
    """Merge candidate pairs into row groups (union-find).

    Pairs merge in increasing ``|b_i - b_j|`` (ties by ``j``'s
    ``(y0, x0)``) iff ``|b_i - b_j| <= 0.35P`` and the two
    groups have no x-overlap between any of their fragments.
    Anchor-only groups are dropped.  Returns ``(groups,
    merged_pairs)`` with groups as fragment-index lists and
    merged pairs restricted to kept groups.
    """
    parent = list(range(len(frags)))

    def find(v: int) -> int:
        while parent[v] != v:
            parent[v] = parent[parent[v]]
            v = parent[v]
        return v

    members = {i: [i] for i in range(len(frags))}

    def x_overlap(group_a: list, group_b: list) -> bool:
        for ia in group_a:
            for ib in group_b:
                if (frags[ia]["x0"] < frags[ib]["x1"]
                        and frags[ib]["x0"] < frags[ia]["x1"]):
                    return True
        return False

    ordered = sorted(
        pairs,
        key=lambda p: (p["diff"], frags[p["j"]]["y0"],
                       frags[p["j"]]["x0"], p["j"], p["i"]),
    )
    merged_pairs = []
    for pair in ordered:
        if pair["diff"] > 0.35 * pitch:
            continue
        root_i, root_j = find(pair["i"]), find(pair["j"])
        if root_i == root_j:
            continue
        if x_overlap(members[root_i], members[root_j]):
            continue
        parent[root_j] = root_i
        members[root_i] = members[root_i] + members[root_j]
        del members[root_j]
        merged_pairs.append(pair)
    groups = []
    kept_roots = set()
    for root, group in members.items():
        if any(idx < n_wide for idx in group):
            groups.append(sorted(group))
            kept_roots.add(root)
    groups.sort(key=lambda grp: (min(frags[i]["y0"] for i in grp),
                                 min(frags[i]["x0"] for i in grp)))
    merged_pairs = [
        p for p in merged_pairs if find(p["i"]) in kept_roots
    ]
    return groups, merged_pairs


def _groups_from_pairs(frags: list, pairs: list,
                       n_wide: int) -> tuple:
    """Row groups from a fixed pair subset (held-out folds).

    All wide fragments plus the pairs' endpoints, merged with
    the same no-x-overlap rule; anchor-only groups dropped.
    Returns ``(subset_frags, groups)`` with group indices into
    ``subset_frags``.
    """
    involved = set(range(n_wide))
    for pair in pairs:
        involved.add(pair["i"])
        involved.add(pair["j"])
    involved = sorted(involved)
    remap = {old: new for new, old in enumerate(involved)}
    subset = [frags[i] for i in involved]
    subset_pairs = [
        {"i": remap[p["i"]], "j": remap[p["j"]],
         "diff": p["diff"], "gap": p["gap"]}
        for p in pairs
    ]
    # diffs are already validated by Pass 3; merge unconditionally
    # on diff by passing an infinite pitch.
    groups, _ = _link_groups(subset, subset_pairs, float("inf"),
                             n_wide)
    return subset, groups


def _estimate_pitch(wide: list, b_wide: np.ndarray,
                    g: float) -> float:
    """Row pitch ``P`` from x-overlapping wide fragments.

    Median nearest ``|b_k - b_i| > 0.6g`` among fragments with
    x-overlap at least ``0.5 * min(w_i, w_k)``; fallback
    ``2.0 * g`` with fewer than 4 neighbors.
    """
    nearest = []
    for i, frag_i in enumerate(wide):
        best = None
        for k, frag_k in enumerate(wide):
            if k == i:
                continue
            overlap = (min(frag_i["x1"], frag_k["x1"])
                       - max(frag_i["x0"], frag_k["x0"]))
            if overlap < 0.5 * min(frag_i["w"], frag_k["w"]):
                continue
            dist = abs(float(b_wide[k]) - float(b_wide[i]))
            if dist <= 0.6 * g:
                continue
            if best is None or dist < best:
                best = dist
        if best is not None:
            nearest.append(best)
    if len(nearest) < 4:
        return 2.0 * g
    return float(np.median(nearest))


def _extrap_jump(groups: list, frags: list, pitch: float,
                 a: int) -> float:
    """Largest signed step change between like neighbouring rows.

    For each kept group with two or
    more fragments, the signed end-to-end raw step
    ``(mean_y(rightmost) - mean_y(leftmost)) / pitch``; each
    row compares with the first row below it of like layout
    (leftmost and rightmost fragment centres within
    ``_EXTRAP_LIKE_TOL_A * a``) at most
    ``_EXTRAP_JUMP_SPAN_P`` pitches away, unlike rows in
    between skipped.  Returns the largest absolute change,
    or ``0.0`` when no like pair exists.
    """
    rows = []
    for grp in groups:
        if len(grp) < 2:
            continue
        lo = frags[min(grp, key=lambda k: frags[k]["x0"])]
        hi = frags[max(grp, key=lambda k: frags[k]["x1"])]
        y_lo, y_hi = float(lo["mean_y"]), float(hi["mean_y"])
        rows.append((y_lo, 0.5 * (lo["x0"] + lo["x1"]),
                     0.5 * (hi["x0"] + hi["x1"]),
                     (y_hi - y_lo) / pitch))
    rows.sort()
    tol, span = _EXTRAP_LIKE_TOL_A * a, _EXTRAP_JUMP_SPAN_P * pitch
    worst = 0.0
    for i, (y0, l0, r0, s0) in enumerate(rows):
        for y1, l1, r1, s1 in rows[i + 1:]:
            if y1 - y0 > span:
                break
            if abs(l1 - l0) <= tol and abs(r1 - r0) <= tol:
                worst = max(worst, abs(s1 - s0))
                break
    return worst


def _elastic_link_fit(wide: list, anchors: list, g: float, a: int,
                      ha: int, *, frozen_pitch: Optional[float] = None,
                      skip_coverage: bool = False,
                      check: Optional[Callable] = None) -> dict:
    """Pass 1/2/3 linking, gap gate, held-out and extrap checks.

    Pass 1 fits the quadratic ``_poly_pass1`` predictor on wide
    fragments only (uncontaminated: it never saw merged pairs,
    and its curvature extrapolates across empty ``short_price``
    right halves where the elastic grid cannot) and runs the
    unmerged link check; Pass 2/3 progressively link
    cross-column pairs from ``offsets1`` and refit the elastic
    grid with a shared offset per kept row; then the max
    bridged-gap gate (before-measurement only: skipped when
    ``skip_coverage``) and the 2-fold even/odd held-out pair
    check run on Pass 3's linked pairs.  The extrapolation
    guard statistics (median end-to-end raw row step / pitch
    over kept groups with two or more fragments, and the
    largest signed step change between neighbouring rows of
    like layout, ``_extrap_jump``) are recorded right after
    Pass 3, before the gap gate, and fire last, after the
    held-out check, only in the before-measurement
    (``not skip_coverage``): ``(links, extrap_step)`` when at
    least ``_EXTRAP_MIN_ROWS`` rows were measured and the
    unrounded median step strictly exceeds
    ``_EXTRAP_STEP_MAX_P``, then ``(links, extrap_jump)``
    when the unrounded jump strictly exceeds
    ``_EXTRAP_JUMP_MAX_P``.  Returns a dict with
    ``abstain`` as ``(stage, check)`` or ``None`` plus pitch,
    kept groups, diagnostics fields and the final fit.
    """
    frags = list(wide) + list(anchors)
    n_wide = len(wide)
    out = {
        "abstain": None, "pitch": 0.0, "candidate_pairs": 0,
        "linked_pairs": 0, "linked_pair_list": [],
        "p1_tight_ratio": 1.0, "tight_pairs": 0,
        "tight_pair_ratio": 1.0, "median_pair_diff_p": 0.0,
        "extrap_step_p": 0.0, "extrap_rows": 0,
        "extrap_jump_p": 0.0,
        "median_bridged_gap_frac": 0.0,
        "offsets1": None, "G3": None, "fit": None, "groups": [],
        "fitted_frags": [], "frags": frags,
    }
    poly1 = _poly_pass1(wide, g, a, ha)
    if poly1 is None:
        out["abstain"] = ("fit", "singular")
        return out
    if check is not None:
        check()
    pitch = (float(frozen_pitch) if frozen_pitch is not None
             else _estimate_pitch(wide, poly1["b"], g))
    out["pitch"] = pitch

    # Pass-1 unmerged link check (uncontaminated).
    offsets1 = _poly_offsets(frags, poly1, a, ha)
    out["offsets1"] = offsets1
    pairs1 = _candidate_pairs(frags, offsets1, a, pitch)
    out["candidate_pairs"] = len(pairs1)
    if len(pairs1) >= 4:
        diffs = np.array([p["diff"] for p in pairs1])
        out["p1_tight_ratio"] = float(np.mean(diffs <= 0.30 * pitch))
        out["median_pair_diff_p"] = float(np.median(diffs) / pitch)
        if out["p1_tight_ratio"] < 0.70:
            out["abstain"] = ("links", "p1_tight_ratio")
            return out
        if out["median_pair_diff_p"] > 0.25:
            out["abstain"] = ("links", "p1_median_diff")
            return out

    # Progressive linking: Pass 2 from offsets1, Pass 3 under G_2.
    grid = None
    offsets = offsets1
    fit = None
    groups: list = [[i] for i in range(n_wide)]
    merged_pairs: list = []
    for _pass in (2, 3):
        pairs = _candidate_pairs(frags, offsets, a, pitch)
        groups, merged_pairs = _link_groups(frags, pairs, pitch,
                                            n_wide)
        fitted_idx = sorted({i for grp in groups for i in grp})
        remap = {old: new for new, old in enumerate(fitted_idx)}
        fitted_frags = [frags[i] for i in fitted_idx]
        fit_groups = [[remap[i] for i in grp] for grp in groups]
        fit = _elastic_fit(fitted_frags, fit_groups, g, a, ha)
        if fit is None:
            out["abstain"] = ("fit", "singular")
            return out
        grid = fit["G"]
        offsets = _frag_offsets(frags, grid, a, ha)
        if check is not None:
            check()
    out["G3"] = grid
    out["fit"] = fit
    out["groups"] = groups
    out["fitted_frags"] = [frags[i] for grp in groups for i in grp]
    out["linked_pair_list"] = merged_pairs
    out["linked_pairs"] = len(merged_pairs)
    # Extrapolation guard statistic: one
    # end-to-end raw step per kept group with two or more
    # fragments, leftmost (by x0) to rightmost (by x1),
    # measured mean_y over pitch.  Recorded here, before the
    # gap gate, so it is present whenever Pass 3 completed --
    # including under skip_coverage and when a later check
    # abstains; the guard itself fires last, below.
    steps = []
    for grp in groups:
        if len(grp) < 2:
            continue
        left = min(grp, key=lambda k: frags[k]["x0"])
        right = max(grp, key=lambda k: frags[k]["x1"])
        steps.append(abs(float(frags[right]["mean_y"])
                         - float(frags[left]["mean_y"])) / pitch)
    out["extrap_rows"] = len(steps)
    out["extrap_step_p"] = float(np.median(steps)) if steps else 0.0
    out["extrap_jump_p"] = _extrap_jump(groups, frags, pitch, a)

    # Max bridged-gap gate (before-measurement only).
    if len(merged_pairs) >= 3:
        med_gap = float(np.median([p["gap"] for p in merged_pairs]))
        out["median_bridged_gap_frac"] = med_gap / float(a)
        if not skip_coverage and (
                med_gap > 0.42 * a or (pitch < 1.55 * g
                                       and med_gap > 16.0 * g)):
            out["abstain"] = ("coverage", "gap_too_wide")
            return out

    # 2-fold even/odd held-out pair check.
    if len(merged_pairs) >= 4:
        ordered = sorted(
            merged_pairs,
            key=lambda p: (0.5 * (offsets[p["i"]] + offsets[p["j"]]),
                           p["j"], p["i"]),
        )
        ho_diffs = []
        for fold in (0, 1):
            train = ordered[fold::2]
            held = ordered[1 - fold::2]
            subset, fold_groups = _groups_from_pairs(
                frags, train, n_wide
            )
            fold_fit = _elastic_fit(subset, fold_groups, g, a, ha)
            if fold_fit is None:
                out["abstain"] = ("fit", "singular")
                return out
            fold_offsets = _frag_offsets(frags, fold_fit["G"], a, ha)
            for pair in held:
                ho_diffs.append(
                    abs(float(fold_offsets[pair["i"]])
                        - float(fold_offsets[pair["j"]])) / pitch
                )
        ho = np.asarray(ho_diffs, dtype=np.float64)
        out["tight_pairs"] = int(np.sum(ho <= 0.22))
        out["tight_pair_ratio"] = float(
            out["tight_pairs"] / len(ho)
        ) if len(ho) else 1.0
        out["median_pair_diff_p"] = float(np.median(ho)) if len(ho) \
            else 0.0
        if out["tight_pair_ratio"] < 0.80:
            out["abstain"] = ("links", "heldout_tight_ratio")
            return out
        if out["median_pair_diff_p"] > 0.16:
            out["abstain"] = ("links", "heldout_median_diff")
            return out
    # Extrapolation guard fires last, after
    # the held-out check, so every page that already abstained
    # keeps its exact earlier reason.  Before-measurement
    # only: the after-measurement (skip_coverage=True) never
    # fires it, and force never overrides it.  Unrounded
    # value, strictly greater than half a pitch.
    if (not skip_coverage and out["extrap_rows"] >= _EXTRAP_MIN_ROWS
            and out["extrap_step_p"] > _EXTRAP_STEP_MAX_P):
        out["abstain"] = ("links", "extrap_step")
    # Second condition fires after the
    # median guard, so pages it refuses keep ``extrap_step``;
    # same before-measurement-only, force-never-overrides,
    # unrounded strictly-greater rules.
    if (not skip_coverage and out["abstain"] is None
            and out["extrap_jump_p"] > _EXTRAP_JUMP_MAX_P):
        out["abstain"] = ("links", "extrap_jump")
    return out


def _elastic_metrics(grid: np.ndarray, b_rows: np.ndarray,
                     row_count: int, u_lo: float, u_hi: float,
                     a: int, ha: int, s: float,
                     full_h: int) -> dict:
    """7 metric keys from ``G_3`` over the frozen x-span.

    For each fitted row at ``b_r``, ``dy`` is evaluated at 24
    evenly spaced x across ``[u_lo, u_hi]`` (normalized [-1, 1]);
    ``D_r`` is the max deviation from its mean, ``C_r`` from its
    linear fit, ``S_r`` the linear slope in degrees.
    """
    x_eval = (np.linspace(u_lo, u_hi, 24) + 1.0) / 2.0 * (a - 1)
    d_vals, c_vals, s_vals = [], [], []
    for b_r in b_rows:
        dy = _eval_node_grid(grid, x_eval,
                             np.full(x_eval.shape, float(b_r)), a, ha)
        d_vals.append(float(np.max(np.abs(dy - np.mean(dy)))))
        slope, intercept = np.polyfit(x_eval, dy, 1)
        c_vals.append(float(np.max(
            np.abs(dy - (slope * x_eval + intercept))
        )))
        s_vals.append(float(math.degrees(math.atan(float(slope)))))
    dev_med = float(np.median(d_vals)) if d_vals else 0.0
    dev_px = dev_med / s
    return {
        "text_line_count": int(row_count),
        "baseline_max_dev_px": float(dev_px),
        "baseline_curl_px": float(np.median(c_vals) / s)
        if c_vals else 0.0,
        "baseline_skew_deg": float(np.median(s_vals))
        if s_vals else 0.0,
        "twist_score": round(
            min(1.0, dev_px / max(1.0, 0.025 * full_h)), 4
        ),
        "dev_p50_pkw": float(dev_med * 1000.0 / a),
        "dev_p90_pkw": float(np.percentile(d_vals, 90) * 1000.0 / a)
        if d_vals else 0.0,
    }


def _measure_elastic(gray_a: np.ndarray, a: int, ha: int, s: float,
                     full_h: int, *, min_rows: int = 3,
                     frozen: Optional[dict] = None,
                     skip_coverage: bool = False,
                     check: Optional[Callable] = None) -> dict:
    """One elastic measurement pass (Steps 1-6, never warps).

    With ``frozen`` (the after-measurement), ``t, kx, g, ds, P``
    and the metric x-span ``[u_lo, u_hi]`` are reused and the
    Step 3 coverage/span gates are skipped, so the trial warp
    is judged by the same ruler as the before page.
    """
    out = {
        "abstain": None, "metrics": _zero_metrics(), "G": None,
        "t": 0.0, "P": 0.0, "sharpness": float(
            cv2.Laplacian(gray_a, cv2.CV_64F).var()
        ),
        "frozen": None, "diag": {},
    }
    ink_res = _illumination_ink(
        gray_a, threshold=frozen["t"] if frozen else None
    )
    out["t"] = ink_res["t"]
    out["P"] = ink_res["P"]
    if check is not None:
        check()
    if ink_res["abstain"] is not None:
        out["abstain"] = ink_res["abstain"]
        return out
    ink = ink_res["ink"]
    if frozen is not None:
        kx, g, ds = frozen["kx"], frozen["g"], frozen["ds"]
        comps = _extract_components(ink, kx, ds, check=check)
    else:
        # Pass 1 extraction, rule-free g, Pass 2 with frozen
        # (kx, ds) derived from g; g is re-estimated once.
        kx_1 = _odd(max(9.0, 0.02 * a))
        ds_1 = max(16, int(round(0.02 * a)))
        comps = _extract_components(ink, kx_1, ds_1, check=check)
        g = _estimate_g(comps, a)
        if g is None:
            out["abstain"] = ("fragments", "no_wide")
            return out
        kx = _odd(int(np.clip(1.3 * g, 9, 61)))
        ds = max(16, int(round(min(0.02 * a, 1.8 * g))))
        comps = _extract_components(ink, kx, ds, check=check)
        g = _estimate_g(comps, a)
        if g is None:
            out["abstain"] = ("fragments", "no_wide")
            return out
    if check is not None:
        check()
    wide, anchors = _survival_filter(comps, g, ds, a)
    coverage = _elastic_coverage(wide, anchors, g, a, ha)
    diag = {
        "n_wide": len(wide),
        "n_anchors": len(anchors),
        "coverage_u": round(float(coverage["U_body"]), 4),
        "coverage_v": round(float(coverage["coverage_v"]), 4),
        "coverage_bands": int(coverage["n_bands"]),
        "dense_band_count": int(coverage["dense_band_count"]),
        "dense_band_frac": round(
            float(coverage["dense_band_frac"]), 4
        ),
        "row_count": 0,
    }
    out["diag"] = diag
    if skip_coverage:
        if len(wide) == 0:
            out["abstain"] = ("coverage", "n_low")
            return out
    elif coverage["abstain"] is not None:
        out["abstain"] = coverage["abstain"]
        return out

    link = _elastic_link_fit(
        wide, anchors, g, a, ha,
        frozen_pitch=frozen["pitch"] if frozen else None,
        skip_coverage=skip_coverage,
        check=check,
    )
    diag.update({
        "pitch_px": float(link["pitch"]),
        "candidate_pairs": int(link["candidate_pairs"]),
        "linked_pairs": int(link["linked_pairs"]),
        "p1_tight_ratio": float(link["p1_tight_ratio"]),
        "tight_pairs": int(link["tight_pairs"]),
        "tight_pair_ratio": float(link["tight_pair_ratio"]),
        "median_pair_diff_p": float(link["median_pair_diff_p"]),
        "extrap_step_p": round(float(link["extrap_step_p"]), 4),
        "extrap_rows": int(link["extrap_rows"]),
        "extrap_jump_p": round(float(link["extrap_jump_p"]), 4),
        "median_bridged_gap_frac": round(
            float(link["median_bridged_gap_frac"]), 4
        ),
    })
    if link["abstain"] is not None:
        out["abstain"] = link["abstain"]
        return out
    fit = link["fit"]
    grid = link["G3"]
    out["G"] = grid
    # Row count: cluster fitted row offsets with gap > 0.6g.
    b_sorted = np.sort(fit["b"])
    row_count = 1 + int(np.sum(np.diff(b_sorted) > 0.6 * g)) \
        if b_sorted.size else 0
    diag["row_count"] = int(row_count)
    diag["residual_rms_g"] = float(fit["rms"] / g) if g else 0.0
    if frozen is not None:
        u_lo, u_hi = frozen["u_lo"], frozen["u_hi"]
    else:
        fitted_xs = np.concatenate(
            [c["xs"] for c in link["fitted_frags"]]
        ) if link["fitted_frags"] else np.array([0.0, a - 1.0])
        denom = float(max(1, a - 1))
        u_lo = float(2.0 * fitted_xs.min() / denom - 1.0)
        u_hi = float(2.0 * fitted_xs.max() / denom - 1.0)
    out["metrics"] = _elastic_metrics(
        grid, fit["b"], row_count, u_lo, u_hi, a, ha, s, full_h
    )
    out["frozen"] = {
        "t": ink_res["t"], "kx": kx, "g": g, "ds": ds,
        "pitch": link["pitch"], "u_lo": u_lo, "u_hi": u_hi,
    }
    if row_count < min_rows:
        out["abstain"] = ("rows", "rows_low")
        return out
    if fit["rms"] > 0.35 * g:
        out["abstain"] = ("residual", "rms_high")
        return out
    return out


def dewarp_elastic(rgb: Any, mode: str, *, check=None,
                        rung: str = "R1",
                        want_field: bool = False) -> tuple:
    """Elastic mesh dewarp engine.

    ``diagnostics.engine == "elastic_mesh"``.  Abstentions and
    rejections return the exact input object; there is no fallback
    to another engine on any abstention.  The extrapolation guard
    (``links`` / ``extrap_step`` and ``links`` / ``extrap_jump``)
    is a safety abstention: ``force`` never overrides it.
    """
    if mode not in _MODES:
        raise ValueError("mode must be 'off', 'auto' or 'force'")
    if rung not in _RUNGS:
        raise ValueError("rung must be 'R1', 'R2' or 'R3'")
    arr = np.asarray(rgb)
    if arr.ndim not in (2, 3) or arr.size == 0:
        raise ValueError("rgb must be a 2D gray or 3D RGB/RGBA array")
    full_h, full_w = int(arr.shape[0]), int(arr.shape[1])
    a = min(full_w, _ANALYZE_MAX_W)
    s = a / float(full_w) if full_w else 1.0
    ha = max(2, int(round(full_h * s))) if full_h else 2
    shift_cap_pkw = min(0.12 * a, 0.15 * ha) * 1000.0 / a if a else 0.0
    diagnostics = _diagnostics(shift_cap_pkw, engine="elastic_mesh")

    if full_w < _MIN_SIZE or full_h < _MIN_SIZE:
        if mode == "off":
            return rgb, _info("off", "disabled", "", _zero_metrics(),
                              None, diagnostics)
        diagnostics["failed_stage"] = "size"
        diagnostics["failed_check"] = "size_min"
        return rgb, _info("off", "insufficient_text_lines", "size",
                          _zero_metrics(), None, diagnostics)

    gray = _to_gray(arr)
    if a < full_w:
        gray_a = cv2.resize(gray, (a, ha), interpolation=cv2.INTER_AREA)
    else:
        gray_a = gray

    before_res = _measure_elastic(
        gray_a, a, ha, s, full_h, min_rows=_MIN_LINES[mode],
        check=check,
    )
    diagnostics.update(before_res["diag"])
    if check is not None:
        check()
    before = before_res["metrics"]
    if mode == "off":
        return rgb, _info("off", "disabled", "", before, None,
                          diagnostics)
    if before_res["abstain"] is not None:
        stage, subcheck = before_res["abstain"]
        diagnostics["failed_stage"] = stage
        diagnostics["failed_check"] = subcheck
        return rgb, _info("off", "insufficient_text_lines", stage,
                          before, None, diagnostics)

    if mode == "auto":
        t_dev, t_skew = _RUNGS[rung]
        if not (before["dev_p50_pkw"] >= t_dev
                or abs(before["baseline_skew_deg"]) >= t_skew):
            diagnostics["failed_stage"] = "threshold"
            diagnostics["failed_check"] = "below_rung"
            return rgb, _info("off", "below_threshold", "threshold",
                              before, None, diagnostics)

    grid = before_res["G"]
    guard = _catastrophe_check(grid, a, ha)
    diagnostics["max_abs_dy_pkw"] = float(guard["max_abs_dy_pkw"])
    diagnostics["shift_cap_pkw"] = float(guard["shift_cap_pkw"])
    diagnostics["min_jacobian"] = float(guard["min_jacobian"])
    diagnostics["max_jacobian"] = float(guard["max_jacobian"])
    if check is not None:
        check()
    if guard["failed"] is not None:
        diagnostics["failed_stage"] = "geometry"
        diagnostics["failed_check"] = guard["failed"]
        return rgb, _info("off", "rejected_keep_better", "geometry",
                          before, None, diagnostics)

    # Non-recursive trial at analysis scale with frozen
    # (t, kx, g, ds, P, u_lo, u_hi); never trial-warps again.
    trial_gray_a = _render_banded(gray_a, grid, check=check)
    after_res = _measure_elastic(
        trial_gray_a, a, ha, s, full_h, min_rows=0,
        frozen=before_res["frozen"], skip_coverage=True,
        check=check,
    )
    if check is not None:
        check()
    if after_res["abstain"] is not None:
        stage, subcheck = after_res["abstain"]
        diagnostics["failed_stage"] = "after_abstain"
        diagnostics["failed_check"] = "after_" + subcheck
        return rgb, _info("off", "rejected_keep_better",
                          "after_" + stage, before, None, diagnostics)
    after = after_res["metrics"]
    failed = _keep_better_failure(
        before, after, mode,
        before_res["sharpness"], after_res["sharpness"],
        before_res["P"], after_res["P"],
    )
    if failed is not None:
        diagnostics["failed_stage"] = "keep_better"
        diagnostics["failed_check"] = failed
        return rgb, _info("off", "rejected_keep_better", failed,
                          before, after, diagnostics)

    grid_native = np.asarray(grid, dtype=np.float64) / s
    out = _render_banded(np.ascontiguousarray(arr), grid_native,
                         check=check)
    info = _info("elastic", "applied", "", before, after,
                 diagnostics)
    if want_field:
        def field(x: Any, y: Any, _grid=grid_native,
                  _w=full_w, _h=full_h) -> Any:
            return _eval_node_grid(_grid, x, y, _w, _h)

        info["field"] = field
    return out, info


