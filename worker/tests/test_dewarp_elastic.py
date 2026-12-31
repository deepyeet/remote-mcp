"""Elastic dewarp engine tests.

Synthetic fixtures only: glyph-segment text rows on a paper-white
page, optionally bowed (parabolic vertical displacement), skewed,
two-column, dense two-column with full-width headers, or confined
to an asymmetric half-span.
"""

from __future__ import annotations

import hashlib
import json
import platform
import sys
from pathlib import Path

import cv2
import numpy as np
import pytest

REPO = Path(__file__).resolve().parents[2]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from worker.engines import dewarp_elastic as dr  # noqa: E402
from worker.engines.dewarp_elastic import dewarp_elastic  # noqa: E402

DIAGNOSTIC_KEYS = {
    "engine", "failed_stage", "failed_check", "n_wide", "n_anchors",
    "coverage_u", "coverage_v", "coverage_bands",
    "dense_band_count", "dense_band_frac",
    "median_bridged_gap_frac",
    "row_count", "pitch_px", "candidate_pairs", "linked_pairs",
    "p1_tight_ratio", "tight_pairs", "tight_pair_ratio",
    "median_pair_diff_p", "extrap_step_p", "extrap_rows",
    "extrap_jump_p",
    "residual_rms_g", "max_abs_dy_pkw",
    "shift_cap_pkw", "min_jacobian", "max_jacobian",
}
METRIC_KEYS = {
    "text_line_count", "baseline_max_dev_px", "baseline_curl_px",
    "baseline_skew_deg", "twist_score", "dev_p50_pkw", "dev_p90_pkw",
}


def make_page(width=800, height=1120, bow=0.0, cols=((0.08, 0.92),),
              headers=0, skew=0.0, rows_n=None, stamp=False):
    """Glyph-segment rows; ``bow`` is edge displacement in px."""
    img = np.full((height, width, 3), (250, 250, 246), np.uint8)
    glyph = max(8, int(round(0.018 * width)))
    pitch = int(round(2.4 * glyph))
    seg_w = max(8, int(round(0.022 * width)))
    gap = max(4, int(round(0.010 * width)))
    y = int(0.08 * height)
    row = 0
    while y < 0.92 * height and (rows_n is None or row < rows_n):
        spans = ((0.08, 0.93),) if row < headers else cols
        for lo, hi in spans:
            x = int(lo * width)
            while x + seg_w <= int(hi * width):
                u = 2.0 * (x + seg_w / 2.0) / width - 1.0
                yy = int(round(y + bow * u * u
                               + skew * (x / width - 0.5)))
                cv2.rectangle(img, (x, yy), (x + seg_w, yy + glyph),
                              (30, 30, 30), -1)
                x += seg_w + gap
        row += 1
        y += pitch
    if stamp:
        cv2.circle(img, (int(0.78 * width), int(0.82 * height)),
                   int(0.07 * width), (200, 30, 30), max(4, width // 100))
    return img


def bowed(width=800, height=1120, **kw):
    return make_page(width, height, bow=0.018 * width, **kw)


# Row-span fixtures for the B-R0-1 short-dense guard: each entry is
# one row band made of the given x-span intervals (fractions of
# width).  Full-width rows cover ~0.89 of the analysis width after
# the 4% ink border; dense rows are 20% + 13% columns with a 33%
# interior gap (``u_row`` ~0.33).
FULL_ROW = ((0.04, 0.96),)
DENSE_ROW = ((0.08, 0.28), (0.61, 0.74))
NORMAL_ROW = ((0.08, 0.92),)
CENTERED_ROW = ((0.35, 0.65),)


def make_rows_page(row_spans, width=1000, height=900, bow=18.0):
    """Glyph-segment page with an explicit span layout per row."""
    img = np.full((height, width, 3), (250, 250, 246), np.uint8)
    glyph, pitch, seg_w, gap = 18, 60, 22, 10
    y = 80
    for spans in row_spans:
        for lo, hi in spans:
            x = int(lo * width)
            while x + seg_w <= int(hi * width):
                u = 2.0 * (x + seg_w / 2.0) / width - 1.0
                yy = int(round(y + bow * u * u))
                cv2.rectangle(img, (x, yy), (x + seg_w, yy + glyph),
                              (30, 30, 30), -1)
                x += seg_w + gap
        y += pitch
    return img


def test_projection_witness_prefers_straight_rows():
    flat = dr._illumination_ink(dr._to_gray(make_page()))
    bent = dr._illumination_ink(dr._to_gray(bowed()))
    assert flat["P"] > bent["P"] > 0


# --- keep-better and catastrophe guards, independently ------------------

def _metrics(**over):
    base = {
        "text_line_count": 20, "baseline_max_dev_px": 10.0,
        "baseline_curl_px": 8.0, "baseline_skew_deg": 0.5,
        "twist_score": 0.4, "dev_p50_pkw": 10.0, "dev_p90_pkw": 12.0,
    }
    base.update(over)
    return base


def test_keep_better_each_check_fails_independently():
    before = _metrics()
    good_after = _metrics(dev_p50_pkw=5.0, dev_p90_pkw=6.0,
                          baseline_skew_deg=0.1)
    assert dr._keep_better_failure(
        before, good_after, "auto", 100.0, 90.0, 1.0, 1.0) is None
    cases = [
        # gain: ratio passes, absolute 1.0 pkw does not (auto).
        (_metrics(dev_p50_pkw=9.5, dev_p90_pkw=6.0,
                  baseline_skew_deg=0.1), 90.0, 1.0, "gain"),
        (_metrics(dev_p50_pkw=5.0, dev_p90_pkw=12.1,
                  baseline_skew_deg=0.1), 90.0, 1.0, "p90"),
        (_metrics(dev_p50_pkw=5.0, dev_p90_pkw=6.0,
                  baseline_skew_deg=-0.6), 90.0, 1.0, "skew"),
        (_metrics(dev_p50_pkw=5.0, dev_p90_pkw=6.0,
                  baseline_skew_deg=0.1, text_line_count=15),
         90.0, 1.0, "lines"),
        (good_after, 69.0, 1.0, "sharpness"),
        (good_after, 90.0, 0.979, "projection"),
    ]
    for after, sharp, proj, expected in cases:
        assert dr._keep_better_failure(
            before, after, "auto", 100.0, sharp, 1.0, proj
        ) == expected
    # Projection boundary: 0.98 factor, not 0.97 or 1.0.
    assert dr._keep_better_failure(
        before, good_after, "auto", 100.0, 90.0, 1.0, 0.981) is None
    # Force gain is looser (0.90 / 0.5 pkw) but still a gate.
    force_after = _metrics(dev_p50_pkw=8.8, dev_p90_pkw=6.0,
                           baseline_skew_deg=0.1)
    assert dr._keep_better_failure(
        before, force_after, "force", 100.0, 90.0, 1.0, 1.0) is None
    assert dr._keep_better_failure(
        before, force_after, "auto", 100.0, 90.0, 1.0, 1.0) == "gain"
    # Evaluation order: gain is reported before later failures.
    both_bad = _metrics(dev_p50_pkw=9.9, dev_p90_pkw=99.0)
    assert dr._keep_better_failure(
        before, both_bad, "auto", 100.0, 1.0, 1.0, 0.0) == "gain"


def test_catastrophe_each_subcheck_fails_independently():
    a = ha = 1000  # shift cap = min(120, 150) = 120 analysis px
    ok = dr._catastrophe_check(np.zeros((32, 32), np.float32), a, ha)
    assert ok["failed"] is None
    assert ok["min_jacobian"] == ok["max_jacobian"] == 1.0
    assert ok["shift_cap_pkw"] == pytest.approx(120.0)

    for bad in (np.nan, np.inf):
        grid = np.zeros((32, 32), np.float32)
        grid[10, 10] = bad
        res = dr._catastrophe_check(grid, a, ha)
        assert res["failed"] == "nonfinite"
        assert np.isfinite(res["max_abs_dy_pkw"])
        assert np.isfinite(res["min_jacobian"])

    res = dr._catastrophe_check(
        np.full((32, 32), 121.0, np.float32), a, ha)
    assert res["failed"] == "shift_cap"
    assert res["max_abs_dy_pkw"] == pytest.approx(121.0)
    assert res["min_jacobian"] == pytest.approx(1.0)

    # Ramp down 15 px/row for 8 rows: max |dy| = 120 (at cap, not
    # over), vertical Jacobian 1 - 15*31/999 = 0.535 < 0.70.
    grid = np.zeros((32, 32), np.float32)
    for r in range(32):
        grid[r, :] = -15.0 * min(r, 8)
    res = dr._catastrophe_check(grid, a, ha)
    assert res["failed"] == "jacobian_min"
    assert res["min_jacobian"] == pytest.approx(1 - 15 * 31 / 999)
    assert res["max_jacobian"] == pytest.approx(1.0)
    assert res["max_abs_dy_pkw"] == pytest.approx(120.0)

    grid = -grid
    res = dr._catastrophe_check(grid, a, ha)
    assert res["failed"] == "jacobian_max"
    assert res["max_jacobian"] == pytest.approx(1 + 15 * 31 / 999)
    assert res["min_jacobian"] == pytest.approx(1.0)


# --- node-aligned field / banded render parity ---------------------------

def test_node_weights_are_exact_at_nodes():
    dim = 800
    nodes = np.linspace(0, dim - 1, 32)
    weights = dr._node_weights(nodes, dim)
    assert np.max(np.abs(weights - np.eye(32))) < 1e-12
    grid = np.arange(32 * 32, dtype=np.float64).reshape(32, 32)
    xs, ys = np.meshgrid(nodes, nodes)
    assert np.max(np.abs(
        dr._eval_node_grid(grid, xs, ys, dim, dim) - grid)) < 1e-9


def test_banded_render_equals_one_shot():
    rng = np.random.default_rng(3)
    grid = cv2.GaussianBlur(
        rng.normal(0, 20, (32, 32)).astype(np.float32), (5, 5), 0)
    img = bowed(width=900, height=1300)
    banded = dr._render_banded(img, grid)
    height, width = img.shape[:2]
    w_x = dr._node_weights(np.arange(width), width)
    w_y = dr._node_weights(np.arange(height), height)
    dy = (w_y @ grid.astype(np.float64) @ w_x.T).astype(np.float32)
    map_x = np.ascontiguousarray(np.broadcast_to(
        np.arange(width, dtype=np.float32)[None, :], (height, width)))
    map_y = np.ascontiguousarray(
        np.arange(height, dtype=np.float32)[:, None] + dy)
    one_shot = cv2.remap(img, map_x, map_y,
                         interpolation=cv2.INTER_LINEAR,
                         borderMode=cv2.BORDER_REPLICATE)
    assert np.max(np.abs(
        banded.astype(np.int32) - one_shot.astype(np.int32))) <= 1


# --- elastic engine ------------------------------------------------------

def _frag(x0, x1, base, xs=None, ys=None, thickness=18.0):
    """Synthetic fragment dict for fit/link unit tests."""
    if xs is None:
        xs = np.arange(x0, x1 + 1, 20.0)
    if ys is None:
        ys = np.full(xs.shape, float(base))
    return {
        "x0": int(x0), "y0": int(np.min(ys)), "w": int(x1 - x0),
        "h": 18, "x1": int(x1),
        "xs": np.asarray(xs, dtype=np.float64),
        "ys": np.asarray(ys, dtype=np.float64),
        "thickness": thickness, "extent_p90": thickness,
        "fill_ratio": 0.4, "mean_y": float(np.mean(ys)),
    }


def _stroke_page(width=1000, height=1400, bow=0.0,
                 cols=((0.08, 0.92),), col_offsets=None,
                 shadow=0.0, contrast=None):
    """Glyph-stroke rows (ink fill < 0.65) on optional shadow.

    ``shadow`` darkens the background linearly to the right;
    ``contrast`` draws glyphs that many gray levels below the
    local background (pale text under a cast shadow).
    """
    xs_bg = np.linspace(0.0, 1.0, width)
    bg = (250.0 * (1.0 - shadow * xs_bg)).astype(np.uint8)
    img = np.repeat(
        np.repeat(bg[None, :, None], height, axis=0), 3, axis=2
    ).copy()
    glyph, pitch, seg_w, gap = 18, 44, 12, 10
    if col_offsets is None:
        col_offsets = [0] * len(cols)
    y = int(0.08 * height)
    while y < 0.92 * height:
        for (lo, hi), y_off in zip(cols, col_offsets):
            x = int(lo * width)
            while x + seg_w <= int(hi * width):
                u = 2.0 * (x + seg_w / 2.0) / width - 1.0
                yy = int(round(y + y_off + bow * u * u))
                val = int(bg[x]) - contrast if contrast else 30
                cv2.rectangle(img, (x, yy), (x + seg_w, yy + glyph),
                              (val, val, val), -1)
                x += seg_w + gap
        y += pitch
    return img


def test_elastic_dense_page_abstains_no_fallback():
    # A dense-body page the elastic engine abstains on must come
    # back unchanged: there is no fallback path to another engine.
    img = make_page(bow=14.4, cols=((0.08, 0.28), (0.61, 0.74)),
                    headers=3)
    out, info = dewarp_elastic(img, "auto")
    assert out is img
    assert info["diagnostics"]["engine"] == "elastic_mesh"
    assert info["diagnostics"]["failed_check"] == "u_body_low"


def test_elastic_b1_linear_system_exact():
    # Required test 1: quad / cone / saddle over x in [80, 920],
    # in-span RMS < 0.35 px, zero-mean gauge, flat+noise small.
    a = ha = 1000
    xs = np.arange(80, 921, 20.0)
    u = 2.0 * xs / (a - 1) - 1.0
    fields = [
        lambda uu, v: 37.5 * (uu ** 2 - 1.0 / 3.0),
        lambda uu, v: 30.0 * (1.0 + 0.6 * v) * (uu ** 2 - 1.0 / 3.0),
        lambda uu, v: 25.0 * (uu ** 2 - 1.0 / 3.0) + 20.0 * uu * v,
    ]
    for field in fields:
        frags = []
        for base in np.arange(100, 901, 80.0):
            frags.append(_frag(80, 920, base, xs=xs,
                               ys=base + field(u, base / (ha - 1))))
        fit = dr._elastic_fit(frags, None, 18.0, a, ha)
        assert fit is not None
        grid = fit["G"]
        assert grid.shape == (11, 9)
        resid = np.concatenate([
            frag["ys"] - (b + dr._eval_node_grid(
                grid, frag["xs"], np.full(xs.shape, b), a, ha))
            for frag, b in zip(frags, fit["b"])
        ])
        assert np.sqrt(np.mean(resid ** 2)) < 0.35
        assert np.max(np.abs(grid.mean(axis=1))) < 0.05
    rng = np.random.default_rng(7)
    frags = [
        _frag(80, 920, base, xs=xs,
              ys=base + rng.normal(0.0, 2.0, xs.shape))
        for base in np.arange(100, 901, 50.0)
    ]
    fit = dr._elastic_fit(frags, None, 18.0, a, ha)
    assert np.sqrt(np.mean(fit["G"] ** 2)) < 0.8


def test_elastic_bowed_flat_and_off():
    img = bowed()
    out, info = dewarp_elastic(img, "auto")
    assert out is not img
    assert info["dewarp_reason"] == "applied"
    assert info["diagnostics"]["engine"] == "elastic_mesh"
    assert info["after"]["dev_p50_pkw"] <= 0.25 * (
        info["before"]["dev_p50_pkw"]
    )
    assert set(info["diagnostics"]) == DIAGNOSTIC_KEYS
    json.dumps(info)

    flat = _stroke_page()
    out, info = dewarp_elastic(flat, "auto")
    assert out is flat
    assert info["dewarp_reason"] == "below_threshold"
    out, info = dewarp_elastic(flat, "force")
    assert out is flat
    assert info["dewarp_reason"] == "rejected_keep_better"
    assert info["detail"] == "gain"

    out, info = dewarp_elastic(img, "off")
    assert out is img
    assert info["dewarp_reason"] == "disabled"
    assert info["before"]["text_line_count"] >= 3
    assert info["before"]["dev_p50_pkw"] >= 3.0


@pytest.mark.parametrize("skew_px,sign", [(12.6, 1), (-12.6, -1)])
def test_elastic_skew_sign_pinning(skew_px, sign):
    # Required test 2: +/-0.9 degree skew both apply straight.
    img = make_page(skew=skew_px)
    out, info = dewarp_elastic(img, "auto")
    assert info["dewarp_reason"] == "applied", info["diagnostics"]
    assert sign * info["before"]["baseline_skew_deg"] > 0.8
    assert abs(info["after"]["baseline_skew_deg"]) <= 0.2
    assert out is not img


def test_elastic_g_extraction_rules_header_slope():
    # Required test 3 (g): 10-degree curved slope rows keep
    # thickness ~glyph height; thin rules and the oversized
    # header do not drag g.
    width, height = 1000, 1600
    img = np.full((height, width, 3), 250, np.uint8)
    x = 80
    while x + 30 <= 920:  # oversized header, glyph height 40
        cv2.rectangle(img, (x, 60), (x + 30, 100), (30, 30, 30), -1)
        x += 44
    for yy in (150, 180, 210):  # thin solid rules
        cv2.rectangle(img, (80, yy), (920, yy + 1), (30, 30, 30), -1)
    slope = np.tan(np.radians(10.0))
    for row in range(8):
        y0 = 380 + row * 140
        x = 80
        while x + 18 <= 920:
            yy = int(round(y0 + slope * (x - 500)))
            cv2.rectangle(img, (x, yy), (x + 18, yy + 18),
                          (30, 30, 30), -1)
            x += 28
    ink = dr._illumination_ink(dr._to_gray(img))
    assert ink["abstain"] is None
    comps = dr._extract_components(ink["ink"], 21, 20)
    g = dr._estimate_g(comps, width)
    assert g is not None
    assert 15.0 <= g <= 24.0  # glyph 18, not rule 2 or header 40
    wide, _ = dr._survival_filter(comps, g, 20, width)
    assert len(wide) == 8  # all sloped rows survive, rules do not


def test_elastic_median_ink_x_no_word_gap_bias():
    # Required test 3 (slices): slice point x is the median ink
    # x, not the slice center, so a word gap does not bias it.
    ink = np.zeros((300, 500), dtype=bool)
    ink[100:118, 100:151] = True
    ink[100:118, 200:261] = True
    comps = dr._extract_components(ink, 61, 80)
    assert len(comps) == 1
    xs = comps[0]["xs"]
    assert len(xs) == 2
    # Slice 0 spans [100, 180) with ink only in [100, 150]:
    # median ink x ~125, slice center would be 140.
    assert xs[0] == pytest.approx(125.0, abs=1.0)
    assert xs[1] == pytest.approx(230.0, abs=1.0)


def test_elastic_typographic_baseline_alignment():
    # slice ``y`` is ``col_bot_med`` (median bottom
    # ink pixel per occupied column), so a lowercase Latin item
    # column and a digit price column on one flat row share the
    # typographic baseline; the old ink-centroid ``y`` stepped
    # ~2.5 px between lowercase and digits.
    img = np.full((400, 1000), 250, np.uint8)
    cv2.putText(img, "apple orange", (80, 200),
                cv2.FONT_HERSHEY_SIMPLEX, 1.0, 30, 2, cv2.LINE_AA)
    cv2.putText(img, "1200", (700, 200),
                cv2.FONT_HERSHEY_SIMPLEX, 1.0, 30, 2, cv2.LINE_AA)
    comps = dr._extract_components(img < 128, 21, 20)
    comps.sort(key=lambda c: c["x0"])
    assert len(comps) == 2
    b_item = float(np.median(comps[0]["ys"]))
    b_price = float(np.median(comps[1]["ys"]))
    assert abs(b_price - b_item) < 1.0


def test_elastic_strong_bow_keeps_rows_reduces_error():
    # Required test 3 (bent): ~20 pkw median deviation keeps all
    # wide rows and reduces deviation by more than 75%.
    img = make_rows_page([NORMAL_ROW] * 20, width=1000,
                         height=1400, bow=48)
    out, info = dewarp_elastic(img, "auto")
    assert info["dewarp_reason"] == "applied", info["diagnostics"]
    assert info["diagnostics"]["n_wide"] == 20
    assert info["before"]["dev_p50_pkw"] > 15.0
    assert info["after"]["dev_p50_pkw"] < 0.25 * (
        info["before"]["dev_p50_pkw"]
    )
    assert out is not img


def test_elastic_matched_two_col_font_offset_passes_links():
    # Required test 4a: matched bent 2-col + 2 px price offset
    # passes Pass-1 and held-out checks and applies.
    img = _stroke_page(bow=18, cols=((0.08, 0.55), (0.65, 0.92)),
                       col_offsets=(0, 2))
    out, info = dewarp_elastic(img, "auto")
    assert info["dewarp_reason"] == "applied", info["diagnostics"]
    diag = info["diagnostics"]
    assert diag["candidate_pairs"] >= 4
    assert diag["p1_tight_ratio"] == 1.0
    assert diag["tight_pair_ratio"] == 1.0
    assert diag["linked_pairs"] >= 0.8 * diag["candidate_pairs"]
    assert out is not img


@pytest.mark.parametrize("price_pitch", [45, 47, 50])
@pytest.mark.parametrize("phase", [0, 10, 20])
def test_elastic_mismatched_pitches_abstain_links(price_pitch, phase):
    # Required test 4b: item pitch 40 vs price pitch 45/47/50
    # abstains on links at Pass 1, before Pass 3 can overfit.
    def bent(x0, x1, base):
        xs = np.arange(x0, x1 + 1, 20.0)
        u = 2.0 * xs / 999.0 - 1.0
        return _frag(x0, x1, base, xs=xs,
                     ys=base + 18.0 * (u ** 2 - 1.0 / 3.0))

    wide = [bent(80, 600, 100 + 40 * k) for k in range(20)]
    anchors = [bent(680, 920, 100 + phase + price_pitch * k)
               for k in range(18)]
    link = dr._elastic_link_fit(wide, anchors, 18.0, 1000, 1000)
    assert link["abstain"] is not None
    assert link["abstain"][0] == "links"
    assert link["abstain"][1] in ("p1_tight_ratio", "p1_median_diff",
                                  "heldout_tight_ratio",
                                  "heldout_median_diff")


def test_elastic_heldout_check_catches_alternating_offset():
    # Alternating price offset passes Pass 1 (diffs within
    # 0.30P, median within 0.25P) but the 2-fold held-out check
    # rejects it: each fold's fit cannot predict the other
    # fold's offset.
    def bent(x0, x1, base):
        xs = np.arange(x0, x1 + 1, 20.0)
        u = 2.0 * xs / 999.0 - 1.0
        return _frag(x0, x1, base, xs=xs,
                     ys=base + 6.0 * (u ** 2 - 1.0 / 3.0))

    wide = [bent(80, 600, 100 + 60 * k) for k in range(13)]
    anchors = [bent(680, 920, 100 + 60 * k + (14 if k % 2 else 0))
               for k in range(13)]
    link = dr._elastic_link_fit(wide, anchors, 18.0, 1000, 1000)
    assert link["p1_tight_ratio"] == 1.0
    assert link["abstain"] == ("links", "heldout_tight_ratio")


def test_elastic_cross_column_alignment_improves():
    # Required test 5: quadratic field + false intra-column
    # tilt on the item column only; Pass-3 linking cuts the
    # item-to-price height error to under half of Pass 1's.
    wide, anchors = [], []
    for k in range(16):
        base = 100 + 50 * k
        xs = np.arange(80, 521, 20.0)
        u = 2.0 * xs / 999.0 - 1.0
        wide.append(_frag(
            80, 520, base, xs=xs,
            ys=base + 30.0 * (u ** 2 - 1.0 / 3.0)
            + 0.008 * (xs - 300.0),
        ))
        xs2 = np.arange(650, 921, 20.0)
        u2 = 2.0 * xs2 / 999.0 - 1.0
        anchors.append(_frag(
            650, 920, base, xs=xs2,
            ys=base + 30.0 * (u2 ** 2 - 1.0 / 3.0),
        ))
    link = dr._elastic_link_fit(wide, anchors, 18.0, 1000, 1200)
    assert link["abstain"] is None
    assert link["linked_pairs"] == 16
    frags = wide + anchors
    off1 = link["offsets1"]
    off3 = dr._frag_offsets(frags, link["G3"], 1000, 1200)
    err1 = float(np.median(np.abs(off1[:16] - off1[16:])))
    err3 = float(np.median(np.abs(off3[:16] - off3[16:])))
    assert err1 > 1.0
    assert err3 < 0.5 * err1


def test_elastic_coverage_and_gap_guards():
    # Required test 6: dense body + headers + rules, wide
    # bridged gap, asymmetric half-span.
    img = make_page(bow=14.4, cols=((0.08, 0.28), (0.61, 0.74)),
                    headers=3)
    for yy in (200, 500, 800):  # thin rules across the page
        cv2.rectangle(img, (64, yy), (736, yy + 1), (30, 30, 30), -1)
    out, info = dewarp_elastic(img, "auto")
    assert out is img
    assert info["diagnostics"]["failed_stage"] == "coverage"
    assert info["diagnostics"]["failed_check"] == "u_body_low"

    # a standard short-price bridged gap of ~0.34A
    # passes (the old 0.26A gate abstained on normal receipts);
    # ~0.48A still abstains ``gap_too_wide``.
    img = make_page(width=1000, height=1200, bow=18,
                    cols=((0.08, 0.42), (0.73, 0.92)))
    out, info = dewarp_elastic(img, "auto")
    assert info["dewarp_reason"] == "applied", info["diagnostics"]
    assert info["diagnostics"]["median_bridged_gap_frac"] == (
        pytest.approx(0.34, abs=0.01)
    )
    assert out is not img

    img = make_page(width=1000, height=1200, bow=18,
                    cols=((0.05, 0.35), (0.81, 0.95)))
    out, info = dewarp_elastic(img, "auto")
    assert out is img
    assert info["diagnostics"]["failed_stage"] == "coverage"
    assert info["diagnostics"]["failed_check"] == "gap_too_wide"
    assert info["diagnostics"]["median_bridged_gap_frac"] == (
        pytest.approx(0.48, abs=0.01)
    )
    assert info["diagnostics"]["coverage_u"] >= 0.38

    img = make_page(bow=14.4, cols=((0.05, 0.55),))
    out, info = dewarp_elastic(img, "auto")
    assert out is img
    assert info["diagnostics"]["failed_check"] == "span_asymmetric"

    # Short-dense 6-vs-6: dense_bands guard on elastic too.
    img = make_rows_page([FULL_ROW] * 3 + [DENSE_ROW] * 6
                         + [FULL_ROW] * 3)
    out, info = dewarp_elastic(img, "auto")
    assert out is img
    assert info["diagnostics"]["failed_check"] == "dense_bands"
    assert info["diagnostics"]["dense_band_count"] == 6


def test_elastic_pale_shadow_and_short_prices():
    # Required test 7: pale text (contrast 30) under a 25%
    # cast shadow, bent ~8 pkw, applies.
    img = _stroke_page(bow=17, shadow=0.25, contrast=30)
    out, info = dewarp_elastic(img, "auto")
    assert info["dewarp_reason"] == "applied", info["diagnostics"]
    assert out is not img

    # Short prices (60 px wide at A=1000) link at least 80%.
    img = make_page(width=1000, height=1200, bow=18,
                    cols=((0.08, 0.75), (0.86, 0.92)))
    out, info = dewarp_elastic(img, "auto")
    assert info["dewarp_reason"] == "applied", info["diagnostics"]
    diag = info["diagnostics"]
    assert diag["n_anchors"] >= 20
    assert diag["linked_pairs"] >= 0.8 * diag["row_count"]


def test_elastic_short_price_pass1_curvature_extrapolation():
    # bent two-column receipt where every price is a
    # narrow anchor (< 0.08A) and no wide fragment reaches the
    # right half.  The quadratic ``_poly_pass1`` carries the
    # measured left-column curvature across the empty right gap
    # (the elastic Pass 1 extrapolated the left slope linearly
    # and aborted / row-swapped such pages): Pass 1 links
    # tightly, every price links to its own row (no row swap),
    # and the page applies with > 75% deviation drop.
    img = make_page(width=1000, height=1200, bow=36,
                    cols=((0.08, 0.48), (0.86, 0.92)))
    out, info = dewarp_elastic(img, "auto")
    assert info["dewarp_reason"] == "applied", info["diagnostics"]
    diag = info["diagnostics"]
    assert diag["n_wide"] == diag["row_count"]  # items only
    assert diag["n_anchors"] == diag["row_count"]  # short prices
    assert diag["p1_tight_ratio"] >= 0.80
    assert diag["linked_pairs"] == diag["candidate_pairs"]
    assert diag["linked_pairs"] == diag["row_count"]
    assert info["after"]["dev_p50_pkw"] < 0.25 * (
        info["before"]["dev_p50_pkw"]
    )
    assert out is not img


def test_elastic_gap_gate_skip_coverage_and_tight_pitch():
    # ``gap_too_wide`` is before-measurement only --
    # with ``skip_coverage=True`` (the after-measurement) a 0.48A
    # bridged gap never fires it; the tight-pitch guard
    # (``pitch < 1.55g`` and gap ``> 16g``) still abstains.
    def bent(x0, x1, base):
        xs = np.arange(x0, x1 + 1, 20.0)
        u = 2.0 * xs / 999.0 - 1.0
        return _frag(x0, x1, base, xs=xs,
                     ys=base + 18.0 * (u ** 2 - 1.0 / 3.0))

    wide = [bent(80, 420, 100 + 50 * k) for k in range(16)]
    anchors = [bent(900, 960, 100 + 50 * k) for k in range(16)]
    link = dr._elastic_link_fit(wide, anchors, 18.0, 1000, 1200)
    assert link["abstain"] == ("coverage", "gap_too_wide")
    assert link["median_bridged_gap_frac"] == pytest.approx(0.48)
    link = dr._elastic_link_fit(wide, anchors, 18.0, 1000, 1200,
                                skip_coverage=True)
    assert link["abstain"] is None
    assert link["median_bridged_gap_frac"] == pytest.approx(0.48)

    anchors = [bent(720, 780, 100 + 50 * k) for k in range(16)]
    link = dr._elastic_link_fit(wide, anchors, 18.0, 1000, 1200,
                                frozen_pitch=25.0)
    assert link["abstain"] == ("coverage", "gap_too_wide")
    assert link["median_bridged_gap_frac"] == pytest.approx(0.30)


def test_elastic_no_x_overlap_joins_and_single_col_parity():
    # Required test 7: overlapping fragments never join; a
    # single column (0 candidate pairs) has Pass 3 identical to
    # a direct singleton ``_elastic_fit`` (Pass 1 is
    # the quadratic predictor, not an elastic grid).
    frags = [_frag(80, 600, 100), _frag(400, 920, 102)]
    pairs = [{"i": 0, "j": 1, "diff": 2.0, "gap": -200.0}]
    groups, merged = dr._link_groups(frags, pairs, 40.0, 1)
    assert merged == []
    assert groups == [[0]]  # anchor-only group dropped

    wide = []
    for k in range(16):
        base = 100 + 50 * k
        xs = np.arange(80, 921, 20.0)
        u = 2.0 * xs / 999.0 - 1.0
        wide.append(_frag(80, 920, base, xs=xs,
                          ys=base + 30.0 * (u ** 2 - 1.0 / 3.0)))
    link = dr._elastic_link_fit(wide, [], 18.0, 1000, 1200)
    assert link["abstain"] is None
    assert link["candidate_pairs"] == 0
    assert link["linked_pairs"] == 0
    direct = dr._elastic_fit(wide, None, 18.0, 1000, 1200)
    assert direct is not None
    assert np.max(np.abs(link["G3"] - direct["G"])) < 1e-9


def test_elastic_banded_render_parity_and_field(monkeypatch):
    # Required test 8: separable banded render of the 11x9
    # grid matches pointwise bilinear and one-shot remap, with
    # no full-page float32 maps; want_field matches the render.
    rng = np.random.default_rng(5)
    grid = cv2.GaussianBlur(
        rng.normal(0, 15, (11, 9)).astype(np.float32), (3, 3), 0)
    img = bowed(width=900, height=1300)
    banded = dr._render_banded(img, grid)
    height, width = img.shape[:2]
    w_x = dr._node_weights(np.arange(width), width, 9)
    w_y = dr._node_weights(np.arange(height), height, 11)
    dy = (w_y @ grid.astype(np.float64) @ w_x.T).astype(np.float32)
    yy, xx = np.mgrid[0:height, 0:width]
    assert np.max(np.abs(
        dr._eval_node_grid(grid, xx, yy, width, height) - dy
    )) < 1e-4
    map_x = np.ascontiguousarray(np.broadcast_to(
        np.arange(width, dtype=np.float32)[None, :], (height, width)))
    map_y = np.ascontiguousarray(
        np.arange(height, dtype=np.float32)[:, None] + dy)
    one_shot = cv2.remap(img, map_x, map_y,
                         interpolation=cv2.INTER_LINEAR,
                         borderMode=cv2.BORDER_REPLICATE)
    assert np.max(np.abs(
        banded.astype(np.int32) - one_shot.astype(np.int32))) <= 1

    captured = []
    real_remap = cv2.remap

    def recording_remap(src, map_x_, map_y_, **kwargs):
        captured.append((map_x_.shape, np.array(map_y_)))
        return real_remap(src, map_x_, map_y_, **kwargs)

    monkeypatch.setattr(cv2, "remap", recording_remap)
    img = bowed(width=1100, height=1540)
    out, info = dewarp_elastic(img, "auto", want_field=True)
    assert info["dewarp_reason"] == "applied"
    assert all(shape != (1540, 1100) for shape, _ in captured)
    assert all(shape[0] <= 256 for shape, _ in captured)
    bands = [m for shape, m in captured if shape[1] == 1100]
    dy_render = np.concatenate(bands, axis=0) - np.arange(
        1540, dtype=np.float32)[:, None]
    yy, xx = np.mgrid[0:1540, 0:1100]
    assert np.max(np.abs(info["field"](xx, yy) - dy_render)) < 1e-4
    assert isinstance(info["field"](10, 20), float)


def test_elastic_check_checkpoints_and_determinism():
    # Required test 8: check() runs across analysis and render
    # checkpoints and its exceptions propagate.
    img = bowed()
    calls = {"n": 0}

    def counting():
        calls["n"] += 1

    out1, info1 = dewarp_elastic(img, "auto", check=counting)
    assert info1["dewarp_reason"] == "applied"
    total = calls["n"]
    # Ink, extraction, Pass 1, linking passes, trial render
    # bands and final render bands: well over a dozen.
    assert total >= 12

    calls["n"] = 0

    def raise_on_last():
        calls["n"] += 1
        if calls["n"] == total:
            raise RuntimeError("deadline in render")

    with pytest.raises(RuntimeError, match="render"):
        dewarp_elastic(img, "auto", check=raise_on_last)

    def boom():
        raise RuntimeError("deadline")

    with pytest.raises(RuntimeError):
        dewarp_elastic(img, "auto", check=boom)

    out2, info2 = dewarp_elastic(img, "auto")
    assert np.array_equal(out1, out2)
    assert info1 == info2


@pytest.mark.parametrize("width", [600, 1100, 2000])
@pytest.mark.parametrize("aspect", [1.4, 4.0])
def test_elastic_width_aspect_invariance(width, aspect):
    img = bowed(width=width, height=int(width * aspect))
    out, info = dewarp_elastic(img, "auto")
    assert info["dewarp_reason"] == "applied", info["diagnostics"]
    assert out.shape == img.shape
    assert 5.5 < info["before"]["dev_p50_pkw"] < 9.5
    assert info["after"]["dev_p50_pkw"] < info["before"]["dev_p50_pkw"]


def test_elastic_input_variants_and_invalid():
    img = bowed()
    original = img.copy()
    non_contig = np.asfortranarray(img)
    out, info = dewarp_elastic(non_contig, "auto")
    assert info["dewarp_reason"] == "applied"
    gray = cv2.cvtColor(img, cv2.COLOR_RGB2GRAY)
    out, info = dewarp_elastic(gray, "auto")
    assert info["dewarp_reason"] == "applied"
    assert out.ndim == 2
    rgba = np.dstack([img, np.full(img.shape[:2], 200, np.uint8)])
    out, info = dewarp_elastic(rgba, "auto")
    assert info["dewarp_reason"] == "applied"
    assert np.all(out[:, :, 3] == 200)
    assert np.array_equal(img, original)
    with pytest.raises(ValueError):
        dewarp_elastic(img, "sometimes")
    with pytest.raises(ValueError):
        dewarp_elastic(img, "auto", rung="R9")
    # want_field only materializes when applied.
    _, info = dewarp_elastic(_stroke_page(), "auto",
                                  want_field=True)
    assert info["dewarp_reason"] == "below_threshold"
    assert "field" not in info


# --- extrapolation guard -------------------------------------------------
#
# ``S`` below is ``diagnostics["extrap_step_p"]`` (median
# end-to-end raw row step / pitch), tolerance +/-0.02.
# "Unguarded" means ``_EXTRAP_STEP_MAX_P`` monkeypatched to
# infinity, so the same page proves the guard is what changed.

def _surface_page(dy, pitch, item, price, full_hf=False):
    """Two-column glyph page warped by ``dy(u, v)`` (px at A=1000)."""
    w, h = 1000, 1400
    glyph = int(round(pitch / 1.62))
    seg, gap = int(glyph * 0.6), int(glyph * 0.35)
    img = np.full((h, w, 3), 245, np.uint8)

    def draw(lo, hi, y0):
        x = int(lo * w)
        while x + seg <= int(hi * w):
            u = 2.0 * (x + seg / 2.0) / (w - 1) - 1.0
            v = 2.0 * y0 / (h - 1) - 1.0
            yy = int(round(y0 + dy(u, v)))
            cv2.rectangle(img, (x, yy), (x + seg, yy + glyph),
                          (30, 30, 30), -1)
            x += seg + gap

    full = [(0.06, 0.94)] * 3
    heads = full if full_hf else [
        (item[0], 0.34), (item[0], 0.44), (item[0], 0.30)]
    foots = full if full_hf else [
        (0.62, price[1]), (0.66, price[1]), (0.70, price[1])]
    y, rows = int(0.06 * h), []
    for span in heads:
        draw(*span, y)
        y += pitch
    while y < int(0.94 * h) - 3 * pitch:
        draw(*item, y)
        draw(*price, y)
        rows.append(y)
        y += pitch
    for span in foots:
        draw(*span, y)
        y += pitch
    return img, rows


def _crease(amp, u0, w_u, c_v=0.0):
    return lambda u, v: (amp * np.exp(-((u - u0) / w_u) ** 2)
                         * (1.0 + c_v * v))


def _row_steps(field, dy, rows, item, price):
    """|mean(y_price) - mean(y_item)| per row through ``field``."""
    steps = []
    for y0 in rows:
        v, means = 2.0 * y0 / 1399.0 - 1.0, []
        for (lo, hi), n in ((item, 9), (price, 5)):
            x = np.linspace(lo * 1000, hi * 1000, n)
            y_in = y0 + dy(2.0 * x / 999.0 - 1.0, v)
            y = y_in.copy()
            for _ in range(20):
                y = y_in - field(x, y)
            means.append(float(y.mean()))
        steps.append(abs(means[1] - means[0]))
    return np.array(steps)


def test_extrap_guard_short_price_crease(monkeypatch):
    # Test 1: short-price crease pages link with a median raw
    # row step of ~0.79-0.81 pitch, so auto abstains
    # (links, extrap_step) and returns the exact input.
    # Unguarded, the same pages apply and every row is left
    # stepped by at least 0.90 pitch (the one-row mislink the
    # guard exists to refuse).
    cases = [
        (_crease(16, -0.10, 0.45), 35, (0.08, 0.46),
         (0.79, 0.87), 0.793),
        (_crease(20, -0.10, 0.45), 42, (0.08, 0.46),
         (0.79, 0.87), 0.788),
        (_crease(24, -0.05, 0.45), 50, (0.08, 0.50),
         (0.79, 0.87), 0.809),
    ]
    for dy, pitch, item, price, step in cases:
        img, _rows = _surface_page(dy, pitch, item, price)
        out, info = dewarp_elastic(img, "auto")
        diag = info["diagnostics"]
        assert out is img
        assert info["dewarp_reason"] == "insufficient_text_lines"
        assert info["detail"] == "links"
        assert diag["failed_stage"] == "links"
        assert diag["failed_check"] == "extrap_step"
        assert diag["extrap_step_p"] == pytest.approx(step,
                                                      abs=0.02)
        assert diag["extrap_rows"] >= 3
        assert diag["n_anchors"] > 0

    monkeypatch.setattr(dr, "_EXTRAP_STEP_MAX_P", float("inf"))
    for dy, pitch, item, price, _step in cases:
        img, rows = _surface_page(dy, pitch, item, price)
        out, info = dewarp_elastic(img, "auto",
                                        want_field=True)
        assert info["dewarp_reason"] == "applied", (
            info["diagnostics"])
        assert out is not img
        steps = _row_steps(info["field"], dy, rows, item, price)
        assert np.all(steps / pitch >= 0.90)


def test_extrap_guard_wide_price_crease(monkeypatch):
    # Test 2: wide-price crease (no short-price anchors at
    # all) is the same class: the median raw row step is
    # ~0.77-0.79 pitch, auto abstains (links, extrap_step),
    # and unguarded the page applies with every row stepped
    # by at least 0.90 pitch.
    cases = [
        (_crease(30, 0.05, 0.50, 0.2), 35, (0.08, 0.52),
         (0.80, 0.91), 0.766),
        (_crease(30, 0.05, 0.50, 0.2), 40, (0.08, 0.52),
         (0.80, 0.91), 0.788),
    ]
    for dy, pitch, item, price, step in cases:
        img, _rows = _surface_page(dy, pitch, item, price)
        out, info = dewarp_elastic(img, "auto")
        diag = info["diagnostics"]
        assert out is img
        assert info["dewarp_reason"] == "insufficient_text_lines"
        assert info["detail"] == "links"
        assert diag["failed_stage"] == "links"
        assert diag["failed_check"] == "extrap_step"
        assert diag["extrap_step_p"] == pytest.approx(step,
                                                      abs=0.02)
        assert diag["extrap_rows"] >= 3
        assert diag["n_anchors"] == 0

    monkeypatch.setattr(dr, "_EXTRAP_STEP_MAX_P", float("inf"))
    for dy, pitch, item, price, _step in cases:
        img, rows = _surface_page(dy, pitch, item, price)
        out, info = dewarp_elastic(img, "auto",
                                        want_field=True)
        assert info["dewarp_reason"] == "applied", (
            info["diagnostics"])
        assert out is not img
        steps = _row_steps(info["field"], dy, rows, item, price)
        assert np.all(steps / pitch >= 0.90)


def test_extrap_guard_full_width_headers_footers_rescue():
    # Test 3: the three test-1 pages with full-width headers
    # and footers measure the right side, so the median raw
    # row step drops below 0.30 pitch, the pages apply, and
    # every row ends aligned to under 0.05 pitch.
    cases = [
        (_crease(16, -0.10, 0.45), 35, (0.08, 0.46),
         (0.79, 0.87), 0.215),
        (_crease(20, -0.10, 0.45), 42, (0.08, 0.46),
         (0.79, 0.87), 0.223),
        (_crease(24, -0.05, 0.45), 50, (0.08, 0.50),
         (0.79, 0.87), 0.206),
    ]
    for dy, pitch, item, price, step in cases:
        img, rows = _surface_page(dy, pitch, item, price,
                                  full_hf=True)
        out, info = dewarp_elastic(img, "auto",
                                        want_field=True)
        diag = info["diagnostics"]
        assert info["dewarp_reason"] == "applied", diag
        assert out is not img
        assert diag["extrap_step_p"] == pytest.approx(step,
                                                      abs=0.02)
        assert diag["extrap_step_p"] < 0.30
        steps = _row_steps(info["field"], dy, rows, item, price)
        assert np.all(steps / pitch < 0.05)


def test_extrap_guard_measured_right_side_applies():
    # Test 4: when the price column is wide enough to be
    # measured (0.66-0.92), the same kind of crease links
    # with a small raw row step and applies.
    for pitch in (35, 50):
        dy = _crease(15, 0.10, 0.45)
        item, price = (0.08, 0.46), (0.66, 0.92)
        img, _rows = _surface_page(dy, pitch, item, price)
        out, info = dewarp_elastic(img, "auto")
        diag = info["diagnostics"]
        assert info["dewarp_reason"] == "applied", diag
        assert out is not img
        assert diag["extrap_step_p"] < 0.10


def test_extrap_guard_force_never_overrides():
    # Test 5: force never overrides the guard; all five
    # pages from tests 1 and 2 abstain (links, extrap_step)
    # with the exact input returned.
    cases = [
        (_crease(16, -0.10, 0.45), 35, (0.08, 0.46),
         (0.79, 0.87), 0.793),
        (_crease(20, -0.10, 0.45), 42, (0.08, 0.46),
         (0.79, 0.87), 0.788),
        (_crease(24, -0.05, 0.45), 50, (0.08, 0.50),
         (0.79, 0.87), 0.809),
        (_crease(30, 0.05, 0.50, 0.2), 35, (0.08, 0.52),
         (0.80, 0.91), 0.766),
        (_crease(30, 0.05, 0.50, 0.2), 40, (0.08, 0.52),
         (0.80, 0.91), 0.788),
    ]
    for dy, pitch, item, price, step in cases:
        img, _rows = _surface_page(dy, pitch, item, price)
        out, info = dewarp_elastic(img, "force")
        diag = info["diagnostics"]
        assert out is img
        assert info["dewarp_reason"] == "insufficient_text_lines"
        assert info["detail"] == "links"
        assert diag["failed_stage"] == "links"
        assert diag["failed_check"] == "extrap_step"
        assert diag["extrap_step_p"] == pytest.approx(step,
                                                      abs=0.02)


def test_extrap_guard_fragment_level_and_skip_coverage():
    # Test 6: fragment-level statistic.  ``bent`` as in
    # test_elastic_gap_gate_skip_coverage_and_tight_pitch but
    # with amplitude c; wide (80, 480), anchors (860, 920),
    # bases 150 + 50k, g = 18, a = 1000, ha = 1200.
    def bent(x0, x1, base, c):
        xs = np.arange(x0, x1 + 1, 20.0)
        u = 2.0 * xs / 999.0 - 1.0
        return _frag(x0, x1, base, xs=xs,
                     ys=base + c * (u ** 2 - 1.0 / 3.0))

    wide = [bent(80, 480, 150 + 50 * k, 80) for k in range(16)]
    anchors = [bent(860, 920, 150 + 50 * k, 80)
               for k in range(16)]
    link = dr._elastic_link_fit(wide, anchors, 18.0, 1000, 1200)
    assert link["abstain"] == ("links", "extrap_step")
    assert link["extrap_step_p"] == pytest.approx(0.578, abs=0.02)
    assert link["extrap_rows"] == 16

    # The after-measurement (skip_coverage=True) records the
    # same values but never fires the guard.
    link = dr._elastic_link_fit(wide, anchors, 18.0, 1000, 1200,
                                skip_coverage=True)
    assert link["abstain"] is None
    assert link["extrap_step_p"] == pytest.approx(0.578, abs=0.02)
    assert link["extrap_rows"] == 16

    wide = [bent(80, 480, 150 + 50 * k, 60) for k in range(16)]
    anchors = [bent(860, 920, 150 + 50 * k, 60)
               for k in range(16)]
    link = dr._elastic_link_fit(wide, anchors, 18.0, 1000, 1200)
    assert link["abstain"] is None
    assert link["extrap_step_p"] == pytest.approx(0.434, abs=0.02)
    assert link["extrap_rows"] == 16


def test_extrap_guard_minimum_rows():
    # Test 7: fewer than _EXTRAP_MIN_ROWS measured rows never
    # fires, however large the step; three rows does.
    def bent(x0, x1, base, c):
        xs = np.arange(x0, x1 + 1, 20.0)
        u = 2.0 * xs / 999.0 - 1.0
        return _frag(x0, x1, base, xs=xs,
                     ys=base + c * (u ** 2 - 1.0 / 3.0))

    wide = [bent(80, 480, 150 + 50 * k, 80) for k in range(16)]
    anchors = [bent(860, 920, 150 + 50 * k, 80)
               for k in range(16)]
    link = dr._elastic_link_fit(wide, anchors[:2], 18.0, 1000,
                                1200)
    assert link["abstain"] is None
    assert link["extrap_rows"] == 2
    assert link["extrap_step_p"] == pytest.approx(0.578, abs=0.02)

    link = dr._elastic_link_fit(wide, anchors[:3], 18.0, 1000,
                                1200)
    assert link["abstain"] == ("links", "extrap_step")
    assert link["extrap_rows"] == 3
    assert link["extrap_step_p"] == pytest.approx(0.578, abs=0.02)


def test_extrap_guard_three_column_rows_end_to_end():
    # Test 8: three-column rows measure one end-to-end step
    # per row (0.578), not the pairwise median (0.426).  The
    # page abstains on the earlier held-out check, which
    # also proves the statistic is recorded before that
    # return and the guard fires last.
    def bent(x0, x1, base, c):
        xs = np.arange(x0, x1 + 1, 20.0)
        u = 2.0 * xs / 999.0 - 1.0
        return _frag(x0, x1, base, xs=xs,
                     ys=base + c * (u ** 2 - 1.0 / 3.0))

    wide = [bent(80, 480, 150 + 50 * k, 80) for k in range(16)]
    anchors = ([bent(860, 920, 150 + 50 * k, 80)
                for k in range(16)]
               + [bent(620, 660, 150 + 50 * k, 80)
                  for k in range(16)])
    link = dr._elastic_link_fit(wide, anchors, 18.0, 1000, 1200)
    assert link["extrap_step_p"] == pytest.approx(0.578, abs=0.02)
    assert link["extrap_rows"] == 16
    assert link["abstain"] == ("links", "heldout_tight_ratio")


def test_extrap_guard_defaults_and_bow36_applies():
    # Test 9: abstentions before Pass 3 report the defaults;
    # the existing bow-36 short-price page stays under the
    # guard and applies.
    small = np.full((200, 32, 3), 250, np.uint8)
    out, info = dewarp_elastic(small, "auto")
    assert out is small
    assert info["diagnostics"]["failed_stage"] == "size"
    assert info["diagnostics"]["extrap_step_p"] == 0.0
    assert info["diagnostics"]["extrap_rows"] == 0

    blank = np.full((800, 600, 3), 250, np.uint8)
    out, info = dewarp_elastic(blank, "auto")
    assert out is blank
    assert info["diagnostics"]["failed_stage"] == "ink"
    assert info["diagnostics"]["extrap_step_p"] == 0.0
    assert info["diagnostics"]["extrap_rows"] == 0

    img = make_page(bow=14.4, cols=((0.08, 0.28), (0.61, 0.74)),
                    headers=3)
    out, info = dewarp_elastic(img, "auto")
    assert out is img
    assert info["diagnostics"]["failed_stage"] == "coverage"
    assert info["diagnostics"]["failed_check"] == "u_body_low"
    assert info["diagnostics"]["extrap_step_p"] == 0.0
    assert info["diagnostics"]["extrap_rows"] == 0

    img = make_page(width=1000, height=1200, bow=36,
                    cols=((0.08, 0.48), (0.86, 0.92)))
    out, info = dewarp_elastic(img, "auto")
    assert info["dewarp_reason"] == "applied", info["diagnostics"]
    assert out is not img
    assert info["diagnostics"]["extrap_step_p"] < 0.50
    assert info["diagnostics"]["extrap_rows"] >= 3


# --- extrap_jump guard ---------------------------------------------------
#
# ``S`` is ``diagnostics["extrap_step_p"]``, ``J`` is
# ``diagnostics["extrap_jump_p"]`` (largest signed step change
# between neighbouring rows of like layout / pitch), tolerance
# +/-0.02, pitch 35 throughout.  "Unguarded" means
# ``_EXTRAP_JUMP_MAX_P`` monkeypatched to infinity.  Short
# columns are item (0.08, 0.46), price (0.79, 0.87); wide
# columns are item (0.08, 0.52), price (0.80, 0.91).

def _diag_crease(amp, deg, s0, w):
    c, s = np.cos(np.deg2rad(deg)), np.sin(np.deg2rad(deg))
    return lambda u, v: amp * np.exp(-((u * c + v * s - s0) / w) ** 2)


def _jump_case(steps, mods=None, ys=None):
    # Statistic-alone rows (plan 5.3 rev2b tests 4-5): pitch 50,
    # a = 1000, row k is _frag(80, 480, y) and
    # _frag(860, 920, y + 50 * s), y = 100 + 50k, unless ``mods``
    # moves a row's (left, right) fragment spans or ``ys``
    # overrides the row bases.
    frags, groups = [], []
    for k, s in enumerate(steps):
        y = 100 + 50 * k if ys is None else ys[k]
        (lx0, lx1), (rx0, rx1) = (mods or {}).get(
            k, ((80, 480), (860, 920)))
        frags += [_frag(lx0, lx1, y), _frag(rx0, rx1, y + 50 * s)]
        groups.append([2 * k, 2 * k + 1])
    return dr._extrap_jump(groups, frags, 50, 1000)


def test_extrap_jump_partial_mislink(monkeypatch):
    # Test 1: diagonal-crease pages where only a few rows
    # mislink one row over.  The median step S stays well
    # under the median guard, but the step change J at the
    # edge of the wrong block is about one pitch, so auto
    # abstains (links, extrap_jump) and returns the exact
    # input.  Unguarded, the same pages apply with at least
    # 3 rows stepped by over 0.60 pitch while the median row
    # is under 0.20: the harm is partial, and this condition
    # is what stops it.
    cases = [
        (_diag_crease(-20, -30, -0.1, 0.45), (0.08, 0.46),
         (0.79, 0.87), 0.272, 1.008, None),
        (_diag_crease(-16, -30, -0.3, 0.45), (0.08, 0.52),
         (0.80, 0.91), 0.341, 0.937, 0),
        (_diag_crease(16, -30, -0.3, 0.45), (0.08, 0.46),
         (0.79, 0.87), 0.349, 0.995, None),
    ]
    for dy, item, price, step, jump, n_anchors in cases:
        img, _rows = _surface_page(dy, 35, item, price)
        out, info = dewarp_elastic(img, "auto")
        diag = info["diagnostics"]
        assert out is img
        assert info["dewarp_reason"] == "insufficient_text_lines"
        assert info["detail"] == "links"
        assert diag["failed_stage"] == "links"
        assert diag["failed_check"] == "extrap_jump"
        assert diag["extrap_step_p"] == pytest.approx(step,
                                                      abs=0.02)
        assert diag["extrap_jump_p"] == pytest.approx(jump,
                                                      abs=0.02)
        if n_anchors is not None:
            assert diag["n_anchors"] == n_anchors

    monkeypatch.setattr(dr, "_EXTRAP_JUMP_MAX_P", float("inf"))
    for dy, item, price, _step, _jump, _n in cases:
        img, rows = _surface_page(dy, 35, item, price)
        out, info = dewarp_elastic(img, "auto",
                                        want_field=True)
        assert info["dewarp_reason"] == "applied", (
            info["diagnostics"])
        assert out is not img
        steps = _row_steps(info["field"], dy, rows, item, price)
        assert np.sum(steps / 35 > 0.60) >= 3
        assert np.median(steps / 35) < 0.20


def test_extrap_jump_force_never_overrides():
    # Test 2: force never overrides the second condition;
    # all three partial-mislink pages abstain
    # (links, extrap_jump) with the exact input returned.
    cases = [
        (_diag_crease(-20, -30, -0.1, 0.45), (0.08, 0.46),
         (0.79, 0.87)),
        (_diag_crease(-16, -30, -0.3, 0.45), (0.08, 0.52),
         (0.80, 0.91)),
        (_diag_crease(16, -30, -0.3, 0.45), (0.08, 0.46),
         (0.79, 0.87)),
    ]
    for dy, item, price in cases:
        img, _rows = _surface_page(dy, 35, item, price)
        out, info = dewarp_elastic(img, "force")
        diag = info["diagnostics"]
        assert out is img
        assert info["dewarp_reason"] == "insufficient_text_lines"
        assert info["detail"] == "links"
        assert diag["failed_stage"] == "links"
        assert diag["failed_check"] == "extrap_jump"


def test_extrap_jump_same_surfaces_links_correct():
    # Test 3: the same surfaces with the right side measured
    # (full-width headers/footers) link correctly, apply with
    # J under 0.10, and every row ends aligned to under 0.05
    # pitch.  A milder diagonal crease with short prices
    # also applies with J under 0.10.  (D1 with full_hf is
    # not used: it abstains earlier.)
    cases = [
        (_diag_crease(-16, -30, -0.3, 0.45), (0.08, 0.52),
         (0.80, 0.91)),
        (_diag_crease(16, -30, -0.3, 0.45), (0.08, 0.46),
         (0.79, 0.87)),
    ]
    for dy, item, price in cases:
        img, rows = _surface_page(dy, 35, item, price,
                                  full_hf=True)
        out, info = dewarp_elastic(img, "auto",
                                        want_field=True)
        diag = info["diagnostics"]
        assert info["dewarp_reason"] == "applied", diag
        assert out is not img
        assert diag["extrap_jump_p"] < 0.10
        steps = _row_steps(info["field"], dy, rows, item, price)
        assert np.all(steps / 35 < 0.05)

    dy = _diag_crease(12, -30, -0.1, 0.45)
    img, _rows = _surface_page(dy, 35, (0.08, 0.46), (0.79, 0.87))
    out, info = dewarp_elastic(img, "auto")
    diag = info["diagnostics"]
    assert info["dewarp_reason"] == "applied", diag
    assert out is not img
    assert diag["extrap_jump_p"] < 0.10


def test_extrap_jump_statistic_alone():
    # Test 4: the statistic on synthetic linked rows.  Steps
    # are signed, so -0.3 to +0.3 is a 0.6 jump; gradual
    # drift is not a jump; one row or no linked group is 0.0.
    assert _jump_case([0, 0, 0, 1, 1]) == pytest.approx(1.0)
    assert _jump_case([0, 0, 0, 1]) == pytest.approx(1.0)
    assert _jump_case([-0.3, 0.3]) == pytest.approx(0.6)
    assert _jump_case([0, 0.2, 0.4, 0.6, 0.8]) == \
        pytest.approx(0.2)
    assert _jump_case([1]) == 0.0
    assert dr._extrap_jump([], [], 50, 1000) == 0.0
    assert dr._extrap_jump([[0], [1]], [_frag(80, 480, 100),
                                        _frag(860, 920, 100)],
                           50, 1000) == 0.0


def test_extrap_jump_like_layout_and_span():
    # Test 5: like layout needs both fragment centres within
    # 0.03 * a = 30 px; unlike rows in between are skipped;
    # neighbours more than 8 pitches apart do not compare.
    assert _jump_case([0, 0, 1],
                      mods={2: ((80, 480), (900, 960))}) == 0.0
    assert _jump_case([0, 0, 1],
                      mods={2: ((80, 480), (890, 950))}) == \
        pytest.approx(1.0)
    assert _jump_case([0, 0, 1],
                      mods={2: ((120, 520), (860, 920))}) == 0.0
    assert _jump_case([0, 0.5, 1],
                      mods={1: ((80, 480), (800, 860))}) == \
        pytest.approx(1.0)
    assert _jump_case([0, 1], ys=[100, 500]) == pytest.approx(1.0)
    assert _jump_case([0, 1], ys=[100, 550]) == 0.0


def test_extrap_jump_order_and_skip_coverage(monkeypatch):
    # Test 6: order and skip_coverage, on the bent pages of
    # the existing fragment-level test with _extrap_jump
    # patched to a constant.  At 0.9 the c = 60 page (median
    # step under the median guard) abstains
    # (links, extrap_jump), the c = 80 page still abstains
    # (links, extrap_step) because the median guard fires
    # first, and skip_coverage=True never fires either.  At
    # exactly 0.5 the c = 60 page does not abstain: the
    # comparison is strictly greater.
    def bent(x0, x1, base, c):
        xs = np.arange(x0, x1 + 1, 20.0)
        u = 2.0 * xs / 999.0 - 1.0
        return _frag(x0, x1, base, xs=xs,
                     ys=base + c * (u ** 2 - 1.0 / 3.0))

    def page(c, **kw):
        wide = [bent(80, 480, 150 + 50 * k, c) for k in range(16)]
        anchors = [bent(860, 920, 150 + 50 * k, c)
                   for k in range(16)]
        return dr._elastic_link_fit(wide, anchors, 18.0, 1000,
                                    1200, **kw)

    monkeypatch.setattr(dr, "_extrap_jump", lambda *args: 0.9)
    link = page(60)
    assert link["abstain"] == ("links", "extrap_jump")
    assert link["extrap_jump_p"] == pytest.approx(0.9)
    link = page(80)
    assert link["abstain"] == ("links", "extrap_step")
    assert page(60, skip_coverage=True)["abstain"] is None
    assert page(80, skip_coverage=True)["abstain"] is None

    monkeypatch.setattr(dr, "_extrap_jump", lambda *args: 0.5)
    assert page(60)["abstain"] is None


def test_extrap_jump_defaults_and_bow36_applies():
    # Test 7: size, ink and coverage abstentions (before
    # Pass 3) report the extrap_jump_p default; the existing
    # bow-36 page applies with J under 0.50.
    small = np.full((200, 32, 3), 250, np.uint8)
    out, info = dewarp_elastic(small, "auto")
    assert out is small
    assert info["diagnostics"]["failed_stage"] == "size"
    assert info["diagnostics"]["extrap_jump_p"] == 0.0

    blank = np.full((800, 600, 3), 250, np.uint8)
    out, info = dewarp_elastic(blank, "auto")
    assert out is blank
    assert info["diagnostics"]["failed_stage"] == "ink"
    assert info["diagnostics"]["extrap_jump_p"] == 0.0

    img = make_page(bow=14.4, cols=((0.08, 0.28), (0.61, 0.74)),
                    headers=3)
    out, info = dewarp_elastic(img, "auto")
    assert out is img
    assert info["diagnostics"]["failed_stage"] == "coverage"
    assert info["diagnostics"]["extrap_jump_p"] == 0.0

    img = make_page(width=1000, height=1200, bow=36,
                    cols=((0.08, 0.48), (0.86, 0.92)))
    out, info = dewarp_elastic(img, "auto")
    assert info["dewarp_reason"] == "applied", info["diagnostics"]
    assert out is not img
    assert info["diagnostics"]["extrap_jump_p"] < 0.50


def test_golden_bow_page_output_hash():
    """Golden output hash on the 18 px bow page (540x940, auto).

    The hash is only stable on amd64 with the pinned OpenCV/NumPy
    versions, so skip elsewhere instead of failing spuriously.
    """
    if platform.machine() not in ("x86_64", "AMD64"):
        pytest.skip("golden hash recorded on amd64")
    if cv2.__version__ != "5.1.0" or np.__version__ != "2.5.5":
        pytest.skip("golden hash recorded with OpenCV 5.1.0 / NumPy 2.5.5")
    pw, ph = 540, 940
    page = np.full((ph, pw, 3), (250, 250, 246), dtype=np.uint8)
    for i in range(13):
        y = 70 + i * 65
        x = 50
        while x < pw - 60:
            seg = 14 + (x * 7 + i * 13) % 22
            cv2.rectangle(page, (x, y), (x + seg, y + 11), (30, 30, 30), -1)
            x += seg + 10
    u = np.linspace(-1.0, 1.0, pw, dtype=np.float32)
    bow = 18.0 * (u * u)
    mx = np.ascontiguousarray(
        np.broadcast_to(np.arange(pw, dtype=np.float32)[None, :], (ph, pw)))
    my = np.ascontiguousarray(
        np.arange(ph, dtype=np.float32)[:, None] - bow[None, :])
    page = cv2.remap(page, mx, my, interpolation=cv2.INTER_LINEAR,
                     borderMode=cv2.BORDER_REPLICATE)
    out, info = dewarp_elastic(page, "auto")
    assert info["dewarp_effective"] == "elastic"
    assert hashlib.sha256(out.tobytes()).hexdigest() == "91b53b196e989c44ec6bd4f3601281f787d13addc35ec7ea49d5af7474ae8999"
