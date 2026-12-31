"""Fragment dewarp engine tests.

Synthetic arrays only: glyph-segment text rows on a plain page,
displaced by a known quadratic bend (in pkw, pixels per 1000 px of
page width) and/or a known skew.  No private or downloaded fixtures.
"""

from __future__ import annotations

import hashlib
import math
import platform
import sys
from pathlib import Path
from typing import Any

import cv2
import numpy as np
import pytest

WORKER_DIR = Path(__file__).resolve().parents[1]
REPO = WORKER_DIR.parent
for _p in (str(REPO), str(WORKER_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import engines.dewarp_fragment as dr  # noqa: E402
from engines.dewarp_fragment import dewarp_fragment  # noqa: E402

ONE_COLUMN = ((0.08, 0.92),)
# 35% empty centre; the columns still cover over half the width.
TWO_COLUMNS = ((0.06, 0.325), (0.675, 0.94))


def make_page(
    width: int = 1000,
    aspect: float = 1.8,
    bend_pkw: float = 0.0,
    skew_deg: float = 0.0,
    columns: tuple = ONE_COLUMN,
    text_h: int | None = None,
    pitch: int | None = None,
    ink: int = 30,
    gradient: tuple | None = None,
    stamp: bool = False,
    y_lo: float = 0.08,
    y_hi: float = 0.92,
) -> np.ndarray:
    """RGB page of glyph-segment rows, optionally bent/skewed.

    ``bend_pkw`` is the deviation D of spec step 7 (largest distance
    of the quadratic field from its mean over the text span), not
    the raw amplitude: for ``amp * u**2`` over ``u`` in
    [-0.84, 0.84] that deviation is 0.4704 * amp.  With
    ``gradient=(lo, hi)`` the background ramps lo->hi across the
    width and ``ink`` is the contrast below the local background;
    otherwise ``ink`` is the absolute grey value on a 250 page.
    The warp puts each text line at ``b + dy(x)``, the position the
    engine's sign convention expects to straighten.
    """
    height = int(round(width * aspect))
    if gradient is not None:
        ramp = np.linspace(gradient[0], gradient[1], width,
                           dtype=np.float32)
        img = np.repeat(
            np.clip(ramp, 0, 255).astype(np.uint8)[None, :, None],
            height, axis=0,
        )
        img = np.repeat(img, 3, axis=2).copy()
    else:
        img = np.full((height, width, 3), 250, dtype=np.uint8)
    th = text_h if text_h is not None else max(
        6, int(round(0.014 * width)))
    pt = pitch if pitch is not None else int(round(0.034 * width))
    y = int(round(y_lo * height))
    row = 0
    while y + th <= int(round(y_hi * height)):
        for cx0, cx1 in columns:
            x = int(round(cx0 * width))
            x_end = int(round(cx1 * width))
            seg_no = 0
            while x < x_end:
                seg = max(6, int(round(
                    (0.010 + 0.003 * ((x // 7 + row * 13 + seg_no * 7) % 3))
                    * width
                )))
                x2 = min(x_end, x + seg)
                if gradient is not None:
                    local = gradient[0] + (gradient[1] - gradient[0]) \
                        * x / max(1, width - 1)
                    value = max(0, int(round(local)) - ink)
                else:
                    value = ink
                cv2.rectangle(img, (x, y), (x2, y + th - 1),
                              (value, value, value), -1)
                x = x2 + max(3, int(round(0.007 * width)))
                seg_no += 1
        y += pt
        row += 1
    if stamp:
        centre = (int(0.82 * width), int(0.90 * height))
        radius = int(0.06 * width)
        cv2.circle(img, centre, radius, (200, 30, 30),
                   max(4, int(0.01 * width)))
        cv2.circle(img, centre, radius // 2, (200, 30, 30),
                   max(3, int(0.007 * width)))
    if bend_pkw or skew_deg:
        xs = np.arange(width, dtype=np.float64)
        u = 2.0 * xs / (width - 1) - 1.0
        amp = (bend_pkw / 1000.0 * width) / 0.4704 if bend_pkw else 0.0
        dy = amp * u * u + math.tan(math.radians(skew_deg)) \
            * (xs - width / 2.0)
        map_x = np.ascontiguousarray(np.broadcast_to(
            xs.astype(np.float32)[None, :], (height, width)))
        map_y = np.ascontiguousarray(
            (np.arange(height, dtype=np.float64)[:, None]
             - dy[None, :]).astype(np.float32))
        img = cv2.remap(img, map_x, map_y,
                        interpolation=cv2.INTER_LINEAR,
                        borderMode=cv2.BORDER_REPLICATE)
    return img


def _assert_applied(info: dict) -> None:
    assert info["dewarp_effective"] == "fragment"
    assert info["dewarp_reason"] == "applied"
    assert info["detail"] == ""
    assert info["after"] is not None


# --- flat pages -------------------------------------------
@pytest.mark.parametrize("columns", [ONE_COLUMN, TWO_COLUMNS],
                         ids=["one-column", "two-column"])
def test_flat_page_below_threshold_and_force_rejected(columns) -> None:
    img = make_page(columns=columns)
    out, info = dewarp_fragment(img, "auto")
    assert out is img
    assert info["dewarp_effective"] == "off"
    assert info["dewarp_reason"] == "below_threshold"
    assert info["after"] is None
    # Interface contract: exactly these keys, plain int/float values.
    assert set(info) == {"dewarp_effective", "dewarp_reason",
                         "detail", "before", "after"}
    assert set(info["before"]) == {
        "text_line_count", "baseline_max_dev_px", "baseline_curl_px",
        "baseline_skew_deg", "twist_score", "dev_p50_pkw",
        "dev_p90_pkw",
    }
    assert all(isinstance(v, (int, float))
               for v in info["before"].values())
    assert info["before"]["text_line_count"] >= 3

    out, info = dewarp_fragment(img, "force")
    assert out is img
    assert info["dewarp_effective"] == "off"
    assert info["dewarp_reason"] == "rejected_keep_better"
    assert info["detail"] == "gain"


# --- bend is resolution-independent in pkw -----------------
def test_bend_5pkw_applies_at_three_widths() -> None:
    devs = []
    for width in (600, 1100, 2000):
        img = make_page(width=width, bend_pkw=5.0)
        out, info = dewarp_fragment(img, "auto")
        _assert_applied(info)
        assert out is not img
        devs.append(info["before"]["dev_p50_pkw"])
    # Measured deviation agrees across widths within 15%.
    assert max(devs) <= 1.15 * min(devs), devs
    assert all(3.5 < d < 6.5 for d in devs), devs


# --- bend decision does not depend on aspect ---------------
def test_bend_same_decision_at_two_aspects() -> None:
    reasons = []
    for aspect in (1.4, 4.0):
        img = make_page(width=800, aspect=aspect, bend_pkw=5.0)
        _out, info = dewarp_fragment(img, "auto")
        reasons.append(info["dewarp_reason"])
    assert reasons == ["applied", "applied"]


# --- pure skew, both signs ---------------------------------
@pytest.mark.parametrize("skew", [0.9, -0.9])
def test_pure_skew_applied_and_sign_pinned(skew: float) -> None:
    img = make_page(skew_deg=skew)
    _out, info = dewarp_fragment(img, "auto")
    _assert_applied(info)
    assert info["before"]["baseline_skew_deg"] == pytest.approx(
        skew, abs=0.1)
    assert abs(info["after"]["baseline_skew_deg"]) <= 0.2


# --- dense two-column page ---------------------------------
def test_dense_two_column_bent_page_applies() -> None:
    # 14 px text, 4 px row gaps, 35% empty centre, bent 10 pkw.
    img = make_page(width=1000, aspect=1.6, bend_pkw=10.0,
                    columns=TWO_COLUMNS, text_h=14, pitch=18)
    _out, info = dewarp_fragment(img, "auto")
    _assert_applied(info)
    assert info["before"]["text_line_count"] >= 6


# --- pale text under a brightness gradient ------------------
def test_pale_text_under_gradient_applies() -> None:
    img = make_page(bend_pkw=8.0, ink=30, gradient=(205, 250))
    _out, info = dewarp_fragment(img, "auto")
    _assert_applied(info)


# --- abstentions -------------------------------------------
def _barcode_page() -> np.ndarray:
    img = np.full((1200, 800, 3), 250, dtype=np.uint8)
    rng = np.random.default_rng(3)
    x = 100
    while x < 700:
        w = int(rng.integers(3, 14))
        cv2.rectangle(img, (x, 300), (x + w, 700), (20, 20, 20), -1)
        x += w + int(rng.integers(3, 12))
    return img


def _table_frame_page() -> np.ndarray:
    img = np.full((1400, 900, 3), 250, dtype=np.uint8)
    cv2.rectangle(img, (100, 150), (800, 1250), (20, 20, 20), 4)
    for yy in range(150, 1251, 220):
        cv2.line(img, (100, yy), (800, yy), (20, 20, 20), 4)
    for xx in range(100, 801, 175):
        cv2.line(img, (xx, 150), (xx, 1250), (20, 20, 20), 4)
    return img


@pytest.mark.parametrize(
    "img,detail",
    [
        (np.full((1200, 800, 3), 250, dtype=np.uint8), "ink"),
        (np.zeros((1200, 800, 3), dtype=np.uint8), "ink"),
        (np.full((20, 20, 3), 250, dtype=np.uint8), "size"),
        (np.random.default_rng(7).integers(
            0, 255, (1200, 800, 3), dtype=np.uint8), "ink"),
        (_barcode_page(), "fragments"),
        (_table_frame_page(), "fragments"),
        (make_page(width=900, aspect=1.4, y_lo=0.45, y_hi=0.48),
         "coverage"),
    ],
    ids=["blank", "all-black", "20x20", "noise", "barcode-only",
         "table-frame-only", "one-text-line"],
)
def test_abstentions_return_input(img: np.ndarray, detail: str) -> None:
    out, info = dewarp_fragment(img, "auto")
    assert out is img
    assert info["dewarp_effective"] == "off"
    assert info["dewarp_reason"] == "insufficient_text_lines"
    assert info["detail"] == detail
    assert info["after"] is None
    assert info["before"]["text_line_count"] == 0


# --- local damage rejected on p90 ---------------------------
class _ForcedField:
    """dy = amp*u^2*w(v): w is +1 over the top rows (the correct
    straightening for the page's bend) and -1 over the bottom row
    group (bent the wrong way, doubling its deviation), joined by
    a smooth cosine transition so the geometry check still passes.
    """

    def __init__(self, amp: float, a_w: int, a_h: int,
                 v0: float = 0.3, v1: float = 0.6):
        self.amp = amp
        self.a_w = a_w
        self.a_h = a_h
        self.v0 = v0
        self.v1 = v1

    def _w(self, v: Any) -> tuple:
        t = np.clip((np.asarray(v, dtype=np.float64) - self.v0)
                    / (self.v1 - self.v0), 0.0, 1.0)
        dw = np.where(
            (t > 0.0) & (t < 1.0),
            -math.pi * np.sin(math.pi * t) / (self.v1 - self.v0),
            0.0,
        )
        return np.cos(math.pi * t), dw

    def dy_uv(self, u: Any, v: Any) -> Any:
        w, _dw = self._w(v)
        return self.amp * np.asarray(u, dtype=np.float64) ** 2 * w

    def d_dy_dy(self, u: Any, v: Any) -> Any:
        _w, dw = self._w(v)
        return (self.amp * np.asarray(u, dtype=np.float64) ** 2 * dw
                * (2.0 / (self.a_h - 1)))

    def __call__(self, x: Any, y: Any) -> Any:
        u = 2.0 * np.asarray(x, dtype=np.float64) / (self.a_w - 1) - 1.0
        v = 2.0 * np.asarray(y, dtype=np.float64) / (self.a_h - 1) - 1.0
        return self.dy_uv(u, v)


def test_local_damage_rejected_on_p90(monkeypatch) -> None:
    img = make_page(width=1000, bend_pkw=10.0)
    original_measure = dr._measure
    calls = [0]

    def measure_with_forced_field(gray_a, *, scale, full_h, min_rows,
                                  frozen=None):
        result = original_measure(
            gray_a, scale=scale, full_h=full_h, min_rows=min_rows,
            frozen=frozen)
        calls[0] += 1
        if calls[0] == 1 and not isinstance(result, dr._Abstain):
            # Match the forced field's amplitude to the fitted bend.
            amp = result.metrics["dev_p50_pkw"] / 0.4704
            result.field = _ForcedField(
                amp, gray_a.shape[1], gray_a.shape[0])
        return result

    monkeypatch.setattr(dr, "_measure", measure_with_forced_field)
    out, info = dewarp_fragment(img, "auto")
    assert out is img
    assert info["dewarp_reason"] == "rejected_keep_better"
    assert info["detail"] == "p90"
    before, after = info["before"], info["after"]
    assert after is not None
    # The median gain check passes on its own; only p90 fails, so
    # the rejection is the local damage, not a weak overall gain.
    assert after["dev_p50_pkw"] <= 0.67 * before["dev_p50_pkw"]
    assert before["dev_p50_pkw"] - after["dev_p50_pkw"] >= 1.0
    assert after["dev_p90_pkw"] > before["dev_p90_pkw"]


# --- each keep-better / geometry check fails alone ----------
class _StubField:
    """Constant dy and constant d(dy)/dy, for geometry failures."""

    def __init__(self, dy: float = 0.0, d_dy_dy: float = 0.0):
        self._dy = dy
        self._d_dy_dy = d_dy_dy

    def dy_uv(self, u: Any, v: Any) -> Any:
        return np.full(np.broadcast(u, v).shape, self._dy)

    def d_dy_dy(self, u: Any, v: Any) -> Any:
        return np.full(np.broadcast(u, v).shape, self._d_dy_dy)

    def __call__(self, x: Any, y: Any) -> Any:
        return np.full(np.broadcast(x, y).shape, self._dy)


def _metrics(**overrides: Any) -> dict:
    metrics = {
        "text_line_count": 20,
        "baseline_max_dev_px": 10.0,
        "baseline_curl_px": 9.0,
        "baseline_skew_deg": 0.5,
        "twist_score": 0.4,
        "dev_p50_pkw": 10.0,
        "dev_p90_pkw": 11.0,
    }
    metrics.update(overrides)
    return metrics


def _measurement(metrics: dict, sharpness: float = 100.0,
                 projection: float = 0.010,
                 field: Any = None) -> Any:
    return dr._Measurement(
        metrics=metrics,
        rows=int(metrics["text_line_count"]),
        sharpness=sharpness,
        projection=projection,
        frozen=dr._Frozen(
            threshold=20.0, kx=17, g=14.0, p=2, q=1,
            u_lo=-0.84, u_hi=0.84, v_lo=-0.8, v_hi=0.8),
        field=field if field is not None else _StubField(),
    )


# A passing after-measurement; each case breaks exactly one check.
_PASSING_AFTER = dict(dev_p50_pkw=5.0, dev_p90_pkw=5.5,
                      baseline_skew_deg=0.1)


@pytest.mark.parametrize(
    "after_over,after_sharpness,after_projection,detail",
    [
        # gain: median barely moves (p90 still improves)
        (dict(_PASSING_AFTER, dev_p50_pkw=9.0, dev_p90_pkw=9.5),
         90.0, 0.011, "gain"),
        # p90: median halves, tail grows
        (dict(_PASSING_AFTER, dev_p90_pkw=12.0), 90.0, 0.011, "p90"),
        # skew: worse than before and above the 0.2 deg floor
        (dict(_PASSING_AFTER, baseline_skew_deg=0.6),
         90.0, 0.011, "skew"),
        # lines: 15 rows kept of 20 (< 0.8 * 20)
        (dict(_PASSING_AFTER, text_line_count=15), 90.0, 0.011, "lines"),
        # sharpness: below 0.70 of before
        (dict(_PASSING_AFTER), 60.0, 0.011, "sharpness"),
        # projection: second witness goes backwards
        (dict(_PASSING_AFTER), 90.0, 0.009, "projection"),
    ],
    ids=["gain", "p90", "skew", "lines", "sharpness", "projection"],
)
def test_each_keep_better_check_fails_alone(
        monkeypatch, after_over, after_sharpness, after_projection,
        detail) -> None:
    before = _measurement(_metrics())
    after = _measurement(_metrics(**after_over),
                         sharpness=after_sharpness,
                         projection=after_projection)
    measurements = iter([before, after])
    monkeypatch.setattr(
        dr, "_measure",
        lambda gray_a, *, scale, full_h, min_rows, frozen=None:
            next(measurements))
    img = make_page(width=800)
    out, info = dewarp_fragment(img, "auto")
    assert out is img
    assert info["dewarp_reason"] == "rejected_keep_better"
    assert info["detail"] == detail
    assert info["after"] == after.metrics


@pytest.mark.parametrize(
    "field",
    [_StubField(dy=100.0), _StubField(d_dy_dy=0.7)],
    ids=["amplitude", "jacobian"],
)
def test_geometry_check_fails_alone(monkeypatch, field) -> None:
    # |dy| over 0.06*A, or 1 + d(dy)/dy outside [0.6, 1.6].  Only
    # the before measurement is stubbed: geometry rejection must
    # happen before any trial measurement.
    before = _measurement(_metrics(), field=field)
    measurements = iter([before])
    monkeypatch.setattr(
        dr, "_measure",
        lambda gray_a, *, scale, full_h, min_rows, frozen=None:
            next(measurements))
    img = make_page(width=800)
    out, info = dewarp_fragment(img, "auto")
    assert out is img
    assert info["dewarp_reason"] == "rejected_keep_better"
    assert info["detail"] == "geometry"
    assert info["after"] is None


# --- banded render, no full-page float32 map ---------------
def test_banded_render_matches_one_shot(monkeypatch) -> None:
    img = make_page(width=800, bend_pkw=8.0)
    original_remap = cv2.remap
    map_shapes: list = []

    def recording_remap(src, map_x, map_y, *args, **kwargs):
        map_shapes.append((map_x.shape, map_x.dtype, map_y.dtype))
        return original_remap(src, map_x, map_y, *args, **kwargs)

    monkeypatch.setattr(cv2, "remap", recording_remap)
    out, info = dewarp_fragment(img, "auto", want_field=True)
    _assert_applied(info)
    assert set(info) == {"dewarp_effective", "dewarp_reason",
                         "detail", "before", "after", "field"}
    # Every remap map (trial and final render) is a band of at most
    # 256 rows in float32, never the full page shape.
    assert map_shapes
    for shape, dtype_x, dtype_y in map_shapes:
        assert shape[0] <= 256
        assert shape != img.shape[:2]
        assert dtype_x == np.float32
        assert dtype_y == np.float32
    # One-shot remap with the same field agrees within 1 grey level.
    height, width = img.shape[:2]
    xs, ys = np.meshgrid(np.arange(width, dtype=np.float64),
                         np.arange(height, dtype=np.float64))
    map_x = np.ascontiguousarray(xs, dtype=np.float32)
    map_y = np.ascontiguousarray(ys + info["field"](xs, ys),
                                 dtype=np.float32)
    expected = original_remap(
        img, map_x, map_y, interpolation=cv2.INTER_LINEAR,
        borderMode=cv2.BORDER_REPLICATE)
    diff = np.abs(out.astype(np.int16) - expected.astype(np.int16))
    assert int(diff.max()) <= 1


# --- determinism -------------------------------------------
def test_two_runs_are_byte_identical() -> None:
    img = make_page(bend_pkw=8.0)
    out1, info1 = dewarp_fragment(img, "auto")
    out2, info2 = dewarp_fragment(img, "auto")
    _assert_applied(info1)
    assert out1.tobytes() == out2.tobytes()
    assert info1 == info2


# --- red stamp survives ------------------------------------
def test_red_stamp_pixel_retention() -> None:
    img = make_page(bend_pkw=8.0, stamp=True, y_hi=0.80)
    out, info = dewarp_fragment(img, "auto")
    _assert_applied(info)

    def red_pixels(page: np.ndarray) -> int:
        return int(((page[:, :, 0] > 150) & (page[:, :, 1] < 100)
                    & (page[:, :, 2] < 100)).sum())

    assert red_pixels(img) > 0
    assert red_pixels(out) >= 0.9 * red_pixels(img)


# --- check() propagation and per-band calls -----------------
def test_check_called_per_band_and_raises_propagate() -> None:
    img = make_page(width=800, bend_pkw=8.0)
    bands = math.ceil(img.shape[0] / 256)

    calls = [0]

    def counting_check() -> None:
        calls[0] += 1

    _out, info = dewarp_fragment(img, "auto", check=counting_check)
    _assert_applied(info)
    # At least once per band of the trial and of the final render.
    assert calls[0] >= 2 * bands
    total_calls = calls[0]

    # Raising on the last check call (the start of the final
    # render's last band) propagates out of dewarp_fragment.
    calls[0] = 0

    def raising_check() -> None:
        calls[0] += 1
        if calls[0] == total_calls:
            raise RuntimeError("deadline")

    with pytest.raises(RuntimeError, match="deadline"):
        dewarp_fragment(img, "auto", check=raising_check)
    assert calls[0] == total_calls

    # Directly: the banded renderer checks exactly once per band,
    # and a raise mid-render propagates.
    band_calls = [0]

    def band_check() -> None:
        band_calls[0] += 1
        if band_calls[0] == 3:
            raise RuntimeError("deadline")

    with pytest.raises(RuntimeError, match="deadline"):
        dr._remap_banded(
            img, lambda x, y: np.zeros(np.broadcast(x, y).shape),
            1.0, band_check)
    assert band_calls[0] == 3

    band_calls[0] = 0
    dr._remap_banded(
        img, lambda x, y: np.zeros(np.broadcast(x, y).shape),
        1.0, lambda: band_calls.__setitem__(0, band_calls[0] + 1))
    assert band_calls[0] == bands


# --- separable float32 band evaluation -----------------------
def test_map_y_band_matches_dy_uv() -> None:
    # Every (a, b) term present, fitted u/v ranges narrower than
    # the page so bands exercise the v clamp and the straight-line
    # u extrapolation (slope at the limit) on both sides.
    terms = dr._basis_terms(3, 2)
    coeffs = np.array([3.0, -2.0, 1.0,
                       5.0, 4.0, -3.0,
                       -2.0, 1.5, 0.5])
    frozen = dr._Frozen(
        threshold=20.0, kx=17, g=14.0, p=3, q=2,
        u_lo=-0.6, u_hi=0.55, v_lo=-0.5, v_hi=0.7)
    a_w, a_h = 1000, 1600
    field = dr._Field(coeffs, terms, frozen, a_w, a_h)
    for width in (1000, 1600, 4000):
        scale = a_w / width
        height = int(round(a_h / scale))
        # Bands covering the top v clamp, the interior and the
        # bottom v clamp, including a partial final band.
        for y0, y1 in [(0, 256), (height // 2, height // 2 + 256),
                       (height - 100, height)]:
            map_y = field.map_y_band(y0, y1, width, scale)
            assert map_y.dtype == np.float32
            assert map_y.shape == (y1 - y0, width)
            xs = np.arange(width, dtype=np.float64)
            ys = np.arange(y0, y1, dtype=np.float64)
            u = 2.0 * (xs * scale) / (a_w - 1) - 1.0
            v = 2.0 * (ys * scale) / (a_h - 1) - 1.0
            uu, vv = np.meshgrid(u, v)
            expected = ys[:, None] + field.dy_uv(uu, vv) / scale
            # Same math as the float64 per-pixel field, float32
            # rounding only.
            assert np.allclose(map_y, expected, atol=2e-3), (
                width, y0, float(np.max(np.abs(map_y - expected))))


# --- after-measurement abstention detail ---------------------
@pytest.mark.parametrize(
    "reason", ["ink", "fragments", "coverage", "rows", "residual"])
def test_after_abstention_carries_distinct_detail(
        monkeypatch, reason) -> None:
    # The trial measurement abstains: safe reject, after=None, and
    # detail is "after_<reason>" -- never an invented keep-better
    # check such as "gain" or "lines" that was not measured.
    before = _measurement(_metrics())
    measurements = iter([before, dr._Abstain(reason)])
    monkeypatch.setattr(
        dr, "_measure",
        lambda gray_a, *, scale, full_h, min_rows, frozen=None:
            next(measurements))
    img = make_page(width=800)
    out, info = dewarp_fragment(img, "auto")
    assert out is img
    assert info["dewarp_effective"] == "off"
    assert info["dewarp_reason"] == "rejected_keep_better"
    assert info["detail"] == "after_" + reason
    assert info["after"] is None
    assert info["before"] == before.metrics


# --- residual RMS uses final basis and weights ---------------
def test_joint_fit_rms_uses_final_basis_and_weights() -> None:
    # Strong v-dependent field, small page height and outliers, so
    # b/v_i and the Huber weights are still moving in the last
    # round: judging this fixture with the stale (previous-round)
    # basis/weights gives RMS 1.8107, the final model 1.7942.
    rng = np.random.default_rng(4)
    a_w, a_h, g = 400, 80, 4.0
    frags = []
    for b_true in np.linspace(0.12, 0.88, 8) * (a_h - 1):
        v = 2.0 * b_true / (a_h - 1) - 1.0
        x = np.linspace(30, 370, 12)
        u = 2.0 * x / (a_w - 1) - 1.0
        y = (b_true + 70.0 * u * v + 28.0 * u * u * v * v
             + rng.normal(0, 0.6, 12))
        y[2] += 20.0
        y[-3] -= 14.0
        frags.append({"x0": 30, "y0": int(b_true), "w": 340,
                      "x": x, "y": y})
    coeffs, terms, b, rms = dr._joint_fit(frags, 3, 2, g, a_w, a_h)
    # Recompute from the returned model alone: basis at the final
    # v_i (from the returned b), Huber weights from the final
    # residuals.
    xs = np.concatenate([f["x"] for f in frags])
    ys = np.concatenate([f["y"] for f in frags])
    idx = np.concatenate([
        np.full(len(f["x"]), i) for i, f in enumerate(frags)])
    u = 2.0 * xs / (a_w - 1) - 1.0
    v = (2.0 * b / (a_h - 1) - 1.0)[idx]
    basis = np.empty((len(xs), len(terms)), dtype=np.float64)
    for j, (a, bb) in enumerate(terms):
        basis[:, j] = np.power(u, a) * np.power(v, bb)
    resid = ys - (b[idx] + basis @ coeffs)
    delta = 0.15 * g
    abs_r = np.abs(resid)
    weights = np.where(abs_r <= delta, 1.0,
                       delta / np.maximum(abs_r, 1e-12))
    expected = float(np.sqrt(
        np.sum(weights * resid * resid) / np.sum(weights)))
    assert rms == pytest.approx(expected, rel=1e-12, abs=1e-12)


# --- row linking, anchors, text-only coverage ---------------------------
# Mechanism: fit 1 gives every wide fragment a free offset, so it
# only sees slopes inside each column and guesses the height
# difference across the gap; linking fragments into rows and
# refitting with one shared offset per row (fit 3) makes a height
# step between columns visible to the fit and the metrics.


def _linked_fragment(x0: int, y0: int, w: int, x: np.ndarray,
                     y: np.ndarray, g: float = 14.0) -> dict:
    return {"x0": x0, "y0": y0, "w": w, "thickness": g,
            "anchor": False, "x": x, "y": y}


def _linked_dy_true(u: Any, v: Any) -> Any:
    """Known quadratic field for the array tests."""
    return 18.0 * u * u + 3.0 * u * v


# Slope error does not leak across the gap (arrays).
def test_linked_slope_error_does_not_leak_across_gap() -> None:
    a_w, a_h, g = 1000, 1200, 14.0
    centres = [195.0, 804.0]  # item and price column centres
    row_bs = [180.0 + 40.0 * k for k in range(20)]
    wide = []
    for b_true in row_bs:
        v = 2.0 * b_true / (a_h - 1) - 1.0
        for cx in centres:
            x = np.linspace(cx - 125, cx + 125, 12)
            u = 2.0 * x / (a_w - 1) - 1.0
            # Known quadratic field, plus a false tilt of
            # 0.008 px/px inside each wide fragment (centred, so
            # it is pure slope with no offset of its own).
            y = (b_true + _linked_dy_true(u, v)
                 + 0.008 * (x - cx))
            wide.append(_linked_fragment(
                int(cx - 125), int(b_true), 251, x, y, g))

    fit1 = dr._joint_fit(wide, 2, 1, g, a_w, a_h)
    assert fit1 is not None
    linked = dr._linked_fit(wide, [], 2, 1, g, a_w, a_h)
    assert not isinstance(linked, dr._Abstain), linked
    # Every item row linked to its price row.
    assert len(linked.groups) == len(row_bs)
    assert all(len(group) == 2 for group in linked.groups)

    def height_diff_error(coeffs: Any, terms: list) -> float:
        # Corrected height of a column centre is its input height
        # minus the fitted field there; the item-to-price height
        # difference should come out zero for every row.
        errors = []
        for b_true in row_bs:
            v = 2.0 * b_true / (a_h - 1) - 1.0
            corrected = []
            for cx in centres:
                u = 2.0 * cx / (a_w - 1) - 1.0
                y_in = b_true + _linked_dy_true(u, v)
                corrected.append(
                    y_in - float(dr._poly(coeffs, terms, u, v)))
            errors.append(abs(corrected[1] - corrected[0]))
        return float(np.median(errors))

    err_fit1 = height_diff_error(fit1[0], fit1[1])
    err_fit3 = height_diff_error(linked.coeffs, linked.terms)
    # The false tilt is a constant slope inside both columns;
    # fit 1 absorbs it into a linear term carried across the gap
    # (about 0.008 * 609 px between centres), fit 3 cannot,
    # because the shared row offset contradicts it.
    assert err_fit1 > 2.0, err_fit1
    assert err_fit3 < 0.5 * err_fit1, (err_fit1, err_fit3)


def _linked_draw_row(img: np.ndarray, x0: int, x1: int, y: int,
                     th: int = 14) -> None:
    x = x0
    while x < x1:
        seg = min(13, x1 - x)
        cv2.rectangle(img, (x, y), (x + seg - 1, y + th - 1),
                      (30, 30, 30), -1)
        x += seg + 7


def _linked_page(columns_pitches: tuple, bend_pkw: float = 10.0,
                 rules: tuple = ()) -> np.ndarray:
    """1000x1600 page; each column is ((x0, x1), pitch) with 14 px
    text rows from y=180, optionally with full-width 4 px rules,
    warped by a quadratic bend (same convention as make_page)."""
    img = np.full((1600, 1000, 3), 250, dtype=np.uint8)
    for (x0, x1), pitch in columns_pitches:
        y = 180
        while y + 14 <= 1420:
            _linked_draw_row(img, x0, x1, y)
            y += pitch
    for ry in rules:
        cv2.rectangle(img, (60, ry), (939, ry + 3), (30, 30, 30), -1)
    if bend_pkw:
        height, width = img.shape[:2]
        xs = np.arange(width, dtype=np.float64)
        u = 2.0 * xs / (width - 1) - 1.0
        amp = (bend_pkw / 1000.0 * width) / 0.4704
        dy = amp * u * u
        map_x = np.ascontiguousarray(np.broadcast_to(
            xs.astype(np.float32)[None, :], (height, width)))
        map_y = np.ascontiguousarray(
            (np.arange(height, dtype=np.float64)[:, None]
             - dy[None, :]).astype(np.float32))
        img = cv2.remap(img, map_x, map_y,
                        interpolation=cv2.INTER_LINEAR,
                        borderMode=cv2.BORDER_REPLICATE)
    return img


# 10.4 test 2: unmatchable columns abstain with links.
def test_linked_unmatchable_columns_give_links() -> None:
    # Item rows 40 px apart, price rows 47 px apart: no row
    # matching is consistent down the page, so the engine must
    # refuse rather than line prices up with neighbouring items.
    img = _linked_page((((60, 380), 40), ((620, 940), 47)),
                       bend_pkw=10.0)
    out, info = dewarp_fragment(img, "auto")
    assert out is img
    assert info["dewarp_effective"] == "off"
    assert info["dewarp_reason"] == "insufficient_text_lines"
    assert info["detail"] == "links"
    assert info["after"] is None


# 10.4 test 3: short prices anchor their rows and the page applies.
def test_linked_short_prices_linked_and_applied() -> None:
    # Prices about 60 pkw wide (below the 0.08*A wide minimum, so
    # they only enter as anchors), bent 10 pkw.
    img = _linked_page((((60, 660), 34), ((720, 780), 34)),
                       bend_pkw=10.0)
    out, info = dewarp_fragment(img, "auto")
    _assert_applied(info)
    assert out is not img
    gray = cv2.cvtColor(img, cv2.COLOR_RGB2GRAY)
    measured = dr._measure(gray, scale=1.0, full_h=1600, min_rows=3)
    assert not isinstance(measured, dr._Abstain), measured
    item_rows = measured.metrics["text_line_count"]
    assert item_rows >= 10
    assert measured.linked_anchor_rows >= 0.8 * item_rows, (
        measured.linked_anchor_rows, item_rows)


# 10.4 test 4: dense columns with thin rules still abstain on
# coverage, because coverage counts text only.
def test_linked_dense_with_rules_gives_coverage() -> None:
    # Columns of 20% and 13% of the width, a 33% gap, and two
    # full-width thin rules, bent 10 pkw.  The rules span 88% of
    # the width but are 4 px thick against 14 px text, so they
    # must not make the page look covered.
    img = _linked_page((((60, 260), 22), ((590, 720), 22)),
                       bend_pkw=10.0, rules=(100, 1500))
    out, info = dewarp_fragment(img, "auto")
    assert out is img
    assert info["dewarp_effective"] == "off"
    assert info["dewarp_reason"] == "insufficient_text_lines"
    assert info["detail"] == "coverage"
    assert info["after"] is None


# 10.4 test 5: fragments that overlap in x never share a row.
def test_linked_no_false_joins_for_x_overlapping_fragments() -> None:
    # A-B and B-C link cleanly; D's candidate pair is B, but D
    # overlaps C in x, so joining D to the {A, B, C} row would
    # put two x-overlapping fragments (C and D) in one row and
    # must be refused.
    frags = [
        {"x0": 0, "y0": 0, "w": 300},
        {"x0": 300, "y0": 10, "w": 300},
        {"x0": 600, "y0": 20, "w": 400},
        {"x0": 900, "y0": 30, "w": 300},
    ]
    pairs = dr._candidate_pairs(frags, np.zeros(4), 40.0)
    assert (0.0, 1, 3) in pairs  # D really does candidate-link to B
    groups = dr._link_rows(frags, pairs, 40.0)
    assert groups == [[0, 1, 2], [3]]
    for group in groups:
        for a in group:
            for b_ in group:
                if a < b_:
                    overlap = (
                        min(frags[a]["x0"] + frags[a]["w"],
                            frags[b_]["x0"] + frags[b_]["w"])
                        - max(frags[a]["x0"], frags[b_]["x0"]))
                    assert overlap <= 0


# 10.4 test 6: a single column with no candidate pairs gives the
# same field as fit 1.
def test_linked_single_column_field_matches_fit1() -> None:
    a_w, a_h, g = 1000, 1200, 14.0
    wide = []
    for k in range(20):
        b_true = 180.0 + 40.0 * k
        v = 2.0 * b_true / (a_h - 1) - 1.0
        x = np.linspace(70, 930, 24)
        u = 2.0 * x / (a_w - 1) - 1.0
        y = b_true + _linked_dy_true(u, v)
        wide.append(_linked_fragment(70, int(b_true), 861, x, y, g))
    fit1 = dr._joint_fit(wide, 2, 1, g, a_w, a_h)
    assert fit1 is not None
    linked = dr._linked_fit(wide, [], 2, 1, g, a_w, a_h)
    assert not isinstance(linked, dr._Abstain), linked
    assert linked.pairs == []
    assert float(np.max(np.abs(linked.coeffs - fit1[0]))) <= 1e-9
    assert float(np.max(np.abs(linked.row_b - fit1[2]))) <= 1e-9


# After measurement: the same linking sequence runs
# with the pitch frozen from the before measurement, and an after
# links failure surfaces as after_links.
def test_linked_after_links_detail(monkeypatch) -> None:
    img_ok = _linked_page((((60, 660), 34), ((720, 780), 34)),
                          bend_pkw=10.0)
    before = dr._measure(
        cv2.cvtColor(img_ok, cv2.COLOR_RGB2GRAY),
        scale=1.0, full_h=1600, min_rows=3)
    assert not isinstance(before, dr._Abstain), before
    assert before.frozen.pitch == pytest.approx(34.0, abs=1.0)
    img_bad = _linked_page((((60, 380), 40), ((620, 940), 47)),
                           bend_pkw=10.0)
    after = dr._measure(
        cv2.cvtColor(img_bad, cv2.COLOR_RGB2GRAY),
        scale=1.0, full_h=1600, min_rows=0, frozen=before.frozen)
    assert isinstance(after, dr._Abstain)
    assert after.detail == "links"

    measurements = iter([_measurement(_metrics()), dr._Abstain("links")])
    monkeypatch.setattr(
        dr, "_measure",
        lambda gray_a, *, scale, full_h, min_rows, frozen=None:
            next(measurements))
    img = make_page(width=800)
    out, info = dewarp_fragment(img, "auto")
    assert out is img
    assert info["dewarp_reason"] == "rejected_keep_better"
    assert info["detail"] == "after_links"
    assert info["after"] is None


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
    out, info = dewarp_fragment(page, "auto")
    assert info["dewarp_effective"] == "fragment"
    assert hashlib.sha256(out.tobytes()).hexdigest() == "aec243085ddc1c23f306902aa0adaaf28333170dc51a2c5e8755814470fe0c79"
