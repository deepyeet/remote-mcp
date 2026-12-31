"""scan_process op (U2.3): document photo -> rectified scan variants.

Locked defaults (maintainer default-lock, Plan v3; do not relitigate here):

- Classical multi-strategy corner ensemble + EdgeSnap + glyph-row /
  border / agreement abstention (ported from
  ``benchmarks/prototypes/corners.py``, thresholds frozen on tune) is
  the fallback / cross-check ONLY, never the sole real-photo detector.
- DocAligner (``lcnet100`` default, ``fastvit_t8`` selectable
  internally; the frozen input schema carries no model selector) runs
  as ``docaligner_mode: "advisory_crosscheck"`` on the pinned ONNX
  from the verified models mount (SHA-256 checked against
  ``deploy/doc-worker/models/MANIFEST.sha256`` via the registry
  machinery before the session is created; zero downloads, no pip
  package):
    * agreement (classical valid + DocAligner valid + polygon
      IoU >= 0.92 + EdgeSnap passes + neither quad touches the
      image border) accepts the snapped quad with the higher edge
      support; a border-touching quad may be a cropped page, so
      agreement alone never auto-accepts it;
    * classical abstains + DocAligner valid -> ``needs_review``
      with an overlay carrying the DocAligner quad, NEVER a
      unilateral auto-crop;
    * a strong-peak DocAligner prediction whose geometry falls
      outside the classical gates (tall receipt aspect up to ~8,
      wide aspect down to ~1/8, full-frame area up to the whole
      frame) is a review-only candidate: ``needs_review`` with
      candidate quad + overlay, never an auto-crop and never
      ``no_document``. Only weak peaks on both detectors (or
      geometry beyond even the relaxed prediction bounds) stay
      ``no_document``;
    * disagreement (IoU < 0.92), a weak DocAligner heatmap peak, or
      an EdgeSnap failure vetoes a silent classical crop into
      review. A review/abstain page contributes no variant page.
- Archival-colour luminance-ratio master (hue/stamp preserving),
  Sauvola derivative-only, classical baseline-mesh dewarp
  (``cv2.remap`` vertical baseline straightening with strict
  keep-better gate on ``auto`` and ``force``; ``off`` disables;
  UVDoc neural dewarp remains deferred), single perspective
  resampling, tall-receipt aspect preserved in a PDF whose JPEG
  page streams are embedded without recompression.
- Originals are immutable: sources are artifact-id-only, symlink
  components are refused, content hashes are verified before any
  decoder runs, and every derivative carries provenance (sidecar
  manifest artifact + PDF/PNG metadata). Low confidence abstains
  to review; a batch with no document at all fails ``no_document``.
- ``profile: "book"`` (v1.1, U3.4) scans each input as one book
  page with the same geometry/ensemble gates; two-up spread
  splitting and blank-page detection are recipe-level steps in
  ``book_scan``, never a silent reinterpretation here.

The frozen input schema has no ``docaligner_mode`` field, so the
mode is a locked internal constant recorded in provenance, not a
caller knob. DocAligner peak thresholds below were recalibrated on
``tune/`` in U2.0c (letterbox preprocessing; see MODELS) and are
frozen in ``benchmarks/preregistration-v3-supp.json`` before the
supplementary held-out score; promotion to ``primary_ensemble``
remains gated on that score plus maintainer adjudication.

Only synthetic fixtures are used in tests; nothing here reads host
paths, follows embedded content, or touches the network.
"""

import hashlib
import io
import json
import math
import os
import re
import sys
import time
from pathlib import Path
from typing import Any

OP_SPEC = {"tool": "scan_process", "slot": "heavy"}

# --- supervisor/registry imports (package layout or flat layout) ----
_HERE = Path(__file__).resolve().parent
for _p in (str(_HERE.parent.parent), str(_HERE.parent)):
    if _p not in sys.path:
        sys.path.insert(0, _p)
try:
    from worker import registry as _registry
except ImportError:  # flat layout: worker/ itself on sys.path
    import registry as _registry  # type: ignore[no-redef]

# OpError identity matters: the supervisor child runs supervisor.py as
# __main__ and catches __main__.OpError around run(ctx). Importing
# worker.supervisor here would load a second copy whose OpError is a
# different class, so structured errors would degrade to
# worker_crashed. Prefer the __main__ class when present.
import __main__ as _main_module

if hasattr(_main_module, "OpError") and hasattr(_main_module, "OpContext"):
    OpError = _main_module.OpError
else:
    try:
        from worker.supervisor import OpError
    except ImportError:
        from supervisor import OpError  # type: ignore[no-redef]

# --- locked constants -------------------------------------------------
DOCALIGNER_MODE = "advisory_crosscheck"
# model_name -> (manifest filename, capability name, mean, std).
# Preprocessing was recalibrated on tune/ only in U2.0c
# (2026-12-26, 150 tune receipt fixtures, both backbones): the
# original squash-resize + ImageNet normalization localized only
# 76/150 lcnet100 quads at IoU >= 0.92 (light backgrounds collapsed
# to weak peaks); aspect-preserving letterbox to 256x256 RGB with
# 0.5/0.5 normalization localizes 149/150 (lcnet100, mean IoU
# 0.984) and 130/150 (fastvit_t8, mean IoU 0.930). Letterbox +
# 0.5/0.5 is therefore frozen for both backbones; the pad colour is
# the normalization mean so padded pixels are exactly zero after
# normalization. Heatmap output is [1, 4, 128, 128], TL/TR/BR/BL.
MODELS = {
    "lcnet100": (
        "lcnet100_h_e_bifpn_256_fp32.onnx",
        "docaligner-lcnet100",
        (0.5, 0.5, 0.5),
        (0.5, 0.5, 0.5),
    ),
    "fastvit_t8": (
        "fastvit_t8_h_e_bifpn_256_fp32.onnx",
        "docaligner-fastvit-t8",
        (0.5, 0.5, 0.5),
        (0.5, 0.5, 0.5),
    ),
}
DEFAULT_MODEL = "lcnet100"
AGREEMENT_IOU = 0.92
DOCALIGNER_MIN_PEAK = 0.35
DOCALIGNER_MEAN_PEAK = 0.50
EDGESNAP_MIN_SUPPORT = 0.20

# Prediction geometry is deliberately separate from the classical
# gates in _valid_quad (area 0.06..0.88, aspect 0.45..4.6, frozen on
# tune): a strong-peak prediction outside those gates but inside
# these relaxed bounds (tall receipt aspect up to 8, wide down to
# 1/8, full-frame area) is a review-only candidate, never an
# auto-crop and never no_document.
PREDICTION_MIN_AREA_FRAC = 0.02
PREDICTION_MAX_AREA_FRAC = 1.0
PREDICTION_MIN_ASPECT = 0.125
PREDICTION_MAX_ASPECT = 8.0
PREDICTION_MIN_SIDE_PX = 24.0

# Human quad-override bounds: wider than the classical gates (a
# person may confirm a full-frame or tall-receipt page the ensemble
# abstains on) but still a sane document, never a sliver. Chosen:
# area 0.03..1.0 of the frame, aspect 0.125..8.0, every side
# >= 32 px, strictly convex clockwise starting at the top-left
# (minimum x+y) corner.
OVERRIDE_MIN_AREA_FRAC = 0.03
OVERRIDE_MIN_ASPECT = 0.125
OVERRIDE_MAX_ASPECT = 8.0
OVERRIDE_MIN_SIDE_PX = 32.0

# Classical ensemble thresholds frozen on tune (prototype parity).
CONF_ACCEPT = 0.62
CONF_REVIEW = 0.38
EXPAND_PX = 1.5

PROFILES = ("receipt", "photo", "form", "manual", "book")
VARIANTS = ("archival_color", "enhanced_gray", "bw_sauvola", "rectified_raw")
SAUVOLA_K = 0.2
PDF_DPI = 300

# Classical baseline-mesh dewarp + twist/border-clip quality.
DEWARP_ANALYZE_MAX_W = 1000
DEWARP_MIN_LINES_AUTO = 3
DEWARP_MIN_LINES_FORCE = 2
DEWARP_AUTO_MIN_DEV_PX = 6.0
DEWARP_AUTO_MIN_DEV_FRAC = 0.004   # 0.4% of full page height
DEWARP_AUTO_MIN_SKEW_DEG = 1.2
DEWARP_MAX_SHIFT_FRAC = 0.05       # cap |dy| <= 5% of page height
DEWARP_MIN_JACOBIAN_Y = 0.5        # 1 + d(dy)/dy >= 0.5 prevents folding/tearing
DEWARP_KEEP_BETTER_RATIO = 0.75    # >= 25% reduction in baseline_max_dev_px
DEWARP_KEEP_BETTER_MIN_PX = 2.0    # and >= 2.0 px absolute reduction
DEWARP_KEEP_MIN_LINE_RATIO = 0.80  # retain >= 80% of wide text lines
DEWARP_KEEP_MIN_SHARP_RATIO = 0.70 # retain >= 70% Laplacian sharpness
DEWARP_GRID_N = 32
BORDER_CLIP_STRIP_PX = 8
BORDER_CLIP_INK_RATIO_WARN = 0.15

MAX_INPUT_BYTES = 256 << 20
MAX_SOURCES = 100
MAX_PAGES = 100
MAX_DECODE_PIXELS = 40_000_000
MAX_TOTAL_PIXELS = 240_000_000
MAX_OUTPUT_PIXELS = 40_000_000
MAX_OUTPUT_DIM = 12000
MAX_PRODUCED_BYTES = 512 << 20
DETECT_MAX_DIM = 1600

_ARTIFACT_RE = re.compile(r"\Asha256:[0-9a-f]{64}\Z")
_JOB_RE = re.compile(r"\Ajob_[A-Za-z0-9_-]{8,64}\Z")


def _fail(code: str, message: str, hint: str = None) -> None:
    raise OpError(code, message, hint=hint)


class _Deadline:
    def __init__(self, ctx: Any) -> None:
        raw = getattr(ctx, "deadline_ms", 25000)
        if isinstance(raw, bool) or not isinstance(raw, (int, float)) \
                or not math.isfinite(raw) or raw <= 0:
            raw = 25000
        budget = float(raw) / 1000.0
        # Reserve a slice for serialization/return (1 s on a normal
        # budget, proportionally less on a short one so a short
        # deadline still binds); the supervisor killpg deadline is
        # the hard backstop either way.
        reserve = min(1.0, budget * 0.1)
        self.end = time.monotonic() + max(0.0, budget - reserve)

    def check(self) -> None:
        if time.monotonic() > self.end:
            _fail("timeout", "operation deadline exceeded")


def _job_id(ctx: Any) -> str:
    # The child request carries no job_id field; the supervisor's
    # staging dir is jobs/<job_id>/staging, the only channel.
    name = Path(ctx.staging_dir).parent.name
    if _JOB_RE.match(name):
        return name
    _fail("worker_crashed", "job id unavailable from staging layout")


# --- artifact source resolution (inspect.py pattern, U2.2) ----------
class _Source:
    def __init__(self, artifact_id: str, path: Path, size: int) -> None:
        self.artifact_id = artifact_id
        self.path = path
        self.size = size


def _resolve_source(ctx: Any, source: Any) -> _Source:
    if not isinstance(source, str) or not _ARTIFACT_RE.match(source):
        _fail(
            "validation_failed",
            "source must be an artifact_id (sha256:<64hex>); "
            "host paths are normalized by the host before dispatch",
        )
    digest = source[len("sha256:"):]
    artifacts_dir = Path(ctx.artifacts_dir)
    path = artifacts_dir / "sha256" / digest[:2] / digest
    cursor = artifacts_dir
    for part in ("sha256", digest[:2], digest):
        cursor = cursor / part
        if cursor.is_symlink():
            _fail("path_outside_roots", "artifact blob path is a symlink")
    try:
        st = path.stat()
    except OSError:
        _fail("validation_failed", "artifact not found in docstore")
    if not path.is_file():
        _fail("validation_failed", "artifact is not a regular file")
    if st.st_size > MAX_INPUT_BYTES:
        _fail("resource_limit", "artifact exceeds the 256 MiB input cap")
    hasher = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            hasher.update(chunk)
    if hasher.hexdigest() != digest:
        _fail(
            "validation_failed",
            "artifact content does not match its artifact_id",
        )
    return _Source(source, path, st.st_size)


def _sniff(path: Path) -> str:
    """Magic-byte sniffing; extensions are never trusted."""
    with path.open("rb") as fh:
        head = fh.read(32)
    if head.startswith(b"%PDF-"):
        return "pdf"
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if head.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if head.startswith((b"GIF87a", b"GIF89a")):
        return "image/gif"
    if head[:4] == b"RIFF" and head[8:12] == b"WEBP":
        return "image/webp"
    if head.startswith((b"II*\x00", b"MM\x00*")):
        return "image/tiff"
    if head.startswith(b"BM"):
        return "image/bmp"
    if head[4:8] == b"ftyp" and head[8:12] in (
        b"heic", b"heix", b"hevc", b"mif1", b"msf1", b"heim",
    ):
        return "image/heic"
    return "unknown"


# --- geometry (prototype parity: benchmarks/prototypes/corners.py) --
def _order_quad(pts: Any) -> Any:
    import numpy as np

    pts = np.asarray(pts, dtype=np.float64).reshape(4, 2)
    centre = pts.mean(axis=0)
    angles = np.arctan2(pts[:, 1] - centre[1], pts[:, 0] - centre[0])
    ordered = pts[np.argsort(angles)]
    start = int(np.argmin(ordered.sum(axis=1)))
    ordered = np.roll(ordered, -start, axis=0)
    area = 0.5 * np.sum(
        ordered[:, 0] * np.roll(ordered[:, 1], -1)
        - np.roll(ordered[:, 0], -1) * ordered[:, 1]
    )
    if area < 0:
        ordered = ordered[[0, 3, 2, 1]]
    return ordered


def _quad_area(quad: Any) -> float:
    import numpy as np

    q = np.asarray(quad, dtype=np.float64)
    return abs(
        0.5
        * np.sum(
            q[:, 0] * np.roll(q[:, 1], -1)
            - np.roll(q[:, 0], -1) * q[:, 1]
        )
    )


def _valid_quad(quad: Any, shape: Any) -> bool:
    import numpy as np

    h, w = shape[:2]
    if quad is None or len(quad) != 4:
        return False
    if not np.all(np.isfinite(np.asarray(quad, dtype=np.float64))):
        return False
    frac = _quad_area(quad) / float(h * w)
    if not 0.06 <= frac <= 0.88:
        return False
    q = _order_quad(quad)
    sides = [float(np.linalg.norm(q[(i + 1) % 4] - q[i])) for i in range(4)]
    if min(sides) < 40:
        return False
    width = (sides[0] + sides[2]) / 2
    height = (sides[1] + sides[3]) / 2
    if width <= 0 or not 0.45 <= height / width <= 4.6:
        return False
    crosses = []
    for i in range(4):
        a = q[i] - q[i - 1]
        b = q[(i + 1) % 4] - q[i]
        crosses.append(a[0] * b[1] - a[1] * b[0])
    return all(c > 0 for c in crosses) or all(c < 0 for c in crosses)


def _quad_geometry(quad: Any, shape: Any) -> Any:
    """Ordered quad + (area_frac, aspect, min_side) or None.

    None means the quad is not a usable convex quadrilateral at
    all: wrong shape, non-finite or boolean coordinates, duplicate
    points, or non-convex / self-intersecting. Aspect is
    height/width from mean opposite sides, as in _valid_quad.
    """
    import numpy as np

    h, w = shape[:2]
    if quad is None or h <= 0 or w <= 0:
        return None
    try:
        raw = np.asarray(quad, dtype=np.float64)
    except (TypeError, ValueError):
        return None
    if raw.shape != (4, 2) or not np.all(np.isfinite(raw)):
        return None
    if len({(float(x), float(y)) for x, y in raw}) != 4:
        return None
    q = _order_quad(raw)
    crosses = []
    for i in range(4):
        a = q[i] - q[i - 1]
        b = q[(i + 1) % 4] - q[i]
        crosses.append(a[0] * b[1] - a[1] * b[0])
    if not all(c > 0 for c in crosses):
        return None
    sides = [float(np.linalg.norm(q[(i + 1) % 4] - q[i])) for i in range(4)]
    width = (sides[0] + sides[2]) / 2
    height = (sides[1] + sides[3]) / 2
    if width <= 0 or height <= 0:
        return None
    return q, _quad_area(q) / float(h * w), height / width, min(sides)


def _prediction_geometry(quad: Any, shape: Any) -> tuple:
    """Classify a DocAligner quad: standard | relaxed_review | invalid.

    ``standard`` also passes the classical _valid_quad gates and
    may take part in agreement auto-accept. ``relaxed_review``
    (tall/wide/full-frame) is a review-only candidate. Anything
    else is not a document candidate at all. Returns
    (tier, ordered_quad_or_None); the ordered quad is clipped to
    the frame so a review candidate always satisfies the canonical
    quad contract (coordinates >= 0, within bounds).
    """
    import numpy as np

    geom = _quad_geometry(quad, shape)
    if geom is None:
        return "invalid", None
    q, frac, aspect, min_side = geom
    h, w = shape[:2]
    clipped = np.clip(q, [0.0, 0.0], [float(w), float(h)])
    if _valid_quad(q, shape):
        return "standard", clipped
    if (
        PREDICTION_MIN_AREA_FRAC <= frac <= PREDICTION_MAX_AREA_FRAC
        and PREDICTION_MIN_ASPECT <= aspect <= PREDICTION_MAX_ASPECT
        and min_side >= PREDICTION_MIN_SIDE_PX
    ):
        return "relaxed_review", clipped
    # Beyond even the relaxed bounds: not a candidate, but the
    # clipped quad is still returned for overlay/provenance.
    return "invalid", clipped


def _clip_quad(quad: Any, shape: Any) -> Any:
    """Clip a quad's points into the frame (review candidates must
    never carry negative / out-of-bounds coordinates)."""
    import numpy as np

    if quad is None:
        return None
    h, w = shape[:2]
    q = np.asarray(quad, dtype=np.float64)
    if q.shape != (4, 2) or not np.all(np.isfinite(q)):
        return None
    return np.clip(q, [0.0, 0.0], [float(w), float(h)])


def _is_canonical_quad(quad: Any) -> bool:
    """Canonical TL-start contract for review candidate quads:
    strictly convex clockwise, first point is the minimum x+y
    corner, x0 < x1 and y0 < y3, coordinates finite and >= 0.
    Mirrors worker/proto.py validate_quad; a candidate that fails
    it is omitted from the review item (the overlay and manifest
    still carry it) rather than failing the whole job."""
    import numpy as np

    if quad is None:
        return False
    try:
        q = np.asarray(quad, dtype=np.float64)
    except (TypeError, ValueError):
        return False
    if q.shape != (4, 2) or not np.all(np.isfinite(q)) or (q < 0).any():
        return False
    if len({(float(x), float(y)) for x, y in q}) != 4:
        return False
    for i in range(4):
        p0, p1, p2 = q[i], q[(i + 1) % 4], q[(i + 2) % 4]
        cross = (p1[0] - p0[0]) * (p2[1] - p1[1]) \
            - (p1[1] - p0[1]) * (p2[0] - p1[0])
        if not cross > 0:
            return False
    sums = q.sum(axis=1)
    if sums[0] > sums[1:].min():
        return False
    return bool(q[0][0] < q[1][0] and q[0][1] < q[3][1])


def _quad_list(quad: Any) -> Any:
    if quad is None:
        return None
    try:
        points = [[float(x), float(y)] for x, y in quad]
    except (TypeError, ValueError):
        return None
    if len(points) != 4 or not all(
        math.isfinite(v) for point in points for v in point
    ):
        return None
    return [[round(x, 2), round(y, 2)] for x, y in points]


def _iou(a: Any, b: Any, shape: Any) -> float:
    """Polygon IoU rasterized at bounded resolution (deterministic)."""
    import cv2
    import numpy as np

    h, w = shape[:2]
    scale = min(1.0, 1024.0 / max(h, w))
    size = (max(1, int(round(h * scale))), max(1, int(round(w * scale))))
    masks = []
    for poly in (a, b):
        mask = np.zeros(size, dtype=np.uint8)
        pts = np.round(np.asarray(poly, dtype=np.float64) * scale)
        cv2.fillPoly(mask, [pts.astype(np.int32)], 1)
        masks.append(mask.astype(bool))
    union = int((masks[0] | masks[1]).sum())
    return float((masks[0] & masks[1]).sum()) / union if union else 0.0


def _expand_quad(quad: Any, px: float = EXPAND_PX) -> Any:
    import numpy as np

    q = np.asarray(quad, dtype=np.float64)
    centre = q.mean(axis=0)
    norms = np.maximum(
        1e-9, np.linalg.norm(q - centre, axis=1, keepdims=True)
    )
    return q + (q - centre) / norms * px


# --- classical ensemble ----------------------------------------------
def _quad_from_contour(contour: Any) -> Any:
    import cv2

    hull = cv2.convexHull(contour)
    peri = cv2.arcLength(hull, True)
    for eps in (0.01, 0.015, 0.02, 0.03, 0.04, 0.06):
        approx = cv2.approxPolyDP(hull, eps * peri, True)
        if len(approx) == 4:
            return _order_quad(approx.reshape(4, 2))
    rect = cv2.minAreaRect(hull)
    return _order_quad(cv2.boxPoints(rect))


def _largest_contour_quad(mask: Any, shape: Any) -> Any:
    import cv2
    import numpy as np

    mask = cv2.morphologyEx(mask, cv2.MORPH_CLOSE, np.ones((5, 5), np.uint8))
    mask = cv2.morphologyEx(mask, cv2.MORPH_OPEN, np.ones((3, 3), np.uint8))
    contours, _ = cv2.findContours(
        mask, cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_SIMPLE
    )
    if not contours:
        return None
    contour = max(contours, key=cv2.contourArea)
    if cv2.contourArea(contour) < 0.05 * shape[0] * shape[1]:
        return None
    quad = _quad_from_contour(contour)
    return quad if _valid_quad(quad, shape) else None


def _otsu_quad(channel: Any, shape: Any) -> Any:
    import cv2
    import numpy as np

    blur = cv2.GaussianBlur(channel, (5, 5), 0)
    thresh, _ = cv2.threshold(
        blur, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU
    )
    thresh = float(min(max(thresh, 170), 246))
    mask = (blur > thresh).astype(np.uint8) * 255
    return _largest_contour_quad(mask, shape)


def _canny_quad(gray: Any, shape: Any) -> Any:
    import cv2
    import numpy as np

    edges = cv2.Canny(cv2.GaussianBlur(gray, (5, 5), 0), 40, 120)
    edges = cv2.dilate(edges, np.ones((3, 3), np.uint8), iterations=1)
    contours, _ = cv2.findContours(
        edges, cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_SIMPLE
    )
    for contour in sorted(contours, key=cv2.contourArea, reverse=True)[:6]:
        if cv2.contourArea(contour) < 0.05 * shape[0] * shape[1]:
            continue
        quad = _quad_from_contour(contour)
        if _valid_quad(quad, shape):
            return quad
    return None


def _candidate_quads(img: Any) -> dict:
    import cv2
    import numpy as np

    gray = cv2.cvtColor(img, cv2.COLOR_RGB2GRAY)
    whiteness = img.min(axis=2)
    out = {}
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
            out["whiteness_%d" % t] = quad
    return out


def _edge_support(img: Any, quad: Any) -> float:
    import cv2
    import numpy as np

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


def _warp_to_rect(img: Any, quad: Any) -> Any:
    """Single composed perspective resampling to an upright rect."""
    import cv2
    import numpy as np

    q = np.asarray(quad, dtype=np.float32).reshape(4, 2)
    width = int(round(max(np.linalg.norm(q[1] - q[0]),
                          np.linalg.norm(q[2] - q[3]))))
    height = int(round(max(np.linalg.norm(q[3] - q[0]),
                           np.linalg.norm(q[2] - q[1]))))
    width = max(1, width)
    height = max(1, height)
    if width > MAX_OUTPUT_DIM or height > MAX_OUTPUT_DIM:
        _fail("resource_limit", "rectified page dimension exceeds cap")
    if width * height > MAX_OUTPUT_PIXELS:
        _fail("resource_limit", "rectified page pixel count exceeds cap")
    dst = np.array(
        [[0, 0], [width - 1, 0], [width - 1, height - 1], [0, height - 1]],
        dtype=np.float32,
    )
    mat = cv2.getPerspectiveTransform(q, dst)
    return cv2.warpPerspective(
        img, mat, (width, height),
        flags=cv2.INTER_LINEAR, borderMode=cv2.BORDER_REPLICATE,
    )


def _interior_text_rows(img: Any, quad: Any) -> int:
    import cv2
    import numpy as np

    warped = _warp_to_rect(img, quad)
    gray = cv2.cvtColor(warped, cv2.COLOR_RGB2GRAY)
    bh, bw = max(2, gray.shape[0] // 25), max(2, gray.shape[1] // 25)
    if gray.shape[0] > 2 * bh and gray.shape[1] > 2 * bw:
        inner = gray[bh:-bh, bw:-bw]
    else:
        inner = gray
    if inner.size == 0:
        return 0
    paper = float(np.percentile(inner, 85))
    best = 0
    for depth in (45, 110):
        ink = (inner < paper - depth).astype(np.uint8)
        count, _labels, stats, centroids = cv2.connectedComponentsWithStats(
            ink, connectivity=8
        )
        ys = []
        for i in range(1, count):
            _x, _y, w, h, area = stats[i]
            if (
                6 <= area <= 900 and 4 <= h <= 60 and 2 <= w <= 72
                and area >= 0.12 * w * h
            ):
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


def _edge_snap(img: Any, quad: Any, search_px: int = 6) -> Any:
    """EdgeSnapCornerRefiner: offset each edge along its normal to
    the strongest gradient ridge, intersect adjacent edge lines.
    Falls back to the input quad if the snapped quad is invalid."""
    import cv2
    import numpy as np

    quad = np.asarray(quad, dtype=np.float64)
    gray = cv2.cvtColor(img, cv2.COLOR_RGB2GRAY).astype(np.float32)
    gx = cv2.Sobel(gray, cv2.CV_32F, 1, 0, ksize=3)
    gy = cv2.Sobel(gray, cv2.CV_32F, 0, 1, ksize=3)
    mag = cv2.GaussianBlur(np.hypot(gx, gy), (3, 3), 0)
    h, w = mag.shape
    centre = quad.mean(axis=0)
    lines = []
    for i in range(4):
        p0 = quad[i].astype(np.float64)
        p1 = quad[(i + 1) % 4].astype(np.float64)
        direction = p1 - p0
        direction /= max(1e-9, np.linalg.norm(direction))
        normal = np.array([-direction[1], direction[0]])
        if np.dot(normal, (p0 + p1) / 2 - centre) < 0:
            normal = -normal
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
    snapped = _order_quad(np.array(snapped))
    return snapped if _valid_quad(snapped, img.shape) else quad


def _classical_detect(img: Any) -> dict:
    """Ensemble detection on a detection-scale RGB image.

    Returns action accept|review|abstain plus quad (expanded,
    detection-scale coords), snapped quad, confidence, diagnostics.
    """
    import numpy as np

    h, w = img.shape[:2]
    candidates = _candidate_quads(img)
    if not candidates:
        return {
            "action": "abstain", "quad": None, "snapped_quad": None,
            "confidence": 0.0, "members": {}, "medoid": None,
            "agreement": 0.0, "edge_support": 0.0, "text_rows": 0,
            "touches_border": False, "reason": "no_candidate",
        }
    names = list(candidates)
    scores = {}
    for name in names:
        others = [n for n in names if n != name]
        scores[name] = (
            float(np.mean([_iou(candidates[name], candidates[o], img.shape)
                           for o in others]))
            if others else 1.0
        )
    best_name = max(scores, key=scores.get)
    snapped = _edge_snap(img, candidates[best_name])
    agree = float(np.mean([
        _iou(snapped, candidates[n], img.shape) >= 0.90 for n in names
    ]))
    support = _edge_support(img, snapped)
    rows = _interior_text_rows(img, snapped)
    touches = bool(
        (snapped[:, 0] < 3).any() or (snapped[:, 0] > w - 4).any()
        or (snapped[:, 1] < 3).any() or (snapped[:, 1] > h - 4).any()
    )
    confidence = 0.45 * agree + 0.30 * support + 0.25 * min(1.0, rows / 6)
    if touches:
        confidence *= 0.45
    expanded = _expand_quad(snapped)
    if rows < 2:
        action, reason = "abstain", "no_interior_text"
    elif confidence >= CONF_ACCEPT:
        action, reason = "accept", "confident"
    elif confidence >= CONF_REVIEW:
        action, reason = "review", "low_confidence"
    else:
        action, reason = "abstain", "very_low_confidence"
    return {
        "action": action, "quad": expanded, "snapped_quad": snapped,
        "confidence": round(float(confidence), 4),
        "members": {n: _quad_list(candidates[n]) for n in names},
        "medoid": best_name, "agreement": round(agree, 3),
        "edge_support": round(support, 3), "text_rows": rows,
        "touches_border": touches, "reason": reason,
    }


# --- DocAligner advisory cross-check ---------------------------------
def _manifest_path() -> Path:
    # worker/ops/scan.py -> repo (or /opt/remote-mcp) root.
    return (
        _HERE.parent.parent
        / "deploy" / "doc-worker" / "models" / "MANIFEST.sha256"
    )


def _model_manifest_digest(model_name: str) -> Any:
    filename = MODELS[model_name][0]
    try:
        manifest = _registry.parse_manifest(
            _manifest_path().read_text(encoding="utf-8")
        )
    except Exception:
        return None
    return manifest.get(filename)


class _DocAligner:
    """Pinned DocAligner ONNX session, hash-verified before load."""

    def __init__(self, ctx: Any, model_name: str) -> None:
        if model_name not in MODELS:
            _fail("validation_failed", "unknown docaligner model")
        self.model_name = model_name
        filename, cap_name, self.mean, self.std = MODELS[model_name]
        self.capability = cap_name
        self.sha256 = _model_manifest_digest(model_name)
        models_dir = Path(ctx.models_dir)
        candidate = models_dir / filename
        verified = False
        if self.sha256 and candidate.is_file() and not candidate.is_symlink():
            try:
                verified = _registry.sha256_file(candidate) == self.sha256
            except OSError:
                verified = False
        self.verified = verified
        if not verified:
            _fail(
                "model_missing",
                "docaligner model %s is missing or failed SHA-256 "
                "verification against the pinned manifest" % cap_name,
                hint="check_capabilities",
            )
        try:
            import onnxruntime as ort
        except ImportError:
            _fail(
                "missing_dependency",
                "onnxruntime is not available in the worker image",
            )
        threads = 4
        try:
            threads = max(
                1, min(4, int(os.environ.get("ORT_INTRA_OP_NUM_THREADS", "4")))
            )
        except ValueError:
            threads = 4
        options = ort.SessionOptions()
        options.intra_op_num_threads = threads
        options.inter_op_num_threads = 1
        try:
            self.session = ort.InferenceSession(
                str(candidate),
                sess_options=options,
                providers=["CPUExecutionProvider"],
            )
        except Exception:
            _fail(
                "model_missing",
                "docaligner model %s could not be loaded" % cap_name,
                hint="check_capabilities",
            )
        self.input_name = self.session.get_inputs()[0].name

    def predict(self, img: Any) -> dict:
        """img RGB uint8 full-res -> quad in img coords + raw peaks.

        Aspect-preserving letterbox to 256x256 (U2.0c tune-frozen;
        see MODELS): squash-resizing tall receipts distorted the
        corner geometry the heatmap was trained on. The decoded
        quad is unmapped from letterbox coordinates back to the
        full-resolution frame before geometry classification.
        """
        import cv2
        import numpy as np

        h, w = img.shape[:2]
        scale = 256 / max(h, w)
        new_w = max(1, round(w * scale))
        new_h = max(1, round(h * scale))
        resized = cv2.resize(img, (new_w, new_h),
                             interpolation=cv2.INTER_LINEAR)
        canvas = np.zeros((256, 256, 3), dtype=np.float32)
        canvas[:] = np.array(self.mean, dtype=np.float32) * 255.0
        offset_x = (256 - new_w) // 2
        offset_y = (256 - new_h) // 2
        canvas[offset_y:offset_y + new_h,
               offset_x:offset_x + new_w] = resized
        x = canvas / 255.0
        x = (x - np.array(self.mean, dtype=np.float32)) / np.array(
            self.std, dtype=np.float32
        )
        tensor = np.transpose(x, (2, 0, 1))[None].astype(np.float32)
        heat = self.session.run(None, {self.input_name: tensor})[0]
        prediction = _decode_heatmap(heat, (256, 256))
        if prediction["quad"] is not None:
            quad = (np.asarray(prediction["quad"], dtype=np.float64)
                    - np.array([offset_x, offset_y], dtype=np.float64)
                    ) / scale
            prediction = _prediction_record(
                quad, prediction["peaks"], (h, w))
        return prediction


def _prediction_record(quad: Any, peaks: list, shape: Any,
                       reason_hint: str = None) -> dict:
    """Assemble a prediction record from a quad + corner peaks.

    ``valid`` means standard geometry + strong peaks (eligible
    for agreement auto-accept). A strong-peak quad that only
    passes the relaxed prediction bounds is ``valid: False`` with
    ``review_candidate: True`` -- it must surface for review,
    never auto-crop and never collapse to no_document. Weak or
    non-finite peaks are never strong, whatever the quad looks
    like. Peaks are sanitized to finite floats so provenance
    JSON can never carry NaN/Infinity.
    """
    import numpy as np

    def _peak_value(peak: Any) -> float:
        if isinstance(peak, bool) or isinstance(peak, (str, bytes)):
            return float("nan")
        try:
            return float(peak)
        except (TypeError, ValueError):
            return float("nan")

    values = [_peak_value(peak) for peak in peaks]
    clean_peaks = [
        round(value, 4) if math.isfinite(value) else 0.0
        for value in values
    ]
    finite = len(values) == 4 and all(
        math.isfinite(value) for value in values
    )
    min_peak = min(clean_peaks) if clean_peaks else 0.0
    mean_peak = float(np.mean(clean_peaks)) if clean_peaks else 0.0
    strong = bool(
        finite and min_peak >= DOCALIGNER_MIN_PEAK
        and mean_peak >= DOCALIGNER_MEAN_PEAK
    )
    tier, ordered = ("invalid", None)
    if quad is not None and shape is not None:
        tier, ordered = _prediction_geometry(quad, shape)
    elif quad is not None:
        # No frame shape (test double built before the image is
        # known): geometry is re-classified in _decide_page, so
        # carry the quad through unclassified.
        tier, ordered = "unclassified", quad
    valid = bool(strong and tier in ("standard", "unclassified"))
    review_candidate = bool(strong and tier == "relaxed_review")
    if reason_hint:
        reason = reason_hint
    elif not finite:
        reason = "nonfinite_peak"
    elif not strong:
        reason = "weak_peak"
    elif tier == "standard" or tier == "unclassified":
        reason = "ok"
    elif tier == "relaxed_review":
        reason = "geometry_review_candidate"
    else:
        reason = "invalid_quad"
    return {
        # Retained for overlay/provenance even when weak/invalid;
        # _decide_page gates candidate/accept use on the tier.
        "quad": ordered,
        "peaks": clean_peaks,
        "min_peak": round(min_peak, 4),
        "mean_peak": round(mean_peak, 4),
        "valid": valid,
        "strong_peak": strong,
        "review_candidate": review_candidate,
        "geometry": tier,
        "reason": reason,
    }


def _decode_heatmap(heat: Any, shape: Any) -> dict:
    """[1,4,128,128] TL/TR/BR/BL heatmaps -> quad + peak stats.

    Peak position is refined by a 3x3 intensity centroid. A
    prediction is valid only when every corner peak and the mean
    peak clear the provisional thresholds and the quad itself is
    geometrically standard; a strong-peak tall/wide/full-frame
    quad is a review candidate (see _prediction_record); weak or
    non-finite peaks never produce a usable quad.
    """
    import numpy as np

    h, w = shape[:2]
    try:
        arr = np.asarray(heat, dtype=np.float64)
    except (TypeError, ValueError):
        return _prediction_record(None, [], shape, "bad_heatmap_shape")
    if arr.ndim != 4 or arr.shape[0] != 1 or arr.shape[1] != 4 \
            or arr.shape[2] < 1 or arr.shape[3] < 1:
        return _prediction_record(None, [], shape, "bad_heatmap_shape")
    if not np.all(np.isfinite(arr)):
        # NaN/Inf anywhere in a plane poisons argmax and the
        # centroid; a non-finite heatmap is no evidence at all.
        return _prediction_record(None, [float("nan")] * 4, shape)
    _n, _c, hh, hw = arr.shape
    peaks = []
    points = []
    for channel in range(4):
        plane = arr[0, channel]
        flat = int(np.argmax(plane))
        py, px = divmod(flat, hw)
        peak = float(plane[py, px])
        peaks.append(round(peak, 4))
        # 3x3 centroid around the argmax for sub-cell position.
        y0, y1 = max(0, py - 1), min(hh, py + 2)
        x0, x1 = max(0, px - 1), min(hw, px + 2)
        window = np.clip(plane[y0:y1, x0:x1], 0.0, None)
        total = float(window.sum())
        if total > 0:
            ys, xs = np.mgrid[y0:y1, x0:x1]
            cy = float((window * ys).sum() / total)
            cx = float((window * xs).sum() / total)
        else:
            cy, cx = float(py), float(px)
        points.append([
            (cx + 0.5) * (w / hw),
            (cy + 0.5) * (h / hh),
        ])
    quad = np.array(points, dtype=np.float64)
    return _prediction_record(quad, peaks, shape)


def make_prediction(quad: Any, peaks: Any, shape: Any = None) -> dict:
    """Build a DocAligner-shaped prediction (test doubles / tools).

    Without ``shape`` the quad geometry is unclassified here and
    re-classified against the real frame in _decide_page, so a
    tall/full-frame double cannot smuggle an auto-accept past the
    relaxed-geometry review gate.
    """
    import numpy as np

    try:
        peak_list = list(peaks)
    except TypeError:
        peak_list = []
    quad_arr = None
    if quad is not None:
        try:
            quad_arr = np.asarray(quad, dtype=np.float64)
        except (TypeError, ValueError):
            quad_arr = None
    return _prediction_record(quad_arr, peak_list, shape)


# --- enhancement variants (prototype parity) --------------------------
def _background_ratio(img: Any) -> Any:
    """Luminance-ratio illumination flattening factor (shared across
    channels so hue -- red stamps -- is preserved). Background is
    estimated on a downscaled copy for large pages; deterministic."""
    import cv2
    import numpy as np

    gray = cv2.cvtColor(img, cv2.COLOR_RGB2GRAY).astype(np.float32)
    h, w = gray.shape
    scale = min(1.0, 512.0 / max(1, min(h, w)))
    if scale < 1.0:
        small = cv2.resize(
            gray, (max(1, int(w * scale)), max(1, int(h * scale))),
            interpolation=cv2.INTER_AREA,
        )
    else:
        small = gray
    k = max(31, (min(small.shape[:2]) // 8) | 1)
    background = cv2.GaussianBlur(small, (k, k), 0)
    if scale < 1.0:
        background = cv2.resize(
            background, (w, h), interpolation=cv2.INTER_LINEAR
        )
    background = np.maximum(background, 1.0)
    return np.clip(245.0 / background, 0.6, 2.2)


def _archival_color(img: Any) -> Any:
    import numpy as np

    ratio = _background_ratio(img)
    out = img.astype(np.float32) * ratio[:, :, None]
    return np.clip(out, 0, 255).astype(np.uint8)


def _enhanced_gray(img: Any) -> Any:
    import cv2
    import numpy as np

    gray = cv2.cvtColor(img, cv2.COLOR_RGB2GRAY).astype(np.float32)
    ratio = _background_ratio(img)
    out = np.clip(gray * ratio, 0, 255).astype(np.uint8)
    return cv2.cvtColor(out, cv2.COLOR_GRAY2RGB)


def _sauvola(img: Any) -> Any:
    """Sauvola binarisation via cv2.boxFilter; derivative only."""
    import cv2
    import numpy as np

    g = cv2.cvtColor(img, cv2.COLOR_RGB2GRAY).astype(np.float32)
    window = 25 if min(g.shape[:2]) <= 1600 else 41
    mean = cv2.boxFilter(g, -1, (window, window))
    sq_mean = cv2.boxFilter(g * g, -1, (window, window))
    std = np.sqrt(np.maximum(sq_mean - mean * mean, 0.0))
    thresh = mean * (1 + SAUVOLA_K * (std / 128.0 - 1))
    out = np.where(g < thresh, 0, 255).astype(np.uint8)
    return cv2.cvtColor(out, cv2.COLOR_GRAY2RGB)


def _variant_image(warped: Any, variant: str) -> Any:
    if variant == "archival_color":
        return _archival_color(warped)
    if variant == "enhanced_gray":
        return _enhanced_gray(warped)
    if variant == "bw_sauvola":
        return _sauvola(warped)
    return warped


def _red_stamp_pixels(img: Any) -> int:
    import numpy as np

    r = img[:, :, 0].astype(np.int16)
    g = img[:, :, 1].astype(np.int16)
    b = img[:, :, 2].astype(np.int16)
    return int(((r > 110) & (r - g > 55) & (r - b > 55)).sum())


def _laplacian_variance(img: Any) -> float:
    import cv2

    gray = (
        cv2.cvtColor(img, cv2.COLOR_RGB2GRAY)
        if getattr(img, "ndim", 2) == 3 else img
    )
    small = gray
    if max(gray.shape[:2]) > 1024:
        s = 1024.0 / max(gray.shape[:2])
        small = cv2.resize(
            gray,
            (max(1, int(gray.shape[1] * s)), max(1, int(gray.shape[0] * s))),
            interpolation=cv2.INTER_AREA,
        )
    return float(cv2.Laplacian(small, cv2.CV_64F).var())


def _public_baseline_metrics(metrics: dict) -> dict:
    return {
        "text_line_count": int(metrics["text_line_count"]),
        "baseline_max_dev_px": float(metrics["baseline_max_dev_px"]),
        "baseline_curl_px": float(metrics["baseline_curl_px"]),
        "baseline_skew_deg": float(metrics["baseline_skew_deg"]),
        "twist_score": float(metrics["twist_score"]),
    }


def _measure_text_baselines(warped: Any) -> dict:
    """Measure horizontal text-line baseline curl, skew, and twist
    on a rectified RGB page (pure numpy + cv2)."""
    import cv2
    import numpy as np

    empty = {
        "text_line_count": 0,
        "baseline_max_dev_px": 0.0,
        "baseline_curl_px": 0.0,
        "baseline_skew_deg": 0.0,
        "twist_score": 0.0,
        "anchors": [],
    }
    gray = cv2.cvtColor(warped, cv2.COLOR_RGB2GRAY)
    full_h, full_w = gray.shape[:2]
    if full_h <= 0 or full_w <= 0:
        return empty
    if full_w > DEWARP_ANALYZE_MAX_W:
        s = DEWARP_ANALYZE_MAX_W / float(full_w)
        aw = DEWARP_ANALYZE_MAX_W
        ah = max(1, int(round(full_h * s)))
        gray_a = cv2.resize(gray, (aw, ah), interpolation=cv2.INTER_AREA)
        inv_s = 1.0 / s
    else:
        gray_a = gray
        ah, aw = full_h, full_w
        inv_s = 1.0
    bh = max(4, ah // 25)
    bw = max(4, aw // 25)
    if ah <= 2 * bh or aw <= 2 * bw:
        return empty
    inner = gray_a[bh:ah - bh, bw:aw - bw]
    inner_h, inner_w = inner.shape[:2]
    if inner_h <= 0 or inner_w <= 0:
        return empty
    paper = float(np.percentile(inner, 85))
    ink = (inner < paper - 45).astype(np.uint8)
    kx = max(15, (inner_w // 30) | 1)
    closed = cv2.morphologyEx(
        ink, cv2.MORPH_CLOSE, np.ones((3, kx), np.uint8)
    )
    num_labels, labels, stats, _centroids = cv2.connectedComponentsWithStats(
        closed, connectivity=8
    )
    max_comp_h = max(24, int(0.08 * inner_h))
    selected = []
    for cid in range(1, num_labels):
        x0 = int(stats[cid, cv2.CC_STAT_LEFT])
        y0 = int(stats[cid, cv2.CC_STAT_TOP])
        w = int(stats[cid, cv2.CC_STAT_WIDTH])
        h = int(stats[cid, cv2.CC_STAT_HEIGHT])
        if (
            w >= 0.25 * inner_w
            and 6 <= h <= max_comp_h
            and w / max(1, h) >= 3.0
        ):
            selected.append((cid, x0, y0, w, h))
    # Up to top 40 by width, then sorted by vertical center.
    selected.sort(key=lambda c: (-c[3], c[2], c[1]))
    selected = selected[:40]
    selected.sort(key=lambda c: (c[2] + c[4] / 2.0, c[1]))
    lines = []
    for cid, x0, y0, w, h in selected:
        # Un-dilated ink crop restricted to this connected component
        # so overlapping bounding boxes of bowed lines do not mix.
        comp_ink = (
            ink[y0:y0 + h, x0:x0 + w]
            & (labels[y0:y0 + h, x0:x0 + w] == cid)
        )
        xs = []
        ys = []
        for k in range(12):
            sx0 = int(round(k * w / 12.0))
            sx1 = int(round((k + 1) * w / 12.0))
            if sx1 <= sx0:
                continue
            ys_local = np.nonzero(comp_ink[:, sx0:sx1])[0]
            if len(ys_local) >= 4:
                xs.append((bw + x0 + 0.5 * (sx0 + sx1)) * inv_s)
                ys.append((bh + y0 + float(np.median(ys_local))) * inv_s)
        if len(xs) < 5 or (xs[-1] - xs[0]) < 0.30 * full_w:
            continue
        xs_arr = np.asarray(xs, dtype=np.float64)
        ys_arr = np.asarray(ys, dtype=np.float64)
        poly2 = np.polyfit(xs_arr, ys_arr, 2)
        poly1 = np.polyfit(xs_arr, ys_arr, 1)
        if not (np.all(np.isfinite(poly2)) and np.all(np.isfinite(poly1))):
            continue
        y_mean = float(np.mean(ys_arr))
        xs_eval = np.linspace(xs[0], xs[-1], 24)
        y_q = np.polyval(poly2, xs_eval)
        y_l = np.polyval(poly1, xs_eval)
        max_dev_px = float(np.max(np.abs(y_q - y_mean)))
        curl_px = float(np.max(np.abs(y_q - y_l)))
        skew_deg = float(math.degrees(math.atan(float(poly1[0]))))
        lines.append({
            "max_dev_px": max_dev_px,
            "curl_px": curl_px,
            "skew_deg": skew_deg,
            "anchor": (y_mean, float(xs[0]), float(xs[-1]), poly2),
        })
    if not lines:
        return empty
    baseline_max_dev_px = round(
        float(np.median([ln["max_dev_px"] for ln in lines])), 2
    )
    baseline_curl_px = round(
        float(np.median([ln["curl_px"] for ln in lines])), 2
    )
    baseline_skew_deg = round(
        float(np.median([ln["skew_deg"] for ln in lines])), 2
    )
    twist_score = round(
        min(1.0, baseline_max_dev_px / max(1.0, 0.025 * full_h)), 4
    )
    return {
        "text_line_count": len(lines),
        "baseline_max_dev_px": baseline_max_dev_px,
        "baseline_curl_px": baseline_curl_px,
        "baseline_skew_deg": baseline_skew_deg,
        "twist_score": twist_score,
        "anchors": [ln["anchor"] for ln in lines],
    }


def _dewarp_classical_baseline(warped: Any, mode: str) -> tuple:
    """Classical 1D vertical baseline-mesh dewarp via cv2.remap with
    strict keep-better verification."""
    import cv2
    import numpy as np

    full_h, full_w = warped.shape[:2]
    before = _measure_text_baselines(warped)
    before_pub = _public_baseline_metrics(before)
    if mode == "off":
        return warped, {
            "dewarp_effective": "off",
            "dewarp_reason": "disabled",
            "before": before_pub,
            "after": None,
        }
    min_lines = (
        DEWARP_MIN_LINES_FORCE if mode == "force" else DEWARP_MIN_LINES_AUTO
    )
    if before["text_line_count"] < min_lines:
        return warped, {
            "dewarp_effective": "off",
            "dewarp_reason": "insufficient_text_lines",
            "before": before_pub,
            "after": None,
        }
    if mode == "auto":
        dev_thresh = max(
            DEWARP_AUTO_MIN_DEV_PX, DEWARP_AUTO_MIN_DEV_FRAC * full_h
        )
        if not (
            before["baseline_max_dev_px"] >= dev_thresh
            or abs(before["baseline_skew_deg"]) >= DEWARP_AUTO_MIN_SKEW_DEG
        ):
            return warped, {
                "dewarp_effective": "off",
                "dewarp_reason": "below_threshold",
                "before": before_pub,
                "after": None,
            }
    gx = np.linspace(0.0, float(full_w - 1), DEWARP_GRID_N)
    gy = np.linspace(0.0, float(full_h - 1), DEWARP_GRID_N)
    anchors = sorted(before["anchors"], key=lambda a: a[0])
    deduped = []
    min_y_gap = 0.02 * full_h
    for anchor in anchors:
        if not deduped or (anchor[0] - deduped[-1][0]) >= min_y_gap:
            deduped.append(anchor)
        elif (anchor[2] - anchor[1]) > (deduped[-1][2] - deduped[-1][1]):
            deduped[-1] = anchor
    max_shift = DEWARP_MAX_SHIFT_FRAC * full_h
    anchor_ys = np.array([a[0] for a in deduped], dtype=np.float64)
    anchor_dys = np.zeros((len(deduped), DEWARP_GRID_N), dtype=np.float64)
    for i, (y_k, x_lo, x_hi, poly2) in enumerate(deduped):
        # Clamp x to observed span: never extrapolate a quadratic into margins.
        x_clamped = np.clip(gx, x_lo, x_hi)
        anchor_dys[i] = np.clip(
            np.polyval(poly2, x_clamped) - y_k, -max_shift, max_shift
        )
    dy_grid = np.zeros((DEWARP_GRID_N, DEWARP_GRID_N), dtype=np.float64)
    for j in range(DEWARP_GRID_N):
        dy_grid[:, j] = np.interp(gy, anchor_ys, anchor_dys[:, j])
    dy_grid = cv2.GaussianBlur(dy_grid.astype(np.float32), (5, 5), 0)
    step_y = float(full_h) / float(DEWARP_GRID_N - 1)
    min_delta = (1.0 - DEWARP_MIN_JACOBIAN_Y) * step_y
    for r in range(1, DEWARP_GRID_N):
        dy_grid[r, :] = np.maximum(
            dy_grid[r, :], dy_grid[r - 1, :] - min_delta
        )
    # INTER_LINEAR: cubic overshoot would defeat the Jacobian
    # clamp applied to the grid above.
    dy_full = cv2.resize(
        dy_grid, (full_w, full_h), interpolation=cv2.INTER_LINEAR
    ).astype(np.float32)
    map_x = np.ascontiguousarray(
        np.broadcast_to(
            np.arange(full_w, dtype=np.float32)[None, :], (full_h, full_w)
        )
    )
    map_y = np.ascontiguousarray(
        np.arange(full_h, dtype=np.float32)[:, None] + dy_full
    )
    candidate = cv2.remap(
        warped, map_x, map_y,
        interpolation=cv2.INTER_LINEAR,
        borderMode=cv2.BORDER_REPLICATE,
    )
    after = _measure_text_baselines(candidate)
    after_pub = _public_baseline_metrics(after)
    sharp_before = _laplacian_variance(warped)
    sharp_after = _laplacian_variance(candidate)
    lines_ok = after["text_line_count"] >= max(
        2, int(before["text_line_count"] * DEWARP_KEEP_MIN_LINE_RATIO)
    )
    sharp_ok = (
        sharp_before <= 0.0
        or sharp_after >= DEWARP_KEEP_MIN_SHARP_RATIO * sharp_before
    )
    if mode == "auto":
        dev_ok = (
            after["baseline_max_dev_px"]
            <= before["baseline_max_dev_px"] * DEWARP_KEEP_BETTER_RATIO
            and (
                before["baseline_max_dev_px"] - after["baseline_max_dev_px"]
            ) >= DEWARP_KEEP_BETTER_MIN_PX
        )
    else:
        dev_ok = after["baseline_max_dev_px"] < before["baseline_max_dev_px"]
    if lines_ok and sharp_ok and dev_ok:
        return candidate, {
            "dewarp_effective": "classical_baseline",
            "dewarp_reason": "applied",
            "before": before_pub,
            "after": after_pub,
        }
    return warped, {
        "dewarp_effective": "off",
        "dewarp_reason": "rejected_keep_better",
        "before": before_pub,
        "after": after_pub,
    }


# --- opt-in dewarp engines: dispatch + reporting ----------------------
# The chosen engine is the only one that runs.  If it declines, the
# page comes back unstraightened and the record says so; there is no
# fallback to another engine.  Twist is always measured by the shared
# yardstick (_measure_text_baselines), whichever engine ran, so a
# declined bent page never reports as flat and the numbers stay
# comparable across engines.
DEWARP_ENGINES = ("legacy", "elastic", "fragment")
_DEWARP_ENGINE_LABELS = {
    "legacy": "classical_baseline",
    "elastic": "elastic",
    "fragment": "fragment",
}
# Engine details that mean the page layout is not supported, rather
# than that the page lacks text.  Both opt-in engines report every
# early refusal as insufficient_text_lines; the dispatcher corrects
# the published reason for these details.
_DEWARP_LAYOUT_DETAILS = frozenset({"coverage", "links", "residual", "fit"})
# Engine reason -> engine details covered by the reporting table
# (the static test reads both engine modules against it).  A detail
# outside this table keeps the engine's own reason and is published
# as is; it never fails the job.
_DEWARP_DETAIL_TABLE = {
    "applied": frozenset({""}),
    "disabled": frozenset({""}),
    "below_threshold": frozenset({"", "threshold"}),
    "insufficient_text_lines": frozenset({
        "size", "ink", "fragments", "rows",
        "coverage", "links", "residual", "fit",
    }),
    "rejected_keep_better": frozenset({
        "geometry", "gain", "p90", "skew", "lines", "sharpness",
        "projection", "after_ink", "after_fragments", "after_coverage",
        "after_links", "after_residual", "after_rows", "after_fit",
        "page_twist",
    }),
}


def _twist_or_none(metrics: Any) -> Any:
    """Yardstick twist, or None when no text line was measured, so
    unknown never reads as flat."""
    if metrics and int(metrics.get("text_line_count", 0)) > 0:
        return float(metrics["twist_score"])
    return None


def _dewarp_record(engine: str, mode: str, applied: bool, reason: str,
                   detail: str, before: Any, after: Any,
                   final: Any) -> dict:
    abstained = bool(
        not applied
        and reason not in ("disabled", "below_threshold", "not_accepted")
    )
    twist_before = _twist_or_none(before)
    twist_after = _twist_or_none(after) if applied else None
    return {
        "engine": engine,
        "mode": mode,
        "applied": bool(applied),
        "abstained": abstained,
        "reason": reason,
        "detail": detail,
        "twist_before": twist_before,
        "twist_after": twist_after,
        "dewarp_effective": (
            _DEWARP_ENGINE_LABELS[engine] if applied else "off"
        ),
        "before": before,
        "after": after,
        "final": final,
        "dewarp": {
            "engine": engine,
            "mode": mode,
            "applied": bool(applied),
            "abstained": abstained,
            "reason": reason,
            "detail": detail,
            "twist_before": twist_before,
            "twist_after": twist_after,
        },
    }


def _published_reason_detail(engine: str, info: dict) -> tuple:
    """Map an opt-in engine result to the published reason/detail."""
    reason = str(info.get("dewarp_reason") or "")
    detail = info.get("detail") or ""
    if not isinstance(detail, str):
        detail = str(detail)
    if reason in ("applied", "disabled", "below_threshold"):
        return reason, ""
    published = reason
    if reason == "insufficient_text_lines" \
            and detail in _DEWARP_LAYOUT_DETAILS \
            and (detail != "fit" or engine == "elastic"):
        published = "layout_unsupported"
    if engine == "elastic":
        diagnostics = info.get("diagnostics")
        failed = ""
        if isinstance(diagnostics, dict):
            failed = diagnostics.get("failed_check") or ""
        if isinstance(failed, str) and failed:
            check = failed[len("after_"):] \
                if failed.startswith("after_") else failed
            if check and check != detail and failed != detail:
                detail = "%s/%s" % (detail, check) if detail else check
    return published, detail


def _load_dewarp_engine(engine: str) -> Any:
    """Import only the chosen opt-in engine module.

    An ImportError from the import itself is missing_dependency
    naming the engine; legacy is never tried instead.  An exception
    raised later, while the engine runs, is not caught here.
    """
    import importlib

    module_name = "dewarp_" + engine
    try:
        module = importlib.import_module("worker.engines." + module_name)
    except ImportError:
        try:
            module = importlib.import_module("engines." + module_name)
        except ImportError:
            _fail(
                "missing_dependency",
                "dewarp engine %s is not available in the worker image"
                % engine,
            )
    func = getattr(module, module_name, None)
    if not callable(func):
        _fail(
            "missing_dependency",
            "dewarp engine %s is not available in the worker image"
            % engine,
        )
    return func


def _dewarp_page(warped: Any, mode: str, engine: str,
                 check: Any) -> tuple:
    """Straighten one warped page with the chosen engine.

    Returns (page, record).  With mode off, or the legacy engine,
    this is exactly the classical baseline call as before, and no
    opt-in module is imported.  Otherwise only the chosen engine
    runs, with the deadline check; its own metrics are not
    published.  An applied page must not measure worse on the
    shared yardstick than the input: if it does (or its text lines
    vanish), the original page is returned unchanged.
    """
    if engine not in DEWARP_ENGINES:
        _fail(
            "validation_failed",
            "dewarp_engine must be legacy|elastic|fragment",
        )
    if mode == "off" or engine == "legacy":
        page, info = _dewarp_classical_baseline(warped, mode)
        applied = info["dewarp_reason"] == "applied"
        before = info["before"]
        after = info["after"]
        return page, _dewarp_record(
            engine, mode, applied, info["dewarp_reason"], "",
            before, after, after if applied else before,
        )
    before_raw = _measure_text_baselines(warped)
    before = _public_baseline_metrics(before_raw)
    func = _load_dewarp_engine(engine)
    page, info = func(warped, mode, check=check)
    if info.get("dewarp_reason") != "applied":
        if page is not warped:
            raise RuntimeError(
                "dewarp engine %s returned a different page without "
                "applying" % engine
            )
        reason, detail = _published_reason_detail(engine, info)
        return warped, _dewarp_record(
            engine, mode, False, reason, detail, before, None, before,
        )
    if getattr(page, "shape", None) != warped.shape \
            or getattr(page, "dtype", None) != warped.dtype:
        raise RuntimeError(
            "dewarp engine %s returned a page with a different shape "
            "or dtype" % engine
        )
    after_raw = _measure_text_baselines(page)
    after = _public_baseline_metrics(after_raw)
    if before_raw["text_line_count"] > 0 and (
        after_raw["text_line_count"] == 0
        or after_raw["baseline_max_dev_px"]
        > before_raw["baseline_max_dev_px"]
    ):
        return warped, _dewarp_record(
            engine, mode, False, "rejected_keep_better", "page_twist",
            before, after, before,
        )
    return page, _dewarp_record(
        engine, mode, True, "applied", "", before, after, after,
    )


def _quality_metrics(warped: Any, archival: Any) -> dict:
    import cv2
    import numpy as np

    gray = cv2.cvtColor(warped, cv2.COLOR_RGB2GRAY)
    stamp_before = _red_stamp_pixels(warped)
    stamp_after = (
        _red_stamp_pixels(archival) if archival is not None else stamp_before
    )
    paper = float(np.percentile(gray, 85)) if gray.size else 255.0
    ink = gray < (paper - 45)
    h_q, w_q = gray.shape[:2]
    strip = BORDER_CLIP_STRIP_PX
    border_mask = np.zeros((h_q, w_q), dtype=bool)
    border_mask[:strip, :] = True
    border_mask[-strip:, :] = True
    border_mask[:, :strip] = True
    border_mask[:, -strip:] = True
    border_ink_frac = (
        float(ink[border_mask].mean()) if border_mask.any() else 0.0
    )
    _inner_ink_frac = (
        float(ink[~border_mask].mean()) if (~border_mask).any() else 0.0
    )
    edge_ink_ratio = round(border_ink_frac, 4)
    border_ink_clipped = bool(border_ink_frac >= BORDER_CLIP_INK_RATIO_WARN)
    return {
        "ink_contrast": round(
            float(np.percentile(gray, 95) - np.percentile(gray, 5)), 2
        ),
        "mean_luminance": round(float(gray.mean()), 2),
        "laplacian_variance": round(_laplacian_variance(gray), 2),
        "red_stamp_pixels_warped": stamp_before,
        "red_stamp_pixels_archival": stamp_after,
        "stamp_retention": (
            round(stamp_after / stamp_before, 4) if stamp_before else 1.0
        ),
        "edge_ink_ratio": edge_ink_ratio,
        "border_ink_clipped": border_ink_clipped,
    }


def _provenance_text(payload: dict, limit: int) -> str:
    """Provenance JSON for a bounded metadata field.

    Never truncates mid-JSON: when the full payload exceeds the
    field limit, emit a small valid-JSON pointer carrying the
    SHA-256 and byte length of the full payload plus where the
    full record lives (the scan-manifest.json sidecar), so a
    reader can verify the sidecar against the embedded hash.
    """
    full = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    if len(full) <= limit:
        return full
    pointer = {
        "truncated": True,
        "sha256": hashlib.sha256(full.encode("utf-8")).hexdigest(),
        "bytes": len(full.encode("utf-8")),
        "pointer": "scan-manifest.json",
    }
    for key in ("profile", "variant", "reason"):
        value = payload.get(key)
        if isinstance(value, str) and len(value) <= 64:
            pointer[key] = value
    return json.dumps(pointer, sort_keys=True, separators=(",", ":"))


# --- review overlay ----------------------------------------------------
def _overlay_png(
    detect_img: Any,
    scale: float,
    classical_quad: Any,
    docaligner_quad: Any,
    reason: str,
    provenance: dict,
) -> bytes:
    import cv2
    import numpy as np
    from PIL import Image
    from PIL.PngImagePlugin import PngInfo

    # The label lives in a strip padded above the image, never
    # painted over it: a full-frame / border-touching document's
    # top edge is exactly what the reviewer needs to see.
    strip_h = 30
    canvas = np.zeros(
        (detect_img.shape[0] + strip_h, detect_img.shape[1], 3),
        dtype=np.uint8,
    )
    canvas[strip_h:] = detect_img
    width = max(2, canvas.shape[1] // 400)
    for quad, colour in (
        (classical_quad, (0, 200, 0)),
        (docaligner_quad, (255, 0, 255)),
    ):
        if quad is not None:
            pts = np.round(
                np.asarray(quad, dtype=np.float64) * scale
            ).astype(np.int32)
            pts[:, 1] += strip_h
            cv2.polylines(canvas, [pts], True, colour, width)
            for x, y in pts:
                cv2.circle(canvas, (int(x), int(y)), width * 2, colour, -1)
    label = "review: %s  green=classical magenta=docaligner" % reason
    cv2.putText(
        canvas, label[:110], (8, 21), cv2.FONT_HERSHEY_SIMPLEX,
        0.55, (255, 255, 255), 2, cv2.LINE_AA,
    )
    info = PngInfo()
    info.add_text(
        "scan_process_provenance", _provenance_text(provenance, 8000)
    )
    buf = io.BytesIO()
    Image.fromarray(canvas).save(buf, format="PNG", pnginfo=info, optimize=True)
    return buf.getvalue()


# --- encoding / PDF assembly ------------------------------------------
def _valid_icc_profile(icc: Any) -> Any:
    """Return the ICC profile bytes iff structurally an ICC profile.

    A source image's embedded profile is untrusted bytes; a bogus
    or truncated one must be dropped, never propagated into a
    derivative where it can break viewers or bloat the output.
    Structural check: 128-byte header, declared size matches the
    actual length, a known profile-class signature at offset 12,
    and the 'acsp' signature at offset 36. Oversized profiles are
    dropped too.
    """
    if not isinstance(icc, (bytes, bytearray)):
        return None
    data = bytes(icc)
    if not 128 <= len(data) <= (2 << 20):
        return None
    if int.from_bytes(data[0:4], "big") != len(data):
        return None
    if data[12:16] not in (
        b"mntr", b"prtr", b"scnr", b"link", b"spac", b"abst", b"nmcl",
    ):
        return None
    if data[36:40] != b"acsp":
        return None
    return data


def _encode_page(img: Any, variant: str, icc: Any) -> tuple:
    """Variant page -> (bytes, media_type, width, height).

    Colour/gray variants are JPEG (quality 92, 4:2:2); Sauvola is
    PNG so binarised text carries no JPEG ringing. Encoding is
    deterministic for identical pixels. Pages carry PDF_DPI
    resolution metadata so a lone-image variant (assemble_pdf
    false, one accepted page) prints at the same physical size
    as the PDF page box. Only a structurally valid source ICC
    profile is propagated, and only to colour variants.
    """
    from PIL import Image

    height, width = img.shape[:2]
    pil = Image.fromarray(img)
    buf = io.BytesIO()
    if variant == "bw_sauvola":
        # Boring metadata: no variant text chunk on a
        # lone PNG deliverable; provenance lives in the manifest.
        pil.convert("L").save(
            buf, format="PNG", optimize=True,
            dpi=(PDF_DPI, PDF_DPI),
        )
        return buf.getvalue(), "image/png", width, height
    kwargs = {
        "format": "JPEG", "quality": 92, "subsampling": 1,
        "dpi": (PDF_DPI, PDF_DPI),
    }
    profile = _valid_icc_profile(icc)
    if profile and variant in ("archival_color", "rectified_raw"):
        kwargs["icc_profile"] = profile
    pil.save(buf, **kwargs)
    return buf.getvalue(), "image/jpeg", width, height


def _assemble_pdf(pages: list, variant: str) -> bytes:
    """Assemble encoded pages into a PDF without recompression.

    JPEG page streams are embedded as DCTDecode XObjects byte for
    byte (lossless JPEG PDF); Sauvola PNG pages are embedded as
    FlateDecode grayscale. Page boxes preserve pixel aspect at
    PDF_DPI, so tall receipts keep their aspect. Metadata is
    boring: generic Title/Creator/Producer only, no
    Subject/Author/Keywords/dates and no embedded provenance --
    hashes/engine/profile live in scan-manifest.json and the host
    manifest. Deterministic-id so identical inputs produce
    identical bytes.
    """
    import pikepdf
    from PIL import Image

    pdf = pikepdf.Pdf.new()
    for data, media_type, width, height in pages:
        page_w = width * 72.0 / PDF_DPI
        page_h = height * 72.0 / PDF_DPI
        if media_type == "image/jpeg":
            stream = pdf.make_stream(data)
            stream.Type = pikepdf.Name("/XObject")
            stream.Subtype = pikepdf.Name("/Image")
            stream.Width = width
            stream.Height = height
            stream.ColorSpace = pikepdf.Name("/DeviceRGB")
            stream.BitsPerComponent = 8
            stream.Filter = pikepdf.Name("/DCTDecode")
        else:
            with Image.open(io.BytesIO(data)) as pil:
                gray = pil.convert("L")
                raw = gray.tobytes()
                width, height = gray.size
            stream = pdf.make_stream(raw)
            stream.Type = pikepdf.Name("/XObject")
            stream.Subtype = pikepdf.Name("/Image")
            stream.Width = width
            stream.Height = height
            stream.ColorSpace = pikepdf.Name("/DeviceGray")
            stream.BitsPerComponent = 8
        page = pdf.add_blank_page(page_size=(page_w, page_h))
        page.Resources = pikepdf.Dictionary(
            XObject=pikepdf.Dictionary(Im0=stream)
        )
        content = "q %.4f 0 0 %.4f 0 0 cm /Im0 Do Q" % (page_w, page_h)
        page.Contents = pdf.make_stream(content.encode("ascii"))
    with pdf.open_metadata(set_pikepdf_as_editor=False) as meta:
        meta["dc:title"] = "Scanned Document"
        meta["xmp:CreatorTool"] = "Document Scanner"
        meta["pdf:Producer"] = "Document Scanner"
    pdf.docinfo["/Title"] = "Scanned Document"
    pdf.docinfo["/Creator"] = "Document Scanner"
    pdf.docinfo["/Producer"] = "Document Scanner"
    buf = io.BytesIO()
    pdf.save(buf, deterministic_id=True, compress_streams=True)
    pdf.close()
    return buf.getvalue()


def _produced(ctx: Any, name: str, data: bytes, media_type: str,
              role: str, retention: str) -> dict:
    staging = Path(ctx.staging_dir)
    staging.mkdir(parents=True, exist_ok=True, mode=0o700)
    target = staging / name
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    return {
        "rel_path": name,
        "sha256": hashlib.sha256(data).hexdigest(),
        "bytes": len(data),
        "media_type": media_type,
        "role": role,
        "retention": retention,
        "label": name,
    }


# --- args / quad overrides ---------------------------------------------
_INDEX_KEY_RE = re.compile(r"\A(0|[1-9][0-9]*)\Z")
_IDEMPOTENCY_RE = re.compile(r"\A[A-Za-z0-9._:-]{1,128}\Z")


def _validate_args(args: dict) -> dict:
    """Structured validation: every malformed-args shape fails
    ``validation_failed``, never an unhandled TypeError/ValueError
    degrading to worker_crashed (unhashable variants, non-string
    keys, superscript-digit override keys, ...)."""
    if not isinstance(args, dict):
        _fail("validation_failed", "scan_process arguments must be an object")
    allowed = {
        "sources", "profile", "variants", "dewarp", "dewarp_engine",
        "assemble_pdf", "quad_overrides", "idempotency_key", "wait_ms",
        "_ack",
    }
    if any(not isinstance(key, str) for key in args):
        _fail("validation_failed", "unknown scan_process arguments")
    unknown = set(args) - allowed
    if unknown:
        _fail("validation_failed", "unknown scan_process arguments")
    if "idempotency_key" in args:
        key = args["idempotency_key"]
        if not isinstance(key, str) or not _IDEMPOTENCY_RE.match(key):
            _fail("validation_failed", "idempotency_key is invalid")
    if "wait_ms" in args:
        wait = args["wait_ms"]
        if isinstance(wait, bool) or not isinstance(wait, int) \
                or not 0 <= wait <= 20000:
            _fail("validation_failed", "wait_ms must be an integer 0..20000")
    if "_ack" in args and not isinstance(args["_ack"], bool):
        _fail("validation_failed", "_ack must be boolean")
    sources = args.get("sources")
    if (
        not isinstance(sources, list)
        or not 1 <= len(sources) <= MAX_SOURCES
        or not all(isinstance(s, str) for s in sources)
    ):
        _fail("validation_failed", "sources must be 1..100 artifact ids")
    profile = args.get("profile")
    if profile not in PROFILES:
        _fail("validation_failed", "profile is not a scan profile")
    # profile "book" (U3.4): same per-page geometry gates; the
    # book_scan recipe owns two-up splitting / blank detection.
    variants = args.get("variants", ["archival_color"])
    if (
        not isinstance(variants, list)
        or not variants
        or not all(isinstance(v, str) for v in variants)
        or len(set(variants)) != len(variants)
        or any(v not in VARIANTS for v in variants)
    ):
        _fail("validation_failed", "variants must be unique scan variants")
    # Canonical variant order regardless of caller order.
    variants = [v for v in VARIANTS if v in variants]
    dewarp = args.get("dewarp", "auto")
    if dewarp not in ("auto", "off", "force"):
        _fail("validation_failed", "dewarp must be auto|off|force")
    dewarp_engine = args.get("dewarp_engine", "legacy")
    if dewarp_engine not in DEWARP_ENGINES:
        _fail(
            "validation_failed",
            "dewarp_engine must be legacy|elastic|fragment",
        )
    assemble = args.get("assemble_pdf", True)
    if not isinstance(assemble, bool):
        _fail("validation_failed", "assemble_pdf must be boolean")
    overrides = args.get("quad_overrides", {})
    if overrides is None or not isinstance(overrides, dict) \
            or len(overrides) > 200 \
            or any(not isinstance(key, str) for key in overrides):
        _fail("validation_failed", "quad_overrides must be an object")
    return {
        "sources": sources, "profile": profile, "variants": variants,
        "dewarp_requested": dewarp, "dewarp_engine": dewarp_engine,
        "dewarp_effective": "off",
        "assemble_pdf": assemble, "quad_overrides": overrides,
    }


def _override_for(
    overrides: dict, index: int, artifact_id: str, sources: list
) -> Any:
    """Resolve + validate the override quad for one source, or None.

    Keys are artifact ids (preferred) or canonical 0-based index
    strings (ASCII digits only, no leading zeros -- a superscript
    digit or other Unicode digit is invalid, never an exception).
    Unknown keys fail closed so a stale review resume cannot
    silently apply a quad to the wrong page.

    Duplicate-source semantics: when the same artifact id appears
    more than once in ``sources``, an artifact-id key applies the
    same quad to every occurrence, while an index key applies
    only to that occurrence (so duplicates may carry different
    index overrides). If both keys target one occurrence with
    different quads, that is a conflict and fails closed.
    """
    for key in overrides:
        if not isinstance(key, str):
            _fail("validation_failed", "quad_overrides key is invalid")
        if _ARTIFACT_RE.match(key):
            if key not in sources:
                _fail(
                    "validation_failed",
                    "quad_overrides key is not one of the sources",
                )
        elif _INDEX_KEY_RE.match(key):
            if int(key) >= len(sources):
                _fail(
                    "validation_failed",
                    "quad_overrides index is out of range",
                )
        else:
            _fail("validation_failed", "quad_overrides key is invalid")
    by_id = overrides.get(artifact_id)
    by_index = overrides.get(str(index))
    if (artifact_id in overrides and by_id is None) or (
        str(index) in overrides and by_index is None
    ):
        _fail("validation_failed", "quad_overrides value is invalid")
    if by_id is not None and by_index is not None and by_id != by_index:
        _fail(
            "validation_failed",
            "conflicting quad_overrides for one source",
        )
    raw = by_id if by_id is not None else by_index
    if raw is None:
        return None
    return raw


def _validate_override_quad(raw: Any, width: int, height: int) -> Any:
    """Validate a human quad override exactly as supplied.

    The caller's point order defines document orientation, so it
    is validated, never silently reordered: strictly convex
    clockwise starting at the top-left corner, defined as the
    minimum x+y corner (a cyclic rotation starting at TR/BR/BL
    is rejected, as is any start failing x0 < x1 / y0 < y3).
    Coordinates must be real finite numbers -- booleans, strings
    and NaN/Infinity are rejected structurally, never coerced.
    Size bounds are wider than the classical gates but still a
    sane document (see OVERRIDE_* constants): area >= 0.03 of
    the frame, aspect 0.125..8.0, every side >= 32 px; a sliver
    such as 880x24 at ~1% of the frame is rejected.
    """
    import numpy as np

    if not isinstance(raw, (list, tuple)) or len(raw) != 4:
        _fail("validation_failed", "quad override is not a 4x2 quad")
    points = []
    for point in raw:
        if not isinstance(point, (list, tuple)) or len(point) != 2:
            _fail("validation_failed", "quad override is not a 4x2 quad")
        coords = []
        for value in point:
            if isinstance(value, bool) \
                    or not isinstance(value, (int, float)) \
                    or not math.isfinite(float(value)):
                _fail(
                    "validation_failed",
                    "quad override coordinates must be finite numbers",
                )
            coords.append(float(value))
        points.append(coords)
    quad = np.asarray(points, dtype=np.float64)
    if (quad[:, 0] < 0).any() or (quad[:, 0] > width).any() \
            or (quad[:, 1] < 0).any() or (quad[:, 1] > height).any():
        _fail("validation_failed", "quad override is outside the image")
    crosses = []
    for i in range(4):
        a = quad[i] - quad[i - 1]
        b = quad[(i + 1) % 4] - quad[i]
        crosses.append(a[0] * b[1] - a[1] * b[0])
    sums = quad.sum(axis=1)
    if not all(c > 0 for c in crosses) \
            or sums[0] > sums[1:].min() \
            or not (quad[0][0] < quad[1][0] and quad[0][1] < quad[3][1]):
        _fail(
            "validation_failed",
            "quad override must be strictly convex clockwise "
            "starting at the top-left (minimum x+y) corner",
        )
    sides = [float(np.linalg.norm(quad[(i + 1) % 4] - quad[i]))
             for i in range(4)]
    quad_width = (sides[0] + sides[2]) / 2
    quad_height = (sides[1] + sides[3]) / 2
    aspect = quad_height / quad_width if quad_width > 0 else 0.0
    if min(sides) < OVERRIDE_MIN_SIDE_PX \
            or _quad_area(quad) < OVERRIDE_MIN_AREA_FRAC * width * height \
            or not OVERRIDE_MIN_ASPECT <= aspect <= OVERRIDE_MAX_ASPECT:
        _fail(
            "validation_failed",
            "quad override is not a sane document quad (area >= 3% "
            "of frame, aspect 0.125..8, every side >= 32px)",
        )
    return quad


# --- per-page decision matrix (advisory_crosscheck) -------------------
def _decide_page(
    detect_img: Any,
    scale: float,
    classical: dict,
    prediction: Any,
    override_quad: Any,
) -> dict:
    """Apply the locked precedence matrix to one page.

    Quads in/out are full-resolution image coords; classical input
    quads are detection-scale and converted here. A page is only
    ``accepted`` via agreement or an explicit quad override --
    DocAligner alone and classical alone both route to review.
    A strong-peak prediction with relaxed (tall/wide/full-frame)
    geometry is a review candidate even when classical abstains;
    border-touching quads veto agreement-accept into review.
    Prediction geometry/peaks are re-classified here against the
    real frame, so no predictor double can bypass the gates.
    """
    import numpy as np

    def to_full(quad: Any) -> Any:
        if quad is None:
            return None
        return np.asarray(quad, dtype=np.float64) / scale

    full_shape = (
        int(round(detect_img.shape[0] / scale)),
        int(round(detect_img.shape[1] / scale)),
    )
    classical_quad = _clip_quad(to_full(classical.get("quad")), full_shape)
    if prediction is not None:
        # Re-derive the record: sanitizes peaks (NaN never strong)
        # and classifies geometry (standard vs relaxed_review).
        prediction = _prediction_record(
            prediction.get("quad"), list(prediction.get("peaks") or []),
            full_shape,
        )
    base = {
        "classical_quad": classical_quad,
        "docaligner_quad": (
            None if prediction is None else prediction["quad"]
        ),
        "prediction": prediction,
        "iou": None,
        "edge_support_classical": classical.get("edge_support", 0.0),
        "edge_support_docaligner": None,
        "final_quad": None,
        "candidate_quad": None,
        "quad_source": "none",
        "touches_border": bool(classical.get("touches_border")),
    }
    if override_quad is not None:
        base.update({
            "decision": "accepted", "reason": "quad_override",
            "final_quad": np.asarray(override_quad, dtype=np.float64),
            "quad_source": "quad_override",
            "confidence": 1.0,
        })
        return base

    classical_valid = classical["action"] in ("accept", "review") \
        and classical_quad is not None
    if prediction is None or not prediction["valid"]:
        if prediction is not None and prediction["review_candidate"]:
            # Strong peaks, tall/wide/full-frame geometry outside
            # the classical gates: a document is very likely
            # present, so this is review with the prediction as
            # candidate -- never auto-crop, never no_document,
            # whether or not classical also found something.
            base.update({
                "decision": "review",
                "reason": "docaligner_geometry_review_candidate",
                "candidate_quad": prediction["quad"],
                "confidence": round(prediction["mean_peak"] * 0.5, 4),
            })
        elif classical_valid:
            reason = (
                "docaligner_invalid_quad"
                if prediction is not None
                and prediction["reason"] == "invalid_quad"
                else "docaligner_weak_peak"
            )
            base.update({
                "decision": "review", "reason": reason,
                "candidate_quad": classical_quad,
                "confidence": round(classical["confidence"] * 0.5, 4),
            })
        else:
            # Weak/non-finite peaks and classical abstain: the
            # only true no-document outcome.
            base.update({
                "decision": "no_document", "reason": "no_document",
                "confidence": 0.0,
            })
        return base

    docaligner_quad = np.asarray(prediction["quad"], dtype=np.float64)
    if not classical_valid:
        # Classical abstained (incl. pale text_rows == 0) but
        # DocAligner sees a document: surface the candidate for
        # review, never auto-crop on DocAligner alone.
        base.update({
            "decision": "review",
            "reason": "pale_or_classical_abstain_docaligner_candidate",
            "candidate_quad": docaligner_quad,
            "confidence": round(prediction["mean_peak"] * 0.5, 4),
        })
        return base

    iou = _iou(classical_quad, docaligner_quad, full_shape)
    base["iou"] = round(float(iou), 4)
    if iou < AGREEMENT_IOU:
        base.update({
            "decision": "review", "reason": "corner_disagreement",
            "candidate_quad": classical_quad,
            "confidence": round(
                min(classical["confidence"], prediction["mean_peak"]) * 0.5, 4
            ),
        })
        return base

    # Border veto: a quad touching the frame edge may be a page
    # cropped by the photo itself. The classical confidence
    # penalty already demotes such pages to review; agreement
    # must not override that demotion into a silent auto-crop.
    # The same applies when only the prediction touches.
    margin = 3.0 / scale if scale > 0 else 3.0
    prediction_touches = bool(
        (docaligner_quad[:, 0] < margin).any()
        or (docaligner_quad[:, 0] > full_shape[1] - margin).any()
        or (docaligner_quad[:, 1] < margin).any()
        or (docaligner_quad[:, 1] > full_shape[0] - margin).any()
    )
    if classical.get("touches_border") or prediction_touches:
        base["touches_border"] = True
        base.update({
            "decision": "review", "reason": "border_touching",
            "candidate_quad": classical_quad,
            "confidence": round(
                min(classical["confidence"], prediction["mean_peak"]) * 0.5, 4
            ),
        })
        return base

    # Agreement: EdgeSnap both candidates at detection scale and
    # accept the snapped quad with the higher edge support.
    snapped_classical = _edge_snap(detect_img, classical["snapped_quad"])
    snapped_docaligner = _edge_snap(detect_img, docaligner_quad * scale)
    support_classical = _edge_support(detect_img, snapped_classical)
    support_docaligner = _edge_support(detect_img, snapped_docaligner)
    base["edge_support_classical"] = round(float(support_classical), 3)
    base["edge_support_docaligner"] = round(float(support_docaligner), 3)
    if max(support_classical, support_docaligner) < EDGESNAP_MIN_SUPPORT:
        base.update({
            "decision": "review", "reason": "edgesnap_failed",
            "candidate_quad": classical_quad,
            "confidence": round(classical["confidence"] * 0.5, 4),
        })
        return base
    if support_classical >= support_docaligner:
        chosen = snapped_classical
        quad_source = "classical"
    else:
        chosen = snapped_docaligner
        quad_source = "docaligner"
    base.update({
        "decision": "accepted", "reason": "classical_docaligner_agreement",
        "final_quad": _clip_quad(
            to_full(_expand_quad(chosen)), full_shape
        ),
        "quad_source": quad_source,
        "confidence": round(
            0.5 * classical["confidence"] + 0.5 * prediction["mean_peak"], 4
        ),
    })
    return base


def _confidence_summary(score: float, components: dict) -> dict:
    clean = {}
    for key, value in list(components.items())[:32]:
        if isinstance(value, bool):
            clean[key] = value
        elif isinstance(value, (int, float)) and math.isfinite(float(value)):
            clean[key] = value
        elif isinstance(value, (int, float)):
            clean[key] = 0.0
        else:
            clean[key] = str(value)[:128]
    safe_score = float(score) if math.isfinite(float(score)) else 0.0
    return {
        "stage": "corners",
        # Pre-U2.0c: thresholds are provisional, never claim calibrated.
        "calibration_status": "uncalibrated",
        "score": round(max(0.0, min(1.0, safe_score)), 4),
        "components": clean,
    }


def _decode_frame(pil_img: Any) -> Any:
    """One PIL frame -> RGB uint8 array, EXIF-normalized, alpha on white."""
    import numpy as np
    from PIL import Image, ImageOps

    frame = ImageOps.exif_transpose(pil_img)
    if frame.mode.startswith("I;16") or frame.mode == "I":
        arr = np.asarray(frame).astype(np.uint32)
        arr = np.clip(arr >> 8, 0, 255).astype(np.uint8)
        frame = Image.fromarray(arr).convert("RGB")
    elif frame.mode in ("RGBA", "LA") or (
        frame.mode == "P" and "transparency" in frame.info
    ):
        rgba = frame.convert("RGBA")
        background = Image.new("RGB", rgba.size, (255, 255, 255))
        background.paste(rgba, mask=rgba.split()[3])
        frame = background
    elif frame.mode != "RGB":
        frame = frame.convert("RGB")
    return np.asarray(frame).copy()


def run(ctx: Any, predictor: Any = None,
        model_name: str = DEFAULT_MODEL) -> dict:
    """scan_process entry point. ``predictor``/``model_name`` are
    internal seams (tests / U2.0c tuning); the supervisor calls
    ``run(ctx)`` and the frozen schema carries no model selector,
    so production always uses the locked default model in
    advisory_crosscheck mode."""
    import cv2
    import numpy as np
    from PIL import Image

    if model_name not in MODELS:
        _fail("validation_failed", "unknown docaligner model")
    args = _validate_args(ctx.args or {})
    deadline = _Deadline(ctx)
    sources = args["sources"]
    variants = args["variants"]
    overrides = args["quad_overrides"]
    # Validate override keys up front (fail before any decode).
    for index, artifact_id in enumerate(sources):
        _override_for(overrides, index, artifact_id, sources)

    docaligner = None
    model_verified = False
    predictor_kind = "injected" if predictor is not None else "not_run"

    def predict(img: Any) -> dict:
        nonlocal docaligner, model_verified, predictor_kind
        if predictor is not None:
            return predictor(img)
        if docaligner is None:
            docaligner = _DocAligner(ctx, model_name)
            model_verified = docaligner.verified
            predictor_kind = "onnxruntime"
        return docaligner.predict(img)

    Image.MAX_IMAGE_PIXELS = 200_000_000
    pages_manifest = []
    review_items = []
    overlay_files = []  # (name, bytes)
    variant_pages = {v: [] for v in variants}
    accepted = review = no_document = 0
    pages_dewarped = 0
    pages_dewarp_abstained = 0
    accepted_dewarp_reasons = []
    max_twist_score = 0.0
    pages_clip_warning = 0
    total_pages = 0
    total_pixels = 0
    produced_bytes = 0
    confidences = []
    ious = []
    peaks_seen = []

    for index, artifact_id in enumerate(sources):
        deadline.check()
        blob = _resolve_source(ctx, artifact_id)
        kind = _sniff(blob.path)
        if kind == "pdf":
            _fail(
                "unsupported_format",
                "scan_process takes document photos, not PDFs",
                hint="render PDF pages first, then scan the images",
            )
        if kind == "image/heic":
            _fail(
                "unsupported_format",
                "HEIC decoding is not pinned in the worker image",
                hint="convert to JPEG/PNG before upload",
            )
        if not kind.startswith("image/"):
            _fail("unsupported_format", "source is not a supported image")
        override_raw = _override_for(overrides, index, artifact_id, sources)
        try:
            pil = Image.open(blob.path)
        except Exception:
            _fail("validation_failed", "source image could not be decoded")
        with pil:
            # Untrusted embedded bytes: keep only a structurally
            # valid ICC profile; bogus/truncated ones are dropped
            # here and again at encode time.
            icc = _valid_icc_profile(pil.info.get("icc_profile"))
            n_frames = int(getattr(pil, "n_frames", 1) or 1)
            if override_raw is not None and n_frames > 1:
                _fail(
                    "validation_failed",
                    "quad_overrides cannot target a multi-frame source",
                )
            for frame_index in range(n_frames):
                deadline.check()
                total_pages += 1
                if total_pages > MAX_PAGES:
                    _fail("resource_limit", "scan page count exceeds cap")
                try:
                    pil.seek(frame_index)
                    width, height = pil.size
                except Exception:
                    _fail(
                        "validation_failed",
                        "source image could not be decoded",
                    )
                if width < 1 or height < 1:
                    _fail("validation_failed", "source image is empty")
                if width * height > MAX_DECODE_PIXELS:
                    _fail(
                        "resource_limit",
                        "image frame exceeds the decode pixel cap",
                    )
                total_pixels += width * height
                if total_pixels > MAX_TOTAL_PIXELS:
                    _fail(
                        "resource_limit",
                        "scan total decoded pixels exceed cap",
                    )
                try:
                    img = _decode_frame(pil)
                except OpError:
                    raise
                except Exception:
                    _fail(
                        "validation_failed",
                        "source image could not be decoded",
                    )
                full_h, full_w = img.shape[:2]
                scale = min(1.0, DETECT_MAX_DIM / max(full_h, full_w))
                if scale < 1.0:
                    detect_img = cv2.resize(
                        img,
                        (max(1, int(round(full_w * scale))),
                         max(1, int(round(full_h * scale)))),
                        interpolation=cv2.INTER_AREA,
                    )
                else:
                    detect_img = img
                deadline.check()
                classical = _classical_detect(detect_img)
                deadline.check()
                override_quad = None
                prediction = None
                if override_raw is not None:
                    override_quad = _validate_override_quad(
                        override_raw, full_w, full_h
                    )
                else:
                    deadline.check()
                    prediction = predict(img)
                    deadline.check()
                decision = _decide_page(
                    detect_img, scale, classical, prediction, override_quad
                )
                deadline.check()
                # The decision carries the re-classified prediction
                # (sanitized peaks, geometry tier); provenance and
                # review items use that record, never the raw one.
                prediction = decision["prediction"]
                if prediction is not None:
                    peaks_seen.append(prediction["mean_peak"])
                if decision["iou"] is not None:
                    ious.append(decision["iou"])
                confidences.append(decision["confidence"])
                page_no = frame_index + 1
                members_full = {
                    name: [
                        [round(x / scale, 2), round(y / scale, 2)]
                        for x, y in quad
                    ]
                    for name, quad in classical["members"].items()
                }
                page_record = {
                    "source_index": index,
                    "source_artifact_id": artifact_id,
                    "page": page_no,
                    "source_size_px": [full_w, full_h],
                    "decision": decision["decision"],
                    "reason": decision["reason"],
                    "classical": {
                        "action": classical["action"],
                        "reason": classical["reason"],
                        "confidence": classical["confidence"],
                        "agreement": classical["agreement"],
                        "edge_support": classical["edge_support"],
                        "text_rows": classical["text_rows"],
                        "touches_border": classical["touches_border"],
                        "medoid": classical["medoid"],
                        "members": members_full,
                        "quad": _quad_list(decision["classical_quad"]),
                    },
                    "docaligner": None if prediction is None else {
                        "quad": _quad_list(prediction["quad"]),
                        "peaks": prediction["peaks"],
                        "min_peak": prediction["min_peak"],
                        "mean_peak": prediction["mean_peak"],
                        "valid": prediction["valid"],
                        "strong_peak": prediction["strong_peak"],
                        "review_candidate": prediction["review_candidate"],
                        "geometry": prediction["geometry"],
                        "reason": prediction["reason"],
                    },
                    "touches_border": decision["touches_border"],
                    "iou_classical_docaligner": decision["iou"],
                    "edge_support_classical": decision[
                        "edge_support_classical"
                    ],
                    "edge_support_docaligner": decision[
                        "edge_support_docaligner"
                    ],
                    "final_quad": _quad_list(decision["final_quad"]),
                    "candidate_quad": _quad_list(decision["candidate_quad"]),
                    "quad_source": decision["quad_source"],
                }
                if decision["decision"] == "accepted":
                    accepted += 1
                    deadline.check()
                    warped = _warp_to_rect(img, decision["final_quad"])
                    deadline.check()
                    warped, dewarp_record = _dewarp_page(
                        warped, args["dewarp_requested"],
                        args["dewarp_engine"], deadline.check,
                    )
                    deadline.check()
                    dewarp_eff = dewarp_record["dewarp_effective"]
                    final_twist = dewarp_record["final"]
                    if dewarp_record["applied"]:
                        pages_dewarped += 1
                    if dewarp_record["abstained"]:
                        pages_dewarp_abstained += 1
                    accepted_dewarp_reasons.append(
                        dewarp_record["reason"]
                    )
                    max_twist_score = max(
                        max_twist_score, float(final_twist["twist_score"])
                    )
                    archival = (
                        _archival_color(warped)
                        if "archival_color" in variants else None
                    )
                    page_record["output_size_px"] = [
                        int(warped.shape[1]), int(warped.shape[0])
                    ]
                    quality = _quality_metrics(warped, archival)
                    quality.update({
                        "twist_score": final_twist["twist_score"],
                        "baseline_curl_px": final_twist["baseline_curl_px"],
                        "baseline_max_dev_px": final_twist[
                            "baseline_max_dev_px"
                        ],
                        "baseline_skew_deg": final_twist["baseline_skew_deg"],
                        "text_line_count": final_twist["text_line_count"],
                    })
                    if quality["border_ink_clipped"]:
                        pages_clip_warning += 1
                    page_record["quality"] = quality
                    page_record["dewarp_effective"] = dewarp_eff
                    page_record["dewarp_reason"] = dewarp_record["reason"]
                    page_record["dewarp"] = dewarp_record["dewarp"]
                    page_record["dewarp_metrics"] = {
                        "before": dewarp_record["before"],
                        "after": dewarp_record["after"],
                    }
                    for variant in variants:
                        deadline.check()
                        if variant == "archival_color":
                            variant_img = archival
                        elif variant == "rectified_raw":
                            variant_img = warped
                        else:
                            variant_img = _variant_image(warped, variant)
                        encoded = _encode_page(variant_img, variant, icc)
                        deadline.check()
                        produced_bytes += len(encoded[0])
                        if produced_bytes > MAX_PRODUCED_BYTES:
                            _fail(
                                "resource_limit",
                                "scan output exceeds produced byte cap",
                            )
                        variant_pages[variant].append(encoded)
                else:
                    page_record["dewarp_effective"] = "off"
                    page_record["dewarp_reason"] = "not_accepted"
                    page_record["dewarp"] = {
                        "engine": args["dewarp_engine"],
                        "mode": args["dewarp_requested"],
                        "applied": False,
                        "abstained": False,
                        "reason": "not_accepted",
                        "detail": "",
                        "twist_before": None,
                        "twist_after": None,
                    }
                    if decision["decision"] == "review":
                        review += 1
                    else:
                        no_document += 1
                    deadline.check()
                    overlay_name = "overlay-%03d-%02d.png" % (index, page_no)
                    overlay_bytes = _overlay_png(
                        detect_img, scale,
                        decision["classical_quad"],
                        decision["docaligner_quad"],
                        decision["reason"],
                        {
                            "source_artifact_id": artifact_id,
                            "source_index": index, "page": page_no,
                            "reason": decision["reason"],
                            "classical_quad": _quad_list(
                                decision["classical_quad"]
                            ),
                            "docaligner_quad": _quad_list(
                                decision["docaligner_quad"]
                            ),
                            "candidate_quad": _quad_list(
                                decision["candidate_quad"]
                            ),
                        },
                    )
                    deadline.check()
                    produced_bytes += len(overlay_bytes)
                    if produced_bytes > MAX_PRODUCED_BYTES:
                        _fail(
                            "resource_limit",
                            "scan output exceeds produced byte cap",
                        )
                    overlay_files.append((overlay_name, overlay_bytes))
                    overlay_id = (
                        "sha256:" + hashlib.sha256(overlay_bytes).hexdigest()
                    )
                    page_record["overlay_artifact_id"] = overlay_id
                    item = {
                        "item_id": "scan-%d-%d" % (index, page_no),
                        "stage": "corners",
                        "reason": decision["reason"],
                        "severity": "blocking",
                        "source_artifact_id": artifact_id,
                        "source_index": index,
                        "page": page_no,
                        "overlay_artifact_id": overlay_id,
                        "confidence_summary": _confidence_summary(
                            decision["confidence"],
                            {
                                "classical_action": classical["action"],
                                "classical_confidence": classical[
                                    "confidence"
                                ],
                                "text_rows": classical["text_rows"],
                                "docaligner_valid": bool(
                                    prediction and prediction["valid"]
                                ),
                                "docaligner_mean_peak": (
                                    prediction["mean_peak"]
                                    if prediction else 0.0
                                ),
                                "docaligner_geometry": (
                                    prediction["geometry"]
                                    if prediction else "none"
                                ),
                                "touches_border": decision[
                                    "touches_border"
                                ],
                                "iou": decision["iou"] or 0.0,
                            },
                        ),
                        "suggested_action": (
                            "confirm or adjust the candidate quad via "
                            "quad_overrides and resubmit"
                            if decision["decision"] == "review"
                            else "no document detected; replace or "
                            "remove this source"
                        ),
                    }
                    # Only a canonical TL-start quad may ride the
                    # review item (proto/schema contract); a
                    # non-canonical candidate still appears on the
                    # overlay and in the manifest.
                    if _is_canonical_quad(decision["candidate_quad"]):
                        item["candidate_quad"] = _quad_list(
                            decision["candidate_quad"]
                        )
                    labeled_quads = {}
                    if _is_canonical_quad(decision["classical_quad"]):
                        labeled_quads["classical"] = _quad_list(
                            decision["classical_quad"]
                        )
                    if _is_canonical_quad(decision["docaligner_quad"]):
                        labeled_quads["docaligner"] = _quad_list(
                            decision["docaligner_quad"]
                        )
                    if labeled_quads:
                        item["candidate_quads"] = labeled_quads
                    if (
                        decision["decision"] == "review"
                        and "classical" in labeled_quads
                        and "docaligner" in labeled_quads
                    ):
                        item["suggested_action"] = (
                            "inspect overlay (green=classical, "
                            "magenta=docaligner) and resubmit chosen "
                            "quad from candidate_quads via "
                            "quad_overrides"
                        )
                    review_items.append(item)
                pages_manifest.append(page_record)
        ctx.progress(index + 1, len(sources), "scan")

    if accepted == 0 and review == 0:
        _fail(
            "no_document",
            "no document detected in any source",
            hint="check the photo contains a document page",
        )

    deadline.check()
    # Assemble variant artifacts (PDF, or a lone image when
    # assemble_pdf is false and exactly one page was accepted).
    # When assemble_pdf=false is overridden (accepted != 1), the
    # override is disclosed in the result confidence components
    # and the manifest note -- never silently.
    variant_files = []  # (variant, name, bytes, media_type)
    variant_ids = {}
    assemble_effective = bool(args["assemble_pdf"] or accepted != 1)
    assemble_note = None
    if not args["assemble_pdf"] and accepted > 1:
        assemble_note = (
            "assemble_pdf=false overridden: %d accepted pages "
            "assembled into PDF" % accepted
        )
    for variant in variants:
        pages = variant_pages[variant]
        if not pages:
            continue
        deadline.check()
        if assemble_effective:
            # Provenance (profile/sources/engine/dewarp) is
            # manifest-only; the PDF metadata stays boring.
            data = _assemble_pdf(pages, variant)
            name = "variant-%s.pdf" % variant
            media_type = "application/pdf"
        else:
            data, media_type = pages[0][0], pages[0][1]
            ext = "png" if media_type == "image/png" else "jpg"
            name = "variant-%s.%s" % (variant, ext)
        variant_files.append((variant, name, data, media_type))
        variant_ids[variant] = "sha256:" + hashlib.sha256(data).hexdigest()

    dewarp_effective_job = (
        _DEWARP_ENGINE_LABELS[args["dewarp_engine"]]
        if pages_dewarped > 0 else "off"
    )
    if not accepted_dewarp_reasons:
        dewarp_reason_job = "not_accepted"
    elif all(
        reason == accepted_dewarp_reasons[0]
        for reason in accepted_dewarp_reasons
    ):
        dewarp_reason_job = accepted_dewarp_reasons[0]
    else:
        dewarp_reason_job = "mixed"
    manifest = {
        "schema": "scan_process.manifest.v1",
        "tool": "scan_process",
        "profile": args["profile"],
        "variants_requested": variants,
        "variant_artifact_ids": variant_ids,
        "assemble_pdf_requested": args["assemble_pdf"],
        "assemble_pdf_effective": assemble_effective if accepted else False,
        "assemble_pdf_note": assemble_note,
        "dewarp_requested": args["dewarp_requested"],
        "dewarp_engine": args["dewarp_engine"],
        "dewarp_effective": dewarp_effective_job,
        "docaligner": {
            "mode": DOCALIGNER_MODE,
            "model": MODELS[model_name][1],
            "model_sha256": _model_manifest_digest(model_name),
            "model_verified": model_verified,
            "predictor": predictor_kind,
            "agreement_iou": AGREEMENT_IOU,
            "min_peak": DOCALIGNER_MIN_PEAK,
            "mean_peak": DOCALIGNER_MEAN_PEAK,
        },
        "pages": pages_manifest,
        "review_count": len(review_items),
    }
    manifest_bytes = json.dumps(
        manifest, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    total_out = (
        sum(len(d) for _v, _n, d, _m in variant_files)
        + sum(len(d) for _n, d in overlay_files)
        + len(manifest_bytes)
    )
    if total_out > MAX_PRODUCED_BYTES:
        _fail("resource_limit", "scan output exceeds produced byte cap")

    deadline.check()
    produced = []
    for _variant, name, data, media_type in variant_files:
        deadline.check()
        produced.append(_produced(
            ctx, name, data, media_type, "variant", "derivative"
        ))
    for name, data in overlay_files:
        deadline.check()
        produced.append(_produced(
            ctx, name, data, "image/png", "overlay", "ephemeral_sensitive"
        ))
    deadline.check()
    produced.append(_produced(
        ctx, "scan-manifest.json", manifest_bytes,
        "application/json", "manifest", "derivative",
    ))

    score = float(np.mean(confidences)) if confidences else 0.0
    components = {
        "profile": args["profile"],
        "docaligner_mode": DOCALIGNER_MODE,
        "docaligner_model": MODELS[model_name][1],
        "dewarp_effective": dewarp_effective_job,
        "dewarp_engine": args["dewarp_engine"],
        "dewarp_reason": dewarp_reason_job,
        "pages_total": total_pages,
        "pages_accepted": accepted,
        "pages_review": review,
        "pages_no_document": no_document,
        "pages_dewarped": pages_dewarped,
        "pages_dewarp_abstained": pages_dewarp_abstained,
        "max_twist_score": round(max_twist_score, 4),
        "pages_clip_warning": pages_clip_warning,
        "mean_iou": round(float(np.mean(ious)), 4) if ious else 0.0,
        "mean_docaligner_peak": (
            round(float(np.mean(peaks_seen)), 4) if peaks_seen else 0.0
        ),
    }
    if assemble_note:
        # Result-level disclosure of the assemble_pdf override
        # (the frozen output shape has no free-text note field;
        # confidence components are its bounded string channel).
        components["assemble_pdf_note"] = assemble_note
    data_out = {
        "job_id": _job_id(ctx),
        "state": "completed",
        "variant_artifact_ids": variant_ids,
        "review_count": len(review_items),
        "needs_review": bool(review_items),
        "review_items": review_items,
        "confidence_summary": _confidence_summary(score, components),
    }
    if variant_ids:
        primary = (
            "archival_color" if "archival_color" in variant_ids
            else next(v for v in variants if v in variant_ids)
        )
        data_out["output_artifact_id"] = variant_ids[primary]
    return {"data": data_out, "produced_files": produced}
