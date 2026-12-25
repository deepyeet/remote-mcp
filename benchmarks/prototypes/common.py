"""Shared U0.4 prototype harness helpers.

Synthetic/public fixtures only (plan v2 section 6.1): fixtures are
regenerated in memory by the U0.2 generator and hash-checked against the
committed slim manifest before any prototype sees them. Ground truth is
held by the harness for scoring only; prototype functions receive fixture
bytes (plus, where the real operation takes a declared request parameter
such as an image transform name, a corpus query, or form values to fill,
that declared parameter -- never the expected answer).
"""
from __future__ import annotations

import hashlib
import io
import json
import math
import resource
import sys
import time
from pathlib import Path

BENCH = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BENCH))

import generate_fixtures as gen  # noqa: E402

Z95 = 1.959963984540054


def wilson(successes: int, n: int, z: float = Z95) -> tuple[float, float]:
    if n <= 0:
        return (0.0, 1.0)
    p = successes / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    lo = 0.0 if successes == 0 else max(0.0, centre - half)
    hi = 1.0 if successes == n else min(1.0, centre + half)
    return (round(lo, 4), round(hi, 4))


def load_prereg() -> dict:
    return gen.load_prereg()


def manifest_index(manifest_name: str = "manifest.json") -> dict:
    manifest = json.loads((BENCH / "fixtures" / manifest_name).read_text())
    return {fid: (fid.rsplit("/", 2)[0], fid.rsplit("/", 2)[1], sha)
            for fid, sha, _size in manifest["fixtures"]}


def iter_fixtures(split: str, classes: list[str] | None = None):
    """Yield (entry, data) for one split, hash-verified vs the manifest.

    heldout_v2 (U2.0b one-shot) regenerates from the U2.0a amendment
    preregistration and hash-checks against the heldout slim manifest,
    with the amendment per-class n (50, 100 for zero-tolerance classes).
    tune/test keep the v1 preregistration/manifest exactly.
    """
    if split == gen.HELDOUT_SPLIT:
        prereg = gen.load_amendment()
        index = manifest_index("heldout_v2-manifest.json")
    else:
        prereg = load_prereg()
        index = manifest_index()
    for class_index, cls in enumerate(prereg["classes"]):
        if classes and cls["name"] not in classes:
            continue
        n = (gen.class_n(prereg, cls) if split == gen.HELDOUT_SPLIT
             else prereg["splits"][split])
        for i in range(n):
            data, entry = gen.generate_one(prereg, class_index, cls, split, i)
            fid = entry["fixture_id"]
            if index[fid][2] != entry["sha256"]:
                raise RuntimeError(f"fixture hash drift vs manifest: {fid}")
            yield entry, data


def polygon_iou(a, b, shape: tuple[int, int]) -> float:
    """Rasterised polygon IoU. shape is (height, width)."""
    import cv2
    import numpy as np

    masks = []
    for poly in (a, b):
        mask = np.zeros(shape, dtype=np.uint8)
        pts = np.array([[round(float(x)), round(float(y))] for x, y in poly],
                       dtype=np.int32)
        cv2.fillPoly(mask, [pts], 1)
        masks.append(mask.astype(bool))
    union = int((masks[0] | masks[1]).sum())
    if union == 0:
        return 0.0
    return float((masks[0] & masks[1]).sum()) / union


def point_in_polygon(pt, poly) -> bool:
    x, y = pt
    inside = False
    n = len(poly)
    for i in range(n):
        x1, y1 = poly[i]
        x2, y2 = poly[(i + 1) % n]
        if (y1 > y) != (y2 > y):
            xin = x1 + (y - y1) * (x2 - x1) / (y2 - y1)
            if x < xin:
                inside = not inside
    return inside


def levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1,
                           prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def cer(reference: str, hypothesis: str) -> float:
    if not reference:
        return 0.0 if not hypothesis else 1.0
    return levenshtein(reference, hypothesis) / len(reference)


def peak_rss_mib() -> float:
    # VmHWM equivalent: ru_maxrss is KiB on Linux.
    return round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024, 1)


class Timer:
    def __enter__(self):
        self.t0 = time.perf_counter()
        return self

    def __exit__(self, *exc):
        self.seconds = time.perf_counter() - self.t0
        return False


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_image(data: bytes):
    import numpy as np
    from PIL import Image

    img = Image.open(io.BytesIO(data)).convert("RGB")
    return np.asarray(img)


def summarise(rows: list[dict]) -> dict:
    """Per-class pass counts with Wilson95 from result rows."""
    per: dict[str, dict] = {}
    for r in rows:
        bucket = per.setdefault(r["class"], {"n": 0, "passed": 0,
                                             "failures": {}})
        bucket["n"] += 1
        if r["passed"]:
            bucket["passed"] += 1
        elif r.get("failure_category"):
            cat = r["failure_category"]
            bucket["failures"][cat] = bucket["failures"].get(cat, 0) + 1
    for bucket in per.values():
        bucket["pass_rate"] = round(bucket["passed"] / bucket["n"], 4)
        bucket["wilson95"] = list(wilson(bucket["passed"], bucket["n"]))
    return per
