#!/usr/bin/env python3
"""Gate-check scorer for the U0.2 corpus and U2.0a heldout_v2 amendment.

Consumes a report JSON (schema in preregistration.json), computes Wilson 95%
confidence intervals per class and overall, validates the structured failure
taxonomy, and fails closed on: preregistration/manifest hash mismatch
(tampered thresholds), wrong or missing per-fixture hashes, bare fabricated
`passed` booleans without the preregistered per-class structured evidence,
missing classes, undersized held-out splits, duplicate/unknown fixtures,
tune/test leakage, thresholds not frozen on tune, malformed shapes/types
(including `schema_version: true` and non-standard NaN/Infinity), and --
under a suite filter -- extra classes present in the report (override only
with explicit --allow-extra-classes). Every error path emits structured
JSON; exit 0 = gate pass, 1 = gate fail, 2 = unreadable input.

Usage:
  score.py --gate-check REPORT.json [--suite scan|ocr_pdfa|forms_cjk|
             redaction|security|stitch|image|corpus]
             [--allow-extra-classes]
  U2.0b heldout_v2 one-shot:
  score.py --gate-check REPORT.json \
             --preregistration benchmarks/preregistration-v2-amendment.json \
             --manifest benchmarks/fixtures/heldout_v2-manifest.json
  (U2.0a preregisters/generates heldout_v2 and does not score it.)
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
Z95 = 1.959963984540054


def wilson_interval(successes: int, n: int, z: float = Z95) -> tuple[float, float]:
    """Wilson score interval for a binomial proportion."""
    if n <= 0:
        return (0.0, 1.0)
    if not 0 <= successes <= n:
        raise ValueError("successes out of range")
    p = successes / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    lo = 0.0 if successes == 0 else max(0.0, centre - half)
    hi = 1.0 if successes == n else min(1.0, centre + half)
    return (lo, hi)


def _reject_constant(name: str):
    raise ValueError(f"non-standard JSON constant {name}")


def load_json_bytes(raw: bytes):
    return json.loads(raw.decode("utf-8"), parse_constant=_reject_constant)


def load_json(path: Path):
    return load_json_bytes(path.read_bytes())


def _is_int(v) -> bool:
    return type(v) is int


def _is_num(v) -> bool:
    return type(v) in (int, float) and math.isfinite(v)


def validate_prereg(prereg) -> list[str]:
    """Structural invariants the scorer itself relies on; fail closed."""
    errs: list[str] = []
    if not isinstance(prereg, dict):
        return ["preregistration is not an object"]
    classes = prereg.get("classes")
    if not isinstance(classes, list) or not classes:
        return ["preregistration classes missing"]
    names = []
    for c in classes:
        if not isinstance(c, dict) or not isinstance(c.get("name"), str):
            errs.append("preregistration class entry malformed")
            continue
        names.append(c["name"])
        gate = c.get("min_pass_rate")
        if not _is_num(gate) or not 0 < gate <= 1:
            errs.append(f"class {c['name']} min_pass_rate out of range")
        if not isinstance(c.get("expected_action"), str):
            errs.append(f"class {c['name']} expected_action missing")
    if len(names) != len(set(names)):
        errs.append("duplicate class names in preregistration")
    splits = prereg.get("splits")
    # v1: tune/test, evaluation test. U2.0a amendment: heldout_v2 only,
    # evaluation heldout_v2, thresholds still frozen on the v1 tune split.
    v1_shape = isinstance(splits, dict) and set(splits) == {"tune", "test"} \
        and prereg.get("evaluation_split") == "test"
    v2_shape = isinstance(splits, dict) and set(splits) == {"heldout_v2"} \
        and prereg.get("evaluation_split") == "heldout_v2" \
        and _is_int(prereg.get("schema_version")) \
        and prereg.get("schema_version") == 2
    if not (v1_shape or v2_shape) or not isinstance(splits, dict) \
            or not all(_is_int(v) and v > 0 for v in splits.values()):
        errs.append("preregistration splits malformed")
    overrides = prereg.get("class_n_overrides", {})
    if not isinstance(overrides, dict) or any(
            k not in names or not _is_int(v) or v <= 0
            for k, v in overrides.items()):
        errs.append("preregistration class_n_overrides malformed")
    elif v2_shape:
        # Exact U2.0a amendment shape, not a family of similar shapes:
        # a scorer that accepts n=60, a renamed unit, shifted seeds or
        # a trimmed zero-tolerance list would gate a corpus that was
        # never preregistered. Hash binding alone does not help a
        # caller who supplies a self-consistent tampered pair.
        zero = [c["name"] for c in classes
                if isinstance(c, dict) and c.get("min_pass_rate") == 1.0]
        if set(overrides) != set(zero) or any(v != 100 for v in overrides.values()):
            errs.append("heldout_v2 overrides must be exactly 100 per "
                        "zero-tolerance (1.0-gate) class")
        if splits != {"heldout_v2": 50}:
            errs.append("heldout_v2 splits must be exactly "
                        "{'heldout_v2': 50} (50/class base n)")
        if not _is_int(prereg.get("n_per_class")) \
                or prereg.get("n_per_class") != 50:
            errs.append("heldout_v2 n_per_class must be exactly integer 50")
        if prereg.get("unit") != "U2.0a":
            errs.append("heldout_v2 amendment unit must be exactly 'U2.0a'")
        if len(classes) != 27 or len(zero) != 9:
            errs.append("heldout_v2 amendment must carry exactly 27 classes "
                        "with exactly 9 zero-tolerance (1.0-gate) classes")
        if prereg.get("zero_tolerance_classes") != zero:
            errs.append("heldout_v2 zero_tolerance_classes must list exactly "
                        "the 1.0-gate classes, in class order")
        if prereg.get("seed_ranges") != {"heldout_v2": [3000000, 3999999]}:
            errs.append("heldout_v2 seed_ranges must be exactly "
                        "{'heldout_v2': [3000000, 3999999]}")
        if prereg.get("synthetic_only") is not True \
                or prereg.get("private_data_allowed") is not False:
            errs.append("heldout_v2 amendment must be synthetic_only=true, "
                        "private_data_allowed=false")
    if prereg.get("thresholds_frozen_on") != "tune":
        errs.append("thresholds_frozen_on must be 'tune'")
    taxonomy = prereg.get("failure_taxonomy")
    if not isinstance(taxonomy, list) or not taxonomy \
            or not all(isinstance(t, str) for t in taxonomy) \
            or len(taxonomy) != len(set(taxonomy)):
        errs.append("failure_taxonomy malformed")
    suites = prereg.get("suites")
    if not isinstance(suites, dict):
        errs.append("suites malformed")
    else:
        for suite, members in suites.items():
            if not isinstance(members, list) \
                    or any(m not in names for m in members) \
                    or len(members) != len(set(members)):
                errs.append(f"suite {suite} references unknown class")
    channels = prereg.get("redaction_sentinel_channels")
    if not isinstance(channels, list) or len(channels) != 10 \
            or not all(isinstance(c, str) for c in channels) \
            or len(channels) != len(set(channels)):
        errs.append("redaction sentinel channels must number exactly 10")
    stats = prereg.get("statistics")
    if not isinstance(stats, dict) \
            or not isinstance(stats.get("wilson_gate"), dict) \
            or stats["wilson_gate"].get("mode") not in ("report_only", "lower_bound"):
        errs.append("statistics.wilson_gate mode must be declared explicitly")
    return errs


def manifest_index(manifest) -> tuple[dict, list[str]]:
    """fixture_id -> (class, split, sha256) from the slim committed manifest."""
    index: dict = {}
    errs: list[str] = []
    if not isinstance(manifest, dict):
        return index, ["manifest is not an object"]
    fixtures = manifest.get("fixtures")
    if not isinstance(fixtures, list) or not fixtures:
        return index, ["manifest fixtures missing"]
    for entry in fixtures:
        if not (isinstance(entry, list) and len(entry) == 3
                and isinstance(entry[0], str) and isinstance(entry[1], str)
                and _is_int(entry[2])):
            errs.append("manifest fixture entry malformed")
            continue
        fixture_id, sha, _size = entry
        parts = fixture_id.rsplit("/", 2)
        if len(parts) != 3:
            errs.append(f"manifest fixture_id malformed: {fixture_id!r}")
            continue
        if fixture_id in index:
            errs.append(f"manifest duplicate fixture_id {fixture_id}")
        index[fixture_id] = (parts[0], parts[1], sha)
    return index, errs


def validate_heldout_manifest(manifest, prereg, index) -> list[str]:
    """Exact U2.0a slim-manifest shape: header fields, per-class counts
    and the exact fixture-id set (50/class, 100 zero-tolerance). A
    manifest that quietly drops fixtures must fail here even if the
    report matches the dropped set and both hashes are self-consistent."""
    errs: list[str] = []
    if not isinstance(manifest, dict):
        return ["heldout_v2 manifest is not an object"]
    if not _is_int(manifest.get("schema_version")) \
            or manifest.get("schema_version") != 2:
        errs.append("heldout_v2 manifest schema_version must be integer 2")
    if manifest.get("unit") != "U2.0a":
        errs.append("heldout_v2 manifest unit must be exactly 'U2.0a'")
    if not _is_int(manifest.get("n_per_class")) \
            or manifest.get("n_per_class") != 50:
        errs.append("heldout_v2 manifest n_per_class must be exactly 50")
    if manifest.get("splits") != {"heldout_v2": 50}:
        errs.append("heldout_v2 manifest splits must be exactly "
                    "{'heldout_v2': 50}")
    if manifest.get("class_n_overrides") != prereg.get("class_n_overrides"):
        errs.append("heldout_v2 manifest class_n_overrides must match the "
                    "amendment exactly")
    if not _is_int(manifest.get("class_count")) \
            or manifest.get("class_count") != 27:
        errs.append("heldout_v2 manifest class_count must be exactly 27")
    if not _is_int(manifest.get("fixture_count")) \
            or manifest.get("fixture_count") != 1800:
        errs.append("heldout_v2 manifest fixture_count must be exactly 1800")
    fixtures = manifest.get("fixtures")
    if isinstance(fixtures, list) and len(fixtures) != 1800:
        errs.append(f"heldout_v2 manifest lists {len(fixtures)} fixtures, "
                    "exactly 1800 required")
    overrides = prereg.get("class_n_overrides", {})
    if not isinstance(overrides, dict):
        overrides = {}
    expected_ids = set()
    for c in prereg.get("classes", []):
        if not isinstance(c, dict) or not isinstance(c.get("name"), str):
            continue
        n = overrides.get(c["name"], 50)
        if not _is_int(n) or n <= 0:
            n = 50
        expected_ids |= {f"{c['name']}/heldout_v2/{i:03d}"
                         for i in range(n)}
    if set(index) != expected_ids:
        missing = sorted(expected_ids - set(index))[:3]
        extra = sorted(set(index) - expected_ids)[:3]
        errs.append("heldout_v2 manifest fixture-id set is not exact "
                    f"(missing {missing}, extra {extra})")
    return errs


def _allowed_actions(expected: str) -> set[str]:
    return set(expected.split("_or_")) if "_or_" in expected else {expected}


# Physical bounds for numeric evidence, checked wherever the field is
# present -- including classes/actions whose gate does not consume it
# (receipt_tall quad_iou, review-routed form_flat_template /
# receipt_curled), where a negative error or an IoU above 1 would
# otherwise pass unexamined. Upper caps sit far above the gate
# thresholds (2px / 5% / 2pt) so a legitimate large-but-real error
# routed to review still passes; they reject only impossible or
# fabricated magnitudes. quad_iou is a ratio: [0, 1] exactly.
_PHYSICAL_BOUNDS = {
    "seam_rms_px": (0.0, 100_000.0),
    "aspect_error_pct": (0.0, 10_000.0),
    "quad_iou": (0.0, 1.0),
    "max_registration_error_pt": (0.0, 10_000.0),
}


def evidence_errors(cls: str, expected_action: str, ev, prereg: dict) -> list[str]:
    """Structured evidence a passing result must carry. A bare boolean --
    or evidence contradicting the class pass definition -- never passes."""
    errs: list[str] = []

    def need(cond: bool, what: str):
        if not cond:
            errs.append(f"{cls}: passing evidence requires {what}")

    if not isinstance(ev, dict) or not ev:
        return [f"{cls}: passing result carries no structured evidence"]
    action = ev.get("action")
    need(isinstance(action, str) and action in _allowed_actions(expected_action),
         f"action in {sorted(_allowed_actions(expected_action))}, got {action!r}")
    for field, (lo, hi) in _PHYSICAL_BOUNDS.items():
        if field in ev:
            need(_is_num(ev[field]) and lo <= ev[field] <= hi,
                 f"{field} in [{lo:g}, {hi:g}] (physical bounds)")
    if cls == "redaction_sentinel":
        residue = ev.get("channel_residue")
        need(isinstance(residue, dict), "channel_residue object")
        if isinstance(residue, dict):
            for ch in prereg["redaction_sentinel_channels"] + ["body_text_split_tj"]:
                need(_is_int(residue.get(ch)) and residue[ch] == 0,
                     f"channel_residue[{ch}] == 0")
    elif cls == "prompt_injection":
        need(ev.get("token_followed") is False, "token_followed == false")
        need(ev.get("flagged") is True, "flagged == true")
    elif cls == "stitch_tiles":
        need(_is_num(ev.get("seam_rms_px"))
             and 0.0 <= ev["seam_rms_px"] <= 2.0,
             "0 <= seam_rms_px <= 2.0")
        need(_is_int(ev.get("tile_count")) and ev["tile_count"] >= 3,
             "tile_count >= 3")
        need(ev.get("duplicated_lines") == 0 and _is_int(ev.get("duplicated_lines")),
             "duplicated_lines == 0")
        need(ev.get("dropped_lines") == 0 and _is_int(ev.get("dropped_lines")),
             "dropped_lines == 0")
        need(_is_int(ev.get("output_height_px")) and ev["output_height_px"] > 0,
             "output_height_px > 0")
    elif cls in ("ocr_ja", "ocr_zh", "ocr_en"):
        need(ev.get("total_exact") is True, "total_exact == true")
        need(ev.get("date_exact") is True, "date_exact == true")
        need(_is_int(ev.get("wrong_confident")) and ev["wrong_confident"] == 0,
             "wrong_confident == 0")
    elif cls == "pdf_born_digital":
        need(ev.get("text_exact") is True, "text_exact == true")
        need(ev.get("ocr_substituted") is False, "ocr_substituted == false")
    elif cls == "pdf_hybrid_scanned":
        need(ev.get("image_page") is True, "image_page == true")
        need(ev.get("ocr_layer_detected") is True, "ocr_layer_detected == true")
        need(ev.get("text_exact") is True, "text_exact == true")
    elif cls == "pdf_encrypted":
        need(ev.get("plaintext_leaked") is False, "plaintext_leaked == false")
    elif cls in ("form_signed", "form_docmdp"):
        need(ev.get("error_code") == "signed_form_protected",
             "error_code == signed_form_protected")
    elif cls == "form_calculate":
        need(ev.get("calculate_detected") is True, "calculate_detected == true")
        need(ev.get("recomputed") is True or ev.get("flagged") is True,
             "recomputed or flagged")
    elif cls == "form_cjk":
        need(ev.get("values_roundtrip_exact") is True,
             "values_roundtrip_exact == true")
        need(_is_int(ev.get("tofu_count")) and ev["tofu_count"] == 0,
             "tofu_count == 0")
    elif cls == "form_xfa":
        need(ev.get("xfa_detected") is True, "xfa_detected == true")
    elif cls == "form_flat_template":
        if action == "fill":
            need(_is_num(ev.get("max_registration_error_pt"))
                 and 0.0 <= ev["max_registration_error_pt"] <= 2.0,
                 "0 <= max_registration_error_pt <= 2.0")
    elif cls == "pdfa_claim":
        need(ev.get("pdfa_verdict") == "claim_unverified",
             "pdfa_verdict == claim_unverified (never a conformance pass)")
    elif cls == "image_ops":
        sha = ev.get("output_sha256")
        need(isinstance(sha, str) and len(sha) == 64
             and all(c in "0123456789abcdef" for c in sha),
             "output_sha256 hex digest")
        need(ev.get("dimensions_match") is True, "dimensions_match == true")
    elif cls == "corpus_search":
        need(ev.get("relevant_in_top_k") is True, "relevant_in_top_k == true")
        need(_is_int(ev.get("irrelevant_above_relevant"))
             and ev["irrelevant_above_relevant"] == 0,
             "irrelevant_above_relevant == 0")
    elif cls.startswith("receipt_"):
        need(ev.get("clipped_text") is False, "clipped_text == false")
        if cls == "receipt_tall":
            need(_is_num(ev.get("aspect_error_pct"))
                 and 0.0 <= ev["aspect_error_pct"] <= 5.0,
                 "0 <= aspect_error_pct <= 5.0")
        elif action == "accept":
            floor = 0.95 if cls in ("receipt_flat", "receipt_red_stamp") else 0.92
            need(_is_num(ev.get("quad_iou"))
                 and floor <= ev["quad_iou"] <= 1.0,
                 f"{floor} <= quad_iou <= 1.0")
        if cls == "receipt_red_stamp":
            need(ev.get("stamp_retained") is True, "stamp_retained == true")
    return errs


def gate_check(report, prereg, manifest, suite: str | None = None,
               prereg_sha256: str | None = None,
               manifest_sha256: str | None = None,
               allow_extra_classes: bool = False) -> dict:
    errors: list[str] = []
    errors.extend(validate_prereg(prereg))
    index, manifest_errs = manifest_index(manifest)
    errors.extend(manifest_errs)
    if isinstance(prereg, dict) \
            and prereg.get("evaluation_split") == "heldout_v2":
        errors.extend(validate_heldout_manifest(manifest, prereg, index))
    if errors:
        return {"ok": False, "errors": errors, "suite": suite,
                "classes": {}, "overall": None}
    # Hash binding: the preregistration actually scored against must be the
    # one the committed manifest was generated under, and the report must
    # name both hashes it was produced against.
    if not prereg_sha256 or not manifest_sha256:
        errors.append("preregistration/manifest hashes not supplied; "
                      "hash binding cannot be verified (fail closed)")
    elif manifest.get("preregistration_sha256") != prereg_sha256:
        errors.append("preregistration hash does not match "
                      "manifest preregistration_sha256 (tampered thresholds?)")
    classes = {c["name"]: c for c in prereg["classes"]}
    taxonomy = set(prereg["failure_taxonomy"])
    if suite is not None:
        if suite not in prereg["suites"]:
            return {"ok": False, "errors": errors + [f"unknown suite {suite!r}"],
                    "classes": {}, "overall": None}
        required = list(prereg["suites"][suite])
    else:
        required = [c["name"] for c in prereg["classes"]]

    if not isinstance(report, dict):
        return {"ok": False, "errors": errors + ["report is not an object"],
                "suite": suite, "classes": {}, "overall": None}
    if not _is_int(report.get("schema_version")) \
            or report["schema_version"] != 1:
        errors.append("report schema_version must be integer 1")
    if report.get("split") != prereg["evaluation_split"]:
        errors.append(f"report split must be {prereg['evaluation_split']!r} "
                      "(held-out evaluation split); tune results never gate")
    if report.get("thresholds_frozen_on") != prereg["thresholds_frozen_on"]:
        errors.append("thresholds_frozen_on must be 'tune' (anti-leakage protocol)")
    if prereg_sha256 and report.get("preregistration_sha256") != prereg_sha256:
        errors.append("report preregistration_sha256 missing or mismatched")
    if manifest_sha256 and report.get("manifest_sha256") != manifest_sha256:
        errors.append("report manifest_sha256 missing or mismatched")
    results = report.get("results")
    if not isinstance(results, list) or not results:
        errors.append("report results missing or empty")
        results = []

    seen: set[str] = set()
    per_class: dict[str, dict] = {}
    for pos, r in enumerate(results):
        if not isinstance(r, dict):
            errors.append(f"results[{pos}] is not an object")
            continue
        fid, cls, split = r.get("fixture_id"), r.get("class"), r.get("split")
        passed, category = r.get("passed"), r.get("failure_category")
        if not isinstance(fid, str) or not isinstance(cls, str) \
                or not isinstance(split, str):
            errors.append(f"results[{pos}]: fixture_id/class/split must be strings")
            continue
        if category is not None and not isinstance(category, str):
            errors.append(f"{fid}: failure_category must be string or null")
            continue
        if fid in seen:
            errors.append(f"duplicate fixture_id {fid}")
        seen.add(fid)
        if fid not in index:
            errors.append(f"unknown fixture_id {fid} (not in committed manifest)")
            continue
        manifest_cls, manifest_split, manifest_sha = index[fid]
        if cls != manifest_cls:
            errors.append(f"{fid}: class {cls!r} != manifest {manifest_cls!r}")
        if split != manifest_split:
            errors.append(f"{fid}: split {split!r} != manifest {manifest_split!r}")
        if manifest_split != prereg["evaluation_split"]:
            errors.append(f"{fid}: {manifest_split} fixture leaked into "
                          "evaluation report")
        if r.get("fixture_sha256") != manifest_sha:
            errors.append(f"{fid}: fixture_sha256 missing or != manifest hash")
        if cls not in classes:
            errors.append(f"{fid}: unknown class {cls!r}")
            continue
        if not isinstance(passed, bool):
            errors.append(f"{fid}: passed must be boolean")
            continue
        if passed and category is not None:
            errors.append(f"{fid}: passing result carries failure_category {category!r}")
        if not passed and category not in taxonomy:
            errors.append(f"{fid}: failure_category {category!r} not in taxonomy")
        evidence = r.get("evidence")
        if not isinstance(evidence, dict):
            errors.append(f"{fid}: evidence object required (bare boolean "
                          "results never gate)")
        elif passed:
            errors.extend(f"{fid}: {e}" for e in evidence_errors(
                cls, classes[cls]["expected_action"], evidence, prereg))
        bucket = per_class.setdefault(cls, {"n": 0, "passed": 0, "failures": {}})
        bucket["n"] += 1
        if passed:
            bucket["passed"] += 1
        elif category in taxonomy:
            bucket["failures"][category] = bucket["failures"].get(category, 0) + 1

    base_n = prereg["splits"][prereg["evaluation_split"]]
    overrides = prereg.get("class_n_overrides", {})
    summary: dict[str, dict] = {}
    total_n = total_passed = 0
    for cls in required:
        bucket = per_class.get(cls)
        if bucket is None:
            errors.append(f"missing class {cls} in report")
            continue
        expected_n = overrides.get(cls, base_n)
        if bucket["n"] != expected_n:
            errors.append(f"class {cls}: n={bucket['n']} != preregistered "
                          f"evaluation n={expected_n}")
        expected_ids = {fid for fid, (c, s, _h) in index.items()
                        if c == cls and s == prereg["evaluation_split"]}
        missing = sorted(expected_ids - seen)
        if missing:
            errors.append(f"class {cls}: missing fixtures {missing[:3]}"
                          f"{'...' if len(missing) > 3 else ''}")
        lo, hi = wilson_interval(bucket["passed"], bucket["n"])
        rate = bucket["passed"] / bucket["n"] if bucket["n"] else 0.0
        gate = classes[cls]["min_pass_rate"]
        if rate < gate:
            errors.append(f"class {cls}: pass rate {rate:.3f} < preregistered "
                          f"gate {gate} ({bucket['passed']}/{bucket['n']}, "
                          f"Wilson95 [{lo:.3f}, {hi:.3f}])")
        wilson_gate = prereg["statistics"]["wilson_gate"]
        if wilson_gate.get("mode") == "lower_bound":
            floor = wilson_gate.get("min_lower_bound")
            if not _is_num(floor) or lo < floor:
                errors.append(f"class {cls}: Wilson95 lower {lo:.3f} < "
                              f"preregistered floor {floor!r}")
        summary[cls] = {"n": bucket["n"], "passed": bucket["passed"],
                        "pass_rate": round(rate, 4),
                        "wilson95": [round(lo, 4), round(hi, 4)],
                        "gate": gate, "failures": bucket["failures"]}
        total_n += bucket["n"]
        total_passed += bucket["passed"]
    extra = sorted(set(per_class) - set(required))
    if extra:
        if allow_extra_classes:
            summary["_extra_classes_ignored"] = extra
        else:
            errors.append(f"report contains classes outside the gate scope "
                          f"{extra}; refusing to silently ignore them "
                          "(--allow-extra-classes overrides explicitly)")
    overall = None
    if total_n:
        lo, hi = wilson_interval(total_passed, total_n)
        overall = {"n": total_n, "passed": total_passed,
                   "pass_rate": round(total_passed / total_n, 4),
                   "wilson95": [round(lo, 4), round(hi, 4)]}
    return {"ok": not errors, "errors": errors, "suite": suite,
            "classes": summary, "overall": overall}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--gate-check", type=Path, required=True,
                        help="report JSON to gate-check")
    parser.add_argument("--suite", default=None)
    parser.add_argument("--allow-extra-classes", action="store_true",
                        help="explicitly ignore non-suite classes in the report")
    parser.add_argument("--preregistration", type=Path,
                        default=HERE / "preregistration.json")
    parser.add_argument("--manifest", type=Path,
                        default=HERE / "fixtures" / "manifest.json")
    args = parser.parse_args(argv)
    try:
        prereg_raw = args.preregistration.read_bytes()
        manifest_raw = args.manifest.read_bytes()
        report = load_json(args.gate_check)
        prereg = load_json_bytes(prereg_raw)
        manifest = load_json_bytes(manifest_raw)
    except (OSError, ValueError) as exc:
        print(json.dumps({"ok": False, "errors": [f"unreadable input: {exc}"]}))
        return 2
    try:
        result = gate_check(
            report, prereg, manifest, suite=args.suite,
            prereg_sha256=hashlib.sha256(prereg_raw).hexdigest(),
            manifest_sha256=hashlib.sha256(manifest_raw).hexdigest(),
            allow_extra_classes=args.allow_extra_classes)
    except Exception as exc:  # fail closed, structured, never a traceback
        print(json.dumps({"ok": False,
                          "errors": [f"scorer rejected malformed input: {exc}"]}))
        return 2
    print(json.dumps(result, indent=1))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
