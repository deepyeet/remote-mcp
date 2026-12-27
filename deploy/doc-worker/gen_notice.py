#!/usr/bin/env python3
"""Validate the document-pack license/provenance ledger and render NOTICE.

U0.1 (plan v2): ``ledger.json`` is the machine-readable source of truth and
``docs/license-ledger.md`` carries the human explanation plus a generated
NOTICE block between markers.  ``--check`` fails if the ledger violates the
tier/usage invariants, if required provenance fields are missing, if public
image obligations are unstated, or if the NOTICE block in the markdown does
not exactly match the deterministic rendering of the ledger.

This is an architecture/compliance gate, not legal advice.  A green check
means the recorded posture is internally consistent; it does not clear any
component whose ``required_before_use`` flag is still set.  Clearing an
entry (``required_before_use=false``) requires a pinned commit, license
text hash, pinned URLs, an observed version, verified provenance, and a
real attribution naming the shipped license-text location; template
attribution never clears.  Amber entries cannot clear in place, and
clearing an optional-escalation or Ghostscript entry satisfies only the
pin/attribution gate -- it does not enable the escalation or the
Ghostscript build/runtime opt-ins.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 1
BEGIN_MARKER = "<!-- BEGIN GENERATED NOTICE (deploy/doc-worker/gen_notice.py) -->"
END_MARKER = "<!-- END GENERATED NOTICE -->"

REQUIRED_FIELDS = (
    "id",
    "name",
    "kind",
    "phases",
    "tier",
    "usage",
    "code_license",
    "weights_license",
    "dataset_terms",
    "font_license",
    "upstream",
    "upstream_commit",
    "version_observed",
    "license_text_sha256",
    "conversion",
    "conversion_script_commit",
    "pinned_urls",
    "local_private_ok",
    "public_image_obligations",
    "provenance_status",
    "required_before_use",
    "modifications",
    "attribution",
    "source_refs",
    "notes",
)
OPTIONAL_FIELDS = ("exception",)
# Exact top-level shape: unknown keys are schema drift, not metadata.
TOP_LEVEL_FIELDS = {
    "schema_version",
    "distribution_posture",
    "entries",
    "generated_by",
    "notes",
}

KINDS = {"component", "model", "font", "dataset", "container_layer", "host_tooling"}
TIERS = {"green", "yellow", "amber", "red"}
USAGES = {
    "embed",
    "dynamic_link",
    "decode_only_dynamic_link",
    "invoke_unmodified",
    "optional_escalation",
    "blocked_pending_provenance",
    "inspiration_only",
    "private_local_exception",
    "font_subset_embed",
    "not_redistributed",
    "container_layer",
    "host_tooling",
    # Embedded in the host remote-mcp binary, not in the worker image.
    "host_embed",
}
# Tier/usage matrix.  Red is inspiration-only, with the single explicit
# Ghostscript private-local exception handled separately below.  Amber is
# blocked (or a dataset that is never redistributed) until provenance is
# pinned and reviewed.
TIER_USAGES = {
    "green": {
        "embed",
        "dynamic_link",
        "invoke_unmodified",
        "optional_escalation",
        "inspiration_only",
        "font_subset_embed",
        "not_redistributed",
        "container_layer",
        "host_tooling",
        "host_embed",
    },
    "yellow": {
        "embed",
        "dynamic_link",
        "decode_only_dynamic_link",
        "invoke_unmodified",
        "optional_escalation",
        "inspiration_only",
        "container_layer",
        "host_tooling",
        "host_embed",
    },
    "amber": {"blocked_pending_provenance", "not_redistributed"},
    "red": {"inspiration_only", "private_local_exception"},
}
CONVERSIONS = {
    "none",
    "vendor_artifact",
    "self_export_onnx",
    "ncnn_to_onnx",
    "unknown",
}
PROVENANCE = {"verified", "assumed", "unknown"}
# Usages included in the default private local worker image.  Ghostscript's
# private_local_exception is deliberately absent: it is conditional on the
# INCLUDE_GHOSTSCRIPT build arg, so the NOTICE lists it with the
# host/optional/not-default entries, never as default worker content.
WORKER_USAGES = {
    "embed",
    "dynamic_link",
    "decode_only_dynamic_link",
    "invoke_unmodified",
    "font_subset_embed",
    "container_layer",
}
# Backwards-compatible alias: "shipped" means shipped in the worker image.
SHIPPED_USAGES = WORKER_USAGES
# Used somewhere in the system but NOT in the default worker image: host
# binary/tooling, optional escalations, and the conditional Ghostscript
# exception.  Clearing one of these never enables it by default.
NOT_DEFAULT_USAGES = {
    "optional_escalation",
    "host_tooling",
    "host_embed",
    "private_local_exception",
}
# Every usage that is actually used (worker, host, or optional).  These must
# be local_private_ok; excluded usages must not be.
USED_USAGES = WORKER_USAGES | NOT_DEFAULT_USAGES
EXCLUDED_USAGES = {
    "inspiration_only",
    "blocked_pending_provenance",
    "not_redistributed",
}
# Entries whose presence and posture are plan invariants, not editorial
# choices.  Deleting or re-tiering one must fail the check.
REQUIRED_IDS = {
    # U2.0a v1.0 pins / deferrals / rejection (maintainer Decision F): deleting or
    # re-posturing one must fail the check.
    "docaligner-fastvit-t8",
    "docaligner-lcnet100",
    "gc-net-weights",
    "makeacopy-docquadnet-256",
    "rapidocr",
    "rapidocr-dicts-fonts",
    "rapidocr-ppocrv6-small",
    "tesseract",
    "tesseract-traineddata",
    "uvdoc",
    "verapdf",
    "verapdf-profiles",
    "ghostscript",
    "imagehash",
    "libde265",
    "libheif",
    "noto-sans-cjk",
    "pillow-heif-wheel",
    "rapidocr-ppocrv4-cls",
    "x265",
}

# U2.0a (plan v2.1 / maintainer Decision F): v1.0 pinned-and-cleared entries, the
# Debian Tesseract pin plan, deferred models, and the GC-Net rejection.
# Posture is enforced here; exact artifact hashes live in
# models/MANIFEST.sha256, each filename bound to its ledger entry and
# cross-checked against that entry's notes in check()
# (validate_model_manifest), and every hash-pinned license text is
# vendored at licenses/<id>/LICENSE and hash-checked
# (validate_vendored_licenses), so no file can drift alone.
V1_PINNED_CLEARED = {
    "docaligner-lcnet100": "embed",
    "docaligner-fastvit-t8": "embed",
    "rapidocr": "embed",
    "rapidocr-ppocrv6-small": "embed",
    "rapidocr-ppocrv4-cls": "embed",
    "tesseract": "invoke_unmodified",
    "verapdf": "host_tooling",
    "verapdf-profiles": "host_tooling",
}
V1_DEFERRED = {"makeacopy-docquadnet-256", "uvdoc"}
# Manifest filename -> owning ledger entry. Binding filename+hash to a
# specific entry (not merely "hash appears somewhere in the ledger")
# means swapping two artifacts' hashes or filenames fails the check.
MODEL_MANIFEST_ARTIFACTS = {
    "lcnet100_h_e_bifpn_256_fp32.onnx": "docaligner-lcnet100",
    "fastvit_t8_h_e_bifpn_256_fp32.onnx": "docaligner-fastvit-t8",
    "PP-OCRv6_det_small.onnx": "rapidocr-ppocrv6-small",
    "PP-OCRv6_rec_small.onnx": "rapidocr-ppocrv6-small",
    "ch_ppocr_mobile_v2.0_cls_mobile.onnx": "rapidocr-ppocrv4-cls",
    "rapidocr-3.10.1-py3-none-any.whl": "rapidocr",
    "verapdf-greenfield-1.30.4-installer.zip": "verapdf",
    "veraPDF-validation-profiles-8be0c882c7915978482eb4beb0b49c113a30d6d6.tar.gz":
        "verapdf-profiles",
    "tesseract-ocr_5.3.0-2_amd64.deb": "tesseract",
    "tesseract-ocr_5.3.0-2_arm64.deb": "tesseract",
    "libtesseract5_5.3.0-2_amd64.deb": "tesseract",
    "libtesseract5_5.3.0-2_arm64.deb": "tesseract",
    "tesseract-ocr-eng_4.1.0-2_all.deb": "tesseract-traineddata",
    "tesseract-ocr-jpn_4.1.0-2_all.deb": "tesseract-traineddata",
    "tesseract-ocr-jpn-vert_4.1.0-2_all.deb": "tesseract-traineddata",
    "tesseract-ocr-chi-sim_4.1.0-2_all.deb": "tesseract-traineddata",
    "tesseract-ocr-chi-tra_4.1.0-2_all.deb": "tesseract-traineddata",
    "NotoSansCJK-Regular.ttc": "noto-sans-cjk",
}
MODEL_MANIFEST_FILES = set(MODEL_MANIFEST_ARTIFACTS)

_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]*$")
_COMMIT_RE = re.compile(r"^[0-9a-f]{7,64}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
# Placeholder attribution written for gated entries.  It records intent, not
# the upstream notice, so it can never satisfy a cleared entry.
_TEMPLATE_ATTRIBUTION_RE = re.compile(
    r"^(retain\b.*\bnotices?\b.*|not included\b.*|"
    r"attribution (to be|tbd|todo)\b.*)$",
    re.IGNORECASE,
)
_PLACEHOLDER_RE = re.compile(r"\b(tbd|todo|placeholder)\b", re.IGNORECASE)
# A cleared attribution must name where the shipped license text lives,
# e.g. "Copyright ...; license text: licenses/<id>/LICENSE".
_LICENSE_TEXT_LOCATION_RE = re.compile(r"license text:\s*\S+", re.IGNORECASE)


def _is_str_or_none(value: Any) -> bool:
    return value is None or (isinstance(value, str) and value.strip() != "")


def _is_single_line(value: Any) -> bool:
    return isinstance(value, str) and "\n" not in value and "\r" not in value


def _is_template_attribution(value: Any) -> bool:
    return (
        not isinstance(value, str)
        or bool(_TEMPLATE_ATTRIBUTION_RE.match(value.strip()))
        or bool(_PLACEHOLDER_RE.search(value))
    )


def validate_ledger(ledger: Any) -> list[str]:
    """Return a list of validation errors (empty means valid)."""
    errors: list[str] = []
    if not isinstance(ledger, dict):
        return ["ledger: top level must be a JSON object"]
    for field in ledger:
        if field not in TOP_LEVEL_FIELDS:
            errors.append(f"ledger: unknown top-level field {field!r}")
    for field in ("generated_by", "notes"):
        if field in ledger and not (
            isinstance(ledger[field], str) and ledger[field].strip()
        ):
            errors.append(f"ledger: {field} must be a non-empty string")
    schema_version = ledger.get("schema_version")
    # bool is an int subclass (True == 1); reject it explicitly.
    if (
        not isinstance(schema_version, int)
        or isinstance(schema_version, bool)
        or schema_version != SCHEMA_VERSION
    ):
        errors.append(
            f"ledger: schema_version must be {SCHEMA_VERSION}, "
            f"got {schema_version!r}"
        )
    if ledger.get("distribution_posture") != "private_local_only":
        errors.append(
            "ledger: distribution_posture must be 'private_local_only' "
            "(plan v2 section 9.3; public publication needs separate sign-off)"
        )
    entries = ledger.get("entries")
    if not isinstance(entries, list) or not entries:
        return errors + ["ledger: entries must be a non-empty list"]

    ids = [e.get("id") for e in entries if isinstance(e, dict)]
    if not all(isinstance(i, str) for i in ids):
        errors.append("ledger: every entry id must be a string")
    elif ids != sorted(ids):
        errors.append("ledger: entries must be sorted by id for deterministic diffs")
    seen: set[str] = set()
    for entry in entries:
        if not isinstance(entry, dict):
            errors.append("ledger: every entry must be an object")
            continue
        errors.extend(_validate_entry(entry, seen))

    missing = REQUIRED_IDS - seen
    if missing:
        errors.append(
            "ledger: missing invariant entries: " + ", ".join(sorted(missing))
        )
    return errors


def _validate_entry(entry: dict[str, Any], seen: set[str]) -> list[str]:
    errors: list[str] = []
    eid = entry.get("id")
    label = eid if isinstance(eid, str) and eid else "<missing id>"

    for field in REQUIRED_FIELDS:
        if field not in entry:
            errors.append(f"{label}: missing required field {field!r}")
    for field in entry:
        if field not in REQUIRED_FIELDS and field not in OPTIONAL_FIELDS:
            errors.append(f"{label}: unknown field {field!r}")
    if errors:
        # Further checks would mostly cascade; report the shape errors only.
        return errors

    if not isinstance(eid, str) or not _ID_RE.match(eid):
        errors.append(f"{label}: id must be a lowercase slug")
    elif eid in seen:
        errors.append(f"{label}: duplicate id")
    else:
        seen.add(eid)

    if (
        not isinstance(entry["name"], str)
        or not entry["name"].strip()
        or not _is_single_line(entry["name"])
    ):
        errors.append(f"{label}: name must be a non-empty single-line string")
    if not isinstance(entry["kind"], str) or entry["kind"] not in KINDS:
        errors.append(f"{label}: kind {entry['kind']!r} not in {sorted(KINDS)}")
    phases = entry["phases"]
    if (
        not isinstance(phases, list)
        or not phases
        or any(not isinstance(p, int) or isinstance(p, bool) or p < 0 or p > 4 for p in phases)
        or phases != sorted(set(phases))
    ):
        errors.append(f"{label}: phases must be a sorted unique list within 0..4")
    tier, usage = entry["tier"], entry["usage"]
    if not isinstance(tier, str) or tier not in TIERS:
        errors.append(f"{label}: tier {tier!r} not in {sorted(TIERS)}")
    if not isinstance(usage, str) or usage not in USAGES:
        errors.append(f"{label}: usage {usage!r} not in {sorted(USAGES)}")
    if (
        isinstance(tier, str)
        and tier in TIERS
        and isinstance(usage, str)
        and usage in USAGES
        and usage not in TIER_USAGES[tier]
    ):
        errors.append(
            f"{label}: tier {tier!r} does not allow usage {usage!r} "
            f"(allowed: {sorted(TIER_USAGES[tier])})"
        )

    # License fields are separate by design: a repository license never
    # clears weights, datasets, or fonts.  At least one must be stated.
    for field in ("code_license", "weights_license", "dataset_terms", "font_license"):
        if not _is_str_or_none(entry[field]) or (
            entry[field] is not None and not _is_single_line(entry[field])
        ):
            errors.append(
                f"{label}: {field} must be a non-empty single-line string or null"
            )
    if all(
        entry[f] is None
        for f in ("code_license", "weights_license", "dataset_terms", "font_license")
    ):
        errors.append(f"{label}: at least one license/terms field must be stated")
    if (
        entry["kind"] == "model"
        and entry["weights_license"] is None
        and isinstance(usage, str)
        and usage in USED_USAGES
    ):
        errors.append(f"{label}: used model must state weights_license")
    if entry["kind"] == "font" and not entry["font_license"]:
        errors.append(f"{label}: font entry must state font_license")
    if entry["kind"] == "dataset" and not entry["dataset_terms"]:
        errors.append(f"{label}: dataset entry must state dataset_terms")

    if (
        not _is_str_or_none(entry["upstream"])
        or entry["upstream"] is None
        or not _is_single_line(entry["upstream"])
    ):
        errors.append(f"{label}: upstream must be a non-empty single-line string")
    if not _is_str_or_none(entry["version_observed"]) or (
        entry["version_observed"] is not None
        and not _is_single_line(entry["version_observed"])
    ):
        errors.append(f"{label}: version_observed must be a single-line string or null")
    for field in ("upstream_commit", "conversion_script_commit"):
        value = entry[field]
        if value is not None and not (isinstance(value, str) and _COMMIT_RE.match(value)):
            errors.append(f"{label}: {field} must be null or a 7-64 char hex commit")
    digest = entry["license_text_sha256"]
    if digest is not None and not (isinstance(digest, str) and _SHA256_RE.match(digest)):
        errors.append(f"{label}: license_text_sha256 must be null or 64 hex chars")
    if not isinstance(entry["conversion"], str) or entry["conversion"] not in CONVERSIONS:
        errors.append(f"{label}: conversion {entry['conversion']!r} not in {sorted(CONVERSIONS)}")

    urls = entry["pinned_urls"]
    if not isinstance(urls, list) or any(not isinstance(u, str) for u in urls):
        errors.append(f"{label}: pinned_urls must be a list of strings")
        urls = []
    for url in urls:
        host = url[len("https://"):].split("/", 1)[0] if url.startswith("https://") else ""
        if (
            not url.startswith("https://")
            or not host
            or "@" in host
            or any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in url)
        ):
            errors.append(
                f"{label}: pinned_url must be credential-free https with a host "
                f"and no spaces/control characters: {url!r}"
            )
        if "?" in url or "#" in url:
            errors.append(f"{label}: pinned_url must not carry query/fragment: {url!r}")

    if not isinstance(entry["local_private_ok"], bool):
        errors.append(f"{label}: local_private_ok must be a boolean")
    if not isinstance(entry["required_before_use"], bool):
        errors.append(f"{label}: required_before_use must be a boolean")
    obligations = entry["public_image_obligations"]
    if (
        not isinstance(obligations, list)
        or not obligations
        or any(
            not isinstance(o, str) or not o.strip() or not _is_single_line(o)
            for o in obligations
        )
    ):
        errors.append(
            f"{label}: public_image_obligations must be a non-empty list of "
            "single-line strings"
        )
        obligations = []
    elif (
        isinstance(tier, str)
        and tier in {"yellow", "amber", "red"}
        and "public" not in " ".join(obligations).lower()
    ):
        errors.append(
            f"{label}: tier {tier} entry must state its public-image obligation explicitly"
        )

    if (
        not isinstance(entry["provenance_status"], str)
        or entry["provenance_status"] not in PROVENANCE
    ):
        errors.append(f"{label}: provenance_status must be one of {sorted(PROVENANCE)}")
    refs = entry["source_refs"]
    if not isinstance(refs, list) or not refs or any(not isinstance(r, str) or not r.strip() for r in refs):
        errors.append(f"{label}: source_refs must be a non-empty list of strings")
    for field in ("modifications", "notes"):
        if not isinstance(entry[field], str) or not entry[field].strip():
            errors.append(f"{label}: {field} must be a non-empty string")
    # Attribution is rendered into the one-line NOTICE entry; a newline in
    # it could forge extra NOTICE lines/blocks.
    if (
        not isinstance(entry["attribution"], str)
        or not entry["attribution"].strip()
        or not _is_single_line(entry["attribution"])
    ):
        errors.append(f"{label}: attribution must be a non-empty single-line string")

    # Unpinned or unverified provenance is allowed in the ledger only as an
    # explicit gate: required_before_use must be set, never silently assumed
    # clear.  Inspiration-only entries are not used, so they are exempt.
    # This is also the only clearing path for optional_escalation and for
    # Ghostscript's private_local_exception: they may set
    # required_before_use=false only when pinned, verified, versioned, and
    # carrying real attribution (below); clearing never enables them.
    conversion = entry["conversion"] if isinstance(entry["conversion"], str) else ""
    unpinned = (
        entry["upstream_commit"] is None
        or entry["license_text_sha256"] is None
        or not urls
        or (conversion in {"self_export_onnx", "ncnn_to_onnx", "unknown"}
            and entry["conversion_script_commit"] is None)
    )
    if entry["kind"] == "container_layer":
        notes_l = entry["notes"].lower() if isinstance(entry["notes"], str) else ""
        version = entry["version_observed"] if isinstance(entry["version_observed"], str) else ""
        if ("u2.1b cleared" in notes_l and "sha256:" in version
                and entry["provenance_status"] == "verified"):
            unpinned = False
    if usage != "inspiration_only":
        if unpinned and entry["required_before_use"] is not True:
            errors.append(
                f"{label}: unpinned provenance (commit/license hash/URLs/conversion) "
                "requires required_before_use=true"
            )
        if entry["provenance_status"] != "verified" and entry["required_before_use"] is not True:
            errors.append(
                f"{label}: provenance_status {entry['provenance_status']!r} "
                "requires required_before_use=true"
            )

    # Amber never clears in place: pinning an amber entry is evidence for
    # the provenance review, not clearance.  It stays gated until that
    # review re-tiers/re-usages it, after which the normal clearing rules
    # apply under the new posture.
    if tier == "amber" and entry["required_before_use"] is not True:
        errors.append(
            f"{label}: amber tier requires required_before_use=true while "
            "amber (clear only after provenance review changes tier/usage)"
        )

    # Local-private posture must match tier/usage: every used entry
    # (worker-shipped, host, optional, Ghostscript exception) is
    # local-private-ok by definition of its usage; every excluded entry
    # is not.
    if isinstance(usage, str) and usage in EXCLUDED_USAGES:
        if entry["local_private_ok"] is not False:
            errors.append(f"{label}: usage {usage} must have local_private_ok=false")
        if usage in {"blocked_pending_provenance", "not_redistributed"} and (
            entry["required_before_use"] is not True
        ):
            errors.append(f"{label}: usage {usage} requires required_before_use=true")
        if usage == "inspiration_only" and entry["required_before_use"] is not False:
            errors.append(
                f"{label}: inspiration_only is not used; "
                "required_before_use must be false"
            )
    if isinstance(usage, str) and usage in USED_USAGES:
        if entry["local_private_ok"] is not True:
            errors.append(
                f"{label}: shipped/used usage {usage} must have "
                "local_private_ok=true"
            )
    if tier == "red" and usage != "private_local_exception" and entry["local_private_ok"]:
        errors.append(f"{label}: red tier must not be local_private_ok")

    # A cleared entry (used, required_before_use=false) must be fully
    # pinned and verified (above), state the version actually observed,
    # and carry real attribution: the verbatim upstream copyright/notice
    # line plus the location of the shipped license text.  The template
    # attribution used for gated entries never clears.
    cleared = (
        entry["required_before_use"] is False
        and isinstance(usage, str)
        and usage in USED_USAGES
    )
    if cleared:
        if not (
            isinstance(entry["version_observed"], str)
            and entry["version_observed"].strip()
        ):
            errors.append(
                f"{label}: cleared entry (required_before_use=false) must "
                "state version_observed"
            )
        if _is_template_attribution(entry["attribution"]):
            errors.append(
                f"{label}: cleared entry must not use template attribution; "
                "record the verbatim upstream copyright/notice line"
            )
        elif not _LICENSE_TEXT_LOCATION_RE.search(entry["attribution"]):
            errors.append(
                f"{label}: cleared entry attribution must name the "
                "license-text location ('license text: <path-or-url>')"
            )

    # A hash-pinned license text is vendored, not merely linked: the
    # attribution must name its exact vendored location (the file's
    # hash is checked against license_text_sha256 in check()).
    if entry["license_text_sha256"] is not None and isinstance(
            entry["attribution"], str):
        want = f"license text: licenses/{entry['id']}/LICENSE"
        if want not in entry["attribution"]:
            errors.append(
                f"{label}: hash-pinned entry attribution must name the "
                f"vendored license text exactly ({want!r})")
    errors.extend(_validate_exception(entry))
    errors.extend(_validate_specific(entry))
    return errors


def _validate_exception(entry: dict[str, Any]) -> list[str]:
    """The only red-tier use allowed is the Ghostscript private-local one."""
    errors: list[str] = []
    eid, usage = entry["id"], entry["usage"]
    exception = entry.get("exception")
    if usage == "private_local_exception":
        if eid != "ghostscript":
            errors.append(
                f"{eid}: private_local_exception is reserved for ghostscript "
                "(INCLUDE_GHOSTSCRIPT); no other red entry may use it"
            )
        if not isinstance(exception, dict):
            errors.append(f"{eid}: private_local_exception requires an exception object")
        else:
            expected = {
                "kind": "include_ghostscript",
                "scope": "private_local_only",
                "build_arg": "INCLUDE_GHOSTSCRIPT",
                "invoke": "unmodified_cli_subprocess_only",
            }
            for key, value in expected.items():
                if exception.get(key) != value:
                    errors.append(f"{eid}: exception.{key} must be {value!r}")
            for key in exception:
                if key not in expected:
                    errors.append(f"{eid}: unknown exception field {key!r}")
        if entry["local_private_ok"] is not True:
            errors.append(f"{eid}: Ghostscript exception is local-private only; set local_private_ok=true")
        # required_before_use may clear only through the general clearing
        # path (pinned + verified + version + real attribution).  Clearing
        # it does not enable Ghostscript: INCLUDE_GHOSTSCRIPT and
        # allow_ghostscript_fallback remain separate opt-ins, and the
        # exception stays private-local, unmodified-CLI-only.
    elif exception is not None:
        errors.append(f"{eid}: exception object is only allowed for private_local_exception")
    return errors


def _validate_specific(entry: dict[str, Any]) -> list[str]:
    """Plan invariants that must not drift in later edits."""
    errors: list[str] = []
    eid = entry["id"]
    notes = entry["notes"].lower() if isinstance(entry["notes"], str) else ""
    if eid == "pillow-heif-wheel":
        if entry["tier"] != "red" or entry["usage"] != "inspiration_only":
            errors.append("pillow-heif-wheel: GPL x265 wheel must stay red/inspiration_only")
        if "x265" not in notes:
            errors.append("pillow-heif-wheel: notes must name the x265 cause")
    if eid in {"libheif", "libde265"}:
        if entry["tier"] != "yellow" or entry["usage"] != "decode_only_dynamic_link":
            errors.append(f"{eid}: must stay yellow/decode_only_dynamic_link")
        if "decode-only" not in notes or "x265" not in notes:
            errors.append(f"{eid}: notes must state decode-only and no x265 encoder")
    if eid == "x265" and (entry["tier"] != "red" or entry["usage"] != "inspiration_only"):
        errors.append("x265: HEVC encoder must stay red/inspiration_only (never shipped)")
    if eid == "noto-sans-cjk":
        font_license = entry["font_license"]
        if entry["kind"] != "font" or "ofl" not in (
            font_license.lower() if isinstance(font_license, str) else ""
        ):
            errors.append("noto-sans-cjk: must be a font entry with OFL font_license")
        if entry["usage"] != "font_subset_embed":
            errors.append("noto-sans-cjk: usage must be font_subset_embed")
        for needle in ("subset", "reserved font name"):
            if needle not in notes:
                errors.append(f"noto-sans-cjk: notes must record OFL {needle} rule")
    if eid == "ghostscript":
        if entry["tier"] != "red":
            errors.append("ghostscript: AGPL entry must stay tier red (exception, not re-tiering)")
        if entry["usage"] != "private_local_exception":
            errors.append(
                "ghostscript: usage must stay private_local_exception "
                "(pinned INCLUDE_GHOSTSCRIPT exception, not inspiration/embed)"
            )
    if eid == "rapidocr-ppocrv6-tiny" and "ja" not in notes:
        errors.append("rapidocr-ppocrv6-tiny: notes must record the ja/zh/auto hard rejection")
    if eid == "imagehash":
        code_license = entry["code_license"]
        if entry["tier"] != "green" or entry["usage"] != "embed":
            errors.append("imagehash: must stay green/embed (worker dedup)")
        if "bsd-2" not in (
            code_license.lower() if isinstance(code_license, str) else ""
        ):
            errors.append("imagehash: code_license must record assumed BSD-2-Clause")
        if entry["provenance_status"] == "assumed" and (
            entry["required_before_use"] is not True
        ):
            errors.append(
                "imagehash: assumed BSD-2 provenance must stay gated "
                "required_before_use=true until verified at pin"
            )
    if eid == "rapidocr-ppocrv4-cls":
        if entry["kind"] != "model" or not entry["weights_license"]:
            errors.append(
                "rapidocr-ppocrv4-cls: must be a model entry stating weights_license"
            )
        if (
            "pp-ocrv6 has no cls" not in notes
            or "distinct" not in notes
            or "pp-ocrv4" not in notes
            or "ch_ppocr_mobile_v2.0_cls_mobile.onnx" not in notes
            or "onnx/pp-ocrv4/cls" not in notes
        ):
            errors.append(
                "rapidocr-ppocrv4-cls: notes must record the PP-OCRv4 "
                "ch_ppocr_mobile_v2.0_cls_mobile.onnx provenance "
                "(registry onnx/PP-OCRv4/cls) and distinguish it from the "
                "PP-OCRv6 det/rec models (PP-OCRv6 has no cls model)"
            )
    # U2.0a v1.0 pin posture (maintainer Decision F).
    if eid in V1_PINNED_CLEARED:
        if entry["usage"] != V1_PINNED_CLEARED[eid]:
            errors.append(
                f"{eid}: U2.0a v1.0 pin usage must stay "
                f"{V1_PINNED_CLEARED[eid]}")
        if entry["required_before_use"] is not False:
            errors.append(
                f"{eid}: U2.0a v1.0 pin must stay cleared "
                "(required_before_use=false) with pinned commit/license "
                "hash/URLs/version/attribution")
        if not re.search(r"\b[0-9a-f]{64}\b", notes):
            errors.append(
                f"{eid}: U2.0a pin notes must record an artifact sha256 "
                "(cross-checked against models/MANIFEST.sha256)")
    if eid in V1_DEFERRED:
        if entry["usage"] != "optional_escalation" \
                or entry["required_before_use"] is not True \
                or "deferred" not in notes:
            errors.append(
                f"{eid}: DEFERRED v1.1/post-U2.7 in U2.0a; must stay "
                "optional_escalation, required_before_use=true, notes "
                "recording the deferral (never in the v1.0 worker image)")
    if eid == "gc-net-weights":
        if entry["tier"] != "amber" \
                or entry["usage"] != "blocked_pending_provenance" \
                or "rejected" not in notes:
            errors.append(
                "gc-net-weights: REJECTED in U2.0a; must stay amber/"
                "blocked_pending_provenance with the rejection recorded "
                "(code license does not grant the weights)")
    if eid == "rapidocr-dicts-fonts":
        if entry["tier"] != "amber" \
                or entry["usage"] != "blocked_pending_provenance" \
                or "excluded" not in notes \
                or "zero standalone" not in notes:
            errors.append(
                "rapidocr-dicts-fonts: EXCLUDED from v1.0 in U2.0a; must "
                "stay amber/blocked with zero standalone dict/font files")
    if eid == "tesseract":
        urls = entry["pinned_urls"] if isinstance(
            entry["pinned_urls"], list) else []
        lib_urls = {
            "https://deb.debian.org/debian/pool/main/t/tesseract/"
            "libtesseract5_5.3.0-2_amd64.deb",
            "https://deb.debian.org/debian/pool/main/t/tesseract/"
            "libtesseract5_5.3.0-2_arm64.deb",
        }
        if ("bookworm" not in notes or "5.3.0-2" not in notes
                or not lib_urls <= set(urls)):
            errors.append(
                "tesseract: notes must record the Debian bookworm 5.3.0-2 "
                "exact-version pin plan for U2.1 and pinned_urls must "
                "carry both libtesseract5 .deb URLs (amd64/arm64)")
    if eid == "tesseract-traineddata":
        urls = entry["pinned_urls"] if isinstance(
            entry["pinned_urls"], list) else []
        attribution = entry["attribution"] if isinstance(
            entry["attribution"], str) else ""
        cleared_u21b = (entry["required_before_use"] is False and "u2.1b cleared" in notes and "33fb8161898e34fcf5c6b8585d6be97642d7e8f34a922e783c6c5c970d0b09ad" in notes)
        if (entry["required_before_use"] is not True and not cleared_u21b) \
                or "1:4.1.0-2" not in notes or "blocker" not in notes \
                or "explicit gate" not in notes \
                or "1988-1995 Hewlett Packard Company" not in attribution \
                or "2006-2022 Google Inc." not in attribution \
                or not any("tessdata_fast/65727574dfcd264acbb0c3e07860e4e9e9b22185/LICENSE"
                           in u for u in urls if isinstance(u, str)) \
                or not any("tesseract-lang/1%3A4.1.0-2/debian/copyright"
                           in u for u in urls if isinstance(u, str)):
            errors.append(
                "tesseract-traineddata: U2.0a pin plan (Debian bookworm "
                "1:4.1.0-2) stays explicitly gated "
                "required_before_use=true (EXPLICIT GATE in notes) with "
                "attribution pinned verbatim to the Debian copyright "
                "holders and pinned_urls carrying the tessdata_fast "
                "4.1.0 tag-commit LICENSE and the Debian copyright URL, "
                "until U2.1 verifies in-image hashes/copyright; the "
                "attribution pin alone never clears it")
    # Not in the default worker image: optional/host postures are pinned so
    # the NOTICE worker section cannot silently re-absorb them.
    not_default = {
        "imagemagick": "optional_escalation",
        "hugin-libpano-enblend": "optional_escalation",
        "verapdf": "host_tooling",
        "go-mcp-sdk": "host_embed",
    }
    if eid in not_default and entry["usage"] != not_default[eid]:
        errors.append(
            f"{eid}: usage must stay {not_default[eid]} "
            "(not in the default worker image)"
        )
    return errors


def _license_summary(entry: dict[str, Any]) -> str:
    parts = []
    for field, label in (
        ("code_license", "code"),
        ("weights_license", "weights"),
        ("dataset_terms", "dataset"),
        ("font_license", "font"),
    ):
        if entry[field]:
            parts.append(f"{label}: {entry[field]}")
    return "; ".join(parts)


def _notice_line(entry: dict[str, Any]) -> str:
    gate = " [required_before_use]" if entry["required_before_use"] else ""
    return (
        f"- {entry['name']} ({entry['id']}) [{entry['tier']}/{entry['usage']}]{gate}: "
        f"{_license_summary(entry)}. Attribution: {entry['attribution']} "
        f"Public image: {' '.join(entry['public_image_obligations'])}"
    )


def render_notice(ledger: dict[str, Any]) -> str:
    """Render the deterministic NOTICE text, split by where things run.

    Section 1 is the default private local worker image only.  Host
    binary/tooling entries, optional escalations, and the conditional
    Ghostscript exception are section 2 (not in the default worker
    image), so "included in the worker image" is never claimed for them.
    """
    entries = sorted(ledger["entries"], key=lambda e: e["id"])
    worker = [e for e in entries if e["usage"] in WORKER_USAGES]
    not_default = [e for e in entries if e["usage"] in NOT_DEFAULT_USAGES]
    excluded = [e for e in entries if e["usage"] in EXCLUDED_USAGES]
    lines = [
        "remote-mcp document pack - third-party NOTICE (generated, do not edit)",
        "Distribution posture: private local-only image; never publish publicly",
        "without a separate license compliance review and owner sign-off.",
        "Entries with required_before_use=true are not cleared for use until",
        "their upstream commit, license text hash, pinned URLs, observed",
        "version, and real attribution are recorded. Clearing an entry in",
        "the host/optional section does not enable it by default.",
        "",
        "Included in the default private local worker image (or invoked by it):",
    ]
    lines.extend(_notice_line(entry) for entry in worker)
    lines += [
        "",
        "Not in the default worker image - host binary/tooling, optional",
        "escalation, or conditional inclusion (only when explicitly",
        "enabled/pinned; Ghostscript only via INCLUDE_GHOSTSCRIPT):",
    ]
    lines.extend(_notice_line(entry) for entry in not_default)
    lines += [
        "",
        "Not included (inspiration only, blocked pending provenance, or dataset",
        "terms that forbid redistribution); do not copy code, weights, or data:",
        "- " + ", ".join(e["id"] for e in excluded),
    ]
    return "\n".join(lines) + "\n"


def _notice_marker_errors(markdown: str, markdown_path: Path) -> list[str]:
    """Exactly one generated NOTICE block may exist; a second block would
    be unchecked drift (or a forged notice), so it is an error."""
    begins = markdown.count(BEGIN_MARKER)
    ends = markdown.count(END_MARKER)
    if begins == 1 and ends == 1:
        return []
    return [
        f"notice: {markdown_path} must contain exactly one generated "
        f"NOTICE block ({BEGIN_MARKER} ... {END_MARKER}); "
        f"found {begins} begin and {ends} end markers"
    ]


def extract_notice_block(markdown: str) -> str | None:
    """Return the generated NOTICE block from the ledger markdown, if any."""
    if markdown.count(BEGIN_MARKER) != 1 or markdown.count(END_MARKER) != 1:
        return None
    start = markdown.find(BEGIN_MARKER)
    end = markdown.find(END_MARKER)
    if start == -1 or end == -1 or end <= start:
        return None
    block = markdown[start + len(BEGIN_MARKER):end]
    # The block is a fenced code block; strip the fence lines.
    lines = block.strip("\n").split("\n")
    if lines and lines[0].strip() == "```text":
        lines = lines[1:]
    if lines and lines[-1].strip() == "```":
        lines = lines[:-1]
    return "\n".join(lines) + "\n"


def validate_model_manifest(manifest_path: Path, ledger: Any) -> list[str]:
    """Cross-check models/MANIFEST.sha256 against the ledger (U2.0a).

    Every required v1.0 artifact file must be listed exactly once, and
    each filename+sha256 pair is bound to its owning ledger entry
    (MODEL_MANIFEST_ARTIFACTS): the hash and the filename must both be
    recorded in that entry's notes (or the filename as a pinned_url
    basename). A hash recorded under a different entry, or two
    artifacts' hashes swapped, is drift and fails.
    """
    errors: list[str] = []
    try:
        text = manifest_path.read_text(encoding="utf-8")
    except OSError as exc:
        return [f"model manifest: cannot read {manifest_path}: {exc}"]
    seen: dict[str, str] = {}
    for lineno, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        m = re.fullmatch(r"([0-9a-f]{64})  ([A-Za-z0-9._-]+)", line)
        if not m:
            errors.append(
                f"model manifest line {lineno}: malformed "
                f"(want '<sha256>  <filename>'): {line!r}")
            continue
        sha, name = m.groups()
        if name in seen:
            errors.append(f"model manifest: duplicate filename {name}")
        seen[name] = sha
    missing = sorted(MODEL_MANIFEST_FILES - set(seen))
    extra = sorted(set(seen) - MODEL_MANIFEST_FILES)
    if missing:
        errors.append(f"model manifest: missing v1.0 artifacts {missing}")
    if extra:
        errors.append(f"model manifest: unexpected artifacts {extra}")
    by_id = {}
    if isinstance(ledger, dict) and isinstance(ledger.get("entries"), list):
        by_id = {e["id"]: e for e in ledger["entries"]
                 if isinstance(e, dict) and isinstance(e.get("id"), str)}
    for name, sha in sorted(seen.items()):
        eid = MODEL_MANIFEST_ARTIFACTS.get(name)
        if eid is None:
            continue  # already reported as unexpected above
        entry = by_id.get(eid)
        if entry is None:
            errors.append(
                f"model manifest: {name} is bound to ledger entry "
                f"{eid}, which is missing (manifest/ledger drift)")
            continue
        notes = entry.get("notes", "")
        urls = entry.get("pinned_urls", [])
        url_basenames = {u.rsplit("/", 1)[-1] for u in urls
                         if isinstance(u, str)}
        if sha not in notes:
            errors.append(
                f"model manifest: {name} sha256 {sha} is not recorded "
                f"in its bound ledger entry {eid} notes "
                "(manifest/ledger drift)")
        if name not in notes and name not in url_basenames:
            errors.append(
                f"model manifest: filename {name} is not recorded in "
                f"its bound ledger entry {eid} notes or pinned_urls "
                "(manifest/ledger drift)")
    return errors


def validate_vendored_licenses(licenses_dir: Path, ledger: Any) -> list[str]:
    """Every hash-pinned license text is vendored at
    licenses/<id>/LICENSE with sha256 == license_text_sha256, and no
    unpinned/unknown license directory rides along."""
    errors: list[str] = []
    pinned: dict[str, str] = {}
    if isinstance(ledger, dict) and isinstance(ledger.get("entries"), list):
        for e in ledger["entries"]:
            if isinstance(e, dict) and e.get("license_text_sha256"):
                pinned[e["id"]] = e["license_text_sha256"]
    for eid, want in sorted(pinned.items()):
        path = licenses_dir / eid / "LICENSE"
        try:
            data = path.read_bytes()
        except OSError as exc:
            errors.append(
                f"vendored license: {eid} missing "
                f"licenses/{eid}/LICENSE ({exc})")
            continue
        got = hashlib.sha256(data).hexdigest()
        if got != want:
            errors.append(
                f"vendored license: licenses/{eid}/LICENSE sha256 {got} "
                f"!= ledger license_text_sha256 {want} (drift)")
    if licenses_dir.is_dir():
        for child in sorted(licenses_dir.iterdir()):
            if child.is_dir() and child.name not in pinned:
                errors.append(
                    f"vendored license: unexpected licenses/{child.name}/ "
                    "directory (no hash-pinned ledger entry)")
            elif child.is_file() and child.name != "README.md":
                errors.append(
                    f"vendored license: unexpected file "
                    f"licenses/{child.name}")
    return errors


def check(ledger_path: Path, markdown_path: Path) -> list[str]:
    ledger, errors = _load_ledger(ledger_path)
    if errors:
        return errors
    errors = validate_ledger(ledger)
    if errors:
        return errors
    errors.extend(validate_model_manifest(
        ledger_path.parent / "models" / "MANIFEST.sha256", ledger))
    errors.extend(validate_vendored_licenses(
        ledger_path.parent / "licenses", ledger))
    if errors:
        return errors
    try:
        markdown = markdown_path.read_text(encoding="utf-8")
    except OSError as exc:
        return [f"notice: cannot read {markdown_path}: {exc}"]
    marker_errors = _notice_marker_errors(markdown, markdown_path)
    if marker_errors:
        return marker_errors
    block = extract_notice_block(markdown)
    if block is None:
        errors.append(
            f"notice: {markdown_path} has no generated NOTICE block "
            f"({BEGIN_MARKER} ... {END_MARKER})"
        )
    elif block != render_notice(ledger):
        errors.append(
            "notice: generated NOTICE block in docs/license-ledger.md does not "
            "match ledger.json; regenerate with gen_notice.py --write-notice"
        )
    return errors


def _load_ledger(ledger_path: Path) -> tuple[Any, list[str]]:
    try:
        return json.loads(ledger_path.read_text(encoding="utf-8")), []
    except (OSError, json.JSONDecodeError) as exc:
        return None, [f"ledger: cannot read {ledger_path}: {exc}"]


def write_notice(ledger_path: Path, markdown_path: Path) -> list[str]:
    ledger, errors = _load_ledger(ledger_path)
    if errors:
        return errors
    errors = validate_ledger(ledger)
    if errors:
        return errors
    try:
        markdown = markdown_path.read_text(encoding="utf-8")
    except OSError as exc:
        return [f"notice: cannot read {markdown_path}: {exc}"]
    marker_errors = _notice_marker_errors(markdown, markdown_path)
    if marker_errors:
        return marker_errors
    start = markdown.find(BEGIN_MARKER)
    end = markdown.find(END_MARKER)
    if start == -1 or end == -1 or end <= start:
        return [f"notice: markers not found in {markdown_path}"]
    replacement = (
        BEGIN_MARKER + "\n```text\n" + render_notice(ledger) + "```\n"
    )
    try:
        markdown_path.write_text(
            markdown[:start] + replacement + markdown[end:], encoding="utf-8"
        )
    except OSError as exc:
        return [f"notice: cannot write {markdown_path}: {exc}"]
    return []


def main(argv: list[str] | None = None) -> int:
    here = Path(__file__).resolve().parent
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ledger", type=Path, default=here / "ledger.json")
    parser.add_argument(
        "--markdown",
        type=Path,
        default=here.parent.parent / "docs" / "license-ledger.md",
    )
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--check", action="store_true", help="validate ledger + NOTICE consistency")
    group.add_argument("--write-notice", action="store_true", help="rewrite the NOTICE block in the markdown")
    group.add_argument("--print-notice", action="store_true", help="print the generated NOTICE")
    args = parser.parse_args(argv)

    if args.print_notice:
        ledger, errors = _load_ledger(args.ledger)
        if not errors:
            errors = validate_ledger(ledger)
        if errors:
            for error in errors:
                print(f"ERROR: {error}", file=sys.stderr)
            return 1
        sys.stdout.write(render_notice(ledger))
        return 0
    if args.write_notice:
        errors = write_notice(args.ledger, args.markdown)
    else:  # --check is the default action
        errors = check(args.ledger, args.markdown)
    if errors:
        for error in errors:
            print(f"ERROR: {error}", file=sys.stderr)
        return 1
    print("license ledger OK: ledger valid, NOTICE consistent")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
