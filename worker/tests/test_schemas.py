"""Real JSON Schema Draft 2020-12 validation tests for all authored schemas,
standalone bundles, and testdata vectors (B1 + B2).

Requires test-only dependencies listed in worker/requirements-test.txt:
  uv run --with-requirements worker/requirements-test.txt python -m pytest worker/tests
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry, Resource

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from schemas.v1 import bundle as schema_bundle  # noqa: E402
from worker import proto  # noqa: E402

SCHEMAS_V1 = REPO_ROOT / "schemas" / "v1"
BUNDLED_DIR = SCHEMAS_V1 / "bundled"
TESTDATA_DIR = SCHEMAS_V1 / "testdata"

VECTOR_FILES = (
    "frames.json",
    "errors_ack.json",
    "cursor_ref.json",
    "records.json",
    "tools.json",
)


def _load_authored_registry() -> tuple[list[Path], Registry]:
    files = sorted(
        list(SCHEMAS_V1.glob("*.schema.json")) + list((SCHEMAS_V1 / "tools").glob("*.schema.json"))
    )
    resources = []
    for path in files:
        doc = json.loads(path.read_text(encoding="utf-8"))
        Draft202012Validator.check_schema(doc)
        resources.append((doc["$id"], Resource.from_contents(doc)))
    return files, Registry().with_resources(resources)


def _assert_no_external_refs(node: Any, ctx: str) -> None:
    if isinstance(node, dict):
        ref = node.get("$ref")
        if isinstance(ref, str):
            assert ref.startswith("#/$defs/"), f"{ctx}: non-local $ref {ref!r} in standalone bundle"
        for child in node.values():
            _assert_no_external_refs(child, ctx)
    elif isinstance(node, list):
        for child in node:
            _assert_no_external_refs(child, ctx)


def test_authored_schemas_meta_valid_and_complete() -> None:
    files, _ = _load_authored_registry()
    assert len(files) == 28, f"expected 7 core + 21 tool schemas, got {len(files)}"
    tool_files = sorted((SCHEMAS_V1 / "tools").glob("*.schema.json"))
    assert {p.name[: -len(".schema.json")] for p in tool_files} == proto.TOOL_NAMES


def test_all_vectors_against_authored_2020_12_schemas() -> None:
    _, registry = _load_authored_registry()
    counts: dict[str, tuple[int, int]] = {}
    for fname in VECTOR_FILES:
        vf = json.loads((TESTDATA_DIR / fname).read_text(encoding="utf-8"))
        valid_n = 0
        invalid_n = 0
        for tc in vf["vectors"]:
            ref = tc["schema"]
            if "#" in ref:
                file_part, frag = ref.split("#", 1)
                uri = f"https://remote-mcp.local/schemas/v1/{file_part}#{frag}"
            else:
                uri = f"https://remote-mcp.local/schemas/v1/{ref}"
            wrapper = {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "$ref": uri,
            }
            validator = Draft202012Validator(
                wrapper, registry=registry, format_checker=FormatChecker()
            )
            errs = list(validator.iter_errors(tc["value"]))
            expect_valid = tc["schema_valid"] if "schema_valid" in tc else tc["valid"]
            if expect_valid:
                valid_n += 1
                assert not errs, f"{fname}/{tc['name']} expected VALID against {ref}: {[e.message for e in errs]}"
            else:
                invalid_n += 1
                assert errs, f"{fname}/{tc['name']} expected INVALID against {ref}, but passed"
        counts[fname] = (valid_n, invalid_n)
    assert sum(v + i for v, i in counts.values()) >= 140


def test_standalone_bundles_deterministic_no_drift_and_self_contained() -> None:
    # Deterministic drift check against committed schemas/v1/bundled/
    expected = schema_bundle.generate_all()
    assert len(expected) == 42
    actual_files = {p.name for p in BUNDLED_DIR.glob("*.json")}
    assert actual_files == set(expected.keys())

    empty_registry = Registry()
    validators: dict[str, Draft202012Validator] = {}

    for filename, expected_text in sorted(expected.items()):
        actual_text = (BUNDLED_DIR / filename).read_text(encoding="utf-8")
        assert actual_text == expected_text, f"bundle drift detected in {filename}; re-run bundle.py --write"
        doc = json.loads(actual_text)
        Draft202012Validator.check_schema(doc)
        _assert_no_external_refs(doc, filename)
        # Empty registry: any external $ref fails immediately on validate.
        validators[filename] = Draft202012Validator(
            doc, registry=empty_registry, format_checker=FormatChecker()
        )

    # Validate every tool vector directly against its standalone bundle.
    tv = json.loads((TESTDATA_DIR / "tools.json").read_text(encoding="utf-8"))
    pos_in: set[str] = set()
    pos_out: set[str] = set()
    for tc in tv["vectors"]:
        rest = tc["schema"][len("tools/") :]
        tool_name, kind = rest.split(".schema.json#/$defs/", 1)
        bname = f"{tool_name}.{kind}.schema.json"
        errs = list(validators[bname].iter_errors(tc["value"]))
        expect_valid = tc["schema_valid"] if "schema_valid" in tc else tc["valid"]
        if expect_valid:
            assert not errs, f"bundle {bname} rejected valid {tc['name']}: {[e.message for e in errs]}"
            if kind == "input":
                pos_in.add(tool_name)
            elif kind == "output":
                pos_out.add(tool_name)
        else:
            assert errs, f"bundle {bname} accepted invalid {tc['name']}"
    assert pos_in == proto.TOOL_NAMES
    assert pos_out == proto.TOOL_NAMES


def test_timestamps_schema_matches_runtime() -> None:
    _, registry = _load_authored_registry()
    wrapper = {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$ref": "https://remote-mcp.local/schemas/v1/envelope.schema.json#/$defs/TimestampRFC3339",
    }
    validator = Draft202012Validator(wrapper, registry=registry, format_checker=FormatChecker())
    pf = json.loads((TESTDATA_DIR / "parity.json").read_text(encoding="utf-8"))
    for tc in pf["timestamps"]:
        errs = list(validator.iter_errors(tc["value"]))
        if tc["valid"]:
            assert not errs, f"TimestampRFC3339 schema rejected valid {tc['name']}: {errs}"
        else:
            assert errs, f"TimestampRFC3339 schema accepted invalid {tc['name']}: {tc['value']!r}"


def test_labels_schema_matches_runtime() -> None:
    _, registry = _load_authored_registry()
    wrapper = {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$ref": "https://remote-mcp.local/schemas/v1/envelope.schema.json#/$defs/Label",
    }
    validator = Draft202012Validator(wrapper, registry=registry, format_checker=FormatChecker())
    pf = json.loads((TESTDATA_DIR / "parity.json").read_text(encoding="utf-8"))
    cases = list(pf["labels"]) + [
        {"name": "valid_256_emoji_max", "value": "🧾" * 256, "valid": True},
        {"name": "invalid_257_emoji_max_plus_1", "value": "🧾" * 257, "valid": False},
    ]
    for tc in cases:
        errs = list(validator.iter_errors(tc["value"]))
        if tc["valid"]:
            assert not errs, f"Label schema rejected valid {tc['name']}: {errs}"
        else:
            assert errs, f"Label schema accepted invalid {tc['name']}: {tc['value']!r}"


def test_confidence_summary_schema_matches_runtime() -> None:
    _, registry = _load_authored_registry()
    wrapper = {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$ref": "https://remote-mcp.local/schemas/v1/envelope.schema.json#/$defs/ConfidenceSummary",
    }
    validator = Draft202012Validator(wrapper, registry=registry, format_checker=FormatChecker())
    pf = json.loads((TESTDATA_DIR / "parity.json").read_text(encoding="utf-8"))
    for tc in pf["confidence_summary"]:
        errs = list(validator.iter_errors(tc["value"]))
        if tc["valid"]:
            assert not errs, f"ConfidenceSummary schema rejected valid {tc['name']}: {errs}"
        else:
            assert errs, f"ConfidenceSummary schema accepted invalid {tc['name']}: {tc['value']!r}"


def test_all_schema_patterns_reject_trailing_newline() -> None:
    files, _ = _load_authored_registry()

    def walk(node: Any, path: str, fname: str) -> None:
        if isinstance(node, dict):
            if "pattern" in node and isinstance(node["pattern"], str):
                if not path.endswith(".not") and ".not." not in path:
                    not_obj = node.get("not")
                    guarded = False
                    if isinstance(not_obj, dict):
                        if not_obj.get("pattern") == "[\\r\\n]":
                            guarded = True
                        for branch in not_obj.get("anyOf", []):
                            if isinstance(branch, dict) and branch.get("pattern") == "[\\r\\n]":
                                guarded = True
                    assert guarded, f"{fname}{path}: pattern {node['pattern']!r} lacks not:[\\r\\n] guard"
            for k, v in node.items():
                walk(v, f"{path}.{k}", fname)
        elif isinstance(node, list):
            for i, v in enumerate(node):
                walk(v, f"{path}[{i}]", fname)

    for path in files:
        doc = json.loads(path.read_text(encoding="utf-8"))
        walk(doc, "", path.name)


def test_schema_vs_code_defaults_no_drift() -> None:
    def resolve_default(prop: Any, defs: dict[str, Any]) -> Any:
        if not isinstance(prop, dict):
            return None
        if "default" in prop:
            return prop["default"]
        ref = prop.get("$ref")
        if isinstance(ref, str) and ref.startswith("#/$defs/"):
            target = defs.get(ref[len("#/$defs/") :])
            if isinstance(target, dict) and "default" in target:
                return target["default"]
        return None

    # Nested $defs defaults parity check (document_redact targets, image_process ops,
    # document_transform ops, document_pipeline recipe params).
    nested_maps = {
        "document_redact__TargetText": proto._REDACT_TARGET_DEFAULTS["text"],
        "document_redact__TargetRegex": proto._REDACT_TARGET_DEFAULTS["regex"],
        "document_redact__TargetPii": proto._REDACT_TARGET_DEFAULTS["pii"],
        "document_redact__TargetBbox": proto._REDACT_TARGET_DEFAULTS["bbox"],
        "document_redact__TargetField": proto._REDACT_TARGET_DEFAULTS["field"],
        "image_process__OpResize": proto._IMAGE_PROCESS_OP_DEFAULTS["resize"],
        "image_process__OpRotate": proto._IMAGE_PROCESS_OP_DEFAULTS["rotate"],
        "image_process__OpThumbnail": proto._IMAGE_PROCESS_OP_DEFAULTS["thumbnail"],
        "image_process__OpContactSheet": proto._IMAGE_PROCESS_OP_DEFAULTS["contact_sheet"],
        "image_process__OpPhash": proto._IMAGE_PROCESS_OP_DEFAULTS["phash"],
        "image_process__OpBlurRegion": proto._IMAGE_PROCESS_OP_DEFAULTS["blur_region"],
        "image_process__OpStripMetadata": proto._IMAGE_PROCESS_OP_DEFAULTS["strip_metadata"],
        "image_process__OpOptimizeForLlm": proto._IMAGE_PROCESS_OP_DEFAULTS["optimize_for_llm"],
        "document_transform__OpMerge": proto._DOCUMENT_TRANSFORM_OP_DEFAULTS["merge"],
        "document_transform__OpResize": proto._DOCUMENT_TRANSFORM_OP_DEFAULTS["resize"],
        "document_transform__OpWatermark": proto._DOCUMENT_TRANSFORM_OP_DEFAULTS["watermark"],
        "document_transform__OpBates": proto._DOCUMENT_TRANSFORM_OP_DEFAULTS["bates"],
        "document_transform__OpNUp": proto._DOCUMENT_TRANSFORM_OP_DEFAULTS["n_up"],
        "document_transform__OpBooklet": proto._DOCUMENT_TRANSFORM_OP_DEFAULTS["booklet"],
        "document_transform__OpEncrypt": proto._DOCUMENT_TRANSFORM_OP_DEFAULTS["encrypt"],
        "document_transform__OpOptimize": proto._DOCUMENT_TRANSFORM_OP_DEFAULTS["optimize"],
        "document_transform__OpConvert": proto._DOCUMENT_TRANSFORM_OP_DEFAULTS["convert"],
        "document_transform__OpCheckRepair": proto._DOCUMENT_TRANSFORM_OP_DEFAULTS["check_repair"],
        "document_transform__BookmarkItem": {"level": 0},
        "document_transform__PageLabelRange": {"start_number": 1},
        "document_pipeline__ParamsReceiptArchive": proto._PIPELINE_PARAMS_DEFAULTS["receipt_archive"],
        "document_pipeline__ParamsPhotoScan": proto._PIPELINE_PARAMS_DEFAULTS["photo_scan"],
        "document_pipeline__ParamsSearchablePdf": proto._PIPELINE_PARAMS_DEFAULTS["searchable_pdf"],
        "document_pipeline__ParamsTaxEvidencePack": proto._PIPELINE_PARAMS_DEFAULTS["tax_evidence_pack"],
        "document_pipeline__ParamsPublishClean": proto._PIPELINE_PARAMS_DEFAULTS["publish_clean"],
        "document_pipeline__ParamsBookScan": proto._PIPELINE_PARAMS_DEFAULTS["book_scan"],
        "document_pipeline__ParamsStitchAndOcr": proto._PIPELINE_PARAMS_DEFAULTS["stitch_and_ocr"],
        "document_pipeline__ParamsFormFillBatch": proto._PIPELINE_PARAMS_DEFAULTS["form_fill_batch"],
        "document_pipeline__ParamsImageBatch": proto._PIPELINE_PARAMS_DEFAULTS["image_batch"],
        "document_pipeline__ParamsFilingProposal": proto._PIPELINE_PARAMS_DEFAULTS["filing_proposal"],
    }
    for p in sorted(BUNDLED_DIR.glob("*.input.schema.json")):
        tool = p.name[: -len(".input.schema.json")]
        doc = json.loads(p.read_text(encoding="utf-8"))
        defs = doc.get("$defs", {})
        schema_top = {}
        for k, prop in doc.get("properties", {}).items():
            d = resolve_default(prop, defs)
            if d is not None:
                schema_top[k] = d
        assert proto._TOOL_DEFAULTS[tool] == schema_top, f"top-level defaults drift for {tool}"
        for dname, dval in defs.items():
            if isinstance(dval, dict) and isinstance(dval.get("properties"), dict):
                sub = {}
                for k, prop in dval["properties"].items():
                    d = resolve_default(prop, defs)
                    if d is not None:
                        sub[k] = d
                if sub:
                    assert dname in nested_maps, f"untracked nested defaults in {tool}/$defs/{dname}: {sub}"
                    assert nested_maps[dname] == sub, f"nested defaults drift for {dname}: {nested_maps[dname]} != {sub}"



def test_review_item_candidate_quads_schema() -> None:
    """ReviewItem.candidate_quads labeled quads."""
    _, registry = _load_authored_registry()
    wrapper = {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$ref": (
            "https://remote-mcp.local/schemas/v1/"
            "envelope.schema.json#/$defs/ReviewItem"
        ),
    }
    validator = Draft202012Validator(
        wrapper, registry=registry, format_checker=FormatChecker()
    )
    quad = [[10.0, 10.0], [110.0, 10.0], [110.0, 210.0], [10.0, 210.0]]
    base = {
        "item_id": "scan-0-1",
        "stage": "corners",
        "reason": "corner_disagreement",
        "severity": "blocking",
    }
    for labeled in (
        {"classical": quad},
        {"docaligner": quad},
        {"classical": quad, "docaligner": quad},
    ):
        item = {**base, "candidate_quads": labeled}
        errs = list(validator.iter_errors(item))
        assert not errs, f"valid candidate_quads rejected: {errs}"
    for labeled in (
        {},
        {"other": quad},
        {"classical": quad[:3]},
        {"classical": [[-1.0, 10.0]] + quad[1:]},
    ):
        item = {**base, "candidate_quads": labeled}
        assert list(validator.iter_errors(item)), (
            f"invalid candidate_quads accepted: {labeled!r}"
        )
