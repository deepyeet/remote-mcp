#!/usr/bin/env python3
"""Deterministic JSON Schema 2020-12 standalone bundler for remote-mcp document pack v1.

Generates 42 self-contained schemas under schemas/v1/bundled/:
  - <tool>.input.schema.json
  - <tool>.output.schema.json

Advertised standalone form (B2):
  - Authored source schemas stay DRY in schemas/v1/*.schema.json and schemas/v1/tools/*.schema.json.
  - Each bundle hoists all transitively referenced $defs into root "$defs" under deterministic
    canonical keys (<schema_stem>__<DefName>) and rewrites all $refs to internal "#/$defs/...".
  - Base URI strategy:
      $id = "https://remote-mcp.local/schemas/v1/bundled/<tool>.<input|output>.schema.json"
  - Zero external $refs remain; any generic MCP or JSON Schema 2020-12 client can load and
    validate each bundle directly without a custom $ref Loader.

Usage:
  python3 schemas/v1/bundle.py --write   # generate/overwrite deterministic bundles
  python3 schemas/v1/bundle.py --check   # fail non-zero if committed bundles drift
"""

from __future__ import annotations

import argparse
import copy
import json
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urldefrag

SCHEMAS_DIR = Path(__file__).resolve().parent
TOOLS_DIR = SCHEMAS_DIR / "tools"
BUNDLED_DIR = SCHEMAS_DIR / "bundled"
DRAFT_2020_12 = "https://json-schema.org/draft/2020-12/schema"
BUNDLED_BASE_URI = "https://remote-mcp.local/schemas/v1/bundled/"


def _load_all_schemas() -> tuple[dict[str, dict[str, Any]], dict[str, str]]:
    """Load every authored schema keyed by its $id URI, plus stem lookup."""
    by_id: dict[str, dict[str, Any]] = {}
    stem_by_id: dict[str, str] = {}
    files = sorted(list(SCHEMAS_DIR.glob("*.schema.json")) + list(TOOLS_DIR.glob("*.schema.json")))
    for path in files:
        doc = json.loads(path.read_text(encoding="utf-8"))
        doc_id = doc["$id"]
        by_id[doc_id] = doc
        stem = path.name[: -len(".schema.json")]
        stem_by_id[doc_id] = stem
    return by_id, stem_by_id


def _resolve_pointer(doc: dict[str, Any], fragment: str) -> Any:
    if not fragment:
        return doc
    if not fragment.startswith("/"):
        raise ValueError(f"unsupported non-JSON-pointer fragment: #{fragment}")
    node: Any = doc
    for raw_part in fragment[1:].split("/"):
        part = raw_part.replace("~1", "/").replace("~0", "~")
        node = node[part]
    return node


def bundle_tool_schema(
    tool_name: str,
    kind: str,
    by_id: dict[str, dict[str, Any]],
    stem_by_id: dict[str, str],
) -> dict[str, Any]:
    """Produce a standalone bundled 2020-12 schema for tools/<tool_name>#/$defs/<kind>."""
    if kind not in ("input", "output"):
        raise ValueError(f"kind must be 'input' or 'output', got {kind!r}")
    root_doc_id = f"https://remote-mcp.local/schemas/v1/tools/{tool_name}.schema.json"
    root_doc = by_id[root_doc_id]
    target_schema = copy.deepcopy(root_doc["$defs"][kind])

    collected_defs: dict[str, Any] = {}
    visiting: set[str] = set()

    def canonical_key(target_doc_id: str, fragment: str) -> str:
        stem = stem_by_id[target_doc_id]
        if not fragment:
            return f"{stem}__root"
        if fragment.startswith("/$defs/"):
            def_name = fragment[len("/$defs/") :].replace("/", "__")
            return f"{stem}__{def_name}"
        clean = fragment.lstrip("/").replace("/", "__")
        return f"{stem}__{clean}"

    def rewrite(node: Any, current_doc_id: str) -> Any:
        if isinstance(node, list):
            return [rewrite(item, current_doc_id) for item in node]
        if not isinstance(node, dict):
            return node

        out: dict[str, Any] = {}
        for k, v in node.items():
            if k == "$ref" and isinstance(v, str):
                resolved_uri = urljoin(current_doc_id, v)
                target_doc_id, fragment = urldefrag(resolved_uri)
                if target_doc_id not in by_id:
                    raise KeyError(f"unresolvable $ref {v!r} from {current_doc_id} -> {resolved_uri}")
                key = canonical_key(target_doc_id, fragment)
                if key not in collected_defs and key not in visiting:
                    visiting.add(key)
                    raw_def = copy.deepcopy(_resolve_pointer(by_id[target_doc_id], fragment))
                    # Strip top-level metadata if referencing a root schema
                    raw_def.pop("$schema", None)
                    raw_def.pop("$id", None)
                    raw_def.pop("$defs", None)
                    collected_defs[key] = rewrite(raw_def, target_doc_id)
                    visiting.remove(key)
                out["$ref"] = f"#/$defs/{key}"
            else:
                out[k] = rewrite(v, current_doc_id)
        return out

    rewritten_root = rewrite(target_schema, root_doc_id)
    if not isinstance(rewritten_root, dict):
        raise ValueError(f"expected object schema for {tool_name}.{kind}")

    bundle: dict[str, Any] = {
        "$schema": DRAFT_2020_12,
        "$id": f"{BUNDLED_BASE_URI}{tool_name}.{kind}.schema.json",
        "title": f"{tool_name} ({kind})",
        "description": (
            f"Standalone bundled JSON Schema 2020-12 {kind} contract for {tool_name}. "
            f"Generated deterministically from schemas/v1/tools/{tool_name}.schema.json#/$defs/{kind} "
            "by schemas/v1/bundle.py. Do not edit manually."
        ),
    }
    for k, v in rewritten_root.items():
        if k in ("$schema", "$id", "title", "description", "$defs"):
            continue
        bundle[k] = v
    if collected_defs:
        bundle["$defs"] = {k: collected_defs[k] for k in sorted(collected_defs)}
    return bundle


def generate_all() -> dict[str, str]:
    """Return map of filename -> deterministic canonical JSON string for all 42 bundles."""
    by_id, stem_by_id = _load_all_schemas()
    tool_files = sorted(TOOLS_DIR.glob("*.schema.json"))
    result: dict[str, str] = {}
    for tf in tool_files:
        tool_name = tf.name[: -len(".schema.json")]
        for kind in ("input", "output"):
            bundle = bundle_tool_schema(tool_name, kind, by_id, stem_by_id)
            filename = f"{tool_name}.{kind}.schema.json"
            result[filename] = json.dumps(bundle, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Bundle standalone v1 tool schemas.")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", action="store_true", help="Write bundles to schemas/v1/bundled/")
    mode.add_argument("--check", action="store_true", help="Verify bundles match authored schemas")
    args = parser.parse_args(argv)

    generated = generate_all()

    if args.write:
        BUNDLED_DIR.mkdir(parents=True, exist_ok=True)
        for existing in list(BUNDLED_DIR.glob("*.json")):
            if existing.name not in generated:
                existing.unlink()
        for filename, content in sorted(generated.items()):
            (BUNDLED_DIR / filename).write_text(content, encoding="utf-8")
        print(f"Wrote {len(generated)} standalone bundled schemas to {BUNDLED_DIR}")
        return 0

    # --check mode
    if not BUNDLED_DIR.is_dir():
        print(f"ERROR: {BUNDLED_DIR} does not exist; run bundle.py --write", file=sys.stderr)
        return 1
    existing_names = {p.name for p in BUNDLED_DIR.glob("*.json")}
    expected_names = set(generated.keys())
    drift: list[str] = []
    for extra in sorted(existing_names - expected_names):
        drift.append(f"unexpected extra file: {extra}")
    for missing in sorted(expected_names - existing_names):
        drift.append(f"missing bundle: {missing}")
    for filename in sorted(expected_names & existing_names):
        actual = (BUNDLED_DIR / filename).read_text(encoding="utf-8")
        if actual != generated[filename]:
            drift.append(f"drift detected: {filename}")
    if drift:
        for line in drift:
            print(f"ERROR: {line}", file=sys.stderr)
        return 1
    print(f"OK: {len(generated)} standalone bundled schemas match authored sources deterministically")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
