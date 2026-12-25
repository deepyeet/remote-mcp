#!/usr/bin/env python3
"""Generate SPDX-JSON SBOM from the built-image dpkg inventory
(sbom/packages.txt, captured from the image) plus hash-locked
Python packages in uv.lock. Deterministic output."""
import json
import pathlib
import re
import sys

HERE = pathlib.Path(__file__).resolve().parent


def main() -> int:
    packages = []
    for line in (HERE / "sbom/packages.txt").read_text().splitlines():
        parts = line.split(" ")
        if len(parts) != 3:
            continue
        name, version, arch = parts
        packages.append({
            "name": name, "SPDXID": f"SPDXRef-deb-{name}",
            "versionInfo": version,
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
            "externalRefs": [{
                "referenceCategory": "PACKAGE-MANAGER",
                "referenceType": "purl",
                "referenceLocator": f"pkg:deb/debian/{name}@{version}?arch={arch}",
            }],
        })
    lock = (HERE / "uv.lock").read_text()
    for name, version in sorted(set(re.findall(
            r"\[\[package\]\]\nname = \"([^\"]+)\"\nversion = \"([^\"]+)\"", lock))):
        packages.append({
            "name": name, "SPDXID": f"SPDXRef-pypi-{name}",
            "versionInfo": version,
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
            "externalRefs": [{
                "referenceCategory": "PACKAGE-MANAGER",
                "referenceType": "purl",
                "referenceLocator": f"pkg:pypi/{name}@{version}",
            }],
        })
    doc = {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "remote-mcp-doc-worker",
        "documentNamespace": "https://example.invalid/remote-mcp-doc-worker-sbom",
        "creationInfo": {"created": "2026-12-25T00:00:00Z",
                         "creators": ["Tool: gen_sbom.py"]},
        "packages": sorted(packages, key=lambda p: p["SPDXID"]),
    }
    out = HERE / "sbom/sbom.spdx.json"
    out.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n")
    print(f"sbom: {len(packages)} packages -> {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
