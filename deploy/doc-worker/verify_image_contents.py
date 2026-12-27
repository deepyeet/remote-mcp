#!/usr/bin/env python3
"""Build-time image-content gate for the document worker (U2.1a).

Run as the last Dockerfile step (and unit-tested against fake roots):
the image build fails unless every check passes. This is where the
maintainer Decision F exclusions become mechanical rather than documentary:

- vendored license texts hash to the ledger ``license_text_sha256``
  for every entry that claims a vendored path, and the generated
  NOTICE is present;
- zero standalone dictionary/font files anywhere under the worker
  install (``rapidocr-dicts-fonts`` amber exclusion) and zero bundled
  RapidOCR ONNX models (stripped at build; the verified read-only
  models mount is the only model source);
- no veraPDF/JVM (host/CI-only waiver), no DocQuadNet/UVDoc (deferred
  v1.1), no GC-Net (rejected) artifacts;
- Tesseract traineddata gate: Debian copyright hash equals the U2.0a
  pin and eng/jpn/jpn_vert/chi_sim/chi_tra traineddata are present
  (ledger ``tesseract-traineddata``; clearing that entry still
  requires a built image passing here, recorded by U2.1b);
- model MANIFEST/sources present and mutually bound;
- ghostscript presence matches the INCLUDE_GHOSTSCRIPT build arg;
- a non-root ``docworker`` user exists for rootful test runs (rootless
  production runs ``--user 0:0`` which maps to the host user).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from pathlib import Path

_HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(_HERE.parents[1] / "worker"))
sys.path.insert(0, "/opt/remote-mcp/worker")

try:
    import registry  # type: ignore
except ImportError:  # pragma: no cover - image layout fallback
    registry = None  # type: ignore

_DICT_FONT_SUFFIXES = {".dict", ".ttf", ".otf", ".ttc", ".woff", ".woff2"}
_FORBIDDEN_NAME_PARTS = (
    "verapdf",
    "docquad",
    "uvdoc",
    "gc-net",
    "gcdrnet",
    "jre",
    "openjdk",
)

# Exact path+hash exceptions inside allowed packages (U2.1b, found
# on the first real build). These are not the excluded artifacts:
# pikepdf ships PDF/A rule data named after veraPDF and OCRmyPDF
# ships a veraPDF wrapper module; neither is the veraPDF runtime
# (host/CI-only waiver), and no JVM ships. OCRmyPDF also bundles
# two fonts for its text layer (Occulta, NotoSans-Regular); the
# Decision F exclusion targets RapidOCR dict/font files. Any other
# dict/font or forbidden-name file, or a hash drift here, fails.
_ALLOWED_EXACT = {
    "opt/remote-mcp/.venv/lib/python3.12/site-packages/pikepdf/pdfa/data/verapdf_rules.json":
        "ea54900fe991a93bb1363dc14c27e7f8938fbacfabc86dadf6c5977996506772",
    "opt/remote-mcp/.venv/lib/python3.12/site-packages/ocrmypdf/_exec/verapdf.py":
        "55466570e9a089cf864cfd7c78ed550243e654af90c6786378fc8d5da6cd653c",
    "opt/remote-mcp/.venv/lib/python3.12/site-packages/ocrmypdf/data/Occulta.ttf":
        "f0a57abcf96ba8ace19281c3b6699e4f0602847410bf95f87abff7aebac219b6",
    "opt/remote-mcp/.venv/lib/python3.12/site-packages/ocrmypdf/data/NotoSans-Regular.ttf":
        "2ec33f84606cbaa0a1a944488e14f97faf2f6a25ecdd8354f5358f06da13c7d9",
}

# U3.5 Decision 4 pins: single SHA-256-pinned Noto Sans CJK TTC (OFL-1.1)
# and Debian bookworm libimage-exiftool-perl=12.57+dfsg-1 copyright.
CJK_FONT_REL = "usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc"
CJK_FONT_SHA256 = (
    "b76b0433203017ca80401b2ee0dd69350349871c4b19d504c34dbdd80541690a"
)
EXIFTOOL_COPYRIGHT_SHA256 = (
    "431ce1061e5912176e01d3aac7424f579a5914c0baa2d3cf356b9ed781c4df98"
)


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def verify(
    root: Path,
    *,
    expect_ghostscript: bool,
    traineddata_copyright_sha256: str,
    traineddata_langs: tuple[str, ...],
    cjk_font_sha256: str = CJK_FONT_SHA256,
    exiftool_copyright_sha256: str = EXIFTOOL_COPYRIGHT_SHA256,
) -> list[str]:
    problems: list[str] = []
    install = root / "opt/remote-mcp"
    doc_worker = install / "deploy/doc-worker"

    # Ledger + vendored licenses + NOTICE.
    ledger_path = doc_worker / "ledger.json"
    if not ledger_path.is_file():
        problems.append("ledger.json missing from image")
        ledger: dict = {"entries": []}
    else:
        try:
            ledger = json.loads(ledger_path.read_text(encoding="utf-8"))
        except ValueError:
            problems.append("ledger.json is not valid JSON")
            ledger = {"entries": []}
    for entry in ledger.get("entries", []):
        attribution = entry.get("attribution") or ""
        marker = "license text: licenses/"
        if marker not in attribution:
            continue
        rel = attribution.split(marker, 1)[1].strip().rstrip(".")
        vendored = doc_worker / "licenses" / rel
        if not vendored.is_file():
            problems.append(f"vendored license missing: licenses/{rel}")
        elif entry.get("license_text_sha256") and (
            _sha256(vendored) != entry["license_text_sha256"]
        ):
            problems.append(f"vendored license hash mismatch: licenses/{rel}")
    notice = root / "usr/share/doc/remote-mcp-doc-worker/NOTICE"
    if not notice.is_file() or notice.stat().st_size == 0:
        problems.append("NOTICE missing or empty")

    # Model manifest binding.
    manifest_path = doc_worker / "models/MANIFEST.sha256"
    sources_path = doc_worker / "models/sources.json"
    if not manifest_path.is_file():
        problems.append("models/MANIFEST.sha256 missing from image")
    if not sources_path.is_file():
        problems.append("models/sources.json missing from image")
    if manifest_path.is_file() and sources_path.is_file():
        manifest_names = {
            line.split("  ", 1)[1].strip()
            for line in manifest_path.read_text(encoding="utf-8").splitlines()
            if "  " in line
        }
        try:
            sources = json.loads(sources_path.read_text(encoding="utf-8"))
            source_names = {a["filename"] for a in sources.get("artifacts", [])}
        except (ValueError, KeyError, TypeError):
            problems.append("models/sources.json invalid")
            source_names = set()
        if manifest_names != source_names:
            problems.append("manifest/sources filename binding mismatch")

    # Dict/font exclusion + forbidden artifacts + stripped models.
    venv = install / ".venv"
    scan_roots = [p for p in (install, venv) if p.is_dir()]
    seen: set[Path] = set()
    for scan_root in scan_roots:
        for path in scan_root.rglob("*"):
            if path in seen or not (path.is_file() or path.is_symlink()):
                continue
            seen.add(path)
            rel = str(path.relative_to(root))
            if rel in _ALLOWED_EXACT:
                if _sha256(path) != _ALLOWED_EXACT[rel]:
                    problems.append(f"allowlisted file hash drift: {rel}")
                continue
            if path.suffix.lower() in _DICT_FONT_SUFFIXES:
                problems.append(f"standalone dict/font file ships: {rel}")
            lowered = path.name.lower()
            if any(part in lowered for part in _FORBIDDEN_NAME_PARTS):
                # License texts for deferred/rejected entries are
                # provenance records, not shipped artifacts.
                if "licenses" not in path.parts:
                    problems.append(f"forbidden artifact ships: {rel}")
            if (
                "rapidocr" in path.parts
                and path.suffix.lower() == ".onnx"
            ):
                problems.append(f"bundled rapidocr model not stripped: {rel}")

    # Traineddata gate.
    copyright_path = root / "usr/share/doc/tesseract-ocr-eng/copyright"
    if not copyright_path.is_file():
        problems.append("tesseract traineddata copyright missing")
    elif _sha256(copyright_path) != traineddata_copyright_sha256:
        problems.append("tesseract traineddata copyright hash mismatch")
    tessdata = root / "usr/share/tesseract-ocr/5/tessdata"
    for lang in traineddata_langs:
        if not (tessdata / f"{lang}.traineddata").is_file():
            problems.append(f"traineddata missing: {lang}")

    # U3.5 Decision 4: pinned Noto Sans CJK TTC + ExifTool copyright gate.
    cjk_font = root / CJK_FONT_REL
    if cjk_font.is_symlink() or not cjk_font.is_file():
        problems.append(f"pinned CJK font missing: {CJK_FONT_REL}")
    elif _sha256(cjk_font) != cjk_font_sha256:
        problems.append(f"pinned CJK font hash mismatch: {CJK_FONT_REL}")
    exif_copyright = root / "usr/share/doc/libimage-exiftool-perl/copyright"
    if not exif_copyright.is_file():
        problems.append("exiftool copyright missing")
    elif _sha256(exif_copyright) != exiftool_copyright_sha256:
        problems.append("exiftool copyright hash mismatch")

    # Native binaries must exist and be executable (a present but
    # non-executable file would advertise an engine that cannot run;
    # registry.probe_capabilities additionally version-checks them at
    # runtime and gates ocrmypdf on ghostscript actually running).
    for binary in ("tesseract", "qpdf", "pdftotext", "pngquant", "exiftool"):
        path = root / "usr/bin" / binary
        if not path.is_file() or not os.access(path, os.X_OK):
            problems.append(f"{binary} binary missing or not executable")
    gs_path = root / "usr/bin/gs"
    gs_present = gs_path.is_file() and os.access(gs_path, os.X_OK)
    if gs_present != expect_ghostscript:
        problems.append(
            f"ghostscript presence {gs_present} != INCLUDE_GHOSTSCRIPT "
            f"{expect_ghostscript}"
        )
    venv_python = install / ".venv/bin/python"
    if root == Path("/") and not (
        venv_python.exists() and os.access(venv_python, os.X_OK)
    ):
        problems.append("venv python missing or not executable")

    # Non-root user + package inventory.
    passwd = root / "etc/passwd"
    if not passwd.is_file() or not any(
        line.startswith("docworker:") for line in passwd.read_text().splitlines()
    ):
        problems.append("non-root docworker user missing")
    packages = root / "usr/share/doc/remote-mcp-doc-worker/packages.txt"
    if not packages.is_file() or packages.stat().st_size == 0:
        problems.append("dpkg package inventory missing")
    else:
        # SBOM audit (U2.1b / U3.5 Decision 4): no GPL video encoders,
        # no ImageMagick, and no bookworm libvips/libheif (which pull
        # forbidden libx265 and ImageMagick).
        for line in packages.read_text().splitlines():
            name = line.split(" ", 1)[0]
            if name.startswith(("libx264", "libx265", "libvips", "libheif")) or name in (
                "imagemagick", "imagemagick-6.q16", "libmagickcore-6.q16-6",
            ):
                problems.append(f"forbidden dpkg package ships: {name}")

    return problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path("/"))
    parser.add_argument("--expect-ghostscript", choices=("0", "1"), default="0")
    args = parser.parse_args(argv)
    if registry is not None:
        copyright_sha = registry.TRAINEDDATA_COPYRIGHT_SHA256
        langs = registry.TRAINEDDATA_LANGS
    else:  # pragma: no cover
        copyright_sha = (
            "33fb8161898e34fcf5c6b8585d6be97642d7e8f34a922e783c6c5c970d0b09ad"
        )
        langs = ("eng", "jpn", "jpn_vert", "chi_sim", "chi_tra")
    problems = verify(
        args.root,
        expect_ghostscript=args.expect_ghostscript == "1",
        traineddata_copyright_sha256=copyright_sha,
        traineddata_langs=langs,
    )
    if problems:
        print("image content gate FAILED:", file=sys.stderr)
        for problem in problems:
            print(f"  - {problem}", file=sys.stderr)
        return 1
    print("image content gate OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
