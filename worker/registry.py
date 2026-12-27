"""Worker op registry and capability probe (U2.1a).

Discovers op modules under ``worker/ops/`` without importing them in the
supervisor process: each module declares a literal ``OP_SPEC`` (a dict, or
a list of dicts) with ``tool`` and ``slot`` keys, parsed via ``ast`` so a
broken or heavy engine import can never take the supervisor down and so
parallel op units (U2.2+) never edit a shared registry file.

Also owns the startup integrity gates the hello_ack capability frame
reports honestly:

- model files under the read-only models mount are SHA-256 verified
  against the baked-in ``MANIFEST.sha256`` (hash-to-file binding: the
  manifest filename is the only name a model may be served under);
- the Tesseract traineddata gate: the in-image Debian copyright file for
  ``tesseract-lang`` must hash to the value pinned in the ledger
  (``tesseract-traineddata`` entry) and the eng/jpn/jpn-vert/chi-sim/
  chi-tra ``.traineddata`` files must be present, otherwise the
  ``tesseract`` engine advertises ``available: false``;
- zero standalone dictionary/font files ship (maintainer Decision F,
  ``rapidocr-dicts-fonts`` excluded): any ``*.dict``/font file found
  under the models mount or the installed ``rapidocr`` package flips a
  warning and fails the image-content gate in
  ``deploy/doc-worker/verify_image_contents.py``.
"""

from __future__ import annotations

import ast
import hashlib
import importlib
import importlib.metadata
import platform
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

try:  # package import (image layout: /opt/remote-mcp/worker)
    from worker import proto
except ImportError:  # flat import (repo checkout: worker/ on sys.path)
    import proto  # type: ignore[no-redef]

WORKER_VERSION = "0.1.0-u21a"

# Pinned in deploy/doc-worker/ledger.json (tesseract-traineddata notes,
# U2.0a): sha256 of Debian tesseract-lang 1:4.1.0-2 debian/copyright as
# installed at /usr/share/doc/tesseract-ocr-eng/copyright. The ledger
# entry stays required_before_use=true until a built image passes this
# gate; the gate code landing here does not clear it by itself.
TRAINEDDATA_COPYRIGHT_SHA256 = (
    "33fb8161898e34fcf5c6b8585d6be97642d7e8f34a922e783c6c5c970d0b09ad"
)
TRAINEDDATA_LANGS = ("eng", "jpn", "jpn_vert", "chi_sim", "chi_tra")

# Manifest filename -> hello_ack model capability. Names deliberately
# contain "rapidocr"/"docaligner" so the Go router's toolUsesModel gate
# (internal/docpack/router.go) binds OCR/scan tools to verified models.
MODEL_CAPABILITIES: dict[str, str] = {
    "lcnet100_h_e_bifpn_256_fp32.onnx": "docaligner-lcnet100",
    "fastvit_t8_h_e_bifpn_256_fp32.onnx": "docaligner-fastvit-t8",
    "PP-OCRv6_det_small.onnx": "rapidocr-ppocrv6-det-small",
    "PP-OCRv6_rec_small.onnx": "rapidocr-ppocrv6-rec-small",
    "ch_ppocr_mobile_v2.0_cls_mobile.onnx": "rapidocr-ppocrv4-cls",
}

# Python distributions probed for the engines list:
# (engine name, dist, import name, license label). A dist being
# installed is not enough: the module must actually import (a broken
# native wheel must advertise unavailable, not fail per-request).
# rapidocr_small is advertised separately because the Go router
# requires an explicit advertisement for rapidocr_* engine names.
PYTHON_ENGINES: tuple[tuple[str, str, str, str], ...] = (
    ("pikepdf", "pikepdf", "pikepdf", "MPL-2.0"),
    ("pypdfium2", "pypdfium2", "pypdfium2", "Apache-2.0"),
    ("pdfplumber", "pdfplumber", "pdfplumber", "MIT"),
    ("pillow", "Pillow", "PIL", "MIT-CMU"),
    ("opencv", "opencv-python-headless", "cv2", "Apache-2.0"),
    ("onnxruntime", "onnxruntime", "onnxruntime", "MIT"),
    ("rapidocr", "rapidocr", "rapidocr", "Apache-2.0"),
    ("rapidocr_small", "rapidocr", "rapidocr", "Apache-2.0"),
    ("ocrmypdf", "ocrmypdf", "ocrmypdf", "MPL-2.0"),
    ("numpy", "numpy", "numpy", "BSD-3-Clause"),
)

# Native binaries probed on PATH: (engine name, binary, license label).
# (engine name, binary, version argv tail, license label). Presence on
# PATH is not enough: the binary must run and report a version.
NATIVE_ENGINES: tuple[tuple[str, str, tuple[str, ...], str], ...] = (
    ("tesseract", "tesseract", ("--version",), "Apache-2.0"),
    ("ghostscript", "gs", ("--version",), "AGPL-3.0"),
    ("qpdf", "qpdf", ("--version",), "Apache-2.0"),
    ("poppler", "pdftotext", ("-v",), "GPL-2.0"),
    ("exiftool", "exiftool", ("-ver",), "Artistic-1.0-Perl"),
)

_DICT_FONT_SUFFIXES = {".dict", ".ttf", ".otf", ".ttc", ".woff", ".woff2"}
_MANIFEST_LINE = re.compile(r"\A([0-9a-f]{64})  ([A-Za-z0-9][A-Za-z0-9._-]*)\Z")


class RegistryError(RuntimeError):
    """Fatal registry/configuration error; supervisor must not start."""


@dataclass(frozen=True)
class OpSpec:
    tool: str
    slot: str
    module: str  # module stem under ops dir, imported only in the child
    path: Path


@dataclass
class ModelStatus:
    name: str
    filename: str
    sha256: str
    verified: bool
    license: str = "Apache-2.0"

    def capability(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "sha256": self.sha256,
            "verified": self.verified,
            "license": self.license,
        }


@dataclass
class Capabilities:
    engines: list[dict[str, Any]]
    models: list[ModelStatus]
    warnings: list[str] = field(default_factory=list)

    @property
    def models_verified(self) -> bool:
        return bool(self.models) and all(m.verified for m in self.models)


def expected_slot(tool: str) -> str:
    """Slot a tool must run in, mirroring proto.validate_frame rules."""
    if tool in proto.WORKER_SYNC_LIGHT_TOOLS or tool in (
        "document_sanitize",
        "document_transform",
    ):
        return "light"
    return "heavy"


def discover_ops(ops_dir: Path) -> dict[str, OpSpec]:
    """Parse OP_SPEC literals from ops_dir/*.py without importing them."""
    ops: dict[str, OpSpec] = {}
    if not ops_dir.is_dir():
        raise RegistryError(f"ops dir does not exist: {ops_dir.name}")
    for path in sorted(ops_dir.glob("*.py")):
        if path.name == "__init__.py":
            continue
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=path.name)
        except (OSError, SyntaxError) as exc:
            raise RegistryError(f"op module {path.name} unparseable: {exc}") from exc
        spec_nodes: list[ast.expr] = []
        for node in tree.body:
            if isinstance(node, ast.Assign) and any(
                isinstance(t, ast.Name) and t.id == "OP_SPEC" for t in node.targets
            ):
                spec_nodes.append(node.value)
            elif (
                isinstance(node, ast.AnnAssign)
                and isinstance(node.target, ast.Name)
                and node.target.id == "OP_SPEC"
                and node.value is not None
            ):
                spec_nodes.append(node.value)
        if len(spec_nodes) > 1:
            raise RegistryError(
                f"op module {path.name} declares OP_SPEC more than once"
            )
        spec_node = spec_nodes[0] if spec_nodes else None
        if spec_node is None:
            raise RegistryError(f"op module {path.name} declares no OP_SPEC")
        try:
            raw = ast.literal_eval(spec_node)
        except (ValueError, SyntaxError) as exc:
            raise RegistryError(
                f"op module {path.name} OP_SPEC must be a literal: {exc}"
            ) from exc
        entries = raw if isinstance(raw, list) else [raw]
        if not entries:
            raise RegistryError(f"op module {path.name} OP_SPEC is empty")
        for entry in entries:
            if not isinstance(entry, dict) or set(entry) != {"tool", "slot"}:
                raise RegistryError(
                    f"op module {path.name} OP_SPEC entries must be "
                    "{'tool': ..., 'slot': ...} dicts"
                )
            tool, slot = entry["tool"], entry["slot"]
            if tool not in proto.WORKER_TOOL_NAMES:
                raise RegistryError(f"op module {path.name}: unknown tool {tool!r}")
            if slot != expected_slot(tool):
                raise RegistryError(
                    f"op module {path.name}: tool {tool} must use slot "
                    f"{expected_slot(tool)!r}, not {slot!r}"
                )
            if tool in ops:
                raise RegistryError(
                    f"duplicate op for tool {tool}: {ops[tool].path.name} "
                    f"and {path.name}"
                )
            ops[tool] = OpSpec(tool=tool, slot=slot, module=path.stem, path=path)
    return ops


def parse_manifest(text: str) -> dict[str, str]:
    """Parse MANIFEST.sha256 into {filename: sha256}; fail closed."""
    out: dict[str, str] = {}
    for lineno, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        m = _MANIFEST_LINE.match(line)
        if not m:
            raise RegistryError(f"manifest line {lineno} malformed")
        digest, filename = m.groups()
        if filename in out:
            raise RegistryError(f"manifest duplicates {filename}")
        out[filename] = digest
    if not out:
        raise RegistryError("manifest is empty")
    return out


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_models(models_dir: Path, manifest: dict[str, str]) -> list[ModelStatus]:
    """Verify each capability model file against its manifest hash.

    A missing or mismatched file yields verified=False (the Go router
    then refuses model-dependent tools with model_missing); it never
    raises, so read-only ops keep working with a broken models mount.
    """
    statuses: list[ModelStatus] = []
    for filename, cap_name in MODEL_CAPABILITIES.items():
        digest = manifest.get(filename, "")
        verified = False
        candidate = models_dir / filename
        if digest and candidate.is_file() and not candidate.is_symlink():
            try:
                verified = sha256_file(candidate) == digest
            except OSError:
                verified = False
        statuses.append(
            ModelStatus(
                name=cap_name,
                filename=filename,
                sha256=digest or "0" * 64,
                verified=verified,
            )
        )
    return statuses


def find_dict_font_files(root: Path) -> list[str]:
    """Standalone dict/font files under root (maintainer Decision F exclusion)."""
    found: list[str] = []
    if not root.is_dir():
        return found
    for path in sorted(root.rglob("*")):
        if path.is_file() and path.suffix.lower() in _DICT_FONT_SUFFIXES:
            found.append(str(path.relative_to(root)))
    return found


def traineddata_gate(
    tessdata_dir: Path, copyright_path: Path
) -> tuple[bool, list[str]]:
    """In-image traineddata provenance gate (ledger tesseract-traineddata).

    Returns (ok, problems). ok requires the Debian copyright file hash
    to match the U2.0a pin and every pinned language file to exist.
    """
    problems: list[str] = []
    if not copyright_path.is_file():
        problems.append("tesseract traineddata copyright file missing")
    else:
        try:
            digest = sha256_file(copyright_path)
        except OSError:
            digest = ""
        if digest != TRAINEDDATA_COPYRIGHT_SHA256:
            problems.append("tesseract traineddata copyright hash mismatch")
    for lang in TRAINEDDATA_LANGS:
        if not (tessdata_dir / f"{lang}.traineddata").is_file():
            problems.append(f"tesseract traineddata missing: {lang}")
    return (not problems, problems)


def _dist_version(dist: str) -> str | None:
    try:
        return importlib.metadata.version(dist)
    except importlib.metadata.PackageNotFoundError:
        return None


def _import_ok(module_name: str) -> bool:
    try:
        importlib.import_module(module_name)
    except Exception:
        return False
    return True


def _binary_ok(binary: str, version_args: tuple[str, ...]) -> bool:
    path = shutil.which(binary)
    if path is None:
        return False
    try:
        proc = subprocess.run(
            [path, *version_args],
            capture_output=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return proc.returncode == 0 and bool(
        (proc.stdout or b"") + (proc.stderr or b"")
    )


def probe_capabilities(
    *,
    models_dir: Path,
    manifest: dict[str, str],
    tessdata_dir: Path = Path("/usr/share/tesseract-ocr/5/tessdata"),
    traineddata_copyright: Path = Path(
        "/usr/share/doc/tesseract-ocr-eng/copyright"
    ),
    rapidocr_pkg_dir: Path | None = None,
) -> Capabilities:
    warnings: list[str] = []
    models = verify_models(models_dir, manifest)
    for model in models:
        if not model.verified:
            warnings.append(f"model not verified: {model.name}")

    stray = find_dict_font_files(models_dir)
    if stray:
        warnings.append("standalone dict/font files present in models mount")

    # Native binaries first: tesseract gates on traineddata.
    # ocrmypdf does NOT gate on ghostscript (U2.4 fix): the pinned
    # OCRmyPDF 17.15.1 runs Ghostscript-free via --pdfa-backend
    # internal + --rasterizer pypdfium, verified in the
    # INCLUDE_GHOSTSCRIPT=0 image. Gating it on gs produced the
    # U2.1b "ocrmypdf unavailable" warning in exactly the image
    # where it works.
    td_ok, td_problems = traineddata_gate(tessdata_dir, traineddata_copyright)
    native_ok: dict[str, bool] = {}
    for name, binary, version_args, _license in NATIVE_ENGINES:
        native_ok[name] = _binary_ok(binary, version_args)

    engines: list[dict[str, Any]] = []
    import_cache: dict[str, bool] = {}
    for name, dist, import_name, license_label in PYTHON_ENGINES:
        version = _dist_version(dist)
        if import_name not in import_cache:
            import_cache[import_name] = (
                version is not None and _import_ok(import_name)
            )
        available = import_cache[import_name]
        if name in ("rapidocr", "rapidocr_small"):
            # RapidOCR is only usable with verified small+cls models and
            # no standalone dict/font files (Decision F).
            models_ok = all(
                m.verified for m in models if m.name.startswith("rapidocr-")
            )
            available = available and models_ok and not stray
        entry: dict[str, Any] = {
            "name": name,
            "available": bool(available),
            "license": license_label,
        }
        if version:
            entry["version"] = version[:64]
        engines.append(entry)

    if rapidocr_pkg_dir is not None and find_dict_font_files(rapidocr_pkg_dir):
        warnings.append("standalone dict/font files present in rapidocr package")
        for entry in engines:
            if entry["name"] in ("rapidocr", "rapidocr_small"):
                entry["available"] = False

    for name, _binary, _version_args, license_label in NATIVE_ENGINES:
        available = native_ok[name]
        if name == "tesseract" and available and not td_ok:
            available = False
            warnings.extend(td_problems)
        engines.append(
            {"name": name, "available": bool(available), "license": license_label}
        )

    return Capabilities(engines=engines, models=models, warnings=warnings[:64])


def host_arch() -> str:
    machine = platform.machine().lower()
    if machine in ("x86_64", "amd64"):
        return "amd64"
    if machine in ("aarch64", "arm64"):
        return "arm64"
    raise RegistryError(f"unsupported architecture: {machine}")
