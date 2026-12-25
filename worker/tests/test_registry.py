"""U2.1a registry tests: op discovery, manifest, gates, capabilities."""

from __future__ import annotations

import hashlib
import sys
from pathlib import Path

import pytest

WORKER_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(WORKER_DIR))

import registry  # noqa: E402


def test_discover_ops_valid_and_empty(tmp_path):
    assert registry.discover_ops(tmp_path) == {}
    (tmp_path / "a.py").write_text(
        'OP_SPEC = [{"tool": "document_inspect", "slot": "light"},'
        ' {"tool": "document_ocr", "slot": "heavy"}]\n'
    )
    ops = registry.discover_ops(tmp_path)
    assert set(ops) == {"document_inspect", "document_ocr"}
    assert ops["document_ocr"].module == "a"


@pytest.mark.parametrize(
    "body",
    [
        'OP_SPEC = {"tool": "document_ocr", "slot": "light"}\n',  # wrong slot
        'OP_SPEC = {"tool": "nope", "slot": "light"}\n',  # unknown tool
        'OP_SPEC = {"tool": "document_inspect"}\n',  # missing slot
        "X = 1\n",  # no OP_SPEC
        'OP_SPEC = {"tool": TOOL, "slot": "light"}\n',  # non-literal
    ],
)
def test_discover_ops_rejects(tmp_path, body):
    (tmp_path / "bad.py").write_text(body)
    with pytest.raises(registry.RegistryError):
        registry.discover_ops(tmp_path)


def test_discover_ops_duplicate(tmp_path):
    (tmp_path / "a.py").write_text(
        'OP_SPEC = {"tool": "document_inspect", "slot": "light"}\n'
    )
    (tmp_path / "b.py").write_text(
        'OP_SPEC = {"tool": "document_inspect", "slot": "light"}\n'
    )
    with pytest.raises(registry.RegistryError, match="duplicate"):
        registry.discover_ops(tmp_path)


def test_parse_manifest_and_verify_models(tmp_path):
    content = b"model-bytes"
    filename = "PP-OCRv6_det_small.onnx"
    (tmp_path / filename).write_bytes(content)
    manifest = registry.parse_manifest(
        f"{hashlib.sha256(content).hexdigest()}  {filename}\n"
    )
    statuses = registry.verify_models(tmp_path, manifest)
    det = next(s for s in statuses if s.filename == filename)
    assert det.verified is True
    assert det.name == "rapidocr-ppocrv6-det-small"
    others = [s for s in statuses if s.filename != filename]
    assert all(not s.verified for s in others)
    with pytest.raises(registry.RegistryError):
        registry.parse_manifest("not-a-manifest\n")
    with pytest.raises(registry.RegistryError):
        registry.parse_manifest("")


def test_traineddata_gate(tmp_path, monkeypatch):
    copyright_path = tmp_path / "copyright"
    copyright_path.write_text("fake copyright")
    monkeypatch.setattr(
        registry,
        "TRAINEDDATA_COPYRIGHT_SHA256",
        hashlib.sha256(b"fake copyright").hexdigest(),
    )
    tessdata = tmp_path / "tessdata"
    tessdata.mkdir()
    ok, problems = registry.traineddata_gate(tessdata, copyright_path)
    assert not ok and len(problems) == len(registry.TRAINEDDATA_LANGS)
    for lang in registry.TRAINEDDATA_LANGS:
        (tessdata / f"{lang}.traineddata").write_bytes(b"x")
    ok, problems = registry.traineddata_gate(tessdata, copyright_path)
    assert ok and problems == []
    copyright_path.write_text("tampered")
    ok, problems = registry.traineddata_gate(tessdata, copyright_path)
    assert not ok and any("hash mismatch" in p for p in problems)


def test_dict_font_detection_and_capability_warning(tmp_path):
    (tmp_path / "font.ttf").write_bytes(b"x")
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "dict.txt").write_text("not a dict suffix")
    (tmp_path / "sub" / "keys.dict").write_text("x")
    found = registry.find_dict_font_files(tmp_path)
    assert found == ["font.ttf", "sub/keys.dict"]
    caps = registry.probe_capabilities(
        models_dir=tmp_path,
        manifest={},
        tessdata_dir=tmp_path / "none",
        traineddata_copyright=tmp_path / "none",
    )
    assert any("dict/font" in w for w in caps.warnings)
    rapid = next(e for e in caps.engines if e["name"] == "rapidocr_small")
    assert rapid["available"] is False


def test_discover_ops_duplicate_op_spec_rejected(tmp_path):
    (tmp_path / "a.py").write_text(
        'OP_SPEC = {"tool": "document_inspect", "slot": "light"}\n'
        'OP_SPEC = {"tool": "document_ocr", "slot": "heavy"}\n'
    )
    with pytest.raises(registry.RegistryError, match="more than once"):
        registry.discover_ops(tmp_path)


def test_capability_import_binary_and_ocrmypdf_ghostscript_free(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(registry, "_dist_version", lambda dist: "1.0")
    monkeypatch.setattr(registry, "_import_ok", lambda name: True)
    # Ghostscript binary does not run: ocrmypdf STILL advertises
    # (U2.4: --pdfa-backend internal is Ghostscript-free; the U2.1b
    # gate produced a false "ocrmypdf unavailable" warning).
    monkeypatch.setattr(
        registry, "_binary_ok", lambda binary, args: binary != "gs"
    )
    caps = registry.probe_capabilities(
        models_dir=tmp_path, manifest={},
        tessdata_dir=tmp_path / "none",
        traineddata_copyright=tmp_path / "none",
    )
    by_name = {e["name"]: e for e in caps.engines}
    assert by_name["ocrmypdf"]["available"] is True
    assert not any("ocrmypdf unavailable" in w for w in caps.warnings)
    assert by_name["ghostscript"]["available"] is False
    assert by_name["pikepdf"]["available"] is True

    # Ghostscript runs: ocrmypdf also advertises.
    monkeypatch.setattr(registry, "_binary_ok", lambda binary, args: True)
    caps = registry.probe_capabilities(
        models_dir=tmp_path, manifest={},
        tessdata_dir=tmp_path / "none",
        traineddata_copyright=tmp_path / "none",
    )
    by_name = {e["name"]: e for e in caps.engines}
    assert by_name["ocrmypdf"]["available"] is True

    # Installed dist that fails to import advertises unavailable.
    monkeypatch.setattr(
        registry, "_import_ok", lambda name: name != "pikepdf"
    )
    caps = registry.probe_capabilities(
        models_dir=tmp_path, manifest={},
        tessdata_dir=tmp_path / "none",
        traineddata_copyright=tmp_path / "none",
    )
    by_name = {e["name"]: e for e in caps.engines}
    assert by_name["pikepdf"]["available"] is False
