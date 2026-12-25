"""U2.5 transform/sanitize tests: synthetic PDFs only.

Reproducible routes (exact pins in worker/requirements-test.txt,
matching deploy/doc-worker/pyproject.toml; see that file for the
container route):
    uv run --no-project --python 3.12 \
        --with-requirements worker/requirements-test.txt \
        python -m pytest worker/tests/test_transform_sanitize.py -q

pikepdf/jsonschema are hard imports on purpose: a missing pin must
fail collection, never silently skip to green.
"""

from __future__ import annotations

import hashlib
import io
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest

import pikepdf  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "worker"))

from worker.ops import sanitize, transform  # noqa: E402


@dataclass
class Ctx:
    args: dict[str, Any]
    staging_dir: Path
    tmp_dir: Path
    artifacts_dir: Path
    secrets: dict[str, str] = field(default_factory=dict)
    tool: str = "document_transform"
    models_dir: Path = Path("/nonexistent")
    cache_dir: Path = Path("/nonexistent")
    deadline_ms: int = 60000

    def progress(self, done, total, stage):
        pass


def make_pdf(pages: int = 3, *, text: str = "Hello") -> bytes:
    pdf = pikepdf.Pdf.new()
    font = pdf.make_indirect(
        pikepdf.Dictionary(
            Type=pikepdf.Name.Font,
            Subtype=pikepdf.Name.Type1,
            BaseFont=pikepdf.Name.Helvetica,
        )
    )
    for i in range(pages):
        page = pdf.add_blank_page(page_size=(612, 792))
        page.Resources = pikepdf.Dictionary(Font=pikepdf.Dictionary(F1=font))
        page.Contents = pdf.make_stream(
            f"BT /F1 24 Tf 72 720 Td ({text} page {i + 1}) Tj ET".encode()
        )
    buf = io.BytesIO()
    pdf.save(buf)
    return buf.getvalue()


def dirty_pdf() -> bytes:
    """PDF carrying every sanitize channel with sentinel values."""
    pdf = pikepdf.open(io.BytesIO(make_pdf(2)))
    pdf.docinfo["/Title"] = "SENTINEL-TITLE"
    pdf.docinfo["/Author"] = "SENTINEL-AUTHOR"
    with pdf.open_metadata(set_pikepdf_as_editor=False) as meta:
        meta["dc:title"] = "SENTINEL-XMP"
    pdf.attachments["sentinel.txt"] = b"SENTINEL-ATTACHMENT"
    js = pdf.make_indirect(
        pikepdf.Dictionary(
            S=pikepdf.Name.JavaScript,
            JS=pikepdf.String("app.alert('SENTINEL-JS')"),
        )
    )
    pdf.Root.OpenAction = js
    if "/Names" not in pdf.Root:
        pdf.Root.Names = pikepdf.Dictionary()
    pdf.Root.Names.JavaScript = pikepdf.Dictionary(
        Names=pikepdf.Array([pikepdf.String("x"), js])
    )
    annot = pdf.make_indirect(
        pikepdf.Dictionary(
            Type=pikepdf.Name.Annot,
            Subtype=pikepdf.Name.Text,
            Rect=pikepdf.Array([10, 10, 30, 30]),
            Contents=pikepdf.String("SENTINEL-ANNOT"),
        )
    )
    pdf.pages[0].Annots = pikepdf.Array([annot])
    pdf.pages[0].Thumb = pdf.make_stream(b"\xff\xd8thumb")
    with pdf.open_outline() as outline:
        outline.root.append(pikepdf.OutlineItem("Chapter", 0))
    field_obj = pdf.make_indirect(
        pikepdf.Dictionary(
            FT=pikepdf.Name.Tx,
            T=pikepdf.String("name"),
            Rect=pikepdf.Array([10, 40, 110, 60]),
            Subtype=pikepdf.Name.Widget,
        )
    )
    pdf.Root.AcroForm = pikepdf.Dictionary(Fields=pikepdf.Array([field_obj]))
    pdf.Root.OCProperties = pikepdf.Dictionary(
        OCGs=pikepdf.Array([]), D=pikepdf.Dictionary()
    )
    buf = io.BytesIO()
    pdf.save(buf)
    return buf.getvalue()


def signed_pdf() -> bytes:
    pdf = pikepdf.open(io.BytesIO(make_pdf(1)))
    sig = pdf.make_indirect(
        pikepdf.Dictionary(
            Type=pikepdf.Name.Sig,
            Filter=pikepdf.Name("/Adobe.PPKLite"),
            ByteRange=pikepdf.Array([0, 100, 200, 100]),
            Contents=pikepdf.String("fakesig"),
        )
    )
    pdf.Root.Perms = pikepdf.Dictionary(DocMDP=sig)
    buf = io.BytesIO()
    pdf.save(buf)
    return buf.getvalue()


def xfa_pdf() -> bytes:
    pdf = pikepdf.open(io.BytesIO(make_pdf(1)))
    pdf.Root.AcroForm = pikepdf.Dictionary(
        Fields=pikepdf.Array([]),
        XFA=pdf.make_stream(b"<xdp>sentinel</xdp>"),
    )
    buf = io.BytesIO()
    pdf.save(buf)
    return buf.getvalue()


def encrypted_pdf(password: str = "open-sesame") -> bytes:
    pdf = pikepdf.open(io.BytesIO(make_pdf(2)))
    buf = io.BytesIO()
    pdf.save(
        buf,
        encryption=pikepdf.Encryption(owner=password, user=password, R=6),
    )
    return buf.getvalue()


class Harness:
    def __init__(self, tmp_path: Path):
        self.artifacts = tmp_path / "artifacts"
        self.base = tmp_path
        self.n = 0

    def add(self, data: bytes) -> str:
        digest = hashlib.sha256(data).hexdigest()
        path = self.artifacts / "sha256" / digest[:2] / digest
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return "sha256:" + digest

    def ctx(self, args, secrets=None, tool="document_transform") -> Ctx:
        self.n += 1
        job = self.base / f"job_test{self.n:05d}"
        staging = job / "staging"
        tmp = job / "tmp"
        staging.mkdir(parents=True)
        tmp.mkdir(parents=True)
        return Ctx(
            args=args,
            staging_dir=staging,
            tmp_dir=tmp,
            artifacts_dir=self.artifacts,
            secrets=secrets or {},
            tool=tool,
        )

    def transform(self, sources, ops, secrets=None, **extra):
        args = {"sources": sources, "ops": ops, **extra}
        ctx = self.ctx(args, secrets)
        result = transform.run(ctx)
        return ctx, result

    def sanitize(self, source, strip, secrets=None, **extra):
        args = {"source": source, "strip": strip, **extra}
        ctx = self.ctx(args, secrets, tool="document_sanitize")
        return ctx, sanitize.run(ctx)


def produced_pdf(ctx: Ctx, result: dict, index: int = 0) -> pikepdf.Pdf:
    rel = result["produced_files"][index]["rel_path"]
    return pikepdf.open(ctx.staging_dir / rel)


def produced_bytes(ctx: Ctx, result: dict, index: int = 0) -> bytes:
    rel = result["produced_files"][index]["rel_path"]
    return (ctx.staging_dir / rel).read_bytes()


@pytest.fixture()
def h(tmp_path) -> Harness:
    return Harness(tmp_path)


def test_registry_discovers_both_light():
    import registry

    ops = registry.discover_ops(ROOT / "worker" / "ops")
    assert ops["document_transform"].slot == "light"
    assert ops["document_sanitize"].slot == "light"


def test_merge_preserves_bookmarks_and_reorder_rotate_crop(h):
    a = pikepdf.open(io.BytesIO(make_pdf(2)))
    with a.open_outline() as outline:
        outline.root.append(pikepdf.OutlineItem("A-ch", 1))
    buf = io.BytesIO()
    a.save(buf)
    src_a, src_b = h.add(buf.getvalue()), h.add(make_pdf(2))
    ctx, result = h.transform(
        [src_a, src_b],
        [
            {"op": "merge", "source_indices": [0, 1]},
            {"op": "reorder", "order": [4, 3, 2, 1]},
            {"op": "rotate", "angle": 90, "pages": "1"},
            {"op": "crop", "rect": [0, 0, 300, 400], "pages": "2"},
        ],
    )
    data = result["data"]
    assert data["page_count_before"] == 4
    assert data["page_count_after"] == 4
    assert data["output_artifact_id"].startswith("sha256:")
    pdf = produced_pdf(ctx, result)
    assert int(pdf.pages[0].rotation) == 90
    box = pdf.pages[1].cropbox
    assert float(box[2]) - float(box[0]) == pytest.approx(300)
    assert float(box[3]) - float(box[1]) == pytest.approx(400)


def test_split_modes(h):
    src = h.add(make_pdf(5))
    ctx, result = h.transform(
        [src], [{"op": "split", "mode": "by_ranges", "ranges": ["1-2", "3-5"]}]
    )
    assert len(result["produced_files"]) == 2
    assert len(produced_pdf(ctx, result, 0).pages) == 2
    assert len(produced_pdf(ctx, result, 1).pages) == 3

    ctx, result = h.transform(
        [src], [{"op": "split", "mode": "every_n_pages", "every_n": 2}]
    )
    assert len(result["produced_files"]) == 3

    pdf = pikepdf.open(io.BytesIO(make_pdf(4)))
    with pdf.open_outline() as outline:
        outline.root.append(pikepdf.OutlineItem("One", 0))
        outline.root.append(pikepdf.OutlineItem("Three", 2))
    buf = io.BytesIO()
    pdf.save(buf)
    src2 = h.add(buf.getvalue())
    ctx, result = h.transform([src2], [{"op": "split", "mode": "by_bookmarks"}])
    assert len(result["produced_files"]) == 2
    assert len(produced_pdf(ctx, result, 1).pages) == 2


def test_resize_nup_booklet(h):
    src = h.add(make_pdf(4))
    ctx, result = h.transform(
        [src], [{"op": "resize", "paper_size": "A4", "scale_mode": "fit"}]
    )
    resized = produced_pdf(ctx, result)
    box = resized.pages[0].mediabox
    assert float(box[2]) == pytest.approx(595.28, abs=1)

    ctx, result = h.transform([src], [{"op": "n_up", "per_sheet": 4}])
    assert result["data"]["page_count_after"] == 1

    ctx, result = h.transform([src], [{"op": "booklet", "paper_size": "Letter"}])
    assert result["data"]["page_count_after"] == 2  # 4 pages, 2 per side


def test_watermark_bates_annotations_attachments(h):
    src = h.add(make_pdf(2))
    att = h.add(b"attachment-bytes")
    ctx, result = h.transform(
        [src],
        [
            {"op": "watermark", "text": "DRAFT", "opacity": 0.3},
            {"op": "bates", "prefix": "B-", "start_number": 7, "digits": 4},
            {
                "op": "annotations",
                "action": "add_note",
                "note": {"page": 1, "rect": [10, 10, 60, 60], "text": "check"},
            },
            {
                "op": "attachments",
                "action": "add",
                "attachment_artifact_id": att,
                "name": "note.txt",
            },
        ],
    )
    pdf = produced_pdf(ctx, result)
    assert list(pdf.attachments.keys()) == ["note.txt"]
    assert len(list(pdf.pages[0].Annots)) == 1
    # Overlay content lives in form XObject streams (compressed in
    # the file), so search every decoded stream.
    streams = b""
    for obj in pdf.objects:
        if isinstance(obj, pikepdf.Stream):
            try:
                streams += obj.read_bytes()
            except Exception:
                pass
    assert b"DRAFT" in streams
    assert b"B-0007" in streams

    ctx, result = h.transform(
        [src],
        [
            {"op": "annotations", "action": "strip"},
            {"op": "attachments", "action": "strip"},
        ],
    )
    pdf = produced_pdf(ctx, result)
    assert list(pdf.attachments.keys()) == []


def test_bookmarks_labels_metadata(h):
    src = h.add(dirty_pdf())
    ctx, result = h.transform(
        [src],
        [
            {
                "op": "bookmarks",
                "action": "set",
                "items": [
                    {"title": "Top", "page": 1, "level": 0},
                    {"title": "Sub", "page": 2, "level": 1},
                ],
            },
            {
                "op": "labels",
                "ranges": [
                    {"start_page": 1, "style": "roman_lower", "prefix": "p-"}
                ],
            },
            {
                "op": "edit_metadata",
                "set": {"title": "New Title", "author": "Ada"},
                "clear": ["subject"],
            },
        ],
    )
    pdf = produced_pdf(ctx, result)
    assert str(pdf.docinfo["/Title"]) == "New Title"
    with pdf.open_metadata() as meta:
        assert meta.get("dc:title") == "New Title"
    assert "/PageLabels" in pdf.Root
    entries = transform._outline_entries(pdf)
    assert entries == [("Top", 0, 0, False), ("Sub", 1, 1, False)]

    ctx, result = h.transform(
        [src],
        [{"op": "edit_metadata", "clear": ["title", "author", "xmp"]}],
    )
    pdf = produced_pdf(ctx, result)
    assert "/Title" not in pdf.docinfo
    assert "/Metadata" not in pdf.Root


def test_encrypt_decrypt_password_fd_only(h):
    src = h.add(make_pdf(1))
    ctx, result = h.transform(
        [src],
        [{"op": "encrypt", "password_ref": "pw1", "algorithm": "aes256"}],
        secrets={"pw1": "s3cret-value"},
    )
    raw = produced_bytes(ctx, result)
    assert b"s3cret-value" not in raw
    assert "s3cret-value" not in str(result["data"])
    with pytest.raises(pikepdf.PasswordError):
        pikepdf.open(io.BytesIO(raw))
    opened = pikepdf.open(io.BytesIO(raw), password="s3cret-value")
    assert opened.is_encrypted
    assert opened.encryption.R == 6

    enc_src = h.add(raw)
    ctx, result = h.transform(
        [enc_src],
        [{"op": "decrypt", "password_ref": "pw1"}],
        secrets={"pw1": "s3cret-value"},
    )
    assert not produced_pdf(ctx, result).is_encrypted

    # Wrong / missing / inline passwords fail closed.
    with pytest.raises(Exception) as exc:
        h.transform(
            [enc_src],
            [{"op": "decrypt", "password_ref": "pw1"}],
            secrets={"pw1": "wrong"},
        )
    assert exc.value.error_code == "password_wrong"
    with pytest.raises(Exception) as exc:
        h.transform([enc_src], [{"op": "rotate", "angle": 90}])
    assert exc.value.error_code == "password_required"
    with pytest.raises(Exception) as exc:
        h.transform(
            [src],
            [{"op": "encrypt", "password_ref": "pw1", "password": "inline"}],
            secrets={"pw1": "x"},
        )
    assert exc.value.error_code == "validation_failed"


def test_optimize_linearize_check_repair_convert(h):
    src = h.add(make_pdf(2))
    ctx, result = h.transform(
        [src],
        [
            {"op": "check_repair", "repair": True, "strict": True},
            {"op": "optimize", "profile": "lossless"},
            {"op": "linearize"},
        ],
    )
    assert produced_pdf(ctx, result).is_linearized

    ctx, result = h.transform(
        [src], [{"op": "convert", "target": "images_png", "dpi": 72}]
    )
    assert len(result["produced_files"]) == 2
    assert produced_bytes(ctx, result).startswith(b"\x89PNG")

    # Unembedded Type1 Helvetica cannot honestly pass PDF/A-2b:
    # conversion fails closed rather than claiming a pass.
    with pytest.raises(Exception) as exc:
        h.transform([src], [{"op": "convert", "target": "pdfa-2b"}])
    assert exc.value.error_code == "validation_failed"
    blank = pikepdf.Pdf.new()
    blank.add_blank_page()
    buf = io.BytesIO()
    blank.save(buf)
    ctx, result = h.transform(
        [h.add(buf.getvalue())], [{"op": "convert", "target": "pdfa-2b"}]
    )
    pdf = produced_pdf(ctx, result)
    with pdf.open_metadata() as meta:
        assert meta.get("pdfaid:part") in ("2", 2, "2b") or meta.get(
            "pdfaid:conformance"
        )


def test_dry_run_produces_nothing(h):
    src = h.add(make_pdf(3))
    ctx, result = h.transform(
        [src],
        [{"op": "split", "mode": "by_pages"}],
        dry_run=True,
    )
    assert result["data"]["dry_run"] is True
    assert result["data"]["page_count_after"] == 3
    assert "produced_files" not in result
    assert "output_artifact_id" not in result["data"]
    assert list(ctx.staging_dir.iterdir()) == []


def test_signed_docmdp_fails_closed(h):
    src = h.add(signed_pdf())
    with pytest.raises(Exception) as exc:
        h.transform([src], [{"op": "rotate", "angle": 90}])
    assert exc.value.error_code == "signed_form_protected"
    with pytest.raises(Exception) as exc:
        h.sanitize(src, ["metadata"])
    assert exc.value.error_code == "signed_form_protected"


def test_validation_failures(h):
    src = h.add(make_pdf(2))
    for ops in (
        [{"op": "crop", "rect": [0, 0, 9999, 10]}],
        [{"op": "reorder", "order": [1, 9]}],
        [{"op": "rotate", "angle": 90}, {"op": "merge"}],
        [{"op": "nope"}],
    ):
        with pytest.raises(Exception) as exc:
            h.transform([src], ops)
        assert exc.value.error_code == "validation_failed"
    with pytest.raises(Exception) as exc:
        h.transform([src, src], [{"op": "rotate", "angle": 90}])
    assert exc.value.error_code == "validation_failed"
    with pytest.raises(Exception) as exc:
        h.transform(["/etc/passwd"], [{"op": "rotate", "angle": 90}])
    assert exc.value.error_code == "path_outside_roots"


def test_sanitize_all_channels(h):
    src = h.add(dirty_pdf())
    channels = [
        "javascript",
        "openaction",
        "metadata",
        "xmp",
        "attachments",
        "embedded_files",
        "annotations",
        "thumbnails",
        "outlines",
        "acroform",
        "hidden_layers",
    ]
    ctx, result = h.sanitize(src, channels)
    data = result["data"]
    assert data["sanitize_note"] == "sanitize_is_not_redaction"
    assert data["removed_counts"]["metadata"] >= 2
    assert data["removed_counts"]["attachments"] >= 1
    assert data["removed_counts"]["annotations"] >= 1
    raw = produced_bytes(ctx, result)
    for sentinel in (
        b"SENTINEL-TITLE",
        b"SENTINEL-XMP",
        b"SENTINEL-ATTACHMENT",
        b"SENTINEL-JS",
        b"SENTINEL-ANNOT",
    ):
        assert sentinel not in raw
    pdf = produced_pdf(ctx, result)
    counts = sanitize._counts(pdf)
    assert all(counts[c] == 0 for c in channels), counts
    # Visible content survives: sanitize is not redaction.
    assert b"Hello page 1" in pdf.pages[0].Contents.read_bytes()


def test_sanitize_warnings_and_dry_run(h):
    src = h.add(dirty_pdf())
    ctx, result = h.sanitize(src, ["metadata"], dry_run=True)
    assert "produced_files" not in result
    assert any(
        "_present_not_stripped:" in w
        for w in result["data"]["remaining_warnings"]
    )


def test_sanitize_xfa_never_silently_stripped(h):
    src = h.add(xfa_pdf())
    with pytest.raises(Exception) as exc:
        h.sanitize(src, ["acroform"])
    assert exc.value.error_code == "xfa_form"
    ctx, result = h.sanitize(src, ["metadata"])
    assert "xfa_present_not_stripped:1" in result["data"]["remaining_warnings"]


def test_sanitize_encrypted_preserves_encryption(h):
    src = h.add(encrypted_pdf())
    with pytest.raises(Exception) as exc:
        h.sanitize(src, ["metadata"])
    assert exc.value.error_code == "password_required"
    ctx, result = h.sanitize(
        src,
        ["metadata"],
        secrets={"pw": "open-sesame"},
        password_ref="pw",
    )
    raw = produced_bytes(ctx, result)
    assert b"open-sesame" not in raw
    opened = pikepdf.open(io.BytesIO(raw), password="open-sesame")
    assert opened.is_encrypted


def test_flatten_annotations_and_encrypted_preserved(h):
    src = h.add(dirty_pdf())
    ctx, result = h.transform(
        [src], [{"op": "annotations", "action": "flatten"}]
    )
    pdf = produced_pdf(ctx, result)
    assert len(list(pdf.pages[0].get("/Annots", []))) == 0

    enc = h.add(encrypted_pdf())
    ctx, result = h.transform(
        [enc],
        [{"op": "rotate", "angle": 90}],
        secrets={"pw": "open-sesame"},
        password_ref="pw",
    )
    raw = produced_bytes(ctx, result)
    # No decrypt op: encryption must not be silently dropped.
    with pytest.raises(pikepdf.PasswordError):
        pikepdf.open(io.BytesIO(raw))
    assert pikepdf.open(io.BytesIO(raw), password="open-sesame").is_encrypted


def test_encrypt_aes128_permissions(h):
    src = h.add(make_pdf(1))
    ctx, result = h.transform(
        [src],
        [
            {
                "op": "encrypt",
                "password_ref": "u",
                "owner_password_ref": "o",
                "algorithm": "aes128",
                "allow_print": False,
                "allow_copy": True,
            }
        ],
        secrets={"u": "user-pw", "o": "owner-pw"},
    )
    raw = produced_bytes(ctx, result)
    opened = pikepdf.open(io.BytesIO(raw), password="user-pw")
    assert opened.encryption.R == 4
    assert opened.allow.extract is True
    assert opened.allow.print_lowres is False


def test_optimize_balanced_recompresses_image(h):
    from PIL import Image

    img = Image.new("RGB", (1200, 900), (200, 30, 30))
    buf = io.BytesIO()
    img.save(buf, format="JPEG", quality=95)
    pdf = pikepdf.Pdf.new()
    page = pdf.add_blank_page(page_size=(612, 792))
    image = pdf.make_stream(buf.getvalue())
    image.Type = pikepdf.Name.XObject
    image.Subtype = pikepdf.Name.Image
    image.Width = 1200
    image.Height = 900
    image.ColorSpace = pikepdf.Name.DeviceRGB
    image.BitsPerComponent = 8
    image.Filter = pikepdf.Name.DCTDecode
    page.Resources = pikepdf.Dictionary(
        XObject=pikepdf.Dictionary(Im1=pdf.make_indirect(image))
    )
    page.Contents = pdf.make_stream(b"q 612 0 0 792 0 0 cm /Im1 Do Q")
    out = io.BytesIO()
    pdf.save(out)
    src = h.add(out.getvalue())
    ctx, result = h.transform(
        [src],
        [{"op": "optimize", "profile": "balanced", "target_dpi": 72, "jpeg_quality": 60}],
    )
    assert "1 images recompressed" in result["data"]["op_report"][0]["note"]
    pdf2 = produced_pdf(ctx, result)
    widths = [
        int(obj.Width)
        for obj in pdf2.objects
        if isinstance(obj, pikepdf.Stream) and str(obj.get("/Subtype", "")) == "/Image"
    ]
    assert widths and max(widths) <= 612


def test_output_data_matches_bundled_schemas(h):
    import jsonschema
    src = h.add(make_pdf(2))
    _, result = h.transform([src], [{"op": "rotate", "angle": 180}])
    schema = __import__("json").loads(
        (ROOT / "schemas/v1/bundled/document_transform.output.schema.json").read_text()
    )
    jsonschema.validate(result["data"], schema)
    _, result = h.sanitize(src, ["metadata", "javascript"])
    schema = __import__("json").loads(
        (ROOT / "schemas/v1/bundled/document_sanitize.output.schema.json").read_text()
    )
    jsonschema.validate(result["data"], schema)


def test_supervisor_e2e_secret_fd_and_produced(tmp_path):
    """Full path: UDS frame -> supervisor -> FD secret pipe -> child
    op -> produced_files validation. Proves job_id derivation from
    the staging layout and password delivery without argv/files."""
    import jsonschema  # noqa: F401
    import socket
    import threading
    import time

    import proto
    import registry
    import supervisor as sup

    for name in ("models", "artifacts", "jobs", "cache", "sock"):
        (tmp_path / name).mkdir()
    lines = []
    for filename in registry.MODEL_CAPABILITIES:
        content = f"fake-{filename}".encode()
        (tmp_path / "models" / filename).write_bytes(content)
        lines.append(f"{hashlib.sha256(content).hexdigest()}  {filename}")
    manifest = tmp_path / "MANIFEST.sha256"
    manifest.write_text(chr(10).join(lines) + chr(10))
    harness = Harness(tmp_path)
    harness.artifacts = tmp_path / "artifacts"
    source = harness.add(make_pdf(1))
    cfg = sup.SupervisorConfig(
        socket_path=tmp_path / "sock" / "doc-worker.sock",
        models_dir=tmp_path / "models",
        manifest_path=manifest,
        artifacts_dir=tmp_path / "artifacts",
        jobs_dir=tmp_path / "jobs",
        cache_dir=tmp_path / "cache",
        schemas_dir=ROOT / "schemas/v1/bundled",
        ops_dir=ROOT / "worker" / "ops",
        heartbeat_sec=0.2,
        require_models=True,
        image_digest="sha256:" + "b" * 64,
        tessdata_dir=tmp_path / "tessdata",
        traineddata_copyright=tmp_path / "copyright",
    )
    server = sup.Supervisor(cfg)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        deadline = time.monotonic() + 5
        while not cfg.socket_path.exists():
            assert time.monotonic() < deadline
            time.sleep(0.02)
        frame = {
            "proto": 1,
            "type": "request",
            "request_id": "req_u25_e2e",
            "job_id": "job_u25e2e123",
            "tool": "document_transform",
            "slot": "light",
            "args": {
                "sources": [source],
                "ops": [{"op": "encrypt", "password_ref": "pw"}],
            },
            "secrets": {"pw": "fd-delivered-secret"},
            "deadline_ms": 30000,
        }
        conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        conn.settimeout(30)
        conn.connect(str(cfg.socket_path))
        stream = conn.makefile("rwb", buffering=0)
        proto.write_frame(stream, frame)
        stream.flush()
        response = None
        while response is None:
            got = proto.read_frame(stream)
            assert got is not None
            if got["type"] == "response":
                response = got
        conn.close()
        assert response["ok"] is True, response
        assert response["data"]["job_id"] == "job_u25e2e123"
        assert "fd-delivered-secret" not in str(response)
        produced = response["produced_files"][0]
        staged = (
            tmp_path / "jobs" / "job_u25e2e123" / "staging" / produced["rel_path"]
        )
        raw = staged.read_bytes()
        assert b"fd-delivered-secret" not in raw
        assert pikepdf.open(
            io.BytesIO(raw), password="fd-delivered-secret"
        ).is_encrypted
    finally:
        server.shutdown()
        thread.join(timeout=5)


# --- U2.5 review-fix regressions (B1-B5 + majors) ---

RESTRICTIVE = dict(
    print_lowres=False, print_highres=False, extract=False,
    modify_annotation=False, modify_assembly=False, modify_form=False,
    modify_other=False,
)


def encrypted_ext(owner, user, r_value=6, pages=2, **allow_kw):
    pdf = pikepdf.open(io.BytesIO(make_pdf(pages)))
    buf = io.BytesIO()
    pdf.save(
        buf,
        encryption=pikepdf.Encryption(
            owner=owner, user=user, R=r_value,
            allow=pikepdf.Permissions(**{**RESTRICTIVE, **allow_kw}),
        ),
    )
    return buf.getvalue()


def assert_preserved(raw, user, owner, r_value):
    opened = pikepdf.open(io.BytesIO(raw), password=user)
    assert opened.is_encrypted
    assert opened.encryption.R == r_value
    assert opened.allow.extract is False
    assert opened.allow.print_lowres is False
    assert opened.allow.print_highres is False
    assert opened.allow.modify_other is False
    # Owner password was not reset to the user/empty password.
    assert pikepdf.open(io.BytesIO(raw), password=owner).is_encrypted
    return opened


def test_b1_empty_user_encryption_preserved_transform(h):
    src = h.add(encrypted_ext("owner-pw", "", r_value=4))
    ctx, result = h.transform([src], [{"op": "rotate", "angle": 90}])
    raw = produced_bytes(ctx, result)
    assert_preserved(raw, "", "owner-pw", 4)
    assert "encryption preserved" in result["data"]["op_report"][0]["note"]


def test_b2_user_only_password_preserves_allow_r_owner(h):
    src = h.add(encrypted_ext("owner-pw", "user-pw", r_value=6))
    ctx, result = h.transform(
        [src], [{"op": "rotate", "angle": 90}],
        secrets={"pw": "user-pw"}, password_ref="pw",
    )
    raw = produced_bytes(ctx, result)
    opened = assert_preserved(raw, "user-pw", "owner-pw", 6)
    assert opened.user_password_matched
    with pytest.raises(pikepdf.PasswordError):
        pikepdf.open(io.BytesIO(raw), password="")


def test_b1_merge_encryption_preserved_any_position(h):
    plain = h.add(make_pdf(1))
    enc = h.add(encrypted_ext("owner-pw", "", r_value=4, pages=1))
    for sources in ([plain, enc], [enc, plain]):
        ctx, result = h.transform(sources, [{"op": "merge"}])
        raw = produced_bytes(ctx, result)
        opened = assert_preserved(raw, "", "owner-pw", 4)
        assert len(opened.pages) == 2
        assert "encryption preserved from source" in (
            result["data"]["op_report"][0]["note"]
        )


def test_b1_merge_differing_encryption_fails_unless_explicit(h):
    a = h.add(encrypted_ext("owner-pw", "", r_value=4, pages=1))
    b = h.add(encrypted_ext("owner-pw", "", r_value=6, pages=1))
    with pytest.raises(Exception) as exc:
        h.transform([a, b], [{"op": "merge"}])
    assert exc.value.error_code == "validation_failed"
    assert exc.value.hint == "add explicit encrypt or decrypt op"
    ctx, result = h.transform(
        [a, b],
        [
            {"op": "merge"},
            {"op": "encrypt", "password_ref": "new"},
        ],
        secrets={"new": "new-pw"},
    )
    raw = produced_bytes(ctx, result)
    assert pikepdf.open(io.BytesIO(raw), password="new-pw").is_encrypted


def test_b1_split_resize_nup_encrypted_preserved(h):
    src = h.add(encrypted_ext("owner-pw", "", r_value=4, pages=4))
    ctx, result = h.transform(
        [src], [{"op": "split", "mode": "every_n_pages", "every_n": 2}]
    )
    assert len(result["produced_files"]) == 2
    for i in range(2):
        assert_preserved(produced_bytes(ctx, result, i), "", "owner-pw", 4)
    ctx, result = h.transform(
        [src], [{"op": "resize", "paper_size": "A4"}]
    )
    assert_preserved(produced_bytes(ctx, result), "", "owner-pw", 4)
    ctx, result = h.transform([src], [{"op": "n_up", "per_sheet": 4}])
    assert_preserved(produced_bytes(ctx, result), "", "owner-pw", 4)
    ctx, result = h.transform(
        [src], [{"op": "reorder", "order": [4, 3, 2, 1]}]
    )
    assert_preserved(produced_bytes(ctx, result), "", "owner-pw", 4)


def test_b2_sanitize_encryption_preserved_empty_and_user_only(h):
    src = h.add(encrypted_ext("owner-pw", "", r_value=4))
    ctx, result = h.sanitize(src, ["metadata"])
    assert_preserved(produced_bytes(ctx, result), "", "owner-pw", 4)
    assert any(
        w.startswith("encryption_preserved")
        for w in result["data"]["remaining_warnings"]
    )
    src = h.add(encrypted_ext("owner-pw", "user-pw", r_value=6))
    ctx, result = h.sanitize(
        src, ["metadata"], secrets={"pw": "user-pw"}, password_ref="pw"
    )
    assert_preserved(produced_bytes(ctx, result), "user-pw", "owner-pw", 6)


def unsigned_sig_pdf(sig_flags=0, with_value=False):
    pdf = pikepdf.open(io.BytesIO(make_pdf(1)))
    field = pdf.make_indirect(
        pikepdf.Dictionary(
            FT=pikepdf.Name.Sig, T=pikepdf.String("sig"),
            Rect=pikepdf.Array([10, 10, 110, 40]),
            Subtype=pikepdf.Name.Widget,
        )
    )
    if with_value:
        field.V = pdf.make_indirect(
            pikepdf.Dictionary(Type=pikepdf.Name.Sig)
        )
    pdf.pages[0].Annots = pikepdf.Array([field])
    pdf.Root.AcroForm = pikepdf.Dictionary(
        Fields=pikepdf.Array([field]), SigFlags=sig_flags
    )
    buf = io.BytesIO()
    pdf.save(buf)
    return buf.getvalue()


def test_major_unsigned_sig_field_allowed(h):
    for data in (unsigned_sig_pdf(), unsigned_sig_pdf(with_value=True)):
        src = h.add(data)
        ctx, result = h.transform([src], [{"op": "rotate", "angle": 90}])
        assert result["data"]["state"] == "completed"
        ctx, result = h.sanitize(src, ["metadata"])
        assert result["data"]["state"] == "completed"
    src = h.add(unsigned_sig_pdf(sig_flags=1))
    with pytest.raises(Exception) as exc:
        h.transform([src], [{"op": "rotate", "angle": 90}])
    assert exc.value.error_code == "signed_form_protected"


def form_pdf():
    pdf = pikepdf.open(io.BytesIO(make_pdf(2)))
    field = pdf.make_indirect(
        pikepdf.Dictionary(
            FT=pikepdf.Name.Tx, T=pikepdf.String("name"),
            Rect=pikepdf.Array([10, 40, 110, 60]),
            Subtype=pikepdf.Name.Widget,
        )
    )
    pdf.pages[0].Annots = pikepdf.Array([field])
    pdf.Root.AcroForm = pikepdf.Dictionary(Fields=pikepdf.Array([field]))
    buf = io.BytesIO()
    pdf.save(buf)
    return buf.getvalue()


def test_b3_xfa_and_acroform_transform_gates(h):
    xfa = h.add(xfa_pdf())
    with pytest.raises(Exception) as exc:
        h.transform([xfa], [{"op": "rotate", "angle": 90}])
    assert exc.value.error_code == "xfa_form"
    with pytest.raises(Exception) as exc:
        h.transform([xfa], [{"op": "split", "mode": "by_pages"}])
    assert exc.value.error_code == "xfa_form"
    # In-place op preserves XFA.
    ctx, result = h.transform(
        [xfa], [{"op": "edit_metadata", "set": {"title": "T"}}]
    )
    assert "/XFA" in produced_pdf(ctx, result).Root.AcroForm

    form = h.add(form_pdf())
    plain = h.add(make_pdf(1))
    for sources, ops in (
        ([form, plain], [{"op": "merge"}]),
        ([form], [{"op": "split", "mode": "by_pages"}]),
        ([form], [{"op": "resize", "paper_size": "A4"}]),
        ([form], [{"op": "n_up", "per_sheet": 2}]),
    ):
        with pytest.raises(Exception) as exc:
            h.transform(sources, ops)
        assert exc.value.error_code == "validation_failed"
    # Reorder is in place: fields survive.
    ctx, result = h.transform([form], [{"op": "reorder", "order": [2, 1]}])
    pdf = produced_pdf(ctx, result)
    assert len(list(pdf.Root.AcroForm.Fields)) == 1
    # Annotations strip preserves widget annotations.
    ctx, result = h.transform(
        [form], [{"op": "annotations", "action": "strip"}]
    )
    pdf = produced_pdf(ctx, result)
    assert len(list(pdf.pages[0].Annots)) == 1
    assert "widget" in result["data"]["op_report"][0]["note"]


def test_major_password_sequencing(h):
    plain = h.add(make_pdf(1))
    enc = h.add(encrypted_ext("pw", "pw", pages=1))
    bad = [
        ([plain], [
            {"op": "encrypt", "password_ref": "a"},
            {"op": "decrypt", "password_ref": "a"},
        ], {"a": "x"}),
        ([enc], [
            {"op": "decrypt", "password_ref": "a"},
            {"op": "decrypt", "password_ref": "a"},
        ], {"a": "pw"}),
        ([plain], [
            {"op": "encrypt", "password_ref": "a"},
            {"op": "encrypt", "password_ref": "a"},
        ], {"a": "x"}),
    ]
    for sources, ops, secrets in bad:
        with pytest.raises(Exception) as exc:
            h.transform(sources, ops, secrets=secrets)
        assert exc.value.error_code == "validation_failed"
    with pytest.raises(Exception) as exc:
        h.transform(
            [enc], [{"op": "decrypt", "password_ref": "a"}],
            secrets={"a": "pw", "b": "pw"}, password_ref="b",
        )
    assert exc.value.error_code == "validation_failed"
    # decrypt -> encrypt with a new password is the valid sequence.
    ctx, result = h.transform(
        [enc],
        [
            {"op": "decrypt", "password_ref": "a"},
            {"op": "encrypt", "password_ref": "b"},
        ],
        secrets={"a": "pw", "b": "new-pw"},
    )
    raw = produced_bytes(ctx, result)
    assert pikepdf.open(io.BytesIO(raw), password="new-pw").is_encrypted
    # Encrypt with both passwords empty grants owner to anyone: refuse.
    with pytest.raises(Exception) as exc:
        h.transform(
            [plain], [{"op": "encrypt", "password_ref": "a"}],
            secrets={"a": ""},
        )
    assert exc.value.error_code == "validation_failed"


def test_major_resource_caps(h, monkeypatch):
    src = h.add(make_pdf(4))
    monkeypatch.setattr(transform, "_MAX_TOTAL_PAGES", 3)
    with pytest.raises(Exception) as exc:
        h.transform([src, src], [{"op": "merge"}])
    assert exc.value.error_code == "resource_limit"
    with pytest.raises(Exception) as exc:
        h.transform(
            [src],
            [{"op": "split", "mode": "by_ranges",
              "ranges": ["1-4", "1-4"]}],
        )
    assert exc.value.error_code == "resource_limit"
    monkeypatch.setattr(transform, "_MAX_TOTAL_PAGES", 10000)
    monkeypatch.setattr(transform, "_MAX_RENDER_PIXELS_TOTAL", 1000)
    with pytest.raises(Exception) as exc:
        h.transform(
            [src], [{"op": "convert", "target": "images_png", "dpi": 72}]
        )
    assert exc.value.error_code == "resource_limit"
    monkeypatch.setattr(transform, "_MAX_RENDER_PIXELS_TOTAL", 200_000_000)
    monkeypatch.setattr(transform, "_MAX_PRODUCED_FILES", 2)
    with pytest.raises(Exception) as exc:
        h.transform([src], [{"op": "split", "mode": "by_pages"}])
    assert exc.value.error_code == "resource_limit"


def active_pdf():
    """Launch/URI/multimedia/collection/search/web-capture channels."""
    pdf = pikepdf.open(io.BytesIO(make_pdf(1)))
    def act(subtype, **kw):
        d = pikepdf.Dictionary(S=pikepdf.Name("/" + subtype))
        for k, v in kw.items():
            d["/" + k] = v
        return pdf.make_indirect(d)
    js = act("JavaScript", JS=pikepdf.String("app.alert(1)"))
    launch = act("Launch", F=pikepdf.String("calc.exe"))
    uri = act("URI", URI=pikepdf.String("https://example.invalid"))
    pdf.Root.OpenAction = js
    pdf.Root.Collection = pikepdf.Dictionary(Type=pikepdf.Name.Collection)
    pdf.Root.SpiderInfo = pikepdf.Dictionary()
    pdf.Root.PieceInfo = pikepdf.Dictionary(
        SearchIndex=pikepdf.Dictionary()
    )
    link = pdf.make_indirect(pikepdf.Dictionary(
        Type=pikepdf.Name.Annot, Subtype=pikepdf.Name.Link,
        Rect=pikepdf.Array([0, 0, 10, 10]), A=uri,
        AA=pikepdf.Dictionary(O=launch),
    ))
    screen = pdf.make_indirect(pikepdf.Dictionary(
        Type=pikepdf.Name.Annot, Subtype=pikepdf.Name.Screen,
        Rect=pikepdf.Array([0, 0, 10, 10]), A=act("Rendition"),
    ))
    file_annot = pdf.make_indirect(pikepdf.Dictionary(
        Type=pikepdf.Name.Annot, Subtype=pikepdf.Name.FileAttachment,
        Rect=pikepdf.Array([0, 0, 10, 10]),
        FS=pdf.make_indirect(pikepdf.Dictionary(
            Type=pikepdf.Name.Filespec, F=pikepdf.String("a.txt"),
            EF=pikepdf.Dictionary(F=pdf.make_stream(b"data")),
        )),
    ))
    field = pdf.make_indirect(pikepdf.Dictionary(
        FT=pikepdf.Name.Tx, T=pikepdf.String("f"),
        Rect=pikepdf.Array([0, 0, 10, 10]), Subtype=pikepdf.Name.Widget,
        AA=pikepdf.Dictionary(K=js),
    ))
    pdf.pages[0].Annots = pikepdf.Array([link, screen, file_annot, field])
    pdf.pages[0].AA = pikepdf.Dictionary(O=launch, C=js)
    pdf.Root.AcroForm = pikepdf.Dictionary(Fields=pikepdf.Array([field]))
    with pdf.open_outline() as outline:
        outline.root.append(pikepdf.OutlineItem("Ch", 0))
    pdf.Root.Outlines.First.A = launch
    pdf.attachments["a.txt"] = b"hello"
    buf = io.BytesIO()
    pdf.save(buf)
    return buf.getvalue()


def test_b4_sanitize_active_channels_and_warnings(h):
    src = h.add(active_pdf())
    # Present but not stripped: counted warnings for every channel.
    ctx, result = h.sanitize(src, ["thumbnails"])
    warnings = result["data"]["remaining_warnings"]
    for prefix in (
        "launch_actions_present_not_stripped:",
        "uri_actions_present_not_stripped:",
        "external_actions_present_not_stripped:",
        "multimedia_present_not_stripped:",
        "collection_present_not_stripped:",
        "search_index_present_not_stripped:",
        "web_capture_present_not_stripped:",
    ):
        assert any(w.startswith(prefix) for w in warnings), warnings

    # javascript strip also removes external/multimedia, disclosed.
    ctx, result = h.sanitize(src, ["javascript"])
    warnings = result["data"]["remaining_warnings"]
    assert any(w.startswith("external_actions_removed:") for w in warnings)
    assert any(w.startswith("launch_actions_removed:") for w in warnings)
    assert any(w.startswith("uri_actions_removed:") for w in warnings)
    assert any(w.startswith("multimedia_removed:") for w in warnings)
    pdf = produced_pdf(ctx, result)
    counts, extra = sanitize._inventory(pdf)
    assert counts["javascript"] == 0
    assert extra["external_actions"] == 0
    assert extra["multimedia"] == 0
    # OpenAction was JavaScript: over-strip disclosed in counts.
    assert result["data"]["removed_counts"].get("openaction", 0) >= 1
    assert any(
        w.startswith("also_removed_openaction:") for w in warnings
    )


def test_b4_sanitize_metadata_attachments_subchannels(h):
    src = h.add(active_pdf())
    ctx, result = h.sanitize(src, ["metadata"])
    warnings = result["data"]["remaining_warnings"]
    assert any(w.startswith("search_index_removed:") for w in warnings)
    assert any(w.startswith("web_capture_removed:") for w in warnings)
    pdf = produced_pdf(ctx, result)
    _, extra = sanitize._inventory(pdf)
    assert extra["search_index"] == 0
    assert extra["web_capture"] == 0

    ctx, result = h.sanitize(src, ["attachments"])
    warnings = result["data"]["remaining_warnings"]
    assert any(w.startswith("collection_removed:") for w in warnings)
    assert any(
        w.startswith("file_attachment_annotation_shells_remain:")
        for w in warnings
    )
    pdf = produced_pdf(ctx, result)
    counts, extra = sanitize._inventory(pdf)
    assert counts["attachments"] == 0
    assert extra["collection"] == 0
    # embedded_files over-strip disclosed (same files, second channel).
    assert result["data"]["removed_counts"].get("embedded_files", 0) > 0


def hidden_layer_pdf(off=True):
    pdf = pikepdf.open(io.BytesIO(make_pdf(1)))
    ocg = pdf.make_indirect(pikepdf.Dictionary(
        Type=pikepdf.Name.OCG, Name=pikepdf.String("secret layer")
    ))
    default = pikepdf.Dictionary(
        BaseState=pikepdf.Name.ON,
        OFF=pikepdf.Array([ocg]) if off else pikepdf.Array([]),
        ON=pikepdf.Array([]) if off else pikepdf.Array([ocg]),
    )
    pdf.Root.OCProperties = pikepdf.Dictionary(
        OCGs=pikepdf.Array([ocg]), D=default
    )
    buf = io.BytesIO()
    pdf.save(buf)
    return buf.getvalue()


def test_b4_hidden_layer_visibility(h):
    src = h.add(hidden_layer_pdf(off=True))
    with pytest.raises(Exception) as exc:
        h.sanitize(src, ["hidden_layers"])
    assert exc.value.error_code == "validation_failed"
    assert "hidden" in exc.value.message
    ctx, result = h.sanitize(src, ["metadata"])
    assert any(
        w.startswith("hidden_off_layers_present_not_stripped:")
        for w in result["data"]["remaining_warnings"]
    )
    # Visible layers may be stripped, with the operators warning.
    src = h.add(hidden_layer_pdf(off=False))
    ctx, result = h.sanitize(src, ["hidden_layers"])
    assert result["data"]["removed_counts"]["hidden_layers"] >= 1
    assert any(
        "optional-content operators" in w
        for w in result["data"]["remaining_warnings"]
    )


def test_b4_xfa_javascript_warning_specific(h):
    src = h.add(xfa_pdf())
    ctx, result = h.sanitize(src, ["javascript"])
    assert any(
        w.startswith("xfa_javascript_may_remain:")
        for w in result["data"]["remaining_warnings"]
    )


def test_b4_overstrip_and_form_annotation_warnings(h):
    src = h.add(active_pdf())
    # Outlines carry a Launch action: stripping outlines also
    # removes external actions, disclosed in removed counts.
    ctx, result = h.sanitize(src, ["outlines"])
    assert result["data"]["removed_counts"]["outlines"] >= 1
    # Annotations strip leaves AcroForm fields without widgets.
    ctx, result = h.sanitize(src, ["annotations"])
    assert any(
        w.startswith("acroform_fields_remain_without_widget_annotations:")
        for w in result["data"]["remaining_warnings"]
    )
    # AcroForm strip leaves widget annotations behind.
    ctx, result = h.sanitize(src, ["acroform"])
    assert any(
        w.startswith("widget_annotations_remain_without_acroform:")
        for w in result["data"]["remaining_warnings"]
    )


def test_b4_sanitize_residue_counts_all_locations(h):
    # JavaScript buried in field AA + page AA + outline action +
    # annot AA must be counted before and zero after.
    src = h.add(active_pdf())
    pdf = pikepdf.open(io.BytesIO(active_pdf()))
    counts, extra = sanitize._inventory(pdf)
    assert counts["javascript"] >= 1
    assert extra["additional_actions"] >= 3
    assert counts["annotations"] == 4
    assert counts["acroform"] == 1
    assert counts["outlines"] == 1
    ctx, result = h.sanitize(
        src,
        ["javascript", "openaction", "metadata", "attachments",
         "embedded_files", "annotations", "outlines", "acroform"],
    )
    pdf = produced_pdf(ctx, result)
    counts, extra = sanitize._inventory(pdf)
    for channel in (
        "javascript", "openaction", "metadata", "attachments",
        "embedded_files", "annotations", "outlines", "acroform",
    ):
        assert counts[channel] == 0, (channel, counts)
    assert extra["external_actions"] == 0


def test_final_encrypt_owner_password_nonempty_always(h):
    plain = h.add(make_pdf(1))
    # A supplied-but-empty owner password must not slip through just
    # because the user password is non-empty: an empty owner grants
    # owner access (full permissions) to anyone who opens the file.
    with pytest.raises(Exception) as exc:
        h.transform(
            [plain],
            [{
                "op": "encrypt",
                "password_ref": "u",
                "owner_password_ref": "o",
            }],
            secrets={"u": "user-pw", "o": ""},
        )
    assert exc.value.error_code == "validation_failed"
    assert "owner" in exc.value.message
    # Empty user password with no owner ref defaults owner=user="":
    # also refused.
    with pytest.raises(Exception) as exc:
        h.transform(
            [plain], [{"op": "encrypt", "password_ref": "u"}],
            secrets={"u": ""},
        )
    assert exc.value.error_code == "validation_failed"
    # Permissions-only encryption stays allowed: empty user password
    # with a non-empty owner password.
    ctx, result = h.transform(
        [plain],
        [{
            "op": "encrypt",
            "password_ref": "u",
            "owner_password_ref": "o",
        }],
        secrets={"u": "", "o": "owner-pw"},
    )
    raw = produced_bytes(ctx, result)
    opened = pikepdf.open(io.BytesIO(raw), password="")
    assert opened.is_encrypted
    assert opened.allow.extract is False
    assert pikepdf.open(
        io.BytesIO(raw), password="owner-pw"
    ).is_encrypted


def as_hidden_layer_pdf(view_state="OFF", with_as=True):
    """Layer ON in the default config, hidden only via usage AS."""
    pdf = pikepdf.open(io.BytesIO(make_pdf(1)))
    ocg = pdf.make_indirect(pikepdf.Dictionary(
        Type=pikepdf.Name.OCG,
        Name=pikepdf.String("usage layer"),
        Usage=pikepdf.Dictionary(
            View=pikepdf.Dictionary(
                ViewState=pikepdf.Name("/" + view_state)
            )
        ),
    ))
    default = pikepdf.Dictionary(
        BaseState=pikepdf.Name.ON,
        ON=pikepdf.Array([ocg]),
        OFF=pikepdf.Array([]),
    )
    if with_as:
        default.AS = pikepdf.Array([
            pikepdf.Dictionary(
                Event=pikepdf.Name.View,
                Category=pikepdf.Array([pikepdf.Name.View]),
                OCGs=pikepdf.Array([ocg]),
            )
        ])
    pdf.Root.OCProperties = pikepdf.Dictionary(
        OCGs=pikepdf.Array([ocg]), D=default
    )
    buf = io.BytesIO()
    pdf.save(buf)
    return buf.getvalue()


def test_final_hidden_layer_as_viewstate_off_refused(h):
    # AS/ViewState OFF hides the layer even though D says ON:
    # stripping the definitions would make it visible, so refuse.
    for data in (
        as_hidden_layer_pdf("OFF", with_as=True),
        as_hidden_layer_pdf("OFF", with_as=False),
    ):
        src = h.add(data)
        with pytest.raises(Exception) as exc:
            h.sanitize(src, ["hidden_layers"])
        assert exc.value.error_code == "validation_failed"
        assert "hidden" in exc.value.message
        ctx, result = h.sanitize(src, ["metadata"])
        assert any(
            w.startswith("hidden_off_layers_present_not_stripped:")
            for w in result["data"]["remaining_warnings"]
        )
    # ViewState ON via AS is a visible layer: strip is allowed.
    src = h.add(as_hidden_layer_pdf("ON", with_as=True))
    ctx, result = h.sanitize(src, ["hidden_layers"])
    assert result["data"]["removed_counts"]["hidden_layers"] >= 1
    # A membership dict requiring OFF layers hides content on a
    # visible layer; stripping /OC would expose it, so refuse.
    pdf = pikepdf.open(io.BytesIO(hidden_layer_pdf(off=False)))
    ocg = list(pdf.Root.OCProperties.OCGs)[0]
    annot = pdf.make_indirect(pikepdf.Dictionary(
        Type=pikepdf.Name.Annot,
        Subtype=pikepdf.Name.Text,
        Rect=pikepdf.Array([10, 10, 30, 30]),
        Contents=pikepdf.String("hidden note"),
        OC=pdf.make_indirect(pikepdf.Dictionary(
            Type=pikepdf.Name.OCMD,
            OCGs=pikepdf.Array([ocg]),
            P=pikepdf.Name.AllOff,
        )),
    ))
    pdf.pages[0].Annots = pikepdf.Array([annot])
    buf = io.BytesIO()
    pdf.save(buf)
    src = h.add(buf.getvalue())
    with pytest.raises(Exception) as exc:
        h.sanitize(src, ["hidden_layers"])
    assert exc.value.error_code == "validation_failed"
    assert "hidden" in exc.value.message


def test_final_embedded_files_shell_stripped_in_channel(h):
    # embedded_files counts FileAttachment annotation shells, so the
    # channel itself must remove the shell; requesting it alone must
    # not die on residue (attachments alone still leaves the shell
    # with a warning -- see test_b4_sanitize_metadata_attachments_*).
    src = h.add(active_pdf())
    ctx, result = h.sanitize(src, ["embedded_files"])
    pdf = produced_pdf(ctx, result)
    counts, extra = sanitize._inventory(pdf)
    assert counts["embedded_files"] == 0
    assert extra["file_attachment_annotations"] == 0
    # Only the shell annotation went; the other annotations remain
    # and the over-strip is disclosed.
    assert counts["annotations"] == 3
    assert result["data"]["removed_counts"].get("annotations", 0) >= 1
    assert any(
        w.startswith("also_removed_annotations:")
        for w in result["data"]["remaining_warnings"]
    )
    assert not any(
        w.startswith("file_attachment_annotation_shells_remain:")
        for w in result["data"]["remaining_warnings"]
    )


def object_metadata_pdf():
    """Root XMP plus page/image/annotation object-level XMP."""
    pdf = pikepdf.open(io.BytesIO(make_pdf(1)))
    pdf.docinfo["/Title"] = "SENTINEL-TITLE"
    with pdf.open_metadata(set_pikepdf_as_editor=False) as meta:
        meta["dc:title"] = "SENTINEL-ROOT-XMP"

    def xmp_stream(text):
        stream = pdf.make_stream(
            f"<x:xmpmeta>{text}</x:xmpmeta>".encode()
        )
        stream.Type = pikepdf.Name.Metadata
        stream.Subtype = pikepdf.Name.XML
        return stream

    pdf.pages[0].Metadata = xmp_stream("SENTINEL-PAGE-XMP")
    image = pdf.make_stream(b"\xff\xd8\xff\xd9")
    image.Type = pikepdf.Name.XObject
    image.Subtype = pikepdf.Name.Image
    image.Width = 1
    image.Height = 1
    image.ColorSpace = pikepdf.Name.DeviceRGB
    image.BitsPerComponent = 8
    image.Metadata = xmp_stream("SENTINEL-IMAGE-XMP")
    pdf.pages[0].Resources.XObject = pikepdf.Dictionary(
        Im1=pdf.make_indirect(image)
    )
    annot = pdf.make_indirect(pikepdf.Dictionary(
        Type=pikepdf.Name.Annot,
        Subtype=pikepdf.Name.Text,
        Rect=pikepdf.Array([10, 10, 30, 30]),
        Contents=pikepdf.String("note"),
        Metadata=xmp_stream("SENTINEL-ANNOT-XMP"),
    ))
    pdf.pages[0].Annots = pikepdf.Array([annot])
    buf = io.BytesIO()
    pdf.save(buf)
    return buf.getvalue()


def test_final_metadata_object_xmp_stripped_in_channel(h):
    src = h.add(object_metadata_pdf())
    # metadata counts object-level XMP, so the channel itself must
    # strip it (not just page /Metadata); root XMP is the separate
    # xmp channel and stays, disclosed as present-not-stripped.
    ctx, result = h.sanitize(src, ["metadata"])
    pdf = produced_pdf(ctx, result)
    counts, _ = sanitize._inventory(pdf)
    assert counts["metadata"] == 0
    assert "/Metadata" in pdf.Root
    assert counts["xmp"] == 1
    assert any(
        w.startswith("xmp_present_not_stripped:")
        for w in result["data"]["remaining_warnings"]
    )
    # xmp strip removes root and object-level XMP alike.
    ctx, result = h.sanitize(src, ["xmp"])
    pdf = produced_pdf(ctx, result)
    counts, _ = sanitize._inventory(pdf)
    assert counts["xmp"] == 0
    assert counts["metadata"] == 1  # docinfo title only


def test_final_merge_form_gate_only_used_sources(h):
    form = h.add(form_pdf())
    xfa = h.add(xfa_pdf())
    plain1 = h.add(make_pdf(1))
    plain2 = h.add(make_pdf(2))
    # A form/XFA source that merge does not use must not block it.
    for sources in ([form, plain1, plain2], [xfa, plain1, plain2]):
        ctx, result = h.transform(
            sources,
            [{"op": "merge", "source_indices": [1, 2]}],
        )
        assert result["data"]["page_count_after"] == 3
    # Using the form/XFA source still fails closed.
    with pytest.raises(Exception) as exc:
        h.transform(
            [form, plain1],
            [{"op": "merge", "source_indices": [0, 1]}],
        )
    assert exc.value.error_code == "validation_failed"
    with pytest.raises(Exception) as exc:
        h.transform(
            [xfa, plain1],
            [{"op": "merge", "source_indices": [1, 0]}],
        )
    assert exc.value.error_code == "xfa_form"
    # Invalid indices still fail as validation, not a gate crash,
    # even when an unused form source is present.
    with pytest.raises(Exception) as exc:
        h.transform(
            [form, plain1, plain2],
            [{"op": "merge", "source_indices": [1, 99]}],
        )
    assert exc.value.error_code == "validation_failed"


def _oc_pdf(usage=None, typed=True, base_state="ON", on=True,
            second=False):
    """One (or two) listed layer(s), ON unless told otherwise."""
    pdf = pikepdf.open(io.BytesIO(make_pdf(1)))

    def make_ocg(name):
        entries = {"Name": pikepdf.String(name)}
        if typed:
            entries["Type"] = pikepdf.Name.OCG
        if usage is not None:
            entries["Usage"] = usage
        return pdf.make_indirect(pikepdf.Dictionary(**entries))

    ocg = make_ocg("layer")
    ocg2 = make_ocg("layer2") if second else None
    layers = [ocg] + ([ocg2] if second else [])
    pdf.Root.OCProperties = pikepdf.Dictionary(
        OCGs=pikepdf.Array(layers),
        D=pikepdf.Dictionary(
            BaseState=pikepdf.Name("/" + base_state),
            ON=pikepdf.Array(layers if on else []),
            OFF=pikepdf.Array([]),
        ),
    )
    return pdf, ocg, ocg2


def _oc_bytes(pdf):
    buf = io.BytesIO()
    pdf.save(buf)
    return buf.getvalue()


def _annot_oc_bytes(pdf, oc):
    annot = pdf.make_indirect(pikepdf.Dictionary(
        Type=pikepdf.Name.Annot,
        Subtype=pikepdf.Name.Text,
        Rect=pikepdf.Array([10, 10, 30, 30]),
        Contents=pikepdf.String("note"),
        OC=oc,
    ))
    pdf.pages[0].Annots = pikepdf.Array([annot])
    return _oc_bytes(pdf)


def _ocmd(pdf, ve=None, ocgs=None, policy=None, typed=True):
    entries = {}
    if typed:
        entries["Type"] = pikepdf.Name.OCMD
    if ve is not None:
        entries["VE"] = ve
    if ocgs is not None:
        entries["OCGs"] = ocgs
    if policy is not None:
        entries["P"] = pikepdf.Name("/" + policy)
    return pdf.make_indirect(pikepdf.Dictionary(**entries))


def _assert_hidden_refused(h, data):
    src = h.add(data)
    with pytest.raises(Exception) as exc:
        h.sanitize(src, ["hidden_layers"])
    assert exc.value.error_code == "validation_failed"
    assert "hidden" in exc.value.message
    ctx, result = h.sanitize(src, ["metadata"])
    assert any(
        w.startswith("hidden_off_layers_present_not_stripped:")
        for w in result["data"]["remaining_warnings"]
    )


def _assert_hidden_stripped(h, data):
    src = h.add(data)
    ctx, result = h.sanitize(src, ["hidden_layers"])
    assert result["data"]["removed_counts"]["hidden_layers"] >= 1
    pdf = produced_pdf(ctx, result)
    counts, extra = sanitize._inventory(pdf)
    assert counts["hidden_layers"] == 0
    assert extra["hidden_off_layers"] == 0
    return ctx, result, pdf


def test_ve_hidden_layer_recursive_evaluation(h):
    # A /VE expression that evaluates not-visible over visible
    # layers hides its content; stripping /OC would expose it.
    refused = [
        lambda a, b: pikepdf.Array([pikepdf.Name.Not, a]),
        lambda a, b: pikepdf.Array([
            pikepdf.Name.And, a,
            pikepdf.Array([pikepdf.Name.Not, b]),
        ]),
        lambda a, b: pikepdf.Array([
            pikepdf.Name.Or,
            pikepdf.Array([pikepdf.Name.Not, a]),
            pikepdf.Array([pikepdf.Name.Not, b]),
        ]),
        lambda a, b: pikepdf.Array([
            pikepdf.Name.Not,
            pikepdf.Array([pikepdf.Name.Or, a, b]),
        ]),
    ]
    for make_ve in refused:
        pdf, ocg, ocg2 = _oc_pdf(second=True)
        ocmd = _ocmd(pdf, ve=make_ve(ocg, ocg2))
        _assert_hidden_refused(h, _annot_oc_bytes(pdf, ocmd))
    # Typeless membership dict carrying only /VE, in /Properties.
    pdf, ocg, _ = _oc_pdf()
    ocmd = _ocmd(
        pdf, ve=pikepdf.Array([pikepdf.Name.Not, ocg]), typed=False
    )
    pdf.pages[0].Resources.Properties = pikepdf.Dictionary(oc1=ocmd)
    _assert_hidden_refused(h, _oc_bytes(pdf))
    # Expressions that evaluate visible may be stripped.
    allowed = [
        lambda a, b: pikepdf.Array([pikepdf.Name.And, a, b]),
        lambda a, b: pikepdf.Array([
            pikepdf.Name.Or, a,
            pikepdf.Array([pikepdf.Name.Not, b]),
        ]),
        lambda a, b: pikepdf.Array([
            pikepdf.Name.Not,
            pikepdf.Array([
                pikepdf.Name.And, a,
                pikepdf.Array([pikepdf.Name.Not, b]),
            ]),
        ]),
    ]
    for make_ve in allowed:
        pdf, ocg, ocg2 = _oc_pdf(second=True)
        ocmd = _ocmd(pdf, ve=make_ve(ocg, ocg2))
        ctx, result, out = _assert_hidden_stripped(
            h, _annot_oc_bytes(pdf, ocmd)
        )
        annot = list(out.pages[0].Annots)[0]
        assert "/OC" not in annot


def test_ve_and_policy_unevaluable_fails_closed(h):
    def unknown_ocg(pdf):
        return pdf.make_indirect(pikepdf.Dictionary(
            Type=pikepdf.Name.OCG, Name=pikepdf.String("unlisted")
        ))

    # Unknown-state operand: unevaluable even under /Or with a
    # visible layer (no dominance shortcut), and under /P.
    for make_ocmd in (
        lambda pdf, ocg: _ocmd(pdf, ve=pikepdf.Array([
            pikepdf.Name.And, ocg, unknown_ocg(pdf),
        ])),
        lambda pdf, ocg: _ocmd(pdf, ve=pikepdf.Array([
            pikepdf.Name.Or, ocg, unknown_ocg(pdf),
        ])),
        lambda pdf, ocg: _ocmd(
            pdf, ocgs=pikepdf.Array([unknown_ocg(pdf)]),
            policy="AnyOn",
        ),
        # Malformed operator, arity, and operand shapes.
        lambda pdf, ocg: _ocmd(pdf, ve=pikepdf.Array([
            pikepdf.Name("/Xor"), ocg,
        ])),
        lambda pdf, ocg: _ocmd(pdf, ve=pikepdf.Array([
            pikepdf.Name("/and"), ocg,
        ])),
        lambda pdf, ocg: _ocmd(pdf, ve=pikepdf.Array([])),
        lambda pdf, ocg: _ocmd(
            pdf, ve=pikepdf.Array([pikepdf.Name.And])
        ),
        lambda pdf, ocg: _ocmd(pdf, ve=pikepdf.Array([
            pikepdf.Name.Not, ocg, ocg,
        ])),
        lambda pdf, ocg: _ocmd(pdf, ve=pikepdf.Array([
            pikepdf.Name.And, pikepdf.Name.oc1,
        ])),
        lambda pdf, ocg: _ocmd(pdf, ve=pikepdf.Array([
            pikepdf.Name.And,
            _ocmd(pdf, ve=pikepdf.Array([pikepdf.Name.And, ocg])),
        ])),
        lambda pdf, ocg: _ocmd(pdf, ve=pikepdf.Name.And),
        # Membership dict with neither /VE nor /OCGs, empty
        # layer list, unknown policy, policy without layers.
        lambda pdf, ocg: _ocmd(pdf),
        lambda pdf, ocg: _ocmd(
            pdf, ocgs=pikepdf.Array([]), policy="AnyOn"
        ),
        lambda pdf, ocg: _ocmd(
            pdf, ocgs=pikepdf.Array([ocg]), policy="Bogus"
        ),
        lambda pdf, ocg: _ocmd(pdf, policy="AllOff"),
        # /VE visible but /P hides (and vice versa): both are
        # evaluated, either one hiding refuses.
        lambda pdf, ocg: _ocmd(
            pdf,
            ve=pikepdf.Array([pikepdf.Name.And, ocg]),
            ocgs=pikepdf.Array([ocg]), policy="AllOff",
        ),
        lambda pdf, ocg: _ocmd(
            pdf,
            ve=pikepdf.Array([pikepdf.Name.Not, ocg]),
            ocgs=pikepdf.Array([ocg]), policy="AnyOn",
        ),
    ):
        pdf, ocg, _ = _oc_pdf()
        _assert_hidden_refused(
            h, _annot_oc_bytes(pdf, make_ocmd(pdf, ocg))
        )
    # Cyclic /VE array and over-deep nesting are unevaluable.
    pdf, ocg, _ = _oc_pdf()
    ve = pdf.make_indirect(pikepdf.Array([pikepdf.Name.And]))
    ve.append(ve)
    _assert_hidden_refused(
        h, _annot_oc_bytes(pdf, _ocmd(pdf, ve=ve))
    )
    pdf, ocg, _ = _oc_pdf()
    expr = ocg
    for _ in range(40):
        expr = pikepdf.Array([pikepdf.Name.Not, expr])
    _assert_hidden_refused(
        h, _annot_oc_bytes(pdf, _ocmd(pdf, ve=expr))
    )
    # /BaseState /Unchanged with no /ON entry: state unknown.
    pdf, ocg, _ = _oc_pdf(base_state="Unchanged", on=False)
    ocmd = _ocmd(pdf, ve=pikepdf.Array([pikepdf.Name.And, ocg]))
    _assert_hidden_refused(h, _annot_oc_bytes(pdf, ocmd))
    # The same layer explicitly /ON is known visible.
    pdf, ocg, _ = _oc_pdf(base_state="Unchanged", on=True)
    ocmd = _ocmd(pdf, ve=pikepdf.Array([pikepdf.Name.And, ocg]))
    _assert_hidden_stripped(h, _annot_oc_bytes(pdf, ocmd))
    # Malformed /AS application referencing a visible layer.
    pdf, ocg, _ = _oc_pdf()
    pdf.Root.OCProperties.D.AS = pikepdf.Array([
        pikepdf.Dictionary(
            Event=pikepdf.Name("/Bogus"),
            Category=pikepdf.Array([pikepdf.Name.View]),
            OCGs=pikepdf.Array([ocg]),
        )
    ])
    _assert_hidden_refused(h, _oc_bytes(pdf))


def test_typeless_ocmd_ocg_structural_detection(h):
    # Typeless OCMD, policy form, via /OC.
    pdf, ocg, _ = _oc_pdf()
    ocmd = _ocmd(
        pdf, ocgs=pikepdf.Array([ocg]), policy="AllOff",
        typed=False,
    )
    _assert_hidden_refused(h, _annot_oc_bytes(pdf, ocmd))
    # Single-dict /OCGs form.
    pdf, ocg, _ = _oc_pdf()
    ocmd = _ocmd(pdf, ocgs=ocg, policy="AnyOff", typed=False)
    _assert_hidden_refused(h, _annot_oc_bytes(pdf, ocmd))
    # Typeless OCMD with only /OCGs (default /AnyOn) over a
    # visible layer strips cleanly.
    pdf, ocg, _ = _oc_pdf()
    ocmd = _ocmd(pdf, ocgs=pikepdf.Array([ocg]), typed=False)
    ctx, result, out = _assert_hidden_stripped(
        h, _annot_oc_bytes(pdf, ocmd)
    )
    assert "/OC" not in list(out.pages[0].Annots)[0]
    # Direct (non-indirect) typeless OCMD: counted once, not
    # once per access path.
    pdf, ocg, _ = _oc_pdf()
    direct = pikepdf.Dictionary(
        VE=pikepdf.Array([pikepdf.Name.And, ocg])
    )
    src = h.add(_annot_oc_bytes(pdf, direct))
    ctx, result = h.sanitize(src, ["hidden_layers"])
    assert result["data"]["removed_counts"]["hidden_layers"] == 2
    pdf, ocg, _ = _oc_pdf()
    direct = pikepdf.Dictionary(
        VE=pikepdf.Array([pikepdf.Name.Not, ocg])
    )
    _assert_hidden_refused(h, _annot_oc_bytes(pdf, direct))
    # Typeless OCG hidden by usage, referenced only from /OC
    # with no /OCProperties at all.
    pdf = pikepdf.open(io.BytesIO(make_pdf(1)))
    ocg = pdf.make_indirect(pikepdf.Dictionary(
        Name=pikepdf.String("secret"),
        Usage=pikepdf.Dictionary(
            View=pikepdf.Dictionary(ViewState=pikepdf.Name.OFF)
        ),
    ))
    _assert_hidden_refused(h, _annot_oc_bytes(pdf, ocg))
    # Typeless visible OCG and OCMD in /Properties strip out;
    # a marked-content property list stays.
    pdf, ocg, _ = _oc_pdf(typed=False)
    ocmd = _ocmd(
        pdf, ve=pikepdf.Array([pikepdf.Name.And, ocg]),
        typed=False,
    )
    pdf.pages[0].Resources.Properties = pikepdf.Dictionary(
        oc1=ocg, oc2=ocmd, span=pikepdf.Dictionary(MCID=0)
    )
    ctx, result, out = _assert_hidden_stripped(h, _oc_bytes(pdf))
    props = out.pages[0].Resources.Properties
    assert list(props.keys()) == ["/span"]
    # Typeless OCMD in a form XObject's /Properties likewise.
    pdf, ocg, _ = _oc_pdf()
    ocmd = _ocmd(
        pdf, ve=pikepdf.Array([pikepdf.Name.And, ocg]),
        typed=False,
    )
    form = pdf.make_stream(b"BT ET")
    form.Type = pikepdf.Name.XObject
    form.Subtype = pikepdf.Name.Form
    form.BBox = pikepdf.Array([0, 0, 100, 100])
    form.Resources = pikepdf.Dictionary(
        Properties=pikepdf.Dictionary(oc1=ocmd)
    )
    pdf.pages[0].Resources.XObject = pikepdf.Dictionary(Fm1=form)
    # Reference the form so unreferenced-resource removal
    # keeps it; only its OC property entry should go.
    pdf.pages[0].Contents = pdf.make_stream(b"q /Fm1 Do Q")
    ctx, result, out = _assert_hidden_stripped(h, _oc_bytes(pdf))
    form_props = out.pages[0].Resources.XObject.Fm1.Resources
    assert list(form_props.Properties.keys()) == []
    # Extra keys do not evade membership detection, including
    # keys that mimic an /AS entry, in /OC or /Properties
    # context.
    pdf, ocg, _ = _oc_pdf()
    unknown = pdf.make_indirect(pikepdf.Dictionary(
        Name=pikepdf.String("unlisted")
    ))
    ocmd = pdf.make_indirect(pikepdf.Dictionary(
        OCGs=pikepdf.Array([unknown]), Extra=pikepdf.Name.X
    ))
    _assert_hidden_refused(h, _annot_oc_bytes(pdf, ocmd))
    pdf, ocg, _ = _oc_pdf()
    ocmd = pdf.make_indirect(pikepdf.Dictionary(
        OCGs=pikepdf.Array([ocg]),
        P=pikepdf.Name.AllOff,
        Event=pikepdf.Name.View,
        Category=pikepdf.Array([pikepdf.Name.View]),
    ))
    _assert_hidden_refused(h, _annot_oc_bytes(pdf, ocmd))
    pdf, ocg, _ = _oc_pdf()
    unknown = pdf.make_indirect(pikepdf.Dictionary(
        Name=pikepdf.String("unlisted")
    ))
    pdf.pages[0].Resources.Properties = pikepdf.Dictionary(
        oc1=pikepdf.Dictionary(
            OCGs=pikepdf.Array([unknown]),
            Event=pikepdf.Name.View,
            Category=pikepdf.Array([pikepdf.Name.View]),
        )
    )
    _assert_hidden_refused(h, _oc_bytes(pdf))
    # An image XObject's /Name + rendering /Intent is not a
    # layer, and a /MCID property list is not optional content.
    pdf = pikepdf.open(io.BytesIO(make_pdf(1)))
    image = pdf.make_stream(b"\xff\xd8\xff\xd9")
    image.Type = pikepdf.Name.XObject
    image.Subtype = pikepdf.Name.Image
    image.Name = pikepdf.Name.Im1
    image.Intent = pikepdf.Name("/RelativeColorimetric")
    image.Width = 1
    image.Height = 1
    image.ColorSpace = pikepdf.Name.DeviceRGB
    image.BitsPerComponent = 8
    pdf.pages[0].Resources.XObject = pikepdf.Dictionary(
        Im1=pdf.make_indirect(image)
    )
    pdf.pages[0].Resources.Properties = pikepdf.Dictionary(
        span=pikepdf.Dictionary(MCID=0)
    )
    counts, extra = sanitize._inventory(
        pikepdf.open(io.BytesIO(_oc_bytes(pdf)))
    )
    assert counts["hidden_layers"] == 0
    assert extra["hidden_off_layers"] == 0


def test_print_export_state_off_refused(h):
    def usage(**sections):
        return pikepdf.Dictionary(**sections)

    def state(section, key, value):
        return {section: pikepdf.Dictionary(
            **{key: pikepdf.Name("/" + value)}
        )}

    # Factories, not dicts: a usage dict used in one PDF cannot
    # be reused in another (foreign object).
    refused_usages = [
        lambda: usage(**state("Print", "PrintState", "OFF")),
        lambda: usage(**state("Export", "ExportState", "OFF")),
        lambda: usage(
            **state("View", "ViewState", "ON"),
            **state("Print", "PrintState", "OFF"),
        ),
        lambda: usage(
            **state("Print", "PrintState", "ON"),
            **state("Export", "ExportState", "OFF"),
        ),
        # Present but not /ON is malformed: fail closed.
        lambda: usage(**state("Print", "PrintState", "Bogus")),
        lambda: usage(Print=pikepdf.Name.OFF),
    ]
    for make_usage in refused_usages:
        for typed in (True, False):
            pdf, ocg, _ = _oc_pdf(usage=make_usage(), typed=typed)
            _assert_hidden_refused(h, _oc_bytes(pdf))
    # Print-hidden layer referenced only from /Properties,
    # with no /OCProperties.
    pdf = pikepdf.open(io.BytesIO(make_pdf(1)))
    ocg = pdf.make_indirect(pikepdf.Dictionary(
        Name=pikepdf.String("screen only"),
        Usage=usage(**state("Print", "PrintState", "OFF")),
    ))
    pdf.pages[0].Resources.Properties = pikepdf.Dictionary(oc1=ocg)
    _assert_hidden_refused(h, _oc_bytes(pdf))
    # /AS on Print/Export events with a non-state category
    # that can hide the layer on that event.
    for event, category, usage_dict in (
        ("Print", "Zoom", usage(Zoom=pikepdf.Dictionary(min=1))),
        ("Export", "Language", usage(
            Language=pikepdf.Dictionary(
                Lang=pikepdf.String("en"), Preferred=True
            )
        )),
    ):
        pdf, ocg, _ = _oc_pdf(usage=usage_dict)
        pdf.Root.OCProperties.D.AS = pikepdf.Array([
            pikepdf.Dictionary(
                Event=pikepdf.Name("/" + event),
                Category=pikepdf.Array(
                    [pikepdf.Name("/" + category)]
                ),
                OCGs=pikepdf.Array([ocg]),
            )
        ])
        _assert_hidden_refused(h, _oc_bytes(pdf))
    # All states ON strips, including under matching /AS
    # Print/Export applications.
    def all_on():
        return usage(
            **state("View", "ViewState", "ON"),
            **state("Print", "PrintState", "ON"),
            **state("Export", "ExportState", "ON"),
        )

    pdf, ocg, _ = _oc_pdf(usage=all_on())
    _assert_hidden_stripped(h, _oc_bytes(pdf))
    pdf, ocg, _ = _oc_pdf(usage=all_on())
    pdf.Root.OCProperties.D.AS = pikepdf.Array([
        pikepdf.Dictionary(
            Event=pikepdf.Name.Print,
            Category=pikepdf.Array([pikepdf.Name.Print]),
            OCGs=pikepdf.Array([ocg]),
        ),
        pikepdf.Dictionary(
            Event=pikepdf.Name.Export,
            Category=pikepdf.Array([pikepdf.Name.Export]),
            OCGs=pikepdf.Array([ocg]),
        ),
    ])
    _assert_hidden_stripped(h, _oc_bytes(pdf))


def test_walk_cap_fails_closed(h, monkeypatch):
    # The inventory and both delete walks share _MAX_WALK_STEPS;
    # exceeding it must fail closed with resource_limit, never
    # truncate silently (a truncated inventory undercounts
    # hidden layers/residue, a truncated delete leaves keys
    # the truncated residue check cannot see). Monkeypatch the
    # constant small instead of building a 500k-object PDF.
    src = h.add(make_pdf(2))
    monkeypatch.setattr(sanitize, "_MAX_WALK_STEPS", 5)
    with pytest.raises(Exception) as exc:
        h.sanitize(src, ["metadata"])
    assert exc.value.error_code == "resource_limit"
    # Delete walks directly: via run() the inventory trips
    # first, so exercise each delete walk on its own graph.
    walks = (
        lambda pdf: sanitize._inventory(pdf),
        lambda pdf: sanitize._delete_keys_everywhere(pdf, ("/OC",)),
        lambda pdf: sanitize._delete_oc_property_lists(pdf),
    )
    for walk in walks:
        pdf = pikepdf.open(io.BytesIO(make_pdf(2)))
        with pytest.raises(Exception) as exc:
            walk(pdf)
        assert exc.value.error_code == "resource_limit"
    # The same document under the real cap sanitizes fine.
    monkeypatch.setattr(sanitize, "_MAX_WALK_STEPS", 500_000)
    ctx, result = h.sanitize(src, ["metadata"])
    assert result["data"]["state"] == "completed"


def test_as_unknown_category_refused(h):
    # A /Category that is not a known usage-dict category is
    # unevaluable, like an unknown /Event: it may hide the
    # referenced layer on its event, so refuse the strip.
    for category in (
        pikepdf.Array([pikepdf.Name("/Bogus")]),
        pikepdf.Array([pikepdf.String("View")]),
        pikepdf.Array([1]),
        pikepdf.Name("/Bogus"),
    ):
        pdf, ocg, _ = _oc_pdf()
        pdf.Root.OCProperties.D.AS = pikepdf.Array([
            pikepdf.Dictionary(
                Event=pikepdf.Name.View,
                Category=category,
                OCGs=pikepdf.Array([ocg]),
            )
        ])
        _assert_hidden_refused(h, _oc_bytes(pdf))
    # Unknown category referencing no layer is still malformed
    # config, not a silent no-op.
    pdf, ocg, _ = _oc_pdf()
    pdf.Root.OCProperties.D.AS = pikepdf.Array([
        pikepdf.Dictionary(
            Event=pikepdf.Name.View,
            Category=pikepdf.Array([pikepdf.Name("/Bogus")]),
            OCGs=pikepdf.Array([]),
        )
    ])
    _assert_hidden_refused(h, _oc_bytes(pdf))
    # A known non-state category with no matching usage entry
    # does not hide the layer and strips cleanly.
    pdf, ocg, _ = _oc_pdf()
    pdf.Root.OCProperties.D.AS = pikepdf.Array([
        pikepdf.Dictionary(
            Event=pikepdf.Name.View,
            Category=pikepdf.Array([pikepdf.Name.CreatorInfo]),
            OCGs=pikepdf.Array([ocg]),
        )
    ])
    _assert_hidden_stripped(h, _oc_bytes(pdf))


def test_properties_extra_keys_do_not_evade_oc(h):
    # Extra keys (or a foreign /Type) on a /Properties entry do
    # not evade OC classification: a name-only or intent-only
    # layer with a stray key is counted and stripped, while
    # marked-content lists (MCID, artifact) stay.
    pdf = pikepdf.open(io.BytesIO(make_pdf(1)))
    pdf.pages[0].Resources.Properties = pikepdf.Dictionary(
        oc1=pikepdf.Dictionary(
            Name=pikepdf.String("layer"), Extra=pikepdf.Name.X
        ),
        oc2=pikepdf.Dictionary(
            Intent=pikepdf.Name.View, Extra=1
        ),
        span=pikepdf.Dictionary(MCID=0),
        art=pikepdf.Dictionary(
            Type=pikepdf.Name.Pagination,
            Subtype=pikepdf.Name.Header,
        ),
    )
    ctx, result, out = _assert_hidden_stripped(h, _oc_bytes(pdf))
    assert result["data"]["removed_counts"]["hidden_layers"] == 2
    props = out.pages[0].Resources.Properties
    assert sorted(props.keys()) == ["/art", "/span"]
    # A usage-hidden layer in /Properties under a foreign
    # /Type with extra keys is refused, not left as residue.
    pdf = pikepdf.open(io.BytesIO(make_pdf(1)))
    pdf.pages[0].Resources.Properties = pikepdf.Dictionary(
        oc1=pikepdf.Dictionary(
            Type=pikepdf.Name.Annot,
            Name=pikepdf.String("secret"),
            Usage=pikepdf.Dictionary(
                View=pikepdf.Dictionary(
                    ViewState=pikepdf.Name.OFF
                )
            ),
            Extra=pikepdf.Name.X,
        )
    )
    _assert_hidden_refused(h, _oc_bytes(pdf))


def test_obj_key_fallback_counter_never_merges():
    # Over-budget direct dicts fall back to a fresh counter
    # value per call: keys always split, never merge (wrapper
    # id() could be reused after the wrapper is freed and
    # merge two distinct objects).
    big = pikepdf.Dictionary()
    for i in range(1100):
        big[f"/K{i}"] = i
    keys = [sanitize._obj_key(big) for _ in range(3)]
    assert all(k[0] == "direct-fallback" for k in keys)
    assert len(set(keys)) == 3
    # In-budget direct dicts still key by fingerprint, so
    # identical copies reached via different paths merge.
    a = pikepdf.Dictionary(Name=pikepdf.String("layer"))
    b = pikepdf.Dictionary(Name=pikepdf.String("layer"))
    assert sanitize._obj_key(a) == sanitize._obj_key(b)


def test_cyclic_array_walk_terminates(h):
    # A self-referencing indirect array must terminate the
    # walks via the visited set, not burn the step cap into
    # a resource_limit on an otherwise sanitizable document.
    pdf = pikepdf.open(io.BytesIO(make_pdf(1)))
    loop = pdf.make_indirect(pikepdf.Array([1, 2]))
    loop.append(loop)
    pdf.Root.Loop = loop
    src = h.add(_oc_bytes(pdf))
    ctx, result = h.sanitize(src, ["metadata", "hidden_layers"])
    assert result["data"]["state"] == "completed"


def _many_fields_pdf(n_fillers: int, *, signed: bool) -> bytes:
    """AcroForm with n_fillers distinct Tx fields.

    When signed, a /Sig field sits first in /Fields (the walk
    pops from the end, so it is reached last, past every
    filler). Its value carries only /ByteRange -- no
    /Type /Sig, no /Contents+/Filter, no annotation, and
    /SigFlags 0 -- so the page-annotation and pdf.objects
    scans cannot see it; only the field walk can.
    """
    pdf = pikepdf.open(io.BytesIO(make_pdf(1)))
    fields = []
    if signed:
        fields.append(
            pdf.make_indirect(
                pikepdf.Dictionary(
                    FT=pikepdf.Name.Sig,
                    T=pikepdf.String("sig"),
                    V=pdf.make_indirect(
                        pikepdf.Dictionary(
                            ByteRange=pikepdf.Array([0, 100, 200, 100])
                        )
                    ),
                )
            )
        )
    for i in range(n_fillers):
        fields.append(
            pdf.make_indirect(
                pikepdf.Dictionary(
                    FT=pikepdf.Name.Tx, T=pikepdf.String(f"f{i}")
                )
            )
        )
    pdf.Root.AcroForm = pikepdf.Dictionary(
        Fields=pikepdf.Array(fields), SigFlags=0
    )
    buf = io.BytesIO()
    pdf.save(buf)
    return buf.getvalue()


def test_signed_field_beyond_10k_fields_detected(h):
    # Regression: the _is_signed field walk used to stop at
    # 10000 fields, silently missing a signed field past the
    # cap in both ops. 10001 fillers put the signed field
    # beyond the old cap.
    src = h.add(_many_fields_pdf(10001, signed=True))
    with pytest.raises(Exception) as exc:
        h.transform([src], [{"op": "rotate", "angle": 90}])
    assert exc.value.error_code == "signed_form_protected"
    with pytest.raises(Exception) as exc:
        h.sanitize(src, ["metadata"])
    assert exc.value.error_code == "signed_form_protected"


def test_unsigned_form_beyond_10k_fields_allowed(h):
    # The walk is uncapped, not fail-closed: a legit form
    # with more than 10000 unsigned fields still processes.
    src = h.add(_many_fields_pdf(10001, signed=False))
    ctx, result = h.transform([src], [{"op": "rotate", "angle": 90}])
    assert result["data"]["state"] == "completed"
    ctx, result = h.sanitize(src, ["metadata"])
    assert result["data"]["state"] == "completed"


def test_cyclic_field_kids_terminate_and_detect_signed(h):
    # Kids cycles and shared subtrees terminate via the
    # visited set: an unsigned cyclic form processes, and a
    # signed field reachable through a cycle is still found.
    def cyclic_pdf(signed: bool) -> bytes:
        pdf = pikepdf.open(io.BytesIO(make_pdf(1)))
        a = pdf.make_indirect(
            pikepdf.Dictionary(
                FT=pikepdf.Name.Tx, T=pikepdf.String("a")
            )
        )
        b = pdf.make_indirect(
            pikepdf.Dictionary(
                FT=pikepdf.Name.Tx, T=pikepdf.String("b")
            )
        )
        a.Kids = pikepdf.Array([b])
        kids = [a, a]
        if signed:
            kids.append(
                pdf.make_indirect(
                    pikepdf.Dictionary(
                        FT=pikepdf.Name.Sig,
                        T=pikepdf.String("sig"),
                        V=pdf.make_indirect(
                            pikepdf.Dictionary(
                                ByteRange=pikepdf.Array(
                                    [0, 100, 200, 100]
                                )
                            )
                        ),
                    )
                )
            )
        b.Kids = pikepdf.Array(kids)
        pdf.Root.AcroForm = pikepdf.Dictionary(
            Fields=pikepdf.Array([a]), SigFlags=0
        )
        buf = io.BytesIO()
        pdf.save(buf)
        return buf.getvalue()

    src = h.add(cyclic_pdf(signed=False))
    ctx, result = h.transform([src], [{"op": "rotate", "angle": 90}])
    assert result["data"]["state"] == "completed"
    ctx, result = h.sanitize(src, ["metadata"])
    assert result["data"]["state"] == "completed"

    src = h.add(cyclic_pdf(signed=True))
    with pytest.raises(Exception) as exc:
        h.transform([src], [{"op": "rotate", "angle": 90}])
    assert exc.value.error_code == "signed_form_protected"
    with pytest.raises(Exception) as exc:
        h.sanitize(src, ["metadata"])
    assert exc.value.error_code == "signed_form_protected"


# --- U2.5 fix round: inherited /FT, AF/JS counts, merge/split carry,
# encrypt permissions, SMask optimize, minors ---


def inherited_sig_pdf(*, signed=True, parent_ft="Sig"):
    """Parent field carries /FT; kid widget is typeless, carries a
    ByteRange-only /V, SigFlags 0, and is absent from /Annots."""
    pdf = pikepdf.open(io.BytesIO(make_pdf(1)))
    value = pikepdf.Dictionary()
    if signed:
        value.ByteRange = pikepdf.Array([0, 100, 200, 100])
    kid = pdf.make_indirect(
        pikepdf.Dictionary(
            T=pikepdf.String("kid"),
            Rect=pikepdf.Array([10, 10, 110, 40]),
            Subtype=pikepdf.Name.Widget,
            V=pdf.make_indirect(value),
        )
    )
    parent = pdf.make_indirect(
        pikepdf.Dictionary(
            FT=pikepdf.Name("/" + parent_ft),
            T=pikepdf.String("sig"),
            Kids=pikepdf.Array([kid]),
        )
    )
    pdf.Root.AcroForm = pikepdf.Dictionary(
        Fields=pikepdf.Array([parent]), SigFlags=0
    )
    buf = io.BytesIO()
    pdf.save(buf)
    return buf.getvalue()


def test_fix_inherited_ft_signed_detected_both_ops(h):
    # Inherited /FT /Sig + typeless kid with ByteRange-only /V is a
    # signature in both ops, SigFlags 0 and no /Annots entry or not.
    # A ByteRange /V under a non-Sig field is signed regardless of
    # /FT. The unsigned placeholder (no /ByteRange) still passes.
    for data in (
        inherited_sig_pdf(signed=True),
        inherited_sig_pdf(signed=True, parent_ft="Tx"),
    ):
        src = h.add(data)
        with pytest.raises(Exception) as exc:
            h.transform([src], [{"op": "rotate", "angle": 90}])
        assert exc.value.error_code == "signed_form_protected"
        with pytest.raises(Exception) as exc:
            h.sanitize(src, ["metadata"])
        assert exc.value.error_code == "signed_form_protected"
    src = h.add(inherited_sig_pdf(signed=False))
    ctx, result = h.transform([src], [{"op": "rotate", "angle": 90}])
    assert result["data"]["state"] == "completed"
    ctx, result = h.sanitize(src, ["metadata"])
    assert result["data"]["state"] == "completed"


def af_pdf():
    """Associated files at page and annotation level only."""
    pdf = pikepdf.open(io.BytesIO(make_pdf(1)))

    def filespec(name):
        return pdf.make_indirect(
            pikepdf.Dictionary(
                Type=pikepdf.Name.Filespec,
                F=pikepdf.String(name),
                EF=pikepdf.Dictionary(F=pdf.make_stream(b"data-" + name.encode())),
            )
        )

    pdf.pages[0].AF = pikepdf.Array([filespec("page.txt")])
    annot = pdf.make_indirect(
        pikepdf.Dictionary(
            Type=pikepdf.Name.Annot,
            Subtype=pikepdf.Name.Text,
            Rect=pikepdf.Array([10, 10, 30, 30]),
            Contents=pikepdf.String("note"),
            AF=pikepdf.Array([filespec("annot.txt")]),
        )
    )
    pdf.pages[0].Annots = pikepdf.Array([annot])
    buf = io.BytesIO()
    pdf.save(buf)
    return buf.getvalue()


def test_fix_af_counted_wherever_it_hangs(h):
    src = h.add(af_pdf())
    pdf = pikepdf.open(io.BytesIO(af_pdf()))
    counts, _ = sanitize._inventory(pdf)
    assert counts["embedded_files"] == 2
    # Present but not stripped: warned with the truthful count.
    ctx, result = h.sanitize(src, ["metadata"])
    assert "embedded_files_present_not_stripped:2" in (
        result["data"]["remaining_warnings"]
    )
    # Stripped in-channel with a truthful removed count, no residue.
    ctx, result = h.sanitize(src, ["embedded_files"])
    assert result["data"]["removed_counts"]["embedded_files"] == 2
    pdf = produced_pdf(ctx, result)
    counts, _ = sanitize._inventory(pdf)
    assert counts["embedded_files"] == 0
    assert not any("/AF" in obj for obj in transform._walk_dicts(pdf))
    # Attachments strip discloses the embedded-files over-strip.
    ctx, result = h.sanitize(src, ["attachments"])
    assert result["data"]["removed_counts"].get("embedded_files", 0) == 2
    assert any(
        w.startswith("also_removed_embedded_files:")
        for w in result["data"]["remaining_warnings"]
    )
    # Transform attachments strip counts and removes page/annot /AF.
    ctx, result = h.transform(
        [src], [{"op": "attachments", "action": "strip"}]
    )
    note = result["data"]["op_report"][0]["note"]
    assert "2 associated-file entries" in note
    pdf = produced_pdf(ctx, result)
    assert not any("/AF" in obj for obj in transform._walk_dicts(pdf))


def test_fix_javascript_count_distinct_actions(h):
    # One script in both the name tree and OpenAction counts once.
    pdf = pikepdf.open(io.BytesIO(make_pdf(1)))
    js = pdf.make_indirect(
        pikepdf.Dictionary(
            S=pikepdf.Name.JavaScript,
            JS=pikepdf.String("app.alert(1)"),
        )
    )
    pdf.Root.OpenAction = js
    pdf.Root.Names = pikepdf.Dictionary(
        JavaScript=pikepdf.Dictionary(
            Names=pikepdf.Array([pikepdf.String("x"), js])
        )
    )
    buf = io.BytesIO()
    pdf.save(buf)
    src = h.add(buf.getvalue())
    counts, _ = sanitize._inventory(pikepdf.open(io.BytesIO(buf.getvalue())))
    assert counts["javascript"] == 1
    ctx, result = h.sanitize(src, ["javascript"])
    assert result["data"]["removed_counts"]["javascript"] == 1

    # A /JS without /S is a script: counted and stripped.
    pdf = pikepdf.open(io.BytesIO(make_pdf(1)))
    annot = pdf.make_indirect(
        pikepdf.Dictionary(
            Type=pikepdf.Name.Annot,
            Subtype=pikepdf.Name.Link,
            Rect=pikepdf.Array([0, 0, 10, 10]),
            A=pikepdf.Dictionary(JS=pikepdf.String("app.alert(2)")),
        )
    )
    pdf.pages[0].Annots = pikepdf.Array([annot])
    buf = io.BytesIO()
    pdf.save(buf)
    src = h.add(buf.getvalue())
    counts, _ = sanitize._inventory(pikepdf.open(io.BytesIO(buf.getvalue())))
    assert counts["javascript"] == 1
    ctx, result = h.sanitize(src, ["javascript"])
    assert result["data"]["removed_counts"]["javascript"] == 1
    pdf = produced_pdf(ctx, result)
    counts, _ = sanitize._inventory(pdf)
    assert counts["javascript"] == 0
    assert not any("/JS" in obj for obj in transform._walk_dicts(pdf))


def test_fix_malformed_uri_launch_keys_stripped(h):
    pdf = pikepdf.open(io.BytesIO(make_pdf(1)))
    annot = pdf.make_indirect(
        pikepdf.Dictionary(
            Type=pikepdf.Name.Annot,
            Subtype=pikepdf.Name.Link,
            Rect=pikepdf.Array([0, 0, 10, 10]),
            A=pikepdf.Dictionary(
                URI=pikepdf.String("https://example.invalid")
            ),
        )
    )
    pdf.pages[0].Annots = pikepdf.Array([annot])
    pdf.pages[0].AA = pikepdf.Dictionary(
        O=pikepdf.Dictionary(Launch=pikepdf.String("calc.exe"))
    )
    buf = io.BytesIO()
    pdf.save(buf)
    src = h.add(buf.getvalue())
    counts, extra = sanitize._inventory(
        pikepdf.open(io.BytesIO(buf.getvalue()))
    )
    assert extra["external_actions"] == 2
    assert extra["uri_actions"] == 1
    assert extra["launch_actions"] == 1
    # Present but not stripped: warned.
    ctx, result = h.sanitize(src, ["metadata"])
    assert any(
        w.startswith("external_actions_present_not_stripped:")
        for w in result["data"]["remaining_warnings"]
    )
    # Javascript strip removes the malformed keys, disclosed.
    ctx, result = h.sanitize(src, ["javascript"])
    warnings = result["data"]["remaining_warnings"]
    assert "external_actions_removed:2" in warnings
    assert "uri_actions_removed:1" in warnings
    assert "launch_actions_removed:1" in warnings
    pdf = produced_pdf(ctx, result)
    _, extra = sanitize._inventory(pdf)
    assert extra["external_actions"] == 0
    assert not any(
        "/URI" in obj or "/Launch" in obj
        for obj in transform._walk_dicts(pdf)
    )


def labelled_pdf(*, title, labels, attachment=None, pages=2):
    pdf = pikepdf.open(io.BytesIO(make_pdf(pages)))
    pdf.docinfo["/Title"] = title
    with pdf.open_metadata(set_pikepdf_as_editor=False) as meta:
        meta["dc:title"] = title
    nums = []
    for start, entry in labels:
        d = pikepdf.Dictionary()
        if "S" in entry:
            d.S = pikepdf.Name(entry["S"])
        if "P" in entry:
            d.P = pikepdf.String(entry["P"])
        if "St" in entry:
            d.St = entry["St"]
        nums.extend([start, d])
    pdf.Root.PageLabels = pikepdf.Dictionary(Nums=pikepdf.Array(nums))
    if attachment:
        pdf.attachments[attachment] = b"payload"
    buf = io.BytesIO()
    pdf.save(buf)
    return buf.getvalue()


def test_fix_merge_carries_labels_metadata_discloses_drops(h):
    a = h.add(labelled_pdf(
        title="First Title",
        labels=[(0, {"S": "/R", "St": 3})],
        attachment="a.txt",
    ))
    b = h.add(labelled_pdf(
        title="Second Title",
        labels=[(0, {"S": "/D", "St": 1})],
        attachment="b.txt",
    ))
    ctx, result = h.transform([a, b], [{"op": "merge"}])
    pdf = produced_pdf(ctx, result)
    assert transform._page_label_entries(pdf) == [(0, {"S": "/R", "St": 3})]
    assert str(pdf.docinfo["/Title"]) == "First Title"
    with pdf.open_metadata() as meta:
        assert meta.get("dc:title") == "First Title"
    assert list(pdf.attachments.keys()) == []
    note = result["data"]["op_report"][0]["note"]
    assert "page labels and metadata carried from source 0" in note
    assert "not carried:" in note
    assert "attachments (2)" in note
    assert "other-source page labels" in note
    assert "other-source metadata" in note


def test_fix_split_carries_labels_metadata_outlines(h):
    pdf = pikepdf.open(io.BytesIO(labelled_pdf(
        title="Split Title",
        labels=[(0, {"S": "/r", "St": 1}), (2, {"S": "/D", "P": "p-", "St": 10})],
        attachment="keep.txt",
        pages=4,
    )))
    with pdf.open_outline() as outline:
        outline.root.append(pikepdf.OutlineItem("One", 0))
        three = pikepdf.OutlineItem("Three", 2)
        three.children.append(pikepdf.OutlineItem("Sub", 3))
        outline.root.append(three)
    buf = io.BytesIO()
    pdf.save(buf)
    src = h.add(buf.getvalue())

    ctx, result = h.transform([src], [{"op": "split", "mode": "by_bookmarks"}])
    assert len(result["produced_files"]) == 2
    part0 = produced_pdf(ctx, result, 0)
    part1 = produced_pdf(ctx, result, 1)
    assert transform._page_label_entries(part0) == [(0, {"S": "/r", "St": 1})]
    assert transform._page_label_entries(part1) == [
        (0, {"S": "/D", "P": "p-", "St": 10})
    ]
    assert str(part0.docinfo["/Title"]) == "Split Title"
    assert str(part1.docinfo["/Title"]) == "Split Title"
    assert transform._outline_entries(part0) == [("One", 0, 0, False)]
    assert transform._outline_entries(part1) == [
        ("Three", 0, 0, False), ("Sub", 1, 1, False)
    ]
    note = result["data"]["op_report"][0]["note"]
    assert "page labels, metadata, outlines carried into each part" in note
    assert "not carried: attachments (1)" in note

    # A part starting mid-range advances /St to its first page.
    ctx, result = h.transform(
        [src],
        [{"op": "split", "mode": "by_ranges", "ranges": ["2-3", "4"]}],
    )
    part0 = produced_pdf(ctx, result, 0)
    assert transform._page_label_entries(part0) == [
        (0, {"S": "/r", "St": 2}),
        (1, {"S": "/D", "P": "p-", "St": 10}),
    ]
    part1 = produced_pdf(ctx, result, 1)
    assert transform._page_label_entries(part1) == [
        (0, {"S": "/D", "P": "p-", "St": 11})
    ]


def test_fix_encrypt_denies_unexposed_permissions(h):
    src = h.add(make_pdf(1))
    for op, secrets in (
        (
            {"op": "encrypt", "password_ref": "u", "owner_password_ref": "o"},
            {"u": "user-pw", "o": "owner-pw"},
        ),
        (
            {
                "op": "encrypt", "password_ref": "u",
                "owner_password_ref": "o",
                "allow_print": False, "allow_copy": True,
            },
            {"u": "user-pw", "o": "owner-pw"},
        ),
    ):
        ctx, result = h.transform([src], [op], secrets=secrets)
        opened = pikepdf.open(
            io.BytesIO(produced_bytes(ctx, result)), password="user-pw"
        )
        assert opened.allow.modify_other is False
        assert opened.allow.modify_annotation is False
        assert opened.allow.modify_form is False
        assert opened.allow.modify_assembly is False
        assert opened.allow.accessibility is True
        note = result["data"]["op_report"][0]["note"]
        assert "modify/annotation/form/assembly=False" in note
    # Defaults: print allowed, copy denied.
    ctx, result = h.transform(
        [src],
        [{"op": "encrypt", "password_ref": "u", "owner_password_ref": "o"}],
        secrets={"u": "user-pw", "o": "owner-pw"},
    )
    opened = pikepdf.open(
        io.BytesIO(produced_bytes(ctx, result)), password="user-pw"
    )
    assert opened.allow.print_lowres is True
    assert opened.allow.print_highres is True
    assert opened.allow.extract is False


def test_fix_optimize_skips_smask_images(h):
    from PIL import Image

    def jpeg_stream(pdf, color):
        img = Image.new("RGB", (1200, 900), color)
        buf = io.BytesIO()
        img.save(buf, format="JPEG", quality=95)
        image = pdf.make_stream(buf.getvalue())
        image.Type = pikepdf.Name.XObject
        image.Subtype = pikepdf.Name.Image
        image.Width = 1200
        image.Height = 900
        image.ColorSpace = pikepdf.Name.DeviceRGB
        image.BitsPerComponent = 8
        image.Filter = pikepdf.Name.DCTDecode
        return pdf.make_indirect(image)

    pdf = pikepdf.Pdf.new()
    page = pdf.add_blank_page(page_size=(612, 792))
    plain = jpeg_stream(pdf, (200, 30, 30))
    masked = jpeg_stream(pdf, (30, 30, 200))
    smask = pdf.make_stream(bytes([128]) * (1200 * 900))
    smask.Type = pikepdf.Name.XObject
    smask.Subtype = pikepdf.Name.Image
    smask.Width = 1200
    smask.Height = 900
    smask.ColorSpace = pikepdf.Name.DeviceGray
    smask.BitsPerComponent = 8
    masked.SMask = pdf.make_indirect(smask)
    page.Resources = pikepdf.Dictionary(
        XObject=pikepdf.Dictionary(Im1=plain, Im2=masked)
    )
    page.Contents = pdf.make_stream(
        b"q 612 0 0 792 0 0 cm /Im1 Do Q q 612 0 0 792 0 0 cm /Im2 Do Q"
    )
    out = io.BytesIO()
    pdf.save(out)
    src = h.add(out.getvalue())
    ctx, result = h.transform(
        [src],
        [{"op": "optimize", "profile": "balanced",
          "target_dpi": 72, "jpeg_quality": 60}],
    )
    note = result["data"]["op_report"][0]["note"]
    assert "1 images recompressed" in note
    assert "1 transparent (SMask/Mask) images skipped" in note
    pdf2 = produced_pdf(ctx, result)
    images = {
        name: image
        for name, image in pdf2.pages[0].get_images().items()
    }
    assert "/SMask" in images["/Im2"]
    assert int(images["/Im2"].Width) == 1200
    assert int(images["/Im1"].Width) <= 612


def test_fix_unused_signed_merge_source_does_not_block(h):
    signed = h.add(inherited_sig_pdf(signed=True))
    plain1 = h.add(make_pdf(1))
    plain2 = h.add(make_pdf(2))
    ctx, result = h.transform(
        [signed, plain1, plain2],
        [{"op": "merge", "source_indices": [1, 2]}],
    )
    assert result["data"]["page_count_after"] == 3
    with pytest.raises(Exception) as exc:
        h.transform(
            [signed, plain1],
            [{"op": "merge", "source_indices": [0, 1]}],
        )
    assert exc.value.error_code == "signed_form_protected"


def test_fix_flatten_hidden_annotation_stays_hidden(h):
    pdf = pikepdf.open(io.BytesIO(make_pdf(1)))

    def note_annot(text, flags=None):
        d = pikepdf.Dictionary(
            Type=pikepdf.Name.Annot,
            Subtype=pikepdf.Name.Text,
            Rect=pikepdf.Array([10, 10, 110, 40]),
            Contents=pikepdf.String(text),
        )
        if flags is not None:
            d.F = flags
        return pdf.make_indirect(d)

    pdf.pages[0].Annots = pikepdf.Array([
        note_annot("VISIBLE-NOTE"),
        note_annot("HIDDEN-SENTINEL", flags=2),
    ])
    buf = io.BytesIO()
    pdf.save(buf)
    src = h.add(buf.getvalue())
    ctx, result = h.transform(
        [src], [{"op": "annotations", "action": "flatten"}]
    )
    note = result["data"]["op_report"][0]["note"]
    assert "1 hidden annotations kept hidden" in note
    pdf = produced_pdf(ctx, result)
    annots = list(pdf.pages[0].get("/Annots", []))
    assert len(annots) == 1
    assert str(annots[0].Contents) == "HIDDEN-SENTINEL"
    streams = b""
    for obj in pdf.objects:
        if isinstance(obj, pikepdf.Stream):
            try:
                streams += obj.read_bytes()
            except Exception:
                pass
    assert b"HIDDEN-SENTINEL" not in streams
    assert b"VISIBLE-NOTE" in streams


def test_fix_no_empty_trailer_info_after_metadata_strip(h):
    src = h.add(dirty_pdf())
    ctx, result = h.sanitize(src, ["metadata"])
    pdf = produced_pdf(ctx, result)
    assert "/Info" not in pdf.trailer

    pdf = pikepdf.open(io.BytesIO(make_pdf(1)))
    pdf.docinfo["/Title"] = "Only Title"
    buf = io.BytesIO()
    pdf.save(buf)
    src = h.add(buf.getvalue())
    ctx, result = h.transform(
        [src],
        [{"op": "edit_metadata", "clear": ["title", "author", "xmp"]}],
    )
    pdf = produced_pdf(ctx, result)
    assert "/Info" not in pdf.trailer


def test_fix_resize_discloses_doc_level_drops(h):
    src = h.add(labelled_pdf(
        title="Resize Title",
        labels=[(0, {"S": "/D", "St": 1})],
        attachment="a.txt",
    ))
    ctx, result = h.transform(
        [src], [{"op": "resize", "paper_size": "A4"}]
    )
    note = result["data"]["op_report"][0]["note"]
    assert "not carried: page labels" in note
    assert "not carried: metadata" in note
    assert "not carried: attachments (1)" in note


def test_fix_encrypted_merge_split_carry_labels_metadata(h):
    # The encrypted-seed path strips doc-level features from the
    # seed; labels/metadata must be carried back explicitly, with
    # encryption preserved exactly.
    labelled = labelled_pdf(
        title="Encrypted Title",
        labels=[(0, {"S": "/R", "St": 2})],
        pages=2,
    )
    pdf = pikepdf.open(io.BytesIO(labelled))
    buf = io.BytesIO()
    pdf.save(
        buf,
        encryption=pikepdf.Encryption(
            owner="owner-pw", user="user-pw", R=6,
            allow=pikepdf.Permissions(**RESTRICTIVE),
        ),
    )
    enc = h.add(buf.getvalue())
    plain = h.add(make_pdf(1))
    ctx, result = h.transform(
        [enc, plain], [{"op": "merge"}],
        secrets={"pw": "user-pw"}, password_ref="pw",
    )
    opened = pikepdf.open(
        io.BytesIO(produced_bytes(ctx, result)), password="user-pw"
    )
    assert opened.is_encrypted
    assert transform._page_label_entries(opened) == [(0, {"S": "/R", "St": 2})]
    assert str(opened.docinfo["/Title"]) == "Encrypted Title"
    note = result["data"]["op_report"][0]["note"]
    assert "encryption preserved" in note
    assert "page labels and metadata carried from source 0" in note

    ctx, result = h.transform(
        [enc], [{"op": "split", "mode": "by_pages"}],
        secrets={"pw": "user-pw"}, password_ref="pw",
    )
    for i in range(2):
        opened = pikepdf.open(
            io.BytesIO(produced_bytes(ctx, result, i)), password="user-pw"
        )
        assert opened.is_encrypted
        assert transform._page_label_entries(opened) == [
            (0, {"S": "/R", "St": 2 + i})
        ]
        assert str(opened.docinfo["/Title"]) == "Encrypted Title"


# --- U2.5 fix2: label restarts, nested trees, outline dests,
# flatten hidden/appearance, distinct counts, external keys ---


def _save_pdf(pdf) -> bytes:
    buf = io.BytesIO()
    pdf.save(buf)
    return buf.getvalue()


def _filespec(pdf, name):
    return pdf.make_indirect(
        pikepdf.Dictionary(
            Type=pikepdf.Name.Filespec,
            F=pikepdf.String(name),
            EF=pikepdf.Dictionary(
                F=pdf.make_stream(b"data-" + name.encode())
            ),
        )
    )


def _nested_tree(pdf, pairs):
    """Name/number tree root whose entries live in /Kids nodes."""
    kids = []
    for chunk in (pairs[:1], pairs[1:]):
        if not chunk:
            continue
        leaf = []
        for key, value in chunk:
            leaf.extend([key, value])
        kids.append(
            pdf.make_indirect(
                pikepdf.Dictionary(
                    Limits=pikepdf.Array([chunk[0][0], chunk[-1][0]]),
                    Names=pikepdf.Array(leaf),
                )
            )
        )
    return pikepdf.Dictionary(Kids=pikepdf.Array(kids))


def _all_stream_bytes(pdf) -> bytes:
    streams = b""
    for obj in pdf.objects:
        if isinstance(obj, pikepdf.Stream):
            try:
                streams += obj.read_bytes()
            except Exception:
                pass
    return streams


def test_fix2_split_label_restart_same_style(h):
    # [(0,/D,St1),(2,/D,St1)]: pages 3-4 restart at 1, they do
    # not continue 3,4 -- style/prefix alone do not decide.
    src = h.add(labelled_pdf(
        title="Restart",
        labels=[(0, {"S": "/D", "St": 1}), (2, {"S": "/D", "St": 1})],
        pages=4,
    ))
    ctx, result = h.transform(
        [src], [{"op": "split", "mode": "by_ranges", "ranges": ["1-4"]}]
    )
    part = produced_pdf(ctx, result)
    assert transform._page_label_entries(part) == [
        (0, {"S": "/D", "St": 1}),
        (2, {"S": "/D", "St": 1}),
    ]
    # First entry mid-document: pages before it use the default
    # decimal-from-1, then the entry restarts at 1.
    src = h.add(labelled_pdf(
        title="MidDoc",
        labels=[(2, {"S": "/D", "St": 1})],
        pages=4,
    ))
    ctx, result = h.transform(
        [src], [{"op": "split", "mode": "by_ranges", "ranges": ["1-4"]}]
    )
    part = produced_pdf(ctx, result)
    assert transform._page_label_entries(part) == [
        (0, {"S": "/D", "St": 1}),
        (2, {"S": "/D", "St": 1}),
    ]


def _nested_labels_attachments_pdf():
    pdf = pikepdf.open(io.BytesIO(make_pdf(4)))
    label_kids = []
    for start, style, st in ((0, "/r", 1), (2, "/D", 10)):
        entry = pikepdf.Dictionary(
            S=pikepdf.Name(style), St=st
        )
        label_kids.append(
            pdf.make_indirect(
                pikepdf.Dictionary(
                    Limits=pikepdf.Array([start, start]),
                    Nums=pikepdf.Array([start, entry]),
                )
            )
        )
    pdf.Root.PageLabels = pikepdf.Dictionary(
        Kids=pikepdf.Array(label_kids)
    )
    pdf.Root.Names = pikepdf.Dictionary(
        EmbeddedFiles=_nested_tree(pdf, [
            (pikepdf.String("a.txt"), _filespec(pdf, "a.txt")),
            (pikepdf.String("b.txt"), _filespec(pdf, "b.txt")),
        ])
    )
    return _save_pdf(pdf)


def test_fix2_nested_label_and_embedded_trees(h):
    data = _nested_labels_attachments_pdf()
    pdf = pikepdf.open(io.BytesIO(data))
    assert transform._page_label_entries(pdf) == [
        (0, {"S": "/r", "St": 1}),
        (2, {"S": "/D", "St": 10}),
    ]
    assert transform._attachment_count(pdf) == 2
    counts, _ = sanitize._inventory(
        pikepdf.open(io.BytesIO(data))
    )
    assert counts["attachments"] == 2
    assert counts["embedded_files"] == 2

    src = h.add(data)
    plain = h.add(make_pdf(1))
    # Merge carries the nested labels, discloses the nested
    # attachments and the label-numbering continuation.
    ctx, result = h.transform([src, plain], [{"op": "merge"}])
    merged = produced_pdf(ctx, result)
    assert transform._page_label_entries(merged) == [
        (0, {"S": "/r", "St": 1}),
        (2, {"S": "/D", "St": 10}),
    ]
    note = result["data"]["op_report"][0]["note"]
    assert "attachments (2)" in note
    assert "labels continue over other sources" in note
    # Split carries the nested range that falls in the part.
    ctx, result = h.transform(
        [src],
        [{"op": "split", "mode": "by_ranges", "ranges": ["3-4"]}],
    )
    part = produced_pdf(ctx, result)
    assert transform._page_label_entries(part) == [
        (0, {"S": "/D", "St": 10})
    ]
    # Resize discloses both drops instead of dropping silently.
    ctx, result = h.transform(
        [src], [{"op": "resize", "paper_size": "A4"}]
    )
    note = result["data"]["op_report"][0]["note"]
    assert "page labels" in note
    assert "attachments (2)" in note
    # Sanitize strips the nested tree in-channel, no residue.
    ctx, result = h.sanitize(src, ["embedded_files"])
    assert result["data"]["removed_counts"]["embedded_files"] == 2
    counts, _ = sanitize._inventory(produced_pdf(ctx, result))
    assert counts["attachments"] == 0
    assert counts["embedded_files"] == 0


def _raw_outline_pdf():
    pdf = pikepdf.open(io.BytesIO(make_pdf(4)))

    def dest(page_no):
        return pikepdf.Array([
            pdf.pages[page_no].obj,
            pikepdf.Name.XYZ, 0, 792, 0,
        ])

    pdf.Root.Names = pikepdf.Dictionary(
        Dests=_nested_tree(pdf, [
            (pikepdf.String("chap2"), dest(2)),
        ])
    )
    pdf.Root.Dests = pikepdf.Dictionary(
        chap3=pikepdf.Dictionary(D=dest(3))
    )
    specs = [
        ("NamedTree", {"Dest": pikepdf.String("chap2")}),
        ("NamedDict", {"Dest": pikepdf.Name("/chap3")}),
        ("GoToAction", {
            "A": pikepdf.Dictionary(
                S=pikepdf.Name.GoTo, D=dest(1)
            )
        }),
        ("UriAction", {
            "A": pikepdf.Dictionary(
                S=pikepdf.Name.URI,
                URI=pikepdf.String("https://example.invalid"),
            )
        }),
        ("MissingDest", {}),
        ("BadNamed", {"Dest": pikepdf.String("nope")}),
    ]
    items = []
    for title, extra in specs:
        item = pikepdf.Dictionary(Title=pikepdf.String(title))
        for key, value in extra.items():
            item["/" + key] = value
        items.append(pdf.make_indirect(item))
    outlines = pdf.make_indirect(
        pikepdf.Dictionary(
            Type=pikepdf.Name.Outlines,
            First=items[0],
            Last=items[-1],
            Count=len(items),
        )
    )
    for i, item in enumerate(items):
        item.Parent = outlines
        if i:
            item.Prev = items[i - 1]
        if i + 1 < len(items):
            item.Next = items[i + 1]
    pdf.Root.Outlines = outlines
    return _save_pdf(pdf)


def test_fix2_outline_destinations_and_orphan_siblings(h):
    # Orphaned siblings B, C (parent A outside the split part)
    # re-root as siblings, not C as a child of B.
    pdf = pikepdf.open(io.BytesIO(make_pdf(4)))
    with pdf.open_outline() as outline:
        parent = pikepdf.OutlineItem("A", 0)
        parent.children.append(pikepdf.OutlineItem("B", 2))
        parent.children.append(pikepdf.OutlineItem("C", 3))
        outline.root.append(parent)
    src = h.add(_save_pdf(pdf))
    ctx, result = h.transform(
        [src],
        [{"op": "split", "mode": "by_ranges", "ranges": ["3-4"]}],
    )
    part = produced_pdf(ctx, result)
    assert transform._outline_entries(part) == [
        ("B", 0, 0, False), ("C", 1, 0, False)
    ]

    # Named (tree + dict) and /GoTo destinations carry to their
    # real pages; URI/missing/unresolvable bookmarks are
    # dropped and disclosed, never retargeted to page 0.
    data = _raw_outline_pdf()
    entries, dropped = transform._outline_entries_detailed(
        pikepdf.open(io.BytesIO(data))
    )
    assert entries == [
        ("NamedTree", 2, 0, False),
        ("NamedDict", 3, 0, False),
        ("GoToAction", 1, 0, False),
    ]
    assert dropped == 3
    src = h.add(data)
    plain = h.add(make_pdf(1))
    ctx, result = h.transform([src, plain], [{"op": "merge"}])
    merged = produced_pdf(ctx, result)
    assert transform._outline_entries(merged) == entries
    note = result["data"]["op_report"][0]["note"]
    assert "bookmarks with non-page destinations (3)" in note
    # Bookmarks append likewise discloses the dropped three.
    ctx, result = h.transform(
        [src],
        [{
            "op": "bookmarks", "action": "append",
            "items": [{"title": "New", "page": 1, "level": 0}],
        }],
    )
    note = result["data"]["op_report"][0]["note"]
    assert "3 existing bookmarks with non-page destinations" in note
    assert transform._outline_entries(produced_pdf(ctx, result)) == (
        entries + [("New", 0, 0, False)]
    )


def test_fix2_flatten_oc_malformed_and_no_print(h):
    pdf = pikepdf.open(io.BytesIO(make_pdf(1)))
    ocg_on = pdf.make_indirect(pikepdf.Dictionary(
        Type=pikepdf.Name.OCG, Name=pikepdf.String("on layer")
    ))
    ocg_off = pdf.make_indirect(pikepdf.Dictionary(
        Type=pikepdf.Name.OCG, Name=pikepdf.String("off layer")
    ))
    pdf.Root.OCProperties = pikepdf.Dictionary(
        OCGs=pikepdf.Array([ocg_on, ocg_off]),
        D=pikepdf.Dictionary(
            BaseState=pikepdf.Name.ON,
            ON=pikepdf.Array([ocg_on]),
            OFF=pikepdf.Array([ocg_off]),
        ),
    )
    ocmd = pdf.make_indirect(pikepdf.Dictionary(
        Type=pikepdf.Name.OCMD,
        VE=pikepdf.Array([pikepdf.Name.Not, ocg_on]),
    ))

    def note_annot(text, flags=4, oc=None):
        d = pikepdf.Dictionary(
            Type=pikepdf.Name.Annot,
            Subtype=pikepdf.Name.Text,
            Rect=pikepdf.Array([10, 10, 110, 40]),
            Contents=pikepdf.String(text),
            F=flags,
        )
        if oc is not None:
            d.OC = oc
        return pdf.make_indirect(d)

    pdf.pages[0].Annots = pikepdf.Array([
        note_annot("VISIBLE-PRINT"),
        note_annot("NOPRINT-NOTE", flags=0),
        note_annot("OC-VISIBLE", oc=ocg_on),
        note_annot("OC-HIDDEN-SENTINEL", oc=ocg_off),
        note_annot("OCMD-HIDDEN-SENTINEL", oc=ocmd),
        note_annot("MALFORMED-F-SENTINEL", flags=pikepdf.String("x")),
    ])
    src = h.add(_save_pdf(pdf))
    ctx, result = h.transform(
        [src], [{"op": "annotations", "action": "flatten"}]
    )
    note = result["data"]["op_report"][0]["note"]
    assert "3 hidden annotations kept hidden" in note
    assert "1 annotations without the print flag" in note
    pdf = produced_pdf(ctx, result)
    remaining = {
        str(a.Contents) for a in pdf.pages[0].get("/Annots", [])
    }
    assert remaining == {
        "OC-HIDDEN-SENTINEL",
        "OCMD-HIDDEN-SENTINEL",
        "MALFORMED-F-SENTINEL",
    }
    streams = _all_stream_bytes(pdf)
    assert b"VISIBLE-PRINT" in streams
    assert b"NOPRINT-NOTE" in streams
    assert b"OC-VISIBLE" in streams
    assert b"OC-HIDDEN-SENTINEL" not in streams
    assert b"OCMD-HIDDEN-SENTINEL" not in streams
    assert b"MALFORMED-F-SENTINEL" not in streams


def _appearance_stream(pdf, marker, bbox=(0, 0, 50, 50), matrix=None):
    form = pdf.make_stream(marker)
    form.Type = pikepdf.Name.XObject
    form.Subtype = pikepdf.Name.Form
    form.BBox = pikepdf.Array(list(bbox))
    if matrix is not None:
        form.Matrix = pikepdf.Array(list(matrix))
    return pdf.make_indirect(form)


def test_fix2_flatten_appearance_name_matrix_and_state(h):
    pdf = pikepdf.open(io.BytesIO(make_pdf(1)))
    page = pdf.pages[0]
    existing = _appearance_stream(pdf, b"EXISTING-ANNOT0")
    page.Resources = pikepdf.Dictionary(
        XObject=pikepdf.Dictionary(Annot0=existing)
    )
    page.Contents = pdf.make_stream(b"q /Annot0 Do Q\n")

    def annot(rect, appearance, state=None):
        d = pikepdf.Dictionary(
            Type=pikepdf.Name.Annot,
            Subtype=pikepdf.Name.Square,
            Rect=pikepdf.Array(rect),
            F=4,
            AP=pikepdf.Dictionary(N=appearance),
        )
        if state is not None:
            d.AS = pikepdf.Name(state)
        return pdf.make_indirect(d)

    # BBox 50x50 with /Matrix scale 2 transforms to 100x100,
    # exactly the Rect: the cm fit is 1.0, not a second 2.0.
    scaled = _appearance_stream(
        pdf, b"SCALED-APPEARANCE", matrix=(2, 0, 0, 2, 0, 0)
    )
    states = pikepdf.Dictionary(
        Off=_appearance_stream(pdf, b"OFF-STATE", bbox=(0, 0, 10, 10)),
        On=_appearance_stream(pdf, b"ON-STATE", bbox=(0, 0, 10, 10)),
    )
    page.Annots = pikepdf.Array([
        annot([100, 100, 200, 200], scaled),
        annot([300, 100, 320, 120], states, state="/On"),
    ])
    src = h.add(_save_pdf(pdf))
    ctx, result = h.transform(
        [src], [{"op": "annotations", "action": "flatten"}]
    )
    pdf = produced_pdf(ctx, result)
    assert list(pdf.pages[0].get("/Annots", [])) == []
    xobjects = pdf.pages[0].Resources.XObject
    # The pre-existing /Annot0 resource is not overwritten.
    assert b"EXISTING-ANNOT0" in xobjects.Annot0.read_bytes()
    placed = {
        name: xobjects[name].read_bytes()
        for name in xobjects.keys()
    }
    assert any(b"SCALED-APPEARANCE" in v for v in placed.values())
    assert any(b"ON-STATE" in v for v in placed.values())
    assert not any(b"OFF-STATE" in v for v in placed.values())
    content = pdf.pages[0].Contents.read_bytes()
    assert b"q 1.000000 0 0 1.000000 100.0000 100.0000 cm" in content

    # A state subdictionary without /AS and an /AP with no /N
    # are kept unflattened and disclosed, never drawn.
    pdf = pikepdf.open(io.BytesIO(make_pdf(1)))
    states = pikepdf.Dictionary(
        Off=_appearance_stream(pdf, b"OFF-STATE", bbox=(0, 0, 10, 10)),
        On=_appearance_stream(pdf, b"ON-STATE", bbox=(0, 0, 10, 10)),
    )
    no_n = pdf.make_indirect(pikepdf.Dictionary(
        Type=pikepdf.Name.Annot,
        Subtype=pikepdf.Name.Square,
        Rect=pikepdf.Array([10, 10, 30, 30]),
        F=4,
        AP=pikepdf.Dictionary(
            R=_appearance_stream(pdf, b"ROLLOVER", bbox=(0, 0, 10, 10))
        ),
    ))
    pdf.pages[0].Annots = pikepdf.Array([
        annot([100, 100, 120, 120], states),
        no_n,
    ])
    src = h.add(_save_pdf(pdf))
    ctx, result = h.transform(
        [src], [{"op": "annotations", "action": "flatten"}]
    )
    note = result["data"]["op_report"][0]["note"]
    assert "2 annotations kept unflattened" in note
    pdf = produced_pdf(ctx, result)
    assert len(list(pdf.pages[0].get("/Annots", []))) == 2


def test_fix2_shared_filespec_and_nested_js_counts(h):
    pdf = pikepdf.open(io.BytesIO(make_pdf(1)))
    shared = _filespec(pdf, "shared.txt")
    second = _filespec(pdf, "second.txt")
    pdf.Root.Names = pikepdf.Dictionary(
        EmbeddedFiles=_nested_tree(pdf, [
            (pikepdf.String("a.txt"), shared),
            (pikepdf.String("b.txt"), shared),
        ])
    )
    af_array = pdf.make_indirect(
        pikepdf.Array([shared, second, second])
    )
    pdf.Root.AF = af_array
    pdf.pages[0].AF = af_array
    shell = pdf.make_indirect(pikepdf.Dictionary(
        Type=pikepdf.Name.Annot,
        Subtype=pikepdf.Name.FileAttachment,
        Rect=pikepdf.Array([0, 0, 10, 10]),
        FS=shared,
    ))
    pdf.pages[0].Annots = pikepdf.Array([shell])
    data = _save_pdf(pdf)
    # Distinct objects: {shared, second} in both modules,
    # however many names/arrays/shells reference them.
    assert transform._attachment_count(
        pikepdf.open(io.BytesIO(data))
    ) == 2
    counts, _ = sanitize._inventory(pikepdf.open(io.BytesIO(data)))
    assert counts["attachments"] == 1
    assert counts["embedded_files"] == 2
    src = h.add(data)
    plain = h.add(make_pdf(1))
    ctx, result = h.transform([src, plain], [{"op": "merge"}])
    # Both filespecs hang off the page /AF (and the shell), so
    # they survive the merge with the page: carried, not
    # "not carried" (fix3 accounting reconciled with survival).
    note = result["data"]["op_report"][0]["note"]
    assert "page/annotation attachments carried (2)" in note
    assert "not carried: attachments" not in note
    assert transform._attachment_count(produced_pdf(ctx, result)) == 2
    ctx, result = h.transform(
        [src], [{"op": "attachments", "action": "strip"}]
    )
    note = result["data"]["op_report"][0]["note"]
    assert "1 attachments, 1 associated-file entries" in note
    ctx, result = h.sanitize(src, ["embedded_files"])
    assert result["data"]["removed_counts"]["embedded_files"] == 2
    counts, _ = sanitize._inventory(produced_pdf(ctx, result))
    assert counts["embedded_files"] == 0

    # Nested-Kids JavaScript tree: two scripts count two.
    pdf = pikepdf.open(io.BytesIO(make_pdf(1)))

    def script(text):
        return pdf.make_indirect(pikepdf.Dictionary(
            S=pikepdf.Name.JavaScript,
            JS=pikepdf.String(text),
        ))

    pdf.Root.Names = pikepdf.Dictionary(
        JavaScript=_nested_tree(pdf, [
            (pikepdf.String("one"), script("app.alert(1)")),
            (pikepdf.String("two"), script("app.alert(2)")),
        ])
    )
    data = _save_pdf(pdf)
    counts, _ = sanitize._inventory(pikepdf.open(io.BytesIO(data)))
    assert counts["javascript"] == 2
    src = h.add(data)
    ctx, result = h.sanitize(src, ["javascript"])
    assert result["data"]["removed_counts"]["javascript"] == 2
    counts, _ = sanitize._inventory(produced_pdf(ctx, result))
    assert counts["javascript"] == 0


def test_fix2_malformed_external_action_keys(h):
    pdf = pikepdf.open(io.BytesIO(make_pdf(1)))

    def annot_with_action(key):
        return pdf.make_indirect(pikepdf.Dictionary(
            Type=pikepdf.Name.Annot,
            Subtype=pikepdf.Name.Link,
            Rect=pikepdf.Array([0, 0, 10, 10]),
            A=pikepdf.Dictionary(**{key: pikepdf.String("target")}),
        ))

    pdf.pages[0].Annots = pikepdf.Array([
        annot_with_action("GoToR"),
        annot_with_action("SubmitForm"),
    ])
    pdf.pages[0].AA = pikepdf.Dictionary(
        O=pikepdf.Dictionary(ImportData=pikepdf.String("data.fdf"))
    )
    pdf.Root.OpenAction = pikepdf.Dictionary(
        GoToE=pikepdf.String("embedded.pdf")
    )
    data = _save_pdf(pdf)
    counts, extra = sanitize._inventory(
        pikepdf.open(io.BytesIO(data))
    )
    assert extra["external_actions"] == 4
    src = h.add(data)
    ctx, result = h.sanitize(src, ["metadata"])
    assert (
        "external_actions_present_not_stripped:4"
        in result["data"]["remaining_warnings"]
    )
    ctx, result = h.sanitize(src, ["javascript"])
    assert (
        "external_actions_removed:4"
        in result["data"]["remaining_warnings"]
    )
    pdf = produced_pdf(ctx, result)
    _, extra = sanitize._inventory(pdf)
    assert extra["external_actions"] == 0
    assert not any(
        key in obj
        for obj in transform._walk_dicts(pdf)
        for key in (
            "/GoToR", "/GoToE", "/SubmitForm", "/ImportData"
        )
    )


def test_fix2_unused_encrypted_merge_source_does_not_block(h):
    encrypted = h.add(encrypted_pdf())
    plain1 = h.add(make_pdf(1))
    plain2 = h.add(make_pdf(2))
    ctx, result = h.transform(
        [encrypted, plain1, plain2],
        [{"op": "merge", "source_indices": [1, 2]}],
    )
    assert result["data"]["page_count_after"] == 3
    assert not produced_pdf(ctx, result).is_encrypted
    # Invalid indices report validation, not a password error
    # from the encrypted source the merge would never use.
    with pytest.raises(Exception) as exc:
        h.transform(
            [encrypted, plain1],
            [{"op": "merge", "source_indices": [1, 9]}],
        )
    assert exc.value.error_code == "validation_failed"


def _deep_tree(pdf, pairs, depth, leaf_key="Names"):
    """Name/number tree whose leaf sits ``depth`` /Kids levels down."""
    leaf = []
    for key, value in pairs:
        leaf.extend([key, value])
    node = pdf.make_indirect(
        pikepdf.Dictionary(**{leaf_key: pikepdf.Array(leaf)})
    )
    for _ in range(depth):
        node = pdf.make_indirect(
            pikepdf.Dictionary(Kids=pikepdf.Array([node]))
        )
    return pikepdf.Dictionary(Kids=pikepdf.Array([node]))


def _oc_secret_pdf(off=True, listed=True):
    """OFF (or ON) layer hiding marked content + an annotation."""
    pdf = pikepdf.open(io.BytesIO(make_pdf(2)))
    ocg = pdf.make_indirect(pikepdf.Dictionary(
        Type=pikepdf.Name.OCG, Name=pikepdf.String("secret layer")
    ))
    default = pikepdf.Dictionary(
        BaseState=pikepdf.Name.ON,
        OFF=pikepdf.Array([ocg]) if off else pikepdf.Array([]),
        ON=pikepdf.Array([]) if off else pikepdf.Array([ocg]),
    )
    pdf.Root.OCProperties = pikepdf.Dictionary(
        OCGs=pikepdf.Array([ocg]) if listed else pikepdf.Array([]),
        D=default,
    )
    page = pdf.pages[0]
    page.Resources.Properties = pikepdf.Dictionary(OC1=ocg)
    page.Contents = pdf.make_stream(
        b"BT /F1 24 Tf 72 720 Td (Visible) Tj ET "
        b"/OC /OC1 BDC BT /F1 24 Tf 72 680 Td "
        b"(SECRET-CONTENT) Tj ET EMC"
    )
    annot = pdf.make_indirect(pikepdf.Dictionary(
        Type=pikepdf.Name.Annot,
        Subtype=pikepdf.Name.Text,
        Rect=pikepdf.Array([10, 10, 110, 40]),
        Contents=pikepdf.String("SECRET-ANNOT"),
        F=4,
        OC=ocg,
    ))
    page.Annots = pikepdf.Array([annot])
    return _save_pdf(pdf)


def test_fix3_hidden_oc_rebuild_ops_refused(h):
    # OFF layer: every rebuild op drops /OCProperties and would
    # expose the hidden content/annotation -- refused, exactly
    # like sanitize hidden_layers.
    src = h.add(_oc_secret_pdf(off=True))
    plain = h.add(make_pdf(1))
    rebuild_ops = [
        ([src, plain], [{"op": "merge"}]),
        ([src], [{"op": "split", "mode": "by_pages"}]),
        ([src], [{"op": "resize", "paper_size": "A4"}]),
        ([src], [{"op": "n_up", "per_sheet": 2}]),
        ([src], [{"op": "booklet"}]),
    ]
    for sources, ops in rebuild_ops:
        with pytest.raises(Exception) as exc:
            h.transform(sources, ops)
        assert exc.value.error_code == "validation_failed", ops
        assert "hidden" in exc.value.message
        assert "visible" in exc.value.message
    # Unevaluable membership dict (/VE over a layer whose
    # state cannot be established: /BaseState /Unchanged with
    # no /ON or /OFF entry): also refused.
    pdf = pikepdf.open(io.BytesIO(_oc_secret_pdf(off=False)))
    ocg = list(pdf.Root.OCProperties.OCGs)[0]
    pdf.Root.OCProperties = pikepdf.Dictionary(
        OCGs=pikepdf.Array([ocg]),
        D=pikepdf.Dictionary(BaseState=pikepdf.Name.Unchanged),
    )
    ocmd = pdf.make_indirect(pikepdf.Dictionary(
        Type=pikepdf.Name.OCMD,
        VE=pikepdf.Array([pikepdf.Name.And, ocg]),
    ))
    list(pdf.pages[0].Annots)[0].OC = ocmd
    src = h.add(_save_pdf(pdf))
    with pytest.raises(Exception) as exc:
        h.transform([src, plain], [{"op": "merge"}])
    assert exc.value.error_code == "validation_failed"
    assert "hidden" in exc.value.message
    # An unused hidden source does not block merging the rest.
    hidden = h.add(_oc_secret_pdf(off=True))
    plain2 = h.add(make_pdf(2))
    ctx, result = h.transform(
        [hidden, plain, plain2],
        [{"op": "merge", "source_indices": [1, 2]}],
    )
    assert result["data"]["page_count_after"] == 3
    # Visible-only layers: rebuild proceeds, OC properties are
    # disclosed as not carried, content stays visible.
    src = h.add(_oc_secret_pdf(off=False))
    ctx, result = h.transform([src, plain], [{"op": "merge"}])
    note = result["data"]["op_report"][0]["note"]
    assert "OC properties" in note
    merged = produced_pdf(ctx, result)
    assert "/OCProperties" not in merged.Root
    assert b"SECRET-CONTENT" in _all_stream_bytes(merged)
    ctx, result = h.transform(
        [src], [{"op": "resize", "paper_size": "A4"}]
    )
    assert "OC properties" in result["data"]["op_report"][0]["note"]


def test_fix3_deep_trees_and_outline(h):
    # 70-deep EmbeddedFiles tree: counts one in both modules,
    # merge discloses the drop, sanitize strips it.
    pdf = pikepdf.open(io.BytesIO(make_pdf(2)))
    pdf.Root.Names = pikepdf.Dictionary(
        EmbeddedFiles=_deep_tree(
            pdf,
            [(pikepdf.String("deep.txt"), _filespec(pdf, "deep.txt"))],
            70,
        )
    )
    data = _save_pdf(pdf)
    assert transform._attachment_count(
        pikepdf.open(io.BytesIO(data))
    ) == 1
    counts, _ = sanitize._inventory(pikepdf.open(io.BytesIO(data)))
    assert counts["attachments"] == 1
    assert counts["embedded_files"] == 1
    src = h.add(data)
    plain = h.add(make_pdf(1))
    ctx, result = h.transform([src, plain], [{"op": "merge"}])
    assert "attachments (1)" in result["data"]["op_report"][0]["note"]
    ctx, result = h.sanitize(src, ["embedded_files"])
    assert result["data"]["removed_counts"]["embedded_files"] == 1
    counts, _ = sanitize._inventory(produced_pdf(ctx, result))
    assert counts["embedded_files"] == 0

    # 70-deep PageLabels tree: labels carry through merge/split
    # instead of being silently lost as "carried".
    pdf = pikepdf.open(io.BytesIO(make_pdf(4)))
    pdf.Root.PageLabels = _deep_tree(
        pdf,
        [
            (0, pikepdf.Dictionary(S=pikepdf.Name("/r"), St=1)),
            (2, pikepdf.Dictionary(S=pikepdf.Name("/D"), St=10)),
        ],
        70,
        leaf_key="Nums",
    )
    src = h.add(_save_pdf(pdf))
    ctx, result = h.transform([src, plain], [{"op": "merge"}])
    assert transform._page_label_entries(produced_pdf(ctx, result)) == [
        (0, {"S": "/r", "St": 1}),
        (2, {"S": "/D", "St": 10}),
    ]
    ctx, result = h.transform(
        [src],
        [{"op": "split", "mode": "by_ranges", "ranges": ["3-4"]}],
    )
    assert transform._page_label_entries(produced_pdf(ctx, result)) == [
        (0, {"S": "/D", "St": 10})
    ]

    # 70-deep JavaScript tree: one script counts exactly one.
    pdf = pikepdf.open(io.BytesIO(make_pdf(1)))
    script = pdf.make_indirect(pikepdf.Dictionary(
        S=pikepdf.Name.JavaScript,
        JS=pikepdf.String("app.alert('deep')"),
    ))
    pdf.Root.Names = pikepdf.Dictionary(
        JavaScript=_deep_tree(
            pdf, [(pikepdf.String("x"), script)], 70
        )
    )
    data = _save_pdf(pdf)
    counts, _ = sanitize._inventory(pikepdf.open(io.BytesIO(data)))
    assert counts["javascript"] == 1
    src = h.add(data)
    ctx, result = h.sanitize(src, ["javascript"])
    assert result["data"]["removed_counts"]["javascript"] == 1

    # Cyclic /Kids: one file / one script counts one, not two.
    pdf = pikepdf.open(io.BytesIO(make_pdf(1)))
    node = pdf.make_indirect(pikepdf.Dictionary(
        Names=pikepdf.Array([
            pikepdf.String("a.txt"), _filespec(pdf, "a.txt"),
        ])
    ))
    node.Kids = pikepdf.Array([node])
    pdf.Root.Names = pikepdf.Dictionary(
        EmbeddedFiles=pikepdf.Dictionary(Kids=pikepdf.Array([node]))
    )
    data = _save_pdf(pdf)
    assert transform._attachment_count(
        pikepdf.open(io.BytesIO(data))
    ) == 1
    counts, _ = sanitize._inventory(pikepdf.open(io.BytesIO(data)))
    assert counts["attachments"] == 1
    assert counts["embedded_files"] == 1
    pdf = pikepdf.open(io.BytesIO(make_pdf(1)))
    script = pdf.make_indirect(pikepdf.Dictionary(
        S=pikepdf.Name.JavaScript,
        JS=pikepdf.String("app.alert('cyc')"),
    ))
    node = pdf.make_indirect(pikepdf.Dictionary(
        Names=pikepdf.Array([pikepdf.String("x"), script])
    ))
    node.Kids = pikepdf.Array([node])
    pdf.Root.Names = pikepdf.Dictionary(
        JavaScript=pikepdf.Dictionary(Kids=pikepdf.Array([node]))
    )
    counts, _ = sanitize._inventory(
        pikepdf.open(io.BytesIO(_save_pdf(pdf)))
    )
    assert counts["javascript"] == 1

    # 1500-deep outline: reads and writes in full, dropped=0.
    pdf = pikepdf.open(io.BytesIO(make_pdf(2)))
    entries = [(f"L{i}", 0, i) for i in range(1500)]
    transform._set_outline(pdf, entries)
    data = _save_pdf(pdf)
    read, dropped = transform._outline_entries_detailed(
        pikepdf.open(io.BytesIO(data))
    )
    assert len(read) == 1500
    assert dropped == 0
    assert read[-1] == ("L1499", 0, 1499, False)
    src = h.add(data)
    ctx, result = h.transform([src, plain], [{"op": "merge"}])
    read, dropped = transform._outline_entries_detailed(
        produced_pdf(ctx, result)
    )
    assert len(read) == 1500
    assert dropped == 0


def test_fix3_optimize_decode_skipped(h):
    from PIL import Image

    # Deterministic noise so a recompress would shrink the
    # stream; /Decode inverts every channel.
    raw = bytes((i * 37 + (i >> 3)) % 256 for i in range(400 * 400 * 3))
    pil = Image.frombytes("RGB", (400, 400), raw)
    buf = io.BytesIO()
    pil.save(buf, format="JPEG", quality=95)
    jpeg = buf.getvalue()
    pdf = pikepdf.open(io.BytesIO(make_pdf(1)))
    image = pdf.make_stream(jpeg)
    image.Type = pikepdf.Name.XObject
    image.Subtype = pikepdf.Name.Image
    image.Width = 400
    image.Height = 400
    image.ColorSpace = pikepdf.Name.DeviceRGB
    image.BitsPerComponent = 8
    image.Filter = pikepdf.Name.DCTDecode
    image.Decode = pikepdf.Array([1, 0, 1, 0, 1, 0])
    image = pdf.make_indirect(image)
    page = pdf.pages[0]
    page.Resources.XObject = pikepdf.Dictionary(Im1=image)
    page.Contents = pdf.make_stream(b"q 400 0 0 400 0 0 cm /Im1 Do Q")
    data = _save_pdf(pdf)
    opened = pikepdf.open(io.BytesIO(data))
    before = pikepdf.PdfImage(
        opened.pages[0].Resources.XObject.Im1
    ).as_pil_image().tobytes()
    src = h.add(data)
    ctx, result = h.transform(
        [src], [{"op": "optimize", "profile": "balanced"}]
    )
    note = result["data"]["op_report"][0]["note"]
    assert "1 /Decode images skipped" in note
    assert "0 images recompressed" in note
    out = produced_pdf(ctx, result)
    out_image = out.pages[0].Resources.XObject.Im1
    # Untouched: /Decode retained, stream bytes and decoded
    # pixels identical (no double inversion).
    assert [float(v) for v in out_image.Decode] == [1, 0, 1, 0, 1, 0]
    assert out_image.read_raw_bytes() == jpeg
    after = pikepdf.PdfImage(out_image).as_pil_image().tobytes()
    assert after == before


def test_fix3_attachment_accounting_survival(h):
    plain = h.add(make_pdf(1))
    # Page /AF only: survives merge, disclosed as carried.
    pdf = pikepdf.open(io.BytesIO(make_pdf(1)))
    pdf.pages[0].AF = pikepdf.Array([_filespec(pdf, "page.txt")])
    src = h.add(_save_pdf(pdf))
    ctx, result = h.transform([src, plain], [{"op": "merge"}])
    note = result["data"]["op_report"][0]["note"]
    assert "page/annotation attachments carried (1)" in note
    assert "not carried: attachments" not in note
    assert transform._attachment_count(produced_pdf(ctx, result)) == 1
    # Catalog /AF only: does not survive, disclosed not carried.
    pdf = pikepdf.open(io.BytesIO(make_pdf(1)))
    pdf.Root.AF = pikepdf.Array([_filespec(pdf, "catalog.txt")])
    src = h.add(_save_pdf(pdf))
    ctx, result = h.transform([src, plain], [{"op": "merge"}])
    note = result["data"]["op_report"][0]["note"]
    assert "attachments (1)" in note
    assert "carried (1)" not in note
    assert transform._attachment_count(produced_pdf(ctx, result)) == 0
    # Split: page /AF on an excluded page does not carry; on an
    # included page it does.
    pdf = pikepdf.open(io.BytesIO(make_pdf(2)))
    pdf.pages[1].AF = pikepdf.Array([_filespec(pdf, "p2.txt")])
    src = h.add(_save_pdf(pdf))
    ctx, result = h.transform(
        [src],
        [{"op": "split", "mode": "by_ranges", "ranges": ["1"]}],
    )
    note = result["data"]["op_report"][0]["note"]
    assert "attachments (1)" in note
    assert transform._attachment_count(produced_pdf(ctx, result)) == 0
    ctx, result = h.transform(
        [src],
        [{"op": "split", "mode": "by_ranges", "ranges": ["2"]}],
    )
    note = result["data"]["op_report"][0]["note"]
    assert "page/annotation attachments carried (1)" in note
    assert transform._attachment_count(produced_pdf(ctx, result)) == 1
    # Resize: page /AF drops with the form placement.
    ctx, result = h.transform(
        [src], [{"op": "resize", "paper_size": "A4"}]
    )
    note = result["data"]["op_report"][0]["note"]
    assert "attachments (1)" in note
    assert transform._attachment_count(produced_pdf(ctx, result)) == 0

    # FileAttachment-shell-only: counts one in both modules,
    # merge carries and discloses it, strip removes it.
    pdf = pikepdf.open(io.BytesIO(make_pdf(1)))
    shell = pdf.make_indirect(pikepdf.Dictionary(
        Type=pikepdf.Name.Annot,
        Subtype=pikepdf.Name.FileAttachment,
        Rect=pikepdf.Array([0, 0, 10, 10]),
        FS=_filespec(pdf, "shell-only.txt"),
    ))
    pdf.pages[0].Annots = pikepdf.Array([shell])
    data = _save_pdf(pdf)
    assert transform._attachment_count(
        pikepdf.open(io.BytesIO(data))
    ) == 1
    counts, _ = sanitize._inventory(pikepdf.open(io.BytesIO(data)))
    assert counts["embedded_files"] == 1
    src = h.add(data)
    ctx, result = h.transform([src, plain], [{"op": "merge"}])
    note = result["data"]["op_report"][0]["note"]
    assert "page/annotation attachments carried (1)" in note
    merged = produced_pdf(ctx, result)
    assert transform._attachment_count(merged) == 1
    assert b"data-shell-only" in _all_stream_bytes(merged)
    ctx, result = h.transform(
        [src], [{"op": "attachments", "action": "strip"}]
    )
    note = result["data"]["op_report"][0]["note"]
    assert "1 FileAttachment shell attachments also removed" in note
    assert result["data"]["op_report"][0]["pages_affected"] == 1
    stripped = produced_pdf(ctx, result)
    assert transform._attachment_count(stripped) == 0
    assert list(stripped.pages[0].get("/Annots", [])) == []
    assert b"data-shell-only" not in _all_stream_bytes(stripped)


def test_fix3_note_disclosures_complete_within_schema(h):
    # Worst case: encrypted all-features merge and split. The
    # note must fit the schema's 512 chars with every drop
    # either named in its own per-item clause or counted in
    # the omission marker -- never the whole not-carried list
    # dropped as "+1 clauses omitted" while descriptive
    # clauses are kept.
    def full_pdf(title, with_attachment):
        pdf = pikepdf.open(io.BytesIO(make_pdf(2)))
        pdf.docinfo["/Title"] = title
        # Duplicate label start: usable labels carry and the
        # superseded entry is a malformed-labels drop.
        pdf.Root.PageLabels = pikepdf.Dictionary(Nums=pikepdf.Array([
            0, pikepdf.Dictionary(S=pikepdf.Name("/D"), St=1),
            0, pikepdf.Dictionary(S=pikepdf.Name("/D"), St=1),
        ]))
        # Page /AF carries with the page (accounting clause).
        pdf.pages[0].AF = pikepdf.Array([_filespec(pdf, "page.txt")])
        ocg = pdf.make_indirect(pikepdf.Dictionary(
            Type=pikepdf.Name.OCG, Name=pikepdf.String("visible")
        ))
        pdf.Root.OCProperties = pikepdf.Dictionary(
            OCGs=pikepdf.Array([ocg]),
            D=pikepdf.Dictionary(
                BaseState=pikepdf.Name.ON,
                ON=pikepdf.Array([ocg]),
            ),
        )
        names = pikepdf.Dictionary(
            Dests=pikepdf.Dictionary(Names=pikepdf.Array([
                pikepdf.String("x"),
                pikepdf.Array([pdf.pages[0].obj, pikepdf.Name.Fit]),
            ]))
        )
        if with_attachment:
            names.EmbeddedFiles = pikepdf.Dictionary(
                Names=pikepdf.Array([
                    pikepdf.String("a.txt"),
                    _filespec(pdf, "a.txt"),
                ])
            )
        pdf.Root.Names = names
        pdf.Root.OpenAction = pikepdf.Array([
            pdf.pages[0].obj, pikepdf.Name.Fit,
        ])
        # AA JavaScript (fix5) and document-level name-tree
        # JavaScript (fix6) + a visible OCG would be hidden/
        # unevaluable and merge would refuse, so the
        # all-features note fixture uses a GoTo AA action and
        # a Dests name tree; the name-tree drop is disclosed.
        pdf.Root.AA = pikepdf.Dictionary(O=pikepdf.Dictionary(
            S=pikepdf.Name.GoTo,
            D=pikepdf.Array([pdf.pages[0].obj, pikepdf.Name.Fit]),
        ))
        pdf.Root.ViewerPreferences = pikepdf.Dictionary(
            HideToolbar=True
        )
        pdf.Root.StructTreeRoot = pikepdf.Dictionary(
            Type=pikepdf.Name.StructTreeRoot
        )
        pdf.Root.MarkInfo = pikepdf.Dictionary(Marked=True)
        pdf.Root.PieceInfo = pikepdf.Dictionary(
            App=pikepdf.Dictionary(Private=pikepdf.String("x"))
        )
        pdf.Root.Collection = pikepdf.Dictionary(
            Type=pikepdf.Name.Collection
        )
        pdf.Root.SpiderInfo = pikepdf.Dictionary(V=1)
        pdf.Root.Lang = pikepdf.String("en")
        pdf.Root.PageMode = pikepdf.Name.UseOutlines
        pdf.Root.Threads = pikepdf.Array([])
        pdf.Root.URI = pikepdf.Dictionary(
            Base=pikepdf.String("https://example.invalid/")
        )
        return pdf

    first = full_pdf("First", with_attachment=True)
    with first.open_outline() as outline:
        outline.root.append(pikepdf.OutlineItem("Chapter", 0))
    # A non-page (URI) bookmark alongside the good one.
    items = []
    for title, extra in (
        ("Chapter", {"Dest": pikepdf.Array([
            first.pages[0].obj, pikepdf.Name.Fit,
        ])}),
        ("Later", {"Dest": pikepdf.Array([
            first.pages[1].obj, pikepdf.Name.Fit,
        ])}),
        ("Web", {"A": pikepdf.Dictionary(
            S=pikepdf.Name.URI,
            URI=pikepdf.String("https://example.invalid"),
        )}),
    ):
        item = pikepdf.Dictionary(Title=pikepdf.String(title))
        for key, value in extra.items():
            item["/" + key] = value
        items.append(first.make_indirect(item))
    outlines = first.make_indirect(pikepdf.Dictionary(
        Type=pikepdf.Name.Outlines,
        First=items[0], Last=items[-1], Count=len(items),
    ))
    for position, item in enumerate(items):
        item.Parent = outlines
        if position:
            item.Prev = items[position - 1]
        if position + 1 < len(items):
            item.Next = items[position + 1]
    first.Root.Outlines = outlines
    second = full_pdf("Second", with_attachment=True)

    def encrypted(pdf):
        buf = io.BytesIO()
        pdf.save(
            buf,
            encryption=pikepdf.Encryption(
                owner="owner-pw", user="user-pw", R=6
            ),
        )
        return buf.getvalue()

    src1 = h.add(encrypted(first))
    src2 = h.add(encrypted(second))
    ctx, result = h.transform(
        [src1, src2],
        [{"op": "merge"}],
        secrets={"pw": "user-pw"},
        password_ref="pw",
    )
    doc_level_drops = [
        "name trees", "OC properties", "open action",
        "AA actions", "viewer prefs", "struct tree", "mark info",
        "piece info", "collection", "web capture", "language",
        "page mode", "threads", "base URI",
    ]

    def assert_named_or_counted(note, drops, descriptive):
        assert len(note) <= 512, note
        missing = [
            drop for drop in drops
            if f"not carried: {drop}" not in note
        ]
        omitted = 0
        for clause in note.split("; "):
            if clause.startswith("+") and clause.endswith(
                "clauses omitted"
            ):
                omitted = int(clause[1:].split(" ")[0])
        # Every drop is named or counted in the omission
        # marker; most are named, and no descriptive clause
        # survives while a drop goes unnamed.
        assert omitted >= len(missing), (missing, note)
        assert len(missing) < len(drops) // 2, (missing, note)
        if missing:
            for clause in descriptive:
                assert clause not in note, (clause, note)
        return missing

    note = result["data"]["op_report"][0]["note"]
    assert "other owner passwords dropped" in note
    assert_named_or_counted(
        note,
        [
            "malformed page-label entries (1)",
            "other-source page labels",
            "other-source metadata",
            "attachments (2)",
            "bookmarks with non-page destinations (1)",
        ] + doc_level_drops,
        descriptive=[
            "page labels and metadata carried from source 0",
            "bookmarks carried",
        ],
    )

    # The same all-features document split to one part: the
    # outside-part bookmark and every other drop is likewise
    # named or counted within the schema limit.
    ctx, result = h.transform(
        [src1],
        [{"op": "split", "mode": "by_ranges", "ranges": ["1"]}],
        secrets={"pw": "user-pw"},
        password_ref="pw",
    )
    note = result["data"]["op_report"][0]["note"]
    assert_named_or_counted(
        note,
        [
            "attachments (1)",
            "bookmarks with non-page destinations (1)",
            "bookmarks outside split parts (1)",
            "malformed page-label entries (1)",
        ] + doc_level_drops,
        descriptive=[
            "page labels, metadata, outlines carried into each part",
        ],
    )

    # _fit_note itself: disclosure clauses win over
    # descriptive ones, omission is disclosed with a count,
    # never a mid-word cut.
    long_note = "; ".join(
        ["pages 1->1", "a descriptive clause " * 10]
        + [f"not carried: disclosure {i}" for i in range(30)]
    )
    fitted = transform._fit_note(long_note)
    assert len(fitted) <= 512
    assert "clauses omitted" in fitted
    assert "not carried: disclosure 0" in fitted
    assert "descriptive" not in fitted
    fitted = transform._fit_note(
        "pages 1->1; bookmarks carried; "
        + "; ".join(f"not carried: drop{i}" for i in range(10)),
        limit=120,
    )
    assert len(fitted) <= 120
    assert "not carried: drop0" in fitted
    assert "bookmarks carried" not in fitted
    # An over-long first clause is cut at a word boundary with
    # an explicit truncation marker (and the omission count);
    # a single over-long clause likewise.
    fitted = transform._fit_note("word " * 200 + "; not carried: x")
    assert len(fitted) <= 512
    assert "...[truncated]" in fitted
    assert "+1 clauses omitted" in fitted
    fitted = transform._fit_note("word " * 200)
    assert len(fitted) <= 512
    assert fitted.endswith("...[truncated]")


def test_fix3_residuals_duplicate_labels_annots_link(h):
    plain = h.add(make_pdf(1))
    # Duplicate label start: structured handling (last wins,
    # superseded disclosed), never a TypeError from sorting.
    pdf = pikepdf.open(io.BytesIO(make_pdf(2)))
    pdf.Root.PageLabels = pikepdf.Dictionary(Nums=pikepdf.Array([
        0, pikepdf.Dictionary(S=pikepdf.Name("/D"), St=1),
        0, pikepdf.Dictionary(S=pikepdf.Name("/R"), St=5),
    ]))
    src = h.add(_save_pdf(pdf))
    ctx, result = h.transform([src, plain], [{"op": "merge"}])
    assert transform._page_label_entries(produced_pdf(ctx, result)) == [
        (0, {"S": "/R", "St": 5})
    ]
    note = result["data"]["op_report"][0]["note"]
    assert "malformed page-label entries (1)" in note

    # Non-dict /Annots entries: flatten/strip keep and disclose
    # them, sanitize counts and strips them -- never a crash.
    # (A wholly non-array /Annots is dropped by qpdf on open;
    # the in-memory guard is exercised directly below.)
    pdf = pikepdf.open(io.BytesIO(make_pdf(1)))
    pdf.pages[0].Annots = pikepdf.Name("/Bogus")
    assert transform._flatten_annotations(pdf)[6] == 1
    counts, _ = sanitize._inventory(pdf)
    assert counts["annotations"] == 1
    pdf = pikepdf.open(io.BytesIO(make_pdf(1)))
    annot = pdf.make_indirect(pikepdf.Dictionary(
        Type=pikepdf.Name.Annot,
        Subtype=pikepdf.Name.Text,
        Rect=pikepdf.Array([10, 10, 110, 40]),
        Contents=pikepdf.String("KEEP-ME-NOT"),
        F=4,
    ))
    pdf.pages[0].Annots = pikepdf.Array([
        pikepdf.Name("/Bogus"), pikepdf.String("x"), annot,
    ])
    src = h.add(_save_pdf(pdf))
    ctx, result = h.transform(
        [src], [{"op": "annotations", "action": "flatten"}]
    )
    note = result["data"]["op_report"][0]["note"]
    assert "2 malformed /Annots entries kept" in note
    out = produced_pdf(ctx, result)
    assert len(list(out.pages[0].Annots)) == 2
    ctx, result = h.transform(
        [src], [{"op": "annotations", "action": "strip"}]
    )
    assert "2 malformed /Annots entries kept" in (
        result["data"]["op_report"][0]["note"]
    )
    out = produced_pdf(ctx, result)
    assert len(list(out.pages[0].Annots)) == 2
    ctx, result = h.sanitize(src, ["annotations"])
    assert result["data"]["removed_counts"]["annotations"] == 3
    out = produced_pdf(ctx, result)
    assert "/Annots" not in out.pages[0]

    # Flattening a Link drops its URI action: disclosed.
    pdf = pikepdf.open(io.BytesIO(make_pdf(1)))
    link = pdf.make_indirect(pikepdf.Dictionary(
        Type=pikepdf.Name.Annot,
        Subtype=pikepdf.Name.Link,
        Rect=pikepdf.Array([10, 10, 110, 40]),
        F=4,
        A=pikepdf.Dictionary(
            S=pikepdf.Name.URI,
            URI=pikepdf.String("https://example.invalid/secret"),
        ),
    ))
    pdf.pages[0].Annots = pikepdf.Array([link])
    src = h.add(_save_pdf(pdf))
    ctx, result = h.transform(
        [src], [{"op": "annotations", "action": "flatten"}]
    )
    note = result["data"]["op_report"][0]["note"]
    assert "1 link annotations flattened" in note
    assert "actions (e.g. URI) are not carried" in note
    out = produced_pdf(ctx, result)
    assert list(out.pages[0].get("/Annots", [])) == []
    assert b"example.invalid" not in _all_stream_bytes(out)


# --- U2.5 fix4: SetOCGState auto actions, note fitting,
# carried-attachment accounting, closed outlines ---


def _setocg_action(pdf, mode):
    ocg = list(pdf.Root.OCProperties.OCGs)[0]
    return pikepdf.Dictionary(
        S=pikepdf.Name.SetOCGState,
        State=pikepdf.Array([pikepdf.Name("/" + mode), ocg]),
    )


def test_fix4_setocgstate_auto_action_hidden(h):
    plain = h.add(make_pdf(1))

    def variant(mutate):
        pdf = pikepdf.open(io.BytesIO(_oc_secret_pdf(off=False)))
        mutate(pdf)
        return h.add(_save_pdf(pdf))

    # Default-/ON layer turned OFF by the catalog /OpenAction:
    # hidden in the shared inventory, so merge/split and the
    # sanitize hidden_layers strip all refuse instead of
    # exposing the secret annotation with a dangling /OC.
    src = variant(
        lambda pdf: setattr(
            pdf.Root, "OpenAction", _setocg_action(pdf, "OFF")
        )
    )
    counts, extra = sanitize._inventory(
        pikepdf.open(io.BytesIO(_oc_secret_pdf(off=False)))
    )
    assert extra["hidden_off_layers"] == 0
    pdf = pikepdf.open(io.BytesIO(_oc_secret_pdf(off=False)))
    pdf.Root.OpenAction = _setocg_action(pdf, "OFF")
    data = _save_pdf(pdf)
    counts, extra = sanitize._inventory(pikepdf.open(io.BytesIO(data)))
    assert extra["hidden_off_layers"] >= 1
    for sources, ops in (
        ([src, plain], [{"op": "merge"}]),
        ([src], [{"op": "split", "mode": "by_pages"}]),
        ([src], [{"op": "resize", "paper_size": "A4"}]),
        ([src], [{"op": "n_up", "per_sheet": 2}]),
    ):
        with pytest.raises(Exception) as exc:
            h.transform(sources, ops)
        assert exc.value.error_code == "validation_failed", ops
        assert "hidden" in exc.value.message
        assert "SetOCGState" in exc.value.message
    with pytest.raises(Exception) as exc:
        h.sanitize(src, ["hidden_layers"])
    assert exc.value.error_code == "validation_failed"
    assert "SetOCGState" in exc.value.message

    # /Toggle from a page /AA /O trigger, and /OFF reached
    # through a /Next chain from a /GoTo /OpenAction.
    def page_aa_toggle(pdf):
        pdf.pages[0].AA = pikepdf.Dictionary(
            O=_setocg_action(pdf, "Toggle")
        )

    def next_chain_off(pdf):
        pdf.Root.OpenAction = pikepdf.Dictionary(
            S=pikepdf.Name.GoTo,
            D=pikepdf.Array([pdf.pages[0].obj, pikepdf.Name.Fit]),
            Next=pikepdf.Array([_setocg_action(pdf, "OFF")]),
        )

    for mutate in (page_aa_toggle, next_chain_off):
        src = variant(mutate)
        with pytest.raises(Exception) as exc:
            h.transform([src, plain], [{"op": "merge"}])
        assert exc.value.error_code == "validation_failed"
        with pytest.raises(Exception) as exc:
            h.sanitize(src, ["hidden_layers"])
        assert exc.value.error_code == "validation_failed"

    # Unevaluable chains fail closed: unknown /State mode,
    # missing /State, malformed /Next, malformed /AA.
    def bad_mode(pdf):
        ocg = list(pdf.Root.OCProperties.OCGs)[0]
        pdf.Root.OpenAction = pikepdf.Dictionary(
            S=pikepdf.Name.SetOCGState,
            State=pikepdf.Array([pikepdf.Name.Bogus, ocg]),
        )

    def missing_state(pdf):
        pdf.Root.OpenAction = pikepdf.Dictionary(
            S=pikepdf.Name.SetOCGState
        )

    def bad_next(pdf):
        pdf.Root.OpenAction = pikepdf.Dictionary(
            S=pikepdf.Name.GoTo,
            D=pikepdf.Array([pdf.pages[0].obj, pikepdf.Name.Fit]),
            Next=pikepdf.String("nowhere"),
        )

    def bad_aa(pdf):
        pdf.pages[0].AA = pikepdf.Name.Bogus

    for mutate in (bad_mode, missing_state, bad_next, bad_aa):
        src = variant(mutate)
        with pytest.raises(Exception) as exc:
            h.transform([src, plain], [{"op": "merge"}])
        assert exc.value.error_code == "validation_failed", mutate
        assert "hidden" in exc.value.message

    # /ON-only auto action hides nothing: merge passes with OC
    # properties disclosed not carried, and the sanitize
    # hidden_layers strip passes with no residue from the
    # action's operand reference.
    src = variant(
        lambda pdf: setattr(
            pdf.Root, "OpenAction", _setocg_action(pdf, "ON")
        )
    )
    ctx, result = h.transform([src, plain], [{"op": "merge"}])
    note = result["data"]["op_report"][0]["note"]
    assert "not carried: OC properties" in note
    assert "/OCProperties" not in produced_pdf(ctx, result).Root
    ctx, result = h.sanitize(src, ["hidden_layers"])
    assert result["data"]["removed_counts"]["hidden_layers"] >= 1
    counts, extra = sanitize._inventory(produced_pdf(ctx, result))
    assert counts["hidden_layers"] == 0
    assert extra["hidden_off_layers"] == 0

    # A click-only /A SetOCGState action is not auto-executed:
    # the layer is visible until clicked, so merge passes.
    def click_only(pdf):
        link = pdf.make_indirect(pikepdf.Dictionary(
            Type=pikepdf.Name.Annot,
            Subtype=pikepdf.Name.Link,
            Rect=pikepdf.Array([10, 50, 110, 80]),
            F=4,
            A=_setocg_action(pdf, "OFF"),
        ))
        annots = list(pdf.pages[0].Annots) + [link]
        pdf.pages[0].Annots = pikepdf.Array(annots)

    src = variant(click_only)
    ctx, result = h.transform([src, plain], [{"op": "merge"}])
    assert result["data"]["page_count_after"] == 3

    # A named-destination /OpenAction executes no action and
    # does not make the visible layer unevaluable.
    src = variant(
        lambda pdf: setattr(
            pdf.Root, "OpenAction", pikepdf.String("chapter1")
        )
    )
    ctx, result = h.transform([src, plain], [{"op": "merge"}])
    assert result["data"]["page_count_after"] == 3

    # Flatten: the auto-action-hidden annotation is kept
    # hidden, never burned into visible page content.
    src = variant(
        lambda pdf: setattr(
            pdf.Root, "OpenAction", _setocg_action(pdf, "OFF")
        )
    )
    ctx, result = h.transform(
        [src], [{"op": "annotations", "action": "flatten"}]
    )
    note = result["data"]["op_report"][0]["note"]
    assert "hidden annotations kept hidden" in note
    out = produced_pdf(ctx, result)
    annots = list(out.pages[0].Annots)
    assert len(annots) == 1
    assert "/OC" in annots[0]


def test_fix4_carried_attachment_accounting(h):
    plain = h.add(make_pdf(1))
    # (a) Resize/n-up: page 1 carries /AF and is reached as a
    # non-page (a /GoTo destination from page 2's /AA) before
    # its own stack entry. The imposed form placement drops
    # page /AF, so the note must say not carried, actual 0 --
    # pre-marked page objgens keep the page rule.
    pdf = pikepdf.open(io.BytesIO(make_pdf(2)))
    pdf.pages[0].AF = pikepdf.Array([_filespec(pdf, "p1.txt")])
    pdf.pages[1].AA = pikepdf.Dictionary(
        O=pikepdf.Dictionary(
            S=pikepdf.Name.GoTo,
            D=pikepdf.Array([pdf.pages[0].obj, pikepdf.Name.Fit]),
        )
    )
    data = _save_pdf(pdf)
    opened = pikepdf.open(io.BytesIO(data))
    assert transform._carried_attachment_keys(
        opened, [0, 1], exclude_annots=True, collect_page_af=False
    ) == set()
    src = h.add(data)
    for ops in (
        [{"op": "resize", "paper_size": "A4"}],
        [{"op": "n_up", "per_sheet": 2}],
    ):
        ctx, result = h.transform([src], ops)
        note = result["data"]["op_report"][0]["note"]
        assert "not carried: attachments (1)" in note, note
        assert "attachments carried" not in note, note
        assert transform._attachment_count(
            produced_pdf(ctx, result)
        ) == 0

    # (b) Merge/split: /AF on a widget annotation's /Parent
    # field dict is copied with the page and carries; catalog
    # /AF (reached only through the page -> /Pages -> catalog
    # /Parent chain) still does not.
    pdf = pikepdf.open(io.BytesIO(make_pdf(1)))
    field = pdf.make_indirect(pikepdf.Dictionary(
        FT=pikepdf.Name.Tx,
        T=pikepdf.String("field"),
        AF=pikepdf.Array([_filespec(pdf, "field.txt")]),
        Kids=pikepdf.Array([]),
    ))
    widget = pdf.make_indirect(pikepdf.Dictionary(
        Type=pikepdf.Name.Annot,
        Subtype=pikepdf.Name.Widget,
        Rect=pikepdf.Array([10, 10, 110, 40]),
        F=4,
        Parent=field,
    ))
    field.Kids = pikepdf.Array([widget])
    pdf.pages[0].Annots = pikepdf.Array([widget])
    pdf.Root.AF = pikepdf.Array([_filespec(pdf, "catalog.txt")])
    src = h.add(_save_pdf(pdf))
    ctx, result = h.transform([src, plain], [{"op": "merge"}])
    note = result["data"]["op_report"][0]["note"]
    assert "page/annotation attachments carried (1)" in note, note
    assert "not carried: attachments (1)" in note, note
    merged = produced_pdf(ctx, result)
    assert transform._attachment_count(merged) == 1
    assert b"data-field" in _all_stream_bytes(merged)
    assert b"data-catalog" not in _all_stream_bytes(merged)
    ctx, result = h.transform(
        [src], [{"op": "split", "mode": "by_pages"}]
    )
    note = result["data"]["op_report"][0]["note"]
    assert "page/annotation attachments carried (1)" in note, note
    assert "not carried: attachments (1)" in note, note
    assert transform._attachment_count(produced_pdf(ctx, result)) == 1


def test_fix4_closed_outline_count_preserved(h):
    plain = h.add(make_pdf(1))
    pdf = pikepdf.open(io.BytesIO(make_pdf(3)))

    def item(title, page):
        return pdf.make_indirect(pikepdf.Dictionary(
            Title=pikepdf.String(title),
            Dest=pikepdf.Array([pdf.pages[page].obj, pikepdf.Name.Fit]),
        ))

    parent = item("Parent", 0)
    child1 = item("Child1", 1)
    child2 = item("Child2", 2)
    sibling = item("Sibling", 0)
    nephew = item("Nephew", 1)
    outlines = pdf.make_indirect(pikepdf.Dictionary(
        Type=pikepdf.Name.Outlines,
        First=parent, Last=sibling, Count=3,
    ))
    parent.Parent = outlines
    parent.Next = sibling
    parent.First = child1
    parent.Last = child2
    parent.Count = -2  # Closed subtree.
    child1.Parent = parent
    child1.Next = child2
    child2.Parent = parent
    child2.Prev = child1
    sibling.Parent = outlines
    sibling.Prev = parent
    sibling.First = nephew
    sibling.Last = nephew
    sibling.Count = 1  # Open subtree.
    nephew.Parent = sibling
    pdf.Root.Outlines = outlines
    data = _save_pdf(pdf)
    entries, dropped = transform._outline_entries_detailed(
        pikepdf.open(io.BytesIO(data))
    )
    assert dropped == 0
    assert entries == [
        ("Parent", 0, 0, True),
        ("Child1", 1, 1, False),
        ("Child2", 2, 1, False),
        ("Sibling", 0, 0, False),
        ("Nephew", 1, 1, False),
    ]
    src = h.add(data)

    # Merge preserves the closed sign and the visible root
    # count (Parent, Sibling, Nephew).
    ctx, result = h.transform([src, plain], [{"op": "merge"}])
    merged = produced_pdf(ctx, result)
    assert transform._outline_entries(merged) == entries
    assert int(merged.Root.Outlines.First.Count) == -2
    assert int(merged.Root.Outlines.Count) == 3

    # Split: Parent stays closed over the one child in the
    # part (Count -1), Sibling stays open.
    ctx, result = h.transform(
        [src],
        [{"op": "split", "mode": "by_ranges", "ranges": ["1-2"]}],
    )
    part = produced_pdf(ctx, result)
    assert transform._outline_entries(part) == [
        ("Parent", 0, 0, True),
        ("Child1", 1, 1, False),
        ("Sibling", 0, 0, False),
        ("Nephew", 1, 1, False),
    ]
    assert int(part.Root.Outlines.First.Count) == -1
    assert int(part.Root.Outlines.Count) == 3

    # Bookmarks append likewise preserves the closed sign.
    ctx, result = h.transform(
        [src],
        [{
            "op": "bookmarks", "action": "append",
            "items": [{"title": "New", "page": 1, "level": 0}],
        }],
    )
    out = produced_pdf(ctx, result)
    assert transform._outline_entries(out) == (
        entries + [("New", 0, 0, False)]
    )
    assert int(out.Root.Outlines.First.Count) == -2


# --- U2.5 fix5: excluded-page carried traversal, auto-JS/OC ---


def _link_to(pdf, src_index, dst_index):
    return pdf.make_indirect(pikepdf.Dictionary(
        Type=pikepdf.Name.Annot,
        Subtype=pikepdf.Name.Link,
        Rect=pikepdf.Array([10, 50, 110, 80]),
        F=4,
        P=pdf.pages[src_index].obj,
        Dest=pikepdf.Array([pdf.pages[dst_index].obj, pikepdf.Name.Fit]),
        A=pikepdf.Dictionary(
            S=pikepdf.Name.GoTo,
            D=pikepdf.Array([pdf.pages[dst_index].obj, pikepdf.Name.Fit]),
        ),
    ))


def _page_af_and_shell(pdf, index):
    pdf.pages[index].AF = pikepdf.Array([_filespec(pdf, "page.txt")])
    shell = pdf.make_indirect(pikepdf.Dictionary(
        Type=pikepdf.Name.Annot,
        Subtype=pikepdf.Name.FileAttachment,
        Rect=pikepdf.Array([10, 10, 30, 30]),
        F=4,
        FS=_filespec(pdf, "shell.txt"),
    ))
    pdf.pages[index].Annots = pikepdf.Array([shell])


def test_fix5_carried_attachments_excluded_page_link(h):
    # Split includes page 1 only; its Link /P//Dest/GoTo points
    # at excluded page 2, whose page /AF and FileAttachment
    # shell do not survive (actual 0). The carried walk must
    # not collect from or traverse into the excluded page.
    pdf = pikepdf.open(io.BytesIO(make_pdf(2)))
    _page_af_and_shell(pdf, 1)
    pdf.pages[0].Annots = pikepdf.Array([_link_to(pdf, 0, 1)])
    data = _save_pdf(pdf)
    opened = pikepdf.open(io.BytesIO(data))
    assert transform._carried_attachment_keys(opened, [0]) == set()
    src = h.add(data)
    ctx, result = h.transform(
        [src], [{"op": "split", "mode": "by_ranges", "ranges": ["1"]}]
    )
    note = result["data"]["op_report"][0]["note"]
    assert "not carried: attachments (2)" in note, note
    assert "attachments carried" not in note, note
    assert transform._attachment_count(produced_pdf(ctx, result)) == 0

    # Resize partial: page 1 is unselected (copied whole) and
    # links to selected page 2, which is imposed as a form
    # placement dropping its page /AF and shell (actual 0).
    # The unselected-pages carried call must not traverse
    # into the selected page and count them carried.
    pdf = pikepdf.open(io.BytesIO(make_pdf(2)))
    _page_af_and_shell(pdf, 1)
    pdf.pages[0].Annots = pikepdf.Array([_link_to(pdf, 0, 1)])
    data = _save_pdf(pdf)
    opened = pikepdf.open(io.BytesIO(data))
    assert transform._carried_attachment_keys(opened, [0]) == set()
    src = h.add(data)
    ctx, result = h.transform(
        [src], [{"op": "resize", "paper_size": "A4", "pages": "2"}]
    )
    note = result["data"]["op_report"][0]["note"]
    assert "not carried: attachments (2)" in note, note
    assert "attachments carried" not in note, note
    assert transform._attachment_count(produced_pdf(ctx, result)) == 0


def _js_action(pdf):
    return pdf.make_indirect(pikepdf.Dictionary(
        S=pikepdf.Name.JavaScript,
        JS=pikepdf.String(
            "this.getOCGs()[0].state = false;"
        ),
    ))


def test_fix5_auto_javascript_with_oc_hidden(h):
    plain = h.add(make_pdf(1))

    def variant(mutate, oc=True):
        base = _oc_secret_pdf(off=False) if oc else make_pdf(2)
        pdf = pikepdf.open(io.BytesIO(base))
        mutate(pdf)
        return h.add(_save_pdf(pdf))

    # Auto-executed JavaScript (catalog /OpenAction, page /AA)
    # coexisting with optional content is hidden/unevaluable:
    # arbitrary JS cannot be evaluated and getOCGs()[].state
    # = false hides a default-/ON layer, so the rebuild gate
    # and the sanitize hidden_layers strip refuse, and flatten
    # keeps the /OC annotation hidden.
    for mutate in (
        lambda pdf: setattr(pdf.Root, "OpenAction", _js_action(pdf)),
        lambda pdf: setattr(
            pdf.pages[0], "AA",
            pikepdf.Dictionary(O=_js_action(pdf)),
        ),
        lambda pdf: setattr(
            pdf.Root, "OpenAction",
            pikepdf.Dictionary(
                S=pikepdf.Name.GoTo,
                D=pikepdf.Array([pdf.pages[0].obj, pikepdf.Name.Fit]),
                Next=pikepdf.Array([_js_action(pdf)]),
            ),
        ),
    ):
        src = variant(mutate)
        counts, extra = sanitize._inventory(
            pikepdf.open(io.BytesIO(_oc_secret_pdf(off=False)))
        )
        assert extra["hidden_off_layers"] == 0
        with pytest.raises(Exception) as exc:
            h.transform([src, plain], [{"op": "merge"}])
        assert exc.value.error_code == "validation_failed"
        assert "hidden" in exc.value.message
        assert "JavaScript" in exc.value.message
        with pytest.raises(Exception) as exc:
            h.sanitize(src, ["hidden_layers"])
        assert exc.value.error_code == "validation_failed"
        assert "JavaScript" in exc.value.message

    src = variant(
        lambda pdf: setattr(pdf.Root, "OpenAction", _js_action(pdf))
    )
    ctx, result = h.transform(
        [src], [{"op": "annotations", "action": "flatten"}]
    )
    note = result["data"]["op_report"][0]["note"]
    assert "hidden annotations kept hidden" in note, note
    out = produced_pdf(ctx, result)
    annots = list(out.pages[0].Annots)
    assert len(annots) == 1
    assert "/OC" in annots[0]

    # Auto JavaScript without optional content is unaffected:
    # merge passes, the open action drop is disclosed.
    src = variant(
        lambda pdf: setattr(pdf.Root, "OpenAction", _js_action(pdf)),
        oc=False,
    )
    ctx, result = h.transform([src, plain], [{"op": "merge"}])
    note = result["data"]["op_report"][0]["note"]
    assert "not carried: open action" in note, note
    assert result["data"]["page_count_after"] == 3

    # Click-only JavaScript (/A) with optional content is not
    # auto-executed and does not hide the layer: merge passes.
    def click_js(pdf):
        link = pdf.make_indirect(pikepdf.Dictionary(
            Type=pikepdf.Name.Annot,
            Subtype=pikepdf.Name.Link,
            Rect=pikepdf.Array([10, 50, 110, 80]),
            F=4,
            A=_js_action(pdf),
        ))
        annots = list(pdf.pages[0].Annots) + [link]
        pdf.pages[0].Annots = pikepdf.Array(annots)

    src = variant(click_js)
    ctx, result = h.transform([src, plain], [{"op": "merge"}])
    assert result["data"]["page_count_after"] == 3


def test_fix5_residuals_note_tier_and_next_self_cycle(h):
    # "labels continue over other sources" is a disclosure
    # clause (numbering silently continuing), not accounting:
    # it outranks an accounting clause in _fit_note.
    fitted = transform._fit_note(
        "pages 1->1; encryption preserved here; "
        "labels continue over other sources; bookmarks carried",
        limit=80,
    )
    assert "labels continue over other sources" in fitted, fitted
    assert "encryption preserved" not in fitted, fitted

    # A /Next self-cycle is an unevaluable auto-action chain:
    # an /ON-only SetOCGState action pointing at itself counts
    # hidden/unevaluable instead of passing as evaluated.
    plain = h.add(make_pdf(1))
    pdf = pikepdf.open(io.BytesIO(_oc_secret_pdf(off=False)))
    action = pdf.make_indirect(_setocg_action(pdf, "ON"))
    action.Next = action
    pdf.Root.OpenAction = action
    data = _save_pdf(pdf)
    counts, extra = sanitize._inventory(pikepdf.open(io.BytesIO(data)))
    assert extra["hidden_off_layers"] >= 1
    src = h.add(data)
    with pytest.raises(Exception) as exc:
        h.transform([src, plain], [{"op": "merge"}])
    assert exc.value.error_code == "validation_failed"
    assert "hidden" in exc.value.message


# --- U2.5 fix6: document-level (name-tree) JavaScript ---


def _name_tree_js(pdf, tree):
    if "/Names" not in pdf.Root:
        pdf.Root.Names = pikepdf.Dictionary()
    pdf.Root.Names.JavaScript = tree


def test_fix6_name_tree_javascript_with_oc_hidden(h):
    plain = h.add(make_pdf(1))

    def variant(mutate, oc=True):
        base = _oc_secret_pdf(off=False) if oc else make_pdf(2)
        pdf = pikepdf.open(io.BytesIO(base))
        mutate(pdf)
        return h.add(_save_pdf(pdf))

    # Document-level JavaScript in the /Names/JavaScript name
    # tree executes on open, exactly like an /OpenAction or
    # /AA script: coexisting with optional content it is
    # hidden/unevaluable, so merge and the sanitize
    # hidden_layers strip refuse and flatten keeps the /OC
    # annotation hidden instead of exposing the layer once
    # /OCProperties (or the script) is gone. Values are seeded
    # through nested /Kids and their /Next//AA chains followed.
    def flat_tree(pdf):
        _name_tree_js(pdf, pikepdf.Dictionary(Names=pikepdf.Array([
            pikepdf.String("doc"), _js_action(pdf),
        ])))

    def nested_tree(pdf):
        _name_tree_js(pdf, _nested_tree(pdf, [
            (pikepdf.String("a"), pikepdf.Dictionary(
                S=pikepdf.Name.GoTo,
                D=pikepdf.Array([pdf.pages[0].obj, pikepdf.Name.Fit]),
            )),
            (pikepdf.String("b"), _js_action(pdf)),
        ]))

    def next_js(pdf):
        _name_tree_js(pdf, pikepdf.Dictionary(Names=pikepdf.Array([
            pikepdf.String("doc"),
            pikepdf.Dictionary(
                S=pikepdf.Name.GoTo,
                D=pikepdf.Array([pdf.pages[0].obj, pikepdf.Name.Fit]),
                Next=pikepdf.Array([_js_action(pdf)]),
            ),
        ])))

    def aa_js(pdf):
        _name_tree_js(pdf, pikepdf.Dictionary(Names=pikepdf.Array([
            pikepdf.String("doc"),
            pikepdf.Dictionary(
                S=pikepdf.Name.GoTo,
                D=pikepdf.Array([pdf.pages[0].obj, pikepdf.Name.Fit]),
                AA=pikepdf.Dictionary(O=_js_action(pdf)),
            ),
        ])))

    for mutate in (flat_tree, nested_tree, next_js, aa_js):
        src = variant(mutate)
        with pytest.raises(Exception) as exc:
            h.transform([src, plain], [{"op": "merge"}])
        assert exc.value.error_code == "validation_failed", mutate
        assert "hidden" in exc.value.message
        assert "JavaScript" in exc.value.message
        with pytest.raises(Exception) as exc:
            h.sanitize(src, ["hidden_layers"])
        assert exc.value.error_code == "validation_failed", mutate
        assert "JavaScript" in exc.value.message

    src = variant(flat_tree)
    ctx, result = h.transform(
        [src], [{"op": "annotations", "action": "flatten"}]
    )
    note = result["data"]["op_report"][0]["note"]
    assert "hidden annotations kept hidden" in note, note
    out = produced_pdf(ctx, result)
    annots = list(out.pages[0].Annots)
    assert len(annots) == 1
    assert "/OC" in annots[0]

    # A malformed JavaScript name tree cannot be proven to
    # hold no document script, so it fails closed the same
    # way: non-dict value, non-array /Kids or /Names, an odd
    # unpaired /Names entry, a non-dict tree, and a non-dict
    # /Names container all refuse with optional content.
    def bad_value(pdf):
        _name_tree_js(pdf, pikepdf.Dictionary(Names=pikepdf.Array([
            pikepdf.String("doc"), pikepdf.String("app.alert(1)"),
        ])))

    def bad_kids(pdf):
        _name_tree_js(pdf, pikepdf.Dictionary(
            Kids=pikepdf.Dictionary(Names=pikepdf.Array([
                pikepdf.String("doc"), _js_action(pdf),
            ])),
        ))

    def bad_names_leaf(pdf):
        _name_tree_js(pdf, pikepdf.Dictionary(
            Names=pikepdf.Dictionary(
                S=pikepdf.Name.JavaScript,
                JS=pikepdf.String("app.alert(1)"),
            ),
        ))

    def odd_names(pdf):
        _name_tree_js(pdf, pikepdf.Dictionary(Names=pikepdf.Array([
            pikepdf.String("doc"),
        ])))

    def bad_tree(pdf):
        _name_tree_js(pdf, pikepdf.String("doc"))

    def bad_names(pdf):
        pdf.Root.Names = pikepdf.Name.Bogus

    for mutate in (
        bad_value, bad_kids, bad_names_leaf, odd_names,
        bad_tree, bad_names,
    ):
        src = variant(mutate)
        with pytest.raises(Exception) as exc:
            h.transform([src, plain], [{"op": "merge"}])
        assert exc.value.error_code == "validation_failed", mutate
        assert "hidden" in exc.value.message
        with pytest.raises(Exception) as exc:
            h.sanitize(src, ["hidden_layers"])
        assert exc.value.error_code == "validation_failed", mutate

    # Name-tree JavaScript without optional content is
    # unaffected: merge passes with the name-tree drop
    # disclosed, and the hidden_layers strip passes.
    src = variant(flat_tree, oc=False)
    ctx, result = h.transform([src, plain], [{"op": "merge"}])
    note = result["data"]["op_report"][0]["note"]
    assert "not carried: name trees" in note, note
    assert result["data"]["page_count_after"] == 3
    ctx, result = h.sanitize(src, ["hidden_layers"])
    assert result["data"]["removed_counts"]["hidden_layers"] == 0

    # Click-only JavaScript (/A) with optional content is not
    # document-level and does not hide the layer: merge
    # passes and flatten burns the visible /OC annotation.
    def click_js(pdf):
        link = pdf.make_indirect(pikepdf.Dictionary(
            Type=pikepdf.Name.Annot,
            Subtype=pikepdf.Name.Link,
            Rect=pikepdf.Array([10, 50, 110, 80]),
            F=4,
            A=_js_action(pdf),
        ))
        annots = list(pdf.pages[0].Annots) + [link]
        pdf.pages[0].Annots = pikepdf.Array(annots)

    src = variant(click_js)
    ctx, result = h.transform([src, plain], [{"op": "merge"}])
    assert result["data"]["page_count_after"] == 3
    ctx, result = h.transform(
        [src], [{"op": "annotations", "action": "flatten"}]
    )
    note = result["data"]["op_report"][0]["note"]
    assert "hidden annotations kept hidden" not in note, note
    out = produced_pdf(ctx, result)
    assert list(out.pages[0].get("/Annots", [])) == []
