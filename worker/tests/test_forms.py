"""U3.2 form_inspect/form_fill tests: synthetic PDFs only.

Reproducible route (exact pins in worker/requirements-test.txt;
fontTools arrives transitively via pikepdf[pdfa] and is in the
doc-worker container lock):
    uv run --no-project --python 3.12 \\
        --with-requirements worker/requirements-test.txt \\
        python -m pytest worker/tests/test_forms.py -q

The dual-renderer proof (PDFium + Poppler pdftoppm/pdftotext) is
mandatory per plan v3 U3.2, so those tests assert the Poppler
binaries exist instead of skipping: both the vm-host host and the
doc-worker image ship poppler-utils.
"""

from __future__ import annotations

import hashlib
import io
import json
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest

import pikepdf  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "worker"))

from worker.ops import forms  # noqa: E402


@dataclass
class Ctx:
    args: dict[str, Any]
    staging_dir: Path
    tmp_dir: Path
    artifacts_dir: Path
    tool: str = "form_fill"
    secrets: dict[str, str] = field(default_factory=dict)
    models_dir: Path = Path("/nonexistent")
    cache_dir: Path = Path("/nonexistent")
    deadline_ms: int = 60000

    def progress(self, done, total, stage):
        pass


def make_ctx(tmp_path: Path, data: bytes, args: dict, tool="form_fill",
             secrets=None) -> tuple[Ctx, str]:
    digest = hashlib.sha256(data).hexdigest()
    artifact_id = f"sha256:{digest}"
    blob = tmp_path / "artifacts" / "sha256" / digest[:2] / digest
    blob.parent.mkdir(parents=True, exist_ok=True)
    blob.write_bytes(data)
    staging = tmp_path / "jobs" / "job_test1234" / "staging"
    staging.mkdir(parents=True, exist_ok=True)
    args = dict(args)
    for key in ("source", "template_artifact_id"):
        if args.get(key) == "ARTIFACT":
            args[key] = artifact_id
    ctx = Ctx(
        args=args, staging_dir=staging, tmp_dir=tmp_path / "tmp",
        artifacts_dir=tmp_path / "artifacts", tool=tool,
        secrets=secrets or {},
    )
    return ctx, artifact_id


def produced_bytes(ctx: Ctx, result: dict, role="output") -> bytes:
    for entry in result["produced_files"]:
        if entry["role"] == role:
            return (ctx.staging_dir / entry["rel_path"]).read_bytes()
    raise AssertionError(f"no produced file with role {role}")


def _stream(pdf, content=b"0 0 10 10 re S"):
    stream = pdf.make_stream(content)
    stream.Type = pikepdf.Name("/XObject")
    stream.Subtype = pikepdf.Name("/Form")
    stream.BBox = pikepdf.Array([0, 0, 20, 20])
    stream.Resources = pikepdf.Dictionary()
    return stream


def _widget_field(pdf, page, ft, name, rect, **extra):
    spec = {
        "FT": pikepdf.Name("/" + ft),
        "T": pikepdf.String(name),
        "Subtype": pikepdf.Name("/Widget"),
        "Rect": pikepdf.Array(list(rect)),
        "P": page.obj,
        "DA": pikepdf.String("/Helv 12 Tf 0 g"),
    }
    spec.update(extra)
    return pdf.make_indirect(pikepdf.Dictionary(**spec))


def make_form_pdf(*, signed=False, placeholder=False, xfa=False,
                  hybrid=False, calc_js=None, rich=False) -> bytes:
    pdf = pikepdf.Pdf.new()
    page = pdf.add_blank_page(page_size=(612, 792))
    font = pdf.make_indirect(pikepdf.Dictionary(
        Type=pikepdf.Name("/Font"), Subtype=pikepdf.Name("/Type1"),
        BaseFont=pikepdf.Name("/Helvetica"),
        Encoding=pikepdf.Name("/WinAnsiEncoding"),
    ))
    page.Resources = pikepdf.Dictionary(Font=pikepdf.Dictionary(Helv=font))
    page.Contents = pdf.make_stream(
        b"BT /Helv 12 Tf 72 750 Td (Synthetic form) Tj ET"
    )
    fields, annots = [], []

    def add(fld):
        fields.append(fld)
        annots.append(fld)
        return fld

    add(_widget_field(pdf, page, "Tx", "name", (72, 700, 320, 724),
                      Ff=2))  # required
    add(_widget_field(pdf, page, "Tx", "jp_name", (72, 660, 320, 684)))
    add(_widget_field(pdf, page, "Tx", "code", (72, 620, 192, 644),
                      Ff=(1 << 24), MaxLen=6))  # comb
    add(_widget_field(pdf, page, "Tx", "notes", (72, 540, 320, 600),
                      Ff=(1 << 12)))  # multiline
    add(_widget_field(pdf, page, "Tx", "secret", (72, 500, 320, 524),
                      Ff=(1 << 13)))  # password
    if rich:
        add(_widget_field(
            pdf, page, "Tx", "rich", (72, 460, 320, 484),
            Ff=(1 << 25), V=pikepdf.String("old"),
            RV=pikepdf.String("<body>old</body>"),
        ))
    # Checkbox with pre-existing on/off appearances.
    agree = _widget_field(pdf, page, "Btn", "agree", (72, 420, 92, 440),
                          V=pikepdf.Name("/Off"), AS=pikepdf.Name("/Off"))
    agree.AP = pikepdf.Dictionary(N=pikepdf.Dictionary(
        Yes=_stream(pdf), Off=_stream(pdf, b""),
    ))
    add(agree)
    # Radio group: parent field, widget kids with on-states.
    radio = pdf.make_indirect(pikepdf.Dictionary(
        FT=pikepdf.Name("/Btn"), T=pikepdf.String("color"),
        Ff=(1 << 15), V=pikepdf.Name("/Off"),
    ))
    kids = []
    for i, state in enumerate(("Red", "Blue")):
        kid = pdf.make_indirect(pikepdf.Dictionary(
            Subtype=pikepdf.Name("/Widget"),
            Rect=pikepdf.Array([72 + i * 40, 380, 92 + i * 40, 400]),
            P=page.obj, Parent=radio, AS=pikepdf.Name("/Off"),
        ))
        kid.AP = pikepdf.Dictionary(N=pikepdf.Dictionary(
            **{state: _stream(pdf), "Off": _stream(pdf, b"")}
        ))
        kids.append(kid)
        annots.append(kid)
    radio.Kids = pikepdf.Array(kids)
    fields.append(radio)
    # Choice with export/display pairs.
    add(_widget_field(
        pdf, page, "Ch", "city", (72, 330, 320, 354), Ff=(1 << 17),
        Opt=pikepdf.Array([
            pikepdf.Array([pikepdf.String("TYO"),
                           pikepdf.String("Tokyo")]),
            pikepdf.Array([pikepdf.String("OSA"),
                           pikepdf.String("Osaka")]),
        ]),
    ))
    if calc_js is not None:
        add(_widget_field(pdf, page, "Tx", "a", (72, 290, 172, 314),
                          V=pikepdf.String("2")))
        add(_widget_field(pdf, page, "Tx", "b", (72, 250, 172, 274),
                          V=pikepdf.String("3")))
        total = _widget_field(
            pdf, page, "Tx", "total", (72, 210, 172, 234),
            V=pikepdf.String("999"),
        )
        total.AA = pikepdf.Dictionary(C=pikepdf.Dictionary(
            S=pikepdf.Name("/JavaScript"), JS=pikepdf.String(calc_js),
        ))
        add(total)
    sig = None
    if signed or placeholder:
        sig = _widget_field(pdf, page, "Sig", "signature",
                            (72, 120, 320, 170))
        if signed:
            sig_dict = pdf.make_indirect(pikepdf.Dictionary(
                Type=pikepdf.Name("/Sig"),
                Filter=pikepdf.Name("/Adobe.PPKLite"),
                ByteRange=pikepdf.Array([0, 100, 200, 100]),
                Contents=pikepdf.String(b"\x01\x02\x03\x04" * 16),
                Name=pikepdf.String("Synthetic Signer"),
                M=pikepdf.String("D:20261226120000+09'00'"),
                Reference=pikepdf.Array([pikepdf.Dictionary(
                    Type=pikepdf.Name("/SigRef"),
                    TransformMethod=pikepdf.Name("/DocMDP"),
                    TransformParams=pikepdf.Dictionary(
                        Type=pikepdf.Name("/TransformParams"), P=1,
                        V=pikepdf.Name("/1.2"),
                    ),
                )]),
            ))
            sig.V = sig_dict
            pdf.Root.Perms = pikepdf.Dictionary(DocMDP=sig_dict)
        else:
            sig.V = pdf.make_indirect(pikepdf.Dictionary(
                Type=pikepdf.Name("/Sig"),
                ByteRange=pikepdf.Array([0, 0, 0, 0]),
                Contents=pikepdf.String(b"\x00" * 64),
            ))
        add(sig)
    page.Annots = pikepdf.Array(annots)
    acro = pikepdf.Dictionary(
        Fields=pikepdf.Array(fields),
        DA=pikepdf.String("/Helv 12 Tf 0 g"),
        DR=pikepdf.Dictionary(Font=pikepdf.Dictionary(Helv=font)),
        SigFlags=3 if (signed or placeholder) else 0,
        NeedAppearances=False,
    )
    if xfa or hybrid:
        acro.XFA = pdf.make_stream(b"<xdp>synthetic</xdp>")
        if xfa and not hybrid:
            acro.Fields = pikepdf.Array([])
    pdf.Root.AcroForm = acro
    buf = io.BytesIO()
    pdf.save(buf)
    return buf.getvalue()


def make_flat_pdf() -> bytes:
    pdf = pikepdf.Pdf.new()
    page = pdf.add_blank_page(page_size=(612, 792))
    font = pdf.make_indirect(pikepdf.Dictionary(
        Type=pikepdf.Name("/Font"), Subtype=pikepdf.Name("/Type1"),
        BaseFont=pikepdf.Name("/Helvetica"),
        Encoding=pikepdf.Name("/WinAnsiEncoding"),
    ))
    page.Resources = pikepdf.Dictionary(Font=pikepdf.Dictionary(Helv=font))
    page.Contents = pdf.make_stream(
        b"BT /Helv 12 Tf 72 720 Td (Name: ____________________) Tj ET\n"
        b"BT /Helv 12 Tf 72 680 Td (City:) Tj ET\n"
        b"BT /Helv 12 Tf 72 632 Td (Memo) Tj ET\n"
        b"1 w 140 620 220 24 re S\n"
    )
    buf = io.BytesIO()
    pdf.save(buf)
    return buf.getvalue()


def inspect(tmp_path, data, **args):
    ctx, _ = make_ctx(
        tmp_path, data, {"source": "ARTIFACT", **args},
        tool="form_inspect",
    )
    return forms.run(ctx)["data"]


def fill(tmp_path, data, values, **args):
    ctx, _ = make_ctx(
        tmp_path, data, {"source": "ARTIFACT", "values": values, **args}
    )
    result = forms.run(ctx)
    return ctx, result


def field_values(data: bytes) -> dict[str, Any]:
    pdf = pikepdf.open(io.BytesIO(data))
    out = {}
    acro = pdf.Root.get("/AcroForm")
    if acro is None:
        return out
    stack = list(acro.get("/Fields", []))
    while stack:
        node = stack.pop()
        name = str(node.get("/T", ""))
        if name:
            value = node.get("/V")
            out[name] = str(value) if value is not None else None
        kids = node.get("/Kids")
        if kids is not None:
            stack.extend(list(kids))
    return out


# ------------------------------------------------------------- inspect

def test_inspect_acroform_fields(tmp_path):
    data = inspect(tmp_path, make_form_pdf(rich=True),
                   detect_flat_labels=True)
    assert data["form_type"] == "acroform"
    assert data["has_xfa"] is False
    assert data["has_signatures"] is False
    assert data["docmdp_restricted"] is False
    assert data["content_warning"] == "untrusted_document_text"
    by_name = {f["name"]: f for f in data["fields"]}
    assert by_name["name"]["field_type"] == "text"
    assert by_name["name"]["required"] is True
    assert by_name["name"]["page"] == 1
    # Canonical top-left bbox: rect y 700..724 on a 792pt page.
    assert by_name["name"]["bbox"] == [72.0, 68.0, 320.0, 92.0]
    assert by_name["code"]["is_comb"] is True
    assert by_name["code"]["max_len"] == 6
    assert by_name["rich"]["is_rich_text"] is True
    assert by_name["agree"]["field_type"] == "checkbox"
    assert by_name["agree"]["value"] is False
    assert by_name["color"]["field_type"] == "radio"
    assert {o["export_value"] for o in by_name["color"]["options"]} == \
        {"Red", "Blue"}
    assert by_name["city"]["field_type"] == "dropdown"
    assert by_name["city"]["options"][0] == {
        "export_value": "TYO", "display_value": "Tokyo"
    }
    assert data["field_count"] == len(data["fields"])


def test_inspect_signed_docmdp_and_placeholder(tmp_path):
    signed = inspect(tmp_path, make_form_pdf(signed=True))
    assert signed["has_signatures"] is True
    assert signed["docmdp_restricted"] is True
    sig = next(s for s in signed["signatures"]
               if s["field_name"] == "signature")
    assert sig["signed"] is True
    # Structural verify only: never claim a valid chain.
    assert sig["status"] == "docmdp_locked"
    assert sig["signer_cn"] == "Synthetic Signer"
    assert sig["signed_at"] == "2026-12-26T12:00:00+09:00"
    assert sig["docmdp_permission"] == 1

    placeholder = inspect(tmp_path / "p", make_form_pdf(placeholder=True))
    assert placeholder["has_signatures"] is False
    assert placeholder["docmdp_restricted"] is False
    sig = next(s for s in placeholder["signatures"]
               if s["field_name"] == "signature")
    assert sig["signed"] is False and sig["status"] == "unsigned"


def test_inspect_xfa_hybrid_flat_none(tmp_path):
    assert inspect(tmp_path / "a", make_form_pdf(xfa=True))["form_type"] \
        == "xfa"
    hybrid = inspect(tmp_path / "b", make_form_pdf(hybrid=True))
    assert hybrid["form_type"] == "hybrid_xfa" and hybrid["has_xfa"]
    flat = inspect(tmp_path / "c", make_flat_pdf(),
                   detect_flat_labels=True)
    assert flat["form_type"] == "flat"
    labels = {f["name"] for f in flat["fields"]}
    assert "Name" in labels and "City" in labels
    assert all(f["field_type"] == "flat_label" for f in flat["fields"])
    none = inspect(tmp_path / "d", make_flat_pdf())
    assert none["form_type"] == "none" and none["field_count"] == 0


def test_inspect_calculation_flagged(tmp_path):
    data = inspect(
        tmp_path,
        make_form_pdf(calc_js='AFSimple_Calculate("SUM", '
                              'new Array("a", "b"));'),
    )
    assert data["has_js_calculations"] is True
    total = next(f for f in data["fields"] if f["name"] == "total")
    assert total["has_calculation"] is True


# ---------------------------------------------------------------- fill

def test_fill_cjk_type0_and_dual_renderer(tmp_path):
    ctx, result = fill(tmp_path, make_form_pdf(), {
        "name": "Example User",
        "jp_name": "東京 太郎",
        "code": "A1B2C3",
        "agree": True,
        "color": "Blue",
        "city": "Tokyo",  # display value -> export stored
    })
    data = result["data"]
    assert data["state"] == "completed"
    assert data["filled_count"] == 6
    assert data["verify_passed"] is True, data["warnings"]
    assert data["needs_review"] is False
    assert data["unmapped_glyphs"] == []
    assert "verify_render_artifact_id" in data
    out = produced_bytes(ctx, result)
    values = field_values(out)
    assert values["name"] == "Example User"
    assert values["jp_name"] == "東京 太郎"
    assert values["code"] == "A1B2C3"
    assert values["agree"] == "/Yes"
    assert values["color"] == "/Blue"
    assert values["city"] == "TYO"  # export value, stored as string

    pdf = pikepdf.open(io.BytesIO(out))
    fonts = []
    for obj in pdf.objects:
        try:
            if str(obj.get("/Subtype", "")) == "/Type0":
                fonts.append(obj)
        except Exception:
            continue
    assert len(fonts) == 1
    font = fonts[0]
    assert str(font.Encoding) == "/Identity-H"
    assert re.match(r"/[A-Z]{6}\+NotoSansCJK", str(font.BaseFont))
    assert font.get("/ToUnicode") is not None
    descendant = list(font.DescendantFonts)[0]
    assert str(descendant.Subtype) == "/CIDFontType2"
    assert str(descendant.CIDToGIDMap) == "/Identity"

    # Dual renderer: Poppler must render ink in the CJK field rect
    # and pdftotext must round-trip the CJK value via /ToUnicode.
    assert shutil.which("pdftoppm"), "poppler-utils is mandatory (U3.2)"
    assert shutil.which("pdftotext"), "poppler-utils is mandatory (U3.2)"
    src = tmp_path / "filled.pdf"
    src.write_bytes(out)
    subprocess.run(
        ["pdftoppm", "-png", "-r", "144", "-f", "1", "-l", "1",
         str(src), str(tmp_path / "page")],
        check=True, capture_output=True, timeout=60,
    )
    from PIL import Image

    image = Image.open(next(tmp_path.glob("page*.png"))).convert("L")
    # jp_name rect (72,660,320,684) PDF -> image coords at 144dpi.
    scale = 144 / 72
    region = image.crop((
        int(72 * scale), int((792 - 684) * scale),
        int(320 * scale), int((792 - 660) * scale),
    ))
    ink = sum(1 for px in region.getdata() if px < 160)
    assert ink > 20, f"pdftoppm rendered no CJK ink (ink={ink})"
    text = subprocess.run(
        ["pdftotext", str(src), "-"], check=True,
        capture_output=True, timeout=60,
    ).stdout.decode("utf-8", "replace")
    assert "東京" in re.sub(r"\s+", "", text)
    assert "Example" in text


def test_fill_chinese_and_multiline(tmp_path):
    ctx, result = fill(tmp_path, make_form_pdf(), {
        "name": "陳大文",
        "notes": "第一行\n第二行 with English wrapping text",
    })
    assert result["data"]["verify_passed"] is True, result["data"]
    values = field_values(produced_bytes(ctx, result))
    assert values["name"] == "陳大文"
    assert "第二行" in values["notes"]


def test_fill_unknown_missing_and_invalid(tmp_path):
    ctx, result = fill(tmp_path, make_form_pdf(), {
        "name": "Ada", "nope": "x",
    })
    assert result["data"]["missing_fields"] == ["nope"]
    assert result["data"]["needs_review"] is True
    assert result["data"]["filled_count"] == 1

    ctx, _ = make_ctx(tmp_path / "u", make_form_pdf(),
                      {"source": "ARTIFACT", "values": {"nope": "x"}})
    with pytest.raises(Exception) as exc:
        forms.run(ctx)
    assert exc.value.error_code == "form_field_unknown"

    ctx, _ = make_ctx(tmp_path / "v", make_form_pdf(),
                      {"source": "ARTIFACT",
                       "values": {"name": "Ada", "city": "Kyoto"}})
    with pytest.raises(Exception) as exc:
        forms.run(ctx)
    assert exc.value.error_code == "form_value_invalid"

    ctx, _ = make_ctx(tmp_path / "w", make_form_pdf(),
                      {"source": "ARTIFACT",
                       "values": {"name": "Ada", "code": "1234567"}})
    with pytest.raises(Exception) as exc:
        forms.run(ctx)
    assert exc.value.error_code == "form_value_invalid"  # no truncation


def test_required_empty_and_clear(tmp_path):
    ctx, result = fill(tmp_path, make_form_pdf(), {"jp_name": "x"})
    assert "name" in result["data"]["missing_fields"]
    assert result["data"]["needs_review"] is True


def test_signed_refused_allow_invalidate_and_placeholder(tmp_path):
    ctx, _ = make_ctx(tmp_path / "a", make_form_pdf(signed=True),
                      {"source": "ARTIFACT", "values": {"name": "Ada"}})
    with pytest.raises(Exception) as exc:
        forms.run(ctx)
    assert exc.value.error_code == "signed_form_protected"

    ctx, result = fill(
        tmp_path / "b", make_form_pdf(signed=True), {"name": "Ada"},
        allow_invalidate_signatures=True, flatten=True,
    )
    assert any("signatures_invalidated" in w
               for w in result["data"]["warnings"])
    out = produced_bytes(ctx, result)
    pdf = pikepdf.open(io.BytesIO(out))
    assert "/Perms" not in pdf.Root
    # Flattened derivative: name burned into page content, only the
    # (cleared) signature field remains in the AcroForm.
    values = field_values(out)
    assert "name" not in values
    assert values["signature"] is None  # cleared, ready to re-sign
    unflattened = produced_bytes(ctx, result, role="unflattened")
    assert field_values(unflattened)["name"] == "Ada"
    # /Sig never flattened: AcroForm survives with the sig field.
    acro = pdf.Root.get("/AcroForm")
    assert acro is not None
    names = [str(f.get("/T", "")) for f in acro.Fields]
    assert names == ["signature"]

    ctx, result = fill(tmp_path / "c", make_form_pdf(placeholder=True),
                       {"name": "Ada"})
    assert result["data"]["filled_count"] == 1


def test_xfa_fill_refused(tmp_path):
    for kwargs in ({"xfa": True}, {"hybrid": True}):
        ctx, _ = make_ctx(tmp_path / str(kwargs), make_form_pdf(**kwargs),
                          {"source": "ARTIFACT", "values": {"name": "Ada"}})
        with pytest.raises(Exception) as exc:
            forms.run(ctx)
        assert exc.value.error_code == "xfa_form"


def test_calculation_simple_and_arbitrary(tmp_path):
    ctx, result = fill(
        tmp_path / "a",
        make_form_pdf(calc_js='AFSimple_Calculate("SUM", '
                              'new Array("a", "b"));'),
        {"name": "Ada", "a": "10"},
    )
    values = field_values(produced_bytes(ctx, result))
    assert values["total"] == "13"  # 10 + existing b=3, JS not executed
    assert any("calculation_recomputed_simple" in w
               for w in result["data"]["warnings"])

    ctx, result = fill(
        tmp_path / "b",
        make_form_pdf(calc_js='event.value = Math.random();'),
        {"name": "Ada", "a": "10"},
    )
    values = field_values(produced_bytes(ctx, result))
    assert values["total"] is None  # stale 999 blanked, not shown
    assert result["data"]["needs_review"] is True
    assert any("calculation_not_recomputed" in w
               for w in result["data"]["warnings"])


def test_rich_text_and_password_masking(tmp_path):
    ctx, result = fill(tmp_path, make_form_pdf(rich=True), {
        "name": "Ada", "rich": "plain now", "secret": "hunter2secret",
    })
    out = produced_bytes(ctx, result)
    values = field_values(out)
    assert values["rich"] == "plain now"
    pdf = pikepdf.open(io.BytesIO(out))
    for fld in pdf.Root.AcroForm.Fields:
        if str(fld.get("/T", "")) == "rich":
            assert "/RV" not in fld
    assert any("rich_text" in w for w in result["data"]["warnings"])
    assert any("password_field_masked" in w
               for w in result["data"]["warnings"])
    assert result["data"]["verify_passed"] is True


def test_flatten_and_unflattened(tmp_path):
    ctx, result = fill(tmp_path, make_form_pdf(),
                       {"name": "Ada Lovelace", "agree": True},
                       flatten=True)
    assert "unflattened_artifact_id" in result["data"]
    out = produced_bytes(ctx, result)
    pdf = pikepdf.open(io.BytesIO(out))
    assert "/AcroForm" not in pdf.Root
    unflattened = produced_bytes(ctx, result, role="unflattened")
    assert field_values(unflattened)["name"] == "Ada Lovelace"
    assert result["data"]["verify_passed"] is True
    src = tmp_path / "flat.pdf"
    src.write_bytes(out)
    text = subprocess.run(
        ["pdftotext", str(src), "-"], check=True,
        capture_output=True, timeout=60,
    ).stdout.decode("utf-8", "replace")
    assert "Ada Lovelace" in text


def test_need_appearances_and_overlay_flatten(tmp_path):
    ctx, result = fill(tmp_path / "a", make_form_pdf(),
                       {"name": "Ada"},
                       appearance_strategy="need_appearances")
    out = produced_bytes(ctx, result)
    pdf = pikepdf.open(io.BytesIO(out))
    assert bool(pdf.Root.AcroForm.NeedAppearances) is True
    assert any("need_appearances" in w for w in result["data"]["warnings"])

    ctx, result = fill(tmp_path / "b", make_form_pdf(),
                       {"name": "Ada"},
                       appearance_strategy="overlay_flatten")
    out = produced_bytes(ctx, result)
    pdf = pikepdf.open(io.BytesIO(out))
    assert "/AcroForm" not in pdf.Root
    assert "unflattened_artifact_id" in result["data"]


def test_batch_records(tmp_path):
    ctx, _ = make_ctx(tmp_path, make_form_pdf(), {
        "template_artifact_id": "ARTIFACT",
        "records": [{"name": "Ada"}, {"name": "Grace", "agree": True}],
    })
    result = forms.run(ctx)
    outputs = [p for p in result["produced_files"] if p["role"] == "output"]
    assert len(outputs) == 2
    assert result["data"]["filled_count"] == 3
    second = (ctx.staging_dir / outputs[1]["rel_path"]).read_bytes()
    assert field_values(second)["name"] == "Grace"


def test_flat_fill_by_label(tmp_path):
    ctx, result = fill(tmp_path, make_flat_pdf(), {
        "Name": "Ada Lovelace", "City": "東京",
    })
    assert result["data"]["filled_count"] == 2
    assert result["data"]["verify_passed"] is True, result["data"]
    out = produced_bytes(ctx, result)
    src = tmp_path / "flat-filled.pdf"
    src.write_bytes(out)
    text = subprocess.run(
        ["pdftotext", str(src), "-"], check=True,
        capture_output=True, timeout=60,
    ).stdout.decode("utf-8", "replace")
    assert "Ada Lovelace" in text
    assert "東京" in re.sub(r"\s+", "", text)


def test_flat_unknown_label(tmp_path):
    ctx, _ = make_ctx(tmp_path, make_flat_pdf(),
                      {"source": "ARTIFACT", "values": {"Nope": "x"}})
    with pytest.raises(Exception) as exc:
        forms.run(ctx)
    assert exc.value.error_code == "form_field_unknown"


def test_unmapped_glyph_and_missing_font_fail_closed(tmp_path, monkeypatch):
    ctx, _ = make_ctx(tmp_path / "a", make_form_pdf(),
                      {"source": "ARTIFACT",
                       "values": {"name": "Ada \U0001f600"}})
    with pytest.raises(Exception) as exc:
        forms.run(ctx)
    assert exc.value.error_code == "unmapped_glyphs"

    monkeypatch.setenv("REMOTE_MCP_CJK_FONT", "/nonexistent/font.ttc")
    ctx, _ = make_ctx(tmp_path / "b", make_form_pdf(),
                      {"source": "ARTIFACT", "values": {"name": "東京"}})
    with pytest.raises(Exception) as exc:
        forms.run(ctx)
    assert exc.value.error_code == "missing_dependency"
    # ASCII still fills via Helvetica fallback, disclosed.
    ctx, result = fill(tmp_path / "c", make_form_pdf(), {"name": "Ada"})
    assert result["data"]["filled_count"] == 1
    assert any("helvetica_fallback" in w
               for w in result["data"]["warnings"])


def test_encrypted_preserved_and_password_errors(tmp_path):
    pdf = pikepdf.open(io.BytesIO(make_form_pdf()))
    buf = io.BytesIO()
    pdf.save(buf, encryption=pikepdf.Encryption(
        user="userpw", owner="ownerpw", R=6))
    encrypted = buf.getvalue()

    ctx, _ = make_ctx(tmp_path / "a", encrypted,
                      {"source": "ARTIFACT", "values": {"name": "Ada"}})
    with pytest.raises(Exception) as exc:
        forms.run(ctx)
    assert exc.value.error_code == "password_required"

    ctx, _ = make_ctx(
        tmp_path / "b", encrypted,
        {"source": "ARTIFACT", "values": {"name": "Ada"},
         "password_ref": "pw"},
        secrets={"pw": "wrong"},
    )
    with pytest.raises(Exception) as exc:
        forms.run(ctx)
    assert exc.value.error_code == "password_wrong"

    ctx, _ = make_ctx(
        tmp_path / "c", encrypted,
        {"source": "ARTIFACT", "values": {"name": "Ada"},
         "password_ref": "pw"},
        secrets={"pw": "userpw"},
    )
    result = forms.run(ctx)
    out = produced_bytes(ctx, result)
    reopened = pikepdf.open(io.BytesIO(out), password="userpw")
    assert reopened.is_encrypted


def test_render_verify_disabled_disclosed(tmp_path):
    ctx, result = fill(tmp_path, make_form_pdf(), {"name": "Ada"},
                       render_verify=False)
    assert result["data"]["verify_passed"] is False
    assert any("render_verify_disabled" in w
               for w in result["data"]["warnings"])


def test_outputs_match_bundled_schemas(tmp_path):
    import jsonschema

    inspected = inspect(tmp_path / "i", make_form_pdf(signed=True),
                        detect_flat_labels=True)
    schema = json.loads(
        (ROOT / "schemas/v1/bundled/form_inspect.output.schema.json")
        .read_text()
    )
    jsonschema.Draft202012Validator(schema).validate(inspected)

    ctx, result = fill(tmp_path / "f", make_form_pdf(),
                       {"name": "Ada", "agree": True}, flatten=True)
    schema = json.loads(
        (ROOT / "schemas/v1/bundled/form_fill.output.schema.json")
        .read_text()
    )
    jsonschema.Draft202012Validator(schema).validate(result["data"])


def test_registry_discovers_forms_ops(tmp_path):
    sys.path.insert(0, str(ROOT / "worker"))
    import registry

    ops = registry.discover_ops(ROOT / "worker" / "ops")
    assert ops["form_inspect"].slot == "light"
    assert ops["form_inspect"].module == "forms"
    assert ops["form_fill"].slot == "heavy"
    assert ops["form_fill"].module == "forms"


def test_flat_registration_abstains_over_2pt(tmp_path):
    # Label baseline at 720, underscore blank misregistered 6pt low:
    # detection pairs them, residual > 2pt, fill abstains for review
    # instead of stamping at the wrong height.
    pdf = pikepdf.Pdf.new()
    page = pdf.add_blank_page(page_size=(612, 792))
    font = pdf.make_indirect(pikepdf.Dictionary(
        Type=pikepdf.Name("/Font"), Subtype=pikepdf.Name("/Type1"),
        BaseFont=pikepdf.Name("/Helvetica"),
        Encoding=pikepdf.Name("/WinAnsiEncoding"),
    ))
    page.Resources = pikepdf.Dictionary(Font=pikepdf.Dictionary(Helv=font))
    page.Contents = pdf.make_stream(
        b"BT /Helv 12 Tf 72 720 Td (Name:) Tj ET\n"
        b"BT /Helv 12 Tf 140 714 Td (____________________) Tj ET\n"
    )
    buf = io.BytesIO()
    pdf.save(buf)
    data = buf.getvalue()
    inspected = inspect(tmp_path / "i", data, detect_flat_labels=True)
    assert "Name" not in {f["name"] for f in inspected["fields"]}
    ctx, result = fill(tmp_path / "f", data, {"Name": "Ada"})
    assert result["data"]["filled_count"] == 0
    assert result["data"]["needs_review"] is True
    assert "Name" in result["data"]["missing_fields"]
    assert any("flat_registration_abstained" in w
               for w in result["data"]["warnings"])


# ------------------------------------------- U3.2 review regressions

def _with_field_value(data: bytes, name: str, value: str) -> bytes:
    pdf = pikepdf.open(io.BytesIO(data))
    for fld in pdf.Root.AcroForm.Fields:
        if str(fld.get("/T", "")) == name:
            fld.V = pikepdf.String(value)
    buf = io.BytesIO()
    pdf.save(buf)
    return buf.getvalue()


def test_chained_calculation_co_order_feed_forward(tmp_path):
    # Tree order is grand-before-total; /CO order is total, grand.
    # Grand must consume the freshly recomputed total (13), not the
    # stale stored 999, and not blank for a missing input.
    pdf = pikepdf.Pdf.new()
    page = pdf.add_blank_page(page_size=(612, 792))
    fields, annots = [], []

    def add(name, y, value, calc=None):
        fld = _widget_field(pdf, page, "Tx", name, (72, y, 220, y + 24),
                            V=pikepdf.String(value))
        if calc:
            fld.AA = pikepdf.Dictionary(C=pikepdf.Dictionary(
                S=pikepdf.Name("/JavaScript"), JS=pikepdf.String(calc),
            ))
        fields.append(fld)
        annots.append(fld)
        return fld

    grand = add("grand", 620, "888",
                'AFSimple_Calculate("SUM", new Array("total", "b"));')
    total = add("total", 580, "999",
                'AFSimple_Calculate("SUM", new Array("a", "b"));')
    add("a", 540, "2")
    add("b", 500, "3")
    page.Annots = pikepdf.Array(annots)
    pdf.Root.AcroForm = pikepdf.Dictionary(
        Fields=pikepdf.Array(fields),
        CO=pikepdf.Array([total, grand]),
        DA=pikepdf.String("/Helv 12 Tf 0 g"),
        NeedAppearances=False,
    )
    buf = io.BytesIO()
    pdf.save(buf)
    ctx, result = fill(tmp_path, buf.getvalue(), {"a": "10"})
    values = field_values(produced_bytes(ctx, result))
    assert values["total"] == "13"
    assert values["grand"] == "16"  # 13 fed forward + b=3, not 999+3
    assert result["data"]["needs_review"] is False


def test_inspect_masks_password_value(tmp_path):
    data = _with_field_value(make_form_pdf(), "secret", "hunter2secret")
    inspected = inspect(tmp_path, data)
    secret = next(f for f in inspected["fields"] if f["name"] == "secret")
    assert secret["value"] == "*" * len("hunter2secret")
    assert "hunter" not in json.dumps(inspected)


def test_password_subset_contains_mask_not_secret(tmp_path):
    ctx, result = fill(tmp_path, make_form_pdf(), {
        "name": "Ada", "secret": "Qzxwkj",
    })
    assert result["data"]["verify_passed"] is True, result["data"]
    out = produced_bytes(ctx, result)
    pdf = pikepdf.open(io.BytesIO(out))
    to_unicode = b""
    for obj in pdf.objects:
        try:
            if str(obj.get("/Subtype", "")) == "/Type0":
                to_unicode = obj.ToUnicode.read_bytes()
        except Exception:
            continue
    assert to_unicode, "Type0 font with /ToUnicode expected"
    # Mask glyph is in the subset tables; the password's own
    # character set is not.
    assert b"<002A>" in to_unicode  # '*'
    for ch in "Qzxwkj":
        assert f"<{ord(ch):04X}>".encode() not in to_unicode, ch
    src = tmp_path / "masked.pdf"
    src.write_bytes(out)
    text = subprocess.run(
        ["pdftotext", str(src), "-"], check=True,
        capture_output=True, timeout=60,
    ).stdout.decode("utf-8", "replace")
    assert "******" in re.sub(r"\s+", "", text)
    assert "Qzxwkj" not in text


def test_need_appearances_with_flatten_generates_appearance(tmp_path):
    data = _with_field_value(make_form_pdf(), "name", "OldName")
    ctx, result = fill(
        tmp_path, data, {"name": "NewName"},
        appearance_strategy="need_appearances", flatten=True,
    )
    assert any("generated_for_flatten" in w
               for w in result["data"]["warnings"])
    assert result["data"]["verify_passed"] is True, result["data"]
    out = produced_bytes(ctx, result)
    pdf = pikepdf.open(io.BytesIO(out))
    assert "/AcroForm" not in pdf.Root
    src = tmp_path / "na-flat.pdf"
    src.write_bytes(out)
    text = subprocess.run(
        ["pdftotext", str(src), "-"], check=True,
        capture_output=True, timeout=60,
    ).stdout.decode("utf-8", "replace")
    assert "NewName" in text
    assert "OldName" not in text  # stale pre-fill value not burned
    unflattened = produced_bytes(ctx, result, role="unflattened")
    assert field_values(unflattened)["name"] == "NewName"
    pdf = pikepdf.open(io.BytesIO(unflattened))
    name_fld = next(
        f for f in pdf.Root.AcroForm.Fields
        if str(f.get("/T", "")) == "name"
    )
    assert "/AP" in name_fld  # concrete appearance generated


def test_over_2000_fields_inspect_count_and_flatten_refused(tmp_path):
    pdf = pikepdf.Pdf.new()
    page = pdf.add_blank_page(page_size=(612, 792))
    fields, annots = [], []
    for i in range(2001):
        fld = _widget_field(pdf, page, "Tx", f"f{i}", (72, 700, 220, 724))
        fields.append(fld)
        annots.append(fld)
    page.Annots = pikepdf.Array(annots)
    pdf.Root.AcroForm = pikepdf.Dictionary(
        Fields=pikepdf.Array(fields),
        DA=pikepdf.String("/Helv 12 Tf 0 g"),
        NeedAppearances=False,
    )
    buf = io.BytesIO()
    pdf.save(buf)
    data = buf.getvalue()

    inspected = inspect(tmp_path / "i", data)
    assert len(inspected["fields"]) == 2000  # cap on returned fields
    assert inspected["field_count"] == 2001  # truncation is flagged

    ctx, _ = make_ctx(
        tmp_path / "f", data,
        {"source": "ARTIFACT", "values": {"f0": "Ada"}, "flatten": True},
    )
    with pytest.raises(Exception) as exc:
        forms.run(ctx)
    assert exc.value.error_code == "resource_limit"

    # Non-flatten fill of a field inside the cap still works.
    ctx, result = fill(tmp_path / "n", data, {"f0": "Ada"},
                       render_verify=False)
    assert result["data"]["filled_count"] == 1


def test_bare_signature_dict_stripped_and_rescans_clean(tmp_path):
    pdf = pikepdf.open(io.BytesIO(make_form_pdf()))
    pdf.Root.BareSig = pdf.make_indirect(pikepdf.Dictionary(
        Type=pikepdf.Name("/Sig"),
        Filter=pikepdf.Name("/Adobe.PPKLite"),
        ByteRange=pikepdf.Array([0, 100, 200, 100]),
        Contents=pikepdf.String(b"\x01\x02\x03\x04" * 16),
        Name=pikepdf.String("Bare Signer"),
    ))
    buf = io.BytesIO()
    pdf.save(buf)
    data = buf.getvalue()

    inspected = inspect(tmp_path / "i", data)
    assert inspected["has_signatures"] is True  # bare dict is real

    ctx, _ = make_ctx(tmp_path / "a", data,
                      {"source": "ARTIFACT", "values": {"name": "Ada"}})
    with pytest.raises(Exception) as exc:
        forms.run(ctx)
    assert exc.value.error_code == "signed_form_protected"

    ctx, result = fill(tmp_path / "b", data, {"name": "Ada"},
                       allow_invalidate_signatures=True)
    out = produced_bytes(ctx, result)
    reopened = pikepdf.open(io.BytesIO(out))
    bare = reopened.Root.get("/BareSig")
    assert bare is not None
    assert "/Contents" not in bare and "/ByteRange" not in bare
    rescanned = inspect(tmp_path / "r", out)
    assert rescanned["has_signatures"] is False
    assert rescanned["docmdp_restricted"] is False

    # The former /V + /Perms dictionary of a normally signed form
    # must not survive as an orphan that still scans as signed.
    ctx, result = fill(tmp_path / "c", make_form_pdf(signed=True),
                       {"name": "Ada"}, allow_invalidate_signatures=True)
    out = produced_bytes(ctx, result)
    rescanned = inspect(tmp_path / "r2", out)
    assert rescanned["has_signatures"] is False
    assert rescanned["docmdp_restricted"] is False
    assert all(not s["signed"] for s in rescanned["signatures"])


# ------------------------------------------- U3.5 Task 2 (U3.2 residuals)

def _make_chained_calc_pdf(
    *, include_co: bool = False, co_order: str = "normal",
    upstream_js: str = 'AFSimple_Calculate("SUM", new Array("a", "b"));',
    grand_js: str = 'AFSimple_Calculate("SUM", new Array("total", "b"));',
) -> bytes:
    pdf = pikepdf.Pdf.new()
    page = pdf.add_blank_page(page_size=(612, 792))
    fields, annots = [], []

    def add(name, y, value, calc=None):
        fld = _widget_field(pdf, page, "Tx", name, (72, y, 220, y + 24),
                            V=pikepdf.String(value))
        if calc:
            fld.AA = pikepdf.Dictionary(C=pikepdf.Dictionary(
                S=pikepdf.Name("/JavaScript"), JS=pikepdf.String(calc),
            ))
        fields.append(fld)
        annots.append(fld)
        return fld

    # Tree order intentionally puts downstream grand before upstream total.
    grand = add("grand", 620, "888", grand_js)
    total = add("total", 580, "999", upstream_js)
    add("a", 540, "2")
    add("b", 500, "3")
    page.Annots = pikepdf.Array(annots)
    acro = pikepdf.Dictionary(
        Fields=pikepdf.Array(fields),
        DA=pikepdf.String("/Helv 12 Tf 0 g"),
        NeedAppearances=False,
    )
    if include_co:
        if co_order == "partial":
            acro.CO = pikepdf.Array([grand])
        elif co_order == "reversed":
            acro.CO = pikepdf.Array([grand, total])
        else:
            acro.CO = pikepdf.Array([total, grand])
    pdf.Root.AcroForm = acro
    buf = io.BytesIO()
    pdf.save(buf)
    return buf.getvalue()


def test_u35_residual1_calc_without_co_and_partial_co_topological(tmp_path):
    # Residual 1: no /CO and tree order grand-before-total must still
    # evaluate total first via topological sort, never consuming stale 999.
    ctx, result = fill(
        tmp_path / "no_co", _make_chained_calc_pdf(include_co=False),
        {"a": "10"},
    )
    values = field_values(produced_bytes(ctx, result))
    assert values["total"] == "13"
    assert values["grand"] == "16"
    assert result["data"]["needs_review"] is False

    # Partial /CO (lists grand, omits total) also evaluates topologically.
    ctx, result = fill(
        tmp_path / "partial_co",
        _make_chained_calc_pdf(include_co=True, co_order="partial"),
        {"a": "10"},
    )
    values = field_values(produced_bytes(ctx, result))
    assert values["total"] == "13"
    assert values["grand"] == "16"
    assert result["data"]["needs_review"] is False


def test_u35_residual1_calc_cycle_unrecognised_and_co_contradiction(tmp_path):
    # Upstream unrecognised JS placed after downstream simple calc with no /CO:
    # stale stored upstream 999 must NOT be consumed; both blank + needs_review.
    ctx, result = fill(
        tmp_path / "unrec",
        _make_chained_calc_pdf(
            include_co=False, upstream_js="event.value = Math.random();",
        ),
        {"a": "10"},
    )
    values = field_values(produced_bytes(ctx, result))
    assert values["total"] is None
    assert values["grand"] is None
    assert result["data"]["needs_review"] is True

    # Cycle: grand depends on total, total depends on grand -> both blanked.
    ctx, result = fill(
        tmp_path / "cycle",
        _make_chained_calc_pdf(
            include_co=False,
            upstream_js='AFSimple_Calculate("SUM", new Array("grand", "a"));',
            grand_js='AFSimple_Calculate("SUM", new Array("total", "b"));',
        ),
        {"a": "10"},
    )
    values = field_values(produced_bytes(ctx, result))
    assert values["total"] is None
    assert values["grand"] is None
    assert result["data"]["needs_review"] is True
    assert any("calculation_cycle_not_recomputed" in w
               for w in result["data"]["warnings"])

    # Explicit /CO contradiction (grand listed before total): fail closed.
    ctx, result = fill(
        tmp_path / "contra",
        _make_chained_calc_pdf(include_co=True, co_order="reversed"),
        {"a": "10"},
    )
    values = field_values(produced_bytes(ctx, result))
    assert values["total"] == "13"
    assert values["grand"] is None
    assert result["data"]["needs_review"] is True
    assert any("calculation_co_order_contradiction:grand" in w
               for w in result["data"]["warnings"])


@pytest.mark.parametrize("label,sig_factory", [
    (
        "type_sig_nonzero_contents_no_byterange",
        lambda pdf: pikepdf.Dictionary(
            Type=pikepdf.Name("/Sig"),
            Contents=pikepdf.String(b"\x01\x02\x03\x04" * 8),
        ),
    ),
    (
        "zero_contents_valid_byterange_no_type",
        lambda pdf: pikepdf.Dictionary(
            ByteRange=pikepdf.Array([0, 100, 200, 100]),
            Contents=pikepdf.String(b"\x00" * 64),
        ),
    ),
    (
        "byterange_only_no_type_no_contents",
        lambda pdf: pikepdf.Dictionary(
            ByteRange=pikepdf.Array([0, 100, 200, 100]),
        ),
    ),
    (
        "typeless_nonzero_contents_only",
        lambda pdf: pikepdf.Dictionary(
            Contents=pikepdf.String(b"\xde\xad\xbe\xef" * 8),
        ),
    ),
])
def test_u35_residual2_bare_sig_variants_refused_and_stripped(
    tmp_path, label, sig_factory
):
    pdf = pikepdf.open(io.BytesIO(make_form_pdf()))
    pdf.Root.OrphanSig = pdf.make_indirect(sig_factory(pdf))
    buf = io.BytesIO()
    pdf.save(buf)
    data = buf.getvalue()

    # Must refuse without allow_invalidate_signatures.
    ctx, _ = make_ctx(tmp_path / f"{label}_refuse", data,
                      {"source": "ARTIFACT", "values": {"name": "Ada"}})
    with pytest.raises(Exception) as exc:
        forms.run(ctx)
    assert exc.value.error_code == "signed_form_protected"

    # With allow_invalidate_signatures, must strip and rescan clean.
    ctx, result = fill(tmp_path / f"{label}_strip", data, {"name": "Ada"},
                       allow_invalidate_signatures=True)
    out = produced_bytes(ctx, result)
    reopened = pikepdf.open(io.BytesIO(out))
    orphan = reopened.Root.get("/OrphanSig")
    assert orphan is not None
    assert "/Contents" not in orphan and "/ByteRange" not in orphan
    from worker.engines import sig_verify
    assert sig_verify.scan(reopened, len(out)).protected is False


def test_u35_residual2_normal_text_annot_not_falsely_flagged(tmp_path):
    pdf = pikepdf.open(io.BytesIO(make_form_pdf()))
    page = pdf.pages[0]
    typed_annot = pdf.make_indirect(pikepdf.Dictionary(
        Type=pikepdf.Name("/Annot"),
        Subtype=pikepdf.Name("/Text"),
        Rect=pikepdf.Array([10, 10, 30, 30]),
        Contents=pikepdf.String("Reviewer note"),
    ))
    typeless_annot = pdf.make_indirect(pikepdf.Dictionary(
        Subtype=pikepdf.Name("/Text"),
        Rect=pikepdf.Array([40, 10, 60, 30]),
        Contents=pikepdf.String("Second note"),
    ))
    page.Annots.append(typed_annot)
    page.Annots.append(typeless_annot)
    buf = io.BytesIO()
    pdf.save(buf)
    data = buf.getvalue()

    ctx, result = fill(tmp_path, data, {"name": "Ada"})
    assert result["data"]["filled_count"] == 1


def test_u35_residual3_password_flatten_never_stamps_plaintext_ap(tmp_path):
    # Nonconforming/malicious producer stores plaintext inside the widget /AP
    # of an untouched password field. Flatten must regenerate a masked
    # appearance rather than stamping the pre-existing /AP verbatim.
    pdf = pikepdf.open(io.BytesIO(make_form_pdf()))
    font = pdf.Root.AcroForm.DR.Font.Helv
    plain_ap = pdf.make_stream(
        b"BT /Helv 12 Tf 4 6 Td (TopSecret99) Tj ET"
    )
    plain_ap.Type = pikepdf.Name("/XObject")
    plain_ap.Subtype = pikepdf.Name("/Form")
    plain_ap.BBox = pikepdf.Array([0, 0, 248, 24])
    plain_ap.Resources = pikepdf.Dictionary(
        Font=pikepdf.Dictionary(Helv=font)
    )
    for fld in pdf.Root.AcroForm.Fields:
        if str(fld.get("/T", "")) == "secret":
            fld.V = pikepdf.String("TopSecret99")
            fld.AP = pikepdf.Dictionary(N=plain_ap)
    buf = io.BytesIO()
    pdf.save(buf)

    ctx, result = fill(tmp_path / "valued", buf.getvalue(),
                       {"name": "Ada"}, flatten=True)
    out = produced_bytes(ctx, result)
    assert any("password_field_flatten_regenerated_masked:secret" in w
               for w in result["data"]["warnings"])
    src = tmp_path / "valued/flat.pdf"
    src.write_bytes(out)
    text = subprocess.run(
        ["pdftotext", str(src), "-"], check=True,
        capture_output=True, timeout=60,
    ).stdout.decode("utf-8", "replace")
    assert "TopSecret99" not in text
    assert "*" * len("TopSecret99") in re.sub(r"\s+", "", text)
    # Neither flattened nor unflattened companion retains the plaintext /AP.
    for role in ("output", "unflattened"):
        raw_pdf = pikepdf.open(io.BytesIO(produced_bytes(ctx, result, role=role)))
        for obj in raw_pdf.objects:
            if isinstance(obj, pikepdf.Stream):
                assert b"TopSecret99" not in obj.read_bytes()

    # Empty /V with malicious plaintext /AP: discard untrusted /AP cleanly.
    pdf2 = pikepdf.open(io.BytesIO(make_form_pdf()))
    font2 = pdf2.Root.AcroForm.DR.Font.Helv
    leak_ap = pdf2.make_stream(
        b"BT /Helv 12 Tf 4 6 Td (LeakPlaintext) Tj ET"
    )
    leak_ap.Type = pikepdf.Name("/XObject")
    leak_ap.Subtype = pikepdf.Name("/Form")
    leak_ap.BBox = pikepdf.Array([0, 0, 248, 24])
    leak_ap.Resources = pikepdf.Dictionary(
        Font=pikepdf.Dictionary(Helv=font2)
    )
    for fld in pdf2.Root.AcroForm.Fields:
        if str(fld.get("/T", "")) == "secret":
            fld.AP = pikepdf.Dictionary(N=leak_ap)
    buf2 = io.BytesIO()
    pdf2.save(buf2)

    ctx2, result2 = fill(tmp_path / "empty_v", buf2.getvalue(),
                         {"name": "Ada"}, flatten=True)
    out2 = produced_bytes(ctx2, result2)
    assert any("password_field_untrusted_ap_discarded:secret" in w
               for w in result2["data"]["warnings"])
    src2 = tmp_path / "empty_v/flat.pdf"
    src2.write_bytes(out2)
    text2 = subprocess.run(
        ["pdftotext", str(src2), "-"], check=True,
        capture_output=True, timeout=60,
    ).stdout.decode("utf-8", "replace")
    assert "LeakPlaintext" not in text2
    for role in ("output", "unflattened"):
        raw_pdf = pikepdf.open(io.BytesIO(produced_bytes(ctx2, result2, role=role)))
        for obj in raw_pdf.objects:
            if isinstance(obj, pikepdf.Stream):
                assert b"LeakPlaintext" not in obj.read_bytes()


# ------------------------- U3.5 security review Blockers 1-3 + Majors 1-2

def test_u35_sec_blocker1_zero_rect_password_widget_pruned_and_sanitised(
    tmp_path,
):
    # Blocker 1 (Probe 4B): degenerate/zero-area /Rect password widget must
    # still have its untrusted /AP stripped and be pruned from page /Annots
    # on flatten, leaking neither /AP nor /V in output or unflattened.
    pdf = pikepdf.open(io.BytesIO(make_form_pdf()))
    page = pdf.pages[0]
    font = pdf.Root.AcroForm.DR.Font.Helv
    plain_ap = pdf.make_stream(
        b"BT /Helv 12 Tf 4 6 Td (ZeroRectSecret) Tj ET"
    )
    plain_ap.Type = pikepdf.Name("/XObject")
    plain_ap.Subtype = pikepdf.Name("/Form")
    plain_ap.BBox = pikepdf.Array([0, 0, 100, 20])
    plain_ap.Resources = pikepdf.Dictionary(Font=pikepdf.Dictionary(Helv=font))
    zero_pw = pdf.make_indirect(pikepdf.Dictionary(
        FT=pikepdf.Name("/Tx"),
        T=pikepdf.String("zero_pw"),
        Subtype=pikepdf.Name("/Widget"),
        Rect=pikepdf.Array([10, 10, 10, 10]),
        P=page.obj,
        Ff=(1 << 13),
        V=pikepdf.String("ZeroRectSecret"),
        AP=pikepdf.Dictionary(N=plain_ap),
        DA=pikepdf.String("/Helv 12 Tf 0 g"),
    ))
    pdf.Root.AcroForm.Fields.append(zero_pw)
    page.Annots.append(zero_pw)
    buf = io.BytesIO()
    pdf.save(buf)

    ctx, result = fill(tmp_path / "flat", buf.getvalue(),
                       {"name": "Ada"}, flatten=True)
    out = produced_bytes(ctx, result, role="output")
    unflat = produced_bytes(ctx, result, role="unflattened")
    out_pdf = pikepdf.open(io.BytesIO(out))
    assert out_pdf.pages[0].get("/Annots") is None
    assert b"ZeroRectSecret" not in out
    for raw_bytes in (out, unflat):
        p = pikepdf.open(io.BytesIO(raw_bytes))
        for obj in p.objects:
            if isinstance(obj, pikepdf.Stream):
                assert b"ZeroRectSecret" not in obj.read_bytes()

    # Minor 1 (Probe 4D): untouched password plaintext /AP also sanitised
    # when flatten=False.
    pdf2 = pikepdf.open(io.BytesIO(make_form_pdf()))
    font2 = pdf2.Root.AcroForm.DR.Font.Helv
    plain_ap2 = pdf2.make_stream(
        b"BT /Helv 12 Tf 4 6 Td (NonFlatSecret) Tj ET"
    )
    plain_ap2.Type = pikepdf.Name("/XObject")
    plain_ap2.Subtype = pikepdf.Name("/Form")
    plain_ap2.BBox = pikepdf.Array([0, 0, 248, 24])
    plain_ap2.Resources = pikepdf.Dictionary(
        Font=pikepdf.Dictionary(Helv=font2)
    )
    for fld in pdf2.Root.AcroForm.Fields:
        if str(fld.get("/T", "")) == "secret":
            fld.V = pikepdf.String("NonFlatSecret")
            fld.AP = pikepdf.Dictionary(N=plain_ap2)
    buf2 = io.BytesIO()
    pdf2.save(buf2)
    ctx2, res2 = fill(tmp_path / "nonflat", buf2.getvalue(),
                      {"name": "Ada"}, flatten=False)
    out2 = produced_bytes(ctx2, res2)
    p2 = pikepdf.open(io.BytesIO(out2))
    for obj in p2.objects:
        if isinstance(obj, pikepdf.Stream):
            assert b"NonFlatSecret" not in obj.read_bytes()


def test_u35_sec_major1_password_empty_v_ok_and_nonstring_v_fails_closed(
    tmp_path,
):
    # Probe 4A: untouched empty password /V () must flatten cleanly.
    pdf = pikepdf.open(io.BytesIO(make_form_pdf()))
    for fld in pdf.Root.AcroForm.Fields:
        if str(fld.get("/T", "")) == "secret":
            fld.V = pikepdf.String("")
    buf = io.BytesIO()
    pdf.save(buf)
    ctx, res = fill(tmp_path / "empty", buf.getvalue(),
                    {"name": "Ada"}, flatten=True)
    assert res["data"]["state"] == "completed"

    # Probes 4G & 4J: non-String /V (dict or stream) must fail closed on flatten.
    for kind in ("dict", "stream"):
        pdf_bad = pikepdf.open(io.BytesIO(make_form_pdf()))
        for fld in pdf_bad.Root.AcroForm.Fields:
            if str(fld.get("/T", "")) == "secret":
                fld.V = (
                    pikepdf.Dictionary(K=pikepdf.String("bad"))
                    if kind == "dict"
                    else pdf_bad.make_stream(b"bad")
                )
        buf_bad = io.BytesIO()
        pdf_bad.save(buf_bad)
        ctx_bad, _ = make_ctx(
            tmp_path / f"bad_{kind}", buf_bad.getvalue(),
            {"source": "ARTIFACT", "values": {"name": "Ada"}, "flatten": True},
        )
        with pytest.raises(Exception) as exc:
            forms.run(ctx_bad)
        assert exc.value.error_code == "validation_failed"


def test_u35_sec_blocker2_calc_clear_unanchored_js_and_transitive_co(tmp_path):
    # Probe 2A: clearing a calc input (None) must evict its stale value and
    # blank the dependent calc with needs_review=True.
    data = make_form_pdf(
        calc_js='AFSimple_Calculate("SUM", new Array("a", "b"));'
    )
    ctx, res = fill(tmp_path / "clear", data, {"name": "Ada", "a": None})
    vals = field_values(produced_bytes(ctx, res))
    assert vals["a"] is None
    assert vals["total"] is None
    assert res["data"]["needs_review"] is True

    # Probe 2B: compound/conditional JS around AFSimple_Calculate must fail closed.
    for idx, js in enumerate([
        'AFSimple_Calculate("SUM", new Array("a", "b")); event.value = event.value * 2;',
        'if (true) { AFSimple_Calculate("SUM", new Array("a", "b")); }',
        'AFSimple_Calculate("SUM", ["a", foo(), "b"]);',
    ]):
        ctx_j, res_j = fill(
            tmp_path / f"js_{idx}", make_form_pdf(calc_js=js),
            {"name": "Ada", "a": "20"},
        )
        vals_j = field_values(produced_bytes(ctx_j, res_j))
        assert vals_j["total"] is None, js
        assert res_j["data"]["needs_review"] is True, js

    # Major 2 (Probe 2C): transitive /CO contradiction across omitted middle node.
    pdf = pikepdf.Pdf.new()
    page = pdf.add_blank_page(page_size=(612, 792))
    fields, annots = [], []
    def add(name, y, value, calc=None):
        f = _widget_field(pdf, page, "Tx", name, (72, y, 220, y + 24),
                          V=pikepdf.String(value))
        if calc:
            f.AA = pikepdf.Dictionary(C=pikepdf.Dictionary(
                S=pikepdf.Name("/JavaScript"), JS=pikepdf.String(calc),
            ))
        fields.append(f); annots.append(f)
        return f
    fc = add("c", 660, "777", 'AFSimple_Calculate("SUM", new Array("b", "x"));')
    add("b", 620, "888", 'AFSimple_Calculate("SUM", new Array("a", "x"));')
    fa = add("a", 580, "999", 'AFSimple_Calculate("SUM", new Array("x", "y"));')
    add("x", 540, "2")
    add("y", 500, "3")
    page.Annots = pikepdf.Array(annots)
    pdf.Root.AcroForm = pikepdf.Dictionary(
        Fields=pikepdf.Array(fields),
        CO=pikepdf.Array([fc, fa]),  # c before a with b omitted
        DA=pikepdf.String("/Helv 12 Tf 0 g"),
        NeedAppearances=False,
    )
    buf = io.BytesIO()
    pdf.save(buf)
    ctx_t, res_t = fill(tmp_path / "trans", buf.getvalue(), {"x": "10"})
    vals_t = field_values(produced_bytes(ctx_t, res_t))
    assert vals_t["a"] == "13"
    assert vals_t["b"] == "23"
    assert vals_t["c"] is None
    assert res_t["data"]["needs_review"] is True
    assert any("calculation_co_order_contradiction:c" in w
               for w in res_t["data"]["warnings"])


@pytest.mark.parametrize("label,inject", [
    (
        "direct_inline_type_sig",
        lambda pdf: setattr(pdf.Root, "DirectSig", pikepdf.Dictionary(
            Type=pikepdf.Name("/Sig"),
            ByteRange=pikepdf.Array([0, 10, 20, 30]),
            Contents=pikepdf.String(b"\x30\x82\x01\x02" * 8),
        )),
    ),
    (
        "direct_nested_array_sig",
        lambda pdf: setattr(pdf.Root, "DirectArr", pikepdf.Array([
            pikepdf.Dictionary(
                Type=pikepdf.Name("/Sig"),
                Contents=pikepdf.String(b"\x30\x82\x01\x02" * 8),
            )
        ])),
    ),
    (
        "indirect_doctimestamp_contents_only",
        lambda pdf: setattr(pdf.Root, "OrphanTS", pdf.make_indirect(
            pikepdf.Dictionary(
                Type=pikepdf.Name("/DocTimeStamp"),
                Contents=pikepdf.String(b"\x30\x82\x01\x02" * 8),
            )
        )),
    ),
    (
        "typed_custom_with_filter_subfilter_contents",
        lambda pdf: setattr(pdf.Root, "CustomSig", pdf.make_indirect(
            pikepdf.Dictionary(
                Type=pikepdf.Name("/CustomObj"),
                Filter=pikepdf.Name("/Adobe.PPKLite"),
                SubFilter=pikepdf.Name("/adbe.pkcs7.detached"),
                Contents=pikepdf.String(b"\x30\x82\x01\x02" * 8),
            )
        )),
    ),
])
def test_u35_sec_blocker3_direct_inline_sig_and_doctimestamp(
    tmp_path, label, inject
):
    pdf = pikepdf.open(io.BytesIO(make_form_pdf()))
    inject(pdf)
    buf = io.BytesIO()
    pdf.save(buf)
    data = buf.getvalue()

    ctx, _ = make_ctx(tmp_path / f"{label}_refuse", data,
                      {"source": "ARTIFACT", "values": {"name": "Ada"}})
    with pytest.raises(Exception) as exc:
        forms.run(ctx)
    assert exc.value.error_code == "signed_form_protected"

    ctx2, res2 = fill(tmp_path / f"{label}_strip", data, {"name": "Ada"},
                      allow_invalidate_signatures=True)
    out = produced_bytes(ctx2, res2)
    reopened = pikepdf.open(io.BytesIO(out))
    from worker.engines import sig_verify
    assert sig_verify.scan(reopened, len(out)).protected is False
