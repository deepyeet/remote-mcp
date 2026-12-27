#!/usr/bin/env python3
"""U3.5 Task 3 in-container hard gate (synthetic only).

Executes inside the hardened offline rootless worker container
(--network=none, --read-only, --cap-drop=ALL, no-new-privileges,
verified read-only models mount) to prove all v1.1 container gates:
  1. Capabilities probe: 5/5 models verified, exiftool/qpdf/poppler/
     tesseract/rapidocr available, ghostscript unavailable, warnings [].
  2. 11-channel redaction sentinel with live qpdf + pdftotext: 0 residue,
     mask variance == 0, outside SSIM >= 0.995, clean page 2 vector copy.
  3. CJK form render-back with pinned NotoSansCJK-Regular.ttc: JP/TC/SC
     fill -> verify_passed, PDFium + Poppler pdftoppm ink > 20 (0 tofu),
     pdftotext round-trip via /ToUnicode, Type0/Identity-H subset, plus
     U3.2 residual checks (topological calc without /CO, bare sig refusal,
     password flatten masked regen).
  4. ExifTool strip-residue verification: live exiftool binary, stay-open
     pool available, GPS/SerialNumber/Artist/UserComment/ImageDescription
     stripped with exiftool="available" in manifest and 0 sensitive tags
     on direct ExifTool re-read; HEIC fails honestly unsupported_format.
  5. Corpus isolation + hidden-text sentinel: two principals get isolated
     SQLite DBs; hidden 3 Tr text is flagged and never indexed.

Usage: python3 tests/security/test_u35_container_gate.py [image]
"""

from __future__ import annotations

import json
import os
import pathlib
import subprocess
import sys

IMAGE = sys.argv[1] if len(sys.argv) > 1 else "remote-mcp-doc-worker:u35-gate"
LIVE_MODELS = pathlib.Path.home() / ".local/share/remote-mcp/docstore/models"

INNER_SCRIPT = r"""
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pikepdf
from PIL import Image

sys.path.insert(0, "/opt/remote-mcp")
sys.path.insert(0, "/opt/remote-mcp/worker")

import registry
from worker.engines import cjk_appearance, exiftool_pool, redact_verify, sig_verify
from worker.ops import corpus, forms, image_process, redact, search as search_op

results: dict[str, Any] = {}

# ---- 1. Capabilities probe ----
manifest = registry.parse_manifest(
    Path("/opt/remote-mcp/deploy/doc-worker/models/MANIFEST.sha256").read_text()
)
caps = registry.probe_capabilities(
    models_dir=Path("/docstore/models"), manifest=manifest
)
by_eng = {e["name"]: e for e in caps.engines}
assert caps.models_verified is True, f"models not verified: {caps.models}"
assert caps.warnings == [], f"unexpected warnings: {caps.warnings}"
for req in (
    "pikepdf", "pypdfium2", "pdfplumber", "pillow", "opencv", "onnxruntime",
    "rapidocr", "rapidocr_small", "ocrmypdf", "numpy",
    "tesseract", "qpdf", "poppler", "exiftool",
):
    assert by_eng.get(req, {}).get("available") is True, f"engine {req} unavailable: {by_eng.get(req)}"
assert by_eng["ghostscript"]["available"] is False
assert shutil.which("qpdf") and shutil.which("pdftotext") and shutil.which("pdftoppm") and shutil.which("exiftool")
results["capabilities"] = {
    "models_verified": len(caps.models),
    "exiftool": by_eng["exiftool"],
    "warnings": caps.warnings,
}

tmp = Path(tempfile.mkdtemp(prefix="u35-gate-", dir="/tmp"))
artifacts_dir = tmp / "artifacts"
cache_dir = tmp / "cache"
artifacts_dir.mkdir(mode=0o700)
cache_dir.mkdir(mode=0o700)

seq = [0]

def put_artifact(data: bytes) -> str:
    digest = hashlib.sha256(data).hexdigest()
    p = artifacts_dir / "sha256" / digest[:2] / digest
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(data)
    return "sha256:" + digest

@dataclass
class Ctx:
    args: dict[str, Any]
    staging_dir: Path
    tmp_dir: Path
    artifacts_dir: Path
    models_dir: Path = Path("/docstore/models")
    cache_dir: Path = cache_dir
    tool: str = ""
    secrets: dict[str, str] = field(default_factory=dict)
    principal_hash: str = "a" * 64
    deadline_ms: int = 300_000
    def progress(self, done, total, stage):
        pass

def make_ctx(tool: str, args: dict[str, Any], principal: str = "a" * 64) -> Ctx:
    seq[0] += 1
    job = tmp / "jobs" / f"job_u35gate{seq[0]:04d}"
    (job / "staging").mkdir(parents=True, exist_ok=True)
    (job / "tmp").mkdir(parents=True, exist_ok=True)
    return Ctx(
        args=args, staging_dir=job / "staging", tmp_dir=job / "tmp",
        artifacts_dir=artifacts_dir, tool=tool, principal_hash=principal,
    )

# ---- 2. 11-channel redaction sentinel in container (qpdf + pdftotext live) ----
TOKENS = {
    "body_text": "SENTINELBODY7f3a91",
    "split_tj": "SENTINELSPLIT8b2c44",
    "ocr_layer": "SENTINELOCR51d0e7",
    "info_dict": "SENTINELINFOa91c02",
    "xmp_metadata": "SENTINELXMP3e77b1",
    "outlines": "SENTINELOUTLINEc4d815",
    "embedded_files": "SENTINELEMBED90ab3f",
    "annotations": "SENTINELANNOT6f1e29",
    "acroform_values": "SENTINELFIELDd2086a",
    "thumbnails": "SENTINELTHUMB47c9d0",
    "incremental_history": "SENTINELINCRb5a731",
}

def build_sentinel_pdf() -> bytes:
    from pikepdf import Array, Dictionary, Name
    pdf = pikepdf.new()
    font = pdf.make_indirect(Dictionary(
        Type=Name("/Font"), Subtype=Name("/Type1"),
        BaseFont=Name("/Helvetica"), Encoding=Name("/WinAnsiEncoding"),
    ))
    page1 = pdf.add_blank_page(page_size=(612, 792))
    page1.Resources = Dictionary(Font=Dictionary(F1=font))
    split = TOKENS["split_tj"]
    half = len(split) // 2
    main = pdf.make_stream((
        "BT /F1 14 Tf 72 720 Td 22 TL\n"
        "(Synthetic U3.5 container redaction fixture) Tj T*\n"
        f"(Visible body token {TOKENS['body_text']}) Tj T*\n"
        f"[({split[:half]}) 120 ({split[half:]})] TJ T*\n"
        "(Ordinary line surviving on page one.) Tj T*\n"
        "ET"
    ).encode())
    ocr = pdf.make_stream((
        "BT 3 Tr /F1 14 Tf 72 600 Td "
        f"(OCR layer {TOKENS['ocr_layer']}) Tj ET"
    ).encode())
    page1.Contents = Array([main, ocr])
    page2 = pdf.add_blank_page(page_size=(612, 792))
    page2.Resources = Dictionary(Font=Dictionary(F1=font))
    page2.Contents = pdf.make_stream(
        b"BT /F1 14 Tf 72 720 Td (Clean unaffected vector page two.) Tj ET"
    )
    with pdf.open_metadata() as meta:
        meta["dc:title"] = TOKENS["xmp_metadata"]
    pdf.docinfo["/Title"] = f"Redaction {TOKENS['incremental_history']}"
    with pdf.open_outline() as outline:
        outline.root.append(pikepdf.OutlineItem(TOKENS["outlines"], 0))
    pdf.attachments["synthetic-note.txt"] = (
        f"embedded payload {TOKENS['embedded_files']}\n".encode()
    )
    annot = pdf.make_indirect(Dictionary(
        Type=Name("/Annot"), Subtype=Name("/Text"),
        Rect=Array([480, 720, 500, 740]),
        Contents=TOKENS["annotations"],
    ))
    fld = pdf.make_indirect(Dictionary(
        Type=Name("/Annot"), Subtype=Name("/Widget"),
        FT=Name("/Tx"), T="synthetic_field",
        V=TOKENS["acroform_values"],
        Rect=Array([56, 120, 320, 142]), F=4,
    ))
    page1.Annots = Array([annot, fld])
    pdf.Root.AcroForm = pdf.make_indirect(Dictionary(
        Fields=Array([fld]), DA="/Helv 11 Tf 0 g",
    ))
    tt = TOKENS["thumbnails"].encode()
    raster = (b"\xff\x00\x00" * 30)[:90 - len(tt)] + tt
    thumb = pdf.make_stream(raster)
    thumb.Type = Name("/XObject")
    thumb.Subtype = Name("/Image")
    thumb.Width = 10
    thumb.Height = 3
    thumb.ColorSpace = Name("/DeviceRGB")
    thumb.BitsPerComponent = 8
    page1.Thumb = thumb
    buf = io.BytesIO()
    pdf.save(buf, compress_streams=False)
    base = buf.getvalue()
    with pikepdf.open(io.BytesIO(base)) as p2:
        root_num = p2.Root.objgen[0]
        max_num = max(obj.objgen[0] for obj in p2.objects)
    prev = int(re.findall(rb"startxref\s+(\d+)", base)[-1])
    new_num = max_num + 1
    offset = len(base)
    rev = f"{new_num} 0 obj\n<< /Title (Redaction {TOKENS['info_dict']}) >>\nendobj\n".encode()
    xref_off = offset + len(rev)
    xref = (
        f"xref\n{new_num} 1\n{offset:010d} 00000 n \n"
        f"trailer\n<< /Size {new_num + 1} /Root {root_num} 0 R "
        f"/Info {new_num} 0 R /Prev {prev} >>\n"
        f"startxref\n{xref_off}\n%%EOF\n"
    ).encode()
    return base + rev + xref

sent_id = put_artifact(build_sentinel_pdf())
targets = [
    {"kind": "text", "query": TOKENS["body_text"]},
    {"kind": "text", "query": TOKENS["split_tj"]},
    {"kind": "text", "query": TOKENS["ocr_layer"]},
    {"kind": "field", "field_names": ["synthetic_field"]},
]
pctx = make_ctx("document_redact", {
    "source": sent_id, "mode": "preview", "scope": "affected_pages",
    "targets": targets, "re_ocr": True,
})
pres = redact.run(pctx)
pdata = pres["data"]
assert pdata["verification_passed"] is True, pdata
prev_bytes = (pctx.staging_dir / pres["produced_files"][0]["rel_path"]).read_bytes()
prev_id = put_artifact(prev_bytes)
rctx = make_ctx("document_redact", {
    "source": sent_id, "mode": "apply", "scope": "affected_pages",
    "targets": targets, "re_ocr": True,
    "preview_artifact_id": pdata["preview_artifact_id"],
    "preview_binding_hash": pdata["preview_binding_hash"],
})
rres = redact.run(rctx)
rdata = rres["data"]
out_pdf = (rctx.staging_dir / rres["produced_files"][0]["rel_path"]).read_bytes()
assert rdata["state"] == "completed"
assert rdata["verification_passed"] is True, rdata
vrep = rdata["verification_report"]
assert vrep["channels_checked"] == list(redact_verify.CHANNELS), vrep
assert vrep["residue_count"] == 0, vrep
assert vrep["detector_rerun_hits"] == 0, vrep
assert vrep["mask_uniform"] is True, vrep
assert vrep["outside_ssim_min"] >= 0.995, vrep
assert vrep["affected_pages"] == [1], vrep
decomp = redact_verify.decompressed_bytes(out_pdf, rctx.tmp_dir)
pdfium_txt = "\n".join(redact_verify.extract_text_pdfium(out_pdf))
poppler_txt = redact_verify.extract_text_pdftotext(out_pdf, rctx.tmp_dir) or ""
for ch, tok in TOKENS.items():
    assert tok.encode() not in out_pdf, f"raw leak {ch}"
    assert tok.encode("utf-16-be") not in out_pdf, f"utf16 leak {ch}"
    assert tok.encode() not in decomp, f"qdf leak {ch}"
    assert tok not in pdfium_txt, f"pdfium leak {ch}"
    assert tok not in poppler_txt, f"poppler leak {ch}"
assert "Clean unaffected vector page two." in poppler_txt
assert out_pdf.count(b"%%EOF") == 1
results["redact_11_channel"] = {
    "passed": True,
    "affected_pages": vrep["affected_pages"],
    "ssim_min": vrep["outside_ssim_min"],
    "channels_checked": len(vrep["channels_checked"]),
    "qpdf_live": True,
    "pdftotext_live": True,
}

# ---- 3. CJK form render-back + U3.2 residuals in container ----
cjk_path = cjk_appearance.find_cjk_font(Path("/docstore/models"))
assert cjk_path == Path("/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc"), cjk_path

def make_cjk_form() -> bytes:
    pdf = pikepdf.Pdf.new()
    page = pdf.add_blank_page(page_size=(612, 792))
    font = pdf.make_indirect(pikepdf.Dictionary(
        Type=pikepdf.Name("/Font"), Subtype=pikepdf.Name("/Type1"),
        BaseFont=pikepdf.Name("/Helvetica"), Encoding=pikepdf.Name("/WinAnsiEncoding"),
    ))
    page.Resources = pikepdf.Dictionary(Font=pikepdf.Dictionary(Helv=font))
    fields, annots = [], []
    def add_f(name, y, **extra):
        spec = {
            "FT": pikepdf.Name("/Tx"), "T": pikepdf.String(name),
            "Subtype": pikepdf.Name("/Widget"),
            "Rect": pikepdf.Array([72, y, 360, y + 26]),
            "P": page.obj, "DA": pikepdf.String("/Helv 12 Tf 0 g"),
        }
        spec.update(extra)
        f = pdf.make_indirect(pikepdf.Dictionary(**spec))
        fields.append(f); annots.append(f)
        return f
    add_f("jp", 700)
    add_f("tc", 660)
    add_f("sc", 620)
    # Untouched password field with malicious plaintext /AP
    plain_ap = pdf.make_stream(b"BT /Helv 12 Tf 4 6 Td (PlainPwdLeak) Tj ET")
    plain_ap.Type = pikepdf.Name("/XObject")
    plain_ap.Subtype = pikepdf.Name("/Form")
    plain_ap.BBox = pikepdf.Array([0, 0, 288, 26])
    plain_ap.Resources = pikepdf.Dictionary(Font=pikepdf.Dictionary(Helv=font))
    add_f("pw", 580, Ff=(1 << 13), V=pikepdf.String("PlainPwdLeak"),
          AP=pikepdf.Dictionary(N=plain_ap))
    # Chained calc without /CO, downstream placed before upstream
    grand = add_f("grand", 540, V=pikepdf.String("888"))
    grand.AA = pikepdf.Dictionary(C=pikepdf.Dictionary(
        S=pikepdf.Name("/JavaScript"),
        JS=pikepdf.String('AFSimple_Calculate("SUM", new Array("total", "b"));'),
    ))
    total = add_f("total", 500, V=pikepdf.String("999"))
    total.AA = pikepdf.Dictionary(C=pikepdf.Dictionary(
        S=pikepdf.Name("/JavaScript"),
        JS=pikepdf.String('AFSimple_Calculate("SUM", new Array("a", "b"));'),
    ))
    add_f("a", 460, V=pikepdf.String("2"))
    add_f("b", 420, V=pikepdf.String("3"))
    page.Annots = pikepdf.Array(annots)
    pdf.Root.AcroForm = pikepdf.Dictionary(
        Fields=pikepdf.Array(fields),
        DA=pikepdf.String("/Helv 12 Tf 0 g"),
        DR=pikepdf.Dictionary(Font=pikepdf.Dictionary(Helv=font)),
        NeedAppearances=False,
    )
    buf = io.BytesIO()
    pdf.save(buf)
    return buf.getvalue()

form_id = put_artifact(make_cjk_form())
fctx = make_ctx("form_fill", {
    "source": form_id,
    "values": {"jp": "東京 太郎", "tc": "陳大文", "sc": "北京市海淀区", "a": "10"},
    "flatten": True,
})
fres = forms.run(fctx)
fdata = fres["data"]
assert fdata["verify_passed"] is True, fdata
assert fdata["needs_review"] is False, fdata
flat_bytes = (fctx.staging_dir / fres["produced_files"][0]["rel_path"]).read_bytes()
unflat_bytes = next(
    (fctx.staging_dir / p["rel_path"]).read_bytes()
    for p in fres["produced_files"] if p["role"] == "unflattened"
)
# Verify chained calc topological without /CO
updf = pikepdf.open(io.BytesIO(unflat_bytes))
uvals = {str(f.get("/T", "")): str(f.get("/V", "")) for f in updf.Root.AcroForm.Fields}
assert uvals["total"] == "13" and uvals["grand"] == "16", uvals
# Verify Type0/Identity-H subset + /ToUnicode
fpdf = pikepdf.open(io.BytesIO(flat_bytes))
t0 = [o for o in fpdf.objects if isinstance(o, pikepdf.Dictionary) and str(o.get("/Subtype", "")) == "/Type0"]
assert len(t0) == 1 and re.match(r"/[A-Z]{6}\+NotoSansCJK", str(t0[0].BaseFont))
# Dual-renderer check: Poppler pdftoppm ink > 20 in every CJK rect & pdftotext round-trip
fsrc = tmp / "cjk_flat.pdf"
fsrc.write_bytes(flat_bytes)
subprocess.run(["pdftoppm", "-png", "-r", "144", "-f", "1", "-l", "1", str(fsrc), str(tmp / "cjkpage")], check=True)
pimg = Image.open(next(tmp.glob("cjkpage*.png"))).convert("L")
scale = 144 / 72
inks = {}
for name, y in (("jp", 700), ("tc", 660), ("sc", 620)):
    reg = pimg.crop((int(72 * scale), int((792 - (y + 26)) * scale), int(360 * scale), int((792 - y) * scale)))
    ink = sum(reg.histogram()[:160])
    assert ink > 20, f"no CJK ink for {name}: {ink}"
    inks[name] = ink
ptxt = subprocess.run(["pdftotext", str(fsrc), "-"], check=True, capture_output=True).stdout.decode("utf-8", "replace")
compact_ptxt = re.sub(r"\s+", "", ptxt)
for tok in ("東京太郎", "陳大文", "北京市海淀区", "*" * len("PlainPwdLeak")):
    assert tok in compact_ptxt, f"missing {tok!r} in pdftotext"
assert "PlainPwdLeak" not in ptxt
results["cjk_form_render_back"] = {
    "font_path": str(cjk_path),
    "verify_passed": fdata["verify_passed"],
    "pdftoppm_inks": inks,
    "calc_topological_no_co": {"total": uvals["total"], "grand": uvals["grand"]},
    "password_flatten_masked": True,
}

# ---- 4. ExifTool strip-residue + HEIC unsupported_format in container ----
with exiftool_pool.ExifToolPool() as pool:
    assert pool.available() is True
    # Create JPEG with sensitive EXIF tags injected via live exiftool
    raw_jpg = tmp / "with_exif.jpg"
    icc = bytearray(256)
    icc[0:4] = (256).to_bytes(4, "big")
    icc[12:16] = b"mntr"
    icc[36:40] = b"acsp"
    Image.new("RGB", (200, 150), (120, 160, 200)).save(
        raw_jpg, format="JPEG", quality=92, icc_profile=bytes(icc)
    )
    subprocess.run([
        "exiftool", "-overwrite_original",
        "-GPSLatitude=35.6895", "-GPSLongitude=139.6917",
        "-SerialNumber=SN99887766", "-Artist=SecretArtist",
        "-UserComment=PrivateNote", "-ImageDescription=SecretDesc",
        str(raw_jpg),
    ], check=True, capture_output=True)
    before_tags = pool.tag_names(raw_jpg)
    before_sensitive = pool.sensitive_residue(raw_jpg)
    assert before_sensitive, before_tags

    img_id = put_artifact(raw_jpg.read_bytes())
    ictx = make_ctx("image_process", {
        "sources": [img_id],
        "ops": [{"op": "strip_metadata", "keep_icc": True}],
    })
    ires = image_process.run(ictx)
    idata = ires["data"]
    assert idata["processed_count"] == 1 and idata["failed_count"] == 0, idata
    files = {p["rel_path"]: (ictx.staging_dir / p["rel_path"]) for p in ires["produced_files"]}
    imani = json.loads(files["image-process-manifest.json"].read_text())
    assert imani["exiftool"] == "available", imani
    out_img_path = next(p for k, p in files.items() if k.startswith("image-"))
    leaked = pool.sensitive_residue(out_img_path)
    assert leaked == [], f"sensitive tags survived strip: {leaked}"

# HEIC stays unsupported_format (Decision 4: NO libvips/libheif)
heic_fake = b"\x00\x00\x00\x18ftypheic\x00\x00\x00\x00mif1heic"
heic_id = put_artifact(heic_fake)
hctx = make_ctx("image_process", {
    "sources": [heic_id],
    "ops": [{"op": "convert", "format": "png"}],
})
heic_err = ""
try:
    image_process.run(hctx)
    raise AssertionError("HEIC unexpectedly succeeded")
except Exception as exc:
    heic_err = getattr(exc, "error_code", "")
assert heic_err == "unsupported_format", heic_err
results["exiftool_strip_residue"] = {
    "exiftool_available": True,
    "manifest_exiftool": imani["exiftool"],
    "before_tag_count": len(before_tags),
    "before_sensitive_count": len(before_sensitive),
    "after_sensitive_leaked": leaked,
    "heic_error_code": heic_err,
}

# ---- 5. Corpus isolation + hidden-text sentinel in container ----
def build_corpus_pdf() -> bytes:
    pdf = pikepdf.new()
    font = pdf.make_indirect(pikepdf.Dictionary(
        Type=pikepdf.Name("/Font"), Subtype=pikepdf.Name("/Type1"),
        BaseFont=pikepdf.Name("/Helvetica"), Encoding=pikepdf.Name("/WinAnsiEncoding"),
    ))
    page = pdf.add_blank_page(page_size=(612, 792))
    page.Resources = pikepdf.Dictionary(Font=pikepdf.Dictionary(F1=font))
    page.Contents = pdf.make_stream(
        b"BT /F1 14 Tf 72 720 Td (ALICE_VISIBLE_TOKEN_991 invoice summary) Tj ET\n"
        b"BT /F1 12 Tf 3 Tr 72 640 Td (ALICE_HIDDEN_SENTINEL_772) Tj ET\n"
    )
    buf = io.BytesIO()
    pdf.save(buf)
    return buf.getvalue()

cdoc_id = put_artifact(build_corpus_pdf())
alice = "a" * 64
bob = "b" * 64
ing = corpus.run(make_ctx("corpus_ingest", {"sources": [cdoc_id]}, principal=alice))["data"]
assert ing["indexed_count"] == 1 and ing["skipped_count"] == 0, ing
alice_vis = search_op.run(make_ctx("document_search", {"scope": "corpus", "query": "ALICE_VISIBLE_TOKEN_991"}, principal=alice))["data"]
alice_hid = search_op.run(make_ctx("document_search", {"scope": "corpus", "query": "ALICE_HIDDEN_SENTINEL_772"}, principal=alice))["data"]
bob_vis = search_op.run(make_ctx("document_search", {"scope": "corpus", "query": "ALICE_VISIBLE_TOKEN_991"}, principal=bob))["data"]
assert alice_vis["hit_count"] == 1, alice_vis
assert alice_vis["hidden_text_findings"], "hidden text finding expected"
assert alice_hid["hit_count"] == 0, alice_hid
assert bob_vis["hit_count"] == 0, bob_vis
results["corpus_isolation"] = {
    "alice_visible_hits": alice_vis["hit_count"],
    "alice_hidden_hits": alice_hid["hit_count"],
    "bob_cross_principal_hits": bob_vis["hit_count"],
    "hidden_findings_count": len(alice_vis["hidden_text_findings"]),
}

print(json.dumps({"u35_container_gate": "PASS", **results}))
"""


def main() -> int:
    env = dict(os.environ, DOCKER_HOST=f"unix:///run/user/{os.getuid()}/docker.sock")
    cmd = [
        "docker", "run", "--rm", "-i",
        "--network=none",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        "--user=0:0",
        "--pids-limit=256",
        "--memory=3g", "--memory-swap=3g",
        "--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=512m",
        "-v", f"{LIVE_MODELS}:/docstore/models:ro",
        "--entrypoint", "python3",
        IMAGE, "-",
    ]
    proc = subprocess.run(
        cmd, input=INNER_SCRIPT, text=True, capture_output=True,
        env=env, timeout=300,
    )
    if proc.returncode != 0:
        print(proc.stdout, file=sys.stdout)
        print(proc.stderr, file=sys.stderr)
        return proc.returncode
    print(proc.stdout.strip())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
