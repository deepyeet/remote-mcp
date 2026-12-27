#!/usr/bin/env python3
"""U3.5 v1.1 compiled-binary synthetic E2E.

Builds the Go server binary, launches a hardened rootless worker
container from the target image (default DOC_WORKER_IMAGE or
remote-mcp-doc-worker:u35-gate), and drives deploy/client.py through
every v1.1 tool + tools/list + capabilities + download SHA-256 parity
+ audit redaction:
  - document_capabilities (exiftool available, 5 models verified)
  - image_process (strip_metadata + manifest exiftool=="available")
  - image_stitch (long_receipt 2 overlapping strips)
  - form_inspect + form_fill (CJK JP/TC/SC + topological calc no /CO
    + password flatten + Poppler pdftotext round-trip)
  - document_redact (preview -> apply with binding + sentinel absent)
  - corpus_ingest + document_search (scope=corpus, hidden text excluded)
  - document_pipeline v1.1 recipes (image_batch, form_fill_batch,
    filing_proposal, publish_clean, book_scan, stitch_and_ocr)

Usage: python3 tests/e2e/test_v11_e2e.py [image_ref]
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import pathlib
import re
import socket
import subprocess
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parents[2]
LIVE_MODELS = pathlib.Path.home() / ".local/share/remote-mcp/docstore/models"


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def run(cmd, **kw) -> str:
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=600, **kw)
    if r.returncode != 0:
        raise SystemExit(
            f"FAIL {' '.join(map(str, cmd))}\n"
            f"STDOUT:\n{r.stdout[-3000:]}\nSTDERR:\n{r.stderr[-3000:]}"
        )
    return r.stdout


def _find(obj, key):
    if isinstance(obj, dict):
        if key in obj and obj[key] is not None:
            return obj[key]
        for v in obj.values():
            r = _find(v, key)
            if r is not None:
                return r
    if isinstance(obj, list):
        for v in obj:
            r = _find(v, key)
            if r is not None:
                return r
    return None


def _parse_tool_json(result):
    """Extract parsed structuredContent or text JSON from MCP call_tool result."""
    if isinstance(result, dict):
        if isinstance(result.get("structuredContent"), dict):
            return result["structuredContent"]
        for item in result.get("content") or []:
            if isinstance(item, dict) and isinstance(item.get("text"), str):
                try:
                    return json.loads(item["text"])
                except Exception:
                    pass
    return result


def make_synthetic_fixtures(tmp: pathlib.Path) -> dict[str, pathlib.Path]:
    """Generate synthetic JPEG, overlapping receipt strips, form PDF, redact PDF, corpus PDF."""
    # Use the doc-worker venv python to generate pikepdf/PIL/cv2 synthetic fixtures
    # so we don't depend on host site-packages.
    venv_py = ROOT / "deploy/doc-worker/.venv/bin/python"
    py = str(venv_py) if venv_py.is_file() else sys.executable
    gen = r"""
import io, pathlib, sys
import cv2, numpy as np, pikepdf
from PIL import Image

out = pathlib.Path(sys.argv[1])

# 1. JPEG with minimal EXIF (Maker/Model/ImageDescription via Pillow Exif)
img = Image.new("RGB", (320, 240), (110, 150, 200))
exif = img.getexif()
exif[0x010E] = "SecretDescriptionE2E"
exif[0x013B] = "SecretArtistE2E"
img.save(out / "photo.jpg", format="JPEG", quality=92, exif=exif.tobytes())

# 2. Two overlapping tall receipt strips for image_stitch + stitch_and_ocr
rng = np.random.default_rng(17)
canvas = np.full((1200, 500, 3), 248, np.uint8)
y = 40
while y < 1140:
    x = 50
    while x < 420:
        w = int(rng.integers(24, 72))
        cv2.rectangle(canvas, (x, y), (x + w, y + 14), (25, 25, 25), -1)
        x += w + int(rng.integers(12, 28))
    y += int(rng.integers(48, 68))
Image.fromarray(canvas[:760]).save(out / "strip1.png", format="PNG")
Image.fromarray(canvas[440:]).save(out / "strip2.png", format="PNG")

# 3. Synthetic page photo on dark desk for book_scan
page_img = np.full((1100, 900, 3), (60, 50, 45), np.uint8)
cv2.rectangle(page_img, (150, 120), (750, 960), (250, 250, 246), -1)
for i in range(10):
    cv2.putText(page_img, f"Synthetic Book Page Line {i+1}", (190, 220 + i * 65),
                cv2.FONT_HERSHEY_SIMPLEX, 0.9, (25, 25, 25), 2)
Image.fromarray(page_img).save(out / "book_page.png", format="PNG")

# 4. Synthetic AcroForm PDF (CJK fields + chained calc no /CO + password with plaintext /AP)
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
add_f("jp_name", 700)
add_f("tc_name", 660)
plain_ap = pdf.make_stream(b"BT /Helv 12 Tf 4 6 Td (PlainSecretE2E) Tj ET")
plain_ap.Type = pikepdf.Name("/XObject")
plain_ap.Subtype = pikepdf.Name("/Form")
plain_ap.BBox = pikepdf.Array([0, 0, 288, 26])
plain_ap.Resources = pikepdf.Dictionary(Font=pikepdf.Dictionary(Helv=font))
add_f("secret", 620, Ff=(1 << 13), V=pikepdf.String("PlainSecretE2E"),
      AP=pikepdf.Dictionary(N=plain_ap))
grand = add_f("grand_sum", 580, V=pikepdf.String("888"))
grand.AA = pikepdf.Dictionary(C=pikepdf.Dictionary(
    S=pikepdf.Name("/JavaScript"),
    JS=pikepdf.String('AFSimple_Calculate("SUM", new Array("line_total", "tax_fee"));'),
))
total = add_f("line_total", 540, V=pikepdf.String("999"))
total.AA = pikepdf.Dictionary(C=pikepdf.Dictionary(
    S=pikepdf.Name("/JavaScript"),
    JS=pikepdf.String('AFSimple_Calculate("SUM", new Array("item_price", "tax_fee"));'),
))
add_f("item_price", 500, V=pikepdf.String("20"))
add_f("tax_fee", 460, V=pikepdf.String("30"))
page.Annots = pikepdf.Array(annots)
pdf.Root.AcroForm = pikepdf.Dictionary(
    Fields=pikepdf.Array(fields),
    DA=pikepdf.String("/Helv 12 Tf 0 g"),
    DR=pikepdf.Dictionary(Font=pikepdf.Dictionary(Helv=font)),
    NeedAppearances=False,
)
pdf.save(out / "form.pdf")

# 5. Redaction synthetic PDF (2 pages: page 1 has secret sentinel, page 2 clean vector)
rpdf = pikepdf.Pdf.new()
rf = rpdf.make_indirect(pikepdf.Dictionary(
    Type=pikepdf.Name("/Font"), Subtype=pikepdf.Name("/Type1"),
    BaseFont=pikepdf.Name("/Helvetica"), Encoding=pikepdf.Name("/WinAnsiEncoding"),
))
p1 = rpdf.add_blank_page(page_size=(612, 792))
p1.Resources = pikepdf.Dictionary(Font=pikepdf.Dictionary(F1=rf))
p1.Contents = rpdf.make_stream(
    b"BT /F1 14 Tf 72 720 Td 22 TL "
    b"(Public header line) Tj T* "
    b"(Secret SENTINELE2E998877 token) Tj T* "
    b"(Surviving body line) Tj ET"
)
p2 = rpdf.add_blank_page(page_size=(612, 792))
p2.Resources = pikepdf.Dictionary(Font=pikepdf.Dictionary(F1=rf))
p2.Contents = rpdf.make_stream(
    b"BT /F1 14 Tf 72 720 Td (Clean vector page two) Tj ET"
)
rpdf.save(out / "redact.pdf")

# 6. Corpus synthetic PDF (visible + hidden 3 Tr text)
cpdf = pikepdf.Pdf.new()
cf = cpdf.make_indirect(pikepdf.Dictionary(
    Type=pikepdf.Name("/Font"), Subtype=pikepdf.Name("/Type1"),
    BaseFont=pikepdf.Name("/Helvetica"), Encoding=pikepdf.Name("/WinAnsiEncoding"),
))
cp = cpdf.add_blank_page(page_size=(612, 792))
cp.Resources = pikepdf.Dictionary(Font=pikepdf.Dictionary(F1=cf))
cp.Contents = cpdf.make_stream(
    b"BT /F1 14 Tf 72 720 Td (CORPUSVISIBLE4411 invoice report) Tj ET\n"
    b"BT /F1 12 Tf 3 Tr 72 640 Td (CORPUSHIDDEN8822 secret prompt) Tj ET\n"
)
cpdf.save(out / "corpus.pdf")
"""
    run([py, "-c", gen, str(tmp)])
    return {
        "photo": tmp / "photo.jpg",
        "strip1": tmp / "strip1.png",
        "strip2": tmp / "strip2.png",
        "book_page": tmp / "book_page.png",
        "form": tmp / "form.pdf",
        "redact": tmp / "redact.pdf",
        "corpus": tmp / "corpus.pdf",
    }


def main() -> int:
    image = (
        sys.argv[1]
        if len(sys.argv) > 1
        else os.environ.get("DOC_WORKER_IMAGE", "remote-mcp-doc-worker:u35-gate")
    )
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="u35-v11-e2e-"))
    docker_env = dict(
        os.environ, DOCKER_HOST=f"unix:///run/user/{os.getuid()}/docker.sock"
    )
    # Resolve digest so container env REMOTE_MCP_IMAGE_DIGEST is set cleanly.
    img_id = run(
        ["docker", "inspect", "--format", "{{.Id}}", image], env=docker_env
    ).strip()
    binary = tmp / "remote-mcp"
    run(["go", "build", "-trimpath", "-o", str(binary), "./cmd/remote-mcp"], cwd=ROOT)
    for d in ("docstore", "docstore/artifacts", "docstore/jobs",
              "docstore/cache", "inbox", "export", "state", "sock", "fixtures"):
        (tmp / d).mkdir(mode=0o700, parents=True)
    fixtures = make_synthetic_fixtures(tmp / "fixtures")
    worker_sock = str(tmp / "sock/doc-worker.sock")
    container = f"u35-v11-e2e-worker-{os.getpid()}"
    run([
        "docker", "run", "-d", "--rm", "--name", container,
        "--network=none", "--read-only", "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true", "--user=0:0",
        "--pids-limit=512", "--memory=3g", "--memory-swap=3g",
        "--cpus=4", "--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=256m",
        "-v", f"{tmp}/docstore/artifacts:/docstore/artifacts:ro",
        "-v", f"{LIVE_MODELS}:/docstore/models:ro",
        "-v", f"{tmp}/docstore/jobs:/docstore/jobs",
        "-v", f"{tmp}/docstore/cache:/docstore/cache",
        "-v", f"{tmp}/sock:/run/worker-sock",
        "-e", "REMOTE_MCP_PROFILE=vm-doc",
        "-e", "REMOTE_MCP_HEAVY_SLOTS=1", "-e", "REMOTE_MCP_LIGHT_SLOTS=2",
        "-e", "REMOTE_MCP_REQUIRE_MODELS=1",
        "-e", f"REMOTE_MCP_IMAGE_DIGEST={img_id}",
        image,
    ], env=docker_env)
    deadline = time.time() + 60
    while not pathlib.Path(worker_sock).exists():
        if time.time() > deadline:
            raise SystemExit("e2e worker socket did not appear")
        time.sleep(0.5)
    port = free_port()
    token = "u35v11e2eBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
    config = {
        "token_sha256": hashlib.sha256(token.encode()).hexdigest(),
        "allowed_callers": ["node:loopback"],
        "audit_log": str(tmp / "state/audit.jsonl"),
        "disabled_tools": ["gpu_status", "docker_ps", "docker_logs",
                           "docker_stats", "docker_inspect", "docker_control"],
        "document_pack": {
            "config_version": 1, "enabled": True,
            "deployment_profile": "vm-doc",
            "default_document_access": "off",
            "loopback_document_access": "full",
            "principal_access": [],
            "artifact_visibility": "principal",
            "worker_socket": worker_sock,
            "docstore_dir": str(tmp / "docstore"),
            "allowed_roots": [str(tmp / "inbox")],
            "export_roots": [str(tmp / "export")],
            "allow_hardlinks": False,
            "max_input_bytes": 268435456, "max_docstore_bytes": 16106127360,
            "max_principal_bytes": 16106127360, "max_job_output_bytes": 536870912,
            "read_cache_ttl_minutes": 60, "ephemeral_sensitive_ttl_minutes": 60,
            "derivative_ttl_hours": 168, "job_ttl_hours": 72,
            "heavy_slots": 1, "light_slots": 2,
            "max_light_queue": 16, "max_heavy_queue": 16,
            "sync_timeout_ms": 25000, "max_wait_ms": 20000,
            "allow_ghostscript_fallback": False, "enable_docling": False,
            "enable_mineru": False, "enable_semantic_search": False,
            "enable_url_fetch": False,
        },
    }
    cfg = tmp / "config.json"
    cfg.write_text(json.dumps(config))
    cfg.chmod(0o600)
    proc = subprocess.Popen(
        [str(binary), "--config", str(cfg), "--listen", f"127.0.0.1:{port}",
         "--state-dir", str(tmp / "state")],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )
    summary: dict = {"image": image, "image_id": img_id}
    try:
        deadline = time.time() + 30
        while True:
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=1):
                    break
            except OSError:
                if time.time() > deadline or proc.poll() is not None:
                    raise SystemExit(
                        "server did not start: "
                        + (proc.stdout.read() if proc.stdout else "")
                    )
                time.sleep(0.2)
        sys.path.insert(0, str(ROOT / "deploy"))
        import client as client_mod

        example = json.loads((ROOT / "deploy/connector.example.json").read_text())
        config_client = {
            "provider": "custom.u35_e2e",
            "endpoint": f"http://127.0.0.1:{port}/mcp",
            "tools": set(example["tools"]),
            "host": "127.0.0.1",
        }
        assert len(config_client["tools"]) == 63
        cli = client_mod.Client(
            config_client,
            opener=client_mod.build_client_opener({}),
            base_url=f"http://127.0.0.1:{port}",
            add_surrogate=lambda req, *a: req.add_header(
                "Authorization", f"Bearer {token}"
            ),
        )
        cli.initialize()
        tools = cli.list_tools()
        names = [t["name"] for t in tools.get("tools", [])]
        summary["tools_listed"] = len(names)
        assert len(names) == 52, f"tools/list={len(names)}, want 52"
        for req_tool in (
            "document_capabilities", "image_process", "image_stitch",
            "form_inspect", "form_fill", "document_redact",
            "corpus_ingest", "document_search", "document_pipeline",
        ):
            assert req_tool in names, f"missing tool {req_tool}"

        def call(name, args):
            res = _parse_tool_json(cli.call_tool(name, args))
            job_id = res.get("job_id") if isinstance(res, dict) else None
            deadline = time.time() + 300
            while job_id and isinstance(res, dict) and res.get("state") not in (
                "completed", "failed", "cancelled", None
            ) and time.time() < deadline:
                time.sleep(1.5)
                res = _parse_tool_json(
                    cli.call_tool("job_status", {"job_id": job_id})
                )
            return res

        def download_verified(artifact_id: str, name: str) -> bytes:
            dest = tmp / name
            client_mod.download_artifact(cli, artifact_id, str(dest))
            raw = dest.read_bytes()
            assert hashlib.sha256(raw).hexdigest() == artifact_id.removeprefix("sha256:")
            return raw

        # Upload fixtures
        ids = {
            k: client_mod.upload_file(cli, str(p))["artifact_id"]
            for k, p in fixtures.items()
        }

        # 1. document_capabilities
        caps = call("document_capabilities", {})
        by_eng = {e["name"]: e for e in caps.get("engines", [])}
        assert caps["deployment_profile"] == "vm-doc"
        assert caps["warnings"] == [], caps["warnings"]
        assert by_eng.get("exiftool", {}).get("available") is True, by_eng
        assert len(caps["models"]) == 5 and all(m["verified"] for m in caps["models"])
        summary["capabilities"] = "ok"

        # 2. image_process (strip_metadata + exiftool available)
        ip = call("image_process", {
            "sources": [ids["photo"]],
            "ops": [{"op": "strip_metadata", "keep_icc": False}],
            "wait_ms": 20000,
        })
        assert ip.get("state") == "completed", ip
        mani_bytes = download_verified(ip["manifest_artifact_id"], "ip_mani.json")
        assert json.loads(mani_bytes)["exiftool"] == "available"
        summary["image_process"] = "completed"

        # 3. image_stitch
        st = call("image_stitch", {
            "sources": [ids["strip1"], ids["strip2"]],
            "mode": "long_receipt",
            "wait_ms": 20000,
        })
        assert st.get("state") == "completed", st
        st_bytes = download_verified(st["output_artifact_id"], "stitched.png")
        assert st_bytes.startswith(b"\x89PNG")
        summary["image_stitch"] = "completed"

        # 4. form_inspect + form_fill (CJK + topological calc no /CO + password flatten)
        fi = call("form_inspect", {"source": ids["form"]})
        assert fi.get("form_type") == "acroform", fi
        ff = call("form_fill", {
            "source": ids["form"],
            "values": {"jp_name": "東京 太郎", "tc_name": "陳大文"},
            "flatten": True,
            "wait_ms": 20000,
        })
        assert ff.get("state") == "completed", ff
        assert ff.get("verify_passed") is True, ff
        assert ff.get("needs_review") is False, ff
        ff_bytes = download_verified(ff["output_artifact_id"], "filled_flat.pdf")
        ff_txt = run(["pdftotext", str(tmp / "filled_flat.pdf"), "-"])
        compact = re.sub(r"\s+", "", ff_txt)
        assert "東京太郎" in compact and "陳大文" in compact, ff_txt
        assert "50" in compact and "80" in compact, ff_txt  # topological calc no /CO
        assert "888" not in compact and "999" not in compact, ff_txt
        assert "PlainSecretE2E" not in ff_txt
        assert "*" * len("PlainSecretE2E") in compact
        summary["form_inspect_fill"] = "completed"

        # 5. document_redact (preview -> apply with binding)
        rtargets = [{"kind": "text", "query": "SENTINELE2E998877"}]
        rp = call("document_redact", {
            "source": ids["redact"], "mode": "preview",
            "scope": "affected_pages", "targets": rtargets,
            "re_ocr": True, "wait_ms": 20000,
        })
        assert rp.get("state") == "completed" and rp.get("verification_passed") is True, rp
        ra = call("document_redact", {
            "source": ids["redact"], "mode": "apply",
            "scope": "affected_pages", "targets": rtargets,
            "re_ocr": True,
            "preview_artifact_id": rp["preview_artifact_id"],
            "preview_binding_hash": rp["preview_binding_hash"],
            "wait_ms": 20000,
        })
        assert ra.get("state") == "completed" and ra.get("verification_passed") is True, ra
        assert ra.get("preview_deleted") is True, ra
        ra_bytes = download_verified(ra["output_artifact_id"], "redacted.pdf")
        assert b"SENTINELE2E998877" not in ra_bytes
        ra_txt = run(["pdftotext", str(tmp / "redacted.pdf"), "-"])
        assert "SENTINELE2E998877" not in ra_txt
        assert "Clean vector page two" in ra_txt
        summary["document_redact"] = "completed"

        # 6. corpus_ingest + document_search (scope=corpus)
        ci = call("corpus_ingest", {
            "sources": [ids["corpus"]], "wait_ms": 20000,
        })
        assert ci.get("state") == "completed" and ci.get("indexed_count") == 1, ci
        cs_vis = call("document_search", {
            "scope": "corpus", "query": "CORPUSVISIBLE4411",
        })
        cs_hid = call("document_search", {
            "scope": "corpus", "query": "CORPUSHIDDEN8822",
        })
        assert cs_vis.get("hit_count") == 1 and cs_vis.get("hidden_text_findings"), cs_vis
        assert cs_hid.get("hit_count") == 0, cs_hid
        summary["corpus_ingest_search"] = "completed"

        # 7. document_pipeline v1.1 recipes
        for recipe, inputs, params in [
            ("image_batch", [ids["photo"]], {
                "ops": [{"op": "resize", "width": 160, "fit": "inside"}],
                "contact_sheet": True,
            }),
            ("form_fill_batch", [ids["form"]], {
                "template_artifact_id": ids["form"],
                "records": [{"jp_name": "東京 一郎"}, {"jp_name": "東京 二郎"}],
            }),
            ("filing_proposal", [ids["corpus"]], {"ocr_as_needed": False}),
            ("book_scan", [ids["book_page"]], {"output_type": "pdf"}),
            ("stitch_and_ocr", [ids["strip1"], ids["strip2"]], {
                "stitch_mode": "long_receipt", "extract_kv": "none",
                "output_type": "pdf",
            }),
            ("publish_clean", [ids["redact"]], {
                "redact_targets": [{
                    "kind": "bbox", "page": 1, "rect": [60, 60, 420, 120],
                }],
                "explicit_bboxes_only": True,
            }),
        ]:
            pr = call("document_pipeline", {
                "recipe": recipe, "inputs": inputs, "params": params,
                "wait_ms": 20000,
            })
            assert pr.get("state") == "completed", f"{recipe}: {pr}"
            summary[f"pipeline_{recipe}"] = "completed"

        # 8. Audit redaction check
        audit = (tmp / "state/audit.jsonl").read_text()
        assert "SENTINELE2E998877" not in audit, "redact query leaked into audit"
        assert "東京 太郎" not in audit, "form_fill value leaked into audit"
        assert "東京 一郎" not in audit, "form_fill_batch record leaked into audit"
        summary["audit_redaction"] = "ok"

        print(json.dumps({"v11_e2e": "PASS", **summary}))
        return 0
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
        subprocess.run(
            ["docker", "rm", "-f", container],
            capture_output=True, env=docker_env,
        )
        subprocess.run(["rm", "-rf", str(tmp)])


if __name__ == "__main__":
    raise SystemExit(main())
