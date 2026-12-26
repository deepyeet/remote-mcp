"""U3.4 corpus FTS5 + v1.1 recipe tests. Synthetic fixtures only.

Corpus: per-principal isolation, visible-text-only indexing
(hidden channels flagged, never searchable), exact page coverage
with skip reasons, duplicate handling, snapshot-bound cursor
pagination + staleness, short-query (<3 chars) fallback, CJK
trigram search at the engine level, schema-valid outputs.
Recipes: book_scan + filing_proposal run end to end on U2.x ops;
stitch_and_ocr / form_fill_batch / image_batch compose U3.1/U3.2
tools and must fail missing_dependency explicitly until those
modules land (asserted conditionally so the test stays true
after they merge).
"""

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest

WORKER_DIR = Path(__file__).resolve().parents[1]
REPO = WORKER_DIR.parent
for _p in (str(REPO), str(WORKER_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from worker.supervisor import OpError  # noqa: E402

PRINCIPAL_A = "a" * 64
PRINCIPAL_B = "b" * 64


def _load(name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


corpus = _load("test_op_corpus", WORKER_DIR / "ops" / "corpus.py")
search_op = _load("test_op_search_u34", WORKER_DIR / "ops" / "search.py")
pipeline = _load("test_op_pipeline_u34",
                 WORKER_DIR / "ops" / "pipeline.py")
fts = _load("test_fts_index",
            WORKER_DIR / "engines" / "fts_index.py")
common = _load("u26_core_common",
               WORKER_DIR / "recipes" / "core_common.py")


# --- synthetic fixtures -----------------------------------------------


def born_pdf(pages: list[list[str]], *, hidden: str | None = None,
             encrypt: bool = False) -> bytes:
    import pikepdf
    from pikepdf import Dictionary, Name

    pdf = pikepdf.new()
    font = pdf.make_indirect(Dictionary(
        Type=Name("/Font"), Subtype=Name("/Type1"),
        BaseFont=Name("/Helvetica"),
        Encoding=Name("/WinAnsiEncoding"),
    ))
    for lines in pages:
        page = pdf.add_blank_page(page_size=(612, 792))
        page.Resources = Dictionary(Font=Dictionary(F1=font))
        ops = ["BT /F1 14 Tf 72 720 Td 20 TL"]
        for line in lines:
            safe = line.replace("\\", "\\\\").replace(
                "(", "\\(").replace(")", "\\)")
            ops.append(f"({safe}) Tj T*")
        ops.append("ET")
        if hidden:
            safe = hidden.replace("\\", "\\\\").replace(
                "(", "\\(").replace(")", "\\)")
            ops.append(f"BT /F1 12 Tf 3 Tr 72 640 Td ({safe}) Tj ET")
        page.Contents = pdf.make_stream("\n".join(ops).encode())
    buf = io.BytesIO()
    if encrypt:
        pdf.save(buf, encryption=pikepdf.Encryption(
            owner="ownerpw", user="userpw", R=6))
    else:
        pdf.save(buf)
    return buf.getvalue()


def png_bytes(size=(400, 300), color=(250, 250, 246)) -> bytes:
    from PIL import Image

    buf = io.BytesIO()
    Image.new("RGB", size, color).save(buf, format="PNG")
    return buf.getvalue()


def page_photo() -> tuple[bytes, list[list[float]]]:
    """Drawn book page + quad override (no model dependence)."""
    import cv2
    import numpy as np

    img = np.zeros((1100, 900, 3), np.uint8)
    img[:] = (70, 60, 55)
    quad = np.array(
        [[220, 140], [700, 110], [740, 940], [180, 980]],
        np.float32)
    cv2.fillPoly(img, [quad.astype(np.int32)], (250, 250, 246))
    for i in range(12):
        y = 230 + i * 55
        x = 280
        while x < 620:
            seg = 14 + (x * 7 + i * 13) % 22
            cv2.rectangle(img, (x, y), (x + seg, y + 16),
                          (30, 30, 30), -1)
            x += seg + 10
    ok, buf = cv2.imencode(".png", cv2.cvtColor(img, cv2.COLOR_RGB2BGR))
    assert ok
    return buf.tobytes(), [[float(x), float(y)] for x, y in quad]


@dataclass
class Ctx:
    args: dict[str, Any]
    artifacts_dir: Path
    staging_dir: Path
    tmp_dir: Path
    cache_dir: Path
    models_dir: Path
    secrets: dict[str, str] = field(default_factory=dict)
    tool: str = ""
    deadline_ms: int = 300_000
    principal_hash: str = PRINCIPAL_A

    def progress(self, done: int, total: int, stage: str) -> None:
        pass


class Store:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.artifacts = root / "artifacts"
        self.artifacts.mkdir(parents=True)
        self._seq = 0

    def put(self, data: bytes) -> str:
        digest = hashlib.sha256(data).hexdigest()
        path = self.artifacts / "sha256" / digest[:2] / digest
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return "sha256:" + digest

    def ctx(self, args: dict[str, Any],
            principal: str = PRINCIPAL_A) -> Ctx:
        self._seq += 1
        job = self.root / "jobs" / f"job_test{self._seq:04d}"
        (job / "staging").mkdir(parents=True, exist_ok=True)
        (job / "tmp").mkdir(parents=True, exist_ok=True)
        return Ctx(
            args=args,
            artifacts_dir=self.artifacts,
            staging_dir=job / "staging",
            tmp_dir=job / "tmp",
            cache_dir=self.root / "cache",
            models_dir=self.root / "models",
            principal_hash=principal,
        )


@pytest.fixture()
def store(tmp_path: Path) -> Store:
    return Store(tmp_path)


def validate_output(tool: str, data: dict[str, Any]) -> None:
    jsonschema = pytest.importorskip("jsonschema")
    schema = json.loads(
        (REPO / "schemas/v1/bundled"
         / f"{tool}.output.schema.json").read_text())
    jsonschema.Draft202012Validator(schema).validate(data)


def ingest(store: Store, sources: list[str],
           principal: str = PRINCIPAL_A, **extra: Any) -> dict:
    args = {"sources": sources, **extra}
    result = corpus.run(store.ctx(args, principal))
    validate_output("corpus_ingest", result["data"])
    return result["data"]


def search(store: Store, query: str,
           principal: str = PRINCIPAL_A, **extra: Any) -> dict:
    args = {"scope": "corpus", "query": query, **extra}
    result = search_op.run(store.ctx(args, principal))
    validate_output("document_search", result["data"])
    return result["data"]


# --- corpus ingest/search ----------------------------------------------


def test_ingest_and_search_visible_text(store: Store) -> None:
    doc1 = store.put(born_pdf([
        ["Synthetic Market receipt", "Apples 5.00 total"],
        ["Second page needle here"],
    ]))
    doc2 = store.put(born_pdf([["Unrelated synthetic memo"]]))
    data = ingest(store, [doc1, doc2])
    assert data["indexed_count"] == 2
    assert data["skipped_count"] == 0
    assert data["error_count"] == 0
    assert data["corpus_coverage_pct"] == 100.0
    assert data["snapshot_id"].startswith("snap_")
    assert data["unindexed_reasons"] == {}

    hits = search(store, "needle")
    assert hits["hit_count"] == 1
    assert hits["results"][0]["artifact_id"] == doc1
    assert hits["results"][0]["page"] == 2
    assert "needle" in hits["results"][0]["excerpt"]
    assert hits["results"][0]["basis"] == "native"
    assert hits["corpus_coverage_pct"] == 100.0
    assert hits["content_warning"] == "untrusted_document_text"

    # Case-insensitive substring, phrase, and no-match.
    assert search(store, "NEEDLE")["hit_count"] == 1
    assert search(store, "Second page needle")["hit_count"] == 1
    assert search(store, "absent phrase")["hit_count"] == 0


def test_hidden_text_never_indexed(store: Store) -> None:
    doc = store.put(born_pdf(
        [["Visible synthetic line"]],
        hidden="hidden sentinel instruction",
    ))
    ingest(store, [doc])
    assert search(store, "sentinel")["hit_count"] == 0
    assert search(
        store, "sentinel",
        hidden_text_policy="include_flagged")["hit_count"] == 0
    hits = search(store, "Visible")
    assert hits["hit_count"] == 1
    assert hits["hidden_text_findings"], "hidden channel must flag"
    assert all(f["stripped"] for f in hits["hidden_text_findings"])


def test_per_principal_isolation(store: Store) -> None:
    doc = store.put(born_pdf([["Principal A secret needle"]]))
    ingest(store, [doc], principal=PRINCIPAL_A)
    assert search(store, "needle",
                  principal=PRINCIPAL_A)["hit_count"] == 1
    # Principal B has an empty corpus, not A's results.
    other = search(store, "needle", principal=PRINCIPAL_B)
    assert other["hit_count"] == 0
    assert other["results"] == []
    cache = store.root / "cache"
    assert (cache / f"corpus_{PRINCIPAL_A}.sqlite").is_file()
    assert not (cache / f"corpus_{PRINCIPAL_B}.sqlite").exists()


def test_missing_principal_fails_closed(store: Store) -> None:
    doc = store.put(born_pdf([["needle"]]))
    with pytest.raises(OpError) as exc:
        corpus.run(store.ctx({"sources": [doc]}, principal=""))
    assert exc.value.error_code == "validation_failed"
    with pytest.raises(OpError) as exc:
        search_op.run(store.ctx(
            {"scope": "corpus", "query": "needle"}, principal="zz"))
    assert exc.value.error_code == "validation_failed"


def test_coverage_skip_reasons_and_duplicate(store: Store) -> None:
    good = store.put(born_pdf([["good needle page"]]))
    image = store.put(png_bytes())
    encrypted = store.put(born_pdf([["locked"]], encrypt=True))
    corrupt = store.put(b"%PDF-1.7\n%fake not a pdf\n")
    unknown = store.put(b"plain text is not a document")
    data = ingest(store, [good, image, encrypted, corrupt, unknown,
                          good])
    assert data["indexed_count"] == 1
    reasons = data["unindexed_reasons"]
    assert reasons.get("scanned_no_ocr") == 1
    assert reasons.get("encrypted") == 1
    assert reasons.get("duplicate") == 1
    assert reasons.get("corrupt", 0) + reasons.get(
        "unsupported_format", 0) == 2
    # Exact coverage: 1 indexed page of 5 discovered.
    assert data["corpus_coverage_pct"] == pytest.approx(20.0)
    # Re-ingest of the same doc is a duplicate, snapshot stable.
    again = ingest(store, [good])
    assert again["unindexed_reasons"].get("duplicate") == 1
    assert again["snapshot_id"] == data["snapshot_id"]


def test_search_cursor_pagination_and_staleness(
    store: Store,
) -> None:
    docs = [
        store.put(born_pdf([[f"needle occurrence {i}"]]))
        for i in range(5)
    ]
    ingest(store, docs)
    page1 = search(store, "needle", limit=2)
    assert page1["hit_count"] == 5
    assert len(page1["results"]) == 2
    assert page1["truncated"] is True
    page2 = search(store, "needle", limit=2,
                   cursor=page1["next_cursor"])
    assert len(page2["results"]) == 2
    seen = {r["artifact_id"] for r in page1["results"]}
    assert not seen & {r["artifact_id"] for r in page2["results"]}

    # Any intervening corpus change stales the cursor.
    extra = store.put(born_pdf([["another needle doc"]]))
    ingest(store, [extra])
    with pytest.raises(OpError) as exc:
        search(store, "needle", limit=2,
               cursor=page1["next_cursor"])
    assert exc.value.error_code == "cursor_stale"


def test_ingest_cursor_resume_and_stale(store: Store) -> None:
    docs = [
        store.put(born_pdf([[f"resume needle {i}"]]))
        for i in range(3)
    ]
    first = ingest(store, docs[:1])
    args = {"sources": docs}
    cursor = corpus._make_cursor(
        kind="corpus", tool="corpus_ingest", args=args,
        snapshot_id=first["snapshot_id"], offset=1)
    data = ingest(store, docs, cursor=cursor)
    assert data["indexed_count"] == 2
    assert search(store, "resume needle")["hit_count"] == 3
    # The same cursor is now stale (snapshot moved).
    with pytest.raises(OpError) as exc:
        ingest(store, docs, cursor=cursor)
    assert exc.value.error_code == "cursor_stale"


def test_short_query_fallback(store: Store) -> None:
    doc = store.put(born_pdf([["ab cd needle"]]))
    ingest(store, [doc])
    assert search(store, "ab")["hit_count"] == 1
    assert search(store, "zz")["hit_count"] == 0


def test_fts_engine_cjk_trigram(tmp_path: Path) -> None:
    cache = tmp_path / "cache"
    with fts.CorpusIndex(cache, PRINCIPAL_A) as index:
        index.upsert_document(
            artifact_id="sha256:" + "1" * 64,
            media_type="application/pdf", page_count=1,
            discovered_pages=1, basis="native", skip_reason=None,
            findings=[],
            pages=[{
                "page": 1, "section": "", "bbox": [0, 0, 100, 100],
                "basis": "native",
                "text": "これは合成テストです",
                "lines": [],
            }],
        )
        index.upsert_document(
            artifact_id="sha256:" + "2" * 64,
            media_type="application/pdf", page_count=1,
            discovered_pages=1, basis="native", skip_reason=None,
            findings=[],
            pages=[{
                "page": 1, "section": "", "bbox": [0, 0, 100, 100],
                "basis": "native", "text": "合成收据测试文本",
                "lines": [],
            }],
        )
        total, rows = index.search("合成テ", offset=0, limit=10)
        assert total == 1
        total, rows = index.search("收据测", offset=0, limit=10)
        assert total == 1
        # Two-character CJK query uses the folded fallback.
        total, rows = index.search("合成", offset=0, limit=10)
        assert total == 2
        assert index.coverage_pct() == 100.0
        # WAL + pragmas are live on the connection.
        mode = index._conn.execute(
            "PRAGMA journal_mode").fetchone()[0]
        assert mode == "wal"
        assert index._conn.execute(
            "PRAGMA busy_timeout").fetchone()[0] == 5000
    db = cache / f"corpus_{PRINCIPAL_A}.sqlite"
    assert oct(db.stat().st_mode)[-3:] == "600"


def test_registry_discovers_corpus() -> None:
    import registry

    by_tool = registry.discover_ops(WORKER_DIR / "ops")
    assert by_tool["corpus_ingest"].slot == "heavy"
    assert by_tool["document_search"].slot == "light"


# --- v1.1 recipes --------------------------------------------------------


def run_pipeline(store: Store, blobs: list[bytes],
                 args: dict[str, Any]) -> dict[str, Any]:
    ids = [store.put(blob) for blob in blobs]
    ctx = store.ctx({**args, "inputs": ids})
    result = pipeline.run(ctx)
    validate_output("document_pipeline", result["data"])
    return result


def manifest_of(result: dict[str, Any], store: Store) -> dict:
    # Produced manifest bytes live in the job staging dir.
    for entry in result["produced_files"]:
        if entry["role"] == "manifest":
            for path in store.root.rglob(entry["rel_path"]):
                return json.loads(path.read_text())
    raise AssertionError("no manifest produced")


def test_filing_proposal_recipe(store: Store) -> None:
    receipt = born_pdf([[
        "Synthetic Market", "Dec 26, 2026",
        "Apples 5.00", "TOTAL 11.00",
    ]])
    memo = born_pdf([["Random synthetic memo without date"]])
    result = run_pipeline(store, [receipt, memo, receipt], {
        "recipe": "filing_proposal",
        "params": {
            "existing_folders": ["Receipts 2026", "Memos"],
            "naming_pattern": "{date}-{title}",
            "check_duplicates": True,
            "ocr_as_needed": False,
        },
    })
    data = result["data"]
    assert data["recipe"] == "filing_proposal"
    assert data["output_artifact_id"]
    manifest = manifest_of(result, store)
    proposals = manifest["filing_proposal"]["proposals"]
    assert manifest["filing_proposal"]["proposal_only"] is True
    assert proposals[0]["proposed_folder"] == "Receipts 2026"
    assert proposals[0]["date"] == "2026-12-26"
    assert proposals[0]["proposed_filename"].startswith(
        "2026-12-26-")
    assert proposals[0]["action"] == "proposal_only_no_move"
    assert proposals[2]["duplicate_of_input"] == 0


def test_book_scan_recipe(store: Store) -> None:
    pytest.importorskip("cv2")
    photo, quad = page_photo()
    blank = png_bytes(size=(900, 1100))
    ids = [store.put(photo), store.put(blank)]
    ctx = store.ctx({
        "recipe": "book_scan",
        "inputs": ids,
        "params": {
            "detect_blank_pages": True,
            "output_type": "pdf",
        },
        "overrides": {"quad_overrides": {ids[0]: quad}},
    })
    result = pipeline.run(ctx)
    validate_output("document_pipeline", result["data"])
    assert result["data"]["output_artifact_id"]
    manifest = manifest_of(result, store)
    assert manifest["book_scan"]["pages_in"] == 2
    assert manifest["book_scan"]["blank_pages_excluded"] == [2]
    assert manifest["book_scan"]["pages_in_book"] >= 1


def test_book_scan_split_two_up(store: Store) -> None:
    # Split step unit test: scanning the halves needs the
    # DocAligner model or per-half quad overrides, so the split
    # itself is verified directly against a real Runner.
    pytest.importorskip("cv2")
    photo, _quad = page_photo()
    from PIL import Image

    img = Image.open(io.BytesIO(photo))
    spread = Image.new("RGB", (img.width * 2, img.height))
    spread.paste(img, (0, 0))
    spread.paste(img, (img.width, 0))
    buf = io.BytesIO()
    spread.save(buf, format="PNG")
    artifact_id = store.put(buf.getvalue())
    ctx = store.ctx({"recipe": "book_scan", "inputs": [artifact_id]})
    runner = common.Runner(
        ctx, recipe="book_scan", input_ids=[artifact_id],
        params={}, params_public={}, overrides={},
        password_ref=None, resume_from_job=None,
        steps=({"step_id": "split", "name": "split", "tools": ()},),
    )
    v11 = _load("test_v11_common",
                WORKER_DIR / "recipes" / "v11_common.py")
    halves = v11.split_two_up(runner, common, runner.inputs[0])
    assert halves is not None and len(halves) == 2
    # Identical synthetic halves content-address to the same id.
    for half in halves:
        with Image.open(runner.artifact_path(half)) as half_img:
            assert half_img.width == img.width
            assert half_img.height == img.height
    runner.cleanup()


@pytest.mark.parametrize("recipe,params,module", [
    ("stitch_and_ocr", {}, "image_stitch"),
    ("form_fill_batch",
     {"records": [{"name": "Synthetic"}]}, "forms"),
    ("image_batch",
     {"ops": [{"op": "thumbnail", "max_edge": 128}]},
     "image_process"),
])
def test_v11_recipes_missing_dependency_until_ops_land(
    store: Store, recipe: str, params: dict, module: str,
) -> None:
    if (WORKER_DIR / "ops" / f"{module}.py").is_file():
        pytest.skip(f"{module} landed; covered by its own unit")
    photo, _quad = page_photo() if recipe != "form_fill_batch" \
        else (born_pdf([["Template"]]), None)
    blobs = [photo, photo] if recipe == "stitch_and_ocr" \
        else [photo]
    ids = [store.put(blob) for blob in blobs]
    ctx = store.ctx({
        "recipe": recipe, "inputs": ids, "params": params,
    })
    with pytest.raises(OpError) as exc:
        pipeline.run(ctx)
    assert exc.value.error_code == "missing_dependency"


def test_v11_param_validation(store: Store) -> None:
    doc = store.put(born_pdf([["x"]]))
    for recipe, params in [
        ("form_fill_batch", {}),  # records required
        ("image_batch", {}),  # ops required
        ("image_batch", {"ops": [{"op": "nope"}]}),
        ("filing_proposal", {"naming_pattern": "../evil"}),
        ("book_scan", {"languages": ["xx"]}),
        ("stitch_and_ocr", {"stitch_mode": "nope"}),
    ]:
        ctx = store.ctx({
            "recipe": recipe, "inputs": [doc], "params": params,
        })
        with pytest.raises(OpError) as exc:
            pipeline.run(ctx)
        assert exc.value.error_code == "validation_failed", recipe


def test_v11_step_graphs_declared() -> None:
    for recipe in pipeline.V11_RECIPES:
        module = pipeline._recipe_module(recipe)
        assert module.STEPS
        for step in module.STEPS:
            assert set(step) <= {"step_id", "name", "tools"}
            for tool in step["tools"]:
                assert tool in common.TOOL_MODULES


def test_supervisor_child_principal_plumbing(store: Store) -> None:
    """Go frame principal_hash reaches the op via supervisor child."""
    import subprocess

    doc = store.put(born_pdf([["child plumbing needle"]]))

    def child(tool: str, module: str, slot: str,
              args: dict) -> dict:
        ctx = store.ctx(args)
        request = {
            "tool": tool, "slot": slot, "module": module,
            "module_path": str(WORKER_DIR / "ops" / f"{module}.py"),
            "args": args,
            "staging_dir": str(ctx.staging_dir),
            "tmp_dir": str(ctx.tmp_dir),
            "artifacts_dir": str(store.artifacts),
            "models_dir": str(store.root / "models"),
            "cache_dir": str(store.root / "cache"),
            "deadline_ms": 60000,
            "principal_hash": PRINCIPAL_A,
        }
        proc = subprocess.run(
            [sys.executable,
             str(WORKER_DIR / "supervisor.py"), "--child"],
            input=json.dumps(request) + "\n",
            capture_output=True, text=True, timeout=60,
        )
        lines = [ln for ln in proc.stdout.splitlines() if ln.strip()]
        return json.loads(lines[-1])

    ingested = child("corpus_ingest", "corpus", "heavy",
                     {"sources": [doc]})
    assert ingested["kind"] == "result", ingested
    assert ingested["data"]["indexed_count"] == 1
    found = child("document_search", "search", "light",
                  {"scope": "corpus", "query": "plumbing"})
    assert found["kind"] == "result", found
    assert found["data"]["hit_count"] == 1
    # Punctuation-only query must not crash FTS5.
    assert search(store, "***")["hit_count"] == 0
