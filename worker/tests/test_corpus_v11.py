"""U3.4 corpus FTS5 + v1.1 recipe tests. Synthetic fixtures only.

Corpus: per-principal isolation, visible-text-only indexing
(hidden channels flagged, never searchable), exact page coverage
with skip reasons, duplicate handling, snapshot-bound cursor
pagination + staleness, short-query (<3 chars) fallback, CJK
trigram search at the engine level, schema-valid outputs.
Recipes: all five v1.1 recipes run end to end (U3.1/U3.2 ops
landed on main): stitch_and_ocr, form_fill_batch (assembled
variants + per-record bookmarks) and image_batch (contact sheet
shipped) included, plus the residual guards (text truncation
flag, corpus purge, filing title mask_pii, blank/split pixel
cap, WAL guard order).
"""

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import os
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
    corpus_grants: list | None = None
    corpus_grants_truncated: bool = False

    def progress(self, done: int, total: int, stage: str) -> None:
        pass


class Store:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.artifacts = root / "artifacts"
        self.artifacts.mkdir(parents=True)
        self._seq = 0
        self.models_dir = root / "models"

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
            models_dir=self.models_dir,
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
    # Go/Python CompletedOutput coherence on every ingest path:
    # skipped_count is exactly the unindexed_reasons sum, partial
    # and error documents included.
    data = result["data"]
    assert data["skipped_count"] == sum(
        data["unindexed_reasons"].values()), data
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
    # Error documents count in error_count AND skipped_count.
    assert data["error_count"] == 2
    assert data["skipped_count"] == 5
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


def test_partial_document_counts_indexed_and_skipped(
    store: Store,
) -> None:
    # One text page + one blank page: partially indexed. The
    # scanned_no_ocr reason must be inside skipped_count or the
    # Go coherence check rejects the completed result.
    doc = store.put(born_pdf([["partial needle page"], []]))
    data = ingest(store, [doc])
    assert data["indexed_count"] == 1
    assert data["skipped_count"] == 1
    assert data["error_count"] == 0
    assert data["unindexed_reasons"] == {"scanned_no_ocr": 1}
    assert data["corpus_coverage_pct"] == pytest.approx(50.0)
    assert search(store, "partial needle")["hit_count"] == 1


def test_cap_dropped_document_recorded_for_coverage(
    store: Store, monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Page cap full after the first doc: the second is dropped by
    # the cap but recorded size_limit with its discovered page, so
    # coverage is 1/2, not an inflated 100%.
    monkeypatch.setattr(corpus._fts(), "MAX_PAGES", 1)
    first = store.put(born_pdf([["first cap needle"]]))
    second = store.put(born_pdf([["second cap needle"]]))
    data = ingest(store, [first, second])
    assert data["indexed_count"] == 1
    assert data["unindexed_reasons"] == {"size_limit": 1}
    assert data["corpus_coverage_pct"] == pytest.approx(50.0)
    assert search(store, "second cap")["hit_count"] == 0
    # Re-ingesting the dropped doc keeps the record, still counted.
    again = ingest(store, [second])
    assert again["unindexed_reasons"] == {"size_limit": 1}
    assert again["corpus_coverage_pct"] == pytest.approx(50.0)


def test_document_cap_records_coverage_placeholder(
    store: Store, monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Indexed-document cap: the coverage record is exempt, so the
    # dropped doc still lands in the denominator.
    monkeypatch.setattr(corpus._fts(), "MAX_DOCUMENTS", 1)
    first = store.put(born_pdf([["doc cap first"]]))
    second = store.put(born_pdf([["doc cap second"]]))
    data = ingest(store, [first, second])
    assert data["indexed_count"] == 1
    assert data["unindexed_reasons"] == {"size_limit": 1}
    assert data["corpus_coverage_pct"] == pytest.approx(50.0)


def test_coverage_record_failure_is_not_swallowed(
    store: Store, monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Even the coverage-record cap refusing a skip record must
    # fail the ingest explicitly, never report coverage that
    # silently dropped the document.
    monkeypatch.setattr(
        corpus._fts(), "MAX_COVERAGE_DOCUMENTS", 1)
    good = store.put(born_pdf([["coverage cap needle"]]))
    corrupt = store.put(b"%PDF-1.7\n%fake not a pdf\n")
    ingest(store, [good])
    with pytest.raises(OpError) as exc:
        corpus.run(store.ctx({"sources": [corrupt]}))
    assert exc.value.error_code == "resource_limit"


def test_reingest_content_hash_refresh(store: Store) -> None:
    cache = store.root / "cache"
    artifact = "sha256:" + "3" * 64

    def upsert(index: Any, text: str, findings: list) -> bool:
        return index.upsert_document(
            artifact_id=artifact, media_type="application/pdf",
            page_count=1, discovered_pages=1, basis="native",
            skip_reason=None, findings=findings,
            pages=[{
                "page": 1, "section": "", "bbox": [0, 0, 100, 100],
                "basis": "native", "text": text, "lines": [],
            }],
        )

    with fts.CorpusIndex(cache, PRINCIPAL_A) as index:
        assert upsert(index, "original needle text", []) is True
        snapshot = index.snapshot_id()
        # Identical hash: no-op, snapshot stable.
        assert upsert(index, "original needle text", []) is False
        assert index.snapshot_id() == snapshot
        # Same page counts, different text: refresh, not no-op.
        assert upsert(index, "refreshed needle text", []) is True
        assert index.snapshot_id() != snapshot
        assert index.search("refreshed", offset=0, limit=10)[0] == 1
        assert index.search("original", offset=0, limit=10)[0] == 0
        # Findings-only change also refreshes.
        finding = [{"channel": "metadata", "stripped": True}]
        assert upsert(index, "refreshed needle text", finding) is True
        assert upsert(index, "refreshed needle text", finding) is False


def test_reingest_op_refreshes_changed_extraction(
    store: Store, monkeypatch: pytest.MonkeyPatch,
) -> None:
    doc = store.put(born_pdf([["before refresh needle"]]))
    first = ingest(store, [doc])
    assert search(store, "before refresh")["hit_count"] == 1

    def changed(ctx: Any, source: str, deadline: Any) -> dict:
        return {
            "media_type": "application/pdf", "page_count": 1,
            "discovered_pages": 1, "kind": "pdf", "findings": [],
            "pages": [{
                "page": 1, "section": "", "bbox": [0, 0, 100, 100],
                "basis": "native",
                "text": "after refresh needle", "lines": [],
            }],
        }

    monkeypatch.setattr(corpus, "_extract_native", changed)
    second = ingest(store, [doc])
    assert second["indexed_count"] == 1
    assert second["unindexed_reasons"] == {}
    assert second["snapshot_id"] != first["snapshot_id"]
    assert search(store, "after refresh")["hit_count"] == 1
    assert search(store, "before refresh")["hit_count"] == 0
    # Identical re-extraction is a duplicate no-op again.
    third = ingest(store, [doc])
    assert third["unindexed_reasons"] == {"duplicate": 1}
    assert third["snapshot_id"] == second["snapshot_id"]


def test_nfc_casefold_normalization_hit_count(store: Store) -> None:
    # Decomposed accent + casefold expansions in the document;
    # composed / expanded / short queries must all hit, and
    # hit_count must equal the reachable results on every path.
    cache = store.root / "cache"
    with fts.CorpusIndex(cache, PRINCIPAL_A) as index:
        index.upsert_document(
            artifact_id="sha256:" + "4" * 64,
            media_type="application/pdf", page_count=1,
            discovered_pages=1, basis="native", skip_reason=None,
            findings=[],
            pages=[{
                "page": 1, "section": "", "bbox": [0, 0, 100, 100],
                "basis": "native",
                "text": "Cafe\u0301 STRASSE \u00df \ufb00 needle",
                "lines": [{
                    "text": "Cafe\u0301 STRASSE \u00df \ufb00 needle",
                    "bbox": [0, 0, 100, 20], "section": "",
                }],
            }],
        )
    for query in ("caf\u00e9", "CAF\u00c9", "cafe\u0301",
                  "stra\u00dfe", "strasse", "ff", "\ufb00"):
        hits = search(store, query)
        assert hits["hit_count"] == 1, query
        assert len(hits["results"]) == 1, query
    excerpt = search(store, "caf\u00e9")["results"][0]["excerpt"]
    assert "Cafe\u0301" in excerpt or "Caf\u00e9" in excerpt


def test_schema_v1_migration_normalizes_and_hashes(
    tmp_path: Path,
) -> None:
    # A v1 database (raw FTS text, casefold-only folded column, no
    # content_hash) migrates on write open: normalized search
    # works and an identical re-upsert is a no-op.
    import sqlite3

    cache = tmp_path / "cache"
    cache.mkdir()
    db = cache / f"corpus_{PRINCIPAL_A}.sqlite"
    artifact = "sha256:" + "5" * 64
    text = "Cafe\u0301 migration needle"
    conn = sqlite3.connect(db)
    conn.executescript(
        """
        CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
        INSERT INTO meta VALUES ('schema_version', '1'),
            ('generation', '7');
        CREATE TABLE documents (
            artifact_id TEXT PRIMARY KEY, media_type TEXT NOT NULL,
            page_count INTEGER NOT NULL,
            discovered_pages INTEGER NOT NULL,
            indexed_pages INTEGER NOT NULL, basis TEXT NOT NULL,
            skip_reason TEXT,
            findings_json TEXT NOT NULL DEFAULT '[]',
            generation INTEGER NOT NULL);
        CREATE TABLE pages (
            artifact_id TEXT NOT NULL, page INTEGER NOT NULL,
            section TEXT NOT NULL DEFAULT '', bbox_json TEXT NOT NULL,
            basis TEXT NOT NULL, text TEXT NOT NULL,
            text_folded TEXT NOT NULL,
            lines_json TEXT NOT NULL DEFAULT '[]',
            PRIMARY KEY (artifact_id, page));
        CREATE VIRTUAL TABLE page_fts USING fts5(
            artifact_id UNINDEXED, page UNINDEXED, text,
            tokenize='trigram');
        """)
    conn.execute(
        "INSERT INTO documents VALUES (?,?,?,?,?,?,?,?,?)",
        (artifact, "application/pdf", 1, 1, 1, "native", None,
         "[]", 7))
    conn.execute(
        "INSERT INTO pages VALUES (?,?,?,?,?,?,?,?)",
        (artifact, 1, "", "[0, 0, 100, 100]", "native", text,
         text.casefold(), "[]"))
    conn.execute(
        "INSERT INTO page_fts VALUES (?,?,?)", (artifact, 1, text))
    conn.commit()
    conn.close()

    # Read-only search open migrates too; upserts stay refused.
    with fts.CorpusIndex(cache, PRINCIPAL_A, read_only=True) as index:
        assert index.search("caf\u00e9", offset=0, limit=10)[0] == 1
        with pytest.raises(fts.IndexError_) as exc:
            index.upsert_document(
                artifact_id=artifact, media_type="application/pdf",
                page_count=1, discovered_pages=1, basis="native",
                skip_reason=None, findings=[], pages=[])
        assert exc.value.error_code == "worker_unavailable"

    with fts.CorpusIndex(cache, PRINCIPAL_A) as index:
        assert index.search("caf\u00e9", offset=0, limit=10)[0] == 1
        assert index.document(artifact)["content_hash"]
        changed = index.upsert_document(
            artifact_id=artifact, media_type="application/pdf",
            page_count=1, discovered_pages=1, basis="native",
            skip_reason=None, findings=[],
            pages=[{
                "page": 1, "section": "", "bbox": [0, 0, 100, 100],
                "basis": "native", "text": text, "lines": [],
            }],
        )
        assert changed is False


@pytest.mark.parametrize(
    "version",
    ["0", "3", "999", "garbage", "", " 1", "01", "2.0", b"1"],
)
def test_schema_unknown_or_future_version_fails_closed(
    tmp_path: Path, version: Any,
) -> None:
    # Only an exact v1 migrates. An unknown/future version must
    # fail worker_unavailable on read-write and read-only opens
    # alike, and must never be downgraded/relabelled to v2 (the
    # stored version and content survive both attempts).
    import sqlite3

    cache = tmp_path / "cache"
    artifact = "sha256:" + "6" * 64
    with fts.CorpusIndex(cache, PRINCIPAL_A) as index:
        index.upsert_document(
            artifact_id=artifact, media_type="application/pdf",
            page_count=1, discovered_pages=1, basis="native",
            skip_reason=None, findings=[],
            pages=[{
                "page": 1, "section": "", "bbox": [0, 0, 100, 100],
                "basis": "native", "text": "guard needle",
                "lines": [],
            }],
        )
    db = cache / f"corpus_{PRINCIPAL_A}.sqlite"

    def stored_version() -> Any:
        conn = sqlite3.connect(db)
        try:
            row = conn.execute(
                "SELECT value FROM meta "
                "WHERE key='schema_version'").fetchone()
            return row[0] if row else None
        finally:
            conn.close()

    conn = sqlite3.connect(db)
    conn.execute(
        "UPDATE meta SET value=? WHERE key='schema_version'",
        (version,))
    conn.commit()
    conn.close()
    assert stored_version() == version

    for read_only in (False, True):
        with pytest.raises(fts.IndexError_) as exc:
            fts.CorpusIndex(cache, PRINCIPAL_A, read_only=read_only)
        assert exc.value.error_code == "worker_unavailable"
        assert stored_version() == version

    # Content untouched: restoring the v2 label (as a newer
    # worker would leave it) makes the corpus searchable again.
    conn = sqlite3.connect(db)
    conn.execute(
        "UPDATE meta SET value='2' WHERE key='schema_version'")
    conn.commit()
    conn.close()
    with fts.CorpusIndex(cache, PRINCIPAL_A, read_only=True) as index:
        assert index.search("guard needle", offset=0, limit=10)[0] == 1


def test_schema_missing_version_fails_closed(tmp_path: Path) -> None:
    # Tables without a schema_version row are an unknown schema,
    # not a fresh database to adopt and label v2.
    import sqlite3

    cache = tmp_path / "cache"
    with fts.CorpusIndex(cache, PRINCIPAL_A):
        pass
    db = cache / f"corpus_{PRINCIPAL_A}.sqlite"
    conn = sqlite3.connect(db)
    conn.execute("DELETE FROM meta WHERE key='schema_version'")
    # Even without the documents table, leftover tables are an
    # unknown schema, not a fresh database to adopt.
    conn.execute("DROP TABLE documents")
    conn.commit()
    conn.close()

    for read_only in (False, True):
        with pytest.raises(fts.IndexError_) as exc:
            fts.CorpusIndex(cache, PRINCIPAL_A, read_only=read_only)
        assert exc.value.error_code == "worker_unavailable"
    conn = sqlite3.connect(db)
    try:
        assert conn.execute(
            "SELECT value FROM meta WHERE key='schema_version'"
        ).fetchone() is None
    finally:
        conn.close()


def test_hangul_lv_plus_t_jamo_normalization(store: Store) -> None:
    # A precomposed LV syllable + T jamo composes under NFC
    # (U+AC00 U+11A8 -> U+AC01). The cluster-wise excerpt map
    # must agree with whole-text index/query normalization, or
    # the excerpt scan cannot locate a hit the index counted.
    for text in (
        "\uac00\u11a8", "x\uac00\u11a8y", "\u1100\u1161\u11a8",
        "\uac01\u11a8", "\uac00\u0301\u11a8", "\ud788\u11c2",
    ):
        mapped, spans = corpus._normalized_map(text)
        assert mapped == fts.normalize_text(text), text
        assert len(spans) == len(mapped), text
    mapped, spans = corpus._normalized_map("\uac00\u11a8")
    assert mapped == "\uac01"
    assert spans == [(0, 2)]
    # An LVT syllable + T jamo does not compose; no join.
    mapped, spans = corpus._normalized_map("\uac01\u11a8")
    assert mapped == "\uac01\u11a8"
    assert spans == [(0, 1), (1, 2)]

    # End to end: composed, LV+T, and L+V+T queries all hit,
    # and the excerpt window is anchored on the original LV+T
    # sequence (long padding makes the page-start fallback
    # excerpt unable to contain it).
    text = "p" * 200 + " \uac00\u11a8 " + "s" * 200
    cache = store.root / "cache"
    with fts.CorpusIndex(cache, PRINCIPAL_A) as index:
        index.upsert_document(
            artifact_id="sha256:" + "7" * 64,
            media_type="application/pdf", page_count=1,
            discovered_pages=1, basis="native", skip_reason=None,
            findings=[],
            pages=[{
                "page": 1, "section": "", "bbox": [0, 0, 100, 100],
                "basis": "native", "text": text,
                "lines": [{
                    "text": text, "bbox": [0, 0, 100, 20],
                    "section": "",
                }],
            }],
        )
    for query in ("\uac01", "\uac00\u11a8", "\u1100\u1161\u11a8"):
        hits = search(store, query)
        assert hits["hit_count"] == 1, query
        assert len(hits["results"]) == 1, query
        assert "\uac00\u11a8" in hits["results"][0]["excerpt"], query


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
    # Produced manifest bytes live in the job staging dir. A
    # sub-op manifest (image_process) may also ship under role
    # manifest; the pipeline manifest is the one to read.
    entries = [
        entry for entry in result["produced_files"]
        if entry["role"] == "manifest"
    ]
    entries.sort(
        key=lambda entry: "pipeline" not in entry["rel_path"])
    for entry in entries:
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


def produced_by_role(
    result: dict, store: Store, role: str,
) -> list[bytes]:
    out = []
    for entry in result["produced_files"]:
        if entry["role"] != role:
            continue
        for path in store.root.rglob(entry["rel_path"]):
            out.append(path.read_bytes())
            break
    return out


def form_template_pdf() -> bytes:
    import pikepdf
    from pikepdf import Dictionary, Name

    pdf = pikepdf.new()
    page = pdf.add_blank_page(page_size=(612, 792))
    font = pdf.make_indirect(Dictionary(
        Type=Name("/Font"), Subtype=Name("/Type1"),
        BaseFont=Name("/Helvetica"),
        Encoding=Name("/WinAnsiEncoding"),
    ))
    page.Resources = Dictionary(Font=Dictionary(Helv=font))
    page.Contents = pdf.make_stream(
        b"BT /Helv 12 Tf 72 750 Td (Synthetic form) Tj ET")
    field = pdf.make_indirect(Dictionary(
        FT=Name("/Tx"), T=pikepdf.String("name"),
        Subtype=Name("/Widget"),
        Rect=pikepdf.Array([72, 700, 320, 724]),
        P=page.obj, DA=pikepdf.String("/Helv 12 Tf 0 g"),
    ))
    page.Annots = pikepdf.Array([field])
    pdf.Root.AcroForm = Dictionary(
        Fields=pikepdf.Array([field]),
        DA=pikepdf.String("/Helv 12 Tf 0 g"),
        DR=Dictionary(Font=Dictionary(Helv=font)),
    )
    buf = io.BytesIO()
    pdf.save(buf)
    return buf.getvalue()


def test_form_fill_batch_recipe_assembles_variants(
    store: Store,
) -> None:
    # B1 regression: form_fill batch output_artifact_id names
    # record 1 only. The recipe must assemble every per-record
    # variant into one PDF with per-record bookmarks, not ship
    # record 1 as the batch output.
    import pikepdf

    result = run_pipeline(store, [form_template_pdf()], {
        "recipe": "form_fill_batch",
        "params": {"records": [
            {"name": "Alpha Synthetic"},
            {"name": "Beta Synthetic"},
        ]},
    })
    data = result["data"]
    assert data["output_artifact_id"]
    manifest = manifest_of(result, store)
    batch = manifest["form_fill_batch"]
    assert batch["records"] == 2
    assert batch["filled_artifacts"] == 2
    assert batch["assembled_records"] == 2
    assert batch["bookmarks"] == 2

    outputs = produced_by_role(result, store, "output")
    assert len(outputs) == 1
    assembled = pikepdf.open(io.BytesIO(outputs[0]))
    assert len(assembled.pages) == 2
    with assembled.open_outline() as outline:
        titles = [item.title for item in outline.root]
    assert titles == ["Record 1", "Record 2"]
    # Assembly is flattened (merge refuses AcroForm docs); the
    # record values extract as page text, in order, while the
    # shipped variants keep the live form.
    extract = _load("test_op_extract_u34",
                    WORKER_DIR / "ops" / "extract.py")
    assembled_id = store.put(outputs[0])
    blocks = extract.run(store.ctx({
        "source": assembled_id, "include": ["text"],
        "pages": "1-",
    }))["data"]["blocks"]
    page_text = {
        page: " ".join(
            block["text"] for block in blocks
            if block["page"] == page)
        for page in (1, 2)
    }
    assert "Alpha Synthetic" in page_text[1]
    assert "Beta Synthetic" in page_text[2]
    assert batch["assembled_flattened"] is True
    # Per-record variants stay shipped alongside the assembly,
    # and the output is not just the first variant.
    variants = produced_by_role(result, store, "variant")
    assert len(variants) >= 2
    assert outputs[0] not in variants


def test_image_batch_recipe_ships_contact_sheet(
    store: Store,
) -> None:
    # Contact-sheet regression: image_process produces the sheet
    # under role contact_sheet; the recipe must ship that role.
    blobs = [
        png_bytes(size=(400, 300), color=(220, 40, 40)),
        png_bytes(size=(320, 320), color=(40, 220, 40)),
        png_bytes(size=(300, 400), color=(40, 40, 220)),
    ]
    result = run_pipeline(store, blobs, {
        "recipe": "image_batch",
        "params": {
            "ops": [{"op": "thumbnail", "max_edge": 128}],
            "contact_sheet": True,
        },
    })
    data = result["data"]
    assert data["output_artifact_id"]
    assert data.get("contact_sheet_artifact_id")
    manifest = manifest_of(result, store)
    batch = manifest["image_batch"]
    assert batch["inputs"] == 3
    assert batch["processed"] == 3
    assert batch["failed"] == 0
    assert batch["contact_sheet_inputs"] == 3
    assert len(batch["outputs"]) == 3
    assert batch["contact_sheet_artifact_id"] == (
        data["contact_sheet_artifact_id"])
    sheets = produced_by_role(result, store, "contact_sheet")
    assert len(sheets) == 1
    from PIL import Image

    with Image.open(io.BytesIO(sheets[0])) as sheet:
        assert sheet.width > 128 and sheet.height > 0
    # First success is promoted to output; the other two stay
    # variants.
    assert len(produced_by_role(result, store, "output")) == 1
    assert len(produced_by_role(result, store, "variant")) == 2


def test_stitch_and_ocr_recipe(store: Store) -> None:
    pytest.importorskip("cv2")
    # OCR needs the rapidocr models mount (present on juju-vm /
    # in the worker image, absent in a bare venv).
    candidates = []
    if os.environ.get("REMOTE_MCP_TEST_MODELS_DIR"):
        candidates.append(
            Path(os.environ["REMOTE_MCP_TEST_MODELS_DIR"]))
    candidates.append(
        Path.home() / ".local/share/remote-mcp/docstore/models")
    candidates.append(Path("/docstore/models"))
    models = next(
        (c for c in candidates
         if (c / "PP-OCRv6_det_small.onnx").is_file()),
        None,
    )
    if models is None:
        pytest.skip("rapidocr models not available")
    store.models_dir = models
    import random

    from PIL import Image, ImageDraw

    rng = random.Random(7)
    canvas = Image.new("RGB", (600, 1200), (250, 250, 246))
    draw = ImageDraw.Draw(canvas)
    y = 40
    while y < 1140:
        x = 60
        while x < 460:
            seg = rng.randint(18, 70)
            draw.rectangle([x, y, x + seg, y + 14], fill=(25, 25, 25))
            x += seg + rng.randint(10, 30)
        y += rng.randint(52, 78)
    tiles = []
    for top, bottom in ((0, 700), (550, 1200)):
        buf = io.BytesIO()
        canvas.crop((0, top, 600, bottom)).save(buf, format="PNG")
        tiles.append(buf.getvalue())
    result = run_pipeline(store, tiles, {
        "recipe": "stitch_and_ocr",
        "params": {
            "extract_kv": "none",
            "output_type": "pdf",
            "languages": ["en"],
        },
    })
    data = result["data"]
    assert data["output_artifact_id"]
    manifest = manifest_of(result, store)
    stitch = manifest["stitch_and_ocr"]
    assert stitch["tiles"] == 2
    assert stitch["seam_count"] == 1
    assert stitch["stitched_artifact_id"]
    outputs = produced_by_role(result, store, "output")
    assert len(outputs) == 1
    assert outputs[0].startswith(b"%PDF-")


def test_filing_title_mask_pii_and_truncation_flag(
    store: Store,
) -> None:
    # Title/filename/index must not carry raw email/phone/ssn,
    # and a byte-capped text sample must be flagged (proposal
    # field + review item), not treated as the whole document.
    first = (
        "Contact jane.doe@example.com 415-555-0132 "
        "SSN 123-45-6789 Dec 26, 2026"
    )
    pages = [[first] + [f"filler line {i} " + "x" * 48
                         for i in range(29)]]
    for page_no in range(40):
        pages.append([
            f"page {page_no} line {i} " + "y" * 48
            for i in range(30)
        ])
    result = run_pipeline(store, [born_pdf(pages)], {
        "recipe": "filing_proposal",
        "params": {
            "existing_folders": ["Receipts 2026"],
            "ocr_as_needed": False,
        },
    })
    manifest = manifest_of(result, store)
    proposal = manifest["filing_proposal"]["proposals"][0]
    assert proposal["text_truncated"] is True
    for raw in ("jane.doe@example.com", "415-555-0132",
                "123-45-6789", "4155550132"):
        assert raw not in proposal["title"]
        assert raw not in proposal["proposed_filename"]
    review_ids = {
        item["item_id"] for item in result["data"]["review_items"]
    }
    assert any("text-truncated" in item_id for item_id in review_ids)


def test_blank_and_split_pixel_cap(store: Store) -> None:
    # A header claiming >40MP must be refused before decode:
    # blank detection keeps the page, split falls back (None).
    import struct
    import zlib
    from types import SimpleNamespace

    data = bytearray(png_bytes(size=(64, 64)))
    # Patch IHDR width/height (bytes 16..24) + its CRC (29..33).
    data[16:24] = struct.pack(">II", 10000, 5000)
    crc = zlib.crc32(bytes(data[12:29])) & 0xFFFFFFFF
    data[29:33] = struct.pack(">I", crc)
    huge = store.put(bytes(data))
    v11 = _load("test_v11_common_cap",
                WORKER_DIR / "recipes" / "v11_common.py")
    assert v11.MAX_DECODE_PIXELS == 40_000_000
    runner = SimpleNamespace(
        artifact_path=lambda artifact_id: (
            store.artifacts / "sha256" / artifact_id[7:9]
            / artifact_id[7:]),
    )
    assert v11.is_blank_image(runner, huge) is False
    inp = SimpleNamespace(
        index=0,
        path=store.artifacts / "sha256" / huge[7:9] / huge[7:],
    )
    assert v11.split_two_up(runner, common, inp) is None
    # Normal blank detection still works under the cap.
    blank = store.put(png_bytes(size=(400, 300)))
    assert v11.is_blank_image(runner, blank) is True


def test_corpus_purge_deleted_artifact(store: Store) -> None:
    # Deleting the artifact blob (artifact_manage delete/gc is
    # host-side) must purge its indexed text on the next ingest
    # instead of leaving it searchable forever.
    doc1 = store.put(born_pdf([["purge needle synthetic"]]))
    doc2 = store.put(born_pdf([["keeper synthetic memo"]]))
    ingest(store, [doc1, doc2])
    assert search(store, "purge needle")["hit_count"] == 1
    blob = (
        store.artifacts / "sha256" / doc1[7:9] / doc1[7:])
    blob.unlink()
    ingest(store, [doc2])  # duplicate for doc2, purge for doc1
    assert search(store, "purge needle")["hit_count"] == 0
    assert search(store, "keeper synthetic")["hit_count"] == 1
    # Purged text does not linger in the DB/WAL bytes.
    cache = store.root / "cache"
    for path in cache.glob(f"corpus_{PRINCIPAL_A}.sqlite*"):
        assert b"purge needle" not in path.read_bytes()
    # Engine-level purge_all empties the principal index.
    with fts.CorpusIndex(cache, PRINCIPAL_A) as index:
        assert index.purge_all() == 1
        assert index.counts()["documents"] == 0
        assert index.search("keeper", offset=0, limit=10)[0] == 0
        assert index.delete_document(doc2) is False


def test_wal_guard_order_refused_db_unmutated(
    tmp_path: Path,
) -> None:
    # The schema guard must run before PRAGMA journal_mode=WAL:
    # a refused unknown-version database in DELETE journal mode
    # stays byte-identical with no -wal/-shm created.
    import sqlite3

    cache = tmp_path / "cache"
    with fts.CorpusIndex(cache, PRINCIPAL_A):
        pass
    db = cache / f"corpus_{PRINCIPAL_A}.sqlite"
    conn = sqlite3.connect(db)
    conn.execute("PRAGMA journal_mode=DELETE")
    conn.execute(
        "UPDATE meta SET value='999' WHERE key='schema_version'")
    conn.commit()
    conn.close()
    for suffix in ("-wal", "-shm"):
        sidecar = Path(str(db) + suffix)
        if sidecar.exists():
            sidecar.unlink()
    before = db.read_bytes()
    for read_only in (False, True):
        with pytest.raises(fts.IndexError_) as exc:
            fts.CorpusIndex(cache, PRINCIPAL_A, read_only=read_only)
        assert exc.value.error_code == "worker_unavailable"
        assert db.read_bytes() == before
        assert not Path(str(db) + "-wal").exists()
        assert not Path(str(db) + "-shm").exists()


def test_corpus_page_text_truncation_flagged() -> None:
    # A page over the per-page text cap is truncated explicitly
    # and flagged, so ingest counts it partial (size_limit).
    from types import SimpleNamespace

    core = corpus._core()
    long_line = SimpleNamespace(
        visible_text="z" * (fts.MAX_PAGE_TEXT_CHARS + 5000),
        font_size=12,
        bbox=lambda *_args: [0.0, 0.0, 1.0, 1.0],
    )
    doc = SimpleNamespace(
        page_findings=lambda *_args: [],
        page_lines=lambda *_args: [long_line],
    )
    geom = SimpleNamespace(width_pt=612.0, height_pt=792.0)
    deadline = SimpleNamespace(check=lambda: None)
    entry, _section, _findings, truncated = corpus._page_entry(
        core, doc, 1, geom, deadline, "")
    assert truncated is True
    assert entry is not None
    assert len(entry["text"]) == fts.MAX_PAGE_TEXT_CHARS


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


# --- B1-B4 review regressions ------------------------------------------


def test_search_reconciles_deleted_blob_without_ingest(
    store: Store,
) -> None:
    # B1: deletion must stop search hits on the next search,
    # not only on the next ingest.
    doc = store.put(born_pdf([["search reconcile needle"]]))
    ingest(store, [doc])
    assert search(store, "reconcile needle")["hit_count"] == 1
    (store.artifacts / "sha256" / doc[7:9] / doc[7:]).unlink()
    assert search(store, "reconcile needle")["hit_count"] == 0


def test_search_grant_aware_purge_blob_still_exists(
    store: Store,
) -> None:
    # B1 grant-aware: blob existence is not a grant. When the
    # host grant set excludes the document (revoked/expired,
    # blob kept for another principal), search purges it.
    doc1 = store.put(born_pdf([["revoked grant needle"]]))
    doc2 = store.put(born_pdf([["kept grant memo"]]))
    ingest(store, [doc1, doc2])
    ctx = store.ctx({"scope": "corpus", "query": "revoked grant"})
    ctx.corpus_grants = [doc2]
    data = search_op.run(ctx)["data"]
    assert data["hit_count"] == 0
    assert search(store, "kept grant")["hit_count"] == 1
    # Purged, not merely filtered: a later grant-less search
    # (blob fallback) cannot resurrect it.
    assert search(store, "revoked grant")["hit_count"] == 0


def test_corpus_store_identity_guard(store: Store) -> None:
    # B2: a corpus DB copied under another principal's filename
    # fails closed instead of serving the owner's text.
    import shutil as _shutil

    doc = store.put(born_pdf([["identity guard needle"]]))
    ingest(store, [doc])
    cache = store.root / "cache"
    src = cache / f"corpus_{PRINCIPAL_A}.sqlite"
    dst = cache / f"corpus_{PRINCIPAL_B}.sqlite"
    _shutil.copyfile(src, dst)
    for read_only in (False, True):
        with pytest.raises(fts.IndexError_) as exc:
            fts.CorpusIndex(cache, PRINCIPAL_B, read_only=read_only)
        assert exc.value.error_code == "worker_unavailable"
    assert search(store, "identity guard",
                  principal=PRINCIPAL_A)["hit_count"] == 1


def test_wal_checkpoint_busy_surfaces_queue_full(
    tmp_path: Path,
) -> None:
    # B3: a reader holding the WAL makes checkpoint-truncate
    # report busy; purge must surface retryable queue_full
    # instead of claiming the log is truncated, and a retry
    # after the reader closes finishes the truncation.
    import sqlite3

    cache = tmp_path / "cache"
    doc = "sha256:" + "c" * 64
    with fts.CorpusIndex(cache, PRINCIPAL_A) as index:
        index.upsert_document(
            artifact_id=doc, media_type="application/pdf",
            page_count=1, discovered_pages=1, basis="native",
            skip_reason=None, findings=[],
            pages=[{"page": 1, "section": "",
                    "bbox": [0, 0, 1, 1], "basis": "native",
                    "text": "busy wal needle", "lines": []}])
        reader = sqlite3.connect(
            f"file:{index.path}?mode=ro", uri=True)
        reader.execute("BEGIN")
        reader.execute(
            "SELECT COUNT(*) FROM documents").fetchone()
        try:
            with pytest.raises(fts.IndexError_) as exc:
                index.delete_document(doc)
            assert exc.value.error_code == "queue_full"
            assert exc.value.retry_after_ms == 1000
        finally:
            reader.execute("ROLLBACK")
            reader.close()
        # Rows are gone; retry checkpoints the log clean.
        assert index.delete_document(doc) is False
        wal = Path(str(index.path) + "-wal")
        assert not wal.exists() or wal.stat().st_size == 0


def test_batch_purge_one_generation_bump(tmp_path: Path) -> None:
    cache = tmp_path / "cache"
    docs = ["sha256:" + c * 64 for c in "def"]
    with fts.CorpusIndex(cache, PRINCIPAL_A) as index:
        for doc in docs:
            index.upsert_document(
                artifact_id=doc, media_type="application/pdf",
                page_count=1, discovered_pages=1, basis="native",
                skip_reason=None, findings=[],
                pages=[{"page": 1, "section": "",
                        "bbox": [0, 0, 1, 1], "basis": "native",
                        "text": "batch purge needle",
                        "lines": []}])
        before = index.counts()["generation"]
        assert index.delete_documents(docs) == 3
        assert index.counts()["generation"] == before + 1
        assert index.counts()["documents"] == 0


def test_ocr_truncation_counts_partial(
    store: Store, monkeypatch: pytest.MonkeyPatch,
) -> None:
    # B4: OCR pages that hit the per-page cap are partial
    # (size_limit), not exact coverage.
    doc = store.put(png_bytes())
    page = {"page": 1, "section": "", "bbox": [0, 0, 1, 1],
            "basis": "ocr", "text": "ocr truncated needle",
            "lines": []}
    monkeypatch.setattr(
        corpus, "_ocr_pages",
        lambda ctx, source, deadline: ([page], True))
    data = ingest(store, [doc], ocr_as_needed=True)
    assert data["indexed_count"] == 1
    assert data["unindexed_reasons"] == {"size_limit": 1}
    assert search(store, "ocr truncated")["hit_count"] == 1


def test_ocr_store_place_verified_identity(tmp_path: Path) -> None:
    # B2: a pre-existing private-store entry whose bytes do not
    # hash to its name is replaced, never trusted.
    import hashlib as _hashlib

    payload = b"synthetic ocr source bytes"
    digest = _hashlib.sha256(payload).hexdigest()
    src = tmp_path / "src.bin"
    src.write_bytes(payload)
    dest = tmp_path / "store" / "sha256" / digest[:2] / digest
    dest.parent.mkdir(parents=True)
    dest.write_bytes(b"wrong bytes under this name")
    assert corpus._place_verified(src, dest, digest) is True
    assert dest.read_bytes() == payload
    bad = tmp_path / "bad.bin"
    bad.write_bytes(b"not the digest")
    assert corpus._place_verified(bad, dest, digest) is False
    assert dest.read_bytes() == payload


def test_proto_corpus_grants_frame_gate() -> None:
    proto = _load("test_proto_u34", WORKER_DIR / "proto.py")
    base = {
        "proto": 1, "type": "request", "request_id": "sync_12345678",
        "tool": "document_search", "slot": "light",
        "args": {"scope": "corpus", "query": "needle"},
        "deadline_ms": 5000, "principal_hash": PRINCIPAL_A,
        "corpus_grants": ["sha256:" + "a" * 64],
    }
    proto.validate_frame(base)
    # Truncated means an exactly-cap-sized prefix.
    proto.validate_frame({
        **base,
        "corpus_grants": [
            "sha256:" + f"{i:064x}" for i in range(20000)],
        "corpus_grants_truncated": True,
    })
    for bad in (
        {**base, "tool": "document_inspect",
         "args": {"source": "sha256:" + "a" * 64}},
        {**base, "args": {"scope": "document", "query": "needle"}},
        {k: v for k, v in base.items() if k != "principal_hash"},
        {**base, "corpus_grants": ["not-an-artifact"]},
        {**base, "corpus_grants": ["sha256:" + "a" * 64] * 2},
        # Present-but-null is not absence; unhashable entries
        # are a ProtocolError, not a TypeError from the dup set.
        {**base, "corpus_grants": None},
        {**base, "corpus_grants": [["sha256:" + "a" * 64]]},
        {**base, "corpus_grants_truncated": "yes"},
        # Truncated without the full prefix is a broken frame.
        {**base, "corpus_grants_truncated": True},
        {k: v for k, v in base.items() if k != "corpus_grants"}
        | {"corpus_grants_truncated": True},
    ):
        with pytest.raises(proto.ProtocolError):
            proto.validate_frame(bad)


def test_truncated_grants_search_filters_to_prefix(
    store: Store,
) -> None:
    # Truncated prefix: a document outside it may be revoked
    # (blob kept for another principal) or granted beyond the
    # cap. Search must serve only the prefix -- filtered in
    # SQL so hit_count is exact -- without purging the outside
    # document, on both the trigram and short-query paths.
    kept = store.put(born_pdf([["prefix zz kept needle"]]))
    outside = store.put(born_pdf([["outside zz revoked needle"]]))
    ingest(store, [kept, outside])

    def truncated_search(query: str, prefix: list, **extra: Any):
        ctx = store.ctx(
            {"scope": "corpus", "query": query, **extra})
        ctx.corpus_grants = prefix
        ctx.corpus_grants_truncated = True
        return search_op.run(ctx)["data"]

    data = truncated_search("needle", [kept])
    assert data["hit_count"] == 1
    assert [r["artifact_id"] for r in data["results"]] == [kept]
    assert truncated_search("zz", [kept])["hit_count"] == 1
    # Filtered, not purged: once the full grant set proves the
    # outside document, it is searchable again.
    ctx = store.ctx({"scope": "corpus", "query": "revoked needle"})
    ctx.corpus_grants = [kept, outside]
    assert search_op.run(ctx)["data"]["hit_count"] == 1
    # Cursor is bound to the prefix: paging under a different
    # prefix is stale, not a silent skip over another filter.
    page1 = truncated_search("needle", [kept, outside], limit=1)
    assert page1["hit_count"] == 2 and page1["next_cursor"]
    with pytest.raises(OpError) as exc:
        truncated_search(
            "needle", [kept, outside, "sha256:" + "f" * 64],
            limit=1, cursor=page1["next_cursor"])
    assert exc.value.error_code == "cursor_stale"


def test_ingest_outside_grants_fails(store: Store) -> None:
    # Ingest must not index a source outside the grant set and
    # rely on a later purge to un-serve it.
    doc = store.put(born_pdf([["outside grant ingest needle"]]))
    other = "sha256:" + "e" * 64
    ctx = store.ctx({"sources": [doc]})
    ctx.corpus_grants = [other]
    with pytest.raises(OpError) as exc:
        corpus.run(ctx)
    assert exc.value.error_code == "validation_failed"
    assert search(store, "outside grant ingest")["hit_count"] == 0
    # Outside a truncated prefix the grant is unprovable either
    # way: resource_limit, still nothing indexed.
    ctx = store.ctx({"sources": [doc]})
    ctx.corpus_grants = [other]
    ctx.corpus_grants_truncated = True
    with pytest.raises(OpError) as exc:
        corpus.run(ctx)
    assert exc.value.error_code == "resource_limit"
    assert search(store, "outside grant ingest")["hit_count"] == 0
    # Inside the prefix ingest proceeds.
    ctx = store.ctx({"sources": [doc]})
    ctx.corpus_grants = [doc]
    ctx.corpus_grants_truncated = True
    assert corpus.run(ctx)["data"]["indexed_count"] == 1


def test_malformed_grants_fail_closed(store: Store) -> None:
    # A malformed host grant set never degrades to the blob
    # fallback, which would serve revoked documents.
    doc = store.put(born_pdf([["malformed grants needle"]]))
    ingest(store, [doc])
    for grants, truncated in (
        ([doc, doc], False),
        (["not-an-artifact"], False),
        (None, True),
        ([doc], "yes"),
    ):
        ctx = store.ctx(
            {"scope": "corpus", "query": "malformed grants"})
        ctx.corpus_grants = grants
        ctx.corpus_grants_truncated = truncated
        with pytest.raises(OpError) as exc:
            search_op.run(ctx)
        assert exc.value.error_code == "worker_unavailable"
