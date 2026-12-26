"""Per-principal FTS5 corpus index (U3.4, plan M-10).

One SQLite database per principal at ``cache/corpus_<p_hash>.sqlite``
(WAL, ``busy_timeout=5000``, ``wal_autocheckpoint=1000``) with an FTS5
``trigram`` tokenizer so ja/zh/en substring search works without word
segmentation. Trigram MATCH needs >= 3 characters; shorter queries
(1-2 chars, common for CJK) fall back to an ``instr`` scan over a
casefolded copy of the page text, bounded by the corpus caps below.

Isolation invariants:

- The principal hash is validated before it ever touches a path, and
  the database/WAL/SHM files and cache dir must not be symlinks; the
  DB is created 0600 inside a 0700 cache dir.
- Only visible page text is indexed (the caller strips hidden
  channels and passes findings separately); hidden text can therefore
  never surface through a corpus excerpt.
- Every mutation that changes indexed content bumps a generation
  counter inside the same transaction; ``snapshot_id`` derives from
  (principal, generation, document/page counts), so a cursor bound to
  an older snapshot is detectably stale after any intervening ingest
  that changed the corpus, and stable across no-op re-ingests.
- Coverage is exact page accounting: ``indexed_pages`` /
  ``discovered_pages`` summed over the documents table, never an
  estimate. Skipped documents keep their discovered-page count and
  skip reason so coverage cannot be inflated by dropping hard docs.

This module is storage only: document parsing, OCR, PII masking and
cursor encoding live in ``worker/ops/corpus.py``.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
from pathlib import Path
from typing import Any

PRINCIPAL_RE = re.compile(r"\A[0-9a-f]{16,64}\Z")
ARTIFACT_RE = re.compile(r"\Asha256:[0-9a-f]{64}\Z")

SCHEMA_VERSION = 1
# Corpus caps: a principal index is a cache, not an archive. Bounds
# keep the <3-char fallback scan and snapshot accounting cheap.
MAX_DOCUMENTS = 20_000
MAX_PAGES = 200_000
MAX_PAGE_TEXT_CHARS = 200_000
MAX_LINES_PER_PAGE = 2_000

UNINDEXED_REASONS = (
    "encrypted",
    "unsupported_format",
    "scanned_no_ocr",
    "corrupt",
    "budget_exhausted",
    "duplicate",
    "size_limit",
)


class IndexError_(Exception):
    """Storage-layer failure carrying a frozen v1 error code."""

    def __init__(self, error_code: str, message: str) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.message = message


def _fail(code: str, message: str) -> None:
    raise IndexError_(code, message)


def db_path(cache_dir: Path, principal_hash: str) -> Path:
    if not isinstance(principal_hash, str) or not PRINCIPAL_RE.match(
        principal_hash
    ):
        _fail(
            "validation_failed",
            "principal identity is required for corpus access; "
            "refusing to use a shared corpus index",
        )
    return Path(cache_dir) / f"corpus_{principal_hash}.sqlite"


class CorpusIndex:
    """One principal's corpus database. Use as a context manager."""

    def __init__(self, cache_dir: Path, principal_hash: str,
                 *, read_only: bool = False) -> None:
        self.principal_hash = principal_hash
        self.path = db_path(Path(cache_dir), principal_hash)
        self.read_only = read_only
        cache = Path(cache_dir)
        if cache.is_symlink():
            _fail("path_outside_roots", "corpus cache dir is a symlink")
        for suffix in ("", "-wal", "-shm"):
            candidate = Path(str(self.path) + suffix)
            if candidate.is_symlink():
                _fail(
                    "path_outside_roots",
                    "corpus index file is a symlink",
                )
        if read_only and not self.path.is_file():
            # Search before any ingest: an empty corpus, not an
            # error and not a silently created database.
            self._conn: sqlite3.Connection | None = None
            return
        cache.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            os.chmod(cache, 0o700)
        except OSError:
            pass
        existed = self.path.exists()
        if not existed and not read_only:
            # Create 0600 before SQLite opens it so the file never
            # exists with umask permissions.
            fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY,
                         0o600)
            os.close(fd)
        uri = f"file:{self.path}?mode={'ro' if read_only else 'rw'}"
        try:
            self._conn = sqlite3.connect(uri, uri=True, timeout=5.0)
        except sqlite3.Error:
            _fail("worker_unavailable", "corpus index cannot be opened")
        conn = self._conn
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA busy_timeout=5000")
            if not read_only:
                conn.execute("PRAGMA journal_mode=WAL")
                conn.execute("PRAGMA wal_autocheckpoint=1000")
                conn.execute("PRAGMA synchronous=NORMAL")
                self._init_schema()
            else:
                self._check_schema()
        except IndexError_:
            conn.close()
            self._conn = None
            raise
        except sqlite3.Error:
            conn.close()
            self._conn = None
            _fail("worker_unavailable", "corpus index is unreadable")

    # -- lifecycle ---------------------------------------------------

    def __enter__(self) -> "CorpusIndex":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    def close(self) -> None:
        if self._conn is not None:
            try:
                self._conn.close()
            except sqlite3.Error:
                pass
            self._conn = None

    @property
    def empty(self) -> bool:
        return self._conn is None

    def _init_schema(self) -> None:
        conn = self._conn
        assert conn is not None
        with conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS meta (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS documents (
                    artifact_id TEXT PRIMARY KEY,
                    media_type TEXT NOT NULL,
                    page_count INTEGER NOT NULL,
                    discovered_pages INTEGER NOT NULL,
                    indexed_pages INTEGER NOT NULL,
                    basis TEXT NOT NULL,
                    skip_reason TEXT,
                    findings_json TEXT NOT NULL DEFAULT '[]',
                    generation INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS pages (
                    artifact_id TEXT NOT NULL,
                    page INTEGER NOT NULL,
                    section TEXT NOT NULL DEFAULT '',
                    bbox_json TEXT NOT NULL,
                    basis TEXT NOT NULL,
                    text TEXT NOT NULL,
                    text_folded TEXT NOT NULL,
                    lines_json TEXT NOT NULL DEFAULT '[]',
                    PRIMARY KEY (artifact_id, page)
                );
                CREATE VIRTUAL TABLE IF NOT EXISTS page_fts USING fts5(
                    artifact_id UNINDEXED,
                    page UNINDEXED,
                    text,
                    tokenize='trigram'
                );
                """
            )
            conn.execute(
                "INSERT OR IGNORE INTO meta(key, value) VALUES "
                "('schema_version', ?), ('generation', '0')",
                (str(SCHEMA_VERSION),),
            )
        self._check_schema()

    def _check_schema(self) -> None:
        conn = self._conn
        assert conn is not None
        try:
            row = conn.execute(
                "SELECT value FROM meta WHERE key='schema_version'"
            ).fetchone()
        except sqlite3.Error:
            _fail("worker_unavailable", "corpus index schema is missing")
        if row is None or row[0] != str(SCHEMA_VERSION):
            _fail(
                "worker_unavailable",
                "corpus index schema version is not supported",
            )

    # -- accounting ----------------------------------------------------

    def _meta_int(self, key: str) -> int:
        if self._conn is None:
            return 0
        row = self._conn.execute(
            "SELECT value FROM meta WHERE key=?", (key,)
        ).fetchone()
        try:
            return int(row[0]) if row else 0
        except (TypeError, ValueError):
            return 0

    def counts(self) -> dict[str, int]:
        """Exact corpus accounting (documents/pages/coverage inputs)."""
        if self._conn is None:
            return {
                "documents": 0, "discovered_pages": 0,
                "indexed_pages": 0, "generation": 0,
            }
        row = self._conn.execute(
            "SELECT COUNT(*), COALESCE(SUM(discovered_pages),0), "
            "COALESCE(SUM(indexed_pages),0) FROM documents"
        ).fetchone()
        return {
            "documents": int(row[0]),
            "discovered_pages": int(row[1]),
            "indexed_pages": int(row[2]),
            "generation": self._meta_int("generation"),
        }

    def coverage_pct(self) -> float:
        counts = self.counts()
        discovered = counts["discovered_pages"]
        if discovered <= 0:
            return 100.0
        return round(
            100.0 * counts["indexed_pages"] / discovered, 4
        )

    def snapshot_id(self) -> str:
        counts = self.counts()
        material = (
            f"{self.principal_hash}:{counts['generation']}:"
            f"{counts['documents']}:{counts['discovered_pages']}:"
            f"{counts['indexed_pages']}"
        )
        digest = hashlib.sha256(material.encode("utf-8")).hexdigest()
        return f"snap_{digest[:32]}"

    def missing_pages(
        self, artifact_id: str, discovered_pages: int
    ) -> list[int]:
        """Discovered pages with no indexed text for one document."""
        if self._conn is None:
            return list(range(1, discovered_pages + 1))
        rows = self._conn.execute(
            "SELECT page FROM pages WHERE artifact_id=?",
            (artifact_id,),
        ).fetchall()
        indexed = {int(row[0]) for row in rows}
        return [
            page for page in range(1, discovered_pages + 1)
            if page not in indexed
        ]

    def document(self, artifact_id: str) -> dict[str, Any] | None:
        if self._conn is None:
            return None
        row = self._conn.execute(
            "SELECT * FROM documents WHERE artifact_id=?",
            (artifact_id,),
        ).fetchone()
        return dict(row) if row else None

    # -- mutation ------------------------------------------------------

    def upsert_document(
        self,
        *,
        artifact_id: str,
        media_type: str,
        page_count: int,
        discovered_pages: int,
        basis: str,
        skip_reason: str | None,
        findings: list[dict[str, Any]],
        pages: list[dict[str, Any]],
    ) -> bool:
        """Insert/replace one document atomically.

        Returns True when indexed content changed (generation bumped).
        Re-ingesting an identical content-addressed document is a
        no-op so snapshot-bound cursors stay valid.
        """
        if self.read_only or self._conn is None:
            _fail("worker_unavailable", "corpus index is read-only")
        if not ARTIFACT_RE.match(artifact_id or ""):
            _fail("validation_failed", "artifact_id is malformed")
        if skip_reason is not None and skip_reason not in UNINDEXED_REASONS:
            _fail("validation_failed", "skip reason is not in the enum")
        conn = self._conn
        existing = self.document(artifact_id)
        new_indexed = len(pages)
        if (
            existing is not None
            and int(existing["discovered_pages"]) == discovered_pages
            and int(existing["indexed_pages"]) == new_indexed
            and existing["skip_reason"] == skip_reason
            and existing["basis"] == basis
        ):
            return False
        counts = self.counts()
        if existing is None and counts["documents"] >= MAX_DOCUMENTS:
            _fail(
                "resource_limit",
                "corpus document cap reached for this principal",
            )
        replaced_pages = (
            int(existing["indexed_pages"]) if existing else 0
        )
        if (
            counts["indexed_pages"] - replaced_pages + new_indexed
            > MAX_PAGES
        ):
            _fail(
                "resource_limit",
                "corpus page cap reached for this principal",
            )
        generation = self._meta_int("generation") + 1
        with conn:
            conn.execute(
                "DELETE FROM page_fts WHERE artifact_id=?",
                (artifact_id,),
            )
            conn.execute(
                "DELETE FROM pages WHERE artifact_id=?", (artifact_id,)
            )
            conn.execute(
                "INSERT OR REPLACE INTO documents VALUES "
                "(?,?,?,?,?,?,?,?,?)",
                (
                    artifact_id, media_type, int(page_count),
                    int(discovered_pages), new_indexed, basis,
                    skip_reason,
                    json.dumps(findings[:256], ensure_ascii=False),
                    generation,
                ),
            )
            for entry in pages:
                text = str(entry.get("text") or "")[
                    :MAX_PAGE_TEXT_CHARS
                ]
                lines = entry.get("lines") or []
                conn.execute(
                    "INSERT INTO pages VALUES (?,?,?,?,?,?,?,?)",
                    (
                        artifact_id,
                        int(entry["page"]),
                        str(entry.get("section") or "")[:256],
                        json.dumps(entry.get("bbox")
                                   or [0.0, 0.0, 1.0, 1.0]),
                        str(entry.get("basis") or basis),
                        text,
                        text.casefold(),
                        json.dumps(lines[:MAX_LINES_PER_PAGE],
                                   ensure_ascii=False),
                    ),
                )
                conn.execute(
                    "INSERT INTO page_fts VALUES (?,?,?)",
                    (artifact_id, int(entry["page"]), text),
                )
            conn.execute(
                "UPDATE meta SET value=? WHERE key='generation'",
                (str(generation),),
            )
        return True

    # -- search ----------------------------------------------------------

    def search(
        self, query: str, *, offset: int, limit: int
    ) -> tuple[int, list[dict[str, Any]]]:
        """Substring search over indexed visible page text.

        Returns (total_matches, page rows for offset..offset+limit).
        Ranking: bm25 for trigram MATCH; artifact/page order for the
        short-query fallback. Ties break deterministically so cursor
        pagination over one snapshot is stable.
        """
        if self._conn is None or not query:
            return 0, []
        conn = self._conn
        use_fts = len(query) >= 3
        if use_fts:
            phrase = '"' + query.replace('"', '""') + '"'
            try:
                total = int(conn.execute(
                    "SELECT COUNT(*) FROM page_fts "
                    "WHERE page_fts MATCH ?",
                    (phrase,),
                ).fetchone()[0])
            except sqlite3.Error:
                # Punctuation-only queries tokenize to nothing in
                # trigram FTS5; fall back to the substring scan.
                use_fts = False
        if use_fts:
            rows = conn.execute(
                "SELECT p.artifact_id, p.page, p.section, p.bbox_json, "
                "p.basis, p.text, p.lines_json, d.findings_json, "
                "d.discovered_pages, d.indexed_pages "
                "FROM page_fts f JOIN pages p "
                "ON p.artifact_id=f.artifact_id AND p.page=f.page "
                "JOIN documents d ON d.artifact_id=p.artifact_id "
                "WHERE page_fts MATCH ? "
                "ORDER BY bm25(page_fts), p.artifact_id, p.page "
                "LIMIT ? OFFSET ?",
                (phrase, int(limit), int(offset)),
            ).fetchall()
        else:
            folded = query.casefold()
            total = int(conn.execute(
                "SELECT COUNT(*) FROM pages "
                "WHERE instr(text_folded, ?) > 0",
                (folded,),
            ).fetchone()[0])
            rows = conn.execute(
                "SELECT p.artifact_id, p.page, p.section, p.bbox_json, "
                "p.basis, p.text, p.lines_json, d.findings_json, "
                "d.discovered_pages, d.indexed_pages "
                "FROM pages p JOIN documents d "
                "ON d.artifact_id=p.artifact_id "
                "WHERE instr(p.text_folded, ?) > 0 "
                "ORDER BY p.artifact_id, p.page LIMIT ? OFFSET ?",
                (folded, int(limit), int(offset)),
            ).fetchall()
        return total, [dict(row) for row in rows]
