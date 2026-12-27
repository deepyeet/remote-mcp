"""Per-principal FTS5 corpus index (U3.4, plan M-10).

One SQLite database per principal at ``cache/corpus_<p_hash>.sqlite``
(WAL, ``busy_timeout=5000``, ``wal_autocheckpoint=1000``) with an FTS5
``trigram`` tokenizer so ja/zh/en substring search works without word
segmentation. Indexed text and queries share one normalization
(NFC + casefold, see ``normalize_text``) in both the FTS table and
the ``text_folded`` column, so composed/decomposed accents and
casefold expansions (ß -> ss, ﬀ -> ff) match identically on every
path. Trigram MATCH needs >= 3 normalized characters; shorter
queries (1-2 chars, common for CJK) fall back to an ``instr`` scan
over the normalized copy, bounded by the corpus caps below. FTS
candidates are additionally ``instr``-filtered, so every counted
hit is an exact normalized substring the caller can locate --
``hit_count`` never exceeds the reachable results.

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
  That includes cap-dropped documents: ``MAX_DOCUMENTS`` /
  ``MAX_PAGES`` bound indexed content, while zero-indexed coverage
  records are exempt from the indexed-document cap (bounded only by
  ``MAX_COVERAGE_DOCUMENTS``), so a document refused by a cap is
  still recorded ``size_limit`` with its discovered pages.
- Re-ingest is content-hash driven: ``documents.content_hash``
  covers media type, page counts, basis, skip reason, findings and
  every stored page field. An identical hash is a no-op (snapshot
  stable); any difference refreshes the stored pages/findings and
  bumps the generation, even when page counts are unchanged.

Schema v2 added ``content_hash`` and normalized FTS/folded text.
A v1 database is migrated in place on the next open, including a
read-only search open (folded text and FTS rebuilt normalized,
content hashes backfilled from stored rows, generation bumped);
if migration cannot run, the open fails closed. Only v1 is
migrated: an unknown or future schema version fails closed with
``worker_unavailable`` on both read-write and read-only opens and
is never relabelled or downgraded to v2. The version guard runs
before ``PRAGMA journal_mode=WAL`` so a refused database is not
mutated (journal-mode flip, -wal/-shm creation) on its way out.

Purge: ``delete_document``/``delete_documents``/``purge_all``
remove documents' rows from documents/pages/FTS in one
transaction (one generation bump and one checkpoint per batch),
and checkpoint-truncate the WAL under ``secure_delete=ON`` so
purged text does not linger in freelist pages or the write-ahead
log. A busy checkpoint (a reader still holding the WAL) or a
locked database surfaces as retryable ``queue_full`` instead of
claiming the purge is durable in the log. The corpus op
reconciles grant/blob deletions into this path on ingest and
on search.

Store identity: the database records its owning principal hash
in ``meta`` at creation; an open whose filename principal does
not match the stored identity fails closed, so a corpus file
copied/renamed across principals never serves the other
principal's text. Pre-identity databases are stamped on their
next read-write open (the search reconcile path is read-write).

This module is storage only: document parsing, OCR, PII masking and
cursor encoding live in ``worker/ops/corpus.py``.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import unicodedata
from pathlib import Path
from typing import Any

PRINCIPAL_RE = re.compile(r"\A[0-9a-f]{16,64}\Z")
ARTIFACT_RE = re.compile(r"\Asha256:[0-9a-f]{64}\Z")

SCHEMA_VERSION = 2
# Corpus caps: a principal index is a cache, not an archive. Bounds
# keep the <3-char fallback scan and snapshot accounting cheap.
# MAX_DOCUMENTS bounds documents with indexed pages; zero-indexed
# coverage records (skip reasons, incl. cap-dropped size_limit) are
# exempt so exact coverage survives a full index, bounded instead
# by MAX_COVERAGE_DOCUMENTS total document rows.
MAX_DOCUMENTS = 20_000
MAX_COVERAGE_DOCUMENTS = 100_000
MAX_PAGES = 200_000
MAX_PAGE_TEXT_CHARS = 200_000
MAX_LINES_PER_PAGE = 2_000
MAX_FINDINGS = 256

UNINDEXED_REASONS = (
    "encrypted",
    "unsupported_format",
    "scanned_no_ocr",
    "corrupt",
    "budget_exhausted",
    "duplicate",
    "size_limit",
)


def normalize_text(text: str) -> str:
    """The one corpus normalization: NFC, casefold, NFC again.

    Applied identically to indexed text (FTS + text_folded), to
    queries, and to the caller's excerpt scan, so a composed query
    matches decomposed document text and casefold expansions match
    their expanded spelling on every search path.
    """
    return unicodedata.normalize(
        "NFC", unicodedata.normalize("NFC", text).casefold())


def _canonical_pages(
    pages: list[dict[str, Any]], basis: str
) -> list[dict[str, Any]]:
    """Page entries exactly as stored (truncation/caps applied)."""
    canonical = []
    for entry in pages:
        canonical.append({
            "page": int(entry["page"]),
            "section": str(entry.get("section") or "")[:256],
            "bbox": list(entry.get("bbox") or [0.0, 0.0, 1.0, 1.0]),
            "basis": str(entry.get("basis") or basis),
            "text": str(entry.get("text") or "")[
                :MAX_PAGE_TEXT_CHARS],
            "lines": (entry.get("lines") or [])[:MAX_LINES_PER_PAGE],
        })
    return canonical


def _content_hash(
    *, media_type: str, page_count: int, discovered_pages: int,
    basis: str, skip_reason: str | None,
    findings: list[dict[str, Any]],
    canonical_pages: list[dict[str, Any]],
) -> str:
    payload = {
        "media_type": media_type,
        "page_count": int(page_count),
        "discovered_pages": int(discovered_pages),
        "indexed_pages": len(canonical_pages),
        "basis": basis,
        "skip_reason": skip_reason,
        "findings": findings[:MAX_FINDINGS],
        "pages": canonical_pages,
    }
    material = json.dumps(
        payload, ensure_ascii=False, sort_keys=True,
        separators=(",", ":"))
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


class IndexError_(Exception):
    """Storage-layer failure carrying a frozen v1 error code."""

    def __init__(self, error_code: str, message: str,
                 retry_after_ms: int | None = None) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.message = message
        self.retry_after_ms = retry_after_ms


def _fail(code: str, message: str,
          retry_after_ms: int | None = None) -> None:
    raise IndexError_(code, message, retry_after_ms)


def _is_busy(exc: BaseException) -> bool:
    text = str(exc).lower()
    return "locked" in text or "busy" in text


def _busy_fail(what: str) -> None:
    _fail(
        "queue_full",
        f"corpus index is busy ({what}); retry shortly",
        retry_after_ms=1000,
    )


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
            # Guard order: validate the stored schema version
            # BEFORE journal_mode=WAL (or any other write pragma).
            # WAL flips the database header and creates -wal/-shm
            # files, so running it first mutated an unknown/future
            # database that the guard then refused.
            stored_version = self._guard_version()
            if not read_only:
                self._enable_wal(conn)
                self._init_schema()
            elif stored_version == "1":
                # Search must not break on a pre-v2 corpus: reopen
                # read-write just to migrate, then serve the search
                # from that connection. self.read_only stays True,
                # so upserts remain refused on this handle.
                conn.close()
                self._conn = sqlite3.connect(
                    f"file:{self.path}?mode=rw", uri=True, timeout=5.0)
                conn = self._conn
                conn.row_factory = sqlite3.Row
                conn.execute("PRAGMA busy_timeout=5000")
                # Re-guard on the new connection before WAL: the
                # file could have changed between opens.
                if self._guard_version() != "1":
                    _fail(
                        "worker_unavailable",
                        "corpus index schema version is not "
                        "supported",
                    )
                self._enable_wal(conn)
                self._init_schema()
            else:
                self._check_schema()
        except IndexError_:
            conn.close()
            self._conn = None
            raise
        except sqlite3.Error as exc:
            conn.close()
            self._conn = None
            if _is_busy(exc):
                _busy_fail("open")
            _fail("worker_unavailable", "corpus index is unreadable")

    def _stored_version(self) -> str | None:
        conn = self._conn
        assert conn is not None
        try:
            row = conn.execute(
                "SELECT value FROM meta WHERE key='schema_version'"
            ).fetchone()
        except sqlite3.Error:
            return None
        return row[0] if row else None

    def _guard_version(self) -> str | None:
        """Refuse unknown/future/missing versions, pre-WAL.

        Returns the stored version ("1", "2", or None for a
        brand-new empty database). Tables with no version row, and
        any version other than exact "1"/"2", fail closed before
        the caller runs a single write pragma.
        """
        stored_version = self._stored_version()
        if stored_version is None:
            conn = self._conn
            assert conn is not None
            existing = conn.execute(
                "SELECT COUNT(*) FROM sqlite_master "
                "WHERE type='table'"
            ).fetchone()[0]
            if existing:
                _fail(
                    "worker_unavailable",
                    "corpus index schema version is missing",
                )
        elif stored_version not in ("1", str(SCHEMA_VERSION)):
            _fail(
                "worker_unavailable",
                "corpus index schema version is not supported",
            )
        if stored_version is not None:
            self._guard_identity()
        return stored_version

    def _guard_identity(self) -> None:
        """Stored owner must match the filename principal.

        A missing identity row is a pre-identity database: the
        read-write init path stamps it; a present-but-different
        (or malformed) identity is a copied/renamed store and
        fails closed before WAL, like the version guard.
        """
        conn = self._conn
        assert conn is not None
        try:
            row = conn.execute(
                "SELECT value FROM meta "
                "WHERE key='principal_hash'"
            ).fetchone()
        except sqlite3.Error:
            return
        if row is not None and row[0] != self.principal_hash:
            _fail(
                "worker_unavailable",
                "corpus index belongs to a different principal; "
                "refusing to serve it under this identity",
            )

    @staticmethod
    def _enable_wal(conn: sqlite3.Connection) -> None:
        row = conn.execute("PRAGMA journal_mode=WAL").fetchone()
        if row is None or str(row[0]).lower() != "wal":
            # journal_mode silently stays in the old mode when
            # another connection holds the database; surface
            # that as retryable busy instead of running a
            # purge/search path that assumes WAL semantics.
            _busy_fail("journal mode switch refused")
        conn.execute("PRAGMA wal_autocheckpoint=1000")
        conn.execute("PRAGMA synchronous=NORMAL")
        # Purged/replaced text must not survive in freelist pages.
        conn.execute("PRAGMA secure_delete=ON")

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
        # The caller already ran _guard_version() before WAL;
        # re-check here so _init_schema stays fail-closed on its
        # own: a v1 database must be migrated, not silently
        # relabelled v2, and an unknown/future version must fail
        # before any write can downgrade or relabel it. Only an
        # exact "1" migrates; only an exact "2" opens as current.
        stored_version = self._guard_version()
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
                    generation INTEGER NOT NULL,
                    content_hash TEXT NOT NULL DEFAULT ''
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
            columns = {
                row[1] for row in conn.execute(
                    "PRAGMA table_info(documents)")
            }
            if "content_hash" not in columns:
                conn.execute(
                    "ALTER TABLE documents ADD COLUMN "
                    "content_hash TEXT NOT NULL DEFAULT ''")
            conn.execute(
                "INSERT OR IGNORE INTO meta(key, value) VALUES "
                "('generation', '0')",
            )
            # Store identity: stamp the owning principal (the
            # guard already refused a mismatched identity, so
            # INSERT OR IGNORE only fills a pre-identity DB).
            conn.execute(
                "INSERT OR IGNORE INTO meta(key, value) "
                "VALUES ('principal_hash', ?)",
                (self.principal_hash,),
            )
            if stored_version is None:
                conn.execute(
                    "INSERT OR REPLACE INTO meta(key, value) "
                    "VALUES ('schema_version', ?)",
                    (str(SCHEMA_VERSION),),
                )
            elif stored_version == "1":
                self._migrate(conn)
        self._check_schema()

    def _migrate(self, conn: sqlite3.Connection) -> None:
        """v1 -> v2: normalized folded/FTS text + content hashes.

        Hashes are backfilled from the stored rows (canonical form),
        so an identical re-ingest after migration stays a no-op.
        The generation bumps when the corpus is non-empty because
        search semantics changed; outstanding cursors go stale.
        """
        page_rows = conn.execute(
            "SELECT artifact_id, page, section, bbox_json, basis, "
            "text, lines_json FROM pages ORDER BY artifact_id, page"
        ).fetchall()
        conn.execute("DELETE FROM page_fts")
        pages_by_doc: dict[str, list[dict[str, Any]]] = {}
        for row in page_rows:
            normalized = normalize_text(row[5])
            conn.execute(
                "UPDATE pages SET text_folded=? "
                "WHERE artifact_id=? AND page=?",
                (normalized, row[0], row[1]),
            )
            conn.execute(
                "INSERT INTO page_fts VALUES (?,?,?)",
                (row[0], row[1], normalized),
            )
            pages_by_doc.setdefault(row[0], []).append({
                "page": int(row[1]),
                "section": row[2],
                "bbox": json.loads(row[3]),
                "basis": row[4],
                "text": row[5],
                "lines": json.loads(row[6] or "[]"),
            })
        documents = conn.execute(
            "SELECT artifact_id, media_type, page_count, "
            "discovered_pages, basis, skip_reason, findings_json "
            "FROM documents"
        ).fetchall()
        for doc in documents:
            digest = _content_hash(
                media_type=doc[1], page_count=int(doc[2]),
                discovered_pages=int(doc[3]), basis=doc[4],
                skip_reason=doc[5],
                findings=json.loads(doc[6] or "[]"),
                canonical_pages=pages_by_doc.get(doc[0], []),
            )
            conn.execute(
                "UPDATE documents SET content_hash=? "
                "WHERE artifact_id=?",
                (digest, doc[0]),
            )
        conn.execute(
            "INSERT OR REPLACE INTO meta(key, value) "
            "VALUES ('schema_version', ?)",
            (str(SCHEMA_VERSION),),
        )
        if documents:
            generation = self._meta_int("generation") + 1
            conn.execute(
                "UPDATE meta SET value=? WHERE key='generation'",
                (str(generation),),
            )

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

    def _stage_allowed(
        self, allowed_ids: Any
    ) -> bool:
        """Stage an allowlist in a temp table; True when staged.

        Used when the host grant set was truncated at the frame
        cap: search/coverage must then serve only the supplied
        prefix, never documents whose grant cannot be proven
        (they may be revoked, with the blob kept for another
        principal). A temp table keeps a 20000-entry prefix out
        of the SQL variable limit; it lives in the temp DB, so
        staging works on a read-only connection too. Malformed
        entries fail closed instead of silently widening.
        """
        if allowed_ids is None:
            return False
        conn = self._conn
        assert conn is not None
        ids = list(allowed_ids)
        for artifact_id in ids:
            if not isinstance(artifact_id, str) or not (
                ARTIFACT_RE.match(artifact_id)
            ):
                _fail(
                    "validation_failed",
                    "allowed artifact id is malformed",
                )
        conn.execute("DROP TABLE IF EXISTS temp._corpus_allowed")
        conn.execute(
            "CREATE TEMP TABLE _corpus_allowed "
            "(artifact_id TEXT PRIMARY KEY)"
        )
        conn.executemany(
            "INSERT OR IGNORE INTO _corpus_allowed VALUES (?)",
            [(artifact_id,) for artifact_id in ids],
        )
        return True

    def _unstage_allowed(self) -> None:
        if self._conn is not None:
            self._conn.execute(
                "DROP TABLE IF EXISTS temp._corpus_allowed")

    def coverage_pct(
        self, allowed_ids: Any = None
    ) -> float:
        if allowed_ids is None or self._conn is None:
            counts = self.counts()
            discovered = counts["discovered_pages"]
            indexed = counts["indexed_pages"]
        else:
            staged = self._stage_allowed(allowed_ids)
            try:
                row = self._conn.execute(
                    "SELECT COALESCE(SUM(d.discovered_pages),0), "
                    "COALESCE(SUM(d.indexed_pages),0) "
                    "FROM documents d JOIN _corpus_allowed a "
                    "ON a.artifact_id=d.artifact_id"
                ).fetchone()
            finally:
                if staged:
                    self._unstage_allowed()
            discovered, indexed = int(row[0]), int(row[1])
        if discovered <= 0:
            return 100.0
        return round(100.0 * indexed / discovered, 4)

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

    def document_ids(self) -> list[str]:
        """Every indexed/coverage artifact id (purge reconcile)."""
        if self._conn is None:
            return []
        rows = self._conn.execute(
            "SELECT artifact_id FROM documents ORDER BY artifact_id"
        ).fetchall()
        return [str(row[0]) for row in rows]

    def _checkpoint_truncate(self) -> None:
        """Checkpoint-truncate the WAL; busy surfaces, never hides.

        ``wal_checkpoint(TRUNCATE)`` reports busy=1 when a reader
        still holds the log: the purged frames then remain in
        the -wal file. Claiming success would leave deleted
        text on disk, so busy (or a locked error) raises
        retryable ``queue_full``; the reconcile retry re-runs
        the checkpoint even when the rows are already gone.
        """
        conn = self._conn
        assert conn is not None
        try:
            row = conn.execute(
                "PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
        except sqlite3.Error as exc:
            if _is_busy(exc):
                _busy_fail("wal checkpoint")
            raise
        if row is not None and int(row[0]) != 0:
            _busy_fail("wal checkpoint held by a reader")

    def delete_documents(
        self, artifact_ids: list[str]
    ) -> int:
        """Purge a batch in one transaction; return rows removed.

        One generation bump and one checkpoint for the whole
        batch (the reconcile path can purge many documents at
        once; per-document checkpoints made that O(n) WAL
        truncations and n snapshot invalidations). When no row
        matches, the checkpoint still runs so a retry after a
        busy checkpoint can finish truncating the log.
        """
        if self.read_only or self._conn is None:
            _fail("worker_unavailable", "corpus index is read-only")
        ids = []
        for artifact_id in artifact_ids:
            if not ARTIFACT_RE.match(artifact_id or ""):
                _fail("validation_failed", "artifact_id is malformed")
            if artifact_id not in ids:
                ids.append(artifact_id)
        conn = self._conn
        present = [
            artifact_id for artifact_id in ids
            if self.document(artifact_id) is not None
        ]
        if present:
            generation = self._meta_int("generation") + 1
            try:
                with conn:
                    for artifact_id in present:
                        conn.execute(
                            "DELETE FROM page_fts "
                            "WHERE artifact_id=?",
                            (artifact_id,),
                        )
                        conn.execute(
                            "DELETE FROM pages WHERE artifact_id=?",
                            (artifact_id,),
                        )
                        conn.execute(
                            "DELETE FROM documents "
                            "WHERE artifact_id=?",
                            (artifact_id,),
                        )
                    conn.execute(
                        "UPDATE meta SET value=? "
                        "WHERE key='generation'",
                        (str(generation),),
                    )
            except sqlite3.Error as exc:
                if _is_busy(exc):
                    _busy_fail("purge")
                raise
        self._checkpoint_truncate()
        return len(present)

    def delete_document(self, artifact_id: str) -> bool:
        """Purge one document's text/findings from the index."""
        return self.delete_documents([artifact_id]) == 1

    def purge_all(self) -> int:
        """Purge every document; return how many were removed."""
        if self.read_only or self._conn is None:
            _fail("worker_unavailable", "corpus index is read-only")
        conn = self._conn
        count = self.counts()["documents"]
        if count:
            generation = self._meta_int("generation") + 1
            try:
                with conn:
                    conn.execute("DELETE FROM page_fts")
                    conn.execute("DELETE FROM pages")
                    conn.execute("DELETE FROM documents")
                    conn.execute(
                        "UPDATE meta SET value=? "
                        "WHERE key='generation'",
                        (str(generation),),
                    )
            except sqlite3.Error as exc:
                if _is_busy(exc):
                    _busy_fail("purge")
                raise
            self._checkpoint_truncate()
            try:
                conn.execute("VACUUM")
            except sqlite3.Error as exc:
                if _is_busy(exc):
                    _busy_fail("vacuum")
                raise
        # Checkpoint even on the empty path: a retry after a
        # busy checkpoint must be able to truncate the log.
        self._checkpoint_truncate()
        return count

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
        Re-ingesting a document whose content hash (counts, basis,
        skip reason, findings, every stored page field) is identical
        is a no-op so snapshot-bound cursors stay valid; any hash
        difference refreshes the stored content even when the page
        counts are unchanged.

        Caps bound indexed content only: a zero-indexed coverage
        record (skip reason, including a cap-dropped ``size_limit``
        placeholder) is exempt from ``MAX_DOCUMENTS`` so exact
        coverage records the dropped document, bounded by
        ``MAX_COVERAGE_DOCUMENTS`` total rows. Refusing that record
        raises ``resource_limit`` -- it is never silently dropped.
        """
        if self.read_only or self._conn is None:
            _fail("worker_unavailable", "corpus index is read-only")
        if not ARTIFACT_RE.match(artifact_id or ""):
            _fail("validation_failed", "artifact_id is malformed")
        if skip_reason is not None and skip_reason not in UNINDEXED_REASONS:
            _fail("validation_failed", "skip reason is not in the enum")
        conn = self._conn
        existing = self.document(artifact_id)
        canonical = _canonical_pages(pages, basis)
        new_indexed = len(canonical)
        digest = _content_hash(
            media_type=media_type, page_count=page_count,
            discovered_pages=discovered_pages, basis=basis,
            skip_reason=skip_reason, findings=findings,
            canonical_pages=canonical,
        )
        if existing is not None and existing.get("content_hash") == digest:
            return False
        counts = self.counts()
        if (
            existing is None
            and counts["documents"] >= MAX_COVERAGE_DOCUMENTS
        ):
            _fail(
                "resource_limit",
                "corpus coverage-record cap reached for this principal",
            )
        if new_indexed > 0 and (
            existing is None or int(existing["indexed_pages"]) == 0
        ):
            indexed_documents = int(conn.execute(
                "SELECT COUNT(*) FROM documents "
                "WHERE indexed_pages > 0"
            ).fetchone()[0])
            if indexed_documents >= MAX_DOCUMENTS:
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
        try:
            return self._upsert_txn(
                conn, artifact_id, media_type, page_count,
                discovered_pages, basis, skip_reason, findings,
                canonical, new_indexed, digest, generation)
        except sqlite3.Error as exc:
            if _is_busy(exc):
                _busy_fail("ingest write")
            raise

    def _upsert_txn(self, conn, artifact_id, media_type, page_count,
                    discovered_pages, basis, skip_reason, findings,
                    canonical, new_indexed, digest,
                    generation) -> bool:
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
                "(?,?,?,?,?,?,?,?,?,?)",
                (
                    artifact_id, media_type, int(page_count),
                    int(discovered_pages), new_indexed, basis,
                    skip_reason,
                    json.dumps(findings[:MAX_FINDINGS],
                               ensure_ascii=False),
                    generation,
                    digest,
                ),
            )
            for entry in canonical:
                normalized = normalize_text(entry["text"])
                conn.execute(
                    "INSERT INTO pages VALUES (?,?,?,?,?,?,?,?)",
                    (
                        artifact_id,
                        entry["page"],
                        entry["section"],
                        json.dumps(entry["bbox"]),
                        entry["basis"],
                        entry["text"],
                        normalized,
                        json.dumps(entry["lines"],
                                   ensure_ascii=False),
                    ),
                )
                conn.execute(
                    "INSERT INTO page_fts VALUES (?,?,?)",
                    (artifact_id, entry["page"], normalized),
                )
            conn.execute(
                "UPDATE meta SET value=? WHERE key='generation'",
                (str(generation),),
            )
        return True

    # -- search ----------------------------------------------------------

    def search(
        self, query: str, *, offset: int, limit: int,
        allowed_ids: Any = None,
    ) -> tuple[int, list[dict[str, Any]]]:
        """Substring search over indexed visible page text.

        Returns (total_matches, page rows for offset..offset+limit).
        Ranking: bm25 for trigram MATCH; artifact/page order for the
        short-query fallback. Ties break deterministically so cursor
        pagination over one snapshot is stable. The query is
        normalized (NFC + casefold) exactly like the indexed text,
        and FTS candidates are instr-filtered against the normalized
        text, so the total counts only exact normalized substrings
        the caller can locate in the original page text.

        ``allowed_ids`` (truncated-grant prefix) restricts both
        the total and the page rows in SQL, so hit_count counts
        exactly the filtered results the caller can page through;
        documents outside the prefix are neither served nor
        purged (their grant may sit beyond the frame cap).
        """
        if self._conn is None or not query:
            return 0, []
        conn = self._conn
        folded = normalize_text(query)
        if not folded:
            return 0, []
        staged = self._stage_allowed(allowed_ids)
        try:
            return self._search_staged(
                folded, offset=offset, limit=limit, staged=staged)
        finally:
            if staged:
                self._unstage_allowed()

    def _search_staged(
        self, folded: str, *, offset: int, limit: int,
        staged: bool,
    ) -> tuple[int, list[dict[str, Any]]]:
        conn = self._conn
        assert conn is not None
        allowed = (
            "AND p.artifact_id IN "
            "(SELECT artifact_id FROM _corpus_allowed) "
            if staged else ""
        )
        use_fts = len(folded) >= 3
        if use_fts:
            phrase = '"' + folded.replace('"', '""') + '"'
            try:
                total = int(conn.execute(
                    "SELECT COUNT(*) FROM page_fts f "
                    "JOIN pages p ON p.artifact_id=f.artifact_id "
                    "AND p.page=f.page "
                    "WHERE page_fts MATCH ? "
                    "AND instr(p.text_folded, ?) > 0 " + allowed,
                    (phrase, folded),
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
                "AND instr(p.text_folded, ?) > 0 " + allowed +
                "ORDER BY bm25(page_fts), p.artifact_id, p.page "
                "LIMIT ? OFFSET ?",
                (phrase, folded, int(limit), int(offset)),
            ).fetchall()
        else:
            total = int(conn.execute(
                "SELECT COUNT(*) FROM pages p "
                "WHERE instr(p.text_folded, ?) > 0 " + allowed,
                (folded,),
            ).fetchone()[0])
            rows = conn.execute(
                "SELECT p.artifact_id, p.page, p.section, p.bbox_json, "
                "p.basis, p.text, p.lines_json, d.findings_json, "
                "d.discovered_pages, d.indexed_pages "
                "FROM pages p JOIN documents d "
                "ON d.artifact_id=p.artifact_id "
                "WHERE instr(p.text_folded, ?) > 0 " + allowed +
                "ORDER BY p.artifact_id, p.page LIMIT ? OFFSET ?",
                (folded, int(limit), int(offset)),
            ).fetchall()
        return total, [dict(row) for row in rows]
