# Frankenstein MCP plan

Status: proposal, 2026-12-24. Nothing in this document is implemented yet.

Goal: evolve pi-muse from a strong host-control MCP server into a modular,
local-first document and host automation platform by studying and combining
the best ideas and permissively licensed components from open-source projects.
The document/PDF pipeline is the flagship pack, not a one-off script.

"Frankenstein" means deliberate composition, not indiscriminate copying:

- Prefer permissively licensed engines that can be embedded or redistributed.
- Treat copyleft tools as external processes or inspiration unless a specific
  license review approves another route.
- Treat unlicensed code and restricted model weights as inspiration only.
- Keep a license/provenance ledger for code, models, datasets, fonts, and
  container layers.
- Let multiple engines compete on a local benchmark corpus; promote an engine
  only when it wins on quality, reliability, resources, or a named niche.

## Current baseline

- pi-muse is a native Go MCP server running as the Pi `muse` user.
- It exposes 36 tools: shell/PTY, files, patching, search, image viewing,
  host/systemd/Docker observability and control, git reads, journal search,
  and wait conditions.
- Tool definitions currently carry name, description, input schema, and a
  read-only hint. They do not yet carry output schemas or the full set of
  destructive/idempotent/open-world annotations.
- There are no MCP resources, prompts, durable job objects, artifact graph, or
  document-processing tools yet.
- The Pi has 3.7 GiB RAM, about 2.4 GB free on the SD card, and roughly 19 TB
  free on `/mnt/expansion/muse`. Heavy workers, models, caches, and jobs belong
  on the expansion disk.

## Design principles

1. **Native control plane, replaceable organs.** Keep authentication, policy,
   audit, tool registration, jobs, artifacts, and routing in the Go server.
   Put heavy or fast-moving engines in version-pinned worker packs.
2. **Data locality.** A tool belongs on the host where its data lives. The Pi
   orchestrates Pi-resident work; heavy layout/VLM work may route to juju, and
   VM-resident data stays in VM tooling.
3. **Originals are immutable.** Every transformation creates a derivative with
   provenance. No silent overwrite, rasterization, metadata stripping, or
   generative enhancement of the archival master.
4. **Inspect before acting.** Every pack starts with a cheap probe/inspect call
   that reports type, size, risks, available engines, and recommended route.
5. **Addressable, bounded results.** Large documents and logs are searched and
   extracted by page/range/cursor. Results carry provenance and truncation
   state instead of dumping whole files into model context.
6. **Structured errors that route.** Errors use stable codes and name the next
   safe action, missing dependency, or required input.
7. **Ensemble with abstention.** For corner detection, OCR, layout, and
   redaction, multiple engines may run. Disagreement or low confidence creates
   a review item rather than a confident destructive result.
8. **Benchmarks over vibes.** Candidate engines are evaluated on the user's
   documents and public fixtures before becoming defaults.
9. **Local-first and fail-closed.** No cloud OCR/LLM, URL fetch, or remote model
   by default. Sensitive-document routes require explicit opt-in.
10. **Security is layered.** Existing shell authority is powerful; new packs
    should still use path roots, argument arrays, resource limits, secret
    redaction, destructive previews, expected hashes, and per-principal tool
    profiles. A dedicated tool must not become a weaker bypass around policy.

## Proposed architecture

```text
MCP client
  |
  | Streamable HTTP over tsnet, bearer + WhoIs allowlist
  v
pi-muse Go control plane
  - tool registry and schemas
  - principal profiles / disabled tools
  - policy, audit, secret redaction
  - durable jobs, progress, cancellation, idempotency
  - content-addressed artifact store and provenance graph
  - engine registry and router
  |
  +-- native host pack (existing 36 tools, refined)
  +-- document worker pack (rootless container, expansion disk)
  +-- media worker pack (later)
  +-- data worker pack (later, only for Pi-resident data)
  +-- optional heavy worker on juju (layout/VLM/table extraction)
```

Worker packs should communicate over a Unix socket or stdin/stdout with a
versioned JSON protocol. They should not each become separately exposed MCP
servers with their own auth and policy. The Go server remains the single
security and audit boundary.

### Language strategy

No, this is not a plan to port every upstream project to Go.

- **Go:** the pi-muse control plane and native host tools — MCP transport,
  tsnet, authentication, policy, audit, schemas, jobs, artifacts, routing,
  filesystem/git/systemd/Docker operations, and small deterministic utilities.
  Go is a good fit because the existing server is already Go, it cross-compiles
  cleanly to ARM64, and it produces one small static binary for the SD card.
- **Python:** document/ML worker packs where the ecosystem is strongest —
  OCRmyPDF, RapidOCR/PaddleOCR, Docling, OpenCV, Pillow, pikepdf, pdfplumber,
  and model preprocessing/postprocessing. These run in pinned rootless
  containers on the expansion disk, not as a sprawling host installation.
- **C/C++:** mature native engines invoked as libraries or external processes —
  qpdf, PDFium, Tesseract, ONNX Runtime, NCNN, Poppler, and similar tools.
- **Rust or other languages:** only when a specific upstream engine is clearly
  best in class and can be isolated behind the worker protocol.
- **Port to Go selectively:** tool schemas, policy logic, job/artifact
  management, output bounding/redaction, and lightweight host operations.
  Reimplementing OCR, document layout, PDF rendering, or ML inference in Go
  would usually reduce quality and create a permanent maintenance fork.
- **Borrow design before code:** upstream MCP servers mainly contribute tool
  shapes, error contracts, safety rules, caching, and workflow ideas. Their
  engines may be reused directly when license and quality justify it; their
  server/auth layers generally should not be imported.

Bridge options considered:

- **In-process CPython via cgo** (`go-python/cpy3` and maintained forks):
  real bidirectional calls, but it couples pi-muse to a specific libpython,
  complicates ARM64 cross-compilation/deployment, requires careful GIL and
  reference-count handling, and lets a Python/native-extension crash take down
  the MCP server.
- **Embedded Python distribution** (`kluctl/go-embed-python` and forks):
  bundles python-build-standalone, extracts it, and runs Python as a child
  process without cgo. Useful for deployment, but the document worker still
  needs its native packages and system engines, so a pinned container is
  simpler on the Pi.
- **CPython transpiled through WebAssembly to Go** (`goccy/go-python`):
  interesting for sandboxed pure-Python snippets and typed Go/Python calls,
  but not a substitute for the native document stack; OpenCV, pikepdf/qpdf,
  ONNX Runtime, Tesseract, and similar extensions remain the hard part.
- **Chosen default: process boundary.** Go sends versioned JSON requests to a
  long-lived Python worker over a Unix socket or stdin/stdout; files move by
  artifact path/hash rather than base64. This gives crash isolation, resource
  limits, independent upgrades, and a clean security boundary. The IPC cost is
  negligible beside OCR, rendering, and model inference.

### Core upgrades before adding many tools

- Add output schemas and full annotations to tool definitions.
- Add deterministic tool ordering and capability/doctor reporting.
- Add durable job handles with status, progress, cancellation, expiry, and
  idempotency keys.
- Add an artifact store: content hash, media type, source, derivative lineage,
  engine/version/parameters, confidence, warnings, and retention policy.
- Expose artifacts and job manifests as MCP resources/resource links where the
  client supports them; keep tool results usable without resource support.
- Add structured error codes and bounded, cursor-based result pages.
- Add per-principal profiles beyond `disabled_tools`, especially before any
  second principal receives document tools.
- Add a license/SBOM/model ledger and a `capabilities` report generated from
  the actual installed worker packs.

## Flagship pack: documents and PDF

### Tool surface

Keep the surface verb-oriented and composable:

- `document_inspect` — type, pages, text/scanned classification, metadata,
  encryption, forms, attachments, fonts, hidden-text warnings, engine route.
- `document_render` — bounded page images/contact sheets for visual checking.
- `document_extract` — text, layout, tables, images, attachments, metadata;
  page/range/cursor based, with coordinates and provenance.
- `document_search` — keyword/regex and optional semantic search over one
  document or a corpus, returning excerpts with page/section provenance.
- `scan_detect` — document corners, orientation, curvature, quality, and
  confidence; optionally returns an overlay for review.
- `scan_enhance` — perspective/dewarp, illumination/shadow correction, color,
  grayscale, and black-and-white derivatives.
- `document_ocr` — OCR with language/script routing, confidence, searchable
  PDF/A output, and JSON/text/hOCR/ALTO sidecars.
- `document_transform` — merge, split, reorder, rotate, crop, resize,
  bookmarks, metadata, forms, attachments, and page labels.
- `document_optimize` — lossless-first optimization, linearization, and
  explicit lossy profiles with before/after quality checks.
- `document_validate` — structural checks, PDF/A validation, OCR coverage,
  text extraction checks, blank/clipped-page detection, and render comparison.
- `document_redact` — preview-first true redaction and sanitization with
  post-write leak verification.
- `document_pipeline` — named recipes such as `receipt_archive`,
  `book_scan`, `searchable_pdf`, `corpus_ingest`, and `publish_clean`.
- `job_status` / `job_cancel` — shared by all packs.

### Processing chain

1. Ingest, hash, classify, and preserve the original.
2. For born-digital PDFs, extract native text/geometry; do not rasterize
   unless a page actually needs OCR or visual repair.
3. For photos/scans, render or load at sufficient resolution and detect the
   document with an ensemble:
   - DocAligner FastViT-SA24;
   - MakeACopy DocQuadNet-256;
   - classical multi-strategy contour/edge candidates;
   - full-resolution gradient snapping and geometric scoring.
4. Perspective-warp. Apply UVDoc or page-dewarp only when curvature evidence
   supports it; compare against the perspective-only result.
5. Produce archival color, grayscale, and optional black-and-white variants.
   Use illumination flattening and shadow-removal candidates; keep any
   super-resolution output as a clearly labelled derivative.
6. OCR with RapidOCR/PaddleOCR PP-OCRv6 through OCRmyPDF as the default
   Japanese/Chinese/English route, Tesseract as a comparison/fallback, and
   optional heavy layout extraction on juju.
7. Assemble searchable PDF/A-2b where appropriate, with sidecars and a
   provenance manifest.
8. Validate structure, text layer, page geometry, OCR coverage, and visual
   output. Flag low-confidence pages for review.

### Engines and inspiration

| Area | Candidates | What to borrow |
| --- | --- | --- |
| MCP document UX | jztan/pdf-mcp | Inspect/search/read/render flow, page provenance, corpus cache, hidden-text warnings, visual verification |
| MCP PDF operations | twoer/pdf-toolbox-mcp | Error contract, dependency doctor, atomic outputs, password handling, no-overwrite defaults |
| Addressable documents | azzindani/MCP_Documents | Probe/find/extract instead of returning whole documents; small verb set |
| Structured conversion | Docling / docling-mcp | Structured document model, layout/table extraction, cache |
| OCR workflows | sandraschi/ocr-mcp | Backend comparison, quality assessment, workflow/corpus concepts; avoid tool sprawl |
| Forms/redaction/PII | nfsarch33/pdf-mcp-server, PaperPilot | Form handling, PII scan, true redaction, fail-closed remote-LLM policy; watch PyMuPDF AGPL |
| Scanner chain | open-doc-scanner | DocAligner rules, UVDoc, GC-Net shadow removal, final-look processing, blind evaluation |
| Mobile scanner | MakeACopy, OSS Document Scanner | DocQuadNet confidence, gradient snap, OCR review, inbox mode, filters, offline design |
| Classical scanner | docscanner, docscan | Multi-candidate scoring, aspect recovery, Sauvola, filter-chain design |
| Dewarping | UVDoc, page-dewarp | Neural grid unwarping and cubic-sheet fallback |
| OCR/PDF/A | OCRmyPDF, RapidOCR, Tesseract | Searchable PDF/A, language routing, deskew/clean, sidecars |
| PDF structure | qpdf, pikepdf, PDFium, pypdf, pdfplumber | Repair/transform, metadata/forms, rendering, extraction geometry |
| Validation | pikepdf PDF/A, veraPDF | Fast gate plus authoritative validation |

License notes to verify during implementation:

- Green by default: MIT, BSD, Apache-2.0 code and model weights with notices.
- Yellow: MPL/LGPL components and GPL command-line tools. Prefer external
  processes and record obligations; do not casually vendor.
- Red until reviewed: AGPL libraries such as PyMuPDF/Ghostscript in a combined
  distribution, restricted model weights, and repositories with no license.
- Model weights, training-data terms, fonts, and container layers need their
  own ledger entries; a repository license does not automatically clear them.

## Other packs worth Frankensteining later

- **Host/ops:** narrow typed read-only tools, risk tiers, approval gates,
  Landlock-style sandboxing, secret redaction, backup freshness, certificate
  and SMART checks, structured snapshots.
- **Filesystem/code:** range reads, batch edits with diffs, undo snapshots,
  expected-hash optimistic concurrency, AST-aware search/refactoring, test and
  build job objects with parsed failures.
- **Data:** SQLite/DuckDB/CSV/JSON query tools only where the data actually
  lives, with read-only defaults, query plans, row/byte caps, and schema
  resources.
- **Media:** image/video/audio inspect, transcode, thumbnails, OCR, metadata
  scrubbing, and perceptual hashes, all as artifact-producing jobs.
- **Corpus/RAG:** content-addressed document cache, hybrid search, embeddings,
  citations with page coordinates, and hidden-text/prompt-injection flags.

## Benchmark harness

Create a private golden corpus plus public fixtures:

- receipts on pale, dark, cluttered, and patterned backgrounds;
- curled receipts and book pages;
- forms, tables, manuals, born-digital PDFs, scanned PDFs, and mixed PDFs;
- Japanese, Chinese, English, and mixed-script pages;
- encrypted, damaged, annotated, and attachment-bearing PDFs;
- documents with hidden text, JavaScript, metadata, and redaction targets.

Measure:

- corner IoU, clipping rate, false crop rate;
- OCR character/word error and confidence calibration;
- table structure and reading-order quality;
- PDF/A and structural validation;
- output size, runtime, peak RAM, and failure rate on the Pi;
- visual quality by blind side-by-side review for enhancement candidates.

An engine becomes a default only after it passes correctness, license,
resource, and regression gates. The manifest records which engine produced
each artifact so results remain reproducible after upgrades.

## Phased build

### Phase 0 — research ledger and fixtures

- Inventory candidate projects, licenses, model weights, maintenance, ARM64
  support, and exact ideas/code to reuse.
- Build the benchmark corpus and scoring scripts.
- Decide the worker-pack protocol and artifact/job schemas.

### Phase 1 — MCP core

- Output schemas, annotations, structured errors, capabilities/doctor.
- Durable jobs, artifacts, provenance, profiles, and resource links.
- Independent design and security review before implementation.

### Phase 2 — document pack v1

- Rootless worker image on the expansion disk.
- Inspect/render/extract, scan detection/enhancement, OCR, searchable PDF/A,
  transform, optimize, validate.
- Benchmark against the receipt set and golden corpus.

### Phase 3 — document intelligence

- Corpus search, layout/tables, forms, attachments, redaction/sanitization,
  hidden-text detection, and optional juju heavy extraction.

### Phase 4 — additional packs

- Add host, code, data, and media packs only where Pi-resident data and real
  workflows justify them.
- Keep the tool list curated; merge verbs instead of exposing every upstream
  command as a separate MCP tool.

## Non-goals

- Installing every MCP server found on GitHub.
- Copying code without license/provenance review.
- Exposing hundreds of overlapping tools that confuse tool selection.
- Sending private documents to cloud OCR/LLM services by default.
- Claiming archival quality from a visually pleasing enhancement alone.
