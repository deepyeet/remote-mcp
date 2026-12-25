# pi-muse document/image/PDF processing — research brief

Status: research brief, 2026-12-24. Nothing here is implemented, deployed, or
committed. Companion deep dive: `docs/document-processing-deep-dive.md`
(algorithms/code pointers, seven-receipt feasibility, MCP endpoint inventory,
user stories; corrects this brief on tool count, pikepdf PDF/A/sanitize,
OCRmyPDF/veraPDF, and PaperPilot MCP where they disagree). This document supersedes and expands `docs/frankenstein-mcp-plan.md`
(uncommitted proposal) where the two disagree; the plan remains a useful
summary, this brief is the evidence base.

Purpose: give an Antigravity-bridge E6 session (Gemini Neon xhigh or Claude
Opus xhigh) everything needed to design the expansion of pi-muse into a
Frankenstein document/image/PDF MCP platform and slice it into implementation
units, without redoing the research.

How the E6 should use this document:

- Treat §2 (recommended defaults) and §15 (phased backlog) as the starting
  design, not as orders. Owner decisions in §16 have safe defaults; do not
  block on them.
- E6 designs and assigns; Spark/Wonder subagents implement by default,
  Sonnet-class for harder units, E6 only for decisions and intertwined work.
  Every unit gets a one-line implementer rationale.
- Standing loop: design review before implementation, implement, independent
  review (not the implementer), test+review iterates to reviewer sign-off with
  no blocking findings. Spark reviews are findings; E6 adjudicates; owner
  tie-breaks product decisions only.
- Stack commits by default, grouped by architecture, not by ticket. Persistent
  state/instructions in files; fresh agents per unit (context rots ~50k).
- License flags are architecture, not paperwork: green/yellow/red tiers in §8
  gate what may be linked, invoked, or only borrowed as design.
- Quality claims require benchmark evidence (§14). No engine becomes a default
  because a README says it is state of the art.

Evidence key: **V** = verified 2026-12-24 from official repo/docs/license/
release metadata (Exa, GitHub API, PyPI). **A** = assumed/inferred for the Pi;
no Pi benchmark has been run yet. Star counts/push dates are GitHub API values
at research time and are maturity signals only.

## 1. Executive summary

pi-muse today is a strong, small, native Go host-control MCP server (36 tools,
no document tools) running as the Pi `muse` user behind tsnet + bearer + WhoIs
allowlist. The expansion should **not** port the PDF/ML ecosystem to Go and
should **not** embed CPython in the server. The recommended shape:

```text
MCP client (Muse connector helper)
  | Streamable HTTP over tsnet, bearer + WhoIs allowlist (existing)
  v
pi-muse Go control plane (existing binary, extended)
  - tool registry: input+output schemas, full annotations, deterministic order
  - auth, per-principal profiles, audit, policy, path roots
  - durable jobs, progress, cancellation, idempotency
  - content-addressed artifact store + provenance graph
  - engine registry/router, capabilities/doctor
  |
  +-- native host pack (existing 36 tools, refined)
  +-- document worker pack (Python, rootless container, expansion disk)
  |     OpenCV/Pillow/pyvips, ONNX models, pikepdf/qpdf, pypdfium2,
  |     OCRmyPDF+RapidOCR/Tesseract, pdfcpu/ExifTool invoked
  +-- optional heavy worker on juju (Docling/MinerU/VLM layout, GPU)
```

Core decisions, each justified in later sections:

1. **Go control plane, Python/native organs, process boundary.** Go keeps
   transport, auth, policy, jobs, artifacts. Python conducts OpenCV, ONNX
   Runtime, pikepdf, OCRmyPDF; C/C++ engines (qpdf, PDFium, Tesseract) do the
   heavy lifting. Worker protocol: length-prefixed JSON over a Unix socket;
   files move by artifact path/hash, never base64. (§11)
2. **Originals immutable; every output is a derivative artifact** with source
   hash, engine+version, parameters, confidence, warnings. No silent
   overwrite, rasterization, metadata stripping, or generative enhancement of
   an archival master. (§10)
3. **Ensemble with abstention** for corners, OCR, layout, redaction:
   disagreement or low confidence produces a review item with an overlay,
   not a confident destructive result. (§5, §14)
4. **Curated tool surface:** ~16 new discrete tools in introspect / locate /
   read / process / corpus tiers, profile-filtered by registration, not
   hundreds of upstream commands and not one portmanteau action dispatcher.
   (§9)
5. **License-tiered Frankenstein:** MIT/BSD/Apache embedded freely;
   MPL/LGPL/GPL as external processes with rationale; AGPL (PyMuPDF,
   Ghostscript-as-library), restricted weights (Marker/Surya OpenRAIL,
   DocTr++ non-commercial, rembg BRIA default), and unlicensed code
   (MCP_Documents, docuwarp) are design inspiration only unless the owner
   explicitly accepts the obligation. Ghostscript as an unmodified OCRmyPDF
   subprocess is the one deliberate AGPL exception to decide. (§8)
6. **Pi-feasible defaults:** DocAligner LC100/T8 or DocQuadNet-256 corners,
   UVDoc dewarp, RapidOCR PP-OCRv6-small via OCRmyPDF (Japanese/Chinese/
   English in one bundled model, ~1.2 GB RAM/worker, so one OCR job at a
   time), pikepdf+qpdf structure, pypdfium2 render/text, pdfcpu invoked.
   Docling/MinerU-basic are selective escalations; VLM OCR is off-Pi. (§5–§7)
7. **Benchmark before defaults:** golden corpus (receipts first — the
   2026-12-24 proof of concept got corners right on 5/7 and failed on a pale
   table and a curled receipt), corner IoU/clipping, OCR CER, table quality,
   PDF/A validation, runtime/peak RAM on the Pi. (§14)

## 2. Recommended defaults (decision table)

| Decision | Default | Alternative / escalation | § |
|---|---|---|---|
| Control plane | Existing Go pi-muse, extended | — | 3, 11 |
| Worker language | Python 3.13 in pinned rootless container | Rust/native only if an engine clearly wins | 11 |
| Go↔Python bridge | UDS length-prefixed JSON, path/hash file passing | gRPC/Connect only if typed streaming earns toolchain | 11 |
| Corner detection | DocAligner LC100 or T8 ONNX + DocQuadNet-256 candidate + classical fallback, gradient snap, confidence gate | SA24 (83 MB) only if benchmark shows material gain | 5.1 |
| Dewarp | Perspective first; UVDoc ONNX grid + OpenCV remap when curvature evidence | page-dewarp classical fallback | 5.1 |
| Shadow/illumination | Classical illumination division (proven in PoC) + GC-Net-only candidate | Full GCDRNet rejected on Pi | 5.1 |
| Enhancement variants | Archival color, grayscale, optional Sauvola B&W | Intel text-SR tiled as labelled derivative only | 5.1 |
| Image core | OpenCV + Pillow + pyvips/libvips streaming | ImageMagick invoke for odd formats | 5.2 |
| Metadata | ExifTool invoked, stay-open batch | Pillow/piexif narrow in-process | 5.2 |
| HEIC | Decode-only via libheif/libde265 or pillow-heif without x265 | Reject bundling GPL wheel | 5.2 |
| Stitching | Custom constrained stitcher (rectify → ECC/feature align → seam → libvips composite); OpenCV SCANS baseline | Hugin/enblend invoke-only for hard panoramas | 5.3 |
| OCR to searchable PDF | OCRmyPDF + RapidOCR PP-OCRv6-small, 1 worker, models pre-pinned offline | Tesseract fallback/second opinion | 6 |
| Layout/tables | pdfplumber (born-digital) + RapidOCR boxes; Docling or MinerU-basic invoked selectively | Marker-fast trial only if OpenRAIL accepted; VLM off-Pi/juju | 6 |
| PDF structure | pikepdf (MPL) + qpdf (Apache) | pdfcpu invoked as second engine; pypdf secondary | 7.1 |
| PDF render/text | pypdfium2 (PDFium) | Poppler utils invoked for bbox/tsv/pdfsig only | 7.1 |
| PDF/A | OCRmyPDF internal pikepdf check; veraPDF invoked as authoritative gate | Ghostscript pdfwrite only as explicit fallback | 7.1 |
| Forms | pikepdf.form fill + custom CJK appearance or overlay-flatten; XFA detect-and-report | pdfcpu form fill/multifill invoked; PyPDFForm for creation | 7.2 |
| Signatures | pyHanko (PAdES) sign/validate; pdfcpu/pdfsig second opinion | endesive secondary | 7.2 |
| Redaction | Rasterize-and-rebuild (render → redact pixels → re-OCR) + verification report | Structural redaction only with a dedicated engine decision; black-box overlay never called redaction | 7.3 |
| Sanitization | pikepdf.sanitize helpers + metadata scrub, targeted not wholesale | Force-OCR rebuild for inert output | 7.3 |
| Tool surface | ~16 discrete tools, output schemas, full annotations, deterministic order | MCP Tasks extension behind capability check; job tools as fallback | 9 |
| Deployment | Rootless Docker on expansion disk, digest-pinned, network none, ro models, resource caps verified by load test | Host venv only for prototyping | 12 |
| Heavy routing | Pi orchestrates; juju/GPU for Docling/VLM when Pi cost is unreasonable | Never pretend Pi RAM is enough | 12 |

## 3. Current pi-muse baseline and constraints

Verified from source at commit `ada4f2b` (branch `pi-muse-mcp`, clean except
untracked `docs/`), README, connector doc, checked 2026-12-24.

### 3.1 What exists

- Native Go MCP server, fork of soren-labs/rmc tool layer (MIT) with Hub,
  invitations, OAuth, Cloudflare Access, multi-device routing, transfer_file,
  and signed auto-updater deleted. Runs as Pi user `muse`, no sudo, own tsnet
  tailnet node, ListenTLS :443, no LAN/loopback listener in production.
- Auth: hashed bearer token (SHA-256 in 0600 config, constant-time compare)
  **and** tsnet WhoIs caller allowlist (`node:`/`user:`/`tag:`), fail closed.
  Missing/permissive config fails startup; unknown config fields rejected.
- Audit: redacted JSONL (0600), allowlist-shaped argument summaries; env/
  content/patch/stdin values never logged. Audit failures never block tools.
- Per-instance `disabled_tools`: removed tools are neither advertised nor
  callable; unknown names fail startup. This is the existing mechanism for a
  second tenant (muse2/Glory instance) and must scope document tools
  explicitly — they must not be inherited by default.
- Slim `_ack`: per-call opt-in returns ok/bytes/scalar fields/nested key
  names instead of full payload. Connector helper also batches calls over one
  session and allowlists exactly the 36 tools client-side; **adding tools
  requires updating the connector allowlist and doc in the same change.**
- 36 tools: `device_info`, `exec_command` (PTY/non-PTY sessions),
  `write_stdin`, `list_processes`, `terminate_process`, `read`, `write_file`,
  `apply_patch`, `move_path`, `search`, `view_image`, `host_overview`,
  `unit_status`, `unit_logs`, `docker_ps`, `docker_logs`, `docker_stats`,
  `edit_block`, `read_multiple_files`, `tail_file`, `git_status`, `git_diff`,
  `gpu_status`, `http_probe` (loopback only), `unit_control`,
  `docker_inspect` (env key names only), `docker_control`, `git_log`,
  `git_show`, `git_blame`, `file_info`, `directory_tree`, `copy_path`,
  `create_directory`, `journal_search`, `wait_for`.
- Tool definitions (`internal/protocol/types.go`): name, description, input
  schema, read-only bool. MCP mapping (`internal/mcpserver/server.go`) sets
  only `ReadOnlyHint`. **No output schemas, no destructive/idempotent/
  open-world annotations, no resources/prompts, no durable jobs, no artifact
  graph, no progress/cancellation plumbing to workers.**
- Unit hardening: `ProtectSystem=strict`, `ReadWritePaths=%h
  -/mnt/expansion/muse`, `UMask=0077`, NoNewPrivileges. Rootless Docker must
  already run as its own user service; exec children can reach its socket but
  cannot launch the daemon. Worker design must respect this.
- Build: Go 1.25.5 user-space, module graph auto-upgrades to go1.27.4
  (tailscale.com v1.106.7); `CGO_ENABLED=0` ARM64 cross-compile; GOTMPDIR on
  disk (VM /tmp is 512 MiB tmpfs). Keeping CGO off is a real deployment asset
  — another reason to reject cgo CPython (§11).

### 3.2 Pi constraints (checked 2026-12-24)

- aarch64, 3.7 GiB RAM total (~3.0 GiB available at probe), SD root 29 GB /
  ~2.4 GB free (92% full), `/mnt/expansion/muse` 24 TB / ~19 TB free.
- Python 3.13.5 present. Missing for `muse`: qpdf, Ghostscript, OCRmyPDF,
  Tesseract, Poppler, MuPDF, ImageMagick, img2pdf, unpaper, ScanTailor,
  LibreOffice, ExifTool, jbig2; Python modules OpenCV, Pillow, NumPy, SciPy,
  ONNX Runtime, RapidOCR, PyMuPDF, pypdf, pdfplumber, OCRmyPDF, img2pdf.
- Consequence: do not install piecemeal onto the SD card. One pinned rootless
  container image + models + cache + jobs on the expansion disk; Go binary
  and config stay small. One heavy OCR job at a time (RapidOCR ~1.2 GB/worker
  V, §6).
- Data locality: Pi tools for Pi-resident data. Heavy layout/VLM may route to
  juju/GPU; VM-resident data stays in VM tooling. Tool results state where
  work ran.

### 3.3 Receipt proof of concept (what it proved, what it did not)

2026-12-24, Muse VM, Python Pillow/NumPy/SciPy (no OpenCV), seven Fukuoka
receipt photos. Pipeline: EXIF orientation → white-paper mask (max channel
>178, saturation <0.22) → morphology/component selection → convex-hull
corners → Pillow QUAD perspective warp → grayscale → illumination flattening
(downscale ~24×, max-filter, Gaussian background estimate, divide to paper
252) → levels/gamma/unsharp → quality-90 JPEG pages at 300 dpi in a 7-page
PDF (~1.27 MB). Automatic corners 5/7; manual quads needed for a café card
slip (pale table merged with receipt) and a curled Lawson receipt (hull cut
the left edge). No OCR, text layer, PDF/A, dewarp, color preservation, or
quality scoring.

Lessons that shape this brief: illumination flattening works well once
corners are right; classical threshold corner detection is too brittle for
unattended automation; color (red stamps) must survive in an archival
variant; confidence/review overlays are not optional. Artifacts:
`~/workspace/your_files/receipt-scan-test/` (PDF, contact sheet,
`process_receipts.py`, report JSON). Receipts show partial card numbers —
never upload to third-party services without owner approval; local-first is
also a privacy requirement, not just a preference.

## 4. Capability map

| Area | Capabilities in scope | Primary engines (§) |
|---|---|---|
| Photo scan | EXIF orient, corner detect, perspective, dewarp, deskew, shadow/illumination, white balance, denoise, sharpen, color/gray/B&W, Sauvola, finger/background cleanup, SR caution, multi-page assembly, profiles (receipt/book/form/manual), review overlays | DocAligner/DocQuadNet, UVDoc, OpenCV, GC-Net candidate (5.1) |
| Image | Inspect, resize/crop/rotate/flip, convert JPEG/PNG/WebP/AVIF/HEIC/TIFF/GIF, ICC color, EXIF/IPTC/XMP read/write/scrub, thumbnails/contact sheets, phash/dedup, blur/redact regions, background removal, inpaint, enhance, RAW (optional), batch | OpenCV, Pillow, pyvips, ExifTool (5.2) |
| Stitching | Panorama, document tile, long receipt/page, feature/ECC alignment, seam/blend, scanned-page assembly, montage/contact sheet, multi-image PDF | Custom constrained + OpenCV SCANS + libvips composite (5.3) |
| PDF core | Inspect, render, extract text/geometry/images/attachments/metadata, search, merge/split/reorder/rotate/crop/resize, bookmarks/page labels, annotations, attachments, repair, compress/optimize/linearize, encrypt/permissions, signatures, compare/diff, watermark/Bates/page numbers, imposition n-up/booklet, convert to/from images/HTML/Markdown/Office where feasible | pikepdf/qpdf, pypdfium2, pdfcpu, pypdf/pdfplumber (7.1) |
| OCR/intelligence | OCR + language/script routing (ja/zh/en first), searchable PDF/PDF/A, layout/reading order, tables, key-value/receipt extraction, classification, corpus search/RAG, hidden-text/prompt-injection flags, PII detection, confidence, sidecars JSON/text/hOCR/ALTO/PAGE | OCRmyPDF+RapidOCR, Tesseract, Docling/MinerU escalation (6) |
| Forms | AcroForm inspect/fill/flatten, checkbox/radio/choice, appearance generation, validation, signatures, overlay on flat/scanned forms, template/coordinate mapping, JSON/CSV sources, batch fill, post-fill render verification; XFA detect/report only | pikepdf.form, pdfcpu, pyHanko (7.2) |
| Redaction/sanitize | True redaction, metadata/attachment/JS/active-content removal, hidden text/layers, verification evidence | Rasterize-rebuild + pikepdf.sanitize (7.3) |
| MCP platform | Probe/find/extract, structured errors, doctor, jobs/progress/cancel, artifacts/resources, schemas/annotations, bounded/cursor results, cache, injection flags, per-principal profiles | Go control plane (9–10) |

Out of scope for v1: video/audio, generative image editing as archival
output, cloud OCR/LLM defaults, XFA filling, handwriting recognition as a
promised capability, Office conversion beyond what Docling/LibreOffice-class
tools provide as an invoked escalation (LibreOffice is large; decide in §16).

## 5. Candidate research: scan, image, stitching

Verdict key: **reuse** = library dependency; **invoke** = subprocess boundary;
**borrow** = design/algorithm/model only; **reject** = do not adopt.

### 5.1 Photo scan processing

| Candidate | Role / link | Lang | License code / weights | Maturity | ARM64 / resources | Verdict | Risks |
|---|---|---|---|---|---|---|---|
| MakeACopy / DocQuadNet-256 | Corner+mask model; full Android scanner. [repo](https://github.com/egdels/makeacopy) | Kotlin/C++ NCNN, Python training | Apache-2.0 code **and weights** V (NOTICE grants trained weights; datasets not redistributed) | 669★, pushed 2026-12-21 V; active, well documented | 13.3 MB FP32 ONNX / 6.7 MB FP16 V; 256×256 letterbox on black, RGB 0..1 NCHW; Pi trivial A | **Borrow model + pre/post-processing; reject app** | Exact letterbox contract matters; shipped NCNN param/bin, ONNX is intermediate — decide ncnn vs regenerated ONNX; confidence = heatmap peak + mask agreement, test-time rotations, gradient snap are the design to copy |
| DocAligner | 4-corner ONNX, multiple backbones. [repo](https://github.com/DocsaidLab/DocAligner) | Python | Apache-2.0 code and official weights, commercial OK V; dataset terms separate | 139★, pip `docaligner-docsaid` 1.1.1 Jan 2026 V | LC100 4.77 MB/1.6 GFLOP/JI 0.9892; FastViT-T8 13.17 MB/0.9906; SA24 83.08 MB/8.5 GFLOP/0.9937; PReg-LC050 4.91 MB/0.9596 V (SmartDoc 2015, upstream eval) | **Reuse ONNX weights (LC100/T8); borrow postprocessing; avoid pip package** | Pip package downloads weights from Google Drive + font on first run; capybara dependency has pulled onnxruntime-gpu on Linux V — vendor pinned weights with SHA-256 instead; SA24 poor Pi trade |
| OSS Document Scanner | Mobile scanner, OpenCV edges, Tesseract, searchable PDF, sync. [repo](https://github.com/ossappscollective/OSS-DocumentScanner) | TS/Svelte + native | MIT V | 2,792★ since 2020, pushed 2026-12-22 V | Mobile only, no headless Linux A | **Borrow** heuristics/UX; reject invoke | Classical detection weaker on clutter/shadow A |
| OpenScan (two projects) | Flutter scanner; and Kotlin wrapper over Google ML Kit | Dart / Kotlin | BSD-3 V; Apache-2.0 code but ML Kit proprietary V | 1,907★ V; wrapper new Oct 2026 | Android only | **Reject both** | ML Kit wrapper has zero portable algorithm; name collision is a citation hazard. Note: Google Drive's scanner is ML Kit Document Scanner (Play services, not open source, not a server batch API) |
| open-doc-scanner | CPU chain: DocAligner → UVDoc → Intel text-SR → GC-Net → final look. [repo](https://github.com/shahzodjonweb/open-doc-scanner) | Python | MIT code V; models per-project | 1★, created Oct 2026 V; blind-eval'd on 10 photos, unusually well documented | CPU-only; ~38 MB models + DocAligner downloads V; Pi feasible with small variant A | **Borrow pipeline design + tuned constants; do not depend** | Single author; false positives on no-document photos; faint pencil/carbon can fade V |
| UVDoc | Neural grid dewarp. [repo](https://github.com/tanguymagne/UVDoc) | Python/PyTorch, C++ | MIT code and released weights V; training-image terms unclear | 280★, SIGGRAPH Asia 2023 paper code, low activity V | 712×488 in, 2×45×31 grid out, full-res OpenCV remap; ONNX ~31 MB V; Pi feasible A | **Reuse/Borrow ONNX export + grid-remap** | Needs page+margin context; fixed grid limits sharp folds A; upstream checkpoint is pickle — pin ONNX hash, never load pickle from network |
| docuwarp | UVDoc ONNX wrapper | Python | **Unlicensed** V (weights UVDoc MIT) | 10★, 6 commits V | CPU/GPU ONNX | **Reject code; borrow API shape** | All rights reserved by default; trivial to reimplement |
| page-dewarp | Classical cubic-sheet dewarp. [lmmx fork](https://github.com/lmmx/page-dewarp), [mzucker original](https://github.com/mzucker/page_dewarp) | Python (original Py2) | MIT V | Original 1,535★ 2016 PoC; lmmx 259★ pushed 2026-12-21 V | scipy Powell on downscaled image, CPU-light A | **Borrow** fallback/reference | Needs text spans; fails sparse/graphics pages A |
| DocTr / DocTr++ | Transformer rectification + illumination | Python/PyTorch | **Restricted: non-commercial + share-alike** V | 547★ paper code V | GPU-oriented, no ONNX/ARM story A | **Reject**; quality ceiling citation only | License contaminates shipped product |
| docscanner (porcupin26) / classical | Multi-strategy candidates, scoring, aspect recovery, Sauvola, searchable PDF | Rust | MIT V | 1★, pushed 2026-11-07 V | Trivial CPU A | **Borrow** candidate ensemble/scoring design | Immature; classical brittleness |
| docscan (salehjg) | Crop/light/contrast/gray/B&W chain, UVDoc | C++ | **GPL-3.0** code V, UVDoc weights MIT | 0★ V | CPU A | **Borrow taxonomy only** | GPL; note name collision with danielgatis/docscan (MIT, rembg-based, 108★, reject: segmentation framing ≠ corner accuracy, heavy deps) |
| ScanTailor Advanced | Flat-scan post-processing: split/deskew/content/Sauvola-Wolf/illumination | C++/Qt | **GPL-3.0** V | 368★, v1.2.1 May 2026, aarch64 package exists V | GUI-first, batch CLI limited A | **Invoke at most; borrow algorithm choices** | Designed for flatbed, not photos |
| unpaper | Book-scan cleanup CLI: dark edges, deskew, despeckle | C | **GPL-2.0** project V (some files MIT/Apache SPDX) | 1,219★, long-lived V | Tiny binary A | **Invoke** if needed | Photocopy assumptions; can eat faint content A |
| GC-Net (GCDRNet) | Shadow/illumination map → divide out | Python/PyTorch | Code MIT V; **weights not named in LICENSE** — author MIT clarification by issue, weights on OneDrive V | 80★ paper code V | GC-Net alone on downscaled page Pi-feasible A; full GCDRNet heavy (~0.6 GiB/MP GPU claim V) | **Borrow GC-Net-only design; pin weights + provenance; reject DR-Net on Pi** | Weights-license ambiguity is the stack's main legal risk; third-party ONNX Apache claim does not grant GCDRNet weights |
| Intel text-image-super-resolution-0001 | Tiny text ×3 SR | OpenVINO/ONNX | Apache-2.0 V | Intel OMZ, stable V | 0.003 MParams, 1.379 GFLOP at 360×640 V; ONNX ~11 KB V | **Reuse tiled, stroke-masked, labelled derivative** | Grayscale text model; speckles flat areas unmasked V; never archival master |

Runtime: ONNX Runtime (MIT, linux aarch64 wheels V) is the default inference
path; ncnn (BSD-3, NEON, Pi builds) only if MakeACopy NCNN artifacts are
adopted as-is. PyTorch on Pi: reject (size/startup/RAM) except inside a
Docling escalation container where it is already paid for.

Scan pipeline design (from PoC + candidates): EXIF orient → corner ensemble
(DocAligner + DocQuadNet + classical contours) with geometric scoring and
full-res gradient snapping → confidence gate (disagreement/low score =
review overlay, no silent crop) → perspective warp → optional UVDoc dewarp
compared against perspective-only (line straightness / OCR score) →
illumination flattening (classical division proven; GC-Net candidate) →
white balance → variants: archival color / grayscale / Sauvola B&W →
deskew check → assemble PDF (img2pdf-style lossless JPEG embedding where
possible; img2pdf is LGPL — invoke or reimplement the trivial embedding) →
OCR (§6) → validate (§14). Profiles: `receipt` (tall aspect, keep color
stamps, aggressive illumination), `book` (dewarp, gutter shadow), `form`
(geometry fidelity over beauty), `manual` (mixed graphics, no B&W default),
`photo_scan` (general). Finger/background cleanup: mask-based whitening
outside quad only; do not inpaint inside the page by default.

### 5.2 General image processing

| Candidate | Role / link | Lang | License | Maturity | ARM64 / resources | Verdict | Risks |
|---|---|---|---|---|---|---|---|
| OpenCV | Warp/remap, contours, threshold, ECC, features, stitching. [repo](https://github.com/opencv/opencv) | C++/Python | Apache-2.0 V; opencv-python packaging MIT, wheels bundle FFmpeg LGPL-2.1 V | 92k★, docs 4.14 V | opencv-python-headless 5.1.0.95 has manylinux aarch64 wheels V; ~150 MB installed V | **Reuse — core** | Headless build only; SIFT availability build-dependent A; untrusted-image parser surface — container isolation |
| Pillow | Decode/encode, EXIF transpose, thumbnails. [repo](https://github.com/python-pillow/Pillow) | Python/C | MIT-CMU (HPND) V | 13.0.0 V, very active | manylinux aarch64 wheels V | **Reuse — core** | Whole-image RAM (12 MP RGB ≈36 MB/buffer); set decompression-bomb limits |
| libvips / pyvips | Streaming resize/crop/composite/join/mosaic, HEIC/AVIF/PDF loaders. [libvips](https://github.com/libvips/libvips) | C / Python cffi | libvips **LGPL-2.1+** V; pyvips MIT V | libvips 8.19, pyvips 3.2.0 V | Demand-driven, low memory — best Pi citizen for large canvases A; distro libvips preferred; pyvips[binary] lacks PDF loader V | **Reuse — core for large/streaming** | LGPL dynamic-link OK, static/bundling care; disable ImageMagick loader for untrusted input (upstream warns V) |
| ImageMagick | CLI convert/montage/append | C | ImageMagick License ≈Apache-2.0 V; delegates own licenses | Very mature V | Whole-image RAM A | **Invoke** odd formats/one-offs; reject as core | Delegate audit per build; policy.xml surprises; CVE surface |
| scikit-image | Sauvola, morphology, phase correlation | Python | BSD-3 V | 0.26.0, aarch64 wheels V | scipy dependency heavy A | **Reuse selectively** or reimplement Sauvola/phase-corr in OpenCV/numpy | Import weight on Pi A |
| ExifTool | EXIF/XMP/IPTC read/write, maker notes | Perl | Artistic-1.0-Perl OR GPL-1.0+ dual V | 13.68, active V | Platform-independent; `-stay_open` batch A | **Invoke** stay-open subprocess | Startup cost if not stay-open; write to copy, never in place |
| piexif | Pure-Python EXIF | Python | MIT V | **Stale 1.1.3, 2019** V | Anywhere | Borrow narrowly; prefer Pillow+ExifTool | Unmaintained, JPEG-centric |
| pillow-heif / libheif | HEIC decode. [repo](https://github.com/bigcat88/pillow_heif) | Python/C | Source BSD-3; **binary wheels GPL-2.0 whole** (x265) V; libheif LGPL-3, libde265 LGPL-3 V | Active; aarch64 wheels V | Decode-only via libheif+libde265 avoids x265 A | **Reuse decode-only; do not bundle GPL wheel** | HEVC patent/redistribution risk is the encoder; don't ship it |
| rembg | Background removal | Python/ONNX | MIT code; **weights per-model**: u2net Apache-2.0 176 MB, u2netp 4.6 MB, **default bria-rmbg paid-commercial**, ben3/DINOv3 restricted; some ONNX ports AGPL V | 26k★ active V | u2net ~1.5 GB peak RSS x86 V — too much on Pi A | **Reject for documents**; pin u2netp explicitly if ever used | Default-model license trap on upgrade; saliency ≠ page quad |
| Real-ESRGAN / SR | General ×4 SR | Python/PyTorch, ncnn port | BSD-3 code+weights V; community weights often CC-BY-NC V | Maintenance mode V | x4plus 67–70 MB, Pi CPU impractical (>10 min/photo ncnn V); general-x4v3 ~5 MB, minutes/page tiled A | **Reject for fidelity**; optional cosmetic derivative | Hallucinates texture — bad for archival/OCR truth |
| rawpy / LibRaw | RAW decode | Python/C++ | rawpy MIT V; LibRaw LGPL-2.1 OR CDDL-1.0 V | rawpy 0.28.0 V | aarch64 verify on target A; demosaic RAM-heavy A | Only if RAW ingest in scope | LibRaw not hardened vs crafted files (upstream warns V) |

Image tool design: one `image_process` verb with an operation list
(resize/crop/rotate/flip/convert/thumbnail/contact-sheet/phash/blur-region/
metadata-scrub) executed by libvips streaming where possible, OpenCV/Pillow
otherwise; ICC profile preserved or explicitly converted, never silently
dropped; metadata scrub is a named operation with a report, not a side
effect. Perceptual hash (pHash/dHash via OpenCV/img_hash or small own
implementation) for dedup; exact dedup by SHA-256 artifact identity first.
Inpainting/background removal are cosmetic derivatives, labelled as such.

### 5.3 Stitching

| Candidate | Role | License | Maturity | Pi fit | Verdict | Risks |
|---|---|---|---|---|---|---|
| OpenCV Stitcher | PANORAMA (homography) + **SCANS (affine)** modes, detail:: blocks | Apache-2.0 V | Mature, docs 4.14 V | CPU OK few tiles A; RAM scales with canvas | **Reuse SCANS baseline; borrow detail blocks** | Homography warps text; opaque failure codes; exposure banding on white paper; repeated receipt lines → false matches A |
| Custom constrained stitcher | Ordered tiles: rectify each → SIFT/ORB/template/ECC restricted to translation+small rotation+scale → seam choice → feather/DP seam → libvips composite | Own code | — | Streaming composite, RAM ≈ canvas + 1 tile A | **Build (recommended)** | Blank/repetitive overlap unmatchable in principle; require 15–30% overlap guidance |
| Hugin/libpano13/enblend | Panorama toolchain cpfind/autooptimiser/nona/enblend | **GPL-2.0+** V | Active, Debian arm64 A | CLI headless A | **Invoke-only fallback** hard panoramas | Panorama camera model fights flat geometry A; .pto complexity |
| libvips mosaic/merge/join/arrayjoin | Approx-overlap mosaic, smooth merge, exact grid join, globalbalance | LGPL-2.1+ V | Mature V | Streaming low RAM V | **Reuse compositing + exact joins** | No geometric correction (upstream V) — align first |
| ImageMagick montage/append | Naive grid/stack | ≈Apache-2.0 V | Mature | Whole-image RAM A | Invoke contact sheets; reject real stitching | Memory blowup on tall canvas A |
| flatstitch | Rigid-transform flat-scan stitcher, RANSAC, streaming canvas | MIT V | New, 2★, Rust (API 2026-12-24) — verify before relying | Streaming claim V | **Borrow design; do not depend yet** | Immature; small-rotation assumption |
| gridstitcher / stitch-scanned-images | Grid tile registration; Hugin driver script | MIT V; MIT script driving GPL tools, archived 2013 V | Experimental/archived | — | Borrow ideas only | Domain-specific / dead |

Long-receipt special case: if only text matters, OCR-merge with ~20% overlap
and exact-line seam dedup beats bitmap stitching; archival image still needs
the bitmap path. Multi-image PDF assembly and contact sheets are trivial
derivatives of the artifact system, not stitching.

## 6. Candidate research: OCR and document intelligence

| Candidate | Role / link | Lang | License code / weights | Maturity | ARM64 / Pi resources | Verdict | Risks |
|---|---|---|---|---|---|---|---|
| OCRmyPDF | Searchable text layer, deskew/rotate, PDF/A, sidecars. [repo](https://github.com/ocrmypdf/OCRmyPDF) | Python ≥3.11 | **MPL-2.0** V; HEIC extra bundles GPL x265 opt-in | 35.6k★, v17.15.1 V; Docker x64+ARM | Light itself; cost is engine's; ~15 bytes/pixel/job rule V | **Invoke — primary OCR-to-PDF** | Ghostscript in chain (AGPL subprocess decision, §8); RapidOCR engine new in 17.14, pin and test |
| OCRmyPDF RapidOCR engine | PP-OCRv6-small ONNX CPU; en+chi_sim+chi_tra+**ja**+~45 Latin in one model V | Python | MPL glue; models Apache-2.0 | Added 17.14.0; model-dir/pre-download 17.15 V | +~340 MB install V; **~1.2 GB RAM/worker** default 2000px, ~2 GB at 4000; ~4× Tesseract CPU V → 1 worker on 3.7 GiB Pi | **Invoke — best ja/zh/en quality-per-watt** | One rec model at a time; downscales >2000px (small print); first-use downloads from ModelScope/HF — pre-pin offline; fpdf2 renderer only |
| RapidOCR standalone | Image→boxes+text+confidence, ONNX/OpenVINO/MNN | Python | **Apache-2.0 code and weights** explicit for all models in default_models.yaml V; dicts/fonts own terms | 8.9k★, v3.10.1 V | ONNX aarch64 wheels V; wheel ~27 MB with small models V | **Reuse** image/region OCR | ModelScope hosting — vendor pinned + SHA-256; vertical Japanese unverified |
| PaddleOCR direct | Upstream toolkit, PP-Structure | Python/C++ | Apache-2.0 V | 94.9k★ very active V | **aarch64 PaddlePaddle wheels SIGSEGV**; ONNX workaround untested on Pi V; ~2 GB RAM x86 bench V | **Reject direct; via RapidOCR** | Broken native ARM64; huge dep |
| Tesseract | LSTM OCR CLI, 100+ langs incl jpn/jpn_vert/chi_sim/chi_tra | C++ | Apache-2.0 code+traineddata V | 78k★, 5.5.6 with ARM64 NEON/SDOT speedups V | Tiny, apt arm64; fastest/lowest RAM | **Invoke fallback/second opinion** | Weaker CJK/tables/numbers; no language auto-detect; poor reading order raw |
| EasyOCR | CRAFT+CRNN, 80+ langs | Python/PyTorch | Apache-2.0 code; weights unverified | **Stale 1.7.2, 2024-09** V | Torch GB-scale, GPU-oriented A | **Reject** | Unmaintained; dominated by RapidOCR |
| Docling | Layout (RT-DETR Heron), TableFormer, reading order, Markdown/JSON/DocTags. [repo](https://github.com/docling-project/docling) | Python ≥3.10 | **MIT code** V; layout/TableFormer CDLA-Permissive-2.0 + Apache-2.0; optional VLM presets own terms (Surya OpenRAIL, Nemotron NVIDIA — avoid) | 72k★, v2.159.2 V, IBM/LF AI | Torch-based; peak RAM ~2.4–2.6 GB published (2024, OCR off) A; CPU ≪1 page/s on Pi A | **Invoke selectively** (batch layout/tables) or juju | Dependency weight; pin OCR engine explicitly (auto-select surprises); HF model downloads — pin offline |
| docling-mcp | Official MCP wrapper, remote/local/hybrid | Python | MIT V | 824★, v3.5.1 V | Local = Docling footprint | **Borrow tool design**; invoke only if Docling wholesale | Duplicates pi-muse MCP layer |
| MinerU | PDF→Markdown/JSON, layout/formula/table, tiers flash/basic/standard/advanced | Python | **Custom Apache-2.0-based license** since 3.1.0 (no longer AGPL); attribution for online services; commercial above 100M MAU/$20M rev V | 85.6k★ very active V | aarch64 supported; basic ~0.8 GB models, **2 GB min RAM**; standard ~2 GB models, **8 GB min** V; Pi 4-core auto basic/flash | **Invoke basic as escalation**; reject standard on Pi | Custom license — read it; per-model terms assumed; VLM tier unrealistic on Pi |
| Marker | PDF→Markdown/JSON, fast CPU ONNX mode | Python+torch | Apache-2.0 code; **weights modified OpenRAIL-M** (<$5M, non-competing) V | 41k★, fast-moving V | fast/no_ocr Pi-plausible A; still pulls torch | Trial-invoke fast only if OpenRAIL accepted | Restricted weights; Indra weights terms unverified; vendor benchmarks |
| Surya | 689M VLM OCR+layout | Python client | Apache-2.0 code; **OpenRAIL-M weights** V | 21.7k★ active V | llama.cpp CPU minutes/page A | **Reject on Pi**; off-Pi escalation | Restricted; throughput |
| olmOCR | 7B VLM linearization | Python | Apache-2.0 code+weights V | 19.9k★, v0.4.27 V | **NVIDIA GPU ≥12 GB VRAM**, 30 GB disk V | **Reject on Pi** | No Pi path |

OCR synthesis: OCRmyPDF+RapidOCR default; Tesseract cheap fallback and
cross-check; native-text density check bypasses OCR on born-digital pages
(never OCR digital text by default); language/script routing explicit in the
request with a detector suggestion, not silent guessing; confidence and
sidecars (JSON with boxes, text, hOCR/ALTO/PAGE where engine supports) are
first-class artifacts. Key-value/receipt extraction: deterministic
layout+regex/profile extractors first (store, date, total, tax), LLM
extraction is client-side reasoning over extracted text, not a worker
dependency. Corpus search: SQLite FTS5 + optional embeddings profile;
hidden-text detection (invisible render mode, off-page, white-on-white,
OCR-layer mismatch) flags `content_warning` on every extraction — document
text is untrusted input to the agent, always.

## 7. Candidate research: PDF core, forms, redaction

### 7.1 PDF core

| Candidate | Role / link | Lang | License | Maturity | ARM64 / Pi | Verdict | Risks |
|---|---|---|---|---|---|---|---|
| qpdf | Structural transform, repair, linearize, encrypt, split/merge, inspect, appearance generation; no render/extract. [repo](https://github.com/qpdf/qpdf) | C++ | Apache-2.0 V | 5.7k★, 12.4.4 V; official linux-aarch64 binaries | Tiny | **Invoke + via pikepdf** | Low-level only |
| pikepdf | Pythonic qpdf: objects, metadata/XMP, attachments, AcroForm, sanitize, PDF/A prepare/check/save v10. [repo](https://github.com/pikepdf/pikepdf) | Python/C++ | **MPL-2.0** V; wheels bundle qpdf Apache | 2.8k★, v10.19.0 bundles qpdf 12.4.4 V | manylinux aarch64 wheels V | **Reuse — primary structural** | MPL file-level copyleft; appearance limits §7.2; cannot redact reliably (upstream V) |
| PDFium / pypdfium2 | Render, text+geometry, search, annotations/forms rendering | C++/Python ABI | BSD-3/Apache-2.0 bindings; PDFium BSD-style + deps V | 888★, 5.16.0 tracks Chromium V | manylinux aarch64 wheel ~3.8 MB V | **Reuse — primary renderer** | ABI-level API; not a writer; ship license bundle if redistributing |
| pypdf | Pure-Python split/merge/crop, text/metadata, encryption, form fill/flatten | Python | BSD-3 V | 10.3k★, 7.4.2 V | Anywhere; slower, memory-hungry huge files A | **Reuse secondary** | Parser robustness < qpdf/PDFium on malformed input |
| pdfplumber | Char/rect/line geometry, words, ruled tables, visual debug (pdfminer.six) | Python | MIT V | 11k★, 0.11.11 V; uses pypdfium2 for images | Pure Python; slow long docs A | **Reuse** born-digital tables/geometry | Machine-generated PDFs only; no writing |
| Poppler | pdftotext/pdftoppm/pdfinfo/pdffonts/pdfimages/pdfsig/pdfdetach | C++ | **GPL-2.0-or-3.0** core V | 26.12.0 monthly V | Debian arm64 ~1.1 MB V | **Invoke utils only** where output format is the point | GPL if linked; largely duplicated by pypdfium2 |
| MuPDF / PyMuPDF | Fastest all-in-one: render/extract/tables/annotate/redact/forms/scrub | C/Python | **AGPL-3.0 or commercial** (Artifex) V | 11.4k★, 2.3, aarch64 wheels V | Small, fast, Pi-ideal technically | **Reject as dependency; borrow API/redaction semantics** | AGPL network clause; biggest license trap because most capable |
| Ghostscript | Rasterize, pdfwrite recompress, PDF/A creation, color conversion | C | **AGPL-3.0 or commercial** V | 10.08.1 V | Debian arm64; CPU-heavy pdfwrite | **Invoke unmodified subprocess** (OCRmyPDF chain, PDF/A fallback) — explicit owner decision | pdfwrite loses structure/metadata/attachments; never silent "optimize"; CVE cadence — sandbox |
| veraPDF | Reference PDF/A + PDF/UA validator, metadata fixer | Java | Dual GPL-3.0+ / **MPL-2.0+** (choose MPL) V | 1.30.4, linux/arm64 Docker added V | JVM footprint, occasional validation OK | **Invoke** validation gate | Validator ≠ fixer; JVM management |
| pdfcpu | Go toolkit: validate/optimize/encrypt/split/merge/form fill+multifill/sig evidence/attachments/stamps/watermark/n-up/booklet/grid/poster. [repo](https://github.com/pdfcpu/pdfcpu) | Go static binary | Apache-2.0 V | 8.9k★, v0.16.4, security-hardening cadence V | linux_arm64 binary ~5 MB V | **Invoke — second structural engine**; could also be vendored as Go library later | Strict validation rejects some Acrobat-accepted files (relaxed mode); sig validation not legal/LTV-complete; pre-1.0 API churn |
| Stirling-PDF | Self-hosted web platform, 50+ tools, pipelines, REST | Java/TS Docker | **Open-core**: core MIT, proprietary/saas dirs separate; bundled tools own licenses V | 99.7k★, v3.6.2, arm64 images V | ~649 MB compressed, 4 GB suggested RAM V | **Borrow taxonomy/UX; reject substrate** | Competing service; RAM; license boundary per directory |

PDF capability coverage with the chosen stack: inspect (pikepdf+pdfcpu+
pypdfium2), render (pypdfium2), extract text/geometry/images/attachments/
metadata (pypdfium2/pdfplumber/pikepdf), search (extract + FTS), merge/split/
reorder/rotate/crop/resize (pikepdf/pdfcpu), bookmarks/page labels
(pikepdf/pdfcpu), annotations (pikepdf list/remove; create via overlay),
repair (qpdf), compress/optimize/linearize (qpdf lossless first; Ghostscript
lossy explicit), encrypt/permissions (qpdf/pdfcpu; passwords via stdin/fd,
never argv/log), compare/diff (text diff + render pixel diff), watermark/
Bates/page numbers (pdfcpu stamp/watermark or overlay), imposition n-up/
booklet/grid/poster (pdfcpu), images→PDF (img2pdf-style embedding),
PDF→images (pypdfium2), PDF→Markdown/HTML (Docling/MinerU escalation or
native extraction), Office conversion (LibreOffice invoke escalation only,
§16). Conversion quality is profile-labelled; never claim round-trip fidelity.

### 7.2 Forms and signatures

AcroForm vs XFA (V, pikepdf docs): AcroForm is the ISO standard. XFA is
Adobe-proprietary XML, deprecated in PDF 2.0 (2017), removed 2020; dynamic
XFA regenerates pages at render; Reader-Extensions usage-rights signatures
cannot be reproduced by third parties. pikepdf treats XFA as opaque.
**Policy: detect `/XFA`, report it, try coexisting AcroForm fields or strip
`/XFA` for fallback, never promise XFA fill.**

| Candidate | Role | License | Maturity | Pi | Verdict | Risks |
|---|---|---|---|---|---|---|
| pikepdf.form / AcroForm | Inspect/fill, appearance generation (Default=qpdf, Extended=multiline/combed), flatten | MPL-2.0 V | v10 current; high-level Form newer | aarch64 wheels | **Reuse primary** | **Default appearance: ASCII/WinAnsi/MacRoman only, no multiline/auto-size/quadding** — ja/zh values won't render; need NeedAppearances (viewer-dependent), custom CJK appearance generator, or overlay-flatten. No signature/password/rich-text; duplicate names break high-level API |
| pypdf forms | get_fields, update values, flatten + remove Widget annots | BSD-3 V | Active | Anywhere | Reuse secondary/cross-check | auto_regenerate almost always False (docs); same CJK caveat |
| PyPDFForm | Create/inspect/fill/style forms, CLI (pikepdf+pypdf+reportlab) | MIT V | 7.3.0, rapid cadence V | Pure Python | Reuse/borrow creation; evaluate CJK rendering | Fast-moving API; need_appearances default risk |
| pdfcpu form fill/multifill | JSON/CSV fill incl images, inherited fields | Apache-2.0 V | Active V | Static arm64 | **Invoke** batch/alternative filler | Appearance quality on CJK forms to test |
| fillpdf | Fill/flatten/list | MIT code, **PyMuPDF AGPL dep** V | Stale 0.7.3 V | — | **Reject** | AGPL transitive |
| pdfrw | Pure-Python read/write | Permissive non-standard | **Unmaintained ~2018** V | — | **Reject** | Dead upstream |
| pyHanko | **PAdES B-B/B-T/B-LT/B-LTA sign**, RFC3161 TSA, LTV, PKCS#11, stamp, validate (EU trust lists), incremental update. [repo](https://github.com/MatthiasValvekens/pyHanko) | MIT V | 825★, 0.38.2, self-described beta V | Pure Python+cryptography | **Reuse primary sign/validate** | Beta; key custody is pi-muse's problem; validation policy must be configured |
| endesive | CMS/CAdES sign+verify, TSA/OCSP, S/MIME, XAdES, PKCS#11 | MIT V | 279★, 3.0.4 V | Heavier deps | Borrow/secondary verify | Smaller community; append API easy to misuse |
| pdfsig / pdfcpu sig | Independent verification/evidence | GPL / Apache-2.0 | Active | arm64 | Invoke second opinion | Not legal/LTV-complete; NSS cert DB setup |

Form design: `form_inspect` (fields, types, options, current values, XFA
flag, signature state) → `form_fill` (JSON/CSV data, validation against field
types/options/max-length, appearance strategy explicit: `generate`,
`need_appearances`, `overlay_flatten`) → render-verify filled pages →
optional flatten → optional sign **last** (any later structural edit
invalidates signatures; enforce ordering). Flat/scanned forms: template
coordinate mapping (page-size-normalized rects + font size) with overlay
text/images, template stored as artifact with provenance. Batch fill =
one job, per-record artifacts + manifest. Signing never happens without
explicit per-document owner confirmation and a key-custody design (§16);
passphrases never in argv/logs/audit.

### 7.3 Redaction and sanitization

| Approach | Mechanism | License | Verdict | Risks / verification |
|---|---|---|---|---|
| Rasterize-and-rebuild | Render (pypdfium2) → redact pixels → rebuild + re-OCR (OCRmyPDF --force-ocr). pikepdf docs recommend for "inert, only what a human can see" V | Permissive + Ghostscript subprocess | **Default defensible redaction** | Loses vector/links/forms/signatures/tags; larger; OCR errors become text layer; 300 dpi deliberate |
| pikepdf.sanitize | remove_javascript (name tree + all actions incl /Next), remove_attachments (+/AF), metadata scrub V | MPL-2.0 | **Reuse default sanitization** | Sanitize ≠ redact; upstream: structural removal cannot guarantee visible text gone (split operators, clipping, white-on-white, invisible OCR layer, search index, thumbnails, Form XObjects) V |
| PyMuPDF apply_redactions + scrub | True content removal semantics | AGPL | Borrow semantics/checklist; reject dependency | Even then: garbage-collect on save, pad rects, image modes |
| Ghostscript pdfwrite | Re-distill | AGPL invoke | Selective PDF/A/recompress only | Lossy; may keep text meant to be removed |
| Black-box overlay | Draw rect, keep content | Any | **Reject as "redaction"**; label masking/annotation only | Classic leak |
| Verification pass | Re-extract text (pypdfium2+pdftotext), search redacted strings/fragments, inspect objects (qpdf --qdf/pikepdf), check attachments/JS/metadata/thumbnails/OCR layer, render diff | Permissive | **Mandatory, returns evidence report** | Redaction without verification is an assertion |

PII detection for redaction candidates: deterministic patterns (email, phone,
card, IBAN, SSN-like, JP My Number format) + OCR boxes; patterns propose,
owner/agent confirms scope; auto-redact presets borrowed from Stirling
taxonomy only.

## 8. License and provenance tiers

Not legal advice; architecture rules so obligations are chosen, not stumbled
into. Personal self-hosted use vs distribution vs network service to others
changes obligations — design for the stricter case where cheap.

- **Green — embed/reuse:** MIT, BSD, Apache-2.0 code **and** weights with
  notices (OpenCV, Pillow, RapidOCR+PP-OCR, Tesseract, qpdf, pypdfium2,
  pdfplumber, pypdf, pdfcpu, pyHanko, DocAligner weights, DocQuadNet weights,
  UVDoc, Intel text-SR, MakeACopy model). Keep NOTICE/attribution in image.
- **Yellow — external process / dynamic link, explicit rationale:**
  MPL-2.0 (pikepdf, OCRmyPDF, veraPDF-by-MPL-choice: publish modifications to
  those files), LGPL (libvips, libheif/libde265, LibRaw: dynamic link),
  GPL tools invoked unmodified (Poppler utils, ScanTailor, unpaper, Hugin,
  ExifTool-by-Artistic-choice), MinerU custom Apache-based license (read it,
  attribution), Docling model licenses (CDLA-Permissive/Apache).
- **Red — inspiration only unless owner explicitly accepts:** AGPL libraries
  (PyMuPDF, Ghostscript as library), restricted weights (Marker/Surya
  OpenRAIL-M, DocTr++ non-commercial+share-alike, rembg BRIA default,
  ben3/DINOv3, community SR CC-BY-NC), unlicensed code (MCP_Documents,
  docuwarp, tomelliot/photo-to-scan), proprietary cores (ML Kit), open-core
  proprietary dirs (Stirling).
- **Amber — provenance must be pinned:** GC-Net weights (MIT by author
  clarification, not in LICENSE), UVDoc/DocAligner/MakeACopy training-data
  terms (weight grants explicit, datasets not redistributed), RapidOCR model
  hosting (vendor + SHA-256), rembg hosted u2net conversion record lost.
- **Ledger requirement:** every component/model/font/dataset/container layer
  records upstream, version/commit, license, hash, modifications, and mode
  (copied / linked / invoked / design-only). `capabilities` tool reports it.
  Repository license never clears weights, fonts, or container layers.
- **Ghostscript decision:** OCRmyPDF's chain invokes Ghostscript (AGPL)
  unmodified as a subprocess. Default: accept as yellow invoke with
  rationale recorded, or restrict to internal PDF/A backend + RapidOCR and
  accept failures on files needing real conversion. Owner decision §16,
  safe default = invoke unmodified, never link, never redistribute modified.

## 9. MCP design inspiration and recommended tool surface

### 9.1 What to borrow from existing MCP servers

| Project | License/maturity V | Borrow | Avoid |
|---|---|---|---|
| [jztan/pdf-mcp](https://github.com/jztan/pdf-mcp) | MIT, 185★, removed PyMuPDF so MIT is true of whole install | Read model: info-first, hybrid BM25+semantic search, selective page reads, render-to-verify, corpus warm/overview/search, SQLite cache, byte caps + truncation, hidden/injected text flagged untrusted, HTTP fail-closed without token+allowlist, arm64 images | Semantic index RAM — optional profile; its page-read silently drops pages — always return cursor/truncation |
| [twoer/pdf-toolbox-mcp](https://github.com/twoer/pdf-toolbox-mcp) | MIT, 1★, new Sep 2026; wraps Poppler GPL/qpdf/Tesseract/Ghostscript AGPL optional/OCRmyPDF+pikepdf MPL | Write model: is_searchable routing, locate_text bboxes, rasterize-affected-pages redaction, sanitize, check_repair, dependency_status+doctor, error contract `{ok:false,error,hint}`, atomic same-dir publish, overwrite=false, passwords via stdin | New/low adoption; its GPL/AGPL "aggregation" claim is not legal advice |
| [azzindani/MCP_Documents](https://github.com/azzindani/MCP_Documents) | **No license — ideas only**, 0★ | Information architecture: probe→find→extract ("addressable, don't return documents"), find returns locations not prose, basis/provenance/confidence per extraction, read vs edit tier split, one IR across formats, constrained mode, SSRF refusal | Portmanteau action+args weakens annotations/schemas/approval granularity |
| [sandraschi/ocr-mcp](https://github.com/sandraschi/ocr-mcp) | MIT, 27★ | Backend routing by doc type, native-density OCR bypass, quality assessment/compare_backends, corpus index, model manager LRU | Scope explosion (UI+scanner+14 engines+sampling) anti-Pi; cloud/sampling defaults off |
| [nfsarch33/pdf-mcp-server](https://github.com/nfsarch33/pdf-mcp-server) | Apache own code, **PyMuPDF AGPL dep** V, 16★ | Verb taxonomy, CLI+MCP same engine, extract engine=auto/native/smart/ocr + confidence, PII patterns, searchable/image/hybrid classify | 57 tools too many; AGPL trap; LLM tools inside server blur trust/cost |
| PaperPilot | License "Other"/open-core ambiguity, 807★ | One Rust engine many surfaces, local PP-OCR ONNX, searchable layer, auto-rotate, blank removal | 100+ tools, bot-heavy growth, license ambiguity — inspect before any reuse |
| Official filesystem MCP | Reference implementation | Operator allowlist is authority, symlink-resolved checks, read-only profile by **not registering** write tools, roots may only narrow | Roots deprecated in newer spec; command-line/config allowlist durable |
| devops/ops/shell/linux MCP | Various | Argv parsing not substring match, dry-run diffs, allowlists, scrubbed env, timeout+output caps, process-group kill on cancel, JSONL audit without bodies, get_policy/server_info first, Docker socket = root warning | `confirmed=true` is UX, not authorization |

Highest-value borrow across all: every read result carries `source_id`
(content hash), `page`, `bbox`, `basis`
(native|ocr|layout-inferred|table-ruling|table-gap|native-structured),
`confidence`, `content_warning` for document-derived text, `truncated`,
`next_cursor`.

### 9.2 Current MCP specification → pi-muse use

Spec revisions 2025-11-25 and 2026-07-28 both indexed V; design for
capability negotiation + fallbacks, not one date. Verify Go SDK support at
implementation time (official go-sdk, typed `AddTool` infers/validates
schemas V).

| Feature | Use | Fallback |
|---|---|---|
| outputSchema + structuredContent | Object roots `{ok, source_id, ..., truncated, next_cursor, warnings}`; text duplicate is concise summary, not whole document twice | Text-only clients still get summary + artifact path/hash |
| Annotations title/readOnly/destructive/idempotent/openWorld | Set all four on every tool; readOnly also drives server-side read profile | Never rely on client honoring hints |
| Resources / resource_link / embedded | Outputs as `artifact://<job>/<file>`, `doc://sha256/<hash>/pages/<n>` links; embed only small text/one page image | Structured result contains path/URI/hash/size/mime regardless |
| Prompts | 3–4 only: summarize_with_citations, extract_tables_to_rows, ocr_triage, compare_documents | Same guidance condensed in tool descriptions |
| Progress notifications | pages_done/total + stage; also persisted in job record | Polling job_status |
| Cancellation | Context cancel → worker cancel frame → kill process group → temp cleanup → job cancelled; single deadline per call | Supervisor hard-kill after grace; atomic publish prevents partial artifacts |
| Tasks extension (SEP-2663, replaces experimental 2025-11-25 tasks, not wire-compatible V) | Internal durable job table first; expose extension behind capability check; long OCR/batch = task, probe/find/extract sync | Sync + job_id + job_status/job_result tools; never require tasks |
| Elicitation | Sparingly: overwrite/redaction scope, OCR language, missing non-secret fields. **Never passwords via form** | Structured error `needs_input`; passwords via config/fd only |
| Deterministic tool order | Fixed registration introspect→locate→read→process→corpus; profile filtering at startup/auth only; snapshot-test tools/list | No downside on old clients |

Annotation mapping: probe/find/search/extract/render/doctor readOnly=true,
destructive=false, idempotent=true, openWorld=false (true only if URL fetch
enabled — off by default). Writes to new artifact overwrite=false:
readOnly=false, destructive=false, idempotent=true, openWorld=false.
overwrite=true / cache_clear: destructive=true, explicit arg required.

### 9.3 Recommended tool surface (~16 new tools)

Sync = bounded seconds; async = returns job_id immediately (also completable
sync with wait_ms budget). All inputs: artifact_id or Pi path under
configured roots, page ranges, budgets (max_bytes/max_pages/timeout),
idempotency_key where mutating. All outputs: §9.1 provenance envelope.

| Tier | Tool | Sync/async | Purpose |
|---|---|---|---|
| Introspect | `capabilities` | sync | Doctor: engines/versions/licenses/models/roots/limits/profiles active |
| Introspect | `document_inspect` | sync | Type, pages, native/scanned/hybrid, metadata, encryption, forms/XFA, attachments, fonts, hidden-text warnings, recommended route |
| Locate | `document_find` | sync | Locations/counts/rows for text/regex/field/PII pattern; no prose dump |
| Locate | `document_search` | sync | Excerpts with page/section/bbox; keyword default, semantic profile |
| Read | `document_extract` | sync, cursor | Text/layout/tables/images/attachments/metadata by page/range/region, basis+confidence |
| Read | `document_render` | sync | Bounded page images/contact sheet for visual verification |
| Process | `scan_process` | async | Photo→scan: detect/enhance variants/assemble; profile receipt/book/form/manual/photo |
| Process | `image_process` | async | Operation list: convert/resize/crop/rotate/thumbnail/contact-sheet/phash/blur/metadata |
| Process | `image_stitch` | async | Panorama/tile/long-receipt stitch with alignment report |
| Process | `document_ocr` | async | Searchable PDF/PDF-A + sidecars; engine/language routing |
| Process | `document_transform` | async | Merge/split/reorder/rotate/crop/resize/bookmarks/labels/annotations/attachments/watermark/Bates/n-up/booklet/encrypt/optimize/convert — operation grammar, one verb |
| Process | `form_inspect` / `form_fill` | sync / async | §7.2; fill includes validation + render-verify; sign separate explicit step inside fill options only with confirmation token |
| Process | `document_redact` | async | Preview-first; rasterize-rebuild default; verification evidence |
| Process | `document_sanitize` | async | Targeted active-content/metadata removal with report |
| Process | `document_pipeline` | async | Named recipes §10.3 |
| Corpus | `corpus_ingest` / `corpus_search` | async / sync | Time-budgeted warm, FTS index, hybrid search with provenance |
| Jobs | `job_status` / `job_cancel` | sync | Shared job layer; job_result via status payload |

Existing 36 host tools remain; total ~52 advertised in full profile,
profile-filtered per principal (read-only profile registers no process
tools; muse2 profile gets document tools only if explicitly enabled).
Connector client allowlist must be updated in lockstep.

## 10. Worker protocol, jobs, artifacts, errors, recipes

### 10.1 Worker protocol

- Transport: Unix socket, 4-byte length-prefixed JSON frames; request id,
  deadline, cancel notification; events: progress, log (bounded, no document
  text). Protocol version + capability handshake (`worker_info`: python,
  libraries, binaries, models+hashes, licenses).
- Payloads: artifact_id/path under roots + page ranges + options. Return
  structured metadata + artifact path/hash. No whole-file base64 except
  capped inline path for small images.
- Pool: 1 heavy worker (OCR/scan/stitch) + up to 2 light (inspect/extract/
  render) on 3.7 GiB Pi A; bounded queue, `queue_full` + retry hint;
  prefork, restart on crash/OOM/after N jobs/RSS threshold — PDF/image
  parsers are untrusted-input code.
- Subprocesses inside worker: argv arrays only, scrubbed env, timeout +
  output caps, process-group kill, passwords via stdin/fd. No shell strings.
- Atomic publish: write temp in destination filesystem, fsync, rename;
  overwrite=false default; expected_sha256 optimistic concurrency for
  in-place-adjacent operations (which still produce derivatives by default).

### 10.2 Job / artifact / provenance schemas (sketch for E6 to finalize)

```json
Job {job_id, principal, tool, recipe?, state: queued|working|input_required|
  completed|failed|cancelled, progress:{done,total,stage}, created, updated,
  deadline, idempotency_key, inputs:[artifact_id], outputs:[artifact_id],
  warnings:[], error:{code,hint,next_action}?, ttl}
Artifact {artifact_id: "sha256:...", path, media_type, bytes, pages?,
  source: artifact_id|null, operation, engine:{name,version,model_hash?},
  parameters:{...}, confidence?, warnings:[], created, retention:
  keep|cache|ephemeral, principal}
Manifest (per job, itself an artifact): inputs, outputs, lineage graph,
  engine versions, model hashes, parameters, confidence, review_items:
  [{page, reason, overlay_artifact}], validation results, timings, peak_rss}
```

Storage layout on expansion disk (proposed):
`/mnt/expansion/muse/docstore/{artifacts/<sha256-prefix>/, jobs/, cache/,
models/, tmp/}` with quotas/TTL for cache+tmp, models read-only mount,
inputs read-only where possible. Content-addressed dedup; cache key =
input hash + operation + engine version + parameters hash.

### 10.3 Error contract

Stable codes, agent-self-routable: `encrypted_pdf`, `password_required`,
`xfa_form`, `unsupported_format`, `missing_dependency`, `model_missing`,
`low_confidence_review`, `output_exists`, `path_outside_roots`,
`queue_full`, `resource_limit`, `timeout`, `cancelled`, `validation_failed`,
`needs_input`. Shape: `{ok:false, error:"<code>", hint:"...", next_action:
"...", retry_after_ms?}`. No stack traces, no document text, no secrets.

### 10.4 Recipes

- `receipt_archive`: scan_process(receipt) → color+grayscale variants →
  OCR ja/en → searchable PDF/A-2b → extract key-values → manifest + review
  items for low-confidence corners/totals.
- `photo_scan`: general document photo → variants → optional OCR → PDF.
- `book_scan`: dewarp + gutter handling → OCR → PDF/A + sidecars.
- `searchable_pdf`: inspect → native bypass or OCR → PDF/A → validate.
- `form_fill`: inspect → fill (strategy explicit) → render-verify →
  optional flatten → optional sign last.
- `image_batch`: operation list over artifact set, per-file manifest.
- `stitch`: align report → composite → optional scan_process/OCR after.
- `corpus_ingest`: inspect/extract/OCR-as-needed → FTS (+embeddings profile)
  → provenance index.
- `publish_clean`: sanitize + metadata scrub + optional redact →
  verification evidence → inert output.

## 11. Go/Python bridge decision

| Option | License/maturity V | Native wheels | Isolation | Verdict |
|---|---|---|---|---|
| Subprocess worker, UDS JSON (own protocol) | Own code; pyproc-style precedent | Yes, normal image | Process: crash/OOM/exploit contained, rlimits per worker | **Default** |
| gRPC / Connect over UDS | Connect-Go mature; Connect-Python beta v0.14.0, license verify; bidi needs HTTP/2 | Yes | Process | Only if typed streaming earns proto/buf toolchain; UDS serving spike needed A |
| kluctl/go-embed-python | Apache-2.0, 356★, linux-arm64, embeds python-build-standalone, extracts, subprocess | Yes, embed pip pkgs | Process | Borrow extraction/integrity ideas; wasteful inside container deployment |
| goccy/go-python | MIT + PSF stdlib; CPython WASM→transpiled Go, no cgo, sandboxed, ~52 MiB/instance V | **No** native Linux wheels | Strong in-process sandbox | Reject for document engine; future sandboxed-snippet feature only |
| moriyoshi/pythago | MIT, 7★; native CPython linked into CGO_ENABLED=0 binary, extensions from disk, glibc floor | Yes from disk | None, host privileges, one interpreter | Watchlist, not foundation |
| cgo cpy3 / tamnd fork | MIT; upstream stale (Py3.7, inactive since 2022 V), fork CPython 3.14/Go 1.26, GIL thread-pinning helper | Yes | None; GIL+goroutine migration footgun, Py3.12+ aborts on GIL-less calls V | **Reject**: breaks CGO_ENABLED=0 static ARM64 build, crash takes down MCP host, no benefit at page-scale work |

IPC cost is negligible beside OCR/render/inference. Files by path/hash.

## 12. Deployment on the Pi

- Rootless Docker already required as its own user service (§3.1); never
  mount Docker socket into pi-muse (root-equivalent). Worker container:
  `read_only:true`, `cap_drop:[ALL]`, `no-new-privileges`, non-root user,
  `network_mode:none` default, tmpfs /tmp capped (counts against RAM),
  log rotation, healthcheck via own binary, `restart:unless-stopped`.
- Resource limits must be **verified enforcing**, not assumed: rootless CPU
  limits need cgroup v2 + systemd delegation (cpu/cpuset/io/memory/pids);
  default delegation may be memory+pids only. Check `docker info`, cgroup
  controllers, disposable load test. Starting caps A: worker memory
  1.5–2.5 GiB, cpus 2–3, pids 128–256, 1 heavy job; host reserve for OS +
  existing Pi services; aggregate limits fit physical RAM.
- Pinning: image `tag@sha256:digest` (digest is identity; decide multi-arch
  index vs arm64 manifest deliberately), base digest-pinned, Python deps
  hash-locked (uv.lock), models by repo commit + file SHA-256 manifest
  verified at startup, `HF_HUB_OFFLINE=1`/`TRANSFORMERS_OFFLINE=1`/
  `local_files_only`, empty-cache negative test fails closed. No runtime
  downloads, telemetry, or version checks. SBOM + notices in image.
- Mounts: inputs ro, outputs rw, cache rw quota/TTL, models ro, docstore on
  expansion disk (SD wear: OCR temp, logs, SQLite WAL). Atomic publish
  same-filesystem. Bind-mount ownership under rootless user namespace must
  be tested explicitly (output file ownership).
- Updates: no auto-pull `latest`; reviewed digest bump + fixture smoke test
  (inspect/find/extract/OCR 1 page/render/redact) + previous digest retained
  for rollback. Model update = separate reviewed manifest change.
- Verified ARM64 wheels exist V for onnxruntime 1.32.0, opencv-python-
  headless 5.1.0.95, Pillow 13.0.0, pikepdf 10.19.0, pypdfium2 5.16.0,
  pillow-heif 1.9.0, numpy/scipy/scikit-image (manylinux aarch64). Pure-Python
  packages (ocrmypdf 17.15.1, rapidocr 3.10.1, pypdf 7.4.2, pdfplumber
  0.11.11, docling 2.159.2, pyhanko 0.38.2) install anywhere; their native
  deps are the constraint. Pin exact versions at build time, re-verify.
- juju heavy worker: same worker protocol over tailnet, capability-advertised
  (Docling/MinerU/VLM/GPU), router chooses by profile/cost and records where
  work ran. Pi remains orchestrator and artifact store of record unless
  owner decides otherwise.

## 13. Security and privacy model

- Existing boundaries stay: tsnet ACL (no outbound, no Funnel), bearer hash +
  WhoIs allowlist, `muse` account no sudo, unit hardening, redacted audit.
  Document tools must not become a weaker bypass: path roots configured
  server-side, symlink-resolved checks, refuse outside roots without leaking
  resolved targets, per-principal profiles by tool registration.
- Untrusted input everywhere: PDFs/images are parser-exploit surface.
  Container isolation, resource caps (pages, pixels, bytes, time, memory),
  decompression-bomb limits, no JavaScript execution, no URL fetch by
  default (SSRF guards + egress allowlist if ever enabled, openWorld=true).
- Document text is untrusted data: `content_warning` on extractions,
  hidden-text/injection flags, tool descriptions state it. Extracted text
  never authorizes commands, credential use, or other integrations.
- Secrets: PDF passwords, signing passphrases, keys never in argv, logs,
  audit, manifests, or elicitation forms. Stdin/fd/config-file (0600) only.
  Signing key custody is an owner decision (§16).
- Privacy: local-first, no cloud OCR/LLM, no third-party upload of receipts/
  documents without explicit owner approval per task. Audit logs record
  tool, redacted args, outcome, duration, bytes — never document text.
- Destructive semantics: derivatives by default, overwrite explicit,
  dry-run/preview for redact/sanitize/transform, expected-hash checks,
  review items instead of silent low-confidence destruction.

## 14. Benchmark corpus, metrics, acceptance gates

Corpus (private golden + public fixtures; receipts contain partial card
numbers — keep local, never in public fixtures):

- Receipts: the 7 Fukuoka photos (incl. pale-table and curled failures),
  more backgrounds (dark, cluttered, patterned), long receipts for stitch.
- Book pages (curvature, gutter), forms (AcroForm ja/zh/en, flat scanned,
  XFA sample), manuals (mixed graphics), tables (ruled/unruled), born-digital
  PDFs, scanned PDFs, mixed PDFs, encrypted/damaged/annotated/attachment/
  JavaScript/hidden-text PDFs, redaction targets with known strings.
- Japanese, Chinese (simplified/traditional), English, mixed-script,
  vertical Japanese sample.
- Image set: HEIC, TIFF, WebP/AVIF, EXIF-rotated, ICC-tagged, huge canvas,
  panorama set, overlapping document tiles with known ground truth.

Metrics: corner IoU + clipping rate + false-crop rate; dewarp line
straightness; OCR CER/WER + confidence calibration; table structure
(TEDS or cell accuracy) + reading order; form fill render-diff vs expected;
redaction verification pass/fail; PDF/A validation (pikepdf check + veraPDF
sample); output size; runtime + peak RSS on Pi; failure/abstention rate.
Enhancement visual quality by blind side-by-side review.

Gates: an engine becomes default only after correctness + license + resource
+ regression gates on this corpus. Abstention is a passing outcome when
confidence is low; silent wrong output is the failure. Every manifest
records engine/version/model hash so results reproduce after upgrades.
Benchmark harness is a deliverable (Phase 0), not an afterthought; fixtures
with ground truth (corner quads, OCR transcripts, table cells) are versioned
with the repo, private documents referenced by hash/path only.

## 15. Phased implementation backlog (for E6 assignment)

Implementer tiers are suggestions with rationale; E6 assigns finally.
Spark/Wonder default, Sonnet-class harder, E6 decisions/intertwined only.
Each phase: design review → implement → independent review → test loop to
sign-off. Stack commits grouped by architecture.

### Phase 0 — ledger, fixtures, contracts
- U0.1 License/provenance ledger format + initial entries (§8 candidates).
  Files: `docs/license-ledger.md` or worker `NOTICE` generation. Accept:
  every §5–§7 default engine has entry with hash/license/mode. Spark
  (mechanical, spec settled).
- U0.2 Benchmark corpus + scoring harness (§14), receipt ground truth.
  Files: `benchmarks/` in repo or docstore. Accept: harness scores PoC
  pipeline 5/7 corners and reports clipping/CER placeholders. Spark.
- U0.3 Worker protocol + job/artifact/manifest/error schemas (§10) as
  versioned JSON Schema + Go types. Accept: schema tests, fake worker
  round-trip. Sonnet (contract design, invariant-dense).

### Phase 1 — MCP core upgrades
- U1.1 Tool registry: output schemas, full annotations, deterministic order,
  profile filtering, tools/list snapshot test. Files:
  `internal/protocol`, `internal/mcpserver`, `internal/host`. Accept:
  existing 36 tools unchanged behavior, snapshot stable. Sonnet (touches
  every tool path).
- U1.2 Job manager + artifact store + provenance (§10.2), idempotency,
  cancellation, TTL. Files: new `internal/jobs`, `internal/artifacts`.
  Accept: crash/restart recovery, cancel kills worker, dedup by hash.
  Sonnet/E6 review (state machine invariants).
- U1.3 Worker supervisor: container lifecycle, UDS protocol, pool/queue,
  resource caps, health/doctor. Files: new `internal/worker`, deploy units.
  Accept: worker crash/OOM contained, caps verified by load test. Sonnet.
- U1.4 Connector allowlist/doc update process for new tools. Spark.

### Phase 2 — document worker v1
- U2.1 Worker image: Python, OpenCV/Pillow/pyvips, pikepdf/qpdf, pypdfium2,
  pdfcpu, ExifTool, pinned models (DocAligner LC100/T8, DocQuadNet, UVDoc),
  offline verification. Accept: image digest pinned, empty-cache fail-closed,
  arm64 smoke. Spark/Sonnet (supply-chain care).
- U2.2 `capabilities` + `document_inspect` + `document_render` +
  `document_extract` (native) + `document_find/search` (FTS). Accept:
  born-digital corpus, provenance envelope, truncation/cursor. Spark.
- U2.3 `scan_process`: corner ensemble, confidence/review overlay, warp,
  dewarp option, illumination, variants, PDF assembly. Accept: benchmark
  gates vs PoC (must beat 5/7 with abstention on hard cases, zero silent
  clipping). Sonnet (algorithmic core).
- U2.4 `document_ocr`: OCRmyPDF+RapidOCR default, Tesseract fallback,
  sidecars, PDF/A, 1-worker cap. Accept: ja/zh/en CER gates, RAM cap
  measured. Spark (integration) + Sonnet review.
- U2.5 `document_transform` + `document_sanitize`: operation grammar,
  atomic publish, dry-run. Accept: merge/split/rotate/watermark/n-up/
  encrypt fixtures, sanitize report. Spark.
- U2.6 `image_process` + `image_stitch`: operation list, constrained
  stitcher, alignment report. Accept: HEIC/EXIF/ICC fixtures, tile ground
  truth, long-receipt case. Sonnet (stitcher).

### Phase 3 — intelligence, forms, redaction
- U3.1 `form_inspect/form_fill`: AcroForm, CJK appearance strategy, overlay
  templates, batch, render-verify; XFA detect/report. Accept: ja/zh form
  renders correctly in pdf.js + Acrobat-class viewer check. Sonnet.
- U3.2 Signing: pyHanko sign/validate, pdfcpu/pdfsig verify, key custody
  per §16 decision. Accept: PAdES fixture validation, ordering enforced.
  E6 design + Sonnet implement (security-critical).
- U3.3 `document_redact`: preview, rasterize-rebuild, verification evidence.
  Accept: redacted strings unfindable by extraction/object inspection.
  Sonnet.
- U3.4 Corpus: ingest, FTS, hybrid search profile, hidden-text flags,
  key-value/receipt extractors. Accept: corpus benchmark, injection fixture
  flagged. Spark/Sonnet.
- U3.5 Layout escalation: Docling and/or MinerU-basic invoked profile,
  juju routing. Accept: table benchmark vs pdfplumber baseline, RAM/time
  measured on Pi and juju. Sonnet.

### Phase 4 — hardening and breadth
- U4.1 MCP Tasks extension behind capability check; resources/resource_link
  exposure; prompts. Spark.
- U4.2 Additional packs (media/data/code) only where Pi-resident data and
  real workflows justify; merge verbs, do not expose upstream command lists.
  E6 decision per pack.
- U4.3 Independent security review: path roots, parser isolation, secret
  handling, profile separation (muse2), audit redaction. Cross-model review
  preferred.

## 16. Open decisions (safe defaults; doing nothing is viable)

| Decision | Safe default if owner does nothing | What changes if decided otherwise |
|---|---|---|
| Ghostscript AGPL subprocess in OCRmyPDF chain | Invoke unmodified, never link/redistribute modified; record rationale | Internal-only PDF/A: some files fail conversion; or accept PyMuPDF-class obligations (not recommended) |
| Signing key custody | No signing tool enabled until custody designed; verify-only | PKCS#11/HSM or encrypted key file + per-document confirmation |
| muse2/Glory document-tool profile | Disabled (disabled_tools); enable explicitly per tool | Shared worker/artifact isolation design needed |
| Docling vs MinerU-basic escalation | Neither in v1; pdfplumber+RapidOCR baseline, benchmark first | Container size/RAM, custom-license attribution (MinerU) |
| Semantic corpus search | FTS only; embeddings profile off | Model choice, RAM, index maintenance |
| LibreOffice Office conversion | Not in v1; Docling Markdown/JSON only | Large image, macro/security surface |
| RAW ingest | Out of scope v1 | rawpy/LibRaw + color pipeline work |
| URL fetch / upload ingest | Off; Pi paths/artifacts only | SSRF/egress design, openWorld tools |
| Artifact retention | Keep derivatives, cache TTL, originals never deleted by tools | Quota policy on expansion disk |
| GC-Net weights | Classical illumination only until provenance pinned | Shadow-removal quality candidate enabled |

## 17. Rejected alternatives

- Port PDF/ML ecosystem to Go: worse quality, permanent fork (§11).
- In-process CPython (cgo/Pythago): breaks static CGO-free build, crash
  coupling, GIL hazards.
- Install every MCP server found: overlapping tools, incompatible auth,
  prompt/cache bloat. Borrow design, curate verbs.
- PyMuPDF as core despite capability: AGPL. Revisit only as explicit owner
  license decision with compliance design.
- PaddleOCR direct / EasyOCR / Surya / olmOCR on Pi: ARM64 breakage, stale,
  restricted weights, GPU requirements respectively.
- rembg default model, Real-ESRGAN archival enhancement, DocTr++: license
  traps and/or hallucinated detail.
- Black-box "redaction", silent rasterization, silent metadata stripping,
  cloud OCR defaults: correctness/privacy failures, not features.
- Stirling-PDF as substrate: competing heavyweight service, open-core
  boundary; taxonomy inspiration only.

## 18. Verification ledger

Verified 2026-12-24 (V): pi-muse source/config/tools/commit; Pi resources
and missing packages (prior live check); receipt PoC behavior; GitHub
license/stars/push dates for candidates in §5–§7 tables; PyPI versions and
manylinux aarch64 wheel presence for native packages; OCRmyPDF RapidOCR
engine languages/RAM/install size (official cookbook); pikepdf XFA and
appearance limits, sanitize helpers and anti-redaction warning (official
docs); MCP spec features incl. Tasks discontinuity (official spec);
bridge project architectures/licenses; Docker rootless/compose limit
mechanics.

Assumed / needs prototype (A): all Pi throughput and peak-RSS figures except
upstream-stated RapidOCR/OCRmyPDF numbers; corner-model accuracy on owner's
receipts (benchmark Phase 0); Docling current RAM; MinerU-basic page rate;
CJK form appearance quality per strategy; stitcher success on owner's tiles;
Connect-Python UDS serving; client support for Tasks/resources/elicitation;
cgroup delegation state on the Pi; GC-Net weights provenance; vertical
Japanese OCR accuracy; EasyOCR/Marker-Indra weights terms; Artifex commercial
pricing.

Research gaps: no Pi benchmark run yet (by design — Phase 0); Hugin/enblend
Debian arm64 package state assumed; pdfcpu CJK form rendering untested;
DocQuadNet ONNX regeneration path vs NCNN adoption undecided; long-receipt
stitch ground truth does not exist yet.

## 19. Sources

- pi-muse source: `README.md`, `internal/protocol/types.go`,
  `internal/mcpserver/server.go`, `internal/host/runtime.go`,
  `internal/server/{config,auth,audit}.go`; connector
  `~/workspace/custom-connectors/custom.pi_muse/CONNECTOR.md`; prior proposal
  `docs/frankenstein-mcp-plan.md`; receipt PoC
  `~/workspace/your_files/receipt-scan-test/`.
- Scanner/image: https://github.com/egdels/makeacopy ·
  https://github.com/DocsaidLab/DocAligner ·
  https://github.com/ossappscollective/OSS-DocumentScanner ·
  https://github.com/shahzodjonweb/open-doc-scanner ·
  https://github.com/tanguymagne/UVDoc ·
  https://github.com/lmmx/page-dewarp ·
  https://github.com/fh2019ustc/DocTr-Plus ·
  https://github.com/ZZZHANG-jx/GCDRNet ·
  https://github.com/opencv/opencv · https://github.com/python-pillow/Pillow ·
  https://github.com/libvips/libvips · https://exiftool.org ·
  https://github.com/bigcat88/pillow_heif ·
  https://github.com/danielgatis/rembg ·
  https://github.com/xinntao/Real-ESRGAN ·
  https://docs.opencv.org/4.14.0/d8/d19/tutorial_stitcher.html ·
  https://www.libvips.org/API/current/libvips-mosaicing.html
- OCR/intelligence: https://github.com/ocrmypdf/OCRmyPDF ·
  https://ocrmypdf.readthedocs.io/en/stable/cookbook.html ·
  https://github.com/RapidAI/RapidOCR ·
  https://github.com/PaddlePaddle/PaddleOCR ·
  https://github.com/tesseract-ocr/tesseract ·
  https://github.com/docling-project/docling ·
  https://github.com/docling-project/docling-mcp ·
  https://github.com/opendatalab/MinerU ·
  https://github.com/VikParuchuri/marker ·
  https://github.com/VikParuchuri/surya · https://github.com/allenai/olmocr
- PDF/forms/redaction: https://github.com/qpdf/qpdf ·
  https://github.com/pikepdf/pikepdf ·
  https://pikepdf.readthedocs.io/en/stable/topics/interactive_forms.html ·
  https://pikepdf.readthedocs.io/en/stable/topics/sanitize.html ·
  https://github.com/pypdfium2-team/pypdfium2 ·
  https://github.com/py-pdf/pypdf · https://github.com/jsvine/pdfplumber ·
  https://poppler.freedesktop.org/ · https://github.com/pymupdf/PyMuPDF ·
  https://www.ghostscript.com/ · https://verapdf.org/home ·
  https://github.com/pdfcpu/pdfcpu ·
  https://github.com/Stirling-Tools/Stirling-PDF ·
  https://github.com/MatthiasValvekens/pyHanko ·
  https://github.com/m32/endesive
- MCP/bridge/deployment: https://github.com/jztan/pdf-mcp ·
  https://github.com/twoer/pdf-toolbox-mcp ·
  https://github.com/azzindani/MCP_Documents ·
  https://github.com/sandraschi/ocr-mcp ·
  https://github.com/nfsarch33/pdf-mcp-server ·
  https://modelcontextprotocol.io/specification/2025-11-25/server/tools ·
  https://modelcontextprotocol.io/specification/2026-07-28/server/tools ·
  https://modelcontextprotocol.io/seps/2663-tasks-extension ·
  https://github.com/go-python/cpy3 ·
  https://github.com/kluctl/go-embed-python ·
  https://github.com/goccy/go-python · https://github.com/moriyoshi/pythago ·
  https://docs.docker.com/engine/security/rootless/ ·
  https://docs.docker.com/reference/compose-file/deploy/
