# remote-mcp Document / Image / PDF Pack — E6 Implementation Plan

- **Version:** v3 (E6 default-lock gate adjudication post-U2.0b)
- **Date:** 2026-12-25 (UTC) / 2026-12-26 (HKT)
- **Owner:** Yiyang
- **Author / Design Authority:** E6 Principal Engineer session (`agy-bridge` on `juju-vm`)
- **Coordinator:** Muse
- **Adjudication Record:** `docs/document-processing-e6-adjudication.md` (§1–§4) + `docs/document-processing-e6-default-lock.md` (Plan v3 default-lock gate)
- **Target Repository:** `~/workspace/dev/repos/remote-mcp` (`github.com/deepyeet/remote-mcp`, `doc-u20b` at `9490ae2` over `origin/main` `73089fe`)
- **Status:** v3 — `U2.0b` PASSED `1799/1800` on `heldout_v2` (spent; never rescore). **Baseline defaults LOCKED; `U2.3` and `U2.4` UNLOCKED** upon `doc-u20b` merge (`M-C1`..`M-C3`). DocAligner enters `U2.3` as `advisory_crosscheck`, Tesseract is default-off opt-in, OCRmyPDF uses `--pdfa-backend internal`, and English KV is locked `en_kv_always_review: true` until compact supplementary gate **`U2.0c`** passes (runs in parallel with `U2.6`, before promotion / `U2.7` Part 2 live `juju-vm` rollout). Assignments de-escalated to Spark-default to protect remaining 5% Gemini weekly quota.

---

## 1. Executive Decision Summary

### 1.1 What Will Be Built

We will extend `remote-mcp` into a **polyglot, local-first document, image, and PDF processing platform** cleanly split into a **native Go control plane (`CGO_ENABLED=0`, Linux-only document pack; cross-platform host pack preserved)** and an **isolated Python/native worker pack** behind a versioned Unix domain socket (UDS) JSON protocol (`proto: 1`).

1. **Go control-plane platform upgrades (zero CGO, zero heavy Go dependencies):**
   - Modular pack/tool registry (`internal/pack`) unifying the existing 36 host tools with opt-in worker packs (`//go:build linux` for `document_pack`; non-Linux stub fails closed if enabled).
   - Full MCP `ToolAnnotations`, strict JSON Schema 2020-12 `OutputSchema` on **all 21 new doc/job tools** (legacy 36 host tools keep `OutputSchema: nil` to avoid breaking tested host shapes), deterministic `tools/list` order, typed `protocol.StructuredError`, multi-image `Images[]`, `ResourceLinks[]`, and `_ack`-safe validation.
   - Explicit split between **`deployment_profile`** (`vm-doc` | `pi-doc` | `off`) and per-principal **`document_access`** (`off` | `read` | `full`) matched against `*server.Caller` using `Caller.Allowed()` semantics (default fail-closed `off`), enforced at both session registration (`Mcp-Session-Id` bound to creating principal; mismatch → `403`) and every `Call()`, always subordinate to `disabled_tools`.
   - **End-to-end binary transfer route `/docstore/v1/artifacts`** (same `server.Auth` boundary as `/desktop/`) paired with `deploy/client.py upload` / `download` subcommands — streaming SHA-256-verified binary ingest/retrieval with zero base64 through model context.
   - **Descriptor-based, race-free host path confinement** via Go stdlib `os.OpenRoot` (`*os.Root`) + `unix.Openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_XDEV, O_NONBLOCK)` for `allowed_roots` ingest and `O_CREAT|O_EXCL` for `export_roots`, plus **per-principal artifact grant ACLs** (`artifact_visibility: "principal"` default).
   - **Durable, crash-recoverable, single-writer job & artifact store** (`internal/jobs`, `internal/artifacts`) using `flock` (`state/.lock`), `temp + fsync(file) + rename(2) + fsync(dir)` atomic JSON records with checksums/quarantine, deterministic 5-step commit order, monotonic `version`, terminal immutability, canonical idempotency hashing, and 4 retention classes + explicit `artifact_manage` erasure.
   - **UDS worker client & router** (`internal/worker`, `internal/docpack`) with `accepted`-frame cancel synchronization, 15s worker heartbeat / 30s read deadline, separate fair `light`/`heavy` queues, and zero-disk password delivery (ephemeral UDS → per-child inherited `os.pipe()` FD).
2. **Curated 21-tool document surface (19 document tools + 2 shared job tools):**
   - Adds `artifact_manage` (`list`/`info`/`delete`/`gc_cache`, `D=T`) to the 18+2 v1 surface for audited erasure of originals/previews without shell access to `<docstore>`.
3. **Isolated Python/native worker pack (Rootless Docker standardized on both `juju-vm` and Pi; multi-arch `amd64`/`arm64`, private local-only builds):**
   - Pinned base image (`@sha256:...`), hash-locked `uv.lock`, SHA-256-verified offline models (`--network=none`, `--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges`), RO `artifacts/` and `models/` mounts, per-child `start_new_session=True` process-group kill on cancel, and license/SBOM `NOTICE` ledger.
4. **Executable Ansible recreation (3 plays: privileged host prereqs, unprivileged `muse` doc-pack deploy, Muse VM client rollout):**
   - Deterministic `docker buildx` tarball + SHA-256 distribution built on `juju-vm` (never building on Pi), preserving existing `tsnet` enrollment and `token_sha256`, verified by clean-VM/snapshot recreation + rollback tests.

### 1.2 Phased Shippable Releases (MVP-First, Security-Gated)

1. **Phase 0 (juju-vm, `uv` venv — STRICTLY synthetic/public fixtures only):** License/provenance ledger (`U0.1`), pre-registered synthetic benchmark corpus & scorer (`U0.2`), complete discriminated JSON Schema 2020-12 tool/op/wire contracts (`U0.3`, hard E6 gate), synthetic risk-retirement prototypes (`U0.4`, E6 gate locking Phase 2 engine defaults). **Private receipts are forbidden in Phase 0 venv.**
2. **Phase 1 (juju-vm, Go control plane + unified client):** Pack registry, annotations, 2020-12 `OutputSchema`, `*Caller` access & session binding (`U1.1`), durable atomic-JSON job/artifact/grant/lifecycle store (`U1.2`), `/docstore/v1/artifacts` transfer route + UDS client + `docpack` handlers + `openat2` roots + sanitized audit (`U1.3`), `deploy/client.py` `upload`/`download` + 57-tool allowlist + stdin/ack/error tests (`U1.4`).
3. **Phase 2 — v1.0 MVP (`juju-vm`, `deployment_profile: vm-doc`):**
   - Rootless Docker worker image, supervisor (`os.pipe` secrets, `accepted` frame, heartbeats), and 3-play Ansible role (`U2.1`).
   - Core MVP tools: Read/inspect/find/search(doc)/extract/render/compare(exact+phash+pdf_diff) (`U2.2`), `scan_process` (`receipt`/`photo`/`form`/`manual`) (`U2.3`), `document_ocr` (OCRmyPDF + RapidOCR + PDF/A + receipt KV) (`U2.4`), `document_transform` + `document_sanitize` (`U2.5`), core `document_pipeline` recipes (`receipt_archive`, `photo_scan`, `searchable_pdf`, `tax_evidence_pack`, `publish_clean`) + review-resume loop (`U2.6`).
   - **Pre-v1.0 MVP Security, Isolation & E2E Gate (`U2.7`):** Mandatory adversarial suite + clean-VM Ansible recreation/rollback + cross-model security review **BEFORE v1.0 ships** (and prerequisite before Yiyang may stage private receipts for blind validation!).
4. **Phase 3 — v1.1 Expansion (`juju-vm`):**
   - `image_process` + `image_stitch` (`U3.1`), `form_inspect` + `form_fill` (CJK Type0 appearances, flat forms, signed-form protection, dual-renderer verify) (`U3.2`), `document_redact` (preview-first fresh-PDF rebuild + full residue proof + preview auto-delete) (`U3.3`), `corpus_ingest` + per-principal FTS5 `trigram` search + remaining recipes (`book_scan`, `stitch_and_ocr`, `form_fill_batch`, `image_batch`, `filing_proposal`) (`U3.4`).
   - **Pre-v1.1 Security & Redaction Sentinel Gate (`U3.5`).**
5. **Phase 4 — v1.2 Pi Rollout & Optional Escalations:**
   - ARM64 image + Pi (`pi-doc`) cgroup/RAM soak gate + service-coexistence proof + Ansible deploy (`U4.1`), optional MCP Resources/Prompts/Tasks adapter (`U4.2`), benchmarked layout escalation evaluation (Docling vs MinerU-basic) (`U4.3`).

### 1.3 Explicit Non-Goals (Not Built in v1)

- **No Go port** of PDF/OCR/CV/ML engines; **no in-process CPython** (`cgo` or embedded interpreter); **no CGO SQLite** (`mattn/go-sqlite3`).
- **No Podman** in v1 (standardized on Rootless Docker across `juju-vm` and Pi).
- **No public OCI image publication** (private local-only builds; public redistribution forbidden without separate AGPL/GPL compliance sign-off).
- **No cloud OCR, cloud LLM, or outbound URL fetching** (`--network=none`, offline models).
- **No digital signing in v1** (verify-only; signing params omitted from schema; signed forms fail-closed refused for MUTATION only — coordinator adjudication per `Q-06`/`M-12`, recorded in U2.2 fix: read ops inspect/find/search/extract/render/compare ALLOW signed documents; `form_fill`/transform/redact/sanitize refuse unless `allow_invalidate_signatures: true`).
- **No in-place overwriting** of originals or existing export destinations; **no black-box "redaction"**; **no XFA filling**; **no generative SR as archival master**.
- **No cross-host transparent worker RPC or VM↔Pi docstore auto-sync** (independent host-local docstores; explicit one-way archive export only).
- **No Docling/MinerU/Marker/Surya/olmOCR, semantic embeddings, LibreOffice, or RAW ingest** in v1.0/v1.1 defaults.
- **No `doc` client subcommand verb** on `mcp`/`vm` in v1 (generic invocation + `client.py upload/download` + stdin JSON suffice).
- **No enabling document tools for `pi-muse2`** (separate instance stays `off`).
- **No dev trees, image builds, or bridges on Pi or retired `juju-wsl`**.

---

## 2. Reconciliation with Current Environment & Codebase Evidence

### 2.1 Environment Reconciliation (2026-12-25 Verified)

| Topic | Research Docs (2026-12-24) | Current Reality (2026-12-25, Verified) | Architectural Consequence |
|---|---|---|---|
| **Project identity** | `pi-muse-mcp` (`ada4f2b`) | **`remote-mcp`** (`github.com/deepyeet/remote-mcp`, `main` `51b82c3`), `/usr/local/bin/remote-mcp`, `~/.config/remote-mcp/config.json`, `~/.local/state/remote-mcp/`. | All packages, systemd units, config paths, and Ansible roles use `remote-mcp`; stale Pi/WSL docs in `README.md` & `deploy/build.sh` cleaned in `U1.1`. |
| **Dev host** | Pi-centered; `juju-wsl` build host | **`juju-vm`**: Hyper-V Ubuntu 24.04 `x86_64`, 8 CPUs, 7.8 GiB RAM (6.6 GiB avail, 0B swap), 59 GB free, Go `1.27.5`, Python `3.12.3`, `/usr/local/bin/uv`, Docker `29.1.3`. **`juju-wsl` retired.** | All dev, CI, multi-arch `docker buildx`, Phase 0, and bridges run on `juju-vm`. Never route work to WSL. |
| **Pi role** | Dev + production | **Services-only** (`deskgw`, `pi-muse`/`pi-muse2`, `slot-sniper`, `torrenter`). Constraints: `aarch64`, 3.7 GiB RAM, SD ~2.4 GB free, `/mnt/expansion/muse` ~19 TB free, rootless Docker, no sudo. | Zero dev trees or image builds on Pi. Ship v1.0/v1.1 on `juju-vm` first; deploy Pi (`pi-doc`) in v1.2 (`U4.1`) via prebuilt ARM64 tarball + Ansible after soak gate. |
| **Container runtime on `juju-vm`** | Assumed rootless Docker ready | **Verified:** `docker info` → `permission denied` on `/var/run/docker.sock`; no rootless Docker/Podman; `bwrap --unshare-net` → `Failed RTM_NEWADDR: Operation not permitted`; cgroup v2 `cpu memory pids` delegated to `user@1000.service`. | Phase 0 synthetic runs use `uv` venv (zero sudo, **no private receipts**). Production container on `juju-vm` uses **Rootless Docker** provisioned via privileged Ansible `play-01-host-prereqs.yml` (owner gate). |
| **Client & aliases** | `pi-mcp` script | Unified `deploy/client.py` + `install_client.py` + `connector.json`; Muse VM aliases `mcp <vm\|pi> <tool> [json]`, `vm <tool> [json]`. | Keep aliases generic (no `doc` verb); extend `deploy/client.py` with `upload`/`download` for `/docstore/v1/artifacts` and 57-tool `ALL_TOOLS`; support stdin JSON for large/sensitive args. |
| **Standing approval** | Not tracked | Names retired `juju-wsl` only. | Owner re-issue for `juju-vm` required before implementation commits/builds. |

### 2.2 Codebase-Verified Corrections & Constraints (`51b82c3`)

1. **`deploy/client.py` timeouts & single-flight mutex:** `opener.open(request, timeout=45)` + 120s daemon socket timeout + single `threading.Lock()` (`M5` no-replay). End-to-end sync budget is strictly `<=25s` from HTTP receipt (cancelling worker on timeout); async `wait_ms <= 20000` (default `0`).
2. **`internal/server/auth.go` `Caller.Identity()` vs `Caller.Allowed()`:** `Identity()` concatenates `node:<name>|user:<login>` when both exist, while `Caller.Allowed()` matches structured `node:`, `user:`, or `tag:` rules. `principal_access` MUST match via `Caller.Allowed()` against `*server.Caller` stored in context, never exact string comparison against `Identity()`.
3. **`mcp.NewStreamableHTTPHandler` `getServer` is per-new-session (verified via `go doc`):** Stateful sessions are required by `deploy/client.py` (`Mcp-Session-Id`). We wrap `StreamableHTTPHandler` with session-binding middleware (`sessionID → principal`, rejecting mismatch with `403`) AND check `document_access` + `disabled_tools` inside both registration and `Call()`.
4. **`internal/mcpserver/server.go` & `server_test.go`:** `ConvertAck` derives `ok` from `result.Error == ""`, and `TestToolResultPreservesStructuredAndTextOnlyClients` requires full JSON in `TextContent`. We add typed `protocol.StructuredError` + `Images[]` + `ResourceLinks[]`, validate non-ack/non-error outputs on the 21 new doc/job tools via `server.AddTool` + `google/jsonschema-go`, leave legacy 36 host tools' `OutputSchema: nil`, and rely on `client.py:present_result()` to strip duplicate text and save images to `/tmp` (`0600`).
5. **Go `1.27.5` stdlib `os.OpenRoot` + `golang.org/x/sys/unix`:** Verified `os.Root` (`openat2`) is in stdlib and `golang.org/x/sys/unix` is already in `go.mod`, enabling zero-dependency race-free descriptor-relative path confinement (`RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_XDEV`).
6. **Deep-dive §0.4 corrections retained:** `pikepdf.pdfa` & `pikepdf.sanitize` default; Ghostscript explicit unmodified fallback only; veraPDF occasional/CI gate; RapidOCR `tiny` hard-forbidden for `ja`/`zh`/`auto`; DocAligner raw heatmap confidence computed by our wrapper; PaperPilot rejected.

---

## 3. Whole-Backlog Architecture

### 3.1 System Diagram

```text
Muse VM (aliases: `vm <tool>`, `mcp <vm|pi> <tool>`; `client.py upload|download`)
  |  Streamable HTTP (/mcp) + Binary Transfer (/docstore/v1/artifacts)
  |  over tsnet (:443 TLS), Bearer SHA-256 + WhoIs allowlist + session-principal binding
  v
remote-mcp (Go static binary, CGO_ENABLED=0, systemd --user; docpack Linux-only)
  |-- internal/server     : strict config, auth (*Caller in ctx), session binding, allowlist audit
  |-- internal/mcpserver  : per-access *mcp.Server, 2020-12 OutputSchema (docpack),
  |                         full ToolAnnotations, StructuredError, _ack, deterministic tools/list
  |-- internal/pack       : unified Pack interface + Registry (HostPack + DocPack) + disabled_tools
  |-- internal/host       : existing 36 native OS tools (cross-platform, unchanged)
  |-- internal/jobs       : single-writer flock + atomic JSON/dir-fsync state machine,
  |                         monotonic version, terminal immutability, canonical idempotency
  |-- internal/artifacts  : content-addressed SHA-256 blobs, per-principal grant ACLs,
  |                         4 retention classes, lineage manifests, quota reaper, /docstore/v1/artifacts
  |-- internal/docpack    : 19 doc + 2 job tools, openat2 allowed_roots/export_roots, router policy
  |-- internal/worker     : UDS 4-byte length-prefixed JSON client, accepted/heartbeat/cancel, fair queues
  |
  |  Unix domain socket ($XDG_RUNTIME_DIR/remote-mcp/worker-sock/doc-worker.sock, 0600)
  v  (sibling systemd --user unit; remote-mcp NEVER touches Docker socket)
remote-mcp-doc-worker (Rootless Docker, --user 0:0 -> host muse, --network=none, --read-only, --cap-drop=ALL)
  |-- supervisor.py       : UDS server, slot admission, pre-cancelled map, accepted frame, 15s heartbeat,
  |                         per-child os.pipe() FD password delivery (zero disk .pw), killpg on cancel
  |-- engines/            : DocQuadNet+DocAligner (ORT), UVDoc (ORT), OpenCV/Pillow/pyvips,
  |                         OCRmyPDF+RapidOCR+Tesseract, pikepdf/qpdf, pypdfium2, pdfplumber,
  |                         pdfcpu (static), ExifTool (stay-open), pyHanko (verify), per-principal FTS5
  +-- Bind mounts         : artifacts/ (RO), models/ (RO), worker-sock/ (RW dir), jobs/ (RW), cache/ (RW)
```

### 3.2 Control-Plane Ownership, State Durability & Trust Boundaries

1. **Single security boundary in Go:** Workers are never exposed as MCP/HTTP servers and never see tokens, `config.json`, `password_refs_file`, or host paths outside mounted `<docstore>`.
2. **Honest authority & trust-domain boundaries:**
   - **Host-tool authority (`B-02`):** Whenever mutating host tools (`exec_command`, `write_file`, etc.) are enabled on an instance, a valid caller holds the OS authority of account `muse`. `document_access: "read"` is a **tool-surface and workflow guardrail**, NOT OS-level tenant isolation unless mutating host tools are also disabled via `disabled_tools`. True multi-tenant isolation (e.g., `pi-muse2`) requires a **separate `remote-mcp` instance, separate `config.json` (`document_pack.enabled: false`), separate worker container, and separate docstore**.
   - **Worker container trust domain (`B-05`):** The sibling Rootless Docker container isolates **untrusted PDF/image parsers from the host OS, host files (`~/.ssh`, `~/.config`, `~/.gemini`), network egress (`--network=none`), and immutable originals/artifacts (RO mounts)**. Passwords are NEVER written to disk — Go sends resolved `password_ref` secrets over UDS inside an ephemeral `secrets` object and `supervisor.py` injects them into the single target worker child via an inherited anonymous `os.pipe()` FD (read once, closed immediately). Active `jobs/<job_id>/` directories are wiped immediately upon promotion/cancel. `cache/` is treated as untrusted (integrity-hashed before reuse). Multi-tenant confidentiality across untrusted principals requires separate worker containers/instances.
3. **Zero-CGO durable Go state (`internal/jobs`, `internal/artifacts`, `M-03`):**
   - **Single-writer exclusion:** Exclusive `flock` on `<docstore>/state/.lock` held for process lifetime (second instance fails startup immediately).
   - **Crash-safe file writes:** Every state JSON write uses `temp (0600)` → `fsync(file)` → `rename(2)` → `fsync(parent_dir)`.
   - **Envelope & corruption handling:** Every record carries `{"schema_version": 1, "version": <uint64>, "crc32": "<hex>", "payload": {...}}`. Corrupt files on startup are moved to `state/corrupt/` and reported in `document_capabilities.warnings` (never silently dropped, never bricking startup).
   - **Progress persistence cap:** In-memory progress updates immediately; disk flushes are coalesced to `<= 1 Hz` (terminal transitions flush synchronously).
   - **Benchmark & migration trigger:** `U1.2` benchmarks startup scan at 10,000 artifacts (acceptance: `<250ms`). Explicit trigger to migrate to `modernc.org/sqlite`: `>25,000` artifacts or `>500ms` startup scan.

### 3.3 Deployment Topology, Data Locality & Docstore Lifecycle

| Dimension | `juju-vm` (`deployment_profile: vm-doc`, **v1.0/v1.1 Primary**) | Pi (`deployment_profile: pi-doc`, **v1.2 Gated**) | `pi-muse2` (`deployment_profile: off`) |
|---|---|---|---|
| **Role** | Dev, CI, multi-arch `docker buildx`, Phase 0 synthetic, **v1.0 MVP & v1.1 Expansion** | Services-only; **v1.2 Pi-local deployment ONLY after `U4.1` ARM64 + cgroup/RAM soak gate** | Unchanged non-doc instance |
| **Arch / Resources** | `linux/amd64`, 8 CPUs, 7.8 GiB RAM, 0B swap, 59 GB free | `linux/arm64`, 4 CPUs, 3.7 GiB RAM, SD ~2.4 GB free, `/mnt/expansion/muse` ~19 TB free | Shares Pi hardware |
| **Container runtime** | **Rootless Docker** (provisioned via Ansible `play-01-host-prereqs.yml`) | **Rootless Docker** (existing user service) | None |
| **Docstore path & quota** | `~/.local/share/remote-mcp/docstore` (`15 GiB` default quota) | `/mnt/expansion/muse/docstore` (`100 GiB` default; **zero SD writes**) | None |
| **Worker caps** | `MemoryMax=3584M`, `CPUQuota=400%`, `TasksMax=256`, `tmpfs /tmp 128M` (OCR temp on disk `jobs/<id>/tmp`) | **Target caps (unverified until `U4.1`):** `MemoryMax=2048M`, `CPUQuota=250%`, `TasksMax=128`, `tmpfs /tmp 128M` | None |
| **Worker slots / threads** | `heavy_slots=1`, `light_slots=2`, `ORT_INTRA_OP_NUM_THREADS=4`, `VIPS_CONCURRENCY=2` | **Target:** `heavy_slots=1`, `light_slots=1`, `ORT_INTRA_OP_NUM_THREADS=2`, `VIPS_CONCURRENCY=1` | None |
| **Docstore relationship** | **Independent host-local docstore** (no VM↔Pi auto-sync; explicit one-way archive export only) | **Independent host-local docstore** | None |

#### End-to-End Transfer Contract (`/docstore/v1/artifacts`, Closes `B-01`)

`remote-mcp` mounts `/docstore/v1/artifacts` on the existing HTTP mux behind the exact same `server.Auth` (Bearer SHA-256 + WhoIs allowlist) as `/mcp` and `/desktop/`:

- **`POST /docstore/v1/artifacts`** (Upload from Muse VM → `juju-vm` or Pi):
  - Headers: `Content-Type: application/octet-stream`, optional `X-Expected-SHA256`, optional `X-Filename` (sanitized label only, never used as filesystem path), optional `X-Retention: origin|ephemeral_sensitive` (default `origin`).
  - Streaming body capped at `max_input_bytes` (default `256 MiB`); hashes on the fly into `ingest-tmp/`, verifies `X-Expected-SHA256` if provided (400 mismatch), enforces per-principal quota admission (`507 Insufficient Storage` / `resource_limit` if over quota), promotes atomically to `artifacts/sha256/<ab>/<hash>`, writes per-principal grant record, returns `201`/`200` JSON `{"ok":true,"artifact_id":"sha256:...","bytes":N,"media_type":"...","deduped":bool}`.
  - Resumable upload for large files (>32 MiB): `POST /docstore/v1/uploads` (create upload session) → `PATCH /docstore/v1/uploads/<id>` (`Content-Range`) → `POST /docstore/v1/uploads/<id>/commit` (SHA-256 verify + atomic promote, 1h TTL on abandoned uploads).
- **`GET /docstore/v1/artifacts/<sha256>`** (Download from `juju-vm` / Pi → Muse VM):
  - Checks calling principal's grant ACL (`403` / `404` without oracle leak if principal lacks grant!).
  - Streams raw bytes with `ETag: "sha256:..."`, `X-Content-SHA256: <hex>`, `Content-Type`, and HTTP `Range` support for resume.
- **Client side (`deploy/client.py`, `U1.4`):**
  - `client.py upload <local_path> [--label NAME]` streams local file over `tsnet` + proxy + surrogate credential to `base_url + "/docstore/v1/artifacts"`, computes local SHA-256 first (`X-Expected-SHA256`), prints JSON `{artifact_id, sha256, bytes, media_type}`.
  - `client.py download <artifact_id> <local_path>` streams to temp file (`0600`), verifies `sha256` matches `<artifact_id>` before atomic `os.replace`, refuses symlinks and existing destinations unless `--overwrite`.
  - Google Drive filing remains outside `remote-mcp` (Muse downloads finished PDFs/manifests to Muse VM and uploads to Drive via Muse's own Drive workflow).

#### Storage Layout, Descriptor Path Safety (`B-06`) & Retention Lifecycle (`M-16`)

```text
<docstore>/                            # 0700 muse:muse (must NOT overlap allowed_roots or export_roots)
  state/
    .lock                              # exclusive flock held by remote-mcp
    jobs/<job_id>.json                 # 0600 atomic JSON+CRC32+dir-fsync
    artifacts/<2hex>/<sha256>.json     # 0600 blob metadata (bytes, media_type, refcount)
    grants/<p_hash>/<sha256>.json      # 0600 per-principal ACL, origin_label, retention, lineage
    tombstones/<p_hash>/<sha256>.json  # 0600 deletion audit/lineage tombstone (no sensitive content)
    idempotency/<p_hash>/<k_hash>.json # 0600 24h idempotency pointer -> job_id + canonical_args_hash
    corrupt/                           # quarantined unreadable state files
  artifacts/                           # MOUNTED READ-ONLY INTO WORKER CONTAINER
    sha256/<2hex>/<64hex>              # 0400 immutable content-addressed blobs
    manifests/<job_id>.json            # 0400 immutable job provenance manifests
  jobs/                                # MOUNTED RW INTO WORKER CONTAINER
    <job_id>/{staging/,tmp/}           # wiped immediately on promote/fail/cancel
  cache/                               # MOUNTED RW INTO WORKER CONTAINER (untrusted, quota+LRU)
    renders/                           # integrity-hashed cached page renders
    corpus_<p_hash>.sqlite             # Phase 3 per-principal FTS5 WAL index
  models/                              # MOUNTED READ-ONLY INTO WORKER CONTAINER
    MANIFEST.sha256                    # pinned model paths, URLs, SHA-256, license
    {docaligner,docquadnet,uvdoc,rapidocr,fonts}/
  ingest-tmp/                          # Go-only (NOT mounted in worker); same FS as artifacts/
```

- **Descriptor-based `allowed_roots` ingest:** Startup opens each root via `os.OpenRoot(root)`. Config rejects `/` or any root that is an ancestor of (`$HOME/.ssh`, `$HOME/.config`, `$HOME/.gemini`, `/etc`, `/proc`, `/sys`, `/dev`) — explicitly forbidding `$HOME` itself — and rejects any overlap with `docstore_dir` or `export_roots`. On ingest, Go opens the relative path via `unix.Openat2(rootfd, rel, &unix.OpenHow{Flags: O_RDONLY|O_NONBLOCK|O_CLOEXEC, Resolve: RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS|RESOLVE_NO_XDEV})`, validates `fstat` (`IsRegular()`, `Size <= max_input_bytes`, `Nlink == 1` unless `allow_hardlinks: true`), and hashes/copies **from that exact FD**. Errors return `path_outside_roots` without echoing resolved paths.
- **Descriptor-based `export_roots` export:** Separate config list `export_roots` (default `[]` = disabled). Exports open via `unix.Openat2(rootfd, rel, RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS|RESOLVE_NO_XDEV)` with `O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW` (`0600`) — race-free, fails closed with `output_exists`.
- **Per-principal artifact ACL & 4 retention classes:**
  - `artifact_visibility`: `"principal"` (default; knowing a `sha256:...` never grants read without a grant record under `state/grants/<p_hash>/`) or `"instance"` (explicit opt-in for single-owner instances).
  - Retention classes:
    1. `read_cache` (path-based read tool ingest): 1h TTL, auto-reaped; keeps read tools non-retaining.
    2. `ephemeral_sensitive` (redaction previews, review overlays): 1h TTL; redaction `apply` immediately hard-deletes consumed preview.
    3. `derivative` (job outputs): configurable TTL (default 7d) or pinned via `artifact_manage`.
    4. `origin` (uploaded/mutating-tool inputs): never auto-deleted; erasable via explicit `artifact_manage(action="delete", artifact_id=..., confirm_artifact_id=...)` which deletes the principal grant, writes a content-free tombstone, and unlinks the blob if `refcount == 0`.
  - Quota admission runs before ingest/job submission (`resource_limit` when principal/docstore quota reached). Offline backup/restore: `tar` of `state/` + `artifacts/` with `remote-mcp` stopped (or after acquiring `state/.lock`), tested in `U1.2`.

### 3.4 Config Surface, Validation Bounds, Ansible Recreation & Rollback

#### Config Schema (`~/.config/remote-mcp/config.json`, `0600`, `DisallowUnknownFields`)

Existing configs remain 100% valid (`document_pack` omitted = disabled):

```json
{
  "token_sha256": "...",
  "allowed_callers": ["node:muse-vm.tail1d4696.ts.net"],
  "audit_log": "/home/muse/.local/state/remote-mcp/audit.jsonl",
  "disabled_tools": ["gpu_status", "docker_ps", "docker_logs", "docker_stats", "docker_inspect", "docker_control"],
  "desktop_socket": "/run/user/1000/deskgw.sock",
  "document_pack": {
    "config_version": 1,
    "enabled": true,
    "deployment_profile": "vm-doc",
    "default_document_access": "off",
    "loopback_document_access": "off",
    "principal_access": [
      {"match": "node:muse-vm.tail1d4696.ts.net", "access": "full"}
    ],
    "artifact_visibility": "principal",
    "worker_socket": "/run/user/1000/remote-mcp/worker-sock/doc-worker.sock",
    "docstore_dir": "/home/muse/.local/share/remote-mcp/docstore",
    "allowed_roots": ["/home/muse/workspace/doc-inbox"],
    "export_roots": ["/home/muse/workspace/doc-export"],
    "allow_hardlinks": false,
    "password_refs_file": "/home/muse/.config/remote-mcp/doc-passwords.json",
    "max_input_bytes": 268435456,
    "max_docstore_bytes": 16106127360,
    "max_principal_bytes": 16106127360,
    "max_job_output_bytes": 536870912,
    "read_cache_ttl_minutes": 60,
    "ephemeral_sensitive_ttl_minutes": 60,
    "derivative_ttl_hours": 168,
    "job_ttl_hours": 72,
    "heavy_slots": 1,
    "light_slots": 2,
    "max_light_queue": 16,
    "max_heavy_queue": 16,
    "sync_timeout_ms": 25000,
    "max_wait_ms": 20000,
    "allow_ghostscript_fallback": true,
    "enable_docling": false,
    "enable_mineru": false,
    "enable_semantic_search": false,
    "enable_url_fetch": false
  }
}
```

**Fail-closed config validation (`M-23`):**
- On non-Linux OS: `document_pack.enabled == true` fails startup (`m-06`).
- `config_version == 1`; `deployment_profile ∈ {"vm-doc","pi-doc","off"}`; `default_document_access`, `loopback_document_access`, and each `principal_access[].access ∈ {"off","read","full"}`; each `principal_access[].match` uses exact `node:<name>|user:<login>|tag:<tag>` syntax validated identically to `allowed_callers` (first match wins, or highest-specificity? **Explicit rule: evaluate rules in order; if multiple match, take the most restrictive or first-match — choose deterministic `first-match` with startup warning/error on duplicate `match` keys!**).
- Numeric ranges: `heavy_slots ∈ [1,2]`, `light_slots ∈ [1,4]`, `max_light_queue ∈ [1,64]`, `max_heavy_queue ∈ [1,64]`, `sync_timeout_ms ∈ [1000,25000]`, `max_wait_ms ∈ [0,20000]`, `max_input_bytes ∈ [1 MiB, 512 MiB]`, `max_docstore_bytes >= 512 MiB`, `max_principal_bytes <= max_docstore_bytes`, `max_job_output_bytes ∈ [16 MiB, 1 GiB]`.
- Path hygiene: `worker_socket` absolute and `len(worker_socket) <= 100` (POSIX `sun_path` 108-byte limit); `docstore_dir`, `allowed_roots`, `export_roots` all absolute, duplicate-free, non-symlink directories, mutually non-overlapping (none may be ancestor/descendant of another), and none may be `/` or an ancestor of `$HOME/.ssh`, `$HOME/.config`, `$HOME/.gemini`, `/etc`, `/proc`, `/sys`, `/dev`.
- `password_refs_file`: if set, `lstat` must be regular file (non-symlink), owned by `os.Geteuid()`, mode `0600`.
- Worker capability cross-check: on `hello_ack`, mismatches between enabled config flags and worker capabilities surface in `document_capabilities.warnings` and fail targeted calls with `missing_dependency`.

#### Executable Ansible Recreation (Rootless Docker, 3 Plays, Closes `B-09` & `Q-01`)

Deliverables under `deploy/doc-worker/` and `deploy/ansible/`:
1. **`deploy/doc-worker/Dockerfile`:** Multi-arch (`linux/amd64`, `linux/arm64`), base `python:3.12-slim-bookworm@sha256:...`, pinned Debian deps (`libvips42`, `libheif1`, `libde265-0`, `tesseract-ocr` + `jpn`/`jpn-vert`/`chi-sim`/`chi-tra`/`eng`, `poppler-utils`, `libimage-exiftool-perl`; **NO `libx265`, NO ImageMagick loader**), build arg `INCLUDE_GHOSTSCRIPT=1` (private local build default; `0` for AGPL-free build), static `pdfcpu` verified by SHA-256 per `TARGETARCH`, hash-locked `uv.lock`, embedded `NOTICE` + `sbom.spdx.json`. Built **only on `juju-vm`** via `docker buildx`, exported as OCI tarball + `.sha256` (zero public registry, zero building on Pi).
2. **`play-01-host-prereqs.yml` (privileged `become: true`, Owner Gate):** Installs `uidmap`, `slirp4netns`, `docker-ce-rootless-extras`; configures `/etc/subuid` & `/etc/subgid` for `muse`; writes `/etc/systemd/system/user@.service.d/delegate.conf` (`Delegate=cpu cpuset io memory pids`) + `daemon-reload`; enables `loginctl enable-linger muse`; installs SHA-256-verified `/usr/local/bin/remote-mcp`.
3. **`play-02-doc-pack-user.yml` (unprivileged `muse`, zero sudo):** Idempotently runs `dockerd-rootless-setuptool.sh install`; creates `<docstore>` (`0700`) and `$XDG_RUNTIME_DIR/remote-mcp/worker-sock/` (`0700`); copies + SHA-256-verifies + `docker load`s pinned worker image tarball (retaining previous digest as `rollback`); runs `fetch_models.py --verify` into `<docstore>/models/`; renders `~/.config/systemd/user/remote-mcp-doc-worker.service` (`After=docker.service`, `Requires=docker.service`, `Environment=DOCKER_HOST=unix://%t/docker.sock`, `ExecStartPre=-/usr/bin/docker rm -f remote-mcp-doc-worker`, `ExecStartPre=/bin/rm -f %t/remote-mcp/worker-sock/doc-worker.sock`, `--user 0:0` [rootless maps `0:0` → host `muse:muse`], `--network=none`, `--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges`, `--tmpfs /tmp:rw,noexec,nosuid,size=128m`, `-v <docstore>/artifacts:/docstore/artifacts:ro`, `-v <docstore>/models:/docstore/models:ro`, `-v <docstore>/jobs:/docstore/jobs:rw`, `-v <docstore>/cache:/docstore/cache:rw`, `-v %t/remote-mcp/worker-sock:/run/worker-sock:rw`); updates `config.json` (`0600`, preserving existing `token_sha256` and `~/.local/state/remote-mcp/tsnet` — never touches `TS_AUTHKEY`); restarts services; runs live smoke + bind-mount UID/mode (`1000:1000`, `0600`) + empty-network verification.
4. **`play-03-client-rollout.yml` (Muse VM):** Atomically runs `deploy/install_client.py` updating `client.py` + explicit per-instance `connector.json`.
5. **Compatibility & Rollback Matrix (`M-17`):**
   - **Rollout order:** (1) Worker container (`proto: 1` backward-compatible) → (2) `remote-mcp` server + `config.json` → (3) `deploy/client.py` + `connector.json`. Old 36-tool client continues working seamlessly against the new server throughout rollout.
   - **Rollback order:** (1) Roll back `connector.json` (if tools removed) → (2) Roll back `remote-mcp` binary + `config.json` → (3) Repin previous `worker_image_digest` & restart worker.
   - **State schema forward-tolerance:** Within `state_schema_version == 1`, state JSON readers tolerate additive optional fields (preserving them or defaulting safely) so rolling back a minor v1.x binary never bricks an existing docstore. Flipping `document_pack.enabled: false` cleanly restores baseline 30/36 host tools.

---

## 4. Tool Surface Contract

### 4.1 Per-Instance Tool Counts (`m-02`) & Finalized 21-Tool Inventory (19 Doc + 2 Job)

| Instance / Artifact | Host Tools | Doc Pack Tools | Total Advertised / Allowed | Notes |
|---|---:|---:|---:|---|
| Host pack codebase total | 36 | 0 | 36 | Unchanged cross-platform host pack |
| `deploy/client.py` `ALL_TOOLS` | 36 | 21 | **57** | Client superset; per-instance `connector.json` picks subset |
| `juju-vm-mcp` (`vm-doc`, `access: full`) | 30 | 21 | **51** | 6 gpu/docker host tools disabled; MVP v1.0 enables first 14 doc/job tools (`44` total), v1.1 enables all 21 (`51`) |
| `juju-vm-mcp` (`access: read`) | 30 | 9 | **39** | Read-only doc tools + `job_status` (host tools unchanged unless also in `disabled_tools`) |
| `pi-muse` (v1.0/v1.1) | 36 | 0 | **36** | Unchanged until `U4.1` v1.2 Pi rollout |
| `pi-muse` (v1.2, `pi-doc`, `access: full`) | 36 | 21 | **57** | Only after `U4.1` soak gate |
| `pi-muse2` (`deployment_profile: off`) | per config | 0 | unchanged | Separate instance; document pack disabled |

Deterministic `tools/list` order: existing 36 host tools in current order, followed by these 21 tools in fixed tier order (`introspect` → `locate` → `read` → `process` → `corpus` → `manage` → `jobs`).

**Annotation Key (`M-02` honest semantics):** `R` = `readOnlyHint`, `D` = `destructiveHint`, `I` = `idempotentHint`, `O` = `openWorldHint`.
- Read tools ingest host paths only into 1h ephemeral `read_cache` (non-retaining) → `R=T, D=F, I=T, O=F`.
- Async mutating tools have optional `idempotency_key` → **`I=F`** (safe to retry ONLY when caller supplies `idempotency_key`, stated in descriptions).
- `artifact_manage` supports `delete` → **`D=T`**.
- `O=F` everywhere (URL fetch disabled).

| # | Tier | Tool Name | Release | Mode | Access | R / D / I / O | Key Inputs | Key Outputs (Top-Level Scalars + Structured) | Stories |
|---|---|---|---|---|---|---|---|---|---|
| 1 | Introspect | `document_capabilities` | v1.0 | sync | `read`, `full` | T / F / T / F | `include_models?`, `include_licenses?` | `worker_ok`, `deployment_profile`, `arch`, `document_access`, `image_digest`, `heavy_slots`, `light_slots`, `engines[]`, `models[]`, `limits{}`, `warnings[]` *(no host paths)* | US-14 |
| 2 | Introspect | `document_inspect` | v1.0 | sync | `read`, `full` | T / F / T / F | `source`, `password_ref?` | `artifact_id`, `media_type`, `bytes`, `page_count`, `doc_class`, `encrypted`, `has_forms`, `has_xfa`, `has_signatures`, `has_hidden_text`, `recommended_route`, `pages_summary[]`, `metadata{}`, `content_warning`, `warnings[]` | US-07,10,14 |
| 3 | Locate | `document_find` | v1.0 | sync | `read`, `full` | T / F / T / F | `source`, `query`, `mode` (`text\|regex\|pii\|field`), `pages?`, `max_hits?`, `password_ref?` | `artifact_id`, `hit_count`, `unusable_pages[]`, `hits[{page, bbox, ref, match_preview (PII-masked!), rule_id?}]`, `content_warning`, `truncated` (RE2 linear-time regex, <=256 chars) | US-04,07,10 |
| 4 | Locate | `document_search` | v1.0 (doc) / v1.1 (corpus) | sync | `read`, `full` | T / F / T / F | `scope` (`document\|corpus`), `source?`, `query`, `hidden_text_policy?` (`strip_and_flag\|include_flagged`), `limit?`, `cursor?` | `hit_count`, `corpus_coverage_pct?`, `unusable_pages[]`, `hidden_text_findings[]`, `results[{artifact_id, page, bbox, section?, excerpt, basis, confidence_summary, ref}]`, `content_warning`, `truncated`, `next_cursor?` | US-02,04,07,12 |
| 5 | Read | `document_extract` | v1.0 | sync | `read`, `full` | T / F / T / F | `source`, `pages?`, `region?`, `ref?`, `include[]`, `format` (`json\|markdown\|rows`), `hidden_text_policy?`, `max_bytes?`, `cursor?`, `password_ref?` | `artifact_id`, `extracted_pages`, `basis`, `confidence_summary`, `content_warning`, `hidden_text_findings[]`, `document_map?` (>10 pages unscoped), `blocks[]`, `tables[]`, `output_artifact_id?`, `truncated`, `next_cursor?` | US-01,04,07 |
| 6 | Read | `document_render` | v1.0 | sync | `read`, `full` | T / F / T / F | `source`, `pages?`, `ref?`, `region?`, `dpi?` (cap 300; default 150), `contact_sheet?`, `max_images?` (cap 4), `password_ref?` | `artifact_id`, `rendered_count`, `total_image_bytes` (cap **2.4 MiB** raw), `render_artifact_ids[]` + up to 4 MCP `ImageContent` blocks + `ResourceLink`s | US-07,09,13 |
| 7 | Read | `document_compare` | v1.0 | sync | `read`, `full` | T / F / T / F | `sources[]` (**2..8** max sync), `mode` (`exact_phash\|pdf_diff\|both`) | `relation` (`exact_duplicate\|near_duplicate\|same_template\|modified\|unrelated`), `similarity`, `basis`, `pairs[]`, `page_diffs[]`, `diff_artifact_id?` *(OCR/KV `same_purchase_pair` runs async via pipeline)* | US-03,08 |
| 8 | Read | `form_inspect` | v1.1 | sync | `read`, `full` | T / F / T / F | `source`, `detect_flat_labels?`, `verify_signatures?`, `password_ref?` | `artifact_id`, `form_type` (`acroform\|xfa\|hybrid_xfa\|flat\|none`), `has_xfa`, `has_signatures`, `docmdp_restricted`, `has_js_calculations`, `field_count`, `fields[]`, `signatures[]`, `content_warning` | US-09 |
| 9 | Process | `scan_process` | v1.0 | async | `full` | F / F / **F** / F | `sources[]`, `profile` (`receipt\|photo\|form\|manual`; `book` v1.1), `variants[]`, `dewarp` (`auto\|off\|force`), `assemble_pdf?`, `quad_overrides?`, `idempotency_key?`, `wait_ms?` | `job_id`, `state`, `output_artifact_id?`, `variant_artifact_ids{}`, `review_count`, `needs_review`, `review_items[]`, `confidence_summary` | US-01,05,06,13 |
| 10 | Process | `image_process` | v1.1 | async | `full` | F / F / **F** / F | `sources[]`, `ops[]` (discriminated `oneOf`), `preserve_icc?`, `idempotency_key?`, `wait_ms?` | `job_id`, `state`, `processed_count`, `failed_count`, `outputs[]`, `manifest_artifact_id?` | US-03,11 |
| 11 | Process | `image_stitch` | v1.1 | async | `full` | F / F / **F** / F | `sources[]` (2..20), `mode` (`long_receipt\|document_tile\|panorama`), `ordered?`, `engine` (`constrained\|opencv_scans`), `idempotency_key?`, `wait_ms?` | `job_id`, `state`, `output_artifact_id?`, `seam_count`, `max_seam_error_px`, `needs_review`, `alignment_report{}`, `review_overlay_artifact_id?` | US-05 |
| 12 | Process | `document_ocr` | v1.0 | async | `full` | F / F / **F** / F | `source`, `languages[]`, `engine` (`auto\|rapidocr_small\|rapidocr_medium\|tesseract`), `mode` (`skip_text\|redo_ocr\|force_ocr`), `output_type` (`pdfa-2b\|pdf`), `sidecars[]`, `extract_kv?` (`none\|receipt`), `idempotency_key?`, `wait_ms?` | `job_id`, `state`, `output_artifact_id?`, `pdfa_verdict`, `confidence_summary`, `needs_review`, `sidecar_artifact_ids{}`, `extracted_fields?` (card digits masked), `content_warning`, `review_items[]` | US-01,06,12 |
| 13 | Process | `document_transform` | v1.0 | async | `full` | F / F / **F** / F | `sources[]`, `ops[]` (discriminated `oneOf`), `password_ref?`, `dry_run?`, `export_path?` (confined to `export_roots`, `O_CREAT\|O_EXCL`), `idempotency_key?`, `wait_ms?` | `job_id`, `state`, `dry_run`, `output_artifact_id?`, `exported_path?`, `page_count_before`, `page_count_after`, `bytes_before`, `bytes_after`, `op_report[]` | US-02,08 |
| 14 | Process | `form_fill` | v1.1 | async | `full` | F / F / **F** / F | `source`, `values{}` or `template_artifact_id`+`records[]`, `appearance_strategy` (`auto_cjk\|overlay_flatten\|need_appearances`), `flatten?`, `allow_invalidate_signatures?` (default **false**), `render_verify?` (default true), `password_ref?`, `idempotency_key?`, `wait_ms?` | `job_id`, `state`, `output_artifact_id?`, `unflattened_artifact_id?`, `verify_render_artifact_id?`, `verify_passed`, `filled_count`, `missing_fields[]`, `unmapped_glyphs[]`, `needs_review`, `warnings[]` | US-09 |
| 15 | Process | `document_redact` | v1.1 | async | `full` | F / F / **F** / F | `source`, `mode` (`preview\|apply`), `targets[]` (discriminated `oneOf`), `preview_artifact_id?` (required for `apply` unless `explicit_bboxes_only: true`), `scope` (`affected_pages\|all_pages`), `dpi?` (default 300), `re_ocr?`, `idempotency_key?`, `wait_ms?` | `job_id`, `state`, `mode`, `output_artifact_id?`, `preview_artifact_id?`, `preview_deleted?`, `redacted_regions`, `verification_passed`, `verification_report{}` (fails closed on residue) | US-10 |
| 16 | Process | `document_sanitize` | v1.0 | async | `full` | F / F / **F** / F | `source`, `strip[]`, `dry_run?`, `idempotency_key?`, `wait_ms?` | `job_id`, `state`, `output_artifact_id?`, `removed_counts{}`, `remaining_warnings[]` (explicit note: sanitize ≠ redaction) | US-10 |
| 17 | Process | `document_pipeline` | v1.0 (5 core) / v1.1 (all 10) | async | `full` | F / F / **F** / F | `recipe` (discriminated `oneOf` params), `inputs[]`, `params?`, `resume_from_job?`, `overrides?`, `idempotency_key?`, `wait_ms?` | `job_id`, `state`, `recipe`, `partial`, `output_artifact_id?`, `manifest_artifact_id?`, `contact_sheet_artifact_id?`, `steps_done`, `steps_total`, `needs_review`, `review_items[]` | US-01,02,04,13,14 |
| 18 | Corpus | `corpus_ingest` | v1.1 | async | `full` | F / F / **F** / F | `sources[]` (artifacts or Go-validated `allowed_roots`), `ocr_as_needed?`, `time_budget_ms?`, `cursor?`, `idempotency_key?`, `wait_ms?` | `job_id`, `state`, `snapshot_id`, `indexed_count`, `skipped_count`, `error_count`, `corpus_coverage_pct`, `unindexed_reasons{}`, `next_cursor?` | US-03,04,12 |
| 19 | Manage | `artifact_manage` | v1.0 | sync | `full` | F / **T** / T / F | `action` (`list\|info\|delete\|gc_cache`), `artifact_id?`, `confirm_artifact_id?` (required for `delete`), `retention_filter?`, `limit?`, `cursor?` | `action`, `artifact_id?`, `deleted?`, `blob_unlinked?`, `freed_bytes?`, `docstore_used_bytes`, `docstore_quota_bytes`, `artifacts[]?` | US-10,14 |
| 20 | Jobs | `job_status` | v1.0 | sync | `read`, `full` | T / F / T / F | `job_id?`, `wait_ms?` (0..20000), `state_filter?`, `limit?` | Single: `job_id`, `state`, `version`, `tool`, `done`, `total`, `stage`, `partial`, `output_artifact_id?`, `manifest_artifact_id?`, `needs_review`, `review_count`, `outputs[]`, `review_items[]`, `error?`. List: `jobs[]`. | All async, US-13,14 |
| 21 | Jobs | `job_cancel` | v1.0 | sync | `full` | F / F / T / F | `job_id`, `reason?` | `job_id`, `state`, `already_terminal`, `killed_worker_pg` | US-14 |

### 4.2 Canonical Coordinate Systems, Cursors, Envelope, Errors & `_ack` Contract (`B-03`, `B-10`, `m-03`–`m-05`)

1. **Canonical Coordinate Systems (frozen across every schema & tool):**
   - **Images:** EXIF-orientation-normalized pixel space, top-left origin `(0, 0)`, rect `[x0, y0, x1, y1]` (`0 <= x0 < x1 <= width`), quad clockwise `[[x_tl,y_tl],[x_tr,y_tr],[x_br,y_br],[x_bl,y_bl]]`.
   - **PDFs:** Visible post-`/Rotate` `CropBox` top-left origin in PDF points (`1/72 in`), rect `[x0, y0, x1, y1]` (`0 <= x0 < x1 <= display_width_pt`). Worker translates internally to/from raw bottom-left unrotated PDF user space.
   - **Pages:** 1-indexed everywhere (`1..page_count`); range grammar `^[0-9]+(-[0-9]*)?(,[0-9]+(-[0-9]*)?)*$`.
2. **Versioned Opaque `cursor` and `ref` Tokens (`m-05`):**
   - Format: `v1:<base64url(JSON)>` where payload carries `{v: 1, kind: "extract"|"search"|"corpus"|"hit_ref", artifact_id?, snapshot_id?, page?, bbox?, offset?, exp}`.
   - Go/worker validates `v == 1`, `exp > now`, principal ACL on `artifact_id`, and matching `snapshot_id`; expired or snapshot-mismatched tokens fail cleanly with `error_code: "cursor_stale"`.
3. **Structured Output Envelope & `confidence_summary` (`m-03`, `m-04`):**
   - No raw hostnames or host docstore paths in outputs or `review_items`. `executed_on` reports `{"deployment_profile": "vm-doc", "arch": "amd64"}` only. `review_items[]` carries `overlay_artifact_id` (`sha256:...`), never a host path.
   - Replace ambiguous single confidence numbers with `confidence_summary: {"stage": "...", "calibration_status": "calibrated"|"uncalibrated", "score": 0.0..1.0, "components": {...}}` plus calibrated boolean `needs_review`.
   - Every text-bearing tool output carries `content_warning: "untrusted_document_text"` (including metadata, bookmarks, annotations, form values, EXIF, filenames, excerpts).
4. **Exact `protocol.Result` / `StructuredError` / `Convert` / `ConvertAck` / `client.py` Wire Contract (`B-03`):**
   - `protocol.Result` adds `Images []Image`, `ResourceLinks []ResourceLink`, and `StructError *StructuredError` (`{error_code, error, hint?, next_action?, retry_after_ms?, needs_input?}`).
   - `Convert(result)`:
     - `StructError != nil` → `IsError = true`, serializes `{"ok": false, ...StructError}` into BOTH `StructuredContent` AND a single `TextContent` (`client.py:present_result()` strips the exact duplicate text, preserving `structuredContent` + `isError: true`).
     - Legacy `Error != ""` → unchanged (preserves `TestToolResultPreservesStructuredAndTextOnlyClients`).
     - Success → `IsError = false`, `StructuredContent = Data`, `TextContent = string(Data)`, plus `ImageContent` for `Image` and each `Images[i]`, plus `ResourceLink` items.
   - `ConvertAck(result)`:
     - `isErr := result.Error != "" || result.StructError != nil`; `ack["ok"] = !isErr`.
     - When `StructError != nil`: projects `error_code`, `error`, `hint`, `next_action`, `retry_after_ms` as top-level ack scalars (`IsError: true`) so `_ack: true` NEVER reports `ok: true` on error!
     - Projects `image_count` and `resource_link_count` when `>0`.
   - Schema validation in `mcpserver.New`: uses `server.AddTool` + `google/jsonschema-go` to validate `InputSchema` (allowing `_ack`) on all tools, and validates `StructuredContent` against `OutputSchema` on `!ack && !out.IsError && spec.OutputSchema != nil` (all 21 doc/job tools have strict 2020-12 `OutputSchema`; legacy 36 host tools keep `OutputSchema: nil`).
   - Stable `error_code` enum: `encrypted_pdf`, `password_required`, `password_wrong`, `xfa_form`, `signed_form_protected`, `unsupported_format`, `missing_dependency`, `model_missing`, `low_confidence_review`, `no_document`, `output_exists`, `path_outside_roots`, `queue_full`, `worker_unavailable`, `worker_crashed`, `worker_restarted`, `resource_limit`, `budget_exceeded`, `timeout`, `cancelled`, `validation_failed`, `redaction_residue`, `form_field_unknown`, `form_value_invalid`, `unmapped_glyphs`, `signature_invalid`, `duplicate_of`, `cursor_stale`, `needs_input`.

### 4.3 Job State Machine, Canonical Idempotency & Multi-Record Commit Protocol (`B-04`)

- **States:** `queued` → `working` → `{completed, failed, cancelled}` (no hanging `input_required` state; missing inputs fail fast with `state: "failed"`, `error_code: "needs_input" | "password_required"`). Review-needed and partial-batch completions are `state: "completed"` with `needs_review: true` / `partial: true`.
- **Transitions & Terminal Immutability:** All transitions serialize under `jobs.Manager` mutex and increment `version uint64`:
  - `queued → working` (worker sent `accepted` frame)
  - `queued → cancelled` (cancel before dispatch; marks `pre_cancelled`)
  - `working → completed` (after full 5-step commit succeeds)
  - `working → failed` (worker error, timeout, crash, promotion failure, export failure, or startup recovery `worker_restarted`)
  - `working → cancelled` (caller `job_cancel` or client disconnect on sync call; sends `cancel` frame + `killpg`, discards any late worker response)
  - `{completed, failed, cancelled}` → **immutable** (`job_cancel` on terminal returns `already_terminal: true` with existing state).
- **Canonical Idempotency Hashing:**
  - Key scope: `(principal, tool, idempotency_key)` with 24h TTL.
  - Canonical args hash: strip `_ack`, `wait_ms`, `idempotency_key`; resolve every host-path `source` to its content `artifact_id` (`sha256:...`) before hashing; deduplicate and lex-sort order-insensitive arrays (`include`, `strip`, `variants`, `sidecars`, `languages`); serialize with deterministic sorted JSON keys → SHA-256.
  - Same key + same canonical hash returns existing `job_id` (even across retries with different `wait_ms`); same key + different canonical hash fails with `validation_failed`.
- **Crash-Safe 5-Step Commit Ordering & Recovery:**
  - *On Submit:* (1) Write `state/jobs/<job_id>.json` (`state: "queued"`, `fsync(file)+rename+fsync(dir)`) → (2) Write `state/idempotency/<p_hash>/<k_hash>.json` pointing to `job_id`.
  - *On Completion:* (1) Promote verified blobs into `artifacts/sha256/<ab>/<hash>` (idempotent content-addressed) → (2) Write `state/artifacts/` + `state/grants/<p_hash>/` records → (3) Write immutable `artifacts/manifests/<job_id>.json` → (4) If `export_path` requested, write via `openat2` `O_CREAT|O_EXCL` inside `export_roots` (if this fails, abort to `failed{code:"output_exists"}`) → (5) **Commit point:** write `state/jobs/<job_id>.json` (`state: "completed"`, `version++`, `fsync(file)+rename+fsync(dir)`) → (6) Wipe `jobs/<job_id>/`.
  - *On Startup Recovery:* Scan `state/jobs/` + `state/idempotency/`: prune idempotency pointers whose `job_id` is missing; transition any `queued`/`working` job to `failed{code:"worker_restarted", retryable:true}` and wipe its `jobs/<job_id>/`; sweep orphan `.tmp` files and unreferenced blobs during GC.

### 4.4 Client Alias (`mcp` / `vm`) Ergonomics & Transfer UX (`M-19`)

- Keep `mcp <vm|pi> <tool> [json]` and `vm <tool> [json]` generic in v1 (no `doc` alias subcommand).
- Safe invocation for large/sensitive payloads (form values, redaction targets, batch arrays): document and test stdin JSON (`--arguments-stdin` / heredoc) so payloads never appear in shell history or `/proc/<pid>/cmdline`.
- File transfer uses `client.py upload <local_path>` → `artifact_id` and `client.py download <artifact_id> <local_path>` (also usable via `mcp`/`vm` wrapper if exposed later).
- Remind callers in tool descriptions that `deploy/client.py` holds a single-flight daemon mutex, so `wait_ms=0` + short `job_status` polls avoid blocking concurrent `vm` calls.

---

## 5. Worker Protocol and Engine Registry / Router Design

### 5.1 Wire Protocol (UDS Length-Prefixed JSON v1, Closes `M-04`)

- **Socket:** `$XDG_RUNTIME_DIR/remote-mcp/worker-sock/doc-worker.sock` (`0600` inside `0700` dir bind-mounted at `/run/worker-sock/`).
- **Framing:** `[4-byte big-endian uint32 length][UTF-8 JSON]`, `MAX_FRAME_BYTES = 4 MiB`, exact `proto == 1` checked on `hello` (mismatch fails closed).
- **Connection model:** Short-lived connections for `hello`, `health`, `cancel`; one dedicated connection per in-flight operation (`request` → `accepted` → `0..200` `progress`/`heartbeat` frames → `1` terminal `response` frame).
- **Cancel-race & hang elimination:**
  1. Immediately upon spawning/assigning a child worker and recording its PGID, `supervisor.py` sends `{"type":"accepted","request_id":"...","slot":"light|heavy"}`.
  2. If `cancel` arrives BEFORE `request` registers, `supervisor.py` inserts `request_id` into a 60s `pre_cancelled` map so the request is immediately rejected as `cancelled` without ever spawning a child.
  3. While working, supervisor/child emits a `heartbeat` (or `progress`) frame at least every **15 seconds** (progress rate-capped at `<=2 Hz`, max `200` frames/job). Go enforces a **30-second socket read deadline** on async ops (and end-to-end `sync_timeout_ms <= 25s` on sync ops) so a wedged/dead supervisor is detected in <=30s, not at a 30-minute job timeout!
  4. Hard payload caps: `response.data <= 1 MiB`, `produced_files <= 256` files and `<= max_job_output_bytes` (`512 MiB` default) total.
- **Zero-disk password delivery (`B-05`):**
  - Go resolves `password_ref` from `password_refs_file` (`0600`) and includes `"secrets": {"pdf_password": "..."}` in the UDS `request` frame (marked non-loggable; zeroed/dropped immediately).
  - `supervisor.py` opens an anonymous `os.pipe()`, passes the read FD to the single target worker child via `pass_fds=(r_fd,)` with env var `REMOTE_MCP_SECRET_FD=<fd>`, writes the secret JSON and closes the write end; the child reads once and closes `r_fd` immediately. **Zero `.pw` files ever touch the filesystem.**

### 5.2 Worker Process Isolation & Per-Op Resource Policy (`M-05`, `M-21`)

| Pool / Op Class | Concurrency & Queue | Thread / Memory Env (VM vs Pi Target) | Child Recycle & Temp Policy |
|---|---|---|---|
| **`light` pool** (`inspect`, `find`, `search`, `extract`, `render`, `compare`, `form_inspect`, `sanitize`, light `transform`) | VM: 2 slots, queue 16; Pi target: 1 slot, queue 16; round-robin principal fairness | `OMP=1`, `OPENBLAS=1`, `MKL=1`, `ORT_INTRA_OP=2`, `VIPS_CONCURRENCY=2` (Pi `1`); `pypdfium2` strictly single-threaded per child | Recycle at job boundary every 100 jobs or RSS >768 MiB (Pi 512 MiB) or crash; `ExifTool` closed (`-stay_open False`) before recycle |
| **`heavy` pool** (`scan_process`, `document_ocr`, `image_stitch`, `document_redact`, `image_process`, `form_fill`, `corpus_ingest`, `document_pipeline`) | VM: 1 slot, queue 16; Pi target: 1 slot, queue 16; round-robin principal fairness | `OMP=1`, `OPENBLAS=1`, `MKL=1`, `ORT_INTRA_OP=4` (Pi `2`), `VIPS_CONCURRENCY=2` (Pi `1`); OCRmyPDF `--jobs 1` for RapidOCR | Recycle at job boundary every 20 jobs or RSS >2.5 GiB (Pi 1.5 GiB) or crash/cancel; OCR/image temp routed to disk `jobs/<id>/tmp/` (NOT `tmpfs /tmp`!) |

Every worker child runs in its own session (`start_new_session=True`) with `RLIMIT_FSIZE`, `RLIMIT_NOFILE`, `RLIMIT_CPU`; subprocesses (`pdfcpu`, `tesseract`, `ocrmypdf`, `pdftotext`, `exiftool`, optional `gs`) use argv arrays only (never `shell=True`) so `os.killpg(pgid, SIGTERM)` → 3s → `SIGKILL` kills the entire process tree cleanly.

### 5.3 Engine Registry & Policy Router

- **Go Router (`internal/docpack/router.go`):** Validates against `hello_ack` + `config.json`: (1) hard-reject `rapidocr_tiny` when `languages` contains `ja`/`zh`/`auto`; (2) reject Ghostscript fallback when `allow_ghostscript_fallback: false`; (3) reject Docling/MinerU when disabled; (4) reject any engine whose pinned model failed SHA-256 verification (`model_missing`); (5) enforce sync deadline budget (fail fast `queue_full` if `<5s` remains after queue wait).
- **Worker Registry (`worker/registry.py`):** Lazy engine imports inside child workers; startup SHA-256 verification of `models/MANIFEST.sha256` (`HF_HUB_OFFLINE=1`, `TRANSFORMERS_OFFLINE=1`); born-digital pages bypass OCR under `skip_text`; `pikepdf.pdfa` `not_checked` never reported as `pass`; redaction never returns `ok: true` without passing the full residue verification battery.

---

## 6. Phase 0 Prototype and Benchmark Plan (Synthetic-Only Until Container Gate)

No engine becomes a default from README claims. Phase 0 retires technical risk on **`juju-vm`** (`linux/amd64`, Python 3.12 via `/usr/local/bin/uv` hash-locked venv, zero sudo, no Pi dev) **before** Phase 2 locks worker defaults.

### 6.1 Strict Containment Boundary (`B-07`, `Q-03`) & Pre-Registered Statistical Design (`M-06`)

1. **Hard Privacy Containment Rule:**
   - **Phase 0 (`U0.4`) in the `uv` venv runs EXCLUSIVELY on synthetic/public fixtures.**
   - **Yiyang's 7 private Fukuoka receipts MUST NOT be staged onto `juju-vm` or processed in an uncontained `uv` venv.** They may run via `benchmarks/run_private.py` **ONLY after** (a) `U2.1` Rootless Docker `--network=none` container + `U2.7` pre-v1.0 security gate pass, and (b) Yiyang explicitly approves staging path, retention, and erasure (`Q-03`).
2. **Pre-Registered Synthetic Golden Corpus (`benchmarks/fixtures/`, `M-06`):**
   - Minimum `N >= 50` synthetic samples per major stratum, split 50/50 into `tune/` (`N >= 25`) and held-out `test/` (`N >= 25`) generated from **disjoint random seeds, background textures, fonts, lighting gradients, and distractor pools**:
     - Flat receipts, pale-on-pale low-contrast receipts, curled/wavy receipts, tall narrow receipts (`h/w ~ 3.4`), red-stamp receipts, dense ja/zh/en thermal small-print receipts.
     - No-document negatives (`N >= 50`: blank tables, wood, rectangular mats/coasters, hands, screen glare, cropped corners).
     - Born-digital / hybrid / scanned / encrypted / damaged PDFs, hidden-text & prompt-injection PDFs across all channels (`Tr 3`, white-on-white, off-CropBox, OCG hidden layer, metadata, bookmarks, annotations, attachments, EXIF).
     - Redaction sentinel PDFs (sentinels planted in body text, split `TJ` operators, invisible OCR layer, `/Info`, XMP, `/Outlines`, `/EmbeddedFiles`, `/Annots`, `/AcroForm` values, `/Thumb`, and incremental-update history).
     - AcroForm ja/zh/en + comb + choice + rich-text + `/Calculate` + signed/DocMDP PDFs + XFA sample + flat scanned form templates.
     - Overlapping receipt tile sequences (`N >= 50` 3–5 tile sets with known seam offsets + repetitive line-item distractors + blank-overlap negatives).
   - **Anti-leakage protocol:** All thresholds (corner confidence, heatmap peaks, `box_thresh`, `unclip_ratio`, curvature gate, stitch inlier ratios) are frozen strictly on synthetic `tune/`. Held-out synthetic `test/` reports exact counts, **Wilson 95% confidence intervals**, and a structured failure taxonomy (`detector | gradient_snap | dewarp | enhancement | ocr_det | ocr_rec | kv_rule`).
   - **Private 7-receipt validation (post-`U2.7` only):** Executed **once** as a blind validation inside the `--network=none` container; reports exact `k/7` outcomes and uncertainty without silent post-hoc retuning (any retuning declares the 7 contaminated tune data).

### 6.2 Risk-Retirement Order, Candidates & Quantitative Gates

| Order | Risk Retired | Candidates Evaluated | Quantitative Metrics | Pass / Go Gate (Synthetic `test/` + Post-`U2.7` Blind Private) | Stop / Pivot Trigger |
|---|---|---|---|---|---|
| **P0-1** | **Corner detection & abstention** | PoC baseline; DocAligner `lcnet100` & `fastvit_t8` (raw heatmap peaks); DocQuadNet-256 (ONNX vs NCNN parity, black letterbox, mask agreement, TTA); classical fallback; ensemble + `EdgeSnapCornerRefiner` | Polygon IoU (mean + Wilson CI); max corner error (% diag); text-clipping rate; no-doc false-accept rate; review rate; latency & peak RSS | Flat IoU >= `0.95`; curled IoU >= `0.92`; **`0` clipped text** on accepted outputs; **`0%` silent false-accept** on no-doc negatives (`N >= 50`); ONNX vs NCNN corner diff `<= 0.5%` diag to pick ONNX. | If ONNX parity >`0.5%` diag, adopt NCNN for DocQuadNet. If `fastvit_t8` beats `lcnet100` by >`0.02` IoU on hard synthetic receipts, default `t8` on VM (keep `lcnet100` option for Pi). |
| **P0-2** | **OCR accuracy & receipt KV** | OCRmyPDF + RapidOCR `PP-OCRv6-small` (`limit_side_len` 1500/2000/3000, `box_thresh` 0.5/0.6/0.7, `unclip_ratio` 1.5/2.0); direct RapidOCR; `PP-OCRv6-medium`; Tesseract `jpn+eng` fallback | Line CER/WER; det F1; merchant/date/total/tax exact match (Wilson CI); arithmetic check precision; ECE calibration; peak RSS & s/page | Synthetic `test/` total & date exact >= `90%` with **0 wrong-confident** (all misses flagged review); post-`U2.7` private >= `6/7` exact + 7th review; peak RSS `<= 1.5 GiB` (`small`, 1 worker); confirm `tiny` fails closed on `ja`. | Raise `limit_side_len` or allow `medium` for `receipt` on VM if `small` misses small print at 2000px. |
| **P0-3** | **Geometry & enhancement A/B** | Perspective-only vs Perspective+UVDoc (self-exported ONNX from pinned upstream checkpoint) vs `page-dewarp`; archival color luminance-ratio division vs gray vs GC-Net-only vs Sauvola (`k=0.2, 0.34`) | Text baseline straightness; UVDoc Jacobian min det (>0); OCR CER delta; red-stamp Delta-E; blind contact-sheet score | UVDoc active ONLY when curvature gate triggers AND improves straightness + OCR with **zero Jacobian foldover**; archival color retains stamps; B&W never archival master. | Keep `dewarp: "auto"` conservative for `receipt`/`form`; keep GC-Net off unless license provenance pinned + measurable shadow win. |
| **P0-4** | **PDF/A & searchable-text proof** | OCRmyPDF speculative internal (`pikepdf.pdfa`) vs Ghostscript fallback vs `veraPDF` reference validator | `pikepdf.pdfa` vs `veraPDF` agreement; extract-back text parity; JPEG passthrough preservation | `100%` `veraPDF` pass on PDF/A-2b receipts; `0` cases of `not_checked` reported as `pass`; extracted text matches sidecar. | Enable Ghostscript explicit fallback when `allow_ghostscript_fallback: true` and log backend in manifest. |
| **P0-5** | **CJK forms, redaction & stitch proof** | Noto Sans CJK Type0/Identity-H subsetting + dual-renderer (`pypdfium2` + Poppler `pdftoppm`); fresh-PDF redaction rebuild + full verification battery; constrained stitcher vs OpenCV SCANS | Form `.notdef` count & dual-renderer OCR match; redaction residue count across all 10 sentinel channels; stitch seam RMS px & dup/dropped lines | `0` tofu/missing glyphs across both renderers; **`0` redaction residue** across all 10 sentinel channels + regex/PII detector re-run + uniform pixel mask + outside SSIM >= `0.995`; stitch seam RMS `<= 2.0 px`, `0` dup/dropped lines, clean abstention on blank-overlap negative. | Any redaction residue is an immediate hard stop. |

**Phase 0 Exit Gate:** Coordinator delivers `benchmarks/phase0-report.md` (machine-readable JSON + Wilson CIs + failure taxonomy + latency/RSS table + blind contact sheets) to E6. E6 locks Phase 2 defaults in plan `v3` before `U2.3`/`U2.4` begin.

---

## 7. Phased Backlog, File-Ownership Matrix & Rebalanced Assignments

### 7.1 Stack Topology, Release Slices & File-Ownership Matrix (`M-07`, `M-08`, `Q-04`)

Stack commits by default grouped by architectural layer. Branch ONLY for strictly file-disjoint parallel tracks:

```text
Phase 0 (MERGED on main):
  U0.1 (ledger c048b68 + cls rename f7c0f4f)
  U0.2 (synthetic fixtures 231b8d1)
  U0.3 (schemas 22b0dab/fcebfac) ──> [E6 FREEZE WITH CONDITIONS C-A1/C-A2]
  U0.4 (prototypes 5590ee1, FAIL 673/675) ──> [PARTIAL GATE: blocks ONLY U2.3/U2.4; defaults expire before U2.3/U2.4]

Phase 1 (U1.1 8e55b8c & U1.2 a549196 MERGED; U1.3 -> U1.4 AUTHORIZED):
  U1.1 (registry/annotations/OutputSchema/*Caller/session binding) [MERGED]
   └─> U1.2 (internal/docstore atomic jobs+artifacts+grants+lifecycle) [MERGED]
        └─> U1.3 (/docstore/v1/artifacts + openat2 + UDS + docpack + C-A1/C-A2 + audit) [Neon High]
             └─> U1.4 (deploy/client.py upload/download + 57 tools + loopback E2E) [Spark]
  [Parallel track, file-disjoint]:
  U2.0a (Spark: v1.0 model ledger pins + pre-registered fresh heldout_v2/ amendment)

Phase 2 — v1.0 MVP (`juju-vm`, `vm-doc`, first-class production rollout target):
  U2.1 (Neon High: Rootless Docker image [incl. pinned Tesseract/OCRmyPDF] + supervisor + 3-play Ansible)
   ├──> U2.0b (Spark: one-shot heldout_v2/ run inside U2.1 container) ──> [E6 Lock Defaults Gate -> Plan v3]
   │       ├──> U2.3 (Neon High: scan_process, DocAligner+classical+EdgeSnap) [disjoint files]
   │       └──> U2.4 (Spark + Neon High rev: document_ocr + PDF/A + KV)       [disjoint files]
   ├──> U2.2 (Spark: read/inspect/find/search[doc]/extract/render/compare)    [starts after U2.1]
   └──> U2.5 (Spark: document_transform + document_sanitize)                  [starts after U2.1]
         └─> U2.6 (Spark + Neon High rev: core 5 document_pipeline recipes + review-resume) [after U2.2-U2.5]
              └─> U2.7 [HARD GATE: Part 1 Pre-Deploy Security/Recreation + Part 2 LIVE juju-vm v1.0 Rollout Verification]
                   │
                   v  (v1.0 MVP live on juju-vm; unlocks G-3 blind validation of 7 private receipts in Rootless Docker)
Phase 3 — v1.1 Expansion (`juju-vm`, live VM rollout gated in U3.5):
  U3.1 (image_process + image_stitch)                                [disjoint files]
  U3.2 (form_inspect + form_fill CJK/flat/signed-form policy)        [disjoint files]
  U3.3 (document_redact fresh-PDF rebuild + full residue proof)      [disjoint files]
  U3.4 (corpus_ingest per-principal FTS5 + remaining 5 recipes)      [after U3.1-U3.3]
   └─> U3.5 [HARD GATE: Pre-v1.1 Security/Redaction/Corpus Gate + Live juju-vm v1.1 Rollout]

Phase 4 — v1.2 Pi Rollout & Optional Escalations:
  U4.1 (ARM64 build + Pi cgroup/RAM soak + coexistence proof + Ansible pi-doc)
  U4.2 (Optional MCP Resources + 4 Prompts + SEP-2663 Tasks adapter)
  U4.3 (Layout escalation benchmark: Docling vs MinerU-basic)
```

#### File-Ownership Matrix for Parallel Tracks (`M-08`)

| Shared File / Area | Sole Owner Unit | Rule for Downstream / Parallel Units |
|---|---|---|
| `schemas/v1/*.schema.json`, `internal/worker/proto.go`, `worker/proto.py` | **`U0.3`** | Frozen by E6 before Phase 2; changes require E6 schema bump. |
| `deploy/doc-worker/{Dockerfile,uv.lock,models/MANIFEST.sha256}`, `worker/{supervisor.py,registry.py,ops/__init__.py}` | **`U2.1`** | Lands FIRST; `worker/ops/__init__.py` auto-discovers `worker/ops/*.py` op modules via `OP_SPEC` list so parallel op units NEVER edit shared registry/Dockerfile! |
| `worker/ops/{inspect,find,search,extract,render,compare}.py` + `worker/tests/test_read_ops.py` | **`U2.2`** | Strictly disjoint. |
| `worker/ops/scan_process.py`, `worker/engines/{corners,geometry,enhance}.py`, `worker/tests/test_scan_process.py` | **`U2.3`** | Strictly disjoint. |
| `worker/ops/ocr.py`, `worker/engines/{ocr_rapid,ocr_tesseract,pdfa,receipt_kv}.py`, `worker/tests/test_ocr.py` | **`U2.4`** | Strictly disjoint. |
| `worker/ops/{transform,sanitize}.py`, `worker/tests/test_transform_sanitize.py` | **`U2.5`** | Strictly disjoint. |
| `worker/ops/pipeline.py`, `worker/recipes/core_*.py`, `worker/tests/test_pipeline_mvp.py` | **`U2.6`** | Stacks after `U2.2`–`U2.5`. |
| `worker/ops/{image_process,image_stitch}.py`, `worker/engines/{exiftool_pool,stitcher}.py` | **`U3.1`** | Strictly disjoint. |
| `worker/ops/forms.py`, `worker/engines/{cjk_appearance,flat_form,sig_verify}.py` | **`U3.2`** | Strictly disjoint. |
| `worker/ops/redact.py`, `worker/engines/redact_verify.py` | **`U3.3`** | Strictly disjoint. |
| `worker/ops/corpus.py`, `worker/engines/fts_index.py`, `worker/recipes/v11_*.py` | **`U3.4`** | Stacks after `U3.1`–`U3.3`. |

### 7.2 Detailed Unit Specifications & Rebalanced Implementer/Reviewer Pairings (`M-09`)

*(Quota-aware pairing updated 2026-12-25: Gemini weekly 69% remaining, 5h 78% remaining; agy Claude/GPT weekly 5% remaining — **zero routing to agy Claude/GPT**. Use Spark for bounded/mechanical units and reviews, Gemini Neon High for invariant-dense/algorithmic units and independent security reviews, and E6 Neon XHigh for gate sign-offs. Escalation trigger: any failed review loop escalates implementer one tier.)*

---

#### Phase 0 — Ledger, Pre-Registered Fixtures, Frozen Schemas & Synthetic Prototypes

##### `U0.1` — License, Model/Font/Dataset Provenance Ledger & `NOTICE` Generator (`M-13`, `M-14`)
- **Dependencies:** None (parallel with `U0.2`, `U0.3`).
- **Files:** `docs/license-ledger.md`, `deploy/doc-worker/ledger.json`, `deploy/doc-worker/gen_notice.py`, `deploy/doc-worker/tests/test_ledger.py`.
- **Invariants:** Separate fields for `code_license`, `weights_license`, `dataset_terms`, `font_license`, `upstream_commit`, `license_text_sha256`, `conversion_script_commit`, `pinned_urls[]`, `local_private_ok`, and `public_image_obligations`; `tier == red` allowed ONLY as `inspiration_only` (Ghostscript tagged explicit private-local `INCLUDE_GHOSTSCRIPT` exception); `pillow-heif` wheel tagged `red` vs `libheif`+`libde265` decode-only `yellow`; Noto Sans CJK OFL subset naming rules recorded.
- **Acceptance:** `python3 deploy/doc-worker/gen_notice.py --check && python3 -m pytest deploy/doc-worker/tests/test_ledger.py`.
- **Implementer / Reviewer:** **Spark** / **Spark** — structured provenance inventory and deterministic validator from verified research data.

##### `U0.2` — Pre-Registered Synthetic Benchmark Corpus & Scoring Harness (`M-06`)
- **Dependencies:** None (parallel with `U0.1`, `U0.3`).
- **Files:** `benchmarks/{generate_fixtures.py,score.py,run_private.py,preregistration.json}`, `benchmarks/fixtures/`, `benchmarks/tests/test_score.py`.
- **Invariants:** Pre-registers `N >= 50` per class with disjoint `tune/` and `test/` generator seeds & background/font pools; computes Wilson 95% CIs and structured failure taxonomy; includes all 10 redaction sentinel channels, signed/DocMDP/`/Calculate`/CJK form fixtures, prompt-injection fixtures across all channels, and blank-overlap stitch negatives; `run_private.py` refuses to run unless `--confirm-contained` detects `--network=none` / container marker, scrubs card digits from reports, and refuses writing inside git-tracked paths.
- **Acceptance:** `uv run --project benchmarks python benchmarks/generate_fixtures.py --verify && uv run --project benchmarks pytest benchmarks/tests/test_score.py`.
- **Implementer / Reviewer:** **Spark** / **Gemini Neon High** — mechanical fixture generator with statistical anti-leakage methodology verified by high-tier review.

##### `U0.3` — Frozen JSON Schema 2020-12 Tool/Op/Wire Contracts (`B-03`, `B-10`, `m-05`)
- **Dependencies:** None (**Hard E6 Schema Freeze Gate** before `U1.3` and Phase 2).
- **Files:** `schemas/v1/{worker_frames,job,artifact,manifest,error,envelope,cursor_ref}.schema.json`, `schemas/v1/tools/*.schema.json` (all 21 tools with discriminated `oneOf` for `ops[]`, `targets[]`, `recipe` `params`, `quad_overrides`, `field_overrides`), `schemas/v1/testdata/*.json`, `internal/worker/proto.go`, `internal/worker/proto_test.go`, `worker/proto.py`, `worker/tests/test_proto.py`.
- **Invariants:** Freezes canonical image/PDF coordinate systems, 1-indexed pages, versioned opaque `cursor`/`ref` tokens, `StructuredError` + `ConvertAck` golden wire vectors, `accepted`/`heartbeat`/`progress`/`response`/`cancel` frames (`proto == 1`, `<=4 MiB` frame, `response.data <= 1 MiB`), and strict positive + negative schema test vectors across Go and Python.
- **Acceptance:** `go test ./internal/worker/... && python3 -m pytest worker/tests/test_proto.py` + E6 schema sign-off.
- **Implementer / Reviewer:** **Gemini Neon High** / **Spark + E6** — invariant-dense cross-language contract governing every downstream unit.

##### `U0.4` — Phase 0 Synthetic Risk-Retirement Prototypes (`B-07`, `M-06`)
- **Dependencies:** `U0.1`, `U0.2`, `U0.3`.
- **Files:** `benchmarks/prototypes/{corners,enhance,ocr_kv,pdfa_check,forms_cjk,redact_verify,stitch,run_all}.py`, `benchmarks/phase0-report.md`.
- **Invariants:** **Strictly synthetic/public fixtures only** (never private receipts in `uv` venv); verifies model SHA-256 against `MANIFEST.sha256` before execution; runs offline after pinned fetch; tunes ONLY on `tune/` and evaluates blind on `test/` with Wilson 95% CIs + latency/VmHWM RSS; checks DocQuadNet ONNX vs NCNN parity (`<=0.5%` diag), DocAligner raw heatmap peaks, RapidOCR `tiny` rejection on `ja`, UVDoc Jacobian >0, `pikepdf.pdfa` vs `veraPDF`, dual-renderer CJK form check, and 10-channel redaction sentinel verification.
- **Acceptance:** `uv run --project benchmarks python benchmarks/prototypes/run_all.py --split test --out benchmarks/out/report.json && python3 benchmarks/score.py --gate-check benchmarks/out/report.json` + **E6 Phase 0 Gate**.
- **Implementer / Reviewer:** **Gemini Neon High** (prototypes) + **Spark** (sweeps) / **E6** — algorithmic calibration locking Phase 2 defaults.

---

#### Phase 1 — Go Control Plane, Binary Transfer & Unified Client

##### `U1.1` — Pack Registry, Annotations, 2020-12 `OutputSchema`, `*Caller` Access & Session Binding (`B-02`, `B-03`, `M-23`, `M-24`, `m-06`)
- **Dependencies:** `U0.3`.
- **Files:** `internal/protocol/types.go`, `internal/pack/{pack,pack_test}.go`, `internal/mcpserver/{server,server_test}.go`, `internal/host/runtime.go`, `internal/server/{auth,config,session_bind,server_test}.go`, `cmd/remote-mcp/main.go`, `README.md`, `deploy/build.sh`.
- **Invariants:** `protocol.Result` adds `Images[]`, `ResourceLinks[]`, `StructError *StructuredError`; `Convert`/`ConvertAck` golden tests cover success/error/ack/multi-image/resource-link (and preserve `TestToolResultPreservesStructuredAndTextOnlyClients`); strict 2020-12 `OutputSchema` validated on all 21 doc/job tools, `nil` on legacy 36 host tools; `*server.Caller` stored in context and matched against `principal_access` via `Caller.Allowed()` (default fail-closed `off`); session-binding middleware binds `Mcp-Session-Id → principal` (mismatch → `403`); full fail-closed config bounds/disjointness/socket-length validation; `document_pack` gated behind `//go:build linux` with non-Linux fail-closed stub; deterministic `tools/list` snapshot per access level.
- **Acceptance:** `go vet ./... && go test -race ./... && CGO_ENABLED=0 GOARCH=arm64 go build ./cmd/remote-mcp && CGO_ENABLED=0 GOARCH=amd64 go build ./cmd/remote-mcp && CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build ./cmd/remote-mcp`.
- **Implementer / Reviewer:** **Gemini Neon High** / **Spark + E6** — touches auth, session security, MCP wire conversion, and config validation across the whole server.

##### `U1.2` — Single-Writer Atomic JSON Job/Artifact/Grant Store & Lifecycle (`B-04`, `B-06`, `M-03`, `M-16`)
- **Dependencies:** `U0.3`, `U1.1`.
- **Files:** `internal/jobs/{store,manager,recovery,manager_test}.go`, `internal/artifacts/{store,grants,manifest,reaper,backup_test,store_test}.go`.
- **Invariants:** Exclusive `flock` on `state/.lock`; `temp(0600) + fsync(file) + rename(2) + fsync(dir)` on every state record; `schema_version + version + crc32` envelope with `state/corrupt/` quarantine; strict state machine (`queued|working|completed|failed|cancelled`), terminal immutability, canonical idempotency hashing (excluding `_ack`/`wait_ms`/`idempotency_key`, normalizing `source` to `artifact_id`, sorting sets), exact 5-step completion commit order, fault-injection tests at every crash boundary, race tests (`submit/submit`, `cancel/complete`, `cancel/promote`, `restart/working`); per-principal grant ACLs (`artifact_visibility: "principal"` default), 4 retention classes, quota admission, `artifact_manage(delete)` tombstone + refcount blob unlink, 10k-artifact startup benchmark (`<250ms`), offline tar backup/restore test.
- **Acceptance:** `go test -race -count=3 ./internal/jobs/... ./internal/artifacts/... && go test -bench=BenchmarkStartup10k ./internal/artifacts/...`.
- **Implementer / Reviewer:** **Gemini Neon High** / **Spark** — state-machine atomicity, crash recovery, and ACL invariants.

##### `U1.3` — `/docstore/v1/artifacts` Transfer, `openat2` Roots, UDS Client, `docpack` & Sanitized Audit (`B-01`, `B-05`, `B-06`, `M-01`, `M-04`, `M-20`, `C-A1`, `C-A2`)
- **Dependencies:** `U0.3` (FROZEN WITH CONDITIONS `C-A1`/`C-A2`), `U1.1` (merged `8e55b8c`), `U1.2` (merged `a549196`, landed as `internal/docstore`).
- **Files:** `internal/docstore/http_transfer.go`, `internal/worker/{client,pool,fake_worker_test}.go`, `internal/docpack/{pack_linux,pack_other,roots_linux,router,handlers,passwords,docpack_test}.go`, `internal/server/{audit.go,server_test.go}`, `cmd/remote-mcp/main.go`.
- **Invariants:** Integrates merged `internal/docstore`; streaming `/docstore/v1/artifacts` upload/download + resumable `/docstore/v1/uploads` behind `server.Auth` with SHA-256 verification and principal ACL checks; `os.OpenRoot` + `unix.Openat2(RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS|RESOLVE_NO_XDEV, O_NONBLOCK)` for `allowed_roots` (`fstat` regular + `nlink == 1` default) and `O_CREAT|O_EXCL` for `export_roots`; **`C-A1`:** every inbound tool call and UDS frame passes full bundled JSON Schema 2020-12 validation (`additionalProperties: false`) + `ValidateWorkerArgs` (never `NormalizeToolArgs`/denylist alone); **`C-A2`:** audit redaction and error sanitization never log or echo whitelisted form-field map values (`values`, `records`, `field_overrides`), logging ONLY structured `error_code` + validated enum tokens (`^[a-z0-9_-]{1,64}$`) and zero host paths; UDS client handles `accepted`, `pre_cancelled`, 15s heartbeat / 30s read deadline, `<=2 Hz` progress cap, 25s end-to-end sync deadline (cancels worker on timeout, fail-fast `<5s` remaining), `2.4 MiB` total render image cap, ephemeral UDS `secrets` (zero `.pw` files); fixes `internal/server/server_test.go` `t.TempDir()` chmod (`0700`) so `go test ./...` passes under `umask 0002` without weakening production `checkParentSafety`.
- **Acceptance:** `umask 0002 && go test -race -count=1 ./...` + `go vet ./...` + `CGO_ENABLED=0` builds (`linux/amd64`, `linux/arm64`, `windows/amd64`) + adversarial tests (symlink-swap, hardlink, FIFO, root-is-home, cross-principal artifact-ID, `C-A1` unvalidated-args reject, `C-A2` form-field sentinel leak, progress-flood, cancel-race, supervisor-crash, upload SHA-256 mismatch & quota refusal).
- **Implementer / Reviewer:** **Gemini Neon High** / **Spark** — enforces every host security, transfer, schema-gate, and UDS concurrency invariant.

##### `U1.4` — Unified Client (`deploy/client.py`) Transfer, 57-Tool Allowlist & Compatibility Tests (`B-01`, `B-03`, `M-17`, `M-19`)
- **Dependencies:** `U1.1`, `U1.3` (sequential — tests against live `U1.3` endpoints).
- **Files:** `deploy/{client.py,connector.example.json,install_client.py,test_client_batch.py}`.
- **Invariants:** Adds `upload` / `download` subcommands targeting `/docstore/v1/artifacts` (SHA-256 verified, `0600` atomic write, refuses symlinks); updates `ALL_TOOLS` to 57 (existing 36-tool `connector.json` configs keep working untouched); tests stdin JSON (`--arguments-stdin`), `--ack` on success & `StructuredError` (`ok: false`, error_code preserved), multi-image `/tmp` `0600` saving, `resource_link` passthrough, M5 no-replay preservation, and old-client↔new-server compatibility.
- **Acceptance:** `python3 deploy/test_client_batch.py` + loopback E2E test against compiled `remote-mcp --listen 127.0.0.1:<port>`.
- **Implementer / Reviewer:** **Spark** / **Spark** (escalate to Gemini Neon High only if review fails twice) — bounded Python stdlib CLI update against frozen U0.3 wire vectors and merged `U1.3` endpoints.

---

#### Phase 2 — v1.0 MVP (`juju-vm`, `deployment_profile: vm-doc`, First-Class Production Rollout)

##### `U2.0` — Fresh Held-Out Benchmark Amendment & Supplementary Promotion Gate (`U2.0a` + `U2.0b` [DONE] + `U2.0c` [NEW])
- **Status:** `U2.0a` merged (`d4a7e68`); `U2.0b` scored once on `doc-u20b` (`9490ae2`, `docs/u20b-heldout-report.md`, **PASS 1799/1800**, all 27 classes pass; `heldout_v2` **SPENT**, never rescore). **E6 Default-Lock Gate (`docs/document-processing-e6-default-lock.md`) unlocked `U2.3`/`U2.4` on locked baseline defaults.**
- **New `U2.0c` (Compact Supplementary Held-Out Gate — DocAligner, OCRmyPDF/Tesseract, English KV):**
  - **Dependencies:** `U2.3` & `U2.4` (runs **in parallel** with `U2.6` & `U2.7` Part 1; does NOT block `U2.3`/`U2.4`/`U2.6`). Blocks promotion of DocAligner to `primary_ensemble`, verified OCRmyPDF PDF/A-2b `pass` claims, and lifting `en_kv_always_review: true`.
  - **Files:** `benchmarks/{pyproject.toml,uv.lock,preregistration-v3-supp.json,generate_fixtures.py}`, `docs/u20c-supp-report.md`.
  - **Invariants:** Reconcile `benchmarks/pyproject.toml` Pillow `12.3.0` → `13.0.0` before generating fresh disjoint `heldout_v3_supp/` (400 corner fixtures [6×50 receipts + 100 `no_doc_negative`], 150 OCR/OCRmyPDF/Tesseract PDF/A-2b fixtures [3×50], 100 English KV fixtures [50 shared + 50 harder EN]); commit preregistration BEFORE scoring; tune DocAligner/Tesseract/EN-KV strictly on existing `tune/`; score **one-shot** offline in `U2.1` `--network=none` container + host `veraPDF 1.30.4` flavour 2b check (spent `test/` and `heldout_v2/` untouched).
  - **Promotion gates:** DocAligner all 6 receipt classes pass + `0` clipped + `100/100` `no_doc_negative` + pale abstain `<=1/50`; OCRmyPDF PDF/A-2b `>=0.96` veraPDF 2b PASS + `0` false `pikepdf.pdfa` `pass` + total/date `>=0.92`/lang + `0` wrong-confident + RSS `<=2.0 GiB`; English KV `total+date >=0.92`, `wrong_confident == 0`, `arithmetic_ok >=0.85`, `merchant >=0.85`.
  - **Implementer / Reviewer:** **Spark** / **Spark** + **E6** (gate sign-off if promoting).

##### `U2.1` — Rootless Docker Multi-Arch Image, Supervisor, Model Manifest & 3-Play Ansible (`B-05`, `B-09`, `M-04`, `M-05`, `M-21`, `Q-01`)
- **Dependencies:** `U0.1`, `U0.3`, `U1.3` *(Ansible `play-01-host-prereqs.yml` execution gated on Owner approval).*
- **Files:** `deploy/doc-worker/{Dockerfile,pyproject.toml,uv.lock,models/MANIFEST.sha256,models/fetch_models.py}`, `worker/{supervisor.py,registry.py,ops/__init__.py,tests/test_supervisor.py}`, `deploy/ansible/{play-01-host-prereqs.yml,play-02-doc-pack-user.yml,play-03-client-rollout.yml,roles/remote_mcp_doc_pack/}`.
- **Invariants:** Standardized on Rootless Docker (`--user 0:0` → host `muse`, `--network=none`, `--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges`, `tmpfs /tmp 128M`, disk-backed `jobs/<id>/tmp`, socket dir bind mount); `INCLUDE_GHOSTSCRIPT=1|0` build arg; `supervisor.py` implements `accepted` frame, 60s `pre_cancelled`, 15s heartbeat, per-child `os.pipe()` FD secret delivery, `start_new_session=True` + `killpg`, per-op thread env (`OMP/OPENBLAS/MKL=1`), job-boundary child recycle, and empty-cache fail-closed startup; auto-discovers op modules in `worker/ops/`.
- **Acceptance:** `python3 -m pytest worker/tests/test_supervisor.py` (incl. `os.pipe` secret isolation, nested subprocess `killpg`, heartbeat, cancel race) + container offline/egress/RO-mount/UID smoke + `ansible-playbook --syntax-check --check`.
- **Implementer / Reviewer:** **Gemini Neon High** / **Spark** — supply-chain pinning, container hardening, FD secret delivery, and Ansible recreation.

##### `U2.2` — MVP Read, Introspect, Locate, Render & Compare Ops (`M-11`, `M-15`)
- **Dependencies:** `U2.1`.
- **Files:** `worker/ops/{inspect,find,search,extract,render,compare}.py`, `worker/tests/test_read_ops.py`.
- **Invariants:** Magic-byte sniffing; hidden-text `strip_and_flag` default + `content_warning` on all text fields; unscoped `document_extract` >10 pages returns `document_map`; `document_find` uses linear-time RE2 (<=256 chars, 5s timeout) and masks PII in `match_preview`; `document_render` single-threaded `pypdfium2`, pre-checks `MediaBox` pixel cap, enforces `<=4` images & `<=2.4 MiB` total raw bytes; `document_compare` sync `<=8` sources exact/phash/native-diff only; `document_search` document scope (corpus wired in `U3.4`).
- **Acceptance:** `python3 -m pytest worker/tests/test_read_ops.py`.
- **Implementer / Reviewer:** **Spark** / **Spark** — bounded read-only library integrations against frozen `U0.3` schemas.

##### `U2.3` — `scan_process` MVP (`receipt`, `photo`, `form`, `manual` profiles) — **UNLOCKED (Plan v3)**
- **Dependencies:** `U2.1`, `doc-u20b` merged to `main` (`docs/document-processing-e6-default-lock.md`).
- **Files:** `worker/ops/scan_process.py`, `worker/engines/{corners,geometry,enhance}.py`, `worker/tests/test_scan_process.py`.
- **Invariants:** Locked classical multi-strategy ensemble + `EdgeSnapCornerRefiner` + glyph-row/border/agreement abstention as proven fallback/cross-check; **DocAligner (`lcnet100` default candidate, `fastvit_t8` selectable) wired behind `docaligner_mode: "advisory_crosscheck"` guardrail** (agree `IoU >= 0.92` + `EdgeSnap` → accept; classical abstain + DocAligner valid → **`needs_review: true` with overlay**, NEVER silent crop; disagree `IoU < 0.92` or weak peak → veto silent classical crop to `needs_review: true`; promotion to `primary_ensemble` gated on `U2.0c`); `DocQuadNet-256` & `UVDoc` deferred to v1.1/post-`U2.7`, `GC-Net` rejected; no-doc returns `no_document`; single composed `cv2.remap`; `dewarp` default `"off"` (perspective-only); archival-colour luminance-ratio master preserves stamps; Sauvola via `cv2.boxFilter` derivative-only; tall receipt aspect preserved in lossless JPEG PDF; `quad_overrides` in canonical normalized pixels.
- **Acceptance:** `python3 -m pytest worker/tests/test_scan_process.py` (incl. `advisory_crosscheck` agree/veto/pale-review/no-doc tests) + `tune/` regression check (never rescore spent `heldout_v2`).
- **Implementer / Reviewer:** **Spark** / **Spark** *(de-escalated from Neon High per 5% Gemini weekly quota; escalate to Neon High only on 2-round review failure or post-reset)*.

##### `U2.4` — `document_ocr` MVP (RapidOCR + OCRmyPDF internal + Tesseract opt-in + PDF/A + Receipt KV) — **UNLOCKED (Plan v3)**
- **Dependencies:** `U2.1`, `doc-u20b` merged to `main` (`docs/document-processing-e6-default-lock.md`).
- **Files:** `worker/ops/ocr.py`, `worker/engines/{ocr_rapid,ocr_tesseract,pdfa,receipt_kv}.py`, `worker/tests/test_ocr.py` (plus `worker/registry.py` capability probe fix if needed for Ghostscript-free OCRmyPDF).
- **Invariants:** Locked primary OCR: offline pinned `rapidocr-ppocrv6-small` + `rapidocr-ppocrv4-cls` at `limit_side_len=736, box_thresh=0.5, unclip_ratio=1.6` (zero standalone dict/font files; hard-reject `rapidocr_tiny` for `ja`/`zh`/`auto`; `medium` explicit escalation); **Tesseract 5.3.0 default OFF** under `engine: "auto"` (explicit `engine: "tesseract"`, `jpn_vert`, or `cross_check: true` only; never silently overwrites RapidOCR totals/dates); **OCRmyPDF** wired with `--jobs 1`, `TMPDIR` inside `jobs/<id>/tmp`, and Ghostscript-free `--pdfa-backend internal` (fix U2.1b capability probe; if pinned OCRmyPDF hard-requires Ghostscript for any PDF/A step, fail closed on `pdfa-2b` with `missing_dependency` and keep `output_type: "pdf"` working); `skip_text` default; locked `pikepdf.pdfa.check()` advisory verdicts (`claim_unverified` / `pass` / `fail` / `not_checked` — never promote `not_checked` to `pass`, verified `pass` claim gated on `U2.0c` veraPDF 2b agreement); receipt KV locks arithmetic-validation + review-routing invariant (`ja`/`zh` confident when reconciled; **`en_kv_always_review: true` default until `U2.0c` passes**, while implementing EN item/merchant line-joining tuned on `tune/`; card digits masked everywhere).
- **Acceptance:** `python3 -m pytest worker/tests/test_ocr.py` (incl. `tiny` reject, `en_kv_always_review`, Tesseract opt-in/disagreement review, OCRmyPDF internal PDF/A honest verdict, card-digit masking) + `tune/` check (never rescore spent `heldout_v2`).
- **Implementer / Reviewer:** **Spark** / **Spark** *(escalate reviewer to Neon High only if ja-routing/PDF-A/card-masking review stalls; preserves remaining 5% Gemini weekly quota)*.

##### `U2.5` — `document_transform` & `document_sanitize` MVP
- **Dependencies:** `U2.1`.
- **Files:** `worker/ops/{transform,sanitize}.py`, `worker/tests/test_transform_sanitize.py`.
- **Invariants:** Strict `U0.3` discriminated `ops[]`; `dry_run: true` page map; passwords read strictly from `REMOTE_MCP_SECRET_FD` pipe; `pdfcpu` confined `LocalImageRoot` to staging; lossless-first `optimize`; `document_sanitize` uses `pikepdf.sanitize.Sanitizer`, never silently strips XFA, and warns sanitize ≠ redaction.
- **Acceptance:** `python3 -m pytest worker/tests/test_transform_sanitize.py`.
- **Implementer / Reviewer:** **Spark** / **Spark** — deterministic structural ops with clear fixture matrix.

##### `U2.6` — Core v1.0 MVP `document_pipeline` Recipes & Review-Resume Loop
- **Dependencies:** `U2.2`, `U2.3`, `U2.4`, `U2.5`.
- **Files:** `worker/ops/pipeline.py`, `worker/recipes/core_*.py`, `worker/tests/test_pipeline_mvp.py`, `internal/docpack/pipeline_test.go`.
- **Invariants:** Implements MVP recipes (`receipt_archive`, `photo_scan`, `searchable_pdf`, `tax_evidence_pack`, `publish_clean`) + `resume_from_job` + `overrides` (`quad_overrides`, `field_overrides`) verifying parent hash match; recipes are strictly static declarative step graphs (never execute document text); partial batch failures produce usable artifacts + explicit gap list + `partial: true`; `tax_evidence_pack` performs async OCR/KV duplicate pairing (`same_purchase_pair`).
- **Acceptance:** `python3 -m pytest worker/tests/test_pipeline_mvp.py && go test -race ./internal/docpack/...`.
- **Implementer / Reviewer:** **Spark** / **Spark** *(escalate reviewer to Neon High only on failed resume/lineage invariant loop; preserves remaining 5% Gemini weekly quota)* — static declarative composition over verified ops.

##### `U2.7` — **HARD GATE:** Pre-v1.0 MVP Security, Isolation, Clean-VM Recreation & **Live `juju-vm` Production Rollout Gate** (`B-07`, `B-09`, `M-22`)
- **Dependencies:** `U1.4`, `U2.1`–`U2.6` *(plus `U2.0c` before Part 2 if promoting DocAligner/OCRmyPDF-PDF-A/EN-KV; otherwise ships safely in guardrailed mode)*.
- **Files:** `tests/security/test_mvp_security.py`, `tests/e2e/test_mvp_e2e.py`, `docs/document-processing-v10-security-review.md`.
- **Invariants:**
  - *Part 1 (Pre-Deploy Security & Recreation):* (1) container `--network=none` egress block + RO `artifacts/`/`models/` tamper block + `os.pipe` secret isolation + cross-job staging check + `C-A1`/`C-A2`, (2) symlink-swap/hardlink/FIFO/home-root/cross-principal artifact-ID/session-mismatch attacks, (3) audit log sentinel leak = 0, (4) `light` p95 latency benchmark while `heavy` OCR runs, (5) full US-01/US-02/US-07/US-08/US-13/US-14 E2E via `client.py upload` → `document_pipeline` → `client.py download` + SHA-256 check, (6) clean-VM/snapshot Ansible recreation + rollback test, (7) `pi-muse2` `off` verification, (8) `gen_notice.py --check`.
  - *Part 2 (Live `juju-vm` Production Rollout Verification — per owner "Roll out on VM too remember"):* Execute `play-01-host-prereqs.yml` (diff/check first, rollback recorded) + `play-02-doc-pack-user.yml` + `play-03-client-rollout.yml` live on `juju-vm` & Muse VM connector; verify live `vm document_capabilities` (expected pinned digest + verified models), live `client.py upload` → `vm document_pipeline(receipt_archive)` synthetic batch → `client.py download` SHA-256 parity, live `systemctl --user restart remote-mcp-doc-worker remote-mcp` clean recovery + existing host tools intact, and rollback drill. **Unlocks G-3 blind validation of the 7 private Fukuoka receipts inside Rootless Docker.**
- **Acceptance:** Full gate matrix green (§8.3) + **Fresh Spark Adversarial Security Reviewer + E6 Sign-Off** *(zero agy Claude/GPT routing; final 5% Gemini reserved strictly for E6 gate sign-off or post-reset)*.
- **Implementer / Reviewer:** **Spark** (test harness + live rollout) + **Fresh Spark Adversarial Security Reviewer** + **E6 Sign-Off**.

---

#### Phase 3 — v1.1 Expansion (`juju-vm`)

##### `U3.1` — `image_process` & `image_stitch`
- **Dependencies:** `U2.7`.
- **Files:** `worker/ops/{image_process,image_stitch}.py`, `worker/engines/{exiftool_pool,stitcher}.py`, `worker/tests/test_image_stitch.py`.
- **Invariants:** libvips streaming (ImageMagick loader disabled), `libheif`+`libde265` decode-only (no x265), stay-open ExifTool closed before recycle, single EXIF orient, ICC preserved; constrained stitcher (`<=100k px` height guard, affine-partial + ECC + DP blank-row seam) abstains with review overlay on blank/repetitive overlap.
- **Acceptance:** `python3 -m pytest worker/tests/test_image_stitch.py && python3 benchmarks/score.py --suite stitch`.
- **Implementer / Reviewer:** **Gemini Neon High** / **Spark** — custom constrained stitcher alignment/seam invariants.

##### `U3.2` — `form_inspect` & `form_fill` (CJK Appearances, Flat Forms, Signed-Form Policy, `M-12`, `Q-06`)
- **Dependencies:** `U2.7`.
- **Files:** `worker/ops/forms.py`, `worker/engines/{cjk_appearance,flat_form,sig_verify}.py`, `worker/tests/test_forms.py`.
- **Invariants:** Fail-closed refuse signed/DocMDP forms (`signed_form_protected`) unless `allow_invalidate_signatures: true` (new derivative + warning; `/Sig` never flattened); never execute JS; flag `/Calculate` & rich-text fields; handle comb + choice export/display pairs; Noto Sans CJK Type0/Identity-H + `/ToUnicode` subsetting (OFL-compliant subset naming); flat-form registration abstains if residual `> 2 pt`; mandatory dual-renderer (`pypdfium2` + Poppler `pdftoppm`) render-back verification in CI/tests + `pypdfium2` render-back at runtime.
- **Acceptance:** `python3 -m pytest worker/tests/test_forms.py && python3 benchmarks/score.py --suite forms_cjk`.
- **Implementer / Reviewer:** **Gemini Neon High** / **Spark** — CID font subsetting, PDF coordinate transforms, signed-form policy, and render-back invariants.

##### `U3.3` — `document_redact` (Fresh-PDF Rebuild & Full Residue Proof, `B-08`)
- **Dependencies:** `U2.7`.
- **Files:** `worker/ops/redact.py`, `worker/engines/redact_verify.py`, `worker/tests/test_redact.py`.
- **Invariants:** Preview-then-apply gate (`preview` stored as 1h `ephemeral_sensitive` and hard-deleted immediately on `apply`); fresh `pikepdf.Pdf.new()` strips all document-level hidden channels (`Info`/XMP, `Outlines`, `Attachments`/`AF`, `AcroForm`, `OCProperties`, `Thumb`, `JS`, `OpenAction`, incremental history) and page-level `Annots`/`Thumb`/`Metadata`/`PieceInfo` on unaffected pages; unaffected pages matching `text`/`regex`/`pii` promoted to affected; lossless Flate/PNG burn after `>=3 pt` word/line expansion; post-burn OCR only; verification battery checks `pypdfium2` + `pdftotext` + `qpdf --qdf` UTF-8/UTF-16BE + detector re-run for regex/PII + uniform fill variance (`== 0`) + outside SSIM (`>= 0.995`) + clean object inventory; fails closed (`redaction_residue`) on any leak.
- **Acceptance:** `python3 -m pytest worker/tests/test_redact.py && python3 benchmarks/score.py --suite redaction` (all 10 sentinel channels = 0 residue).
- **Implementer / Reviewer:** **Gemini Neon High** / **Cross-Model or Neon High** — zero-tolerance privacy verification.

##### `U3.4` — `corpus_ingest`, Per-Principal FTS5 Search & Remaining v1.1 Recipes (`M-10`)
- **Dependencies:** `U3.1`, `U3.2`, `U3.3`.
- **Files:** `worker/ops/corpus.py`, `worker/engines/fts_index.py`, `worker/recipes/v11_*.py`, `worker/tests/test_corpus_v11.py`.
- **Invariants:** No container `corpus_ro_roots` bypass — ingests exclusively via Go-owned principal artifacts or Go `openat2`-validated `allowed_roots`; per-principal `corpus_<p_hash>.sqlite` WAL (`busy_timeout=5000`, `wal_autocheckpoint=1000`, `trigram` FTS5 tokenizer for ja/zh/en); snapshot-bound cursors (`cursor_stale` on drift); exact `indexed_pages / discovered_pages` coverage + skip reasons; adds `book_scan`, `stitch_and_ocr`, `form_fill_batch`, `image_batch`, `filing_proposal` (proposal-only, never moves files).
- **Acceptance:** `python3 -m pytest worker/tests/test_corpus_v11.py`.
- **Implementer / Reviewer:** **Spark** / **Gemini Neon High** — FTS5 + recipes with mandatory high-tier review of principal ACL & cursor snapshot invariants.

##### `U3.5` — **HARD GATE:** Pre-v1.1 Security, Redaction Sentinel, Corpus ACL & **Live `juju-vm` v1.1 Rollout Gate** (`B-07`, `M-22`)
- **Dependencies:** `U3.1`–`U3.4`.
- **Files:** `tests/security/test_v11_security.py`, `docs/document-processing-v11-security-review.md`.
- **Acceptance:** All 10 redaction sentinel channels verified zero-residue, preview auto-delete verified, cross-principal corpus isolation verified, prompt-injection stripping verified across all channels, signed-form protection verified, US-03/04/05/06/09/10/12 E2E green, plus live `juju-vm` v1.1 rollout + service restart verification + **Fresh Gemini Neon High Security Reviewer + E6 Sign-Off**.
- **Implementer / Reviewer:** **Spark** + **Fresh Gemini Neon High Security Reviewer** + **E6 Sign-Off**.

---

#### Phase 4 — v1.2 Pi Rollout & Optional Escalations

##### `U4.1` — ARM64 Image Build, Pi (`pi-doc`) Cgroup/RAM Soak Gate & Ansible Deploy (`M-18`)
- **Dependencies:** `U3.5`.
- **Files:** `deploy/ansible/inventory/pi-doc.yml`, `benchmarks/pi_soak_gate.py`.
- **Invariants:** Built via `docker buildx --platform linux/arm64` on `juju-vm` and transferred as SHA-256 tarball (zero builds/dev trees on Pi); proves cgroup v2 enforcement (`MemoryMax=2048M`, `CPUQuota=250%`, `TasksMax=128`), zero writes to SD card (`/mnt/expansion/muse/docstore`), rootless UID `0:0 → muse` bind ownership, OOM containment, and zero degradation of `deskgw`/`slot-sniper`/`torrenter`/`pi-muse`; `pi-muse2` remains `off`.
- **Acceptance:** Pi soak gate pass + remote `mcp pi document_capabilities` & 1-page OCR smoke + **E6 Pi Sign-Off**.
- **Implementer / Reviewer:** **Spark** / **E6**.

##### `U4.2` — Optional MCP Resources, 4 Prompts & `SEP-2663` Tasks Adapter
- **Dependencies:** `U2.7`.
- **Files:** `internal/mcpserver/{resources,prompts,tasks,extensions_test}.go`.
- **Invariants:** `artifact://sha256/{hash}` and `manifest://{job_id}` enforce per-principal grant ACLs and byte caps; capability-negotiated `io.modelcontextprotocol/tasks` delegates to `internal/jobs`; all tools remain 100% usable without resources/prompts/tasks.
- **Acceptance:** `go test -race ./internal/mcpserver/...`.
- **Implementer / Reviewer:** **Spark** / **Spark**.

##### `U4.3` — Benchmarked Layout Escalation Evaluation (Docling vs MinerU-Basic)
- **Dependencies:** `U3.5`, `U4.1`.
- **Files:** `benchmarks/layout_escalation/`.
- **Invariants:** Separate optional image/profile (`enable_docling`/`enable_mineru` remain `false` by default); MinerU custom Apache license reviewed before any adoption.
- **Acceptance:** Benchmark report + E6 adjudication.
- **Implementer / Reviewer:** **Spark** / **E6**.

---

## 8. Review / Test Loop, Whole-Set Coherence & Phase Gate Matrix

### 8.1 Executable Coordinator Loop (Per Unit)

1. **Design Check:** Verify prerequisite units are `signed-off` in `docs/document-processing-state.md` and required E6/Owner gates are cleared.
2. **Fresh Implementer:** Run assigned implementer (§7.2) with ONLY that unit's file ownership, invariants, and acceptance commands.
   - **Mandatory Spec-Contradiction Stop-and-Escalate Rule:** On any contradiction between Plan v2, upstream SDK/library behavior, OS/container constraints, or existing tests, **STOP immediately and escalate to Coordinator → E6**. Never faithfully implement a known-wrong spec.
3. **Fresh Independent Reviewer (never the implementer):** Run named reviewer tier (§7.2). Outputs structured `blocking` / `advisory` findings (not verdicts).
4. **Iterate & Escalate:** Fix all `blocking` findings and re-verify; escalate implementer one tier if a review loop fails twice; escalate any disputed finding or contract change to E6.
5. **State Update:** Coordinator updates `docs/document-processing-state.md` (unit status, verification ledger, quota ledger, exact plan hash if amended) before starting the next unit.

### 8.2 Whole-Set Coherence Pass (Before Every Release Gate)

1. **Contract parity:** `tools/list` snapshots (`off`/`read`/`full`), `schemas/v1/`, `deploy/client.py:ALL_TOOLS` (57), and `deploy/connector.example.json` match with zero drift.
2. **Timeout & payload parity:** Sync deadlines `<=25s`, async `wait_ms <=20000`, `document_render <=2.4 MiB` raw, all strictly below `client.py`'s 45s timeout and `MaxMessageBytes = 4 MiB`.
3. **Cross-platform Go build:** `go vet ./...`, `go test -race ./...`, `CGO_ENABLED=0` builds for `linux/amd64`, `linux/arm64`, and `windows/amd64` (host pack cross-platform; docpack Linux-only stub).
4. **Rollback & client compatibility:** Old 36-tool `client.py` works against new server; server rollback against existing docstore passes startup recovery without data loss.
5. **Repo & privacy hygiene:** Zero secrets, zero private receipts/transcripts, `gen_notice.py --check` green, clean logical commit stack.

### 8.3 Phase Gate Acceptance Matrix (`M-22`)

| Gate | Required System / Security / Performance Proofs | Sign-Off Authority |
|---|---|---|
| **Gate P0 (`U0.3` + `U0.4`)** | All 21 tool/op/wire 2020-12 schemas pass cross-language golden tests; synthetic `test/` (`N>=50`/class) meets §6.2 gates with Wilson CIs + failure taxonomy; zero private receipts used. | E6 |
| **Gate v1.0 MVP (`U2.7`)** | Container `--network=none` egress blocked; RO `artifacts/`/`models/` tamper blocked; `os.pipe` secret isolation; `openat2` symlink/hardlink/FIFO/home-root/cross-principal/session-mismatch attacks blocked; audit sentinel leak = 0; 10k-artifact startup `<250ms`; `light` p95 latency under `heavy` OCR measured; fault-injection tests at all 5 job commit boundaries pass; clean-VM/snapshot Ansible recreation + rollback pass; US-01/02/07/08/13/14 E2E via `client.py upload`/`download` SHA-256 verified; `pi-muse2` verified `off`. | Cross-Model Security Reviewer + E6 |
| **Gate v1.1 (`U3.5`)** | All 10 redaction sentinel channels = 0 residue; preview auto-delete verified; CJK forms 0 tofu in both `pypdfium2` & `pdftoppm`; signed/DocMDP refusal verified; per-principal FTS5 isolation & snapshot cursor staleness verified; prompt-injection `strip_and_flag` verified across all channels; US-03/04/05/06/09/10/12 E2E pass. | Cross-Model Security Reviewer + E6 |
| **Gate v1.2 Pi (`U4.1`)** | ARM64 tarball built on `juju-vm` & loaded on Pi; cgroup v2 `MemoryMax`/`CPUQuota`/`TasksMax` proven enforcing under load; zero SD card writes; rootless UID `0:0→muse` verified; OOM kills only worker container; `deskgw`/`slot-sniper`/`torrenter`/`pi-muse` unaffected. | E6 |

---

## 9. Security, Privacy and License Model

### 9.1 Layered Security Boundaries (Honest Scope)

| Layer | Mechanism | Prevents | Explicit Boundary / Caveat |
|---|---|---|---|
| **Network & Auth** | `tsnet` `:443` TLS, tailnet ACL, constant-time SHA-256 bearer, fail-closed WhoIs (`*server.Caller`) | Unauthorized network callers | Same boundary for `/mcp`, `/desktop/`, and `/docstore/v1/artifacts` |
| **Access & Session Binding** | `Caller.Allowed()` → `document_access` (`off` default), `Mcp-Session-Id → principal` binding (`403` on mismatch), `disabled_tools` override | Unauthorized doc tool discovery/calls; cross-principal session reuse | Does NOT restrict OS authority if `exec_command`/`write_file` are enabled (`B-02`); use separate instance for multi-tenant isolation (`pi-muse2`) |
| **Path & Artifact ACL** | `os.OpenRoot` + `unix.Openat2(RESOLVE_BENEATH\|RESOLVE_NO_SYMLINKS\|RESOLVE_NO_XDEV, O_NONBLOCK)`, `nlink==1` default, `export_roots` `O_CREAT\|O_EXCL`, per-principal `state/grants/` | TOCTOU symlink/hardlink escape, FIFO DoS, export overwrite, cross-principal hash-guessing read | Forbids `/` and home-dir roots covering `~/.ssh`, `~/.config`, `~/.gemini` |
| **Container & Immutability** | Rootless Docker `--network=none`, `--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges`, RO `artifacts/` & `models/`, `os.pipe()` FD secrets (zero disk `.pw`), immediate `jobs/<id>/` wipe, untrusted integrity-hashed `cache/` | Parser 0-day host escape, egress exfiltration, tampering with originals/models, password file leaks | Isolates host vs parsers; does NOT provide multi-tenant confidentiality between concurrent jobs of one instance (use separate instance+container per tenant) |
| **Untrusted Document Text** | `content_warning: "untrusted_document_text"` on ALL text fields; `hidden_text_policy: "strip_and_flag"` default; linear-time RE2 regex; static declarative recipes | Prompt injection via hidden layers/metadata/EXIF; ReDoS | Document text is always untrusted data |
| **Redaction & Audit** | Fresh `pikepdf.Pdf.new()`, all doc-level hidden channels stripped, lossless burn + post-burn OCR, 10-channel residue proof, preview auto-delete; audit logs ONLY `error_code` + validated enum tokens, zero host paths in outputs | Silent redaction leaks; audit/manifest secondary secret stores | Fails closed (`redaction_residue`) on any detected residue |

### 9.2 Secret & Privacy Matrix

- **PDF passwords (`password_ref`):** Stored ONLY in host `password_refs_file` (`0600`, non-symlink, owner UID); delivered ONLY via ephemeral UDS `secrets` → per-child `os.pipe()` FD (`REMOTE_MCP_SECRET_FD`). NEVER in tool args, argv, env, disk `.pw`, `audit.jsonl`, manifests, errors, or elicitation.
- **Private receipts & partial card digits:** Forbidden in Phase 0 `uv` venv, git commits, public fixtures, third-party services, `audit.jsonl`, and extracted KV manifests (card digits masked). Eligible on `juju-vm` ONLY inside Rootless Docker after `U2.7` + Owner `Q-03` approval; erasable via `artifact_manage(delete)`.
- **Signing keys:** Out of v1 (signing disabled; verify-only).

### 9.3 License & Distribution Posture (`M-13`, `M-14`, `Q-02`)

- **Distribution posture:** **Private local-only OCI image builds** on `juju-vm` (transferred privately to Pi via tarball; **never published to any public registry** without separate AGPL/GPL compliance review). Repo contains only our source, Dockerfile, and scripts.
- **Tiers:** Green (MIT/BSD/Apache code + weights + OFL font with `NOTICE`), Yellow (MPL-2.0 `pikepdf`/`OCRmyPDF`/`veraPDF`; LGPL `libvips`/`libheif`+`libde265` dynamic link; GPL CLI invoked unmodified `poppler-utils`/`ExifTool`), Amber (blocked until provenance pinned: `GC-Net` weights, `MinerU` custom license), Red (inspiration only: `PyMuPDF`, `Ghostscript` linked, `pillow-heif` GPL x265 wheel, `Marker`/`Surya` OpenRAIL-M, `DocTr++`, `rembg` BRIA, `MCP_Documents`/`docuwarp` unlicensed, `ML Kit`, `Stirling-PDF`).
- **Ghostscript exception:** Unmodified CLI included via `INCLUDE_GHOSTSCRIPT=1` for private local build only (`allow_ghostscript_fallback: true`); set `INCLUDE_GHOSTSCRIPT=0` for an AGPL-free image.

---

## 10. Open Owner Decisions, Safe Defaults & Do-Nothing Outcome

### 10.1 Owner Gates (Recorded Status as of 2026-12-25)

| # | Owner Gate | Status | Notes |
|---|---|---|---|
| **G-1** | **Standing build approval for `juju-vm`** | **APPROVED** | Autonomous build/test/sign on `juju-vm` until revoked (*"Approve all complete all items autonomously"*). |
| **G-2** | **Privileged Ansible Rootless Docker setup on `juju-vm` (`play-01-host-prereqs.yml`)** | **APPROVED** | Execute with `--check --diff` first and rollback recorded when Phase 2 (`U2.1`/`U2.7`) requires it. |
| **G-3** | **Private 7-receipt staging, retention & erasure (`Q-03`)** | **APPROVED IN ADVANCE (EXECUTION GATED)** | Strictly forbidden in Phase 0 `uv` venv; eligible ONLY inside Rootless Docker AFTER `U2.7` Part 1 + Part 2 live-VM gate pass. |

### 10.2 E6-Decided Defaults (Owner-Overridable; Safe If Yiyang Does Nothing)

| # | Decision | Safe Default | Do-Nothing Outcome |
|---|---|---|---|
| 1 | Container runtime (`Q-01`) | **Rootless Docker** on both `juju-vm` and Pi (Podman unsupported) | Single unified runtime, Ansible role, and UID-mapping model |
| 2 | Release slicing (`Q-04`) | **v1.0 MVP → v1.1 Expansion → v1.2 Pi Rollout** with pre-release security gates | Fastest path to safe end-to-end receipt/PDF/OCR workflow on `juju-vm` |
| 3 | Distribution & Ghostscript (`Q-02`) | **Private local-only builds**; `INCLUDE_GHOSTSCRIPT=1` + `allow_ghostscript_fallback: true` (never publish image publicly) | Full PDF/A fallback locally with zero public AGPL redistribution |
| 4 | Digital signing & signed forms (`Q-06`) | **Signing disabled (verify-only)**; signed reads ALLOW (inspect/find/search/extract/render/compare); mutation only refused — `form_fill` refuses signed/DocMDP PDFs unless `allow_invalidate_signatures: true` | Zero key-custody risk and zero silent signature invalidation |
| 5 | Artifact visibility & host sync (`Q-05`) | `artifact_visibility: "principal"` (strict per-principal grants); **independent host-local docstores** (no VM↔Pi auto-sync) | Clean principal ACLs and zero cross-host split-brain |
| 6 | `pi-muse2` document access | **`off`** (`deployment_profile: off`, `document_pack.enabled: false`) | `pi-muse2` untouched |
| 7 | Optional escalations & features | Docling, MinerU, GC-Net, semantic search, LibreOffice, RAW, URL fetch all **off / out of v1.0–v1.1** | Lean image, bounded RAM, zero SSRF/macro/license risk |
| 8 | Docstore quotas & TTLs | `15 GiB` VM / `100 GiB` Pi; `read_cache` 1h, `ephemeral_sensitive` 1h, `derivative` 7d, `job` 72h, `origin` explicit-delete | Bounded disk with clean privacy erasure via `artifact_manage` |

---

## 11. Rejected Alternatives with Reasons

| Alternative | Why Rejected |
|---|---|
| **Port PDF/OCR/CV to Go; in-process CPython (`cgo`/`cpy3`/`pythago`); WASM CPython (`goccy/go-python`)** | Quality loss/maintenance fork; breaks `CGO_ENABLED=0` cross-compiles; GIL/crash coupling; no native Linux wheels in WASM. |
| **MCP JSON-RPC chunked base64 file transfer (instead of `/docstore/v1/artifacts`)** | Hits `protocol.MaxMessageBytes = 4 MiB`, wastes 33% bandwidth + context tokens, and complicates resumable multi-MB PDF transfers; `remote-mcp` already has the `/desktop/` authenticated HTTP route pattern. |
| **Per-job worker containers spawned by `remote-mcp`** | Forces `remote-mcp` to hold a Docker socket (breaking no-Docker-socket / `NoNewPrivileges` hardening) and adds 3–8s cold start per call destroying warm ONNX/RapidOCR residency. Sibling Rootless Docker container + `os.pipe()` FD secrets + immediate staging wipe solves password/host isolation cleanly. |
| **Podman alongside Rootless Docker in v1** | Splits Ansible provisioning, systemd integration, UID mapping, and test matrix when Pi already runs Rootless Docker and `juju-vm` already has Docker 29.1.3 installed. |
| **Strict `OutputSchema` across all 36 legacy host tools in v1** | Optional per tool in MCP spec; enforcing rigid schemas across 36 heterogeneous legacy host tools risks breaking tested behavior for zero document-pack value. Enforce strictly on all 21 new doc/job tools. |
| **`mattn/go-sqlite3` or premature `modernc.org/sqlite` in Go Phase 1** | `mattn` requires CGO; `modernc` adds heavy transpiled deps before measured need. Single-writer `flock` + `fsync(file+dir)` atomic JSON with 10k-artifact benchmark and explicit `>25k`/`>500ms` migration trigger keeps Go minimal. |
| **Direct container `corpus_ro_roots` bind mount** | Bypasses Go `openat2` path guards and per-principal ACLs; routing `corpus_ingest` through Go-validated inputs + per-principal `corpus_<p_hash>.sqlite` closes the bypass. |
| **Unprivileged `uv` venv or `bwrap` for production or private receipts** | No parser/egress containment; `bwrap --unshare-net` empirically failed (`RTM_NEWADDR: EPERM`) on `juju-vm`. |
| **Big-bang v1.0 without pre-release security gate; Pi-first rollout; cross-host worker RPC** | Delays usable receipt workflow, concentrates security risk post-release, and endangers Pi production services (`deskgw`/`slot-sniper`/`torrenter`). |
| **Dedicated `vm doc` alias verb; 50–100+ tool sprawl; 2 portmanteau tools; MCP Tasks/Elicitation as primary contract; in-place overwrite** | Client schema drift; context/approval bloat or lost per-tool annotations; absent/incompatible client support; risk of clobbering originals. |
| **PyMuPDF (AGPL), PaddleOCR direct (ARM64 SIGSEGV), EasyOCR (stale), Marker/Surya (OpenRAIL-M), olmOCR (GPU VRAM), rembg BRIA (paid), Real-ESRGAN (hallucination), Stirling-PDF (open-core service), black-box "redaction", RapidOCR `tiny` for Japanese** | License, ARM64 stability, resource, fidelity, or correctness failures. |

---

## 12. Verification Ledger

### 12.1 Verified Directly in E6 Turns (2026-12-25, `juju-vm`)

| Fact | Method / Command | Observed Result |
|---|---|---|
| Repo & doc checksums | `git status -s`, `git log -n 5`, `sha256sum docs/*.md` | `main` at `51b82c3`, clean except `?? docs/`; Spark review (`2c1f0d46...`), brief, deep dive, frankenstein plan hashes matched. |
| `juju-vm` hardware, toolchain, sandbox | `uname -a`, `nproc`, `free -h`, `df -h .`, `go/python3/docker --version`, `id`, `docker info`, `command -v ...`, `cgroup.controllers`, `bwrap --unshare-net` | Linux 6.8.0-155 `x86_64`, 8 CPUs, 7.8 GiB RAM (6.6 GiB avail, 0B swap), 59 GB free, Go `1.27.5`, Python `3.12.3`, Docker `29.1.3`, `/usr/local/bin/uv`; `muse` (`uid=1000`) denied `/var/run/docker.sock`, no rootless Docker/Podman, `bwrap` failed `RTM_NEWADDR: EPERM`, cgroup v2 delegated `cpu memory pids`. |
| Go codebase, SDK `v1.8.0`, stdlib `os.Root` | Read `cmd/remote-mcp/main.go`, `internal/{protocol,mcpserver,host,server}/*`; `go doc mcp.NewStreamableHTTPHandler`, `mcp.StreamableHTTPOptions`, `os.OpenRoot`, `os.Root`; `go test ./...` | All Go tests pass (`host` 8.017s, `mcpserver` 0.003s, `server` 0.007s). Verified `Caller.Identity()` (`node:...\|user:...`) vs `Caller.Allowed()`, `NewStreamableHTTPHandler` `getServer` per **new session**, `os.OpenRoot` (`openat2`) in Go 1.27.5 stdlib, `golang.org/x/sys/unix` already in `go.mod`, `ConvertAck` deriving `ok` from `result.Error == ""`. |
| Unified client `deploy/client.py` | Read `deploy/{client.py,install_client.py,connector.example.json,test_client_batch.py}`; `python3 deploy/test_client_batch.py` | `batch client tests pass`. Verified 36 `ALL_TOOLS`, 45s HTTP timeout, 120s daemon timeout, single-flight mutex, M5 no-replay, `present_result()` image-to-`/tmp` `0600` & duplicate-text strip. |

### 12.2 Carried Forward from 2026-12-24 Research & Assumed / Prototype-Gated

- **Carried forward (V):** Seven Fukuoka receipt pixel/contrast measurements & 5/7 PoC behavior; Pi hardware/SD/expansion/rootless-Docker baseline; upstream licenses/versions/aarch64 wheels (`pikepdf.pdfa`/`sanitize`, RapidOCR `tiny` Japanese exclusion, DocAligner/DocQuadNet/UVDoc/pyHanko/pdfcpu/libvips details).
- **Assumed / Gated on Prototype or Target Probe (A):** Corner ensemble IoU/calibration, DocQuadNet ONNX vs NCNN parity, Japanese thermal OCR/KV accuracy, UVDoc/GC-Net A/B, `pikepdf.pdfa` vs `veraPDF` agreement, dual-renderer CJK form quality, constrained stitcher seam RMS (`U0.4`); 10k-artifact Go startup latency (`U1.2`); Rootless Docker provisioning & UID mapping on `juju-vm` (`U2.1`/`U2.7`); Pi `aarch64` latency/RSS/cgroup delegation/coexistence (`U4.1`); Docling vs MinerU table quality (`U4.3`).

---

## 13. Quota Ledger Entry

- **Pre-v1 baseline (2026-12-25):** Gemini weekly `100%` remaining, five-hour `100%`; agy Claude/GPT weekly `5%` remaining, five-hour `100%`; Claude Pro week `12%` used.
- **E6 design turn v1 (2026-12-25, Gemini Neon XHigh via `agy-bridge`):** runtime ~11m48s; 52 tool calls; input 213,986, output 72,072, cached read 2,279,496, thought 25,967, total 2,565,554 tokens. Post-v1 Gemini weekly `97%` remaining, five-hour `91%` remaining; agy Claude/GPT unchanged (`5%` / `100%`).
- **E6 adjudication & v2 turn (2026-12-25, Gemini Neon XHigh via `agy-bridge`):** runtime ~9m05s; 20 tool calls; input 305,684, output 73,056, cached read 2,508,478, thought 20,893, total 2,887,218 tokens. Gemini weekly `97% → 95%` remaining, five-hour `91% → 84%` remaining; agy Claude/GPT unchanged (`5%` weekly / `100%` five-hour).

- **E6 gate adjudication turn v2.1 (2026-12-25, Gemini Neon via `agy-bridge`):** Pre-turn coordinator preflight Gemini weekly `69%` remaining (reset 2026-12-27T03:51:46Z), five-hour `78%` remaining; agy Claude/GPT weekly `5%` remaining (not used). *[Coordinator placeholder: fill exact token usage, runtime, and post-turn delta from bridge reply JSON.]*
- **E6 default-lock gate turn v3 (2026-12-25 UTC / 2026-12-26 HKT, Gemini Neon via `agy-bridge`):** Pre-turn Gemini weekly `5%` remaining (reset `2026-12-27T03:51:46Z`), five-hour `23%` (`2026-12-26T00:38:25Z`); agy Claude/GPT weekly `0%`. Coordinator-filled: runtime ~3 min, 10 tool calls; input 538,395, output 28,742, cached read 967,782, thought 6,545, total 1,534,919 tokens. Post-turn Gemini weekly 5% -> 2% remaining, five-hour 23% -> 11% remaining (upper bound for this turn: a concurrent pl7-impl Neon turn was running in the same window); agy Claude/GPT weekly 0% unchanged.

---

## 14. Changelog

- **v3 (2026-12-26 HKT):** E6 default-lock gate adjudication post-`U2.0b` (`docs/u20b-heldout-report.md` PASS 1799/1800 on spent `heldout_v2`; full record in `docs/document-processing-e6-default-lock.md`):
  1. **Unlocked `U2.3` & `U2.4`** (upon `doc-u20b` merge under `M-C1`..`M-C3`) with locked baseline defaults: classical corner ensemble + `EdgeSnap` (fallback/cross-check), archival-colour master / Sauvola derivative / dewarp off / GC-Net off, RapidOCR `PP-OCRv6-small` + `PP-OCRv4` cls primary OCR (`limit_side_len=736, box_thresh=0.5, unclip_ratio=1.6`), arithmetic-validated KV review-routing invariant, and `pikepdf.pdfa` advisory (`claim_unverified`, 50/50 host `veraPDF 1.30.4` agreement).
  2. **Hybrid guardrail + supplementary gate `U2.0c`:** DocAligner enters `U2.3` as `advisory_crosscheck` (never unilateral auto-crop); Tesseract stays default-off opt-in; OCRmyPDF uses Ghostscript-free `--pdfa-backend internal` (fixing U2.1b probe); compact pre-registered gate **`U2.0c`** (400 corner + 150 OCR/PDF-A + 100 EN-KV fixtures, Pillow `13.0.0` reconciled, runs parallel with `U2.6`) gates promotion before `U2.7` Part 2.
  3. **English KV:** Locked `en_kv_always_review: true` in `U2.4` until `U2.0c` passes `total+date >= 0.92`, `wrong_confident == 0`, `arithmetic_ok >= 0.85`, `merchant >= 0.85`.
  4. **Quota rebalancing:** De-escalated `U2.3`, `U2.4`, `U2.6`, `U2.0c`, and `U2.7` harness/review to **Spark** to conserve final 5% Gemini weekly quota for E6 sign-off (agy Claude/GPT 0%).
- **v2.1 (2026-12-25 HKT):** E6 gate adjudication (Decisions A–F in `docs/document-processing-e6-adjudication.md` §4) on baseline `a549196`:
  1. **U0.3 (`fcebfac`/`22b0dab`):** `FREEZE WITH CONDITIONS` (`C-A1` full bundled JSON Schema + `ValidateWorkerArgs` gate; `C-A2` audit/error non-leak of whitelisted form-field maps), plus `internal/server` `umask 0002` test-dir chmod hygiene in `U1.3`.
  2. **U0.4 (`5590ee1`, FAIL 673/675):** Partial gate blocking ONLY `U2.3`/`U2.4` engine-default lock-in; provisional defaults expire before `U2.3`/`U2.4`; inserted named unit **`U2.0` (`U2.0a` ∥ `U1.3`/`U1.4`, `U2.0b` one-shot inside `U2.1` container → E6 lock in `Plan v3`)**.
  3. **`U1.3` → `U1.4`:** Authorized sequentially (`U1.3` Neon High integrating merged `internal/docstore`; `U1.4` rebalanced to Spark against live `U1.3` endpoints).
  4. **Models (Decision F):** Pin DocAligner (`lcnet100`/`fastvit_t8`), RapidOCR `ppocrv6-small` + `ppocrv4-cls`, Debian bookworm Tesseract (`U2.1`), host/CI-only veraPDF (waive worker JVM); defer DocQuadNet-256 & UVDoc to v1.1/post-`U2.7`; reject GC-Net; exclude amber `rapidocr-dicts-fonts`.
  5. **Rollout & Quota:** Made live `juju-vm` production rollout + restart/rollback verification explicit Part 2 of `U2.7`/`U3.5` (per *"Roll out on VM too remember"*), updated Owner Gates G-1..G-3 to approved status, and switched `U2.7`/`U3.5` independent security review from 5%-remaining agy Claude/GPT to fresh Gemini Neon High + E6.
- **v2 (2026-12-25 HKT):** Adjudicated all 46 findings (`B-01`..`B-10`, `M-01`..`M-24`, `m-01`..`m-06`, `Q-01`..`Q-06`) from Spark design review (`docs/document-processing-design-review.md`; full record in `docs/document-processing-e6-adjudication.md`). Major architectural upgrades:
  1. Added authenticated streaming binary transfer route `/docstore/v1/artifacts` + resumable `/docstore/v1/uploads` and `deploy/client.py upload`/`download` (`B-01`).
  2. Split `deployment_profile` vs `document_access` (fail-closed `off`), matched against `*server.Caller` via `Caller.Allowed()`, added `Mcp-Session-Id → principal` binding middleware, and documented honest host-tool authority (`B-02`, `M-24`).
  3. Froze `protocol.StructuredError`, `Convert`/`ConvertAck`/`present_result` wire contract, strict 2020-12 `OutputSchema` on all 21 doc/job tools (omitted on legacy 36 host tools), and added `artifact_manage` (21 total doc/job tools) + per-instance tool-count table (`B-03`, `M-02`, `M-16`, `m-02`).
  4. Froze job state machine, terminal immutability, canonical idempotency hashing, 5-step crash-safe commit ordering, `flock` + `fsync(file+dir)` + CRC32 quarantine durability, and 10k-artifact startup benchmark (`B-04`, `M-03`).
  5. Eliminated filesystem `.pw` files via ephemeral UDS → per-child `os.pipe()` FD secret delivery, added `accepted`/`pre_cancelled`/15s-heartbeat/30s-read-deadline UDS hardening, per-op resource table, and honest container trust-domain documentation (`B-05`, `M-04`, `M-05`, `M-21`).
  6. Mandated `os.OpenRoot` + `unix.Openat2(RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS|RESOLVE_NO_XDEV, O_NONBLOCK)` for `allowed_roots`/`export_roots` + per-principal artifact grant ACLs (`artifact_visibility: "principal"`) (`B-06`, `Q-05`).
  7. Confined Phase 0 `uv` venv strictly to synthetic fixtures (`N>=50`/class, disjoint tune/test, Wilson CIs), forbade private receipts until post-`U2.7` Rootless Docker container + owner `Q-03` approval, sliced releases into **v1.0 MVP → v1.1 Expansion → v1.2 Pi Rollout**, and inserted hard pre-release security gates (`U2.7`, `U3.5`, `U4.1`) + Phase Gate Acceptance Matrix (`B-07`, `M-06`, `M-07`, `M-22`, `Q-03`, `Q-04`).
  8. Specified fresh-PDF redaction rebuild stripping all document-level hidden channels, 10-channel residue proof + detector re-run + uniform mask + outside SSIM + preview auto-delete, signed-form fail-closed refusal (`signed_form_protected`), per-principal FTS5 corpus ACL (no container `corpus_ro_roots`), hidden-text `strip_and_flag`, and audit `error_code`-only redaction (`B-08`, `M-10`–`M-12`, `M-15`, `M-20`, `Q-06`).
  9. Standardized on **Rootless Docker** (`Q-01`), designed executable 3-play Ansible recreation + local `docker buildx` tarball distribution + private local-only copyleft posture (`Q-02`) + rollout/rollback compatibility matrix (`B-09`, `M-13`, `M-14`, `M-17`, `M-18`).
  10. Froze canonical image/PDF coordinate systems, opaque `cursor`/`ref` tokens, `confidence_summary`, Linux-only `document_pack` build tag, `U0.3` discriminated `oneOf` schema gate, File-Ownership Matrix, and quota-calibrated Implementer/Reviewer pairings (`B-10`, `M-01`, `M-08`, `M-09`, `M-19`, `M-23`, `m-01`–`m-06`).
- **v1 (2026-12-25 HKT):** Initial E6 plan reconciling `juju-vm` dev move, `remote-mcp` rename, Pi services-only, `mcp`/`vm` aliases, and codebase probes.
