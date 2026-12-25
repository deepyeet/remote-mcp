# Document-processing pack — persistent state

Last updated: 2026-12-26 HKT, after the 63-tool integration was merged to `main` at `7e6a126`; next is U2.1 (see checkpoint at end of file). Prior: 2026-12-25 HKT E6 gate adjudication (`docs/document-processing-e6-adjudication.md` §4 + `docs/document-processing-e6-plan.md` **v2.1**).

## Current step

E6 gate adjudication complete on `main` at `a549196`. **Merged on `main`:** `U0.1` (`905c501`/`c048b68` + cls rename `f7c0f4f`), `U0.2` (`7aefd79`/`231b8d1`), `U0.4` (`194ae36`/`5590ee1`, FAIL 673/675), `U0.3` (`fcebfac`/`22b0dab`, 8 review rounds), `U1.1` (`37f50f5`/`8e55b8c`), and `U1.2` (`dd09514`/`a549196`, landed as `internal/docstore`).
- **Decision A (`U0.3`):** **`FREEZE WITH CONDITIONS`** (`C-A1`, `C-A2`) — unblocks `U1.3`, `U1.4`, and Phase 2.
- **Decision B (`U0.4` FAIL 673/675):** **Partial gate** — blocks ONLY `U2.3`/`U2.4` engine-default lock-in; provisional U0.4 defaults expire before `U2.3`/`U2.4`; fresh pre-registered held-out amendment unit **`U2.0` (`U2.0a` + `U2.0b`)** required.
- **Authorized now:** Run **`U1.3` (Neon High) → `U1.4` (Spark)** sequentially AND **`U2.0a` (Spark: v1.0 model pins + pre-registered `heldout_v2/`)** in parallel, then **`U2.1` (Neon High)** → **`U2.2`/`U2.5`/`U2.0b` (Spark)** → **E6 `U2.0b` Default-Lock Gate (`Plan v3`)** → **`U2.3`/`U2.4`** → **`U2.6`** → **`U2.7` (Security + Live `juju-vm` v1.0 Production Rollout)**.

## Owner approvals and scope (Owner Gates — All Approved)

- 2026-12-24: Yiyang directed Frankenstein/ultimate MCP research from open-source projects/code/features for JPG scan processing, PDFs, document processing, stitching, form filling, image processing, etc.
- 2026-12-25: Yiyang said, verbatim: "Send both docs to e6, note that skills have updated to move all development on the VM with a new tool alias for mcp itself. Take a look"
- 2026-12-25: Yiyang said, verbatim: "Approve all complete all items autonomously"
- 2026-12-25: Yiyang said, verbatim: "Roll out on VM too remember". Interpretation: `juju-vm` is a first-class production rollout target, not only the development/build host. v1.0 MVP (`U2.7` Part 2) and v1.1 expansion (`U3.5` Part 2) must be deployed and verified live on `juju-vm` (`vm-doc` profile, rootless Docker worker, docstore, client upload/download, document/job tools callable through the VM MCP alias). Pi v1.2 is additional, not a replacement. Final acceptance requires live VM verification evidence, rollback path, Ansible recreation, and service health after restart.
- **Owner Gate G-1 (Standing build approval for `juju-vm`): APPROVED.** Standing approval to build/test/sign transferred trees of his own repos on `juju-vm` despite execution-risk check, autonomously, until revoked; quote verbatim in build/test/sign briefs.
- **Owner Gate G-2 (Privileged Ansible Rootless Docker prereqs on `juju-vm`): APPROVED.** May run `play-01-host-prereqs.yml` (`docker-ce-rootless-extras`, `uidmap`, `slirp4netns`, subuid/subgid, cgroup delegation, linger for `muse`) when Phase 2 requires it, with `--check --diff` first and rollback recorded.
- **Owner Gate G-3 (Private 7-receipt staging, retention & erasure — `Q-03`): APPROVED IN ADVANCE, EXECUTION GATED.** Strictly forbidden in Phase 0 `uv` venv; eligible ONLY inside Rootless Docker AFTER `U2.7` Part 1 + Part 2 (live `juju-vm` rollout) pass, using recommended retention/erasure (explicit `artifact_manage(delete)` after validation, 1h TTL previews/overlays, no third-party upload, no card digits in logs/reports).
- **Autonomous completion scope:** Complete Phases 0–4 autonomously, including stacked commits, reviews, tests, E6 gates, Ansible recreation, live `juju-vm` v1.0/v1.1 deployment, Pi v1.2 rollout, and post-`U2.7` private receipt validation. Never force-push, never push unless explicitly authorized for that step, never publish container images publicly, keep `pi-muse2` document access `off`.

## Environment

- Development & v1.0/v1.1 primary production host: `juju-vm` (Hyper-V Ubuntu 24.04, user `muse`, no sudo, `x86_64`, 8 CPUs, 7.8 GiB RAM / 6.6 GiB avail / 0B swap, 59 GB free disk, Go `1.27.5`, Python `3.12.3`, `/usr/local/bin/uv`, Docker `29.1.3` [rootful only; `muse` denied `/var/run/docker.sock` until `play-01-host-prereqs.yml`], cgroup v2 delegated `cpu memory pids`, `bwrap --unshare-net` blocked `RTM_NEWADDR: EPERM`).
- Repo: `~/workspace/dev/repos/remote-mcp`, branch `main` at `a549196` (pre-this-adjudication commit), ahead of `origin/main`.
- Pi (`pi-muse`): services-only (`deskgw`, `pi-muse`/`pi-muse2`, `slot-sniper`, `torrenter`). Constraints for v1.2 `pi-doc`: `aarch64`, 3.7 GiB RAM, SD ~2.4 GB free, `/mnt/expansion/muse` ~19 TB free, existing Rootless Docker, no sudo. Never place dev trees, image builds, or bridges on Pi.
- `juju-wsl`: retired (`muse` removed). Never route dev, builds, or workers to WSL.
- Client & aliases: unified `deploy/client.py` + `deploy/install_client.py` + per-instance `connector.json` (45s HTTP timeout, 120s daemon timeout, single-flight mutex, M5 no-replay, image-to-`/tmp` `0600`, duplicate structured-text strip). Muse VM aliases: `mcp <vm|pi> <tool> [json]`, `vm <tool> [json]`.
- Bridges: `juju-vm` primary (`agy-bridge`, `claude-bridge`). Pi bridges stale — never use.

## Inputs & Outputs

- `docs/document-processing-research-brief.md` sha256 `3ba05f53ee4d439344f226ab0eef7d827f140f3a282c22899d303a8a2978c41a`
- `docs/document-processing-deep-dive.md` sha256 `651929919f167a0a64f2e90e498164c45252a60d6ea8c8dc8d0b656a250d8833`
- `docs/frankenstein-mcp-plan.md` sha256 `6face79c6cd3acb53fa49f9993db65ed47ffbfb9368d7d203a83813331cca7db`
- `docs/document-processing-e6-brief.md` sha256 `5fc440b3f8018f7d67fc1075336528f71496e545afc7006d5937439fdbb798e6`
- `docs/document-processing-design-review.md` sha256 `2c1f0d4682c92a2a2c01701376aedba2831ea04599bbee76ce9100f7c7eed2ca` (355 lines)
- `docs/u04-prototype-report.md` sha256 `be7eb7fe57929541b799c6a7f0cb94259fe507bb1f01e5ec30602827ca73ba03` (375 lines)
- `docs/license-ledger.md` sha256 `1913372502084a363bcf5f1f41b96de67fa7673640b9643f3f46ab2b01f85` (326 lines)
- `docs/document-processing-e6-adjudication.md` sha256 `88f5690743897aa5f8b1f678b0c716dff927452fbc6a00d70113904621cd7858` (191 lines; includes §4 2026-12-25 Gate Adjudication A–F)
- `docs/document-processing-e6-plan.md` **v2.1** sha256 `29d310d74f848bb6e5a9ce3f4c4d2a58a5389cf0451b0a3d15e2ee26f6b1cda8` (845 lines)

*(Rule per m-01: any edit to `docs/document-processing-e6-plan.md`, including quota updates, must update its SHA-256 and line count here in the same step.)*

## Decisions (Plan v2 + 2026-12-25 Gate Adjudication A–F)

- **Core architecture (v2, settled):** Authenticated streaming HTTP `/docstore/v1/artifacts` (+ `/docstore/v1/uploads`) + `client.py upload/download`; `deployment_profile` vs `document_access` matched via `*server.Caller` + `Mcp-Session-Id → principal` binding (`403` on mismatch); `protocol.StructuredError`, strict 2020-12 `OutputSchema` on 21 doc/job tools (`nil` on legacy 36 host tools), `artifact_manage` (57 `ALL_TOOLS`); `flock` + atomic JSON/dir-fsync + CRC32 `internal/docstore`; Rootless Docker standardized on VM + Pi; `os.pipe()` FD password delivery (zero disk `.pw`); `os.OpenRoot` + `unix.Openat2` descriptor path confinement + per-principal grant ACLs; 3-play Ansible recreation + private local-only builds; fresh-PDF redaction + 10-channel residue proof; fail-closed refusal on signed/DocMDP forms; per-principal FTS5 corpus; `error_code`-only audit.
- **Decision A (`U0.3` freeze):** **`FREEZE WITH CONDITIONS`** at `fcebfac`/`22b0dab`. Bounded secret-closure residual accepted as defense-in-depth behind closed `additionalProperties: false` schemas, subject to mandatory consumer conditions **`C-A1`** (full bundled JSON Schema 2020-12 + `ValidateWorkerArgs`/`validate_frame` gate; never `NormalizeToolArgs` or denylist alone in `U1.3`/`U2.1`) and **`C-A2`** (zero logging/echoing of whitelisted form-field map values `values`/`records`/`field_overrides` in `U1.3` audit/errors).
- **Decision B (`U0.4` gate):** **Partial gate** — FAIL 673/675 (`pdf_encrypted` harness substring defect, zero prototype leak; 1 review-routed KV miss) blocks ONLY `U2.3`/`U2.4` engine-default lock-in. Provisional defaults **expire before `U2.3`/`U2.4`**. Spent `test/` split is NEVER rescored.
- **Decision C (`U1.3` / `U1.4`):** Authorized **sequentially** (`U1.3` **Gemini Neon High** / Spark rev, integrating merged `internal/docstore` + fixing `internal/server/server_test.go` `umask 0002` `t.TempDir()` chmod hygiene → `U1.4` **Spark** / Spark rev against live `U1.3` endpoints).
- **Decision D & E (Phase 2 sequence + `U2.0` fresh held-out amendment + live VM gate):**
  - `U2.0a` (**Spark**, parallel with `U1.3`/`U1.4`): pin v1.0 models in `ledger.json` + commit `benchmarks/preregistration-v2-amendment.json` + fresh `heldout_v2/` (`N>=25`/class) BEFORE any run.
  - `U2.1` (**Gemini Neon High**, after `U1.4` + `U2.0a`): Rootless Docker image + supervisor (`C-A1`, `os.pipe()`, `accepted`, heartbeat, `killpg`) + 3-play Ansible.
  - Parallel after `U2.1`: `U2.0b` (**Spark** one-shot `heldout_v2/` inside `U2.1` container → **E6 Default-Lock Gate `Plan v3`**), `U2.2` (**Spark** read ops), `U2.5` (**Spark** transform/sanitize).
  - After E6 `U2.0b` lock: `U2.3` (**Neon High** `scan_process`) ∥ `U2.4` (**Spark** / **Neon High** rev `document_ocr`) → `U2.6` (**Spark** / **Neon High** rev core 5 recipes) → **`U2.7`** (**Spark** harness + fresh **Gemini Neon High** security reviewer + **E6** sign-off; **no agy Claude/GPT routing**), including mandatory **Part 2: Live `juju-vm` production rollout & restart/rollback verification**.
- **Decision F (Model pins / waivers):**
  - **PIN:** `DocAligner` (`lcnet100` + `fastvit_t8`, Apache-2.0 ONNX, no runtime-downloading pip package; `U2.0a`), `RapidOCR` `ppocrv6-small` + `rapidocr-ppocrv4-cls` separately (`U2.0a`), `Tesseract` + `tesseract-traineddata` (pinned Debian bookworm packages in `U2.1`), `veraPDF` + `verapdf-profiles` (pinned **host/CI gate tool ONLY**; **WAIVE** per-job worker JVM inclusion).
  - **DEFER (v1.1 / post-`U2.7`):** `DocQuadNet-256` (revisit only if private receipts fail DocAligner+classical), `UVDoc` (revisit in v1.1 `book_scan` or if private page 5 fails OCR under perspective-only; `dewarp` default `"off"` in v1.0).
  - **REJECT / DROP (v1.0–v1.2):** `GC-Net` (`gc-net-weights`/`gcdrnet-drnet`, amber weights provenance; classical luminance-ratio division sufficient).
  - **EXCLUDE:** `rapidocr-dicts-fonts` (amber; confirm zero standalone dict/font files ship in `U2.1`).

## Open Conditions & Waivers

- **`C-A1` (open, binding on `U1.3` & `U2.1`):** Full bundled JSON Schema 2020-12 validation + `ValidateWorkerArgs`/`validate_frame` enforced on every call/frame; never gate on `NormalizeToolArgs` or secret denylist alone.
- **`C-A2` (open, binding on `U1.3`):** Audit redaction and error sanitization never log/echo values from whitelisted form-field maps (`values`, `records`, `field_overrides`), verified by sentinel test.
- **Test hygiene (`U1.3`):** Fix `t.TempDir()` chmod (`0700`) in `internal/server/server_test.go` so `go test ./...` passes under `umask 0002` without weakening production `checkParentSafety`.
- **Waiver (`veraPDF` runtime):** Per-job worker JVM/veraPDF waived; host/CI-only reference gate verifies `pikepdf.pdfa` agreement (`U2.0b`/`U2.4`/`U2.7`), runtime reports `pikepdf.pdfa` verdicts honestly (`not_checked` never `pass`).
- **Provisional-default expiry (`U0.4`):** U0.4 defaults expire before `U2.3`/`U2.4`; hard-blocked until `U2.0b` + E6 `Plan v3` lock.

## Unit status

- **Merged on `main`:**
  - Design docs: Research brief, Deep dive, Plan v1/v2/v2.1, Spark design review, E6 adjudication (§1–§4).
  - `U0.1` (license ledger + `NOTICE` generator): **MERGED** (`905c501`/`c048b68` + cls rename `f7c0f4f`).
  - `U0.2` (synthetic benchmark corpus, 1350 fixtures): **MERGED** (`7aefd79`/`231b8d1`).
  - `U0.3` (2020-12 tool/op/wire schemas + Go/Python codecs, 8 fix rounds): **MERGED** (`fcebfac`/`22b0dab`) — **FROZEN WITH CONDITIONS (`C-A1`, `C-A2`)**.
  - `U0.4` (synthetic Phase 0 prototypes): **MERGED** (`194ae36`/`5590ee1`) — **FAIL as scored 673/675** (partial gate blocking ONLY `U2.3`/`U2.4` pending `U2.0`).
  - `U1.1` (pack registry, annotations, OutputSchema, `*Caller` access, session binding): **MERGED** (`37f50f5`/`8e55b8c`).
  - `U1.2` (atomic JSON jobs/artifacts/grants lifecycle store, `internal/docstore`): **MERGED** (`dd09514`/`a549196`).
- **Authorized next (immediate):**
  - `U1.3` (`/docstore/v1/artifacts` + `openat2` + UDS + `docpack` + `C-A1`/`C-A2` + audit + `internal/server` umask test hygiene) — **Neon High** / Spark rev.
  - `U2.0a` (v1.0 model ledger pins + pre-registered `heldout_v2/` amendment, parallel with `U1.3`/`U1.4`) — **Spark** / Spark rev.
  - `U1.4` (`deploy/client.py` upload/download + 57 tools + loopback E2E, after `U1.3`) — **Spark** / Spark rev.
- **Authorized Phase 2 (`v1.0 MVP`, after `U1.4` + `U2.0a`):**
  - `U2.1` (Rootless Docker image + pinned Tesseract/OCRmyPDF + supervisor + 3-play Ansible) — **Neon High** / Spark rev.
  - Parallel after `U2.1`: `U2.0b` (**Spark** + **E6 Lock Gate**), `U2.2` (**Spark**), `U2.5` (**Spark**).
  - After E6 `U2.0b` lock: `U2.3` (**Neon High**) ∥ `U2.4` (**Spark** / **Neon High** rev) → `U2.6` (**Spark** / **Neon High** rev) → `U2.7` (**Spark** + fresh **Neon High** security rev + **E6**; Part 1 Security/Recreation + Part 2 Live `juju-vm` v1.0 rollout).
- **Post-v1.0 MVP:**
  - Phase 3 (`v1.1 Expansion`): `U3.1` (image/stitch), `U3.2` (CJK/flat/signed forms), `U3.3` (redaction + 10-channel proof), `U3.4` (per-principal FTS5 corpus + remaining 5 recipes), `U3.5` (Security + Live `juju-vm` v1.1 rollout).
  - Phase 4 (`v1.2 Pi & Escalations`): `U4.1` (Pi ARM64/soak/coexistence/Ansible), `U4.2` (MCP Resources/Prompts/Tasks), `U4.3` (Docling vs MinerU bench).

## Quota ledger

- Before v1 turn (2026-12-25): Gemini weekly `100%` remaining, five-hour `100%`; agy Claude/GPT weekly `5%` remaining, five-hour `100%`; Claude Pro week `12%` used.
- E6 design turn v1 (2026-12-25, Gemini Neon XHigh via `agy-bridge`): ~11m48s, 52 tool calls, total 2,565,554 tokens. Gemini weekly `100% → 97%`, 5h `100% → 91%`.
- E6 adjudication & plan v2 turn (2026-12-25, Gemini Neon XHigh via `agy-bridge`): ~9m05s, 20 tool calls, total 2,887,218 tokens. Gemini weekly `97% → 95%`, 5h `91% → 84%`.
- Coordinator preflight before 2026-12-25 gate adjudication turn: Gemini weekly `69%` remaining (reset 2026-12-27T03:51:46Z), five-hour `78%` remaining; agy Claude/GPT weekly `5%` remaining (do not route anything there).
- E6 gate adjudication turn v2.1 (2026-12-25, Gemini Neon via `agy-bridge`): *[Coordinator to fill exact token usage, runtime, and post-turn delta from bridge reply JSON; update plan SHA-256 if plan §13 is edited.]*

## Verification ledger

Verified (2026-12-25 on `juju-vm`, E6 gate adjudication turn at `a549196`):
- Git history & clean tree verified: `U0.1` (`c048b68` + `f7c0f4f`), `U0.2` (`231b8d1`), `U0.4` (`5590ee1`/`194ae36`), `U0.3` (`22b0dab`/`fcebfac`), `U1.1` (`8e55b8c`/`37f50f5`), `U1.2` (`a549196`/`dd09514`).
- Directly inspected U0.3 artifacts: `schemas/v1/{worker_frames,error,tools/form_fill,tools/document_redact}.schema.json`, `internal/worker/proto.go` (incl. Round 8 secret closure & denylist docs), `worker/proto.py`, `worker/tests/test_proto.py` (`test_bounded_secret_closure_r8`, `test_schema_property_secret_audit_r7`), `docs/u04-prototype-report.md`, `docs/license-ledger.md`, and `deploy/doc-worker/ledger.json`.
- Live test execution:
  - `go test -count=1 ./internal/worker/... ./internal/docstore/... ./internal/pack/... ./internal/mcpserver/...` → all PASS (`worker` 0.877s, `docstore` 8.534s, `pack` 0.053s, `mcpserver` 0.274s).
  - `umask 0022 && go test -count=1 ./internal/server/...` → PASS (`0.048s`). Under default shell `umask 0002`, `TestCheckParentSafetyChainToRoot` and `TestAuditLogPathValidation` fail because `t.TempDir()` creates `0775` dirs (logged for `U1.3` test hygiene).
  - `uv run --project benchmarks pytest worker/tests/ deploy/doc-worker/tests/` → `85 passed in 3.86s` (27 proto + 8 schema + 50 ledger tests).
  - `python3 deploy/doc-worker/gen_notice.py --check` → `license ledger OK: ledger valid, NOTICE consistent`.
  - `python3 deploy/test_client_batch.py` → `batch client tests pass`.
  - `python3 schemas/v1/bundle.py --check` → `OK: 42 standalone bundled schemas match authored sources deterministically`.

Assumed / gated on upcoming units:
- DocAligner `lcnet100`/`fastvit_t8` raw-heatmap accuracy, OCRmyPDF+RapidOCR+Tesseract accuracy, and `pikepdf.pdfa` vs `veraPDF` agreement inside `U2.1` container (`U2.0b` on fresh `heldout_v2/`).
- Rootless Docker Ansible provisioning, socket bind, UID `0:0→muse`, clean-VM recreation, live `juju-vm` production rollout & rollback (`U2.1`/`U2.7`).
- Blind private 7-receipt validation inside Rootless Docker (post-`U2.7`, G-3).
- Pi `aarch64` per-engine latency/RSS, cgroup enforcement, and service coexistence (`U4.1`).

## Next step

Coordinator (Muse):
1. Fill this E6 gate adjudication turn's quota delta (updating plan SHA-256 in state file if §13 of `docs/document-processing-e6-plan.md` is edited).
2. Dispatch in parallel immediately:
   - **`U1.3`** (**Gemini Neon High** implementer, fresh **Spark** reviewer): `/docstore/v1/artifacts`, `openat2`, UDS client, `docpack` integrating `internal/docstore`, conditions `C-A1`/`C-A2`, sanitized audit, and `internal/server` `umask 0002` test-dir chmod hygiene.
   - **`U2.0a`** (**Spark** implementer, fresh **Spark** reviewer): pin v1.0 models (`DocAligner` `lcnet100`/`fastvit_t8`, `RapidOCR` `ppocrv6-small` + `ppocrv4-cls`, host `veraPDF` + profiles) in `ledger.json`/`MANIFEST.sha256` + commit pre-registered fresh `heldout_v2/` amendment (`benchmarks/preregistration-v2-amendment.json`).
3. Immediately after `U1.3` merges, dispatch **`U1.4`** (**Spark** implementer, fresh **Spark** reviewer) against live `U1.3` endpoints.
4. Immediately after `U1.4` and `U2.0a` merge, dispatch **`U2.1`** (**Gemini Neon High**, Spark rev: Rootless Docker image + pinned Tesseract/OCRmyPDF + supervisor + 3-play Ansible).
5. After `U2.1` merges, dispatch **`U2.0b`** (Spark one-shot inside `U2.1` container → return to E6 for `Plan v3` default lock), **`U2.2`** (Spark), and **`U2.5`** (Spark) in parallel.
6. After E6 locks defaults from `U2.0b`, dispatch **`U2.3`** (Neon High) ∥ **`U2.4`** (Spark / Neon High rev) → **`U2.6`** (Spark / Neon High rev) → **`U2.7`** (Pre-v1.0 Security + Live `juju-vm` Production Rollout Gate).

## Checkpoint 2026-12-26 00:01 HKT (owner-requested)

- Local document main: `d4a7e68`, ahead 26 / behind 51 vs `origin/main` `39531c1` (merge-base `51b82c3`). Merged locally: U0.1, U0.2, U0.3 (freeze with conditions), U0.4 (FAIL 673/675, partial gate), U1.1, U1.2, U2.0a (model pins + heldout_v2 preregistration, merge `d4a7e68`; heldout generated/verified 1,800 fixtures, NOT scored).
- U1.3: branch `doc-u13` at `c280a1d`, round-9 re-review DO NOT MERGE, round-10 fix in progress. Round-9 blocking: B1 subfragment cap counts worker fragments (5 padded worker subfragments + host whole leaf missed); B2 host inventory incomplete (`exported_rel_path`, leading-zero `00`-`09`, hint prose, `87654321` tiling). Majors: M1 single-char/unicode spaced paths, M2 `гs` + л/и/я/π homoglyphs, M3 unrecognized/deep language key behind `en` sibling + native variants. Race docpack PASS at c280a1d.
- Live VM: still 36 tools, no doc worker deployed. v1.0/v1.1 live VM rollout remains mandatory (U2.7/U3.5), Pi additional.
- Push: document branches pushed early per git-for-agents rule (see below); local main pushed as checkpoint branch, NOT to origin/main (non-fast-forward, tooling wave landed). No force-push.
- Merge/rebase strategy vs origin/main tooling wave: do NOT rebase the document stack mid-U1.3 (would invalidate review hashes). After U1.3 merges into document main, create integration worktree/branch from current `origin/main`, merge document checkpoint (merge commit preserving unit hashes), resolve overlap, full race + independent review, push integration branch, merge to main only when green. Overlap since merge-base is only 6 files: `cmd/remote-mcp/main.go`, `deploy/config.example.json`, `internal/host/runtime.go`, `internal/server/audit.go`, `internal/server/config.go`, `internal/server/server_test.go`. Re-fetch before integration; if origin/main moved, merge current tip, never rebase reviewed doc commits.
- Quota routing (owner checkpoint 2026-12-26 00:01 HKT): Gemini 5h 7% remaining, reset 19:38Z — do not start heavy Neon/E6 turns until reset unless blocking; Claude session 100%, reset 17:00Z — Spark-direct fix/review is the workhorse now; agy Claude/GPT weekly 0% — no routing there (also E6 decision: no agy Claude/GPT for U2.7). E6 adjudication turn, if needed, waits for Gemini reset or uses smallest possible brief.
- U1.3 adversarial loop stopping criteria: YES, needs E6 adjudication rather than endless variant rounds. Rounds 1-9 each closed named cases and review found same-class variants (secret split/host vocabulary/host-path encodings/engine homoglyphs/language aliases are open-ended denylist surfaces). Coordinator recommendation to E6: (1) fix round-10 named B1/B2/M1-M3; (2) one adversarial re-review; (3) E6 then adjudicates residual-risk acceptance with explicit bounds (e.g. worker is our own pinned container, not arbitrary attacker code; secrets are document passwords, threat is accidental echo/log leakage, not exfiltration to a third party — caller already supplied the password; host-path/engine/language checks are defense-in-depth behind closed schemas C-A1 and container isolation) vs structural fix (allowlist-only worker output channels / drop free-text worker fields entirely). Merge gate should be: no whole-secret echo, no split across <=4 worker fragments or host-generic tiling, named encodings closed; exotic homoglyph/encoding variants beyond that are accepted residual recorded here, revisited at U2.7 security gate with cross-model review. Do not block U1.4/U2.1 indefinitely on variant enumeration.
- Next: finish round-10 fix, re-review, E6 residual adjudication (after Gemini reset 19:38Z if needed), merge U1.3, integration merge with origin/main, U1.4, U2.1, U2.2/U2.5/U2.0b, E6 default lock, U2.3/U2.4, U2.6, U2.7 + live VM rollout, receipts, Phase 3, Phase 4. No long sleep; checkpoint cadence at each unit merge/gate.

## Checkpoint 2026-12-26 HKT — U1.3 + U1.4 merged into document main

- **Merged (merge commits, unit hashes preserved, zero conflicts):** `U1.3` (`doc-u13` at `d748bc5`, merge-with-residual) merged as `aeec9aa`; then `U1.4` (`doc-u14` at `ef2fb03`, PASS conditional on B1 compiled E2E + installed-lineage port) merged as `ca06094`. Document `main` base before merges: `127d803`. `origin/main` was NOT pushed and nothing was deployed; document main remains diverged from the tooling wave on `origin/main`.
- **U1.3 accepted residuals (merge-with-residual adjudication, revisit at U2.7 security gate):** CPU constant, separator-spelling interior, long-accent quadratic, declared exotic. These are recorded accepted residuals, not open blockers for integration/U2.1.
- **Verification on the merged tree (2026-12-26, juju-vm):** `go test -race -p 2 -count=1 ./...` PASS (all 9 packages); `python3 deploy/test_client_batch.py` PASS; compiled loopback E2E (B1) PASS against the merged tree — binary built from merged `main`, `--listen 127.0.0.1` with `loopback_document_access: full`, worker absent: initialize OK, `tools/list` = 57 tools exactly matching client `ALL_TOOLS`, `document_capabilities` OK with `worker_ok: false`, client upload/download roundtrip SHA-256 match (65,016 bytes), async `document_sanitize` job terminal `failed` / `worker_unavailable`, and PATCH wrong-offset early reject returned HTTP 409 `validation_failed` through the client's Expect: 100-continue transfer layer (no broken-pipe masking).
- **Integration is next:** create integration branch/worktree from current `origin/main` (re-fetch first; never rebase reviewed document commits), merge this document checkpoint with a merge commit preserving unit hashes, resolve overlap, then full race + independent review before any merge to `origin/main`. **B1 compiled loopback E2E is owed again on the integration tree** (the PASS above is on the document tree only) before integration merges.
- **Installed-client divergence — 63-tool union port owed:** the installed client lineage (tooling wave on `origin/main`) and this document tree's 57-tool client (`deploy/client.py` `ALL_TOOLS` = 36 host + 21 document) have diverged; integration must port/union them to the 63-tool surface (tooling-wave host tools + 21 document tools) in `deploy/client.py`, `deploy/install_client.py`, and `deploy/connector.example.json`, with allowlist/compatibility tests updated, before the integrated client is installed anywhere.
- **Pushes:** `doc-u13-r15` (U1.3 tip `d748bc5`), `doc-u14` (`ef2fb03`), and `doc-pack-checkpoint` (updated document `main` including this state commit) pushed without force; `origin/main` untouched, no deployment. Live VM still runs the pre-document-pack surface; v1.0/v1.1 live VM rollout remains mandatory at U2.7/U3.5.

## Checkpoint 2026-12-26 HKT — integration merge (63-tool union) on `doc-integration`

- **Integration merge done, not merged to `origin/main`, not deployed:** worktree `~/workspace/dev/worktrees/remote-mcp-integration`, branch `doc-integration` created from freshly fetched `origin/main` `0d00e4f` (tooling wave, 42 host tools incl. `atomic_edit`/`code_search`/`lsp_*`), document checkpoint `c141836` merged with merge commit `df00daa` (parents `0d00e4f` + `c141836`; unit hashes preserved, no rebase). Merge-base was `51b82c3`.
- **Conflicts (9 files; `internal/host/runtime.go` auto-merged):** `cmd/remote-mcp/main.go`, `deploy/client.py`, `deploy/config.example.json`, `deploy/connector.example.json`, `deploy/install_client.py`, `deploy/test_client_batch.py`, `internal/server/audit.go`, `internal/server/config.go`, `internal/server/server_test.go`. Resolutions are unions, not either-side wins: 63-tool surface (`HOST_TOOLS` 42 + `DOCUMENT_TOOLS` 21 = `ALL_TOOLS` 63) in client/connector example/installer (fresh install defaults to all 63, reinstall preserves the existing allowlist) and count/consistency tests; `config.example.json` carries `code_index`/`lsp` and `document_pack`; server config carries both feature blocks; `main.go` sets code-index/LSP features before building `knownHostTools` and docpack dispatch; audit `SummarizeArgs(tool, raw)` merges B1 collapsed-key redaction with the tool-gated `atomic_edit`/LSP/`write_stdin` summaries (strict-int numbers) and document tools stay withheld from error-prose audit.
- **Client lineage union (load-bearing):** tooling-wave lanes, per-tool timeouts, keepalive pool, probes and EPIPE-aware connection-lost handling preserved; document transfer (Expect: 100-continue upload/download), ack slimming and the allowlist handshake grafted on. **Daemon protocol bumped 3 -> 4:** status carries `version` + `daemon_protocol` (both 4) + sorted `tools`; work payloads (single call, batch, list-tools) carry `tools` + `daemon_protocol`; a stale daemon is rejected with `executed:false` before leasing a lane and restarted exactly once, never by replaying a sent payload.
- **Verification on the integration tree (2026-12-26, juju-vm):** `go test -race -p 2 -count=1 ./...` PASS (all 12 packages; an earlier run had two timing-sensitive failures under load — docpack CPU-bound benign-filler 5.29s vs 5s bound and host `TestOutputModes` — both pass isolated and the full rerun was green); `go vet ./...` PASS; python client tests PASS (`test_client_batch.py`, `test_client_lanes.py` 30 tests, `test_client_u1a.py` 36 tests, all `deploy/cli/tests/test_*.py`); **B1 compiled loopback E2E PASS on the integration tree** — binary built from `df00daa` tree, `--listen 127.0.0.1` with `loopback_document_access: full`, `code_index` + `lsp` enabled, worker absent: initialize OK, `tools/list` = **63 tools** exactly matching client `ALL_TOOLS`, `document_capabilities` OK with `worker_ok: false`, `code_search`/`lsp_status` OK, client upload/download roundtrip SHA-256 match (76,024 bytes), PATCH wrong-offset early reject HTTP 409 `validation_failed` through Expect: 100-continue, async `document_sanitize` job terminal `failed` / `worker_unavailable`.
- **Next:** independent review of `doc-integration`, then merge to `origin/main` only when green (owner/coordinator gate; this unit did not merge or deploy). After that, U2.1 (Rootless Docker worker + Ansible) and the mandatory live `juju-vm` v1.0 rollout at U2.7 remain as planned; live VM still runs the pre-document-pack surface. U1.3 accepted residuals (CPU constant, separator-spelling interior, long-accent quadratic, declared exotic) remain recorded for the U2.7 security gate.

## Checkpoint 2026-12-26 HKT — integration merged to `main`

- **Merged to `main`:** `doc-integration` at `7e6a126` fast-forward pushed to `origin/main` (`0d00e4f..7e6a126`, no force; `origin/main` `0d00e4f` verified as ancestor before push, `git ls-remote` verified `refs/heads/main` = `7e6a126ac7c710da5376b82a75b1a44099055bd8`). Local `main` worktree (`~/workspace/dev/repos/remote-mcp`) was clean and fast-forwarded `c141836..7e6a126`. This state note is committed on `main` after `7e6a126` and pushed fast-forward.
- **Not deployed:** no rollout in this step; live VM still runs the pre-document-pack surface. Mandatory live `juju-vm` v1.0 rollout remains at U2.7 (owner: roll out on VM too), Pi additional.
- **Next: U2.1** (Rootless Docker worker image + supervisor + 3-play Ansible, `C-A1` binding), then U2.0b/U2.2/U2.5 in parallel, E6 default-lock gate, U2.3/U2.4, U2.6, U2.7 security + live VM rollout. U1.3 accepted residuals remain recorded for the U2.7 security gate.

## Checkpoint 2026-12-26 HKT — U2.1a repo-side worker (doc-u21, not merged/deployed)

- **Split:** U2.1a = repo-side image/supervisor/registry/fetch/launcher on branch `doc-u21` from `origin/main` `a444974`; U2.1b = Ansible play-01 rootless-Docker host prereqs + actual image build/container smoke on juju-vm. No merge, no deploy, no public image in U2.1a. Live VM rollout remains U2.7.
- **Shipped:** `worker/supervisor.py` (UDS proto v1, hello/health/capabilities, C-A1 bundled-schema gate fail-closed, hard slot caps + bounded queue with host-side fair queues unchanged in `internal/worker/pool.go`, 60s pre-cancel, accepted-after-spawn, 15s heartbeat, per-request child session + killpg, os.pipe FD secrets, RLIMITs/thread env, job-boundary recycle by construction), `worker/registry.py` + `worker/ops/__init__.py` (literal OP_SPEC discovery, model manifest verify, traineddata gate, dict/font exclusion; no ops yet, unimplemented tools fail `missing_dependency`), `deploy/doc-worker/Dockerfile` (base `python:3.12-slim-bookworm@sha256:632b142d...`, uv by digest, exact `pyproject.toml` + hash-locked `uv.lock`, manifest-verified Tesseract/traineddata debs, pinned apt, `INCLUDE_GHOSTSCRIPT=0` default, RapidOCR bundled ONNX stripped after hash check, non-root `docworker`, build-time `verify_image_contents.py` gate), `models/fetch_models.py` + `models/sources.json` (hash-to-file binding vs U2.0a manifest/ledger, verify-only, deterministic bundle; veraPDF host-only), `run_worker.py` (rootless-only launcher enforcing network-none/read-only/cap-drop/no-new-privileges/RO mounts/image-by-digest).
- **Verified (juju-vm, no Docker daemon available to muse, no sudo):** pytest worker/tests + deploy/doc-worker/tests 119 passed; go test internal/worker + internal/docpack PASS; gen_notice check + schema bundle check PASS; live fetch of models/wheel/amd64 debs all hash-verified against MANIFEST; traineddata copyright inside pinned eng .deb hashes to ledger pin `33fb8161...`; uv sync --frozen resolves and supervisor under locked venv + fetched models reports all 5 models verified, `rapidocr_small` available, healthcheck OK.
- **U2.1b blockers/owed:** rootless Docker not installed and rootful socket denied to muse, so image build/container smoke (offline egress, RO mounts, UID 0:0 to muse mapping, socket hello/health, `run_worker.py --check`) is unproven until play-01 prereqs run (`--check --diff` first, G-2). Ledger `tesseract-traineddata`/`debian-bookworm-slim-base`/`cpython` stay `required_before_use=true` until built-image evidence. arm64 buildx + Pi soak remain U4.1.

## Checkpoint 2026-12-26 HKT — U2.1a review fixes (doc-u21, not merged/deployed)

- **Blockers fixed:** silent-child deadline enforcement via select/poll on child stdout with killpg + SIGKILL escalation and a capped child line; produced-files count/duplicate/declared-total checks before any hashing; slot grant/cancel race removed by deleting supervisor-side queueing (host owns the queue, supervisor fails fast `queue_full` when no slot is free, `max_queue` must be 0) with cancel/deadline rechecks before spawn and before secret delivery; secret pipe bounded full write (child request first, then secrets, both select-driven) so max payload cannot deadlock, frame secrets dropped on dispatch, secret payload capped both sides; connection thread cap + total frame-read deadline; hello capability probe TTL cache (30 s, single-flight).
- **Majors fixed:** `run_worker.py --check` asserts the exact inspect shape (mount set/sources/RW incl. extra/docker.sock both spellings, privileged, CapAdd/CapDrop, no-new-privileges exact, tmpfs options, pids/memory/cpu limits, user, image-by-digest + env digest) with negative tests; mount-path comma rejection; socket/jobs/cache dirs forced `0700`, symlinks refused. Registry: duplicate `OP_SPEC` declarations rejected, frame/op/canonical slot assertion, child-side OP_SPEC tool/slot verification, produced parent-symlink walk, fresh staging/tmp per job (stale contents removed without following symlinks, duplicate job key rejected). Bundle: deterministic gzip (mtime pinned), `bundle.json` included-set manifest, verify completeness/duplicates/symlink/extra members and sources<->manifest binding; downloads size-capped, total-timeout-bounded, redirect hosts allowlist-checked per hop. Capabilities: Python engines must import (not just be installed), native binaries must run `--version`, ocrmypdf gated on ghostscript actually running; image gate checks executable native binaries.
- **Deferred to U2.1b (state recorded, nothing cleared):** ledger clearance (`tesseract-traineddata`/`debian-bookworm-slim-base`/`cpython` remain `required_before_use=true`), SBOM generation, apt snapshot/inventory from the built image. No merge, no deploy, no image build in this fix; rootless-Docker build/container smoke and live VM rollout remain U2.1b/U2.7 (owner: approve all autonomously, roll out on VM too).
