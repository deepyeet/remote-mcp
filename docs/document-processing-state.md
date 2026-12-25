# Document-processing pack — persistent state

Last updated: 2026-12-25 CST, after owner approved all gates and autonomous completion of all items.

## Current step

Execution in progress on juju-vm. Docs baseline `10d15a7`, VM-rollout clarification `a7bb178`. U0.1 implemented, independently reviewed, fixed, merged to main as `905c501` + merge `c048b68` (50 ledger tests passed). U0.2 implemented at `14dae50`; Neon High review found 5 blocking/4 major, fix loop running. U0.3 implemented by Neon High at `a49db60`; Spark review found 6 blocking schema gaps, fix delta running, E6 schema freeze still required before U1.3/Phase 2. Gemini quota after U0.3/U0.2 review: weekly 90-91% remaining, five-hour 67-69% remaining; agy Claude/GPT preserved at 5% weekly. VM-first: edit remote files only through `~/workspace/bin/vm` low-token CLI, never local mirror. Final acceptance includes live juju-vm v1.0/v1.1 rollout plus Pi v1.2.

## Owner approvals and scope (Owner-Only Gates)

- 2026-12-24: Yiyang directed Frankenstein/ultimate MCP research from open-source projects/code/features for JPG scan processing, PDFs, document processing, stitching, form filling, image processing, etc.
- 2026-12-25: Yiyang said, verbatim: "Send both docs to e6, note that skills have updated to move all development on the VM with a new tool alias for mcp itself. Take a look"
- 2026-12-25: Yiyang said, verbatim: "Approve all complete all items autonomously"
- 2026-12-25: Yiyang said, verbatim: "Roll out on VM too remember". Interpretation: `juju-vm` is a first-class production rollout target, not only the development/build host. v1.0 MVP and v1.1 expansion must be deployed and verified live on `juju-vm` (`vm-doc` profile, rootless Docker worker, docstore, client upload/download, document/job tools callable through the VM MCP alias). Pi v1.2 is additional, not a replacement. Final acceptance requires live VM verification evidence, rollback path, Ansible recreation, and service health after restart; do not mark complete if only Pi is deployed or VM is merely built/tested.
- **Owner Gate G-1 (Standing build approval for `juju-vm`): APPROVED.** Standing approval to build/test/sign transferred trees of his own repos on `juju-vm` despite execution-risk check, autonomously, until revoked; quote verbatim in build/test/sign briefs. This replaces retired `juju-wsl` as development host.
- **Owner Gate G-2 (Privileged Ansible Rootless Docker prereqs on `juju-vm`): APPROVED.** May run `play-01-host-prereqs.yml` (`docker-ce-rootless-extras`, `uidmap`, `slirp4netns`, subuid/subgid, cgroup delegation, linger for `muse`) when Phase 2 requires it, with diff/check first and rollback recorded.
- **Owner Gate G-3 (Private 7-receipt staging, retention & erasure — `Q-03`): APPROVED IN ADVANCE, EXECUTION STILL GATED.** Private receipts remain strictly forbidden in Phase 0 `uv` venv and may only enter `juju-vm` inside Rootless Docker AFTER `U2.7` security gate passes, using recommended retention/erasure: explicit delete after validation, 1h TTL previews/overlays, no third-party upload, no card digits in logs/reports.
- **Autonomous completion scope:** complete all plan items Phases 0-4, including stacked commits, reviews, tests, E6 adjudication, Ansible recreation, VM deployment, Pi v1.2 rollout, and private receipt validation after gates. Merge/push/deploy authority for this project is included in "approve all complete all items autonomously"; still use diff-first for crown-jewel Ansible paths, preserve rollback, never force-push, never publish container images publicly, keep `pi-muse2` document access off unless plan/E6 explicitly changes it.

## Environment

- Development & v1.0/v1.1 primary host: `juju-vm` (Hyper-V Ubuntu 24.04, user `muse`, no sudo, `x86_64`, 8 CPUs, 7.8 GiB RAM / 6.6 GiB avail / 0B swap, 59 GB free disk, Go `1.27.5`, Python `3.12.3`, `/usr/local/bin/uv`, Docker `29.1.3` [rootful only; `muse` denied `/var/run/docker.sock`], cgroup v2 delegated `cpu memory pids`, `bwrap --unshare-net` blocked `RTM_NEWADDR: EPERM`).
- Repo: `~/workspace/dev/repos/remote-mcp`, branch `main`, commit `51b82c3`; all design/review docs untracked under `docs/`.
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
- `docs/document-processing-e6-adjudication.md` sha256 `27a915465a466da8d62cbda884e649dc912f63e54191f969725bcd1317a99f29` (104 lines)
- `docs/document-processing-e6-plan.md` **v2** sha256 `fe5bad9367e34e535289fd535a0f1d3956f55d48098f051c1b60479d90db6300` (823 lines; quota §13 filled by coordinator post-turn)

*(Rule per m-01: any edit to `docs/document-processing-e6-plan.md`, including quota updates, must update its SHA-256 and line count here in the same step.)*

## Decisions (E6 Adjudicated in Plan v2)

- **End-to-end binary transfer (`B-01`):** Authenticated streaming HTTP `/docstore/v1/artifacts` (+ resumable `/docstore/v1/uploads`) on `remote-mcp` behind existing `server.Auth` (mirroring `/desktop/`), paired with `deploy/client.py upload` / `download` (SHA-256 verified, atomic `0600`). Drive filing stays outside the pack on Muse VM.
- **Access model & session binding (`B-02`, `M-24`):** Split `deployment_profile` (`vm-doc`/`pi-doc`/`off`) from per-principal `document_access` (`off`/`read`/`full`, fail-closed default `off`), matched against `*server.Caller` via `Caller.Allowed()`. Wrap stateful `StreamableHTTPHandler` with `Mcp-Session-Id → principal` binding middleware (`403` on mismatch) and enforce access at both registration and `Call()`. Document plainly that `document_access: read` does not restrict OS authority while mutating host tools remain enabled; `pi-muse2` isolation comes from a separate instance/config/docstore.
- **Wire / `Result` / `OutputSchema` / `_ack` contract (`B-03`, `m-03`–`m-05`):** Add `protocol.StructuredError`, `Images[]`, `ResourceLinks[]`; `ConvertAck` checks `Error != "" || StructError != nil` and projects error routing scalars so `_ack: true` never reports `ok: true` on error; enforce strict 2020-12 `OutputSchema` on all 21 doc/job tools (`nil` on legacy 36 host tools); cap `document_render` at `<=4` images / `<=2.4 MiB` total raw bytes (`M-01`); freeze canonical image/PDF coordinate systems, opaque versioned `cursor`/`ref` tokens, `confidence_summary`, and zero host paths in outputs/review items.
- **Tool surface & release slicing (`M-02`, `M-07`, `M-16`, `m-02`, `Q-04`):** Finalized **21 tools (19 doc + 2 job, adding `artifact_manage` with `D=T`)**; `deploy/client.py ALL_TOOLS = 57` (`juju-vm` full = 51, read = 39; `pi-muse` v1.0 = 36 / v1.2 = 57). Honest annotations (`I=F` on async mutating tools with optional `idempotency_key`; 1h ephemeral `read_cache` for path reads). Sliced into **v1.0 MVP** (transfer + control plane + rootless worker + read/inspect/extract/render/compare + scan + OCR/PDF-A + transform/sanitize + 5 core recipes + `U2.7` security gate) → **v1.1 Expansion** (image/stitch + CJK/flat forms + redaction + per-principal corpus FTS5 + remaining 5 recipes + `U3.5` security gate) → **v1.2 Pi Rollout & Optional Escalations** (`U4.1`–`U4.3`).
- **Durability, state machine & idempotency (`B-04`, `M-03`):** Single-writer `flock` (`state/.lock`), `temp(0600) + fsync(file) + rename(2) + fsync(dir)`, `schema_version + version + crc32` + `state/corrupt/` quarantine, `<=1 Hz` progress flush, 10k-artifact startup benchmark `<250ms` (`>25k`/`>500ms` migration trigger to `modernc.org/sqlite`). States `queued|working|completed|failed|cancelled` (no hanging `input_required`), terminal immutability, canonical args hash (excluding `_ack`/`wait_ms`/`idempotency_key`, normalizing `source` to `artifact_id`, sorting sets), and 5-step crash-safe commit order.
- **Worker isolation, UDS hardening & zero-disk passwords (`B-05`, `M-04`, `M-05`, `M-21`):** Standardize on **Rootless Docker** (`Q-01`; Podman unsupported) across `juju-vm` and Pi; bind-mount socket directory `worker-sock/` (`0700`); route OCR temp to disk `jobs/<id>/tmp/` (`tmpfs /tmp 128M`); deliver passwords strictly via ephemeral UDS → per-child inherited `os.pipe()` FD (`REMOTE_MCP_SECRET_FD`, zero disk `.pw`); `accepted` frame + 60s `pre_cancelled` map + 15s heartbeat / 30s Go read deadline + `<=2 Hz` progress cap + separate fair `light`/`heavy` queues + per-op thread pinning.
- **Descriptor-based roots & per-principal artifact ACL (`B-06`, `M-23`, `Q-05`):** `os.OpenRoot` + `unix.Openat2(RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS|RESOLVE_NO_XDEV, O_NONBLOCK)` + `fstat` regular + `nlink==1` default; separate `export_roots` with `O_CREAT|O_EXCL`; forbid `/` and home-dir roots covering `~/.ssh`/`~/.config`/`~/.gemini` and forbid overlap with `docstore_dir`; per-principal grant ACLs (`artifact_visibility: "principal"` default; independent VM/Pi docstores).
- **Phase 0 privacy & pre-release security gates (`B-07`, `M-06`, `M-22`):** Phase 0 `uv` venv runs **strictly on synthetic fixtures** (`N >= 50`/class, disjoint tune/test seeds & backgrounds, Wilson 95% CIs, failure taxonomy); private receipts strictly post-`U2.7` + Owner Gate G-3; mandatory pre-release security gates (`U2.7`, `U3.5`, `U4.1`) with explicit Phase Gate Acceptance Matrix.
- **Redaction, forms, corpus, hidden text, audit & copyleft (`B-08`, `M-10`–`M-15`, `M-20`, `Q-02`, `Q-06`):** Fresh `pikepdf.Pdf.new()` redaction stripping all doc-level hidden channels + 10-channel residue proof + detector re-run + uniform mask + outside SSIM >=`0.995` + immediate preview auto-delete; fail-closed refusal on signed/DocMDP forms (`signed_form_protected`); dual-renderer (`pypdfium2` + `pdftoppm`) CJK form check; no container `corpus_ro_roots` bypass (per-principal `corpus_<p_hash>.sqlite`, `trigram` FTS5, snapshot cursors); `hidden_text_policy: "strip_and_flag"` default; linear-time RE2 regex + PII-masked `match_preview`; audit logs ONLY `error_code` + validated enum tokens; private local-only OCI builds (`INCLUDE_GHOSTSCRIPT=1|0`, never publish publicly without license sign-off); Linux-only `//go:build linux` for `document_pack` (`m-06`).
- **Ansible & rollback (`B-09`, `M-17`, `M-18`):** 3 plays (`play-01-host-prereqs.yml`, `play-02-doc-pack-user.yml`, `play-03-client-rollout.yml`), `docker buildx` tarball+SHA-256 built on `juju-vm` (never on Pi), rollout/rollback compatibility matrix, clean-VM/snapshot recreation acceptance test.

## Rejected alternatives

- Porting PDF/OCR/CV to Go; in-process CPython (`cgo`/`cpy3`/`pythago`); WASM CPython (`goccy/go-python`).
- MCP JSON-RPC chunked base64 transfer (hits 4 MiB cap; `/docstore/v1/artifacts` is cleaner).
- Per-job worker containers spawned by `remote-mcp` (forces Docker socket in Go server, breaks warm model residency).
- Supporting Podman alongside Rootless Docker in v1.
- Enforcing strict `OutputSchema` across all 36 legacy host tools in v1.
- `mattn/go-sqlite3` (CGO) or premature `modernc.org/sqlite` before measured `>25k`/`>500ms` trigger.
- Direct container `corpus_ro_roots` bind mounts bypassing Go ACLs.
- Unprivileged `uv` venv or `bwrap` for production or private receipts (`bwrap` failed `RTM_NEWADDR: EPERM`).
- Big-bang v1.0 without pre-release security gate; Pi-first rollout; cross-host worker RPC; VM↔Pi docstore auto-sync.
- Dedicated `vm doc` alias verb; 50–100+ tool sprawl; 2 portmanteau tools; in-place overwrite; MCP Tasks/Elicitation as primary contract.
- PyMuPDF (AGPL), PaddleOCR direct (ARM64 SIGSEGV), EasyOCR, Marker/Surya (OpenRAIL-M), olmOCR, rembg BRIA, Real-ESRGAN, Stirling-PDF, black-box "redaction", RapidOCR `tiny` for Japanese.

## Unit status

- Research brief + Deep dive: done, uncommitted.
- E6 plan v1 + Spark independent design review: done, uncommitted.
- E6 adjudication (`docs/document-processing-e6-adjudication.md`) + E6 plan **v2** (`docs/document-processing-e6-plan.md`): **done**, uncommitted.
- **Design-authorized pending Owner Gate G-1 (`juju-vm` standing build approval):**
  - Phase 0: `U0.1` (ledger), `U0.2` (pre-registered synthetic fixtures), `U0.3` (frozen 2020-12 tool/op/wire schemas — **hard E6 gate before `U1.3`/Phase 2**), `U0.4` (synthetic-only prototypes — **E6 Phase 0 gate before `U2.3`/`U2.4`**).
  - Phase 1: `U1.1` (registry/annotations/OutputSchema/*Caller/session binding), `U1.2` (flock+atomic JSON store/grants/lifecycle), `U1.3` (`/docstore/v1/artifacts` + `openat2` + UDS + `docpack` + audit), `U1.4` (`deploy/client.py` upload/download + 57 tools).
- **Blocked on Owner Gate G-2 (privileged Rootless Docker Ansible play) + Phase 1:**
  - Phase 2 (v1.0 MVP): `U2.1` (Rootless Docker image/supervisor/3-play Ansible), `U2.2` (read ops), `U2.3` (scan), `U2.4` (OCR/PDF-A/KV), `U2.5` (transform/sanitize), `U2.6` (core 5 pipelines), `U2.7` (**pre-v1.0 security/isolation/clean-VM/E2E gate**).
- **Post-v1.0 MVP:**
  - Phase 3 (v1.1 Expansion): `U3.1` (image/stitch), `U3.2` (forms CJK/flat/signed-form), `U3.3` (redaction + 10-channel proof), `U3.4` (per-principal FTS5 corpus + remaining 5 recipes), `U3.5` (**pre-v1.1 security gate**).
  - Phase 4 (v1.2 Pi & Escalations): `U4.1` (Pi ARM64/soak/coexistence/Ansible), `U4.2` (MCP Resources/Prompts/Tasks), `U4.3` (Docling vs MinerU bench).

## Invariants / guardrails

- Local-first / fail-closed: no cloud OCR/LLM, no URL fetch, `--network=none`, `HF_HUB_OFFLINE=1`.
- Originals immutable (kernel-enforced RO mounts); `openat2` descriptor path confinement (`RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS|RESOLVE_NO_XDEV`); per-principal artifact grant ACLs; no in-place overwrite.
- Passwords NEVER touch disk (ephemeral UDS → per-child `os.pipe()` FD); audit logs ONLY `error_code` + validated enum tokens; zero host paths in outputs/review items.
- Private receipts strictly forbidden in Phase 0 `uv` venv; eligible only post-`U2.7` + Owner Gate G-3.
- Black-box overlay is NEVER redaction; fresh-PDF rebuild fails closed on any residue across 10 sentinel channels; preview auto-deleted on `apply`.
- RapidOCR `tiny` NEVER selected for `ja`/`zh`/`auto`; `pikepdf.pdfa` `not_checked` NEVER reported as `pass`; signed/DocMDP forms refused by default (`signed_form_protected`).
- Sync deadline `<=25s` end-to-end; async `wait_ms <=20000`; `document_render <=2.4 MiB` raw; UDS `accepted` + 15s heartbeat / 30s read deadline.
- Spec contradiction: executor stops and escalates to Coordinator → E6; never implement a known-wrong spec faithfully.

## Quota ledger

- Before v1 turn (2026-12-25): Gemini weekly `100%` remaining, five-hour `100%`; agy Claude/GPT weekly `5%` remaining, five-hour `100%`; Claude Pro week `12%` used.
- E6 design turn v1 (2026-12-25, Gemini Neon XHigh via `agy-bridge`): runtime ~11m48s, 52 tool calls, input 213,986, output 72,072, cached read 2,279,496, thought 25,967, total 2,565,554 tokens. Gemini weekly `100% → 97%` remaining, five-hour `100% → 91%` remaining; agy Claude/GPT unchanged (`5%` / `100%`).
- Spark design review turn (2026-12-25): *[Coordinator: record if tracked]*.
- E6 adjudication & plan v2 turn (2026-12-25, Gemini Neon XHigh via `agy-bridge`): runtime ~9m05s, 20 tool calls, input 305,684, output 73,056, cached read 2,508,478, thought 20,893, total 2,887,218 tokens. Gemini weekly `97% → 95%` remaining, five-hour `91% → 84%` remaining; agy Claude/GPT unchanged (`5%` weekly / `100%` five-hour).

## Verification ledger

Verified (2026-12-25 on `juju-vm`, E6 turns):
- Repo `main` at `51b82c3`, clean except untracked `docs/`; verified checksums of research brief, deep dive, frankenstein plan, e6-brief, Spark review (`2c1f0d46...`), adjudication (`27a91546...`), and plan v2 (`fe5bad93...`, after coordinator quota fill).
- Hardware/toolchain/sandbox: Linux 6.8.0-155 `x86_64`, 8 CPUs, 7.8 GiB RAM (6.6 GiB avail, 0B swap), 59 GB free `/`, Go `1.27.5`, Python `3.12.3`, Docker `29.1.3`, `/usr/local/bin/uv`; `muse` denied `/var/run/docker.sock`, no rootless Docker/Podman, `bwrap --unshare-net` failed `RTM_NEWADDR: EPERM`, cgroup v2 delegated `cpu memory pids`.
- Go codebase, SDK `v1.8.0`, and stdlib: `go test ./...` passed (`host` 8.017s, `mcpserver` 0.003s, `server` 0.007s); verified `Caller.Identity()` vs `Caller.Allowed()` (`internal/server/auth.go`), `mcp.NewStreamableHTTPHandler` `getServer` per **new session** (`go doc`), `os.OpenRoot` (`*os.Root`) in Go 1.27.5 stdlib (`go doc`), `golang.org/x/sys/unix` already in `go.mod` (`internal/host/move_linux.go`), `ConvertAck` deriving `ok` from `result.Error == ""`.
- `deploy/client.py`: `python3 deploy/test_client_batch.py` passed (`batch client tests pass`); verified 36 `ALL_TOOLS`, 45s HTTP timeout, 120s daemon timeout, single-flight mutex, M5 no-replay, `present_result()` image-to-`/tmp` `0600` & duplicate-text strip.

Assumed / gated on Phase 0 prototype or target probe:
- Synthetic & blind private corner/OCR/KV/UVDoc/GC-Net/PDF-A/CJK-form/redaction/stitch benchmarks (`U0.4`, post-`U2.7` private).
- 10k-artifact Go startup scan benchmark `<250ms` (`U1.2`).
- Rootless Docker Ansible provisioning, socket bind, UID `0:0→muse`, and clean-VM recreation/rollback (`U2.1`/`U2.7`).
- Pi `aarch64` per-engine latency/RSS, cgroup enforcement, and service coexistence (`U4.1`); Docling vs MinerU (`U4.3`).

## Next step

Coordinator (Muse):
1. Kick off **Phase 0 (`U0.1`, `U0.2`, `U0.3` in parallel)** with fresh agents per unit; return `U0.3` schemas to E6 for Schema Freeze Gate before `U1.3`/Phase 2.
2. Once **U0.3** is frozen, run `U0.4` synthetic-only prototypes in parallel with **Phase 1 (`U1.1` -> `U1.2` -> `U1.3` -> `U1.4`)**, then return `U0.4` report to E6 for Phase 0 Gate sign-off.
3. Continue autonomously through Phase 2 v1.0 MVP, Phase 3 v1.1 Expansion, Phase 4 v1.2 Pi/escalations, security gates, whole-set coherence, deployment, and private receipt validation after `U2.7`.
4. Update this state file after every unit/adjudication with commit hashes, tests, reviews, quota, blockers, and next step. Fresh coordinator resumes from this file + git log if context grows large.
