# E6 brief: remote-mcp document/image/PDF pack

Date: 2026-12-25 HKT
Owner request, verbatim: "Send both docs to e6, note that skills have updated to move all development on the VM with a new tool alias for mcp itself. Take a look"

## Your role

You are the E6/principal-engineer session for this project. Muse is coordinator. Spark/Wonder subagents and, where you assign them, bridge implementation sessions are executors/reviewers. You own architecture and design decisions, adjudicate review findings, and give final design approval. Spark reviews are findings, not verdicts. Yiyang is tie-breaker only on product/owner decisions.

This turn is design and planning only. Do not implement production code, install packages/models, deploy, commit, push, or change services. Read-only code inspection and harmless compile/version probes are allowed if they settle a design fact; record them in the verification ledger.

## Deliverables for this turn

Write incrementally, not as one final dump:

1. `docs/document-processing-e6-plan.md` — versioned implementation plan, starting at v1, with changelog.
2. Update `docs/document-processing-state.md` — persistent state: decisions, rejected alternatives, unit status, invariants, owner approvals/scope, quota ledger, open questions/defaults, verification ledger, next step.

Your final reply should be a concise summary pointing at those files, not a paste of the plan.

## Read these first

In this repo on juju-vm (`~/workspace/dev/repos/remote-mcp`):

- `docs/document-processing-research-brief.md` — 916 lines, sha256 `3ba05f53ee4d439344f226ab0eef7d827f140f3a282c22899d303a8a2978c41a`
- `docs/document-processing-deep-dive.md` — 1,342 lines, sha256 `651929919f167a0a64f2e90e498164c45252a60d6ea8c8dc8d0b656a250d8833`
- `docs/frankenstein-mcp-plan.md` — earlier proposal, sha256 `6face79c6cd3acb53fa49f9993db65ed47ffbfb9368d7d203a83813331cca7db`
- `README.md`
- `internal/protocol/types.go`
- `internal/mcpserver/server.go`
- `internal/host/runtime.go` tool registry and dispatch
- `internal/host/tools2.go`, `files.go`, `process.go`, `search.go`, `observe*.go` as needed
- `internal/server/config.go`, `auth.go`, `audit.go`, `desktop.go`
- `deploy/client.py`, `deploy/config.example.json`, `deploy/connector.example.json`, `deploy/remote-mcp.service`, `deploy/build.sh`

The research docs were written when the project was still called pi-muse-mcp and development was Pi-centered. Reconcile them with the current state below. Where they conflict, current state wins and the plan must say what changed.

## Current environment facts

- Development has moved to **juju-vm**: Hyper-V Ubuntu 24.04 dev VM on juju-pc, user `muse`, no sudo, x86_64, 8 CPUs, 7.8 GiB RAM, about 59 GB free disk, Python 3.12.3, Go 1.27.5, Docker 29.1.3.
- Repo on juju-vm: `~/workspace/dev/repos/remote-mcp`, branch `main`, commit `51b82c3` ("remote-mcp REVIEW467 R2...") when briefed. The three research docs plus this brief/state are untracked under `docs/`.
- Project renamed from pi-muse-mcp to **remote-mcp**: general remote MCP, not Pi-specific. Binary `/usr/local/bin/remote-mcp`, user unit `remote-mcp`, config `~/.config/remote-mcp/config.json`, state/audit `~/.local/state/remote-mcp/`.
- juju-vm MCP node is `juju-vm-mcp`, 30 tools advertised (gpu/docker disabled server-side). Pi instance advertises 36 tools. Same codebase, per-instance `disabled_tools`.
- Pi is **services-only** since 2026-12-25: deskgw, pi-muse/pi-muse2, slot-sniper, torrenter. Do not start dev trees or bridge sessions on the Pi. WSL `muse` user is removed; never route dev/build/bridge work to juju-wsl.
- Bridges live on juju-vm: `~/workspace/dev/bridges/agy-bridge/`, `~/workspace/dev/bridges/claude-bridge/`. You are running through the agy bridge. Pi bridge credentials are stale duplicates; Pi bridges must not be used.
- New low-token client aliases are the path forward for all remote-mcp hosts:
  - `~/workspace/bin/mcp <vm|pi> <tool> [json]`
  - `mcp <host> x <cmd...>`, `mcp <host> r <path>`, `mcp <host> s <pattern> [path]`
  - `~/workspace/bin/vm` is the even shorter VM-specific alias: `vm <tool> [json]`, `vm x ...`, `vm r ...`, `vm s ...`
  These aliases live on the Muse VM client side, not in the server. Design document-tool ergonomics with them in mind: tool names, argument shapes, slim `_ack`, and possible client shortcuts must stay low-token and hard to misuse. Decide whether document workflows need alias-level shortcuts (for example a `doc` verb) or whether generic tool invocation is enough; do not assume a new client surface without justification.
- Pi runtime constraints still matter if/when the document pack deploys there: aarch64, 3.7 GiB RAM, SD root nearly full, about 19 TB free on `/mnt/expansion/muse`, rootless Docker, user `muse` no sudo. Heavy workers/models/cache/jobs belong on expansion disk.
- Infrastructure must recreate from an empty machine: dependencies tied and documented in Ansible, no manual steps for Yiyang. Design packaging/deployment accordingly.
- Standing build approval currently names juju-wsl only; re-issuing it for juju-vm is an owner step still owed. Do not treat this design turn as merge/push/deploy authority.

## Product context

Yiyang wants a Frankenstein/ultimate MCP: use as much open-source code and inspiration as possible, composed deliberately, for JPG scan processing, PDFs, document processing, stitching, form filling, image processing, and related capabilities. Polyglot by design: Go control plane, Python/native worker packs, no porting the PDF/ML ecosystem to Go, no in-process CPython by default.

Headline research conclusions to adjudicate, not blindly accept:

- Go control plane + Python/native workers behind a Unix-socket JSON process boundary; rootless digest-pinned containers; offline pinned models; immutable originals; artifact/provenance graph; ensemble with abstention; benchmark-driven defaults; license/provenance ledger.
- Scan: DocAligner and/or DocQuadNet-256 corner ensemble, confidence gating, review overlays, UVDoc dewarp gated by curvature, illumination correction, archival color/gray/Sauvola variants.
- OCR: OCRmyPDF + RapidOCR PP-OCRv6 for Japanese/Chinese/English, Tesseract fallback, heavy layout/VLM off-Pi.
- PDF: pikepdf/qpdf, pypdfium2, pdfcpu invoked, veraPDF gate; PyMuPDF rejected for core on AGPL.
- Forms: pikepdf with explicit CJK appearance strategy; XFA detect-and-report; signing disabled until key custody decided.
- Redaction: rasterize-and-rebuild plus verification; black-box overlay never called redaction.
- Stitching: constrained custom stitcher, OpenCV SCANS baseline, Hugin invoke-only.
- Proposed surface: 18 document tools + `job_status`/`job_cancel`, durable jobs, `needs_input` errors, output schemas, full annotations, provenance envelope.
- Receipt verdict: likely yes for archival scan + searchable PDF on Yiyang's seven Fukuoka receipts, partially proven; unattended structured extraction unproven. Hardest: pale café card slip, curled Lawson receipt, dense duty-free and pharmacy receipts. Phase 0 gates are in deep dive §1.3.
- Fourteen user stories US-01..US-14 in deep dive §7; v1 core is batch receipts, evidence pack, duplicates, PDF inspect/search/extract/cite, transform/compress/PDF-A, CJK/flat forms, verified redaction/sanitization, image batch, review loop, agent workflow.

Receipt photos themselves are private and are not on juju-vm. Do not ask for them in this turn and do not design around uploading them to any third party. Use the measured facts in the deep dive.

## Decisions explicitly yours

- Whole-backlog architecture before slicing units: shared abstractions, config surfaces, data model, invariants, migration/rollback, compatibility, explicit non-goals.
- Deployment topology after the VM move: what runs on juju-vm, what runs on Pi, what is developed/benchmarked where, amd64 vs arm64 packaging, data-locality rules, whether document pack v1 targets VM first, Pi first, or both behind profiles.
- Tool surface finalization: names, count, sync/async split, schemas, annotations, error contract, job/artifact model, resources/prompts, client alias ergonomics.
- Worker protocol and packaging: container vs venv vs system packages, image/model pinning, Ansible recreation, update/rollback, resource limits, queueing.
- Phase 0 prototype design: exact engines/models, fixtures, ground truth, metrics/gates, risk-retirement order.
- Backlog slicing into stacked commits/units with dependencies, parallelizable units, files/modules, interfaces/signatures, invariants, edge cases, exact tests/commands.
- Per-unit implementer assignment with one-line rationale.
- Rejected alternatives for each major decision.
- Open owner decisions with safe defaults and what happens if Yiyang does nothing.

## Agent-selection card

You assign an agent to each task. Keep it simple:
- Spark/Wonder subagents: default for implementation, tests, reviews. Parallel, no pool burn.
- Slightly harder coding: Sonnet 5.6 high (xhigh if invariant-dense/long) or Neon high.
- Rare escalation: Opus 5.6 xhigh or Carbon high, only when design+code are intertwined or lower tiers failed.
- You (E6): Opus 5.6 / Neon xhigh for decisions. Max effort only for pure-thinking adjudication, never tool loops.
- Escalate on evidence (failed review loop, invariant density), de-escalate by default. One-line rationale per assignment.

Data/examples for this project:
- Quota at brief time: Gemini weekly/five-hour 100% remaining; agy Claude/GPT weekly 5% remaining, five-hour 100%; Claude Pro week 12% used. Prefer Gemini pool for E6; preserve agy Claude/GPT pool for cross-model review only if worth it.
- Spark research workers produced the 916-line brief and 1,342-line deep dive, including license/ARM64 verification and corrections to the first brief. Spark is strong at research, implementation units, and reviews; final design calls remain yours.
- Recent failure pattern to design against: detailed plans can encode wrong invariants; executors must stop and escalate on spec contradiction, never implement a known-wrong spec faithfully.

## Hard constraints

- No implementation, deployment, commit, push, package/model installation, service change, or external send in this turn.
- No secrets, credential files, auth tokens, or private receipt images in prompts, plans, or logs.
- Local-first/fail-closed: no cloud OCR/LLM, URL fetch, or remote model by default.
- Originals immutable; derivatives carry provenance; low confidence abstains to review.
- License tiers: MIT/BSD/Apache green; MPL/LGPL/GPL preferably external processes with rationale; AGPL/restricted weights/unlicensed inspiration only until reviewed. Model weights/data/fonts/container layers need ledger entries.
- Security: per-principal profiles, path roots for new packs, argument arrays, resource limits, secret redaction, destructive previews, expected hashes, hidden-text/prompt-injection flags, true-redaction verification.
- Stack commits by default; branch only for genuinely parallel, file-disjoint, independently revertible work. Group by architecture, not ticket. Whole-set coherence pass before merge/sign.
- Persistent state file updated as work proceeds; fresh agents per unit; nothing load-bearing lives only in an agent's context.
- Coordinator loop per unit: design review, implement, independent reviews, test/review to sign-off, E6 adjudication. Your plan must make that loop executable.

## Required plan contents

`docs/document-processing-e6-plan.md` must include:

1. Executive decision summary: what will be built, in what order, what will not be built.
2. Reconciliation with VM move, remote-mcp rename, Pi services-only, and `mcp`/`vm` aliases; corrections to research docs.
3. Architecture: control plane, worker packs, deployment topology, data locality, packaging/Ansible, update/rollback.
4. Tool surface contract: exact tools, schemas sketch, annotations, sync/async, errors, jobs/artifacts/provenance, profiles, alias ergonomics.
5. Worker protocol and engine registry/router design.
6. Phase 0 prototype/benchmark plan with fixtures, metrics, gates, and stop/go criteria.
7. Phased backlog: units with dependencies, parallelization, files/modules, interfaces, invariants, edge cases, acceptance tests/commands, implementer assignment + rationale.
8. Review/test loop per unit and whole-set coherence pass.
9. Security/privacy/license model.
10. Open owner decisions, safe defaults, do-nothing outcome.
11. Rejected alternatives with reasons.
12. Verification ledger: verified by reading/running vs assumed.
13. Quota ledger entry for this turn if usage data is available to you; otherwise leave a placeholder for coordinator.
14. Changelog, starting v1.

Write the plan incrementally as you decide sections. Update the state file before finishing.
