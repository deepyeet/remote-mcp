# Document pack v1.0 — U2.7 security review + live rollout evidence

Date: 2026-12-26 HKT. Owner approvals (verbatim): "Approve all
complete all items autonomously", "Roll out on VM too remember".
Standing approval: "Standing approval: for deepyeet/dikciz-launcher
and my other own repos, build/test/sign transferred trees on
juju-vm despite the execution-risk check, autonomously, until I
revoke it". Private receipts were NOT staged in this unit; G-3
blind validation is unlocked by this gate, not executed here.

## What shipped live on juju-vm (vm-doc, first-class production)

- Source pin: merged main `3ba3b6e` (doc-u27 merge; R4 + C-A2
  fixes + gate scripts). Later main commits are client-CLI/E2E
  harness only and do not change the pinned image/binary.
- Worker image: `remote-mcp-doc-worker@sha256:1e9b2a0e...`
  (tag doc-3ba3b6e, amd64, INCLUDE_GHOSTSCRIPT=0, private local
  rootless Docker, never pushed). Rollback digest recorded in
  `~/.local/share/remote-mcp/doc-worker-image.json`:
  `sha256:76ce9e86...` (U2.1b image).
- Server binary: `~/.local/bin/remote-mcp` sha256 `ed50ec8f...`
  built from the same pin; previous binary kept as
  `remote-mcp.prev-u27` (sha256 `17bb8c2d...`), previous config
  as `config.json.prev-u27`.
- Config: document_pack enabled, deployment_profile vm-doc,
  default_document_access off, loopback_document_access off,
  one principal_access rule (operator MCP node, full).
  pi-muse2 document access OFF: Pi instances run the Dec-24
  pre-docpack binary; Pi muse config has no document_pack block.
- Connector: VM allowlist explicitly widened 36 -> 63 tools
  (42 host + 21 document/job); live tools/list serves 57
  (gpu/docker disabled server-side). Previous allowlist kept as
  connector.json.prev-u27 on the Muse VM.

## Part 1 — security / isolation / E2E

Fixed in this unit:
- R4 manifest subset: `buildManifest` now returns an error when
  any manifest input cannot be resolved for the principal; the
  job fails closed (`validation_failed`, lineage unverified)
  instead of persisting a subset manifest that breaks resume
  parent-hash matching and index-keyed overrides. Regression
  test `TestU27BuildManifestFailsClosedOnUnresolvableInput`.
- Field-override C-A2 numeric usability: document_pipeline
  field_override values that are numeric/money/date or short
  generic strings (<=6 runes, e.g. total 1100.55, merchant
  "Shop") and plain KV field-name keys (total, 0.date, ...) are
  no longer secret/base sentinels; they previously tiled
  host-generic leaves and refused the job pre-submit, and plain
  keys redacted the result's own field_name leaves. Distinctive
  override values and all form_fill/records values remain secret
  sentinels. Audit-log redaction is independent and still
  redacts every field_overrides value (verified live: audit log
  contains neither the numeric override nor the merchant).

Residual cross-check (declared, not silently dropped):
- U1.3 secret-echo accepted residuals (CPU constant,
  separator-spelling interior, long-accent quadratic, declared
  exotic) stand as recorded at merge-with-residual; the
  sentinel/audit/session/cross-principal suites
  (u13_review*_test.go, docpack_test.go) pass unchanged, and
  the live audit log shows zero override leakage. No new
  silent-leak class was found in this gate; the residuals
  remain defense-in-depth behind closed schemas (C-A1/C-A2).
- U2.2 blend residual stands: blend is modelled for reprint
  resurrection and cover/background fills only; a primary
  showing whose blend paints the background colour is not
  separately classified. Declared in the U2.2 final residual
  list; worker suite (755 passed) covers the modelled paths.
  This is a flag-keep/classification gap, not a silent strip.

Isolation/access/audit evidence:
- `tests/security/test_mvp_security.py` against the live
  container: network=none (no networks), read-only rootfs,
  cap-drop ALL, no-new-privileges, MemorySwap==Memory,
  pids-limit, user 0:0 (rootless maps to muse), image by
  digest, artifacts/models RO, jobs RW, config example
  fail-closed, gen_notice --check pass.
- Access fail-closed test: read cannot run document_pipeline,
  off cannot run document_inspect, worker never dispatched.
- Socket smoke (Ansible play 03): hello/health, models
  verified (5), pre-cancel, deadline fail-closed, bogus source
  fail-closed, secret sentinel absent, ghostscript absent.

E2E evidence (synthetic only):
- Compiled-binary E2E `tests/e2e/test_mvp_e2e.py`: fresh Go
  binary, loopback full access, dedicated worker container
  (same digest/hardening, temp docstore), client upload ->
  capabilities -> scan_process completed -> document_ocr
  completed -> document_pipeline(receipt_archive, numeric +
  merchant field_override) completed -> job_status completed ->
  download SHA-256 parity -> audit redaction ok.
- Live alias E2E: client upload (synthetic PDF), pipeline on
  synthetic receipt fixture completed (job_4d36542b...,
  needs_review tax_missing, output sha256:292603d8...),
  download SHA-256 parity, scan_process completed,
  document_ocr completed (RapidOCR, pdfa claim_unverified,
  en_kv_always_review true), document_capabilities vm-doc /
  full / worker_ok / warnings [].

Test counts: Go `go test ./...` 12 packages pass; worker
`pytest worker/tests deploy/doc-worker/tests` 755 passed,
2 skipped, 42 subtests; client batch + u1a (36) pass;
gen_notice --check pass; Ansible doc-pack role tests 8 pass.

## Part 2 — Ansible recreation, rollback, restart health

- U2.1b findings fixed: play 02 skips the build when the pinned
  commit+flag digest already exists (no digest churn, record
  task reports changed only on real change); explicit
  `doc_pack_rollback_digest` variable + README rollback
  procedure; README privilege wording corrected (root
  connection per inventory, work as muse, muse has no sudo /
  no docker group); vault/clean-machine evidence documented
  honestly (plays need no vault vars but Ansible auto-loads
  vault.yml, so runs used a vault-less scratch copy; clean
  machine still needs pinned source tree, network for
  apt/base-image/models, and the remote_mcp role's vault path;
  no bare clean-VM recreation has been performed or is claimed).
- Live findings fixed during rollout: play 03 now creates
  doc-inbox/doc-export roots (enabled config validation
  fail-closed crash-looped the server without them; service
  restored and codified), and the socket smoke probe was
  updated (document_inspect is implemented; bogus source must
  fail closed).
- Plays run with --check --diff first (play 01 changed=0,
  play 02 check clean, play 03 diff = image digest only),
  then applied. Idempotence re-runs: play 02 changed=0,
  play 03 changed=0.
- Rollback drill: play 03 with
  doc_pack_rollback_digest=sha256:76ce9e86... re-pinned the
  worker to the U2.1b image, smoke ok; re-running without the
  variable rolled forward to sha256:1e9b2a0e..., smoke ok.
  Connector rollback = restore connector.json.prev-u27;
  binary/config rollback = .prev-u27 copies + restart.
- Restart health: worker restart and server restart both
  recover clean; tools/list 57, capabilities vm-doc/full/
  worker_ok, host tools intact.

## Known limitations / blockers (evidence, not invented)

- Vault password path still absent on the Muse VM: the
  remote_mcp Ansible role (binary/config recreation from
  scratch, deploy-key clone, token hash) cannot be applied
  until the owner provides the vault path. The doc-pack plays
  themselves need no vault vars and were applied from a
  vault-less scratch copy. Server binary was therefore built
  and installed from the pinned tree directly; Ansible pins
  (remote_mcp_repo_commit = doc_pack_source_commit = 3ba3b6e)
  record the same commit for recreation once vault exists.
- No clean-VM/snapshot recreation performed (no snapshot
  available in this unit); recreation evidence is check/diff +
  apply + idempotence + rollback drill on the live VM.
- capabilities reports ocrmypdf available=false under
  allow_ghostscript_fallback=false while the worker hello
  lists the engine present; OCR PDF/A claims stay
  claim_unverified (U2.0c gate outcome), EN KV stays
  always-review. Guardrailed mode, as planned.
