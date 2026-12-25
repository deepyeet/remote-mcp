# remote-mcp Document / Image / PDF Pack — Independent Spark Design Review

- **Reviewed plan:** `docs/document-processing-e6-plan.md` v1
- **Also read:** `docs/document-processing-state.md`, `docs/document-processing-e6-brief.md`, research brief and deep dive as needed, current `remote-mcp` code locally and on `juju-vm`
- **Baseline checked:** `51b82c3` on `main`, local and `juju-vm`; plan SHA-256 `f4ceed799d55ddb6cf6c65c1e19e3f290d0c212a9678a5c3c352ad3af8c0f8c4`, 906 lines
- **Reviewer role:** fresh Spark design reviewer. These are findings, not a verdict. E6 adjudicates accept/reject and signs off.
- **Scope of this review:** design only. No implementation, commit, push, deployment, installation, or plan/state edit was performed.

## Executive summary

The plan's core direction is sound: Go control plane, isolated Python/native worker, immutable artifacts, abstention/review, benchmark gates, VM-first rollout, and no signing/cloud/URL fetch in v1. The main risks are not engine choice. They are contract underspecification and boundary leaks that an executor could implement faithfully and still produce an unsafe or unusable system:

1. There is no complete file transfer story between Muse VM, `juju-vm`, Pi, docstore artifacts, and final delivery.
2. Profile/principal semantics conflict with current auth identity strings and do not limit host-tool authority.
3. Structured errors, output schemas, `_ack`, job/idempotency/cancel state machines, and multi-record atomicity are sketched, not specified enough to implement compatibly.
4. The worker container mounts all jobs/cache/artifacts into one long-lived trust domain; password files and cross-job data are exposed to any parser compromise in that container.
5. `allowed_roots`/`export_path` need descriptor-based, race-free enforcement and artifact ownership rules.
6. Security review is scheduled after v1.0 phases, while Phase 0 may run private receipts in a network-capable `uv` venv with full `muse` authority.
7. Tool operation grammars (`ops[]`, recipe `params`, redaction `targets[]`, pipeline resume) are not exact schemas yet.
8. Ansible recreation/rootless-container provisioning is asserted more than designed: privilege, image build/distribution, secrets/enrollment, client rollout, and rollback compatibility remain open.

Finding counts: **10 blocking, 24 major, 6 minor, 6 questions**. Confirmed defects are separated from risks/questions below. Severity means: blocking = resolve before the affected unit is implemented or before v1 sign-off; major = likely defect, security/privacy gap, or major rework if not fixed in plan v2; minor = clarity/consistency; question = E6/owner decision needed.

---

# A. Confirmed defects

## A1. Blocking findings

### B-01 — No end-to-end ingest/export transfer contract; VM-local paths do not satisfy US-01/US-14
- **Plan section/unit:** §3.3–§3.4, §4.1–§4.4, U1.3/U1.4/U3.3; US-01, US-02, US-04, US-14.
- **Evidence:** Tools accept `source` as an artifact ID or a path under server-side `allowed_roots`. The v1 docstore and roots are on `juju-vm`. The plan does not specify how receipt photos received by Muse on the Muse VM get into `juju-vm` `allowed_roots`, nor how a finished PDF/manifest/contact sheet gets back to Muse VM, Drive, or Yiyang. Only `document_transform` has `export_path`, and that path is still server-local. `document_render` images return through MCP, but PDFs/artifacts only return IDs/paths/resource links that `deploy/client.py` cannot read.
- **Impact:** The headline workflow can strand inputs and outputs on the wrong host. Executors may improvise with `write_file` chunks, shell copies, or ad-hoc paths, bypassing roots, quotas, provenance, and cleanup rules.
- **Proposed fix / E6 decision:** Add an explicit transfer unit/contract before U1.3/U3.3: chunked resumable upload into a Go-owned ingest area or a documented existing transfer mechanism with hash verification, size caps, principal ownership, TTL/cleanup, and atomic promotion; plus artifact download/export to Muse VM with the same integrity rules. State which host paths are staging only and how Drive filing remains outside the pack. Acceptance test: seven-image batch from Muse VM to `vm document_pipeline` and PDF/manifest back, with hash equality and no shell copy.

### B-02 — Profile model conflicts with current principal identity and does not bound host authority
- **Plan section/unit:** §1.1, §2.2(5), §3.3, §3.5, §4.1, U1.1; §8.2.
- **Evidence:** Plan config example keys `principal_profiles` by `node:muse-vm.tail1d4696.ts.net`, but current `server.Caller.Identity()` returns `node:<name>|user:<login>` when both are present, otherwise `node:<name>` or `user:<login>`. Plan also uses “profile” for both deployment (`vm-doc`/`pi-doc`/`off`) and authorization (`read`/`full`/`off`), while config has only `default_profile: "full"` and no deployment-profile field. §8.2 says `off` still exposes 30/36 host tools and `read` adds document read tools; it does not say host mutating tools are removed. Current host tools include `exec_command`, `write_file`, `move_path`, etc.
- **Impact:** A `read` principal may still have full OS-account authority through host tools, so document profiles are visibility filters, not a security boundary. Executor may also implement profile lookup that never matches real principals, then fall back to dangerous `default_profile: full`.
- **Proposed fix / E6 decision:** Rename concepts: `deployment_profile` (`vm-doc`/`pi-doc`/`off`) vs `document_access` (`off`/`read`/`full`). Specify exact principal matching against `Caller.Identity()` components, fail-closed default (`off` unless explicitly mapped), loopback behavior, and whether document access also constrains host tools. If it does not, state plainly that profiles are not tenant isolation and `pi-muse2` safety comes only from separate instance/config/docstore. Add tests with node+user, node-only, tag-only, unknown principal, and profile downgrade mid-session.

### B-03 — Structured error, `protocol.Result`, output-schema, and `_ack` contracts are incomplete
- **Plan section/unit:** §2.2(2–3), §4.2–§4.3, U0.3/U1.1/U1.3.
- **Evidence:** Current `protocol.Result` has only `Data`, single `Image`, and `Error string`. Plan adds `Images`/`ResourceLinks` and structured errors, but does not define how structured error JSON, `IsError`, `Data`, text fallback, and `_ack` compose. Current `ConvertAck` derives `ok` from `result.Error == ""` and scalar fields from `Data`; if structured errors are put in `Data` without `Error`, ack can report success. If put in both, text fallback and client duplicate-strip behavior need definition. Plan also says existing 36 host tools get backward-compatible object `OutputSchema`s, but does not inventory which current results are objects, which fields are required, or how error results validate.
- **Impact:** Executors can break `--ack`, text-only clients, schema validation, or error self-routing while passing superficial tests. This is a wire-contract bug class.
- **Proposed fix / E6 decision:** In U0.3, freeze a result envelope type: success data, structured error, images, resource links, `is_error`, and ack projection. Define exact `Convert`, `ConvertAck`, and client `present_result`/`slim_ack` behavior for success/error/ack/image/resource-link combinations. Either give host tools permissive schemas initially or inventory and test each one. Add golden wire tests through Go server and `deploy/client.py`, including structured error with `_ack: true`.

### B-04 — Job, idempotency, wait, and cancel state machines are underspecified; multi-record atomicity is not solved by rename alone
- **Plan section/unit:** §3.2, §3.4, §4.1–§4.2, §5.1–§5.2, U1.2/U1.3.
- **Evidence:** Plan names states `queued|working|completed|failed|cancelled` but does not define transitions for review-needed completion, partial batch success, pipeline step failure, worker disconnect, promotion failure, cancel-before-dispatch, cancel-during-promotion, or response-after-cancel. Idempotency is scoped by canonical args hash, but canonicalization is undefined and `wait_ms`/`_ack` are not excluded; a retry with different wait would conflict instead of deduping. Job record, idempotency record, artifact metadata, manifest, and export are separate JSON files; atomic rename makes each file atomic, not the transaction.
- **Impact:** Duplicate execution after outcome-unknown, cancelled jobs later completing, completed jobs overwritten by cancel, orphan artifacts/manifests, and idempotency records pointing at missing jobs are all plausible faithful implementations.
- **Proposed fix / E6 decision:** Specify a state machine table with terminal-state immutability, compare-and-swap/version fields, ownership, and crash windows. Define canonical args (exclude `wait_ms`, `_ack`; normalize source artifact identity vs path; sort sets where order-insensitive). Define write ordering and recovery reconciliation for job/idempotency/artifact/manifest/export. Require fault-injection tests at each write boundary and race tests for submit/submit, cancel/complete, cancel/promote, restart/working, and retry-after-timeout.

### B-05 — Worker container is one shared trust domain for all jobs; `.pw` password files and cache/staging are cross-job exposed
- **Plan section/unit:** §3.4, §5.1–§5.2, §9.1–§9.2, U1.3/U2.1.
- **Evidence:** Worker mounts `jobs/` RW, `cache/` RW, `artifacts/` RO, and `models/` RO. Passwords are delivered as `jobs/<job_id>/tmp/.pw`. Any compromised parser child inside the container can read other jobs' staging/tmp/cache and all artifacts, poison `corpus.sqlite`/render cache, and fill shared disk, even though it cannot modify artifacts/models or use network.
- **Impact:** Parser isolation protects integrity of originals and egress, but not confidentiality across principals/jobs or cache integrity. This contradicts the privacy matrix if read as strong isolation.
- **Proposed fix / E6 decision:** Prefer per-job mount namespaces or per-job containers with only that job's staging/tmp plus required RO inputs. If long-lived supervisor remains, pass passwords via inherited FD/memfd/stdin pipe to the specific child, never a shared filesystem path; isolate cache by principal/job or treat cache as untrusted and verify hashes before reuse; enforce per-job disk quotas. Add adversarial test: malicious fixture in job A attempts to read job B `.pw`, staging, cache, and artifacts.

### B-06 — `allowed_roots`, `export_path`, and artifact access need race-free descriptor enforcement and ownership
- **Plan section/unit:** §3.4–§3.5, §4.2, §9.1, U1.2/U1.3.
- **Evidence:** Plan requires `filepath.EvalSymlinks` and regular-file open, but check-then-open by path is TOCTOU-vulnerable. Rejecting roots `~/.ssh`/`~/.config` does not stop `allowed_roots: ["/home/muse"]` from including them. Hardlinks inside a root can name sensitive files. `export_path` is not confined to export roots and parent symlink races are not addressed. Artifact IDs are content hashes; plan does not state principal ownership/ACL for reading an artifact by ID, and one metadata record per SHA cannot represent multiple origins/principals/lineages cleanly.
- **Impact:** Path escape, sensitive-file ingest, export into config/state directories, cross-principal artifact disclosure, and lineage overwrite are possible.
- **Proposed fix / E6 decision:** Use descriptor-relative traversal (`openat2` where available or component walk with `O_NOFOLLOW`), `fstat` the opened file, hash from the same FD, and reject sensitive resolved subtrees regardless of root. Confine `export_path` to configured export roots with `O_CREAT|O_EXCL` semantics and parent FD checks. Define artifact ACLs: content blob may dedupe, but origin/lineage/visibility records are per principal/job; knowing a hash must not grant read. Test symlink swap, hardlink, root-is-home, export parent symlink, and cross-principal artifact ID access.

### B-07 — Security review is too late; Phase 0 private-receipt handling in `uv` venv is not contained
- **Plan section/unit:** §1.2, §2.1, §6.1, §7.1, U0.4/U2.1/U4.4.
- **Evidence:** Phase 2/3 are called v1.0, while independent security review is U4.4 in Phase 4. Phase 0 runs in a `uv` venv on `juju-vm` with user `muse` authority. Plan says trusted fixtures only for venv in one place, but also provides `run_private.py` for private receipts and says synthetic first; it does not forbid running private receipts before container isolation, nor enforce network-off after model/package fetch. `HF_HUB_OFFLINE=1` is an env hint, not egress control.
- **Impact:** Native wheels/models/parsers processing private receipts could read home/config or exfiltrate if compromised/buggy. A v1.0 could ship before adversarial review.
- **Proposed fix / E6 decision:** Move a security gate before Phase 2 production cutover and before private receipts are staged. Phase 0 synthetic work may use `uv`; private receipts run only in the production-equivalent container or a demonstrably network/filesystem-contained environment. Specify package/model fetch trust, hash verification before execution, cache location, and cleanup. Make U4.4 a pre-v1 gate for the shipped surface, with Pi-specific review again in U4.1.

### B-08 — Redaction scope and verification do not yet prove no residue
- **Plan section/unit:** §4.1 tool 15, §6.2 P0-5, U3.2, §9.1; US-10.
- **Evidence:** Default `scope: affected_pages` rasterizes affected pages, but plan also says rebuilt PDF strips JS/attachments/thumbnails/search index/outlines. It does not clearly state whether unaffected pages are copied with metadata, annotations, form values, attachments, outlines, XMP, embedded files, layers, or incremental-update history intact. Verification searches for forbidden strings, but regex/PII targets may not have a known literal set; OCR residue, glyph-width/position leaks, thumbnails, preview artifacts, and review overlays are not fully specified. Preview artifacts themselves contain sensitive unredacted content in docstore.
- **Impact:** A “verified” redaction could leak through copied objects or retained preview/overlay artifacts. Zero-hit and regex cases can falsely declare clean.
- **Proposed fix / E6 decision:** Define exact rebuild semantics for affected vs all pages and every PDF object class. Require target expansion to concrete regions plus post-redaction OCR/text/object/metadata/attachment/outline/thumbnail scans; for regex/PII, verify by re-running detectors and by pixel-mask coverage, not only literal search. Specify preview artifact ACL/retention/deletion and whether apply consumes/deletes preview. Add sentinel fixtures in body, OCR layer, metadata, XMP, outline, attachment, annotation, form value, thumbnail, and incremental update.

### B-09 — Ansible recreation and rootless-container provisioning are not yet executable design
- **Plan section/unit:** §2.1, §3.5, §7 U2.1/U4.1, §10 decisions 1–2.
- **Evidence:** `juju-vm` `muse` has no sudo and no rootless Docker/Podman. Plan says Ansible provisions rootless Docker or Podman, builds/loads image, deploys binary/config, updates Muse VM client, and rolls back in <60s. It does not specify privilege path, subuid/subgid, linger, cgroup delegation, package sources, image build host/registry/tarball transfer, multi-arch build, signing/provenance, tsnet enrollment secrets, token hash provisioning, connector client host, or schema/config compatibility during rollback.
- **Impact:** “Empty machine to running service with zero manual steps” is currently an assertion. Executor may create a role that only passes `--syntax-check`, builds on Pi (violating services-only), or cannot roll back after state/schema changes.
- **Proposed fix / E6 decision:** Choose rootless Docker vs Podman for v1; design the privileged provisioning boundary and owner approval. Specify image build/publish/load path for amd64/arm64, digest promotion, SBOM/NOTICE generation, secret/enrollment inputs, client rollout ordering, and rollback compatibility matrix for binary/config/worker/state schema. Acceptance must include clean-host or VM-snapshot recreation test, not only Ansible syntax/check.

### B-10 — Exact tool operation grammars are missing; executors will invent incompatible schemas
- **Plan section/unit:** §4.1–§4.2, U0.3/U1.3/U2.2–U3.4.
- **Evidence:** Tools expose open-ended `ops[]`, recipe `params`, `targets[]`, `values{}`, `quad_overrides`, `field_overrides`, `include[]`, `strip[]`, and `overrides` without exact per-op schemas, required fields, bounds, coordinate spaces, page-range semantics per op, or error behavior. Examples: transform merge/split/reorder/crop/watermark/encrypt parameter shapes; image crop/resize/blur coordinates; pipeline recipe params; redaction target geometry; form records; scan quad override coordinate system and EXIF orientation.
- **Impact:** Parallel units will diverge; client JSON examples, tests, audit redaction, idempotency canonicalization, and worker protocol cannot be stable.
- **Proposed fix / E6 decision:** U0.3 must deliver versioned JSON Schemas for every tool input/output/error and every op/recipe/target variant, with examples and negative tests. Freeze coordinate conventions: PDF points vs pixels, origin, rotation/CropBox handling, image EXIF-normalized coordinates, page indexing, bbox format. No Phase 2 unit starts until its schema slice is E6-approved.

## A2. Major findings

### M-01 — Sync timeout design ignores queueing, ingest cost, daemon single-flight, and render payload size
- **Plan section/unit:** §2.2(1), §4.1–§4.4, §5.2, U1.3/U1.4/U2.2.
- **Evidence:** Sync cap 25s and `wait_ms <= 20000` are below client 45s HTTP timeout, but sync calls also ingest/hash up to 256 MiB, wait for light slots, render up to 4 images at 300 DPI, and return base64 image content through MCP/client daemon. `deploy/client.py` daemon uses one lock for tool calls; a 20s wait blocks other calls on that instance. Plan does not define deadline start, queue-wait inclusion, cancellation of sync worker op on timeout, or max MCP response bytes.
- **Impact:** Timeouts, outcome-unknown, daemon head-of-line blocking, and huge image responses remain possible despite nominal caps.
- **Proposed fix:** Define end-to-end deadline budget including ingest/queue/worker/encode/transfer; cap rendered pixels and total response bytes; make sync timeout cancel or detach explicitly; consider default `wait_ms=0` guidance and client warnings for wait. Test worst-case render, queued light op, and concurrent `vm` calls during wait.

### M-02 — Read tools mutate docstore; annotations overclaim idempotence and non-destructiveness
- **Plan section/unit:** §3.4, §4.1 annotation invariant, U1.2/U1.3.
- **Evidence:** Source-path reads ingest and copy into artifacts, consuming quota and retaining private content. Async tools are marked `I=true` even though `idempotency_key` is optional and some produce exports/corpus changes. `job_cancel`, `corpus_ingest`, `document_transform(export_path)`, and pipeline filing proposals have side effects beyond new artifacts.
- **Impact:** MCP clients/agents may retry or auto-approve based on misleading hints; read-only profile still writes retained copies.
- **Proposed fix:** Set annotations per actual semantics, not invariant slogan. Distinguish cache/ingest writes from source mutation in descriptions. Require idempotency keys for retry-safe async submission or mark non-idempotent. Define retention/consent for read-ingested artifacts.

### M-03 — Atomic JSON state needs durability, corruption, quota, and query design; avoiding Go SQLite is plausible but not proven
- **Plan section/unit:** §3.2–§3.4, U1.2.
- **Evidence:** Plan specifies temp+fsync+rename but not directory fsync, file mode before rename, orphan temp cleanup rules, corrupt JSON quarantine, index rebuild behavior on partial records, progress update frequency, list/pagination cost, quota accounting, or concurrent process exclusion. “Sub-50ms up to ~10k artifacts” is asserted without benchmark. Python corpus SQLite is separate and does not solve Go job/artifact queries.
- **Impact:** Crash can lose renamed records if directory not fsynced; corrupt state can brick startup or silently drop jobs; quota/reaper decisions can be wrong.
- **Proposed fix:** Keep zero-CGO JSON only with a small write-ahead/reconciliation design: fsync file+dir, versioned records, checksum, quarantine/repair report, single-writer lock file, bounded progress persistence, quota ledger rebuilt from blobs+metadata, and startup benchmarks at 10k/50k artifacts. Define migration trigger to `modernc.org/sqlite` before pain.

### M-04 — UDS worker protocol lacks backpressure, registration/cancel race, heartbeat, and response caps
- **Plan section/unit:** §5.1–§5.2, U0.3/U1.3/U2.1.
- **Evidence:** One connection per op and 4 MiB frames are good, but progress frame rate/count, terminal response data size per op, produced-file count/total bytes, cancel-before-child-registration, duplicate request IDs, worker hello version negotiation, deadline semantics, and supervisor death detection are undefined. Cancel uses a separate connection; supervisor must map request ID to child atomically.
- **Impact:** Worker can flood progress, return oversized data, lose cancel races, or leave Go waiting until deadline.
- **Proposed fix:** Specify frame schemas, max progress rate/coalescing, max response/produced bytes, request registration before ack, cancel idempotence, heartbeat/health semantics, protocol version mismatch behavior, and Go read deadlines. Add fake-worker tests for flood, truncation, duplicate terminal frames, cancel race, and supervisor crash.

### M-05 — Container socket, UID mapping, tmpfs/cache, and corpus WAL details are unresolved
- **Plan section/unit:** §3.1, §3.3–§3.5, §5.1, U2.1/U3.4/U4.1.
- **Evidence:** Socket path is `$XDG_RUNTIME_DIR/remote-mcp/doc-worker.sock`, but container bind-mounting a runtime dir/socket, ownership under rootless UID mapping, stale socket cleanup, and systemd unit ordering are not designed. Cache contains renders and `corpus.sqlite` WAL; concurrent search/ingest, checkpointing, backup, and cache poisoning are only partly addressed. `tmpfs /tmp` plus OCRmyPDF temp usage may exceed caps.
- **Impact:** Worker may start but be unreachable, write files Go cannot promote, corrupt/lock corpus, or OOM on temp files.
- **Proposed fix:** Prototype socket bind and UID mapping in U2.1 gate; specify socket directory ownership/mode, stale cleanup, unit dependencies, temp locations/quotas, SQLite WAL checkpoint/backup, and cache verification. Test as `muse` with rootless runtime, not rootful Docker.

### M-06 — Phase 0 gates are directionally right but statistically and methodologically weak
- **Plan section/unit:** §6.1–§6.2, U0.2/U0.4.
- **Evidence:** Seven private receipts cannot support broad accuracy claims; synthetic fixture count/distribution is unspecified; tune/test split is required but private hard cases already influenced design, so private set is not blind if thresholds are adjusted after seeing it. Gates mix per-receipt and aggregate metrics, do not define confidence intervals, multiple-comparison control, annotator agreement for corners/fields, or minimum synthetic N per class.
- **Impact:** Engine lock-in may overfit synthetic generator assumptions and seven known receipts.
- **Proposed fix:** Pre-register fixture counts, classes, thresholds, and analysis before private run. Freeze thresholds on synthetic tune split; run private set once as validation, report exact counts and uncertainty, and do not retune on it without declaring it tune data. Add held-out synthetic generators/seeds and adversarial negatives. Require failure taxonomy, not only pass/fail.

### M-07 — v1 scope is too large with no shippable MVP slice
- **Plan section/unit:** §1.2, §4.1, §7, US-01..US-14.
- **Evidence:** Phase 2 plus Phase 3 are both v1.0: scan, OCR, transform, sanitize, image, stitch, forms CJK, redaction, pipelines, corpus. Deep dive marked book/corpus later, but plan includes book profile and corpus in v1.0. No release gate after core receipt/read/OCR path.
- **Impact:** Long time to first useful system; security/review burden concentrated at end; partial completion may be unusable.
- **Proposed fix:** Define v1.0 MVP slice, e.g. transfer + inspect/extract/render + scan + OCR + transform/sanitize + receipt pipeline + review, with forms/redact/corpus/stitch as v1.1 unless owner prioritizes otherwise. Or explicitly accept big-bang v1.0 with phase gates and security review before deploy.

### M-08 — Parallelization claims conflict with shared files and stacked-commit model
- **Plan section/unit:** §7.1–§7.2, §8.
- **Evidence:** U2.2–U2.6 are called parallelizable but share worker registry, supervisor, schemas, fixtures, Dockerfile deps, and test harness. U3.1/U3.2 share form/redact verification and render paths. Plan says stack commits by default and branch only for file-disjoint work, but does not assign file ownership or integration order for parallel tracks.
- **Impact:** Merge conflicts, schema drift, and review churn; fresh agents may edit shared registry differently.
- **Proposed fix:** Add file-ownership matrix and integration sequence. Land schemas/registry/supervisor stubs first; parallel units only add op modules/tests. Specify branch/stack topology per track and who resolves shared-file conflicts.

### M-09 — Implementer assignments underweight invariant density in some units and overuse scarce high-tier capacity in others
- **Plan section/unit:** §7.2 assignments, §8.1.
- **Evidence:** U3.3 pipeline orchestration is assigned Spark despite recipe/resume/partial-failure invariants. U1.4 client lockstep is Spark despite daemon/no-replay/ack semantics. Conversely many units are Gemini Neon High, which may burn quota and create bottleneck. Reviewer pairing is vague.
- **Impact:** Weak units may encode wrong invariants; strong units may stall on quota.
- **Proposed fix:** Reassign by invariant density: U1.4 and U3.3 need high-tier design/review at minimum; keep Spark for bounded op modules with frozen schemas. Name reviewer tier per unit and escalation trigger.

### M-10 — Corpus roots bypass ingest/ownership; FTS/CJK/cursor semantics are underspecified
- **Plan section/unit:** §3.4, §4.1 tools 4/18, U3.4; US-04/US-12.
- **Evidence:** `corpus_ro_roots` mounts directories directly into worker, bypassing Go hash/ingest and possibly principal ACLs. Cursor stability under file changes, deleted files, re-ingest, OCR-as-needed, tokenizer choice for Japanese/Chinese, excerpt bbox provenance, and coverage denominator are not exact.
- **Impact:** Search can leak across principals, return stale excerpts, or claim coverage incorrectly.
- **Proposed fix:** Treat corpus roots as named, principal-scoped, read-only sources with manifest snapshots and change detection. Define cursor as snapshot-bound, tokenizer tests for ja/zh/en, coverage formula, and rebuild/verify commands.

### M-11 — `document_compare` and `document_search/find` sync semantics hide async/expensive work and regex/PII risk
- **Plan section/unit:** §4.1 tools 3/4/7, U2.2; US-03/US-07/US-10.
- **Evidence:** Compare up to 32 sources sync and labels `same_purchase_pair`, which may require OCR/KV. Find/search support regex/PII sync; Python regex can catastrophically backtrack, PII detectors can false-positive/negative, and excerpts can leak sensitive text. Corpus search sync may scan large FTS/excerpt generation.
- **Impact:** Timeout, DoS, false duplicate labels, sensitive excerpt leakage.
- **Proposed fix:** Split cheap exact/phash compare from semantic/KV compare async job. Bound regex engine/time/input, use safe regex or timeouts, define PII rules and excerpt redaction policy, and require basis/confidence for duplicate labels.

### M-12 — Forms design misses signed-form invalidation, JavaScript/calculations, rich text, and font-license details
- **Plan section/unit:** §4.1 tools 8/14, §6.2 P0-5, U3.1; US-09.
- **Evidence:** Plan covers AcroForm/CJK/XFA/flat/render-back, but not filling already-signed forms, DocMDP permissions, JavaScript calculations/formatting, rich-text fields, comb fields, choice export vs display values, appearance regeneration in other viewers, or OFL reserved-font-name/subset naming.
- **Impact:** Filled form may invalidate signatures, display differently elsewhere, or violate font license naming.
- **Proposed fix:** Add form fixture matrix and policy: refuse/warn on signed/DocMDP-restricted forms, never execute JS, report calculation-dependent fields, test in at least two renderers, and record font subset naming/license compliance.

### M-13 — Ghostscript and other copyleft components: invocation does not settle redistribution in container image
- **Plan section/unit:** §3.5, §5.3, §9.3, §10 decision 4, U0.1/U2.1/U2.4.
- **Evidence:** Plan bundles optional Ghostscript, Poppler, ExifTool, libvips/libheif, pikepdf/OCRmyPDF in an OCI image. Calling Ghostscript unmodified as subprocess may affect linking analysis, but distributing the image still redistributes AGPL/GPL/LGPL/MPL components with notice/source obligations. Ledger exception is owner decision, not license analysis.
- **Impact:** Public repo/image distribution could violate licenses or force source disclosure unexpectedly.
- **Proposed fix:** Ledger must distinguish personal local build, private image, public image, and public repo. For each copyleft component record distribution obligations, source offer, modifications, and whether it is excluded from published artifacts. Default Ghostscript out of published image unless E6/owner accepts obligations.

### M-14 — Model/font/data provenance is broader than code license
- **Plan section/unit:** §3.5, §6, §9.3, U0.1/U0.4/U2.1.
- **Evidence:** Plan pins model hashes and licenses, but training-data terms, upstream checkpoint provenance, converted ONNX generation, Tesseract traineddata, Noto font, DocQuadNet/DocAligner/UVDoc weights, and fetch URL mutability need separate evidence. `fetch_models.py` trust root is not specified.
- **Impact:** Hash pinning proves bytes, not right to use/redistribute or provenance.
- **Proposed fix:** Ledger entries for weights/data/font/binary/base layer with upstream commit, license text hash, dataset terms, conversion script/commit, and redistribution decision. Fetch only from pinned URLs with hash fail-closed and no runtime fetch.

### M-15 — Hidden-text/prompt-injection defense is only a warning label
- **Plan section/unit:** §4.2, §9.1, U2.2/U3.4.
- **Evidence:** `content_warning` is mandatory, but hidden text can appear in metadata, annotations, attachments, bookmarks, form values, OCR sidecars, image EXIF, filenames, and corpus excerpts. Detection of `Tr 3`, white-on-white, off-CropBox, OCG layers is nontrivial and false-negative prone.
- **Impact:** Agent may still follow document instructions or leak hidden content into summaries/audit/manifests.
- **Proposed fix:** Define untrusted-content handling for every text-bearing field, strip/flag hidden layers in extract/search, bound excerpts, and test prompt-injection fixtures across all surfaces. Tool descriptions must state document text is data, and pipeline recipes must not execute document-derived instructions.

### M-16 — Docstore quota, GC, erasure, backup, and retention are incomplete
- **Plan section/unit:** §3.3–§3.5, §10 decision 12, U1.2.
- **Evidence:** Quotas and TTLs are given, but originals never auto-deleted, read-ingested artifacts accumulate, preview/review artifacts retain sensitive content, job TTL deletes records while artifacts remain, and no artifact delete/erasure, backup/restore, quota admission by principal, or disk-full behavior is specified.
- **Impact:** VM 15 GiB quota can fill with immutable originals; privacy erasure impossible; rollback/restore undefined.
- **Proposed fix:** Add lifecycle policy: admission control, per-principal quota, cache vs artifact classes, explicit delete/erasure with lineage tombstones, preview/review retention, backup/restore test, and disk-full fail-closed behavior.

### M-17 — Rollback/update ordering across server, worker, client, config, and state schema is not compatible by assertion
- **Plan section/unit:** §3.5, §4.4, §8.2, U1.4/U2.1/U4.1.
- **Evidence:** Plan says rollback <60s and artifacts schema v1, but does not define forward/backward compatibility for job records, manifests, worker protocol, tool schemas, connector allowlists, or config fields. Client ALL_TOOLS update before/after server deploy can break calls; old client with new server and new client with old server are not tested.
- **Impact:** Rollback can strand jobs, break aliases, or fail startup on unknown config/state.
- **Proposed fix:** Version state/protocol/config schemas, define compatibility matrix and rollout order, keep old client working during server upgrade, and test rollback with in-flight jobs and existing docstore.

### M-18 — Pi topology and data locality need sync, cgroup, and coexistence proof before v1.1 commitment
- **Plan section/unit:** §3.3, §7 U4.1, §10 decision 3.
- **Evidence:** VM-first is sensible, but Pi docstore on expansion disk, artifact sync between VM/Pi, cgroup delegation for systemd user services, thermal/RAM coexistence with deskgw/slot-sniper/torrenter, and rootless Docker bind ownership are deferred. Plan caps are asserted as verified enforcing in table but later listed as assumed.
- **Impact:** Pi v1.1 may be promised on unverified resource isolation or duplicate docstores with divergent artifacts.
- **Proposed fix:** Label Pi caps as targets until soak gate. Define whether Pi and VM docstores are independent, synced, or archive-only. Require cgroup enforcement proof and service-coexistence load test before enabling `pi-doc`.

### M-19 — Client alias decision is reasonable, but ergonomics and safety tests are missing
- **Plan section/unit:** §4.4, U1.4; US-13/US-14.
- **Evidence:** Generic `vm <tool> [json]` avoids schema drift, but shell quoting for arrays/values, wait/poll loops, review overlay retrieval, artifact download, `--ack` nested fields, and batch behavior are not tested. `vm`/`mcp` aliases pass JSON as one shell argument; large form values/targets are error-prone.
- **Impact:** Agent may misuse tools, leak values in shell history/process args, or be unable to complete review loop.
- **Proposed fix:** Keep no `doc` verb for v1, but add client tests/examples for document tools, stdin JSON path, ack/error rendering, image/resource handling, and poll/cancel workflow. Revisit sugar only with measured friction, as plan says.

### M-20 — Audit redaction still has leak paths through errors, allowlisted fields, capabilities, and paths
- **Plan section/unit:** §3.5, §4.1 tool 1, §4.2, §9.2, U1.3.
- **Evidence:** Current audit logs `result.Error` string; worker/library errors may include paths, document text, passwords, or form values. Plan allowlists `mode`, `pages`, `engine`, etc., but if validation order is wrong, arbitrary strings can enter audit. `document_capabilities` returns roots; review items return overlay host paths; manifests may store origin paths.
- **Impact:** Audit/manifests can become secondary sensitive-data stores.
- **Proposed fix:** Audit only structured error codes and validated enum fields; sanitize error messages at Go boundary; do not return host paths to read principals; store origin path only if needed with ACL/retention. Add audit leak tests with sentinel password/text/path.

### M-21 — Worker engine registry/router resource policy is too coarse
- **Plan section/unit:** §5.2–§5.3, U2.1–U2.6.
- **Evidence:** Light/heavy pools are defined, but per-op CPU/RAM/time/deadline, ORT thread settings per child, PDFium non-thread-safety across children, ExifTool stay-open state, OCRmyPDF subprocess temp, child recycling with in-flight progress, and queue fairness per principal are not exact.
- **Impact:** One heavy job can starve light reads; native libraries can oversubscribe CPU/RAM; recycled children can lose state.
- **Proposed fix:** Per-op resource table, admission control, thread env per child, fairness/aging, and recycle only at job boundaries. Benchmark light-read latency while heavy OCR runs.

### M-22 — Acceptance tests are mostly unit commands, not system/security/performance gates
- **Plan section/unit:** §7.2 acceptance tests, §8.2.
- **Evidence:** Many units accept with `pytest`/`go test` only. Missing: fault injection, container network egress test, rootless UID test, clean-host Ansible test, client/server compatibility, Pi soak, performance/RSS regression, license/SBOM verification, adversarial parser corpus, and end-to-end US-01..US-14 tests.
- **Impact:** Units can pass while system fails owner workflows.
- **Proposed fix:** Add phase gates with exact commands and artifacts: contract tests, security tests, benchmark report, container isolation test, client e2e, rollback test, and user-story acceptance matrix.

### M-23 — Config validation bounds and dangerous combinations are incomplete
- **Plan section/unit:** §3.5, U1.1/U1.3.
- **Evidence:** Plan validates some fields but not bounds/overlap: `heavy_slots`/`light_slots`, queue depth, quotas, timeouts, docstore inside allowed root, allowed root inside docstore, worker socket path length/permissions, corpus root name collisions, password refs file symlink/owner, duplicate roots, relative export roots, or `enable_*` flags without worker support.
- **Impact:** Misconfiguration can cause DoS, recursive ingest, secret exposure, or startup/runtime inconsistency.
- **Proposed fix:** Fail-closed config schema with ranges, overlap checks, symlink/owner/mode checks, and capability cross-check against worker hello. Add config fuzz/negative tests.

### M-24 — MCP session/profile dispatch and resources need protocol-level tests
- **Plan section/unit:** §2.2(5), §4.3, U1.1/U4.2.
- **Evidence:** SDK `NewStreamableHTTPHandler` getServer is for new sessions; plan assumes per-request profile dispatch. If session is created under one profile and later requests arrive with different principal/profile or after config reload, behavior is undefined. Resources/prompts/tasks are additive but principal authorization and byte caps need exact design.
- **Impact:** Tool list/call mismatch, session confusion, or resource disclosure.
- **Proposed fix:** Test initialize/tools-list/tools-call across profiles, session reuse, principal change, disabled_tools override, and resource read authorization. Decide stateless vs stateful handler explicitly.

## A3. Minor findings

### m-01 — State file plan hash/line count are stale
- **Plan section/unit:** state Inputs & Outputs; plan header.
- **Evidence:** State records plan SHA-256 `ce005999...`; actual local/VM plan is `f4ceed79...`, 906 lines. Task brief said 904 lines.
- **Impact:** Reviewers may verify against wrong artifact.
- **Proposed fix:** Coordinator/E6 update state after adjudication; include plan version+hash in review requests.

### m-02 — Tool counts are confusing across instances
- **Plan section/unit:** §1.1, §4.4, §8.2, U1.4.
- **Evidence:** 36 host tools, VM advertises 30, doc adds 20, client ALL_TOOLS becomes 56, VM connector becomes 50, Pi stays 36. Plan sometimes says 30/36 without instance context.
- **Impact:** Allowlist mistakes.
- **Proposed fix:** Table per instance: host advertised, doc advertised, client ALL_TOOLS, connector allowlist.

### m-03 — `executed_on.host` and overlay paths leak host layout unnecessarily
- **Plan section/unit:** §3.3, §4.2.
- **Evidence:** Results record hostname/arch/profile; review items include overlay host path.
- **Impact:** Minor information disclosure and client coupling to server paths.
- **Proposed fix:** Return deployment profile and artifact IDs; keep host paths internal or read-profile-redacted.

### m-04 — Confidence scalar semantics are undefined
- **Plan section/unit:** §4.1–§4.2, U2.3/U2.4.
- **Evidence:** Tools return `confidence`/`mean_confidence` without calibration, aggregation, or comparability across engines.
- **Impact:** Agents may threshold meaningless numbers.
- **Proposed fix:** Define per-stage confidence components and calibrated review thresholds; avoid single scalar unless defined.

### m-05 — Cursor, ref, and region formats are not stable identifiers
- **Plan section/unit:** §4.1 tools 3–6/18, U0.3/U2.2/U3.4.
- **Evidence:** `ref`, `region`, `cursor`, `next_cursor` are named but not format/version/snapshot semantics.
- **Impact:** Clients cannot reliably cite/resume; stale cursor handling undefined.
- **Proposed fix:** Version opaque cursors/refs with artifact hash, page/bbox, snapshot, expiry, and `cursor_stale` behavior.

### m-06 — Windows/macOS build coherence conflicts with Linux-only worker assumptions
- **Plan section/unit:** §8.2, U1.1.
- **Evidence:** Coherence pass builds windows/amd64, but doc worker/container/UDS/systemd design is Linux-specific.
- **Impact:** Executor may add shims or break host-only builds.
- **Proposed fix:** State document pack is Linux-only; host pack remains cross-platform; config enabling doc pack on non-Linux fails closed.

---

# B. Risks and questions for E6/owner adjudication

### Q-01 — Rootless Docker vs Podman: choose one for v1
- **Plan section/unit:** §2.1, §3.5, U2.1, §10 decision 2.
- **Risk/question:** Plan repeatedly says rootless Docker (or Podman). These differ in systemd integration, UID mapping, image loading, network-none semantics, and Ansible provisioning.
- **Decision needed:** E6/owner choose one primary runtime for VM v1 and Pi v1.1; treat the other as unsupported until tested.

### Q-02 — Ghostscript distribution posture
- **Plan section/unit:** §9.3, §10 decision 4, U0.1/U2.4.
- **Risk/question:** Is the worker image ever published/shared, or only built locally for Yiyang? Answer changes AGPL/GPL obligations and whether Ghostscript/Poppler can be bundled.
- **Decision needed:** Owner/E6 define distribution model and whether Ghostscript is local-only, excluded from published image, or removed.

### Q-03 — Private receipt staging and retention
- **Plan section/unit:** §6.1, §10 decision 13, U0.4.
- **Risk/question:** When/how are seven private receipts staged to `juju-vm`, who can access docstore copies, how long are originals/previews/overlays retained, and how are they erased?
- **Decision needed:** Owner approve staging path, retention, and erasure before Phase 0 private run.

### Q-04 — MVP slice vs big-bang v1.0
- **Plan section/unit:** §1.2, §7, US-01..US-14.
- **Risk/question:** Is first useful release receipt/read/OCR core, or all Phase 2+3 including forms/redact/corpus/stitch?
- **Decision needed:** E6/owner choose release slices and which stories are v1.0 must-pass vs v1.1.

### Q-05 — Artifact sharing between principals and hosts
- **Plan section/unit:** §3.3–§3.4, §4.3, U4.2.
- **Risk/question:** Are artifacts private per principal, shared within instance, or shareable by explicit grant? Are VM/Pi docstores independent or synced?
- **Decision needed:** E6 define ACL/sharing/sync model before artifact IDs become citations.

### Q-06 — Signing remains disabled, but form_fill on signed forms needs policy
- **Plan section/unit:** §1.3, §4.1 tool 14, U3.1, §10 decision 5.
- **Risk/question:** Verify-only signing is clear, but filling/flattening a signed form can invalidate signatures or violate DocMDP.
- **Decision needed:** E6 decide refuse vs warn-and-preserve-original for signed/restricted forms in v1.

---

# C. User-story coverage assessment

| Story | Coverage in plan | Review note |
|---|---|---|
| US-01 Batch receipts | Strong engine design; weak transfer/return | B-01 blocks end-to-end use. |
| US-02 Tax/expense evidence | Recipe named; field/purchaser/gap semantics thin | Needs exact manifest/table schema and duplicate policy. |
| US-03 Duplicates | Compare tool present; semantic label may need OCR/KV | M-11. |
| US-04 Filing/renaming/search | Proposal only; no move/upload | Correctly conservative, but transfer/Drive handoff missing. |
| US-05 Stitching | Constrained stitcher planned | Schema/coordinate and abstention tests needed. |
| US-06 Book/manual | Included despite deep-dive later | Scope creep; consider v1.1. |
| US-07 Born-digital PDF | Good read surface | Hidden-text and cursor/ref semantics need freeze. |
| US-08 Transform/PDF-A | Broad op list | Op grammar and PDF/A verdict semantics are critical. |
| US-09 Forms CJK/flat | Strong start | Signed/JS/rich-text/font issues M-12/Q-06. |
| US-10 Redact/sanitize | Preview/verify intent good | B-08 residue proof incomplete. |
| US-11 Image batch | Covered | Op grammar, ICC/metadata, per-file errors need schemas. |
| US-12 Corpus | FTS5 planned despite later priority | Scope/ACL/cursor/tokenizer M-10. |
| US-13 Review loop | Review items named | Overlay retrieval, correction schema, resume semantics missing. |
| US-14 Agent workflow | Generic alias decision reasonable | Transfer, wait/poll, ack/error, artifact return block smooth use. |

Overall: story coverage is broad, arguably too broad for v1.0. The under-scoped parts are not engines; they are transfer, review correction, lifecycle/erasure, and acceptance tests.

---

# D. Overall readiness assessment for E6 adjudication

The plan is ready for E6 adjudication, not yet ready for unrestricted implementation. Phase 0 synthetic fixtures/ledger and U0.3 schema work can proceed if E6 first freezes the contracts in B-02/B-03/B-04/B-10 and the Phase 0 privacy boundary in B-07. Phase 1 Go work should not start until profile/principal semantics, result/error/ack envelope, job/idempotency state machine, artifact ACL, and transfer contract are decided. Phase 2 production container work should not start until rootless runtime choice, Ansible privilege/build/distribution design, per-job isolation, and pre-v1 security gate are settled.

Recommended E6 adjudication order:

1. Decide B-01 transfer, B-02 profiles/principals, B-07 security/Phase 0 boundary, Q-01 runtime, Q-04 MVP slice.
2. Freeze U0.3 schemas: tool inputs/outputs/errors, op grammars, job/artifact/manifest, worker frames, ack projection.
3. Amend plan v2 for B-04/B-05/B-06/B-08/B-09 and major findings accepted by E6.
4. Only then authorize Phase 0/Phase 1 units with named reviewers and phase gates.

## Decisions only E6/owner can make

- Owner: standing build approval for `juju-vm`; rootless runtime provisioning approval; private receipt staging/retention/erasure; Ghostscript/distribution posture; signing/key custody remains disabled or changes.
- E6: deployment vs document-access profile semantics; transfer/artifact ACL model; MVP slice; rootless Docker vs Podman; per-job isolation strength; redaction rebuild scope; signed-form policy; whether security review gates v1.0.
- E6/owner: docstore quotas/retention/backup; Pi v1.1 timing; Docling/MinerU/GC-Net remain out or enter benchmark track.

## Verification performed for this review

- Read plan v1, state, brief, and relevant research/deep-dive sections.
- Inspected current code: `cmd/remote-mcp/main.go`, `internal/protocol/types.go`, `internal/mcpserver/server.go`, `internal/server/{config,auth,audit}.go`, `internal/host/runtime.go`, `deploy/client.py`.
- Checked `juju-vm` via `~/workspace/bin/vm x`: repo at `51b82c3`, docs untracked, plan/state hashes match local copies; `go doc` confirmed SDK `Server.AddTool` caller-responsibility semantics and `NewStreamableHTTPHandler` getServer-for-new-sessions wording.
- No implementation, installation, deployment, commit, push, or plan/state modification was performed.
