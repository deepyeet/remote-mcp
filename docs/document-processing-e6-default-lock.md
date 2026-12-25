# remote-mcp Document Pack — E6 Default-Lock Gate Adjudication (Plan v3)

- **Date:** 2026-12-25 (UTC) / 2026-12-26 (HKT)
- **Adjudicator:** E6 Principal Engineer session (`agy-bridge` on `juju-vm`)
- **Worktree / Branch Reviewed:** `/home/muse/workspace/dev/worktrees/remote-mcp-u20b`, branch `doc-u20b` at `9490ae2` (`0a08f7a` harness enablement + `9490ae2` scoring report; base `origin/main` `73089fe`)
- **Evidence Reviewed:** `docs/u20b-heldout-report.md` (1799/1800 PASS on `heldout_v2`), `docs/document-processing-e6-plan.md` (v2.1 header, §7 U2.0–U2.7, §10, §13–§14), `docs/document-processing-state.md` (U2.1b & U2.0b checkpoints)
- **Scope:** Default-lock gate adjudication only (Plan v2.1 → **Plan v3**). Synthetic evidence only; no private receipts; `heldout_v2` is **SPENT** and was not re-run. No commit, push, merge, or deploy performed.

---

## 1. Verdict Summary Table

| # | Decision | Verdict | Binding Operational Effect |
|---|---|---|---|
| **1** | **Engine default lock & `U2.3`/`U2.4` unlock** | **UNLOCK `U2.3` & `U2.4` ON LOCKED BASELINE DEFAULTS + CANDIDATE GUARDRAILS** | Locks classical corners (fallback/cross-check), archival-colour master / Sauvola derivative / dewarp off / GC-Net off, RapidOCR `PP-OCRv6-small` + `PP-OCRv4` cls primary OCR, arithmetic-validated KV review-routing invariant, `pikepdf.pdfa` advisory (`claim_unverified`), signed/DocMDP fail-closed, CJK Type0 dual-renderer, fresh-PDF text-rebuild redaction, and constrained NCC stitch. `U2.3`/`U2.4` unlock upon `doc-u20b` merge. |
| **2** | **DocAligner + Tesseract / OCRmyPDF** | **HYBRID: GUARDRAILED CANDIDATES IN `U2.3`/`U2.4` + COMPACT SUPPLEMENTARY GATE `U2.0c` BEFORE PROMOTION** | DocAligner (`lcnet100`/`fastvit_t8`) enters `U2.3` as `advisory_crosscheck` only (may veto silent classical crop into review or emit a review overlay when classical abstains; **never** auto-crops unilaterally). Tesseract stays default-off (`engine: "auto"` uses RapidOCR only); OCRmyPDF runs `--pdfa-backend internal` (no Ghostscript) with honest `pikepdf.pdfa` verdicts. Promotion to default-on / verified PDF/A-2b requires passing compact pre-registered gate **`U2.0c`** (400 corner + 150 OCR/PDF-A + 100 EN-KV fixtures) before `U2.7` Part 2 live rollout. |
| **3** | **English receipt KV** | **LOCK `en_kv_always_review: true` DEFAULT + `U2.0c` PROMOTION PATH** | English receipts always emit `needs_review: true` (`en_kv_unpromoted`) in `U2.4` until `U2.0c` (`n >= 100` fresh EN receipts) meets all four gates: `total+date >= 0.92`, `wrong_confident == 0`, `arithmetic_ok >= 0.85`, `merchant >= 0.85`. |
| **4** | **Plan v3 & Sequencing** | **PLAN v3 UPDATED; PARALLEL `U2.2`/`U2.3`/`U2.4`/`U2.5` → `U2.6` ∥ `U2.0c` → `U2.7`** | `U2.3`/`U2.4` run immediately after `doc-u20b` merges; `U2.0c` runs in parallel with `U2.6` once `U2.3`/`U2.4` wrappers land, gating promotion before `U2.7` Part 2 live VM rollout. Rebalanced assignments to Spark-default to protect remaining 5% Gemini weekly quota (agy Claude/GPT 0%). |
| **5** | **Merge `doc-u20b` (`0a08f7a` + `9490ae2`) to `main`** | **APPROVE MERGE WITH 3 CONDITIONS (`M-C1`..`M-C3`)** | Commit this E6 adjudication record on `doc-u20b` before merge (no rebase of scored commits); preserve spent `heldout_v2` immutability & report hash traceability; reconcile Pillow `12.3.0` → `13.0.0` in `U2.0c` before generating `heldout_v3_supp`. |

---

## 2. Detailed Decisions, Guardrails & Rejected Alternatives

### Decision 1 — Locked Defaults for `U2.3` & `U2.4` (Unlocking Both Units)

**Plain ruling:** **`U2.3` (`scan_process`) and `U2.4` (`document_ocr`) are UNLOCKED** upon merging `doc-u20b` to `main`, under the locked defaults and conditions below.

| Subsystem | Locked Default (Plan v3) | Evidence Basis (`heldout_v2`, 1799/1800) | Binding Condition |
|---|---|---|---|
| **Corners (`U2.3`)** | Classical multi-strategy ensemble + `EdgeSnapCornerRefiner` + glyph-row/border/agreement abstention **as fallback/cross-check** | IoU mean `0.979–0.988`, `0` clipped, `no_doc_negative` `100/100`, 1 safe abstention (`receipt_pale/023`, IoU `0.9779`, `text_rows=0`) | **Not** locked as sole real-photo detector; pairs with DocAligner under Decision 2 `advisory_crosscheck` guardrail until `U2.0c` + post-`U2.7` private validation. |
| **Enhancement & Dewarp (`U2.3`)** | Archival-colour luminance-ratio master; Sauvola (`k=0.2/0.34`) derivative-only; `dewarp: "off"` (perspective-only, single composed `cv2.remap`); GC-Net rejected | Stamp retention mean `0.950`, min `0.931` (`>= 0.85` gate); UVDoc deferred, GC-Net rejected | B&W never archival master; UVDoc stays deferred to v1.1 / post-`U2.7`. |
| **Primary OCR (`U2.4`)** | RapidOCR `PP-OCRv6-small` + `PP-OCRv4` cls (`ch_ppocr_mobile_v2.0_cls_mobile.onnx`) on ORT at `limit_side_len=736, box_thresh=0.5, unclip_ratio=1.6` (4 intra-op threads VM) | Total+date `150/150` (ja/zh/en), CER ja `0.0003` / zh `0.0` / en `0.0266`, `0` wrong-confident, `0.22–0.33 s/page`, container peak RSS `530.6 MiB` | `rapidocr_tiny` hard-rejected for `ja`/`zh`/`auto`; `PP-OCRv6-medium` explicit escalation only. |
| **Receipt KV (`U2.4`)** | Arithmetic-validated KV (`items + tax = total`, JP 8%/10%) with mandatory review routing on any mismatch/missing field (`ja`/`zh` confident-extract supported; `en` review-routed per Decision 3) | `ocr_zh` 50/50 clean, `ocr_ja` 48/50 + 2 safe review, `ocr_en` 50/50 safe review, **`0` wrong-confident** | Card digits masked everywhere; `en_kv_always_review: true` until Decision 3 gate passes. |
| **PDF/A (`U2.4`)** | `pikepdf.pdfa` advisory check with `claim_unverified` vocabulary (`pass` / `fail` / `not_checked` reported honestly; `not_checked` never `pass`) | `pdfa_claim` 50/50 `claim_unverified`, `pikepdf.pdfa` fail 50/50 matching host `veraPDF 1.30.4` FAIL 50/50 | Does **not** certify OCRmyPDF-generated PDF/A-2b `pass` claims until `U2.0c` proves veraPDF 2b PASS agreement. |
| **v1.1 / Other Mechanisms (confirmed)** | Signed/DocMDP fail-closed (200/200), XFA report-only (100/100), `/Calculate` without JS (50/50), CJK Type0/Identity-H + `init_forms()` dual-renderer (50/50, 0 tofu), fresh-PDF text-rebuild redaction (100/100, 0 residue), constrained NCC stitch (50/50, max 0.214px; blank abstain 100/100) | All classes passed on `heldout_v2` | `U3.3` still owes raster-burn + outside-SSIM proof; `U3.1` photographed tiles remain untested. |

- **Rejected Alternative:** Keeping `U2.3`/`U2.4` blocked indefinitely until a second full 1800-fixture corpus runs (stalls MVP critical path when the 27-class container mechanism gate already passed 1799/1800 and `U2.3`/`U2.4` must write the DocAligner/OCRmyPDF wrappers before they can be benchmarked).

---

### Decision 2 — DocAligner + Tesseract / OCRmyPDF (Hybrid Guardrails + Supplementary Gate `U2.0c`)

**Verdict:** **Hybrid** — wire DocAligner and Tesseract/OCRmyPDF in `U2.3`/`U2.4` behind **strict runtime guardrails**, and require a compact pre-registered supplementary held-out gate **`U2.0c`** before promoting DocAligner to `primary_ensemble` or claiming verified OCRmyPDF PDF/A-2b output.

#### 2.1 Runtime Guardrails in `U2.3` (`scan_process`, Pre-`U2.0c` Default)
- **Default mode:** `docaligner_mode = "advisory_crosscheck"` (runs pinned `docaligner-lcnet100` ONNX directly on ORT; `fastvit_t8` selectable; zero pip runtime downloads).
- **Precedence / Overrule Matrix:**
  1. **Agreement (`classical` valid AND `docaligner` valid AND polygon `IoU >= 0.92` AND `EdgeSnapCornerRefiner` passes):** Accept snapped quad with higher edge support; log both quads + raw heatmap peaks in provenance.
  2. **Classical abstains (`no_document` / `text_rows == 0`) while DocAligner predicts valid quad (peak >= tune-frozen min):** **NEVER auto-crop.** Emit `state: "completed"`, `needs_review: true`, `reason: "pale_or_classical_abstain_docaligner_candidate"` with annotated overlay carrying DocAligner's quad (so real pale receipts like page 3 surface an immediately usable review quad instead of silent failure, with `0` silent false-accept risk!). If DocAligner also falls below min peak → `no_document`.
  3. **Disagreement (`IoU < 0.92`) or low DocAligner heatmap sharpness:** **Veto auto-accept → emit `needs_review: true`** with overlay showing both quads. DocAligner may downgrade a confident classical crop to review, and may **never** unilaterally force a silent crop before `U2.0c` promotion.
- **Promotion criteria (`advisory_crosscheck` → `primary_ensemble`):** Must pass `U2.0c` corner gates below (plus post-`U2.7` blind private 7-receipt check for real-photo calibration).

#### 2.2 Runtime Guardrails in `U2.4` (`document_ocr`, Pre-`U2.0c` Default)
- **Tesseract 5.3.0:** **Default OFF** under `engine: "auto"` (RapidOCR `PP-OCRv6-small` is sole primary). Invoked only on explicit `engine: "tesseract"`, `jpn_vert` vertical trial, or `cross_check: true`. In `cross_check` mode, Tesseract **never** silently overwrites RapidOCR totals/dates; any total/date discrepancy sets `needs_review: true`.
- **OCRmyPDF (`INCLUDE_GHOSTSCRIPT=0` image):** U2.1b noted an `ocrmypdf unavailable` capability warning because U2.1a gated OCRmyPDF on `ghostscript` running. `U2.4` MUST test and wire OCRmyPDF's Ghostscript-free `--pdfa-backend internal` (`pikepdf.pdfa`) path and update the capability check accordingly (if the pinned OCRmyPDF version still hard-requires Ghostscript for any PDF/A step, fail closed to `output_type: "pdf"` with RapidOCR + `pikepdf` text-layer grafting and return `missing_dependency` for `pdfa-2b` — never fabricate a `pass` verdict!). Every `pdfa-2b` output must run `pikepdf.pdfa.check()` and report `pass`/`fail`/`not_checked` honestly.

#### 2.3 Supplementary Fresh Held-Out Unit `U2.0c` Specification
- **When it runs:** Immediately after `U2.3` & `U2.4` land their real DocAligner / OCRmyPDF / Tesseract / English-KV code (runs **in parallel** with `U2.6` and `U2.7` Part 1; **does not block `U2.3`, `U2.4`, or `U2.6`**).
- **What it blocks:** Blocks ONLY (a) promoting DocAligner from `advisory_crosscheck` to `primary_ensemble`, (b) marking OCRmyPDF PDF/A-2b outputs as veraPDF-verified in live v1.0, and (c) flipping `en_kv_always_review` to `false`. If `U2.0c` has not passed before `U2.7` Part 2, v1.0 still ships safely in guardrailed mode (`advisory_crosscheck` + `en_kv_always_review: true`).
- **Pre-registration & Anti-Contamination Discipline:**
  1. Reconcile `benchmarks/pyproject.toml` Pillow pin (`12.3.0` → `13.0.0`, matching worker image) first.
  2. Commit `benchmarks/preregistration-v3-supp.json` + fresh disjoint generator seed `heldout_v3_supp/` **before** scoring (never touching spent `test/` or `heldout_v2/`):
     - **Corners (`400` fixtures):** 6 receipt classes (`n=50`/class = 300) + `no_doc_negative` (`n=100`, 1.0 zero-tolerance gate).
     - **OCR / OCRmyPDF / Tesseract (`150` fixtures):** `ocr_ja`, `ocr_zh`, `ocr_en` (`n=50`/class) producing real searchable PDF/A-2b + Tesseract fallback smoke.
     - **English KV (`100` fixtures):** the 50 `ocr_en` fixtures + 50 additional harder English receipt layouts.
  3. Tune DocAligner (`lcnet100` vs `fastvit_t8`) heatmap thresholds, Tesseract PSM flags, and English KV line-joining **strictly on existing `tune/`** and commit frozen thresholds before scoring.
  4. Execute **one-shot** offline inside the `U2.1` `--network=none` container + host `veraPDF 1.30.4` flavour 2b check; harness refuses `--sweeps`/`--summary-out`/`--contact-sheet`/`--classes` on `heldout_v3_supp`.
- **Quantitative Promotion Gates:**
  - *DocAligner:* All 6 receipt classes pass (`>=0.92` flat/tall/stamp, `>=0.88` curled/pale/dense), `0` clipped text, `no_doc_negative` `100/100` (`0` silent false-accept), pale abstention `<= 1/50`.
  - *OCRmyPDF + RapidOCR PDF/A-2b:* Host `veraPDF 1.30.4` flavour 2b PASS `>= 0.96`, **`0` false `pass`** where `pikepdf.pdfa` says `pass` and `veraPDF` fails, text extract-back total+date `>= 0.92`/lang, `0` wrong-confident, peak RSS `<= 2.0 GiB`.
  - *Tesseract fallback:* `0` crashes, `0` wrong-confident cross-check overrides, bounded latency.
- **Estimated Cost:** ~1–2 Spark executor turns + 1 Spark review turn; ~2–3 min container runtime (~550–600 fixtures); **0% Gemini weekly burn**.
- **Rejected Alternatives:** (a) Shipping DocAligner/OCRmyPDF default-on unevaluated (violates benchmark-driven defaults and hides U2.1b's `ocrmypdf` Ghostscript-gate issue); (b) blocking `U2.3`/`U2.4` coding on `U2.0c` first (circular: wrappers don't exist yet); (c) dropping DocAligner/Tesseract/OCRmyPDF (leaves pale real receipts and searchable PDF/A-2b broken).

---

### Decision 3 — English Receipt KV Ruling

- **Verdict:** **Lock `en_kv_always_review: true` in `U2.4`**, paired with the `U2.0c` promotion path.
- **Rationale:** `heldout_v2` proved `ocr_en` has `0` wrong-confident and `50/50` exact total+date, but `50/50` review-routed (`items_missing`, `arithmetic_ok` `0/50`, merchant `11/50`). Confident auto-extract is unsupported.
- **Promotion Thresholds (`U2.0c`, `n >= 100` fresh `heldout_v3_supp` English receipts):**
  - `total + date` exact `>= 0.92`,
  - `wrong_confident == 0` (hard zero-tolerance),
  - `arithmetic_ok` `>= 0.85` (review rate reduced from `100%` to `<= 15%`),
  - `merchant` normalized exact `>= 0.85`.
- **Safe Do-Nothing Fallback:** If `U2.0c` misses any English KV gate, `en_kv_always_review: true` stays enabled permanently for v1.0 (zero wrong-confident; English receipts always show review item).
- **Rejected Alternative:** Enabling confident English KV in `U2.4` on tune-only fixes without fresh held-out proof (high risk of silent wrong totals/merchants on real receipts).

---

### Decision 4 — Plan v3 Sequencing & Quota-Aware Agent Assignments

**Quota constraint:** Gemini weekly is **5% remaining** (reset `2026-12-27T03:51:46Z`); agy Claude/GPT is **0%**. Recent units (`U1.1`, `U1.2`, `U2.0a`, `U2.0b`, `U2.1a`, `U2.1b`) landed cleanly via Spark executors + independent Spark reviews. De-escalate by default; reserve the final 5% Gemini weekly strictly for E6 gate sign-off or evidence-based escalation after a 2-round Spark failure:

| Unit | Sequence | Implementer | Reviewer | One-Line Rationale |
|---|---|---|---|---|
| **`U2.2`** (read/inspect/find/search/extract/render/compare) | Parallel now (post-U2.1b) | **Spark** | **Spark** | Bounded read-only library integrations against frozen U0.3 schemas; zero pool burn. |
| **`U2.5`** (`document_transform` + `document_sanitize`) | Parallel now (post-U2.1b) | **Spark** | **Spark** | Deterministic `pikepdf`/`pdfcpu`/`sanitize` ops behind frozen U0.3 grammar. |
| **`U2.3`** (`scan_process` w/ DocAligner `advisory_crosscheck`) | Parallel immediately after `doc-u20b` merge | **Spark** *(escalate Neon High only on 2-round failure / post-reset)* | **Spark** | De-escalated from Neon High (5% Gemini weekly left); builds on proven U0.4/U2.0b classical+EdgeSnap code behind strict DocAligner cross-check guardrails. |
| **`U2.4`** (`document_ocr` + OCRmyPDF internal + Tesseract opt-in + KV) | Parallel immediately after `doc-u20b` merge | **Spark** | **Spark** *(escalate Neon High only if ja-routing/PDF-A/card-masking review stalls)* | Bounded integration over locked RapidOCR-small params and frozen U0.3 schemas; preserves final 5% Gemini quota. |
| **`U2.6`** (core 5 MVP recipes + review-resume) | After `U2.2`–`U2.5` | **Spark** | **Spark** | Static declarative composition over verified U2.2–U2.5 ops; zero pool burn. |
| **`U2.0c`** (supplementary fresh held-out gate) | Parallel with `U2.6` (after `U2.3`/`U2.4`) | **Spark** | **Spark** + **E6** (gate sign-off if promoting) | Mechanical pre-registered container run matching U2.0a/U2.0b; zero pool burn. |
| **`U2.7`** (Part 1 Security/Recreation + Part 2 Live `juju-vm` v1.0 Rollout) | After `U2.6` (+ `U2.0c` for promotions) | **Spark** (harness + live rollout) | Fresh **Spark** adversarial reviewer + **E6 (Neon XHigh post-reset / final 5% reserve)** | Preserves final 5% Gemini strictly for E6 v1.0 release sign-off; agy Claude/GPT at 0% remains off-limits. |

---

### Decision 5 — Conditions on Merging `doc-u20b` (`0a08f7a` + `9490ae2`) to `main`

**Verdict:** **APPROVE MERGE TO `main` WITH 3 CONDITIONS** (zero code blockers on `0a08f7a`/`9490ae2`):
1. **`M-C1`:** Coordinator verifies and commits this turn's three doc edits (`docs/document-processing-e6-default-lock.md`, `docs/document-processing-e6-plan.md` v3, `docs/document-processing-state.md`) onto `doc-u20b`, pushes `doc-u20b`, and merges to `main` preserving `0a08f7a` and `9490ae2` hashes (never rebase scored commits).
2. **`M-C2`:** `heldout_v2` remains untouched and un-rescored; gitignored `benchmarks/out/u20b-report.json` (`b0a4b3be...`) stays retained on `juju-vm` for auditability.
3. **`M-C3` (follow-up, non-blocking for merge):** Reconcile `benchmarks/pyproject.toml` Pillow `12.3.0` → `13.0.0` in `U2.0c` before generating `heldout_v3_supp`; Plan v3 updates report filename references to `docs/u20b-heldout-report.md`.

- **Rejected Alternative:** Blocking `doc-u20b` merge to rewrite U2.0b with DocAligner/Tesseract (invalid — `heldout_v2` is already spent and cannot be rescored).

---

## 3. Verification Ledger & Quota Placeholder

- **Verified by direct reading in `/home/muse/workspace/dev/worktrees/remote-mcp-u20b` (2026-12-25):**
  - `git -C ... status -s` & `log -n 4` → clean tree on `doc-u20b` at `9490ae2`, `0a08f7a` ahead of `origin/main` `73089fe`.
  - Read `docs/u20b-heldout-report.md` (lines 1–377): confirmed 1799/1800 PASS, Wilson95 `[0.9969, 0.9999]`, all 27 classes pass, 9 zero-tolerance classes 100/100, `receipt_pale/023` safe abstention (`IoU 0.9779`, `text_rows=0`), `ocr_en` 50/50 review (`items_missing`, merchant 11/50, 0 wrong-confident), host `veraPDF 1.30.4` 50/50 FAIL agreement, Deviation 1 (DocAligner & Tesseract/OCRmyPDF not exercised), Pillow 13.0 vs 12.3 note, peak RSS 530.6 MiB.
  - Read `docs/document-processing-e6-plan.md` (header, U1.3–U4.1, §9–§14) and `docs/document-processing-state.md` (full file incl. U2.1b & U2.0b checkpoints, noting U2.1b `INCLUDE_GHOSTSCRIPT=0` + `ocrmypdf unavailable warning`).
- **Assumed / Unmeasured (gated on `U2.0c` and post-`U2.7` private validation):**
  - DocAligner `lcnet100`/`fastvit_t8` accuracy and raw-heatmap threshold calibration; OCRmyPDF Ghostscript-free `--pdfa-backend internal` PDF/A-2b `veraPDF` PASS agreement; Tesseract fallback behavior; improved English KV `arithmetic_ok` and merchant accuracy (`U2.0c`).
  - Real-photo receipt accuracy on the 7 private Fukuoka receipts (post-`U2.7` blind validation, G-3).
- **Quota ledger placeholder:** Pre-turn Gemini weekly `5%` remaining (reset `2026-12-27T03:51:46Z`), 5h `23%` (`2026-12-26T00:38:25Z`); agy Claude/GPT weekly `0%`. Coordinator-filled: runtime ~3 min, 10 tool calls; input 538,395, output 28,742, cached read 967,782, thought 6,545, total 1,534,919 tokens. Post-turn Gemini weekly 5% -> 2% remaining, five-hour 23% -> 11% remaining (upper bound for this turn: a concurrent pl7-impl Neon turn was running in the same window); agy Claude/GPT weekly 0% unchanged. Coordinator subsequently committed/pushed `doc-u20b`; not merged, not deployed.
