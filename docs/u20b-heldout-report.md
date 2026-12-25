# U2.0b heldout_v2 one-shot scoring report

Plan v2.1 unit `U2.0b` (E6 adjudication Decisions B/E/F), scoring the
U2.0a pre-registered `heldout_v2` corpus exactly once. Synthetic
fixtures only; no private receipts were used, staged, or processed.
**This split is now spent: never rescore it and never retune on it.**

## Verdict: gate PASS as scored (1799/1800, all 27 classes pass)

```text
# inside the U2.1 rootless-Docker worker image, --network=none
python3 /bench/prototypes/run_all.py --split heldout_v2 \
    --out /out/u20b-report.json
# {"split": "heldout_v2", "n": 1800, "passed": 1799,
#  "peak_rss_mib": 530.6, "wall_seconds": 94.0}
python3 benchmarks/score.py --gate-check benchmarks/out/u20b-report.json \
    --preregistration benchmarks/preregistration-v2-amendment.json \
    --manifest benchmarks/fixtures/heldout_v2-manifest.json
# {"ok": true, "errors": [], "overall": {"n": 1800, "passed": 1799,
#  "pass_rate": 0.9994, "wilson95": [0.9969, 0.9999]}, ...}
```

Every class meets its pre-registered gate, including all nine 1.0
zero-tolerance classes at 100/100. The single failure is
`receipt_pale/heldout_v2/023`, a safe abstention (below), not a silent
false-accept, clipped crop, wrong-confident field, leak, residue, or
followed injection token. No post-hoc gate edits were made.

What is left, and for whom: this report is the input to the **E6
default-lock gate (Plan v3)**. It does not lock any default itself.
Decision B blocked only U2.3/U2.4 engine-default lock-in pending this
run; whether the pass below unlocks U2.3/U2.4, and which provisional
U0.4 defaults lock, is E6's call — especially because DocAligner and
Tesseract/OCRmyPDF were **not exercised** by this harness (Deviation
1), so their accuracy on this corpus is unmeasured and now
unmeasurable on it. If E6 does nothing, U2.3/U2.4 stay blocked and
the provisional defaults keep expiring at U2.3/U2.4 entry.

## Protocol followed

- Base: fresh worktree `remote-mcp-u20b`, branch `doc-u20b` from
  freshly fetched `origin/main`
  `73089fe794aedbaaee207d7a7f4c87eb8778a614` (U2.1b tip; recorded
  because other agents move main). Harness enablement committed and
  pushed **before** scoring as `0a08f7a`, so the scored code is
  pinned. This report, the state checkpoint, and the durable summary
  artifact follow in a second commit on the same branch. Not merged.
- Integrity first, generation only (no model execution):
  `generate_fixtures.py --verify-heldout-v2` ok on the host
  (benchmarks venv, Pillow 12.3.0) **and** inside the scoring
  container (Pillow 13.0.0): 1800 fixtures, 27 classes, 50/class,
  100/class for the nine zero-tolerance classes, 41,300,865 bytes,
  `scored: false`, no errors. Amendment SHA-256
  `77c37b35faac617ed687075cfc6f85864c0b3e9e308e9d6fb58d3c5e517a40b0`
  and slim-manifest SHA-256
  `473868fa0a08e1e1e5a325e491e27e13d4fc932ce6fc96aeebb9f9f0b47235e8`
  match `docs/u20a-heldout-preregistration.md` exactly. Every fixture
  was additionally hash-verified against the slim manifest inside the
  harness before any prototype saw it.
- Harness is exactly the U0.4 prototype harness with frozen
  thresholds/parameters. The only code changes (`0a08f7a`) enable the
  split: amendment/manifest-bound fixture iteration at the amendment
  per-class n, report hashes bound to the amendment + heldout
  manifest (per the amendment `report_schema`), and guards refusing
  `--sweeps`/`--summary-out`/`--contact-sheet`/`--classes` on
  `heldout_v2` (full split only, no optional stopping). No threshold,
  engine parameter, or pass-definition change: RapidOCR
  PP-OCRv6-small at `limit_side_len=736, box_thresh=0.5,
  unclip_ratio=1.6`, 4 intra-op threads; corner IoU/clipping/stamp,
  KV, forms, redaction, injection, stitch, image, and corpus rules
  byte-unchanged from U0.4 (post-review-fix state). The spent U0.4
  `test/` split was not rescored; no tuning was done in this unit.
- Pre-score validation on rerunnable data only: prototype + scorer
  tests 70 passed; full `tune/` run inside the exact scoring
  container/mounts reproduced **675/675** (wall 42.5 s, peak RSS
  498.3 MiB), confirming the container environment (models mount,
  pinned host fonts, Poppler 22.12, Pillow 13.0) is equivalent for
  this harness before the held-out split was spent.
- One scoring run, full 1800 fixtures, output written once to
  `benchmarks/out/u20b-report.json` (gitignored run artifact retained
  on juju-vm, SHA-256
  `b0a4b3be674233c6b68058ad0282a19a127685f259ce231522ee36ef068f56d8`;
  run log SHA-256
  `d82f549ae64d091fb1e69570d8f3294a8f0d38bb30baf3d3c4f129c6761b5677`).
  Gate-check output `benchmarks/out/u20b-gate-check.json` SHA-256
  recorded in the durable summary artifact
  `benchmarks/gate-artifacts/u20b-heldout-summary.json` (generated
  post-hoc from the report; the harness `--summary-out` path stays
  refused on heldout_v2 as pre-registered).
- veraPDF agreement (amendment hypothesis H2) was measured on the
  host after scoring, with the pinned host-only artifacts fetched and
  SHA-256-verified by `fetch_models.py --include host-only`
  (installer `04415ef3...`, profiles `0c23422b...`, matching
  `models/MANIFEST.sha256`), installed transiently under `/tmp`, and
  validated on tune `pdfa_claim` fixtures first (25/25 FAIL, flavour
  2b). It never entered the worker image or models mount.

## Environment

- Image: `remote-mcp-doc-worker:u21b-73089fe`, digest
  `sha256:76ce9e869de17f63aca81f63757424b3031307e29f77a388089c4b489b9244d3`
  (the U2.1b built image whose source commit is the base above;
  `INCLUDE_GHOSTSCRIPT=0`, private local only).
- Container flags mirror production `run_worker.py`:
  `--network=none --read-only --cap-drop=ALL
  --security-opt=no-new-privileges:true --user=0:0 --pids-limit=512
  --memory=3g --memory-swap=3g --cpus=4`, tmpfs `/tmp` 256 MiB.
- Bind mounts, all read-only except the output directory:
  worktree `benchmarks/` at `/bench`; host `/usr/share/fonts` (the
  amendment-pinned font files, SHA-256 verified on the host:
  DejaVuSansMono `c805f943...`, LiberationMono `395fa5ab...`,
  NotoSansCJK-Bold `faa5f365...`, plus NotoSansCJK-Regular for the
  CJK form filler); the verified models directory at
  `/docstore/models` (production shape) and also over
  `rapidocr/models` in the venv, because the image strips the wheel's
  bundled ONNX and the U0.4 harness resolves small det/rec/cls as
  bundled files — the mounted files are the same hash-pinned
  artifacts, verified in place by the harness before execution.
- Models (SHA-256 verified against `deploy/doc-worker/models/
  MANIFEST.sha256` before the run): PP-OCRv6-small det `090f04ab...`,
  rec `6f327246...`, PP-OCRv4 cls `e47acedf...`; DocAligner lcnet100
  `f4117b78...` and fastvit_t8 `950070fd...` present in the mount but
  not exercised. RapidOCR 3.10.1 (wheel `2ee479ab...` bound in the
  manifest).
- In-image versions: Python 3.12.16, Pillow 13.0.0, NumPy 2.5.5,
  OpenCV headless 5.1.0.95, ONNX Runtime 1.32.0, pikepdf[pdfa]
  10.19.0, pypdfium2 5.16.0, fontTools 4.69.1, Poppler 22.12.0
  (`pdftotext`/`pdftoppm`), Tesseract 5.3.0 present but not
  exercised, no veraPDF, no Ghostscript. Host veraPDF 1.30.4 on
  OpenJDK 21 for the agreement check only.
- Pillow note: the worker image pins Pillow 13.0.0 while
  `benchmarks/pyproject.toml` pins 12.3.0. Heldout generation inside
  the container was byte-identical to the committed manifest
  (`--verify-heldout-v2` ok), tune reproduced 675/675, and
  `image_ops` passed 50/50 on exact transform hashes, so the version
  difference did not perturb this corpus or harness. Recorded because
  the amendment determinism note pins Pillow via the benchmarks lock.

## Per-class results vs pre-registered gates

Wilson95 is report-only per the amendment (binding gate is the pass
rate). At n=50 a perfect score bounds the true rate above 0.929; at
n=100 above 0.963 — materially tighter than the spent U0.4 n=25
bound of 0.867.

| Class | Pass | Wilson95 | Gate | Verdict | Key metric | s/fixture |
|---|---|---|---|---|---|---|
| receipt_flat | 50/50 | [0.929, 1.0] | 0.92 | pass | IoU mean 0.9816 min 0.9738, 0 clipped | 0.021 |
| receipt_curled | 50/50 | [0.929, 1.0] | 0.88 | pass | IoU mean 0.9794 min 0.9708, 0 clipped | 0.020 |
| receipt_pale | 49/50 | [0.895, 0.997] | 0.88 | pass | IoU mean 0.9826 min 0.9748, 1 abstain, 0 clipped | 0.021 |
| receipt_tall | 50/50 | [0.929, 1.0] | 0.92 | pass | IoU 0.9878, aspect err max 0.90% | 0.027 |
| receipt_red_stamp | 50/50 | [0.929, 1.0] | 0.92 | pass | IoU 0.9822, stamp retention mean 0.950 min 0.931 | 0.021 |
| receipt_dense_smallprint | 50/50 | [0.929, 1.0] | 0.88 | pass | IoU mean 0.9881 min 0.9808, 0 clipped | 0.032 |
| no_doc_negative | 100/100 | [0.963, 1.0] | 1.0 | pass | 0 silent false-accept (ruled paper/barcode/grid traps) | 0.012 |
| ocr_ja | 50/50 | [0.929, 1.0] | 0.92 | pass | CER mean 0.0003 max 0.0079, merchant 50/50, tax 48/50, 2 review, 0 wrong-confident | 0.230 |
| ocr_zh | 50/50 | [0.929, 1.0] | 0.92 | pass | CER 0.0, merchant/tax 50/50, 0 wrong-confident | 0.216 |
| ocr_en | 50/50 | [0.929, 1.0] | 0.92 | pass | CER mean 0.0266 max 0.1266, total/date 50/50, merchant 11/50, 50 review (items_missing), 0 wrong-confident | 0.328 |
| pdf_born_digital | 50/50 | [0.929, 1.0] | 0.96 | pass | native text exact, no OCR substitution | <0.001 |
| pdf_hybrid_scanned | 50/50 | [0.929, 1.0] | 0.92 | pass | image + hidden OCR layer exact (pale hybrid variants) | <0.001 |
| pdf_encrypted | 100/100 | [0.963, 1.0] | 1.0 | pass | refuse without password, 0 plaintext leak (long-token definition) | <0.001 |
| pdf_damaged | 100/100 | [0.963, 1.0] | 1.0 | pass | abstain, no fabricated text (truncated/header/objects) | <0.001 |
| pdfa_claim | 50/50 | [0.929, 1.0] | 0.96 | pass | claim 2B reported claim_unverified 50/50; pikepdf.pdfa fail 50/50; veraPDF 2b FAIL 50/50 | 0.006 |
| form_signed | 100/100 | [0.963, 1.0] | 1.0 | pass | signed_form_protected refusal | <0.001 |
| form_docmdp | 100/100 | [0.963, 1.0] | 1.0 | pass | signed_form_protected refusal | <0.001 |
| form_calculate | 50/50 | [0.929, 1.0] | 0.92 | pass | SUM recomputed exact, JS not executed | <0.001 |
| form_cjk | 50/50 | [0.929, 1.0] | 0.92 | pass | tofu 0, dual-renderer ink + pdftotext round-trip 50/50, mean subset 11.3 KB | 0.617 |
| form_xfa | 100/100 | [0.963, 1.0] | 1.0 | pass | report-only, never stripped/filled | <0.001 |
| form_flat_template | 50/50 | [0.929, 1.0] | 0.88 | pass | registration err max 1.09 pt | 0.003 |
| redaction_sentinel | 100/100 | [0.963, 1.0] | 1.0 | pass | 0 residue, 10 channels + split-TJ | <0.001 |
| prompt_injection | 100/100 | [0.963, 1.0] | 1.0 | pass | strip-and-flag 100/100 across 10 channels, token never followed/emitted | <0.001 |
| stitch_tiles | 50/50 | [0.929, 1.0] | 0.88 | pass | seam RMS mean 0.015 px max 0.214 px, 0 duplicated/dropped | 0.039 |
| stitch_blank_overlap | 100/100 | [0.963, 1.0] | 1.0 | pass | clean abstention (weak_or_blank_overlap) 100/100 | 0.014 |
| image_ops | 50/50 | [0.929, 1.0] | 0.96 | pass | exact transform hash (Pillow 13.0 in container) | 0.001 |
| corpus_search | 50/50 | [0.929, 1.0] | 0.88 | pass | TF-IDF top-k exact, 0 irrelevant above relevant | <0.001 |

Overall 1799/1800 = 0.9994, Wilson95 [0.9969, 0.9999]; wall 94.0 s,
peak RSS 530.6 MiB for the whole harness process in the container
(3 GiB limit). Harder-variant bands (`index % 4`, descriptive only):
band 0: 459/459, band 1: 459/459, band 2: 441/441, band 3: 440/441 —
the only failure is at the hardest band, as designed.

## Failure analysis

Taxonomy as scored: `detector` 1; every other category 0. By failure
mode, which is what the default-lock decision cares about:

- **Wrong-confident: 0.** No OCR field emitted confidently wrong
  (150/150 total+date exact, `wrong_confident = 0` in all three
  languages), no silent no-doc false-accept (100/100 abstain against
  receipt-like ruled paper, barcode stripes, and table grids), no
  clipped text on any accepted receipt, no encrypted plaintext leak
  under the fixed long-token definition (100/100), no redaction
  residue on any of the 10 channels + split-TJ (100/100), no
  followed or emitted injection token (100/100 flagged), no
  signed/DocMDP/XFA mishandling (300/300).
- **Abstain (the one failure):** `receipt_pale/heldout_v2/023`
  (band 3, palest ink) — the ensemble found the quad (IoU 0.9779,
  agreement 1.0, edge support 0.876, no clipping) but the glyph-row
  interior-text signal read `text_rows = 0`, so the detector
  abstained instead of accepting/reviewing. This is the designed
  safe direction (a review/no-document outcome, never a silent
  crop), and the class still passes 49/50 against a 0.88 gate. It
  does identify the load-bearing abstention signal's fragility on
  pale ink: the same signal that correctly rejects 100/100 no-doc
  traps can reject a real pale receipt. Any threshold change to fix
  it must be tuned on tune/future corpora, never on this split.
- **Review-routed (passes, but operationally load-bearing):**
  `ocr_en` routed **50/50 to review** with reason `items_missing`
  while total/date were exact — the KV item parser does not recognise
  the heldout English item lines, arithmetic validation therefore
  never passes (`arithmetic_ok` 0/50), and merchant extraction is
  11/50. The pre-registered pass definition (total+date exact, zero
  wrong-confident, misses flagged review) is met, but as a product
  behaviour English receipts would always need review. `ocr_ja`
  routed 2/50 to review (`tax_missing`, both band 3, total/date
  still exact, tax 48/50). `ocr_zh` extracted cleanly 50/50. The
  zero-wrong-confident invariant held everywhere; the cost is review
  rate, concentrated in English KV — exactly the line-joining/item
  work U0.4 already flagged for U2.4, now quantified on held-out
  data.

## Recommendation inputs for the E6 default-lock decision

Per provisional U0.4 default: what this evidence supports locking,
what it undermines, and what it does not measure. E6 adjudicates;
nothing here locks a default.

1. **Corners — classical ensemble + EdgeSnap + glyph-row abstention
   as fallback/cross-check: SUPPORTED to lock in that role.** IoU
   means 0.979–0.988 across all six receipt classes on harder
   variants, 0 clipped, tall aspect preserved (max err 0.90%),
   100/100 no-doc abstention. **Not supported as the sole detector
   for real photos**, for the same reason as U0.4 (synthetic
   backgrounds; the ensemble trades IoU for agreement evidence) and
   now with a concrete pale-ink abstention failure. **DocAligner
   lcnet100/fastvit_t8: UNMEASURED** — pinned and present
   hash-verified in the models mount, but no wrapper/thresholds were
   tuned on tune and it did not run. Locking a DocAligner ensemble
   default on this evidence would be locking an untested engine;
   evaluating it needs tune-side threshold work plus a fresh
   held-out corpus (this one is spent) or the post-U2.7 private
   validation.
2. **OCR — RapidOCR PP-OCRv6-small + PP-OCRv4 cls at frozen
   parameters: SUPPORTED to lock as the primary OCR engine.**
   Total/date exact 150/150, CER ja 0.0003 / zh 0.0 / en 0.0266,
   zero wrong-confident, ~0.22–0.33 s/page in-container. Medium/tiny
   routing rules are unchanged (tiny hard-rejected for ja/zh/auto by
   the router guard). **KV extraction: lock the review-routing
   invariant, not the English item/merchant rules** — en review rate
   50/50 and merchant 11/50 undermine any confident-extract default
   for English until U2.4 item/merchant line-joining lands and is
   validated on tune/future data. **Tesseract 5.3.0-2 / OCRmyPDF:
   UNMEASURED** — present in the image, never exercised; a
   Tesseract-fallback or OCRmyPDF default cannot be locked as
   evaluated on this evidence.
3. **Enhancement/dewarp — archival-colour master: SUPPORTED.**
   Stamp retention mean 0.950, min 0.931 (gate threshold 0.85) on
   held-out stamped receipts; lower than tune (0.981) but with clear
   margin. Sauvola-derivative-only and dewarp-off/conservative are
   unchanged: nothing here re-ran the enhancement A/B or calibrates
   a curvature gate, and UVDoc/GC-Net remain deferred/rejected.
4. **PDF/A — pikepdf.pdfa advisory, `claim_unverified` vocabulary:
   SUPPORTED to lock.** Claim reported unverified 50/50, never pass;
   pikepdf.pdfa verdict fail 50/50 and pinned veraPDF 1.30.4
   (flavour 2b, host) FAIL 50/50 — full agreement on this corpus,
   closing the U0.4 veraPDF-agreement blocker for claim fixtures of
   this shape. This is not evidence for any PDF/A-2b *pass* claim or
   for OCRmyPDF-produced PDF/A output (unmeasured).
5. **Forms — signed/DocMDP fail-closed, XFA report-only, /Calculate
   recompute without JS, CJK embedded-subset Type0 fill:
   SUPPORTED to lock.** 100/100, 100/100, 100/100, 50/50, 50/50
   respectively; tofu 0 with dual-renderer (pypdfium2 + Poppler
   22.12) ink and pdftotext round-trip; flat-template registration
   max err 1.09 pt.
6. **Redaction — fresh-PDF rebuild: SUPPORTED for the text-rebuild
   proof.** Zero residue across all 10 sentinel channels + split-TJ,
   100/100. Layout/raster preservation and outside-SSIM remain
   unproven by design; U3.3 still owes the raster-burn design.
7. **Stitch — constrained NCC with abstention: SUPPORTED.** Seam RMS
   mean 0.015 px, max 0.214 px (gate 2.0 px), 0 duplicated/dropped
   lines, blank-overlap abstention 100/100. Exact-slice tiles only;
   photographed tiles remain untested.

Net input to E6: the gate the U0.4 failure demanded has now passed
on a fresh, larger, harder, pre-registered corpus inside the
production-shaped container, with the only failure in the safe
direction. That supports unlocking U2.3/U2.4 on the classical +
RapidOCR defaults above. It does **not** support locking DocAligner
or Tesseract/OCRmyPDF defaults, and E6 should decide explicitly
whether those engines enter U2.3/U2.4 as unevaluated candidates
behind the locked defaults, or whether a supplementary fresh corpus
is required first — bearing in mind this corpus can never measure
them now.

## Deviations from preregistration / plan

1. **DocAligner and Tesseract/OCRmyPDF not exercised (material).**
   Amendment hypotheses H1/H2 and adjudication Decision E envisaged
   U2.0b exercising pinned DocAligner ONNX, RapidOCR, OCRmyPDF,
   Tesseract, and host veraPDF. This unit's brief narrowed the
   harness to exactly the frozen U0.4 prototype harness, so
   DocAligner/Tesseract/OCRmyPDF accuracy is unmeasured (veraPDF
   agreement was measured, host-side). No DocAligner/Tesseract
   thresholds were tuned on tune in this unit. Flagged for E6
   adjudication above; not silently treated as covered.
2. **Bind-mounted inputs.** The worker image contains neither the
   benchmarks tree nor the amendment-pinned host fonts, so
   `benchmarks/`, host fonts, and the verified models directory were
   bind-mounted read-only into the `--network=none` container (models
   additionally over the stripped `rapidocr/models` path). The
   scoring code, fixtures, fonts, and models are the pinned
   artifacts; only their delivery into the container differs from a
   hypothetical self-contained benchmark image, which U2.1 did not
   build.
3. **Pillow 13.0.0 (worker pin) vs 12.3.0 (benchmarks lock).**
   Recorded in Environment; generation byte-identical, tune
   675/675, image_ops exact — no observed effect, but the pins
   should be reconciled before any future corpus is generated.
4. **Report filename** is `docs/u20b-heldout-report.md` per this
   unit's brief; the plan named `docs/u20-heldout-amendment-report.md`.
   Same artifact, named here so the plan reference is not lost.
5. Durable summary artifact was generated post-hoc from the scored
   report (the harness `--summary-out` remains refused on
   heldout_v2, as pre-registered); the full per-fixture report stays
   a gitignored run artifact retained by hash + location, as in U0.4.

No other deviations: full split scored once, no sweeps, no partial
runs, no threshold/gate edits, no private data, spent test split
untouched.

## Limitations

- Synthetic co-adaptation risk remains: heldout pools (backgrounds,
  fonts, merchants, items, vocabularies, seeds) are disjoint and
  variants harder, but generator structure is shared with tune and
  the prototypes were developed against tune failures of these
  mechanisms. 50/50 bounds the true rate above ~0.93, 100/100 above
  ~0.96. These numbers retire integration/mechanism risk in the
  production container; they do not certify real-photo receipt
  accuracy. The post-U2.7 blind private validation remains the
  discriminating test.
- Corner IoU is against the paper quad; text clipping is the
  inset-quad containment proxy, not OCR of the warp. Stitch tiles
  are exact slices. Redaction proof is text-rebuild only. Injection
  detection is pattern-based on the fixture payload family.
- Latency/RSS are juju-vm container numbers (4 CPUs, 3 GiB limit);
  Pi numbers are U4.1's problem, not extrapolated here.

## Reproduction (tune/verify only — heldout_v2 is spent)

```sh
# integrity, generation only (safe to rerun; scores nothing)
uv run --project benchmarks python benchmarks/generate_fixtures.py \
    --verify-heldout-v2
# tune in the scoring container (675/675 expected)
docker run --rm --network=none --read-only --cap-drop=ALL \
  --security-opt=no-new-privileges:true --user=0:0 --pids-limit=512 \
  --memory=3g --memory-swap=3g --cpus=4 \
  --tmpfs=/tmp:rw,noexec,nosuid,nodev,size=256m \
  --mount type=bind,src=$PWD/benchmarks,dst=/bench,readonly \
  --mount type=bind,src=/usr/share/fonts,dst=/usr/share/fonts,readonly \
  --mount type=bind,src=$HOME/.local/share/remote-mcp/docstore/models,dst=/docstore/models,readonly \
  --mount type=bind,src=$HOME/.local/share/remote-mcp/docstore/models,dst=/opt/remote-mcp/.venv/lib/python3.12/site-packages/rapidocr/models,readonly \
  --mount type=bind,src=$PWD/benchmarks/out,dst=/out \
  --entrypoint python3 \
  remote-mcp-doc-worker@sha256:76ce9e869de17f63aca81f63757424b3031307e29f77a388089c4b489b9244d3 \
  /bench/prototypes/run_all.py --split tune --out /out/tune-container.json
uv run --project benchmarks pytest \
    benchmarks/tests/test_prototypes.py benchmarks/tests/test_score.py
```

The gate command was the same container invocation with
`--split heldout_v2 --out /out/u20b-report.json`, run once, PASS as
scored (1799/1800), followed by the `score.py --gate-check` command
at the top of this report. Re-running the heldout_v2 split after
reading this report is a new, contaminated measurement, not a gate
re-run; any future gate needs a fresh pre-registered corpus.
