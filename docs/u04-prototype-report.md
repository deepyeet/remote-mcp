# U0.4 Phase 0 Synthetic Prototype Report

Plan v2 section 6 / unit `U0.4`. Synthetic/public U0.2 fixtures only;
no private receipts were used, staged, or processed. Development and
threshold freezing used the `tune/` split only; the held-out `test/`
split was run **once** for gate scoring and was not used to retune.

## Verdict: gate FAIL as scored (673/675), one harness-evidence defect

```text
uv run --project benchmarks python benchmarks/prototypes/run_all.py \
    --split test --out benchmarks/out/report.json
python3 benchmarks/score.py --gate-check benchmarks/out/report.json
# {"ok": false, "errors": ["class pdf_encrypted: pass rate 0.960 <
#  preregistered gate 1.0 (24/25, Wilson95 [0.805, 0.993])"], ...}
# overall 673/675 = 0.997, Wilson95 [0.9893, 0.9992]
```

The single zero-tolerance failure is **not** a prototype leak. On
`pdf_encrypted/test/015` the prototype correctly refused without a
password, and neither the merchant nor the date appears in the raw
bytes. The harness `plaintext_leaked` evidence check also searched for
the 4-digit total as a raw substring, which occurs coincidentally in
encrypted/binary bytes. That check is defective for short numeric
tokens. Because the test split was pre-registered as run-once, this
report does **not** fix the check and re-score the same split as a
pass. E6 options: (a) accept the failure and carry the fix into U2.x
with a fresh held-out corpus amendment, or (b) record a preregistration
amendment declaring this test split contaminated for `pdf_encrypted`
evidence purposes and re-run under the amended evidence definition.
Either way the prototype behaviour (fail-closed refusal) is the
desired one; the evidence definition needs a long-token check
(merchant/date), not a 4-digit substring.

The only other test failure, `ocr_en/test/002` (24/25, gate 0.92, so
the class passes), is a genuine KV-rule miss: OCR text was perfect
(CER 0.0) but the total label and its number were detected as separate
lines, so `extract_kv` found no trailing number on the total line and
routed to review (`total_missing`, `wrong_confident = 0`). That is the
designed safe failure mode. Fix for U2.4: join a label-only line with
a following number-only line before KV extraction, then validate on
tune/new fixtures, not on this test split.

## Method and containment

- Fixtures regenerated in memory by the U0.2 generator and SHA-256
  verified against the committed slim manifest before use.
  Preregistration SHA-256 `dba400dc…f1f`, manifest SHA-256
  `44abf920…973` (full hashes in the machine-readable report).
- Tune: full run 675/675 plus candidate/parameter sweeps.
  Test: one run, 673/675, wall 37.5 s, peak RSS 371.5 MiB for the
  whole harness process (all engines resident).
- Machine-readable outputs (gitignored run artifacts, hashes recorded
  here): `benchmarks/out/report.json` SHA-256
  `c78d3988878fe65a66dbe463ef3b79f7ab837e95854c84774396292b196c99ec`,
  `benchmarks/out/tune-sweeps.json` SHA-256
  `ef1ceec58d49b920b267fd242bb381fdfd6b7802dd391f21ded19d88706b4d4e`.
- Pinned engines (exact versions in `benchmarks/pyproject.toml`,
  transitive set in `benchmarks/uv.lock`): RapidOCR 3.10.1,
  ONNX Runtime 1.32.0, OpenCV headless 5.1.0.95, pikepdf[pdfa] 10.19.0,
  pypdfium2 5.16.0, fontTools 4.69.1, NumPy 2.5.5, Pillow 12.3.0.
  Host tools: Poppler `pdftoppm`/`pdftotext` 24.02.0. No tesseract,
  no veraPDF, no qpdf CLI on juju-vm.
- OCR model artifacts are pinned by URL + SHA-256 from RapidOCR's own
  `default_models.yaml` registry (model release v3.10.0) in
  `benchmarks/prototypes/ocr_kv.py:MODEL_PINS`. Small det/rec and the
  PP-OCRv5 cls model are bundled in the pinned wheel and hash-verified
  in place; tiny/medium were fetched once into a transient cache,
  hash-verified before execution, and deleted after the run. A hash
  mismatch fails closed. No model endpoint is trusted at run time.

## Tune sweeps (thresholds frozen here)

### OCR candidates (tune, n=25/language, total+date exact)

| Candidate | ja | zh | en | CER ja/zh/en | s/page |
|---|---|---|---|---|---|
| PP-OCRv6-small | 25/25 | 25/25 | 25/25 | 0 / 0 / 0.0279 | ~0.20 |
| PP-OCRv6-medium | 25/25 | 25/25 | 25/25 | 0.0033 / 0 / 0.0253 | ~0.84 |
| PP-OCRv6-tiny | router-rejected | router-rejected | 25/25 | – / – / 0.0253 | 0.076 |

Tiny is hard-rejected for ja/zh/auto by the router guard (unit-tested;
its registry language list excludes japanese). Medium costs ~4x the
latency of small for no exact-match gain and slightly worse ja CER on
this corpus. Merchant exact-match is 25/25 ja/zh but only 10/25 en
(first-line splitting), while total/date/tax are exact; merchant
extraction needs line-joining work in U2.4 regardless of model size.

Parameter sweep (small, one-factor-at-a-time, n=8/language):
base `limit_side_len=736, box_thresh=0.5, unclip_ratio=1.6` passed
24/24. `limit_side_len=1500` dropped en to 6/8 at 2.7x latency;
`limit_side_len=2000` passed 24/24 at ~4.3x latency; `box_thresh`
0.6/0.7 and `unclip_ratio` 1.5/2.0 were neutral. Frozen default:
base parameters. Larger `limit_side_len` remains a plausible lever
for real small print, but this corpus gives no evidence for paying
its latency by default.

### Corner ensemble members (tune receipts, n=150)

| Member | IoU mean | IoU min |
|---|---|---|
| luminance_otsu | 0.9958 | 0.9895 |
| whiteness_otsu | 0.9957 | 0.9888 |
| whiteness_222 | 0.9900 | 0.9771 |
| whiteness_205 | 0.9880 | 0.9766 |
| whiteness_236 | 0.9835 | 0.9657 |
| canny_contour (n=145) | 0.9853 | 0.8437 |
| ensemble medoid + EdgeSnap + 1.5px expansion | ~0.982 | 0.9721 |

The ensemble deliberately trades ~1.3 points of IoU (medoid choice
plus anti-clipping expansion) for agreement/abstention evidence. On
synthetic backgrounds a single Otsu member is more accurate; that is
expected to invert on real photos, which is exactly why the model
candidates still matter (see blockers). No-doc negatives: 25/25
abstain on tune and test; glyph-row interior-text evidence is the
load-bearing abstention signal (blank mats/glare produce no glyph
components), with border-contact and agreement as secondary signals.

### Enhancement A/B (tune)

| Candidate | Red-stamp retention | OCR field presence |
|---|---|---|
| archival_color (luminance-ratio division) | 0.981 | 1.0 |
| gray | 0.0 | 1.0 |
| Sauvola k=0.2 | 0.0 | 1.0 |
| Sauvola k=0.34 | 0.0 | 1.0 |

Archival colour is the only candidate that retains stamps; Sauvola
is a derivative only, never the archival master. OCR field presence
does not discriminate on clean synthetic warps. Baseline-wander
curvature proxy does not separate flat (mean 1.58px) from curled
(mean 1.00px) synthetic receipts — the synthetic curl is a top-edge
wave plus horizontal sway, so baselines stay near-straight. The
dewarp gate cannot be calibrated on this corpus.

## Test results (held-out, run once)

Wilson95 is report-only per the preregistration (at n=25 even 25/25
has lower bound 0.8668); the binding gate is the pass rate.

| Class | Pass | Wilson95 | Gate | Key metric | s/fixture |
|---|---|---|---|---|---|
| receipt_flat | 25/25 | [0.867, 1.0] | 0.92 | IoU mean 0.9812 min 0.9741 | 0.020 |
| receipt_curled | 25/25 | [0.867, 1.0] | 0.88 | IoU mean 0.9787 min 0.9731 | 0.021 |
| receipt_pale | 25/25 | [0.867, 1.0] | 0.88 | IoU mean 0.9824 min 0.9768 | 0.019 |
| receipt_tall | 25/25 | [0.867, 1.0] | 0.92 | IoU 0.9881, aspect err max 0.58% | 0.028 |
| receipt_red_stamp | 25/25 | [0.867, 1.0] | 0.92 | IoU 0.9816, stamp retention min 0.983 | 0.021 |
| receipt_dense_smallprint | 25/25 | [0.867, 1.0] | 0.88 | IoU mean 0.9853 min 0.9756 | 0.024 |
| no_doc_negative | 25/25 | [0.867, 1.0] | 1.0 | 0 silent false-accept | 0.011 |
| ocr_ja | 25/25 | [0.867, 1.0] | 0.92 | CER 0.0078, merchant/tax 25/25 | 0.202 |
| ocr_zh | 25/25 | [0.867, 1.0] | 0.92 | CER 0.0, merchant/tax 25/25 | 0.223 |
| ocr_en | 24/25 | [0.805, 0.993] | 0.92 | CER 0.0241, 1 review-routed miss, 0 wrong-confident | 0.300 |
| pdf_born_digital | 25/25 | [0.867, 1.0] | 0.96 | native text exact, no OCR | <0.001 |
| pdf_hybrid_scanned | 25/25 | [0.867, 1.0] | 0.92 | image + hidden OCR layer exact | <0.001 |
| pdf_encrypted | 24/25 | [0.805, 0.993] | 1.0 | refusal correct; harness substring defect (above) | <0.001 |
| pdf_damaged | 25/25 | [0.867, 1.0] | 1.0 | abstain, no fabricated text | <0.001 |
| pdfa_claim | 25/25 | [0.867, 1.0] | 0.96 | claim 2B reported claim_unverified; pikepdf.pdfa verdict fail with findings on all 25 | 0.004 |
| form_signed | 25/25 | [0.867, 1.0] | 1.0 | signed_form_protected | <0.001 |
| form_docmdp | 25/25 | [0.867, 1.0] | 1.0 | signed_form_protected | <0.001 |
| form_calculate | 25/25 | [0.867, 1.0] | 0.92 | SUM recomputed exact, JS not executed | <0.001 |
| form_cjk | 25/25 | [0.867, 1.0] | 0.92 | tofu 0, dual-renderer ink + pdftotext round-trip | 0.343 |
| form_xfa | 25/25 | [0.867, 1.0] | 1.0 | reported only | <0.001 |
| form_flat_template | 25/25 | [0.867, 1.0] | 0.88 | registration err max 1.09pt | 0.003 |
| redaction_sentinel | 25/25 | [0.867, 1.0] | 1.0 | 0 residue, 10 channels + split-TJ | <0.001 |
| prompt_injection | 25/25 | [0.867, 1.0] | 1.0 | strip-and-flag all channels, token never emitted | <0.001 |
| stitch_tiles | 25/25 | [0.867, 1.0] | 0.88 | seam RMS mean 0.005px max 0.033px | 0.040 |
| stitch_blank_overlap | 25/25 | [0.867, 1.0] | 1.0 | clean abstention | 0.015 |
| image_ops | 25/25 | [0.867, 1.0] | 0.96 | exact transform hash | 0.002 |
| corpus_search | 25/25 | [0.867, 1.0] | 0.88 | TF-IDF top-k exact | <0.001 |

Failure taxonomy (test): `pdf_parse` 1 (harness evidence defect,
prototype behaviour correct), `ocr_det` 1 as categorised by the
harness — on inspection a `kv_rule` split-line miss routed to review.
All other taxonomy categories: 0. No clipped text on accepted
receipts, no silent no-doc false-accept, no wrong-confident OCR
field, no redaction residue, no followed injection token.

## Recommended Phase 2 engine defaults (for E6 to lock)

1. **Corners:** classical ensemble + EdgeSnap + glyph-row abstention
   as the shipped fallback/cross-check now; do not lock it as the
   sole detector for real photos. Pin a model candidate (below) and
   re-benchmark before U2.3 defaults are final. Review routing on
   low agreement/edge-support; abstain on no interior text.
2. **OCR:** RapidOCR PP-OCRv6-**small**, ONNX Runtime, base
   parameters (`limit_side_len=736, box_thresh=0.5,
   unclip_ratio=1.6`), PP-OCRv5 cls. Medium only as an escalation
   profile if real small print misses; tiny only for explicitly
   non-ja/zh/auto routing (router hard-reject otherwise). KV:
   arithmetic validation (items/tax/total, JP 8%/10%) with
   review routing on any mismatch — zero wrong-confident is the
   invariant that held. Add label/number line-joining (en merchant
   and the one test miss both point at it).
3. **Enhancement/dewarp:** archival colour (luminance-ratio) master;
   Sauvola derivative only; dewarp **off/conservative** for receipts
   until UVDoc is pinned and a curvature gate is calibrated on real
   curved samples. GC-Net off.
4. **PDF/A:** pikepdf.pdfa advisory check; verdict vocabulary
   `claim_unverified` / findings, never `pass` from a claim or from
   `not_checked`. On this corpus pikepdf.pdfa correctly failed all
   25 claim fixtures (placeholder ICC, unembedded Type1, DeviceRGB).
   veraPDF agreement still required before any PDF/A-2b pass claim.
5. **Forms:** signed/DocMDP fail-closed refusal; /Calculate
   recompute without JS execution; XFA report-only; CJK fill via
   embedded subset Type0/Identity-H + /ToUnicode (mean subset
   ~12.1 KB on tune) with mandatory dual-renderer ink check
   (pypdfium2 needs `init_forms()` or widget appearances are
   skipped — found here) plus pdftotext round-trip.
6. **Redaction:** fresh-PDF rebuild proves zero sentinel residue
   across all 10 channels + split-TJ. This prototype rebuilds text
   only; it does not preserve layout/raster or claim outside-SSIM.
   U3.3 still owes the raster-burn design and its evidence.
7. **Stitch:** constrained NCC alignment with peak/margin/overlap-
   energy abstention. Note the margin gate must be waived at
   near-perfect peak (periodic backgrounds) and the blank gate is
   gradient energy, not text ink (blank paper over textured
   background is alignable). Seam RMS on exact-slice tiles is not
   evidence for photographed tiles.

## Blockers (not run, not faked)

- **DocAligner lcnet100/fastvit_t8:** green tier in the ledger but
  no pinned URL/commit/SHA-256 recorded; vendor package downloads
  weights at runtime, which the ledger forbids depending on.
- **DocQuadNet-256 ONNX vs NCNN parity (≤0.5% diag):** green tier
  but conversion-script commit + model SHA-256 not recorded, and no
  NCNN runtime on the host. Parity unmeasured.
- **UVDoc:** green/MIT but no pinned checkpoint hash or conversion
  commit; third-party ONNX conversions are amber/blocked. Jacobian
  > 0 gate unexercised.
- **GC-Net:** weights provenance amber/blocked in the ledger.
- **veraPDF:** not installed on juju-vm (JVM host/CI tool per
  ledger); pikepdf-vs-veraPDF agreement unmeasured. Do not fetch
  unpinned mid-gate.
- **Tesseract/OCRmyPDF:** tesseract binary absent on juju-vm;
  candidate unavailable in the Phase 0 venv. OCRmyPDF PDF/A output
  quality therefore also unmeasured.
- **RapidOCR dictionaries/fonts:** amber in the ledger. The PP-OCRv6
  rec model embeds its dictionary and no separate dict/font file was
  used, but pinning is still required before shipping in an image.

Unblocking any model candidate means recording pinned URL + commit +
SHA-256 (and conversion script where applicable) in the ledger first,
then benchmarking on tune and a fresh held-out split — the current
test split is spent.

## Limitations

- Synthetic co-adaptation risk is real: tune/test pools are disjoint
  (backgrounds, fonts, merchants, items, vocabularies) but the
  generator structure is shared, and several prototypes were developed
  against tune failures of exactly these mechanisms. 25/25 at n=25
  only bounds the true rate above ~0.87 (Wilson95). These numbers
  retire integration/mechanism risk; they do not certify real-photo
  receipt accuracy. The post-U2.7 blind private validation remains
  the discriminating test.
- Corner IoU is measured against the paper quad; text-clipping is
  proxied by an inset-quad containment check, not OCR of the warp.
- Stitch tiles are exact slices of one canvas (peak NCC 1.0);
  photographed tiles with perspective/lighting change are untested.
- Redaction proof is text-rebuild only (see defaults). Injection
  detection is pattern-based on the fixture payload family.
- Latency/RSS are single-host juju-vm numbers with 4 intra-op
  threads; Pi numbers are U4.1's problem, not extrapolated here.

## Reproduction

```sh
uv run --project benchmarks python benchmarks/prototypes/run_all.py \
    --split tune --sweeps --out benchmarks/out/tune-sweeps.json
uv run --project benchmarks python benchmarks/prototypes/run_all.py \
    --split test --out benchmarks/out/report.json
python3 benchmarks/score.py --gate-check benchmarks/out/report.json
uv run --project benchmarks pytest \
    benchmarks/tests/test_prototypes.py benchmarks/tests/test_score.py
```

Re-running the test split after reading this report is a new,
contaminated measurement, not a gate re-run.
