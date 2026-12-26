# U2.0c supplementary held-out gate report (heldout_v3_supp)

Date: 2026-12-26 HKT. Branch `doc-u20c` from `origin/main` `8a1912b`.
Synthetic fixtures only; no private data. `heldout_v2` and the U0.4
`test` split were not rescored. `heldout_v3_supp` is now spent and
must never be rescored. No default was promoted by this unit; every
promotion decision below is for E6 adjudication.

## Verdict per gate

| Gate | Verdict | Headline numbers |
|---|---|---|
| DocAligner promotion (lcnet100, advisory_crosscheck) | **PASS** | flat/curled/pale/stamp/dense 50/50 each, tall 46/50 = 0.92 (gate 0.92), no_doc 100/100 with 0 silent false-accepts, 0 clipped, pale abstention 0/50 |
| OCRmyPDF PDF/A-2b | **FAIL** | veraPDF 1.30.4 flavour 2b: 0/150 pass (gate >= 0.96); extract-back total+date 0/50 per language; 0 false pikepdf `pass`; wrong_confident 0; peak RSS 451 MiB |
| Tesseract fallback (PSM 6) | **PASS** | 0 crashes / 150, 0 wrong-confident overrides, mean latency 0.151 s, max 0.208 s |
| EN receipt KV (n=100, promoted simulation) | **FAIL / invalid merchant subcheck** | total+date 100/100, wrong_confident 0, arithmetic_ok 85/100 = 0.85 (gate 0.85), merchant as scored 90/100 but corrected 66/100 (see below) |

The harness-computed gate summary (`benchmarks/out/u20c-gate-summary.json`,
SHA-256 `440926e8b183d5f46845c99938f30350f1865c7dc221d48d08a59ed5bfe23eb2`)
records EN KV as pass; that merchant number is wrong for the reason
documented under EN KV, so this report does not claim the EN gate.
The durable summary (`benchmarks/gate-artifacts/u20c-heldout-summary.json`)
now records the corrected verdict of record -- en_kv **fail / invalid
merchant subcheck**, merchant 66/100 -- with the as-scored verdict,
checks and merchant 90/100 preserved alongside labeled `as_scored`
for provenance. No split was rescored to make that correction.

## Protocol followed

1. Pillow reconciliation first: `benchmarks/pyproject.toml` Pillow
   12.3.0 -> 13.0.0 (worker pin), lockfile regenerated, commit
   `c1da874`, pushed before any calibration or scoring.
2. Tune-only calibration (`benchmarks/u20c_gate.py --split tune
   --calibrate`, calibration JSON SHA-256
   `84a0f77e709e769ac84a1961744dbef213ce56230e40b21cce9b0abb0f03ba20`).
   This found that the shipped DocAligner preprocessing (squash-resize
   to 256x256 + ImageNet normalization) was wrong: lcnet100 flat
   accepted 8/25 on tune, failures concentrated on light backgrounds.
   A tune-only probe over squash/letterbox x RGB/BGR x
   imagenet/half/zero1 normalization showed letterbox + 0.5/0.5 RGB
   gives 149/150 receipt quads at IoU >= 0.92 (mean IoU 0.9841) for
   lcnet100 and 130/150 for fastvit_t8. `worker/ops/scan.py` now
   letterboxes aspect-preservingly, pads with the normalization mean,
   unmaps the quad to full resolution, and uses mean/std 0.5 for both
   models. After the fix, tune lcnet100: flat/curled/pale/stamp/dense
   25/25, tall 24/25, no_doc 25/25 with 0 silent false-accepts.
   fastvit_t8 flat was 17/25, so lcnet100 was frozen. Peak thresholds
   0.35/0.50 and agreement IoU 0.92 were kept unchanged (they sit in
   the tune separation gap). Tesseract PSM 4 and 6 both scored 75/75
   total+date on tune with 0 wrong-confident; PSM 6 frozen (now a
   named constant in `worker/engines/ocr_tesseract.py`). EN KV on tune
   ocr_en: total+date 25/25, merchant 24/25, arithmetic 23/25,
   wrong_confident 0; no line-joining change was made.
3. Preregistration committed and pushed **before** scoring: commit
   `9b84fcb` (generator support, gate harness + tests,
   `benchmarks/preregistration-v3-supp.json` SHA-256
   `d8f63c88ea324dd40d0e7260e5f5bf38959bd25c1c48463965e9b39d2c1ee9d4`,
   `benchmarks/fixtures/heldout_v3_supp-manifest.json` SHA-256
   `79be6400e99edf041ca7df316037bdc536cd3645cce23f5143012f6d1bf8198e`,
   scan letterbox fix, Tesseract PSM constant). Fresh split
   `heldout_v3_supp`: 600 unique fixtures (6 receipt classes x 50,
   no_doc x 100, ocr_ja/zh/en x 50, ocr_en_hard x 50), seeds
   4,000,000-4,999,999, disjoint font/merchant/vocabulary/background
   pools, harder-variant bands like heldout_v2. Manifest verification
   passed on host and inside the container (byte-identical generation
   under Pillow 13.0.0), hash-disjoint from the committed tune/test
   and heldout_v2 slim manifests.
4. One-shot scoring in the offline U2.1 container
   (`remote-mcp-doc-worker:u21b-73089fe`, digest
   `sha256:76ce9e869de17f63aca81f63757424b3031307e29f77a388089c4b489b9244d3`,
   `--network=none --read-only --cap-drop=ALL
   --security-opt=no-new-privileges:true`, updated `worker/` and
   `benchmarks/` bind-mounted read-only, models read-only). The
   harness refuses calibration/sweep/class-subset flags, an existing
   report, or a non-empty PDF output directory on the held-out split,
   hash-verifies every fixture against the slim manifest, binds the
   preregistration hash, and fails closed if frozen thresholds drift
   from worker constants. Wall 669.6 s, peak RSS 451.0 MiB. Report
   `benchmarks/out/u20c-report.json` SHA-256
   `006079cb241d6e74f159f234cf8c681d86ba93f2e92f0be27a7f343f08b18b8e`;
   run log SHA-256
   `6215f5808e2849d6a37983aabf5a4202e9c42035c88bd4d06b36465c27d73927`.
   Run artifacts are gitignored and retained by hash, mirroring U2.0b;
   the durable summary is
   `benchmarks/gate-artifacts/u20c-heldout-summary.json`.
5. Host veraPDF 1.30.4 (pinned host-only artifacts, hashes verified
   against `MANIFEST.sha256`, installed transiently under `/tmp`,
   never copied into the worker image or models mount) flavour 2b on
   all 200 produced PDFs; gate denominator is the 150 ocr_ja/zh/en
   PDFs, ocr_en_hard reported separately (also 0/50). Verdict file
   SHA-256 `7c981e790e6803c10b24a472843d99e00a22c77b834bafc83d6983e20f1dcecd`,
   merged with `--merge-verapdf` (no rescoring).

Tests before scoring: benchmarks gate/prototype/score suites 76
passed; worker `test_scan.py` + `test_ocr.py` 386 passed, 2 skipped
(host, tesseract absent).

## DocAligner promotion gate: PASS

Per class (n=50, no_doc n=100), lcnet100 advisory_crosscheck:

| Class | Passed | Decisions | Clipped | DocAligner valid | Final quad IoU mean | DocAligner IoU mean |
|---|---|---|---|---|---|---|
| receipt_flat | 50/50 | 50 accepted | 0 | 50 | 0.9826 | 0.9884 |
| receipt_curled | 50/50 | 50 accepted | 0 | 50 | 0.9801 | 0.9870 |
| receipt_pale | 50/50 | 48 accepted, 2 review | 0 | 50 | 0.9828 | 0.9882 |
| receipt_tall | 46/50 (0.92) | 46 accepted, 4 review | 0 | 50 | 0.9877 | 0.9637 |
| receipt_red_stamp | 50/50 | 50 accepted | 0 | 50 | 0.9829 | 0.9868 |
| receipt_dense_smallprint | 50/50 | 50 accepted | 0 | 50 | 0.9885 | 0.9848 |
| no_doc_negative | 100/100 | 56 no_document, 44 review, 0 accepted | 0 | 44 | - | - |

All six receipt classes meet their gates (>= 0.92 flat/tall/stamp,
>= 0.88 curled/pale/dense); tall passes exactly at 0.92 (Wilson 95%
0.8116-0.9685). The 4 tall failures are corner-disagreement reviews,
not silent errors: DocAligner quad IoU 0.71-0.85 on those fixtures
while the classical quad IoU was 0.987-0.998, so the cross-check
correctly refused to accept. Pale abstention 0/50 (gate <= 1/50); the
2 pale reviews carried a correct candidate quad. No-doc: 0 silent
false-accepts, but 44/100 produced a review candidate (DocAligner
valid with strong peaks on document-like negatives) - safe by the
preregistered definition, but a real review-load cost E6 should
weigh. This gate supports promoting DocAligner lcnet100
advisory_crosscheck with letterbox preprocessing; the letterbox fix
in `worker/ops/scan.py` is part of this branch and is required for
the result - without it tune acceptance collapsed on light
backgrounds.

## OCRmyPDF PDF/A-2b gate: FAIL (mechanism identified)

veraPDF 2b pass rate 0/150 (gate >= 0.96); extract-back total+date
0/50 in each of ja/zh/en (gate >= 0.92/lang); pikepdf verdicts 0 pass
/ 150 fail, so 0 false passes and the op never claimed a verified
PDF/A pass (`pdfa_claim: claim_unverified` in
`data.confidence_summary.components`, review-routed; the harness
read the absent top-level `data.pdfa_claim` and recorded null per
fixture -- field path fixed post-score, no rescoring);
wrong_confident 0;
peak RSS 451 MiB (gate <= 2.0 GiB). OCR itself was not the problem:
sidecar KV total+date was 50/50 in every OCR class including
ocr_en_hard.

Root cause, verified post-score on tune only (no held-out rescoring):
the op's card-digit derivative detector
(`worker/ops/ocr.py::_output_has_card_digits`) fires on clean
OCRmyPDF PDF/A output - it returns True for a tune EN receipt PDF
that direct OCRmyPDF (`--pdfa-backend internal --output-type pdfa-2`,
same plugin, same container) produces and veraPDF 2b passes, with a
complete extractable text layer. The detector therefore forces the
masked-rebuild path on every receipt: `_rebuild_masked_pdf` drops
metadata/structure (output is PDF 1.3, no metadata stream, veraPDF
fails 6.2.4.3-2 and 6.6.2.1-1) and regrafts ASCII lines top-down at
14 pt steps until y < 24, which truncates the total line on these
small pages and drops numeric fragments for CJK, hence extract-back
0/150. The failure is honest (fail verdict, review routing, no
fabricated pass), but the PDF/A-2b default cannot be promoted until
the detector stops false-firing on clean OCRmyPDF output and a fresh
supplementary split re-runs this gate; heldout_v3_supp cannot be
reused for that.

Post-score fix round (same branch, tune/synthetic only, no
rescoring): the false-fire was bisected to a family of
bare-number/glyph-table joins in `_output_has_card_digits`, each
deterministic on clean OCRmyPDF output -- (1) values-projection
join of page Contents Length 77 + MediaBox `[0 0 134.4 172.8]`
(560x720@300dpi) = `770013441728`, a 12-digit Luhn-valid run;
(2) uniform 3-digit embedded-font Widths runs; (3) CJK FontBBox
`[-1002, -1048, 2928, 1808]` sign-stripped into a uniform 4-digit
run; (4) a Luhn-valid canonical window inside the ~100-value CJK
font /W array; (5) the /Encoding CMap begincidchar table joining
into a digit candidate under raw and token scans; (6) CID glyph-ID
content strings (control bytes) joining as latin-1 text; plus
tofu-merchant letter-run tails (`Oo000`) in the masking grammar.
Fixes: PAN-sized grouping only (uniform >= 4 digits, or 4-8 digit
integer groups + Luhn), negative operands are break tokens,
canonical windows only in short (<= 8 token) stretches, referenced
/ToUnicode//Encoding CMap tables are not text-scanned, control-
bearing pieces are glyph data not text, and pure-letter placeholder
runs need an exactly-4 tail. Residuals are documented at each site
(bare-number PAN splits into < 4-digit/negative/mixed-real groups
or inside long numeric arrays, and digits hidden in a referenced
CMap, can evade the derivative scan; text/born-line scans still
apply). Verified on tune/synthetic in the offline container:
direct OCR output keeps pikepdf advisory verdict pass + XMP pdfaid
2B claim and is not rebuilt, extract-back total/date intact; tune
ocr_en/ja/zh op sweep (auto, 25 each) rebuilt 0/75 with advisory
verdict pass 75/75; a PAN
receipt is still detected and rebuilt (tesseract graft) or
pre-masked by the RapidOCR plugin, with no card digits shipped.
This does not change the gate verdict above: promotion still needs
a fresh supplementary split.

## Tesseract fallback gate: PASS

150 ocr_ja/zh/en fixtures through production `ocr_image_tsv` (PSM 6)
plus `cross_check` against RapidOCR sidecar lines: 0 crashes, 0
wrong-confident overrides (cross-check never changed a primary
total/date), mean latency 0.151 s, max 0.208 s. Tesseract total+date
alone: ja 47/50 (3 total discrepancies, all review signals), zh
50/50, en 50/50. This supports the fallback/cross-check role as
specified; it does not by itself change the default-off posture,
which is E6's call.

## EN receipt KV gate: FAIL / invalid merchant subcheck

Promoted simulation (`en_always_review=False`) over ocr_en (50) +
ocr_en_hard (50): total+date 100/100 (gate >= 0.92), wrong_confident
0, arithmetic_ok 85/100 = 0.85 exactly at gate (ocr_en 50/50,
ocr_en_hard 35/50). Merchant as scored was 90/100, but the harness
normalization stripped non-ASCII, so a missing merchant matched a
CJK ground-truth merchant (both normalize to empty). Recomputed
unicode-aware from the stored rows against regenerated ground truth
(deterministic generation only; engines not rerun): merchant 66/100.
24 of the 50 ocr_en fixtures carry CJK ground-truth merchants
rendered in a Latin font (tofu, OCR reads e.g. `0000000`), inherited
from the base ocr class merchant pool, so those 24 are impossible by
construction; ocr_en_hard merchants are all ASCII and scored 40/50
(the 10 misses are the two-line-merchant variant, where only the
first line is extracted). Conclusion: total/date, arithmetic, and
wrong-confident subchecks pass on fresh EN data, but the merchant
subcheck is invalid as run and cannot support promotion. E6 options:
accept total/date+arithmetic evidence and keep merchant
review-gated, or require a fresh EN split with Latin merchants (and
a two-line-merchant extraction fix) before promoting
`en_kv_always_review: false`. This unit does not promote it; the
locked `en_kv_always_review: true` is unchanged.

## Limitations

- Synthetic receipts from one generator family; co-adaptation risk
  remains despite disjoint pools/seeds/fonts. n=50 classes have wide
  Wilson intervals (50/50 lower bound 0.9287; tall 46/50 interval
  0.8116-0.9685), so tall passing exactly at gate is weak evidence.
- Corner fixtures are rendered scenes, not camera captures; no-doc
  review rate 44/100 may differ on real negatives.
- OCR/PDF/A fixtures are small PNG images (560x720 at 300 dpi), not
  scanned PDFs; the card-detector false-fire was reproduced on tune
  image input and should be re-checked on scanned-PDF input after
  the fix.
- Merchant ground truth for ocr_en is partly impossible (above);
  ja/zh merchant corrected counts are 50/50 each.

## What is left for E6 / follow-up units

1. Adjudicate DocAligner lcnet100 advisory_crosscheck promotion
   (gate passed; letterbox fix must land with it) and the no-doc
   review-load trade-off.
2. `_output_has_card_digits` false-firing fixed on this branch
   (mechanisms + residuals above; tune/synthetic verification
   only). Run a fresh supplementary split for the PDF/A gate;
   do not rescore heldout_v3_supp -- the harness now refuses
   heldout_v3_supp scoring unconditionally (spent-split lock).
3. Adjudicate EN KV: merchant subcheck invalid; fresh Latin-merchant
   EN split and/or two-line merchant fix before any
   `en_kv_always_review` change. Arithmetic passed exactly at gate,
   driven by ocr_en_hard variant failures worth a tune-side look.
4. Tesseract fallback gate passed; default posture remains E6's call.
5. Merge of `doc-u20c` itself (harness, generator, letterbox fix,
   PSM constant, this report) is an owner/E6 decision; nothing here
   is deployed, and U2.7 security + live rollout are unchanged.

Reproduction (tune/verify only; held-out scoring is one-shot and
spent): `uv run --project benchmarks python
benchmarks/generate_fixtures.py --verify-heldout-v3-supp`;
`benchmarks/u20c_gate.py --split tune --calibrate` inside the
container with the mounts described in the preregistration.
