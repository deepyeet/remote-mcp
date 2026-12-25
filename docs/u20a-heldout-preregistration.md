# U2.0a heldout_v2 preregistration + v1.0 model pins

Plan v2.1 unit `U2.0a` (E6 adjudication Decisions B/E/F). Synthetic only;
no private receipts. **Nothing was scored on heldout_v2 in this unit.**
U2.0b scores it one-shot, offline inside the U2.1 `--network=none`
container, after thresholds are tuned strictly on the existing `tune/`
split and committed frozen. The spent U0.4 `test/` split (FAIL as scored
673/675) is never rescored.

## Preregistered corpus

- Amendment: `benchmarks/preregistration-v2-amendment.json`
  sha256 `77c37b35faac617ed687075cfc6f85864c0b3e9e308e9d6fb58d3c5e517a40b0`
- Slim manifest: `benchmarks/fixtures/heldout_v2-manifest.json`
  sha256 `473868fa0a08e1e1e5a325e491e27e13d4fc932ce6fc96aeebb9f9f0b47235e8`
  (sha256/size per fixture; no heldout samples committed, ground truth is
  regenerated with the corpus inside the U2.1 container for U2.0b)
- All 27 v1 classes with unchanged gates/pass definitions/suites/taxonomy.
  Larger n: **50/class**, and **100/class for the nine 1.0 zero-tolerance
  classes** (`no_doc_negative`, `pdf_encrypted`, `pdf_damaged`,
  `form_signed`, `form_docmdp`, `form_xfa`, `redaction_sentinel`,
  `prompt_injection`, `stitch_blank_overlap`) — 1800 fixtures total.
- New disjoint seeds (`3000000`–`3999999`, formula
  `base + class_index*1000 + index`), backgrounds, merchants, ja/zh/en
  items, form/flat/corpus vocabularies, and fonts (DejaVuSansMono,
  LiberationMono, NotoSansCJK-Bold; sha256-pinned in the amendment).
  Every fixture is byte-unique within its class and hash-disjoint from
  every tune/test fixture in the committed v1 manifest.
- Harder variants, deterministic band `index % 4` (0 = new-pool baseline,
  1–3 harder, recorded in ground truth): smaller/lighter-ink/more-line
  receipts and OCR pages; receipt-like blank ruled paper, barcode stripes
  and table grids as no-doc false-accept traps; more PDF receipt lines and
  pale hybrid scans. `encrypted_leak_evidence` is preregistered in its
  fixed long-tokens-only form (bare total digits are never a leak token).
  Review fix before any scoring: `receipt_dense_smallprint` heldout canvas
  enlarged to 520x900 so all 23–29 lines render inside the paper at every
  band (the v1 420x760 canvas clipped tax/total at band 3), the generator
  fails closed on any clipped receipt/OCR line, and
  `--verify-heldout-v2` asserts `rendered_line_count == text_line_count`;
  form/flat/corpus vocabularies are exact-string disjoint from tune/test
  (asserted in `validate_amendment`). Amendment/manifest hashes above are
  the regenerated post-review pins; still nothing scored.
- Generator/scorer: `generate_fixtures.py --heldout-v2 |
  --verify-heldout-v2 | --write-heldout-v2-manifest`; `score.py` accepts
  the amendment preregistration + heldout manifest and enforces exact
  per-class n (50/100) and fixture-id sets. The prototype runner refuses
  `--split heldout_v2` entirely in U2.0a; the U2.0b harness must refuse
  `--sweeps`/`--summary-out`/`--contact-sheet` on heldout_v2.

Verification (generation only, no model execution):
`--verify-heldout-v2` ok (1800 fixtures, 41,300,865 bytes, scored=false);
v1 `--verify` still ok (tune/test bytes unchanged). `score.py` validates
the amendment/manifest shape exactly (50/100 per class, 27 classes, 9
zero-tolerance, unit/seeds/synthetic flags, exact fixture-id set).

## v1.0 model/engine pins (ledger + MANIFEST.sha256)

Pinned and cleared in `deploy/doc-worker/ledger.json` with exact
URL/commit/SHA-256/license-text hash/verbatim attribution; artifact
hashes in `deploy/doc-worker/models/MANIFEST.sha256`, each filename+hash
bound to its owning ledger entry and cross-checked by
`gen_notice.py --check`, which also hash-checks every vendored license
text at `deploy/doc-worker/licenses/<id>/LICENSE`:

- DocAligner `lcnet100` / `fastvit_t8` (DocsaidLab commit `3275b0f0…`,
  Apache-2.0, official Google Drive file_ids, ONNX sha256 `f4117b78…` /
  `950070fd…`; third-party mirrors rejected).
- RapidOCR 3.10.1 (commit `b6aaed12…`, Apache-2.0, wheel
  `rapidocr-3.10.1-py3-none-any.whl` `2ee479ab…` bound in the manifest)
  + PP-OCRv6-small det/rec (`090f04ab…` / `6f327246…`) + PP-OCRv4 cls
  separately (`e47acedf…`), ModelScope v3.10.0 registry.
- veraPDF 1.30.4 + profiles (MPL-2.0 chosen / CC BY 4.0, profiles archive
  `veraPDF-validation-profiles-8be0c882….tar.gz` `0c23422b…` bound in
  the manifest) as **host/CI gate only; per-job worker JVM inclusion
  waived**.
- Tesseract Debian bookworm `5.3.0-2` exact apt pin plan for U2.1,
  including both `libtesseract5` .deb URLs in `pinned_urls`.

Blockers/deferrals, explicit: `tesseract-traineddata` `1:4.1.0-2`
package hashes pinned and attribution pinned verbatim to the Debian
copyright holders (tessdata_fast 4.1.0 tag commit `65727574…`), but
still explicitly gated — U2.1 clears only after in-image .deb/copyright
hash verification; the attribution pin alone never clears it. DocQuadNet-256 and
UVDoc **deferred** v1.1/post-U2.7 (commit/license pinned for provenance,
conversion/checkpoint unpinned, excluded from v1.0). GC-Net **rejected**
(amber weights; code MIT license does not grant weights).
`rapidocr-dicts-fonts` **excluded** (zero standalone dict/font files).

Next: U2.1 container (pinned Tesseract/OCRmyPDF, fetch_models verifying
MANIFEST hashes) → U2.0b one-shot heldout_v2 → E6 default-lock (Plan v3)
→ U2.3/U2.4. Provisional U0.4 defaults still expire before U2.3/U2.4.
