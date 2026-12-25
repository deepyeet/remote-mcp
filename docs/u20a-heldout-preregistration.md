# U2.0a heldout_v2 preregistration + v1.0 model pins

Plan v2.1 unit `U2.0a` (E6 adjudication Decisions B/E/F). Synthetic only;
no private receipts. **Nothing was scored on heldout_v2 in this unit.**
U2.0b scores it one-shot, offline inside the U2.1 `--network=none`
container, after thresholds are tuned strictly on the existing `tune/`
split and committed frozen. The spent U0.4 `test/` split (FAIL as scored
673/675) is never rescored.

## Preregistered corpus

- Amendment: `benchmarks/preregistration-v2-amendment.json`
  sha256 `d54fe1dc3e46f4c33b7222415a91f5ea72a7e4cf43822dc37cf97c462c49811b`
- Slim manifest: `benchmarks/fixtures/heldout_v2-manifest.json`
  sha256 `2e33cee8ad396fa4e41be2ca56c47d4cc195865684c01dcf67acc61d3684624d`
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
- Generator/scorer: `generate_fixtures.py --heldout-v2 |
  --verify-heldout-v2 | --write-heldout-v2-manifest`; `score.py` accepts
  the amendment preregistration + heldout manifest and enforces exact
  per-class n (50/100) and fixture-id sets. The prototype runner refuses
  `--split heldout_v2` entirely in U2.0a; the U2.0b harness must refuse
  `--sweeps`/`--summary-out`/`--contact-sheet` on heldout_v2.

Verification (generation only, no model execution):
`--verify-heldout-v2` ok (1800 fixtures, 41,068,008 bytes, scored=false);
v1 `--verify` still ok (tune/test bytes unchanged).

## v1.0 model/engine pins (ledger + MANIFEST.sha256)

Pinned and cleared in `deploy/doc-worker/ledger.json` with exact
URL/commit/SHA-256/license-text hash/attribution; artifact hashes in
`deploy/doc-worker/models/MANIFEST.sha256`, cross-checked by
`gen_notice.py --check`:

- DocAligner `lcnet100` / `fastvit_t8` (DocsaidLab commit `3275b0f0…`,
  Apache-2.0, official Google Drive file_ids, ONNX sha256 `f4117b78…` /
  `950070fd…`; third-party mirrors rejected).
- RapidOCR 3.10.1 (commit `b6aaed12…`, Apache-2.0) + PP-OCRv6-small
  det/rec (`090f04ab…` / `6f327246…`) + PP-OCRv4 cls separately
  (`e47acedf…`), ModelScope v3.10.0 registry.
- veraPDF 1.30.4 + profiles (MPL-2.0 chosen / CC BY 4.0) as **host/CI
  gate only; per-job worker JVM inclusion waived**.
- Tesseract Debian bookworm `5.3.0-2` exact apt pin plan for U2.1.

Blockers/deferrals, explicit: `tesseract-traineddata` `1:4.1.0-2`
package hashes pinned but still gated (Debian orig-source commit mapping
unverified; U2.1 clears after in-image verification). DocQuadNet-256 and
UVDoc **deferred** v1.1/post-U2.7 (commit/license pinned for provenance,
conversion/checkpoint unpinned, excluded from v1.0). GC-Net **rejected**
(amber weights; code MIT license does not grant weights).
`rapidocr-dicts-fonts` **excluded** (zero standalone dict/font files).

Next: U2.1 container (pinned Tesseract/OCRmyPDF, fetch_models verifying
MANIFEST hashes) → U2.0b one-shot heldout_v2 → E6 default-lock (Plan v3)
→ U2.3/U2.4. Provisional U0.4 defaults still expire before U2.3/U2.4.
