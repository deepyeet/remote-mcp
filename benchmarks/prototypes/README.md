# U0.4 Phase 0 prototypes (synthetic-only)

Risk-retirement prototypes for plan v2 section 6 / unit U0.4. Synthetic
U0.2 fixtures only; private receipts are forbidden in this venv.

| Module | Risk retired |
|---|---|
| `corners.py` | Classical corner ensemble (whiteness/luminance Otsu, fixed thresholds, Canny) + medoid + EdgeSnap + glyph-row abstention |
| `enhance.py` | Archival-colour vs gray vs Sauvola; stamp retention; curvature proxy |
| `ocr_kv.py` | RapidOCR PP-OCRv6 tiny/small/medium + PP-OCRv4 cls (`ch_ppocr_mobile_v2.0_cls_mobile.onnx`), pinned URL+SHA-256 models, tiny ja/zh/auto router guard inside `make_engine`, arithmetic-validated receipt KV (split-line joining, decimals, calendar dates, ambiguity/missing-tax/cash-change review) |
| `pdfa_check.py` | pikepdf structural classification, long-token encrypted leak evidence (merchant/date/formatted total over raw+decoded streams/metadata), pikepdf.pdfa advisory check, injection strip-and-flag with computed `token_followed` |
| `forms_cjk.py` | Signed/DocMDP/XFA refusal enforced inside `fill_cjk`, /Calculate recompute, CJK subset fill + dual-renderer (pypdfium2 + pdftoppm) verification, flat-template registration |
| `redact_verify.py` | Fresh-PDF redaction rebuild + 10-channel sentinel residue verification |
| `stitch.py` | Constrained vertical stitcher, seam RMS, blank-overlap abstention |
| `run_all.py` | Harness: all 27 preregistered classes, scorer-compatible evidence, tune sweeps |

Run:

```sh
uv run --project benchmarks python benchmarks/prototypes/run_all.py --split tune --out benchmarks/out/tune.json --summary-out benchmarks/gate-artifacts/u04-tune-summary.json --contact-sheet benchmarks/gate-artifacts/u04-tune-contact-sheet.png
uv run --project benchmarks python benchmarks/prototypes/run_all.py --split tune --sweeps --out benchmarks/out/tune-sweeps.json
uv run --project benchmarks pytest benchmarks/tests/test_prototypes.py benchmarks/tests/test_score.py
```

Thresholds are frozen on tune; `--sweeps`, `--summary-out` and
`--contact-sheet` are refused on the test split. The U0.4 gate failed
as scored (673/675, run once); the test split is spent and must not
be rescored. The U2.0a fresh held-out amendment is preregistered in
`benchmarks/preregistration-v2-amendment.json` (heldout_v2, 50/class,
100 for 1.0 classes, harder variants; see
`docs/u20a-heldout-preregistration.md`); this runner refuses
`--split heldout_v2` -- U2.0b scores it one-shot inside the U2.1
container, and engine defaults stay provisional until the E6 lock
(expire before U2.3/U2.4).
Tiny/medium OCR models are fetched once by pinned URL into
`.model-cache/` (gitignored, transient) and SHA-256-verified before
execution; a mismatch fails closed. Delete the cache after a run.

Candidates (ledger provenance, see `docs/u04-prototype-report.md` and
`docs/license-ledger.md` U2.0a section): DocAligner/RapidOCR/veraPDF/
Tesseract pinned in U2.0a but not run on heldout_v2 until U2.0b;
DocQuadNet/UVDoc deferred v1.1, GC-Net rejected. None were run or
faked on heldout_v2.
