# U0.4 Phase 0 prototypes (synthetic-only)

Risk-retirement prototypes for plan v2 section 6 / unit U0.4. Synthetic
U0.2 fixtures only; private receipts are forbidden in this venv.

| Module | Risk retired |
|---|---|
| `corners.py` | Classical corner ensemble (whiteness/luminance Otsu, fixed thresholds, Canny) + medoid + EdgeSnap + glyph-row abstention |
| `enhance.py` | Archival-colour vs gray vs Sauvola; stamp retention; curvature proxy |
| `ocr_kv.py` | RapidOCR PP-OCRv6 tiny/small/medium, pinned URL+SHA-256 models, tiny router guard, arithmetic-validated receipt KV |
| `pdfa_check.py` | pikepdf structural classification, pikepdf.pdfa advisory check, injection strip-and-flag |
| `forms_cjk.py` | Signed/DocMDP refusal, /Calculate recompute, XFA report, CJK subset fill + dual-renderer (pypdfium2 + pdftoppm) verification, flat-template registration |
| `redact_verify.py` | Fresh-PDF redaction rebuild + 10-channel sentinel residue verification |
| `stitch.py` | Constrained vertical stitcher, seam RMS, blank-overlap abstention |
| `run_all.py` | Harness: all 27 preregistered classes, scorer-compatible evidence, tune sweeps |

Run:

```sh
uv run --project benchmarks python benchmarks/prototypes/run_all.py --split tune --sweeps --out benchmarks/out/tune-sweeps.json
uv run --project benchmarks python benchmarks/prototypes/run_all.py --split test --out benchmarks/out/report.json
python3 benchmarks/score.py --gate-check benchmarks/out/report.json
uv run --project benchmarks pytest benchmarks/tests/test_prototypes.py benchmarks/tests/test_score.py
```

Thresholds are frozen on tune; `--sweeps` is refused on the test split.
Tiny/medium OCR models are fetched once by pinned URL into
`.model-cache/` (gitignored, transient) and SHA-256-verified before
execution; a mismatch fails closed. Delete the cache after a run.

Blocked candidates (ledger provenance, see `docs/u04-prototype-report.md`):
DocAligner, DocQuadNet ONNX/NCNN parity, UVDoc, GC-Net, veraPDF,
Tesseract/OCRmyPDF. None were run or faked.
