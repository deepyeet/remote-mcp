# pi-muse document/image/PDF processing — deep dive

Status: companion deep-dive research, 2026-12-24. Nothing here is implemented, deployed, or committed. Read with
`docs/document-processing-research-brief.md`: the brief is the decision/backlog document; this file is the algorithm, code-pointer,
receipt-feasibility, endpoint-inventory, and user-story evidence base for an Antigravity-bridge E6 session. Where this file corrects
the brief (tool count, pikepdf PDF/A/sanitize, OCRmyPDF/veraPDF, PaperPilot MCP), this file wins and the brief should be amended at
design time.

Evidence key: **V** = verified 2026-12-24 from source, official docs, papers, repo metadata, or direct inspection/measurement of
Yiyang's seven receipt photos and the proof-of-concept outputs. **A** = assumed/inferred; needs a prototype or Pi benchmark. Receipt
photos are private, show partial card numbers, and were not uploaded anywhere for this research. No card digits are reproduced here.

Architecture assumed throughout (from the brief, not re-litigated): Go control plane (existing pi-muse: tsnet identity, bearer hash,
WhoIs allowlist, audit, profiles), Python/native document worker in a pinned rootless container on expansion disk,
Unix-socket/stdin-stdout versioned JSON boundary, files by artifact path/hash never base64, no runtime network, offline pinned
models, one heavy job at a time on the Pi (aarch64, 3.7 GiB RAM, ~3.0 GiB available at probe, SD 92% full, expansion disk ~19 TB
free; V, live probe 2026-12-24).

## 0. Headline answers

### 0.1 Can the proposed pipeline handle Yiyang's seven receipts?

**Likely yes for archival scan + searchable PDF, partially proven; not yet proven for unattended structured extraction.** The
classical proof of concept already produced readable grayscale pages for all seven after two manual corner corrections, which proves
the illumination-flattening/enhancement half on these exact images (V). It does not prove ML corner detection, Japanese OCR quality,
PDF/A validity, or merchant/date/total/tax extraction, because none of those ran (V).

| Stage | Expected result on the seven | Confidence |
|---|---|---|
| Corner detection | ML ensemble should beat the classical 5/7; pale-table cafe slip and curled Lawson remain review-trigger cases | Medium (A) |
| Perspective warp | Straightforward once quad is right; long duty-free receipt needs aspect preservation, not page-size forcing | High |
| Dewarp | Only curled Lawson clearly benefits; UVDoc on flat receipts risks edge/text distortion, gated/off by default for receipts | Medium (A) |
| Enhancement | Illumination division already worked; archival color must be added back for red stamps/logos | High (V for gray) |
| OCR searchable text | Japanese thermal print at this resolution is plausible for RapidOCR PP-OCRv6-small; small-print lines will have errors | Medium (A) |
| Structured fields | Merchant/date/total likely with rules + confidence; tax/items need arithmetic validation and review flags | Medium-low (A) |
| PDF/A + manifest | Engineering, not research; OCRmyPDF speculative PDF/A + pikepdf.pdfa check + veraPDF gate is a known path | High |

Hardest: page 3 cafe card slip (smallest in frame, lowest measured paper/background contrast, pale glass table), page 5 curled
Lawson (geometry, not contrast), page 1 duty-free (very long/narrow, dense small print), page 6 pharmacy (dense small Japanese, red
stamp). Easiest: page 4 cafe itemized, page 7 Lawson, page 2 Lawson. Detail and proof protocol: §1.

### 0.2 What MCP endpoints exist?

- Current pi-muse: one Streamable HTTP MCP endpoint over tsnet, 36 host tools, no document tools, no resources/prompts/tasks, input
schemas + read-only hint only (V, source). §6.1.
- External document MCP servers exist in three shapes: read/search servers (jztan/pdf-mcp, 13 tools; yamadashy/pdfvision, 3 tools),
operation toolboxes (twoer/pdf-toolbox-mcp, 25 tools; nfsarch33/pdf-mcp-server, 57; PaperPilot, ~92-100), and portmanteau servers
(sandraschi/ocr-mcp, azzindani/MCP_Documents). None is a drop-in pi-muse document pack; borrow tool shapes, error contracts, and
safety rules, not auth/server layers. §6.2.
- Proposed pi-muse surface: **18 document tools + 2 job tools** (the brief's table actually listed 20 names, not ~16; V recount),
grouped introspect/locate/read/process/corpus/jobs, output schemas, full annotations, durable jobs/artifacts, review items
first-class. §6.4.
- MCP Tasks and elicitation cannot be the contract: client support is absent or incompatible across spec generations (V). Internal
durable job table + `job_status`/`job_cancel` + structured `needs_input` errors are the real contract; Tasks/resources are optional
adapters. §6.3.

### 0.3 What are the user stories?

Fourteen concrete stories in §7 with acceptance criteria. V1 core: batch receipt photos to archival searchable PDF + structured
fields + review flags; tax/expense evidence pack; duplicate/similar detection; PDF inspect/search/extract/cite; PDF
transform/compress/PDF-A; form fill including CJK and flat forms; redact/sanitize with verification; image batch cleanup;
low-confidence review loop; agent workflow where Muse asks Yiyang only for blocking review decisions.

### 0.4 Corrections to the brief found in this pass

1. **pikepdf now ships `pikepdf.pdfa` (>=10.14) and `pikepdf.sanitize`** (V). PDF/A repair+validate and targeted sanitization no
longer need Ghostscript or hand-rolled object surgery by default. §4.4, §4.8.
2. **OCRmyPDF >=17.13 no longer uses veraPDF**; speculative PDF/A is checked by `pikepdf.pdfa`, Ghostscript optional (V). veraPDF
becomes an occasional authoritative gate, not a per-job dependency. §4.4.
3. **PaperPilot's MCP surface is verifiable** (stdio, npm `@usepaperpilot/mcp`, Apache-2.0 community claim) but still rejected as a
dependency: ~100-tool surface, first-run binary download, SLM-in-server (V). §6.2.7.
4. **Brief tool count was wrong**: 20 names listed. Refined surface is 18 document + 2 job tools, adding `document_compare`
(duplicate detection had no home) and merging `corpus_search` into `document_search(scope=corpus)` (V/A). §6.4.
5. **RapidOCR tiny tier excludes Japanese** (V). Any default or fallback that silently selects tiny breaks the receipt use case.
§3.1.
6. **DocAligner heatmap mode returns no usable confidence upstream** (V); pi-muse must wrap it and record heatmap
peaks/entropy/contour areas itself, or abstention is impossible. §2.1.

## 1. Receipt feasibility: the seven photos

### 1.1 Measured facts

All seven are 1542x2048 JPEGs from a Pixel 7, EXIF orientation 0/absent in effect, 295-628 KB (V, local inspection). Pages 1-4 were
photographed on a pale green glass table with visible scratches and metal discs; pages 5-7 on brown wood (V, visual inspection). PoC
quads/output sizes are from `fukuoka-receipts-scan-test-report.json` (V). Contrast below is a local measurement: mean grayscale
inside the eroded quad minus mean in a ring just outside it; a relative edge-contrast indicator, not a model score.

| Page | Receipt | Quad px | Aspect h/w | Area % | Inside/ring contrast | PoC corners |
|---|---|---:|---:|---:|---:|---|
| 1 | Fukuoka Airport duty free, ¥4,900 | 566x1915 | 3.38 | 34.4 | +40.0 | automatic |
| 2 | Lawson 2026-12-23, ¥2,640 | 595x1266 | 2.13 | 23.9 | +33.1 | automatic |
| 3 | Cafe Ospitale card slip, ¥1,980 | 520x1125 | 2.16 | 18.6 | +19.9 | manual: pale table merged |
| 4 | Caffe Ospitale itemized, ¥1,980 | 766x1385 | 1.81 | 33.6 | +45.1 | automatic |
| 5 | Lawson 2026-12-21, ¥2,640 | 761x1705 | 2.24 | 41.1 | +55.8 | manual: curled top cut hull |
| 6 | Pharmacy Hakata, ¥2,629 | 855x1725 | 2.02 | 46.8 | +76.3 | automatic |
| 7 | Lawson 2026-12-22, ¥179 | 745x1566 | 2.10 | 37.0 | +122.2 | automatic |

Interpretation: page 3 is the contrast/occupancy outlier; page 5 has good contrast but bad geometry; page 1 is the
aspect/small-print outlier. A corner model trained on documents should not rely on white-paper thresholding, so page 3 is exactly
the case ML detection is supposed to fix — hypothesis until run (A).

What the PoC actually did (V, `process_receipts.py`, run on the Muse VM with Pillow/NumPy/SciPy, no OpenCV): EXIF-orient; downscale
detection copy to 600 px wide; white-paper mask (max RGB channel >178, saturation <0.22); 9x9 binary closing, hole fill, connected
components, select large tall component (6-78% of image, >35% of image height, area/tall-aspect score, border-touch penalty); convex
hull extreme points as corners, expand quad 0.8%; Pillow `QUAD` warp, width capped 1100 px; grayscale (color discarded, red stamps
lost); illumination estimate from ~24x downscale + 5x5 max filter + Gaussian blur, divide to paper target 252; levels clip (28,246),
gamma 0.92, unsharp radius 1.2/65%/threshold 2; quality-90 JPEG pages at nominal 300 dpi, seven-page PDF ~1.27 MB. Manual quads:
page 3 `[[745,480],[1265,475],[1260,1605],[740,1600]]`, page 5 `[[575,130],[1335,140],[1310,1865],[550,1815]]`. No OCR, searchable
text, PDF/A, dewarp, color output, or quality scoring. This is the baseline Phase 0 must beat, not the design.

### 1.2 Per-receipt feasibility matrix

Stage codes: C = corners, W = warp/dewarp, E = enhancement, O = OCR, X = structured extraction. Predictions are (A) unless marked V.

| Page | Visual facts (V) | PoC (V) | Proposed pipeline prediction (A) | Review triggers |
|---|---|---|---|---|
| 1 duty free | Very long/narrow; dense bilingual small print; pale glass; slight shadow; logo at bottom | Auto quad; readable | C likely; W preserve 3.38 aspect, no A4 forcing; E color+gray; O total/date likely, small-print CER risk; X merchant/date/total/tax plausible | Corner disagreement; OCR confidence on total/tax; edge text clipped |
| 2 Lawson ¥2,640 | Flat, bold logo, pale glass, metal disc above receipt | Auto quad | C likely; W perspective only; O Japanese items/total likely; X strong candidate | Disc mistaken as document feature; item text low confidence |
| 3 cafe card slip | Smallest occupancy; pale receipt on pale scratched glass; dense card-slip fields; partial card data | Manual quad after threshold merge | C is the key test: ML mask/heatmap should separate paper from table, classical fallback likely fails again; O fields plausible but small; X merchant/date/amount only, card fields masked by policy | Low corner confidence; mask/quad disagreement; any card-field extraction |
| 4 cafe itemized | Larger, flatter, bold logo, clear item rows | Auto quad | C/O/X easiest cafe page; same-purchase pair with page 3 despite different layout/time | Duplicate classifier must say same purchase, not same document |
| 5 Lawson curled | Brown wood, high contrast, curled/wavy top and edges, shadow | Manual quad; hull cut left edge | C model may find outer corners but a quad cannot represent curl; W perspective + gated UVDoc candidate, compare OCR both ways; X total/date likely | Curl score; dewarp worsens line straightness/OCR; edge text near curl |
| 6 pharmacy | Largest occupancy, brown wood, dense small Japanese, red stamp bottom | Auto quad | C likely; E must keep color stamp (B&W derivative may drop it); O dense small print risk; X merchant/date/total plausible, items harder | Stamp treated as noise; small-print OCR confidence |
| 7 Lawson ¥179 | Brown wood, highest contrast, slight bottom curl | Auto quad | C/O/X likely easiest; single item, clear total | Bottom edge/curl only |

Duplicate/similarity (V/A): pages 3+4 appear to be card slip + itemized receipt for the same ¥1,980 cafe purchase three minutes
apart; pages 2, 5, 7 are same Lawson store/template, different dates/totals. Perceptual hash alone over-merges Lawson templates and
under-merges the cafe pair. Labels needed: `exact_duplicate`, `same_purchase_pair`, `same_template`, `unrelated`, from layered exact
hash + perceptual hash + OCR field tuple (merchant/date/total)
+ layout/template similarity (§5.4, US-03). Never auto-delete.

Thermal-paper note (A): these receipts are fresh; fading is not visible yet. Archival color variant + original preservation is the
hedge, because B&W thresholding of faded thermal print destroys exactly the low-contrast strokes that later re-OCR would need.
Structured extraction must record basis and confidence so a faded re-scan can be compared, not silently trusted.

### 1.3 Phase 0 prototype protocol to prove receipt handling

No production claim until this runs on the seven plus a broader corpus. Ordered by risk retired; each step is a gate, not a
formality.

1. **Ground truth.** Annotate four corners per receipt in original pixel coordinates; mark curl regions and text near edges.
Transcribe merchant, date/time, total, tax, payment type (masked), item rows. Ground truth lives beside fixtures, never in the MCP
audit log. Broader corpus: ja/zh/en receipts, thermal/faded, curled, pale-on-pale, shadow/glare, tall/narrow, stamps, vertical text,
no-document negatives, A4/Letter forms, book spread, ruled/borderless tables. Split tune/test; never tune thresholds on test.
2. **Corner candidates.** DocAligner LC100, DocAligner FastViT-T8, DocQuadNet-256 (regenerated ONNX, parity-checked, or NCNN),
classical multi-strategy fallback, PoC detector as baseline. Record quad, confidence components (heatmap peaks, mask agreement, edge
support, cross-engine IoU), runtime, peak RSS on Pi, TTA pass count.
3. **Corner metrics/gates.** Polygon IoU, mean/max corner error normalized by receipt width and image diagonal, clipping rate
(ground-truth text outside quad), false accept on no-document photos, review rate at chosen threshold. Pass target v1: no clipped
text on the seven; IoU >=0.95 flat, >=0.92 curled page 5; pages 3/5 may route to review but must not silently crop. Threshold
sweeps: DocAligner heatmap 0.15/0.3/0.5, centroid vs argmax+quadratic refine vs soft-argmax; snap on/off; TTA on/off.
4. **Geometry/enhancement variants.** Perspective only; perspective+UVDoc; perspective+page-dewarp (book profile); archival color;
grayscale illumination division; GC-Net-only shading; Sauvola B&W (k 0.2/0.34); CLAHE OCR derivative. Blind contact-sheet review
plus OCR delta. Dewarp wins only if line straightness and OCR both improve; grid foldover (Jacobian sign flip) rejects dewarp
outright.
5. **OCR candidates.** RapidOCR PP-OCRv6-small via OCRmyPDF, RapidOCR direct, PP-OCRv6-medium (batch), Tesseract jpn+eng fallback.
Sweep detection `limit_side_len`, `box_thresh` 0.5/0.6/0.7, `unclip_ratio` 1.5/2.0. Metrics: CER/WER on transcribed lines, detection
P/R/F1, field exact-match merchant/date/total/tax, item-row F1, confidence calibration curve, runtime/RAM per page on Pi. Pass
target: total/date exact >=6/7 with the seventh flagged review, not wrong-confident; merchant exact/normalized 7/7.
6. **PDF/A proof.** Searchable PDF/A-2b via OCRmyPDF speculative path, extract text back, render pages, `pikepdf.pdfa.check` +
veraPDF verdict agreement, original hashes and manifest lineage complete. `not_checked` is not a pass.
7. **Failure injection.** Rotate 90/180, darken, blur, crop one corner out of frame, finger/shadow, blank table, rectangular mat
that is not a document. System must abstain or review, never fabricate a quad or fields.
8. **Resource measurement.** Every candidate: p50/p95 latency, peak RSS (cgroup), model load time, threads pinned, thermal state
noted, on the Pi itself. Vendor numbers (SmartDoc Jaccard, PP-OCR Hmean, UVDoc MS-SSIM) are priors, not evidence for this corpus or
this hardware.

## 2. Algorithms: detection, geometry, enhancement

Cross-cutting rule: no engine is picked by README score. Every stage emits candidates + calibrated confidence + provenance;
destructive steps (crop, binarize, dewarp) gate on agreement; original + review overlay always kept.

### 2.1 Corner detection

#### 2.1.1 DocAligner (heatmap preferred, point for no-doc)

Mechanism (V): two families in https://github.com/DocsaidLab/DocAligner. Point regression: PP-LCNet backbone, cross-attention neck
querying deep-to-shallow features (1/32 to 1/2) with positional encoding, linear head regressing 4 normalized points; Smooth-L1
point loss (weight x1000) + BCE `has_obj` head. Upstream README itself calls amplification error catastrophic: downscale to 256,
predict, upscale gives 5-10 px corner shift on the original. Heatmap regression: backbone (PP-LCNet100 / FastViT-T8 / FastViT-SA24)
+ BiFPN multi-scale fusion, 4 corner heatmaps + edge auxiliary
+ classification; Adaptive Wing Loss for heatmaps/edges, BCE for existence. Postprocess: upscale each heatmap to original size,
threshold (default 0.3), binary mask, contours, centroid of largest contour = corner.

Code pointers (V): `docaligner/aligner.py:DocAligner`, `docaligner/heatmap_reg/infer.py:Inference`,
`docaligner/point_reg/infer.py:Inference`; tree https://github.com/DocsaidLab/DocAligner/tree/main/docaligner/heatmap_reg. Configs:
`lcnet100` -> `lcnet100_h_e_bifpn_256_fp32.onnx`, `fastvit_t8` -> `fastvit_t8_h_e_bifpn_256_fp32.onnx`, `fastvit_sa24` ->
`fastvit_sa24_h_e_bifpn_256_fp32.onnx`, point `lcnet050` -> `lcnet050_p_multi_decoder_l3_d64_256_fp32.onnx`. Input 256x256, optional
center crop with offset correction, NCHW normalize. Point model: `has_obj > 0.5` else empty array = no document.

Sizes/accuracy/license (V, upstream eval, not Pi/receipt): LC100 4.77 MB / 1.6 GFLOP / SmartDoc Jaccard 0.9892; FastViT-T8 13.17 MB
/ 0.9906; SA24 83.08 MB / 8.5 GFLOP / 0.9937; PReg-LC050 4.91 MB / 0.9596. Apache-2.0 code and official weights; training datasets
retain provider terms. https://docsaid.org/en/models/docaligner

Reuse: vendor pinned ONNX + SHA-256, reimplement pre/post in worker. Do not depend on the pip package: it downloads weights/font on
first run and a dependency may pull onnxruntime-gpu on Linux (V, brief). LC100 default, T8 escalation, SA24 reject on Pi unless
benchmark shows material gain (A). Point model only as no-doc/confidence comparison. Critical wrapper duty (A): upstream heatmap
mode discards confidence; pi-muse output must be `{quad, has_obj, heatmap_peaks[4], second_peak_ratio, contour_areas, model_id,
input_transform}`, and whether the existence head is even returned must be verified in the pinned `infer.py`, not assumed.

Pi resources (A): 256x256 ONNX, trivial vs OCR; RAM dominated by ORT + image buffers, tens of MB; 2-4 threads, batch 1. Failures:
heatmap centroid biased when blob clipped at border or merged with table edge; threshold 0.3 merges nearby false peak or splits weak
corner; center crop can cut corners; pale-on-pale (page 3), curl (page 5), small doc in clutter, strong tilt, corner outside frame.
Benchmark: §1.3 step 3, per stratum.

#### 2.1.2 MakeACopy DocQuadNet-256

Mechanism (V): `DocQuadNet256`, MobileNetV3-Large trained from scratch (no pretrained backbone), multi-resolution features
(64/32/16, optionally 8), lightweight top-down FPN with bilinear upsample, shared 64x64 feature map, `corner_head` output
`[B,4,64,64]` corner heatmap logits, `mask_head` `[B,1,64,64]` page-mask logits; no sigmoid in model, probabilities in postprocess.
ONNX wrapper outputs `corner_heatmaps` then `mask_logits`. https://github.com/egdels/makeacopy/blob/main/training/README.md

Preprocess contract is exact and load-bearing (V): letterbox to 256x256 on a **black** canvas, RGB float32 0..1 NCHW. Mid-gray
padding measured worse: single-pass mean corner error 3.1% -> 2.4% upright returning to black (detector comment: 3.06%->2.35%
upright, 7.1%->4.6% tilted). Bilinear/dithered downscale to reduce aliasing false edges. Validity: corners tolerated to -25%..125%
of frame, strictly convex TL->TR->BR->BL winding required.

Code pointers (V): `app/src/main/java/de/schliweb/makeacopy/ml/corners/DocQuadDetector.java` (`infer()`, `bitmapToNchwFloat01()`,
`renderLetterbox256()`, `LETTERBOX_PAD_COLOR=0xFF000000`, `PEAK_MODE=REFINE_5X5_QUADRATIC`, `isValidQuad()`, `isConvexTLTRBRBL()`);
`app/src/main/java/de/schliweb/makeacopy/ml/docquad/` (`DocQuadLetterbox.java`, `DocQuadPostprocessor.java`, `DocQuadRunner.java`,
`DocQuadScore.java`); `app/src/main/java/de/schliweb/makeacopy/ml/corners/RotatingDocQuadDetector.java`;
`app/src/main/java/de/schliweb/makeacopy/ml/corners/EdgeSnapCornerRefiner.java`; weights
`app/src/main/assets/docquad/docquadnet256_trained_opset17.ncnn.{param,bin}`
+ `SHA256SUMS`; eval `CornerPipelineEvalTest`, `DocQuadLatencyBenchmarkTest`, `training/EVALUATION.md`; license `NOTICE` section 12.

Confidence (V): heatmap peak probability x agreement between corner quad and segmentation mask. Peak alone is explicitly bad: it
prefers confidently-wrong frame detections after rotation. Port the exact agreement formula from
`DocQuadPostprocessor.java`/`DocQuadScore.java`, record both factors separately (A).

Test-time rotation (V): unrotated first; accept at confidence >=0.5 (`ACCEPT_CONFIDENCE`); else try angles {90, -30, 30, -60, 60} in
that order on <=720 px-edge image, black pad; early-exit >=0.7; rotated candidate replaces unrotated only if >=0.1 and beats it by
>=0.15 margin (waived if unrotated invalid); map quad back, re-canonicalize. Rationale: model fails beyond ~20 degrees tilt without
rotation augmentation; shipped model trained with +/-40 degree augmentation (p=0.5), still weak at strong tilt. Training note:
reflection fill for rotated canvas avoids artificial straight borders.

Gradient snapping (V): `EdgeSnapCornerRefiner` works at <=1600 px edge; per edge 48 support points skipping 10% near corners; Sobel
gradient search along edge normal, parabolic subpixel refine; robust total-least-squares line fit + one outlier-reweighting pass;
corners = adjacent line intersections. Guards: min valid fraction 0.5, min gradient magnitude 40 (Sobel 3x3 CV_32F on 8-bit gray),
nearest-peak preference (local peak >=0.5x strongest in window wins, so it snaps to paper edge not text/shadow), max median fit
residual 3.0 px work scale, search radius 0.02x diagonal, max corner shift 0.03x diagonal; non-convex/too-few-points keeps original;
never throws. Snapping is mandatory in spirit: 64x64 heatmap means ~16x error amplification at phone resolution (V).

Runtime/license (V): shipped NCNN param/bin (pnnx, fp16=0), NCNN CPU 2 threads, BSD-3 runtime; Apache-2.0 code and trained weights;
datasets not redistributed, terms separate. Brief sizes: 13.3 MB FP32 ONNX / 6.7 MB FP16. Pi choice (A): prefer regenerated/pinned
ONNX + ORT (one runtime with DocAligner/UVDoc/RapidOCR) iff ONNX parity verified (max logit diff, corner diff on corpus); NCNN NEON
fallback if ORT latency/RAM disappoints. Older MakeACopy `OpenCVUtils.java` DocAligner+OpenCV consensus is superseded; do not port
its geometric-only confidence, but its thresholds are classical priors (§2.1.3).

Failures (V/A): small documents and cluttered low-contrast backgrounds remain hard after rotation training (V); mask and quad can
agree wrongly on a rectangular table/mat; black letterbox border can attract corners for dark documents (A). Upstream eval method to
copy: mean corner error % diagonal, failures counted 100%, unseen sets; their numbers: tilted hold-out crop-screen 1.9%->1.0%,
upright own photos 2.2%->1.6%, SmartDoc val 0.55%->0.53% after rotation fine-tune (V, upstream corpus).

#### 2.1.3 Classical candidates: contour, Hough, mask

Role (A): candidate generator + disagreement signal, never sole authority. The PoC pale-table failure (page 3) is the standing
counterexample.

Strategy A, threshold/contour: EXIF-orient, downscale long edge ~1000-1600, gray + blur (Gaussian 5x5 / bilateral), multiple
binarizations (Otsu, adaptive Gaussian, Canny 50/150 or auto-median, white-paper mask as in PoC, Sauvola), morphology close,
`findContours(RETR_EXTERNAL)`, sort by area, `approxPolyDP(eps=0.015-0.02 x perimeter)`, keep convex 4-gons; 5-8 points -> convex
hull + min-area-rect/rotating-calipers quad or epsilon sweep. MakeACopy legacy thresholds (V): contour area >=8% image, approx eps
0.015x arcLength, convex, aspect h/w 0.5-2.5 (too narrow for receipts, widen per profile A), contour-candidate angles 60-120
degrees, score 0.6*areaNorm + 0.4*rectangularity; ML quad looser: area >=0.8%, side >=1% short side, angles 28-152 degrees.

Strategy B, line/Hough: Canny -> `HoughLinesP` or LSD (`createLineSegmentDetector`) -> cluster near-horizontal/vertical in document
frame -> combinatorial quadruples/triples -> intersect -> filter convex/aspect/area. Literature (V): Fast Hough Transform, 15
horizontal + 45 vertical lines (vertical map split in 3), peaks >20% global max, >10 px apart at 240x426 working resolution; quad
filter via inverse-projected parallelogram, aspect within 7%, angle within 5 degrees of 90 when focal known (f=0.705x diagonal
assumed); refine borders at 3x scale in +/-2 px vicinity. https://arxiv.org/html/2008.02615v2. Triple-line reconstruction: 3 sides +
known aspect + intrinsics -> fourth side via vanishing point; useful when one edge is off-frame/occluded, risky without aspect
prior.

Strategy C, segmentation/mask: DocQuad mask, or GrabCut seeded by ML quad eroded/dilated, or flood-fill from corners; mask ->
largest component -> hull -> quad fit minimizing mask XOR quad area. Mask-quad IoU is a strong scoring feature (A).

Ensemble (A): strategies at 2-3 scales x 2 preprocessing variants; cluster candidate quads by IoU>0.9; cluster support count is a
feature. Keep top-K diverse candidates for scoring; never early-commit to largest contour (the table/mat trap).

#### 2.1.4 Quad scoring, second look, no-document rejection

Scoring features (A; calibrate logistic/GBM on labeled corpus, hand weights initially): (1) model confidence: heatmap peaks
min/mean, peak sharpness (peak / second peak outside radius), mask agreement IoU, DocAligner `has_obj`; (2) geometry: convexity,
internal angles (penalize <35/>145 degrees ML, <55/>125 classical), opposite-side ratio symmetry, area fraction profile prior
(receipt 0.05-0.95, page 0.2-0.98), aspect vs profile prior (A4 1.414, Letter 1.294, receipt tall 2-6, card 1.586), corner-in-frame
margin; (3) photometric edge support: mean gradient along each edge at full res, fraction of edge samples with aligned gradient,
inside/outside contrast in +/-5-15 px bands, contour score and inside/outside color-histogram chi-square contrast (V formulas in
arXiv:2008.02615); (4) content support: OCR/text-box density inside vs outside, text-clipped-at-border penalty, blank-margin
plausibility; (5) cross-engine agreement: IoU DocQuad vs DocAligner vs classical, corner RMS disagreement normalized by diagonal.

Decision policy placeholder (A): accept if calibrated P(doc)>=0.85 and cross-engine IoU>=0.92, or single-engine confidence very high
+ edge support high; review overlay 0.5-0.85 or disagreement; reject/no-doc <0.5. Report raw features so E6 can tune; thresholds are
not evidence until calibrated.

Second look/zoom (A): low confidence or corner near border triggers (a) rotation TTA (§2.1.2); (b) crop candidate quad +15% margin,
rerun detector on crop (document fills frame, effective heatmap resolution up), map back; (c) per-corner zoom: 25%-diagonal box at
full res, Harris/`goodFeaturesToTrack`
+ line intersection, snap only, no far relocation; (d) shrink/context view if document fills frame and corners clipped. Each second
look must beat the incumbent by a margin (cf. 0.15 TTA margin) to replace it.

No-doc rejection: DocAligner point `has_obj<=0.5` (V); DocQuad flat heatmaps
+ low mask agreement (V); classical no candidate passing geometry; negative corpus (tables, screens, closed books, hands, empty
scenes) measures false positives. Never return a fallback rectangle as success: return `status=no_document` + best candidate for
review (MakeACopy legacy forced fallback confidence 0, V).

### 2.2 Geometry: warp, aspect, deskew, dewarp

Homography (V): 4 point pairs -> 3x3 H (8 DoF) via `cv2.getPerspectiveTransform`, warp via `cv2.warpPerspective` (inverse mapping;
INTER_CUBIC archival, INTER_AREA downscaling, A). Straight lines stay straight; cannot fix curl.
https://docs.opencv.org/4.14.0/da/d54/group__imgproc__transform.html, theory
https://docs.opencv.org/4.14.0/d9/dab/tutorial_homography.html. Destination size: naive average opposite edge lengths distorts
aspect under strong perspective. Options (A): profile aspect known -> fix aspect, scale by max edge; aspect recovery below; preserve
area (W*H = quad area at recovered aspect). Expand quad 0.5-1.5% before warp against clipping descenders/stamps, record expansion in
provenance. Border replicate or white; black border poisons OCR/threshold statistics (A).

Aspect recovery (A, standard projective geometry): rectangle aspect is not determined by quad alone without camera assumptions.
Principal point approx image center + square pixels + unknown focal: vanishing points of opposite sides + image-of-absolute-conic
constraint gives focal and aspect (Zhang-He whiteboard rectification). EXIF focal + sensor size -> real intrinsics + `cv2.undistort`
first, better. Fallbacks: known paper size; text-line spacing isotropy after warp (aspect minimizing OCR box-height variance /
maximizing OCR confidence); average-edge aspect. Receipts: width prior 58/80 mm, tall aspect free. Quad error can yield wild aspect:
clamp to profile range, flag `aspect_source=assumed|exif|recovered|profile`.

Deskew (A): residual skew from text after rectify. `minAreaRect` on Otsu inverse is fragile with graphics/tables (OpenCV sample:
https://github.com/opencv/opencv/blob/4.x/samples/python/text_skewness_correction.py). Better: projection-profile variance
maximization over -5..+5 degrees in 0.1 steps on downscaled binary; median OCR-box/LSD near-horizontal angle; or OCRmyPDF
`get_deskew` (§3.2). Apply only if |angle|>0.2 degrees and confidence high; expanded canvas, white fill.

UVDoc grid dewarp (V): dual-head fully-convolutional encoder, input 488x712 (tensor 1x3x712x488 RGB 0..1), two 5x5 stride-2 convs,
dilated residual / spatial-pyramid bridge (dilations 1,2,5,[8,3,2],[12,7,4],[18,12,6] in `model.py:UVDocnet`, num_filter=32, kernel
5), heads predict 45x31 2D backward grid G (coords [-1,1]) + 45x31 3D shape grid (training regularizer only). Bilinear-upsample G,
sample input (`utils.py:bilinear_unwarping`, `IMG_SIZE=[488,712]`, `GRID_SIZE=[45,31]`). https://arxiv.org/html/2302.02887,
https://github.com/tanguymagne/UVDoc/blob/main/model.py, https://github.com/tanguymagne/UVDoc/blob/main/utils.py. Pi implementation
(A): ONNX grid-only export, upsample grid, convert to pixel maps, `cv2.remap(INTER_CUBIC, BORDER_REPLICATE)` full res. Third-party
grid ONNX exists (~30 MB FP32, input 1x3x720x496 variant, transposed convention, verify):
https://huggingface.co/fredcallagan/uvdoc-grid-onnx; int8 7.97 MB: https://huggingface.co/HeOCR/heocr-flatten-uvdoc. Prefer
self-export from pinned upstream checkpoint; upstream `model/best_model.pkl` is pickle, load only in isolated build step, never
runtime from network. License (V): MIT code, weights in repo under same license, training-image terms unclear; fredcallagan Apache
claim conflicts, ignore. Framing is critical (A): model expects document filling frame with small margin (training `crop_tight`);
feed quad-crop +5-10% margin, aspect-preserved resize/pad to 488x712; tall receipts pad, never squash, or skip UVDoc without curl
evidence. Failures: sharp fold (45x31 grid too coarse), occluded corners, sparse graphics, extreme perspective, grid foldover; check
Jacobian determinant >0 and max displacement, reject if foldover or OCR/line-straightness worsens vs perspective-only. Upstream
benchmark MS-SSIM 0.785 / AD 0.119 (V, repo); local benchmark is baseline straightness + OCR CER delta + Pi latency/RSS (CPU 100-200
ms claimed on unspecified CPU, A for Pi).

page-dewarp cubic sheet (V): classical, text-span driven. Downscale, page mask, text contours (width>=15, height>=2, aspect>=1.5,
thickness<=10 at working scale), candidate edges between contours (reject distance/overlap/ angle beyond limits, score = dist +
angle*cost), left-to-right spans wider than minimum, span keypoints, PCA x-direction, page corners from outline projection, initial
params via `solvePnP` + cubic slopes [0,0] (`src/page_dewarp/solve.py:get_default_params`), Powell minimization of reprojection SSE
(`optimise.py:optimise_params`, `keypoints.py:project_keypoints`), cubic sheet z as cubic in x, project grid, remap + threshold
(`image.py:WarpedImage`, `RemappedImage`). https://github.com/lmmx/page-dewarp, MIT. Reuse: borrow algorithm / invoke as
book-profile fallback; scipy Powell on downscaled image is CPU-light (A) but parameter count grows with spans, cap spans/keypoints
on Pi. Failures: sparse text, tables/graphics, vertical CJK (horizontal-LTR span assumption), narrow receipt column (few spans),
two-page gutter. Reprojection residual is the confidence signal.

Curvature gating (A): do not dewarp flat pages; UVDoc can introduce warp. Evidence: edge curvature (gradient-snap points, line vs
quadratic fit, max deviation/edge length >0.5-1% = curl); text-baseline curvature (OCR boxes grouped to lines, systematic bow);
UVDoc grid deviation from best-fit homography grid, Jacobian anisotropy; gutter shadow gradient; mask-vs-quad IoU low but mask
convex-ish. Policy: perspective-only default; UVDoc if curvature high; compare both by line straightness + OCR confidence; keep
loser as derivative, record choice. Book profile lowers threshold, receipt/form raises it. Page 5 is the receipt test case.

### 2.3 Enhancement

Classical illumination division (PoC-proven V on the seven, design A): model I = R*L. Estimate L per channel: downscale 16-32x,
morphological closing / max-filter (paper is bright) or large-kernel Gaussian/median, upscale smooth; output clip(I / max(L,eps) *
target_paper). Variants: divide in linear RGB (undo sRGB gamma) for color fidelity; estimate L from luminance only, apply ratio to
all channels to preserve hue/stamps; clamp gain 0.7-1.6 against amplifying shadow noise; mask to page interior, feather edges.
Failures: large dark graphics bias L (halos), colored paper, specular glare (clipped 255 unrecoverable), sharp shadow edge (L too
smooth leaves residual, too sharp erases text). Benchmark: blank-region background std, text contrast, OCR CER, color delta-E on
stamp/logo patches vs original.

GC-Net/GCDRNet (V): GC-Net predicts per-pixel multiplicative shading map, division correction; DR-Net consumes 6-channel [original;
corrected] and restores detail. Input padded to multiple of 32. Full model ~0.6 GiB/MP GPU claim; weights ~110 MB PyTorch / ~21 MB
ONNX both nets (sdcb port). https://github.com/ZZZHANG-jx/GCDRNet, https://github.com/sdcb/SimdGcdrNet, paper DOI
10.1109/TAI.2023.3321257, RealDAE 600 paired images. License amber (V): upstream MIT code, weights license not in LICENSE; author
clarification
+ sdcb Models package MIT vs other wrappers unspecified. Pin provenance + clarification evidence before shipping. Pi candidate (A):
GC-Net only, shading predicted at <=1024 px, upsampled, divide full-res (shading is low-frequency); reject DR-Net on Pi (detail
restoration = hallucination risk
+ cost). Failures: over-whitening colored paper/stamps, faint pencil/carbon, glare.

White balance/levels/CLAHE (A): paper white from bright low-saturation percentile inside quad (95th pct per channel), von Kries
gains clamped 0.8-1.25; gray-world fallback only (fails colored documents). Levels: black point text percentile, white point paper
percentile, gamma 0.9-1.1; archival variant milder. CLAHE `cv2.createCLAHE` defaults (clipLimit 40, tiles 8x8) far too strong for
documents (V defaults, https://docs.opencv.org/4.14.0/d6/db6/classcv_1_1CLAHE.html); use clipLimit 1.5-2.5 on LAB L channel only,
OCR derivative only, never archival; amplifies noise/JPEG blocks, halos at shadow edges.

Denoise/sharpen/order (A): bilateral d=5-9 sigmaColor 25-50, or `fastNlMeansDenoisingColored(h=3-6)` (V params
https://docs.opencv.org/4.14.0/d1/d79/group__photo__denoise.html) expensive full-res on Pi, <=2000 px or tiled, OCR variant only;
median 3x3 salt noise. Unsharp I + alpha(I - Gaussian(I, sigma 1-2)), alpha 0.5-1.0, small-diff threshold; sharpen after
resize/warp, before JPEG; overshoot halos hurt binarization. Pipeline order: orient -> rectify/dewarp in **one composed remap**
(homography+dewarp+deskew composed, single interpolation) -> illumination/WB -> denoise -> levels -> sharpen -> variants. Repeated
resampling blur is a self-inflicted wound.

Binarization (V mechanisms): Sauvola T(x,y)=m(1+k(s/R-1)), local mean/std in window w, R=128 8-bit, k 0.2-0.5 (0.34 common best);
`skimage.filters.threshold_sauvola(image, window_size=15, k=0.2)` integral images.
https://scikit-image.org/docs/stable/auto_examples/segmentation/plot_niblack_sauvola.html, source
https://github.com/scikit-image/scikit-image/blob/v0.19.2/skimage/filters/thresholding.py. Window scales with DPI/text: 2-3x
x-height, 25-51 at 300 dpi (A); too small hollow strokes, too large shadow leaks. Reimplement with `cv2.boxFilter` / integral image,
avoid skimage+scipy import weight (A). Wolf variant better low-contrast; ScanTailor uses Sauvola/Wolf, borrow choice not GPL code.
Otsu global between-class variance, fine after flattening, fails gradient/shadow. Tesseract internal thresholding: 0=Otsu,
1=Leptonica tiled Otsu, 2=Sauvola (window 0.33xDPI, k 0.34) (V). Adaptive Gaussian fast, halo/noise prone. Policy (A): B&W is a
derivative for OCR/print, never archival master; choose by OCR score among {gray, Otsu, Sauvola k=0.2/0.34} on sample page;
foreground fraction sanity 2-25%. Red stamps and faint thermal strokes are exactly what B&W drops: color archival variant is
mandatory (page 6).

Super-resolution risk (V/A): Intel text-image-super-resolution-0001, 1-channel, 1x1x360x640 -> 1x1x1080x1920 (x3), 0.003 MParams,
1.379 GFLOP, PSNR 20.318 dB, input [0,255] / output [0,1] quirk.
https://github.com/openvinotoolkit/open_model_zoo/blob/master/models/intel/text-image-super-resolution-0001/README.md.
Grayscale-only (stamps lost), fixed tile seams, speckles unmasked, invents stroke detail so OCR can read hallucinated characters
confidently, archival falsification. Only use: stroke-masked blend near dilated text mask, labelled derivative, OCR A/B must beat
Lanczos upscale on CER, never sole OCR input for totals without gray-original cross-check. General SR (Real-ESRGAN class) rejected
for fidelity.

## 3. Algorithms: OCR, layout, extraction

### 3.1 RapidOCR / PaddleOCR PP-OCRv6

Architecture (V): unified PPLCNetV4 backbone (MetaFormer: 3x3 depthwise token mixer + SE, channel mixer expand x2 GELU, RepDWConv).
Detection mode stride-2 stages to strides 4/8/16/32, RepLKFPN (DilatedReparamBlock 7x7 DW + dilated branches, 118K params), DB-style
probability map, DiceBCE+Focal training, aux heads P2/P3/P4. Recognition mode asymmetric stride (2,1) stages 3/4 preserves width,
height pool, EncoderWithLightSVTR (1x7 DW local + 1-2 transformer layers; small D=120 L=2, medium D=192 L=2), CTC head inference
(NRTR aux training only). Tiny recognition: no neck, reshape+FC, distilled. Tiers det/rec params: tiny 0.43M/1.1M, small 2.48M/5.2M,
medium 15.5M/19M (34.5M total). Small/medium: 50 languages single model incl. zh-Hans, zh-Hant, en, ja + 46 Latin; **tiny excludes
Japanese** (49 languages), never select tiny for ja. Vendor in-house: small det Hmean 84.1, rec acc 81.3, JP rec 88.2; medium
86.2/83.2/90.5. https://github.com/PaddlePaddle/PaddleOCR/blob/main/docs/version3.x/algorithm/PP-OCRv6/PP-OCRv6.en.md,
arXiv:2606.13108. License (V): PaddleOCR Apache-2.0; RapidOCR Apache-2.0 code and weights explicit in
`default_models.yaml`/`MODEL_LICENSES.md`. Vendor pinned ONNX + dict + SHA-256; model-hosting endpoints not trusted at runtime.

RapidOCR pipeline exact (V): entry `python/rapidocr/main.py:RapidOCR.run_ocr_steps()` -> `detect_and_crop()` -> `cls_and_rotate()`
-> `recognize_txt()`, optional resize within min/max side bounds, vertical padding for wide-short images.
https://github.com/RapidAI/RapidOCR/blob/main/python/rapidocr/main.py. Detection `python/rapidocr/ch_ppocr_det/utils.py`:
`DetPreProcess` (limit_side_len=736, limit_type=min, mean/std 0.5) resize min side >=736 (or max<=limit), dims multiple of 32,
normalize (x/255-0.5)/0.5 NCHW; `DBPostProcess(thresh=0.3, box_thresh=0.7, max_candidates=1000, unclip_ratio=2.0, score_mode=fast)`:
binarize prob>0.3, contours, minAreaRect mini-boxes (min side 3), box score mean prob in box, reject <0.7, unclip expand distance =
area*2.0/perimeter via pyclipper round joins, re-box, scale to original, clockwise order, clip, reject w/h<=3.
https://github.com/RapidAI/RapidOCR/blob/main/python/rapidocr/ch_ppocr_det/utils.py. Pi tuning (A): `limit_side_len` is the main
cost/accuracy knob; OCRmyPDF path caps ~2000 px (V, brief). Receipt small print: detect higher res, recognition crops from full-res
original. `box_thresh` 0.7 may drop faint thermal text, sweep 0.5/0.6/0.7; `unclip_ratio` 2.0 can merge adjacent receipt lines,
sweep 1.5. Crop: `get_rotate_crop_image` perspective-crops each quad to a horizontal strip.

Classification (V): PP-OCRv6 has **no cls model**; reuse the bundled PP-OCRv4 cls
(`ch_ppocr_mobile_v2.0_cls_mobile.onnx`, RapidOCR registry `onnx/PP-OCRv4/cls`; U0.4 verified
the artifact provenance -- earlier text here mislabelled it PP-OCRv5 PP-LCNet), labels
0/180, rotate crop 180 iff label 180 and score > cls_thresh (default 0.9); sort by aspect, batch 6.
`python/rapidocr/ch_ppocr_cls/main.py:TextClassifier`.
https://github.com/RapidAI/RapidOCR/blob/main/python/rapidocr/ch_ppocr_cls/main.py. Only fixes 180-degree line flips, not page
orientation or vertical text. Page orientation solved before detection: EXIF + OSD + quad aspect + trial OCR (A). OCRmyPDF's
RapidOCR engine disables the built-in line classifier (misidentifies upright Latin/Cyrillic) and does page orientation via text-box
aspect + PP-LCNet document-orientation model or recognition voting (V, brief research).

Recognition (V): `python/rapidocr/ch_ppocr_rec/main.py:TextRecognizer`, sort crops by aspect, batch `rec_batch_num=6`,
`rec_img_shape=[3,48,320]` base with width expanding to batch max aspect, height 48, normalize +/-0.5, zero-pad;
`python/rapidocr/ch_ppocr_rec/utils.py:CTCLabelDecode`: argmax + max prob per timestep, collapse repeats, remove blank(0), line
confidence = mean of kept timestep max-probs, optional word boxes from timestep columns. Model registry
`python/rapidocr/default_models.yaml` (PP-OCRv6 det/rec tiny/small/medium `multi`, aliases ja->japan, zh->ch),
`python/rapidocr/utils/typings.py`. Confidence flaw (A): mean max-prob uncalibrated, length/dict dependent, no language model;
calibrate per language/profile (isotonic/Platt), also emit min-char prob and, if raw logits available, entropy. Argmax path discards
distribution; consider raw session output for confidence.

Pi resources: ~1.2 GB RAM/worker via OCRmyPDF at 2000 px, ~2 GB at 4000 px, ~4x Tesseract CPU (V, brief) -> 1 worker, cap threads,
recognition batch 4-6. Standalone RapidOCR on cropped rectified page likely less (A), measure RSS. Medium tier (34.5M params)
probably Pi-feasible offline batch; small default. Failures: vertical Japanese (horizontal det/rec assumption), ruby/furigana,
handwriting, dense tables (det merges cells), dotted leaders, low-contrast thermal, rotated stamps, mixed scripts per line, digit
confusions (0/O, 1/l, 5/S) needing constrained re-recognition/validation (§3.5).

### 3.2 OCRmyPDF orchestration

Mechanism (V): pluggy hooks `src/ocrmypdf/pluginspec.py`: `get_ocr_engine()` firstresult, `filter_ocr_image(page, image)` (OCR sees
this; may resize, preserve aspect + DPI), `filter_page_image`, `filter_pdf_page`, `generate_pdfa(...)`. `OcrEngine` ABC:
`version()`, `creator_tag()`, `languages()`, `get_orientation()` -> OrientationConfidence (angle 0/90/180/270, conf 0-15),
`get_deskew()` degrees, `generate_hocr()`, `generate_pdf()` (text-only PDF exact page size, grafted). Engines must not add own
parallelism; OCRmyPDF parallelizes pages. https://github.com/ocrmypdf/OCRmyPDF/blob/main/src/ocrmypdf/pluginspec.py. Built-ins:
`src/ocrmypdf/builtin_plugins/tesseract_ocr.py:TesseractOcrEngine`, `src/ocrmypdf/builtin_plugins/rapidocr_ocr.py`, engine modules
`src/ocrmypdf/rapidocr/{engine,models,languages,layout,words,output,geometry,orientation,ink,stacks}.py` (RapidOCR engine new 17.14,
model-dir/pre-download 17.15; subclass `RapidOcrEngine.detection_image(page, options)` to show detector a prepared copy, lines
fitted to original ink). RapidOCR engine details (V): thread-local RapidOCR instances, ORT threads constrained to 1 (OCRmyPDF owns
parallelism), skew from text-line baseline angles, detection quads reconstructed to PAGE/PARAGRAPH/LINE/WORD tree, word splitting
proportional to character lengths, hOCR serialization, stack splitting for narrow table columns merged into tall boxes with ink-run
analysis and cell re-recognition, one recognition model loaded at a time (combined languages must share script model), fpdf2
renderer only for RapidOCR (sandwich renderer rejected). https://ocrmypdf.readthedocs.io/en/stable/plugins.html. Pipeline: rasterize
-> orientation -> deskew (Pillow rotate bicubic white fill) -> clean -> OCR -> graft text -> PDF/A (speculative internal or
Ghostscript) -> optimize. License MPL-2.0 (V); Ghostscript AGPL subprocess decision stands (brief).

Pi policy (A): invoke subprocess, `--jobs 1` for RapidOCR, pre-pinned offline models (script models may download dynamically
upstream; deployment must pre-download and run offline), sidecar text + hOCR/JSON; worker owns scan enhancement before, OCRmyPDF
owns searchable-PDF/PDF-A assembly; do not let it re-deskew/re-clean rectified pages blindly, A/B the flags. Passwords/paths argv
hygiene, timeout + process-group kill, version manifest captured.

### 3.3 Tesseract LSTM / page segmentation

(V): OEM 0 legacy, 1 LSTM only, 2 both, 3 default; PSM 0 OSD only, 1 auto+OSD, 3 auto default, 4 single column variable sizes, 5
uniform vertical block, 6 uniform block, 7 single line, 8 single word, 11 sparse, 13 raw line. tessdata_fast/best LSTM-only; best
slower/better; legacy in tessdata. Languages incl. jpn, jpn_vert, chi_sim/chi_tra + vert, script models
Japanese/Japanese_vert/HanS/HanT. TSV level/page/block/par/line/word + bbox + conf 0-100; hOCR boxes+conf, char boxes approximated
under LSTM. Thresholding §2.3; invert retry below mean conf 0.7; LSTM beam search `lstm_use_matrix=1`, rating coefficient 5 affects
confidence scale. Code pointers: `src/ccmain/tesseractclass.cpp`, `src/lstm/lstmrecognizer.cpp` (`LSTMRecognizer::RecognizeLine`),
`include/tesseract/publictypes.h` (PageSegMode). https://github.com/tesseract-ocr/tesseract/blob/main/doc/tesseract.1.asc,
https://tesseract-ocr.github.io/tessdoc/Command-Line-Usage.html. License Apache-2.0 code + traineddata (V). Pi: tiny, fast, NEON;
fallback, orientation/ deskew oracle, numeric/English cross-check, vertical Japanese trial (`jpn_vert` + PSM 5) where RapidOCR weak
(A). Failures: CJK segmentation/ reading order, tables, small print, no auto language detect (route explicitly), confidence
incomparable to RapidOCR. Receipt profile (A): PSM 6 vs 4 vs 3 A/B, `--oem 1`, dpi hint 300, preserve-interword-spaces for column
alignment.

### 3.4 Layout: Docling/TableFormer, MinerU, Marker/Surya

Docling (V): MIT code, model licenses separate. Layout Heron = RT-DETRv2 object detection, 17 classes (Caption, Footnote, Formula,
List-item, Page-footer/header, Picture, Section-header, Table, Text, Title, Document Index, Code, Checkbox +/-, Form, Key-Value
Region); Egret variants larger; only Heron supports ONNXRuntime per model catalog. Code:
`docling/models/stages/layout/layout_object_detection_model.py`, `docling/datamodel/pipeline_options.py`
(`LayoutObjectDetectionOptions`, `TableStructureOptions`, `TableStructureV2Options`, `OcrOptions`),
`docling/models/stages/reading_order/readingorder_model.py:ReadingOrderModel`.
https://huggingface.co/docling-project/docling-layout-heron. TableFormer:
`docling/models/stages/table_structure/table_structure_model.py:TableStructureModel` using
`docling_ibm_models.tableformer.data_management.tf_predictor.TFPredictor`; ResNet-18 backbone 448x448 crop -> 28x28 features,
transformer structure decoder emits OTSL tokens, cell-bbox decoder uses cell-token hidden states as queries, postprocess matches
predicted cells to PDF/OCR text cells by IoU (no re-transcription, language-agnostic); borderless/spans/header hierarchy;
constraints <=1024 px, <=512 structure tokens; fast/accurate modes, cell matching option, scale 2.0 to 144 dpi.
https://arxiv.org/html/2203.01017v2. TableFormerV2 preview: EfficientNetV2-S+SE, ~52M FP32, 448x448, OTSL + cell boxes, Apache-2.0,
`docling/models/stages/table_structure/table_structure_model_v2.py:TableStructureModelV2`, `do_cell_matching=True` default (disable
if PDF cells span columns). https://huggingface.co/docling-project/TableFormerV2. Layout/TableFormer licenses CDLA-Permissive-2.0 +
Apache-2.0 (brief); optional VLM presets restricted, avoid. Pi: Torch footprint, peak RAM ~2.4-2.6 GB published OCR-off (2024, A
current); selective batch escalation only, feed RapidOCR boxes or disable OCR on born-digital, models pre-downloaded, prefer juju
bulk. Failures: layout crop errors propagate to TableFormer; narrow receipts (KV, not table) missegmented; Japanese vertical
unknown.

MinerU (V): pipeline backend DocLayout-YOLO layout + PaddleOCR + formula YOLOv8/UniMERNet + table RapidTable SLANet+ (wireless) /
UnetTable (wired if classifier wired or wireless conf<0.9), LayoutReader reading order optional, merge tables IoU>0.7,
nested/overlap filters >0.8. Files `mineru/backend/pipeline/{pipeline_analyze,batch_analyze,model_json_to_middle_json}.py`,
`mineru/model/table/rec/{slanet_plus,unet_table}/main.py` (verify at pin). Custom Apache-based license with additional terms; basic
tier ~0.8 GB models / 2 GB min RAM, standard 8 GB min (brief V). Selective: basic only on Pi, complex PDFs where Docling fails;
many-model startup/RAM churn is the cost.

Marker/Surya (V): Marker hybrid, pdftext embedded-text extraction + integrity/ script check, Indra ONNX layout/reading-order
(rf-detr ~20M), routes no_ocr / fast (Indra ONNX OCR, CPU default) / balanced (Surya 2.5 VLM for equations, complex tables, CJK,
scanned, garbled) / vllm. Code Apache-2.0, **weights modified OpenRAIL-M** (<$5M/non-competing). Surya 689M VLM OCR+layout+tables
HTML, Apache code / OpenRAIL weights, GPU throughput, Pi CPU minutes/page (A). https://github.com/datalab-to/marker,
https://github.com/datalab-to/surya. Only with explicit license acceptance; fast/no_ocr trial for born-digital layout;
balanced/Surya off-Pi escalation. Vendor bench claims do not transfer to receipts.

### 3.5 Reading order, tables, receipt KV, confidence calibration

Reading order (A on V basis): XY-cut recursive projection-profile valleys, split at largest white valley over thresholds, Manhattan
layouts only, skew/ border-noise sensitive, parameter sensitive
(https://www.dfki.de/fileadmin/user_upload/import/5012_Shafait-xycut-PAMI.pdf). Modern stack: layout blocks (Docling/MinerU) ->
XY-cut over block boxes -> column detection -> line grouping by y-overlap/baseline -> sort; captions/ footnotes by proximity;
headers/footers by position + cross-page repetition. Vertical Japanese: columns right-to-left, lines top-to-bottom, explicit
script/orientation branch, XY-cut axes swapped. Tables/KV regions excluded from prose order, emitted as structured nodes with bbox.
Benchmark: Kendall tau / pairwise order accuracy, block merge/split rate.

Tables (A): born-digital ruled -> pdfplumber lines/chars; scanned -> layout table crop -> TableFormer/MinerU; receipt item lists are
not generic tables: line-group + right-aligned amount-column detection (x-cluster of amounts), qty x price patterns. Validate
row/col counts, cell text coverage (OCR boxes assigned/total), numeric parse rate, totals reconciliation. Cells carry bbox + span +
confidence + source box ids; Markdown is a lossy derivative.

Receipt KV extraction, deterministic first (A): (1) lines from OCR boxes (y-cluster, x-sort), keep box ids/conf; (2) amount tokens
by currency/number regex, exclude dates/times/phones/IDs/percent, normalize full-width digits, commas, yen signs, tax markers
(tax-included/excluded, inner/outer tax in Japanese), labels for total/subtotal/consumption-tax/tendered/change/cash/card in
ja/zh/en; (3) candidate scoring: label strength + same-line/right-column amount + vertical position (totals lower region) + font
size (box height) + arithmetic consistency (subtotal+tax=total, sum items=subtotal, tendered-total=change, tax approx rate x taxable
with JP 8/10% dual rate and rounding modes); (4) date/time multiple formats, Reiwa era conversion, ambiguous slash dates flagged;
store name top lines + known-chain fuzzy dictionary; address/phone/invoice-registration (T+13 digits) regex; (5) every field
`{value, raw_text, bbox, box_ids, ocr_conf, rule_id, validation[]}`; conflicts to review, never silent overwrite. Payment fields
masked by policy; card digits never extracted into manifests/audit. LLM extraction, if used, client-side over this evidence with
verifier rules re-checking totals. Benchmark: field P/R/F1, exact-total accuracy, item-line F1, ja/zh/en labeled receipts, error
taxonomy OCR vs layout vs rule.

Confidence calibration (A): raw scores incomparable across engines (RapidOCR mean CTC prob, Tesseract 0-100, Docling detector score,
TableFormer token prob). Calibrate each on held-out corpus per profile/language; combine with validation signals (arithmetic,
dictionary, format). Report calibrated `confidence` + `raw_scores{}`. Abstain/review thresholds per field criticality: total/date
stricter than store name. Vertical CJK remains the largest uncovered capability across detection/recognition/layout (A risk).

## 4. Algorithms: PDF internals, forms, signatures, redaction

### 4.1 pikepdf/qpdf object model

Mechanism (V): `pikepdf.Object` wraps C++ `QPDFObjectHandle`, handle to in-memory or lazily-loaded file data. Scalars map to Python
(int/bool/None, Decimal for reals); `Array`, `Dictionary`, `Name` (hashes/compares as UTF-8 str, e.g. `obj.Type == '/Page'`),
`String` (`str()` text, `bytes()` raw), `Stream` (dictionary + payload), `Operator`, `InlineImage`.
https://pikepdf.readthedocs.io/en/stable/topics/objects.html, https://github.com/pikepdf/pikepdf/blob/master/src/pikepdf/objects.py.
Key APIs: `Pdf.open(path|stream, password=..., allow_overwriting_input=)` (lazy load; input must not mutate concurrently; overwrite
needs flag, makes private copy), `Pdf.new()`, `pdf.Root`, `pdf.pages[i]`, `pdf.attachments`, `pdf.acroform`, `pdf.open_metadata()`,
`pdf.open_outline(max_depth=15, strict=False)`, `Stream.read_bytes()` vs `read_raw_bytes()`,
`page.Contents.page_contents_coalesce()`, `pdf.remove_unreferenced_resources()`. `Pdf.save()` knobs are the
compression/linearization surface: `compress_streams`, `stream_decode_level`, `object_stream_mode` (preserve|disable|generate),
`linearize`, `qdf`, `normalize_content`, `recompress_flate`, `encryption`, `deterministic_id/static_id`,
`min_version/force_version`, `preserve_pdfa`. Reuse: embed in Python worker; pikepdf MPL-2.0, bundled qpdf Apache-2.0 (V); manylinux
aarch64 wheels (V); RAM approx object graph touched, lazy streams, Pi-friendliest structural engine (A). Failures: unknown-password
encryption, broken stream filters, huge object counts; lazy load means open-success is not all-objects-parse, validate by
traversal/check pass (A).

qpdf transforms (V): linearization rewrites first page + xref hints to front, slightly larger, pointless for local archival masters,
useful served derivatives. https://qpdf.readthedocs.io/en/stable/cli.html. Compression: decode generalized filters
(Flate/LZW/ASCII85/ASCIIHex), recompress Flate; `--recompress-flate` + `--compression-level=1..9` redoes Flate streams (slow);
`--object-streams=generate` packs small objects (PDF >=1.5), usually biggest structural win; `--decode-level=all` also decodes
DCTDecode. Image recompression: `--optimize-images` recompresses non-DCT images as JPEG only if smaller and above min
width/height/area; `--jpeg-quality` forces existing JPEGs too (generational loss). qpdf does not resample/downscale; DPI reduction
needs Ghostscript or extract->libvips->re-embed (A). JPEG-ing line art/text scans rings; gate by image class, never archival master.
QDF mode (`save(qdf=True)`): uncompressed normalized human-diffable output, substrate for structural diff/forensics and redaction
verification.

### 4.2 PDFium rendering/text (pypdfium2)

Mechanism (V): ctypes ABI binding to PDFium. `PdfDocument(input, password=None)`, file intact while open; `page.render(scale=dpi/72,
rotation, crop, may_draw_forms=True, draw_annots, grayscale, ...)` -> `PdfBitmap` (default BGR, alpha -> BGRA); `pdf.init_forms()`
required before form rendering. Text: `page.get_textpage()`, `PdfTextPage.get_text_bounded(l,b,r,t)` full Unicode PDF canvas units,
`count_chars()`, `count_rects()/get_rect(i)` char geometry, `search(text, match_case, match_whole_word)`; avoid `get_text_range`
(UCS-2 limited). No layout analysis; words/lines/reading order are caller's layer (pdfplumber/pdftext).
https://pypdfium2.readthedocs.io/en/stable/python_api.html, modules `pypdfium2/_helpers/{document,page,textpage}.py`. License
bindings BSD-3/Apache-2.0, PDFium BSD-style (V); aarch64 wheel ~3.8 MB (V). RAM math (A): A4 at 300 dpi approx 2480x3508x4 = 35 MB,
600 dpi 140 MB; render one page, stream out, cap dpi by job class. PDFium not thread-safe, serialize renders, parallelize across
processes only (V). Failures: `UserUnit` pages not exposed (scale wrong), huge MediaBox bitmap explosion (pre-check bbox area),
annotations/forms absent if flags/init missed. PyMuPDF rejected for core despite capability: AGPL (brief). Poppler/GPL invoke-only.

### 4.3 pdfcpu operations

Mechanism (V): pure-Go PDF processor. CLI groups: Document (validate/optimize/info/create/merge/split/trim/collect), Page
(insert/remove, rotate, nup, booklet, resize, poster, cut, crop, zoom, boxes), Content (watermark/stamp add|update|remove,
annotations list|remove, bookmarks list|export|import|remove, pagemode/pagelayout/viewerpref), Form (list|remove|
lock|unlock|reset|export|fill|multifill via JSON/CSV). n-up/booklet: pages become Form XObjects placed by matrix; booklet imposes
signature order. Watermark behind content, stamp in front, removable as optional-content/ artifact (reliable only for pdfcpu-added
marks, A). Pointers: https://pdfcpu.io/getting_started/usage/, https://github.com/pdfcpu/pdfcpu/blob/v0.12.0/pkg/cli/cmd.go
(`NUpCommand`, `BookletCommand`, `AddWatermarksCommand`, `FillFormCommand`, `MultiFillFormCommand`) dispatching to `pkg/api`;
`pkg/pdfcpu/{doc,nup,booklet,stamp}.go`. Reuse: invoke binary (static Go, ARM64 trivial A, crash isolation) over vendoring as
library; Apache-2.0 (V). Failures: strict validator rejects files qpdf repairs; form appearance generation basic/Latin-centric (A);
local images in create/form confined to `conf.LocalImageRoot` (CLI defaults cwd), set explicitly in worker (V).

### 4.4 PDF/A: conversion is not validation

Four distinct roles (V):

| Tool | Role | Mechanism |
|---|---|---|
| `pikepdf.pdfa` | repair+validate, allowlist, 1b/2b/3b only | `prepare()` structural/metadata repairs, `check()` predicts written-file verdict (models qpdf writer), `save()` temp-write/reopen/validate bytes/atomic move, `validate_written()`. Verdicts pass/fail/not_checked; unknown constructs not_checked, never guessed. Rule IDs are veraPDF's. Not a converter: no colour conversion, font embedding/subsetting, transparency flattening. https://pikepdf.readthedocs.io/en/stable/topics/pdfa.html |
| OCRmyPDF | orchestrator | Speculative conversion: sRGB OutputIntent, drop image `/Interpolate`, remove hidden/non-viewable annots + Print flag rest, `/CIDSet` (A-1), strip disallowed XMP, add pdfaid; validate `pikepdf.pdfa`; pass skips Ghostscript. `--output-type auto|pdfa|pdfa-1|2|3|pdf`, `--pdfa-backend auto|internal|ghostscript`. Refuses to corrupt non-embedded CID text layers. https://ocrmypdf.readthedocs.io/en/stable/advanced.html, `src/ocrmypdf/pdfa.py` |
| Ghostscript pdfwrite | true converter | Full re-distill `-sDEVICE=pdfwrite -dPDFA=1|2|3 -sColorConversionStrategy=...` + `PDFA_def.ps` ICC, `-dPDFACompatibilityPolicy=0|1|2`. Re-encodes images, converts colour, embeds/subsets fonts, flattens A-1 transparency. AGPL subprocess decision. |
| veraPDF | reference validator only | Java CLI/library, all PDF/A parts/levels + PDF/UA, `--flavour 3b --format xml|json|text`, flavour 0 detect from XMP. Dual GPLv3+/MPLv2+, profiles CC BY 4.0. linux/arm64 Docker images in 1.30.4. https://docs.verapdf.org/, `core/src/main/java/org/verapdf/pdfa/flavours/PDFAFlavour.java`, `.../validation/validators/BaseValidator.java` |

Design consequence (A): default OCRmyPDF speculative / `pikepdf.pdfa.save()` (no AGPL, no JVM, JPEG passthrough); Ghostscript
explicit fallback when fonts/colour/transparency need real conversion; veraPDF occasional/CI gate, not per-job Pi (JVM RAM/startup).
Failures: not_checked treated as pass, XMP pdfaid claiming conformance bytes lack, A-1 transparency, Ghostscript silent font
substitution. Benchmark: corpus x {speculative, Ghostscript} x veraPDF agreement, pikepdf false-not_checked rate.

### 4.5 Annotations, attachments, bookmarks, compare

Annotations (V/A): page `/Annots` dicts (`/Subtype`, `/Rect`, `/AP`, `/F` NoView/Print/Hidden, `/A`, `/Contents`);
`pdf.flatten_annotations(mode= 'all|screen|print')` burns appearances (screen skips NoView, print only Print-flagged); pdfcpu
`annotations list|remove`. Trap: annot without `/AP` renders differently per viewer; flattening loses link/action semantics.
Attachments (V): `pdf.attachments` over `/Root/Names/EmbeddedFiles`, PDF 2.0 `/AF` associated files. Bookmarks (V):
`pdf.open_outline()`/`OutlineItem`, `strict=False` repairs; pdfcpu bookmarks JSON round-trip is the better MCP interchange shape
(A). Compare layers (A): structural QDF-normalized object diff (metadata/attachment/form changes, noisy on producer differences);
text/geometry char-rect sequence diff (content edits, blind to images); render/perceptual SSIM global+tile percentiles (reference
design pdf-perceptual-compare, pypdfium2 render, diff artifacts, https://pypi.org/project/pdf-perceptual-compare/);
form/signature-aware field diff + pyHanko diff policy. Ship text+render as `document_compare` page verdicts + diff artifacts;
structural for forensics. Seeded-edit corpus benchmark: text change, image swap, annot add, metadata-only.

### 4.6 Forms: AcroForm, appearances, CJK, XFA, flat forms

AcroForm tree (V/A): `/Root/AcroForm` `/Fields`, `/DA`, `/DR`, `/NeedAppearances`, `/SigFlags`, `/XFA`; fields tree via `/Kids`,
fully-qualified name dot-joined `/T` segments, inheritable `/FT` (Tx/Btn/Ch/Sig), `/Ff`, `/DA`, `/Q`, `/V`, `/DV` resolve up
`/Parent`; terminal field usually merged with widget annot (`/Subtype /Widget`, `/Rect`, `/AP`); one field, multiple widget
placements. pikepdf: `pdf.acroform`, high-level `pikepdf.form.Form(pdf, generate_appearances=None, ignore_max_length=False)`,
`items()`; limitations duplicate names fail, no signatures/password/rich-text, multiselect as single-select.
https://pikepdf.readthedocs.io/en/stable/api/form.html, https://pikepdf.readthedocs.io/en/stable/topics/interactive_forms.html.
pdfcpu form export JSON is a good MCP inspect/fill shape (A). Failures: orphan widgets not in `/Fields`, `/T` collisions, Btn value
is appearance-state name (`/AS`, `/AP/N` `/Yes`/`/Off`) not boolean, choice `/Opt` export vs display, MaxLen/comb/multiline flags.

Appearance streams (V): `/V` alone does not render; widget `/AP/N` Form XObject draws value. `/NeedAppearances=true` delegates to
viewer (Acrobat fine, blank in many renderers/print). `pikepdf.form.DefaultAppearanceStreamGenerator` (qpdf C++):
ASCII/WinAnsi/MacRoman only, no multiline, no auto-size, ignores quadding. `ExtendedAppearanceStreamGenerator` (Python):
multiline+wrap, comb, still ignores quadding. Custom `AppearanceStreamGenerator` subclass (`generate_text(field)`,
`generate_choice(field)`) is the extension point; `pdf.generate_appearance_streams()`, then `pdf.flatten_annotations()`. Consequence
(A): **CJK fill cannot use either built-in generator**; custom generator or overlay-flatten is mandatory, not an optimization.

CJK embedding/subsetting (V mechanism, pyHanko reference): Type0 composite font `/Subtype /Type0`, `/Encoding /Identity-H`,
`/DescendantFonts [CIDFont]`, `/ToUnicode` CMap (required extraction/search/PDF-A), CIDFontType0 (CFF) or CIDFontType2 (TrueType),
`/CIDSystemInfo`, `/W` widths, `/DW`, `/FontDescriptor` `/FontFile3` or `/FontFile2`, subset tag `ABCDEF+FontName`. fontTools
`subset.Subsetter`, `populate(gids=|text=)`, pyHanko `GlyphAccumulator.feed_string()`/`prepare_write()`,
`Options(layout_closure=False)`, `retain_gids=True` for non-CFF Identity fonts; CID-keyed CFF (typical CJK) subsets compactly.
Subsetting destructive in memory, reload per document. Pointers:
https://github.com/MatthiasValvekens/pyHanko/blob/48a001e6/pyhanko/pdf_utils/font/opentype.py (`_build_type0_font_from_cidfont`,
`CIDFont`, `CIDFontType0.set_font_file`), https://github.com/fonttools/fonttools/blob/main/Lib/fontTools/subset/__init__.py. Reuse
(A): borrow pyHanko font-engine design (MIT) or pyHanko wholesale for stamp/signature appearances; AcroForm custom generator emits
appearance stream referencing embedded Type0 font in `/DR`, text as 2-byte CIDs. Font: Noto Sans CJK (OFL) subset per document, KBs
vs 10-20 MB full (A). Failures: vertical text Identity-V/`/W2`, ruby/combining, missing glyph .notdef (validate coverage before
fill, report unmapped), absent ToUnicode = unsearchable + PDF/A-U fail.

XFA (V): `/AcroForm/XFA` stream/array XML packets, Adobe-proprietary dynamic layout; pikepdf does not support, stripping usually
leaves blank error page. Policy detect-and-report (`has_xfa`, packet names/sizes), never strip silently, never claim fill; hybrid
XFA+AcroForm fill may be overwritten by XFA datasets in Acrobat (A). Flattening (V/A): generate appearances, `flatten_annotations`
merges widget `/AP` into content, removes widgets/fields, irreversible; never flatten signatures (invalidates), exclude Sig fields
with warning; keep filled-unflattened sibling artifact.

Overlay transforms (A, spec mechanics): PDF user space bottom-left, 1/72in x `/UserUnit`, visible CropBox intersect MediaBox,
`/Rotate` display rotation, widget `/Rect` unrotated user space; image/OCR space top-left pixels. `pdf_x = crop_x0 + px/dpi*72`,
`pdf_y = crop_y1 - py/dpi*72`, then rotation matrix. Overlay content stream/Form XObject wrapped `q ... cm ... Q`, respect existing
stream state. Flat-form registration (A): template render + field boxes normalized + anchors; new scan rectified by scanner
pipeline, similarity/ affine alignment via SIFT/ORB restricted small rotation/scale or OCR anchor-word least squares; residual RMS <
threshold (e.g. 2pt) else abstain to review overlay; draw values with subset font or emit AcroForm widgets. Failures: photocopy
scaling 98-102%, skew, template version drift (anchor text mismatch hard-fails). Benchmark placement error pt, abstention precision.

Render-back validation (A, mandatory): re-open assert `/V` round-trip; render pypdfium2 `may_draw_forms=True` + `init_forms()`
150-200 dpi; OCR/text-extract filled regions vs intended values (encoding/.notdef/clipping); ink coverage inside each widget Rect,
no overflow; PDF/A check if archival. Failure flags artifact, never silent ship. Only trustworthy proof CJK appearance worked.

### 4.7 Signatures/PAdES and key custody

Mechanism (V): signature `/V` dict `/ByteRange` (all bytes except `/Contents`)
+ `/Contents` DER CMS SignedData; ByteRange inside signed data means CMS size estimated ahead; signing is incremental update,
original bytes untouched. pyHanko API: `signers.SimpleSigner.load(key, cert, ca_chain, passphrase)` / `load_pkcs12`,
`IncrementalPdfFileWriter`, `signers.sign_pdf(writer, PdfSignatureMetadata(field_name=...), signer=...)`, `PdfSigner(meta, signer,
timestamper, stamp_style)`; `Signer` abstraction `SimpleSigner` vs `PKCS11Signer` is the custody seam. PAdES B-B/B-T/B-LT/B-LTA,
RFC3161 timestamps, DSS/LTV, multiple signatures incremental. Verification: `EmbeddedPdfSignature`,
`async_validate_pdf_signature(...)` -> `PdfSignatureStatus`, AdES `pyhanko.sign.validation.ades.ades_basic_validation()` /
`ades_lta_validation()` (ETSI EN 319 102-1), trust/revocation/diff policy. Pointers:
https://docs.pyhanko.eu/en/stable/lib-guide/signing.html,
https://docs.pyhanko.eu/en/stable/lib-guide/validation/ades-validation.html, `pyhanko/sign/signers/pdf_signer.py`,
`pyhanko/sign/fields.py`, `pyhanko/sign/validation/ades.py`. MIT (V), pure Python ARM64 trivial (A). Custody (A): private key on Pi
= signing oracle if worker compromised; MCP tool never accepts raw key/passphrase as argument (logged/relayed). Ranked: (1)
verify-only Pi, sign elsewhere (default); (2) PKCS#11 token/HSM, PIN separate channel, per-sign approval; (3) encrypted PKCS#12 in
worker secret store, passphrase injected at job start, zeroized after, weakest, document as such. TSA/OCSP/CRL need network; worker
network-none means LT/LTA needs deliberate egress exception or pre-fetched validation material. Benchmark sign/verify round-trip,
tamper cases (byte flip, appended page, post-sign field change) diff verdicts, Poppler `pdfsig` invoke-only cross-check.

### 4.8 Redaction and sanitization

Why structural redaction is hard (V): pikepdf upstream: cannot reliably redact text/images, neither can any purely programmatic
file-structure tool. Text split across operators, hidden by clipping/white rect/off-page, duplicated in invisible OCR layer, search
index, thumbnails, Form XObjects, alternate representations. https://pikepdf.readthedocs.io/en/stable/topics/sanitize.html. Real
content-stream redactor (A) must parse page + Form XObjects/patterns/Type3/ annot appearances recursively, track CTM/clipping/text
state/render mode incl. invisible Tr 3, glyph device bboxes, delete/replace intersecting glyphs rewriting Tj/TJ + shifts, remove
intersecting images/vector/shadings, purge unreferenced resources/fonts (subset fonts leak used-letter set, V), annots, metadata,
outline text, structure `/Alt`/`/ActualText`, optional-content layers. Every missed channel leaks. Glyph-position leak (V): correct
removal leaks redacted width via neighbour shifts; rasterization reduces, not eliminates (~8 bits at 300 dpi study). Widen boxes
word/line granularity, quantize edges, document residual leak. https://arxiv.org/html/2206.02285v3.

Default rasterize-and-rebuild (A): render 300 dpi (annots/forms as visible), burn filled rects expanded >=2-3pt full line height,
rebuild from images, re-OCR after redaction for fresh text layer (OCRmyPDF `--force-ocr` rasterize+ re-OCR discards
JS/attachments/forms/annots/hidden text, V), fresh metadata, no outline/attachments/layers. Costs vector sharpness/size/OCR errors;
leak surface collapses to pixels + width leak. **Black-box overlay on original bytes is never redaction.** Hybrid structural only
with dedicated engine + §verification; rasterize is fallback and oracle. Preview-then-apply: preview artifact first, apply only on
confirmed scope (twoer pattern, §6.2).

`pikepdf.sanitize` targeted helpers (V, https://pikepdf.readthedocs.io/en/stable/api/sanitize.html): `remove_javascript`,
`remove_attachments`, `remove_external_access` (URI/Launch/GoToR/GoToE/SubmitForm/ImportData), `remove_thumbnails`,
`remove_search_index`, `remove_multimedia`, `remove_web_capture`, `remove_private_app_data`, `remove_collection`, fluent
`Sanitizer()...apply(pdf)`. Idempotent; leaves content/geometry/metadata (scrub metadata separately). Deliberately not offered:
strip XFA (destroys doc), strip all annots/AcroForm, erase `/ID`. Hidden-text/layer removal not in sanitize; needs content analysis
(Tr 3, OCG off-layers, white-on-white, off-CropBox) or rasterize (A).

Verification battery (A): text extraction >=2 engines search redacted strings
+ normalized variants; QDF dump + raw strings grep plaintext and UTF-16BE; object inventory no
attachments/JS/actions/layers/thumbnails/search-index, metadata allowlist; render diff outside masks approx identical (SSIM), inside
solid fill; OCR output absent terms; font audit. Report each check in provenance; redaction without verification report is
unfinished; residue fails closed, no artifact labelled clean. Failures: incremental-update remnants (full rewrite required),
linearized hints, nested attachment PDFs, `/ActualText` divergence, OCR regenerated from pre-redaction image (ordering bug), wrong
coordinate space (rotation/CropBox), semi-transparent fill, JPEG edge glyph fragments (expand margin, fill before compression).

## 5. Algorithms: image processing and stitching

### 5.1 libvips pipeline

Mechanism (V): demand-driven partial images, operation graph nodes with start/generate/stop, sink pulls tiles/scanline buffers, each
thread runs whole pipeline per tile, intermediates fit L2, ~4 locks/tile regardless of pipeline length; operation cache identical
op+args (default last 100, `vips_cache_set_max/max_mem/max_files`), side-effect `draw_*` invalidate; ~300 GObject ops, introspected
bindings. https://www.libvips.org/API/current/how-it-works.html. pyvips: `Image.new_from_file/new_from_memory/new_from_array`,
methods crop/ resize/composite/join/arrayjoin/mosaic/merge/embed/flatten/colourspace/ autorot/thumbnail,
`write_to_file/write_to_buffer`, `Operation.call` escape hatch, metadata get/set/remove, ICC colour management.
https://libvips.github.io/pyvips/vimage.html. Role (A): final composite/join aligned tiles streaming (RAM tile rows, not canvas),
resize/thumbnail, format conversion, PDF page-image extraction. License libvips LGPL-2.1+ dynamic link, pyvips MIT (V). Pi: best
citizen for tall receipt canvas; cap cache mem + `VIPS_CONCURRENCY` leaving RAM for OpenCV (A). Binary pyvips supports ARM but may
lack PDF/OpenSlide features; container pins system libvips/features. Failures: random-access ops force materialization; ImageMagick
loader disable for untrusted input (V brief); ICC ignored -> colour surprises. Benchmark 20k-px tall composite RSS vs Pillow/OpenCV
whole-canvas.

### 5.2 Features, RANSAC, ECC, seams

Detectors (V): `cv.SIFT_create()` float `NORM_L2` (patent expired, main OpenCV, verify build), `cv.ORB_create(n)` binary
`NORM_HAMMING` fastest rotation/scale limited, `cv.AKAZE_create()` binary MLDB `NORM_HAMMING` good text/document compromise (A).
Reference matcher https://github.com/opencv/opencv/blob/4.x/samples/python/find_obj.py (`init_feature`, `filter_matches` Lowe ratio
0.75, `knnMatch(k=2)`). Matching (A): BFMatcher knn + Lowe 0.7-0.8 + cross-check, FLANN for large sets, restrict matches to expected
overlap band for documents. Estimation: `cv.findHomography(src,dst,cv.RANSAC,ransacReprojThreshold=3-5,maxIters=2000,
confidence=0.995)`, `cv.USAC_MAGSAC` degenerate handling, `estimateAffine2D`/`estimateAffinePartial2D` similarity preferred flat
documents (fewer DoF, less text warp). Gate inlier count/ratio, reprojection RMS, transform plausibility (scale 0.9-1.1, small
rotation receipts) else abstain. Failures: repetitive text lines periodic false matches offset one line; blank overlap unmatchable
(require 15-30% overlap with content); blur/ glare kills descriptors.

ECC (V): `cv.findTransformECC(template, input, warpMatrix, motionType, criteria, inputMask, gaussFiltSize=5)`, area-based enhanced
correlation coefficient invariant to contrast/brightness affine change; TRANSLATION/ EUCLIDEAN/AFFINE/HOMOGRAPHY; warp
`WARP_INVERSE_MAP`. https://docs.opencv.org/4.14.0/dc/d6b/group__video__track.html. Role (A): sub-pixel refinement after
feature/phase-correlation coarse alignment, downscaled overlap band, grayscale, paper mask; needs rough init; throws
non-convergence, catch keep coarse; pyramid wrapper own code.

Seams/blending (V): OpenCV detail `GraphCutSeamFinder` (COST_COLOR/ COST_COLOR_GRAD), `DpSeamFinder`, `VoronoiSeamFinder`,
`NoSeamFinder`; `FeatherBlender(sharpness=0.02)`, `MultiBandBlender` Laplacian pyramid; headers
`opencv2/stitching/detail/{seam_finders,blenders}.hpp`, Python `cv.detail.*`.
https://docs.opencv.org/4.14.0/d9/d46/group__stitching__blend.html. Document choice (A): DP seam cost gradient magnitude + ink
darkness constrained near overlap centre hides in blank paper between lines, beats graph-cut colour cost on white paper; feather
10-30 px; multiband ghosts text if alignment imperfect, photo panoramas only. Per-tile white-point normalization beats generic gain
compensation on paper.

### 5.3 OpenCV Stitcher modes, Hugin

Defaults (V, https://github.com/opencv/opencv/blob/4.x/modules/stitching/src/stitcher.cpp `Stitcher::create`, `matchImages`,
`estimateCameraParams`, `composePanorama`; header `modules/stitching/include/opencv2/stitching.hpp`; seam finders
`modules/stitching/src/seam_finders.cpp`): common registration 0.6MP, seam 0.1MP, compositing original, pano confidence thresh 1,
`GraphCutSeamFinder(COST_COLOR)`, `FeatherBlender`, ORB features. PANORAMA: `HomographyBasedEstimator`, wave correction horiz,
`BestOf2NearestMatcher`, `BundleAdjusterRay`, `SphericalWarper`, `BlocksGainCompensator`. SCANS: `AffineBasedEstimator`, no wave
correction, `AffineBestOf2NearestMatcher`, `BundleAdjusterAffinePartial`, `AffineWarper`, `NoExposureCompensator`. Reuse (A): SCANS
baseline/oracle only; opaque status codes, whole-canvas RAM, no ordering/overlap priors; custom constrained stitcher is the product.
Do not mix affine/homography model classes (V). Hugin/libpano (V): `.pto` toolchain `pto_gen` -> `cpfind` -> `cpclean` -> `linefind`
-> `autooptimiser` -> `pano_modify` -> `nona` remap -> `enblend`/`enfuse`, `hugin_executor`;
https://hugin.sourceforge.io/docs/manual/Hugin.html. Invoke-only hard-panorama fallback, GPL-2.0+; camera/projection model fights
flat-document geometry, TIFF intermediates heavy Pi (A). Skip unless panorama scope confirmed.

Constrained long-receipt stitcher, build target (A): ordered tiles assumed (capture order = document order, verify overlap scores);
rectify each tile; normalize white point/scale common width; pairwise consecutive overlap band only: phase correlation/template
coarse dy, AKAZE/SIFT + `estimateAffinePartial2D` constrained (dy>0, |dx| small, scale approx 1, |theta|<3 degrees), ECC refine;
global pose chain drift check, loop closure if first/last overlap; DP seam blank rows; libvips streaming composite tall canvas,
height guard <=100k px else segment pages. Outputs stitched image + per-seam confidence/residuals + review overlay on abstention.
Failures curl/shadow seam, repeated-line offset-by-one, blank overlap, width change mid-receipt. Benchmark ground-truth seams, seam
RMS px, ghosting rate, abstention P/R, RSS/time per tile Pi.

### 5.4 Perceptual hashing, dedup, metadata, formats

ImageHash (V): `phash` grayscale 32x32 DCT 8x8 low-freq vs median, `dhash` 9x8 horizontal gradient, `average_hash`, `whash`,
`colorhash` HSV position-blind, crop-resistant variant; Hamming distance similarity.
https://github.com/JohannesBuchner/imagehash/blob/master/imagehash/__init__.py. Role (A): SHA-256 exact dedup first (artifact
identity); phash64+dhash64 near-dup candidate generation, BK-tree/LSH bucketing corpus scale, confirm by feature-match/SSIM before
declaring dup. Normalize first: EXIF autorot, alpha on white, rectify if available; raw-photo hash is not scan hash. Rotation/
crop/mirror weaknesses; deterministic unkeyed, not security mechanism. Threshold collection-specific, false merge = data loss, bias
conservative; receipt labels need OCR field tuple + template similarity (§1.2). License BSD-2 verify at pin (A); trivial Pi cost.

Metadata (V): ExifTool Perl dual Artistic/GPL, EXIF/IPTC/XMP/ICC/MakerNotes JPEG/TIFF/WebP/HEIF/AVIF/PDF/PNG, `-stay_open` batch,
arg-files EXIF<->XMP. https://github.com/exiftool/exiftool. Invoke subprocess, write copy never in place, strip GPS/serial by
allowlist policy (A). In-process narrow: Pillow `Image.getexif()`/`ImageOps.exif_transpose()`; piexif stale 2019 avoid (V brief).
Conversion (A): libvips loaders/savers streaming ICC-aware; Pillow JPEG/PNG/WebP/TIFF whole-image RAM; pillow-heif BSD-3 source but
binary wheels GPL-2.0 via x265 (V brief), decode-only libheif+libde265 LGPL build, no HEVC encode; AVIF libvips/libheif or Pillow
built-in if libavif present. TIFF multipage, CCITT G4 bilevel, LZW/ZIP gray, JPEG-in-TIFF photo, preserve dpi. WebP lossless line
art, lossy q80+ photo; AVIF encode CPU-heavy Pi minutes/MP (A), decode/derivative only. Failures HEIC grid/depth/aux, 10/12-bit
truncation, EXIF orientation double-apply, XMP sidecar divergence, dropped ICC. Benchmark metadata round-trip fidelity per format
pair, encode time/RSS per MP.

## 6. MCP endpoints that exist

### 6.1 Current pi-muse (V, source + connector doc)

Transport/shape: native Go MCP server, Streamable HTTP over its own tsnet tailnet node, hashed bearer auth + WhoIs caller allowlist,
fail-closed config, redacted JSONL audit, runs as Pi user `muse`, no sudo. Fork of soren-labs/rmc tool layer with
Hub/invitations/OAuth/Cloudflare Access/multi-device routing/ transfer_file/signed auto-updater removed. Branch `pi-muse-mcp`,
commit `ada4f2b` at check, 36 tools live, none document-specific. Source: `internal/protocol/types.go`,
`internal/mcpserver/server.go`, `internal/host/runtime.go`, `internal/server/{config,auth,audit}.go`; connector
`~/workspace/custom-connectors/custom.pi_muse/CONNECTOR.md`; wrapper `~/workspace/bin/pi-mcp`, arguments via stdin
(`--arguments-stdin`, batch `--calls-stdin`), slim `_ack`. No secrets/hostnames beyond repo docs are repeated here.

36 existing tools grouped (V, source grep): exec/process `exec_command`, `write_stdin`, `list_processes`, `terminate_process`,
`wait_for`; files `read`, `read_multiple_files`, `write_file`, `edit_block`, `apply_patch`, `search`, `tail_file`, `file_info`,
`directory_tree`, `copy_path`, `move_path`, `create_directory`, `view_image`; host `device_info`, `host_overview`, `gpu_status`,
`http_probe`, `journal_search`; systemd `unit_status`, `unit_logs`, `unit_control`; Docker `docker_ps`, `docker_inspect`,
`docker_logs`, `docker_stats`, `docker_control`; Git `git_status`, `git_diff`, `git_log`, `git_show`, `git_blame`.

Schema/annotation state (V): tool definitions carry name, description, input schema, read-only bool; MCP mapping sets only
`ReadOnlyHint`. No output schemas, no destructive/idempotent/open-world annotations, no resources, prompts, durable jobs, artifact
graph, progress/cancellation plumbing to workers. Per-instance `disabled_tools` removes tools server-side; document tools must be
explicitly scoped for the muse2/Glory instance, never inherited by default. Adding tools requires connector client allowlist +
connector doc update in the same change. Full profile after §6.4: ~56 advertised tools (36 + 20), a context/approval cost to state
explicitly; profile filtering is the mitigation, not hope.

### 6.2 External MCP servers

Legend: transport, exact tools, resources/prompts/tasks, auth/path, license, maturity, borrow/reject. Absences are "none documented"
(A) unless stated.

#### 6.2.1 jztan/pdf-mcp — read-side reference design

https://github.com/jztan/pdf-mcp, tool ref https://github.com/jztan/pdf-mcp/blob/develop/docs/tool-reference.md, PyPI pdf-mcp
v3.10.0 (V). MIT whole install (PyMuPDF removed), Python 3.11-3.14, arm64+amd64 GHCR. Stdio default; `pdf-mcp-http` Streamable HTTP,
bearer required, path allowlist, fail-closed no token/no allowlist, loopback Compose example, TLS via proxy (V). Tools (13, V):
`pdf_info`, `pdf_get_toc`, `pdf_read_pages`, `pdf_read_all`, `pdf_render_pages`, `pdf_extract_chart`, `pdf_search`,
`pdf_corpus_warm`, `pdf_corpus_overview`, `pdf_corpus_search`, `pdf_cache_stats`, `pdf_cache_clear`, `server_info`. No
resources/prompts/ tasks documented; corpus warm is time-budgeted sync call, not a job (copy as fallback pattern). Borrow:
info-first planning; hybrid BM25/FTS5 + semantic search, Reciprocal Rank Fusion, excerpts with page/section/table provenance;
selective page reads on-demand OCR/tables/images; byte-capped read-all; corpus overview triage cards; SQLite cache; `content_trust`
hidden-text/prompt- injection flags in info + per-page untrusted flags; `server_info` introspection; HTTPS URL fetch SSRF
protections (DNS pinning, magic-byte checks, 100 MB cap) as a design, default-off for pi-muse; password PDFs structured
`password_required` error; path allow/deny globs symlink-resolved, malformed config fails startup. Reject/fix: semantic index RAM Pi
(optional profile), page-read silently dropping pages (always cursor+truncation), separate auth/server layer, read-only surface has
no transform/form/redact.

#### 6.2.2 twoer/pdf-toolbox-mcp — write-side reference design

https://github.com/twoer/pdf-toolbox-mcp (V). MIT code, system tools invoked; 1 star, created 2026-09-05, v0.1.6 roadmap, very
new/low adoption (A). Stdio `uvx --from pdf-toolbox-mcp pdftoolbox`, same engine CLI, no HTTP documented. Tools (25, V): `pdf_info`,
`is_searchable`, `extract_text`, `ocr_pdf`, `batch_ocr`, `render_pages`, `extract_images`, `extract_attachments`, `list_fonts`,
`unlock_pdf`, `protect_pdf`, `split_pdf`, `merge_pdfs`, `rotate_pages`, `check_repair`, `linearize`, `sanitize`, `redact`,
`redact_text`, `locate_text`, `fill_form`, `edit_metadata`, `compress_pdf`, `dependency_status`, `doctor`. (README prose naming
inconsistency `tool_doctor`/`tool_ocr_pdf` noted V; table names canonical A.) No resources/prompts/tasks; `batch_ocr` sync directory
batch per-file results/retries/timeouts, no job handle. Auth/path: no network, `PDF_TOOLBOX_WORKSPACE` confines writes, system dirs
denied, argv-list subprocesses no shell, passwords stdin/in-process never argv/logs, `overwrite=false` default, atomic same-dir
temp+rename, multi-file staged publish. Engines: Poppler GPL-2.0, qpdf Apache-2.0, Tesseract Apache-2.0, Ghostscript AGPL optional,
OCRmyPDF/pikepdf MPL-2.0; aggregation claim theirs, not legal advice. Borrow: `is_searchable` density routing; `locate_text`
page+bbox PDF points top-left origin as redaction/highlight foundation; `redact` rasterizes affected pages only, `rasterize_all`
option; `redact_text` keyword; `sanitize` JS/OpenAction/metadata/attachments; `check_repair`; capability levels + `_deps` on success
+ structured `missing_dependency` with install command; error contract `{ok:false,error,hint}` codes
`missing_dependency|encrypted_pdf|wrong_password|output_exists|invalid_page_range`; `compress_pdf` quality ladder to `target_mb`;
`doctor` available_now/starter_action. Reject: 25 flat tools (merge/split/rotate/ linearize/edit_metadata collapse to one transform
grammar), no provenance envelope, no corpus/search, basic AcroForm fill no CJK/flatten-verify story.

#### 6.2.3 azzindani/MCP_Documents — information architecture only

https://github.com/azzindani/MCP_Documents (V). **No license file: ideas only, do not copy code/text.** 0 stars, 2026-08-30, v0.2.0,
497 offline tests claimed. Stdio two servers `servers/docs_read/server.py`, `servers/docs_edit/server.py`; Docker HTTP 8850 `/mcp`
(2 portmanteau tools), `/read/mcp`, `/edit/mcp`, `/health`. Tools (13 verbs, V): read `probe`, `outline`, `find`, `extract`,
`extract_tables`, `read_page`, `to_markdown`; edit `assemble`, `convert`, `optimize`, `ocr`, `protect`, `redact`; `/mcp` collapses
to `docs_read`/`docs_edit` `{action,args}`, wrong-tier redirected, unknown arg refused by name. No resources/prompts/tasks
documented. Auth/path: bearer precedence tokens-file > tokens > api-key > open (open localhost only warned), OAuth discovery, opt-in
URL fetch with private/loopback/metadata refusal, share-link resolution, caller-side paths refused with remediation, inline base64
capped 10 MB, chunked upload whole-file sha256, signed one-shot upload URLs 15 min opt-in, zip members `filing.zip::member`, regex
worker killed after timeout, constrained mode budgets. Borrow concepts: probe->find-> extract ("addressable, don't return
documents"), find locations/counts/regex rows never prose, `basis`+confidence per extraction, read/edit tier split as separate
registration, one IR across formats, constrained mode, Ghostscript excluded as license decision with capability reported. Reject:
portmanteau action+args (weakens annotations/output schemas/per-tool approval/ `disabled_tools` granularity, conflicts pi-muse
profiles), open-auth fallback, base64-through-model uploads.

#### 6.2.4 docling-project/docling-mcp

https://github.com/docling-project/docling-mcp (V). MIT, 824 stars, 2025-03-14, v3.5.1, `mcp>=2.0.0` for >=3.0.0.
Stdio/sse/streamable-http, tool groups launch-selectable `--tools` conversion/generation/manipulation default, RAG groups optional.
Default tools (19, V): `is_document_in_local_cache`, `convert_document_into_docling_document`,
`convert_directory_files_into_docling_document`, `create_new_docling_document`, `export_docling_document_to_markdown`,
`save_docling_document`, `page_thumbnail`, `add_title_to_docling_document`, `add_section_heading_to_docling_document`,
`add_paragraph_to_docling_document`, `open_list_in_docling_document`, `close_list_in_docling_document`,
`add_list_items_to_list_in_docling_document`, `add_table_in_html_format_to_docling_document`, `get_overview_of_document_anchors`,
`search_for_text_in_document_anchors`, `get_text_of_document_item_at_anchor`, `update_text_of_document_item_at_anchor`,
`delete_document_items_at_anchors`. Typed dataclass outputs, `structured_output=True`, `ToolAnnotations(readOnlyHint,
destructiveHint)` actually set; document-key cache handle, anchor-addressable IR. No resources/ prompts/tasks documented; RAG groups
Milvus/LlamaIndex/LlamaStack + LLM extraction cloud-in-server, reject Pi. Auth/path: local path or URL, no allowlist/auth
documented, stdio-trust assumption. Borrow: cache-key handle + anchor IR (validates artifact_id + find/extract split), annotation
discipline, tool-group selection approx profiles. Reject: 13 generation/manipulation tools (authoring not a pi-muse goal),
DoclingDocument mandatory IR, no write-back PDF ops. Related: docling.rs https://github.com/docling-project/docling.rs MIT 197
stars, stdio + Streamable HTTP, tools `convert_to_markdown(uri)`, `convert(uri,to,options)`, `list_input_formats()`, `--root`
required confined reads, URLs `--allow-url-fetch` private/loopback blocked; borrow root-required fail-closed + content-type
detection.

#### 6.2.5 sandraschi/ocr-mcp — routing ideas, scope explosion

https://github.com/sandraschi/ocr-mcp (V). MIT, 27 stars, FastMCP 3.x. Stdio, streamable HTTP/SSE `/mcp` port 10859 shared FastAPI,
React UI, Tauri, WIA scanner. Portmanteau tools (11, V): `process_document` (incl. analyze_layout, extract_tables, detect_forms,
analyze_reading_order, classify_type, assess_quality, compare_backends), `manage_image`, `operate_scanner`, `manage_workflow`,
`manage_corpus`, `ingest_book`, `execute_agentic_workflow`, `llm_ops`, `get_help`, `get_status`, `shutdown_server`. Sampling local
Ollama default, client-LLM opt-in; 14 engines incl. VLM-class not Pi-viable; Mistral cloud backend key-gated. Borrow concepts:
backend routing by doc type, native-density OCR bypass, quality/backend comparison as recipe-internal step, corpus
register/search/attach-result, model manager LRU (Pi: 1 heavy resident). Reject portmanteau shape, UI+scanner+ 14 engines,
sampling/cloud defaults, `shutdown_server` tool.

#### 6.2.6 nfsarch33/pdf-mcp-server — verb taxonomy, AGPL trap

https://github.com/nfsarch33/pdf-mcp-server (V). Own code Apache-2.0, **PyMuPDF AGPL-3.0 dependency** (combined distribution AGPL
obligations), pypdf BSD, fillpdf MIT; 16 stars, v2.0.0, not on PyPI (name collision). Stdio only `pdf-mcp serve`, container non-root
bind-mounted paths. 57 tools, CLI verb groups = registry = MCP names, generated USAGE.md canonical; groups form 9, pages 8, text 13,
extract 7, metadata 4, sign 6, ocr 2, ai 4, batch 2, security 2 (exact names in repo USAGE.md; representative:
`get_pdf_form_fields`, `fill_pdf_form_any`, `flatten_pdf`, `merge_pdfs`, `reorder_pages`, `redact_text_regex`,
`add_bates_numbering`, `extract_tables`, `detect_pdf_type`, `verify_digital_signatures`, `detect_pii_patterns`). Structured content
adopted 2.0. Borrow: single registry driving CLI+MCP+docs no drift; `extract_text engine=auto|native|smart|ocr|force_ocr` +
`include_confidence`; `detect_pdf_type` searchable/image/hybrid per-page metrics; `fill_pdf_form_any` label-detection fallback; XFA
explicitly unsupported; signature verify semantics ok/intact/modified_after_signing/ trusted-only-with-CA, certify+DocMDP; password
env-name/file indirection; lazy imports cold start; local-first sensitive workflows blocked from remote LLMs default. Reject 57
tools context/approval cost, AGPL install, LLM tools in server, no path allowlist documented.

#### 6.2.7 PaperPilot — MCP verifiable, reject as dependency

https://github.com/KrushnaVardhanReddy/PaperPilot, https://docs.usepaperpilot.com/developer/mcp-agent-integration/, npm
`@usepaperpilot/mcp` (V). Real MCP server: stdio JSON-RPC `npx -y @usepaperpilot/mcp` downloads precompiled Rust binary
`~/.paperpilot/bin/` first run, native binary, `--client-config` generator; gateway :7823 REST not MCP HTTP. License badge Other,
README Community Edition Apache-2.0 incl. MCP, Enterprise separate, npm Apache-2.0; verify LICENSE before reuse (A). v0.13.0, 263
weekly downloads, star/download mismatch suggests inflated growth (A). 92-100+ tools claimed; handbook names incl. `pdf_merge`,
`pdf_split`, `pdf_compress`, `pdf_linearize`, `pdf_validate`, `pdf_search`, `pdf_extract_text`, `pdf_chunk`, `pdf_classify_type`,
`pdf_compare`, `pdf_bates`, `pdf_read_form`, `pdf_fill_form`, `pdf_flatten`, `pdf_sign`, `pdf_redact`, `pdf_sanitize`,
`document_pii_scan`, `pdf_ocr`, `pdf_auto_rotate`, `pdf_remove_blank`, `pdf_render`, `pdf_to_pdf_a`, `img_deskew`,
`img_crop_to_content`, `img_optimize_for_llm`, `workspace_search`, `semantic_search`, `document_workflow`, `recipe_run`, `cli_ask`.
No resources/ prompts/tasks documented; `.ppflow` DAG workflows audit receipts concept only. Absolute paths, no allowlist
documented, npx binary download supply-chain surface. Borrow concepts: one Rust engine many surfaces, local PP-OCR ONNX searchable
layer, auto-rotate/blank removal, `img_optimize_for_llm` token-cost image prep, classify taxonomy. Reject 100-tool surface,
SLM-in-server, GIF scope, unverified quality claims.

#### 6.2.8 Filesystem and ops MCP examples

Official filesystem MCP https://github.com/modelcontextprotocol/servers/blob/main/src/filesystem/README.md (V): reference
implementation stdio, dual-era 2026-07-28 `server/discover` + 2025 `initialize`; 17 tools `read_text_file`, `read_media_file`,
`read_multiple_files`, `write_file`, `append_file`, `edit_file`, `create_directory`, `list_directory`, `list_directory_with_sizes`,
`move_file`, `copy_file`, `delete_file`, `delete_directory`, `search_files`, `directory_tree`, `get_file_info`,
`list_allowed_directories`. Command-line allowed directories are authority; `--read-only` registers only readOnlyHint tools (write
call = unknown tool, server-enforced); `--read-only-dir`; delete confirmation unless `--allow-unconfirmed-delete`; symlink-resolved,
escape refused, error names requested path never target; Roots deprecated 2026-07-28, 2025 roots replace allowlist unless
`--confine-roots` narrow-only; annotation table per tool. Borrow directly: operator allowlist over client hints, read-only by
non-registration (matches `disabled_tools`/profiles), confine-never-widen, annotation-driven profile derivation. Reject roots as
authority, confirmation-as-authorization.

Ops representatives (V): rhrn/linux-mcp SSH forced-command stdio or Streamable HTTP bearer-SHA256 + TLS, own command parser,
per-stage allowlist, absolute execve, cleared env, allowed_paths symlink-resolved, timeout/output/concurrency caps, process-group
kill on timeout or MCP cancellation, JSONL audit allowed+ denied, Docker socket = root warning. tumf/mcp-shell-server
ALLOW_COMMANDS/ PATTERNS argv exec, contained redirection, minimal env, output cap 1 MiB, audit without bodies, secret argv/env
redacted/digested, explicit trusted- execution contract (allowlist admits names, does not confine program behavior; untrusted
content needs OS boundary). MHasnainJafri/devops-mcp SAFE/PROVISION/ FULL tiers expiry, out-of-band consent token model cannot read,
production write-gate, refusals echo resolved command, scraped text DATA-not-instructions marker. blackaxgit/ssh-mcp dry_run
preview, dangerous-pattern regex tripwire not boundary, unlogged `force=true` bypass anti-pattern. Borrow: argv-not- substring
validation (transform grammar), dry-run/preview diffs (redact/sanitize/form_fill), scrubbed env + process-group kill on cancel,
audit metadata without document bodies, capabilities/policy first, consent token is not `confirmed=true` arg, expiry elevated
profiles. Reject regex danger lists as boundary, unlogged bypass.

#### 6.2.9 Stronger/additional finds

yamadashy/pdfvision https://github.com/yamadashy/pdfvision (V): MIT, 27 stars, TS stdio, exactly 3 tools `read_pdf`, `search_pdf`,
`render_pdf`. Per-page quality report (coverage %, warning codes garbled/image-only/flattened-table/
reading-order/hidden-under-fill/same-colour text); unscoped read on long doc returns document map not body (context blowup
impossible by construction); search one row per hit place collapse xN, names unusable pages so zero hits is not absence; opaque
`ref` handles search->render, never transcribe coordinates; budgets 30k chars/100 places/4 images exact follow-up call on
truncation; SSRF private/loopback refusal; never silently replace native text with OCR. Strongest read-side UX after jztan; reject
TS/pdf.js Pi worker, no write surface. microsoft/markitdown-mcp: MIT one tool `convert_to_markdown(uri)`, no auth any file/URL,
documented anti-pattern, borrow name recognition only. MinerU-Ecosystem mineru-open-mcp: Apache-2.0 repo, stdio+streamable-http,
`parse_documents`, `get_ocr_languages`, cloud API pricing, tri-state `enable_ocr` auto/true/false borrow, cloud egress reject.
coreprocess/loupe-mcp: MIT 0 stars, `create_upload`, `submit`, `get_job`, `read_result`, signed-URL upload, batch jobs survive
connection, per-document progress, Azure Document Intelligence; borrow upload/job/result separation + quality tiers, reject Azure
multi-tenant. Cloud OCR MCPs exist; reject egress/cost, note hard charge cap + per-page transparency pattern if cloud fallback ever
added (A).

### 6.3 MCP specification features and client reality

Sources (V): https://modelcontextprotocol.io/specification/2025-11-25/server/tools, /server/resources, /client/elicitation,
/basic/utilities/tasks, https://modelcontextprotocol.io/specification/2026-07-28/changelog,
https://modelcontextprotocol.io/seps/2663-tasks-extension, https://go.sdk.modelcontextprotocol.io/server/.

- **outputSchema + structuredContent** (2025-11-25): structured result JSON object, server MUST conform if declared, client SHOULD
validate, SHOULD also serialize JSON as TextContent. Pi-muse: object-root envelope always; text block concise summary + artifact
path/hash, not full JSON duplicate (SHOULD not MUST, context cost justification A). Go SDK `AddTool[In,Out]` infers schemas,
validates, fills structured+content; adopting SDK vs extending own tool type is E6 decision, schema inference/validation is the
prize.
- **Annotations**: title, readOnlyHint default false, destructiveHint default true (only if not readOnly), idempotentHint default
false, openWorldHint default true; hints only, never trust untrusted servers. Set all four explicitly every tool; server-side
profile enforcement never relies on client honoring hints (filesystem precedent).
- **Resources/resource_link**: capability declaration, list/read/subscribe, templates, listChanged; ResourceLink
`{type:"resource_link",uri,name, mimeType,size}` in results, not guaranteed in list. Pi-muse `artifact://<sha256>`,
`doc://sha256/<hash>/pages/<n>` links; embed only small text/one page image; structured result always carries path/URI/hash/
size/mime regardless (client may ignore links A). Subscribe/listChanged skip v1.
- **Prompts**: list/get, arguments, embedded resources. At most 4 (`summarize_with_citations`, `extract_tables_to_rows`,
`ocr_triage`, `compare_documents`); many clients surface prompts only user-invoked, agent may never see them (A), duplicate guidance
condensed in tool descriptions.
- **Progress**: only with `_meta.progressToken`, monotonic progress/total/ message, receiver not obligated. Emit
pages_done/total+stage when token present, persist in job record; polling primary (connector batch/one-shot, progress likely
invisible A).
- **Cancellation**: `notifications/cancelled`, either side, may arrive after completion, processing SHOULD cease; tasks use
`tasks/cancel`. Context cancel -> worker cancel frame -> process-group kill -> temp cleanup -> job cancelled; atomic publish, no
partial artifact.
- **Tasks**: 2025-11-25 experimental replaced 2026-07-28 extension `io.modelcontextprotocol/tasks` SEP-2663, server-directed
unsolicited handles, `tasks/get|update|cancel`, no list/blocking result, per-request capability, not wire-compatible between
generations. Client reality (V measured report): Claude Code-class client declares neither, protocolVersion 2025-11-25, ignores task
opt-in, bare CreateTaskResult surfaces as failed tool call. **Internal durable job table + job tools are the contract; Tasks
optional adapter behind capability check, never required.** Same stateless/discover/ MRTR elicitation changes: capability-negotiated
fallbacks, not one revision.
- **Elicitation**: form mode flat primitives, URL mode sensitive; MUST NOT request passwords/keys form mode. Use sparingly
(overwrite scope, redaction scope, OCR language), never passwords; fallback structured `needs_input` is the real path (connector
likely no elicitation UI A).
- **Deterministic order**: fixed registration introspect->locate->read-> process->corpus; profile filtering startup/auth only;
snapshot-test tools/list; connector allowlist lockstep.

### 6.4 Proposed pi-muse document surface: 18 + 2

Corrections to brief §9.3 (V/A): brief listed 20 names; refined 18 document tools + 2 job tools by merging `corpus_search` into
`document_search(scope=corpus)`, renaming `capabilities` -> `document_capabilities`, adding `document_compare` (duplicate detection
gap), folding job_result into `job_status`. Missing-in-brief now covered: duplicate detection, artifact retrieval via host
read/file_info + resource links, review queue in job manifest/status, signature verify in inspect + transform, password unlock
transform op `decrypt` with `password_ref` never inline secret. Keep `document_find` vs `document_search` split
(locations/counts/rows no prose vs excerpts; azzindani/pdfvision evidence saves context) and `scan_process` vs `image_process`
(document semantics+variants+assemble vs generic ops). `document_pipeline` recipes take recipe+inputs+overrides only, never
duplicate single-tool args.

Common contract (A design): `source` = `artifact_id` (`sha256:...`) or Pi path under configured roots symlink-resolved
confine-never-widen; `pages` grammar `1-3,5,10-`; budgets `max_bytes/max_pages/timeout_ms`; mutating `idempotency_key`,
`overwrite=false` default, sanitized `output_name` inside docstore, `expected_sha256` optimistic concurrency; `wait_ms` async tools
(0 immediate job, >0 block to budget then job handle). Output envelope structuredContent outputSchema-declared: `{ok, source_id,
artifact_id?, job_id?, state?, truncated, next_cursor?, warnings[], content_warning:"untrusted_document_text"?, provenance:{basis,
confidence, engine:{name,version,model_hash?}}, review_items[]?}` + resource_link blocks; text block 1-3 lines + path/hash. Errors
`{ok:false,error:"<code>",hint, next_action,retry_after_ms?}`, isError, no stack/document text/secrets; codes brief §10.3 plus
`password_wrong, form_field_unknown, form_value_invalid, xfa_form, signature_invalid, duplicate_of, queue_full, worker_unavailable,
budget_exceeded, cursor_stale`. Idempotency cache key input hash + op + engine version + params hash; same key+args same
job/artifact, same key different args `validation_failed`; content-addressed dedup; overwrite=true only destructive path, explicit +
expected_sha256. Jobs durable states queued|working|input_required|completed|failed|cancelled, progress done/total/stage,
principal-scoped, TTL cache/tmp, manifest per job (lineage, params, timings, peak_rss, review_items, validation), bounded queue
`queue_full`+retry, 1 heavy + 2 light workers. Annotations shorthand R/D/I/O; all openWorld=false (URL fetch off default; enabling
flips only search/extract/inspect, profile-gated).

| Tool | Sync/async | Key inputs -> outputs | R/D/I/O | Stories |
|---|---|---|---|---|
| `document_capabilities` | sync | profile? -> engines/versions/licenses/models+hashes/roots/limits/profiles/worker health | T/F/T/F | US-14 |
| `document_inspect` | sync | source -> type content-sniffed, pages, native/scanned/hybrid per page, metadata, encryption, forms/XFA, attachments, fonts, signatures, hidden-text + quality warnings, recommended_route | T/F/T/F | US-07,10,14 |
| `document_find` | sync | source, query text/regex/field/pii -> locations page/bbox/section, counts, regex rows, zero-hit + unusable_pages | T/F/T/F | US-04,07,10 |
| `document_search` | sync | source or scope corpus, query, keyword/semantic?, limit/cursor -> excerpts source/page/bbox/section/basis/confidence | T/F/T/F | US-02,04,07,12 |
| `document_extract` | sync cursor | source, pages/region/ref, include text/layout/tables/images/attachments/metadata/links/annotations, md/json/rows -> blocks basis+confidence, artifact large | T/F/T/F | US-01,04,07 |
| `document_render` | sync | source, pages/ref/region, dpi cap, contact_sheet? -> <=4 image blocks + artifact links | T/F/T/F | US-07,09,13 |
| `document_compare` | sync | sources[2..n] or corpus -> exact/near dup, page diff summary, duplicate_of | T/F/T/F | US-03 |
| `scan_process` | async | sources[], profile receipt/book/form/manual/photo, variants color/gray/bw -> PDF artifacts, corner/confidence review_items | F/F/T/F | US-01,05,06 |
| `image_process` | async | sources[], ops convert/resize/crop/rotate/thumbnail/contact_sheet/phash/blur_region/strip_metadata/optimize_for_llm -> per-file manifest | F/F/T/F | US-03,11 |
| `image_stitch` | async | sources[] ordered?, panorama/tile/long_receipt -> composite + alignment report | F/F/T/F | US-05 |
| `document_ocr` | async | source, engine auto/..., languages, searchable_pdf/pdf_a/sidecars, force/skip_text -> artifact + per-page confidence | F/F/T/F | US-01,06,12 |
| `document_transform` | async | source(s), ops merge/split/reorder/rotate/crop/resize/bookmarks/labels/annotations/attachments/watermark/bates/n_up/booklet/encrypt/decrypt/optimize/linearize/convert/edit_metadata/check_repair, dry_run? -> artifact + op report | F/F/T/F, overwrite D=T | US-02,08 |
| `form_inspect` | sync | source -> fields name/type/page/bbox/value/options/required, XFA/flat, label candidates | T/F/T/F | US-09 |
| `form_fill` | async | source, values, acroform/overlay/flatten_after, CJK font, validate+render_verify -> filled artifact + verify render + field report; sign only confirmation_token + cert_ref | F/F/T/F | US-09 |
| `document_redact` | async | source, targets query/regex/bbox/pii, preview/apply, rasterize affected/all -> preview first; apply artifact + verification zero-hit/metadata | F/F/T/F | US-10 |
| `document_sanitize` | async | source, strip js/openaction/metadata/attachments/embedded_files/annotations? -> inert artifact + removal report | F/F/T/F | US-10 |
| `document_pipeline` | async | recipe, inputs, overrides -> job per-step artifacts+manifest; recipes receipt_archive, photo_scan, book_scan, searchable_pdf, form_fill, image_batch, stitch, corpus_ingest, publish_clean, tax_evidence_pack | F/F/T/F | US-01,02,04,13,14 |
| `corpus_ingest` | async | roots/sources, time_budget_ms, ocr_as_needed, embeddings? -> indexed counts, skipped reasons, resumable cursor | F/F/T/F | US-03,04,12 |
| `job_status` | sync | job_id, wait_ms? -> state, progress, outputs, manifest link, review_items, error | T/F/T/F | all async |
| `job_cancel` | sync | job_id -> cancelled, process-group kill, temp cleanup, no partial artifact | F/F/T/F | US-14 |

Profiles: read profile first 7 + job_status; process profile adds rest; muse2 document tools only explicit enable; `disabled_tools`
wins. Verify slim `_ack` shape against envelope before ship (scalars survive, nested summarized). Resources `artifact://`, `doc://`
links §6.3; prompts at most 4, guidance duplicated in descriptions. Gaps deliberately deferred: artifact list/delete tool (host
tools + TTL), review-submit tool (pipeline re-run overrides), signing tool (form_fill gated / later), URL fetch (off), semantic
search (optional profile, RAM).

## 7. User stories

Priority v1 = first document pack, later = after v1 gates. Every story inherits: originals immutable; derivative artifacts
hashes+provenance; bounded outputs; structured errors; review items instead of silent low-confidence; no cloud processing default;
audit no document content/card digits; partial failure returns usable artifacts + explicit gaps; retry idempotent.

### US-01 Batch receipt photos to archival searchable PDF (v1)
Actor Yiyang via Muse. Trigger uploads/forwards receipt JPGs. Inputs 1-100 photos, profile `receipt_archive`, language hint
ja/en/zh. Happy: inspect -> corner ensemble -> warp -> color/gray variants -> OCR -> searchable PDF/A-2b -> structured fields ->
manifest/contact sheet. Outputs PDF artifact, per-receipt JSON merchant/date/total/tax/items confidence review flags, originals
preserved. Acceptance seven-receipt fixture §1.3 gates, text extractable, veraPDF pass, no clipped text, low-confidence overlay
flagged, rerun dedups. Failure corner/OCR disagreement review item, batch continues, partial labelled. Tools
`document_pipeline(receipt_archive)`, `scan_process`, `document_ocr`, `document_extract`, `job_status`. Algorithms §2.1-2.3, §3.1,
§3.5, §4.4.

### US-02 Tax-refund / expense evidence pack (v1)
Trigger receipts/statements needed as evidence. Inputs selected artifacts, date range, optional owner-supplied purchaser/trip label.
Happy assemble evidence PDF originals index, scan pages, extracted-fields table, hashes, duplicate/ same-purchase labels,
missing-field report. Acceptance every page traces original hash, totals cross-checked OCR fields, uncertain visibly flagged never
silently filled, gaps listed. Failure missing tax/total or duplicate ambiguity review list, draft pack produced; encrypted statement
`password_required` needs_input, partial pack gap noted. Tools `document_pipeline(tax_evidence_pack)`, `corpus_ingest`,
`document_search`, `document_transform(merge/bookmarks)`.

### US-03 Duplicate and similar receipt detection (v1)
Trigger batch/corpus ingest. Inputs new artifacts + corpus. Happy exact hash -> perceptual hash -> OCR field tuple ->
template/layout similarity, label exact duplicate / same-purchase pair / same template / unrelated. Acceptance cafe slip+itemized
same-purchase, Lawson same-template not duplicate, similarity score shown, no auto-delete ever. Failure ambiguous or
similar-but-distinct monthly statements review side-by-side thumbnails, never merged silently. Tools `document_compare`,
`image_process(phash)`, `corpus_ingest`. Algorithms §5.4.

### US-04 Scanned document filing, renaming, search (v1/later)
Trigger folder scans/photos, or "find the 2026 property-tax receipt". Happy OCR/ classify, propose `yyyy-mm-dd
descriptive-name.pdf`, duplicate check, destination from existing folder tree, approval before move/upload; search excerpts page/
bbox/source artifact link. Acceptance proposals cite date/title evidence, duplicates named, zero-hit distinguishes
unindexed/unusable pages, no move without explicit approval. Failure unclassifiable `unsorted` proposal reason; un-OCR'd scan
OCR-as-needed ingest or explicit unusable_pages. Tools `corpus_ingest`, `document_extract`, `document_search(scope=corpus)`,
`document_find`, `document_render`, `document_pipeline(filing_proposal)`. Drive filing stays scan-cleanup workflow; pi-muse produces
proposal/artifacts.

### US-05 Long receipt / multi-photo document stitching (v1)
Trigger receipt/page overlapping segments. Happy rectify segments, align overlap feature/ECC, seam blank band, composite, OCR one
page, alignment report overlap error. Acceptance no duplicated/missing lines seam fixture, seam overlay, OCR fields stitched result,
seam error bounded. Failure insufficient overlap/texture `validation_failed` per-pair overlap, segments + best partial + review,
never fabricate stitch. Tools `image_stitch(long_receipt)`, `scan_process`, `document_ocr`. Algorithms §5.2-5.3.

### US-06 Book/manual page cleanup and OCR (later)
Trigger photographed book/manual pages. Happy corner detect, gated UVDoc/ page-dewarp, illumination flatten, layout OCR, searchable
PDF bookmarks if headings. Acceptance dewarp only improves straightness/OCR, gutter text retained, page order preserved, blank pages
flagged not dropped silently. Failure sparse/ graphics perspective-only + review, color variant retained. Tools
`scan_process(book)`, `document_pipeline(book_scan)`, `document_ocr`, `document_extract`. Algorithms §2.2, §3.4.

### US-07 Born-digital PDF inspect/search/extract/cite (v1)
Trigger question about PDF/manual/contract. Happy inspect first, search excerpts page/section/bbox, extract needed pages/regions,
render when text may be wrong tables/charts/scans. Acceptance cite page+bbox/section, basis=native, hidden-text/ prompt-injection
warnings surfaced, no whole-document dump large PDFs, document map not body unscoped long read. Failure scanned/no-text OCR route
explicit basis labelled; broken font map quality warning + OCR/render route, never silent garbage. Tools `document_inspect`,
`document_search`, `document_find`, `document_extract`, `document_render`.

### US-08 PDF transform/compress/linearize/PDF-A (v1)
Trigger merge/split/reorder/rotate/crop/compress/archive/share. Happy op grammar validated, dry-run page map, atomic output,
before/after page count/size/text checks, PDF/A validation requested, compress quality ladder target size. Acceptance no silent
overwrite, annotations/bookmarks/attachments explicit, lossy profile named quality check. Failure output exists `output_exists`;
encrypted/ damaged structured error next action decrypt/repair first. Tools `document_transform`, `document_inspect`,
`document_render`. Algorithms §4.1-4.4.

### US-09 Fill/flatten form incl. Japanese/Chinese and flat forms (v1/later)
Trigger form PDF + values JSON/CSV. Happy form_inspect fields/types/rects, fill AcroForm CJK-capable appearance or overlay-flatten,
render-back verification, flattened and/or editable outputs. Acceptance ja/zh values render two viewers/renderers no tofu,
checkbox/radio/choice correct, missing/extra fields reported, glyph coverage validated. Failure XFA `xfa_form` convert/flatten
guidance; flat scanned template registration overlay preview approval before final; missing glyph fallback reported verify render
review. Tools `form_inspect`, `form_fill`, `document_render`. Algorithms §4.6.

### US-10 Redact/sanitize for sharing with verification (v1)
Trigger share document sensitive regions/fields. Happy preview redactions, rasterize-rebuild affected pages or targeted sanitize,
strip metadata/ attachments/JavaScript requested, verification report text search/object scan/ render diff. Acceptance redacted
strings absent text layer/objects/metadata/ attachments, evidence attached, original untouched, preview before apply. Failure
residue job fails closed no clean artifact; target not found zero-hit report no false clean claim; OCR-only text locate OCR layer or
bbox required. Tools `document_find(pii_pattern)`, `document_redact`, `document_sanitize`, `document_extract` verify. Algorithms
§4.8.

### US-11 Image batch cleanup/conversion/metadata scrub (v1)
Trigger batch images. Happy inspect, convert/resize/crop/rotate, thumbnail/ contact sheet, perceptual hash, metadata scrub option,
ICC-aware colour, per-file manifest. Acceptance orientation correct, no silent metadata retention scrub requested, failures per-file
not batch-fatal, originals untouched. Failure unsupported HEIC/RAW/corrupt structured per-file error batch completes. Tools
`image_process`, `document_pipeline(image_batch)`, `job_status`. §5.1, §5.4.

### US-12 Corpus ingest/search provenance hidden-text warnings (later)
Trigger folder PDFs/scans. Happy time-budgeted resumable ingest, FTS index, hybrid search excerpts document/page/section/bbox,
hidden-text flags, cache stats/clear. Acceptance provenance every hit, warm respects time/RAM budget, encrypted skipped reason,
coverage % reported partial index. Failure index stale/ corrupt rebuild path never silent wrong; budget exhausted partial state
explicit. Tools `corpus_ingest`, `document_search(scope=corpus)`, `document_capabilities`. Semantic only optional profile RAM-gated.

### US-13 Low-confidence review/correction loop (v1)
Trigger any stage abstains. Happy review item overlay/contact sheet, candidate quads/fields, confidence components; owner/agent
correction new provenance, pipeline resumes corrected stage only. Acceptance correction overwrites neither original nor prior
derivative, rerun idempotent, review rate benchmarked, approval not elicitation-dependent. Failure no correction artifact draft/
unreviewed never silently final. Tools `job_status`, `document_render`, `scan_process`, `document_pipeline` overrides, review
artifact resources.

### US-14 Agent-driven workflow (v1)
Trigger Muse receives files chat. Happy stage Pi paths/artifacts, capabilities first, inspect->route->process->verify, poll job,
return PDF/manifest/contact sheet, ask Yiyang only blocking review safe defaults. Acceptance no third-party upload, audit no
content/card digits, budgets/cursors every read, structured errors self-routable, passwords by ref not args, cancel kills worker
group, partial failure usable artifacts + gaps. Failure worker down/queue full/RAM structured `queue_full|worker_unavailable` retry
hint, originals intact, job resumable idempotent. Tools all document + existing host staging.

## 8. Synthesis for Antigravity E6

### 8.1 Recommended algorithm stack per stage

| Stage | Default | Escalation | Fallback/abstain |
|---|---|---|---|
| Corners | DocQuadNet-256 ONNX + DocAligner LC100 ensemble, gradient snap, quad scoring §2.1.4 | FastViT-T8, rotation TTA, second-look crop | Classical candidates disagreement signal; review overlay; `no_document` |
| Geometry | Perspective warp composed single remap, aspect profile/recovered, margin expansion | UVDoc gated curvature, page-dewarp book | Perspective-only if dewarp foldover/OCR worsens |
| Enhancement | Archival color illumination division luminance-ratio + WB clamp; gray variant | GC-Net-only shading if license pinned + benchmark win | PoC classical division; B&W Sauvola derivative only |
| OCR | RapidOCR PP-OCRv6-small via OCRmyPDF, offline pinned, jobs=1 | Medium tier batch, direct RapidOCR crops, Docling/MinerU-basic layout | Tesseract jpn/eng + vert trial; review low-conf fields |
| Extraction | Deterministic KV rules + arithmetic validation §3.5 | Layout/TableFormer tables, client LLM over evidence | Review items, never silent fill |
| PDF structure | pikepdf/qpdf embed, pypdfium2 render/text | pdfcpu invoke nup/booklet/watermark/forms | Ghostscript explicit conversion only |
| PDF/A | OCRmyPDF speculative + pikepdf.pdfa check | veraPDF gate | not_checked = not pass, review/fallback |
| Forms | pikepdf inspect, custom CJK appearance generator, render-back | Overlay-flatten, flat template registration | XFA detect-report; abstain residual |
| Sign | Verify-only pyHanko | PKCS#11 + approval later | Signing disabled default |
| Redact | Preview, rasterize-rebuild affected, re-OCR after, verification battery | pikepdf.sanitize targeted | Fail closed residue |
| Stitch | Constrained rectify/align/ECC/DP seam/libvips | OpenCV SCANS oracle, Hugin panorama invoke | Segments + review insufficient overlap |
| Dedup | SHA-256, phash/dhash candidates, OCR tuple, template similarity | Feature/SSIM confirm | Review ambiguous, never auto-delete |
| Corpus | FTS5/BM25 provenance excerpts, time-budgeted ingest | Semantic optional profile | Coverage explicit, OCR-as-needed |

License tiers unchanged brief §8: green MIT/BSD/Apache code+weights; yellow MPL/LGPL/GPL external process or review, model/dataset
terms; red/isolated AGPL, unlicensed, unclear weights, restrictive model licenses inspiration/ explicit external only. Provenance
ledger per component: repo, commit/version, code license, weights license, dataset terms, font license, container layers, hash,
modifications, attribution/NOTICE, copied/linked/subprocess/inspiration. Amber items this pass: GC-Net weights, Marker/Surya
OpenRAIL-M, UVDoc third-party ONNX, PaperPilot LICENSE ambiguity, azzindani no-license ideas only, nfsarch33 AGPL dependency,
Ghostscript AGPL subprocess, pillow-heif wheel GPL.

### 8.2 Code-pointer index

| Area | Pointer |
|---|---|
| DocAligner | github.com/DocsaidLab/DocAligner `docaligner/aligner.py:DocAligner`, `heatmap_reg/infer.py`, `point_reg/infer.py` |
| DocQuadNet | github.com/egdels/makeacopy `training/README.md`, `ml/corners/DocQuadDetector.java`, `RotatingDocQuadDetector.java`, `EdgeSnapCornerRefiner.java`, `ml/docquad/DocQuad{Letterbox,Postprocessor,Runner,Score}.java`, `assets/docquad/SHA256SUMS`, `NOTICE` |
| Classical quad scoring | arXiv:2008.02615 contour/contrast scores, Hough/triple-line |
| UVDoc | github.com/tanguymagne/UVDoc `model.py:UVDocnet`, `utils.py:bilinear_unwarping`, arXiv:2302.02887 |
| page-dewarp | github.com/lmmx/page-dewarp `src/page_dewarp/{solve,optimise,keypoints,image}.py` |
| GC-Net | github.com/ZZZHANG-jx/GCDRNet, github.com/sdcb/SimdGcdrNet |
| Sauvola | scikit-image `skimage/filters/thresholding.py:threshold_sauvola` |
| RapidOCR | github.com/RapidAI/RapidOCR `python/rapidocr/main.py`, `ch_ppocr_det/utils.py`, `ch_ppocr_cls/main.py`, `ch_ppocr_rec/{main,utils}.py`, `default_models.yaml`, `MODEL_LICENSES.md` |
| PP-OCRv6 | github.com/PaddlePaddle/PaddleOCR `docs/version3.x/algorithm/PP-OCRv6/PP-OCRv6.en.md` |
| OCRmyPDF | github.com/ocrmypdf/OCRmyPDF `src/ocrmypdf/pluginspec.py`, `builtin_plugins/{tesseract,rapidocr}_ocr.py`, `rapidocr/*.py`, `pdfa.py` |
| Tesseract | github.com/tesseract-ocr/tesseract `src/lstm/lstmrecognizer.cpp`, `include/tesseract/publictypes.h` |
| Docling | github.com/docling-project/docling `models/stages/{layout,table_structure,reading_order}/`, `datamodel/pipeline_options.py` |
| MinerU/Marker/Surya | github.com/opendatalab/MinerU `mineru/backend/pipeline/`, github.com/datalab-to/{marker,surya} |
| pikepdf | github.com/pikepdf/pikepdf `src/pikepdf/objects.py`, docs topics/{objects,pdfa,sanitize,interactive_forms}, api/{form,sanitize} |
| PDFium | pypdfium2 `pypdfium2/_helpers/{document,page,textpage}.py` |
| pdfcpu | github.com/pdfcpu/pdfcpu `pkg/cli/cmd.go`, `pkg/api`, `pkg/pdfcpu/{doc,nup,booklet,stamp}.go` |
| veraPDF | github.com/veraPDF/veraPDF-apps `core/src/main/java/org/verapdf/pdfa/` |
| pyHanko/fontTools | github.com/MatthiasValvekens/pyHanko `pyhanko/sign/signers/pdf_signer.py`, `sign/fields.py`, `sign/validation/ades.py`, `pdf_utils/font/opentype.py`; fonttools `Lib/fontTools/subset/__init__.py` |
| libvips/pyvips | libvips.org/API/current/how-it-works, libvips.github.io/pyvips/vimage |
| OpenCV stitch | github.com/opencv/opencv `modules/stitching/src/{stitcher,seam_finders}.cpp`, `include/opencv2/stitching.hpp`, `samples/python/find_obj.py` |
| Hugin | hugin.sourceforge.io/docs/manual, `.pto` toolchain |
| ImageHash/ExifTool | github.com/JohannesBuchner/imagehash `imagehash/__init__.py`, github.com/exiftool/exiftool |
| MCP external | github.com/{jztan/pdf-mcp,twoer/pdf-toolbox-mcp,azzindani/MCP_Documents,docling-project/docling-mcp,sandraschi/ocr-mcp,nfsarch33/pdf-mcp-server,KrushnaVardhanReddy/PaperPilot,yamadashy/pdfvision,docling-project/docling.rs}, modelcontextprotocol/servers filesystem |
| pi-muse | `internal/protocol/types.go`, `internal/mcpserver/server.go`, `internal/host/runtime.go`, `internal/server/{config,auth,audit}.go` |

### 8.3 Prototype/benchmark plan, risk order

1. Receipt corner ensemble Phase 0 §1.3 steps 1-3. Kills or confirms page 3/5 hypothesis, calibrates abstention. Highest product
risk.
2. RapidOCR small ja OCR + KV fields §1.3 step 5, detection sweeps, calibration.
3. Enhancement/dewarp A/B contact sheet + OCR delta, color stamp preservation.
4. PDF/A speculative + pikepdf.pdfa vs veraPDF agreement; searchable text extract-back.
5. Worker container Pi resource envelope: ORT threads, RapidOCR RSS, render bitmap caps, libvips cache, cgroup limits verified load
test, SD vs expansion I/O, thermal throttling.
6. CJK form appearance + render-back corpus JP/zh, flat registration residual.
7. Redaction verification seeded corpus, sanitize object inventory diff.
8. Constrained stitch tile corpus seam/ghost/abstention.
9. Docling vs MinerU-basic layout subset; Marker fast only if license accepted.
10. MCP contract tests: output schemas, annotations, profiles/disabled_tools, slim ack envelope, job cancel process-group kill,
idempotency, audit content-free, connector allowlist lockstep, tools/list snapshot.
11. Corpus FTS provenance/hidden-text, duplicate label precision at fixed false-merge rate.

### 8.4 Revised phased backlog delta

Brief phases stand with amendments: Phase 0 benchmarks first (receipts); document worker v1
inspect/find/search/extract/render/compare + scan/OCR + transform; jobs/artifacts/review before corpus; forms CJK custom generator
in v1 scope not later polish; redaction preview/verify v1; signing verify-only, sign later custody gate; Docling/MinerU escalation
after benchmark, neither v1 default; semantic search, LibreOffice, RAW, URL fetch off/out default; muse2 profile disabled default.
Tool surface 18+2 §6.4 replaces brief §9.3 count/names. pikepdf.pdfa/sanitize reduce Ghostscript/veraPDF to fallback/gate.
PaperPilot/ pdfvision/docling.rs are design references, not dependencies.

### 8.5 Open decisions, safe defaults

| Decision | Safe default |
|---|---|
| Ghostscript AGPL subprocess | Invoke unmodified explicit fallback only |
| Signing key custody | Disabled, verify-only |
| muse2 document profile | Disabled |
| Docling vs MinerU escalation | Neither v1, benchmark first |
| GC-Net weights | Classical division until provenance pinned + win measured |
| DocQuad ONNX vs NCNN | ONNX if parity verified, NCNN fallback |
| UVDoc weights export | Self-export pinned checkpoint isolated build, no third-party trust |
| Marker/Surya OpenRAIL | Excluded until explicit acceptance, off-Pi if ever |
| Semantic corpus search | FTS only, embeddings optional profile |
| URL fetch | Off; enable per-profile SSRF-guarded |
| Password handling | password_ref/config/fd, never tool arg/log |
| Overwrite | False, expected_sha256 required true |
| Review threshold calibration | Conservative review, tune tune-split only |

### 8.6 Verification ledger and sources

Verified (V) 2026-12-24: seven receipt dimensions/EXIF/visual facts/contrast measurement/PoC quads and process; pi-muse 36
tools/source shape/Pi resources; DocAligner/DocQuadNet architecture, preprocess, confidence, TTA, snapping, licenses/sizes;
UVDoc/page-dewarp/GC-Net/Sauvola mechanisms; PP-OCRv6 tiers/ Japanese exclusion, RapidOCR det/cls/rec constants, OCRmyPDF
hooks/RapidOCR engine, Tesseract PSM/OEM; Docling/TableFormer/MinerU/Marker/Surya shape and license flags; pikepdf
object/save/form/pdfa/sanitize, qpdf transforms, pypdfium2 render/text, pdfcpu ops, veraPDF role, pyHanko PAdES/font subsetting,
redaction limits/leak; libvips/OpenCV Stitcher defaults/ECC/seams/Hugin/ ImageHash/ExifTool; external MCP inventories §6.2; MCP spec
outputSchema/ annotations/resources/prompts/progress/cancellation/tasks/elicitation and client non-support.

Assumed (A), prototype required: ML corners beat classical on pages 3/5; Japanese OCR/KV accuracy on thermal small print; UVDoc
benefit page 5 only; GC-Net-only shading retention; Pi latency/RSS every engine; Docling current RAM; CJK appearance quality;
flat-form registration residual; stitch seam quality; confidence calibration thresholds; connector progress/resources/elicitation
behavior; slim-ack envelope compatibility; cgroup delegation Pi.

Primary sources: upstream repos/docs/papers URLs inline per section; brief `document-processing-research-brief.md`; plan
`frankenstein-mcp-plan.md`; PoC `~/workspace/your_files/receipt-scan-test/{process_receipts.py,
fukuoka-receipts-scan-test-report.json}`; pi-muse source and connector doc §6.1. Research method Exa first, official
docs/papers/GitHub source; exact pointers opened, not snippets alone, where child slices verified. Remaining unknowns are benchmark
questions, not literature questions: run Phase 0 before defaults lock.
