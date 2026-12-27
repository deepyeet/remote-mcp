# Document pack license & provenance ledger (U0.1, U2.0a pins)

Plan v2 unit `U0.1`. Machine-readable source of truth:
`deploy/doc-worker/ledger.json`. Validator/NOTICE generator:
`deploy/doc-worker/gen_notice.py`. Tests:
`deploy/doc-worker/tests/test_ledger.py`.

This ledger lists third-party components and licenses. Its job is to make
every license obligation a chosen, recorded decision instead of something
stumbled into at image-build time.

## Distribution posture

Private local-only OCI image builds on `vm-host`, transferred privately to
the Pi as a tarball in Phase 4. The image is **never published to a public
registry** without a separate AGPL/GPL compliance review and maintainer review
(plan v2 §9.3). Every entry therefore records both `local_private_ok` and
`public_image_obligations`: what private local use allows, and what public
redistribution would additionally require.

## Scope

One entry per candidate component, model, font, dataset, container layer,
and build/host tool named for Phases 0–4 in plan v2, the research brief
(candidate tables §5–§7, license tiers §8, MCP inspiration §9), and the deep
dive (algorithm stack §2–§5, MCP servers §6.2, synthesis §8). That includes
rejected and inspiration-only candidates, because recording *why* something
is excluded is what stops a later unit from re-adopting it casually. Host
platform mentions that are not document-pack dependencies (tailnet, systemd,
Hyper-V, languages) and unnamed future options (semantic embeddings, URL
fetch) get entries when a unit actually names a concrete implementation.
Transitive dependencies of inspiration-only projects are not separately
ledgered unless they are themselves candidates or traps (for example the
PyMuPDF dependency inside fillpdf/nfsarch33, recorded on those entries).

## Schema invariants (enforced by `gen_notice.py --check`)

- Separate fields for `code_license`, `weights_license`, `dataset_terms`,
  and `font_license`. A repository license never clears weights, fonts, or
  container layers; at least one of the four must be stated, shipped models
  must state `weights_license`, fonts `font_license`, datasets
  `dataset_terms`.
- Provenance fields: `upstream`, `upstream_commit`, `version_observed`,
  `license_text_sha256`, `conversion`, `conversion_script_commit`,
  `pinned_urls[]` (credential-free https, no query/fragment),
  `provenance_status` (`verified` = license identified in research marked
  V; `assumed`/`unknown` = not verified there), `source_refs`, plus
  `modifications`, `attribution`, and `notes`.
- **No invented pins.** U0.1 recorded license *identity* only (all pins
  null/empty, everything gated). U2.0a pinned the v1.0 models/engines
  below with observed artifacts; every other entry stays as U0.1 left it.
  Any entry that is unpinned, or whose provenance is `assumed`/`unknown`,
  must carry `required_before_use: true`. The adopting unit (U2.1 for the
  image, U4.3 for Docling/MinerU, and so on) pins commit + license-text
  hash + URLs, records the evidence, and only then flips the flag. A green
  `--check` means "internally consistent, honestly gated, and the U2.0a
  manifest cross-checks the ledger" — not "cleared to publish".
- **Amber never clears in place.** While an entry is tier `amber`,
  `required_before_use` must stay `true` even if it becomes fully pinned
  and verified: the pin is evidence for the provenance review, not
  clearance. Only after that review is recorded and the entry is
  re-tiered/re-usaged may it clear, under the normal rules for its new
  posture. Blocked/not-redistributed usages likewise stay gated, and
  inspiration-only entries are not used (`required_before_use: false`,
  `local_private_ok: false`).
- **Used means local-private-ok.** Every shipped/used usage (worker
  `embed`/`dynamic_link`/`decode_only_dynamic_link`/`invoke_unmodified`/
  `font_subset_embed`/`container_layer`, plus `host_embed`,
  `host_tooling`, `optional_escalation`, and Ghostscript's
  `private_local_exception`) must have `local_private_ok: true`; every
  excluded usage must have it `false`. A shipped entry that is not
  local-private-ok is a contradiction the validator rejects.
- **Clearing requires real attribution.** A cleared entry
  (`required_before_use: false` on a used usage) must be pinned
  (commit, license-text hash, URLs, conversion commit where applicable),
  `provenance_status: verified`, state `version_observed`, and carry
  real attribution: the verbatim upstream copyright/notice line plus the
  shipped license-text location, in the form
  `Copyright ...; license text: licenses/<id>/LICENSE` (a pinned URL
  location is also accepted). The template attribution on gated entries
  ("Retain upstream notices for ...") is intent, not notice, and the
  validator rejects it on any cleared entry, as it rejects a cleared
  entry with no license-text location.
- Entries are sorted by `id`; the NOTICE block below is generated
  deterministically from the ledger and `--check` fails if it drifts or
  if there is not exactly one generated NOTICE block. Regenerate with
  `python3 deploy/doc-worker/gen_notice.py --write-notice`.

## Tiers and usages

| Tier | Meaning | Allowed usages |
|---|---|---|
| green | MIT/BSD/Apache code **and** weights, OFL font, public-domain data | embed, dynamic link, invoke, optional escalation, font subset embed, container layer, host tooling, host embed, inspiration only, dataset not redistributed |
| yellow | MPL-2.0 embed (pikepdf, OCRmyPDF, veraPDF-by-MPL-choice), LGPL dynamic link (libvips, libheif+libde265), GPL CLI invoked unmodified (Poppler utils, ExifTool-by-Artistic-choice) or as optional escalation (Hugin, ImageMagick delegates) | embed, dynamic link, decode-only dynamic link, invoke unmodified, optional escalation, container layer, host tooling, host embed, inspiration only |
| amber | Provenance not yet pinned/reviewed: GC-Net weights, MinerU custom license and models, RapidOCR dicts/fonts, third-party UVDoc ONNX, PaperPilot, training datasets | blocked pending provenance, or dataset not redistributed. `local_private_ok` is false and `required_before_use` stays true while amber. |
| red | AGPL libraries, restricted weights (Marker/Surya OpenRAIL-M, DocTr++, rembg BRIA/ben3), unlicensed code (MCP_Documents, docuwarp, tomelliot/photo-to-scan), proprietary ML Kit, Stirling-PDF open-core, pillow-heif GPL wheel, x265 encoder | **inspiration only** — the single exception below |

`host_embed` means embedded in the host `remote-mcp` binary (for example
the Go MCP SDK and its Go dependencies), not in the worker image.
ImageMagick and Hugin are `optional_escalation` (not in the default
worker image; ImageMagick's loader is disabled and Hugin is a
hard-panorama fallback), and veraPDF plus its profiles are
`host_tooling` (occasional host/CI reference gate, JVM, not per-job on
the Pi). The generated NOTICE therefore splits into: (1) included in
the default private local worker image, (2) not in the default worker
image — host binary/tooling, optional escalation, or conditional
inclusion, and (3) not included. Nothing in section 2 may be described
as included in the worker image.

### Ghostscript exception (the only red-tier use)

Ghostscript stays tier **red** (AGPL-3.0). The exception is explicit and
narrow, recorded as an `exception` object the validator checks field by
field: `INCLUDE_GHOSTSCRIPT=1` includes the **unmodified CLI** as a
subprocess in the **private local** build only, gated by
`allow_ghostscript_fallback`, with the backend logged in the job manifest.
It is never linked, never redistributed modified, and
`INCLUDE_GHOSTSCRIPT=0` produces the AGPL-free image. No other entry may
use `private_local_exception`; the validator rejects it for any other id,
and Ghostscript's own usage is pinned to `private_local_exception`.
Ghostscript (like any `optional_escalation` entry) may clear
`required_before_use` to `false` only through the general clearing
procedure below — pinned, verified, versioned, real attribution — and
clearing does **not** enable it: `INCLUDE_GHOSTSCRIPT` at build time
and `allow_ghostscript_fallback` at runtime remain separate explicit
opt-ins, and the NOTICE lists it in the not-in-default section, never
as default worker content. The same applies to optional escalations:
clearing satisfies the pin/attribution gate only; the escalation stays
disabled until explicitly enabled.

### HEIC: pillow-heif wheel vs libheif+libde265

`pillow-heif-wheel` is **red / inspiration only**: the source is BSD-3, but
the binary wheel bundles the x265 HEVC encoder and is GPL-2.0 as a whole
(OCRmyPDF's HEIC extra has the same trap and is likewise red). The shipped
path is `libheif` + `libde265`, **yellow / decode-only dynamic link**:
HEIC/AVIF decode with no HEVC encode and no `libx265` in the image. The
validator pins all three postures so a later edit cannot quietly swap them.

### Noto Sans CJK (OFL) subset naming

`noto-sans-cjk` is a green font entry, usage `font_subset_embed`, for CJK
form appearances (Type0/Identity-H, `/ToUnicode`, per-document subset).
Recorded OFL rules: keep copyright and OFL notices with the embedded
subset; do not sell the font standalone; the PDF subset tag
(`ABCDEF+FontName`) identifies the subset and is not a standalone
modified-font distribution; check the pinned license text for a Reserved
Font Name declaration — a modified/subset font distributed *as a font file*
must not use the reserved font name (rename it) and must not imply author
endorsement. Exact font file, version, URL, and SHA-256 are pinned by the
adopting unit (U3.2) before use, like every other entry.

### Other recorded traps

- RapidOCR `tiny` is hard-forbidden for `ja`/`zh`/`auto` (router rejects
  `rapidocr_tiny`); the ledger note is validator-checked.
- PP-OCRv6 has **no cls model**: `rapidocr-ppocrv4-cls` is a distinct
  model entry for the bundled PP-OCRv4 classifier
  `ch_ppocr_mobile_v2.0_cls_mobile.onnx` (RapidOCR registry
  `onnx/PP-OCRv4/cls`), pinned separately from the PP-OCRv6 det/rec
  entries; neither pin clears the other. (U0.4 verified the bundled
  artifact is PP-OCRv4, not PP-OCRv5 as earlier recorded; the entry
  remains gated `required_before_use` with no pins recorded.)
- ImageHash (`imagehash`, phash/dhash near-duplicate candidates) is
  recorded as assumed BSD-2-Clause, provenance `assumed`, gated
  `required_before_use: true` until the pinned license text is verified;
  the deep dive marked the license "verify at pin", not verified.
- DocAligner/MakeACopy/UVDoc weight grants do not clear their training
  datasets; those are separate amber `not_redistributed` entries.
- Third-party UVDoc ONNX conversions and the sdcb GCDRNet wrapper do not
  grant upstream weights; both are amber blocked. UVDoc is self-exported
  from the pinned MIT checkpoint, DocQuadNet regenerated/pinned with a
  parity gate; conversion script commits are required before use.
- opencv-python wheels are yellow (bundled FFmpeg LGPL delegate); the
  pinned wheel contents are audited per arch in U2.1.
- Docling code is MIT but its layout/TableFormer model licenses
  (CDLA-Permissive-2.0 / Apache-2.0) make the escalation yellow; MinerU's
  custom Apache-based license keeps it amber blocked until the license text
  is pinned and reviewed. Both stay disabled by default until U4.3.

## How a later unit clears an entry

Clearing means flipping `required_before_use` to `false`. The validator
accepts that only when **all** of the following hold in the same commit:

1. Pin the exact artifact: `upstream_commit`, `version_observed` (the
   version actually observed/pinned; a cleared entry without it is
   rejected), credential-free `pinned_urls` (https, no credentials,
   query, fragment, spaces, or control characters), and
   `license_text_sha256` of the license text actually shipped; for
   converted models also `conversion_script_commit` and the model hash
   in `models/MANIFEST.sha256`.
2. Set `provenance_status: verified` only with evidence in `source_refs`;
   record any `modifications`.
3. Replace template attribution with real attribution: the verbatim
   upstream copyright/notice line plus the location of the shipped
   license text, e.g.
   `Copyright <holder>; license text: licenses/<id>/LICENSE`.
   Ship that license text at the named location (its hash is
   `license_text_sha256`). Template attribution ("Retain upstream
   notices for ...") and attribution with no license-text location are
   both rejected on a cleared entry.
4. Flip `required_before_use` to `false`, regenerate the NOTICE block,
   and keep `gen_notice.py --check` green.

Special cases:

- **Amber:** cannot clear in place, however complete the pin. Record
  the provenance review in `notes`, change tier/usage to the reviewed
  posture first, then clear under the rules above. While amber,
  `required_before_use` must stay `true`.
- **Optional escalation / Ghostscript:** may clear by the same procedure
  (pinned + verified + versioned + real attribution); otherwise they
  stay gated. Clearing is only the pin/attribution gate — it does not
  enable the escalation, does not set `INCLUDE_GHOSTSCRIPT`, and does
  not set `allow_ghostscript_fallback`. Those remain separate explicit
  opt-ins, and both stay in the NOTICE not-in-default section.
- **Red:** never changes tier to become usable — the Ghostscript
  exception is the only sanctioned shape, and its usage is pinned to
  `private_local_exception`.

## U2.0a v1.0 pins, waivers, deferrals (2026-12-25)

Plan v2.1 `U2.0a` / maintainer adjudication Decision F. Artifact hashes are in
`deploy/doc-worker/models/MANIFEST.sha256`, each filename+hash bound to
its owning ledger entry and cross-checked against that entry's notes by
`gen_notice.py --check` (swapping two artifacts' hashes fails). License
texts are vendored byte-exact at `deploy/doc-worker/licenses/<id>/LICENSE`
for every hash-pinned entry, sha256-checked against
`license_text_sha256` by the same `--check`; attributions quote the
verbatim upstream copyright/notice line and name the vendored path.
U2.1/U2.0b bundle the vendored texts, never a mirror substitute.

- **Pinned and cleared:** DocAligner `lcnet100`
  (`lcnet100_h_e_bifpn_256_fp32.onnx`, sha256 `f4117b78…`) and
  `fastvit_t8` (`fastvit_t8_h_e_bifpn_256_fp32.onnx`, `950070fd…`) at
  DocsaidLab/DocAligner commit `3275b0f0…` (tag 1.1.1), Apache-2.0,
  downloaded from the official Google Drive `file_id`s recorded upstream
  and hash-verified (third-party mirrors rejected as provenance
  substitutes; no pip runtime download). RapidOCR 3.10.1
  (commit `b6aaed12…`, wheel sha256 `2ee479ab…`) with
  PP-OCRv6-small det/rec (`090f04ab…` / `6f327246…`) and, separately,
  PP-OCRv4 cls `ch_ppocr_mobile_v2.0_cls_mobile.onnx` (`e47acedf…`),
  Apache-2.0, ModelScope v3.10.0 registry URLs; the RapidOCR wheel
  `rapidocr-3.10.1-py3-none-any.whl` (`2ee479ab…`) is likewise bound in
  the manifest. veraPDF 1.30.4
  (commit `0d326003…`, installer zip `04415ef3…`, MPL-2.0 chosen) and
  veraPDF validation profiles 1.30.4 (commit `8be0c882…`, CC BY 4.0,
  archive `veraPDF-validation-profiles-8be0c882….tar.gz` `0c23422b…`
  bound in the manifest) as
  **host/CI gate tooling only — per-job worker JVM inclusion is waived**
  (maintainer Decision F); the runtime reports `pikepdf.pdfa` verdicts honestly.
  Tesseract Debian bookworm `tesseract-ocr=5.3.0-2` (+ `libtesseract5`,
  amd64/arm64 package hashes in the manifest and both `libtesseract5`
  .deb URLs pinned in `pinned_urls`), Apache-2.0, exact-version
  apt pin plan for the U2.1 image.
- **Pin plan, explicitly gated (blocker):** `tesseract-traineddata`
  Debian bookworm `tesseract-ocr-{eng,jpn,jpn-vert,chi-sim,chi-tra}=1:4.1.0-2`
  package hashes are pinned and attribution is pinned verbatim to the
  Debian `debian/copyright` holders (Hewlett Packard Company /
  Google Inc., copyright-file sha256 `33fb8161…`, tessdata_fast 4.1.0
  tag commit `65727574…` LICENSE), but `required_before_use` stays
  `true` (`upstream_commit` deliberately null): U2.1 must verify the
  in-image .deb hashes against the manifest and the in-image Debian
  copyright file against the pinned sha256 before clearing; the
  attribution pin alone never clears it.
- **Deferred v1.1/post-U2.7 (excluded from v1.0, still gated):**
  DocQuadNet-256 (commit/license pinned for provenance; NCNN conversion
  and model hash unpinned) and UVDoc (commit/MIT license pinned;
  checkpoint and self-export unpinned; third-party ONNX stays amber).
- **Rejected/excluded:** GC-Net weights (amber; the MIT code license does
  not grant the weights) and `rapidocr-dicts-fonts` (amber; zero
  standalone dictionary/font files ship in v1.0).

## Generated NOTICE

Embedded in the worker image as `NOTICE` (with `sbom.spdx.json`) by U2.1.
Section 1 is the default worker image only; section 2 (host
binary/tooling, optional escalation, conditional Ghostscript) is not in
the default worker image and must not be described as included in it.
Do not edit between the markers; regenerate from the ledger. There must
be exactly one generated block; a second block fails `--check`.

<!-- BEGIN GENERATED NOTICE (deploy/doc-worker/gen_notice.py) -->
```text
remote-mcp document pack - third-party NOTICE (generated, do not edit)
Distribution posture: private local-only image; never publish publicly
without a separate license compliance review and maintainer review.
Entries with required_before_use=true are not cleared for use until
their upstream commit, license text hash, pinned URLs, observed
version, and real attribution are recorded. Clearing an entry in
the host/optional section does not enable it by default.

Included in the default private local worker image (or invoked by it):
- CPython (cpython) [green/container_layer]: code: PSF-2.0. Attribution: Copyright (c) 2001-2025 Python Software Foundation; All Rights Reserved; license text: licenses/cpython/LICENSE Public image: Public image: retain notices/attribution; no copyleft source offer expected for this entry alone.
- Debian bookworm slim base image layers (debian-bookworm-slim-base) [yellow/container_layer]: code: Mixed per-package licenses (audit SBOM at pin). Attribution: Debian bookworm packages, per-package copyright files under /usr/share/doc in the image; license text: deploy/doc-worker/sbom/packages.txt Public image: Public image: copyleft compliance required (license, notices, source/relink as applicable); do not publish without review.
- DocAligner FastViT-T8 heatmap model (docaligner-fastvit-t8) [green/embed]: code: Apache-2.0; weights: Apache-2.0 (official weights); dataset: Training dataset terms separate; datasets not redistributed. Attribution: "Apache License" "Version 2.0, January 2004" (no copyright line in pinned LICENSE; DocsaidLab/DocAligner commit 3275b0f07f8e99d8c01cb0774dea2549be1416b6); license text: licenses/docaligner-fastvit-t8/LICENSE Public image: Public image: retain notices/attribution; no copyleft source offer expected for this entry alone.
- DocAligner LCNet100 (PP-LCNet100) heatmap model (docaligner-lcnet100) [green/embed]: code: Apache-2.0; weights: Apache-2.0 (official weights); dataset: Training dataset terms separate; datasets not redistributed. Attribution: "Apache License" "Version 2.0, January 2004" (no copyright line in pinned LICENSE; DocsaidLab/DocAligner commit 3275b0f07f8e99d8c01cb0774dea2549be1416b6); license text: licenses/docaligner-lcnet100/LICENSE Public image: Public image: retain notices/attribution; no copyleft source offer expected for this entry alone.
- ExifTool (exiftool) [yellow/invoke_unmodified]: code: Artistic-1.0-Perl OR GPL-1.0+ (dual; Artistic choice recorded). Attribution: Copyright: 2003-2023, Phil Harvey (Artistic-1.0-Perl chosen from dual Artistic or GPL-1+; BZZ.pm GPL-1+, Debian bookworm 12.57+dfsg-1 copyright); license text: licenses/exiftool/LICENSE Public image: Public image: copyleft compliance required (license, notices, source/relink as applicable); do not publish without review.
- FFmpeg (bundled delegate in opencv-python wheels) (ffmpeg) [yellow/dynamic_link] [required_before_use]: code: LGPL-2.1 (wheel bundle; build flags must be audited). Attribution: Retain upstream notices for FFmpeg (bundled delegate in opencv-python wheels). Public image: Public image: copyleft compliance required (license, notices, source/relink as applicable); do not publish without review.
- fontTools (fonttools) [green/embed] [required_before_use]: code: MIT (assumed; verify at pin). Attribution: Retain upstream notices for fontTools. Public image: Public image: retain notices/attribution; no copyleft source offer expected for this entry alone.
- ImageHash (imagehash) [green/embed] [required_before_use]: code: BSD-2-Clause (assumed; verify at pin). Attribution: Retain upstream notices for ImageHash. Public image: Public image: retain notices/attribution; no copyleft source offer expected for this entry alone.
- libde265 (HEVC decoder) (libde265) [yellow/decode_only_dynamic_link] [required_before_use]: code: LGPL-3.0. Attribution: Retain upstream notices for libde265 (HEVC decoder). Public image: Public image: copyleft compliance required (license, notices, source/relink as applicable); do not publish without review.
- libheif (libheif) [yellow/decode_only_dynamic_link] [required_before_use]: code: LGPL-3.0. Attribution: Retain upstream notices for libheif. Public image: Public image: copyleft compliance required (license, notices, source/relink as applicable); do not publish without review.
- libvips (libvips) [yellow/dynamic_link] [required_before_use]: code: LGPL-2.1+. Attribution: Retain upstream notices for libvips. Public image: Public image: copyleft compliance required (license, notices, source/relink as applicable); do not publish without review.
- Noto Sans CJK (noto-sans-cjk) [green/font_subset_embed]: font: SIL Open Font License 1.1 (OFL-1.1; no Reserved Font Name declared in pinned LICENSE). Attribution: Copyright 2014-2021 Adobe (http://www.adobe.com/). Noto is a trademark of Google Inc. (notofonts/noto-cjk commit 523d033d6cb47f4a80c58a35753646f5c3608a78, OFL-1.1); license text: licenses/noto-sans-cjk/LICENSE Public image: Public image/PDFs may embed OFL subsets with copyright and OFL notice retained; the font itself must not be sold standalone, and any standalone modified font must follow OFL renaming rules.
- NumPy (numpy) [green/embed] [required_before_use]: code: BSD-3-Clause (assumed; verify at pin). Attribution: Retain upstream notices for NumPy. Public image: Public image: retain notices/attribution; no copyleft source offer expected for this entry alone.
- OCRmyPDF (ocrmypdf) [yellow/embed] [required_before_use]: code: MPL-2.0. Attribution: Retain upstream notices for OCRmyPDF. Public image: Public image: copyleft compliance required (license, notices, source/relink as applicable); do not publish without review.
- ONNX Runtime (onnx-runtime) [green/embed] [required_before_use]: code: MIT. Attribution: Retain upstream notices for ONNX Runtime. Public image: Public image: retain notices/attribution; no copyleft source offer expected for this entry alone.
- OpenCV (opencv) [green/embed] [required_before_use]: code: Apache-2.0. Attribution: Retain upstream notices for OpenCV. Public image: Public image: retain notices/attribution; no copyleft source offer expected for this entry alone.
- opencv-python wheel packaging (opencv-python-wheel) [yellow/embed] [required_before_use]: code: MIT packaging; wheels bundle FFmpeg LGPL-2.1. Attribution: Retain upstream notices for opencv-python wheel packaging. Public image: Public image: copyleft compliance required (license, notices, source/relink as applicable); do not publish without review.
- pdfcpu (pdfcpu) [green/invoke_unmodified] [required_before_use]: code: Apache-2.0. Attribution: Retain upstream notices for pdfcpu. Public image: Public image: retain notices/attribution; no copyleft source offer expected for this entry alone.
- PDFium (pdfium) [green/embed] [required_before_use]: code: BSD-style (PDFium) plus third-party deps to audit. Attribution: Retain upstream notices for PDFium. Public image: Public image: retain notices/attribution; no copyleft source offer expected for this entry alone.
- pdfminer.six (pdfminer-six) [green/embed] [required_before_use]: code: MIT (assumed; verify at pin). Attribution: Retain upstream notices for pdfminer.six. Public image: Public image: retain notices/attribution; no copyleft source offer expected for this entry alone.
- pdfplumber (pdfplumber) [green/embed] [required_before_use]: code: MIT. Attribution: Retain upstream notices for pdfplumber. Public image: Public image: retain notices/attribution; no copyleft source offer expected for this entry alone.
- pikepdf (incl. pikepdf.pdfa / pikepdf.sanitize / form) (pikepdf) [yellow/embed] [required_before_use]: code: MPL-2.0; wheels bundle qpdf Apache-2.0. Attribution: Retain upstream notices for pikepdf (incl. pikepdf.pdfa / pikepdf.sanitize / form). Public image: Public image: copyleft compliance required (license, notices, source/relink as applicable); do not publish without review.
- Pillow (pillow) [green/embed] [required_before_use]: code: MIT-CMU (HPND). Attribution: Retain upstream notices for Pillow. Public image: Public image: retain notices/attribution; no copyleft source offer expected for this entry alone.
- Poppler utils (pdftotext/pdftoppm/pdfinfo/pdffonts/pdfimages/pdfsig/pdfdetach) (poppler-utils) [yellow/invoke_unmodified] [required_before_use]: code: GPL-2.0-or-3.0 core. Attribution: Retain upstream notices for Poppler utils (pdftotext/pdftoppm/pdfinfo/pdffonts/pdfimages/pdfsig/pdfdetach). Public image: Public image: copyleft compliance required (license, notices, source/relink as applicable); do not publish without review.
- pyHanko (pyhanko) [green/embed] [required_before_use]: code: MIT. Attribution: Retain upstream notices for pyHanko. Public image: Public image: retain notices/attribution; no copyleft source offer expected for this entry alone.
- pypdf (pypdf) [green/embed] [required_before_use]: code: BSD-3-Clause. Attribution: Retain upstream notices for pypdf. Public image: Public image: retain notices/attribution; no copyleft source offer expected for this entry alone.
- pypdfium2 (pypdfium2) [green/embed] [required_before_use]: code: BSD-3-Clause / Apache-2.0 bindings. Attribution: Retain upstream notices for pypdfium2. Public image: Public image: retain notices/attribution; no copyleft source offer expected for this entry alone.
- pyvips (pyvips) [green/embed] [required_before_use]: code: MIT. Attribution: Retain upstream notices for pyvips. Public image: Public image: retain notices/attribution; no copyleft source offer expected for this entry alone.
- qpdf (qpdf) [green/embed] [required_before_use]: code: Apache-2.0. Attribution: Retain upstream notices for qpdf. Public image: Public image: retain notices/attribution; no copyleft source offer expected for this entry alone.
- RapidOCR (rapidocr) [green/embed]: code: Apache-2.0; weights: Apache-2.0 (explicit in default_models.yaml/MODEL_LICENSES.md); dataset: Dictionaries/fonts own terms (separate blocked entry). Attribution: Copyright (c) 2021 RapidOCR Authors. All rights reserved.; license text: licenses/rapidocr/LICENSE Public image: Public image: retain notices/attribution; no copyleft source offer expected for this entry alone.
- RapidOCR PP-OCRv4 cls model (ch_ppocr_mobile_v2.0_cls_mobile.onnx) (rapidocr-ppocrv4-cls) [green/embed]: code: Apache-2.0; weights: Apache-2.0. Attribution: Copyright (c) 2021 RapidOCR Authors. All rights reserved.; license text: licenses/rapidocr-ppocrv4-cls/LICENSE Public image: Public image: retain notices/attribution; no copyleft source offer expected for this entry alone.
- RapidOCR PP-OCRv6-medium models (rapidocr-ppocrv6-medium) [green/embed] [required_before_use]: code: Apache-2.0; weights: Apache-2.0; dataset: Dictionaries separate blocked entry. Attribution: Retain upstream notices for RapidOCR PP-OCRv6-medium models. Public image: Public image: retain notices/attribution; no copyleft source offer expected for this entry alone.
- RapidOCR PP-OCRv6-small models (rapidocr-ppocrv6-small) [green/embed]: code: Apache-2.0; weights: Apache-2.0; dataset: Dictionary embedded in rec ONNX; zero standalone dict/font files ship (rapidocr-dicts-fonts excluded). Attribution: Copyright (c) 2021 RapidOCR Authors. All rights reserved.; license text: licenses/rapidocr-ppocrv6-small/LICENSE Public image: Public image: retain notices/attribution; no copyleft source offer expected for this entry alone.
- RapidOCR PP-OCRv6-tiny models (rapidocr-ppocrv6-tiny) [green/embed] [required_before_use]: code: Apache-2.0; weights: Apache-2.0; dataset: Dictionaries separate blocked entry. Attribution: Retain upstream notices for RapidOCR PP-OCRv6-tiny models. Public image: Public image: retain notices/attribution; no copyleft source offer expected for this entry alone.
- SQLite FTS5 (via Python sqlite3) (sqlite-fts5) [green/embed] [required_before_use]: code: Public domain (SQLite; assumed, verify at pin). Attribution: Retain upstream notices for SQLite FTS5 (via Python sqlite3). Public image: Public image: retain notices/attribution; no copyleft source offer expected for this entry alone.
- Tesseract OCR (tesseract) [green/invoke_unmodified]: code: Apache-2.0. Attribution: "Apache License" "Version 2.0, January 2004" (no copyright line in pinned LICENSE; tesseract-ocr/tesseract commit 080da83cc51c4ef8b324a7e03146fe0bd7e0944b); license text: licenses/tesseract/LICENSE Public image: Public image: retain notices/attribution; no copyleft source offer expected for this entry alone.
- Tesseract traineddata (eng/jpn/jpn_vert/chi_sim/chi_tra) (tesseract-traineddata) [green/embed]: dataset: Apache-2.0 traineddata. Attribution: Copyright: 1988-1995 Hewlett Packard Company. 2006-2022 Google Inc. (verbatim Debian tesseract-lang 1:4.1.0-2 debian/copyright, Files: *); license text: licenses/tesseract-traineddata/LICENSE Public image: Public image: retain notices/attribution; no copyleft source offer expected for this entry alone.

Not in the default worker image - host binary/tooling, optional
escalation, or conditional inclusion (only when explicitly
enabled/pinned; Ghostscript only via INCLUDE_GHOSTSCRIPT):
- Ansible (host provisioning) (ansible) [yellow/host_tooling] [required_before_use]: code: GPL-3.0 (assumed; verify at pin). Attribution: Retain upstream notices for Ansible (host provisioning). Public image: Public image: copyleft compliance required (license, notices, source/relink as applicable); do not publish without review.
- DocAligner FastViT-SA24 heatmap model (docaligner-fastvit-sa24) [green/optional_escalation] [required_before_use]: code: Apache-2.0; weights: Apache-2.0 (official weights); dataset: Training dataset terms separate; datasets not redistributed. Attribution: Retain upstream notices for DocAligner FastViT-SA24 heatmap model. Public image: Public image: retain notices/attribution; no copyleft source offer expected for this entry alone.
- DocAligner PReg-LC050 point model (docaligner-preg-lc050) [green/optional_escalation] [required_before_use]: code: Apache-2.0; weights: Apache-2.0 (official weights); dataset: Training dataset terms separate; datasets not redistributed. Attribution: Retain upstream notices for DocAligner PReg-LC050 point model. Public image: Public image: retain notices/attribution; no copyleft source offer expected for this entry alone.
- Docker Buildx (multi-arch build) (docker-buildx) [green/host_tooling] [required_before_use]: code: Apache-2.0 (assumed; verify at pin). Attribution: Retain upstream notices for Docker Buildx (multi-arch build). Public image: Public image: retain notices/attribution; no copyleft source offer expected for this entry alone.
- Docling (docling) [yellow/optional_escalation] [required_before_use]: code: MIT; weights: Model licenses separate (CDLA-Permissive-2.0 / Apache-2.0 entries). Attribution: Retain upstream notices for Docling. Public image: Public image: copyleft compliance required (license, notices, source/relink as applicable); do not publish without review.
- Docling Layout Heron (RT-DETRv2) model (docling-layout-heron) [yellow/optional_escalation] [required_before_use]: weights: CDLA-Permissive-2.0 and/or Apache-2.0 (verify per artifact at pin). Attribution: Retain upstream notices for Docling Layout Heron (RT-DETRv2) model. Public image: Public image: copyleft compliance required (license, notices, source/relink as applicable); do not publish without review.
- Docling TableFormer / TableFormerV2 model (docling-tableformer) [yellow/optional_escalation] [required_before_use]: weights: CDLA-Permissive-2.0 (TableFormer) / Apache-2.0 (TableFormerV2 preview); verify at pin. Attribution: Retain upstream notices for Docling TableFormer / TableFormerV2 model. Public image: Public image: copyleft compliance required (license, notices, source/relink as applicable); do not publish without review.
- endesive (endesive) [green/optional_escalation] [required_before_use]: code: MIT. Attribution: Retain upstream notices for endesive. Public image: Public image: retain notices/attribution; no copyleft source offer expected for this entry alone.
- Ghostscript (unmodified CLI) (ghostscript) [red/private_local_exception] [required_before_use]: code: AGPL-3.0 or commercial (Artifex). Attribution: Retain upstream notices for Ghostscript (unmodified CLI). Public image: Public image must never include Ghostscript under this exception: INCLUDE_GHOSTSCRIPT=1 is private local-only, unmodified CLI subprocess only, never linked and never redistributed modified; public/AGPL-free builds set INCLUDE_GHOSTSCRIPT=0 and need separate AGPL compliance sign-off.
- Model Context Protocol Go SDK (go-mcp-sdk) [green/host_embed] [required_before_use]: code: MIT (assumed; verify at pin). Attribution: Retain upstream notices for Model Context Protocol Go SDK. Public image: Public image: retain notices/attribution; no copyleft source offer expected for this entry alone.
- Go toolchain (go-toolchain) [green/host_tooling] [required_before_use]: code: BSD-3-Clause (assumed; verify at pin). Attribution: Retain upstream notices for Go toolchain. Public image: Public image: retain notices/attribution; no copyleft source offer expected for this entry alone.
- golang.org/x/sys (golang-x-sys) [green/host_embed] [required_before_use]: code: BSD-3-Clause (assumed; verify at pin). Attribution: Retain upstream notices for golang.org/x/sys. Public image: Public image: retain notices/attribution; no copyleft source offer expected for this entry alone.
- google/jsonschema-go (google-jsonschema-go) [green/host_embed] [required_before_use]: code: Apache-2.0 (assumed; verify at pin). Attribution: Retain upstream notices for google/jsonschema-go. Public image: Public image: retain notices/attribution; no copyleft source offer expected for this entry alone.
- Hugin / libpano13 / enblend (hugin-libpano-enblend) [yellow/optional_escalation] [required_before_use]: code: GPL-2.0+. Attribution: Retain upstream notices for Hugin / libpano13 / enblend. Public image: Public image: copyleft compliance required (license, notices, source/relink as applicable); do not publish without review.
- ImageMagick (imagemagick) [yellow/optional_escalation] [required_before_use]: code: ImageMagick License (approx. Apache-2.0); delegates under own licenses. Attribution: Retain upstream notices for ImageMagick. Public image: Public image: copyleft compliance required (license, notices, source/relink as applicable); do not publish without review.
- img2pdf (img2pdf) [yellow/optional_escalation] [required_before_use]: code: LGPL (version to verify at pin). Attribution: Retain upstream notices for img2pdf. Public image: Public image: copyleft compliance required (license, notices, source/relink as applicable); do not publish without review.
- Intel text-image-super-resolution-0001 (intel-text-sr-0001) [green/optional_escalation] [required_before_use]: code: Apache-2.0; weights: Apache-2.0. Attribution: Retain upstream notices for Intel text-image-super-resolution-0001. Public image: Public image: retain notices/attribution; no copyleft source offer expected for this entry alone.
- LibRaw (libraw) [yellow/optional_escalation] [required_before_use]: code: LGPL-2.1 OR CDDL-1.0. Attribution: Retain upstream notices for LibRaw. Public image: Public image: copyleft compliance required (license, notices, source/relink as applicable); do not publish without review.
- LibreOffice (libreoffice) [yellow/optional_escalation] [required_before_use]: code: MPL-2.0 (assumed; verify at pin). Attribution: Retain upstream notices for LibreOffice. Public image: Public image: copyleft compliance required (license, notices, source/relink as applicable); do not publish without review.
- MakeACopy DocQuadNet-256 corner+mask model (makeacopy-docquadnet-256) [green/optional_escalation] [required_before_use]: code: Apache-2.0; weights: Apache-2.0 (NOTICE grants trained weights); dataset: Training datasets not redistributed; terms separate. Attribution: Copyright (C) 2026 Christian Kierdorf; "License: Apache License, Version 2.0 (as this project, see LICENSE)" (verbatim NOTICE item 12, DocQuadNet-256); license text: licenses/makeacopy-docquadnet-256/LICENSE Public image: Public image: retain notices/attribution; no copyleft source offer expected for this entry alone.
- MNN inference runtime (mnn) [green/optional_escalation] [required_before_use]: code: Apache-2.0 (assumed; verify at pin). Attribution: Retain upstream notices for MNN inference runtime. Public image: Public image: retain notices/attribution; no copyleft source offer expected for this entry alone.
- ncnn inference runtime (ncnn) [green/optional_escalation] [required_before_use]: code: BSD-3-Clause. Attribution: Retain upstream notices for ncnn inference runtime. Public image: Public image: retain notices/attribution; no copyleft source offer expected for this entry alone.
- OpenVINO runtime (openvino) [green/optional_escalation] [required_before_use]: code: Apache-2.0 (assumed; verify at pin). Attribution: Retain upstream notices for OpenVINO runtime. Public image: Public image: retain notices/attribution; no copyleft source offer expected for this entry alone.
- page-dewarp (lmmx fork; mzucker original) (page-dewarp) [green/optional_escalation] [required_before_use]: code: MIT. Attribution: Retain upstream notices for page-dewarp (lmmx fork; mzucker original). Public image: Public image: retain notices/attribution; no copyleft source offer expected for this entry alone.
- pnnx (NCNN conversion tool) (pnnx) [green/host_tooling] [required_before_use]: code: BSD-3-Clause (assumed; verify at pin). Attribution: Retain upstream notices for pnnx (NCNN conversion tool). Public image: Public image: retain notices/attribution; no copyleft source offer expected for this entry alone.
- PyPDFForm (pypdfform) [green/optional_escalation] [required_before_use]: code: MIT. Attribution: Retain upstream notices for PyPDFForm. Public image: Public image: retain notices/attribution; no copyleft source offer expected for this entry alone.
- PyTorch (escalation containers only) (pytorch) [green/optional_escalation] [required_before_use]: code: BSD-style (assumed; verify at pin). Attribution: Retain upstream notices for PyTorch (escalation containers only). Public image: Public image: retain notices/attribution; no copyleft source offer expected for this entry alone.
- rawpy (rawpy) [green/optional_escalation] [required_before_use]: code: MIT. Attribution: Retain upstream notices for rawpy. Public image: Public image: retain notices/attribution; no copyleft source offer expected for this entry alone.
- ReportLab (reportlab) [green/optional_escalation] [required_before_use]: code: BSD-style (assumed; verify at pin). Attribution: Retain upstream notices for ReportLab. Public image: Public image: retain notices/attribution; no copyleft source offer expected for this entry alone.
- Rootless Docker Engine (rootless-docker) [green/host_tooling] [required_before_use]: code: Apache-2.0 (assumed; verify at pin). Attribution: Retain upstream notices for Rootless Docker Engine. Public image: Public image: retain notices/attribution; no copyleft source offer expected for this entry alone.
- ScanTailor Advanced (scantailor-advanced) [yellow/optional_escalation] [required_before_use]: code: GPL-3.0. Attribution: Retain upstream notices for ScanTailor Advanced. Public image: Public image: copyleft compliance required (license, notices, source/relink as applicable); do not publish without review.
- scikit-image (scikit-image) [green/optional_escalation] [required_before_use]: code: BSD-3-Clause. Attribution: Retain upstream notices for scikit-image. Public image: Public image: retain notices/attribution; no copyleft source offer expected for this entry alone.
- SciPy (scipy) [green/optional_escalation] [required_before_use]: code: BSD-3-Clause (assumed; verify at pin). Attribution: Retain upstream notices for SciPy. Public image: Public image: retain notices/attribution; no copyleft source offer expected for this entry alone.
- unpaper (unpaper) [yellow/optional_escalation] [required_before_use]: code: GPL-2.0 project (some files MIT/Apache SPDX). Attribution: Retain upstream notices for unpaper. Public image: Public image: copyleft compliance required (license, notices, source/relink as applicable); do not publish without review.
- uv (Python package manager) (uv) [green/host_tooling] [required_before_use]: code: MIT OR Apache-2.0 (assumed; verify at pin). Attribution: Retain upstream notices for uv (Python package manager). Public image: Public image: retain notices/attribution; no copyleft source offer expected for this entry alone.
- UVDoc dewarp model (uvdoc) [green/optional_escalation] [required_before_use]: code: MIT; weights: MIT (released weights in repo); dataset: Training-image terms unclear; dataset not redistributed. Attribution: Copyright (c) 2023 Tanguy MAGNE; MIT License; license text: licenses/uvdoc/LICENSE Public image: Public image: retain notices/attribution; no copyleft source offer expected for this entry alone.
- veraPDF (verapdf) [yellow/host_tooling]: code: Dual GPL-3.0+ / MPL-2.0+ (MPL choice recorded). Attribution: "Mozilla Public License, version 2.0" (no copyright line in pinned LICENSE.MPL; dual GPL-3.0+/MPL-2.0+, MPL-2.0 chosen); license text: licenses/verapdf/LICENSE Public image: Public image: copyleft compliance required (license, notices, source/relink as applicable); do not publish without review.
- veraPDF validation profiles (verapdf-profiles) [green/host_tooling]: dataset: CC BY 4.0. Attribution: © 2015 [veraPDF Consortium](http://www.verapdf.org); "This work is licensed under a [Creative Commons Attribution 4.0 International (CC BY 4.0)](https://creativecommons.org/licenses/by/4.0/)"; license text: licenses/verapdf-profiles/LICENSE Public image: Public image: retain notices/attribution; no copyleft source offer expected for this entry alone.

Not included (inspiration only, blocked pending provenance, or dataset
terms that forbid redistribution); do not copy code, weights, or data:
- azzindani-mcp-documents, community-sr-weights, coreprocess-loupe-mcp, danielgatis-docscan, docaligner-training-datasets, docling-mcp, docling-rs, docscan-salehjg, docscanner-porcupin26, doctr-plusplus, docuwarp, easyocr, fillpdf, flatstitch, gc-net-weights, gcdrnet-drnet, google-ml-kit, gridstitcher, indra-onnx-ocr, jbig2, jztan-pdf-mcp, llama-cpp, makeacopy-training-datasets, marker, markitdown-mcp, mattn-go-sqlite3, mcp-filesystem-reference, mineru, mineru-models, mineru-open-mcp, modernc-sqlite, mupdf, nfsarch33-pdf-mcp-server, ocrmypdf-heic-extra, olmocr, open-doc-scanner, openscan-flutter, openscan-mlkit-wrapper, oss-document-scanner, paddleocr, paperpilot, pdf-js, pdfrw, pdftext, piexif, pillow-heif-wheel, podman, pymupdf, rapidocr-dicts-fonts, real-esrgan, realdae-dataset, rembg-ben3-dinov3, rembg-bria-rmbg, rembg-code, rembg-u2net, sandraschi-ocr-mcp, simd-gcdrnet, smartdoc-dataset, stirling-pdf, surya, synthetic-fixture-corpus, tomelliot-photo-to-scan, twoer-pdf-toolbox-mcp, uvdoc-third-party-onnx, uvdoc-training-images, x265, yamadashy-pdfvision
```
<!-- END GENERATED NOTICE -->
