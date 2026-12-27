# Vendored license texts (U2.0a)

Every hash-pinned ledger entry in `../ledger.json` vendors its license
text here at `licenses/<id>/LICENSE`, byte-exact from the pinned
upstream URL and sha256-verified against the entry's
`license_text_sha256`. `../gen_notice.py --check` fails on a missing,
drifted, or unexpected vendored text, and each entry's attribution
names its vendored path exactly (`license text: licenses/<id>/LICENSE`)
with the verbatim upstream copyright/notice line where one exists.
U2.1 (worker image) and the U2.0b host veraPDF install bundle these
vendored texts into the image / host install NOTICE; do not substitute
a mirror's license text.

Vendored in U2.0a (2026-12-25):

| Entry | License | License-text sha256 | Vendored path |
|---|---|---|---|
| docaligner-lcnet100 | Apache-2.0 | c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4 | `docaligner-lcnet100/LICENSE` |
| docaligner-fastvit-t8 | Apache-2.0 | c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4 | `docaligner-fastvit-t8/LICENSE` |
| rapidocr | Apache-2.0 | 3e0af25fdd06aa9586ae97adb00ea927ebe5a3805ac77d2d3a81ce5f55693333 | `rapidocr/LICENSE` |
| rapidocr-ppocrv6-small | Apache-2.0 | 3e0af25fdd06aa9586ae97adb00ea927ebe5a3805ac77d2d3a81ce5f55693333 | `rapidocr-ppocrv6-small/LICENSE` |
| rapidocr-ppocrv4-cls | Apache-2.0 | 3e0af25fdd06aa9586ae97adb00ea927ebe5a3805ac77d2d3a81ce5f55693333 | `rapidocr-ppocrv4-cls/LICENSE` |
| verapdf | MPL-2.0 chosen (dual GPL-3.0+/MPL-2.0+) | af175b9d96ee93c21a036152e1b905b0b95304d4ae8c2c921c7609100ba8df7e | `verapdf/LICENSE` |
| verapdf-profiles | CC BY 4.0 (statement in upstream README, vendored as-is) | 99902c7713ec72b5ad2c8c29552f938c7647b55bbfbabd37558e62a6006007d4 | `verapdf-profiles/LICENSE` |
| tesseract | Apache-2.0 | cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30 | `tesseract/LICENSE` |
| tesseract-traineddata | Apache-2.0 (explicitly gated, not cleared; see ledger) | cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30 | `tesseract-traineddata/LICENSE` |
| makeacopy-docquadnet-256 | Apache-2.0 (deferred v1.1, provenance only) | c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4 | `makeacopy-docquadnet-256/LICENSE` |
| uvdoc | MIT (deferred v1.1, provenance only) | cf80bdbde76b47756c7fa62b56854ae54902979016bb08a6ba2edbebf93e9b90 | `uvdoc/LICENSE` |
| gc-net-weights | MIT code license only (rejected; does not grant the weights) | 2fa58d878abc9ea7b2e4780e736eb45c904ace4cb167504b8549210f3d32df1e | `gc-net-weights/LICENSE` |

Vendored in U3.5 (2026-12-27):

| Entry | License | License-text sha256 | Vendored path |
|---|---|---|---|
| noto-sans-cjk | SIL Open Font License 1.1 (OFL-1.1) | 6a73f9541c2de74158c0e7cf6b0a58ef774f5a780bf191f2d7ec9cc53efe2bf2 | `noto-sans-cjk/LICENSE` |
| exiftool | Artistic-1.0-Perl chosen (dual Artistic or GPL-1+; BZZ.pm GPL-1+, Debian bookworm copyright) | 431ce1061e5912176e01d3aac7424f579a5914c0baa2d3cf356b9ed781c4df98 | `exiftool/LICENSE` |
