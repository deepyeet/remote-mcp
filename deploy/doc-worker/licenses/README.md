# Pinned license texts (U2.0a)

License texts are not vendored as copies in U2.0a. Each pinned ledger entry
in `../ledger.json` records the exact upstream license-text URL (at the
pinned commit) and its `license_text_sha256`; `../gen_notice.py --check`
cross-checks `../models/MANIFEST.sha256` artifact hashes against the ledger
notes. U2.1 (worker image) and the U2.0b host veraPDF install must fetch each
license text from its pinned URL, verify the recorded sha256, and bundle the
verified text into the image / host install NOTICE before any use. A hash
mismatch fails closed; do not substitute a mirror's license text.

Pinned in U2.0a (2026-12-25):

| Entry | License | License-text sha256 |
|---|---|---|
| docaligner-lcnet100 / docaligner-fastvit-t8 | Apache-2.0 | c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4 |
| rapidocr / rapidocr-ppocrv6-small / rapidocr-ppocrv4-cls | Apache-2.0 | 3e0af25fdd06aa9586ae97adb00ea927ebe5a3805ac77d2d3a81ce5f55693333 |
| verapdf | MPL-2.0 chosen (dual GPL-3.0+/MPL-2.0+) | af175b9d96ee93c21a036152e1b905b0b95304d4ae8c2c921c7609100ba8df7e |
| verapdf-profiles | CC BY 4.0 (statement in upstream README) | 99902c7713ec72b5ad2c8c29552f938c7647b55bbfbabd37558e62a6006007d4 |
| tesseract / tesseract-traineddata | Apache-2.0 | cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30 |

Deferred/rejected provenance only (not v1.0, still gated): DocQuadNet-256
(Apache-2.0, same license-text hash as DocAligner), UVDoc (MIT,
cf80bdbde76b47756c7fa62b56854ae54902979016bb08a6ba2edbebf93e9b90), GC-Net code
(MIT, 2fa58d878abc9ea7b2e4780e736eb45c904ace4cb167504b8549210f3d32df1e; the
code license does not grant the weights, which stay amber/rejected).
