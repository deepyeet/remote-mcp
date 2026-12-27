"""U0.1 ledger tests: valid ledger, tier invariants, NOTICE consistency.

Runnable with pytest (plan acceptance) or plain unittest, from repo root:
    uv run --no-project --with pytest python -m pytest deploy/doc-worker/tests/test_ledger.py -q
    python3 -m unittest discover -s deploy/doc-worker/tests -v
    python3 deploy/doc-worker/tests/test_ledger.py
"""

from __future__ import annotations

import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path

DOC_WORKER = Path(__file__).resolve().parent.parent
REPO = DOC_WORKER.parent.parent
sys.path.insert(0, str(DOC_WORKER))

import gen_notice  # noqa: E402

LEDGER_PATH = DOC_WORKER / "ledger.json"
MARKDOWN_PATH = REPO / "docs" / "license-ledger.md"

# Core coverage: shipped engines/models/fonts/datasets for Phases 0-4 plus
# the named traps.  Deleting one of these entries must fail the suite even
# though gen_notice only hard-requires the invariant subset.
EXPECTED_IDS = {
    # runtime / container / host
    "cpython", "debian-bookworm-slim-base", "onnx-runtime", "ncnn", "numpy",
    "sqlite-fts5", "rootless-docker", "ansible", "uv",
    # scan / image
    "docaligner-lcnet100", "docaligner-fastvit-t8", "makeacopy-docquadnet-256",
    "uvdoc", "gc-net-weights", "page-dewarp", "opencv", "opencv-python-wheel",
    "ffmpeg", "pillow", "libvips", "pyvips", "imagemagick", "exiftool",
    "imagehash",
    "pillow-heif-wheel", "libheif", "libde265", "x265", "hugin-libpano-enblend",
    "scantailor-advanced", "unpaper", "intel-text-sr-0001", "img2pdf",
    # OCR / layout
    "ocrmypdf", "ocrmypdf-heic-extra", "rapidocr", "rapidocr-ppocrv6-small",
    "rapidocr-ppocrv6-medium", "rapidocr-ppocrv6-tiny", "rapidocr-dicts-fonts",
    "rapidocr-ppocrv4-cls",
    "paddleocr", "tesseract", "tesseract-traineddata", "easyocr", "docling",
    "docling-layout-heron", "docling-tableformer", "mineru", "mineru-models",
    "marker", "surya", "olmocr",
    # PDF / forms / fonts
    "qpdf", "pikepdf", "pdfium", "pypdfium2", "pypdf", "pdfplumber",
    "poppler-utils", "pymupdf", "mupdf", "ghostscript", "verapdf",
    "verapdf-profiles", "pdfcpu", "stirling-pdf", "pyhanko", "endesive",
    "fonttools", "noto-sans-cjk", "fillpdf", "libreoffice",
    # datasets / inspiration traps
    "docaligner-training-datasets", "makeacopy-training-datasets",
    "uvdoc-training-images", "synthetic-fixture-corpus", "doctr-plusplus",
    "docuwarp", "google-ml-kit", "rembg-bria-rmbg", "real-esrgan",
    "azzindani-mcp-documents", "nfsarch33-pdf-mcp-server", "paperpilot",
}


def load_ledger() -> dict:
    return json.loads(LEDGER_PATH.read_text(encoding="utf-8"))


def entry(ledger: dict, entry_id: str) -> dict:
    return next(e for e in ledger["entries"] if e["id"] == entry_id)


class LedgerTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.ledger = load_ledger()

    def mutated(self, entry_id: str, **changes) -> dict:
        ledger = copy.deepcopy(self.ledger)
        entry(ledger, entry_id).update(changes)
        return ledger

    def cleared(self, entry_id: str, **changes) -> dict:
        """A fully pinned/verified/versioned entry with real attribution,
        cleared required_before_use=false, plus optional overrides."""
        pin = {
            "upstream_commit": "0123456789abcdef",
            "license_text_sha256": "a" * 64,
            "pinned_urls": [f"https://example.invalid/{entry_id}"],
            "version_observed": "1.2.3 pinned",
            "provenance_status": "verified",
            "attribution": (
                f"Copyright Example Holder; "
                f"license text: licenses/{entry_id}/LICENSE"
            ),
            "required_before_use": False,
        }
        pin.update(changes)
        return self.mutated(entry_id, **pin)

    def assertInvalid(self, ledger: dict, needle: str = "") -> None:
        errors = gen_notice.validate_ledger(ledger)
        self.assertTrue(errors, "expected validation errors, got none")
        if needle:
            self.assertTrue(
                any(needle in e for e in errors),
                f"expected an error containing {needle!r}, got {errors}",
            )


class TestRealLedger(LedgerTestCase):
    def test_ledger_valid_and_notice_consistent(self) -> None:
        self.assertEqual(gen_notice.validate_ledger(self.ledger), [])
        self.assertEqual(gen_notice.check(LEDGER_PATH, MARKDOWN_PATH), [])

    def test_cli_check_exit_zero(self) -> None:
        self.assertEqual(gen_notice.main(["--check"]), 0)

    def test_expected_coverage_present(self) -> None:
        ids = {e["id"] for e in self.ledger["entries"]}
        self.assertEqual(EXPECTED_IDS - ids, set())

    def test_entries_sorted_unique(self) -> None:
        ids = [e["id"] for e in self.ledger["entries"]]
        self.assertEqual(ids, sorted(ids))
        self.assertEqual(len(ids), len(set(ids)))

    # U2.0a pinned/cleared v1.0 entries; everything else keeps the U0.1
    # honestly-gated posture unless it is inspiration-only.
    U20A_CLEARED = {
        "docaligner-lcnet100", "docaligner-fastvit-t8", "rapidocr",
        "rapidocr-ppocrv6-small", "rapidocr-ppocrv4-cls", "tesseract",
        "verapdf", "verapdf-profiles",
    }
    # Commit/license pinned for provenance only; still gated.
    U20A_GATED_PINS = {
        "makeacopy-docquadnet-256", "uvdoc",
        "gc-net-weights",
    }
    # U2.1b cleared on built-image evidence (container layers clear
    # on digest+SBOM, traineddata on in-image hash verification).
    U21B_CLEARED = {
        "cpython", "debian-bookworm-slim-base", "tesseract-traineddata",
    }
    # U3.5 cleared on Decision 4 pins (pinned Noto Sans CJK TTC +
    # Debian bookworm libimage-exiftool-perl=12.57+dfsg-1).
    U35_CLEARED = {
        "noto-sans-cjk", "exiftool",
    }

    def test_no_invented_pins(self) -> None:
        for e in self.ledger["entries"]:
            if e["id"] in self.U21B_CLEARED:
                self.assertFalse(e["required_before_use"], e["id"])
                self.assertIn("U2.1b CLEARED", e["notes"], e["id"])
            elif e["id"] in self.U35_CLEARED:
                self.assertFalse(e["required_before_use"], e["id"])
                self.assertIn("U3.5 CLEARED", e["notes"], e["id"])
                self.assertTrue(e["upstream_commit"], e["id"])
                self.assertTrue(e["license_text_sha256"], e["id"])
                self.assertTrue(e["pinned_urls"], e["id"])
                self.assertTrue(e["version_observed"], e["id"])
            elif e["id"] in self.U20A_CLEARED:
                self.assertFalse(e["required_before_use"], e["id"])
                self.assertTrue(e["upstream_commit"], e["id"])
                self.assertTrue(e["license_text_sha256"], e["id"])
                self.assertTrue(e["pinned_urls"], e["id"])
                self.assertTrue(e["version_observed"], e["id"])
            elif e["id"] in self.U20A_GATED_PINS:
                self.assertTrue(e["required_before_use"], e["id"])
            elif e["usage"] != "inspiration_only":
                self.assertIsNone(e["upstream_commit"], e["id"])
                self.assertIsNone(e["license_text_sha256"], e["id"])
                self.assertEqual(e["pinned_urls"], [], e["id"])
                self.assertTrue(e["required_before_use"], e["id"])

    def test_u20a_exact_pins(self) -> None:
        pins = {
            "docaligner-lcnet100": (
                "3275b0f07f8e99d8c01cb0774dea2549be1416b6",
                "f4117b786e3a18470f3865c93f3c2bd69d9b998edd60f385574a5c665e79594e"),
            "docaligner-fastvit-t8": (
                "3275b0f07f8e99d8c01cb0774dea2549be1416b6",
                "950070fd4a46e25d46db7c35d0ed77612d9063f70d4543c7c504f0da6a943a89"),
            "rapidocr-ppocrv6-small": (
                "b6aaed126997e958f6bd750780dd9de1e0a79bea",
                "090f04abcd9d9a7498bc4ebf677e4cb9bdce1fe4197ddb7e529f1ef44e1ff94f"),
            "rapidocr-ppocrv4-cls": (
                "b6aaed126997e958f6bd750780dd9de1e0a79bea",
                "e47acedf663230f8863ff1ab0e64dd2d82b838fceb5957146dab185a89d6215c"),
            "verapdf": (
                "0d326003b1f5b572bde3346b6d650fa2d465dd00",
                "04415ef3f149526a3048b9889723e81320ddf013bd891bcc7f0f297f3eadcc23"),
            "verapdf-profiles": (
                "8be0c882c7915978482eb4beb0b49c113a30d6d6",
                "99902c7713ec72b5ad2c8c29552f938c7647b55bbfbabd37558e62a6006007d4"),
            "tesseract": (
                "080da83cc51c4ef8b324a7e03146fe0bd7e0944b",
                "311fed91c7311cfee54c28a0f21d700377b8131a9d114628d36d2563f99e1730"),
        }
        for eid, (commit, sha) in pins.items():
            e = entry(self.ledger, eid)
            self.assertEqual(e["upstream_commit"], commit, eid)
            self.assertIn(sha, e["notes"], eid)
            self.assertFalse(e["required_before_use"], eid)
        # RapidOCR rec + wheel hashes, Tesseract traineddata blocker.
        self.assertIn("6f327246b50388f3c176ae304bd95767ea6dc0c9ae92153ef8cbe210b3c14884",
                      entry(self.ledger, "rapidocr-ppocrv6-small")["notes"])
        td = entry(self.ledger, "tesseract-traineddata")
        self.assertFalse(td["required_before_use"])
        self.assertEqual(td["upstream_commit"],
                         "65727574dfcd264acbb0c3e07860e4e9e9b22185")
        self.assertIn("U2.1b CLEARED", td["notes"])
        self.assertIn("1:4.1.0-2", td["notes"])
        self.assertIn("BLOCKER", td["notes"])

    def test_u20a_deferred_rejected_excluded(self) -> None:
        for eid in ("makeacopy-docquadnet-256", "uvdoc"):
            e = entry(self.ledger, eid)
            self.assertEqual(e["usage"], "optional_escalation", eid)
            self.assertTrue(e["required_before_use"], eid)
            self.assertIn("DEFERRED", e["notes"], eid)
        gc = entry(self.ledger, "gc-net-weights")
        self.assertEqual((gc["tier"], gc["usage"]),
                         ("amber", "blocked_pending_provenance"))
        self.assertIn("REJECTED", gc["notes"])
        df = entry(self.ledger, "rapidocr-dicts-fonts")
        self.assertEqual((df["tier"], df["usage"]),
                         ("amber", "blocked_pending_provenance"))
        self.assertIn("EXCLUDED", df["notes"])
        # Posture drift must fail validation, not just differ.
        self.assertInvalid(self.mutated("uvdoc", usage="embed"), "uvdoc")
        self.assertInvalid(
            self.mutated("docaligner-lcnet100", required_before_use=True),
            "docaligner-lcnet100")
        self.assertInvalid(
            self.mutated("gc-net-weights", notes="pinned and ready"),
            "gc-net-weights")

    def test_u20a_model_manifest_cross_check(self) -> None:
        manifest = DOC_WORKER / "models" / "MANIFEST.sha256"
        self.assertEqual(
            gen_notice.validate_model_manifest(manifest, self.ledger), [])
        with tempfile.TemporaryDirectory() as td:
            bad = Path(td) / "MANIFEST.sha256"
            text = manifest.read_text(encoding="utf-8")
            bad.write_text(text.replace("f4117b78", "f4117b79", 1),
                           encoding="utf-8")
            errors = gen_notice.validate_model_manifest(bad, self.ledger)
            self.assertTrue(any("drift" in e for e in errors), errors)
            bad.write_text(text.splitlines()[0] + "\n", encoding="utf-8")
            errors = gen_notice.validate_model_manifest(bad, self.ledger)
            self.assertTrue(any("missing" in e for e in errors), errors)

    def test_notice_render_is_deterministic(self) -> None:
        first = gen_notice.render_notice(self.ledger)
        second = gen_notice.render_notice(load_ledger())
        self.assertEqual(first, second)
        self.assertIn("private local-only", first)
        self.assertIn("ghostscript", first)
        # Inspiration-only traps are listed as not included, never shipped.
        worker_section = first.split("Not in the default worker image")[0]
        self.assertNotIn("pymupdf", worker_section)
        self.assertIn("pymupdf", first.split("Not included")[1])

    def test_notice_sections_split_worker_vs_not_default(self) -> None:
        notice = gen_notice.render_notice(self.ledger)
        worker, rest = notice.split("Not in the default worker image", 1)
        not_default, excluded = rest.split("Not included", 1)
        self.assertIn("Included in the default private local worker image", worker)
        # Default worker content.
        for eid in ("pillow", "rapidocr", "imagehash", "rapidocr-ppocrv4-cls"):
            self.assertIn(f"({eid})", worker, eid)
        # Host/optional/conditional: never claimed as worker content.
        for eid in (
            "imagemagick",
            "hugin-libpano-enblend",
            "verapdf",
            "verapdf-profiles",
            "go-mcp-sdk",
            "golang-x-sys",
            "google-jsonschema-go",
            "ghostscript",
            "docling",
            "ansible",
        ):
            self.assertNotIn(f"({eid})", worker, eid)
            self.assertIn(f"({eid})", not_default, eid)
        self.assertIn("pymupdf", excluded)

    def test_imagehash_assumed_bsd2_gated(self) -> None:
        e = entry(self.ledger, "imagehash")
        self.assertEqual((e["tier"], e["usage"]), ("green", "embed"))
        self.assertIn("BSD-2", e["code_license"])
        self.assertEqual(e["provenance_status"], "assumed")
        self.assertTrue(e["required_before_use"])
        self.assertTrue(e["local_private_ok"])

    def test_ppocrv4_cls_distinguished_from_v6(self) -> None:
        # U0.4 verified the bundled cls artifact is PP-OCRv4
        # (ch_ppocr_mobile_v2.0_cls_mobile.onnx, registry
        # onnx/PP-OCRv4/cls), not PP-OCRv5.
        cls = entry(self.ledger, "rapidocr-ppocrv4-cls")
        self.assertEqual(cls["kind"], "model")
        self.assertEqual(cls["usage"], "embed")
        self.assertTrue(cls["weights_license"])
        self.assertIn("PP-OCRv4", cls["name"])
        self.assertIn("ch_ppocr_mobile_v2.0_cls_mobile.onnx", cls["name"])
        self.assertNotIn("PP-OCRv5", cls["name"])
        self.assertNotIn("PP-OCRv5", cls["upstream"])
        self.assertIn("PP-OCRv6 has no cls", cls["notes"])
        self.assertIn("ch_ppocr_mobile_v2.0_cls_mobile.onnx", cls["notes"])
        self.assertIn("onnx/PP-OCRv4/cls", cls["notes"])
        # U2.0a pinned and cleared separately from the v6 det/rec pin.
        self.assertFalse(cls["required_before_use"])
        self.assertEqual(cls["upstream_commit"],
                         "b6aaed126997e958f6bd750780dd9de1e0a79bea")
        self.assertTrue(cls["license_text_sha256"])
        self.assertTrue(cls["version_observed"])
        self.assertTrue(any("PP-OCRv4/cls" in u
                            for u in cls["pinned_urls"]))
        for eid in (
            "rapidocr-ppocrv6-small",
            "rapidocr-ppocrv6-medium",
            "rapidocr-ppocrv6-tiny",
        ):
            self.assertIn("no cls model", entry(self.ledger, eid)["notes"], eid)
            self.assertIn("rapidocr-ppocrv4-cls", entry(self.ledger, eid)["notes"], eid)

    def test_not_default_reclassifications(self) -> None:
        expected = {
            "imagemagick": "optional_escalation",
            "hugin-libpano-enblend": "optional_escalation",
            "verapdf": "host_tooling",
            "verapdf-profiles": "host_tooling",
            "go-mcp-sdk": "host_embed",
        }
        for eid, usage in expected.items():
            self.assertEqual(entry(self.ledger, eid)["usage"], usage, eid)
            self.assertNotIn(usage, gen_notice.WORKER_USAGES, eid)

    def test_ghostscript_exception_shape(self) -> None:
        gs = entry(self.ledger, "ghostscript")
        self.assertEqual(gs["tier"], "red")
        self.assertEqual(gs["usage"], "private_local_exception")
        self.assertEqual(gs["exception"]["build_arg"], "INCLUDE_GHOSTSCRIPT")
        self.assertEqual(gs["exception"]["scope"], "private_local_only")
        self.assertTrue(gs["local_private_ok"])

    def test_heic_postures(self) -> None:
        wheel = entry(self.ledger, "pillow-heif-wheel")
        self.assertEqual((wheel["tier"], wheel["usage"]), ("red", "inspiration_only"))
        for eid in ("libheif", "libde265"):
            e = entry(self.ledger, eid)
            self.assertEqual((e["tier"], e["usage"]), ("yellow", "decode_only_dynamic_link"))

    def test_noto_ofl_subset_rules_recorded(self) -> None:
        noto = entry(self.ledger, "noto-sans-cjk")
        self.assertEqual(noto["kind"], "font")
        self.assertIn("OFL", noto["font_license"])
        self.assertIn("reserved font name", noto["notes"].lower())
        self.assertIn("subset", noto["notes"].lower())


class TestInvalidLedgers(LedgerTestCase):
    def test_red_non_inspiration_fails(self) -> None:
        self.assertInvalid(self.mutated("pymupdf", usage="embed"), "pymupdf")

    def test_red_local_private_ok_fails(self) -> None:
        self.assertInvalid(self.mutated("marker", local_private_ok=True), "marker")

    def test_exception_reserved_for_ghostscript(self) -> None:
        ledger = self.mutated(
            "pymupdf",
            usage="private_local_exception",
            local_private_ok=True,
            required_before_use=True,
            exception={
                "kind": "include_ghostscript",
                "scope": "private_local_only",
                "build_arg": "INCLUDE_GHOSTSCRIPT",
                "invoke": "unmodified_cli_subprocess_only",
            },
        )
        self.assertInvalid(ledger, "reserved for ghostscript")

    def test_ghostscript_without_exception_fails(self) -> None:
        ledger = copy.deepcopy(self.ledger)
        del entry(ledger, "ghostscript")["exception"]
        self.assertInvalid(ledger, "exception")

    def test_ghostscript_exception_scope_drift_fails(self) -> None:
        ledger = copy.deepcopy(self.ledger)
        entry(ledger, "ghostscript")["exception"]["scope"] = "public"
        self.assertInvalid(ledger, "exception.scope")

    def test_ghostscript_retier_fails(self) -> None:
        self.assertInvalid(self.mutated("ghostscript", tier="yellow"), "ghostscript")

    def test_pillow_heif_wheel_retier_fails(self) -> None:
        self.assertInvalid(
            self.mutated("pillow-heif-wheel", tier="green", usage="embed"),
            "pillow-heif-wheel",
        )

    def test_libheif_encode_path_fails(self) -> None:
        self.assertInvalid(self.mutated("libheif", usage="dynamic_link"), "libheif")

    def test_noto_subset_rule_removal_fails(self) -> None:
        self.assertInvalid(
            self.mutated("noto-sans-cjk", notes="OFL font."),
            "noto-sans-cjk",
        )

    def test_amber_embed_fails(self) -> None:
        self.assertInvalid(
            self.mutated("gc-net-weights", usage="embed", local_private_ok=True),
            "gc-net-weights",
        )

    def test_missing_field_fails(self) -> None:
        ledger = copy.deepcopy(self.ledger)
        del entry(ledger, "pikepdf")["public_image_obligations"]
        self.assertInvalid(ledger, "missing required field")

    def test_unknown_field_fails(self) -> None:
        self.assertInvalid(self.mutated("pikepdf", surprise=True), "unknown field")

    def test_missing_invariant_entry_fails(self) -> None:
        ledger = copy.deepcopy(self.ledger)
        ledger["entries"] = [e for e in ledger["entries"] if e["id"] != "x265"]
        self.assertInvalid(ledger, "missing invariant entries")

    def test_duplicate_and_unsorted_fail(self) -> None:
        ledger = copy.deepcopy(self.ledger)
        ledger["entries"].append(copy.deepcopy(ledger["entries"][0]))
        self.assertInvalid(ledger)
        ledger = copy.deepcopy(self.ledger)
        ledger["entries"] = list(reversed(ledger["entries"]))
        self.assertInvalid(ledger, "sorted by id")

    def test_unpinned_without_required_before_use_fails(self) -> None:
        self.assertInvalid(
            self.mutated("pikepdf", required_before_use=False),  # unpinned post-U2.0a
            "required_before_use",
        )

    def test_assumed_provenance_without_gate_fails(self) -> None:
        # Pin everything except provenance status: assumed still gates.
        ledger = self.mutated(
            "fonttools",
            upstream_commit="0123456789abcdef",
            license_text_sha256="a" * 64,
            pinned_urls=["https://example.invalid/fonttools"],
            required_before_use=False,
        )
        self.assertInvalid(ledger, "provenance_status")

    def test_fully_pinned_verified_entry_may_clear_gate(self) -> None:
        self.assertEqual(gen_notice.validate_ledger(self.cleared("rapidocr")), [])

    def test_cleared_template_attribution_fails(self) -> None:
        ledger = self.cleared(
            "rapidocr",
            attribution="Retain upstream notices for RapidOCR.",
        )
        self.assertInvalid(ledger, "template attribution")

    def test_cleared_without_license_text_location_fails(self) -> None:
        ledger = self.cleared(
            "rapidocr", attribution="Copyright Example Holder."
        )
        self.assertInvalid(ledger, "license-text location")

    def test_cleared_without_version_observed_fails(self) -> None:
        ledger = self.cleared("rapidocr", version_observed=None)
        self.assertInvalid(ledger, "version_observed")

    def test_public_obligations_required(self) -> None:
        self.assertInvalid(
            self.mutated("pikepdf", public_image_obligations=[]),
            "public_image_obligations",
        )
        self.assertInvalid(
            self.mutated("pikepdf", public_image_obligations=["Ship it."]),
            "public-image obligation",
        )

    def test_bad_hash_commit_and_urls_fail(self) -> None:
        self.assertInvalid(
            self.mutated("qpdf", license_text_sha256="not-a-hash"),
            "license_text_sha256",
        )
        self.assertInvalid(
            self.mutated("qpdf", upstream_commit="xyz"), "upstream_commit"
        )
        self.assertInvalid(
            self.mutated("qpdf", pinned_urls=["https://user:pw@example.invalid/qpdf"]),
            "pinned_url",
        )
        self.assertInvalid(
            self.mutated("qpdf", pinned_urls=["https://example.invalid/qpdf?token=1"]),
            "pinned_url",
        )
        self.assertInvalid(
            self.mutated("qpdf", pinned_urls=["http://example.invalid/qpdf"]),
            "pinned_url",
        )

    def test_shipped_model_without_weights_license_fails(self) -> None:
        self.assertInvalid(
            self.mutated("uvdoc", weights_license=None), "weights_license"
        )

    def test_optional_escalation_clearing_rules(self) -> None:
        # Unpinned optional escalation cannot clear.
        self.assertInvalid(
            self.mutated("docling", required_before_use=False),
            "required_before_use",
        )
        # Pinned but template attribution cannot clear.
        self.assertInvalid(
            self.cleared(
                "docling",
                attribution="Retain upstream notices for Docling.",
            ),
            "template attribution",
        )
        # Pinned + verified + versioned + real attribution may clear;
        # clearing is the pin gate only, not enablement.
        self.assertEqual(gen_notice.validate_ledger(self.cleared("docling")), [])

    def test_ghostscript_clearing_rules(self) -> None:
        # Unpinned Ghostscript cannot clear.
        self.assertInvalid(
            self.mutated("ghostscript", required_before_use=False),
            "required_before_use",
        )
        # Pinned but template attribution cannot clear.
        self.assertInvalid(
            self.cleared(
                "ghostscript",
                attribution="Retain upstream notices for Ghostscript (unmodified CLI).",
            ),
            "template attribution",
        )
        # Pinned + verified + versioned + real attribution may clear;
        # INCLUDE_GHOSTSCRIPT/allow_ghostscript_fallback stay separate.
        self.assertEqual(
            gen_notice.validate_ledger(self.cleared("ghostscript")), []
        )

    def test_amber_cannot_clear_in_place(self) -> None:
        # Even fully pinned/verified with real attribution, amber stays
        # gated until provenance review changes tier/usage.
        for eid in ("gc-net-weights", "mineru", "rapidocr-dicts-fonts"):
            with self.subTest(eid=eid):
                self.assertInvalid(self.cleared(eid), "amber")

    def test_shipped_usages_must_be_local_private_ok(self) -> None:
        representatives = {
            "embed": "pillow",
            "dynamic_link": "libvips",
            "decode_only_dynamic_link": "libheif",
            "invoke_unmodified": "poppler-utils",
            "font_subset_embed": "noto-sans-cjk",
            "container_layer": "cpython",
            "private_local_exception": "ghostscript",
            "optional_escalation": "docling",
            "host_tooling": "ansible",
            "host_embed": "go-mcp-sdk",
        }
        for usage, eid in representatives.items():
            with self.subTest(usage=usage, eid=eid):
                self.assertEqual(entry(self.ledger, eid)["usage"], usage)
                self.assertInvalid(
                    self.mutated(eid, local_private_ok=False),
                    "local_private_ok=true",
                )

    def test_malformed_types_error_not_traceback(self) -> None:
        cases = [
            ("tier", ["green"]),
            ("usage", {"embed": True}),
            ("kind", ["component"]),
            ("conversion", ["none"]),
            ("provenance_status", ["verified"]),
            ("notes", 42),
            ("name", ["Pillow"]),
            ("attribution", None),
            ("phases", "2"),
            ("pinned_urls", "https://example.invalid/pillow"),
            ("public_image_obligations", "Public image: retain notices."),
            ("source_refs", "research-brief"),
            ("local_private_ok", "yes"),
            ("required_before_use", 1),
            ("version_observed", 13),
            ("font_license", 42),
        ]
        for field, value in cases:
            with self.subTest(field=field):
                # Must return errors, never raise.
                errors = gen_notice.validate_ledger(
                    self.mutated("pillow", **{field: value})
                )
                self.assertTrue(errors, field)
        # Malformed top levels / entry shapes.
        for bad in (None, [], "ledger", 42, {"entries": "nope"}):
            with self.subTest(bad=repr(bad)):
                self.assertTrue(gen_notice.validate_ledger(bad))
        ledger = copy.deepcopy(self.ledger)
        ledger["entries"][0] = "not-an-object"
        self.assertTrue(gen_notice.validate_ledger(ledger))
        ledger = copy.deepcopy(self.ledger)
        entry(ledger, "pillow")["id"] = 42
        self.assertTrue(gen_notice.validate_ledger(ledger))
        ledger = copy.deepcopy(self.ledger)
        entry(ledger, "ghostscript")["exception"] = "include it"
        self.assertInvalid(ledger, "exception")

    def test_extra_top_level_and_exception_keys_fail(self) -> None:
        ledger = copy.deepcopy(self.ledger)
        ledger["surprise"] = True
        self.assertInvalid(ledger, "unknown top-level field")
        ledger = copy.deepcopy(self.ledger)
        entry(ledger, "ghostscript")["exception"]["surprise"] = True
        self.assertInvalid(ledger, "unknown exception field")

    def test_schema_version_bool_fails(self) -> None:
        ledger = copy.deepcopy(self.ledger)
        ledger["schema_version"] = True  # True == 1 must not pass
        self.assertInvalid(ledger, "schema_version")

    def test_pinned_url_spaces_and_newline_attribution_fail(self) -> None:
        for url in (
            "https://example.invalid/a b",
            "https://example.invalid/a\nb",
            "https://example.invalid/a\tb",
            "https://",
        ):
            with self.subTest(url=url):
                self.assertInvalid(
                    self.mutated("qpdf", pinned_urls=[url]), "pinned_url"
                )
        self.assertInvalid(
            self.mutated("qpdf", attribution="Copyright X.\n- forged line"),
            "attribution",
        )

    def test_ghostscript_usage_is_pinned(self) -> None:
        ledger = copy.deepcopy(self.ledger)
        gs = entry(ledger, "ghostscript")
        gs["usage"] = "inspiration_only"
        gs["local_private_ok"] = False
        gs["required_before_use"] = False
        del gs["exception"]
        self.assertInvalid(ledger, "private_local_exception")

    def test_not_default_usage_drift_fails(self) -> None:
        for eid in ("imagemagick", "hugin-libpano-enblend", "verapdf", "go-mcp-sdk"):
            with self.subTest(eid=eid):
                self.assertInvalid(
                    self.mutated(eid, usage="invoke_unmodified"),
                    "not in the default worker image",
                )

    def test_public_distribution_posture_fails(self) -> None:
        ledger = copy.deepcopy(self.ledger)
        ledger["distribution_posture"] = "public"
        self.assertInvalid(ledger, "private_local_only")

    def test_notice_drift_fails_check(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            md = Path(tmp) / "license-ledger.md"
            md.write_text(
                MARKDOWN_PATH.read_text(encoding="utf-8").replace(
                    "private local-only image", "public image", 1
                ),
                encoding="utf-8",
            )
            errors = gen_notice.check(LEDGER_PATH, md)
            self.assertTrue(any("NOTICE" in e for e in errors), errors)
            self.assertEqual(
                gen_notice.main(
                    ["--check", "--ledger", str(LEDGER_PATH), "--markdown", str(md)]
                ),
                1,
            )

    def test_write_notice_round_trip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            md = Path(tmp) / "license-ledger.md"
            md.write_text(
                "# Ledger\n\n"
                + gen_notice.BEGIN_MARKER
                + "\nstale\n"
                + gen_notice.END_MARKER
                + "\n",
                encoding="utf-8",
            )
            self.assertEqual(gen_notice.write_notice(LEDGER_PATH, md), [])
            self.assertEqual(gen_notice.check(LEDGER_PATH, md), [])

    def test_second_notice_block_fails_check_and_write(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            md = Path(tmp) / "license-ledger.md"
            original = MARKDOWN_PATH.read_text(encoding="utf-8")
            md.write_text(
                original
                + "\n"
                + gen_notice.BEGIN_MARKER
                + "\n```text\nforged notice\n```\n"
                + gen_notice.END_MARKER
                + "\n",
                encoding="utf-8",
            )
            errors = gen_notice.check(LEDGER_PATH, md)
            self.assertTrue(
                any("exactly one generated" in e for e in errors), errors
            )
            errors = gen_notice.write_notice(LEDGER_PATH, md)
            self.assertTrue(
                any("exactly one generated" in e for e in errors), errors
            )
            # Write must not have silently rewritten the first block.
            self.assertIn("forged notice", md.read_text(encoding="utf-8"))



class TestU20aReviewFixes(LedgerTestCase):
    """Spark review fixes: vendored licenses, manifest filename/entry
    binding, wheel/profiles hashes, libtesseract URLs, traineddata
    explicit gate, verbatim attribution."""

    def test_vendored_license_texts_hash_checked(self) -> None:
        import hashlib
        licenses = DOC_WORKER / "licenses"
        self.assertEqual(
            gen_notice.validate_vendored_licenses(licenses, self.ledger), [])
        for e in self.ledger["entries"]:
            if e["license_text_sha256"]:
                path = licenses / e["id"] / "LICENSE"
                self.assertTrue(path.is_file(), e["id"])
                self.assertEqual(
                    hashlib.sha256(path.read_bytes()).hexdigest(),
                    e["license_text_sha256"], e["id"])
                self.assertIn(
                    f"license text: licenses/{e['id']}/LICENSE",
                    e["attribution"], e["id"])
        with tempfile.TemporaryDirectory() as td:
            import shutil
            bad = Path(td) / "licenses"
            shutil.copytree(licenses, bad)
            (bad / "rapidocr" / "LICENSE").write_bytes(b"tampered")
            errors = gen_notice.validate_vendored_licenses(bad, self.ledger)
            self.assertTrue(any("rapidocr" in e for e in errors), errors)
            (bad / "rapidocr" / "LICENSE").unlink()
            errors = gen_notice.validate_vendored_licenses(bad, self.ledger)
            self.assertTrue(any("missing" in e for e in errors), errors)

    def test_manifest_hash_bound_to_filename_and_entry(self) -> None:
        manifest = DOC_WORKER / "models" / "MANIFEST.sha256"
        text = manifest.read_text(encoding="utf-8")
        # Wheel + profiles artifacts are bound too.
        self.assertIn("rapidocr-3.10.1-py3-none-any.whl", text)
        self.assertIn("2ee479ab844a802aaffb22b8dd3ae05b5a5f73094578cfdd533c16bf8431a31d", text)
        self.assertIn(
            "veraPDF-validation-profiles-8be0c882c7915978482eb4beb0b49c113a30d6d6.tar.gz",
            text)
        self.assertIn("0c23422b9bbd3d0c2365521ff6a96c69bb0d5be76a0c0cf6aed55dd1b4a98802", text)
        with tempfile.TemporaryDirectory() as td:
            bad = Path(td) / "MANIFEST.sha256"
            # Swap lcnet100/fastvit hashes: both hashes still appear in
            # the ledger, but bound to the wrong filename/entry.
            swapped = (text.replace("f4117b786e3a18470f3865c93f3c2bd69d9b998edd60f385574a5c665e79594e", "SWAP")
                       .replace("950070fd4a46e25d46db7c35d0ed77612d9063f70d4543c7c504f0da6a943a89",
                                "f4117b786e3a18470f3865c93f3c2bd69d9b998edd60f385574a5c665e79594e")
                       .replace("SWAP", "950070fd4a46e25d46db7c35d0ed77612d9063f70d4543c7c504f0da6a943a89"))
            bad.write_text(swapped, encoding="utf-8")
            errors = gen_notice.validate_model_manifest(bad, self.ledger)
            self.assertTrue(
                any("bound ledger entry" in e for e in errors), errors)

    def test_libtesseract_urls_and_traineddata_explicit_gate(self) -> None:
        t = entry(self.ledger, "tesseract")
        for arch in ("amd64", "arm64"):
            self.assertIn(
                "https://deb.debian.org/debian/pool/main/t/tesseract/"
                f"libtesseract5_5.3.0-2_{arch}.deb", t["pinned_urls"])
        td = entry(self.ledger, "tesseract-traineddata")
        self.assertFalse(td["required_before_use"])
        self.assertIn("EXPLICIT GATE", td["notes"])
        self.assertIn("U2.1b CLEARED", td["notes"])
        self.assertIn("1988-1995 Hewlett Packard Company", td["attribution"])
        self.assertIn("2006-2022 Google Inc.", td["attribution"])
        self.assertTrue(any("tessdata_fast/65727574" in u
                            for u in td["pinned_urls"]))
        self.assertTrue(any("debian/copyright" in u
                            for u in td["pinned_urls"]))
        # Clearing without the U2.1b evidence must fail validation.
        self.assertInvalid(
            self.mutated("tesseract-traineddata",
                         notes=td["notes"].replace("U2.1b CLEARED", "cleared")),
            "tesseract-traineddata")
        self.assertInvalid(
            self.mutated("tesseract", pinned_urls=[
                u for u in t["pinned_urls"] if "libtesseract" not in u]),
            "libtesseract5")

    def test_attribution_verbatim_lines(self) -> None:
        verbatim = {
            "rapidocr": "Copyright (c) 2021 RapidOCR Authors. All rights reserved.",
            "rapidocr-ppocrv6-small": "Copyright (c) 2021 RapidOCR Authors. All rights reserved.",
            "rapidocr-ppocrv4-cls": "Copyright (c) 2021 RapidOCR Authors. All rights reserved.",
            "verapdf-profiles": "© 2015 [veraPDF Consortium](http://www.verapdf.org)",
            "verapdf": '"Mozilla Public License, version 2.0"',
            "makeacopy-docquadnet-256": "Copyright (C) 2026 Christian Kierdorf",
            "uvdoc": "Copyright (c) 2023 Tanguy MAGNE",
            "gc-net-weights": "Copyright (c) 2024 Jiaxin Zhang",
            "docaligner-lcnet100": '"Apache License" "Version 2.0, January 2004"',
            "tesseract": '"Apache License" "Version 2.0, January 2004"',
        }
        for eid, line in verbatim.items():
            self.assertIn(line, entry(self.ledger, eid)["attribution"], eid)


if __name__ == "__main__":
    unittest.main()
