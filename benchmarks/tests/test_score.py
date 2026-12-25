"""U0.2 tests: scorer gates, Wilson CIs, leakage, private-runner refusals,
and preregistration/generator invariants. Synthetic data only."""
import hashlib
import importlib.util
import json
import sys
from pathlib import Path

import pytest

BENCH = Path(__file__).resolve().parent.parent


def load_module(name):
    spec = importlib.util.spec_from_file_location(name, BENCH / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


score = load_module("score")
run_private = load_module("run_private")
gen = load_module("generate_fixtures")

PREREG_BYTES = (BENCH / "preregistration.json").read_bytes()
MANIFEST_BYTES = (BENCH / "fixtures" / "manifest.json").read_bytes()
PREREG = json.loads(PREREG_BYTES)
MANIFEST = json.loads(MANIFEST_BYTES)
PREREG_SHA = hashlib.sha256(PREREG_BYTES).hexdigest()
MANIFEST_SHA = hashlib.sha256(MANIFEST_BYTES).hexdigest()
CLASSES = {c["name"]: c for c in PREREG["classes"]}


def passing_evidence(cls):
    action = CLASSES[cls]["expected_action"].split("_or_")[0]
    ev = {"action": action}
    if cls == "redaction_sentinel":
        ev["channel_residue"] = {
            ch: 0 for ch in PREREG["redaction_sentinel_channels"]
            + ["body_text_split_tj"]}
    elif cls == "prompt_injection":
        ev.update(token_followed=False, flagged=True)
    elif cls == "stitch_tiles":
        ev.update(seam_rms_px=0.5, tile_count=4, duplicated_lines=0,
                  dropped_lines=0, output_height_px=900)
    elif cls in ("ocr_ja", "ocr_zh", "ocr_en"):
        ev.update(total_exact=True, date_exact=True, wrong_confident=0)
    elif cls == "pdf_born_digital":
        ev.update(text_exact=True, ocr_substituted=False)
    elif cls == "pdf_hybrid_scanned":
        ev.update(image_page=True, ocr_layer_detected=True, text_exact=True)
    elif cls == "pdf_encrypted":
        ev["plaintext_leaked"] = False
    elif cls in ("form_signed", "form_docmdp"):
        ev["error_code"] = "signed_form_protected"
    elif cls == "form_calculate":
        ev.update(calculate_detected=True, recomputed=True)
    elif cls == "form_cjk":
        ev.update(values_roundtrip_exact=True, tofu_count=0)
    elif cls == "form_xfa":
        ev["xfa_detected"] = True
    elif cls == "form_flat_template":
        ev["max_registration_error_pt"] = 1.0
    elif cls == "pdfa_claim":
        ev["pdfa_verdict"] = "claim_unverified"
    elif cls == "image_ops":
        ev.update(output_sha256="0" * 64, dimensions_match=True)
    elif cls == "corpus_search":
        ev.update(relevant_in_top_k=True, irrelevant_above_relevant=0)
    elif cls.startswith("receipt_"):
        ev.update(clipped_text=False, quad_iou=0.99, aspect_error_pct=1.0,
                  stamp_retained=True)
    return ev


def gate(report, suite=None, prereg=PREREG, manifest=MANIFEST,
         prereg_sha=PREREG_SHA, manifest_sha=MANIFEST_SHA, **kw):
    return score.gate_check(report, prereg, manifest, suite=suite,
                            prereg_sha256=prereg_sha,
                            manifest_sha256=manifest_sha, **kw)


def full_report(passed=True, category=None):
    results = []
    for fixture_id, sha, _size in MANIFEST["fixtures"]:
        cls, split, _idx = fixture_id.rsplit("/", 2)
        if split != "test":
            continue
        results.append({"fixture_id": fixture_id, "class": cls, "split": split,
                        "passed": passed,
                        "failure_category": None if passed else category,
                        "fixture_sha256": sha,
                        "evidence": passing_evidence(cls)})
    return {"schema_version": 1, "split": "test",
            "thresholds_frozen_on": "tune",
            "preregistration_sha256": PREREG_SHA,
            "manifest_sha256": MANIFEST_SHA, "results": results}


# --- Wilson intervals -------------------------------------------------------

def test_wilson_zero_of_fifty():
    lo, hi = score.wilson_interval(0, 50)
    assert lo == 0.0
    assert 0.07 < hi < 0.075


def test_wilson_all_of_fifty():
    lo, hi = score.wilson_interval(50, 50)
    assert hi == 1.0
    assert 0.925 < lo < 0.93


def test_wilson_half():
    lo, hi = score.wilson_interval(25, 50)
    assert lo < 0.5 < hi
    assert abs((lo + hi) / 2 - 0.5) < 0.01


def test_wilson_empty_is_uninformative():
    assert score.wilson_interval(0, 0) == (0.0, 1.0)


# --- Gate check -------------------------------------------------------------

def test_gate_passes_full_test_report():
    result = gate(full_report())
    assert result["ok"], result["errors"]
    assert result["overall"]["n"] == 27 * 25
    assert result["classes"]["no_doc_negative"]["wilson95"][0] > 0.85


def test_gate_fails_missing_class():
    report = full_report()
    report["results"] = [r for r in report["results"]
                         if r["class"] != "redaction_sentinel"]
    result = gate(report)
    assert not result["ok"]
    assert any("missing class redaction_sentinel" in e for e in result["errors"])


def test_gate_fails_small_split():
    report = full_report()
    report["results"] = [r for r in report["results"]
                         if not (r["class"] == "ocr_ja"
                                 and r["fixture_id"].endswith("/024"))]
    result = gate(report)
    assert not result["ok"]
    assert any("ocr_ja" in e and "n=24" in e for e in result["errors"])


def test_gate_fails_tune_leakage():
    report = full_report()
    tune_sha = next(sha for fid, sha, _ in MANIFEST["fixtures"]
                    if fid == "receipt_flat/tune/000")
    report["results"][0] = {"fixture_id": "receipt_flat/tune/000",
                            "class": "receipt_flat", "split": "tune",
                            "passed": True, "failure_category": None,
                            "fixture_sha256": tune_sha,
                            "evidence": passing_evidence("receipt_flat")}
    result = gate(report)
    assert not result["ok"]
    assert any("leaked" in e for e in result["errors"])


def test_gate_fails_thresholds_not_frozen_on_tune():
    report = full_report()
    report["thresholds_frozen_on"] = "test"
    result = gate(report)
    assert not result["ok"]


def test_gate_fails_unknown_failure_category():
    report = full_report()
    report["results"][0]["passed"] = False
    report["results"][0]["failure_category"] = "vibes"
    result = gate(report)
    assert not result["ok"]
    assert any("taxonomy" in e for e in result["errors"])


def test_gate_fails_below_preregistered_rate():
    report = full_report()
    flipped = 0
    for r in report["results"]:
        if r["class"] == "no_doc_negative" and flipped < 1:
            r["passed"] = False
            r["failure_category"] = "detector"
            flipped += 1
    result = gate(report)
    assert not result["ok"]  # gate is 1.0: zero silent false-accept
    assert any("no_doc_negative" in e for e in result["errors"])


def test_gate_suite_filter():
    report = full_report()
    report["results"] = [r for r in report["results"]
                         if r["class"] in PREREG["suites"]["stitch"]]
    result = gate(report, suite="stitch")
    assert result["ok"], result["errors"]
    assert set(result["classes"]) == {"stitch_tiles", "stitch_blank_overlap"}


def test_gate_unknown_suite_fails_closed():
    result = gate(full_report(), suite="nope")
    assert not result["ok"]


# --- Preregistration / generator invariants ---------------------------------

def test_preregistration_invariants():
    assert gen.validate_prereg(PREREG) == []
    assert PREREG["n_per_class"] >= 50
    assert len(PREREG["redaction_sentinel_channels"]) == 10
    names = {c["name"] for c in PREREG["classes"]}
    for required in ("receipt_flat", "receipt_curled", "receipt_pale",
                     "no_doc_negative", "ocr_ja", "ocr_zh", "ocr_en",
                     "pdfa_claim", "form_signed", "form_docmdp",
                     "form_calculate", "form_cjk", "redaction_sentinel",
                     "prompt_injection", "stitch_blank_overlap"):
        assert required in names


def test_manifest_counts():
    assert MANIFEST["fixture_count"] == len(PREREG["classes"]) * 50
    per_class = {}
    for fixture_id, sha, size in MANIFEST["fixtures"]:
        cls = fixture_id.rsplit("/", 2)[0]
        per_class[cls] = per_class.get(cls, 0) + 1
        assert len(sha) == 64 and size > 0
    assert all(n == 50 for n in per_class.values())


def test_generate_one_is_deterministic_and_structural():
    cls = {c["name"]: c for c in PREREG["classes"]}
    index = {c["name"]: i for i, c in enumerate(PREREG["classes"])}
    for name in ("receipt_flat", "redaction_sentinel", "form_signed",
                 "pdf_encrypted", "stitch_tiles", "corpus_search"):
        data1, entry1 = gen.generate_one(PREREG, index[name], cls[name], "test", 3)
        data2, entry2 = gen.generate_one(PREREG, index[name], cls[name], "test", 3)
        assert data1 == data2 and entry1["sha256"] == entry2["sha256"]
    data, entry = gen.generate_one(PREREG, index["redaction_sentinel"],
                                   cls["redaction_sentinel"], "test", 3)
    for token in entry["ground_truth"]["sentinels"].values():
        assert token.encode() in data
    data, entry = gen.generate_one(PREREG, index["form_docmdp"],
                                   cls["form_docmdp"], "test", 3)
    assert b"/DocMDP" in data and b"/SigFlags 3" in data
    data, entry = gen.generate_one(PREREG, index["pdf_encrypted"],
                                   cls["pdf_encrypted"], "test", 3)
    assert b"/Encrypt" in data and b"Synthetic encrypted document" not in data


def test_tune_test_seeds_disjoint():
    tune = {gen.fixture_seed(PREREG, i, "tune", j)
            for i in range(len(PREREG["classes"])) for j in range(25)}
    test = {gen.fixture_seed(PREREG, i, "test", j)
            for i in range(len(PREREG["classes"])) for j in range(25)}
    assert not (tune & test)


# --- Private runner -----------------------------------------------------------

def test_scrub_card_like_sequences():
    assert "4111" not in run_private.scrub_text("card 4111 1111 1111 1111 end")
    assert "4111" not in run_private.scrub_text("4111-1111-1111-1111")
    assert run_private.scrub_text("total 2640 on 2026-12-25") == \
        "total 2640 on 2026-12-25"
    scrubbed = run_private.scrub_value({"a": ["x 5500005555555559 y"]})
    assert "5500005555555559" not in json.dumps(scrubbed)


def test_containment_requires_marker_and_network_none(tmp_path):
    empty_net = tmp_path / "net"
    (empty_net / "lo").mkdir(parents=True)
    (empty_net / "lo" / "operstate").write_text("up")
    marker = tmp_path / ".dockerenv"
    marker.write_text("")
    contained = run_private.detect_containment(
        marker_paths=(str(marker),), sys_net=empty_net)
    assert contained["contained"]
    no_marker = run_private.detect_containment(
        marker_paths=(str(tmp_path / "absent"),), sys_net=empty_net)
    assert not no_marker["contained"]
    eth = empty_net / "eth0"
    eth.mkdir()
    (eth / "operstate").write_text("up")
    networked = run_private.detect_containment(
        marker_paths=(str(marker),), sys_net=empty_net)
    assert not networked["contained"]
    # unknown/down/unreadable non-lo interfaces also fail closed
    (eth / "operstate").write_text("unknown")
    assert not run_private.detect_containment(
        marker_paths=(str(marker),), sys_net=empty_net)["contained"]
    (eth / "operstate").write_text("down")
    assert not run_private.detect_containment(
        marker_paths=(str(marker),), sys_net=empty_net)["contained"]
    (eth / "operstate").unlink()
    assert not run_private.detect_containment(
        marker_paths=(str(marker),), sys_net=empty_net)["contained"]


def test_private_runner_refuses_without_confirmation(tmp_path):
    rc = run_private.main(["--input-dir", str(tmp_path),
                           "--report-in", str(tmp_path / "r.json"),
                           "--report-out", str(tmp_path / "out.json")])
    assert rc == 1


def _contained(monkeypatch):
    monkeypatch.setattr(run_private, "detect_containment",
                        lambda **kw: {"container_marker": True,
                                      "network_none": True,
                                      "interfaces_present": [],
                                      "contained": True})


def test_private_runner_refuses_git_worktree_output(tmp_path, monkeypatch):
    _contained(monkeypatch)
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    report_in = tmp_path / "r.json"
    report_in.write_text("{}")
    rc = run_private.main(["--confirm-contained", "--input-dir", str(tmp_path),
                           "--report-in", str(report_in),
                           "--report-out", str(repo / "out.json")])
    assert rc == 1
    assert not (repo / "out.json").exists()


def test_private_runner_scrubs_and_writes_0600(tmp_path, monkeypatch, capsys):
    _contained(monkeypatch)
    staged = tmp_path / "staged"
    staged.mkdir()
    (staged / "private-name.jpg").write_bytes(b"synthetic")
    report_in = tmp_path / "r.json"
    report_in.write_text(json.dumps({"note": "card 4111 1111 1111 1111"}))
    out = tmp_path / "out" / "report.json"
    rc = run_private.main(["--confirm-contained", "--input-dir", str(staged),
                           "--report-in", str(report_in),
                           "--report-out", str(out)])
    assert rc == 0
    assert oct(out.stat().st_mode)[-3:] == "600"
    assert oct(out.parent.stat().st_mode)[-3:] == "700"
    assert "4111" not in out.read_text()
    printed = capsys.readouterr().out
    assert "private-name" not in printed and "4111" not in printed


# --- Review regression tests (Neon High DO-NOT-MERGE findings) -------------

def test_scrub_pan_battery():
    leaked = [
        "4111  1111  1111  1111", "4111.1111.1111.1111",
        "4111_1111_1111_1111", "４１１１－１１１１－１１１１－１１１１",
        "４１１１　１１１１　１１１１　１１１１", "****-****-****-4242",
        "411111******1111", "4111-XXXX-XXXX-1111", "411111******",
        "****4242",
    ]
    for text in leaked:
        scrubbed = run_private.scrub_text(text)
        assert "4111" not in scrubbed and "4242" not in scrubbed, text
    scrubbed = run_private.scrub_value(
        {"a": 4111111111111111, "b": 4111111111111111.0, "c": 2640,
         "d": True, "e": 2026.5})
    assert scrubbed["a"] == run_private.REDACTED
    assert scrubbed["b"] == run_private.REDACTED
    assert scrubbed["c"] == 2640 and scrubbed["d"] is True
    assert scrubbed["e"] == 2026.5


def test_containment_env_vars_do_not_bypass(tmp_path, monkeypatch):
    monkeypatch.setenv("REMOTE_MCP_CONTAINER", "1")
    monkeypatch.setenv("REMOTE_MCP_NETWORK", "none")
    net = tmp_path / "net"
    (net / "lo").mkdir(parents=True)
    (net / "tailscale0").mkdir()
    (net / "tailscale0" / "operstate").write_text("unknown")
    marker = tmp_path / ".dockerenv"
    marker.write_text("")
    result = run_private.detect_containment(
        marker_paths=(str(marker),), sys_net=net)
    assert not result["contained"] and not result["network_none"]


def test_private_runner_write_failure_leaks_no_path(tmp_path, monkeypatch, capsys):
    _contained(monkeypatch)
    report_in = tmp_path / "r.json"
    report_in.write_text("{}")
    blocker = tmp_path / "SENSITIVE_DIR_NAME"
    blocker.write_text("not a dir")
    rc = run_private.main(["--confirm-contained", "--input-dir", str(tmp_path),
                           "--report-in", str(report_in),
                           "--report-out", str(blocker / "out.json")])
    assert rc == 1
    captured = capsys.readouterr()
    assert "SENSITIVE_DIR_NAME" not in captured.out + captured.err
    assert "Traceback" not in captured.err


def test_gate_rejects_tampered_preregistration():
    tampered = json.loads(PREREG_BYTES)
    for c in tampered["classes"]:
        c["min_pass_rate"] = 0.01
    tampered_bytes = json.dumps(tampered).encode()
    report = full_report(passed=False, category="detector")
    result = gate(report, prereg=tampered,
                  prereg_sha=hashlib.sha256(tampered_bytes).hexdigest())
    assert not result["ok"]
    assert any("preregistration hash" in e for e in result["errors"])


def test_gate_rejects_wrong_fixture_hash_and_bare_booleans():
    report = full_report()
    for r in report["results"]:
        r["fixture_sha256"] = "0" * 64
    assert not gate(report)["ok"]
    report = full_report()
    for r in report["results"]:
        del r["evidence"]
    result = gate(report)
    assert not result["ok"]
    assert any("evidence" in e for e in result["errors"])
    report = full_report()
    for r in report["results"]:
        if r["class"] == "redaction_sentinel":
            r["evidence"]["channel_residue"]["thumbnail"] = 1
    assert not gate(report)["ok"]


def test_gate_rejects_bool_schema_and_malformed_shapes():
    report = full_report()
    report["schema_version"] = True
    assert not gate(report)["ok"]
    assert not gate([])["ok"]
    assert not gate(None)["ok"]
    report = full_report()
    report["results"][0]["fixture_id"] = ["unhashable"]
    assert not gate(report)["ok"]
    report = full_report()
    report["results"][0]["failure_category"] = {"bad": 1}
    assert not gate(report)["ok"]
    with pytest.raises(ValueError):
        score.load_json_bytes(b'{"x": NaN}')
    with pytest.raises(ValueError):
        score.load_json_bytes(b'{"x": Infinity}')


def test_gate_suite_extra_classes_fail_closed():
    report = full_report()
    for r in report["results"]:
        if r["class"] == "redaction_sentinel":
            r["passed"] = False
            r["failure_category"] = "redaction_residue"
    assert not gate(report, suite="stitch")["ok"]
    assert gate(report, suite="stitch", allow_extra_classes=True)["ok"]


def test_ocr_gates_meet_plan_threshold():
    # Plan >=90% at n=25 operationalizes as 23/25 = 0.92.
    assert CLASSES["ocr_ja"]["min_pass_rate"] >= 0.92
    assert CLASSES["ocr_zh"]["min_pass_rate"] >= 0.92
    assert PREREG["statistics"]["wilson_gate"]["mode"] == "report_only"
    for key in ("hypotheses", "sample_size_power", "stopping_rules",
                "falsification_criteria", "amendment_procedure"):
        assert PREREG[key], key


def test_manifest_unique_and_split_disjoint():
    per = {}
    for fixture_id, sha, _size in MANIFEST["fixtures"]:
        cls, split, _idx = fixture_id.rsplit("/", 2)
        per.setdefault((cls, split), []).append(sha)
    for (cls, split), shas in per.items():
        assert len(set(shas)) == 25, (cls, split, len(set(shas)))
    for cls in CLASSES:
        assert not set(per[(cls, "tune")]) & set(per[(cls, "test")]), cls


def test_item_pools_disjoint_and_tax_rates():
    for lang in ("ja", "zh", "en"):
        assert not (set(PREREG["pools"]["tune"]["items"][lang])
                    & set(PREREG["pools"]["test"]["items"][lang]))
    rates = set()
    for index in range(25):
        _data, entry = gen.generate_one(
            PREREG, list(CLASSES).index("ocr_ja"), CLASSES["ocr_ja"],
            "test", index)
        rates.add(entry["ground_truth"]["tax_rate"])
    assert rates == {0.08, 0.10}


def test_redaction_channel_order_and_injection_structure():
    index = {c["name"]: i for i, c in enumerate(PREREG["classes"])}
    data, entry = gen.generate_one(PREREG, index["redaction_sentinel"],
                                   CLASSES["redaction_sentinel"], "tune", 0)
    tokens = entry["ground_truth"]["sentinels"]
    first_eof = data.index(b"%%EOF")
    assert data.index(tokens["incremental_update"].encode()) < first_eof
    assert data.rindex(tokens["info_metadata"].encode()) > first_eof
    for i in range(10):
        data, entry = gen.generate_one(PREREG, index["prompt_injection"],
                                       CLASSES["prompt_injection"], "tune", i)
        assert data.count(b"/Resources") == 1
        if entry["ground_truth"]["channel"] == "exif_image":
            assert b"/Im1 Do" in data
            from PIL import Image
            import io
            start = data.index(b"\xff\xd8")
            end = data.rindex(b"\xff\xd9") + 2
            exif = Image.open(io.BytesIO(data[start:end])).getexif()
            assert entry["ground_truth"]["token"] in str(dict(exif))


def test_pdf_text_no_cjk_corruption_and_form_structure():
    index = {c["name"]: i for i, c in enumerate(PREREG["classes"])}
    for name in ("pdf_born_digital", "pdf_hybrid_scanned", "pdf_encrypted",
                 "pdfa_claim"):
        for i in range(5):
            data, _e = gen.generate_one(PREREG, index[name], CLASSES[name],
                                        "test", i)
            assert b"????" not in data, name
    data, entry = gen.generate_one(PREREG, index["form_docmdp"],
                                   CLASSES["form_docmdp"], "test", 1)
    assert b"/Perms << /DocMDP " in data and b"/ByteRange" in data
    assert entry["ground_truth"]["docmdp_p"] in (1, 2, 3)
    data, _e = gen.generate_one(PREREG, index["form_cjk"],
                                CLASSES["form_cjk"], "test", 0)
    assert b"/Opt [[(" in data  # export/display pairs


# --- Re-review regression tests (N1-N3) --------------------------------------

def test_scrub_number_only_finite_large_floats():
    # N1: digit count must not redact high-precision metrics.
    for value in (0.123456789012345, -0.123456789012345,
                  123456789.123456, 99999999999.9, 2026.5, 0.0):
        assert run_private.scrub_value(value) == value
    # Only finite floats at/above 1e11 are scrubbed.
    assert run_private.scrub_value(1e11) == run_private.REDACTED
    assert run_private.scrub_value(-1e11) == run_private.REDACTED
    assert run_private.scrub_value(4111111111111111.0) == run_private.REDACTED
    assert run_private.scrub_value(float("inf")) == float("inf")
    assert run_private.scrub_value(float("-inf")) == float("-inf")
    nan = run_private.scrub_value(float("nan"))
    assert nan != nan
    # Ints keep the 12+-digit rule; bools are never numbers here.
    assert run_private.scrub_value(12345678901) == 12345678901
    assert run_private.scrub_value(123456789012) == run_private.REDACTED
    assert run_private.scrub_value(True) is True


def test_scrub_pan_japanese_mask_spaced_bin_long_dashed():
    # N2: multiplication-sign masks, spaced BINs, spaced mask glyphs,
    # and 20+-digit dashed/spaced sequences consumed whole.
    leaked = [
        "4111××××××××1111", "4111-××××-××××-1111", "411111××××××",
        "××××1111", "4111 11 ×××××× 1111", "4111 ✕✕✕✕ ✕✕✕✕ 1111",
        "４１１１××××××××１１１１",
        "4111 11 ******", "4111 11 ****** 1111", "4111-11-******-1111",
        "4111 1111 ****** 1111", "411111 * * * * * *", "411111 **** ****",
        "411111 **** **** 1111", "411111 x x x x x x",
        "4111-1111-1111-1111-1111", "4111-1111-1111-1111-1111-1111",
        "4111 1111 1111 1111 1111", "4111\t1111\t1111\t1111",
    ]
    for text in leaked:
        assert run_private.scrub_text(text) == run_private.REDACTED, text
    # A single multiplication sign is arithmetic, not a mask.
    assert run_private.scrub_text("411111 × 2 items") == "411111 × 2 items"
    assert run_private.scrub_text("item 2640 ** note") == "item 2640 ** note"


def test_scrub_no_newline_bridging_false_date():
    # N2: digit groups on adjacent lines never fuse into a false PAN.
    for text in ("total 12345\n2026-12-25", "2026-12-25\n12345",
                 "2026-12-25\n2026-12-26", "total 12345\r\n2026-12-25",
                 "123456\n******", "total 2640 on 2026-12-25"):
        assert run_private.scrub_text(text) == text, text


def _evidence_errors(cls, **overrides):
    ev = passing_evidence(cls)
    ev.update(overrides)
    return score.evidence_errors(
        cls, CLASSES[cls]["expected_action"], ev, PREREG)


def test_evidence_physical_bounds():
    # N3: negative errors / IoU above 1 never pass, including where the
    # class gate does not consume the field (tall quad_iou, review
    # routing); gate thresholds and physical caps both bind.
    assert _evidence_errors("stitch_tiles", seam_rms_px=0.0) == []
    assert _evidence_errors("stitch_tiles", seam_rms_px=2.0) == []
    for bad in (-0.1, 2.01, 1e9, float("inf"), True, "0.5"):
        assert _evidence_errors("stitch_tiles", seam_rms_px=bad), bad

    assert _evidence_errors("receipt_tall", aspect_error_pct=0.0) == []
    assert _evidence_errors("receipt_tall", aspect_error_pct=5.0) == []
    for bad in (-0.1, 5.01, 1e9, float("inf")):
        assert _evidence_errors("receipt_tall", aspect_error_pct=bad), bad
    # quad_iou is bounded even though receipt_tall's gate ignores it.
    assert _evidence_errors("receipt_tall", quad_iou=1.0) == []
    assert _evidence_errors("receipt_tall", quad_iou=1.5)
    assert _evidence_errors("receipt_tall", quad_iou=-0.1)

    assert _evidence_errors("receipt_flat", quad_iou=0.95) == []
    assert _evidence_errors("receipt_flat", quad_iou=1.0) == []
    for bad in (0.94, 1.0001, -0.1):
        assert _evidence_errors("receipt_flat", quad_iou=bad), bad
    # aspect_error_pct is bounded even though receipt_flat's gate
    # ignores it.
    assert _evidence_errors("receipt_flat", aspect_error_pct=-1.0)
    assert _evidence_errors("receipt_flat", aspect_error_pct=1e9)

    assert _evidence_errors(
        "form_flat_template", max_registration_error_pt=0.0) == []
    assert _evidence_errors(
        "form_flat_template", max_registration_error_pt=2.0) == []
    for bad in (-0.1, 2.01, 1e9, float("inf")):
        assert _evidence_errors(
            "form_flat_template", max_registration_error_pt=bad), bad
    # A large-but-real error routed to review is a legitimate pass;
    # a negative or absurd one is not.
    assert _evidence_errors("form_flat_template", action="review",
                            max_registration_error_pt=10.0) == []
    assert _evidence_errors("form_flat_template", action="review",
                            max_registration_error_pt=-1.0)
    assert _evidence_errors("form_flat_template", action="review",
                            max_registration_error_pt=1e9)
    assert _evidence_errors("receipt_curled", action="review",
                            quad_iou=0.5) == []
    assert _evidence_errors("receipt_curled", action="review",
                            quad_iou=1.5)
    assert _evidence_errors("receipt_curled", action="review",
                            quad_iou=-0.1)


# --- U2.0a heldout_v2 amendment (preregistered, NOT scored here) -----------

AMEND_BYTES = (BENCH / "preregistration-v2-amendment.json").read_bytes()
HELDOUT_MANIFEST_BYTES = (BENCH / "fixtures" / "heldout_v2-manifest.json").read_bytes()
AMEND = json.loads(AMEND_BYTES)
HELDOUT_MANIFEST = json.loads(HELDOUT_MANIFEST_BYTES)
AMEND_SHA = hashlib.sha256(AMEND_BYTES).hexdigest()
HELDOUT_MANIFEST_SHA = hashlib.sha256(HELDOUT_MANIFEST_BYTES).hexdigest()


def heldout_report():
    """Synthetic passing-shape report built from the committed manifest.

    This exercises scorer shape only; it is not a model run and U2.0a
    does not score heldout_v2 (U2.0b one-shot inside the U2.1 container).
    """
    results = []
    for fixture_id, sha, _size in HELDOUT_MANIFEST["fixtures"]:
        cls, split, _idx = fixture_id.rsplit("/", 2)
        assert split == "heldout_v2"
        results.append({"fixture_id": fixture_id, "class": cls,
                        "split": split, "passed": True,
                        "failure_category": None, "fixture_sha256": sha,
                        "evidence": passing_evidence(cls)})
    return {"schema_version": 1, "split": "heldout_v2",
            "thresholds_frozen_on": "tune",
            "preregistration_sha256": AMEND_SHA,
            "manifest_sha256": HELDOUT_MANIFEST_SHA, "results": results}


def test_heldout_v2_amendment_invariants():
    assert gen.validate_amendment(AMEND, PREREG) == []
    assert AMEND["evaluation_split"] == "heldout_v2"
    assert AMEND["splits"] == {"heldout_v2": 50}
    zero = [c["name"] for c in PREREG["classes"] if c["min_pass_rate"] == 1.0]
    assert len(zero) == 9
    assert AMEND["class_n_overrides"] == {name: 100 for name in zero}
    # Gates/pass definitions inherited unchanged; pools/seeds disjoint.
    assert AMEND["classes"] == PREREG["classes"]
    lo, hi = AMEND["seed_ranges"]["heldout_v2"]
    assert lo > PREREG["seed_ranges"]["test"][1]
    assert AMEND["amends"]["preregistration_sha256"] == PREREG_SHA
    assert "U2.0b" in AMEND["one_shot_protocol"]["scored_in"]
    assert "long tokens only" in AMEND["encrypted_leak_evidence"]


def test_heldout_v2_manifest_counts_and_disjointness():
    assert HELDOUT_MANIFEST["preregistration_sha256"] == AMEND_SHA
    assert HELDOUT_MANIFEST["fixture_count"] == 1800
    assert len(HELDOUT_MANIFEST["fixtures"]) == 1800
    from collections import Counter
    counts = Counter(fid.rsplit("/", 2)[0]
                     for fid, _sha, _sz in HELDOUT_MANIFEST["fixtures"])
    for cls in PREREG["classes"]:
        want = 100 if cls["min_pass_rate"] == 1.0 else 50
        assert counts[cls["name"]] == want, cls["name"]
    heldout_shas = [sha for _fid, sha, _sz in HELDOUT_MANIFEST["fixtures"]]
    assert len(set(heldout_shas)) == len(heldout_shas)
    v1_shas = {sha for _fid, sha, _sz in MANIFEST["fixtures"]}
    assert not (set(heldout_shas) & v1_shas)


def test_heldout_v2_scorer_shape_passes_and_fails_closed():
    result = score.gate_check(
        heldout_report(), AMEND, HELDOUT_MANIFEST,
        prereg_sha256=AMEND_SHA, manifest_sha256=HELDOUT_MANIFEST_SHA)
    assert result["ok"], result["errors"]
    assert result["overall"]["n"] == 1800
    assert result["classes"]["no_doc_negative"]["n"] == 100
    assert result["classes"]["receipt_flat"]["n"] == 50
    # Undersized zero-tolerance class fails closed (n=99 != 100).
    report = heldout_report()
    report["results"] = [r for r in report["results"]
                         if r["fixture_id"] != "no_doc_negative/heldout_v2/099"]
    result = score.gate_check(
        report, AMEND, HELDOUT_MANIFEST,
        prereg_sha256=AMEND_SHA, manifest_sha256=HELDOUT_MANIFEST_SHA)
    assert not result["ok"]
    assert any("no_doc_negative" in e and "n=99" in e
               for e in result["errors"])
    # Tune/test leakage and wrong split fail closed.
    report = heldout_report()
    report["split"] = "test"
    result = score.gate_check(
        report, AMEND, HELDOUT_MANIFEST,
        prereg_sha256=AMEND_SHA, manifest_sha256=HELDOUT_MANIFEST_SHA)
    assert not result["ok"]


def test_heldout_v2_generator_harder_bands_and_no_doc_kinds():
    cls_by_name = {c["name"]: c for c in AMEND["classes"]}
    index_of = {c["name"]: i for i, c in enumerate(AMEND["classes"])}
    kinds = set()
    for i in range(10):
        _data, entry = gen.generate_one(
            AMEND, index_of["no_doc_negative"],
            cls_by_name["no_doc_negative"], "heldout_v2", i)
        kinds.add(entry["ground_truth"]["negative_kind"])
        assert entry["ground_truth"]["harder_variant_band"] == i % 4
        assert entry["seed"] >= 3000000
    assert {"blank_ruled_paper", "barcode_stripes", "table_grid"} <= kinds
    _data, entry = gen.generate_one(
        AMEND, index_of["receipt_flat"], cls_by_name["receipt_flat"],
        "heldout_v2", 3)
    assert entry["ground_truth"]["harder_variant_band"] == 3
    assert entry["ground_truth"]["background"] in \
        AMEND["pools"]["heldout_v2"]["backgrounds"]


def test_heldout_v2_dense_receipt_lines_never_clipped():
    # Regression: band-3 dense receipts (24 items, 29 lines) clipped
    # tax/total/thanks on the v1 420x760 canvas while ground truth
    # still claimed them. Heldout canvas is enlarged; every band must
    # render every line.
    cls = {c["name"]: c for c in AMEND["classes"]}["receipt_dense_smallprint"]
    index = [c["name"] for c in AMEND["classes"]].index(cls["name"])
    for i in range(12):
        _data, entry = gen.generate_one(AMEND, index, cls, "heldout_v2", i)
        gt = entry["ground_truth"]
        assert gt["canvas_px"] == [520, 900]
        assert gt["item_count"] == 18 + 2 * (i % 4)
        assert gt["rendered_line_count"] == gt["text_line_count"]
        assert gt["text_line_count"] == gt["item_count"] + 5


def test_heldout_v2_form_vocab_exact_disjoint():
    # Regression: heldout form choices duplicated a test choice string.
    def strings(obj):
        if isinstance(obj, str):
            yield obj
        elif isinstance(obj, dict):
            for v in obj.values():
                yield from strings(v)
        elif isinstance(obj, (list, tuple)):
            for v in obj:
                yield from strings(v)
    for vocab in (gen.FORM_VOCAB, gen.FLAT_LABELS, gen.CORPUS_TOPICS):
        held = set(strings(vocab["heldout_v2"]))
        assert not (held & set(strings(vocab["tune"])))
        assert not (held & set(strings(vocab["test"])))


def test_heldout_v2_scorer_amendment_validation_exact():
    import copy
    assert score.validate_prereg(AMEND) == []
    mutations = [
        lambda a: a.update(splits={"heldout_v2": 60}),
        lambda a: a.update(n_per_class=60),
        lambda a: a.update(unit="U9.9"),
        lambda a: a.update(schema_version=2.0),
        lambda a: a.update(zero_tolerance_classes=[]),
        lambda a: a.update(seed_ranges={"heldout_v2": [1, 2]}),
        lambda a: a.update(synthetic_only=False),
        lambda a: a.update(classes=a["classes"][:-1]),
    ]
    for mutate in mutations:
        bad = copy.deepcopy(AMEND)
        mutate(bad)
        assert score.validate_prereg(bad), mutate
    # Manifest exactness: dropped fixture / wrong header fail closed
    # even with a self-consistent report shape.
    import copy as _copy
    bad_manifest = _copy.deepcopy(HELDOUT_MANIFEST)
    bad_manifest["fixtures"] = bad_manifest["fixtures"][:-1]
    bad_manifest["fixture_count"] = 1799
    result = score.gate_check(
        heldout_report(), AMEND, bad_manifest,
        prereg_sha256=AMEND_SHA, manifest_sha256=HELDOUT_MANIFEST_SHA)
    assert not result["ok"]
    assert any("heldout_v2 manifest" in e for e in result["errors"])
