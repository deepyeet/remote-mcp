"""Cross-language protocol, parity, and semantic tests for worker/proto.py.

Run with test-only deps (see worker/requirements-test.txt):
  uv run --with-requirements worker/requirements-test.txt python -m pytest worker/tests
"""

from __future__ import annotations

import io
import json
import math
import struct
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from worker import proto  # noqa: E402

SCHEMAS_V1 = REPO_ROOT / "schemas" / "v1"
TESTDATA_DIR = SCHEMAS_V1 / "testdata"


def _load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _flag(tc: dict, key: str) -> bool:
    if key in tc:
        return bool(tc[key])
    return bool(tc["valid"])


def test_worker_tool_name_parity_with_schema() -> None:
    env = _load_json(SCHEMAS_V1 / "envelope.schema.json")
    schema_worker_tools = set(env["$defs"]["WorkerToolName"]["enum"])
    assert len(schema_worker_tools) == 17
    assert proto.WORKER_TOOL_NAMES == schema_worker_tools
    assert len(proto.TOOL_NAMES) == 21


def test_frame_golden_vectors() -> None:
    vf = _load_json(TESTDATA_DIR / "frames.json")
    assert vf["vectors"], "frames.json must not be empty"
    for tc in vf["vectors"]:
        raw = json.dumps(tc["value"]).encode("utf-8")
        if _flag(tc, "semantic_valid"):
            decoded = proto.decode_frame(raw)
            assert decoded == tc["value"], tc["name"]
            re_encoded = proto.encode_frame(decoded)
            assert json.loads(re_encoded.decode("utf-8")) == tc["value"], tc["name"]
        else:
            with pytest.raises(proto.ProtocolError):
                proto.decode_frame(raw)


def test_wire_codec_round_trip_and_limits() -> None:
    f1 = {"proto": 1, "type": "accepted", "request_id": "req-1", "slot": "heavy"}
    f2 = {"proto": 1, "type": "progress", "request_id": "req-1", "done": 1, "total": 4, "stage": "scan"}
    f3 = {"proto": 1, "type": "response", "request_id": "req-1", "ok": True, "data": {"ok": True}}

    buf = io.BytesIO()
    for f in (f1, f2, f3):
        proto.write_frame(buf, f)

    buf.seek(0)
    assert proto.read_frame(buf) == f1
    assert proto.read_frame(buf) == f2
    assert proto.read_frame(buf) == f3
    assert proto.read_frame(buf) is None

    packed = proto.pack_frame(f1) + proto.pack_frame(f2)
    got1, rem = proto.unpack_frame(packed)
    got2, rem2 = proto.unpack_frame(rem)
    assert got1 == f1 and got2 == f2 and rem2 == b""

    with pytest.raises(proto.FrameEmptyError):
        proto.read_frame(io.BytesIO(struct.pack(">I", 0)))

    with pytest.raises(proto.FrameTooLargeError):
        proto.read_frame(io.BytesIO(struct.pack(">I", proto.MAX_FRAME_BYTES + 1)))

    with pytest.raises(EOFError):
        proto.read_frame(io.BytesIO(struct.pack(">I", 100) + b'{"proto":1}'))

    with pytest.raises(proto.ProtocolError):
        proto.decode_frame(b'{"proto":1,"type":"hello"} {"extra":1}')

    with pytest.raises(proto.ProtocolError):
        proto.decode_frame(b"{\xff}")

    big_val = "a" * proto.MAX_RESPONSE_DATA_BYTES
    big_resp = {
        "proto": 1,
        "type": "response",
        "request_id": "req-big",
        "ok": True,
        "data": {"blob": big_val},
    }
    with pytest.raises(proto.DataTooLargeError):
        proto.encode_frame(big_resp)
    with pytest.raises(proto.DataTooLargeError):
        proto.decode_frame(json.dumps(big_resp).encode("utf-8"))

    big_args = {
        "proto": 1,
        "type": "request",
        "request_id": "req-big-args",
        "tool": "document_inspect",
        "slot": "light",
        "args": {
            "source": "sha256:" + "1" * 64,
            "note": "x" * proto.MAX_WORKER_ARGS_BYTES,
        },
        "deadline_ms": 5000,
    }
    with pytest.raises(proto.ArgsTooLargeError):
        proto.encode_frame(big_args)

    big_field = "🧾" * 128
    big_detail = "🧾" * 256
    big_err_data = {
        "proto": 1,
        "type": "response",
        "request_id": "req-big-err",
        "ok": False,
        "error": {"error_code": "validation_failed", "error": "bad"},
        "error_data": {
            "missing_fields": [big_field for _ in range(64)],
            "details": {f"k{i}": big_detail for i in range(32)},
            "unusable_pages": [100000 + i for i in range(2000)],
        },
    }
    with pytest.raises(proto.ErrorDataTooLargeError):
        proto.encode_frame(big_err_data)

    too_many = {
        "proto": 1,
        "type": "response",
        "request_id": "req-many",
        "ok": True,
        "data": {},
        "produced_files": [
            {
                "rel_path": f"out/f_{i}.pdf",
                "sha256": "a" * 64,
                "bytes": 10,
                "media_type": "application/pdf",
            }
            for i in range(proto.MAX_PRODUCED_FILES + 1)
        ],
        "produced_total_bytes": 10 * (proto.MAX_PRODUCED_FILES + 1),
    }
    with pytest.raises(proto.TooManyFilesError):
        proto.encode_frame(too_many)


def test_structured_error_and_state_envelope_vectors() -> None:
    assert len(proto.ERROR_CODES) == 29
    vf = _load_json(TESTDATA_DIR / "errors_ack.json")
    for tc in vf["vectors"]:
        if tc["kind"] != "structured_error":
            continue
        if _flag(tc, "semantic_valid"):
            proto.validate_structured_error(tc["value"])
        else:
            with pytest.raises(proto.ProtocolError):
                proto.validate_structured_error(tc["value"])

    rvf = _load_json(TESTDATA_DIR / "records.json")
    for tc in rvf["vectors"]:
        if tc["kind"] != "state_envelope":
            continue
        raw = json.dumps(tc["value"]).encode("utf-8")
        if _flag(tc, "semantic_valid"):
            proto.validate_state_record_envelope(raw)
        else:
            if tc["name"] == "neg_state_envelope_crc_mismatch":
                with pytest.raises(proto.CRCMismatchError):
                    proto.validate_state_record_envelope(raw)
            else:
                with pytest.raises(proto.InvalidStateRecordError):
                    proto.validate_state_record_envelope(raw)

    # Explicit 1-byte payload flip test (B3)
    pl = {
        "artifact_id": "sha256:" + "1" * 64,
        "bytes": 102400,
        "media_type": "image/jpeg",
        "refcount": 1,
        "created_at": "2026-12-25T05:00:00Z",
    }
    crc = proto.compute_state_record_crc32(1, "artifact", 1, pl)
    good = json.dumps(
        {"schema_version": 1, "record_type": "artifact", "version": 1, "crc32": crc, "payload": pl}
    ).encode("utf-8")
    proto.validate_state_record_envelope(good)
    flipped = good.replace(b"102400", b"102401", 1)
    with pytest.raises(proto.CRCMismatchError):
        proto.validate_state_record_envelope(flipped)


def test_cursor_vectors_and_params_hash() -> None:
    vf = _load_json(TESTDATA_DIR / "cursor_ref.json")
    now = vf["now_epoch"]
    for tc in vf["vectors"]:
        token = tc["token"]
        expected_hash = (
            proto.compute_cursor_params_hash(tc["params"]) if tc.get("params") is not None else None
        )
        if _flag(tc, "semantic_valid"):
            decoded = proto.decode_cursor(token, now=now, expected_params_hash=expected_hash)
            assert decoded == tc["value"], tc["name"]
            re_tok = proto.encode_cursor(decoded)
            assert proto.decode_cursor(re_tok, now=now, expected_params_hash=expected_hash) == tc["value"]
            if decoded["kind"] == "hit_ref":
                assert proto.decode_hit_ref(re_tok, now=now) == tc["value"]
            wrong_kind = "extract" if decoded["kind"] == "search" else "search"
            with pytest.raises(proto.InvalidCursorError):
                proto.decode_cursor(
                    re_tok, now=now, expected_params_hash=expected_hash, expected_kind=wrong_kind
                )
        else:
            if tc.get("expect_stale"):
                with pytest.raises(proto.CursorStaleError):
                    proto.decode_cursor(token, now=now, expected_params_hash=expected_hash)
            else:
                with pytest.raises(proto.InvalidCursorError):
                    proto.decode_cursor(token, now=now, expected_params_hash=expected_hash)


def test_shared_parity_battery() -> None:
    pf = _load_json(TESTDATA_DIR / "parity.json")

    for tc in pf["utf8_truncation"]:
        out, trunc, orig = proto.truncate_utf8(tc["input"], tc["max_codepoints"])
        assert (out, trunc, orig) == (
            tc["expected"],
            tc["truncated"],
            tc["original_codepoints"],
        ), tc["name"]

    for tc in pf["raw_json_frame_rejections"]:
        with pytest.raises(proto.ProtocolError):
            proto.decode_frame(tc["raw"].encode("utf-8"))

    for tc in pf["codepoint_length_frames"]:
        frame = {
            "proto": 1,
            "type": "progress",
            "request_id": "req-1",
            "done": 1,
            "total": 2,
            "stage": tc["stage"],
        }
        if tc["valid"]:
            proto.validate_frame(frame)
        else:
            with pytest.raises(proto.ProtocolError):
                proto.validate_frame(frame)

    for tc in pf["rects"]:
        bounds = tuple(tc["bounds"]) if tc.get("bounds") else None
        if tc["valid"]:
            proto.validate_rect(tc["rect"], bounds=bounds)
        else:
            with pytest.raises(proto.ProtocolError):
                proto.validate_rect(tc["rect"], bounds=bounds)
    for bad_nonfinite in ([0, 0, math.nan, 20], [0, 0, math.inf, 20], [True, 0, 10, 20]):
        with pytest.raises(proto.ProtocolError):
            proto.validate_rect(bad_nonfinite)

    for tc in pf["quads"]:
        bounds = tuple(tc["bounds"]) if tc.get("bounds") else None
        if tc["valid"]:
            proto.validate_quad(tc["quad"], bounds=bounds)
        else:
            with pytest.raises(proto.ProtocolError):
                proto.validate_quad(tc["quad"], bounds=bounds)

    for tc in pf["page_ranges"]:
        pc = tc.get("page_count", 0)
        if tc["valid"]:
            proto.validate_page_range(tc["spec"], page_count=pc)
        else:
            with pytest.raises(proto.ProtocolError):
                proto.validate_page_range(tc["spec"], page_count=pc)

    for tc in pf["exported_rel_paths"]:
        if tc["valid"]:
            proto.validate_exported_rel_path(tc["path"])
        else:
            with pytest.raises(proto.ProtocolError):
                proto.validate_exported_rel_path(tc["path"])

    for tc in pf["defaults_normalization"]:
        if tc.get("expect_error"):
            with pytest.raises(proto.ProtocolError):
                proto.normalize_tool_args(tc["tool"], tc["input"])
        else:
            got = proto.normalize_tool_args(tc["tool"], tc["input"])
            assert got == tc["expected"], tc["name"]
            assert proto.normalize_tool_args(tc["tool"], got) == got, f"not idempotent: {tc['name']}"

    # B5 strict bool publish_clean preview gate + rect/page parity
    for tc in pf["publish_clean_strict_bool"]:
        if tc["valid"]:
            proto.validate_publish_clean_preview_gate(tc["params"])
        else:
            with pytest.raises(proto.PreviewGateError):
                proto.validate_publish_clean_preview_gate(tc["params"])

    # B1 timestamps parity
    for tc in pf["timestamps"]:
        if tc["valid"]:
            proto.validate_timestamp_rfc3339(tc["value"])
        else:
            with pytest.raises(proto.InvalidTimestampError):
                proto.validate_timestamp_rfc3339(tc["value"])

    # B2 byte-exact canonical JSON & SHA-256 hash parity
    for tc in pf["canonical_hash"]:
        got_bytes, got_hash = proto.compute_canonical_hash_bytes(tc["tool"], tc["input"])
        assert got_bytes.decode("utf-8") == tc["canonical_json"], tc["name"]
        assert got_hash == tc["sha256"], tc["name"]

    # Safety conditionals runtime enforcement
    for tc in pf["safety_conditionals"]:
        if tc["valid"]:
            proto.validate_tool_input_safety(tc["tool"], tc["args"])
        else:
            with pytest.raises(proto.SafetyConditionalError):
                proto.validate_tool_input_safety(tc["tool"], tc["args"])

    # Truncation coherence (including truncated_fields + phantom field check)
    for tc in pf["truncation_coherence"]:
        kf = set(tc["known_fields"]) if tc.get("known_fields") else None
        if tc["valid"]:
            proto.validate_truncation_meta(tc["value"], known_fields=kf)
        else:
            with pytest.raises(proto.ProtocolError):
                proto.validate_truncation_meta(tc["value"], known_fields=kf)

    # B1 canonical lexeme equivalence & int64 boundaries (encode + decode)
    for tc in pf["canonical_lexeme_equivalence"]:
        ba = proto.canonical_json_of_raw(tc["raw_a"].encode("utf-8"))
        bb = proto.canonical_json_of_raw(tc["raw_b"].encode("utf-8"))
        assert ba == bb == tc["canonical_json"].encode("utf-8"), tc["name"]

    for tc in pf["int64_boundaries"]:
        if tc["valid"]:
            proto.canonical_json_of_raw(tc["raw"].encode("utf-8"))
        else:
            with pytest.raises(proto.ProtocolError):
                proto.canonical_json_of_raw(tc["raw"].encode("utf-8"))
    for bad_int in (1 << 63, -(1 << 63) - 1, True, 1.5):
        with pytest.raises(proto.ProtocolError):
            proto.encode_frame(
                {"proto": 1, "type": "heartbeat", "request_id": "req-i64", "ts_ms": bad_int}
            )
    # Valid exact int64 boundaries in encode/validate
    proto.encode_frame(
        {"proto": 1, "type": "heartbeat", "request_id": "req-i64", "ts_ms": (1 << 63) - 1}
    )

    # B1 exact cap-1, cap, cap+1 boundaries (args, data, inline result) + escaped lexemes
    src = "sha256:" + "1" * 64
    src2 = "sha256:" + "2" * 64
    base_canon = proto.canonical_json({"source": src, "note": ""})
    for delta in (-1, 0, 1):
        pad_len = proto.MAX_WORKER_ARGS_BYTES - len(base_canon) + delta
        req = {
            "proto": 1,
            "type": "request",
            "request_id": "req-cap",
            "tool": "document_inspect",
            "slot": "light",
            "args": {"source": src, "note": "a" * pad_len},
            "deadline_ms": 5000,
        }
        if delta <= 0:
            proto.validate_frame(req)
        else:
            with pytest.raises(proto.ArgsTooLargeError):
                proto.validate_frame(req)
    # Escaped lexemes raw > 512 KiB but normalized canonical == 512 KiB MUST PASS
    exact_pad = proto.MAX_WORKER_ARGS_BYTES - len(base_canon)
    raw_esc = (
        f'{{"proto":1,"type":"request","request_id":"req-esc","tool":"document_inspect",'
        f'"slot":"light","args":{{"source":"{src}","note":"'
        + (r"\u0061" * 1000)
        + ("a" * (exact_pad - 1000))
        + '"},"deadline_ms":5000}'
    ).encode("utf-8")
    assert len(raw_esc) > proto.MAX_WORKER_ARGS_BYTES
    proto.decode_frame(raw_esc)

    data_prefix_len = len(b'{"d":""}')
    for delta in (-1, 0, 1):
        pad_len = proto.MAX_RESPONSE_DATA_BYTES - data_prefix_len + delta
        resp = {"proto": 1, "type": "response", "request_id": "r", "ok": True, "data": {"d": "b" * pad_len}}
        if delta <= 0:
            proto.validate_frame(resp)
        else:
            with pytest.raises(proto.DataTooLargeError):
                proto.validate_frame(resp)

    res_prefix_len = len(b'{"r":""}')
    for delta in (-1, 0, 1):
        pad_len = proto.MAX_INLINE_RESULT_BYTES - res_prefix_len + delta
        pl = {
            "job_id": "job_20261225abcd1234",
            "state": "completed",
            "version": 2,
            "tool": "document_ocr",
            "principal_hash": "0123456789abcdef0123456789abcdef",
            "created_at": "2026-12-25T05:00:00Z",
            "updated_at": "2026-12-25T05:00:12Z",
            "started_at": "2026-12-25T05:00:01Z",
            "completed_at": "2026-12-25T05:00:12Z",
            "done": 1,
            "total": 1,
            "stage": "done",
            "partial": False,
            "needs_review": False,
            "review_count": 0,
            "review_items": [],
            "outputs": [],
            "result": {"r": "c" * pad_len},
        }
        crc = proto.compute_state_record_crc32(1, "job", 2, pl)
        env = proto.canonical_json(
            {"schema_version": 1, "record_type": "job", "version": 2, "crc32": crc, "payload": pl}
        )
        # R6-B2: padded {"r": ...} is not a faithful document_ocr
        # CompletedOutput, so at/under cap inner validation rejects it;
        # over cap the size check fires first.
        if delta <= 0:
            with pytest.raises(proto.InvalidStateRecordError):
                proto.validate_state_record_envelope(env)
        else:
            with pytest.raises(proto.InlineResultTooLargeError):
                proto.validate_state_record_envelope(env)

    # B3 pipeline & preview binding contract
    pb = pf["pipeline_binding"]
    h_absent = proto.compute_canonical_hash("document_pipeline", {"recipe": "receipt_archive", "inputs": [src]})
    h_empty = proto.compute_canonical_hash("document_pipeline", {"recipe": "receipt_archive", "inputs": [src], "params": {}})
    h_explicit = proto.compute_canonical_hash(
        "document_pipeline",
        {
            "recipe": "receipt_archive",
            "inputs": [src],
            "params": {
                "output_type": "pdfa-2b",
                "dewarp": "auto",
                "extract_kv": True,
                "assemble_pdf": True,
                "contact_sheet": True,
            },
        },
    )
    assert h_absent == h_empty == h_explicit == pb["absent_empty_explicit_hash"]
    h_ov = proto.compute_canonical_hash(
        "document_pipeline",
        {"recipe": "receipt_archive", "inputs": [src], "overrides": {"field_overrides": {"total": 1100}}},
    )
    assert h_ov == pb["with_overrides_hash"] and h_ov != h_absent

    with pytest.raises(proto.PreviewGateError):
        proto.compute_preview_binding_hash(src, "affected_pages", 300, True, [])
    raw_targets = [
        {"kind": "text", "query": "CONFIDENTIAL", "pages": "1-2"},
        {"kind": "bbox", "page": 1, "rect": [50, 100, 250, 120]},
    ]
    explicit_targets = [
        {"kind": "text", "query": "CONFIDENTIAL", "pages": "1-2", "case_sensitive": False, "whole_word": False, "expand_pt": 3},
        {"kind": "bbox", "page": 1, "rect": [50, 100, 250, 120], "expand_pt": 3},
    ]
    h = proto.compute_preview_binding_hash(src, "affected_pages", 300, True, raw_targets)
    assert h == pb["preview_normalized_hash"]
    proto.verify_preview_binding_for_args(h, src, "affected_pages", 300, True, explicit_targets)
    with pytest.raises(proto.PreviewBindingError):
        proto.verify_preview_binding_for_args(
            h, src, "affected_pages", 300, True, [{"kind": "text", "query": "OTHER", "pages": "1-2"}]
        )

    pc_h = proto.compute_publish_clean_binding_hash([src], [{"kind": "text", "query": "SECRET"}])
    assert pc_h == pb["publish_clean_binding_hash"]
    proto.verify_publish_clean_binding(
        pc_h, [src], [{"kind": "text", "query": "SECRET", "case_sensitive": False, "whole_word": False, "expand_pt": 3}]
    )
    with pytest.raises(proto.PreviewBindingError):
        proto.verify_publish_clean_binding(pc_h, [src2], [{"kind": "text", "query": "SECRET"}])
    with pytest.raises(proto.PreviewBindingError):
        proto.verify_publish_clean_binding(pc_h, [src, src2], [{"kind": "text", "query": "SECRET"}])
    with pytest.raises(proto.PreviewBindingError):
        proto.verify_publish_clean_binding(
            pc_h, [src], [{"kind": "text", "query": "SECRET"}], {"field_overrides": {"k": "v"}}
        )
    for tc in pb["invalid_type_strict_args"]:
        with pytest.raises(proto.SafetyConditionalError):
            proto.validate_pipeline_args(tc["args"])

    # B4 direct-construction RequestFrame invariant rejections
    for bad_req in (
        {"proto": 1, "type": "request", "request_id": "r1", "job_id": "job_20261225abcd1234", "tool": "document_redact", "slot": "heavy", "args": {"source": src, "mode": "apply", "targets": [{"kind": "text", "query": "X"}]}, "deadline_ms": 60000},
        {"proto": 1, "type": "request", "request_id": "r2", "tool": "document_extract", "slot": "light", "args": {"source": src, "format": "rows", "include": ["text"]}, "deadline_ms": 5000},
        {"proto": 1, "type": "request", "request_id": "r3", "tool": "document_render", "slot": "light", "args": {"source": src, "dpi": None}, "deadline_ms": 5000},
        {"proto": 1, "type": "request", "request_id": "r4", "tool": "document_inspect", "slot": "light", "args": {"source": src, "clientSecret": "x"}, "deadline_ms": 5000},
        {"proto": 1, "type": "request", "request_id": "r5", "tool": "document_inspect", "slot": "light", "args": {"source": src, "note": "../etc/passwd"}, "deadline_ms": 5000},
    ):
        with pytest.raises(proto.ProtocolError):
            proto.validate_frame(bad_req)
        with pytest.raises(proto.ProtocolError):
            proto.encode_frame(bad_req)

    # Label quantifier boundaries (including 256 & 257 4-byte emoji)
    for tc in pf["labels"]:
        assert proto._validate_label(tc["value"]) is tc["valid"], tc["name"]
    assert proto._validate_label("🧾" * 256) is True
    assert proto._validate_label("🧾" * 257) is False

    # job_status spill/progress/review/5-branch coherence (R4-6)
    tv = _load_json(TESTDATA_DIR / "tools.json")
    checked_js = 0
    for tc in tv["vectors"]:
        if tc["schema"] != "tools/job_status.schema.json#/$defs/output":
            continue
        checked_js += 1
        raw_js = json.dumps(tc["value"]).encode("utf-8")
        if _flag(tc, "semantic_valid"):
            proto.validate_job_status_output(raw_js)
        else:
            with pytest.raises(proto.ProtocolError):
                proto.validate_job_status_output(raw_js)
    assert checked_js >= 8

    for bad_js in (
        b'{"job_id":"job_20261225abcd1237","state":"completed","version":3,"tool":"document_ocr","done":1,"total":1,"stage":"done","partial":false,"needs_review":false,"review_count":1,"outputs":[],"review_items":[],"result":{"ok":true}}',
        b'{"job_id":"job_20261225abcd1237","state":"completed","version":3,"tool":"document_ocr","done":1,"total":3,"stage":"done","partial":false,"needs_review":false,"review_count":0,"outputs":[],"review_items":[],"result":{"ok":true}}',
        b'{"job_id":"job_20261225abcd1237","state":"completed","version":3,"tool":"document_ocr","done":1,"total":1,"stage":"done","partial":false,"needs_review":false,"review_count":0,"outputs":[],"review_items":[],"result_truncated":true,"result_artifact_id":"sha256:5555555555555555555555555555555555555555555555555555555555555555","truncation":{"truncated":true,"reason":"inline_result_budget","unit":"bytes","original_size":412000,"returned_size":0,"artifact_id":"sha256:6666666666666666666666666666666666666666666666666666666666666666"}}',
        b'{"job_id":"job_20261225abcd1237","state":"failed","version":2,"tool":"document_ocr"}',
        b'{"job_id":"job_20261225abcd1237","state":"cancelled","version":2,"tool":"document_ocr","error":{"error_code":"cancelled","error":"stop"}}',
        b'{"job_id":"job_20261225abcd1237","state":"working","version":2,"tool":"document_ocr","done":1,"total":2,"stage":"ocr","result":{"ok":true}}',
        b'{"jobs":[],"state":"working"}',
        b'{"job_id":"job_20261225abcd1237","state":"completed","version":3,"tool":"document_ocr","done":1,"total":1,"stage":"done","partial":false,"needs_review":false,"review_count":0,"outputs":[],"review_items":[],"result_truncated":true,"truncation":{"truncated":true,"reason":"inline_result_budget","unit":"bytes","original_size":300000,"returned_size":0,"artifact_id":"sha256:5555555555555555555555555555555555555555555555555555555555555555"}}',
        b'{"job_id":"job_20261225abcd1237","state":"completed","version":3,"tool":"document_ocr","done":1,"total":1,"stage":"done","partial":false,"needs_review":true,"review_count":1,"outputs":[],"review_items":[{"kind":"low_confidence","severity":"warning","confidence_summary":{"stage":"ocr","calibration_status":"calibrated","score":1.5,"components":{}}}],"result":{"ok":true}}',
    ):
        with pytest.raises(proto.ProtocolError):
            proto.validate_job_status_output(bad_js)

    # ConfidenceSummary parity (R4-2)
    for tc in pf["confidence_summary"]:
        if tc["valid"]:
            proto.validate_confidence_summary(tc["value"])
        else:
            with pytest.raises(proto.ProtocolError):
                proto.validate_confidence_summary(tc["value"])
    for bad_cs in (
        {"stage": "ocr", "calibration_status": "calibrated", "score": math.nan, "components": {}},
        {"stage": "ocr", "calibration_status": "calibrated", "score": math.inf, "components": {}},
        {"stage": "ocr", "calibration_status": "calibrated", "score": 0.5, "components": {"x": math.nan}},
        {"stage": "ocr", "calibration_status": "calibrated", "score": 0.5, "components": {"x": -math.inf}},
        {
            "stage": "ocr",
            "calibration_status": "calibrated",
            "score": 0.5,
            "components": {f"k{i}": i for i in range(33)},
        },
    ):
        with pytest.raises(proto.ProtocolError):
            proto.validate_confidence_summary(bad_cs)

    # Empty collection byte parity (R4-7)
    for tc in pf["empty_collection_byte_parity"]:
        raw = json.dumps(tc["input"]).encode("utf-8")
        assert proto.canonical_json_of_raw(raw).decode("utf-8") == tc["canonical_json"], tc["name"]
        assert proto.canonical_json(tc["input"]).decode("utf-8") == tc["canonical_json"], tc["name"]
    err_data_canon = proto.canonical_json({"missing_fields": [], "details": {}})
    assert err_data_canon == b'{"details":{},"missing_fields":[]}'

    # Truncation envelope coherence (R4-9)
    for tc in pf["truncation_envelope_coherence"]:
        if tc["valid"]:
            proto.validate_truncated_envelope(tc["truncated"], tc["truncation"])
        else:
            with pytest.raises(proto.ProtocolError):
                proto.validate_truncated_envelope(tc["truncated"], tc["truncation"])


def test_stored_preview_binding_verification() -> None:
    src1 = "sha256:" + "1" * 64
    src2 = "sha256:" + "2" * 64
    prev_id = "sha256:" + "a" * 64
    unknown_id = "sha256:" + "b" * 64
    other_hash = "0" * 64

    raw_targets = [
        {"kind": "text", "query": "CONFIDENTIAL", "pages": "1-2"},
        {"kind": "bbox", "page": 1, "rect": [50, 100, 250, 120]},
    ]
    equiv_targets = [
        {"kind": "text", "query": "CONFIDENTIAL", "pages": "1-2", "case_sensitive": False, "whole_word": False, "expand_pt": 3},
        {"kind": "bbox", "page": 1, "rect": [50, 100, 250, 120], "expand_pt": 3},
    ]
    diff_targets = [
        {"kind": "text", "query": "DIFFERENT", "pages": "1-2"},
        {"kind": "bbox", "page": 1, "rect": [50, 100, 250, 120]},
    ]

    h_redact = proto.compute_preview_binding_hash(src1, "affected_pages", 300, True, raw_targets)
    redact_store = {
        prev_id: {
            "tool": "document_redact",
            "preview_artifact_id": prev_id,
            "preview_binding_hash": h_redact,
            "source_artifact_id": src1,
            "scope": "affected_pages",
            "dpi": 300,
            "re_ocr": True,
            "targets": raw_targets,
        }
    }
    proto.verify_apply_against_stored_preview_binding(
        redact_store, prev_id, h_redact, src1, "affected_pages", 300, True, raw_targets
    )
    proto.verify_apply_against_stored_preview_binding(
        redact_store, prev_id, h_redact, src1, "affected_pages", 300, True, equiv_targets
    )

    h_other_src = proto.compute_preview_binding_hash(src2, "affected_pages", 300, True, raw_targets)
    tampered_store = {prev_id: {**redact_store[prev_id], "preview_binding_hash": other_hash}}
    wrong_tool_store = {prev_id: {**redact_store[prev_id], "tool": "document_pipeline"}}

    for store, pid, ch, s, sc, dpi, re_ocr, tgts in (
        (redact_store, unknown_id, h_redact, src1, "affected_pages", 300, True, raw_targets),
        (redact_store, prev_id, "", src1, "affected_pages", 300, True, raw_targets),
        (redact_store, prev_id, other_hash, src1, "affected_pages", 300, True, raw_targets),
        (redact_store, prev_id, h_redact, src2, "affected_pages", 300, True, raw_targets),
        (redact_store, prev_id, h_redact, src1, "all_pages", 300, True, raw_targets),
        (redact_store, prev_id, h_redact, src1, "affected_pages", 150, True, raw_targets),
        (redact_store, prev_id, h_redact, src1, "affected_pages", 300, False, raw_targets),
        (redact_store, prev_id, h_redact, src1, "affected_pages", 300, True, diff_targets),
        (redact_store, prev_id, h_other_src, src2, "affected_pages", 300, True, raw_targets),
        (tampered_store, prev_id, other_hash, src1, "affected_pages", 300, True, raw_targets),
        (wrong_tool_store, prev_id, h_redact, src1, "affected_pages", 300, True, raw_targets),
    ):
        with pytest.raises(proto.PreviewBindingError):
            proto.verify_apply_against_stored_preview_binding(store, pid, ch, s, sc, dpi, re_ocr, tgts)

    pc_targets = [{"kind": "text", "query": "SECRET"}]
    pc_equiv = [{"kind": "text", "query": "SECRET", "case_sensitive": False, "whole_word": False, "expand_pt": 3}]
    pc_diff = [{"kind": "text", "query": "OTHER"}]
    h_pc = proto.compute_publish_clean_binding_hash([src1], pc_targets)
    pc_store = {
        prev_id: {
            "tool": "document_pipeline",
            "preview_artifact_id": prev_id,
            "preview_binding_hash": h_pc,
            "inputs": [src1],
            "targets": pc_targets,
        }
    }
    proto.verify_publish_clean_against_stored_preview_binding(pc_store, prev_id, h_pc, [src1], pc_targets)
    proto.verify_publish_clean_against_stored_preview_binding(pc_store, prev_id, h_pc, [src1], pc_equiv)

    for store, pid, ch, inps, tgts, ov in (
        (pc_store, unknown_id, h_pc, [src1], pc_targets, None),
        (pc_store, prev_id, "", [src1], pc_targets, None),
        (pc_store, prev_id, other_hash, [src1], pc_targets, None),
        (pc_store, prev_id, h_pc, [src2], pc_targets, None),
        (pc_store, prev_id, h_pc, [src1, src2], pc_targets, None),
        (pc_store, prev_id, h_pc, [src1], pc_diff, None),
        (pc_store, prev_id, h_pc, [src1], pc_targets, {"field_overrides": {"a": "b"}}),
        (redact_store, prev_id, h_pc, [src1], pc_targets, None),
    ):
        with pytest.raises(proto.PreviewBindingError):
            proto.verify_publish_clean_against_stored_preview_binding(store, pid, ch, inps, tgts, ov)


def test_max_json_depth_boundaries_never_recursion_error() -> None:
    assert proto.MAX_JSON_DEPTH == 32

    def make_obj_raw(d: int) -> bytes:
        return (b'{"a":' * d) + b"1" + (b"}" * d)

    def make_arr_raw(d: int) -> bytes:
        return (b"[" * d) + b"1" + (b"]" * d)

    def make_mixed_raw(d: int) -> bytes:
        opens = []
        closes = []
        for i in range(d):
            if i % 2 == 0:
                opens.append(b'{"k":')
                closes.append(b"}")
            else:
                opens.append(b"[")
                closes.append(b"]")
        closes.reverse()
        return b"".join(opens) + b"1" + b"".join(closes)

    def make_nested_val(d: int) -> object:
        v: object = 1
        for i in range(d):
            v = {"a": v} if i % 2 == 0 else [v]
        return v

    # 1. strict_json_loads, canonical_json_of_raw, canonical_json at 31, 32, 33, 2000
    for fn in (make_obj_raw, make_arr_raw, make_mixed_raw):
        for depth in (proto.MAX_JSON_DEPTH - 1, proto.MAX_JSON_DEPTH, proto.MAX_JSON_DEPTH + 1, 2000):
            raw = fn(depth)
            if depth <= proto.MAX_JSON_DEPTH:
                proto.strict_json_loads(raw)
                proto.canonical_json_of_raw(raw)
            else:
                with pytest.raises(proto.MaxDepthExceededError):
                    proto.strict_json_loads(raw)
                with pytest.raises(proto.MaxDepthExceededError):
                    proto.canonical_json_of_raw(raw)

    for depth in (proto.MAX_JSON_DEPTH - 1, proto.MAX_JSON_DEPTH, proto.MAX_JSON_DEPTH + 1, 2000):
        val = make_nested_val(depth)
        if depth <= proto.MAX_JSON_DEPTH:
            proto.canonical_json(val)
        else:
            with pytest.raises(proto.MaxDepthExceededError):
                proto.canonical_json(val)

    # 2. compute_canonical_hash_bytes, validate_worker_args, normalize_tool_args
    src = "sha256:" + "1" * 64
    ok_args = {"source": src, "nested": make_nested_val(proto.MAX_JSON_DEPTH - 1)}
    bad_args = {"source": src, "nested": make_nested_val(proto.MAX_JSON_DEPTH)}
    extreme_args = {"source": src, "nested": make_nested_val(2000)}

    proto.compute_canonical_hash_bytes("document_inspect", ok_args)
    proto.validate_worker_args("document_inspect", ok_args, None)
    proto.normalize_tool_args("document_inspect", ok_args)
    for bad in (bad_args, extreme_args):
        with pytest.raises(proto.MaxDepthExceededError):
            proto.compute_canonical_hash_bytes("document_inspect", bad)
        with pytest.raises(proto.MaxDepthExceededError):
            proto.validate_worker_args("document_inspect", bad, None)
        with pytest.raises(proto.MaxDepthExceededError):
            proto.normalize_tool_args("document_inspect", bad)

    # 3. decode_frame, validate_frame, validate_state_record_envelope, validate_job_status_output
    for depth in (proto.MAX_JSON_DEPTH + 1, 2000):
        deep_raw = make_obj_raw(depth - 1)
        frame_raw = b'{"proto":1,"type":"response","request_id":"req-d","ok":true,"data":' + deep_raw + b"}"
        with pytest.raises(proto.MaxDepthExceededError):
            proto.decode_frame(frame_raw)
        frame_val = {"proto": 1, "type": "response", "request_id": "req-d", "ok": True, "data": make_nested_val(depth - 1)}
        with pytest.raises(proto.MaxDepthExceededError):
            proto.validate_frame(frame_val)
        state_raw = b'{"schema_version":1,"record_type":"job","version":1,"crc32":"00000000","payload":' + deep_raw + b"}"
        with pytest.raises(proto.MaxDepthExceededError):
            proto.validate_state_record_envelope(state_raw)
        js_raw = b'{"job_id":"job_20261225abcd1237","state":"completed","version":1,"tool":"document_ocr","done":1,"total":1,"stage":"done","partial":false,"needs_review":false,"review_count":0,"outputs":[],"review_items":[],"result":' + deep_raw + b"}"
        with pytest.raises(proto.MaxDepthExceededError):
            proto.validate_job_status_output(js_raw)


def test_hello_ack_over_64_capabilities_and_pipeline_hardening() -> None:
    engines_64 = [{"name": f"e{i}", "version": "1.0", "available": True, "license": "MIT"} for i in range(64)]
    models_64 = [{"name": f"m{i}", "sha256": "a" * 64, "verified": True, "license": "MIT"} for i in range(64)]
    base = {
        "proto": 1,
        "type": "hello_ack",
        "worker_version": "0.1.0",
        "deployment_profile": "pi-doc",
        "arch": "arm64",
        "heavy_slots": 1,
        "light_slots": 2,
        "engines": engines_64,
        "models": models_64,
    }
    proto.validate_frame(base)
    with pytest.raises(proto.ProtocolError):
        proto.validate_frame({**base, "engines": engines_64 + [{"name": "e64", "version": "1.0", "available": True, "license": "MIT"}]})
    with pytest.raises(proto.ProtocolError):
        proto.validate_frame({**base, "models": models_64 + [{"name": "m64", "sha256": "a" * 64, "verified": True, "license": "MIT"}]})

    src = "sha256:" + "1" * 64
    for bad_pipe in (
        {"recipe": "receipt_archive", "inputs": [src], "params": {"bogus_param": True}},
        {"recipe": "receipt_archive", "inputs": [src], "params": {"output_type": "pdfa-9z"}},
        {"recipe": "publish_clean", "inputs": [src], "params": {"optimize_profile": "mega_lossy"}},
    ):
        with pytest.raises(proto.SafetyConditionalError):
            proto.validate_pipeline_args(bad_pipe)


def test_secret_key_token_scan_r5() -> None:
    src = "sha256:" + "1" * 64
    bad = [
        "aws_secret_access_key", "pwd", "bearer", "session_cookie",
        "my_password_ref", "PasswordRef", "password_ref_value",
        "awsSecretAccessKey", "sessionCookie", "api_key", "private_key",
        "access_key", "signing_key", "encryption_key", "master_key",
        "refreshToken", "client_secret", "dbPassword", "user_pwd_hash",
        "cookie_header", "authorization", "credentials_file", "passphrase_hint",
    ]
    for key in bad:
        args = {"source": src, "nested": {"deep": {key: "x"}}}
        with pytest.raises(proto.ProtocolError):
            proto.validate_worker_args("document_inspect", args, None)
    for key in ["idempotency_key", "sort_key", "key", "monkey", "keyboard_layout", "author"]:
        args = {"source": src, "nested": {key: "x"}}
        proto.validate_worker_args("document_inspect", args, None)
    # Exact password_ref flow still works.
    proto.validate_worker_args(
        "document_transform",
        {"sources": [src], "password_ref": "owner_password_ref"},
        {"owner_password_ref": "s3cret"},
    )
    # Form field-name whitelist unchanged.
    proto.validate_worker_args(
        "form_fill",
        {"source": src, "values": {"password": "field text", "access_token": "field label"}},
        None,
    )


def test_encode_empty_optional_symmetry_r5() -> None:
    resp = {
        "proto": 1, "type": "response", "request_id": "req-0001", "ok": True,
        "data": {"x": 1}, "produced_files": [], "produced_total_bytes": 0,
    }
    with pytest.raises(proto.ProtocolError):
        proto.encode_frame(resp)
    err_resp = {
        "proto": 1, "type": "response", "request_id": "req-0001", "ok": False,
        "error": {"error_code": "bad_input", "error": "nope", "needs_input": [""]},
    }
    with pytest.raises(proto.ProtocolError):
        proto.encode_frame(err_resp)
    # Empty warnings is schema-valid (no minItems) and must encode + decode.
    ack = {
        "proto": 1, "type": "hello_ack", "worker_version": "0.1.0",
        "deployment_profile": "vm-doc", "arch": "amd64",
        "heavy_slots": 1, "light_slots": 2,
        "engines": [], "models": [], "warnings": [],
    }
    payload = proto.encode_frame(ack)
    assert proto.decode_frame(payload)["warnings"] == []


def test_known_field_paths_and_truncate_edges_r5() -> None:
    paths = proto.known_field_paths(
        {"metadata": {"title": "x", "author": {"name": "y"}}, "blocks": [{"text": "z"}]}
    )
    # R6: array elements contribute indexed and generic paths.
    assert paths == {"metadata", "metadata.title", "metadata.author",
                     "metadata.author.name", "blocks", "blocks[0]",
                     "blocks[0].text", "blocks.text"}
    meta = {
        "truncated": True, "reason": "field_limit", "unit": "codepoints",
        "original_size": 500, "returned_size": 200,
        "truncated_fields": ["metadata.title"],
    }
    proto.validate_truncation_meta(meta, paths)
    meta["truncated_fields"] = ["metadata.subtitle"]
    with pytest.raises(proto.ProtocolError):
        proto.validate_truncation_meta(meta, paths)
    for s, max_cp, want, trunc in [
        ("abc", 0, "", True), ("", 0, "", False), ("abc", 1, "…", True),
        ("a", 1, "a", False), ("abc", 2, "a…", True), ("abcdef", 5, "abcd…", True),
    ]:
        got, got_trunc, _ = proto.truncate_utf8(s, max_cp)
        assert (got, got_trunc) == (want, trunc)
        assert len(got) <= max_cp


def test_canonical_json_container_depth_parity_r5() -> None:
    def nest(d: int, leaf: object) -> object:
        v = leaf
        for _ in range(d):
            v = {"a": v}
        return v

    # tuple/set/frozenset count as containers like list.
    proto.canonical_json(nest(proto.MAX_JSON_DEPTH - 1, (1,)))
    with pytest.raises(proto.ProtocolError):
        proto.canonical_json(nest(proto.MAX_JSON_DEPTH, (1,)))
    # set/frozenset are not canonical-JSON types at all: fail closed.
    with pytest.raises(proto.ProtocolError):
        proto.canonical_json(nest(1, frozenset({1})))
    with pytest.raises(proto.ProtocolError):
        proto.canonical_json(nest(proto.MAX_JSON_DEPTH, {1}))


# --- R6-M1: secret-scan variants -------------------------------------------


def test_secret_scan_variants_r6() -> None:
    src = "sha256:" + "1" * 64
    bad = [
        "mytoken", "sessiontoken", "usertoken", "token2", "pwd2", "ssh_key",
        "gpg_key", "rsa_key", "key_material", "master_keys", "session_keys",
        "auth_keys", "passcode", "pass_code", "db_pass", "seed_phrase",
        "private_seed",
        "myToken", "sessionToken", "user_token_2", "tokens2", "mypwd",
        "pgp_key", "api_keys", "private_keys", "signing_keys", "masterKeys",
        "sshKey", "keyMaterial", "passCode", "database_pass", "mydbpass",
        "mnemonic_seed", "recovery_phrase",
    ]
    for key in bad:
        args = {"source": src, "nested": {key: "x"}}
        with pytest.raises(proto.ProtocolError):
            proto.validate_worker_args("document_inspect", args, None)
    good = [
        "tokenizer", "tokenize", "tokenization", "keywords", "monkey",
        "keyboard_layout", "author", "passage", "passenger", "passed",
        "seedling", "public_key", "sort_key", "idempotency_key", "key",
        "keys", "seed", "pass", "auth", "session", "master", "dbpassage",
    ]
    for key in good:
        args = {"source": src, "nested": {key: "x"}}
        proto.validate_worker_args("document_inspect", args, None)


# --- R6-B2: durable completed JobRecord inner result validation ------------


def _r6_completed_envelope(tool: str, result: dict) -> bytes:
    pl = {
        "job_id": "job_20261225abcd1234", "state": "completed", "version": 4,
        "tool": tool,
        "principal_hash": "0123456789abcdef0123456789abcdef",
        "created_at": "2026-12-25T05:00:00Z", "updated_at": "2026-12-25T05:00:12Z",
        "started_at": "2026-12-25T05:00:01Z", "completed_at": "2026-12-25T05:00:12Z",
        "done": 1, "total": 1, "stage": "done", "partial": False,
        "needs_review": False, "review_count": 0, "review_items": [],
        "outputs": [], "result": result,
    }
    if tool == "document_pipeline":
        pl["recipe"] = "receipt_archive"
    crc = proto.compute_state_record_crc32(1, "job", 4, pl)
    return proto.canonical_json(
        {"schema_version": 1, "record_type": "job", "version": 4, "crc32": crc, "payload": pl}
    )


def test_durable_completed_inner_result_r6() -> None:
    for tool in [
        "scan_process", "image_process", "image_stitch", "document_ocr",
        "document_transform", "form_fill", "document_redact",
        "document_sanitize", "document_pipeline", "corpus_ingest",
    ]:
        with pytest.raises(proto.InvalidStateRecordError):
            proto.validate_state_record_envelope(
                _r6_completed_envelope(tool, {"garbage": True})
            )
    valid_ocr = {
        "job_id": "job_20261225abcd1234", "state": "completed",
        "output_artifact_id": "sha256:" + "2" * 64,
        "pdfa_verdict": "pass",
        "confidence_summary": {
            "stage": "ocr", "calibration_status": "calibrated", "score": 0.95,
            "components": {"mean_line_conf": 0.95, "arithmetic_ok": True},
        },
        "needs_review": False,
        "sidecar_artifact_ids": {"txt": "sha256:" + "3" * 64},
        "content_warning": "untrusted_document_text",
        "review_items": [],
    }
    proto.validate_state_record_envelope(_r6_completed_envelope("document_ocr", valid_ocr))
    wrong_job = dict(valid_ocr, job_id="job_20261225abcd9999")
    with pytest.raises(proto.InvalidStateRecordError):
        proto.validate_state_record_envelope(_r6_completed_envelope("document_ocr", wrong_job))
    wrong_type = dict(valid_ocr, needs_review="false")
    with pytest.raises(proto.InvalidStateRecordError):
        proto.validate_state_record_envelope(_r6_completed_envelope("document_ocr", wrong_type))


# --- R6 minors: paths, pattern, truncate-invalid, depth, typed, blank -----


def test_known_field_paths_depth_array_r6() -> None:
    paths = proto.known_field_paths({
        "items": [{"title": "a"}, {"title": "b", "tags": ["x"]}],
        "matrix": [[{"text": "z"}]],
        "names": ("a", "b"),
    })
    for want in [
        "items", "items[0]", "items[0].title", "items[1].title", "items.title",
        "items[1].tags", "items[1].tags[0]", "items.tags", "matrix[0][0].text",
        "matrix.text", "names", "names[0]", "names[1]",
    ]:
        assert want in paths, (want, paths)
    deep: dict = {}
    cur = deep
    for _ in range(2000):
        nxt: dict = {}
        cur["a"] = nxt
        cur = nxt
    deep_paths = proto.known_field_paths(deep)
    assert deep_paths
    assert max(p.count(".") + 1 for p in deep_paths) <= proto.MAX_JSON_DEPTH
    cyclic: dict = {"name": "x"}
    cyclic["self"] = cyclic
    assert proto.known_field_paths(cyclic)
    meta = {
        "truncated": True, "reason": "field_limit", "unit": "codepoints",
        "original_size": 500, "returned_size": 200,
    }
    for bad in ["a..b", "a.", "a-", "a.-b", "items[]", "items[-1]", "1abc", ".a", "a b"]:
        with pytest.raises(proto.ProtocolError):
            proto.validate_truncation_meta(dict(meta, truncated_fields=[bad]))
    for good in ["blocks", "metadata.title", "items[0].title", "items.title",
                 "matrix[0][1].text", "my-field.sub_field"]:
        proto.validate_truncation_meta(dict(meta, truncated_fields=[good]))
    # Missing returned_size rejects; explicit 0 accepts.
    missing = dict(meta, truncated_fields=["blocks"])
    del missing["returned_size"]
    with pytest.raises(proto.ProtocolError):
        proto.validate_truncation_meta(missing)
    proto.validate_truncation_meta(dict(meta, truncated_fields=["blocks"], returned_size=0))


def test_truncate_utf8_invalid_r6() -> None:
    for s, max_cp, want in [
        ("\ud800abc", 10, "�abc"),
        ("\ud800\udfffabc", 2, "�…"),
        ("\ud800abc", 1, "…"),
        ("\ud800abc", 0, ""),
        ("�x", 10, "�x"),
    ]:
        got, _, _ = proto.truncate_utf8(s, max_cp)
        assert got == want, (s, max_cp, got)
        got.encode("utf-8")  # no lone surrogates survive
        assert len(got) <= max_cp
    _, _, total = proto.truncate_utf8("\ud800abc", 2)
    assert total == 4


def test_depth_error_wrap_r6() -> None:
    import base64 as b64mod

    deep_arr = "[" * 40 + "]" * 40
    raw = (
        '{"v":1,"kind":"job_list","offset":0,"params_hash":"' + "a" * 64
        + '","exp":9999999999,"x":' + deep_arr + "}"
    )
    tok = "v1:" + b64mod.urlsafe_b64encode(raw.encode()).decode().rstrip("=")
    with pytest.raises(proto.InvalidCursorError) as excinfo:
        proto.decode_cursor(tok, now=1700000000)
    assert isinstance(excinfo.value, proto.MaxDepthExceededError)
    env = (
        '{"schema_version":1,"record_type":"job","version":1,'
        '"crc32":"00000000","payload":' + deep_arr + "}"
    ).encode()
    with pytest.raises(proto.InvalidStateRecordError) as excinfo:
        proto.validate_state_record_envelope(env)
    assert isinstance(excinfo.value, proto.MaxDepthExceededError)


def test_typed_sources_scan_r6() -> None:
    src = "sha256:" + "1" * 64
    proto.validate_worker_args("document_transform", {"sources": (src,)}, None)
    with pytest.raises(proto.ProtocolError):
        proto.validate_worker_args("document_transform", {"sources": ("/etc/passwd",)}, None)
    with pytest.raises(proto.ProtocolError):
        proto.validate_worker_args(
            "document_inspect", {"source": src, "nested": ({"password": "x"},)}, None
        )
    with pytest.raises(proto.ProtocolError):
        proto.validate_worker_args(
            "document_inspect", {"source": src, "nested": ("/etc/passwd",)}, None
        )
    with pytest.raises(proto.ProtocolError):
        proto.validate_worker_args(
            "document_inspect", {"source": src, "nested": {"/etc/passwd"}}, None
        )
    # Canonical hash: tuple sources normalize identically to list form.
    upper = "SHA256:" + "A" * 64
    lower = "sha256:" + "a" * 64
    h_tuple = proto.compute_canonical_hash("", {"sources": (upper,)})
    h_list = proto.compute_canonical_hash("", {"sources": [lower]})
    assert h_tuple == h_list


def test_blank_eof_r6() -> None:
    for payload in [b"", b"  \t\r\n"]:
        with pytest.raises(proto.FrameEmptyError):
            proto.decode_frame(payload)
    assert proto.read_frame(io.BytesIO(b"")) is None
    with pytest.raises(EOFError):
        proto.read_frame(io.BytesIO(b"\x00\x00"))
    ws = b"  \n"
    with pytest.raises(proto.FrameEmptyError):
        proto.read_frame(io.BytesIO(struct.pack(">I", len(ws)) + ws))
    with pytest.raises(EOFError):
        proto.read_frame(io.BytesIO(struct.pack(">I", 10) + b"{}"))
    with pytest.raises(EOFError):
        proto.unpack_frame(b"")


# --- R7: form-field whitelist exact-case / shape-aware ----------------------


def test_form_field_whitelist_shape_case_r7() -> None:
    src = "sha256:" + "1" * 64
    valid = [
        ("form_fill", {"source": src, "values": {"password": "x", "session_id": "y", "csrf": "z"}}),
        ("form_fill", {"source": src, "values": {"password": None}}),
        ("form_fill", {"template_artifact_id": src, "records": [{"password": "x"}, {"name": None}]}),
        ("form_fill", {"template_artifact_id": src, "records": ({"password": "x"},)}),
        ("document_pipeline", {"recipe": "form_fill_batch", "inputs": [src], "params": {"template_artifact_id": src, "records": [{"password": "x"}]}}),
        ("document_pipeline", {"recipe": "receipt_archive", "inputs": [src], "overrides": {"field_overrides": {"password": "x"}}}),
    ]
    for tool, args in valid:
        proto.validate_worker_args(tool, args, None)
        proto.validate_tool_input_safety(tool, args)
        proto.normalize_tool_args(tool, args)
    invalid = [
        ("form_fill", {"source": src, "values": {"name": "x"}, "Values": {"password": "x"}}),
        ("form_fill", {"template_artifact_id": src, "records": [{"name": "x"}], "RECORDS": {"password": "x"}}),
        ("document_pipeline", {"recipe": "form_fill_batch", "inputs": [src], "params": {"template_artifact_id": src, "records": [{"name": "x"}]}, "Params": {"records": [{"password": "x"}]}}),
        ("document_pipeline", {"recipe": "receipt_archive", "inputs": [src], "overrides": {"field_overrides": {"name": "x"}}, "Overrides": {"field_overrides": {"password": "x"}}}),
        ("document_pipeline", {"recipe": "form_fill_batch", "inputs": [src], "params": {"template_artifact_id": src, "records": [{"name": "x"}], "Records": [{"password": "x"}]}}),
        ("form_fill", {"source": src, "values": [{"password": "x"}]}),
        ("form_fill", {"source": src, "values": [{"name": "x"}]}),
        ("form_fill", {"source": src, "values": "name"}),
        ("form_fill", {"source": src, "values": {}}),
        ("form_fill", {"template_artifact_id": src, "records": {"password": "x"}}),
        ("form_fill", {"template_artifact_id": src, "records": {"name": "x"}}),
        ("form_fill", {"template_artifact_id": src, "records": [[{"password": "x"}]]}),
        ("form_fill", {"template_artifact_id": src, "records": ["name"]}),
        ("form_fill", {"template_artifact_id": src, "records": []}),
        ("document_pipeline", {"recipe": "form_fill_batch", "inputs": [src], "params": [{"records": [{"password": "x"}]}]}),
        ("document_pipeline", {"recipe": "receipt_archive", "inputs": [src], "overrides": [{"field_overrides": {"password": "x"}}]}),
        ("document_pipeline", {"recipe": "receipt_archive", "inputs": [src], "overrides": {"field_overrides": [{"password": "x"}]}}),
        ("document_pipeline", {"recipe": "form_fill_batch", "inputs": [src], "params": {"template_artifact_id": src, "records": {"password": "x"}}}),
        ("document_pipeline", {"recipe": "form_fill_batch", "inputs": [src], "params": {"template_artifact_id": src, "records": [[{"password": "x"}]]}}),
        ("document_pipeline", {"recipe": "receipt_archive", "inputs": [src], "params": {"records": [{"password": "x"}]}}),
        ("form_fill", {"source": src, "values": {"name": "x"}, "evil": 1}),
        ("form_fill", {"source": src, "values": {"name": "x"}, "extra": {"values": {"password": "x"}}}),
        ("document_pipeline", {"recipe": "receipt_archive", "inputs": [src], "evil": 1}),
    ]
    for tool, args in invalid:
        with pytest.raises(proto.ProtocolError):
            proto.validate_worker_args(tool, args, None)
    # Nulls in wrong-shape/case-variant positions reject in normalize.
    for tool, args in [
        ("form_fill", {"source": src, "values": {"name": "x"}, "Values": {"name": None}}),
        ("form_fill", {"source": src, "values": [{"name": None}]}),
        ("form_fill", {"template_artifact_id": src, "records": {"name": None}}),
        ("form_fill", {"template_artifact_id": src, "records": [[{"name": None}]]}),
        ("document_pipeline", {"recipe": "receipt_archive", "inputs": [src], "overrides": {"field_overrides": [{"name": None}]}}),
    ]:
        with pytest.raises(proto.ProtocolError):
            proto.normalize_tool_args(tool, args)


def test_form_whitelist_frame_regressions_r7() -> None:
    src = "sha256:" + "1" * 64

    def frame(tool: str, args: dict) -> dict:
        return {
            "proto": 1, "type": "request", "request_id": "r1",
            "job_id": "job_20261225abcd1234", "tool": tool, "slot": "heavy",
            "args": args, "deadline_ms": 5000,
        }

    valid = [
        frame("form_fill", {"source": src, "values": {"password": "x", "session_id": "y"}}),
        frame("form_fill", {"template_artifact_id": src, "records": [{"password": "x"}]}),
        frame("document_pipeline", {"recipe": "form_fill_batch", "inputs": [src], "params": {"template_artifact_id": src, "records": [{"password": "x"}]}}),
    ]
    for fr in valid:
        proto.validate_frame(fr)
        decoded = proto.decode_frame(proto.encode_frame(fr))
        assert decoded["args"] == fr["args"]
    invalid = [
        frame("form_fill", {"source": src, "values": {"name": "x"}, "Values": {"password": "x"}}),
        frame("form_fill", {"source": src, "values": [{"password": "x"}]}),
        frame("form_fill", {"template_artifact_id": src, "records": {"password": "x"}}),
        frame("form_fill", {"template_artifact_id": src, "records": [[{"password": "x"}]]}),
        frame("form_fill", {"source": src, "values": {"name": "x"}, "evil": 1}),
        frame("document_pipeline", {"recipe": "form_fill_batch", "inputs": [src], "params": {"template_artifact_id": src, "records": [{"name": "x"}]}, "Params": {"records": [{"password": "x"}]}}),
        frame("document_pipeline", {"recipe": "form_fill_batch", "inputs": [src], "params": [{"records": [{"password": "x"}]}]}),
        frame("document_pipeline", {"recipe": "receipt_archive", "inputs": [src], "overrides": [{"field_overrides": {"password": "x"}}]}),
        frame("document_pipeline", {"recipe": "receipt_archive", "inputs": [src], "overrides": {"field_overrides": [{"password": "x"}]}}),
    ]
    for fr in invalid:
        with pytest.raises(proto.ProtocolError):
            proto.validate_frame(fr)
        with pytest.raises(proto.ProtocolError):
            proto.encode_frame(fr)
        with pytest.raises(proto.ProtocolError):
            proto.decode_frame(json.dumps(fr).encode("utf-8"))


def test_secret_families_r7() -> None:
    src = "sha256:" + "1" * 64
    bad = [
        "mnemonic", "mnemonic_phrase", "wallet_mnemonic", "mnemonicPhrase",
        "wallet_seed", "master_seed", "seed_words", "seed_word", "seed_key",
        "recovery_code", "recovery_codes", "backup_code", "auth_code",
        "authenticator_code", "verification_code", "verify_code",
        "recovery_key", "backup_key", "recoveryCode", "verificationCode",
        "pin", "pin_code", "pin_number", "user_pin", "pin2", "userpin",
        "otp", "otp_code", "user_otp", "userotp", "totp", "totp_code",
        "mfa", "mfa_code", "mfaCode",
        "key_file", "keyfile", "key_store", "keystore", "key_pair", "keypair",
        "key_ring", "keyring", "ssh_key_file",
        "aes_key", "hmac_key", "tls_key", "ssl_key", "dsa_key", "ecdsa_key",
        "ed25519_key", "cert_key", "certificate_key", "client_key",
        "db_key", "database_key", "root_key", "admin_key", "service_key",
        "aes_keys", "client_keys", "my_aes_key", "aesKey", "clientKey",
        "serviceKey", "myclientkey", "service_account_key",
        "jwt", "jwt_token", "user_jwt", "myjwt",
        "one_time_code", "sms_code", "passkey", "2fa_code", "wallet_key", "vault_key",
        "session_id", "session_ids", "sessionId", "sessionid",
        "csrf", "csrf_token", "xsrf", "xsrf_token", "mycsrf",
    ]
    for key in bad:
        with pytest.raises(proto.ProtocolError):
            proto.validate_worker_args(
                "document_inspect", {"source": src, "nested": {key: "x"}}, None
            )
    good = [
        "seed", "seedling", "backup_enabled", "recovery_mode", "auth_mode",
        "verification_report", "verification_passed", "error_code",
        "language_code", "max_codepoints", "pinned", "pinning", "spin",
        "hairpin", "certificate", "cert", "public_key", "sort_key",
        "idempotency_key", "key", "keys", "keyboard_layout",
        "client_keyboard", "service_keyboard", "client_name", "service_name",
        "session_name", "time_code", "auth", "session", "master", "pass", "tokenizer",
        "keywords", "monkey", "author",
    ]
    for key in good:
        proto.validate_worker_args(
            "document_inspect", {"source": src, "nested": {key: "x"}}, None
        )


def test_bounded_secret_closure_r8() -> None:
    src = "sha256:" + "1" * 64
    bad = [
        "foo_key", "foo_keys", "fooKey", "foo/key", "foo:key", "foo+key",
        "foo@keys", "foo#key", "nested_keys", "public_keys", "my_public_key",
        "api_key2", "login_key", "wifi_key",
        "foo_code", "foo_codes", "fooCode", "foo/code", "login_code",
        "error_codes", "my_error_code", "language_codes", "otp_code2",
        "user_pass", "admin_pass", "foo/pass", "basic_auth", "user_auth",
        "foo-auth", "proxyAuth",
        "psk", "wifi_psk", "psk2", "mypsk", "pem", "cert_pem", "pem_data",
        "keychain", "keychain_entry", "my_keychain", "dsn", "database_dsn",
        "dsn_value", "my_dsn",
        "connection_string", "connectionString", "connection/string",
        "my_connection_string", "database_url", "databaseUrl",
        "presigned_url", "presignedUrl", "signed_url", "signedUrl",
        "signedurl", "magic_link", "magicLink", "reset_link", "reset-link",
        "security_answer", "securityAnswer",
        "api/key", "api:key", "access+token", "client@secret", "pass/word",
        "private#key", "aws:secret:access:key", "session|cookie",
    ]
    for key in bad:
        with pytest.raises(proto.ProtocolError):
            proto.validate_worker_args(
                "document_inspect", {"source": src, "nested": {key: "x"}}, None
            )
    good = [
        "key", "keys", "code", "codes", "pass", "auth",
        "public_key", "publicKey", "public/key", "idempotency_key",
        "idempotency-key", "sort_key", "sort.key",
        "error_code", "error/code", "language_code", "languageCode",
        "time_code", "time-code",
        "monkey", "barcode", "decode", "compass", "bypass", "author",
        "keywords", "keyboard_layout", "client_keyboard", "unsigned_url",
        "connection", "database", "signed", "magic", "reset", "security",
        "answer", "url", "link", "string", "auth_mode", "backup_enabled",
        "verification_passed", "max_codepoints", "pinned",
    ]
    for key in good:
        proto.validate_worker_args(
            "document_inspect", {"source": src, "nested": {key: "x"}}, None
        )
    # Form field-name whitelist is unchanged by the bounded closure.
    proto.validate_worker_args(
        "form_fill",
        {"source": src, "values": {"connection_string": "x", "api/key": "y",
                                   "basic_auth": "z"}},
        None,
    )
    # Direct-API safety parity (Go ValidateWorkerArgs) and the
    # normalize-is-not-standalone contract.
    with pytest.raises(proto.ProtocolError):
        proto.validate_worker_args(
            "document_redact",
            {"source": src, "mode": "bogus", "targets": []}, None,
        )
    secret_args = {"source": src, "nested": {"api_key": "x"}}
    proto.normalize_tool_args("document_inspect", secret_args)
    with pytest.raises(proto.ProtocolError):
        proto.validate_worker_args("document_inspect", secret_args, None)

def test_schema_property_secret_audit_r7() -> None:
    # nestedKeys is error-schema truncation metadata, never a worker
    # arg; the R8 word-final keys rule flags it in args, and this audit
    # sanctions the schema property only. idempotency_key/error_code
    # are matcher exceptions and must NOT flag.
    sanctioned = {"password_ref", "owner_password_ref", "secrets", "nestedKeys"}
    flagged: set[str] = set()

    def walk(node: object) -> None:
        if isinstance(node, dict):
            props = node.get("properties")
            if isinstance(props, dict):
                for name in props:
                    if proto._is_forbidden_secret_key(name):
                        flagged.add(name)
            for v in node.values():
                walk(v)
        elif isinstance(node, list):
            for v in node:
                walk(v)

    files = sorted(SCHEMAS_V1.rglob("*.schema.json"))
    assert len(files) >= 70, f"property audit covered only {len(files)} schema files"
    for path in files:
        walk(json.loads(path.read_text(encoding="utf-8")))
    assert flagged <= sanctioned, f"unsanctioned flagged properties: {flagged - sanctioned}"
    assert sanctioned <= flagged, f"sanctioned properties missing: {sanctioned - flagged}"


def test_known_field_paths_branching_cycle_cap_r7() -> None:
    cyc: dict = {"name": "x"}
    cyc["a"] = cyc
    cyc["b"] = cyc
    assert proto.known_field_paths({"root": cyc}) == {
        "root", "root.name", "root.a", "root.b",
    }
    self_ref: dict = {"name": "x"}
    self_ref["self"] = self_ref
    paths = proto.known_field_paths(self_ref)
    assert "self" in paths and "self.self" not in paths
    shared = {"x": 1}
    assert proto.known_field_paths({"a": shared, "b": shared}) == {
        "a", "a.x", "b", "b.x",
    }
    node: dict = {"name": "x"}
    for _ in range(30):
        node = {"a": node, "b": node}
    paths = proto.known_field_paths({"root": node})
    assert len(paths) <= proto.MAX_KNOWN_FIELD_PATHS
    assert len(paths) >= proto.MAX_KNOWN_FIELD_PATHS // 2
    paths = proto.known_field_paths({"items": list(range(200000))})
    assert len(paths) <= proto.MAX_KNOWN_FIELD_PATHS


def test_depth_wrap_and_truncate_flag_r7() -> None:
    deep = "[" * 40 + "]" * 40
    frame = (
        '{"proto":1,"type":"response","request_id":"r1","ok":true,"data":'
        + deep + "}"
    ).encode("utf-8")
    # Python frame context is ProtocolError; MaxDepthExceededError is its
    # subclass, so both context and depth are carried (Go dual %w mirror).
    with pytest.raises(proto.MaxDepthExceededError):
        proto.decode_frame(frame)
    with pytest.raises(proto.ProtocolError):
        proto.decode_frame(frame)
    with pytest.raises(proto.MaxDepthExceededError):
        proto.canonical_json_of_raw(deep.encode("utf-8"))
    # Truncated flag: sanitization alone does not set it; budget drop does.
    assert proto.truncate_utf8("\ud800abc", 10) == ("�abc", False, 4)
    assert proto.truncate_utf8("\ud800abc", 2) == ("�…", True, 4)
    assert proto.truncate_utf8("abc", 10) == ("abc", False, 3)


def test_review_item_candidate_quads_proto() -> None:
    """candidate_quads validation in _validate_review_item."""
    quad = [[10.0, 10.0], [110.0, 10.0], [110.0, 210.0], [10.0, 210.0]]
    # TR-start rotation: shape-valid but non-canonical.
    rotated = quad[1:] + quad[:1]
    result = {
        "job_id": "job_20261225abcd1234", "state": "completed",
        "output_artifact_id": "sha256:" + "2" * 64,
        "pdfa_verdict": "pass",
        "confidence_summary": {
            "stage": "ocr", "calibration_status": "calibrated",
            "score": 0.95, "components": {},
        },
        "needs_review": True,
        "sidecar_artifact_ids": {"txt": "sha256:" + "3" * 64},
        "content_warning": "untrusted_document_text",
        "review_items": [],
    }

    def envelope(labeled: object) -> bytes:
        item = {
            "item_id": "scan-0-1", "stage": "corners",
            "reason": "corner_disagreement", "severity": "blocking",
            "candidate_quads": labeled,
        }
        result["review_items"] = [item]
        pl = {
            "job_id": "job_20261225abcd1234", "state": "completed",
            "version": 4, "tool": "document_ocr",
            "principal_hash": "0123456789abcdef0123456789abcdef",
            "created_at": "2026-12-25T05:00:00Z",
            "updated_at": "2026-12-25T05:00:12Z",
            "started_at": "2026-12-25T05:00:01Z",
            "completed_at": "2026-12-25T05:00:12Z",
            "done": 1, "total": 1, "stage": "done", "partial": False,
            "needs_review": True, "review_count": 1,
            "review_items": [item], "outputs": [], "result": result,
        }
        crc = proto.compute_state_record_crc32(1, "job", 4, pl)
        return proto.canonical_json({
            "schema_version": 1, "record_type": "job", "version": 4,
            "crc32": crc, "payload": pl,
        })

    for labeled in (
        {"classical": quad},
        {"docaligner": quad},
        {"classical": quad, "docaligner": quad},
    ):
        proto.validate_state_record_envelope(envelope(labeled))
    for labeled in (
        {},
        {"other": quad},
        {"classical": rotated},
        {"docaligner": quad[:3]},
        [quad],
    ):
        with pytest.raises(proto.InvalidStateRecordError):
            proto.validate_state_record_envelope(envelope(labeled))


def test_u_ds3_mask_card_digits_defaults_materialize() -> None:
    # document_ocr: omitted -> true, explicit false preserved.
    out = proto.normalize_tool_args(
        "document_ocr", {"source": "sha256:" + "a" * 64}
    )
    assert out["mask_card_digits"] is True
    out = proto.normalize_tool_args(
        "document_ocr",
        {"source": "sha256:" + "a" * 64, "mask_card_digits": False},
    )
    assert out["mask_card_digits"] is False
    # Pipeline recipes receipt_archive/searchable_pdf only.
    for recipe in ("receipt_archive", "searchable_pdf"):
        out = proto.normalize_tool_args(
            "document_pipeline",
            {"recipe": recipe, "inputs": ["sha256:" + "a" * 64]},
        )
        assert out["params"]["mask_card_digits"] is True, recipe
        out = proto.normalize_tool_args(
            "document_pipeline",
            {"recipe": recipe, "inputs": ["sha256:" + "a" * 64],
             "params": {"mask_card_digits": False}},
        )
        assert out["params"]["mask_card_digits"] is False, recipe
        # Allowed-param mirrors accept the key; other recipes do not
        # gain it by default.
        assert "mask_card_digits" in (
            proto._PIPELINE_RECIPE_ALLOWED_PARAMS[recipe]
        )
    assert "mask_card_digits" not in (
        proto._PIPELINE_RECIPE_ALLOWED_PARAMS["photo_scan"]
    )


def test_dewarp_engine_hashing_and_validation() -> None:
    src = "sha256:" + "1" * 64
    omitted = proto.compute_canonical_hash(
        "scan_process", {"sources": [src], "profile": "receipt"}
    )
    legacy = proto.compute_canonical_hash(
        "scan_process",
        {"sources": [src], "profile": "receipt",
         "dewarp_engine": "legacy"},
    )
    elastic = proto.compute_canonical_hash(
        "scan_process",
        {"sources": [src], "profile": "receipt",
         "dewarp_engine": "elastic"},
    )
    assert omitted == legacy
    assert omitted != elastic
    for recipe in ("receipt_archive", "photo_scan", "book_scan"):
        base = proto.compute_canonical_hash(
            "document_pipeline", {"recipe": recipe, "inputs": [src]}
        )
        empty = proto.compute_canonical_hash(
            "document_pipeline",
            {"recipe": recipe, "inputs": [src], "params": {}},
        )
        explicit = proto.compute_canonical_hash(
            "document_pipeline",
            {"recipe": recipe, "inputs": [src],
             "params": {"dewarp_engine": "legacy"}},
        )
        other = proto.compute_canonical_hash(
            "document_pipeline",
            {"recipe": recipe, "inputs": [src],
             "params": {"dewarp_engine": "elastic"}},
        )
        assert base == empty == explicit, recipe
        assert base != other, recipe
        proto.validate_pipeline_args({
            "recipe": recipe, "inputs": [src],
            "params": {"dewarp_engine": "fragment"},
        })
        with pytest.raises(Exception):
            proto.validate_pipeline_args({
                "recipe": recipe, "inputs": [src],
                "params": {"dewarp_engine": "neural"},
            })
    with pytest.raises(Exception):
        proto.validate_pipeline_args({
            "recipe": "tax_evidence_pack", "inputs": [src],
            "params": {"dewarp_engine": "elastic"},
        })
