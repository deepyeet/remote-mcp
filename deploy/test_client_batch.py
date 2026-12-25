#!/usr/bin/env python3
"""Offline tests for client.py (U1.4). No external network:
the transfer tests run a loopback /docstore/v1 contract server
implementing the U1.3 wire shapes on 127.0.0.1."""

import importlib.util
import json
import pathlib
import sys
import tempfile

spec = importlib.util.spec_from_file_location(
    "client", pathlib.Path(__file__).with_name("client.py"))
client = importlib.util.module_from_spec(spec)
# Register so install_client's `import client` shares this exact
# module (and its McpError class) instead of loading a second copy.
sys.modules["client"] = client
spec.loader.exec_module(client)


def write_calls(payload):
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(payload, f)
    f.close()
    return f.name


def expect_value_error(payload, label):
    try:
        client.load_calls(write_calls(payload))
    except ValueError:
        return
    raise AssertionError(f"{label}: expected ValueError")


def expect_error(fn, exc, label):
    try:
        fn()
    except exc as error:
        return error
    raise AssertionError(f"{label}: expected {exc.__name__}")


def test_u14_compat():
    """63-tool allowlist, old 36/42-tool configs, stdin, ack/error,
    multi-image/resource_link, M5 no-replay (U1.4, M-17/M-19)."""
    import base64 as b64
    import io
    import os
    import sys

    here = pathlib.Path(__file__).parent
    example = json.loads((here / "connector.example.json").read_text())
    assert example["tools"] == sorted(client.ALL_TOOLS), \
        "connector.example.json drifted from ALL_TOOLS"

    def write_config(tools):
        f = tempfile.NamedTemporaryFile("w", suffix=".json",
                                        delete=False)
        json.dump({"provider": "custom.vm_muse",
                   "endpoint":
                       "https://vm-muse.tail1d4696.ts.net/mcp",
                   "tools": tools}, f)
        f.close()
        return f.name

    # Old-client compatibility: pre-document 42-tool (tooling
    # wave) and pre-tooling 36-tool connector.json files load
    # untouched; a document subset does too.
    old = client.load_connector_config(
        write_config(sorted(client.HOST_TOOLS)))
    assert old["tools"] == client.HOST_TOOLS
    legacy36 = client.HOST_TOOLS - {
        "atomic_edit", "code_search", "lsp_status",
        "lsp_diagnostics", "lsp_navigate", "lsp_rename"}
    assert len(legacy36) == 36
    assert client.load_connector_config(
        write_config(sorted(legacy36)))["tools"] == legacy36
    doc = client.load_connector_config(write_config(
        ["document_capabilities", "job_status", "device_info"]))
    assert "document_capabilities" in doc["tools"]

    # install_client: a fresh install defaults to all 63; an
    # explicit old list is preserved exactly, and a reinstall
    # without --tools preserves the existing list instead of
    # silently widening a host-only instance (M3).
    spec = importlib.util.spec_from_file_location(
        "install_client", here / "install_client.py")
    installer = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(installer)
    with tempfile.TemporaryDirectory() as tmp:
        dest = pathlib.Path(tmp) / "conn"
        installer.install(dest, "custom.vm_muse",
                          "https://vm-muse.tail1d4696.ts.net/mcp",
                          out=io.StringIO())
        cfg = json.loads((dest / "connector.json").read_text())
        assert cfg["tools"] == sorted(client.ALL_TOOLS)
        assert oct(os.stat(dest / "bin" / "client.py").st_mode
                   & 0o777) == "0o755"
        dest2 = pathlib.Path(tmp) / "conn2"
        installer.install(dest2, "custom.pi_muse",
                          "https://pi-muse.tail1d4696.ts.net/mcp",
                          tools=sorted(client.HOST_TOOLS),
                          out=io.StringIO())
        cfg2 = json.loads((dest2 / "connector.json").read_text())
        assert cfg2["tools"] == sorted(client.HOST_TOOLS)
        # Reinstall with no --tools: allowlist preserved.
        installer.install(dest2, "custom.pi_muse",
                          "https://pi-muse.tail1d4696.ts.net/mcp",
                          out=io.StringIO())
        cfg2 = json.loads((dest2 / "connector.json").read_text())
        assert cfg2["tools"] == sorted(client.HOST_TOOLS), cfg2
        installer.install(dest, "custom.vm_muse",
                          "https://vm-muse.tail1d4696.ts.net/mcp",
                          out=io.StringIO())
        cfg = json.loads((dest / "connector.json").read_text())
        assert cfg["tools"] == sorted(client.ALL_TOOLS)
        # Explicit --tools still overrides, then is preserved.
        installer.install(dest2, "custom.pi_muse",
                          "https://pi-muse.tail1d4696.ts.net/mcp",
                          tools=["device_info", "document_inspect"],
                          out=io.StringIO())
        installer.install(dest2, "custom.pi_muse",
                          "https://pi-muse.tail1d4696.ts.net/mcp",
                          out=io.StringIO())
        cfg2 = json.loads((dest2 / "connector.json").read_text())
        assert cfg2["tools"] == ["device_info",
                                 "document_inspect"], cfg2
        # Invalid existing config: error, never a silent widen.
        dest3 = pathlib.Path(tmp) / "conn3"
        dest3.mkdir()
        (dest3 / "connector.json").write_text("{not json")
        expect_error(
            lambda: installer.install(
                dest3, "custom.pi_muse",
                "https://pi-muse.tail1d4696.ts.net/mcp",
                out=io.StringIO()),
            client.McpError, "invalid existing config")
        assert (dest3 / "connector.json").read_text() == "{not json"
        # Explicit empty tools is an error, never a silent
        # preserve/widen (round-2 minor): install(tools=[]) and
        # --tools "" / ", ," alike, existing config untouched.
        expect_error(
            lambda: installer.install(
                dest2, "custom.pi_muse",
                "https://pi-muse.tail1d4696.ts.net/mcp",
                tools=[], out=io.StringIO()),
            client.McpError, "explicit empty tools")
        for empty in ("", ", ,"):
            assert installer.main([
                "--dest", str(dest2),
                "--provider", "custom.pi_muse",
                "--endpoint",
                "https://pi-muse.tail1d4696.ts.net/mcp",
                "--tools", empty]) == 1, empty
        cfg2 = json.loads((dest2 / "connector.json").read_text())
        assert cfg2["tools"] == ["device_info",
                                 "document_inspect"], cfg2

    # stdin JSON for call-tool and batch (never argv/history).
    parser = client.build_parser()
    args = parser.parse_args(
        ["call-tool", "--name", "form_fill", "--ack",
         "--arguments-stdin"])
    real_stdin = sys.stdin
    try:
        sys.stdin = type("S", (), {"buffer": io.BytesIO(
            b'{"values": {"password": "sentinel"}}')})()
        assert client.load_tool_arguments(args) == {
            "values": {"password": "sentinel"}}
        sys.stdin = type("S", (), {"buffer": io.BytesIO(
            b'[{"name": "document_capabilities"}]')})()
        assert client.load_calls("-") == [
            {"name": "document_capabilities", "arguments": {}}]
    finally:
        sys.stdin = real_stdin
    up = parser.parse_args(["upload", "/tmp/x.pdf", "--label", "x"])
    assert up.command == "upload" and up.label == "x"
    down = parser.parse_args(
        ["download", "sha256:" + "a" * 64, "/tmp/x.pdf",
         "--overwrite"])
    assert down.command == "download" and down.overwrite

    # --ack success (server ConvertAck shape) and StructuredError:
    # ok:false with error_code preserved top-level, never ok:true.
    ack = client.slim_ack({
        "isError": False,
        "structuredContent": {"ok": True, "bytes": 42,
                              "fields": {"job_id": "job_1"},
                              "nestedKeys": [],
                              "image_count": 2,
                              "resource_link_count": 1},
        "content": []})
    assert ack["ok"] is True and ack["fields"]["job_id"] == "job_1"
    assert ack["image_count"] == 2
    assert ack["resource_link_count"] == 1
    err_ack = client.slim_ack({
        "isError": True,
        "structuredContent": {"ok": True, "bytes": 9, "fields": {},
                              "nestedKeys": [],
                              "error_code": "password_required",
                              "error": "encrypted",
                              "next_action": "provide_password"},
        "content": []})
    assert err_ack["ok"] is False, err_ack
    assert err_ack["error_code"] == "password_required"
    # StructuredError without server ack projection.
    raw_err = client.slim_ack({
        "isError": True,
        "structuredContent": {"ok": False,
                              "error_code": "queue_full",
                              "error": "full", "retry_after_ms": 500},
        "content": [{"type": "text", "text": "{}"}]})
    assert raw_err == {"ok": False, "error_code": "queue_full",
                       "error": "full", "retry_after_ms": 500}
    # Legacy ack marker cannot spoof ok on an error either.
    legacy = client.slim_ack({
        "isError": True,
        "structuredContent": {"ack": True, "ok": True},
        "content": []})
    assert legacy["ok"] is False

    # M1: ack passthrough is shape-validated. A valid error ack
    # keeps prompt/bytes/truncation and stays ok:false even
    # without isError; an ok:false payload never slims to true.
    truncation = {"truncated": True, "reason": "item_limit",
                  "unit": "items", "original_size": 90,
                  "returned_size": 64}
    needs_ack = client.slim_ack({
        "isError": False,
        "structuredContent": {
            "ok": False, "bytes": 1234,
            "error_code": "needs_input", "error": "pick one",
            "prompt": "Which page?", "needs_input": ["page"],
            "fields": {"job_id": "job_1"}, "nestedKeys": ["a.b"],
            "truncation": truncation},
        "content": []})
    assert needs_ack["ok"] is False, needs_ack
    assert needs_ack["prompt"] == "Which page?"
    assert needs_ack["bytes"] == 1234
    assert needs_ack["truncation"] == truncation
    assert needs_ack["needs_input"] == ["page"]
    bare_false = client.slim_ack({
        "structuredContent": {"ok": False, "bytes": 1,
                              "fields": {}, "nestedKeys": []},
        "content": []})
    assert bare_false["ok"] is False, bare_false
    # StructuredError fallback also preserves prompt/truncation.
    fallback = client.slim_ack({
        "structuredContent": {
            "ok": False, "error_code": "needs_input",
            "error": "pick", "prompt": "Which?",
            "needs_input": ["page"], "truncation": truncation},
        "content": []})
    assert fallback["ok"] is False
    assert fallback["prompt"] == "Which?"
    assert fallback["truncation"] == truncation
    # Invalid ack shapes must not pass through unbounded: too
    # many fields, over-long scalar, too many/bad nestedKeys,
    # bool bytes, unknown keys, non-enum error_code.
    big_fields = {f"f{i}": i for i in range(65)}
    for label, payload in [
            ("65 fields", {"ok": True, "bytes": 1,
                           "fields": big_fields,
                           "nestedKeys": []}),
            ("long scalar", {"ok": True, "bytes": 1,
                             "fields": {"x": "y" * 202},
                             "nestedKeys": []}),
            ("65 nested", {"ok": True, "bytes": 1, "fields": {},
                           "nestedKeys": [f"k{i}"
                                          for i in range(65)]}),
            ("bad nested path", {"ok": True, "bytes": 1,
                                 "fields": {},
                                 "nestedKeys": ["a b\nc"]}),
            ("bool bytes", {"ok": True, "bytes": True,
                            "fields": {}, "nestedKeys": []}),
            ("unknown key", {"ok": True, "bytes": 1, "fields": {},
                             "nestedKeys": [],
                             "dump": {"x": "z" * 5000}}),
            ("bad error_code", {"ok": False, "bytes": 1,
                                "error": "nope",
                                "error_code": "not_a_code",
                                "fields": {}, "nestedKeys": []}),
            ("needs_input no prompt",
             {"ok": False, "bytes": 1, "error": "pick",
              "error_code": "needs_input",
              "needs_input": ["page"]}),
            ("prompt without code",
             {"ok": False, "bytes": 1, "error": "nope",
              "error_code": "queue_full", "prompt": "hi"}),
            ("nested list in nestedKeys",
             {"ok": True, "bytes": 1, "fields": {},
              "nestedKeys": [["x"]]}),
            ("nested list in needs_input",
             {"ok": False, "bytes": 1, "error": "pick",
              "error_code": "needs_input",
              "needs_input": [["page"]], "prompt": "Which?"}),
            ("bad truncation",
             {"ok": True, "bytes": 1, "fields": {},
              "nestedKeys": [],
              "truncation": {"truncated": True,
                             "reason": "item_limit",
                             "unit": "items",
                             "original_size": True,
                             "returned_size": 1}})]:
        out = client.slim_ack({"structuredContent": payload,
                               "content": []})
        assert "dump" not in out, (label, out)
        assert len(out.get("fields", {})) <= 64, (label, out)
        assert all(not isinstance(v, str) or len(v) <= 201
                   for v in out.get("fields", {}).values()), label
        assert len(out.get("nestedKeys", [])) <= 64, (label, out)
        assert len(json.dumps(out)) < 4000, (label, out)
        if payload.get("ok") is False:
            assert out["ok"] is False, (label, out)
    # Server prose is sanitized: no ANSI, no newlines, capped.
    dirty = client.slim_ack({
        "isError": True,
        "structuredContent": {
            "ok": False, "bytes": 3, "error_code": "queue_full",
            "error": "\x1b[31mfull\x1b[0m\ntry later " + "x" * 2000},
        "content": []})
    assert dirty["ok"] is False
    assert "\x1b" not in dirty["error"]
    assert "\n" not in dirty["error"]
    assert len(dirty["error"]) <= 1024
    assert client._sanitize_error_code("resource_limit") == \
        "resource_limit"
    assert client._sanitize_error_code("bad\ncode") is None
    assert client._sanitize_error_code("\x1b[31mx") is None

    # M1 round 2: ok:true plus error prose (no error_code, no
    # isError) is still an error ack, never ok:true -- in the
    # validated passthrough and in the generic slim alike.
    ok_error = client.slim_ack({
        "isError": False,
        "structuredContent": {
            "ok": True, "bytes": 3, "error": "boom",
            "fields": {"job_id": "job_1"}, "nestedKeys": []},
        "content": []})
    assert ok_error["ok"] is False, ok_error
    assert ok_error["error"] == "boom"
    ok_error_generic = client.slim_ack({
        "structuredContent": {"ok": True, "error": "boom"},
        "content": []})
    assert ok_error_generic["ok"] is False, ok_error_generic
    assert ok_error_generic["error"] == "boom"
    # ok that is not exactly True (0, "false", 1) is not ok.
    for bad_ok in (0, "false", 1, "true", None):
        out = client.slim_ack({
            "structuredContent": {"ok": bad_ok}, "content": []})
        assert out["ok"] is False, (bad_ok, out)
    # fields/needs_input prose is sanitized, bidi and
    # zero-width included, in passthrough and fallback alike.
    bidi = client.slim_ack({
        "structuredContent": {
            "ok": False, "bytes": 10,
            "error_code": "needs_input",
            "error": "pick\u202e one\u200b",
            "prompt": "Which\u2066 page\u2069?",
            "needs_input": ["pa\u202ege\u200b", "page",
                            "\u200b\ufeff"],
            "fields": {"note": "a\u202eb\u200bc\u061cd",
                       "count": 7},
            "nestedKeys": []},
        "content": []})
    assert bidi["ok"] is False
    assert bidi["needs_input"] == ["page"], bidi
    assert bidi["fields"] == {"note": "abcd", "count": 7}, bidi
    dumped = json.dumps(bidi)
    for ch in ("\u202e", "\u200b", "\u2066", "\u2069",
               "\u061c", "\ufeff"):
        assert ch not in dumped, (repr(ch), bidi)
    bidi_fallback = client.slim_ack({
        "structuredContent": {
            "ok": False, "error_code": "needs_input",
            "error": "pick", "prompt": "Which?",
            "needs_input": ["\u2066page\u2069", "\u200b"]},
        "content": []})
    assert bidi_fallback["needs_input"] == ["page"], bidi_fallback
    # Ack int bounds: oversized bytes/fields/truncation ints
    # never pass through (int64 cap).
    huge = 2 ** 70
    out = client.slim_ack({
        "structuredContent": {
            "ok": True, "bytes": huge,
            "fields": {"n": huge, "m": 5}, "nestedKeys": []},
        "content": []})
    assert out["bytes"] != huge and out["bytes"] < 10000, out
    assert "n" not in out.get("fields", {}), out
    out = client.slim_ack({
        "structuredContent": {
            "ok": False, "error_code": "queue_full",
            "error": "full", "bytes": huge},
        "content": []})
    assert out.get("bytes") != huge, out
    out = client.slim_ack({
        "structuredContent": {
            "ok": True, "bytes": 1, "fields": {},
            "nestedKeys": [],
            "truncation": {"truncated": True,
                           "reason": "item_limit",
                           "unit": "items",
                           "original_size": huge,
                           "returned_size": 1}},
        "content": []})
    assert "truncation" not in out, out
    assert str(huge) not in json.dumps(out), out

    # Multi-image /tmp 0600 saving + resource_link passthrough +
    # structured-error duplicate text stripped.
    images = [b"\x89PNG-one", b"\xff\xd8\xfftwo", b"GIF89a-three"]
    link = {"type": "resource_link",
            "uri": "artifact://sha256/" + "b" * 64,
            "name": "out.pdf", "mimeType": "application/pdf",
            "size": 123}
    structured = {"ok": False, "error_code": "needs_input",
                  "error": "pick one"}
    result = {"isError": True, "structuredContent": structured,
              "content": [
                  *[{"type": "image",
                     "data": b64.b64encode(data).decode(),
                     "mimeType": mime}
                    for data, mime in zip(
                        images, ["image/png", "image/jpeg",
                                 "image/gif"])],
                  link,
                  {"type": "text", "text": json.dumps(structured)},
              ]}
    shown = client.present_result(result)
    assert shown["isError"] is True
    assert shown["structuredContent"] == structured
    saved = shown["content"][:3]
    assert len({item["path"] for item in saved}) == 3
    for item, data in zip(saved, images):
        assert open(item["path"], "rb").read() == data
        assert oct(os.stat(item["path"]).st_mode & 0o777) == "0o600"
        os.unlink(item["path"])
    assert shown["content"][3] == link
    assert len(shown["content"]) == 4  # duplicate text dropped
    expect_error(lambda: client.present_result({"content": [
        {"type": "image",
         "data": b64.b64encode(b"x").decode(),
         "mimeType": "image/png"},
        {"type": "image", "data": "!!!not-base64!!!",
         "mimeType": "image/png"}]}), ValueError, "bad image")

    # M5 no-replay: daemon reply lost after send raises instead of
    # falling back to a direct (double-executing) call.
    import socket
    import threading
    with tempfile.TemporaryDirectory() as tmp:
        sock_path = pathlib.Path(tmp) / "daemon.sock"
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        server.bind(str(sock_path))
        server.listen(1)

        def drop_reply():
            conn, _ = server.accept()
            conn.recv(65536)
            conn.close()
            server.close()

        thread = threading.Thread(target=drop_reply, daemon=True)
        thread.start()
        saved_sock = client.DAEMON_SOCK
        client.DAEMON_SOCK = sock_path
        try:
            error = expect_error(
                lambda: client.daemon_request(
                    {"name": "exec_command", "arguments": {}},
                    timeout=5),
                client.McpError, "daemon no-replay")
            assert "not replayed" in str(error)
            client.DAEMON_SOCK = pathlib.Path(tmp) / "absent.sock"
            assert client.daemon_request(
                {"command": "status"}, timeout=1) is None
        finally:
            client.DAEMON_SOCK = saved_sock
        thread.join(timeout=5)

    # M2: stale daemon handshake/tools mismatch restarts once
    # before any tool call is sent; a not-executed rejection
    # restarts and retries once; anything else never replays.
    tools = {"device_info", "document_ocr"}
    fresh = {"ok": True, "pid": 2, "session": True,
             "version": client.DAEMON_PROTOCOL_VERSION,
             "daemon_protocol": client.DAEMON_PROTOCOL,
             "tools": sorted(tools)}

    class FakeDaemon:
        def __init__(self, status, call_replies):
            self.status = status
            self.call_replies = list(call_replies)
            self.sends = 0
            self.executed = 0
            self.stops = 0
            self.starts = 0

        def request(self, payload, timeout=120):
            if payload.get("command") == "status":
                return self.status
            if payload.get("command") == "stop":
                self.stops += 1
                self.status = None
                return {"ok": True, "stopping": True}
            self.sends += 1
            reply = self.call_replies.pop(0)
            if isinstance(reply, Exception):
                raise reply
            if reply.get("executed") is not False and not (
                    isinstance(reply.get("error"), str)
                    and reply["error"].endswith(
                        "is not in ALLOWED_TOOLS")):
                self.executed += 1
            return reply

        def ensure(self):
            self.starts += 1
            self.status = dict(fresh)
            return True

    def call(fake):
        return client.daemon_call(
            "document_ocr", {}, tools, request=fake.request,
            ensure=fake.ensure, sleep=lambda _: None)

    # Stale handshake (old daemon, no protocol/tools): restart
    # first, exactly one send, executed once.
    fake = FakeDaemon({"ok": True, "pid": 1, "session": True},
                      [{"result": {"content": []}}])
    assert call(fake) == {"result": {"content": []}}
    assert (fake.stops, fake.starts, fake.sends,
            fake.executed) == (1, 1, 1, 1), vars(fake)
    # Tools mismatch in the handshake is stale too.
    fake = FakeDaemon({**fresh, "tools": ["device_info"]},
                      [{"result": {"content": []}}])
    assert "result" in call(fake)
    assert (fake.stops, fake.sends, fake.executed) == (1, 1, 1)
    # Fresh daemon: no restart.
    fake = FakeDaemon(dict(fresh), [{"result": {"content": []}}])
    assert "result" in call(fake)
    assert (fake.stops, fake.starts, fake.sends) == (0, 0, 1)
    # Not-executed rejection (structured and legacy string):
    # restart + one retry, tool executes exactly once.
    for rejection in (
            {"error": "stale daemon", "executed": False},
            {"error": "'document_ocr' is not in ALLOWED_TOOLS"}):
        fake = FakeDaemon(dict(fresh),
                          [rejection,
                           {"result": {"content": []}}])
        assert "result" in call(fake)
        assert (fake.stops, fake.sends, fake.executed) == \
            (1, 2, 1), vars(fake)
    # A second rejection is returned, not retried again.
    fake = FakeDaemon(dict(fresh),
                      [{"error": "stale", "executed": False}] * 3)
    assert call(fake)["executed"] is False
    assert fake.sends == 2
    # Generic error and lost reply: no restart, no replay.
    fake = FakeDaemon(dict(fresh), [{"error": "boom"}])
    assert call(fake) == {"error": "boom"}
    assert (fake.stops, fake.sends) == (0, 1)
    fake = FakeDaemon(dict(fresh),
                      [client.McpError("reply lost")])
    expect_error(lambda: call(fake), client.McpError,
                 "daemon lost reply no replay")
    assert (fake.stops, fake.sends) == (0, 1)

    # M2 round 2a: sent is marked before sendall, so a sendall
    # that fails part-way (peer closes mid-write of a payload
    # far larger than the socket buffer) is outcome-unknown and
    # raises instead of falling back to a direct replay.
    with tempfile.TemporaryDirectory() as tmp:
        sock_path = pathlib.Path(tmp) / "daemon.sock"
        server = socket.socket(socket.AF_UNIX,
                               socket.SOCK_STREAM)
        server.bind(str(sock_path))
        server.listen(1)

        def accept_close():
            conn, _ = server.accept()
            conn.close()
            server.close()

        thread = threading.Thread(target=accept_close,
                                  daemon=True)
        thread.start()
        saved_sock = client.DAEMON_SOCK
        client.DAEMON_SOCK = sock_path
        try:
            error = expect_error(
                lambda: client.daemon_request(
                    {"name": "exec_command",
                     "arguments": {"blob": "x" * (32 * 1024 * 1024)}},
                    timeout=10),
                client.McpError, "partial send no-replay")
            assert "not replayed" in str(error)
        finally:
            client.DAEMON_SOCK = saved_sock
        thread.join(timeout=5)

    # M2 round 2b: restart routes through ensure() even when a
    # stale socket file remains after stop (status None). The
    # lane daemon's serve_daemon unlinks the stale socket under
    # the flock (inode-verified); ensure_daemon only spawns it,
    # never unlinks a socket another daemon may own.
    with tempfile.TemporaryDirectory() as tmp:
        stale = pathlib.Path(tmp) / "daemon.sock"
        stale.write_text("stale")
        saved_sock = client.DAEMON_SOCK
        client.DAEMON_SOCK = stale
        holder = {"status": {"ok": True, "pid": 1}}
        ensure_calls = []

        def restart_request(payload, timeout=120):
            if payload.get("command") == "status":
                return holder["status"]
            if payload.get("command") == "stop":
                holder["status"] = None
                return {"ok": True, "stopping": True}
            raise AssertionError(payload)

        def restart_ensure():
            ensure_calls.append(stale.exists())
            stale.unlink()  # serve_daemon's stale unlink
            holder["status"] = dict(fresh)
            return True

        try:
            assert client._restart_daemon(
                tools, restart_request, restart_ensure,
                lambda _: None) is True
        finally:
            client.DAEMON_SOCK = saved_sock
        assert ensure_calls == [True], ensure_calls
        assert not stale.exists()
    with tempfile.TemporaryDirectory() as tmp:
        import subprocess
        import unittest.mock

        tmp = pathlib.Path(tmp)
        (tmp / "workspace").mkdir()
        stale = tmp / "daemon.sock"
        stale.write_text("stale")
        saved_sock = client.DAEMON_SOCK
        saved_request = client.daemon_request
        saved_popen = subprocess.Popen
        statuses = [None, dict(fresh)]
        popen_calls = []
        client.DAEMON_SOCK = stale
        client.daemon_request = \
            lambda payload, timeout=120: statuses.pop(0)
        subprocess.Popen = \
            lambda *a, **k: popen_calls.append((a, k))
        try:
            with unittest.mock.patch.object(
                    client.Path, "home",
                    classmethod(lambda cls: tmp)):
                assert client.ensure_daemon(
                    wait_seconds=5) is True
        finally:
            client.DAEMON_SOCK = saved_sock
            client.daemon_request = saved_request
            subprocess.Popen = saved_popen
        assert stale.exists(), "ensure_daemon must not unlink"
        assert len(popen_calls) == 1, popen_calls

    # B2 mechanism units (socketpair): final-before-body
    # suppresses the body and is returned by getresponse; 100
    # releases the body; no answer within the wait sends the
    # body anyway and marks the peer as not honoring Expect.
    def run_expect(peer_reply):
        left, right = socket.socketpair()
        conn = client._ExpectHTTPConnection("127.0.0.1",
                                            timeout=5)
        conn.sock = left
        conn._method = "PATCH"
        body = b"x" * 100
        errors = []

        def client_side():
            try:
                conn.request(
                    "PATCH", "/x", body=body,
                    headers={"Expect": "100-continue"})
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)

        thread = threading.Thread(target=client_side,
                                  daemon=True)
        thread.start()
        headers = b""
        while b"\r\n\r\n" not in headers:
            headers += right.recv(4096)
        assert b"Expect: 100-continue" in headers, headers
        if peer_reply:
            right.sendall(peer_reply)
        right.settimeout(0.5)
        received = b""
        try:
            while len(received) < len(body):
                chunk = right.recv(4096)
                if not chunk:
                    break
                received += chunk
        except socket.timeout:
            pass
        thread.join(timeout=5)
        assert not thread.is_alive()
        assert not errors, errors
        return conn, right, received

    conn, right, received = run_expect(
        b"HTTP/1.1 507 Insufficient Storage\r\n"
        b"Content-Type: application/json\r\n"
        b"Content-Length: 2\r\nConnection: close\r\n\r\n{}")
    assert received == b"", received  # body never sent
    resp = conn.getresponse()
    assert resp.status == 507 and resp.read() == b"{}"
    right.close()
    conn.close()
    conn, right, received = run_expect(
        b"HTTP/1.1 100 Continue\r\n\r\n")
    assert received == b"x" * 100, received
    assert conn._expect_state["honored"] is True
    right.sendall(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n"
        b"Connection: close\r\n\r\n{}")
    resp = conn.getresponse()
    assert resp.status == 200 and resp.read() == b"{}"
    right.close()
    conn.close()
    saved_wait = client._EXPECT_CONTINUE_WAIT
    client._EXPECT_CONTINUE_WAIT = 0.2
    try:
        conn, right, received = run_expect(None)
    finally:
        client._EXPECT_CONTINUE_WAIT = saved_wait
    assert received == b"x" * 100, received
    assert conn._expect_state["honored"] is False
    right.close()
    conn.close()

    # Production opener keeps the proxy + Expect HTTPS handler
    # (surrogate header itself rides the request, proven in the
    # loopback transfer test): HTTPS_PROXY host, port rewritten
    # to the surrogate/tsnet proxy port 3130.
    import urllib.request
    saved_proxy = os.environ.get("HTTPS_PROXY")
    os.environ["HTTPS_PROXY"] = "http://127.0.0.1:3128"
    try:
        prod = client.Client(
            {"provider": "custom.vm_muse",
             "endpoint": "https://vm-muse.tail1d4696.ts.net/mcp",
             "tools": {"device_info"},
             "host": "vm-muse.tail1d4696.ts.net"},
            add_surrogate=lambda *a: None)
    finally:
        if saved_proxy is None:
            del os.environ["HTTPS_PROXY"]
        else:
            os.environ["HTTPS_PROXY"] = saved_proxy
    proxy_handlers = [
        h for h in prod.opener.handlers
        if isinstance(h, urllib.request.ProxyHandler)]
    assert len(proxy_handlers) == 1
    assert proxy_handlers[0].proxies == {
        "https": "http://127.0.0.1:3130"}, \
        proxy_handlers[0].proxies
    assert any(isinstance(h, client._ExpectHTTPSHandler)
               for h in prod.opener.handlers)
    assert any(isinstance(h, client.NoRedirect)
               for h in prod.opener.handlers)

    # M5 at the HTTP layer: one send, one attempt, no retry.
    import urllib.error
    attempts = []

    class FailingOpener:
        def open(self, request, timeout=None):
            attempts.append(request.full_url)
            raise urllib.error.URLError("down")

    direct = client.Client(
        {"provider": "custom.vm_muse",
         "endpoint": "https://vm-muse.tail1d4696.ts.net/mcp",
         "tools": {"device_info"},
         "host": "vm-muse.tail1d4696.ts.net"},
        opener=FailingOpener(),
        add_surrogate=lambda *a: None)
    assert direct.base_url == "https://vm-muse.tail1d4696.ts.net"
    expect_error(lambda: direct.send("tools/call", {}),
                 client.McpError, "send no-replay")
    assert len(attempts) == 1


def test_u14_transfer_loopback():
    """Upload/download against a loopback server implementing the
    U1.3 /docstore/v1 wire contract (always-resumable upload,
    structured errors, ETag/X-Content-SHA256). B1: the
    compiled-server E2E is deferred to the integration merge
    with U1.3; this pins the client to the frozen shapes."""
    import hashlib
    import http.server
    import os
    import threading
    import urllib.request

    state = {"artifacts": {}, "uploads": {}, "requests": [],
             "fail_upload": False, "fail_patch": False,
             "corrupt": False, "counter": 0,
             "fail_code": "resource_limit",
             "fail_message": "docstore or principal quota exceeded",
             "commit_mode": None, "bool_offset": False,
             "bool_create_offset": False,
             "patch_expect": None, "patch_surrogate": None}

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def handle_expect_100(self):
            # Defer the 100 decision to the handler, as Go's
            # net/http does (100 only when the handler first
            # reads the body; a handler that rejects first sends
            # the final response instead). BaseHTTPRequestHandler
            # would otherwise auto-send 100 before do_PATCH could
            # early-reject, hiding the B2 failure mode.
            return True

        def _continue(self):
            if self.headers.get("Expect", "").lower() == \
                    "100-continue":
                self.send_response_only(100)
                self.end_headers()
                self.wfile.flush()

        def _body(self):
            length = int(self.headers.get("Content-Length") or 0)
            return self.rfile.read(length) if length else b""

        def _json(self, status, payload, headers=None):
            raw = json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            for key, value in (headers or {}).items():
                self.send_header(key, value)
            self.end_headers()
            self.wfile.write(raw)

        def _error(self, status, code, message, headers=None):
            self._json(status, {"ok": False, "error_code": code,
                                "error": message}, headers)

        def _store(self, data, expected):
            digest = hashlib.sha256(data).hexdigest()
            if expected and expected != digest:
                self._error(400, "validation_failed",
                            "uploaded bytes failed sha256 "
                            "verification")
                return
            deduped = digest in state["artifacts"]
            state["artifacts"][digest] = data
            self._json(200 if deduped else 201, {
                "ok": True, "artifact_id": f"sha256:{digest}",
                "bytes": len(data),
                "media_type": "application/pdf",
                "deduped": deduped})

        def do_POST(self):
            state["requests"].append((self.command, self.path))
            if self.path == "/docstore/v1/artifacts":
                # B2 regression guard: the client must never use
                # the direct streaming POST. Reject without
                # reading the body, as an early-rejecting server
                # would; if the client ever sends here the test
                # fails on the request log below.
                self._error(500, "validation_failed",
                            "direct upload must not be used")
            elif self.path == "/docstore/v1/uploads":
                if state["fail_upload"]:
                    # Early reject WITHOUT reading the body: the
                    # structured error_code must still reach the
                    # caller (B2).
                    self._error(507, state["fail_code"],
                                state["fail_message"])
                    return
                self._continue()
                meta = json.loads(self._body())
                state["last_label"] = meta.get("filename")
                state["last_retention"] = meta.get("retention")
                state["counter"] += 1
                upload_id = "up_%032x" % state["counter"]
                state["uploads"][upload_id] = {
                    "meta": meta, "data": bytearray()}
                self._json(201, {"ok": True,
                                 "upload_id": upload_id,
                                 "offset": False if state[
                                     "bool_create_offset"] else 0,
                                 "expires_at":
                                     "2026-12-26T01:00:00Z"},
                           {"Location":
                                f"/docstore/v1/uploads/{upload_id}",
                            "Upload-Offset": "0"})
            elif self.path.startswith("/docstore/v1/uploads/") \
                    and self.path.endswith("/commit"):
                self._continue()
                self._body()
                upload_id = self.path.split("/")[4]
                sess = state["uploads"].pop(upload_id, None)
                if sess is None:
                    self._error(404, "validation_failed",
                                "upload session not found")
                    return
                assert len(sess["data"]) == \
                    sess["meta"]["total_bytes"]
                data = bytes(sess["data"])
                digest = hashlib.sha256(data).hexdigest()
                mode = state["commit_mode"]
                if mode == "not_json":
                    # Committed, but the 2xx reply is malformed.
                    state["artifacts"][digest] = data
                    raw = b"not json"
                    self.send_response(201)
                    self.send_header("Content-Type", "text/plain")
                    self.send_header("Content-Length",
                                     str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                    return
                if mode in ("bool_bytes", "wrong_id", "not_ok"):
                    state["artifacts"][digest] = data
                    payload = {"ok": mode != "not_ok",
                               "artifact_id":
                                   "sha256:" + "0" * 64
                                   if mode == "wrong_id"
                                   else f"sha256:{digest}",
                               "bytes": True
                               if mode == "bool_bytes"
                               else len(data),
                               "media_type": "application/pdf",
                               "deduped": False}
                    self._json(201, payload)
                    return
                self._store(data,
                            self.headers.get("X-Expected-SHA256"))
            else:
                self._error(404, "validation_failed", "not found")

        def do_PATCH(self):
            state["requests"].append((self.command, self.path))
            state["patch_expect"] = self.headers.get("Expect")
            state["patch_surrogate"] = \
                self.headers.get("X-Surrogate-Test")
            if state["fail_patch"]:
                # Early reject WITHOUT reading the body and
                # without sending 100 (B2 round-2 regression):
                # at >=1MiB the old client died on a broken pipe
                # and lost this error_code.
                self._error(507, "resource_limit", "quota exceeded")
                return
            self._continue()
            data = self._body()
            upload_id = self.path.split("/")[4]
            sess = state["uploads"].get(upload_id)
            if sess is None:
                self._error(404, "validation_failed",
                            "upload session not found")
                return
            start = len(sess["data"])
            want = (f"bytes {start}-{start + len(data) - 1}/"
                    f"{sess['meta']['total_bytes']}")
            assert self.headers["Content-Range"] == want, \
                (self.headers["Content-Range"], want)
            sess["data"] += data
            self._json(200, {"ok": True, "upload_id": upload_id,
                             "offset": True if state["bool_offset"]
                             else len(sess["data"])},
                       {"Upload-Offset": str(len(sess["data"]))})

        def do_DELETE(self):
            state["requests"].append((self.command, self.path))
            state["uploads"].pop(self.path.split("/")[4], None)
            self.send_response(204)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_GET(self):
            state["requests"].append((self.command, self.path))
            digest = self.path.rsplit("/", 1)[-1]
            data = state["artifacts"].get(digest)
            if data is None:
                self._error(404, "validation_failed",
                            "artifact not found")
                return
            if state["corrupt"]:
                data = bytes([data[0] ^ 1]) + data[1:]
            self.send_response(200)
            self.send_header("ETag", f'"sha256:{digest}"')
            self.send_header("X-Content-SHA256", digest)
            self.send_header("Content-Type", "application/pdf")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0),
                                             Handler)
    thread = threading.Thread(target=server.serve_forever,
                              daemon=True)
    thread.start()
    try:
        port = server.server_address[1]

        def add_surrogate(request, provider, host):
            # Stand-in for the production surrogate header: the
            # loopback handler asserts it rides the PATCH.
            request.add_header("X-Surrogate-Test", "present")

        conn = client.Client(
            {"provider": "custom.test",
             "endpoint": f"http://127.0.0.1:{port}/mcp",
             "tools": set(client.ALL_TOOLS),
             "host": "127.0.0.1"},
            opener=client.build_client_opener({}),
            add_surrogate=add_surrogate)
        with tempfile.TemporaryDirectory() as tmp:
            tmp = pathlib.Path(tmp)
            # Small upload: always the resumable session flow
            # (create -> one PATCH -> commit), never a direct
            # POST /artifacts (B2). Label/retention ride in the
            # create metadata.
            src = tmp / "receipt.pdf"
            src.write_bytes(b"%PDF-hello-receipt")
            result = client.upload_file(
                conn, src, label="a/b/receipt.pdf",
                retention="ephemeral_sensitive")
            assert state["requests"] == [
                ("POST", "/docstore/v1/uploads"),
                ("PATCH", state["requests"][1][1]),
                ("POST", state["requests"][2][1])], \
                state["requests"]
            assert state["requests"][2][1].endswith("/commit")
            digest = hashlib.sha256(src.read_bytes()).hexdigest()
            assert result["artifact_id"] == f"sha256:{digest}"
            assert result["sha256"] == digest
            assert result["bytes"] == src.stat().st_size
            assert result["deduped"] is False
            assert state["last_label"] == "receipt.pdf"
            assert state["last_retention"] == "ephemeral_sensitive"
            again = client.upload_file(conn, src)
            assert again["deduped"] is True
            # Zero-byte upload: create + commit, no PATCH.
            empty = tmp / "empty.bin"
            empty.write_bytes(b"")
            state["requests"].clear()
            zero = client.upload_file(conn, empty)
            assert zero["bytes"] == 0
            assert zero["sha256"] == hashlib.sha256(b"").hexdigest()
            assert [m for m, _ in state["requests"]] == \
                ["POST", "POST"], state["requests"]
            assert state["requests"][1][1].endswith("/commit")
            # Non-ASCII label survives as UTF-8 header bytes.
            carrier = client._label_header("receipt.pdf", "x")
            assert carrier == "receipt.pdf"
            carrier = client._label_header("\u9818\u53ce.pdf", "x")
            assert carrier.encode("latin-1").decode("utf-8") == \
                "\u9818\u53ce.pdf"
            # Symlink / directory / missing sources refused
            # before any network request.
            link = tmp / "link.pdf"
            link.symlink_to(src)
            before = len(state["requests"])
            expect_error(lambda: client.upload_file(conn, link),
                         client.McpError, "symlink upload")
            expect_error(lambda: client.upload_file(conn, tmp),
                         client.McpError, "directory upload")
            expect_error(
                lambda: client.upload_file(conn, tmp / "nope"),
                client.McpError, "missing upload")
            assert len(state["requests"]) == before
            # Early reject without reading the body (B2
            # regression): structured code + status preserved,
            # no chunk ever sent, no candidate artifact claimed.
            state["fail_upload"] = True
            state["requests"].clear()
            error = expect_error(
                lambda: client.upload_file(conn, src),
                client.TransferError, "quota upload")
            assert error.error_code == "resource_limit"
            assert error.status == 507
            assert error.committed_possible is False
            assert "candidate artifact_id" not in str(error)
            assert state["requests"] == [
                ("POST", "/docstore/v1/uploads")]
            # Server prose/code sanitization on the same path.
            state["fail_message"] = \
                "\x1b[31mquota\x1b[0m\nexceeded " + "x" * 2000
            error = expect_error(
                lambda: client.upload_file(conn, src),
                client.TransferError, "dirty quota upload")
            assert error.error_code == "resource_limit"
            assert "\x1b" not in str(error)
            assert "\n" not in str(error)
            assert len(str(error)) < 600
            state["fail_code"] = "bad\ncode\x1b[31m"
            state["fail_message"] = "nope"
            error = expect_error(
                lambda: client.upload_file(conn, src),
                client.TransferError, "dirty code upload")
            assert error.error_code is None, error.error_code
            assert "\x1b" not in str(error)
            assert "\n" not in str(error)
            state["fail_upload"] = False
            state["fail_code"] = "resource_limit"
            state["fail_message"] = \
                "docstore or principal quota exceeded"

            # Multi-chunk upload with a tiny test chunk size.
            big = tmp / "big.bin"
            big.write_bytes(bytes(range(25)))
            state["requests"].clear()
            result = client.upload_file(conn, big, chunk_bytes=4)
            assert result["bytes"] == 25
            methods = [m for m, _p in state["requests"]]
            assert methods == ["POST"] + ["PATCH"] * 7 + ["POST"], \
                methods
            assert not state["uploads"]
            # A failed chunk discards the session (DELETE) and
            # surfaces the structured error. Pre-commit, so
            # committed_possible is False and no candidate
            # artifact is claimed.
            state["fail_patch"] = True
            error = expect_error(
                lambda: client.upload_file(
                    conn, big, chunk_bytes=4),
                client.TransferError, "patch failure")
            assert error.error_code == "resource_limit"
            assert error.status == 507
            assert error.committed_possible is False
            assert "candidate artifact_id" not in str(error)
            assert not state["uploads"]
            assert state["requests"][-1][0] == "DELETE"
            state["fail_patch"] = False

            # B2 round-2 regression: a >=1MiB PATCH chunk
            # early-rejected without the handler reading the
            # body (and without a 100) keeps its structured
            # error_code/status via Expect: 100-continue; the
            # surrogate header rides the same request. The same
            # file then uploads cleanly once the handler reads
            # the body (100 releases it).
            large = tmp / "large.bin"
            large.write_bytes(bytes(range(256)) * 4097)
            assert large.stat().st_size >= 1024 * 1024
            state["fail_patch"] = True
            state["requests"].clear()
            error = expect_error(
                lambda: client.upload_file(conn, large),
                client.TransferError, "large patch early reject")
            assert error.error_code == "resource_limit", error
            assert error.status == 507, error
            assert error.committed_possible is False, error
            assert "candidate artifact_id" not in str(error)
            assert state["patch_expect"] == "100-continue"
            assert state["patch_surrogate"] == "present"
            assert [m for m, _p in state["requests"]] == \
                ["POST", "PATCH", "DELETE"], state["requests"]
            assert not state["uploads"]
            state["fail_patch"] = False
            result = client.upload_file(conn, large)
            assert result["bytes"] == large.stat().st_size
            assert result["sha256"] == hashlib.sha256(
                large.read_bytes()).hexdigest()
            assert result["deduped"] is False
            assert state["patch_expect"] == "100-continue"
            assert state["patch_surrogate"] == "present"

            # Committed-possible malformed 2xx commit replies
            # name the candidate artifact_id (the bytes may
            # already be promoted); bool bytes is not an int.
            one = tmp / "one.bin"
            one.write_bytes(b"x")
            one_digest = hashlib.sha256(b"x").hexdigest()
            for mode in ("not_json", "bool_bytes", "wrong_id",
                         "not_ok"):
                state["commit_mode"] = mode
                error = expect_error(
                    lambda: client.upload_file(conn, one),
                    client.TransferError, f"commit {mode}")
                assert error.committed_possible, mode
                assert error.status == 201, mode
                assert f"candidate artifact_id " \
                    f"sha256:{one_digest}" in str(error), \
                    (mode, error)
            state["commit_mode"] = None
            # Bool offset (create or chunk) is not an int offset.
            state["bool_create_offset"] = True
            expect_error(lambda: client.upload_file(conn, src),
                         client.TransferError, "bool create offset")
            state["bool_create_offset"] = False
            state["uploads"].clear()
            state["bool_offset"] = True
            expect_error(
                lambda: client.upload_file(conn, one),
                client.TransferError, "bool chunk offset")
            state["bool_offset"] = False
            assert not state["uploads"]

            # M3 gating: upload needs a full-access document
            # tool, download any document tool; refusal happens
            # before any network request.
            def conn_with(tools):
                return client.Client(
                    {"provider": "custom.test",
                     "endpoint":
                         f"http://127.0.0.1:{port}/mcp",
                     "tools": set(tools), "host": "127.0.0.1"},
                    opener=client.build_client_opener({}),
                    add_surrogate=add_surrogate)

            host_only = conn_with(client.HOST_TOOLS)
            read_only = conn_with({"document_inspect",
                                   "device_info"})
            before = len(state["requests"])
            expect_error(
                lambda: client.upload_file(host_only, src),
                client.McpError, "host-only upload gated")
            expect_error(
                lambda: client.upload_file(read_only, src),
                client.McpError, "read-only upload gated")
            expect_error(
                lambda: client.download_artifact(
                    host_only, digest, tmp / "gated.pdf"),
                client.McpError, "host-only download gated")
            assert len(state["requests"]) == before
            assert not (tmp / "gated.pdf").exists()
            # A read-tier document tool may download; a
            # full-tier tool may upload.
            got_read = client.download_artifact(
                read_only, digest, tmp / "read.pdf")
            assert got_read["bytes"] == src.stat().st_size
            full = conn_with({"job_cancel"})
            assert client.upload_file(full, src)["ok"] is True
            assert client.FULL_DOCUMENT_TOOLS <= \
                set(client.DOCUMENT_TOOLS)
            assert len(client.FULL_DOCUMENT_TOOLS) == 12

            # Download: verified, 0600, atomic publish rules.
            dest = tmp / "out.pdf"
            got = client.download_artifact(
                conn, f"sha256:{digest}", dest)
            assert got["bytes"] == src.stat().st_size
            assert dest.read_bytes() == src.read_bytes()
            assert oct(os.stat(dest).st_mode & 0o777) == "0o600"
            expect_error(
                lambda: client.download_artifact(
                    conn, digest, dest),
                client.McpError, "existing dest")
            client.download_artifact(conn, digest.upper(), dest,
                                     overwrite=True)
            link_dest = tmp / "link-out.pdf"
            link_dest.symlink_to(dest)
            expect_error(
                lambda: client.download_artifact(
                    conn, digest, link_dest, overwrite=True),
                client.McpError, "symlink dest")
            assert link_dest.is_symlink()
            # Corrupt bytes: hash check fires, dest untouched /
            # not created, no temp litter.
            state["corrupt"] = True
            fresh = tmp / "fresh.pdf"
            expect_error(
                lambda: client.download_artifact(
                    conn, digest, fresh),
                client.TransferError, "corrupt download")
            assert not fresh.exists()
            expect_error(
                lambda: client.download_artifact(
                    conn, digest, dest, overwrite=True),
                client.TransferError, "corrupt overwrite")
            assert dest.read_bytes() == src.read_bytes()
            assert not list(tmp.glob(".remote-mcp-download-*"))
            state["corrupt"] = False
            # 404 structured error, invalid id pre-network.
            missing = tmp / "missing.pdf"
            error = expect_error(
                lambda: client.download_artifact(
                    conn, "sha256:" + "0" * 64, missing),
                client.TransferError, "404 download")
            assert error.error_code == "validation_failed"
            assert error.status == 404
            assert not missing.exists()
            before = len(state["requests"])
            expect_error(
                lambda: client.download_artifact(
                    conn, "sha256:not-hex", missing),
                client.McpError, "invalid artifact id")
            assert len(state["requests"]) == before
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def main():
    calls = client.load_calls(write_calls([
        {"name": "device_info"},
        {"name": "unit_status", "arguments": {"name": "x.service"}},
    ]))
    assert calls == [
        {"name": "device_info", "arguments": {}},
        {"name": "unit_status", "arguments": {"name": "x.service"}},
    ], calls
    expect_value_error([], "empty")
    expect_value_error({"name": "device_info"}, "not a list")
    expect_value_error([{"name": "rm_rf"}], "not allowlisted")
    expect_value_error([{"name": "device_info", "arguments": []}], "bad arguments")
    expect_value_error([{"name": "device_info", "extra": 1}], "extra key")
    expect_value_error([{"name": "device_info"}] * 65, "over cap")
    for tool in ("host_overview", "unit_status", "unit_logs",
                 "docker_ps", "docker_logs", "docker_stats",
                 "lsp_status", "lsp_diagnostics", "lsp_navigate", "lsp_rename"):
        assert tool in client.ALLOWED_TOOLS, tool
    with open(pathlib.Path(__file__).resolve().parent / "connector.example.json") as fh:
        example_tools = set(json.load(fh)["tools"])
    assert client.ALL_TOOLS == example_tools, (
        len(client.ALL_TOOLS), len(example_tools))
    assert len(client.HOST_TOOLS) == 42, len(client.HOST_TOOLS)
    assert len(client.DOCUMENT_TOOLS) == 21
    assert len(client.ALL_TOOLS) == 63, len(client.ALL_TOOLS)
    assert not client.HOST_TOOLS & set(client.DOCUMENT_TOOLS)
    for tool in ("atomic_edit", "code_search"):
        assert tool in client.HOST_TOOLS, tool

    class StubClient:
        def send(self, method, params):
            name = params["name"]
            if name == "host_overview":
                raise client.McpError("boom")
            if name == "docker_ps":
                return {"isError": True, "content": []}
            return {"content": [{"type": "text", "text": "{}"}]}

    results, any_error = client.run_batch(StubClient(), [
        {"name": "device_info", "arguments": {}},
        {"name": "host_overview", "arguments": {}},
        {"name": "docker_ps", "arguments": {}},
        {"name": "device_info", "arguments": {}},
    ])
    assert any_error
    assert len(results) == 4
    assert "result" in results[0] and results[1]["error"] == "boom"
    assert results[2]["result"]["isError"] and "result" in results[3]
    # R2: connector.json validation
    import os
    def write_config(doc):
        f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
        json.dump(doc, f); f.close(); return f.name
    good = {"provider": "custom.vm_muse",
            "endpoint": "https://vm-muse.tail1d4696.ts.net/mcp",
            "tools": ["device_info", "exec_command"]}
    cfg = client.load_connector_config(write_config(good))
    assert cfg["tools"] == {"device_info", "exec_command"}
    assert cfg["host"] == "vm-muse.tail1d4696.ts.net"
    for bad in [
            {**good, "extra": 1},
            {**good, "provider": "vm_muse"},
            {**good, "endpoint": "http://vm-muse.tail1d4696.ts.net/mcp"},
            {**good, "endpoint": "https://evil.example.com/mcp"},
            {**good, "endpoint": "https://vm-muse.tail1d4696.ts.net/other"},
            {**good, "tools": []},
            {**good, "tools": ["rm_rf"]},
            {**good, "tools": ["device_info", "device_info"]},
    ]:
        try:
            client.load_connector_config(write_config(bad))
        except client.McpError:
            pass
        else:
            raise AssertionError(f"bad config accepted: {bad}")
    try:
        client.load_connector_config("/nonexistent/connector.json")
    except client.McpError:
        pass
    else:
        raise AssertionError("missing config accepted")

    # R2: image content saved to /tmp 0600, no base64 out;
    # duplicate structured text dropped, differing text kept.
    import base64 as b64
    png = b"\x89PNG-fake"
    result = {"content": [
        {"type": "image", "data": b64.b64encode(png).decode(),
         "mimeType": "image/png"},
        {"type": "text", "text": json.dumps({"ok": True})},
        {"type": "text", "text": "different"}],
        "structuredContent": {"ok": True}}
    shown = client.present_result(result)
    assert b64.b64encode(png).decode() not in json.dumps(shown)
    img = shown["content"][0]
    assert img["type"] == "image" and img["bytes"] == len(png)
    assert open(img["path"], "rb").read() == png
    assert oct(os.stat(img["path"]).st_mode & 0o777) == "0o600"
    os.unlink(img["path"])
    texts = [c["text"] for c in shown["content"] if c["type"] == "text"]
    assert texts == ["different"], texts
    test_u14_compat()
    test_u14_transfer_loopback()
    print("batch client tests pass")


if __name__ == "__main__":
    main()
