#!/usr/bin/env python3
"""Offline U1A-core tests: dynamic timeouts, threaded daemon with
flock/inode singleton, daemon-routed sequential batch/list-tools
with fail-fast, keep-alive pool behind fallback + probe.
No network: fake proxy connections and stub clients only."""

import email.message
import fcntl
import importlib.util
import io
import json
import os
import pathlib
import socket
import stat
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stdout
from unittest import mock

spec = importlib.util.spec_from_file_location(
    "client", pathlib.Path(__file__).with_name("client.py"))
client = importlib.util.module_from_spec(spec)
spec.loader.exec_module(client)

CONFIG = {"provider": "custom.test_mcp",
          "endpoint": "https://node.tail1d4696.ts.net/mcp",
          "tools": set(client.ALL_TOOLS),
          "host": "node.tail1d4696.ts.net"}


def make_headers(pairs):
    msg = email.message.Message()
    for key, value in pairs.items():
        msg[key] = value
    return msg


class FakeResponse:
    def __init__(self, status=200, body=b"", content_type="application/json",
                 will_close=False, session=None):
        self.status = status
        self._buf = io.BytesIO(body)
        headers = {"Content-Type": content_type}
        if session:
            headers["Mcp-Session-Id"] = session
        self.headers = make_headers(headers)
        self.will_close = will_close

    def read(self, amt=-1):
        return self._buf.read(amt)

    def readline(self):
        return self._buf.readline()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def json_result(request_id, result=None, session=None, will_close=False):
    body = json.dumps({"jsonrpc": "2.0", "id": request_id,
                       "result": result or {}}).encode()
    return FakeResponse(200, body, session=session, will_close=will_close)


class FakeConn:
    """One fake pooled proxy connection."""

    def __init__(self, responses):
        self.responses = list(responses)
        self.tunnel = None
        self.requests = []
        self.closed = False
        self.connect_error = None
        self.request_error = None
        self.sock, self._peer = socket.socketpair()

    def set_tunnel(self, host, port, headers=None):
        self.tunnel = (host, port, headers)

    def connect(self):
        if self.connect_error:
            raise self.connect_error

    def request(self, method, path, body=None, headers=None):
        self.requests.append((method, path, body, dict(headers or {})))
        if self.request_error:
            raise self.request_error

    def getresponse(self):
        return self.responses.pop(0)

    def close(self):
        self.closed = True
        for sock in (self.sock, self._peer):
            if sock is None:
                continue
            try:
                sock.close()
            except OSError:
                pass
        self.sock = None


class FakeOpener:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def open(self, request, timeout=None):
        self.calls.append((request, timeout))
        return self.responses.pop(0)


class PoolBase(unittest.TestCase):
    def setUp(self):
        env = mock.patch.dict(
            os.environ, {"HTTPS_PROXY": "http://127.0.0.1:9999"})
        env.start()
        self.addCleanup(env.stop)
        os.environ.pop("MCP_KEEPALIVE", None)
        surrogate = mock.patch.object(
            client, "_add_surrogate",
            lambda req, provider, host: req.add_header(
                "X-Surrogate", "secret-test-value"))
        surrogate.start()
        self.addCleanup(surrogate.stop)

    def pooled_client(self, conns, **kwargs):
        for conn in conns:
            self.addCleanup(conn.close)
        c = client.Client(CONFIG, keepalive=True, **kwargs)
        queue = list(conns)
        c._pool_conn_factory = lambda: queue.pop(0)
        return c


class TestTimeouts(unittest.TestCase):
    def test_table_covers_server_bounds(self):
        self.assertEqual(client.tool_timeout("wait_for",
                                             {"timeout_ms": 120000}), 135)
        self.assertEqual(client.tool_timeout("wait_for",
                                             {"timeout_ms": 60000}), 75)
        self.assertEqual(client.tool_timeout("wait_for", {}), 45)
        self.assertEqual(client.tool_timeout(
            "docker_control", {"timeout_seconds": 120}), 165)
        self.assertEqual(client.tool_timeout("docker_control", {}), 55)
        self.assertEqual(client.tool_timeout("unit_control", {}), 75)
        self.assertEqual(client.tool_timeout(
            "exec_command", {"yield_time_ms": 30000}), 50)
        self.assertEqual(client.tool_timeout(
            "write_stdin", {"yield_time_ms": 30000}), 55)
        self.assertEqual(client.tool_timeout("search", {}), 45)
        self.assertEqual(client.tool_timeout("read", {}), 45)
        # Out-of-range args clamp to server caps, never below floor.
        self.assertEqual(client.tool_timeout(
            "wait_for", {"timeout_ms": 10 ** 9}), 135)
        self.assertEqual(client.tool_timeout(
            "exec_command", {"yield_time_ms": "x"}), 45)

    def test_daemon_layer_exceeds_tool_layer(self):
        single = client.daemon_timeout_for_payload(
            {"name": "docker_control",
             "arguments": {"timeout_seconds": 120}})
        self.assertGreater(single, 165)
        batch = client.daemon_timeout_for_payload(
            {"command": "batch", "calls": [
                {"name": "wait_for", "arguments": {"timeout_ms": 120000}},
                {"name": "unit_control", "arguments": {}}]})
        self.assertGreater(batch, 135 + 75)
        self.assertEqual(client.daemon_timeout_for_payload(
            {"command": "status"}), 5)
        self.assertEqual(client.method_timeout(
            "tools/call", {"name": "wait_for",
                           "arguments": {"timeout_ms": 120000}}), 135)
        self.assertEqual(client.method_timeout("ping", {}), 45)


class TestBatchSequential(unittest.TestCase):
    def test_fail_fast_stops_on_error_and_is_error(self):
        sent = []

        class Stub:
            def call_tool(self, name, arguments):
                sent.append(name)
                if name == "host_overview":
                    raise client.McpError("boom")
                if name == "docker_ps":
                    return {"isError": True, "content": []}
                return {"content": []}

        calls = [{"name": n, "arguments": {}} for n in
                 ("device_info", "host_overview", "docker_ps")]
        results, any_error = client.run_batch(Stub(), calls,
                                              fail_fast=True)
        self.assertTrue(any_error)
        self.assertEqual(sent, ["device_info", "host_overview"])
        self.assertEqual(len(results), 2)

        sent.clear()
        calls = [{"name": n, "arguments": {}} for n in
                 ("docker_ps", "device_info")]
        results, _ = client.run_batch(Stub(), calls, fail_fast=True)
        self.assertEqual(sent, ["docker_ps"])
        self.assertEqual(len(results), 1)

    def test_no_fail_fast_runs_all_sequentially(self):
        order = []
        active = [0]
        peak = [0]

        class Stub:
            def call_tool(self, name, arguments):
                active[0] += 1
                peak[0] = max(peak[0], active[0])
                order.append(name)
                active[0] -= 1
                return {"content": []}

        calls = [{"name": "device_info", "arguments": {}}] * 5
        results, any_error = client.run_batch(Stub(), calls)
        self.assertFalse(any_error)
        self.assertEqual(len(results), 5)
        self.assertEqual(peak[0], 1)  # never parallel

    def test_validate_calls(self):
        with self.assertRaises(ValueError):
            client.validate_calls([{"name": "rm_rf"}])
        with self.assertRaises(ValueError):
            client.validate_calls(
                [{"name": "device_info"}] * 65)
        with self.assertRaises(ValueError):
            client.validate_calls("nope")


class TestPool(PoolBase):
    def test_surrogate_only_on_tunneled_request_and_reuse(self):
        conn = FakeConn([json_result(1, {"ok": True}, session="s1"),
                         json_result(2, {"ok": True})])
        c = self.pooled_client([conn])
        c.send("ping", {})
        c.send("ping", {})
        self.assertEqual(conn.tunnel,
                         ("node.tail1d4696.ts.net", 443, {}))
        self.assertNotIn("secret-test-value",
                         json.dumps(conn.tunnel[2]))
        for _method, path, _body, headers in conn.requests:
            self.assertEqual(path, "/mcp")
            self.assertEqual(headers["Host"],
                             "node.tail1d4696.ts.net")
            self.assertEqual(headers["X-surrogate"],
                             "secret-test-value")
        self.assertEqual([s["reused"] for s in c.pool_stats],
                         [False, True])
        self.assertFalse(conn.closed)

    def test_will_close_disables_pool_and_falls_back(self):
        conn = FakeConn([json_result(1, {}, will_close=True)])
        c = self.pooled_client([conn])
        c.opener = FakeOpener([json_result(2, {"via": "urllib"})])
        c.send("ping", {})
        self.assertTrue(c._pool_disabled)
        self.assertTrue(conn.closed)
        result = c.send("ping", {})
        self.assertEqual(result, {"via": "urllib"})
        self.assertEqual(len(c.opener.calls), 1)

    def test_idle_eviction(self):
        first = FakeConn([json_result(1, {})])
        second = FakeConn([json_result(2, {})])
        c = self.pooled_client([first, second])
        c.send("ping", {})
        c._pool_last_used -= client.POOL_IDLE_EVICT_SECONDS + 1
        c.send("ping", {})
        self.assertTrue(first.closed)
        self.assertEqual(len(second.requests), 1)

    def test_pre_send_failure_falls_back_any_method(self):
        conn = FakeConn([])
        conn.connect_error = OSError("proxy refused")
        c = self.pooled_client([conn])
        c.opener = FakeOpener([json_result(1, {"via": "urllib"})])
        result = c.call_tool("exec_command", {"cmd": "true"})
        self.assertEqual(result, {"via": "urllib"})

    def test_after_send_mutating_never_replayed(self):
        conn = FakeConn([])
        conn.request_error = ConnectionResetError("reset")
        c = self.pooled_client([conn])
        c.opener = FakeOpener([json_result(1, {})])
        with self.assertRaises(client.McpError):
            c.call_tool("exec_command", {"cmd": "true"})
        self.assertEqual(c.opener.calls, [])  # no replay

    def test_after_send_safe_method_retries_via_urllib(self):
        conn = FakeConn([])
        conn.request_error = ConnectionResetError("reset")
        c = self.pooled_client([conn])
        c.opener = FakeOpener([json_result(2, {"via": "urllib"})])
        self.assertEqual(c.send("ping", {}), {"via": "urllib"})

    def test_sse_trailing_notifications_drained_before_reuse(self):
        sse = (b'data: {"jsonrpc":"2.0","method":"notifications/x",'
               b'"params":{}}\n\n'
               b'data: {"jsonrpc":"2.0","id":1,"result":{"ok":true}}\n\n'
               b'data: {"jsonrpc":"2.0","method":"notifications/y",'
               b'"params":{}}\n\n')
        conn = FakeConn([
            FakeResponse(200, sse, content_type="text/event-stream"),
            json_result(2, {"second": True})])
        c = self.pooled_client([conn])
        self.assertEqual(c.send("ping", {}), {"ok": True})
        self.assertFalse(conn.closed)  # drained to EOF, reusable
        self.assertEqual(c.send("ping", {}), {"second": True})

    def test_http404_reinit_replays_once_500_does_not(self):
        conn = FakeConn([
            FakeResponse(404, b"session expired"),
            json_result(2, {"protocolVersion": "2025-11-25",
                                "capabilities": {"tools": {}}},
                        session="s2"),
            FakeResponse(202, b""),
            json_result(4, {"ran": True}),
        ])
        c = self.pooled_client([conn])
        c.session = "s1"
        self.assertEqual(c.call_tool("device_info", {}),
                         {"ran": True})
        self.assertEqual(len(conn.requests), 4)

        conn = FakeConn([FakeResponse(500, b"boom")])
        c = self.pooled_client([conn])
        with self.assertRaises(client.McpError) as ctx:
            c.call_tool("device_info", {})
        self.assertEqual(ctx.exception.http_status, 500)
        self.assertEqual(len(conn.requests), 1)

    def test_pool_off_by_default(self):
        c = client.Client(CONFIG)
        self.assertFalse(c.keepalive_enabled)
        with mock.patch.dict(os.environ, {"MCP_KEEPALIVE": "1"}):
            self.assertTrue(client.Client(CONFIG).keepalive_enabled)


class TestProbe(PoolBase):
    def _probe_client(self, responses):
        conn = FakeConn(responses)
        real_client = client.Client

        def factory(config, keepalive=None, strict_pool=False):
            c = real_client(config, keepalive=True,
                            strict_pool=strict_pool)
            c._pool_conn_factory = lambda: conn
            return c

        return conn, factory

    def test_probe_honored(self):
        conn, factory = self._probe_client([
            json_result(1, {"protocolVersion": "2025-11-25",
                            "capabilities": {"tools": {}}},
                        session="s1"),
            FakeResponse(202, b""),
            json_result(3, {}),
            json_result(4, {"tools": []}),
            FakeResponse(200, b""),  # DELETE close
        ])
        out = io.StringIO()
        with mock.patch.object(client, "Client", factory), \
                redirect_stdout(out):
            code = client.probe_keepalive(CONFIG)
        self.assertEqual(code, 0)
        doc = json.loads(out.getvalue())
        self.assertTrue(doc["keepalive_honored"])
        self.assertNotIn("secret-test-value", out.getvalue())
        self.assertNotIn("s1", out.getvalue())

    def test_probe_will_close_not_honored(self):
        conn, factory = self._probe_client([
            json_result(1, {"protocolVersion": "2025-11-25",
                            "capabilities": {"tools": {}}},
                        session="s1", will_close=True),
        ])
        out = io.StringIO()
        with mock.patch.object(client, "Client", factory), \
                redirect_stdout(out):
            code = client.probe_keepalive(CONFIG)
        self.assertEqual(code, 1)
        self.assertFalse(json.loads(out.getvalue())["ok"])


class StubDaemonClient:
    def __init__(self):
        self.session = "stub"
        self.calls = []
        self.gate = threading.Event()
        self.gate.set()
        self.closed = False

    def initialize(self):
        pass

    def send(self, method, params, notification=False):
        return {}

    def call_tool(self, name, arguments):
        self.calls.append(name)
        self.gate.wait(10)
        if name == "host_overview":
            return {"isError": True, "content": []}
        return {"content": [], "structuredContent": {"name": name}}

    def list_tools(self, cursor=None):
        self.calls.append("tools/list")
        return {"tools": [{"name": "device_info"}]}

    def close(self):
        self.closed = True


class DaemonBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.sock = pathlib.Path(self.tmp.name) / ".test-mcp.sock"
        self.old_sock = client.DAEMON_SOCK
        self.old_tools = client.ALLOWED_TOOLS
        client.DAEMON_SOCK = self.sock
        client.ALLOWED_TOOLS = set(client.ALL_TOOLS)
        self.addCleanup(self._restore)

    def _restore(self):
        client.DAEMON_SOCK = self.old_sock
        client.ALLOWED_TOOLS = self.old_tools

    def start_daemon(self, stub=None, idle_seconds=60):
        stub = stub or StubDaemonClient()
        thread = threading.Thread(
            target=client.serve_daemon,
            args=(CONFIG,),
            kwargs={"idle_seconds": idle_seconds,
                    "client_factory": lambda: stub},
            daemon=True)
        thread.start()
        deadline = time.time() + 10
        while time.time() < deadline:
            if client.daemon_request({"command": "status"},
                                     timeout=2):
                return stub, thread
            time.sleep(0.05)
        self.fail("daemon did not start")


class TestDaemon(DaemonBase):
    def test_status_not_blocked_and_batch_sequential_fail_fast(self):
        stub = StubDaemonClient()
        stub.gate.clear()
        stub, thread = self.start_daemon(stub)
        slow = {}

        def slow_call():
            slow["reply"] = client.daemon_request(
                {"name": "device_info", "arguments": {}})

        caller = threading.Thread(target=slow_call)
        caller.start()
        time.sleep(0.3)
        started = time.monotonic()
        status = client.daemon_request({"command": "status"},
                                       timeout=2)
        self.assertTrue(status["ok"])
        self.assertLess(time.monotonic() - started, 1.5)
        stub.gate.set()
        caller.join(10)
        self.assertIn("result", slow["reply"])

        reply = client.daemon_request({
            "command": "batch", "fail_fast": True, "calls": [
                {"name": "device_info", "arguments": {}},
                {"name": "host_overview", "arguments": {}},
                {"name": "docker_ps", "arguments": {}}]})
        self.assertTrue(reply["any_error"])
        self.assertEqual([e["name"] for e in reply["results"]],
                         ["device_info", "host_overview"])
        self.assertNotIn("docker_ps", stub.calls)

        reply = client.daemon_request({"command": "list-tools"})
        self.assertEqual(reply["result"]["tools"][0]["name"],
                         "device_info")
        reply = client.daemon_request({
            "command": "batch",
            "calls": [{"name": "rm_rf", "arguments": {}}]})
        self.assertIn("error", reply)

        stop = client.daemon_request({"command": "stop"}, timeout=5)
        self.assertTrue(stop["stopping"])
        thread.join(10)
        self.assertFalse(thread.is_alive())
        self.assertFalse(self.sock.exists())  # own socket unlinked
        self.assertTrue(stub.closed)

    def test_stop_graceful_in_flight_caller_gets_reply(self):
        stub = StubDaemonClient()
        stub.gate.clear()
        stub, thread = self.start_daemon(stub)
        slow = {}
        caller = threading.Thread(target=lambda: slow.update(
            reply=client.daemon_request(
                {"name": "device_info", "arguments": {}})))
        caller.start()
        time.sleep(0.3)
        started = time.monotonic()
        stop = client.daemon_request({"command": "stop"}, timeout=5)
        self.assertTrue(stop["stopping"])
        self.assertLess(time.monotonic() - started, 1.5)
        self.assertTrue(thread.is_alive())  # waits for in-flight
        stub.gate.set()
        caller.join(10)
        thread.join(10)
        self.assertIn("result", slow["reply"])
        self.assertFalse(thread.is_alive())

    def test_flock_second_daemon_exits_without_stealing_socket(self):
        stub, thread = self.start_daemon()
        inode = os.stat(self.sock).st_ino
        other = StubDaemonClient()
        code = client.serve_daemon(
            CONFIG, idle_seconds=60, client_factory=lambda: other)
        self.assertEqual(code, 0)
        self.assertEqual(os.stat(self.sock).st_ino, inode)
        self.assertTrue(client.daemon_request(
            {"command": "status"}, timeout=2)["ok"])
        client.daemon_request({"command": "stop"}, timeout=5)
        thread.join(10)

    def test_inode_cleanup_never_unlinks_replacement(self):
        stub, thread = self.start_daemon(idle_seconds=2)
        os.unlink(self.sock)
        self.sock.write_text("not our socket")
        thread.join(15)  # idle expiry shuts the daemon down
        self.assertFalse(thread.is_alive())
        self.assertEqual(self.sock.read_text(), "not our socket")

    def test_stale_socket_replaced_on_start(self):
        stale = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        stale.bind(str(self.sock))
        stale.close()  # leaves a non-connectable socket file
        stub, thread = self.start_daemon()
        self.assertTrue(client.daemon_request(
            {"command": "status"}, timeout=2)["ok"])
        client.daemon_request({"command": "stop"}, timeout=5)
        thread.join(10)
        self.assertFalse(self.sock.exists())

    def test_ensure_daemon_no_spawn_when_lock_held(self):
        lock_path = client.daemon_sidecar_path(self.sock, "lock")
        fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
        self.addCleanup(os.close, fd)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with mock.patch("subprocess.Popen") as popen:
            self.assertFalse(client.ensure_daemon(wait_seconds=1))
        popen.assert_not_called()

    def test_ensure_daemon_spawns_with_0600_per_provider_log(self):
        with mock.patch("subprocess.Popen") as popen:
            self.assertFalse(client.ensure_daemon(wait_seconds=1))
        popen.assert_called_once()
        log_path = client.daemon_sidecar_path(self.sock, "log")
        self.assertEqual(log_path.name, ".test-mcp-daemon.log")
        self.assertEqual(stat.S_IMODE(os.stat(log_path).st_mode),
                         0o600)
        lock_path = client.daemon_sidecar_path(self.sock, "lock")
        self.assertEqual(lock_path.name, ".test-mcp.lock")

    def test_lost_reply_mutating_raises_list_returns_none(self):
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        server.bind(str(self.sock))
        server.listen(4)

        def drop():
            for _ in range(2):
                conn, _ = server.accept()
                conn.recv(65536)
                conn.close()
            server.close()

        threading.Thread(target=drop, daemon=True).start()
        with self.assertRaises(client.McpError):
            client.daemon_request(
                {"name": "device_info", "arguments": {}}, timeout=5)
        self.assertIsNone(client.daemon_request(
            {"command": "list-tools"}, timeout=5))


if __name__ == "__main__":
    unittest.main(verbosity=2)
