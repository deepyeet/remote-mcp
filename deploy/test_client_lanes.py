#!/usr/bin/env python3
"""Offline U1B tests: daemon lanes, parallel reads, proxy probes,
pooled deadline/stale-socket rules, installer .prev copies.
No network: stub lane clients and fake proxy connections only."""

import email.message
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

ispec = importlib.util.spec_from_file_location(
    "install_client",
    pathlib.Path(__file__).with_name("install_client.py"))
install_client = importlib.util.module_from_spec(ispec)
ispec.loader.exec_module(install_client)

CONFIG = {"provider": "custom.test_mcp",
          "endpoint": "https://node.tail1d4696.ts.net/mcp",
          "tools": set(client.ALL_TOOLS),
          "host": "node.tail1d4696.ts.net"}


class Shared:
    """State shared by every stub lane in one daemon."""

    def __init__(self, handler=None, init_errors=None):
        self.handler = handler
        self.init_errors = init_errors or {}
        self.lock = threading.Lock()
        self.calls = []       # (lane, name, arguments)
        self.inits = []       # lane indexes, in attempt order
        self.closed = []
        self.active = set()   # lane indexes currently in call_tool
        self.violations = []  # one Client used by two threads
        self.peak = 0
        self.gates = {}

    def gate(self, name):
        with self.lock:
            return self.gates.setdefault(name, threading.Event())

    def release_all(self):
        with self.lock:
            gates = list(self.gates.values())
        for gate in gates:
            gate.set()

    def wait_calls(self, count, timeout=5):
        deadline = time.time() + timeout
        while time.time() < deadline:
            with self.lock:
                if len(self.calls) >= count:
                    return True
            time.sleep(0.01)
        return False

    def call_names(self):
        with self.lock:
            return [name for _lane, name, _args in self.calls]


class LaneStub:
    """One stub lane client. Fails loudly on overlapping use."""

    def __init__(self, index, shared):
        self.index = index
        self.shared = shared
        self.session = None
        self.keepalive_enabled = False
        self.protocol = "2025-11-25"
        self.endpoint = CONFIG["endpoint"]
        self.provider = CONFIG["provider"]
        self.host = CONFIG["host"]
        self.opener = None
        self.closed = False

    def initialize(self, timeout=None):
        with self.shared.lock:
            self.shared.inits.append(self.index)
        if self.index in self.shared.init_errors:
            raise client.McpError(
                self.shared.init_errors[self.index])
        self.session = f"s{self.index}"

    def send(self, method, params, notification=False, timeout=None):
        return {}

    def call_tool(self, name, arguments):
        shared = self.shared
        with shared.lock:
            if self.index in shared.active:
                shared.violations.append(self.index)
                raise AssertionError(
                    f"lane {self.index} used by two threads")
            shared.active.add(self.index)
            shared.peak = max(shared.peak, len(shared.active))
            shared.calls.append((self.index, name, dict(arguments)))
        try:
            if shared.handler is not None:
                return shared.handler(shared, self.index, name,
                                      arguments)
            return {"content": [],
                    "structuredContent": {"name": name,
                                          "lane": self.index}}
        finally:
            with shared.lock:
                shared.active.discard(self.index)

    def list_tools(self, cursor=None):
        return {"tools": [{"name": "device_info"}]}

    def close(self):
        self.closed = True
        with self.shared.lock:
            self.shared.closed.append(self.index)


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
        self.daemons = []

    def _restore(self):
        client.DAEMON_SOCK = self.old_sock
        client.ALLOWED_TOOLS = self.old_tools

    def start_daemon(self, shared=None, lanes=4):
        shared = shared or Shared()
        stubs = []

        def factory():
            stub = LaneStub(len(stubs), shared)
            stubs.append(stub)
            return stub

        thread = threading.Thread(
            target=client.serve_daemon,
            args=(CONFIG,),
            kwargs={"idle_seconds": 60, "client_factory": factory,
                    "lanes": lanes},
            daemon=True)
        thread.start()
        self.daemons.append((shared, thread))
        self.addCleanup(self._stop_daemon, shared, thread)
        deadline = time.time() + 10
        while time.time() < deadline:
            if client.daemon_request({"command": "status"},
                                     timeout=2):
                return shared, stubs, thread
            time.sleep(0.02)
        self.fail("daemon did not start")

    def _stop_daemon(self, shared, thread):
        shared.release_all()
        if thread.is_alive():
            client.daemon_request({"command": "stop"}, timeout=5)
            thread.join(10)

    def call_async(self, payload):
        box = {}

        def run():
            try:
                box["reply"] = client.daemon_request(payload,
                                                     timeout=15)
            except Exception as error:
                box["error"] = error

        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        return box, thread


def blocking_handler(blocked_names):
    """Handler: named tools wait on their gate, others answer."""
    def handler(shared, lane, name, arguments):
        if name in blocked_names:
            shared.gate(name).wait(10)
        return {"content": [],
                "structuredContent": {"name": name, "lane": lane}}
    return handler


class TestLanes(DaemonBase):
    def test_short_call_not_blocked_by_long(self):
        shared = Shared(handler=blocking_handler({"wait_for"}))
        shared, stubs, thread = self.start_daemon(shared)
        status = client.daemon_request({"command": "status"},
                                       timeout=5)
        self.assertEqual(status["version"], 4)
        self.assertEqual(status["daemon_protocol"], 4)
        self.assertEqual(status["tools"], sorted(client.ALL_TOOLS))
        self.assertEqual(status["lanes"]["total"], 4)
        long_box, long_thread = self.call_async(
            {"name": "wait_for", "arguments": {"timeout_ms": 60000}})
        self.assertTrue(shared.wait_calls(1))
        started = time.monotonic()
        reply = client.daemon_request(
            {"name": "device_info", "arguments": {}}, timeout=5)
        self.assertLess(time.monotonic() - started, 2)
        self.assertIn("result", reply)
        # The short call ran on a different lane than the long one.
        lanes_used = [lane for lane, _n, _a in shared.calls]
        self.assertEqual(len(set(lanes_used)), 2)
        shared.release_all()
        long_thread.join(10)
        self.assertIn("result", long_box["reply"])

    def test_long_calls_leave_one_lane_free(self):
        shared = Shared(handler=blocking_handler({"wait_for"}))
        shared, stubs, thread = self.start_daemon(shared, lanes=4)
        boxes = [self.call_async(
            {"name": "wait_for", "arguments": {"timeout_ms": 60000}})
            for _ in range(4)]
        # Only LANES-1 long calls start; the fourth queues even
        # though a lane is free.
        self.assertTrue(shared.wait_calls(3))
        time.sleep(0.4)
        self.assertEqual(shared.call_names(), ["wait_for"] * 3)
        status = client.daemon_request({"command": "status"},
                                       timeout=5)
        self.assertEqual(status["lanes"]["long_busy"], 3)
        self.assertEqual(status["lanes"]["busy"], 3)
        # The reserve lane serves a short call immediately.
        reply = client.daemon_request(
            {"name": "device_info", "arguments": {}}, timeout=5)
        self.assertIn("result", reply)
        shared.release_all()
        for box, caller in boxes:
            caller.join(10)
            self.assertIn("result", box["reply"])
        self.assertEqual(shared.call_names().count("wait_for"), 4)

    def test_wide_batch_leaves_lanes_for_polls(self):
        """With the default lanes, a batch and four commands polling for
        output all run at once, and a short call still gets in."""
        shared = Shared(handler=blocking_handler({"read", "write_stdin"}))
        shared, stubs, thread = self.start_daemon(
            shared, lanes=client.lane_count_from_env({}))
        boxes = [self.call_async({"command": "batch", "calls": [
            {"name": "read", "arguments": {"paths": ["."]}}] * 20})]
        self.assertTrue(shared.wait_calls(client.BATCH_LANES))
        boxes += [self.call_async({"name": "write_stdin", "arguments": {
            "session_id": "s", "since_offset": 0, "yield_time_ms": 15000}})
            for _ in range(4)]
        self.assertTrue(shared.wait_calls(client.BATCH_LANES + 4))
        time.sleep(0.3)
        names = shared.call_names()
        self.assertEqual((names.count("read"), names.count("write_stdin")),
                         (client.BATCH_LANES, 4))
        reply = client.daemon_request(
            {"name": "device_info", "arguments": {}}, timeout=5)
        self.assertIn("result", reply)
        shared.release_all()
        for box, caller in boxes:
            caller.join(10)
            self.assertNotIn("error", box["reply"])

    def test_parallel_reads_keep_order(self):
        def handler(shared, lane, name, arguments):
            marker = arguments["marker"]
            # Later calls finish first; results must keep order.
            time.sleep((7 - marker) * 0.02)
            if marker == 3 and arguments.get("fail"):
                raise client.McpError("boom")
            return {"content": [],
                    "structuredContent": {"marker": marker,
                                          "lane": lane}}

        shared = Shared(handler=handler)
        shared, stubs, thread = self.start_daemon(shared)
        calls = [{"name": "read",
                  "arguments": {"paths": ["."], "marker": i}}
                 for i in range(8)]
        reply = client.daemon_request(
            {"command": "batch", "calls": calls}, timeout=15)
        self.assertFalse(reply["any_error"])
        markers = [e["result"]["structuredContent"]["marker"]
                   for e in reply["results"]]
        self.assertEqual(markers, list(range(8)))
        self.assertGreater(shared.peak, 1)  # actually parallel
        lanes_used = {lane for lane, _n, _a in shared.calls}
        self.assertGreaterEqual(len(lanes_used), 2)
        # One failure does not hide the others.
        shared.calls.clear()
        calls[3]["arguments"]["fail"] = True
        reply = client.daemon_request(
            {"command": "batch", "calls": calls}, timeout=15)
        self.assertTrue(reply["any_error"])
        self.assertEqual(len(reply["results"]), 8)
        self.assertEqual(reply["results"][3]["error"], "boom")
        markers = [e["result"]["structuredContent"]["marker"]
                   for i, e in enumerate(reply["results"]) if i != 3]
        self.assertEqual(markers, [0, 1, 2, 4, 5, 6, 7])

    def test_batch_with_mutation_runs_in_order_on_one_lane(self):
        def handler(shared, lane, name, arguments):
            time.sleep(0.02)
            return {"content": [],
                    "structuredContent": {"name": name, "lane": lane}}

        shared = Shared(handler=handler)
        shared, stubs, thread = self.start_daemon(shared)
        calls = [{"name": "read", "arguments": {"paths": ["."]}},
                 {"name": "exec_command",
                  "arguments": {"cmd": "true"}},
                 {"name": "read", "arguments": {"paths": ["."]}}]
        reply = client.daemon_request(
            {"command": "batch", "calls": calls}, timeout=15)
        self.assertFalse(reply["any_error"])
        self.assertEqual(shared.call_names(),
                         ["read", "exec_command", "read"])
        self.assertEqual(len({lane for lane, _n, _a in shared.calls}),
                         1)
        self.assertEqual(shared.peak, 1)

    def test_fail_fast_is_sequential(self):
        def handler(shared, lane, name, arguments):
            if arguments.get("marker") == 0:
                return {"isError": True, "content": []}
            return {"content": []}

        shared = Shared(handler=handler)
        shared, stubs, thread = self.start_daemon(shared)
        calls = [{"name": "read",
                  "arguments": {"paths": ["."], "marker": i}}
                 for i in range(4)]
        self.assertFalse(client.batch_is_parallel(calls, True))
        self.assertTrue(client.batch_is_parallel(calls, False))
        reply = client.daemon_request(
            {"command": "batch", "calls": calls, "fail_fast": True},
            timeout=15)
        self.assertTrue(reply["any_error"])
        self.assertEqual(len(reply["results"]), 1)
        self.assertEqual(len(shared.calls), 1)  # rest never sent

    def test_extra_lane_init_failure_falls_back(self):
        shared = Shared(
            handler=blocking_handler({"wait_for"}),
            init_errors={1: "no", 2: "no", 3: "no"})
        shared, stubs, thread = self.start_daemon(shared, lanes=4)
        long_box, long_thread = self.call_async(
            {"name": "wait_for", "arguments": {"timeout_ms": 60000}})
        self.assertTrue(shared.wait_calls(1))  # lane 0 busy, long
        short_box, short_thread = self.call_async(
            {"name": "device_info", "arguments": {}})
        # Extra lanes each fail initialize once, go cold, and are
        # not retried in a storm; the request waits for lane 0.
        deadline = time.time() + 5
        while time.time() < deadline and len(shared.inits) < 4:
            time.sleep(0.01)
        self.assertEqual(shared.inits, [0, 1, 2, 3])
        time.sleep(0.3)
        self.assertEqual(shared.inits, [0, 1, 2, 3])
        self.assertNotIn("reply", short_box)
        shared.release_all()
        long_thread.join(10)
        short_thread.join(10)
        self.assertIn("result", short_box["reply"])
        device_lanes = [lane for lane, name, _a in shared.calls
                        if name == "device_info"]
        self.assertEqual(device_lanes, [0])  # served by lane 0

    def test_abandoned_and_stopped_work_not_executed_with_all_lanes_busy(self):
        def handler(shared, lane, name, arguments):
            marker = arguments.get("marker")
            if marker in ("block-a", "block-b"):
                shared.gate(marker).wait(10)
            return {"content": [],
                    "structuredContent": {"name": name, "lane": lane}}

        shared = Shared(handler=handler)
        shared, stubs, thread = self.start_daemon(shared, lanes=2)
        # Fill both lanes.
        box_a, thread_a = self.call_async(
            {"name": "wait_for",
             "arguments": {"timeout_ms": 60000, "marker": "block-a"}})
        box_b, thread_b = self.call_async(
            {"name": "exec_command",
             "arguments": {"cmd": "true", "marker": "block-b"}})
        self.assertTrue(shared.wait_calls(2))
        # Queue a mutation behind full lanes, then abandon it.
        raw = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        raw.settimeout(5)
        raw.connect(str(self.sock))
        raw.sendall(json.dumps(
            {"name": "exec_command",
             "arguments": {"cmd": "true",
                           "marker": "abandoned"}}).encode() + b"\n")
        time.sleep(0.3)
        raw.close()
        time.sleep(0.3)
        shared.release_all()
        thread_a.join(10)
        thread_b.join(10)
        reply = client.daemon_request(
            {"name": "device_info", "arguments": {}}, timeout=5)
        self.assertIn("result", reply)  # queue drained past it
        markers = [args.get("marker")
                   for _l, _n, args in shared.calls]
        self.assertNotIn("abandoned", markers)

        # Same shape, but the daemon stops while work is queued.
        shared.gate("block-a").clear()
        shared.gate("block-b").clear()
        box_a, thread_a = self.call_async(
            {"name": "wait_for",
             "arguments": {"timeout_ms": 60000, "marker": "block-a"}})
        box_b, thread_b = self.call_async(
            {"name": "exec_command",
             "arguments": {"cmd": "true", "marker": "block-b"}})
        self.assertTrue(shared.wait_calls(5))
        queued_box, queued_thread = self.call_async(
            {"name": "exec_command",
             "arguments": {"cmd": "true", "marker": "stopped"}})
        time.sleep(0.3)
        stop = client.daemon_request({"command": "stop"}, timeout=5)
        self.assertTrue(stop["stopping"])
        shared.release_all()
        thread_a.join(10)
        thread_b.join(10)
        queued_thread.join(10)
        thread.join(10)
        self.assertFalse(thread.is_alive())
        self.assertIn("not executed", queued_box["reply"]["error"])
        markers = [args.get("marker")
                   for _l, _n, args in shared.calls]
        self.assertNotIn("stopped", markers)
        self.assertTrue(all(stub.closed for stub in stubs))

    def test_lanes_1_is_sequential(self):
        shared = Shared(handler=blocking_handler({"wait_for"}))
        shared, stubs, thread = self.start_daemon(shared, lanes=1)
        status = client.daemon_request({"command": "status"},
                                       timeout=5)
        self.assertEqual(status["lanes"]["total"], 1)
        long_box, long_thread = self.call_async(
            {"name": "wait_for", "arguments": {"timeout_ms": 60000}})
        self.assertTrue(shared.wait_calls(1))
        short_box, short_thread = self.call_async(
            {"name": "device_info", "arguments": {}})
        time.sleep(0.4)
        # Today's behaviour: the short call queues behind the long.
        self.assertEqual(shared.call_names(), ["wait_for"])
        shared.release_all()
        long_thread.join(10)
        short_thread.join(10)
        self.assertIn("result", long_box["reply"])
        self.assertIn("result", short_box["reply"])
        self.assertEqual(shared.call_names(),
                         ["wait_for", "device_info"])

    def test_one_client_one_thread(self):
        def handler(shared, lane, name, arguments):
            time.sleep(0.03)
            return {"content": []}

        shared = Shared(handler=handler)
        shared, stubs, thread = self.start_daemon(shared)
        calls = [{"name": "read", "arguments": {"paths": ["."]}}
                 for _ in range(8)]
        boxes = [self.call_async({"command": "batch", "calls": calls}),
                 self.call_async({"name": "device_info",
                                  "arguments": {}}),
                 self.call_async({"name": "host_overview",
                                  "arguments": {}})]
        for box, caller in boxes:
            caller.join(15)
            self.assertNotIn("error", box)
        self.assertEqual(shared.violations, [])
        self.assertGreater(shared.peak, 1)
        # A factory returning the same Client collapses the pool:
        # one Client can only ever be one lane.
        stub = LaneStub(0, Shared())
        pool = client.LanePool(lambda: stub, 4)
        self.assertEqual(pool.size, 1)
        self.assertEqual(pool.status()["total"], 1)


class TestIsLongAndEnv(unittest.TestCase):
    def test_is_long_table(self):
        self.assertTrue(client.is_long({"name": "wait_for"}))
        self.assertTrue(client.is_long({"name": "docker_control"}))
        self.assertTrue(client.is_long({"name": "unit_control"}))
        self.assertTrue(client.is_long({"name": "lsp_diagnostics"}))
        self.assertTrue(client.is_long({"name": "lsp_navigate"}))
        self.assertTrue(client.is_long({"name": "lsp_rename"}))
        self.assertFalse(client.is_long({"name": "lsp_status"}))
        self.assertTrue(client.is_long(
            {"name": "exec_command",
             "arguments": {"yield_time_ms": 10001}}))
        self.assertFalse(client.is_long(
            {"name": "exec_command",
             "arguments": {"yield_time_ms": 10000}}))
        self.assertTrue(client.is_long(
            {"name": "write_stdin",
             "arguments": {"yield_time_ms": 30000}}))
        self.assertFalse(client.is_long({"name": "read"}))
        self.assertFalse(client.is_long({"command": "list-tools"}))
        self.assertFalse(client.is_long({"command": "status"}))
        batch = {"command": "batch",
                 "calls": [{"name": "read"}] * 8}
        self.assertFalse(client.is_long(batch))
        batch["calls"] = [{"name": "read"}] * 9
        self.assertTrue(client.is_long(batch))
        batch["calls"] = [{"name": "read"}, {"name": "wait_for"}]
        self.assertTrue(client.is_long(batch))
        self.assertFalse(client.is_long(None))
        self.assertFalse(client.is_long({"name": "exec_command",
                                         "arguments": {
                                             "yield_time_ms": True}}))

    def test_lane_count_from_env(self):
        self.assertEqual(client.lane_count_from_env({}), 8)
        self.assertEqual(
            client.lane_count_from_env({"MCP_LANES": "1"}), 1)
        self.assertEqual(
            client.lane_count_from_env({"MCP_LANES": "8"}), 8)
        self.assertEqual(
            client.lane_count_from_env({"MCP_LANES": "99"}), 8)
        self.assertEqual(
            client.lane_count_from_env({"MCP_LANES": "0"}), 1)
        self.assertEqual(
            client.lane_count_from_env({"MCP_LANES": "x"}), 8)
        self.assertEqual(client.DAEMON_PROTOCOL_VERSION, 4)
        self.assertEqual(client.DAEMON_PROTOCOL, 4)
        for excluded in ("http_probe", "view_image", "wait_for",
                         "lsp_diagnostics", "lsp_rename"):
            self.assertNotIn(excluded, client.PARALLEL_SAFE_TOOLS)
        for included in ("lsp_status", "lsp_navigate"):
            self.assertIn(included, client.PARALLEL_SAFE_TOOLS)


def make_headers(pairs):
    msg = email.message.Message()
    for key, value in pairs.items():
        msg[key] = value
    return msg


class FakeResponse:
    def __init__(self, status=200, body=b"",
                 content_type="application/json", session=None):
        self.status = status
        self._buf = io.BytesIO(body)
        headers = {"Content-Type": content_type}
        if session:
            headers["Mcp-Session-Id"] = session
        self.headers = make_headers(headers)
        self.will_close = False

    def read(self, amt=-1):
        return self._buf.read(amt)

    def readline(self):
        return self._buf.readline()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def json_result(request_id, result=None, session=None):
    body = json.dumps({"jsonrpc": "2.0", "id": request_id,
                       "result": result or {}}).encode()
    return FakeResponse(200, body, session=session)


class FakeConn:
    def __init__(self, responses):
        self.responses = list(responses)
        self.requests = []
        self.closed = False
        self.request_error = None
        self.sock, self._peer = socket.socketpair()

    def set_tunnel(self, host, port, headers=None):
        self.tunnel = (host, port, headers)

    def connect(self):
        pass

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
        item = self.responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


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


class TestPoolLanes(PoolBase):
    def test_404_reinitializes_only_its_lane(self):
        conn_a = FakeConn([
            FakeResponse(404, b"session expired"),
            json_result(2, {"protocolVersion": "2025-11-25",
                            "capabilities": {"tools": {}}},
                        session="sA2"),
            FakeResponse(202, b""),
            json_result(4, {"ran": True}),
        ])
        lane_a = self.pooled_client([conn_a])
        lane_a.session = "sA1"
        conn_b = FakeConn([json_result(8, {"ran": True})])
        lane_b = self.pooled_client([conn_b])
        lane_b.session = "sB"
        lane_b.sequence = 7

        self.assertEqual(lane_a.call_tool("device_info", {}),
                         {"ran": True})
        self.assertEqual(lane_a.session, "sA2")
        # Lane B is untouched: same session, same counter, and its
        # next call still works on its own session.
        self.assertEqual(lane_b.session, "sB")
        self.assertEqual(lane_b.sequence, 7)
        self.assertEqual(lane_b.call_tool("device_info", {}),
                         {"ran": True})
        b_headers = conn_b.requests[0][3]
        self.assertEqual(b_headers.get("Mcp-session-id"), "sB")

    def test_lost_reply_retry_only_for_safe_tools(self):
        # Pooled after-send failure: a parallel-safe tool retries
        # once on a fresh (urllib) connection...
        conn = FakeConn([])
        conn.request_error = ConnectionResetError("reset")
        c = self.pooled_client([conn])
        c.opener = FakeOpener([json_result(2, {"via": "urllib"})])
        self.assertEqual(c.call_tool("read", {"paths": ["."]}),
                         {"via": "urllib"})
        self.assertEqual(len(c.opener.calls), 1)
        # ...a mutating tool never replays...
        conn = FakeConn([])
        conn.request_error = ConnectionResetError("reset")
        c = self.pooled_client([conn])
        c.opener = FakeOpener([json_result(2, {})])
        with self.assertRaises(client.McpError):
            c.call_tool("exec_command", {"cmd": "true"})
        self.assertEqual(c.opener.calls, [])
        # ...and neither does a read-only tool outside the safe
        # set (http_probe can have side effects).
        conn = FakeConn([])
        conn.request_error = ConnectionResetError("reset")
        c = self.pooled_client([conn])
        c.opener = FakeOpener([json_result(2, {})])
        with self.assertRaises(client.McpError):
            c.call_tool("http_probe", {"port": 8080})
        self.assertEqual(c.opener.calls, [])
        # Urllib path: a connection lost under a safe tool retries
        # once; under a mutation it stays outcome-unknown.
        c = client.Client(CONFIG, keepalive=False)
        c.opener = FakeOpener([ConnectionResetError("reset"),
                               json_result(2, {"via": "retry"})])
        self.assertEqual(c.call_tool("device_info", {}),
                         {"via": "retry"})
        c = client.Client(CONFIG, keepalive=False)
        c.opener = FakeOpener([ConnectionResetError("reset"),
                               json_result(2, {})])
        with self.assertRaises(client.McpError):
            c.call_tool("exec_command", {"cmd": "true"})
        self.assertEqual(len(c.opener.calls), 1)
        # A timeout is never retried, even for a safe tool.
        c = client.Client(CONFIG, keepalive=False)
        c.opener = FakeOpener([TimeoutError("slow"),
                               json_result(2, {})])
        with self.assertRaises(client.McpError):
            c.call_tool("device_info", {})
        self.assertEqual(len(c.opener.calls), 1)

    def test_pooled_deadline_covers_trickled_headers(self):
        # Headers trickle one byte at a time, always inside the
        # per-recv socket timeout; only the overall-deadline Timer
        # shutting the socket ends the call.
        conn = FakeConn([])
        stop = threading.Event()

        def trickle():
            while not stop.is_set():
                try:
                    conn._peer.sendall(b"x")
                except OSError:
                    return
                stop.wait(0.05)

        def getresponse():
            while True:
                data = conn.sock.recv(1)
                if not data:
                    raise ConnectionResetError("shutdown")

        conn.getresponse = getresponse
        c = self.pooled_client([conn])
        thread = threading.Thread(target=trickle, daemon=True)
        thread.start()
        try:
            started = time.monotonic()
            with self.assertRaises(client.McpError):
                c.send("tools/call",
                       {"name": "exec_command",
                        "arguments": {"cmd": "true"}},
                       timeout=0.3)
            elapsed = time.monotonic() - started
        finally:
            stop.set()
            thread.join(5)
        self.assertGreaterEqual(elapsed, 0.25)
        self.assertLess(elapsed, 1.5)

    def test_stale_pooled_socket_not_used_for_mutation(self):
        first = FakeConn([json_result(1, {"n": 1})])
        second = FakeConn([json_result(2, {"n": 2}),
                           json_result(3, {"n": 3}),
                           json_result(4, {"n": 4})])
        c = self.pooled_client([first, second])
        self.assertEqual(c.call_tool("device_info", {}), {"n": 1})
        # Idle 6s: a mutation connects fresh instead of reusing.
        c._pool_last_used -= client.POOL_MUTATING_MAX_IDLE_SECONDS + 1
        self.assertEqual(
            c.call_tool("exec_command", {"cmd": "true"}), {"n": 2})
        self.assertTrue(first.closed)
        self.assertEqual(len(second.requests), 1)
        self.assertEqual([s["reused"] for s in c.pool_stats],
                         [False, False])
        # Idle 6s: a parallel-safe tool still reuses (evict at 20s).
        c._pool_last_used -= client.POOL_MUTATING_MAX_IDLE_SECONDS + 1
        self.assertEqual(c.call_tool("read", {"paths": ["."]}),
                         {"n": 3})
        self.assertEqual(len(second.requests), 2)
        # Idle 4s: a mutation reuses the fresh socket.
        c._pool_last_used -= client.POOL_MUTATING_MAX_IDLE_SECONDS - 1
        self.assertEqual(
            c.call_tool("exec_command", {"cmd": "true"}), {"n": 4})
        self.assertEqual(len(second.requests), 3)
        self.assertEqual([s["reused"] for s in c.pool_stats],
                         [False, False, True, True])


class StreamStub:
    def __init__(self, delay=0.0, error=None):
        self.delay = delay
        self.error = error
        self.session = "stream-session"
        self.protocol = "2025-11-25"
        self.endpoint = CONFIG["endpoint"]
        self.provider = CONFIG["provider"]
        self.host = CONFIG["host"]
        self.closed = False
        self.opener = self

    def initialize(self, timeout=None):
        pass

    def open(self, request, timeout=None):
        if self.error is not None:
            raise self.error
        stub = self

        class Response:
            status = 200

            def readline(self):
                if stub.delay:
                    time.sleep(stub.delay)
                return b": ok\n"

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

        return Response()

    def close(self):
        self.closed = True


class TestProbes(PoolBase):
    def test_probe_stream_detects_buffering_proxy(self):
        # Unbuffered: ": ok" arrives at once.
        out = io.StringIO()
        with redirect_stdout(out):
            code = client.probe_stream(
                CONFIG, pass_seconds=0.5, give_up_seconds=2,
                client_factory=lambda: StreamStub(delay=0.0))
        self.assertEqual(code, 0)
        doc = json.loads(out.getvalue())
        self.assertTrue(doc["ok"])
        self.assertTrue(doc["first_line_is_ok"])
        self.assertLess(doc["first_line_ms"], 500)
        self.assertNotIn("stream-session", out.getvalue())
        self.assertNotIn("secret-test-value", out.getvalue())
        # Buffering proxy: the line is held past the pass line.
        out = io.StringIO()
        with redirect_stdout(out):
            code = client.probe_stream(
                CONFIG, pass_seconds=0.1, give_up_seconds=2,
                client_factory=lambda: StreamStub(delay=0.4))
        self.assertEqual(code, 1)
        doc = json.loads(out.getvalue())
        self.assertFalse(doc["ok"])
        self.assertTrue(doc["first_line_is_ok"])
        self.assertGreaterEqual(doc["first_line_ms"], 350)
        # Nothing arrives: give-up surfaces as a failure verdict.
        out = io.StringIO()
        with redirect_stdout(out):
            code = client.probe_stream(
                CONFIG, pass_seconds=0.1, give_up_seconds=0.2,
                client_factory=lambda: StreamStub(
                    error=TimeoutError("held")))
        self.assertEqual(code, 1)
        self.assertFalse(json.loads(out.getvalue())["ok"])

    def test_probe_latency_measures_parallel_speedup(self):
        def handler(shared, lane, name, arguments):
            time.sleep(0.02)
            return {"content": []}

        shared = Shared(handler=handler)
        stubs = []

        def factory():
            stub = LaneStub(len(stubs), shared)
            stubs.append(stub)
            return stub

        out = io.StringIO()
        with redirect_stdout(out):
            code = client.probe_latency(CONFIG, calls=5,
                                        client_factory=factory,
                                        lanes=4)
        self.assertEqual(code, 0)
        doc = json.loads(out.getvalue())
        self.assertTrue(doc["ok"])
        self.assertGreaterEqual(doc["device_info_p50_ms"], 15)
        self.assertGreaterEqual(doc["device_info_p95_ms"],
                                doc["device_info_p50_ms"])
        self.assertGreaterEqual(doc["read_sequential_wall_ms"], 140)
        self.assertLess(doc["read_parallel_wall_ms"],
                        doc["read_sequential_wall_ms"])
        self.assertEqual(doc["parallel_workers"], 3)
        self.assertGreater(doc["speedup"], 1.5)
        self.assertEqual(shared.violations, [])


class TestInstallerPrev(unittest.TestCase):
    def test_installer_keeps_prev(self):
        with tempfile.TemporaryDirectory() as tmp:
            dest = pathlib.Path(tmp) / "connector"
            (dest / "bin").mkdir(parents=True)
            old_client = b"# old client\n"
            old_connector = b'{"old": true}\n'
            (dest / "bin" / "client.py").write_bytes(old_client)
            (dest / "connector.json").write_bytes(old_connector)
            out = io.StringIO()
            with mock.patch.object(install_client, "_stop_daemon"):
                changed = install_client.install(
                    dest, "custom.u1b_test",
                    "https://node.tail1d4696.ts.net/mcp",
                    tools=["device_info"], out=out)
            self.assertEqual(len(changed), 2)
            # The previous pair is kept, with install modes.
            self.assertEqual(
                (dest / "bin" / "client.py.prev").read_bytes(),
                old_client)
            self.assertEqual(
                (dest / "connector.json.prev").read_bytes(),
                old_connector)
            self.assertEqual(
                stat.S_IMODE(os.stat(
                    dest / "bin" / "client.py.prev").st_mode), 0o755)
            self.assertEqual(
                stat.S_IMODE(os.stat(
                    dest / "connector.json.prev").st_mode), 0o644)
            # Live files are the new pair.
            self.assertNotEqual(
                (dest / "bin" / "client.py").read_bytes(), old_client)
            doc = json.loads((dest / "connector.json").read_text())
            self.assertEqual(doc["tools"], ["device_info"])
            # Reinstalling unchanged keeps the rollback pair as is.
            with mock.patch.object(install_client, "_stop_daemon"):
                changed = install_client.install(
                    dest, "custom.u1b_test",
                    "https://node.tail1d4696.ts.net/mcp",
                    tools=["device_info"], out=io.StringIO())
            self.assertEqual(changed, [])
            self.assertEqual(
                (dest / "bin" / "client.py.prev").read_bytes(),
                old_client)
            # A dry run writes neither live files nor .prev copies.
            live_before = (dest / "connector.json").read_bytes()
            with mock.patch.object(install_client, "_stop_daemon"):
                install_client.install(
                    dest, "custom.u1b_test",
                    "https://node.tail1d4696.ts.net/mcp",
                    tools=["device_info", "read"], dry_run=True,
                    out=io.StringIO())
            self.assertEqual((dest / "connector.json").read_bytes(),
                             live_before)
            self.assertEqual(
                (dest / "connector.json.prev").read_bytes(),
                old_connector)


class TestReserveComposition(DaemonBase):
    """M1: reserve lane survives batch + long + short composition."""

    def _handler(self):
        def handler(shared, lane, name, arguments):
            if name in ("read", "wait_for"):
                shared.gate(name).wait(10)
            return {"content": [],
                    "structuredContent": {"name": name, "lane": lane}}
        return handler

    def _stop(self, shared, thread):
        shared.release_all()
        client.daemon_request({"command": "stop"}, timeout=5)
        thread.join(10)
        self.assertFalse(thread.is_alive())

    def test_parallel_batch_plus_wait_leaves_reserve(self):
        # B2/B2b shape, both orders, 9-call and 8-call batches.
        for count in (9, 8):
            shared = Shared(handler=self._handler())
            shared, stubs, thread = self.start_daemon(shared, lanes=4)
            calls = [{"name": "read",
                      "arguments": {"paths": ["."], "marker": i}}
                     for i in range(count)]
            batch_box, batch_thread = self.call_async(
                {"command": "batch", "calls": calls})
            # Primary + 2 extra workers, all counted long; the
            # fourth lane stays free as the reserve.
            self.assertTrue(shared.wait_calls(3))
            time.sleep(0.3)
            self.assertEqual(len(shared.calls), 3)
            wait_box, wait_thread = self.call_async(
                {"name": "wait_for",
                 "arguments": {"timeout_ms": 60000}})
            time.sleep(0.4)
            # wait_for queues on the long cap instead of taking
            # the reserve lane.
            self.assertNotIn("wait_for", shared.call_names())
            status = client.daemon_request(
                {"command": "status"}, timeout=5)
            self.assertEqual(status["lanes"]["busy"], 3)
            self.assertEqual(status["lanes"]["long_busy"], 3)
            started = time.monotonic()
            reply = client.daemon_request(
                {"name": "device_info", "arguments": {}}, timeout=5)
            self.assertLess(time.monotonic() - started, 2)
            self.assertIn("result", reply)
            # Pre-create the wait_for gate: its handler has not
            # started yet, so release_all would not see it.
            shared.gate("wait_for")
            shared.release_all()
            batch_thread.join(10)
            wait_thread.join(10)
            self.assertFalse(batch_thread.is_alive())
            self.assertFalse(wait_thread.is_alive())
            self.assertEqual(len(batch_box["reply"]["results"]),
                             count)
            self.assertIn("result", wait_box["reply"])
            self._stop(shared, thread)

    def test_wait_first_then_parallel_batch_leaves_reserve(self):
        shared = Shared(handler=self._handler())
        shared, stubs, thread = self.start_daemon(shared, lanes=4)
        wait_box, wait_thread = self.call_async(
            {"name": "wait_for", "arguments": {"timeout_ms": 60000}})
        self.assertTrue(shared.wait_calls(1))
        calls = [{"name": "read",
                  "arguments": {"paths": ["."], "marker": i}}
                 for i in range(8)]
        batch_box, batch_thread = self.call_async(
            {"command": "batch", "calls": calls})
        # wait (long) + batch primary + 1 extra = long cap 3;
        # a second extra would fill the reserve, so only 2 reads
        # start.
        self.assertTrue(shared.wait_calls(3))
        time.sleep(0.3)
        self.assertEqual(shared.call_names().count("read"), 2)
        status = client.daemon_request({"command": "status"},
                                       timeout=5)
        self.assertEqual(status["lanes"]["busy"], 3)
        self.assertEqual(status["lanes"]["long_busy"], 3)
        reply = client.daemon_request(
            {"name": "device_info", "arguments": {}}, timeout=5)
        self.assertIn("result", reply)
        shared.release_all()
        batch_thread.join(10)
        wait_thread.join(10)
        self.assertEqual(len(batch_box["reply"]["results"]), 8)
        self.assertIn("result", wait_box["reply"])
        self._stop(shared, thread)

    def test_payload_lease_is_long(self):
        reads = [{"name": "read", "arguments": {}}] * 8
        self.assertFalse(client.is_long(
            {"command": "batch", "calls": reads}))
        self.assertTrue(client.payload_lease_is_long(
            {"command": "batch", "calls": reads}))
        self.assertFalse(client.payload_lease_is_long(
            {"command": "batch", "calls": reads,
             "fail_fast": True}))
        self.assertFalse(client.payload_lease_is_long(
            {"command": "batch",
             "calls": [{"name": "read"}, {"name": "exec_command"}]}))
        self.assertFalse(client.payload_lease_is_long(
            {"command": "batch", "calls": [{"nope": 1}, None]}))
        self.assertTrue(client.payload_lease_is_long(
            {"name": "wait_for", "arguments": {}}))


class TestLanePoolReserve(unittest.TestCase):
    """M1: usable-lane reserve counting and waiter fairness."""

    def make_pool(self, size=4, ready=(), cold=(), busy=()):
        shared = Shared()
        stubs = []

        def factory():
            stub = LaneStub(len(stubs), shared)
            stubs.append(stub)
            return stub

        pool = client.LanePool(factory, size)
        for lane in pool._lanes:
            lane.ready = lane.index in ready
            if lane.index in cold:
                lane.cold_until = time.monotonic() + 60
            lane.busy = lane.index in busy
        return pool

    def test_cold_lane_is_not_the_reserve(self):
        # B3 shape: two ready idle lanes, one cold init-failed,
        # one busy. First extra takes a ready lane; the second
        # must not take the last ready lane leaving only the
        # cold lane as "reserve".
        pool = self.make_pool(ready={0, 1}, cold={2}, busy={3})
        extra = pool.try_lease_extra()
        self.assertIsNotNone(extra)
        self.assertIn(extra.index, (0, 1))
        self.assertIsNone(pool.try_lease_extra())
        free_ready = [lane for lane in pool._lanes
                      if lane.ready and not lane.busy]
        self.assertEqual(len(free_ready), 1)
        pool.release(extra)

    def test_keepalive_never_takes_last_ready_lane(self):
        # B4 shape: one ready idle lane plus cold lanes; the
        # ready-only keepalive lease must leave it for short
        # calls.
        pool = self.make_pool(ready={0}, cold={1, 2}, busy={3})
        self.assertIsNone(pool.try_lease_extra(
            leave_one_free=True, ready_only=True))
        self.assertFalse(pool._lanes[0].busy)
        # With two ready idle lanes it may take one.
        pool = self.make_pool(ready={0, 1}, cold={2}, busy={3})
        lane = pool.try_lease_extra(leave_one_free=True,
                                    ready_only=True)
        self.assertIsNotNone(lane)
        pool.release(lane)

    def test_long_lease_yields_last_lane_to_short_waiter(self):
        # Deterministic guard check (B6): with a short waiter
        # queued, a long pick must not take the last usable lane.
        pool = self.make_pool(size=2, ready={0, 1}, busy={1})
        pool._short_waiters = 1
        with pool._cond:
            self.assertIsNone(pool._pick_locked(True))
            lane = pool._pick_locked(False)
        self.assertEqual(lane.index, 0)
        pool.release(lane)
        pool._short_waiters = 0

        # Behavioural shape: both lanes busy, short waiter queued,
        # a lane frees and a long lease arrives; the short waiter
        # gets the lane and the long lease waits for the next.
        pool = self.make_pool(size=2, ready={0, 1})
        first = pool.lease(False)
        second = pool.lease(False)
        boxes = {}

        def lease_into(key, long):
            try:
                boxes[key] = pool.lease(long)
            except Exception as error:  # surfaced by assertions
                boxes[key] = error

        short_thread = threading.Thread(
            target=lease_into, args=("short", False), daemon=True)
        short_thread.start()
        deadline = time.time() + 5
        while pool._short_waiters < 1 and time.time() < deadline:
            time.sleep(0.01)
        self.assertEqual(pool._short_waiters, 1)
        pool.release(first)
        long_thread = threading.Thread(
            target=lease_into, args=("long", True), daemon=True)
        long_thread.start()
        short_thread.join(5)
        self.assertFalse(short_thread.is_alive())
        self.assertEqual(boxes["short"].index, first.index)
        time.sleep(0.3)
        self.assertNotIn("long", boxes)
        pool.release(boxes["short"])
        long_thread.join(5)
        self.assertFalse(long_thread.is_alive())
        self.assertEqual(boxes["long"].index, first.index)
        pool.release(boxes["long"])
        pool.release(second)


class TestDeadlineBudget(PoolBase):
    """M2/M3: shared send deadline, connect deadline, stale
    session cleared before re-initialize."""

    def trickle_peer(self, conn):
        stop = threading.Event()

        def trickle():
            while not stop.is_set():
                try:
                    conn._peer.sendall(b"x")
                except OSError:
                    return
                stop.wait(0.05)

        thread = threading.Thread(target=trickle, daemon=True)
        thread.start()
        self.addCleanup(stop.set)
        return stop, thread

    def test_pooled_connect_trickle_hits_deadline(self):
        # E2 shape: CONNECT response trickles inside every
        # per-recv timeout; the watchdog armed before connect
        # ends it at the deadline and no urllib fallback is sent
        # after the budget expired.
        conn = FakeConn([])

        def connect():
            while True:
                if not conn.sock.recv(1):
                    raise ConnectionResetError("shutdown")

        conn.connect = connect
        stop, thread = self.trickle_peer(conn)
        c = self.pooled_client([conn])
        c.opener = FakeOpener([json_result(1, {"ran": True})])
        try:
            started = time.monotonic()
            with self.assertRaises(client.McpError):
                c.send("tools/call",
                       {"name": "exec_command",
                        "arguments": {"cmd": "true"}},
                       timeout=0.3)
            elapsed = time.monotonic() - started
        finally:
            stop.set()
            thread.join(5)
        self.assertGreaterEqual(elapsed, 0.25)
        self.assertLess(elapsed, 1.0)
        self.assertEqual(c.opener.calls, [])  # nothing sent late

    def test_retry_shares_send_budget(self):
        # E8 shape: safe call trickles to its pooled deadline;
        # the urllib retry gets only the remaining budget, not a
        # fresh full timeout.
        conn = FakeConn([])

        def getresponse():
            while True:
                if not conn.sock.recv(1):
                    raise ConnectionResetError("shutdown")

        conn.getresponse = getresponse
        stop, thread = self.trickle_peer(conn)
        c = self.pooled_client([conn])
        timeouts = []

        class SlowOpener:
            def open(self, request, timeout=None):
                timeouts.append(timeout)
                time.sleep(timeout or 0)
                raise TimeoutError("slow")

        c.opener = SlowOpener()
        try:
            started = time.monotonic()
            with self.assertRaises(client.McpError):
                c.send("tools/call",
                       {"name": "read",
                        "arguments": {"paths": ["."]}},
                       timeout=0.3)
            elapsed = time.monotonic() - started
        finally:
            stop.set()
            thread.join(5)
        self.assertLess(elapsed, 0.55)
        self.assertTrue(all(t < 0.15 for t in timeouts))

    def test_urllib_retry_shares_send_budget(self):
        c = client.Client(CONFIG, keepalive=False)
        timeouts = []

        class FlakyOpener:
            def open(self, request, timeout=None):
                timeouts.append(timeout)
                if len(timeouts) == 1:
                    time.sleep(0.2)
                    raise ConnectionResetError("reset")
                return json_result(2, {"via": "retry"})

        c.opener = FlakyOpener()
        started = time.monotonic()
        result = c.send("tools/call",
                        {"name": "device_info", "arguments": {}},
                        timeout=0.3)
        elapsed = time.monotonic() - started
        self.assertEqual(result, {"via": "retry"})
        self.assertLess(elapsed, 0.45)
        self.assertEqual(len(timeouts), 2)
        self.assertLess(timeouts[1], 0.15)
        self.assertGreater(timeouts[1], 0)

    def test_initialize_leg_shares_budget(self):
        # E9 shape: pooled initialize fails after consuming most
        # of the leg cap; its urllib retry gets the remainder.
        # The notification leg is a separate send with its own
        # cap, so it still gets the full leg timeout.
        conn = FakeConn([])

        def request(method, path, body=None, headers=None):
            time.sleep(0.2)
            raise ConnectionResetError("reset")

        conn.request = request
        c = self.pooled_client([conn])
        c.opener = FakeOpener([
            json_result(2, {"protocolVersion": "2025-11-25",
                            "capabilities": {"tools": {}}},
                        session="s2"),
            FakeResponse(202, b""),
        ])
        c.initialize(timeout=0.3)
        self.assertEqual(c.session, "s2")
        timeouts = [timeout for _req, timeout in c.opener.calls]
        self.assertEqual(len(timeouts), 2)
        self.assertLess(timeouts[0], 0.15)
        self.assertGreater(timeouts[1], 0.2)

    def test_urllib_sse_trickle_hits_deadline(self):
        # E3 shape: SSE comments trickle inside every per-recv
        # timeout on the urllib path; the body-read watchdog ends
        # the call at the overall deadline.
        sock, peer = socket.socketpair()
        self.addCleanup(sock.close)
        self.addCleanup(peer.close)
        stop = threading.Event()

        def trickle():
            while not stop.is_set():
                try:
                    peer.sendall(b": x\n")
                except OSError:
                    return
                stop.wait(0.05)

        thread = threading.Thread(target=trickle, daemon=True)
        thread.start()
        self.addCleanup(stop.set)

        class Obj:
            pass

        class TrickleResponse:
            status = 200
            headers = make_headers(
                {"Content-Type": "text/event-stream"})
            fp = Obj()

            def readline(self):
                while True:
                    if not sock.recv(1):
                        raise ConnectionResetError("shutdown")

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

        TrickleResponse.fp.raw = Obj()
        TrickleResponse.fp.raw._sock = sock
        c = client.Client(CONFIG, keepalive=False)
        c.opener = FakeOpener([TrickleResponse()])
        try:
            started = time.monotonic()
            with self.assertRaises(client.McpError):
                c.send("tools/call",
                       {"name": "read",
                        "arguments": {"paths": ["."]}},
                       timeout=0.3)
            elapsed = time.monotonic() - started
        finally:
            stop.set()
            thread.join(5)
        self.assertGreaterEqual(elapsed, 0.25)
        self.assertLess(elapsed, 1.0)
        self.assertEqual(len(c.opener.calls), 1)  # no late retry

    def test_reinitialize_clears_stale_session(self):
        # F6 shape: initialize adopts s2, notification leg fails,
        # the next initialize must send no session header.
        c = client.Client(CONFIG, keepalive=False)
        c.session = "s1"
        c.opener = FakeOpener([
            json_result(1, {"protocolVersion": "2025-11-25",
                            "capabilities": {"tools": {}}},
                        session="s2"),
            FakeResponse(500, b""),
            json_result(3, {"protocolVersion": "2025-11-25",
                            "capabilities": {"tools": {}}},
                        session="s3"),
            FakeResponse(202, b""),
        ])
        with self.assertRaises(client.McpError):
            c.initialize(timeout=5)
        self.assertEqual(c.session, "s2")  # adopted, then failed
        c.initialize(timeout=5)
        self.assertEqual(c.session, "s3")
        requests = [req for req, _timeout in c.opener.calls]
        self.assertIsNone(
            requests[0].get_header("Mcp-session-id"))
        self.assertEqual(
            requests[1].get_header("Mcp-session-id"), "s2")
        self.assertIsNone(
            requests[2].get_header("Mcp-session-id"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
