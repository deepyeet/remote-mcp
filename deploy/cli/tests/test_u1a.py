"""U1A-core CLI layer: subprocess timeouts above daemon/tool layers,
single fail-fast batch, timeout table mirror vs client.py."""
import importlib.util
import io
import json
import os
import subprocess
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_t0a import T0aBase, fake_result, mcp  # noqa: E402
import mcp_lib  # noqa: E402
import mcp_wait  # noqa: E402

CLIENT_PY = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__)))), "client.py")
spec = importlib.util.spec_from_file_location("u1a_client", CLIENT_PY)
u1a_client = importlib.util.module_from_spec(spec)
spec.loader.exec_module(u1a_client)


class TestTimeoutMirror(unittest.TestCase):
    def test_tables_identical(self):
        self.assertEqual(mcp_lib.TOOL_TIMEOUTS,
                         u1a_client.TOOL_TIMEOUTS)
        self.assertEqual(mcp_lib.DEFAULT_TOOL_TIMEOUT,
                         u1a_client.DEFAULT_TOOL_TIMEOUT)
        self.assertEqual(mcp_lib.DAEMON_QUEUE_ALLOWANCE,
                         u1a_client.DAEMON_QUEUE_ALLOWANCE)
        samples = [
            ("wait_for", {"timeout_ms": 120000}),
            ("wait_for", {"timeout_ms": 60000}),
            ("wait_for", {}),
            ("docker_control", {"timeout_seconds": 120}),
            ("docker_control", {}),
            ("unit_control", {}),
            ("exec_command", {"yield_time_ms": 30000}),
            ("write_stdin", {"yield_time_ms": 30000}),
            ("http_probe", {"timeout_ms": 30000}),
            ("search", {}),
            ("read", {}),
        ]
        for name, args in samples:
            self.assertEqual(mcp_lib.tool_timeout(name, args),
                             u1a_client.tool_timeout(name, args),
                             name)

    def test_cli_layer_above_daemon_layer(self):
        for name, args in (("wait_for", {"timeout_ms": 120000}),
                           ("docker_control",
                            {"timeout_seconds": 120})):
            daemon = u1a_client.daemon_timeout_for_payload(
                {"name": name, "arguments": args})
            self.assertGreater(mcp_lib.cli_call_timeout(name, args),
                               daemon)
        self.assertGreater(mcp_lib.cli_list_timeout(), 45)


class TestCliTimeouts(T0aBase):
    def test_wait_slice_60s_and_subprocess_timeout(self):
        code, out, err, fake = self.run_main(
            ["vm", "wait", "unit", "x.service", "-t", "90"],
            [fake_result({"matched": True, "elapsed_ms": 1})])
        self.assertEqual(code, 0)
        args = json.loads(fake.calls[0]["input"])
        self.assertEqual(args["timeout_ms"], 60000)
        # subprocess budget covers 60s slice + queue + cold start
        self.assertGreater(fake.calls[0]["timeout"], 75 + 180)

    def test_docker_control_subprocess_timeout(self):
        code, out, err, fake = self.run_main(
            ["vm", "docker_control",
             '{"container":"c","action":"stop",'
             '"timeout_seconds":120}'],
            [fake_result({"ok": True})])
        self.assertEqual(code, 0)
        self.assertGreater(fake.calls[0]["timeout"], 165 + 180)

    def test_batch_subprocess_timeout_sums_calls(self):
        batch = [{"name": "wait_for",
                  "result": fake_result({"matched": True})},
                 {"name": "unit_control",
                  "result": fake_result({"ok": True})}]
        code, out, err, fake = self.run_main(
            ["vm", "b"], [batch],
            stdin='wait_for {"timeout_ms":120000}\nunit_control {}\n')
        self.assertEqual(code, 0)
        self.assertGreater(fake.calls[0]["timeout"], 135 + 75 + 180)
        self.assertNotIn("--fail-fast", fake.calls[0]["argv"])

    def test_tools_subprocess_timeout(self):
        code, out, err, fake = self.run_main(
            ["vm", "tools"],
            [{"tools": [{"name": "device_info"}]}])
        self.assertEqual(code, 0)
        self.assertIn("device_info", out)
        self.assertIsNotNone(fake.calls[0]["timeout"])
        self.assertGreater(fake.calls[0]["timeout"], 45)

    def test_slice_defaults(self):
        self.assertEqual(mcp_wait.DEFAULT_SLICE_MS, 60000)
        self.assertEqual(mcp_wait.MAX_SLICE_MS, 120000)

    def test_subprocess_timeout_is_outcome_unknown_not_traceback(self):
        # B1: subprocess.TimeoutExpired must surface as a clean
        # outcome-unknown ToolError (daemon may still execute),
        # never an unhandled traceback, on call/batch/tools paths.
        def expire(argv, **kwargs):
            raise subprocess.TimeoutExpired(argv, kwargs.get("timeout"))

        for argv, stdin in (
                (["vm", "exec_command", '{"cmd":"true"}'], ""),
                (["vm", "b"], 'device_info {}\n'),
                (["vm", "tools"], "")):
            with mock.patch.object(mcp.subprocess, "run", expire), \
                    mock.patch.object(sys, "stdin",
                                      io.StringIO(stdin)):
                with self.assertRaises(mcp.ToolError) as ctx:
                    mcp.main(argv)
            self.assertIn("outcome unknown", ctx.exception.text)
            self.assertIn("not replayed", ctx.exception.text)


if __name__ == "__main__":
    unittest.main()
