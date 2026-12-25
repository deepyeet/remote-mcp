"""U3a: output offsets in the client retry rule and the CLI."""
import importlib.util
import json
import os
import socket
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

CLIENT_PY = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__)))), "client.py")
spec = importlib.util.spec_from_file_location("u3a_client", CLIENT_PY)
client = importlib.util.module_from_spec(spec)
spec.loader.exec_module(client)


def poll(**args):
    return {"name": "write_stdin",
            "arguments": {"session_id": "s", "since_offset": 0, **args}}


class TestClientRetryRule(unittest.TestCase):
    def test_idempotent_poll_is_not_mutating(self):
        for payload in (
                poll(),
                poll(since_offset=4096, coalesce_ms=2000,
                     yield_time_ms=30000, max_output_bytes=262144,
                     clean_ansi=True, output_mode="tail",
                     wait_for_exit=True, _ack=True),
                poll(chars="", signal="", close_stdin=False, rows=0, cols=0)):
            self.assertFalse(client._payload_is_mutating(payload), payload)

    def test_anything_else_stays_mutating(self):
        for payload in (
                poll(chars="y\n"), poll(signal="INT"),
                poll(close_stdin=True), poll(rows=30, cols=80),
                poll(since_offset=None), poll(since_offset=True),
                poll(since_offset="0"), poll(since_offset=-1),
                poll(future_action=1),
                {"name": "write_stdin", "arguments": {"session_id": "s"}},
                {"name": "exec_command", "arguments": {"since_offset": 0}},
                {"name": "write_stdin"},
                {"command": "batch", "calls": [poll()]}):
            self.assertTrue(client._payload_is_mutating(payload), payload)

    def test_lost_daemon_reply(self):
        """A poll falls back to a direct call; input never does."""
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "d.sock"
            server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self.addCleanup(server.close)
            server.bind(str(path))
            server.listen(4)

            def hang_up():
                for _ in range(2):
                    conn, _ = server.accept()
                    conn.recv(65536)
                    conn.close()

            thread = threading.Thread(target=hang_up, daemon=True)
            thread.start()
            with mock.patch.object(client, "DAEMON_SOCK", path):
                self.assertIsNone(client.daemon_request(poll(), timeout=5))
                with self.assertRaises(client.McpError):
                    client.daemon_request(poll(chars="y"), timeout=5)
            thread.join(timeout=5)


if __name__ == "__main__":
    unittest.main()
