"""U3a: output offsets in the client retry rule and the CLI."""
import importlib.util
import io
import json
import os
import random
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_t0a import T0aBase, fake_result, mcp  # noqa: E402
import mcp_shortcuts  # noqa: E402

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


# How one client.py invocation can fail to answer.
TIMEOUT, DEAD = "timeout", "dead"


def result(output="", offset=0, running=False, **extra):
    """A server result for output starting at byte offset."""
    sc = {"session_id": "sid", "output": output, "offset": offset,
          "next_offset": offset + len(output.encode()), "running": running,
          "has_more_output": False, "dropped_bytes": 0}
    if not running:
        sc["exit_code"] = 0
    sc.update(extra)
    return fake_result(sc)


def old_result(output="", running=False, **extra):
    sc = result(output, running=running, **extra)["structuredContent"]
    del sc["offset"], sc["next_offset"]
    return fake_result(sc)


class Server:
    """Stands in for subprocess.run. handler(tool, args) returns a result,
    TIMEOUT, DEAD, or raises."""

    def __init__(self, handler):
        self.handler = handler
        self.calls = []

    def __call__(self, argv, input=None, capture_output=True, text=True,
                 timeout=None):
        tool, args = argv[argv.index("--name") + 1], json.loads(input)
        self.calls.append((tool, args))
        reply = self.handler(tool, args)
        if reply == TIMEOUT:
            raise subprocess.TimeoutExpired(argv, timeout)
        if reply == DEAD:
            return subprocess.CompletedProcess(
                argv, 1, "", "error: connection reset\n")
        return subprocess.CompletedProcess(
            argv, 1 if reply.get("isError") else 0, json.dumps(reply), "")

    def of(self, tool):
        return [args for name, args in self.calls if name == tool]


def script(*replies):
    queue = list(replies)

    def handler(tool, args):
        reply = queue.pop(0)
        if isinstance(reply, BaseException):
            raise reply
        return reply(args) if callable(reply) else reply
    return handler


class StreamBase(T0aBase):
    def setUp(self):
        super().setUp()
        os.environ.pop("MCP_STREAM", None)

    def run_cli(self, argv, handler):
        server = Server(handler)
        out, err = io.StringIO(), io.StringIO()
        self.sleeps = []
        with mock.patch.object(mcp.subprocess, "run", server), \
                mock.patch.object(mcp.time, "sleep", self.sleeps.append), \
                redirect_stdout(out), redirect_stderr(err):
            try:
                code = mcp.main(argv)
            except SystemExit as exc:
                code = exc.code
            except KeyboardInterrupt as exc:
                # __main__ turns an interrupt escaping main into 130/143.
                code = mcp.interrupt_status(exc)
            except mcp.ToolError as exc:
                print(exc.text, file=sys.stderr)
                code = 1
        return code, out.getvalue(), err.getvalue(), server


class TestExecStream(StreamBase):
    def test_streams_by_offset(self):
        code, out, err, server = self.run_cli(
            ["vm", "x", "make"], script(
                result("one\n", running=True),
                result("two\n", 4, running=True),
                result("three\n", 8, exit_code=3)))
        self.assertEqual((code, out), (3, "one\ntwo\nthree\n"))
        first = server.of("exec_command")[0]
        self.assertRegex(first["request_id"], r"^[0-9a-f]{32}$")
        self.assertEqual(first["yield_time_ms"], 700)
        self.assertEqual(
            [(p["since_offset"], p["yield_time_ms"], p["coalesce_ms"])
             for p in server.of("write_stdin")],
            [(4, 15000, 250), (8, 15000, 250)])
        self.assertNotIn("wait_for_exit", server.of("write_stdin")[0])
        self.assertIn("[running; resume: vm attach sid]\n", err)
        self.assertIn("[exit 3]", err)

    def test_short_command_is_one_call(self):
        code, out, err, server = self.run_cli(
            ["pi", "x", "true"], script(result("ok\n")))
        self.assertEqual((code, out, err), (0, "ok\n", ""))
        self.assertEqual(len(server.calls), 1)

    def test_poll_retries_same_offset(self):
        code, out, err, server = self.run_cli(
            ["vm", "x", "make"], script(
                result("abc", running=True), DEAD, TIMEOUT,
                result("def", 3)))
        self.assertEqual((code, out), (0, "abcdef"))
        polls = server.of("write_stdin")
        self.assertEqual([p["since_offset"] for p in polls], [3, 3, 3])
        self.assertEqual(polls[0], polls[2])
        self.assertEqual(self.sleeps, [1, 2])

        code, out, err, server = self.run_cli(
            ["vm", "x", "make"], script(
                result("abc", running=True), *[DEAD] * 5))
        self.assertEqual((code, out), (1, "abc"))
        self.assertEqual(self.sleeps, [1, 2, 4, 8])
        self.assertEqual(len(server.of("write_stdin")), 5)
        self.assertIn("resume: vm attach sid --from 3]", err)

    def test_tool_error_is_not_retried(self):
        code, _, err, server = self.run_cli(
            ["vm", "x", "make"], script(
                result("abc", running=True),
                fake_result(content=[{"type": "text", "text": "unknown "
                            "session for this principal"}], is_error=True)))
        self.assertEqual(code, 1)
        self.assertEqual(len(server.of("write_stdin")), 1)
        self.assertEqual(self.sleeps, [])
        self.assertIn("expired (30 minutes after exit) or the server "
                      "restarted", err)

    def test_first_call_lost_never_resends(self):
        for failure in (TIMEOUT, DEAD):
            listing = fake_result({"sessions": [], "server_started_at": "T"})
            code, out, _, server = self.run_cli(
                ["vm", "x", "deploy"],
                script(failure, listing, listing, listing))
            self.assertEqual((code, out), (1, ""))
            self.assertEqual([name for name, _ in server.calls],
                             ["exec_command"] + ["list_processes"] * 3)
            self.assertEqual(self.sleeps, [1, 3, 6])

    def test_recovers_by_request_id(self):
        sent = {}

        def lose(args):
            sent.update(args)
            return DEAD

        def listing(args):
            return fake_result({"server_started_at": "T", "sessions": [
                {"session_id": "other", "request_id": "x", "running": True},
                {"session_id": "sid", "request_id": sent["request_id"],
                 "running": True}]})

        code, out, err, server = self.run_cli(
            ["vm", "x", "make"],
            script(lose, DEAD, listing, result("all of it\n", exit_code=4)))
        self.assertEqual((code, out), (4, "all of it\n"))
        self.assertEqual(len(server.of("exec_command")), 1)
        self.assertEqual(server.of("write_stdin")[0]["since_offset"], 0)
        self.assertEqual(self.sleeps, [1, 3])
        self.assertIn("resume: vm attach sid]", err)

    def test_unknown_outcome_message(self):
        listing = fake_result({
            "sessions": [], "server_started_at": "2026-12-25T10:00:00Z"})
        code, _, err, _ = self.run_cli(
            ["vm", "x", "deploy"],
            script(TIMEOUT, listing, listing, listing))
        self.assertEqual(code, 1)
        self.assertIn(
            "outcome unknown: juju-vm has no session for this command "
            "(server started 2026-12-25T10:00:00Z). It may have run; check "
            "its effects before running it again.\n", err)
        # Nothing answered, or a server without request_id in its listing:
        # do not claim there is no session.
        _, _, err, _ = self.run_cli(
            ["pi", "x", "deploy"], script(DEAD, DEAD, DEAD, DEAD))
        self.assertIn("outcome unknown: could not reach pi", err)
        old = fake_result({"sessions": [{"session_id": "s"}]})
        _, _, err, _ = self.run_cli(
            ["vm", "x", "deploy"], script(DEAD, old, old, old))
        self.assertIn("older server", err)
        self.assertNotIn("has no session", err)

    def test_old_server_fallback(self):
        code, out, err, server = self.run_cli(
            ["vm", "x", "make"], script(
                old_result("a", running=True),
                old_result("b", running=True),
                old_result("c", exit_code=2)))
        self.assertEqual((code, out), (2, "abc"))
        for poll_args in server.of("write_stdin"):
            self.assertEqual(poll_args, {
                "session_id": "sid", "yield_time_ms": 30000,
                "wait_for_exit": True, "max_output_bytes": 262144,
                "clean_ansi": True})
        self.assertNotIn("attach", err)

    def test_request_table_full(self):
        """The server refused the call, so sending it without a
        request_id cannot run it twice."""
        full = fake_result(content=[{"type": "text", "text": "idempotency "
                           "record capacity reached; retained keys expire"}],
                           is_error=True)
        code, out, _, server = self.run_cli(
            ["vm", "x", "true"], script(full, result("ok")))
        self.assertEqual((code, out), (0, "ok"))
        first, second = server.of("exec_command")
        del first["request_id"]
        self.assertEqual(first, second)

    def test_server_error_texts_match(self):
        """The CLI recognizes these server errors by their text. For a full
        request table it sends the command again, which is only safe because
        the server refuses before it starts anything."""
        path = Path(CLIENT_PY).parent.parent / "internal/host/process.go"
        source = path.read_text(encoding="utf-8")
        self.assertIn(f'errors.New("{mcp.UNKNOWN_SESSION}")', source)
        refusal = source.index(f'errors.New("{mcp.REQUEST_TABLE_FULL}')
        self.assertLess(refusal, source.index("startPTY(cmd)"))
        self.assertLess(refusal, source.index("cmd.Start()"))

    def test_interrupt_leaves_command_running(self):
        code, out, err, server = self.run_cli(
            ["vm", "x", "make"], script(
                result("abc", running=True), KeyboardInterrupt()))
        self.assertEqual((code, out), (130, "abc"))
        self.assertIn("resume: vm attach sid --from 3]", err)
        self.assertEqual([name for name, _ in server.calls],
                         ["exec_command", "write_stdin"])
        code, _, err, _ = self.run_cli(
            ["vm", "x", "make"], script(KeyboardInterrupt()))
        self.assertEqual(code, 130)
        self.assertRegex(err, r"check vm attach --request [0-9a-f]{32}\]")

    def test_interrupt_during_first_chunk_resumes_before_it(self):
        """B1: the first chunk is printed before pos advances past it, so
        an interrupt part-way through printing it (plain write or --cap
        feed) resumes at the chunk's offset -- 10 here, after dropped
        bytes -- not at its next_offset, which would skip unseen output."""

        def first():
            return result("abc", 10, running=True, dropped_bytes=10)
        want_err = ("[running; resume: vm attach sid]\n"
                    "[running; resume: vm attach sid --from 10]\n")

        def interrupted_print(sc, capper):
            sys.stdout.write(sc["output"][:1])
            raise mcp.Terminated

        with mock.patch.object(mcp, "print_output", interrupted_print):
            code, out, err, server = self.run_cli(
                ["vm", "x", "make"], script(first()))
        self.assertEqual((code, out, err), (143, "a", want_err))
        self.assertEqual([name for name, _ in server.calls], ["exec_command"])

        real_feed = mcp_shortcuts.Capper.feed

        def interrupted_feed(capper, text):
            real_feed(capper, text[:1])
            raise mcp.Terminated

        with mock.patch.object(mcp_shortcuts.Capper, "feed",
                               interrupted_feed):
            code, out, err, server = self.run_cli(
                ["vm", "--cap", "200", "x", "make"], script(first()))
        # finish() in the finally shows the byte that was fed.
        self.assertEqual((code, out, err), (143, "a", want_err))
        self.assertEqual([name for name, _ in server.calls], ["exec_command"])

    def test_interrupt_in_cap_finish_resumes_before_capped_output(self):
        """A second interrupt inside capper.finish() cuts the capped
        display short after pos advanced, so it reprints a resume line
        from where that display began."""

        def interrupted_finish(capper):
            sys.stdout.write("a")
            raise mcp.Terminated

        with mock.patch.object(mcp_shortcuts.Capper, "finish",
                               interrupted_finish):
            code, out, err, _ = self.run_cli(
                ["vm", "--cap", "200", "x", "make"],
                script(result("abc", 10, dropped_bytes=10)))
        self.assertEqual((code, out), (143, "a"))
        self.assertIn("[running; resume: vm attach sid --from 10]\n", err)
        self.assertNotIn("--from 13", err)

    def test_dropped_bytes_reported(self):
        _, _, err, _ = self.run_cli(
            ["vm", "x", "make"], script(
                result("a", running=True),
                result("z", 500, dropped_bytes=499)))
        self.assertIn("[dropped_bytes=499]", err)

    def test_cap_mode_unchanged(self):
        big = "x" * (mcp_shortcuts.WIRE_CAP // 2 + 10)
        step = len(big)
        replies = [result(big, 0, running=True),
                   result(big, step, running=True),
                   result(big, 2 * step, running=True),
                   result("END\n", 3 * step)]
        code, out, err, server = self.run_cli(
            ["vm", "--cap", "200", "x", "big"], script(*replies))
        self.assertEqual(code, 0)
        self.assertLess(len(out), 1000)
        self.assertIn("END", out)
        # The output waits for the end, the handle does not.
        self.assertEqual(server.of("exec_command")[0]["yield_time_ms"], 700)
        self.assertIn("[running; resume: vm attach sid]\n", err)
        polls = server.of("write_stdin")
        for args in polls:
            self.assertTrue(args["wait_for_exit"])
            self.assertNotIn("coalesce_ms", args)
        self.assertEqual([p["since_offset"] for p in polls],
                         [step, 2 * step, 3 * step])
        self.assertEqual([p.get("output_mode") for p in polls],
                         [None, "tail", "tail"])

        for argv, env in ((["vm", "--no-stream", "x", "make"], {}),
                          (["vm", "x", "make"], {"MCP_STREAM": "0"})):
            with mock.patch.dict(os.environ, env):
                _, out, err, server = self.run_cli(argv, script(
                    result("a", running=True), result("b", 1)))
            self.assertEqual(out, "ab")
            self.assertIn("[running; resume: vm attach sid]\n", err)
            self.assertEqual(
                server.of("exec_command")[0]["yield_time_ms"], 700)
            args = server.of("write_stdin")[0]
            self.assertEqual((args["since_offset"], args["wait_for_exit"]),
                             (1, True))
            self.assertNotIn("coalesce_ms", args)

    def test_raw_is_one_plain_call(self):
        _, _, err, server = self.run_cli(
            ["vm", "--raw", "x", "make"], script(result("a", running=True)))
        args, = server.of("exec_command")
        self.assertEqual(args["yield_time_ms"], 30000)
        self.assertNotIn("request_id", args)
        self.assertEqual((len(server.calls), err), (1, ""))

    def test_waits_fit_the_daemon_lanes(self):
        """The first wait may use the lane kept for short calls; a poll,
        which can sit through a silent command, may not."""
        def is_long(tool, wait):
            return client.is_long(
                {"name": tool, "arguments": {"yield_time_ms": wait}})
        self.assertFalse(is_long("exec_command", mcp.FIRST_WAIT_MS))
        self.assertTrue(is_long("write_stdin", mcp.POLL_WAIT_MS))

    def test_coalesce_grows_with_age(self):
        self.assertEqual(
            [mcp.coalesce_ms(t) for t in (0, 9.9, 10, 59, 60, 4000)],
            [250, 250, 1000, 1000, 2000, 2000])
        clock = [0.0]

        def later(args):
            clock[0] += 12
            return result("b", 1, running=True)

        with mock.patch.object(mcp.time, "monotonic", lambda: clock[0]):
            _, _, _, server = self.run_cli(["vm", "x", "make"], script(
                result("a", running=True), later, result("c", 2)))
        self.assertEqual([p["coalesce_ms"] for p in server.of("write_stdin")],
                         [250, 1000])

    def test_slow_first_answer_prints_request_id(self):
        def slow(args):
            threading.Event().wait(0.3)
            return result("ok\n")

        with mock.patch.object(mcp, "SLOW_ANSWER_SECONDS", 0.02):
            code, out, err, server = self.run_cli(
                ["vm", "x", "true"], script(slow))
        request_id = server.of("exec_command")[0]["request_id"]
        self.assertEqual((code, out), (0, "ok\n"))
        self.assertEqual(err, "[no answer yet; if this gets cut off: vm "
                              f"attach --request {request_id}]\n")

    def test_quiet_command_is_reported(self):
        def run(argv, output, polls=40):
            clock = [0.0]

            def silent(args):
                clock[0] += 15
                return result(output, running=True)

            with mock.patch.object(mcp.time, "monotonic", lambda: clock[0]):
                return self.run_cli(argv, script(
                    result("", running=True), *[silent] * polls,
                    result("")))[2]

        notes = [f"[still running; nothing printed for {t}s]"
                 for t in (30, 60, 120, 240, 480)]
        err = run(["vm", "x", "make"], "")
        self.assertEqual(err.splitlines()[1:], notes)
        # --cap holds the output back, so there is nothing to see either.
        err = run(["vm", "--cap", "9999", "x", "make"], "tick\n")
        self.assertEqual(err.splitlines()[1:], notes)
        for argv, output in ((["vm", "x", "make"], "tick\n"),
                             (["vm", "-q", "x", "make"], "")):
            self.assertEqual(run(argv, output).splitlines(),
                             ["[running; resume: vm attach sid]"])

    def test_sigterm_prints_resume_offset(self):
        """Like Ctrl-C: say where to resume and leave the command alone."""
        with tempfile.TemporaryDirectory() as tmp:
            stub = Path(tmp) / "client.py"
            stub.write_text(
                "import json, sys, time\n"
                "args = json.load(sys.stdin)\n"
                "if 'since_offset' in args:\n"
                "    time.sleep(60)\n"
                "print(json.dumps(" + repr(result("abc", running=True))
                + "))\n")
            proc = subprocess.Popen(
                [sys.executable, mcp.__file__, "vm", "x", "make"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                env={**os.environ, "MCP_CLI_CLIENT_PY": str(stub)})
            self.addCleanup(proc.kill)
            self.assertEqual(proc.stdout.read(3), "abc")
            proc.send_signal(signal.SIGTERM)
            _, err = proc.communicate(timeout=20)
        self.assertEqual(proc.returncode, 143)
        self.assertEqual(err, "[running; resume: vm attach sid]\n"
                              "[running; resume: vm attach sid --from 3]\n")

    def test_sigterm_while_the_first_chunk_is_blocked(self):
        with tempfile.TemporaryDirectory() as tmp:
            stub = Path(tmp) / "client.py"
            stub.write_text(
                "import json, sys\n"
                "json.load(sys.stdin)\n"
                "print(json.dumps(" + repr(result("x" * 250000, running=True))
                + "))\n")
            proc = subprocess.Popen(
                [sys.executable, mcp.__file__, "vm", "x", "make"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                env={**os.environ, "MCP_CLI_CLIENT_PY": str(stub)})
            self.addCleanup(proc.kill)
            # More than a pipe holds, so the print blocks until we read on.
            self.assertEqual(os.read(proc.stdout.fileno(), 3), b"xxx")
            proc.send_signal(signal.SIGTERM)
            _, err = proc.communicate(timeout=20)
        self.assertEqual(proc.returncode, 143)
        self.assertTrue(err.endswith("resume: vm attach sid --from 0]\n"),
                        err)

    def test_no_duplicate_or_missing_output(self):
        for seed in range(200):
            rng = random.Random(seed)
            full = "".join(rng.choice(["a", "b", "\n", "é", "😀"])
                           for _ in range(rng.randrange(0, 300))).encode()
            state = {"produced": 0, "request_id": None, "failed": 0}

            def read(offset):
                state["produced"] = min(
                    len(full), state["produced"] + rng.randrange(0, 60))
                end = min(state["produced"], offset + rng.randrange(8, 80))
                while end < len(full) and full[end] & 0xC0 == 0x80:
                    end -= 1
                end = max(end, offset)
                done = state["produced"] == len(full)
                return result(full[offset:end].decode(), offset,
                              running=not done,
                              has_more_output=end < state["produced"])

            def handler(tool, args):
                if tool == "exec_command":
                    self.assertIsNone(state["request_id"], "command re-sent")
                    state["request_id"] = args["request_id"]
                    reply = read(0)
                elif tool == "list_processes":
                    reply = fake_result({"server_started_at": "T", "sessions": [
                        {"session_id": "sid", "running": True,
                         "request_id": state["request_id"]}]})
                else:
                    reply = read(args["since_offset"])
                # The server did the work; the answer may still be lost.
                if state["failed"] < 2 and rng.random() < 0.3:
                    state["failed"] += 1
                    return rng.choice([TIMEOUT, DEAD])
                state["failed"] = 0
                return reply

            code, out, err, _ = self.run_cli(["vm", "x", "make"], handler)
            self.assertEqual((seed, code, out),
                             (seed, 0, full.decode()), err)


class TestAttach(StreamBase):
    def test_attach_exit_code(self):
        code, out, err, server = self.run_cli(
            ["vm", "attach", "0123456789abcdef0123456789abcdef"], script(
                result("a", running=True), result("b", 1, exit_code=7)))
        self.assertEqual((code, out), (7, "ab"))
        self.assertIn("[exit 7]", err)
        self.assertEqual(
            [p["since_offset"] for p in server.of("write_stdin")], [0, 1])
        self.assertEqual(server.of("write_stdin")[0]["coalesce_ms"], 250)

        for argv in (["vm", "attach", "0123456789abcdef0123456789abcdef", "--from", "5"],
                     ["vm", "attach", "--from=5", "0123456789abcdef0123456789abcdef"]):
            code, out, _, server = self.run_cli(
                argv, script(result("tail", 5)))
            self.assertEqual((code, out), (0, "tail"))
            self.assertEqual(server.of("write_stdin")[0]["since_offset"], 5)

        code, _, _, _ = self.run_cli(
            ["vm", "attach", "0123456789abcdef0123456789abcdef"], script(result("", exit_code=-1)))
        self.assertEqual(code, 1)

    def test_attach_by_request_id(self):
        request_id = "0123456789abcdef0123456789abcdef"
        entry = {"session_id": "sid", "request_id": request_id,
                 "running": True}
        listing = fake_result({"server_started_at": "T", "sessions": [
            {"session_id": "other", "request_id": "x"}, entry]})
        code, out, err, server = self.run_cli(
            ["vm", "attach", "--request", request_id.upper(), "--from=2"],
            script(listing, result("c\n", 2, exit_code=5)))
        self.assertEqual((code, out), (5, "c\n"))
        self.assertIn("[running; resume: vm attach sid]\n", err)
        self.assertEqual(server.of("write_stdin")[0]["since_offset"], 2)
        self.assertEqual(self.sleeps, [])

        empty = fake_result({"server_started_at": "T", "sessions": []})
        for answers, reason in (([empty] * 3, "has no session"),
                                ([DEAD] * 3, "could not reach juju-vm"),
                                ([fake_result({"sessions": []})] * 3,
                                 "older server")):
            code, out, err, server = self.run_cli(
                ["vm", "attach", f"--request={request_id}"],
                script(*answers))
            self.assertEqual((code, out), (1, ""))
            self.assertIn("outcome unknown: ", err)
            self.assertIn(reason, err)
            self.assertEqual({name for name, _ in server.calls},
                             {"list_processes"})
        for argv in (["--request"], ["--request", "abc"],
                     ["--request="], [request_id, "--request", request_id],
                     [""]):
            with self.assertRaises(mcp.CliError):
                self.run_cli(["vm", "attach", *argv], script())

    def test_attach_unknown_session(self):
        unknown = fake_result(content=[{
            "type": "text", "text": "unknown session for this principal"}],
            is_error=True)
        code, _, err, _ = self.run_cli(
            ["vm", "attach", "f"*32], script(unknown))
        self.assertEqual(code, 1)
        self.assertIn("unknown session " + "f"*32 + " on juju-vm: it expired "
                      "(30 minutes after exit) or the server restarted", err)

    def test_attach_lost_connection_and_usage(self):
        code, _, err, _ = self.run_cli(
            ["vm", "attach", "0123456789abcdef0123456789abcdef", "--from", "9"], script(*[DEAD] * 5))
        self.assertEqual(code, 1)
        self.assertIn("resume: vm attach 0123456789abcdef0123456789abcdef --from 9]", err)
        for argv in (["vm", "attach"], ["vm", "attach", "a", "b"],
                     ["vm", "attach", "a", "--from", "-1"]):
            with self.assertRaises(mcp.CliError):
                self.run_cli(argv, script())
        code, out, _, server = self.run_cli(["vm", "attach", "-h"], script())
        self.assertEqual((code, server.calls), (0, []))
        self.assertIn("--from", out)


if __name__ == "__main__":
    unittest.main()
