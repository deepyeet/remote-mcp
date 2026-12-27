"""Cheap CLI friction fixes: bridge usage recovery, unknown tool,
wait help, local-path hint, attach format, no-match notes,
code-search --lines, lsp wrong-line hint."""
import json
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_t0a import T0aBase, fake_result, mcp  # noqa: E402
import mcp_lib  # noqa: E402
import mcp_wait  # noqa: E402


def exec_result(output, code=0):
    return fake_result({"output": output, "running": False,
                        "exit_code": code})


# Observed live 2026-12-25: 0% weekly beside a disabled five-hour
# bucket made agent_bridge.py report parse_ok=false with a raw dump.
ZERO_PCT_RAW = (
    "Gemini Models\tWeekly Limit Remaining\t27%\t"
    "2026-12-27T03:51:46Z\n"
    "Gemini Models\tFive Hour Limit Remaining\t7%\t"
    "2026-12-25T19:38:25Z\n"
    "Claude and GPT models\tWeekly Limit Remaining\t0%\t"
    "2026-12-27T05:08:17Z\n"
    "Claude and GPT models\tFive Hour Limit Remaining\tdisabled\t\n")


class TestBridgeUsageRecovery(T0aBase):
    def payload(self, raw=ZERO_PCT_RAW):
        return json.dumps({"parse_ok": False, "ts": "t",
                           "cached": False, "groups": [],
                           "raw": raw})

    def test_zero_pct_and_disabled_recovered_oneline(self):
        code, out, err, fake = self.run_main(
            ["vm", "bridge", "usage"],
            [exec_result(self.payload() + "\n", code=1)])
        self.assertEqual(code, 0, err)
        self.assertIn("Gemini weekly 27%", out)
        self.assertIn("Claude/GPT weekly 0%", out)
        self.assertIn("5h disabled", out)
        self.assertNotIn("parse_ok=false", out)

    def test_zero_pct_and_disabled_recovered_json(self):
        code, out, err, fake = self.run_main(
            ["vm", "bridge", "usage", "--json"],
            [exec_result(self.payload() + "\n", code=1)])
        self.assertEqual(code, 0, err)
        parsed = json.loads(out)
        self.assertTrue(parsed["parse_ok"])
        self.assertNotIn("raw", parsed)
        claude = parsed["groups"][1]["buckets"]
        self.assertEqual(claude[0]["remaining_pct"], 0)
        self.assertTrue(claude[1]["disabled"])
        self.assertIsNone(claude[1]["remaining_pct"])

    def test_partial_parse_structured_not_full_dump(self):
        raw = ZERO_PCT_RAW + "garbage line with no tabs\n" + "x" * 500
        code, out, err, fake = self.run_main(
            ["vm", "bridge", "usage", "--json"],
            [exec_result(self.payload(raw) + "\n", code=1)])
        self.assertEqual(code, 1)
        parsed = json.loads(out)
        self.assertFalse(parsed["parse_ok"])
        self.assertEqual(len(parsed["groups"]), 2)
        self.assertEqual(parsed["unparsed_lines"], 2)
        self.assertLessEqual(len(parsed["raw_excerpt"]), 160)
        self.assertNotIn("raw", parsed)
        self.assertNotIn("x" * 200, out)

    def test_partial_oneline_short(self):
        raw = "nonsense\n" + "y" * 500
        code, out, err, fake = self.run_main(
            ["vm", "bridge", "usage"],
            [exec_result(self.payload(raw) + "\n", code=1)])
        self.assertEqual(code, 1)
        self.assertIn("parse_ok=false (partial:", out)
        self.assertNotIn("y" * 200, out)

    def test_parse_raw_unit(self):
        groups, unparsed = mcp_wait._parse_usage_raw(ZERO_PCT_RAW)
        self.assertEqual(unparsed, 0)
        self.assertEqual(groups[1]["buckets"][0]["remaining_pct"], 0)


class TestUnknownTool(T0aBase):
    def with_connector(self, tools=("exec_command", "read", "search")):
        conn = os.path.join(self.tmp.name, "connector.json")
        with open(conn, "w", encoding="utf-8") as fh:
            json.dump({"tools": list(tools)}, fh)
        client = os.path.join(self.tmp.name, "bin", "client.py")
        return mock.patch.object(mcp, "client_path",
                                 lambda host: client)

    def test_frobnicate_friendly_exit2_no_client(self):
        with self.with_connector():
            code, out, err, fake = self.run_main(["vm", "frobnicate"])
        self.assertEqual(code, 2)
        self.assertIn("unknown tool/subcommand 'frobnicate'", err)
        self.assertIn("`vm tools`", err)
        self.assertNotIn("ALLOWED_TOOLS", err)
        self.assertNotIn("usage: client.py", err)
        self.assertEqual(fake.calls, [])

    def test_closest_match_suggested(self):
        with self.with_connector():
            code, out, err, fake = self.run_main(["vm", "serach"])
        self.assertEqual(code, 2)
        self.assertIn("closest: search;", err)

    def test_allowed_tool_still_dispatches(self):
        with self.with_connector():
            code, out, err, fake = self.run_main(
                ["vm", "exec_command", '{"cmd": "true"}'],
                [fake_result({"output": "", "exit_code": 0})])
        self.assertEqual(code, 0, err)
        self.assertEqual(len(fake.calls), 1)


class TestWaitHelp(T0aBase):
    def test_main_help_explicit_wait_syntax(self):
        code, out, err, fake = self.run_main(["vm", "--help"])
        self.assertEqual(code, 0)
        for needle in ("wait port <int>", "wait file <path> <regex>",
                       "wait unit <name>",
                       "wait bridge <name> --turn <8hex>",
                       "--lines N"):
            self.assertIn(needle, out)


class TestLocalPathHint(T0aBase):
    def test_read_local_path_hint(self):
        sc = {"entries": [{
            "path": "/home/client/workspace/foo.txt",
            "error": "stat /home/client/workspace/foo.txt: "
                     "no such file or directory"}]}
        code, out, err, fake = self.run_main(
            ["vm", "read", "/home/client/workspace/foo.txt"],
            [fake_result(sc)])
        self.assertEqual(code, 1)
        self.assertIn("~ expanded locally", err)
        self.assertIn("remote home /home/agent", err)
        self.assertIn("@repo or /home/agent/...", err)

    def test_search_local_root_hint(self):
        err_result = fake_result(
            content=[{"type": "text",
                      "text": "stat /home/client/workspace: "
                              "no such file or directory"}],
            is_error=True)
        code, out, err, fake = self.run_main(
            ["vm", "search", "pat", "/home/client/workspace"],
            [err_result])
        self.assertEqual(code, 1)
        self.assertIn("~ expanded locally", err)

    def test_cwd_local_hint_on_exec_error(self):
        err_result = fake_result(
            content=[{"type": "text",
                      "text": "stat /home/client/workspace: "
                              "no such file or directory"}],
            is_error=True)
        code, out, err, fake = self.run_main(
            ["vm", "--cwd", "/home/client/workspace", "exec", "pwd"],
            [err_result])
        self.assertEqual(code, 1)
        self.assertIn("~ expanded locally", err)
        self.assertIn("/home/agent", err)

    def test_remote_path_no_hint(self):
        self.assertIsNone(
            mcp_lib.local_path_hint("/home/agent/workspace/x"))
        self.assertIsNone(mcp_lib.local_path_hint("/home/hatchx/y"))


class TestAttachFormat(T0aBase):
    def test_malformed_id_format_error_no_client(self):
        for bad in ("xyz", "a" * 31, "g" * 32, "0123"):
            code, out, err, fake = self.run_main(
                ["vm", "attach", bad])
            self.assertEqual(code, 2, bad)
            self.assertIn("malformed session id", err)
            self.assertIn("32 hex", err)
            self.assertNotIn("expired", err.split("not an")[0])
            self.assertEqual(fake.calls, [])


class TestNoMatchNotes(T0aBase):
    def test_search_no_match_stderr_note_stdout_clean(self):
        sc = {"matches": [], "dirs_visited": 2, "truncated": False}
        code, out, err, fake = self.run_main(
            ["vm", "search", "zzqq", "src"], [fake_result(sc)])
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertIn("no matches for 'zzqq' in src", err)

    def test_search_no_match_uses_cwd(self):
        self.seed_repo()
        sc = {"matches": [], "dirs_visited": 2, "truncated": False}
        code, out, err, fake = self.run_main(
            ["vm", "@remote-mcp", "search", "zzqq"],
            [fake_result(sc)])
        self.assertEqual(code, 1)
        self.assertIn(
            "no matches for 'zzqq' in "
            "/home/agent/workspace/repos/remote-mcp", err)


class TestCodeSearchLines(T0aBase):
    RESULT = {"results": [{
        "path": "a.go", "start_line": 1, "end_line": 9,
        "symbol": "f",
        "snippet": "\n".join(f"line{i}" for i in range(1, 10))}]}

    def test_lines_truncates_with_marker(self):
        code, out, err, fake = self.run_main(
            ["vm", "code-search", "f", "--lines", "3"],
            [fake_result(self.RESULT)])
        self.assertEqual(code, 0, err)
        self.assertIn("line3", out)
        self.assertNotIn("line4", out)
        self.assertIn("[... 6 more lines; --lines 9 to show all]", out)
        # --lines is client-side only, never sent to the tool.
        args = json.loads(fake.calls[0]["input"])
        self.assertNotIn("lines", args)

    def test_lines_equals_form_and_default_unchanged(self):
        code, out, err, fake = self.run_main(
            ["vm", "code-search", "f", "--lines=20"],
            [fake_result(self.RESULT)])
        self.assertEqual(code, 0, err)
        self.assertIn("line9", out)
        self.assertNotIn("more lines", out)
        code, out, err, fake = self.run_main(
            ["vm", "code-search", "f"], [fake_result(self.RESULT)])
        self.assertIn("line9", out)

    def test_lines_usage_errors(self):
        # --lines 0 means all (F3e), so it is not a usage error.
        for argv in (["vm", "code-search", "f", "--lines"],
                     ["vm", "code-search", "f", "--lines", "-1"],
                     ["vm", "code-search", "f", "--lines", "many"]):
            code, out, err, fake = self.run_main(argv)
            self.assertEqual(code, 2, argv)
            self.assertEqual(fake.calls, [], argv)


class TestLspWrongLineHint(T0aBase):
    def test_rejected_gets_hint(self):
        err_result = fake_result(
            content=[{"type": "text",
                      "text": "language server rejected "
                              "textDocument/references (code 0)"}],
            is_error=True)
        code, out, err, fake = self.run_main(
            ["vm", "lsp", "references", "a.go:10", "Foo"],
            [err_result])
        self.assertEqual(code, 1)
        self.assertIn("language server rejected", err)
        self.assertIn("symbol is on that line", err)
        self.assertIn("not a comment", err)
        self.assertIn("vm lsp find", err)


if __name__ == "__main__":
    unittest.main()
