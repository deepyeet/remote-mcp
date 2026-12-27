import json
import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_t0a import T0aBase, fake_result, mcp  # noqa: E402
import mcp_wait  # noqa: E402


def exec_result(output, code=0):
    return fake_result({"output": output, "running": False,
                        "exit_code": code})


def status_result(state, pid=4242, ledger="/x/turns/s.0123abcd.jsonl"):
    return exec_result(json.dumps({
        "name": "s", "turn_id": "0123abcd", "state": state,
        "alive": state == "running", "pid": pid,
        "proc_starttime": 987654, "ledger_file": ledger,
        "out_file": None, "terminal": None},
        separators=(",", ":")) + "\n")


def wait_args(fake, idx=0):
    return json.loads(fake.calls[idx]["input"])


class TestWaitKinds(T0aBase):
    def test_unit_matched_one_slice(self):
        code, out, err, fake = self.run_main(
            ["vm", "wait", "unit", "remote-mcp.service", "-t", "90"],
            [fake_result({"matched": True, "kind": "unit",
                          "elapsed_ms": 12})])
        self.assertEqual(code, 0)
        self.assertIn("[vm-host] wait unit remote-mcp.service: matched",
                      out)
        self.assertEqual(wait_args(fake), {
            "unit": "remote-mcp.service", "timeout_ms": 60000})

    def test_port_slices_capped_and_timeout_124(self):
        # -t 90 => slices 60000 + ~30000, both <= 60000, then 124.
        miss = fake_result({"matched": False, "kind": "port",
                            "elapsed_ms": 60000})
        code, out, err, fake = self.run_main(
            ["vm", "wait", "port", "3130", "-t", "90"], [miss, miss])
        self.assertEqual(code, 124)
        self.assertIn("timeout after 90s", err)
        slices = [wait_args(fake, i)["timeout_ms"]
                  for i in range(len(fake.calls))]
        self.assertEqual(len(slices), 2)
        self.assertTrue(all(s <= 60000 for s in slices), slices)
        self.assertEqual(slices[0], 60000)
        self.assertTrue(29000 <= slices[1] <= 30000, slices)

    def test_port_validation_no_client(self):
        for argv in (["vm", "wait", "port", "0"],
                     ["vm", "wait", "port", "70000"],
                     ["vm", "wait", "port", "http"],
                     ["vm", "wait", "nope", "x"],
                     ["vm", "wait", "unit"],
                     ["vm", "wait", "file", "only-path"]):
            code, out, err, fake = self.run_main(argv)
            self.assertEqual(code, 2, argv)
            self.assertEqual(fake.calls, [], argv)

    def test_file_pattern_and_cwd_passthrough(self):
        self.seed_repo()
        code, out, err, fake = self.run_main(
            ["vm", "@remote-mcp", "wait", "file", "build.log",
             "BUILD (ok|done)", "-t", "10"],
            [fake_result({"matched": True, "kind": "file",
                          "elapsed_ms": 3})])
        self.assertEqual(code, 0)
        args = wait_args(fake)
        self.assertEqual(args["path"], "build.log")
        self.assertEqual(args["file_pattern"], "BUILD (ok|done)")
        self.assertEqual(args["timeout_ms"], 10000)
        self.assertEqual(
            args["cwd"], "/home/agent/workspace/repos/remote-mcp")

    def test_file_regex_starting_with_dash_via_separator(self):
        code, out, err, fake = self.run_main(
            ["vm", "wait", "file", "--", "x.log", "-error-"],
            [fake_result({"matched": True, "elapsed_ms": 1})])
        self.assertEqual(code, 0)
        self.assertEqual(wait_args(fake)["file_pattern"], "-error-")

    def test_global_timeout_honored_by_wait(self):
        code, out, err, fake = self.run_main(
            ["vm", "--timeout", "12", "wait", "port", "8080"],
            [fake_result({"matched": True, "elapsed_ms": 5})])
        self.assertEqual(code, 0)
        self.assertEqual(wait_args(fake)["timeout_ms"], 12000)

    def test_quiet_suppresses_matched_line(self):
        code, out, err, fake = self.run_main(
            ["vm", "-q", "wait", "port", "22"],
            [fake_result({"matched": True, "elapsed_ms": 1})])
        self.assertEqual((code, out), (0, ""))


class TestWaitBridge(T0aBase):
    def test_terminal_pattern_matches_serialized_ledger_line(self):
        # Canonical terminal record: compact separators, key order
        # turn_id,event,pid,... The wait pattern must match it exactly
        # as serialized, and must not match the start record.
        for event in ("done", "error", "timeout"):
            line = json.dumps(
                {"turn_id": "0123abcd", "event": event, "pid": 4242,
                 "ts": "2026-12-25T10:00:00Z", "stopReason": "end_turn",
                 "usage": {}, "out_file": "/x.out.json",
                 "exit_code": 0}, separators=(",", ":"))
            self.assertRegex(line, mcp_wait.TERMINAL_PATTERN)
        start = json.dumps(
            {"turn_id": "0123abcd", "event": "start", "name": "s",
             "pid": 4242, "proc_starttime": 987654, "model": "m",
             "ts": "2026-12-25T10:00:00Z"}, separators=(",", ":"))
        self.assertIsNone(re.search(mcp_wait.TERMINAL_PATTERN, start))

    def test_running_then_matched_exact_ledger_path(self):
        code, out, err, fake = self.run_main(
            ["vm", "wait", "bridge", "s", "--turn", "0123abcd",
             "-t", "60"],
            [status_result("running"),
             fake_result({"matched": True, "kind": "file",
                          "elapsed_ms": 9})])
        self.assertEqual(code, 0)
        self.assertIn("wait bridge s turn 0123abcd: matched", out)
        status_cmd = json.loads(fake.calls[0]["input"])["cmd"]
        self.assertIn("agent_bridge.py status s --turn 0123abcd",
                      status_cmd)
        args = wait_args(fake, 1)
        self.assertEqual(
            args["path"],
            "/home/agent/.local/state/agent-bridge/turns/"
            "s.0123abcd.jsonl")
        self.assertEqual(args["file_pattern"],
                         r'"event":"(done|error|timeout)"')
        self.assertLessEqual(args["timeout_ms"], 60000)

    def test_dead_worker_fails_fast_exit1_no_wait_slice(self):
        # PID-reuse case: agent_bridge status reports dead when the live
        # pid's proc_starttime differs; wait must exit 1 immediately
        # without burning a wait_for slice.
        code, out, err, fake = self.run_main(
            ["vm", "wait", "bridge", "s", "--turn", "0123abcd"],
            [status_result("dead")])
        self.assertEqual(code, 1)
        self.assertIn("worker dead", err)
        self.assertEqual(len(fake.calls), 1)

    def test_unknown_turn_fails_fast(self):
        code, out, err, fake = self.run_main(
            ["vm", "wait", "bridge", "s", "--turn", "0123abcd"],
            [status_result("unknown", pid=None, ledger=None)])
        self.assertEqual(code, 1)
        self.assertIn("worker unknown", err)

    def test_already_terminal_returns_0_without_slice(self):
        code, out, err, fake = self.run_main(
            ["vm", "wait", "bridge", "s", "--turn", "0123abcd"],
            [status_result("done")])
        self.assertEqual(code, 0)
        self.assertIn("turn 0123abcd: done", out)
        self.assertEqual(len(fake.calls), 1)

    def test_bridge_error_and_timeout_return_nonzero(self):
        code, out, err, fake = self.run_main(
            ["vm", "wait", "bridge", "s", "--turn", "0123abcd"],
            [status_result("error")])
        self.assertEqual(code, 1)
        self.assertIn(": error", err)
        code, out, err, fake = self.run_main(
            ["vm", "wait", "bridge", "s", "--turn", "0123abcd"],
            [status_result("timeout")])
        self.assertEqual(code, 124)
        self.assertIn(": timeout", err)
        # Also when wait_for itself matches a terminal error/timeout line:
        err_line = json.dumps({"turn_id": "0123abcd", "event": "error"},
                              separators=(",", ":"))
        code, out, err, fake = self.run_main(
            ["vm", "wait", "bridge", "s", "--turn", "0123abcd"],
            [status_result("running"),
             fake_result({"matched": True, "line": err_line,
                          "elapsed_ms": 5})])
        self.assertEqual(code, 1)
        self.assertIn(": error", err)
        to_line = json.dumps({"turn_id": "0123abcd", "event": "timeout"},
                             separators=(",", ":"))
        code, out, err, fake = self.run_main(
            ["vm", "wait", "bridge", "s", "--turn", "0123abcd"],
            [status_result("running"),
             fake_result({"matched": True, "line": to_line,
                          "elapsed_ms": 5})])
        self.assertEqual(code, 124)
        self.assertIn(": timeout", err)

    def test_worker_dies_between_slices(self):
        code, out, err, fake = self.run_main(
            ["vm", "wait", "bridge", "s", "--turn", "0123abcd",
             "-t", "90"],
            [status_result("running"),
             fake_result({"matched": False, "elapsed_ms": 30000}),
             status_result("dead")])
        self.assertEqual(code, 1)
        self.assertIn("worker dead", err)
        self.assertEqual(len(fake.calls), 3)

    def test_bridge_validation_and_pi_refused(self):
        for argv in (["vm", "wait", "bridge", "s"],
                     ["vm", "wait", "bridge", "s", "--turn", "XYZ"],
                     ["vm", "wait", "bridge", "../etc", "--turn",
                      "0123abcd"],
                     ["pi", "wait", "bridge", "s", "--turn",
                      "0123abcd"],
                     ["pi", "bridge", "usage"]):
            code, out, err, fake = self.run_main(argv)
            self.assertEqual(code, 2, argv)
            self.assertEqual(fake.calls, [], argv)


class TestBridgeUsageStatusRun(T0aBase):
    def test_usage_oneline_single_tagged_line(self):
        # CLI always asks --json (so it can re-parse raw on failure)
        # and renders the one-liner itself.
        payload = json.dumps({"parse_ok": True, "groups": [{
            "name": "Gemini Models", "buckets": [{
                "window": "5h", "label": "Five Hour Limit Remaining",
                "remaining_pct": 92, "reset_time": None}]}]})
        code, out, err, fake = self.run_main(
            ["vm", "bridge", "usage"], [exec_result(payload + "\n")])
        self.assertEqual(code, 0)
        self.assertEqual(
            out, "[vm-host] agent-bridge usage: Gemini 5h 92%\n")
        cmd = json.loads(fake.calls[0]["input"])["cmd"]
        self.assertTrue(cmd.endswith("agent_bridge.py usage --json"),
                        cmd)

    def test_usage_json_and_fresh_passthrough(self):
        payload = '{"parse_ok":true,"groups":[]}'
        code, out, err, fake = self.run_main(
            ["vm", "bridge", "usage", "--json", "--fresh"],
            [exec_result(payload + "\n")])
        self.assertEqual((code, out.strip()), (0, payload))
        cmd = json.loads(fake.calls[0]["input"])["cmd"]
        self.assertTrue(
            cmd.endswith("agent_bridge.py usage --json --fresh"), cmd)

    def test_usage_failure_exit1_line_still_shown(self):
        code, out, err, fake = self.run_main(
            ["vm", "bridge", "usage"],
            [exec_result("agent-bridge usage: unavailable: boom\n", code=1)])
        self.assertEqual(code, 1)
        self.assertIn("unavailable: boom", out)

    def test_status_named_and_all(self):
        code, out, err, fake = self.run_main(
            ["vm", "bridge", "status", "s", "--turn", "0123abcd"],
            [status_result("running")])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["state"], "running")
        code, out, err, fake = self.run_main(
            ["vm", "bridge", "status"],
            [exec_result('[{"name":"s","state":"done"}]\n')])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)[0]["state"], "done")

    def test_run_prompt_stdin_never_in_exec_cmd(self):
        secret = "SECRET-PROMPT-TEXT-xyzzy"
        launcher = json.dumps({"name": "s", "turn_id": "0123abcd",
                               "state": "running"})
        code, out, err, fake = self.run_main(
            ["vm", "bridge", "run", "s", "~/workspace/repos/x",
             "--model", "m1", "--bg", "--prompt-stdin"],
            [fake_result({"path": "ignored"}),      # write_file
             exec_result(launcher + "\n"),          # agent_bridge new
             exec_result("")],                      # rm temp
            stdin=secret)
        self.assertEqual(code, 0)
        self.assertIn("0123abcd", out)
        write_args = json.loads(fake.calls[0]["input"])
        self.assertEqual(write_args["content"], secret)
        self.assertEqual(write_args["mode"], "0600")
        self.assertTrue(write_args["path"].startswith(
            "/home/agent/.local/state/agent-bridge/turns/.cli-prompt-"))
        for call in fake.calls[1:]:
            cmd = json.loads(call["input"])["cmd"]
            self.assertNotIn(secret, cmd)
        run_cmd = json.loads(fake.calls[1]["input"])["cmd"]
        self.assertIn("agent_bridge.py new s "
                      "/home/agent/workspace/repos/x "
                      "--prompt-file", run_cmd)
        self.assertIn("--model m1", run_cmd)
        self.assertTrue(run_cmd.endswith("--bg"), run_cmd)
        rm_cmd = json.loads(fake.calls[2]["input"])["cmd"]
        self.assertEqual(rm_cmd, f"rm -f {write_args['path']}")

    def test_run_raw_prompt_and_missing_source_refused(self):
        for argv, stdin in (
                (["vm", "bridge", "run", "s", "/x", "--prompt",
                  "hi"], ""),
                (["vm", "bridge", "run", "s", "/x"], ""),
                (["vm", "bridge", "run", "s", "/x",
                  "--prompt-stdin"], "   ")):
            code, out, err, fake = self.run_main(argv, stdin=stdin)
            self.assertEqual(code, 2, argv)
            self.assertEqual(fake.calls, [], argv)

    def test_help_lists_wait_and_bridge(self):
        code, out, err, fake = self.run_main(["vm", "--help"])
        self.assertEqual(code, 0)
        self.assertIn("wait unit <name>", out)
        self.assertIn("wait port <int>", out)
        self.assertIn("wait file <path> <regex>", out)
        self.assertIn("wait bridge <name> --turn <8hex>", out)
        self.assertIn("bridge usage", out)
        code, out, err, fake = self.run_main(["vm", "wait", "--help"])
        self.assertEqual(code, 0)
        self.assertIn("--turn", out)
        self.assertEqual(fake.calls, [])


if __name__ == "__main__":
    unittest.main()
