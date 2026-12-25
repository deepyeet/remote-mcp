import io
import json
import os
import stat
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_t0a import T0aBase, fake_result, mcp  # noqa: E402
import mcp_lib  # noqa: E402
import mcp_shortcuts  # noqa: E402


class TestSearch(T0aBase):
    def test_search_exactly_one_rpc_no_file_info(self):
        sc = {"matches": [{"path": "a.go", "line": 3, "text": "hit"}],
              "dirs_visited": 0, "truncated": False}
        code, out, err, fake = self.run_main(
            ["vm", "s", "hit", "a.go"], [fake_result(sc)])
        self.assertEqual(code, 0)
        self.assertEqual(out.strip(), "a.go:3:hit")
        self.assertEqual(len(fake.calls), 1)
        self.assertIn("search", fake.calls[0]["argv"])

    def test_search_flags_map_to_schema(self):
        sc = {"matches": [], "dirs_visited": 2, "truncated": False}
        code, out, err, fake = self.run_main(
            ["vm", "s", "-C", "2", "-i", "-F", "-g", "*.go",
             "-x", "vendor/**", "-H", "--deps", "-d", "3", "-n", "50",
             "pat", "src"], [fake_result(sc)])
        self.assertEqual(code, 1)  # no matches
        args = json.loads(fake.calls[0]["input"])
        self.assertEqual(args, {
            "pattern": "pat", "path": "src", "context_lines": 2,
            "case_insensitive": True, "literal": True, "glob": "*.go",
            "exclude": ["vendor/**"], "include_hidden": True,
            "include_dependencies": True, "max_depth": 3,
            "max_results": 50})

    def test_search_context_render_and_truncated_exit3(self):
        sc = {"matches": [
            {"path": "a.go", "line": 5, "text": "hit",
             "before": ["b4"], "after": ["a6"]},
            {"path": "a.go", "line": 20, "text": "hit2",
             "before": ["b19"], "after": []}],
            "dirs_visited": 1, "truncated": True}
        code, out, err, fake = self.run_main(
            ["vm", "s", "-C", "1", "hit", "src"], [fake_result(sc)])
        self.assertEqual(code, 3)
        self.assertIn("src/a.go-4-b4", out)
        self.assertIn("src/a.go:5:hit", out)
        self.assertIn("\n--\n", out)

    def test_search_files_and_count(self):
        sc = {"entries": [{"path": "a.go"}, {"path": "b.go"}],
              "dirs_visited": 1, "truncated": False}
        code, out, _, fake = self.run_main(
            ["vm", "s", "--files", "*.go", "src"], [fake_result(sc)])
        self.assertEqual((code, out), (0, "src/a.go\nsrc/b.go\n"))
        args = json.loads(fake.calls[0]["input"])
        self.assertNotIn("pattern", args)
        self.assertEqual(args["glob"], "*.go")


class TestRead(T0aBase):
    def test_colon_in_filename_not_misparsed(self):
        sc = {"entries": [{"path": "foo:bar.txt", "content": "x\n"}]}
        code, out, err, fake = self.run_main(
            ["vm", "r", "foo:bar.txt"], [fake_result(sc)])
        self.assertEqual(code, 0)
        args = json.loads(fake.calls[0]["input"])
        self.assertEqual(args["paths"], ["foo:bar.txt"])
        self.assertNotIn("start_line", args)

    def test_multiple_ranged_specs_use_batch(self):
        batch = [
            {"name": "read", "result": fake_result(
                {"entries": [{"path": "a.go", "content": "a\n",
                              "start_line": 1}]})},
            {"name": "read", "result": fake_result(
                {"entries": [{"path": "b.go", "content": "b\n",
                              "start_line": 10}]})},
        ]
        code, out, err, fake = self.run_main(
            ["vm", "r", "a.go:1-5", "b.go:10-15"], [batch])
        self.assertEqual(code, 0)
        self.assertEqual(len(fake.calls), 1)
        self.assertIn("batch", fake.calls[0]["argv"])
        payload = json.loads(fake.calls[0]["input"])
        self.assertEqual(payload, [
            {"name": "read", "arguments": {
                "paths": ["a.go"], "start_line": 1, "end_line": 5}},
            {"name": "read", "arguments": {
                "paths": ["b.go"], "start_line": 10, "end_line": 15}}])
        self.assertIn("== a.go:1-5", out)
        self.assertIn("== b.go:10-15", out)

    def test_line_spec_context_and_tail_and_numbers(self):
        sc = {"entries": [{"path": "a.go", "content": "l3\nl4\nl5\n",
                           "start_line": 3}]}
        code, out, _, fake = self.run_main(
            ["vm", "r", "-C", "1", "-n", "a.go:4"], [fake_result(sc)])
        args = json.loads(fake.calls[0]["input"])
        self.assertEqual((args["start_line"], args["end_line"]), (3, 5))
        self.assertIn("3\tl3", out)
        sc = {"entries": [{"path": "a.log", "content": "end\n"}]}
        code, out, _, fake = self.run_main(
            ["vm", "r", "-t", "5", "a.log"], [fake_result(sc)])
        self.assertEqual(json.loads(fake.calls[0]["input"])["tail_lines"],
                         5)

    def test_read_tail_with_line_numbers_and_bad_ints_exit2(self):
        for argv in (["vm", "r", "-n", "-t", "5", "a.log"],
                     ["vm", "r", "--tail=abc", "a.log"],
                     ["vm", "r", "-C", "-2", "a.go:5"],
                     ["vm", "s", "-C", "-1", "pat"],
                     ["vm", "s", "-d", "0", "pat"]):
            code, _, _, fake = self.run_main(argv)
            self.assertEqual(code, 2, argv)
            self.assertEqual(fake.calls, [], argv)


class TestGitBatch(T0aBase):
    def test_git_status_log_diff_show_blame(self):
        sc = {"available": True, "branch": "tooling-cli",
              "upstream": "origin/tooling-cli", "ahead": "2",
              "behind": "1", "staged": 1, "unstaged": 2,
              "untracked": 3, "conflicted": 0,
              "files": [{"status": "M.", "path": "a.go"}]}
        code, out, _, fake = self.run_main(["vm", "g"], [fake_result(sc)])
        self.assertIn("[juju-vm] ## tooling-cli...origin/tooling-cli "
                      "(+2/-1) [staged:1 unstaged:2 untracked:3]", out)
        self.assertIn("M. a.go", out)
        sc = {"available": True, "commits": [
            {"short": "abc1234", "date": "2026-12-25T10:00:00+09:00",
             "subject": "cli: thing"}]}
        code, out, _, fake = self.run_main(
            ["vm", "g", "l", "5", "HEAD", "-f", "a.go"],
            [fake_result(sc)])
        self.assertEqual(out.strip(), "abc1234 2026-12-25 cli: thing")
        args = json.loads(fake.calls[0]["input"])
        self.assertEqual(args, {"limit": 5, "ref": "HEAD", "file": "a.go"})
        sc = {"available": True, "stat": "a.go | 2 +-",
              "diff": "diff --git a/a.go b/a.go\n+x\n"}
        code, out, _, _ = self.run_main(
            ["vm", "g", "d", "--stat"], [fake_result(sc)])
        self.assertEqual(out.strip(), "a.go | 2 +-")
        sc = {"available": True, "header_and_stat": "hdr",
              "diff": "+x\n"}
        code, out, _, _ = self.run_main(
            ["vm", "g", "show", "HEAD", "--stat"], [fake_result(sc)])
        self.assertEqual(out.strip(), "hdr")
        sc = {"available": True, "lines": [
            {"commit": "abc123", "line": 7, "content": "code"}]}
        code, out, _, fake = self.run_main(
            ["vm", "g", "blame", "a.go:5-9"], [fake_result(sc)])
        self.assertIn("abc123     7 code", out)
        args = json.loads(fake.calls[0]["input"])
        self.assertEqual(args, {"file": "a.go", "start_line": 5,
                                "end_line": 9})

    def test_git_diff_ref_teaching_message_pre_t4(self):
        # The real old-server wording (decodeArgs layer); the SDK
        # additional-properties wording is covered in test_f4.
        err_result = fake_result(
            {}, [{"type": "text",
                  "text": "invalid arguments: json: unknown "
                          "field \"ref\""}], is_error=True)
        code, out, err, fake = self.run_main(
            ["vm", "g", "d", "HEAD~1"], [err_result])
        self.assertEqual(code, 1)
        self.assertIn("no ref field yet (pre-T4)", err)
        self.assertEqual(len(fake.calls), 1)

    def test_batch_dsl_and_json_and_fail_fast(self):
        batch = [
            {"name": "device_info",
             "result": fake_result({"hostname": "juju-vm"})},
            {"name": "git_status",
             "result": fake_result({"branch": "main"})},
        ]
        code, out, _, fake = self.run_main(
            ["vm", "b"], [batch],
            stdin='# comment\ndevice_info\ngit_status {}\n')
        self.assertEqual(code, 0)
        self.assertIn("=== [juju-vm] #0: device_info (ok) ===", out)
        self.assertIn("=== [juju-vm] #1: git_status (ok) ===", out)
        payload = json.loads(fake.calls[0]["input"])
        self.assertEqual([c["name"] for c in payload],
                         ["device_info", "git_status"])
        # fail-fast: ONE client.py batch with both calls +
        # --fail-fast; daemon stops after the error entry
        err_batch = [{"name": "device_info", "error": "boom"}]
        code, out, _, fake = self.run_main(
            ["vm", "b", "--fail-fast"], [err_batch],
            stdin='[{"name":"device_info"},{"name":"git_status"}]')
        self.assertEqual(code, 1)
        self.assertEqual(len(fake.calls), 1)
        self.assertIn("--fail-fast", fake.calls[0]["argv"])
        payload = json.loads(fake.calls[0]["input"])
        self.assertEqual([c["name"] for c in payload],
                         ["device_info", "git_status"])
        self.assertIn("(ERR)", out)


class TestCapSleepEnoent(T0aBase):
    def setUp(self):
        super().setUp()
        self.spill = os.path.join(self.tmp.name, "spill")
        env = mock.patch.dict(os.environ, {"MCP_SPILL_DIR": self.spill})
        env.start()
        self.addCleanup(env.stop)

    def test_cap_preserves_exit_and_spills_0600(self):
        body = "".join(f"line{i:04d}\n" for i in range(100))
        sc = {"output": body, "running": False, "exit_code": 7}
        code, out, err, fake = self.run_main(
            ["vm", "--cap", "200", "x", "make"], [fake_result(sc)])
        self.assertEqual(code, 7)
        self.assertIn("output capped at 200 chars", out)
        self.assertIn("line0000", out)
        self.assertIn("line0099", out)
        files = os.listdir(self.spill)
        self.assertEqual(len(files), 1)
        path = os.path.join(self.spill, files[0])
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.stat(self.spill).st_mode), 0o700)
        with open(path) as fh:
            self.assertEqual(fh.read(), body)
        self.assertIn(path, out)

    def test_cap_long_final_line_keeps_tail_nonempty(self):
        body = "head\n" + ("Z" * 500) + "\n"
        sc = {"output": body, "running": False, "exit_code": 0}
        code, out, _, _ = self.run_main(
            ["vm", "--cap", "120", "x", "emit"], [fake_result(sc)])
        self.assertEqual(code, 0)
        lines = out.splitlines()
        # Head, omitted marker, tail, pointer as the LAST line (F3b).
        self.assertEqual(lines[0], "head")
        self.assertRegex(lines[1], r"^\[\.\.\. \d+ chars omitted \.\.\.\]$")
        self.assertIn("ZZZZZZZZ", lines[2])
        self.assertIn("output capped at 120 chars", lines[-1])
        self.assertIn("full output (506 chars):", lines[-1])
        self.assertTrue(lines[-1].endswith(".log"))

    def test_cap_under_limit_no_spill(self):
        sc = {"output": "hi\n", "running": False, "exit_code": 0}
        code, out, _, _ = self.run_main(
            ["vm", "--cap", "200", "x", "echo"], [fake_result(sc)])
        self.assertEqual((code, out), (0, "hi\n"))
        self.assertFalse(os.path.exists(self.spill)
                         and os.listdir(self.spill))

    def test_cap_refuses_symlink_spill_dir(self):
        real = os.path.join(self.tmp.name, "real-spill")
        os.makedirs(real)
        os.symlink(real, self.spill)
        code, out, err, fake = self.run_main(
            ["vm", "--cap", "200", "x", "make"])
        self.assertEqual(code, 2)
        self.assertIn("symlink", err)
        self.assertEqual(fake.calls, [])  # refused before running

    def test_cap_switches_to_tail_above_wire_cap(self):
        chunk = "x" * (mcp_shortcuts.WIRE_CAP // 2 + 10)
        results = [
            fake_result({"output": chunk, "running": True,
                         "session_id": "s1", "has_more_output": True}),
            fake_result({"output": chunk, "running": True,
                         "session_id": "s1", "has_more_output": True}),
            fake_result({"output": "done\n", "running": False,
                         "session_id": "s1", "exit_code": 3}),
        ]
        code, out, err, fake = self.run_main(
            ["vm", "--cap", "200", "x", "big"], results)
        self.assertEqual(code, 3)
        polls = [json.loads(c["input"]) for c in fake.calls[1:]]
        self.assertNotIn("output_mode", polls[0])
        self.assertEqual(polls[1].get("output_mode"), "tail")

    def test_sleep_warns_and_still_executes(self):
        sc = {"output": "", "running": False, "exit_code": 0}
        code, out, err, fake = self.run_main(
            ["vm", "x", "sleep 120"], [fake_result(sc)])
        self.assertEqual(code, 0)
        self.assertIn("warning: sleep", err)
        self.assertEqual(len(fake.calls), 1)
        code, out, err, fake = self.run_main(
            ["vm", "x", "grep sleep foo.py"], [fake_result(sc)])
        self.assertEqual(code, 0)
        self.assertNotIn("warning", err)
        code, out, err, fake = self.run_main(
            ["vm", "--allow-sleep", "x", "sleep 120"], [fake_result(sc)])
        self.assertNotIn("warning", err)
        code, out, err, fake = self.run_main(
            ["vm", "x", "while ! test -f x; do sleep 5; done"],
            [fake_result(sc)])
        self.assertIn("warning: sleep", err)

    def test_enoent_hint_no_cold_daemon_even_on_stale_socket(self):
        sock_dir = os.path.join(self.tmp.name, "socks")
        os.makedirs(sock_dir)
        # Stale socket file on disk (no listener): must NOT call client.py.
        stale = os.path.join(sock_dir, ".pi-muse-mcp.sock")
        with open(stale, "w") as fh:
            fh.write("")
        with mock.patch.dict(os.environ,
                             {"MCP_CLI_SOCK_DIR": sock_dir}):
            sc = {"entries": [{"path": "missing.txt",
                               "error": "no such file or directory"}]}
            code, out, err, fake = self.run_main(
                ["vm", "--probe-other", "r", "missing.txt"],
                [fake_result(sc)])
            self.assertEqual(code, 1)
            # Only the original read; stale socket never spawns client.py.
            self.assertEqual(len(fake.calls), 1)

    def test_enoent_hint_local_and_sibling_repo(self):
        local = os.path.join(self.tmp.name, "here.txt")
        with open(local, "w") as fh:
            fh.write("x")
        data = {"schema_version": 1, "hosts": {
            "vm": {"default_env": {}, "repos": {}},
            "pi": {"default_env": {}, "repos": {
                "remote-mcp": {"path": "~/workspace/dev/repos/remote-mcp",
                               "env": {}, "pinned": True}}}}}
        mcp_lib.save_repos(data)
        sc = {"entries": [{"path": local,
                           "error": "no such file or directory"}]}
        code, out, err, fake = self.run_main(
            ["vm", "r", local], [fake_result(sc)])
        self.assertIn("exists locally on the Muse VM", err)
        sc = {"entries": [{
            "path": "/home/muse/workspace/dev/repos/remote-mcp/x.go",
            "error": "no such file or directory"}]}
        code, out, err, fake = self.run_main(
            ["vm", "r", "/home/muse/workspace/dev/repos/remote-mcp/x.go"],
            [fake_result(sc)])
        self.assertIn("under @remote-mcp on pi", err)


if __name__ == "__main__":
    unittest.main()
