"""F3 CLI volume: batch slim, caps (incl. B3 error exemption),
code-search window, directory listing, notice order.

Payloads use the real server shapes (internal/host/files.go,
process.go, search.go, extra.go, tools2.go, atomic_edit.go), with
the fields the slim formats drop still present.
"""
import io
import json
import os
import subprocess
import sys
import types
import unittest
from contextlib import redirect_stdout
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_t0a import CLI_DIR, T0aBase, fake_result, mcp  # noqa: E402
import mcp_shortcuts  # noqa: E402


def read_entry(path="/home/muse/repo/README.md", content="hello\n",
               **extra):
    entry = {"path": path, "size": len(content), "mode": "-rw-r--r--",
             "modified_at": "2026-12-25T00:00:00Z", "type": "file",
             "encoding": "utf8", "content": content, "start_line": 1,
             "end_line": 1, "truncated": False, "scanned_bytes": 6,
             "invalid_utf8_replaced": False, "sha256": "a" * 64}
    entry.update(extra)
    return entry


def exec_sc(output="hi\n", **extra):
    sc = {"session_id": "b" * 32, "pid": 4242, "running": False,
          "tty": False, "started_at": "2026-12-25T00:00:00Z",
          "cwd": "/home/muse/repo", "command": "echo hi",
          "command_truncated": False, "command_bytes": 7,
          "buffered_bytes": 0, "dropped_bytes_total": 0,
          "timed_out": False, "exit_code": 0,
          "finished_at": "2026-12-25T00:00:01Z", "output": output,
          "output_bytes": len(output), "offset": 0,
          "next_offset": len(output), "skipped_bytes": 0,
          "dropped_bytes": 0, "truncated": False,
          "has_more_output": False}
    sc.update(extra)
    return sc


def search_sc(**extra):
    sc = {"root": "/home/muse/repo", "files_visited": 10,
          "dirs_visited": 2, "truncated": False,
          "skipped": {"binary": 0, "too_large": 0, "unreadable": 0,
                      "symlinks": 0, "dependency_dirs": 0},
          "mode": "content", "matched_files": 1,
          "matches": [{"path": "internal/host/extra.go", "line": 41,
                       "text": "func boundedDiff() {"}]}
    sc.update(extra)
    return sc


def git_status_sc(**extra):
    sc = {"available": True, "path": "/home/muse/repo",
          "branch": "mcp-friction2-f3", "upstream": "origin/main",
          "ahead": "1", "behind": "0", "staged": 1, "unstaged": 2,
          "untracked": 3, "conflicted": 0,
          "files": [{"status": "M.", "path": "a.go"}],
          "files_truncated": False}
    sc.update(extra)
    return sc


class F3Base(T0aBase):
    def setUp(self):
        super().setUp()
        self.spill = os.path.join(self.tmp.name, "spill")
        env = mock.patch.dict(os.environ, {"MCP_SPILL_DIR": self.spill})
        env.start()
        self.addCleanup(env.stop)

    def run_batch(self, entries, stdin, prefix=()):
        return self.run_main(["vm", *prefix, "b"], [entries],
                             stdin=stdin)

    def run_generic(self, argv, results):
        client = os.path.join(self.tmp.name, "bin", "client.py")
        with mock.patch.object(mcp, "client_path", lambda host: client):
            return self.run_main(argv, results)


class TestBatchSlim(F3Base):
    def test_read_content_only_and_multi_entry_headers(self):
        batch = [{"name": "read", "result": fake_result(
            {"entries": [read_entry()]})}]
        code, out, err, _ = self.run_batch(batch, "read {}\n")
        self.assertEqual(code, 0, err)
        self.assertIn("hello\n", out)
        for dropped in ("sha256", "modified_at", "scanned_bytes",
                        "start_line"):
            self.assertNotIn(dropped, out)
        batch = [{"name": "read", "result": fake_result({"entries": [
            read_entry("/x/a.txt", "aaa\n"),
            read_entry("/x/b.txt", "bbb\n")]})}]
        code, out, err, _ = self.run_batch(batch, "read {}\n")
        self.assertIn("== /x/a.txt\naaa\n== /x/b.txt\nbbb\n", out)

    def test_read_errors_truncated_binary_and_unknown_key(self):
        entries = [
            {"path": "/x/missing", "error": "no such file"},
            read_entry("/x/big", "partial\n", truncated=True, size=999),
            {"path": "/x/bin", "size": 3, "mode": "-rw-r--r--",
             "modified_at": "t", "type": "file", "binary": True,
             "note": "NUL bytes detected", "truncated": False},
        ]
        batch = [{"name": "read",
                  "result": fake_result({"entries": entries})}]
        code, out, err, _ = self.run_batch(batch, "read {}\n")
        self.assertIn("/x/missing: no such file", out)
        self.assertIn("[truncated size=999]", out)
        self.assertIn("NUL bytes detected", out)
        self.assertIn('"binary": true', out)
        # Unknown future field: JSON fallback, never silently dropped.
        entry = read_entry(content="x\n", future_field="keepme")
        batch = [{"name": "read", "result": fake_result(
            {"entries": [entry]})}]
        code, out, err, _ = self.run_batch(batch, "read {}\n")
        self.assertIn("keepme", out)
        self.assertIn("future_field", out)

    def test_exec_output_and_status_lines(self):
        cases = [
            (exec_sc(), ["hi"], ["[exit", "[running"]),
            (exec_sc("boom\n", exit_code=7), ["boom", "[exit 7]"], []),
            (exec_sc("", exit_code=-1, signal="TERM"),
             ["[signal TERM]"], []),
            (exec_sc("slow\n", timed_out=True, exit_code=124),
             ["[exit 124]", "[timed_out]"], []),
            (exec_sc("x\n", dropped_bytes=12, truncated=True),
             ["[dropped_bytes=12]"], []),
            (exec_sc("part\n", running=True, exit_code=None),
             [f"[running; resume: vm attach {'b' * 32}]"], []),
            (exec_sc("x\n", stdin_pending=True,
                     stdin_note="input still queued"),
             ["[stdin_pending]", "[input still queued]"], []),
        ]
        for sc, present, absent in cases:
            if sc.get("exit_code") is None:
                del sc["exit_code"]
            batch = [{"name": "exec_command",
                      "result": fake_result(sc)}]
            code, out, err, _ = self.run_batch(
                batch, 'exec_command {"cmd":"x"}\n')
            for needle in present:
                self.assertIn(needle, out, sc)
            for needle in absent:
                self.assertNotIn(needle, out, sc)
            self.assertNotIn("command_bytes", out)
            self.assertNotIn("session_id", out.replace(
                f"vm attach {'b' * 32}", ""))

    def test_search_lines_context_files_and_notes(self):
        sc = search_sc(truncated=True, truncated_reason="max_results",
                       skipped={"binary": 2, "too_large": 0,
                                "unreadable": 1, "symlinks": 0,
                                "dependency_dirs": 1},
                       skipped_dependency_dirs=["node_modules"])
        batch = [{"name": "search", "result": fake_result(sc)}]
        code, out, err, _ = self.run_batch(
            batch, 'search {"pattern":"boundedDiff","path":"src"}\n')
        self.assertIn("src/internal/host/extra.go:41:"
                      "func boundedDiff() {", out)
        self.assertIn("[truncated: max_results]", out)
        self.assertIn("[skipped binary=2 unreadable=1 "
                      "dependency_dirs=1]", out)
        self.assertIn("[skipped_dependency_dirs: node_modules]", out)
        self.assertNotIn("files_visited", out)
        # Context and files mode share the vm search format.
        sc = search_sc(matches=[{"path": "a.go", "line": 5,
                                 "text": "hit", "before": ["b4"],
                                 "after": ["a6"]}])
        batch = [{"name": "search", "result": fake_result(sc)}]
        code, out, err, _ = self.run_batch(batch, "search {}\n")
        self.assertIn("a.go-4-b4\na.go:5:hit\na.go-6-a6", out)
        sc = {"root": "/r", "files_visited": 2, "dirs_visited": 1,
              "truncated": False, "mode": "files",
              "entries": [{"path": "a.go", "type": "file", "size": 3},
                          {"path": "vendor", "type": "directory",
                           "contents_skipped": True}]}
        batch = [{"name": "search", "result": fake_result(sc)}]
        code, out, err, _ = self.run_batch(batch, "search {}\n")
        self.assertIn("a.go\nvendor [contents_skipped]", out)
        sc = search_sc(matches=[], matched_files=0)
        batch = [{"name": "search", "result": fake_result(sc)}]
        code, out, err, _ = self.run_batch(batch, "search {}\n")
        self.assertIn("[no matches]", out)

    def test_git_formats_and_unavailable(self):
        entries = [
            {"name": "git_status",
             "result": fake_result(git_status_sc(
                 files_truncated=True))},
            {"name": "git_log", "result": fake_result({
                "available": True, "path": "/r", "commits": [
                    {"hash": "a" * 40, "short": "abc1234",
                     "author": "Someone",
                     "date": "2026-12-25T10:00:00+09:00",
                     "subject": "cli: thing"}]})},
            {"name": "git_diff", "result": fake_result({
                "available": True, "path": "/r", "staged": False,
                "stat": "a.go | 2 +-", "diff": "+x\n",
                "diff_truncated": True})},
            {"name": "git_show", "result": fake_result({
                "available": True, "path": "/r", "ref": "HEAD",
                "header_and_stat": "hdr", "diff": "+y\n",
                "diff_truncated": False})},
            {"name": "git_blame", "result": fake_result({
                "available": True, "path": "/r", "file": "a.go",
                "lines": [{"commit": "abc123", "line": 7,
                           "content": "code", "author": "Someone",
                           "date": "2026-12-25T00:00:00Z",
                           "summary": "s"}],
                "truncated": True})},
            {"name": "git_status", "result": fake_result({
                "available": False, "path": "/notrepo",
                "error": "fatal: not a git repository"})},
        ]
        stdin = "".join(f"{e['name']} {{}}\n" for e in entries)
        code, out, err, _ = self.run_batch(entries, stdin)
        self.assertIn("[juju-vm] ## mcp-friction2-f3...origin/main "
                      "(+1/-0) [staged:1 unstaged:2 untracked:3]", out)
        self.assertIn("M. a.go\n[files truncated]", out)
        self.assertIn("abc1234 2026-12-25 cli: thing", out)
        self.assertNotIn("Someone", out)
        self.assertIn("a.go | 2 +-\n\n+x\n[diff truncated by server]",
                      out)
        self.assertIn("hdr\n\n+y", out)
        self.assertIn("abc123     7 code\n[truncated]", out)
        self.assertIn("[available:false] /notrepo: "
                      "fatal: not a git repository", out)

    def test_other_tool_json_minus_nulls_and_shape_fallback(self):
        sc = {"entries": [{"path": "/x", "exists": True,
                           "symlink_target": None,
                           "nested": {"keep": 1, "drop": None}}]}
        batch = [{"name": "file_info", "result": fake_result(sc)}]
        code, out, err, _ = self.run_batch(batch, "file_info {}\n")
        self.assertIn('"keep": 1', out)
        self.assertNotIn("null", out)
        self.assertNotIn("symlink_target", out)
        # Known tool, unexpected shape: JSON fallback.
        batch = [{"name": "read", "result": fake_result(
            {"entries": "notalist", "extra": 1})}]
        code, out, err, _ = self.run_batch(batch, "read {}\n")
        self.assertIn("notalist", out)

    def test_is_error_prints_text_and_structured_content(self):
        sc = {"dry_run": False, "atomic_across_files": False,
              "files": [
                  {"path": "/x/a", "status": "rolled_back",
                   "previous_sha256": "a" * 64, "replacements": 1,
                   "bytes_before": 3, "bytes_after": 4,
                   "sha256": "a" * 64, "diff": "+x\n",
                   "diff_truncated": False},
                  {"path": "/x/b", "status": "rollback_failed",
                   "error": "rename failed; staged original kept",
                   "previous_sha256": "b" * 64, "replacements": 1,
                   "bytes_before": 3, "bytes_after": 4}]}
        result = fake_result(
            sc, [{"type": "text",
                  "text": "atomic_edit commit failed: boom"}],
            is_error=True)
        batch = [{"name": "atomic_edit", "result": result}]
        code, out, err, _ = self.run_batch(batch, "atomic_edit {}\n")
        self.assertEqual(code, 1)
        self.assertIn("(ERR)", out)
        self.assertIn("atomic_edit commit failed: boom", out)
        self.assertIn("rollback_failed", out)
        self.assertIn("staged original kept", out)
        # Same text in structuredContent is not printed twice.
        result = fake_result(
            {"error": "boom"}, [{"type": "text", "text": "boom"}],
            is_error=True)
        batch = [{"name": "device_info", "result": result}]
        code, out, err, _ = self.run_batch(batch, "device_info\n")
        self.assertEqual(out.count("boom"), 1)

    def test_rig_batch_shape_under_7_8kb(self):
        # rig/batch.txt: read README (6.1KB content), git_status,
        # exec echo hi, search boundedDiff, file_info README.
        readme = ("# remote-mcp\n" + "line of readme text\n" * 290)
        entries = [
            {"name": "read", "result": fake_result(
                {"entries": [read_entry(content=readme)]})},
            {"name": "git_status",
             "result": fake_result(git_status_sc())},
            {"name": "exec_command",
             "result": fake_result(exec_sc())},
            {"name": "search", "result": fake_result(search_sc())},
            {"name": "file_info", "result": fake_result({"entries": [
                {"path": "/home/muse/repo/README.md", "exists": True,
                 "mode": "-rw-r--r--", "mode_octal": "0644",
                 "size_bytes": len(readme),
                 "modified": "2026-12-25T00:00:00Z", "is_dir": False,
                 "is_symlink": False, "uid": 1000, "gid": 1000,
                 "inode": 123, "hard_links": 1}]})},
        ]
        stdin = ("read {}\ngit_status {}\nexec_command {}\n"
                 "search {}\nfile_info {}\n")
        code, out, err, _ = self.run_batch(entries, stdin)
        self.assertEqual(code, 0, err)
        self.assertLess(len(out.encode()), 7800)
        self.assertIn(readme, out)


class TestCaps(F3Base):
    def big_batch(self, middle, lined=False):
        # lined: many-line blocks, so the head/tail newline snap
        # cannot shrink the display past the middle entry -- a
        # middle omission is actually observable (B2).
        big = ("x" * 99 + "\n") * 300 if lined else "x" * 20000 + "\n"
        entries = [
            {"name": "read", "result": fake_result(
                {"entries": [read_entry("/x/a", big)]})},
            middle,
            {"name": "read", "result": fake_result(
                {"entries": [read_entry("/x/c", big)]})},
        ]
        stdin = f"read {{}}\n{middle['name']} {{}}\nread {{}}\n"
        return entries, stdin

    def capper(self, cap):
        ctx = types.SimpleNamespace(cap=cap, host="vm",
                                    label="juju-vm")
        return mcp_shortcuts.Capper(ctx)

    def test_default_cap_batch_and_pointer_last(self):
        entries, stdin = self.big_batch(
            {"name": "exec_command",
             "result": fake_result(exec_sc("middle\n"))})
        code, out, err, _ = self.run_batch(entries, stdin)
        self.assertEqual(code, 0, err)
        lines = out.splitlines()
        self.assertRegex(
            [ln for ln in lines if "chars omitted" in ln][0],
            r"^\[\.\.\. \d+ chars omitted \.\.\.\]$")
        self.assertIn("output capped at 32768 chars", lines[-1])
        self.assertIn("(--cap 0 for all)", lines[-1])
        self.assertEqual(len(os.listdir(self.spill)), 1)

    def test_b3_error_in_middle_exempts_default_cap(self):
        # exit!=0 in the omitted middle must print in full (B3).
        entries, stdin = self.big_batch(
            {"name": "exec_command", "result": fake_result(
                exec_sc("failure detail here\n", exit_code=7))})
        code, out, err, _ = self.run_batch(entries, stdin)
        self.assertIn("failure detail here", out)
        self.assertIn("[exit 7]", out)
        self.assertNotIn("output capped", out)
        self.assertNotIn("chars omitted", out)
        self.assertFalse(os.path.exists(self.spill))
        # isError and rollback / available:false exempt too.
        for middle in (
                {"name": "exec_command", "result": fake_result(
                    {"files": [{"status": "rollback_failed",
                                "path": "/x"}]},
                    [{"type": "text", "text": "commit failed"}],
                    is_error=True)},
                {"name": "git_status", "result": fake_result({
                    "available": False, "path": "/r",
                    "error": "not a repo"})},
                {"name": "read", "result": fake_result({"entries": [
                    {"path": "/x/missing",
                     "error": "no such file"}]})}):
            entries, stdin = self.big_batch(middle)
            stdin = stdin.replace("exec_command", middle["name"])
            code, out, err, _ = self.run_batch(entries, stdin)
            self.assertNotIn("output capped", out, middle)
            self.assertFalse(os.path.exists(self.spill), middle)

    def test_explicit_cap_still_caps_errors_and_cap0_disables(self):
        entries, stdin = self.big_batch(
            {"name": "exec_command", "result": fake_result(
                exec_sc("failure\n", exit_code=7))})
        code, out, err, _ = self.run_batch(
            entries, stdin, prefix=("--cap", "500"))
        self.assertIn("output capped at 500 chars", out)
        self.assertNotIn("(--cap 0 for all)", out)
        code, out, err, _ = self.run_batch(
            entries, stdin, prefix=("--cap", "0"))
        self.assertNotIn("output capped", out)
        self.assertIn("failure", out)
        with mock.patch.dict(os.environ, {"MCP_MAX_CHARS": "500"}):
            code, out, err, _ = self.run_batch(entries, stdin)
            self.assertIn("output capped at 500 chars", out)
            # --cap 0 beats MCP_MAX_CHARS.
            code, out, err, _ = self.run_batch(
                entries, stdin, prefix=("--cap", "0"))
            self.assertNotIn("output capped", out)
        with mock.patch.dict(os.environ, {"MCP_MAX_CHARS": "0"}):
            code, out, err, _ = self.run_batch(entries, stdin)
            self.assertNotIn("output capped", out)
        code, out, err, fake = self.run_main(
            ["vm", "--cap", "-1", "b"], [], stdin="device_info\n")
        self.assertEqual(code, 2)
        self.assertEqual(fake.calls, [])

    def test_batch_json_no_default_and_under_cap_no_spill_dir(self):
        big = {"blob": "x" * 40000}
        entries = [{"name": "device_info",
                    "result": fake_result(big)}]
        code, out, err, _ = self.run_main(
            ["vm", "b", "--json"], [entries], stdin="device_info\n")
        self.assertNotIn("output capped", out)
        self.assertIn("x" * 40000, out)
        self.assertFalse(os.path.exists(self.spill))
        entries = [{"name": "device_info",
                    "result": fake_result({"hostname": "juju-vm"})}]
        code, out, err, _ = self.run_batch(entries, "device_info\n")
        self.assertIn("juju-vm", out)
        self.assertFalse(os.path.exists(self.spill))

    def test_generic_default_cap_error_exempt_and_cap0(self):
        big = {"blob": "x" * 40000}
        code, out, err, _ = self.run_generic(
            ["vm", "device_info", "{}"], [fake_result(big)])
        lines = out.splitlines()
        self.assertIn("output capped at 32768 chars", lines[-1])
        self.assertIn("(--cap 0 for all)", lines[-1])
        code, out, err, _ = self.run_generic(
            ["vm", "--cap", "0", "device_info", "{}"],
            [fake_result(big)])
        self.assertIn("x" * 40000, out)
        self.assertNotIn("output capped", out)
        # Error present: no default cap, wherever it sits.
        sc = exec_sc("y" * 40000 + "\nfailure\n", exit_code=7)
        code, out, err, _ = self.run_generic(
            ["vm", "exec_command", '{"cmd":"x"}'], [fake_result(sc)])
        self.assertIn("failure", out)
        self.assertNotIn("output capped", out)
        sc = {"available": False, "error": "not a repo",
              "blob": "z" * 40000}
        code, out, err, _ = self.run_generic(
            ["vm", "git_status", "{}"], [fake_result(sc)])
        self.assertIn("not a repo", out)
        self.assertNotIn("output capped", out)

    def test_exec_and_read_have_no_default_cap(self):
        big = "x" * 40000 + "\n"
        code, out, err, _ = self.run_main(
            ["vm", "x", "big"],
            [fake_result(exec_sc(big))])
        self.assertEqual(out, big)
        code, out, err, _ = self.run_main(
            ["vm", "r", "/x/big"],
            [fake_result({"entries": [read_entry("/x/big", big)]})])
        self.assertEqual(out, big)
        self.assertFalse(os.path.exists(self.spill))

    def test_spill_failure_prints_full_batch_output(self):
        real = os.path.join(self.tmp.name, "real-spill")
        os.makedirs(real)
        os.symlink(real, self.spill)
        entries = [{"name": "device_info", "result": fake_result(
            {"blob": "x" * 1000})}]
        code, out, err, _ = self.run_batch(
            entries, "device_info\n", prefix=("--cap", "100"))
        self.assertEqual(code, 0)
        self.assertIn("x" * 1000, out)
        self.assertIn("cap spill failed", err)
        self.assertIn("printing full output", err)

    def test_has_error_scans_structure_not_text(self):
        self.assertFalse(mcp_shortcuts.has_error(
            {"output": '{"error": "boom", "exit_code": 7}'}))
        self.assertFalse(mcp_shortcuts.has_error(
            {"exit_code": 0, "available": True, "error": ""}))
        self.assertTrue(mcp_shortcuts.has_error(
            {"files": [{"status": "rollback_conflict"}]}))
        self.assertTrue(mcp_shortcuts.has_error(
            {"entries": [{"exists": False, "error": "missing"}]}))

    def test_must_show_in_lined_middle_exempts_default_cap(self):
        # B2: resume handles and loss indicators in the omitted
        # middle must exempt the whole batch, like B3 errors.
        # Lined blocks make the omission observable: the control
        # below (all false/zero) is capped and loses its needle.
        entries, stdin = self.big_batch(
            {"name": "exec_command", "result": fake_result(
                exec_sc("middle-needle\n"))}, lined=True)
        code, out, err, _ = self.run_batch(entries, stdin)
        self.assertIn("output capped at 32768 chars", out)
        self.assertNotIn("middle-needle", out)
        self.assertEqual(len(os.listdir(self.spill)), 1)
        os.unlink(os.path.join(self.spill,
                               os.listdir(self.spill)[0]))
        resume = f"vm attach {'b' * 32}"
        cases = [
            ("exec_command", exec_sc("part\n", running=True),
             f"[running; resume: {resume}]"),
            ("exec_command", exec_sc("part\n", has_more_output=True),
             f"[has_more_output; resume: {resume}]"),
            ("exec_command", exec_sc("x\n", dropped_bytes=12),
             "[dropped_bytes=12]"),
            ("exec_command", exec_sc("x\n", dropped_bytes_total=34),
             "[dropped_bytes=34]"),
            ("exec_command", exec_sc("x\n", skipped_bytes=56),
             "[skipped_bytes=56]"),
            ("exec_command", exec_sc("x\n", stdin_pending=True),
             "[stdin_pending]"),
            ("read", {"entries": [read_entry(
                "/x/big", "partial\n", truncated=True, size=999)]},
             "[truncated size=999]"),
            ("search", search_sc(truncated=True,
                                 truncated_reason="max_results"),
             "[truncated: max_results]"),
            ("search", search_sc(skipped={
                "binary": 2, "too_large": 0, "unreadable": 0,
                "symlinks": 0, "dependency_dirs": 0}),
             "[skipped binary=2]"),
            ("search", search_sc(
                skipped_dependency_dirs=["node_modules"]),
             "[skipped_dependency_dirs: node_modules]"),
            ("git_diff", {"available": True, "path": "/r",
                          "staged": False, "stat": "a.go | 2 +-",
                          "diff": "+x\n", "diff_truncated": True},
             "[diff truncated by server]"),
            ("git_status", git_status_sc(files_truncated=True),
             "[files truncated]"),
            ("device_info", {"hostname": "juju-vm", "errors": {
                "failed_user_units": "boom-needle"}}, "boom-needle"),
            ("device_info", {"totals": {"errors": 3},
                             "complete": True}, '"errors": 3'),
            ("device_info", {"ok": False, "action": "start"},
             '"ok": false'),
            ("device_info", {"complete": False,
                             "totals": {"errors": 0}},
             '"complete": false'),
        ]
        for name, sc, needle in cases:
            with self.subTest(name=name, needle=needle):
                entries, stdin = self.big_batch(
                    {"name": name, "result": fake_result(sc)},
                    lined=True)
                code, out, err, _ = self.run_batch(entries, stdin)
                self.assertIn(needle, out)
                self.assertNotIn("output capped", out)
                self.assertNotIn("chars omitted", out)
                self.assertEqual(os.listdir(self.spill), [])
        # Generic output shares the predicate: a running exec
        # result is never default-capped away from its handle.
        sc = exec_sc(("y" * 99 + "\n") * 400, running=True)
        code, out, err, _ = self.run_generic(
            ["vm", "exec_command", '{"cmd":"x"}'], [fake_result(sc)])
        self.assertIn('"running": true', out)
        self.assertIn("b" * 32, out)
        self.assertNotIn("output capped", out)

    def test_must_show_predicate_falsey_and_extra_shapes(self):
        falsey = [
            {"running": False, "has_more_output": False,
             "truncated": False, "diff_truncated": False,
             "files_truncated": False, "command_truncated": False,
             "dropped_bytes": 0, "dropped_bytes_total": 0,
             "skipped_bytes": 0, "stdin_pending": False,
             "ok": True, "complete": True, "partial": False,
             "contents_skipped": False,
             "invalid_utf8_replaced": False, "errors": {},
             "skipped": {"binary": 0, "unreadable": 0},
             "skipped_dependency_dirs": [], "truncated_reason": ""},
            {"errors": []}, {"errors": 0}, {"errors": ""},
            {"totals": {"errors": 0, "warnings": 5}},
            {"status": 500},  # http_probe data, not a tool error
        ]
        for value in falsey:
            self.assertFalse(mcp_shortcuts.has_error(value), value)
        truthy = [
            {"command_truncated": True},
            {"listening_tcp_truncated": True},
            {"contents_skipped": True}, {"partial": True},
            {"invalid_utf8_replaced": True},
            {"errors": ["boom"]}, {"errors": "boom"},
            {"skipped": {"binary": 1}},
            {"stdin_note": "input still queued"},
        ]
        for value in truthy:
            self.assertTrue(mcp_shortcuts.has_error(value), value)

    def test_cap_above_wire_cap_prints_everything(self):
        # B1: explicit cap > WIRE_CAP, total in (WIRE_CAP, cap]
        # spilled early and then printed the cleared chunks: 0.
        pattern = "0123456789abcdef\n" * 300000
        for cap, total in ((5000000, 4500001),
                           (mcp_shortcuts.WIRE_CAP + 10,
                            mcp_shortcuts.WIRE_CAP + 10)):
            with self.subTest(cap=cap, total=total):
                text = pattern[:total]
                capper = self.capper(cap)
                capper.feed(text[:2000000])
                capper.feed(text[2000000:4000000])
                capper.feed(text[4000000:])
                out = io.StringIO()
                with redirect_stdout(out):
                    capper.finish()
                self.assertEqual(out.getvalue(), text)
                # Printed in full: no orphan spill file or pointer.
                self.assertEqual(os.listdir(self.spill), [])

    def test_spill_failure_after_construction_head_tail(self):
        # B1: spill dir swapped for a symlink after the pre-run
        # check. Streaming continues, head/tail print, and the
        # final line says spill failed / middle lost -- no None
        # pointer, no exception masking the command's outcome.
        capper = self.capper(1000)
        real = os.path.join(self.tmp.name, "real-spill")
        os.makedirs(real)
        os.rmdir(self.spill)
        os.symlink(real, self.spill)
        capper.feed("HEAD-NEEDLE\n" + ("h" * 99 + "\n") * 20)
        capper.feed(("m" * 99 + "\n") * 40)
        capper.feed(("t" * 99 + "\n") * 20 + "TAIL-NEEDLE\n")
        out = io.StringIO()
        with redirect_stdout(out):
            capper.finish()
            capper.finish()  # idempotent, no double print
        text = out.getvalue()
        self.assertIn("HEAD-NEEDLE", text)
        self.assertIn("TAIL-NEEDLE", text)
        self.assertNotIn("m" * 99, text)
        self.assertIn("spill failed", text)
        self.assertIn("middle lost", text)
        self.assertNotIn("None", text)
        self.assertNotIn("full output", text)
        # Same failure under a cap above the wire cap, with the
        # total fitting the cap: head is the whole output, so it
        # prints in full despite the failed spill.
        os.unlink(self.spill)
        capper = self.capper(5000000)
        os.rmdir(self.spill)
        os.symlink(real, self.spill)
        text = ("0123456789abcdef\n" * 300000)[:4500001]
        capper.feed(text)
        out = io.StringIO()
        with redirect_stdout(out):
            capper.finish()
        self.assertEqual(out.getvalue(), text)

    def test_spill_write_and_close_failure_head_tail(self):
        # B1: ENOSPC on write, then on close, after spilling has
        # started. Neither raises out of feed/finish; the partial
        # spill file is named as partial, never as full output.
        for mode in ("write", "close"):
            with self.subTest(mode=mode):
                capper = self.capper(1000)
                capper.feed("HEAD-NEEDLE\n" + ("h" * 99 + "\n") * 30)
                self.assertIsNotNone(capper.spill_path)
                capper._fh.close()
                fh = mock.Mock()
                err = OSError("No space left on device")
                if mode == "write":
                    fh.write.side_effect = err
                else:
                    fh.close.side_effect = err
                capper._fh = fh
                if mode == "write":
                    capper.note_tail_switch()  # same failure path
                capper.feed(("t" * 99 + "\n") * 30 + "TAIL-NEEDLE\n")
                out = io.StringIO()
                with redirect_stdout(out):
                    capper.finish()
                text = out.getvalue()
                self.assertIn("HEAD-NEEDLE", text)
                self.assertIn("TAIL-NEEDLE", text)
                self.assertIn("spill failed", text)
                self.assertIn("middle lost", text)
                self.assertIn("partial spill:", text)
                self.assertNotIn("full output", text)
                self.assertNotIn("None", text)

    def test_cap_text_spill_failure_after_construction_full(self):
        # B1/M8: cap_text holds the full text, so a spill failure
        # at feed time (after the constructor check passed) still
        # prints everything, not just head/tail.
        os.makedirs(self.spill)
        boom = mcp_shortcuts.CliError(
            "--cap: spill dir is a symlink; refused")
        entries = [{"name": "device_info", "result": fake_result(
            {"blob": "x" * 1000})}]
        with mock.patch.object(
                mcp_shortcuts, "_spill_dir",
                side_effect=[self.spill, boom]):
            code, out, err, _ = self.run_batch(
                entries, "device_info\n", prefix=("--cap", "100"))
        self.assertEqual(code, 0)
        self.assertIn("x" * 1000, out)
        self.assertIn("cap spill failed", err)
        self.assertIn("printing full output", err)

    def test_drain_failure_still_prints_capped_output(self):
        # B1: a failed poll in the no-offsets drain loop must not
        # lose the buffered capped output, nor be masked by it.
        ctx = types.SimpleNamespace(cap=1000, host="vm",
                                    label="juju-vm", raw_ansi=False)
        capper = mcp_shortcuts.Capper(ctx)
        sc = {"session_id": "b" * 32, "running": True,
              "output": "HEAD-NEEDLE\n" + ("h" * 99 + "\n") * 30}
        out = io.StringIO()
        with mock.patch.object(
                mcp, "call",
                side_effect=mcp.ToolError("poll boom")), \
                redirect_stdout(out):
            with self.assertRaises(mcp.ToolError):
                mcp.drain_without_offsets(ctx, sc, capper)
        self.assertIn("HEAD-NEEDLE", out.getvalue())
        self.assertIn("output capped at 1000 chars", out.getvalue())


class TestCodeSearchWindow(F3Base):
    def result(self, body, start=100):
        return {"results": [{
            "path": "a.go", "start_line": start,
            "end_line": start + len(body) - 1, "symbol": "f",
            "snippet": "\n".join(body)}]}

    def test_default_window_marks_and_final_line(self):
        body = [f"filler{i}" for i in range(30)]
        body[20] = "rollback starts"
        body[22] = "concurrent write"
        body[24] = "conflict here"
        code, out, err, _ = self.run_main(
            ["vm", "code-search", "rollback", "concurrent", "write",
             "conflict"], [fake_result(self.result(body))])
        self.assertEqual(code, 0, err)
        # Earliest 10-line window holding all 4 words starts at
        # index 15 (lines 115-124); marks name the omitted ranges.
        self.assertIn("[+15 lines, 100-114]", out)
        self.assertIn("rollback starts", out)
        self.assertIn("conflict here", out)
        self.assertIn("[+5 lines, 125-129]", out)
        self.assertNotIn("filler0\n", out)
        self.assertEqual(out.splitlines()[-1],
                         "bodies cut to 10 lines; --lines 0 shows all")

    def test_window_tie_earliest_and_no_cut_no_final_line(self):
        body = [f"line{i}" for i in range(20)]
        body[2] = "alpha"
        body[15] = "alpha again"
        code, out, err, _ = self.run_main(
            ["vm", "code-search", "alpha"],
            [fake_result(self.result(body, start=1))])
        self.assertIn("alpha\n", out)
        self.assertNotIn("alpha again", out)
        self.assertNotIn("[+", out.split("line0")[0])
        body = [f"line{i}" for i in range(10)]
        code, out, err, _ = self.run_main(
            ["vm", "code-search", "line1"],
            [fake_result(self.result(body, start=1))])
        self.assertIn("line9", out)
        self.assertNotIn("bodies cut", out)

    def test_lines_n_first_n_and_zero_all(self):
        body = [f"line{i}" for i in range(30)]
        body[25] = "rollback concurrent write conflict"
        code, out, err, _ = self.run_main(
            ["vm", "code-search", "rollback", "--lines", "10"],
            [fake_result(self.result(body))])
        self.assertIn("line9", out)
        self.assertNotIn("rollback concurrent", out)
        self.assertIn("[... 20 more lines; --lines 30 to show all]",
                      out)
        self.assertNotIn("bodies cut", out)
        code, out, err, _ = self.run_main(
            ["vm", "code-search", "rollback", "--lines", "0"],
            [fake_result(self.result(body))])
        self.assertIn("rollback concurrent write conflict", out)
        self.assertNotIn("bodies cut", out)
        self.assertNotIn("[+", out)


class TestDirListing(F3Base):
    def dir_entry(self, total=250, truncated=False):
        subs = []
        for i in range(total):
            is_dir = i % 5 == 0
            subs.append({"name": f"entry{i:03d}",
                         "type": "drwxr-xr-x" if is_dir else "-rw-r--r--",
                         "directory": is_dir})
        return {"path": "/x/dir", "size": 4096, "mode": "drwxr-xr-x",
                "modified_at": "t", "type": "directory",
                "entries": subs, "truncated": truncated}

    def test_first_200_summary_exit3_and_all(self):
        sc = {"entries": [self.dir_entry()]}
        code, out, err, _ = self.run_main(
            ["vm", "r", "/x/dir"], [fake_result(sc)])
        self.assertEqual(code, 3)
        lines = out.splitlines()
        self.assertEqual(lines[0], "entry000/")
        self.assertEqual(lines[1], "entry001")
        self.assertEqual(
            lines[-1],
            "[250 entries: 50 dirs, 200 files; first 200 shown, "
            "--all for the rest]")
        self.assertEqual(len(lines), 201)
        code, out, err, _ = self.run_main(
            ["vm", "r", "--all", "/x/dir"], [fake_result(sc)])
        self.assertEqual(code, 0, err)
        self.assertEqual(len(out.splitlines()), 250)
        self.assertNotIn("entries:", out)

    def test_server_truncated_lower_bound_counts(self):
        sc = {"entries": [self.dir_entry(250, truncated=True)]}
        code, out, err, _ = self.run_main(
            ["vm", "r", "/x/dir"], [fake_result(sc)])
        self.assertEqual(code, 3)
        self.assertIn("[250+ entries: 50+ dirs, 200+ files; "
                      "first 200 shown, --all for the rest; "
                      "server truncated, count is a lower bound]",
                      out)
        code, out, err, _ = self.run_main(
            ["vm", "r", "--all", "/x/dir"], [fake_result(sc)])
        self.assertEqual(code, 3)
        self.assertIn("[250+ entries: 50+ dirs, 200+ files; "
                      "server truncated, count is a lower bound]",
                      out)
        self.assertNotIn("first 200 shown", out)

    def test_mixed_error_and_cut_status_and_batch_dir(self):
        sc = {"entries": [
            {"path": "/x/missing", "error": "no such file"},
            self.dir_entry()]}
        code, out, err, _ = self.run_main(
            ["vm", "r", "/x/missing", "/x/dir"], [fake_result(sc)])
        self.assertEqual(code, 1)  # error beats cut (3)
        self.assertIn("== /x/missing", out)
        self.assertIn("no such file", err)
        self.assertIn("first 200 shown", out)
        batch = [{"name": "read", "result": fake_result(
            {"entries": [self.dir_entry()]})}]
        code, out, err, _ = self.run_batch(batch, "read {}\n")
        self.assertIn("entry000/", out)
        self.assertIn("[250 entries: 50 dirs, 200 files; "
                      "first 200 shown, --all for the rest]", out)
        # --all after -- is a path, not the flag.
        sc = {"entries": [read_entry("--all", "content\n")]}
        code, out, err, fake = self.run_main(
            ["vm", "r", "--", "--all"], [fake_result(sc)])
        args = json.loads(fake.calls[0]["input"])
        self.assertEqual(args["paths"], ["--all"])


class TestNoticeOrder(F3Base):
    def test_notice_is_last_line_with_merged_streams(self):
        stub = os.path.join(self.tmp.name, "client_stub.py")
        payload = fake_result(search_sc(truncated=True))
        with open(stub, "w", encoding="utf-8") as fh:
            fh.write("import json, sys\n"
                     f"print(json.dumps({payload!r}))\n")
        env = dict(os.environ)
        env.update({"MCP_CLI_CLIENT_PY": stub,
                    "MCP_CLI_STATE_DIR": self.tmp.name,
                    "MCP_SPILL_DIR": self.spill})
        for key in ("VM_CWD", "PI_CWD", "MCP_CWD", "MCP_MAX_CHARS",
                    "MCP_RAW"):
            env.pop(key, None)
        proc = subprocess.run(
            [sys.executable, os.path.join(CLI_DIR, "mcp"),
             "vm", "search", "boundedDiff", "src"],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, env=env, timeout=30)
        self.assertEqual(proc.returncode, 3, proc.stdout)
        lines = proc.stdout.splitlines()
        self.assertEqual(lines[-1], "[truncated]")
        self.assertIn("boundedDiff", lines[0])


if __name__ == "__main__":
    unittest.main()
