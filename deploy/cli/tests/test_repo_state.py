"""F5 @repo divergence: beside git_status check, 300s/60s cache,
cold warning after output, warm warning before it, negative cache
for slow/failed checks (REVIEW-PLAN B1), lane/index.lock notes
(B2: one short call per TTL; server runs GIT_OPTIONAL_LOCKS=0),
and REVIEW-F5 B1-B3: lock never across cache IO, one claimed check
under parallel cold calls with no orphaned child, monotonic cache
with tombstone drops and mutation invalidation on every path.

The fake client dispatches by tool name, not by queue order: the
check thread and the command race, and either may reach the fake
first. That race is the design; the assertions pin call counts,
warning placement and cache contents, never which call was first.
"""
import io
import json
import os
import stat
import subprocess
import sys
import threading
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_t0a import CLI_DIR, T0aBase, fake_result, mcp  # noqa: E402
import mcp_lib  # noqa: E402

REPO_PATH = "/home/muse/workspace/dev/repos/remote-mcp"
KEY = f"vm:{REPO_PATH}"
WARNING = ("[juju-vm] warning: @remote-mcp (main) is 54 behind, "
           "27 ahead of origin/main as of the last fetch; results "
           "may be stale. Other trees: vm repos list")


def git_sc(**extra):
    sc = {"available": True, "path": REPO_PATH, "branch": "main",
          "upstream": "origin/main", "ahead": "27", "behind": "54",
          "staged": 0, "unstaged": 0, "untracked": 0,
          "conflicted": 0, "files": [], "files_truncated": False}
    sc.update(extra)
    return sc


class FakePopen:
    """subprocess.Popen stand-in for the beside-check child:
    communicate() runs the fake dispatch (draining, like the real
    pipes), terminate()/kill() record instead of signalling."""

    def __init__(self, fake, argv, stdin=None, stdout=None,
                 stderr=None, text=None):
        self.fake = fake
        self.argv = argv
        self.returncode = None
        self.terminated = False
        self.killed = False
        fake.procs.append(self)

    def communicate(self, input=None, timeout=None):
        proc = self.fake(self.argv, input=input, capture_output=True,
                         text=True, timeout=timeout)
        self.returncode = proc.returncode
        return proc.stdout, proc.stderr

    def terminate(self):
        self.terminated = True
        if self.returncode is None:
            self.returncode = -15

    def kill(self):
        self.killed = True
        if self.returncode is None:
            self.returncode = -9

    def poll(self):
        return self.returncode


class RepoFake:
    """subprocess.run/Popen stand-in dispatching by tool name."""

    def __init__(self, git_status=None, handlers=None):
        if git_status is None:
            git_status = lambda args: fake_result(git_sc())  # noqa: E731
        elif not callable(git_status):
            result = git_status
            git_status = lambda args: result  # noqa: E731
        self.git_status = git_status
        self.handlers = handlers or {}
        self.calls = []
        self.procs = []
        self._lock = threading.Lock()

    def popen(self, argv, stdin=None, stdout=None, stderr=None,
              text=None):
        return FakePopen(self, argv, stdin=stdin, stdout=stdout,
                         stderr=stderr, text=text)

    def __call__(self, argv, input=None, capture_output=True,
                 text=True, timeout=None):
        if "call-tool" in argv:
            tool = argv[argv.index("--name") + 1]
            args = json.loads(input) if input else {}
        elif "batch" in argv:
            tool, args = "batch", json.loads(input)
        elif "list-tools" in argv:
            tool, args = "list-tools", {}
        else:
            tool, args = argv[-1], {}
        with self._lock:
            self.calls.append({"tool": tool, "args": args,
                               "argv": argv, "timeout": timeout,
                               "capture_output": capture_output})
        if tool == "git_status":
            result = self.git_status(args)
        elif tool in self.handlers:
            result = self.handlers[tool](args)
        elif tool == "batch":
            result = [{"name": c["name"],
                       "result": fake_result({"ok": True})}
                      for c in args]
        elif tool == "list-tools":
            result = {"tools": [{"name": "device_info"}]}
        elif tool == "exec_command":
            result = fake_result(
                {"output": "hi\n", "running": False, "exit_code": 0,
                 "session_id": "a" * 32, "offset": 0,
                 "next_offset": 3})
        elif tool == "write_stdin":
            result = fake_result(
                {"output": "done\n", "running": False, "exit_code": 0,
                 "session_id": "a" * 32, "next_offset": 5})
        elif tool == "git_diff":
            result = fake_result(
                {"available": True, "path": REPO_PATH,
                 "diff": "diff text\n", "stat": ""})
        elif tool == "view_image":
            result = fake_result(
                {}, [{"type": "image", "path": "/tmp/x.png",
                      "bytes": 10}])
        else:
            result = fake_result({"ok": True, "tool": tool})
        if isinstance(result, subprocess.CompletedProcess):
            return result
        code = 1 if isinstance(result, dict) \
            and result.get("isError") else 0
        return subprocess.CompletedProcess(
            argv, code, json.dumps(result), "")

    def count(self, tool):
        with self._lock:
            return sum(1 for c in self.calls if c["tool"] == tool)

    def calls_for(self, tool):
        with self._lock:
            return [c for c in self.calls if c["tool"] == tool]


class RepoBase(T0aBase):
    def setUp(self):
        super().setUp()
        os.environ.pop("MCP_REPO_CHECK", None)  # opt back in
        self.seed_repo()

    def run_repo(self, argv, fake=None, stdin="", combined=False):
        fake = fake or RepoFake()
        out, err = io.StringIO(), io.StringIO()
        if combined:
            err = out
        client = os.path.join(self.tmp.name, "bin", "client.py")
        code = 0
        with mock.patch.object(mcp.subprocess, "run", fake), \
                mock.patch.object(mcp.subprocess, "Popen",
                                  fake.popen), \
                mock.patch.object(mcp, "client_path",
                                  lambda host: client), \
                mock.patch.object(sys, "stdin", io.StringIO(stdin)), \
                redirect_stdout(out), redirect_stderr(err):
            try:
                code = mcp.main(argv)
            except SystemExit as exc:
                code = exc.code
            except mcp_lib.CliError as exc:
                print(f"mcp: {exc}", file=sys.stderr)
                code = 2
            except mcp.ToolError as exc:
                print(exc.text, file=sys.stderr)
                code = 1
        return code, out.getvalue(), err.getvalue(), fake

    def entry(self, age=0, **extra):
        entry = {"checked_at": time.time() - age, "branch": "main",
                 "upstream": "origin/main", "ahead": "27",
                 "behind": "54"}
        entry.update(extra)
        return entry

    def seed_cache(self, entry, key=KEY):
        with open(mcp_lib.repo_state_path(), "w",
                  encoding="utf-8") as fh:
            json.dump({key: entry}, fh)

    def cache(self):
        return mcp_lib.load_repo_state()


class TestColdWarm(RepoBase):
    def test_cold_warns_after_output_and_caches(self):
        code, out, _err, fake = self.run_repo(
            ["vm", "@remote-mcp", "device_info", "{}"],
            combined=True)
        self.assertEqual(code, 0, out)
        self.assertIn('"ok": true', out)
        self.assertIn(WARNING, out)
        # Cold: warning after the command's own output.
        self.assertLess(out.index('"ok"'), out.index(WARNING))
        self.assertEqual(fake.count("git_status"), 1)
        self.assertEqual(fake.count("device_info"), 1)
        check = fake.calls_for("git_status")[0]
        self.assertEqual(check["args"], {"cwd": REPO_PATH})
        # Drain contract (communicate) + bounded thread.
        self.assertTrue(check["capture_output"])
        self.assertEqual(check["timeout"], 10)
        # Main command arguments unchanged by the check.
        self.assertEqual(fake.calls_for("device_info")[0]["args"], {})
        entry = self.cache()[KEY]
        self.assertEqual(entry["branch"], "main")
        self.assertEqual(entry["upstream"], "origin/main")
        self.assertEqual(entry["ahead"], "27")
        self.assertEqual(entry["behind"], "54")
        mode = stat.S_IMODE(os.stat(
            mcp_lib.repo_state_path()).st_mode)
        self.assertEqual(mode, 0o600)
        leftovers = [n for n in os.listdir(self.tmp.name)
                     if ".tmp." in n]
        self.assertEqual(leftovers, [])

    def test_warm_warns_before_output_no_check(self):
        self.seed_cache(self.entry(age=10))
        code, out, _err, fake = self.run_repo(
            ["vm", "@remote-mcp", "device_info", "{}"],
            combined=True)
        self.assertEqual(code, 0, out)
        self.assertLess(out.index(WARNING), out.index('"ok"'))
        self.assertEqual(fake.count("git_status"), 0)

    def test_two_calls_inside_ttl_one_check(self):
        fake = RepoFake()
        for _ in range(2):
            code, _out, err, _ = self.run_repo(
                ["vm", "@remote-mcp", "device_info", "{}"], fake)
            self.assertEqual(code, 0, err)
            self.assertIn(WARNING, err)
        self.assertEqual(fake.count("git_status"), 1)
        self.assertEqual(fake.count("device_info"), 2)

    def test_repo_and_sub_share_one_check(self):
        fake = RepoFake()
        code, _o, err, _ = self.run_repo(
            ["vm", "@remote-mcp", "device_info", "{}"], fake)
        self.assertEqual(code, 0, err)
        code, out, _e, _ = self.run_repo(
            ["vm", "@remote-mcp/deploy", "device_info", "{}"], fake,
            combined=True)
        self.assertEqual(code, 0, out)
        self.assertEqual(fake.count("git_status"), 1)
        # Second call was warm: warning before output.
        self.assertLess(out.index(WARNING), out.index('"ok"'))
        self.assertEqual(
            fake.calls_for("git_status")[0]["args"],
            {"cwd": REPO_PATH})

    def test_behind_zero_silent(self):
        fake = RepoFake(git_status=fake_result(
            git_sc(ahead="3", behind="0")))
        code, _out, err, _ = self.run_repo(
            ["vm", "@remote-mcp", "device_info", "{}"], fake)
        self.assertEqual(code, 0, err)
        self.assertNotIn("warning", err)
        self.assertEqual(self.cache()[KEY]["behind"], "0")

    def test_no_upstream_silent_and_cached(self):
        sc = git_sc(branch="feature")
        del sc["upstream"], sc["ahead"], sc["behind"]
        fake = RepoFake(git_status=fake_result(sc))
        for _ in range(2):
            code, _out, err, _ = self.run_repo(
                ["vm", "@remote-mcp", "device_info", "{}"], fake)
            self.assertEqual(code, 0, err)
            self.assertNotIn("warning", err)
        self.assertEqual(fake.count("git_status"), 1)

    def test_detached_head_silent_and_cached(self):
        sc = git_sc(branch="(detached")
        del sc["upstream"], sc["ahead"], sc["behind"]
        fake = RepoFake(git_status=fake_result(sc))
        for _ in range(2):
            code, _out, err, _ = self.run_repo(
                ["vm", "@remote-mcp", "device_info", "{}"], fake)
            self.assertEqual(code, 0, err)
            self.assertNotIn("warning", err)
        self.assertEqual(fake.count("git_status"), 1)
        self.assertIsNone(self.cache()[KEY]["branch"])

    def test_not_a_git_repo_silent_and_cached(self):
        fake = RepoFake(git_status=fake_result(
            {"available": False, "path": REPO_PATH,
             "error": "not a git repository"}))
        for _ in range(2):
            code, _out, err, _ = self.run_repo(
                ["vm", "@remote-mcp", "device_info", "{}"], fake)
            self.assertEqual(code, 0, err)
            self.assertNotIn("warning", err)
        self.assertEqual(fake.count("git_status"), 1)

    def test_exit_code_and_stdout_unchanged(self):
        fake = RepoFake(handlers={"exec_command": lambda args:
                                  fake_result(
                                      {"output": "out\n",
                                       "running": False,
                                       "exit_code": 7,
                                       "session_id": "a" * 32, "offset": 0,
                                       "next_offset": 4})})
        code, out, err, _ = self.run_repo(
            ["vm", "@remote-mcp", "x", "false"], fake)
        self.assertEqual(code, 7)
        self.assertEqual(out, "out\n")
        self.assertIn(WARNING, err)

    def test_command_error_still_warns_and_propagates(self):
        fake = RepoFake(handlers={"device_info": lambda args:
                                  fake_result(
                                      {}, [{"type": "text",
                                            "text": "boom"}],
                                      is_error=True)})
        code, _out, err, _ = self.run_repo(
            ["vm", "@remote-mcp", "device_info", "{}"], fake)
        self.assertEqual(code, 1)
        self.assertIn("boom", err)
        self.assertIn(WARNING, err)

    def test_git_diff_beside_check(self):
        # B2: git_status beside the user's own git command; the
        # diff output and exit code are untouched.
        code, out, err, fake = self.run_repo(
            ["vm", "@remote-mcp", "git", "diff"])
        self.assertEqual(code, 0, err)
        self.assertEqual(out, "diff text\n")
        self.assertIn(WARNING, err)
        self.assertEqual(fake.count("git_status"), 1)
        self.assertEqual(fake.count("git_diff"), 1)

    def test_batch_beside_check(self):
        code, out, err, fake = self.run_repo(
            ["vm", "@remote-mcp", "batch"], stdin="device_info {}\n")
        self.assertEqual(code, 0, err)
        self.assertIn("device_info", out)
        self.assertIn(WARNING, err)
        self.assertEqual(fake.count("git_status"), 1)
        self.assertEqual(fake.count("batch"), 1)

    def test_no_repo_no_check(self):
        code, _out, err, fake = self.run_repo(
            ["vm", "device_info", "{}"])
        self.assertEqual(code, 0, err)
        self.assertEqual(fake.count("git_status"), 0)
        self.assertNotIn("warning", err)


class TestCacheShapes(RepoBase):
    def test_expired_rechecks(self):
        self.seed_cache(self.entry(age=301))
        code, _out, err, fake = self.run_repo(
            ["vm", "@remote-mcp", "device_info", "{}"])
        self.assertEqual(code, 0, err)
        self.assertIn(WARNING, err)
        self.assertEqual(fake.count("git_status"), 1)
        self.assertLess(time.time() - self.cache()[KEY]["checked_at"],
                        60)

    def test_fresh_failed_marker_suppresses(self):
        self.seed_cache({"checked_at": time.time() - 10,
                         "failed": True})
        code, _out, err, fake = self.run_repo(
            ["vm", "@remote-mcp", "device_info", "{}"])
        self.assertEqual(code, 0, err)
        self.assertEqual(fake.count("git_status"), 0)
        self.assertNotIn("warning", err)

    def test_expired_failed_marker_rechecks(self):
        self.seed_cache({"checked_at": time.time() - 61,
                         "failed": True})
        code, _out, err, fake = self.run_repo(
            ["vm", "@remote-mcp", "device_info", "{}"])
        self.assertEqual(code, 0, err)
        self.assertEqual(fake.count("git_status"), 1)
        self.assertIn(WARNING, err)

    def test_corrupt_cache_ignored(self):
        with open(mcp_lib.repo_state_path(), "w") as fh:
            fh.write("{not json")
        code, _out, err, fake = self.run_repo(
            ["vm", "@remote-mcp", "device_info", "{}"])
        self.assertEqual(code, 0, err)
        self.assertEqual(fake.count("git_status"), 1)
        self.assertIn(WARNING, err)
        self.assertEqual(self.cache()[KEY]["behind"], "54")

    def test_future_dated_cache_ignored(self):
        self.seed_cache(self.entry(age=-3600, behind="0"))
        code, _out, err, fake = self.run_repo(
            ["vm", "@remote-mcp", "device_info", "{}"])
        self.assertEqual(code, 0, err)
        self.assertEqual(fake.count("git_status"), 1)
        self.assertIn(WARNING, err)

    def test_malformed_entry_ignored(self):
        for bad in ({"checked_at": "soon", "behind": "54"},
                    self.entry(behind="many"),
                    self.entry(checked_at=True),
                    "behind"):
            with self.subTest(bad=bad):
                self.seed_cache(bad)
                code, _out, err, fake = self.run_repo(
                    ["vm", "@remote-mcp", "device_info", "{}"])
                self.assertEqual(code, 0, err)
                self.assertEqual(fake.count("git_status"), 1)
                self.assertIn(WARNING, err)

    def test_unwritable_cache_never_an_error(self):
        # repo-state.json is a directory: load fails, save fails,
        # the command and the cold warning still work.
        os.makedirs(mcp_lib.repo_state_path())
        code, out, err, fake = self.run_repo(
            ["vm", "@remote-mcp", "device_info", "{}"])
        self.assertEqual(code, 0, err)
        self.assertIn('"ok": true', out)
        self.assertIn(WARNING, err)
        self.assertEqual(fake.count("git_status"), 1)

    def test_other_entries_preserved(self):
        other = "pi:/home/muse/workspace/dev/repos/remote-mcp"
        self.seed_cache(self.entry(age=9999), key=other)
        code, _out, err, _fake = self.run_repo(
            ["vm", "@remote-mcp", "device_info", "{}"])
        self.assertEqual(code, 0, err)
        self.assertIn(other, self.cache())
        self.assertIn(KEY, self.cache())


class TestLatencyFailure(RepoBase):
    def test_slow_check_waits_at_most_1s_then_negative_cache(self):
        def slow(args):
            time.sleep(2.0)
            return fake_result(git_sc())
        fake = RepoFake(git_status=slow)
        started = time.monotonic()
        code, out, err, _ = self.run_repo(
            ["vm", "@remote-mcp", "device_info", "{}"], fake)
        elapsed = time.monotonic() - started
        self.assertEqual(code, 0, err)
        self.assertIn('"ok": true', out)
        self.assertNotIn("warning", err)  # late: no warning
        self.assertGreaterEqual(elapsed, 0.9)
        self.assertLess(elapsed, 1.8)
        entry = self.cache()[KEY]
        self.assertTrue(entry["failed"])
        # Next call inside 60s: no check, no wait, no warning.
        started = time.monotonic()
        code, _out, err, _ = self.run_repo(
            ["vm", "@remote-mcp", "device_info", "{}"], fake)
        elapsed = time.monotonic() - started
        self.assertEqual(code, 0, err)
        self.assertLess(elapsed, 0.5)
        self.assertEqual(fake.count("git_status"), 1)
        self.assertNotIn("warning", err)

    def test_failed_check_negative_cached(self):
        fake = RepoFake(git_status=fake_result(
            {}, [{"type": "text", "text": "nope"}], is_error=True))
        for _ in range(2):
            code, _out, err, _ = self.run_repo(
                ["vm", "@remote-mcp", "device_info", "{}"], fake)
            self.assertEqual(code, 0, err)
            self.assertNotIn("warning", err)
        self.assertEqual(fake.count("git_status"), 1)
        self.assertTrue(self.cache()[KEY]["failed"])

    def test_crash_inside_check_never_reaches_command(self):
        def boom(args):
            raise RuntimeError("check exploded")
        fake = RepoFake(git_status=boom)
        code, out, err, _ = self.run_repo(
            ["vm", "@remote-mcp", "device_info", "{}"], fake)
        self.assertEqual(code, 0, err)
        self.assertIn('"ok": true', out)
        self.assertNotIn("exploded", err)
        self.assertNotIn("Traceback", err)
        self.assertTrue(self.cache()[KEY]["failed"])

    def test_unparseable_check_reply_negative_cached(self):
        fake = RepoFake(git_status=lambda args:
                        subprocess.CompletedProcess(
                            [], 0, "not json", ""))
        code, _out, err, _ = self.run_repo(
            ["vm", "@remote-mcp", "device_info", "{}"], fake)
        self.assertEqual(code, 0, err)
        self.assertTrue(self.cache()[KEY]["failed"])

    def test_interrupt_does_not_wait_for_cold_check(self):
        def slow(args):
            time.sleep(2.0)
            return fake_result(git_sc())
        def interrupted(args):
            raise KeyboardInterrupt
        fake = RepoFake(git_status=slow,
                        handlers={"exec_command": interrupted})
        started = time.monotonic()
        code, _out, err, _ = self.run_repo(
            ["vm", "@remote-mcp", "x", "sleep 30"], fake)
        elapsed = time.monotonic() - started
        self.assertEqual(code, 130)
        self.assertIn("interrupted", err)
        self.assertLess(elapsed, 0.9)
        self.assertEqual(self.cache(), {})  # no negative cache


class TestSkipsAndRefresh(RepoBase):
    def test_git_status_one_call_and_refreshes(self):
        fake = RepoFake()
        code, out, err, _ = self.run_repo(
            ["vm", "@remote-mcp", "git", "status"], fake)
        self.assertEqual(code, 0, err)
        self.assertIn("## main...origin/main (+27/-54)", out)
        self.assertNotIn("warning", err)  # counts already printed
        self.assertEqual(len(fake.calls), 1)
        self.assertEqual(self.cache()[KEY]["behind"], "54")
        # Next command is warm from that refresh: no new check.
        code, _out, err, _ = self.run_repo(
            ["vm", "@remote-mcp", "device_info", "{}"], fake)
        self.assertEqual(code, 0, err)
        self.assertIn(WARNING, err)
        self.assertEqual(fake.count("git_status"), 1)

    def test_generic_git_status_one_call_and_refreshes(self):
        fake = RepoFake()
        code, _out, err, _ = self.run_repo(
            ["vm", "@remote-mcp", "git_status", "{}"], fake)
        self.assertEqual(code, 0, err)
        self.assertEqual(len(fake.calls), 1)
        self.assertEqual(self.cache()[KEY]["behind"], "54")

    def test_git_status_elsewhere_still_checks_repo(self):
        fake = RepoFake()
        code, _out, err, _ = self.run_repo(
            ["vm", "@remote-mcp", "git_status",
             '{"path": "/elsewhere"}'], fake)
        self.assertEqual(code, 0, err)
        # The user's call plus the beside-check for @remote-mcp.
        self.assertEqual(fake.count("git_status"), 2)
        self.assertIn(WARNING, err)

    def test_git_status_failure_negative_caches(self):
        fake = RepoFake(git_status=fake_result(
            {}, [{"type": "text", "text": "down"}], is_error=True))
        code, _out, _err, _ = self.run_repo(
            ["vm", "@remote-mcp", "git", "status"], fake)
        self.assertEqual(code, 1)
        self.assertEqual(len(fake.calls), 1)
        self.assertTrue(self.cache()[KEY]["failed"])

    def test_skips(self):
        cases = [
            (["vm", "@remote-mcp", "-q", "device_info", "{}"], ""),
            (["vm", "@remote-mcp", "--raw", "device_info", "{}"], ""),
            (["vm", "@remote-mcp", "repos", "list"], ""),
            (["vm", "@remote-mcp", "tools"], ""),
            (["vm", "@remote-mcp", "attach", "a" * 32], ""),
            (["vm", "@remote-mcp", "img", "/tmp/x.png"], ""),
        ]
        for argv, stdin in cases:
            with self.subTest(argv=argv):
                fake = RepoFake()
                code, _out, err, _ = self.run_repo(argv, fake,
                                                   stdin=stdin)
                self.assertEqual(code, 0, err)
                self.assertEqual(fake.count("git_status"), 0)
                self.assertNotIn("warning", err)
                self.assertEqual(self.cache(), {})

    def test_env_disable(self):
        with mock.patch.dict(os.environ, {"MCP_REPO_CHECK": "0"}):
            code, _out, err, fake = self.run_repo(
                ["vm", "@remote-mcp", "device_info", "{}"])
        self.assertEqual(code, 0, err)
        self.assertEqual(fake.count("git_status"), 0)
        self.assertEqual(self.cache(), {})

    def test_skip_cmds_unit(self):
        target = mcp_lib.Target("vm", REPO_PATH, "remote-mcp",
                                repo_path=REPO_PATH)
        ctx = mcp.Ctx(target=target, data={})
        for cmd in ("repos", "tools", "wait", "bridge", "attach",
                    "img"):
            self.assertFalse(mcp.RepoCheck(ctx, cmd).enabled, cmd)
        self.assertTrue(mcp.RepoCheck(ctx, "s").enabled)
        self.assertTrue(mcp.RepoCheck(ctx, "x").enabled)


class TestMutation(RepoBase):
    def test_git_pull_drops_warm_entry(self):
        self.seed_cache(self.entry(age=10))
        fake = RepoFake()
        code, out, err, _ = self.run_repo(
            ["vm", "@remote-mcp", "x", "git pull"], fake)
        self.assertEqual(code, 0, err)
        self.assertIn(WARNING, err)  # warm warning before the pull
        # Tombstone, not deletion: a pre-pull check cannot
        # resurrect the entry over it (B3).
        self.assertTrue(self.cache()[KEY]["dropped"])
        self.assertIsNone(mcp_lib.cached_repo_state(KEY))
        # Next call rechecks.
        code, _out, err, _ = self.run_repo(
            ["vm", "@remote-mcp", "device_info", "{}"], fake)
        self.assertEqual(code, 0, err)
        self.assertEqual(fake.count("git_status"), 1)

    def test_git_dash_c_pull_and_stdin_script_drop(self):
        for argv, stdin in (
                (["vm", "@remote-mcp", "x",
                  "git -C /somewhere pull"], ""),
                (["vm", "@remote-mcp", "x"], "git fetch origin\n")):
            with self.subTest(argv=argv, stdin=stdin):
                self.seed_cache(self.entry(age=10))
                code, _out, _err, _fake = self.run_repo(
                    argv, RepoFake(), stdin=stdin)
                self.assertEqual(code, 0)
                self.assertTrue(self.cache()[KEY]["dropped"])

    def test_cold_git_pull_no_stale_warning_no_resurrect(self):
        fake = RepoFake()
        code, _out, err, _ = self.run_repo(
            ["vm", "@remote-mcp", "x", "git pull"], fake)
        self.assertEqual(code, 0, err)
        self.assertNotIn("warning", err)
        self.assertTrue(self.cache()[KEY]["dropped"])

    def test_non_mutation_keeps_entry(self):
        self.seed_cache(self.entry(age=10))
        code, _out, _err, _fake = self.run_repo(
            ["vm", "@remote-mcp", "x", "git status; echo hi"],
            RepoFake())
        self.assertEqual(code, 0)
        self.assertIn(KEY, self.cache())


class TestReviewF5(RepoBase):
    """REVIEW-F5 blocking B1-B3, each with its named test."""

    def make_check(self, cmd="device_info"):
        target = mcp_lib.Target("vm", REPO_PATH, "remote-mcp",
                                repo_path=REPO_PATH)
        ctx = mcp.Ctx(target=target, data={})
        check = mcp.RepoCheck(ctx, cmd)
        ctx._repo_check = check
        return ctx, check

    def patched(self, fake):
        client = os.path.join(self.tmp.name, "bin", "client.py")
        return (mock.patch.object(mcp.subprocess, "run", fake),
                mock.patch.object(mcp.subprocess, "Popen",
                                  fake.popen),
                mock.patch.object(mcp, "client_path",
                                  lambda host: client))

    def test_slow_save_finish_and_abandon_inside_bound_b1(self):
        # B1: the lock is never held across cache IO. With the
        # check thread blocked inside a slow save, finish returns
        # inside the 1s wait bound (entry already recorded, warning
        # printed) and abandon returns at once.
        real_save = mcp_lib.save_repo_state_entry
        for mode in ("finish", "abandon"):
            with self.subTest(mode=mode):
                if os.path.exists(mcp_lib.repo_state_path()):
                    os.unlink(mcp_lib.repo_state_path())
                entered, release = threading.Event(), threading.Event()

                def slow_save(key, entry, path=None):
                    entered.set()
                    release.wait(5)
                    return real_save(key, entry, path=path)

                fake = RepoFake()
                _ctx, check = self.make_check()
                patches = self.patched(fake) + (
                    mock.patch.object(mcp_lib,
                                      "save_repo_state_entry",
                                      slow_save),)
                for patch in patches:
                    patch.start()
                try:
                    check.before_call("device_info")
                    self.assertTrue(entered.wait(2),
                                    "check thread never saved")
                    err = io.StringIO()
                    started = time.monotonic()
                    with redirect_stderr(err):
                        getattr(check, mode)()
                    elapsed = time.monotonic() - started
                    if mode == "finish":
                        self.assertLess(elapsed, 1.6)
                        self.assertIn(WARNING, err.getvalue())
                    else:
                        self.assertLess(elapsed, 0.5)
                finally:
                    release.set()
                    if check.thread is not None:
                        check.thread.join(3)
                    for patch in reversed(patches):
                        patch.stop()

    def test_parallel_cold_calls_one_check_b2(self):
        # B2: 6 parallel cold CLI processes, exactly one
        # git_status check; non-claimers neither spawn nor wait.
        stub = os.path.join(self.tmp.name, "bin", "client.py")
        os.makedirs(os.path.dirname(stub), exist_ok=True)
        count = os.path.join(self.tmp.name, "calls.log")
        with open(stub, "w", encoding="utf-8") as fh:
            fh.write(
                "import json, sys, time\n"
                "sys.stdin.read()\n"
                "name = sys.argv[sys.argv.index('--name') + 1]\n"
                f"open({count!r}, 'a').write(name + chr(10))\n"
                "if name == 'git_status':\n"
                "    time.sleep(0.6)\n"
                "    sc = {'available': True, 'branch': 'main',\n"
                "          'upstream': 'origin/main', 'ahead': '27',\n"
                "          'behind': '54', 'files': []}\n"
                "else:\n"
                "    sc = {'ok': True}\n"
                "print(json.dumps({'structuredContent': sc,\n"
                "                  'content': [], 'isError': False}))\n")
        env = dict(os.environ)
        env.update({"MCP_CLI_CLIENT_PY": stub,
                    "MCP_CLI_STATE_DIR": self.tmp.name})
        for key in ("MCP_REPO_CHECK", "VM_CWD", "PI_CWD", "MCP_CWD",
                    "MCP_RAW"):
            env.pop(key, None)
        started = time.monotonic()
        procs = [subprocess.Popen(
            [sys.executable, os.path.join(CLI_DIR, "mcp"), "vm",
             "@remote-mcp", "device_info", "{}"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, env=env) for _ in range(6)]
        for proc in procs:
            _out, err = proc.communicate(timeout=20)
            self.assertEqual(proc.returncode, 0, err)
        self.assertLess(time.monotonic() - started, 5)
        with open(count, encoding="utf-8") as fh:
            calls = fh.read().splitlines()
        self.assertEqual(calls.count("git_status"), 1, calls)
        self.assertEqual(calls.count("device_info"), 6, calls)

    def test_claim_held_released_and_stale_stolen_b2(self):
        token = mcp_lib.claim_repo_check(KEY)
        self.assertTrue(token)
        self.assertIsNone(mcp_lib.claim_repo_check(KEY))
        mcp_lib.release_repo_check(KEY, "not-the-token")
        self.assertIsNone(mcp_lib.claim_repo_check(KEY))
        mcp_lib.release_repo_check(KEY, token)
        token = mcp_lib.claim_repo_check(KEY)
        self.assertTrue(token)
        claim = mcp_lib._repo_check_claim_path(
            KEY, mcp_lib.repo_state_path())
        old = time.time() - mcp_lib.REPO_CHECK_CLAIM_TTL_SECONDS - 5
        os.utime(claim, (old, old))
        stolen = mcp_lib.claim_repo_check(KEY)
        self.assertTrue(stolen)
        self.assertNotEqual(stolen, token)
        mcp_lib.release_repo_check(KEY, stolen)

    def test_late_check_child_terminated_no_orphan_b2(self):
        # B2: a late check's client child is terminated at finish,
        # not orphaned to queue in the daemon for ~235s.
        stub = os.path.join(self.tmp.name, "bin", "client.py")
        os.makedirs(os.path.dirname(stub), exist_ok=True)
        pid_file = os.path.join(self.tmp.name, "check.pid")
        with open(stub, "w", encoding="utf-8") as fh:
            fh.write(
                "import json, os, sys, time\n"
                "sys.stdin.read()\n"
                "name = sys.argv[sys.argv.index('--name') + 1]\n"
                "if name == 'git_status':\n"
                f"    open({pid_file!r}, 'w').write(str(os.getpid()))\n"
                "    time.sleep(30)\n"
                "print(json.dumps({'structuredContent': {'ok': True},"
                " 'content': [], 'isError': False}))\n")
        out, err = io.StringIO(), io.StringIO()
        started = time.monotonic()
        with mock.patch.dict(os.environ,
                             {"MCP_CLI_CLIENT_PY": stub}), \
                redirect_stdout(out), redirect_stderr(err):
            code = mcp.main(["vm", "@remote-mcp", "device_info",
                             "{}"])
        elapsed = time.monotonic() - started
        self.assertEqual(code, 0, err.getvalue())
        self.assertLess(elapsed, 3)
        self.assertTrue(self.cache()[KEY]["failed"])
        with open(pid_file, encoding="utf-8") as fh:
            pid = int(fh.read())
        deadline = time.monotonic() + 3
        while True:
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                break
            if time.monotonic() > deadline:
                self.fail(f"check child {pid} survived finish")
            time.sleep(0.05)

    def test_save_monotonic_and_tombstone_b3(self):
        # B3: an older entry, an older failed marker, and a
        # pre-drop entry never overwrite what is stored.
        now = time.time()
        newer = self.entry(age=0)
        newer["checked_at"] = now
        self.assertTrue(mcp_lib.save_repo_state_entry(KEY, newer))
        older = self.entry(age=0, behind="1")
        older["checked_at"] = now - 10
        self.assertFalse(mcp_lib.save_repo_state_entry(KEY, older))
        self.assertEqual(self.cache()[KEY]["behind"], "54")
        self.assertFalse(mcp_lib.save_repo_state_entry(
            KEY, mcp_lib.failed_repo_state(now=now - 5)))
        self.assertEqual(self.cache()[KEY]["behind"], "54")
        # Tombstone blocks the pre-drop entry; a post-drop entry
        # (newer stamp) replaces the tombstone.
        self.assertTrue(mcp_lib.drop_repo_state_entry(
            KEY, now=now + 10))
        self.assertTrue(self.cache()[KEY]["dropped"])
        self.assertIsNone(mcp_lib.cached_repo_state(KEY))
        self.assertFalse(mcp_lib.save_repo_state_entry(KEY, newer))
        fresh = self.entry(age=0, behind="0")
        fresh["checked_at"] = now + 20
        self.assertTrue(mcp_lib.save_repo_state_entry(KEY, fresh))
        self.assertEqual(self.cache()[KEY]["behind"], "0")

    def test_beside_check_cannot_overwrite_observe_b3(self):
        # B3 within one process: observe settles, so the beside
        # thread's older answer cannot overwrite the refresh.
        def slow(args):
            time.sleep(0.4)
            return fake_result(git_sc())  # behind 54, pre-refresh
        fake = RepoFake(git_status=slow)
        _ctx, check = self.make_check()
        patches = self.patched(fake)
        for patch in patches:
            patch.start()
        try:
            check.before_call("device_info")
            check.observe_git_status(git_sc(behind="0"))
            check.finish()
            check.thread.join(3)
        finally:
            for patch in reversed(patches):
                patch.stop()
        self.assertEqual(self.cache()[KEY]["behind"], "0")

    def test_pre_pull_check_cannot_resurrect_after_drop_b3(self):
        def slow(args):
            time.sleep(0.4)
            return fake_result(git_sc())
        fake = RepoFake(git_status=slow)
        _ctx, check = self.make_check(cmd="x")
        patches = self.patched(fake)
        for patch in patches:
            patch.start()
        try:
            check.before_call("exec_command")
            check.note_exec("git pull")
            check.finish()  # tombstone while check still running
            check.thread.join(3)
        finally:
            for patch in reversed(patches):
                patch.stop()
        self.assertTrue(self.cache()[KEY]["dropped"])
        self.assertIsNone(mcp_lib.cached_repo_state(KEY))

    def test_older_failed_marker_keeps_fresh_warning_b3(self):
        def slow_fail(args):
            time.sleep(0.4)
            return fake_result({}, [{"type": "text", "text": "no"}],
                               is_error=True)
        fake = RepoFake(git_status=slow_fail)
        _ctx, check = self.make_check()
        patches = self.patched(fake)
        for patch in patches:
            patch.start()
        try:
            check.before_call("device_info")
            # Another process saves a fresh warning meanwhile.
            mcp_lib.save_repo_state_entry(KEY, self.entry(age=0))
            check.finish()
            check.thread.join(3)
        finally:
            for patch in reversed(patches):
                patch.stop()
        self.assertEqual(self.cache()[KEY]["behind"], "54")
        self.assertNotIn("failed", self.cache()[KEY])

    def test_mutation_drops_when_disabled_b3(self):
        # B3: -q, --raw and MCP_REPO_CHECK=0 suppress the warning,
        # not the invalidation.
        cases = [
            (["vm", "@remote-mcp", "-q", "x", "git pull"], {}),
            (["vm", "@remote-mcp", "--raw", "x", "git pull"], {}),
            (["vm", "@remote-mcp", "x", "git pull"],
             {"MCP_REPO_CHECK": "0"}),
            (["vm", "@remote-mcp", "--raw", "exec_command",
              '{"cmd": "git pull"}'], {}),
        ]
        for argv, env in cases:
            with self.subTest(argv=argv, env=env):
                self.seed_cache(self.entry(age=10))
                with mock.patch.dict(os.environ, env):
                    code, _out, err, fake = self.run_repo(
                        argv, RepoFake())
                self.assertEqual(code, 0, err)
                self.assertEqual(fake.count("git_status"), 0)
                self.assertTrue(self.cache()[KEY]["dropped"])

    def test_batch_and_generic_pull_drop_b3(self):
        self.seed_cache(self.entry(age=10))
        code, _out, err, _fake = self.run_repo(
            ["vm", "@remote-mcp", "b"], RepoFake(),
            stdin='exec_command {"cmd": "git pull"}\n')
        self.assertEqual(code, 0, err)
        self.assertTrue(self.cache()[KEY]["dropped"])
        self.seed_cache(self.entry(age=10))
        code, _out, err, _fake = self.run_repo(
            ["vm", "@remote-mcp", "exec_command",
             '{"cmd": "git pull"}'], RepoFake())
        self.assertEqual(code, 0, err)
        self.assertTrue(self.cache()[KEY]["dropped"])
        # Raw batch too: mutation noted before the raw exit.
        self.seed_cache(self.entry(age=10))
        code, _out, err, _fake = self.run_repo(
            ["vm", "@remote-mcp", "--raw", "b"], RepoFake(),
            stdin='exec_command {"cmd": "git pull"}\n')
        self.assertEqual(code, 0, err)
        self.assertTrue(self.cache()[KEY]["dropped"])

    def test_running_pull_negative_caches_not_drop_b3(self):
        # B3: a pull still running in the answer negative-caches
        # (60s), so the next call cannot cache pre-pull counts for
        # 300s; it does not tombstone-drop into an immediate
        # recheck.
        running = fake_result(
            {"output": "", "running": True, "session_id": "a" * 32,
             "offset": 0, "next_offset": 0})
        for argv, stdin in (
                (["vm", "@remote-mcp", "exec_command",
                  '{"cmd": "git pull"}'], ""),
                (["vm", "@remote-mcp", "b"],
                 'exec_command {"cmd": "git pull"}\n')):
            with self.subTest(argv=argv):
                self.seed_cache(self.entry(age=10))
                fake = RepoFake(handlers={
                    "exec_command": lambda args: running})
                if argv[-1] == "b":
                    fake.handlers["batch"] = lambda args: [
                        {"name": "exec_command", "result": running}]
                code, _out, err, _ = self.run_repo(argv, fake,
                                                   stdin=stdin)
                self.assertEqual(code, 0, err)
                entry = self.cache()[KEY]
                self.assertTrue(entry["failed"])
                self.assertNotIn("dropped", entry)
                # Next call inside 60s: no check, no stale warning.
                code, _out, err, _ = self.run_repo(
                    ["vm", "@remote-mcp", "device_info", "{}"], fake)
                self.assertEqual(code, 0, err)
                self.assertEqual(fake.count("git_status"), 0)
                self.assertNotIn("warning", err)

    def test_corrupt_deep_cache_and_huge_count_ignored(self):
        with open(mcp_lib.repo_state_path(), "w",
                  encoding="utf-8") as fh:
            fh.write("[" * 5000 + "]" * 5000)
        code, _out, err, fake = self.run_repo(
            ["vm", "@remote-mcp", "device_info", "{}"], RepoFake())
        self.assertEqual(code, 0, err)
        self.assertIn(WARNING, err)
        self.assertEqual(fake.count("git_status"), 1)
        # A 5000-digit count is not trusted as fresh.
        self.seed_cache(self.entry(age=0, behind="9" * 5000))
        code, _out, err, fake = self.run_repo(
            ["vm", "@remote-mcp", "device_info", "{}"], RepoFake())
        self.assertEqual(code, 0, err)
        self.assertEqual(fake.count("git_status"), 1)
        self.assertIn(WARNING, err)


class TestRealPipe(RepoBase):
    def test_reply_larger_than_pipe_buffer_completes(self):
        # B1 with a real subprocess and a real pipe: the
        # git_status reply is ~200KB (dirty tree, capped file
        # list). communicate() drains it in the check thread;
        # an unread PIPE + wait would deadlock past the 1s cap
        # and negative-cache instead of warning.
        stub = os.path.join(self.tmp.name, "bin", "client.py")
        os.makedirs(os.path.dirname(stub))
        with open(stub, "w", encoding="utf-8") as fh:
            fh.write(
                "import json, sys\n"
                "sys.stdin.read()\n"
                "name = sys.argv[sys.argv.index('--name') + 1]\n"
                "if name == 'git_status':\n"
                "    sc = {'available': True, 'branch': 'main',\n"
                "          'upstream': 'origin/main', 'ahead': '27',\n"
                "          'behind': '54', 'files': [\n"
                "              {'status': ' M', 'path': 'x' * 300}\n"
                "              for _ in range(700)]}\n"
                "else:\n"
                "    sc = {'ok': True}\n"
                "print(json.dumps({'structuredContent': sc,\n"
                "                  'content': [], 'isError': False}))\n")
        out, err = io.StringIO(), io.StringIO()
        started = time.monotonic()
        with mock.patch.dict(os.environ,
                             {"MCP_CLI_CLIENT_PY": stub}), \
                redirect_stdout(out), redirect_stderr(err):
            code = mcp.main(["vm", "@remote-mcp", "device_info",
                             "{}"])
        elapsed = time.monotonic() - started
        self.assertEqual(code, 0, err.getvalue())
        self.assertIn(WARNING, err.getvalue())
        self.assertLess(elapsed, 5)
        self.assertEqual(self.cache()[KEY]["behind"], "54")


if __name__ == "__main__":
    unittest.main()
