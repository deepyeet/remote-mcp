import importlib.util
import io
import json
import os
import struct
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

CLI_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, CLI_DIR)
import mcp_lib  # noqa: E402

spec = importlib.util.spec_from_file_location(
    "mcp_cli", os.path.join(CLI_DIR, "mcp"),
    loader=importlib.machinery.SourceFileLoader(
        "mcp_cli", os.path.join(CLI_DIR, "mcp")))
mcp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mcp)


def fake_result(sc=None, content=None, is_error=False):
    return {"structuredContent": sc or {}, "content": content or [],
            "isError": is_error}


class FakeClient:
    """Records subprocess.run calls; replies from a queue of results."""

    def __init__(self, results):
        self.results = list(results)
        self.calls = []

    def __call__(self, argv, input=None, capture_output=True, text=True,
                 timeout=None):
        self.calls.append({"argv": argv, "input": input,
                           "timeout": timeout})
        result = self.results.pop(0) if self.results else fake_result()
        if isinstance(result, list):  # batch reply
            stdout = json.dumps(result)
            code = 1 if any(
                (e.get("result") or {}).get("isError") or "error" in e
                for e in result) else 0
        else:
            stdout = json.dumps(result)
            code = 1 if result.get("isError") else 0
        return subprocess.CompletedProcess(argv, code, stdout, "")


class T0aBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        # F5 @repo divergence check off by default: it runs a
        # beside git_status thread that would race these tests'
        # queued fake replies. test_repo_state.py opts back in.
        env = mock.patch.dict(os.environ, {
            "MCP_CLI_STATE_DIR": self.tmp.name,
            "MCP_REPO_CHECK": "0"})
        env.start()
        self.addCleanup(env.stop)
        for key in ("VM_CWD", "PI_CWD", "MCP_CWD", "MCP_MAX_CHARS",
                    "MCP_RAW", "MCP_ALLOW_SLEEP"):
            os.environ.pop(key, None)

    def run_main(self, argv, results=(), stdin=""):
        fake = FakeClient(results)
        out, err = io.StringIO(), io.StringIO()
        code = 0
        with mock.patch.object(mcp.subprocess, "run", fake), \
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

    def seed_repo(self, name="remote-mcp",
                  path="~/workspace/dev/repos/remote-mcp", **extra):
        data = {"schema_version": 1, "hosts": {"vm": {
            "default_env": {}, "repos": {
                name: {"path": path, "env": {}, "pinned": True,
                       **extra}}}}}
        mcp_lib.save_repos(data)
        return data


class TestResolve(T0aBase):
    def test_at_repo_sub_and_cwd_injection(self):
        self.seed_repo()
        code, out, err, fake = self.run_main(
            ["vm", "@remote-mcp/deploy", "x", "pwd"],
            [fake_result({"output": "/x\n", "running": False,
                          "exit_code": 0})])
        self.assertEqual(code, 0)
        args = json.loads(fake.calls[0]["input"])
        self.assertEqual(
            args["cwd"],
            "/home/muse/workspace/dev/repos/remote-mcp/deploy")

    def test_dotdot_rejected_without_client(self):
        self.seed_repo()
        code, out, err, fake = self.run_main(
            ["vm", "@remote-mcp/../etc", "x", "pwd"])
        self.assertEqual(code, 2)
        self.assertIn("..", err)
        self.assertEqual(fake.calls, [])

    def seed_repos(self, names):
        data = {"schema_version": 1, "hosts": {"vm": {
            "default_env": {}, "repos": {
                n: {"path": f"~/workspace/dev/repos/{n}", "env": {},
                    "pinned": True} for n in names}}}}
        mcp_lib.save_repos(data)

    def test_unknown_repo_closest_and_repos_list_hint(self):
        self.seed_repos(["ansible", "deskgw", "remote-mcp",
                         "remote-mcp-u01", "slot-sniper-go"])
        code, out, err, fake = self.run_main(
            ["vm", "@remot-mcp", "exec", "pwd"])
        self.assertEqual(code, 2)
        self.assertIn("closest: @remote-mcp,", err)
        self.assertIn("run `vm repos list` for all @names", err)
        # Closest only: the whole registry is not dumped.
        self.assertNotIn("ansible", err)
        self.assertNotIn("deskgw", err)
        self.assertEqual(fake.calls, [])

    def test_unknown_repo_prefix_and_no_match(self):
        self.seed_repos(["remote-mcp", "slot-sniper-go"])
        # Typed prefix surfaces despite difflib under-ranking it.
        code, _, err, _ = self.run_main(["vm", "@slot", "exec", "pwd"])
        self.assertEqual(code, 2)
        self.assertIn("closest: @slot-sniper-go", err)
        # No close match: hint still names where to look.
        code, _, err, fake = self.run_main(["vm", "@nope", "exec", "pwd"])
        self.assertEqual(code, 2)
        self.assertNotIn("closest:", err)
        self.assertIn("run `vm repos list` for all @names", err)
        self.assertEqual(fake.calls, [])

    def test_repos_list_recovers_from_bad_vm_cwd(self):
        # The hint's own command must not resolve the bad @name:
        # repos/tools skip target resolution entirely.
        self.seed_repos(["remote-mcp"])
        os.environ["VM_CWD"] = "@remot-mcp"
        code, out, err, fake = self.run_main(["vm", "repos", "list"])
        self.assertEqual(code, 0)
        self.assertIn("@remote-mcp", out)
        self.assertEqual(fake.calls, [])

    def test_unknown_repo_colliding_parent_and_case(self):
        self.seed_repos(["dev/remote-mcp", "remote-mcp"])
        code, _, err, _ = self.run_main(
            ["vm", "@dve/remote-mcp", "exec", "pwd"])
        self.assertEqual(code, 2)
        self.assertIn("@dve/remote-mcp: unknown repo", err)
        self.assertIn("closest: @dev/remote-mcp", err)
        code, _, err, _ = self.run_main(
            ["vm", "@REMOTE-MCP", "exec", "pwd"])
        self.assertEqual(code, 2)
        self.assertIn("closest: @remote-mcp", err)

    def test_unknown_repo_none_registered(self):
        self.seed_repos([])
        code, _, err, _ = self.run_main(["vm", "@nope", "exec", "pwd"])
        self.assertEqual(code, 2)
        self.assertIn("none registered", err)
        self.assertIn("vm repos sync", err)

    def test_vm_cwd_env_and_explicit_precedence(self):
        self.seed_repo()
        os.environ["VM_CWD"] = "@remote-mcp"
        code, _, _, fake = self.run_main(
            ["vm", "x", "pwd"],
            [fake_result({"output": "", "exit_code": 0})])
        self.assertEqual(json.loads(fake.calls[0]["input"])["cwd"],
                         "/home/muse/workspace/dev/repos/remote-mcp")
        code, _, _, fake = self.run_main(
            ["vm", "--cwd", "/tmp", "x", "pwd"],
            [fake_result({"output": "", "exit_code": 0})])
        self.assertEqual(json.loads(fake.calls[0]["input"])["cwd"], "/tmp")

    def test_secret_and_path_env_rejected(self):
        for env in ({"MY_TOKEN": "x"}, {"PATH": "/x"},
                    {"api_key": "x"}, {"AUTH_COOKIE": "x"}):
            with self.assertRaises(mcp_lib.CliError):
                mcp_lib.validate_env(env)
        data = {"schema_version": 1, "hosts": {"vm": {
            "default_env": {"SECRET_X": "1"}, "repos": {}}}}
        path = os.path.join(self.tmp.name, "repos.json")
        with open(path, "w") as fh:
            json.dump(data, fh)
        with self.assertRaises(mcp_lib.CliError):
            mcp_lib.load_repos()

    def test_env_script_rejections(self):
        for bad in ("~/x/.env", "~/x/prod.env", "~/.config/vm-mcp/env.sh",
                    "~/secret.sh", "~/a\nb.sh"):
            with self.assertRaises(mcp_lib.CliError, msg=bad):
                mcp_lib.validate_env_script(bad)
        self.assertEqual(
            mcp_lib.validate_env_script("~/toolchains/env.sh"),
            "~/toolchains/env.sh")

    def test_env_script_quoting_spaces_metachars(self):
        cmd = mcp_lib.wrap_env_script(
            "~/my dir/env;rm.sh", ["echo", "a b", "$(id)", "x'y"])
        # Every dangerous token must be single-quoted by shlex.
        self.assertIn("'~/my dir/env;rm.sh'", cmd)
        self.assertIn("'a b'", cmd)
        self.assertIn("'$(id)'", cmd)
        self.assertNotIn(";rm.sh echo", cmd.replace("'~/my dir/env;rm.sh'",
                                                    ""))
        # And it must actually run: source a script with a space in path.
        script = os.path.join(self.tmp.name, "my dir", "env.sh")
        os.makedirs(os.path.dirname(script))
        with open(script, "w") as fh:
            fh.write("export T0A_MARK=hello\n")
        wrapped = mcp_lib.wrap_env_script(
            script, ["bash", "-c", 'echo "$T0A_MARK $1"', "_", "a b"])
        proc = subprocess.run(["bash", "-c", wrapped],
                              capture_output=True, text=True)
        self.assertEqual(proc.stdout.strip(), "hello a b")

    def test_at_repo_and_cwd_conflict_rejected(self):
        self.seed_repo()
        code, _, err, fake = self.run_main(
            ["vm", "@remote-mcp", "--cwd", "/tmp", "x", "pwd"])
        self.assertEqual(code, 2)
        self.assertIn("both given", err)
        self.assertEqual(fake.calls, [])

    def test_save_repos_refuses_symlink(self):
        target = os.path.join(self.tmp.name, "other.json")
        with open(target, "w") as fh:
            fh.write("{}\n")
        os.symlink(target, mcp_lib.repos_path())
        with self.assertRaises(mcp_lib.CliError):
            mcp_lib.save_repos({"schema_version": 1, "hosts": {}})

    def test_repos_sync_skips_files_and_hidden(self):
        sc = {"entries": [
            {"path": "/home/muse/workspace/dev/repos",
             "entries": [
                 {"name": "real-repo", "directory": True},
                 {"name": "README.md", "directory": False},
                 {"name": ".hidden", "directory": True},
             ]}]}
        code, out, err, fake = self.run_main(
            ["vm", "repos", "sync"],
            [fake_result(sc), fake_result({"entries": []})])
        self.assertEqual(code, 0)
        repos = mcp_lib.load_repos()["hosts"]["vm"]["repos"]
        self.assertIn("real-repo", repos)
        self.assertNotIn("README.md", repos)
        self.assertNotIn(".hidden", repos)
        # One bounded call per root, progress on stderr: a
        # stalled root must not hang sync silently (2026-12-26).
        self.assertEqual(len(fake.calls), 2)
        for call in fake.calls:
            self.assertEqual(
                call["timeout"], mcp.REPOS_SYNC_TIMEOUT_SECONDS)
            self.assertEqual(len(json.loads(call["input"])["paths"]), 1)
        self.assertIn("sync: scanning", err)
        self.assertIn("1 directories", err)

    def test_repos_sync_partial_failure_saves_other_root(self):
        sc = {"entries": [
            {"path": "/home/muse/workspace/dev/worktrees",
             "entries": [{"name": "wt-one", "directory": True}]}]}
        code, out, err, _ = self.run_main(
            ["vm", "repos", "sync"],
            [fake_result(is_error=True), fake_result(sc)])
        self.assertEqual(code, 1)
        self.assertIn("FAILED roots", out)
        self.assertIn("partial results saved", out)
        repos = mcp_lib.load_repos()["hosts"]["vm"]["repos"]
        self.assertIn("wt-one", repos)

    def test_repos_sync_raw_rejected_registers_nothing(self):
        code, _, err, fake = self.run_main(
            ["vm", "--raw", "repos", "sync"],
            [fake_result({"entries": []})])
        self.assertEqual(code, 2)
        self.assertIn("--raw", err)
        self.assertEqual(fake.calls, [])

    def test_env_script_applied_to_exec_only(self):
        self.seed_repo(env_script="~/toolchains/env.sh",
                       env={"GOTMPDIR": "/tmp/go"})
        code, _, _, fake = self.run_main(
            ["vm", "@remote-mcp", "x", "go", "version"],
            [fake_result({"output": "", "exit_code": 0})])
        args = json.loads(fake.calls[0]["input"])
        self.assertIn("toolchains/env.sh", args["cmd"])
        self.assertIn("go version", args["cmd"])
        self.assertEqual(args["env"], {"GOTMPDIR": "/tmp/go"})


class TestRepos(T0aBase):
    def test_add_list_roundtrip_mode_0600(self):
        code, out, _, _ = self.run_main(
            ["vm", "repos", "add", "remote-mcp",
             "~/workspace/dev/repos/remote-mcp",
             "--env", "GOTMPDIR=/tmp/go",
             "--env-script", "~/toolchains/env.sh"])
        self.assertEqual(code, 0)
        mode = os.stat(mcp_lib.repos_path()).st_mode & 0o777
        self.assertEqual(mode, 0o600)
        code, out, _, _ = self.run_main(["vm", "repos", "list"])
        self.assertIn("@remote-mcp", out)
        self.assertIn("env_script=~/toolchains/env.sh", out)

    def test_add_secret_env_refused(self):
        code, _, err, _ = self.run_main(
            ["vm", "repos", "add", "x", "/tmp/x", "--env", "TOKEN=1"])
        self.assertEqual(code, 2)
        self.assertFalse(os.path.exists(mcp_lib.repos_path()))

    def test_sync_collision_disambiguation_and_pinned_wins(self):
        existing = {"remote-mcp": {
            "path": "~/workspace/dev/repos/remote-mcp", "env": {},
            "pinned": True}}
        repos, added, skipped = mcp_lib.sync_entries(existing, [
            "~/workspace/dev/repos/remote-mcp",
            "~/workspace/dev/worktrees/remote-mcp",
            "~/workspace/dev/repos/other",
            "~/elsewhere/other",
        ])
        self.assertEqual(repos["remote-mcp"]["path"],
                         "~/workspace/dev/repos/remote-mcp")
        self.assertEqual(repos["worktrees/remote-mcp"]["path"],
                         "~/workspace/dev/worktrees/remote-mcp")
        self.assertIn("other", repos)
        self.assertIn("elsewhere/other", repos)
        self.assertEqual(len(skipped), 1)

    def test_sync_via_cli_explicit_paths(self):
        code, out, _, fake = self.run_main(
            ["vm", "repos", "sync", "~/workspace/dev/repos/remote-mcp",
             "~/workspace/dev/worktrees/remote-mcp-tooling-cli"])
        self.assertEqual(code, 0)
        self.assertEqual(fake.calls, [])  # explicit paths: no RPC
        data = mcp_lib.load_repos()
        repos = data["hosts"]["vm"]["repos"]
        self.assertIn("remote-mcp", repos)
        self.assertIn("remote-mcp-tooling-cli", repos)


class TestCliSurface(T0aBase):
    def test_help_variants_no_client(self):
        for argv in (["--help"], ["vm", "--help"], ["vm", "r", "--help"],
                     ["vm", "-h"], ["vm", "g", "--help"],
                     ["vm", "wait", "unit", "--help"],
                     ["vm", "g", "d", "--help"],
                     ["vm", "bridge", "run", "--help"]):
            code, out, err, fake = self.run_main(argv)
            self.assertEqual(code, 0, argv)
            self.assertTrue(out.strip(), argv)
            self.assertEqual(fake.calls, [], argv)

    def test_unknown_flag_exit2_no_client(self):
        code, out, err, fake = self.run_main(["vm", "--unknown-flag"])
        self.assertEqual(code, 2)
        self.assertIn("--unknown-flag", err)
        self.assertEqual(fake.calls, [])

    def test_img_strips_base64_prints_path(self):
        png = os.path.join(self.tmp.name, "remote-mcp-abc.png")
        with open(png, "wb") as fh:
            fh.write(b"\x89PNG\r\n\x1a\n" + b"\x00" * 8
                     + struct.pack(">II", 640, 480))
        content = [{"type": "image", "path": png,
                    "mimeType": "image/png", "bytes": 1234,
                    "data": "QUJDREVGRw=="}]
        code, out, err, fake = self.run_main(
            ["vm", "img", "shot.png"], [fake_result({}, content)])
        self.assertEqual(code, 0)
        self.assertIn(f"[juju-vm] {png} (640x480, 1234 bytes)", out)
        self.assertNotIn("QUJD", out)
        code, out, _, _ = self.run_main(
            ["vm", "-q", "img", "shot.png"], [fake_result({}, content)])
        self.assertEqual(out.strip(), png)

    def test_img_without_path_refuses_base64(self):
        content = [{"type": "image", "data": "QUJD", "mimeType": "image/png"}]
        code, out, err, _ = self.run_main(
            ["vm", "img", "shot.png"], [fake_result({}, content)])
        self.assertEqual(code, 2)
        self.assertNotIn("QUJD", out + err)


class TestInstaller(T0aBase):
    def installer(self):
        spec = importlib.util.spec_from_file_location(
            "install_cli", os.path.join(CLI_DIR, "install_cli.py"))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod

    def test_optin_install_never_touches_live(self):
        dest = os.path.join(self.tmp.name, "bin")
        os.makedirs(dest)
        for live in ("mcp", "vm"):
            with open(os.path.join(dest, live), "w") as fh:
                fh.write("live\n")
        mod = self.installer()
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(mod.main(
                ["--mode", "opt-in", "--dest", dest]), 0)
        for name in ("mcp2", "mcp_lib.py", "vm2", "pi2", "desk"):
            self.assertTrue(os.path.exists(os.path.join(dest, name)), name)
        for live in ("mcp", "vm"):
            with open(os.path.join(dest, live)) as fh:
                self.assertEqual(fh.read(), "live\n")
        self.assertTrue(os.access(os.path.join(dest, "vm2"), os.X_OK))
        with open(os.path.join(dest, "vm2")) as fh:
            self.assertIn("mcp2", fh.read())

    def test_dry_run_touches_nothing(self):
        dest = os.path.join(self.tmp.name, "nope")
        mod = self.installer()
        out = io.StringIO()
        with redirect_stdout(out):
            mod.main(["--mode", "opt-in", "--dry-run", "--dest", dest])
        self.assertFalse(os.path.exists(dest))
        self.assertIn("would install", out.getvalue())
        self.assertIn("live mcp/vm/pi untouched", out.getvalue())

    def test_refuses_symlink_dest_and_target(self):
        mod = self.installer()
        real = os.path.join(self.tmp.name, "real")
        os.makedirs(real)
        link = os.path.join(self.tmp.name, "link")
        os.symlink(real, link)
        with self.assertRaises(SystemExit):
            mod.main(["--mode", "opt-in", "--dest", link])
        os.symlink("/etc/hostname", os.path.join(real, "vm2"))
        with self.assertRaises(SystemExit):
            mod.main(["--mode", "opt-in", "--dest", real])

    def test_dry_run_shows_unified_diff_and_rejects_unsafe_deskgw(self):
        dest = os.path.join(self.tmp.name, "diffbin")
        os.makedirs(dest)
        with open(os.path.join(dest, "desk"), "w") as fh:
            fh.write("#!/bin/sh\necho old\n")
        mod = self.installer()
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(mod.main(
                ["--mode", "opt-in", "--dry-run", "--dest", dest]), 0)
        self.assertIn("--- ", out.getvalue())
        self.assertIn("-echo old", out.getvalue())
        with self.assertRaises(SystemExit):
            mod.main(["--mode", "opt-in", "--dest", dest,
                      "--deskgw-py", 'foo";id;#'])

    def test_readonly_dest_fails_cleanly(self):
        dest = os.path.join(self.tmp.name, "ro")
        os.makedirs(dest)
        os.chmod(dest, 0o555)
        self.addCleanup(os.chmod, dest, 0o755)
        mod = self.installer()
        with self.assertRaises(SystemExit) as ctx:
            mod.main(["--mode", "opt-in", "--dest", dest])
        self.assertIn("not writable", str(ctx.exception))
        self.assertEqual(os.listdir(dest), [])


class TestFullWordAliases(unittest.TestCase):
    def test_aliases_normalize(self):
        for full, short in mcp.ALIASES.items():
            self.assertEqual(mcp.normalize_cmd(full, ["arg"]), short)
            self.assertEqual(mcp.normalize_cmd(short, ["arg"]), short)

    def test_read_search_json_stays_generic_tool(self):
        for cmd in ("read", "search"):
            self.assertEqual(
                mcp.normalize_cmd(cmd, ['{"path": "x"}']), cmd)
            self.assertEqual(mcp.normalize_cmd(cmd, ["-"]), cmd)
            self.assertEqual(mcp.normalize_cmd(cmd, ["path:1-2"]),
                             mcp.ALIASES[cmd])

    def test_help_leads_with_full_words(self):
        for word in ("vm exec", "vm read", "vm search", "vm git",
                     "git [status|log", "vm edit", "vm write"):
            self.assertIn(word, mcp.__doc__)


if __name__ == "__main__":
    unittest.main()
