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
        env = mock.patch.dict(os.environ, {
            "MCP_CLI_STATE_DIR": self.tmp.name})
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

    def test_unknown_repo_lists_known(self):
        self.seed_repo()
        code, out, err, fake = self.run_main(["vm", "@nope", "x", "pwd"])
        self.assertEqual(code, 2)
        self.assertIn("remote-mcp", err)
        self.assertEqual(fake.calls, [])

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
                     ["vm", "-h"], ["vm", "g", "--help"]):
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


if __name__ == "__main__":
    unittest.main()
