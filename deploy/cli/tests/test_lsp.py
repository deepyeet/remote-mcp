import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_t0a import T0aBase, fake_result  # noqa: E402


class TestLspCli(T0aBase):
    def test_status(self):
        payload = {
            "enabled": True,
            "max_instances": 2,
            "idle_timeout_seconds": 600,
            "max_rss_mb": 1536,
            "languages": [
                {"language": "go", "path": "/home/muse/.local/bin/gopls",
                 "present": True, "usable": True, "version": "v0.25.0",
                 "install_command": "go install ..."},
                {"language": "python", "path": "/missing/py",
                 "present": False, "usable": False, "problem": "not installed",
                 "install_command": "npm install basedpyright@1.40.3"},
            ],
            "instances": [
                {"root": "/home/muse/workspace/dev/repos/remote-mcp",
                 "language": "go", "state": "ready",
                 "memory_bytes": 100 * 1024 * 1024, "memory_limit": "cgroup",
                 "uptime_seconds": 42, "restarts": 0},
            ],
        }
        code, out, err, fake = self.run_main(
            ["vm", "lsp", "status"], [fake_result(payload)])
        self.assertEqual(code, 0, err)
        self.assertIn("lsp_status", fake.calls[0]["argv"])
        self.assertEqual(json.loads(fake.calls[0]["input"]), {})
        self.assertIn("go: present=True usable=True v=v0.25.0", out)
        self.assertIn("npm install basedpyright@1.40.3", out)
        self.assertIn("limit=cgroup", out)

    def test_diagnostics_exit_codes_and_warnings(self):
        clean = {
            "language": "go", "root": "/repo", "diagnostics": [],
            "totals": {"errors": 0, "warnings": 0, "infos": 0, "hints": 0, "new": 0},
            "files_checked": 10, "files_total": 10,
            "complete": True, "baseline": True, "truncated": False,
        }
        code, out, err, fake = self.run_main(
            ["vm", "lsp", "diagnostics", "--warnings"], [fake_result(clean)])
        self.assertEqual(code, 0, err)
        args = json.loads(fake.calls[0]["input"])
        self.assertEqual(args["severity"], "warning")
        self.assertIn("baseline", out)

        with_err = dict(
            clean,
            diagnostics=[{
                "path": "/repo/a.go", "line": 4, "column": 2,
                "severity": "error", "message": "undefined: x", "new": True,
                "text": "return x",
            }],
            totals={"errors": 1, "warnings": 0, "infos": 0, "hints": 0, "new": 1},
            baseline=False,
        )
        code, out, err, _ = self.run_main(
            ["vm", "lsp", "diagnostics"], [fake_result(with_err)])
        self.assertEqual(code, 1)
        self.assertIn("/repo/a.go:4:2 error [new]: undefined: x", out)

        incomplete = dict(clean, complete=False, files_checked=5, files_total=10)
        code, out, err, _ = self.run_main(
            ["vm", "lsp", "diagnostics"], [fake_result(incomplete)])
        self.assertEqual(code, 3)
        self.assertIn("incomplete", err)

    def test_navigate_subcommands(self):
        self.seed_repo()
        nav_locs = {
            "language": "go", "root": "/repo", "action": "definition",
            "locations": [{
                "path": "/repo/a.go", "line": 10, "column": 6,
                "text": "func Foo() {}",
            }],
            "total": 1, "truncated": False,
        }
        code, out, err, fake = self.run_main(
            ["vm", "@remote-mcp", "lsp", "definition", "b.go:22", "Foo"],
            [fake_result(nav_locs)])
        self.assertEqual(code, 0, err)
        args = json.loads(fake.calls[0]["input"])
        self.assertEqual(args["action"], "definition")
        self.assertEqual(args["path"], "b.go")
        self.assertEqual(args["line"], 22)
        self.assertEqual(args["symbol"], "Foo")
        self.assertEqual(
            args["cwd"], "/home/muse/workspace/dev/repos/remote-mcp")
        self.assertIn("/repo/a.go:10:6", out)

        code, out, err, fake = self.run_main(
            ["vm", "lsp", "references", "a.go:10", "Foo", "-n", "20"],
            [fake_result(nav_locs)])
        self.assertEqual(code, 0, err)
        args = json.loads(fake.calls[0]["input"])
        self.assertEqual(args["action"], "references")
        self.assertEqual(args["max_results"], 20)

        code, out, err, fake = self.run_main(
            ["vm", "lsp", "hover", "a.go:10", "Foo"],
            [fake_result({"language": "go", "root": "/repo", "action": "hover",
                          "hover": "func Foo()"})])
        self.assertEqual(code, 0, err)
        self.assertIn("func Foo()", out)

        sym_res = {
            "language": "go", "root": "/repo", "action": "symbols",
            "symbols": [{
                "name": "Foo", "kind": "function", "depth": 0,
                "path": "/repo/a.go", "line": 10, "column": 6,
            }],
            "total": 1, "truncated": False,
        }
        code, out, err, fake = self.run_main(
            ["vm", "lsp", "symbols", "a.go"], [fake_result(sym_res)])
        self.assertEqual(code, 0, err)
        self.assertIn("function Foo /repo/a.go:10:6", out)

        code, out, err, fake = self.run_main(
            ["vm", "lsp", "find", "Foo", "--lang", "go"],
            [fake_result(sym_res)])
        self.assertEqual(code, 0, err)
        args = json.loads(fake.calls[0]["input"])
        self.assertEqual(args["action"], "workspace_symbols")
        self.assertEqual(args["query"], "Foo")
        self.assertEqual(args["language"], "go")

    def test_rename_dry_run_and_unrenamed_warning(self):
        ren_res = {
            "dry_run": True,
            "atomic_across_files": False,
            "files": [{
                "path": "/repo/a.go", "status": "would_commit",
                "sha256": "a" * 64, "replacements": 2,
                "diff": "--- a/a.go\n+++ b/a.go\n-old\n+new\n",
            }],
            "unrenamed_matches": [
                {"path": "internal/host/platform_windows.go", "line": 26, "count": 1},
            ],
        }
        code, out, err, fake = self.run_main(
            ["vm", "lsp", "rename", "a.go:10", "old", "new", "--dry-run"],
            [fake_result(ren_res)])
        self.assertEqual(code, 0, err)
        self.assertIn("lsp_rename", fake.calls[0]["argv"])
        args = json.loads(fake.calls[0]["input"])
        self.assertEqual(args["path"], "a.go")
        self.assertEqual(args["line"], 10)
        self.assertEqual(args["symbol"], "old")
        self.assertEqual(args["new_name"], "new")
        self.assertIs(args["dry_run"], True)
        self.assertIn("would_commit /repo/a.go", out)
        self.assertIn("unrenamed match", err)
        self.assertIn("internal/host/platform_windows.go:26 (1x)", err)

    def test_usage_errors_never_call_client(self):
        for argv in (
            ["vm", "lsp"],
            ["vm", "lsp", "bogus"],
            ["vm", "lsp", "status", "extra"],
            ["vm", "lsp", "definition", "nocolon", "Foo"],
            ["vm", "lsp", "definition", "a.go:10"],
            ["vm", "lsp", "symbols"],
            ["vm", "lsp", "find"],
            ["vm", "lsp", "rename", "a.go:10", "only_old"],
        ):
            code, out, err, fake = self.run_main(argv)
            self.assertEqual(code, 2, argv)
            self.assertEqual(fake.calls, [], argv)


if __name__ == "__main__":
    unittest.main()
