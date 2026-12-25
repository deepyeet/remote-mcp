import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_t0a import T0aBase, fake_result  # noqa: E402

RESULT = {
    "repo_root": "/home/muse/workspace/dev/repos/remote-mcp",
    "results": [{
        "path": "internal/host/atomic_edit.go",
        "start_line": 305, "end_line": 340,
        "symbol": "rollbackCommitted", "score": 12.5,
        "snippet": "func rollbackCommitted() {\n\t// conflict\n}",
    }, {
        "path": "docs/notes.md", "start_line": 1, "end_line": 40,
        "score": 3.25, "snippet": "rollback notes",
    }],
    "files_indexed": 120, "files_skipped": 2,
    "truncated": False, "index_ms": 42,
}


class TestCodeSearchCli(T0aBase):
    def test_words_glob_and_count(self):
        code, out, err, fake = self.run_main(
            ["vm", "code-search", "rollback", "concurrent", "write",
             "conflict", "-g", "*.go", "-n", "5"],
            [fake_result(RESULT)])
        self.assertEqual(code, 0, err)
        self.assertIn("call-tool", fake.calls[0]["argv"])
        self.assertIn("code_search", fake.calls[0]["argv"])
        args = json.loads(fake.calls[0]["input"])
        self.assertEqual(args["query"], "rollback concurrent write conflict")
        self.assertEqual(args["glob"], "*.go")
        self.assertEqual(args["max_results"], 5)
        self.assertIn(
            "internal/host/atomic_edit.go:305-340 rollbackCommitted", out)
        self.assertIn("func rollbackCommitted()", out)
        self.assertIn("docs/notes.md:1-40", out)

    def test_cwd_injected_from_repo(self):
        self.seed_repo()
        code, out, err, fake = self.run_main(
            ["vm", "@remote-mcp", "code-search", "session"],
            [fake_result(RESULT)])
        self.assertEqual(code, 0, err)
        args = json.loads(fake.calls[0]["input"])
        self.assertEqual(
            args["cwd"], "/home/muse/workspace/dev/repos/remote-mcp")

    def test_no_hits_exit_1_with_hint(self):
        empty = dict(RESULT, results=[],
                     hint="no ranked matches; use search for exact text")
        code, out, err, fake = self.run_main(
            ["vm", "code-search", "zzzz"], [fake_result(empty)])
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertIn("no matches for 'zzzz' in /home/muse", err)
        self.assertIn("use search", err)

    def test_usage_errors_never_call_client(self):
        for argv in (["vm", "code-search"],
                     ["vm", "code-search", "-g"],
                     ["vm", "code-search", "x", "-n", "many"],
                     ["vm", "code-search", "x", "--bogus"]):
            code, out, err, fake = self.run_main(argv)
            self.assertEqual(code, 2, argv)
            self.assertEqual(fake.calls, [], argv)


if __name__ == "__main__":
    unittest.main()
