import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_t0a import T0aBase, fake_result  # noqa: E402

SPEC = {"files": [{
    "path": "a.txt", "expected_sha256": "a" * 64,
    "edits": [{"old_string": "old", "new_string": "new"}]}]}

RESULT = {"dry_run": False, "atomic_across_files": False, "files": [{
    "path": "/home/muse/a.txt", "status": "committed",
    "sha256": "b" * 64, "previous_sha256": "a" * 64,
    "replacements": 1, "diff": "--- a/a.txt\n+++ b/a.txt\n-old\n+new\n"}]}


class TestAtomicEditCli(T0aBase):
    def test_object_spec_calls_atomic_edit(self):
        code, out, err, fake = self.run_main(
            ["vm", "atomic-edit"], [fake_result(RESULT)],
            stdin=json.dumps(SPEC))
        self.assertEqual(code, 0, err)
        self.assertIn("call-tool", fake.calls[0]["argv"])
        self.assertIn("atomic_edit", fake.calls[0]["argv"])
        self.assertEqual(json.loads(fake.calls[0]["input"]), SPEC)
        self.assertIn("committed /home/muse/a.txt", out)
        self.assertIn("+new", out)

    def test_bare_array_and_dry_run_flag(self):
        code, out, err, fake = self.run_main(
            ["vm", "atomic-edit", "--dry-run"], [fake_result(RESULT)],
            stdin=json.dumps(SPEC["files"]))
        self.assertEqual(code, 0, err)
        args = json.loads(fake.calls[0]["input"])
        self.assertEqual(args["files"], SPEC["files"])
        self.assertIs(args["dry_run"], True)

    def test_cwd_injected_from_repo(self):
        self.seed_repo()
        code, out, err, fake = self.run_main(
            ["vm", "@remote-mcp", "atomic-edit"], [fake_result(RESULT)],
            stdin=json.dumps(SPEC))
        self.assertEqual(code, 0, err)
        args = json.loads(fake.calls[0]["input"])
        self.assertEqual(
            args["cwd"], "/home/muse/workspace/dev/repos/remote-mcp")

    def test_bad_stdin_never_calls_client(self):
        for stdin in ("", "not json", "{}", '{"files": {}}', "42"):
            code, out, err, fake = self.run_main(
                ["vm", "atomic-edit"], stdin=stdin)
            self.assertEqual(code, 2, stdin)
            self.assertEqual(fake.calls, [], stdin)
        code, out, err, fake = self.run_main(
            ["vm", "atomic-edit", "--bogus"], stdin=json.dumps(SPEC))
        self.assertEqual(code, 2)
        self.assertEqual(fake.calls, [])


if __name__ == "__main__":
    unittest.main()
