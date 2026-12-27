"""F4 CLI discovery and hashes: vm tools NAME schema rendering,
teaching errors, read --sha, atomic-edit hash guard (PLAN F4d/B4:
no filling the hash from disk), LSP
relative paths/truncation, help text. Schema fixtures mirror
internal/host/runtime.go shapes (nested atomic_edit, exec env map,
enums, ranges); read entries mirror internal/host/files.go."""
import json
import math
import os
import re
import subprocess
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_t0a import T0aBase, fake_result, mcp  # noqa: E402
import mcp_lib  # noqa: E402


def obj(props, *required):
    schema = {"type": "object", "properties": props,
              "additionalProperties": False}
    if required:
        schema["required"] = list(required)
    return schema


def string(desc=None):
    schema = {"type": "string"}
    if desc:
        schema["description"] = desc
    return schema


FILE_INFO = {
    "name": "file_info",
    "description": "Metadata for up to 32 paths. Missing paths "
                   "report exists=false instead of failing.",
    "inputSchema": obj({
        "paths": {"type": "array", "items": {"type": "string"},
                  "minItems": 1, "maxItems": 32},
        "cwd": string("Base for relative paths"),
        "sha256": {"type": "boolean",
                   "description": "Also return each file's sha256"},
        "_ack": {"type": "boolean"},
    }, "paths"),
}

ATOMIC_EDIT = {
    "name": "atomic_edit",
    "description": "Hash-guarded multi-file edit. Writes nothing "
                   "on a mismatch.",
    "inputSchema": obj({
        "cwd": string("Base for relative paths"),
        "dry_run": {"type": "boolean",
                    "description": "Validate without writing"},
        "files": {"type": "array", "minItems": 1, "maxItems": 32,
                  "items": obj({
                      "path": string("Existing native file path"),
                      "expected_sha256": string(
                          "Required: sha256 of current content"),
                      "edits": {"type": "array", "minItems": 1,
                                "maxItems": 64,
                                "items": obj({
                                    "old_string": string(
                                        "Exact text to replace"),
                                    "new_string": string(
                                        "Replacement text"),
                                    "expected_replacements": {
                                        "type": "integer",
                                        "minimum": 1,
                                        "maximum": 10000,
                                        "description":
                                            "Exact count; default 1"},
                                }, "old_string", "new_string")},
                  }, "path", "expected_sha256", "edits")},
    }, "files"),
}

EXEC_COMMAND = {
    "name": "exec_command",
    "description": "Run a shell command. Poll with write_stdin.",
    "inputSchema": obj({
        "cmd": string("Shell command to execute"),
        "cwd": string("Native working directory"),
        "env": {"type": "object",
                "additionalProperties": {"type": "string"},
                "description": "Environment overrides"},
        "login": {"type": "boolean",
                  "description": "Use a login shell"},
        "output_mode": {"type": "string",
                        "enum": ["stream", "tail", "head_tail"],
                        "description": "Buffered output mode"},
        "yield_time_ms": {"type": "integer", "minimum": 0,
                          "maximum": 30000,
                          "description": "Wait deadline"},
    }, "cmd"),
}

GIT_DIFF = {
    "name": "git_diff",
    "description": "Working-tree diff. Structured result.",
    "inputSchema": obj({
        "cwd": string("Base for relative paths"),
        "staged": {"type": "boolean"},
        "file": string("One file"),
        "ref": string("REF or A..B or A...B"),
    }),
}

DEVICE_INFO = {
    "name": "device_info",
    "description": "Report the device. No secrets.",
    "inputSchema": obj({}),
}

ALL_TOOLS = [FILE_INFO, ATOMIC_EDIT, EXEC_COMMAND, GIT_DIFF,
             DEVICE_INFO]


def listing(tools=ALL_TOOLS, **extra):
    return {"tools": tools, **extra}


def validation_result(text):
    return fake_result(
        {}, [{"type": "text", "text": text}], is_error=True)


VALIDATION = ('validating "arguments": validating root: '
              'unexpected additional properties ["path"]')


class F4Base(T0aBase):
    def run_no_connector(self, argv, results=(), stdin=""):
        # No connector.json beside the fake client: no allowlist,
        # so schema text carries no allowlist note.
        client = os.path.join(self.tmp.name, "bin", "client.py")
        with mock.patch.object(mcp, "client_path",
                               lambda host: client):
            return self.run_main(argv, results, stdin=stdin)


class TestToolsName(F4Base):
    def test_plain_tools_unchanged(self):
        code, out, err, fake = self.run_no_connector(
            ["vm", "tools"], [listing()])
        self.assertEqual(code, 0, err)
        self.assertEqual(
            out.strip(),
            "file_info atomic_edit exec_command git_diff device_info")
        self.assertEqual(len(fake.calls), 1)
        self.assertIn("list-tools", fake.calls[0]["argv"])

    def test_golden_file_info(self):
        code, out, err, fake = self.run_no_connector(
            ["vm", "tools", "file_info"], [listing()])
        self.assertEqual(code, 0, err)
        self.assertEqual(out, (
            "file_info: Metadata for up to 32 paths.\n"
            "  paths* string[1..32]\n"
            "  cwd string — Base for relative paths\n"
            "  sha256 boolean — Also return each file's sha256\n"
            "  example: vm file_info '{\"paths\": [\"...\"]}'\n"))
        self.assertNotIn("_ack", out)
        self.assertEqual(len(fake.calls), 1)

    def test_golden_atomic_edit_nested(self):
        code, out, err, _ = self.run_no_connector(
            ["vm", "tools", "atomic_edit"], [listing()])
        self.assertEqual(code, 0, err)
        self.assertEqual(out, (
            "atomic_edit: Hash-guarded multi-file edit.\n"
            "  files* object[1..32]\n"
            "    path* string — Existing native file path\n"
            "    expected_sha256* string — Required: sha256 of "
            "current content\n"
            "    edits* object[1..64]\n"
            "      old_string* string — Exact text to replace\n"
            "      new_string* string — Replacement text\n"
            "      expected_replacements integer 1..10000 — "
            "Exact count; default 1\n"
            "  cwd string — Base for relative paths\n"
            "  dry_run boolean — Validate without writing\n"
            "  example: vm atomic_edit '{\"files\": [{\"path\": "
            "\"...\", \"expected_sha256\": \"...\", \"edits\": "
            "[{\"old_string\": \"...\", \"new_string\": \"...\"}]}]}'\n"))

    def test_golden_exec_command_map_enum_range(self):
        code, out, err, _ = self.run_no_connector(
            ["vm", "tools", "exec_command"], [listing()])
        self.assertEqual(code, 0, err)
        self.assertEqual(out, (
            "exec_command: Run a shell command.\n"
            "  cmd* string — Shell command to execute\n"
            "  cwd string — Native working directory\n"
            "  env map string->string — Environment overrides\n"
            "  login boolean — Use a login shell\n"
            "  output_mode string (one of: stream|tail|head_tail)"
            " — Buffered output mode\n"
            "  yield_time_ms integer 0..30000 — Wait deadline\n"
            "  example: vm exec_command '{\"cmd\": \"...\"}'\n"))

    def test_no_arguments_tool(self):
        code, out, err, _ = self.run_no_connector(
            ["vm", "tools", "device_info"], [listing()])
        self.assertEqual(code, 0, err)
        self.assertIn("(no arguments)", out)
        self.assertIn("example: vm device_info '{}'", out)

    def test_multiple_names_and_json(self):
        code, out, err, fake = self.run_no_connector(
            ["vm", "tools", "file_info", "device_info"], [listing()])
        self.assertEqual(code, 0, err)
        self.assertIn("file_info:", out)
        self.assertIn("\n\ndevice_info:", out)
        self.assertEqual(len(fake.calls), 1)

        code, out, err, _ = self.run_no_connector(
            ["vm", "tools", "file_info", "--json"], [listing()])
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out), FILE_INFO["inputSchema"])

        code, out, err, _ = self.run_no_connector(
            ["vm", "tools", "--json", "file_info", "device_info"],
            [listing()])
        self.assertEqual(code, 0, err)
        payload = json.loads(out)
        self.assertEqual([p["name"] for p in payload],
                         ["file_info", "device_info"])
        self.assertEqual(payload[0]["inputSchema"],
                         FILE_INFO["inputSchema"])

    def test_unknown_name_closest_exit2_prints_nothing(self):
        code, out, err, fake = self.run_no_connector(
            ["vm", "tools", "file_info", "file_inf"], [listing()])
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("unknown tool 'file_inf'", err)
        self.assertIn("closest: file_info", err)
        self.assertEqual(len(fake.calls), 1)

    def test_follows_next_cursor(self):
        code, out, err, fake = self.run_no_connector(
            ["vm", "tools", "device_info"],
            [listing([FILE_INFO], nextCursor="page2"),
             listing([DEVICE_INFO])])
        self.assertEqual(code, 0, err)
        self.assertIn("device_info:", out)
        self.assertEqual(len(fake.calls), 2)
        self.assertIn("--cursor", fake.calls[1]["argv"])
        self.assertIn("page2", fake.calls[1]["argv"])

    def test_allowlist_note(self):
        conn = os.path.join(self.tmp.name, "connector.json")
        with open(conn, "w", encoding="utf-8") as fh:
            json.dump({"tools": ["file_info"]}, fh)
        client = os.path.join(self.tmp.name, "bin", "client.py")
        with mock.patch.object(mcp, "client_path",
                               lambda host: client):
            code, out, err, _ = self.run_main(
                ["vm", "tools", "atomic_edit"], [listing()])
        self.assertEqual(code, 0, err)
        self.assertIn("(not allowed by this connector)", out)

    def test_usage_errors_no_client_call(self):
        for argv in (["vm", "tools", "--json"],
                     ["vm", "tools", "--bogus"]):
            code, out, err, fake = self.run_no_connector(argv)
            self.assertEqual(code, 2, argv)
            self.assertEqual(fake.calls, [], argv)

    def test_subcommand_spelling_resolves_to_tool(self):
        code, out, err, _ = self.run_no_connector(
            ["vm", "tools", "exec", "atomic-edit"], [listing()])
        self.assertEqual(code, 0, err)
        self.assertIn("exec_command:", out)
        self.assertIn("atomic_edit:", out)


class TestTeachingErrors(F4Base):
    def test_generic_validation_appends_expected(self):
        code, out, err, fake = self.run_no_connector(
            ["vm", "file_info", '{"path": "x"}'],
            [validation_result(VALIDATION), listing()])
        self.assertEqual(code, 1)
        self.assertIn(VALIDATION, err)
        self.assertIn(
            "expected: paths* string[], cwd string, "
            "sha256 boolean (full schema: vm tools file_info)", err)
        self.assertEqual(len(fake.calls), 2)
        self.assertIn("call-tool", fake.calls[0]["argv"])
        self.assertIn("list-tools", fake.calls[1]["argv"])

    def test_invalid_arguments_prefix_and_no_arguments(self):
        code, out, err, fake = self.run_no_connector(
            ["vm", "device_info", '{"x": 1}'],
            [validation_result(
                'invalid arguments: json: unknown field "x"'),
             listing()])
        self.assertEqual(code, 1)
        self.assertIn("expected: (no arguments)", err)
        self.assertEqual(len(fake.calls), 2)

    def test_success_and_other_errors_make_no_extra_call(self):
        code, out, err, fake = self.run_no_connector(
            ["vm", "file_info", '{"paths": ["x"]}'],
            [fake_result({"entries": []})])
        self.assertEqual(code, 0, err)
        self.assertEqual(len(fake.calls), 1)

        code, out, err, fake = self.run_no_connector(
            ["vm", "file_info", '{"paths": ["x"]}'],
            [validation_result("stat x: no such file")])
        self.assertEqual(code, 1)
        self.assertIn("stat x: no such file", err)
        self.assertNotIn("expected:", err)
        self.assertEqual(len(fake.calls), 1)

    def test_lookup_failure_prints_original_only(self):
        code, out, err, fake = self.run_no_connector(
            ["vm", "file_info", '{"path": "x"}'],
            [validation_result(VALIDATION),
             fake_result({}, [{"type": "text", "text": "boom"}],
                         is_error=True)])
        self.assertEqual(code, 1)
        self.assertIn(VALIDATION, err)
        self.assertNotIn("expected:", err)
        self.assertEqual(len(fake.calls), 2)

    def test_lookup_one_5s_deadline_across_pages_and_cached(self):
        # PLAN F4b: the lookup gets 5s in total, not 5s (or 10s)
        # per nextCursor page. Each fake page burns 2s of the
        # budget; the timeouts handed to subprocess must shrink
        # accordingly and the listing must stop at the deadline.
        self.assertEqual(mcp.TEACH_TIMEOUT_SECONDS, 5)
        ctx = mcp.Ctx(target=mcp_lib.Target("vm"), data={})
        clock = [1000.0]
        timeouts = []
        pages = [0]

        def slow_page(argv, **kwargs):
            timeouts.append(kwargs.get("timeout"))
            clock[0] += 2.0
            pages[0] += 1
            payload = listing([FILE_INFO],
                              nextCursor=f"page{pages[0]}")
            return subprocess.CompletedProcess(
                argv, 0, json.dumps(payload), "")

        with mock.patch.object(mcp.subprocess, "run", slow_page), \
                mock.patch.object(mcp.time, "monotonic",
                                  lambda: clock[0]):
            self.assertEqual(mcp.teach_lines(ctx, ["file_info"]), {})
            # Cached failure: no second lookup.
            self.assertEqual(mcp.teach_lines(ctx, ["file_info"]), {})
        self.assertEqual(len(timeouts), 3)
        self.assertAlmostEqual(timeouts[0], 5.0)
        self.assertAlmostEqual(timeouts[1], 3.0)
        self.assertAlmostEqual(timeouts[2], 1.0)
        self.assertLessEqual(sum(
            2.0 for _ in timeouts), 5.0 + 2.0)

    def test_call_raises_argument_error_without_lookup(self):
        # Placement (PLAN F4b): call() annotates nothing and
        # fetches nothing; only main()/do_batch teach. A caller
        # that catches ToolError therefore pays no lookup.
        ctx = mcp.Ctx(target=mcp_lib.Target("vm"), data={})
        calls = []

        def fake_run(argv, **kwargs):
            calls.append(argv)
            return subprocess.CompletedProcess(
                argv, 1, json.dumps(validation_result(VALIDATION)),
                "")

        with mock.patch.object(mcp.subprocess, "run", fake_run):
            with self.assertRaises(mcp.ArgumentError) as caught:
                mcp.call(ctx, "file_info", {"path": "x"})
        self.assertEqual(caught.exception.tool, "file_info")
        self.assertEqual(caught.exception.text, VALIDATION)
        self.assertEqual(len(calls), 1)
        self.assertIn("call-tool", calls[0])

    def test_batch_one_lookup_each_tool_once(self):
        def entry(name):
            return {"name": name,
                    "result": validation_result(VALIDATION)}

        batch = [entry("file_info"), entry("file_info"),
                 entry("atomic_edit")]
        code, out, err, fake = self.run_no_connector(
            ["vm", "b"], [batch, listing()],
            stdin="file_info {}\nfile_info {}\natomic_edit {}\n")
        self.assertEqual(code, 1)
        self.assertEqual(len(fake.calls), 2)
        self.assertIn("batch", fake.calls[0]["argv"])
        self.assertIn("list-tools", fake.calls[1]["argv"])
        self.assertEqual(out.count("expected: paths*"), 1)
        self.assertEqual(out.count("expected: files*"), 1)
        self.assertIn("expected: files* object[], cwd string, "
                      "dry_run boolean", out)

    def test_batch_json_and_success_no_lookup(self):
        batch = [{"name": "file_info",
                  "result": validation_result(VALIDATION)}]
        code, out, err, fake = self.run_no_connector(
            ["vm", "b", "--json"], [batch],
            stdin="file_info {}\n")
        self.assertEqual(code, 1)
        self.assertNotIn("expected:", out)
        self.assertEqual(len(fake.calls), 1)

        batch = [{"name": "device_info",
                  "result": fake_result({"hostname": "vm-host"})}]
        code, out, err, fake = self.run_no_connector(
            ["vm", "b"], [batch], stdin="device_info\n")
        self.assertEqual(code, 0, err)
        self.assertEqual(len(fake.calls), 1)

    def test_git_diff_invalid_ref_not_pre_t4(self):
        code, out, err, fake = self.run_main(
            ["vm", "g", "d", "nope..alsono"],
            [validation_result(
                "invalid git ref \"nope\": unknown revision")])
        self.assertEqual(code, 1)
        self.assertIn("invalid git ref", err)
        self.assertNotIn("pre-T4", err)
        self.assertEqual(len(fake.calls), 1)

    def test_git_diff_old_server_ref_keeps_pre_t4_no_lookup(self):
        code, out, err, fake = self.run_main(
            ["vm", "g", "d", "HEAD~1"],
            [validation_result(
                'validating "arguments": unexpected additional '
                'properties ["ref"]')])
        self.assertEqual(code, 1)
        self.assertIn("no ref field yet (pre-T4)", err)
        self.assertNotIn("expected:", err)
        self.assertEqual(len(fake.calls), 1)

    def test_git_diff_other_validation_is_taught(self):
        code, out, err, fake = self.run_no_connector(
            ["vm", "g", "d"],
            [validation_result(VALIDATION), listing()])
        self.assertEqual(code, 1)
        self.assertIn("expected: cwd string, file string, "
                      "ref string, staged boolean", err)
        self.assertEqual(len(fake.calls), 2)

    def test_git_diff_with_ref_other_validation_is_taught(self):
        # With a ref, only the old-server ref-field rejection is
        # the shortcut's own message. Every other validation
        # error re-raises to the top-level handler and is taught
        # (this was bare when call() owned teaching with an
        # opt-out for the ref case).
        for text in (
                'validating "arguments": unexpected additional '
                'properties ["cwd", "ref"]',
                'invalid arguments: unknown field "cwd"'):
            code, out, err, fake = self.run_no_connector(
                ["vm", "g", "d", "HEAD"],
                [validation_result(text), listing()])
            self.assertEqual(code, 1, text)
            self.assertIn(text, err)
            self.assertNotIn("pre-T4", err)
            self.assertIn("expected: cwd string, file string, "
                          "ref string, staged boolean", err)
            self.assertEqual(len(fake.calls), 2, text)

    def test_batch_structured_content_validation_is_taught(self):
        entry = {"name": "file_info", "result": {
            "structuredContent": {"error": VALIDATION},
            "content": [], "isError": True}}
        code, out, err, fake = self.run_no_connector(
            ["vm", "b"], [[entry], listing()],
            stdin="file_info {}\n")
        self.assertEqual(code, 1)
        self.assertIn("expected: paths*", out)
        self.assertEqual(len(fake.calls), 2)


def read_entry(path="/home/agent/repo/a.txt", content="hello\n",
               **extra):
    entry = {"path": path, "size": len(content),
             "mode": "-rw-r--r--", "type": "file",
             "encoding": "utf8", "content": content,
             "start_line": 1, "end_line": 1, "truncated": False,
             "sha256": "a" * 64}
    entry.update(extra)
    return entry


class TestReadSha(F4Base):
    def test_single_content_then_sha_line(self):
        code, out, err, fake = self.run_main(
            ["vm", "read", "--sha", "a.txt"],
            [fake_result({"entries": [read_entry()]})])
        self.assertEqual(code, 0, err)
        self.assertEqual(out, "hello\n")
        self.assertEqual(
            err, "[sha256 " + "a" * 64
            + " /home/agent/repo/a.txt]\n")
        self.assertEqual(json.loads(fake.calls[0]["input"]),
                         {"paths": ["a.txt"]})
        self.assertEqual(len(fake.calls), 1)

    def test_range_hash_covers_whole_file_tail_refused(self):
        code, out, err, fake = self.run_main(
            ["vm", "read", "--sha", "a.txt:2-3"],
            [fake_result({"entries": [read_entry(
                content="two\nthree\n", start_line=2,
                end_line=3)]})])
        self.assertEqual(code, 0, err)
        self.assertIn("[sha256 " + "a" * 64, err)
        args = json.loads(fake.calls[0]["input"])
        self.assertEqual(args["start_line"], 2)
        self.assertEqual(args["end_line"], 3)

        # PLAN F4c: refuse --sha with --tail, in either order and
        # either spelling, before any call is made.
        for argv in (["vm", "read", "--sha", "-t", "5", "a.txt"],
                     ["vm", "read", "-t", "5", "--sha", "a.txt"],
                     ["vm", "read", "--tail=5", "--sha", "a.txt"],
                     ["vm", "read", "--sha", "--tail", "5",
                      "a.txt", "b.txt"]):
            code, out, err, fake = self.run_main(argv, [])
            self.assertEqual(code, 2, argv)
            self.assertIn("--sha cannot combine with --tail", err)
            self.assertEqual(fake.calls, [], argv)

    def test_multiple_one_missing_hash_others_still_shown(self):
        big = read_entry("/home/agent/repo/big.bin", "partial\n",
                         size=(16 << 20) + 1, truncated=True)
        del big["sha256"]
        code, out, err, _ = self.run_main(
            ["vm", "read", "--sha", "a.txt", "big.bin"],
            [fake_result({"entries": [read_entry(), big]})])
        self.assertEqual(code, 1)
        self.assertIn("hello\n", out)
        self.assertIn("partial\n", out)
        self.assertIn("[sha256 " + "a" * 64
                      + " /home/agent/repo/a.txt]", err)
        self.assertIn("[no sha256 /home/agent/repo/big.bin: "
                      "over 16 MiB]", err)

    def test_directory_and_error_entry_have_no_hash(self):
        directory = {"path": "/home/agent/repo/dir", "size": 4096,
                     "type": "directory", "truncated": False,
                     "entries": [{"name": "x.txt",
                                  "directory": False}]}
        code, out, err, _ = self.run_main(
            ["vm", "read", "--sha", "dir"],
            [fake_result({"entries": [directory]})])
        self.assertEqual(code, 1)
        self.assertIn("x.txt\n", out)
        self.assertIn("[no sha256 /home/agent/repo/dir: "
                      "directory]", err)

        entries = [read_entry(),
                   {"path": "/home/agent/repo/gone",
                    "error": "stat gone: no such file"}]
        code, out, err, _ = self.run_main(
            ["vm", "read", "--sha", "a.txt", "gone"],
            [fake_result({"entries": entries})])
        self.assertEqual(code, 1)
        self.assertIn("hello\n", out)
        self.assertIn("[sha256 " + "a" * 64, err)
        self.assertIn("[no sha256 /home/agent/repo/gone:"
                      " stat gone: no such file]", err)

    def test_sha_lines_argument_order_reordered_and_short(self):
        # One line per requested file, in argument order, matched
        # by path: a reordered entry list must not reorder the
        # hashes, and a short list must not drop a line.
        entries = [read_entry("/home/agent/repo/b.txt", "two\n",
                              sha256="e" * 64),
                   read_entry("/home/agent/repo/a.txt", "one\n",
                              sha256="a" * 64)]
        code, out, err, _ = self.run_main(
            ["vm", "read", "--sha", "a.txt", "b.txt"],
            [fake_result({"entries": entries})])
        self.assertEqual(code, 0, err)
        self.assertLess(err.index("a" * 64 + " /home/agent/repo/a.txt"),
                        err.index("e" * 64 + " /home/agent/repo/b.txt"))

        code, out, err, _ = self.run_main(
            ["vm", "read", "--sha", "a.txt", "b.txt"],
            [fake_result({"entries": [entries[1]]})])
        self.assertEqual(code, 1)
        self.assertIn("[sha256 " + "a" * 64
                      + " /home/agent/repo/a.txt]", err)
        self.assertIn("[no sha256 b.txt: no entry returned]", err)
        self.assertLess(err.index("a.txt]"),
                        err.index("[no sha256 b.txt"))

    def test_single_whole_call_error_still_gets_no_sha_line(self):
        code, out, err, fake = self.run_main(
            ["vm", "read", "--sha", "gone.txt"],
            [validation_result("stat gone.txt: no such file")])
        self.assertEqual(code, 1)
        self.assertIn("[no sha256 gone.txt: "
                      "stat gone.txt: no such file]", err)
        self.assertEqual(len(fake.calls), 1)

    def test_no_sha_flag_no_sha_line_and_dashdash_path(self):
        code, out, err, _ = self.run_main(
            ["vm", "read", "a.txt"],
            [fake_result({"entries": [read_entry()]})])
        self.assertEqual(code, 0, err)
        self.assertNotIn("sha256", err)

        code, out, err, fake = self.run_main(
            ["vm", "read", "--", "--sha"],
            [fake_result({"entries": [read_entry()]})])
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(fake.calls[0]["input"]),
                         {"paths": ["--sha"]})
        self.assertNotIn("[sha256", err)

    def test_ranged_multi_spec_batch_path_sha(self):
        batch = [
            {"name": "read", "result": fake_result(
                {"entries": [read_entry(content="one\n")]})},
            {"name": "read", "result": fake_result(
                {"entries": [read_entry(
                    "/home/agent/repo/b.txt", "two\n",
                    sha256="e" * 64)]})},
        ]
        code, out, err, fake = self.run_main(
            ["vm", "read", "--sha", "a.txt:1", "b.txt:1"],
            [batch])
        self.assertEqual(code, 0, err)
        self.assertIn("one\n", out)
        self.assertIn("two\n", out)
        self.assertIn("[sha256 " + "a" * 64, err)
        self.assertIn("[sha256 " + "e" * 64, err)
        self.assertEqual(len(fake.calls), 1)


EDIT = [{"old_string": "old", "new_string": "new"}]
ATOMIC_RESULT = {"dry_run": False, "files": [{
    "path": "/home/agent/repo/a.txt", "status": "committed",
    "sha256": "b" * 64, "replacements": 1}]}


class TestAtomicHashGuard(F4Base):
    """PLAN F4d / section 11 B4: no --fill-sha. A missing or
    malformed expected_sha256 (or malformed entry) is refused
    locally, exit 2, naming each files[i] PATH, nothing sent.
    The hash must come from when the caller read the file
    (vm read --sha PATH), never from current disk content."""

    def spec(self, files, **extra):
        return json.dumps({"files": files, **extra})

    def test_missing_hash_exit2_named_no_calls(self):
        code, out, err, fake = self.run_main(
            ["vm", "atomic-edit"], [],
            stdin=self.spec([{"path": "a.txt", "edits": EDIT}]))
        self.assertEqual(code, 2)
        self.assertIn(
            "files[0] a.txt: expected_sha256 missing; "
            "get it with: vm read --sha a.txt", err)
        self.assertIn("nothing sent", err)
        self.assertNotIn("--fill-sha", err)
        self.assertEqual(fake.calls, [])

    def test_each_missing_hash_named_in_order(self):
        files = [{"path": "a.txt", "edits": EDIT},
                 {"path": "b.txt", "expected_sha256": "d" * 64,
                  "edits": EDIT},
                 {"path": "dir/c.txt", "edits": EDIT}]
        code, out, err, fake = self.run_main(
            ["vm", "atomic-edit"], [], stdin=self.spec(files))
        self.assertEqual(code, 2)
        self.assertIn("files[0] a.txt: expected_sha256 missing; "
                      "get it with: vm read --sha a.txt", err)
        self.assertIn("files[2] dir/c.txt: expected_sha256 "
                      "missing; get it with: vm read --sha "
                      "dir/c.txt", err)
        self.assertNotIn("files[1]", err)
        self.assertLess(err.index("files[0]"),
                        err.index("files[2]"))
        self.assertEqual(fake.calls, [])

    def test_fill_flag_refused_exit2_no_calls(self):
        # The flag is gone entirely, even with a valid spec.
        files = [{"path": "a.txt", "expected_sha256": "d" * 64,
                  "edits": EDIT}]
        for argv in (["vm", "atomic-edit", "--fill-sha"],
                     ["vm", "atomic-edit", "--dry-run",
                      "--fill-sha"]):
            code, out, err, fake = self.run_main(
                argv, [], stdin=self.spec(files))
            self.assertEqual(code, 2, argv)
            self.assertIn("atomic-edit: [--dry-run]", err)
            self.assertEqual(fake.calls, [], argv)

    def test_malformed_entries_refused_locally_exit2(self):
        good = {"path": "a.txt", "expected_sha256": "d" * 64,
                "edits": EDIT}
        cases = [
            (["x"], "files[0]: entry must be an object"),
            ([123], "files[0]: entry must be an object"),
            ([{"edits": EDIT, "expected_sha256": "a" * 64}],
             "files[0]: path missing"),
            ([{**good, "path": 42}], "files[0]: path missing"),
            ([{**good, "path": ""}], "files[0]: path missing"),
            ([{**good, "expected_sha256": 123}],
             "files[0] a.txt: expected_sha256 must be 64 "
             "hexadecimal characters; get it with: "
             "vm read --sha a.txt"),
            ([{**good, "expected_sha256": "aaa"}],
             "expected_sha256 must be 64 hexadecimal"),
            ([{**good, "expected_sha256": "g" * 64}],
             "expected_sha256 must be 64 hexadecimal"),
            ([{**good, "expected_sha256": ""}],
             "files[0] a.txt: expected_sha256 missing"),
            ([{**good, "expected_sha256": None}],
             "files[0] a.txt: expected_sha256 missing"),
            ([], "files: must be a non-empty array"),
            ([{**good, "edits": []}],
             "files[0] a.txt: edits must be a non-empty array"),
            ([{"path": "a.txt", "expected_sha256": "d" * 64}],
             "edits must be a non-empty array"),
            ([{**good, "edits": ["x"]}],
             "files[0] a.txt edits[0]: entry must be an object"),
            ([{**good, "edits": [{"old_string": "",
                                  "new_string": "new"}]}],
             "edits[0]: old_string must be a non-empty string"),
            ([{**good, "edits": [{"old_string": "old"}]}],
             "edits[0]: new_string must be a string"),
            ([{**good, "edits": [{**EDIT[0],
                                  "expected_replacements": 0}]}],
             "expected_replacements must be an integer"),
            ([{**good, "edits": [{**EDIT[0],
                                  "expected_replacements": True}]}],
             "expected_replacements must be an integer"),
        ]
        for files, needle in cases:
            code, out, err, fake = self.run_main(
                ["vm", "atomic-edit"], [], stdin=self.spec(files))
            self.assertEqual(code, 2, files)
            self.assertIn(needle, err, files)
            self.assertIn("nothing sent", err, files)
            self.assertNotIn("--fill-sha", err, files)
            self.assertEqual(fake.calls, [], files)

    def test_valid_hash_sent_once_no_read(self):
        files = [{"path": "a.txt", "expected_sha256": "d" * 64,
                  "edits": EDIT},
                 {"path": "b.txt",
                  "expected_sha256": "E" * 64, "edits": EDIT}]
        code, out, err, fake = self.run_main(
            ["vm", "atomic-edit"], [fake_result(ATOMIC_RESULT)],
            stdin=self.spec(files, cwd="/repo"))
        self.assertEqual(code, 0, err)
        self.assertEqual(len(fake.calls), 1)
        self.assertIn("atomic_edit", fake.calls[0]["argv"])
        sent = json.loads(fake.calls[0]["input"])
        self.assertEqual(sent["cwd"], "/repo")
        self.assertEqual(sent["files"], files)
        self.assertIn("committed", out)

    def test_dry_run_and_bare_array_valid(self):
        files = [{"path": "a.txt", "expected_sha256": "d" * 64,
                  "edits": EDIT}]
        code, out, err, fake = self.run_main(
            ["vm", "atomic-edit", "--dry-run"],
            [fake_result(ATOMIC_RESULT)], stdin=json.dumps(files))
        self.assertEqual(code, 0, err)
        self.assertEqual(len(fake.calls), 1)
        sent = json.loads(fake.calls[0]["input"])
        self.assertIs(sent["dry_run"], True)
        self.assertEqual(sent["files"], files)


REPO = "/home/agent/workspace/repos/remote-mcp"


class TestLspPaths(F4Base):
    def test_cwd_at_root_relative_outside_absolute_truncation(self):
        self.seed_repo()
        payload = {
            "language": "go", "root": REPO, "action": "references",
            "locations": [
                {"path": REPO + "/internal/host/extra.go",
                 "line": 41, "column": 6, "text": "func x()"},
                {"path": "/usr/local/go/src/fmt/print.go",
                 "line": 10, "column": 1, "outside_repo": True},
            ],
            "total": 137, "truncated": True,
        }
        code, out, err, fake = self.run_main(
            ["vm", "@remote-mcp", "lsp", "references",
             "internal/host/extra.go:41", "x"],
            [fake_result(payload)])
        self.assertEqual(code, 0, err)
        self.assertIn("internal/host/extra.go:41:6", out)
        self.assertNotIn(REPO + "/internal", out)
        self.assertIn("/usr/local/go/src/fmt/print.go:10:1 "
                      "[outside_repo]", out)
        self.assertIn("lsp references: showing 2 of 137; "
                      "-n up to 500", err)

    def test_cwd_in_subdirectory(self):
        self.seed_repo()
        payload = {
            "language": "python", "root": REPO, "action": "symbols",
            "symbols": [
                {"name": "do_read", "kind": "function", "depth": 0,
                 "path": REPO + "/deploy/cli/mcp_shortcuts.py",
                 "line": 531, "column": 1},
                {"name": "main", "kind": "function", "depth": 0,
                 "path": REPO + "/internal/host/runtime.go",
                 "line": 1, "column": 1},
            ],
            "total": 2, "truncated": False,
        }
        code, out, err, fake = self.run_main(
            ["vm", "@remote-mcp/deploy", "lsp", "symbols",
             "cli/mcp_shortcuts.py"],
            [fake_result(payload)])
        self.assertEqual(code, 0, err)
        self.assertIn("function do_read cli/mcp_shortcuts.py:531:1",
                      out)
        # Outside the cwd the absolute path stays, so it still
        # works as input from this cwd.
        self.assertIn(REPO + "/internal/host/runtime.go:1:1", out)

    def test_no_cwd_paths_stay_absolute(self):
        payload = {
            "language": "go", "root": "/repo", "action": "symbols",
            "symbols": [{"name": "Foo", "kind": "function",
                         "depth": 0, "path": "/repo/a.go",
                         "line": 10, "column": 6}],
            "total": 60, "truncated": True,
        }
        code, out, err, _ = self.run_main(
            ["vm", "lsp", "symbols", "a.go"],
            [fake_result(payload)])
        self.assertEqual(code, 0, err)
        self.assertIn("function Foo /repo/a.go:10:6", out)
        self.assertIn("lsp symbols: showing 1 of 60; -n up to 500",
                      err)

    def test_diagnostics_find_rename_relative(self):
        self.seed_repo()
        diag = {
            "language": "go", "root": REPO,
            "diagnostics": [{
                "path": REPO + "/internal/host/extra.go",
                "line": 4, "column": 2, "severity": "error",
                "message": "undefined: x", "new": True}],
            "totals": {"errors": 1, "warnings": 0, "new": 1},
            "files_checked": 10, "files_total": 10,
            "complete": True, "baseline": False,
            "truncated": False,
        }
        code, out, err, _ = self.run_main(
            ["vm", "@remote-mcp", "lsp", "diagnostics"],
            [fake_result(diag)])
        self.assertEqual(code, 1)
        self.assertIn("internal/host/extra.go:4:2 error", out)
        self.assertNotIn(REPO, out)

        find = {
            "language": "go", "root": REPO,
            "action": "workspace_symbols",
            "symbols": [{"name": "Foo", "kind": "function",
                         "path": REPO + "/a.go", "line": 3,
                         "column": 1}],
            "total": 900, "truncated": True,
        }
        code, out, err, _ = self.run_main(
            ["vm", "@remote-mcp", "lsp", "find", "Foo"],
            [fake_result(find)])
        self.assertEqual(code, 0, err)
        self.assertIn("function Foo a.go:3:1", out)
        self.assertIn("lsp find: showing 1 of 900; -n up to 500",
                      err)

        rename = {
            "dry_run": True,
            "files": [{"path": REPO + "/a.go",
                       "status": "would_commit",
                       "sha256": "a" * 64, "replacements": 2}],
            "unrenamed_matches": [
                {"path": REPO + "/b.go", "line": 26, "count": 1},
                {"path": "internal/host/platform_windows.go",
                 "line": 9, "count": 3}],
        }
        code, out, err, _ = self.run_main(
            ["vm", "@remote-mcp", "lsp", "rename", "a.go:10",
             "old", "new", "--dry-run"],
            [fake_result(rename)])
        self.assertEqual(code, 0, err)
        self.assertIn("would_commit a.go", out)
        self.assertIn("  b.go:26 (1x)", err)
        self.assertIn("internal/host/platform_windows.go:9 (3x)",
                      err)


def check_example(test, value, schema, where="example"):
    """Independent small check (PLAN F4a test list): the example
    must satisfy required fields and types against its own
    schema, plus the bounds/lengths/pattern/items the renderer
    claims to honour. Written for the test, not shared with the
    production picker, so it can catch it."""
    if not isinstance(schema, dict) or not schema:
        return
    if "const" in schema:
        test.assertEqual(value, schema["const"], where)
    if isinstance(schema.get("enum"), list) and schema["enum"]:
        test.assertIn(value, schema["enum"], where)
    for key in ("anyOf", "oneOf", "allOf"):
        subs = schema.get(key)
        if not isinstance(subs, list) or not subs:
            continue
        results = []
        for sub in subs:
            try:
                check_example(test, value, sub, where)
                results.append(True)
            except AssertionError:
                results.append(False)
        if key == "anyOf":
            test.assertTrue(any(results), where)
        elif key == "oneOf":
            test.assertEqual(sum(results), 1, where)
        else:
            test.assertTrue(all(results), where)
    typ = schema.get("type")
    types = typ if isinstance(typ, list) else [typ]
    types = [t for t in types if isinstance(t, str)]
    if types:
        def type_ok(name):
            return {
                "string": isinstance(value, str),
                "integer": (isinstance(value, int)
                            and not isinstance(value, bool)),
                "number": (isinstance(value, (int, float))
                           and not isinstance(value, bool)
                           and math.isfinite(value)),
                "boolean": isinstance(value, bool),
                "object": isinstance(value, dict),
                "array": isinstance(value, list),
                "null": value is None,
            }.get(name, True)
        test.assertTrue(any(type_ok(t) for t in types),
                        f"{where}: {value!r} not in {types}")
    if isinstance(value, (int, float)) \
            and not isinstance(value, bool):
        if isinstance(schema.get("minimum"), (int, float)):
            test.assertGreaterEqual(value, schema["minimum"],
                                    where)
        if isinstance(schema.get("maximum"), (int, float)):
            test.assertLessEqual(value, schema["maximum"], where)
        if isinstance(schema.get("exclusiveMinimum"),
                      (int, float)):
            test.assertGreater(value,
                               schema["exclusiveMinimum"], where)
        if isinstance(schema.get("exclusiveMaximum"),
                      (int, float)):
            test.assertLess(value, schema["exclusiveMaximum"],
                            where)
        multiple = schema.get("multipleOf")
        if isinstance(multiple, (int, float)) and multiple:
            test.assertAlmostEqual(
                value / multiple, round(value / multiple),
                places=9, msg=where)
    if isinstance(value, str):
        if isinstance(schema.get("minLength"), int):
            test.assertGreaterEqual(len(value),
                                    schema["minLength"], where)
        if isinstance(schema.get("maxLength"), int):
            test.assertLessEqual(len(value),
                                 schema["maxLength"], where)
        if isinstance(schema.get("pattern"), str):
            test.assertRegex(value, schema["pattern"], where)
        if schema.get("format") == "email":
            test.assertRegex(value, r"^[^@\s]+@[^@\s]+\.[^@\s]+$",
                             where)
    if isinstance(value, list):
        if isinstance(schema.get("minItems"), int):
            test.assertGreaterEqual(len(value),
                                    schema["minItems"], where)
        if isinstance(schema.get("maxItems"), int):
            test.assertLessEqual(len(value),
                                 schema["maxItems"], where)
        if schema.get("uniqueItems") is True:
            test.assertEqual(
                len({json.dumps(v, sort_keys=True)
                     for v in value}), len(value), where)
        if isinstance(schema.get("items"), dict):
            for index, item in enumerate(value):
                check_example(test, item, schema["items"],
                              f"{where}[{index}]")
    if isinstance(value, dict):
        props = schema.get("properties")
        props = props if isinstance(props, dict) else {}
        for name in schema.get("required") or []:
            if name != "_ack":
                test.assertIn(name, value, where)
        if isinstance(schema.get("minProperties"), int):
            test.assertGreaterEqual(len(value),
                                    schema["minProperties"],
                                    where)
        if isinstance(schema.get("maxProperties"), int):
            test.assertLessEqual(len(value),
                                 schema["maxProperties"], where)
        addl = schema.get("additionalProperties")
        for name, item in value.items():
            if name in props:
                check_example(test, item, props[name],
                              f"{where}.{name}")
            elif addl is False:
                test.fail(f"{where}: unexpected property {name}")
            elif isinstance(addl, dict):
                check_example(test, item, addl,
                              f"{where}.{name}")


class TestSchemaExamplesAndGuarding(F4Base):
    def test_fixture_examples_valid_against_own_schemas(self):
        for tool in ALL_TOOLS:
            example = mcp._example_value(tool["inputSchema"])
            check_example(self, example, tool["inputSchema"],
                          tool["name"])

    def test_example_validity_probes(self):
        # The review probes: type-shaped is not valid.
        schemas = [
            {"type": "string", "minLength": 10,
             "pattern": "^[a-z]+$"},
            {"type": "string", "pattern": "^[0-9a-f]{64}$"},
            {"type": "string", "maxLength": 2},
            {"type": "string", "format": "email",
             "minLength": 30},
            {"type": "integer", "minimum": 5,
             "exclusiveMinimum": 5},
            {"type": "integer", "minimum": 1.5},
            {"type": "integer", "maximum": -3},
            {"type": "integer", "exclusiveMaximum": 0},
            {"type": "number", "exclusiveMinimum": 5,
             "exclusiveMaximum": 6},
            {"type": "integer", "minimum": 3, "multipleOf": 4},
            {"type": "array", "items": {"type": "string"},
             "maxItems": 0},
            {"type": "array", "items": {"type": "integer",
                                        "minimum": 7},
             "minItems": 3, "uniqueItems": True},
            {"type": "object",
             "additionalProperties": {"type": "integer",
                                      "minimum": 2}},
            {"type": "object", "minProperties": 2,
             "additionalProperties": {"type": "string"}},
            obj({"name": {"type": "string", "minLength": 4},
                 "count": {"type": "integer", "minimum": 2}},
                "name", "count"),
            {"anyOf": [{"type": "string", "minLength": 5},
                       {"type": "integer", "minimum": 9}]},
            {"oneOf": [{"type": "string"},
                       {"type": "integer"}]},
            {"allOf": [
                {"type": "object",
                 "properties": {"a": string()},
                 "required": ["a"]},
                {"type": "object",
                 "properties": {"b": {"type": "integer"}},
                 "required": ["b"]}]},
            {"type": ["null", "integer"], "minimum": 4},
            {"type": "string", "enum": ["x", "yy"],
             "minLength": 2},
        ]
        for schema in schemas:
            example = mcp._example_value(schema)
            check_example(self, example, schema, repr(schema))

    def test_map_label_and_nested_map_children(self):
        schema = obj({
            "env": {"type": "object",
                    "additionalProperties": {"type": "string"}},
            "limits": {"type": "object",
                       "additionalProperties": obj(
                           {"max": {"type": "integer"}}, "max")},
        }, "env")
        tool = {"name": "probe", "description": "Probe.",
                "inputSchema": schema}
        ctx = mcp.Ctx(target=mcp_lib.Target("vm"), data={})
        text = mcp._tool_schema_text(ctx, tool)
        self.assertIn("env* map string->string", text)
        self.assertIn("limits map string->object", text)
        self.assertIn("max* integer", text)
        check_example(self, mcp._example_value(schema), schema)

    def test_malformed_and_deep_schemas_do_not_crash(self):
        bad = {"name": "bad_tool", "description": "Bad.",
               "inputSchema": obj({
                   "n": {"type": "integer", "minimum": "x",
                         "maximum": [1]},
                   "s": {"type": "string", "minLength": "ten",
                         "pattern": 42},
                   "a": {"type": "array", "minItems": "many",
                         "items": {"type": "string"}},
               }, "n")}
        code, out, err, _ = self.run_no_connector(
            ["vm", "tools", "bad_tool"], [listing([bad])])
        self.assertEqual(code, 0, err)
        self.assertIn("bad_tool:", out)
        self.assertNotIn("Traceback", err)

        deep_schema = {"type": "string"}
        for _ in range(2000):
            deep_schema = obj({"child": deep_schema}, "child")
        deep = {"name": "deep_tool", "description": "Deep.",
                "inputSchema": deep_schema}
        code, out, err, _ = self.run_no_connector(
            ["vm", "tools", "deep_tool"], [listing([deep])])
        self.assertEqual(code, 0, err)
        self.assertIn("deep_tool:", out)
        self.assertIn("truncated", out)
        self.assertNotIn("Traceback", err)

    def test_teaching_rendering_failure_keeps_original_error(self):
        # Even if rendering the schema were to fail, teaching
        # falls back to the original validation error alone.
        bad = {"name": "file_info", "description": "Bad.",
               "inputSchema": obj({
                   "n": {"type": "integer", "minimum": "x"}},
                   "n")}
        code, out, err, fake = self.run_no_connector(
            ["vm", "file_info", "{}"],
            [validation_result(VALIDATION), listing([bad])])
        self.assertEqual(code, 1)
        self.assertIn(VALIDATION, err)
        self.assertNotIn("Traceback", err)

        deep_schema = {"type": "string"}
        for _ in range(2000):
            deep_schema = obj({"child": deep_schema}, "child")
        deep = {"name": "file_info", "description": "Deep.",
                "inputSchema": deep_schema}
        code, out, err, fake = self.run_no_connector(
            ["vm", "file_info", "{}"],
            [validation_result(VALIDATION), listing([deep])])
        self.assertEqual(code, 1)
        self.assertIn(VALIDATION, err)
        self.assertNotIn("Traceback", err)

    def test_first_sentence_abbreviation(self):
        self.assertEqual(
            mcp._first_sentence(
                "Ranked lookup, e.g. rollback concurrent write. "
                "Words are not a pattern."),
            "Ranked lookup, e.g. rollback concurrent write.")
        self.assertEqual(
            mcp._first_sentence(
                "Metadata for up to 32 paths. Missing paths "
                "report exists=false."),
            "Metadata for up to 32 paths.")


class TestHelp(F4Base):
    def test_main_help(self):
        code, out, err, fake = self.run_main(["vm", "--help"])
        self.assertEqual(code, 0)
        for needle in ("tools NAME", "[--sha]",
                       "[sha256 HEX PATH]",
                       "[no sha256 PATH: reason]",
                       "--tail refused",
                       "two passes over one open file",
                       "rewritten in between they can",
                       "vm read --sha PATH",
                       "refused locally, exit 2, nothing sent",
                       "atomic-edit [--dry-run]",
                       "diff [-S] [--stat]",
                       "[REF|A..B|A...B]",
                       "Argument shapes: vm tools NAME",
                       "-n up to 500"):
            self.assertIn(needle, out)
        self.assertNotIn("--fill-sha", out)
        self.assertEqual(fake.calls, [])

    def test_subhelps(self):
        cases = {
            ("batch", "--help"): "vm tools NAME",
            ("tools", "--help"): "tools NAME... [--json]",
            ("git", "--help"): "REF|A..B|A...B",
            ("atomic-edit", "--help"): "vm read --sha PATH",
            ("read", "--help"): "--sha",
            ("lsp", "--help"): "-n up to 500",
        }
        for argv, needle in cases.items():
            code, out, err, fake = self.run_main(["vm", *argv])
            self.assertEqual(code, 0, argv)
            self.assertIn(needle, out, argv)
            self.assertNotIn("--fill-sha", out, argv)
            self.assertEqual(fake.calls, [], argv)
        code, out, err, _ = self.run_main(
            ["vm", "atomic-edit", "--help"])
        self.assertIn("exit 2, naming each files[i] PATH", out)
        self.assertIn("guard only from", out)
        code, out, err, _ = self.run_main(["vm", "read", "--help"])
        self.assertIn("--sha with --tail is refused", out)
        self.assertIn("two passes over one open file", out)
        self.assertIn("rewritten", out)
        self.assertIn("[no sha256 PATH: reason]", out)
        code, out, err, _ = self.run_main(["vm", "git", "--help"])
        self.assertIn("against the working tree", out)


if __name__ == "__main__":
    unittest.main()
