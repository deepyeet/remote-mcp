"""F4 CLI discovery and hashes: vm tools NAME schema rendering,
teaching errors, read --sha, atomic-edit --fill-sha (B4), LSP
relative paths/truncation, help text. Schema fixtures mirror
internal/host/runtime.go shapes (nested atomic_edit, exec env map,
enums, ranges); read entries mirror internal/host/files.go."""
import json
import os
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
            "  env object<string> — Environment overrides\n"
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
        self.assertIn("not in this connector's allowlist", out)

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

    def test_lookup_timeout_bounded_and_cached(self):
        ctx = mcp.Ctx(target=mcp_lib.Target("vm"), data={})
        calls = []

        def boom(argv, **kwargs):
            calls.append(kwargs.get("timeout"))
            raise subprocess.TimeoutExpired(argv, kwargs.get("timeout"))

        with mock.patch.object(mcp.subprocess, "run", boom):
            self.assertEqual(mcp.teach_lines(ctx, ["file_info"]), {})
            self.assertEqual(mcp.teach_lines(ctx, ["file_info"]), {})
        self.assertEqual(calls, [mcp.TEACH_TIMEOUT_SECONDS])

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
                  "result": fake_result({"hostname": "juju-vm"})}]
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


def read_entry(path="/home/muse/repo/a.txt", content="hello\n",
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
            + " /home/muse/repo/a.txt]\n")
        self.assertEqual(json.loads(fake.calls[0]["input"]),
                         {"paths": ["a.txt"]})
        self.assertEqual(len(fake.calls), 1)

    def test_range_and_tail_hash_covers_whole_file(self):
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

        code, out, err, fake = self.run_main(
            ["vm", "read", "--sha", "-t", "5", "a.txt"],
            [fake_result({"entries": [read_entry()]})])
        self.assertEqual(code, 0, err)
        self.assertIn("[sha256 ", err)
        self.assertEqual(json.loads(fake.calls[0]["input"])
                         ["tail_lines"], 5)

    def test_multiple_one_missing_hash_others_still_shown(self):
        big = read_entry("/home/muse/repo/big.bin", "partial\n",
                         size=(16 << 20) + 1, truncated=True)
        del big["sha256"]
        code, out, err, _ = self.run_main(
            ["vm", "read", "--sha", "a.txt", "big.bin"],
            [fake_result({"entries": [read_entry(), big]})])
        self.assertEqual(code, 1)
        self.assertIn("hello\n", out)
        self.assertIn("partial\n", out)
        self.assertIn("[sha256 " + "a" * 64
                      + " /home/muse/repo/a.txt]", err)
        self.assertIn("[sha256 unavailable /home/muse/repo/big.bin:"
                      " over 16 MiB", err)

    def test_directory_and_error_entry_have_no_hash(self):
        directory = {"path": "/home/muse/repo/dir", "size": 4096,
                     "type": "directory", "truncated": False,
                     "entries": [{"name": "x.txt",
                                  "directory": False}]}
        code, out, err, _ = self.run_main(
            ["vm", "read", "--sha", "dir"],
            [fake_result({"entries": [directory]})])
        self.assertEqual(code, 1)
        self.assertIn("x.txt\n", out)
        self.assertIn("[sha256 unavailable /home/muse/repo/dir:"
                      " directory has no sha256]", err)

        entries = [read_entry(),
                   {"path": "/home/muse/repo/gone",
                    "error": "stat gone: no such file"}]
        code, out, err, _ = self.run_main(
            ["vm", "read", "--sha", "a.txt", "gone"],
            [fake_result({"entries": entries})])
        self.assertEqual(code, 1)
        self.assertIn("hello\n", out)
        self.assertIn("[sha256 " + "a" * 64, err)
        self.assertIn("[sha256 unavailable /home/muse/repo/gone:"
                      " stat gone: no such file]", err)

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
                    "/home/muse/repo/b.txt", "two\n",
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
    "path": "/home/muse/repo/a.txt", "status": "committed",
    "sha256": "b" * 64, "replacements": 1}]}


def hash_entries(paths, sha="c" * 64):
    return fake_result({"entries": [
        {"path": "/home/muse/repo/" + p, "type": "file",
         "content": "old\n", "sha256": sha} for p in paths]})


class TestAtomicFillSha(F4Base):
    def spec(self, files, **extra):
        return json.dumps({"files": files, **extra})

    def test_missing_hash_without_flag_refused_no_calls(self):
        code, out, err, fake = self.run_main(
            ["vm", "atomic-edit"], [],
            stdin=self.spec([{"path": "a.txt", "edits": EDIT}]))
        self.assertEqual(code, 1)
        self.assertIn("missing expected_sha256 for a.txt", err)
        self.assertIn("vm read --sha", err)
        self.assertIn("--fill-sha", err)
        self.assertEqual(fake.calls, [])

    def test_fill_one_prints_filled_hash_before_sending(self):
        code, out, err, fake = self.run_main(
            ["vm", "atomic-edit", "--fill-sha"],
            [hash_entries(["a.txt"]), fake_result(ATOMIC_RESULT)],
            stdin=self.spec([{"path": "a.txt", "edits": EDIT}]))
        self.assertEqual(code, 0, err)
        self.assertEqual(len(fake.calls), 2)
        self.assertIn("read", fake.calls[0]["argv"])
        self.assertEqual(json.loads(fake.calls[0]["input"]), {
            "paths": ["a.txt"], "end_line": 1,
            "max_bytes": 1048576})
        self.assertIn("atomic_edit", fake.calls[1]["argv"])
        sent = json.loads(fake.calls[1]["input"])
        self.assertEqual(sent["files"][0]["expected_sha256"],
                         "c" * 64)
        self.assertIn("[fill-sha] filled 1 expected_sha256 from "
                      "current disk content", err)
        self.assertIn("[fill-sha sha256 " + "c" * 64 + " a.txt]",
                      err)
        self.assertIn("committed", out)

    def test_given_hash_never_replaced_or_read(self):
        files = [{"path": "a.txt", "expected_sha256": "d" * 64,
                  "edits": EDIT},
                 {"path": "b.txt", "edits": EDIT}]
        code, out, err, fake = self.run_main(
            ["vm", "atomic-edit", "--fill-sha"],
            [hash_entries(["b.txt"]), fake_result(ATOMIC_RESULT)],
            stdin=self.spec(files))
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(fake.calls[0]["input"])
                         ["paths"], ["b.txt"])
        sent = json.loads(fake.calls[1]["input"])
        self.assertEqual(sent["files"][0]["expected_sha256"],
                         "d" * 64)
        self.assertEqual(sent["files"][1]["expected_sha256"],
                         "c" * 64)
        self.assertNotIn("d" * 64, err)

    def test_all_given_no_read_no_fill_lines(self):
        files = [{"path": "a.txt", "expected_sha256": "d" * 64,
                  "edits": EDIT}]
        code, out, err, fake = self.run_main(
            ["vm", "atomic-edit", "--fill-sha"],
            [fake_result(ATOMIC_RESULT)], stdin=self.spec(files))
        self.assertEqual(code, 0, err)
        self.assertEqual(len(fake.calls), 1)
        self.assertNotIn("fill-sha", err)

    def test_chunking_16_per_read_call(self):
        missing = [f"f{i}.txt" for i in range(20)]
        files = [{"path": "given.txt",
                  "expected_sha256": "d" * 64, "edits": EDIT}]
        files += [{"path": p, "edits": EDIT} for p in missing]
        code, out, err, fake = self.run_main(
            ["vm", "atomic-edit", "--fill-sha"],
            [hash_entries(missing[:16]),
             hash_entries(missing[16:]),
             fake_result({"files": []})],
            stdin=self.spec(files))
        self.assertEqual(code, 0, err)
        self.assertEqual(len(fake.calls), 3)
        self.assertEqual(json.loads(fake.calls[0]["input"])
                         ["paths"], missing[:16])
        self.assertEqual(json.loads(fake.calls[1]["input"])
                         ["paths"], missing[16:])
        sent = json.loads(fake.calls[2]["input"])
        self.assertTrue(all(f["expected_sha256"]
                            for f in sent["files"]))
        self.assertEqual(err.count("[fill-sha sha256"), 20)

    def test_unhashable_files_refuse_nothing_sent(self):
        cases = {
            "directory": {"path": "/repo/dir", "type": "directory",
                          "entries": []},
            "binary": {"path": "/repo/bin", "type": "file",
                       "binary": True, "sha256": "c" * 64},
            "special": {"path": "/repo/fifo", "type": "special"},
            "too large": {"path": "/repo/big", "type": "file",
                          "content": "x\n",
                          "size": (16 << 20) + 1},
            "error entry": {"path": "/repo/gone",
                            "error": "stat gone: no such file"},
        }
        for label, entry in cases.items():
            # Two files so the read is a multi-path call with
            # per-entry results, as on the real server.
            files = [{"path": "ok.txt", "edits": EDIT},
                     {"path": "bad", "edits": EDIT}]
            entries = [{"path": "/repo/ok.txt", "type": "file",
                        "content": "old\n", "sha256": "c" * 64},
                       entry]
            code, out, err, fake = self.run_main(
                ["vm", "atomic-edit", "--fill-sha"],
                [fake_result({"entries": entries})],
                stdin=self.spec(files))
            self.assertEqual(code, 1, label)
            self.assertIn("cannot hash bad", err, label)
            self.assertIn("nothing sent", err, label)
            self.assertEqual(len(fake.calls), 1, label)
            self.assertIn("read", fake.calls[0]["argv"], label)

    def test_single_missing_file_whole_call_error(self):
        code, out, err, fake = self.run_main(
            ["vm", "atomic-edit", "--fill-sha"],
            [validation_result("stat gone: no such file")],
            stdin=self.spec([{"path": "gone", "edits": EDIT}]))
        self.assertEqual(code, 1)
        self.assertIn("cannot hash gone", err)
        self.assertIn("nothing sent", err)
        self.assertEqual(len(fake.calls), 1)

    def test_duplicate_and_malformed_refused_before_read(self):
        dup = [{"path": "a.txt", "edits": EDIT},
               {"path": "a.txt", "expected_sha256": "d" * 64,
                "edits": EDIT}]
        code, out, err, fake = self.run_main(
            ["vm", "atomic-edit", "--fill-sha"], [],
            stdin=self.spec(dup))
        self.assertEqual(code, 1)
        self.assertIn("more than once", err)
        self.assertEqual(fake.calls, [])

        for files in ([{"edits": EDIT}],
                      [{"path": "a.txt", "expected_sha256": 42,
                        "edits": EDIT}],
                      ["a.txt"]):
            code, out, err, fake = self.run_main(
                ["vm", "atomic-edit", "--fill-sha"], [],
                stdin=self.spec(files))
            self.assertEqual(code, 1, files)
            self.assertEqual(fake.calls, [], files)

    def test_dry_run_with_fill_sha_allowed(self):
        code, out, err, fake = self.run_main(
            ["vm", "atomic-edit", "--fill-sha", "--dry-run"],
            [hash_entries(["a.txt"]), fake_result(ATOMIC_RESULT)],
            stdin=self.spec([{"path": "a.txt", "edits": EDIT}]))
        self.assertEqual(code, 0, err)
        sent = json.loads(fake.calls[1]["input"])
        self.assertIs(sent["dry_run"], True)
        self.assertIn("[fill-sha sha256", err)

    def test_spec_cwd_used_for_hash_read(self):
        code, out, err, fake = self.run_main(
            ["vm", "atomic-edit", "--fill-sha"],
            [hash_entries(["a.txt"]), fake_result(ATOMIC_RESULT)],
            stdin=self.spec([{"path": "a.txt", "edits": EDIT}],
                            cwd="/repo"))
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(fake.calls[0]["input"])["cwd"],
                         "/repo")
        self.assertEqual(json.loads(fake.calls[1]["input"])["cwd"],
                         "/repo")

    def test_symlink_fills_target_hash_server_refuses(self):
        # read follows the symlink and hashes its target;
        # atomic_edit refuses final symlinks, so nothing is
        # written and the filled hash is still on stderr (B4).
        code, out, err, fake = self.run_main(
            ["vm", "atomic-edit", "--fill-sha"],
            [hash_entries(["link.txt"]),
             validation_result(
                 "link.txt is a symlink; atomic_edit refuses "
                 "final-component symlinks")],
            stdin=self.spec([{"path": "link.txt", "edits": EDIT}]))
        self.assertEqual(code, 1)
        self.assertIn("[fill-sha sha256 " + "c" * 64
                      + " link.txt]", err)
        self.assertIn("is a symlink", err)
        self.assertEqual(len(fake.calls), 2)

    def test_empty_file_hash_fills(self):
        empty_sha = ("e3b0c44298fc1c149afbf4c8996fb92427ae41e4"
                     "649b934ca495991b7852b855")
        code, out, err, fake = self.run_main(
            ["vm", "atomic-edit", "--fill-sha"],
            [hash_entries(["empty.txt"], sha=empty_sha),
             fake_result(ATOMIC_RESULT)],
            stdin=self.spec([{"path": "empty.txt", "edits": EDIT}]))
        self.assertEqual(code, 0, err)
        sent = json.loads(fake.calls[1]["input"])
        self.assertEqual(sent["files"][0]["expected_sha256"],
                         empty_sha)


REPO = "/home/muse/workspace/dev/repos/remote-mcp"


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


class TestHelp(F4Base):
    def test_main_help(self):
        code, out, err, fake = self.run_main(["vm", "--help"])
        self.assertEqual(code, 0)
        for needle in ("tools NAME", "[--sha]",
                       "[sha256 HEX PATH]", "--fill-sha",
                       "guards only from that moment on",
                       "diff [-S] [--stat]",
                       "[REF|A..B|A...B]",
                       "Argument shapes: vm tools NAME",
                       "-n up to 500"):
            self.assertIn(needle, out)
        self.assertEqual(fake.calls, [])

    def test_subhelps(self):
        cases = {
            ("batch", "--help"): "vm tools NAME",
            ("tools", "--help"): "tools NAME... [--json]",
            ("git", "--help"): "REF|A..B|A...B",
            ("atomic-edit", "--help"): "--fill-sha",
            ("read", "--help"): "--sha",
            ("lsp", "--help"): "-n up to 500",
        }
        for argv, needle in cases.items():
            code, out, err, fake = self.run_main(["vm", *argv])
            self.assertEqual(code, 0, argv)
            self.assertIn(needle, out, argv)
            self.assertEqual(fake.calls, [], argv)
        code, out, err, _ = self.run_main(
            ["vm", "atomic-edit", "--help"])
        self.assertIn("guards only from that moment on", out)
        self.assertIn("vm read --sha", out)
        code, out, err, _ = self.run_main(["vm", "git", "--help"])
        self.assertIn("against the working tree", out)


if __name__ == "__main__":
    unittest.main()
