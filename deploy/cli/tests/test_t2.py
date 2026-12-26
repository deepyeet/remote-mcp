import json
import os
import subprocess
import sys
import tempfile
import unittest

CLI_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, CLI_DIR)
import mirror_audit  # noqa: E402


def git(repo, *args):
    proc = subprocess.run(["git", "-C", repo, *args],
                          capture_output=True, text=True)
    assert proc.returncode == 0, (args, proc.stderr)
    return proc.stdout.strip()


def make_repo(path, content="one\n"):
    os.makedirs(path)
    subprocess.run(["git", "init", "-q", "-b", "main", path],
                   check=True, capture_output=True)
    git(path, "config", "user.email", "t@example.invalid")
    git(path, "config", "user.name", "T")
    with open(os.path.join(path, "f.txt"), "w") as fh:
        fh.write(content)
    git(path, "add", ".")
    git(path, "commit", "-qm", "init")
    return path


def commit_more(path, content, message="more"):
    with open(os.path.join(path, "f.txt"), "a") as fh:
        fh.write(content)
    git(path, "add", ".")
    git(path, "commit", "-qm", message)


def clone(src, dst):
    subprocess.run(["git", "clone", "-q", src, dst], check=True,
                   capture_output=True)
    git(dst, "config", "user.email", "t@example.invalid")
    git(dst, "config", "user.name", "T")
    return dst


def snapshot(root):
    """{relpath: (mtime_ns, mode, size)} for every file under root."""
    snap = {}
    for dirpath, _dirs, files in os.walk(root):
        for name in files:
            full = os.path.join(dirpath, name)
            st = os.lstat(full)
            snap[os.path.relpath(full, root)] = (
                st.st_mtime_ns, st.st_mode, st.st_size)
    return snap


class T2Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.canonical = make_repo(
            os.path.join(self.tmp.name, "canonical"))

    def mirror(self, name="mirror"):
        return clone(self.canonical, os.path.join(self.tmp.name, name))


class TestMirrorAudit(T2Base):
    def test_no_explicit_paths_refused(self):
        with self.assertRaises(SystemExit) as ctx:
            mirror_audit.main([])
        self.assertEqual(ctx.exception.code, 2)
        with self.assertRaises(SystemExit):
            mirror_audit.main(["--remote-map", "x=/y"])

    def test_clean_mirror_verified_by_canonical_and_origin(self):
        mirror = self.mirror()
        entry = mirror_audit.audit_mirror(
            mirror, {"mirror": self.canonical})
        self.assertEqual(entry["classification"], "CLEAN_VERIFIED")
        self.assertEqual(entry["unique_count"], 0)
        # Origin remote-tracking alone also verifies a clean clone.
        entry = mirror_audit.audit_mirror(mirror, {})
        self.assertEqual(entry["classification"], "CLEAN_VERIFIED")
        self.assertGreaterEqual(entry["origin_verified_count"], 1)

    def test_standalone_repo_unverified_blocked(self):
        solo = make_repo(os.path.join(self.tmp.name, "solo"))
        entry = mirror_audit.audit_mirror(solo, {})
        self.assertEqual(entry["classification"], "BLOCKED_UNIQUE_DATA")
        self.assertIn("unverified", " ".join(entry["reasons"]))

    def test_untracked_and_uncommitted_blocked(self):
        mirror = self.mirror()
        with open(os.path.join(mirror, "new.txt"), "w") as fh:
            fh.write("x")
        entry = mirror_audit.audit_mirror(
            mirror, {"mirror": self.canonical})
        self.assertEqual(entry["classification"], "BLOCKED_UNIQUE_DATA")
        self.assertTrue(any("new.txt" in d
                            for d in entry["dirty_entries"]))
        os.unlink(os.path.join(mirror, "new.txt"))
        with open(os.path.join(mirror, "f.txt"), "a") as fh:
            fh.write("dirty")
        entry = mirror_audit.audit_mirror(
            mirror, {"mirror": self.canonical})
        self.assertEqual(entry["classification"], "BLOCKED_UNIQUE_DATA")
        self.assertGreaterEqual(entry["dirty_count"], 1)

    def test_stash_blocked(self):
        mirror = self.mirror()
        with open(os.path.join(mirror, "f.txt"), "a") as fh:
            fh.write("stash me")
        git(mirror, "stash", "push", "-qm", "wip")
        entry = mirror_audit.audit_mirror(
            mirror, {"mirror": self.canonical})
        self.assertEqual(entry["classification"], "BLOCKED_UNIQUE_DATA")
        self.assertTrue(any("stash" in r for r in entry["reasons"]))

    def test_unique_branch_commit_blocked(self):
        mirror = self.mirror()
        commit_more(mirror, "unique\n")
        entry = mirror_audit.audit_mirror(
            mirror, {"mirror": self.canonical})
        self.assertEqual(entry["classification"], "BLOCKED_UNIQUE_DATA")
        self.assertEqual(entry["unique_count"], 1)
        self.assertEqual(entry["unique_commits"],
                         [git(mirror, "rev-parse", "HEAD")])

    def test_detached_head_unique_commit_blocked(self):
        mirror = self.mirror()
        git(mirror, "checkout", "-q", "--detach", "HEAD")
        commit_more(mirror, "detached unique\n", "detached")
        entry = mirror_audit.audit_mirror(
            mirror, {"mirror": self.canonical})
        self.assertEqual(entry["classification"], "BLOCKED_UNIQUE_DATA")
        self.assertEqual(entry["unique_count"], 1)

    def test_failed_git_status_never_clean(self):
        mirror = self.mirror()
        orig = mirror_audit.git
        def fake_git(repo, *args, **kw):
            if args and args[0] == "status":
                return (128, "", "fatal: corrupt index")
            return orig(repo, *args, **kw)
        mirror_audit.git = fake_git
        try:
            entry = mirror_audit.audit_mirror(
                mirror, {"mirror": self.canonical})
        finally:
            mirror_audit.git = orig
        self.assertEqual(entry["classification"], "BLOCKED_UNIQUE_DATA")
        self.assertTrue(any("git status failed" in r
                            for r in entry["reasons"]))

    def test_not_a_repo_and_missing_blocked(self):
        plain = os.path.join(self.tmp.name, "plain")
        os.makedirs(plain)
        for path in (plain, os.path.join(self.tmp.name, "nope")):
            entry = mirror_audit.audit_mirror(path, {})
            self.assertEqual(entry["classification"],
                             "BLOCKED_UNIQUE_DATA")

    def test_zero_mutation_on_mirror_and_bundle(self):
        mirror = self.mirror()
        bundle = os.path.join(self.tmp.name, "canonical.bundle")
        git(self.canonical, "bundle", "create", bundle, "--all")
        before_mirror = snapshot(mirror)
        before_bundle = snapshot(self.tmp.name)
        mirror_audit.audit_mirror(mirror, {"mirror": self.canonical})
        mirror_audit.audit_bundle(bundle,
                                  {"canonical": self.canonical})
        self.assertEqual(snapshot(mirror), before_mirror)
        after = snapshot(self.tmp.name)
        for rel, meta in before_bundle.items():
            self.assertEqual(after[rel], meta, rel)
        self.assertEqual(set(after), set(before_bundle))

    def test_main_exit_codes_and_out_json(self):
        mirror = self.mirror()
        out = os.path.join(self.tmp.name, "inventory.json")
        code = mirror_audit.main(
            ["--mirror", mirror, "--remote-map",
             f"mirror={self.canonical}", "--out", out])
        self.assertEqual(code, 0)
        with open(out) as fh:
            inventory = json.load(fh)
        self.assertTrue(inventory["read_only"])
        self.assertEqual(inventory["entries"][0]["classification"],
                         "CLEAN_VERIFIED")
        with open(os.path.join(mirror, "dirty.txt"), "w") as fh:
            fh.write("x")
        code = mirror_audit.main(
            ["--mirror", mirror, "--remote-map",
             f"mirror={self.canonical}", "--out", out])
        self.assertEqual(code, 1)

    def test_out_inside_mirror_refused(self):
        mirror = self.mirror()
        with self.assertRaises(SystemExit) as ctx:
            mirror_audit.main(
                ["--mirror", mirror, "--out",
                 os.path.join(mirror, "inventory.json")])
        self.assertEqual(ctx.exception.code, 2)
        self.assertFalse(os.path.exists(
            os.path.join(mirror, "inventory.json")))


class TestBundleAudit(T2Base):
    def make_bundle(self, repo, name):
        bundle = os.path.join(self.tmp.name, name)
        git(repo, "bundle", "create", bundle, "--all")
        return bundle

    def test_clean_bundle_verified_against_canonical(self):
        bundle = self.make_bundle(self.canonical, "canonical.bundle")
        entry = mirror_audit.audit_bundle(
            bundle, {"canonical": self.canonical})
        self.assertEqual(entry["classification"], "CLEAN_VERIFIED")
        self.assertTrue(entry["refs"])

    def test_bundle_with_unique_refs_blocked_data(self):
        other = self.mirror("other")
        commit_more(other, "only in bundle\n")
        bundle = self.make_bundle(other, "other.bundle")
        entry = mirror_audit.audit_bundle(
            bundle, {"other": self.canonical})
        self.assertEqual(entry["classification"], "BLOCKED_UNIQUE_DATA")
        self.assertTrue(entry["refs_missing_from_canonical"])

    def test_unmapped_bundle_is_blocked_never_clean(self):
        bundle = self.make_bundle(self.canonical, "unmapped.bundle")
        entry = mirror_audit.audit_bundle(bundle, {})
        self.assertEqual(entry["classification"], "BLOCKED_UNIQUE_DATA")
        self.assertTrue(any("no canonical repo mapped" in r
                            for r in entry["reasons"]))

    def test_corrupt_and_missing_bundle_blocked_corrupt(self):
        corrupt = os.path.join(self.tmp.name, "corrupt.bundle")
        with open(corrupt, "wb") as fh:
            fh.write(b"this is not a git bundle at all\n" * 4)
        for path in (corrupt,
                     os.path.join(self.tmp.name, "missing.bundle")):
            entry = mirror_audit.audit_bundle(path, {})
            self.assertEqual(entry["classification"],
                             "BLOCKED_CORRUPT_BUNDLE", path)


class TestTemplates(unittest.TestCase):
    def read(self, name):
        with open(os.path.join(CLI_DIR, "templates", name)) as fh:
            return fh.read()

    def test_spawn_brief_header_budget_and_rules(self):
        text = self.read("spawn-brief-header.md")
        # Budget covers the tool card: core primitives plus the
        # semantic tools, one example each, inside the brief itself
        # (discovery cannot depend on agents reading docs elsewhere).
        self.assertLessEqual(len(text.splitlines()), 44)
        self.assertLessEqual(len(text.split()), 360)
        for needle in ("vm wait", "vm bridge usage", "sleep-polling",
                       "states why", "bundle-transfer", "mirrors",
                       "Stacked", "Checkpoint", "one worktree per task",
                       "origin/main", "shared local main", "push early",
                       "ride-along",
                       # Tool card: full path, @repo cwd, aliases kept.
                       "~/workspace/bin/vm", "not on PATH", "@repo[/sub]",
                       "aliases (x/r/s/g/e/w/...) are kept",
                       # Core primitives, one example each.
                       "vm @repo exec ", "vm @repo read ",
                       "vm @repo write ", "vm @repo edit ",
                       "vm @repo search ",
                       # Semantic tools, CLI form and tool name.
                       "vm @repo code-search ", "code_search",
                       "vm @repo lsp references ",
                       "vm @repo atomic-edit ", "atomic_edit",
                       "read --sha", "vm tools NAME", "vm repos list",
                       # Copyability guards from review: applying,
                       # exact search, and lsp signatures differ.
                       "drop --dry-run to apply", "-F = exact string",
                       "diagnostics [paths]"):
            self.assertIn(needle, text)
        # The atomic-edit example body must stay valid JSON, and
        # its heredoc markers balanced, or copying it breaks.
        body = [ln for ln in text.splitlines()
                if ln.startswith('{"files"')]
        self.assertEqual(len(body), 1)
        self.assertIn("expected_sha256",
                      json.loads(body[0])["files"][0])
        self.assertEqual(text.count("MCP_EOF") % 2, 0)
        # Core first, semantic after: the order agents should reach
        # for them, and the order the card teaches.
        order = [text.index("vm @repo " + cmd) for cmd in
                 ("exec", "read", "write", "edit", "search",
                  "code-search", "lsp", "atomic-edit")]
        self.assertEqual(order, sorted(order))

    def test_docs_proposal_is_proposal_only(self):
        text = self.read("muse-vm-docs-proposal.md")
        self.assertIn("NOT applied live", text)
        for needle in ("AGENTS.md", "Housekeeping", "mirror_audit.py",
                       "CLEAN_VERIFIED", "spawn-brief-header.md",
                       "tool card", "vm --help"):
            self.assertIn(needle, text)
        # Retired opt-in names must not ride back into live docs.
        for stale in ("vm2", "pi2", "mcp2"):
            self.assertNotIn(stale, text)


if __name__ == "__main__":
    unittest.main()
