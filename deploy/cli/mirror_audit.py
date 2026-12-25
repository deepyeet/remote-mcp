#!/usr/bin/env python3
"""Read-only explicit-list mirror/bundle inventory (T2).

Classifies each explicitly named mirror repo or .bundle file as
CLEAN_VERIFIED or BLOCKED_UNIQUE_DATA / BLOCKED_CORRUPT_BUNDLE.
Performs ZERO moves, chmods, deletions, fetches, or index refreshes:
every git call runs with --no-optional-locks / GIT_OPTIONAL_LOCKS=0
and terminal prompts disabled, so target mtimes/modes are untouched.
There is no auto-scan: with no --mirror/--bundle it refuses (exit 2),
and it never recurses looking for repos.

A mirror is CLEAN_VERIFIED only when all of these hold:
  * working tree clean (git status --porcelain empty),
  * no stash entries,
  * every commit in `git rev-list --all` is verified elsewhere:
    present in the canonical repo named by --remote-map NAME=PATH
    (checked with cat-file --batch-check when PATH is locally
    accessible), or reachable from refs/remotes/origin/* (the last
    fetched state; this audit never fetches, that would mutate).
  If neither a locally accessible canonical nor origin refs can
  verify the commits, the mirror is BLOCKED_UNIQUE_DATA
  (unverified), never assumed clean.

A bundle is CLEAN_VERIFIED only when `git bundle list-heads` parses,
`git bundle verify` passes (in the mapped canonical repo when locally
accessible, else in a throwaway temp repo, which only full bundles
pass), and every bundle ref sha is present in the canonical repo
when one is mapped and locally accessible. A bundle whose refs are
absent from the canonical holds unique data: BLOCKED_UNIQUE_DATA.
An unparseable/unverifiable bundle: BLOCKED_CORRUPT_BUNDLE.

Exit: 0 all clean, 1 any blocked, 2 usage. --out writes the JSON
inventory (the only file this tool ever writes; refused inside a
mirror). This tool authorizes nothing: quarantine/deletion is a
separate owner decision after reviewing the inventory.
"""
import argparse
import json
import os
import subprocess
import sys
import tempfile

CLEAN = "CLEAN_VERIFIED"
BLOCKED_DATA = "BLOCKED_UNIQUE_DATA"
BLOCKED_CORRUPT = "BLOCKED_CORRUPT_BUNDLE"
MAX_LISTED = 50

GIT_ENV = {**os.environ, "GIT_OPTIONAL_LOCKS": "0",
           "GIT_TERMINAL_PROMPT": "0"}


def git(repo, *args, stdin=None):
    """Read-only git in repo (or cwd if repo is None). (code, out, err)."""
    argv = ["git", "--no-optional-locks",
            "-c", "core.fsmonitor=", "-c", "core.untrackedCache=false",
            "-c", "core.hooksPath=/dev/null", "-c", "safe.directory=*"]
    if repo:
        argv += ["-C", repo]
    argv += list(args)
    proc = subprocess.run(argv, input=stdin, capture_output=True,
                          text=True, env=GIT_ENV, timeout=120)
    return proc.returncode, proc.stdout, proc.stderr


def _name_for(path, remote_map):
    """Remote-map lookup by full path, then basename (sans .bundle)."""
    if path in remote_map:
        return remote_map[path]
    base = os.path.basename(path.rstrip("/"))
    if base in remote_map:
        return remote_map[base]
    if base.endswith(".bundle") and base[:-7] in remote_map:
        return remote_map[base[:-7]]
    return None


def _canonical_state(canonical):
    """(locally_accessible, is_git_repo)."""
    if not canonical:
        return False, False
    path = os.path.expanduser(canonical)
    if not os.path.isdir(path):
        return False, False
    code, out, _ = git(path, "rev-parse", "--git-dir")
    return True, code == 0


def _present_in_canonical(canonical, shas):
    """(present_set, ok) for shas in the canonical repo."""
    if not shas:
        return set(), True
    code, out, _ = git(os.path.expanduser(canonical),
                       "cat-file", "--batch-check=%(objectname) "
                       "%(objecttype)",
                       stdin="\n".join(sorted(shas)) + "\n")
    if code != 0:
        return set(), False
    present = set()
    for line in out.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1] != "missing":
            present.add(parts[0])
    return present, True


def audit_mirror(path, remote_map):
    entry = {"kind": "mirror", "path": path, "reasons": []}
    canonical = _name_for(path, remote_map)
    entry["canonical"] = canonical
    if not os.path.isdir(path):
        entry.update(classification=BLOCKED_DATA,
                     reasons=["path is not a directory"])
        return entry
    code, out, err = git(path, "rev-parse", "--git-dir")
    if code != 0:
        entry.update(classification=BLOCKED_DATA,
                     reasons=["not a git repository: "
                              + err.strip().splitlines()[-1]
                              if err.strip() else "not a git repository"])
        return entry
    code, status, err = git(path, "status", "--porcelain=v1", "-uall")
    if code != 0:
        entry["reasons"].append(
            "git status failed: "
            + (err.strip().splitlines()[-1] if err.strip()
               else f"exit {code}"))
    dirty = [ln for ln in status.splitlines() if ln.strip()]
    entry["dirty_entries"] = dirty[:MAX_LISTED]
    entry["dirty_count"] = len(dirty)
    if dirty:
        entry["reasons"].append(
            f"uncommitted/untracked changes ({len(dirty)} entries)")
    code, stash, err = git(path, "stash", "list")
    if code != 0:
        entry["reasons"].append(
            "git stash list failed: "
            + (err.strip().splitlines()[-1] if err.strip()
               else f"exit {code}"))
    stashes = [ln for ln in stash.splitlines() if ln.strip()]
    entry["stash_entries"] = stashes[:MAX_LISTED]
    if stashes:
        entry["reasons"].append(f"unpushed stash ({len(stashes)})")
    head_ok = git(path, "rev-parse", "--verify", "HEAD")[0] == 0
    rev_args = ("rev-list", "--all", "HEAD") if head_ok else (
        "rev-list", "--all")
    code, revs, err = git(path, *rev_args)
    if code != 0:
        entry["reasons"].append(
            "git rev-list failed: "
            + (err.strip().splitlines()[-1] if err.strip()
               else f"exit {code}"))
        all_commits = set()
    else:
        all_commits = set(revs.split())
    entry["commit_count"] = len(all_commits)
    code, origin_revs, _ = git(path, "rev-list", "--remotes=origin")
    origin_reachable = set(origin_revs.split()) if code == 0 else set()
    entry["origin_verified_count"] = len(all_commits & origin_reachable)
    accessible, canonical_is_repo = _canonical_state(canonical)
    entry["canonical_locally_accessible"] = accessible
    canonical_present = set()
    if canonical and accessible and canonical_is_repo:
        canonical_present, cat_ok = _present_in_canonical(
            canonical, all_commits)
        if not cat_ok:
            entry["reasons"].append(
                "canonical git cat-file verification failed")
    entry["canonical_verified_count"] = len(
        all_commits & canonical_present)
    unique = all_commits - origin_reachable - canonical_present
    entry["unique_commits"] = sorted(unique)[:MAX_LISTED]
    entry["unique_count"] = len(unique)
    if unique:
        if not origin_reachable and not canonical_present:
            entry["reasons"].append(
                f"{len(unique)} commits unverified: no origin refs "
                "and no locally accessible canonical repo")
        else:
            entry["reasons"].append(
                f"{len(unique)} commits not in canonical/origin")
    if canonical and accessible and not canonical_is_repo:
        entry["reasons"].append(
            "mapped canonical path exists locally but is not a git repo")
    entry["classification"] = BLOCKED_DATA if entry["reasons"] else CLEAN
    return entry


def audit_bundle(path, remote_map):
    entry = {"kind": "bundle", "path": path, "reasons": []}
    canonical = _name_for(path, remote_map)
    entry["canonical"] = canonical
    if not os.path.isfile(path):
        entry.update(classification=BLOCKED_CORRUPT,
                     reasons=["bundle file does not exist"])
        return entry
    code, heads, err = git(None, "bundle", "list-heads",
                           os.path.abspath(path))
    refs = {}
    if code == 0:
        for line in heads.splitlines():
            parts = line.split(None, 1)
            if len(parts) == 2:
                refs[parts[1].strip()] = parts[0].strip()
    entry["refs"] = refs
    if code != 0 or not refs:
        entry.update(
            classification=BLOCKED_CORRUPT,
            reasons=["git bundle list-heads failed: "
                     + (err.strip().splitlines()[-1] if err.strip()
                        else "no refs")])
        return entry
    accessible, canonical_is_repo = _canonical_state(canonical)
    entry["canonical_locally_accessible"] = accessible
    verify_repo = None
    tmp = None
    if canonical and accessible and canonical_is_repo:
        verify_repo = os.path.expanduser(canonical)
    else:
        tmp = tempfile.TemporaryDirectory()
        git(tmp.name, "init", "-q")
        verify_repo = tmp.name
    try:
        code, out, err = git(verify_repo, "bundle", "verify",
                             os.path.abspath(path))
    finally:
        if tmp is not None:
            tmp.cleanup()
    if code != 0:
        detail = (err or out).strip().splitlines()
        entry.update(
            classification=BLOCKED_CORRUPT,
            reasons=["git bundle verify failed"
                     + (f": {detail[-1]}" if detail else "")])
        return entry
    if canonical and accessible and canonical_is_repo:
        present, cat_ok = _present_in_canonical(
            canonical, set(refs.values()))
        if not cat_ok:
            entry["reasons"].append(
                "canonical git cat-file verification failed")
        else:
            missing = sorted(set(refs.values()) - present)
            entry["refs_missing_from_canonical"] = missing
            if missing:
                entry["reasons"].append(
                    f"{len(missing)} bundle ref(s) absent from canonical: "
                    "bundle holds unique data")
    elif canonical and not accessible:
        entry["reasons"].append(
            "canonical not locally accessible; bundle refs unverified "
            "against it")
    elif canonical and not canonical_is_repo:
        entry["reasons"].append(
            "mapped canonical path exists locally but is not a git repo")
    else:
        entry["reasons"].append(
            "no canonical repo mapped (--remote-map); bundle refs "
            "unverified")
    entry["classification"] = BLOCKED_DATA if entry["reasons"] else CLEAN
    return entry


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Read-only explicit-list mirror/bundle inventory. "
                    "Never moves, chmods, deletes, or fetches.")
    parser.add_argument("--mirror", action="append", default=[],
                        metavar="PATH",
                        help="explicit mirror repo path (repeatable)")
    parser.add_argument("--bundle", action="append", default=[],
                        metavar="PATH",
                        help="explicit .bundle path (repeatable)")
    parser.add_argument("--remote-map", action="append", default=[],
                        metavar="NAME=REMOTE_PATH",
                        help="canonical repo for a mirror/bundle, by "
                             "basename or full path (repeatable)")
    parser.add_argument("--out", metavar="PATH",
                        help="write JSON inventory here (refused "
                             "inside a mirror)")
    args = parser.parse_args(argv)
    if not args.mirror and not args.bundle:
        parser.error("explicit --mirror/--bundle paths required; "
                     "refusing to auto-scan")
    remote_map = {}
    for item in args.remote_map:
        name, eq, remote = item.partition("=")
        if not eq or not name or not remote:
            parser.error(f"--remote-map needs NAME=REMOTE_PATH, "
                         f"got {item!r}")
        remote_map[name] = remote
    if args.out:
        out_abs = os.path.abspath(os.path.expanduser(args.out))
        for mirror in args.mirror:
            mirror_abs = os.path.abspath(os.path.expanduser(mirror))
            if out_abs == mirror_abs or out_abs.startswith(
                    mirror_abs + os.sep):
                parser.error("--out inside a mirror would mutate the "
                             "target; refused")
        for bundle in args.bundle:
            if out_abs == os.path.abspath(os.path.expanduser(bundle)):
                parser.error("--out would overwrite a bundle; refused")
    entries = [audit_mirror(os.path.expanduser(p), remote_map)
               for p in args.mirror]
    entries += [audit_bundle(os.path.expanduser(p), remote_map)
                for p in args.bundle]
    inventory = {"schema_version": 1, "read_only": True,
                 "entries": entries}
    for entry in entries:
        print(f"{entry['classification']:24s} {entry['kind']:6s} "
              f"{entry['path']}")
        for reason in entry["reasons"]:
            print(f"  - {reason}")
    if args.out:
        with open(out_abs, "w", encoding="utf-8") as fh:
            json.dump(inventory, fh, indent=2, sort_keys=True)
            fh.write("\n")
        print(f"inventory written to {out_abs}")
    else:
        print(json.dumps(inventory, indent=2, sort_keys=True))
    return 0 if all(e["classification"] == CLEAN for e in entries) else 1


if __name__ == "__main__":
    raise SystemExit(main())
