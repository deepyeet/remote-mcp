"""T0b structured shortcuts: g/s/r/b, --cap spill, ENOENT hints,
soft sleep warning. All remote work goes through client.py call/batch
(allowlist + schema validation preserved); nothing here talks MCP
directly.
"""
import copy
import json
import os
import re
import secrets
import socket
import stat
import subprocess
import sys
import time

import mcp_lib
from mcp_lib import CliError, ToolError

WIRE_CAP = 4 * 1024 * 1024
RANGE_RE = re.compile(r"^(.+?):(\d+-\d*|\d*-\d+|\d+)$")


def die(msg):
    raise CliError(msg)


# --- soft sleep warning -------------------------------------------------

def sleep_warn(ctx, cmd):
    if ctx.allow_sleep:
        return False
    loop = re.search(r"\b(while|until)\b.*\bsleep\b", cmd, re.S)
    long_sleep = False
    for num, unit in re.findall(
            r"(?:^|[;&|]|\bdo\b|\bthen\b)\s*sleep\s+"
            r"(\d+(?:\.\d+)?)([smh]?)\b", cmd, re.M):
        secs = float(num) * {"": 1, "s": 1, "m": 60, "h": 3600}[unit]
        if secs > 60:
            long_sleep = True
    if loop or long_sleep:
        print(f"[{ctx.label}] warning: sleep >60s / sleep-poll loop; "
              "prefer wait_for or a stated-reason reset wait "
              "(--allow-sleep silences). Executing anyway.",
              file=sys.stderr)
        return True
    return False


# --- opt-in --cap spill ---------------------------------------------------

def _spill_dir():
    path = os.environ.get("MCP_SPILL_DIR") or "/tmp/mcp-spill"
    if os.path.islink(path):
        die(f"--cap: spill dir {path} is a symlink; refused")
    if os.path.exists(path) and not os.path.isdir(path):
        die(f"--cap: spill dir {path} is not a directory")
    os.makedirs(path, mode=0o700, exist_ok=True)
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        die(f"--cap: spill dir {path} is a symlink or non-dir; refused")
    if st.st_uid != os.getuid():
        die(f"--cap: spill dir {path} owned by uid {st.st_uid}, "
            f"expected {os.getuid()}; refused")
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass
    cutoff = time.time() - 86400
    try:
        names = os.listdir(path)
    except OSError:
        names = []
    for name in names:
        if not name.endswith(".log"):
            continue
        full = os.path.join(path, name)
        try:
            fst = os.lstat(full)
            if stat.S_ISREG(fst.st_mode) and fst.st_mtime < cutoff:
                os.unlink(full)
        except OSError:
            pass
    return path


class Capper:
    """Buffers to cap/wire_cap, then streams to a 0600 spill file.

    finish() prints all output if it fit the cap, else 25% head +
    spill pointer + 75% tail (newline-snapped).
    """

    def __init__(self, ctx):
        self.ctx = ctx
        self.cap = ctx.cap
        self.total = 0
        self.chunks = []
        self.head = ""
        self.tail = ""
        self.spill_path = None
        self._fh = None
        self._tail_noted = False
        _spill_dir()  # refuse symlink dir before the command runs

    def _open_spill(self):
        directory = _spill_dir()
        host = mcp_lib.HOST_LABEL[self.ctx.host]
        for _ in range(10):
            name = (f"{host}-{int(time.time())}-"
                    f"{secrets.token_hex(3)}.log")
            path = os.path.join(directory, name)
            try:
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                             0o600)
            except FileExistsError:
                continue
            self.spill_path = path
            self._fh = os.fdopen(fd, "w", encoding="utf-8")
            for chunk in self.chunks:
                self._fh.write(chunk)
            self.chunks = []
            return
        die("--cap: cannot create spill file")

    def feed(self, text):
        if not text:
            return
        self.total += len(text)
        if len(self.head) < self.cap:
            self.head = (self.head + text)[:self.cap]
        self.tail = (self.tail + text)[-self.cap:]
        if self._fh is not None:
            self._fh.write(text)
            return
        self.chunks.append(text)
        if self.total > self.cap or self.total > WIRE_CAP:
            self._open_spill()

    def note_tail_switch(self):
        if self._fh is not None and not self._tail_noted:
            self._fh.write("\n[mcp: output_mode=tail past wire cap; "
                           "middle bytes discarded server-side]\n")
            self._tail_noted = True

    def finish(self):
        if self._fh is not None:
            self._fh.close()
            self._fh = None
        if self.total <= self.cap:
            sys.stdout.write("".join(self.chunks))
            return
        head_n = self.cap // 4
        tail_n = self.cap - head_n
        head = self.head[:head_n]
        if "\n" in head:
            head = head[:head.rfind("\n") + 1]
        tail = self.tail[-tail_n:]
        nl = tail.find("\n")
        if 0 <= nl < len(tail) - 1:
            tail = tail[nl + 1:]
        sys.stdout.write(head)
        if head and not head.endswith("\n"):
            print()
        print(f"[{self.ctx.label}] output capped at {self.cap} chars; "
              f"full output ({self.total} chars): {self.spill_path}")
        sys.stdout.write(tail)
        if tail and not tail.endswith("\n"):
            print()


def cap_text(ctx, text):
    if not ctx.cap or len(text) <= ctx.cap:
        sys.stdout.write(text)
        if text and not text.endswith("\n"):
            print()
        return
    capper = Capper(ctx)
    capper.feed(text)
    capper.finish()


# --- zero-cost ENOENT hints ----------------------------------------------

def _sibling_sock(host):
    short = mcp_lib.HOSTS[host].removeprefix("custom.").replace("_", "-")
    directory = os.environ.get("MCP_CLI_SOCK_DIR") or os.path.expanduser(
        "~/workspace")
    return os.path.join(directory, f".{short}-mcp.sock")


def _socket_live(path, timeout=0.2):
    """True only when a live daemon answers status on path; never spawns."""
    if not os.path.exists(path):
        return False
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            sock.connect(path)
            sock.sendall(b'{"command":"status"}\n')
            data = sock.recv(4096)
        reply = json.loads(data.split(b"\n")[0])
        return bool(isinstance(reply, dict) and reply.get("ok"))
    except (OSError, ValueError):
        return False


def enoent_hint(ctx, path, err_text, call_fn):
    if not path:
        return None
    local = mcp_lib.local_path_hint(path)
    if local:
        return f"[{ctx.label}] hint: {local}"
    if err_text and not re.search(
            r"no such|does not exist|not found|ENOENT", err_text, re.I):
        return None
    hints = []
    local_candidates = [path] if os.path.isabs(path) else [
        os.path.expanduser(os.path.join("~/workspace", path)),
        os.path.abspath(path)]
    for cand in local_candidates:
        if os.path.exists(cand):
            hints.append(f"exists locally on the Muse VM: {cand} "
                         f"(remote host is {ctx.label})")
            break
    sibling = "pi" if ctx.host == "vm" else "vm"
    sib_label = mcp_lib.HOST_LABEL[sibling]
    sib_repos = ((ctx.data["hosts"].get(sibling) or {}).get("repos")
                 or {})
    norm = mcp_lib.expand_remote(path)
    if not os.path.isabs(norm) and ctx.target.cwd:
        norm = f"{ctx.target.cwd.rstrip('/')}/{norm}"
    for name, entry in sib_repos.items():
        base = mcp_lib.expand_remote(entry["path"].rstrip("/"))
        if norm == base or norm.startswith(base + "/"):
            hints.append(f"path is under @{name} on {sib_label}; "
                         f"try the {sibling}2 shim")
            break
    else:
        if ctx.target.repo and ctx.target.repo in sib_repos:
            hints.append(f"@{ctx.target.repo} also exists on "
                         f"{sib_label}; try the {sibling}2 shim")
    # Remote probe ONLY when the sibling daemon socket is verified live
    # (a stale socket file must never cold-start a daemon via client.py).
    if _socket_live(_sibling_sock(sibling)):
        sib_ctx = copy.copy(ctx)
        sib_ctx.raw = False
        sib_ctx.target = mcp_lib.Target(sibling)
        try:
            sc, _ = call_fn(sib_ctx, "file_info", {"paths": [norm]},
                            timeout=0.5)
            entries = sc.get("entries") or []
            if entries and entries[0].get("exists"):
                hints.append(f"exists on {sib_label}: {norm}")
        except Exception:
            pass
    if not hints:
        return None
    return "\n".join(f"[{ctx.label}] hint: {h}" for h in hints)


def _hint(ctx, path, err_text, call_fn):
    hint = enoent_hint(ctx, path, err_text, call_fn)
    if hint:
        print(hint, file=sys.stderr)


# --- r ---------------------------------------------------------------------

def parse_spec(spec, context=0):
    match = RANGE_RE.match(spec)
    if not match:
        return spec, None, None
    path, rng = match.group(1), match.group(2)
    if "-" in rng:
        a, _, b = rng.partition("-")
        start = int(a) if a else None
        end = int(b) if b else None
    else:
        start = end = int(rng)
    if start is not None and start < 1:
        die(f"r: bad line in {spec!r}")
    if end is not None and end < 1:
        die(f"r: bad line in {spec!r}")
    if start is not None and end is not None and end < start:
        die(f"r: end before start in {spec!r}")
    if context:
        if start is not None:
            start = max(1, start - context)
        if end is not None:
            end = end + context
    return path, start, end


def do_read(ctx, rest, call_fn, batch_fn, render):
    tail = None
    line_numbers = False
    context = 0
    specs = []
    i = 0
    while i < len(rest):
        tok = rest[i]
        if tok in ("-t", "--tail", "-C"):
            if i + 1 >= len(rest):
                die(f"r: {tok} needs a value")
            if tok == "-C":
                context = _int("r -C", rest[i + 1], lo=0)
            else:
                tail = _int(f"r {tok}", rest[i + 1], lo=1)
            i += 2
        elif tok.startswith("--tail="):
            tail = _int("r --tail", tok[7:], lo=1)
            i += 1
        elif tok in ("-n", "--line-numbers"):
            line_numbers = True
            i += 1
        elif tok == "--":
            specs.extend(rest[i + 1:])
            break
        elif tok.startswith("-") and not RANGE_RE.match(tok):
            die(f"r: unknown flag {tok!r}")
        else:
            specs.append(tok)
            i += 1
    if not specs:
        die("r: path required")
    if tail is not None and line_numbers:
        die("r: -n cannot combine with --tail (no starting line number)")
    # Back-compat: r path a-b
    if (len(specs) == 2 and re.fullmatch(r"\d+-\d*|\d*-\d+", specs[1])
            and not RANGE_RE.match(specs[0])):
        specs = [f"{specs[0]}:{specs[1]}"]
    parsed = [parse_spec(s, context) for s in specs]
    if tail is not None and any(s is not None or e is not None
                                for _, s, e in parsed):
        die("r: --tail cannot combine with a line range")
    def read_args(path, start, end):
        args = {"paths": [path]}
        if tail is not None:
            args["tail_lines"] = tail
        if start is not None:
            args["start_line"] = start
        if end is not None:
            args["end_line"] = end
        return args
    ranged = any(s is not None or e is not None for _, s, e in parsed)
    if len(parsed) > 1 and (ranged or tail is not None):
        calls = [{"name": "read", "arguments": read_args(p, s, e)}
                 for p, s, e in parsed]
        results = batch_fn(ctx, calls)
        entries, headers = [], []
        status = 0
        for spec, entry in zip(specs, results):
            headers.append(spec)
            if "error" in entry:
                entries.append({"path": spec, "error": entry["error"]})
                continue
            result = entry.get("result") or {}
            if result.get("isError"):
                texts = [c.get("text", "") for c in
                         result.get("content", [])
                         if isinstance(c, dict)]
                entries.append({"path": spec,
                                "error": " ".join(texts) or "error"})
                continue
            sc = result.get("structuredContent") or {}
            entries.extend(sc.get("entries") or
                           [{"path": spec, "error": "no entries"}])
            # Keep headers aligned if a call returned >1 entry.
            while len(headers) < len(entries):
                headers.append(spec)
        return render(ctx, entries, start=None,
                      line_numbers=line_numbers, headers=headers)
    if len(parsed) > 1:
        args = {"paths": [p for p, _, _ in parsed]}
        if tail is not None:
            args["tail_lines"] = tail
        try:
            sc, _ = call_fn(ctx, "read", args)
        except ToolError as err:
            _hint(ctx, parsed[0][0], err.text, call_fn)
            raise
        return render(ctx, sc.get("entries", []),
                      start=None if tail else 1,
                      line_numbers=line_numbers)
    path, start, end = parsed[0]
    try:
        sc, _ = call_fn(ctx, "read", read_args(path, start, end))
    except ToolError as err:
        _hint(ctx, path, err.text, call_fn)
        raise
    return render(ctx, sc.get("entries", []),
                  start=start if start is not None
                  else (None if tail else 1),
                  line_numbers=line_numbers)


# --- s ---------------------------------------------------------------------

def do_search(ctx, rest, call_fn):
    args = {}
    excludes = []
    files_only = count_only = list_files = False
    positional = []
    i = 0
    while i < len(rest):
        tok = rest[i]
        if tok in ("-C", "-g", "-x", "-d", "-n"):
            if i + 1 >= len(rest):
                die(f"s: {tok} needs a value")
            val = rest[i + 1]
            if tok == "-C":
                args["context_lines"] = _int("s -C", val, lo=0, hi=10)
            elif tok == "-g":
                args["glob"] = val
            elif tok == "-x":
                excludes.append(val)
            elif tok == "-d":
                args["max_depth"] = _int("s -d", val, lo=1, hi=64)
            else:
                args["max_results"] = _int("s -n", val, lo=1, hi=2000)
            i += 2
        elif tok == "-i":
            args["case_insensitive"] = True
            i += 1
        elif tok == "-F":
            args["literal"] = True
            i += 1
        elif tok == "-H":
            args["include_hidden"] = True
            i += 1
        elif tok == "--deps":
            args["include_dependencies"] = True
            i += 1
        elif tok == "-l":
            files_only = True
            i += 1
        elif tok == "-c":
            count_only = True
            i += 1
        elif tok == "--files":
            list_files = True
            i += 1
        elif tok == "--":
            positional.extend(rest[i + 1:])
            break
        elif tok.startswith("-") and positional:
            die(f"s: unknown flag {tok!r}")
        elif tok.startswith("-") and tok not in ("-",) and len(tok) > 1 \
                and not positional and _looks_like_flag(tok):
            die(f"s: unknown flag {tok!r}")
        else:
            positional.append(tok)
            i += 1
    if not positional or len(positional) > 2:
        die("s: pattern [path]")
    pattern = positional[0]
    root = positional[1] if len(positional) > 1 else None
    if root:
        args["path"] = root
    if excludes:
        args["exclude"] = excludes
    if list_files:
        if "glob" in args:
            die("s: --files takes the glob as pattern; drop -g")
        args["glob"] = pattern
    else:
        args["pattern"] = pattern
    try:
        sc, _ = call_fn(ctx, "search", args)
    except ToolError as err:
        if root:
            _hint(ctx, root, err.text, call_fn)
        raise
    # dirs_visited==0 => root was a file; no redundant file_info RPC.
    root_is_file = bool(root) and sc.get("dirs_visited") == 0

    def display(path):
        if root_is_file:
            return root
        if root and path and not os.path.isabs(path) \
                and not path.startswith(root.rstrip("/") + "/"):
            return os.path.join(root, path)
        return path

    if list_files:
        entries = sc.get("entries", [])
        paths = [display(e.get("path") or e.get("name") or "")
                 for e in entries]
        if count_only:
            print(len(paths))
        else:
            for path in paths:
                print(path)
        if sc.get("truncated"):
            print("[truncated]", file=sys.stderr)
            return 3
        if not paths:
            _no_match_note(ctx, pattern, root, call_fn)
        return 0 if paths else 1
    matches = sc.get("matches", [])
    if count_only:
        print(len(matches))
    elif files_only:
        seen = []
        for m in matches:
            path = display(m.get("path", "?"))
            if path not in seen:
                seen.append(path)
                print(path)
    else:
        prev_key = None
        for m in matches:
            path = display(m.get("path", "?"))
            line = m.get("line", "?")
            before = m.get("before") or []
            after = m.get("after") or []
            if before or after:
                key = (path, line - len(before)
                       if isinstance(line, int) else line)
                if prev_key is not None and key != prev_key:
                    print("--")
                for off, text in enumerate(before):
                    print(f"{path}-{line - len(before) + off}-{text}")
                print(f"{path}:{line}:{m.get('text', '')}")
                for off, text in enumerate(after):
                    print(f"{path}-{line + 1 + off}-{text}")
                prev_key = (path, line + len(after) + 1
                            if isinstance(line, int) else line)
            else:
                print(f"{path}:{line}:{m.get('text', '')}")
    if sc.get("truncated"):
        print("[truncated]", file=sys.stderr)
        return 3
    if not matches:
        _no_match_note(ctx, pattern, root, call_fn)
    return 0 if matches else 1


def _no_match_note(ctx, pattern, root, call_fn):
    where = root or ctx.target.cwd or mcp_lib.HOST_HOME
    print(f"no matches for {pattern!r} in {where}", file=sys.stderr)
    if root and mcp_lib.local_path_hint(root):
        _hint(ctx, root, "", call_fn)


def _looks_like_flag(tok):
    return bool(re.fullmatch(r"-[A-Za-z]+|--[a-z-]+", tok))


def _int(name, val, lo=None, hi=None):
    try:
        n = int(val)
    except ValueError:
        die(f"{name}: needs an integer, got {val!r}")
    if (lo is not None and n < lo) or (hi is not None and n > hi):
        bounds = f"{lo}..{hi}" if hi is not None else f">= {lo}"
        die(f"{name}: must be {bounds}, got {n}")
    return n


# --- g ---------------------------------------------------------------------

def _unavailable(ctx, sc):
    if sc.get("available") is False:
        print(f"[{ctx.label}] {sc.get('error') or 'not a git repo'}",
              file=sys.stderr)
        return True
    return False


def do_git(ctx, rest, call_fn):
    sub = rest[0] if rest else "s"
    args = rest[1:] if rest else []
    if sub in ("s", "status"):
        if args:
            die("g s: no args")
        sc, _ = call_fn(ctx, "git_status", {})
        if _unavailable(ctx, sc):
            return 1
        branch = sc.get("branch") or "?"
        upstream = sc.get("upstream")
        head = f"## {branch}...{upstream}" if upstream else f"## {branch}"
        if upstream:
            head += (f" (+{sc.get('ahead', 0)}/-{sc.get('behind', 0)})")
        counts = (f"[staged:{sc.get('staged', 0)} "
                  f"unstaged:{sc.get('unstaged', 0)} "
                  f"untracked:{sc.get('untracked', 0)}")
        if sc.get("conflicted"):
            counts += f" conflicted:{sc['conflicted']}"
        counts += "]"
        if not ctx.quiet:
            print(f"[{ctx.label}] {head} {counts}")
        files = sc.get("files") or []
        for f in files:
            print(f"{f.get('status', '??')} {f.get('path')}")
        if not files:
            print("clean")
        if sc.get("files_truncated"):
            print("[files truncated]", file=sys.stderr)
        return 0
    if sub in ("l", "log"):
        limit, ref, file = 10, None, None
        i = 0
        while i < len(args):
            tok = args[i]
            if tok == "-f":
                if i + 1 >= len(args):
                    die("g l: -f needs a file")
                file = args[i + 1]
                i += 2
            elif tok.isdigit():
                limit = int(tok)
                i += 1
            elif tok.startswith("-"):
                die(f"g l: unknown flag {tok!r}")
            elif ref is None:
                ref = tok
                i += 1
            else:
                die("g l: too many args")
        call_args = {"limit": limit}
        if ref:
            call_args["ref"] = ref
        if file:
            call_args["file"] = file
        sc, _ = call_fn(ctx, "git_log", call_args)
        if _unavailable(ctx, sc):
            return 1
        for c in sc.get("commits", []):
            print(f"{c.get('short')} {str(c.get('date', ''))[:10]} "
                  f"{c.get('subject', '')}")
        return 0
    if sub in ("d", "diff"):
        staged = stat_only = False
        ref = file = None
        i = 0
        while i < len(args):
            tok = args[i]
            if tok in ("-S", "--staged"):
                staged = True
                i += 1
            elif tok == "--stat":
                stat_only = True
                i += 1
            elif tok == "--":
                if i + 1 < len(args):
                    file = args[i + 1]
                if i + 2 < len(args):
                    die("g d: one file after --")
                break
            elif tok.startswith("-"):
                die(f"g d: unknown flag {tok!r}")
            elif ref is None:
                ref = tok
                i += 1
            else:
                die("g d: too many args")
        call_args = {}
        if staged:
            call_args["staged"] = True
        if file:
            call_args["file"] = file
        if ref:
            call_args["ref"] = ref
        try:
            sc, _ = call_fn(ctx, "git_diff", call_args)
        except ToolError as err:
            if ref and re.search(r"unknown|ref|additional|invalid",
                                 err.text, re.I):
                print(f"[{ctx.label}] g d {ref}: server git_diff has "
                      "no ref field yet (pre-T4); use g show <ref> or "
                      "x 'git diff <ref>'", file=sys.stderr)
                return 1
            raise
        if _unavailable(ctx, sc):
            return 1
        stat = (sc.get("stat") or "").strip()
        diff = sc.get("diff") or ""
        if stat_only:
            text = stat + "\n" if stat else ""
        elif stat and diff:
            text = f"{stat}\n\n{diff}"
        else:
            text = diff or (stat + "\n" if stat else "")
        if not text:
            print(f"[{ctx.label}] no diff")
            return 0
        cap_text(ctx, text)
        if sc.get("diff_truncated"):
            print("[diff truncated by server]", file=sys.stderr)
        return 0
    if sub == "show":
        stat_only = "--stat" in args
        refs = [a for a in args if a != "--stat"]
        if len(refs) != 1:
            die("g show <ref> [--stat]")
        sc, _ = call_fn(ctx, "git_show", {"ref": refs[0]})
        if _unavailable(ctx, sc):
            return 1
        print(sc.get("header_and_stat") or "")
        if not stat_only and sc.get("diff"):
            print()
            sys.stdout.write(sc["diff"])
            if not sc["diff"].endswith("\n"):
                print()
        if sc.get("diff_truncated"):
            print("[diff truncated by server]", file=sys.stderr)
        return 0
    if sub == "blame":
        if len(args) != 1:
            die("g blame <file[:a-b]>")
        path, start, end = parse_spec(args[0])
        call_args = {"file": path}
        if start is not None:
            call_args["start_line"] = start
        if end is not None:
            call_args["end_line"] = end
        sc, _ = call_fn(ctx, "git_blame", call_args)
        if _unavailable(ctx, sc):
            return 1
        for line in sc.get("lines", []):
            print(f"{line.get('commit')} {line.get('line'):>5} "
                  f"{line.get('content', '')}")
        return 0
    die(f"g: unknown subcommand {sub!r} (s|l|d|show|blame)")


# --- b ---------------------------------------------------------------------

def parse_batch_input(text):
    text = text.strip()
    if not text:
        die("b: empty stdin (DSL lines or JSON array)")
    if text.startswith("["):
        try:
            calls = json.loads(text)
        except ValueError as err:
            die(f"b: invalid JSON array: {err}")
        if not isinstance(calls, list) or not calls:
            die("b: JSON must be a nonempty array")
        out = []
        for idx, item in enumerate(calls):
            if not isinstance(item, dict) or not item.get("name"):
                die(f"b: call {idx} needs a name")
            arguments = item.get("arguments") or {}
            if not isinstance(arguments, dict):
                die(f"b: call {idx} arguments must be an object")
            out.append({"name": item["name"], "arguments": arguments})
        return out
    out = []
    for lineno, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        name, _, rest = line.partition(" ")
        rest = rest.strip()
        arguments = {}
        if rest:
            try:
                arguments = json.loads(rest)
            except ValueError:
                die(f"b: line {lineno}: arguments must be JSON")
            if not isinstance(arguments, dict):
                die(f"b: line {lineno}: arguments must be an object")
        out.append({"name": name, "arguments": arguments})
    if not out:
        die("b: no calls")
    return out


def _batch_body(entry):
    if "error" in entry:
        return entry["error"], True
    result = entry.get("result") or {}
    texts = []
    for item in result.get("content", []):
        if not isinstance(item, dict):
            continue
        if item.get("type") == "text" and item.get("text") \
                and item["text"] != "tool completed":
            texts.append(item["text"])
        elif item.get("type") == "image" and item.get("path"):
            texts.append(item["path"])
    sc = result.get("structuredContent")
    if result.get("isError"):
        return "\n".join(texts) or "error", True
    if sc:
        return json.dumps(sc, ensure_ascii=False), False
    return "\n".join(texts), False


def do_batch(ctx, rest, batch_fn):
    as_json = fail_fast = False
    for tok in rest:
        if tok == "--json":
            as_json = True
        elif tok == "--fail-fast":
            fail_fast = True
        else:
            die(f"b: unknown flag {tok!r}")
    calls = parse_batch_input(sys.stdin.read())
    # One sequential client.py batch either way; fail-fast is
    # enforced inside the daemon/client run, not by looping one
    # subprocess (and N+3 handshakes) per call here.
    results = batch_fn(ctx, calls, fail_fast=fail_fast)
    if fail_fast:
        if not results or len(results) > len(calls):
            raise ToolError("batch: empty or oversized response "
                            "from client")
        if len(results) < len(calls) and not _batch_body(
                results[-1])[1]:
            raise ToolError("batch: fail-fast stopped without an "
                            "error entry")
    elif len(results) != len(calls):
        raise ToolError(f"batch: expected {len(calls)} results, "
                        f"got {len(results)}")
    any_error = any(_batch_body(e)[1] for e in results)
    if as_json:
        cap_text(ctx, json.dumps(results, ensure_ascii=False) + "\n")
        return 1 if any_error else 0
    lines = []
    for idx, (item, entry) in enumerate(zip(calls, results)):
        body, is_err = _batch_body(entry)
        lines.append(f"=== [{ctx.label}] #{idx}: {item['name']} "
                     f"({'ERR' if is_err else 'ok'}) ===")
        if body:
            lines.append(body)
    cap_text(ctx, "\n".join(lines) + "\n")
    return 1 if any_error else 0
