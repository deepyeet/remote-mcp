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


# --- --cap spill ----------------------------------------------------------
# Explicit --cap/MCP_MAX_CHARS caps exec, git diff, batch and generic
# tool output. Batch text and generic tool output also get a default
# cap (F3c/d): a failed result is never shortened by it -- in a
# batch the failed entries print in full and the others share what
# is left of the cap (per-entry cut, so each entry keeps its end,
# where the resume/truncated/skipped lines sit); generic output
# that failed prints whole. Widening the exemption to every
# must-show line would switch the cap off for ordinary searches
# (REVIEW-F3 B2 ruling), so running/truncated/skipped/dropped are
# not failures. An explicit cap still caps everything, with spill.

DEFAULT_CAP = 32768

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

    finish() prints all output if it fit the cap, else 25% head, an
    omitted-chars marker, 75% tail (newline-snapped), and the spill
    pointer as the last line, so a notice is never buried mid-output.

    Spilling starts past min(cap, WIRE_CAP), so an explicit cap
    above the wire cap does not buffer without bound; if the total
    still fits that cap, head holds the whole output (it keeps the
    first cap chars) and finish() prints it and removes the spill
    file -- printing the by-then-cleared chunks printed nothing
    (B1). A spill failure after construction (dir swapped for a
    symlink, ENOSPC on write/close) never aborts streaming and
    never masks the command's own error or exit status: feed()
    records it in spill_error, head/tail keep updating, and
    finish() prints them with an explicit spill-failed /
    middle-lost line instead of a pointer (never a None path, and
    a partial spill file is named as partial, not as the full
    output). cap_text holds the full text, so it checks
    spill_error and reprints in full instead (M8).

    The spill dir is checked/created here. For exec that is before
    the command runs, so a symlink spill dir is refused before a
    mutation (M8); cap_text only builds a Capper once the text is
    known to be over the cap, so default-capped batch/generic output
    under the cap never creates the dir.
    """

    def __init__(self, ctx, cap=None, is_default=False):
        self.ctx = ctx
        self.cap = ctx.cap if cap is None else cap
        if not self.cap or self.cap < 1:
            die("--cap: must be a positive number of chars (0 = no cap)")
        self.is_default = is_default
        self.total = 0
        self.chunks = []
        self.head = ""
        self.tail = ""
        self.spill_path = None
        self.spill_error = None
        self._fh = None
        self._tail_noted = False
        self._finished = False
        _spill_dir()  # refuse symlink dir before the command runs

    def _fail_spill(self, err):
        if self.spill_error is None:
            self.spill_error = err
        if self._fh is not None:
            try:
                self._fh.close()
            except OSError:
                pass
            self._fh = None
        # Head/tail (cap chars each) are the retained display; the
        # buffered middle is gone once spilling has failed.
        self.chunks = []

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
            try:
                self._fh = os.fdopen(fd, "w", encoding="utf-8")
            except OSError:
                os.close(fd)
                raise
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
        if self.spill_error is not None:
            return
        try:
            if self._fh is not None:
                self._fh.write(text)
                return
            self.chunks.append(text)
            if self.total > self.cap or self.total > WIRE_CAP:
                self._open_spill()
        except (CliError, OSError) as err:
            self._fail_spill(err)

    def note_tail_switch(self):
        if self._fh is not None and not self._tail_noted:
            try:
                self._fh.write("\n[mcp: output_mode=tail past wire cap; "
                               "middle bytes discarded server-side]\n")
            except OSError as err:
                self._fail_spill(err)
                return
            self._tail_noted = True

    def close_spill(self):
        """Close the spill file, recording a close failure (e.g.
        ENOSPC on flush) in spill_error instead of raising it, so
        finish() in a finally cannot mask the original error and
        cap_text can still choose to reprint the full text."""
        if self._fh is None:
            return
        fh, self._fh = self._fh, None
        try:
            fh.close()
        except OSError as err:
            if self.spill_error is None:
                self.spill_error = err
            self.chunks = []

    def finish(self):
        if self._finished:
            return
        self._finished = True
        self.close_spill()
        if self.total <= self.cap:
            # head is the first cap chars, so it is the whole
            # output here even if spilling past WIRE_CAP cleared
            # chunks, or spilling failed outright.
            sys.stdout.write(self.head)
            if self.spill_path:
                try:
                    os.unlink(self.spill_path)
                except OSError:
                    pass
                self.spill_path = None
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
        omitted = self.total - len(head) - len(tail)
        sys.stdout.write(head)
        if head and not head.endswith("\n"):
            print()
        print(f"[... {omitted} chars omitted ...]")
        sys.stdout.write(tail)
        if tail and not tail.endswith("\n"):
            print()
        suffix = " (--cap 0 for all)" if self.is_default else ""
        if self.spill_error is not None or not self.spill_path:
            partial = (f"; partial spill: {self.spill_path}"
                       if self.spill_path else "")
            print(f"[{self.ctx.label}] output capped at {self.cap} "
                  f"chars; spill failed "
                  f"({self.spill_error or 'no spill file'}); "
                  f"middle lost ({self.total} chars total)"
                  f"{partial}{suffix}")
            return
        print(f"[{self.ctx.label}] output capped at {self.cap} chars; "
              f"full output ({self.total} chars): {self.spill_path}"
              f"{suffix}")


def resolve_cap(ctx, use_default=False, exempt=False):
    """(cap_or_None, is_default). ctx.cap is None when neither --cap
    nor MCP_MAX_CHARS was given, 0 for an explicit no-cap, else the
    explicit cap. The default applies only where use_default is set
    (batch text, generic tool output) and never when exempt (the
    generic result failed, F3d). An explicit cap is never exempted.
    Batch text does its own per-entry default cut (cap_batch)."""
    if ctx.cap is not None:
        return (ctx.cap or None), False
    if use_default and not exempt:
        return DEFAULT_CAP, True
    return None, False


_ERROR_STATUSES = {"rolled_back", "rollback_failed",
                   "rollback_conflict", "not_attempted"}


def _has_content(item):
    """Non-empty errors/skipped shape: a positive count
    (totals.errors), a non-empty string/list, or a dict with any
    such value (host_overview errors). All-zero/empty shapes are
    not failures."""
    if isinstance(item, bool):
        return item
    if isinstance(item, (int, float)):
        return item > 0
    if isinstance(item, str):
        return bool(item)
    if isinstance(item, (list, tuple)):
        return any(_has_content(v) for v in item)
    if isinstance(item, dict):
        return any(_has_content(v) for v in item.values())
    return bool(item)


def entry_failed(value):
    """True when a result counts as failed (PLAN F3d), so the
    default cap must not shorten it and a batch header says ERR:
    a batch error, isError, a nonzero exit_code, a signal,
    timed_out, wait_error, available/complete/ok false, an error
    inside entries[]/files[] (unless that entry has exists:false
    -- a missing path is a normal file_info answer), a non-empty
    errors, or an atomic_edit rollback status. Not failures:
    running, has_more_output, any truncated, skipped*, dropped
    bytes, exists:false; the batch bodies print those at the end
    of an entry and the per-entry cut keeps the end. A bare
    numeric status (http_probe 500) is requested data. Only dict
    structure is scanned, never output/content text."""
    if isinstance(value, dict):
        for key, item in value.items():
            if key == "error" and item \
                    and value.get("exists") is not False:
                return True
            if key == "errors" and _has_content(item):
                return True
            if key in ("isError", "timed_out") and item is True:
                return True
            if key in ("available", "ok", "complete") \
                    and item is False:
                return True
            if key == "exit_code" and isinstance(item, (int, float)) \
                    and not isinstance(item, bool) and item != 0:
                return True
            if key in ("signal", "wait_error") and item:
                return True
            if key == "status" and item in _ERROR_STATUSES:
                return True
            if entry_failed(item):
                return True
    elif isinstance(value, list):
        return any(entry_failed(item) for item in value)
    return False


# Older name; the predicate is the F3d failure helper above.
has_error = entry_failed


def strip_nulls(value):
    if isinstance(value, dict):
        return {k: strip_nulls(v) for k, v in value.items()
                if v is not None}
    if isinstance(value, list):
        return [strip_nulls(v) for v in value]
    return value


def json_body(value):
    return json.dumps(strip_nulls(value), ensure_ascii=False)


def cap_text(ctx, text, use_default=False, exempt=False):
    cap, is_default = resolve_cap(ctx, use_default, exempt)
    if not cap or len(text) <= cap:
        sys.stdout.write(text)
        if text and not text.endswith("\n"):
            print()
        return
    try:
        capper = Capper(ctx, cap, is_default)
        capper.feed(text)
        capper.close_spill()
        if capper.spill_error is not None:
            # feed/close record spill failures instead of raising
            # (streaming must continue); here the full text is in
            # hand, so fall through to printing it (M8/B1).
            raise capper.spill_error
        capper.finish()
    except (CliError, OSError) as err:
        # The command has already run and the text is in hand; a
        # spill failure must not lose it (M8). Exec streaming keeps
        # the pre-run refusal instead, since it cannot reprint.
        print(f"[{ctx.label}] cap spill failed ({err}); "
              "printing full output", file=sys.stderr)
        sys.stdout.write(text)
        if text and not text.endswith("\n"):
            print()


def _head_tail(text, limit):
    """text cut to about limit chars: 25% head, an omitted-chars
    marker, 75% tail (newline-snapped like Capper.finish, F3b), so
    the end of an entry -- where its resume/truncated/skipped
    lines sit -- survives the cut."""
    if len(text) <= limit:
        return text
    head_n = limit // 4
    tail_n = max(0, limit - head_n - 48)  # room for the marker
    head = text[:head_n]
    # Snap to a line boundary only when it keeps most of the head:
    # a header line followed by one huge line would otherwise snap
    # the head away to just the header.
    cut = head.rfind("\n")
    if cut >= head_n // 2:
        head = head[:cut + 1]
    tail = text[len(text) - tail_n:] if tail_n else ""
    nl = tail.find("\n")
    if 0 <= nl < min(len(tail) - 1, tail_n // 2):
        tail = tail[nl + 1:]
    omitted = len(text) - len(head) - len(tail)
    out = head
    if out and not out.endswith("\n"):
        out += "\n"
    out += f"[... {omitted} chars omitted ...]\n"
    out += tail
    if out and not out.endswith("\n"):
        out += "\n"
    return out


def _write_spill(ctx, text):
    """Write the full text to a fresh 0600 spill file; return its
    path. Raises CliError/OSError when it cannot."""
    directory = _spill_dir()
    host = mcp_lib.HOST_LABEL[ctx.host]
    for _ in range(10):
        name = (f"{host}-{int(time.time())}-"
                f"{secrets.token_hex(3)}.log")
        path = os.path.join(directory, name)
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                         0o600)
        except FileExistsError:
            continue
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(text)
        except OSError:
            try:
                os.unlink(path)
            except OSError:
                pass
            raise
        return path
    die("--cap: cannot create spill file")


def _share_allocations(lengths, budget):
    """Equal shares of budget for entries of the given lengths:
    entries shorter than their share keep their full length and
    the leftover is redistributed; every entry gets at least
    min(its length, 2000) chars, even when that exceeds budget
    (failed entries already spent it, F3d)."""
    floor_total = sum(min(n, 2000) for n in lengths)
    pool = max(budget, floor_total)
    alloc = [0] * len(lengths)
    pending = [i for i, n in enumerate(lengths) if n > 0]
    left = pool
    while pending:
        share = left // len(pending)
        done = [i for i in pending if lengths[i] <= share]
        if not done:
            for i in pending:
                alloc[i] = share
            for i in pending[:left - share * len(pending)]:
                alloc[i] += 1
            break
        for i in done:
            alloc[i] = lengths[i]
            left -= lengths[i]
            pending.remove(i)
    return alloc


def cap_batch(ctx, segments, failed, failure_line=""):
    """Print batch text segments (header + body, each ending in a
    newline) under the cap rules of F3c/d. An explicit --cap (or
    --cap 0, or --raw) covers the whole text as before, failure
    line included at the end. Under the default cap, a batch over
    the limit prints failed entries in full; the others share
    what is left equally, at least 2000 chars each, cut head/tail.
    The spill file holds everything and its pointer is the last
    line, after the failure line; if the spill cannot be written,
    everything prints uncapped (M8: never lose output)."""
    full = "".join(segments)
    if failure_line:
        full += failure_line + "\n"
    if ctx.cap is not None or ctx.raw or len(full) <= DEFAULT_CAP:
        cap_text(ctx, full, use_default=False)
        return
    failed_len = sum(len(seg) for seg, bad in zip(segments, failed)
                     if bad)
    if failure_line:
        failed_len += len(failure_line) + 1
    rest = [i for i, bad in enumerate(failed) if not bad]
    alloc = _share_allocations(
        [len(segments[i]) for i in rest], DEFAULT_CAP - failed_len)
    display = list(segments)
    for i, limit in zip(rest, alloc):
        display[i] = _head_tail(segments[i], limit)
    try:
        spill_path = _write_spill(ctx, full)
    except (CliError, OSError) as err:
        print(f"[{ctx.label}] cap spill failed ({err}); "
              "printing full output", file=sys.stderr)
        sys.stdout.write(full)
        return
    sys.stdout.write("".join(display))
    if failure_line:
        print(failure_line)
    print(f"[{ctx.label}] output capped at {DEFAULT_CAP} chars; "
          f"full output ({len(full)} chars): {spill_path} "
          "(--cap 0 for all)")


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


# Read entry keys the server sends (internal/host/files.go). In batch
# mode an entry with any other key falls back to JSON-minus-nulls, so
# a new server field is never silently dropped (M5); the read
# shortcut stays lenient for old/new server skew.
_READ_ENTRY_KEYS = {
    "path", "size", "mode", "modified_at", "type", "content",
    "entries", "truncated", "error", "encoding", "start_line",
    "end_line", "scanned_bytes", "invalid_utf8_replaced", "sha256",
    "lines", "start_offset", "offset", "binary", "note"}
_DIR_ENTRY_KEYS = {"name", "type", "directory", "path"}
DIR_LIST_LIMIT = 200


def _is_dir_entry(sub):
    return sub.get("directory") is True or sub.get("type") == "directory"


def dir_listing_text(entry, show_all=False, batch=False):
    """(text, cut) for a directory read entry: name/ for dirs, the
    first DIR_LIST_LIMIT entries unless show_all, and a summary last
    line when cut here or truncated by the server. Counts from a
    server-truncated list are lower bounds, split included (M5)."""
    subs = entry.get("entries")
    if not isinstance(subs, list) or not all(
            isinstance(s, dict) for s in subs):
        raise ValueError("read: directory entries is not a list")
    if batch and any(set(s) - _DIR_ENTRY_KEYS for s in subs):
        raise ValueError("read: unknown directory entry keys")
    dirs = sum(1 for s in subs if _is_dir_entry(s))
    total = len(subs)
    shown = subs if show_all else subs[:DIR_LIST_LIMIT]
    cut = len(shown) < total
    server_truncated = entry.get("truncated") is True
    lines = []
    for sub in shown:
        name = sub.get("name")
        if not name:
            path = str(sub.get("path") or "")
            name = path.rstrip("/").rsplit("/", 1)[-1] or path
        if _is_dir_entry(sub) and not str(name).endswith("/"):
            name = f"{name}/"
        lines.append(str(name))
    if cut or server_truncated:
        plus = "+" if server_truncated else ""
        summary = (f"[{total}{plus} entries: {dirs}{plus} dirs, "
                   f"{total - dirs}{plus} files")
        if cut:
            # Batch has no --all to follow (REVIEW-F3 M2): name it
            # only in the read shortcut, where it works.
            summary += f"; first {DIR_LIST_LIMIT} shown"
            if not batch:
                summary += ", --all for the rest"
        if server_truncated:
            summary += "; server truncated, count is a lower bound"
        lines.append(summary + "]")
    text = "".join(line + "\n" for line in lines)
    return text, cut or server_truncated


SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
# read hashes regular files up to this size (internal/host/files.go
# hashLimit); above it the entry carries no sha256 at all.
SHA256_LIMIT = 16 << 20


def _sha_line(entry):
    """(line, ok) for `read --sha`: the whole-file hash the server
    computed from the same descriptor as the content, or why there
    is none. A directory, special file, error entry, budget-exhausted
    entry or a file over 16 MiB has no hash; that is reported, never
    silently dropped (F4c/M6). Missing format is PLAN F4c's
    [no sha256 PATH: reason]."""
    path = entry.get("path") or "?"
    sha = entry.get("sha256")
    if isinstance(sha, str) and SHA256_RE.match(sha):
        return f"[sha256 {sha} {path}]\n", True
    if entry.get("error"):
        reason = str(entry["error"])
    elif entry.get("type") in ("directory", "special"):
        reason = str(entry["type"])
    elif isinstance(entry.get("size"), int) \
            and entry["size"] > SHA256_LIMIT:
        reason = "over 16 MiB"
    elif entry.get("note"):
        reason = str(entry["note"])
    else:
        reason = "server returned no sha256"
    return f"[no sha256 {path}: {reason}]\n", False


def _sha_entry_for(requested, pool):
    """Pop the entry answering one requested path from pool, or
    None. Entries carry resolved absolute paths while the request
    may be relative, so match exact, then path-suffix, then a
    unique basename. Matching by name (not position) is what
    keeps one hash line per requested file, in argument order,
    when the server returns entries short or reordered (F4c)."""
    wanted = requested[2:] if requested.startswith("./") \
        else requested
    for index, entry in enumerate(pool):
        path = entry.get("path")
        if isinstance(path, str) and path in (requested, wanted):
            return pool.pop(index)
    for index, entry in enumerate(pool):
        path = entry.get("path")
        if isinstance(path, str) and path.endswith(
                "/" + wanted.lstrip("/")):
            return pool.pop(index)
    base = wanted.rstrip("/").rsplit("/", 1)[-1]
    matches = [index for index, entry in enumerate(pool)
               if isinstance(entry.get("path"), str)
               and entry["path"].rstrip("/").rsplit("/", 1)[-1]
               == base]
    if len(matches) == 1:
        return pool.pop(matches[0])
    return None


def read_entries_text(entries, start=1, line_numbers=False,
                      headers=None, show_all=False, batch=False,
                      show_sha=False, sha_paths=None):
    """Shared vm-read / batch-read rendering. Returns (text, status,
    stderr_text, errors) where errors is [(path, error)] for hints.
    Status: 1 if any entry errored, else 3 if any entry was
    truncated or a directory listing was cut, else 0. In batch mode
    error/truncated/note lines are inline in text; in the shortcut
    they go to stderr_text, as before. Raises ValueError on an
    unexpected shape (batch falls back to JSON). With show_sha
    (vm read --sha, never batch) one [sha256 ...] / [no sha256 ...]
    line per requested file (sha_paths, in argument order) is
    appended to stderr_text after all content, and a missing hash
    makes the status 1 without hiding the other entries (M6).
    A requested file with no matching entry still gets its line."""
    if not isinstance(entries, list) or not all(
            isinstance(e, dict) for e in entries):
        raise ValueError("read: entries is not a list of objects")
    if batch and any(set(e) - _READ_ENTRY_KEYS for e in entries):
        raise ValueError("read: unknown entry keys")
    text_parts, stderr_parts, errors = [], [], []
    saw_error = saw_truncated = saw_sha_missing = False

    def note(line):
        (text_parts if batch else stderr_parts).append(line)

    for idx, entry in enumerate(entries):
        if headers is not None:
            text_parts.append(f"== {headers[idx]}\n")
        elif len(entries) > 1:
            text_parts.append(f"== {entry.get('path')}\n")
        if entry.get("error"):
            line = f"{entry.get('path')}: {entry['error']}\n"
            note(line)
            errors.append((entry.get("path") or "", entry["error"]))
            saw_error = True
            continue
        if "content" in entry:
            content = entry["content"]
            if not isinstance(content, str):
                raise ValueError("read: content is not text")
            if line_numbers:
                first = entry.get("start_line")
                if first is None:
                    first = start
                lines = content.split("\n")
                if lines and lines[-1] == "":
                    lines.pop()
                for off, line in enumerate(lines):
                    text_parts.append(
                        f"{line}\n" if first is None
                        else f"{first + off}\t{line}\n")
            else:
                text_parts.append(content)
                if content and not content.endswith("\n"):
                    text_parts.append("\n")
            # Inline in batch, on stderr in the shortcut (M3): the
            # content was altered, say so either way.
            if entry.get("invalid_utf8_replaced"):
                note("[invalid_utf8_replaced]\n")
            if entry.get("note"):
                note(f"[{entry['note']}]\n")
        elif isinstance(entry.get("entries"), list):
            listing, cut = dir_listing_text(entry, show_all, batch)
            text_parts.append(listing)
            if cut:
                saw_truncated = True
            continue  # the summary line already says truncated
        elif batch:
            # Binary/special/budget-exhausted: no content to show, so
            # keep the fields that explain why (M5).
            keep = {k: entry[k] for k in
                    ("path", "type", "binary", "note", "truncated")
                    if entry.get(k) not in (None, False)}
            text_parts.append(json_body(keep) + "\n")
            if entry.get("truncated"):
                saw_truncated = True
            continue
        else:
            scalars = {k: v for k, v in entry.items()
                       if k != "diff" and (v is None or isinstance(
                           v, (str, int, float, bool)))}
            text_parts.append(json.dumps(scalars, ensure_ascii=False)
                              + "\n")
            if isinstance(entry.get("diff"), str) and entry["diff"]:
                text_parts.append(entry["diff"])
                if not entry["diff"].endswith("\n"):
                    text_parts.append("\n")
        if entry.get("truncated"):
            note(f"[truncated size={entry.get('size')}]\n")
            saw_truncated = True
    if show_sha:
        if sha_paths is None:
            sha_entries = list(entries)
        else:
            pool = list(entries)
            sha_entries = []
            for requested in sha_paths:
                entry = _sha_entry_for(requested, pool)
                if entry is None:
                    entry = {"path": requested,
                             "error": "no entry returned"}
                sha_entries.append(entry)
        for entry in sha_entries:
            line, ok = _sha_line(entry)
            stderr_parts.append(line)
            if not ok:
                saw_sha_missing = True
    status = 1 if (saw_error or saw_sha_missing) else (
        3 if saw_truncated else 0)
    return ("".join(text_parts), status, "".join(stderr_parts),
            errors)


def do_read(ctx, rest, call_fn, batch_fn, render):
    tail = None
    line_numbers = False
    show_all = False
    show_sha = False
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
        elif tok == "--all":
            # Directory listings only: show past the first 200
            # entries. No effect on file content; combines with
            # multiple specs, ranges and --tail (server ignores
            # those for a directory). After -- it is a path.
            show_all = True
            i += 1
        elif tok == "--sha":
            # Whole-file sha256 per file on stderr after the
            # content (F4c). The hash covers the whole file, so it
            # combines with ranges, but not --tail: the server
            # never hashes tail reads, so that combination is
            # refused below instead of printing a missing hash.
            # A file with no hash (over 16 MiB, directory, error)
            # exits 1. After -- it is a path.
            show_sha = True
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
    if show_sha and tail is not None:
        die("r: --sha cannot combine with --tail (the server "
            "never hashes tail reads); use a line range or a "
            "plain read --sha")
    if tail is not None and line_numbers:
        die("r: -n cannot combine with --tail (no starting line number)")
    # Back-compat: r path a-b
    if (len(specs) == 2 and re.fullmatch(r"\d+-\d*|\d*-\d+", specs[1])
            and not RANGE_RE.match(specs[0])):
        specs = [f"{specs[0]}:{specs[1]}"]
    parsed = [parse_spec(s, context) for s in specs]
    sha_paths = [p for p, _s, _e in parsed] if show_sha else None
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
        for spec, (path, _s, _e), entry in zip(
                specs, parsed, results):
            headers.append(spec)
            if "error" in entry:
                entries.append({"path": path, "error": entry["error"]})
                continue
            result = entry.get("result") or {}
            if result.get("isError"):
                texts = [c.get("text", "") for c in
                         result.get("content", [])
                         if isinstance(c, dict)]
                entries.append({"path": path,
                                "error": " ".join(texts) or "error"})
                continue
            sc = result.get("structuredContent") or {}
            entries.extend(sc.get("entries") or
                           [{"path": path, "error": "no entries"}])
            # Keep headers aligned if a call returned >1 entry.
            while len(headers) < len(entries):
                headers.append(spec)
        return render(ctx, entries, start=None,
                      line_numbers=line_numbers, headers=headers,
                      show_all=show_all, show_sha=show_sha,
                      sha_paths=sha_paths)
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
                      line_numbers=line_numbers, show_all=show_all,
                      show_sha=show_sha, sha_paths=sha_paths)
    path, start, end = parsed[0]
    try:
        sc, _ = call_fn(ctx, "read", read_args(path, start, end))
    except ToolError as err:
        _hint(ctx, path, err.text, call_fn)
        if show_sha and not is_validation_error(err.text):
            # A one-path read reports a missing file as a
            # whole-call error, not a per-entry one; --sha still
            # owes its one [no sha256 PATH: error] line (F4c).
            print(f"[no sha256 {path}: {err.text}]",
                  file=sys.stderr)
        raise
    return render(ctx, sc.get("entries", []),
                  start=start if start is not None
                  else (None if tail else 1),
                  line_numbers=line_numbers, show_all=show_all,
                  show_sha=show_sha, sha_paths=sha_paths)


# --- s ---------------------------------------------------------------------

_SEARCH_KEYS = {
    "root", "files_visited", "dirs_visited", "truncated",
    "truncated_reason", "skipped", "skipped_dependency_dirs", "mode",
    "matches", "matched_files", "entries"}
_SEARCH_MATCH_KEYS = {"path", "line", "text", "before", "after"}
_SEARCH_ENTRY_KEYS = {"path", "type", "size", "contents_skipped"}


def search_text(sc, root=None, files_only=False, count_only=False,
                list_files=False, batch=False):
    """Shared vm-search / batch-search rendering: path:line:text
    (context as path-line-text), file lists, counts. Returns (text,
    status, stderr_text, count). Status 3 truncated, 1 no matches,
    else 0. Batch mode inlines the truncated/skipped notes and
    raises ValueError on unknown keys/shape (JSON fallback, M5)."""
    if not isinstance(sc, dict):
        raise ValueError("search: result is not an object")
    if batch and set(sc) - _SEARCH_KEYS:
        raise ValueError("search: unknown keys")
    if batch and not list_files and (
            sc.get("mode") == "files"
            or ("entries" in sc and "matches" not in sc)):
        list_files = True
    root_is_file = bool(root) and sc.get("dirs_visited") == 0

    def display(path):
        if root_is_file:
            return root
        if root and path and not os.path.isabs(path) \
                and not path.startswith(root.rstrip("/") + "/"):
            return os.path.join(root, path)
        return path

    lines, stderr_lines = [], []

    def note(line):
        (lines if batch else stderr_lines).append(line)

    if list_files:
        entries = sc.get("entries", [])
        if not isinstance(entries, list) or not all(
                isinstance(e, dict) for e in entries):
            raise ValueError("search: entries is not a list")
        if batch and any(set(e) - _SEARCH_ENTRY_KEYS for e in entries):
            raise ValueError("search: unknown entry keys")
        paths = []
        for entry in entries:
            path = display(entry.get("path") or entry.get("name") or "")
            if batch and entry.get("contents_skipped"):
                path += " [contents_skipped]"
            paths.append(path)
        count = len(paths)
        lines.extend([str(count)] if count_only else paths)
        if batch and not paths:
            lines.append("[no matches]")
    else:
        matches = sc.get("matches", [])
        if not isinstance(matches, list) or not all(
                isinstance(m, dict) for m in matches):
            raise ValueError("search: matches is not a list")
        if batch and any(set(m) - _SEARCH_MATCH_KEYS for m in matches):
            raise ValueError("search: unknown match keys")
        count = len(matches)
        if count_only:
            lines.append(str(count))
        elif files_only:
            seen = []
            for match in matches:
                path = display(match.get("path", "?"))
                if path not in seen:
                    seen.append(path)
                    lines.append(path)
        else:
            prev_key = None
            for match in matches:
                path = display(match.get("path", "?"))
                line = match.get("line", "?")
                before = match.get("before") or []
                after = match.get("after") or []
                if not isinstance(before, list) \
                        or not isinstance(after, list):
                    raise ValueError("search: context is not a list")
                if before or after:
                    key = (path, line - len(before)
                           if isinstance(line, int) else line)
                    if prev_key is not None and key != prev_key:
                        lines.append("--")
                    for off, text in enumerate(before):
                        lines.append(
                            f"{path}-{line - len(before) + off}-{text}")
                    lines.append(f"{path}:{line}:{match.get('text', '')}")
                    for off, text in enumerate(after):
                        lines.append(f"{path}-{line + 1 + off}-{text}")
                    prev_key = (path, line + len(after) + 1
                                if isinstance(line, int) else line)
                else:
                    lines.append(f"{path}:{line}:{match.get('text', '')}")
        if batch and not matches and not count_only:
            lines.append("[no matches]")
    if batch:
        skipped = sc.get("skipped") or {}
        dep_dirs = sc.get("skipped_dependency_dirs")
        if isinstance(skipped, dict):
            # Skipped directories print once, as the list below,
            # not also as a dependency_dirs count.
            shown = [f"{k}={v}" for k, v in skipped.items()
                     if v and not (k == "dependency_dirs" and dep_dirs)]
            if shown:
                lines.append(f"[skipped {' '.join(shown)}]")
        if dep_dirs:
            lines.append("[skipped_dependency_dirs: "
                         + ", ".join(dep_dirs) + "]")
    if sc.get("truncated"):
        reason = sc.get("truncated_reason")
        note(f"[truncated: {reason}]" if batch and reason
             else "[truncated]")
        status = 3
    else:
        status = 0 if count else 1
    text = "".join(line + "\n" for line in lines)
    stderr_text = "".join(line + "\n" for line in stderr_lines)
    return text, status, stderr_text, count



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
    text, status, stderr_text, count = search_text(
        sc, root=root, files_only=files_only, count_only=count_only,
        list_files=list_files)
    sys.stdout.write(text)
    sys.stderr.write(stderr_text)
    if status == 1:
        _no_match_note(ctx, pattern, root, call_fn)
    return status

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

# Git result keys the server sends (extra.go/tools2.go). Batch mode
# falls back to JSON-minus-nulls on any other key (M5).
_GIT_KEYS = {
    "git_status": {"available", "path", "error", "branch", "upstream",
                   "ahead", "behind", "staged", "unstaged",
                   "untracked", "conflicted", "files",
                   "files_truncated"},
    "git_log": {"available", "path", "error", "commits"},
    "git_diff": {"available", "path", "error", "staged", "stat",
                 "diff", "diff_truncated", "ref"},
    "git_show": {"available", "path", "error", "ref",
                 "header_and_stat", "diff", "diff_truncated"},
    "git_blame": {"available", "path", "error", "file", "lines",
                  "truncated"},
}
_GIT_ITEM_KEYS = {
    "git_status": {"status", "path"},
    "git_log": {"hash", "short", "author", "date", "subject"},
    "git_blame": {"commit", "line", "content", "author", "date",
                  "summary"},
}


def git_text(name, sc, label="juju-vm", quiet=False, stat_only=False,
             batch=False):
    """Shared vm-git / batch-git_* rendering. Returns (text, status,
    stderr_text). available:false is status 1 with the error on
    stderr in the shortcut, inline in batch. Raises ValueError on
    an unknown tool/shape/key in batch mode (JSON fallback)."""
    if name not in _GIT_KEYS:
        raise ValueError(f"git: unknown tool {name}")
    if not isinstance(sc, dict):
        raise ValueError("git: result is not an object")
    if batch and set(sc) - _GIT_KEYS[name]:
        raise ValueError(f"{name}: unknown keys")
    lines, stderr_lines = [], []

    def note(line):
        (lines if batch else stderr_lines).append(line)

    if sc.get("available") is False:
        error = sc.get("error") or "not a git repo"
        if batch:
            where = f"{sc['path']}: " if sc.get("path") else ""
            lines.append(f"[available:false] {where}{error}")
        else:
            stderr_lines.append(f"[{label}] {error}")
        return ("".join(line + "\n" for line in lines), 1,
                "".join(line + "\n" for line in stderr_lines))

    def items(key):
        value = sc.get(key) or []
        if not isinstance(value, list) or not all(
                isinstance(v, dict) for v in value):
            raise ValueError(f"{name}: {key} is not a list")
        if batch and any(set(v) - _GIT_ITEM_KEYS[name] for v in value):
            raise ValueError(f"{name}: unknown {key} keys")
        return value

    if name == "git_status":
        branch = sc.get("branch") or "?"
        upstream = sc.get("upstream")
        head = f"## {branch}...{upstream}" if upstream else f"## {branch}"
        if upstream:
            head += f" (+{sc.get('ahead', 0)}/-{sc.get('behind', 0)})"
        counts = (f"[staged:{sc.get('staged', 0)} "
                  f"unstaged:{sc.get('unstaged', 0)} "
                  f"untracked:{sc.get('untracked', 0)}")
        if sc.get("conflicted"):
            counts += f" conflicted:{sc['conflicted']}"
        counts += "]"
        if not quiet:
            lines.append(f"[{label}] {head} {counts}")
        files = items("files")
        for entry in files:
            lines.append(f"{entry.get('status', '??')} "
                         f"{entry.get('path')}")
        if not files:
            lines.append("clean")
        if sc.get("files_truncated"):
            note("[files truncated]")
    elif name == "git_log":
        commits = items("commits")
        for commit in commits:
            lines.append(f"{commit.get('short')} "
                         f"{str(commit.get('date', ''))[:10]} "
                         f"{commit.get('subject', '')}")
        if batch and not commits:
            lines.append("[no commits]")
    elif name == "git_diff":
        stat = sc.get("stat") or ""
        diff = sc.get("diff") or ""
        if not isinstance(stat, str) or not isinstance(diff, str):
            raise ValueError("git_diff: stat/diff is not text")
        stat = stat.strip()
        if stat_only:
            text = stat + "\n" if stat else ""
        elif stat and diff:
            text = f"{stat}\n\n{diff}"
        else:
            text = diff or (stat + "\n" if stat else "")
        if not text:
            text = f"[{label}] no diff\n"
        if sc.get("diff_truncated"):
            note("[diff truncated by server]")
            if batch and text and not text.endswith("\n"):
                text += "\n"
        return (text, 0,
                "".join(line + "\n" for line in stderr_lines)
                if not batch else
                "".join(line + "\n" for line in lines))
    elif name == "git_show":
        header = sc.get("header_and_stat") or ""
        diff = sc.get("diff") or ""
        if not isinstance(header, str) or not isinstance(diff, str):
            raise ValueError("git_show: header/diff is not text")
        text = header + "\n"
        if not stat_only and diff:
            text += "\n" + diff
            if not diff.endswith("\n"):
                text += "\n"
        if sc.get("diff_truncated"):
            note("[diff truncated by server]")
            if batch and text and not text.endswith("\n"):
                text += "\n"
        return (text, 0,
                "".join(line + "\n" for line in stderr_lines)
                if not batch else
                "".join(line + "\n" for line in lines))
    elif name == "git_blame":
        blame = items("lines")
        for line in blame:
            lines.append(f"{line.get('commit')} "
                         f"{line.get('line'):>5} "
                         f"{line.get('content', '')}")
        if sc.get("truncated"):
            note("[truncated]")
    return ("".join(line + "\n" for line in lines), 0,
            "".join(line + "\n" for line in stderr_lines))


_EXEC_KEYS = {
    "session_id", "pid", "running", "tty", "started_at", "cwd",
    "command", "command_truncated", "command_bytes", "buffered_bytes",
    "dropped_bytes_total", "timed_out", "stdin_pending", "exit_code",
    "signal", "wait_error", "finished_at", "output", "output_bytes",
    "offset", "next_offset", "skipped_bytes", "dropped_bytes",
    "truncated", "has_more_output", "stdin_note", "request_id",
    "replayed"}


def exec_text(sc, host="vm"):
    """Batch exec_command/write_stdin body: output, then [exit N]
    when nonzero, signal, timeout, dropped bytes and the running
    resume line. Raises ValueError on unknown keys/shape (M5)."""
    if not isinstance(sc, dict) or set(sc) - _EXEC_KEYS:
        raise ValueError("exec: unknown keys/shape")
    output = sc.get("output", "")
    if not isinstance(output, str):
        raise ValueError("exec: output is not text")
    parts = [output]
    if output and not output.endswith("\n"):
        parts.append("\n")
    if sc.get("replayed"):
        parts.append("[replayed]\n")
    exit_code = sc.get("exit_code")
    if exit_code:
        parts.append(f"[exit {exit_code}]\n")
    if sc.get("signal"):
        parts.append(f"[signal {sc['signal']}]\n")
    if sc.get("timed_out"):
        parts.append("[timed_out]\n")
    dropped = sc.get("dropped_bytes") or sc.get("dropped_bytes_total")
    if dropped:
        parts.append(f"[dropped_bytes={dropped}]\n")
    if sc.get("skipped_bytes"):
        parts.append(f"[skipped_bytes={sc['skipped_bytes']}]\n")
    if sc.get("wait_error"):
        parts.append(f"[wait_error: {sc['wait_error']}]\n")
    if sc.get("stdin_pending"):
        parts.append("[stdin_pending]\n")
    if sc.get("stdin_note"):
        parts.append(f"[{sc['stdin_note']}]\n")
    if sc.get("truncated") and not dropped:
        parts.append("[truncated]\n")
    if sc.get("running"):
        session = sc.get("session_id")
        if session:
            parts.append(f"[running; resume: {host} attach {session}]\n")
        else:
            parts.append("[running]\n")
    elif sc.get("has_more_output"):
        session = sc.get("session_id")
        if session:
            parts.append(f"[has_more_output; resume: {host} attach "
                         f"{session}]\n")
        else:
            parts.append("[has_more_output]\n")
    return "".join(parts)



def do_git(ctx, rest, call_fn):
    sub = rest[0] if rest else "s"
    args = rest[1:] if rest else []
    if sub in ("s", "status"):
        if args:
            die("g s: no args")
        sc, _ = call_fn(ctx, "git_status", {})
        text, status, stderr_text = git_text(
            "git_status", sc, label=ctx.label, quiet=ctx.quiet)
        sys.stdout.write(text)
        sys.stderr.write(stderr_text)
        return status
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
        text, status, stderr_text = git_text(
            "git_log", sc, label=ctx.label)
        sys.stdout.write(text)
        sys.stderr.write(stderr_text)
        return status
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
            # No teaching opt-out is needed here: call() only
            # raises ArgumentError, and annotation happens in
            # main()/do_batch. The pre-T4 branch below catches
            # the old-server ref rejection and prints its own
            # message, so it is never annotated and never pays
            # for a lookup; every other validation error (with
            # or without a ref) re-raises and is taught by the
            # top-level handler (PLAN F4b).
            sc, _ = call_fn(ctx, "git_diff", call_args)
        except ToolError as err:
            # Only the old-server schema rejection of the ref field
            # itself gets the pre-T4 message, in either wording the
            # server layers produce (SDK additional-properties, or
            # decodeArgs unknown-field). A new server's
            # "invalid git ref ..." (F2) and every other validation
            # error must surface as themselves, not be mislabelled
            # pre-T4 (REVIEW-PLAN M3).
            if ref and re.search(
                    r"additional properties \[\"ref\"\]"
                    r"|unknown field \"ref\"", err.text):
                print(f"[{ctx.label}] g d {ref}: server git_diff has "
                      "no ref field yet (pre-T4); use g show <ref> or "
                      "x 'git diff <ref>'", file=sys.stderr)
                return 1
            raise
        text, status, stderr_text = git_text(
            "git_diff", sc, label=ctx.label, stat_only=stat_only)
        if status:
            sys.stderr.write(stderr_text)
            return status
        cap_text(ctx, text)
        sys.stderr.write(stderr_text)
        return 0
    if sub == "show":
        stat_only = "--stat" in args
        refs = [a for a in args if a != "--stat"]
        if len(refs) != 1:
            die("g show <ref> [--stat]")
        sc, _ = call_fn(ctx, "git_show", {"ref": refs[0]})
        text, status, stderr_text = git_text(
            "git_show", sc, label=ctx.label, stat_only=stat_only)
        if status:
            sys.stderr.write(stderr_text)
            return status
        sys.stdout.write(text)
        sys.stderr.write(stderr_text)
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
        text, status, stderr_text = git_text(
            "git_blame", sc, label=ctx.label)
        sys.stdout.write(text)
        sys.stderr.write(stderr_text)
        return status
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


def _slim_batch_body(name, sc, arguments, ctx):
    """Text body for a known tool, sharing the shortcut formats.
    Raises ValueError on an unexpected shape or unknown keys, so
    the caller falls back to JSON-minus-nulls (M5)."""
    label = ctx.label if ctx is not None else "juju-vm"
    host = ctx.host if ctx is not None else "vm"
    quiet = bool(getattr(ctx, "quiet", False))
    if name == "read":
        entries = sc.get("entries") if isinstance(sc, dict) else None
        if not isinstance(entries, list):
            raise ValueError("read: no entries list")
        if set(sc) - {"entries"}:
            raise ValueError("read: unknown keys")
        if not entries:
            return "[no entries]"
        text, _status, _stderr, _errors = read_entries_text(
            entries, batch=True)
        return text
    if name in ("exec_command", "write_stdin"):
        return exec_text(sc, host=host)
    if name == "search":
        root = (arguments or {}).get("path")
        text, _status, _stderr, _count = search_text(
            sc, root=root, batch=True)
        return text
    if name in _GIT_KEYS:
        text, _status, notes = git_text(
            name, sc, label=label, quiet=quiet, batch=True)
        return text + notes
    raise ValueError(f"no slim format for {name}")


def _batch_body(entry, name=None, arguments=None, ctx=None):
    """(body, is_tool_error) for one batch entry. Text bodies are
    slim per tool (read content, exec output, search lines, git as
    in vm git); any other tool is JSON minus null values. On
    isError the text AND the full structuredContent print, so
    per-file rollback status is never dropped (F3d)."""
    if not isinstance(entry, dict):
        return json_body(entry), True
    if "error" in entry:
        return str(entry["error"]), True
    result = entry.get("result") or {}
    if not isinstance(result, dict):
        return json_body(result), True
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
        body = "\n".join(texts) or "error"
        if sc:
            rendered = sc if isinstance(sc, str) else json_body(sc)
            same = rendered == body or (
                isinstance(sc, dict)
                and set(sc) == {"error"} and sc.get("error") == body)
            if rendered and not same:
                body = body + "\n" + rendered
        return body, True
    if sc:
        try:
            body = _slim_batch_body(name, sc, arguments, ctx)
        except (ValueError, TypeError, AttributeError, KeyError):
            body = json_body(sc)
        extra = [t for t in texts if t and t not in body]
        if extra:
            body = body.rstrip("\n") + "\n" + "\n".join(extra)
        return body, False
    return "\n".join(texts), False


# Server argument-validation failures (the MCP SDK rejects before
# the handler runs, PLAN section 1 #5). Teaching errors append the
# expected fields from tools/list; see mcp.teach_lines.
VALIDATION_PREFIXES = ('validating "arguments":',
                       "invalid arguments:")


def is_validation_error(text):
    return isinstance(text, str) and text.lstrip().startswith(
        VALIDATION_PREFIXES)


def _entry_error_text(entry):
    if not isinstance(entry, dict):
        return ""
    if isinstance(entry.get("error"), str):
        return entry["error"]
    result = entry.get("result") or {}
    if not isinstance(result, dict) or not result.get("isError"):
        return ""
    texts = [
        c.get("text", "") for c in result.get("content", [])
        if isinstance(c, dict) and c.get("type") == "text"]
    # A validation failure carried only in structuredContent
    # still counts for teaching (F4b).
    sc = result.get("structuredContent")
    if isinstance(sc, dict) and isinstance(sc.get("error"), str):
        texts.append(sc["error"])
    elif isinstance(sc, str):
        texts.append(sc)
    return "\n".join(t for t in texts if t)


def do_batch(ctx, rest, batch_fn, teach_fn=None):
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
    bodies = [_batch_body(entry, item["name"], item.get("arguments"),
                           ctx)
              for item, entry in zip(calls, results)]
    any_error = any(is_err for _body, is_err in bodies)
    if as_json:
        # --json never gets the default cap (F3c); an explicit
        # --cap/MCP_MAX_CHARS still applies. No failure line and
        # no teaching lines: the output stays parseable JSON.
        cap_text(ctx, json.dumps(results, ensure_ascii=False) + "\n")
        return 1 if any_error else 0
    if teach_fn is not None and any_error:
        # One tools/list lookup in total for the whole batch, and
        # each failing tool is taught once, on its first failing
        # entry (F4b). A failed lookup teaches nothing.
        failing = []
        for item, entry in zip(calls, results):
            if is_validation_error(_entry_error_text(entry)) \
                    and item["name"] not in failing:
                failing.append(item["name"])
        if failing:
            try:
                taught = teach_fn(ctx, failing) or {}
            except Exception:
                # Teaching must never replace the batch result.
                taught = {}
            seen = set()
            bodies = list(bodies)
            for idx, (item, entry) in enumerate(zip(calls, results)):
                name = item["name"]
                if name in taught and name not in seen and \
                        is_validation_error(_entry_error_text(entry)):
                    body, is_err = bodies[idx]
                    bodies[idx] = (body.rstrip("\n") + "\n"
                                   + taught[name], is_err)
                    seen.add(name)
    # M1: the header says ERR for every entry the failure helper
    # counts (exit!=0, per-entry error, available:false, rollback,
    # ...), not only transport errors. The exit code rule is
    # unchanged: 1 only for a batch error / isError entry.
    failed = [is_err or entry_failed(entry)
              for (_body, is_err), entry in zip(bodies, results)]
    segments = []
    for idx, (item, (body, _is_err)) in enumerate(zip(calls, bodies)):
        segment = (f"=== [{ctx.label}] #{idx}: {item['name']} "
                   f"({'ERR' if failed[idx] else 'ok'}) ===\n")
        if body:
            segment += body.rstrip("\n") + "\n"
        segments.append(segment)
    failure_line = ""
    bad = [idx for idx, flag in enumerate(failed) if flag]
    if bad:
        failure_line = (
            f"[batch: {len(bad)} of {len(calls)} failed: "
            + ", ".join(f"#{idx} {calls[idx]['name']}" for idx in bad)
            + "]")
    cap_batch(ctx, segments, failed, failure_line)
    return 1 if any_error else 0
