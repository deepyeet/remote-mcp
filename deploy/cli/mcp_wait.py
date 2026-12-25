"""T1: vm2 wait (unit|port|file|bridge) + vm2 bridge (usage|status|run).

All remote work goes through client.py call (allowlist + schema
validation preserved). wait_for is called in <=30s slices so a long
wait stays under the legacy client.py 45s timeout; --slice-ms /
MCP_WAIT_SLICE_MS may raise a slice to at most 60s (post-T3 only).
Bridge turns are watched via their exact per-turn ledger file; the
worker liveness check (agy_bridge.py status, pinned to pid +
proc_starttime) runs before the first slice and between slices, so a
dead/OOM'd worker or a reused pid fails fast instead of timing out.
Prompts never enter exec_command cmd (audit keeps cmd): bridge run
uploads the prompt with write_file (content redacted in audit) to a
0600 remote temp file and passes only its path.
"""
import json
import os
import re
import secrets
import shlex
import sys
import time

import mcp_lib
from mcp_lib import CliError, ToolError

BRIDGE_PY = ("/home/muse/workspace/dev/bridges/agy-bridge/"
             "agy_bridge.py")
TURNS_DIR = "/home/muse/.local/state/agy-bridge/turns"
TERMINAL_PATTERN = r'"event":"(done|error|timeout)"'
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
TURN_RE = re.compile(r"^[0-9a-f]{8}$")
DEFAULT_TIMEOUT = 300
DEFAULT_SLICE_MS = 30000
MAX_SLICE_MS = 60000


def die(msg):
    raise CliError(msg)


def _int(value, what, lo, hi=None):
    try:
        n = int(value)
    except (TypeError, ValueError):
        die(f"{what}: needs an integer, got {value!r}")
    if n < lo or (hi is not None and n > hi):
        die(f"{what}: must be {lo}..{hi}" if hi else f"{what}: >= {lo}")
    return n


def _slice_ms(flag_value):
    raw = flag_value or os.environ.get("MCP_WAIT_SLICE_MS")
    if not raw:
        return DEFAULT_SLICE_MS
    return _int(raw, "--slice-ms", 100, MAX_SLICE_MS)


def _parse_wait_args(kind, rest):
    """(positionals, timeout_sec, slice_ms, turn, quiet)."""
    pos, timeout, slice_flag, turn, quiet = [], None, None, None, False
    i, literal = 0, False
    while i < len(rest):
        tok = rest[i]
        if literal or not tok.startswith("-") or tok == "-":
            pos.append(tok)
            i += 1
        elif tok == "--":
            literal = True
            i += 1
        elif tok in ("-t", "--timeout") and i + 1 < len(rest):
            timeout = _int(rest[i + 1], "--timeout", 1)
            i += 2
        elif tok.startswith("--timeout="):
            timeout = _int(tok[10:], "--timeout", 1)
            i += 1
        elif tok == "--slice-ms" and i + 1 < len(rest):
            slice_flag = rest[i + 1]
            i += 2
        elif tok.startswith("--slice-ms="):
            slice_flag = tok[11:]
            i += 1
        elif tok == "--turn" and i + 1 < len(rest):
            turn = rest[i + 1]
            i += 2
        elif tok.startswith("--turn="):
            turn = tok[7:]
            i += 1
        elif tok in ("-q", "--quiet"):
            quiet = True
            i += 1
        else:
            die(f"wait {kind}: unknown flag {tok!r}")
    return pos, timeout, _slice_ms(slice_flag), turn, quiet


def _validate_bridge(name, turn):
    if not NAME_RE.match(name or "") or ".." in name:
        die(f"bridge: bad session name {name!r}")
    if turn is not None and not TURN_RE.match(turn):
        die(f"bridge: --turn must be 8 hex chars, got {turn!r}")


def _require_vm(ctx, what):
    if ctx.host != "vm":
        die(f"{what}: agy bridge lives on juju-vm only (use vm2)")


def remote_exec(ctx, call, argv):
    """Run argv on the remote host; return (exit_code, output).

    argv is shlex-joined, so no argument can break out into shell.
    Polls write_stdin while the session runs (30s yields).
    """
    sc, _ = call(ctx, "exec_command", {
        "cmd": shlex.join(argv), "yield_time_ms": 30000,
        "max_output_bytes": 262144, "clean_ansi": True})
    out = sc.get("output", "")
    while sc.get("running") or sc.get("has_more_output"):
        sc, _ = call(ctx, "write_stdin", {
            "session_id": sc["session_id"], "yield_time_ms": 30000,
            "wait_for_exit": True, "max_output_bytes": 262144,
            "clean_ansi": True})
        out += sc.get("output", "")
    code = sc.get("exit_code")
    return (code if isinstance(code, int) else 1), out


def bridge_status(ctx, call, name, turn=None):
    """Parsed agy_bridge.py status dict for one turn (latest if no turn)."""
    argv = ["python3", BRIDGE_PY, "status", name]
    if turn:
        argv += ["--turn", turn]
    code, out = remote_exec(ctx, call, argv)
    for line in reversed(out.strip().splitlines()):
        try:
            status = json.loads(line)
        except ValueError:
            continue
        if isinstance(status, dict) and "state" in status:
            return status
    raise ToolError(f"bridge status {name}: unparseable output "
                    f"(exit {code}): {out.strip()[:200]}")


def _wait_loop(ctx, call, kind, target, base_args, timeout, slice_ms,
               quiet, bridge=None):
    """Slice wait_for until matched (0), deadline (124), worker dead (1)."""
    # Elapsed is max(wall, sum of requested slices): the server blocks
    # for the full slice before returning matched=false, so a slice
    # counts in full even if a transport returns it early; that also
    # prevents a busy-spin hammering wait_for on instant false replies.
    started = time.monotonic()
    sliced_ms = 0
    while True:
        elapsed_ms = max((time.monotonic() - started) * 1000, sliced_ms)
        remaining_ms = round(timeout * 1000 - elapsed_ms)
        if remaining_ms < 100:
            print(f"[{ctx.label}] wait {kind} {target}: timeout "
                  f"after {timeout}s", file=sys.stderr)
            return 124
        args = dict(base_args)
        args["timeout_ms"] = min(slice_ms, remaining_ms)
        sc, _ = call(ctx, "wait_for", args)
        sliced_ms += args["timeout_ms"]
        if sc.get("matched"):
            if bridge is not None:
                event = None
                raw_line = sc.get("line")
                if isinstance(raw_line, str) and raw_line.strip():
                    try:
                        event = json.loads(raw_line).get("event")
                    except ValueError:
                        event = None
                if event == "error":
                    print(f"[{ctx.label}] wait {kind} {target}: error",
                          file=sys.stderr)
                    return 1
                if event == "timeout":
                    print(f"[{ctx.label}] wait {kind} {target}: timeout",
                          file=sys.stderr)
                    return 124
            if not quiet:
                print(f"[{ctx.label}] wait {kind} {target}: matched "
                      f"({sc.get('elapsed_ms')}ms slice)")
            return 0
        if sliced_ms >= timeout * 1000 or \
                time.monotonic() - started >= timeout:
            print(f"[{ctx.label}] wait {kind} {target}: timeout "
                  f"after {timeout}s", file=sys.stderr)
            return 124
        if bridge is not None:
            verdict = _bridge_verdict(ctx, call, *bridge, quiet)
            if verdict is not None:
                return verdict


def _bridge_verdict(ctx, call, name, turn, quiet):
    """0 done, 124 timeout, 1 error/dead/unknown, None still running."""
    status = bridge_status(ctx, call, name, turn)
    state = status.get("state")
    if state == "done":
        if not quiet:
            print(f"[{ctx.label}] wait bridge {name} turn {turn}: done")
        return 0
    if state == "timeout":
        print(f"[{ctx.label}] wait bridge {name} turn {turn}: timeout",
              file=sys.stderr)
        return 124
    if state == "error":
        print(f"[{ctx.label}] wait bridge {name} turn {turn}: error",
              file=sys.stderr)
        return 1
    if state != "running":
        print(f"[{ctx.label}] wait bridge {name} turn {turn}: worker "
              f"{state} (pid {status.get('pid')}); not waiting",
              file=sys.stderr)
        return 1
    return None


def do_wait(ctx, rest, call):
    if not rest:
        die("wait: unit|port|file|bridge ... (see wait --help)")
    kind, rest = rest[0], rest[1:]
    if kind not in ("unit", "port", "file", "bridge"):
        die(f"wait: unknown kind {kind!r} (unit|port|file|bridge)")
    pos, timeout, slice_ms, turn, quiet = _parse_wait_args(kind, rest)
    timeout = timeout if timeout is not None else (
        ctx.timeout or DEFAULT_TIMEOUT)
    quiet = quiet or ctx.quiet
    if kind == "unit":
        if len(pos) != 1 or turn:
            die("wait unit <unit> [-t SEC]")
        return _wait_loop(ctx, call, kind, pos[0], {"unit": pos[0]},
                          timeout, slice_ms, quiet)
    if kind == "port":
        if len(pos) != 1 or turn:
            die("wait port <port> [-t SEC]")
        port = _int(pos[0], "wait port", 1, 65535)
        return _wait_loop(ctx, call, kind, str(port), {"port": port},
                          timeout, slice_ms, quiet)
    if kind == "file":
        if len(pos) != 2 or turn:
            die("wait file <path> <regex> [-t SEC]  (-- before a regex "
                "starting with -)")
        path, pattern = pos
        if len(pattern.encode()) > 512:
            die("wait file: regex over 512 bytes (server limit)")
        return _wait_loop(
            ctx, call, kind, path,
            {"path": mcp_lib.expand_remote(path),
             "file_pattern": pattern},
            timeout, slice_ms, quiet)
    # bridge
    _require_vm(ctx, "wait bridge")
    if len(pos) != 1 or not turn:
        die("wait bridge <name> --turn <8hex> [-t SEC]")
    name = pos[0]
    _validate_bridge(name, turn)
    verdict = _bridge_verdict(ctx, call, name, turn, quiet)
    if verdict is not None:
        return verdict
    ledger = f"{TURNS_DIR}/{name}.{turn}.jsonl"
    return _wait_loop(
        ctx, call, kind, f"{name} turn {turn}",
        {"path": ledger, "file_pattern": TERMINAL_PATTERN},
        timeout, slice_ms, quiet, bridge=(name, turn))


def _bridge_usage(ctx, rest, call):
    as_json = fresh = False
    for tok in rest:
        if tok == "--json":
            as_json = True
        elif tok == "--fresh":
            fresh = True
        elif tok == "--oneline":
            as_json = False
        else:
            die(f"bridge usage: unknown arg {tok!r} "
                "(--json|--oneline|--fresh)")
    argv = ["python3", BRIDGE_PY, "usage",
            "--json" if as_json else "--oneline"]
    if fresh:
        argv.append("--fresh")
    code, out = remote_exec(ctx, call, argv)
    text = out.strip()
    if as_json:
        print(text)
    elif text:
        print(text if ctx.quiet else f"[{ctx.label}] {text}")
    if code and not text:
        print(f"[{ctx.label}] bridge usage: exit {code}",
              file=sys.stderr)
    return 0 if code == 0 else 1


def _bridge_status_cmd(ctx, rest, call):
    pos, turn = [], None
    i = 0
    while i < len(rest):
        if rest[i] == "--turn" and i + 1 < len(rest):
            turn = rest[i + 1]
            i += 2
        elif rest[i].startswith("--turn="):
            turn = rest[i][7:]
            i += 1
        elif rest[i].startswith("-"):
            die(f"bridge status: unknown flag {rest[i]!r}")
        else:
            pos.append(rest[i])
            i += 1
    if len(pos) > 1:
        die("bridge status [name] [--turn <8hex>]")
    if not pos:
        code, out = remote_exec(
            ctx, call, ["python3", BRIDGE_PY, "status"])
        sys.stdout.write(out if out.endswith("\n") or not out
                         else out + "\n")
        return 0 if code == 0 else 1
    _validate_bridge(pos[0], turn)
    status = bridge_status(ctx, call, pos[0], turn)
    print(json.dumps(status, separators=(",", ":")))
    return 0 if status.get("ledger_file") else 1


def _bridge_run(ctx, rest, call):
    """bridge run <name> <cwd> [--model M] [--timeout SEC] [--bg]
    (--prompt-file LOCAL | --prompt-stdin). Starts a NEW session."""
    pos, model, timeout, bg = [], None, None, False
    prompt_file = prompt_stdin = None
    i = 0
    while i < len(rest):
        tok = rest[i]
        if tok == "--model" and i + 1 < len(rest):
            model, i = rest[i + 1], i + 2
        elif tok == "--timeout" and i + 1 < len(rest):
            timeout = _int(rest[i + 1], "--timeout", 1)
            i += 2
        elif tok == "--prompt-file" and i + 1 < len(rest):
            prompt_file, i = rest[i + 1], i + 2
        elif tok == "--prompt-stdin":
            prompt_stdin, i = True, i + 1
        elif tok == "--bg":
            bg, i = True, i + 1
        elif tok.startswith("-"):
            die(f"bridge run: unknown flag {tok!r}; raw prompt text "
                "in argv is refused (leaks via audit/ps)")
        else:
            pos.append(tok)
            i += 1
    if len(pos) != 2:
        die("bridge run <name> <cwd> [--model M] [--bg] "
            "--prompt-file F|--prompt-stdin")
    if bool(prompt_file) == bool(prompt_stdin):
        die("bridge run: exactly one of --prompt-file / --prompt-stdin")
    name, cwd = pos
    _validate_bridge(name, None)
    if prompt_stdin:
        prompt = sys.stdin.read()
    else:
        try:
            with open(os.path.expanduser(prompt_file),
                      encoding="utf-8") as fh:
                prompt = fh.read()
        except OSError as err:
            die(f"bridge run: cannot read --prompt-file: {err}")
    if not prompt.strip():
        die("bridge run: empty prompt")
    remote_temp = f"{TURNS_DIR}/.cli-prompt-{secrets.token_hex(6)}"
    call(ctx, "write_file", {"path": remote_temp, "content": prompt,
                             "create_parents": True, "mode": "0600"})
    argv = ["python3", BRIDGE_PY, "new", name,
            mcp_lib.expand_remote(cwd), "--prompt-file", remote_temp]
    if model:
        argv += ["--model", model]
    eff_timeout = timeout or ctx.timeout
    if eff_timeout:
        argv += ["--timeout", str(eff_timeout)]
    if bg:
        argv.append("--bg")
    try:
        code, out = remote_exec(ctx, call, argv)
    finally:
        # The launcher/worker has read the prompt by now (bg copies it
        # to its own 0600 temp); never leave our copy at rest.
        try:
            remote_exec(ctx, call, ["rm", "-f", remote_temp])
        except ToolError:
            print(f"[{ctx.label}] bridge run: could not remove "
                  f"{remote_temp}", file=sys.stderr)
    sys.stdout.write(out if out.endswith("\n") or not out
                     else out + "\n")
    return code if 0 <= code < 256 else 1


def do_bridge(ctx, rest, call):
    _require_vm(ctx, "bridge")
    if not rest:
        die("bridge: usage|status|run ... (see bridge --help)")
    action, rest = rest[0], rest[1:]
    if action == "usage":
        return _bridge_usage(ctx, rest, call)
    if action == "status":
        return _bridge_status_cmd(ctx, rest, call)
    if action == "run":
        return _bridge_run(ctx, rest, call)
    die(f"bridge: unknown action {action!r} (usage|status|run)")
