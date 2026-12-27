#!/usr/bin/env python3
"""Install the remote-mcp CLI opt-in (vm2/pi2/mcp2/desk) or promote it.

Opt-in mode NEVER touches live mcp/vm/pi. Promote mode installs the
live names and keeps a .prev backup of each replaced file (T5 only;
not run during Wave A). Refuses symlink dest/targets and read-only
dest dirs before touching anything; installs via temp+rename.
"""
import argparse
import difflib
import hashlib
import os
import re
import secrets
import sys

SRC = os.path.dirname(os.path.abspath(__file__))
DEFAULT_DESKTOP_GATEWAY = ("$HOME/workspace/custom-connectors/"
                  "custom.desktop-gateway/bin/desktop-gateway.py")
_UNSAFE_SHELL = re.compile(r'[\x00\r\n`"\';|&<>]|\$\(')


def shim(host, mcp_name):
    return ("#!/bin/sh\n"
            f"# {host} shim installed by install_cli.py; see {mcp_name} --help\n"
            f'exec "$HOME/workspace/bin/{mcp_name}" {host} "$@"\n')


def desk_shim(desktop_gateway_py):
    if not desktop_gateway_py or _UNSAFE_SHELL.search(desktop_gateway_py):
        raise SystemExit(
            f"install_cli: unsafe characters in --desktop-gateway-py: {desktop_gateway_py!r}")
    return ("#!/bin/sh\n"
            "# desk wraps desktop-gateway.py. Override with $DESKTOP_GATEWAY_PY.\n"
            f'DESKTOP_GATEWAY_PY="${{DESKTOP_GATEWAY_PY:-{desktop_gateway_py}}}"\n'
            'if [ ! -f "$DESKTOP_GATEWAY_PY" ]; then\n'
            '  echo "desk: desktop-gateway.py not found at $DESKTOP_GATEWAY_PY '
            '(set DESKTOP_GATEWAY_PY)" >&2\n'
            "  exit 2\n"
            "fi\n"
            'exec python3 "$DESKTOP_GATEWAY_PY" "$@"\n')


def plan(mode, dest, desktop_gateway_py):
    """[(target_name, content_bytes, mode)] for the requested mode."""
    mcp_name = "mcp2" if mode == "opt-in" else "mcp"
    items = []
    with open(os.path.join(SRC, "mcp"), "rb") as fh:
        items.append((mcp_name, fh.read(), 0o755))
    for lib in ("mcp_lib.py", "mcp_shortcuts.py", "mcp_wait.py"):
        path = os.path.join(SRC, lib)
        if os.path.exists(path):
            with open(path, "rb") as fh:
                items.append((lib, fh.read(), 0o644))
    vm_name = "vm2" if mode == "opt-in" else "vm"
    pi_name = "pi2" if mode == "opt-in" else "pi"
    # Shims exec $HOME/workspace/bin/<mcp>; if dest is elsewhere the
    # shim still points at the canonical bin (documented behaviour),
    # except when dest is not the canonical bin we point at dest.
    canonical = os.path.expanduser("~/workspace/bin")
    if os.path.abspath(dest) == canonical:
        items.append((vm_name, shim("vm", mcp_name).encode(), 0o755))
        items.append((pi_name, shim("pi", mcp_name).encode(), 0o755))
    else:
        for name, host in ((vm_name, "vm"), (pi_name, "pi")):
            body = ("#!/bin/sh\n"
                    f'exec "{os.path.abspath(dest)}/{mcp_name}" '
                    f'{host} "$@"\n')
            items.append((name, body.encode(), 0o755))
    items.append(("desk", desk_shim(desktop_gateway_py).encode(), 0o755))
    if mode == "opt-in":
        live = {"mcp", "vm", "pi"}
        assert not live & {name for name, _, _ in items}, \
            "opt-in plan must never touch live mcp/vm/pi"
    return items


def check_dest(dest, items, dry_run):
    if os.path.islink(dest):
        raise SystemExit(f"install_cli: dest {dest} is a symlink; refused")
    if os.path.exists(dest):
        if not os.path.isdir(dest):
            raise SystemExit(f"install_cli: dest {dest} is not a directory")
        mode = os.stat(dest).st_mode
        if not mode & 0o222 or not os.access(dest, os.W_OK | os.X_OK):
            raise SystemExit(
                f"install_cli: dest {dest} is not writable "
                f"(mode {oct(mode & 0o777)}, uid {os.getuid()}); "
                "nothing touched")
    elif not dry_run:
        os.makedirs(dest, mode=0o755)
    for name, _, _ in items:
        target = os.path.join(dest, name)
        if os.path.islink(target):
            raise SystemExit(
                f"install_cli: target {target} is a symlink; refused")
        prev = f"{target}.prev"
        if os.path.islink(prev):
            raise SystemExit(
                f"install_cli: backup target {prev} is a symlink; refused")


def describe(dest, items):
    lines = []
    diffs = []
    for name, content, mode in items:
        target = os.path.join(dest, name)
        digest = hashlib.sha256(content).hexdigest()[:12]
        if not os.path.exists(target):
            state = "new"
        else:
            with open(target, "rb") as fh:
                old = fh.read()
            state = "unchanged" if old == content else "changed"
            if state == "changed":
                diff = list(difflib.unified_diff(
                    old.decode(errors="replace").splitlines(keepends=True),
                    content.decode(errors="replace").splitlines(keepends=True),
                    fromfile=target, tofile=f"{target} (new)"))
                if diff:
                    diffs.append("".join(diff))
        lines.append(f"{state:9s} {target} ({len(content)} bytes, "
                     f"mode {oct(mode)}, sha256:{digest})")
    return lines, diffs


def install(dest, items, backup):
    for name, content, mode in items:
        target = os.path.join(dest, name)
        if backup and os.path.exists(target):
            with open(target, "rb") as fh:
                old = fh.read()
            if old != content:
                tmp = f"{target}.prev.tmp.{os.getpid()}.{secrets.token_hex(4)}"
                fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                             0o755)
                try:
                    with os.fdopen(fd, "wb") as fh:
                        fh.write(old)
                    os.replace(tmp, f"{target}.prev")
                except BaseException:
                    try:
                        os.unlink(tmp)
                    except OSError:
                        pass
                    raise
        tmp = f"{target}.tmp.{os.getpid()}.{secrets.token_hex(4)}"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(content)
            os.chmod(tmp, mode)
            os.replace(tmp, target)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=("opt-in", "promote"),
                        default="opt-in")
    parser.add_argument("--dest", required=True)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--desktop-gateway-py", default=DEFAULT_DESKTOP_GATEWAY,
                        help="path embedded in the desk shim default")
    args = parser.parse_args(argv)
    dest = os.path.expanduser(args.dest)
    items = plan(args.mode, dest, args.desktop_gateway_py)
    check_dest(dest, items, args.dry_run)
    verb = "would install" if args.dry_run else "installing"
    print(f"install_cli: {verb} mode={args.mode} dest={dest}")
    lines, diffs = describe(dest, items)
    for line in lines:
        print(f"  {line}")
    for diff in diffs:
        sys.stdout.write(diff)
    if args.mode == "opt-in":
        print("  live mcp/vm/pi untouched")
    if not args.dry_run:
        install(dest, items, backup=(args.mode == "promote"))
        print("install_cli: done")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
