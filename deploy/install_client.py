#!/usr/bin/env python3
"""Install the one remote-mcp client into a connector directory.

Usage: install_client.py --dest DIR --provider custom.<name>
       --endpoint https://<node>.tail1d4696.ts.net/mcp
       [--tools tool,tool,...]   (default: preserve the existing
       connector.json tool list when reinstalling, else all 57;
       pass an explicit list to change an instance's allowlist;
       an explicitly empty --tools is an error, never a default)
       [--dry-run]

Writes DIR/bin/client.py (0755) and DIR/connector.json (0644),
atomically, showing a diff first. Symlinked destinations refused.
The same client serves every instance; connector.json carries the
per-instance provider, endpoint and tool allowlist (R2).
"""
import argparse, difflib, json, os, stat, sys, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import client as _client  # noqa: E402  (ALL_TOOLS + validation)


def _refuse_symlink(path):
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(st.st_mode):
        raise SystemExit(f"refusing symlinked destination: {path}")


def _atomic_write(dest, data, mode):
    _refuse_symlink(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".install-", dir=str(dest.parent))
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.chmod(tmp, mode)
        os.replace(tmp, dest)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def install(dest, provider, endpoint, tools=None, dry_run=False,
            out=sys.stdout):
    dest = Path(dest).expanduser()
    if not dest.is_absolute():
        dest = Path.cwd() / dest
    _refuse_symlink(dest)
    _refuse_symlink(dest / "bin")
    if tools is not None:
        if not tools:
            # Explicit empty is a caller bug (e.g. --tools ""
            # from an unset variable): error instead of silently
            # preserving/widening the allowlist.
            raise _client.McpError(
                "explicit empty tools list; pass --tools with at "
                "least one tool, or omit --tools to preserve the "
                "existing allowlist (else all tools)")
        tools = sorted(tools)
    elif (dest / "connector.json").exists():
        # Reinstall default (U1.4 review M3): preserve the
        # instance's existing allowlist. Updating client.py must
        # never silently widen a host-only 36-tool connector to
        # all 57 (which would also unlock upload/download).
        # An invalid existing config is an error, not a widen.
        _refuse_symlink(dest / "connector.json")
        existing = _client.load_connector_config(
            dest / "connector.json")
        tools = sorted(existing["tools"])
    else:
        tools = sorted(_client.ALL_TOOLS)
    config = {"provider": provider, "endpoint": endpoint,
              "tools": tools}
    # Validate exactly as the client will at runtime.
    with tempfile.NamedTemporaryFile("w", suffix=".json",
                                     delete=False) as f:
        json.dump(config, f)
        tmp_config = f.name
    try:
        _client.load_connector_config(tmp_config)
    finally:
        os.unlink(tmp_config)
    plan = [(dest / "bin" / "client.py",
             (HERE / "client.py").read_bytes(), 0o755),
            (dest / "connector.json",
             (json.dumps(config, indent=2) + "\n").encode(), 0o644)]
    changed = []
    for path, data, _mode in plan:
        _refuse_symlink(path)
        old = path.read_bytes() if path.exists() else None
        if old == data:
            print(f"unchanged {path}", file=out)
            continue
        changed.append(path)
        print(f"{'would update' if dry_run else 'update'} {path}",
              file=out)
        out.writelines(difflib.unified_diff(
            (old or b"").decode(errors="replace").splitlines(keepends=True),
            data.decode(errors="replace").splitlines(keepends=True),
            fromfile=str(path), tofile=f"{path} (new)"))
    if not dry_run:
        for path, data, mode in plan:
            if path in changed:
                _atomic_write(path, data, mode)
    return changed


def main(argv=None):
    ap = argparse.ArgumentParser(prog="install_client.py")
    ap.add_argument("--dest", required=True)
    ap.add_argument("--provider", required=True)
    ap.add_argument("--endpoint", required=True)
    ap.add_argument("--tools",
                    help="comma list; default: preserve existing "
                         "connector.json tools, else all tools")
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args(argv)
    tools = [t.strip() for t in a.tools.split(",") if t.strip()] \
        if a.tools is not None else None
    try:
        install(a.dest, a.provider, a.endpoint, tools,
                dry_run=a.dry_run)
    except _client.McpError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
