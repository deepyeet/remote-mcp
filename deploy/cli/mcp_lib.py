"""Registry + stateless cwd resolution for the remote-mcp CLI (T0a).

State lives in ~/.local/state/mcp-cli/repos.json (0600, override
MCP_CLI_STATE_DIR). No sticky cwd: every invocation resolves
@repo[/sub] / --cwd / VM_CWD|PI_CWD|MCP_CWD / host default afresh.
"""
import copy
import json
import os
import re
import secrets
import shlex
import struct
from dataclasses import dataclass, field

HOSTS = {"vm": "custom.juju_vm_mcp", "pi": "custom.pi_muse"}
HOST_LABEL = {"vm": "juju-vm", "pi": "pi"}
HOST_HOME = "/home/muse"
# The Muse VM's home. A /home/hatch/... path reaching the CLI almost
# always means ~ expanded locally before the CLI saw it; it does not
# exist on the remote host (remote home is HOST_HOME).
LOCAL_HOME = "/home/hatch"


def local_path_hint(path):
    """Hint detail if path is under the local home, else None."""
    if path and (path == LOCAL_HOME
                 or path.startswith(LOCAL_HOME + "/")):
        return (f"{path} is under the local home {LOCAL_HOME} "
                f"(~ expanded locally); paths resolve on the remote "
                f"host (remote home {HOST_HOME}) -- use @repo or "
                f"{HOST_HOME}/...")
    return None


# Exact server tools accepting cwd (internal/host/runtime.go).
CWD_TOOLS = frozenset({
    "exec_command", "read", "write_file", "apply_patch", "move_path",
    "search", "code_search", "lsp_diagnostics", "lsp_navigate", "lsp_rename",
    "view_image", "edit_block", "atomic_edit",
    "read_multiple_files",
    "tail_file", "git_status", "git_diff", "git_log", "git_show",
    "git_blame", "file_info", "directory_tree", "copy_path",
    "create_directory", "wait_for",
})
_SECRET_KEY = re.compile(r"TOKEN|SECRET|KEY|PASS|COOKIE|AUTH", re.I)
_ENV_SCRIPT_BAD = re.compile(r"/\.config/[^/]*-mcp|secret", re.I)


class CliError(Exception):
    """User-facing error; main prints it and exits 2."""


class ToolError(Exception):
    """Remote tool returned isError; main prints it and exits 1."""

    def __init__(self, text, sc=None):
        super().__init__(text)
        self.text = text
        self.sc = sc or {}


class TransportError(ToolError):
    """No answer arrived, as opposed to the tool saying no: the call may
    or may not have run."""


@dataclass
class Target:
    host: str
    cwd: str = None
    repo: str = None
    env: dict = field(default_factory=dict)
    env_script: str = None

    @property
    def label(self):
        base = HOST_LABEL[self.host]
        return f"{base}:@{self.repo}" if self.repo else base


def state_dir():
    return os.environ.get("MCP_CLI_STATE_DIR") or os.path.expanduser(
        "~/.local/state/mcp-cli")


def repos_path():
    return os.path.join(state_dir(), "repos.json")


def validate_env(env, where="env"):
    if not isinstance(env, dict):
        raise CliError(f"{where}: must be an object")
    for key, val in env.items():
        if key == "PATH":
            raise CliError(f"{where}: PATH is not allowed (would wipe "
                           "the remote PATH in exec_command)")
        if _SECRET_KEY.search(key):
            raise CliError(f"{where}: secret-like key {key!r} refused; "
                           "repos.json is non-secret only")
        if not isinstance(val, str) or "\x00" in val:
            raise CliError(f"{where}: {key} must be a plain string")
    return dict(env)


def validate_env_script(path):
    if not isinstance(path, str) or not path:
        raise CliError("env_script: must be a non-empty path")
    if "\x00" in path or "\n" in path:
        raise CliError("env_script: NUL/newline refused")
    if path.endswith(".env"):
        raise CliError(f"env_script: {path!r} ends in .env; refused")
    if _ENV_SCRIPT_BAD.search(path):
        raise CliError(f"env_script: {path!r} looks like a secret or "
                       "MCP config path; refused")
    return path


def _validate_entry(name, entry):
    if not isinstance(entry, dict) or not isinstance(
            entry.get("path"), str) or not entry["path"]:
        raise CliError(f"repos.json: repo {name!r} needs a path string")
    validate_env(entry.get("env") or {}, f"repos.json {name}.env")
    if entry.get("env_script"):
        validate_env_script(entry["env_script"])


def load_repos(path=None):
    path = path or repos_path()
    if not os.path.exists(path):
        return {"schema_version": 1, "hosts": {}}
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError) as err:
        raise CliError(f"repos.json: cannot load {path}: {err}")
    if not isinstance(data, dict) or data.get("schema_version") != 1:
        raise CliError("repos.json: schema_version must be 1")
    data.setdefault("hosts", {})
    for host, hentry in data["hosts"].items():
        if host not in HOSTS:
            raise CliError(f"repos.json: unknown host {host!r}")
        validate_env(hentry.get("default_env") or {},
                     f"repos.json {host}.default_env")
        for name, entry in (hentry.get("repos") or {}).items():
            _validate_entry(name, entry)
    return data


def save_repos(data, path=None):
    path = path or repos_path()
    if os.path.islink(path):
        raise CliError(f"repos.json: refusing symlink target {path}")
    directory = os.path.dirname(path)
    os.makedirs(directory, mode=0o700, exist_ok=True)
    tmp = f"{path}.tmp.{os.getpid()}.{secrets.token_hex(4)}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, sort_keys=True)
            fh.write("\n")
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def host_entry(data, host):
    return data["hosts"].setdefault(
        host, {"default_env": {}, "repos": {}})


def expand_remote(path):
    """Remote paths: ~ is the remote home, never the local one."""
    if path == "~":
        return HOST_HOME
    if path.startswith("~/"):
        return HOST_HOME + path[1:]
    return path


def _resolve_repo(host, spec, data):
    """spec is name[/sub] (no @). Returns (cwd, name, entry)."""
    name, _, sub = spec.partition("/")
    repos = (data["hosts"].get(host) or {}).get("repos") or {}
    # Colliding basenames are stored as <parent>/<name>; a spec whose
    # first two components form a stored key wins over name/sub.
    if sub:
        parent, _, rest = sub.partition("/")
        key = f"{name}/{parent}"
        if key in repos:
            name, sub = key, rest
    if name not in repos:
        known = ", ".join(sorted(repos)) or "(none; use repos add/sync)"
        raise CliError(f"@{name}: unknown repo for {HOST_LABEL[host]}; "
                       f"known: {known}")
    if sub:
        parts = sub.split("/")
        if any(p in ("..", "") for p in parts) or sub.startswith("/"):
            raise CliError(f"@{spec}: '..' or empty component in subpath "
                           "refused")
    entry = repos[name]
    cwd = expand_remote(entry["path"].rstrip("/"))
    if sub:
        cwd = f"{cwd}/{sub}"
    return cwd, name, entry


def resolve_target(host, at_repo, cwd_arg, data, environ=None):
    environ = os.environ if environ is None else environ
    spec = at_repo
    plain_cwd = None
    if cwd_arg is not None:
        if spec:
            raise CliError("@repo and --cwd both given; pick one")
        if cwd_arg.startswith("@"):
            spec = cwd_arg[1:]
        else:
            plain_cwd = cwd_arg
    if spec is None and plain_cwd is None:
        env_val = (environ.get(f"{host.upper()}_CWD")
                   or environ.get("MCP_CWD"))
        if env_val:
            if env_val.startswith("@"):
                spec = env_val[1:]
            else:
                plain_cwd = env_val
    hentry = data["hosts"].get(host) or {}
    env = validate_env(hentry.get("default_env") or {}, "default_env")
    if spec is not None:
        cwd, name, entry = _resolve_repo(host, spec, data)
        env.update(validate_env(entry.get("env") or {}, f"@{name} env"))
        script = entry.get("env_script")
        return Target(host, cwd, name, env,
                      validate_env_script(script) if script else None)
    cwd = expand_remote(plain_cwd) if plain_cwd else None
    return Target(host, cwd, None, env, None)


def wrap_env_script(script, argv):
    """Shell string sourcing script, then exec argv, argv-safe.

    Quoting is shlex.join throughout, so spaces/metacharacters in the
    script path or argv cannot break out. ~/ in the script path is
    expanded against the remote $HOME inside the wrapper.
    """
    wrapper = ('s="$1"; case "$s" in "~/"*) s="$HOME/${s#~/}";; esac; '
               'set -a; . "$s" >/dev/null || exit $?; set +a; '
               'shift; exec "$@"')
    return shlex.join(["bash", "-c", wrapper, "_", script, *argv])


def sync_entries(existing, paths):
    """Merge discovered repo paths into existing repos dict (pure).

    User-pinned entries always win. Colliding basenames from different
    parents disambiguate as <parent>/<name>; worktrees keep their full
    directory name (it is the basename). Returns (repos, added, skipped).
    """
    repos = copy.deepcopy(existing)
    added, skipped = [], []
    by_path = {expand_remote(e["path"].rstrip("/")): n
               for n, e in repos.items()}
    for raw in paths:
        path = raw.rstrip("/")
        norm = expand_remote(path)
        if norm in by_path:
            skipped.append(path)
            continue
        base = os.path.basename(path)
        parent = os.path.basename(os.path.dirname(path))
        name = base
        if name in repos:
            name = f"{parent}/{base}"
        if name in repos:
            if repos[name].get("pinned"):
                skipped.append(path)
                continue
            # Our own earlier sync entry moved; update it.
            repos[name]["path"] = path
            by_path[norm] = name
            added.append(name)
            continue
        repos[name] = {"path": path, "env": {}, "pinned": False}
        by_path[norm] = name
        added.append(name)
    return repos, added, skipped


def image_size(path):
    """(width, height) from PNG/GIF/JPEG headers, else None."""
    try:
        with open(path, "rb") as fh:
            head = fh.read(65536)
    except OSError:
        return None
    if head[:8] == b"\x89PNG\r\n\x1a\n" and len(head) >= 24:
        return struct.unpack(">II", head[16:24])
    if head[:6] in (b"GIF87a", b"GIF89a") and len(head) >= 10:
        return struct.unpack("<HH", head[6:10])
    if head[:2] == b"\xff\xd8":
        i = 2
        while i + 9 < len(head):
            if head[i] != 0xFF:
                i += 1
                continue
            marker = head[i + 1]
            if marker in (0xC0, 0xC1, 0xC2):
                h, w = struct.unpack(">HH", head[i + 5:i + 9])
                return (w, h)
            if marker in (0xD8, 0x01) or 0xD0 <= marker <= 0xD7:
                i += 2
                continue
            length = struct.unpack(">H", head[i + 2:i + 4])[0]
            i += 2 + length
    return None


# Per-tool timeouts (seconds), mirrored from deploy/client.py
# (installed separately, so the table is duplicated; a cross-file
# test keeps them identical). Derived from server bounds plus
# margin: wait_for 120s cap, docker_control timeout+30 (max 150s),
# unit_control 60s, exec/write_stdin 30s yield (+5s stdin wait).
DEFAULT_TOOL_TIMEOUT = 45
TOOL_TIMEOUTS = {
    "wait_for": 135,
    "docker_control": 165,
    "unit_control": 75,
    "exec_command": 50,
    "write_stdin": 55,
    "search": 45,
    "code_search": 45,
    "lsp_diagnostics": 75,
    "lsp_navigate": 75,
    "lsp_rename": 75,
    "http_probe": 45,
}
DAEMON_QUEUE_ALLOWANCE = 180
DAEMON_MARGIN = 10
# CLI subprocess layer sits above the daemon layer: it also covers
# ensure_daemon cold start (up to 45s) inside client.py.
CLI_MARGIN = 60


def _bounded_number(value, default, lo, hi):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return default
    return min(hi, max(lo, value))


def tool_timeout(name, arguments=None):
    args = arguments if isinstance(arguments, dict) else {}
    if name == "wait_for":
        ms = _bounded_number(args.get("timeout_ms"), 30000, 100, 120000)
        return ms / 1000 + 15
    if name == "docker_control":
        secs = _bounded_number(args.get("timeout_seconds"), 10, 0, 120)
        return secs + 45
    if name == "exec_command":
        ms = _bounded_number(args.get("yield_time_ms"), 1000, 0, 30000)
        return max(DEFAULT_TOOL_TIMEOUT, ms / 1000 + 20)
    if name == "write_stdin":
        ms = _bounded_number(args.get("yield_time_ms"), 1000, 0, 30000)
        return max(DEFAULT_TOOL_TIMEOUT, ms / 1000 + 25)
    if name == "http_probe":
        ms = _bounded_number(args.get("timeout_ms"), 5000, 100, 30000)
        return max(DEFAULT_TOOL_TIMEOUT, ms / 1000 + 15)
    return TOOL_TIMEOUTS.get(name, DEFAULT_TOOL_TIMEOUT)


def cli_call_timeout(name, arguments=None):
    """Subprocess budget for one client.py call-tool invocation."""
    return (tool_timeout(name, arguments) + DAEMON_QUEUE_ALLOWANCE
            + DAEMON_MARGIN + CLI_MARGIN)


def cli_batch_timeout(calls):
    """Subprocess budget for one client.py batch invocation."""
    total = sum(tool_timeout(c.get("name"), c.get("arguments"))
                for c in calls if isinstance(c, dict))
    return total + DAEMON_QUEUE_ALLOWANCE + DAEMON_MARGIN + CLI_MARGIN


def cli_list_timeout():
    return (DEFAULT_TOOL_TIMEOUT + DAEMON_QUEUE_ALLOWANCE
            + DAEMON_MARGIN + CLI_MARGIN)
