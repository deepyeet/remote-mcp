#!/usr/bin/env python3
"""Host-side launcher for the rootless document worker container (U2.1a).

This is the enforcement point for the runtime flags plan v2.1 requires;
Ansible (U2.1b) installs a systemd --user unit whose ExecStart is this
script, so the flags cannot drift through a hand-edited unit:

- rootless Docker only: ``docker info`` must report the rootless
  security option, otherwise the launcher refuses (a rootful daemon
  would make ``--user 0:0`` real root). ``--allow-rootful-test`` exists
  solely for throwaway rootful test builds and forces the image's
  non-root ``docworker`` user (10001:10001) instead;
- ``--network=none --read-only --cap-drop=ALL
  --security-opt=no-new-privileges:true --pids-limit --memory --cpus``
  and a 128 MiB noexec/nosuid/nodev tmpfs on /tmp;
- bind mounts: artifacts/ and models/ read-only, worker-sock/, jobs/
  and cache/ read-write, all under explicit host paths (no anonymous
  volumes, no Docker socket, no host root);
- image referenced by digest (``name@sha256:...``) so a retagged image
  cannot silently change what runs; the digest is passed to the
  supervisor for the hello_ack capability frame.

``--print-argv`` emits the exact docker argv as JSON for Ansible/unit
tests without contacting Docker. ``--check`` verifies an already
running container's inspect output against the same invariants.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

_IMAGE_RE = re.compile(r"\A[a-z0-9][a-z0-9._/-]*@sha256:[0-9a-f]{64}\Z")


class LaunchError(RuntimeError):
    pass


def build_argv(args: argparse.Namespace, *, rootless: bool) -> list[str]:
    if not _IMAGE_RE.match(args.image):
        raise LaunchError(
            "image must be referenced by digest: name@sha256:<64 hex>"
        )
    if args.profile not in ("vm-doc", "pi-doc"):
        raise LaunchError(f"invalid profile: {args.profile!r}")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", args.name or ""):
        raise LaunchError(f"invalid container name: {args.name!r}")
    if not (1 <= args.heavy_slots <= 4 and 1 <= args.light_slots <= 8):
        raise LaunchError("slot counts out of range")
    if not (16 <= args.pids_limit <= 4096):
        raise LaunchError("pids_limit out of range")
    _parse_memory(args.memory)
    _parse_cpus(args.cpus)
    for label, path in (
        ("artifacts", args.artifacts_dir),
        ("models", args.models_dir),
        ("socket dir", args.socket_dir),
        ("jobs", args.jobs_dir),
        ("cache", args.cache_dir),
    ):
        if not Path(path).is_absolute():
            raise LaunchError(f"{label} dir must be absolute: {path}")
        # --mount is comma-separated key=value: a comma (or control
        # character) in a source path would inject extra mount
        # options such as dropping readonly. Reject, never escape.
        if any(ch in str(path) for ch in (",", "\n", "\r", "\x00")):
            raise LaunchError(
                f"{label} dir contains a comma/control character: {path!r}"
            )
    user = "0:0" if rootless else "10001:10001"
    digest = args.image.split("@", 1)[1]
    argv = [
        args.docker,
        "run",
        "--rm",
        "--name",
        args.name,
        "--network=none",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        f"--user={user}",
        f"--pids-limit={args.pids_limit}",
        f"--memory={args.memory}",
        # Swap disabled: memory-swap == memory (U2.1b observed the
        # rootless default MemorySwap=2*Memory on the built
        # container; the host has no swap, so pin it off).
        f"--memory-swap={args.memory}",
        f"--cpus={args.cpus}",
        "--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=128m",
        "--mount",
        f"type=bind,src={args.artifacts_dir},dst=/docstore/artifacts,readonly",
        "--mount",
        f"type=bind,src={args.models_dir},dst=/docstore/models,readonly",
        "--mount",
        f"type=bind,src={args.socket_dir},dst=/run/worker-sock",
        "--mount",
        f"type=bind,src={args.jobs_dir},dst=/docstore/jobs",
        "--mount",
        f"type=bind,src={args.cache_dir},dst=/docstore/cache",
        "--env",
        f"REMOTE_MCP_PROFILE={args.profile}",
        "--env",
        f"REMOTE_MCP_HEAVY_SLOTS={args.heavy_slots}",
        "--env",
        f"REMOTE_MCP_LIGHT_SLOTS={args.light_slots}",
        "--env",
        "REMOTE_MCP_REQUIRE_MODELS=1",
        "--env",
        f"REMOTE_MCP_IMAGE_DIGEST={digest}",
        args.image,
    ]
    return argv


def docker_rootless(docker: str) -> bool:
    try:
        out = subprocess.run(
            [docker, "info", "--format", "{{json .SecurityOptions}}"],
            capture_output=True,
            text=True,
            timeout=15,
            check=True,
        ).stdout
        options = json.loads(out)
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        raise LaunchError(f"cannot query docker info: {exc}") from exc
    return any("rootless" in str(opt) for opt in options or [])


def _parse_memory(value: str) -> int:
    m = re.fullmatch(r"([0-9]+)([bkmg]?)", str(value).strip().lower())
    if not m or int(m.group(1)) <= 0:
        raise LaunchError(f"invalid memory limit: {value!r}")
    mult = {"": 1, "b": 1, "k": 1024, "m": 1024**2, "g": 1024**3}[m.group(2)]
    return int(m.group(1)) * mult


def _parse_cpus(value: str) -> int:
    """CPU limit as NanoCpus (docker inspect HostConfig.NanoCpus)."""
    try:
        cpus = float(value)
    except (TypeError, ValueError) as exc:
        raise LaunchError(f"invalid cpus limit: {value!r}") from exc
    if not (0 < cpus <= 64):
        raise LaunchError(f"cpus limit out of range: {value!r}")
    return int(round(cpus * 1_000_000_000))


def _expected_mounts(args: argparse.Namespace) -> dict[str, tuple[str, bool]]:
    return {
        "/docstore/artifacts": (args.artifacts_dir, False),
        "/docstore/models": (args.models_dir, False),
        "/run/worker-sock": (args.socket_dir, True),
        "/docstore/jobs": (args.jobs_dir, True),
        "/docstore/cache": (args.cache_dir, True),
    }


def _expected_env(args: argparse.Namespace) -> dict[str, str]:
    return {
        "REMOTE_MCP_PROFILE": args.profile,
        "REMOTE_MCP_HEAVY_SLOTS": str(args.heavy_slots),
        "REMOTE_MCP_LIGHT_SLOTS": str(args.light_slots),
        "REMOTE_MCP_REQUIRE_MODELS": "1",
        "REMOTE_MCP_IMAGE_DIGEST": args.image.split("@", 1)[1],
    }


def check_inspect(
    inspect: dict[str, Any],
    args: argparse.Namespace | None = None,
    *,
    rootless: bool = True,
) -> list[str]:
    """Verify `docker inspect` output exactly against the launcher.

    Every invariant build_argv sets is asserted with its exact
    expected value (not merely presence): network, read-only rootfs,
    privileged, cap drop/add, security opts, user, pids/memory/cpu
    limits, tmpfs, the exact mount set with sources and RW flags
    (extra mounts, a docker.sock mount in either spelling, or a
    writable artifacts/models mount all fail), image-by-digest, and
    the REMOTE_MCP_* environment. Also asserted: the container is
    actually running (not stopped/paused/restarting/dead), Pid/Ipc/
    Userns modes are not host (or another container's), the image
    entrypoint is exactly the supervisor with no cmd override,
    GroupAdd and Sysctls are empty, and MaskedPaths is non-empty
    (an empty list means the default /proc masking was stripped).
    MemorySwap is pinned to Memory (swap disabled; U2.1b
    observed the rootless default of 2*Memory on the built
    container). When args is None the launcher defaults are
    assumed.
    """
    if args is None:
        args = _default_args()
    problems: list[str] = []
    host = inspect.get("HostConfig") or {}
    config = inspect.get("Config") or {}

    if inspect.get("Name") not in (args.name, f"/{args.name}"):
        problems.append(f"container name {inspect.get('Name')!r} != {args.name!r}")
    if config.get("Image") != args.image:
        problems.append(
            f"image {config.get('Image')!r} != expected digest reference"
        )
    if host.get("NetworkMode") != "none":
        problems.append("network mode is not none")
    if host.get("ReadonlyRootfs") is not True:
        problems.append("rootfs is not read-only")
    if host.get("Privileged"):
        problems.append("container is privileged")
    if list(host.get("CapDrop") or []) != ["ALL"]:
        problems.append(f"CapDrop {host.get('CapDrop')!r} != ['ALL']")
    if host.get("CapAdd"):
        problems.append(f"CapAdd must be empty, got {host.get('CapAdd')!r}")
    if list(host.get("SecurityOpt") or []) != ["no-new-privileges:true"]:
        problems.append(
            f"SecurityOpt {host.get('SecurityOpt')!r} != "
            "['no-new-privileges:true']"
        )
    expected_user = "0:0" if rootless else "10001:10001"
    if config.get("User") != expected_user:
        problems.append(
            f"container user {config.get('User')!r} != {expected_user!r}"
        )
    if host.get("PidsLimit") != args.pids_limit:
        problems.append(
            f"PidsLimit {host.get('PidsLimit')!r} != {args.pids_limit}"
        )
    try:
        expected_memory = _parse_memory(args.memory)
    except LaunchError:
        expected_memory = None
    if host.get("Memory") != expected_memory:
        problems.append(f"Memory {host.get('Memory')!r} != {expected_memory}")
    if host.get("MemorySwap") != expected_memory:
        problems.append(
            f"MemorySwap {host.get('MemorySwap')!r} != {expected_memory} (swap must be disabled)"
        )
    try:
        expected_nano = _parse_cpus(args.cpus)
    except LaunchError:
        expected_nano = None
    if host.get("NanoCpus") != expected_nano:
        problems.append(
            f"NanoCpus {host.get('NanoCpus')!r} != {expected_nano}"
        )
    tmpfs = host.get("Tmpfs") or {}
    if set(tmpfs) != {"/tmp"}:
        problems.append(f"Tmpfs mounts {sorted(tmpfs)} != ['/tmp']")
    else:
        opts = set(str(tmpfs["/tmp"]).split(","))
        # Docker may normalize size=128m to size=131072k in inspect.
        if opts not in (
            {"rw", "noexec", "nosuid", "nodev", "size=128m"},
            {"rw", "noexec", "nosuid", "nodev", "size=131072k"},
        ):
            problems.append(f"/tmp tmpfs options {sorted(opts)} unexpected")
    if host.get("Devices") or host.get("DeviceRequests"):
        problems.append("device access must be empty")
    if host.get("Binds"):
        problems.append("legacy Binds must be empty; mounts are explicit")
    state = inspect.get("State") or {}
    if state.get("Running") is not True or state.get("Status") != "running":
        problems.append(
            f"container is not running: Status={state.get('Status')!r} "
            f"Running={state.get('Running')!r}"
        )
    for flag in ("Paused", "Restarting", "Dead"):
        if state.get(flag):
            problems.append(f"container state {flag} must be false")
    for field in ("PidMode", "IpcMode", "UsernsMode"):
        mode = str(host.get(field) or "")
        if mode == "host" or mode.startswith("container:"):
            problems.append(f"{field} {mode!r} shares a host/container namespace")
    if list(config.get("Entrypoint") or []) != [
        "python3", "/opt/remote-mcp/worker/supervisor.py"
    ]:
        problems.append(
            f"Entrypoint {config.get('Entrypoint')!r} != supervisor entrypoint"
        )
    if config.get("Cmd"):
        problems.append(f"Cmd override must be empty, got {config.get('Cmd')!r}")
    if host.get("GroupAdd"):
        problems.append(f"GroupAdd must be empty, got {host.get('GroupAdd')!r}")
    if host.get("Sysctls"):
        problems.append(f"Sysctls must be empty, got {host.get('Sysctls')!r}")
    if not host.get("MaskedPaths"):
        problems.append("MaskedPaths must be non-empty (default /proc masking)")

    mounts = inspect.get("Mounts") or []
    expected = _expected_mounts(args)
    seen: dict[str, dict[str, Any]] = {}
    for mount in mounts:
        dst = mount.get("Destination")
        src = mount.get("Source") or ""
        if dst in seen:
            problems.append(f"duplicate mount destination {dst}")
        seen[dst] = mount
        if dst in ("/var/run/docker.sock", "/run/docker.sock") or src in (
            "/var/run/docker.sock",
            "/run/docker.sock",
        ):
            problems.append("docker socket must never be mounted")
    if set(seen) != set(expected):
        problems.append(
            f"mount destinations {sorted(str(d) for d in seen)} != "
            f"{sorted(expected)}"
        )
    for dst, (src, rw) in expected.items():
        mount = seen.get(dst)
        if mount is None:
            continue
        if mount.get("Type") != "bind":
            problems.append(f"{dst} mount type {mount.get('Type')!r} != bind")
        if mount.get("Source") != src:
            problems.append(f"{dst} source {mount.get('Source')!r} != {src!r}")
        if mount.get("RW") is not rw:
            problems.append(f"{dst} RW {mount.get('RW')!r} != {rw}")

    env: dict[str, str] = {}
    for item in config.get("Env") or []:
        if "=" in str(item):
            key, value = str(item).split("=", 1)
            env[key] = value
    for key, value in _expected_env(args).items():
        if env.get(key) != value:
            problems.append(f"env {key}={env.get(key)!r} != {value!r}")
    for key in env:
        if key.startswith("REMOTE_MCP_") and key not in _expected_env(args):
            problems.append(f"unexpected env {key}")
    return problems


def _default_args() -> argparse.Namespace:
    home = Path.home()
    runtime = os.environ.get("XDG_RUNTIME_DIR") or f"/run/user/{os.getuid()}"
    return argparse.Namespace(
        image="remote-mcp-doc-worker@sha256:" + "0" * 64,
        name="remote-mcp-doc-worker",
        profile="vm-doc",
        heavy_slots=1,
        light_slots=2,
        memory="3584m",
        cpus="4",
        pids_limit=256,
        docker="docker",
        artifacts_dir=str(home / ".local/share/remote-mcp/docstore/artifacts"),
        models_dir=str(home / ".local/share/remote-mcp/docstore/models"),
        jobs_dir=str(home / ".local/share/remote-mcp/docstore/jobs"),
        cache_dir=str(home / ".local/share/remote-mcp/docstore/cache"),
        socket_dir=f"{runtime}/remote-mcp/worker-sock",
        allow_rootful_test=False,
    )


def prepare_host_dirs(args: argparse.Namespace) -> None:
    """Create/verify host dirs with exact permissions.

    Socket/jobs/cache are created 0700 and an existing dir with
    looser permissions is tightened (mkdir exist_ok alone would
    silently keep a pre-created 0755 socket dir). Symlinked dirs are
    refused: a mount source must be the directory it claims to be.
    Artifacts/models must already exist (fetch_models populates
    models; a missing mount source would be created root-owned by
    Docker with wrong ownership). Artifacts holds user documents, so
    it is tightened to 0700 like the other private dirs; models are
    pinned public artifacts and keep their existing mode.
    """
    for label, path in (
        ("artifacts", args.artifacts_dir),
        ("models", args.models_dir),
    ):
        target = Path(path)
        if target.is_symlink() or not target.is_dir():
            raise LaunchError(f"{label} dir missing or symlinked: {path}")
    artifacts = Path(args.artifacts_dir)
    os.chmod(artifacts, 0o700)
    mode = artifacts.stat().st_mode & 0o777
    if mode != 0o700:
        raise LaunchError(f"artifacts mode {oct(mode)} != 0o700: {args.artifacts_dir}")
    for label, path in (
        ("socket dir", args.socket_dir),
        ("jobs", args.jobs_dir),
        ("cache", args.cache_dir),
    ):
        target = Path(path)
        if target.is_symlink():
            raise LaunchError(f"{label} is a symlink: {path}")
        target.mkdir(parents=True, exist_ok=True, mode=0o700)
        if target.is_symlink() or not target.is_dir():
            raise LaunchError(f"{label} is not a directory: {path}")
        os.chmod(target, 0o700)
        mode = target.stat().st_mode & 0o777
        if mode != 0o700:
            raise LaunchError(f"{label} mode {oct(mode)} != 0o700: {path}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", required=True,
                        help="image by digest: remote-mcp-doc-worker@sha256:...")
    parser.add_argument("--name", default="remote-mcp-doc-worker")
    parser.add_argument("--profile", default="vm-doc")
    parser.add_argument("--heavy-slots", type=int, default=1)
    parser.add_argument("--light-slots", type=int, default=2)
    parser.add_argument("--memory", default="3584m")
    parser.add_argument("--cpus", default="4")
    parser.add_argument("--pids-limit", type=int, default=256)
    parser.add_argument("--docker", default="docker")
    home = Path.home()
    parser.add_argument("--artifacts-dir",
                        default=str(home / ".local/share/remote-mcp/docstore/artifacts"))
    parser.add_argument("--models-dir",
                        default=str(home / ".local/share/remote-mcp/docstore/models"))
    parser.add_argument("--jobs-dir",
                        default=str(home / ".local/share/remote-mcp/docstore/jobs"))
    parser.add_argument("--cache-dir",
                        default=str(home / ".local/share/remote-mcp/docstore/cache"))
    runtime = os.environ.get("XDG_RUNTIME_DIR") or f"/run/user/{os.getuid()}"
    parser.add_argument("--socket-dir",
                        default=f"{runtime}/remote-mcp/worker-sock")
    parser.add_argument("--allow-rootful-test", action="store_true",
                        help="throwaway rootful test only; forces non-root user")
    parser.add_argument("--print-argv", action="store_true")
    parser.add_argument("--check", metavar="CONTAINER",
                        help="verify a running container's inspect invariants")
    args = parser.parse_args(argv)

    try:
        if args.check:
            out = subprocess.run(
                [args.docker, "inspect", args.check],
                capture_output=True, text=True, timeout=15, check=True,
            ).stdout
            rootless = (
                False if args.allow_rootful_test
                else docker_rootless(args.docker)
            )
            problems = check_inspect(
                json.loads(out)[0], args, rootless=rootless
            )
            if problems:
                print("\n".join(problems), file=sys.stderr)
                return 1
            print(f"container invariants OK: {args.check}")
            return 0
        if args.print_argv:
            # Assume the production rootless shape for display/tests.
            print(json.dumps(build_argv(args, rootless=True)))
            return 0
        rootless = docker_rootless(args.docker)
        if not rootless and not args.allow_rootful_test:
            raise LaunchError(
                "docker daemon is not rootless; refusing to run the "
                "document worker (provision rootless Docker first, "
                "Ansible play-01 in U2.1b)"
            )
        prepare_host_dirs(args)
        argv_out = build_argv(args, rootless=rootless)
    except LaunchError as exc:
        print(f"run_worker: {exc}", file=sys.stderr)
        return 1
    # Replace this process so systemd supervises docker directly.
    os.execvp(argv_out[0], argv_out)
    return 1  # pragma: no cover


if __name__ == "__main__":
    raise SystemExit(main())
