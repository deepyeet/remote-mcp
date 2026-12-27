#!/usr/bin/env python3
"""Document worker supervisor (U2.1a, plan v2.1 section 5).

Runs inside the rootless Docker worker container as the container's
main process. Speaks proto v1 length-prefixed JSON frames on a Unix
domain socket bind-mounted from the host ($XDG_RUNTIME_DIR/remote-mcp/
worker-sock/doc-worker.sock, 0600 inside a 0700 dir); the Go control
plane never touches the Docker socket and this process never sees MCP
tokens, config.json, or host paths outside the mounted docstore dirs.

Per request it spawns one child process (own session/process group) so
secrets, parser crashes, and cancel killpg are contained to a single
job; the child is recycled at every job boundary by construction.
Secrets arrive inside the UDS request frame, are written to an
anonymous os.pipe() whose read FD is inherited only by that child
(env REMOTE_MCP_SECRET_FD), and are zeroed/dropped in the supervisor
immediately after the bounded full write. The request frame's secrets
entry is dropped as soon as it is copied out. Zero .pw files ever
touch disk.

Admission: the Go host side owns the queue (per-principal fair queues
in internal/worker/pool.go). This supervisor never queues: it enforces
only the hard slot caps (light/heavy) and fails fast with queue_full
before any accepted frame when no slot is immediately free, so a
misbehaving or duplicated host can never oversubscribe the container
or build a second, invisible queue inside it.

C-A1 gate: every request frame passes proto.validate_frame (which
includes validate_worker_args) AND full bundled JSON Schema 2020-12
validation of args against schemas/v1/bundled/<tool>.input.schema.json
before a child is spawned. If jsonschema or any bundled schema is
missing the supervisor refuses to start (fail closed), never degrades
to denylist-only gating.

Runtime container flags (--network=none, --read-only, --cap-drop=ALL,
--security-opt=no-new-privileges, tmpfs /tmp, RO artifacts/models
mounts, rootless --user 0:0) are enforced host-side by
deploy/doc-worker/run_worker.py; this process additionally drops to a
writable-dir allowlist check at startup and never writes outside
jobs/cache/socket dirs.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import re
import resource
import select
import shutil
import signal
import socket
import stat as stat_mod
import subprocess
import struct
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))
if str(_HERE.parent) not in sys.path:
    sys.path.insert(0, str(_HERE.parent))

try:
    from worker import proto, registry
except ImportError:  # flat layout (repo checkout)
    import proto  # type: ignore[no-redef]
    import registry  # type: ignore[no-redef]

SECRET_FD_ENV = "REMOTE_MCP_SECRET_FD"
_IMAGE_DIGEST_RE = re.compile(r"\Asha256:[0-9a-f]{64}\Z")
# A child result line carries at most MAX_RESPONSE_DATA_BYTES of data
# plus produced-file metadata; cap the raw line at the wire frame cap
# so a runaway child cannot grow supervisor memory without bound.
MAX_CHILD_LINE_BYTES = proto.MAX_FRAME_BYTES
# proto caps secrets at 16 entries x 512 codepoints; JSON-escaped that
# is well under 64 KiB. 128 KiB is a hard ceiling, never a target.
MAX_SECRET_PAYLOAD_BYTES = 128 * 1024
MAX_CHILD_REQUEST_BYTES = 2 * 1024 * 1024


class OpError(Exception):
    """Structured op failure; error_code must be a frozen v1 code."""

    def __init__(
        self,
        error_code: str,
        message: str,
        *,
        hint: str | None = None,
        retry_after_ms: int | None = None,
    ) -> None:
        if not proto.is_valid_error_code(error_code):
            raise ValueError(f"invalid error_code: {error_code!r}")
        super().__init__(message)
        self.error_code = error_code
        self.message = message[:1024]
        self.hint = hint[:512] if hint else None
        self.retry_after_ms = retry_after_ms

    def structured(self) -> dict[str, Any]:
        out: dict[str, Any] = {"error_code": self.error_code, "error": self.message}
        if self.hint:
            out["hint"] = self.hint
        if self.retry_after_ms is not None:
            out["retry_after_ms"] = self.retry_after_ms
        return out


@dataclass
class OpContext:
    tool: str
    args: dict[str, Any]
    secrets: dict[str, str]
    staging_dir: Path
    tmp_dir: Path
    artifacts_dir: Path
    models_dir: Path
    cache_dir: Path
    deadline_ms: int
    _progress: Callable[[int, int, str], None] = field(repr=False)
    # Go-computed per-principal hash from the request frame (U3.4).
    # Empty when the frame carried none; principal-scoped ops
    # (corpus ingest/search) must fail closed on empty/malformed
    # rather than falling back to a shared index.
    principal_hash: str = ""
    # Host-supplied current grant set for corpus reconcile
    # (U3.4 B1). None = host supplied none (blob fallback);
    # a list (possibly empty) is authoritative unless
    # truncated at the frame cap.
    corpus_grants: list[str] | None = None
    corpus_grants_truncated: bool = False

    def progress(self, done: int, total: int, stage: str) -> None:
        self._progress(int(done), int(total), str(stage)[:64])


@dataclass
class SupervisorConfig:
    socket_path: Path
    profile: str = "vm-doc"
    heavy_slots: int = 1
    light_slots: int = 2
    # The host owns the queue; the supervisor must not queue. Kept as a
    # field only so a stale config that asks for queueing fails loudly.
    max_queue: int = 0
    models_dir: Path = Path("/docstore/models")
    manifest_path: Path = Path(
        "/opt/remote-mcp/deploy/doc-worker/models/MANIFEST.sha256"
    )
    artifacts_dir: Path = Path("/docstore/artifacts")
    jobs_dir: Path = Path("/docstore/jobs")
    cache_dir: Path = Path("/docstore/cache")
    schemas_dir: Path = Path("/opt/remote-mcp/schemas/v1/bundled")
    ops_dir: Path = Path("/opt/remote-mcp/worker/ops")
    heartbeat_sec: float = float(proto.HEARTBEAT_INTERVAL_SEC)
    pre_cancel_ttl_sec: float = 60.0
    cancel_grace_sec: float = 3.0
    max_connections: int = 32
    connection_read_timeout_sec: float = 10.0
    hello_cache_ttl_sec: float = 30.0
    require_models: bool = False
    image_digest: str | None = None
    worker_version: str = registry.WORKER_VERSION
    # Test hooks: override capability probe dirs (traineddata gate).
    tessdata_dir: Path = Path("/usr/share/tesseract-ocr/5/tessdata")
    traineddata_copyright: Path = Path("/usr/share/doc/tesseract-ocr-eng/copyright")

    def validate(self) -> None:
        if self.profile not in ("vm-doc", "pi-doc"):
            raise registry.RegistryError(f"invalid profile: {self.profile!r}")
        if not (1 <= self.heavy_slots <= 4):
            raise registry.RegistryError("heavy_slots out of range 1..4")
        if not (1 <= self.light_slots <= 8):
            raise registry.RegistryError("light_slots out of range 1..8")
        if self.max_queue != 0:
            raise registry.RegistryError(
                "max_queue must be 0: the host owns the queue and the "
                "supervisor fails fast with queue_full"
            )
        if not (1 <= self.max_connections <= 256):
            raise registry.RegistryError("max_connections out of range 1..256")
        if not (0 < self.connection_read_timeout_sec <= 60):
            raise registry.RegistryError("connection_read_timeout_sec out of range")
        if not (0 <= self.hello_cache_ttl_sec <= 300):
            raise registry.RegistryError("hello_cache_ttl_sec out of range")
        if self.image_digest is not None and not _IMAGE_DIGEST_RE.match(
            self.image_digest
        ):
            raise registry.RegistryError("image_digest must be sha256:<64 hex>")


class SchemaGate:
    """Bundled JSON Schema 2020-12 args validation (C-A1)."""

    def __init__(self, schemas_dir: Path) -> None:
        try:
            from jsonschema import Draft202012Validator
        except ImportError as exc:
            raise registry.RegistryError(
                "jsonschema is required for the C-A1 schema gate; "
                "refusing to start without it"
            ) from exc
        self._validators: dict[str, Any] = {}
        for tool in sorted(proto.WORKER_TOOL_NAMES):
            path = schemas_dir / f"{tool}.input.schema.json"
            if not path.is_file():
                raise registry.RegistryError(f"bundled schema missing: {path.name}")
            try:
                schema = json.loads(path.read_text(encoding="utf-8"))
                Draft202012Validator.check_schema(schema)
            except Exception as exc:
                raise registry.RegistryError(
                    f"bundled schema invalid: {path.name}: {exc}"
                ) from exc
            self._validators[tool] = Draft202012Validator(schema)

    def validate_args(self, tool: str, args: dict[str, Any]) -> None:
        validator = self._validators.get(tool)
        if validator is None:
            raise OpError("validation_failed", f"no schema for tool {tool}")
        errors = sorted(validator.iter_errors(args), key=lambda e: list(e.path))
        if errors:
            # Never echo arg values (C-A2): report only the schema path.
            first = errors[0]
            where = ".".join(str(p) for p in first.path) or "<root>"
            raise OpError(
                "validation_failed",
                f"args failed schema validation at {where}",
                hint="Fix arguments to match the tool input schema.",
            )


class _SlotPool:
    """Hard slot cap, fail-fast: the host owns the queue.

    There is deliberately no waiter queue here. The previous FIFO
    waiter design had a grant/cancel race (a waiter granted a slot
    concurrently with cancel/timeout returned without handing the
    slot onward, leaking it for the life of the process); removing
    supervisor-side queueing removes that race class entirely and
    matches the contract that queueing/fairness is host-side. A
    request that finds no free slot gets queue_full immediately and
    the host decides whether to retry, queue, or shed it.
    """

    def __init__(self, capacity: int) -> None:
        self.capacity = capacity
        self.busy = 0
        self._lock = threading.Lock()

    @property
    def queue_depth(self) -> int:
        return 0

    def acquire(
        self, deadline: float, cancelled: threading.Event
    ) -> str:
        """Try-acquire only: 'acquired', 'queue_full', 'cancelled',
        or 'timeout'. Never blocks, never queues."""
        if cancelled.is_set():
            return "cancelled"
        if deadline - time.monotonic() <= 0:
            return "timeout"
        with self._lock:
            # Recheck under the lock so a cancel that landed while
            # contending for the lock cannot be granted a slot it
            # will immediately abandon without releasing.
            if cancelled.is_set():
                return "cancelled"
            if deadline - time.monotonic() <= 0:
                return "timeout"
            if self.busy >= self.capacity:
                return "queue_full"
            self.busy += 1
            return "acquired"

    def release(self) -> None:
        with self._lock:
            if self.busy > 0:
                self.busy -= 1


def _abort_error(
    active: "_Active", deadline: float
) -> OpError | None:
    """Cancel/deadline recheck used before spawn and before secrets."""
    if active.cancelled.is_set():
        return OpError("cancelled", "request cancelled")
    if deadline - time.monotonic() <= 0:
        return OpError("timeout", "operation deadline exceeded")
    return None


def _write_all_bounded(
    fd: int,
    payload: bytes | bytearray,
    *,
    deadline: float,
    cancelled: threading.Event,
) -> None:
    """Write every byte to a pipe FD, bounded by deadline/cancel.

    The FD is switched to non-blocking and driven with select(), so a
    child that is not reading (or a payload larger than the pipe
    buffer) can never deadlock the supervisor thread, and a partial
    os.write() is always resumed until the payload is complete.
    Raises OpError('cancelled'/'timeout') or OSError.
    """
    os.set_blocking(fd, False)
    view = memoryview(payload)
    while view:
        err = None
        if cancelled.is_set():
            err = OpError("cancelled", "request cancelled")
        elif deadline - time.monotonic() <= 0:
            err = OpError("timeout", "operation deadline exceeded")
        if err is not None:
            raise err
        remaining = deadline - time.monotonic()
        _, writable, _ = select.select(
            [], [fd], [], min(0.05, max(0.0, remaining))
        )
        if not writable:
            continue
        try:
            written = os.write(fd, view)
        except BlockingIOError:
            continue
        if written <= 0:
            raise OSError("pipe write returned no progress")
        view = view[written:]


@dataclass
class _Active:
    request_id: str
    slot: str
    cancelled: threading.Event = field(default_factory=threading.Event)
    proc: subprocess.Popen | None = None
    accepted: bool = False


def _rss_bytes() -> int:
    try:
        for line in Path("/proc/self/status").read_text().splitlines():
            if line.startswith("VmRSS:"):
                return int(line.split()[1]) * 1024
    except (OSError, ValueError, IndexError):
        pass
    return 0


def _log(event: str, **fields: Any) -> None:
    # error_code/request_id only; never args, secrets, or host paths.
    safe = {k: v for k, v in fields.items() if k in ("request_id", "error_code", "tool", "slot")}
    print(json.dumps({"event": event, **safe}), file=sys.stderr, flush=True)


class Supervisor:
    def __init__(self, cfg: SupervisorConfig) -> None:
        cfg.validate()
        self.cfg = cfg
        self.ops = registry.discover_ops(cfg.ops_dir)
        self.schema_gate = SchemaGate(cfg.schemas_dir)
        if not cfg.manifest_path.is_file():
            raise registry.RegistryError("model manifest missing; refusing to start")
        self.manifest = registry.parse_manifest(
            cfg.manifest_path.read_text(encoding="utf-8")
        )
        missing = [f for f in registry.MODEL_CAPABILITIES if f not in self.manifest]
        if missing:
            raise registry.RegistryError(
                f"manifest missing capability models: {sorted(missing)}"
            )
        if not cfg.models_dir.is_dir():
            raise registry.RegistryError("models dir missing; refusing to start")
        self.capabilities = self._probe()
        if cfg.require_models and not self.capabilities.models_verified:
            raise registry.RegistryError(
                "require_models set but not all models verified; "
                "run fetch_models and restart"
            )
        self.pools = {
            "light": _SlotPool(cfg.light_slots),
            "heavy": _SlotPool(cfg.heavy_slots),
        }
        self._lock = threading.Lock()
        self._active: dict[str, _Active] = {}
        self._active_jobs: set[str] = set()
        self._pre_cancelled: dict[str, float] = {}
        self._started = time.monotonic()
        self._server: socket.socket | None = None
        self._stopping = threading.Event()
        self._conn_sem = threading.BoundedSemaphore(cfg.max_connections)
        self._cap_lock = threading.Lock()
        self._cap_at = time.monotonic()

    def _probe(self) -> registry.Capabilities:
        rapidocr_dir = None
        spec = importlib.util.find_spec("rapidocr")
        if spec is not None and spec.submodule_search_locations:
            rapidocr_dir = Path(list(spec.submodule_search_locations)[0])
        return registry.probe_capabilities(
            models_dir=self.cfg.models_dir,
            manifest=self.manifest,
            tessdata_dir=self.cfg.tessdata_dir,
            traineddata_copyright=self.cfg.traineddata_copyright,
            rapidocr_pkg_dir=rapidocr_dir,
        )

    def _probe_cached(self) -> registry.Capabilities:
        """Capability probe with a TTL cache.

        Probing hashes every model file and import/version-checks
        every engine; doing that on every hello let a chatty or
        hostile host burn supervisor CPU. Within the TTL the cached
        result is served; after it, exactly one thread re-probes
        (the lock serializes would-be stampedes) so a fixed models
        mount is still picked up without a restart.
        """
        with self._cap_lock:
            age = time.monotonic() - self._cap_at
            if age < self.cfg.hello_cache_ttl_sec:
                return self.capabilities
            self.capabilities = self._probe()
            self._cap_at = time.monotonic()
            return self.capabilities

    # -- lifecycle -----------------------------------------------------
    def bind(self) -> socket.socket:
        path = self.cfg.socket_path
        if path.parent.is_symlink():
            raise registry.RegistryError("worker socket dir is a symlink")
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if path.parent.is_symlink() or not path.parent.is_dir():
            raise registry.RegistryError("worker socket dir is not a directory")
        os.chmod(path.parent, 0o700)
        mode = stat_mod.S_IMODE(path.parent.stat().st_mode)
        if mode != 0o700:
            raise registry.RegistryError(
                f"worker socket dir mode {oct(mode)} != 0o700"
            )
        if path.is_symlink():
            # Never follow a planted symlink to probe/unlink a target.
            path.unlink()
        elif path.exists():
            if not stat_mod.S_ISSOCK(path.stat().st_mode):
                raise registry.RegistryError(
                    "worker socket path exists and is not a socket"
                )
            # Reclaim only a stale socket nobody answers on.
            probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            probe.settimeout(0.5)
            try:
                probe.connect(str(path))
            except OSError:
                path.unlink()
            else:
                probe.close()
                raise registry.RegistryError("worker socket already in use")
            finally:
                probe.close()
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        server.bind(str(path))
        os.chmod(path, 0o600)
        server.listen(64)
        server.settimeout(0.5)
        self._server = server
        return server

    def serve_forever(self) -> None:
        server = self.bind()
        _log("listening", slot=self.cfg.profile)
        try:
            while not self._stopping.is_set():
                try:
                    conn, _ = server.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                if not self._conn_sem.acquire(blocking=False):
                    # Thread cap: shed excess connections immediately
                    # instead of spawning unbounded handler threads.
                    _log("connection_shed", error_code="queue_full")
                    try:
                        conn.close()
                    except OSError:
                        pass
                    continue
                thread = threading.Thread(
                    target=self._handle_conn_capped, args=(conn,), daemon=True
                )
                thread.start()
        finally:
            self.shutdown()

    def shutdown(self) -> None:
        self._stopping.set()
        with self._lock:
            actives = list(self._active.values())
        for active in actives:
            active.cancelled.set()
            self._kill_child(active)
        if self._server is not None:
            try:
                self._server.close()
            except OSError:
                pass
            self._server = None
        try:
            self.cfg.socket_path.unlink()
        except OSError:
            pass

    # -- connection handling -------------------------------------------
    def _handle_conn_capped(self, conn: socket.socket) -> None:
        try:
            self._handle_conn(conn)
        finally:
            self._conn_sem.release()

    def _read_frame_deadline(
        self, conn: socket.socket
    ) -> dict[str, Any] | None:
        """Read one frame under a total (not per-recv) deadline.

        A peer trickling one byte at a time cannot hold a handler
        thread past connection_read_timeout_sec. Reads exactly the
        header/body bytes, never over-reading into a next frame.
        """
        deadline = time.monotonic() + self.cfg.connection_read_timeout_sec

        def read_exact(n: int, *, allow_eof: bool = False) -> bytes:
            chunks: list[bytes] = []
            remaining = n
            while remaining > 0:
                wait = deadline - time.monotonic()
                if wait <= 0:
                    raise TimeoutError("connection read deadline exceeded")
                readable, _, _ = select.select([conn], [], [], wait)
                if not readable:
                    raise TimeoutError("connection read deadline exceeded")
                chunk = conn.recv(remaining)
                if not chunk:
                    if allow_eof and not chunks:
                        return b""
                    raise EOFError("truncated frame")
                chunks.append(chunk)
                remaining -= len(chunk)
            return b"".join(chunks)

        header = read_exact(4, allow_eof=True)
        if header == b"":
            return None
        (length,) = struct.unpack(">I", header)
        if length == 0:
            raise proto.FrameEmptyError("frame length is zero")
        if length > proto.MAX_FRAME_BYTES:
            raise proto.FrameTooLargeError(
                f"header declares {length} > {proto.MAX_FRAME_BYTES}"
            )
        return proto.decode_frame(read_exact(length))

    def _handle_conn(self, conn: socket.socket) -> None:
        stream = None
        try:
            frame = self._read_frame_deadline(conn)
            if frame is None:
                return
            # Frame is in; the request deadline (not the read
            # timeout) governs the rest of this connection.
            conn.settimeout(None)
            stream = conn.makefile("rwb", buffering=0)
            ftype = frame["type"]
            if ftype == "hello":
                self._send(stream, self._hello_ack())
            elif ftype == "health":
                self._send(stream, self._health_ack())
            elif ftype == "cancel":
                self.cancel(frame["request_id"])
            elif ftype == "request":
                self._handle_request(stream, frame)
            else:
                _log("unexpected_frame", error_code="validation_failed")
        except (proto.ProtocolError, EOFError, OSError) as exc:
            _log("connection_error", error_code=type(exc).__name__)
        finally:
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass
            try:
                conn.close()
            except OSError:
                pass

    @staticmethod
    def _send(stream: Any, frame: dict[str, Any]) -> None:
        proto.write_frame(stream, frame)
        stream.flush()

    def _hello_ack(self) -> dict[str, Any]:
        # TTL-cached probe: a fixed models mount is picked up within
        # hello_cache_ttl_sec, but hello spam cannot force re-hashing
        # every model on every connection.
        self._probe_cached()
        ack: dict[str, Any] = {
            "proto": proto.PROTO_VERSION,
            "type": "hello_ack",
            "worker_version": self.cfg.worker_version,
            "deployment_profile": self.cfg.profile,
            "arch": registry.host_arch(),
            "heavy_slots": self.cfg.heavy_slots,
            "light_slots": self.cfg.light_slots,
            "engines": self.capabilities.engines,
            "models": [m.capability() for m in self.capabilities.models],
            "warnings": self.capabilities.warnings,
        }
        if self.cfg.image_digest:
            ack["image_digest"] = self.cfg.image_digest
        proto.validate_frame(ack)
        return ack

    def _health_ack(self) -> dict[str, Any]:
        light, heavy = self.pools["light"], self.pools["heavy"]
        ack = {
            "proto": proto.PROTO_VERSION,
            "type": "health_ack",
            "ok": True,
            "heavy_busy": heavy.busy,
            "heavy_slots": self.cfg.heavy_slots,
            "light_busy": light.busy,
            "light_slots": self.cfg.light_slots,
            "queue_depth": light.queue_depth + heavy.queue_depth,
            "uptime_s": int(time.monotonic() - self._started),
            "rss_bytes": _rss_bytes(),
            "warnings": self.capabilities.warnings,
        }
        proto.validate_frame(ack)
        return ack

    def cancel(self, request_id: str) -> None:
        now = time.monotonic()
        with self._lock:
            # Prune expired pre-cancels on every cancel (bounded map).
            expired = [
                rid
                for rid, exp in self._pre_cancelled.items()
                if exp <= now
            ]
            for rid in expired:
                del self._pre_cancelled[rid]
            active = self._active.get(request_id)
            if active is None:
                if len(self._pre_cancelled) < 4096:
                    self._pre_cancelled[request_id] = (
                        now + self.cfg.pre_cancel_ttl_sec
                    )
                return
        active.cancelled.set()
        self._kill_child(active)

    def _kill_child(self, active: _Active) -> None:
        proc = active.proc
        if proc is None or proc.poll() is not None:
            return
        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except (ProcessLookupError, PermissionError, OSError):
            return

        def _escalate() -> None:
            try:
                proc.wait(timeout=self.cfg.cancel_grace_sec)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except OSError:
                    pass

        threading.Thread(target=_escalate, daemon=True).start()

    # -- request execution ----------------------------------------------
    def _error_response(
        self, request_id: str, err: OpError
    ) -> dict[str, Any]:
        frame = {
            "proto": proto.PROTO_VERSION,
            "type": "response",
            "request_id": request_id,
            "ok": False,
            "error": err.structured(),
        }
        proto.validate_frame(frame)
        return frame

    def _handle_request(self, stream: Any, frame: dict[str, Any]) -> None:
        request_id = frame["request_id"]
        tool = frame["tool"]
        slot = frame["slot"]
        # Drop secrets from the frame immediately: the frame dict
        # outlives dispatch (logs, tracebacks, retries must never
        # carry secret values), only this local copy may.
        secrets: dict[str, str] = dict(frame.pop("secrets", None) or {})
        job_key = frame.get("job_id") or request_id
        started = time.monotonic()
        deadline = started + frame["deadline_ms"] / 1000.0

        def fail(err: OpError) -> None:
            _log("request_failed", request_id=request_id, tool=tool,
                 error_code=err.error_code)
            try:
                self._send(stream, self._error_response(request_id, err))
            except OSError:
                pass

        # C-A1: bundled schema gate before anything spawns.
        try:
            self.schema_gate.validate_args(tool, frame["args"])
        except OpError as err:
            secrets.clear()
            fail(err)
            return

        with self._lock:
            pre_exp = self._pre_cancelled.pop(request_id, None)
            duplicate = (
                request_id in self._active or job_key in self._active_jobs
            )
            active = _Active(request_id=request_id, slot=slot)
            if not duplicate:
                self._active[request_id] = active
                self._active_jobs.add(job_key)
        if duplicate:
            secrets.clear()
            fail(
                OpError(
                    "validation_failed", "duplicate request_id or job_id"
                )
            )
            return
        try:
            if pre_exp is not None and pre_exp > time.monotonic():
                fail(OpError("cancelled", "request was cancelled before dispatch"))
                return
            op = self.ops.get(tool)
            if op is None:
                fail(
                    OpError(
                        "missing_dependency",
                        f"tool {tool} is not implemented in this worker image",
                        hint="Check document_capabilities for available engines.",
                    )
                )
                return
            # Registry slot assertion: the frame slot, the op's
            # declared slot, and the canonical slot for the tool must
            # all agree, even though proto/registry each check a pair.
            if (
                op.tool != tool
                or op.slot != slot
                or slot != registry.expected_slot(tool)
            ):
                fail(
                    OpError(
                        "validation_failed",
                        "tool/slot mismatch for registered op",
                    )
                )
                return
            outcome = self.pools[slot].acquire(deadline, active.cancelled)
            if outcome == "queue_full":
                fail(
                    OpError(
                        "queue_full",
                        "no worker slot free; host owns queueing",
                        retry_after_ms=5000,
                    )
                )
                return
            if outcome == "cancelled":
                fail(OpError("cancelled", "request cancelled before dispatch"))
                return
            if outcome == "timeout":
                fail(OpError("timeout", "deadline exceeded before dispatch"))
                return
            try:
                self._execute(stream, frame, op, active, secrets, deadline, started)
            finally:
                self.pools[slot].release()
        finally:
            secrets.clear()
            with self._lock:
                self._active.pop(request_id, None)
                self._active_jobs.discard(job_key)

    def _prepare_job_dirs(self, job_key: str) -> tuple[Path, Path]:
        """Fresh staging/tmp dirs for one job.

        Stale contents from a previous attempt with the same job key
        are removed without following symlinks (a planted symlink is
        unlinked, never traversed), and a symlinked job/staging/tmp
        dir fails closed instead of redirecting worker output.
        """
        jobs_dir = self.cfg.jobs_dir
        if jobs_dir.is_symlink():
            raise OpError("worker_crashed", "jobs dir is a symlink")
        jobs_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        job_dir = jobs_dir / job_key
        if job_dir.is_symlink():
            raise OpError("worker_crashed", "job dir is a symlink")
        job_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        if not job_dir.is_dir():
            raise OpError("worker_crashed", "job dir is not a directory")
        os.chmod(job_dir, 0o700)
        prepared: list[Path] = []
        for name in ("staging", "tmp"):
            target = job_dir / name
            if target.is_symlink():
                raise OpError(
                    "worker_crashed", f"{name} dir is a symlink"
                )
            if target.exists() and not target.is_dir():
                raise OpError(
                    "worker_crashed", f"{name} path is not a directory"
                )
            target.mkdir(parents=True, exist_ok=True, mode=0o700)
            for entry in list(target.iterdir()):
                if entry.is_symlink() or not entry.is_dir():
                    entry.unlink()
                else:
                    shutil.rmtree(entry)
            os.chmod(target, 0o700)
            prepared.append(target)
        return prepared[0], prepared[1]

    def _reap(self, proc: subprocess.Popen) -> None:
        """Bounded reap: SIGTERM grace, then SIGKILL, never hang."""
        try:
            proc.wait(timeout=self.cfg.cancel_grace_sec + 2)
            return
        except subprocess.TimeoutExpired:
            pass
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            pass
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass

    def _execute(
        self,
        stream: Any,
        frame: dict[str, Any],
        op: registry.OpSpec,
        active: _Active,
        secrets: dict[str, str],
        deadline: float,
        started: float,
    ) -> None:
        request_id = frame["request_id"]
        tool = frame["tool"]
        slot = frame["slot"]
        job_key = frame.get("job_id") or request_id
        send_lock = threading.Lock()

        def send(frame_out: dict[str, Any]) -> None:
            with send_lock:
                self._send(stream, frame_out)

        def fail_early(err: OpError) -> None:
            secrets.clear()
            _log("request_failed", request_id=request_id, tool=tool,
                 error_code=err.error_code)
            try:
                send(self._error_response(request_id, err))
            except OSError:
                pass

        # Recheck cancel/deadline before doing any work for a request
        # that was cancelled while acquiring its slot.
        err = _abort_error(active, deadline)
        if err is not None:
            fail_early(err)
            return
        try:
            staging_dir, tmp_dir = self._prepare_job_dirs(job_key)
        except OpError as exc:
            fail_early(exc)
            return
        self.cfg.cache_dir.mkdir(parents=True, exist_ok=True, mode=0o700)

        child_req = {
            "tool": tool,
            "slot": slot,
            "module": op.module,
            "module_path": str(op.path),
            "args": frame["args"],
            "staging_dir": str(staging_dir),
            "tmp_dir": str(tmp_dir),
            "artifacts_dir": str(self.cfg.artifacts_dir),
            "models_dir": str(self.cfg.models_dir),
            "cache_dir": str(self.cfg.cache_dir),
            "deadline_ms": frame["deadline_ms"],
            "principal_hash": frame.get("principal_hash") or "",
            "corpus_grants": frame.get("corpus_grants"),
            "corpus_grants_truncated": bool(
                frame.get("corpus_grants_truncated")),
        }
        child_req_payload = json.dumps(child_req).encode("utf-8") + b"\n"
        if len(child_req_payload) > MAX_CHILD_REQUEST_BYTES:
            fail_early(
                OpError("validation_failed", "worker request too large")
            )
            return
        # Encode and bound the secret payload before spawn; the dict
        # is cleared as soon as the bytes exist.
        secret_payload = bytearray()
        if secrets:
            secret_payload = bytearray(
                json.dumps(secrets).encode("utf-8")
            )
            secrets.clear()
            if len(secret_payload) > MAX_SECRET_PAYLOAD_BYTES:
                for i in range(len(secret_payload)):
                    secret_payload[i] = 0
                fail_early(
                    OpError("validation_failed", "secret payload too large")
                )
                return

        env = {
            "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
            "LANG": "C.UTF-8",
            "HOME": str(self.cfg.cache_dir),
            "TMPDIR": str(tmp_dir),
            "XDG_CACHE_HOME": str(self.cfg.cache_dir),
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONNOUSERSITE": "1",
            "OMP_NUM_THREADS": "1",
            "OPENBLAS_NUM_THREADS": "1",
            "MKL_NUM_THREADS": "1",
            "NUMEXPR_NUM_THREADS": "1",
            "ORT_INTRA_OP_NUM_THREADS": "4" if slot == "heavy" else "2",
            "VIPS_CONCURRENCY": "2" if self.cfg.profile == "vm-doc" else "1",
            "HF_HUB_OFFLINE": "1",
            "TRANSFORMERS_OFFLINE": "1",
        }
        secret_r: int | None = None
        secret_w: int | None = None
        pass_fds: tuple[int, ...] = ()
        if secret_payload:
            secret_r, secret_w = os.pipe()
            env[SECRET_FD_ENV] = str(secret_r)
            pass_fds = (secret_r,)

        def _limits() -> None:
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
            resource.setrlimit(
                resource.RLIMIT_FSIZE, (1 << 30, 1 << 30)
            )
            resource.setrlimit(resource.RLIMIT_NOFILE, (256, 256))
            cpu = int(frame["deadline_ms"] / 1000) + 60
            resource.setrlimit(resource.RLIMIT_CPU, (cpu, cpu + 5))

        # Final pre-spawn recheck: a cancel/deadline that landed
        # during staging/env preparation must not spawn a child or
        # receive secrets.
        err = _abort_error(active, deadline)
        if err is not None:
            if secret_r is not None:
                os.close(secret_r)
            if secret_w is not None:
                os.close(secret_w)
            for i in range(len(secret_payload)):
                secret_payload[i] = 0
            fail_early(err)
            return
        try:
            proc = subprocess.Popen(
                [sys.executable, str(Path(__file__).resolve()), "--child"],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=None,
                env=env,
                pass_fds=pass_fds,
                start_new_session=True,
                preexec_fn=_limits,
            )
        except OSError:
            if secret_r is not None:
                os.close(secret_r)
            if secret_w is not None:
                os.close(secret_w)
            for i in range(len(secret_payload)):
                secret_payload[i] = 0
            fail_early(
                OpError("worker_crashed", "failed to spawn worker child")
            )
            return
        active.proc = proc
        if secret_r is not None:
            os.close(secret_r)
            secret_r = None

        # Deliver the child request first (the child reads it before
        # the secret FD), then the secret payload. Both writes are
        # bounded full writes driven by select(): a payload larger
        # than the pipe buffer cannot deadlock against a child that
        # is still reading its request line, which is exactly the
        # max-secret-payload case the old single os.write() wedged on.
        terminal = threading.Event()
        try:
            err = _abort_error(active, deadline)
            if err is not None:
                raise err
            assert proc.stdin is not None
            _write_all_bounded(
                proc.stdin.fileno(),
                child_req_payload,
                deadline=deadline,
                cancelled=active.cancelled,
            )
            proc.stdin.close()
            if secret_w is not None:
                # Recheck immediately before secrets cross the pipe.
                err = _abort_error(active, deadline)
                if err is not None:
                    raise err
                _write_all_bounded(
                    secret_w,
                    secret_payload,
                    deadline=deadline,
                    cancelled=active.cancelled,
                )
        except OpError as exc:
            self._kill_child(active)
            self._reap(proc)
            fail_early(exc)
            return
        except OSError:
            self._kill_child(active)
            self._reap(proc)
            fail_early(
                OpError("worker_crashed", "worker child I/O failed")
            )
            return
        finally:
            if secret_w is not None:
                try:
                    os.close(secret_w)
                except OSError:
                    pass
                secret_w = None
            for i in range(len(secret_payload)):
                secret_payload[i] = 0
            secrets.clear()

        # accepted only after child spawn + PGID recorded (cancel sync).
        active.accepted = True
        try:
            send(
                {
                    "proto": proto.PROTO_VERSION,
                    "type": "accepted",
                    "request_id": request_id,
                    "slot": slot,
                    "worker_pid": proc.pid,
                }
            )
        except OSError:
            self._kill_child(active)
            self._reap(proc)
            terminal.set()
            return
        if active.cancelled.is_set():
            self._kill_child(active)

        def heartbeat() -> None:
            while not terminal.wait(timeout=self.cfg.heartbeat_sec):
                try:
                    send(
                        {
                            "proto": proto.PROTO_VERSION,
                            "type": "heartbeat",
                            "request_id": request_id,
                            "ts_ms": int(time.time() * 1000),
                            "rss_bytes": _rss_bytes(),
                        }
                    )
                except OSError:
                    self._kill_child(active)
                    return

        hb = threading.Thread(target=heartbeat, daemon=True)
        hb.start()

        result: dict[str, Any] | None = None
        child_error: OpError | None = None
        progress_count = 0
        last_progress = 0.0

        def handle_msg(msg: Any) -> bool:
            """Process one child line; True when terminal."""
            nonlocal result, child_error, progress_count, last_progress
            kind = msg.get("kind") if isinstance(msg, dict) else None
            if kind == "progress":
                now = time.monotonic()
                done, total = msg.get("done"), msg.get("total")
                stage = msg.get("stage")
                if (
                    isinstance(done, int)
                    and not isinstance(done, bool)
                    and isinstance(total, int)
                    and not isinstance(total, bool)
                    and isinstance(stage, str)
                    and progress_count < proto.MAX_PROGRESS_FRAMES_PER_JOB
                    and (now - last_progress >= 0.5 or done == total)
                ):
                    progress_count += 1
                    last_progress = now
                    try:
                        send(
                            {
                                "proto": proto.PROTO_VERSION,
                                "type": "progress",
                                "request_id": request_id,
                                "done": done,
                                "total": total,
                                "stage": stage[:64],
                            }
                        )
                    except (OSError, proto.ProtocolError):
                        self._kill_child(active)
                        child_error = OpError(
                            "worker_crashed", "progress delivery failed"
                        )
                        return True
                return False
            if kind == "result":
                result = msg
                return True
            if kind == "error":
                code = msg.get("error_code")
                if not proto.is_valid_error_code(code):
                    code = "worker_crashed"
                child_error = OpError(
                    code,
                    str(msg.get("error") or "worker operation failed")[:1024],
                    hint=(str(msg["hint"])[:512] if msg.get("hint") else None),
                )
                return True
            self._kill_child(active)
            child_error = OpError(
                "worker_crashed", "worker child emitted invalid output"
            )
            return True

        # Poll the child stdout with select() against the deadline and
        # the cancel flag. A silent child (no output at all) must hit
        # the deadline and be killpg'd; the old blocking readline()
        # only checked the deadline after a line arrived, so a hung
        # op held its slot forever. Lines are capped: a child that
        # emits more than MAX_CHILD_LINE_BYTES without a newline is
        # killed instead of growing supervisor memory.
        try:
            assert proc.stdout is not None
            out_fd = proc.stdout.fileno()
            os.set_blocking(out_fd, False)
            buf = bytearray()
            hard_stop: float | None = None
            while True:
                now = time.monotonic()
                if child_error is None and result is None:
                    if active.cancelled.is_set():
                        child_error = OpError(
                            "cancelled", "request cancelled"
                        )
                        self._kill_child(active)
                        hard_stop = now + self.cfg.cancel_grace_sec + 5
                    elif now >= deadline:
                        child_error = OpError(
                            "timeout", "operation deadline exceeded"
                        )
                        self._kill_child(active)
                        hard_stop = now + self.cfg.cancel_grace_sec + 5
                if hard_stop is not None and now >= hard_stop:
                    if result is None:
                        try:
                            os.killpg(proc.pid, signal.SIGKILL)
                        except OSError:
                            pass
                    break
                wait_until = deadline
                if hard_stop is not None:
                    wait_until = hard_stop
                wait = min(0.05, max(0.0, wait_until - now))
                readable, _, _ = select.select([out_fd], [], [], wait)
                if not readable:
                    if proc.poll() is not None and not buf:
                        break
                    continue
                try:
                    chunk = os.read(out_fd, 65536)
                except BlockingIOError:
                    continue
                if not chunk:
                    break
                buf += chunk
                terminal_msg = False
                while True:
                    nl = buf.find(b"\n")
                    if nl < 0:
                        if len(buf) > MAX_CHILD_LINE_BYTES:
                            self._kill_child(active)
                            child_error = OpError(
                                "worker_crashed",
                                "worker child line exceeds cap",
                            )
                            buf.clear()
                            hard_stop = (
                                time.monotonic()
                                + self.cfg.cancel_grace_sec
                                + 5
                            )
                        break
                    line = bytes(buf[:nl])
                    del buf[: nl + 1]
                    if len(line) > MAX_CHILD_LINE_BYTES:
                        self._kill_child(active)
                        child_error = OpError(
                            "worker_crashed",
                            "worker child line exceeds cap",
                        )
                        hard_stop = (
                            time.monotonic() + self.cfg.cancel_grace_sec + 5
                        )
                        break
                    if not line.strip():
                        continue
                    try:
                        msg = json.loads(line.decode("utf-8"))
                    except (ValueError, UnicodeDecodeError):
                        self._kill_child(active)
                        child_error = OpError(
                            "worker_crashed",
                            "worker child emitted invalid output",
                        )
                        hard_stop = (
                            time.monotonic() + self.cfg.cancel_grace_sec + 5
                        )
                        break
                    if handle_msg(msg):
                        terminal_msg = True
                        buf.clear()
                        break
                if terminal_msg:
                    break
                if hard_stop is not None and time.monotonic() >= hard_stop:
                    if result is None:
                        try:
                            os.killpg(proc.pid, signal.SIGKILL)
                        except OSError:
                            pass
                    break
            if buf.strip() and result is None and child_error is None:
                if len(buf) > MAX_CHILD_LINE_BYTES:
                    child_error = OpError(
                        "worker_crashed", "worker child line exceeds cap"
                    )
                else:
                    try:
                        handle_msg(json.loads(bytes(buf).decode("utf-8")))
                    except (ValueError, UnicodeDecodeError):
                        child_error = OpError(
                            "worker_crashed",
                            "worker child emitted invalid output",
                        )
        except OSError:
            if child_error is None and result is None:
                child_error = OpError(
                    "worker_crashed", "worker child I/O failed"
                )
        finally:
            if proc.poll() is None:
                self._kill_child(active)
            self._reap(proc)
            terminal.set()

        if active.cancelled.is_set() and result is None:
            child_error = OpError("cancelled", "request cancelled")
        if child_error is not None:
            _log("request_failed", request_id=request_id, tool=tool,
                 error_code=child_error.error_code)
            try:
                send(self._error_response(request_id, child_error))
            except OSError:
                pass
            return
        if result is None:
            err = OpError(
                "worker_crashed",
                f"worker child exited without a result (rc={proc.returncode})",
            )
            try:
                send(self._error_response(request_id, err))
            except OSError:
                pass
            return

        try:
            response = self._build_response(
                request_id, result, staging_dir, started
            )
        except OpError as err:
            try:
                send(self._error_response(request_id, err))
            except OSError:
                pass
            return
        try:
            send(response)
        except OSError:
            pass

    def _build_response(
        self,
        request_id: str,
        result: dict[str, Any],
        staging_dir: Path,
        started: float,
    ) -> dict[str, Any]:
        data = result.get("data")
        if not isinstance(data, dict):
            raise OpError("worker_crashed", "worker op returned no data object")
        response: dict[str, Any] = {
            "proto": proto.PROTO_VERSION,
            "type": "response",
            "request_id": request_id,
            "ok": True,
            "data": data,
            "metrics": {
                "duration_ms": int((time.monotonic() - started) * 1000)
            },
        }
        produced = result.get("produced_files")
        if produced:
            if not isinstance(produced, list):
                raise OpError("worker_crashed", "produced_files must be a list")
            # Count, duplicate, declared-size and path-shape checks
            # all run before any file is hashed, so a child returning
            # an absurd produced list cannot make the supervisor hash
            # unbounded data to discover it.
            if len(produced) > proto.MAX_PRODUCED_FILES:
                raise OpError(
                    "worker_crashed", "produced_files exceeds count cap"
                )
            if staging_dir.is_symlink() or not staging_dir.is_dir():
                raise OpError(
                    "worker_crashed", "staging dir missing or symlinked"
                )
            seen_rel: set[str] = set()
            declared_total = 0
            checked: list[tuple[dict[str, Any], Path]] = []
            for entry in produced:
                if not isinstance(entry, dict):
                    raise OpError("worker_crashed", "produced file entry invalid")
                rel = entry.get("rel_path")
                if (
                    not isinstance(rel, str)
                    or not rel
                    or rel.startswith("/")
                    or "\\" in rel
                    or "\x00" in rel
                ):
                    raise OpError("worker_crashed", "produced file path invalid")
                parts = rel.split("/")
                if any(part in ("", ".", "..") for part in parts):
                    raise OpError("worker_crashed", "produced file path invalid")
                if rel in seen_rel:
                    raise OpError(
                        "worker_crashed", "duplicate produced file path"
                    )
                seen_rel.add(rel)
                declared = entry.get("bytes")
                if (
                    not isinstance(declared, int)
                    or isinstance(declared, bool)
                    or declared < 0
                    or declared > proto.MAX_PRODUCED_TOTAL_BYTES
                ):
                    raise OpError(
                        "worker_crashed", "produced file size invalid"
                    )
                declared_total += declared
                if declared_total > proto.MAX_PRODUCED_TOTAL_BYTES:
                    raise OpError(
                        "worker_crashed",
                        "produced files exceed total byte cap",
                    )
                digest = entry.get("sha256")
                if not isinstance(digest, str) or not re.fullmatch(
                    r"[0-9a-f]{64}", digest
                ):
                    raise OpError(
                        "worker_crashed", "produced file hash invalid"
                    )
                # Walk every component: a symlinked parent dir inside
                # staging must not redirect the produced file outside
                # staging even when the final component is regular.
                cursor = staging_dir
                for part in parts:
                    cursor = cursor / part
                    if cursor.is_symlink():
                        raise OpError(
                            "worker_crashed",
                            "produced file path traverses a symlink",
                        )
                if not cursor.is_file():
                    raise OpError(
                        "worker_crashed", "produced file missing in staging"
                    )
                if cursor.stat().st_size != declared:
                    raise OpError("worker_crashed", "produced file size mismatch")
                checked.append((entry, cursor))
            total = 0
            for entry, target in checked:
                if entry["sha256"] != registry.sha256_file(target):
                    raise OpError("worker_crashed", "produced file hash mismatch")
                total += entry["bytes"]
            response["produced_files"] = produced
            response["produced_total_bytes"] = total
        try:
            proto.validate_frame(response)
        except proto.ProtocolError as exc:
            raise OpError(
                "worker_crashed", f"worker op result failed validation: {exc}"
            ) from exc
        return response


# -- child process -------------------------------------------------------


def _child_main() -> int:
    # Reserve real stdout for supervisor JSON lines; op prints go to
    # stderr so they can never corrupt the internal protocol.
    real_stdout = os.fdopen(os.dup(1), "w", buffering=1)
    os.dup2(2, 1)

    def emit(msg: dict[str, Any]) -> None:
        real_stdout.write(json.dumps(msg) + "\n")
        real_stdout.flush()

    line = sys.stdin.readline(MAX_CHILD_REQUEST_BYTES + 1)
    if not line or len(line.encode("utf-8")) > MAX_CHILD_REQUEST_BYTES:
        return 2
    try:
        req = json.loads(line)
    except ValueError:
        return 2

    secrets: dict[str, str] = {}
    fd_env = os.environ.pop(SECRET_FD_ENV, None)
    if fd_env is not None:
        try:
            fd = int(fd_env)
            chunks = []
            total = 0
            while True:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_SECRET_PAYLOAD_BYTES:
                    raise ValueError("secret payload exceeds cap")
                chunks.append(chunk)
            os.close(fd)
            parsed = json.loads(b"".join(chunks).decode("utf-8"))
            if not isinstance(parsed, dict) or not all(
                isinstance(k, str) and isinstance(v, str)
                for k, v in parsed.items()
            ):
                raise ValueError("secret payload is not a string map")
            secrets = dict(parsed)
        except (OSError, ValueError, UnicodeDecodeError):
            emit(
                {
                    "kind": "error",
                    "error_code": "worker_crashed",
                    "error": "secret delivery failed",
                }
            )
            return 1

    ctx = OpContext(
        tool=req["tool"],
        args=req["args"],
        secrets=secrets,
        staging_dir=Path(req["staging_dir"]),
        tmp_dir=Path(req["tmp_dir"]),
        artifacts_dir=Path(req["artifacts_dir"]),
        models_dir=Path(req["models_dir"]),
        cache_dir=Path(req["cache_dir"]),
        deadline_ms=int(req["deadline_ms"]),
        principal_hash=str(req.get("principal_hash") or ""),
        corpus_grants=(
            list(req["corpus_grants"])
            if isinstance(req.get("corpus_grants"), list)
            else None
        ),
        corpus_grants_truncated=bool(
            req.get("corpus_grants_truncated")),
        _progress=lambda done, total, stage: emit(
            {"kind": "progress", "done": done, "total": total, "stage": stage}
        ),
    )
    try:
        spec = importlib.util.spec_from_file_location(
            f"worker_op_{req['module']}", req["module_path"]
        )
        if spec is None or spec.loader is None:
            raise OpError("missing_dependency", "op module cannot be loaded")
        module = importlib.util.module_from_spec(spec)
        # Register before exec_module so PEP 563 (from __future__ import
        # annotations) + @dataclass modules (e.g. ops/forms.py) resolve
        # sys.modules[cls.__module__] during class creation.
        sys.modules[spec.name] = module
        spec.loader.exec_module(module)
        # Child-side tool verification: the imported module must
        # declare this exact tool/slot in OP_SPEC, so a registry or
        # dispatch mix-up can never run the wrong op for a request.
        declared = getattr(module, "OP_SPEC", None)
        entries = declared if isinstance(declared, list) else [declared]
        if not any(
            isinstance(entry, dict)
            and entry.get("tool") == req["tool"]
            and entry.get("slot") == req.get("slot")
            for entry in entries
        ):
            raise OpError(
                "missing_dependency",
                "op module does not declare the requested tool/slot",
            )
        run = getattr(module, "run", None)
        if not callable(run):
            raise OpError("missing_dependency", "op module has no run(ctx)")
        result = run(ctx)
        if not isinstance(result, dict) or not isinstance(result.get("data"), dict):
            raise OpError("worker_crashed", "op must return {'data': {...}}")
        emit(
            {
                "kind": "result",
                "data": result["data"],
                "produced_files": result.get("produced_files"),
            }
        )
        return 0
    except OpError as err:
        emit(
            {
                "kind": "error",
                "error_code": err.error_code,
                "error": err.message,
                "hint": err.hint,
            }
        )
        return 1
    except Exception as exc:  # sanitized: class name only, never text
        emit(
            {
                "kind": "error",
                "error_code": "worker_crashed",
                "error": f"worker op crashed ({type(exc).__name__})",
            }
        )
        return 1
    finally:
        secrets.clear()


def _healthcheck(socket_path: Path) -> int:
    conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    conn.settimeout(5)
    try:
        conn.connect(str(socket_path))
        stream = conn.makefile("rwb", buffering=0)
        proto.write_frame(stream, {"proto": proto.PROTO_VERSION, "type": "health"})
        stream.flush()
        ack = proto.read_frame(stream)
        return 0 if ack and ack.get("type") == "health_ack" and ack.get("ok") else 1
    except (OSError, proto.ProtocolError, EOFError):
        return 1
    finally:
        conn.close()


def _default_path(container: str, repo_rel: str) -> Path:
    try:
        if Path(container).exists():
            return Path(container)
    except OSError:
        pass
    return _HERE.parent / repo_rel


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="remote-mcp document worker supervisor")
    parser.add_argument("--child", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--healthcheck", action="store_true")
    parser.add_argument(
        "--socket",
        default=os.environ.get(
            "REMOTE_MCP_WORKER_SOCKET", "/run/worker-sock/doc-worker.sock"
        ),
    )
    parser.add_argument(
        "--profile", default=os.environ.get("REMOTE_MCP_PROFILE", "vm-doc")
    )
    parser.add_argument("--heavy-slots", type=int,
                        default=int(os.environ.get("REMOTE_MCP_HEAVY_SLOTS", "1")))
    parser.add_argument("--light-slots", type=int,
                        default=int(os.environ.get("REMOTE_MCP_LIGHT_SLOTS", "2")))
    parser.add_argument("--max-queue", type=int, default=0,
                        help="must be 0: host owns queueing, supervisor fails fast")
    parser.add_argument("--models-dir",
                        default=os.environ.get("REMOTE_MCP_MODELS_DIR", "/docstore/models"))
    parser.add_argument("--manifest", default=None)
    parser.add_argument("--artifacts-dir", default="/docstore/artifacts")
    parser.add_argument("--jobs-dir", default="/docstore/jobs")
    parser.add_argument("--cache-dir", default="/docstore/cache")
    parser.add_argument("--schemas-dir", default=None)
    parser.add_argument("--ops-dir", default=None)
    parser.add_argument("--heartbeat-sec", type=float,
                        default=float(proto.HEARTBEAT_INTERVAL_SEC))
    parser.add_argument("--require-models", action="store_true",
                        default=os.environ.get("REMOTE_MCP_REQUIRE_MODELS") == "1")
    parser.add_argument("--image-digest",
                        default=os.environ.get("REMOTE_MCP_IMAGE_DIGEST"))
    args = parser.parse_args(argv)

    if args.child:
        return _child_main()
    if args.healthcheck:
        return _healthcheck(Path(args.socket))

    cfg = SupervisorConfig(
        socket_path=Path(args.socket),
        profile=args.profile,
        heavy_slots=args.heavy_slots,
        light_slots=args.light_slots,
        max_queue=args.max_queue,
        models_dir=Path(args.models_dir),
        manifest_path=Path(args.manifest)
        if args.manifest
        else _default_path(
            "/opt/remote-mcp/deploy/doc-worker/models/MANIFEST.sha256",
            "deploy/doc-worker/models/MANIFEST.sha256",
        ),
        artifacts_dir=Path(args.artifacts_dir),
        jobs_dir=Path(args.jobs_dir),
        cache_dir=Path(args.cache_dir),
        schemas_dir=Path(args.schemas_dir)
        if args.schemas_dir
        else _default_path(
            "/opt/remote-mcp/schemas/v1/bundled", "schemas/v1/bundled"
        ),
        ops_dir=Path(args.ops_dir)
        if args.ops_dir
        else _default_path("/opt/remote-mcp/worker/ops", "worker/ops"),
        heartbeat_sec=args.heartbeat_sec,
        require_models=args.require_models,
        image_digest=args.image_digest or None,
    )
    try:
        supervisor = Supervisor(cfg)
    except registry.RegistryError as exc:
        print(f"supervisor refusing to start: {exc}", file=sys.stderr)
        return 1

    def _stop(signum: int, frame: Any) -> None:
        supervisor.shutdown()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    supervisor.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
