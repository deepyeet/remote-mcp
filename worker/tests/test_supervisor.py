"""U2.1a supervisor tests with fake ops (no real engines/models)."""

from __future__ import annotations

import hashlib
import json
import os
import socket
import sys
import threading
import time
from pathlib import Path

import pytest

WORKER_DIR = Path(__file__).resolve().parents[1]
REPO = WORKER_DIR.parent
sys.path.insert(0, str(WORKER_DIR))

import proto  # noqa: E402
import registry  # noqa: E402
import supervisor as sup  # noqa: E402

SOURCE = "sha256:" + "a" * 64

FAKE_OP = '''
import hashlib
import os
import subprocess
import sys
import time

OP_SPEC = {"tool": "document_inspect", "slot": "light"}

def run(ctx):
    mode = ctx.args.get("password_ref") or "plain"
    if mode == "sleep":
        time.sleep(3)
    if mode == "nested":
        child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
        (ctx.staging_dir / "pids.json").write_text(
            __import__("json").dumps({"op_pid": os.getpid(), "child_pid": child.pid})
        )
        time.sleep(30)
    if mode == "silent_ignore_term":
        import signal
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        (ctx.staging_dir / "pid.txt").write_text(str(os.getpid()))
        time.sleep(30)
    if mode == "big_line":
        return {"data": {"blob": "x" * 5_000_000}}
    if mode == "crash":
        raise RuntimeError("sentinel-crash-text-must-not-leak")
    if mode == "produce":
        data = b"hello-produced"
        (ctx.staging_dir / "out.txt").write_bytes(data)
        return {
            "data": {"ok": True},
            "produced_files": [{
                "rel_path": "out.txt",
                "sha256": hashlib.sha256(data).hexdigest(),
                "bytes": len(data),
                "media_type": "text/plain",
                "role": "output", "retention": "derivative",
            }],
        }
    if mode == "produce_bad_hash":
        (ctx.staging_dir / "out.txt").write_bytes(b"x")
        return {
            "data": {"ok": True},
            "produced_files": [{
                "rel_path": "out.txt",
                "sha256": "0" * 64,
                "bytes": 1,
                "media_type": "text/plain",
            }],
        }
    ctx.progress(1, 2, "half")
    ctx.progress(2, 2, "done")
    secret = ctx.secrets.get("pw_1", "")
    return {"data": {
        "source": ctx.args["source"],
        "secret_len": len(secret),
        "secret_ok": secret == "sentinel-secret-value",
        "secret_fd_env_present": "REMOTE_MCP_SECRET_FD" in os.environ,
        "omp_threads": os.environ.get("OMP_NUM_THREADS"),
    }}
'''


def _manifest(tmp: Path) -> Path:
    lines = []
    for filename in registry.MODEL_CAPABILITIES:
        content = f"fake-{filename}".encode()
        (tmp / "models" / filename).write_bytes(content)
        lines.append(f"{hashlib.sha256(content).hexdigest()}  {filename}")
    path = tmp / "MANIFEST.sha256"
    path.write_text("\n".join(lines) + "\n")
    return path


@pytest.fixture()
def harness(tmp_path: Path):
    for name in ("models", "artifacts", "jobs", "cache", "ops", "sock"):
        (tmp_path / name).mkdir()
    (tmp_path / "ops" / "fake_inspect.py").write_text(FAKE_OP)
    cfg = sup.SupervisorConfig(
        socket_path=tmp_path / "sock" / "doc-worker.sock",
        profile="vm-doc",
        heavy_slots=1,
        light_slots=1,
        max_queue=0,
        models_dir=tmp_path / "models",
        manifest_path=_manifest(tmp_path),
        artifacts_dir=tmp_path / "artifacts",
        jobs_dir=tmp_path / "jobs",
        cache_dir=tmp_path / "cache",
        schemas_dir=REPO / "schemas/v1/bundled",
        ops_dir=tmp_path / "ops",
        heartbeat_sec=0.2,
        pre_cancel_ttl_sec=5.0,
        cancel_grace_sec=0.5,
        require_models=True,
        image_digest="sha256:" + "b" * 64,
        tessdata_dir=tmp_path / "tessdata",
        traineddata_copyright=tmp_path / "copyright",
    )
    server = sup.Supervisor(cfg)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    deadline = time.monotonic() + 5
    while not cfg.socket_path.exists():
        assert time.monotonic() < deadline
        time.sleep(0.02)
    yield cfg, server
    server.shutdown()
    thread.join(timeout=5)


def rpc(cfg, frame, *, read_until_terminal=False):
    conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    conn.settimeout(10)
    conn.connect(str(cfg.socket_path))
    stream = conn.makefile("rwb", buffering=0)
    proto.write_frame(stream, frame)
    stream.flush()
    frames = []
    if frame["type"] == "cancel":
        conn.close()
        return frames
    while True:
        got = proto.read_frame(stream)
        assert got is not None
        frames.append(got)
        if not read_until_terminal or got["type"] in (
            "response",
            "hello_ack",
            "health_ack",
        ):
            break
    conn.close()
    return frames


def request(request_id, *, password_ref=None, secrets=None, deadline_ms=5000,
            tool="document_inspect", args=None):
    frame = {
        "proto": 1,
        "type": "request",
        "request_id": request_id,
        "tool": tool,
        "slot": "light",
        "args": args if args is not None else {"source": SOURCE},
        "deadline_ms": deadline_ms,
    }
    if password_ref:
        frame["args"]["password_ref"] = password_ref
    if secrets:
        frame["secrets"] = secrets
    return frame


def test_hello_health_capabilities(harness):
    cfg, _ = harness
    ack = rpc(cfg, {"proto": 1, "type": "hello"})[0]
    assert ack["type"] == "hello_ack"
    assert ack["deployment_profile"] == "vm-doc"
    assert ack["heavy_slots"] == 1 and ack["light_slots"] == 1
    assert ack["image_digest"] == "sha256:" + "b" * 64
    model_names = {m["name"] for m in ack["models"]}
    assert "rapidocr-ppocrv6-det-small" in model_names
    assert "docaligner-lcnet100" in model_names
    assert all(m["verified"] for m in ack["models"])
    engine_names = {e["name"] for e in ack["engines"]}
    assert {"tesseract", "ghostscript", "rapidocr_small", "pikepdf"} <= engine_names
    # No tesseract binary gate files in the fake root: honest unavailable.
    tess = next(e for e in ack["engines"] if e["name"] == "tesseract")
    assert tess["available"] is False

    health = rpc(cfg, {"proto": 1, "type": "health"})[0]
    assert health["ok"] is True
    assert health["queue_depth"] == 0
    assert sup._healthcheck(cfg.socket_path) == 0
    # Socket is 0600.
    assert oct(cfg.socket_path.stat().st_mode & 0o777) == "0o600"


def test_request_success_progress_and_secret_pipe(harness):
    cfg, _ = harness
    frames = rpc(
        cfg,
        request("req_secret1", password_ref="pw_1",
                secrets={"pw_1": "sentinel-secret-value"}),
        read_until_terminal=True,
    )
    assert frames[0]["type"] == "accepted"
    assert frames[0]["worker_pid"] >= 1
    response = frames[-1]
    assert response["ok"] is True
    data = response["data"]
    assert data["secret_ok"] is True
    assert data["secret_len"] == len("sentinel-secret-value")
    assert data["secret_fd_env_present"] is False
    assert data["omp_threads"] == "1"
    assert any(f["type"] == "progress" for f in frames)
    # Secret never landed on disk under jobs/.
    for path in (cfg.jobs_dir).rglob("*"):
        if path.is_file():
            assert b"sentinel-secret-value" not in path.read_bytes()


def test_schema_gate_rejects_extra_arg_before_accepted(harness):
    cfg, _ = harness
    frames = rpc(
        cfg,
        request("req_schema1", args={"source": SOURCE, "evil": 1}),
        read_until_terminal=True,
    )
    assert len(frames) == 1
    assert frames[0]["ok"] is False
    assert frames[0]["error"]["error_code"] == "validation_failed"


def test_unimplemented_tool_missing_dependency(harness):
    cfg, _ = harness
    frames = rpc(
        cfg,
        request("req_unimpl1", tool="document_extract"),
        read_until_terminal=True,
    )
    assert frames[0]["error"]["error_code"] == "missing_dependency"


def test_pre_cancelled_request_never_runs(harness):
    cfg, _ = harness
    rpc(cfg, {"proto": 1, "type": "cancel", "request_id": "req_precancel"})
    time.sleep(0.1)
    frames = rpc(cfg, request("req_precancel"), read_until_terminal=True)
    assert len(frames) == 1
    assert frames[0]["error"]["error_code"] == "cancelled"


def test_cancel_running_kills_process_group(harness):
    cfg, _ = harness
    result: dict = {}

    def run_request():
        result["frames"] = rpc(
            cfg,
            request("req_nested1", password_ref="nested",
                    secrets={"nested": "x"}, deadline_ms=20000),
            read_until_terminal=True,
        )

    thread = threading.Thread(target=run_request)
    thread.start()
    pids_path = cfg.jobs_dir / "req_nested1" / "staging" / "pids.json"
    deadline = time.monotonic() + 10
    while not pids_path.exists():
        assert time.monotonic() < deadline
        time.sleep(0.05)
    pids = json.loads(pids_path.read_text())
    rpc(cfg, {"proto": 1, "type": "cancel", "request_id": "req_nested1"})
    thread.join(timeout=10)
    assert not thread.is_alive()
    response = result["frames"][-1]
    assert response["error"]["error_code"] == "cancelled"
    for pid in pids.values():
        deadline = time.monotonic() + 5
        while True:
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                break
            assert time.monotonic() < deadline, f"pid {pid} survived killpg"
            time.sleep(0.05)


def test_queue_full_and_heartbeat(harness):
    cfg, _ = harness
    result: dict = {}

    def slow():
        result["frames"] = rpc(
            cfg,
            request("req_slow001", password_ref="sleep",
                    secrets={"sleep": "x"}, deadline_ms=10000),
            read_until_terminal=True,
        )

    thread = threading.Thread(target=slow)
    thread.start()
    time.sleep(0.6)  # slow op holds the only light slot
    frames = rpc(cfg, request("req_second1"), read_until_terminal=True)
    assert frames[0]["error"]["error_code"] == "queue_full"
    health = rpc(cfg, {"proto": 1, "type": "health"})[0]
    assert health["light_busy"] == 1
    thread.join(timeout=10)
    assert any(f["type"] == "heartbeat" for f in result["frames"])
    assert result["frames"][-1]["ok"] is True


def test_deadline_timeout(harness):
    cfg, _ = harness
    frames = rpc(
        cfg,
        request("req_timeout", password_ref="sleep",
                secrets={"sleep": "x"}, deadline_ms=1000),
        read_until_terminal=True,
    )
    assert frames[-1]["error"]["error_code"] == "timeout"


def test_produced_files_verified_and_bad_hash_rejected(harness):
    cfg, _ = harness
    frames = rpc(
        cfg,
        request("req_produce", password_ref="produce",
                secrets={"produce": "x"}),
        read_until_terminal=True,
    )
    response = frames[-1]
    assert response["ok"] is True
    assert response["produced_total_bytes"] == len(b"hello-produced")
    assert response["produced_files"][0]["rel_path"] == "out.txt"

    frames = rpc(
        cfg,
        request("req_badhash", password_ref="produce_bad_hash",
                secrets={"produce_bad_hash": "x"}),
        read_until_terminal=True,
    )
    assert frames[-1]["error"]["error_code"] == "worker_crashed"


def test_op_crash_text_not_leaked(harness):
    cfg, _ = harness
    frames = rpc(
        cfg,
        request("req_crash01", password_ref="crash", secrets={"crash": "x"}),
        read_until_terminal=True,
    )
    response = frames[-1]
    assert response["error"]["error_code"] == "worker_crashed"
    assert "sentinel-crash-text" not in json.dumps(response)


def test_slot_pool_fail_fast_and_cancel_stress():
    pool = sup._SlotPool(2)
    never = threading.Event()
    far = time.monotonic() + 60
    assert pool.acquire(far, never) == "acquired"
    assert pool.acquire(far, never) == "acquired"
    started = time.monotonic()
    assert pool.acquire(far, never) == "queue_full"
    assert time.monotonic() - started < 0.5  # fail fast, no queueing
    cancelled = threading.Event()
    cancelled.set()
    pool.release()
    assert pool.acquire(far, cancelled) == "cancelled"
    assert pool.busy == 1  # cancelled acquire consumed nothing
    assert pool.acquire(time.monotonic() - 1, never) == "timeout"
    assert pool.busy == 1
    pool.release()
    assert pool.busy == 0

    # Stress: concurrent acquire/release/cancel never oversubscribes
    # and never leaks a slot (the old grant/cancel race).
    pool = sup._SlotPool(3)
    peak = []
    lock = threading.Lock()

    def worker(n):
        for i in range(200):
            cancel = threading.Event()
            if (n + i) % 7 == 0:
                cancel.set()
            outcome = pool.acquire(time.monotonic() + 60, cancel)
            if outcome == "acquired":
                with lock:
                    peak.append(pool.busy)
                pool.release()
            else:
                assert outcome in ("queue_full", "cancelled")

    threads = [threading.Thread(target=worker, args=(n,)) for n in range(16)]
    for th in threads:
        th.start()
    for th in threads:
        th.join(timeout=30)
    assert all(not th.is_alive() for th in threads)
    assert pool.busy == 0
    assert max(peak) <= 3


def test_max_queue_must_be_zero(harness):
    cfg, _ = harness
    bad = sup.SupervisorConfig(
        socket_path=cfg.socket_path, max_queue=16,
        models_dir=cfg.models_dir, manifest_path=cfg.manifest_path,
        schemas_dir=cfg.schemas_dir, ops_dir=cfg.ops_dir,
    )
    with pytest.raises(sup.registry.RegistryError, match="host owns the queue"):
        bad.validate()


def test_silent_child_deadline_killpg_and_slot_freed(harness):
    cfg, _ = harness
    started = time.monotonic()
    frames = rpc(
        cfg,
        request("req_silent1", password_ref="silent_ignore_term",
                secrets={"silent_ignore_term": "x"}, deadline_ms=1000),
        read_until_terminal=True,
    )
    elapsed = time.monotonic() - started
    assert frames[-1]["error"]["error_code"] == "timeout"
    assert elapsed < 8  # deadline + grace + SIGKILL, not 30s sleep
    pid = int((cfg.jobs_dir / "req_silent1" / "staging" / "pid.txt").read_text())
    deadline = time.monotonic() + 5
    while True:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            break
        assert time.monotonic() < deadline, "silent child survived killpg"
        time.sleep(0.05)
    health = rpc(cfg, {"proto": 1, "type": "health"})[0]
    assert health["light_busy"] == 0
    frames = rpc(cfg, request("req_after_silent"), read_until_terminal=True)
    assert frames[-1]["ok"] is True


def test_child_line_cap(harness):
    cfg, _ = harness
    frames = rpc(
        cfg,
        request("req_bigline", password_ref="big_line",
                secrets={"big_line": "x"}, deadline_ms=10000),
        read_until_terminal=True,
    )
    assert frames[-1]["error"]["error_code"] == "worker_crashed"
    health = rpc(cfg, {"proto": 1, "type": "health"})[0]
    assert health["light_busy"] == 0


def test_produced_count_checked_before_hash(harness, tmp_path, monkeypatch):
    _, server = harness
    def boom(path):
        raise AssertionError("hashing must not run before count check")
    monkeypatch.setattr(registry, "sha256_file", boom)
    produced = [
        {"rel_path": f"f{i}.txt", "sha256": "0" * 64, "bytes": 1}
        for i in range(proto.MAX_PRODUCED_FILES + 1)
    ]
    with pytest.raises(sup.OpError, match="count cap"):
        server._build_response(
            "req_x", {"data": {}, "produced_files": produced},
            tmp_path, time.monotonic(),
        )


def test_produced_parent_symlink_rejected(harness, tmp_path):
    _, server = harness
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "out.txt").write_bytes(b"secret-outside")
    staging = tmp_path / "staging"
    staging.mkdir()
    (staging / "sub").symlink_to(outside, target_is_directory=True)
    data = b"secret-outside"
    produced = [{
        "rel_path": "sub/out.txt",
        "sha256": hashlib.sha256(data).hexdigest(),
        "bytes": len(data),
        "media_type": "text/plain",
    }]
    with pytest.raises(sup.OpError, match="symlink"):
        server._build_response(
            "req_x", {"data": {}, "produced_files": produced},
            staging, time.monotonic(),
        )


def test_staging_fresh_and_symlink_rejected(harness):
    cfg, _ = harness
    staging = cfg.jobs_dir / "req_fresh1" / "staging"
    staging.mkdir(parents=True)
    (staging / "stale.txt").write_text("stale")
    (staging / "link").symlink_to(cfg.artifacts_dir, target_is_directory=True)
    frames = rpc(
        cfg,
        request("req_fresh1", password_ref="produce",
                secrets={"produce": "x"}),
        read_until_terminal=True,
    )
    assert frames[-1]["ok"] is True
    assert not (staging / "stale.txt").exists()
    assert not (staging / "link").exists()

    staging2 = cfg.jobs_dir / "req_fresh2" / "staging"
    staging2.parent.mkdir(parents=True)
    staging2.symlink_to(cfg.artifacts_dir, target_is_directory=True)
    frames = rpc(cfg, request("req_fresh2"), read_until_terminal=True)
    assert frames[-1]["error"]["error_code"] == "worker_crashed"


def test_secret_pipe_bounded_full_write():
    payload = b"s" * (256 * 1024)  # far above the 64 KiB pipe buffer
    read_fd, write_fd = os.pipe()
    received = []
    def reader():
        while True:
            chunk = os.read(read_fd, 4096)
            if not chunk:
                break
            received.append(chunk)
            time.sleep(0.001)
    th = threading.Thread(target=reader)
    th.start()
    sup._write_all_bounded(
        write_fd, payload,
        deadline=time.monotonic() + 10, cancelled=threading.Event(),
    )
    os.close(write_fd)
    th.join(timeout=10)
    os.close(read_fd)
    assert b"".join(received) == payload

    # No reader: deadline bounds the write instead of deadlocking.
    read_fd, write_fd = os.pipe()
    started = time.monotonic()
    with pytest.raises(sup.OpError) as excinfo:
        sup._write_all_bounded(
            write_fd, payload,
            deadline=time.monotonic() + 0.3, cancelled=threading.Event(),
        )
    assert excinfo.value.error_code == "timeout"
    assert time.monotonic() - started < 3
    os.close(write_fd)
    os.close(read_fd)


def test_frame_secrets_dropped_and_cancel_before_spawn(harness):
    cfg, server = harness
    frame = request(
        "req_dropsec", password_ref="pw_1",
        secrets={"pw_1": "sentinel-secret-value"},
    )
    frames = rpc(cfg, frame, read_until_terminal=True)
    assert frames[-1]["ok"] is True

    # Direct dispatch: frame dict must not retain secrets afterwards.
    captured = []
    class FakeStream:
        def write(self, data):
            captured.append(data)
        def flush(self):
            pass
    frame2 = request(
        "req_dropsec2", password_ref="pw_1",
        secrets={"pw_1": "sentinel-secret-value"},
    )
    server._handle_request(FakeStream(), frame2)
    assert "secrets" not in frame2
    assert b"sentinel-secret-value" not in b"".join(captured)

    # Cancelled before spawn: no child, no staging, cancelled error.
    active = sup._Active(request_id="req_precancelled", slot="light")
    active.cancelled.set()
    frame3 = request("req_precancelled")
    server._execute(
        FakeStream(), frame3, server.ops["document_inspect"], active,
        {"pw": "x"}, time.monotonic() + 60, time.monotonic(),
    )
    assert active.proc is None
    assert not (cfg.jobs_dir / "req_precancelled").exists()


def test_hello_probe_cache_ttl(harness, monkeypatch):
    _, server = harness
    calls = []
    original = server.capabilities
    def fake_probe():
        calls.append(1)
        return original
    monkeypatch.setattr(server, "_probe", fake_probe)
    server._cap_at = time.monotonic()
    server._hello_ack()
    server._hello_ack()
    assert calls == []  # within TTL: cached
    server._cap_at = time.monotonic() - server.cfg.hello_cache_ttl_sec - 1
    server._hello_ack()
    assert calls == [1]  # expired: exactly one re-probe
    server._hello_ack()
    assert calls == [1]


def test_connection_read_timeout_and_thread_cap(harness):
    cfg, server = harness
    left, right = socket.socketpair()
    try:
        right.sendall(b"\x00\x00")  # partial header, then silence
        old = server.cfg.connection_read_timeout_sec
        server.cfg.connection_read_timeout_sec = 0.2
        started = time.monotonic()
        with pytest.raises(TimeoutError):
            server._read_frame_deadline(left)
        assert time.monotonic() - started < 3
        server.cfg.connection_read_timeout_sec = old
    finally:
        left.close()
        right.close()

    # Thread cap: with the only connection slot held, a new
    # connection is shed immediately; after release hello works.
    server._conn_sem = threading.BoundedSemaphore(1)
    assert server._conn_sem.acquire(blocking=False)
    try:
        conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        conn.settimeout(5)
        conn.connect(str(cfg.socket_path))
        proto.write_frame(conn.makefile("rwb", buffering=0),
                          {"proto": 1, "type": "hello"})
        try:
            assert conn.recv(4096) == b""
        except ConnectionResetError:
            pass  # shed with unread data in flight resets; also fine
        conn.close()
    finally:
        server._conn_sem.release()
    ack = rpc(cfg, {"proto": 1, "type": "hello"})[0]
    assert ack["type"] == "hello_ack"


def test_child_loads_future_annotations_dataclass_op(tmp_path):
    """U3.5 regression: child op using PEP 563 + @dataclass (like ops/forms.py)
    must register in sys.modules before exec_module or Python 3.12 raises
    AttributeError inside dataclasses._is_type."""
    op_file = tmp_path / "dc_op.py"
    op_file.write_text(
        "from __future__ import annotations\n"
        "from dataclasses import dataclass, field\n"
        'OP_SPEC = {"tool": "form_inspect", "slot": "light"}\n'
        "@dataclass\n"
        "class Box:\n"
        "    items: list[str] = field(default_factory=list)\n"
        "def run(ctx):\n"
        "    return {'data': {'count': len(Box().items)}}\n"
    )
    (tmp_path / "staging").mkdir()
    (tmp_path / "tmp").mkdir()
    req = {
        "tool": "form_inspect",
        "slot": "light",
        "module": "dc_op",
        "module_path": str(op_file),
        "args": {},
        "staging_dir": str(tmp_path / "staging"),
        "tmp_dir": str(tmp_path / "tmp"),
        "artifacts_dir": str(tmp_path),
        "models_dir": str(tmp_path),
        "cache_dir": str(tmp_path),
        "deadline_ms": 10000,
    }
    import json as _json
    import subprocess as _sp
    import sys as _sys

    proc = _sp.run(
        [_sys.executable, str(WORKER_DIR / "supervisor.py"), "--child"],
        input=_json.dumps(req) + "\n",
        capture_output=True, text=True, timeout=15,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    last = _json.loads(proc.stdout.strip().splitlines()[-1])
    assert last["kind"] == "result" and last["data"] == {"count": 0}
