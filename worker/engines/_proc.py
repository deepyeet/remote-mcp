"""Subprocess execution with process-group deadline kill (M4).

OCRmyPDF/Tesseract spawn children (rasterizers, plugin workers);
killing only the direct child on timeout orphans them holding the
job tmp dir and CPU past the deadline. Every engine subprocess
therefore runs in its own session/process group and a timeout
SIGTERMs then SIGKILLs the whole group.
"""

from __future__ import annotations

import os
import signal
import subprocess
import threading
import time
from typing import Any, Callable


def run_group(
    argv: list[str],
    *,
    timeout_sec: float,
    env: dict[str, str] | None = None,
    cwd: str | None = None,
    on_poll: Callable[[], None] | None = None,
    poll_interval_sec: float = 0.5,
) -> subprocess.CompletedProcess[bytes]:
    """subprocess.run equivalent; timeout kills the process group.

    Raises subprocess.TimeoutExpired after the group is dead.
    When ``on_poll`` is given it fires every ``poll_interval_sec``
    while the child runs (live progress); stdout/stderr are drained
    by daemon threads so a chatty child can never fill its pipes
    and deadlock against the polling loop.
    """
    proc = subprocess.Popen(
        argv,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        cwd=cwd,
        start_new_session=True,
    )
    if on_poll is None:
        try:
            stdout, stderr = proc.communicate(
                timeout=max(0.05, timeout_sec)
            )
        except subprocess.TimeoutExpired:
            _kill_group(proc)
            stdout, stderr = proc.communicate()
            raise subprocess.TimeoutExpired(
                argv, timeout_sec, output=stdout, stderr=stderr
            ) from None
        return subprocess.CompletedProcess(
            argv, proc.returncode, stdout, stderr
        )

    out_buf: list[bytes] = []
    err_buf: list[bytes] = []

    def _drain(stream: Any, buf: list[bytes]) -> None:
        try:
            data = stream.read()
        except (OSError, ValueError):
            data = b""
        buf.append(data or b"")

    threads = [
        threading.Thread(
            target=_drain, args=(proc.stdout, out_buf), daemon=True
        ),
        threading.Thread(
            target=_drain, args=(proc.stderr, err_buf), daemon=True
        ),
    ]
    for thread in threads:
        thread.start()
    deadline = time.monotonic() + max(0.05, timeout_sec)
    interval = max(0.01, poll_interval_sec)
    while True:
        rem = deadline - time.monotonic()
        if rem <= 0:
            _kill_group(proc)
            for thread in threads:
                thread.join(timeout=1.0)
            raise subprocess.TimeoutExpired(
                argv,
                timeout_sec,
                output=out_buf[0] if out_buf else b"",
                stderr=err_buf[0] if err_buf else b"",
            ) from None
        try:
            proc.wait(timeout=min(interval, rem))
            break
        except subprocess.TimeoutExpired:
            # A poll-callback bug must never orphan the child.
            try:
                on_poll()
            except Exception:
                pass
    for thread in threads:
        thread.join(timeout=1.0)
    return subprocess.CompletedProcess(
        argv,
        proc.returncode,
        out_buf[0] if out_buf else b"",
        err_buf[0] if err_buf else b"",
    )


def _kill_group(proc: subprocess.Popen[bytes]) -> None:
    try:
        pgid = os.getpgid(proc.pid)
    except (ProcessLookupError, PermissionError):
        pgid = None
    for sig, grace in ((signal.SIGTERM, 1.0), (signal.SIGKILL, 1.0)):
        if proc.poll() is not None and pgid is None:
            return
        try:
            if pgid is not None:
                os.killpg(pgid, sig)
            else:
                proc.send_signal(sig)
        except (ProcessLookupError, PermissionError):
            return
        try:
            proc.wait(timeout=grace)
            # Direct child dead; group may still hold grandchildren
            # after SIGTERM -- escalate once to SIGKILL for them.
            if sig == signal.SIGTERM and pgid is not None:
                try:
                    os.killpg(pgid, 0)
                except (ProcessLookupError, PermissionError):
                    return
                continue
            return
        except subprocess.TimeoutExpired:
            continue
