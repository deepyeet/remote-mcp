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
from typing import Any


def run_group(
    argv: list[str],
    *,
    timeout_sec: float,
    env: dict[str, str] | None = None,
    cwd: str | None = None,
) -> subprocess.CompletedProcess[bytes]:
    """subprocess.run equivalent; timeout kills the process group.

    Raises subprocess.TimeoutExpired after the group is dead.
    """
    proc = subprocess.Popen(
        argv,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        cwd=cwd,
        start_new_session=True,
    )
    try:
        stdout, stderr = proc.communicate(timeout=max(0.05, timeout_sec))
    except subprocess.TimeoutExpired:
        _kill_group(proc)
        stdout, stderr = proc.communicate()
        raise subprocess.TimeoutExpired(
            argv, timeout_sec, output=stdout, stderr=stderr
        ) from None
    return subprocess.CompletedProcess(argv, proc.returncode, stdout, stderr)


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
