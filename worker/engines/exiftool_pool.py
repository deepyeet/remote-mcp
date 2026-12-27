"""Stay-open ExifTool pool + ICC/metadata hygiene (U3.1).

Plan v3 invariant: "stay-open ExifTool closed before recycle, single
EXIF orient, ICC preserved". The pinned worker image (U2.1-owned
Dockerfile, disjoint from this unit) does not yet ship the
``exiftool`` binary or libvips; this engine therefore

- uses a real stay-open ExifTool subprocess (argv only, never a
  shell, ``-stay_open True -@ -`` protocol, explicit ``close()``
  before the per-request child exits / recycles) when the binary is
  present, for metadata *verification* (tag-name inventory of sources
  and strip-residue checks on produced files), and
- reports ``available() == False`` honestly when it is absent, in
  which case callers fall back to Pillow-native metadata handling:
  derivatives are encoded from decoded pixels only, so no EXIF/GPS/
  XMP bytes are ever copied into an output unless a caller explicitly
  asks to keep orientation/ICC (both re-derived, never copied raw).

Metadata *values* from untrusted sources are never returned to
callers or written into manifests (GPS/serial/comment leakage);
only tag names, orientation, and ICC presence cross this boundary.
"""

from __future__ import annotations

import json
import os
import select
import shutil
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

# Tags that must never survive a strip, checked by name only.
SENSITIVE_TAG_PREFIXES = (
    "GPS", "EXIF:GPS", "XMP:GPS",
)
SENSITIVE_TAGS = frozenset({
    "SerialNumber", "LensSerialNumber", "BodySerialNumber",
    "CameraSerialNumber", "OwnerName", "Artist", "Copyright",
    "XPComment", "ImageDescription", "UserComment", "XPKeywords",
    "Location", "City", "State", "Country",
})

_MAX_OUTPUT_BYTES = 4 << 20
_EXECUTE_TIMEOUT_SEC = 20.0


class ExifToolError(RuntimeError):
    """ExifTool missing, wedged, or returned unusable output."""


def valid_icc_profile(icc: Any) -> bytes | None:
    """Return ICC bytes iff structurally an ICC profile.

    Same structural gate as scan.py (U2.3): 128-byte header, declared
    size matches actual length, known profile-class signature at
    offset 12, ``acsp`` at offset 36, size cap. Untrusted embedded
    profiles that fail are dropped, never propagated.
    """
    if not isinstance(icc, (bytes, bytearray)):
        return None
    data = bytes(icc)
    if not 128 <= len(data) <= (2 << 20):
        return None
    if int.from_bytes(data[0:4], "big") != len(data):
        return None
    if data[12:16] not in (
        b"mntr", b"prtr", b"scnr", b"link", b"spac", b"abst", b"nmcl",
    ):
        return None
    if data[36:40] != b"acsp":
        return None
    return data


def exiftool_path() -> str | None:
    return shutil.which("exiftool")


class ExifToolPool:
    """One stay-open ExifTool process, serialized by a lock.

    The worker child is per-request; the pool is created lazily on
    first use inside ``run`` and ``close()``d in a ``finally`` before
    the child returns, so no stay-open process ever survives into a
    recycled slot. ``close`` sends ``-stay_open False`` and reaps
    the process (SIGTERM/SIGKILL escalation on timeout).
    """

    def __init__(self, binary: str | None = None) -> None:
        self._binary = binary or exiftool_path()
        self._proc: subprocess.Popen | None = None
        self._lock = threading.Lock()
        self._closed = False

    def available(self) -> bool:
        if self._closed or not self._binary:
            return False
        return shutil.which(self._binary) is not None or (
            os.path.isfile(self._binary)
            and os.access(self._binary, os.X_OK))

    def __enter__(self) -> "ExifToolPool":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    def _ensure(self) -> subprocess.Popen:
        if self._closed:
            raise ExifToolError("exiftool pool is closed")
        if self._binary is None:
            raise ExifToolError("exiftool binary not present")
        if self._proc is None or self._proc.poll() is not None:
            self._proc = subprocess.Popen(
                [self._binary, "-stay_open", "True", "-@", "-"],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
        return self._proc

    def execute(self, args: list[str]) -> bytes:
        """Run one ExifTool command; returns stdout bytes.

        Args are argv tokens sent one per line on the stay-open
        channel; any token containing a newline is rejected (it
        would smuggle extra commands into the protocol).
        """
        for arg in args:
            if not isinstance(arg, str) or "\n" in arg or "\r" in arg \
                    or "\x00" in arg or arg == "--":
                raise ExifToolError("invalid exiftool argument")
        with self._lock:
            proc = self._ensure()
            assert proc.stdin is not None and proc.stdout is not None
            payload = ("\n".join(args) + "\n-execute\n").encode("utf-8")
            try:
                proc.stdin.write(payload)
                proc.stdin.flush()
            except (BrokenPipeError, OSError) as exc:
                self._kill()
                raise ExifToolError("exiftool channel broke") from exc
            return self._read_until_ready(proc)

    def _read_until_ready(self, proc: subprocess.Popen) -> bytes:
        assert proc.stdout is not None
        fd = proc.stdout.fileno()
        buf = bytearray()
        deadline = time.monotonic() + _EXECUTE_TIMEOUT_SEC
        while True:
            if buf.startswith(b"{ready}\n"):
                return b""
            idx = buf.find(b"\n{ready}\n")
            if idx >= 0:
                return bytes(buf[:idx + 1])
            if len(buf) > _MAX_OUTPUT_BYTES:
                self._kill()
                raise ExifToolError("exiftool output exceeds cap")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                self._kill()
                raise ExifToolError("exiftool timed out")
            ready, _, _ = select.select([fd], [], [], min(remaining, 1.0))
            if not ready:
                if proc.poll() is not None:
                    raise ExifToolError("exiftool exited unexpectedly")
                continue
            chunk = os.read(fd, 65536)
            if not chunk:
                self._kill()
                raise ExifToolError("exiftool closed stdout")
            buf.extend(chunk)

    def _kill(self) -> None:
        proc, self._proc = self._proc, None
        if proc is None:
            return
        try:
            proc.terminate()
            proc.wait(timeout=3)
        except Exception:
            try:
                proc.kill()
                proc.wait(timeout=3)
            except Exception:
                pass

    def close(self) -> None:
        """Close the stay-open process before recycle. Idempotent."""
        with self._lock:
            self._closed = True
            proc, self._proc = self._proc, None
            if proc is None:
                return
            try:
                if proc.poll() is None and proc.stdin is not None:
                    proc.stdin.write(b"-stay_open\nFalse\n")
                    proc.stdin.flush()
                    proc.stdin.close()
                proc.wait(timeout=3)
            except Exception:
                try:
                    proc.terminate()
                    proc.wait(timeout=3)
                except Exception:
                    try:
                        proc.kill()
                        proc.wait(timeout=3)
                    except Exception:
                        pass

    # -- high-level, value-free queries -------------------------------
    def tag_names(self, path: Path) -> list[str]:
        """Sorted metadata tag names present in ``path`` (no values).

        Resolves to an absolute path (starts with ``/``) instead of
        passing ``--``: in ExifTool's ``-stay_open True -@ -``
        protocol, ``--`` turns the subsequent ``-execute`` token into
        a filename and wedges the subprocess.
        """
        resolved = Path(path).resolve()
        if not str(resolved).startswith("/"):
            raise ExifToolError("exiftool path must be absolute")
        out = self.execute(["-json", "-G", str(resolved)])
        try:
            records = json.loads(out.decode("utf-8", "replace"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise ExifToolError("exiftool JSON unparseable") from exc
        if not isinstance(records, list) or not records \
                or not isinstance(records[0], dict):
            raise ExifToolError("exiftool JSON shape unexpected")
        names = []
        for key in records[0]:
            if key in ("SourceFile",):
                continue
            names.append(str(key)[:128])
        return sorted(names)

    def sensitive_residue(self, path: Path) -> list[str]:
        """Sensitive tag names still present in ``path`` (strip check)."""
        residue = []
        for name in self.tag_names(path):
            short = name.rsplit(":", 1)[-1]
            if short in SENSITIVE_TAGS or name.startswith(
                    SENSITIVE_TAG_PREFIXES) or ":GPS" in name:
                residue.append(name)
        return residue
