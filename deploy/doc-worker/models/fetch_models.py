#!/usr/bin/env python3
"""Fetch, verify, and bundle pinned document-worker artifacts (U2.1a).

Hash-to-file binding: ``sources.json`` names each artifact file and its
pinned source (copied from the U2.0a ledger pins); ``MANIFEST.sha256``
names the only sha256 that file may have. A download is written to a
``.part`` sibling, hashed, and atomically renamed into place only on an
exact manifest match -- a mismatch deletes the partial and fails the
whole run, and a pre-existing file with a wrong hash is never trusted
or silently kept. ``--verify-only`` performs the same check offline
against an existing directory (used by the supervisor startup gate
documentation, Ansible, and tests).

Kinds: ``model`` files go to the read-only models mount; ``wheel`` and
``deb`` are verified bundle artifacts; ``host-only`` (veraPDF, waived
from the worker image by maintainer Decision F) is fetched only with an
explicit ``--include host-only`` into a separate host directory and
must never be copied into the image or models mount.

``--bundle PATH`` writes a deterministic tar.gz (gzip mtime pinned)
of the verified files plus MANIFEST.sha256/sources.json/bundle.json for offline transfer to the Pi
(U4.1); ``--verify-bundle PATH`` re-hashes every member against the
manifest inside the bundle and rejects unexpected members.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import os
import platform
import re
import sys
import tarfile
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

_HERE = Path(__file__).resolve().parent
_ALLOWED_HOSTS = {
    "drive.usercontent.google.com",
    "www.modelscope.cn",
    "files.pythonhosted.org",
    "deb.debian.org",
    "software.verapdf.org",
    "github.com",
    "codeload.github.com",
    "raw.githubusercontent.com",
}
_ALLOWED_HOST_SUFFIXES = (".googleusercontent.com", ".modelscope.cn")
_MANIFEST_LINE = re.compile(r"\A([0-9a-f]{64})  ([A-Za-z0-9][A-Za-z0-9._-]*)\Z")
_KINDS = {"model", "wheel", "deb", "font", "host-only"}
# Largest pinned artifact today is ~33 MiB (veraPDF installer). A
# download larger than this is not the pinned artifact, whatever its
# hash would have been; abort instead of filling the disk. Entries
# may declare a tighter per-artifact max_bytes in sources.json.
MAX_DOWNLOAD_BYTES = 128 * 1024 * 1024
MAX_REDIRECTS = 5
_BUNDLE_META = "bundle.json"


class FetchError(RuntimeError):
    pass


def parse_manifest(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for lineno, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        m = _MANIFEST_LINE.match(line)
        if not m:
            raise FetchError(f"manifest line {lineno} malformed")
        digest, filename = m.groups()
        if filename in out:
            raise FetchError(f"manifest duplicates {filename}")
        out[filename] = digest
    if not out:
        raise FetchError("manifest is empty")
    return out


def load_sources(path: Path, manifest: dict[str, str]) -> list[dict[str, Any]]:
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise FetchError(f"cannot read sources: {exc}") from exc
    return validate_sources(doc, manifest)


def validate_sources(
    doc: Any, manifest: dict[str, str]
) -> list[dict[str, Any]]:
    """sources.json <-> MANIFEST.sha256 binding, fail closed."""
    artifacts = doc.get("artifacts") if isinstance(doc, dict) else None
    if not isinstance(artifacts, list) or not artifacts:
        raise FetchError("sources.json has no artifacts list")
    seen: set[str] = set()
    for entry in artifacts:
        if not isinstance(entry, dict):
            raise FetchError("sources entry is not an object")
        filename = entry.get("filename")
        if (
            not isinstance(filename, str)
            or "/" in filename
            or "\\" in filename
            or filename in seen
        ):
            raise FetchError(f"sources filename invalid or duplicate: {filename!r}")
        seen.add(filename)
        if filename not in manifest:
            raise FetchError(f"{filename} has no MANIFEST.sha256 binding")
        if entry.get("kind") not in _KINDS:
            raise FetchError(f"{filename}: unknown kind {entry.get('kind')!r}")
        if entry.get("arch") not in ("any", "all", "amd64", "arm64"):
            raise FetchError(f"{filename}: unknown arch {entry.get('arch')!r}")
        max_bytes = entry.get("max_bytes")
        if max_bytes is not None and (
            not isinstance(max_bytes, int)
            or isinstance(max_bytes, bool)
            or not (0 < max_bytes <= MAX_DOWNLOAD_BYTES)
        ):
            raise FetchError(f"{filename}: max_bytes out of range")
        if bool(entry.get("url")) == bool(entry.get("drive_file_id")):
            raise FetchError(f"{filename}: exactly one of url/drive_file_id required")
        if entry.get("url"):
            _check_url(entry["url"])
    unbound = set(manifest) - seen
    if unbound:
        raise FetchError(f"manifest files without a source binding: {sorted(unbound)}")
    return artifacts


def _check_url(url: str) -> None:
    parsed = urllib.parse.urlparse(url)
    host = parsed.hostname or ""
    if (
        parsed.scheme != "https"
        or parsed.username
        or parsed.password
        or parsed.port not in (None, 443)
        or not (
            host in _ALLOWED_HOSTS or host.endswith(_ALLOWED_HOST_SUFFIXES)
        )
    ):
        raise FetchError(f"URL host not allowlisted: {host!r}")


class _AllowlistRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Check every redirect hop against the host allowlist before
    following it (checking only the final URL would already have
    issued requests to disallowed hosts), and cap the hop count."""

    max_redirections = MAX_REDIRECTS

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        _check_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _open_download(request: urllib.request.Request, timeout: float):
    opener = urllib.request.build_opener(_AllowlistRedirectHandler())
    return opener.open(request, timeout=timeout)


def _set_socket_timeout(response: Any, timeout: float) -> None:
    """Shrink the underlying socket timeout to the remaining budget.

    A per-operation timeout equal to the whole budget lets a server
    trickling one byte per interval stretch the download far past
    the total deadline, because each recv succeeds just in time.
    Resetting the socket timeout to the time left before every read
    makes the deadline a hard total bound. Best-effort traversal of
    http.client internals (response.fp.raw._sock); test doubles may
    expose settimeout directly.
    """
    setter = getattr(response, "settimeout", None)
    if callable(setter):
        setter(timeout)
        return
    sock = getattr(getattr(getattr(response, "fp", None), "raw", None),
                   "_sock", None)
    if sock is not None:
        sock.settimeout(timeout)


def artifact_url(entry: dict[str, Any]) -> str:
    if entry.get("url"):
        return str(entry["url"])
    # DocAligner official ONNX via the Google Drive file_id recorded in
    # upstream infer.py at the pinned commit (ledger notes); the
    # manifest hash, not the endpoint, is the trust anchor.
    query = urllib.parse.urlencode(
        {"id": entry["drive_file_id"], "export": "download", "confirm": "t"}
    )
    return f"https://drive.usercontent.google.com/download?{query}"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def select(
    artifacts: list[dict[str, Any]], kinds: set[str], arch: str
) -> list[dict[str, Any]]:
    return [
        e
        for e in artifacts
        if e["kind"] in kinds and e["arch"] in ("any", "all", arch)
    ]


def verify_dir(
    dest: Path, entries: list[dict[str, Any]], manifest: dict[str, str]
) -> list[str]:
    problems: list[str] = []
    for entry in entries:
        filename = entry["filename"]
        target = dest / filename
        if target.is_symlink() or not target.is_file():
            problems.append(f"{filename}: missing")
        elif sha256_file(target) != manifest[filename]:
            problems.append(f"{filename}: sha256 mismatch")
    return problems


def fetch_one(
    entry: dict[str, Any], dest: Path, manifest: dict[str, str], timeout: float
) -> str:
    """Download one artifact under size + total-time bounds.

    timeout is a total budget for the whole download (not merely a
    per-socket-operation timeout a trickling server can stretch
    forever), redirects are allowlist-checked per hop, and the body
    is aborted as soon as it exceeds the size cap.
    """
    if not (0 < timeout <= 3600):
        raise FetchError(f"timeout out of range: {timeout}")
    filename = entry["filename"]
    want = manifest[filename]
    cap = int(entry.get("max_bytes") or MAX_DOWNLOAD_BYTES)
    target = dest / filename
    if target.is_file() and not target.is_symlink() and sha256_file(target) == want:
        return "cached"
    url = artifact_url(entry)
    _check_url(url)
    request = urllib.request.Request(
        url, headers={"User-Agent": "remote-mcp-fetch-models/1"}
    )
    part = dest / (filename + ".part")
    if part.is_symlink():
        part.unlink()
    h = hashlib.sha256()
    deadline = time.monotonic() + timeout
    total = 0
    try:
        with _open_download(request, timeout=timeout) as response:
            _check_url(response.geturl())
            length = response.headers.get("Content-Length")
            if length is not None:
                try:
                    declared = int(length)
                except ValueError:
                    declared = -1
                if declared > cap:
                    raise FetchError(
                        f"{filename}: Content-Length {declared} exceeds "
                        f"size cap {cap}; not downloading"
                    )
            with part.open("wb") as fh:
                while True:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise FetchError(
                            f"{filename}: download exceeded total "
                            f"timeout {timeout}s"
                        )
                    # read1 returns whatever one recv delivered instead
                    # of blocking to fill the buffer, and the socket
                    # timeout shrinks to the remaining budget, so a
                    # trickling body cannot outlive the deadline.
                    _set_socket_timeout(response, remaining)
                    try:
                        read1 = getattr(response, "read1", None)
                        chunk = (read1(1 << 20) if callable(read1)
                                 else response.read(1 << 20))
                    except TimeoutError as exc:
                        raise FetchError(
                            f"{filename}: download exceeded total "
                            f"timeout {timeout}s"
                        ) from exc
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > cap:
                        raise FetchError(
                            f"{filename}: download exceeds size cap "
                            f"{cap}; partial deleted"
                        )
                    h.update(chunk)
                    fh.write(chunk)
                fh.flush()
                os.fsync(fh.fileno())
    except FetchError:
        part.unlink(missing_ok=True)
        raise
    except OSError as exc:
        part.unlink(missing_ok=True)
        raise FetchError(f"{filename}: download failed: {exc}") from exc
    if h.hexdigest() != want:
        part.unlink(missing_ok=True)
        raise FetchError(
            f"{filename}: sha256 mismatch (got {h.hexdigest()}, want {want}); "
            "partial deleted, nothing installed"
        )
    os.replace(part, target)
    return "fetched"


def write_bundle(
    bundle_path: Path,
    dest: Path,
    entries: list[dict[str, Any]],
    manifest_path: Path,
    sources_path: Path,
) -> None:
    """Write a deterministic tar.gz bundle.

    Determinism covers the gzip layer too (mtime=0, no stored
    filename), not just tar member metadata. bundle.json records the
    exact included set with kind/arch/sha256 so verify_bundle can
    check completeness of a kind/arch subset bundle against the full
    manifest/sources binding. Files are hash-verified before they
    enter the bundle; symlinks and duplicates are refused.
    """
    manifest = parse_manifest(manifest_path.read_text(encoding="utf-8"))
    sources = load_sources(sources_path, manifest)
    by_name = {e["filename"]: e for e in sources}
    names = [e["filename"] for e in entries]
    if len(names) != len(set(names)):
        raise FetchError("bundle entries contain duplicates")
    included = []
    for name in sorted(names):
        source_entry = by_name.get(name)
        if source_entry is None:
            raise FetchError(f"{name}: not bound in sources.json")
        path = dest / name
        if path.is_symlink() or not path.is_file():
            raise FetchError(f"{name}: missing or symlinked in {dest}")
        if sha256_file(path) != manifest[name]:
            raise FetchError(f"{name}: sha256 mismatch; refusing to bundle")
        included.append(
            {
                "filename": name,
                "kind": source_entry["kind"],
                "arch": source_entry["arch"],
                "sha256": manifest[name],
            }
        )
    bundle_meta = json.dumps(
        {"schema_version": 1, "files": included},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8") + b"\n"
    payloads: list[tuple[str, bytes | Path]] = [
        ("MANIFEST.sha256", manifest_path),
        ("sources.json", sources_path),
        (_BUNDLE_META, bundle_meta),
    ]
    for item in included:
        payloads.append((item["filename"], dest / item["filename"]))
    tmp = bundle_path.with_suffix(bundle_path.suffix + ".part")
    with tmp.open("wb") as raw:
        with gzip.GzipFile(
            filename="", mode="wb", fileobj=raw, mtime=0, compresslevel=9
        ) as gz:
            with tarfile.open(
                fileobj=gz, mode="w", format=tarfile.USTAR_FORMAT
            ) as tar:
                for name, data in payloads:
                    info = tarfile.TarInfo(name)
                    info.mtime = 0
                    info.mode = 0o644
                    info.uid = info.gid = 0
                    info.uname = info.gname = ""
                    info.type = tarfile.REGTYPE
                    if isinstance(data, Path):
                        info.size = data.stat().st_size
                        with data.open("rb") as fh:
                            tar.addfile(info, fh)
                    else:
                        info.size = len(data)
                        tar.addfile(info, io.BytesIO(data))
    os.replace(tmp, bundle_path)


def _read_member(tar: tarfile.TarFile, member: tarfile.TarInfo, cap: int) -> bytes:
    fh = tar.extractfile(member)
    if fh is None:
        raise FetchError(f"{member.name}: unreadable bundle member")
    data = fh.read(cap + 1)
    if len(data) > cap:
        raise FetchError(f"{member.name}: bundle member exceeds size cap")
    return data


def verify_bundle(bundle_path: Path) -> list[str]:
    """Verify a bundle completely against its own binding.

    Rejects duplicate members, symlinks/links/dirs/any non-regular
    member, unexpected or missing members (completeness is exact
    against bundle.json), a sources.json that does not bind exactly
    to MANIFEST.sha256, bundle entries whose kind/arch/sha256 do not
    match sources/manifest, and any member hash mismatch.
    """
    problems: list[str] = []
    try:
        with tarfile.open(bundle_path, "r:gz") as tar:
            members = tar.getmembers()
            seen: dict[str, tarfile.TarInfo] = {}
            for member in members:
                if member.name in seen:
                    problems.append(f"{member.name}: duplicate bundle member")
                    continue
                seen[member.name] = member
                if member.issym() or member.islnk():
                    problems.append(f"{member.name}: link member forbidden")
                elif not member.isfile():
                    problems.append(f"{member.name}: non-regular bundle member")
                if "/" in member.name or member.name in ("", ".", ".."):
                    problems.append(f"{member.name}: invalid bundle member name")
            for required in ("MANIFEST.sha256", "sources.json", _BUNDLE_META):
                if required not in seen:
                    problems.append(f"bundle missing {required}")
            if problems:
                return problems
            manifest = parse_manifest(
                _read_member(tar, seen["MANIFEST.sha256"], 1 << 20).decode("utf-8")
            )
            sources_doc = json.loads(
                _read_member(tar, seen["sources.json"], 1 << 20).decode("utf-8")
            )
            sources = validate_sources(sources_doc, manifest)
            by_name = {e["filename"]: e for e in sources}
            meta = json.loads(
                _read_member(tar, seen[_BUNDLE_META], 1 << 20).decode("utf-8")
            )
            files = meta.get("files") if isinstance(meta, dict) else None
            if meta.get("schema_version") != 1 or not isinstance(files, list) or not files:
                return ["bundle.json schema invalid"]
            included: dict[str, dict[str, Any]] = {}
            for item in files:
                if not isinstance(item, dict) or not isinstance(
                    item.get("filename"), str
                ):
                    problems.append("bundle.json file entry invalid")
                    continue
                name = item["filename"]
                if name in included:
                    problems.append(f"{name}: duplicate bundle.json entry")
                included[name] = item
                source_entry = by_name.get(name)
                if source_entry is None:
                    problems.append(f"{name}: not bound in sources.json")
                    continue
                if item.get("kind") != source_entry["kind"] or item.get(
                    "arch"
                ) != source_entry["arch"]:
                    problems.append(f"{name}: kind/arch mismatch vs sources.json")
                if item.get("sha256") != manifest.get(name):
                    problems.append(f"{name}: sha256 mismatch vs MANIFEST.sha256")
            expected_members = {
                "MANIFEST.sha256",
                "sources.json",
                _BUNDLE_META,
                *included,
            }
            if set(seen) != expected_members:
                missing = sorted(expected_members - set(seen))
                extra = sorted(set(seen) - expected_members)
                if missing:
                    problems.append(f"bundle incomplete, missing: {missing}")
                if extra:
                    problems.append(f"bundle has unexpected members: {extra}")
            for name in sorted(included):
                member = seen.get(name)
                if member is None or not member.isfile():
                    continue
                cap = int(
                    by_name.get(name, {}).get("max_bytes") or MAX_DOWNLOAD_BYTES
                )
                data = _read_member(tar, member, cap)
                if hashlib.sha256(data).hexdigest() != manifest[name]:
                    problems.append(f"{name}: sha256 mismatch in bundle")
    except FetchError as exc:
        problems.append(str(exc))
    except (OSError, ValueError, tarfile.TarError) as exc:
        problems.append(f"bundle unreadable: {exc}")
    return problems


def host_arch() -> str:
    machine = platform.machine().lower()
    if machine in ("x86_64", "amd64"):
        return "amd64"
    if machine in ("aarch64", "arm64"):
        return "arm64"
    raise FetchError(f"unsupported architecture: {machine}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dest", type=Path, required=True,
                        help="directory artifacts are fetched/verified in")
    parser.add_argument("--manifest", type=Path, default=_HERE / "MANIFEST.sha256")
    parser.add_argument("--sources", type=Path, default=_HERE / "sources.json")
    parser.add_argument("--arch", choices=("amd64", "arm64"), default=None)
    parser.add_argument(
        "--include",
        default="model",
        help="comma list of kinds: model,wheel,deb,font,host-only (default model)",
    )
    parser.add_argument("--verify-only", action="store_true",
                        help="offline: only verify existing files in --dest")
    parser.add_argument("--bundle", type=Path, default=None,
                        help="after fetch/verify, write deterministic tar.gz bundle")
    parser.add_argument("--verify-bundle", type=Path, default=None)
    parser.add_argument("--timeout", type=float, default=120.0)
    args = parser.parse_args(argv)

    try:
        if args.verify_bundle is not None:
            problems = verify_bundle(args.verify_bundle)
            if problems:
                print("\n".join(problems), file=sys.stderr)
                return 1
            print(f"bundle OK: {args.verify_bundle}")
            return 0
        kinds = {k.strip() for k in args.include.split(",") if k.strip()}
        if not kinds or not kinds <= _KINDS:
            raise FetchError(f"--include must be a subset of {sorted(_KINDS)}")
        manifest = parse_manifest(args.manifest.read_text(encoding="utf-8"))
        artifacts = load_sources(args.sources, manifest)
        entries = select(artifacts, kinds, args.arch or host_arch())
        if not entries:
            raise FetchError("no artifacts selected")
        args.dest.mkdir(parents=True, exist_ok=True)
        if args.verify_only:
            problems = verify_dir(args.dest, entries, manifest)
            if problems:
                print("\n".join(problems), file=sys.stderr)
                return 1
            print(f"verify OK: {len(entries)} artifacts in {args.dest}")
        else:
            for entry in entries:
                status = fetch_one(entry, args.dest, manifest, args.timeout)
                print(f"{status}: {entry['filename']}")
            problems = verify_dir(args.dest, entries, manifest)
            if problems:
                print("\n".join(problems), file=sys.stderr)
                return 1
        if args.bundle is not None:
            write_bundle(args.bundle, args.dest, entries, args.manifest, args.sources)
            print(f"bundle written: {args.bundle}")
        return 0
    except FetchError as exc:
        print(f"fetch_models: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
