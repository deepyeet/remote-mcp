"""U2.1a deploy tests: fetch binding, launcher, Dockerfile, image gate."""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import sys
from pathlib import Path

import pytest

DOC_WORKER = Path(__file__).resolve().parents[1]
REPO = DOC_WORKER.parents[1]
sys.path.insert(0, str(REPO / "worker"))


def load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


fetch = load("fetch_models", DOC_WORKER / "models/fetch_models.py")
run_worker = load("run_worker", DOC_WORKER / "run_worker.py")
verify_image = load(
    "verify_image_contents", DOC_WORKER / "verify_image_contents.py"
)
import registry  # noqa: E402


def manifest() -> dict[str, str]:
    return fetch.parse_manifest(
        (DOC_WORKER / "models/MANIFEST.sha256").read_text()
    )


def test_sources_bound_to_manifest_and_ledger():
    man = manifest()
    artifacts = fetch.load_sources(DOC_WORKER / "models/sources.json", man)
    assert {a["filename"] for a in artifacts} == set(man)
    ledger = json.loads((DOC_WORKER / "ledger.json").read_text())
    by_id = {e["id"]: e for e in ledger["entries"]}
    for entry in artifacts:
        ledger_entry = by_id[entry["ledger_id"]]
        pinned = ledger_entry["pinned_urls"]
        if entry.get("url"):
            assert entry["url"] in pinned, entry["filename"]
        else:
            assert any(entry["drive_file_id"] in url for url in pinned)
    # veraPDF is host-only and never a model.
    kinds = {a["filename"]: a["kind"] for a in artifacts}
    assert kinds["verapdf-greenfield-1.30.4-installer.zip"] == "host-only"
    models = fetch.select(artifacts, {"model"}, "amd64")
    assert {m["filename"] for m in models} == set(registry.MODEL_CAPABILITIES)


def test_fetch_verify_and_bundle_roundtrip(tmp_path):
    content = b"fake-model"
    digest = hashlib.sha256(content).hexdigest()
    man = {"fake.onnx": digest}
    entries = [
        {
            "filename": "fake.onnx",
            "ledger_id": "x",
            "kind": "model",
            "arch": "any",
            "url": "https://deb.debian.org/fake.onnx",
        }
    ]
    (tmp_path / "fake.onnx").write_bytes(content)
    assert fetch.verify_dir(tmp_path, entries, man) == []
    (tmp_path / "fake.onnx").write_bytes(b"tampered")
    assert fetch.verify_dir(tmp_path, entries, man) == [
        "fake.onnx: sha256 mismatch"
    ]
    (tmp_path / "fake.onnx").write_bytes(content)
    manifest_path = tmp_path / "MANIFEST.sha256"
    manifest_path.write_text(f"{digest}  fake.onnx\n")
    sources_path = tmp_path / "sources.json"
    sources_path.write_text(json.dumps({"artifacts": entries}))
    bundle = tmp_path / "bundle.tar.gz"
    fetch.write_bundle(bundle, tmp_path, entries, manifest_path, sources_path)
    assert fetch.verify_bundle(bundle) == []


def test_fetch_mismatch_deletes_partial(tmp_path, monkeypatch):
    class FakeResponse:
        headers = {}
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def geturl(self):
            return "https://deb.debian.org/fake.onnx"

        def read(self, _n):
            if getattr(self, "_done", False):
                return b""
            self._done = True
            return b"wrong-bytes"

    monkeypatch.setattr(
        fetch, "_open_download", lambda req, timeout: FakeResponse()
    )
    entry = {
        "filename": "fake.onnx",
        "kind": "model",
        "arch": "any",
        "url": "https://deb.debian.org/fake.onnx",
    }
    man = {"fake.onnx": hashlib.sha256(b"right").hexdigest()}
    with pytest.raises(fetch.FetchError, match="sha256 mismatch"):
        fetch.fetch_one(entry, tmp_path, man, timeout=5)
    assert not (tmp_path / "fake.onnx").exists()
    assert not (tmp_path / "fake.onnx.part").exists()


def _launcher_args(**overrides):
    args = argparse.Namespace(
        image="remote-mcp-doc-worker@sha256:" + "a" * 64,
        name="remote-mcp-doc-worker",
        profile="vm-doc",
        heavy_slots=1,
        light_slots=2,
        memory="3584m",
        cpus="4",
        pids_limit=256,
        docker="docker",
        artifacts_dir="/srv/docstore/artifacts",
        models_dir="/srv/docstore/models",
        jobs_dir="/srv/docstore/jobs",
        cache_dir="/srv/docstore/cache",
        socket_dir="/run/user/1000/remote-mcp/worker-sock",
    )
    for key, value in overrides.items():
        setattr(args, key, value)
    return args


def test_launcher_argv_hardening():
    argv = run_worker.build_argv(_launcher_args(), rootless=True)
    joined = " ".join(argv)
    for needle in (
        "--network=none",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        "--user=0:0",
        "--pids-limit=256",
        "dst=/docstore/artifacts,readonly",
        "dst=/docstore/models,readonly",
        "REMOTE_MCP_REQUIRE_MODELS=1",
    ):
        assert needle in joined
    assert "docker.sock" not in joined
    rootful = run_worker.build_argv(_launcher_args(), rootless=False)
    assert "--user=10001:10001" in rootful
    with pytest.raises(run_worker.LaunchError, match="by digest"):
        run_worker.build_argv(
            _launcher_args(image="remote-mcp-doc-worker:latest"), rootless=True
        )


def _good_inspect(args):
    return {
        "Name": "/remote-mcp-doc-worker",
        "State": {"Status": "running", "Running": True, "Paused": False,
                  "Restarting": False, "Dead": False},
        "HostConfig": {
            "NetworkMode": "none",
            "ReadonlyRootfs": True,
            "Privileged": False,
            "CapDrop": ["ALL"],
            "CapAdd": None,
            "SecurityOpt": ["no-new-privileges:true"],
            "PidsLimit": 256,
            "Memory": 3584 * 1024 * 1024,
            "MemorySwap": 3584 * 1024 * 1024,
            "NanoCpus": 4_000_000_000,
            "Tmpfs": {"/tmp": "rw,noexec,nosuid,nodev,size=128m"},
            "Devices": [],
            "DeviceRequests": None,
            "Binds": None,
            "PidMode": "",
            "IpcMode": "private",
            "UsernsMode": "",
            "GroupAdd": None,
            "Sysctls": None,
            "MaskedPaths": ["/proc/acpi", "/proc/kcore", "/proc/keys",
                            "/proc/latency_stats", "/proc/timer_list",
                            "/proc/timer_stats", "/proc/sched_debug",
                            "/sys/firmware", "/proc/scsi"],
        },
        "Config": {
            "User": "0:0",
            "Entrypoint": ["python3", "/opt/remote-mcp/worker/supervisor.py"],
            "Cmd": None,
            "Image": args.image,
            "Env": [
                "PATH=/opt/remote-mcp/.venv/bin:/usr/bin:/bin",
                "REMOTE_MCP_PROFILE=vm-doc",
                "REMOTE_MCP_HEAVY_SLOTS=1",
                "REMOTE_MCP_LIGHT_SLOTS=2",
                "REMOTE_MCP_REQUIRE_MODELS=1",
                "REMOTE_MCP_IMAGE_DIGEST=sha256:" + "a" * 64,
            ],
        },
        "Mounts": [
            {"Type": "bind", "Source": args.artifacts_dir,
             "Destination": "/docstore/artifacts", "RW": False},
            {"Type": "bind", "Source": args.models_dir,
             "Destination": "/docstore/models", "RW": False},
            {"Type": "bind", "Source": args.socket_dir,
             "Destination": "/run/worker-sock", "RW": True},
            {"Type": "bind", "Source": args.jobs_dir,
             "Destination": "/docstore/jobs", "RW": True},
            {"Type": "bind", "Source": args.cache_dir,
             "Destination": "/docstore/cache", "RW": True},
        ],
    }


def test_check_inspect_exact_and_negatives():
    args = _launcher_args()
    assert run_worker.check_inspect(_good_inspect(args), args) == []

    def mutated(fn):
        doc = json.loads(json.dumps(_good_inspect(args)))
        fn(doc)
        return run_worker.check_inspect(doc, args)

    cases = [
        # extra mount / docker.sock in both spellings
        lambda d: d["Mounts"].append(
            {"Type": "bind", "Source": "/etc", "Destination": "/hostetc",
             "RW": False}),
        lambda d: d["Mounts"].append(
            {"Type": "bind", "Source": "/var/run/docker.sock",
             "Destination": "/var/run/docker.sock", "RW": True}),
        lambda d: d["Mounts"].append(
            {"Type": "bind", "Source": "/run/docker.sock",
             "Destination": "/run/docker.sock", "RW": True}),
        # writable RO mounts, wrong source, missing mount
        lambda d: d["Mounts"][0].update(RW=True),
        lambda d: d["Mounts"][1].update(RW=True),
        lambda d: d["Mounts"][3].update(Source="/srv/elsewhere"),
        lambda d: d["Mounts"].pop(),
        # privileged / caps / no-new-privileges variants
        lambda d: d["HostConfig"].update(Privileged=True),
        lambda d: d["HostConfig"].update(CapAdd=["SYS_ADMIN"]),
        lambda d: d["HostConfig"].update(CapDrop=["NET_RAW"]),
        lambda d: d["HostConfig"].update(SecurityOpt=[]),
        lambda d: d["HostConfig"].update(
            SecurityOpt=["no-new-privileges:false"]),
        lambda d: d["HostConfig"].update(
            SecurityOpt=["no-new-privileges:true", "seccomp=unconfined"]),
        # network / rootfs / user / limits / tmpfs / digest / env
        lambda d: d["HostConfig"].update(NetworkMode="bridge"),
        lambda d: d["HostConfig"].update(ReadonlyRootfs=False),
        lambda d: d["Config"].update(User="1000:1000"),
        lambda d: d["HostConfig"].update(PidsLimit=0),
        lambda d: d["HostConfig"].update(Memory=0),
        lambda d: d["HostConfig"].update(MemorySwap=2 * 3584 * 1024 * 1024),
        lambda d: d["HostConfig"].update(NanoCpus=0),
        lambda d: d["HostConfig"].update(
            Tmpfs={"/tmp": "rw,exec,size=128m"}),
        lambda d: d["HostConfig"].update(Tmpfs={}),
        lambda d: d["Config"].update(
            Image="remote-mcp-doc-worker@sha256:" + "b" * 64),
        lambda d: d["Config"].update(Env=[
            e for e in d["Config"]["Env"]
            if not e.startswith("REMOTE_MCP_IMAGE_DIGEST")
        ] + ["REMOTE_MCP_IMAGE_DIGEST=sha256:" + "b" * 64]),
        lambda d: d["Config"]["Env"].append("REMOTE_MCP_EVIL=1"),
        lambda d: d.update(Name="/other"),
        # host/container namespace sharing
        lambda d: d["HostConfig"].update(PidMode="host"),
        lambda d: d["HostConfig"].update(IpcMode="host"),
        lambda d: d["HostConfig"].update(UsernsMode="host"),
        lambda d: d["HostConfig"].update(PidMode="container:abc123"),
        lambda d: d["HostConfig"].update(IpcMode="container:abc123"),
        # entrypoint/cmd override
        lambda d: d["Config"].update(Entrypoint=["/bin/sh"]),
        lambda d: d["Config"].update(Entrypoint=None),
        lambda d: d["Config"].update(Cmd=["--evil"]),
        # supplementary groups / sysctls / stripped /proc masking
        lambda d: d["HostConfig"].update(GroupAdd=["docker"]),
        lambda d: d["HostConfig"].update(Sysctls={"kernel.msgmax": "8192"}),
        lambda d: d["HostConfig"].update(MaskedPaths=[]),
        lambda d: d["HostConfig"].update(MaskedPaths=None),
        # stopped / paused / restarting / dead container
        lambda d: d["State"].update(Status="exited", Running=False),
        lambda d: d["State"].update(Status="created", Running=False),
        lambda d: d["State"].update(Paused=True),
        lambda d: d["State"].update(Restarting=True),
        lambda d: d["State"].update(Dead=True),
        lambda d: d.pop("State"),
    ]
    for i, fn in enumerate(cases):
        problems = mutated(fn)
        assert problems, f"negative case {i} was not rejected"


def test_launcher_mount_comma_rejected_and_socket_dir_perms(tmp_path):
    with pytest.raises(run_worker.LaunchError, match="comma"):
        run_worker.build_argv(
            _launcher_args(models_dir="/srv/a,readonly=false"),
            rootless=True,
        )
    for name in ("artifacts", "models", "jobs", "cache", "sock"):
        (tmp_path / name).mkdir()
    (tmp_path / "sock").chmod(0o755)
    (tmp_path / "artifacts").chmod(0o755)
    args = _launcher_args(
        artifacts_dir=str(tmp_path / "artifacts"),
        models_dir=str(tmp_path / "models"),
        jobs_dir=str(tmp_path / "jobs"),
        cache_dir=str(tmp_path / "cache"),
        socket_dir=str(tmp_path / "sock"),
    )
    run_worker.prepare_host_dirs(args)
    assert oct((tmp_path / "sock").stat().st_mode & 0o777) == "0o700"
    assert oct((tmp_path / "artifacts").stat().st_mode & 0o777) == "0o700"
    (tmp_path / "link").symlink_to(tmp_path / "sock", target_is_directory=True)
    args.socket_dir = str(tmp_path / "link")
    with pytest.raises(run_worker.LaunchError, match="symlink"):
        run_worker.prepare_host_dirs(args)


def test_bundle_deterministic_complete_and_tamper_rejected(tmp_path):
    import io
    import tarfile
    import time as time_mod

    content = b"fake-model"
    digest = hashlib.sha256(content).hexdigest()
    entries = [{
        "filename": "fake.onnx", "ledger_id": "x", "kind": "model",
        "arch": "any", "url": "https://deb.debian.org/fake.onnx",
    }]
    (tmp_path / "fake.onnx").write_bytes(content)
    manifest_path = tmp_path / "MANIFEST.sha256"
    manifest_path.write_text(f"{digest}  fake.onnx\n")
    sources_path = tmp_path / "sources.json"
    sources_path.write_text(json.dumps({"artifacts": entries}))
    bundle1, bundle2 = tmp_path / "b1.tar.gz", tmp_path / "b2.tar.gz"
    fetch.write_bundle(bundle1, tmp_path, entries, manifest_path, sources_path)
    time_mod.sleep(1.1)
    fetch.write_bundle(bundle2, tmp_path, entries, manifest_path, sources_path)
    assert bundle1.read_bytes() == bundle2.read_bytes()  # deterministic gzip
    assert fetch.verify_bundle(bundle1) == []

    def craft(path, members):
        with tarfile.open(path, "w:gz") as tar:
            for name, data in members:
                if data is None:  # symlink member
                    info = tarfile.TarInfo(name)
                    info.type = tarfile.SYMTYPE
                    info.linkname = "/etc/passwd"
                    tar.addfile(info)
                else:
                    info = tarfile.TarInfo(name)
                    info.size = len(data)
                    tar.addfile(info, io.BytesIO(data))

    with tarfile.open(bundle1, "r:gz") as tar:
        good = {m.name: tar.extractfile(m).read() for m in tar.getmembers()}
    # Incomplete: bundle.json lists fake.onnx but member is absent.
    bad = tmp_path / "bad.tar.gz"
    craft(bad, [(k, v) for k, v in good.items() if k != "fake.onnx"])
    assert any("incomplete" in p for p in fetch.verify_bundle(bad))
    # Duplicate member.
    craft(bad, list(good.items()) + [("fake.onnx", content)])
    assert any("duplicate" in p for p in fetch.verify_bundle(bad))
    # Symlink member.
    craft(bad, list(good.items()) + [("evil.onnx", None)])
    assert any("link" in p for p in fetch.verify_bundle(bad))
    # Extra member.
    craft(bad, list(good.items()) + [("extra.bin", b"x")])
    assert any("unexpected" in p for p in fetch.verify_bundle(bad))
    # Sources binding broken inside the bundle.
    broken = dict(good)
    broken["sources.json"] = json.dumps({"artifacts": []}).encode()
    craft(bad, list(broken.items()))
    assert fetch.verify_bundle(bad) != []


def test_download_size_timeout_and_redirect_hosts(tmp_path, monkeypatch):
    entry = {
        "filename": "fake.onnx", "kind": "model", "arch": "any",
        "url": "https://deb.debian.org/fake.onnx", "max_bytes": 10,
    }
    man = {"fake.onnx": hashlib.sha256(b"right").hexdigest()}

    class Resp:
        def __init__(self, headers, chunks):
            self.headers = headers
            self._chunks = list(chunks)
        def __enter__(self):
            return self
        def __exit__(self, *exc):
            return False
        def geturl(self):
            return "https://deb.debian.org/fake.onnx"
        def read(self, _n):
            return self._chunks.pop(0) if self._chunks else b""

    # Content-Length over cap: refused before body download.
    monkeypatch.setattr(fetch, "_open_download",
                        lambda req, timeout: Resp({"Content-Length": "999"}, []))
    with pytest.raises(fetch.FetchError, match="size cap"):
        fetch.fetch_one(entry, tmp_path, man, timeout=5)
    # Streaming body over cap: aborted, partial deleted.
    monkeypatch.setattr(fetch, "_open_download",
                        lambda req, timeout: Resp({}, [b"x" * 11]))
    with pytest.raises(fetch.FetchError, match="size cap"):
        fetch.fetch_one(entry, tmp_path, man, timeout=5)
    assert not (tmp_path / "fake.onnx.part").exists()
    # Total timeout: a trickling body cannot stretch past the budget.
    import time as time_mod
    class Trickle(Resp):
        def read(self, _n):
            time_mod.sleep(0.15)
            return b"x"
    monkeypatch.setattr(fetch, "_open_download",
                        lambda req, timeout: Trickle({}, []))
    with pytest.raises(fetch.FetchError, match="total timeout"):
        fetch.fetch_one(entry, tmp_path, man, timeout=0.2)
    # Redirect to a disallowed host is refused at the hop.
    handler = fetch._AllowlistRedirectHandler()
    req = fetch.urllib.request.Request("https://deb.debian.org/fake.onnx")
    with pytest.raises(fetch.FetchError, match="allowlisted"):
        handler.redirect_request(
            req, None, 302, "Found", {}, "https://evil.example.com/x"
        )
    with pytest.raises(fetch.FetchError, match="allowlisted"):
        fetch._check_url("http://deb.debian.org/fake.onnx")
    with pytest.raises(fetch.FetchError, match="allowlisted"):
        fetch._check_url("https://user@deb.debian.org/fake.onnx")


def test_download_trickle_read1_shrinking_socket_timeout(tmp_path, monkeypatch):
    """A trickling body must not stretch past the total deadline.

    read() would block trying to fill the 1 MiB buffer; fetch must
    use read1 (one recv per call) and shrink the socket timeout to
    the remaining budget before every read, so the deadline is a
    hard total bound even when every recv succeeds just in time.
    """
    import time as time_mod

    entry = {
        "filename": "fake.onnx", "kind": "model", "arch": "any",
        "url": "https://deb.debian.org/fake.onnx",
    }
    man = {"fake.onnx": hashlib.sha256(b"right").hexdigest()}

    class Trickle:
        headers = {}

        def __init__(self):
            self.timeouts = []
            self.read_calls = 0

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def geturl(self):
            return "https://deb.debian.org/fake.onnx"

        def settimeout(self, value):
            self.timeouts.append(value)

        def read(self, _n):
            self.read_calls += 1
            raise AssertionError("fetch must use read1, not read")

        def read1(self, _n):
            time_mod.sleep(0.05)
            return b"x"

    trickle = Trickle()
    monkeypatch.setattr(fetch, "_open_download",
                        lambda req, timeout: trickle)
    start = time_mod.monotonic()
    with pytest.raises(fetch.FetchError, match="total timeout"):
        fetch.fetch_one(entry, tmp_path, man, timeout=0.22)
    elapsed = time_mod.monotonic() - start
    assert elapsed < 1.0
    assert trickle.read_calls == 0
    assert len(trickle.timeouts) >= 3
    # Socket timeout shrinks monotonically toward the deadline.
    assert trickle.timeouts == sorted(trickle.timeouts, reverse=True)
    assert trickle.timeouts[0] <= 0.22
    assert trickle.timeouts[-1] < trickle.timeouts[0]
    assert not (tmp_path / "fake.onnx.part").exists()

    # A socket-level timeout mid-body is the total timeout, not a
    # generic download failure, and the partial is deleted.
    class Stalling(Trickle):
        def read1(self, _n):
            raise TimeoutError("timed out")

    monkeypatch.setattr(fetch, "_open_download",
                        lambda req, timeout: Stalling())
    with pytest.raises(fetch.FetchError, match="total timeout"):
        fetch.fetch_one(entry, tmp_path, man, timeout=5)
    assert not (tmp_path / "fake.onnx.part").exists()


def test_dockerfile_static_pins():
    text = (DOC_WORKER / "Dockerfile").read_text()
    assert "python:3.12-slim-bookworm@sha256:" in text
    assert ":latest" not in text
    assert "ghcr.io/astral-sh/uv:0.14.0@sha256:" in text
    assert "uv sync --frozen" in text
    assert "INCLUDE_GHOSTSCRIPT" in text
    assert "verify_image_contents.py" in text
    assert "USER docworker" in text
    assert "fetch_models.py" in text and "--include deb" in text
    assert "--include font" in text
    # No pipe-to-shell installs, no public publish hints.
    assert "| sh" not in text and "| bash" not in text
    for pkg in (
        "poppler-utils=22.12.0-2+deb12u3",
        "qpdf=11.3.0-1+deb12u1",
        "ghostscript=10.0.0~dfsg-11+deb12u9",
        "libimage-exiftool-perl=12.57+dfsg-1",
    ):
        assert pkg in text
    assert "libvips" not in text and "libheif" not in text
    pyproject = (DOC_WORKER / "pyproject.toml").read_text()
    assert "rapidocr==3.10.1" in pyproject
    lock = (DOC_WORKER / "uv.lock").read_text()
    # RapidOCR wheel hash in the lock equals the manifest binding.
    assert manifest()["rapidocr-3.10.1-py3-none-any.whl"] in lock


def _fake_image_root(tmp_path: Path) -> Path:
    root = tmp_path / "root"
    doc_worker = root / "opt/remote-mcp/deploy/doc-worker"
    (doc_worker / "models").mkdir(parents=True)
    (doc_worker / "licenses").mkdir()
    # Copy the real ledger/licenses/manifest/sources so hashes bind.
    import shutil

    shutil.copy(DOC_WORKER / "ledger.json", doc_worker / "ledger.json")
    shutil.copytree(
        DOC_WORKER / "licenses", doc_worker / "licenses", dirs_exist_ok=True
    )
    shutil.copy(
        DOC_WORKER / "models/MANIFEST.sha256",
        doc_worker / "models/MANIFEST.sha256",
    )
    shutil.copy(
        DOC_WORKER / "models/sources.json", doc_worker / "models/sources.json"
    )
    notice_dir = root / "usr/share/doc/remote-mcp-doc-worker"
    notice_dir.mkdir(parents=True)
    (notice_dir / "NOTICE").write_text("notice\n")
    (notice_dir / "packages.txt").write_text("tesseract-ocr 5.3.0-2 amd64\n")
    copyright_path = root / "usr/share/doc/tesseract-ocr-eng/copyright"
    copyright_path.parent.mkdir(parents=True)
    copyright_path.write_text("fake copyright")
    exif_copyright = root / "usr/share/doc/libimage-exiftool-perl/copyright"
    exif_copyright.parent.mkdir(parents=True)
    exif_copyright.write_text("fake exiftool copyright")
    cjk_font = root / verify_image.CJK_FONT_REL
    cjk_font.parent.mkdir(parents=True)
    cjk_font.write_bytes(b"fake-noto-cjk-ttc")
    tessdata = root / "usr/share/tesseract-ocr/5/tessdata"
    tessdata.mkdir(parents=True)
    for lang in registry.TRAINEDDATA_LANGS:
        (tessdata / f"{lang}.traineddata").write_bytes(b"x")
    (root / "usr/bin").mkdir(parents=True)
    for binary in ("tesseract", "qpdf", "pdftotext", "pngquant", "exiftool"):
        path = root / "usr/bin" / binary
        path.write_text("#!/bin/sh\n")
        path.chmod(0o755)
    (root / "etc").mkdir()
    (root / "etc/passwd").write_text("docworker:x:10001:10001::/nonexistent:/usr/sbin/nologin\n")
    return root


def _verify(root: Path, **kwargs):
    return verify_image.verify(
        root,
        expect_ghostscript=kwargs.get("expect_ghostscript", False),
        traineddata_copyright_sha256=hashlib.sha256(b"fake copyright").hexdigest(),
        traineddata_langs=registry.TRAINEDDATA_LANGS,
        cjk_font_sha256=hashlib.sha256(b"fake-noto-cjk-ttc").hexdigest(),
        exiftool_copyright_sha256=hashlib.sha256(
            b"fake exiftool copyright"
        ).hexdigest(),
    )


def test_image_content_gate_pass_and_failures(tmp_path):
    root = _fake_image_root(tmp_path)
    assert _verify(root) == []

    # Standalone dict/font file fails (Decision F).
    stray = root / "opt/remote-mcp/.venv/lib/rapidocr/keys.dict"
    stray.parent.mkdir(parents=True)
    stray.write_text("x")
    problems = _verify(root)
    assert any("dict/font" in p for p in problems)
    stray.unlink()

    # Bundled rapidocr model not stripped fails.
    bundled = root / "opt/remote-mcp/.venv/lib/rapidocr/models/x.onnx"
    bundled.parent.mkdir(parents=True)
    bundled.write_bytes(b"x")
    assert any("not stripped" in p for p in _verify(root))
    bundled.unlink()

    # veraPDF artifact fails; its license text alone does not.
    verapdf = root / "opt/remote-mcp/verapdf.jar"
    verapdf.write_bytes(b"x")
    assert any("forbidden" in p for p in _verify(root))
    verapdf.unlink()

    # Allowlisted exact path with wrong hash fails (U2.1b).
    allowed = next(iter(verify_image._ALLOWED_EXACT))
    drift = root / allowed
    drift.parent.mkdir(parents=True, exist_ok=True)
    drift.write_bytes(b"drift")
    assert any("hash drift" in p for p in _verify(root))
    drift.unlink()

    # Ghostscript presence must match the build arg.
    assert any("ghostscript" in p for p in _verify(root, expect_ghostscript=True))
    (root / "usr/bin/gs").write_text("#!/bin/sh\n")
    (root / "usr/bin/gs").chmod(0o755)
    assert _verify(root, expect_ghostscript=True) == []

    # U3.5 Decision 4 gates: CJK font drift/missing, exiftool copyright drift,
    # and forbidden libvips/libheif dpkg packages fail closed.
    cjk_font = root / verify_image.CJK_FONT_REL
    cjk_font.write_bytes(b"tampered-font")
    assert any("CJK font hash mismatch" in p for p in _verify(root, expect_ghostscript=True))
    cjk_font.write_bytes(b"fake-noto-cjk-ttc")
    exif_cp = root / "usr/share/doc/libimage-exiftool-perl/copyright"
    exif_cp.write_text("tampered")
    assert any("exiftool copyright" in p for p in _verify(root, expect_ghostscript=True))
    exif_cp.write_text("fake exiftool copyright")
    pkgs = root / "usr/share/doc/remote-mcp-doc-worker/packages.txt"
    for bad_pkg in ("libvips42 8.14.1 amd64\n", "libheif1 1.15.1 amd64\n"):
        pkgs.write_text("tesseract-ocr 5.3.0-2 amd64\n" + bad_pkg)
        assert any("forbidden dpkg" in p for p in _verify(root, expect_ghostscript=True))
    pkgs.write_text("tesseract-ocr 5.3.0-2 amd64\n")
    assert _verify(root, expect_ghostscript=True) == []
