#!/usr/bin/env python3
"""U2.7 compiled-binary E2E (synthetic only).

Builds the Go binary, runs it in loopback mode against a real
worker socket (DOC_WORKER_SOCKET, default the live vm-doc worker
socket), then drives deploy/client.py: list-tools (63), upload a
synthetic receipt fixture, document_capabilities, scan_process,
document_ocr, document_pipeline(receipt_archive) with a numeric
field_override, job_status, download + SHA-256 parity.

Usage: python3 tests/e2e/test_mvp_e2e.py [--keep]
Exit 0 only if every leg passes; prints one JSON summary line.
"""
import hashlib, json, os, pathlib, socket, subprocess, sys, tempfile, time

ROOT = pathlib.Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "benchmarks/fixtures/samples/receipt_curled.png"

def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]; s.close(); return port

def run(cmd, **kw):
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=600, **kw)
    if r.returncode != 0:
        raise SystemExit(f"FAIL {' '.join(map(str, cmd))}\n{r.stdout[-3000:]}\n{r.stderr[-3000:]}")
    return r.stdout

def main():
    keep = "--keep" in sys.argv
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="u27-e2e-"))
    # Dedicated worker container with temp docstore mounts: the
    # live container mounts the live docstore and cannot see this
    # E2E server's temp artifacts.
    state_file = pathlib.Path.home() / ".local/share/remote-mcp/doc-worker-image.json"
    image = os.environ.get("DOC_WORKER_IMAGE") or (
        "remote-mcp-doc-worker@" + json.loads(state_file.read_text())["digest"])
    live_models = pathlib.Path.home() / ".local/share/remote-mcp/docstore/models"
    binary = tmp / "remote-mcp"
    run(["go", "build", "-trimpath", "-o", str(binary), "./cmd/remote-mcp"], cwd=ROOT)
    for d in ("docstore", "docstore/artifacts", "docstore/jobs",
              "docstore/cache", "inbox", "export", "state", "sock"):
        (tmp / d).mkdir(mode=0o700, parents=True)
    worker_sock = str(tmp / "sock/doc-worker.sock")
    docker_env = dict(os.environ,
                      DOCKER_HOST=f"unix:///run/user/{os.getuid()}/docker.sock")
    container = f"u27-e2e-worker-{os.getpid()}"
    run(["docker", "run", "-d", "--rm", "--name", container,
         "--network=none", "--read-only", "--cap-drop=ALL",
         "--security-opt=no-new-privileges:true", "--user=0:0",
         "--pids-limit=512", "--memory=3g", "--memory-swap=3g",
         "--cpus=4", "--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=128m",
         "-v", f"{tmp}/docstore/artifacts:/docstore/artifacts:ro",
         "-v", f"{live_models}:/docstore/models:ro",
         "-v", f"{tmp}/docstore/jobs:/docstore/jobs",
         "-v", f"{tmp}/docstore/cache:/docstore/cache",
         "-v", f"{tmp}/sock:/run/worker-sock",
         "-e", "REMOTE_MCP_PROFILE=vm-doc",
         "-e", "REMOTE_MCP_HEAVY_SLOTS=1", "-e", "REMOTE_MCP_LIGHT_SLOTS=2",
         "-e", "REMOTE_MCP_REQUIRE_MODELS=1",
         image], env=docker_env)
    deadline = time.time() + 60
    while not pathlib.Path(worker_sock).exists():
        if time.time() > deadline:
            raise SystemExit("e2e worker socket did not appear")
        time.sleep(0.5)
    port = free_port()
    config = {
        "token_sha256": hashlib.sha256(b"u27e2eAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").hexdigest(),
        "allowed_callers": ["node:loopback"],
        "audit_log": str(tmp / "state/audit.jsonl"),
        "disabled_tools": ["gpu_status", "docker_ps", "docker_logs",
                           "docker_stats", "docker_inspect", "docker_control"],
        "document_pack": {
            "config_version": 1, "enabled": True,
            "deployment_profile": "vm-doc",
            "default_document_access": "off",
            "loopback_document_access": "full",
            "principal_access": [],
            "artifact_visibility": "principal",
            "worker_socket": worker_sock,
            "docstore_dir": str(tmp / "docstore"),
            "allowed_roots": [str(tmp / "inbox")],
            "export_roots": [str(tmp / "export")],
            "allow_hardlinks": False,
            "max_input_bytes": 268435456, "max_docstore_bytes": 16106127360,
            "max_principal_bytes": 16106127360, "max_job_output_bytes": 536870912,
            "read_cache_ttl_minutes": 60, "ephemeral_sensitive_ttl_minutes": 60,
            "derivative_ttl_hours": 168, "job_ttl_hours": 72,
            "heavy_slots": 1, "light_slots": 2,
            "max_light_queue": 16, "max_heavy_queue": 16,
            "sync_timeout_ms": 25000, "max_wait_ms": 20000,
            "allow_ghostscript_fallback": False, "enable_docling": False,
            "enable_mineru": False, "enable_semantic_search": False,
            "enable_url_fetch": False,
        },
    }
    cfg = tmp / "config.json"; cfg.write_text(json.dumps(config)); cfg.chmod(0o600)
    proc = subprocess.Popen(
        [str(binary), "--config", str(cfg), "--listen", f"127.0.0.1:{port}",
         "--state-dir", str(tmp / "state")],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    summary = {}
    try:
        deadline = time.time() + 30
        while True:
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=1):
                    break
            except OSError:
                if time.time() > deadline or proc.poll() is not None:
                    raise SystemExit("server did not start: " +
                                     (proc.stdout.read() if proc.stdout else ""))
                time.sleep(0.2)
        sys.path.insert(0, str(ROOT / "deploy"))
        import client as client_mod
        example = json.loads((ROOT / "deploy/connector.example.json").read_text())
        config_client = {"provider": "custom.u27_e2e",
                         "endpoint": f"http://127.0.0.1:{port}/mcp",
                         "tools": set(example["tools"]),
                         "host": "127.0.0.1"}
        assert len(config_client["tools"]) == 63
        cli = client_mod.Client(
            config_client, opener=client_mod.build_client_opener({}),
            base_url=f"http://127.0.0.1:{port}",
            add_surrogate=lambda req, *a: req.add_header("Authorization", "Bearer u27e2eAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"))
        cli.initialize()
        tools = cli.list_tools()
        names = [t["name"] for t in tools.get("tools", [])]
        summary["tools_listed"] = len(names)
        # Served = 63 allowlist - 6 disabled docker/gpu - code_search
        # and 4 lsp_* (code_index/lsp disabled in this config) = 52.
        # Live vm-doc serves 57 (code_index+lsp enabled there).
        assert len(names) == 52, f"tools/list = {len(names)}, want 52: {sorted(names)}"
        assert set(names) <= config_client["tools"]

        def call(name, args):
            result = cli.call_tool(name, args)
            # Async tools: poll job_status to terminal (heavy OCR
            # can outlast the 20s wait_ms cap).
            job_id = _find(result, "job_id")
            deadline = time.time() + 300
            while job_id and _state(result) not in (
                    "completed", "failed", "cancelled", None) \
                    and time.time() < deadline:
                time.sleep(2)
                result = cli.call_tool("job_status", {"job_id": job_id})
            return result

        up = client_mod.upload_file(cli, str(FIXTURE))
        artifact = up["artifact_id"]; summary["uploaded"] = artifact
        caps = call("document_capabilities", {})
        summary["capabilities"] = str(caps)[:400]
        scan = call("scan_process", {"sources": [artifact], "profile": "receipt",
                                     "wait_ms": 20000})
        summary["scan_state"] = _state(scan)
        ocr = call("document_ocr", {"source": artifact, "wait_ms": 20000})
        summary["ocr_state"] = _state(ocr)
        pipe = call("document_pipeline", {
            "recipe": "receipt_archive", "inputs": [artifact],
            "overrides": {"field_overrides": {"0.total": 1100.55,
                                              "0.merchant": "Shop"}},
            "wait_ms": 20000})
        summary["pipeline_state"] = _state(pipe)
        job_id = _find(pipe, "job_id")
        if job_id:
            status = call("job_status", {"job_id": job_id})
            summary["job_status_state"] = _state(status)
        out_id = _find(pipe, "output_artifact_id") or _find(scan, "output_artifact_id")
        assert out_id, f"no output artifact in pipeline/scan: {summary} pipe={str(pipe)[:800]} scan={str(scan)[:800]}"
        dest = tmp / "downloaded.bin"
        client_mod.download_artifact(cli, out_id, str(dest))
        summary["download_bytes"] = dest.stat().st_size
        summary["download_sha256"] = hashlib.sha256(dest.read_bytes()).hexdigest()
        assert summary["download_sha256"] == out_id.removeprefix("sha256:"), \
            "download SHA-256 does not match artifact id"
        audit = (tmp / "state/audit.jsonl").read_text() if (tmp / "state/audit.jsonl").exists() else ""
        assert "1100.55" not in audit and "Shop" not in audit, "field_override leaked into audit log"
        summary["audit_redaction"] = "ok"
        for leg in ("scan_state", "ocr_state", "pipeline_state"):
            assert summary[leg] == "completed", f"{leg}={summary[leg]} summary={summary}"
        print(json.dumps({"e2e": "pass", **summary}))
    finally:
        proc.terminate()
        try: proc.wait(timeout=10)
        except subprocess.TimeoutExpired: proc.kill()
        subprocess.run(["docker", "rm", "-f", container],
                       capture_output=True, env=docker_env)
        if not keep:
            subprocess.run(["rm", "-rf", str(tmp)])
        else:
            print(f"kept {tmp}", file=sys.stderr)

def _find(obj, key):
    if isinstance(obj, dict):
        if isinstance(obj.get(key), str):
            return obj[key]
        for v in obj.values():
            r = _find(v, key)
            if r: return r
    if isinstance(obj, list):
        for v in obj:
            r = _find(v, key)
            if r: return r
    return None

def _state(obj):
    return _find(obj, "state")

if __name__ == "__main__":
    main()
