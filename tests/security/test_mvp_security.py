#!/usr/bin/env python3
"""U2.7 Part 1 security/isolation gate checks (synthetic/live-local).

Verifies, against the live rootless worker container and repo
artifacts: network=none, read-only rootfs, cap-drop ALL,
no-new-privileges, memory+swap pin, RO artifacts/models mounts,
gen_notice --check, and that the shipped config example is
fail-closed (enabled=false, profile/access off). Access,
session, cross-principal, symlink/hardlink, secret-echo and
audit-redaction behavior is covered by the Go suite
(internal/docpack u27_security_test.go + u13_review*_test.go);
this script is the container/artifact leg.

Usage: python3 tests/security/test_mvp_security.py [container]
"""
import json, os, pathlib, subprocess, sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
CONTAINER = sys.argv[1] if len(sys.argv) > 1 else "remote-mcp-doc-worker"

def main():
    env = dict(os.environ, DOCKER_HOST=f"unix:///run/user/{os.getuid()}/docker.sock")
    r = subprocess.run(["docker", "inspect", CONTAINER],
                       capture_output=True, text=True, env=env)
    assert r.returncode == 0, f"docker inspect failed: {r.stderr}"
    c = json.loads(r.stdout)[0]
    host, cfg = c["HostConfig"], c["Config"]
    checks = {
        "network_none": host["NetworkMode"] == "none",
        "readonly_rootfs": host["ReadonlyRootfs"] is True,
        "cap_drop_all": "ALL" in (host.get("CapDrop") or []),
        "no_new_privileges": any("no-new-privileges" in o
                                 for o in host.get("SecurityOpt") or []),
        "memory_swap_pinned": host["Memory"] > 0 and host["MemorySwap"] == host["Memory"],
        "pids_limit": (host.get("PidsLimit") or 0) > 0,
        "user_rootless_0_0": cfg.get("User") in ("0:0", "0", ""),
        "image_by_digest": "@sha256:" in cfg["Image"],
    }
    mounts = {m["Destination"]: m for m in c["Mounts"]}
    checks["artifacts_ro"] = mounts.get("/docstore/artifacts", {}).get("RW") is False
    checks["models_ro"] = mounts.get("/docstore/models", {}).get("RW") is False
    checks["jobs_rw"] = mounts.get("/docstore/jobs", {}).get("RW") is True
    # egress: network=none means no interfaces beyond loopback
    nets = c["NetworkSettings"]["Networks"]
    checks["no_networks"] = set(nets) <= {"none"}
    example = json.loads((ROOT / "deploy/config.example.json").read_text())
    pack = example["document_pack"]
    checks["example_fail_closed"] = (
        pack["enabled"] is False and pack["deployment_profile"] == "off"
        and pack["default_document_access"] == "off"
        and pack["loopback_document_access"] == "off")
    r = subprocess.run([sys.executable, "deploy/doc-worker/gen_notice.py", "--check"],
                       capture_output=True, text=True, cwd=ROOT)
    checks["gen_notice_check"] = r.returncode == 0
    print(json.dumps({"container": CONTAINER, "image": cfg["Image"],
                      "checks": checks}))
    failed = [k for k, v in checks.items() if not v]
    assert not failed, f"security checks failed: {failed}"
    print("security gate: pass")

if __name__ == "__main__":
    main()
