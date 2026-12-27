#!/usr/bin/env python3
"""U4.1 Pi (pi-doc) soak gate: fail-closed cgroup/RAM/coexistence proof.

Runs ON the Pi as user agent (stdlib only; transferred as a single file,
never a dev tree). It never restarts services, never enables document
access, and never allocates past the memory cap unless the container's
memory.max has first been verified to equal the cap exactly (both at
gate level and again inside the OOM probe, before any allocation).
Without that proof the OOM check is BLOCKED, because an unbounded
allocation could OOM co-resident services. OOM containment is proven
by the cgroup memory.events oom_kill counter delta where available.

A bare/partial invocation (missing --run-soak, --ocr-smoke, or
--image) is BLOCKED, never a pass: preflight alone proves nothing
about the container caps.

Document access must be provably off for BOTH instances: pi-node
(pre-gate) and pi-node-2 (permanently, profile must be off/absent).
Each instance's config path is read from its process cmdline
(--config flag); if the path cannot be determined or the file cannot
be read/parsed, the check is BLOCKED with the reason, never assumed.

Data-disk backing is verified by mount/device, not string prefix:
the realpath must sit under the realpath of /mnt/data, share its
st_dev, and that device must differ from / (a plain directory on the
SD card, or a symlink escaping to SD, fails).

Verdicts per check: pass / fail / blocked. Overall exit 0 only when
every required check passes; exit 2 when any check is blocked (gate
cannot be proven yet, e.g. cgroup_disable=memory in kernel cmdline);
exit 1 on any fail.

Caps (plan 3.3 pi-doc targets): MemoryMax=2048M, CPUQuota=250%,
TasksMax=128, docstore /mnt/data/agent/docstore (zero SD writes),
rootless UID 0:0 -> muse, pi-node-2 document access off.
"""
from __future__ import annotations

import argparse
import errno
import json
import os
import platform
import subprocess
import sys
import time
from pathlib import Path

MEMORY_MAX = 2048 * 1024 * 1024
CPU_QUOTA_PCT = 250
TASKS_MAX = 128
EXPANSION_ROOT = "/mnt/data"
SERVICE_PATTERNS = {
    "desktop-gateway": "desktop-gateway",
    "example-service": "example-service",
    "pi-node": "remote-mcp --hostname pi-node ",
    "pi-node-2": "remote-mcp --hostname pi-node-2",
    "torrenter": "transmission-daemon",
}


def verdict(name, status, detail):
    return {"name": name, "status": status, "detail": detail}


def parse_controllers(text):
    return set(text.split())


def memory_blocked_reason(controllers, cmdline):
    if "memory" in controllers:
        return None
    if "cgroup_disable=memory" in cmdline:
        return ("kernel cmdline has cgroup_disable=memory; remove it "
                "(and add cgroup_enable=memory if needed) and reboot "
                "(owner/root step) before MemoryMax/OOM can be proven")
    return "memory cgroup controller absent from cgroup.controllers"


def cpu_max_ok(text, quota_pct=CPU_QUOTA_PCT):
    parts = text.split()
    if len(parts) != 2 or parts[0] == "max":
        return False
    quota, period = int(parts[0]), int(parts[1])
    return period > 0 and abs(quota / period - quota_pct / 100.0) < 0.01


def pids_max_ok(text, tasks_max=TASKS_MAX):
    text = text.strip()
    return text.isdigit() and int(text) == tasks_max


def memory_max_ok(text, memory_max=MEMORY_MAX):
    text = text.strip()
    return text.isdigit() and int(text) == memory_max


def fork_refusal_ok(children, refused_errno, tasks_max=TASKS_MAX):
    """Forking must be refused (EAGAIN) near TasksMax, not far below it
    (cap tighter than claimed / probe broken) and never above it."""
    return (refused_errno == errno.EAGAIN
            and tasks_max - 16 <= children <= tasks_max)


def parse_memory_events(text):
    events = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1].isdigit():
            events[parts[0]] = int(parts[1])
    return events


def _existing_ancestor(path):
    p = path
    while not os.path.exists(p) and os.path.dirname(p) != p:
        p = os.path.dirname(p)
    return p


def expansion_check(path, expansion_root=EXPANSION_ROOT, root="/",
                    stat_fn=os.stat):
    """(ok, detail): realpath under expansion mount + device proof.

    String prefix alone is not proof: a symlink under /mnt/data
    pointing at the SD card, or /mnt/data itself being an
    unmounted directory on SD, must fail.
    """
    real = os.path.realpath(path)
    real_exp = os.path.realpath(expansion_root)
    under = real == real_exp or real.startswith(real_exp + os.sep)
    try:
        dev_path = stat_fn(_existing_ancestor(real)).st_dev
        dev_exp = stat_fn(_existing_ancestor(real_exp)).st_dev
        dev_root = stat_fn(root).st_dev
    except OSError as e:
        return False, f"path={path} realpath={real} stat_error={e}"
    ok = under and dev_path == dev_exp and dev_exp != dev_root
    return ok, (f"path={path} realpath={real} under_expansion={under} "
                f"st_dev={dev_path} expansion_st_dev={dev_exp} "
                f"root_st_dev={dev_root}")


def path_on_expansion(path, expansion_root=EXPANSION_ROOT):
    return expansion_check(path, expansion_root)[0]


def run(cmd, timeout=60):
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    return p.returncode, p.stdout.strip(), p.stderr.strip()


def service_pids():
    _, out, _ = run(["ps", "-eo", "pid=,args="])
    found = {}
    for name, pat in SERVICE_PATTERNS.items():
        pids = [int(l.split(None, 1)[0]) for l in out.splitlines()
                if pat in l and "pi_soak_gate" not in l]
        found[name] = sorted(pids)
    return found


def parse_config_flag(argv):
    """--config value from a process argv, or None if not present."""
    for i, arg in enumerate(argv):
        if arg in ("--config", "-config") and i + 1 < len(argv):
            return argv[i + 1]
        if arg.startswith(("--config=", "-config=")):
            return arg.split("=", 1)[1]
    return None


def process_args(pid):
    raw = Path(f"/proc/{pid}/cmdline").read_bytes()
    return [a.decode(errors="replace") for a in raw.split(b"\0") if a]


def instance_config_path(name, pids, home=None):
    """(path, blocked_reason): where this instance's config lives.

    The --config flag in the live process cmdline is authoritative.
    pi-node without the flag falls back to the documented default
    under muse's home. pi-node-2 runs as another user (nobody), so
    without an explicit --config its default depends on that user's
    HOME/XDG and cannot be proven from here: blocked, not guessed.
    """
    if pids:
        try:
            argv = process_args(pids[0])
        except OSError as e:
            return None, f"cannot read /proc/{pids[0]}/cmdline: {e}"
        cfg = parse_config_flag(argv)
        if cfg:
            return cfg, None
        if name != "pi-node":
            return None, (f"{name} pid={pids[0]} has no --config flag; "
                          "its default config path (other user's "
                          "HOME/XDG) cannot be proven from here")
    elif name != "pi-node":
        return None, f"{name} process not found; config path unknown"
    home = Path(home) if home else Path.home()
    return str(home / ".config/remote-mcp/config.json"), None


def document_off_check(name, cfg_path, blocked_reason=None,
                       strict_profile=False):
    """Document access provably off in one instance's config.

    Pass: document_pack absent (off by default), or enabled is
    explicitly false. Any enabled=true fails regardless of profile.
    A pack present without an explicit boolean enabled fails.
    strict_profile (pi-node-2, permanently off): deployment_profile
    must also be absent or "off". Unreadable/missing/malformed config
    is blocked with the reason. Detail never includes config values
    beyond enabled/profile (no tokens).
    """
    check = f"{name.replace('-', '_')}_document_access_off"
    if blocked_reason or not cfg_path:
        return verdict(check, "blocked",
                       blocked_reason or "config path unknown")
    try:
        data = json.loads(Path(cfg_path).read_text())
    except OSError as e:
        return verdict(check, "blocked",
                       f"config={cfg_path} unreadable: {e}")
    except ValueError as e:
        return verdict(check, "blocked",
                       f"config={cfg_path} malformed JSON: {e}")
    if not isinstance(data, dict):
        return verdict(check, "fail",
                       f"config={cfg_path} top level is not an object")
    if "document_pack" not in data or data["document_pack"] is None:
        return verdict(check, "pass",
                       f"config={cfg_path} document_pack absent (off)")
    pack = data["document_pack"]
    if not isinstance(pack, dict):
        return verdict(check, "fail",
                       f"config={cfg_path} document_pack is not an object")
    enabled = pack.get("enabled")
    profile = pack.get("deployment_profile")
    detail = (f"config={cfg_path} enabled={enabled!r} "
              f"deployment_profile={profile!r}")
    if enabled is True:
        return verdict(check, "fail", detail + " (enabled, any profile)")
    if enabled is not False:
        return verdict(check, "fail",
                       detail + " (enabled not explicitly false)")
    if strict_profile and profile not in (None, "off"):
        return verdict(check, "fail",
                       detail + " (permanently-off instance must have "
                                "deployment_profile off/absent)")
    return verdict(check, "pass", detail)


def preflight(args):
    checks = []
    machine = platform.machine()
    checks.append(verdict("arch_aarch64",
                          "pass" if machine == "aarch64" else "fail",
                          f"machine={machine}"))
    controllers = parse_controllers(
        Path("/sys/fs/cgroup/cgroup.controllers").read_text())
    cmdline = Path("/proc/cmdline").read_text()
    reason = memory_blocked_reason(controllers, cmdline)
    checks.append(verdict("memory_controller",
                          "blocked" if reason else "pass",
                          reason or "memory controller present"))
    for ctl in ("cpu", "pids"):
        checks.append(verdict(f"{ctl}_controller",
                              "pass" if ctl in controllers else "fail",
                              f"controllers={sorted(controllers)}"))
    rc, out, _ = run(["docker", "info", "--format",
                      "{{.DockerRootDir}}|{{.SecurityOptions}}"])
    root_dir, _, sec = out.partition("|")
    checks.append(verdict("docker_rootless",
                          "pass" if rc == 0 and "rootless" in sec else "fail",
                          f"security={sec}"))
    ok, detail = expansion_check(root_dir) if root_dir else (False, "no docker root")
    checks.append(verdict("docker_root_on_expansion",
                          "pass" if ok else "fail", detail))
    ok, detail = expansion_check(args.docstore)
    checks.append(verdict("docstore_on_expansion",
                          "pass" if ok else "fail", detail))
    pids = service_pids()
    cfg, why = instance_config_path("pi-node", pids.get("pi-node", []))
    checks.append(document_off_check("pi-node", cfg, why))
    cfg, why = instance_config_path("pi-node-2", pids.get("pi-node-2", []))
    checks.append(document_off_check("pi-node-2", cfg, why,
                                     strict_profile=True))
    for name, found in pids.items():
        checks.append(verdict(f"service_alive_{name}",
                              "pass" if found else "fail",
                              f"pids={found}"))
    if args.image:
        rc, out, err = run(["docker", "image", "inspect", args.image,
                            "--format", "{{.Architecture}} {{.Id}}"])
        arch = out.split()[0] if rc == 0 and out else ""
        checks.append(verdict("image_arm64",
                              "pass" if arch == "arm64" else "fail",
                              out or err))
    return checks, reason is None


CONTAINER_PROBE = r"""
import json, os, time
out = {}
out["uid"] = os.getuid(); out["gid"] = os.getgid()
for f in ("cpu.max", "pids.max", "memory.max"):
    try: out[f] = open(f"/sys/fs/cgroup/{f}").read().strip()
    except OSError as e: out[f] = f"absent:{e.errno}"
with open("/jobs/soak-probe.txt", "w") as fh: fh.write("u41\n")
out["wrote_jobs"] = True
kids = []
try:
    for _ in range(160):
        pid = os.fork()
        if pid == 0:
            time.sleep(2); os._exit(0)
        kids.append(pid)
except OSError as e:
    out["fork_refused_errno"] = e.errno
out["fork_children"] = len(kids)
for pid in kids:
    try: os.waitpid(pid, 0)
    except OSError: pass
print(json.dumps(out))
"""

# The OOM probe re-verifies memory.max inside the container BEFORE
# allocating; a mismatch exits 3 having allocated nothing. The parent
# stays small, forks the allocating child, and reads memory.events
# before/after so containment is proven by the oom_kill delta, not
# merely by the child dying.
OOM_PROBE = r"""
import json, os, signal, sys
MEMORY_MAX = __MEMORY_MAX__
def read(path):
    try: return open(path).read().strip()
    except OSError: return None
def oom_kill():
    text = read("/sys/fs/cgroup/memory.events")
    if text is None: return None
    for line in text.splitlines():
        k, _, v = line.partition(" ")
        if k == "oom_kill" and v.strip().isdigit(): return int(v)
    return None
mm = read("/sys/fs/cgroup/memory.max")
if mm != str(MEMORY_MAX):
    print(json.dumps({"allocated": False, "memory_max": mm,
                      "reason": "memory.max not verified; not allocating"}))
    sys.exit(3)
before = oom_kill()
pid = os.fork()
if pid == 0:
    try:
        with open("/proc/self/oom_score_adj", "w") as fh: fh.write("1000")
    except OSError: pass
    x = bytearray(2600 * 1024 * 1024)
    for i in range(0, len(x), 4096): x[i] = 1
    os._exit(0)  # survived past the cap
_, status = os.waitpid(pid, 0)
after = oom_kill()
print(json.dumps({
    "allocated": True, "memory_max": mm,
    "child_signal": os.WTERMSIG(status) if os.WIFSIGNALED(status) else None,
    "child_exit": os.WEXITSTATUS(status) if os.WIFEXITED(status) else None,
    "oom_kill_before": before, "oom_kill_after": after,
    "oom_kill_delta": (after - before)
        if before is not None and after is not None else None,
}))
""".replace("__MEMORY_MAX__", str(MEMORY_MAX))


def container_soak(args, memory_controller):
    checks = []
    jobs = Path(args.docstore) / "jobs"
    jobs.mkdir(parents=True, exist_ok=True)
    probe_file = jobs / "soak-probe.txt"
    if probe_file.exists():
        probe_file.unlink()
    before = service_pids()
    cmd = ["docker", "run", "--rm", "--name", "u41-soak-probe",
           "--network=none", "--read-only", "--cap-drop=ALL",
           "--security-opt=no-new-privileges:true", "--user", "0:0",
           f"--memory={MEMORY_MAX}", f"--cpus={CPU_QUOTA_PCT / 100}",
           f"--pids-limit={TASKS_MAX}",
           "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=128m",
           "-v", f"{jobs}:/jobs:rw",
           "--entrypoint", "python3", args.image, "-c", CONTAINER_PROBE]
    rc, out, err = run(cmd, timeout=180)
    if rc != 0:
        return [verdict("container_probe_runs", "fail", err[-500:])]
    data = json.loads(out.splitlines()[-1])
    checks.append(verdict("container_uid_rootless_zero",
                          "pass" if data["uid"] == 0 and data["gid"] == 0
                          else "fail", f"uid={data['uid']} gid={data['gid']}"))
    owner = probe_file.stat().st_uid if probe_file.exists() else -1
    checks.append(verdict("bind_ownership_maps_to_muse",
                          "pass" if owner == os.getuid() else "fail",
                          f"host_owner_uid={owner} muse_uid={os.getuid()}"))
    checks.append(verdict("cpu_quota_250pct",
                          "pass" if cpu_max_ok(data.get("cpu.max", ""))
                          else "fail", f"cpu.max={data.get('cpu.max')}"))
    checks.append(verdict("tasks_max_128",
                          "pass" if pids_max_ok(data.get("pids.max", ""))
                          else "fail", f"pids.max={data.get('pids.max')}"))
    children = data.get("fork_children", -1)
    refused = data.get("fork_refused_errno")
    checks.append(verdict("tasks_fork_refusal_near_max",
                          "pass" if fork_refusal_ok(children, refused)
                          else "fail",
                          f"fork_children={children} "
                          f"fork_refused_errno={refused} "
                          f"tasks_max={TASKS_MAX}"))
    if not memory_controller:
        checks.append(verdict("memory_max_2048m", "blocked",
                              f"memory.max={data.get('memory.max')} "
                              "(controller absent; not enforced)"))
        checks.append(verdict("oom_containment", "blocked",
                              "skipped: allocating past cap without memory "
                              "cgroup could OOM co-resident services"))
    else:
        mm_ok = memory_max_ok(data.get("memory.max", ""))
        checks.append(verdict("memory_max_2048m",
                              "pass" if mm_ok else "fail",
                              f"memory.max={data.get('memory.max')}"))
        checks.append(oom_check(args, memory_max_verified=mm_ok))
    after = service_pids()
    same = all(before[k] == after[k] and after[k] for k in before)
    checks.append(verdict("coexistence_services_unchanged",
                          "pass" if same else "fail",
                          f"before={before} after={after}"))
    if probe_file.exists():
        probe_file.unlink()
    return checks


def oom_verdict(data, rc, out, err):
    if not data or not data.get("allocated"):
        return verdict("oom_containment", "blocked",
                       f"probe did not allocate: rc={rc} data={data} "
                       f"err={err[-200:]}")
    killed = data.get("child_signal") == 9
    delta = data.get("oom_kill_delta")
    detail = (f"child_signal={data.get('child_signal')} "
              f"child_exit={data.get('child_exit')} "
              f"oom_kill {data.get('oom_kill_before')}->"
              f"{data.get('oom_kill_after')} delta={delta}")
    if not killed:
        return verdict("oom_containment", "fail",
                       detail + " (allocator was not OOM-killed)")
    if delta is None:
        return verdict("oom_containment", "pass",
                       detail + " (memory.events unavailable; kill only)")
    if delta >= 1:
        return verdict("oom_containment", "pass", detail)
    return verdict("oom_containment", "fail",
                   detail + " (killed but cgroup oom_kill did not "
                            "increase; containment not proven)")


def oom_check(args, memory_max_verified=False):
    if not memory_max_verified:
        return verdict("oom_containment", "blocked",
                       "skipped: memory.max not verified equal to "
                       f"{MEMORY_MAX}; allocating past an unverified "
                       "cap could OOM co-resident services")
    cmd = ["docker", "run", "--rm", "--name", "u41-oom-probe",
           "--network=none", "--read-only", "--cap-drop=ALL",
           "--security-opt=no-new-privileges:true", "--user", "0:0",
           f"--memory={MEMORY_MAX}", "--memory-swap", f"{MEMORY_MAX}",
           f"--cpus={CPU_QUOTA_PCT / 100}", f"--pids-limit={TASKS_MAX}",
           "--entrypoint", "python3", args.image, "-c", OOM_PROBE]
    rc, out, err = run(cmd, timeout=300)
    data = None
    if out:
        try:
            data = json.loads(out.splitlines()[-1])
        except ValueError:
            data = None
    return oom_verdict(data, rc, out, err)


def ocr_smoke(args):
    script = (
        "from PIL import Image, ImageDraw\n"
        "im=Image.new('RGB',(800,200),'white')\n"
        "ImageDraw.Draw(im).text((20,80),'U41 PI OCR SMOKE',fill='black')\n"
        "im.save('/tmp/smoke.png')\n"
        "import subprocess\n"
        "print(subprocess.run(['tesseract','/tmp/smoke.png','stdout'],"
        "capture_output=True,text=True).stdout)\n")
    cmd = ["docker", "run", "--rm", "--name", "u41-ocr-smoke",
           "--network=none", "--read-only", "--cap-drop=ALL",
           "--security-opt=no-new-privileges:true", "--user", "0:0",
           f"--memory={MEMORY_MAX}", f"--cpus={CPU_QUOTA_PCT / 100}",
           f"--pids-limit={TASKS_MAX}",
           "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=128m",
           "--entrypoint", "python3", args.image, "-c", script]
    rc, out, err = run(cmd, timeout=300)
    ok = rc == 0 and "OCR" in out.upper()
    return verdict("ocr_smoke_1page", "pass" if ok else "fail",
                   f"rc={rc} out={out.strip()[-200:]} err={err[-200:]}")


def invocation_check(args):
    """A pass requires the full gate: soak + OCR smoke + image."""
    missing = []
    if not args.run_soak:
        missing.append("--run-soak")
    if not args.ocr_smoke:
        missing.append("--ocr-smoke")
    if not args.image:
        missing.append("--image")
    if missing:
        return verdict("gate_invocation_complete", "blocked",
                       "incomplete invocation, missing "
                       + ", ".join(missing)
                       + "; preflight alone cannot pass the gate")
    return verdict("gate_invocation_complete", "pass",
                   "--run-soak --ocr-smoke --image all present")


def overall_status(checks):
    statuses = [c["status"] for c in checks]
    return ("fail" if "fail" in statuses else
            "blocked" if "blocked" in statuses else "pass")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--image", default="")
    ap.add_argument("--docstore", default="/mnt/data/agent/docstore")
    ap.add_argument("--run-soak", action="store_true")
    ap.add_argument("--ocr-smoke", action="store_true")
    args = ap.parse_args(argv)
    checks = [invocation_check(args)]
    pre, memory_controller = preflight(args)
    checks += pre
    if args.run_soak and args.image:
        checks += container_soak(args, memory_controller)
    if args.ocr_smoke and args.image:
        checks.append(ocr_smoke(args))
    overall = overall_status(checks)
    print(json.dumps({"gate": "u41-pi-soak", "overall": overall,
                      "ts": int(time.time()), "checks": checks}, indent=2))
    return {"pass": 0, "fail": 1, "blocked": 2}[overall]


if __name__ == "__main__":
    sys.exit(main())
