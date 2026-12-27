import errno
import json
import os
import sys
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import pi_soak_gate as g


def test_memory_blocked_cmdline():
    r = g.memory_blocked_reason({"cpu", "pids"}, "console=tty cgroup_disable=memory")
    assert r and "cgroup_disable=memory" in r


def test_memory_present():
    assert g.memory_blocked_reason({"memory", "cpu", "pids"}, "") is None


def test_cpu_max():
    assert g.cpu_max_ok("250000 100000")
    assert not g.cpu_max_ok("max 100000")
    assert not g.cpu_max_ok("100000 100000")


def test_pids_memory_max():
    assert g.pids_max_ok("128") and not g.pids_max_ok("max")
    assert g.memory_max_ok(str(2048 * 1024 * 1024))
    assert not g.memory_max_ok("max")
    assert not g.memory_max_ok("absent:2")


def test_caps_match_plan():
    assert g.MEMORY_MAX == 2048 * 1024 * 1024
    assert g.CPU_QUOTA_PCT == 250 and g.TASKS_MAX == 128


# --- (1) OOM probe: no allocation without verified memory.max ---

def test_oom_check_never_runs_unverified(monkeypatch):
    def boom(*a, **k):
        raise AssertionError("docker run must not happen unverified")
    monkeypatch.setattr(g, "run", boom)
    args = SimpleNamespace(image="img")
    for verified in (False,):
        v = g.oom_check(args, memory_max_verified=verified)
        assert v["status"] == "blocked"
    assert g.oom_check(args)["status"] == "blocked"  # default unverified


def test_oom_probe_verifies_memory_max_before_allocating():
    probe = g.OOM_PROBE
    assert probe.index("memory.max") < probe.index("bytearray")
    assert "memory.events" in probe and "oom_kill" in probe
    assert str(g.MEMORY_MAX) in probe


def test_parse_memory_events():
    ev = g.parse_memory_events("low 0\nhigh 3\nmax 5\noom 1\noom_kill 2\n")
    assert ev == {"low": 0, "high": 3, "max": 5, "oom": 1, "oom_kill": 2}


def test_oom_verdict_requires_kill_and_delta():
    base = {"allocated": True, "child_signal": 9, "child_exit": None,
            "oom_kill_before": 0, "oom_kill_after": 1, "oom_kill_delta": 1}
    assert g.oom_verdict(base, 0, "", "")["status"] == "pass"
    # Killed but cgroup counter flat: containment not proven.
    assert g.oom_verdict({**base, "oom_kill_after": 0,
                          "oom_kill_delta": 0}, 0, "", "")["status"] == "fail"
    # Allocator survived past the cap.
    assert g.oom_verdict({**base, "child_signal": None, "child_exit": 0},
                         0, "", "")["status"] == "fail"
    # memory.events unavailable: kill alone passes, noted in detail.
    v = g.oom_verdict({**base, "oom_kill_before": None,
                       "oom_kill_after": None, "oom_kill_delta": None},
                      0, "", "")
    assert v["status"] == "pass" and "unavailable" in v["detail"]
    # Probe refused to allocate (memory.max mismatch): blocked.
    v = g.oom_verdict({"allocated": False, "memory_max": "max"},
                      3, "", "")
    assert v["status"] == "blocked"


# --- (2) Bare/partial invocation can never exit 0 ---

def _args(**kw):
    base = dict(image="", docstore="/mnt/data/agent/docstore",
                run_soak=False, ocr_smoke=False)
    return SimpleNamespace(**{**base, **kw})


def test_invocation_check_blocked_when_incomplete():
    for kw in ({}, {"run_soak": True}, {"ocr_smoke": True},
               {"image": "img"}, {"run_soak": True, "ocr_smoke": True},
               {"run_soak": True, "image": "img"},
               {"ocr_smoke": True, "image": "img"}):
        assert g.invocation_check(_args(**kw))["status"] == "blocked", kw
    full = _args(run_soak=True, ocr_smoke=True, image="img")
    assert g.invocation_check(full)["status"] == "pass"


def test_main_bare_invocation_never_zero(monkeypatch, capsys):
    monkeypatch.setattr(g, "preflight",
                        lambda a: ([g.verdict("x", "pass", "")], True))
    assert g.main([]) == 2
    out = json.loads(capsys.readouterr().out)
    assert out["overall"] == "blocked"
    assert g.main(["--run-soak"]) == 2
    capsys.readouterr()


def test_main_full_invocation_can_pass(monkeypatch, capsys):
    monkeypatch.setattr(g, "preflight",
                        lambda a: ([g.verdict("x", "pass", "")], True))
    monkeypatch.setattr(g, "container_soak",
                        lambda a, m: [g.verdict("s", "pass", "")])
    monkeypatch.setattr(g, "ocr_smoke",
                        lambda a: g.verdict("o", "pass", ""))
    assert g.main(["--run-soak", "--ocr-smoke", "--image", "img"]) == 0
    capsys.readouterr()


# --- (3) pi-node / pi-node-2 document-off, tightened ---

def _cfg(tmp_path, data):
    p = tmp_path / "config.json"
    p.write_text(data if isinstance(data, str) else json.dumps(data))
    return str(p)


def test_document_off_absent_pack_passes(tmp_path):
    v = g.document_off_check("pi-node-2", _cfg(tmp_path, {"token_sha256": "x"}),
                             strict_profile=True)
    assert v["status"] == "pass" and "x" not in v["detail"].split("config=")[-1]


def test_document_off_enabled_any_profile_fails(tmp_path):
    for profile in ("pi-doc", "vm-doc", "off", None):
        pack = {"enabled": True}
        if profile:
            pack["deployment_profile"] = profile
        for strict in (False, True):
            v = g.document_off_check("pi-node", _cfg(tmp_path,
                                     {"document_pack": pack}),
                                     strict_profile=strict)
            assert v["status"] == "fail", (profile, strict)


def test_document_off_disabled_profile_rules(tmp_path):
    pack = {"enabled": False, "deployment_profile": "pi-doc"}
    # pi-node pre-gate: access off, staged profile tolerated.
    assert g.document_off_check(
        "pi-node", _cfg(tmp_path, {"document_pack": pack}))["status"] == "pass"
    # pi-node-2 permanently off: armed profile fails even when disabled.
    assert g.document_off_check(
        "pi-node-2", _cfg(tmp_path, {"document_pack": pack}),
        strict_profile=True)["status"] == "fail"
    pack = {"enabled": False, "deployment_profile": "off"}
    assert g.document_off_check(
        "pi-node-2", _cfg(tmp_path, {"document_pack": pack}),
        strict_profile=True)["status"] == "pass"


def test_document_off_missing_enabled_fails(tmp_path):
    v = g.document_off_check("pi-node", _cfg(
        tmp_path, {"document_pack": {"deployment_profile": "off"}}))
    assert v["status"] == "fail"


def test_document_off_unreadable_blocked(tmp_path):
    missing = str(tmp_path / "nope.json")
    assert g.document_off_check("pi-node-2", missing,
                                strict_profile=True)["status"] == "blocked"
    bad = _cfg(tmp_path, "{not json")
    assert g.document_off_check("pi-node-2", bad,
                                strict_profile=True)["status"] == "blocked"
    v = g.document_off_check("pi-node-2", None, "no --config flag",
                             strict_profile=True)
    assert v["status"] == "blocked" and "no --config" in v["detail"]


def test_parse_config_flag():
    assert g.parse_config_flag(["remote-mcp", "--config", "/a/b.json"]) == "/a/b.json"
    assert g.parse_config_flag(["remote-mcp", "--config=/a/b.json"]) == "/a/b.json"
    assert g.parse_config_flag(["remote-mcp", "-config", "/a/b.json"]) == "/a/b.json"
    assert g.parse_config_flag(["remote-mcp", "--hostname", "pi-node-2"]) is None


def test_instance_config_path_pi_node_2(monkeypatch):
    monkeypatch.setattr(g, "process_args",
                        lambda pid: ["remote-mcp", "--hostname", "pi-node-2",
                                     "--config", "/home/nobody/cfg.json"])
    path, why = g.instance_config_path("pi-node-2", [123])
    assert path == "/home/nobody/cfg.json" and why is None
    # No --config: another user's default is not guessable -> blocked.
    monkeypatch.setattr(g, "process_args",
                        lambda pid: ["remote-mcp", "--hostname", "pi-node-2"])
    path, why = g.instance_config_path("pi-node-2", [123])
    assert path is None and "cannot be proven" in why
    # No process at all -> blocked.
    path, why = g.instance_config_path("pi-node-2", [])
    assert path is None and why
    # pi-node falls back to the documented default under muse's home.
    path, why = g.instance_config_path("pi-node", [], home="/home/agent")
    assert path == "/home/agent/.config/remote-mcp/config.json" and why is None


# --- (4) Expansion: mount/device, not string prefix ---

def _fake_stat(devs):
    def stat_fn(path):
        return SimpleNamespace(st_dev=devs[os.path.realpath(path)])
    return stat_fn


def test_expansion_device_proof(tmp_path):
    exp = tmp_path / "expansion"
    doc = exp / "muse" / "docstore"
    doc.mkdir(parents=True)
    root = tmp_path / "rootfs"
    root.mkdir()
    devs = {str(exp): 200, str(doc): 200, str(root): 100,
            str(tmp_path): 100}
    ok, detail = g.expansion_check(str(doc), str(exp), str(root),
                                   stat_fn=_fake_stat(devs))
    assert ok, detail
    # Expansion root on the same device as / = unmounted dir on SD.
    devs[str(exp)] = devs[str(doc)] = 100
    ok, _ = g.expansion_check(str(doc), str(exp), str(root),
                              stat_fn=_fake_stat(devs))
    assert not ok


def test_expansion_symlink_escape_fails(tmp_path):
    exp = tmp_path / "expansion"
    exp.mkdir()
    sd = tmp_path / "sd" / "docstore"
    sd.mkdir(parents=True)
    link = exp / "docstore"
    link.symlink_to(sd, target_is_directory=True)
    # String prefix says expansion; realpath/device say SD.
    assert str(link).startswith(str(exp) + os.sep)
    ok, detail = g.expansion_check(str(link), str(exp), str(tmp_path))
    assert not ok and "under_expansion=False" in detail


def test_expansion_outside_and_traversal_fail(tmp_path):
    exp = tmp_path / "expansion"
    exp.mkdir()
    assert not g.path_on_expansion(str(tmp_path / "etc"), str(exp))
    assert not g.path_on_expansion(str(exp / ".." / "etc"), str(exp))
    # Nonexistent docstore under a real expansion mount: ancestor proof.
    devs = {str(exp): 200, str(tmp_path): 100}
    ok, _ = g.expansion_check(str(exp / "muse" / "docstore"), str(exp),
                              str(tmp_path), stat_fn=_fake_stat(devs))
    assert ok


# --- Fork refusal near TasksMax ---

def test_fork_refusal_near_max():
    assert g.fork_refusal_ok(127, errno.EAGAIN)
    assert g.fork_refusal_ok(112, errno.EAGAIN)
    assert not g.fork_refusal_ok(111, errno.EAGAIN)   # refused too early
    assert not g.fork_refusal_ok(160, None)           # never refused
    assert not g.fork_refusal_ok(127, errno.ENOMEM)   # wrong refusal
    assert not g.fork_refusal_ok(129, errno.EAGAIN)   # above cap
