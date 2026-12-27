#!/usr/bin/env python3
"""MinerU basic runner via local CLI (server pre-started, tier=basic,
telemetry disabled, isolated HOME). Usage:
  HOME=/tmp/u43-mineru-home run_mineru.py FIXTURES_DIR OUT_JSON MINERU_BIN
Peak RSS = max sampled sum of VmRSS over mineru server processes."""
import json, os, subprocess, sys, threading, time
from pathlib import Path

from common import Timer, heading_in_markdown, parse_html_tables, \
    parse_markdown_tables

fix, out, mineru = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3]
gt = json.loads((fix / "ground_truth.json").read_text())
peak = {"mb": 0.0, "stop": False}


def sample_rss():
    while not peak["stop"]:
        total_kb = 0
        for proc in Path("/proc").glob("[0-9]*/cmdline"):
            try:
                cmd = proc.read_bytes().decode(errors="ignore")
                if "mineru" not in cmd or "run_mineru" in cmd:
                    continue
                status = (proc.parent / "status").read_text()
                for line in status.splitlines():
                    if line.startswith("VmRSS:"):
                        total_kb += int(line.split()[1])
            except (OSError, ValueError):
                continue
        peak["mb"] = max(peak["mb"], total_kb / 1024)
        time.sleep(0.5)


threading.Thread(target=sample_rss, daemon=True).start()
docs, cold = {}, None
tmp = Path("/tmp/u43-mineru-out")
tmp.mkdir(exist_ok=True)
for doc in gt["docs"]:
    md_path = tmp / f"{doc['id']}.md"
    md_path.unlink(missing_ok=True)
    with Timer() as t:
        r = subprocess.run(
            [mineru, "parse", str(fix / doc["file"]), "--tier", "basic",
             "--force", "--wait", "900", "-o", str(md_path)],
            capture_output=True, text=True, timeout=960,
            env={**os.environ, "OMP_NUM_THREADS": "4"})
    md = md_path.read_text() if md_path.exists() else ""
    tables = parse_markdown_tables(md) + parse_html_tables(md)
    docs[doc["id"]] = {
        "tables": tables, "text": md,
        "heading_found": heading_in_markdown(md, doc["title"]),
        "seconds": t.seconds,
        "error": None if md else (r.stderr or r.stdout)[-300:]}
    if cold is None:
        cold = t.seconds
    print(doc["id"], t.seconds, len(tables), flush=True)
peak["stop"] = True
time.sleep(0.6)
out.write_text(json.dumps(
    {"engine": "mineru-basic",
     "config": {"mineru": "4.5.6", "tier": "basic",
                "backend": "onnx (MinerU-4.5_models_onnx)",
                "invocation": "local CLI + managed parse-server 127.0.0.1",
                "telemetry": "disabled"},
     "cold_seconds": cold, "peak_rss_mb": round(peak["mb"], 1),
     "docs": docs}, indent=1, ensure_ascii=False))
print("peak_rss_mb", round(peak["mb"], 1))
