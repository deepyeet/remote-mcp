#!/usr/bin/env python3
"""Baseline: current pipeline pdfplumber table extraction (worker/ops/extract.py
uses pdfplumber tables). Usage: run_baseline.py FIXTURES_DIR OUT_JSON"""
import json, sys
from pathlib import Path

import pdfplumber

from common import Timer, peak_rss_mb

fix, out = Path(sys.argv[1]), Path(sys.argv[2])
gt = json.loads((fix / "ground_truth.json").read_text())
docs, cold = {}, None
for doc in gt["docs"]:
    with Timer() as t:
        try:
            with pdfplumber.open(fix / doc["file"]) as pdf:
                page = pdf.pages[0]
                tables = page.extract_tables() or []
                text = page.extract_text() or ""
            tables = [[[c or "" for c in row] for row in tab]
                      for tab in tables]
            docs[doc["id"]] = {"tables": tables, "text": text,
                               "heading_found": False}
        except Exception as e:  # noqa: BLE001 - recorded, not hidden
            docs[doc["id"]] = {"tables": [], "text": "",
                               "heading_found": False,
                               "error": f"{type(e).__name__}: {e}"}
    docs[doc["id"]]["seconds"] = t.seconds
    if cold is None:
        cold = t.seconds
    print(doc["id"], t.seconds, len(docs[doc["id"]]["tables"]))
out.write_text(json.dumps(
    {"engine": "pdfplumber-baseline",
     "config": {"pdfplumber": pdfplumber.__version__,
                "method": "extract_tables() default settings, page 1"},
     "cold_seconds": cold, "peak_rss_mb": peak_rss_mb(), "docs": docs},
    indent=1, ensure_ascii=False))
print("peak_rss_mb", peak_rss_mb())
