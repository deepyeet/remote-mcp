#!/usr/bin/env python3
"""Docling standard-pipeline runner (in-process, converter reused).
Usage: HF_HOME=/tmp/u43-docling-home run_docling.py FIXTURES_DIR OUT_JSON
Config: OCR on (auto -> RapidOCR), TableFormer accurate, layout Heron,
enrichments off, remote services disabled, 4 threads."""
import json, sys
from pathlib import Path

from docling.datamodel.base_models import InputFormat
from docling.datamodel.pipeline_options import PdfPipelineOptions, RapidOcrOptions
from docling.document_converter import DocumentConverter, PdfFormatOption

from common import Timer, heading_in_markdown, peak_rss_mb

fix, out = Path(sys.argv[1]), Path(sys.argv[2])
gt = json.loads((fix / "ground_truth.json").read_text())
opts = PdfPipelineOptions(
    do_ocr=True, do_table_structure=True,
    do_code_enrichment=False, do_formula_enrichment=False,
    do_picture_classification=False, do_picture_description=False,
    enable_remote_services=False,
    # Explicit ONNX RapidOCR: the standard extra alone ships no
    # onnxruntime, auto-OCR then falls back to a torch checkpoint that
    # torch 2.16 refuses (weights_only) and conversion fails on docs
    # where OCR triggers. The docling[rapidocr] extra provides it.
    ocr_options=RapidOcrOptions(backend="onnxruntime"))
opts.accelerator_options.num_threads = 4
opts.accelerator_options.device = "cpu"
converter = DocumentConverter(format_options={
    InputFormat.PDF: PdfFormatOption(pipeline_options=opts)})
docs, cold = {}, None
for doc in gt["docs"]:
    with Timer() as t:
        try:
            result = converter.convert(fix / doc["file"])
            d = result.document
            md = d.export_to_markdown()
            tables = [[[cell.text for cell in row]
                       for row in tab.data.grid] for tab in d.tables]
            heading = heading_in_markdown(md, doc["title"]) or any(
                str(getattr(item, "label", "")) in
                ("title", "section_header", "DocItemLabel.TITLE",
                 "DocItemLabel.SECTION_HEADER")
                and doc["title"][:12] in getattr(item, "text", "")
                for item in d.texts)
            docs[doc["id"]] = {"tables": tables, "text": md,
                               "heading_found": heading}
        except Exception as e:  # noqa: BLE001 - recorded, not hidden
            docs[doc["id"]] = {"tables": [], "text": "",
                               "heading_found": False,
                               "error": f"{type(e).__name__}: {e}"[:300]}
    docs[doc["id"]]["seconds"] = t.seconds
    if cold is None:
        cold = t.seconds
    print(doc["id"], t.seconds, len(docs[doc["id"]]["tables"]),
          docs[doc["id"]].get("error", ""), flush=True)
out.write_text(json.dumps(
    {"engine": "docling-standard",
     "config": {"docling": "2.159.2", "pipeline": "standard",
                "layout": "docling-layout-heron (transformers)",
                "table": "TableFormer accurate, cell matching on",
                "ocr": "on, auto (RapidOCR)", "threads": 4,
                "device": "cpu", "remote_services": False},
     "cold_seconds": cold, "peak_rss_mb": peak_rss_mb(), "docs": docs},
    indent=1, ensure_ascii=False))
print("peak_rss_mb", peak_rss_mb())
