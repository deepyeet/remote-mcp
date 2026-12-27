# U4.3 layout escalation benchmark

Synthetic-only Docling vs MinerU-basic vs pdfplumber-baseline evaluation.
See `REPORT.md` for method, results, license review, and recommendation.
`enable_docling` / `enable_mineru` remain `false`; nothing here enables,
adopts, merges, or deploys either engine.

## Reproduce (vm-host, isolated venvs, pinned versions in pins.json)

```bash
cd benchmarks/layout_escalation
uv venv /tmp/u43-venv-baseline --python 3.12
uv pip install --python /tmp/u43-venv-baseline/bin/python \
  pdfplumber==0.11.11 reportlab==5.2.0 Pillow==13.0.0
/tmp/u43-venv-baseline/bin/python generate_fixtures.py /tmp/u43-fixtures
python3 -m unittest test_score -v
/tmp/u43-venv-baseline/bin/python run_baseline.py \
  /tmp/u43-fixtures results/pdfplumber-baseline.json

# MinerU basic (local managed parse-server; telemetry off; no remote)
uv venv /tmp/u43-venv-mineru --python 3.12
uv pip install --python /tmp/u43-venv-mineru/bin/python mineru==4.5.6
export HOME=/tmp/u43-mineru-home
/tmp/u43-venv-mineru/bin/mineru server start
/tmp/u43-venv-mineru/bin/mineru telemetry disable
/tmp/u43-venv-mineru/bin/mineru-kit models download \
  --tier basic --source huggingface
/tmp/u43-venv-mineru/bin/mineru config set parse_server.local.managed_tier basic
/tmp/u43-venv-mineru/bin/mineru config set parse_server.local.mode managed
python3 run_mineru.py /tmp/u43-fixtures results/mineru-basic.json \
  /tmp/u43-venv-mineru/bin/mineru
/tmp/u43-venv-mineru/bin/mineru server stop

# Docling standard (CPU torch; explicit ONNX RapidOCR — see run_docling.py)
uv venv /tmp/u43-venv-docling --python 3.12
uv pip install --torch-backend cpu \
  --python /tmp/u43-venv-docling/bin/python \
  docling==2.159.2 onnxruntime==1.32.0
HF_HOME=/tmp/u43-docling-home /tmp/u43-venv-docling/bin/python \
  run_docling.py /tmp/u43-fixtures results/docling-standard.json

python3 score.py /tmp/u43-fixtures/ground_truth.json results/*.json
```

Fixtures are regenerated deterministically (seed 20261227); PDFs are not
committed, `ground_truth.json` is. Held-out v2/v3-supp corpora are spent
and must never be rescored; no private receipts are used.
