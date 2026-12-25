# Phase 0 report

The U0.4 Phase 0 prototype report lives at
[`docs/u04-prototype-report.md`](../docs/u04-prototype-report.md)
(single source; this file is only a pointer so the plan v2 file list
resolves). **Gate verdict: FAIL as scored (673/675)** on the run-once
held-out test split; engine defaults in the report are provisional
and expire before U2.3/U2.4, pending a fresh held-out amendment.
Durable tune artifacts are retained in `benchmarks/gate-artifacts/`
(machine-readable summary + contact sheet, tune-only generation);
test-split run artifacts stay gitignored under `benchmarks/out/`
with SHA-256 hashes recorded in the report, and are not regenerated.
