# Reproducibility Guide

Run commands from the repository root.

## 1. Implementation self-tests

    python spaceids_n12_r1.py --test-only
    python spaceids_placement_benchmark.py --test-only
    python spaceids_c3_audit_v2.py --test-only
    python spaceids_c3_prepare.py --test-only
    python spaceids_c3_campaign.py --test-only
    python spaceids_n16/n16_compete.py --self-test
    python spaceids_n20/n20_online.py --self-test

## 2. Historical communication audit

    python spaceids_c3_audit_v2.py --root . --out reproduction_output/c3_audit_v2

Compare the reproduced report with results/c3_audit_v2/report.json.

Expected:
- 78 archived capture files.
- 32 executions.
- 101,686 communication records.
- 837 historical local transmission attempts.

## 3. Generalized reconstruction

    python spaceids_n12_r1.py --cases 100 --out reproduction_output/n12_r1

Compare per_seed.csv, summary.csv and cases.jsonl against
results/n12_r1/.

Expected:
- 216,000 total cases.
- 189,000 within-budget cases.
- 159,318 correct joint reconstructions.
- 143,499 correct eventwise reconstructions.
- 15,819 additional correct joint reconstructions.
- 2,160 oracle comparisons.

## 4. Witness placement

    python spaceids_placement_benchmark.py --root . --out reproduction_output/placement_ilp --test-only

For the complete benchmark, omit --test-only.

Expected:
- 100 reference instances.
- 330 larger instances.
- Four feasibility controls.
- 430 certified benchmark optima.

Runtime and memory measurements depend on the execution environment.

## 5. Trace-grounded reconstruction

    python reproduce_trace_grounded.py

Expected feasible-history counts: 2, 6, 2, 8.

## 6. Chronological replay

    python reproduce_replay.py

The replay fixture contains observations derived using the original
experimental environment. It enables reproduction of decision outcomes,
but not independent authentication of the original controller journals.

Private authentication keys are intentionally excluded.

## 7. Six-run communication evidence

C3_raw_evidence.zip contains six local witness logs and six debug
captures. Extracted copies preserve the original execution identifiers.

The campaign reports, instrumentation patch and launch configurations
document the original data collection environment.

Live acquisition requires a compatible NOS3/cFS installation and
environment-specific configuration.

## 8. Limitations

Historical absolute paths in retained reports document the original
execution environment. They are not portable execution instructions.

The portable diagnostic manifest is provided separately.

Secondary diagnostic reports and original implementations are retained
for inspection. Full end-to-end regeneration of these experiments may
require additional original-environment inputs.

No private authentication keys or complete third-party simulator
installations are distributed.
