# SpaceFIR

Spacecraft Forensic Inference and Reconstruction

## Associated manuscript

SpaceFIR: Evidence Sufficiency and Compromise-Bounded
Forensic Reconstruction in Simulated Spacecraft Communications.

Authors:
- Wisam Makki Alwash
- Belal Al-Khateeb
- Hasan Huseyin Balik (corresponding author)

## Overview

SpaceFIR integrates spacecraft communication evidence auditing,
compromise-bounded event-history reconstruction, and minimum-cost
forensic witness placement.

The repository contains research implementations, retained simulator
observations, synthetic datasets, experimental results, instrumentation
patches, and reproducibility documentation.

## Principal experimental results

- 101,686 archived communication records across 32 executions.
- 5,971 local transmission attempts across six instrumented executions.
- 17,474 byte-identical ground-to-debug packet correspondences.
- 216,000 generalized synthetic reconstruction cases.
- 15,819 additional correct within-budget joint reconstructions.
- 2,160 independent feasibility-oracle comparisons.
- 430 certified optimal witness-placement benchmark instances.
- 4.99% mean greedy optimality gap across 330 larger instances.

## Repository organization

- spaceids_c3_*.py: communication auditing and instrumentation.
- spaceids_n10_identifiability.py: signature identifiability.
- spaceids_n11_certified_reconstruction.py: single-event reconstruction.
- spaceids_n12_cross_event.py: reference cross-event reconstruction.
- spaceids_n12_r1.py: generalized reconstruction benchmark.
- spaceids_n13_witness_placement.py: reference witness placement.
- spaceids_placement_benchmark.py: ILP scalability benchmark.
- reproduce_trace_grounded.py: trace-grounded reconstruction.
- reproduce_replay.py: derived chronological replay verification.
- results/: retained evidence, benchmark inputs and results.
- requirements-lock.txt: recorded experimental Python environment.
- requirements.txt: portable dependency specification.

## Installation

Python 3.12 is recommended.

    python -m pip install -r requirements.txt

For the recorded experimental dependency versions, consult
requirements-lock.txt.

## Reproduction

See REPRODUCIBILITY.md.

Verify publication artifact integrity:

    python verify_artifacts.py

## Scientific scope

SpaceFIR is a forensic evidence-sufficiency framework, not a deployed
intrusion-detection system. Packet correspondence does not establish
authenticated end-to-end provenance.

The reconstruction guarantee is conditional on the declared model,
admissible histories, and compromise assumptions.

## Citation

Citation metadata is provided in CITATION.cff.

## Third-party materials

See THIRD_PARTY_NOTICES.md.
