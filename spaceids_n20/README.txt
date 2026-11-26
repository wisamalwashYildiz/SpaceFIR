SpaceIDS N20 — read-only causal per-second ingress replay (pilot)

Purpose: evaluate whether the N18 radio-namespace ingress signal remains useful when
one-second decisions are made without access to experiment intervention phase labels.
The model receives ground packet counts, flight-to-radio ingress counts, and
retrospectively verified signed controller intent. Class/phase labels are used
only after prediction to score the experiment.

IMPORTANT: This is NOT a deployable online ground IDS and not a published-paper win.
The radio capture is privileged, and N16's complete-journal authentication is
retrospective. The same simple inference rule is deliberately used for BOTH
B4_equal_info and the candidate. This is a signal and feasibility test, not
an originality claim. No additional NOS3 trials are launched.

Required existing files:
  spaceids_n16/n16_compete.py
  results/n14/n14_live_01/manifest.json
  results/n14/n14_live_01/n15_validation.json
  existing N14 captures, signed journals and native controller key

Do not upload controller key. The code reads it locally using existing N16 verifier.

Fresh Windows PowerShell:
  wsl -d Ubuntu-22.04
Ubuntu:
  cd /mnt/d/Articles/SpaceIDS/SpaceIDS-Project
  set -Eeuo pipefail
  python3 spaceids_n20/n20_online.py --self-test
  python3 spaceids_n20/n20_online.py --project . --campaign n14_live_01 --guard-seconds 2

Result: results/n14/n14_live_01/n20_online_pilot.json

Note: The model is chronological at one-second bin resolution. It does not know
intervention boundaries; evaluation excludes 2-second margins around transitions,
but the inference rule is applied continuously and is not reset at boundaries.
Small samples and same-shape intervention protocols preclude strong significance.
