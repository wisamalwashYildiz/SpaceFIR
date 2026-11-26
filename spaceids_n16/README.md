# SpaceIDS N16 — Equal-information NOS3 pilot

Read-only competitive analysis of the eight N14 NASA NOS3 runs revalidated by N15. It does not execute Docker or edit prior reports. Its output is `results/n14/n14_live_01/n16_competitive_pilot.json`.

- B0: tuned ground deficit threshold/persistence.
- B3: tuned ground deficit threshold/persistence, suppressed only during an HMAC-authenticated, temporally bounded controller pause intent.
- Candidate *provisional safety policy*: like B3, but marks authorized-deficit observations `abstain` rather than declaring them clean. Abstentions reduce coverage; they are not counted as correct benign decisions. The candidate is intentionally conservative and is not represented as an established novel IDS algorithm.
- All methods receive identical available ground counts; B3 and candidate receive identical verified controller-intent evidence.
- Training uses two authorized and two external-fault independent runs; held-out evaluation uses two runs of each class. A one-second window is the descriptive measurement unit; the independent trial is the whole NASA run, and no significance test is asserted on four held-out runs.
- Uses event boundary timestamps **only to determine labels and evaluation windows**; detector input is limited to observed ground counts and HMAC-verified command intent. Timing guard = 2 seconds; transitions excluded.
- Reports a training-matched 5% benign false-positive-second target, full selected parameter settings, all abstentions, and separate evaluation for held-out runs.
- The existing live traces demonstrate zero ground packets during both authorized and external-fault intervals. This is a challenging observational equivalence, not a preexisting novelty win. This pilot does not reproduce or beat the three literature methods.

Use the preexisting N11 native key on the user's Linux host, do not upload/share it. Invalid/missing signatures fail closed to no authorization.

## Commands

In fresh Windows PowerShell: `wsl -d Ubuntu-22.04`

In Ubuntu:

```bash
cd /mnt/d/Articles/SpaceIDS/SpaceIDS-Project
set -Eeuo pipefail
python3 -m py_compile spaceids_n16/n16_compete.py
python3 spaceids_n16/n16_compete.py --self-test
python3 spaceids_n16/n16_compete.py --project . --campaign n14_live_01
```

Safety: no NASA run, no Docker command, no changes to trial assignments or original logs.
