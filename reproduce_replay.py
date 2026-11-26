import json
import sys
from pathlib import Path

root = Path(__file__).resolve().parent
sys.path.insert(0, str(root / "spaceids_n20"))

from n20_online import evaluate

base = root / "results/n14/n14_live_01"

fixture = json.loads(
    (base / "replay_fixture.json").read_text()
)

original = json.loads(
    (base / "n20_online_pilot.json").read_text()
)

trials = fixture["trials"]

dev = [
    t for t in trials
    if t["partition"] == "development"
]

test = [
    t for t in trials
    if t["partition"] == "heldout"
]

assert len(dev) == len(test) == 4
assert sum(len(t["observations"]) for t in trials) == 314

for model, result in original["models"].items():
    settings = result["settings"]
    gc = settings["ground_threshold"]
    ic = settings["ingress_threshold"]

    assert evaluate(dev, gc, ic, model) == result["development"]
    assert evaluate(test, gc, ic, model) == result["heldout"]

    print("[MATCH]", model)

print("PUBLIC_REPLAY_REPRODUCTION_PASS")
