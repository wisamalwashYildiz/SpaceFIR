import itertools
import json
from pathlib import Path

histories = list(itertools.product((0, 1), repeat=3))

observations = {
    "separate": [
        [1, None],
        [None, 1],
        [None, None]
    ],
    "shared": [
        [1],
        [1],
        [None]
    ]
}

def reconstruct(obs, budget):
    feasible = []
    certificates = {}

    for history in histories:
        conflicts = {
            j
            for i, row in enumerate(obs)
            for j, value in enumerate(row)
            if value is not None and value != history[i]
        }

        if len(conflicts) <= budget:
            label = "".join(map(str, history))
            feasible.append(history)
            certificates[label] = sorted(conflicts)

    return feasible, certificates

def independent_oracle(obs, budget):
    domains = range(len(obs[0]))
    result = []

    for history in histories:
        for excluded in itertools.combinations(domains, budget):
            excluded = set(excluded)

            consistent = all(
                value is None
                or j in excluded
                or value == history[i]
                for i, row in enumerate(obs)
                for j, value in enumerate(row)
            )

            if consistent:
                result.append(history)
                break

    return result

def decide(feasible, proposition):
    if not feasible:
        return "INCONSISTENT"

    values = {int(bool(proposition(h))) for h in feasible}

    if values == {1}:
        return "S"

    if values == {0}:
        return "R"

    return "A"

expected = {
    ("separate", 0): (2, "S", "S", "A", "S"),
    ("separate", 1): (6, "A", "A", "A", "S"),
    ("shared", 0): (2, "S", "S", "A", "S"),
    ("shared", 1): (8, "A", "A", "A", "A")
}

results = []

for assignment, obs in observations.items():
    for budget in (0, 1):

        feasible, certificates = reconstruct(obs, budget)
        oracle = independent_oracle(obs, budget)

        assert feasible == oracle

        decisions = {
            "h1": decide(feasible, lambda h: h[0]),
            "h2": decide(feasible, lambda h: h[1]),
            "h3": decide(feasible, lambda h: h[2]),
            "h1_or_h2": decide(
                feasible,
                lambda h: h[0] or h[1]
            )
        }

        actual = (
            len(feasible),
            decisions["h1"],
            decisions["h2"],
            decisions["h3"],
            decisions["h1_or_h2"]
        )

        assert actual == expected[(assignment, budget)]

        results.append({
            "assignment": assignment,
            "budget": budget,
            "observation_matrix": obs,
            "feasible_count": len(feasible),
            "feasible_histories": [
                "".join(map(str, h)) for h in feasible
            ],
            "certificates_zero_based": certificates,
            "decisions": decisions,
            "oracle_agreement": True
        })

        print(assignment, budget, actual, "PASS")

report = {
    "framework": "SpaceFIR",
    "experiment": "Trace-grounded reconstruction",
    "history_model": "Conservative eight-history model",
    "admissible_histories": [
        "".join(map(str, h)) for h in histories
    ],
    "evidence_reference": {
        "execution": 1,
        "event_counter": 1,
        "message_id": 2056,
        "requested_bytes": 172,
        "socket_return": 172,
        "primary_header": "0808c02500a5",
        "sequence_count": 37
    },
    "limitations": [
        "Header correspondence does not establish causal dependence.",
        "Domain independence is assumed, not independently verified.",
        "Budgets are sensitivity-analysis parameters.",
        "Destination receipt is unobserved."
    ],
    "results": results,
    "oracle_checks": 4,
    "oracle_agreements": 4
}

output = Path("results/trace_grounded/report.json")
output.parent.mkdir(parents=True, exist_ok=True)

output.write_text(
    json.dumps(report, indent=2) + "\n",
    encoding="utf-8"
)

print("TRACE_GROUNDED_PASS")
