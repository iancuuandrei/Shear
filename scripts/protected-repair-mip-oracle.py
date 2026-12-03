"""Optional independent benchmark reference. Requires scipy.optimize.milp (HiGHS).

Read a JSON array of finite deletion-model instances on stdin and return one
optimization result per instance. Only edit decisions are integral. At integral
edits each forbidden source admits a separating partition exactly when it
cannot reach any forbidden destination, and a unit flow exists exactly when a
requested path survives. Flows for different service pairs share no throughput
constraint because this benchmark specifies connectivity only.
"""

import json
import sys
from time import perf_counter

import numpy as np
import scipy
from scipy.optimize import Bounds, LinearConstraint, milp
from scipy.sparse import coo_matrix


def optimize(instance):
    graph, contract = instance["graph"], instance["contract"]
    labels = sorted({
        edge["cutId"] for edge in graph["edges"]
        if edge["remediable"] and edge.get("evidenceState") != "BLOCKED"
    })
    edits = {label: index for index, label in enumerate(labels)}
    objective = [contract.get("weights", {}).get(label, 1) for label in labels]
    lower = [0] * len(labels)
    upper = [1] * len(labels)
    row_indices, column_indices, coefficients = [], [], []
    row_lower, row_upper = [], []

    def variable():
        index = len(objective)
        objective.append(0)
        lower.append(0)
        upper.append(1)
        return index

    def constraint(terms, minimum, maximum):
        row = len(row_lower)
        for col, value in terms:
            row_indices.append(row)
            column_indices.append(col)
            coefficients.append(value)
        row_lower.append(minimum)
        row_upper.append(maximum)

    targets = {node["id"] for node in graph["nodes"] if node["tierZero"]}
    for entry in (node["id"] for node in graph["nodes"] if node["isEntryPoint"]):
        side = {node["id"]: variable() for node in graph["nodes"]}
        lower[side[entry]] = 1
        for target in targets - {entry}:
            upper[side[target]] = 0
        for edge in graph["edges"]:
            if edge.get("evidenceState") == "BLOCKED":
                continue
            terms = [(side[edge["from"]], 1), (side[edge["to"]], -1)]
            if edge["remediable"]:
                terms.append((edits[edge["cutId"]], -1))
            constraint(terms, -np.inf, 0)

    for pair in contract["required"]:
        balance = {node: [] for node in contract["nodes"]}
        for edge in contract["edges"]:
            flow = variable()
            balance[edge["from"]].append((flow, 1))
            balance[edge["to"]].append((flow, -1))
            if edge.get("cutId") in edits:
                constraint([(flow, 1), (edits[edge["cutId"]], 1)], -np.inf, 1)
        for node, terms in balance.items():
            net_demand = int(node == pair["from"]) - int(node == pair["to"])
            constraint(terms, net_demand, net_demand)

    matrix = coo_matrix(
        (coefficients, (row_indices, column_indices)),
        shape=(len(row_lower), len(objective)),
    ).tocsc()
    started = perf_counter()
    result = milp(
        objective, integrality=[1] * len(labels) + [0] * (len(objective) - len(labels)),
        bounds=Bounds(lower, upper), constraints=LinearConstraint(matrix, row_lower, row_upper),
        options={"mip_rel_gap": 0.0, "time_limit": 30},
    )
    objective_value = None
    selected = None
    if result.x is not None:
        selected = [label for label, i in edits.items() if result.x[i] >= 0.5]
        objective_value = sum(contract.get("weights", {}).get(label, 1) for label in selected)
        if abs(result.fun - objective_value) > 1e-6:
            raise ValueError("nonintegral reported objective")
    return {
        "status": {0: "optimal", 1: "budget", 2: "infeasible"}.get(result.status, "error"),
        "cost": objective_value,
        "selected": selected,
        "solveMs": round((perf_counter() - started) * 1000, 3),
    }


if __name__ == "__main__":
    print(json.dumps({
        "scipy": scipy.__version__,
        "results": [optimize(instance) for instance in json.load(sys.stdin)],
    }))
