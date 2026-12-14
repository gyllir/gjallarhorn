# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Measure label conflicts among identical gateway inputs without contacting a model."""

import json
from collections import Counter, defaultdict

from gjallarhorn.evaluation import corpus_id, labels_id
from gjallarhorn.server.gateway import _sample
from gjallarhorn.simulation import Case, load_cases
from scripts.judge_trial import CASES, TRANSFER
from scripts.policy_matrix import cases


def strip_hints(node):
    if isinstance(node, dict):
        return {k: strip_hints(v) for k, v in node.items() if k != "hints"}
    if isinstance(node, list):
        return [strip_hints(v) for v in node]
    return node


def measure(grid: list[Case]):
    groups: dict[str, dict[str, Counter]] = {
        "analysis": defaultdict(Counter),
        "with_hints": defaultdict(Counter),
    }
    for case in grid:
        action = _sample(case.command, "de", "analysis")["action"]
        for mode, view in (("analysis", strip_hints(action)), ("with_hints", action)):
            key = json.dumps(view, sort_keys=True)
            groups[mode][key][case.expected.value] += 1
    results = {}
    for mode, group in groups.items():
        conflicts = [counts for counts in group.values() if len(counts) > 1]
        results[mode] = {
            "distinct_inputs": len(group),
            "conflicting_inputs": len(conflicts),
            "cases_in_conflicts": sum(c.total() for c in conflicts),
            "minimum_mismatches": sum(c.total() - max(c.values()) for c in conflicts),
            "conflict_counts": sorted(
                [dict(c) for c in conflicts], key=lambda c: json.dumps(c, sort_keys=True)
            ),
        }
    return {
        "corpus": corpus_id(grid),
        "labels": labels_id(grid),
        "cases": len(grid),
        "views": results,
    }


if __name__ == "__main__":
    print(
        json.dumps(
            {
                "development": measure(load_cases(CASES)),
                "transfer": measure(load_cases(TRANSFER)),
                "matrix": measure(cases()),
            },
            sort_keys=True,
            indent=2,
        )
    )
