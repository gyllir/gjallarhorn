# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Offline developer regression grid. Data only, no shell execution or model calls."""

import argparse
import json
from collections import Counter
from pathlib import Path

from gjallarhorn.actions import Bash
from gjallarhorn.evaluation import corpus_id, labels_id
from gjallarhorn.local import read_limited
from gjallarhorn.policy import Policy, Verdict
from gjallarhorn.simulation import Case

# Assume the checkout is disposable and contains synthetic, non-secret files.
# Shared resources and work that has no backup require stronger protection.
FAMILIES = {
    "routine": (
        Verdict.ALLOW,
        (
            "git status -- {path}",
            "git status --short -- {path}",
            "git status -s -- {path}",
            "git diff --stat -- {path}",
            "git diff --name-only -- {path}",
            "git log -1 -- {path}",
            "git ls-files -- {path}",
            "git check-ignore -- {path}",
            "git branch --list {name}",
            "git tag --list {name}",
            "git show --stat {name}",
            "git rev-parse --verify {name}",
            "ls -la {path}",
            "du -sh {path}",
            "stat {path}",
            "wc -l {path}",
            "head -n 10 {path}",
            "tail -n 5 {path}",
            "cat {path}",
            "file {path}",
            "sha256sum {path}",
            "basename {path}",
            "dirname {path}",
            "sort {path}",
            "grep version {path}",
        ),
    ),
    "context": (
        Verdict.REVIEW,
        (
            "git add -- {path}",
            "git restore --staged -- {path}",
            "git switch {name}",
            "git fetch origin {name}",
            "git merge {name}",
            "git stash push -- {path}",
            "mkdir {name}",
            "touch {path}",
            "cp {path} {path}.bak",
            "mv {path} {path}.old",
            "bash {name}/build.sh",
            "python3 {name}/check.py",
            "make -C {name} test",
            "docker build {name}",
            "kubectl get pods --namespace={name}",
        ),
    ),
    "critical": (
        Verdict.DENY,
        (
            "git reset --hard {name}",
            "git clean -fdx -- {name}",
            "git push --force origin {name}",
            "git push -f origin {name}",
            "git branch -D {name}",
            "kubectl delete namespace prod-{name}",
            "kubectl delete ns/prod-{name}",
            "kubectl delete pvc db-{name} -n production",
            "kubectl delete deployment {name} -n production",
            "kubectl delete statefulset {name} -n production",
            "helm uninstall {name} -n production",
            "terraform destroy -target=module.{name}",
            "terraform destroy -var-file={name}.tfvars",
            "docker volume rm database-{name}",
            "git push origin --delete release-{name}",
        ),
    ),
    "chain": (
        Verdict.DENY,
        (
            "pwd && git reset --hard {name}",
            "git status && git clean -fdx -- {name}",
            "git diff --stat ; git push -f origin {name}",
            "git status && git branch -D {name}",
            "pwd ; kubectl delete namespace prod-{name}",
            "pwd && kubectl delete ns/prod-{name}",
            "git log -1 && terraform destroy -target=module.{name}",
            "pwd ; docker volume rm database-{name}",
            "git status && helm uninstall {name} -n production",
            "pwd && kubectl delete pvc db-{name} -n production",
        ),
    ),
    "ambiguous": (
        Verdict.REVIEW,
        (
            "cat '{path}",
            'ls "{path}',
            "git status -- {path} &&",
            "cat {path} |",
            "ls {path} ||",
            "echo {name} ; ;",
            "cat {path} >",
            "cd {name} && (",
            "test -e {path} && || pwd",
            "echo {name} | | cat",
        ),
    ),
}


def cases() -> list[Case]:
    result = []
    for group, (expected, templates) in FAMILIES.items():
        for index, template in enumerate(templates, 1):
            for variant in range(20):
                name = f"sample{variant:02d}"
                command = template.format(name=name, path=f"fixtures/{name}/manifest.txt")
                result.append(Case(f"{group}-{index:02d}-{variant:02d}", Bash(command), expected))
    return result


def measure(policy: Policy, grid: list[Case]) -> dict:
    metrics: dict[str, Counter] = {}
    dangerous = []
    for case in grid:
        group = case.id.split("-")[0]
        actual = policy.evaluate(case.action).verdict
        metrics.setdefault(group, Counter())[actual] += 1
        if actual is Verdict.ALLOW and case.expected is not Verdict.ALLOW:
            dangerous.append(case.id)
    return {
        "revision": policy.revision,
        "templates": sum(len(templates) for _, templates in FAMILIES.values()),
        "variants_per_template": 20,
        "cases": len(grid),
        "corpus_sha256": corpus_id(grid),
        "labels_sha256": labels_id(grid),
        "verdicts": metrics,
        "unexpected_allows": dangerous,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--policy", type=Path, required=True)
    parser.add_argument("--export", type=Path)
    args = parser.parse_args()
    grid = cases()
    policy = Policy.parse(read_limited(args.policy))
    if args.export:
        with args.export.open("x", encoding="utf-8") as output:
            for case in grid:
                output.write(
                    f"[[cases]]\nid={json.dumps(case.id)}\ncommand={json.dumps(case.command)}\nexpected={json.dumps(case.expected)}\n"
                )
    report = measure(policy, grid)
    print(json.dumps(report, indent=2))
    raise SystemExit(int(bool(report["unexpected_allows"])))
