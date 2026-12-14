# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Measure hook startup, local evaluation and log append with synthetic inputs."""

import argparse
import json
import math
import platform
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from gjallarhorn.bundle import encoded, issue

EVENT = (Path(__file__).parents[1] / "examples/status.json").read_bytes()


def _policy(size, version, baseline=False):
    revision = "O1" if baseline else "A1"
    lines = [f'revision="{revision}"']
    if version >= 2:
        lines.append(f"version={version}")
    if version == 3:
        lines.append(
            'classes = {"file.secret"="deny","cluster.volume"="deny","file.remove"="deny"}'
        )
    for i in range(size):
        if baseline:
            name, words, effect = f"d{i}", ["org", str(i)], "deny"
        elif i == size - 1:
            name, words, effect = "status", ["git", "status"], "allow"
        else:
            name, words, effect = f"r{i}", ["sample", str(i)], "deny"
        match = f"argv={json.dumps(words)}" if version >= 2 else f'command="{" ".join(words)}"'
        lines.extend(("[[rules]]", f'id="{name}"', match, f'effect="{effect}"'))
    return "\n".join(lines)


def prepare(root, size, profile, version):
    policy = _policy(size, version)
    config = 'mode="enforce"\npolicy="policy"\naudit="events.jsonl"\n'
    if profile != "standalone":
        if profile == "bounded":
            config += "audit_queue_bytes=8388608\n"
        key = Ed25519PrivateKey.generate()
        if version == 3 and profile == "bounded":
            config += "audit_chain=true\n"
        config += f'''[managed]
organization="bench"
team="A"
device="dev"
public_key="{key.public_key().public_bytes_raw().hex()}"
'''
        assignment = {
            "organization": "bench",
            "team": "A",
            "device": "dev",
            "policy": policy,
            "revision": "A1",
            "generation": 1,
        }
        if profile == "bounded":
            assignment["baseline"] = {
                "revision": "O1",
                "generation": 1,
                "policy": _policy(size, version, baseline=True),
            }
        snapshot = issue(key, assignment)
        (root / "policy").write_bytes(encoded(snapshot))
    else:
        (root / "policy").write_text(policy)
    (root / "config.toml").write_text(config)


def measure(size, profile, count, version):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        prepare(root, size, profile, version)
        args: list[str | Path] = [
            Path(sys.executable).with_name("gjallarhorn"),
            "hook",
            "--config",
            root / "config.toml",
        ]
        samples = []
        for i in range(count + 3):
            start = time.perf_counter_ns()
            result = subprocess.run(args, input=EVENT, timeout=10, capture_output=True, check=True)
            elapsed = (time.perf_counter_ns() - start) / 1_000_000
            if result.stdout or result.stderr:
                raise RuntimeError("Unexpected hook response")
            if i >= 3:
                samples.append(elapsed)
        records = [json.loads(line) for line in (root / "events.jsonl").read_text().splitlines()]
        if len(records) != count + 3 or not all(
            r["verdict"] == "allow"
            and r.get("baseline_revision") == ("O1" if profile == "bounded" else None)
            for r in records
        ):
            raise RuntimeError("Missing or unexpected audit records")
        return {
            "profile": profile,
            "policy_version": version,
            "managed": profile != "standalone",
            "organization_rules": size if profile == "bounded" else 0,
            "rules": size,
            "samples": count,
            "median_ms": round(statistics.median(samples), 2),
            "p95_ms": round(sorted(samples)[math.ceil(count * 0.95) - 1], 2),
        }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--samples", type=int, default=50)
    parser.add_argument(
        "--version",
        choices=(1, 2, 3),
        type=int,
        action="append",
        help="Repeat to compare policy versions. Default is v1.",
    )
    args = parser.parse_args()
    if not 1 <= args.samples <= 1000:
        parser.error("Choose between 1 and 1000 samples")
    print(
        json.dumps(
            {
                "python": platform.python_version(),
                "machine": platform.machine(),
                "results": [
                    measure(size, profile, args.samples, version)
                    for version in args.version or [1]
                    for size in (1, 1000)
                    for profile in ("standalone", "managed", "bounded")
                ],
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
