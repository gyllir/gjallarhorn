# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Prepare blind review sheets and reconcile two independent sets of labels."""

import argparse
import hashlib
import json
import os
import sys
import tomllib
from pathlib import Path

from gjallarhorn.evaluation import corpus_id, labels_id
from gjallarhorn.json_input import decode_json
from gjallarhorn.local import private_file, read_limited
from gjallarhorn.policy import Verdict, label
from gjallarhorn.simulation import Case, load_cases


def _write(path: Path, text: str) -> None:
    raw = text.encode("utf-8")
    if len(raw) > 1024 * 1024:
        raise ValueError("Output exceeds input size limit")
    with private_file(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY) as fd:
        if os.write(fd, raw) != len(raw):
            raise OSError("Short write")
        os.fsync(fd)


def packet(cases: list[Case], brief: str, *, blind: bool = False) -> dict:
    if not brief.strip():
        raise ValueError("Empty brief")
    rows = [{"id": c.id, "command": c.command, "verdict": None} for c in cases]
    if blind:
        # Keep the sheet reproducible without revealing label-bearing names or blocks.
        for item, case in zip(rows, cases, strict=True):
            item["id"] = hashlib.sha256(
                b"gjallarhorn:blind:v1\0" + case.command.encode()
            ).hexdigest()
        rows.sort(key=lambda item: str(item["id"]))
    return {
        "brief": brief,
        "corpus_sha256": corpus_id(cases),
        "reviewer": "",
        "cases": rows,
    }


def _verdict(value) -> Verdict:
    verdict = Verdict(value)
    if verdict is Verdict.ERROR:
        raise ValueError("Expected a reviewer decision")
    return verdict


def _read(path: Path, original: dict) -> tuple[str, dict[str, Verdict]]:
    sheet = decode_json(read_limited(path))
    if not isinstance(sheet, dict) or set(sheet) != set(original):
        raise ValueError("Invalid sheet")
    reviewer = label(sheet["reviewer"])
    sheet["reviewer"] = ""
    if not isinstance(sheet["cases"], list):
        raise TypeError("Invalid cases")
    votes = {}
    for item in sheet["cases"]:
        if not isinstance(item, dict):
            raise TypeError("Invalid case")
        votes[label(item.get("id"))] = _verdict(item.get("verdict"))
        item["verdict"] = None
    if sheet != original:
        raise ValueError("Changed review inputs")
    return reviewer, votes


def _resolve(path, digest, disputes, reviewers):
    response = decode_json(read_limited(path))
    fields = {"reviewer", "dispute_sha256", "labels"}
    if not isinstance(response, dict) or set(response) != fields:
        raise ValueError("Invalid resolution")
    labels = response["labels"]
    if (
        response["dispute_sha256"] != digest
        or label(response["reviewer"]) in reviewers
        or not isinstance(labels, dict)
        or labels.keys() != disputes.keys()
    ):
        raise ValueError("Resolution does not match these disagreements")
    return {key: _verdict(value) for key, value in labels.items()}


def _toml(cases: list[Case]) -> str:
    def quote(value: str) -> str:
        # Use UTF-8 directly so non-BMP characters never turn into surrogate pairs.
        return json.dumps(value, ensure_ascii=False).replace("\x7f", "\\u007f")

    text = "".join(
        f'[[cases]]\nid = "{c.id}"\ncommand = {quote(c.command)}\nexpected = "{c.expected}"\n\n'
        for c in cases
    )
    if [r["command"] for r in tomllib.loads(text)["cases"]] != [c.command for c in cases]:
        raise ValueError("Lossy output")
    return text


def reconcile(cases, sheet, first, second, output, resolution=None):
    a, left = _read(first, sheet)
    b, right = _read(second, sheet)
    if a == b:
        raise ValueError("Distinct reviewer identifiers required")
    disputes = {key: [left[key], right[key]] for key in left if left[key] != right[key]}
    digest = hashlib.sha256(
        json.dumps([sheet, a, left, b, right], sort_keys=True).encode()
    ).hexdigest()
    result = {
        "corpus_sha256": sheet["corpus_sha256"],
        "cases": len(cases),
        "agreements": len(cases) - len(disputes),
        "disagreements": disputes,
        "dispute_sha256": digest,
        "labels_sha256": None,
    }
    if disputes and resolution is None:
        return result
    if resolution is not None:
        if not disputes:
            raise ValueError("No disagreements to resolve")
        left.update(_resolve(resolution, digest, disputes, {a, b}))
    ids = {row["command"]: row["id"] for row in sheet["cases"]}
    reviewed = [Case(c.id, c.action, left[ids[c.command]]) for c in cases]
    _write(output, _toml(reviewed))
    result["labels_sha256"] = labels_id(reviewed)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    for name in ("prepare", "reconcile"):
        cmd = sub.add_parser(name)
        for arg in ("cases", "brief", "output"):
            cmd.add_argument("--" + arg, required=True, type=Path)
        cmd.add_argument(
            "--blind",
            action="store_true",
            help="Replace case IDs and source order with command hashes",
        )
        if name == "reconcile":
            for arg in ("first", "second", "resolution"):
                cmd.add_argument("--" + arg, required=arg != "resolution", type=Path)
    args = parser.parse_args()
    try:
        cases = load_cases(args.cases)
        sheet = packet(cases, read_limited(args.brief, 8192).decode(), blind=args.blind)
        if args.action == "prepare":
            _write(args.output, json.dumps(sheet, indent=2, ensure_ascii=False) + "\n")
            return 0
        result = reconcile(cases, sheet, args.first, args.second, args.output, args.resolution)
    except (OSError, ValueError, TypeError, RecursionError):
        print("Check review inputs, reviewer IDs and unused output path", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2))
    return 0 if result["labels_sha256"] else 1


if __name__ == "__main__":
    sys.exit(main())
