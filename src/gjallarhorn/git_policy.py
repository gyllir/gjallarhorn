# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Plan team policy from immutable Git blobs, without checking out candidate code."""

import hashlib
import os
import re
import secrets
import subprocess
import tempfile
import tomllib
from dataclasses import dataclass, replace
from pathlib import Path

from .bundle import encoded
from .canary import Canary
from .planning import plan_bytes, state_digest
from .policy import Policy, label
from .simulation import parse_cases, simulate


@dataclass(frozen=True)
class Revision:
    oid: str
    policy: bytes
    cases: bytes
    baseline: bytes | None
    canary: Canary | None


def read(repo: Path, oid: str, org: str, team: str) -> Revision:
    if not re.fullmatch(r"[a-f0-9]{40}(?:[a-f0-9]{24})?", oid):
        raise ValueError("Expected a complete commit ID")

    # Consult only the object store. Even read-only commands in a checkout
    # would otherwise honor repository-local configuration and includes.
    directory = repo.resolve()
    git_dir = directory / ".git"
    if not git_dir.exists() and (directory / "HEAD").is_file():
        git_dir = directory
    objects = git_dir / "objects"
    if (
        git_dir.is_symlink()
        or objects.is_symlink()
        or not objects.is_dir()
        or (objects / "info" / "alternates").exists()
    ):
        raise ValueError("Expected a self-contained policy clone")
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        env = {
            "PATH": os.pathsep.join(p for p in os.get_exec_path() if os.path.isabs(p)),
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_NO_LAZY_FETCH": "1",
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_CEILING_DIRECTORIES": str(root.parent),
        }

        def git(*args):
            return subprocess.check_output(
                [
                    "git",
                    "--no-replace-objects",
                    "--no-lazy-fetch",
                    "-c",
                    "protocol.allow=never",
                    *args,
                ],
                cwd=root,
                env=env,
                timeout=10,
                stderr=subprocess.DEVNULL,
            )

        try:
            git(
                "init",
                "--quiet",
                "--bare",
                "--template=",
                "--object-format=" + ("sha256" if len(oid) == 64 else "sha1"),
            )
        except subprocess.CalledProcessError as exc:
            raise ValueError("Git with --no-lazy-fetch support required") from exc
        env.update(GIT_DIR=work, GIT_OBJECT_DIRECTORY=str(objects))
        return _read_objects(git, oid, org, team)


def _read_objects(git, oid, org, team) -> Revision:
    if (
        git("cat-file", "-t", oid) != b"commit\n"
        or git("rev-parse", "--verify", oid).decode().strip() != oid
    ):
        raise ValueError("Expected a commit")
    root = f"policies/{label(org)}/{label(team)}/"
    paths = ["policy.toml", "cases.toml", "baseline.toml", "canary.toml", "rollback.toml"]
    entries = git("ls-tree", "-zl", "--full-tree", oid, "--", *(root + p for p in paths))
    files = {}
    for entry in entries.split(b"\0"):
        if not entry:
            continue
        meta, path = entry.split(b"\t", 1)
        mode, kind, blob, size = meta.split()
        if mode != b"100644" or kind != b"blob" or not 0 < int(size) <= 1024 * 1024:
            raise ValueError("Expected regular bounded policy files")
        content = git("cat-file", "blob", blob.decode())
        if len(content) != int(size):
            raise ValueError("Unexpected blob length")
        files[path.decode().removeprefix(root)] = content
    if not {"policy.toml", "cases.toml"} <= files.keys():
        raise ValueError("Missing policy or labeled cases")
    trial = None
    if "canary.toml" in files or "rollback.toml" in files:
        spec = tomllib.loads(files["canary.toml"].decode())
        if set(spec) != {"devices"}:
            raise ValueError("Expected canary device IDs")
        trial = Canary(devices=spec["devices"], rollback=files["rollback.toml"].decode())
    return Revision(
        oid, files["policy.toml"], files["cases.toml"], files.get("baseline.toml"), trial
    )


def offline(args):
    proposed = read(args.repo, args.commit, args.org, args.team)
    previous = read(args.repo, args.base_commit, args.org, args.team) if args.base_commit else None
    current = Policy.parse(previous.policy) if previous else Policy("", ())
    policy = Policy.parse(proposed.policy, new=True)
    if previous and current.revision == policy.revision and previous.policy != proposed.policy:
        raise ValueError("Reuse of a revision")
    layer = (
        Policy.parse(proposed.baseline, deny_only=True) if proposed.baseline is not None else None
    )
    report = simulate(
        replace(current, baseline=layer),
        replace(policy, baseline=layer),
        parse_cases(proposed.cases, typed=True),
        args.mode,
    )
    if proposed.canary:
        report["canary"] = proposed.canary.verify(current, policy.revision)
    report.update(
        commit=proposed.oid,
        base_commit=args.base_commit,
        organization=args.org,
        team=args.team,
        ok=not report["summary"]["mismatches"] and not report["coverage"]["uncovered_new_allows"],
    )
    return report


def managed(client, args):
    proposed = read(args.repo, args.commit, args.org, args.team)
    root = f"/v1/teams/{args.team}"
    state = client.request("GET", root + "/policy/context")
    if (state["organization"], state["team"]) != (args.org, args.team):
        raise ValueError("Wrong deployment scope")
    layer = state.get("baseline")
    baseline = layer["policy"].encode() if layer else None
    active = state["policy"].encode() if state["generation"] else None
    if args.cmd == "git-drift":
        differences = []
        if state.get("rollout_id"):
            differences.append("active_canary")
        if proposed.baseline != baseline:
            differences.append("baseline")
        if proposed.policy != active:
            differences.append("team_policy")
        return {
            "commit": proposed.oid,
            "organization": args.org,
            "team": args.team,
            "generation": state["generation"],
            "differences": differences,
            "ok": not differences,
        }
    if not state["review"]["required"] or proposed.baseline != baseline:
        raise ValueError("Expected independent review and matching baseline")
    previous = read(args.repo, args.base_commit, args.org, args.team) if args.base_commit else None
    if (previous.policy if previous else None) != active:
        raise ValueError("Active policy differs from Git base")
    if args.proposal:
        pending = client.request("GET", root + "/proposals/" + str(args.proposal))
        if pending["policy"].encode() != proposed.policy or pending.get("canary") != (
            proposed.canary.model_dump() if proposed.canary else None
        ):
            raise ValueError("Proposal differs from Git")

    def preview(apply):
        return plan_bytes(
            client,
            args.team,
            None if args.proposal else proposed.policy,
            proposed.cases,
            args.mode,
            apply,
            proposal=args.proposal,
            base_digest=state_digest(state),
            canary=None if args.proposal else proposed.canary,
        )

    report = preview(None)
    digest = report.pop("plan")
    proof = {"commit": proposed.oid, "base_commit": args.base_commit, "policy_plan": digest}
    plan = hashlib.sha256(b"gjallarhorn:git:v1\0" + encoded(proof)).hexdigest() if digest else None
    if args.apply is not None:
        if not plan or not secrets.compare_digest(plan, args.apply):
            raise ValueError("Git plan mismatch")
        report = preview(digest)
    report.update(commit=proposed.oid, base_commit=args.base_commit, plan=plan, ok=bool(plan))
    return report
