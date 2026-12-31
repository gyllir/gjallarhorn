# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
import os
import subprocess
from types import SimpleNamespace
from uuid import UUID

import pytest

pytest.importorskip("psycopg")
from gjallarhorn.client import Client
from gjallarhorn.git_policy import managed, offline, read
from gjallarhorn.policy import Mode
from gjallarhorn.server.store import enroll, set_review

from .support import Team


def test_a_new_policy_with_a_number_for_escalate(tmp_path):
    files = tmp_path / "policies/demo/A"
    files.mkdir(parents=True)

    def commit(revision, escalate):
        (files / "policy.toml").write_text(
            f'version=3\nrevision="{revision}"\nrules=[{{id="a",effect="review",argv=["pwd"]}}]\n'
            f'[judge]\nprofile="demo"\nshare="analysis"\nescalate={escalate}\n'
        )
        (files / "cases.toml").write_text('cases=[{id="a",command="pwd",expected="review"}]')
        git = ("git", "-C", tmp_path, "-c", "user.name=t", "-c", "user.email=t@example.com")
        git += ("-c", "commit.gpgsign=false", "-c", "core.hooksPath=" + os.devnull)
        subprocess.run([*git, "add", "."], check=True)
        subprocess.run([*git, "commit", "-qm", revision], check=True)
        return subprocess.check_output([*git, "rev-parse", "HEAD"], text=True).strip()

    subprocess.run(["git", "init", "-q", tmp_path], check=True)
    number, later = commit("p1", "0.0"), commit("p2", "true")
    opts = SimpleNamespace(repo=tmp_path, org="demo", team="A", mode=Mode.GUARD)
    with pytest.raises(ValueError, match="Expected boolean"):
        offline(SimpleNamespace(**vars(opts), commit=number, base_commit=None))
    # A policy that is already published can still be the base.
    assert offline(SimpleNamespace(**vars(opts), commit=later, base_commit=number))["ok"]


def test_commit_bound_change_and_drift(tmp_path, database, server):
    repo = tmp_path / "policies"
    files = repo / "policies" / "gitpilot" / "A"
    files.mkdir(parents=True)

    def git(*args):
        return subprocess.check_output(
            [
                "git",
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.invalid",
                "-c",
                "commit.gpgsign=false",
                "-c",
                "core.hooksPath=" + os.devnull,
                *args,
            ],
            cwd=repo,
            text=True,
        ).strip()

    def commit():
        git("add", ".")
        git("commit", "-qm", "test")
        return git("rev-parse", "HEAD")

    git("init", "-q")
    policy = files / "policy.toml"
    cases = files / "cases.toml"
    policy.write_text('version=3\nrevision="p1"\nrules=[{id="pwd",effect="allow",argv=["pwd"]}]')
    cases.write_text('cases=[{id="pwd",command="pwd",expected="allow"}]')
    oid = commit()
    t = Team(database, server, tmp_path, "gitpilot", "A")
    peer = Client(server[0], enroll(database, "gitpilot", "A", "peer", "admin"))
    opts = SimpleNamespace(
        repo=repo,
        org="gitpilot",
        team="A",
        commit=oid,
        mode=Mode.ENFORCE,
        base_commit=None,
        proposal=None,
        cmd="git-plan",
        apply=None,
    )
    policy.write_text("invalid uncommitted content")
    assert offline(opts)["ok"]
    with pytest.raises(ValueError):
        read(repo, "HEAD", "gitpilot", "A")
    with pytest.raises(ValueError, match="independent"):
        managed(t.admin, opts)
    set_review(database, "gitpilot", "A", 0, True)
    opts.apply = managed(t.admin, opts)["plan"]
    proposal = managed(t.admin, opts)["proposal"]
    opts.proposal = UUID(proposal["id"])
    opts.apply = None
    plan = managed(peer, opts)["plan"]
    opts.commit = oid
    (repo / "README").write_text("another commit with identical policy")
    policy.write_bytes(read(repo, oid, "gitpilot", "A").policy)
    opts.commit = commit()
    opts.apply = plan
    with pytest.raises(ValueError, match="Git plan mismatch"):
        managed(peer, opts)
    opts.commit = oid
    assert managed(peer, opts)["applied"]
    opts.cmd = "git-drift"
    assert managed(t.admin, opts)["ok"]
    opts.base_commit = oid
    (files / "rollback.toml").write_text(policy.read_text().replace("p1", "back"))
    (files / "canary.toml").write_text('devices=["client"]')
    policy.write_text(policy.read_text().replace("p1", "p2"))
    opts.commit = commit()
    assert managed(t.admin, opts)["differences"] == ["team_policy"]
    assert offline(opts)["canary"]["devices"] == ["client"]
    opts.cmd = "git-plan"
    opts.proposal = opts.apply = None
    enroll(database, "gitpilot", "A", "second", "device")
    assert managed(t.admin, opts)["plan"]
    opts.base_commit = opts.commit
    with pytest.raises(ValueError, match="Git base"):
        managed(t.admin, opts)
    cases.unlink()
    cases.symlink_to(policy)
    with pytest.raises(ValueError, match="regular"):
        read(repo, commit(), "gitpilot", "A")


@pytest.mark.parametrize("algorithm", ["sha1", "sha256"])
def test_policy_reader_isolates_checkout_configuration(tmp_path, algorithm):
    repo = tmp_path / "source"
    subprocess.run(["git", "init", "-q", "--object-format=" + algorithm, str(repo)], check=True)
    directory = repo / "policies" / "org" / "A"
    directory.mkdir(parents=True)
    for name in ("cases.toml", "policy.toml"):
        (directory / name).write_bytes(b"fixture")
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(
        [
            "git",
            "-c",
            "user.name=Test",
            "-c",
            "user.email=t@example.org",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "core.hooksPath=" + os.devnull,
            "commit",
            "-qm",
            "test",
        ],
        cwd=repo,
        check=True,
    )
    oid = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo).decode().strip()
    (repo / ".git/config").write_text("[malformed")
    assert read(repo, oid, "org", "A").policy == b"fixture"
    (repo / ".git/objects/info/alternates").write_text("/unused")
    with pytest.raises(ValueError, match="self-contained"):
        read(repo, oid, "org", "A")
