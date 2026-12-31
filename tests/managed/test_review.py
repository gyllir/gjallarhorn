# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
import json
import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from uuid import UUID

import pytest

pytest.importorskip("psycopg")
from gjallarhorn.client import Client, Rejected
from gjallarhorn.planning import plan_bytes
from gjallarhorn.policy import Mode
from gjallarhorn.server.store import enroll, inventory, publish_baseline, revoke, set_review

from .support import EXAMPLES, A, Team, publish, reject

ROOT = "/v1/teams/A"
CASES = (EXAMPLES / "acceptance.toml").read_bytes()
NEXT = (EXAMPLES / "team-b-next.toml").read_bytes()


def propose(client):
    args = client, "A", NEXT, CASES, Mode.ENFORCE
    preview = plan_bytes(*args, None)
    assert preview["action"] == "propose" and preview["plan"]
    result = plan_bytes(*args, preview["plan"])
    assert "publication" not in result
    key = result["proposal"]["id"]
    return client.request("GET", ROOT + "/proposals/" + key)


def other(database, server, org, name="peer", kind="admin"):
    return Client(server[0], enroll(database, org, "A", name, kind))


def test_team_authority_and_independent_approval(database, server, tmp_path):
    org = "reviews"
    team = Team(database, server, tmp_path, org, "A")
    peer = other(database, server, org)
    reader = other(database, server, org, "reader", "reader")
    outside = other(database, server, "other-review")
    assert peer.request("GET", "/v1/memberships") == [
        {"id": "peer", "team": "A", "organization": org, "kind": "admin", "synthetic_audit": True}
    ]
    reject(403, team.device.request, "GET", "/v1/memberships")
    members = peer.request("GET", ROOT + "/members")
    assert [r["id"] for r in members] == ["lead", "peer", "reader"]
    assert all(set(r) == {"kind", "id", "source", "active"} for r in members)
    set_review(database, org, "A", 0, True)
    with pytest.raises(ValueError):
        set_review(database, org, "A", 0, False)
    reject(409, publish, team.admin, "A", A)
    row = propose(team.admin)
    path = ROOT + "/proposals/" + row["id"]
    reject(404, outside.request, "GET", path)
    assert "policy" not in peer.request("GET", ROOT + "/proposals")[0]
    for client in (team.device, reader):
        for resource in (ROOT + "/members", ROOT + "/proposals", path, ROOT + "/history/1"):
            reject(403, client.request, "GET", resource)
    assert team.admin.request("GET", ROOT + "/policy") == {"generation": 0}
    reject(404, team.device.request, "GET", "/v1/assignment")
    approve = {"decision": "approved", "expected_state": row["base_digest"]}
    reject(403, team.admin.request, "POST", path + "/decision", approve)
    reject(403, reader.request, "POST", path + "/decision", approve)
    reject(422, peer.request, "POST", path + "/decision", dict(approve, policy=A))
    reject(409, peer.request, "POST", path + "/decision", dict(approve, expected_state="a" * 64))
    args = peer, "A", None, CASES, Mode.ENFORCE
    opts = {"proposal": UUID(row["id"])}
    result = plan_bytes(*args, None, **opts)
    assert result["action"] == "approve"
    with pytest.raises(ValueError):
        plan_bytes(*args, "a" * 64, **opts)
    assert plan_bytes(*args, result["plan"], **opts)["publication"]["generation"] == 1
    assert team.sync().policy.revision == "B2"
    assert peer.request("GET", ROOT + "/history/1")["policy"] == NEXT.decode()
    history = reader.request("GET", ROOT + "/history")[0]
    assert history["author"] == "lead" and history["reviewer"] == "peer"
    reject(409, peer.request, "POST", path + "/decision", approve)
    receipt = inventory(database, org)
    assert receipt["proposals"][0]["decision"] == "approved"
    assert "git status" not in json.dumps(receipt)


def test_device_rollouts_do_not_hide_a_proposal_from_a_policy_specialist(
    database, server, tmp_path
):
    import psycopg

    org = "crowded"
    team = Team(database, server, tmp_path, org, "A")
    set_review(database, org, "A", 0, True)
    row = propose(team.admin)
    with psycopg.connect(database) as db:
        db.execute(
            """INSERT INTO policy_proposals(organization,team,id,author,revision,policy,base_digest,
                                            canary,created_at)
            SELECT organization,team,gen_random_uuid(),author,revision||n,policy,base_digest,
                   '{"devices":["client"]}',created_at+n*interval '1 second'
            FROM policy_proposals,generate_series(1,100) n WHERE organization=%s""",
            (org,),
        )
    author = other(database, server, org, "author", "policy")
    assert [r["id"] for r in author.request("GET", ROOT + "/proposals")] == [row["id"]]
    listed = team.admin.request("GET", ROOT + "/proposals")
    assert len(listed) == 100 and all(r["staged"] for r in listed)


@pytest.mark.parametrize(
    "change", ["baseline", "disable", "author", "withdrawn", "rejected", "other"]
)
def test_stale_and_resolved_proposals_cannot_publish(database, server, tmp_path, change):
    org = "stale-" + change
    team = Team(database, server, tmp_path, org, "A")
    peer = other(database, server, org)
    set_review(database, org, "A", 0, True)
    row = propose(team.admin)
    path = ROOT + "/proposals/" + row["id"]
    body = {"decision": "approved", "expected_state": row["base_digest"]}
    if change == "baseline":
        publish_baseline(database, org, (EXAMPLES / "organization.toml").read_bytes(), 0)
    elif change == "disable":
        set_review(database, org, "A", 1, False)
        set_review(database, org, "A", 2, True)
    elif change == "author":
        revoke(database, org, "A", "lead")
    elif change == "other":
        another = propose(team.admin)
        peer.request("POST", ROOT + "/proposals/" + another["id"] + "/decision", body)
    else:
        actor = team.admin if change == "withdrawn" else peer
        actor.request("POST", path + "/decision", dict(body, decision=change))
    reject(409, peer.request, "POST", path + "/decision", body)
    assert peer.request("GET", path)["status"] == (
        change if change in ("withdrawn", "rejected") else "stale"
    )


def test_concurrent_review_single_winner(database, server, tmp_path):
    org = "race-review"
    team = Team(database, server, tmp_path, org, "A")
    set_review(database, org, "A", 0, True)
    row = propose(team.admin)
    reviewers = [other(database, server, org, name) for name in ("one", "two")]

    def approve(peer):
        try:
            return peer.request(
                "POST",
                ROOT + "/proposals/" + row["id"] + "/decision",
                {"decision": "approved", "expected_state": row["base_digest"]},
            )["generation"]
        except Rejected as exc:
            return exc.status

    with ThreadPoolExecutor(2) as pool:
        assert sorted(pool.map(approve, reviewers)) == [1, 409]
    assert len(team.admin.request("GET", ROOT + "/history")) == 1


def test_cli_review(database, server, tmp_path):
    team = Team(database, server, tmp_path, "cli-review", "A")
    peer = other(database, server, "cli-review")
    program = [Path(sys.executable).with_name("gjallarhorn"), "control"]

    def run(*args, client=None):
        opts = []
        if client:
            token = tmp_path / "access.token"
            token.write_text(client.token)
            token.chmod(0o600)
            opts = ["--url", server[0], "--token-file", token]
        result = subprocess.run(
            [*program, *args, "--team", "A", *opts],
            capture_output=True,
            check=True,
            env={**os.environ, "GJALLARHORN_DATABASE_URL": database},
        )
        return json.loads(result.stdout)

    assert run(
        "review-mode", "--org", "cli-review", "--expected-generation", "0", "--mode", "independent"
    )["required"]
    row = propose(team.admin)
    assert run("proposal", "--id", row["id"], client=peer)["status"] == "pending"
    args = "review", "--id", row["id"], "--cases", EXAMPLES / "acceptance.toml"
    digest = run(*args, client=peer)["plan"]
    assert run(*args, "--apply", digest, client=peer)["publication"]["status"] == "approved"
    assert run("revision", "--generation", "1", client=peer)["revision"] == "B2"


def test_policy_authors_independent_publication(database, server, tmp_path):
    org = "specialist-review"
    Team(database, server, tmp_path, org, "A")
    author = other(database, server, org, "author", "policy")
    peer = other(database, server, org, "approver", "policy")
    set_review(database, org, "A", 0, True)
    row = propose(author)
    path = ROOT + "/proposals/" + row["id"] + "/decision"
    approve = {"decision": "approved", "expected_state": row["base_digest"]}
    reject(403, author.request, "POST", path, approve)
    peer.request("POST", path, approve)
    assert peer.request("GET", ROOT + "/policy")["generation"] == 1


def test_database_requires_matching_independent_vote(database, server, tmp_path):
    import psycopg

    org = "voteproof"
    team = Team(database, server, tmp_path, org, "A")
    other(database, server, org)
    set_review(database, org, "A", 0, True)
    row = propose(team.admin)
    for reviewer, alter in [(None, False), ("lead", False), ("peer", True)]:
        with pytest.raises(psycopg.errors.CheckViolation), psycopg.connect(database) as db:
            db.execute(
                """INSERT INTO revisions(organization,team,generation,revision,policy,author)
                         SELECT organization,team,1,revision,policy || %s,author
                         FROM policy_proposals WHERE organization=%s AND id=%s""",
                (" changed" if alter else "", org, row["id"]),
            )
            if reviewer:
                db.execute(
                    """INSERT INTO policy_reviews(organization,team,id,reviewer,decision,generation)
                         VALUES (%s,'A',%s,%s,'approved',1)""",
                    (org, row["id"], reviewer),
                )
    assert team.admin.request("GET", ROOT + "/policy") == {"generation": 0}


def test_person_cannot_review_their_proposal_under_a_new_grant(database, server, tmp_path):
    import psycopg
    from fastapi import HTTPException
    from psycopg.rows import dict_row

    from gjallarhorn.planning import state_digest
    from gjallarhorn.server.publication import (
        Publish,
        Resolution,
        policy_state,
        resolve,
        submit,
    )
    from gjallarhorn.server.store import bind

    org = "policy-regrant"
    scope = (org, "A")
    enroll(database, org, "A", "device", "device")
    bind(database, org, "A", "before", b"a" * 32)
    bind(database, org, "A", "other", b"b" * 32)
    set_review(database, *scope, 0, True)
    with psycopg.connect(database, row_factory=dict_row, autocommit=True) as db:
        state = state_digest(policy_state(db, scope))
        body = Publish(expected_generation=0, expected_state=state, policy=A)
        with db.transaction():
            key = submit(db, scope, "before", body, propose=True)["id"]
        revoke(database, org, "A", "before")
        bind(database, org, "A", "after", b"a" * 32, "policy")
        reject_it = Resolution(decision="rejected", expected_state=state)
        for decision in ("rejected", "approved", "withdrawn"):
            choice = reject_it.model_copy(update={"decision": decision})
            with pytest.raises(HTTPException) as exc, db.transaction():
                resolve(db, scope, key, "after", choice)
            assert exc.value.status_code == 403
        with db.transaction():
            assert resolve(db, scope, key, "other", reject_it)["status"] == "rejected"
