# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
import json
import subprocess
import sys
from pathlib import Path

import pytest

pytest.importorskip("psycopg")
from gjallarhorn.client import Client
from gjallarhorn.planning import plan, state_digest
from gjallarhorn.policy import Mode
from gjallarhorn.server.store import enroll, publish_baseline

from .support import EXAMPLES, A, B, Team, publish, reject

NEXT = EXAMPLES / "team-b-next.toml"
CASES = EXAMPLES / "acceptance.toml"
PATH = "/v1/teams/B/policy"


def test_preview_is_local_and_bound_to_scope_and_inputs(database, server, tmp_path):
    b = Team(database, server, tmp_path, "planned", "B")
    other = Team(database, server, tmp_path, "otherplan", "B")
    for team in (b, other):
        publish(team.admin, "B", B)
    origin = server[0]
    reader = Client(origin, enroll(database, "planned", "B", "observer", "reader"))
    for client in (reader, b.device):
        reject(403, client.request, "GET", PATH + "/context")

    report = plan(b.admin, "B", NEXT, CASES, Mode.ENFORCE, None)
    fingerprint = report["plan"]
    assert len(fingerprint) == 64 and not report["applied"]
    assert report["organization"] == "planned" and report["baseline_generation"] == 0
    assert "git status" not in json.dumps(report)
    renamed = tmp_path / "cases.toml"
    renamed.write_text(CASES.read_text().replace("git  status", "private-action"))
    edited = tmp_path / "next.toml"
    edited.write_text(NEXT.read_text() + "\n# reviewed text changed\n")
    for client, candidate, cases, mode in [
        (other.admin, NEXT, CASES, Mode.ENFORCE),
        (b.admin, NEXT, renamed, Mode.ENFORCE),
        (b.admin, edited, CASES, Mode.ENFORCE),
        (b.admin, NEXT, CASES, Mode.DELEGATE),
    ]:
        with pytest.raises(ValueError, match="Plan mismatch"):
            plan(client, "B", candidate, cases, mode, fingerprint)
    assert b.admin.request("GET", PATH)["generation"] == 1
    assert other.admin.request("GET", PATH)["generation"] == 1
    applied = plan(b.admin, "B", NEXT, CASES, Mode.ENFORCE, fingerprint)
    assert applied["applied"] and applied["publication"] == {"revision": "B2", "generation": 2}
    assert b.sync().policy.revision == "B2"
    assert other.sync().policy.revision == "B1"


def test_server_rechecks_both_layers_after_preview(database, server, tmp_path):
    b = Team(database, server, tmp_path, "changes", "B")
    publish(b.admin, "B", B)
    state = b.admin.request("GET", PATH + "/context")
    body = {
        "policy": NEXT.read_text(),
        "expected_generation": 1,
        "expected_state": state_digest(state),
    }
    publish_baseline(database, "changes", (EXAMPLES / "organization.toml").read_bytes(), 0)
    reject(409, b.admin.request, "PUT", PATH, body)
    assert b.admin.request("GET", PATH)["generation"] == 1
    blocked = plan(b.admin, "B", NEXT, CASES, Mode.ENFORCE, None)
    assert blocked["plan"] is None and blocked["summary"]["mismatches"] == 1
    assert blocked["results"][0]["after_reason"] == "organization_deny"
    body["expected_state"] = state_digest(b.admin.request("GET", PATH + "/context"))
    publish(b.admin, "B", A, 1)
    reject(409, b.admin.request, "PUT", PATH, body)
    assert b.admin.request("GET", PATH)["revision"] == "A1"


def test_cli_initial_plan_and_uncovered_allow(database, server, tmp_path):
    b = Team(database, server, tmp_path, "firstplan", "B")
    token = tmp_path / "token"
    token.write_text(enroll(database, "firstplan", "B", "writer", "admin"))
    token.chmod(0o600)

    def run(candidate, *more, expected=0):
        proc = subprocess.run(
            [
                Path(sys.executable).with_name("gjallarhorn"),
                "control",
                "plan",
                "--url",
                server[0],
                "--token-file",
                token,
                "--team",
                "B",
                "--policy",
                candidate,
                "--cases",
                CASES,
                *more,
            ],
            cwd=tmp_path,
            check=False,
            text=True,
            capture_output=True,
            timeout=10,
        )
        assert proc.returncode == expected and not proc.stderr
        assert "private-action" not in proc.stdout
        return json.loads(proc.stdout)

    extra = tmp_path / "uncovered.toml"
    extra.write_text(
        NEXT.read_text() + '\n[[rules]]\nid="new"\ncommand="private-action"\neffect="allow"\n'
    )
    failed = run(extra, "--apply", "0" * 64, expected=1)
    assert failed["coverage"]["uncovered_new_allows"] == ["new"] and failed["plan"] is None
    review = run(NEXT)
    assert review["current"] is None and review["generation"] == 0
    assert b.admin.request("GET", PATH) == {"generation": 0}
    assert run(NEXT, "--apply", review["plan"])["applied"]
    assert b.sync().generation == 1


def test_plan_waits_for_baseline_writer_then_rechecks(database, server, tmp_path):
    import time
    from concurrent.futures import ThreadPoolExecutor

    import psycopg

    from gjallarhorn.server.store import lock_baseline

    b = Team(database, server, tmp_path, "writing", "B")
    publish(b.admin, "B", B)
    state = b.admin.request("GET", PATH + "/context")
    body = {
        "policy": NEXT.read_text(),
        "expected_generation": 1,
        "expected_state": state_digest(state),
    }
    with ThreadPoolExecutor(max_workers=1) as pool:
        with psycopg.connect(database) as db:
            lock_baseline(db, "writing", shared=False)
            db.execute(
                "INSERT INTO baselines (organization,generation,revision,policy,review_generation) VALUES (%s,1,%s,%s,0)",
                ("writing", "org1", (EXAMPLES / "organization.toml").read_text()),
            )
            result = pool.submit(reject, 409, b.admin.request, "PUT", PATH, body)
            # Observe the actual lock wait before committing the new baseline.
            deadline = time.monotonic() + 1
            while not db.execute("""SELECT 1 FROM pg_locks waiter JOIN pg_locks holder
                        USING (locktype, database, classid, objid, objsubid)
                        WHERE holder.pid=pg_backend_pid() AND holder.locktype='advisory'
                        AND NOT waiter.granted""").fetchone():
                assert not result.done() and time.monotonic() < deadline
                time.sleep(0.01)
        result.result(timeout=3)
    assert b.admin.request("GET", PATH)["generation"] == 1
