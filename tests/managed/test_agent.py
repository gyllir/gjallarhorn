# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
import json
from dataclasses import replace

import pytest

pytest.importorskip("psycopg")
from gjallarhorn.agent import Agent
from gjallarhorn.client import Client, upload
from gjallarhorn.hook import assess
from gjallarhorn.local import Config
from gjallarhorn.server.store import enroll, revoke

from .support import Team, publish, reject


def test_agent_assignment_and_delegation(database, server, tmp_path):
    org = "agents"
    t = Team(database, server, tmp_path, org, "A")
    publish(
        t.admin, "A", 'version=3\nrevision="v1"\nrules=[{id="pwd",effect="allow",argv=["pwd"]}]'
    )
    agent = Agent("action_json", "fast", "app", "check", ("file.read", "shell.exec"))
    parent = Client(server[0], enroll(database, org, "A", "parent", "device", agent=agent))
    child = replace(agent, parent="parent", kinds=("file.read",))
    for bad in (
        replace(child, parent="missing"),
        replace(child, repository="different"),
        replace(child, kinds=("file.write",)),
    ):
        with pytest.raises(ValueError):
            enroll(database, org, "A", "child", "device", agent=bad)
    client = Client(server[0], enroll(database, org, "A", "child", "device", agent=child))
    t.path.write_text(t.path.read_text().replace('device="client"', 'device="child"'))
    config = Config.load(t.path)
    snapshot = client.sync(config)
    assert snapshot.policy.agent == child
    cmd = b'{"kind":"shell.exec","command":"pwd"}'
    event = assess(t.path, cmd, source="action_json")
    assert event["reason"] == "agent_scope" and event["response"] == "block"
    assert upload(client, config) == 1
    entry = json.loads(config.audit.read_text())
    reject(
        422,
        client.request,
        "POST",
        "/v1/events",
        dict(
            entry,
            reason="matched",
            verdict="allow",
            rule_id="pwd",
            response="continue",
            action_class=None,
        ),
    )
    trace = t.admin.request("GET", "/v1/teams/A/events/child/" + entry["request_id"])
    assert trace["agent"]["parent"] == "parent"
    t.path.write_text(t.path.read_text().replace('mode="enforce"', 'mode="observe"'))
    assert assess(t.path, cmd, source="action_json")["response"] == "block"
    signature_pin = """
[managed.agent]
host="action_json"
model="fast"
repository="app"
task="check"
kinds=["file.read"]
parent="parent"
"""
    t.path.write_text(t.path.read_text() + signature_pin)
    with pytest.raises(ValueError, match="requires enforcement"):
        Config.load(t.path)
    t.path.write_text(t.path.read_text().replace('mode="observe"', 'mode="enforce"'))
    pinned = Config.load(t.path)
    assert pinned.load_policy().agent == child
    t.path.write_text(t.path.read_text().replace('task="check"', 'task="wrong"'))
    with pytest.raises(ValueError, match="Unexpected agent"):
        Config.load(t.path).load_policy()
    assert assess(t.path, cmd, source="action_json")["response"] == "block"
    revoke(database, org, "A", "parent")
    for identity in (parent, client):
        reject(401, identity.request, "GET", "/v1/assignment")
    with pytest.raises(ValueError):
        enroll(database, org, "A", "grandchild", "device", agent=replace(child, parent="child"))
    assert "agent" not in t.device.request("GET", "/v1/assignment")["payload"]
