# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
import json
from uuid import uuid4

import pytest

pytest.importorskip("psycopg")
from gjallarhorn.client import upload
from gjallarhorn.dashboard import render
from gjallarhorn.hook import assess
from gjallarhorn.planning import plan
from gjallarhorn.policy import Mode
from gjallarhorn.server.impact import impact
from gjallarhorn.server.store import publish_baseline

from .support import EXAMPLES, Team, reject, unpublished_counts


def test_typed_plan_distribution_impact_and_receipts(database, server, tmp_path):
    org = "typed"
    team = Team(database, server, tmp_path, org, "A")
    policy = tmp_path / "policy.toml"
    policy.write_text(
        (EXAMPLES / "actions.toml").read_text() + '\n[judge]\nprofile="demo"\nshare="shape"\n'
    )
    cases = EXAMPLES / "action-cases.toml"
    args = team.admin, "A", policy, cases, Mode.ENFORCE
    preview = plan(*args, None)
    assert preview["judge"]["after"] == {"profile": "demo", "share": "shape"}
    assert "workspace" not in json.dumps(preview)
    assert plan(*args, preview["plan"])["applied"]
    freeze = (
        b'version=2\nrevision="org1"\nrules=[{id="freeze",effect="deny",argv=["git","status"]}]'
    )
    report = impact(database, org, freeze)
    assert report["teams"][0]["allow_to_deny"] == ["inspect"]
    publish_baseline(database, org, freeze, 0, reviewed=report["plan"])
    team.path.write_text(
        team.path.read_text()
        + """
[judge]
profile="different"
model="fake"
port=1
provider="ollama_chat"
timeout_ms=1000
max_calls_per_day=1
cost_per_call_micros=0
max_cost_per_day_micros=0
"""
    )
    snapshot = team.sync()
    assert snapshot.policy.version == 2 and snapshot.policy.judge.profile == "demo"
    shell = b'{"kind":"shell.exec","command":"pwd&&git status"}'
    assert assess(team.path, shell, source="action_json")["reason"] == "organization_deny"
    file = b'{"kind":"file.read","path":"/workspace/README.md"}'
    assert assess(team.path, file, source="action_json")["verdict"] == "allow"
    assert assess(team.path, file.replace(b"README", b"private"), source="action_json")[
        "advice"
    ] == {"status": "disabled"}
    assert assess(team.path, b"{}", source="action_json")["kind"] == "unknown"
    assert upload(team.device, team.config, batch_size=4) == 4
    assert upload(team.device, team.config) == 4
    rows = team.admin.request("GET", "/v1/teams/A/events")
    assert len(rows) == 4 and "workspace" not in json.dumps(rows)
    html = render("A", team.admin.request("GET", "/v1/teams/A/report"))
    assert "Previous UTC day hidden" in html and "file.read" not in html
    assert any(r["event"]["kind"] == "file.read" for r in rows)
    events = {r["event"]["verdict"]: r["event"] for r in rows}
    for forged in (
        dict(events["allow"], kind="file.write"),
        dict(events["allow"], advice={"status": "disabled"}),
        dict(events["review"], advice={"status": "ok", "verdict": "allow", "risk": "high"}),
        dict(events["review"], advice={"status": "error", "raw": "secret"}),
    ):
        # A new ID, because the server reports a used one as a conflict in any case.
        forged["request_id"] = str(uuid4())
        reject(422, team.device.request, "POST", "/v1/events", forged)
    forged = dict(events["allow"], kind="file.write")
    reject(409, team.device.request, "POST", "/v1/events", forged)
    release = impact(database, org, b'version=2\nrevision="org2"\nrules=[]')
    assert release["new_allows"] == 1 and release["teams"][0]["deny_to_allow"] == ["inspect"]


def test_path_and_tool_rules_reach_the_server(database, server, tmp_path):
    from .support import publish

    team = Team(database, server, tmp_path, "patterns", "A")
    publish(
        team.admin,
        "A",
        """version=3
revision="team1"
[[rules]]
id="home"
effect="review"
action={kind="file.change",path="/home"}
[[rules]]
id="release"
effect="deny"
action={kind="file.change",path="migrations"}
[[rules]]
id="remove"
effect="review"
action={kind="mcp.call",server="github",tool="delete_repo"}
[classes]
"file.system"="deny"
""",
    )
    organization = b"""version=3
revision="org1"
[[rules]]
id="mail"
effect="deny"
action={kind="mcp.call",server="mail"}
"""
    report = impact(database, "patterns", organization)
    assert report["teams"][0]["review_to_deny"] == 1
    publish_baseline(database, "patterns", organization, 0, reviewed=report["plan"])
    team.sync()

    def call(server, tool):
        return {"kind": "mcp.call", "server": server, "tool": tool, "arguments": {"a": 1}}

    digest = "a" * 64
    # The rule path itself has a class that files below it do not have.
    for action, reason, rule in (
        ({"kind": "file.write", "path": "/home/me/a", "sha256": digest}, "review_rule", "home"),
        ({"kind": "file.edit", "path": "/w/migrations/1", "sha256": digest}, "matched", "release"),
        (
            {"kind": "file.patch", "paths": ["/w/a", "/w/migrations/1"], "sha256": digest},
            "matched",
            "release",
        ),
        (call("github", "delete_repo"), "review_rule", "remove"),
        (call("mail", "send"), "organization_deny", "mail"),
    ):
        result = assess(team.path, json.dumps(action).encode(), source="action_json")
        assert (result["reason"], result["rule_id"]) == (reason, rule)
    assert upload(team.device, team.config) == 5
    rows = {
        r["event"]["rule_id"]: r["event"] for r in team.admin.request("GET", "/v1/teams/A/events")
    }
    for name, change in (
        ("home", {"kind": "file.read"}),
        ("home", {"verdict": "deny", "reason": "matched"}),
        ("release", {"verdict": "allow"}),
        ("remove", {"kind": "file.write"}),
        ("mail", {"reason": "matched"}),
    ):
        forged = dict(rows[name], request_id=str(uuid4()), **change)
        reject(422, team.device.request, "POST", "/v1/events", forged)


def test_installed_host_respects_scoped_policy(database, server, tmp_path):
    import os

    from .support import publish

    if os.getenv("GJALLARHORN_HOST_TEST") != "1":
        pytest.skip("Requires isolated Claude Code host probe")
    team = Team(database, server, tmp_path, "scoped", "A")
    for generation, cwd in enumerate((team.work, team.root)):
        revision = f"scope-{generation}"
        text = f'''version=2
revision="{revision}"
[[rules]]
id="status"
argv=["git","status"]
cwd={json.dumps(str(cwd.resolve()))}
effect="allow"
'''
        publish(team.admin, "A", text, generation)
        team.sync()
        allowed = cwd == team.work
        team.invoke(revision, "allow" if allowed else "review", allowed)
    assert upload(team.device, team.config) == 2


def test_signed_judge_routing(database, server, tmp_path, monkeypatch):
    from uuid import uuid4

    team = Team(database, server, tmp_path, "routing", "A")
    policy = tmp_path / "policy.toml"
    policy.write_text(
        (EXAMPLES / "actions.toml").read_text().replace("version = 2", "version = 3")
        + '\n[judge]\nprofile="demo"\nshare="analysis"\nescalate=true\n'
    )
    cases = tmp_path / "cases.toml"
    # Without a cwd, the unmatched command takes the default elevated outage route.
    cases.write_text(
        (EXAMPLES / "action-cases.toml")
        .read_text()
        .replace('expected = "review"', 'expected = "deny"')
    )
    args = team.admin, "A", policy, cases, Mode.ENFORCE
    preview = plan(*args, None)
    assert preview["judge"]["after"]["escalate"]
    assert plan(*args, preview["plan"])["applied"]
    team.path.write_text(
        team.path.read_text()
        + """
[judge]
profile="demo"
model="fake"
port=1
provider="ollama_chat"
timeout_ms=1000
max_calls_per_day=1
cost_per_call_micros=0
max_cost_per_day_micros=0
"""
    )
    team.sync()
    raw = b'{"kind":"shell.exec","command":"git status -s"}'
    for advice, reason in [
        ({"status": "error"}, "judge_outage"),
        ({"status": "ok", "verdict": "deny", "risk": "high"}, "judge_escalation"),
    ]:
        monkeypatch.setattr("gjallarhorn.judge.advise", lambda *a, value=advice, **kw: value.copy())
        assert assess(team.path, raw, source="action_json")["reason"] == reason
    assert upload(team.device, team.config) == 2
    rows = team.admin.request("GET", "/v1/teams/A/events")
    assert {row["event"]["reason"] for row in rows} == {"judge_outage", "judge_escalation"}
    forged = dict(rows[0]["event"], request_id=str(uuid4()), reason="no_match", verdict="review")
    reject(422, team.device.request, "POST", "/v1/events", forged)
    report = team.admin.request("GET", "/v1/teams/A/report")
    assert report["metrics"]["last_24h"]["suppressed"]
    report["metrics"] = unpublished_counts(database, "routing", server[1])
    assert report["metrics"]["last_24h"]["judge_timing"]["measured"] == 2
    assert "of 2 measured assessments" in render("A", report)
    activity = report["metrics"]["last_24h"]["review_activity"]
    assert activity == {
        "assessed": 1,
        "fallback": 1,
        "escalations": 1,
        "confirmed": 0,
        "exceptions": 0,
        "declined": 0,
        "unavailable": 0,
    }
    assert "High-risk escalations" in render("A", report)


@pytest.mark.parametrize("org_mode,team_mode", [("block", "review"), ("review", "elevated")])
def test_signed_outage_floor(database, server, tmp_path, org_mode, team_mode):
    org = "outage" + org_mode
    team = Team(database, server, tmp_path, org, "A")
    from .support import publish

    publish(
        team.admin,
        "A",
        f'judge_outage="{team_mode}"\nversion=3\nrevision="team1"\nrules=[{{id="safe",effect="allow",argv=["pwd"]}}]\n[judge]\nprofile="demo"\nshare="analysis"\nescalate=true\n',
    )
    publish_baseline(
        database,
        org,
        f'judge_outage="{org_mode}"\nversion=3\nrevision="org1"\nrules=[]'.encode(),
        0,
    )
    team.sync()
    result = assess(
        team.path, b'{"kind":"shell.exec","command":"git status -s"}', source="action_json"
    )
    assert result["reason"] == "judge_outage"
    assert result["response"] == "block"
    row = json.loads(team.config.audit.read_text())
    reject(
        422,
        team.device.request,
        "POST",
        "/v1/events",
        dict(row, reason="judge_review", verdict="review"),
    )
    assert upload(team.device, team.config) == 1


JUDGED = '[judge]\nprofile="demo"\nshare="analysis"\nescalate=true\n'


def _rules(revision, *rules, extra=""):
    lines = "".join(f"[[rules]]\n{rule}\n" for rule in rules)
    return f'version=3\nrevision="{revision}"\n{extra}{lines}'


@pytest.mark.parametrize(
    "name,home,peer,source,command,forged",
    [
        (
            "two-steps",
            _rules("a", 'id="ask"\neffect="review"\nargv=["git","status"]') + JUDGED,
            _rules("b", 'id="ask"\neffect="review"\nargv=["pwd"]') + JUDGED,
            "claude_code",
            "git status && pwd",
            {"verdict": "allow", "reason": "matched", "response": "continue"},
        ),
        (
            "whole-chain",
            _rules("a", 'id="ask"\neffect="review"\nargv=["pwd"]') + JUDGED,
            _rules(
                "b",
                'id="ask"\neffect="review"\nsteps=[["pwd"],["git","status"]]\noperators=["&&"]',
            )
            + JUDGED,
            "claude_code",
            "pwd && git status",
            {"rule_id": "other"},
        ),
        (
            "aliases",
            _rules(
                "a",
                'id="read"\neffect="allow"\noperators=[";"]\n'
                'steps=[["get-content","README.md"],["get-content","LICENSE"]]',
                extra="max_command_chars=24\n",
            ),
            None,
            "claude_powershell",
            "gc README.md;gc LICENSE",
            {"source": "claude_code"},
        ),
        (
            "wrapper",
            _rules(
                "a",
                'id="push"\neffect="deny"\nargv=["git","push","origin","main"]',
                'id="sudo-push"\neffect="deny"\nargv=["sudo","git","push","origin","main"]',
            ),
            None,
            "claude_code",
            "sudo git push origin main 2>&1 | tee push.log",
            {"verdict": "allow", "response": "continue"},
        ),
    ],
)
def test_genuine_records_never_stop_the_queue(
    database, server, tmp_path, monkeypatch, name, home, peer, source, command, forged
):
    from uuid import uuid4

    from gjallarhorn.actions import PowerShell
    from gjallarhorn.client import Client
    from gjallarhorn.server.store import enroll

    from .support import publish

    org = "queue-" + name
    team = Team(database, server, tmp_path, org, "A")
    publish(team.admin, "A", home)
    if peer:
        other = Client(server[0], enroll(database, org, "B", "lead", "admin"))
        publish(other, "B", peer)
        token = enroll(database, org, "A", "shared", "device", policy_teams=("B",))
        team.device = Client(server[0], token)
        team.path.write_text(team.path.read_text().replace('"client"', '"shared"'))
    team.path.write_text(team.path.read_text().replace('mode="enforce"', 'mode="guard"'))
    team.sync()

    def read(action):
        reading = action.command.replace("gc ", "get-content ").replace(";", " ; ")
        return PowerShell(action.command, None, reading), ()

    monkeypatch.setattr("gjallarhorn.powershell.read", read)
    tool = "PowerShell" if source == "claude_powershell" else "Bash"

    def attempt(text):
        raw = {"hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": {"command": text}}
        return assess(team.path, json.dumps(raw).encode(), source=source)

    record = attempt(command)
    assert record["rule_id"]
    attempt("whoami")
    assert upload(team.device, team.config, incremental=True) == 2
    assert upload(team.device, team.config, incremental=True) == 0
    saved = json.loads(team.config.audit.read_text().splitlines()[0])
    for changes in (forged, {"revision": "unknown"}, {"rule_id": "absent"}):
        event = dict(saved, request_id=str(uuid4()), **changes)
        if event["verdict"] == "allow":
            event.pop("action_class", None)
        reject(422, team.device.request, "POST", "/v1/events", event)
