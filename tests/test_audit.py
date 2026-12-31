# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
from dataclasses import replace
from datetime import UTC, datetime
from uuid import uuid4

import pytest

pytest.importorskip("fastapi")
from gjallarhorn.actions import Bash, PowerShell
from gjallarhorn.event import Event
from gjallarhorn.layers import intersect
from gjallarhorn.patterns import FileChange
from gjallarhorn.policy import Decision, JudgeRequest, Mode, Policy, Rule, Verdict
from gjallarhorn.server.audit import matches

TEAM = b'''revision = "both"
[[rules]]
id = "status"
command = "git status"
effect = "allow"
[[rules]]
id = "freeze"
command = "git status"
effect = "deny"'''


def event(**changes):
    return Event.model_validate(
        {
            "timestamp": datetime.now(UTC).isoformat(),
            "request_id": str(uuid4()),
            "organization": "demo",
            "team": "A",
            "device": "one",
            "source": "claude_code",
            "kind": "shell.exec",
            "mode": "enforce",
            "revision": "both",
            "rule_id": "freeze",
            "verdict": "deny",
            "reason": "matched",
            "response": "block",
            **changes,
        }
    )


def test_historical_claim_must_match_winning_rule():
    policy = Policy.parse(TEAM)
    assert matches(event(), policy, None)
    assert not matches(event(rule_id="status", verdict="allow", response="continue"), policy, None)
    assert not matches(event(rule_id="absent"), policy, None)


def test_same_id_requires_correct_layer_even_for_same_verdict():
    baseline = Policy.parse(
        b'''revision="org"
[[rules]]
id="freeze"
command="git status"
effect="deny"''',
        deny_only=True,
    )
    team = Policy.parse(TEAM)
    assert not matches(event(baseline_revision="org"), team, baseline)
    assert matches(event(reason="organization_deny", baseline_revision="org"), team, baseline)


@pytest.mark.parametrize(
    "reason,revision",
    [("invalid_event", "both"), ("invalid_policy", "both"), ("engine_failure", None)],
)
def test_failure_stage_matches_available_revision(reason, revision):
    with pytest.raises(ValueError):
        event(reason=reason, revision=revision, rule_id=None, verdict="error")


@pytest.mark.parametrize("reason", ["invalid_policy", "invalid_event"])
def test_observation_can_report_a_stopped_action(reason):
    failure = {"verdict": "error", "reason": reason, "revision": None, "rule_id": None}
    for response in ("block", "continue"):
        assert event(**failure, mode="observe", response=response).response == response
    with pytest.raises(ValueError):
        event(**failure, mode="observe", response="approve")
    with pytest.raises(ValueError):
        event(**failure, mode="enforce", response="continue")
    with pytest.raises(ValueError):
        event(**failure | {"reason": "engine_failure", "revision": "both"}, mode="observe")
    with pytest.raises(ValueError):
        event(mode="observe", response="block")


@pytest.mark.parametrize(
    "changes",
    [
        {"request_id": "00000000-0000-0000-0000-000000000000"},
        {"timestamp": "2026-01-01T00:00:00"},
        {"source": "kiro_replay", "mode": "delegate", "reason": "unsupported_mode"},
        {"response": "approve"},
        {"revision": None, "baseline_revision": "org"},
        {"revision": None},
        {"rule_id": None},
        {"verdict": "review", "reason": "no_match"},
        {"verdict": "error", "revision": None, "reason": "invalid_event"},
    ],
)
def test_inconsistent_receipts_fail_before_storage(changes):
    with pytest.raises(ValueError):
        event(**changes)


@pytest.mark.parametrize(
    "mode,response", [("enforce", "block"), ("delegate", "block"), ("observe", "continue")]
)
def test_review_has_no_matching_rule(mode, response):
    record = event(mode=mode, response=response, rule_id=None, verdict="review", reason="no_match")
    assert record.response == response


def test_structured_advice_is_separate_from_enforcement():
    record = event(
        verdict="review",
        rule_id=None,
        reason="no_match",
        advice={"status": "ok", "verdict": "allow", "risk": "low"},
    )
    assert record.response == "block"
    with pytest.raises(ValueError):
        event(
            verdict="review",
            rule_id=None,
            reason="no_match",
            response="continue",
            advice={"status": "ok", "verdict": "allow", "risk": "low"},
        )


@pytest.mark.parametrize(
    "source,kind",
    [("claude_read", "file.read"), ("claude_write", "file.write"), ("claude_mcp", "mcp.call")],
)
def test_adapter_kind_and_no_delegation(source, kind):
    assert event(source=source, kind=kind).kind == kind
    with pytest.raises(ValueError):
        event(source=source, kind="shell.exec")
    with pytest.raises(ValueError):
        event(source=source, kind=kind, mode="delegate", response="approve", verdict="allow")
    assert event(
        source=source,
        kind=kind,
        mode="delegate",
        response="block",
        verdict="error",
        reason="unsupported_mode",
        revision=None,
        rule_id=None,
    )


@pytest.mark.parametrize(
    "changes",
    [
        {"mode": "observe", "response": "continue"},
        {"source": "kiro_replay"},
        {"denial_explanation": "arbitrary prose"},
        {"verdict": "allow", "response": "continue"},
        {"reason": "agent_scope", "rule_id": None},
    ],
)
def test_explanation_status_only_for_fixed_denials(changes):
    assert event(denial_explanation="no_text").denial_explanation == "no_text"
    with pytest.raises(ValueError):
        event(**({"denial_explanation": "available"} | changes))


def test_historical_allow_uses_a_possible_common_directory():
    from gjallarhorn.layers import intersect
    from gjallarhorn.policy import Bash, Mode, Rule, Verdict

    status = Bash("git status")
    home = Policy("both", (Rule("status", status, Verdict.ALLOW),), version=3)

    def peer(command, cwd, effect=Verdict.ALLOW):
        return Policy("peer", (Rule("r", Bash(command, cwd), effect),), version=3)

    scoped = peer(status.command, "/repo")
    team = intersect(home, [("B", 1, scoped)])
    claim = event(rule_id="status", verdict="allow", response="continue")
    assert team.evaluate(Bash("git status", "/repo"), Mode.ENFORCE).rule_id == "status"
    assert matches(claim, team, None)
    for conflict in (
        peer("git status", "/other"),
        peer("git status", None, Verdict.DENY),
        peer("git push", "/repo"),
    ):
        assert not matches(claim, intersect(home, [("B", 1, scoped), ("C", 1, conflict)]), None)


def test_historical_peer_review_of_one_step():
    from gjallarhorn.layers import intersect
    from gjallarhorn.policy import Bash, Mode, Rule, Verdict

    action = Bash("pwd && git status")
    home = Policy("both", (Rule("check", action, Verdict.ALLOW),), version=3)
    peer = Policy("peer", (Rule("ask", Bash("pwd"), Verdict.REVIEW),), version=3)
    team = intersect(home, [("B", 1, peer)])
    decision = team.evaluate(action, Mode.ENFORCE)
    assert decision.reason == "review_rule"
    assert matches(
        event(rule_id=decision.rule_id, verdict="review", reason="review_rule"), team, None
    )
    assert not matches(event(rule_id="check", verdict="allow", response="continue"), team, None)


def test_historical_length_limit_applies_before_rendering():
    from dataclasses import replace

    from gjallarhorn.policy import Bash, Mode, Rule, Verdict

    rule = Rule("check", Bash("pwd && git status"), Verdict.ALLOW)
    team = Policy("both", (rule,), version=3, max_command_chars=15)
    claim = event(rule_id="check", verdict="allow", response="continue")
    assert team.evaluate(Bash("pwd&&git status"), Mode.ENFORCE).rule_id == "check"
    assert matches(claim, team, None)
    assert not matches(claim, replace(team, max_command_chars=14), None)
    denied = Rule("freeze", Bash("git status"), Verdict.DENY)
    assert not matches(claim, replace(team, rules=(rule, denied)), None)


@pytest.mark.parametrize("mode", ["observe", "advise"])
def test_historical_review_uses_recorded_mode(mode):
    from gjallarhorn.policy import Bash, JudgeRequest, Mode, Rule, Verdict

    rule = Rule("ask", Bash("sudo -i"), Verdict.REVIEW)
    team = Policy("both", (rule,), version=3, judge=JudgeRequest("p", "analysis"))
    claim = {"rule_id": "ask", "verdict": "review", "reason": "review_rule"}
    assert team.evaluate(rule.action, Mode(mode)).rule_id == "ask"
    assert matches(event(**claim, mode=mode, response="continue"), team, None)
    assert not matches(event(**claim), team, None)


def historical_match(policy, decision):
    record = event(
        **vars(decision), response="continue" if decision.verdict == "allow" else "block"
    )
    return matches(record, policy, None)


def test_peer_fragment_audit():
    chain = Bash("pwd && git status")
    home = Policy("a", (Rule("ok", chain, Verdict.ALLOW),), version=3)
    peer = Policy("b", (Rule("ask", Bash("pwd"), Verdict.REVIEW),), version=3)
    policy = intersect(home, [("ops", 1, peer)])
    decision = policy.evaluate(chain)
    assert decision.reason == "review_rule"
    assert historical_match(policy, decision)


def test_an_earlier_release_compared_a_whole_chain_in_one_spelling():
    submitted = Bash("git -C app status && sudo systemctl status app")
    ok = Rule("ok", submitted, Verdict.ALLOW)
    pair = Rule("pair", Bash("git status && sudo systemctl status app"), Verdict.DENY)
    policy = Policy("both", (ok, pair), version=3)
    assert policy.evaluate(submitted).rule_id == "pair"
    allowed = event(rule_id="ok", verdict="allow", response="continue")
    assert matches(allowed, policy, None)
    assert not matches(allowed, policy, None, release=True)
    assert matches(allowed, intersect(policy, [("ops", 1, Policy("b", (ok,), version=3))]), None)
    # Both releases find a denial in one of the uniform spellings.
    plain = Rule("pair", Bash("git status && systemctl status app"), Verdict.DENY)
    assert not matches(allowed, Policy("both", (ok, plain), version=3), None)


def test_compact_chain_audit():
    rule = Rule("ok", Bash("git status && git diff --stat"), Verdict.ALLOW)
    policy = Policy("a", (rule,), version=3, max_command_chars=28)
    decision = policy.evaluate(Bash("git status&&git diff --stat"))
    assert decision.verdict == Verdict.ALLOW
    assert policy.evaluate(rule.action).reason == "split_required"
    assert historical_match(policy, decision)
    assert not historical_match(replace(policy, max_command_chars=26), decision)


def test_powershell_alias_audit():
    rule = Rule("ok", Bash("get-content README.md"), Verdict.ALLOW)
    policy = Policy("a", (rule,), version=3, max_command_chars=16)
    record = event(source="claude_powershell", rule_id="ok", verdict="allow", response="continue")
    assert matches(record, policy, None)
    assert not matches(record.model_copy(update={"source": "claude_code"}), policy, None)


def test_legacy_identical_denial():
    first = Rule("first", Bash("pwd"), Verdict.DENY)
    last = replace(first, id="last")
    policy = Policy("a", (first, last), version=3)
    assert matches(event(rule_id="first"), policy, None)
    assert matches(event(rule_id="last"), policy, None)
    assert not matches(event(rule_id="last", verdict="allow", response="continue"), policy, None)


@pytest.mark.parametrize(
    "outcome,response,conditional",
    [("confirmed", "continue", True), ("confirmed", "continue", None), ("declined", "block", True)],
)
def test_forwarded_record_marks_a_continuation_that_needed_a_receipt(
    outcome, response, conditional
):
    pytest.importorskip("fcntl")
    import io

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from gjallarhorn.confirmation import statement
    from gjallarhorn.event import Receipt
    from gjallarhorn.siem import records

    key = Ed25519PrivateKey.generate()
    asked = event(**({"receipt_required": True} if conditional else {})).model_dump()
    count = 2 if outcome == "confirmed" else 0
    proof = {
        "outcome": outcome,
        "count": count,
        "reviewer": key.public_key().public_bytes_raw().hex(),
        "challenge": "b" * 64,
        "signature": key.sign(statement(b"\xbb" * 32, asked, outcome, 2)).hex(),
    }
    changed = {k: v for k, v in asked.items() if v is not None}
    record = event(**{**changed, "response": response, "confirmation": proof})
    receipt = Receipt(
        schema="gjallarhorn.audit.v1", received_at=datetime.now(UTC).isoformat(), event=record
    )
    line = receipt.model_dump_json(by_alias=True, exclude_unset=True).encode() + b"\n"
    (sent,) = records(io.BytesIO(line), "demo", "A")
    assert sent["response"] == response
    assert sent.get("receipt_required") == (conditional if response == "continue" else None)


@pytest.mark.parametrize("version", [1, 3])
def test_deny_rule_cannot_authorize_allow(version):
    stop = Rule("stop", Bash("git push"), Verdict.DENY)
    policy = Policy("both", (stop,), version=version)
    assert matches(event(rule_id="stop"), policy, None)
    assert not matches(event(rule_id="stop", verdict="allow", response="continue"), policy, None)


@pytest.mark.parametrize(
    "command,name",
    [
        ("python3.12 -m pip install demo", "python.install"),
        ("kubectl delete deployment.apps/web -n prod", "cluster.workload"),
        ("bash -ec ./build", "code.embedded"),
        ("nft flush ruleset", "firewall.clear"),
        ("nft add rule inet filter input drop", "firewall.modify"),
        ("pacman -R foo", "package.remove"),
        ("dpkg -r nginx", "package.remove"),
        ("pulumi destroy --yes", "infra.destroy"),
        ("sudo helmfile -e prod destroy", "helm.uninstall"),
        ("sgdisk --zap-all /dev/sdb", "disk.format"),
        ("gpasswd -d demo wheel", "account.modify"),
        ("git update-ref -d refs/heads/demo", "git.delete_ref"),
        ("git push --prune origin", "git.delete_ref"),
        ("kubectl replace --force -f app.yaml", "cluster.manifest"),
        ("k delete -f app.yaml", "cluster.manifest"),
    ],
)
def test_historical_class_difference(command, name, caplog):
    allow = Rule("ok", Bash(command), Verdict.ALLOW)
    team = Policy("both", (allow,), version=3)
    org = Policy("org", (), version=3, class_rules=((name, Verdict.DENY),))
    claim = event(rule_id="ok", verdict="allow", response="continue", baseline_revision="org")
    assert matches(claim, team, replace(org, class_rules=()))
    assert not caplog.records
    assert not matches(claim, team, replace(org, rules=(replace(allow, effect=Verdict.DENY),)))
    assert not matches(claim, replace(team, max_command_chars=5), org)
    assert matches(claim, team, org)
    assert len(caplog.records) == 1
    assert claim.request_id in caplog.text and name in caplog.text and command not in caplog.text
    assert matches(claim, replace(team, class_rules=org.class_rules), org)


def test_historical_peer_class_difference():
    allow = Rule("ok", Bash("bash -ec ./build"), Verdict.ALLOW)
    team = Policy("both", (allow,), version=3)
    peer = replace(team, revision="other", class_rules=(("code.embedded", Verdict.DENY),))
    claim = event(rule_id="ok", verdict="allow", response="continue")
    assert matches(claim, peer, None)
    assert not matches(claim, intersect(team, [("B", 1, replace(peer, rules=()))]), None)
    assert matches(claim, intersect(team, [("B", 1, peer)]), None)
    scoped = replace(allow, action=Bash("bash -ec ./build", "/repo"))
    assert matches(claim, intersect(team, [("B", 1, replace(peer, rules=(scoped,)))]), None)


@pytest.mark.parametrize(
    "command,inner,name",
    [
        ("sudo -iu deploy git push --force", "git push --force", "git.force"),
        ("sudo -u root sudo -S git push --force", "git push --force", "git.force"),
        ("sudo --preserve-env=LANG git push --force", "git push --force", "git.force"),
        ("helm --debug=true uninstall demo", "helm uninstall demo", "helm.uninstall"),
        ("docker --debug=false system prune ; pwd", "docker system prune", "docker.prune"),
    ],
)
def test_older_devices_stopped_at_unknown_options(command, inner, name):
    """v0.5.0a8 and earlier matched only the text of these rules."""
    team = Policy("a", (Rule("stop", Bash(command), Verdict.DENY),), version=3)
    for org in (
        Policy("org", (), version=3, class_rules=((name, Verdict.DENY),)),
        Policy("org", (Rule("no", Bash(inner), Verdict.DENY),), version=3),
    ):
        claim = event(rule_id="stop", baseline_revision="org")
        assert matches(claim, team, org)
        # A waiting answer has to hold with the current reading.
        assert not matches(claim, team, org, True)
        same = replace(org, rules=(*org.rules, replace(team.rules[0], id="same")))
        assert not matches(claim, team, same)


def test_v0_5_0a8_read_sudo_options_but_not_every_class():
    allow = Rule("ok", Bash("sudo -i install -d /etc/myapp"), Verdict.ALLOW)
    team = Policy("a", (allow,), version=3)
    org = Policy("org", (), version=3, class_rules=(("file.system", Verdict.DENY),))
    claim = event(verdict="allow", rule_id="ok", response="continue", baseline_revision="org")
    assert matches(claim, team, org)
    assert not matches(claim, team, org, True)
    # That release could not read this option, so it never allowed the command.
    allow = replace(allow, action=Bash("sudo --preserve-env=LANG install -d /etc/myapp"))
    assert not matches(claim, replace(team, rules=(allow,)), org)


def test_unreadable_options_stay_different():
    team = Policy("a", (Rule("stop", Bash("sudo -i git status"), Verdict.DENY),), version=3)
    inner = Rule("no", Bash("git status"), Verdict.DENY)
    org = Policy("org", (inner, Rule("s", Bash("sudo -s git status"), Verdict.DENY)), version=3)
    claim = event(rule_id="stop", baseline_revision="org")
    assert matches(claim, team, org)
    assert not matches(claim, team, org, True)


@pytest.mark.parametrize("command", ["git push --force", "sudo -g sudo git push --force"])
def test_a_class_that_every_release_knew_still_counts(command):
    team = Policy("a", (Rule("stop", Bash(command), Verdict.DENY),), version=3)
    org = Policy("org", (), version=3, class_rules=(("git.force", Verdict.DENY),))
    assert not matches(event(rule_id="stop", baseline_revision="org"), team, org)


@pytest.mark.parametrize("effect", [Verdict.DENY, Verdict.REVIEW])
def test_historical_same_team_class(effect):
    allow = Rule("ok", Bash("python3.12 -m pip install demo"), Verdict.ALLOW)
    team = Policy("a", (allow,), version=3, class_rules=(("python.install", effect),))
    assert matches(event(rule_id="ok", verdict="allow", response="continue"), team, None)


@pytest.mark.parametrize(
    "command,names,accepted",
    [
        ("kubectl delete all --all -n prod", ("cluster.workload", "cluster.pod"), True),
        ("git push --force", ("git.force",), False),
        ("git push --force ./ssh", ("git.force",), False),
        ("ssh h git push --force", ("git.force",), True),
        ("timeout 60 ssh h systemctl stop nginx", ("service.stop",), True),
        ("sudo -u deploy ssh h git push --force", ("git.force",), True),
        ("/usr/bin/ssh h git push --force", ("git.force",), True),
        ("env LANG=C ssh h systemctl stop nginx", ("service.stop",), True),
        ("nohup ssh h systemctl stop nginx", ("service.stop",), True),
        ("ssh h uptime && git push --force", ("git.force",), False),
        ("git checkout HEAD src/app.py", ("git.discard",), True),
        ("systemctl disable --now demo", ("service.stop",), True),
        ("systemctl disable --now demo", ("service.disable",), False),
        ("find . -name x && wipefs -a /dev/sdb", ("disk.write",), False),
        ("find . -name x ; terraform destroy", ("infra.destroy",), False),
        ("ssh h git push --force && git push --force", ("git.force",), False),
        ("docker compose down -v --dry-run | tee log", ("docker.volume_remove",), True),
        ("ls | xargs crontab -l", ("scheduler.modify",), True),
        ("ls | xargs git clean -nd", ("git.clean",), True),
        ("ls | xargs aws s3 rm s3://b/x --dryrun", ("cloud.delete",), True),
        ("ls | xargs docker compose down -v --dry-run", ("docker.volume_remove",), True),
        ("git push --force && rm -rf /srv/data", ("file.remove", "git.force"), False),
        ("pulumi destroy --yes && terraform destroy", ("infra.destroy",), False),
        ("terraform destroy", ("infra.destroy",), False),
        ("kubectl apply --prune --dry-run=server -f a/ | ./check", ("cluster.manifest",), True),
        ("git push -nd origin a && git push --prune origin", ("git.delete_ref",), True),
        ("git push --dry-run -d origin a | ./x", ("git.delete_ref",), False),
        (
            "kubectl apply --prune --dry-run=server -f a/ | tee log && cat log",
            ("cluster.manifest",),
            True,
        ),
        (
            "terraform plan -destroy && terraform apply p && pulumi destroy --yes",
            ("infra.destroy",),
            False,
        ),
        ("terraform destroy --help && pulumi destroy --yes", ("infra.destroy",), False),
        ("git branch -D update-ref", ("git.delete_ref",), False),
        ("kubectl -n apply delete -f app.yaml", ("cluster.manifest",), False),
        (
            "ssh h lvresize -L -10G /dev/vg0/data && lvresize -L -10G /dev/vg0/data",
            ("disk.format",),
            True,
        ),
        ("git branch -D demo", ("git.delete_ref",), False),
        ("kubectl delete -f app.yaml", ("cluster.manifest",), False),
        # Older releases could not read these commands either and never allowed them.
        ("sudo -iu deploy git push --force", ("git.force",), False),
        ("sudo -u root sudo -S git push --force", ("git.force",), False),
        ("helm --debug=true uninstall demo", ("helm.uninstall",), False),
        ("sudo -g sudo git push --force", ("git.force",), False),
        ("sudo -n -u deploy git push --force", ("git.force",), False),
        ("/usr/bin/sudo -udeploy -- git push --force", ("git.force",), False),
        ("sudo --user=deploy env A=1 git push --force", ("git.force",), False),
        ("git push --force origin sudo -i", ("git.force",), False),
        ("sudo -i git push --force && git push --force", ("git.force",), False),
    ],
)
def test_historical_class_scope(command, names, accepted):
    allow = Rule("ok", Bash(command), Verdict.ALLOW)
    team = Policy("a", (allow,), version=3)
    org = Policy("org", (), version=3, class_rules=tuple((name, Verdict.DENY) for name in names))
    claim = event(rule_id="ok", verdict="allow", response="continue", baseline_revision="org")
    assert matches(claim, team, org) is accepted


def reviews(name, *commands, judged=True, **options):
    judge = JudgeRequest("p", "analysis", escalate=True) if judged else None
    rules = tuple(
        Rule(f"{name}{i}", Bash(command), Verdict.REVIEW) for i, command in enumerate(commands)
    )
    return Policy(name, rules, version=3, judge=judge, **options)


@pytest.mark.parametrize(
    "home,peers,command",
    [
        ("git status", [["pwd"]], "git status && pwd"),
        ("pwd", [["pwd && git status"]], "pwd && git status"),
        ("pwd", [["sudo pwd"]], "sudo pwd"),
        ("whoami", [["ls", "pwd"], ["git status"]], "pwd ; git status ; whoami"),
        ("pwd ; whoami", [["ls"], ["whoami"]], "ls ; pwd ; whoami"),
    ],
)
def test_reviews_of_several_teams(home, peers, command):
    team = intersect(
        reviews("a", home), [(f"T{i}", 1, reviews(f"b{i}", *peer)) for i, peer in enumerate(peers)]
    )
    decision = team.evaluate(Bash(command), Mode.GUARD)
    assert decision == Decision(Verdict.REVIEW, "review_rule", "a0")
    claim = event(**vars(decision), mode="guard")
    assert matches(claim, team, None)
    # Without the other team's rule its judge decides, so nothing can produce this record.
    alone = intersect(reviews("a", home), [("T0", 1, reviews("b", judged=True))])
    assert not matches(claim, alone, None)
    denied = replace(team.layers[1], rules=(Rule("no", Bash(home), Verdict.DENY),))
    assert not matches(claim, intersect(reviews("a", home), [("T0", 1, denied)]), None)
    org = Policy("org", (Rule("no", Bash(home), Verdict.DENY),), version=3)
    assert not matches(claim.model_copy(update={"baseline_revision": "org"}), team, org)
    assert not matches(claim.model_copy(update={"verdict": "allow"}), team, None)
    assert not matches(claim, team, Policy("org", (), version=3, max_command_chars=2))


def test_reviews_that_another_team_denies_are_no_witness():
    home, ls = reviews("a", "pwd"), Rule("no", Bash("ls"), Verdict.DENY)
    third = reviews("c", "whoami")
    folder = Rule("folder", FileChange("/work"), Verdict.REVIEW)
    third = replace(third, rules=(folder, *third.rules, ls))
    claim = event(verdict="review", reason="review_rule", rule_id="a0", mode="guard")

    def team(*steps):
        return intersect(home, [("T0", 1, reviews("b", *steps)), ("T1", 1, third)])

    joint = team("ls", "git status")
    actual = joint.evaluate(Bash("pwd ; git status ; whoami"), Mode.GUARD)
    assert (actual.reason, actual.rule_id) == (claim.reason, claim.rule_id)
    assert matches(claim, joint, None)
    assert not matches(claim, team("ls", "ls ; git status"), None)
    # The first team would report its review of a single step instead.
    longer = reviews("a", "pwd ; date", "git status")
    hidden = intersect(longer, [("T0", 1, reviews("b", "git status"))])
    actual = hidden.evaluate(Bash("git status ; pwd ; date"), Mode.GUARD)
    assert actual.rule_id == "a1"
    assert not matches(claim, hidden, None)
    # The position in the policy does not matter.
    third = replace(
        third,
        rules=(*third.rules, *(Rule(f"n{i}", Bash(f"a{i}"), Verdict.DENY) for i in range(99))),
    )
    names = [f"a{i}" for i in range(99)]
    assert matches(claim, team(*names, "git status"), None)
    assert not matches(claim, team(*names), None)


def test_reviews_beyond_the_checked_steps_are_accepted_and_logged(caplog):
    many = [f"a{i}" for i in range(300)]
    third = reviews("c", "whoami")
    third = replace(
        third,
        rules=(*third.rules, *(Rule(f"n{i}", Bash(a), Verdict.DENY) for i, a in enumerate(many))),
    )
    peers = [("T0", 1, reviews("b", *many, "git status")), ("T1", 1, third)]
    team = intersect(reviews("a", "pwd"), peers)
    decision = team.evaluate(Bash("pwd ; git status ; whoami"), Mode.GUARD)
    assert decision == Decision(Verdict.REVIEW, "review_rule", "a0")
    claim = event(**vars(decision), mode="guard")
    assert matches(claim, team, None)
    assert "unchecked_review" in caplog.text
    # The rule itself is always checked.
    org = Policy("org", (Rule("no", Bash("pwd"), Verdict.DENY),), version=3)
    assert not matches(claim.model_copy(update={"baseline_revision": "org"}), team, org)


@pytest.mark.parametrize("count", [1, 2, 3])
def test_powershell_aliases_in_every_step(count):
    names = ("get-content a", "get-process b", "get-location")
    submitted = ("gc a", "ps b", "gl")
    reading = " ; ".join(names[:count])
    original = ";".join(submitted[:count])
    rule = Rule("ok", Bash(reading), Verdict.ALLOW)
    policy = Policy("a", (rule,), version=3, max_command_chars=len(original))
    decision = policy.evaluate(PowerShell(original, None, reading), Mode.ENFORCE)
    assert decision == Decision(Verdict.ALLOW, "matched", "ok")
    claim = event(**vars(decision), response="continue", source="claude_powershell")
    assert matches(claim, policy, None)
    assert not matches(claim.model_copy(update={"source": "claude_code"}), policy, None)
    # An alias has at least one character. The arguments still have to fit.
    shortest = len(";".join(("? a", "? b", "?")[:count]))
    assert matches(claim, replace(policy, max_command_chars=shortest), None)
    assert not matches(claim, replace(policy, max_command_chars=shortest - 1), None)
    denied = Rule("no", Bash(names[0]), Verdict.DENY)
    assert not matches(claim, replace(policy, rules=(rule, denied)), None)


@pytest.mark.parametrize("swap", [False, True])
def test_powershell_alias_across_teams(swap):
    judge = JudgeRequest("p", "analysis", escalate=True)
    allow = Rule("ok", Bash("get-content README.md"), Verdict.ALLOW)
    ask = Rule("ask", Bash("gc README.md"), Verdict.REVIEW)
    home, peer = (
        Policy(name, (rule,), version=3, judge=judge)
        for name, rule in zip("ab", (ask, allow) if swap else (allow, ask), strict=True)
    )
    team = intersect(home, [("B", 1, peer)])
    # The device compares the command as submitted and with its alias expanded.
    reading = PowerShell("gc README.md", None, "get-content README.md")
    commands = (("get-content", "README.md"), ("gc", "README.md"))
    decision = replace(team, recovered=commands).evaluate(reading, Mode.GUARD)
    assert decision.reason == "review_rule"
    claim = event(**vars(decision), mode="guard", source="claude_powershell")
    assert matches(claim, team, None)
    assert not matches(claim.model_copy(update={"source": "claude_code"}), team, None)
    if swap:
        other = replace(peer, rules=(replace(allow, action=Bash("get-content LICENSE")),))
        assert not matches(claim, intersect(home, [("B", 1, other)]), None)
    denied = Rule("no", Bash("get-content README.md"), Verdict.DENY)
    third = Policy("c", (denied,), version=3, judge=judge)
    assert not matches(claim, intersect(home, [("B", 1, peer), ("C", 1, third)]), None)


def powershell_teams(*teams):
    judge = JudgeRequest("p", "analysis", escalate=True)
    home, *peers = (
        Policy(
            f"p{i}",
            tuple(Rule(f"r{i}{n}", Bash(c), Verdict(e)) for n, (c, e) in enumerate(rules)),
            version=3,
            judge=judge,
        )
        for i, rules in enumerate(teams)
    )
    return intersect(home, [(f"T{i}", 1, peer) for i, peer in enumerate(peers)])


def powershell_claim(team, command):
    rule = next(r for r in team.rules if r.action.command == command and r.effect == "review")
    return event(
        verdict="review",
        reason="review_rule",
        rule_id=rule.id,
        mode="guard",
        source="claude_powershell",
    )


def test_two_cmdlets_with_the_same_arguments_are_no_alias():
    for other in ("remove-item", "gci", "foo"):
        team = powershell_teams(
            [("get-content README.md", "allow")], [(f"{other} README.md", "review")]
        )
        assert not matches(powershell_claim(team, f"{other} README.md"), team, None)


def test_a_denied_alias_is_no_evidence_for_an_allow():
    denied = Rule("no", Bash("gc a"), Verdict.DENY)
    team = Policy("a", (Rule("ok", denied.action, Verdict.ALLOW),), version=3)
    org = Policy("org", (denied,), version=3)
    claim = event(
        rule_id="ok",
        verdict="allow",
        response="continue",
        source="claude_powershell",
        baseline_revision="org",
    )
    assert not matches(claim, team, org)


def test_powershell_aliases_of_several_teams():
    team = powershell_teams(
        [("get-content a ; get-process b", "allow")], [("gc a", "review")], [("ps b", "review")]
    )
    commands = (("get-content", "a"), ("gc", "a"), ("get-process", "b"), ("ps", "b"))
    reading = PowerShell("gc a ; ps b", None, "get-content a ; get-process b")
    decision = replace(team, recovered=commands).evaluate(reading, Mode.GUARD)
    claim = powershell_claim(team, "gc a")
    assert decision == Decision(Verdict.REVIEW, "review_rule", claim.rule_id)
    assert matches(claim, team, None)
    # The second team has no review for this command, so its judge decides.
    other = powershell_teams(
        [("get-content a ; get-process b", "allow")], [("gc a", "review")], [("ps c", "review")]
    )
    assert not matches(powershell_claim(other, "gc a"), other, None)


def test_powershell_review_of_a_program_without_its_extension():
    for allowed in ("git.exe status", "c:/git/git.exe status ; get-date"):
        home = [(allowed, "allow")]
        team = powershell_teams(home, [("git status", "review")])
        claim = powershell_claim(team, "git status")
        assert matches(claim, team, None, True)
        # The same device would have found this denial.
        team = powershell_teams(home, [("git status", "review")], [("git status", "deny")])
        assert not matches(claim, team, None)
        # Bash commands keep their extension.
        team = powershell_teams(home, [("git status", "review")])
        assert not matches(claim.model_copy(update={"source": "claude_code"}), team, None)
    team = powershell_teams([("hg.exe status", "allow")], [("git status", "review")])
    assert not matches(powershell_claim(team, "git status"), team, None)


def test_powershell_review_of_a_chain_with_a_denied_alias():
    command = "get-process b ; rm a"
    team = powershell_teams([(command, "review"), ("rm a", "deny")], [(command, "allow")])
    assert not matches(powershell_claim(team, command), team, None)


def test_an_earlier_release_compared_bare_program_names_last():
    team = powershell_teams(
        [("git diff ; git.exe status", "allow")],
        [("git diff", "review"), ("git status", "review")],
    )
    claim = powershell_claim(team, "git status")
    assert matches(claim, team, None)
    assert not matches(claim, team, None, release=True)
    # Later releases report the leftmost command.
    assert matches(powershell_claim(team, "git diff"), team, None, release=True)


def test_powershell_review_that_names_both_spellings():
    # v0.5.0a8 reported the alias, later releases report the cmdlet.
    both = [("get-content README.md", "review"), ("gc README.md", "review")]
    team = powershell_teams([("get-content README.md", "allow")], both)
    for command, _ in both:
        assert matches(powershell_claim(team, command), team, None)
    # A denial of an alias that was not submitted does not matter.
    for name, accepted in (("cat", True), ("gc", False), ("get-content", False)):
        denied = [("get-content README.md", "allow"), (f"{name} README.md", "deny")]
        team = powershell_teams([("get-content README.md", "allow")], both, denied)
        assert matches(powershell_claim(team, "gc README.md"), team, None) is accepted


def test_legacy_denial_under_an_organization_length_limit():
    stop = Rule("stop", Bash("git status && pwd"), Verdict.DENY)
    team = Policy("both", (stop,))
    org = Policy("org", (), version=3, max_command_chars=16)
    decision = replace(team, baseline=org).evaluate(Bash("git status&&pwd"), Mode.ENFORCE)
    assert decision == Decision(Verdict.DENY, "matched", "stop")
    claim = event(**vars(decision), baseline_revision="org")
    assert matches(claim, team, org)
    assert not matches(claim, team, replace(org, max_command_chars=14))
    # A legacy allow compares the exact text, which exceeds the limit.
    allow = replace(team, rules=(replace(stop, effect=Verdict.ALLOW),))
    claim = event(rule_id="stop", verdict="allow", response="continue", baseline_revision="org")
    assert not matches(claim, allow, org)


@pytest.mark.parametrize("organization", [False, True])
def test_denial_behind_a_wrapper(organization):
    inner = Rule("push", Bash("git push origin main"), Verdict.DENY)
    outer = Rule("sudo-push", Bash("sudo git push origin main"), Verdict.DENY)
    policy = Policy("a", (inner, outer), version=3)
    team, org = (Policy("t", (), version=3), policy) if organization else (policy, None)
    # v0.5.0a5 devices answered `sudo git push origin main 2>&1 | tee push.log` like this.
    claim = event(
        verdict="deny",
        reason="organization_deny" if org else "matched",
        rule_id="sudo-push",
        **({"baseline_revision": "org"} if org else {}),
    )
    assert matches(claim, team, org)
    for forged in (
        {"verdict": "allow", "response": "continue"},
        {"reason": "matched" if org else "organization_deny"},
        {"rule_id": "other"},
    ):
        assert not matches(claim.model_copy(update=forged), team, org)
    # A different command or class takes precedence over this rule in every spelling.
    other = replace(policy, class_rules=(("shell.exec", Verdict.DENY),))
    assert not matches(claim, *((team, other) if org else (other, None)))
    unrelated = replace(policy, rules=(inner, replace(outer, effect=Verdict.REVIEW)))
    assert not matches(claim, *((team, unrelated) if org else (unrelated, None)))


def test_review_of_a_repeated_step():
    policy = reviews("a", "git push", "sudo git push", judged=False)
    # v0.5.0a5 devices answered `git push; sudo git push 2>&1` like this.
    decision = Decision(Verdict.REVIEW, "review_rule", "a1")
    assert matches(event(**vars(decision)), policy, None)
    denied = Rule("no", Bash("git push"), Verdict.DENY)
    assert not matches(
        event(**vars(decision)), replace(policy, rules=(*policy.rules, denied)), None
    )
