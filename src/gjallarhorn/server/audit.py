# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Validate historical rule claims without receiving the original action."""

import logging
import re
from collections.abc import Callable
from dataclasses import replace
from functools import partial

from fastapi import HTTPException

from .. import shell
from ..actions import Bash, PowerShell
from ..agent import Agent
from ..catalog import forwarded_classes, later_classes
from ..event import Event
from ..literal_tools import older
from ..patterns import Pattern
from ..policy import Decision, Mode, Policy, Rule, Verdict
from ..powershell import _bare
from ..simulation import compact
from .store import registration

# Classes whose detectors gained matches since the 0.5.0a4 release.
# Replay cannot tell which spelling an older device already recognized.
_WIDENED = frozenset(
    {
        "cloud.delete",
        "cluster.namespace",
        "cluster.pod",
        "cluster.volume",
        "cluster.workload",
        "code.embedded",
        "database.drop",
        "database.truncate",
        "docker.volume_remove",
        "file.pipeline",
        "file.remove",
        "file.secret",
        "file.ssh",
        "file.system",
        "firewall.clear",
        "firewall.modify",
        "git.clean",
        "git.discard",
        "network.download",
        "network.execute",
        "network.upload",
        "ownership.recursive",
        "package.remove",
        "python.install",
        "scheduler.modify",
        "service.stop",
    }
)

_POWERSHELL = ("claude_powershell", "codex")
# The aliases of Windows PowerShell 5.1. The device reads commands without a user profile.
_ALIASES = {
    alias: cmdlet
    for entry in """
    add-content=ac clear-content=clc clear-history=clhy clear-host=clear,cls clear-item=cli
    clear-itemproperty=clp clear-variable=clv add-pssnapin=asnp compare-object=compare,diff
    connect-pssession=cnsn convert-path=cvpa convertfrom-string=cfs copy-item=copy,cp,cpi
    copy-itemproperty=cpp disable-psbreakpoint=dbp disconnect-pssession=dnsn
    enable-psbreakpoint=ebp enter-pssession=etsn exit-pssession=exsn export-alias=epal
    export-csv=epcsv export-pssession=epsn foreach-object=foreach format-custom=fc
    format-hex=fhx format-list=fl format-table=ft format-wide=fw get-alias=gal
    get-childitem=dir,gci,ls get-clipboard=gcb get-command=gcm get-computerinfo=gin
    get-content=cat,gc,type get-history=ghy,h,history get-item=gi get-itemproperty=gp
    get-itempropertyvalue=gpv get-job=gjb get-location=gl,pwd get-member=gm get-module=gmo
    get-process=gps,ps get-psbreakpoint=gbp get-pscallstack=gcs get-psdrive=gdr
    get-pssession=gsn get-pssnapin=gsnp get-service=gsv get-timezone=gtz get-unique=gu
    get-variable=gv get-wmiobject=gwmi group-object=group help=man import-alias=ipal
    import-csv=ipcsv import-module=ipmo import-pssession=ipsn invoke-command=icm
    invoke-expression=iex invoke-history=ihy,r invoke-item=ii invoke-restmethod=irm
    invoke-webrequest=curl,iwr,wget invoke-wmimethod=iwmi measure-object=measure mkdir=md
    move-item=mi,move,mv move-itemproperty=mp new-alias=nal new-item=ni new-module=nmo
    new-psdrive=mount,ndr new-pssession=nsn new-pssessionconfigurationfile=npssc
    new-variable=nv out-gridview=ogv out-host=oh out-printer=lp pop-location=popd
    powershell_ise.exe=ise push-location=pushd receive-job=rcjb receive-pssession=rcsn
    remove-item=del,erase,rd,ri,rm,rmdir remove-itemproperty=rp remove-job=rjb
    remove-module=rmo remove-psbreakpoint=rbp remove-psdrive=rdr remove-pssession=rsn
    remove-pssnapin=rsnp remove-variable=rv remove-wmiobject=rwmi rename-item=ren,rni
    rename-itemproperty=rnp resolve-path=rvpa resume-job=rujb select-object=select
    select-string=sls set-alias=sal set-clipboard=scb set-content=sc set-item=si
    set-itemproperty=sp set-location=cd,chdir,sl set-psbreakpoint=sbp set-timezone=stz
    set-variable=set,sv set-wmiinstance=swmi show-command=shcm sort-object=sort
    start-job=sajb start-process=saps,start start-service=sasv start-sleep=sleep
    stop-job=spjb stop-process=kill,spps stop-service=spsv suspend-job=sujb tee-object=tee
    trace-command=trcm wait-job=wjb where-object=where write-output=echo,write
    """.split()  # noqa: SIM905 - a list would need a line for each name
    for cmdlet, _, names in [entry.partition("=")]
    for alias in names.split(",")
}

# A policy can hold thousands of steps, and each one is compared with every team.
_PEER_STEPS = 250


def matches(event: Event, team: Policy, baseline: Policy | None, release: bool = False) -> bool:
    """Whether some action can produce this claim under these policies.

    The device read the action with the detectors of its own release. An answer that
    still waits for its release has to hold with the current ones.
    """
    for earlier in range(1 if release else 3):
        if _matches(event, team, baseline, earlier):
            break
        # A review can depend on what other teams say about the same command.
        if (
            event.source in _POWERSHELL
            and event.reason == "review_rule"
            and _matches(event, *_without_aliases(event.rule_id, team, baseline), earlier)
        ):
            break
    else:
        return False
    if earlier:
        source = baseline if event.reason == "organization_deny" else team
        rule = next(r for r in source.rules if r.id == event.rule_id) if source else None
        if rule and not isinstance(rule.action, Pattern):
            current = replace(team, baseline=baseline).evaluate(rule.action, Mode(event.mode))
            logging.getLogger("gjallarhorn.audit").warning(
                "earlier_reading request_id=%s reported=%s current=%s name=%s",
                event.request_id,
                event.verdict,
                current.verdict,
                current.rule_id,
            )
    return True


def _rewrite(policy: Policy, change: Callable[[Rule], Rule]) -> Policy:
    return replace(
        policy,
        rules=tuple(change(rule) for rule in policy.rules),
        layers=tuple(_rewrite(peer, change) for peer in policy.layers),
        baseline=policy.baseline and _rewrite(policy.baseline, change),
    )


def _without_aliases(
    rule_id: str | None, team: Policy, baseline: Policy | None
) -> tuple[Policy, Policy | None]:
    """Name the cmdlet in every restriction that names an alias, as the device compares both."""

    def cmdlets(rule: Rule) -> Rule:
        if not isinstance(rule.action, Bash) or not (chain := shell.parse(rule.action.command)):
            return rule
        steps = [step.split(" ", 1) for step in chain.steps]
        named = tuple(" ".join([_ALIASES.get(name, name), *rest]) for name, *rest in steps)
        command = shell.Chain(named, chain.operators).render()
        return replace(rule, action=Bash(command, rule.action.cwd))

    claimed = [r for p in (team, baseline) if p for r in p.rules if r.id == rule_id]

    def change(rule: Rule) -> Rule:
        if rule.effect is Verdict.ALLOW:
            return rule
        named = cmdlets(rule)
        # The command itself was submitted with one name only.
        if any(named.action == cmdlets(c).action and rule.action != c.action for c in claimed):
            return rule
        return named

    return _rewrite(team, change), baseline and _rewrite(baseline, change)


def _older_rule(rule: Rule, sudo: bool) -> Rule:
    if not isinstance(rule.action, Bash) or not (chain := shell.parse(rule.action.command)):
        return rule
    steps = tuple(older(step, sudo) for step in chain.steps)
    if steps == chain.steps:
        return rule
    command = shell.Chain(steps, chain.operators).render()
    return replace(rule, action=Bash(command, rule.action.cwd))


def _matches(event: Event, team: Policy, baseline: Policy | None, earlier: int) -> bool:
    """With `earlier`, read commands like v0.5.0a8 (1) or the releases before it (2)."""
    if earlier:
        older_rule = partial(_older_rule, sudo=earlier > 1)
        team, baseline = _rewrite(team, older_rule), baseline and _rewrite(baseline, older_rule)
    # The rule supplies a representative action, including a denied fragment.
    # Re-evaluate it to account for precedence and overlapping rules in either layer.
    source = baseline if event.reason in ("organization_deny", "organization_class") else team
    if event.reason in ("class_rule", "organization_class"):
        return bool(source and (event.rule_id, Verdict(event.verdict)) in source.class_rules)
    if not source:
        return False
    rule = next((r for r in source.rules if r.id == event.rule_id), None)
    if not rule:
        return False
    if isinstance(rule.action, Pattern):
        # The event omits the path and the tool, so precedence cannot be checked.
        reason = "review_rule" if rule.effect is Verdict.REVIEW else "matched"
        return event.kind in rule.action.kinds and (event.verdict, event.reason) == (
            rule.effect,
            "organization_deny" if source is baseline else reason,
        )
    if rule.action.kind != event.kind:
        return False
    policy = replace(team, baseline=baseline, uniform=bool(earlier))
    expected = Decision(Verdict(event.verdict), event.reason, event.rule_id)
    mode = Mode(event.mode)

    def read(action, policy):
        actual = policy.evaluate(action, mode)
        # A legacy denial ignores optional spaces under structured matching. A legacy allow
        # needs the exact text.
        exact = source.version < 2 and (
            rule.effect is not Verdict.DENY or not policy._structured_shell
        )
        if actual.reason != "split_required" or not isinstance(action, Bash) or exact:
            return actual
        # The event omits the spelling. Try the same literal chain without optional spaces.
        short = compact(action)
        actual = policy.evaluate(short, mode)
        if actual.reason == "split_required" and event.source in _POWERSHELL:
            # The device expands PowerShell aliases before matching rules but counts the
            # submitted text. The receipt omits the alias, which has at least one character.
            original = re.sub(r"(^|[;|])[^ ;|]+", r"\1?", short.command)
            return policy.evaluate(PowerShell(original, action.cwd, short.command), mode)
        return actual

    def evaluate(action, policy=policy):
        actual = read(action, policy)
        if earlier and actual.reason in ("organization_class", "class_rule"):
            widened = _WIDENED
            if isinstance(action, Bash):
                widened |= forwarded_classes(action) | later_classes(action)
            if actual.rule_id in widened:
                return read(action, _without(policy, widened))
        return actual

    actual = evaluate(rule.action)
    if actual == expected:
        return True
    chain = shell.parse(rule.action.command) if isinstance(rule.action, Bash) else None
    if (
        rule.effect in (Verdict.DENY, Verdict.REVIEW)
        and event.verdict == rule.effect
        and actual.verdict is rule.effect
        and actual.reason == event.reason
    ):
        # Behind a wrapper such as sudo, an incomplete analysis tries the submitted spelling
        # first and a complete one follows the policy. Older devices always did the former
        # and selected the last identical denial in the same policy. For a review they
        # counted a part only once, so an earlier copy left the whole step last.
        spelled = chain if source.version >= 2 else None
        for layer in source.layers or (source,):
            if rule in layer.rules:
                same = [
                    r for r in layer.rules if r.action == rule.action and r.effect is rule.effect
                ]
                if rule in (same[0], same[-1]) and any(
                    r.id == actual.rule_id
                    and (
                        r.action == rule.action
                        or (spelled and spelled.covers(r.action, policy.uniform))
                    )
                    for r in layer.rules
                ):
                    return True
    if not chain or actual.reason == "split_required":
        return False
    # Another layer's allow can supply the missing cwd or the whole chain
    # containing a reviewed step. Require a witness that wins across all layers.
    for other in team.rules if team.layers else ():
        if other.effect is not Verdict.ALLOW or not isinstance(other.action, Bash):
            continue
        whole = shell.parse(other.action.command)
        if not whole:
            continue
        named = whole.covers(rule.action, policy.uniform)
        # Codex also runs Bash commands, which need no other reading.
        witnesses = [policy] if named and event.source != "claude_powershell" else []
        if event.source in _POWERSHELL:
            # The device also compares each program without its directory and extension.
            bare = tuple(tuple(_bare(step.split())) for step in whole.steps)
            if named or rule.action in [Bash(" ".join(words)) for words in bare]:
                witnesses.append(replace(policy, recovered=bare))
        if any(evaluate(other.action, witness) == expected for witness in witnesses):
            return True
    if expected.reason != "review_rule":
        return False

    if not team.layers or rule not in team.layers[0].rules:
        return False
    # Every team can review its own step of one command. The claim cannot show the other
    # steps or how they were joined. Such a command needs a first team that reports this rule
    # on its own and a step for every other team, and no team may deny any of these steps.
    first, *others = (
        replace(layer, baseline=baseline, uniform=policy.uniform) for layer in team.layers
    )
    own = {r.id: r.action.command for r in first.rules if isinstance(r.action, Bash)}

    def possible(action) -> bool:
        for layer in (first, *others):
            found = evaluate(action, layer)
            if found.verdict is Verdict.DENY:
                return False
            # In its own team, a review of fewer steps would take the place of this rule.
            if layer is first and found.reason == "review_rule" and found.rule_id != rule.id:
                other = shell.parse(own[found.rule_id])
                if other and len(other.steps) < len(chain.steps):
                    return False
        return True

    if not _matches(event, first, baseline, earlier) or not possible(rule.action):
        return False
    for peer in others:
        steps = [
            r.action
            for r in peer.rules
            if r.effect is Verdict.REVIEW and isinstance(r.action, Bash)
        ]
        if any(map(possible, steps[:_PEER_STEPS])):
            continue
        if len(steps) <= _PEER_STEPS:
            return False
        # A refusal would stop the queue of a device that may be right.
        logging.getLogger("gjallarhorn.audit").warning(
            "unchecked_review request_id=%s rule=%s", event.request_id, event.rule_id
        )
    return True


def _without(policy: Policy, classes: frozenset[str]) -> Policy:
    return replace(
        policy,
        class_rules=tuple(pair for pair in policy.class_rules if pair[0] not in classes),
        layers=tuple(_without(peer, classes) for peer in policy.layers),
        baseline=policy.baseline and _without(policy.baseline, classes),
    )


def authorize(
    db, scope, event: Event, team: Policy, baseline: Policy | None, *, earlier: bool = False
) -> None:
    """Raise ValueError unless this organization policy accepts the signed answer.

    Clients up to v0.4.0a7 did not ask for the review factor on an escalated denial.
    Clients up to v0.5.0a5 did not ask for it on a personal denial.
    """
    assert event.confirmation and event.confirmation.outcome != "unavailable"
    reviewer = event.confirmation.reviewer
    if not baseline or reviewer not in (baseline.reviewer_keys or ()):
        raise ValueError("Unauthorized reviewer")
    if baseline.personal_review:
        from .store import assigned_reviewers

        if reviewer not in assigned_reviewers(db, scope, event.device, [reviewer]):
            raise ValueError("Reviewer not assigned")
    if event.confirmation.outcome != "confirmed":
        return
    factor = getattr(event.confirmation, "factor", None)
    effective = replace(team, baseline=baseline)
    if effective.needs_receipt(event.verdict, bool(factor)) and not event.receipt_required:
        raise ValueError("Missing receipt requirement")
    if (
        event.reason == "judge_review"
        and event.advice
        and event.advice.status not in ("ok", "cached")
        and (not earlier or effective.outage_configured)
        and effective.outage_mode != "review"
    ):
        raise ValueError("Outage review requirements changed")
    pin = effective.verification(
        event.verdict,
        reviewer,
        "" if earlier and event.reason in ("judge_escalation", "personal_deny") else event.reason,
        event.denial_explanation,
        rule_id=event.rule_id,
    )
    if pin and (not factor or factor[:66] != pin):
        raise ValueError("Verification required")
    if factor and dict(baseline.factors).get(reviewer) != factor[:66]:
        raise ValueError("Untrusted verification key")


def validate_agent(db, scope, event: Event) -> None:
    """Check a decision against the sources and kinds registered for its device."""
    if event.verdict == "error":
        return
    agent = registration(db, scope, event.device)
    outside = bool(agent and not Agent.parse(agent).permits(event.source, event.kind))
    # Clients up to v0.5.0a3 denied the PowerShell tool to every bound agent.
    earlier = agent and event.source == "claude_powershell" and event.reason == "agent_scope"
    if (outside != (event.reason == "agent_scope") and not earlier) or (
        agent and event.mode not in ("guard", "enforce")
    ):
        raise HTTPException(422, "Invalid agent scope")


def validate_event(db, scope, event: Event, *, release: bool = False) -> int | None:
    """Return the current organization generation if it no longer accepts the answer."""
    superseded = None
    if not event.revision:
        return None
    row = db.execute(
        """SELECT v.policy FROM revisions v LEFT JOIN limited_revisions c USING(organization,team,generation)
           WHERE v.organization=%s AND v.team=%s AND v.revision=%s
             AND (c.devices IS NULL OR %s=ANY(c.devices))""",
        (*scope, event.revision, event.device),
    ).fetchone()
    if not row:
        raise HTTPException(422, "Unknown revision")
    from .memberships import historical

    team = historical(db, scope, event, Policy.parse(row["policy"].encode()))
    layer = None
    if event.baseline_revision:
        layer = db.execute(
            "SELECT policy FROM baselines WHERE organization=%s AND revision=%s",
            (scope[0], event.baseline_revision),
        ).fetchone()
        if not layer:
            raise HTTPException(422, "Unknown baseline revision")
    baseline = Policy.parse(layer["policy"].encode(), deny_only=True) if layer else None
    if event.confirmation and event.confirmation.outcome != "unavailable":
        try:
            authorize(db, scope, event, team, baseline, earlier=True)
        except ValueError:
            raise HTTPException(422, "Unapproved exception") from None
        # A device cannot establish current authority by citing an old grant.
        current = db.execute(
            "SELECT generation,policy FROM baselines WHERE organization=%s ORDER BY generation DESC LIMIT 1",
            (scope[0],),
        ).fetchone()
        try:
            latest = Policy.parse(current["policy"].encode(), deny_only=True)
            for layer in (baseline, latest):
                authorize(db, scope, event, team, layer)
        except ValueError:
            superseded = current["generation"]
    unmatched = Decision(Verdict(event.verdict), event.reason).unmatched
    if (
        event.reason == "unclassified"
        and unmatched
        and replace(team, baseline=baseline).exception_mode("unclassified") != "review"
    ):
        raise HTTPException(422, "Incomplete analysis must block")
    if event.rule_id or event.advice or event.denial_explanation or unmatched:
        if unmatched or event.reason in ("judge_review", "judge_escalation", "judge_outage"):
            enabled = team.escalates(Mode(event.mode)) and event.source != "kiro_replay"
            # Clients up to v0.4.0a7 asked for one step unless the team set escalate.
            legacy = enabled and unmatched and not (team.judge and team.judge.escalate)
            if (
                team.judge
                and team.judge.required
                and event.advice
                and event.advice.status == "disabled"
            ):
                raise HTTPException(422, "Required judge disabled")
            if (
                enabled
                and not legacy
                and event.advice
                and event.advice.status not in ("ok", "cached")
            ):
                effective = replace(team, baseline=baseline)
                if effective.outage_configured and (effective.outage_mode != "review") != (
                    event.reason == "judge_outage"
                ):
                    raise HTTPException(422, "Unexpected outage routing")
                if effective.outage_mode == "block" and event.confirmation:
                    raise HTTPException(422, "Outage exceptions disabled")
            if enabled == unmatched and not legacy:
                raise HTTPException(422, "Unexpected judge routing")
        if event.denial_explanation and (not team.judge or team.judge.share == "shape"):
            raise HTTPException(422, "Unexpected explanation")
        if event.advice and not team.judge:
            raise HTTPException(422, "Unexpected advice")
        if (
            team.judge
            and team.judge.share == "command"
            and (
                (event.denial_explanation and event.denial_explanation != "disabled")
                or (
                    (team.judge.escalate or not unmatched)
                    and event.advice
                    and event.advice.status != "disabled"
                )
            )
            and (
                not baseline
                or not baseline.command_judge
                or baseline.command_judge.profile != team.judge.profile
            )
        ):
            raise HTTPException(422, "Missing organization command judge approval")
        if event.rule_id and not matches(event, team, baseline, release):
            raise HTTPException(422, "Invalid match")
    return superseded
