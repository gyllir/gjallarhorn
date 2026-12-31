# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Show the effect of replacing the organization deny list on each published team."""

import hashlib
from dataclasses import asdict, replace

import psycopg

from ..bundle import encoded
from ..policy import SHELL_WARNING, Policy, Verdict, label
from ..simulation import notable, subjects
from .approvals import settings

# Include both live revisions. Promotion retires the stable row and invalidates a preview.
LATEST = """WITH heads AS (
    SELECT team,max(generation) AS latest FROM revisions WHERE organization=%s GROUP BY team
)
SELECT v.team,v.generation,v.policy FROM heads h JOIN revisions v ON v.team=h.team
LEFT JOIN active_canaries c ON (c.organization,c.team,c.generation)=(v.organization,v.team,h.latest)
WHERE v.organization=%s AND (v.generation=h.latest OR v.generation=c.generation-1)
ORDER BY v.team, v.generation"""


def _binding(db, org: str, raw: bytes, previous: tuple | None, review: dict):
    current = [previous[0], previous[1]] if previous else None
    h = hashlib.sha256(b"gjallarhorn:baseline-review:v2\0")
    h.update(encoded({"database": [db.info.host, db.info.port, db.info.dbname]}))
    h.update(encoded({"organization": org, "candidate": raw.decode(), "previous": current}))
    h.update(encoded({"review": review}))
    return h


def _team_binding(h, team, generation, text):
    h.update(encoded({"team": team, "generation": generation, "policy": text}))


def _previous(db, org):
    return db.execute(
        "SELECT generation,policy FROM baselines WHERE organization=%s ORDER BY generation DESC LIMIT 1",
        (org,),
    ).fetchone()


def checked_digest(db, org: str, raw: bytes) -> str:
    """Recheck the content under the publication lock without evaluating any policies."""
    h = _binding(db, org, raw, _previous(db, org), settings(db, org))
    with db.cursor(name="checked_teams") as cursor:
        cursor.itersize = 1
        cursor.execute(LATEST, (org, org))
        for team, generation, text in cursor:
            _team_binding(h, team, generation, text)
    return h.hexdigest()


def impact(dsn: str, org: str, raw: bytes) -> dict:
    label(org)
    candidate = Policy.parse(raw, deny_only=True)
    teams = []
    new_allows = 0
    with psycopg.connect(dsn) as db:
        db.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        if not db.execute("SELECT id FROM organizations WHERE id=%s", (org,)).fetchone():
            raise ValueError("Unknown organization")
        if db.execute(
            "SELECT 1 FROM baselines WHERE organization=%s AND revision=%s",
            (org, candidate.revision),
        ).fetchone():
            raise ValueError("Revision already used")
        previous = _previous(db, org)
        expected = previous[0] if previous else 0
        current = Policy.parse(previous[1].encode(), deny_only=True) if previous else None
        review = settings(db, org)
        h = _binding(db, org, raw, previous, review)
        with db.cursor(name="affected_teams") as cursor:
            cursor.itersize = 1
            cursor.execute(LATEST, (org, org))
            for team, generation, text in cursor:
                _team_binding(h, team, generation, text)
                policy = Policy.parse(text.encode())
                previous_policy = replace(policy, baseline=current)
                proposed = replace(policy, baseline=candidate)
                allows: list[str | None] = []
                stops: list[str | None] = []
                resumed: list[str | None] = []
                suspended: list[str | None] = []
                reviews = 0
                freezes = 0
                for variants in subjects(previous_policy, proposed).values():
                    pairs = [(previous_policy.evaluate(a), proposed.evaluate(a)) for a in variants]
                    changes = [(b, a) for b, a in pairs if b.verdict != a.verdict]
                    if not changes:
                        continue
                    before, after = notable(changes)
                    if before.verdict is Verdict.ALLOW:
                        (stops if after.verdict is Verdict.DENY else suspended).append(
                            before.rule_id
                        )
                    elif after.verdict is Verdict.ALLOW:
                        (allows if before.verdict is Verdict.DENY else resumed).append(
                            after.rule_id
                        )
                    elif after.verdict is Verdict.DENY:
                        freezes += 1
                    else:
                        reviews += 1
                # Two spellings of one rule can change alike. Count the rule once.
                allows, stops, resumed, suspended = (
                    list(dict.fromkeys(found)) for found in (allows, stops, resumed, suspended)
                )
                new_allows += len({*allows, *resumed})
                teams.append(
                    {
                        "team": team,
                        "revision": policy.revision,
                        "generation": generation,
                        "deny_to_allow": allows,
                        "allow_to_deny": stops,
                        "allow_to_review": suspended,
                        "review_to_allow": resumed,
                        "deny_to_review": reviews,
                        "review_to_deny": freezes,
                    }
                )

    def constraints(policy):
        return (
            {
                "classes": dict(policy.class_rules),
                "receipt_mode": policy.receipt_mode,
                "judge_outage": policy.judge_outage,
                "shell_check": policy.shell_check,
                "exceptions": dict(policy.exceptions),
                "confirmation": dict(policy.confirmation),
                "factors": dict(policy.factors),
                "minimum_mode": policy.minimum,
                "max_command_chars": policy.max_command_chars,
                "minimum_client_version": policy.minimum_client_version,
                "command_judge": asdict(policy.command_judge) if policy.command_judge else None,
                "reviewer_keys": policy.reviewer_keys,
                "personal_review": policy.personal_review,
                "installation": policy.installation,
            }
            if policy
            else None
        )

    fingerprint = h.hexdigest()
    return {
        **(
            {"constraints": {"before": constraints(current), "after": constraints(candidate)}}
            if candidate.version == 3 or (current and current.version == 3)
            else {}
        ),
        **({"shell_warning": SHELL_WARNING} if candidate.requires_shell_check else {}),
        "organization": org,
        "generation": expected,
        "review": review,
        "current": current.revision if current else None,
        "candidate": candidate.revision,
        "teams": teams,
        "new_allows": new_allows,
        "plan": fingerprint,
        "applied": False,
    }
