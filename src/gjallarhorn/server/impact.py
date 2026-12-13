"""Show the effect of replacing the organization deny list on each published team."""

import hashlib

import psycopg

from ..bundle import encoded
from ..policy import Decision, Policy, Verdict, label
from ..simulation import effective

LATEST = """SELECT DISTINCT ON (team) team,generation,policy
            FROM revisions WHERE organization=%s ORDER BY team, generation DESC"""


def _binding(db, org: str, raw: bytes, previous: tuple | None):
    current = [previous[0], previous[1]] if previous else None
    h = hashlib.sha256(b"gjallarhorn:baseline-review:v1\0")
    h.update(encoded({"database": [db.info.host, db.info.port, db.info.dbname]}))
    h.update(encoded({"organization": org, "candidate": raw.decode(), "previous": current}))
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
    h = _binding(db, org, raw, _previous(db, org))
    with db.cursor(name="checked_teams") as cursor:
        cursor.itersize = 1
        cursor.execute(LATEST, (org,))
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
        h = _binding(db, org, raw, previous)
        old = effective(current) if current else {}
        new = effective(candidate)
        # A baseline only denies. Team rules stay fixed, so only membership
        # changes in the set of denied strings can change effective verdicts.
        delta = [a for a in old if a not in new] + [a for a in new if a not in old]
        unknown = Decision(Verdict.REVIEW, "no_match")
        with db.cursor(name="affected_teams") as cursor:
            cursor.itersize = 1
            cursor.execute(LATEST, (org,))
            for team, generation, text in cursor:
                _team_binding(h, team, generation, text)
                policy = Policy.parse(text.encode())
                local = effective(policy)
                allows = []
                stops = []
                reviews = 0
                freezes = 0
                for action in delta:
                    decision = local.get(action, unknown)
                    if decision.verdict is Verdict.DENY:
                        continue
                    if action in new:
                        if decision.verdict is Verdict.ALLOW:
                            stops.append(decision.rule_id)
                        else:
                            freezes += 1
                    elif decision.verdict is Verdict.ALLOW:
                        allows.append(decision.rule_id)
                    else:
                        reviews += 1
                new_allows += len(allows)
                teams.append(
                    {
                        "team": team,
                        "revision": policy.revision,
                        "generation": generation,
                        "deny_to_allow": allows,
                        "allow_to_deny": stops,
                        "deny_to_review": reviews,
                        "review_to_deny": freezes,
                    }
                )
    fingerprint = h.hexdigest()
    return {
        "organization": org,
        "generation": expected,
        "current": current.revision if current else None,
        "candidate": candidate.revision,
        "teams": teams,
        "new_allows": new_allows,
        "plan": fingerprint,
        "applied": False,
    }
