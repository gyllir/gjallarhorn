# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""UTC monthly reservations across catalog generations."""

import calendar
from datetime import UTC, datetime

from fastapi import HTTPException
from pydantic import Field, field_validator

from ..event import Identifier
from .providers import Strict


def totals(db, org, day):
    return {
        row["team"]: int(row["spent"])
        for row in db.execute(
            """SELECT team,sum(units) AS spent FROM judge_usage
        WHERE organization=%s AND day BETWEEN %s AND %s GROUP BY team""",
            (org, day.replace(day=1), day),
        )
    }


def check(db, org, team, catalog, day, cost, generation):
    """Return the use of each grant that this cost needs, or refuse it."""
    if catalog.monthly_micros is None or cost == 0:
        return {}
    used = totals(db, org, day)
    assignment = catalog.teams.get(team)
    if not assignment or assignment.monthly_micros is None:
        raise HTTPException(429, "Missing monthly allocation")
    need = cost - max(0, assignment.monthly_micros - used.get(team, 0))
    shares = {}
    for ticket, _, unused in _live(db, org, generation, day, team) if need > 0 else ():
        shares[ticket] = min(need, unused)
        need -= shares[ticket]
        if not need:
            break
    if sum(used.values()) + cost > catalog.monthly_micros or need > 0:
        raise HTTPException(429, "Monthly budget exhausted")
    return shares


def charge(db, org, shares):
    # One statement for all grants. The caller holds the organization lock.
    if shares:
        db.execute(
            """UPDATE budget_grants g SET spent=g.spent+s.amount
            FROM unnest(%s::text[],%s::bigint[]) AS s(ticket,amount)
            WHERE g.organization=%s AND g.ticket=s.ticket""",
            (list(shares), list(shares.values()), org),
        )


def status(db, org, record):
    if not record or record["config"].get("monthly_micros") is None:
        return None
    catalog = record["config"]
    day = db.execute(
        "SELECT (transaction_timestamp() AT TIME ZONE 'UTC')::date AS today"
    ).fetchone()["today"]
    used = totals(db, org, day)
    days = calendar.monthrange(day.year, day.month)[1]

    def row(team, limit, amount):
        def threshold(total):
            return next((x for x in (100, 95, 80) if total * 100 >= limit * x), 0)

        return {
            "team": team,
            "warning": threshold(amount),
            "projected_warning": threshold((amount * days + day.day - 1) // day.day),
        }

    teams = catalog["teams"]
    grants = extra(db, org, record["generation"], day)
    limit = catalog["monthly_micros"]
    return {
        "month": day.strftime("%Y-%m"),
        "rows": [
            row(None, limit, sum(used.values())),
            *[
                row(
                    name,
                    max(a["monthly_micros"], used.get(name, 0)) + grants.get(name, 0),
                    used.get(name, 0),
                )
                for name, a in sorted(teams.items())
            ],
        ],
    }


class Grant(Strict):
    ticket: Identifier
    generation: int = Field(ge=1, le=2**63 - 1)
    month: str = Field(pattern=r"^[0-9]{4}-[0-9]{2}$")
    amount_micros: int = Field(ge=1, le=10**14)
    expires_at: str | None = Field(
        default=None, pattern=r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$"
    )

    @field_validator("expires_at")
    @classmethod
    def valid_time(cls, value):
        if value is not None:
            datetime.fromisoformat(value)
        return value


def _live(db, org, generation, day, team=None):
    """Unused parts of live grants in the order of their use, the next to expire first.

    Grants from before schema 40 come first and in reverse. That keeps their earlier ceiling.
    """
    return [
        (r["ticket"], r["team"], int(r["unused"]))
        for r in db.execute(
            """SELECT ticket,team,amount-spent AS unused FROM budget_grants
            WHERE organization=%s AND generation=%s AND month=%s AND spent<amount
              AND (%s::text IS NULL OR team=%s)
              AND (expires_at IS NULL OR expires_at > statement_timestamp())
            ORDER BY spent_at_issue IS NULL,
              CASE WHEN spent_at_issue IS NOT NULL THEN expires_at END DESC NULLS FIRST,
              expires_at NULLS LAST,ticket COLLATE "C" """,
            (org, generation, day.strftime("%Y-%m"), team, team),
        )
    ]


def extra(db, org, generation, day):
    """What each team can still spend beyond its allocation and its spending so far."""
    unused: dict[str, int] = {}
    for _, team, amount in _live(db, org, generation, day):
        unused[team] = unused.get(team, 0) + amount
    return unused


def available(limit, teams, grants, used):
    committed = dict(used)
    for name, allocation in teams.items():
        committed[name] = max(used.get(name, 0), allocation["monthly_micros"]) + grants.get(name, 0)
    return max(0, limit - sum(committed.values()))


def issue(db, org, team, record, body, delegate):
    day = db.execute("SELECT (clock_timestamp() AT TIME ZONE 'UTC')::date AS today").fetchone()[
        "today"
    ]
    if not record or record["generation"] != body.generation or body.month != day.strftime("%Y-%m"):
        raise HTTPException(409, "Stale budget request")
    expires = datetime.fromisoformat(body.expires_at) if body.expires_at else None
    if expires and (
        body.expires_at[:7] != body.month
        or not db.execute("SELECT %s > clock_timestamp() AS future", (expires,)).fetchone()[
            "future"
        ]
    ):
        raise HTTPException(409, "Expiry must be later in this UTC month")
    config = record["config"]
    if config.get("monthly_micros") is None or team not in config["teams"]:
        raise HTTPException(409, "No team allocation")
    row = db.execute(
        "SELECT team,generation,month,amount,expires_at,delegate FROM budget_grants WHERE organization=%s AND ticket=%s",
        (org, body.ticket),
    ).fetchone()
    if row:
        if row["expires_at"]:
            # Equal instants in different time zones can compare as different.
            row["expires_at"] = row["expires_at"].astimezone(UTC)
        if row != {
            "team": team,
            "generation": body.generation,
            "month": body.month,
            "amount": body.amount_micros,
            "expires_at": expires,
            "delegate": delegate,
        }:
            raise HTTPException(409, "Ticket already used")
    else:
        if body.amount_micros > available(
            config["monthly_micros"],
            config["teams"],
            extra(db, org, body.generation, day),
            totals(db, org, day),
        ):
            raise HTTPException(409, "Insufficient reserve")
        db.execute(
            """INSERT INTO budget_grants(organization,ticket,team,generation,month,amount,delegate,expires_at)
        VALUES (%s,%s,%s,%s,%s,%s,%s,%s)""",
            (
                org,
                body.ticket,
                team,
                body.generation,
                body.month,
                body.amount_micros,
                delegate,
                expires,
            ),
        )
    return body.model_dump(exclude_none=True)
