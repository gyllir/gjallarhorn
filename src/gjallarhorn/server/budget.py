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
    if catalog.monthly_micros is None or cost == 0:
        return
    used = totals(db, org, day)
    assignment = catalog.teams.get(team)
    if not assignment or assignment.monthly_micros is None:
        raise HTTPException(429, "Missing monthly allocation")
    if sum(used.values()) + cost > catalog.monthly_micros or used.get(
        team, 0
    ) + cost > assignment.monthly_micros + extra(db, org, generation, day).get(team, 0):
        raise HTTPException(429, "Monthly budget exhausted")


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
                row(name, a["monthly_micros"] + grants.get(name, 0), used.get(name, 0))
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


def extra(db, org, generation, day):
    return {
        r["team"]: int(r["amount"])
        for r in db.execute(
            # Each grant extends the greater of the existing ceiling and spending
            # at issue. Take the largest such floor plus all subsequent live grants.
            """SELECT team,max(ceiling) AS amount FROM (
                SELECT team,spent_at_issue + sum(amount) OVER (
                    PARTITION BY team ORDER BY spent_at_issue DESC
                ) AS ceiling FROM budget_grants
                WHERE organization=%s AND generation=%s AND month=%s
                  AND (expires_at IS NULL OR expires_at > statement_timestamp())
            ) active GROUP BY team""",
            (org, generation, day.strftime("%Y-%m")),
        )
    }


def available(limit, teams, grants, used):
    committed = dict(used)
    for name, allocation in teams.items():
        committed[name] = max(used.get(name, 0), allocation["monthly_micros"] + grants.get(name, 0))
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
        used = totals(db, org, day)
        if body.amount_micros > available(
            config["monthly_micros"],
            config["teams"],
            extra(db, org, body.generation, day),
            used,
        ):
            raise HTTPException(409, "Insufficient reserve")
        db.execute(
            """INSERT INTO budget_grants(organization,ticket,team,generation,month,amount,delegate,expires_at,spent_at_issue)
        VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
            (
                org,
                body.ticket,
                team,
                body.generation,
                body.month,
                body.amount_micros,
                delegate,
                expires,
                max(0, used.get(team, 0) - config["teams"][team]["monthly_micros"]),
            ),
        )
    return body.model_dump(exclude_none=True)
