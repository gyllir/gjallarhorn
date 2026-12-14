# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""UTC monthly reservations across catalog generations."""

import calendar

from fastapi import HTTPException


def totals(db, org, day):
    return {
        row["team"]: int(row["spent"])
        for row in db.execute(
            """SELECT team,sum(units) AS spent FROM judge_usage
        WHERE organization=%s AND day BETWEEN %s AND %s GROUP BY team""",
            (org, day.replace(day=1), day),
        )
    }


def check(db, org, team, catalog, day, cost):
    if catalog.monthly_micros is None or cost == 0:
        return
    used = totals(db, org, day)
    assignment = catalog.teams.get(team)
    if not assignment or assignment.monthly_micros is None:
        raise HTTPException(429, "Missing monthly allocation")
    if (
        sum(used.values()) + cost > catalog.monthly_micros
        or used.get(team, 0) + cost > assignment.monthly_micros
    ):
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
        level = next((x for x in (100, 95, 80) if amount * 100 >= limit * x), 0)
        return {
            "team": team,
            "limit": limit,
            "spent": amount,
            "forecast": (amount * days + day.day - 1) // day.day,
            "warning": level,
        }

    teams = catalog["teams"]
    limit = catalog["monthly_micros"]
    return {
        "month": day.strftime("%Y-%m"),
        "reserve": limit - sum(a["monthly_micros"] for a in teams.values()),
        "rows": [
            row(None, limit, sum(used.values())),
            *[
                row(name, a["monthly_micros"], used.get(name, 0))
                for name, a in sorted(teams.items())
            ],
        ],
    }
