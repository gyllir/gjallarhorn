# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Generate one self-contained, read-only snapshot of a team's rollout."""

from datetime import UTC, datetime
from html import escape
from importlib.resources import files
from string import Template

from .policy import label


def _time(value):
    if not value:
        return None
    stamp = datetime.fromisoformat(value)
    if stamp.tzinfo is None:
        raise ValueError("Missing timezone")
    return stamp.astimezone(UTC).strftime("%Y-%m-%d %H:%M")


def _text(value):
    return escape(str(value)) if value is not None else "—"


def _badge(value):
    tone = {
        "current": "good",
        "allow": "good",
        "block": "stop",
        "deny": "stop",
        "error": "stop",
        "expired": "stop",
        "review": "wait",
        "behind": "wait",
        "old_key": "wait",
        "approve": "good",
    }.get(value, "plain")
    return f'<span class="badge {tone}">{_text(value).replace("_", " ")}</span>'


def _table(headers, rows, badges=()):
    heading = "".join(f'<th scope="col">{escape(h)}</th>' for h in headers)
    body = []
    for row in rows:
        cells = []
        for i, (name, value) in enumerate(zip(headers, row, strict=True)):
            text = _badge(value) if i in badges else _text(value)
            cells.append(f'<td data-label="{escape(name)}">{text}</td>')
        body.append("<tr>" + "".join(cells) + "</tr>")
    if not body:
        body.append(f'<tr><td class="empty" colspan="{len(headers)}">No records yet</td></tr>')
    return f"<table><thead><tr>{heading}</tr></thead><tbody>{''.join(body)}</tbody></table>"


def _version(actual, target):
    return f"{actual if actual is not None else '—'} / {target if target is not None else '—'}"


def _count(value):
    if type(value) is not int or value < 0:
        raise ValueError("Invalid metric")
    return value


def render(team: str, report: dict) -> str:
    if team != report["team"]:
        raise ValueError("Unexpected team")
    devices = report["devices"]
    records = report["events"]
    history = report["history"]
    metrics = report["metrics"]
    recent = metrics["last_24h"]
    hidden = recent.get("suppressed") is True
    if hidden:
        records = []
        recent = {
            "events": 0,
            "responses": dict.fromkeys(("continue", "approve", "block"), 0),
            "verdicts": dict.fromkeys(("allow", "deny", "review", "error"), 0),
            "observed_denials": 0,
            "kiro_replays": 0,
        }
    total = _count(recent["events"])
    responses = {k: _count(recent["responses"][k]) for k in ("continue", "approve", "block")}
    verdicts = {k: _count(recent["verdicts"][k]) for k in ("allow", "deny", "review", "error")}
    if sum(responses.values()) != total or sum(verdicts.values()) != total:
        raise ValueError("Inconsistent report totals")
    layout = files(__package__).joinpath("dashboard.html").read_text(encoding="utf-8")
    if hidden:
        before, _, _ = layout.partition("<!-- decision cards -->")
        _, _, after = layout.partition("<!-- end totals -->")
        layout = (
            before
            + "</div><p>Previous UTC day hidden. Each group needs at least "
            + str(_count(metrics["minimum_people"]))
            + " distinct people with verified assignments.</p>"
            + (
                f"<p>Previous UTC day · error rate {_count(metrics['error_rate_pct'])}%</p>"
                if metrics.get("error_rate_pct") is not None
                else ""
            )
            + after
        )
    template = Template(layout)
    active = [d for d in devices if d["active"]]
    current = sum(d["status"] == "current" for d in active)
    for record in records:
        if (
            record["team"] != team
            or record["event"]["team"] != team
            or record["organization"] != report["organization"]
            or record["event"]["organization"] != report["organization"]
        ):
            raise ValueError("Unexpected team")
    device_rows = (
        (
            d["id"],
            d["status"],
            d["revision"],
            _version(d["generation"], d["target"]),
            _version(d["baseline_generation"], d["baseline_target"]),
            (_time(d["last_report"]) or "—")[:10],
        )
        for d in sorted(devices, key=lambda d: (not d["active"], d["status"] == "current", d["id"]))
    )
    event_rows = (
        (
            _time(r["received_at"]),
            r["device"],
            e["source"],
            e["mode"],
            e["verdict"],
            e["response"],
            e["revision"],
            e.get("baseline_revision"),
            e["rule_id"],
            e["reason"],
            e.get("kind"),
            (e.get("advice") or {}).get("status"),
            (e.get("advice") or {}).get("risk"),
            (e.get("confirmation") or {}).get("outcome"),
            (e.get("confirmation") or {}).get("count"),
        )
        for r in records
        for e in [r["event"]]
    )
    history_rows = (
        (
            r["generation"],
            r["revision"],
            r["author"],
            r.get("reviewer"),
            r.get("rollout"),
            r.get("rollout_actor"),
            _time(r["created_at"]),
        )
        for r in history
    )
    notes = {}
    for row in records:
        if info := row.get("guidance"):
            e = row["event"]
            rev = e["baseline_revision"] if e["reason"] == "organization_deny" else e["revision"]
            key = (rev, e["rule_id"], e["reason"])
            fields = "".join(
                f"<p><b>{k.title()}</b> · {_text(info[k])}</p>"
                for k in ("description", "rationale", "impact", "alternative", "owner")
                if k in info
            )
            notes[key] = (
                f"<details open><summary><b>{_text(rev)} / {_text(e['rule_id'])}</b></summary>{fields}</details>"
            )
    activity = ""
    if stats := recent.get("review_activity"):
        activity = (
            "<section><h2>Human review and model assessments · previous UTC day</h2>"
            + _table(
                ("Measure", "Events"),
                (
                    (name, _count(stats[key]))
                    for key, name in (
                        ("confirmed", "Confirmed"),
                        ("exceptions", "Of those, confirmed twice"),
                        ("declined", "Declined"),
                        ("unavailable", "Reviewer unavailable"),
                        ("assessed", "Valid hook assessments including cache hits"),
                        ("fallback", "No usable assessment"),
                        ("escalations", "High-risk escalations"),
                    )
                ),
            )
            + "<p>Escalations include observation. Only explicit human answers count as confirmed or declined.</p></section>"
        )
    if status := recent.get("denial_explanations"):
        requested = _count(status["requested"])
        available = _count(status["available"])
        if available > requested:
            raise ValueError("Inconsistent denial explanations")
        if requested:
            activity += f"<p>Policy denials · model text available for {available} of {requested} explanation requests on the previous UTC day.</p>"
    if usage := metrics.get("gateway_today_utc"):
        reservations = []
        for purpose, row in sorted(usage.items()):
            calls = _count(row["calls"])
            successes = _count(row["successes"])
            dollars, micros = divmod(_count(row["reserved_micros"]), 1_000_000)
            if purpose not in ("live", "evaluation", "shadow") or successes > calls:
                raise ValueError("Inconsistent gateway usage")
            reservations.append((purpose, calls, successes, f"${dollars}.{micros:06d}"))
        activity += (
            "<section><h2>Model gateway · today UTC</h2>"
            + _table(
                ("Purpose", "Reserved calls", "Valid assessments", "Reserved USD"), reservations
            )
            + "<p>Includes retries and unfinished attempts. Reservations use configured rates. Actual charges may differ.</p></section>"
        )
    if timing := recent.get("judge_timing"):
        slow = _count(timing["at_least_3s"])
        measured = _count(timing["measured"])
        if slow > measured or measured > total:
            raise ValueError("Inconsistent judge timing")
        if measured:
            activity += f"<p>Unmatched requests · {slow} of {measured} measured assessments took at least 3 seconds.</p>"
    return template.substitute(
        style=files(__package__).joinpath("dashboard.css").read_text(encoding="utf-8"),
        activity=activity,
        guidance="<section><h2>Rule explanations</h2>" + "".join(notes.values()) + "</section>"
        if notes
        else "",
        team=label(team),
        organization=label(report["organization"]),
        generated=_time(metrics["as_of"]),
        active=len(active),
        current=current,
        attention=len(active) - current,
        percent=round(100 * current / len(active)) if active else 0,
        total=total,
        observed=_count(recent["observed_denials"]),
        replays=_count(recent["kiro_replays"]),
        **verdicts,
        blocked=responses["block"],
        approved=responses["approve"],
        continued=responses["continue"],
        device_table=_table(
            ("Device", "Status", "Revision", "Team", "Org", "Last report (UTC day)"),
            device_rows,
            (1,),
        ),
        event_table=_table(
            (
                "Received",
                "Device",
                "Source",
                "Mode",
                "Verdict",
                "Response",
                "Team",
                "Org",
                "Rule",
                "Reason",
                "Action",
                "Judge status",
                "Model risk",
                "Human review",
                "Confirmed steps",
            ),
            event_rows,
            (4, 5),
        )
        if records
        else "",
        history_table=_table(
            (
                "Generation",
                "Revision",
                "Author",
                "Reviewer",
                "Canary",
                "Decided by",
                "Published at",
            ),
            history_rows,
        ),
    )


def organization_report(org: str, data: dict) -> str:
    """Render only suppressed population statistics, without per-device metadata."""
    template = Template(
        files(__package__).joinpath("organization.html").read_text(encoding="utf-8")
    )
    return template.substitute(
        style=files(__package__).joinpath("dashboard.css").read_text(encoding="utf-8"),
        organization=label(org),
        generated=_time(data["as_of"]),
        minimum=_count(data["minimum"]),
        escalations=_count(data["escalations"]) if data["escalations"] is not None else "—",
        days=_table(("UTC day", "Response", "Attempts"), data["days"], (1,)),
        decisions=_table(
            ("Action class", "Verdict", "Response", "Attempts"), data["decisions"], (1, 2)
        ),
        answers=_table(("Action class", "Review outcome", "Attempts"), data["answers"], (1,)),
    )


def intelligence_report(org: str, data: dict) -> str:
    """Private, script-free organization report including qualified team names."""
    sections = []
    for key, title, labels, fields in [
        (
            "drafts",
            "Unanimous unmatched reviews",
            ("Action class", "Confirmed", "Possible scoped matches"),
            ("name", "attempts", "range"),
        ),
        (
            "actions",
            "Review signals",
            ("Action class", "Verdict", "Reason", "Human response", "Attempts"),
            ("name", "detail", "basis", "outcome", "attempts"),
        ),
        (
            "teams",
            "Team evidence",
            ("Action class", "Team", "Verdict", "Human response", "Attempts"),
            ("name", "detail", "basis", "outcome", "attempts"),
        ),
        (
            "judge",
            "Judge and reviewer",
            ("Judge", "Policy", "Reason", "Human response", "Attempts"),
            ("name", "detail", "basis", "outcome", "attempts"),
        ),
    ]:
        rows = [
            [f"0 – {row['attempts']}" if f == "range" else row[f] for f in fields]
            for row in data[key]
        ]
        limit = "Top 100 visible groups" if key in data["truncated"] else ""
        sections.append(
            f'<section><div class="heading"><h2>{title}</h2><p>{limit}</p></div>'
            f'<div class="scroll" tabindex="0">{_table(labels, rows)}</div></section>'
        )
    style = files(__package__).joinpath("dashboard.css").read_text(encoding="utf-8")
    return f"""<!doctype html><html lang="en"><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Policy intelligence · {label(org)}</title><style>{style}</style>
<header><div><div class="brand">Gjallarhorn</div></div></header>
<main><div class="intro"><div><p class="eyebrow">{label(org)} / Organization</p>
<h1>Policy intelligence</h1></div><p>30 days through {_time(data["as_of"])} UTC</p></div>
<p>Each row requires at least {_count(data["minimum"])} distinct people.
Tables share eligible groups but can omit different rows. Receipt counts exclude actions that continued in observe mode, replay and allows.
A scoped rule could affect any number of the listed reviews because working directories are absent.</p>
{"".join(sections)}
<footer>Private report with team names. Human responses alone cannot establish model accuracy.
Review each candidate with the affected team before changing policy.</footer></main></html>"""
