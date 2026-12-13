"""Generate one self-contained, read-only snapshot of a team's rollout."""

from collections import Counter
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


def render(team: str, devices: list, history: list, records: list) -> str:
    template = Template(files(__package__).joinpath("dashboard.html").read_text(encoding="utf-8"))
    active = [d for d in devices if d["active"]]
    current = sum(d["status"] == "current" for d in active)
    responses = Counter(r["event"]["response"] for r in records)
    for record in records:
        if record["team"] != team or record["event"]["team"] != team:
            raise ValueError("Unexpected team")
    device_rows = (
        (
            d["id"],
            d["status"],
            d["revision"],
            _version(d["generation"], d["target"]),
            _version(d["baseline_generation"], d["baseline_target"]),
            _time(d["last_report"]),
            _time(d["expires_at"]),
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
        )
        for r in records
        for e in [r["event"]]
    )
    history_rows = (
        (r["generation"], r["revision"], r["author"], _time(r["created_at"])) for r in history
    )
    return template.substitute(
        team=label(team),
        generated=_time(datetime.now(UTC).isoformat()),
        active=len(active),
        current=current,
        attention=len(active) - current,
        percent=round(100 * current / len(active)) if active else 0,
        total=len(records),
        blocked=responses["block"],
        approved=responses["approve"],
        continued=responses["continue"],
        device_table=_table(
            ("Device", "Status", "Revision", "Team", "Org", "Last report", "Expires"),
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
            ),
            event_rows,
            (4, 5),
        ),
        history_table=_table(
            ("Generation", "Revision", "Published by", "Published at"), history_rows
        ),
    )
