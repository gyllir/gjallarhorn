# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
from datetime import UTC, datetime

import pytest

from gjallarhorn.dashboard import render


def sample():
    stamp = datetime(2026, 12, 13, 16, 30, tzinfo=UTC).isoformat()
    devices = [
        {
            "id": name,
            "active": status != "revoked",
            "status": status,
            "revision": f"T{generation}",
            "generation": generation,
            "target": 12,
            "baseline_generation": 3,
            "baseline_target": 3,
            "last_report": stamp,
            "signer": "hidden-key",
        }
        for name, status, generation in [
            ("workstation-01", "current", 12),
            ("runner-02", "behind", 11),
            ("runner-03", "current", 12),
            ("lab-01", "expired", 12),
        ]
    ]
    history = [
        {
            "generation": i,
            "revision": f"T{i}",
            "author": "team-lead",
            "created_at": stamp,
            "policy": "hidden-policy",
        }
        for i in [12, 11, 10]
    ]
    events = [
        {
            "device": device,
            "team": "Platform",
            "organization": "demo",
            "received_at": stamp,
            "event": {
                "team": "Platform",
                "organization": "demo",
                "mode": mode,
                "source": "claude_code",
                "response": response,
                "verdict": verdict,
                "reason": reason,
                "revision": "T12",
                "baseline_revision": "org3",
                "rule_id": rule,
                "command": "hidden-command",
            },
        }
        for device, mode, response, verdict, reason, rule in [
            ("runner-03", "enforce", "block", "deny", "organization_deny", "status-freeze"),
            ("workstation-01", "observe", "continue", "deny", "matched", "identity"),
            ("runner-02", "enforce", "block", "review", "no_match", None),
            ("runner-03", "delegate", "approve", "allow", "matched", "version"),
        ]
    ]
    return {
        "team": "Platform",
        "organization": "demo",
        "devices": devices,
        "history": history,
        "events": events,
        "metrics": {
            "as_of": stamp,
            "last_24h": {
                "events": 4,
                "observed_denials": 1,
                "kiro_replays": 0,
                "responses": {"block": 2, "approve": 1, "continue": 1},
                "verdicts": {"deny": 2, "allow": 1, "review": 1, "error": 0},
            },
        },
    }


def test_dashboard_uses_only_display_fields_and_escapes_text():
    report = sample()
    report["history"][0]["author"] = "<script>alert(1)</script>"
    html = render("Platform", report)
    assert "hidden-" not in html
    assert "http://" not in html and "https://" not in html
    assert "<script" not in html
    assert "&lt;script&gt;" in html
    assert html.index("runner-02") < html.index("workstation-01")
    assert "2 <small>/ 4" in html
    assert "1 continued · 1 approved" in html
    assert "Of 4 responses" in html
    assert "<strong>2</strong><p>Of 4" in html


def test_empty_dashboard():
    report = sample()
    report.update(devices=[], history=[], events=[])
    window = report["metrics"]["last_24h"]
    for field in ("responses", "verdicts"):
        window[field] = dict.fromkeys(window[field], 0)
    window.update(events=0, observed_denials=0)
    html = render("Platform", report)
    assert html.count("No records yet") == 2
    assert "width:0%" in html


def test_dashboard_rejects_mixed_team():
    with pytest.raises(ValueError):
        render("Other", sample())


@pytest.mark.parametrize("field", ["organization", "team"])
def test_dashboard_rejects_mixed_scope(field):
    report = sample()
    report["events"][0]["event"][field] = "different"
    with pytest.raises(ValueError):
        render("Platform", report)


@pytest.mark.parametrize("value", [-1, True, "<script>", 234])
def test_dashboard_rejects_invalid_counts(value):
    report = sample()
    report["metrics"]["last_24h"]["verdicts"]["allow"] = value
    with pytest.raises(ValueError):
        render("Platform", report)


def test_human_review_breakdown():
    report = sample()
    report["metrics"]["last_24h"]["review_activity"] = {
        "assessed": 2,
        "fallback": 1,
        "escalations": 1,
        "confirmed": 1,
        "exceptions": 1,
        "declined": 1,
        "unavailable": 0,
    }
    report["events"][0]["event"]["confirmation"] = {
        "outcome": "confirmed",
        "count": 2,
        "signature": "hidden-signature",
    }
    html = render("Platform", report)
    assert "High-risk escalations" in html and "Of those, confirmed twice" in html
    assert "No usable approval" in html and "Reviewer unavailable" not in html
    assert "hidden-signature" not in html
    assert 'data-label="Human review">confirmed' in html


def test_timing_uses_measured_subset():
    data = sample()
    window = data["metrics"]["last_24h"]
    window["judge_timing"] = {"measured": 2, "at_least_3s": 1}
    assert "1 of 2 measured assessments" in render("Platform", data)
    window["judge_timing"]["at_least_3s"] = 3
    with pytest.raises(ValueError):
        render("Platform", data)


def test_gateway_reservations_in_snapshot():
    report = sample()
    row = {"calls": 4, "successes": 3, "reserved_micros": 1000009}
    report["metrics"]["gateway_today_utc"] = {"shadow": row}
    page = render("Platform", report)
    assert "Model gateway · today UTC" in page and "$1.000009" in page
    row["successes"] = 5
    with pytest.raises(ValueError):
        render("Platform", report)


def test_denial_explanation_availability():
    report = sample()
    stats = {"requested": 3, "available": 1}
    report["metrics"]["last_24h"]["denial_explanations"] = stats
    assert "model text available for 1 of 3" in render("Platform", report)
    stats["available"] = 4
    with pytest.raises(ValueError):
        render("Platform", report)


def test_metrics_cutoff():
    assert "Decision metrics cutoff" in render("Platform", sample())


def test_aggregate_decisions():
    html = render("Platform", sample() | {"events": []})
    assert "separate audit view" in html and "No records yet" not in html


def test_closed_trend():
    from gjallarhorn.dashboard import organization_report

    html = organization_report(
        "demo",
        {
            "as_of": sample()["metrics"]["as_of"],
            "minimum": 5,
            "escalations": 0,
            "days": [],
            "decisions": [],
            "answers": [],
        },
    )
    assert "last completed seven-day period" in html
