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
            "expires_at": stamp,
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
            "received_at": stamp,
            "event": {
                "team": "Platform",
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
    return devices, history, events


def test_dashboard_uses_only_display_fields_and_escapes_text():
    devices, history, events = sample()
    history[0]["author"] = "<script>alert(1)</script>"
    html = render("Platform", devices, history, events)
    assert "hidden-" not in html
    assert "http://" not in html and "https://" not in html
    assert "<script" not in html
    assert "&lt;script&gt;" in html
    assert html.index("runner-02") < html.index("workstation-01")
    assert "2 <small>/ 4" in html
    assert "1 continued · 1 approved" in html
    assert "Of 4 recent responses" in html
    assert "<strong>2</strong><p>Of 4" in html


def test_empty_dashboard():
    html = render("Pilot", [], [], [])
    assert html.count("No records yet") == 3
    assert "width:0%" in html


def test_dashboard_rejects_mixed_team():
    with pytest.raises(ValueError):
        render("Other", *sample())
