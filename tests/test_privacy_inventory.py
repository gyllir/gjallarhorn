# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Flag new telemetry fields for privacy review."""

from pathlib import Path

import pytest


def test_inventory():
    pytest.importorskip("pydantic")
    from gjallarhorn.event import Event

    inventory = (Path(__file__).resolve().parents[1] / "docs/privacy.md").read_text()
    assert inventory.count("```mermaid") == 6
    fields = inventory.split("## Field inventory")[1].split("## Local review")[0]
    assert not {f for f in Event.model_fields if f"`{f}`" not in fields}
