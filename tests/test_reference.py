# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Keep docs/reference.md complete."""

import re
from pathlib import Path
from typing import get_args

import pytest

ROOT = Path(__file__).resolve().parents[1]
REFERENCE = (ROOT / "docs/reference.md").read_text()
SETTINGS, REST = REFERENCE.split("\n## Action classes\n")
CLASSES, REASONS = REST.split("\n## Reason codes\n")


def names(section):
    return set(re.findall(r"^\| `([^`]+)` \|", section, re.MULTILINE))


def test_action_classes():
    from gjallarhorn.catalog import CATALOG

    assert names(CLASSES) == set(CATALOG)


def test_reason_codes():
    pytest.importorskip("pydantic")
    from gjallarhorn.event import Event

    assert names(REASONS) == set(get_args(Event.model_fields["reason"].annotation))


@pytest.mark.parametrize("module", ["local", "policy"])
def test_settings(module):
    source = (ROOT / f"src/gjallarhorn/{module}.py").read_text()
    keys = set(re.findall(r'data\.pop\("(\w+)"', source))
    assert len(keys) > 10
    assert not {key for key in keys if not re.search(rf"[`\[]{key}[`\].]", SETTINGS)}


def test_nested_settings():
    from dataclasses import fields

    from gjallarhorn.local import JudgeConfig
    from gjallarhorn.policy import JudgeRequest

    for kind in (JudgeConfig, JudgeRequest):
        assert not {field.name for field in fields(kind) if f"`{field.name}`" not in SETTINGS}
