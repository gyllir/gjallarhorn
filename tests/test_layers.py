# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
from dataclasses import replace
from itertools import permutations

import pytest

from gjallarhorn.actions import Bash
from gjallarhorn.layers import intersect
from gjallarhorn.policy import Policy, Rule, Verdict


def test_order_independent_memberships():
    cmd = Bash("whoami")

    def layer(effect):
        return Policy(effect, (Rule("same", cmd, effect),), version=3)

    a, b, c = map(layer, (Verdict.ALLOW, Verdict.REVIEW, Verdict.DENY))
    for primary, other, last in permutations((a, b, c)):
        combined = intersect(primary, [("X", 1, other), ("Y", 2, last)])
        assert combined.evaluate(cmd).verdict == Verdict.DENY
        assert replace(combined, baseline=c).evaluate(cmd).reason == "organization_deny"
    assert intersect(a, [("T", 2, a)]).evaluate(cmd).verdict == Verdict.ALLOW
    unknown = replace(b, rules=())
    assert intersect(a, [("T", 2, unknown)]).evaluate(cmd).verdict == Verdict.REVIEW
    strict = replace(b, receipt_mode="all", confirmation=(("deny", "block"),), max_command_chars=4)
    joined = intersect(a, [("T", 3, strict)])
    assert joined.evaluate(cmd).reason == "split_required"
    assert joined.needs_receipt("review", False)
    with pytest.raises(ValueError):
        joined.verification("deny", "reviewer")
    with pytest.raises(ValueError):
        intersect(a, [("X", 3, replace(b, version=2))])
