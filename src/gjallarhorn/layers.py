# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Intersection of signed team policies. Extra memberships grant no API rights."""

import hashlib
from dataclasses import replace

from .policy import Policy, label


def intersect(primary: Policy, peers: list[tuple[str, int, Policy]]) -> Policy:
    if not peers:
        return primary
    if len(peers) > 8 or len({label(name) for name, _, _ in peers}) != len(peers):
        raise ValueError("Invalid additional memberships")
    layers = [primary]
    membership = []
    seen = {r.id for r in primary.rules}
    for name, generation, policy in sorted(peers):
        if type(generation) is not int or not 1 <= generation < 2**63:
            raise ValueError("Invalid team generation")
        membership.append((name, generation))
        rules = []
        for rule in policy.rules:
            ref = (
                "peer-"
                + hashlib.sha256(f"{name}/{policy.revision}/{rule.id}".encode()).hexdigest()[:32]
            )
            if ref in seen:
                raise ValueError("Ambiguous rule identity")
            seen.add(ref)
            rules.append(replace(rule, id=ref))
        layers.append(replace(policy, rules=tuple(rules)))
    # Earlier releases compared the numbers, so 0.0 joins `false` in assignments they accepted.
    judges = {
        replace(p.judge, escalate=False) if p.judge and p.escalate_zero else p.judge for p in layers
    }
    if any(p.version != 3 for p in layers) or len(judges) > 1:
        raise ValueError("Multiple teams require version 3 and identical judge settings")

    def strongest(field, keys, levels):
        return tuple(
            (
                key,
                max(
                    (dict(getattr(p, field)).get(key, levels[0]) for p in layers), key=levels.index
                ),
            )
            for key in keys
        )

    limits = [p.max_command_chars for p in layers if p.max_command_chars is not None]
    receipts = ["offline", "elevated", "all"]
    return replace(
        primary,
        memberships=tuple(membership),
        layers=tuple(layers),
        rules=tuple(r for p in layers for r in p.rules),
        class_rules=tuple(r for p in layers for r in p.class_rules),
        max_command_chars=min(limits, default=None),
        confirmation=strongest(
            "confirmation", ("deny", "review"), ["standard", "mfa", "fido2", "block"]
        ),
        exceptions=strongest(
            "exceptions",
            # Absent means ordinary review. Do not turn it into a restriction.
            (
                "split_required",
                *(
                    ["unclassified"]
                    if any("unclassified" in dict(p.exceptions) for p in layers)
                    else []
                ),
            ),
            ["outage", "explained", "block"],
        ),
        # A team's own external parser is stricter to operate. Prefer it over the extra.
        shell_check=min((p.shell_check for p in layers if p.shell_check), default=None),
        judge_outage=max(
            (p.judge_outage for p in layers if p.judge_outage),
            key=("review", "elevated", "block").index,
            default=None,
        ),
        receipt_mode=max((p.receipt_mode or "offline" for p in layers), key=receipts.index),
    )
