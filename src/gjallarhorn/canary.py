# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""A staged publication includes its exact, pre-authorized recovery policy."""

import hashlib
from dataclasses import replace

from pydantic import BaseModel, ConfigDict, Field

from .bundle import encoded
from .event import Identifier
from .policy import Policy


class Canary(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    devices: list[Identifier] = Field(min_length=1, max_length=100)
    rollback: str = Field(max_length=1024 * 1024)

    def verify(self, current: Policy, candidate: str) -> dict:
        if len(set(self.devices)) != len(self.devices):
            raise ValueError("Duplicate canary device")
        raw = self.rollback.encode()
        if len(raw) > 1024 * 1024 or b"\0" in raw or not current.revision:
            raise ValueError("Expected an existing policy and bounded fallback")
        # A published `escalate = 0.0` has to stay, or additional teams with `false` no longer fit.
        fallback = Policy.parse(raw)
        if (
            fallback.revision in (current.revision, candidate)
            or fallback.escalate_zero != current.escalate_zero
            or replace(fallback, revision=current.revision) != current
        ):
            raise ValueError("Rollback must preserve the previous rules under a fresh revision")
        return {
            "devices": self.devices,
            "stable_revision": current.revision,
            "rollback_revision": fallback.revision,
            "digest": hashlib.sha256(
                b"gjallarhorn:canary:v1\0" + encoded(self.model_dump())
            ).hexdigest(),
        }


def check_devices(selected: list[str], active: set[str]) -> None:
    if not set(selected) < active:
        raise ValueError(
            "Select active devices and leave at least one active device outside the trial"
        )
