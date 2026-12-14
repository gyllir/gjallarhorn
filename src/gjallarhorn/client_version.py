# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Client release ordering for the supported alpha, beta, RC and final builds."""

import re
from importlib.metadata import version

from .policy import MinimumError


class UpgradeRequired(MinimumError):
    pass


def installed() -> str:
    return version("gjallarhorn")


def order(value: str) -> tuple[int, ...]:
    if not isinstance(value, str) or len(value) > 48:
        raise ValueError("Invalid client version")
    part = r"(0|[1-9][0-9]{0,8})"
    match = re.fullmatch(rf"{part}\.{part}\.{part}(?:(a|b|rc){part})?", value)
    if not match:
        raise ValueError("Invalid client version")
    major, minor, patch, phase, build = match.groups()
    return int(major), int(minor), int(patch), ("a", "b", "rc", None).index(phase), int(build or 0)


def supported(actual: str, minimum: str) -> bool:
    try:
        return order(actual) >= order(minimum)
    except ValueError:
        return False
