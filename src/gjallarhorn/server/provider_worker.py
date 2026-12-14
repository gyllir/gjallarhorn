# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""One provider exchange. Only stdin and stdout carry application data."""

import json
import sys

from .providers import Profile, Source, _exchange


def main():
    source, profile, job, timeout = json.load(sys.stdin.buffer)
    try:
        answer = _exchange(
            Source.model_validate(source), Profile.model_validate(profile), job, timeout
        )
    except TimeoutError:
        return 2
    sys.stdout.buffer.write(json.dumps(answer, allow_nan=False).encode())
    return 0


if __name__ == "__main__":
    sys.exit(main())
