# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
import sys

if sys.platform == "win32":
    # An import error would exit with 1, and agent hosts continue after that code. 2 blocks.
    print("Gjallarhorn does not support Windows. The action is blocked.", file=sys.stderr)
    raise SystemExit(2)
