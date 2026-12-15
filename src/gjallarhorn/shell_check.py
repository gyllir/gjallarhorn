# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Optional syntax cross-check. The worker receives only data on stdin."""

import importlib
import json
import subprocess
import sys

from . import shell


def parse(raw: bytes) -> shell.Chain | None:
    ts = importlib.import_module("tree_sitter")
    bash = importlib.import_module("tree_sitter_bash")
    root = ts.Parser(ts.Language(bash.language())).parse(raw).root_node
    if root.has_error:
        return None
    steps: list[str] = []
    operators: list[str] = []
    stack = [root]
    while stack:
        node = stack.pop()
        if node.type in ("program", "list", "pipeline"):
            stack.extend(reversed(node.children))
        elif node.type in ("&&", "||", "|", ";") and len(steps) == len(operators) + 1:
            operators.append(node.type)
        elif node.type == "command" and len(steps) == len(operators):
            name, *args = node.children
            if (
                name.type != "command_name"
                or name.child_count != 1
                or name.children[0].type != "word"
                or any(a.type not in ("word", "number") for a in args)
            ):
                return None
            steps.append(" ".join(n.text.decode() for n in (name, *args)))
        else:
            return None
    return shell.Chain(tuple(steps), tuple(operators)) if len(steps) == len(operators) + 1 else None


def compare(command: str) -> str:
    if len(command) > 4096:
        return "too_long"
    try:
        job = subprocess.run(
            [sys.executable, "-I", "-m", "gjallarhorn.shell_check"],
            input=command.encode(),
            capture_output=True,
            timeout=2,
            env={},
            check=True,
        )
        other = json.loads(job.stdout)
    except (OSError, ValueError, subprocess.SubprocessError):
        return "unavailable"
    local = shell.parse(command)
    if local is None:
        return "both_reject" if other is None else "local_reject"
    if other is None:
        return "external_reject"
    return "agree" if [list(local.steps), list(local.operators)] == other else "different"


if __name__ == "__main__":
    raw = sys.stdin.buffer.read(16385)
    if len(raw) > 16384:
        raise SystemExit(2)
    result = parse(raw)
    print(json.dumps([result.steps, result.operators] if result else None))
