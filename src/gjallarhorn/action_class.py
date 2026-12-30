# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""A closed vocabulary for policy maintenance. Never copy arbitrary arguments."""

from . import shell
from .actions import Action, Bash, HttpRequest
from .catalog import _GENERIC, CATALOG, categories, recognized

# Give common spellings separate buckets. They still require separate policy decisions.
LITERALS = {
    "git status": "git.status.plain",
    "git status --short": "git.status.short",
    "git status -s": "git.status.s",
    "git status --short --branch": "git.status.short_branch",
    "git diff": "git.diff.plain",
    "git diff --stat": "git.diff.stat",
    "git diff --cached": "git.diff.cached",
    "git log": "git.log.plain",
    "pwd": "shell.pwd",
    "ls": "shell.ls",
    "whoami": "shell.whoami",
    "pytest": "test.pytest",
    "npm test": "test.npm",
    "uv run pytest": "test.uv_pytest",
}
FAMILIES = {
    "git": {
        "add",
        "branch",
        "checkout",
        "clean",
        "commit",
        "diff",
        "log",
        "push",
        "reset",
        "status",
    },
    "kubectl": {"apply", "delete", "describe", "get", "logs"},
    "terraform": {"apply", "destroy", "plan"},
    "docker": {"build", "compose", "run"},
    "npm": {"install", "run", "test"},
    "uv": {"run", "sync"},
}
CLASSES = {
    "shell.exec": {
        *LITERALS.values(),
        *(
            k
            for k in CATALOG
            if k
            not in {
                "file.control",
                "file.read",
                "file.write",
                "file.patch",
                "file.edit",
                "mcp.call",
                "http.request",
            }
        ),
        *(f"{tool}.{verb}.other" for tool, verbs in FAMILIES.items() for verb in verbs),
        "shell.chain",
        "shell.unsupported",
        "shell.other",
    },
    "file.read": {"file.read", "file.secret", "file.ssh", "file.pipeline"},
    **{
        kind: {kind, "file.secret", "file.ssh", "file.pipeline", "file.control", "file.system"}
        for kind in ("file.write", "file.edit", "file.patch")
    },
    "http.request": {"http.get", "http.head"},
    "mcp.call": {"mcp.call"},
}


def classify(action: Action | None) -> str:
    if action is None:
        return "unparsed"
    if isinstance(action, HttpRequest):
        return "http.get" if action.method == "GET" else "http.head"
    if not isinstance(action, Bash):
        return categories(action)[0]
    chain = shell.parse(action.command)
    if not chain:
        # Report the class the person also sees, found in any recognized step.
        specific = [name for name in recognized(action) if name not in _GENERIC]
        if specific:
            first = categories(action)[0]
            return first if first in specific else specific[-1]
    # Keep existing specific reporting buckets for project tools.
    names = tuple(name for name in categories(action) if name != "code.indirect")
    if names[0] not in {"shell.exec", "shell.chain", "shell.unsupported", "git.inspect"}:
        return names[0]
    if not chain:
        return "shell.unsupported"
    if len(chain.steps) != 1:
        return "shell.chain"
    step = chain.steps[0]
    if step in LITERALS:
        return LITERALS[step]
    words = step.split()
    if len(words) >= 2 and words[1] in FAMILIES.get(words[0], set()):
        return f"{words[0]}.{words[1]}.other"
    return "shell.other"
