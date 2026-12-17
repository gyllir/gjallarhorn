# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Bounded shell analysis for warnings and denials only. Never expand or run input."""

import re
import shlex
from dataclasses import dataclass

from . import shell
from .catalog import detect
from .literal_tools import restrictive


@dataclass(frozen=True)
class Analysis:
    categories: tuple[str, ...]
    tree: dict
    supported: bool

    def redacted(self) -> dict:
        return {"categories": list(self.categories), "tree": self.tree, "supported": self.supported}


def analyze(command: str, *, semantic_hints: bool = False) -> Analysis:
    unknown = Analysis(("shell.unsupported", "shell.exec"), {"type": "unknown"}, False)
    if len(command) > 4096:
        return unknown
    dynamic = any(token in command for token in ("$(", "`", "\n", "\r", "<(", ">(", "(){", "() {"))
    if dynamic:
        unknown = Analysis(
            ("shell.dynamic", "shell.unsupported", "shell.exec"), {"type": "unknown"}, False
        )
    chain = shell.parse(command)
    steps = []
    operators = []
    if chain:
        steps = [step.split() for step in chain.steps]
        operators = list(chain.operators)
    else:
        lexer = shlex.shlex(command, posix=True, punctuation_chars=";&|<>()")
        lexer.whitespace_split = True
        lexer.commenters = ""
        words: list[str] = []
        try:
            for word in lexer:
                if word in ("(", "{", ")", "}"):
                    dynamic = True
                    continue
                if word in {";", "&&", "||", "|"}:
                    if not words:
                        return unknown
                    steps.append(words)
                    operators.append(word)
                    words = []
                else:
                    words.append(word)
                if len(steps) > 7 or len(words) > 64:
                    return unknown
        except ValueError:
            return unknown
        if not words:
            if dynamic and steps and operators[-1] == ";":
                operators.pop()
            else:
                return unknown
        else:
            steps.append(words)
    classes: list[str] = []
    nodes: list[dict] = []
    for i, parts in enumerate(steps):
        flags = detect(parts)
        if (
            i
            and operators[i - 1] == "|"
            and (restrictive(parts) or [""])[0] in {"sh", "bash", "zsh", "dash"}
            and "network.download" in classes
        ):
            flags.insert(0, "network.execute")
        for group in flags:
            if group == "network.execute":
                classes.insert(0, group)
            elif group not in classes:
                classes.append(group)
        nodes.append(
            {
                "type": "command",
                "classes": flags[:8],
                "arguments": [
                    "redirect"
                    if re.fullmatch(r"[<>]+", word)
                    else "substitution"
                    if "$(" in word or "`" in word
                    else "option"
                    if word.startswith("-")
                    else "literal"
                    for word in parts[1:]
                ],
            }
        )
        if semantic_hints and not dynamic:
            from .hints import hints

            if info := hints(parts):
                nodes[-1]["hints"] = info
    if dynamic:
        classes.append("shell.dynamic")
    if not chain:
        classes.append("shell.unsupported")
    if len(steps) > 1:
        classes.append("shell.chain")
    # A generic capability must never obscure a specific effect later in a chain.
    if "code.indirect" in classes:
        classes.remove("code.indirect")
        classes.append("code.indirect")
    classes.append("shell.exec")

    # Pipelines bind tighter than AND/OR, which bind tighter than a list.
    def tree(lo: int, hi: int) -> dict:
        if lo == hi:
            return nodes[lo]
        for group in ({";"}, {"&&", "||"}, {"|"}):
            for i in range(hi - 1, lo - 1, -1):
                if operators[i] in group:
                    return {
                        "type": "binary",
                        "operator": operators[i],
                        "left": tree(lo, i),
                        "right": tree(i + 1, hi),
                    }
        raise ValueError("Malformed syntax")

    return Analysis(tuple(dict.fromkeys(classes)), tree(0, len(nodes) - 1), bool(chain))
