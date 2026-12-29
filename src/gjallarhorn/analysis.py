# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Bounded shell analysis for warnings and denials only. Never expand or run input."""

import re
import shlex
from dataclasses import dataclass

from . import shell
from .catalog import detect, only_displayed, without_redirections
from .literal_tools import restrictive

_PASSED_ON = re.compile(
    r"[$<>]\(|`"
    # A group or compound statement, with any redirections, before a pipe.
    r"|(?:[)}]|\b(?:done|esac|fi))(?:\s*\d*[<>]+&?\s*[^\s|;&<>]+)*\s*\|(?!\|)"
    # A file that a later command can read.
    r"|>\|?\s*(?!&|/dev/(?:null|stdout|stderr|tty)\b)[^\s;&|<>()][^;&|\n]*[;&|\n]\s*\S"
)


@dataclass(frozen=True)
class Analysis:
    categories: tuple[str, ...]
    tree: dict
    supported: bool

    def redacted(self) -> dict:
        return {"categories": list(self.categories), "tree": self.tree, "supported": self.supported}


def substitutes(command: str) -> bool:
    """Whether a substitution, a piped group or a file can pass output on to another command."""
    return bool(_PASSED_ON.search(command))


def _runs_input(words: list[str]) -> bool:
    """Whether a command executes what it reads. With a script argument the input is only data."""
    tool = words[0].lower()
    if tool in {"sh", "bash", "zsh", "dash", "invoke-expression", "iex"}:
        return True
    if not re.fullmatch(r"python[0-9.]*|node|perl|ruby|php|deno|bun", tool):
        return False
    for word in without_redirections(words[1:]):
        if word == "-":
            return True
        if not word.startswith("-") or re.match(r"-[A-Za-z]*[cemprn]|--(eval|print|version)", word):
            return False
    return True


# `bash -c "$(curl ...)"`, `source <(curl ...)` and similar forms.
_RUNS_DOWNLOAD = re.compile(
    r"(?:^|[\s;&|(/])(?:(?:ba|z|da)?sh|eval|source|[.])(?:\s+-\w+)*\s+[\"']?(?:[$<][(]|`)\s*"
    r"(?:sudo\s+)?(?:curl|wget)\s"
)


def analyze(command: str, *, semantic_hints: bool = False, nested: bool = False) -> Analysis:
    found = _analyze(command, semantic_hints=semantic_hints, nested=nested)
    if len(command) <= 4096 and _RUNS_DOWNLOAD.search(command):
        names = dict.fromkeys(("network.execute", *found.categories))
        return Analysis(tuple(names), found.tree, found.supported)
    return found


def _analyze(command: str, *, semantic_hints: bool, nested: bool) -> Analysis:
    unknown = Analysis(("shell.unsupported", "shell.exec"), {"type": "unknown"}, False)
    if len(command) > 4096:
        return unknown
    nested = nested or substitutes(command)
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
            # A final `;` can also end `find -exec`.
            if steps and operators[-1] == ";":
                operators.pop()
            else:
                return unknown
        else:
            steps.append(words)
    classes: list[str] = []
    nodes: list[dict] = []
    for i, parts in enumerate(steps):
        end = i
        while end < len(operators) and operators[end] == "|":
            end += 1
        displayed = not nested and only_displayed(steps[i + 1 : end + 1])
        flags = detect(parts, displayed=displayed)
        if (
            i
            and operators[i - 1] == "|"
            and _runs_input(restrictive(parts) or [""])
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
                    for word in parts[1:65]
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
