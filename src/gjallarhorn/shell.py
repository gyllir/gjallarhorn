# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Recognize a bounded language of literal words and foreground operators."""

import re
from dataclasses import dataclass

from .actions import Bash
from .literal_tools import restrictive

_WORD = re.compile(r"[A-Za-z0-9_./:@+,=-]+")
_OPERATOR = re.compile(r"(&&|\|\||\||;)")
# Also split at newlines, background jobs, groups and substitutions when looking for
# vetoes. Keep `2>&1` intact.
_VETO_OPERATOR = re.compile(r"(&&|\|\||\||;|[\r\n]+|(?<![<>&])&(?![&>])|[$<>]?\(|[)`])")
# Quoted text stays. A comment and any redirection with its target are removed.
_NOISE = re.compile(
    r"""('[^']*'|"(?:\\.|[^"\\])*"|\\.)|(?<!\S)\#.*|(?:(?<!\S)[0-9]+|&)?(?:<{1,3}|>>?)&?\s*
    (?:'[^']*'|"(?:\\.|[^"\\])*"|\\.|[^\s'"\\<>])*""",
    re.DOTALL | re.VERBOSE,
)
_ASSIGNMENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=.*", re.DOTALL)
_LEADERS = {"if", "then", "else", "elif", "while", "until", "do", "!", "{", "time", "coproc"}
_RESERVED = {
    "if",
    "then",
    "else",
    "elif",
    "fi",
    "case",
    "esac",
    "for",
    "select",
    "while",
    "until",
    "do",
    "done",
    "in",
    "function",
    "time",
    "coproc",
}


@dataclass(frozen=True)
class Chain:
    steps: tuple[str, ...]
    operators: tuple[str, ...]

    def render(self, start=0, stop=None) -> str:
        words = [self.steps[start]]
        for i in range(start + 1, len(self.steps) if stop is None else stop):
            words.extend((self.operators[i - 1], self.steps[i]))
        return " ".join(words)

    def fragments(self):
        yield from self._literal_fragments()
        normalized = tuple(
            " ".join(restrictive(step.split()) or step.split()) for step in self.steps
        )
        if normalized != self.steps:
            yield from Chain(normalized, self.operators)._literal_fragments()

    def _literal_fragments(self):
        for size in range(len(self.steps), 0, -1):
            for start in range(len(self.steps) - size + 1):
                yield Bash(self.render(start, start + size))


def _valid_step(words: list) -> bool:
    return (
        1 <= len(words) <= 64
        and all(isinstance(word, str) and _WORD.fullmatch(word) for word in words)
        and words[0] not in _RESERVED
        and "=" not in words[0]
    )


def parse(command: str) -> Chain | None:
    if len(command) > 4096:
        return None
    parts = _OPERATOR.split(command)
    if len(parts) > 15:
        return None
    steps = []
    for part in parts[::2]:
        words = re.split("[ \t]+", part.strip(" \t"))
        if not _valid_step(words):
            return None
        steps.append(" ".join(words))
    return Chain(tuple(steps), tuple(parts[1::2]))


def literal_prefix(command: str) -> Chain | None:
    """Recover complete initial steps for vetoes only, never for approval."""
    end = 0
    for i, match in enumerate(_OPERATOR.finditer(command)):
        if i >= 8 or match.start() > 4096 or parse(command[: match.start()]) is None:
            break
        end = match.start()
    return parse(command[:end]) if end else None


def from_rule(fields: dict, *, allow: bool, scoped_chain: bool = False) -> Bash:
    cwd = None
    if set(fields) == {"argv"} or (allow and set(fields) == {"argv", "cwd"}):
        steps, operators = [fields["argv"]], []
        cwd = fields.get("cwd")
    elif set(fields) == {"steps", "operators"} or (
        allow and scoped_chain and set(fields) == {"steps", "operators", "cwd"}
    ):
        cwd = fields.get("cwd")
        steps, operators = fields["steps"], fields["operators"]
        if (
            not isinstance(steps, list)
            or not 2 <= len(steps) <= 8
            or not isinstance(operators, list)
            or len(operators) != len(steps) - 1
            or any(not isinstance(op, str) or not _OPERATOR.fullmatch(op) for op in operators)
        ):
            raise ValueError("Invalid compound")
    else:
        raise ValueError("Invalid shell rule")
    for step in steps:
        if not isinstance(step, list) or not _valid_step(step):
            raise ValueError("Expected literal argv")
    chain = Chain(tuple(" ".join(step) for step in steps), tuple(operators))
    command = chain.render()
    if len(command) > 4096:
        raise ValueError("Unsupported command")
    return Bash(command, cwd)


def _command_words(text: str) -> list[str]:
    """Tokenize without leading keywords, assignments, redirections or a comment.

    For vetoes only. An allow never uses this normalization.
    """
    import shlex

    words = shlex.split(_NOISE.sub(lambda m: m[1] or " ", text), comments=False, posix=True)
    while words and (words[0] in _LEADERS or _ASSIGNMENT.fullmatch(words[0])):
        if words.pop(0) == "time" and words[:1] == ["-p"]:
            words.pop(0)
    return words


def veto_windows(command: str):
    """Recover bounded candidate windows for vetoes only. Never infer execution."""
    if len(command) > 4096:
        if prefix := literal_prefix(command):
            yield prefix
        return
    # Preserve complete segments even if another segment cannot be tokenized.
    # An apparent separator inside a quoted value may overblock. It cannot grant.
    parts = _VETO_OPERATOR.split(re.sub(r"\\\r?\n", "", command))
    steps: list[str] = []
    operators: list[str] = []
    separator = ";"
    for i, part in enumerate(parts[::2]):
        # `a &&`, a newline and `b` remain one chain. So do blank and comment lines.
        if i and (not _OPERATOR.fullmatch(separator) or not steps):
            separator = parts[2 * i - 1]
        try:
            words = _command_words(part)
        except ValueError:
            words = [""]
        if not words:
            continue
        if not _valid_step(words):
            if steps:
                yield Chain(tuple(steps), tuple(operators))
            steps, operators = [], []
            continue
        if steps:
            operators.append(separator if _OPERATOR.fullmatch(separator) else ";")
        separator = "\n"
        steps.append(" ".join(words))
        if len(steps) == 8:
            yield Chain(tuple(steps), tuple(operators))
            steps.pop(0)
            operators.pop(0)
    if steps:
        yield Chain(tuple(steps), tuple(operators))


def incomplete(command: str) -> bool:
    """Report input that the literal checks cannot fully resolve."""
    chain = parse(command)
    return not chain or any(restrictive(step.split()) is None for step in chain.steps)
