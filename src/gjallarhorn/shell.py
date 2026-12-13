"""Recognize a bounded language of literal words and foreground operators."""

import re
from dataclasses import dataclass

from .actions import Bash

_WORD = re.compile(r"[A-Za-z0-9_./:@+,=-]+")
_OPERATOR = re.compile(r"(&&|\|\||\||;)")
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
        for size in range(len(self.steps), 0, -1):
            for start in range(len(self.steps) - size + 1):
                yield Bash(self.render(start, start + size))


def parse(command: str) -> Chain | None:
    if len(command) > 4096:
        return None
    parts = _OPERATOR.split(command)
    if len(parts) > 15:
        return None
    steps = []
    for part in parts[::2]:
        words = re.split("[ \t]+", part.strip(" \t"))
        if (
            len(words) > 64
            or words[0] in _RESERVED
            or "=" in words[0]
            or not all(_WORD.fullmatch(word) for word in words)
        ):
            return None
        steps.append(" ".join(words))
    return Chain(tuple(steps), tuple(parts[1::2]))


def from_rule(fields: dict, *, allow: bool) -> Bash:
    cwd = None
    if set(fields) == {"argv"} or (allow and set(fields) == {"argv", "cwd"}):
        steps, operators = [fields["argv"]], []
        cwd = fields.get("cwd")
    elif set(fields) == {"steps", "operators"}:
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
        if (
            not isinstance(step, list)
            or not step
            or any(not isinstance(word, str) or not _WORD.fullmatch(word) for word in step)
        ):
            raise ValueError("Expected literal argv")
    chain = Chain(tuple(" ".join(step) for step in steps), tuple(operators))
    command = chain.render()
    if parse(command) != chain:
        raise ValueError("Unsupported command")
    return Bash(command, cwd)
