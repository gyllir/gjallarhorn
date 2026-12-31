# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Recognize a bounded language of literal words and foreground operators."""

import re
from collections.abc import Container
from dataclasses import dataclass
from functools import lru_cache

from .actions import Bash
from .literal_tools import RUNNERS, restrictive

_WORD = re.compile(r"[A-Za-z0-9_./:@+,=-]+")
_OPERATOR = re.compile(r"(&&|\|\||\||;)")
# Also split at newlines, background jobs, groups and substitutions when looking for
# vetoes. Keep `2>&1` intact.
_SEPARATOR = r"&&|\|\||;|[\r\n]+|(?<![<>&])&(?![&>])|[$<>]?\(|[)`]"
_SEGMENT = re.compile(_SEPARATOR)
_VETO_OPERATOR = re.compile(rf"({_SEPARATOR}|(?:(?<!>)|(?<=\\>))\|)")
_QUOTED = r"""'[^']*'|"(?:\\.|[^"\\])*\""""
_COMMENT = r"(?<!\S)#[^\r\n]*"
# The same separators, but only outside quotes and comments.
_BARE_SEPARATOR = re.compile(rf"({_QUOTED}|\\.|{_COMMENT})|{_SEPARATOR}", re.DOTALL)
# A comment or an escaped backslash does not continue on the next line.
_CONTINUATION = re.compile(rf"({_QUOTED}|{_COMMENT}|\\[^\r\n])|\\\r?\n", re.DOTALL)
_OPEN_OPERATOR = re.compile(r"(&&|\|\|?)[ \t]*(?:#[^\r\n]*)?[\r\n]\s*")
_LEADING = re.compile(
    r"\s*(?:(?:if|then|else|elif|while|until|do|!|\{|time(?:\s+-p)?|coproc|function\s+\S+)\s+)*"
)
# Quoted text stays. A comment and any redirection with its target are removed.
_NOISE = re.compile(
    r"""('[^']*'|"(?:\\.|[^"\\])*"|\\.)|(?<!\S)\#.*|(?:(?<!\S)[0-9]+|&)?(?:<{1,3}|>\||>>?)&?\s*
    (?:'[^']*'|"(?:\\.|[^"\\])*"|\\.|[^\s'"\\<>])*""",
    re.DOTALL | re.VERBOSE,
)
_ASSIGNMENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\+?=.*", re.DOTALL)
_LEADERS = {
    "if",
    "then",
    "else",
    "elif",
    "while",
    "until",
    "do",
    "!",
    "{",
    "time",
    "coproc",
    "function",
}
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

    def parts(self):
        """Yield every contiguous part, longest first."""
        readings = [
            self.steps,
            *(
                tuple(
                    " ".join(restrictive(step.split(), keep) or step.split()) for step in self.steps
                )
                for keep in (RUNNERS, frozenset())
            ),
        ]
        for size in range(len(self.steps), 0, -1):
            for start in range(len(self.steps) - size + 1):
                part = slice(start, start + size)
                same = dict.fromkeys(steps[part] for steps in readings)
                yield Part(tuple(same), self.operators[start : start + size - 1])

    def covers(self, action, uniform: bool) -> bool:
        """Whether the action spells a contiguous part of this chain."""
        known = leading(action.command) if isinstance(action, Bash) else ()
        return any(action in part.among(known, uniform) for part in self.parts())


@dataclass(frozen=True)
class Part:
    """A contiguous part of a chain in equivalent readings, the submitted one first."""

    readings: tuple[tuple[str, ...], ...]
    operators: tuple[str, ...]

    def among(self, known: Container[str], uniform: bool = False) -> list[Bash]:
        """Compare step by step with the `leading` steps of the known commands.

        Each step can have any of its spellings. With `uniform`, all steps come from one
        reading, as in the releases up to v0.5.0a8.
        """
        if uniform:
            return [Bash(Chain(steps, self.operators).render()) for steps in self.readings]
        first, *later = (dict.fromkeys(same) for same in zip(*self.readings, strict=True))
        found = [step for step in first if step in known]
        for operator, same in zip(self.operators, later, strict=True):
            longer = (f"{start} {operator} {step}" for start in found for step in same)
            found = [text for text in longer if text in known]
        return [Bash(text) for text in found]


def leading(command: str) -> set[str]:
    """The command of a rule and the steps it starts with."""
    return {command, *(command[: m.start()].rstrip() for m in _OPERATOR.finditer(command))}


def _valid_step(words: list) -> bool:
    return (
        1 <= len(words) <= 64
        and all(isinstance(word, str) and _WORD.fullmatch(word) for word in words)
        and words[0] not in _RESERVED
        and "=" not in words[0]
    )


def literal(words: tuple[str, ...]) -> bool:
    return _valid_step(list(words))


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


def is_step(command: str) -> bool:
    return not _OPERATOR.search(command)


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


def without_keywords(words: list[str]) -> list[str]:
    """The command after leading keywords such as `then`. Keep at least one word."""
    start = 0
    while start < len(words) - 1 and words[start] in _LEADERS - {"time", "function"}:
        start += 1
    return words[start:]


def _command_words(text: str) -> list[str]:
    """Tokenize without leading keywords, assignments, redirections or a comment.

    For vetoes only. An allow never uses this normalization.
    """
    import shlex

    words = shlex.split(_NOISE.sub(lambda m: m[1] or " ", text), comments=False, posix=True)
    while words and (words[0] in _LEADERS or _ASSIGNMENT.fullmatch(words[0])):
        word = words.pop(0)
        if (word == "time" and words[:1] == ["-p"]) or (word == "function" and words):
            words.pop(0)
    return words


def without_comments(command: str) -> str:
    """Only discard comments after plain words. Quotes and escapes can hide a literal hash."""
    kept = []
    end = 0
    for match in re.finditer(r"(?<![^ \t\n])#[^\n]*", command):
        # Text inside an earlier comment cannot open a quote.
        before = command[end : match.start()]
        if not re.fullmatch(r"[\w./:@+,= \t;|&#\n-]*", before):
            break
        kept.append(before)
        end = match.end()
    return "".join(kept) + command[end:]


_FILE = r"[\"']?(?![-]|/dev/)[\w./~${}@+:,-]+[\"']?"
_MARKER = re.compile(r"(?<!<)<<(-?)[ \t]*(['\"]?)([\w.-]+)\2(?![^\s;&|<>])")
_WRITES = re.compile(rf"cat >>? ?{_FILE}|(?:sudo )?tee(?: -a)?(?: {_FILE})+(?: ?> ?/dev/null)?")
# None of these runs a file.
_INERT = frozenset(
    {"cat", "cd", "chmod", "echo", "head", "ls", "mkdir", "pwd", "stat", "tail", "true", "wc"}
)


def _inert(parts: list[str]) -> bool:
    return all(
        _valid_step(words := part.split()) and words[0] in _INERT for part in parts if part.strip()
    )


def _writes_text(line: str) -> bool:
    """Whether a line with one marker, now a NUL, only sends the text to a file."""
    parts = _OPERATOR.split(line.replace(">|", ">"))
    i = next(i for i, part in enumerate(parts) if "\0" in part)
    writer = " ".join(parts[i].replace("\0", " ").split())
    rest = parts[i + 1 :]
    if writer == "cat" and rest[:1] == ["|"]:
        writer, rest = " ".join(rest[1].split()), rest[2:]
    return (
        bool(_WRITES.fullmatch(writer))
        and rest[:1] != ["|"]
        and _inert([*parts[:i:2], *rest[1::2]])
    )


def without_written_text(command: str) -> str:
    """Drop the text of here-documents that this command only writes to files.

    Keep everything if another step could run a file or if the shell expands the text.
    """
    if "<<" not in command or len(command) > 4096:
        return command
    lines = command.split("\n")
    kept = []
    i = 0
    while i < len(lines):
        line = lines[i]
        kept.append(line)
        i += 1
        if "<<" not in line:
            if not _inert(_OPERATOR.split(line)[::2]):
                return command
            continue
        header, count = _MARKER.subn("\0", line)
        if count != 1 or not (match := _MARKER.search(line)) or not _writes_text(header):
            return command
        start = i
        while i < len(lines) and (lines[i].lstrip("\t") if match[1] else lines[i]) != match[3]:
            i += 1
        text = "\n".join(lines[start:i])
        if i == len(lines) or (not match[2] and re.search(r"[`\\]|[$][(]", text)):
            return command
        kept.append(lines[i])
        i += 1
    return "\n".join(kept)


def _joined(command: str) -> str:
    command = without_comments(without_written_text(command))
    command = _CONTINUATION.sub(lambda m: m[1] or "", command)
    return _OPEN_OPERATOR.sub(r"\1 ", command).replace("|&", "|")


def analysis_text(command: str) -> str:
    """Keep quoted operators literal and separate lines before shlex drops the spelling."""
    import shlex

    def protect(match: re.Match[str]) -> str:
        value = match[0]
        if value == "\n":
            return " ; "
        if value in (r"\;", "';'", '";"'):
            # A literal semicolon can end `find -exec` instead of the command.
            return r"'\;'"
        # Keep the quotes on a literal redirect so it cannot consume a target.
        if value[0] in ("'", '"') and re.fullmatch(r"[<>]+", value[1:-1]):
            return shlex.quote(value)
        return value

    return re.sub(rf"{_QUOTED}|\\.|\n", protect, _joined(command), flags=re.DOTALL)


def segments(command: str) -> list[str]:
    """Split into candidate pipelines for restrictions only."""
    if len(command) > 4096:
        return []
    text = _joined(command)
    # Quotes may be unbalanced or enclose a substitution, so try both readings.
    parts = _SEGMENT.split(text)
    parts += _BARE_SEPARATOR.sub(lambda m: m[1] or "\0", text).split("\0")
    parts += [_NOISE.sub(lambda m: m[1] or " ", part) for part in parts]
    parts = [_LEADING.sub("", part, count=1) for part in parts]
    return list(dict.fromkeys(part for part in parts if part.strip()))


@lru_cache(maxsize=16)
def veto_parts(command: str) -> tuple[Part, ...]:
    """List each recovered part once, the longest of all windows first.

    Several policy layers check the same command.
    """
    parts = dict.fromkeys(part for window in veto_windows(command) for part in window.parts())
    return tuple(sorted(parts, key=lambda part: -len(part.operators)))


def veto_windows(command: str):
    """Recover bounded candidate windows for vetoes only. Never infer execution."""
    if len(command) > 4096:
        if prefix := literal_prefix(command):
            yield prefix
        return
    # Preserve complete segments even if another segment cannot be tokenized.
    # An apparent separator inside a quoted value may overblock. It cannot grant.
    parts = _VETO_OPERATOR.split(_joined(command))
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
