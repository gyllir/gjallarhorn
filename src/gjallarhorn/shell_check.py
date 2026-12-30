# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Optional shell syntax analysis. The worker receives only data on stdin.

It supplies structure. The policy alone decides, and structure can only add restrictions.
"""

import importlib
import json
import os
import re
import socket
import stat
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

from . import shell

_SHELLS = {"bash", "dash", "sh", "zsh"}


@dataclass(frozen=True)
class Syntax:
    # Every simple command with its unquoted words, or nothing after a syntax error.
    commands: tuple[tuple[str, ...], ...]
    chain: shell.Chain | None


def _root(raw: bytes):
    ts = importlib.import_module("tree_sitter")
    bash = importlib.import_module("tree_sitter_bash")
    return ts.Parser(ts.Language(bash.language())).parse(raw).root_node


def _word(node) -> str:
    text = node.text.decode()
    if node.type == "raw_string":
        return text[1:-1]
    if node.type == "string":
        return re.sub(r"\\([\"\\$`])", r"\1", text[1:-1])
    if node.type in ("command_name", "concatenation"):
        return "".join(map(_word, node.children))
    return re.sub(r"\\(.)", r"\1", text) if node.type == "word" else text


def _script(args: list[str]) -> str | None:
    """Find the operand of `-c`. Other options may stand on either side of it."""
    given = False
    words = iter(args)
    for word in words:
        if word in ("-", "--"):
            word = next(words, "")
        elif word[:1] in ("-", "+") and len(word) > 1:
            if word in ("--rcfile", "--init-file"):
                next(words, None)
            elif not word.startswith("--"):
                given = given or (word[0] == "-" and "c" in word)
                for _ in range(word.count("o") + word.count("O")):
                    next(words, None)
            continue
        return word if given else None
    return None


def embedded_script(words: list[str]) -> str | None:
    from .literal_tools import restrictive

    plain = restrictive(words, frozenset({"eval"})) or words
    if plain[0].rsplit("/", 1)[-1] in _SHELLS:
        return _script(plain[1:])
    if plain[0] == "eval":
        return " ".join(plain[1:])
    return None


def commands(raw: bytes, depth: int = 0) -> list[list[str]]:
    """List simple commands anywhere in the tree, including text passed to a shell."""
    root = _root(raw)
    if root.has_error:
        return []
    found = []
    stack = [root]
    while stack:
        node = stack.pop()
        stack.extend(reversed(node.children))
        if node.type != "command":
            continue
        words = [
            _word(child)
            for child in node.children
            if child.type != "variable_assignment" and not child.type.endswith("redirect")
        ]
        if not words:
            continue
        found.append(words)
        script = embedded_script(words)
        if script and depth < 4:
            found.extend(commands(script.encode(), depth + 1))
    return found


def parse(raw: bytes) -> shell.Chain | None:
    """Accept only a chain of literal words, to confirm the built-in reading."""
    root = _root(raw)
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


def _socket(path: Path) -> None:
    """Accept a parser only from root or this user, at a path nobody else can replace."""
    owners = (0, os.getuid())
    info, parent = path.lstat(), path.parent.lstat()
    if (
        not stat.S_ISSOCK(info.st_mode)
        or info.st_uid not in owners
        or not stat.S_ISDIR(parent.st_mode)
        or parent.st_uid not in owners
        or parent.st_mode & 0o022
    ):
        raise ValueError("Untrusted parser socket")


def analyze(command: str, parser: str = "tree-sitter-bash", path: Path | None = None) -> Syntax:
    """Raise if the parser cannot answer. A syntax error is an answer without commands."""
    args = []
    if parser == "external":
        if not path:
            raise ValueError("Missing parser socket")
        _socket(path)
        args = [str(path)]
    try:
        job = subprocess.run(
            [sys.executable, "-I", "-m", "gjallarhorn.shell_check", *args],
            input=command.encode(),
            capture_output=True,
            timeout=2,
            env={},
            check=True,
        )
        data = json.loads(job.stdout)
        found, chain = data["commands"], data["chain"]
        if (
            not isinstance(data, dict)
            or set(data) != {"commands", "chain"}
            or not isinstance(found, list)
            or any(
                not isinstance(words, list)
                or not words
                or any(not isinstance(word, str) for word in words)
                for words in found
            )
        ):
            raise ValueError("Invalid parser answer")
        if chain is not None:
            steps, operators = chain
            chain = shell.Chain(tuple(map(str, steps)), tuple(map(str, operators)))
    except (KeyError, OSError, TypeError, ValueError, subprocess.SubprocessError):
        raise ValueError("Shell parser unavailable") from None
    return Syntax(tuple(map(tuple, found)), chain)


def compare(command: str) -> str:
    if len(command) > 4096:
        return "too_long"
    try:
        other = analyze(command).chain
    except ValueError:
        return "unavailable"
    local = shell.parse(command)
    if local is None:
        return "both_reject" if other is None else "local_reject"
    if other is None:
        return "external_reject"
    return "agree" if local == other else "different"


def _forward(path: str, raw: bytes) -> str:
    # The caller bounds the whole exchange with its process timeout.
    with socket.socket(socket.AF_UNIX) as channel:
        channel.connect(path)
        channel.sendall(raw)
        channel.shutdown(socket.SHUT_WR)
        with channel.makefile("rb") as stream:
            answer = stream.read(1048577)
    if len(answer) > 1048576:
        raise SystemExit(2)
    return answer.decode()


if __name__ == "__main__":
    raw = sys.stdin.buffer.read(16385)
    if len(raw) > 16384:
        raise SystemExit(2)
    if len(sys.argv) > 1:
        print(_forward(sys.argv[1], raw))
    else:
        literal = parse(raw)
        chain = [literal.steps, literal.operators] if literal else None
        print(json.dumps({"commands": commands(raw), "chain": chain}))
