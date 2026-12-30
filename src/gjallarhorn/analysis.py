# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Bounded shell analysis for warnings and denials only. Never expand or run input."""

import re
import shlex
from dataclasses import dataclass
from itertools import pairwise

from . import shell
from .catalog import detect, only_displayed, sensitive, without_redirections
from .literal_tools import restrictive

_GROUP = re.compile(r"(?:[)}]|\b(?:done|esac|fi))(?:\s*\d*+[<>]+&?\s*[^\s|;&<>]++)*+\s*")
_PASSED_ON = re.compile(
    r"[$<>]\(|`"
    # A file that a later command can read.
    r"|>\|?(?:&(?!\d+\b))?\s*(?!/dev/(?:null|stdout|stderr|tty)\b)[^\s;&|<>()][^;&|\n]*+[;&|\n]\s*\S"
    # The same for a copy by `tee`, unless only messages follow.
    r"|(?:^|[;&|\n({])\s*tee\s(?:>&\d|[^;&|\n])*+(?:[;&|\n]+\s*(?:echo|ls)\b[^;&|\n]*+)*+[;&|\n]+\s*\S"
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
    # Only disregard known independent queries. Even a bare name can read a download.
    text = re.sub(
        r"\$\((?:date(?: -u)?|hostname|pwd|git rev-parse --show-toplevel)\)", "value", command
    )
    # Consume the redirections once, even when no pipe follows the group.
    return bool(_PASSED_ON.search(text)) or any(
        text.startswith("|", m.end()) and not text.startswith("||", m.end())
        for m in _GROUP.finditer(text)
    )


def _heredocs(command: str, steps: list[list[str]]) -> dict[int, str]:
    """Consume pending markers in order before looking for another command line."""
    if "<<" not in command:
        return {}
    pending = [
        (i, marker) for i, step in enumerate(steps) for op, marker in pairwise(step) if op == "<<"
    ]
    if not pending:
        return {}
    rest = command.partition("<<")[2].partition("\n")[2]
    fallback = dict.fromkeys((i for i, _ in pending), rest)
    if command.count("<<") != len(pending) or "\\\n" in command:
        return fallback
    bodies: dict[int, str] = {}
    remaining = command
    count = 0
    for i, marker in pending:
        if not count:
            header, _, remaining = remaining.partition("<<")[2].partition("\n")
            count = 1 + header.count("<<")
        lines = remaining.split("\n")
        if marker not in lines:
            return fallback
        stop = lines.index(marker)
        bodies[i] = bodies.get(i, "") + "\n".join(lines[:stop]) + "\n"
        # A later step on the header line can read the saved body.
        saved = [path for op, path in pairwise(steps[i]) if op in {">", ">>", ">|"}]
        if "tee" in steps[i]:
            saved += [w for w in steps[i][1:] if w[:1] not in "-<" and w != marker]
        files = {name for path in saved if (name := path.rsplit("/", 1)[-1])}
        for j in range(i + 1, len(steps)):
            # `a.sql`, `./a.sql`, `--file=a.sql` and `-fa.sql` name the same file.
            if any(
                files & {w.rsplit("/", 1)[-1].rpartition("=")[2], w[2:] if w[:1] == "-" else ""}
                for w in steps[j]
            ):
                bodies.setdefault(j, bodies[i])
        remaining = "\n".join(lines[stop + 1 :])
        count -= 1
    return bodies


def _runs_input(words: list[str], *, direct: bool) -> bool:
    """Whether a command can execute a download from stdin or a saved script."""
    tool = words[0].lower()
    if tool in {"sh", "bash", "zsh", "dash"}:
        # Only a plain script operand rules out stdin. Keep options, expansions and fd paths.
        if not direct or len(words) < 2 or not re.fullmatch(r"[a-zA-Z_./][\w./-]*", words[1]):
            return True
        name = words[1].rsplit("/", 1)[-1]
        return name in {"stdin", "-"} or name.isdigit()
    if tool in {"invoke-expression", "iex"}:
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
    if len(command) <= 4096 and _RUNS_DOWNLOAD.search(shell.without_comments(command)):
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
    truncated = False
    if chain:
        steps = [step.split() for step in chain.steps]
        operators = list(chain.operators)
    else:
        lexer = shlex.shlex(shell.analysis_text(command), posix=True, punctuation_chars=";&|<>()")
        lexer.whitespace_split = True
        lexer.commenters = ""
        words: list[str] = []
        try:
            for word in lexer:
                if word in ("(", "{", ")", "}"):
                    dynamic = True
                    continue
                if word == ";" and not words and "\n" in command:
                    continue
                # The last newline inside a piped group ended its final command.
                if word == "|" and not words and nested and operators[-1:] == [";"]:
                    operators[-1] = "|"
                    continue
                if word in {";", "&&", "||", "|"}:
                    if not words:
                        return unknown
                    steps.append(words)
                    operators.append(word)
                    words = []
                    if len(steps) == 8:
                        if "\n" not in command:
                            return unknown
                        # Keep restrictions from the prefix without reporting a complete tree.
                        truncated = True
                        break
                else:
                    words.append(word)
                    if len(words) > 64:
                        return unknown
        except ValueError:
            return unknown
        if not words:
            # A final `;` can also end `find -exec`.
            if truncated or (steps and operators[-1] == ";"):
                operators.pop()
            else:
                return unknown
        else:
            steps.append(words)
    classes: list[str] = []
    nodes: list[dict] = []
    # Only a plain initial curl has no earlier step or option that could save a script.
    plain_curl = (
        not nested
        and len(steps[0]) == 2
        and steps[0][0] == "curl"
        and not steps[0][1].startswith("-")
        and shell.literal(tuple(steps[0]))
    )
    download = False
    heredoc = ""
    bodies = _heredocs(command, steps)
    for i, parts in enumerate(steps):
        end = i
        while end < len(operators) and operators[end] == "|":
            end += 1
        displayed = not (nested or truncated) and only_displayed(steps[i + 1 : end + 1])
        # Carry input only through the rest of this pipeline.
        piped = i > 0 and operators[i - 1] == "|"
        if not piped:
            heredoc = ""
        heredoc = bodies.get(i, heredoc)
        if parts[0] == "!" and len(parts) > 1:
            parts = parts[1:]
        flags = detect(
            parts,
            displayed=displayed,
            heredoc=heredoc,
            later_apply=any("apply" in step for step in steps[i + 1 :]),
        )
        if not chain:
            # A line of a script can start with the file it opens.
            flags.extend(sorted(sensitive(parts[0]).difference(flags)))
        direct = i == 1 and plain_curl
        if direct and not piped:
            download = False
        if piped and download and _runs_input(restrictive(parts) or [""], direct=direct):
            flags.insert(0, "network.execute")
        download |= "network.download" in flags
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

    syntax = unknown.tree if truncated else tree(0, len(nodes) - 1)
    return Analysis(tuple(dict.fromkeys(classes)), syntax, bool(chain))
