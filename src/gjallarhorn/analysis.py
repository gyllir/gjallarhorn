# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Bounded shell analysis for warnings and denials only. Never expand or run input."""

import posixpath
import re
import shlex
from dataclasses import dataclass
from itertools import pairwise

from . import shell
from .catalog import (
    _WEB_CMDLETS,
    _runs,
    changed_paths,
    detect,
    only_displayed,
    script_operand,
    sensitive,
    without_redirections,
)
from .literal_tools import RUNNERS, effective, restrictive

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


# Known independent queries. Even a bare name can read a download.
_QUERIES = (
    r"\$\((?:date(?: -u)?(?: \+[%\w][%\w:.-]*| '\+[%\w][%\w:. -]*'| \"\+[%\w][%\w:. -]*\")?"
    r"|hostname|pwd|git rev-parse --show-toplevel)\)"
)
_QUERY = re.compile(_QUERIES)
_BARE_QUERY = re.compile(rf"({shell._QUOTED}|\\.)|{_QUERIES}", re.DOTALL)


def substitutes(command: str) -> bool:
    """Whether a substitution, a piped group or a file can pass output on to another command."""
    text = _QUERY.sub("value", command)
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
    for n, (i, marker) in enumerate(pending, 1):
        if not count:
            header, _, remaining = remaining.partition("<<")[2].partition("\n")
            count = 1 + header.count("<<")
        lines = remaining.split("\n")
        if marker not in lines:
            return fallback
        stop = lines.index(marker)
        bodies[i] = bodies.get(i, "") + "\n".join(lines[:stop]) + "\n"
        remaining = "\n".join(lines[stop + 1 :])
        count -= 1
        if n < len(pending) and pending[n][0] == i:
            continue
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
                bodies[j] = bodies.get(j, "") + bodies[i]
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
    return script_operand(tool, words[1:]) == "-"


def _started(tool: str, args: list[str]) -> list[str]:
    """What `uv run` starts. It runs a script and its own input with Python."""
    words = _runs(tool, args)
    script = bool(words) and tool == "uv" and (words[0] == "-" or words[0].endswith(".py"))
    return ["python", *words] if script else words


def _name(path: str) -> str:
    return path.rsplit("/", 1)[-1].partition("?")[0]


def _among(path: str, files: set[str]) -> bool:
    """Whether a path can name one of the files. Only two plain absolute paths surely differ."""

    def fixed(file: str) -> str:
        # On macOS, `/tmp` is a link to `/private/tmp`.
        plain = re.fullmatch(r"(?:/private(?=/))?(/[\w./@+-]*)", file)
        return posixpath.normpath(plain[1]) if plain else ""

    return bool(_name(path)) and any(
        _name(path) == _name(file)
        and (not fixed(path) or not fixed(file) or fixed(path) == fixed(file))
        for file in files
    )


def _saved(words: list[str], files: set[str]) -> set[str]:
    """The files that a download writes, or the new names of these files after a copy."""
    tool, *args = words
    if tool in {"cp", "mv"}:
        moved = {_name(w) for w in args if _among(w, files)}
        return moved | set(changed_paths("cp", args)) if moved else set()
    paths = changed_paths(tool, args)
    if tool in _WEB_CMDLETS:
        # Windows ignores the case of names. The PowerShell reader lowers that of programs.
        paths += [path.lower() for path in paths]
    named = any(re.match(r"-[A-Za-z]*O|--(?:remote-name|output-document)", w) for w in args)
    # With `-O`, curl keeps the name in the address. Wget does so without it.
    if (tool == "curl" and named) or (tool == "wget" and not named):
        paths += [_name(w) for w in args if "/" in w and not w.startswith("-")]
    return set(paths)


def _runs_file(words: list[str], files: set[str]) -> bool:
    """Whether a command runs one of these files, directly or as the script of an interpreter."""
    start, (tool, *args) = effective(words) or (0, [""])
    if (inner := _started(tool, args)) and _runs_file(inner, files):
        return True
    if tool in {"source", "."}:
        script = "".join(args[:1])
    elif (script := script_operand(tool.removesuffix(".exe"), args) or "") == "-":
        script = next((name for op, name in pairwise(args) if op == "<"), "")
    if "eval" in words[:start]:
        words = " ".join(words).split()
    program = "".join(words[start : start + 1])
    return _among(script, files) or ("/" in program and _among(program, files))


# `bash -c "$(curl ...)"`, `source <(curl ...)` and similar forms.
_RUNS_DOWNLOAD = re.compile(
    r"(?:^|[\s;&|(/])(?:(?:ba|z|da)?sh|eval|source|(?P<dot>[.])|python[0-9.]*|node|perl|ruby|php)"
    r"(?:\s+--?\w+)*[\s=]+[\"']?(?:[$<][(]|`)\s*(?:sudo\s+)?(?:curl|wget)\s"
)
_BEFORE_COMMAND = re.compile(
    r"(?:if|then|else|elif|while|until|do|!|time|builtin|command|exec|eval|-.*|\w+=.*)?"
)


def _runs_download(command: str) -> bool:
    """Whether the text shows such a form. As an argument, a dot names a filter or a folder."""

    def starts(end: int) -> bool:
        before = re.split(r"[;&|(){}`\n]", command[:end])[-1].split()
        return all(_BEFORE_COMMAND.fullmatch(w.strip("'\"")) for w in before)

    return any(
        match["dot"] is None or starts(match.start("dot"))
        for match in _RUNS_DOWNLOAD.finditer(command)
    )


# The text of a here-document up to its marker.
_BODY = re.compile(
    r"((?<!<)<<-?[ \t]*[\\'\"]?([\w.-]+)[^\n]*\n).*?(?=^\t*\2$)", re.DOTALL | re.MULTILINE
)


def _lexical(command: str) -> str:
    """The text for the lexer. An unpaired quote in a here-document does not hide the rest."""
    # Unquoted, the lexer would turn the inner words into arguments of the outer command.
    command = _BARE_QUERY.sub(lambda m: m[1] or "value", command)
    text = shell.analysis_text(command)
    if "<<" in command:
        try:
            shlex.split(text)
        except ValueError:
            return shell.analysis_text(_BODY.sub(r"\1", command))
    return text


def _printed(words: list[str]) -> str:
    """What printf prints. If the format has more than `%s` and `\\n`, only list the words."""
    text, *values = words[words[:1] == ["--"] :] or [""]
    count = text.count("%s")
    if (
        not count
        or not re.fullmatch(r"(?:[^%\\]|%s|\\n)+", text)
        or re.search(r"[$`]", " ".join(words))
        or len(text) * len(values) > 65536
    ):
        return "\n".join(words)
    # The format repeats until it has used every value. A missing value is empty.
    parts = text.replace("\\n", "\n").split("%s")
    values += [""] * (-len(values) % count or (0 if values else count))
    rounds = (values[i : i + count] for i in range(0, len(values), count))
    return "".join(
        "".join(a + b for a, b in zip(parts, [*given, ""], strict=True)) for given in rounds
    )


def analyze(
    command: str,
    *,
    semantic_hints: bool = False,
    nested: bool = False,
    depth: int = 0,
    older: bool = False,
) -> Analysis:
    """A `depth` above zero marks text that another shell reads again.

    `older` leaves out forwarded commands and what `catalog.detect` found after v0.5.0b2.
    """
    command = shell.without_written_text(command)
    found = _analyze(
        command, semantic_hints=semantic_hints, nested=nested, depth=depth, older=older
    )
    if len(command) <= 4096 and _runs_download(shell.without_comments(command)):
        names = dict.fromkeys(("network.execute", *found.categories))
        return Analysis(tuple(names), found.tree, found.supported)
    return found


def _analyze(
    command: str, *, semantic_hints: bool, nested: bool, depth: int, older: bool
) -> Analysis:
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
        lexer = shlex.shlex(_lexical(command), posix=True, punctuation_chars=";&|<>()")
        lexer.whitespace_split = True
        lexer.commenters = ""
        words: list[str] = []
        try:
            for word in lexer:
                if word in ("(", "{", ")", "}"):
                    dynamic = True
                    continue
                if word == r"\;" and (restrictive(words, RUNNERS) or [""])[0] != "find":
                    # `ssh` and `eval` read it again as an operator.
                    word = ";"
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
        steps = [shell.without_keywords(step) for step in steps]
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
    fetched = False
    saved: set[str] = set()
    heredoc = ""
    bodies = _heredocs(command, steps)

    def shown(i: int) -> bool:
        end = i
        while end < len(operators) and operators[end] == "|":
            end += 1
        return not (nested or truncated) and only_displayed(steps[i + 1 : end + 1])

    for i, parts in enumerate(steps):
        # Carry input only through the rest of this pipeline.
        piped = i > 0 and operators[i - 1] == "|"
        if not piped:
            heredoc = ""
            fetched = False
        heredoc = bodies.get(i, heredoc)
        flags = detect(
            parts,
            displayed=shown(i),
            heredoc=heredoc,
            level=depth,
            forwarded=set() if older else None,
            older=older,
            # Only a filter or a message can name `apply` without doing it.
            later_apply=any(
                "apply" in step
                and not (shown(j) and (step[0] in {"echo", "printf"} or only_displayed([step])))
                for j, step in enumerate(steps[i + 1 :], i + 1)
            ),
        )
        if not chain:
            # A line of a script can start with the file it opens.
            flags.extend(sorted(sensitive(parts[0]).difference(flags)))
        direct = i == 1 and plain_curl
        if direct and not piped:
            download = False
        command_words = restrictive(parts) or [""]
        while inner := _started(command_words[0], command_words[1:]):
            command_words = restrictive(inner) or [""]
        if (piped and download and _runs_input(command_words, direct=direct)) or _runs_file(
            parts, saved
        ):
            flags.insert(0, "network.execute")
        fetched |= "network.download" in flags
        download |= fetched
        if fetched or command_words[0] in {"cp", "mv"}:
            saved |= _saved(command_words, saved)
        if command_words[0] in {"echo", "printf"}:
            # Visible text for the next command of the pipeline. `printf` can print several lines.
            words = without_redirections(command_words[1:])
            heredoc = _printed(words) if command_words[0] == "printf" else " ".join(words)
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
