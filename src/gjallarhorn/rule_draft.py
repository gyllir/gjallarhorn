# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Draft a policy rule for one command. Print only, a person adds it to the policy."""

import json
import re
import shlex
from hashlib import sha256

from . import shell
from .actions import Action, Bash, analyzed, stores_backslash
from .catalog import _GENERIC, category_text, describe
from .policy import Policy, Verdict
from .simulation import compact, parse_cases


def _toml(value: str | list[str]) -> str:
    # TOML has no surrogate pairs, and a Windows console may not encode every character.
    text = json.dumps(value, ensure_ascii=False)
    return "".join(c if c.isascii() else f"\\U{ord(c):08x}" for c in text)


def _verdict(document: str, action: Action) -> Verdict:
    header = 'version = 3\nrevision = "draft"\n'
    return Policy.parse((header + document).encode()).evaluate(action).verdict


def _class(actions: list[Bash]) -> str | None:
    for action in actions:
        name = describe(action)["category"]
        document = f'rules = []\n[classes]\n"{name}" = "deny"\n'
        if name not in _GENERIC and _verdict(document, action) is Verdict.DENY:
            return name
    return None


def _obstacle(command: str) -> str:
    for word in re.split(r"&&|\|\||[|;\s]", command):
        if word and not shell.literal(("x", word)):
            return f"{word[:60]!a} is not a plain word"
    return "it uses shell syntax or is too long"


def draft(command: str, *, allow: bool, cwd: str | None = None, powershell: bool = False) -> str:
    """Return TOML with comments. Raise ValueError if no rule can match the command."""
    action = Bash(command, cwd if allow else None)
    recovered: tuple[tuple[str, ...], ...] = ()
    if powershell:
        from .powershell import read

        action, recovered = read(action)
    view = analyzed(action)
    chain = None if allow and stores_backslash(action) else shell.parse(view.command)
    # The live check also reads each PowerShell program without its folder and extension.
    name = _class([view, *(Bash(shlex.join(words)) for words in recovered)])
    about = f"# {name}: {category_text(name, 'en')['action']}\n" if name else ""
    if not chain:
        reason = (
            "it contains more than plain words" if powershell else _obstacle(view.command)
        ) + ". Rules need plain words without variables, quotes or redirections."
        if allow or not name:
            raise ValueError(f"No rule can match this command: {reason}")
        return (
            f"# No rule can match this command: {reason}\n"
            "# This class covers it and similar commands. Add the line to the policy file:\n"
            f'{about}[classes]\n"{name}" = "deny"\n'
        )

    text = chain.render()
    effect = Verdict.ALLOW if allow else Verdict.DENY
    label = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")[:48].strip("-") or "rule"
    # The same words can need a rule for each folder and effect.
    label += "-" + sha256(f"{effect}\0{view.cwd}\0{text}".encode()).hexdigest()[:6]
    fields = [("id", _toml(label)), ("effect", _toml(effect))]
    steps = [step.split() for step in chain.steps]
    if len(steps) == 1:
        fields.append(("argv", _toml(steps[0])))
    else:
        fields.append(("steps", "[" + ", ".join(_toml(step) for step in steps) + "]"))
        fields.append(("operators", _toml(list(chain.operators))))
    place = f"cwd = {_toml(view.cwd)}, " if view.cwd else ""
    if view.cwd:
        fields.append(("cwd", _toml(view.cwd)))
    rule = "[[rules]]\n" + "".join(f"{key} = {value}\n" for key, value in fields)
    # Previews accept the canonical spelling and the shortest one. The latter fits every length
    # limit that the submitted command fits.
    shown = text if len(text) <= len(view.command) else compact(Bash(text)).command
    case = (
        f"[[cases]]\nid = {_toml(label)}\nexpected = {_toml(effect)}\n"
        f'action = {{ kind = "shell.exec", {place}command = {_toml(shown)} }}\n'
    )
    # Ask the real engine before anyone relies on the draft.
    if _verdict(rule, parse_cases(case.encode(), typed=True)[0].action) is not effect:
        raise ValueError("No rule can match this command")

    if allow:
        scope = "in this folder" if view.cwd else "in every folder"
        notes = f"# Allows exactly these words {scope}. Any other argument needs its own rule.\n"
        if name:
            notes += f"# A restriction of this class still wins.\n{about}"
    else:
        notes = (
            "# Denies these words in every folder, also as part of a chain of commands, behind a\n"
            "# wrapper such as sudo and with global options such as git -C.\n"
        )
        if name:
            notes += f'# To deny similar commands as well, add "{name}" = "deny" to [classes].\n'
            notes += about
    inline = ", ".join(f"{key} = {value}" for key, value in fields)
    return (
        f"# Policy file, needs version = 3:\n{rule}"
        f"# Or as a line in an existing list rules = [ ... ]:\n# {{ {inline} }},\n\n"
        f"# Test case for gjallarhorn compare:\n{case}\n{notes}"
    )
