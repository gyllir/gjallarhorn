# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Read PowerShell with the parser that ships with Windows. Never run the command.

The result is a normalized reading for rules and classes. Only a script made of literal
words can match an allow rule. Everything else yields commands for restrictions.
"""

import base64
import re
import shlex
import subprocess
import sys
from pathlib import Path

from .actions import Action, Bash, PowerShell, analyzed
from .catalog import detect, recognized
from .shell import veto_windows

# The command arrives as Base64 on stdin, so neither quoting nor the code page can change it.
# Each output line holds: literal, number of the pipeline, type, then the words.
_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$PSModuleAutoLoadingPreference = 'None'
$utf8 = [Text.Encoding]::UTF8
$source = $utf8.GetString([Convert]::FromBase64String([Console]::In.ReadToEnd().Trim()))
$tokens = $null
$errors = $null
$tree = [Management.Automation.Language.Parser]::ParseInput($source, [ref]$tokens, [ref]$errors)
$ns = 'System.Management.Automation.Language.'
function Plain($item) {
    $type = $item.GetType().FullName.Substring($ns.Length)
    if ($type -eq 'CommandParameterAst') { return $null -eq $item.Argument }
    if ($type -eq 'StringConstantExpressionAst') { return $item.Value -ne '--%' }
    return $type -eq 'ConstantExpressionAst'
}
function Word($item) {
    $type = $item.GetType().FullName.Substring($ns.Length)
    if ($type -eq 'CommandParameterAst') {
        $text = '-' + $item.ParameterName
        if ($item.Argument) { $text += ':' + $item.Argument.Extent.Text }
        return $text
    }
    if ($type -like '*StringExpressionAst' -or $type -eq 'StringConstantExpressionAst') {
        # Only FileRedirectionAst contributes a bare operator.
        if ($item.Value -match '^[<>]+$') { return "'" + $item.Value + "'" }
        return $item.Value
    }
    return $item.Extent.Text
}
$body = $tree.EndBlock
$literal = $errors.Count -eq 0 -and $body -and $body.Unnamed -and
    -not ($tree.ParamBlock -or $tree.BeginBlock -or $tree.ProcessBlock -or $tree.DynamicParamBlock) -and
    -not ($tree.ScriptRequirements -or $tree.UsingStatements.Count -or $body.Traps.Count)
if ($literal) {
    foreach ($statement in $body.Statements) {
        if ($statement.GetType().Name -ne 'PipelineAst' -or $statement.Background) { $literal = $false; break }
        foreach ($part in $statement.PipelineElements) {
            if ($part.GetType().Name -ne 'CommandAst' -or $part.Redirections.Count -or
                "$($part.InvocationOperator)" -ne 'Unknown' -or
                @($part.CommandElements | Where-Object { -not (Plain $_) }).Count) { $literal = $false }
        }
    }
}
# Programs such as ssh-keygen look like cmdlets, but the case of their options matters.
$verbs = @('ForEach', 'Sort', 'Tee', 'Where') + @(
    foreach ($group in 'Common', 'Communications', 'Data', 'Diagnostic', 'Lifecycle', 'Other', 'Security') {
        ([type]"System.Management.Automation.Verbs$group").GetFields().Name
    })
$pipes = [Collections.ArrayList]::new()
$out = [Text.StringBuilder]::new()
$wanted = { param($n) $n.GetType().Name -in 'CommandAst', 'InvokeMemberExpressionAst' -or
    ($n.GetType().Name -eq 'CommandExpressionAst' -and $n.Redirections.Count) }
foreach ($node in $tree.FindAll($wanted, $true)) {
    $alias = ''
    $files = @(foreach ($target in $node.Redirections) {
        if ($target.GetType().Name -eq 'FileRedirectionAst') { '>'; Word $target.Location }
    })
    if ($node.GetType().Name -eq 'CommandExpressionAst') {
        $words = @('write-output') + $files
    } elseif ($node.GetType().Name -eq 'CommandAst') {
        $words = @($node.CommandElements | ForEach-Object { Word $_ }) + $files
        if ($node.CommandElements[0].GetType().Name -eq 'StringConstantExpressionAst') {
            $found = $ExecutionContext.InvokeCommand.GetCommand($words[0], 'Alias')
            if ($found) { $alias = $found.Definition }
        } else { $words[0] = 'invoke-dynamic' }
        $program = if ($alias) { $alias } else { $words[0] }
        if ($program -match '(?:^|[\\/])([a-z]+)-[a-z][a-z0-9]*$' -and $verbs -contains $Matches[1]) {
            for ($i = 1; $i -lt $node.CommandElements.Count; $i++) {
                $part = $node.CommandElements[$i]
                if ($part.GetType().Name -eq 'CommandParameterAst') {
                    $words[$i] = '-' + $part.ParameterName.ToLowerInvariant() +
                        $words[$i].Substring(1 + $part.ParameterName.Length)
                }
            }
        }
    } else {
        $words = @('invoke-member', $node.Member.Extent.Text, $node.Expression.Extent.Text) +
            @($node.Arguments | Where-Object { $_ } | ForEach-Object { Word $_ })
    }
    $parent = $node.Parent
    $number = $pipes.IndexOf($parent)
    if ($number -lt 0) { $number = $pipes.Add($parent) }
    $fields = @([int][bool]$literal, $number) + @(@($alias) + $words |
        ForEach-Object { '=' + [Convert]::ToBase64String($utf8.GetBytes([string]$_)) })
    [void]$out.Append(($fields -join ' ') + '|')
}
[Console]::Out.Write($out.ToString() + 'end')
"""
_CMDLET = re.compile(r"[a-z]+-[a-z][a-z0-9]*")
_SWITCHES = ("force", "passthru", "nonewline", "asbytestream", "confirm", "whatif", "verbose")
_DOWNLOADS = {
    "invoke-webrequest",
    "invoke-restmethod",
    "start-bitstransfer",
    "curl",
    "wget",
    "downloadstring",
    "downloadfile",
    "downloaddata",
}


def _program() -> tuple[str, dict[str, str]]:
    if sys.platform == "win32":
        from .windows import system_program

        path = system_program(r"WindowsPowerShell\v1.0\powershell.exe")
        return path, {"SYSTEMROOT": str(Path(path).parents[3])}
    # A `pwsh` from PATH could be replaced and would then vouch for any command.
    raise ValueError("PowerShell commands need Windows")


def _words(name: str, words: list[str]) -> list[str]:
    """Fold what PowerShell treats alike: case and the direction of slashes."""
    first = (name or words[0]).replace("\\", "/").lower()
    plain = [word.replace("\\", "/") for word in words[1:]]
    return [first, *plain]


def _stored(words: list[str]) -> set[int]:
    """Where a cmdlet can take a value to store. Unknown parameters count as well."""
    name = words[0].rsplit("/", 1)[-1]
    if name not in {"set-content", "add-content", "set-item", "set-itemproperty"}:
        value = re.compile("-va(?:l(?:ue?)?)?")
        return {i for i, w in enumerate(words[1:-1], 2) if "-" in name and value.fullmatch(w)}
    found, positional = set(), []
    named = False
    before = ""
    for i, word in enumerate(words[1:], 1):
        if word.startswith("-") and "\\" not in word:
            before = word.lower()
            continue
        if before in {"-pat", "-path", "-pspath", "-lp"} or (
            before[1:] and "-literalpath".startswith(before)
        ):
            named = True
        else:
            found.add(i)
            if not before[1:] or any(s.startswith(before[1:]) for s in _SWITCHES):
                positional.append(i)
        before = ""
    # Without a parameter for it, the first position is the path.
    return found if named else found - set(positional[:1])


def _text(name: str, words: list[str]) -> str:
    """The reading of one command. A value that a cmdlet stores keeps its backslashes."""
    result = _words(name, words)
    quoted = [w if w == ">" else shlex.quote(w) for w in result]
    for i in _stored([result[0], *words[1:]]):
        quoted[i] = words[i] if quoted[i] == result[i] else shlex.quote(words[i])
    return " ".join(quoted)


def _bare(words: list[str]) -> list[str]:
    """Drop the directory and extension of a program. For restrictions only."""
    name = re.sub(r"\.(?:exe|com|cmd|bat)$", "", words[0].rsplit("/", 1)[-1])
    return [name or words[0], *words[1:]]


def evidence(action: Action) -> tuple[str, ...]:
    """Classes in the submitted action, also of a program with its directory or extension."""
    view = analyzed(action)
    names = recognized(view)
    if isinstance(action, PowerShell):
        steps = [step.split() for w in veto_windows(view.command) for step in w.steps]
        names += tuple(name for step in steps for name in detect(_bare(step)))
    return names


def read(action: Bash) -> tuple[PowerShell, tuple[tuple[str, ...], ...]]:
    """Return the action with its reading and every command found anywhere in it."""
    source = action.command
    if len(source) > 4096:
        return PowerShell(source, action.cwd, source), ()
    program, environment = _program()
    try:
        job = subprocess.run(
            [program, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", _SCRIPT],
            input=base64.b64encode(source.encode()),
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            # Well below the timeout of the host, so that a slow parser blocks the action.
            timeout=15,
            env=environment,
            check=True,
        )
        *lines, end = job.stdout.decode("ascii").split("|")
        if end != "end":
            raise ValueError("Incomplete answer")
        rows = []
        for line in lines:
            literal, number, *fields = line.split(" ")
            alias, *words = (base64.b64decode(f[1:], validate=True).decode() for f in fields)
            rows.append((literal == "1", int(number), alias, words))
    except (OSError, ValueError, subprocess.SubprocessError):
        raise ValueError("Shell parser unavailable") from None

    found = []
    text = ""
    last: int | None = None
    for _, pipe, alias, words in rows:
        if not words:
            raise ValueError("Shell parser unavailable")
        resolved = _words(alias, words)
        for reading in (resolved, _words("", words)):
            found.append(_bare(reading))
            # File targets still contribute classes, but are not part of argv.
            if ">" in reading[1:]:
                found.append(_bare(reading[: reading.index(">", 1)]))
        text += "" if last is None else " | " if pipe == last else " ; "
        text += _text(alias, words)
        last = pipe
    if not rows or not all(row[0] for row in rows):
        names = {words[0] for words in found} | {
            words[1].lower() for words in found if words[0] == "invoke-member" and len(words) > 1
        }
        # A fixed cmdlet name has no reference to the download. Actual pipes remain in text.
        if names & _DOWNLOADS and any(
            row[0] == "invoke-expression"
            and not (len(row) == 2 and _CMDLET.fullmatch(row[1].lower()))
            for row in found
        ):
            # The download may reach the interpreter through a variable or an argument.
            text += " ; invoke-webrequest | invoke-expression"
        # Parentheses never form a literal chain, so no allow rule can match.
        text = f"( {text or 'invoke-dynamic'} )"
    commands = dict.fromkeys(tuple(words) for words in found)
    return PowerShell(source, action.cwd, text), tuple(commands)
