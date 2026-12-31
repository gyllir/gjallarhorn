# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Bounded command prefixes for restrictive matches only."""

import re

# An option with an operand consumes one following literal word.
_WRAPPERS = {
    "nohup": (set(), set()),
    "timeout": (
        {"-k", "--kill-after", "-s", "--signal"},
        {"--foreground", "--preserve-status", "-v", "--verbose"},
    ),
    "setsid": (set(), {"-f", "--fork", "-w", "--wait", "-c", "--ctty"}),
    "doas": ({"-u", "-C"}, {"-n", "-s", "-L"}),
    "busybox": (set(), set()),
    "stdbuf": ({"-i", "-o", "-e", "--input", "--output", "--error"}, set()),
    "ionice": ({"-c", "--class", "-n", "--classdata"}, {"-t", "--ignore"}),
    "sudo": (
        {
            *("-u", "--user", "-g", "--group", "-D", "--chdir", "-h", "--host", "-p", "--prompt"),
            *("-C", "--close-from", "-r", "--role", "-t", "--type", "-T", "--command-timeout"),
            *("-R", "--chroot", "-U", "--other-user"),
        },
        {
            *("-n", "--non-interactive", "-E", "--preserve-env", "-H", "--set-home"),
            *("-S", "--stdin", "-i", "--login", "-s", "--shell", "-b", "--background"),
            *("-k", "--reset-timestamp", "-A", "--askpass", "-B", "--bell"),
            *("-P", "--preserve-groups", "-N", "--no-update"),
        },
    ),
    "env": ({"-u", "--unset", "-C", "--chdir"}, {"-i", "--ignore-environment"}),
    "nice": ({"-n", "--adjustment"}, set()),
    "command": (set(), {"-p"}),
    "builtin": (set(), set()),
    "exec": ({"-a"}, {"-c", "-l", "-cl", "-lc"}),
    "time": ({"-o", "-f", "--format", "--output"}, {"-p", "-v"}),
}
_GLOBAL = {
    "git": (
        {
            "-C",
            "-c",
            "--git-dir",
            "--work-tree",
            "--namespace",
            "--config-env",
            "--super-prefix",
        },
        {
            "-p",
            "-P",
            "--paginate",
            "--no-pager",
            "--bare",
            "--no-replace-objects",
            "--no-lazy-fetch",
            "--no-optional-locks",
            "--literal-pathspecs",
        },
    ),
    "helm": (
        {
            "-n",
            "--namespace",
            "--kube-context",
            "--kubeconfig",
            "--kube-as-user",
            "--kube-as-group",
            "--kube-apiserver",
            "--registry-config",
            "--repository-cache",
            "--repository-config",
            "--kube-token",
            "--kube-ca-file",
            "--kube-tls-server-name",
            "--burst-limit",
            "--qps",
        },
        {"--debug", "--kube-insecure-skip-tls-verify"},
    ),
    "docker": (
        {
            "--context",
            "-c",
            "--config",
            "--host",
            "-H",
            "--log-level",
            "-l",
            "--tlscacert",
            "--tlscert",
            "--tlskey",
        },
        {"-D", "--debug", "--tls", "--tlsverify"},
    ),
}
_XARGS_VALUES = frozenset(
    {"--arg-file", "--delimiter", "--max-args", "--max-chars", "--max-procs", "--process-slot-var"}
)
_XARGS_SWITCHES = frozenset(
    {
        *("--null", "--eof", "--exit", "--interactive", "--max-lines", "--no-run-if-empty"),
        *("--open-tty", "--replace", "--show-limits", "--verbose"),
    }
)
_ASSIGNMENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=.*")


def _skip(words, i, spec):
    values, switches = spec
    while i < len(words) and words[i].startswith("-"):
        token = words[i]
        if token == "--":
            return i + 1
        if token in values:
            i += 2
        elif token in switches or (
            token.startswith("--") and "=" in token and token.partition("=")[0] in values | switches
        ):
            i += 1
        else:
            # Letters can stand together, as in `-iu root`. The first with a value ends them.
            n = next((n for n, c in enumerate(token) if n and "-" + c not in switches), 0)
            if token[1:2] == "-" or (n and "-" + token[n] not in values):
                return None
            i += 2 if n and n == len(token) - 1 else 1
    return i


def _after_xargs(words: list[str], i: int) -> int | None:
    """Skip the options of xargs. Its input only adds arguments to the command that follows."""
    while i < len(words) and words[i].startswith("-"):
        token = words[i]
        i += 1
        if token == "--":
            return i
        if token.startswith("--"):
            name, given, _ = token.partition("=")
            if name in _XARGS_VALUES and not given:
                i += 1
            elif name not in _XARGS_VALUES | _XARGS_SWITCHES:
                return None
        elif match := re.fullmatch(r"-[0oprtx]*(?:[EILPRSJadns](.*)|[eil].*)?", token):
            i += match[1] == ""
        else:
            return None
    return i


# These name a command of their own, so a rule can also refer to them.
RUNNERS = frozenset({"builtin", "exec", "eval", "xargs"})


def restrictive(words: list[str], keep: frozenset[str] = frozenset()) -> list[str] | None:
    """Return a possible effective command, never an authorization key. Stop at a tool in `keep`."""
    command = effective(words, keep)
    return command[1] if command else None


def effective(words: list[str], keep: frozenset[str] = frozenset()) -> tuple[int, list[str]] | None:
    """Return the prefix length and the command after wrapper and global options."""
    i = 0
    while i < len(words):
        if _ASSIGNMENT.fullmatch(words[i]):
            i += 1
            continue
        tool = words[i].rsplit("/", 1)[-1]
        if tool in keep or (tool in {"env", "nice"} and i + 1 == len(words)):
            break
        if tool == "eval":
            # The arguments are joined and read again as a command.
            inner = effective(" ".join(words[i + 1 :]).split(), keep)
            return (i + 1 + inner[0], inner[1]) if inner else None
        if tool == "xargs":
            next_index = _after_xargs(words, i + 1)
            if next_index is not None and next_index >= len(words):
                return len(words), ["echo"]
        elif tool in _WRAPPERS:
            next_index = _skip(words, i + 1, _WRAPPERS[tool])
        else:
            break
        if next_index is None:
            return None
        if tool == "timeout":
            if next_index >= len(words) or not re.fullmatch(
                r"[+]?(?:(?:[0-9]+(?:[.][0-9]*)?|[.][0-9]+)(?:[eE][+-]?[0-9]+)?|(?i:inf(?:inity)?))[smhd]?",
                words[next_index],
            ):
                return None
            next_index += 1
        i = next_index
    if i >= len(words) or not tool or tool.startswith("-"):
        return None
    if tool in _GLOBAL and i + 1 < len(words):
        if words[i + 1 :] in (["--version"], ["--help"], ["-h"], ["-v"]):
            return i, [tool, *words[i + 1 :]]
        start = _skip(words, i + 1, _GLOBAL[tool])
        if start is None or start >= len(words):
            return None
        return i, [tool, *words[start:]]
    return i, [tool, *words[i + 1 :]]


# The sudo options that every release before 0.5.0a8 could skip.
_OLD_SUDO = re.compile(
    r"sudo(?: (?:-[ugDh]|--(?:user|group|chdir|host)) [^ ]+| -[ugDh][^ ]+"
    r"| --(?:user|group|chdir|host)=[^ ]+| -[nEH]| --(?:non-interactive|preserve-env|set-home))*"
    r"(?: --)?(?= [^-]|$)"
)
# Up to 0.5.0a8 a switch with a value, such as `--debug=true`, was an unknown option.
_NEW_SWITCHES = {
    name
    for _, switches in (*_WRAPPERS.values(), *_GLOBAL.values())
    for name in switches
    if name.startswith("--")
}


def older(step: str, sudo: bool) -> str:
    """Make an option unreadable if older releases could not find the command behind it.

    With `sudo` this includes the sudo options that v0.5.0a8 added.
    """
    words = step.split()
    if not (command := effective(words)):
        return step
    prefix = range(len(words) - len(command[1]) + 1)
    new = [i for i in prefix if "=" in words[i] and words[i].partition("=")[0] in _NEW_SWITCHES]
    start = 0
    while (
        sudo and (found := effective(words[start:], frozenset({"sudo"}))) and found[1][0] == "sudo"
    ):
        start += found[0]
        match = _OLD_SUDO.match(" ".join(found[1]))
        if not match:
            new.append(start + 1)
            break
        start += len(match[0].split())
    for i in new:
        words[i] = "-_" + words[i].lstrip("-")
    return " ".join(words)
