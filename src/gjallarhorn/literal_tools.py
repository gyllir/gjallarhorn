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
        {"-u", "--user", "-g", "--group", "-D", "--chdir", "-h", "--host"},
        {"-n", "-E", "-H", "--non-interactive", "--preserve-env", "--set-home"},
    ),
    "env": ({"-u", "--unset", "-C", "--chdir"}, {"-i", "--ignore-environment"}),
    "nice": ({"-n", "--adjustment"}, set()),
    "command": (set(), {"-p"}),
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
_ASSIGNMENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=.*")


def _skip(words, i, spec):
    values, switches = spec
    while i < len(words) and words[i].startswith("-"):
        token = words[i]
        if token == "--":
            return i + 1
        if token in values:
            i += 2
        elif (
            token in switches
            or (token.partition("=")[0] in values and "=" in token)
            or (len(token) > 2 and token[:2] in values and token[1] != "-")
        ):
            i += 1
        else:
            return None
    return i


def restrictive(words: list[str]) -> list[str] | None:
    """Return a possible effective command, never an authorization key."""
    i = 0
    while i < len(words):
        if _ASSIGNMENT.fullmatch(words[i]):
            i += 1
            continue
        tool = words[i].rsplit("/", 1)[-1]
        if tool not in _WRAPPERS:
            break
        next_index = _skip(words, i + 1, _WRAPPERS[tool])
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
            return [tool, *words[i + 1 :]]
        start = _skip(words, i + 1, _GLOBAL[tool])
        if start is None or start >= len(words):
            return None
        return [tool, *words[start:]]
    return [tool, *words[i + 1 :]]
