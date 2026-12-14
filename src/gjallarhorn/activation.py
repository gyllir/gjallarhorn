# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Publish a separate host registration only after a fresh managed sync."""

import hashlib
import json
import os
import stat
import sys
import tempfile
from pathlib import Path

from . import claude, hosts
from .local import Config, read_limited


def fragment(config, path, host, tools):
    binary = Path(sys.argv[0]).absolute()
    timeout = 5 + (config.reviewer.timeout if config.reviewer else 0)
    if config.endpoint and config.endpoint.token_file:
        timeout += 6
    if config.judge and config.judge.explain:
        timeout += (config.judge.timeout_ms + 999) // 1000
    if host == "claude":
        return claude.hook_settings(
            binary, path, config.mode, tools=tuple(tools or ["Bash"]), timeout=timeout
        )
    if tools:
        raise ValueError("Tool selection only applies to Claude Code")
    return hosts.settings(host, binary, path, config.mode, timeout)


def _publish(target, content):
    if not target.is_absolute():
        raise ValueError("Expected absolute target")
    parent = target.parent.lstat()
    if (
        not stat.S_ISDIR(parent.st_mode)
        or parent.st_uid not in (0, os.getuid())
        or parent.st_mode & 0o022
    ):
        raise ValueError("Untrusted target directory")
    with tempfile.NamedTemporaryFile(dir=target.parent) as tmp:
        tmp.write(content)
        tmp.flush()
        os.fsync(tmp.fileno())
        try:
            os.link(tmp.name, target)
        except FileExistsError:
            if read_limited(target, trusted=True) != content:
                raise ValueError("Conflicting host settings") from None
            return False
    fd = os.open(target.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    return True


def activate(args):
    from .client import Client
    from .control import _credential
    from .integrity import _pins, fingerprint

    path = args.config.absolute()
    config = Config.load(path)
    endpoint = config.endpoint
    if not endpoint or not endpoint.token_file:
        raise ValueError("Expected pinned endpoint and credential")
    client = Client(endpoint.url, _credential(endpoint.token_file), **endpoint.options({}))
    snapshot = client.sync(config)
    policy = config.load_policy()
    if (
        policy.baseline
        and policy.baseline.installation
        and (
            not config.manifest or config.integrity_signer != policy.baseline.installation["signer"]
        )
    ):
        raise ValueError("Missing installation trust")
    content = (json.dumps(fragment(config, path, args.host, args.tool), indent=2) + "\n").encode()
    if config.manifest:
        registered: set[str] = set()
        pins = _pins(config.manifest, config.integrity_signer, registered)
        if (
            str(path) not in pins
            or str(path) in registered
            or (config.integrity_signer and str(args.output) not in registered)
            or pins.get(str(args.output)) != hashlib.sha256(content).hexdigest()
        ):
            raise ValueError("Unapproved registration")
        for name, value in pins.items():
            if name != str(args.output) and fingerprint(Path(name)) != value:
                raise ValueError("Changed installation")
    if (
        Config.load(path) != config
        or snapshot.policy != config.snapshot().policy
        or config.load_policy() != policy
    ):
        raise ValueError("Assignment changed")
    return {"created": _publish(args.output, content), "revision": policy.revision}
