# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Publish a separate host registration only after a fresh managed sync."""

import argparse
import errno
import hashlib
import json
import os
import re
import stat
import sys
import tempfile
from contextlib import suppress
from pathlib import Path

from . import claude, hosts
from .json_input import decode_json
from .local import Config, _identity, read_limited, sync_directory, trusted_directory

# A handler for Bash alone never fires where Claude Code only offers PowerShell.
_SHELLS = ("Bash", "PowerShell") if sys.platform == "win32" else ("Bash",)
PROFILES = {
    "minimal": _SHELLS,
    "standard": (*_SHELLS, "Write", "Edit"),
    "extended": (*_SHELLS, "Write", "Edit", "Read", "MCP"),
}
_TEMPORARY = ".gjallarhorn-"


class RegistrationConflict(ValueError):
    """Fixed diagnostic. Never include a path or the contents of a settings file.

    A generated temporary name is allowed.
    """


def _values(node, names: tuple[str, ...]) -> list[str]:
    if isinstance(node, dict):
        return [
            text
            for key, value in node.items()
            for text in (
                [str(value)]
                if key in names and isinstance(value, (str, list))
                else _values(value, names)
            )
        ]
    return (
        [text for item in node for text in _values(item, names)] if isinstance(node, list) else []
    )


def _conflict(existing: bytes, planned: bytes) -> RegistrationConflict:
    """Name what differs between two registrations for the same host."""
    try:
        old, new = decode_json(existing), decode_json(planned)
    except (ValueError, RecursionError):
        old = new = None
    # Claude Code on Windows gets the configuration path in separate arguments.
    programs = ("command", "bash", "args")
    if not _values(old, programs):
        cause = "The existing file is not a registration from this tool."
    elif old == new:
        cause = "The JSON values match but the formatting differs."
    elif _values(old, ("matcher",)) != _values(new, ("matcher",)):
        cause = "It covers a different tool profile. Repeat the original --profile or --tool."
    elif _values(old, programs) != _values(new, programs):
        cause = "It uses a different program or configuration path. Check both."
    else:
        cause = "Its failure setting or timeout differs. Check mode, reviewer and judge settings."
    return RegistrationConflict(
        f"Conflicting registration, left unchanged. {cause} "
        "Review and remove the old file before a deliberate change."
    )


def add_selection(parser: argparse.ArgumentParser) -> None:
    group = parser.add_mutually_exclusive_group()
    group.add_argument(
        "--profile",
        choices=PROFILES,
        help=f"Claude Code: minimal ({' and '.join(PROFILES['minimal'])}, default), "
        "standard (+Write/Edit), extended (+Read/MCP).",
    )
    group.add_argument(
        "--tool",
        choices=PROFILES["extended"],
        action="append",
        help="Select individual Claude Code handlers. Repeat to include each tool.",
    )


def fragment(config, path, host, tools, profile=None):
    binary = Path(sys.argv[0]).absolute()
    if sys.platform == "win32" and not binary.suffix:
        # Claude Code starts the program without a shell and needs the real file name.
        binary = binary.with_suffix(".exe")
    # A host can let the action continue after a timeout, so leave a wide margin. On a Mac a
    # wait of 20 seconds took up to 5 longer. Python starts slowly on a busy Windows system.
    timeout = (30 if sys.platform == "win32" else 15) + (
        config.reviewer.timeout if config.reviewer else 0
    )
    if config.endpoint and config.endpoint.token_file:
        timeout += 6
    if config.judge:
        timeout += (config.judge.timeout_ms + 999) // 1000
    if host == "claude":
        if profile and tools:
            raise ValueError("Choose a profile or individual tools")
        if not profile and not tools:
            shells = " and ".join(PROFILES["minimal"])
            print(
                f"{shells} only. Use --profile standard to include Write and Edit.", file=sys.stderr
            )
        selected = tuple(tools) if tools else PROFILES[profile or "minimal"]
        return claude.hook_settings(binary, path, config.mode, tools=selected, timeout=timeout)
    if tools or profile:
        raise ValueError("Tool selection only applies to Claude Code")
    return hosts.settings(host, binary, path, config.mode, timeout)


def _check_destination(target):
    if not target.is_absolute():
        raise ValueError("Expected absolute target")
    if not trusted_directory(target.parent):
        raise ValueError("Untrusted target directory")


def _existing(target: Path, content: bytes) -> bytes:
    """Read a registration and finish a publication that stopped between link and cleanup."""
    info = target.lstat()
    if stat.S_ISREG(info.st_mode) and info.st_nlink == 2 and trusted_directory(target.parent):
        if (existing := read_limited(target)) != content:
            return existing
        for name in target.parent.glob("*"):
            # Only generated names. The registration itself can look like one, and file
            # systems can ignore case.
            generated = re.fullmatch(rf"({re.escape(_TEMPORARY)}|tmp)[a-z0-9_]{{8}}", name.name)
            if not generated or name.name == target.name.casefold():
                continue
            # Another retry can remove the name first.
            with suppress(FileNotFoundError):
                if os.path.samestat(info, name.lstat()):
                    if generated[1] == "tmp":
                        # Older versions used the general prefix. The file may be someone else's.
                        raise RegistrationConflict(
                            f'The file "{name.name}" next to the registration is a second link '
                            "to it, probably from an interrupted earlier run. Delete that file "
                            "and run the command again."
                        )
                    name.unlink()
    return read_limited(target, trusted=True)


def _publish(target, content):
    _check_destination(target)
    if os.path.lexists(target) and _existing(target, content) == content:
        # An administrator can own the directory. A complete registration needs no write access.
        return False
    with tempfile.NamedTemporaryFile(
        dir=target.parent, prefix=_TEMPORARY, delete_on_close=False
    ) as tmp:
        tmp.write(content)
        tmp.flush()
        os.fsync(tmp.fileno())
        try:
            if sys.platform == "linux":
                # RENAME_NOREPLACE publishes exactly one name even if the process stops here.
                import ctypes

                rename = ctypes.CDLL(None, use_errno=True).renameat2
                at_fdcwd, noreplace = -100, 1
                if rename(
                    at_fdcwd, os.fsencode(tmp.name), at_fdcwd, os.fsencode(target), noreplace
                ):
                    error = ctypes.get_errno()
                    if error not in (errno.EINVAL, errno.ENOSYS):
                        raise OSError(error, os.strerror(error))
                    # Network file systems can lack the flag.
                    os.link(tmp.name, target)
            else:
                os.link(tmp.name, target)
        except FileExistsError:
            if (existing := _existing(target, content)) != content:
                raise _conflict(existing, content) from None
            return False
    sync_directory(target.parent)
    return True


def activate(args):
    from .client import Client
    from .control import _credential
    from .integrity import _pins, fingerprint, names_file

    outputs = {args.host: args.output}
    for item in getattr(args, "also", None) or ():
        host, _, target = item.partition("=")
        if host not in ("claude", *hosts.HOSTS) or host in outputs:
            raise ValueError("Expected distinct hosts and destinations")
        outputs[host] = Path(target)
    destinations = {_identity(target.resolve()) for target in outputs.values()}
    if len(destinations) != len(outputs):
        raise ValueError("Expected distinct hosts and destinations")
    if "claude" not in outputs and (args.profile or args.tool):
        raise ValueError("Tool selection only applies to Claude Code")
    path = args.config.absolute()
    config = Config.load(path)
    reserved = [path, *config.files, *config.gateway_files]
    if destinations & {_identity(p.resolve()) for p in reserved}:
        raise RegistrationConflict(
            "The output path belongs to the device configuration or its state. "
            "Choose a dedicated settings file."
        )
    endpoint = config.endpoint
    if not endpoint or not endpoint.token_file:
        raise ValueError("Expected pinned endpoint and credential")
    client = Client(endpoint.url, _credential(endpoint.token_file), **endpoint.options({}))
    snapshot = client.sync(config, check_policy=True)
    policy = config.load_policy()
    if (
        policy.baseline
        and policy.baseline.installation
        and (
            not config.manifest or config.integrity_signer != policy.baseline.installation["signer"]
        )
    ):
        raise ValueError("Missing installation trust")
    planned = {}
    for host, target in outputs.items():
        _check_destination(target)
        data = fragment(
            config,
            path,
            host,
            args.tool if host == "claude" else [],
            args.profile if host == "claude" else None,
        )
        content = (json.dumps(data, indent=2) + "\n").encode()
        if os.path.lexists(target) and (existing := _existing(target, content)) != content:
            raise _conflict(existing, content)
        if not os.path.lexists(target):
            # Stop before the first of several registrations is published. Only a real file
            # shows whether an access list on Windows permits a new one.
            tempfile.TemporaryFile(dir=target.parent, prefix=_TEMPORARY).close()
        planned[str(target)] = content
    pending = 0
    if config.manifest:
        registered: set[str] = set()
        pins = _pins(config.manifest, config.integrity_signer, registered)
        if not names_file(pins, path) or names_file(registered, path):
            raise RegistrationConflict(
                "The signed installation does not pin this configuration path. Check --config."
            )
        for name, content in planned.items():
            if (config.integrity_signer and name not in registered) or pins.get(
                name
            ) != hashlib.sha256(content).hexdigest():
                raise RegistrationConflict(
                    "The signed installation approves a different registration. Check the output "
                    "path, tool profile and program path against the approved values."
                )
        for name, value in pins.items():
            if name in planned:
                continue
            # A signed sibling may still await its own activation. Runtime
            # verification continues to enforce the complete manifest.
            if name in registered and not os.path.lexists(name):
                pending += 1
                continue
            if fingerprint(Path(name)) != value:
                raise RegistrationConflict(
                    "Changed installation. A pinned file differs from its approved digest."
                )
    if (
        Config.load(path) != config
        or snapshot.policy != config.snapshot().policy
        or config.load_policy() != policy
    ):
        raise ValueError("Assignment changed")
    created = [_publish(Path(name), value) for name, value in planned.items()]
    return {"created": any(created), "revision": policy.revision, "pending_registrations": pending}


def login_sync(plan: Path):
    """Apply a locally distributed per-user plan after directory provisioning."""
    import tomllib

    plan = plan.absolute()
    data = tomllib.loads(read_limited(plan, 16384, trusted=True).decode())
    profile = data.pop("claude_profile", None)
    if profile is not None and profile not in PROFILES:
        raise ValueError("Invalid Claude profile")
    outputs = data.pop("registrations", None)
    if (
        data
        or not isinstance(outputs, dict)
        or not outputs
        or set(outputs) - {"claude", *hosts.HOSTS}
        or (profile and "claude" not in outputs)
    ):
        raise ValueError("Invalid login plan")
    targets = {}
    for host, name in outputs.items():
        if not isinstance(name, str) or not name or ".." in Path(name).parts:
            raise ValueError("Invalid dedicated destination")
        targets[host] = plan.parent / name
    if "claude" in targets and profile is None:
        profile = "minimal"
        print(
            f"{' and '.join(PROFILES[profile])} only. "
            'Set claude_profile = "standard" in the plan to include Write and Edit.',
            file=sys.stderr,
        )
    host = next(iter(targets))
    output = targets.pop(host)
    result = activate(
        argparse.Namespace(
            config=plan.parent / "device.toml",
            host=host,
            output=output,
            also=[f"{key}={value}" for key, value in targets.items()],
            profile=profile,
            tool=[],
        )
    )
    if result["pending_registrations"]:
        raise ValueError("Incomplete registration set")
    return result
