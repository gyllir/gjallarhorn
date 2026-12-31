# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Subcommands of operator tools that delete, reset or overwrite. Restrictive matches only."""

import re
from itertools import pairwise

# Tools, class, subcommand among the first operands and an option that has to be present.
# An empty subcommand stands for every call with an operand, None for any call.
_ROWS = (
    # Files, snapshots and backups
    ("rimraf del-cli", "file.remove", "", ""),
    ("borg borgmatic", "file.remove", "delete|prune", ""),
    ("kopia", "file.remove", "snapshot (?:delete|expire)", ""),
    ("duplicity", "file.remove", r"remove-[\w-]+", ""),
    ("duplicacy", "file.remove", "prune", ""),
    ("rdiff-backup", "file.remove", "", "--remove-older-than.*"),
    ("proxmox-backup-client", "file.remove", "forget|prune", ""),
    ("proxmox-backup-manager", "file.remove", "remove", ""),
    ("snapper wal-g barman velero", "file.remove", "delete", ""),
    ("pgbackrest", "file.remove", "stanza-delete|expire", ""),
    ("timeshift", "file.remove", None, "--(?:delete.*|restore)"),
    ("tmutil", "file.remove", "delete|deletelocalsnapshots|thinlocalsnapshots", ""),
    ("zfs", "file.remove", "rollback", ""),
    ("gpg", "file.remove", "", "--delete-secret-.*"),
    # Databases
    ("mysqladmin", "database.drop", "drop", ""),
    ("pg_dropcluster", "database.drop", "", ""),
    ("pg_restore", "database.drop", "", "--clean|-c"),
    ("mongorestore", "database.drop", None, "--drop"),
    ("dotnet dotnet-ef diesel sqlx", "database.drop", "database (?:drop|reset)", ""),
    ("mix", "database.drop", r"ecto\.(?:drop|reset)", ""),
    ("flyway", "database.drop", "clean", ""),
    ("mvn mvnw gradle gradlew", "database.drop", "flyway:?[cC]lean", ""),
    ("liquibase", "database.drop", "drop-?[aA]ll", ""),
    ("goose", "database.drop", "reset|down-to", ""),
    ("migrate", "database.drop", "drop|down", ""),
    ("dbmate", "database.drop", "drop", ""),
    ("atlas", "database.drop", "schema clean", ""),
    ("flask", "database.drop", "db downgrade", ""),
    ("manage.py", "database.drop", r"flush|reset_db|migrate \S+ zero", ""),
    ("knex", "database.drop", "migrate:rollback", "--all"),
    # Cloud accounts and object storage
    ("hcloud", "cloud.delete", "delete|rebuild", ""),
    ("doctl linode-cli vultr-cli openstack neon neonctl", "cloud.delete", "delete", ""),
    ("pscale eksctl kops glab wrangler supabase infisical", "cloud.delete", "delete", ""),
    ("scw", "cloud.delete", "delete|terminate", ""),
    ("fly flyctl turso", "cloud.delete", "destroy", ""),
    ("heroku", "cloud.delete", r"[\w:]+:(?:destroy|reset)", ""),
    ("vercel", "cloud.delete", "remove|rm", ""),
    ("netlify firebase firebase-tools", "cloud.delete", r"[\w:]+:(?:delete|remove)", ""),
    ("gcloud", "cloud.delete", "rm|destroy", ""),
    ("az", "cloud.delete", "purge|storage remove", ""),
    ("gsutil", "cloud.delete", "rm|rb", ""),
    ("gsutil", "cloud.delete", "rsync", "-[a-zA-Z]*d[a-zA-Z]*"),
    ("bq", "cloud.delete", "rm", ""),
    ("azcopy", "cloud.delete", "remove|rm", ""),
    ("azcopy", "cloud.delete", "sync", "--delete-destination=(?:true|prompt)"),
    ("mc s3cmd s5cmd", "cloud.delete", "rm|rb|del", ""),
    ("mc", "cloud.delete", "mirror", "--remove"),
    ("rclone", "cloud.delete", "sync|purge|delete|deletefile|rmdirs", ""),
    ("vault", "cloud.delete", "delete|destroy|(?:secrets|auth) disable", ""),
    # Managed infrastructure
    ("pulumi", "infra.destroy", "destroy|stack rm|state delete", ""),
    ("terraform tofu", "infra.destroy", "state (?:rm|push)|workspace delete", ""),
    ("terragrunt cdk aws-cdk", "infra.destroy", "destroy", ""),
    ("sam", "infra.destroy", "delete", ""),
    ("serverless sls sst", "infra.destroy", "remove", ""),
    ("kubeadm", "infra.destroy", "reset", ""),
    ("qm pct", "infra.destroy", "rollback|delsnapshot", ""),
    ("pvesh", "infra.destroy", "delete", ""),
    ("pvesm", "infra.destroy", "free", ""),
    # Clusters
    ("helmfile", "helm.uninstall", "destroy|delete", ""),
    ("argocd", "cluster.workload", "(?:app|appset|cluster) (?:delete|rm)", ""),
    ("flux", "cluster.workload", "delete|uninstall", ""),
    # Storage devices
    ("mke2fs blkdiscard lvremove vgremove pvremove lvreduce", "disk.format", "", ""),
    ("sgdisk", "disk.format", "", "-[Zzdo].*|--(?:zap|delete|clear).*"),
    ("parted", "disk.format", "mklabel|mktable|rm", ""),
    ("nvme", "disk.format", "format|sanitize", ""),
    ("hdparm", "disk.format", "", "--security-erase.*"),
    ("badblocks", "disk.format", "", "-[a-z]*w[a-z]*"),
    ("lvresize", "disk.format", "", r"-[Ll] ?-?\d.*|--(?:size|extents)[= ]-?\d.*"),
    ("pvcreate", "disk.format", "", "-[a-z]*f[a-z]*|--force"),
    ("zpool", "disk.format", "create|labelclear", ""),
    ("btrfs", "disk.format", "sub[a-z]* del[a-z]*", ""),
    ("mdadm", "disk.format", "", "--create|-C|--zero-superblock"),
    ("cryptsetup", "disk.format", "luksFormat|luksErase|erase|luksKillSlot|luksRemoveKey", ""),
    ("ceph", "disk.format", "pool (?:delete|rm)|osd (?:purge|destroy)", ""),
    ("rbd", "disk.format", "rm|remove", ""),
    ("ceph-volume", "disk.format", "zap", ""),
    ("asr", "disk.format", "", "--erase"),
    ("bmaptool", "disk.write", "copy", ""),
    # Accounts and packet filter
    ("gpasswd", "account.modify", "", ""),
    ("chpasswd", "account.modify", None, ""),
    ("ufw", "firewall.clear", "reset", ""),
)
_TOOLS = {tool for tools, *_ in _ROWS for tool in tools.split()} | {"fdisk", "sfdisk"}
# These start a tool of the project, so its name follows somewhere in the arguments.
_STARTERS = frozenset(
    [
        "npx",
        "bunx",
        "pnpx",
        "npm",
        "pnpm",
        "yarn",
        "bun",
        "uvx",
        "pipx",
        "bundle",
        "php",
        "sail",
        "rails",
        "rake",
        "python",
        "python3",
    ]
)
_RUNS = {
    "npm": {"exec", "x", "run", "run-script"},
    "pnpm": {"dlx", "exec", "run"},
    "yarn": {"dlx", "exec", "run"},
    "bun": {"x", "run"},
    "pipx": {"run"},
    "bundle": {"exec"},
}
_STARTER_VALUES = frozenset(
    [
        *("-p", "--package", "-w", "--workspace", "--prefix", "--filter", "-C", "--dir"),
        *("--cwd", "--from", "--with", "--python", "-W", "-X"),
    ]
)
_TASK_TOOLS = _STARTERS | {"artisan", "console", "sequelize", "sequelize-cli", "typeorm"}
_TASK = re.compile(
    r"(?:\w+:)*(?:db|database|schema):(?:drop|reset|wipe|purge)(?::\w+)*"
    r"|db:(?:schema:load|migrate:(?:reset|undo:all))|migrate:(?:fresh|reset|refresh)"
)
_DELETE_REQUEST = re.compile(r"(?:-[a-zA-Z]*X|--(?:request|method))[ =]?DELETE", re.IGNORECASE)
_REQUEST_VALUE = re.compile(
    r"-[aBfgGIiJjkLlMNnOpqRSsvVZ0-9#:]*[AbCcDdEeFHKmoPQrtTuUwxXyYz]|--(?:output|header|user|user-agent|cookie|cookie-jar|form"
    r"|upload-file|write-out|referer|proxy|cert|key|cacert|config|dump-header|resolve|json"
    r"|connect-to|data(?:-[a-z]+)?)"
)
_HOST = re.compile(r"\w+://|(?:localhost|[\w-]+(?:[.][\w-]+)+)(?::\d+)?(?:[/?]|$)")
_LOCAL = re.compile(
    r"(?:https?://)?(?:localhost|127(?:[.]\d+){3}|0[.]0[.]0[.]0|\[::1\])(?::[\w${}]+)?(?:[/?]|$)"
)


def _asks_only(args: list[str]) -> bool:
    """Help or a dry run. A word before it could take it as its value."""
    return any(
        word in {"--help", "--dry-run", "--dryrun"}
        and (not i or re.fullmatch(r"[^-].*|-[vqyf]+|--(?:yes|force|verbose|quiet)", args[i - 1]))
        for i, word in enumerate(args)
    )


def _started(tool: str, args: list[str]) -> tuple[str, list[str]]:
    """The program that a starter runs and its arguments. Names of packages do not count."""
    words = _RUNS.get(tool)
    i = 0
    while i < len(args):
        word = args[i]
        if tool.startswith("python") and word == "-m":
            words = None
        elif word.startswith("-"):
            i += word in _STARTER_VALUES and (tool, word) != ("pnpm", "-w")
        elif words and word in words:
            words = None
        elif words and tool not in {"yarn", "pnpm", "bun"}:
            break
        else:
            return word.rsplit("/", 1)[-1].partition("@")[0], args[i + 1 :]
        i += 1
    return "", []


def _sends_delete(tool: str, args: list[str]) -> bool:
    if tool in {"xh", "http", "https"}:
        sends = "DELETE" in args[:4]
    elif tool == "curl" or (tool in {"gh", "glab"} and "api" in args[:3]):
        sends = bool(_DELETE_REQUEST.search(" ".join(args)))
    else:
        return False
    targets = [
        word.removeprefix("--url=")
        for before, word in pairwise(["", *args])
        if not _REQUEST_VALUE.fullmatch(before)
    ]
    local = [bool(_LOCAL.match(w)) for w in targets if _HOST.match(w)]
    return sends and not (local and all(local))


def destroys(tool: str, args: list[str], literal: bool) -> list[str]:
    """Classes of a deleting subcommand. `literal`: no word can hide another option."""
    if literal and _asks_only(args):
        return []
    if tool in _TASK_TOOLS and any(_TASK.fullmatch(w) for w in args):
        return ["database.drop"]
    if tool in _STARTERS:
        name, rest = _started(tool, args)
        return destroys(name, rest, literal) if name in _TOOLS else []
    if _sends_delete(tool, args):
        return ["cloud.delete"]
    if tool not in _TOOLS:
        return []
    operands = [w for w in args if not w.startswith("-")]
    if tool in {"fdisk", "sfdisk"}:
        reads = r"-[a-zA-Z]*[ldJsV].*|--(?:list|dump|json|show|verify|version).*"
        return ["disk.format"] if operands and not re.match(reads, args[0]) else []
    written = [*args, *map(" ".join, pairwise(args))]
    # Options with a value leave extra operands before the subcommand.
    leading = " ".join(operands[:6])
    return [
        name
        for tools, name, verbs, option in _ROWS
        if tool in tools.split()
        and (verbs is None or operands)
        and (not verbs or re.search(rf"(?:^|\s)(?:{verbs})(?:\s|$)", leading))
        and (not option or any(re.fullmatch(option, w) for w in written))
    ]
