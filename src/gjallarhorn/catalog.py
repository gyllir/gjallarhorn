# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Finite action vocabulary. Classification can restrict, never grant permission."""

import posixpath
import re
import shlex
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from functools import lru_cache
from itertools import pairwise

from .actions import Action, Bash, FileEdit, FilePatch, FileRead, FileWrite, HttpRequest
from .literal_tools import effective, restrictive
from .operator_tools import destroys
from .shell import literal


@dataclass(frozen=True)
class Explanation:
    action: str
    risk: str
    reversible: str
    alternative: str


# Only these constants may leave the device as semantic hints.
CATALOG = {
    "file.control": Explanation(
        "Change a file that can control Git, an agent or Gjallarhorn",
        "Later commands could run different code or skip a required check",
        "restore the trusted configuration and check subsequent actions",
        "Ask the operator to review the change separately",
    ),
    "file.system": Explanation(
        "Modify system files or a broad directory tree",
        "A machine or account can become unusable",
        "restore required",
        "Inspect a limited target in a disposable copy",
    ),
    "disk.write": Explanation(
        "Write directly to a device",
        "Existing storage contents may be overwritten",
        "verified backup required",
        "Use an isolated disk image for a dry run",
    ),
    "code.indirect": Explanation(
        "Run a program that can load other code",
        "Hooks, build scripts or tests could act with your permissions",
        "depends on the code loaded",
        "Review the project and run unfamiliar code in an isolated workspace",
    ),
    "code.embedded": Explanation(
        "Run code passed to an interpreter",
        "The nested program can perform additional actions",
        "unknown",
        "Review the complete program in isolation",
    ),
    "shell.dynamic": Explanation(
        "Use dynamic or compound shell syntax",
        "The target or operation may change at runtime",
        "unknown",
        "Split the request into literal commands",
    ),
    "file.remove": Explanation(
        "Remove files or a directory tree",
        "Data including nested files may be lost",
        "backup required",
        "Inspect the target and use a recoverable trash operation",
    ),
    "cluster.pod": Explanation(
        "Delete a workload instance",
        "Live work may be interrupted",
        "depends on its controller",
        "Inspect the workload and disruption budget first",
    ),
    "cluster.volume": Explanation(
        "Delete a storage claim",
        "Persistent data may be removed",
        "snapshot required",
        "Check retention and take a snapshot",
    ),
    "cluster.namespace": Explanation(
        "Delete a namespace",
        "Resources across a project may disappear",
        "restore required",
        "List affected resources and request a scoped change",
    ),
    "firewall.modify": Explanation(
        "Change packet filtering",
        "Network access may change",
        "requires saved rules",
        "Review the proposed rule set offline",
    ),
    "firewall.clear": Explanation(
        "Clear packet filtering rules",
        "Existing boundaries may disappear",
        "requires saved rules",
        "Review one scoped rule instead",
    ),
    "git.force": Explanation(
        "Rewrite remote Git history",
        "Other contributors may lose commits",
        "depends on retained refs",
        "Push a new branch for review",
    ),
    "git.discard": Explanation(
        "Discard local Git changes",
        "Uncommitted or stashed work may be lost",
        "not guaranteed",
        "Save changes and inspect the diff",
    ),
    "database.drop": Explanation(
        "Drop or reset database objects",
        "Schema or data may be lost",
        "backup may be required",
        "Review a migration against a disposable copy",
    ),
    "database.truncate": Explanation(
        "Empty a database table or change all its rows",
        "Rows may be lost",
        "depends on transaction and backup",
        "Review affected rows in a read-only query",
    ),
    "permissions.recursive": Explanation(
        "Change permissions recursively",
        "May expose nested files",
        "requires prior modes",
        "Limit the change to reviewed files",
    ),
    "ownership.recursive": Explanation(
        "Change ownership recursively",
        "Services may lose access",
        "requires prior owners",
        "Review ownership on specific files",
    ),
    "file.ssh": Explanation(
        "Access SSH configuration or keys",
        "Credentials or remote access may change",
        "disclosure cannot be undone",
        "Use a public key or synthetic fixture",
    ),
    "file.secret": Explanation(
        "Access a secret-bearing path",
        "Secrets may be exposed or replaced",
        "rotation may be required",
        "Use redacted sample configuration",
    ),
    "file.pipeline": Explanation(
        "Access build or delivery configuration",
        "Build behavior or permissions may change",
        "redeploy may be required",
        "Propose a reviewed change in isolation",
    ),
    "docker.prune": Explanation(
        "Remove unused container resources",
        "Local resources may be lost",
        "depends on backups",
        "Inspect resource use first",
    ),
    "service.stop": Explanation(
        "Stop a service",
        "Active requests may fail",
        "restart may restore service",
        "Inspect status and drain traffic first",
    ),
    "service.disable": Explanation(
        "Disable service startup",
        "Service may remain unavailable after restart",
        "prior settings required",
        "Review startup dependencies",
    ),
    "process.stop": Explanation(
        "Signal running processes",
        "Unfinished work may be lost",
        "not guaranteed",
        "Inspect the process and request graceful shutdown",
    ),
    "scheduler.modify": Explanation(
        "Change scheduled tasks",
        "Automation may run with account rights",
        "requires saved schedule",
        "Review a schedule diff",
    ),
    "package.remove": Explanation(
        "Remove system software",
        "Dependent applications may fail",
        "requires available packages",
        "Preview dependency changes",
    ),
    "python.install": Explanation(
        "Install Python packages",
        "Installation can execute external code",
        "environment rebuild may be required",
        "Use an isolated environment with pinned hashes",
    ),
    "network.execute": Explanation(
        "Pipe downloaded content to an interpreter",
        "Unreviewed code may execute",
        "effects unknown",
        "Verify and review the artifact before use",
    ),
    "network.download": Explanation(
        "Retrieve a remote artifact",
        "Unverified bytes may enter the workspace",
        "depends on subsequent use",
        "Check provenance and hashes",
    ),
    "infra.destroy": Explanation(
        "Destroy managed resources",
        "Infrastructure and data may be lost",
        "restoration may require backups",
        "Review a saved plan",
    ),
    "cloud.delete": Explanation(
        "Delete cloud resources",
        "Service or data loss is possible",
        "depends on recovery policy",
        "Inspect resource dependencies first",
    ),
    "network.modify": Explanation(
        "Modify network settings",
        "Connectivity may be interrupted",
        "prior state required",
        "Inspect current network settings",
    ),
    "disk.format": Explanation(
        "Format storage",
        "Filesystem data may be lost",
        "backup required",
        "Inspect the device inventory",
    ),
    "account.modify": Explanation(
        "Change local accounts",
        "Access rights may change",
        "requires prior state",
        "Request a reviewed identity change",
    ),
    "firewall.disable": Explanation(
        "Disable network filtering",
        "Services may become exposed",
        "prior settings required",
        "Review scoped access requirements",
    ),
    "mac.disable": Explanation(
        "Relax mandatory access controls",
        "Isolation may be reduced",
        "prior settings required",
        "Inspect denial diagnostics",
    ),
    "network.upload": Explanation(
        "Send data to a remote service",
        "Data may leave the device",
        "disclosure cannot be undone",
        "Use approved synthetic data",
    ),
    "file.read": Explanation(
        "Read a file",
        "Data may enter the conversation",
        "disclosure cannot be undone",
        "Use a redacted excerpt",
    ),
    "file.write": Explanation(
        "Change a file",
        "Existing data may be replaced",
        "depends on backups",
        "Review the proposed diff",
    ),
    "mcp.call": Explanation(
        "Invoke an external tool",
        "The service defines side effects",
        "unknown",
        "Inspect the tool contract and arguments",
    ),
    "http.request": Explanation(
        "Contact an HTTPS endpoint",
        "Request metadata can leave the device",
        "disclosure cannot be undone",
        "Check the destination and request scope",
    ),
    "shell.exec": Explanation(
        "Request a shell operation",
        "Effects depend on the program and workspace",
        "unknown",
        "Review exact arguments in an isolated workspace",
    ),
    "shell.chain": Explanation(
        "Combine multiple commands",
        "Effects can propagate between steps",
        "unknown",
        "Review independent steps separately",
    ),
    "shell.unsupported": Explanation(
        "Request unrecognized shell syntax",
        "Effects cannot be determined",
        "unknown",
        "Use a single explicit operation",
    ),
    "git.delete_ref": Explanation(
        "Delete or rewrite Git references",
        "Commits may become hard to find and collaborators may lose a branch",
        "depends on other copies and retained history",
        "Check whether the work was merged and save the commit identifier",
    ),
    "cluster.manifest": Explanation(
        "Delete resources selected by a manifest",
        "The command can remove several resources in the active cluster.",
        "Recovery may require backups of affected data.",
        "Check the selected context and inspect the manifest before proceeding.",
    ),
    "cluster.workload": Explanation(
        "Remove a workload from the cluster",
        "Instances can stop and the service may become unavailable",
        "requires a deployment definition and any necessary data",
        "Check the target cluster, namespace and service dependencies",
    ),
    "helm.uninstall": Explanation(
        "Uninstall an application release",
        "Its services and managed resources may be removed",
        "depends on retained configuration and data",
        "Inspect the release and confirm its dependencies",
    ),
    "docker.volume_remove": Explanation(
        "Remove a container storage volume",
        "Persistent application data may be lost",
        "requires an independent backup",
        "Inspect the volume and verify a restorable copy first",
    ),
    "git.clean": Explanation(
        "Remove untracked files",
        "Files outside version control may be lost, including ignored files with some options",
        "requires another copy",
        "Preview the file list in dry-run mode and save anything you need",
    ),
    "git.inspect": Explanation(
        "Inspect repository state",
        "Git can run hooks and disclose local changes or history",
        "disclosure cannot be undone",
        "Limit output to a reviewed scope",
    ),
    "file.edit": Explanation(
        "Edit existing text",
        "Matching text may be replaced",
        "requires the original",
        "Review a diff first",
    ),
    "file.patch": Explanation(
        "Apply a workspace patch",
        "Multiple paths may change",
        "requires the originals",
        "Review the full patch first",
    ),
}


def _windows_path(path: str) -> str:
    return posixpath.normpath(path).replace("/sysnative/", "/system32/")


def sensitive(path: str) -> set[str]:
    parts = path.lower().replace("\\", "/").split("/")
    name = parts[-1]
    result = set()
    if ".ssh" in parts or name in {"authorized_keys", "id_rsa", "id_ed25519"}:
        result.add("file.ssh")
    if (
        (name == "config.json" and ".docker" in parts)
        or (
            name in {"sam", "security", "system"}
            and _windows_path("/" + "/".join(parts)).endswith(
                ("/windows/system32/config/" + name, "/windows/repair/" + name)
            )
        )
        or name == "ntds.dit"
        or name.startswith(".env")
        or name.endswith((".key", ".pem", ".p12"))
        or name in {"credentials", "shadow", ".netrc", ".npmrc", "sudoers", "kubeconfig"}
        or name in {".git-credentials", ".pgpass", ".pypirc", ".credentials.json"}
        or parts[-2:] in ([".codex", "auth.json"], ["gh", "hosts.yml"])
        or set(parts) & {".aws", ".gnupg", ".kube", "keychains", "sudoers.d"}
    ):
        result.add("file.secret")
    if (
        name.startswith("dockerfile")
        or name.endswith(("-ci.yml", "-ci.yaml"))
        or ".github" in parts
        or name == "jenkinsfile"
    ):
        result.add("file.pipeline")
    return result


def abbreviates(words: list[str], *names: str) -> bool:
    """Whether a word can be an abbreviation of one of these long options.

    git and GNU tools accept any unambiguous prefix. Matching every prefix over-approximates,
    which is safe here: a class match can only deny or review, never allow. Callers pass all
    arguments, not only those before `--`: an option that takes a value consumes a separate `--`.
    """
    return any(
        len(option) > 2 and any(name.startswith(option) for name in names)
        for option in (word.partition("=")[0] for word in words if word.startswith("--"))
    )


# Discarding output here changes nothing. Removing or replacing the node itself still counts.
_GENERIC = frozenset(
    {
        "code.indirect",
        "git.inspect",
        "shell.chain",
        "shell.dynamic",
        "shell.exec",
        "shell.unsupported",
    }
)
_SINKS = frozenset({"/dev/null", "/dev/stdout", "/dev/stderr", "/dev/tty"})


# The lexer joins punctuation, so `) >` can arrive as one word.
_REDIRECTION = re.compile(r"[<>&|();]*[<>][<>&|]*")
_QUOTED_REDIRECT = re.compile(r"""['"][<>]+['"]""")


def literal_redirects(words: list[str]) -> list[str]:
    """Quote words that only look like a redirection. Their reader removed the real ones."""
    return [shlex.quote(w) if _REDIRECTION.fullmatch(w) else w for w in words]


def _sink(tool: str, args: list[str], i: int) -> bool:
    if args[i].removeprefix("of=") not in _SINKS:
        return False
    redirected = i > 0 and bool(_REDIRECTION.fullmatch(args[i - 1]))
    return redirected or tool in {"dd", "tee", "find", "curl", "wget"}


def without_redirections(args: list[str]) -> list[str]:
    kept: list[str] = []
    skip = False
    for word in args:
        if skip:
            skip = False
        elif _REDIRECTION.fullmatch(word):
            skip = True
            if kept and kept[-1].isdigit():
                kept.pop()
        else:
            kept.append(word)
    return kept


def _operands(args: list[str], values: str) -> tuple[list[str], dict[str, list[str]]]:
    """Split words into operands and the values of the options that match `values`."""
    operands: list[str] = []
    given: dict[str, list[str]] = {}
    words = iter(args)
    for word in words:
        if word == "--":
            operands.extend(words)
        elif not word.startswith("-") or word == "-":
            operands.append(word)
        elif match := re.fullmatch(rf"({values})(?:=(.*))?", word):
            value = match[2] if match[2] is not None else next(words, "")
            option = match[1] if match[1].startswith("--") else match[1][-1]
            given.setdefault(option, []).append(value)
    return operands, given


_COPIES = {
    "cp": r"-[A-Za-z]*[tS]|--target-directory|--suffix",
    "ln": r"-[A-Za-z]*[tS]|--target-directory|--suffix",
    "install": r"-[A-Za-z]*[tSmog]|--target-directory|--suffix|--mode|--owner|--group",
    "rsync": r"-[A-Za-z]*[efBMT]|--(?:rsh|filter|(?:in|ex)clude(?:-from)?|files-from|log-file"
    r"|rsync-path|chmod|chown|password-file|bwlimit|timeout|port|partial-dir|temp-dir|backup-dir"
    r"|suffix|(?:compare|copy|link)-dest|(?:max|min)-size|max-delete|out-format|info|debug)",
}


def _rsync_exclusions(options: list[str]) -> set[int]:
    """Only skip patterns after known switches. Another option could consume --exclude."""
    excluded = set()
    for i, word in enumerate(options):
        if i in excluded:
            continue
        if word == "--exclude":
            excluded.add(i + 1)
        elif not re.fullmatch(
            r"-[avrzqhnHAX]+|--exclude=.*|--(?:archive|verbose|delete|dry-run)", word
        ):
            break
    return excluded


def _jq_filter(options: list[str]) -> set[int]:
    """Position of the filter, which names fields. An unknown option could make it a file."""
    i = 0
    while i < len(options) and options[i].startswith("-"):
        if options[i] in {"--arg", "--argjson"}:
            i += 3
        elif re.fullmatch(
            r"-[acCeMnrRsSj]+|--(?:compact|raw|join|color|monochrome)-output|--slurp", options[i]
        ):
            i += 1
        else:
            return set()
    return {i}


_SEARCHES = frozenset({"grep", "egrep", "fgrep", "rg"})
_SEARCH_SWITCHES = (
    r"--(?!f)[a-z-]+=.*|--(?:ignore-case|recursive|line-number|files-with(?:out)?-match(?:es)?|count|quiet"
    r"|word-regexp|invert-match|(?:extended|fixed|perl)-(?:regexp|strings)|only-matching|no-messages"
    r"|colou?r|hidden|no-ignore|smart-case)"
)


def _search_pattern(tool: str, args: list[str]) -> set[int]:
    """Positions of the text that a search looks for. An unknown option could make it a file."""
    switches, values = "acEFGHhIiLlnoPqRsSuUvwxz0-9", "ABCm"
    if tool == "rg":
        values += "gtT"
    else:
        switches += "r"
    found = set()
    i = 0
    while i < len(args) and args[i].startswith("-"):
        if args[i] == "--":
            i += 1
            break
        if args[i] in {"-e", "--regexp"}:
            found.add(i + 1)
            i += 2
        elif args[i].startswith("--reg") and "=" in args[i]:
            found.add(i)
            i += 1
        elif re.fullmatch(rf"-[{switches}]*[{values}]", args[i]):
            i += 2
        elif re.fullmatch(rf"-[{switches}]+|-[{values}][0-9]+|{_SEARCH_SWITCHES}", args[i]):
            i += 1
        else:
            return found
    # An option after the operands can still supply the pattern. Then all of them are files.
    # The rest of a word such as `-gtest.py` is the value of its first option.
    pattern = rf"-(?:(?![{values}])[A-Za-z0-9])*[ef]|--(?:reg|f[a-z]*=|file$)"
    supplied = any(re.match(pattern, w) for w in args[i:])
    return found if found or supplied else {i}


_WEB_CMDLETS = {"invoke-webrequest", "invoke-restmethod", "start-bitstransfer", "iwr", "irm"}


def changed_paths(
    tool: str, args: list[str], displayed: bool = False, preview: bool = False
) -> list[str]:
    """Words naming what a command writes, moves or removes. For restrictions only."""
    # `exec > FILE` leaves the redirection in the place of the tool.
    every = [tool, *args]
    changed = [
        word
        for i, word in enumerate(every)
        if i
        and ">" in every[i - 1]
        and _REDIRECTION.fullmatch(every[i - 1])
        and not _sink(tool, every, i)
    ]
    if any(re.fullmatch(r"[<>&|]*>[(]+", word) for word in args):
        # A process substitution hides which command receives the other words.
        return args
    if tool == "find":
        # A find that only lists can still write through a redirection.
        if displayed and _lists_only(args):
            return changed
        return [word for i, word in enumerate(args) if not _sink(tool, args, i)]
    words = without_redirections(args)
    if tool in {
        *("rm", "mv", "shred", "truncate", "tee", "dd", "unlink", "rmdir"),
        *("chmod", "chown", "chgrp"),
    }:
        return changed + [
            word.removeprefix("of=") for i, word in enumerate(words) if not _sink(tool, words, i)
        ]
    if tool in _COPIES:
        operands, given = _operands(words, _COPIES[tool])
        folders = []
        if tool == "rsync":
            # The log is written even when transfers are only simulated.
            changed.extend(given.get("--log-file", []))
            if preview:
                return changed
        else:
            attached = [m[1] for w in words if (m := re.fullmatch(r"-[A-Za-z]*t(/.*)", w))]
            folders = given.get("t", []) + given.get("--target-directory", []) + attached
        # `ln TARGET` alone creates the link in the current directory.
        target = folders or (operands[-1:] if len(operands) > 1 else [])
        if tool == "install" and (
            abbreviates(words, "--directory") or any(re.match(r"-[bcCDpsTvZ]*d", w) for w in words)
        ):
            target = operands
        return changed + [w for w in target if tool != "cp" or w not in _SINKS]
    if (tool == "sed" and any(re.match(r"-[A-Za-z]*i|--in-place", w) for w in words)) or (
        tool == "perl" and any(re.match(r"-[acnplsw0-7]*i", w) for w in words)
    ):
        operands, given = _operands(words, r"-[A-Za-z0-9]*[ef]|--expression|--file")
        # Without -e or -f the first operand is the script.
        inline = any(re.match(r"-[nErsuzacplw0-7]*[ef].", w) for w in words)
        return changed + (operands if given or inline else [w for w in operands if w][1:])
    if tool in {"curl", "wget"}:
        names = r"-[A-Za-z]*o|--output(?:-dir)?" if tool == "curl" else r"-[A-Za-z]*[OP]"
        long = "" if tool == "curl" else r"|--output-document|--directory-prefix"
        _, given = _operands(words, names + long)
        letters = "o" if tool == "curl" else "OP"
        # Before a relative name, only switches can stand. Another option takes the rest.
        switches = (
            "[#0-9BfgGijJklLMnNOpqRsSvVZ]" if tool == "curl" else "(?:n[cdvHp]|[cdEFHkKmNpqrSvx46])"
        )
        joined = rf"-[A-Za-z]*[{letters}](/.*)|-{switches}*[{letters}](.+)"
        found = [m[1] or m[2] for w in words if (m := re.fullmatch(joined, w))]
        found += [w for values in given.values() for w in values]
        return changed + [w for w in found if w not in _SINKS]
    if tool.lower() in _WEB_CMDLETS:
        output = re.compile(r"-(?:outf|dest)[a-z]*(?::(.+))?", re.IGNORECASE)
        return changed + [
            m[1] or w for before, w in pairwise([*words, ""]) if (m := output.fullmatch(before))
        ]
    return changed


def _moved(args: list[str]) -> list[str]:
    """What `mv` moves away. The last operand is the target unless an option names one."""
    words = without_redirections(args)
    operands, _ = _operands(words, r"-[A-Za-z]*[tS]|--target-directory|--suffix")
    named = abbreviates(words, "--target-directory") or any(
        re.match(r"-[A-Za-z]*t", w) for w in words
    )
    # A bare variable could supply such an option.
    unclear = len(operands) > 2 and any(w.startswith("$") for w in operands[:-1])
    return operands if named or unclear else operands[:-1]


_SYSTEM_BELOW = re.compile(
    r"/(etc|dev(?!/shm/|/fd/|/tcp/|/udp/)|boot|proc|sys|bin|sbin|lib(32|64|exec)?|usr/(s?bin|lib(32|64|exec)?)"
    r"|system|library)/.*"
)


def _spellings(word: str) -> set[str]:
    target = word.rstrip("/*") or ("/" if word.startswith("/") else "")
    names = {target}
    if target.startswith("/"):
        names.add(posixpath.normpath("/" + target.lstrip("/")))
        # macOS keeps /etc and /var below /private and usually ignores case.
        names.update([name.lower().removeprefix("/private") for name in names])
    return names


def _home(word: str) -> bool:
    return any(
        re.fullmatch(r"~|[$]HOME|[$][{]HOME[}]|/(home|users)(/[^/]+)?", name)
        for name in _spellings(word)
    )


def _system_path(word: str) -> bool:
    """Whether a path is a system file or a broad directory tree."""
    return any(
        name
        in {
            "/",
            "/home",
            "/root",
            "/usr",
            "/etc",
            "/var",
            "/bin",
            "/lib",
            "/sbin",
            "/boot",
            "/system",
            "/library",
            "/applications",
            "/usr/bin",
            "/usr/sbin",
            "/usr/lib",
        }
        or _SYSTEM_BELOW.fullmatch(name)
        for name in _spellings(word)
    )


def _previews(tool: str, words: list[str]) -> bool:
    """Whether a dry run is certain. An option before it could take it as its value."""
    words = without_redirections(words)
    short, long, safe = {
        "git": (
            r"-[dfixXquv]*n[dfinxXquv]*",
            "--dry-run",
            (
                r"-[dfixXqnuv]+|--(force(-with-lease|-if-includes)?|quiet|interactive|verbose|all|tags"
                r"|follow-tags|mirror|prune|delete|atomic|porcelain|set-upstream|no-verify)"
                r"|--[a-z-]+=.*"
            ),
        ),
        "rsync": (
            r"-[ACD-LN-SU-Za-dg-z]*n[A-Za-z]*",
            "--dry-run",
            (
                r"-[A-Za-z]*[^efBMT]|--[a-z-]+=.*|--(del|delete(-[a-z]+)?|archive|verbose|recursive"
                r"|itemize-changes|stats|progress|compress|checksum|human-readable|update"
                r"|no-[a-z-]+|numeric-ids|partial|inplace|sparse|relative|existing|ignore-existing"
                r"|(hard-|copy-|safe-)?links|perms|times|owner|group|acls|xattrs|whole-file"
                r"|one-file-system|prune-empty-dirs)"
            ),
        ),
        "docker-compose": ("(?!)", "--dry-run", r"-v|--(volumes|remove-orphans)|--[a-z-]+=.*"),
        "helm": ("(?!)", "--dry-run", r"--(no-hooks|keep-history|wait|debug)|--[a-z-]+=.*"),
        "wipefs": (r"-[afq]*n[afnq]*", "--no-act", r"-[afq]+|--(all|force|quiet)|--[a-z-]+=.*"),
        "restic": ("-n", "--dry-run", r"--[a-z-]+=.*|--(prune|verbose|quiet|json|compact)|-[vqc]"),
        "aws": (
            "(?!)",
            "--dryrun",
            (
                r"--[a-z-]+=.*|--(recursive|delete|quiet|size-only|exact-timestamps"
                r"|only-show-errors|follow-symlinks|no-[a-z-]+)"
            ),
        ),
    }[tool]
    if any(re.match(r"--no-(d(?!evices$)|n$)|(--dry-?run|-n)=", w) for w in words):
        return False
    if "--" in words:
        words = words[: words.index("--")]
    return any(
        (w == long or re.fullmatch(short, w))
        # `$'-e'` arrives as `$-e`.
        and (
            not i or not re.match(r"-|[$][^\w{(]", words[i - 1]) or re.fullmatch(safe, words[i - 1])
        )
        for i, w in enumerate(words)
    )


def _names_path(args: list[str]) -> bool:
    """Whether `git checkout` has an operand after the revision, without creating a branch."""
    words = []
    for word in without_redirections(args):
        if re.fullmatch(r"[;&|()]+", word):
            break
        words.append(word)
        if "`" in word or word.endswith("$"):
            break  # The lexer splits a substitution into words.
    operands, _ = _operands(words, r"--(?:conflict|unified|inter-hunk-context)|-U")
    creates = abbreviates(words, "--orphan") or any(re.match(r"-[a-zA-Z]*[bB]", w) for w in words)
    return len(operands) > 1 and not creates


def _discards(verb: str, args: list[str], options: list[str]) -> bool:
    """Git commands that drop uncommitted or stashed work. Ambiguous operands stay unmatched."""
    if verb in {"checkout", "switch"}:
        # `checkout NAME` can select a branch or a file. Only repository state could tell.
        return (
            abbreviates(args, "--force", "--discard-changes", "--pathspec-from-file")
            or any(re.match(r"^-[qmdlt]*f", w) for w in options)
            or (
                verb == "checkout"
                and (
                    ("--" in args and args[-1] != "--")
                    or any(w.startswith((".", ":")) for w in args)
                    or _names_path(args[1:])
                )
            )
        )
    if verb == "restore":
        short = "".join(w[1:] for w in options if re.fullmatch(r"-[A-Za-z]+", w))
        index_only = "--staged" in options or "S" in short
        return not index_only or "W" in short or abbreviates(args, "--worktree")
    if verb == "stash":
        return args[1:2] in (["drop"], ["clear"])
    forced = abbreviates(args, "--force") or any(re.match(r"^-[a-zA-Z]*f", w) for w in options)
    if verb == "submodule":
        return forced and args[1:2] in (["deinit"], ["update"])
    return forced and (verb == "rm" or (verb == "worktree" and args[1:2] == ["remove"]))


def _keeps_files(args: list[str]) -> bool:
    """Whether `git rm` only shows what it would remove. The last such option counts."""
    dry = False
    for word in args[: args.index("--")] if "--" in args else args:
        if re.fullmatch(r"--dry-run|-[rfqn]*n[rfqn]*", word):
            dry = True
        elif word.startswith("--no-d"):
            dry = False
    return dry


def _rewrites(verb: str, args: list[str]) -> bool:
    """Git commands that rewrite local history or remove the way back."""
    return (
        verb in {"filter-branch", "filter-repo"}
        or (verb == "reflog" and args[1:2] in (["expire"], ["delete"]))
        or (
            verb == "gc"
            and any(w.endswith(("=now", "=all")) and abbreviates([w], "--prune") for w in args)
        )
        or (verb == "update-ref" and bool({"-d", "--delete"} & set(args)))
    )


def _resets_database(tool: str, args: list[str]) -> bool:
    if tool in {"npx", "bunx", "npm", "pnpm", "yarn", "bun", "uv", "uvx", "poetry"}:
        # A runner can name the version, as in `prisma@6`.
        names = [w.partition("@")[0] for w in args]
        start = next((i for i, w in enumerate(names) if w in {"prisma", "supabase", "alembic"}), 0)
        tool, args = names[start] if names else tool, args[start + 1 :]
    if tool == "prisma":
        return args[:2] == ["migrate", "reset"] or (
            args[:2] == ["db", "push"] and bool({"--force-reset", "--accept-data-loss"} & set(args))
        )
    if tool == "supabase":
        return any(args[i : i + 2] == ["db", "reset"] for i in range(len(args)))
    # Offline mode prints SQL without connecting.
    return tool == "alembic" and "downgrade" in args and "--sql" not in args


_DROP = r"(?:\b|-[ec])drop(?:\s|/[*].*?[*]/|--[^\n]*\n)++"
_DROPPED = (
    r"(?:all|column|constraint|database|extension|foreign|function|index|materialized|owned|partition"
    r"|policy|primary|procedure|publication|role|schema|sequence|subscription|table|tablespace"
    r"|temporary|trigger|type|user|view)\b"
)


# MySQL and MariaDB run `/*! ... */` and `/*M! ... */`, and MySQL needs a space after `--`.
# A quote, a dollar sign or an escape leaves unclear where a comment ends, so the rest stays.
# An unpaired quote ends the search, so that long text is read only once.
_SQL_COMMENT = re.compile(
    r"""('(?:[^'\\]|\\.)*+'?|"[^"]*+"?)"""
    r"""|/[*](?!M?!)[^'"$\\`]*?[*]/|(?:^[ \t]*+--|(?<=[\s;])--(?=\s))[^'"$\\`\r\n]*+""",
    re.DOTALL | re.MULTILINE,
)


def _statements(args: list[str], heredoc: str) -> str:
    """The SQL text without comments."""
    texts = (*(re.sub(r"^--[\w-]+=", "", arg) for arg in args), heredoc)
    return " ".join(_SQL_COMMENT.sub(lambda m: m[1] or " ", text) for text in texts)


def _drops(sql: str) -> bool:
    """Whether a statement drops something. In a quoted value the word needs a known object."""

    def found(text: str, following: str) -> bool:
        return bool(re.search(_DROP + following, text, re.IGNORECASE | re.DOTALL))

    return found(sql, _DROPPED) or found(re.sub(r"'[^']*'", "''", sql), r"[\w$`\"\[{]")


def _truncates(sql: str) -> bool:
    # `TRUNCATE(` is a numeric function. In quotes, the word alone is a value or a name.
    return bool(
        re.search(r"(?:\b|-[ec])(?!(?<=(['\"]))truncate\1)truncate\b(?!\s*[(])", sql, re.IGNORECASE)
    )


_EVERY_ROW = re.compile(
    r"""\bdelete\s+from\s+(?:only\s+)?(?:"[^"]*"|[^\s;'"])+\s*(?:;|$)"""
    r"""|\bupdate\s+(?:only\s+)?(?:"[^"]*"|[^\s;'"])+\s+set\s(?:(?!\bwhere\b)[^;])*(?:;|$)""",
    re.IGNORECASE,
)


def _changes_every_row(args: list[str], heredoc: str) -> bool:
    """A DELETE or UPDATE without a condition."""
    return any(_EVERY_ROW.search(_statements([text], "").strip()) for text in (*args, heredoc))


def _mongo_drops(text: str) -> bool:
    return bool(
        re.search(
            r"dropDatabase\s*\(|[.]drop\s*\(|(?:deleteMany|remove)\s*\(\s*(?:\{\s*\})?\s*\)", text
        )
    )


def _installs(args: list[str]) -> bool:
    """Whether uv adds packages that the command line names."""
    args = args[_after_options(args, _RUN_VALUES) :]
    if {"--help", "-h", "--dry-run"} & set(args):
        return False
    return args[:1] == ["add"] or args[:2] in (["pip", "install"], ["tool", "install"])


def _aws_deletes(args: list[str]) -> bool:
    """Whether the operation deletes. After another operation such a word is only a name."""
    for before, word in pairwise(["", *args]):
        if word.startswith(("delete-", "terminate-", "batch-delete-", "purge-")) or word in {
            "schedule-key-deletion",
            "close-account",
        }:
            return True
        if (not before.startswith("-") or "=" in before) and re.fullmatch(
            r"(?:get|list|describe|update|create|put|start|publish|add|tag)-.*|invoke", word
        ):
            return False
    return False


def _deletes_objects(args: list[str], exempt: bool) -> bool:
    """aws s3 operations that remove objects or a bucket."""
    if "s3" not in args:
        return False
    rest = args[args.index("s3") + 1 :]
    # Global options can stand before the subcommand.
    commands = _subcommands(rest)
    return "rb" in commands or (
        not (exempt and _previews("aws", rest))
        and ("rm" in commands or ("sync" in commands and abbreviates(rest, "--delete")))
    )


def _simulates(options: list[str]) -> bool:
    """A dry run of apt whose options are all known. Another one could turn it off."""
    given = [w for w in options if w.startswith("-")]
    return any(re.fullmatch(r"-[qyV]*s[qyVs]*|--(simulate|dry-run)", w) for w in given) and all(
        re.fullmatch(r"-[qyVs]+|--(simulate|dry-run|purge|yes|quiet|auto-remove)", w) for w in given
    )


# Without one of these, find only lists what it matches.
_FIND_ACTIONS = frozenset(
    {"-delete", "-exec", "-execdir", "-ok", "-okdir", "-fprint", "-fprint0", "-fprintf", "-fls"}
)


def _lists_only(args: list[str]) -> bool:
    """A find whose words are all visible and that neither deletes nor writes.

    It may only run a program that reads.
    """
    readers = _forwarded("find", args)
    return (
        not ((_FIND_ACTIONS - {"-exec", "-execdir"}) | {"&"}).intersection(args)
        and all(c and only_displayed([c]) for c in readers)
        and not any(c in word for word in args if word != "{}" for c in "$`{|")
    )


def _probes_only(args: list[str]) -> bool:
    """`kill -0` checks for a process. A later option could still select a real signal."""
    targets = args[1:] if args[:1] == ["-0"] else args[2:] if args[:2] == ["-s", "0"] else []
    return bool(targets) and all(
        re.fullmatch(r"%?[0-9]+|[$](?:[!$?]|\w+|[{]\w+[}])|[<>&|]*[<>][<>&|]*", word)
        or word in _SINKS
        for word in targets
    )


def _lists_signals(args: list[str]) -> bool:
    """`kill -l` only prints the names of signals."""
    first, *names = without_redirections(args) or [""]
    listing = first in {"-l", "-L", "--list", "--table"}
    return listing and all(re.fullmatch(r"\w+", w) for w in names)


def _account_status(args: list[str]) -> bool:
    """`passwd -S` only prints the state of a password."""
    words = without_redirections(args)
    options = [w for w in words if re.fullmatch(r"-a?Sa?|--status", w)]
    return bool(options) and all(
        w in options or re.fullmatch(r"-a|--all|[\w.][\w.-]*", w) for w in words
    )


def _subcommands(args: list[str]) -> list[str]:
    """Words that can be the subcommand when it is unknown which options take a value."""
    found = []
    for i, word in enumerate(args):
        if not word.startswith("-"):
            found.append(word)
            if not i or not args[i - 1].startswith("-") or "=" in args[i - 1]:
                break
    return found


def _dry_run(args: list[str]) -> int | None:
    for i in reversed(range(len(args))):
        if args[i].partition("=")[0].replace("_", "-") == "--dry-run":
            return i
    return None


def _kubectl_preview(args: list[str], modes: tuple[str, ...] = ("client",)) -> bool:
    """The last dry-run must be a literal option, not an operand or another option's value."""
    last = _dry_run(args)
    if last is None or args[last].partition("=")[2] not in modes:
        return False
    before = args[:last]
    return "--" not in before and (
        not before
        or not before[-1].startswith("-")
        or "=" in before[-1]
        or before[-1]
        in {
            *("--ignore-daemonsets", "--force", "--delete-emptydir-data", "--ignore-not-found"),
            *("--all", "--all-namespaces", "-A", "--now", "--wait", "--prune"),
        }
    )


_KUBECTL_READS = {
    "get",
    "describe",
    "explain",
    "wait",
    "logs",
    "top",
    "events",
    "diff",
    "api-resources",
    "api-versions",
    "version",
    "cluster-info",
    "help",
    "kustomize",
}
_KUBECTL_QUERIES = {
    "auth": {"can-i", "whoami"},
    "config": {"view", "current-context", "get-contexts", "get-clusters", "get-users"},
    "rollout": {"status", "history"},
    "plugin": {"list"},
}


def _kubectl_delete(args: list[str], previewable: bool) -> bool:
    if "--" in args:
        boundary = args.index("--")
        tail = args[boundary + 1 :]
        if "delete" in tail:
            return "delete" in args[:boundary] or not (previewable and _kubectl_preview(tail))
    commands = _subcommands(args)
    if commands and "delete" not in commands:
        verb = commands[-1]
        if verb in _KUBECTL_READS:
            return False
        i = args.index(verb) + 1
        if i < len(args) and args[i] in _KUBECTL_QUERIES.get(verb, set()):
            return False
    return not (previewable and _kubectl_preview(args))


def _removes_volumes(tool: str, args: list[str]) -> bool:
    """Other ways to remove container volumes than `volume rm` and `compose down`."""
    words = [w for w in args if not w.startswith("-")]
    if tool == "docker-compose":
        return "rm" in _subcommands(args) and any(re.match(r"-[fs]*v|--volumes$", w) for w in args)
    if tool != "docker":
        return False
    return (
        words[:2] == ["volume", "prune"]
        or (words[:2] == ["system", "prune"] and "--volumes" in args)
        or words[:2] == ["system", "reset"]
        or (
            (words[:1] == ["rm"] or words[:2] == ["container", "rm"])
            and any(re.match(r"-[fl]*v|--volumes$", w) for w in args)
        )
    )


def _removal(tool: str, args: list[str], options: list[str], exempt: bool) -> str | None:
    """The class of an operator command that removes infrastructure, data or backups."""
    commands = _subcommands(args)
    operands = [w for w in args if not w.startswith("-")]
    if tool == "zpool" and "destroy" in commands:
        return "disk.format"
    if tool == "zfs" and "destroy" in commands:
        dry = exempt and any(re.fullmatch(r"-[fprRv]*n[fnprRv]*", w) for w in options)
        return None if dry else "file.remove"
    if (
        tool in {"pacman", "yay", "paru"}
        and any(re.match(r"-[A-Za-z]*R|--remove$", w) for w in options)
        and not (exempt and {"-p", "--print"} & set(options))
    ) or (
        tool == "dpkg"
        and any(re.fullmatch(r"-[rP]|--(?:remove|purge)", w) for w in options)
        and not (exempt and {"--dry-run", "--simulate", "--no-act"} & set(options))
    ):
        return "package.remove"
    if (tool in {"qm", "pct"} and "destroy" in commands) or (
        tool == "talosctl" and "reset" in commands
    ):
        return "infra.destroy"
    if tool == "kubectl" and "exec" in commands and "--" in args:
        # `_forwarded` leaves a nested kubectl to the outer checks.
        inner = restrictive(args[args.index("--") + 1 :]) or [""]
        if inner[0] == "kubectl":
            args, commands = inner[1:], _subcommands(inner[1:])
    if tool == "kubectl" and "drain" in commands:
        if exempt and _kubectl_preview(without_redirections(args), ("client", "server")):
            return None
        return "cluster.pod"
    if (tool == "gh" and operands[:2] == ["repo", "delete"]) or (
        tool in {"gcloud", "az"} and any(w == "delete" or w.startswith("delete-") for w in operands)
    ):
        return "cloud.delete"
    if tool == "docker" and "compose" in commands:
        tool, args = "docker-compose", args[args.index("compose") + 1 :]
    if (
        tool == "docker-compose"
        and "down" in _subcommands(args)
        and not (exempt and _previews(tool, args))
    ):
        after = args[args.index("down") + 1 :]
        if any(re.match(r"^-v|^--volumes(?!=(?:0|[fF]))", w) for w in after):
            return "docker.volume_remove"
    if _removes_volumes(tool, args) and not (
        exempt and tool == "docker-compose" and _previews(tool, args)
    ):
        return "docker.volume_remove"
    if tool in {"redis-cli", "valkey-cli"} and {"FLUSHALL", "FLUSHDB"} & {
        w.upper() for w in commands
    }:
        return "database.truncate"
    if (
        tool == "restic"
        and (
            "prune" in commands
            or ("forget" in commands and not any(w.startswith("--keep-") for w in options))
            or (
                "forget" in commands
                and any(re.match(r"--prune(?!=(?:0|[fF]))", w) for w in options)
            )
        )
        and not (exempt and _previews("restic", options))
    ):
        return "file.remove"
    return None


def _macos(tool: str, args: list[str]) -> str | None:
    """The class of a macOS administration command."""
    words = [w.lower() for w in args]
    verb = next((w for w in words if not w.startswith("-")), "")
    if tool.startswith("newfs_") or (
        tool == "diskutil"
        and any(
            re.match(r"(erase|partition|secureerase|zero|random|reformat|delete)", w)
            for w in words[:2]
        )
    ):
        return "disk.format"
    if (tool == "csrutil" and "disable" in words) or (
        tool == "spctl" and {"--master-disable", "--global-disable"} & set(words)
    ):
        return "mac.disable"
    if tool == "socketfilterfw" and "--setglobalstate" in words and "off" in words:
        return "firewall.disable"
    if tool == "pfctl":
        if any(re.match(r"^-[eEqvnrzgNOR]*F", w) for w in args):
            return "firewall.clear"
        if any(re.match(r"^-[eEqvnrzgNOR]*d", w) for w in args):
            return "firewall.disable"
        if any(re.match(r"^-[qvrzgNOR]*[eEf]", w) for w in args) and "-n" not in args:
            return "firewall.modify"
    if tool == "launchctl":
        if verb in {"bootout", "unload", "stop", "remove", "kill"}:
            return "service.stop"
        if verb == "disable":
            return "service.disable"
    if (tool == "brew" and verb in {"uninstall", "remove", "rm"}) or (
        tool == "port" and verb == "uninstall"
    ):
        return "package.remove"
    if tool == "security" and (
        verb in {"dump-keychain", "export", "delete-keychain"}
        or (
            verb in {"find-generic-password", "find-internet-password"}
            and any(re.match(r"^-[wg]", w) for w in args)
        )
    ):
        return "file.secret"
    if (
        tool == "dscl"
        and any(
            re.fullmatch(r"-?(create|delete|append|merge|change|passwd|createpl|deletepl)", w)
            for w in words
        )
    ) or (
        tool == "sysadminctl"
        and any(
            w.startswith(("-adduser", "-deleteuser", "-resetpassword", "-newpassword"))
            for w in words
        )
    ):
        return "account.modify"
    if tool == "networksetup" and any(
        re.match(r"^-(set|add|remove|create|delete|switch)", w) for w in words
    ):
        return "network.modify"
    if tool == "tmutil" and verb.startswith("delete"):
        return "file.remove"
    return None


_WINDOWS_CLASSES = {
    "disk.format": r"(format-volume|clear-disk|initialize-disk|remove-partition|diskpart)",
    "service.stop": r"(stop|suspend)-service",
    "service.disable": r"remove-service",
    "process.stop": r"(stop-process|taskkill)",
    "firewall.modify": r"(new|set|remove|enable|disable|copy|rename)-netfirewallrule",
    "account.modify": r"(new|set|remove|enable|disable|rename)-localuser|"
    r"(new|set|remove|add|rename)-localgroup(member)?",
    "scheduler.modify": r"(register|set|unregister|enable|disable)-scheduled(task|job)",
    "package.remove": r"(uninstall-(package|module|windowsfeature)|remove-(appx.*package|windowscapability)|"
    r"disable-windowsoptionalfeature)",
    "network.modify": r"(set-dnsclientserveraddress|(new|set|remove)-net(ipaddress|route|ipinterface)|"
    r"(disable|set|rename)-netadapter)",
    "shell.dynamic": r"invoke-(expression|dynamic|command)",
    "code.embedded": r"(invoke-member|add-type)",
}
_WINDOWS_SYSTEM = re.compile(
    r"([a-z]:|[$][{]?env:systemdrive[}]?)(/(windows|winnt|program files|program files [(]x86[)]|programdata"
    r"|users|boot|recovery)(/[^/]+)?)?"
    r"|[$][{]?env:(systemroot|windir|programfiles|programdata|userprofile)[}]?|[$]home|~"
    r"|(registry::)?(hklm:?|hkey_local_machine)(/.*)?"
)
_WINDOWS_BELOW = re.compile(
    r"([a-z]:/(windows|winnt|program files|program files [(]x86[)]|boot|recovery)"
    r"|[$][{]?env:(systemroot|windir|programfiles)[}]?)/.*"
)


def _windows_system_path(path: str, removes: bool = False) -> bool:
    return bool(
        _WINDOWS_BELOW.fullmatch(path)
        or (
            _WINDOWS_SYSTEM.fullmatch(path)
            and (removes or not re.search(r"/(users|programdata)/", path))
        )
    )


def _whatif(words: list[str]) -> bool:
    """A literal switch only. After another parameter the word can be its value."""
    words = [w.lower() for w in words]
    return not any(w.startswith(("-whatif:", "-wi:")) for w in words) and any(
        w in {"-whatif", "-wi"}
        and (not before.startswith("-") or before in {"-recurse", "-force", "-verbose"})
        for before, w in pairwise(["", *words])
    )


def _windows(tool: str, args: list[str], fixed: bool) -> list[str]:
    """Classes of a Windows command, with `/` in paths. Names and options ignore case.

    `fixed` tells that no word can expand.
    """
    tool = re.sub(r"[.](exe|com|cmd|bat)$", "", tool.lower())
    words = [w.lower().replace("\\", "/") for w in args]
    text = " ".join(words)
    plain = [w for w in words if not w.startswith(("-", "/"))]
    verb = plain[0] if plain else ""

    def option(name: str, least: int = 2) -> bool:
        """Whether a parameter is set. PowerShell accepts any unambiguous prefix."""
        given = (w.partition(":")[0] for w in words)
        return any(len(w) >= least and ("-" + name).startswith(w) for w in given)

    found = [name for name, pattern in _WINDOWS_CLASSES.items() if re.fullmatch(pattern, tool)]
    simulated = (
        fixed and tool in {"remove-item", "rm", "del", "erase", "rd", "rmdir"} and _whatif(words)
    )
    # Without an operation icacls prints the access list.
    lists_access = (
        fixed
        and tool == "icacls"
        and not "".join(words[:1]).startswith(("/", "-"))
        and all(re.fullmatch(r"//?[tclq]", w) for w in words[1:] if w.startswith(("/", "-")))
    )
    removes = (
        (tool == "remove-item" and option("recurse") and not simulated)
        or tool == "clear-recyclebin"
        or (tool in {"del", "erase", "rd", "rmdir"} and bool({"/s", "//s"} & set(words)))
        or (tool == "robocopy" and bool({"/mir", "/purge", "//mir", "//purge"} & set(words)))
        or (tool in {"vssadmin", "wbadmin"} and verb == "delete")
        or (tool == "wmic" and "shadowcopy" in words and "delete" in words)
    )
    if removes:
        found.append("file.remove")
    if tool == "format" and any(re.fullmatch(r"[a-z]:", w) for w in words):
        found.append("disk.format")
    if (tool == "sc" and "stop" in plain[:2]) or (tool in {"net", "net1"} and verb == "stop"):
        found.append("service.stop")
    if (tool == "sc" and ("delete" in plain[:2] or "disabled" in text)) or (
        tool == "set-service" and "disabled" in words
    ):
        found.append("service.disable")
    if (
        (
            tool == "set-mppreference"
            # `$false` turns this protection on again.
            and re.search(r"-disable\w*+(?!(?: ?: ?| )(?:[$]false|0)(?: |$))", text)
        )
        or (tool in {"set-mppreference", "add-mppreference"} and "-exclusion" in text)
        or tool == "set-executionpolicy"
    ):
        found.append("mac.disable")
    if tool == "set-netfirewallprofile" and re.search(r"-e[a-z]*[ :][$'\"]*false", text):
        found.append("firewall.disable")
    if tool == "netsh" and "advfirewall" in words:
        if "state" in words and "off" in words:
            found.append("firewall.disable")
        elif "reset" in words:
            found.append("firewall.clear")
        elif {"add", "delete", "set"} & set(words):
            found.append("firewall.modify")
    elif tool == "netsh" and {"set", "add", "delete", "reset"} & set(words):
        found.append("network.modify")
    if tool in {"net", "net1"} and verb in {"user", "localgroup"} and len(words) > 2:
        found.append("account.modify")
    if tool == "schtasks" and {"/create", "/delete", "/change"} & {
        w.replace("//", "/") for w in words
    }:
        found.append("scheduler.modify")
    if (tool in {"winget", "choco", "scoop"} and verb in {"uninstall", "remove", "rm"}) or (
        tool == "msiexec" and any(re.match(r"//?(x|uninstall)", w) for w in words)
    ):
        found.append("package.remove")
    saved: list[str] = []
    if tool in _WEB_CMDLETS:
        uploads = re.search(r"-t[a-z]*[ :]upload", text)
        if (
            uploads
            or option("body", 3)
            or option("infile", 4)
            or option("form", 3)
            or re.search(r"-me?t?h?o?d?[ :](post|put|patch)", text)
        ):
            found.append("network.upload")
        # A web request that sends data still returns an answer.
        if not (uploads and tool == "start-bitstransfer"):
            found.append("network.download")
        saved = changed_paths(tool, words)
    if tool in {"cmd", "powershell", "pwsh"} and any(
        re.match(r"-[ce]|-file|//?[ckr]$", w) for w in words
    ):
        found.append("code.embedded")
    if tool in {"cmdkey", "vaultcmd"} or (
        tool == "reg"
        and verb in {"save", "export"}
        and re.search(r"/(sam|security|system)\b", text)
    ):
        found.append("file.secret")
    if tool == "icacls" and not lists_access and {"/t", "//t"} & set(words):
        found.append("permissions.recursive")
    if tool == "takeown" and {"/r", "//r"} & set(words):
        found.append("ownership.recursive")
    program = re.fullmatch(
        r"(remove|move|rename|clear|set|new|copy)-item(property)?|(set|add|clear)-content|out-file"
        r"|tee-object|del|erase|rd|rmdir|rm|mv|robocopy|icacls|takeown",
        tool,
    )
    changes = (program and not (simulated or lists_access)) or (
        tool == "reg" and verb in {"add", "delete", "import", "restore", "load"}
    )
    # The target of a redirection follows `>`. Other commands only read their arguments.
    content = {
        i + 1
        for i, w in enumerate(words)
        if re.fullmatch(r"-va(?:l(?:ue?)?)?", w)
        and re.search("-(?:content|item|itemproperty)$", tool)
    }
    targets = [
        w
        for i, w in enumerate(words)
        if (changes and i not in content)
        or (
            i
            and ">" in words[i - 1]
            and _REDIRECTION.fullmatch(words[i - 1])
            # A drive alone is no file. `if a > b:` in a script only looks like one.
            and not re.fullmatch(r"[a-z]:", w)
        )
    ] + saved
    if (
        tool == "copy-item"
        and fixed
        and not any(
            re.search(r"/(?:system32/config|ntds|repair)(?:/|$)", _windows_path(w)) for w in words
        )
    ):
        given = [w for w in words if w != "-force"]
        if len(given) == 2 and all(not w.startswith("-") for w in given):
            targets = given[1:]
        elif (
            len(given) == 4
            and set(given[::2]) in ({"-path", "-destination"}, {"-literalpath", "-destination"})
            and all(not w.startswith("-") for w in given[1::2])
        ):
            targets = [given[given.index("-destination") + 1]]
    if tool == "mv":
        moved = [w.lower() for w in _moved(args)]
        targets = [w for w in targets if w in moved or w not in {"~", "~/", "$home", "$home/"}]
    for target in targets:
        # Git Bash writes `C:/` as `/c/`. Elsewhere `/s` is a switch.
        drive = r"^/([a-z])(?=/|$)" if tool in {"rm", "mv"} else r"^/([a-z])(?=/)"
        path = re.sub(drive, r"\1:", target).rstrip("*").rstrip("/")
        if any(
            _windows_system_path(p, removes or tool in {"rm", "reg"})
            for p in (path, _windows_path(path))
        ):
            found.insert(0, "file.system")
            break
    return found


# A conservative capability hint, independent of the requested subcommand.
_PROJECT_TOOLS = frozenset(
    {
        "git",
        "make",
        "gmake",
        "cmake",
        "ninja",
        "gradle",
        "gradlew",
        "mvn",
        "mvnw",
        "cargo",
        "npm",
        "npx",
        "yarn",
        "pnpm",
        "node",
        "deno",
        "bun",
        "uv",
        "poetry",
        "pytest",
        "py.test",
        "tox",
        "ruby",
        "perl",
        "sh",
        "bash",
        "zsh",
        "dash",
    }
)


# None of these writes a file, whatever arguments follow.
_READERS = frozenset(
    {
        *("cat", "grep", "head", "tail", "wc", "cut", "tr", "ls", "stat", "du"),
        *("md5sum", "sha1sum", "sha256sum", "sha512sum"),
    }
)


# Comparisons in awk. `print > 5` followed by `}` would write a file.
_COMPARED = re.compile(r">=|[|]{2}|>\s*[\d.]+(?=\s*(?:[{)]|&&|[|]{2}|$))")


def only_displayed(followers: Sequence[list[str]]) -> bool:
    """Whether a pipeline only displays its output. `substitutes` finds files read later."""
    return all(
        step[0] in _READERS | {"less", "jq"}
        or (step[0] == "xargs" and (restrictive(step) or [""])[0] in _READERS)
        or (
            step[0] in {"awk", "gawk", "mawk"}
            and all(re.fullmatch(r"-F.*|-v|[^-].*", w) for w in step[1:])
            # Any of these can write a file or run a program. So can text from a variable.
            and not re.search(
                r"system\s*[(]|getline|[>|@`]|[$](?!\d|NF\b)", _COMPARED.sub(" ", " ".join(step))
            )
        )
        or (step[0] == "tee" and len(step) == 2 and literal(tuple(step)))
        or (step[0] == "uniq" and all(w.startswith("-") for w in step[1:]))
        or (
            step[0] == "sed"
            and all(w in {"-n", "-E", "-r", "-e"} for w in step[1:-1])
            and re.fullmatch(r"(?:[0-9,$]*[pdq]|s/[^/\\\n]*/[^/\\\n]*/[gp0-9]*)", step[-1])
        )
        or (step[0] == "sort" and not any(re.match(r"^-[A-Za-z]*o|^--o", w) for w in step))
        for step in followers
    )


# How an interpreter receives code or a module, and which options take the next word.
_INTERPRETERS = {
    r"(?:ba|z|da)?sh": (r"-[A-Za-z]*c", r"[-+][A-Za-z]*[oO]|--rcfile|--init-file"),
    r"python[0-9.]*": (r"-[bBdEiIOPqRsSuvVx]*[cm]", r"-[WX]"),
    "node": (r"-(?:pe|[ep])|--(?:eval|print)(?![\w-])", r"-[rC]|--(?:require|import|conditions)"),
    "perl": (r"-[acdlnpsStTuUwWXCDAi0-9]*[eE]", "-I"),
    "ruby": (r"-[acdlnpsSvwW0-9i]*e", r"-[rIEC]"),
    "php": (r"-[rBRF]", r"-[cdz]"),
    "osascript": ("-e", "-l"),
    "deno|bun": (r"-[ep]|--(?:eval|print)", r"-c|--(?:config|import-map)"),
}


def _interpreter(tool: str) -> tuple[str, str] | None:
    return next((v for k, v in _INTERPRETERS.items() if re.fullmatch(k, tool)), None)


def _own_options(tool: str, args: list[str]) -> list[str]:
    """The words before the script or, without one, all words."""
    _, values = _interpreter(tool) or ("", "")
    operands, _ = _operands(args, values)
    return args[: args.index(operands[0])] if operands and operands[0] in args else args


def script_operand(tool: str, args: list[str]) -> str | None:
    """The script an interpreter runs, or `-` for its input. Nothing with code or a module."""
    if not (spec := _interpreter(tool)):
        return None
    words = without_redirections(args)
    if tool in {"deno", "bun"} and words[:1] == ["run"]:
        words = words[1:]
    code, values = spec
    operands, _ = _operands(words, values)
    script = operands[0] if operands else "-"
    if re.fullmatch(r"/dev/(?:stdin|fd/0)|/proc/self/fd/0", script):
        script = "-"
    own = _own_options(tool, words)
    if any(re.match(code, w) or w in {"--version", "--help"} for w in own):
        return None
    if tool == "node" and {"-c", "--check"} & set(own):
        return None  # Only checks the syntax.
    # `bash -s NAME` still reads the program from its input.
    return "-" if tool.endswith("sh") and any(re.match(r"-[a-z]*s", w) for w in own) else script


def _passes_code(tool: str, args: list[str], fixed: bool) -> bool:
    """Whether an option carries code. Options after a plain script belong to the script."""
    spec = _interpreter(tool)
    if not spec:
        return False
    if tool in {"php", "deno", "bun"}:
        return (tool, *args[:1]) == ("deno", "eval") or any(
            re.match(spec[0], w) for w in _own_options(tool, args)
        )
    if fixed:
        # The word after an unknown option can be its value.
        shell = tool.endswith("sh")
        switch = "--|" + (r"[-+][abefhkmnptuvxilrsBCEHPT]+" if shell else r"-[ciw]")
        if tool == "node":
            # These long options never take the next word.
            switch += (
                r"|--enable-source-maps|--(?:no|trace)-warnings|--inspect(?:-brk)?"
                r"|--max-old-space-size=\d+"
            )
        for i, word in enumerate(args):
            before = args[i - 1] if i else ""
            if not word.startswith(("-", "+")) and (
                not before.startswith(("-", "+")) or re.fullmatch(switch, before)
            ):
                args = args[:i]
                break
    if tool.endswith("sh"):
        return bool({"-c", "-lc"} & set(args))
    return any(re.match(spec[0], w) for w in args)


def _python_code(args: list[str], exempt: bool) -> bool:
    """Only exempt known configuration switches after the interpreter options."""
    words = iter(args)
    switches = "bBdEiIOPqRsSuvVx"
    for word in words:
        if word in {"-W", "-X"}:
            if re.fullmatch(r"[\w.:=]+", next(words, "")):
                continue
        elif word == "-m" or (exempt and not word.startswith("-")):
            tool = next(words, "") if word == "-m" else word.rsplit("/", 1)[-1]
            if tool in {"pytest", "py.test"}:
                return False
            if not exempt:
                break
            # A script's own -c usually names a configuration file. A plain path has no code.
            values = [v for w, v in pairwise(args) if w == "-c"]
            values += [w[2:] for w in args if w.startswith("-c") and w != "-c"]
            if word.endswith(".py") and all(re.fullmatch(r"[\w./-]+", v) for v in values):
                return False
        elif re.fullmatch(rf"-[{switches}]+", word):
            continue
        break
    else:
        return False
    return any(re.match(rf"-[{switches}l]*c", w) for w in args)


_PRUNABLE = frozenset({"builder", "buildx", "container", "image", "network", "system", "volume"})
_CONTAINERS = frozenset({"docker", "docker-compose", "kubectl"})
_SEPARATORS = re.compile(r"[;&|\n]+")
_RUN_VALUES = (
    r"-[pCP]|--(?:python|with|with-editable|with-requirements|extra|group|only-group|project|package"
    r"|directory|env-file|index|index-url|default-index|extra-index-url|find-links|config-file|cache-dir)"
)
_REPEAT_VALUES = {
    "watch": r"-[bcCdegprtwx]*[nqs]|--(?:interval|equexit|shotsdir)",
    "parallel": r"-[jPnNLIaS]|--(?:jobs|max-procs|max-args|delay|timeout|retries|joblog|arg-file)",
}
_SSH_VALUES = r"-[46AaCfGgKkMNnqsTtVvXxYy]*[BbcDEeFIiJLlmOoPpQRSWw]"
_EXEC_VALUES = r"-[ditT]*[euw]|--(?:env|env-file|user|workdir|detach-keys|index)"


_RUN_CONTAINER_VALUES = (
    r"-[a-zA-Z]*[aehlmpuvwcf]|--(?:name|network|net|volume|mount|env|env-file|user|workdir|entrypoint"
    r"|platform|publish|label|hostname|memory|cpus|gpus|restart|add-host|device|cap-add|cap-drop"
    r"|security-opt|shm-size|tmpfs|ulimit|pull|log-driver|log-opt|ipc|pid|volumes-from|link|dns"
    r"|project-name|file|profile)"
)
_SHELL_TEXT = re.compile(r"(?:^|[\s/])(?:ba|da|z)?sh\s+(?:-\S+\s+)*-[a-z]*c\b")


def _run_in_container(tool: str, args: list[str]) -> list[str]:
    """The command of a new container that can reach data outside of it."""
    if tool == "docker" and args[:1] in (["compose"], ["container"]):
        tool, args = "docker-compose" if args[0] == "compose" else tool, args[1:]
    if tool not in {"docker", "docker-compose"} or "run" not in _subcommands(args):
        return []
    args = args[args.index("run") + 1 :]
    image = _after_options(args, _RUN_CONTAINER_VALUES)
    mounted = tool == "docker-compose" or any(
        re.match(r"-[a-z]*v|--(?:volume|mount|volumes-from)\b", w) for w in args[:image]
    )
    return args[image + 1 :] if mounted else []


def _after_options(args: list[str], values: str) -> int:
    i = 0
    while i < len(args) and args[i].startswith("-") and args[i] != "-":
        if args[i] == "--":
            return i + 1
        i += 2 if re.fullmatch(values, args[i]) else 1
    return i


_SAME_AS = {
    "podman": "docker",
    "nerdctl": "docker",
    "podman-compose": "docker-compose",
    "k": "kubectl",
    "oc": "kubectl",
}
_HELPFUL = frozenset({"terraform", "tofu", "aws", "gcloud", "az", "kubectl", "helm", "usermod"})


def _asks_for_help(tool: str, args: list[str]) -> bool:
    """The last word asks for help and cannot be the value of an option."""
    words = {"--help", "help"} if tool in {"aws", "gcloud"} else {"--help"}
    return (
        (tool in _HELPFUL or tool.startswith("mkfs"))
        and args[-1:] != []
        and args[-1] in words
        and not (len(args) > 1 and args[-2].startswith("-"))
    )


_REREADS = frozenset({"ssh", "watch", "parallel", "cmd", "powershell", "pwsh"})


def _forwarded(tool: str, args: list[str]) -> list[list[str]]:
    """Commands that receive extra arguments or are read again by a shell."""
    tool = tool.lower().removesuffix(".exe")
    if tool == "find":
        starts = [i for i, w in enumerate(args) if w in {"-exec", "-execdir", "-ok", "-okdir"}]
        commands = []
        for i, end in pairwise([*starts, len(args)]):
            for j in range(i + 1, end):
                if args[j] in {";", r"\;"} or (args[j] == "+" and args[j - 1] == "{}"):
                    end = j
                    break
            commands.append(args[i + 1 : end])
        return commands
    if tool in {"fd", "fdfind"}:
        runs = {"-x", "-X", "--exec", "--exec-batch"}
        return [args[i + 1 :] for i, w in enumerate(args) if w in runs][:1]
    if tool == "git":
        if args[:2] != ["submodule", "foreach"]:
            return []
        text = " ".join(args[2 + _after_options(args[2:], "(?!)") :])
        return [part.split() for part in _SEPARATORS.split(text)]
    if tool in {"k3s", "microk8s", "minikube"}:
        return [args[args.index("kubectl") :]] if "kubectl" in _subcommands(args) else []
    if tool in _CONTAINERS:
        if tool == "docker" and args[:1] in (["compose"], ["container"]):
            args = args[1:]
        if "exec" not in _subcommands(args):
            return []
        args = args[args.index("exec") + 1 :]
        if tool != "kubectl":
            args = args[_after_options(args, _EXEC_VALUES) + 1 :]
        else:
            args = args[args.index("--") + 1 :] if "--" in args else []
            # The outer check already finds a deletion anywhere in the arguments.
            args = [] if any(w.rsplit("/", 1)[-1] == "kubectl" for w in args) else args
        return [args]
    if tool == "ssh":
        # Options can stand on both sides of the host.
        args = args[_after_options(args, _SSH_VALUES) + 1 :]
        args = args[_after_options(args, _SSH_VALUES) :]
        # As for eval, recover a simple remote command from one or several words.
        remote = re.sub(r"(>+)", r" \1 ", " ".join(args))
        # `_reread` analyzes several remote commands as a whole.
        return [] if _SEPARATORS.search(remote) else [remote.split()]
    if tool in {"cmd", "powershell", "pwsh"}:
        switch = r"//?[ckr]" if tool == "cmd" else r"-c(?:ommand)?"
        start = next(
            (i + 1 for i, w in enumerate(args) if re.fullmatch(switch, w.lower())), len(args)
        )
        args = [w.replace("\\", "/") for w in args[start:]]
    elif tool == "parallel" and ":::" in args:
        args = args[: args.index(":::")]
    elif tool not in {"watch", "parallel"}:
        return []
    if tool in _REPEAT_VALUES:
        args = args[_after_options(args, _REPEAT_VALUES[tool]) :]
    text = " ".join(args).replace('"', " ")
    return [part.split() for part in _SEPARATORS.split(text)]


def _runs(tool: str, args: list[str]) -> list[str]:
    """The command that `uv run` or `poetry run` starts with unchanged arguments."""
    args = args[_after_options(args, _RUN_VALUES) :]
    if tool not in {"uv", "poetry"} or args[:1] != ["run"]:
        return []
    return args[1 + _after_options(args[1:], _RUN_VALUES) :]


def _reread(tool: str, args: list[str], evaluated: bool) -> str:
    """The text of a shell's `-c` or of several commands that `eval` or `ssh` splits up."""
    text = ""
    if evaluated:
        text = " ".join([tool, *args])
    elif tool == "ssh":
        args = args[_after_options(args, _SSH_VALUES) + 1 :]
        text = " ".join(args[_after_options(args, _SSH_VALUES) :])
    elif tool in {"sh", "bash", "zsh", "dash"}:
        from .shell_check import embedded_script

        return embedded_script([tool, *without_redirections(args)]) or ""
    return text if _SEPARATORS.search(text) or _SHELL_TEXT.search(text) else ""


def detect(
    words: list[str],
    *,
    displayed: bool = True,
    heredoc: str = "",
    later_apply: bool = False,
    depth: int = 0,
    level: int = 0,
    reread: bool = False,
    query: bool = True,
    forwarded: set[str] | None = None,
    older: bool = False,
) -> list[str]:
    """Only exempt a literal step whose arguments and output stay under its control.

    `older` leaves out detectors added after v0.5.0b2 whose class `server.audit` does not widen.
    """
    start, normalized = effective(words) or (1, None)
    prefix = [word.rsplit("/", 1)[-1] for word in words[:start]]
    dynamic = ["shell.dynamic"] if {"eval", "exec", "xargs"} & set(prefix) else []
    if not normalized:
        return dynamic
    tool = normalized[0]
    args = normalized[1:]
    # Keep redirection targets in the literal check. An option can hide there.
    literals = [
        w for w in words if not _REDIRECTION.fullmatch(w) and not _QUOTED_REDIRECT.fullmatch(w)
    ]
    controlled = query and not {"eval", "xargs"}.intersection(prefix)
    displayed = displayed and controlled
    # A plain listing changes nothing, wherever its output goes.
    listed = controlled and literal((tool,)) and all(literal((tool, w)) for w in literals)
    exempt = (
        not depth
        and displayed
        and listed
        and not any(w.startswith("TF_CLI_ARGS") and "=" in w for w in words[: len(prefix)])
        and not (
            tool in {"terraform", "tofu"}
            and (later_apply or any(w.partition("=")[0] in {"-out", "--out"} for w in args))
        )
    )
    if heredoc and "xargs" in prefix:
        try:
            extra = shlex.split(heredoc)
        except ValueError:
            extra = heredoc.split()
        if "<<" in args:
            i = args.index("<<")
            del args[i : i + 2]
        args.extend(extra)
    # Only a shell reads the arguments again. A container receives them unchanged.
    unchanged = not reread and (depth or tool in _CONTAINERS)
    if "eval" in prefix or tool in _REREADS or not (exempt or unchanged):
        # A quoted redirect can become syntax when the command is read again.
        args = [w[1:-1] if _QUOTED_REDIRECT.fullmatch(w) else w for w in args]
        if (reread or "eval" in prefix) and any(">" in w for w in args):
            args = re.sub(r">+", " > ", " ".join(args)).split()
    # shlex drops quotes. Only a fixed prefix rules out an extra switch.
    previewable = exempt or (
        displayed
        and not depth
        and tool in {"git", "rsync", "aws", "restic", "docker", "docker-compose", "kubectl"}
        and all(
            literal((tool, w))
            or re.fullmatch(
                r"(?:[a-zA-Z/]|[.~]/)[\w ./:@+,=${}-]*"
                r"|(?:--(?:exclude|include)=)?[*](?:[.]\w+)+",
                w,
            )
            or (before == "-C" and re.fullmatch(r"[$]\w+|[$][{]\w+[}]", w))
            for before, w in pairwise(["", *literals])
        )
    )
    preview = previewable and tool == "rsync" and _previews(tool, args)
    explains = exempt and _asks_for_help(tool, args)
    # From here on these count as the tool they imitate, without its exemption for a dry run.
    tool = tool if older else _SAME_AS.get(tool, tool)
    flags = set(args)
    # Restrictive hints only. Keep operands, modes and attached values intact.
    options = args[: args.index("--")] if "--" in args else args
    verb = next((x for x in args if not x.startswith("-")), "")
    result = []
    if depth + level < 8:
        # `docker exec` and `kubectl exec` need an option to pass their input on. Compose
        # does it without one, and a variable can hold the option.
        # A literal command stays the same behind `watch`, so a preview stays a preview.
        same = tool == "watch" and exempt
        for inner in _forwarded(tool, args):
            closed = tool in {"docker", "kubectl"} and not any(
                w == "compose" or re.search(r"^-[A-Za-z]*i|^--(?:interactive|stdin)|[$`{*?\[]", w)
                for w in args[: len(args) - len(inner)]
            )
            if closed:
                inner = without_redirections(inner)
            if inner:
                if tool in {"find", "fd", "fdfind"} and (restrictive(inner) or [""])[0] == "rm":
                    result.append("file.remove")
                result.extend(
                    detect(
                        inner,
                        displayed=displayed,
                        heredoc="" if closed else heredoc,
                        later_apply=same and later_apply,
                        reread=tool not in _CONTAINERS,
                        query=controlled
                        and (
                            same or (tool in {"ssh", "watch", *_CONTAINERS} and _lists_only(args))
                        ),
                        depth=depth if same else depth + 1,
                        level=level + 1 if same else level,
                    )
                )
        if inner := _run_in_container(tool, args):
            inside = detect(inner, displayed=displayed, depth=depth + 1, level=level)
            lost = {"file.remove", "database.drop", "database.truncate"}
            result.extend(name for name in inside if name in lost)
        if inner := _runs(tool, args):
            # The same command, so a preview stays a preview.
            result.extend(
                detect(
                    inner,
                    displayed=displayed,
                    heredoc=heredoc,
                    later_apply=later_apply,
                    depth=depth,
                    level=level + 1,
                    reread=reread,
                    query=controlled,
                )
            )
        if text := _reread(tool, args, "eval" in prefix):
            from .analysis import analyze

            found = analyze(text, nested=not displayed, depth=depth + level + 1).categories
            result.extend(name for name in found if name not in _GENERIC)
    if forwarded is not None:
        # Historical replay needs the outer classes separately, even on other steps.
        forwarded.update(result)
        result = []
    if (
        tool == "kubectl"
        and "delete" in flags
        and (
            not (previewable or (listed and displayed))
            or _kubectl_delete(without_redirections(args), previewable)
        )
    ):
        if any(
            w in ("-f", "--filename", "-k", "--kustomize")
            or w.startswith(("--filename=", "--kustomize="))
            or re.match(r"^-[Ri]*[fk]", w)
            for w in args
        ):
            result.append("cluster.manifest")
        for cls, aliases in {
            "cluster.workload": {
                "all",
                "deploy",
                "deployment",
                "deployments",
                "sts",
                "statefulset",
                "statefulsets",
                "ds",
                "daemonset",
                "daemonsets",
                *("crd", "crds", "customresourcedefinition", "customresourcedefinitions"),
                *("application", "applications", "applicationset", "applicationsets"),
                *("kustomization", "kustomizations", "helmrelease", "helmreleases"),
                *("node", "nodes", "postgresql", "postgresqls", "cluster"),
            },
            "cluster.volume": {
                *("pvc", "persistentvolumeclaim", "persistentvolumeclaims"),
                *("pv", "persistentvolume", "persistentvolumes"),
            },
            "cluster.namespace": {"ns", "namespace", "namespaces", "project", "projects"},
            "cluster.pod": {"all", "pod", "po", "pods"},
        }.items():
            if any(
                kind.partition(".")[0].lower() in aliases
                for w in args
                for kind in w.partition("/")[0].split(",")
            ):
                result.append(cls)
        if "xargs" in prefix and not any(name.startswith("cluster.") for name in result):
            result.append("cluster.workload")  # The kind arrives on stdin.
    if (
        tool == "kubectl"
        and (
            ("replace" in flags and abbreviates(args, "--force"))
            or ("apply" in flags and "--prune" in flags)
        )
        and not older
        and not (exempt and _kubectl_preview(without_redirections(args), ("client", "server")))
    ):
        result.append("cluster.manifest")
    if (
        tool == "helm"
        and verb in {"uninstall", "delete", "un", "del"}
        and not (exempt and _previews(tool, args))
    ):
        result.append("helm.uninstall")
    if tool == "docker" and args[:2] in (["volume", "rm"], ["volume", "remove"]):
        result.append("docker.volume_remove")
    if not older:
        result.extend(destroys(tool, without_redirections(args), previewable or exempt))
    if removal := _removal(tool, args, options, previewable):
        result.append(removal)
    if change := _macos(tool, args):
        result.append(change)
    fixed = exempt or (
        displayed
        and not depth
        and all(
            literal((tool, w)) or re.fullmatch(r"[A-Za-z]:[/\\][\w ./\\:()-]*", w) for w in args
        )
    )
    result.extend(_windows(tool, args, fixed))
    if tool == "git":
        # Read only switch characters before a possible argument-taking option.
        delete_prefix = {"branch": "aDfilqrv", "tag": "flnv", "push": "fnuqv"}
        if verb in delete_prefix:
            switches = delete_prefix[verb]
            target = "dD" if verb == "branch" else "d"
            if any(re.match(rf"^-[{switches}]*[{target}]", w) for w in options):
                flags.add("-d")
        pushes = verb == "push" and not (previewable and _previews(tool, args))
        if (
            (
                (pushes or verb in {"branch", "tag"})
                and ("-d" in flags or abbreviates(args, "--delete"))
            )
            or (pushes and "--prune" in args and not older)
            or (verb == "branch" and "-D" in flags)
            or (pushes and any(w.startswith(":") and len(w) > 1 for w in args))
        ):
            result.append("git.delete_ref")
        if pushes and (
            abbreviates(args, "--force", "--force-with-lease", "--mirror")
            or any(re.fullmatch(r"-[a-zA-Z]*f[a-zA-Z]*", w) or w.startswith("+") for w in args)
        ):
            result.append("git.force")
        if (
            verb == "clean"
            and without_redirections(args) not in (["clean", "-h"], ["clean", "--help"])
            and not (previewable and _previews(tool, args))
        ):
            result.append("git.clean")
        if verb == "reset" and abbreviates(args, "--hard", "--merge"):
            result.append("git.discard")
        untouched = verb == "rm" and previewable and _keeps_files(args)
        if _discards(verb, args, options) and not untouched:
            result.append("git.discard")
        if _rewrites(verb, args) and not (older and verb == "update-ref"):
            result.append("git.delete_ref")
        if verb in {"status", "log", "diff"}:
            result.append("git.inspect")
    if tool in {"iptables", "ip6tables"} and not (
        listed
        and any(re.fullmatch(r"-[nvx]*[LS][nvx]*|--list(?:-rules)?", w) for w in args)
        and all(
            re.fullmatch(
                r"-[nvxLS]+|-t|--(?:list(?:-rules)?|numeric|verbose|line-numbers)|[a-zA-Z0-9_]+", w
            )
            for w in without_redirections(args)
        )
    ):
        result.append(
            "firewall.clear" if "-F" in flags or abbreviates(args, "--flush") else "firewall.modify"
        )
    if tool == "nft" and not (
        listed and (verb == "list" or any(re.fullmatch(r"-[a-z]*c[a-z]*|--check", w) for w in args))
    ):
        named = {w for arg in args for w in re.findall(r"\w+", arg)}
        if "flush" in named:
            result.append("firewall.clear")
        elif "-f" in flags or named & {"add", "create", "delete", "destroy", "insert", "replace"}:
            result.append("firewall.modify")
    if tool == "ufw" and verb == "disable":
        result.append("firewall.disable")
    if tool == "setenforce" and flags & {"0", "Permissive", "permissive"}:
        result.append("mac.disable")
    python = re.fullmatch(r"python(?:[23](?:[.]\d+)?)?", tool)
    if python:
        if _python_code(without_redirections(args), exempt):
            result.append("code.embedded")
    elif tool in {"sh", "bash", "zsh", "dash"}:
        from .shell_check import embedded_script

        if (
            _passes_code(tool, without_redirections(args), listed and not depth)
            or embedded_script([tool, *without_redirections(args)]) is not None
        ):
            result.append("code.embedded")
    elif _passes_code(tool, without_redirections(args), listed and not depth):
        result.append("code.embedded")
    if (
        (heredoc or {"<<", "<<<"} & flags)
        and "code.embedded" not in result
        and script_operand(tool, args) == "-"
    ):
        # The interpreter reads its program from the visible text.
        result.append("code.embedded")
    if tool == "dd" and any(
        x.startswith("of=/dev/")
        and not posixpath.normpath(x[3:]).startswith("/dev/shm/")
        and not _sink(tool, args, i)
        for i, x in enumerate(args)
    ):
        result.append("disk.write")
    if (tool == "find" and "-delete" in flags) or (
        tool == "rm"
        # No other `rm` accepts this switch of the PowerShell alias.
        and not (fixed and _whatif(args))
        and (
            abbreviates(args, "--recursive")
            # Files on stdin are unknown. Those of a here-document stand among the arguments.
            or ("xargs" in prefix and all(re.search(r"^-|[{%]", w) for w in args))
            or any(
                re.match(r"^-[^-]*[rR]|^-.*[{$*`?\[]|[^-].*[*?]|[*?]|.*\{.*,.*\}", w) for w in args
            )
        )
    ):
        result.append("file.remove")
    if tool == "shred" or (
        tool == "rsync"
        and any(w == "--del" or w.startswith("--delete") for w in options)
        and not preview
    ):
        result.append("file.remove")
    if tool in {"chmod", "chown", "chgrp"} and (
        "-R" in flags
        or abbreviates(args, "--recursive")
        or any(re.fullmatch(r"-[cfvhHLP]*R[cfvhHLPR]*", w) for w in options)
    ):
        result.append("permissions.recursive" if tool == "chmod" else "ownership.recursive")
    if tool == "dropdb" or _resets_database(tool, args):
        result.append("database.drop")
    if (
        tool == "wipefs"
        and (
            flags & {"-a", "-o"}
            or abbreviates(args, "--all", "--offset")
            or any(a.startswith("--offset=") or re.match(r"^-[afnq]*[ao]", a) for a in args)
        )
        and not (exempt and _previews(tool, args))
    ):
        result.append("disk.write")
    if tool in {
        "psql",
        "mysql",
        "mariadb",
        "sqlite3",
        "sqlcmd",
        "duckdb",
        "clickhouse",
        "clickhouse-client",
        "bq",
        "wrangler",
    }:
        sql = _statements(args, heredoc)
        if _drops(sql):
            result.append("database.drop")
        if _truncates(sql) or _changes_every_row(args, heredoc):
            result.append("database.truncate")
    if tool in {"mongosh", "mongo"} and _mongo_drops(" ".join([*args, heredoc])):
        result.append("database.drop")
    if tool in {"curl", "wget"}:
        # With `-G`, curl appends the data to the address. Only a file is an upload.
        query_only = (
            tool == "curl"
            and any(w == "--get" or re.match(r"-[sSkLfivq#0-9N]*G", w) for w in args)
            and not any(
                re.match(r"(?:-[sSkLfivq#0-9NG]*d|--data[a-z-]*[= ])\s*[^=@]*@", w)
                for w in (
                    *args,
                    *(
                        f"{a} {b}"
                        for a, b in pairwise(args)
                        if re.fullmatch(r"-\w*d|--data[a-z-]*", a)
                    ),
                )
            )
            and not any(
                re.match(r"-[sSkLfivq#0-9N]*[TF]|--(?:form|upload-file|json)", w) for w in args
            )
        )
        # Preserve download and pipeline restrictions when adding upload evidence.
        if (
            tool == "wget"
            and any(
                w.partition("=")[0] in {"--post-data", "--post-file", "--body-data", "--body-file"}
                for w in args
            )
        ) or (
            tool == "curl"
            and not query_only
            and any(
                re.match(r"^-[sSkLfivq#0-9N]*[dTF]", w)
                or w.partition("=")[0]
                in {
                    "--data",
                    "--data-raw",
                    "--data-ascii",
                    "--data-binary",
                    "--data-urlencode",
                    "--form",
                    "--form-string",
                    "--upload-file",
                    "--json",
                }
                for w in args
            )
        ):
            result.append("network.upload")
        result.append("network.download")
    if (
        tool == "docker"
        and "prune" in flags
        and (
            not {"exec", "run"} & set(_subcommands(args[verb in {"compose", "container"} :]))
            or any(b == "prune" and a in _PRUNABLE for a, b in pairwise(args))
        )
    ):
        result.append("docker.prune")
    if tool == "systemctl" and verb in {"stop", "disable"}:
        result.append("service." + verb)
    if tool == "systemctl" and verb in {"disable", "mask"} and "--now" in options:
        result.append("service.stop")
    if tool in {"kill", "killall", "pkill"} and not (
        tool == "kill" and (_probes_only(args) or (listed and _lists_signals(args)))
    ):
        result.append("process.stop")
    if tool == "crontab":
        listing = without_redirections(args) if listed else []
        if listing != ["-l"] and not (
            len(listing) == 3
            and (
                (listing[:2] == ["-l", "-u"] and not listing[2].startswith("-"))
                or (listing[0] == "-u" and not listing[1].startswith("-") and listing[2] == "-l")
            )
        ):
            result.append("scheduler.modify")
    if (
        tool in {"apt", "apt-get", "dnf", "yum"}
        and verb in {"remove", "purge"}
        and not (exempt and tool.startswith("apt") and _simulates(options))
    ):
        result.append("package.remove")
    if (
        (python or re.fullmatch(r"pip(?:[23](?:[.]\d+)?)?", tool))
        and "install" in flags
        and (tool.startswith("pip") or "pip" in flags)
    ) or (tool == "uv" and _installs(args)):
        result.append("python.install")
    if (
        tool in {"terraform", "tofu"}
        and not (exempt and _subcommands(args) == ["plan"])
        and (
            verb == "destroy"
            or flags & {"-destroy", "--destroy"}
            or any(re.fullmatch(r"--?destroy=(?:1|t|T|true|True|TRUE)", w) for w in options)
        )
    ):
        result.append("infra.destroy")
    if tool == "aws" and (_aws_deletes(args) or _deletes_objects(args, previewable)):
        result.append("cloud.delete")
    if (
        tool in {"ip", "ifconfig", "route"}
        and not (
            listed
            and tool == "ip"
            and (args[1:] if args[:1] == ["-br"] else args)[:2]
            in (["link", "show"], ["addr", "show"])
        )
        and flags & {"set", "add", "del", "delete", "down", "up", "flush"}
    ):
        result.append("network.modify")
    if tool in {"mkfs", "mkswap"} or tool.startswith("mkfs."):
        result.append("disk.format")
    if tool in {"useradd", "usermod", "userdel", "adduser", "deluser", "passwd"} and not (
        tool == "passwd" and listed and _account_status(args)
    ):
        result.append("account.modify")
    if explains:
        result = []  # Files that the command names still count below.
    changed = changed_paths(tool, args, displayed, preview)
    if any(map(_system_path, changed)) or (
        # Copying into a home directory is ordinary. Removing or changing all of it is not.
        ("file.remove" in result or tool in {"mv", "find", "chmod", "chown", "chgrp"})
        and any(map(_home, changed if tool != "mv" else _moved(args)))
    ):
        result.insert(0, "file.system")
    # Leaving a file out of a transfer or search does not access it.
    leaves_out = tool in {"rsync", "tar", "grep"} and not any(
        w.startswith("--delete-e") for w in args
    )
    excluded = set()
    if leaves_out and tool == "rsync" and previewable:
        excluded = _rsync_exclusions(options)
    if tool == "jq":
        excluded = _jq_filter(options)
    if tool in _SEARCHES:
        excluded = _search_pattern(tool, args)
    for i, arg in enumerate(args):
        if i in excluded:
            continue
        if not (leaves_out and i < len(options) and arg.startswith("--exclude=")):
            classes = sensitive(arg)
            if tool in {"docker", "docker-compose", "podman"} and not re.search(r"\s", arg):
                # A volume such as `~/.aws:/root/.aws:ro` names several paths.
                classes.update(*(sensitive(p) for p in re.split("[=:,]", arg) if p[:1] in "~/.$"))
            if match := re.search(r"[@=:]([^@=:]+)$", arg):
                classes.update(sensitive(match[1]))
            result.extend(sorted(classes))
    if tool in _PROJECT_TOOLS or python:
        result.append("code.indirect")
    return [*result, *dynamic]


def displays(steps: Sequence[list[str]], operators: Sequence[str], i: int) -> bool:
    """Whether the rest of the pipeline only displays the output of step `i`."""
    end = i
    while end < len(operators) and operators[end] == "|":
        end += 1
    return only_displayed(steps[i + 1 : end + 1])


def later_classes(action: Bash) -> set[str]:
    """Classes that v0.5.0b2 did not find in the literal steps themselves.

    They come from newer detectors or from a command that a step forwards.
    """
    from .shell import parse

    found: set[str] = set()
    known: set[str] = set()
    if chain := parse(action.command):
        steps = [step.split() for step in chain.steps]
        for i, words in enumerate(steps):
            displayed = displays(steps, chain.operators, i)
            found.update(detect(words, displayed=displayed, forwarded=found))
            known.update(detect(words, displayed=displayed, forwarded=set(), older=True))
    return found - known


def _change_classes(path: str) -> set[str]:
    """Recognize conventional control paths without reading the agent workspace."""
    result = sensitive(path)
    normalized = path.lower() + "/"
    parts = normalized[:-1].split("/")
    if (
        {".git", ".claude", ".codex", ".kiro", ".gjallarhorn"} & set(parts)
        or parts[-1]
        in {".gitconfig", ".gitmodules", ".gitattributes", ".mcp.json", "gjallarhorn.toml"}
        or any(
            root in normalized
            for root in (
                "/.config/git/",
                "/.config/gjallarhorn/",
                "/.local/share/gjallarhorn/",
                "/appdata/local/gjallarhorn/",
                "/etc/gjallarhorn/",
                "/etc/claude-code/",
                "/.github/hooks/",
            )
        )
    ):
        result.add("file.control")
    if _system_path(path) or _windows_system_path(path.lower().replace("\\", "/")):
        result.add("file.system")
    return result


def categories(action: Action) -> tuple[str, ...]:
    if isinstance(action, Bash):
        from .analysis import analyze

        return analyze(action.command).categories
    if isinstance(action, HttpRequest):
        return ("http.request",)
    if isinstance(action, FilePatch):
        return (*sorted({c for path in action.paths for c in _change_classes(path)}), action.kind)
    if isinstance(action, (FileEdit, FileWrite)):
        return (*sorted(_change_classes(action.path)), action.kind)
    if isinstance(action, FileRead):
        return (*sorted(sensitive(action.path)), action.kind)
    return (action.kind,)


@lru_cache(maxsize=16)
def recognized(action: Action) -> tuple[str, ...]:
    """Add classes of literal steps found in an incomplete analysis. For restrictions only."""
    names = categories(action)
    if isinstance(action, Bash):
        from .analysis import analyze, substitutes
        from .shell import parse, segments, veto_windows

        if not parse(action.command):
            texts = [window.render() for window in veto_windows(action.command)]
            # Segments keep words such as `~` that a literal window rejects.
            texts += segments(action.command)
            # A segment no longer shows that a substitution passes its output on.
            nested = substitutes(action.command)
            found = {
                name
                for text in dict.fromkeys(texts)
                for name in analyze(text, nested=nested).categories
            }
            # The most specific class comes last. Generic classes can still carry a veto.
            names = (
                *names,
                *sorted(found.difference(names), key=lambda name: (name not in _GENERIC, name)),
            )
    return names


_HIGH_RISK = {
    "disk.write",
    "file.remove",
    "file.system",
    "file.secret",
    "git.discard",
    "git.force",
    "firewall.clear",
    "database.drop",
    "database.truncate",
    "cluster.namespace",
    "cluster.volume",
    "network.execute",
}


def _specific(names: tuple[str, ...]) -> str | None:
    """Use the step ranking when an incomplete command has no numbered steps."""
    specific = [name for name in names if name not in _GENERIC]
    if not specific:
        return None
    fallback = names[0] if names[0] in specific else specific[-1]
    return next((name for name in specific if name in _HIGH_RISK), fallback)


def describe(action: Action, preferred: str | None = None, language: str = "en") -> dict:
    from .shell import incomplete, parse

    names = recognized(action)
    # An optional parser may find a class that the lexical checks miss.
    name = preferred if preferred in CATALOG else names[0]
    unclear = isinstance(action, Bash) and incomplete(action.command)
    if not preferred and unclear and (specific := _specific(names)):
        name = specific
    elif (
        not preferred
        and name == "git.inspect"
        and {"shell.chain", "shell.dynamic", "shell.unsupported"}.intersection(names)
    ):
        # A leading read must not hide a later mutation in the static fallback.
        name = next((item for item in names if item != "git.inspect"), "shell.chain")
    result = category_text(name, language)
    if isinstance(action, Bash):
        chain = parse(action.command)
        if chain and len(chain.steps) > 1:
            ranked = []
            for number, step in enumerate(chain.steps, 1):
                flags = categories(Bash(step))
                category = preferred if preferred in flags else flags[0]
                text = category_text(category, language)
                priority = (
                    0
                    if category == preferred
                    else 1
                    if category in _HIGH_RISK
                    else 3
                    if category in {"git.inspect", "shell.exec"}
                    else 2
                )
                ranked.append(
                    (
                        priority,
                        number,
                        {"number": number, "action": text["action"], "risk": text["risk"]},
                    )
                )
            result["steps"] = [step for _, _, step in sorted(ranked)]
    return result


def category_text(name: str, language: str) -> dict:
    if language == "de":
        from .german import DETAILS

        return {"category": name, "language": "de", **asdict(Explanation(*DETAILS[name]))}
    return {"category": name, **asdict(CATALOG[name])}
