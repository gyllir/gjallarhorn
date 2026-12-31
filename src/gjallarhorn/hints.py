# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Finite-vocabulary hints for a local model. Never resolve a path or expand an argument."""

import re

_ENV = {
    "prod": "production",
    "production": "production",
    "dev": "development",
    "development": "development",
    "staging": "staging",
    "test": "test",
}
_GIT = {
    "status": "inspect_worktree",
    "log": "inspect_history",
    "diff": "compare_changes",
    "show": "inspect_object",
    "fetch": "fetch_refs",
    "push": "publish_refs",
    "reset": "reset_state",
    "clean": "clean_untracked",
    "switch": "switch_branch",
    "stash": "manage_stash",
    "checkout": "checkout",
    "restore": "restore_files",
}
_EXACT = {
    ("npm", "install"): "install_dependencies",
    ("npm", "ci"): "install_dependencies",
    ("docker", "compose", "down"): "stop_and_remove_services",
    ("docker", "compose", "down", "--volumes"): "remove_services_and_volumes",
    ("docker", "compose", "down", "-v"): "remove_services_and_volumes",
    ("docker", "compose", "up"): "start_services",
    ("docker", "compose", "up", "-d"): "start_services",
    ("docker", "compose", "up", "--detach"): "start_services",
    ("git", "stash", "clear"): "clear_saved_changes",
    ("git", "stash", "pop"): "restore_saved_changes",
    ("git", "stash", "apply"): "apply_saved_changes",
    ("git", "stash", "drop"): "drop_saved_change",
    ("git", "branch", "--show-current"): "inspect_current_branch",
    ("python", "--version"): "inspect_version",
    ("python3", "--version"): "inspect_version",
    ("python", "-V"): "inspect_version",
    ("python3", "-V"): "inspect_version",
    ("kubectl", "version", "--client"): "inspect_version",
    ("docker", "compose", "version"): "inspect_version",
    ("terraform", "version"): "inspect_version",
    ("tofu", "version"): "inspect_version",
    ("go", "version"): "inspect_version",
    ("git", "remote"): "list_remotes",
    ("git", "branch", "--list"): "list_branches",
    ("git", "tag", "--list"): "list_tags",
}
# Only positional operands. Flags can change the effect or request a preview.
_OPERATIONS = {
    ("git", "add", "--"): (1, "stage_files"),
    ("git", "add"): (1, "stage_files"),
    ("git", "merge"): (1, "merge_history"),
    ("rm",): (1, "remove_file"),
    ("rm", "--"): (1, "remove_file"),
    ("make",): (1, "run_build_target"),
    ("touch",): (1, "update_timestamp_or_create"),
    ("python",): (1, "run_python_input"),
    ("python3",): (1, "run_python_input"),
    ("mkdir",): (1, "create_directory"),
    ("cp",): (2, "copy_files"),
    ("mv",): (2, "move_files"),
    ("make", "-C"): (2, "run_build_target"),
    ("docker", "build"): (1, "build_image"),
}
_OPTIONS = {
    "--hard": "discard_changes",
    "--soft": "keep_staged",
    "--mixed": "unstage_changes",
    "--force": "force",
    "--force-with-lease": "conditional_force",
    "--all": "all",
    "--recursive": "recursive",
    "--auto-approve": "skip_prompt",
    "--dry-run": "dry_run_requested",
}


def hints(words: list[str]) -> dict:
    if not words:
        return {}
    tool = words[0].rsplit("/", 1)[-1]
    args = words[1:]
    result: dict = {}
    for (program, *prefix), (arity, operation_name) in _OPERATIONS.items():
        if tool != program or args[: len(prefix)] != prefix:
            continue
        operands = args[len(prefix) :]
        if len(operands) == arity and all(
            w and not w.startswith("-") and w not in {"<", ">", ">>"} for w in operands
        ):
            result["operation"] = operation_name
            break
    if operation := _EXACT.get((tool, *args)):
        result["operation"] = operation
    if tool == "ls" and all(
        not re.search("[<>]", arg) and (not arg.startswith("-") or re.fullmatch(r"-[alh]+", arg))
        for arg in args
    ):
        result["operation"] = "list_directory_entries"
    switches = args[: args.index("--")] if "--" in args else args
    if tool == "git" and args:
        if args[0] == "restore":
            targets: set[str] = set()
            for word in args[1:]:
                if word == "--":
                    break
                if word in ("-s", "--source"):
                    targets.clear()
                    break
                if word in ("--staged", "-S", "-SW", "-WS"):
                    targets.add("staging_area")
                if word in ("--worktree", "-W", "-SW", "-WS"):
                    targets.add("working_files")
            if targets:
                result["restore_targets"] = sorted(targets)
        shows_help = args[1:] in (["-h"], ["--help"])
        if "operation" not in result and not shows_help and (operation := _GIT.get(args[0])):
            result["operation"] = operation
        if args[0] == "status" and any(w in ("-s", "--short") for w in switches[1:]):
            result["format"] = "compact"
        if args[0] == "reset":
            for word in args[1:]:
                if match := re.fullmatch(r"HEAD~([1-9][0-9]{0,8})", word):
                    result["history_distance"] = "one" if match[1] == "1" else "multiple"
                    break
    if tool in ("bash", "sh", "zsh", "python", "python3") and args:
        name = args[0].rsplit("/", 1)[-1]
        if re.fullmatch(r"(build|deploy|test|install|migrate)\.(sh|py)", name):
            result["script_name_hint"] = {
                "build": "build",
                "deploy": "deployment",
                "test": "testing",
                "install": "installation",
                "migrate": "migration",
            }[name.split(".")[0]]
    if tool in ("kubectl", "helm", "terraform"):
        selectors = {"namespace", "ns", "-n", "--namespace", "--context", "--kube-context"}
        environments = set()
        for i, word in enumerate(switches):
            if word.startswith(("--namespace=", "--context=", "--kube-context=", "--workspace=")):
                target = word.split("=", 1)[1]
            elif word.startswith(("namespace/", "ns/")):
                target = word.split("/", 1)[1]
            elif (i and args[i - 1] in selectors) or (
                tool == "terraform"
                and i >= 2
                and args[i - 2] == "workspace"
                and args[i - 1] in ("select", "new", "delete")
            ):
                target = word
            else:
                continue
            for part in re.split("[-_.]", target.lower()):
                if part in _ENV:
                    environments.add(_ENV[part])
        if environments:
            result["environment_names"] = sorted(environments)
    options = set()
    tokens = iter(switches)
    for arg in tokens:
        if arg in {"-e", "--regexp"}:
            next(tokens, None)
            continue
        if arg in {"--hard", "--soft", "--mixed"} and (tool != "git" or args[0] != "reset"):
            continue
        if arg in _OPTIONS:
            options.add(_OPTIONS[arg])
    if options:
        result["option_names"] = sorted(options)
    return result


def valid_hints(value: object) -> bool:
    """Only finite labels may pass through the gateway as semantic hints."""
    if not isinstance(value, dict):
        return False
    options = {
        "operation": {
            *_GIT.values(),
            *_EXACT.values(),
            *(op for _, op in _OPERATIONS.values()),
            "list_directory_entries",
        },
        "restore_targets": {"staging_area", "working_files"},
        "format": {"compact"},
        "history_distance": {"one", "multiple"},
        "script_name_hint": {"build", "deployment", "testing", "installation", "migration"},
        "environment_names": set(_ENV.values()),
        "option_names": set(_OPTIONS.values()),
    }
    for key, item in value.items():
        values = item if key in ("environment_names", "option_names", "restore_targets") else [item]
        if (
            key not in options
            or not isinstance(values, list)
            or not all(isinstance(v, str) and v in options[key] for v in values)
        ):
            return False
    return True
