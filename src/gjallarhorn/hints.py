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
_INSPECTIONS = {
    ("git", "branch", "--show-current"): "inspect_current_branch",
    ("python", "--version"): "inspect_version",
    ("python3", "--version"): "inspect_version",
    ("python", "-V"): "inspect_version",
    ("python3", "-V"): "inspect_version",
    ("kubectl", "version", "--client"): "inspect_version",
    ("docker", "compose", "version"): "inspect_version",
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
    if operation := _INSPECTIONS.get((tool, *args)):
        result["operation"] = operation
    if tool == "ls" and all(
        not arg.startswith("-") or re.fullmatch(r"-[alh]+", arg) for arg in args
    ):
        result["operation"] = "list_directory_entries"
    if tool == "git" and args:
        if operation := _GIT.get(args[0]):
            result["operation"] = operation
        if args[0] == "status" and any(w in ("-s", "--short") for w in args[1:]):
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
        environments = set()
        for i, word in enumerate(args):
            if word.startswith(("--namespace=", "--context=", "--kube-context=", "--workspace=")):
                target = word.split("=", 1)[1]
            elif word.startswith(("namespace/", "ns/")):
                target = word.split("/", 1)[1]
            elif i and args[i - 1] in (
                "namespace",
                "ns",
                "-n",
                "--namespace",
                "--context",
                "--kube-context",
                "workspace",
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
    for arg in args:
        if arg == "--":
            break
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
        "operation": {*_GIT.values(), *_INSPECTIONS.values(), "list_directory_entries"},
        "format": {"compact"},
        "history_distance": {"one", "multiple"},
        "script_name_hint": {"build", "deployment", "testing", "installation", "migration"},
        "environment_names": set(_ENV.values()),
        "option_names": set(_OPTIONS.values()),
    }
    for key, item in value.items():
        values = item if key in ("environment_names", "option_names") else [item]
        if (
            key not in options
            or not isinstance(values, list)
            or not all(isinstance(v, str) and v in options[key] for v in values)
        ):
            return False
    return True
