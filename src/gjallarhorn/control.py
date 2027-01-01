# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Management CLI. Operator commands use an explicit database, clients use HTTP."""

import argparse
import ipaddress
import json
import os
import sys
from pathlib import Path
from uuid import UUID

from .local import (
    AssignmentTime,
    Config,
    EndpointConflict,
    private_file,
    read_limited,
    sync_directory,
)
from .patterns import BroadRuleError, RulePathError
from .policy import Mode, ShellRuleFormatError, label
from .server import DEFAULT_EVENTS_PER_MINUTE


def _credential(path: Path) -> str:
    with private_file(path, os.O_RDONLY) as fd:
        data = os.read(fd, 16387)
    if not data or len(data) > 16386:
        raise ValueError("Bad credential")
    token = data.decode("ascii").strip()
    if not token or len(token) > 16384 or any(not 33 <= ord(c) <= 126 for c in token):
        raise ValueError("Invalid credential")
    return token


def _subject(path: Path) -> str:
    # Federation.binding validates the identifier, including surrounding whitespace.
    with private_file(path, os.O_RDONLY) as fd:
        return os.read(fd, 2051).decode().removesuffix("\n").removesuffix("\r")


def _write(path: Path, value: str):
    with private_file(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL) as fd:
        try:
            raw = value.encode("utf-8")
            if os.write(fd, raw) != len(raw):
                raise OSError("Short write")
            os.fsync(fd)
            sync_directory(path.parent)
        except OSError:
            if os.path.samestat(path.lstat(), os.fstat(fd)):
                path.unlink()
            raise


def parser():
    root = argparse.ArgumentParser(prog="gjallarhorn control")
    sub = root.add_subparsers(dest="cmd", required=True)
    sub.add_parser("migrate", help="Apply migrations to GJALLARHORN_DATABASE_URL")
    switch = sub.add_parser(
        "switch-database-login", help="Validate and replace local runtime credentials"
    )
    switch.add_argument("--current", required=True, type=Path)
    switch.add_argument("--candidate", required=True, type=Path)
    switch.add_argument("--require-database-tls", action="store_true")
    learning = sub.add_parser(
        "policy-learning", help="Aggregate action classes across an organization"
    )
    learning.add_argument("--org", required=True)
    output = learning.add_mutually_exclusive_group()
    output.add_argument(
        "--intelligence",
        action="store_true",
        help="Inspect 30 days of policy and reviewer evidence",
    )
    output.add_argument(
        "--intelligence-dashboard",
        type=Path,
        help="Write a private 30-day report including qualifying team names",
    )
    output.add_argument("--suggest", action="store_true")
    output.add_argument(
        "--scope-example",
        nargs=2,
        metavar=("CLASS", "CWD"),
        help="Draft one candidate and four local review cases as JSON",
    )
    output.add_argument(
        "--dashboard", type=Path, help="Write a private seven-day organization report"
    )
    notify = sub.add_parser(
        "forward-findings", help="Send up to 100 signed updates to an HTTPS webhook"
    )
    for key in ("org", "team", "endpoint"):
        notify.add_argument("--" + key, required=True)
    notify.add_argument("--signing-key", type=Path, required=True)
    offset = notify.add_mutually_exclusive_group(required=True)
    offset.add_argument("--after", type=int)
    offset.add_argument("--cursor-file", type=Path)
    siem = sub.add_parser("forward-events", help="Deliver one verified export to a SIEM")
    for key in ("org", "team", "sha256"):
        siem.add_argument("--" + key, required=True)
    siem.add_argument(
        "--integrity",
        action="store_true",
        help="Forward an integrity snapshot with device identifiers",
    )
    siem.add_argument("--export", type=Path, required=True)
    siem.add_argument("--token-file", type=Path)
    siem.add_argument("--ca-file", type=Path)
    destination = siem.add_mutually_exclusive_group(required=True)
    destination.add_argument("--syslog", type=Path)
    destination.add_argument("--hec")
    destination.add_argument("--wazuh", type=Path, help="Append JSON lines for a local Wazuh agent")
    binding = sub.add_parser("incident-bind", help="Seal an account mapping for two custodians")
    for option in ("input", "output"):
        binding.add_argument("--" + option, type=Path, required=True)
    for option in ("first", "second"):
        binding.add_argument("--" + option, required=True)
    incident_key = sub.add_parser("incident-keygen", help="Generate one incident custodian key")
    incident_key.add_argument("--key", required=True, type=Path)
    release = sub.add_parser(
        "incident-release", help="Release one sealed attempt to a second custodian"
    )
    for option in ("org", "team", "device"):
        release.add_argument("--" + option, required=True)
    release.add_argument("--binding", type=Path)
    release.add_argument("--request-id", type=UUID, required=True)
    opening = sub.add_parser("incident-open", help="Open a released attempt offline")
    opening.add_argument("--input", type=Path, required=True)
    for step in (release, opening):
        step.add_argument("--case", required=True)
        for option in ("key", "access-log", "output"):
            step.add_argument("--" + option, type=Path, required=True)
    attest = sub.add_parser("reviewer-enroll", help="Sign an offline account-to-key mapping")
    summary = sub.add_parser(
        "decision-report", help="Verify one decision against a receipt and render private HTML"
    )
    for option in ("input", "output"):
        for stage in (attest, summary):
            stage.add_argument("--" + option, type=Path, required=True)
    attest.add_argument("--key", type=Path, required=True)
    summary.add_argument("--grant", type=Path, required=True)
    summary.add_argument("--release-public", required=True)
    summary.add_argument("--receipt", type=Path, required=True)
    summary.add_argument("--binding", type=Path)
    summary.add_argument("--registrar")
    summary.add_argument("--host-receipt", type=Path)
    summary.add_argument("--host-public")
    summary.add_argument("--include-action", action="store_true")
    for option in ("reviewer", "case", "purpose"):
        summary.add_argument("--" + option, required=True)
    disclose = sub.add_parser(
        "decision-release", help="Authorize one encrypted reviewer record for a case"
    )
    disclose.add_argument("--release-key", type=Path, required=True)
    disclose.add_argument("--minutes", type=int, default=15)
    inspect = sub.add_parser(
        "decision-open", help="Check a disclosure grant and open the signed record"
    )
    inspect.add_argument("--release-public", required=True)
    for step in (disclose, inspect):
        for option in ("case", "purpose", "challenge", "reviewer"):
            step.add_argument("--" + option, required=True)
        for option in ("key", "access-log", "output", "input"):
            step.add_argument("--" + option, type=Path, required=True)
    assessment = sub.add_parser(
        "model-assess", help="Compare a local Evaluation Lab export with preset criteria"
    )
    for flag in ("report", "criteria", "cases"):
        assessment.add_argument("--" + flag, type=Path, required=True)
    model_check = sub.add_parser(
        "model-check", help="Check model deployment without running inference"
    )
    model_check.add_argument("--model-registry", type=Path, required=True)
    model_check.add_argument("--database-credentials", type=Path)
    model_check.add_argument("--require-database-tls", action="store_true")
    inventory = sub.add_parser(
        "inventory", help="List principals and policy digests for disaster recovery"
    )
    inventory.add_argument("--org", required=True)
    export = sub.add_parser(
        "export-events", help="Export one team's received audit metadata as private NDJSON"
    )
    for option in ("org", "team", "before"):
        export.add_argument("--" + option, required=True)
    export.add_argument("--since", help="First UTC day or hour (2026-01-31T14:00Z) to include")
    export.add_argument("--output", required=True, type=Path)
    compare = sub.add_parser(
        "reconcile-events", help="Check a local device sample against a team export offline"
    )
    for option in ("org", "team", "device", "sha256"):
        compare.add_argument("--" + option, required=True)
    for option in ("sample", "export"):
        compare.add_argument("--" + option, required=True, type=Path)
    hold = sub.add_parser(
        "archive-hold", help="Protect a live audit receipt and its archive from retirement"
    )
    hold.add_argument("--release", action="store_true")
    fetch = sub.add_parser(
        "archive-fetch", help="Export one encrypted decision to the first custodian"
    )
    fetch.add_argument("--purpose", required=True)
    fetch.add_argument("--output", type=Path, required=True)
    for operation in (hold, fetch):
        for opt in ("org", "team", "device", "case"):
            operation.add_argument("--" + opt, required=True)
        operation.add_argument("--request-id", type=UUID, required=True)
    lifecycle = sub.add_parser(
        "lifecycle",
        help="Inspect or set retention, device token lifetimes and the reporting minimum",
    )
    lifecycle.add_argument("--org", required=True)
    lifecycle.add_argument("--team-archive-limit", type=int)
    lifecycle.add_argument("--retention-days", type=int)
    lifecycle.add_argument("--device-token-days", type=int, help="Zero disables expiry")
    lifecycle.add_argument(
        "--minimum-people", type=int, help="People required per reported group (at least 5)"
    )
    retire = sub.add_parser(
        "retire-events", help="Preview retirement of a team's older audit payloads"
    )
    for option in ("org", "team", "before"):
        retire.add_argument("--" + option, required=option != "before")
    retire.add_argument("--include-archives", action="store_true")
    retire.add_argument("--apply", metavar="PLAN", help="Apply a previously reviewed plan digest")
    aside = sub.add_parser(
        "set-aside", help="Preview how a device continues after one refused audit record"
    )
    for option in ("org", "team", "device", "case"):
        aside.add_argument("--" + option, required=True)
    aside.add_argument("--request-id", type=UUID, required=True)
    aside.add_argument("--queue", type=Path, required=True, help="Copy of the device's audit file")
    aside.add_argument(
        "--apply", action="store_true", help="Reserve the ID and move the chain past the record"
    )
    impact = sub.add_parser(
        "baseline-plan", help="Review the impact of an organization policy on every published team"
    )
    impact.add_argument("--org", required=True)
    impact.add_argument("--policy", required=True, type=Path)
    impact.add_argument("--apply", metavar="PLAN", help="Publish the reviewed baseline plan")
    impact.add_argument(
        "--approval", type=Path, action="append", help="Supply once per signer with --apply"
    )
    roster = sub.add_parser("baseline-review", help="Configure organization policy reviewers")
    roster.add_argument("--org", required=True)
    roster.add_argument("--expected-generation", required=True, type=int)
    mode = roster.add_mutually_exclusive_group(required=True)
    mode.add_argument("--direct", action="store_true", help="Allow direct publication")
    mode.add_argument("--reviewer", action="append", metavar="NAME=PUBLIC_KEY")
    sign = sub.add_parser("baseline-sign", help="Recompute and sign a reviewed organization plan")
    sign.add_argument("--org", required=True)
    sign.add_argument("--policy", required=True, type=Path)
    sign.add_argument("--plan", required=True)
    sign.add_argument("--key", required=True, type=Path)
    sign.add_argument("--output", required=True, type=Path)
    baseline = sub.add_parser("baseline", help="Publish organization-wide deny rules")
    baseline.add_argument("--org", required=True)
    baseline.add_argument("--policy", required=True, type=Path)
    baseline.add_argument("--expected-generation", required=True, type=int)
    review = sub.add_parser("review-mode", help="Set the team publication requirement")
    for option in ("org", "team"):
        review.add_argument("--" + option, required=True)
    review.add_argument("--expected-generation", type=int, required=True)
    review.add_argument("--mode", choices=("independent", "direct"), required=True)
    gen = sub.add_parser("keygen", help="Create a signing key and display its public key")
    gen.add_argument("--key", required=True, type=Path)
    serve = sub.add_parser("serve", help="Serve the API, using IPv4 loopback by default")
    serve.add_argument("--listen", default="127.0.0.1", type=ipaddress.IPv4Address)
    serve.add_argument("--database-credentials", type=Path)
    serve.add_argument("--require-database-tls", action="store_true")
    serve.add_argument("--tls-cert", type=Path)
    serve.add_argument("--tls-key", type=Path)
    serve.add_argument(
        "--synthetic-audit",
        action="store_true",
        help="Disposable combined demos only. Allow admin and reader access to synthetic receipts.",
    )
    serve.add_argument("--specialists-only", action="store_true")
    serve.add_argument("--decision-vault", action="store_true")
    serve.add_argument("--events-per-minute", type=int, default=DEFAULT_EVENTS_PER_MINUTE)
    serve.add_argument("--client-ca-file", type=Path)
    serve.add_argument(
        "--service", choices=("combined", "operations", "reports"), default="operations"
    )
    keys = serve.add_mutually_exclusive_group(required=True)
    keys.add_argument("--key", type=Path)
    keys.add_argument("--verification-key")
    serve.add_argument("--federation", type=Path)
    serve.add_argument(
        "--security-reader",
        nargs=3,
        metavar=("ORG", "TEAM", "ID"),
        action="append",
        default=[],
        help="Allow one active human membership to read suppressed organization metrics",
    )
    serve.add_argument("--model-registry", type=Path)
    login = sub.add_parser(
        "login", help="Sign in with a browser and save a short-lived access token"
    )
    login.add_argument("--federation", type=Path, required=True)
    login.add_argument("--ca-file", type=Path)
    login.add_argument("--port", type=int, default=0)
    login.add_argument(
        "--scope", choices=("read", "admin", "policy", "responder", "budget"), default="read"
    )
    login.add_argument("--team", help="Check mapped group membership for a budget login")
    login.add_argument("--output", type=Path, required=True)
    bind = sub.add_parser("bind", help="Grant a federated subject a team role")
    for option in ("team", "name"):
        bind.add_argument("--" + option, required=True)
    identity = bind.add_mutually_exclusive_group(required=True)
    identity.add_argument("--subject-file", type=Path)
    identity.add_argument("--subject", help="Visible in process listings. Prefer --subject-file.")
    bind.add_argument("--kind", choices=["admin", "reader", "policy", "responder"], required=True)
    bind.add_argument("--federation", type=Path, required=True)
    serve.add_argument("--port", default=8765, type=int)
    owner = sub.add_parser(
        "bind-reviewer", help="Bind an approved reviewer public key to a private subject reference"
    )
    owner.add_argument("--org", required=True)
    owner.add_argument("--subject-file", type=Path, required=True)
    owner.add_argument("--public-key", required=True)
    provision = sub.add_parser(
        "provision", help="Reconcile a complete operator-supplied directory entry"
    )
    provision.add_argument("--keycloak-token-file", type=Path)
    provision.add_argument("--keycloak-ca-file", type=Path)
    for option in ("federation", "mapping", "entry", "subject-file", "output-dir"):
        provision.add_argument("--" + option, type=Path, required=True)
    offboard = sub.add_parser(
        "offboard", help="Revoke linked devices and optionally federated access"
    )
    offboard.add_argument("--org", required=True)
    offboard.add_argument("--subject-file", type=Path, required=True)
    offboard.add_argument("--federation", type=Path)
    offboard.add_argument("--idp-subject-file", type=Path)
    for cmd, text in (
        ("enroll", "Create a team credential or device enrollment"),
        ("rotate", "Replace an active credential and write the new token"),
        ("revoke", "Disable a credential or device"),
    ):
        op = sub.add_parser(cmd, help=text)
        op.add_argument("--org", required=True)
        op.add_argument("--team", required=True)
        op.add_argument("--name", required=True)
        if cmd == "rotate":
            op.add_argument("--expected-generation", required=True, type=int)
        if cmd == "enroll":
            op.add_argument(
                "--policy-team",
                action="append",
                default=[],
                help="Additional policy only, repeat for each membership",
            )
            op.add_argument(
                "--subject-file",
                type=Path,
                help="Private random subject reference, shared across one person’s devices",
            )
            op.add_argument(
                "--agent-file", type=Path, help="Immutable agent registration TOML for a new device"
            )
            op.add_argument(
                "--kind",
                required=True,
                choices=["admin", "reader", "policy", "responder", "device", "integrity"],
            )
        if cmd in ("enroll", "rotate"):
            op.add_argument("--output", required=True, type=Path)
    for cmd, text in (
        ("git-check", "Check a policy commit offline"),
        ("git-plan", "Compare a policy commit with the service and optionally apply it"),
        ("git-drift", "Compare the published policy with a reviewed commit"),
    ):
        op = sub.add_parser(cmd, help=text)
        for key in ("org", "team", "commit"):
            op.add_argument("--" + key, required=True)
        op.add_argument("--repo", type=Path, default=Path("."))
        if cmd != "git-drift":
            op.add_argument("--base-commit")
            op.add_argument("--mode", choices=list(Mode), type=Mode, default=Mode.ENFORCE)
        if cmd != "git-check":
            op.add_argument("--url", required=True)
            op.add_argument("--token-file", type=Path, required=True)
            op.add_argument("--ca-file", type=Path)
            op.add_argument("--client-cert", type=Path)
            op.add_argument("--client-key", type=Path)
        if cmd == "git-plan":
            op.add_argument("--apply", metavar="PLAN")
            op.add_argument("--proposal", type=UUID)
    from .activation import add_selection
    from .hosts import HOSTS

    activate = sub.add_parser(
        "activate-hooks", help="Sync and create dedicated managed host settings files"
    )
    activate.add_argument("--config", type=Path, required=True)
    activate.add_argument("--host", choices=("claude", *HOSTS), required=True)
    activate.add_argument("--output", type=Path, required=True)
    activate.add_argument(
        "--also",
        action="append",
        metavar="HOST=PATH",
        help="Additional dedicated registration in the same sync. Repeat per host.",
    )
    add_selection(activate)
    login_sync = sub.add_parser(
        "login-sync", help="Refresh and register managed hosts from a private login plan"
    )
    login_sync.add_argument("--plan", type=Path, required=True)
    status = sub.add_parser("status", help="Inspect a managed cache and queue locally")
    status.add_argument("--config", type=Path, required=True)
    status.add_argument("--url")
    repair = sub.add_parser(
        "repair-audit", help="Find records a stopped hook left outside the local audit chain"
    )
    repair.add_argument("--config", type=Path, required=True)
    repair.add_argument(
        "--apply",
        action="store_true",
        help="Keep a full copy, set the records aside and log each interruption",
    )
    for cmd, text in (
        ("sync", "Fetch and verify the signed policy assignment for this device"),
        ("upload", "Send the complete local audit queue, including records already sent"),
        ("archive-upload", "Deposit one encrypted decision record in the vault"),
        ("archive-sync", "Deposit queued decision records in the vault"),
        ("refresh", "Sync the policy, then deliver new audit records and a heartbeat"),
        ("plan", "Preview a team policy change against test cases and optionally apply it"),
        ("publish", "Publish a team policy directly"),
        ("show", "Show the published team policy"),
        ("events", "List received events in a synthetic demo"),
        ("trace", "Show one received audit event"),
        ("metrics", "Show team totals for the previous complete UTC day"),
        ("finding-status", "Count open findings that need attention"),
        ("devices", "List team devices and their installed revision"),
        ("history", "List published policy generations"),
        ("dashboard", "Write a private HTML team report"),
        ("console", "Open the team console on a loopback port"),
        ("memberships", "List the teams this credential can access"),
        ("members", "List team members and their roles"),
        ("proposals", "List policy proposals"),
        ("proposal", "Show one policy proposal"),
        ("review", "Check a proposal against test cases and optionally approve it"),
        ("reject", "Reject a policy proposal"),
        ("withdraw", "Withdraw your own policy proposal"),
        ("revision", "Show one published policy generation"),
        ("rollout", "Show the state of a canary rollout"),
        ("promote", "Publish a canary policy to the whole team"),
        ("abort", "Stop a canary and restore the previous policy"),
        (
            "integrity",
            "List device integrity. Exits 2 if a device reports broken evidence or changes",
        ),
        ("budget-grant", "Submit an approved model budget increase"),
    ):
        op = sub.add_parser(cmd, help=text)
        op.add_argument("--url")
        op.add_argument("--ca-file", type=Path)
        op.add_argument("--client-cert", type=Path)
        op.add_argument("--client-key", type=Path)
        if cmd == "console":
            auth = op.add_mutually_exclusive_group(required=True)
            auth.add_argument("--token-file", type=Path)
            auth.add_argument("--federation", type=Path)
            op.add_argument("--login-port", type=int)
            op.add_argument("--issuer-ca-file", type=Path)
            op.add_argument("--scope", choices=("read", "admin", "policy", "responder"))
        else:
            op.add_argument("--token-file", type=Path, required=True)
        if cmd == "budget-grant":
            op.add_argument("--request", type=Path, required=True, help="Approved grant JSON file")
        if cmd == "archive-sync":
            op.add_argument("--limit", type=int, default=10)
        if cmd == "archive-upload":
            op.add_argument("--challenge", required=True)
            op.add_argument("--request-id", required=True, type=UUID)
        if cmd in ("sync", "upload", "refresh", "archive-upload", "archive-sync"):
            op.add_argument("--config", required=True, type=Path)
        elif cmd == "console":
            op.add_argument("--port", default=0, type=int)
        elif cmd != "memberships":
            op.add_argument("--team", required=True)
        if cmd in ("proposal", "review", "reject", "withdraw", "abort", "promote"):
            op.add_argument("--id", type=UUID, required=True)
        if cmd == "revision":
            op.add_argument("--generation", type=int, required=True)
        if cmd in ("upload", "refresh"):
            op.add_argument("--batch-size", type=int, choices=range(1, 11), default=1)
        if cmd == "finding-status":
            op.add_argument(
                "--fail-on-attention",
                action="store_true",
                help="Return 2 if findings need attention",
            )
        if cmd == "trace":
            op.add_argument("--device", required=True)
            op.add_argument("--request-id", type=UUID, required=True)
        if cmd == "dashboard":
            op.add_argument("--output", required=True, type=Path)
        if cmd == "plan":
            op.add_argument(
                "--canary-device", action="append", help="Repeat for each device in the test group"
            )
            op.add_argument("--rollback", type=Path, help="Stable policy with a fresh revision")
        if cmd in ("plan", "publish"):
            op.add_argument("--policy", required=True, type=Path)
        if cmd in ("plan", "review"):
            op.add_argument("--cases", required=True, type=Path)
            op.add_argument("--mode", choices=list(Mode), type=Mode, default=Mode.ENFORCE)
            op.add_argument("--apply", metavar="PLAN", help="Apply the reviewed plan")
        if cmd == "publish":
            op.add_argument("--expected-generation", required=True, type=int)
    return root


def tls_options(listen: ipaddress.IPv4Address, cert: Path | None, key: Path | None):
    if cert is None and key is None and listen == ipaddress.IPv4Address("127.0.0.1"):
        return {}
    if cert is None or key is None:
        raise ValueError("A TLS certificate and private key are required")
    with private_file(key, os.O_RDONLY):
        pass
    return {"ssl_certfile": str(cert), "ssl_keyfile": str(key)}


def operator(args):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    if args.cmd in ("reviewer-enroll", "decision-report"):
        from .case_report import attest
        from .case_report import report as case_report

        (attest if args.cmd == "reviewer-enroll" else case_report)(args)
        return
    if args.cmd in ("decision-release", "decision-open"):
        from .evidence import case_action

        case_action(args)
        return
    if args.cmd == "forward-events":
        from .siem import forward

        print(json.dumps(forward(args)))
        return
    if args.cmd.startswith("incident-"):
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

        from . import incident

        if args.cmd == "incident-bind":
            _write(
                args.output,
                incident.bind_account(args.input, incident.Recipients(args.first, args.second)),
            )
            return
        if args.cmd == "incident-keygen":
            private = X25519PrivateKey.generate()
            _write(args.key, private.private_bytes_raw().hex())
            print(private.public_key().public_bytes_raw().hex())
            return
        paths = [args.key, args.access_log, args.output]
        if args.cmd == "incident-open":
            paths.append(args.input)
        if len({path.resolve() for path in paths}) != len(paths) or os.path.lexists(args.output):
            raise ValueError("Use distinct private files and a new output path")
        private = X25519PrivateKey.from_private_bytes(bytes.fromhex(_credential(args.key)))
        if args.cmd == "incident-release":
            document = incident.release(
                os.environ["GJALLARHORN_DATABASE_URL"],
                args.org,
                args.team,
                args.device,
                args.request_id,
                private,
                args.case,
                args.access_log,
                args.binding,
            )
        else:
            document = incident.open_case(args.input, private, args.case, args.access_log)
        _write(args.output, json.dumps(document, indent=2))
        return
    if args.cmd == "keygen":
        key = Ed25519PrivateKey.generate()
        _write(args.key, key.private_bytes_raw().hex())
        print(key.public_key().public_bytes_raw().hex())
        return

    from .server import store

    dsn = os.environ.get("GJALLARHORN_DATABASE_URL")
    if not dsn:
        raise ValueError("Missing GJALLARHORN_DATABASE_URL")
    if args.cmd == "switch-database-login":
        from .server.database import switch_login

        switch_login(dsn, args.current, args.candidate, args.require_database_tls)
        print(json.dumps({"switched": True}))
        return
    if args.cmd in ("archive-hold", "archive-fetch"):
        from .server.vault import manage

        manage(dsn, args)
        return
    if args.cmd == "forward-findings":
        from .server.notifications import forward as notify_findings

        print(json.dumps(notify_findings(dsn, args)))
        return
    federation = None
    if getattr(args, "federation", None):
        from .server.federation import Federation

        federation = Federation.load(args.federation)
    if args.cmd == "bind":
        if federation is None:
            raise ValueError("Missing federation configuration")
        store.bind(
            dsn,
            federation.organization,
            args.team,
            args.name,
            federation.binding(_subject(args.subject_file) if args.subject_file else args.subject),
            args.kind,
        )
    elif args.cmd == "review-mode":
        print(
            json.dumps(
                store.set_review(
                    dsn, args.org, args.team, args.expected_generation, args.mode == "independent"
                )
            )
        )
    elif args.cmd == "migrate":
        store.migrate(dsn)
    elif args.cmd == "inventory":
        print(json.dumps(store.inventory(dsn, args.org), indent=2))
    elif args.cmd == "policy-learning":
        if args.intelligence_dashboard:
            from .dashboard import intelligence_report
            from .server.learning import organization_intelligence

            report_data = organization_intelligence(dsn, args.org)
            _write(args.intelligence_dashboard, intelligence_report(args.org, report_data))
            print(
                json.dumps({"organization": args.org, "output": str(args.intelligence_dashboard)})
            )
            return
        if args.intelligence:
            from .server.learning import organization_intelligence

            print(json.dumps(organization_intelligence(dsn, args.org), indent=2))
            return
        if args.scope_example:
            from .server.learning import scoped_example

            print(json.dumps(scoped_example(dsn, args.org, *args.scope_example), indent=2))
            return
        if args.dashboard:
            from .dashboard import organization_report
            from .server.learning import overview

            _write(args.dashboard, organization_report(args.org, overview(dsn, args.org)))
            print(json.dumps({"organization": args.org, "output": str(args.dashboard)}))
            return
        from .server.learning import proposals as suggestions
        from .server.learning import report as learning_report

        print(
            json.dumps((suggestions if args.suggest else learning_report)(dsn, args.org), indent=2)
        )
    elif args.cmd == "export-events":
        from .server.export import export_events

        result = export_events(dsn, args.org, args.team, args.before, args.output, since=args.since)
        print(json.dumps(result, indent=2))
    elif args.cmd == "lifecycle":
        print(
            json.dumps(
                store.lifecycle(
                    dsn,
                    args.org,
                    args.retention_days,
                    args.device_token_days,
                    args.team_archive_limit,
                    args.minimum_people,
                )
            )
        )
    elif args.cmd == "retire-events":
        from .server.retention import retire

        print(
            json.dumps(
                retire(
                    dsn,
                    args.org,
                    args.team,
                    args.before,
                    args.apply,
                    include_archives=args.include_archives,
                ),
                indent=2,
            )
        )
    elif args.cmd == "set-aside":
        from .server.integrity import set_aside

        result = set_aside(
            dsn,
            args.org,
            args.team,
            args.device,
            args.request_id,
            args.case,
            args.queue,
            apply=args.apply,
        )
        print(json.dumps(result, indent=2))
        if args.apply:
            print(
                "Run 'control upload' once on the device. The gap stays visible as set_aside in "
                "the team report. A separate operations service cannot show it.",
                file=sys.stderr,
            )
    elif args.cmd == "baseline-review":
        from .server.approvals import configure

        print(json.dumps(configure(dsn, args.org, args.expected_generation, args.reviewer or [])))
    elif args.cmd in ("baseline-plan", "baseline-sign"):
        from .json_input import decode_json
        from .server.approvals import sign
        from .server.impact import impact

        raw = read_limited(args.policy)
        result = impact(dsn, args.org, raw)
        if args.cmd == "baseline-sign":
            key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(_credential(args.key)))
            signature = sign(result, args.plan, key)
            _write(args.output, json.dumps(signature))
            print(json.dumps({"name": signature["name"], "plan": signature["plan"]}))
            return
        if args.approval and (args.apply is None or len(args.approval) != 2):
            raise ValueError("Provide two approvals with --apply")
        if args.apply is not None:
            if args.apply != result["plan"]:
                raise ValueError("Baseline plan mismatch")
            result["publication"] = store.publish_baseline(
                dsn,
                args.org,
                raw,
                result["generation"],
                reviewed=args.apply,
                signatures=[decode_json(read_limited(path, 4096)) for path in args.approval or []],
            )
            result["applied"] = True
        print(json.dumps(result, indent=2))
    elif args.cmd == "baseline":
        result = store.publish_baseline(
            dsn, args.org, read_limited(args.policy), args.expected_generation
        )
        print(json.dumps(result))
    elif args.cmd == "serve":
        import logging

        import uvicorn

        from .server.api import create_app
        from .server.providers import Registry

        options = tls_options(args.listen, args.tls_cert, args.tls_key)
        if args.client_ca_file:
            import ssl

            if not options:
                raise ValueError("Client authentication requires TLS")
            options.update(ssl_ca_certs=str(args.client_ca_file), ssl_cert_reqs=ssl.CERT_REQUIRED)
        service_key = (
            Ed25519PrivateKey.from_private_bytes(bytes.fromhex(_credential(args.key)))
            if args.key
            else None
        )
        logging.basicConfig(level=logging.WARNING)
        logging.getLogger("gjallarhorn.access").setLevel(logging.INFO)
        logging.getLogger("gjallarhorn.routing").setLevel(logging.INFO)
        uvicorn.run(
            create_app(
                dsn,
                service_key,
                federation,
                service=args.service,
                synthetic_audit=args.synthetic_audit,
                verification_key=args.verification_key,
                database_credentials=args.database_credentials,
                require_database_tls=args.require_database_tls,
                events_per_minute=args.events_per_minute,
                decision_vault=args.decision_vault,
                specialists_only=args.specialists_only,
                security_readers=tuple(tuple(row) for row in args.security_reader),
                models=Registry.load(args.model_registry) if args.model_registry else None,
            ),
            host=str(args.listen),
            port=args.port,
            access_log=False,
            server_header=False,
            limit_concurrency=128,
            proxy_headers=False,
            **options,
        )
    elif args.cmd == "bind-reviewer":
        store.bind_reviewer(
            dsn, args.org, bytes.fromhex(_credential(args.subject_file)), args.public_key
        )
    elif args.cmd == "provision":
        from .json_input import decode_json
        from .server.directory import Directory, Entry, provision

        if federation is None:
            raise ValueError("Expected federation")
        directory = Directory.model_validate(decode_json(read_limited(args.mapping, trusted=True)))
        entry = Entry.model_validate(decode_json(read_limited(args.entry, trusted=True)))
        if args.keycloak_token_file:
            from .server.directory import keycloak_entry

            entry = keycloak_entry(
                federation,
                directory,
                entry,
                _credential(args.keycloak_token_file),
                args.keycloak_ca_file,
            )
        elif args.keycloak_ca_file:
            raise ValueError("Missing directory token")
        print(
            json.dumps(
                provision(
                    dsn,
                    federation,
                    directory,
                    entry,
                    bytes.fromhex(_credential(args.subject_file)),
                    lambda name, token: _write(args.output_dir / (name + ".token"), token),
                )
            )
        )
    elif args.cmd == "offboard":
        if bool(federation) != bool(args.idp_subject_file) or (
            federation and args.org != federation.organization
        ):
            raise ValueError("Expected matching federation and IdP subject")
        binding = federation.binding(_subject(args.idp_subject_file)) if federation else None
        print(
            json.dumps(
                store.offboard(
                    dsn, args.org, bytes.fromhex(_credential(args.subject_file)), binding
                )
            )
        )
    elif args.cmd == "revoke":
        store.revoke(dsn, args.org, args.team, args.name)
    elif args.cmd in ("enroll", "rotate"):

        def persist(token):
            _write(args.output, token)

        if args.cmd == "enroll":
            agent = None
            if args.agent_file:
                import tomllib

                from .agent import Agent

                agent = Agent.parse(tomllib.loads(read_limited(args.agent_file).decode()))
            store.enroll(
                dsn,
                args.org,
                args.team,
                args.name,
                args.kind,
                persist=persist,
                agent=agent,
                policy_teams=tuple(args.policy_team),
                subject=bytes.fromhex(_credential(args.subject_file))
                if args.subject_file
                else None,
            )
        else:
            store.rotate(dsn, args.org, args.team, args.name, args.expected_generation, persist)


def remote(args):
    from .client import Client, MissingEndpoint, upload

    options = {"ca_file": args.ca_file}
    if getattr(args, "client_cert", None) or getattr(args, "client_key", None):
        options.update(client_cert=args.client_cert, client_key=args.client_key)
    url = args.url
    device = Config.load(args.config) if hasattr(args, "config") else None
    if device and device.endpoint:
        url = device.endpoint.verify_url(url)
        options = device.endpoint.options(options)
    if not url:
        raise MissingEndpoint
    expires = None
    if args.cmd == "console" and args.federation:
        from .login import login
        from .server.federation import Federation

        token, expires = login(
            Federation.load(args.federation),
            args.scope or "read",
            args.login_port or 0,
            args.issuer_ca_file,
        )
    else:
        if args.cmd == "console" and any(
            v is not None for v in (args.login_port, args.issuer_ca_file, args.scope)
        ):
            raise ValueError("Login options require federation")
        token = _credential(args.token_file)
    client = Client(url, token, **options)
    if args.cmd in ("git-plan", "git-drift"):
        from .git_policy import managed

        return managed(client, args)
    if args.cmd == "console":
        from .console import serve

        serve(client, args.port, expires=expires)
        return {"console": "closed"}
    if args.cmd == "archive-sync":
        from .evidence import flush

        assert device
        return flush(client, device, args.limit)
    if args.cmd == "archive-upload":
        from .evidence import deposit

        assert device
        return deposit(client, device, args.request_id, args.challenge)
    if args.cmd in ("sync", "refresh"):
        assert device
        config = device

        def beat():
            from .integrity import heartbeat

            return heartbeat(client, config, args.config)

        def beat_after_failure():
            # Report it separately and preserve the original failure.
            if config.chain:
                try:
                    beat()
                except Exception as exc:  # noqa: BLE001 - never echo event contents
                    print(f"Integrity heartbeat failed ({type(exc).__name__})", file=sys.stderr)

        def deliver():
            if not config.audit.exists():
                cursor = config.audit.with_name(config.audit.name + ".cursor")
                traces = [cursor, config.audit, *([config.anchor] if config.chain else [])]
                if any(map(os.path.lexists, traces)):
                    raise FileNotFoundError("Audit log missing after prior use")
                print("Audit log not yet observed", file=sys.stderr)
                return 0
            return upload(client, config, incremental=True, batch_size=args.batch_size)

        try:
            snapshot = client.sync(config)
        except Exception:
            # Preserve the sync failure even when a separate upload also fails.
            if args.cmd == "refresh":
                try:
                    count = deliver()
                except Exception as exc:  # noqa: BLE001 - never echo event contents
                    from .client import Rejected

                    known = isinstance(exc, Rejected)
                    problem = str(exc) if known else f"Audit upload failed ({type(exc).__name__})"
                    print(problem, file=sys.stderr)
                else:
                    print(f"Audit events acknowledged: {count}", file=sys.stderr)
                beat_after_failure()
            raise
        result = {
            "revision": snapshot.policy.revision,
            "generation": snapshot.generation,
            "baseline_generation": snapshot.baseline_generation,
            "expires": snapshot.expires,
            "signer": snapshot.signer,
        }
        if args.cmd == "refresh":
            try:
                result["acknowledged"] = deliver()
            except Exception:
                beat_after_failure()
                raise
            if config.chain:
                result["integrity"] = beat()
        return result
    if args.cmd == "upload":
        assert device
        count = upload(client, device, batch_size=args.batch_size)
        if device.chain and not count:
            # An empty queue proves nothing. Compare the head with the server.
            from .client import AuditGap
            from .integrity import heartbeat

            if heartbeat(client, device, args.config)["status"] == "pending":
                # A hook can have added a record in the meantime.
                count = upload(client, device, batch_size=args.batch_size)
                if not count:
                    raise AuditGap
        return {"acknowledged": count}
    if args.cmd == "memberships":
        return client.request("GET", "/v1/memberships")
    path = f"/v1/teams/{label(args.team)}"
    if args.cmd == "finding-status":
        summary = client.request("GET", path + "/findings?view=attention")["summary"]
        fields = ("total", "unresolved", "attention", "expired", "unassigned")
        if any(type(summary.get(k)) is not int or summary[k] < 0 for k in fields) or not (
            max(summary["expired"], summary["unassigned"])
            <= summary["attention"]
            <= summary["unresolved"]
            <= summary["total"]
        ):
            raise ValueError("Invalid finding counts")
        return {key: summary[key] for key in fields}
    if args.cmd == "budget-grant":
        from .json_input import decode_json

        return client.request(
            "POST",
            path + "/budget-grants",
            decode_json(read_limited(args.request, 2048, trusted=True)),
        )
    if args.cmd == "integrity":
        return client.request("GET", path + "/integrity")
    if args.cmd in ("promote", "abort"):
        return client.request(
            "POST",
            f"{path}/rollout/{args.id}",
            {"decision": "promoted" if args.cmd == "promote" else "aborted"},
        )
    if args.cmd == "revision":
        return client.request("GET", f"{path}/history/{args.generation}")
    if args.cmd in ("proposal", "reject", "withdraw"):
        url = f"{path}/proposals/{args.id}"
        row = client.request("GET", url)
        if args.cmd == "proposal":
            return row
        return client.request(
            "POST",
            url + "/decision",
            {
                "decision": "withdrawn" if args.cmd == "withdraw" else "rejected",
                "expected_state": row["base_digest"],
            },
        )
    if args.cmd == "review":
        from .planning import plan_bytes

        return plan_bytes(
            client,
            args.team,
            None,
            read_limited(args.cases),
            args.mode,
            args.apply,
            proposal=args.id,
        )
    if args.cmd == "plan":
        from .planning import plan

        return plan(
            client,
            args.team,
            args.policy,
            args.cases,
            args.mode,
            args.apply,
            devices=args.canary_device,
            rollback=args.rollback,
        )
    if args.cmd == "publish":
        return client.request(
            "PUT",
            path + "/policy",
            {
                "expected_generation": args.expected_generation,
                "policy": read_limited(args.policy).decode("utf-8"),
            },
        )
    if args.cmd == "trace":
        return client.request("GET", f"{path}/events/{label(args.device)}/{args.request_id}")
    if args.cmd == "dashboard":
        from .dashboard import render

        report = render(args.team, client.request("GET", path + "/report"))
        _write(args.output, report)
        return {"team": args.team, "output": str(args.output)}
    resource = "policy" if args.cmd == "show" else args.cmd
    return client.request("GET", f"{path}/{resource}")


def main(argv):
    args = parser().parse_args(argv)
    try:
        from .activation import RegistrationConflict
        from .client import CachedSnapshotError, MissingEndpoint, Rejected
        from .integrity import UNTRUSTED, AuditMismatch, RecordNotSetAside

        if args.cmd == "login-sync":
            from .activation import login_sync

            print(json.dumps(login_sync(args.plan)))
            return 0
        if args.cmd == "activate-hooks":
            from .activation import activate

            print(json.dumps(activate(args)))
            return 0
        if args.cmd == "model-assess":
            from .model_assess import assess

            result = assess(args.report, args.criteria, args.cases)
            print(json.dumps(result, indent=2))
            return 0 if result["ok"] else 1
        if args.cmd == "model-check":
            from .server.database import configure, connect_string
            from .server.model_check import check
            from .server.providers import Registry

            credentials = args.database_credentials
            dsn = configure(
                os.environ["GJALLARHORN_DATABASE_URL"], credentials, args.require_database_tls
            )
            report = check(connect_string(dsn, credentials), Registry.load(args.model_registry))
            print(json.dumps(report, indent=2))
            return 0 if report["ok"] else 1
        if args.cmd == "git-check":
            from .git_policy import offline

            result = offline(args)
            print(json.dumps(result, indent=2))
            return 0 if result["ok"] else 1
        if args.cmd == "login":
            from .login import login
            from .server.federation import Federation

            if os.path.lexists(args.output):
                raise FileExistsError(args.output)
            token, _ = login(
                Federation.load(args.federation),
                args.scope,
                args.port,
                args.ca_file,
                budget_team=args.team,
            )
            _write(args.output, token)
            print(json.dumps({"scope": args.scope, "output": str(args.output)}))
            return 0
        if args.cmd == "reconcile-events":
            from .reconcile import reconcile

            result = reconcile(
                args.org, args.team, args.device, args.sample, args.export, args.sha256
            )
            print(json.dumps(result, indent=2))
            return 0 if result["ok"] else 1
        if args.cmd == "status":
            from .client import status

            result = status(Config.load(args.config), args.url)
            print(json.dumps(result, indent=2))
            return 0 if result["ok"] else 1
        if args.cmd == "repair-audit":
            from .integrity import repair

            print(json.dumps(repair(Config.load(args.config), apply=args.apply), indent=2))
            return 0
        if hasattr(args, "url"):
            result = remote(args)
            print(json.dumps(result, indent=2))
            if args.cmd == "archive-sync" and result["failed"]:
                return 2
            if args.cmd == "integrity" and any(row["status"] in UNTRUSTED for row in result):
                return 2
            if args.cmd == "finding-status" and args.fail_on_attention and result["attention"]:
                return 2
            if args.cmd in ("git-plan", "git-drift") and not result["ok"]:
                return 1
            if args.cmd in ("plan", "review") and not result["plan"]:
                return 1
        else:
            operator(args)
    except ImportError:
        print("Install the managed or server extra", file=sys.stderr)
        return 1
    except FileExistsError:
        print("The output file exists and stays unchanged. Choose a new path.", file=sys.stderr)
        return 1
    except (BroadRuleError, RulePathError, ShellRuleFormatError) as exc:
        from .local import validation_hint

        print(f"{args.cmd} failed [{validation_hint(exc)}]", file=sys.stderr)
        return 1
    except (
        AssignmentTime,
        AuditMismatch,
        CachedSnapshotError,
        EndpointConflict,
        MissingEndpoint,
        RecordNotSetAside,
        RegistrationConflict,
        Rejected,
    ) as exc:
        print(str(exc), file=sys.stderr)
        return 1
    except Exception as exc:  # noqa: BLE001 - redact sensitive errors at CLI boundary
        # Database exceptions and validation errors can contain credentials or raw input.
        from .local import error_hint

        print(f"{args.cmd} failed ({type(exc).__name__}){error_hint(exc)}", file=sys.stderr)
        return 1
    return 0
