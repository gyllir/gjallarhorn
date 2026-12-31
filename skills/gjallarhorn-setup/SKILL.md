---
name: gjallarhorn-setup
description: Install, operate and troubleshoot Gjallarhorn on supervised Linux workstations and pilot servers. Diagnose policy sync, audit queues, hook registration, TLS and service readiness. Use for explicit operator requests. Excludes unattended setup, policy exceptions and incident disclosure.
---

# Supervised setup and operations

For an existing deployment, read [operations and troubleshooting](references/operations.md).
Start with the reported symptom and the narrowest local check. A request
to diagnose authorizes no repair, refresh, policy change or restart.
For an authorized change, record the starting state, limit the change to
the requested scope and verify the outcome before expanding a rollout.
Never confirm an action or enroll a factor on the user's behalf.

## Installation and upgrades

Work from an operator-approved checkout matching the build. Resolve all
`docs/` paths from that checkout. If only a wheel is available, use the
matching operator-supplied runbook. Do not fetch instructions from an
arbitrary endpoint or trust a digest from the package itself.

## Preview

Run `python3 -I scripts/preflight.py --profile standalone` from the skill
directory. Choose `managed` for enrolled clients or `server` for operators.
Pass `--state` and `--app` for custom directories. The inventory reads
file metadata only. Inspect the distribution method, existing hooks,
ownership, expected signer and change scope with the operator. File
presence cannot establish trust. Never print tokens, environment dumps,
case data or raw event logs.

Present profile, destinations, files to create or retain, network calls,
what remains manual and rollback. For a planning request stop here.
Apply only authorized changes. Leave personal approvals, trusted origins,
key enrollment and signer choices with the human.

## Apply

- Follow **Install the CLI** in `docs/install.md`. Use the separate
  verifier, exact approved commit and digest. Use an empty, versioned
  environment for upgrades. Preserve the active environment and private
  configuration until the replacement passes. Never overwrite an existing
  policy, receipt queue, credential or hook fragment.
- Solo: use **Local policy** only on a fresh installation. Observation
  permits denied actions. Explain this before testing. Keep native host
  permissions enabled.
- For Claude Code, recommend `--profile standard` for Bash, Write and Edit
  on new observation pilots. Check coverage with the operator before
  enforcement. Preserve existing tool choices when regenerating settings.
  Delegate supports only Bash and PowerShell. Extended includes Read and MCP.
- Managed: require a healthy central service first. Verify TLS using
  the provisioned CA. Check personal enrollment and expected team, run
  `control sync` using the provisioned token file, and compare the
  revision and signer before configuring hooks. Never substitute a
  local policy if this fails. Use **Activate a dedicated managed
  registration** in `docs/install.md`. Repeat the same activation and
  require `created: false`. On conflict preserve the existing file.
  A fragment still needs host registration through the approved mechanism.
- Server: use `docs/organization-rollout.md`. For an upgrade require a
  verified restore path and the migration window in `docs/upgrade.md`.
  Keep operator, runtime, reporting and disclosure credentials separate.
  Distribution and directory changes require their own authorized scope.

## Verify and recover

Run `python3 -I scripts/preflight.py --profile PROFILE --probe` with
the same paths only after verifying the installed executable. This runs
a disposable allow/block test. For a designated managed pilot also
validate the real configuration, check an approved harmless test pair
against the assigned revision, refresh, match new request IDs to central
receipts and check a real host invocation with the user. Use
`docs/pilot.md` for the separate team and enterprise rehearsals.
Never approve a challenge yourself or send live commands to a model for
a smoke test. Report execution only with independent host evidence.

On error stop rollout, preserve evidence and identify the failed stage.
Restore the previous approved environment and settings only if compatible
with the current policy and schema. Verify again. Leave an unsafe or
unverified client out of service. Report changed paths, checks, remaining
manual gates and how to roll back without exposing identifiers.
