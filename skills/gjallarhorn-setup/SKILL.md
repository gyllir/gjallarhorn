---
name: gjallarhorn-setup
description: Install, operate and troubleshoot Gjallarhorn, for one person on their own Linux, macOS or Windows machine or on supervised workstations and pilot servers. Diagnose policy sync, audit queues, hook registration, TLS and service readiness. Use for explicit operator requests. Excludes unattended setup, policy exceptions and incident disclosure.
---

# Supervised setup and operations

For an existing deployment, read [operations and troubleshooting](references/operations.md).
Start with the reported symptom and the narrowest local check. A request
to diagnose authorizes no repair, refresh, policy change or restart.
For an authorized change, record the starting state, limit the change to
the requested scope and verify the outcome before expanding a rollout.
Never confirm an action or enroll a factor on the user's behalf.

## One person, one machine

Use this when the user owns the machine and no organization supplies a package.
You run the commands. Write nothing before the user's yes to the plan. That yes
covers steps 4 to 6 as shown. Ask again for anything else.

All `docs/` paths belong to a checkout of the newest release. If this skill was
copied without one, ask the user before you clone that tag into a new directory.
Before you run a script from a checkout, verify its tag as in **Get a release
yourself** and compare the key with the fingerprint in the README on GitHub. `git
rev-parse HEAD "TAG^{commit}"` must print the same commit twice and `git status
--porcelain` nothing. The installation must use the same commit.

1. The preview needs Python 3.11 or newer. Look with `python3 --version`, on Windows
   `python --version`. If it is missing or older, check the tools and directories by
   hand. On Windows uv fetches Python in step 4, elsewhere put it into the plan. Use that
   interpreter for `python3` below.
   Otherwise run the [preview](#preview) and name what is missing: uv, Git, curl or
   GitHub CLI. `gh attestation trusted-root --help` must work, otherwise `gh` is too
   old. Missing tools go into the plan: the user installs them or asks you to. If
   Gjallarhorn is already there, follow **Stop, upgrade or troubleshoot** in
   `docs/install.md` instead.
2. Ask what they want: only watch (`observe`), have a local model explain commands
   (`advise`) or confirm commands themselves (needs `managed`). To confirm only
   dangerous commands take `advise` with a reviewer, for every command without a
   rule `guard`. Without an answer choose `observe` with `standalone`. Also ask
   which agent they use, without a preference take the one you are running in. Windows supports Claude Code and Codex.
3. Show the plan: release tag, missing tools, directories, downloads and how to
   remove it. Downloads come from GitHub, the trusted roots through `gh`, for
   `managed` also packages from PyPI and Python itself if uv has none. The Windows
   guide always installs `managed`. Wait for a yes.
4. Follow **Get a release yourself** and **Install the CLI** in `docs/install.md`.
   On Windows follow **Install** in `docs/windows.md`. Set `tag` to the newest
   release. Run one command at a time and check its exit code, a pasted block runs
   on after an error. If your shell forgets variables between calls, set them again.
   Stop unless the tag signature is good and the verifier prints `"ok": true`. Then
   tell the user the tag, the commit and the key fingerprint.
5. Write the configuration of **Local policy** and run **Check the installation**,
   on Windows the block with the test event. For confirmations go on to
   [Confirmations](#confirmations). For explanations by a model continue with **Have
   commands explained** and use its `solo.toml` instead of `device.toml` in step 6.
   On Linux and macOS the example rule denies `git status`, which `observe` only
   logs. Tell the user and ask which rules they want.
6. Create the hook settings as in **Try one Claude Code session**, on Windows at the
   end of **Install**. Give the user the command to try them in a new session. For
   Codex or Copilot use `gjallarhorn host-settings` and **Host adapters** in
   `docs/action-contract.md`. In Codex the user must trust the hook under `/hooks`, again
   after every change. Change their global agent settings only if they ask
   for it after that, and show the difference first. This session keeps running
   without the hook.

### Confirmations

Say in the plan that an agent under the same account could read the reviewer key. This
protects against mistakes, not against a hostile agent. Never create or read that key
and never answer a confirmation. Finish steps 4 and 5 in `observe`, then:

1. The user creates the key and runs the reviewer in a terminal of their own. Give
   them the commands from **Confirm a live request** in `docs/guardrails.md`. On
   Windows use **Confirm actions yourself** in `docs/windows.md`. Let them tell you the socket path and the public key.
2. Change the `mode` line in `device.toml` and append the `[reviewer]` table. To
   confirm only dangerous commands replace the example rules with the `rules.toml`
   under **Confirm only dangerous commands** in `docs/guardrails.md`. Validate.
3. Send `mkfs.ext4 /dev/example` as a test event to the hook command of the generated
   settings and let the
   user decline it. The user must have seen the request, and the last audit line
   must show `"outcome": "declined"` under `confirmation`. `unavailable` blocks too,
   but means no usable answer: a wrong socket or key, or an answer after the
   timeout. Nothing runs. Continue with step 6.

## Installation and upgrades

In an organization work from an operator-approved checkout matching the build. Resolve all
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
