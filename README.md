# Gjallarhorn

**AI can propose an action. Responsibility stays human.**

Gjallarhorn checks proposed coding-agent actions against local rules before
a registered tool runs. It gives the person at the keyboard a chance to
understand the consequences, stop the action or take responsibility for
a specific exception. An organization can set limits nobody at the keyboard
can override.

[Use an agent](#install-and-operate-with-an-agent) · [Try a decision](#try-the-guardrails-pilot) · [Run the console](#try-the-team-console-with-docker) · [Investigate a case](docs/audit-learning.md) · [Security boundaries](#security-boundaries-and-shared-responsibility) · [Evaluate a pilot](docs/pilot-readiness.md)

![Team dashboard showing decisions over 24 hours and one of two devices on the current policy](docs/screenshots/team.png)

*Two devices. One got the memo.* The team console shows which devices
still need a policy update. All screenshots use synthetic data.

This version requires schema 38. Before upgrading a managed server,
[back up and migrate](docs/recovery.md#upgrade-an-existing-pilot), then
[apply split grants](docs/database-roles.md#separate-the-database-roles).
The CLI and chart start the operations service by default. Start reports
separately with a team-scoped login. Standalone workstations need no database.

Upgrading from v0.4.0a4 or earlier? Read the [upgrade and rollback steps](CHANGELOG.md)
and [integration contract v2](docs/integration.md) before restarting services.

[First pilot day](docs/pilot.md) · [Voluntary trial worksheet](docs/pilot.md#voluntary-pilot-worksheet)

## Why Gjallarhorn?

You ask a coding agent to fix a build. It suggests cleaning the working
directory. You have already approved twenty requests this morning. The
next one looks like routine housekeeping.

**The untracked directory contains the only copy of a colleague's work.**

The agent may have a perfectly good reason to start from a clean checkout.
It cannot know what those files are worth to you. A confirmation dialog
that repeats a shell command leaves you to translate its consequences
while you are thinking about something else.

**“Just clean up the repo.”** In this demo, the agent proposes
`git clean -fd`. The Payments team's rule denies it. The reviewer
sees what could be lost and how to preview the files first.

| Before the decision | During an investigation |
| --- | --- |
| [![Read-only warning about deleting untracked files](docs/screenshots/preview.png)](docs/screenshots/preview.png) | [![Incident trace showing the cleanup denial, two confirmations and the continue response](docs/screenshots/lookup.png)](docs/screenshots/lookup.png) |
| The browser explains the risk. The reviewer confirms in the protected terminal. | The original `deny` stays on record. Two confirmations explain why the hook returned `continue`. |

Did the files disappear? The demo never ran the command. In a real
case, the responder needs independent host evidence to answer that.

Gjallarhorn starts with built-in explanations. A team can add the reason
behind a rule. An optional [AI judge](docs/judge.md#plain-language-explanations)
can explain consequences in plain language. Its advice can be wrong.
It has no authority to grant permission.

## What changes when you press Enter?

In [guard mode](docs/guardrails.md), **Enter declines** a request in the
reviewer terminal. Continuing requires typing a fresh code for each step.

| Policy decision | What happens |
| --- | --- |
| Explicit allow | The host's own permission checks still apply. |
| Review, no matching rule or incomplete analysis | One deliberate confirmation. Two if a configured model [rates high risk, is unsure or does not answer](docs/judge.md#escalate-unknown-actions). |
| Team denial | If exceptions are allowed, two confirmations by the same reviewer authorize one attempt. The original denial remains in the audit record. |
| Over the review limit | Ask for smaller steps. Policy v3 defaults to 4096 characters and can be set lower, for example to 256. Each new proposal gets a fresh check. |
| Organization veto | The hook blocks the action. There is no local exception. |

An unmatched command passed parsing but matched no rule. An **unclassified** command uses
quotes, variables, redirection or other syntax the built-in analysis does not
resolve. A configured judge explains both in plain language and a person
decides. An unclassified command never receives an allow, and recognized
denials still apply. The [exception settings](docs/guardrails.md#exceptional-review-of-incomplete-and-over-limit-commands)
let an organization block unclassified commands or require two confirmations
with a factor of its choice. The model cannot lift a veto.
Teams can tighten requirements. Across multiple teams the strictest
applicable rule wins.

Organizations that need deeper shell analysis can [connect their own parser](docs/policy.md#connect-a-shell-parser).

A missing reviewer leaves confirmation requests blocked. Approval of one
action does not change policy. When policy requires a second factor, successful
verification bound to that specific approval counts as the reviewer's
[acceptance of responsibility](docs/accountability.md#accepting-responsibility-for-an-exception).
Gjallarhorn does not test comprehension. Confirm execution separately
from host records.

## Security boundaries and shared responsibility

**Gjallarhorn can check an action only when the agent host calls the hook.**
The host must also honor the response. A signed response records the decision
associated with a credential. Verify execution separately using host logs.

| Who | Responsibility |
| --- | --- |
| Agent host | Invoke the hook before each covered action and honor its response. |
| Gjallarhorn | Apply the local policy, request the configured confirmations and record the decision. When configured, check [signed file hashes](docs/devices.md#sign-expected-hook-registrations) during hook execution and refresh. |
| Platform team | Maintain policies and review aggregate patterns. Use the [specialist roles](docs/accountability.md#restrict-the-entire-api-to-specialist-duties) to keep personal case evidence separate. |
| Endpoint administrators | [Deploy the client](docs/organization-rollout.md), protect the verifier, configuration and trust keys, and independently check hook registration after updates. |
| Security operations and CSIRT | Correlate [integrity reports](docs/siem.md#device-integrity-snapshots) with endpoint telemetry. Investigate individual decisions through authorized case access. |

**Why no privileged watchdog?** A local monitor would need protection
against removal or modification by the same accounts that can change the
hook. The organization would still need an independent way to enforce that
protection. Using existing endpoint controls keeps Gjallarhorn's privileges
and attack surface small and avoids another service to patch on every OS.

For a solo installation, you own the endpoint checks. Keep native permissions
and OS isolation enabled. After a host update, verify registration and try a
harmless action that your test policy blocks. Rules cannot predict every
runtime effect. Review the [tested claims and limits](docs/pilot-readiness.md).

## Install and operate with an agent

The [Gjallarhorn skill](skills/README.md) helps a supervised assistant
install a Linux client, check a rollout or diagnose a failing workstation.
Start from a reviewed checkout. Give the assistant this request before
installing anything.

> Read `skills/gjallarhorn-setup/SKILL.md`. Check this machine for an existing
> installation. Show me what would change and how to roll back. Stop before
> writing files or contacting a service.

Already enrolled? Try a local diagnosis.

> $gjallarhorn-setup Check my policy and audit queue offline. Explain any
> warning and tell me which team can resolve it. Do not refresh or upload.

[Load the skill](skills/README.md#load-it-before-installing-gjallarhorn) · [Troubleshoot a client or server](skills/gjallarhorn-setup/references/operations.md) · [Install manually](docs/install.md)

The assistant uses the operator's existing permissions. A refresh can upload
audit records and needs a separate instruction. Personal confirmations and
MFA remain with the reviewer. The v0.4.0a7 wheel includes the expanded skill
with operations and local diagnostics.

## Try the guardrails pilot

From a Linux checkout with uv and Python 3.13 or 3.14, evaluate a proposed
cleanup as data. This leaves your checkout untouched by the proposed action
and installs no hook.

```sh
uv sync --locked
work=$(mktemp -d)
cp examples/guard*.toml "$work/"
printf '%s\n' '{"kind":"shell.exec","command":"git clean -fd"}' |
  .venv/bin/gjallarhorn check --config "$work/guard.toml"
```

Expect exit code **2**, verdict **deny**, rule **cleanup** and a plain-language
explanation. Try replacing the command string with `git status` for review
or `pwd` for an allow. Then [start a reviewer](docs/guardrails.md) or
[inspect a read-only browser preview](docs/guardrails.md#optional-private-browser-view).

## Try the team console with Docker

From the repository root, use a local Docker Engine with Linux containers
and Compose v2 or newer. The first build downloads images and dependencies.

```sh
docker compose up --build
```

Open the three addresses printed by **demo** and enter each tab's own
15-minute code. Start with [Author](http://127.0.0.1:8765/), approve a
change as [Reviewer](http://127.0.0.1:8766/) and inspect its history as
[Reader](http://127.0.0.1:8767/). Follow the [guided exercise](docs/team-console.md#try-the-whole-flow).

The stack runs PostgreSQL, the API and a simulated workstation with
synthetic history. No host Python, model credentials or hook installation
are needed. Keep the logs private. Press Ctrl+C, then run
`docker compose down -v` to remove the containers and socket volume.
For a real organization use the [deployment guide](docs/deployment.md).

## Start here

**Managed hooks require a running central service for initial setup.**
First [set up PostgreSQL and the Gjallarhorn service](docs/organization-rollout.md#initialize-the-service),
make the service reachable over trusted HTTPS and publish the signed team
policy. For human exceptions, publish the organization baseline with
authorized reviewer keys. Then [enroll each device](docs/organization-rollout.md#prepare-a-device)
and verify that its first sync succeeds before generating and installing
the agent’s hook settings. Standalone use requires no central service.

For a separate enterprise pilot, use the [restricted rollout checklist](docs/organization-rollout.md#start-a-restricted-enterprise-pilot).
The example starts with an empty reviewer list. Publishing an organization
baseline replaces the previous rules, so preserve existing vetoes.

| Your role | Guide |
| --- | --- |
| Individual user | [Install the CLI and try one Claude Code session](docs/install.md) |
| Managed workstation owner | [Install the managed profile](docs/install.md#install-the-cli), then [sync your team's rules](docs/install.md#managed-device) |
| Enterprise integrator | [Integration contract](docs/integration.md) and [CycloneDX SBOMs](docs/packages.md#software-bill-of-materials) |
| Platform operator | [Roll out to an organization](docs/organization-rollout.md) from a private build through device retirement |
| Directory operator | [Reconcile directory groups and devices](docs/organization-rollout.md#reconcile-directory-groups-and-devices) and [revoke linked access](docs/organization-rollout.md#revoke-every-linked-workstation) |
| Team admin | [Publish and independently review the first policy](docs/organization-rollout.md#publish-the-first-policy), then [stage an update](docs/canary.md) |
| Incident responder | [Reconstruct an attempt](docs/audit-learning.md) and [connect Wazuh or Splunk](docs/siem.md) |
| Agent owner | [Register agents and restrict tool access](docs/agent-identity.md) |
| Model administrator | [Compare models, budgets and disclosure](docs/model-gateway.md) and [inspect measured results](docs/evaluation.md) |

## Prepare a Claude Code pilot

Place the executable, configuration and policy in trusted locations outside
the agent workspace. Start with `mode = "observe"` in a disposable project.
For a managed client, complete the [initial setup](#start-here) before generating settings.

```sh
gjallarhorn claude-settings --profile standard --config "$HOME/.config/gjallarhorn/device.toml"
```

For a new pilot, **standard** checks Bash, Write and Edit. A Bash hook
alone misses direct file changes. **Extended** adds Read and MCP.
Existing scripts without a profile keep Bash only (`minimal`). Choose
[tool coverage](docs/action-contract.md#file-and-mcp-tools) before rollout.
Use a [control-file rule](docs/action-contract.md#protect-control-files)
to restrict changes to Git metadata, agent settings and Gjallarhorn files.
An allowed command can still run project code. See [warnings for Git,
builds and tests](docs/policy.md#programs-that-load-more-code).

The generator validates the policy and prints a JSON fragment.
It leaves existing settings untouched. Review the paths and combine the
fragment with the existing hooks. Keep the host permission rules. Regenerate
and review the fragment after moving the executable or changing modes.
See the [host checks](docs/action-contract.md#host-checks) before enforcement.

## Project history

Gjallarhorn grew out of Heimdallr, a private prototype documented in
April 2026. Work on this public reimplementation began in December 2026.
The Git history here starts with the new implementation. It does not
include the original design work or prototype history.

## License and credit

[Ronny Fauth](AUTHORS) created Gjallarhorn as part of Gyllir. The
[Mozilla Public License 2.0](LICENSE) permits personal and commercial use.
You can run and adapt Gjallarhorn internally without publishing changes.
When distributing binaries outside your organization, tell recipients
how to obtain the covered source, including changes to MPL-covered files.

We appreciate [visible credit](ATTRIBUTION.md) in products that include
Gjallarhorn. This is voluntary. See also [project names and logos](TRADEMARKS.md).
