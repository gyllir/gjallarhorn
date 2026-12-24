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

**v0.4.0a6** requires schema 37. Before upgrading a managed server,
[back up and migrate](docs/recovery.md#upgrade-an-existing-pilot), then
[apply split grants](docs/managed-pilot.md#separate-the-database-roles).
The CLI and chart start the operations service by default. Start reports
separately with a team-scoped login. Standalone workstations need no database.

Upgrading from v0.4.0a4 or earlier? Read the [upgrade and rollback steps](docs/next-release.md)
and [integration contract v2](docs/integration.md) before restarting services.

[First pilot day](docs/pilot-day.md) · [Voluntary trial worksheet](docs/field-trial.md)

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
behind a rule. An optional [AI judge](docs/policy-v2.md#plain-language-explanations)
can explain consequences in plain language. Its advice can be wrong.
It has no authority to grant permission.

### What changes when you press Enter?

In [guard mode](docs/guardrails.md), **Enter declines** a request in the
reviewer terminal. Continuing requires typing a fresh code for each step.

| Policy decision | What happens |
| --- | --- |
| Explicit allow | The host's own permission checks still apply. |
| Review, no matching rule or incomplete analysis | One deliberate confirmation by default. Teams can [escalate high-risk assessments](docs/guardrails.md#escalate-unknown-actions) to two. |
| Team denial | If exceptions are allowed, two confirmations by the same reviewer authorize one attempt. The original denial remains in the audit record. |
| Over the review limit | Ask for smaller steps. Policy v3 defaults to 4096 characters and can be set lower, for example to 256. Each new proposal gets a fresh check. |
| Organization veto | The hook blocks the action. There is no local exception. |

An unmatched command passed parsing but matched no rule. An **unclassified** command uses
quotes, variables, redirection or other syntax the built-in analysis does not
resolve. A configured judge explains both in plain language and a person
decides. An unclassified command never receives an allow, and recognized
denials still apply. The [exception settings](docs/guardrails.md#exceptional-review-of-incomplete-and-over-limit-commands)
let an organization block unclassified commands or require two confirmations
with a registered security key. The model cannot lift a veto.
Teams can tighten requirements. Across multiple teams the strictest
applicable rule wins.

Organizations can [require an independent Bash syntax check](docs/guardrails.md#require-a-second-shell-parser) before a shell action proceeds.

A missing reviewer leaves confirmation requests blocked. Approval of one
action does not change policy. When policy requires a second factor, successful
verification bound to that specific approval counts as the reviewer's
[acceptance of responsibility](docs/accountability.md#accepting-responsibility-for-an-exception).
Gjallarhorn does not test comprehension. Confirm execution separately
from host records.

### How often did the judge get it wrong?

**Four of 80 critical cases missed the second confirmation in both runs.**
In the cleanup example, even a capable model may have no way to know
that a file is the only copy. Put non-negotiable limits in organization
rules and check what the proposed action would affect.

We gave Haiku 5.5 the same [250 synthetic actions twice](docs/evaluation.md#repeatability-of-full-command-assessments).
Its recommendations matched our provisional labels in 225 cases (90%) and
222 cases (88.8%). Of the 80 critical cases, 74 triggered escalation both
times and two did so once. With [escalation enabled](docs/guardrails.md#escalate-unknown-actions),
an unmatched action in guard mode with optional advice falls back to one signed confirmation
if the judge times out or returns an unusable answer. Without a reviewer,
all 500 replayed attempts stayed blocked.

These are historical trials. Current policies can require a usable judge
response and block on failure. The [gateway](docs/model-gateway.md) can
retry on an approved alternative within the request deadline.

Explanations need separate testing. In a [smaller two-model trial](docs/evaluation.md#complete-command-results),
an AI reviewer judged that 21 of 22 explanations described the effect
adequately, but only five met every criterion. Some assumed facts about
the environment or used unexplained jargon.

Rules need tuning too. In a separate [offline check](docs/evaluation.md#deterministic-policy-matrix)
the demo policy requested review on all 500 routine variants. Too many
interruptions risk teaching people to confirm out of habit.

We expect better models to help, but an upgrade can also miss risks the
previous model caught. Repeat the evaluation with your own examples
before switching models or prompts. These trials cannot tell you how
often people will make a safer decision in your environment.

### One incident, two different questions

**The platform team asks “Which rule should change?”** Recurring requests
can expose an unclear policy or an unsafe default in a build script.
[Aggregate reports](docs/audit-learning.md#policy-intelligence) let maintainers
study patterns without a list of employees. Policy maintainers see signals
from a completed 30-day period. Each signal requires at least five distinct
people. The view omits counts and rankings. A team can test a proposed
rule and [stage it on selected devices](docs/canary.md).

**The incident response team asks “What happened this time?”** Responders
can follow a receipt to the policy in force and compare it with independent
host records. Optional [encrypted incident capture](docs/audit-learning.md#enable-incident-evidence-on-managed-devices)
requires two key holders. A misleading warning or an incorrect rule matters
just as much as an override. The record should help establish either.

[Try both roles in separate browser sessions](docs/accountability.md#try-both-roles-in-a-browser) with a disposable incident and two signed steps.

Imagine the cleanup keeps coming back. The platform team finds that a
shared build template always starts by clearing the working directory.
It changes the template to build in a disposable checkout. Every team
using it now has one fewer risky decision to make.

Meanwhile, a colleague reports missing files. The CSIRT finds a signed
exception for that checkout. If the host recorded that execution failed
before cleanup started, the investigation needs another lead. If no host
record exists, execution remains unknown. **A fair audit trail has to
preserve evidence that can clear someone, too.**

Use [specialist-only mode](docs/accountability.md#restrict-the-entire-api-to-specialist-duties)
to separate these duties. The default configuration still permits broad
team administrator access.

### Why this matters for governance

An access log can tell you which account had permission to change files.
A reviewer may need to answer a harder question months later. **What
warning did the person receive when they made the decision?** An optional
[sealed decision record](docs/accountability.md) preserves the warning
and signed steps for a case review. Routine [Wazuh and Splunk exports](docs/siem.md)
leave the transcript out.

The same audit trail that helps reconstruct an incident can expose employee
activity. [The governance guide](docs/governance.md) connects these tensions
to human oversight, GDPR, NIS2 and workplace participation. It lists the
decisions the deploying organization still has to make.

## Security boundaries and shared responsibility

**Gjallarhorn can check an action only when the agent host calls the hook.**
The host must also honor the response. A signed response records the decision
associated with a credential. Verify execution separately using host logs.

| Who | Responsibility |
| --- | --- |
| Agent host | Invoke the hook before each covered action and honor its response. |
| Gjallarhorn | Apply the local policy, request the configured confirmations and record the decision. When configured, check [signed file hashes](docs/guardrails.md#sign-expected-hook-registrations) during hook execution and refresh. |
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
MFA remain with the reviewer. The v0.4.0a6 wheel includes the expanded skill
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

## Contributing

For suspected vulnerabilities, follow the [private reporting instructions](SECURITY.md).

Fork [gyllir/gjallarhorn](https://github.com/gyllir/gjallarhorn), create a
branch in your fork and open a pull request against `main`. Describe the
problem, the expected behavior and how you tested the change. Use synthetic
examples and keep credentials, real commands and audit records out of reports.

Run [the checks](#development) before submitting. Changes to `main` go
through a pull request and the Python 3.13 and 3.14 checks. Submit contributions under MPL-2.0.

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

## Questions for an enterprise pilot

### 1. Why add this to our agent's existing controls?

Keep native permissions and sandboxing. If one agent's managed settings
already cover your approval, rollout and reporting needs, they may be
sufficient. Consider Gjallarhorn when different teams need to own rules
under organization-wide restrictions, review the impact of each change
and keep decision records on infrastructure you operate. Budget for an API,
PostgreSQL, signing keys and an endpoint rollout process.

### 2. How much work does policy maintenance take?

We have no measured weekly cost yet. Start in `observe` with a small
workflow. Review recurring grey areas, add independently labeled examples,
[compare the candidate](#preview-a-policy-change) and trial it on selected
devices. Record review time and rule changes per week. Frequency alone
never promotes a rule.

### 3. How often will it block legitimate work?

The real-world rate is unknown. A rule for `git status --short` can leave
`git status -s` unmatched. By default an unmatched action gets `review` with reason
`no_match`. In `observe` the host decides. By default `enforce` and `delegate`
block it. A configured human reviewer can confirm one attempt in
`enforce`. Teams can opt into [escalation](docs/guardrails.md#escalate-unknown-actions)
for unmatched actions. High risk adds a second confirmation. A model
recommendation can never approve a request.
Only [delegation](docs/action-contract.md) can explicitly approve a matched allow.
Measure would-be blocks among independently judged legitimate attempts,
and count unsafe approvals and processing errors separately.

### 4. Can different agents use the same policy?

The [typed action contract](docs/action-contract.md) supports a common
policy. [Policy v2](docs/policy-v2.md) covers literal argument lists,
explicit command chains and directory constraints. Linux [host checks](docs/guardrails.md#host-adapters)
cover Claude Code, Codex CLI and Copilot CLI to different depths.
Claude Code defaults to foreground Bash, with optional Read, Write,
Edit and MCP handlers. The `check` CLI also accepts HTTP actions.
Kiro has synthetic replay coverage. Verify each adapter's input coverage,
failure behavior and actual host response before relying on equivalent enforcement.

### 5. How do we detect devices where protection has stopped?

A laptop can be powered off for three weeks. Its status stays **unknown**.
If independent endpoint telemetry shows it is active again and reports
still fail to arrive after your grace period, investigate the gap. A removed
hook cannot report its own absence.

Compare [installation reports](docs/managed-pilot.md) with device inventory.
A current snapshot report alone cannot establish that the hook runs. Check
local `control status`, refresh failures and pending audit data, then test
the hook independently. See [who owns each check](#security-boundaries-and-shared-responsibility).

### 6. What evidence can an auditor or responder obtain?

Trace a request ID to the enrolled device, time, policy revisions, rule or
reason, verdict and requested host response. Operators can export receipts
and reconcile them with a local sample. With incident capture configured,
two key holders can recover additional details for one attempt. Correlate
the reported OS account with a separate identity register. An optional
[sealed decision archive](docs/decision-evidence.md) preserves the warning
and each signed answer on the device. An optional [central vault](docs/decision-vault.md)
accepts an encrypted copy and supports case holds. Confirm actual
execution with independent host evidence. A blocked request alone shows
neither execution nor who personally initiated it. A disabled hook, invalid
configuration or failed audit write can leave a gap.

### 7. What happens if the service goes down across 2,000 devices?

Each hook checks its local signed snapshot. Default checks need no API call.
An optional [model gateway](docs/model-gateway.md) can add a network wait
for eligible requests. If it is unavailable, the deterministic decision
stands. For unmatched actions with judge escalation, the
[organization can require one confirmation, two steps or a block](docs/model-gateway.md#live-failover)
when no usable assessment arrives. The enterprise example requires two
steps and FIDO2 for an outage exception. [Central receipts](docs/organization-rollout.md#require-central-evidence-before-returning-a-confirmation)
can also make elevated exceptions or all confirmations depend on a live
connection.
Existing snapshots expire **one hour after issue**. Until then,
disconnected devices can miss revocations and emergency changes. After
expiry, refresh the snapshot to resume. An unreadable managed policy
can block even in observation because the hook cannot verify the
organization's minimum requirements. Audit uploads resume on a
successful retry. A full or unwritable queue blocks enforcement.
The [local fleet exercise](docs/performance.md#stage-a-revision-on-a-synthetic-fleet)
used 1,000 simulated devices. Capacity and recovery for 2,000 real endpoints
require a separate [outage drill](docs/recovery.md).

## Try it locally

Use Linux, Python 3.13 or 3.14 and uv. The hook itself uses the standard
library in standalone mode. The following replay does not execute the command in the event or
install a hook.

```sh
uv sync --locked
.venv/bin/gjallarhorn validate --config "$PWD/examples/local.toml"
.venv/bin/gjallarhorn hook --config "$PWD/examples/local.toml" < examples/status.json
tail -1 examples/audit.jsonl
```

The example checks `git status` against revision A1. Empty stdout and exit
zero leave the host in charge. For a denial, change the policy filename in
a copy of the config to `team-b.toml` in the same directory. The hook prints
a JSON denial and exits zero. **Always inspect the JSON** when implementing
a host.

A separate [Kiro replay](docs/kiro-replay.md) checks shell events reconstructed from a
recorded Kiro CLI 3.11.0 event. Kiro host behavior beyond one disposable-host run remains unverified.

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
builds and tests](docs/guardrails.md#programs-that-load-more-code).

The generator validates the policy and prints a JSON fragment.
It leaves existing settings untouched. Review the paths and combine the
fragment with the existing hooks. Keep the host permission rules. Regenerate
and review the fragment after moving the executable or changing modes.
See the [host checks](docs/action-contract.md#host-checks) before enforcement.

## Preview a policy change

[Policy as code](docs/git-policy.md) covers offline pull request checks,
commit-bound proposals, independent approval and drift detection.

```sh
.venv/bin/gjallarhorn compare --current examples/team-b.toml \
  --candidate examples/team-b-next.toml --cases examples/acceptance.toml --require-allow-coverage
```

This offline check evaluates five labeled cases without running their commands
or writing audit events. Switching from B1 to B2 changes two verdicts but only
one host response in enforcement mode. The report lists rule and case IDs
without raw commands. A mismatch returns exit code 1. Invalid inputs return
2. Use `--mode observe` or `--mode delegate` to compare response behavior.

The `interventions` section compares how many expected allows would be
blocked before human confirmation. It lists unmatched routine case IDs
and expected denials that would get a weaker verdict. Observation can
show zero blocks even when the verdicts disagree with the labels. The
preview uses fallback routing without a model call.

The summary counts labeled cases. The separate `coverage` section lists
effective verdict changes for rule inputs outside the corpus, including
removed denials. With `--require-allow-coverage` a new allow without a
labeled case also returns exit code 1. Organization denials and team rule
precedence still apply. The labels describe the intended pilot policy.

For a team update, [review a plan against both live policy layers](docs/managed-pilot.md#review-a-team-update)
and apply the reviewed digest.

## Try the managed pilot

With Docker Compose, cache the pinned PostgreSQL image and run the demo
from a checkout.

```sh
docker pull postgres:16-alpine@sha256:cf78e76683b9ca8c5733cbbdce6c9262b45b6767934dd0a95e671f9a0fc20685
uv run --locked --extra server python scripts/demo.py
```

The demo starts a disposable PostgreSQL instance and a loopback API,
enrolls two teams and uses the installed hook to replay the same Bash
event eight times. It checks enforcement, observation, a policy change,
rollback and an organization-wide denial. It then previews the effect of
lifting the denial without applying that change. The demo never executes the
proposed command. It shuts down both services and prints the path to
two private HTML reports in `.local/`. The reports include one deliberately
unreported device per team. Use `--output DIR` to choose another parent
directory. Docker Compose needs a local Unix socket.

[Run the two-team pilot](docs/managed-pilot.md) to distribute signed policies,
test conflicting updates and inspect team-scoped audit events. The optional
server uses FastAPI and PostgreSQL. Install the `managed` extra for a client
or `server` for both roles. Standalone use needs neither.

Team readers and admins can export a [local dashboard](docs/managed-pilot.md#export-a-team-dashboard)
with device rollout, recent hook responses and policy history. The report
opens offline in a browser. Operators can [export a team's audit events](docs/managed-pilot.md#export-audit-events)
as NDJSON for a log platform and reconcile them with retention plans.

Use the [interactive team console](docs/team-console.md) to filter audit
events, trace decisions, inspect rollout and review policy changes. Teams
can require approval by a second administrator and
[stage a policy on selected devices](docs/canary.md) before team-wide rollout.
Operators can [require two signatures](docs/organization-review.md)
for changes to organization-wide denials. [Browser sign-in](docs/federation.md#browser-sign-in)
supports a local console without a token file. Try the three-role
exercise with a disposable database.

```sh
uv run --locked --extra server python -m scripts.console_demo
```

## Development

Run `scripts/check.sh` from the checkout. It installs the locked server
and test dependencies, checks formatting, lint and types, runs tests, builds the
package, verifies the migration is in the wheel and validates a standalone
install without dependencies. On NixOS select an available interpreter
with `UV_PYTHON=$(command -v python3) scripts/check.sh`.

For the PostgreSQL tests, follow the
[Docker prerequisites](docs/managed-pilot.md#run-the-acceptance-test) and
run `GJALLARHORN_POSTGRES_TEST=1 scripts/check.sh`. The pull request
workflow runs this variant for both Python versions. The Python 3.14 job
also runs [three browser exercises](docs/team-console.md) for team administration, model routing and incident review with Chromium,
the locked Playwright test dependency and disposable PostgreSQL databases.
Run them locally with `npm --prefix scripts ci --ignore-scripts` followed
by `scripts/check-browser.sh`. Node and Playwright are development tools.

The optional `.venv/bin/python scripts/host_probe.py` exercise uses an
installed Claude Code CLI, a fresh temporary home and a scripted Messages
endpoint on loopback. It runs one fixed marker command in disposable
directories and checks the result independently of hook output. No API key
or live model is needed. See [host checks](docs/action-contract.md#host-checks)
for the reference version and limitations.

- [Privacy inventory and data flows](docs/privacy.md) · [Privacy review templates](docs/privacy-review.md)
- [Architecture and data flow](docs/architecture.md)
- [Action contract and operating modes](docs/action-contract.md)
- [Two-team acceptance scenario](docs/two-team-pilot.md)
- [Federated team access](docs/federation.md)
- [Backup profiles, insider risk and recovery drills](docs/recovery.md)
- [Offline model evaluation](docs/evaluation.md)
- [Hook latency benchmark](docs/performance.md)
- [Container and Helm checks](docs/deployment.md)
- [Private review packages](docs/packages.md)
