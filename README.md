# Gjallarhorn

**Give AI agents more autonomy without giving up control.**

Gjallarhorn checks proposed coding-agent actions locally, before a tool
runs. Teams decide which routine requests can proceed without another
prompt, which need a human decision and which the organization forbids.

## Why Gjallarhorn?

You ask an agent to fix a failing build. It reads a troubleshooting note
in the repository that tells it to delete a shared workspace and start
over. The advice might be outdated. It might be a deliberate prompt
injection. Either way, the agent has your permissions, and you only
asked it to fix the build.

A prompt can tell the agent to leave shared resources alone. The agent
still has to follow that instruction when it encounters conflicting
directions. A list of forbidden command strings has a different weakness.
Several tools can delete the same files, and a single shell command can
combine a harmless check with a destructive second step.

Asking a developer to approve every step has a cost, too. After twenty
routine prompts, the one that deserves close attention is easy to miss.

### Put the decision outside the agent

A registered hook checks the proposed action against local policy.
Exact rules can let familiar work proceed. For supported shell syntax,
Gjallarhorn also checks individual steps and recognizes action classes
across different spellings. An optional local model can advise on grey
areas and [explain the consequences in plain language](docs/policy-v2.md#plain-language-explanations). It cannot grant permission.

In [guard mode](docs/guardrails.md), an unfamiliar action pauses for one
confirmation by default. Teams can [require two steps for high-risk
model assessments](docs/guardrails.md#escalate-unknown-actions). A team
denial takes two deliberate steps. An organization
veto stands. [Full-command escalation](docs/guardrails.md#approve-full-commands-for-a-managed-judge)
requires a signed organization approval, team opt-in and device permission. The reviewer sees the proposed action, what could go wrong,
whether recovery is possible and a safer alternative. Without a reviewer,
the hook blocks requests that need confirmation.

[AI & Models](docs/model-gateway.md) lets an organization compare judge models,
set reasoning effort and spending limits, and try a new profile on selected
devices before rolling it out to a team. Operators can require a
[second administrator](docs/model-gateway.md#require-independent-review)
to review provider destinations and data disclosure before publication.

### Learn from the interruptions

Suppose a team permits `git status --short` but agents often request
`git status -s`. Both spellings ask Git for the same short output.
An exact rule for one leaves the other uncovered. Repeated interruptions
give the team a concrete rule to reconsider.

**Incident responders** can investigate a specific attempt and the policy
that applied. **Policy maintainers** can review recurring gaps and signed
decisions across devices without receiving individual case records.
The [audit guide](docs/audit-learning.md) explains how those paths stay
separate. A proposal still needs review. Teams can test it against examples,
[stage it on selected devices](docs/canary.md) and roll it back if needed.

**Experimental.** Rules cannot determine what a program, repository, environment or shell will do.
Keep the host's permissions and OS isolation in place.
See [pilot evidence and limits](docs/pilot-readiness.md) before rollout.

## Try the guardrails pilot

The [guardrails guide](docs/guardrails.md) walks through a local decision,
a reviewer terminal and the organization controls. A grey action can
proceed after one explicit confirmation. A team denial takes two.
Organization denials cannot be overridden. Without a reviewer, guard
and enforce block both grey and denied actions.

[Register managed agents](docs/agent-identity.md) with separate credentials,
signed tool restrictions and a parent for delegated work.

The audit preserves the original verdict even after a confirmation.
A policy maintainer can [review recurring exceptions](docs/audit-learning.md)
without receiving account names or raw requests. The operator can
monitor missing heartbeats, verify receipt order and [export an organization
dashboard](docs/audit-learning.md#organization-dashboard).

[Track a finding](docs/findings.md) from an audit trace through investigation,
escalation, time-limited risk acceptance and closure.

Team admins can open **Intelligence** to investigate recurring reviews,
test a scoped rule and submit it through the existing policy workflow.
Security operators can [compare evidence across teams](docs/audit-learning.md#policy-intelligence).

Start with the built-in explanations. In a [CPU trial of two small
models](docs/evaluation.md#development-trial-on-a-cpu), neither model
escalated any of the six critical examples. Use explicit policy for known
risks. See [scoped rules](docs/guardrails.md#scope-a-frequent-operation)
and the [optional private browser view](docs/guardrails.md#optional-private-browser-view).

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

| Your role | Guide |
| --- | --- |
| Individual user | [Install the CLI and try one Claude Code session](docs/install.md) |
| Managed workstation owner | [Install the managed profile](docs/install.md#install-the-cli), then [sync your team's rules](docs/install.md#managed-device) |
| Enterprise integrator | [Integration contract](docs/integration.md) and [CycloneDX SBOMs](docs/packages.md#software-bill-of-materials) |
| Platform operator | [Roll out to an organization](docs/organization-rollout.md) from a private build through device retirement |
| Team admin | [Publish and independently review the first policy](docs/organization-rollout.md#publish-the-first-policy), then [stage an update](docs/canary.md) |

## Contributing

Fork [gyllir/gjallarhorn](https://github.com/gyllir/gjallarhorn), create a
branch in your fork and open a pull request against `main`. Describe the
problem, the expected behavior and how you tested the change. Use synthetic
examples and keep credentials, real commands and audit records out of reports.

Run [the checks](#development) before submitting. Changes to `main` go
through a pull request and the Python 3.13 and 3.14 checks. The project
has no license yet.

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

Compare your device inventory with [installation reports](docs/managed-pilot.md)
and monitor local `control status`, refresh failures and pending audit data.
A current installation report shows that a client reported a snapshot.
It cannot establish that the hook still runs. Verify registration and
exercise a harmless test action independently on the endpoint.

### 6. What evidence can an auditor or responder obtain?

Trace a request ID to the enrolled device, time, policy revisions, rule or
reason, verdict and requested host response. Operators can export receipts
and reconcile them with a local sample. With incident capture configured,
two key holders can recover additional details for one attempt. Correlate
the reported OS account with a separate identity register. Confirm actual
execution with independent host evidence. A blocked request alone shows
neither execution nor who personally initiated it. A disabled hook, invalid
configuration or failed audit write can leave a gap.

### 7. What happens if the service goes down across 2,000 devices?

Each hook checks its local signed snapshot. Default checks need no API call.
An optional [model gateway](docs/model-gateway.md) can add a network wait
for eligible requests. If it is unavailable, the deterministic decision
stands and a missing model escalation can leave a single confirmation.
Existing snapshots expire **one hour after issue**. Until then,
disconnected devices can miss revocations and emergency changes. After
expiry, enforcement blocks covered actions. Observation leaves the host
in control with a valid local configuration. Audit uploads resume on a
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

A separate [Kiro replay](docs/kiro-replay.md) checks synthetic shell
events. Kiro host behavior remains unverified.

## Prepare a Claude Code pilot

Place the executable, configuration and policy in trusted locations outside
the agent workspace. Start with `mode = "observe"` in a disposable project.
For a managed client, sync before generating settings.

```sh
gjallarhorn claude-settings --config "$HOME/.config/gjallarhorn/device.toml"
```

This prints a Bash-only JSON fragment after validating the configuration
and policy. To select all supported handlers, add `--tool Bash --tool Read
--tool Write --tool Edit --tool MCP` in observation or enforcement mode.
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

With Docker Compose and a local `postgres:16-alpine` image, run the demo
from a checkout.

```sh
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
also runs [two browser exercises](docs/team-console.md) with Chromium,
the locked Playwright test dependency and disposable PostgreSQL databases.
Run them locally with `npm --prefix scripts ci --ignore-scripts` followed
by `scripts/check-browser.sh`. Node and Playwright are development tools.

The optional `.venv/bin/python scripts/host_probe.py` exercise uses an
installed Claude Code CLI, a fresh temporary home and a scripted Messages
endpoint on loopback. It runs one fixed marker command in disposable
directories and checks the result independently of hook output. No API key
or live model is needed. See [host checks](docs/action-contract.md#host-checks)
for the reference version and limitations.

- [Architecture and data flow](docs/architecture.md)
- [Action contract and operating modes](docs/action-contract.md)
- [Two-team acceptance scenario](docs/two-team-pilot.md)
- [Federated team access](docs/federation.md)
- [Recovery drill](docs/recovery.md)
- [Offline model evaluation](docs/evaluation.md)
- [Hook latency benchmark](docs/performance.md)
- [Container and Helm checks](docs/deployment.md)
- [Private review packages](docs/packages.md)
