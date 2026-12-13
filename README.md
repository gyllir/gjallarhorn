# Gjallarhorn

Gjallarhorn evaluates actions proposed by AI coding agents. This pilot adds
local checks to Claude Code's `PreToolUse` hook for Bash and optional
[Read, Write and MCP calls](docs/action-contract.md#file-and-mcp-tools). A policy can deny
an action, leave the host's checks in place or explicitly approve a matching
command when delegation is enabled.

[Policy v2](docs/policy-v2.md) adds literal argument lists, explicit command
chains and directory constraints. The `check` CLI also accepts file, HTTP
and MCP actions. The optional local judge can annotate a review. Only the
policy decides whether an action qualifies for approval.

**Experimental.** Rules cannot determine what a program, repository, environment or shell will do.
Keep the host's permissions and OS isolation in place.
See [pilot evidence and limits](docs/pilot-readiness.md) before rollout.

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

## Try it locally

Use Linux, Python 3.13 or 3.14 and uv. The hook itself uses the standard
library. The following replay does not execute the command in the event or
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
--tool Write --tool MCP` in observation or enforcement mode.
It leaves existing settings untouched. Review the paths and combine the
fragment with the existing hooks. Keep the host permission rules. Regenerate
and review the fragment after moving the executable or changing modes.
See the [host checks](docs/action-contract.md#host-checks) before enforcement.

## Preview a policy change

```sh
.venv/bin/gjallarhorn compare --current examples/team-b.toml \
  --candidate examples/team-b-next.toml --cases examples/acceptance.toml --require-allow-coverage
```

This offline check evaluates five labeled cases without running their commands
or writing audit events. Switching from B1 to B2 changes two verdicts but only
one host response in enforcement mode. The report lists rule and case IDs
without raw commands. A mismatch returns exit code 1. Invalid inputs return
2. Use `--mode observe` or `--mode delegate` to compare response behavior.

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
workflow runs this variant for both Python versions.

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
