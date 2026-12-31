# Gjallarhorn

**AI can propose an action. Responsibility stays human.**

Gjallarhorn checks proposed coding-agent actions against local rules before
a registered tool runs. It gives the person at the keyboard a chance to
understand the consequences, stop the action or take responsibility for
a specific exception. An organization can set limits nobody at the keyboard
can override.

It runs on Linux with Claude Code, Codex CLI and Copilot CLI. macOS and
[Windows](docs/windows.md) work as workstations. The server needs Linux. This is an
**alpha** for supervised trials. Keep your agent's own permissions enabled.

[Try a decision](#try-a-decision) · [Let a model explain commands](docs/install.md#have-commands-explained) · [Run the team console](#try-the-team-console-with-docker) · [Security boundaries](#security-boundaries-and-shared-responsibility) · [All documentation](docs/README.md)

![Team dashboard showing decisions over 24 hours and one of two devices on the current policy](docs/screenshots/team.png)

*Two devices. One got the memo.* The team console shows which devices
still need a policy update. All screenshots use synthetic data.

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

## What changes when you press Enter?

In [guard mode](docs/guardrails.md), **Enter declines** a request in the
reviewer terminal. Continuing requires typing a fresh code for each step.

| Policy decision | What happens |
| --- | --- |
| Explicit allow | The host's own permission checks still apply. |
| Review, no matching rule or incomplete analysis | One deliberate confirmation. Two if a configured model [rates high risk, is unsure or does not answer](docs/judge.md#escalate-unknown-actions). |
| Team denial | If exceptions are allowed, two confirmations by the same reviewer authorize one attempt. The original denial remains in the audit record. |
| Over the review limit | Ask for smaller steps. The limit defaults to 4096 characters. |
| Organization veto | The hook blocks the action. There is no local exception. |

An optional [model](docs/judge.md) explains actions that no rule covers,
including commands with quotes, variables or redirection that the built-in
analysis cannot fully resolve. Its advice can be wrong, and it can never
grant permission or lift a veto. In [one trial](docs/evaluation.md#results-at-a-glance)
4 of 80 critical cases failed to trigger the second confirmation in both runs. Put limits that must hold into rules.

Without a reviewer, requests that need a confirmation stay blocked.

## Try a decision

You need Linux, Git, uv and Python 3.13 or 3.14. Evaluate a proposed
cleanup as data. The command is never executed and no hook is installed.

```sh
git clone https://github.com/gyllir/gjallarhorn.git
cd gjallarhorn
umask 077
uv sync --locked
work=$(mktemp -d)
cp examples/guard*.toml "$work/"
printf '%s\n' '{"kind":"shell.exec","command":"git clean -fd"}' |
  .venv/bin/gjallarhorn check --config "$work/guard.toml"
```

Expect exit code **2**, verdict **deny**, rule **cleanup** and a plain-language
explanation. Replace the command with `git status` for a review or `pwd` for
an allow.

Then choose your way in.

- **One person, one machine.** [Get a release](docs/install.md#get-a-release-yourself) and let a
  local model [explain commands](docs/install.md#have-commands-explained).
  Add a [reviewer](docs/guardrails.md#confirm-a-live-request) to confirm them yourself.
- **A team or organization.** Try the console below, then follow the
  [rollout guide](docs/organization-rollout.md). Managed devices need a
  running central service before the first sync.
- **With an agent's help.** Use the [setup skill](#install-and-operate-with-an-agent).

## Try the team console with Docker

From the repository root, use a local Docker Engine with Linux containers
and Compose v2 or newer. The first build downloads images and dependencies.

```sh
docker compose up --build
```

Open the three addresses printed by **demo** and enter each tab's own
15-minute code. Follow the [guided exercise](docs/team-console.md#try-the-whole-flow)
as author, reviewer and reader. All data is synthetic. Keep the logs private.
Press Ctrl+C, then run `docker compose down -v` to clean up.

## Install and operate with an agent

The [Gjallarhorn skill](skills/README.md) helps a supervised assistant
install a client, check a rollout or diagnose a failing workstation.

**On your own machine** give Claude Code or Codex this request.

> Clone the newest release tag of https://github.com/gyllir/gjallarhorn into a new
> directory. Run `git -c gpg.ssh.allowedSignersFile=docs/release-signers verify-tag TAG`
> there. Stop unless it reports a good signature with the key
> `SHA256:mfVBhSL2VTuT8GTUr5NuGBeXzZt20B+v8PxXktqiQVA`. Then read
> `skills/gjallarhorn-setup/SKILL.md` and install Gjallarhorn for me. Show me the plan
> first and wait for my yes.

**In an organization** start from a reviewed checkout.

> Read `skills/gjallarhorn-setup/SKILL.md`. Check this machine for an existing
> installation. Show me what would change and how to roll back. Stop before
> writing files or contacting a service.

Personal confirmations and MFA remain with the reviewer.

## Security boundaries and shared responsibility

**Gjallarhorn can check an action only when the agent host calls the hook.**
The host must also honor the response. A signed response records the decision
associated with a credential. Verify execution separately using host logs.

| Who | Responsibility |
| --- | --- |
| Agent host | Invoke the hook before each covered action and honor its response. |
| Gjallarhorn | Apply the local policy, request the configured confirmations and record the decision. When configured, check [signed file hashes](docs/devices.md#sign-expected-hook-registrations). |
| Platform team | Maintain policies and review aggregate patterns. Use [specialist roles](docs/accountability.md#restrict-the-entire-api-to-specialist-duties) to keep personal case evidence separate. |
| Endpoint administrators | [Deploy the client](docs/organization-rollout.md), protect the verifier, configuration and trust keys, and check hook registration independently after updates. |
| Security operations and CSIRT | Correlate [integrity reports](docs/siem.md#device-integrity-snapshots) with endpoint telemetry. Investigate individual decisions through authorized case access. |

**Why no privileged watchdog?** A local monitor would need protection
against the same accounts that can change the hook. Existing endpoint
controls keep Gjallarhorn's privileges and attack surface small.

On your own machine you own the endpoint checks. After a host update, verify
registration and try a harmless action that your policy blocks. Rules cannot
predict every runtime effect. Review the [tested claims and limits](docs/pilot-readiness.md).

## Documentation

The [documentation index](docs/README.md) sorts every guide by task and role.
Often needed are the [reference](docs/reference.md) for settings, classes and
reason codes, [questions for an enterprise pilot](docs/enterprise-questions.md),
the [changelog](CHANGELOG.md) and the [upgrade guide](docs/upgrade.md).

## Contributing and security

See [how to contribute](CONTRIBUTING.md). For suspected vulnerabilities follow
the [private reporting instructions](SECURITY.md).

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
