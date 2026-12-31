# Install Gjallarhorn on a workstation

Use this guide for Linux. [macOS](#on-macos) and
[Windows](windows.md) work with a few differences. You need Python 3.13 or 3.14,
`uv` and an approved [pilot package](packages.md). Claude Code is optional
until the session test. No GitHub account or checkout is needed if your
organization supplies the package. The workstation also needs no Git
executable or PostgreSQL tools. If you are building your own package,
start with the [build prerequisites](packages.md) in a Git clone.
For central service setup, follow the [operator checklist](organization-rollout.md#assign-owners-and-prepare-a-build)
before provisioning a managed client.

| What you want to do | Profile | Continue after installation |
| --- | --- | --- |
| Try a local rule without a server or model | `standalone` | [Local policy](#local-policy) |
| Have commands explained by a local model | `standalone` | [Local policy](#local-policy), then [explanations](#have-commands-explained) |
| Confirm local exceptions without a server | `managed` | [Local policy](#local-policy), then [reviewer setup](guardrails.md#confirm-a-live-request) |
| Use your team's signed policy | `managed` | [Managed device](#managed-device) |
| Review policies as a team admin | `managed` | [Team instructions](organization-rollout.md#publish-the-first-policy) |
| Operate the service | `server` | [Organization rollout](organization-rollout.md) |

## Get a release yourself

Skip this section if your organization gives you a package. Your coding agent can
do these steps [with the setup skill](../README.md#install-and-operate-with-an-agent). You need Git,
curl, Python 3.11 or newer and the [GitHub CLI](https://cli.github.com/) with the
`attestation` command. Version 2.46 from Debian 13 is too old, 2.107 works.
You need no GitHub login. If `python3 --version` shows an older one, as on macOS, install
[uv](https://docs.astral.sh/uv/) and run `uv python install 3.14`. Then use the path that
`uv python find 3.14` prints in place of `python3` in this guide. Take the newest tag from the
[releases page](https://github.com/gyllir/gjallarhorn/releases).

```sh
tag=v0.5.0b3
repo=https://github.com/gyllir/gjallarhorn
umask 077
work="$HOME/gjallarhorn-$tag"
mkdir "$work" && cd "$work"
curl -fLO "$repo/releases/download/$tag/gjallarhorn-$tag.zip"
python3 -m zipfile -e "gjallarhorn-$tag.zip" download
git clone --depth 1 --branch "$tag" "$repo.git" source
git -C source -c gpg.ssh.allowedSignersFile="$PWD/source/docs/release-signers" verify-tag "$tag"
gh attestation trusted-root > trusted_root.jsonl
```

Stop here unless `verify-tag` printed `Good "git" signature for gjallarhorn-release`.
The key comes from the same repository, so compare its fingerprint with an earlier
release or another source if you can. Then set the variables for the installation.

```sh
package="$work/download/package"
verifier="$work/source/scripts/verify_package.py"
approved_commit=$(git -C source rev-parse HEAD)
trust=(--tag "$tag" --bundle "$work/download/manifest.sigstore.json" --trusted-root "$work/trusted_root.jsonl")
```

The next step checks that
GitHub built the package from exactly this commit. Continue in the same shell
with the [profile](#choose-a-profile).

## Install the CLI

Use a fresh directory outside any agent workspace. In a Bash shell, point
`package` at the directory containing `build.json`, `SHA256SUMS` and one
wheel. Obtain the verifier separately from your trusted operator or a
reviewed checkout. For signed releases, use GitHub CLI and
[independently supplied roots](packages.md#verify-and-install). Set
`tag` and `approved_commit` from your approved release record. The
installer verifies provenance before it starts installation.
Running an installer supplied inside an untrusted package is unsafe.

```sh
package="$HOME/Downloads/gjallarhorn-pilot"
verifier="$HOME/provisioning/verify_package.py"
: "${approved_commit:?Set the trusted full commit ID}"
trust=(--tag "${tag:?Set the approved release tag}" --bundle "$package/../manifest.sigstore.json" --trusted-root /trusted/trusted_root.jsonl)
```

For an unsigned private build only, replace the `trust=(...)` line above with
`trust=(--manifest-sha256 "${approved_manifest_sha256:?Set an independently approved digest}")`.
Never use an unsigned pin as a fallback for failed release verification.

### Choose a profile

Choose **one** profile below. Set `profile=managed`
for a team device or local signed confirmations. The managed package
includes the cryptography tools and also works without enrollment. Use `3.13` in place of `3.14` if needed. Run the
following commands once on a fresh machine, one after the other. The first only
checks the package. It must print `"ok": true`, otherwise it names the cause.
Stop on any error.

```sh
profile=standalone
umask 077
app="$HOME/.local/share/gjallarhorn"
state="$HOME/.config/gjallarhorn"
python3 -I "$verifier" --package "$package" --commit "$approved_commit" "${trust[@]}"
mkdir -p "$HOME/.local/share" "$HOME/.config"
mkdir "$app" "$state"
uv venv --python 3.14 "$app/venv"
py="$app/venv/bin/python"
gj="$app/venv/bin/gjallarhorn"
python3 -I "$verifier" --package "$package" --commit "$approved_commit" \
  "${trust[@]}" --profile "$profile" --install-python "$py"
"$gj" --help
```

If the installation stops after the directories exist, fix the cause, delete
`$app/venv` and repeat from `uv venv`. To change from `standalone` to `managed` later, run the
same verifier command again with `--profile managed`. Your configuration stays.

For a new shell restore the paths below. The CLI works without activating
the environment. Other pages write `gjallarhorn` for the installed program, the
alias makes those commands work. Set `profile` to the one you installed. Protect these directories from modification by agents.

```sh
umask 077
profile=standalone
app="$HOME/.local/share/gjallarhorn"
gj="$app/venv/bin/gjallarhorn"
state="$HOME/.config/gjallarhorn"
alias gjallarhorn="$gj"
```

## Local policy

Skip this section for a managed device. In a fresh installation create
an observation-only configuration. The sample deliberately marks the
harmless command `git status` as denied so you can see the difference
between a policy verdict and the response sent to the host.

```sh
cat > "$state/device.toml" <<'TOML'
mode = "observe"
policy = "rules.toml"
audit = "audit.jsonl"
TOML
cat > "$state/rules.toml" <<'TOML'
revision = "B1"

[[rules]]
id = "status"
command = "git status"
effect = "deny"
TOML
```

Continue with [check the installation](#check-the-installation).
Edit `rules.toml` to change your local rules. Use a fresh revision and
[validate the syntax](policy.md) before the next session.

## Have commands explained

Do this once the [installation check](#check-the-installation) works. In
`advise` mode a model on your machine explains each command that no rule
covers, and the command continues. The listed classes block. You need a
running model service such as [Ollama](https://docs.ollama.com/) with a model you have
already loaded. Small models often misjudge. Read the
[measured results](evaluation.md) before you rely on one.

Put your model name in place of `your-model`.

```sh
cat > "$state/solo-policy.toml" <<'TOML'
# A small starting point for one person on one machine.
# Everything without a rule goes to the model. It explains, you decide.
version = 3
revision = "solo-1"
rules = [{ id = "location", effect = "allow", argv = ["pwd"] }]

[classes]
"account.modify" = "deny"
"cluster.namespace" = "deny"
"database.drop" = "deny"
"disk.format" = "deny"
"disk.write" = "deny"
"file.system" = "deny"
"firewall.clear" = "deny"
"firewall.disable" = "deny"
"infra.destroy" = "deny"
"network.execute" = "deny"

[judge]
profile = "local"
# The model needs the command to explain it. It can contain secrets.
share = "command"
TOML
cat > "$state/solo.toml" <<'TOML'
mode = "advise"
language = "en"
policy = "solo-policy.toml"
audit = "solo-events.jsonl"

[judge]
profile = "local"
# Ollama on this machine. Use openai_chat for llama.cpp and similar servers.
provider = "ollama_chat"
port = 11434
model = "your-model"
allow_command = true
explain = true
structured_output = true
semantic_hints = true
timeout_ms = 15000
max_calls_per_day = 2000
cost_per_call_micros = 0
max_cost_per_day_micros = 0
TOML
"$gj" validate --config "$state/solo.toml"
echo '{"kind":"shell.exec","command":"ls ~/work"}' | "$gj" check --config "$state/solo.toml"
```

`validate` names a setting that would keep the model from being asked. In
the second output `advice` should show `"status": "ok"` and `explanation` should
contain a `model` entry. `timeout` means the model needs longer than 15
seconds. Load it first or choose a smaller one. `error` means the service did
not answer in the expected format. Check port, provider and model name.

Then [create the hook settings](#try-one-claude-code-session) with
`--config "$state/solo.toml"`. The full command goes to the local service and can
contain secrets. Check what that service stores or forwards.

**To confirm commands yourself**, install the `managed` profile, follow the
[reviewer setup](guardrails.md#confirm-a-live-request) and change `mode` to
`guard`. You then confirm each command without an allow rule once, or twice if the
model rates high risk, is unsure or does not answer. The sample policy allows `pwd`.
Set `rules = []` to confirm this command as well. [Choose a local model](judge.md#choose-a-local-model) lists what
to look for, and the [reference](reference.md) every setting and class.

## On macOS

The standalone profile, the reviewer and local models work on macOS. Follow the
same steps with these differences.

- Keep socket paths below 100 characters. The default `$TMPDIR` already uses
  about 50.
- Common macOS administration commands such as `diskutil`, `launchctl`,
  `csrutil`, `security` and `brew uninstall` have an
  [action class](reference.md#action-classes). Other macOS tools can be missing.
  They stay unmatched and need a decision.
- A managed device needs a [launch agent](organization-rollout.md#keep-devices-current)
  instead of the systemd timer.

## Managed device

Use the `managed` profile. Obtain the API origin, trusted API CA,
`device.toml` and a unique device token from the
[operator](organization-rollout.md#prepare-a-device). Verify the
organization, team, device ID, observation mode and public signing key
with the operator. Keep secrets outside the workspace. This example
assumes a private provisioning directory in `$handoff`. Set it first,
for example `handoff="$HOME/provisioning/workstation"`. Verify that
`device.toml` contains the correct endpoint before using the token.

```toml
[managed.endpoint]
url = "https://gjallarhorn.example.org:8765"
ca_file = "ca.pem"
# For mutual TLS, provision both files and enable both options.
# client_cert = "device.pem"
# client_key = "device.key"
```

Certificate paths are relative to the configuration directory unless
absolute. Protect the configuration and trust files through endpoint
management. Anyone who can replace them or read the bearer token can
bypass CLI restrictions. Rotate certificates by deploying the replacement
files at the configured paths before the next invocation. For CA rotation
deploy a bundle trusting both issuers first, switch the server, verify a
refresh, then retire the previous CA. Keep the client key private.

Sync, refresh, status, audit and archive commands reuse the enrolled
origin. For `control sync` and `control refresh`, explicitly pass
`--token-file "$state/device.token"` even when `[managed.endpoint]`
contains `token_file`. The latter supports hook activation and online
receipts. Local `control status` needs no token. Conflicting connection
flags fail locally. Older configurations
without this section still require the operator's explicit `--url` and
`--ca-file` for remote connections.

```sh
install -m 600 "$handoff/device.toml" "$state/device.toml"
install -m 600 "$handoff/device.token" "$state/device.token"
install -m 600 "$handoff/ca.pem" "$state/ca.pem"
"$gj" control sync \
  --token-file "$state/device.token" --config "$state/device.toml"
```

Check the returned revision and signer with the operator. A fresh pilot
following the organization guide starts on B1. Future rules arrive by
sync. Leave the signed snapshot intact.

## Check the installation

In standalone observation mode an unreadable or invalid policy produces
an `invalid_policy` notice and the host retains control. Treat this as a
failed installation check even if the host continues. Inspect the audit
and run `validate` before proceeding. Check the file and parent directory
ownership and write permissions for `file_permissions`, and name the file
itself instead of a symbolic link to it. For
`shell_rule_format`, use `argv = ["git", "status"]` in v2/v3 shell rules.
The v1 example above uses `command`.

Run this synthetic Bash event. It does not execute the command or need
a running model. On a managed device it creates a real queued event, so
use a designated pilot identity.

```sh
"$gj" validate --config "$state/device.toml"
printf '%s\n' '{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"git status"}}' |
  "$gj" hook --config "$state/device.toml"
tail -n 1 "$state/audit.jsonl"
```

For B1 expect `observe: B1 (1 rules)`, empty hook output, and a record
with `verdict` equal to `deny` and `response` equal to `continue`.
The host retains its own permission checks. Other team policies may give
a different verdict. Check the revision and mode before proceeding.

**Managed devices only.** Deliver the event and check the queue. A new
device with one event should show `acknowledged` equal to 1, then
`pending_bytes` equal to 0. The client only counts an event as acknowledged
after it has verified the server's signature. Have the team admin check that
`control devices` lists this device with B1 and the status `current`. Admins cannot
read single events. To confirm the denial independently, give its request ID to a
responder for a [trace](audit-data.md#trace-one-decision).
Arrange [scheduled refresh](organization-rollout.md#keep-devices-current)
before ongoing use.

```sh
"$gj" control refresh \
  --token-file "$state/device.token" --config "$state/device.toml"
"$gj" control status --config "$state/device.toml"
```

## Try one Claude Code session

For a new session use the standard Claude tool profile for Bash, Write
and Edit. Package profiles and tool profiles are independent. In
enforcement, a policy with only shell rules can block every file change
without a reviewer. Start in observation with disposable data and check
the [available profiles](action-contract.md#file-and-mcp-tools).
This command leaves
your existing Claude Code configuration untouched.

```sh
"$gj" claude-settings --profile standard --config "$state/device.toml" > "$state/session.json"
cat "$state/session.json"
```

Verify that the executable and configuration paths are absolute and
trusted. In a disposable Git repository, start one authorized session
with the [Claude Code settings flag](https://code.claude.com/docs/en/cli-reference).
This uses your normal Claude Code account and may incur costs.

```sh
claude --settings "$state/session.json"
```

Ask Claude to run exactly `git status` using Bash. Check the command,
the actual tool result and a **new** audit line with source `claude_code`.
A receipt alone cannot establish execution. If there is no new event,
check [host registration and competing hooks](action-contract.md#host-checks).
Other [Claude Code settings](https://code.claude.com/docs/en/settings)
may also apply. Keep native permissions enabled.

For subsequent sessions reuse the flag or have the operator merge the
reviewed `hooks.PreToolUse` entries into the appropriate settings scope.
Preserve existing hooks. Regenerate the file after changing paths, mode
or tool selection. [Additional handlers](action-contract.md#file-and-mcp-tools)
are opt-in. Tools outside the chosen profile are not checked.

## Stop, upgrade or troubleshoot

For guided diagnosis see the [operations guide](../skills/gjallarhorn-setup/references/operations.md).
It covers local policy and queue checks, registration, service readiness and
the difference between inspection and a refresh that can upload evidence.

- **Stop the trial** by closing the session and starting normally without
  the flag. Remove any persistent entries you added separately. If the
  device is managed, follow the [retirement steps](organization-rollout.md#retire-a-device)
  before removing local state.
- **Remove it** on a machine without a central service. First delete the hook
  entries from your agent's settings, otherwise it calls a missing program. Stop a
  running reviewer. Copy
  `audit.jsonl` if you still need it. Then delete `~/.local/share/gjallarhorn`,
  `~/.config/gjallarhorn` and the download in `~/gjallarhorn-<tag>`. If you installed uv
  only for this, `uv cache clean` and `uv python uninstall 3.14` free its files.
- **Upgrade** in a new virtual environment from an approved package.
  Keep the existing policy, queue, cursor and trust configuration. Update
  the executable path in settings and scheduled jobs together. Validate
  and replay before switching. Keep the prior environment for recovery.
- **Invalid configuration or missing policy** means you should check
  absolute paths, ownership and the first sync. A broken configuration
  can block a call even if you intended observation.
- **HTTP 401 or 403** means the operator should verify the credential and
  grant. **TLS errors** require checking the URL, CA and certificate.
  **Expired snapshot** requires a successful sync. Keep the previous
  files for diagnosis. See [device status](devices.md#inspect-a-device-offline).
- **Enforcement** needs [separate acceptance](pilot-readiness.md). In
  `enforce`, unknown actions routed to review are blocked unless an authorized
  reviewer confirms them and the policy permits it. Only a
  validated observation configuration leaves denials to the host.

## Local trust files

Keep device configuration, policy, managed snapshots and personal restrictions
in dedicated directories. Each file and its immediate parent must belong to
the current user or root and deny group and other writes. Use regular files
with one link and a real parent directory. Protect the entire path through
host management. For local use, modes 0700 on the directory and 0600 on the
files are sufficient. In a managed deployment keep provisioning inputs under
administrator control and give the device a separate writable state directory.

## Activate a dedicated managed registration

After the provisioning operator delivers the endpoint settings, trust
material, device token and configuration, the workstation login workflow
can run the following command. Set `token_file` in `[managed.endpoint]`.
Use a dedicated absolute path inside a trusted directory. The file must not
exist yet. A `session.json` from an earlier trial without `token_file` has a
shorter timeout and counts as a conflict. Let the host load the new file
instead, so that the hook is registered only once.

```sh
"$gj" control activate-hooks --config "$state/device.toml" --host claude --profile standard \
  --output "$state/claude.json"
```

The client performs a fresh HTTPS sync and validates the signed assignment
and mode before publishing the settings file. If installation pins are
configured, prepare them on a staging system with matching absolute paths
using the existing settings generator. On Windows save its output
[with line feeds](windows.md#install). Include the exact generated file
bytes and path in the [approved manifest](devices.md#sign-expected-hook-registrations).
For multiple hosts add `--also codex="$state/codex.json"` (repeat per host).
One invocation checks all requested outputs before writing. Each file is
created without replacement. Rerun after interruption. Separate invocations
can leave missing signed registrations pending. Check `pending_registrations`
for zero before enabling the hosts. Runtime checks still cover every file.
All other pinned files must be present. Keep the executable path stable.
Regenerate the fragment and update any pins when the judge timeout changes,
including for verdict-only profiles. Formatting changes still count as conflicts.

Choose `claude`, `codex`, `copilot` or `kiro`. Only Claude supports
`--profile` and repeated `--tool` flags. Use the same selection when
staging and activating a signed registration. Omitting both selects Bash
and, on Windows, PowerShell. The result is a standalone fragment. Configure
the host or software distribution to load it and check
a real invocation. An identical file returns `created: false`. A conflicting
file fails without replacement. Failed refreshes leave previous files in
place. Manage changes and removal through the endpoint platform.

## Supervised setup skill

Start with [loading the agent skill and example requests](../skills/README.md).
It covers setup, operations and troubleshooting.

The optional [setup skill](../skills/gjallarhorn-setup/SKILL.md)
ships inside the wheel. An operator can also obtain that folder from a
reviewed checkout before installation. Use a host's approved skill loader
or give a supervised assistant the instructions directly. No agent is
registered automatically. From a verified installation locate it with

```sh
skill=$("$app/venv/bin/python" -I -c 'from pathlib import Path; import gjallarhorn; print(Path(gjallarhorn.__file__).parent / "skills/gjallarhorn-setup")')
python3 -I "$skill/scripts/preflight.py" --profile "$profile" --app "$app" --state "$state"
```

Ask for a preview first. After verifying the executable, append `--probe`
to rehearse an allow and a block with a temporary local policy. This
checks the installed CLI and its disposable audit log for all profiles.
The [first-day checks](pilot.md) separately exercise enrollment,
registration and team boundaries. Use a human for every trust decision.
