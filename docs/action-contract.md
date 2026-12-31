# Host adapters and action contract

How Gjallarhorn reads a proposed action from a host and answers it. The tables
show the behavior without a reviewer. See [modes and human approval](guardrails.md)
for confirmations.

**Status** — Local pilot. Claude Code's synchronous `PreToolUse` hook defaults to
`Bash`. Operators can select [file and MCP tools](#file-and-mcp-tools). It evaluates one proposed action at a time.

## What crosses the adapter boundary

The adapter reads the host event, creates a request ID and passes a typed action
to the local engine. The following is a conceptual view of the request. This example shows the Bash handler. The adapter retains the request ID and source for audit.

```json
{
  "request_id": "pilot-001",
  "source": "claude_code",
  "action": {
    "kind": "shell.exec",
    "cwd": "/workspace",
    "command": "git status"
  }
}
```

The adapter expects `hook_event_name=PreToolUse`, `tool_name=Bash` and a
nonblank string at `tool_input.command`.
Optional fields are a description string, a positive integer timeout and a
boolean `run_in_background`. A background command is the same action and gets
the same decision. Neither the audit nor a review request records that it runs
in the background, and the hook cannot tell when it ends.
Unknown tool options produce an input error, including
`dangerouslyDisableSandbox`. The denial names the option and asks for a retry
without it. It never repeats the value.
Keep the command intact. Unversioned policies match the entire string.
[Policy v2](policy.md) recognizes literal argument lists and chains.
The adapter forwards the optional top-level `cwd` and never executes the input. A command
with extra shell syntax cannot inherit the rule for a shorter command.

The default registration selects Bash. Other tools stay outside this registration.
If an unexpected payload reaches that dedicated handler, treat it as an
input error. The [JSON adapter](policy.md) accepts separate typed payloads
for file operations, HTTP requests and MCP calls.

On Windows a separate handler reads the `PowerShell` tool with source
`claude_powershell`. The action then has an additional `reading`, to which
rules and classes apply. See [Windows](windows.md#how-powershell-commands-are-read).

Load the mode and policy from trusted local configuration. In the managed
pilot, take the team and client identity from the authenticated assignment.
Ignore any claimed identity, policy, mode or verdict in the host event.

## File and MCP tools

Choose coverage for `claude-settings` or `control activate-hooks --host claude`.

| Tool profile | Handlers | Typical use |
| --- | --- | --- |
| `--profile minimal` | Bash | Shell-only pilot or delegate mode |
| `--profile standard` | Bash, Write, Edit | Recommended for a new pilot |
| `--profile extended` | Bash, Write, Edit, Read, MCP | Observe file access and external tools too |

On Windows every profile also includes PowerShell.

With neither flag, the generator uses the minimal profile and prints a reminder
on stderr. Existing registrations stay unchanged. Choose a profile or
an explicit tool list. Supplying
`--tool` replaces the default selection. Include `--tool Bash` to keep Bash.
Use `observe` in an isolated workspace before switching to `enforce`.
The generator only prints settings. Upgrade the managed API and clients
before sending the new audit sources.

```sh
gjallarhorn claude-settings --config "$PWD/examples/actions-local.toml" \
  --tool Bash --tool Read --tool Write --tool Edit --tool MCP
```

Each handler fixes its expected tool independently of the payload.
Configure matching [v2 rules](policy.md) for all selected actions.
Unsupported inputs produce errors. A valid but unmatched action goes
to review. Both outcomes block in enforcement. Observation records
the outcome and continues. File and MCP registrations reject `delegate`
and those handlers block if the configured mode later changes to delegate.
Normal host permissions still apply to an allow.

| Selection | Host input | Policy input and audit source |
| --- | --- | --- |
| `Read` | `file_path` and optional positive integer `offset` and `limit`, text `pages` or boolean `allow_large` | `file.read` with the literal absolute path, source `claude_read` |
| `Write` | `file_path` and text `content` | `file.write` with the path and SHA-256 of UTF-8 content, source `claude_write` |
| `Edit` | Absolute `file_path`, `old_string`, `new_string` and optional boolean `replace_all` | `file.edit` with path and edit digest, source `claude_edit` |
| `MCP` | `mcp__SERVER__TOOL` and a JSON object in `tool_input` | `mcp.call` with exact identifiers and arguments, source `claude_mcp` |

The MCP matcher covers the `mcp__` prefix. Additional double underscores,
ambiguous separators, missing arguments or conflicting name metadata
are errors. The host supplies the namespace. Review the actual tool
configuration and the trustworthiness of its server separately.
Changing the server behind a name could change behavior under the same
policy. The adapter verifies neither server identity nor tool semantics.

The file handlers never open the target. They compare the host's proposed
path and, for writes, the proposed text. They cannot detect symlink
changes, validate the prior file or establish which bytes reached disk.
For Edit, compute SHA-256 over Python's ASCII JSON encoding of
`[old_string,new_string,replace_all]` with compact separators and default
false. For Codex `file.patch`, hash the exact UTF-8 patch and list the
absolute paths in header order including move destinations, at most 1024. Relative names
are prefixed by the host cwd. An allow must match the digest and paths. A
[restriction](policy.md#restrict-a-path-or-an-mcp-tool) can name only a path.
Read ranges, pages and the host's size limit retain whole-path authorization. The audit record does not attest to individual lines.
Shell-mediated changes and unregistered tools have no file handler.
Keep OS isolation and host controls in place.

Default receipts exclude file paths, content, checksums, MCP names and arguments.
[Optional incident capture](audit-learning.md) seals paths, file write
digests, MCP names and argument digests for two custodians.
A rule identifier may still reveal the action. For these tools the optional local judge
receives the action kind. With `share = "analysis"` it also receives
[fixed categories](judge.md#configure-a-local-judge) such as `file.secret`, and with explanations
and `semantic_hints` their catalog description. It never receives a path, content or argument. Team policy files can
contain sensitive literals. Only include appropriate data in them.

### Reproduce the tool checks

Use the [managed test prerequisites](managed-pilot.md#run-the-acceptance-test)
with Claude Code installed. Each test uses fresh settings, a disposable
workspace, synthetic data and a loopback Messages server.

```sh
GJALLARHORN_POSTGRES_TEST=1 GJALLARHORN_HOST_TEST=1 .venv/bin/pytest -q \
  tests/managed/test_file_tools.py tests/managed/test_mcp.py
```

With Claude Code 2.1.346 the [file tests](../tests/managed/test_file_tools.py)
verified a random marker in the Read tool result and checked the Write
target on disk for both deny and allow. The [MCP test](../tests/managed/test_mcp.py)
used a local [stdio fixture](../tests/managed/mcp_fixture.py). Only the
allowed arguments produced a receipt and the matching result. The tests
also uploaded the decisions to an isolated API. These exercises cover
print mode, one local tool namespace and simple text files.

### Protect control files

The standard profile registers handlers. Your policy determines their
effect. To veto changes to conventional control files across teams, merge
the following restriction into a version 3 organization baseline. Update
collectors, reviewers and clients first. Use a fresh revision.

```toml
version = 3
revision = "control-files-1"
minimum_mode = "guard"
rules = []

[classes]
"file.control" = "deny"
```

A team can instead choose `review` or `deny` within the organization
baseline. Check the [confirmation settings](guardrails.md) for that team.
In observation, inspect the verdict and the host result separately.

The class checks **Write, Edit and every declared path in a file patch**.
It leaves reads alone. It recognizes whole path components `.git`,
`.claude`, `.codex`, `.kiro`, `.gjallarhorn`, directories under
`.config/git`, `.config/gjallarhorn`, `.local/share/gjallarhorn`,
`etc/gjallarhorn`, `etc/claude-code`, `.github/hooks`, and filenames
`.gitconfig`, `.gitmodules`, `.gitattributes`, `.mcp.json` and
`gjallarhorn.toml`. Comparisons ignore case. A match can include an
ordinary file inside one of these directories.

Test a disposable path such as `/workspace/.config/gjallarhorn/pilot.toml`
and a normal project file. Check for the expected source, rule and
actual file result. Claude Code 2.1.346 with scripted local responses
blocked Write and Edit to a new control file under a team denial and
the isolated server accepted both audit events.

These are lexical checks. Custom locations, links, an unregistered tool
and writes inside a shell program require independent host protection.
Keep the hook registration, installation and policy outside the agent's
write access. A hook cannot protect its own removal.

## What the decision means

Keep the policy verdict, adapter response and observed execution separate.
For example, the same denial can produce two different responses.

| Result | Enforce | Observe | Delegate |
| --- | --- | --- | --- |
| Allow | Continue | Continue | Approve |
| Deny | Block | Continue | Block |
| Review, including no matching rule | Block | Continue | Block |
| Invalid input or engine failure | Block | Continue | Block |
| Missing, invalid or expired policy | Block | Continue on a standalone device, block on a managed one | Block |

For Bash, Approve explicitly asks the host to allow the call. Only select delegate
in a controlled test environment. Identical command strings can have
different effects in different directories and under different environments.

Continue uses exit 0 and may include a host notice. Claude Code still applies its own
permissions. Block means exit 0 with a structured denial, for example

```json
{
  "hookSpecificOutput": {
    "hookEventName": "PreToolUse",
    "permissionDecision": "deny",
    "permissionDecisionReason": "Gjallarhorn: matched rule status (example-id)"
  }
}
```

A deny rule takes precedence. With a configured [reviewer](guardrails.md#confirm-a-live-request)
a person can confirm a review and, where permitted, a denial. Keep evaluation
failures distinct from policy denials.
Only a validated observe configuration can select the Observe column.
If the mode is missing or invalid, block and report a configuration error.

When the process cannot start or times out, only the host can act. Configure
the enforcement hook with `onFailure: "block"` and verify that the installed
host honors it. Test a missing hook executable in an isolated workspace before rollout and again after host upgrades. Gjallarhorn cannot enforce a setting an older host ignores. Keep observation non-blocking on host failures. A disabled
hook or a command launched outside Claude Code is outside this guarantee.

See the [Claude Code hook reference](https://code.claude.com/docs/en/hooks)
for PreToolUse decisions and hook failure handling.

### Who sees an explanation

`advise` lets an unmatched action continue and explains it. An allowed action
produces no message. Where the text appears depends on the host. The table
follows the host documentation as of December 2026. Fixtures cover the output
format. Verify the display on every version you roll out.

| Host | Output for an explained action that continues | Reader |
| --- | --- | --- |
| Claude Code | `systemMessage` | The person at the terminal |
| Codex | [`systemMessage`](https://learn.chatgpt.com/docs/hooks#common-output-fields) | The person, as a warning in the interface or event stream |
| Copilot | [Progress message](https://docs.github.com/en/copilot/reference/hooks-configuration#progress-messages) | The person, in the CLI timeline |
| Kiro | Standard output with exit 0 | The agent. Kiro [adds it to the agent's context](https://kiro.dev/docs/hooks/actions/) and documents no message to the person. |

With Kiro, do not rely on `advise` to inform anyone. Use `guard` with a
reviewer once the host tests pass.

### Hosts that continue after a timeout

Only Claude Code offers `onFailure: "block"`. Copilot documents that a crash or
a nonzero exit of a `preToolUse` command denies the call, but a timeout
**always lets it proceed** to the normal permission flow, even for hooks
deployed by an administrator. Codex documents that a failed `PreToolUse` hook
can let the tool run and makes no promise for a command that times out.
Gjallarhorn cannot change this. A slow model or an unanswered review can therefore end in
execution if the registered timeout is too short. Generate the registration
again with `host-settings` after changing the reviewer or judge timeouts, since
it adds both to the limit. Keep native permission prompts enabled and treat a
request without a receipt as unchecked.

## Configuration and logs

Use an absolute config path in the hook command. Relative policy and audit
paths resolve from that file. Keep the executable, configuration, policy and
audit directory outside the agent's writable workspace. Use an existing
private directory on a local filesystem. Config, policy, audit, sockets and sync state need distinct paths.
The log writer creates a file with
mode 0600 and rejects symlinks, multiple links, other owners and access by
group or others. The log is append-only by convention. A user who controls
the file or the hook can change or remove it.

The standalone config requires three TOML fields, as shown in
[local.toml](../examples/local.toml). See [mode and confirmation semantics](guardrails.md#try-a-decision-offline)
for `observe`, `enforce`, `explain`, `advise`, `guard` and `delegate`. Use a unique revision for each policy change. A policy requires
at least one rule or, in version 3, one class. The [managed pilot](managed-pilot.md) adds a trust table and a signed cache.
An optional [judge table](judge.md#configure-a-local-judge) configures
loopback advice. Every rule has a unique ID, an action and an effect of
`allow`, `deny` or (in v3) `review`. Inputs and policies are limited to 1 MiB, config to 16 KiB.

Outside standalone explain mode, each processed event attempts to write a JSON line with the request ID, time, source,
action kind, mode, revision, rule ID, verdict, reason, response and optional advice. Use opaque
identifiers. Receipts omit the raw event. Denials, reviews and errors add
a fixed action class. Managed incident capture can include the proposed
command inside the encrypted payload. Null revision or rule ID
means unavailable. An invalid configuration has no trusted audit destination.
An audit write failure emits a fixed diagnostic and blocks unless observing.

## Host checks

Use a dedicated synchronous command hook for Bash. The following
illustrates enforcement with trusted absolute paths. Replace both example
paths before testing. No installed settings are changed by the replay.

```json
{
  "hooks": {
    "PreToolUse": [{
      "matcher": "^Bash$",
      "hooks": [{
        "type": "command",
        "command": "/opt/gjallarhorn/bin/gjallarhorn hook --config /etc/gjallarhorn/local.toml",
        "timeout": 5,
        "onFailure": "block"
      }]
    }]
  }
}
```

Use the same failure setting for delegation. For observation omit
`onFailure`. Changing modes requires checking both host and hook settings.

The [probe](../scripts/host_probe.py) exercises the installed CLI in print
mode, with only Bash enabled. Its loopback server returns one fixed tool call
followed by a final message. The tests check a marker file in each new
workspace. The reference run on Claude Code 2.1.346 showed the following.

- Host permission granted and policy denial blocked execution in enforcement.
  The same denial in observe mode left execution to the host.
- With no native allow rule, Continue did not authorize execution in print
  mode. An explicit approval from the delegated hook did.
- An explicit host denial prevented execution before the hook ran, even in
  delegate mode. Such cases leave **no Gjallarhorn event**.
- A missing or timed-out enforcement hook prevented execution. A missing
  observation hook left the host's permission intact.
- Two independently configured Gjallarhorn handlers produced a block
  and an explicit approval for the same action. In both registration
  orders the marker remained absent. The probe checks the two audit logs
  separately. It makes no assumption about completion order.

The 12 cases use a simulated model. They do not cover interactive prompts,
hooks that rewrite the input, other permission modes or other host versions.

## Host adapters

Generate a fragment and review it in an isolated profile. Commands print
JSON and never edit active settings. Use absolute paths to the installed
executable and configuration. Configure the host to trust the reviewed
hook and verify that a known denial leaves a marker file absent.

For Codex save the fragment as `.codex/hooks.json` in a trusted test project, or as
`~/.codex/hooks.json` for all projects. If the file exists, merge the entries. Then start
Codex and trust the hook under `/hooks`. After every change to the fragment trust it
again, until then Codex skips it.

```sh
gjallarhorn claude-settings --config "$work/guard.toml" --tool Bash --tool Read --tool Write --tool Edit --tool MCP
gjallarhorn host-settings --host codex --config "$work/guard.toml"
gjallarhorn host-settings --host copilot --config "$work/guard.toml"
gjallarhorn host-settings --host kiro --config "$work/guard.toml"
```

Linux observations used disposable profiles and scripted loopback model
responses. No remote model quality or latency was measured.

| Host | Evidence | Limits |
|---|---|---|
| [Claude Code](#host-checks) | Bash host matrix, Read, Write, Edit and one MCP namespace | Selected tools only. Edit used a new file. |
| [Codex CLI](https://developers.openai.com/codex/hooks/) 0.177.3 | Bash allow, deny and no match. Patch allow and deny checked against file creation. | The probe explicitly trusted the freshly generated hook for the process. An unreviewed definition was skipped. Verify trust with `/hooks`. MCP has fixture coverage only. On macOS 27.2.1 version 0.178.0 passed the same three Bash cases. Patches were not repeated there. |
| [Copilot CLI](https://docs.github.com/en/copilot/reference/hooks-reference) 1.0.121 | Bash allow, deny and no match checked against file creation | No IDE extension or non-shell coverage. |
| [Kiro CLI](https://kiro.dev/docs/cli/v3/hooks-migration/) 3.11.0 | [Protocol fixtures](kiro-replay.md), a v1 registration fragment and one run on a disposable host in which an allowed command ran and denied commands left no marker | Shell matcher only. Hook failure, competing hooks and other tools untested. Keep out of enforcement until tested. |

The launcher can be disabled or bypassed. Test missing executables,
timeouts, native permissions and competing hooks on every target version.
Inspect both the audit and the actual effect. The host can return success
after a blocked request. Local hooks cannot guarantee interception.

## Replay a host event

Use Linux, macOS or [Windows](windows.md), Python 3.13 or 3.14 and uv. The hook itself uses the standard
library in standalone mode. The following replay does not execute the command in the event or
install a hook. The first command matters where new files are writable for your group.

```sh
chmod -R go-w examples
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

A separate [Kiro replay](kiro-replay.md) checks shell events reconstructed from a
recorded Kiro CLI 3.11.0 event. Kiro host behavior beyond one disposable-host run remains unverified.
