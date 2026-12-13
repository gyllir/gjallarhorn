# Action contract for the first local pilot

**Status** — Local pilot. The first implementation covers Claude Code's synchronous
`PreToolUse` hook for `Bash`. It evaluates one proposed action at a time.

## What crosses the adapter boundary

The adapter reads the host event, creates a request ID and passes a typed action
to the local engine. The following is a conceptual view of the request. The Python engine receives only the Bash action. The adapter retains the other fields for audit.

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
nonblank string at `tool_input.command`. Only foreground calls are supported.
Optional fields are a description string, a positive integer timeout and
`run_in_background = false`. Unknown tool options produce an input error.
Keep the command intact. Unversioned policies match the entire string.
[Policy v2](policy-v2.md) recognizes literal argument lists and chains.
The adapter forwards the optional top-level `cwd` and never executes the input. A command
with extra shell syntax cannot inherit the rule for a shorter command.

The hook registration selects Bash. Other tools stay outside this registration.
If an unexpected payload reaches that dedicated handler, treat it as an
input error. The [JSON adapter](policy-v2.md) accepts separate typed payloads
for file operations, HTTP requests and MCP calls.

Load the mode and policy from trusted local configuration. In the managed
pilot, take the team and client identity from the authenticated assignment.
Ignore any claimed identity, policy, mode or verdict in the host event.

## What the decision means

Keep the policy verdict, adapter response and observed execution separate.
For example, the same denial can produce two different responses.

| Result | Enforce | Observe | Delegate |
| --- | --- | --- | --- |
| Allow | Continue | Continue | Approve |
| Deny | Block | Continue | Block |
| Review, including no matching rule | Block | Continue | Block |
| Invalid input, missing policy or engine failure | Block | Continue | Block |

Approve explicitly asks the host to allow the call. Only select delegate
in a controlled test environment. Identical command strings can have
different effects in different directories and under different environments.

Continue means exit 0 with no output. Claude Code still applies its own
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

In the pilot, a deny rule takes precedence. Human approval for review cases
is a future decision. Keep evaluation failures distinct from policy denials.
Only a validated observe configuration can select the Observe column.
If the mode is missing or invalid, block and report a configuration error.

When the process cannot start or times out, only the host can act. Configure
the enforcement hook with `onFailure: "block"` and verify that the installed
host honors it. Keep observation non-blocking on host failures. A disabled
hook or a command launched outside Claude Code is outside this guarantee.

See the [Claude Code hook reference](https://code.claude.com/docs/en/hooks)
for PreToolUse decisions and hook failure handling.

## Configuration and logs

Use an absolute config path in the hook command. Relative policy and audit
paths resolve from that file. Keep the executable, configuration, policy and
audit directory outside the agent's writable workspace. Use an existing
private directory on a local filesystem. Config, policy, audit and sync state need distinct paths.
The log writer creates a file with
mode 0600 and rejects symlinks, multiple links, other owners and access by
group or others. The log is append-only by convention. A user who controls
the file or the hook can change or remove it.

The standalone config requires three TOML fields, as shown in
[local.toml](../examples/local.toml). The mode is one of `enforce`, `observe`
or `delegate`. Use a unique revision for each policy change. A policy requires
at least one rule. The [managed pilot](managed-pilot.md) adds a trust table and a signed cache.
An optional [judge table](policy-v2.md#optional-advisory-judge) configures
loopback advice. Every rule has a unique ID, an action and an effect of
`allow` or `deny`. Inputs and policies are limited to 1 MiB, config to 16 KiB.

Each processed event produces a JSON line with the request ID, time, source,
action kind, mode, revision, rule ID, verdict, reason, response and optional advice. Use opaque
identifiers. The command and raw event are excluded. Null revision or rule ID
means unavailable. An invalid configuration has no trusted audit destination.
An audit write failure emits a fixed diagnostic and blocks unless observing.

## Host checks

Use a synchronous command hook matched on `^Bash$` only. The following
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
