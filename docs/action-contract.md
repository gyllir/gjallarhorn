# Action contract for the first local pilot

**Status** — Proposal. The first implementation covers Claude Code's synchronous
`PreToolUse` hook for `Bash`. It evaluates one proposed action at a time.

## What crosses the adapter boundary

The adapter reads the host event, creates a request ID and passes a typed action
to the local engine. This example shows the internal request for the pilot.

```json
{
  "request_id": "pilot-001",
  "source": "claude_code",
  "action": {
    "kind": "shell.exec",
    "shell": "bash",
    "command": "git status"
  }
}
```

The adapter expects `hook_event_name=PreToolUse`, `tool_name=Bash` and a
nonblank string at `tool_input.command`. Keep the command intact. The pilot
matches the entire string and never executes it inside the adapter. A command
with extra shell syntax cannot inherit the rule for a shorter command.

The hook registration selects Bash. Other tools stay outside the pilot.
If an unexpected payload reaches that dedicated handler, treat it as an
input error. File edits and MCP calls will need their own typed payloads.

Load the mode and policy from trusted local configuration. In the managed
pilot, take the team and client identity from the authenticated assignment.
Ignore any claimed identity, policy, mode or verdict in the host event.

## What the decision means

Keep the policy verdict, adapter response and observed execution separate.
For example, the same denial can produce two different responses.

| Policy or evaluation result | Enforce | Observe |
| --- | --- | --- |
| Allow | Continue | Continue |
| Deny | Block | Continue |
| Review required, including no matching rule | Block | Continue |
| Invalid input, missing policy or engine failure | Block | Continue |

Continue means exit 0 with no output. Claude Code still applies its own
permissions. Block means exit 0 with a structured denial, for example

```json
{
  "hookSpecificOutput": {
    "hookEventName": "PreToolUse",
    "permissionDecision": "deny",
    "permissionDecisionReason": "Gjallarhorn blocked this action under rule B1-01."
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

## First acceptance checks

1. Replay a sanitized Bash event for `git status` against two local policy
   fixtures. Exercise every row of the table in both modes. Include malformed
   JSON, a missing command, a compound command and an invalid mode.
2. Record request ID, rule and policy revision when available, mode, verdict
   or error code, and adapter response. Keep raw input and command text out
   of audit events. A host failure may leave only host diagnostics.
3. In an isolated host session, verify that a native denial still prevents
   execution after Continue. Test missing and timed-out hooks independently.
   Record the host version. A replay alone cannot establish this behavior.
4. Reuse these fixtures in the [two-team pilot](two-team-pilot.md) once
   distribution is available.
