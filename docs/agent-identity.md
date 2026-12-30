# Register a managed agent

Give each automation or interactive agent its own device credential, policy
cache, configuration, audit stream and protected execution environment.
[Upgrade](upgrade.md) the server, [database grants](database-roles.md) and clients first.
Use the [registration example](../examples/agent.toml) with the operator
database connection.

```sh
gjallarhorn control enroll --org pilot --team Platform --kind device \
  --name reviewer-42 --agent-file examples/agent.toml --output reviewer-42.token
```

Use the registered name as the managed device ID and follow the
[device deployment guide](devices.md). Use guard or enforce mode.
A registered agent receives its scope inside the signed assignment.
In the console, open **Devices** and click the device name. Historical
decision traces include the registration. Ordinary devices remain unchanged.

- `host` selects codex, copilot, claude_code, kiro or action_json. Claude
  tool-specific adapters share the claude_code registration.
- `kinds` is the maximum set of tool types. Choose among shell.exec,
  file.read, file.write, file.edit, file.patch, mcp.call and http.request.
  Adapter coverage varies. An empty set is invalid. The policy still
  evaluates each in-scope action. A wrong adapter or out-of-scope tool
  produces a binding `agent_scope` denial with no reviewer override.
- `repository`, `model` and `task` are operator-declared identifiers. Use
  short non-sensitive labels. These fields cannot attest the running
  model, check a repository path or validate task intent.
- Optional `parent` must name an active registered agent in the same team
  and repository. Child tool types must be a subset of the parent's.
  Only an operator can register a child. Rotation preserves identity.
  To change a registration, enroll a new device.

### Pin the expected registration

For a registered agent copy the same registration fields into a
`[managed.agent]` table in the protected device configuration. Preserve
the order of `kinds`. A pin rejects missing or changed registrations,
including those in an otherwise valid signed assignment after recovery.
The configuration also rejects observation or delegation before loading
the snapshot. Keep the device ID, pin, cache and credentials under the
same deployment controls.

```toml
[managed.agent]
host = "codex"
model = "review-model"
repository = "checkout"
task = "review-42"
kinds = ["file.read", "file.patch"]
```

**Revocation cascades.** Revoking a registered parent also deactivates all
registered descendants for future API calls. Previously issued offline
snapshots can remain usable for up to one hour. Stop affected workloads
and remove credentials for immediate containment.

Tool restrictions cover events delivered to the hook. For instance, a
shell can access files independently of a file tool. Isolate repositories,
credentials and processes with host controls. Protect the hook configuration,
especially against replacement with an unregistered device. One device
credential establishes who submitted a receipt. It cannot prove who
initiated an operation or that an allowed operation ran.
