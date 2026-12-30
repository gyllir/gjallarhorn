# Changelog

Use synthetic data in an isolated pilot. Keep native host protections enabled.

## Unreleased

Update the server before the devices, and the devices before you publish a policy
with the new rules. Version 0.5.0a4 and older refuse such a policy. No database
migration is needed.

- A rule can [deny or review file changes by path](docs/policy.md#restrict-a-path-or-an-mcp-tool)
  with `action = { kind = "file.change", path = "migrations" }`. It covers Write, Edit
  and patches.
- A rule can deny or review an MCP tool, or every tool of a server, with any
  arguments. Leave out `arguments`, or `tool` and `arguments`.
- A denied or reviewed change to a system file such as `/etc/hosts` with Write, Edit
  or a patch can be confirmed again and no longer stops the audit upload. Records
  already waiting are sent after the server and the device are updated.

## v0.5.0a4

This release corrects class rules, the gateway and several failure paths. Coming
from v0.5.0a3 it needs no database migration. Update the server before the devices,
because it now accepts the numbered steps that clients already send and the
PowerShell tool of a bound agent.

### Rules and classes

- `file.system` now looks at what a command changes. Reading a system file with a
  redirection, such as `ls /etc 2>/dev/null`, no longer counts. `cp`, `install`,
  `ln`, `rsync`, `sed -i`, `perl -i`, `chmod`, `chown`, `curl -o`, `wget -O` and the
  file tools count when they write to a system path. `/usr/bin`, `/usr/sbin` and
  `/usr/lib` are system paths. **Existing class rules can match more commands.**
- `exec`, `eval`, `builtin` and `xargs` no longer hide the command that follows.
  A denial of `xargs`, `exec` or `eval` itself also applies behind `sudo` and similar.
- A dry run only counts if no option before it can take it as a value.
  `git clean -fdx -e --dry-run` deletes files and is now recognized.
- `network.execute` also covers a download that Python, Node.js, Perl, Ruby or PHP
  runs, and forms such as `bash -c "$(curl ...)"`. Passing a download to a script as
  data stays free.
- `file.secret` recognizes `.git-credentials`, `.pgpass`, `.pypirc` and the sign-in
  files of Claude Code, Codex and the GitHub CLI.
- `gjallarhorn rule` gives every draft its own id. `validate` names a duplicate id
  and accepts a relative path.

### Model review

- The gateway accepts commands with several steps when `semantic_hints` is on.
  Before, it refused them and the device reported a model outage. It also limits the
  size of an analysis.
- Parallel actions wait for each other instead of reporting a model error.
- Backticks no longer discard the explanation, and the answer format asks for the
  length that the check requires.

### Audit and confirmation

- With an audit chain and `receipt_mode`, a confirmed action no longer waits for the
  next refresh. The hook delivers earlier records first and stops after five seconds
  in total. Parallel confirmations no longer disturb each other.
- A full disk no longer leaves an audit chain that cannot be repaired.
- A queue that is busy for a moment is no longer reported as `broken`.
- A lower `audit_queue_bytes` no longer blocks a longer queue for good.
- Input typed before a request is visible no longer answers it.
- The connection limit of five seconds includes the name lookup.
- `restore-settings`, `seal-installation`, `sign-installation` and `judge-stats` say
  why they fail. `Read` accepts `offset = 0`. An agent bound to Claude Code can use
  PowerShell.

## v0.5.0a3

This release helps with writing rules. Coming from v0.5.0a2 it needs no database
migration, and policies, server and devices can be updated in any order.

- `gjallarhorn rule` [drafts a rule](docs/policy.md#draft-a-rule-from-a-command)
  and a test case from a command. It prints them and changes no file.

## v0.5.0a2

This release adds macOS and Windows workstations. Coming from v0.5.0a1 it needs
no database migration. Update the server before Windows devices, because older
servers reject events from the PowerShell tool.

- Dependencies are updated, including FastAPI, Uvicorn and tree-sitter 0.27.
  Builds are tested with uv 0.14.0.
- [macOS](docs/install.md#on-macos) works for a trial, standalone or as a managed
  device. Common macOS administration commands map to existing classes, so
  existing class rules can now match them. System paths are recognized
  regardless of case and below `/private`.
- [Windows](docs/windows.md) works for a trial with Claude Code and Codex CLI,
  standalone or as a managed device. PowerShell commands are read with the parser
  of the system, and Windows commands map to existing classes. Before, the
  command stopped there with an import error and code 1, after which an agent
  host can continue with the action. Do not use earlier versions on Windows.
- A hook that runs exactly while a sync replaces the policy no longer blocks
  with `invalid_policy`. It reads both files again.
- Class rules now also recognize Windows commands such as `cmd /c rd /s` in
  Bash.

## v0.5.0a1

This release changes confirmation defaults and needs a database migration.
Read the [upgrade guide](docs/upgrade.md) before updating a managed service.

### Confirmation and model review

- With a configured judge, actions without a rule need two steps in guard and
  enforce after a high-risk rating, or when no reliable assessment is
  available. All others need one step, including commands that cannot be fully
  parsed. Set `escalate = false` in `[judge]` to always ask for one step, or
  `judge_outage = "review"` to ask for one step without an assessment.
- The terminal shows how certain the model is, and says when no usable
  assessment is available. Answers below 70 percent are shown as uncertain and
  never recommend continuing. The percentage is not stored in the audit log.
- An exception to a denied class uses the factor in `[confirmation] deny` of
  the organization baseline. Without that setting FIDO2 stays required. A team
  cannot lower it. Review baselines that set `deny = "standard"` or
  `deny = "mfa"` before updating, because their exceptions no longer require
  FIDO2.
- Ollama requests turn off the reasoning phase. Reasoning models previously
  used up the answer limit and never returned an assessment.
- Claude models on Anthropic and Bedrock support `effort`, and thinking blocks
  are accepted.

### Optional shell parser

- `shell_check` accepts `tree-sitter-bash` or `external`. An external parser
  listens on the device socket `shell_parser_socket`.
- A parser only adds denials for commands it finds. It no longer blocks every
  command that the built-in check cannot fully parse. To keep that strict
  behavior, set `unclassified = "block"` under `[exceptions]`. A required parser
  that does not answer still blocks every shell command and is reported as
  `shell_parser_unavailable`.

### Workstations

- [A solo example](docs/install.md) runs without a server. `validate` names settings
  that have no effect or leave actions without an answer.
- Claude Code background commands are checked like foreground commands.
  Rejected options are named in the denial.
- Codex and Copilot show advice to the person. Allowed actions no longer
  produce a message.
- More operator commands map to existing classes, so existing class rules can
  now match them. Listing with `find`, `kill -0` and `--exclude` of a secret no
  longer match.
- Commands that are not fully parsed report the most specific recognized class.
- `control repair-audit` previews and, with `--apply`, repairs audit appends
  interrupted before the chain head. Each interruption stays visible.
- Client errors distinguish a wrong clock, a changed profile and a changed path.

### Documentation

- The guides are sorted by task. Start at the [index](docs/README.md). The new
  [reference](docs/reference.md) lists all settings, action classes and reason
  codes. `guardrails`, `policy-v2`, `managed-pilot` and `next-release` were
  split or renamed.
- The package guide explains how to create an SBOM for the optional
  `shell-check` extra. The three packaged SBOMs do not cover it.

### Central service

- Schema 38 is required.
- Late confirmations that a newer organization policy no longer accepts are
  archived with `superseded_by` and no longer stop the queue. Live approvals
  still need the newest policy. The same applies to queued high-risk approvals
  from earlier clients that lack the review factor. Update older clients to
  drain queued receipt-bound approvals.
- Admin and reader views show the UTC day of the last report. `expires_at` was
  removed from device and rollout responses. Decision lookups are logged with
  the credential name.
- Audit exports accept closed UTC hours. Start daily exports at least 15
  minutes after midnight UTC.
- `control integrity` exits 2 if a device is `changed`, `broken`, `rollback` or
  `mismatch`. Update copies of the SIEM script so that they still forward the
  snapshot.
- Timeouts count toward team failover for clients with a limit of 10,000 ms or
  more. An overlapping judge request returns HTTP 503. HTTP 429 on this route
  means an exhausted budget, which devices record as `budget`.
- `control lifecycle --minimum-people` raises the reporting minimum.
  `switch-database-login` supports a new password for the same login.

## v0.4.0a7

- Unclassified shell commands are reviewed like unmatched actions. A
  configured judge explains them and a person decides. Previously they were
  denied without asking the judge. In advise mode they now continue with the
  explanation. To keep the denial, upload pending events and update clients
  first. Then set `unclassified = "block"` under `[exceptions]`, only with
  advise, guard or enforce clients. With this setting v0.4.0a6 clients in
  observe or advise mode and v0.4.0a7 clients in observe mode block every
  action.
- Team and personal denials and team classes now apply to recognized parts of
  an unclassified command. Newlines, background jobs, shell keywords,
  redirections, groups and substitutions separate steps for this check. It
  stays a bounded lexical check. Commands inside quoted arguments or
  variables can still escape a denial and then need review.
- The default review limit for version 3 policies is 4096 characters, up from
  256. To keep the previous limit, set `max_command_chars = 256` in the
  organization baseline or team policy before updating clients.
- The example guard policy reviews `shell.dynamic` instead of denying it.
  Substitutions and here-documents reach the judge. In advise mode they
  continue. The stricter protected workspace example keeps the denial.

Schema 37, integration contract v2 and the class names are unchanged. No
migration or new grants are needed from v0.4.0a6. Update the central service
and reviewers before clients, because older versions reject the new audit
events. To return to the previous decisions, upload pending events first and
reinstall the v0.4.0a6 client.

## v0.4.0a6

- Redirecting to `/dev/null`, `/dev/stdout`, `/dev/stderr` or `/dev/tty` no
  longer matches `file.system`. An organization veto on that class stopped
  commands such as `ls 2>/dev/null`. Unsupported syntax still blocks in a
  structured team policy.
- Existing classes cover more operations. Rehearse affected decisions
  before rollout. An explicit allow for one of these commands now yields
  to a class rule.

| Class | Added coverage |
| --- | --- |
| `git.discard` | `checkout` and `restore` on paths, forced `checkout` and `switch`, `stash drop`, `stash clear`, `worktree remove --force` |
| `git.delete_ref` | `filter-branch`, `filter-repo`, `reflog expire`, `reflog delete`, `gc --prune=now` |
| `cloud.delete` | `aws s3 rm`, `rb` and `sync --delete` |
| `database.drop` | Prisma and Supabase resets, Alembic downgrades, `DROP` through MariaDB, DuckDB and ClickHouse clients |
| `file.remove` | `rsync --delete`, `shred` |
| `file.system` | Recursive removal of `/home/NAME`, `/Users` or `/Users/NAME` |

- `git checkout NAME` stays unmatched because it can select a branch or
  a file. Windows shell commands and programs quoted inside another shell
  have no specific class. They still need review or block in guard mode.
- Regression tests replay [published incident commands](tests/test_incidents.py)
  from gstack as data. They describe coverage and cannot establish accuracy.

Schema 37, integration contract v2 and the class names are unchanged. No
migration or new grants are needed from v0.4.0a5. Update the central service
first, then clients to apply the changed decisions. To return to the previous decisions, reinstall the
v0.4.0a5 client.

## v0.4.0a5

- Managed installations now default to separate operations and reporting
  services. Use a login pair and a dedicated endpoint per team, including
  on small installations. Reapply [database grants](docs/database-roles.md#separate-the-database-roles)
  before starting the services. Standalone installations need no database.
- Conflicting roles are checked across teams. Independent reviewers can
  approve another team's model proposal. Introduce new model canary devices
  from their own team. Use separate approvals for devices in different teams.
- [Integration contract v2](docs/integration.md) covers the previous complete
  UTC day. Team reports suppress small groups. Use a responder credential
  and a request ID for individual investigations.
- The gateway enforces exact limits internally. Model operators see
  monthly warning bands and a projected band. Organizations can delegate
  temporary budget approvals through signed group membership.
- Organizations can provision credentials and a signed registration plan
  for [activation at login](docs/organization-rollout.md#apply-the-registration-plan-on-login).
  Use a team-scoped integrity credential for endpoint collection.
  Sync devices with additional teams to refresh their rollout status.
- The installer can verify [release attestations offline](docs/packages.md).

## v0.4.0a4

- New Claude Code pilots can select [standard coverage](docs/action-contract.md#file-and-mcp-tools)
  for Bash, Write and Edit. Existing registrations and commands with no
  selection keep Bash only. Regenerate and approve a new registration
  to expand coverage. Recheck any signed installation manifest.
- Use `file.control` for direct changes to conventional control files.
  Use `code.indirect` to restrict programs that may load other code.
  Neither restriction is active by default. Allow-rule previews flag
  indirect execution. Keep native permissions and endpoint controls.
- The catalog recognizes abbreviated long options for selected Git and
  system tools. Matching can overestimate risk for a filename or option
  value that resembles a switch. Check your rollout preview.
- With judge escalation enabled, a class review alone no longer displaces
  escalation for an unmatched action. Rehearse judge outages and required
  judge settings before deployment.

Schema 34 is unchanged. Upgrade the central service and reviewers first,
then clients. Older readers may reject new audit categories. Use a staged
minimum client version before publishing policies with new classes.

## v0.4.0a3

- Restrictive action classes recognize additional tool-specific option
  forms and aliases. The catalog remains a bounded lexical check.
- Personal v1 denials inherit structured shell matching from v2/v3 team
  and organization policies. Rehearse affected decisions before rollout.
- The [Kiro adapter](docs/kiro-replay.md) accepts validated shell metadata
  from Kiro CLI 3.11.0. Coverage includes one Linux trial. Test failure handling and competing hooks before enforcement.
- Regression tests use reconstructed events from Kiro CLI 3.11.0 and
  Claude Code 2.1.345. The Claude decoder is unchanged.

Schema 34 is unchanged from both earlier 0.4 alphas. Update clients as
well as the central service to apply the local policy changes.

## v0.4.0a2

- When a second shell parser is mandatory, unclassified actions stay
  blocked even if the parsers agree. Check client modes in rollout previews.
- The [setup skill](skills/README.md) includes operations and local
  diagnostics. The [enterprise guide](docs/organization-rollout.md#start-a-restricted-enterprise-pilot)
  walks through specialist access, enrollment and personal approvals.
- Standalone observation warns when policy evaluation fails. The host
  still controls execution. See [endpoint responsibilities](README.md#security-boundaries-and-shared-responsibility).

Schema 34 is unchanged. For a v0.4.0a1 installation, back up state,
upgrade the service and a pilot client, check the installed skill and
rehearse a policy sync, review and audit upload before wider rollout.
No schema migration is required from v0.4.0a1.

## v0.4.0a1

- The hook and central intake check required confirmation factors. Terminal
  review codes appear alongside the input. A confirmation records a decision.
  Establish execution separately with host evidence.
- Signed policy controls escalation during judge outages. Operators can cap
  daily device spending and require an isolated Tree-sitter Bash syntax check.
- Reports suppress small groups before aggregation. Operators can configure
  retention and token lifetimes and limit the number of archived decisions.
- Clients need a pinned endpoint or an explicit URL. Deploy the central
  service and sync the client before activating hooks.
