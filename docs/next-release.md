# Gjallarhorn v0.4.0a7 — Judge review for unclassified commands

Use synthetic data in an isolated pilot. Keep native host protections enabled.

## Changes since v0.4.0a6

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

## Changes in v0.4.0a6 since v0.4.0a5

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
- Regression tests replay [published incident commands](../tests/test_incidents.py)
  from gstack as data. They describe coverage and cannot establish accuracy.

Schema 37, integration contract v2 and the class names are unchanged. No
migration or new grants are needed from v0.4.0a5. Update the central service
first, then clients to apply the changed decisions. To return to the previous decisions, reinstall the
v0.4.0a5 client.

## Changes in v0.4.0a5 since v0.4.0a4

- Managed installations now default to separate operations and reporting
  services. Use a login pair and a dedicated endpoint per team, including
  on small installations. Reapply [database grants](managed-pilot.md#separate-the-database-roles)
  before starting the services. Standalone installations need no database.
- Conflicting roles are checked across teams. Independent reviewers can
  approve another team's model proposal. Introduce new model canary devices
  from their own team. Use separate approvals for devices in different teams.
- [Integration contract v2](integration.md) covers the previous complete
  UTC day. Team reports suppress small groups. Use a responder credential
  and a request ID for individual investigations.
- The gateway enforces exact limits internally. Model operators see
  monthly warning bands and a projected band. Organizations can delegate
  temporary budget approvals through signed group membership.
- Organizations can provision credentials and a signed registration plan
  for [activation at login](organization-rollout.md#apply-the-registration-plan-on-login).
  Use a team-scoped integrity credential for endpoint collection.
  Sync devices with additional teams to refresh their rollout status.
- The installer can verify [release attestations offline](packages.md).

## Changes in v0.4.0a4 since v0.4.0a3

- New Claude Code pilots can select [standard coverage](action-contract.md#file-and-mcp-tools)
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

## Changes in v0.4.0a3 since v0.4.0a2

- Restrictive action classes recognize additional tool-specific option
  forms and aliases. The catalog remains a bounded lexical check.
- Personal v1 denials inherit structured shell matching from v2/v3 team
  and organization policies. Rehearse affected decisions before rollout.
- The [Kiro adapter](kiro-replay.md) accepts validated shell metadata
  from Kiro CLI 3.11.0. Coverage includes one Linux trial. Test failure handling and competing hooks before enforcement.
- Regression tests use reconstructed events from Kiro CLI 3.11.0 and
  Claude Code 2.1.345. The Claude decoder is unchanged.

Schema 34 is unchanged from both earlier 0.4 alphas. Update clients as
well as the central service to apply the local policy changes.

## Changes in v0.4.0a2 since v0.4.0a1

- When a second shell parser is mandatory, unclassified actions stay
  blocked even if the parsers agree. Check client modes in rollout previews.
- The [setup skill](../skills/README.md) includes operations and local
  diagnostics. The [enterprise guide](organization-rollout.md#start-a-restricted-enterprise-pilot)
  walks through specialist access, enrollment and personal approvals.
- Standalone observation warns when policy evaluation fails. The host
  still controls execution. See [endpoint responsibilities](../README.md#security-boundaries-and-shared-responsibility).

Schema 34 is unchanged. For a v0.4.0a1 installation, back up state,
upgrade the service and a pilot client, check the installed skill and
rehearse a policy sync, review and audit upload before wider rollout.
No schema migration is required from v0.4.0a1.

## Changes in v0.4.0a1 since v0.3.0a1

- The hook and central intake check required confirmation factors. Terminal
  review codes appear alongside the input. A confirmation records a decision.
  Establish execution separately with host evidence.
- Signed policy controls escalation during judge outages. Operators can cap
  daily device spending and require an isolated Tree-sitter Bash syntax check.
- Reports suppress small groups before aggregation. Operators can configure
  retention and token lifetimes and limit the number of archived decisions.
- Clients need a pinned endpoint or an explicit URL. Deploy the central
  service and sync the client before activating hooks.

## Upgrade order from schema 20, 31 or 34

1. Rehearse on an isolated restore. Record signer fingerprints, pending
   uploads, effective grants, revocations and holds. Drain queues before
   changing reviewer keys. Check reviewer keys and count decision archives
   per team. At 10,000 archives the default limit rejects new deposits
   with HTTP 409. Adjust capacity before restarting writers.
   Retain the old binaries and a verified backup.
2. Finish or abort active trials. Stop all API replicas and writers. Follow [recovery](recovery.md#upgrade-an-existing-pilot)
   as the migration owner to reach schema 37. Reapply the runtime grants
   for each team pair and retire the shared operations login.
   Check a denied cross-team read. Never grant the
   API ownership to fix missing permissions.
3. Start both central services. Verify TLS, readiness and an authenticated
   request. Enroll a pilot device and sync before generating hooks using
   the [workstation instructions](install.md). Verify both decisions and
   receipt delivery. Stage the minimum version last. Older clients without
   a version header can lose access to assignment updates.
4. On failure stop new writes, preserve post-backup records separately,
   restore the matching database and binaries and reconcile decisions,
   holds and revocations before resuming. Never edit schema history.

## Acceptance matrix

| Boundary | Reproducible check | Outstanding evidence |
| --- | --- | --- |
| Upgrade | [Tagged source to schema 37](recovery.md), repeat migration and restore | Site backup custody and recovery objectives |
| Enrollment | [Browser and overlapping teams](performance.md), membership revocation | Target directory, endpoint distribution and device retirement |
| Human exception | [Signed fixtures](../tests/test_stepup.py) and [outage through intake](../tests/managed/test_guardrails.py) | Physical authenticator or fresh claims from the intended issuer |
| Incident handling | [Two custodians](../tests/managed/test_incident.py), [separate database grants](../tests/managed/test_database.py) | Operator separation, case policy and retention approval |
| Monitoring | [Wazuh exercise](../scripts/check-wazuh.sh) and TLS test receiver for Splunk | Customer correlation, alert routing and production receiver |
| Load | [Measured workload](performance.md) | Representative hardware, concurrency and model spend |
| Distribution | [Package verification](packages.md) and three installation profiles | Authorized release, signature and offline verification |

Keep the pilot restricted until the applicable gates have evidence.
For every exception retain what was presented, the required factor and
the decision under the configured retention policy. Establish execution
separately using host evidence.

## Release gates after v0.3.0a1

The published v0.3.0a1 tag is lightweight. Treat that release as mutable.
Do not replace an existing public tag to add a signature. Before the next
publication record the reviewed commit, verify a signed annotated tag
against an authorized release key and check that it resolves to that exact
commit. Enable release immutability before publishing. Attach all required
artifacts to the draft first. After verifying and pushing the signed tag,
run `gh workflow run package.yml --ref v0.4.0a7`. Verify the resulting
[package and attestation](packages.md#verify-and-install) against the tag
and reviewed commit before attaching the ZIP to the draft. Verify the manifest attestation and downloaded
assets independently after publication. If any gate is unavailable, keep the
candidate private and document the outstanding step.

This alpha requires schema 37. Rehearse the upgrade with
writers stopped, verify organization lifecycle settings and restrict
archive capacity before enrolling additional devices. Check the client
installation for the optional shell parser before requiring it in policy.
A client without a working parser blocks every shell command outside
observation. [Check affected devices first](guardrails.md#connect-a-shell-parser).
