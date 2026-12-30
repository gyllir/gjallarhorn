# Investigate an attempt and improve a policy

Suppose a team allows `git status --short`. An agent asks for `git status -s`.
If no rule covers that spelling, the result is `review` with reason
`no_match`. A responder can follow the request ID for that single attempt.
A policy maintainer can see whether the same gap keeps appearing across
devices without seeing the request ID.

## What gets recorded

The table assumes no reviewer. See [guardrails](guardrails.md) for
confirmation and error handling. Except in standalone explain mode,
every call reaching the hook with a valid configuration attempts one local write. Repeating an action gets a new request ID. Retrying delivery uses
the original ID. Managed clients upload separately with `control refresh`.

| Verdict | Example | Observe | Enforce or delegate | Extra audit fields |
| --- | --- | --- | --- | --- |
| `allow` | Exact allow | Continue | Continue or explicitly approve in delegate | None |
| `review` | No matching rule | Continue | Block | Class and optional sealed details |
| `deny` | Team or organization denial | Continue | Block | Class and optional sealed details |
| `error` | Invalid input or policy | Continue. A managed device without a valid assignment blocks. | Block | Class if available, otherwise `unparsed`, and optional sealed details |

The hook records the response it requests. Check host logs to establish
whether anything ran. A disabled hook, an earlier native denial or invalid
configuration can leave no record. If the audit write fails, enforcement
and delegation block. Observation can continue without a receipt. Monitor
`audit_unavailable`, pending bytes and refresh failures. [Reconcile a
local sample with receipts](audit-data.md#reconcile-a-device-sample-offline) to check delivery.

**Upgrade the server and all receipt readers first.** Older strict readers
can reject new optional event fields. An old API replica could
expose them in team views. Existing events remain readable. The local queue,
database, operator exports and backups are restricted records. Team event
lists, searches, traces and dashboards omit incident, action class, chain and confirmation fields. Team members
with audit access can still see device IDs, timestamps, rules and outcomes.
A rule or class can identify a particular command.

## Give the central policy team a report

On the operator host, install the `server` extra and set
`GJALLARHORN_DATABASE_URL` using a separate read-only login. As the owner,
apply the [operator read grants](../examples/operator-read-grants.sql) once:

```sh
psql -X -v learning_role=gj_learning -f examples/operator-read-grants.sql
```

They cover `organizations`, `audit_events`, `report_subjects` and
`report_thresholds` including the row policies needed after the service
split. Keep that login with the operator. It can read individual records
across organizations.
Share only the reviewed JSON report with maintainers.

```sh
gjallarhorn control policy-learning --org pilot
```

For example, five distinct people could produce this result.

```json
{
  "minimum_people_per_group": 5,
  "groups": [
    {"action_class": "git.status.s", "verdict": "review", "response": "block", "attempts": 17}
  ]
}
```

The report counts attempts received during the previous complete UTC day for each
combination of [fixed action class](../src/gjallarhorn/action_class.py),
verdict and response. Older rows without a class and retired rows drop
out. A class like `git.status.other` groups multiple spellings. Unrecognized
programs share `shell.other`. In a chain, a leading Git inspection gives way
to a specific effect such as `git.clean`. No argument values enter the report.

A command with incomplete syntax or an unknown wrapper option reports the most specific class found in
any recognized step, for example `infra.destroy` for `terraform destroy` on a
second line. Without one it stays `shell.unsupported` or `shell.dynamic`. It
never reports a literal bucket such as `git.status.plain`, so no allow rule is
derived from it. Restart a running reviewer together with the client update.
The reviewer recomputes the class and refuses a request that differs.

Each group needs at least five distinct people. The daily and weekly exports
separate teams reaching five people from the remaining pooled teams for
each UTC day. Each class, verdict, response, confirmation outcome and
reason in each partition must reach the configured minimum independently.
This prevents a small remainder from appearing by subtraction. Raising
the minimum keeps the partition boundaries. Hidden votes prevent proposals.

Provision a private
random 32-byte value per person in your identity system. Use the same
value for all their devices and memberships in this organization. Supply
a private file containing its 64 hexadecimal digits to
`control enroll --subject-file "$reference"` for each personal device.
Never use a name, email, employee number or guessable hash. The service
stores an organization-scoped digest. Reports exclude unmapped devices.
Keep shared accounts unbound. The provisioning authority is responsible
for uniqueness and for keeping the mapping outside the platform team.

An operator can raise the minimum with the owner connection. For example,
to require ten people in the pilot organization:

```sh
gjallarhorn control lifecycle --org pilot --minimum-people 10
```

The command and the database refuse values below five. Without the option it
shows the current minimum.

The minimum applies to learning reports and proposed drafts. Restricted
operational receipt views are separate. A person using several devices
counts once toward the minimum. Attempts can still include repeated
actions. This reduces exposure of rare attempts. Comparing successive
reports may reveal changes. Subtracting daily counts from a 30-day total
can expose a day that was hidden because one person was active. Publish one
reporting period per audience. Restrict circulation and cadence.

For the example above, reproduce the request with synthetic inputs. Include
nearby actions that must remain blocked. Have another reviewer label the
cases, [compare the proposed revision](policy.md#preview-a-policy-change)
and [stage it](canary.md). A high count can indicate a retry loop. A
`continue` response in observation tells you nothing about whether the
host approved the action. Counts never change policy.

### Generate candidates

```sh
gjallarhorn control policy-learning --org pilot --suggest
```

The operator gets a proposal only for unanimous explicit signed responses
from at least five distinct people during the previous UTC day.
Declines and confirmations count. Timeouts, observation, model scores and
personal denials do not vote. A class rule uses the matching class as
its grouping key. Both the underlying reporting groups and each final
proposal must independently meet the configured minimum of distinct people.
A known literal can nominate an argv rule. A broad
class can nominate a restriction or request more examples. No class can
nominate a blanket allow. One person may own multiple devices. Pin
reviewer keys in the organization baseline and check provenance.

Treat each proposal as a hypothesis. Scope it to the correct directory,
add independent positive and negative labels and pass it through
`control plan`, peer review and a canary. Approval counts never sign,
publish or automatically apply a revision.

### Draft a directory-scoped example

When the suggestions include a unanimously confirmed literal, use a
specific trusted checkout to prepare a rule and four example cases.

```sh
gjallarhorn control policy-learning --org pilot --scope-example git.status.s /workspace
```

The operator chooses the directory. Retained votes contain no working
directory and do not establish that the same action is safe in that
location. The JSON draft proposes one exact allow. Its example labels
expect review for missing directory information, a nested directory and
a compound action. The command rejects Unix and Windows drive roots, relative
directories, unknown literals and candidates without unanimous support.
It never changes a policy.

Review each label independently. Preserve stronger existing restrictions.
Merge the rule into a new revision of the intended team's TOML, using
the [scoped example](../examples/protected-workspace.toml) and
[typed cases](../examples/protected-cases.toml) for syntax. Check the
plan with the organization baseline in place. Require another team admin
to review the proposal. A change to one team leaves other teams on their
own revisions.

## Enable incident evidence on managed devices

Default receipts identify an enrollment. Use opaque IDs and keep a separate
encrypted register of enrollment, OS account, owner and validity period
under incident response control. Shared accounts weaken attribution.

Enable capture only after deciding who can authorize a case, how long to
retain each copy and how to handle secrets in commands. Two independent
custodians each run the following on their own trusted machine with the
`managed` or `server` extra, in separate private directories outside the
repository. Keep private keys off endpoints and the API server.

```sh
umask 077
gjallarhorn control incident-keygen --key custodian.key
```

Each sends only the printed public key over an authenticated channel.
Append the two verified values to [device.toml](organization-rollout.md#prepare-a-device).

```toml
[incident]
first = "<first custodian's 64 hex characters>"
second = "<second custodian's 64 hex characters>"
```

The client seals a padded payload in two [HPKE](https://cryptography.io/en/latest/hazmat/primitives/hpke/)
layers, binding both to the event metadata. Allow about 2.2 KiB extra
per sealed receipt when sizing the queue. The payload includes the hook
process's real Unix UID and the parsed action. Shell commands and working
directories, paths and URLs may contain sensitive data. File writes carry
a digest of the proposed content. MCP argument values become a digest.
Oversized details become a SHA-256 digest and unparsed input has no action.
If sealing fails the receipt says `incident: unavailable` and the hook
reports `incident_unavailable` without changing the decision.

## Open one case

Record the reason and authorization in a restricted incident ticket.
Retrieve the [request ID and scope](audit-data.md#trace-one-decision) and verify them
against the ticket. In the following example both custodians use their
own private directory, key and access log. Set `request_id` to the actual UUID.

1. The first custodian uses the `server` extra with read access to
   `audit_events` via `GJALLARHORN_DATABASE_URL`. Transfer the resulting
   file over an authenticated, confidential channel to the second custodian.

   ```sh
   gjallarhorn control incident-release --org pilot --team B --device workstation \
     --request-id "$request_id" --case INC-123 --key custodian.key \
     --access-log access.jsonl --output handoff.json
   ```

2. The second custodian independently checks the ticket, event scope and
   request ID. Save the handoff as a private file (mode 0600) and open it
   offline. Keep the output inside the case workspace.

   ```sh
   gjallarhorn control incident-open --input handoff.json --case INC-123 \
     --key custodian.key --access-log access.jsonl --output evidence.json
   ```

Each CLI stage records the ticket reference, request ID, metadata digest,
time, local UID and custodian public key before writing its output.
Preserve both logs independently. Local logs are mutable. The ticket
reference relies on the handoff channel. Two keys require separate
organizational custody to enforce two-person access. Protect and retire
handoffs, case files, keys and backups separately from database retention.

Correlate the reported UID with the enrollment register at the event time
and independent endpoint evidence. Device credentials authenticate uploads.
Anyone with the public keys can encrypt a claim. A compromised device can
misreport or omit an attempt. The record alone cannot prove human identity
or execution.

## Resolve an opaque enrollment in a case

Keep a separate private record per account assignment under operator
control. A synthetic input for `incident-bind` follows.

```json
{"organization":"pilot","team":"demo","device":"opaque17","account":"example","uid":1000,"from":"2026-01-01T00:00:00Z","until":"2027-01-01T00:00:00Z"}
```

Use a mode 0600 input and the two public keys from the incident setup.

```sh
gjallarhorn control incident-bind --input account.json --output entry.sealed --first "$first_public" --second "$second_public"
```

Store the sealed entry separately from the service. Handle the plaintext
source according to your identity retention policy. For an authorized
case add `--binding entry.sealed` to `incident-release`. The second
custodian's `incident-open` checks organization, team, device, UID and
the device-reported timestamp in the half-open interval before including
the account in the private result. The access logs distinguish openings
with and without account resolution. Protect the register's provenance
and avoid overlapping assignments. Anyone with the public keys can seal
a record. Verify clock and ownership independently. A mapped account
does not identify the human who initiated the action.

### Organization dashboard

As a database operator, export a restricted, self-contained snapshot.

```sh
umask 077
gjallarhorn control policy-learning --org pilot --dashboard security.html
```

Open the file locally. Choose a new path for each export. This command
does not overwrite a file. The report covers the last completed seven-day period by server receipt time,
aligned to 1 January 2026 at 00:00 UTC. It excludes
actions that continued in observe mode, Kiro replay and allow verdicts. An action that
stopped in observe mode counts, for example with `minimum_mode`. Before computing any totals, the server groups
events by UTC day, class, verdict, response, confirmation outcome and
escalation status. Only combinations meeting the minimum distinct-person
threshold contribute to any table. A dash or empty section can indicate suppression.
The report omits identities and raw actions. Restrict its circulation
because comparing multiple exports can reveal changes in small groups.

Use the team dashboard to see the previous UTC day of confirmed, declined
and unavailable reviews. Two-step confirmations are a subset of confirmed
requests. A missing reviewer configuration produces no review attempt.
Model totals distinguish valid assessments (including cache hits) from
unusable results. They cover recorded advice, including observation.
They cannot establish explanation quality or whether an action executed.

## Policy intelligence

The policy role and services running with `--specialists-only` use the
last completed non-overlapping 30-day interval, anchored at 2026-01-01
00:00 UTC. Only action signals meeting the distinct-person threshold
are shown, alphabetically. The response omits counts, rankings,
unanimity flags, drafts and overlapping team, rule and model breakdowns.
Organization signals pool all teams. The API provides no arbitrary date
filters for this view. A new review in the current period cannot change
the previous period's signals.

This reduces opportunities to subtract live totals. It is not a formal
anonymity guarantee. External knowledge, receipt retirement and threshold
changes can affect interpretation. Restrict operator exports and broad
pilot administrator credentials separately. The following richer views
are for trusted operators and pilot administrators.

In the console, select a team as an administrator and open **Intelligence**.
The read-only API is `GET /v1/teams/{team}/intelligence`. For an organization
snapshot run one of these commands with database access.

```sh
gjallarhorn control policy-learning --org pilot --intelligence
gjallarhorn control policy-learning --org pilot --intelligence-dashboard intelligence.html
```

The second command creates a private HTML file. Both outputs include team
names for qualifying groups. Restrict access to security maintainers. The
existing seven-day dashboard omits team names.

Learning groups and suggestions use the previous complete UTC day.
The dashboard and intelligence views use the previous completed seven-day
and 30-day periods respectively, aligned to January 1, 2026 at 00:00 UTC.
Current receipts first appear at the next boundary. Each intelligence
view covers a closed 720-hour period by receipt time, excluding actions that
continued in observe mode, Kiro replay and allow verdicts. Each row needs five distinct people. The largest 100 qualifying groups per table are shown. Every table counts the same eligible combinations of team, class, verdict,
reason, answer, revision, rule and model advice. Teams below the minimum contribute only to an unnamed pool, without
rule or revision. That pool must meet the same threshold independently.
Smaller combinations are omitted before aggregation. Counts can understate actual activity.
The unnamed pool never appears in the named team table. Drafts require
unanimous confirmation and all attempts for that literal must be represented
in the visible action rows. Suppression or a top-100 cutoff hiding even one
of those attempts prevents a draft.
Comparing snapshots can still reveal changes over time.
A confirmation can represent an intentional exception. An unavailable
reviewer or missing answer contributes no human vote. Repeated attempts
can come from one person. Advice comparisons do not measure accuracy.

**Test scope** appears only for a known literal with at least five distinct people
where every relevant receipt is a confirmed, unmatched review. The check
includes rows too small to display. One decline, unanswered attempt, explicit
rule match, escalation or error in that class prevents a draft. The older
`--suggest` report uses the previous complete UTC day and explicit vote criteria.

Enter a specific working directory. Receipts omit the directory, so the
possible match count ranges from zero to the full group size. The console
prepares four local cases for the exact command, missing directory,
subdirectory and a chain. Integrate the example manually, preserve existing
rules and choose a new revision. Inspect the preview, add independent cases
and follow the normal approval process. No change is applied by the report.

### Central security console

In split deployments grant the designated team pair the aggregate views
with `-v organization_reports=true` in [runtime grants](database-roles.md#restrict-a-reporting-process-to-one-team).
Reports can then read qualifying signals and length bands from the
organization's last completed 720-hour period. The views keep raw audit
rows team-scoped. The application requires an explicit grant as well.
Use a policy specialist in specialist-only deployments.

An operator can add `--security-reader pilot Security analyst` to
`gjallarhorn control serve` for an existing human membership. Repeat the
option for each organization, team and principal triple. With Helm use
`securityReaders: [{organization: pilot, team: Security, id: analyst}]`.
Use the same settings on all replicas. Remove obsolete entries before
reusing names. Revoking the membership stops subsequent access.

A designated reader, admin or policy specialist selects the named team and opens
**Organization**. The aggregate API is
`GET /v1/teams/{team}/organization-intelligence`. The credential
determines the organization. In a combined demo the view can also include thresholded team counts. It adds no access to individual
traces, findings, model settings or policy changes. The model demo
includes this view for the Security lead.

## Estimate the effect of a command limit

After reviewing employee information and retention, operators may add
`length_bands = true` at the top of a managed device configuration.
Update servers, readers and clients first. Re-sign installation settings
after the change. The default omits this field entirely. Each eligible
shell event gains one size category measured before normalization, up to
256 characters, 257–512, 513–1,024 or above 1,024. Authorized event
readers can see the category alongside other metadata. Neither the
exact length nor command text is added by this feature.

On the specialist organization intelligence view, the console shows
rounded percentages above each proposed limit for the last completed
30-day period. Only visible records from participating devices with
subject mappings count. Synthetic Kiro replays are excluded. Suppress
the whole distribution when any populated band has fewer than the
minimum distinct people. There is no team breakdown. These observations
cannot predict which other rules would apply, or whether the agent
successfully split the original command. Requests have independent IDs.
Do not infer success by pairing events by device or time.
