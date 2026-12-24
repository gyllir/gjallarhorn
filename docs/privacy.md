# Privacy review for a managed pilot

Gjallarhorn can record a decision about a proposed action on a particular
workstation. A person with access to the roster may identify its user.
That is true even when the record omits the command. Treat these records
as potentially personal throughout their lifetime.

Before activation, choose the smallest deployment that answers the
approved question. For example, to find recurring policy gaps, use
closed group signals. To investigate what a person saw during one
exception, provision encrypted evidence and an independent mapping
before the event. A later configuration change cannot recover missing
evidence. The hook cannot establish comprehension or prove execution.

Use the [review worksheets](privacy-review.md) to record the decision
for each deployment. This inventory covers the application. Add the
actual identity, hosting, support, backup and monitoring vendors and
locations. Classify data at the receiver, including correlation with
other sources. Keep completed worksheets outside the public repository.

## Field inventory and handling

The [event schema](../src/gjallarhorn/event.py) defines the managed
payload. A field may be absent. Standalone logs need no central copy.
For each enabled flow assign a named owner and deadlines using the
[retention procedure](privacy-review.md#retention-and-recovery).

| Fields or contents | Purpose and recipients | Storage and removal boundary |
| --- | --- | --- |
| Host tool arguments, command, working directory, paths, patch or other supported tool input | Local policy evaluation and display to reviewer. May include secrets or third-party data. | Process memory, host history and optional evidence or model paths below. Govern host logs separately. |
| `organization`, `team`, `device`, `request_id`, `timestamp`, server receipt time | Route, deduplicate and reconcile. Device and authorized responders. | Private local queue and PostgreSQL. Retirement retains scope, device, ID and receipt time. |
| `source`, `kind`, `mode`, `revision`, `baseline_revision`, `peer_generations`, `rule_id`, `action_class`, `verdict`, `reason`, `response`, `receipt_required` | Explain policy outcomes to authorized investigators. Rule names can reveal actions. | Event payload in queue, audit table and permitted exports. Retire payload and manage copies separately. |
| `advice` (status, verdict, risk), `denial_explanation` status, `judge_delay` band, optional `length_band` (shell size category) | Assess availability and policy effect. No explanation text in these fields. | Same payload lifecycle. Provider telemetry has a separate owner. |
| `superseded_by` (server-side organization generation beside the event) | Show responders and export readers that a confirmation was no longer authorized on receipt. | Audit table and permitted exports. Removed with the event payload. |
| `confirmation` (outcome, count, reviewer public key, challenge, signature, optional factor proof), `chain` (number, previous digest) | Verify decision and sequence. A stable key links events. | Same payload lifecycle. Device anchors, reviewer assignments and signed policies persist separately. |
| `incident` ciphertext, optional sealed challenge, answers, displayed action and guidance | Incident investigation by authorized custodians. | Encrypted event, private archive, optional central vault. Hold, export and retire under case controls. Decrypted files require separate cleanup. |
| Device and role grants, issuer, subject, group aliases, token digests, reviewer bindings, opaque person references, revocations | Provisioning, attribution and distinct-person counting. Directory operator and restricted services. | Directory, protected handoff, client credential files and database. Revoke promptly. Review retained identifiers and revocation records before purging. |
| Policy text, rule examples, author, votes, revisions, release and installation keys, signed file paths and digests | Distribution, change control and integrity. Operators, policy roles and scoped devices. | Policy history, device cache, manifests and source control. Use synthetic examples. Replacing a revision does not erase history. |
| Model input, profile, provider, risk and answer, usage reservations, delegate and ticket | Optional advice, comparison and cost control. The gateway keeps exact accounting internal. Model operators see monthly warning bands. Budget delegates receive their grant details. | Local state, gateway accounting and provider systems. Review provider copies separately. Never put employee details in tickets or profile names. |
| Team signals, class, verdict, reason and outcome | Policy maintenance. Specialist reporting uses closed periods and at least five distinct mapped people per signal. | Computed from eligible records. Protect downloaded reports, browser sessions and screenshots separately. |
| Request method, route, outcome, timing and infrastructure logs | Service operation and authentication monitoring. Restricted operations staff. | Service, proxy and platform logs including possible IP addresses. Set rotation at each destination. |
| Finding, case status, disposition, export and hold history | Document an investigation. Authorized responders and case custodians. | Database history, downstream tickets and evidence copies. Review independently of event retirement. |

The [operational summary](team-operations.md#monitor-one-team) publishes only the previous
UTC day when all populated hourly outcome groups meet the minimum.
The integrity credential can list the team’s device status and timestamps.
Admins and readers see status and the UTC day of the last report.
Looking up one decision [records the credential](deployment.md#http-operational-log)
that opened it.
Keep it with endpoint operations. The budget endpoint uses a signed group
claim or a dedicated secret. It records a digest identifying the delegate
along with the ticket and any earlier expiry. Treat the digest as linkable.

The broad pilot roles can expose more detail. Use separated services and
specialist access for restricted deployments. A group threshold reduces
disclosure. It cannot guarantee anonymity against auxiliary knowledge,
repeated observations or changes in retained membership.

## Local review

```mermaid
flowchart LR
  H[Agent host] -->|Proposed tool action| P[Local policy]
  P -->|Action and warning| R[Human reviewer]
  R -->|Signed answer and optional factor| P
  P -->|Decision metadata| Q[Private audit queue]
  P -->|Hook response| H
  R -->|Optional sealed evidence| A[Local archive]
```

## Managed distribution

```mermaid
flowchart LR
  O[Policy operators] -->|Rules and approvals| S[Operations API]
  S -->|Signed assignment| D[Device]
  D -->|Events and status| S
  S -->|Accepted records| B[(PostgreSQL)]
  B -->|Restricted reads| T[Reporting service]
  T -->|Closed group signals| P[Policy team]
  B -->|Independent lifecycle| C[Protected backups]
```

## Model disclosure

```mermaid
flowchart LR
  D[Hook] -->|Permitted input| L[Local model]
  D -->|Optional approved input| G[Gateway]
  G -->|Selected disclosure| M[Primary provider]
  G -->|If enabled| F[Fallback or shadow provider]
  M -->|Assessment| G
  G -->|Advice| D
  G -->|Usage| B[(Budget ledger)]
```

Review each destination separately, including shadow comparisons and
fallbacks. Inspect the [actual disclosure settings](model-gateway.md)
with synthetic input. Full commands can contain credentials, paths,
personal data and customer records. A locally hosted endpoint may forward
requests. Verify routing, regional processing, subcontractors, training
use, telemetry, deletion terms, transfer conditions and incident contacts.
Disable any unapproved route. Test denial of disclosure as well as success.

## Incident response

```mermaid
flowchart LR
  D[Device] -->|Optional ciphertext| V[Evidence vault]
  V -->|Authorized case export| C[Custodians]
  C -->|Decrypted case details| I[Restricted CSIRT workspace]
  R[Separate identity register] -->|Case specific mapping| I
  H[Independent host records] -->|Execution evidence| I
  I -->|Disposition| T[Case record]
```

Keep decryption material outside database backups. Separate case access
from policy maintenance. Preserve relevant exonerating evidence too.

## Monitoring

```mermaid
flowchart LR
  E[Private audit export] -->|Decision allowlist| X[Forwarder]
  I[Integrity snapshot] -->|Device and last signal| X
  X -->|Local JSON lines| W[Wazuh collector]
  X -->|HTTPS| S[Splunk HEC]
  A[Endpoint inventory] -->|Independent availability| C[SIEM correlation]
  W --> C
  S --> C
```

The [forwarder](../src/gjallarhorn/siem.py) sends product, organization
and team. Decisions add request ID, timestamp, receipt time, mode, source,
kind, verdict, response, reason, revisions and optional confirmation
outcome. Integrity messages add kind, device, last heartbeat and status.
Silence alone stays unknown. Set separate expiry for staging files,
collector queues, indexes, alerts and case exports.

## Identity and enrollment

```mermaid
flowchart LR
  R[Reviewer] -->|Optional opaque action nonce| I
  I -->|Fresh factor claims| R
  R -->|ID token and reviewer key| V[Isolated verifier]
  V -->|Signed proof| R
  U[Employee] -->|Browser sign in| I[Identity provider]
  I -->|Access token| C[Console or CLI]
  C -->|Scoped API request| S[Service]
  I -->|Directory data| A[Enterprise automation]
  A -->|Approved memberships and devices| O[Provisioning operator]
  O -->|Bindings and grants| B[(PostgreSQL)]
  O -->|Private handoff| D[Device]
```

For [federated approval](step-up.md) restrict the verifier's subject
mapping and prevent logging of ID tokens, commitments and callbacks.
Review the issuer's factor logs and the proof stored with confirmation.
The identity system has its own sign-in logs and retention. Keep device
tokens separate from human sessions. See [federation](federation.md)
for the distinction between sign-in and approval.

### Organization lifecycle settings (schema 34)

Use the operator connection after enrollment. With no flags the command
shows the current values. Changing one setting preserves the other.

```sh
gjallarhorn control lifecycle --org demo
gjallarhorn control lifecycle --org demo --retention-days 90 --device-token-days 365
gjallarhorn control lifecycle --org demo --minimum-people 10
gjallarhorn control retire-events --org demo --team Payments
```

The default preview selects audit payloads received before midnight UTC
90 days ago. Set 3650 for 3650 days. An explicit operator `--before` overrides
this default. Review the cutoff, holds, archives and plan digest, then repeat
with `--apply DIGEST`. A changed cutoff requires another preview. Nothing runs
on a schedule unless the operator arranges one. This setting does not age out
backups, exports, local logs, account records or replay identifiers.

`--minimum-people` sets how many distinct people each reported group needs.
It defaults to five and cannot go lower. Lowering a raised minimum exposes
smaller groups in later reports, so agree on it with the privacy owner.

Device token lifetime defaults to zero (no expiry). Positive values count
24-hour periods from issuance or rotation. For pre-existing tokens the clock
starts at migration. Shortening a lifetime can immediately interrupt sync and
uploads. Rotate credentials before expiry. Increasing or disabling the limit
can re-enable an expired token that remains active. Revoke compromised tokens.
Expiry does not offboard devices or invalidate cached offline policies.

Each team can store 10,000 sealed decision records by default. Change
the organization-wide ceiling with `control lifecycle --org demo
--team-archive-limit 20000`. Size storage for up to 2,097,248 bytes per
record plus indexes, replication and backups. At capacity, existing receipts
remain retryable and new deposits return 409. Investigate pending uploads.
Raising the ceiling or retiring eligible records restores capacity.

Unresolved findings protect their event and archive from retirement,
including accepted findings. Review these periodically. Holds remain
independent. Historical finding cursors keep their old values. New updates
advance the team's own counter. Offboarding preserves pseudonymous references
for historical investigation and replay protection. Treat those references
as linkable data. Use random subject references and restrict access to
identity mappings.

Optional device spending limits store one mutable counter per enrolled
device with organization, team, device ID, UTC day and charged units.
The next charged day replaces the previous value. Disabling accounting or
revoking a device leaves the last counter in storage. Restrict its grants
to the operational gateway. It is absent from team statistics and reporting
role grants. Include stale counters in operator retention reviews.
