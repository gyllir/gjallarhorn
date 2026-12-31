# Who needs to know?

Human accountability requires a real opportunity to decline. Keep decisions
bound to the specific request. Give the person a clear explanation and
preserve uncertainty, including missing context and missing evidence.

## Accepting responsibility for an exception

For an exception that requires MFA, Gjallarhorn treats the reviewer's
explicit approval and successful second-factor verification for that
request as acceptance of responsibility. The reviewer must have the
opportunity to inspect the proposed action, warning and available
explanation before approving. The decision does not depend on proving
that the reviewer read or understood the text.

The approval applies once to the displayed action. A previous sign-in
cannot satisfy this requirement. All other policy checks still apply,
including organization vetoes and any required central receipt.

The [native FIDO2 flow](guardrails.md#require-a-verified-security-key-for-exceptions)
is available today. Use [personal key binding](guardrails.md#bind-confirmation-keys-to-individual-accounts)
for account attribution. Enable [encrypted decision records](decision-evidence.md)
to retain the displayed explanation and signed answers. A routine audit
event alone cannot reconstruct the full prompt. Use independent host
records to establish whether the approved action actually ran.

## Access review of the pilot

| Principal | Current boundary | Remaining risk |
| --- | --- | --- |
| Endpoint | Pulls its signed assignment and reports receipts as an enrolled device. | Local administrators and host configuration remain trusted. A device does not identify a human. |
| Reviewer | Signs a challenge for one action. Organization policy can restrict reviewer keys. | A key can be shared or misused. Two steps by one reviewer are a single person's decision. |
| Policy analyst | The organization intelligence report suppresses small groups. | Other grants can expose team details. Repeated queries can reveal changes. |
| Team admin | Can manage policy, inspect device traces and change findings. | Too broad for a dedicated platform policy author or a CSIRT investigator. |
| Reader | Read-only access includes device and audit routes. | Read-only is insufficient for confidentiality. |
| Model administrator | Registry selects team admins. Independent review is optional. | Control of provider destinations can expose future command data. Separate deployment and approval duties. |
| Evidence custodians | Two private keys open an encrypted attempt. | Two keys cannot prove independent people. Protect both custody environments and log access externally. |
| Export operator | Can read full receipts and forward limited metadata. | Do not grant the export account to platform analysts. |
| Infrastructure and database operators | Service configuration, database grants, backups and releases sit outside the API boundary. | A trusted operator can change future collection. Independently review builds, grant changes and key replacement. |

Verify authorization at the API boundary, restrict database logins and
check indirect access through logs, exports and backups. Never use a hidden
console control as an authorization boundary.

## Before collecting personal records

Document purposes and the smallest data set per purpose. Test a team
transfer, a revoked identity and an attempted cross-team lookup.
Keep the identity register outside policy administration. Require a case
and independently controlled keys for disclosure. Specify deletion dates
and owners for every copy. See [governance](governance.md).

## Split policy maintenance from incident response

Follow the [upgrade procedure](upgrade.md#upgrade-an-existing-pilot)
to schema 40. It includes reapplying the runtime grants with the same options as before.
Without them, model calls that use a reserve grant fail. Review and revoke
broad admin and reader accounts before issuing specialist access. Keep
the service database credential out of both teams' environments.

| Specialist | Permitted in the assigned team | Excluded |
| --- | --- | --- |
| `policy` | Read current policy and suppressed intelligence. Publish or independently review whole-team policy changes under the team review setting. | Device selection, canary proposals, audit searches, findings, membership list and model administration |
| `responder` | Read the findings queue, inspect a specific non-allow attempt, record dispositions and assign findings | Bulk audit, ordinary allows, policy publication, team membership list, model configuration and automatic access to encrypted records |

Create distinct principals. Use opaque IDs for all accounts, rule owners,
paths and revisions. The policy itself can contain personal information.
A policy editor may change future data disclosure within existing limits.
Require independent publication review and control endpoint configuration.

```sh
gjallarhorn control bind --team A --name rules01 --kind policy \
  --subject "$policy_subject" --federation "$issuer_config"
gjallarhorn control bind --team A --name response01 --kind responder \
  --subject "$response_subject" --federation "$issuer_config"
```

Issue exactly one corresponding API scope per specialist token. An admin
or read token cannot use a specialist grant. For an isolated demo,
`control enroll` also supports each kind with a separate local credential.
Keep separate browser sessions. A role change requires revoking the old
principal and enrolling a new one. Check other team grants and separate
accounts for the same person. The database enforces one active binding
per external subject per team. It cannot recognize aliases across providers.

A responder can resolve a [SIEM request ID](siem.md) using
`GET /v1/teams/{team}/incident/{request_id}`. Ambiguous IDs, allows and
missing decisions return 404. Treat finding notes and device identifiers
as sensitive. This team-scoped grant is broader than an individual case.
Opening [sealed evidence](decision-evidence.md) remains a separate custody
operation. The legacy admin retains combined permissions. API checks use
a shared service database role and cannot isolate a compromised service.

## Try both roles in a browser

From a Linux development checkout with uv, local Docker Compose and the
PostgreSQL test image, run the disposable exercise below.

```sh
uv sync --locked --extra server
docker pull postgres:16-alpine@sha256:cf78e76683b9ca8c5733cbbdce6c9262b45b6767934dd0a95e671f9a0fc20685
.venv/bin/python -m scripts.accountability_demo
```

Open the two loopback addresses in separate tabs. Use each tab's temporary
code. Keep the terminal private. Sessions last up to 15 minutes.

1. In **platform**, inspect Intelligence, Policies and Reviews. Recurring
   synthetic reviews span three simulated devices. Check that the navigation
   contains no individual audit records or investigation queue.
2. In **csirt**, paste the printed request ID and choose **Look up request**.
   Compare the original denial, two confirmed steps and requested response.
   Choose **Manage finding**, add a rationale, then **Open finding**.
3. Refresh the platform tab. The investigator's note stays out of that view.
   An investigation does not change policy. Return to the terminal and press
   Enter to dispose of the database, private keys and case files.

Only the selected synthetic exception goes through the real terminal
challenge protocol with simulated answers, two signatures, encryption and
offline case verification. Background records use simulated reviewer
receipts. All roles and temporary custodians share one demo host for this
exercise. No host command runs and no SIEM connection is required. The
browser shows decision metadata. Opening private evidence stays offline.

## Restrict the entire API to specialist duties

Use `control serve --specialists-only` or Helm `specialistsOnly: true` to
remove the combined admin and reader capabilities from **this service**.
The default preserves existing installations. Before switching, finish
canaries and pending changes, enable required review on each team, enroll
two independent policy principals, provision responders and check the
issuer scopes. Start a test instance against a disposable database first.

- A policy author can submit team proposals and review another author's
  change. Direct publication is refused even if review was accidentally
  disabled. Device rollouts, general team reporting and broad audit
  searches are unavailable in this mode. For these sessions
  `GET /v1/memberships` returns `review_only: true`: publishing answers 403,
  so submit a proposal instead. This field, `synthetic_audit`,
  `model_admin` and `security_reader` appear only when they are true.
- Responders can investigate exact attempts and manage findings. Assign
  findings to active responders. Former admin owners appear unassigned.
- Registry-listed admin grants become model-only sessions. Configure
  independent model review or startup fails. Generic readers and other
  admins receive no human session. The dedicated model registry remains
  an organization-wide responsibility.
- An external subject with multiple active role kinds in the same
  organization is denied even across teams. Remove stale grants before
  retrying. Separate credentials and aliases still require an independent
  access review. Device permissions remain unchanged.

Use consistent flags on **every** replica. An older or more permissive
API sharing the database would still honor broad grants. Stop permissive
replicas before moving a protected deployment to this mode. Preserve
operator access for enrollment and recovery outside the user API.

For the two-custodian incident CLI, a validated case and envelope produce
a `release_attempt` or `open_attempt` record before decryption. Failure to
write that record stops the operation. Only successful decryption and
processing produce a completion record. An unmatched attempt can mean
interruption, invalid ciphertext or an incorrect key. Input rejected before
the decryption stage may have no entry. Secure and collect the local log
separately. Completion does not prove delivery of the output file.
