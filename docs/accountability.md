# Who needs to know?

Human accountability requires a real opportunity to decline. Keep decisions
bound to the specific request. Give the person a clear explanation and
preserve uncertainty, including missing context and missing evidence.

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

Migrate to schema 19 with writers stopped. The new index on team request
IDs can take time on a large audit table. Back up first and measure the
migration on a copy. Existing grants remain unchanged. Review and revoke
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
