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
