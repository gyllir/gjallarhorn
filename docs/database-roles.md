# Database roles

Give each service only the database rights it needs. Apply these grants after
every migration, restore and [upgrade](upgrade.md), with the same options as before
and while the services are stopped.

## Separate the database roles

Standalone clients use local files. For **both Home and Enterprise servers**,
use a dedicated PostgreSQL 16 database with the public schema, one operations
login and one reporting login per team. Keep migration, enrollment and
revocation credentials separate. Create fresh unprivileged logins without
membership, ownership or inherited grants. Enroll the first team as owner,
then provision both logins together. Use the same command after upgrading.

```sh
psql -X -v runtime_role=gj_ops_a -v reports_role=gj_reports_a -v organization=pilot -v team=A -f examples/runtime-grants.sql
```

[Start both services](#split-audit-access-across-services) with their own
credentials. The CLI and chart now default to operations. Existing disposable
combined pilots must explicitly use both `-v combined_pilot=true` when granting
a single runtime login and `--service combined` when serving. Keep these
pilots in a separate database. A split installation will reject those grants.

Before upgrading, stop all old API instances. This version serializes
publications with a transaction advisory lock for each team. Previous
versions locked a team row. Mixing writer versions during an upgrade is
unsupported. Recheck grants after upgrades and restores.

## Split audit access across services

For a small installation use the same schema with two dedicated logins.
The original combined service remains available for an existing pilot.
For a split installation the service manager runs two isolated processes per team.
Keep their database credentials, secret mounts and service identities
separate. Only the operations instance receives the private signing key.

Provision two **fresh**, unprivileged PostgreSQL logins. As owner in the
dedicated database, after migration, run the following while the services
are stopped. Repeat the grant command after upgrades. Apply the
optional archive ingest grants only to the operations login.

```sh
psql -X -v runtime_role=gj_ops_a -v reports_role=gj_reports_a \
  -v organization=pilot -v team=A -f examples/runtime-grants.sql
```

| Instance | Additional serve arguments | Access |
| --- | --- | --- |
| Operations | `--service operations --key /private/signer.key` | Policy and device operations, model routing, signed event ingestion. The login can append events and compare individual retries and vault challenges. It cannot select audit rows. |
| Reports | `--service reports --verification-key "$public_hex" --port 8766` | Read audit history and reports. Append incident updates under the existing responder checks. No policy publication, audit inserts, provider credentials or private signer. |

Set the corresponding database URL separately in each service. Keep the
same identity provider and access settings. For enterprise deployments
use `--require-database-tls` on both and distinct rotating credentials.
Each checks core audit privileges on every connection and refuses overbroad
owner access. Still review inherited grants and database object ownership.

Route the following team resources and their descendants to reports under
`/v1/teams/{team}/` using exact path segment matches. Send all other paths
to operations. Readiness and memberships exist on both instances.

```text
organization-intelligence   intelligence   findings   metrics   report
events                      audit          incident
```

Both logins are scoped to one organization and team. Omitting both scope parameters locks both services.
Each API still authenticates requests and checks team membership.
The operations login can ask whether a supplied payload matches a known ID.
Protect it from untrusted direct SQL clients. Keep the function owner and
migration credentials out of both runtimes. After a restore verify that
the operation login cannot select event rows and the reports login cannot
publish or insert events.

### Restrict a reporting process to one team

In a dedicated split database, PostgreSQL 16 row policies restrict
direct SQL access. Enroll the teams first. Give each
service a fresh dedicated login with no role memberships,
ownership, superuser or row-security bypass rights. Apply both grants and scope in a single transaction as database owner during maintenance.

```sh
psql -X -v runtime_role=gj_ops_a -v reports_role=gj_reports_a \
  -v organization=pilot -v team=A \
  -f examples/runtime-grants.sql
```

Repeat for each team with a fresh pair of roles and its own service URL.
For team B, substitute gj_ops_b, gj_reports_b and B. Use distinct origins
because assignment and heartbeat paths carry no team name. Configure
provisioning with that team's origin. Scope discovery to that origin.
Reapply the grants to replacement roles before credential rotation.
Retire obsolete broad logins and sessions during migration.

Both services see only local principals and device records. To apply all
policies, operations can also read revisions eligible for full rollout in
an active device's additional teams. Peer canary cohorts stay private.
Organization defaults, model governance history, the team directory and
cost accounting remain shared within an organization for consistent
limits and approvals. Operations writes stay bound to the assigned team.

Reapply the current grants for each service pair before starting the
new servers. Specialist logins check conflicting duties across teams.
The check returns only the affected local IDs. Model reviewers can see
whether a proposal author is still active and whether both accounts
represent the same person. They can revalidate devices named in the
current model catalog or an open proposal. Introduce a new model canary
from the device's team. No other team's device directory is required.

To enable [central reporting](audit-learning.md#central-security-console)
add `-v organization_reports=true` to the grant command for the designated
pair. Repeat the flag on rotation, restore and upgrade. Without it the organization endpoint
rejects the request even for an application security reader. The grants
create owner-managed views and a private login binding table. Back up
the grants and reapply them after restoring roles to refresh role IDs.
Review access for other non-owner jobs before enabling row policies.
Test as the actual login after every migration, including an unfiltered
query on audit events. Owners and privileged database administrators
remain trusted. Row policies cannot assure confidentiality against them.
