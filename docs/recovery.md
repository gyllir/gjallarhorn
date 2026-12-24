# Recovery drill

The pilot uses a dedicated PostgreSQL database and a separate signing key.
Run this exercise on disposable infrastructure. Keep the recovered API
isolated from clients until credentials and policy generations have been
reconciled. A backup can contain active credentials that were revoked later.

## Decide what the service must survive

The service owner sets the recovery point objective (RPO, maximum data
loss) and recovery time objective (RTO, time to usable service). These
are suggested planning targets. Measure both before adopting them.

| Profile | Suggested RPO | Suggested RTO | Backup and rehearsal |
|---|---|---|---|
| Home or small office | 24 hours | One working day | Daily encrypted copy, one disconnected copy, quarterly restore to a fresh host |
| Enterprise | 15 minutes | Four hours | Continuous PostgreSQL log archiving with monitored delay, scheduled base backups, independent immutable copies and monthly isolated restores |

Managed devices do not wait for either RTO. A signed assignment is valid
for **one hour after issue**, and this lifetime is fixed in the current release.
Once the last one expires, managed hooks block every action in every mode,
including actions the policy allows and including `observe`. With refreshes every
few minutes, devices stop about one hour after the service fails. Plan the
suggested targets as follows.

- For an RTO below one hour, run several API replicas with database failover and
  rehearse it. A restore from backup rarely fits into that hour.
- For a longer RTO, decide in advance how people work without agents, or who may
  approve removing the managed registration through endpoint management. That
  suspends the organization rules, so record it and reverse it after recovery.

For a local-only installation preserve the configuration, policies, host
settings and private audit queue together with its head and cursor. Check
the recovered queue before enabling hooks. For managed devices keep the
signed assignment and its floor together. If the restored workstation
might predate revocation, reconcile with central enrollment before use.
The logical dump exercise below tests application recovery. A site with
a short RPO must also rehearse recovery from its own base backups and
archived transaction logs.

### Protect against deletion and insider access

Separate production administration from backup custody. Give the backup
writer permission to create new recovery points. Keep deletion, retention
changes and restore authorization in a separate administrative domain.
Protect a copy from changes by production administrators, including the
database owner. Periodically verify this boundary with a disposable test
object. Alert backup custodians if a scheduled copy or log segment fails to
arrive. Replication alone propagates unwanted changes too.

Back up the signer, trust roots, installation signing material, private
configuration and the mapping of opaque reporting references separately.
Keep vault custodians' recovery material under independent custody so that
no one backup reader obtains both decryption keys. A lost security key
requires identity verification and a new enrollment. Remove its old public
binding. If the policy signer may have been exposed, distribute replacement
trust through independent endpoint management before reconnecting devices.
Preserve revoked identities, outstanding legal holds, releases, case export
history and retirement decisions outside the production database. Apply
the organization's retention schedule to backup copies as well.

### Acceptance record for each drill

Record the backup ID, start and finish in UTC, last independently confirmed
receipt before the outage, newest recovered receipt, missing ranges, target
and measured recovery times, approvers and unresolved differences. Exercise
a revoked device, a recent policy change and a held case on the isolated
copy. Verify both custody steps with synthetic evidence. Compare the
`report_thresholds` and `report_subjects` inventory digests before enabling
learning reports. Keep notifications and external exports disabled during
the exercise. Clear the isolated copy under the backup retention policy.

If a recovery point is incomplete or a digest differs, preserve both
inventories and investigate before reopening writes. If the central service
is unavailable, valid cached assignments retain their existing restrictions.
An expired assignment cannot be renewed from an older backup alone.
Local queues can fill. Record gaps explicitly and never count a restored
confirmation as evidence of host execution.

## Reproduce the drill

Use the [managed test prerequisites](managed-pilot.md#run-the-acceptance-test).

```sh
GJALLARHORN_POSTGRES_TEST=1 .venv/bin/pytest -q tests/managed/test_database.py::test_restore_to_fresh_database
```

The test creates two empty databases in one disposable PostgreSQL 16
container. It archives the first, changes a policy and revokes a device,
then restores the archive into the second. It verifies both the recovery
point and the differences from the newer state. A client with a newer
snapshot refuses to install the older assignment. The drill replays the
missing changes and checks that the original client can sync again.

## Exercise database loss and TLS rotation

Use the local Docker fixture with a cached [pinned PostgreSQL](managed-pilot.md#run-the-demo) image
and the server extra. The [fault tests](../tests/managed/test_recovery_faults.py)
create a separate database in a disposable container and bind HTTPS to
loopback. They do not use the operator's database URL.

```sh
GJALLARHORN_POSTGRES_TEST=1 uv run --locked --extra server pytest -q \
  tests/managed/test_recovery_faults.py tests/managed/test_replicas.py
```

- **Database unavailable.** The fixture refuses new database connections
  while the API stays up. Readiness, sync and upload return 503. The test
  checks the signed local snapshot, advances just the verifier clock to
  expiry and checks that enforcement blocks. The upload cursor and queued
  bytes survive the error. After access returns, the same process serves
  a new revision. Incremental upload followed by full replay leaves one
  copy of each event. This drill covers refusal of connections. Timeouts
  and a real PostgreSQL failover require separate measurements.
- **TLS root replacement.** First distribute a CA file containing the old
  and new roots. Recreate clients to load it. Switch the server certificate
  and key, then verify sync and upload at the same origin. The test checks
  that an old-only client fails certificate verification and leaves local
  state intact. Remove the old root after verifying the new chain on every
  endpoint. The policy signing key stays unchanged throughout this drill.

## Upgrade an existing pilot

Before deploying clients with [action classes or incident capture](audit-learning.md),
replace all API replicas and update export and reconciliation tools.
Older strict readers reject the optional fields and older team views can
return them. Preserve pending queues and check upload with one device first.

When upgrading from builds through `96dfad4`, stop all old API instances
before starting new ones. The lock shared between installation reports
and canary promotion changed. Mixing versions loses this coordination.
Finish or abort active trials before the transition.

Before upgrading, capture a recovery point as described below. Keep the
matching application build, key and configuration. Stop all previous API
replicas and operator writers before migrating to schema 38. Older
writers cannot account for split assignments during a canary. Then
install the updated server, run `gjallarhorn control migrate` with the
operator connection, reapply the [runtime grants](../examples/runtime-grants.sql)
for each team login pair and start both services. Retire the earlier shared operations login. Schema 35 adds the
team integrity credential. Schema 36 records the peer generation list.
Sync clients with additional teams before relying on rollout status.
Schema 37 supports earlier expiry for budget approvals. Existing grants
keep their previous deadlines. Schema 38 marks received confirmations that
the current organization policy no longer accepts. It also protects the
history of baseline reviewers from changes by service logins. Reapply the
[review](../examples/baseline-review-grants.sql) and
[operator read](../examples/operator-read-grants.sql) grants as well. Test both direct SQL visibility and the
team endpoints after the switch. Restore the complete backup and matching
service versions if rollback is necessary.

Schema 12 preserves previous organization
policies in direct mode and adds [optional two-key review](organization-review.md).
Regenerate any outstanding baseline plans. Migrations serialize on an
advisory lock and run in a single transaction. An unexpected or missing
version in the recorded sequence prevents migration.

Before upgrading, validate existing policies with the target build. Install
the `managed` extra for offline comparisons involving reviewer keys. Check
that PyNaCl accepts each Ed25519 public key and replace invalid keys through
the approved policy process. Check legacy commands for hidden controls.
Existing model catalogs remain readable. Remove invisible control characters
from prompts before submitting updates and resubmit affected pending changes.

On installations with the decision vault, check capacity before migration.

```sql
SELECT organization, team, count(*) FROM decision_archives GROUP BY organization, team;
```

At the default limit of 10,000 archives per team, new deposits return 409.
After migration, size the limit before restarting writers, for example with
`gjallarhorn control lifecycle --org demo --team-archive-limit 20000`.
Regenerate the recovery inventory to include retention, device token lifetime
and archive limits. Review those settings when comparing older inventories.

Migration connections use a timeout of at most five seconds. A shorter
explicit DSN timeout is preserved. If the advisory lock times out (normally
1.5 seconds), wait for the other migration to finish before retrying.

Check `GET /health/ready` on loopback. A 200 response means PostgreSQL is
reachable and the recorded migration versions match the running build.
The endpoint requires no credentials and returns only a readiness flag.
A connection failure or version mismatch yields 503. Requests to the team
and device endpoints use the same schema check. A successful readiness
probe cannot verify the actual table definitions, grants or issuer setup.
Check a real client sync and an authenticated history read before rollout.

The [upgrade test](../tests/managed/test_database.py) starts at schema 2 with
a policy, two principals and an installation report. It checks refusal
before migration, two simultaneous migrators, data preservation, a new
publication and refusal of a newer schema. Legacy reports without key
information show `unverified` until the next successful sync.

Use a separate restored database with the matching previous build if an
upgrade must be abandoned. Reconcile all post-backup changes. Editing
migration rows to force a downgrade is unsupported.

## Prepare a recovery point

1. Keep the signing key in a separate protected backup. Record the active
   public key and any pending rotation. Keep the original policy files for
   each generation, including whitespace. Preserve a record of credential
   changes separately from the database.
2. Pause writes for a matching archive and inventory. With the operator
   connection set to the source, run the commands below for a dedicated
   database named `source`. Use a private, empty directory. PostgreSQL tools
   use their normal connection settings. The Gjallarhorn CLI uses
   `GJALLARHORN_DATABASE_URL`. Verify they point at the same database.
   Repeat inventory for each organization.

```sh
umask 077
gjallarhorn control inventory --org pilot > pilot.json
pg_dump -Fc -f gjallarhorn.dump source
```

3. Protect the archive, inventories and source files. The archive contains
   policy commands, audit events and credential digests. The inventory
   lists identity status, review settings, proposal and decision metadata,
   rollout IDs and membership, fallback hashes, organization reviewer
   rosters and signatures, and SHA-256 digests of the exact policy bytes.
   Schema 18 also records row counts and ordered SHA-256 digests of agent
   registrations, model catalogs, model proposals and decisions,
   usage reservations, comparison counters
   and finding updates. Compare these with the same PostgreSQL major version.
   Separately back up the operator registry, provider credentials and
   webhook cursors. Reconcile today's spending after a restore before
   re-enabling model access. Reconcile downstream ticket IDs before
   resuming webhook delivery because restoring an older sequence can
   reuse serials assigned after that recovery point.
   Save updated inventories after policy or credential changes to identify
   differences from the recovery point.

## Restore and reconcile

Use the PostgreSQL 16 [archive](https://www.postgresql.org/docs/16/app-pgdump.html)
and [restore](https://www.postgresql.org/docs/16/app-pgrestore.html) tools
with a trusted archive and a fresh destination. The recovery drill uses one owner.
For a separate [runtime login](database-roles.md#separate-the-database-roles),
ensure the required roles exist and check effective privileges after restore.

```sh
createdb -T template0 recovery
pg_restore --no-owner --exit-on-error --single-transaction -d recovery gjallarhorn.dump
```

1. Point the operator connection at `recovery`. Run `gjallarhorn control
   migrate` and compare the output of `control inventory --org pilot` with
   both the saved inventory and the latest independent reference.
2. Reapply later revocations before accepting traffic. A credential created
   after the archive will be absent. A later token rotation may also be
   lost. Compare credential generations and rotate affected tokens again. Enroll a replacement and distribute
   it securely. Check for reused names and unexpected active principals.
   If the current list is unavailable, keep access closed until all active
   identities have been independently confirmed.
3. Reconcile both team and organization generations. Replay missing
   revisions in order with the original bytes and author identities.
   Changed content under a previously installed generation is rejected.
   Preserve existing client caches during recovery. Reconcile the independent
   review setting, proposal IDs and decisions. A restored open proposal
   might have been rejected after backup. Close disputed items and request
   a fresh review before reopening publication.
   Check the organization reviewer keys and setting generation against
   the independent record. For missing signed publications, regenerate
   the impact plan and obtain fresh approvals on the recovery target.
   Keep the original and recovery records together. Host, port or database
   changes invalidate the old plan and the new evidence will differ.
4. Start the isolated API with the trusted signing key. Reconcile every
   rollout ID before making decisions or accepting syncs. A restored
   canary can report `ready` even after an abort on the original service.
   For a verified later abort, check the exact fallback hash, generation
   and actor. Replay the abort on the isolated API and compare the resulting
   policy bytes. Do not infer a promotion from old installation reports.
   The [canary restore drill](../tests/managed/test_rollout_restore.py)
   covers this case and preservation of two organization signatures.
   Verify an existing client, a revoked identity and the last installed generations. Compare
   inventories again. Reopen access only after discrepancies are resolved.
5. Reconcile [retired event payloads](audit-data.md#retire-older-server-event-payloads)
   against the recovered data before granting access.
6. Check event history separately. Replay retained files with `control
   upload`. Matching request IDs are idempotent. Local queues may already
   have removed acknowledged events newer than the backup. Record any
   gap. This logical backup exercise cannot establish zero data loss.

## Interrupted device activation

Refresh each managed client before enabling upgraded hooks. Beside the
snapshot the client stores a second signed copy with the suffix `.floor`.
Hooks block if the two files differ after a crash or a partial restore.
A refresh checks both copies, including expired assignments, before
replacing them. Reconnect to the trusted service and sync again. Keep
both copies and the lock file together during backup and retirement.
This detects a single-file rollback. Someone able to replace all local
state can restore both files. The central installation report and host
protection remain necessary for independent rollback detection.

## Interrupted audit append

With `audit_chain = true` a hook writes its record first and the chain head
second. If the process is killed in between, the queue holds one record the
head does not know. Every later refresh then reports `broken` and delivers
nothing. Inspect the queue first.

```sh
gjallarhorn control repair-audit --config "$config"
```

The preview changes nothing and lists the request IDs of such records. It
exits 1 if anything else is wrong, for example a changed, missing or foreign
record. Preserve queue, cursor and head in that case and investigate. This
command never repairs them.

After reviewing the list, stop the agents on that device and add `--apply`.
The command saves the complete previous queue beside the audit file as
`*.interrupted-*`, sets the listed records aside and appends one record per
interruption with the same request ID, the verdict `error` and the reason
`engine_failure`. The next refresh delivers them, so the central history shows
each interruption. The verdict in the saved copy is unverified. Keep
that copy as evidence and check with the host whether the action ran.

## Devices ahead of a restored database

After restoring an older backup, a device with an audit chain can be ahead of
the server. Its refresh then fails with HTTP 409. If the local queue still
holds every record after the restored position, replay the whole queue once.

```sh
gjallarhorn control upload --url "$api" --config "$config" --token-file "$device_token"
```

Records the server already has are accepted as retries, the missing ones
follow in order, and normal refreshes continue. If the queue was compacted
after the backup, the server lacks the records in between and keeps returning
409. There is no command to skip that gap. Record the missing range, preserve
queue, cursor and head, revoke the old device identity and enroll the
workstation under a new name with a fresh audit path. A larger
`audit_queue_bytes` keeps acknowledged records longer and shortens this gap.

### Database enforcement in schema 31

Schema 26 permanently removes legacy payload fingerprints. Drain active queues
and review [retirement and retry behavior](audit-data.md#retire-older-server-event-payloads)
before migrating. Rollback requires a pre-upgrade backup.

Run migrations as the dedicated database owner and keep the API on a
separate non-owner login. PostgreSQL checks policy and model decisions
against the stored proposal, reviewer and published contents. A team with
mandatory policy review also needs a matching approved decision at commit.
The model registry still determines whether direct catalog publication is
enabled. PostgreSQL cannot authenticate the human behind an application
principal or check settings held outside the database.

Statement triggers reject changes to existing history by non-owner roles
even after accidental grants to update, delete or truncate. Run retirement
as controlled owner maintenance. The owner and privileged administrators
remain trusted. Protect and independently test backups against mistakes
and intentional destruction. Existing history is not retroactively verified.

A canary abort may restore its exact precommitted fallback even if review
requirements changed during the trial. Schema 23 binds fallback creation
to candidate publication. The rollback must match the stored revision and
policy bytes and share a transaction and actor with the abort. PostgreSQL
does not parse policy TOML. The application validates equivalence to the
stable rules when the trial starts.

## Rehearse the public alpha upgrade

The pilot CI runs all three upgrade paths on Python 3.13 and 3.14.
To repeat the check locally, make sure the published commits for v0.2.0a1, v0.3.0a1 and v0.4.0a4 are available in local Git history. Run
the following in a trusted checkout using the server test environment.

```sh
GJALLARHORN_ALPHA_TEST=1 GJALLARHORN_POSTGRES_TEST=1 \
  .venv/bin/pytest -q tests/managed/test_alpha_upgrade.py
```

The drill runs each pinned alpha source with the current test dependencies
in a child process. It creates a schema 20, 31 or 34 database, publishes an initial
revision and revokes a device. The current service migrates twice and
checks read-only access, denial for the revoked credential and a new
publication. Also rehearse your own packages, PostgreSQL roles, existing
queues and restore plan before a real cutover.

## Interpreting a local recovery measurement

Run the restore test with `pytest -s` to capture a conservative snapshot
age (from the start of the dump to loss) and elapsed recovery through
policy and revocation reconciliation. The test removes its own disposable
source database after saving its expected state. It checks a surviving
case hold and deliberately loses two later changes. A previously revoked
credential can work again until those changes are replayed. Keep the
restored API isolated throughout that interval.

The timer excludes incident detection, obtaining replacement
infrastructure, fetching an off-site copy, key recovery, directory
reconciliation outside this fixture and operator response. Measure those
stages separately on site before accepting a recovery target.

### Contended migrations

The migration owner uses a five-second connection timeout, a 1.5 second
lock wait and a five-minute per-statement limit. Shorter database lock and
statement limits remain in effect. Quiesce writers and check for competing
migration jobs before retrying. The transaction rolls back on timeout.
PostgreSQL advisory locks coordinate cooperating writers. A database login
can still delay operations by holding a conflicting lock. Restrict connectivity
to the dedicated service and operator accounts and monitor sustained lock waits.

### Upgrade order from schema 20, 31 or 34

1. Rehearse on an isolated restore. Record signer fingerprints, pending
   uploads, effective grants, revocations and holds. Drain queues before
   changing reviewer keys. Check reviewer keys and count decision archives
   per team. At 10,000 archives the default limit rejects new deposits
   with HTTP 409. Adjust capacity before restarting writers.
   Retain the old binaries and a verified backup.
2. Finish or abort active trials. Stop all API replicas and writers. Follow [recovery](#upgrade-an-existing-pilot)
   as the migration owner to reach schema 38. Reapply the runtime grants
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

### Update order

1. Upload pending events and back up the database.
2. Stop the old service, [migrate to schema 38](#upgrade-an-existing-pilot)
   and reapply the runtime, baseline review and operator read grants.
3. Start the central services and update export and receipt readers.
4. Update reviewers together with their clients. The new service accepts events
   from v0.4.0a7 clients under the new confirmation defaults.

To return to v0.4.0a7, restore the backup from before the migration.
