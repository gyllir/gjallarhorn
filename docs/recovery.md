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
   aggregate and per-device usage reservations, comparison counters
   and finding updates. Compare these with the same PostgreSQL major version.
   Lists and digests do not depend on the locale or date format of the database.
   Save them again after updating from v0.5.0a5 or earlier, which used its locale.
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

Creating the database needs a login with `CREATEDB`, which the owner of the tables may not
have. An administrator can create it for the owner with `createdb -O OWNER -T template0 recovery`.

```sh
createdb -T template0 recovery
pg_restore --no-owner --exit-on-error --single-transaction -d recovery gjallarhorn.dump
```

1. Point the operator connection at `recovery`. With the build that matches the archive,
   compare the output of `gjallarhorn control inventory --org pilot` with the inventory
   saved with it. Then use the current build to run `gjallarhorn control
   migrate` and compare again with the latest independent reference. A migration to schema 40
   [changes the digest of `budget_grants`](upgrade.md#compare-the-recovery-inventory). It can
   also differ from an earlier migration of the same archive if grants have expired since.
   For this table, rely on the comparison before the migration. After a migration, reapply
   the [runtime grants](../examples/runtime-grants.sql) for every login pair with the same
   options as before. Do this before you start any service.
2. Reapply later revocations before accepting traffic. A credential created
   after the archive will be absent. A later token rotation may also be
   lost. Compare credential generations and rotate affected tokens again. Enroll a replacement and distribute
   it securely. Check for reused names and unexpected active principals.
   If the current list is unavailable, keep access closed until all active
   identities have been independently confirmed.
3. Start the isolated API with the trusted signing key. Only operators may reach it.
   Team revisions, proposals and reviews need this API. Then reconcile both team and
   organization generations. Replay missing revisions in order with the original bytes
   and author identities. While a canary is active, the server refuses every other
   revision of that team, so decide each rollout as described in step 4 when its turn
   comes. An abort creates the next generation itself. Repeat a canary that started after
   the backup with its original devices and rollback file. Changed content under a
   previously installed generation is rejected. Devices before v0.5.0a9 compare only the
   generations of additional teams, so
   compare those policy bytes with your independent records yourself.
   The current build refuses a new revision with a number for `escalate`, which releases up to
   v0.5.0a8 accepted. Look for one before the migration in step 1. Replay these revisions
   and all before them with the build that matches the archive, then migrate. Without that
   build, publish the rules with `true` or without `escalate` until the generation is higher
   than on any device. Devices refuse other content under a generation that they already
   have, so they keep their last assignment until then and block once it expires.
   A revoked author can no longer publish. Do not reactivate the account. Restore a later
   recovery point that contains the revision, or let another authorized author publish the
   same bytes and record the original author separately.
   Preserve existing client caches during recovery. Reconcile the independent
   review setting, proposal IDs and decisions. A restored open proposal
   might have been rejected after backup. Close disputed items and request
   a fresh review before reopening publication.
   Check the organization reviewer keys and setting generation against
   the independent record. For missing signed publications, regenerate
   the impact plan and obtain fresh approvals on the recovery target.
   Keep the original and recovery records together. Host, port or database
   changes invalidate the old plan and the new evidence will differ.
4. Reconcile every rollout ID before making decisions or accepting syncs. A restored
   canary can report `ready` even after an abort on the original service.
   For a verified later abort, check the exact fallback hash, generation
   and actor. Replay the abort on the isolated API and compare the resulting
   policy bytes before you publish later revisions. Do not infer a promotion from old
   installation reports. A verified promotion needs current reports, so let only the test
   devices sync with the isolated API first. This works only while none of them has installed
   a later generation than the canary. Otherwise its sync fails with `Stale or conflicting
   snapshot`, its report stays missing, and the open canary blocks the later revisions.
   Restore a later recovery point that contains the promotion. This keeps all queued
   records. If there is none, see [a promotion that cannot be repeated](#a-promotion-that-cannot-be-repeated).
   The [canary restore drill](../tests/managed/test_rollout_restore.py)
   covers this case and preservation of two organization signatures.
   Verify an existing client, a revoked identity and the last installed generations. Compare
   inventories again. Reopen access only after discrepancies are resolved.
5. Check event history separately. Replay retained files with `control
   upload`. Matching request IDs are idempotent. Local queues may already
   have removed acknowledged events newer than the backup. Record any
   gap. This logical backup exercise cannot establish zero data loss.
6. Restore missing deposits in the [decision vault](decision-vault.md) after the events.
   `control archive-sync` sends only files with a pending marker, and a deposit that the
   server confirmed after the backup no longer has one. Send each retained `*.sealed` file
   again with the command below, except for deposits that were retired. Its name without the
   suffix is the challenge. The event with the same `confirmation.challenge` has the
   request ID. Repeating an existing deposit is harmless. Compare the returned `sha256` with
   your delivery records. Then place later holds again with `control archive-hold`. Findings
   opened after the backup are missing too. Set a hold for each receipt that an unresolved
   one protected.
7. Only then reconcile [retired event payloads](audit-data.md#retire-older-server-event-payloads),
   before you grant access. A retirement permanently erases a receipt whose hold or
   finding is still missing. The restored database again contains events that were retired
   after the backup. An event that also arrived after the backup is new for this server. The
   replay stored it with the current receipt time, and the original cutoff no longer covers
   it. Restore a later recovery point that knows the retirement. If there is none, retire
   these events again with a cutoff after the replay, which is the next UTC day at the
   earliest. That cutoff also covers every older event of the team. The preview shows only
   counts. Export the events up to the same cutoff and compare their request IDs with your
   independent retirement records and holds before you apply the plan. If it would erase
   other events, do not apply it, keep access closed and record the difference.

```sh
gjallarhorn control archive-upload --url "$api" --config "$config" \
  --token-file "$device_token" --request-id "$request_id" --challenge "$challenge"
```

### A promotion that cannot be repeated

Use this only without a recovery point that contains the promotion, because audit history
is lost. Abort the canary and record that the original was promoted. Then publish the later
revisions with their original bytes. Each gets a generation one higher than before, so the
devices accept the last one.

The server now limits the promoted revision to the test devices for good, and its ID cannot
be published again. This affects queued records that it has not stored yet.

| Records | Result |
| --- | --- |
| Other devices of the team, under the promoted revision | Refused with HTTP 422 |
| Devices with this team as an additional team, under the generation of the canary | Refused with HTTP 422 |
| The same devices, under a later generation | Checked against the revision before it, because the numbers moved. Refused with HTTP 422 if they do not fit, otherwise stored with the wrong revision of this team. |
| Test devices, and all devices of the team under later revisions | Accepted |

Each refused record stops the queue of its device. Handle one after the other as
[a refused audit record](#a-refused-audit-record) with `control set-aside`, or remove it on a
device without an audit chain. The server never stores their content, so keep the copies of the
queues with the case. Note the affected generations there as well, because nothing marks
the records with a wrong revision.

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

With `audit_queue_bytes` the queue drops delivered records from its start. The
preview therefore cannot tell whether records are missing there, for example after a
partial restore. Compare the lowest `chain.number` in the queue with `position`
of the device in the server table `audit_heads`. If it is more than one higher, the
server lacks the records in between.

After reviewing the list, stop the agents on that device and add `--apply`.
The command saves the complete previous queue beside the audit file as
`*.interrupted-*`, sets the listed records aside and appends one record per
interruption with the same request ID, the verdict `error` and the reason
`engine_failure`. An interrupted record that names no policy revision, for example
`invalid_event`, keeps its reason. For these compare the request IDs with the saved list. A matching delivery cursor carries over when the acknowledged
prefix is unchanged. The log and cursor are replaced separately. If repair
itself is interrupted, check the cursor with `control status` before resuming
delivery. The next refresh delivers pending records, so the central history
shows each interruption. The verdict in the saved copy is unverified. Keep
that copy as evidence and check with the host whether the action ran.

## A refused audit record

If the server refuses a record with HTTP 422, the device keeps it and every later
record. `control refresh` names the request ID. Delivery does not resume by itself.
A full queue then blocks actions, and confirmations that need a central receipt fail
on devices with an audit chain.

First look for the cause. Update the server if it is older than the device. If the
update of the server caused the refusal, a corrected release accepts the record again
and nothing is lost. Otherwise stop the agents and the scheduled refresh on that
device and copy queue, cursor and head. Keep the copy as evidence, because the server
never stores the content of the refused record.

**With `audit_chain = true`** an operator with the owner login of the database lets the
server continue after this one record. Use the same release as the server.

```sh
gjallarhorn control set-aside --org demo --team Payments --device workstation \
  --request-id "$request_id" --case case-7 --queue "$copy_of_audit_jsonl"
```

The preview changes nothing and shows the number of the record and the reason for the
refusal. The command works only if this record is the next one in the chain on the server
and the server still refuses it. It never changes stored records. Repeat it with `--apply`,
then replay the queue once on the device and start agents and refresh again.

```sh
gjallarhorn control upload --url "$api" --config "$config" --token-file "$device_token"
```

If the refused record is the last one, the replay ends with 409. Run an allowed command
through the hook and replay again. Devices up to v0.5.0a5 cannot step over the record.
Update them first.

The gap stays visible. The team report and the **Devices** page of the console show the
record numbers, also while the status is `intact` and after the device is revoked. The
report calls them `set_aside`. If
[operations and reports](database-roles.md#split-audit-access-across-services) use separate
logins, `control integrity` and its SIEM feed run on operations and **cannot** show the
gap. Record it in the case. The table `decision_holds` keeps the case, the database login
and the time. Exports count the ID as `retired`.

**Without an audit chain** remove the record on the device. Keep a separate copy of the
queue for each refused record, because the server never stores its content.

```sh
umask 077
copy="$audit.refused-$request_id"
test ! -e "$copy" && cp -p "$audit" "$copy" &&
  grep -vF "$request_id" "$copy" > "$audit.new"
diff "$audit" "$audit.new"
```

Continue only if `diff` shows exactly this one record as removed. Write into the existing
file, so the delivery cursor stays valid.

```sh
cat "$audit.new" > "$audit" && rm "$audit.new"
```

Record the request ID in the case. The next refresh delivers the later records. The server
cannot show this gap.

## Devices ahead of a restored database

After restoring an older backup, a device with an audit chain can be ahead of
the server. Before you reconnect devices, stop their scheduled refresh and copy
queue, cursor and head. A refresh resumes at its cursor and can remove records
that it delivered before the restore. An idle device even reports success although
records are missing. It then shows `"acknowledged": 0` and `"integrity": {"status":
"pending"}`. With new records its refresh fails with HTTP 409. Replay the
whole queue once on every device with an audit chain. Then start the refresh again.

```sh
gjallarhorn control upload --url "$api" --config "$config" --token-file "$device_token"
```

Records the server already has are accepted as retries, the missing ones
follow in order, and normal refreshes continue. Devices after v0.5.0a5 step over
records that the server [retired](audit-data.md#retire-older-server-event-payloads).
They also report an error if the queue is empty and the server lacks records.
Older devices stop with HTTP 409 at a retired record and report success for an
empty queue. Update them first or compare their head with a heartbeat from
`control refresh`. If the last record itself is retired, the replay ends with 409 as
well. Then run an allowed command through the hook and replay again. The server accepts
the new record only if it knows all earlier ones, so a successful replay shows that
nothing is missing. A failed request without a `pending` status proves nothing.

Devices **without** an audit chain need the same steps before their refresh runs
again. Stop it, copy queue and cursor and replay the whole queue once. Their refresh
cannot notice the gap. It continues at its cursor, reports success and can later
remove the missing records. The replay stops with 409 at a retired record. In that
case [separate the records](audit-data.md#retire-older-server-event-payloads) that the
server already had and keep the copy.

With an audit chain, a compacted queue also works if its first record follows the restored
position or lies before it. Otherwise the server lacks the records in between and keeps
returning 409. **Without** an audit chain the server accepts the remaining records and
nothing reports the gap. Compare them with an independent export or SIEM copy and record
what is missing. Such a device can keep its identity.

For the gap in a chain there is no command to skip it. Record the missing range, preserve
queue, cursor and head, revoke the old device identity and enroll the
workstation under a new name. Use a fresh private directory for configuration,
signed cache, audit log and cursor, because the old cache belongs to the old
identity. A larger
`audit_queue_bytes` keeps acknowledged records longer and shortens this gap.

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
