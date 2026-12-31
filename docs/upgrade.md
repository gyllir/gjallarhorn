# Upgrade a managed installation

Standalone workstations need no database. Follow the
[workstation upgrade](install.md#stop-upgrade-or-troubleshoot) there. The
[changelog](../CHANGELOG.md) lists what changes in each release. Take a
[recovery point](recovery.md#prepare-a-recovery-point) first.

## Upgrade an existing pilot

Update the service before devices. Older intake rejects `observe` records
with a mandatory `block` for `minimum_mode`, `upgrade_required` or
`judge_required`. The updated service accepts records from older devices.
Restart the local reviewer with the updated version before upgrading the hook.
Older reviewers reject fractional challenge expiration times.

Before you publish a `file.patch` rule with more than 64 paths, upgrade all clients that
receive it, also through an additional team. Clients up to v0.5.0a8 refuse the whole
assignment and block once their cached one expires.

Before deploying clients with [action classes or incident capture](audit-learning.md),
replace all API replicas and update export and reconciliation tools.
Older strict readers reject the optional fields and older team views can
return them. Preserve pending queues and check upload with one device first.

When upgrading from builds through `96dfad4`, stop all old API instances
before starting new ones. The lock shared between installation reports
and canary promotion changed. Mixing versions loses this coordination.
Finish or abort active trials before the transition.

Migrate to schema 40 in this order:

1. Stop all previous API replicas and operator writers. Older
   writers cannot account for split assignments during a canary.
2. Capture a [recovery point](recovery.md#prepare-a-recovery-point). Keep the
   matching application build, key and configuration.
3. Install the updated server and save the
   [first inventory](#compare-the-recovery-inventory) of each organization.
4. Run `gjallarhorn control migrate` with the operator connection.
5. Reapply the [runtime grants](../examples/runtime-grants.sql) for each team login pair
   with the same options as before. The script withdraws access to the organization report
   unless you pass `-v organization_reports=true` again. Without `organization` and `team`,
   both services stay locked. Reapply the [review](../examples/baseline-review-grants.sql)
   and [operator read](../examples/operator-read-grants.sql) grants as well.
6. [Compare the inventories](#compare-the-recovery-inventory) and save the new reference.
7. Start both services. Retire the earlier shared operations login.

Schema 35 adds the team integrity credential. Schema 36 records the peer generation list.
Sync clients with additional teams before relying on rollout status.
Schema 37 supports earlier expiry for budget approvals. Existing grants
keep their previous deadlines. Schema 38 marks received confirmations that
the current organization policy no longer accepts. It also protects the
history of baseline reviewers from changes by service logins.
Schema 39 records monthly spending above the allocation when a new reserve
grant is issued. Earlier tickets keep their original limits because past
spending at issue is unknown. Schema 40 records how much of each reserve grant is used,
so an expired grant no longer reduces the others. Grants from before the migration keep
their earlier limits. For these grants, the migration sets `spent` in `budget_grants` to
the amount that the earlier limit no longer permits. Expired grants and those of past
months count as fully used. Do not read these values as actual consumption. The usage
records in `judge_usage` are unchanged. The API login now needs to update this one column. Without the
reapplied runtime grants, model calls that use a grant fail. A server built for schema 39
refuses schema 40 and the updated server refuses schema 39. Test both direct SQL visibility and the
team endpoints after the switch. Restore the complete backup and matching
service versions if rollback is necessary.

### Compare the recovery inventory

Schema 40 adds a column to `budget_grants`. If an organization has reserve grants, their
digest in the [recovery inventory](recovery.md#prepare-a-recovery-point) changes and an
older reference no longer matches.

Keep all writers stopped until the comparison is complete, because every model call changes
the inventory. Create both inventories with the updated build. It can read databases
from schema 34. For schema 20 or 31, check the inventory after the migration against your
records. v0.5.0a5 and earlier sort by the locale of the database, so their
inventories can differ without any change to the data.

1. Before you install the updated build, compare an inventory from the previous build with
   your last reference and resolve any difference.
2. Before you migrate, run `gjallarhorn control inventory` of the updated build
   for each organization and save the output.
3. After the migration, run the command again before you start the servers.
   Only `recovery_digests.budget_grants.sha256` may differ. Its `rows` value stays the same.
4. Save this output as the new reference. Keep the old one with the backup from before
   the migration.

If you migrate the same backup again later, `spent` can differ for grants that have expired
since the first migration or whose month has ended. The digest of `budget_grants` then
differs from the reference of the first migration. Check the restored data against the
inventory from before the migration.

### Check earlier versions and capacity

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

**Send all queued records before upgrading the server.** The server
rechecks exact matches against the cited policies. If the current detectors
disagree, it repeats the check as an older device could have read the command:

- Classes expanded since a5 do not count. They include `git.clean`,
  `cloud.delete`, `docker.volume_remove` and `scheduler.modify`.
- For commands passed to `ssh`, `watch`, `find` and similar tools, classes that
  come only from the inner command do not count. A separate local
  `git push --force` still counts.
- A command behind an option that the older release could not skip stays unread.
  For v0.5.0a8 these are switches with a value, such as
  `helm --debug=true uninstall demo`. Earlier releases also stopped at most
  `sudo` options, such as `sudo -i`.
- A denied chain counts only if one spelling fits all its steps, with or without
  wrappers and global options. A denial of
  `git status && sudo systemctl status app` therefore does not contradict an allowed
  `git -C app status && sudo systemctl status app`. PowerShell names without
  a directory or extension are compared after the submitted ones.

The server logs `earlier_reading` with the request ID and keeps the original
decision. A confirmation that waits for its release never gets this second
check. It has to hold with the current detectors.

This check is an approximation, because a record contains neither the command
nor the classes that the device found. It can accept a decision that an older
device would not have made. For an expanded class such as `file.remove`, the
server cannot tell that older devices already recognized a particular command
such as `rm -rf /srv/data`. It can also refuse a genuine record, for example for
a rule on `setsid -fw git status` from v0.5.0a7, or a PowerShell review if the
same team denies an alias that was not used. A refused record gets HTTP 422 and
[stops the delivery](recovery.md#a-refused-audit-record) of all later records of that
device.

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

Check `GET /health/ready` at the address that the service listens on, with a host name
from its certificate and your CA file. A service on a private address does not answer
on loopback. A 200 response means PostgreSQL is
reachable and the recorded migration versions match the running build.
The endpoint requires no token and returns only a readiness flag. With
`--client-ca-file` the connection still needs a client certificate and key.
A connection failure or version mismatch yields 503. Requests to the team
and device endpoints use the same schema check. A successful readiness
probe cannot verify the actual table definitions, grants or issuer setup.
Check a real client sync and an authenticated history read before rollout.
With `--specialists-only` the history read returns 403. Run `control show` with a policy
credential instead. With separate services also run
[`control finding-status`](findings.md#check-the-queue-from-a-trusted-admin-session)
with a responder credential against Reports.

The [upgrade test](../tests/managed/test_database.py) starts at schema 2 with
a policy, two principals and an installation report. It checks refusal
before migration, two simultaneous migrators, data preservation, a new
publication and refusal of a newer schema. Legacy reports without key
information show `unverified` until the next successful sync.

Use a separate restored database with the matching previous build if an
upgrade must be abandoned. Reconcile all post-backup changes. Editing
migration rows to force a downgrade is unsupported.

## Return to v0.5.0a5

This applies to v0.5.0a6, which uses the same schema 39. A database on schema 40 needs the
backup from before its migration. From v0.5.0a6 the service can go back without a restore.
Expect these limits until you update again:

- v0.5.0a5 accepts requests with model settings up to 256 KiB. A larger catalog stays active
  and readable, but a request above that size gets HTTP 413. A smaller replacement works.
- A stale model proposal that a newer one replaced is open again after the newer one is
  decided. A model administrator who is a different person from its author has to reject it.
  If there is none, add one to the registry.
- Records that only the newer service accepts stop the upload of the device again. The
  queue continues after the next update.

## Upgrade from v0.4.0a5, a6 or a7

These releases use schema 37.

1. Upload pending events.
2. Follow the [procedure above](#upgrade-an-existing-pilot) to stop the old service, back up
   and migrate to schema 40, reapply all grants and compare the inventories.
3. Start the central services and update export and receipt readers.
4. Update reviewers together with their clients. The new service accepts events
   from these clients under the new confirmation defaults.

To return to the previous release, reinstall it and restore the backup from before the migration.

## Upgrade from v0.4.0a4 or earlier

These releases use schema 20, 31 or 34.

1. Rehearse on an isolated restore. Record signer fingerprints, pending
   uploads, effective grants, revocations and holds. Drain queues before
   changing reviewer keys. Check reviewer keys and count decision archives
   per team. At 10,000 archives the default limit rejects new deposits
   with HTTP 409. Adjust capacity before restarting writers.
   Retain the old binaries and a verified backup.
2. Finish or abort active trials. Follow the [procedure above](#upgrade-an-existing-pilot)
   as the migration owner up to the inventory comparison. Keep both services stopped
   and retire the shared operations login. Check a denied cross-team read. Never grant the
   API ownership to fix missing permissions.
3. Start both central services. Verify TLS, readiness and an authenticated
   request. Enroll a pilot device and sync before generating hooks using
   the [workstation instructions](install.md). Verify both decisions and
   receipt delivery. Stage the minimum version last. Older clients without
   a version header can lose access to assignment updates.
4. On failure stop new writes, preserve post-backup records separately,
   restore the matching database and binaries and reconcile decisions,
   holds and revocations before resuming. Never edit schema history.

## Database enforcement in schema 31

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

## Contended migrations

The migration owner uses a five-second connection timeout, a 1.5 second
lock wait and a five-minute per-statement limit. Shorter database lock and
statement limits remain in effect. Quiesce writers and check for competing
migration jobs before retrying. The transaction rolls back on timeout.
PostgreSQL advisory locks coordinate cooperating writers. A database login
can still delay operations by holding a conflicting lock. Restrict connectivity
to the dedicated service and operator accounts and monitor sustained lock waits.

## Rehearse the public alpha upgrade

The pilot CI runs all four upgrade paths on Python 3.13 and 3.14.
To repeat the check locally, make sure the published commits for v0.2.0a1, v0.3.0a1, v0.4.0a4 and v0.4.0a7 are available in local Git history. Run
the following in a trusted checkout using the server test environment.

```sh
GJALLARHORN_ALPHA_TEST=1 GJALLARHORN_POSTGRES_TEST=1 \
  .venv/bin/pytest -q tests/managed/test_alpha_upgrade.py
```

The drill runs each pinned alpha source with the current test dependencies
in a child process. It creates a schema 20, 31, 34 or 37 database, publishes an initial
revision and revokes a device. The current service migrates twice and
checks read-only access, denial for the revoked credential and a new
publication. Also rehearse your own packages, PostgreSQL roles, existing
queues and restore plan before a real cutover.
