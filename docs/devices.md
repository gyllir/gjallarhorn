# Operate managed devices

Keep an enrolled workstation current, deliver its audit records and detect
changes to its installation. [Enroll the device](organization-rollout.md#prepare-a-device)
first. `$state` is its private configuration directory.

**A managed device needs a valid signed assignment in every mode.** A missing,
expired or corrupt snapshot blocks even in observation mode because the
organization minimum cannot be verified. Complete the first sync before hook
registration and refresh before the one-hour expiry.

## Refresh without a long-running client

For scheduled use run `control refresh` with the same arguments as `sync`.
It attempts sync first, then sends up to 100 pending events even when
sync fails. Either failure results in a nonzero exit. The first failure is
the reported cause. Stderr names later upload and heartbeat failures
separately. A failed upload
leaves a successfully installed policy in place. The private `.cursor` file beside the log advances only after each server
acknowledgment. If a response is lost, the server recognizes an identical
retry. Invalid lines stop delivery. Resolve the cause and preserve the log
before attempting recovery. Use `upload` to replay the current file from
the beginning. Without `audit_chain` it leaves the cursor unchanged. With
`audit_chain = true` a complete replay moves the cursor to the end of the replayed
records. Copy the cursor first if you need it as evidence.

If the cached snapshot cannot be verified, sync identifies the file
and preserves it. Stop the refresh timer and check the device scope,
signer pins, clock and known-good generations before restoring a trusted
copy. Deleting the cache loses local rollback protection. If the error first
appears after a client upgrade, the new version may refuse a rule in the cached
policy. Publish a corrected revision, reinstall the previous client version, run
`control refresh` and check the revision with `control status` before you upgrade
again. This keeps the rollback protection. If trust cannot
be recovered, revoke the device and provision a new identity.

Clients now normalize omitted ports to 443 for HTTPS and 80 for HTTP.
Regenerate plans made with an omitted port. Old cursors with that spelling
may replay acknowledged events once, subject to normal deduplication.

The [service](../examples/systemd/gjallarhorn-refresh.service) and
[timer](../examples/systemd/gjallarhorn-refresh.timer) illustrate a local
user service running roughly every two minutes. Adjust paths before use.
The CLI does not install these units. Keep the token readable only by the
device account. The process refreshes outside the hook's critical path.
An unattended client must monitor failures and log space. Drain the backlog
before rotating a log. The cursor detects common file replacements and
truncations but cannot recover a deleted log. A cursor or chain head without
its log causes refresh to fail and offline status to report a missing queue.
For unchained logs, pause writers and refresh,
drain the queue, then install a private empty replacement before resuming.
Never truncate a chained log to silence a refresh error.

## Inspect a device offline

Use the managed client and the same absolute config path and URL as
`refresh`. This read-only command needs no token. It uses the origin
only to interpret the local delivery cursor.

```sh
gjallarhorn control status --config "$state/device.toml" --url http://127.0.0.1:8765
```

The report shows device scope, mode, verified revisions, remaining local
lifetime in seconds and which key pin matched. An incompatible device mode
or client version makes the policy invalid. So does a
[personal policy](policy.md#layer-rules) that the hook could not load. `personal`
then says whether it is `missing`, `unavailable` or `invalid`. The command checks up to 100 pending
audit records for the right shape and device scope. `pending_bytes` covers
the entire remaining file. `more_pending` indicates records beyond this
bounded check. `cursor: replay` means refresh would start at byte zero,
for example after compaction or an origin change.

Exit 0 means the policy is valid and the inspected queue is empty or
readable with room under its configured limit. Exit 1 indicates an error
or a warning, including 4 KiB or less of configured queue space remaining.
A concurrent file change can yield `changed`. Retry after the writer
finishes. Preserve a damaged queue before repair. The check never creates
state, contacts the server, tests write access or verifies free disk space.
It cannot prove delivery, policy freshness on the server or hook registration.

## Deliver a group of audit events

The default sends one event per request. With a matching server version,
`control refresh` and `control upload` accept `--batch-size` from 1 through
10. The next example sends at most five records in each request.

```sh
gjallarhorn control refresh --url http://127.0.0.1:8765 --config "$state/device.toml" --token-file "$state/laptop.token" --batch-size 5
```

The client validates each local record before sending a group. The server
checks team, device, historical revisions and request IDs for every item
in one transaction. A rejected record rolls back all new inserts in that
group. If the server refuses the content of a record (HTTP 422), the client sends
the group again one by one, so the records before the refused one still arrive.
Existing receipts from earlier calls remain intact. The response
must acknowledge every ID in input order. A lost or inconsistent response
leaves the cursor at the previous confirmed boundary. Replaying a group
with identical payloads is safe. A final single record uses the original
single-event endpoint, except for a queued
[receipt-bound approval](organization-rollout.md#late-records-after-a-policy-change).

A refresh still processes at most 100 records. A full upload still starts
at the beginning. To narrow down a failure,
retry with the default batch size and preserve the log. The client never
silently skips an invalid event. An old server can reject the batch
endpoint. Update the server first or use the default. See the [local timing
comparison](performance.md#comparing-audit-delivery).

## Limit the local queue

By default the JSONL file retains all entries. To use it as a bounded
queue, set `audit_queue_bytes = 8388608` at the top level of the managed
configuration, before `[managed]`. The accepted range is 65,536 through
16,777,216 bytes. Start with a fresh file or preserve the previous log
separately after draining it. Stop writers during the change. Every process
using the file must share the same configuration. Use a private local
filesystem with space for a second copy of the queue during compaction.

This setting opts into local deletion of delivered events. Each append is
serialized and flushed. During `refresh`, once receipts cover half the
configured capacity or available space drops to 4 KiB, the uploader
atomically replaces the file with its unacknowledged tail. It holds a
separate `.guard` lock only for local operations. The next upload begins
at the start of the replaced file. A full `upload` never prunes the file.
The server must retain acknowledged events for as long as you need them.

If the queue fills, the hook reports `audit_unavailable` on stderr.
Enforcement and delegation block. Observation leaves the host in charge,
so an event can be missed. Restore connectivity and repeat `refresh` to
drain the backlog. A full filesystem can prevent cursor writes or file
replacement. Reserve space and monitor errors separately.

If the OS reports a partial append on the bounded queue, the hook attempts
to remove its own incomplete suffix under the writer lock. It reports an
audit failure even when cleanup succeeds. Unexpected file growth, process
termination or a failed cleanup can leave an incomplete line. The default
unbounded log has no shared writer guard and does not attempt truncation.
Preserve any damaged log and stop its writers before investigating. Check
the local queue after recovery and reconcile with server receipts.

## Signed upload acknowledgements

Upgrade the API before the device CLI. Every new audit upload, batch and
decision deposit asks for a signed acknowledgement using a fresh
`X-Gjallarhorn-Nonce` header. Preserve that header through reverse proxies.
The device checks its configured policy signing keys, scope, request path,
nonce, canonical payload digest and returned identifiers or archive digest.
Unsigned responses from older servers leave the local queue pending.
Legacy callers without the header receive the previous response format.
A receipt attests to API acceptance. It cannot prove host execution or
guarantee that the database retains the record indefinitely.

## Audit delivery and installation checks

Upgrade operators, database, API replicas and readers to schema 40 with the
[upgrade procedure](upgrade.md#upgrade-an-existing-pilot) before enrolling new
clients. Drain old queues first. Use a fresh managed audit path for
`audit_chain = true`. Put `integrity_manifest = "pins.json"` beside
that setting. The manifest must live in an independently protected
directory. Pin at least the resolved configuration and host settings.
Keep a protected copy of the exact approved settings for recovery.

```sh
gjallarhorn seal-installation --output "$pins" --file "$config" --file "$settings"
gjallarhorn control refresh --url "$api" --config "$config" --token-file "$device_token"
gjallarhorn control integrity --url "$api" --team "$team" --token-file "$reader_token"
```

For offline protection on a fresh chain, set `audit_key_file` alongside
`audit_chain` before signing the configuration. Generate a unique 32-byte
random binary secret per enrollment in a separate private directory.
The hook account must own the file with mode 0600. Keep it outside the
queue and its backups. Never reuse the API token or a reviewer key.

HMAC-SHA256 binds the local head to the enrollment, sequence and final
record digest. Changing a queued record and recomputing the hashes fails
verification without the secret. An existing unsigned head cannot be
upgraded in place. Drain and reconcile the old enrollment before starting
a fresh one with a new key. Restoring a complete older copy or deleting
all local state may still hide an unreported tail. A process with access
to the key can forge a local head. Use [central receipts](organization-rollout.md#require-central-evidence-before-returning-a-confirmation)
for decisions that must reach independent storage before release.

Schedule refresh independently of the hook, more often than every ten
minutes. Review the Devices table. Each receipt links to the previous
digest. The service checks sequence and digest in the transaction that
commits the event. A heartbeat can commit a pending tip before it arrives.
Retries of identical receipts are idempotent. Chained uploads, immediate
receipts and heartbeats take turns using a private `.delivery.lock` file
beside the log. Hooks can still append events. Update all processes sharing
the queue together. A busy lock can delay delivery. If the head advances
during three consecutive checks, refresh reports a busy queue and leaves the
next heartbeat to the next run. Before the first assignment, a device without
a manifest reports `unchecked`. Inspect the following states.

| State | Operator action |
|---|---|
| intact | Confirm host coverage periodically with an independent test. |
| unchecked | No settings check was reported. Verify the manifest configuration. |
| pending | Drain the queue and check again. Investigate persistent lag. |
| missing or stale | A device without `audit_chain` always reports `missing`. Otherwise check enrollment, independent scheduler and connectivity. The default stale threshold is ten minutes. |
| changed | Investigate pins and settings. Preserve evidence before recovery. |
| any state with `set_aside` | An operator [set refused records aside](recovery.md#a-refused-audit-record). The numbers are gaps in the central history. |
| broken, rollback or mismatch | Isolate the client. Preserve queue, cursor, head and server receipts. Reconcile before re-enrollment. |

A managed endpoint task may opt into repair of **one private settings
file** by running the following after reporting drift. It requires a
matching pinned recovery copy. It preserves a changed file alongside the
target with a quarantine suffix. Pinned files can be up to 16 MiB in size. Use a
trusted parent and no concurrent editors. Protect and retire quarantined copies like the original.

```sh
gjallarhorn restore-settings --manifest "$pins" --target "$settings" --source "$known_good"
```

A missing hook cannot report its own absence. Changes before the first
external commitment, a fully compromised endpoint and a compromised
server remain outside this check. Queue and head updates use separate
writes. An interrupted update can require manual reconciliation. Never
reset the head or silently disable chaining to clear an alert.

For TLS client authentication supply `control serve --client-ca-file`
along with the server TLS options. Every TLS connection including probes
then needs a client certificate. Supply `--client-cert` and `--client-key`
on API commands. Use private keys. The enrollment bearer still controls
scope. `--events-per-minute N` limits newly committed events per enrollment
across replicas. The CLI and Helm chart default to 600 per minute per device.
Use `eventsPerMinute` to configure the chart. Zero disables the limit. Set it at least as large as the
upload batch. A 429 rolls back the batch. Keep request rate limits at
the gateway as well.

## Sign expected hook registrations

For managed installations generate a dedicated Ed25519 key on a protected
signing host with `gjallarhorn control keygen --key "$installation_key"`.
Put the printed public key in the top-level `integrity_signer` setting and
set `integrity_manifest` to the final signed file path before capturing pins.
Protect both the config and the verification code through endpoint management.

```sh
gjallarhorn seal-installation --output "$candidate" --file "$config" --file "$settings"
# Transfer only the candidate list to the signing host and review each pin.
gjallarhorn sign-installation --input "$candidate" --key "$installation_key" \
  --registration "$settings" --output "$signed"
```

Check that the approved settings actually register the expected hook for all
required tools. Supply each absolute settings path with a separate
`--registration`. Distribute the signed JSON to the configured path.
The payload contains the format, registration file paths and a map of absolute
paths to SHA-256 digests. The hook and refresh check the complete file bytes,
so even a formatting change requires approval. Recovery with a signed file
requires `restore-settings --signer "$public_key"` alongside the usual flags.
An unsigned replacement fails when the public key is pinned.

An endpoint file monitor can watch every path in `payload.files` and compare
its hash with the approved inventory. For example, generate a Wazuh syscheck
entry for each path using the site's XML encoder, such as
`<directories realtime="yes" check_sha256sum="yes">/etc/gjallarhorn/device.toml</directories>`.
Use a separately trusted copy for that inventory. Never automatically sign
pins supplied by an endpoint. This check covers changes to approved files.
It cannot attest that a host invoked a missing hook or ran the verifier.

## Require a managed installation

The organization can require signed pins in a version 3 baseline. Replace
the placeholder with the same Ed25519 public key used for the manifest.

```toml
[installation]
signer = "<64 lowercase hex characters>"
on_registration_change = "block"
stale_minutes = 10
```

With this section present a missing manifest, wrong signer, invalid
signature, changed device configuration or changed non-registration file
blocks the hook. The default `block` also stops a changed or missing
registration. A registration that became a link or cannot be read counts as
changed. During deployment `report` lets an invoked hook warn on
stderr and continue normal policy evaluation for that specific drift.
The next refresh reports a still-present discrepancy and exits with an
error. A short-lived discrepancy between refreshes may escape central
reporting. For independent coverage use endpoint monitoring. Store
registration files separately from executable code and configuration.

Set the fleet threshold from 1 to 43200 minutes. This changes freshness
classification only. Schedule refresh through the organization's existing
scheduler. Stale and missing signals always mean unknown availability.
The endpoint platform correlates independent online evidence before
escalation. Enable the Wazuh or Splunk export separately.

## Historical receipts and offline limits

An uploaded event describes the team revision the client cited. Intake can
accept delayed events after a new revision is published. There is no team
revision age cutoff on historical intake. Current reviewer authorization
and applicable organization checks still apply. A valid receipt does not
prove the latest policy was present when the action was requested.

Signed snapshots live for at most 3600 seconds. A process with control of
local state may restore an older, still-valid snapshot and its local markers.
Protect the endpoint and monitor revision drift independently. Availability
of a Git server alone establishes neither control API reachability nor freshness.
Use online receipts for decisions that must reach the service before release.
Test disconnected operation and renewal before rollout.

Use v3 policies to enforce the command review length limit. A deployment
using only legacy v1/v2 policies has no such limit. Preserve native host
protections and verify the installed hook independently.
