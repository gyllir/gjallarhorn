# Central custody of sealed decisions

This optional store accepts one encrypted document for one live confirmation
receipt. It supplies a second copy outside the workstation. The reviewer
still requires durable **local** storage before permitting the exception.
Central delivery follows later and needs explicit scheduling. A machine
can disappear before upload. Monitor missing copies separately.

## Enable only on an approved collector

Follow the [upgrade procedure](upgrade.md#upgrade-an-existing-pilot) to **schema 40**. Use
[restricted service credentials](database-roles.md#separate-the-database-roles).
Grant the extra column privileges only to the API runtime that accepts deposits.

```sh
psql -X -v runtime_role=pilot_runtime -f examples/archive-ingest-grants.sql
```

Add `--decision-vault` to `control serve` on that collector. It is off by
default. Set a request size limit of at least 3 MiB on the authenticated
route and enforce upstream rate and storage limits. The runtime can insert
an envelope and check its SHA-256. It has no grant to read ciphertext,
alter it, remove it or inspect holds and export history. There is no HTTP
read route for the encrypted records. Database owners can access ciphertext.
Keep decryption keys outside the service and database.

## Deposit after audit delivery

Enable the [reviewer archive](decision-evidence.md) on the device.
After the ordinary audit receipt has been acknowledged, supply the
request ID and confirmation challenge digest from that receipt.

```sh
gjallarhorn control archive-upload --url "$origin" --config "$config" \
  --token-file "$device_token" --ca-file "$ca" \
  --request-id "$request" --challenge "$digest"
```

Keep the returned ciphertext SHA-256 with the delivery record. A retry
of the same bytes succeeds. A different payload at the same identity,
a retired event or a missing matching receipt fails. The collector checks
size, framing and receipt association. Only the custodians can establish
decryptability and signature validity. A faulty or compromised client can
supply unusable bytes. Preserve the local copy until independently verified.

## Protect and fetch one case

Run with a dedicated operator database connection. Set a hold before
investigating. It can cover a live receipt even before a deposit arrives.

```sh
gjallarhorn control archive-hold --org demo --team Payments --device workstation \
  --request-id "$request" --case C42
gjallarhorn control archive-fetch --org demo --team Payments --device workstation \
  --request-id "$request" --case C42 --purpose investigation --output review.sealed
```

The fetch command prints the challenge digest and records the database
session user, case and purpose before writing a new private file. A file
failure may leave an export record. Protect the database separately.
Direct SQL by a privileged operator can bypass CLI logging. Pass only the
encrypted file to the first custodian for [case release](decision-evidence.md#investigate-one-exception).
Keep the signed account register separate.

## Retire explicitly

Release a specific hold with the same hold command plus `--release`.
The original case label cannot be reused for a second hold on that receipt.
Any other active hold still protects it. A hold covers the live receipt
and central copy only. Apply equivalent controls to backups, local files,
external exports and SIEM retention.

`control retire-events` excludes active holds, receipts linked to unresolved findings
(including accepted risks) and, by default, receipts
with central archives. To retire the latter preview with
`--include-archives`. Inspect the event, hold and archive counts. Repeat
with the same options and `--apply "$plan"` only after review. The plan
binds the ciphertext fingerprints. A new hold or deposit that changes
the selected records invalidates the plan. Central archive removal and
receipt retirement happen in one transaction. Use the same CLI version
for every writer. The team lock is cooperative.

The general audit export excludes archive contents. Its retirement
fingerprint can differ when a hold or archive exists. Reconcile the
separate preview before applying. Hold history, export history, findings,
and receipt identifiers remain. Schema 26 removed the retired event content hash. Separate chain commitments may persist. Set and test retention for these
and for offline copies before collecting personal data.

## Schedule bounded retries

On an approved managed workstation set `queue_for_vault = true` inside
`[reviewer.archive]`. This opt-in applies to future decisions only.
Each completed review also creates a private pending marker containing
the scope, request ID, challenge and ciphertext fingerprint. The marker
must be durable before an exception can proceed. It contains no command,
reviewer name or explanation. Protect it as linkable metadata.

Schedule this command separately from `control refresh`, after audit delivery.

```sh
gjallarhorn control archive-sync --url "$origin" --config "$config" \
  --token-file "$device_token" --ca-file "$ca" --limit 10
```

The limit is 1–100 per run. A local lock serializes workers. The worker
checks device scope and file fingerprint and removes a marker only after
the collector confirms the same SHA-256. A crash can result in a harmless
duplicate. Encrypted files remain local. Use one private directory per
device and monitor free space, marker age, failures and pending counts.
Failure of one item normally moves it to the back. A marker that cannot
be re-timestamped stays in place for investigation. The worker counts the
failure and continues to the next item within the transfer limit. The exit code
is 2 for individual failures and 1 for a failed run. A successful batch
may have more work pending.

A missing or retired receipt prevents a deposit. Investigate persistent
failures against the original local event and the server receipt. A local
decision without a matching final receipt may represent a subsequent
policy change, an expired request or a failure to record the event.
Never manufacture a missing receipt. Keep local cleanup under operator
control, including during incident holds.
