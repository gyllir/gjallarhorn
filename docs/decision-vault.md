# Central custody of sealed decisions

This optional store accepts one encrypted document for one live confirmation
receipt. It supplies a second copy outside the workstation. The reviewer
still requires durable **local** storage before permitting the exception.
Central delivery follows later and needs explicit scheduling. A machine
can disappear before upload. Monitor missing copies separately.

## Enable only on an approved collector

Stop old writers, back up and migrate to **schema 20**. Use
[restricted service credentials](managed-pilot.md#separate-the-database-roles).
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

`control retire-events` excludes active holds and, by default, receipts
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
receipt identifiers and hashes remain. Set and test retention for these
and for offline copies before collecting personal data.
