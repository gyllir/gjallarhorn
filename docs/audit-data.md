# Export, reconcile and retire audit data

Work with received audit records from a single request ID to permanent
removal. For what a record means see [investigate an attempt](audit-learning.md).
To forward records see [Wazuh and Splunk](siem.md).

## Trace one decision

Take the request ID from a hook diagnostic or the local audit record. Use
responder credentials on Reports for a specific non-allow decision
in the authorized team. Obtain the device ID from the case record.

```sh
gjallarhorn control trace --url http://127.0.0.1:8765 --team A --device laptop --request-id "$request_id" \
  --token-file "$state/responder.token"
```

Check the reported source, device mode, verdict and response against
the historical team and organization generations. The lookup joins the
revisions in the event to publication times and the team publisher.
An input error before policy loading has no revisions. The result omits
command text. Only the device can report what it submitted, and a receipt
cannot establish that the host ran a command.

A missing upload, mismatched device ID or retired event returns HTTP 404.
Check the local queue and retention decisions before drawing conclusions.
The CLI does not expose a retired receipt or its hash.

## Export audit events

Use `control export-events` on a trusted operator machine for a batch
import into a log platform. This command uses the `server` extra and
`GJALLARHORN_DATABASE_URL`. A separate login with the
[operator read grants](../examples/operator-read-grants.sql) is sufficient.
Apply them as the owner with `psql -X -v export_role=LOGIN`. That login can read
across teams. Keep it with the operator and give consumers only their
team's approved export. An operator export includes action classes and
any sealed incident evidence. For central policy work share the
[aggregate report](audit-learning.md#give-the-central-policy-team-a-report)
instead. Team event APIs and dashboards omit these two fields.

Choose a new file in a private directory on a local filesystem that
supports hard links. Save the JSON summary alongside it. For example,
to collect January receipts for one team, run in a fresh directory.

```sh
umask 077
gjallarhorn control export-events --org pilot --team A \
  --since 2026-01-01 --before 2026-02-01 --output A.ndjson > A.summary.json
```

Check the exit status first. On success, compare `sha256` with
`sha256sum A.ndjson` and `events` with `wc -l < A.ndjson`. A nonzero
`retired` count identifies receipts whose payloads have already been
removed. The export excludes those rows, including their IDs and hashes.
Treat an unsuccessful run as unverified, even if a file exists. A crash
may leave a private staging file with prefix `.gjallarhorn-`.

Each UTF-8 line is a JSON object with `schema` equal to
`gjallarhorn.audit.v1`, a UTC `received_at` and one validated
[event](../src/gjallarhorn/event.py). The exporter checks the stored
organization, team, device and request ID against the receipt. Extra
event fields or invalid records abort publication. The file is created
privately and published in one step without overwriting an existing path.
Keep the summary and data under the team's access and retention rules.
Rule and device IDs can disclose operational information.

- Dates refer to server receipt time, from 00:00 UTC on the first day up
  to and excluding 00:00 UTC on the cutoff. The latest cutoff is today.
  The device timestamp is a separate claim.
- For the running day use full UTC hours, such as
  `--since 2026-01-31T14:00Z --before 2026-01-31T15:00Z`. Adjacent slices
  share a boundary, so each receipt falls into exactly one. The command
  refuses a cutoff until 15 minutes after that hour by the database clock,
  so receipts still being committed cannot be missed. Start a daily export
  at least 15 minutes after midnight for the same reason. An hourly cutoff
  requires `--since`. Retirement stays limited to whole days.
- Rows are ordered by device and request ID within a read-only database
  snapshot. For retries, deduplicate on organization, team, device and
  request ID. A transaction still in flight at snapshot time can commit
  later with an earlier receipt time. Reconcile overlapping windows
  before retiring data. Long exports hold a database snapshot open.
- Omit `--since` to include all available history before the cutoff.
  Only this form returns a `retirement_plan` digest. Compare it with the
  preview below and verify the import before considering retirement.
  A date slice returns `null` for this field. Export never applies a plan.
  The file checksum and plan digest are unsigned and cover different
  inputs. Neither establishes that every device reported every action.

## Reconcile a device sample offline

Use the `managed` or `server` extra on an authorized review machine.
Preserve a private copy of a managed device's audit entries **before**
acknowledged queue entries are removed. Pause writers when copying the
sample. Select 1 to 10,000 complete lines with unique request IDs from
one device. Choose a server export covering their expected **receipt**
times, allowing for delayed uploads. Keep the team's export on the review
machine. Device operators may lack permission to read other devices' data.

Set `digest` to the expected lowercase `sha256` from the trusted export
summary. Both files must be private, owned by the reviewer and free of
links. No server, credentials or database connection are needed.

```sh
gjallarhorn control reconcile-events --org pilot --team A --device client \
  --sample client.jsonl --export A.ndjson --sha256 "$digest"
```

The check validates every export row and matches sample entries by
organization, team, device and request ID. It compares all event fields
including the device timestamp. An omitted optional field and an explicit
null are equivalent. Other requests within the team are allowed.

| Result | Exit | Meaning |
| --- | ---: | --- |
| `ok` is true | 0 | All sample entries matched once. |
| `ok` is false | 1 | Inspect IDs in `missing` and `changed` before proceeding. |
| No report | Nonzero | Invalid evidence, checksum mismatch or read failure. |

Check the receipt window, unacknowledged uploads, retirement counts and
recovery history when investigating differences. This test cannot detect
an action absent from both sources. Collect independent execution records
to measure host coverage. A matching checksum does not authenticate the
source of either file.

## Retire older server event payloads

[Decision vault holds and archive retirement](decision-vault.md#retire-explicitly) apply before any general retirement.

The server keeps events until the operator explicitly applies a retention
plan. Choose a cutoff using the team's retention requirements. Preview the
scope and count using the operator connection. The following example makes
no changes.

```sh
gjallarhorn control retire-events --org pilot --team A --before 2026-01-01
```

The cutoff excludes events received at or after 00:00 UTC on the chosen
date. It uses server receipt time and rejects future dates. The result
contains a digest bound to the organization, team, date, and exact matching
set of event IDs and payloads. Review the count and scope first. To retire
those payloads, repeat the same command with `--apply` followed by the
reviewed `plan` digest. The operator transaction recomputes the plan and
fails if it differs. The API runtime login cannot perform this update.

**Applying a plan permanently removes the selected event contents from
the active database.** Event lists and metrics exclude retired payloads.
A receipt retains organization, team, device, request ID and receipt time.
Schema 26 drops legacy content hashes, including those for previously
retired events. The server cannot verify equality after deletion. **All
replays of retired IDs return 409**, including identical requests. Receipt
rows still occupy space and can identify devices.

Before retirement, drain pending queues with incremental refresh and verify
the export. Keep the cutoff older than any expected retry window. A full
replay of a local log containing retired IDs will stop. A device after v0.5.0a5 with an
audit chain steps over them, because a later accepted record proves the earlier ones.
Otherwise preserve the log,
reconcile affected IDs against the pre-retirement export and separate
already delivered records before resuming. Never change IDs just to retry.

Manage access to these receipts separately. This operation does not
remove data from local logs, exported reports, database backups, replay
archives or other existing copies. A restore from an earlier backup can
bring old contents back. Reconcile retention decisions before reopening
access. For large changes, schedule maintenance and preview successive
cutoff dates to limit the number of rows changed in a transaction.
