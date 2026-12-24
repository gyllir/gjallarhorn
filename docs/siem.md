# Route decision metadata to Wazuh and Splunk

Use the same closed, private team audit export and its independently saved
SHA-256 for each destination. Run each job separately. This isolates retries
and keeps the HEC token out of the Wazuh job. The export reader has access
to full receipts. Keep that job on the trusted export host, outside the
platform team's account. The SIEM receives a fixed subset of fields.

```sh
gjallarhorn control forward-events --org "$org" --team "$team" --export "$file" \
  --sha256 "$sum" --wazuh /var/log/gjallarhorn/audit.jsonl

gjallarhorn control forward-events --org "$org" --team "$team" --export "$file" \
  --sha256 "$sum" --hec "$https_origin" --token-file "$hec_token" --ca-file "$ca"
```

## Forward during the day

Export one closed UTC hour at a time to keep the delay below about 75 minutes
plus the interval of the job. Run it once per hour, at least 15 minutes after
the hour ends. This example uses GNU `date`.

```sh
before=$(date -u -d '15 minutes ago' +%Y-%m-%dT%H:00Z)
since=$(date -u -d "$before - 1 hour" +%Y-%m-%dT%H:00Z)
gjallarhorn control export-events --org "$org" --team "$team" \
  --since "$since" --before "$before" --output "$file" > "$file.json"
```

Keep the last successful cutoff and use it as the next `since` after an
outage. A gap then closes with one larger slice and nothing is sent twice.
The limit of one hour is deliberate. Every slice stays a closed file with
its own checksum. Receipt time counts, so an offline device's events appear
in the hour they arrive. For faster detection of silent or changed devices
use the integrity snapshots below. They show the current state.

## Wazuh

Provision a private directory owned by the sender. Give the local agent
read access through its existing privileged log collector. The sender
requires a single-link regular file owned by its user with mode 0600.
Configure this [Wazuh localfile](https://documentation.wazuh.com/current/user-manual/reference/ossec-conf/localfile.html)
inside the agent's ossec_config. Start collection before appending events.

```xml
<localfile>
  <location>/var/log/gjallarhorn/audit.jsonl</location>
  <log_format>json</log_format>
</localfile>
```

Use a dedicated file. Rotate between batches. A partial trailing line stops
the next append. Preserve the damaged file for reconciliation before rotating.
For a first test, check a synthetic line with the manager's logtest utility.
A local rule can match product equal to gjallarhorn, verdict equal to deny
and confirmation equal to confirmed. Check response separately. Successful
collection alone does not imply alert creation.

## Splunk

Use a dedicated [HEC event input](https://help.splunk.com/en/splunk-enterprise/get-data-in/get-started-with-getting-data-in/9.4/get-data-with-http-event-collector/format-events-for-http-event-collector)
restricted to the intended CSIRT index. Provide the HTTPS origin including
port, a private token file and the CA bundle. Use an input without indexer
acknowledgement. Check a pilot batch with this search assuming JSON extraction.

```spl
sourcetype="gjallarhorn:audit" product=gjallarhorn verdict=deny confirmation=confirmed
| dedup organization team request_id
| table timestamp organization team request_id reason response
```

## Delivery and interpretation

Wazuh gets one JSON object per line. Splunk receives that object under
event. Alert on `superseded_by`. It marks a confirmation that the newest
[organization policy](organization-rollout.md#late-records-after-a-policy-change)
no longer accepted on receipt. Both destinations omit the action, operator,
device, model text, signatures and case evidence. Treat request IDs,
timestamps, team and revision names as
correlatable. Keep names neutral. Limit access and retention accordingly.

A successful command means synced file writes or HEC acceptance. Verify
indexing independently. Save successful export digests per destination.
On failure replay only the failed destination and deduplicate by organization,
team and request ID. Never infer execution, human identity or understanding
from a confirmation. Reconcile execution with an independent host record.

## Device integrity snapshots

Provision a dedicated technical token on the operator host after schema 35.
Use the operations URL for this feed, including in specialist-only deployments.
The token reads the team's integrity snapshot and the rollout status of its devices. A general reader is
disabled in specialist mode. Only this credential receives exact heartbeat
times. Admin and reader credentials get the UTC day.

```sh
gjallarhorn control enroll --org "$org" --team "$team" --kind integrity \
  --name endpoint-feed --output "$integrity_token"
```

Use a separate restricted input for endpoint operations. Integrity snapshots
include a device identifier for correlation. Keep them out of policy reports.
On a protected host, capture a new snapshot per run and keep the original
digest for retries. Use an empty private directory for this example.

```sh
umask 077
file=$(mktemp ./fleet.XXXXXXXX)
gjallarhorn control integrity --url "$api" --team "$team" --token-file "$integrity_token" > "$file" || [ $? -eq 2 ] || exit 1
sum=$(sha256sum "$file" | cut -d' ' -f1)
gjallarhorn control forward-events --integrity --org "$org" --team "$team" \
  --export "$file" --sha256 "$sum" --wazuh /var/log/gjallarhorn/integrity.jsonl
gjallarhorn control forward-events --integrity --org "$org" --team "$team" \
  --export "$file" --sha256 "$sum" --hec "$https_origin" --token-file "$hec_token" --ca-file "$ca"
```

`control integrity` exits 2 if any device is `changed`, `broken`, `rollback`
or `mismatch`. The snapshot is complete in that case and must still be
forwarded. Exit 1 means that no snapshot was read. Missing and stale devices
leave the exit code at 0.

The Splunk source type is `gjallarhorn:integrity`. Both destinations receive
product, kind, organization, team, device, last heartbeat in UTC and status.
These are repeated snapshots. Group by scope and device to avoid duplicate
alerts. Missing and stale reports both map to `unknown`, even after three weeks.
Silence alone never constitutes an incident. Only the organization's security
infrastructure can compare these timestamps with independent evidence of
device availability and apply its own grace period and escalation rules.

## Verify local Wazuh ingestion

Use a disposable local Docker host and the server test environment.
Pull the pinned image once, then run the test from the checkout.

```sh
docker pull wazuh/wazuh-manager@sha256:c5b9d21e82c26494ec48505fdc033cdd79eb76cf5b230de736c7dcbe42f1b01a
scripts/check-wazuh.sh
```

The test starts Wazuh 4.14.2 logcollector and analysisd without network
access and feeds one synthetic denied action through the export projection
and JSON file collector. It checks the decoded manager archive and the
absence of the synthetic device name. The container is removed at exit.
Full JSON archival is enabled only in that isolated fixture. Validate
remote agents, index retention and alert routing separately.

## Send to a local syslog

Use a private [NDJSON export](audit-data.md#export-audit-events)
and its trusted SHA-256. Validate the entire scope before delivery. Choose
one destination. The local agent receives Unix datagrams. The HTTPS
option uses [Splunk HEC](https://help.splunk.com/en/splunk-enterprise/get-started/get-data-in/9.1/get-data-with-http-event-collector/set-up-and-use-http-event-collector-in-splunk-web)
with a separate collector token.

```sh
gjallarhorn control forward-events --org "$org" --team "$team" --export "$file" --sha256 "$sum" --syslog /dev/log
gjallarhorn control forward-events --org "$org" --team "$team" --export "$file" --sha256 "$sum" --hec "$https_origin" --token-file "$hec_token" --ca-file "$ca"
```

See [Wazuh and Splunk delivery](siem.md) for per-destination setup and retries.

The sender omits device identifiers, signatures, evidence, raw actions,
classes and rule names. Request IDs and timing can still permit correlation.
A send can partially succeed. Deduplicate by scope and request ID on
retry. Tests use a real Unix socket and a local HTTPS receiver with a
test CA. Verify indexing and retention with your deployed collector.
