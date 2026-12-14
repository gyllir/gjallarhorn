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
event. Both omit the action, operator, device, model text, signatures and
case evidence. Treat request IDs, timestamps, team and revision names as
correlatable. Keep names neutral. Limit access and retention accordingly.

A successful command means synced file writes or HEC acceptance. Verify
indexing independently. Save successful export digests per destination.
On failure replay only the failed destination and deduplicate by organization,
team and request ID. Never infer execution, human identity or understanding
from a confirmation. Reconcile execution with an independent host record.
