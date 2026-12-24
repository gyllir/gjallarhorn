# Managed pilot

For an initial installation start with the [workstation guide](install.md)
or the [organization rollout](organization-rollout.md). This page covers
the local demo and individual operations.

The control plane stores team policies and accepts audit events.
A device explicitly pulls a signed assignment and runs the same local
engine as a standalone installation. The hook works offline by default.
[Policy v2](policy-v2.md) supports optional loopback advice for reviews. Managed
installations can instead opt into the [model gateway](model-gateway.md).

```mermaid
sequenceDiagram
    participant Lead as Team lead
    participant API as Local API
    participant DB as PostgreSQL
    participant Device as Device CLI
    participant Hook as Bash hook
    Lead->>API: Publish with expected generation
    API->>DB: Lock team, check generation, append revision
    Device->>API: Fetch my assignment
    API->>DB: Read current revision for authenticated scope
    API-->>Device: Ed25519 signed snapshot
    Device->>Device: Verify and replace file atomically
    Device->>API: Report installed generation
    Hook->>Hook: Verify cached policy, evaluate, append event
    Device->>API: Upload validated events
    API->>DB: Check scope and revision, deduplicate by request ID
```

## Run the acceptance test

Use a local Docker daemon and a locally available [pinned PostgreSQL](../README.md#try-the-managed-pilot)
image. Pull the image first if needed. The test starts its own disposable
database on an ephemeral loopback port and removes the container afterward.
It does not use a configured database URL.

```sh
uv sync --locked --extra server
GJALLARHORN_POSTGRES_TEST=1 .venv/bin/pytest -q tests/managed
```

[The test](../tests/managed/test_pilot.py) starts a real HTTP server, creates
two teams, drives the installed hook in separate temporary Git repositories
and checks every step in the [pilot scenario](two-team-pilot.md). Its harness
plays the host and runs a fixed Git command after Continue. To run those same steps through the installed Claude Code CLI, enable
the optional host integration as well.

```sh
GJALLARHORN_HOST_TEST=1 GJALLARHORN_POSTGRES_TEST=1 .venv/bin/pytest -q tests/managed
```

This uses the [host probe](action-contract.md#host-checks) with a loopback
model. Each attempt creates a random untracked file in the temporary repo.
Only the successful tool result with the matching tool-use ID counts as
evidence of `git status` output. The initial prompt can contain Git context,
so searching the entire transcript would produce false positives.

## Run by hand

Use a disposable local PostgreSQL database owned by the pilot operator.
Supply its connection string in `GJALLARHORN_DATABASE_URL` to the operator
shell only. Use a fresh private directory for this example and keep it outside
repositories and agent workspaces. These commands illustrate the roles on
one test machine. On separate machines distribute credentials individually.

From the checkout, initialize the database and create an Ed25519 signing
key. The public verification key is the only key meant for clients.

```sh
export PATH="$PWD/.venv/bin:$PATH"
umask 077
state=$(mktemp -d)
echo "$state"
gjallarhorn control migrate
gjallarhorn control keygen --key "$state/signer.key" > "$state/public"
gjallarhorn control enroll --org pilot --team A --kind admin --name lead --output "$state/lead.token"
gjallarhorn control enroll --org pilot --team A --kind device --name laptop --output "$state/laptop.token"
gjallarhorn control serve --service combined --key "$state/signer.key"
```

In a second shell in the checkout, set `state` to the directory printed
above. The API binds to 127.0.0.1 on port 8765. The client also supports
HTTPS origins via `--url`. Keep this pilot on loopback. Clients require an explicit URL
unless the device has a pinned endpoint. The systemd example assumes a
pinned endpoint. Configure it before enabling scheduled refresh.

```sh
export PATH="$PWD/.venv/bin:$PATH"
gjallarhorn control publish --url http://127.0.0.1:8765 --team A --token-file "$state/lead.token" \
  --policy examples/team-a.toml --expected-generation 0
cat > "$state/device.toml" <<CONFIG
mode = "enforce"
policy = "snapshot.json"
audit = "audit.jsonl"
[managed]
organization = "pilot"
team = "A"
device = "laptop"
public_key = "$(cat "$state/public")"
CONFIG
gjallarhorn control sync --url http://127.0.0.1:8765 --config "$state/device.toml" --token-file "$state/laptop.token"
gjallarhorn hook --config "$state/device.toml" < examples/status.json
gjallarhorn control upload --url http://127.0.0.1:8765 --config "$state/device.toml" --token-file "$state/laptop.token"
gjallarhorn control events --url http://127.0.0.1:8765 --team A --token-file "$state/lead.token"
gjallarhorn control history --url http://127.0.0.1:8765 --team A --token-file "$state/lead.token"
gjallarhorn control devices --url http://127.0.0.1:8765 --team A --token-file "$state/lead.token"
```

For changes, get the current generation with `control show` using the team
and lead token. Publish a new, unique revision with that expected generation.
A concurrent update returns HTTP 409. To roll back, publish the earlier rules
under a fresh revision. Sync each client again. The operator can revoke a
credential with `control revoke --org pilot --team A --name laptop`.
That stops subsequent authenticated requests. An already issued snapshot
can still work offline for up to an hour.

## Review a team update

Use `control plan` as a team admin. For this example start with a test
team B running [B1](../examples/team-b.toml), no organization denials
and a private admin token for that team. The preview fetches both policy
layers and evaluates the candidate locally. No commands run. The server
receives no case file or proposed policy in the preview.

```sh
gjallarhorn control plan --url http://127.0.0.1:8765 --team B --token-file "$state/b-lead.token" \
  --policy examples/team-b-next.toml --cases examples/acceptance.toml
```

Check the server URL, organization, team, generations, rule changes and
candidate text. For B2 the five labels should match with one new allow.
A mismatch or an unlabeled new effective allow returns exit 1 and a null
`plan`. Review uncovered changes separately, especially removed denials.
Organization denials can mask team rules that will take effect later.
Use `--mode` to simulate the target device mode. This option never changes
a device's configuration.

After review, use the displayed 64-character digest as `$reviewed_plan`.
Repeat all inputs, including any nondefault mode, URL and CA settings.

```sh
gjallarhorn control plan --url http://127.0.0.1:8765 --team B --token-file "$state/b-lead.token" \
  --policy examples/team-b-next.toml --cases examples/acceptance.toml \
  --apply "$reviewed_plan"
```

The CLI repeats the preview and binds the plan to the server origin,
organization, team, current policy layers, candidate bytes, case IDs,
actions, labels, mode and results. The server checks the state digest again
under transaction locks. A concurrent change can cause HTTP 409. A lock
timeout can produce HTTP 503. Check history and prepare a fresh preview
after any ambiguous result. Update both the server and the operator CLI
before using this workflow. Older baseline writers use different locking.

This workflow helps prevent accidental changes. A digest conveys no
authority or reviewer identity. In direct mode admins can publish with
`control publish`. Enable [independent review](team-console.md#enforce-two-administrators)
to require a second admin. Applying a plan then creates a pending proposal.
The client checks cases and coverage. The API enforces the credential,
scope, review requirement, revision uniqueness and supplied preconditions.

## Test HTTPS locally

The server defaults to plain HTTP on 127.0.0.1. Supply a certificate chain
and private TLS key together to enable HTTPS. The TLS key must be a private
regular file owned by the service account. Keep the policy signing key
separate. Use an unencrypted PEM key protected by filesystem permissions
and a certificate covering the hostname or IP address in the client URL.

```sh
gjallarhorn control serve --service combined --key "$state/signer.key" --tls-cert "$state/api.pem" --tls-key "$state/api.key"
```

In a separate shell, use a trusted CA file for a private certificate chain.
For a chain trusted by the operating system, omit `--ca-file`.

```sh
gjallarhorn control devices --team A --url https://127.0.0.1:8765   --ca-file "$state/ca.pem" --token-file "$state/lead.token"
```

All remote CLI commands accept the same URL and CA arguments. Clients
check certificate trust and the server name. Credentials are still
required. Restart the API after replacing its certificate or key.

The optional `--listen` flag takes an IPv4 address. The CLI requires TLS
for every address except 127.0.0.1. Keep test instances isolated. This
setting does not configure a firewall, rate limiting or public ingress.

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

## Team permissions

For separate platform and CSIRT duties use [specialist grants](accountability.md#split-policy-maintenance-from-incident-response).
The table below covers the original general-purpose roles.

Each local credential belongs to one team. Federated subjects can hold several grants. The operator uses the database for
enrollment, role grants, revocation, inventory and organization rules.

| Operation | Reader | Admin | Device |
| --- | --- | --- | --- |
| View rollout and revision history | Yes | Yes | No |
| Open the team console or generate a dashboard | Yes | Yes | No |
| Inspect grants, policy content and review proposals | No | Yes | No |
| Submit team rules and approve another admin's proposal | No | Yes | No |
| Fetch the signed local assignment | No | No | Own assignment |
| Report installation and submit events | No | No | Own identity |

For a dashboard-only workflow issue a reader credential in the operator shell.

```sh
gjallarhorn control enroll --org pilot --team A --kind reader --name audit --output "$state/reader.token"
```

A reader can still see sensitive device names, timestamps, revision and
rule identifiers. Use opaque identifiers and protect exported reports.

## Replace a local credential

Use `control inventory --org pilot` in the operator shell to find the
identity's `credential_generation`. New local credentials start at 1.
For example, replace the laptop token without changing the device identity.

```sh
gjallarhorn control rotate --org pilot --team A --name laptop --expected-generation 1 --output "$state/laptop-next.token"
```

The operator CLI creates a new private file. Existing paths are rejected.
Enrollment and rotation both write the file before committing the change.
A failed write rolls back the database transaction. A crash or lost
connection during commit can leave a file with uncertain status. Check
the inventory and verify the new token before using it. If necessary,
issue another rotation at the confirmed generation.

A successful rotation immediately replaces the old token for new API
requests. Distribute the new credential privately and check a refresh.
Keep the same configuration, cache and queue for this device. The device
can still use an unexpired local policy during the change. Disabled and
federated grants cannot be rotated this way.

## Move a device between teams

1. Stop the old agent and timer. Upload outstanding events while its old
   credential is valid. In a suspected compromise, prioritize revocation.
2. Revoke the old credential. Retain the old audit history with the
   original team. Revocation cannot invalidate an offline snapshot before
   expiry. Prevent use of the old configuration through device management.
3. Enroll a new device in the destination team. Use a fresh private
   directory for configuration, signed cache, audit log and cursor. The
   same device name can be used in a different team.
4. Sync with the new credential, validate the configuration and confirm
   the destination team's rollout. Point the agent and timer at the new
   configuration only after those checks pass. Both the verifier and the
   uploader reject state from a different scope.

## Organization-wide denials

An operator with database access can publish an additional set of
denials for every team in an existing organization. For the first publication, preview the synthetic status
freeze after running the example above. Only the operator uses the database
connection. Confirm the database target before running these commands.

```sh
gjallarhorn control baseline-plan --org pilot --policy examples/organization.toml
```

Check each team's current revision and verdict changes. The arrays
`allow_to_deny` and `deny_to_allow` identify team rule IDs. Check
`allow_to_review` and `review_to_allow` when changing language versions.
The two counts cover transitions between review and deny. A local denial
remains a denial when an organization freeze is lifted. The preview
covers both live revisions during a canary. Teams without a policy,
offline snapshots and later publications are outside the preview.

After review, use the displayed digest as `$reviewed_plan`.

```sh
gjallarhorn control baseline-plan --org pilot --policy examples/organization.toml --apply "$reviewed_plan"
```

The digest binds the database host, port and name, organization, candidate,
current baseline, reviewer configuration and all live team policies. A changed team
invalidates the plan even if the baseline is unchanged. The operator
rechecks these inputs under a lock shared by all current team writers.
Run matching operator and server versions. Large organizations can delay
team writes during this final check. The direct `control baseline` command
checks the expected baseline generation only. It is unavailable when
[two signatures are required](organization-review.md). In that mode pass
two `--approval` files to `baseline-plan --apply`.

Use `--policy examples/release.toml` without `--apply` to see which team
rules would take effect after removing the freeze. Review every new allow.
This report describes policy decisions. Actual hook responses also depend
on the device mode.

Team admins can read this layer with `control show`. They can only publish
their own team layer. The server signs both layers together. The device
requires each generation to remain equal with identical contents or to
advance. Once installed, a baseline cannot disappear on refresh. Each new
baseline replaces the entire previous set. To release all denials, publish
a new revision with `rules = []` and the current expected baseline generation.

On the next sync the example blocks `git status` in both enforcement and
delegation, even for Team A. Observation records the verdict and continues.
The event includes both revisions and identifies the winning rule with
`organization_deny`. For an offline preview use `compare --baseline
examples/organization.toml` with the usual team policies and cases. The
baseline applies to both sides of the comparison.

Always update the client software before the first baseline publication.
Older clients reject the new field. Until the next successful sync or
expiry, an offline client can still act under its previous signed rules.
A baseline alone never activates a device without a team policy.

## Check a rollout

For a [canary](canary.md), use `control rollout` to see the selected
devices and promotion blockers. During the trial, devices outside the
group can be current on the previous team revision.

Use `history` for the latest 100 revision identifiers, authors, generations
and timestamps. Use `devices` to compare each device's last reported
generation to the current target. A download alone leaves a device
unreported until it acknowledges the installed snapshot. If the report
fails after installation, the local file stays in place. Retry sync.

A device reports the signer’s public key and expiry alongside the installed
generations. The API compares the additional team generations in assignment
order. A team-scoped reports process can lack access to a peer target.
Use operations to check that device before promotion. A client can go offline after
reporting. The report is a client claim and cannot prove enforcement.

Admins and readers see `last_report` and `last_heartbeat` as the start of
the UTC day. Exact times would show when a person starts and stops working.
The status covers snapshot expiry and overdue heartbeats, so a rollout can
be followed without them. Repeated queries can still show when a status
changes. Only the separate `integrity` credential for the
[monitoring feed](siem.md#device-integrity-snapshots) reads exact heartbeats.

| Status | Meaning |
| --- | --- |
| `revoked` | Operator disabled this credential |
| `unreported` | No installation report received |
| `expired` | Last reported snapshot reached its expiry |
| `unverified` | Legacy report missing signature metadata or a peer target is unavailable |
| `old_key` | Last reported key differs from the active server key |
| `behind` | Team, additional team or organization generation differs from its target |
| `current` | All required generations and the signing key match, expiry is in the future |

With specialist access, use the team's integrity credential against
`GET /v1/teams/{team}/device-status` on Operations. It returns device IDs and
rollout states only. A membership change requires revocation and a new device
grant. Check for `revoked` on the old identity and `current` on the replacement
after its first successful sync.

## Monitor one team

```sh
gjallarhorn control metrics --url http://127.0.0.1:8765 --team A --token-file "$state/reader.token"
```

The authenticated `GET /v1/teams/A/metrics` response includes database
time at the start of today (UTC), current rollout counts and, when safe,
decision totals for the previous UTC day. The field name `last_24h` is
retained for compatibility. Counts use receipt time and include delayed
uploads and replays. Identical retries count once.

The API withholds the entire daily summary unless every populated combination
of hour, source, verdict, response, mode, reason and review or model outcome
meets the organization's minimum (at least five distinct registered people).
An unmapped device or empty day also yields `suppressed: true` and null counts.
Never interpret suppression as zero activity. A rounded `error_rate_pct` is available
independently when each populated error and non-error group qualifies
over that day. Use the authorized budget view for spending. The report
returns an empty `events` list and omits sequence counters. General readers
and admins have no receipt, search or trace access by default. Only disposable
combined demonstrations with synthetic data may opt into broad receipt
inspection with `--synthetic-audit`. Split or specialist services reject it.

Check expired devices, old signers, review volume and errors. A rise in
denials with few blocks can come from observation. Check
`observed_denials` and the response breakdown. No recent receipts can
mean either no activity or failed delivery. Check the client timer,
remaining disk space and service diagnostics before drawing conclusions.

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

## Export a team dashboard

In a client shell, use the reader credential above to create a private HTML file.

```sh
gjallarhorn control dashboard --url http://127.0.0.1:8765 --team A --token-file "$state/reader.token" --output "$state/team-a.html"
```

Open the file locally. Choose a new output name for each export. The CLI
refuses to overwrite an existing file. Update the server before using
this client. A single authenticated request to `/v1/teams/{team}/report`
reads devices, history, retained events and metrics from one read-only
PostgreSQL snapshot. The displayed UTC timestamp comes from the server.

The cards show current devices and, when available, the previous UTC day's
responses. Observation denials can have a continue response. Replays are
included. Policy history lists up to 100 revisions. Use [trace](#trace-one-decision) for an older event.

The page contains no scripts, external resources, authentication credentials,
signing keys or command fields. It contains device names, timestamps, rule
IDs and publisher IDs. Treat it as team data. Revoking a token cannot
withdraw an exported file.

## Rotate the signing key

This procedure assumes the existing key is still trusted. Upgrade the
server schema with `control migrate` before using the updated software.

1. Generate a fresh key in a private location with `control keygen --key
   "$state/next.key"`. Keep the old key active during preparation.
2. Distribute the printed lowercase public key via the same trusted channel
   as the original pin. Add it as `next_public_key` under `[managed]` on
   each client. Keep `public_key` in place. Validate the existing cache.
3. Restart the API with `control serve --service combined --key "$state/next.key"`. A client
   without the new pin keeps its old cache until it expires. Run `sync` on
   updated clients and check `devices` for the expected signer.
4. After a successful refresh, move the new value to `public_key` and remove
   `next_public_key` from that device. Retire the previous private key after
   checking the rollout.

During the overlap sync rejects a switch back from the new key to the old
one even at a higher policy generation. This check depends on the intact
local cache. Both pins remain valid for offline verification until the
configuration is updated. A compromised key requires trusted reprovisioning
outside this planned rollover procedure.

## Refresh without a long-running client

For scheduled use run `control refresh` with the same arguments as `sync`.
It attempts sync first, then sends up to 100 pending events even when
sync fails. Either failure results in a nonzero exit. On sync failure
stderr reports upload progress or failure separately. A failed upload
leaves a successfully installed policy in place. The private `.cursor` file beside the log advances only after each server
acknowledgment. If a response is lost, the server recognizes an identical
retry. Invalid lines stop delivery. Resolve the cause and preserve the log
before attempting recovery. Use `upload` to replay the current file from
the beginning without changing the cursor.

If the cached snapshot cannot be verified, sync identifies the file
and preserves it. Stop the refresh timer and check the device scope,
signer pins, clock and known-good generations before restoring a trusted
copy. Deleting the cache loses local rollback protection. If trust cannot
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
truncations but cannot recover a deleted log. A cursor without its log
causes refresh to fail. For unchained logs, pause writers and refresh,
drain the queue, then install a private empty replacement before resuming.
Never truncate a chained log to silence a refresh error.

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
group. Existing receipts from earlier calls remain intact. The response
must acknowledge every ID in input order. A lost or inconsistent response
leaves the cursor at the previous confirmed boundary. Replaying a group
with identical payloads is safe. A final single record uses the original
single-event endpoint, except for a queued
[receipt-bound approval](organization-rollout.md#late-records-after-a-policy-change).

A refresh still processes at most 100 records. A full upload still starts
at the beginning without changing the cursor. To narrow down a failure,
retry with the default batch size and preserve the log. The client never
silently skips an invalid event. An old server can reject the batch
endpoint. Update the server first or use the default. See the [local timing
comparison](performance.md#comparing-audit-delivery).

## Inspect a device offline

Use the managed client and the same absolute config path and URL as
`refresh`. This read-only command needs no token. It uses the origin
only to interpret the local delivery cursor.

```sh
gjallarhorn control status --config "$state/device.toml" --url http://127.0.0.1:8765
```

The report shows device scope, mode, verified revisions, remaining local
lifetime in seconds and which key pin matched. It checks up to 100 pending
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
replay of a local log containing retired IDs will stop. Preserve the log,
reconcile affected IDs against the pre-retirement export and separate
already delivered records before resuming. Never change IDs just to retry.

Manage access to these receipts separately. This operation does not
remove data from local logs, exported reports, database backups, replay
archives or other existing copies. A restore from an earlier backup can
bring old contents back. Reconcile retention decisions before reopening
access. For large changes, schedule maintenance and preview successive
cutoff dates to limit the number of rows changed in a transaction.

## HTTP input limits

The write endpoints require uncompressed UTF-8 JSON. They reject duplicate
fields and invalid numeric constants. Event and installation report bodies
are limited to 4 KiB each. Policy publication allows up to 8 MiB on the wire
for JSON escaping. Decoded policy text is limited to 1 MiB. The server
counts bytes as the request streams in and allows five seconds to receive
the body. It returns 413 for a size violation, 415 for an unsupported media
type, 408 for a body timeout and 422 for an invalid document. These checks
do not limit the number of simultaneous connections.

## Trust boundaries and limitations

- The operator controls the signing key, database and enrollment. Each
  local grant has one organization, one team and one role. Reusing an ID in
  a different organization does not grant access. Optional [federated users](federation.md)
  can have a separate grant in each team.
- The agent must trust its local clock, mode, verification key, executable
  and storage. A local administrator can disable the hook. A user who can
  replace the cache can replay older signed files until expiry. The sync
  client checks generation against the last installed file on disk.
- A failed download leaves the existing file intact. The hook verifies
  signature, expiry, organization, team and device on each invocation.
  Refresh the file before its one-hour expiry. Expired policies block in
  enforcement and delegation and produce an error event in observation.
- The pilot uploads events from a private JSONL file and the server
  accepts identical retries. The separate events endpoint lists up to 100 recent events. Use
  [trace](#trace-one-decision) to find an older retained event.
  Event claims come from the client. For rule matches the server recovers
  the action from the reported rule ID and re-evaluates the reported team
  and organization revisions, including deny precedence. It cannot verify
  the original input, an omitted baseline, a no-match claim or execution.
  The database stores policy rules including literal arguments and paths. Use
  synthetic rules and opaque identifiers.
- Protect secrets and the audit directory. The server has no automatic
  retention policy, high availability or production ingress configuration. Keep
  untrusted traffic away from this pilot. See the [local contract](action-contract.md)
  for host failure modes and the limits of action matching.

See the [PostgreSQL recovery drill](recovery.md) for a tested restore into a fresh database and reconciliation of later changes.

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
pair. Repeat the flag on rotation. Without it the organization endpoint
rejects the request even for an application security reader. The grants
create owner-managed views and a private login binding table. Back up
the grants and reapply them after restoring roles to refresh role IDs.
Review access for other non-owner jobs before enabling row policies.
Test as the actual login after every migration, including an unfiltered
query on audit events. Owners and privileged database administrators
remain trusted. Row policies cannot assure confidentiality against them.
