# Operate teams and policies

Daily work for team admins and the service operator. The examples use the
names from the [demo](managed-pilot.md#run-by-hand). Replace the loopback URL
with your service address. For single workstations see [managed devices](devices.md).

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
This report describes policy decisions before a model assessment. It does not
apply `judge_outage`, unlike the team comparison. Actual hook responses also
depend on the device mode.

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
included. Policy history lists up to 100 revisions. Use [trace](audit-data.md#trace-one-decision) for an older event.

The page contains no scripts, external resources, authentication credentials,
signing keys or command fields. It contains device names, timestamps, rule
IDs and publisher IDs. Treat it as team data. Revoking a token cannot
withdraw an exported file.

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

## Rotate the signing key

This procedure assumes the existing key is still trusted. For a new software
version, complete the [upgrade procedure](upgrade.md#upgrade-an-existing-pilot) first.

1. Generate a fresh key in a private location with `control keygen --key
   "$state/next.key"`. Keep the old key active during preparation.
2. Distribute the printed lowercase public key via the same trusted channel
   as the original pin. Add it as `next_public_key` under `[managed]` on
   each client. Keep `public_key` in place. Validate the existing cache.
   If a [signed installation manifest](devices.md#require-a-managed-installation)
   covers `device.toml`, each change of this file needs a new one. Sign one for this
   configuration and one for step 4 and replace configuration and manifest together.
   `validate` does not check the manifest. Run an allowed command through the
   hook and check the next heartbeat.
3. Restart the API with `--key "$state/next.key"` and its previous `--service`
   value. With split services, restart reports with the new public key as
   `--verification-key` at the same time. In Helm, replace `signer.key` in the
   operations Secret, set `verificationKey` on the reports release and restart both.
   Until then reports lists updated devices as `old_key`. A client
   without the new pin keeps its old cache until it expires. Run `sync` on
   updated clients and check `devices` for the expected signer.
4. After a successful refresh, move the new value to `public_key` and remove
   `next_public_key` from that device, with the second manifest if one is required.
   Retire the previous private key after checking the rollout.

During the overlap sync rejects a switch back from the new key to the old
one even at a higher policy generation. This check depends on the intact
local cache. Both pins remain valid for offline verification until the
configuration is updated. A compromised key requires trusted reprovisioning
outside this planned rollover procedure.

## HTTP input limits

The write endpoints require uncompressed UTF-8 JSON. They reject duplicate
fields and invalid numeric constants. Event and installation report bodies
are limited to 4 KiB each. Policy publication allows up to 8 MiB on the wire
for JSON escaping. Decoded policy text is limited to 1 MiB. The server
counts bytes as the request streams in and allows five seconds to receive
the body. It returns 413 for a size violation, 415 for an unsupported media
type, 408 for a body timeout and 422 for an invalid document. These checks
do not limit the number of simultaneous connections.
