# Roll out Gjallarhorn to an organization

This runbook takes a **fresh private pilot** from one PostgreSQL database
to a verified receipt from a Linux workstation. It uses organization
`pilot`, team `B`, two administrators and observation mode. Choose new
identifiers for a real deployment. For an existing installation use the
[upgrade and recovery procedure](upgrade.md#upgrade-an-existing-pilot).

The API distributes **policy**. Your endpoint management system distributes
the CLI, trust settings, device credential, refresh job and Claude Code
hook. A policy publication cannot install the program or change a
workstation's mode. Local administrators and the API operator remain trusted.

For personal approvals or specialist roles, start with the
[restricted enterprise sequence](#start-a-restricted-enterprise-pilot) **before enrollment**.

1. [Prepare a build and assign owners](#assign-owners-and-prepare-a-build)
2. [Initialize PostgreSQL and the HTTPS API](#initialize-the-service)
3. [Publish the first policy](#publish-the-first-policy)
4. [Enroll and verify a workstation](#prepare-a-device)
5. [Schedule refresh](#keep-devices-current)
6. [Expand and roll back](#expand-and-roll-back)
7. [Retire a device](#retire-a-device)

## Assign owners and prepare a build

| Owner | Needs | Must keep private |
| --- | --- | --- |
| Package builder | [Git clone, Python and uv](packages.md) | Build workspace and signing credentials |
| Database operator | Server CLI, matching checkout, PostgreSQL 16 owner access and `psql` | Owner connection, enrollment material and backups |
| API operator | Server CLI or container, runtime database login, TLS certificate chain | Runtime connection, TLS private key and policy signing key |
| Team author and reviewer | Managed CLI, API origin, CA and distinct admin grants | Each person's own credential |
| Device owner | Managed CLI, API origin, CA, signing public key and team configuration | One device token and its local state |

Use Linux, Git, Python 3.13 or 3.14 and uv. Operators can start with
`git clone https://github.com/gyllir/gjallarhorn.git`.
Change into `gjallarhorn`, check out the reviewed commit and compare
`git rev-parse HEAD` with that full commit ID before building.
The optional [disposable demo](team-console.md#try-the-whole-flow)
uses Docker Compose and needs no organization credentials.

```sh
git rev-parse HEAD
uv sync --locked --extra server
package=$(.venv/bin/python scripts/package.py)
approved_commit=$(git rev-parse HEAD)
approved_manifest_sha256=$(sha256sum "$package/SHA256SUMS" | cut -d" " -f1)
python3 -I scripts/verify_package.py --package "$package" --commit "$approved_commit" \
  --manifest-sha256 "$approved_manifest_sha256"
```

Distribute the intact [package](packages.md) through an approved internal
channel. Supply the commit and manifest digest separately. Verify the
[integration contract](integration.md) and import the [appropriate SBOMs](packages.md#software-bill-of-materials).
Use the
[CLI installation](install.md#install-the-cli) on each machine with the
profile in the table. The `server` profile includes client commands.
In each new shell restore `gj` and `state` as shown there. Keep each
role's state directory separate. Use only synthetic cases until the team
has agreed on data retention, access, acceptable errors and recovery.

## Initialize the service

**Database operator.** Provision a dedicated database and an unprivileged
login for each service (`pilot_runtime` and `pilot_reports_b`) with connection rights. Supply the owner
connection through `GJALLARHORN_DATABASE_URL` using your secret manager.
Configure `psql` separately for the **same database and owner**. Check
its connection before granting privileges. From the matching checkout run

```sh
psql -X -c '\conninfo'
"$gj" control migrate
"$gj" control enroll --org pilot --team B --kind admin --name author --output "$state/author.token"
"$gj" control enroll --org pilot --team B --kind admin --name reviewer --output "$state/reviewer.token"
psql -X -v runtime_role=pilot_runtime -v reports_role=pilot_reports_b -v organization=pilot -v team=B -f examples/runtime-grants.sql
"$gj" control review-mode --org pilot --team B --expected-generation 0 --mode independent
```

The first enrollment creates the organization and team. Give each admin
only their token through your secret delivery system. Repeat enrollment
with different names for additional people. For an existing identity
provider see [federation](federation.md). Human grants and device enrollment
are separate. Verify [effective runtime rights](database-roles.md#separate-the-database-roles).

**API operator.** In a separate account, generate the policy signing key
once. Give the public file `signer.pub` to the provisioning operator
through a trusted channel. Back up the private key separately from the
database. All replicas must share the same signer.

```sh
"$gj" control keygen --key "$state/signer.key" > "$state/signer.pub"
```

Choose one deployment path.

- **Private Linux host.** For systemd and nginx follow [Run the service on one Linux host](single-server.md)
  and skip the command below. With another supervisor run the following command.
  Set `GJALLARHORN_DATABASE_URL` to the **runtime** login. Set `listen_ip`
  to the host's private IPv4 address. Provide a TLS chain for the actual
  DNS name and the matching private key in the service account's private
  directory. Limit access to authorized clients. A CA of your own needs
  the key usage extension, which `openssl req -x509` leaves out. `curl`
  accepts such a CA, Gjallarhorn refuses it. Create it for example with:

  ```sh
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc \
    -keyout ca.key -out ca.pem -days 825 -subj "/CN=Gjallarhorn CA" \
    -addext keyUsage=critical,keyCertSign,cRLSign
  ```

- **Kubernetes.** Follow the [Helm deployment guide](deployment.md#prepare-a-pilot)
  for image digest, Secret keys, database CA, service DNS and ingress
  policy. The default Service is cluster-internal. Provide a private
  route for workstations and verify TLS from the client network. Provision
  the signing key once outside the pods.

```sh
"$gj" control serve --listen "$listen_ip" --port 8765 \
  --key "$state/signer.key" --tls-cert "$state/tls.crt" --tls-key "$state/tls.key"
```

Start [reports separately and route its paths](database-roles.md#split-audit-access-across-services)
using `pilot_reports_b` and the public key. Send team B requests to that
reporting instance. The operations login cannot read audit entries.

**Both team admins.** Replace the example origin below. Give admins
`ca.pem` and their own token as `admin.token` in their respective
`$state` directories, readable only by the owner. Check for HTTP 200
and `{"ready":true}` before continuing. Readiness covers database
connectivity and schema. An authenticated command checks access.

```sh
api=https://gjallarhorn.example.org:8765
curl --fail --show-error --cacert "$state/ca.pem" "$api/health/ready"
"$gj" control memberships --url "$api" --ca-file "$state/ca.pem" --token-file "$state/admin.token"
```

## Publish the first policy

**Both admins.** In their own shells define this helper for team B.
Use the sample only for the isolated pilot. It deliberately denies
`git status` so an observer can check the policy verdict without blocking
the action. In real reviews each admin supplies independent labeled cases.

```sh
team_control() {
  local operation="$1"
  shift
  "$gj" control "$operation" --team B --url "$api" --ca-file "$state/ca.pem" \
    --token-file "$state/admin.token" "$@"
}
cat > "$state/cases.toml" <<'TOML'
[[cases]]
id = "status"
command = "git status"
expected = "deny"
TOML
```

**Author.** Create B1 and preview it. Check the target, generation zero,
`action = propose`, the verdict and the 64-character `plan` value.

```sh
cat > "$state/B1.toml" <<'TOML'
revision = "B1"
[[rules]]
id = "status"
command = "git status"
effect = "deny"
TOML
team_control plan --mode observe --policy "$state/B1.toml" --cases "$state/cases.toml"
```

Set `author_plan` to the reviewed digest. Submit the same inputs and give
the returned `proposal.id` to the reviewer.

```sh
team_control plan --mode observe --policy "$state/B1.toml" --cases "$state/cases.toml" \
  --apply "$author_plan"
```

**Reviewer.** Set `proposal_id` to that ID. Verify the author and exact
policy text. Preview with the reviewer's cases.

```sh
team_control proposal --id "$proposal_id"
team_control review --mode observe --id "$proposal_id" --cases "$state/cases.toml"
```

Set `review_plan` to the reviewer's own plan digest. Approve only after
review. Check that history lists B1 at generation 1 and both identities.

```sh
team_control review --mode observe --id "$proposal_id" --cases "$state/cases.toml" \
  --apply "$review_plan"
team_control history
```

The [team console](team-console.md) supports the same workflow. Organization
denials are a separate layer with [optional two-key approval](organization-review.md).
The simulation mode does not configure endpoints.

## Prepare a device

**Database operator.** Put the verified public signing key in
`$state/signer.pub` and the API CA in `$state/ca.pem`. Choose a new opaque
ID per workstation. Create a fresh private handoff directory for each.
Never copy the same token or a cached snapshot across devices.
For incident attribution, register each account separately and keep the
identity mapping outside the service. Decide whether to enable
[sealed details](audit-learning.md#enable-incident-evidence-on-managed-devices)
before distributing the configuration.

```sh
device=workstation
handoff="$state/$device"
mkdir -m 700 "$handoff"
"$gj" control enroll --org pilot --team B --kind device --name "$device" \
  --output "$handoff/device.token"
install -m 600 "$state/ca.pem" "$handoff/ca.pem"
cat > "$handoff/device.toml" <<TOML
mode = "observe"
policy = "snapshot.json"
audit = "audit.jsonl"
audit_queue_bytes = 8388608
[managed]
organization = "pilot"
team = "B"
device = "$device"
public_key = "$(cat "$state/signer.pub")"
[managed.endpoint]
url = "${api:?Set the verified HTTPS origin first}"
ca_file = "ca.pem"
TOML
```

Deliver those three files privately to that device. Send the HTTPS
origin and public key fingerprint or verified public key separately.
Remove provisioning copies of the token after verified delivery according
to your credential policy. Keep the signing key and admin tokens out of device provisioning.

**Device owner.** Follow [installation](install.md) using `profile=managed`.
Set `handoff` to the private directory you received. Complete the first
sync, replay, refresh and one-session check. Refresh again after a real
hook event. Use the same user account for the hook and refresh job.

**Team admin.** Check the device ID, B1, status `current` and today's
UTC date in `last_report`. Single events are not shown to admins, and
`metrics` stays suppressed for small teams. Let the device owner show the
last line of the local audit file, with `deny` as verdict and `continue` as
response. Check the actual host result separately. A device can omit receipts.

```sh
team_control devices
team_control metrics
```

## Keep devices current

There is no background client by default. Schedule the tested
`control refresh` command about every two minutes. It installs the signed
policy first, then uploads up to 100 queued events. On a Linux workstation
with a systemd user manager, use the example below from a fresh device
account with the endpoint configured above. Check existing
units before installation. For managed fleets deploy equivalent files
through your endpoint management system.

```sh
units="$HOME/.config/systemd/user"
mkdir -p "$units"
cat > "$units/gjallarhorn-refresh.service" <<UNIT
[Unit]
Description=Refresh Gjallarhorn policy and deliver events
[Service]
Type=oneshot
UMask=0077
NoNewPrivileges=yes
TimeoutStartSec=90
ExecStart=%h/.local/share/gjallarhorn/venv/bin/gjallarhorn control refresh --config %h/.config/gjallarhorn/device.toml --token-file %h/.config/gjallarhorn/device.token
UNIT
cat > "$units/gjallarhorn-refresh.timer" <<'UNIT'
[Unit]
Description=Refresh Gjallarhorn assignments
[Timer]
OnStartupSec=15s
OnUnitInactiveSec=2min
RandomizedDelaySec=15s
[Install]
WantedBy=timers.target
UNIT
```

Inspect the generated unit, then enable and verify the timer on the
authorized workstation.

```sh
systemctl --user daemon-reload
systemctl --user enable --now gjallarhorn-refresh.timer
systemctl --user start gjallarhorn-refresh.service
systemctl --user list-timers gjallarhorn-refresh.timer
journalctl --user -u gjallarhorn-refresh.service -n 10
```

**On macOS** use a launch agent. This one also runs without a graphical login.

```sh
agent="$HOME/Library/LaunchAgents/org.gyllir.gjallarhorn-refresh.plist"
mkdir -p "$HOME/Library/LaunchAgents"
cat > "$agent" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>org.gyllir.gjallarhorn-refresh</string>
  <key>ProgramArguments</key><array>
    <string>$HOME/.local/share/gjallarhorn/venv/bin/gjallarhorn</string>
    <string>control</string><string>refresh</string>
    <string>--config</string><string>$HOME/.config/gjallarhorn/device.toml</string>
    <string>--token-file</string><string>$HOME/.config/gjallarhorn/device.token</string>
  </array>
  <key>LimitLoadToSessionType</key><string>Background</string>
  <key>Umask</key><integer>63</integer>
  <key>RunAtLoad</key><true/>
  <key>StartInterval</key><integer>120</integer>
</dict></plist>
PLIST
launchctl bootstrap "user/$(id -u)" "$agent"
sleep 5
launchctl print "user/$(id -u)/org.gyllir.gjallarhorn-refresh" | grep 'last exit code'
```

**On Windows** use a [scheduled task](windows.md#managed-device).

User timers depend on the user manager running. Monitor last successful
sync, remaining lifetime, pending bytes, queue capacity and central
[team metrics](team-operations.md#monitor-one-team). A full queue can lose
observation events. Snapshots last at most one hour. Recheck after sleep
or prolonged disconnection.

## Expand and roll back

1. Confirm real hook registration and execution on one disposable
   workstation. Distribute the reviewed settings entries alongside the
   local configuration through the approved host settings mechanism.
   Preserve existing permissions and test competing hooks.
2. Enroll a second device under a different ID. With B1 installed on both,
   follow the [canary exercise](canary.md) for B2. Keep one device on B1.
   Check the test device's report and actual behavior. Promote or abort
   explicitly. An abort restores B1's rules as B3 on subsequent syncs.
3. Review false decisions, audit gaps and latency against pre-agreed
   thresholds. Only then consider [limited enforcement](pilot-readiness.md).
   Test the mode change separately on a small device group. Change the
   local mode and regenerate host settings together. A server-side
   policy rollback leaves the local mode unchanged.
4. To roll back after promotion, publish the previous rules under a new
   revision using the same review process. To reverse a device change,
   restore the previous local configuration and matching host settings.
   Verify each device after sync. Rehearse [recovery](recovery.md) before
   expanding beyond the pilot.

## Retire a device

Close active pilot sessions. For a planned retirement, stop the timer, let
any running refresh finish, then run a final refresh and check the queue.
Repeat until drained. Only then remove the pilot hook entries. With a signed
installation manifest an earlier removal makes this refresh report `changed` and
fail. Archive required evidence before removing local credentials, units and state.

```sh
systemctl --user disable --now gjallarhorn-refresh.timer
```

On macOS stop the launch agent with
`launchctl bootout "user/$(id -u)/org.gyllir.gjallarhorn-refresh"` and delete its
file. On Windows [remove the task](windows.md#upgrade-or-remove).

The database operator revokes the exact identity. For a lost or compromised
device revoke immediately. Existing offline snapshots may remain valid
until expiry.

```sh
"$gj" control revoke --org pilot --team B --name workstation
```

Check `team_control devices` for `revoked`. Follow the separate procedures
for [token rotation](team-operations.md#replace-a-local-credential) and
[device transfers](team-operations.md#move-a-device-between-teams).

## Require a minimum client version

Set `minimum_client_version = "0.5.0a6"` at the top level of a version 3
organization policy. Use three numeric components with an optional
`aN`, `bN` or `rcN` suffix. Deploy compatible clients through the normal
software distribution channel before activating the requirement.
The API returns HTTP 426 on assignment requests from clients reporting an
older or missing version. Audit delivery remains available. A client
loading an assignment with a higher required version blocks locally.
Earlier cached assignments are independent until refresh or expiry.
The version header is self-reported. Verify installed software independently
with endpoint management.

## Require central evidence before returning a confirmation

For enterprise enrollment set `receipt_mode = "elevated"` at the top
level of the version 3 organization baseline. Teams can require a stricter
mode. Existing installations default to `offline` to preserve their delivery
schedule. Add `token_file = "/absolute/private/device.token"` to the
[managed endpoint](install.md) and regenerate host settings to allow for
the extra network operation. Use the same private token as refresh.

| Mode | Wait for a signed receipt |
|---|---|
| `offline` | Queue locally and deliver through normal refresh |
| `elevated` | Before returning a confirmed denial exception or any review with a second factor (FIDO2 or federated MFA) |
| `all` | Before returning any confirmed action |

Use guard or enforce mode. A signed receipt binds the request bytes,
device, endpoint and a fresh nonce. A missing credential, network error,
wrong signature or a changed policy on the device prevents release. The server
also refuses a confirmation that the newest organization policy
[no longer accepts](#late-records-after-a-policy-change). It does not evaluate the
action itself against rules that the device has not received. A new veto or
team rule applies after the next refresh of the device. The hook
never releases an action later when queued delivery succeeds. Retry with
a new request after restoring connectivity. With chained delivery an
earlier unsent record can prevent immediate acknowledgement. The hook
checks the last acknowledged link and the pending suffix against the head
within its five-second receipt budget. It uploads through the waiting decision.
Later events wait for normal delivery. Scheduled refresh still verifies the
entire local chain.

An event marked `receipt_required` records the intended policy response
before delivery. Its `continue` value indicates a confirmed decision
conditional on receipt. The hook can still return a block if the reply
is lost. Only independent host evidence can establish what actually ran.

### Late records after a policy change

Organization policy can tighten while a device still holds unsent records.
The server checks each confirmation against the policy it cites. A forged
answer or one invalid under that policy is refused and [stops the queue](recovery.md#a-refused-audit-record). A
confirmation that was valid then but fails the newest organization policy
is stored and acknowledged. Its `superseded_by` field holds the newest
generation at first receipt. Causes include a withdrawn reviewer key, a
stricter confirmation level, blocked exceptions, personal review and a
stricter outage mode, including a return from `review` to the default
`elevated`. Responders see the field in the incident view. Exports
and SIEM records carry it as well. Retries never change it.

The field documents authority on arrival. It cannot establish whether the
action ran or whether the key was already compromised when it was used.
A hook waiting for a signed receipt gets no such allowance. The server
refuses a superseded approval on that route and the action stays blocked.
Clients from earlier releases upload queued receipt-bound approvals on the
same route when they arrive singly. Update these clients to drain them.

### Revoke every linked workstation

Provision one stable random 32-byte value per person within an organization.
Keep its 64 hexadecimal characters in a private file on the provisioning
host. Use the same control-plane reference for each of the person's devices
with `control enroll --kind device --subject-file "$ref"`. Use unique device
names and separate token files. Keep the reference off workstations.
It also supports distinct-person counting for aggregate reports.

On departure disable sign-in at the IdP, stop pending provisioning, and run
the operator command with the original reference. Include both optional
federation arguments to terminate the associated federated grants as well.
The private IdP file holds the exact UTF-8 subject string for the configured
issuer. Embedded spaces are preserved. A final line ending is optional.
Check the mapping in the source directory before submitting it.

```sh
"$gj" control offboard --org pilot --subject-file "$ref" \
  --federation "$federation_config" --idp-subject-file "$idp_sub"
```

The transaction deactivates linked devices across teams, their registered
descendants and the supplied federated identity. It blocks future enrollment
with the same reference and rebinding the supplied IdP subject, including
delayed requests. Repeating the operation returns zero additional revocations.
Treat it as permanent. For a transfer revoke only the old team grants and
deploy a new assignment. The output is a count. Verify the expected devices
in inventory. Unlinked devices, unrelated local accounts and reviewer keys
need separate revocation. Prior events survive. Already issued offline
snapshots can remain usable until expiry. Use endpoint management to cut
access immediately and preserve any undelivered evidence.

### Apply more than one team's rules

An enrollment has one home team for uploads and model accounting. Have the
provisioner resolve **all** additional policy memberships from an approved
directory mapping and pass one `--policy-team` per additional team. A device
receives their full policy documents. Only use this for people authorized to
see those policies. No directory discovery or extra reporting rights are
implied. Reject incomplete mappings in the provisioning workflow.

```sh
"$gj" control enroll --org pilot --team A --name laptop42 --kind device \
  --policy-team B --policy-team C --subject-file "$ref" --output "$token"
```

All teams must use v3 with identical Judge settings. Use guard or enforce.
The signed assignment covers up to eight additional teams. Each contributes
its most recent generally available policy. Canary cohorts apply within the
home team only. Missing or incompatible policies prevent a new assignment.
Verify the first sync before enabling hooks. Existing assignments can remain
valid until expiry.

Allow requires agreement from every team. An implicit review still counts.
Organization vetoes remain binding. The most restrictive confirmation,
receipt, exception and length settings apply. The event records additional
generations in sorted team order. Peer rule references use an opaque digest
of team, revision and rule ID. Historical checks use the original generation
even after a new policy is published. From schema 36, a current installation
and canary confirmation also require the ordered generations of all additional
teams. A delayed installation report that lowers or omits a previously
acknowledged generation returns HTTP 409. After a migration, reapply all grants as in the
[upgrade procedure](upgrade.md#upgrade-an-existing-pilot) before starting services.
Older reports with multiple memberships remain behind until a new client
syncs. A scoped database reader unable to verify another team sees unverified. To change membership revoke
the previous credential and provision a fresh device ID and snapshot location.
Do not leave a second, less restrictive enrollment active.

### Reconcile directory groups and devices

Use this alternative to manual enrollment on a trusted provisioning host.
The enterprise's login or directory automation verifies identity, group
membership and device ownership and delivers a **complete** snapshot per
person. Never accept these files from workstations. This CLI has operator
authority. Its input is a trusted export, not a self-service login. Keep
the federation configuration, keys, input, output and parent directories
private. Use opaque asset IDs and group aliases. Keep stdout private too.

Create the organization, teams and policies first. Example mapping file
for the organization configured in the federation file is shown below.

```json
{"organization":"pilot","groups":{
  "developers":{"team":"A","role":"device"},
  "operations":{"team":"B","role":"device"},
  "reporting":{"team":"B","role":"reader"}
}}
```

Send only relevant groups. The subject is the issuer's exact OIDC subject.
Give the operator the same private random reference used for offboarding.

```json
{"organization":"pilot","subject":"example-oidc-subject","generation":1,
 "groups":["developers","operations","reporting"],"devices":["asset42","asset57"]}
```

```sh
umask 077
mkdir -p "$state/issued"
"$gj" control provision --federation "$state/federation.toml" \
  --mapping "$state/mapping.json" --entry "$state/entry.json" \
  --subject-file "$ref" --output-dir "$state/issued"
```

- A device membership gives each asset an opaque ID and its own
  `<id>.token` file. The first team in ASCII sort order is home. Other
  device groups contribute [additional policies](#apply-more-than-one-teams-rules).
  A role group grants an existing federated role. Only one kind of human
  role per person is accepted. Token scopes still apply.
- Increment the generation on every change, including mapping changes.
  Replaying an identical desired state preserves active credentials.
  Stale or conflicting generations, unknown groups and conflicting human
  roles abort the transaction. **Existing rights survive failed imports.**
  Alert on failures. Use offboarding for urgent revocation.
- Ship each new credential only to the corresponding managed user and
  asset. Use the returned team and ID in the managed configuration.
  [Sync and verify](install.md#check-the-installation) the signed
  assignment before registering hooks. Never distribute the output directory.
  Tokens are written before commit. Only distribute files named by a
  successful result. Clean up orphaned files after a failure.
- Keep the complete device list when a laptop is offline. Omitted devices
  and roles are revoked. Changed team sets require fresh credentials.
  Existing local policy can survive until its expiry. Empty groups remove
  all directory grants. Use `control offboard` for permanent departure.
  With directory state present it also finds the federated binding from
  the private subject reference. Legacy grants must be retired before
  switching to directory ownership. Do not mix the two provisioning paths.

### Apply the registration plan on login

Run this step on each provisioned Linux workstation under its user account.
Start the central service first. Have the organization's authenticated
delivery process place the device's own `device.toml`, token, CA and any
signed installation manifest in a private directory. Pin the endpoint
and token file as described in [installation](install.md). Place the
[registration plan](../examples/login.toml) beside `device.toml`. Adjust
the host list and use dedicated settings files. Relative paths start at
the plan directory. Keep passwords and tokens out of the plan.

```sh
"$HOME/.local/share/gjallarhorn/venv/bin/gjallarhorn" control login-sync --plan "$HOME/.config/gjallarhorn/login.toml"
```

Invoke this command from the existing logon workflow after delivery.
Alternatively install [the user unit](../examples/systemd/gjallarhorn-login.service)
under `~/.config/systemd/user/` and run `systemctl --user daemon-reload`
then `systemctl --user enable --now gjallarhorn-login.service`. It runs on
user manager startup. With lingering or concurrent sessions this may
differ from every login. The unit requires the installation path shown
above. Keep the existing refresh timer for subsequent synchronization.

Login activation checks the candidate against the device mode, the client
version and a required [installation signer](devices.md#require-a-managed-installation)
before replacing the cache or reporting installation. The local manifest must
carry a valid signature from that signer. A successful
command generates missing registrations. Identical files are left in place.
Configure each host to load its dedicated file and complete any required
interactive trust prompt.
A missing credential, failed sync, incomplete signed set or conflicting
file fails the command. Correct the cause and retry. A failed login sync
does not remove previous registrations. An unexpired offline cache stays usable
if the download or one of the checks above fails. Later failures leave the new
assignment in place, and the server may already list it as installed. They include
an invalid personal policy, a changed or unpinned file and a conflicting registration.
The scheduled `control refresh` skips the checks above. It installs an assignment that
the device cannot meet, and the hook then blocks. Deliver manifest and signer to
every device before you publish the requirement. Use the organization's endpoint controls for removal and urgent
offboarding. This step neither collects OS credentials nor creates accounts.


#### Verify delivery on a second workstation

Install the managed wheel on each machine so the client can send its
installed version. Start with a new user session on each workstation.
Use different device grants for the same directory subject. Deliver the
signed registration plan's inputs before the user manager starts. For a
late delivery, trigger the unit after the files arrive.

```sh
systemctl --user show gjallarhorn-login.service -p Result -p ExecMainStatus
journalctl --user -u gjallarhorn-login.service -b --no-pager
systemctl --user start gjallarhorn-login.service
```

Look for a successful initial run with zero pending registrations and
verify both destinations against the signed manifest. Repeating the unit
should report `created: false`. Check the distinct device IDs using the
[operations status route](team-operations.md#monitor-one-team). Revoke one
grant in the directory, reconcile and repeat the sync on both machines.
Only the remaining grant should succeed. Check the service log for a
skipped condition as well as a nonzero exit status.

## Start a restricted enterprise pilot

Use a dedicated organization. The [example baseline](../examples/enterprise-baseline.toml)
is a complete replacement with no site-specific vetoes. Carry forward
every required prohibition. Applying it unchanged to an existing fleet
would remove those rules and disable observation. Helm settings do not
publish policy.

### 1. Prepare the service and separate policy duties

Follow [initialization](#initialize-the-service) through migration and grants.
For a fresh local pilot replace the two admin enrollments with these commands.
Run the independent review command once, before serving traffic.

```sh
"$gj" control enroll --org pilot --team B --kind policy --name author --output "$state/author.token"
"$gj" control enroll --org pilot --team B --kind policy --name reviewer --output "$state/reviewer.token"
"$gj" control review-mode --org pilot --team B --expected-generation 0 --mode independent
```

Give one credential to each operator. Start the API with `--specialists-only`.
A combined admin receiving HTTP 403 here is expected. Use the policy
credentials for plan, apply and review. For existing teams or federation,
follow the [specialist transition](accountability.md#restrict-the-entire-api-to-specialist-duties)
including separate responders. Finish pending changes before switching.
Prepare [separate services](deployment.md#split-deployments-in-kubernetes)
and matching grants. Test authorized and denied reads under the
[reporting row policy](database-roles.md#restrict-a-reporting-process-to-one-team).

### 2. Publish team rules and organizational limits

Use the [publication flow](#publish-the-first-policy) with each operator's
own token, `--mode guard` and [v3 rules](../examples/guard-policy.toml).
For example, the rule for an ordinary review uses
`argv = ["git", "status"]`. The corresponding acceptance case still uses
`command = "git status"` and now expects `review`. Review new allows
and supply matching cases. After independent approval use
`team_control show` to verify the current generation and policy. Skip
the broader reporting checks in the general walkthrough. A policy credential
cannot read history, list devices or search audit events. Verify sync
and acknowledgments on the workstation with `control status` and
`control refresh`, and leave case investigation to a responder.

Add your vetoes, minimum tested client version and
[installation signer](devices.md#require-a-managed-installation) to a
private copy of the enterprise baseline. Put top-level keys before any
table. Keep `reviewer_keys = []` initially. Inspect `control baseline-plan`
and publish through the [organization approval path](organization-review.md).

### 3. Enroll the person and device together

Provision a [private subject reference](#revoke-every-linked-workstation)
once per person on the provisioning host. Set `ref` to that file.
In [device preparation](#prepare-a-device) **replace** the enrollment
command with this one before issuing the token.

```sh
"$gj" control enroll --org pilot --team B --kind device --name "$device" \
  --subject-file "$ref" --output "$handoff/device.token"
```

Complete `device.toml` before the first test, because the signed manifest covers it.

1. Set `guard` or `enforce`, a pinned endpoint and `token_file`.
2. Set `audit_chain = true`, `integrity_signer` with the installation key from step 2
   and `integrity_manifest`.
3. Add the [local reviewer](guardrails.md#confirm-a-live-request). It also changes the
   timeout in the host settings. Exceptions stay blocked until its key is approved in step 4.
4. Run `control sync` once with the device token. The next command reads the signed policy.
5. Generate the host settings. Then [seal and sign](devices.md#sign-expected-hook-registrations)
   both files and deliver the signed manifest. Repeat this after every change to them.

Check a permitted action, an unmatched action, an
oversized command and a veto using synthetic inputs. Only the permitted
action should continue. Keep the subject reference off the device.

### 4. Verify a personal review before testing MFA

Independently verify the public key of the reviewer from step 3. On the provisioning host use the **same** reference
as enrollment.

```sh
"$gj" control bind-reviewer --org pilot --subject-file "$ref" --public-key "$reviewer_public_key"
```

Add the public key to `reviewer_keys` in a fresh baseline revision.
Review impact, publish and sync again. An ordinary review such as
`git status` with the example team policy should now reach the reviewer.
If the hook reports `minimum_mode`, renew the signed manifest. If the
request never arrives, check the socket, device subject, key binding,
approved key list and last successful sync. With `personal_review = true`
the [signed assignment](guardrails.md#bind-confirmation-keys-to-individual-accounts)
contains only keys common to both lists. An empty assignment blocks
exceptions before any factor prompt.

[Register the security key](guardrails.md#require-a-verified-security-key-for-exceptions)
and publish its factor mapping in a new revision. Repeat impact review
and sync. A team denial exception requires both confirmations, the
registered factor and a signed central receipt. Test loss of connectivity.
[Team traces](audit-learning.md) omit personal confirmation details by design.

Record the tested host, client build, policy revisions and outcomes.
Keep native permission controls enabled throughout the pilot.

## Refresh direct Keycloak memberships

For a root-path Keycloak realm with stable UUID subjects the provisioning
host can read direct group IDs from the [Admin REST API](https://www.keycloak.org/docs-api/latest/rest-api/index.html).
Use the same trusted mapping and per-person entry as above. Replace group
aliases in the mapping with immutable group IDs. Set the entry's groups
to an empty list. Keep the approved device list and an increasing
generation in the operator inventory. Check the mapping against the
realm before enabling removal. Only mapped IDs participate.

```sh
"$gj" control provision --federation "$federation" --mapping "$mapping" \
  --entry "$entry" --subject-file "$ref" --output-dir "$private_handoff" \
  --keycloak-token-file "$read_only_token" --keycloak-ca-file "$issuer_ca"
```

Invoke this command from the existing scheduler or directory event job,
including on membership changes. Issue a short-lived, read-only directory
token for this job. Never deploy it to clients. The provisioner reads
account state and two matching paginated membership lists, up to 1,024
direct memberships. A disabled account supplies an empty set. A changed
page, missing account, unavailable server or failed check stops the update.
Alert on failed refreshes. Existing grants can persist until explicit
revocation. Use offboarding for deleted accounts and urgent removal.
This is a point-in-time comparison, without transaction isolation at the
directory. Reconcile again after a concurrent directory change.

For the [Keycloak Admin REST API](https://www.keycloak.org/docs/latest/upgrading/)
assign the built-in `kc-admin-api` client scope and check the realm
Admin API audience, in addition to the required read grants. The isolated
realm fixture declares this scope explicitly because it imports its own
scope list. Do not copy fixture credentials or broaden a user login client.
