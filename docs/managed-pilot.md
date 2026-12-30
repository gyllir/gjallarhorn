# Try the managed pilot

For an initial installation start with the [workstation guide](install.md)
or the [organization rollout](organization-rollout.md). This page covers
the local demo and individual operations.

The control plane stores team policies and accepts audit events.
A device explicitly pulls a signed assignment and runs the same local
engine as a standalone installation. The hook works offline by default.
[Policy v2](policy.md) supports optional loopback advice for reviews. Managed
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

## Run the demo

With Docker Compose, cache the pinned PostgreSQL image and run the demo
from a checkout.

```sh
docker pull postgres:16-alpine@sha256:cf78e76683b9ca8c5733cbbdce6c9262b45b6767934dd0a95e671f9a0fc20685
uv run --locked --extra server python scripts/demo.py
```

The demo starts a disposable PostgreSQL instance and a loopback API,
enrolls two teams and uses the installed hook to replay the same Bash
event eight times. It checks enforcement, observation, a policy change,
rollback and an organization-wide denial. It then previews the effect of
lifting the denial without applying that change. The demo never executes the
proposed command. It shuts down both services and prints the path to
two private HTML reports in `.local/`. The reports include one deliberately
unreported device per team. Use `--output DIR` to choose another parent
directory. Docker Compose needs a local Unix socket.

[Run the two-team pilot](managed-pilot.md) to distribute signed policies,
test conflicting updates and inspect team-scoped audit events. The optional
server uses FastAPI and PostgreSQL. Install the `managed` extra for a client
or `server` for both roles. Standalone use needs neither.

Team readers and admins can export a [local dashboard](team-operations.md#export-a-team-dashboard)
with device rollout, recent hook responses and policy history. The report
opens offline in a browser. Operators can [export a team's audit events](audit-data.md#export-audit-events)
as NDJSON for a log platform and reconcile them with retention plans.

Use the [interactive team console](team-console.md) to filter audit
events, trace decisions, inspect rollout and review policy changes. Teams
can require approval by a second administrator and
[stage a policy on selected devices](canary.md) before team-wide rollout.
Operators can [require two signatures](organization-review.md)
for changes to organization-wide denials. [Browser sign-in](federation.md#browser-sign-in)
supports a local console without a token file. Try the three-role
exercise with a disposable database.

```sh
uv run --locked --extra server python -m scripts.console_demo
```

## Run the acceptance test

Use a local Docker daemon and a locally available [pinned PostgreSQL](#run-the-demo)
image. Pull the image first if needed. The test starts its own disposable
database on an ephemeral loopback port and removes the container afterward.
It does not use a configured database URL.

```sh
uv sync --locked --extra server
GJALLARHORN_POSTGRES_TEST=1 .venv/bin/pytest -q tests/managed
```

[The test](../tests/managed/test_pilot.py) starts a real HTTP server, creates
two teams, drives the installed hook in separate temporary Git repositories
and checks every step in the [pilot scenario](pilot.md#two-team-acceptance-scenario). Its harness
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
gjallarhorn control serve --service combined --synthetic-audit --key "$state/signer.key"
```

`--synthetic-audit` lets the team admin list single events below. Use it only with
synthetic data. Without it only a responder can look up a decision.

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
  Refresh the file before its one-hour expiry. On a managed
  device an expired policy blocks every action in every mode, including
  observation.
- The pilot uploads events from a private JSONL file and the server
  accepts identical retries. With `--synthetic-audit` the separate events endpoint
  lists up to 100 recent events. Use
  [trace](audit-data.md#trace-one-decision) to find an older retained event.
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
