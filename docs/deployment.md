# Private pilot deployment artifacts

The [Dockerfile](../Dockerfile) builds the API and command-line client from
the locked server dependencies. The [Helm chart](../deploy/helm/gjallarhorn/Chart.yaml)
defaults to one API replica, a ClusterIP service and an ingress NetworkPolicy.
An optional [two-replica configuration](#two-api-replicas) adds a disruption budget.
PostgreSQL and credentials are external. There is no public ingress,
registry publication, cluster installation or automatic migration step.

For optional centralized inference see [model registry and Helm Secret setup](model-gateway.md#configure-the-collector).
When reusing older Helm values, explicitly set `eventsPerMinute` and `serviceMode`
if missing. Before the first upgrade to `operations`, set up the
[separate database logins](database-roles.md#split-audit-access-across-services)
and a reports release.
Use 600 for the default limit. Zero disables it and null fails validation.
Set `HELM_BIN` to the Kubernetes Helm executable if another program shares its name.

## Verify locally

Use a local Docker daemon with Buildx, the [pinned PostgreSQL](managed-pilot.md#run-the-demo) test image,
uv, Kubernetes Helm and kubeconform. The first run downloads public build
images, Python packages and Kubernetes schemas. Run from the checkout.

```sh
scripts/check-deployment.sh
```

With Nix, select Kubernetes Helm explicitly if another binary uses the
same name.

```sh
UV_PYTHON="$(command -v python3)" nix shell nixpkgs#kubernetes-helm nixpkgs#kubeconform --command scripts/check-deployment.sh
```

The check lints the chart, renders the default, federated and replicated
configurations, rejects unsupported replica counts and validates the
resources against Kubernetes 1.35 schemas. It also builds the local image
and tests it against an isolated PostgreSQL instance. The container runs as UID
65532 with a read-only root filesystem and all Linux capabilities dropped.
The test exercises the chart's key staging code, TLS readiness and an
authenticated metrics request. No API port is published on the host.

The test does not exercise a Kubernetes scheduler, Secret projection,
network enforcement, service DNS or rollout. Test these in an isolated
namespace before any pilot use.

## Prepare a pilot

1. Build and review the image. For local rendering the chart defaults to
   `gjallarhorn:pilot-local` with pull policy `Never`. For a private registry
   supply `image` by digest, `imagePullPolicy` and any `imagePullSecrets`.
   No image is published by this repository.
2. Initialize the separate database using the operator account. Prepare
   [runtime grants](database-roles.md#separate-the-database-roles). Supply
   only the runtime connection string to the API. For a remote database,
   configure server identity verification and a trusted database CA.
   Set `databaseCaConfigMap` to an existing ConfigMap containing `ca.pem`.
   Use `sslmode=verify-full` and `sslrootcert=/database-ca/ca.pem` in the
   connection settings.
3. Provision the existing Secret named by `existingSecret`. The table below
   describes the keys. Keep secret values outside Git and Helm values.
4. Optionally point `federationConfigMap` at a trusted ConfigMap containing
   [federation.toml](federation.md) and all referenced public PEM files. Protect
   The init container stages these files under `/keys/federation`. Restart
   the pods after updating the ConfigMap to load the new keys.
   write access to this configuration as carefully as the trust store.
5. The Service name equals the Helm release name. Use a DNS-compatible
   release name starting with a letter. Issue a certificate covering the
   actual Service DNS name clients use. Validate with a client connected
   over [HTTPS](managed-pilot.md#test-https-locally).
6. The chart allows inbound TCP traffic on 8765 from same-namespace pods
   labeled `gjallarhorn-client=<release-name>` or
   `gjallarhorn-client/<release-name>=true`. Check that the network
   plugin enforces [NetworkPolicy](https://kubernetes.io/docs/concepts/services-networking/network-policies/).
   Other policies may add permissions. Restrict who can create or relabel
   pods. Plan database and DNS egress separately.

| Secret key | Contents |
| --- | --- |
| `database-url` | PostgreSQL runtime DSN |
| `signer.key` | Hex-encoded Ed25519 private key from `control keygen` |
| `tls.crt` | Server certificate chain in PEM format |
| `tls.key` | Private PEM key matching the server certificate |

The init container copies only the three key and certificate files into
an in-memory volume using mode 0600. The API mounts that volume read-only.
Replace the pod after changing these startup secrets or federation settings. The
single-replica Recreate strategy implies downtime. Plan upgrades within the
client cache lifetime and follow the [recovery drill](recovery.md).

The TCP liveness probe checks that the process is listening. HTTPS
readiness checks database connectivity and schema versions. Independently
check certificate trust and hostname from a client, since Kubernetes
[HTTPS probes](https://kubernetes.io/docs/concepts/workloads/pods/probes/)
skip certificate verification.

## Organization access and models

An optional values file can enable [aggregate organization reports](audit-learning.md#central-security-console).
Set the readers on the reports release, which answers these requests, and on the
operations release, which shows the console its rights. Each reader needs an active
membership. Specify the exact identifiers, without wildcards. The reader
grant does not confer model administration rights. The reports login also needs
`-v organization_reports=true` in its [runtime grants](database-roles.md#restrict-a-reporting-process-to-one-team).

```yaml
securityReaders:
  - organization: pilot
    team: Security
    id: lead
```

Mount the [model registry](model-gateway.md) only in the operations release.
The chart refuses it for reports.

```yaml
modelRegistrySecret: judge-credentials
```

The chart validates the grant list and Secret name locally. Verify that
the Secret exists and contains the expected registry and keys before rollout.

## Two API replicas

Set `replicaCount: 2` for a controlled redundancy trial. The default
`replicaCount: 1` keeps the original Recreate strategy. The chart accepts
only these two counts. Inspect the result without contacting a cluster.

```sh
helm template pilot deploy/helm/gjallarhorn --set replicaCount=2
```

- Both replicas must use the **same** PostgreSQL database, policy signer,
  issuer configuration, trust roots and compatible API and schema versions.
  Keep clocks synchronized. Budget connections for both processes and
  temporary overlap during replacement. The clients retain a single
  Service address. Recheck a policy generation before retrying a write
  whose outcome is unknown.
- The [Deployment](https://kubernetes.io/docs/concepts/workloads/controllers/deployment/)
  requests zero unavailable pods, one surge pod and ten seconds of
  readiness before a replacement counts as available. Allow capacity
  for a third pod. These settings apply to compatible rollouts only.
  Stop all old writers for a schema change or signer switch. Follow the
  [upgrade drill](upgrade.md#upgrade-an-existing-pilot). A rolling
  transition between two different active policy signers can cause
  mismatched device reports and refused snapshots.
- The scheduler constraint uses hostnames, a maximum skew of one and
  two minimum domains. [Revision matching](https://kubernetes.io/docs/concepts/scheduling-eviction/topology-spread-constraints/)
  uses `matchLabelKeys` with `pod-template-hash` so old pods do not count
  towards the distribution of their replacements. Check that the cluster
  supports this field and provide at least two eligible nodes. A pod may
  remain pending if only one node qualifies. Check placement again after
  scaling or replacement. The [disruption budget](https://kubernetes.io/docs/concepts/workloads/pods/disruptions/)
  asks for one available pod during voluntary evictions. It cannot
  prevent a machine failure or enforce the rollout strategy.
- Before a trial, check Service routing to each pod, readiness after
  a database outage, the effect of withdrawing one endpoint and the
  ability to reconcile any unacknowledged writes. Keep an independent
  recovery plan for PostgreSQL, credentials and policy keys.

### Local process failure drill

```sh
GJALLARHORN_POSTGRES_TEST=1 .venv/bin/pytest -q tests/managed/test_replicas.py
```

The [test](../tests/managed/test_replicas.py) starts two separate TLS
API processes on loopback with one signing key and a disposable database.
Two writes target the same generation. Exactly one succeeds. The test
stops one process abruptly after a committed event, replays that event
against the survivor and checks for a single receipt. It then verifies
a new revision and revocation on the survivor and checks the state of a
replacement process. Clients select the endpoints explicitly. Kubernetes
routing, failover timing and PostgreSQL availability remain unmeasured.

## Optional accountability controls

Helm accepts two strict booleans. Both default to false.

- `specialistsOnly: true` requires [separate duties](accountability.md#restrict-the-entire-api-to-specialist-duties).
  Complete all prerequisite reviews and stop permissive replicas before switching.
- `decisionVault: true` enables [sealed deposits](decision-vault.md).
  Provision the optional column grants first. Keep custodian keys out of
  the cluster. Configure authenticated upload limits on the ingress.

Run `scripts/check-deployment.sh` to check flag presence and absence,
reject string-valued booleans and validate the generated resources.

## Optional network restrictions

With `mutualTLS: true`, add the trusted client issuer bundle as
`client-ca.pem` in the runtime Secret. Every API client needs a certificate
and key in addition to its normal credential. The in-container readiness
probe uses a dedicated client pair (`probe.crt`, `probe.key`) and server
CA bundle (`probe-ca.pem`). Include the IP SAN `127.0.0.1` on the server
certificate for this loopback check. Restart pods after probe credential rotation.

Devices with a gateway judge need a version after v0.5.0a5 and a `[managed.endpoint]`
with `client_cert` and `client_key`. The judge presents this pair if its `host` and
`port` name the same origin. Older devices get no assessment behind mutual TLS.
Update them before you publish a policy that depends on it.

Set `restrictEgress: true` to isolate outbound traffic. An empty list denies
all egress under this policy. Replace the illustrative addresses below with
the actual DNS, PostgreSQL and optional model destinations. Verify the
effective rules with the cluster network plugin and other policies before
rollout. NetworkPolicy allows traffic permitted by any applicable policy.

```yaml
restrictEgress: true
egress:
  - {cidr: "192.0.2.53/32", protocol: UDP, port: 53}
  - {cidr: "192.0.2.53/32", protocol: TCP, port: 53}
  - {cidr: "192.0.2.10/32", protocol: TCP, port: 5432}
```

### HTTP operational log

The API CLI emits a record on response start to `gjallarhorn.access` with
a bounded method, static handler name and status. Status 401 uses
`authentication_failed` and 403 uses `access_denied`. Successful readiness
probes are omitted. The handler name is shared across teams. The logger
omits addresses, raw paths, query strings, credentials and payloads.
A lookup of one decision adds a record with organization, team, the
credential name and role, request ID and `found` or `not_found`. It names
who looked, never the device or person concerned. The same record can link
a credential to an investigation, so restrict access and set a retention
period. Send it to a system that responders cannot edit if you audit them.
Configure retention and log rotation at the service boundary. Check proxy
and ingress logging separately. A response status is operational telemetry
and does not establish that a host executed an action.

### Rotate database logins while serving requests

For enterprise deployments set `requireDatabaseTLS: true` or pass
`control serve --require-database-tls`. Use a fixed, password-free runtime
DSN such as `host=db.example.org dbname=pilot sslmode=verify-full sslrootcert=/database-ca/ca.pem`.
The API rejects socket connections and weaker verification in this mode.
Configure migration, backup and maintenance clients separately.

Use a protected directory and set `--database-credentials` to an absolute
file path. In Helm set `databaseCredentialsSecret` to the name of a separate
Secret containing `credentials.json`. This also requires verified database TLS.
The file contains exactly two JSON strings named `user` and `password`.
Use mode 0600 or a dedicated service group with mode 0440. The file must
belong to root or the service account. Protect all parent paths and any
volume links. Keep the signer and the deployment DSN outside this file.

1. Apply [scoped grants](database-roles.md#separate-the-database-roles) to the replacement login for the same team. Verify the replacement against the
   configured database using a private readiness check.
2. Atomically replace the complete file or update the projected Secret.
   Every new API connection reads one credential pair. In-flight connections
   can finish. Missing or invalid credentials yield 503.
3. Allow time for every replica to receive the new projection. Exercise
   readiness on each replica and confirm the new login in PostgreSQL.
   If necessary restore the previous file while both logins still work.
4. Disable login on the old account after all replicas switch. Check for
   outstanding sessions before retiring its credentials. Record the change
   time and result in your secrets manager without copying passwords.

The service needs no restart for this file. Changes to the target database,
CA mount configuration or other startup secrets still require a rollout.

## Split deployments in Kubernetes

Deploy one pair per team, for example ops-a and reports-a behind one
team-specific origin and ops-b and reports-b behind another. Use a fresh
[database login pair](database-roles.md#restrict-a-reporting-process-to-one-team)
for each. Use separate release names, Secrets, login credentials and service
identities for [operations and reports](database-roles.md#split-audit-access-across-services).
Set the following values in addition to the deployment-specific image,
network, trust and federation settings. The public verification key is
the 64-character lowercase hex output of `control keygen`.

```yaml
# Operations release
enterprise: true
serviceMode: operations
existingSecret: gjallarhorn-operations
databaseCredentialsSecret: gjallarhorn-operations-db
```

```yaml
# Reports release
enterprise: true
serviceMode: reports
verificationKey: "<replace with public verification key>"
existingSecret: gjallarhorn-reports
databaseCredentialsSecret: gjallarhorn-reports-db
```

The reports Secret supplies only its own database URL and TLS material,
including optional client authentication and probe files. Keep signer and
provider secrets out of the reports release. The chart rejects model and
vault intake settings there. The enterprise option requires split services
and sets database TLS verification and specialist-only access on both.
Configure the client-facing route split separately. A proxy in the same
namespace needs one label per release, for example `gjallarhorn-client/ops-a=true`
and `gjallarhorn-client/reports-a=true`. Check both endpoints
and use the same issuer and public verification key across the pair.
Use the separate organization baseline settings for personal confirmations,
receipt requirements and signed registration checks.

For scoped reports use fresh role grants for every replacement login as
described in the [row policy procedure](database-roles.md#restrict-a-reporting-process-to-one-team).
Do not use the inherited rotation role pattern for those logins.

### Change the database password of one login

A home installation can keep its single database login. Start the service
with a password-free `GJALLARHORN_DATABASE_URL` with explicit host and
dbname and `--database-credentials /private/runtime.json`. Remote hosts
require verified TLS. Then a new password needs no restart.

1. As the service account write the new password to a second private file,
   `/private/next.json`, with the same `user`. Keep both files at mode 0600.
2. As the database owner run `\password LOGIN` in `psql`. It asks for the
   password and sends only a hash, so nothing reaches the shell history or
   the server log.
3. As the service account run

```sh
gjallarhorn control switch-database-login \
  --current /private/runtime.json --candidate /private/next.json
```

The command connects with the new password, checks the schema and that the
login is unprivileged and then replaces the file. If a check fails, the
current file stays in place. A storage error while replacing the file can also be
reported after the new file became active. Compare both files and check readiness
before you retry or go back. New connections get HTTP 503 between steps 2
and 3. Hooks treat this like any short server outage. Actions that need a
live receipt block and queued events upload later. Prepare step 3 before step 2 to keep this to seconds. For a change
without that gap use two logins as described below. Delete `next.json`
afterwards.

If the password is part of `GJALLARHORN_DATABASE_URL`, change it with
`\password`, update the protected environment file and restart the service.

### Switch a small installation to a prepared login

When using local private credential files and the supplied row policies, provision the new PostgreSQL login with the same grants first.
Keep the old login valid. Use the same password-free runtime
`GJALLARHORN_DATABASE_URL` as the service, with explicit host and dbname.
Remote hosts require verified TLS. Run as the service account.

```sh
gjallarhorn control switch-database-login \
  --current /private/runtime.json --candidate /private/next.json
```

Both files must already exist and be private. The command connects
with both pairs, checks the schema and compares table, column, function and sequence
permissions, direct row policy expressions and schema creation rights in the public schema before atomically replacing the current file.
Authentication failures leave the original in place. After a storage error the
candidate can already be active. Check the file and readiness before you retire
either login. The command does
not change PostgreSQL passwords, validate arbitrary policy semantics or disable the previous login. Check readiness and application
access before retiring it. Keep a protected rollback copy. Use your
secret manager for projected volumes, custom row policies or fleets.

### Request admission

The built-in control server uses a concurrency threshold of 128 per worker.
Open connections (including idle keep-alives) and active tasks count
toward separate limits. The incoming connection itself counts, so the
128th simultaneous connection can already receive HTTP 503. Only readiness
is public. Missing, duplicate or malformed Bearer headers on protected routes
are rejected before opening a database connection or reading the request body.
A plausible header still consumes bounded upload capacity. Authentication runs
after the bounded read and before JSON decoding, so slow uploads hold no
transaction. Role checks precede JSON decoding. Rules that depend on the decoded content
follow schema validation. Apply connection and request limits at ingress,
including for readiness. Account for open keep-alive connections when sizing.

### Operator input and recovery

Prefer `control bind --subject-file PATH` with an owner-only file containing
the exact printable ASCII subject, without spaces. The legacy `--subject`
option exposes its argument to process listings and shell history.

For `control forward-findings`, use `--cursor-file PATH` in a private state
directory instead of a numeric `--after` to persist progress after each
successful delivery. Use one file per organization, team and endpoint.
A missing file replays from zero. Keep receiver deduplication enabled since a
crash after delivery can precede the checkpoint.

Refresh reports a missing audit file on stderr. A surviving cursor or chain
head makes that condition an error. Without either marker an empty first run
and total local state loss look the same. Reconcile central receipts separately.

The control client budgets five seconds per HTTP exchange (15 for model
evaluation). Connection time consumes this budget. A timer interrupts a slow
response on the connected socket. Operating system name resolution and
connection setup can still overrun the budget. Use a supervisor for a strict
deadline over an entire multi-request command.
