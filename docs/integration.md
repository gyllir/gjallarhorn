# Enterprise integration contract v2

An organization can distribute Gjallarhorn with its existing software
delivery system. Start with the [machine-readable contract](../contracts/integration-v2.json).
Each [private package](packages.md) includes the same file as
`integration.json`. Read it before installing anything. The pilot has
been exercised on Linux with Python 3.13 and 3.14. Device state relies
on POSIX permissions, advisory locks and atomic file replacement. A
workstation can also run macOS or [Windows](windows.md), which uses access lists
instead.
Qualify other environments separately.

| Boundary | Gjallarhorn provides | The organization supplies |
| --- | --- | --- |
| Intake | Wheel, source archive, dependency pins, three SBOMs and a checksum manifest | Build approval, trusted digest or detached signature, internal distribution and retention |
| Workstation | Local CLI, configuration validation, decision interface and hook settings generator | Trusted executable paths, endpoint provisioning, host configuration, mode selection and filesystem protection |
| Managed device | Signed assignments, local cache, audit queue, refresh and status commands | Unique device enrollment, credential delivery, trust pins, scheduler, clock and alerting |
| Service | API, schema migrations, team roles, review and rollout controls | PostgreSQL, TLS, signing key custody, network controls, backups and recovery |
| Host integration | Typed decisions and [host adapters](action-contract.md#host-adapters), tested on Linux and partly on macOS and [Windows](windows.md) | Mapping host actions, enforcing responses and independently verifying execution |

## Accept a package

1. Obtain the expected full Git commit and SHA-256 of `SHA256SUMS`
   through a trusted channel. If using a signing service, sign the exact
   manifest bytes and verify that detached signature with an independently
   trusted release key. Keep signatures and other local files outside
   the package directory. The policy signing key belongs to the API.
2. Run the [offline verifier](../scripts/verify_package.py) from a trusted
   checkout or a separately approved copy. For [signed releases](packages.md#verify-and-install)
   use the bundled attestation and GitHub CLI. The following private-build
   path uses an independently pinned digest and the Python standard library. The directory must contain exactly the supplied
   files. Run it before installation and preserve the original directory.

```sh
python3 -I scripts/verify_package.py --package "$package" \
  --commit "$approved_commit" --manifest-sha256 "$approved_manifest_sha256"
```

3. Require exit 0 and `ok: true`. The JSON report includes the commit,
   wheel digest and component counts. Exit 1 rejects the package. Invalid
   CLI usage exits 2. Stop on any other failure or unreadable response.
   The check compares supplied artifacts with the pinned manifest. Trust
   in that pin comes from the organization's approval process.
4. Read `build.json`. Require the supported integer `contract_version`
   in both JSON files. Select a key from `profiles` in `integration.json`.
   Use the same key in `build.json.sboms` to find the SBOM filename,
   SHA-256 and requirements file. A null requirements path denotes a
   standard-library-only installation. The software version can recur
   across pilot builds. Identify an approved build by commit and digest.
5. Import the [profile SBOM](packages.md#software-bill-of-materials) and
   perform dependency and license review. For container deployments,
   inventory the final runtime image separately. Install the selected
   profile into a fresh environment using the [workstation instructions](install.md).

## Connect an endpoint

Provision an absolute TOML configuration path outside the agent workspace.
Protect the policy, queue, credential files and parent directory. Use one
device identity per installation. Keep private state owned by the account
running the hook and scheduler. The hook consumes local files. It does
not need a database password, API token or admin rights.

| Operation | Integration behavior |
| --- | --- |
| `gjallarhorn validate --config FILE` | Check the local configuration and policy. Require exit 0. Output is diagnostic text. |
| `gjallarhorn check --config FILE` | Send one [typed action](policy.md#try-a-decision) as JSON on stdin. Read the JSON response and the exit code together. The check attempts an audit write outside standalone explain mode. |
| `gjallarhorn hook --config FILE` | Accept a [Claude Code event](action-contract.md). A denial can exit 0 with JSON on stdout. Empty stdout on success leaves permission handling to the host. |
| `gjallarhorn control sync` | Perform the first authenticated pull, verify and install the assignment, then report installation. A report failure can leave a valid new cache. |
| `gjallarhorn control refresh` | Schedule independently of hook execution. Attempt sync, then send up to 100 queued events even on sync failure. Either failure exits nonzero. Only acknowledgments advance the cursor. |
| `gjallarhorn control status` | Inspect local validity, revision, remaining lifetime and queue state without network access. Exit 1 can indicate a warning, including low queue capacity. |

For a custom adapter use `check`. `continue` retains native checks,
`block` stops the action, and `approve` is an explicit grant in delegation
mode. Exit 2 can indicate a block or an error. Never grant permission on
an absent, malformed or contradictory result. Test all three paths before
enabling delegation. A policy verdict in observation mode can differ from
the requested host response.

For managed commands pass `--config` and the same HTTPS `--url` each
time. Add `--token-file` for sync and refresh and `--ca-file` when needed.
Require successful exit and valid JSON. The CLI can emit a diagnostic
on stderr instead of JSON on failure. The [rollout runbook](organization-rollout.md)
includes a concrete Linux scheduler example. Your agent or scheduler may
invoke these commands directly.

## Operate and change the integration

- Use `GET /health/ready` without a bearer token (supply a certificate when mTLS is required) for database and schema
  readiness. Verify TLS and run an authenticated check separately. The
  remaining routes in `integration.json` require bearer authentication.
  Use a device token for device operations and a scoped human credential
  for team reads. Prefer the CLI to implement signed cache replacement
  and idempotent audit delivery.
- Alert on expired or stale assignments, failed refreshes, queue pressure
  and unexpected device versions. Compare [team metrics](team-operations.md#monitor-one-team)
  with local status and host evidence. An installation report is a device claim.
- Use matching service and operator builds. Check `api.database_schema`
  before migration and follow the [upgrade procedure](upgrade.md#upgrade-an-existing-pilot). Preserve device state on upgrades. Qualify changes on
  a test group and [rehearse recovery](recovery.md). Keep the previous
  environment and configuration together. Policy rollback requires a
  new revision. Restoring database state requires separate reconciliation.
- Schema 38 separates operations and reporting by default. Allow for
  `last_24h.suppressed` and null counts in team metrics. The reporting
  window covers the previous complete UTC day. The optional error rate is
  a rounded percentage. A team report contains no individual events or
  device sequence counters. The model API reports monthly warning bands only.
  See [budget fields](model-gateway.md#monthly-limits-and-forecast).
  Use the responder route with a request ID for a specific investigation.
  The package verifier also reads existing v1 artifacts. The HTTP prefix
  stays /v1. Check contract_version before interpreting a response. See [metrics](team-operations.md#monitor-one-team).
- This is a versioned pilot interface. Reject unknown contract versions.
  Consumers should tolerate additional JSON fields and reject unknown
  decision values. Match the package to its contract. The listed routes
  are the integration subset. Changes to package format, CLI semantics
  and API compatibility require review before distributing an update.
