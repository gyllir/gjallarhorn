# First pilot day

Use an isolated Linux workspace, synthetic identities and a reviewed
checkout matching the test package. Keep host protections enabled.
Record build, profile, elapsed time, operator interventions and unresolved
steps. Use a separate machine or disposable environment for each trial.

## Solo

Start with the [standalone install](install.md#install-the-cli). The
observation example records a denial while permitting the action.
For a real block in a disposable policy, set `gj` to the absolute path
of the installed CLI. Run the following in Bash from the checkout.

```sh
set -eu
d=$(mktemp -d)
cp examples/guard*.toml "$d/"
probe() {
  printf '%s\n' '{"kind":"shell.exec","command":"pwd"}' |
    "$gj" check --config "$d/guard.toml"
}
probe
sed -i 's/guard-demo-1/day-two/; /id = "location"/s/"allow"/"deny"/' "$d/guard-policy.toml"
"$gj" validate --config "$d/guard.toml"
if probe; then exit 1; else test "$?" = 2; fi
tail -n 2 "$d/guard-events.jsonl"
```

Check for continue, then block with revision day-two and rule location.
No shell command in the event is executed. Discard only the temporary
directory when finished.

## Small IT team

Prepare Docker and the local PostgreSQL image from the
[managed guide](managed-pilot.md#run-the-acceptance-test). Use a fresh
checkout. Rehearse a device registration, an additional membership and
a team policy change with the public test harness.

```sh
uv sync --locked --extra server
GJALLARHORN_POSTGRES_TEST=1 .venv/bin/pytest -q \
  tests/managed/test_cli.py tests/managed/test_access.py::test_directory_delivery \
  tests/managed/test_pilot.py::test_two_team_pilot
```

Inspect the [decision sequence](two-team-pilot.md). For a real rollout,
start the service, assign an owner and onboard one colleague following
[organization rollout](organization-rollout.md). Check the new revision
on the device and match the request ID to a central receipt.

## Enterprise

Add the [Keycloak fleet check](performance.md#verify-tenant-boundaries-with-a-real-browser-login).
With the same dependencies as the small-team run, rehearse separate
policy and incident response duties.

```sh
GJALLARHORN_POSTGRES_TEST=1 .venv/bin/pytest -q \
  tests/managed/test_access.py::test_specialist_scopes_do_not_inherit_reader_or_admin \
  tests/managed/test_incident.py::test_two_custodians_and_private_case \
  tests/managed/test_database.py::test_split_access
```

Verify that the platform view excludes identities. Use only a designated
case to retrieve evidence. Compare decisions with independent host events.
Rehearse revocation, rotation and [recovery](recovery.md) before expansion.

## Stop conditions

Pause rollout on an unexpected continue, absent evidence, a scope mismatch
or an unverified signer. Preserve the last working configuration, record
the gap and repeat the affected check after correction. Harness results
cover technical paths only. Actual endpoint deployment, ordinary user
effort and site-specific identity controls need a supervised field trial.
