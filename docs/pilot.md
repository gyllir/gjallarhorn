# Rehearse and run a pilot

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

Inspect the [decision sequence](#two-team-acceptance-scenario). For a real rollout,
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

## Two-team acceptance scenario

**Question** — Can an administrator change what one team may run and verify
the outcome without changing another team's policy?

### Setup

Use two isolated clients, A and B, each registered to a different team in
the same organization. Give each client an identical disposable Git repository.
Submit `git status` through the agent integration on each client at every step.
Configure the host to permit this test command independently of Gjallarhorn.
Use a test harness to record whether Git actually ran. The
[action contract](action-contract.md) also tests the case where the host
itself denies execution.

Both clients start in enforcement mode. Policy A1 allows the command. Policy
B1 denies it solely to make the difference observable. Wait for each affected
client to acknowledge its assigned revision before checking the result.

### Expected results

| Step | Team B policy | B mode | B decision | Git runs on B |
| --- | --- | --- | --- | --- |
| Initial assignment | B1 | Enforce | Deny | No |
| Observe the same rule | B1 | Observe | Deny | Yes |
| Re-enable enforcement | B1 | Enforce | Deny | No |
| Publish an allow rule for B | B2 | Enforce | Allow | Yes |
| Restore B1 rules as a new revision | B3 | Enforce | Deny | No |

At every step, A must keep A1, return Allow and run Git. Its client must
never receive a B policy. B3 must have a distinct revision identifier so
an auditor can distinguish the rollback from the initial assignment.

### Evidence required

- Match each attempt to its audit event by request ID. Check team, client,
  active revision, matched rule, mode, decision and whether the agent let
  the call proceed. Compare with the execution recorded by the harness.
- Confirm that the central audit events omit raw command text by default.
- Attempt to read and update B's policy as an administrator scoped to A.
  Both operations must be denied. Verify that B's assignment is unchanged.

This scenario tests the integrated command path. It does not establish
coverage of commands launched outside the integration.

## Voluntary pilot worksheet

Start after the [operator rehearsal](pilot.md) and local
[privacy review](privacy-review.md). Agree on purpose, participants,
retention, withdrawal, access and deletion before collecting feedback.
Freeze feature changes during the trial except for safety corrections.
Use synthetic cases first. Keep personal decisions in the authorized
case workflow. Do not copy raw commands or user identifiers here.

### Developer

Try an allowed action, an explanation, a decline and a policy block.
Repeat with a changed rule. Collect optional anonymous feedback across
a sufficiently large group. Suppress small cells and identifiable text.

- Which step interrupted work? Record an approximate time band.
- What consequence and safer option did the warning describe?
- When did a repeated warning become easy to dismiss?
- Was it clear how to stop, retry or contact the policy owner?

### Platform team

Record setup hours, number of manual transitions, updates per period,
maintenance time, failed refreshes and recovery effort. Pick one
aggregate pattern, propose one rule change and verify its effect with
the same synthetic corpus. Mark insufficient group sizes as unavailable.

### Incident response

Exercise two synthetic cases with separate custodians. First match a
decision to independent host evidence of execution. Then investigate
a confirmed request the host refused. Check signatures, request ID,
sequence gaps, timestamps, case authorization, access logging and
closure. Withhold the host record once and require an unknown outcome.
Keep the second case as a check against false attribution.

### Process owner

Map each existing checklist row to one enforceable step. Include the
information security, privacy and employee representation reviews
applicable to the deployment.

| Requirement | Required step | Expected / observed evidence | Owner | Gap | Recurring cost | Accepted by / date |
| --- | --- | --- | --- | --- | --- | --- |
| Example exception | Fresh factor before release | Signed decision / pending | Policy owner | Execution requires host record | Measure | Pending |

Record unmet requirements and stop conditions before considering further
features. Rank changes by missing controls, unreliable evidence, operating
cost and observed friction. A signed answer demonstrates the recorded
procedure. Improved judgment is an optional research question.
