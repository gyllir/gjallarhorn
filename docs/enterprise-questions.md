# Questions for an enterprise pilot

What organizations usually ask before a trial. The [rollout guide](organization-rollout.md)
describes the steps.

## Why add this to our agent's existing controls?

Keep native permissions and sandboxing. If one agent's managed settings
already cover your approval, rollout and reporting needs, they may be
sufficient. Consider Gjallarhorn when different teams need to own rules
under organization-wide restrictions, review the impact of each change
and keep decision records on infrastructure you operate. Budget for an API,
PostgreSQL, signing keys and an endpoint rollout process.

## How much work does policy maintenance take?

We have no measured weekly cost yet. Start in `observe` with a small
workflow. Review recurring grey areas, add independently labeled examples,
[compare the candidate](policy.md#preview-a-policy-change) and trial it on selected
devices. Record review time and rule changes per week. Frequency alone
never promotes a rule.

## How often will it block legitimate work?

The real-world rate is unknown. A rule for `git status --short` can leave
`git status -s` unmatched. By default an unmatched action gets `review` with reason
`no_match`. In `observe` the host decides. By default `enforce` and `delegate`
block it. A configured human reviewer can confirm one attempt in
`guard` or `enforce`. If the team policy asks a model, a high risk rating or a
missing assessment adds a [second confirmation](judge.md#escalate-unknown-actions)
by default. A model recommendation can never approve a request.
Only [delegation](action-contract.md) can explicitly approve a matched allow.
Measure would-be blocks among independently judged legitimate attempts,
and count unsafe approvals and processing errors separately.

## Can different agents use the same policy?

The [typed action contract](action-contract.md) supports a common
policy. [Policy v2](policy.md) covers literal argument lists,
explicit command chains and directory constraints. Linux [host checks](action-contract.md#host-adapters)
cover Claude Code, Codex CLI and Copilot CLI to different depths.
Claude Code defaults to Bash, with optional Read, Write,
Edit and MCP handlers. The `check` CLI also accepts HTTP actions.
Kiro has synthetic replay coverage. Verify each adapter's input coverage,
failure behavior and actual host response before relying on equivalent enforcement.

## How do we detect devices where protection has stopped?

A laptop can be powered off for three weeks. Its status stays **unknown**.
If independent endpoint telemetry shows it is active again and reports
still fail to arrive after your grace period, investigate the gap. A removed
hook cannot report its own absence.

Compare [installation reports](team-operations.md#check-a-rollout) with device inventory.
A current snapshot report alone cannot establish that the hook runs. Check
local `control status`, refresh failures and pending audit data, then test
the hook independently. See [who owns each check](../README.md#security-boundaries-and-shared-responsibility).

## What evidence can an auditor or responder obtain?

Trace a request ID to the enrolled device, time, policy revisions, rule or
reason, verdict and requested host response. Operators can export receipts
and reconcile them with a local sample. With incident capture configured,
two key holders can recover additional details for one attempt. Correlate
the reported OS account with a separate identity register. An optional
[sealed decision archive](decision-evidence.md) preserves the warning
and each signed answer on the device. An optional [central vault](decision-vault.md)
accepts an encrypted copy and supports case holds. Confirm actual
execution with independent host evidence. A blocked request alone shows
neither execution nor who personally initiated it. A disabled hook, invalid
configuration or failed audit write can leave a gap.

## What happens if the service goes down across 2,000 devices?

Each hook checks its local signed snapshot. Default checks need no API call.
An optional [model gateway](model-gateway.md) can add a network wait
for eligible requests. If it is unavailable, explicit rules still decide. An
unmatched action then needs two confirmations. The organization can
[choose one confirmation or a block instead](model-gateway.md#live-failover). The enterprise example requires two
steps and FIDO2 for an outage exception. [Central receipts](organization-rollout.md#require-central-evidence-before-returning-a-confirmation)
can also make elevated exceptions or all confirmations depend on a live
connection.
Existing snapshots expire **one hour after issue**. Until then,
disconnected devices can miss revocations and emergency changes. After
expiry, refresh the snapshot to resume. An unreadable managed policy
can block even in observation because the hook cannot verify the
organization's minimum requirements. Audit uploads resume on a
successful retry. A full or unwritable queue blocks enforcement.
The [local fleet exercise](performance.md#stage-a-revision-on-a-synthetic-fleet)
used 1,000 simulated devices. Capacity and recovery for 2,000 real endpoints
require a separate [outage drill](recovery.md).
