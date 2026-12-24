# Stage a team policy on selected devices

Start with a published policy and at least two active devices. A canary
assigns the new revision to 1–100 named devices. At least one active
device must stay on the previous revision. Newly enrolled devices also
receive the previous revision. The organization layer applies to both
groups. Each client updates on its next successful sync.

![Synthetic team rollout with one test device](canary.png)

A revoked test device blocks promotion with `device_revoked`. Abort and
submit a new cohort. Pending proposals become stale when a selected device
is revoked or no active device remains outside the trial. A reviewer can
reject a stale proposal and its author can withdraw it.

## Try it in the console

Start a fresh [three-role demo](team-console.md#try-the-whole-flow).
Use B1 as the stable revision and B2 as the candidate.

1. In **Policies**, load [B2](../examples/team-b-next.toml) and the
   [cases](../examples/acceptance.toml). Choose **Canary** under
   **Distribution**, enter `workstation` and load
   [B3](../examples/team-b-rollback.toml) as **Rollback TOML**.
   B3 restores B1's rules under a fresh revision.
2. Run the simulation, check the device list and submit. In **Reviews**,
   the second admin checks the fallback and runs a separate simulation
   before choosing **Approve canary**. Approval starts the trial.
3. Refresh the overview. Check the missing confirmation. In a second terminal run
   `docker compose exec demo python -m scripts.compose_demo sync` (or
   type `sync` at the uv demo prompt). Refresh again to see the report.
4. After checking the device's behavior, the reviewer can select
   **Promote to team**. To practice recovery instead, select **Abort canary**
   and repeat the sync. The workstation should install B3.
5. Check history from the reader tab. End the sessions and follow the
   [cleanup steps](team-console.md#try-the-whole-flow).

The [browser check](../scripts/test-console.cjs) exercises both outcomes
using separate trials. The demo uses synthetic installation reports and
locally signed snapshots.

## Operate from the CLI

Follow the [team preview prerequisites](team-operations.md#review-a-team-update)
with B1 and two active devices, including `workstation`. Use matching
server and CLI versions. Repeat `--canary-device` for more devices.

```sh
gjallarhorn control plan --url "${api:?Set the collector URL}" --team B --token-file "$state/b-lead.token" \
  --policy examples/team-b-next.toml --cases examples/acceptance.toml \
  --canary-device workstation --rollback examples/team-b-rollback.toml
```

Check the changes, cases, device IDs and rollback file. Repeat the command
with `--apply "$reviewed_plan"` using the printed digest. It binds the
device list and rollback text as well as the candidate. The server checks
that the parsed fallback matches the stable policy except for a fresh
revision. In [independent review](team-console.md), a second admin must
review this exact proposal before any device receives B2.

```sh
gjallarhorn control rollout --url "${api:?Set the collector URL}" --team B --token-file "$state/b-lead.token"
gjallarhorn control devices --url "${api:?Set the collector URL}" --team B --token-file "$state/b-lead.token"
```

Readers can also check status. Use the active rollout's `id` as
`$rollout_id`. Choose one action. Promotion keeps B2's generation.
In independent review the author cannot promote. Use a different active
admin's token.

```sh
gjallarhorn control promote --url "${api:?Set the collector URL}" --team B --token-file "$state/reviewer.token" --id "$rollout_id"
```

Any active team admin can abort, even before the first confirmation.
The server publishes the previously authorized B3 under a higher
generation for the whole team. No additional review is needed.

```sh
gjallarhorn control abort --url "${api:?Set the collector URL}" --team B --token-file "$state/b-lead.token" --id "$rollout_id"
```

## Decide when to promote

- Each test device must be active and report the candidate generation,
  original organization generation, current signing key and a future
  expiry. A report is a device claim. Verify hook execution and expected
  behavior separately. There is no minimum observation time.
- A change in the organization layer or review setting, or revocation of
  the author or reviewer, blocks promotion. Abort and review again.
  A revoked test device also prevents a complete set of confirmations.
- Only one trial can run per team. Further team publications wait for a
  decision. There is no automatic promotion, timeout or automatic abort.
  Assign an operator and a decision deadline before starting.
- After an ambiguous response, check rollout, history and per-device
  targets. A stale ID cannot finish a later trial. Promotion ends the
  trial permanently. A later rollback needs a new team publication.
- Offline clients can retain a previous assignment until expiry for up
  to an hour, including after an abort. Check the
  [installation reports](team-operations.md#check-a-rollout) after either
  decision. An abort preserves current organization rules.
