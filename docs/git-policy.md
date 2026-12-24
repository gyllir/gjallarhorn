# Policy as code

Keep policies in a separate, access-controlled repository. Use a protected
default branch, required checks and independent pull request approval.
Use a trusted Gjallarhorn installation with the managed extra and Git on
the runner. Git must support `--no-lazy-fetch` (for example Git 2.48).
Use a self-contained clone or bare repository. Linked worktrees and shared
object stores with alternates are unsupported. The reader opens committed
objects through a temporary bare repository with its own configuration.
Store deployment credentials outside the policy checkout.

## Files

Each team has a folder named `policies/<organization>/<team>/`. Commit
regular non-executable files of up to 1 MiB each.

| File | Content |
| --- | --- |
| policy.toml | Team policy with a fresh revision for each change |
| cases.toml | Labeled action cases, including all new allows |
| baseline.toml | Exact active organization baseline, only when one is installed |
| canary.toml | Optional `devices = ["pilot-1"]` for a staged rollout |
| rollback.toml | Required only with a canary, current policy under a fresh revision |

The organization baseline is a reference copy. Publish it separately
through [organization review](organization-review.md). Start a test
repository with [guard-policy.toml](../examples/guard-policy.toml) and
[guard-cases.toml](../examples/guard-cases.toml). Rename them as above.

## Pull request check

Run the following from the trusted CI definition, outside any code
supplied by the proposed change. Pass full commit IDs. Fetch both objects
first. Use a clean, trusted clone. The check reads committed Git blobs
and ignores uncommitted changes. It never executes case commands, calls a
judge or needs a database or API token.

```sh
gjallarhorn control git-check --repo "$POLICY_REPO" --org pilot --team Platform \
  --base-commit "$BASE_SHA" --commit "$PR_SHA" --mode guard
```

Omit `--base-commit` for a new team. Run once per affected team, including
deleted team folders. Keep the scope list and required checks outside
contributor control. Treat a nonzero exit as a failed check. Retain the
JSON report for review. Review changes in expected answers separately
from changes in rules. The candidate baseline applies to both sides of
the offline simulation. Validate baseline changes separately.

## Propose from protected infrastructure

Enable [peer review](team-console.md#enforce-two-administrators) on the team. After merge, check
the actual merged commit. Use the commit representing the deployed team
policy as the base. Omit the base only on first publication. A mismatch
in organization, team, active baseline or base policy prevents submission.
An active canary also prevents a new publication.

```bash
scope=(--repo "$POLICY_REPO" --org pilot --team Platform --commit "$MERGED_SHA"
       --url "$COLLECTOR" --ca-file "$CA_FILE")
change=("${scope[@]}" --base-commit "$DEPLOYED_SHA" --mode guard)
gjallarhorn control git-plan "${change[@]}" --token-file "$AUTHOR_TOKEN_FILE"
```

Inspect the report, including coverage and the exact commit hash.
Repeat with `--apply "$AUTHOR_PLAN"` using the returned plan digest.
This creates a pending proposal. Give its ID to an independent team
administrator, who checks the same immutable blobs on their own system.

```bash
gjallarhorn control git-plan "${change[@]}" --proposal "$PROPOSAL_ID" \
  --token-file "$REVIEWER_TOKEN_FILE"
```

After reviewing, that administrator repeats their command with
`--apply "$REVIEWER_PLAN"`. The two digests differ. Each binds the
commit, base commit and publication plan. Approval verifies proposal
content, tests the labeled cases again and checks for stale server state.
The API signs the resulting device assignments. Git commit signing and
branch protection remain repository controls. Existing console and API
publication paths stay available, so monitor drift.

## Check drift and recover

```bash
gjallarhorn control git-drift "${scope[@]}" --token-file "$AUTHOR_TOKEN_FILE"
```

Schedule this read-only check against the intended deployment commit.
A nonzero result with differences signals unequal team or baseline bytes,
or an active trial with split assignments. This checks the control plane.
Check device rollout separately. It does not repair drift automatically.
For a [canary](canary.md), promote or abort through the existing console
or CLI. After an abort, commit the actual rollback revision as the new
deployment reference before planning another change. Never give deployment
tokens to untrusted pull request jobs.
