# Two-team acceptance scenario

**Question** — Can an administrator change what one team may run and verify
the outcome without changing another team's policy?

## Setup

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

## Expected results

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

## Evidence required

- Match each attempt to its audit event by request ID. Check team, client,
  active revision, matched rule, mode, decision and whether the agent let
  the call proceed. Compare with the execution recorded by the harness.
- Confirm that the central audit events omit raw command text by default.
- Attempt to read and update B's policy as an administrator scoped to A.
  Both operations must be denied. Verify that B's assignment is unchanged.

This scenario tests the integrated command path. It does not establish
coverage of commands launched outside the integration.
