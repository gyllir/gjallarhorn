# How a decision reaches a device

Gjallarhorn answers a narrow question for a coding agent. Given the
action supplied by a registered host hook, which policy
rule applies, and what should the hook tell the host? The [host matrix](action-contract.md#host-adapters) covers Linux CLI integrations. Kiro has a separate synthetic
[replay](kiro-replay.md). The [Claude handlers](action-contract.md#file-and-mcp-tools)
cover Bash, Read, Write, Edit and MCP. The [typed JSON interface](policy.md)
also accepts HTTP actions.

## One request, two time scales

```mermaid
flowchart LR
    subgraph Device
        H[Host] -->|PreToolUse| L[Local hook]
        L -->|Response| H
        F[Local file or signed cache] --> L
        L -->|Optional assessment| J[Local judge]
        J -->|Risk and explanation| L
        L <-->|Signed local review| V[Reviewer]
        V <-->|Optional fresh proof| X[Isolated approval verifier]
        L -->|Decision metadata| Q[Private audit log]
        Q --> C[Managed client]
        C -->|Verified replacement| F
    end
    subgraph Managed service
        A[Team admin] -->|Publish or propose| S[Team API]
        P[Second team admin] -->|Review| S
        K[Organization reviewers] -->|Signed plan| O
        O[Operator] -->|Baseline and grants| D[(PostgreSQL)]
        S <--> D
        S -->|Optional inference| M[Judge gateway]
        M <--> D
        R[Team reader] -->|Rollout and events| S
        S -->|Signed assignment| C
        C -->|Delivery and installation reports| S
    end
    L -->|Eligible shell action over HTTPS| S
    M -->|Primary assessment| L
    M -->|Registered source| U[Inference service]
    V <-->|Browser and opaque nonce| I[Identity provider]
    D -->|Limited metadata via exporter| E[Existing SIEM]
```

Default decisions use local state. Each hook process reads its configuration,
decodes one event, loads the current policy and, outside standalone explain
mode, attempts to append a decision record. An optional [reviewer](guardrails.md)
can answer a live request on a local socket before the hook responds.
An invalid configuration blocks before an audit path can be trusted.
A separate client handles API requests and cache replacement. Only matching
team and device configurations enable a bounded request for advice from a local judge
or the optional [model gateway](model-gateway.md).
In gateway mode the hook waits for the primary response up to its worker
timeout. The server may attempt a second, analysis-only comparison after
the response. Only the primary result can escalate an unmatched review.
Managed full-command requests also require a matching
[signed organization approval](judge.md#approve-full-commands-for-a-managed-judge).
Standalone
installations use a local TOML policy and require only the Python standard
library for default checks. The reviewer needs the managed extra. Standalone installations have no distribution or central reporting.

### Example from the two-team trial

1. A and B propose the same `git status` command. The registered handler
   accepts the exact foreground input. Team A's A1 rule allows it, so in
   enforcement mode the hook produces no permission override. B1 denies it,
   so the hook requests a block. In observation mode the same B1 decision
   is recorded and the host keeps control.
2. An admin publishes B2 after checking the team and organization layers.
   B receives it on its next successful pull. A remains on A1. Restoring
   the previous rules for B requires a new revision, B3.
3. An operator adds a shared denial. Once installed it wins over both team
   layers. Removing that denial would restore A's allow. B3 would still
   deny. The operator can [preview those effects](team-operations.md#organization-wide-denials)
   before making a change.

During an optional [canary](canary.md), the API assigns B2 to selected
devices while the rest of B stays on B1. The server stores the group,
B3 fallback and rollout decision alongside the immutable team revisions.
The signing and verification protocol stays the same. Both live revisions
enter the organization impact plan. If the operator requires
[organization review](organization-review.md), two separate reviewer
keys must sign the exact digest before the operator CLI can publish.

A device event records the requested response. Only an independent host
observation can establish execution. The [acceptance test](pilot.md#two-team-acceptance-scenario)
uses an execution check. The disposable demo only replays inputs.

## Why these boundaries matter

| Decision | Consequence for the pilot |
| --- | --- |
| Match complete actions | Extra shell syntax cannot inherit an allow for a shorter command. Benign variations may need a new rule. Identical strings can resolve to different programs or effects in different workspaces. |
| Separate verdict and host response | A review blocks in enforcement and delegation by default. Observation records it and continues. Only delegation can produce explicit approval. The host can still apply its own rules. |
| One active team per device | Each signed assignment binds one organization, team and device. A person can hold multiple explicit team grants. A device transfer requires fresh local state. |
| Separate organization and team generations | A team cannot remove a shared denial. Each layer advances independently. Reusing an old revision for a rollback would erase the distinction between two deployments. |
| Verify the signed cache on every request | Offline use depends on the local clock, pinned keys and cache integrity. A revoked device can retain access until its last snapshot expires, at most an hour after issuance under a correct clock. |
| Acknowledge and retry audit events | Request IDs allow duplicate deliveries. A bounded queue can remove acknowledged prefixes. Optional chain commitments and heartbeats expose gaps and drift. Unobserved attempts can still escape detection. |

## Operations and authority

| Capability | Authority and boundary |
| --- | --- |
| [Agent identity](agent-identity.md) | The operator registers the adapter and tool types. The signed assignment carries this upper bound. Model, repository and task labels describe intended use. |
| [Policy intelligence](audit-learning.md#policy-intelligence) | An explicitly designated organization reader can see suppressed aggregates. Detailed traces and scoped policy changes remain team operations. |
| [Findings](findings.md) | Team admins assign and document investigations. A finding never changes enforcement. |
| [Model routing](model-gateway.md) | Operators control sources, credentials and model admins. Those admins can change the downstream model behind an approved route. |
| [Git policy](git-policy.md) | The CLI reads committed policy blobs and requires independent review. The control plane still signs assignments. |

## Review the implementation

Start at the [hook](../src/gjallarhorn/hook.py) and the [policy
engine](../src/gjallarhorn/policy.py). Inspect the [adapter contract](action-contract.md)
before changing accepted input or permission semantics. Review changes to matching alongside the [offline comparison](../src/gjallarhorn/simulation.py),
[baseline impact](../src/gjallarhorn/server/impact.py) and [historical rule
checks](../src/gjallarhorn/server/audit.py). All three evaluate representative rule inputs. A denial may also
match a fragment of a larger shell action.

For managed installations, follow the [API](../src/gjallarhorn/server/api.py)
through [assignment verification](../src/gjallarhorn/bundle.py) and
[activation and upload](../src/gjallarhorn/client.py). The server holds
rule text and the signing key. A compromised service or a local principal
able to disable the hook is outside the trust boundary. The control plane
does not receive the agent conversation or the original command through
the standard audit path. Rule IDs, team membership and timestamps can
still reveal activity. A [fixed class and optional encrypted case](audit-learning.md)
accompany reviews, denials and errors. The operator can generate an
organization-wide report without giving maintainers access to the records.

Use the [evidence map](pilot-readiness.md) to check each claim against
the corresponding tests and remaining rollout decisions.
