# What the pilot establishes

**Current recommendation** — Run the disposable demo and controlled
observation trials. Keep delegation confined to isolated tests. Enabling
a hook on a real workstation is a separate rollout decision.

Gjallarhorn evaluates actions delivered by [registered hooks](action-contract.md#host-adapters).
The default handler checks Bash, including background commands. Inputs include the command string, optional working
directory and trusted policy. The [JSON interface](policy.md) covers
additional actions for integrations that supply their own enforcement. It has no evidence of the user's intent or of the
behavior of the program that the shell will resolve. Host permissions
and operating system isolation remain necessary.

## Evidence map

| Question | Evidence | Remaining limit |
| --- | --- | --- |
| Can a missing or malformed action receive delegated approval? | [Hook cases](../tests/test_hook.py) cover unexpected field layouts, unsupported options and invalid modes. | Applies only if the handler runs. |
| Does the host honor the decision? | [Host probe](../scripts/host_probe.py) compares a marker file with the recorded response using the installed CLI. | Print mode, one tool, scripted local messages. A native denial may happen before the hook. |
| Do file and MCP rules reach the host? | [Isolated tests](action-contract.md#reproduce-the-tool-checks) verify read results, writes on disk and a local MCP receipt. | Explicit registrations, simple text and one local tool. No filesystem isolation or endpoint authentication. |
| What about Codex and Copilot? | [CLI observations](action-contract.md#host-adapters) and [fixture coverage](../tests/test_guard.py) | Linux shell checks, plus Codex patches. Verify registration and host failures independently. |
| Can a user override a denial? | [Reviewer tests](../tests/test_guard.py) and [signed organization limits](../tests/managed/test_guardrails.py) | A team exception can require a security key or be disabled. Organization vetoes remain binding. |
| What about Kiro? | [Replay](kiro-replay.md) exercises the proposed shell event and exit codes. | One Kiro CLI 3.11.0 shell trial. Failure behavior remains unverified. Delegation is disabled. |
| Can teams receive different policies? | [Pilot](../tests/managed/test_pilot.py) checks two workspaces and two teams, an update, rollback and conflicting writers. | One home team owns each device. Up to eight [additional policy teams](organization-rollout.md#apply-more-than-one-teams-rules) can restrict its actions without granting access. |
| Can an author approve a policy change? | [Independent review tests](../tests/managed/test_review.py) check self-approval, competing reviewers, role revocation and stale inputs. | Enable per team. Distinct accounts require independent control. Organization baselines remain operator-managed. |
| Can a team override organization denials? | [Rollout tests](../tests/managed/test_rollout.py) cover precedence, independent generations and release under a new revision. | Offline clients keep the previous assignment until expiry. Observation never enforces a denial. |
| What if a file is replaced or an update fails? | [Bundle tests](../tests/test_bundle.py) cover signatures, identity, interruption, expiry and rollback. | A principal controlling local storage can replace a cache with an older valid snapshot or disable the hook. |
| Are readers isolated from policy content? | [Access tests](../tests/managed/test_access.py) exercise role and token limits, revocation and team transfer. | [Local Keycloak](federation.md#reproduce-the-keycloak-test) with synthetic accounts. The API process remains trusted across teams. |
| Is the audit complete? | [Queue tests](../tests/test_queue.py) cover concurrent appends, capacity and interrupted compaction. [Rule checks](../tests/test_audit.py) evaluate reported matches against historical policy. | A [sample comparison](audit-data.md#reconcile-a-device-sample-offline) can find missing receipts for recorded actions. Actions absent from both logs and actual execution need independent evidence. |
| Can an organization require two approvals? | [Organization review](organization-review.md) binds two signatures to one impact plan. [CLI tests](../tests/managed/test_approvals.py) include a read-only reviewer. | A trusted operator controls key enrollment and database writes. |
| Can a team test a change on selected devices? | [Canary tests](../tests/managed/test_canary.py) cover split assignments, review, promotion, abort and competing decisions. | [Promotion](canary.md) relies on device reports and an admin decision. Offline snapshots can outlive an abort. |
| Can an older database be recovered? | [Database tests](../tests/managed/test_database.py) restore an archive, reconcile grants and policies, migrate an old schema and use restricted runtime privileges. | Changes after the backup need an independent record. No recovery time guarantee. |
| Can a second API process continue serving? | [Two-process drill](deployment.md#local-process-failure-drill) checks writer conflicts, receipt replay, revocation and replacement. | Manual endpoint selection and one database. No cluster failover timing. |
| Has the service been deployed? | [Deployment checks](deployment.md) validate templates and run the local image against PostgreSQL. | No live cluster rollout or public endpoint test. |
| Can model advice change a decision? | [Loopback tests](../tests/test_judge.py) check advisory isolation, response validation, disclosure, timeouts and budgets. | [A small CPU trial](evaluation.md#development-trial-on-a-cpu) missed all six critical escalations. No field validation. |
| Does agent delegation widen tool access? | [Agent tests](../tests/managed/test_agent.py) check signed limits, enrollment and revocation. | Tool types cannot constrain the behavior of an allowed program. |
| What can a central security reader see? | [Aggregation tests](../tests/managed/test_intelligence.py) cover suppression, revocation and membership boundaries. | Repeated measurements and small populations can still reveal changes. |
| Can an author redirect model traffic alone? | [Independent model review](model-gateway.md#require-independent-review) checks distinct administrators and pauses inference when the registry changes. | Opt-in. Operators control registry files, credential contents and deployment. Use the [preflight check](model-gateway.md#check-a-registry-before-rollout). |
| Can reduced inputs hide a distinction? | [Offline overlap checks](evaluation.md#when-redaction-hides-the-distinction) compare the actual evaluation inputs on three synthetic sets. | Identical structure can hide different targets. No accuracy or confidentiality guarantee. |
| Can a shadow model override the primary answer? | [Gateway tests](../tests/managed/test_model_gateway.py) exercise delayed disagreement, budgets and source restrictions. | Hosted providers use fixtures. [Local Qwen results](evaluation.md#local-gateway-prompt-comparison) do not support live deployment. |
| Are finding dispositions policy changes? | [Workflow tests](../tests/managed/test_findings.py) cover competing updates and expiry. | The webhook receiver is simulated. Risk acceptance only records a decision. |
| Can an approved Git plan be reused for another commit? | [Git tests](../tests/managed/test_git_policy.py) exercise commit changes and drift. | The repository and branch controls remain external. |

## Managed rollout checks

Start with the [restricted example](organization-rollout.md#start-a-restricted-enterprise-pilot).
Use the same client, packaged dependencies and host release planned for
the pilot. Record a successful operation and a refused operation at each
boundary. Keep evidence in the organization's own restricted storage.

| Boundary | Automated evidence | Verify on site |
| --- | --- | --- |
| Distribution | [Package tests](../tests/test_sbom.py) reject unexpected files and select the verified wheel. | Verify the [release attestation](packages.md) against an independently trusted root before installation. |
| Identity | [Layer checks](../tests/test_layers.py) permute conflicting memberships. [Database tests](../tests/managed/test_database.py) revoke linked devices. | Compare the directory export with actual grants, including a second workstation. Measure how long a disconnected machine retains policy. |
| Endpoint | [Renewal tests](../tests/managed/test_recovery_faults.py) exercise client restarts, trust changes and encrypted uploads. | Validate installation and removal with independent endpoint controls. Match device identifiers in the SIEM. |
| Decisions | [Factor tests](../tests/test_factor.py) check synthetic assertions. [Receipt tests](../tests/managed/test_guardrails.py) check central acknowledgement. | Test the chosen hardware, user verification, refused requests and lost-key recovery. Confirm the host waits for the required receipt. |
| Offline evidence | [Local authentication](../tests/test_offline_anchor.py) rejects a rewritten queue head. | Test a full queue and loss of the device. Only independently retained commitments can establish what reached the service. |
| Reporting | [Population tests](../tests/managed/test_incident.py) count an individual with multiple devices once. | Verify the [restricted reporting path](audit-learning.md) with actual role mappings. Review metadata that could identify a small group. |
| Models | [Routing tests](../tests/managed/test_model_gateway.py) cover shared failover, competing reservations and delegated budget increases. | Disconnect the primary, then both providers. Check data disclosure, response times and the organization's outage decision. |
| Database | [Split service tests](../tests/managed/test_database.py) exercise separate logins, team restrictions and live credential changes. | Verify network isolation, certificate trust and denied reads on each deployed service. Rehearse [restore](recovery.md) with separate backup custodians. |

## Trust and data flow

| Boundary | Trusted input | Failure behavior |
| --- | --- | --- |
| Host to hook | Registration, executable, local paths and mode | Malformed events block in every mode except explain and observe. Invalid configuration blocks even if the intended mode was observe. |
| Device to API | TLS server identity, active device token and team assignment | Failed refresh leaves the existing file. An expired file cannot authorize an action. |
| Signed cache to hook | Pinned public keys, scope, local clock, current file and storage permissions | A signature, scope or expiry failure produces an error verdict. |
| Operator to database | Owner account, key custody, migrations, independent recovery records | The API refuses an incompatible recorded schema. A compromised operator is outside the pilot's trust model. |
| Hook to audit | Local storage and uploader | Audit failure blocks in enforcement and delegation. Observation may continue without a record. |

Command text lives in the host event and explicit policy rules. A managed
rule is stored in PostgreSQL and distributed to devices in its scope.
Default audit events and dashboard exports omit the command field.
[Optional incident capture](audit-learning.md) puts encrypted details in
the queue, database and operator exports. A class or rule ID can
still reveal an action to anyone who knows its definition. Use neutral IDs
and restrict access to exported reports and backups. The optional local
model recorder sends the supplied synthetic commands and brief to the
explicitly selected loopback service. Separately, a [live judge](judge.md#configure-a-local-judge)
can receive command strings when both device and team opt in. Managed
devices also require a [signed endpoint approval](judge.md#approve-full-commands-for-a-managed-judge).
The [repeatability exercise](evaluation.md#repeatability-of-full-command-assessments)
measures synthetic CLI responses and local replay. It does not validate
a production inference service or establish the safety of a command.

## Before moving beyond disposable tests

1. **Verify the target host.** Record the installed CLI version and inspect
   the actual hooks and permission settings. Re-run the marker tests in an
   isolated workspace. Check competing hooks, interactive behavior, the
   timeout and a missing executable. Keep Kiro outside this assessment
   until approved fixtures and an installed host are available.
2. **Agree on data handling.** Decide who may read policies and event
   metadata, how long to retain them and how to handle a full queue.
   Central retention is operator-managed. Confirm that secrets and
   conversation text are absent from actual pilot artifacts.
3. **Observe representative work.** Select synthetic and independently
   labeled cases for the target team. Track unexpected approvals,
   blocked expected actions, reviews, errors and latency separately.
   Set acceptable thresholds before collecting results. Compare the
   independent execution record with the hook log and API receipts.
4. **Exercise operations.** Test the team's issuer, network policies,
   certificate renewal, device replacement, offline expiry, program
   upgrade and backup recovery. Decide whether the one-hour maximum
   offline policy lifetime is acceptable. Verify a known rollback using
   a fresh policy revision.
5. **Review enforcement separately.** Require independent review of the
   exact release and its configuration. Start with a small, reversible
   scope. Stop on an unexplained approval, unexpected cross-team data,
   missing expected evidence or a failure to roll back. Investigate before
   expanding the scope.

Third-party licenses and notices still require review. The pilot has no compliance or production certification.
