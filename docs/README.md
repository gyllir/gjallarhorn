# Documentation

New here? Start with [installation](install.md) on your own machine or the
[demo](managed-pilot.md#run-the-demo) for a team.

## By role

**Managed hooks need a running central service.** Set up the
[service](organization-rollout.md#initialize-the-service) and publish a signed
policy first. Then [enroll each device](organization-rollout.md#prepare-a-device)
and check its first sync before you generate hook settings.

| Your role | Guide |
| --- | --- |
| Individual user | [Install the CLI](install.md) on Linux or [macOS](install.md#on-macos), [use it on Windows](windows.md), [have commands explained](install.md#have-commands-explained), [confirm them yourself](guardrails.md#confirm-a-live-request) |
| Managed workstation owner | [Install the managed profile](install.md#install-the-cli), then [sync your team's rules](install.md#managed-device) |
| Platform operator | [Roll out to an organization](organization-rollout.md), or start with the [restricted enterprise sequence](organization-rollout.md#start-a-restricted-enterprise-pilot) |
| Enterprise integrator | [Integration contract](integration.md) and [SBOMs](packages.md#software-bill-of-materials) |
| Directory operator | [Reconcile groups and devices](organization-rollout.md#reconcile-directory-groups-and-devices) and [revoke linked access](organization-rollout.md#revoke-every-linked-workstation) |
| Team admin | [Publish the first policy](organization-rollout.md#publish-the-first-policy), then [review updates](team-operations.md#review-a-team-update) and [stage them](canary.md) |
| Incident responder | [Reconstruct an attempt](audit-learning.md) and [connect Wazuh or Splunk](siem.md) |
| Agent owner | [Register agents and restrict tool access](agent-identity.md) |
| Model administrator | [Compare models, budgets and disclosure](model-gateway.md) |

## Use it

- [Install](install.md) on a workstation with Linux or macOS
- [Windows](windows.md): installation, PowerShell rules and what differs
- [Modes and human approval](guardrails.md), including security keys
- [Write and test policies](policy.md)
- [Have a model explain actions](judge.md)
- [Host adapters and action contract](action-contract.md) for Claude Code, Codex and Copilot, plus the [Kiro replay](kiro-replay.md)
- [Reference](reference.md) for settings, action classes and reason codes
- [Agent skill](../skills/README.md) and [troubleshooting](../skills/gjallarhorn-setup/references/operations.md)

## Run it for a team

- [Try the managed pilot](managed-pilot.md) and the [team console](team-console.md)
- [Organization rollout](organization-rollout.md), [one Linux host](single-server.md) and [container deployment](deployment.md)
- [Database roles](database-roles.md) and [federated sign-in](federation.md)
- [Teams and policies](team-operations.md), [canary releases](canary.md), [policy as code](git-policy.md) and [two signatures for organization rules](organization-review.md)
- [Managed devices](devices.md) and [agent registrations](agent-identity.md)
- [Model gateway](model-gateway.md)
- [Upgrade](upgrade.md), [backup and recovery](recovery.md)

## Investigate and account for decisions

- [Investigate an attempt and improve a policy](audit-learning.md)
- [Export, reconcile and retire audit data](audit-data.md), [Wazuh and Splunk](siem.md)
- [Findings](findings.md)
- [Accountability and specialist roles](accountability.md)
- [Sealed decision records](decision-evidence.md) and their [central vault](decision-vault.md)
- [Federated approval](step-up.md)
- [Privacy inventory](privacy.md), [review worksheets](privacy-review.md) and [governance](governance.md)

## Evaluate and build

- [Questions for an enterprise pilot](enterprise-questions.md)
- [What the pilot establishes](pilot-readiness.md) and [how to rehearse it](pilot.md)
- [Model evaluation](evaluation.md) and [performance](performance.md)
- [Architecture](architecture.md)
- [Packages and SBOMs](packages.md) and [integration contract](integration.md)
- [Changelog](../CHANGELOG.md), [contributing](../CONTRIBUTING.md) and [release process](releasing.md)
