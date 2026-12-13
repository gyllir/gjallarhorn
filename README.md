# Gjallarhorn

Gjallarhorn is a project to give teams a consistent way to review actions
proposed by AI coding agents. The first use case is deciding whether a shell
command may run.

**Status** — Design phase. This repository contains the pilot specification.
There is no installable release or enforcement component yet.

## How the pilot should work

An administrator assigns a versioned policy to a team. A local agent evaluates
each proposed command against that policy. The team can first observe what
would be blocked, then enable enforcement. An audit event records both the
policy decision and what the agent actually did.

The first milestone uses the same harmless command on two clients with
different policies. It covers policy distribution, isolation between teams,
observation, enforcement and rollback. It requires no model or external AI
service.

- [Proposed action contract for the local pilot](docs/action-contract.md)
- [Two-team acceptance scenario](docs/two-team-pilot.md)
