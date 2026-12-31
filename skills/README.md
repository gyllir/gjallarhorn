# Gjallarhorn agent skill

Use [gjallarhorn-setup](gjallarhorn-setup/SKILL.md) for installation on
your own machine, supervised rollouts, routine operations and troubleshooting. The folder contains
the instructions, [operations guide](gjallarhorn-setup/references/operations.md),
a local check script and Codex metadata. Copy the whole folder.

## Load it before installing Gjallarhorn

In a reviewed checkout, point your assistant at `skills/gjallarhorn-setup/SKILL.md`
and tell it to resolve resources relative to that file. Keep the matching
checkout available for the installation and recovery runbooks. No package
installation is needed for the metadata preview.

For a personal Codex installation using the default skill directory, run
this from the repository root. It stops if the destination already exists.
For a managed workstation use the organization's approved distribution path.

```sh
(
  set -eu
  target="$HOME/.agents/skills/gjallarhorn-setup"
  mkdir -p "$HOME/.agents/skills"
  mkdir "$target"
  cp -R skills/gjallarhorn-setup/. "$target/"
)
```

Open a new session and invoke `$gjallarhorn-setup` explicitly. Other hosts
can load the same folder through their supported skill mechanism or read
the instructions directly. Installing the skill leaves hook registration,
service credentials and policy unchanged.

## Give the assistant a specific task

| Goal | Example request |
| --- | --- |
| Your own machine | Install Gjallarhorn for me from the newest release. Show me the plan and wait for my yes. |
| Solo setup | Preview a standalone installation. Identify existing files and show me the rollback steps before writing anything. |
| Managed rollout | Check central readiness and my provisioned enrollment. Stop before changing host settings. |
| Workstation support | Diagnose this client offline. Is the snapshot usable? Are uploads pending? Leave the queue untouched. |
| Routine operation | Refresh this one enrolled device using its configured endpoint and provisioned token file. Report sync and delivery separately. |
| Team operations | Check rollout progress with my existing team access. Report counts only and leave the canary unchanged. |
| Server support | Check readiness with the approved CA. Explain which checks remain if the API returns 503. Do not restart services. |

A local check can identify a backlog even when the policy is valid.
For example, `{"policy":"valid","queue":"ok","pending":true}` means there
are bytes to deliver. It does not explain why. Check the scheduled refresh
and server receipts before deciding whether to retry.

## Run the checks directly

From the repository root, choose the command that fits the request.

```sh
skill=skills/gjallarhorn-setup
python3 -I "$skill/scripts/preflight.py" --profile standalone
```

After verifying the installed CLI, check an existing client locally.

```sh
python3 -I "$skill/scripts/preflight.py" --profile managed --diagnose
```

See the [operations guide](gjallarhorn-setup/references/operations.md) for
custom paths, unpinned endpoints, status codes, TLS and recovery. Server
readiness requires a separate authorized network check. A diagnostic request
does not authorize an upload, a restart or a change to policy. Personal
approvals and MFA stay with the human reviewer.

## Version and maintenance

The wheel includes the skill that matches its version.
When updating a local copy, compare the new folder with the installed one
and preserve local changes. Keep the previous version for rollback.

Maintainers edit `skills/gjallarhorn-setup` and mirror its files under
`src/gjallarhorn/skills/gjallarhorn-setup` for packaging. Run
`python -m pytest tests/test_setup_skill.py` to check both copies.
