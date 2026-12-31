# Reference

Every setting, action class and reason code in one place. Unknown settings
are errors. Run `gjallarhorn validate --config FILE` after each change.

## Device file

The file passed with `--config`, up to 16 KiB. Relative paths start at its
directory unless the table says otherwise. *Managed* settings need a
`[managed]` table.

| Setting | Default | Meaning |
| --- | --- | --- |
| `mode` | Required | `explain`, `observe`, `advise`, `guard`, `enforce` or `delegate`. See [modes](guardrails.md#try-a-decision-offline). |
| `policy` | Required | Policy file, or the signed snapshot on a managed device |
| `audit` | Required | Decision log |
| `language` | `"en"` | Explanations in `en` or `de` |
| `personal` | None | Extra [deny-only policy](policy.md#layer-rules) |
| `shell_parser_socket` | None | Absolute socket path of an [external parser](policy.md#connect-a-shell-parser) |
| `audit_queue_bytes` | Unlimited | *Managed.* [Queue limit](devices.md#limit-the-local-queue), 65536 to 16777216 |
| `audit_chain` | `false` | *Managed.* [Link audit records](devices.md#audit-delivery-and-installation-checks) |
| `audit_key_file` | None | Secret for the local chain head. Needs `audit_chain`. |
| `integrity_manifest` | None | [Expected file hashes](devices.md#audit-delivery-and-installation-checks). Needs `audit_chain`. |
| `integrity_signer` | None | Public key of the [signed manifest](devices.md#sign-expected-hook-registrations). Needs `integrity_manifest`. |
| `length_bands` | `false` | *Managed.* Record a [command size category](audit-learning.md#estimate-the-effect-of-a-command-limit) |

### `[managed]`

| Setting | Meaning |
| --- | --- |
| `organization`, `team`, `device` | Enrolled identity. Required. |
| `public_key` | Policy signing key. Required. |
| `next_public_key` | Second accepted key during a [rotation](team-operations.md#rotate-the-signing-key) |
| `[managed.endpoint]` | `url` and `ca_file` are required. `client_cert` and `client_key` belong together. `token_file` supports hook activation and live receipts. |
| `[managed.agent]` | `host`, `model`, `repository`, `task`, `kinds` and optional `parent`. [Pins the registration](agent-identity.md#pin-the-expected-registration). |

### `[reviewer]`

| Setting | Default | Meaning |
| --- | --- | --- |
| `socket_path` | Required | Absolute path of the [reviewer socket](guardrails.md#confirm-a-live-request), or a [named pipe](windows.md#confirm-actions-yourself) on Windows |
| `public_key` | Required | Reviewer's public key |
| `timeout` | `20` | Seconds for all steps together, 1 to 60 |
| `[reviewer.archive]` | None | `directory` (absolute), `first`, `second` and `queue_for_vault` (default `false`). [Keeps sealed decisions](decision-evidence.md#configure-the-reviewer). |

`[incident]` takes two custodian keys, `first` and `second`. It is managed
only and enables [encrypted incident capture](audit-learning.md#enable-incident-evidence-on-managed-devices).

### `[judge]` on the device

| Setting | Default | Meaning |
| --- | --- | --- |
| `profile` | Required | Must match the profile in the policy |
| `provider` | Required | `ollama_chat`, `openai_chat` or `gateway` |
| `port`, `model` | Required | Local service, or the port and route of the gateway |
| `host` | None | Gateway only, and required there |
| `gateway_token_file`, `gateway_ca_file` | None | Gateway only, absolute paths. The token is required. |
| `timeout_ms` | Required | Up to 2000, or up to 15000 with `explain`. At least 1000 for the gateway. |
| `max_calls_per_day` | Required | 1 to 1000000 |
| `cost_per_call_micros`, `max_cost_per_day_micros` | Required | Estimated cost in millionths of a US dollar. Zero for a free local model. |
| `allow_command` | `false` | Permit sending the complete command |
| `explain` | `false` | Request plain-language text. Required for the gateway. |
| `explain_denials` | `false` | Explain denials too. Needs `explain`. |
| `structured_output` | `false` | Request a JSON schema from the service |
| `semantic_hints` | `false` | Add [fixed operation hints](judge.md#local-response-and-context-options) |
| `cache_seconds` | `0` | Reuse verdicts for up to 86400 seconds. Unused with `explain`. |
| `breaker_seconds` | `0` | Pause after three failures, up to 3600 seconds |
| `allow_shadow` | `false` | Gateway only. Permit [comparisons](model-gateway.md#shadow-comparisons). |

## Policy file

`revision` and `rules` are required in every policy. `version` defaults to 1.
See [how rules match](policy.md#matching).

| Version | Shell rules | Adds |
| --- | --- | --- |
| 1 | `command`, the exact text | `allow` and `deny` |
| 2 | `argv`, or `steps` with `operators` | `action` for files, HTTP and MCP, `cwd`, `[judge]` |
| 3 | As in version 2 | `review`, `[classes]`, rules for [a path or an MCP tool](policy.md#restrict-a-path-or-an-mcp-tool) and all settings below |

A rule has an `id` and an `effect`. In version 3 it can also carry
[guidance](policy.md#explain-a-team-rule) in `description`, `rationale`, `impact`,
`alternative` and `owner`. Review and deny rules in a team policy accept
[`confirmation`](policy.md#tighten-individual-team-rules) with `mfa`, `fido2`
or `block`.

### Team policy and organization baseline

If both set a value, the stricter one applies. For `shell_check` the
organization's choice wins.

| Setting | Default | Meaning |
| --- | --- | --- |
| `[classes]` | None | `deny` or, in a team policy, `review` per [action class](#action-classes) |
| `max_command_chars` | `4096` | [Longest command](policy.md#command-review-size) that can be reviewed, 1 to 4096 |
| `[confirmation]` | `standard` | `review` and `deny` each take `standard`, `mfa`, `fido2` or `block`. [Details](guardrails.md#require-a-verified-security-key-for-exceptions). |
| `[exceptions]` | See [exceptional review](guardrails.md#exceptional-review-of-incomplete-and-over-limit-commands) | `unclassified` and `split_required` each take `block`, `explained` or `outage` |
| `judge_outage` | `"elevated"` | Without a usable assessment: `review` asks once, `elevated` twice, `block` never |
| `receipt_mode` | `"offline"` | When a confirmation [waits for the server](organization-rollout.md#require-central-evidence-before-returning-a-confirmation): `offline`, `elevated` or `all` |
| `shell_check` | None | [Required shell parser](policy.md#connect-a-shell-parser): `external` or `tree-sitter-bash` |

### `[judge]` in a team policy

| Setting | Default | Meaning |
| --- | --- | --- |
| `profile` | Required | Profile expected on the device |
| `share` | Required | `shape`, `analysis` or `command`. See [what each one sends](judge.md#configure-a-local-judge). |
| `escalate` | Unset | [When two steps are needed](judge.md#escalate-unknown-actions) |
| `required` | `false` | Block unmatched actions if the integration is missing. Needs `escalate = true`. |
| `shadow` | `false` | Permit comparisons. Needs `share = "analysis"`. |

Version 2 accepts only `profile` and `share` and never escalates.

### Organization baseline only

A baseline can only deny. It needs version 3 for these settings.

| Setting | Meaning |
| --- | --- |
| `minimum_mode` | `guard` or `enforce`. Blocks devices with a weaker mode. |
| `minimum_client_version` | [Oldest accepted client](organization-rollout.md#require-a-minimum-client-version) |
| `reviewer_keys` | Up to 4096 accepted reviewers. Empty or missing disables exceptions on managed devices. |
| `personal_review` | Accept only [the device owner's keys](guardrails.md#bind-confirmation-keys-to-individual-accounts). Default `false`. |
| `[factors]` | Security key or verifier per reviewer key |
| `[command_judge]` | `profile`, `provider`, `port`, `model` and `host` of the [endpoint approved for full commands](judge.md#approve-full-commands-for-a-managed-judge) |
| `[installation]` | `signer`, `on_registration_change` (`block` or `report`, default `block`) and `stale_minutes` (1 to 43200, default 10). [Details](devices.md#require-a-managed-installation). |

The [model registry](model-gateway.md#configure-the-collector),
[federation](federation.md#operator-walkthrough) and
[step-up verifier](step-up.md#isolate-the-verifier) have their own files.

## Action classes

Use these names under `[classes]`. A class can only restrict. Recognition is
lexical and can miss aliases, scripts and unusual options. A command can belong
to several classes.

| Class | Covers |
| --- | --- |
| **Files** | |
| `file.system` | Modify system files or a broad directory tree |
| `file.remove` | Remove files or a directory tree |
| `file.control` | Change a file that can control Git, an agent or Gjallarhorn |
| `file.ssh` | Access SSH configuration or keys |
| `file.secret` | Access a secret-bearing path |
| `file.pipeline` | Access build or delivery configuration |
| `permissions.recursive` | Change permissions recursively |
| `ownership.recursive` | Change ownership recursively |
| **Git** | |
| `git.discard` | Discard local Git changes |
| `git.clean` | Remove untracked files |
| `git.force` | Rewrite remote Git history |
| `git.delete_ref` | Delete or rewrite Git references |
| `git.inspect` | Inspect repository state |
| **Code and dependencies** | |
| `code.indirect` | Run a program that can load other code |
| `code.embedded` | Run code passed to an interpreter |
| `network.execute` | Pipe downloaded content to an interpreter |
| `network.download` | Retrieve a remote artifact |
| `network.upload` | Send data to a remote service |
| `python.install` | Install Python packages |
| `package.remove` | Remove system software |
| **Containers and clusters** | |
| `docker.prune` | Remove unused container resources |
| `docker.volume_remove` | Remove a container storage volume |
| `cluster.pod` | Delete a workload instance |
| `cluster.workload` | Remove a workload from the cluster |
| `cluster.volume` | Delete a storage claim |
| `cluster.namespace` | Delete a namespace |
| `cluster.manifest` | Delete resources selected by a manifest |
| `helm.uninstall` | Uninstall an application release |
| **Cloud and data** | |
| `infra.destroy` | Destroy managed resources |
| `cloud.delete` | Delete cloud resources |
| `database.drop` | Drop or reset database objects |
| `database.truncate` | Empty a database table |
| **Machine** | |
| `disk.write` | Write directly to a device |
| `disk.format` | Format storage |
| `service.stop` | Stop a service |
| `service.disable` | Disable service startup |
| `process.stop` | Signal running processes |
| `scheduler.modify` | Change scheduled tasks |
| `account.modify` | Change local accounts |
| `network.modify` | Modify network settings |
| `firewall.modify` | Change packet filtering |
| `firewall.clear` | Clear packet filtering rules |
| `firewall.disable` | Disable network filtering |
| `mac.disable` | Relax mandatory access controls |
| **Command form** | |
| `shell.chain` | Combine multiple commands |
| `shell.dynamic` | Use dynamic or compound shell syntax |
| `shell.unsupported` | Request unrecognized shell syntax |
| **Any action of a kind** | |
| `shell.exec` | Request a shell operation |
| `file.read` | Read a file |
| `file.write` | Change a file |
| `file.edit` | Edit existing text |
| `file.patch` | Apply a workspace patch |
| `mcp.call` | Invoke an external tool |
| `http.request` | Contact an HTTPS endpoint |

`file.remove` covers recursive removal (including `find -exec rm -rf` and
`rm` options that may expand to a recursive flag),
`find -delete`, `rsync --delete` and
`shred`. Deleting a single file with `rm` has no class of its own. It stays an
unmatched action and needs a decision.

`git checkout NAME` can select a branch or a file, so it has no class. With a revision
and a path, as in `git checkout HEAD src/app.py`, it matches `git.discard`.

Checks follow commands passed to `ssh`, `docker exec` and `kubectl exec`.
Simple listings through them and `watch` count as queries. A wrapper such as
`xargs` can add arguments and trigger a restriction.
A step with more than 64 words keeps its classes.

A dry-run switch must be literal and unambiguous. A path such as `~/docs/`
or `s3://$BUCKET` has a fixed prefix. A bare variable can supply an option,
even when the check has lost the original quotes.
A fully literal preview stays a preview behind `watch`.
Readers include `head`, `sort`, `uniq`, `cut`, `tr` and simple `sed` filters.
`tee FILE` counts as a reader if only `echo` or `ls` follow.
`awk` and `sed` scripts that write files or run commands keep the restriction.
`find -exec` with such a reader or `ls` does not change the files it finds.
A simulated `git push` changes no remote reference. For `apt-get remove`,
only `-s`, `--simulate` or `--dry-run` next to known switches counts.

`Copy-Item` still triggers `file.system` when copying from the Windows
`System32/config`, `SysNative/config`, `NTDS` or `repair` directories.
Checks resolve repeated separators, `.` and `..` first.
`Remove-Item` with a literal `-WhatIf` and `icacls` without an operation
change nothing.

For `rsync`, a confirmed dry run skips the transfer destination and simulated
deletions. Output redirections still count. Both `--exclude=.env` and
`--exclude .env` can omit a secret from the transfer. An explicit path or
`--delete-excluded` still triggers the secret check.

`kubectl delete` recognizes qualified resource types such as
`deployment.apps/web`. Deleting `all` matches both `cluster.workload` and
`cluster.pod`. Expansions before `delete` and commands run through
`kubectl exec` can also trigger deletion classes. A literal
`auth can-i` query only checks permissions. A single
unambiguous `--dry-run=client` skips the deletion classes.

Terraform and OpenTofu `plan -destroy` preview removals. Saving the plan or
running `apply` later in the same command triggers `infra.destroy`. Both `destroy` and
`apply -destroy` match `infra.destroy`. Ambiguous options stay restricted.

`code.embedded` covers shell options such as `bash -ec` and `bash -xc`,
combined switches such as `perl -ne` and a program that an interpreter reads from a
here-document, as in `python3 - <<EOF`. `node -c` only checks the syntax.
The class also covers `php -r`, `bun -e` and `deno eval`.
`docker exec` and `kubectl exec` pass a here-document on only with an option such as `-i`.
`docker compose exec` always does.
In a literal command, options after a shell, Node, Perl or Ruby script belong to the script.
Python passes options after a module or script to that program. For example,
`python3 -m pytest -c pytest.ini` retains `code.indirect` and uses `-c` for
the pytest configuration.

A `curl` or `wget` upload can also return a download. Both transfer classes apply.
`network.execute` covers downloads piped to an interpreter, including through
a group, substitution or saved file. Running the saved file counts too,
as in `curl -o i.sh url && sh i.sh`. Only two absolute paths tell files with the same
name apart. In `curl url | bash parse.sh` the script
reads the response as data. With options, earlier commands or an intermediate
step such as `tee`, the download could supply the script itself.
With a required shell parser this check also covers pipelines in recovered
shell scripts such as the argument of `bash -c`.

SQL clients also trigger `database.drop` and `database.truncate` for statements
in here-documents and in text piped from `echo` or `printf`. Checks follow the markers in order. A later step on the
same line can read a body saved with `> FILE`. With ambiguous markers
or a continued line, each check includes the rest of the script.
SQL comments do not count up to the first quote, backtick, `$` or backslash in them. Neither
does the word `truncate` alone in quotes.

The text of a here-document does not count as commands if `cat` or `tee` only writes it to
files, as in `cat > notes.md <<'EOF'`. This also applies to literal denials. Everything counts
if another step could run the file or if an unquoted marker lets the shell expand
a substitution in the text. Only simple steps such as `echo`, `ls`, `mkdir` or `chmod`
may stand next to it.
The pattern of `grep` or `rg` is text and does not trigger `file.secret`. The searched files do.
A secret path at the start of a script line can trigger `file.secret`.

## Reason codes

The `reason` in a decision and in the audit log. The `verdict` can still lead
to different [responses](guardrails.md#try-a-decision-offline) depending on the mode.

| Reason | Verdict | Meaning |
| --- | --- | --- |
| `matched` | allow or deny | A team rule matches |
| `review_rule` | review | A team rule asks for review |
| `class_rule` | review or deny | A class in the team policy matches |
| `personal_deny` | deny | The device's personal policy denies. The rule name stays local. |
| `organization_deny` | deny | An organization rule matches. No exception. |
| `organization_class` | deny | A class in the organization baseline matches. No exception. |
| `agent_scope` | deny | The tool is outside the [agent's registration](agent-identity.md). No exception. |
| `no_match` | review | No rule covers the action |
| `unclassified` | review or deny | The command could not be fully parsed. `deny` if `[exceptions]` restricts it. |
| `split_required` | deny | The command is longer than allowed |
| `judge_review` | review | A model was asked about an action without a rule. One confirmation. |
| `judge_escalation` | deny | The model rates high risk. Two confirmations. |
| `judge_outage` | deny | No usable assessment. Two confirmations, or none possible with `block`. |
| `judge_required` | error | The required model integration is missing or disabled |
| `minimum_mode` | error | The device mode is too weak or installation verification failed. Check the local diagnostic. |
| `upgrade_required` | error | The client is older than `minimum_client_version` |
| `invalid_policy` | error | The policy or signed assignment is missing, invalid or expired |
| `invalid_event` | error | The host sent an unsupported tool, option or field |
| `unsupported_mode` | error | The handler does not support the configured mode |
| `engine_failure` | error | The check itself failed, for example a required parser |

An unusable device file yields `invalid_config`. There is no trusted audit
path at that point, so no record is written. `audit_unavailable`,
`incident_unavailable` and `shell_parser_unavailable` appear on stderr.

The [operations guide](../skills/gjallarhorn-setup/references/operations.md#read-a-reason-or-status-code)
says what to do about the codes that need action.
