# Changelog

Use synthetic data in an isolated pilot. Keep native host protections enabled.

## Unreleased

- A confirmation that is blocked because the organization has not approved the key of the
  reviewer says so and names `reviewer_keys`.
- A new guide runs the service [on one Linux host](docs/single-server.md) with systemd and nginx.
- `gjallarhorn control` names the faulty rule of a policy and the reason why a certificate
  is refused, for example a CA without the key usage extension.

## v0.5.0b3

**Update the servers before the devices.** Existing class rules match more commands. An
older server can also refuse records of a newer device for an exact allow of a help request
such as `terraform destroy --help`, because it no longer has a class.

- **Commands inside `bash -c`** and `sh -c` get the classes of the text they run, also
  behind `ssh`, `docker exec` and `kubectl exec`. Until now only `code.embedded` matched.
- Many more deleting commands have a class: `rm` with a pattern such as `rm data/*`,
  `find -exec rm`, `xargs rm`, `rimraf` and backup tools as `file.remove`. Volumes that
  `prune` or `docker rm -v` removes count as `docker.volume_remove`, and `podman` and
  `nerdctl` count like `docker`. `DELETE` and `UPDATE` without `WHERE` count as
  `database.truncate`, resets by Rails, Django, Laravel and other frameworks as
  `database.drop`. Command line tools of more cloud providers, `curl -X DELETE` to another
  host, Pulumi, CDK, partition tools, LVM and `cryptsetup` are recognized as well.
- **Confirm only dangerous commands** also asks before `kubectl delete -f` and before
  workloads are deleted. If you copied `rules.toml` from this section, take the new list
  from the [guide](docs/guardrails.md#confirm-a-live-request).
- **Create the hook settings again if you use a reviewer on Linux or macOS.** The host now
  waits ten seconds longer. On a Mac an unanswered confirmation could outlast the old
  limit, and a host can let the command run after that. In Codex trust the changed hook
  again under `/hooks`.
- The reviewer frees its socket when its window is closed.
- The guides say how to get a newer Python on macOS and where Codex reads the hook.
- `terraform`, `kubectl`, `helm`, `aws`, `gcloud`, `az`, `mkfs` and `usermod` with a final
  `--help` no longer count as the command they explain.

## v0.5.0b2

No migration. The program behaves as in v0.5.0b1, the guides and the setup skill change.

- **Confirm only dangerous commands** now also asks before folders are deleted, Git work or
  branches are discarded, a push is forced, volumes and cloud resources are removed or
  protection such as Defender is turned off. If you copied `rules.toml` from this section,
  take the new list from the [guide](docs/guardrails.md#confirm-a-live-request).
- The [Windows guide](docs/windows.md) works in a new window and says how to stop the
  reviewer and what stays behind after removal.

## v0.5.0b1

The first beta. The planned functions are in place, from here on mainly fixes follow. No
migration. Rules, classes and decisions stay as they are in v0.5.0a9.

- [Get a release yourself](docs/install.md#get-a-release-yourself) describes every step for
  one person on Linux, and the [Windows guide](docs/windows.md#install) for PowerShell.
- The [setup skill](skills/README.md) installs Gjallarhorn for one person on Linux, macOS or
  Windows. It shows the plan first and leaves your global agent settings alone.
- `verify_package.py` names the cause when it refuses a package, for example a missing
  GitHub CLI. `validate` names the rule, class or line that makes a policy invalid.
- `validate` warns if `guard` has no reviewer. `gjallarhorn --version` prints the version.

## v0.5.0a9

**Update the servers before the devices.** An older server can refuse records of a newer
device for an exact allow of a command that no longer has a class.

- **Existing class rules can match more commands.** Checks now read both of two saved
  here-documents, commands after `then` or `do`, a download that `uv run` starts, a nested
  `kubectl drain`, commands behind `watch -n 5`, `parallel -j 4` and
  `sudo --preserve-env=LIST`, directories from `install -d`, and volumes such as
  `~/.aws:/root/.aws:ro`. `code.embedded` covers `php -r`, `bun -e` and `deno eval`.
  `git checkout HEAD FILE` counts as `git.discard`, `systemctl disable --now` also as
  `service.stop`, a PowerShell request that sends data also as `network.download`, and
  `-OutFile` into a Windows folder as `file.system`. A download that runs through
  `python3 /dev/stdin` or after `wget -qOsetup.py` counts as `network.execute`, also after
  `Invoke-WebRequest -OutFile setup.py`.
- A denied chain also matches if only some of its steps have options such as `git -C DIR`
  or a wrapper such as `sudo`.
- Text that `cat` or `tee` only writes to a file no longer counts as commands, neither for
  classes nor for literal denials.
- Fewer false alarms: `jq . <(curl ...)`, the pattern of `grep` and `rg`, SQL comments and a
  quoted `TRUNCATE`, a literal preview behind `watch`, `/dev/tcp`, `dd` to `/dev/shm`,
  `git clean -h`, `kill -l`, `passwd -S`, `helm uninstall --dry-run`, `wipefs --no-act`,
  `rsync --exclude .env` with paths such as `~/project/`, turning Defender protection on again,
  a date in the name of a pushed branch, AWS resources named `delete-...`,
  `npm prune` in a container, `Set-Content -Value` and `rm -WhatIf` in PowerShell.
- On Windows, options of programs such as `ssh-keygen` keep their case. An allow for
  `ssh-keygen -F` no longer covers `ssh-keygen -f`. Draft rules for such programs, and for
  functions without a standard PowerShell verb, again.
- An allow for `Set-Content -Value a/b` in PowerShell no longer covers the text `a\b`,
  also in `Set-Content FILE a/b`.
- `gjallarhorn rule` writes a test case that fits the length limit your spelling fits,
  and names the class of a PowerShell program with its extension, such as `docker.exe`.
- A Codex patch can name up to 1024 paths instead of 64. Upgrade the clients before you
  [publish a rule](docs/upgrade.md#upgrade-an-existing-pilot) with more than 64 paths.
- If several PowerShell commands are denied, the leftmost one is reported, also for an alias.
- File and folder names can contain an ideographic space or a zero-width joiner, also those of
  the program and the configuration in a hook registration.
- A policy preview names rules with a `confirmation` setting that now apply to another action,
  and shows a lost allow that another spelling of the same command used to hide. It also
  shows a removed restriction of a whole server or folder if a case only covers a narrower rule,
  and spacing near the length limit that only the new version of a rule allows.
- A new or local policy with a number for `escalate` is refused, such as `escalate = 0.0`,
  also by `control git-check`.
  Policies that are already published keep working until you replace them.
- An explanation names the same class as the audit log for commands that are only partly read,
  and the denied class if a personal rule stopped the action.
- A model no longer gets the hint that `git clean -h` deletes files.
- A canary rollback must keep `escalate = 0.0` of a published policy. It could switch
  escalation off.
- A device refuses changed rules of an additional team under a generation it already has,
  as it does for its own team and the organization.
- `activate-hooks` refuses the audit log, sockets and other device files as output, and two hosts
  with the same file, on macOS also if the names differ only in case. It accepts an existing
  identical registration in a folder that only an administrator can write to, and creates none
  of several files if one folder is not writable.
- Registration conflicts on Windows name a changed configuration path, and `login-sync`
  names the plan setting `claude_profile`.
- A configuration is refused if a gateway credential, CA path or socket is also a state file, or
  if two settings name one file with different capitalization. Such an audit log could damage
  the policy on macOS.
- On Windows, another capitalization of the configuration path no longer blocks a signed
  installation.
- A policy or assignment that expires or cannot be read during a review has its own
  message. So do an exception without the required model explanation, a device without the
  endpoint or token for a central confirmation, and an action that is too large for a review
  or its archive. All of these named the reviewer before. Actions
  too large for the archive no longer reach the reviewer.
- The reviewer names a missing `--factor`, an unavailable security key or a cancelled MFA.
  Ctrl+Z on Windows declines the request and no longer ends the reviewer.
- On Windows, connecting to a busy reviewer and sending to it end with the review timeout.
- A browser login or approval expires on time after the computer slept.
- A failed `register-factor` no longer leaves a file that blocks the next attempt.
- A busy judge state file no longer discards a valid rating. An older rating never returns
  after the cache lifetime changed, and failures of one model no longer pause another one.
  A missing gateway token or damaged budget file no longer pauses a healthy model.
- `validate` warns if one judge request costs more than the daily limit or if `model` cannot be
  a gateway route. In observe mode it no longer says that a missing shell parser blocks.
- A refresh that fails halfway still frees the space of delivered records. If the server
  refuses one record of a batch, the records before it still arrive.
- The check of `repair-audit` no longer blocks hooks while it reads a long queue.
- Installation manifests can be signed on another operating system than the device.
- `seal-installation`, `sign-installation`, `claude-settings` and `host-settings` name an
  existing output file, a relative path and a tool that delegation does not support.
  `seal-installation` refuses a path with `..`, which signing refused later.
- A malformed tool input is never repeated in the answer to the agent.
- Decision reports and SIEM records mark a continuation that still depended on a central receipt.
- `control status` reports a record without its link as invalid on a device with an audit chain.
  `control refresh` ignores an unrelated `.head` file on a device without one.
- `decision-release` refuses a damaged reviewer key before it writes the grant.
- A browser login accepts an issuer with an IPv6 address and no port.
- The server accepts genuine records of older devices that it refused, which stopped their
  audit upload: exact rules for `nft`, `pacman -R`, `dpkg -r` or commands behind options such
  as `sudo -iu USER` next to a class that v0.5.0a8 added, version 1 denials under a length
  limit of the organization, PowerShell reviews of additional teams that name an alias, and
  denied PowerShell commands of a bound agent from v0.5.0a3 or earlier.
- `control refresh` and `control upload` name the audit record that the server refuses. The new
  operator command `control set-aside` lets a device with an audit chain continue after it.
  The gap stays visible in the team report. See
  [A refused audit record](docs/recovery.md#a-refused-audit-record).
- An identical retry of a stored record stays valid after an update of the server. A used
  request ID is always reported as a conflict (409).
- A confirmation that waits for another record of its device is checked against the policy
  that the organization published in the meantime. It is refused if the device was revoked
  while it waited, and always checked with the current detectors.
- A shadow budget stays reserved for its team if another team's shadow budget is removed.
  An evaluation keeps its first measured attempt if the database is too busy for the retry.
  Projected budget warnings no longer start a little early.
- Model sources accept an `https` address with IPv6 and no port.
- `control model-check` reports `invalid_proposal` if the open proposal can no longer be
  approved, for example after its canary device was revoked, because a prompt contains
  an invisible character or because no other administrator may review it.
- A model administrator who is revoked while an update waits can no longer publish it. An
  update with a canary device that is revoked in the meantime is refused.
- **Needs attention** lists findings whose owner is locked out by conflicting duties.
- Policy intelligence no longer shows the revision of the home team for rules of an
  additional team.
- A named pipe in place of the database credential file is answered with 503 and no longer
  blocks requests.
- `control provision` accepts Keycloak realm names with dots.
- The organization report names recorded responses and says that an exception depends on
  the policy.
- `control forward-findings` fails for an unknown organization or team.
- Policy specialists see every open whole-team proposal, even behind many device rollouts.
- `baseline-plan` counts a rule once if two spellings of it change in the same way.
- The recovery inventory no longer depends on the `bytea_output` setting of the database.
- The diagnosis of the setup skill reports an audit file that cannot be written, or a
  model that is never asked, as a warning with exit code 1.
- `scripts/package.py` keeps its output directory private as documented.
- Corrected instructions for local confirmation, managed activation, signed installations
  with a reviewer, recovery with team revisions, active canaries, later retirements, vault
  deposits, revoked authors or devices without an audit chain, retiring a device, and the
  upgrade check with `--specialists-only`, a private address or client certificates.
- The setup skill diagnoses a managed device with a relative path.
  `scripts/judge_stability.py` works with a group-writable umask.
- Team console: a decision trace leads back to the unsaved finding. A team assignment keeps
  a profile or source that is no longer available until you change it. Limits that are not
  a number are refused, also after another edit. They used to remove the limit.
- Team console: the summary of the active controls shows an exception as blocked if a
  confirmation setting forbids it. The console works on port 80.
- The team dashboard counts **No usable approval** instead of **Reviewer unavailable**. The
  number also contains approvals that a policy change discarded.
- Team console: a failed evaluation keeps the earlier results and ratings. The text of an
  uncertain answer can be rated, also in `control model-assess`. **Test scope** accepts
  Windows directories.
- Team console: errors name a wrong request ID, filter or a used revision ID. A page that
  failed to load says **Not updated**, a corrected file can be loaded again under the same
  name, and an expired session is locked right after a suspend. A finding cannot be edited
  while it is saved, and a revoked owner can be replaced without losing the entries. A
  canary with additional teams can be promoted on separate services. The Evaluation Lab
  names the team that pays. On a service with `--specialists-only` the editor says when a
  team lacks the required review.

## v0.5.0a8

**Update the servers before the devices.** An older server can refuse records of a newer
device for an exact allow of a command that no longer has a class.

- **Existing class rules can match more commands.** Checks now read every command that a
  quoted `ssh`, `eval` or `watch` text contains, including the last one:
  `ssh web 'cd /srv && rm -rf data'` counts as `file.remove`, and a download piped into a
  shell on the other host as `network.execute`. If you deny a class, expect matches that
  were missed before.
- Checks also follow `sudo` with options such as `-iu USER`, `-S` and `-b`, and commands
  behind `uv run` and `poetry run`. `python.install` covers `uv add`, `uv pip install` and
  `uv tool install`. New are `nft` (`firewall.clear`, `firewall.modify`), `zfs destroy`
  (`file.remove`), and `pacman -R` and `dpkg -r` (`package.remove`).
- Fewer false alarms: `find /etc | xargs grep` and other readers, `awk` programs that only
  print, `if a > b:` in a script, the word `drop` in a quoted SQL value, and `curl -G`,
  which puts its data into the address.
- A declined review now says so. Agents were told only that the action is blocked, and
  tried it again. A policy or device configuration that changes during a review has
  its own message.
- Ctrl+D at the reviewer declines the request. It used to end the reviewer.
- `validate` warns if the audit file cannot be written, and names `file_permissions` for a
  symbolic link.

## v0.5.0a7

**This release needs a database migration.** Stop all servers and operator writers,
take a recovery point, [migrate to schema 40](docs/upgrade.md#upgrade-an-existing-pilot)
and reapply the [runtime grants](examples/runtime-grants.sql) with the same options as before.
Without `-v organization_reports=true`, a reports login that had this option loses the
organization report. Save a
[new recovery inventory](docs/upgrade.md#compare-the-recovery-inventory), then start the
new servers.

- When a used reserve grant expires, the team keeps the unused part of its other grants.
  Spending uses the grant that expires next first. Grants from before the migration are
  used before newer ones, the last to expire first, and keep their earlier limits.
- Reports count an action that stopped in observe mode, for example with `minimum_mode`,
  `upgrade_required` or `judge_required`. Such a stop also prevents a 30-day draft for the
  same action. Daily suggestions still follow explicit decisions only, and actions that
  continued in observe mode still do not count.
  The organization report of the split services follows once the runtime grants are reapplied.

## v0.5.0a6

**Update the servers before the devices.** An older server can refuse records of a newer
device for an exact allow of a preview that no longer has a class, and for an exact
file, HTTP or MCP review rule next to a class review.

- **Existing class rules can match more commands.** `code.embedded` now covers programs
  that an interpreter reads from a here-document, such as `python3 - <<EOF`, and switches
  such as `perl -ne` and `node -p`. If you deny this class, check how often your agents
  use that form.
  `examples/guard-policy.toml` now reviews this class.
- `network.execute` covers a downloaded file that a later step runs, downloads
  substituted into Python, Ruby, Perl, PHP or Node and `deno run -`.
- SQL checks read text piped from `echo` or `printf`. An unpaired quote in a
  here-document no longer hides its statements.
- Checks follow commands behind `docker exec`, `kubectl exec` and `ssh` options.
  They find database resets behind `npx`, `uv run` and `poetry run`, `aws s3` deletions
  after global options and Kubernetes kinds in capital letters.
- A command step with more than 64 words keeps its classes.
- Fewer false alarms for `find -exec grep`, `mv` into the home directory, `jq` filters,
  options of a script, the SQL function `TRUNCATE()`, `icacls` listings, `Copy-Item -Force`
  and previews with `git push --dry-run`, `apt-get -s`, `Remove-Item -WhatIf`, `kubectl`,
  `rsync` and Terraform.
- A personal denial now needs at least the confirmation of the review it replaces.
  With `judge_outage = "block"` or a required model it permits no exception for an
  action without a team rule. The audit record then names a prohibited exception instead of
  an unavailable reviewer. The server still accepts earlier records.
- The longest matching denial and then the first declared one also win in commands
  that cannot be fully parsed.
- An exact review rule for a file, an HTTP request or an MCP call keeps its name and
  guidance next to a class review. A personal class denial no longer shows the text of a
  rule with the same name.
- With a required shell parser, every team and the personal policy check downloads
  piped inside `bash -c`. A quoted `>` is no longer read as a redirection.

### Server

- **The server accepts more genuine receipts that stopped the upload of a device.**
  They cover reviews from several teams for one command, repeated steps, denials
  behind `sudo`, PowerShell aliases in every step and personal denials without the
  review factor. Existing queues continue after the server update. See
  [what changes if you go back](docs/upgrade.md#return-to-v050a5).
- Overlapping uploads of one device no longer cause a false gap or an exceeded minute limit.
- The server accepts observation records of an action that stopped without a valid
  policy or event. Devices do not send them yet.
- An assignment over 16 MiB is refused before it replaces a readable one.
- Promotions of dependent teams wait for each other. A person cannot review their own
  policy proposal under a new grant.
- Model settings: Stored catalogs can always be submitted again. New administrators can
  replace a proposal that nobody can close. Earlier proposals can be approved after an
  update. An exhausted fallback budget no longer delays the return to the primary.
  Invalid test commands get HTTP 422. Repeated budget grants work during the clock change.
- Policy and organization previews include chains without optional spaces, edits and
  patches, and a current policy that refuses the selected mode. A stricter result for one
  spelling never hides that another one is newly allowed.
- Suggestions respect a declined exceptional review. In reports by day or week
  and in suggestions, records without a class no longer change groups. The organization
  intelligence still counts them.
- `control upload` continues after records that the server retired and reports an error if
  an emptied audit queue leaves records missing on the server.
- The gateway judge works with mutual TLS. A changed `cache_seconds` applies at
  once and never brings back an older assessment.
- Decision reports tell federated MFA from a FIDO2 assertion. Releasing an incident
  protects the enrollment file and saves a new access log durably.
- Helm requires `serviceMode`, copies files with a leading dot and accepts a client label
  per release, so one proxy can reach operations and reports.
- `switch-database-login` accepts `localhost`. Keycloak accounts can have 256 mapped groups.
  Recovery inventories no longer depend on the database locale. **Save a new inventory
  after the update.**

### Console

- If another analyst saved a finding first, your entries stay and appear next to
  the newer version. Saving again needs a confirmation. Failed requests no longer close a dialog with your entries.
- If your teams cannot be loaded after sign-in, retry without a new code.
- Looking up a decision reads and records it once. Traces name the team, generation
  and author of a rule from another team.
- A submitted or published change stays confirmed when the next page fails to load.
  Submitted policies show their proposal ID.
- The policy simulation shows review settings that a candidate removes.
- Model profiles can be moved or removed after their source left the registry.
- The model review lists every changed setting, including profiles no team uses. Its
  comparison per team covers daily limits per device and profile and the reservation
  per attempt.
- Evaluation Lab keeps every space of a command. Exactly one space follows the
  verdict. Results and ratings stay while you edit the draft.

### Devices and guides

- Two audit repairs at the same time no longer record an interruption twice and stop
  the upload.
- `login-sync` and `activate-hooks` check a required installation signer and the local
  manifest before they replace a working assignment.
- `activate-hooks` can run again after an interruption on macOS and on file systems
  without an exclusive rename. It removes only the temporary file that it created
  and names a leftover file of an older version.
- `control status` reports a personal policy that the hook cannot load.
- A policy refresh during a hook no longer blocks the action by chance.
- With `on_registration_change = "report"`, a registration that became a link or cannot
  be read is reported and no longer blocks.
- `restore-settings` accepts files up to 16 MiB, like the manifest.
- `control refresh` names the failed upload even if the heartbeat fails as well.
- Codex patches may contain unchanged lines that start with asterisks.
- A PowerShell command with an expanded form over 4096 characters stays blocked even
  if the policy permits exceptions.
- `model-check` accepts `--database-credentials` and `--require-database-tls`.
- The setup skill no longer depends on the umask and reports a missing shell parser.
  The package check no longer depends on the umask either.
- The guide for removing Gjallarhorn on Windows delivers all events first. The guides
  for the manual pilot, federation, findings and signed Windows settings work as written.

## v0.5.0a5

This release adds rules for file changes and MCP tools, recognizes more commands by
what they really change and lets stuck audit records through.

**This release needs a database migration.** Update in this order:

1. Run `gjallarhorn control refresh` on the devices so that no records wait.
2. Stop all previous servers and operator writers, take a
   [recovery point](docs/recovery.md#prepare-a-recovery-point) and
   [migrate to schema 39](docs/upgrade.md). Start the new servers.
3. Update the devices soon after. On each one restart the local reviewer before the hook.
4. Only then publish a policy with the new rules. Version 0.5.0a4 and older refuse it.

The server accepts an older device's exact rule match if only classes expanded
in a5 change the decision. This includes rules in the same team. The server
logs the difference without the command.

### Rules and classes

- A rule can [deny or review file changes by path](docs/policy.md#restrict-a-path-or-an-mcp-tool)
  with `action = { kind = "file.change", path = "migrations" }`. It covers Write, Edit
  and patches.
- A rule can deny or review an MCP tool, or every tool of a server, with any
  arguments. Leave out `arguments`, or `tool` and `arguments`.
- Long sequences of numbered redirections no longer hang the hook.
- **Existing class rules can match more commands.** They now cover secrets in scripts
  and options, recursive removal with `find -exec rm -r`, Wget uploads, `bash -ec`
  and versioned Python tools. They also recognize Python code after a module or script.
- Checks follow here-documents through pipes and named files to SQL clients
  and `xargs`. They recognize commands and redirections passed to `eval` and `ssh`.
- Dry runs and listings can still trigger restrictions when arguments expand,
  a wrapper adds arguments or another command acts on the output.
- Checks find `kubectl delete` behind other subcommands. The last `--dry-run` or
  `--dry_run` wins. Terraform and OpenTofu destroy plans count as destructive
  when saved or followed by `apply`.
  An rsync dry run can still write a log file.
- PowerShell explanations and audit records identify redirects to system files.
  The Windows SAM, SECURITY and SYSTEM registry files and `ntds.dit` count as secrets.
  Checks recognize `SysNative` and paths passed through CMD and PowerShell.
  Windows system folders count for Write, Edit and patches.
- Checks raise fewer false alarms for listings over `ssh` and `watch`, dry runs
  piped to readers, comments and pytest configuration files.
- `network.execute` follows a download through a saved file, a substitution and a piped
  group. With several downloads and shells in one command it prefers to ask.
- A PowerShell command counts with the length you typed. If its expanded form exceeds
  4096 characters, structured policies block it.
- Standalone `env` and `nice` can match exact rules.

### Audit and confirmation

- A denied or reviewed change to a system file such as `/etc/hosts` with Write, Edit or
  a patch can be confirmed again and no longer stops the audit upload. **This affects
  v0.5.0a4.** Records already waiting are sent after the server and the device are updated.
- Records from devices in several teams no longer stop the upload when another team's
  rule supplied the directory or the chain.
- A confirmed action only waits for the records before it, and a heartbeat can no longer
  be overtaken by a newer receipt and look like a rollback.
- Uploads stop at the last verified record if a hook stops during a write.
- Repairing an audit log checks the device of each record and keeps the delivery position.
- Blocks for an outdated client, a mode that is too weak or a missing model review are
  recorded with the mode of the device.
- The review prompt says when the policy permits no exception and when the model was
  unsure. It handles larger MCP calls. Entering a PIN ends with the request.

### Devices and sign-in

- `login` checks the mode and client version before it installs anything. `status`
  reports the same problems, and `validate` counts class rules.
- Failed installation checks name the installation as the cause.
- Sign-in files can contain UTF-8 names, and issuer addresses may state port 443.

### Model review

- The time limit also covers profiles that only return a verdict. Unsure answers no
  longer count as failures in a row.
- Actions a gateway cannot assess follow the outage setting of the policy.
- `share = "command"` sends only the kind of an action that is not a shell command.

### Organization

- A new reserve grant counts from what the team has already spent. Earlier grants keep
  their limits.
- Responders with access to both teams see which team's rule applied, with its guidance.
- `model-check` tells teams it cannot see from missing administrators.
- Returning to the default outage mode marks approvals that no longer meet it.
- Policy previews apply the outage setting to every example. A suggestion needs the
  minimum number of people for its own group.
- Learning periods stay 24 hours and 7 days long when the clocks change.

## v0.5.0a4

This release corrects class rules, the gateway and several failure paths. Coming
from v0.5.0a3 it needs no database migration. Update the server before the devices,
because it now accepts the numbered steps that clients already send and the
PowerShell tool of a bound agent.

### Rules and classes

- `file.system` now looks at what a command changes. Reading a system file with a
  redirection, such as `ls /etc 2>/dev/null`, no longer counts. `cp`, `install`,
  `ln`, `rsync`, `sed -i`, `perl -i`, `chmod`, `chown`, `curl -o`, `wget -O` and the
  file tools count when they write to a system path. `/usr/bin`, `/usr/sbin` and
  `/usr/lib` are system paths. **Existing class rules can match more commands.**
- `exec`, `eval`, `builtin` and `xargs` no longer hide the command that follows.
  A denial of `xargs`, `exec` or `eval` itself also applies behind `sudo` and similar.
- A dry run only counts if no option before it can take it as a value.
  `git clean -fdx -e --dry-run` deletes files and is now recognized.
- `network.execute` also covers a download that Python, Node.js, Perl, Ruby or PHP
  runs, and forms such as `bash -c "$(curl ...)"`. Passing a download to a script as
  data stays free.
- `file.secret` recognizes `.git-credentials`, `.pgpass`, `.pypirc` and the sign-in
  files of Claude Code, Codex and the GitHub CLI.
- `gjallarhorn rule` gives every draft its own id. `validate` names a duplicate id
  and accepts a relative path.

### Model review

- The gateway accepts commands with several steps when `semantic_hints` is on.
  Before, it refused them and the device reported a model outage. It also limits the
  size of an analysis.
- Parallel actions wait for each other instead of reporting a model error.
- Backticks no longer discard the explanation, and the answer format asks for the
  length that the check requires.

### Audit and confirmation

- With an audit chain and `receipt_mode`, a confirmed action no longer waits for the
  next refresh. The hook delivers earlier records first and stops after five seconds
  in total. Parallel confirmations no longer disturb each other.
- A full disk no longer leaves an audit chain that cannot be repaired.
- A queue that is busy for a moment is no longer reported as `broken`.
- A lower `audit_queue_bytes` no longer blocks a longer queue for good.
- Input typed before a request is visible no longer answers it.
- The connection limit of five seconds includes the name lookup.
- `restore-settings`, `seal-installation`, `sign-installation` and `judge-stats` say
  why they fail. `Read` accepts `offset = 0`. An agent bound to Claude Code can use
  PowerShell.

## v0.5.0a3

This release helps with writing rules. Coming from v0.5.0a2 it needs no database
migration, and policies, server and devices can be updated in any order.

- `gjallarhorn rule` [drafts a rule](docs/policy.md#draft-a-rule-from-a-command)
  and a test case from a command. It prints them and changes no file.

## v0.5.0a2

This release adds macOS and Windows workstations. Coming from v0.5.0a1 it needs
no database migration. Update the server before Windows devices, because older
servers reject events from the PowerShell tool.

- Dependencies are updated, including FastAPI, Uvicorn and tree-sitter 0.27.
  Builds are tested with uv 0.14.0.
- [macOS](docs/install.md#on-macos) works for a trial, standalone or as a managed
  device. Common macOS administration commands map to existing classes, so
  existing class rules can now match them. System paths are recognized
  regardless of case and below `/private`.
- [Windows](docs/windows.md) works for a trial with Claude Code and Codex CLI,
  standalone or as a managed device. PowerShell commands are read with the parser
  of the system, and Windows commands map to existing classes. Before, the
  command stopped there with an import error and code 1, after which an agent
  host can continue with the action. Do not use earlier versions on Windows.
- A hook that runs exactly while a sync replaces the policy no longer blocks
  with `invalid_policy`. It reads both files again.
- Class rules now also recognize Windows commands such as `cmd /c rd /s` in
  Bash.

## v0.5.0a1

This release changes confirmation defaults and needs a database migration.
Read the [upgrade guide](docs/upgrade.md) before updating a managed service.

### Confirmation and model review

- With a configured judge, actions without a rule need two steps in guard and
  enforce after a high-risk rating, or when no reliable assessment is
  available. All others need one step, including commands that cannot be fully
  parsed. Set `escalate = false` in `[judge]` to always ask for one step, or
  `judge_outage = "review"` to ask for one step without an assessment.
- The terminal shows how certain the model is, and says when no usable
  assessment is available. Answers below 70 percent are shown as uncertain and
  never recommend continuing. The percentage is not stored in the audit log.
- An exception to a denied class uses the factor in `[confirmation] deny` of
  the organization baseline. Without that setting FIDO2 stays required. A team
  cannot lower it. Review baselines that set `deny = "standard"` or
  `deny = "mfa"` before updating, because their exceptions no longer require
  FIDO2.
- Ollama requests turn off the reasoning phase. Reasoning models previously
  used up the answer limit and never returned an assessment.
- Claude models on Anthropic and Bedrock support `effort`, and thinking blocks
  are accepted.

### Optional shell parser

- `shell_check` accepts `tree-sitter-bash` or `external`. An external parser
  listens on the device socket `shell_parser_socket`.
- A parser only adds denials for commands it finds. It no longer blocks every
  command that the built-in check cannot fully parse. To keep that strict
  behavior, set `unclassified = "block"` under `[exceptions]`. A required parser
  that does not answer still blocks every shell command and is reported as
  `shell_parser_unavailable`.

### Workstations

- [A solo example](docs/install.md) runs without a server. `validate` names settings
  that have no effect or leave actions without an answer.
- Claude Code background commands are checked like foreground commands.
  Rejected options are named in the denial.
- Codex and Copilot show advice to the person. Allowed actions no longer
  produce a message.
- More operator commands map to existing classes, so existing class rules can
  now match them. Listing with `find`, `kill -0` and `--exclude` of a secret no
  longer match.
- Commands that are not fully parsed report the most specific recognized class.
- `control repair-audit` previews and, with `--apply`, repairs audit appends
  interrupted before the chain head. Each interruption stays visible.
- Client errors distinguish a wrong clock, a changed profile and a changed path.

### Documentation

- The guides are sorted by task. Start at the [index](docs/README.md). The new
  [reference](docs/reference.md) lists all settings, action classes and reason
  codes. `guardrails`, `policy-v2`, `managed-pilot` and `next-release` were
  split or renamed.
- The package guide explains how to create an SBOM for the optional
  `shell-check` extra. The three packaged SBOMs do not cover it.

### Central service

- Schema 38 is required.
- Late confirmations that a newer organization policy no longer accepts are
  archived with `superseded_by` and no longer stop the queue. Live approvals
  still need the newest policy. The same applies to queued high-risk approvals
  from earlier clients that lack the review factor. Update older clients to
  drain queued receipt-bound approvals.
- Admin and reader views show the UTC day of the last report. `expires_at` was
  removed from device and rollout responses. Decision lookups are logged with
  the credential name.
- Audit exports accept closed UTC hours. Start daily exports at least 15
  minutes after midnight UTC.
- `control integrity` exits 2 if a device is `changed`, `broken`, `rollback` or
  `mismatch`. Update copies of the SIEM script so that they still forward the
  snapshot.
- Timeouts count toward team failover for clients with a limit of 10,000 ms or
  more. An overlapping judge request returns HTTP 503. HTTP 429 on this route
  means an exhausted budget, which devices record as `budget`.
- `control lifecycle --minimum-people` raises the reporting minimum.
  `switch-database-login` supports a new password for the same login.

## v0.4.0a7

- Unclassified shell commands are reviewed like unmatched actions. A
  configured judge explains them and a person decides. Previously they were
  denied without asking the judge. In advise mode they now continue with the
  explanation. To keep the denial, upload pending events and update clients
  first. Then set `unclassified = "block"` under `[exceptions]`, only with
  advise, guard or enforce clients. With this setting v0.4.0a6 clients in
  observe or advise mode and v0.4.0a7 clients in observe mode block every
  action.
- Team and personal denials and team classes now apply to recognized parts of
  an unclassified command. Newlines, background jobs, shell keywords,
  redirections, groups and substitutions separate steps for this check. It
  stays a bounded lexical check. Commands inside quoted arguments or
  variables can still escape a denial and then need review.
- The default review limit for version 3 policies is 4096 characters, up from
  256. To keep the previous limit, set `max_command_chars = 256` in the
  organization baseline or team policy before updating clients.
- The example guard policy reviews `shell.dynamic` instead of denying it.
  Substitutions and here-documents reach the judge. In advise mode they
  continue. The stricter protected workspace example keeps the denial.

Schema 37, integration contract v2 and the class names are unchanged. No
migration or new grants are needed from v0.4.0a6. Update the central service
and reviewers before clients, because older versions reject the new audit
events. To return to the previous decisions, upload pending events first and
reinstall the v0.4.0a6 client.

## v0.4.0a6

- Redirecting to `/dev/null`, `/dev/stdout`, `/dev/stderr` or `/dev/tty` no
  longer matches `file.system`. An organization veto on that class stopped
  commands such as `ls 2>/dev/null`. Unsupported syntax still blocks in a
  structured team policy.
- Existing classes cover more operations. Rehearse affected decisions
  before rollout. An explicit allow for one of these commands now yields
  to a class rule.

| Class | Added coverage |
| --- | --- |
| `git.discard` | `checkout` and `restore` on paths, forced `checkout` and `switch`, `stash drop`, `stash clear`, `worktree remove --force` |
| `git.delete_ref` | `filter-branch`, `filter-repo`, `reflog expire`, `reflog delete`, `gc --prune=now` |
| `cloud.delete` | `aws s3 rm`, `rb` and `sync --delete` |
| `database.drop` | Prisma and Supabase resets, Alembic downgrades, `DROP` through MariaDB, DuckDB and ClickHouse clients |
| `file.remove` | `rsync --delete`, `shred` |
| `file.system` | Recursive removal of `/home/NAME`, `/Users` or `/Users/NAME` |

- `git checkout NAME` stays unmatched because it can select a branch or
  a file. Windows shell commands and programs quoted inside another shell
  have no specific class. They still need review or block in guard mode.
- Regression tests replay [published incident commands](tests/test_incidents.py)
  from gstack as data. They describe coverage and cannot establish accuracy.

Schema 37, integration contract v2 and the class names are unchanged. No
migration or new grants are needed from v0.4.0a5. Update the central service
first, then clients to apply the changed decisions. To return to the previous decisions, reinstall the
v0.4.0a5 client.

## v0.4.0a5

- Managed installations now default to separate operations and reporting
  services. Use a login pair and a dedicated endpoint per team, including
  on small installations. Reapply [database grants](docs/database-roles.md#separate-the-database-roles)
  before starting the services. Standalone installations need no database.
- Conflicting roles are checked across teams. Independent reviewers can
  approve another team's model proposal. Introduce new model canary devices
  from their own team. Use separate approvals for devices in different teams.
- [Integration contract v2](docs/integration.md) covers the previous complete
  UTC day. Team reports suppress small groups. Use a responder credential
  and a request ID for individual investigations.
- The gateway enforces exact limits internally. Model operators see
  monthly warning bands and a projected band. Organizations can delegate
  temporary budget approvals through signed group membership.
- Organizations can provision credentials and a signed registration plan
  for [activation at login](docs/organization-rollout.md#apply-the-registration-plan-on-login).
  Use a team-scoped integrity credential for endpoint collection.
  Sync devices with additional teams to refresh their rollout status.
- The installer can verify [release attestations offline](docs/packages.md).

## v0.4.0a4

- New Claude Code pilots can select [standard coverage](docs/action-contract.md#file-and-mcp-tools)
  for Bash, Write and Edit. Existing registrations and commands with no
  selection keep Bash only. Regenerate and approve a new registration
  to expand coverage. Recheck any signed installation manifest.
- Use `file.control` for direct changes to conventional control files.
  Use `code.indirect` to restrict programs that may load other code.
  Neither restriction is active by default. Allow-rule previews flag
  indirect execution. Keep native permissions and endpoint controls.
- The catalog recognizes abbreviated long options for selected Git and
  system tools. Matching can overestimate risk for a filename or option
  value that resembles a switch. Check your rollout preview.
- With judge escalation enabled, a class review alone no longer displaces
  escalation for an unmatched action. Rehearse judge outages and required
  judge settings before deployment.

Schema 34 is unchanged. Upgrade the central service and reviewers first,
then clients. Older readers may reject new audit categories. Use a staged
minimum client version before publishing policies with new classes.

## v0.4.0a3

- Restrictive action classes recognize additional tool-specific option
  forms and aliases. The catalog remains a bounded lexical check.
- Personal v1 denials inherit structured shell matching from v2/v3 team
  and organization policies. Rehearse affected decisions before rollout.
- The [Kiro adapter](docs/kiro-replay.md) accepts validated shell metadata
  from Kiro CLI 3.11.0. Coverage includes one Linux trial. Test failure handling and competing hooks before enforcement.
- Regression tests use reconstructed events from Kiro CLI 3.11.0 and
  Claude Code 2.1.345. The Claude decoder is unchanged.

Schema 34 is unchanged from both earlier 0.4 alphas. Update clients as
well as the central service to apply the local policy changes.

## v0.4.0a2

- When a second shell parser is mandatory, unclassified actions stay
  blocked even if the parsers agree. Check client modes in rollout previews.
- The [setup skill](skills/README.md) includes operations and local
  diagnostics. The [enterprise guide](docs/organization-rollout.md#start-a-restricted-enterprise-pilot)
  walks through specialist access, enrollment and personal approvals.
- Standalone observation warns when policy evaluation fails. The host
  still controls execution. See [endpoint responsibilities](README.md#security-boundaries-and-shared-responsibility).

Schema 34 is unchanged. For a v0.4.0a1 installation, back up state,
upgrade the service and a pilot client, check the installed skill and
rehearse a policy sync, review and audit upload before wider rollout.
No schema migration is required from v0.4.0a1.

## v0.4.0a1

- The hook and central intake check required confirmation factors. Terminal
  review codes appear alongside the input. A confirmation records a decision.
  Establish execution separately with host evidence.
- Signed policy controls escalation during judge outages. Operators can cap
  daily device spending and require an isolated Tree-sitter Bash syntax check.
- Reports suppress small groups before aggregation. Operators can configure
  retention and token lifetimes and limit the number of archived decisions.
- Clients need a pinned endpoint or an explicit URL. Deploy the central
  service and sync the client before activating hooks.
