# Modes and human approval

A team owns its operational rules. An organization can veto an action
for every team. A developer can add local restrictions. A reviewer may
confirm one particular request without modifying any rule. This page covers
the modes and the confirmation. See [policies](policy.md) for rules and
[models](judge.md) for explanations.

## Try a decision offline

Use the [CLI installation guide](install.md) and run these commands from
the repository root. This creates a private test directory. The CLI
evaluates the strings without executing them.

```sh
umask 077
work=$(mktemp -d)
cp examples/guard*.toml "$work/"
gjallarhorn validate --config "$work/guard.toml"
printf '%s\n' '{"kind":"shell.exec","command":"pwd"}' |
  gjallarhorn check --config "$work/guard.toml"
printf '%s\n' '{"kind":"shell.exec","command":"git status"}' |
  gjallarhorn check --config "$work/guard.toml"
```

The second check exits 2 with `review_rule` until a reviewer confirms.
Changing the command to `git status -s` produces `no_match`. The two
cases have distinct audit records. The [example policy](../examples/guard-policy.toml)
is conservative and will prompt often. Build a representative corpus of
your own before rolling it out.

| Mode | Allow | Review including no match | Team or personal denial | Organization denial | Audit |
|---|---|---|---|---|---|
| explain | Continue | Continue | Continue | Continue | Off, standalone only |
| observe | Continue | Continue | Continue | Continue | Attempt |
| advise | Continue | Warn and continue, except with `escalate = true` | Two steps | Block | Required |
| guard | Continue | One step | Two steps | Block | Required |
| enforce | Continue | One step | Two steps | Block | Required |
| delegate | Approve | Block | Block | Block | Required |

Set `language = "de"` at the top level of the device configuration for German explanations. English is the default.

With a configured judge, an action without a rule needs [two steps](judge.md#escalate-unknown-actions) in guard and enforce
when the model rates high risk, is unsure or does not answer.

Steps require an explicitly configured reviewer. Missing reviewer, timeout,
invalid signature, a changed policy or an incomplete second step means
block. A successful confirmation returns control to the host. Native
permissions still apply. The original verdict stays in the receipt.
Allowed actions produce no message in any mode. `gjallarhorn check` still returns the explanation. Explain runs
before a tool call. Observation is silent and permits audit failure.
A missing or invalid configuration blocks before the hook can trust a mode.
Delegation is limited to the Claude Bash and PowerShell tools and the typed JSON interface.

## Confirm a live request

Choose the assurance level before enrolling a reviewer. The default
`standard` checks a local signature. Two prompts from the same key
record two decisions. A process with access to that key can produce both
without a person. Keep this distinction in mind when reading the audit
trail or exporting evidence.

For managed deployments, consider the [enterprise baseline](../examples/enterprise-baseline.toml)
and [rollout instructions](organization-rollout.md). The example requires
FIDO2 for denial exceptions and keeps ordinary reviews at `standard`.
Installing the managed extra does not publish that policy. Merge existing
vetoes, enroll individual reviewers and test both acceptance and rejection
before rollout. See [security key setup](#require-a-verified-security-key-for-exceptions)
and [federated verification](step-up.md). Protect the hook and the
review channel independently of the agent.

For local confirmations choose the [managed profile](install.md#install-the-cli)
even without a server. From a development checkout use `uv sync --locked --extra managed`.
Use a protected terminal outside the agent's
workspace. Generate a dedicated key there once and record the printed
public key. Keep the key and terminal inaccessible to the agent, even
when it runs under your UID. Use OS isolation to enforce that separation.
The listener uses a private Unix socket owned by the same OS user.

```sh
umask 077
runtime=$(mktemp -d)
printf '%s\n' "$runtime/review.sock"
gjallarhorn control keygen --key "$runtime/review.key"
gjallarhorn reviewer --socket "$runtime/review.sock" --key "$runtime/review.key"
```

Use the printed absolute path and key in the device configuration. This socket
is gone after a restart. For daily use on Linux or macOS keep the key and a fixed
directory for the socket. Create the key once:

```sh
umask 077
gj="$HOME/.local/share/gjallarhorn/venv/bin/gjallarhorn"
"$gj" control keygen --key "$HOME/.config/gjallarhorn/review.key"
```

Start the reviewer after each login. The commands work in a new terminal with the paths
of the installation guide and print the socket path first.

```sh
umask 077
gj="$HOME/.local/share/gjallarhorn/venv/bin/gjallarhorn"
state="$HOME/.config/gjallarhorn"
runtime="${XDG_RUNTIME_DIR:-$state/run}/gjallarhorn"
mkdir -p -m 700 "$runtime"
echo "$runtime/review.sock"
"$gj" reviewer --socket "$runtime/review.sock" --key "$state/review.key"
```

Put the following into `device.toml`. Set the top-level `mode` to `guard` or `enforce`. In
`observe` the hook never asks the reviewer. `advise` asks for denials, and with an
explicit [`escalate = true`](judge.md#escalate-unknown-actions) also for every action
without a rule.

```toml
mode = "guard"

[reviewer]
socket_path = "/absolute/private/directory/review.sock"
public_key = "REPLACE_WITH_64_LOWERCASE_HEX_DIGITS"
timeout = 20
```

**On a device managed by an organization** this is not enough. The public key of the reviewer
must also be in `reviewer_keys` of the [organization baseline](organization-rollout.md#4-verify-a-personal-review-before-testing-mfa),
otherwise every request stays blocked. With `personal_review = true` it must also be
[bound to the owner of the device](#bind-confirmation-keys-to-individual-accounts).

**Confirm only dangerous commands.** `guard` asks about every command without an
allow rule, which is a lot at the start. To be asked only about commands such as
`mkfs`, `rm -rf` or `git push --force`, use `mode = "advise"` with the same `[reviewer]` table
and this complete `rules.toml`:

```toml
version = 3
revision = "L1"
rules = [
  { id = "location", effect = "allow", argv = ["pwd"] },
  { id = "location-windows", effect = "allow", argv = ["get-location"] },
]

[classes]
"account.modify" = "deny"
"cloud.delete" = "deny"
"cluster.manifest" = "deny"
"cluster.namespace" = "deny"
"cluster.volume" = "deny"
"cluster.workload" = "deny"
"database.drop" = "deny"
"database.truncate" = "deny"
"disk.format" = "deny"
"disk.write" = "deny"
"docker.volume_remove" = "deny"
"file.remove" = "deny"
"file.system" = "deny"
"firewall.clear" = "deny"
"firewall.disable" = "deny"
"git.clean" = "deny"
"git.delete_ref" = "deny"
"git.discard" = "deny"
"git.force" = "deny"
"helm.uninstall" = "deny"
"infra.destroy" = "deny"
"mac.disable" = "deny"
"network.execute" = "deny"
```

These classes need two confirmations. `file.remove` asks most often. It covers deleting
whole folders and overwriting files for good, not `rm notes.txt`. Drop a line if you do
not want to be asked about it. Everything else without a rule continues with a short
warning. A dangerous command that no class recognizes also continues, so keep backups.

Then [create the hook settings](install.md#try-one-claude-code-session) again
because mode and timeout are part of them. Start a new session and ask for a
command that your policy denies, for example `git status` with the policy from the
installation guide. Codex skips a changed hook until you trust it again, so open `/hooks`
there first. With the policy above send `mkfs.ext4 /dev/example` as a
[test event](install.md#check-the-installation) to the hook instead. It must stay blocked until you confirm both steps.

Stop the reviewer with Ctrl+C or close its window. An abrupt termination can leave the
socket path occupied. Check for a running listener first. If the previous session
has ended, choose a fresh private runtime directory, restart the reviewer
with the same protected key and update `socket_path` to match. Do not
remove an unknown socket or regenerate the key. Test a synthetic review
before resuming work.

Inspect the exact request, directory, policy and explanation. File edits
and patches show digests. Check the original content separately. The
listener proves possession of the key before receiving command text or
MCP arguments. Anyone who can access that terminal may see sensitive
data. Enter the displayed random code for each required step, or
decline with any other input. Both steps share the timeout and may be
performed by one person. PIN entry and both federated exchanges share the
same deadline. The local reviewer accepts up to 8 MiB for the encoded
challenge, including escaped MCP arguments. The host input limit stays at
1 MiB. Two independent custodians are required for
[opening sealed evidence](audit-learning.md), a separate operation.

### Optional private browser view

Add `--browser-view` to the reviewer command above to print a temporary
`file://` URL for each request. Open it in a trusted, isolated browser.
The page shows the exact proposed action, policy details, assessment and
expiration time. The assessment separates effects, risk, recovery,
alternatives and the recommendation from policy guidance. When an
unmatched action has no usable explanation, the local recommendation
remains visible. Expand the request details to inspect the event.
The page contains no signature, confirmation code, executable
script or network resources. Enter each code in the original protected
terminal. The page cannot submit an answer. The reviewer now stops waiting
when the challenge expires.

This opt-in writes sensitive request data in clear text next to the socket
in a private temporary directory (0700, file 0600). Prefer a private
memory-backed runtime directory. The reviewer removes the view on normal
completion, rejection and timeout. A crash can leave a file behind, and
an open tab, browser history or extensions may retain content. Close the
tab after deciding. Keep the default terminal-only workflow when those
risks are unacceptable.

## Require a verified security key for exceptions

Managed and server installations include the FIDO2 library. Run
`gjallarhorn register-factor --output "$runtime/credential"` in a trusted
terminal with one CTAP2 authenticator supporting ES256 and user verification.
Keep the credential handle in a durable private location. Bind the printed
compressed public key to the reviewer's Ed25519 key through a trusted
enrollment process. Use a fresh registration per reviewer. The example
below extends a version 3 organization baseline. Replace both placeholders.

```toml
version = 3
revision = "verified1"
rules = []
reviewer_keys = ["REVIEWER_PUBLIC_KEY"]

[confirmation]
review = "standard"
deny = "fido2"

[factors]
"REVIEWER_PUBLIC_KEY" = "SECURITY_KEY_PUBLIC_POINT"
```

Start the reviewer with the additional flag `--factor "$runtime/credential"`.
Allow enough time for both prompts and verification in the reviewer timeout
(up to 60 seconds). Regenerate host settings when changing that timeout.
The local native ceremony uses the reserved relying party
`gjallarhorn.invalid` without a network request. The key must assert both
presence and user verification for the challenge and signed answer.
The client and intake verify the assertion. Drain pending receipts before
changing authorized factors. A missing key or expired challenge blocks.

Teams can also set `[confirmation]`. The strictest level wins for each
verdict. `standard` keeps one review step or two steps for denials.
`mfa` adds a registered native factor or a [federated proof](step-up.md).
`fido2` requires the native path. `block` disallows an exception.
Stronger levels require guard or enforce mode. Organization vetoes remain
binding. Only the organization can assign the public keys.

A local Ed25519 signature alone cannot establish human presence. The extra
assertion proves use of the registered credential with verification flags.
It cannot attest to comprehension, the integrity of the displayed text,
hardware provenance or host execution. Validate enrollment independently
and test the actual authenticator, HID access and PIN path before rollout.
Automated tests use signed fixtures without a physical token.

## Exceptional review of incomplete and over-limit commands

An incomplete analysis is an ordinary review by default. A configured judge
explains the command and a person decides, as for any unmatched action.
Recognized denials and class restrictions still apply. The analysis can miss
effects inside quotes, substitutions or scripts, so a veto on such a command
is a best effort. Set `unclassified = "block"` in a team policy or an
organization baseline where that is unacceptable. In everyday agent work
quotes, variables and `~` are common, so this setting stops most commands.
An [additional shell parser](policy.md#connect-a-shell-parser) looks further into them.

Over-limit commands block by default and must be split. A version 3
organization baseline can open an exceptional path for either condition.
Any value for `unclassified` replaces the ordinary review with a denial. A
team can narrow the setting. The following example permits an
exception for an incomplete analysis only with a usable explanation.
Over-limit commands still have to be split.

```toml
[exceptions]
unclassified = "explained"
split_required = "block"
```

Set `outage` for a specific condition only if the organization authorizes
review without usable advice during a failure. The terminal warns that
the effects are uncertain and proceeding is at the user's own risk. A
disabled route provides no exception. The original command must be
eligible for full disclosure to an approved endpoint. This requires
a matching organization command judge, a signed team request with
`share = "command"`, local disclosure consent and explanations enabled.
The exception request itself opts into explaining this denial.

Both paths require guard or enforce mode and two confirmations. The
organization baseline chooses the factor with `[confirmation] deny`, which is
`standard`, `mfa`, `fido2` or `block`. Without that setting FIDO2 is required,
and a team cannot lower it. A recognized organization veto wins.
A command that is both incomplete and over the limit must be rewritten.
The audit event records the original denial, advice availability and
confirmation outcome. Only the optional encrypted record captures the
displayed explanation. Model text cannot establish the actual effect.

## Bind confirmation keys to individual accounts

For a managed workforce set `personal_review = true` at the top of the
organization's v3 baseline. Keep the approved `reviewer_keys` list.
Have an authorized operator independently verify the account and public
key. Use the same private random reference as device provisioning.

```sh
gjallarhorn control bind-reviewer --org pilot --subject-file "$ref" \
  --public-key "$reviewer_public_key"
```

A key can belong to only one person in the organization. Repeating the
binding is safe. Use a new key when ownership changes. Remove retired keys
from the baseline and sync. The signed assignment narrows the allowed
reviewers to the intersection of the owner's keys and the organization
list. No subject assignment means no human exception. The API checks
ownership again for the device when accepting confirmation evidence,
including delayed uploads when either applicable baseline requires it.
Plan the transition around pending queues. The account mapping remains
operator-controlled. A shared account must never receive a personal
reference. Key ownership alone cannot prove presence or understanding.
For higher assurance require user verification on a separate authenticator.

### Size a reviewer directory

A v3 organization baseline accepts up to 4,096 reviewer public keys.
Before upgrading, validate Ed25519 keys with the target build and the
`managed` extra. Keys must encode valid points in the prime-order subgroup.
An invalid reviewer key prevents loading the entire baseline.
One personal assignment remains limited to 256 authorized keys. The
complete signed baseline still travels to every device, so the public
keys can be correlated across devices. Keep the identity register private.
Check the 1 MiB policy limit with actual factor mappings and rules before
distribution. Upgrade older clients with the former 256-key organization
limit before publishing a larger directory.
