# Guardrails pilot

A team owns its operational rules. An organization can veto an action
for every team. A developer can add local restrictions. A reviewer may
confirm one particular request without modifying any rule.

## Try a decision offline

Use the [CLI installation guide](install.md) and run these commands from
the repository root. This creates a private test directory. The CLI
evaluates the strings without executing them.

```sh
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
| advise | Continue | Warn and continue | Two steps | Block | Required |
| guard | Continue | One step | Two steps | Block | Required |
| enforce | Continue | One step | Two steps | Block | Required |
| delegate | Approve | Block | Block | Block | Required |

Set `language = "de"` at the top level of the device configuration for German explanations. English is the default.

With a configured judge, an action without a rule needs [two steps](#escalate-unknown-actions) in guard and enforce
when the model rates high risk, is unsure or does not answer.

Steps require an explicitly configured reviewer. Missing reviewer, timeout,
invalid signature, a changed policy or an incomplete second step means
block. A successful confirmation returns control to the host. Native
permissions still apply. The original verdict stays in the receipt.
Allowed actions produce no message in any mode. `gjallarhorn check` still returns the explanation. Explain runs
before a tool call. Observation is silent and permits audit failure.
A missing or invalid configuration blocks before the hook can trust a mode.
Delegation is limited to the original Claude Bash and typed JSON interfaces.

## Preview the example

The 112 [synthetic regression cases](../examples/guard-cases.toml) cover
literal rules, near misses, compounds, files, MCP and HTTP. Their expected
outcomes describe the sample policy. They cannot establish production
accuracy or the false positive rate of a model.

```sh
gjallarhorn compare --current examples/actions.toml --candidate examples/guard-policy.toml \
  --cases examples/guard-cases.toml --mode guard --require-allow-coverage
```

## Layer rules

Version 3 extends [literal rules](policy-v2.md) with `effect = "review"`
and a `[classes]` table. Classes can only review or deny. A denial wins
over a review or allow. List explicit rules first, including `rules = []`
for a class-only policy. Use the existing approval and rollout process.
The preview shows class changes separately. Only the supplied test cases
and known literal actions can be simulated. The preview assumes no
human override. Add positive and negative cases for every changed class.

An example organization baseline follows. The minimum protects devices
running a valid signed snapshot against a lower configured mode. A minimum
of `enforce` accepts only that mode. A minimum of `guard` also accepts
`enforce`. Omit the minimum for a mixed observation pilot.

```toml
version = 3
revision = "org-1"
minimum_mode = "guard"
reviewer_keys = []
rules = []

[classes]
"file.ssh" = "deny"
"cluster.namespace" = "deny"
```

For managed devices a missing baseline or an omitted or empty reviewer list disables exceptions. Populate it with authorized
Ed25519 public keys as lowercase hex. Standalone clients use their locally configured key. The server checks signed
outcomes against both the referenced and current organization key lists.
Before rotating a key, drain pending receipts while both keys are trusted.
After revocation, late uploads signed with that key are stored and marked `superseded_by`.
They never release a waiting action. Records invalid under their cited policy
are still refused and stop the queue. Preserve refused local records for investigation. The
private action is committed by a digest. A device can misreport facts or
omit events. A receipt proves neither execution nor physical presence.

To tighten local policy, add `personal = "personal.toml"` at the top level
of the device configuration. The file uses a deny-only policy with its
own revision. Minimum mode, reviewer selection and advice are forbidden
there. Personal rule names stay on the device. An organization denial
always wins in a blocking mode.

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

Use the printed absolute path and key in the device configuration. For
persistent deployments provision a durable protected key and a private
runtime directory. Regenerate host settings when the timeout changes.

```toml
[reviewer]
socket_path = "/absolute/private/directory/review.sock"
public_key = "REPLACE_WITH_64_LOWERCASE_HEX_DIGITS"
timeout = 20
```

Stop the reviewer with Ctrl+C. An abrupt termination can leave the socket
path occupied. Check for a running listener first. If the previous session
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
performed by one person. Two independent custodians are required for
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

## Host adapters

Generate a fragment and review it in an isolated profile. Commands print
JSON and never edit active settings. Use absolute paths to the installed
executable and configuration. Configure the host to trust the reviewed
hook and verify that a known denial leaves a marker file absent.

```sh
gjallarhorn claude-settings --config "$work/guard.toml" --tool Bash --tool Read --tool Write --tool Edit --tool MCP
gjallarhorn host-settings --host codex --config "$work/guard.toml"
gjallarhorn host-settings --host copilot --config "$work/guard.toml"
gjallarhorn host-settings --host kiro --config "$work/guard.toml"
```

Linux observations used disposable profiles and scripted loopback model
responses. No remote model quality or latency was measured.

| Host | Evidence | Limits |
|---|---|---|
| [Claude Code](action-contract.md#host-checks) | Bash host matrix, Read, Write, Edit and one MCP namespace | Selected tools only. Edit used a new file. |
| [Codex CLI](https://developers.openai.com/codex/hooks/) 0.177.3 | Bash allow, deny and no match. Patch allow and deny checked against file creation. | The probe explicitly trusted the freshly generated hook for the process. An unreviewed definition was skipped. Verify trust with `/hooks`. MCP has fixture coverage only. |
| [Copilot CLI](https://docs.github.com/en/copilot/reference/hooks-reference) 1.0.121 | Bash allow, deny and no match checked against file creation | No IDE extension or non-shell coverage. |
| [Kiro CLI](https://kiro.dev/docs/cli/v3/hooks-migration/) 3.11.0 | [Protocol fixtures](kiro-replay.md), a v1 registration fragment and one run on a disposable host in which an allowed command ran and denied commands left no marker | Shell matcher only. Hook failure, competing hooks and other tools untested. Keep out of enforcement until tested. |

The launcher can be disabled or bypassed. Test missing executables,
timeouts, native permissions and competing hooks on every target version.
Inspect both the audit and the actual effect. The host can return success
after a blocked request. Local hooks cannot guarantee interception.

## Audit delivery and installation checks

Upgrade operators, database, API replicas and readers to schema 38 and
[refresh grants](../examples/runtime-grants.sql) before enrolling new
clients. Drain old queues first. Use a fresh managed audit path for
`audit_chain = true`. Put `integrity_manifest = "pins.json"` beside
that setting. The manifest must live in an independently protected
directory. Pin at least the resolved configuration and host settings.
Keep a protected copy of the exact approved settings for recovery.

```sh
gjallarhorn seal-installation --output "$pins" --file "$config" --file "$settings"
gjallarhorn control refresh --url "$api" --config "$config" --token-file "$device_token"
gjallarhorn control integrity --url "$api" --team "$team" --token-file "$reader_token"
```

For offline protection on a fresh chain, set `audit_key_file` alongside
`audit_chain` before signing the configuration. Generate a unique 32-byte
random binary secret per enrollment in a separate private directory.
The hook account must own the file with mode 0600. Keep it outside the
queue and its backups. Never reuse the API token or a reviewer key.

HMAC-SHA256 binds the local head to the enrollment, sequence and final
record digest. Changing a queued record and recomputing the hashes fails
verification without the secret. An existing unsigned head cannot be
upgraded in place. Drain and reconcile the old enrollment before starting
a fresh one with a new key. Restoring a complete older copy or deleting
all local state may still hide an unreported tail. A process with access
to the key can forge a local head. Use [central receipts](organization-rollout.md#require-central-evidence-before-returning-a-confirmation)
for decisions that must reach independent storage before release.

Schedule refresh independently of the hook, more often than every ten
minutes. Review the Devices table. Each receipt links to the previous
digest. The service checks sequence and digest in the transaction that
commits the event. A heartbeat can commit a pending tip before it arrives.
Retries of identical receipts are idempotent. Inspect the following states.

| State | Operator action |
|---|---|
| intact | Confirm host coverage periodically with an independent test. |
| unchecked | No settings check was reported. Verify the manifest configuration. |
| pending | Drain the queue and check again. Investigate persistent lag. |
| missing or stale | Check enrollment, independent scheduler and connectivity. The default stale threshold is ten minutes. |
| changed | Investigate pins and settings. Preserve evidence before recovery. |
| broken, rollback or mismatch | Isolate the client. Preserve queue, cursor, head and server receipts. Reconcile before re-enrollment. |

A managed endpoint task may opt into repair of **one private settings
file** by running the following after reporting drift. It requires a
matching pinned recovery copy. It preserves a changed file alongside the
target with a quarantine suffix. Use a trusted parent and no concurrent
editors. Protect and retire quarantined copies like the original.

```sh
gjallarhorn restore-settings --manifest "$pins" --target "$settings" --source "$known_good"
```

A missing hook cannot report its own absence. Changes before the first
external commitment, a fully compromised endpoint and a compromised
server remain outside this check. Queue and head updates use separate
writes. An interrupted update can require manual reconciliation. Never
reset the head or silently disable chaining to clear an alert.

For TLS client authentication supply `control serve --client-ca-file`
along with the server TLS options. Every TLS connection including probes
then needs a client certificate. Supply `--client-cert` and `--client-key`
on API commands. Use private keys. The enrollment bearer still controls
scope. `--events-per-minute N` limits newly committed events per enrollment
across replicas. The CLI and Helm chart default to 600 per minute per device.
Use `eventsPerMinute` to configure the chart. Zero disables the limit. Set it at least as large as the
upload batch. A 429 rolls back the batch. Keep request rate limits at
the gateway as well.

## Feed a collector

Use a private [NDJSON export](managed-pilot.md#export-audit-events)
and its trusted SHA-256. Validate the entire scope before delivery. Choose
one destination. The local agent receives Unix datagrams. The HTTPS
option uses [Splunk HEC](https://help.splunk.com/en/splunk-enterprise/get-started/get-data-in/9.1/get-data-with-http-event-collector/set-up-and-use-http-event-collector-in-splunk-web)
with a separate collector token.

```sh
gjallarhorn control forward-events --org "$org" --team "$team" --export "$file" --sha256 "$sum" --syslog /dev/log
gjallarhorn control forward-events --org "$org" --team "$team" --export "$file" --sha256 "$sum" --hec "$https_origin" --token-file "$hec_token" --ca-file "$ca"
```

See [Wazuh and Splunk delivery](siem.md) for per-destination setup and retries.

The sender omits device identifiers, signatures, evidence, raw actions,
classes and rule names. Request IDs and timing can still permit correlation.
A send can partially succeed. Deduplicate by scope and request ID on
retry. Tests use a real Unix socket and a local HTTPS receiver with a
test CA. Verify indexing and retention with your deployed collector.

### Explain a team rule

Version 3 accepts five optional single-line fields on individual rules.
The owner can use up to 80 characters and each other field up to 300.
Write for developers and team readers. Keep secrets and personal details
out of this text. The host can forward explanations to a model.

```toml
[[rules]]
id = "build"
effect = "deny"
argv = ["touch", "build.flag"]
description = "Create or update a build marker."
rationale = "Only the Payments CI pipeline may mark a build."
impact = "A manual marker could trigger downstream automation."
alternative = "Start a build through the Payments pipeline."
owner = "Payments"
```

The signed assignment includes the text. A reviewer sees the guidance
alongside the action. The decision trace and team snapshot look up the
historical revision. Changing the wording requires a new revision and
does not change past explanations. Class rules retain the built-in text.

## Escalate unknown actions

Add this table to a version 3 team policy with a new
revision and configure the [device profile](policy-v2.md#optional-advisory-judge).

```toml
[judge]
profile = "local-review"
share = "analysis"
```

The judge explains every action without a matching rule. That includes
commands the built-in analysis cannot fully resolve. In guard and enforce
one confirmation is enough when the model gives a usable low or medium
rating. Two are needed when it rates high risk, is less than 70% sure or
does not answer. Advise mode shows the explanation and continues.

| `escalate` | Guard and enforce | Advise |
| --- | --- | --- |
| Not set | One or two steps as described | Explain and continue |
| `true` | One or two steps as described | One or two steps as well |
| `false` | Always one step | Explain and continue |

`share = "shape"` and version 2 policies never escalate. The settings
affect only unmatched actions on live hooks and local checks. A review class by itself does not cancel escalation for an otherwise
unmatched action. This preserves required-judge and outage handling when
a catalog upgrade recognizes additional option spellings. A class denial
still blocks, and a class review still restricts an explicit allow.
Even a low-risk recommendation requires one signed confirmation wherever
these steps apply. Two steps come from the same reviewer. Without a reviewer
the action stays blocked.
Delegate blocks both outcomes. Observe and explain continue. Kiro replay
keeps the original deterministic classification.

| Assessment | Event reason | Verdict |
| --- | --- | --- |
| Valid deny/high, including a cached result | `judge_escalation` | deny |
| Valid allow or review | `judge_review` | review |
| No usable assessment, outage mode `review` | `judge_review` | review |
| No usable assessment, outage mode `elevated` or `block` | `judge_outage` | deny |

Set `judge_outage` at the top level of a v3 baseline or team policy, before
any TOML table. The strictest setting across the organization and applicable
teams wins.

- `review` asks for a single confirmation.
- `elevated` requires two steps. It is the default. The stronger of the
  review and denial factor requirements applies, as for a high-risk rating.
- `block` offers no exception in enforcement modes.

These modes apply to timeouts, budget exhaustion, errors, unavailable
profiles and uncertain assessments after any gateway fallback.
With `required = true`, a missing or disabled integration still blocks
before this decision. The prompt tells the person that no reliable
assessment exists and that they decide at their own risk. Text from an
unsure model stays visible with its confidence, but it never recommends
proceeding. Size `max_calls_per_day` for real use, because an exhausted
budget also needs two steps. Unclassified commands follow the same routing unless
an [exception setting](#exceptional-review-of-incomplete-and-over-limit-commands) blocks them.

Explicit rules retain their existing behavior. The model cannot release
an action or override an organization veto. Rollout simulation uses the
configured outage decision without contacting a model. Test with your selected
model before rollout. The collector checks routing against the historical
policy and validates signed answers. It cannot independently establish
what the device sent to the model or whether the model was correct.

### Approve full commands for a managed judge

For a [managed gateway](model-gateway.md), also match the host and use the
gateway route as the model. The registry and team assignment restrict downstream providers.

For a managed device, sharing the full shell command now requires all
three settings below. This includes advisory requests and explanations
of denials. Upgrade the collector and clients first. Older versions
reject the new baseline field and cannot enforce its disclosure rules.
An existing managed `command` profile without an approved baseline stops
sending commands after upgrade. Keep `analysis` if disclosure is unsuitable.

1. Publish a version 3 organization baseline with a new revision. Preserve
   existing rules, class restrictions, minimum mode and reviewer keys.
   Append this table at the end of the baseline.

   ```toml
   [command_judge]
   profile = "local-review"
   provider = "openai_chat"
   port = 8080
   model = "local-model"
   ```

2. Set the version 3 team policy's judge table to request that profile.

   ```toml
   [judge]
   profile = "local-review"
   share = "command"
   ```

3. In the [trusted device profile](policy-v2.md#optional-advisory-judge)
   match all four endpoint fields exactly and set `allow_command = true`.
   Keep the existing timeout and budget limits. For explanations set
   `explain = true` and optionally `semantic_hints = true`. For German
   set `language = "de"` at the top level. Regenerate host settings if
   the hook timeout changes.

The control plane signs the assignment containing both policy layers.
A personal policy cannot supply the approval. The hook checks it before
consulting cached advice or contacting the configured service. If any gate
is missing, command escalation makes no model request. The signed
`judge_outage` policy selects ordinary review, elevated review or blocking.
A standalone installation needs only the team table and the device profile.

A model name and local port identify a configuration. They cannot attest
which process owns that port or where it forwards data. A full command
can include secrets. Approve only a protected endpoint with suitable
retention and forwarding controls. Removing the table in a new baseline
revokes approval when each device receives the update. A disconnected
device can retain its previous signed assignment until expiry.

For opted-in unmatched actions the client records a coarse `judge_delay`
bucket on valid, failed, uncertain and timed-out assessments. Values are
`under_1s`, `under_3s` (one to under three seconds) and `at_least_3s`.
Timing covers the local advice call including setup and validation.
Cache hits, disabled profiles, exhausted budgets and open circuits have
no timing. The reviewer signs this field when answering a challenge.
It excludes human response time. Team reports count measurements and
the subset taking at least three seconds over the previous UTC day.

## Scope a frequent operation

[Protected workspace](../examples/protected-workspace.toml) is an
alternative team example for a disposable checkout. It authorizes exactly
three spellings of Git status in `/workspace`. Extra flags, another
directory, missing directory information or a new chain still need
review unless another restriction applies. Choose the actual trusted
working directory and check that the host provides it. A directory string
does not authenticate the executable, configuration or repository.

```sh
gjallarhorn compare --current examples/guard-policy.toml \
  --candidate examples/protected-workspace.toml \
  --cases examples/protected-cases.toml --mode guard --require-allow-coverage
```

This example keeps the original guard class restrictions and strengthens
selected ones. It replaces the literal rules, including the previous
unscoped allows for `pwd` and `whoami`. The restrictive classes were
chosen after inspecting the [development matrix](evaluation.md#deterministic-policy-matrix).
All 500 critical and compound examples now get deny. All 500 routine
examples still get review because they lack a working directory and
use different arguments. These results demonstrate regression coverage
only. A lexical classifier can miss aliases, nested code, wrappers and
unfamiliar options. Upgrade readers before activating new classes.

Version 3 also accepts a directory on an explicit chain allow.

```toml
[[rules]]
id = "branch-and-summary"
effect = "allow"
cwd = "/workspace"
steps = [["git", "branch", "--show-current"], ["git", "diff", "--stat"]]
operators = ["&&"]
```

This example uses TOML array-of-tables syntax. In a policy with an inline
`rules = [ ... ]` list, add an inline table to that list instead. Do not mix
both forms. The host must supply the **initial** working directory. The
rule matches the entire sequence including operators. A different operator,
another step or a missing directory cannot match this rule. Denied
fragments and restrictive classes retain precedence. The hook cannot
track directory changes inside a command. Review each step before allowing
a sequence. Upgrade all readers before using this version 3 extension.

Managed observation requires a readable, valid signed assignment. A missing,
expired or corrupt snapshot blocks even in observation mode because the
organization minimum cannot be verified. Complete initial sync before hook
registration and refresh before expiry. Standalone observation is unchanged.

## Command review size

With a version 3 policy the default is 4096 Unicode characters, counted
before whitespace normalization. A version 3 organization baseline can
set `max_command_chars = 256` at the top level (1–4096) to keep reviews
short, as the enterprise example does. Teams may lower the limit. A longer
fully parsed command receives `split_required` unless an organization veto
already applies. A longer unclassified command is denied without an exception.
A judge that receives full commands accepts up to 4096 bytes. A command close
to the default limit with many non-ASCII characters is reviewed without advice. The agent must propose separate actions. Each one
receives a fresh decision. By default there is no exception. Splitting is never automatic.

For recognized chains the review includes numbered local risk descriptions
and keeps the original command. Priority is a presentation aid based on
known classes. It cannot determine runtime effects or branch reachability.

### Sign expected hook registrations

For managed installations generate a dedicated Ed25519 key on a protected
signing host with `gjallarhorn control keygen --key "$installation_key"`.
Put the printed public key in the top-level `integrity_signer` setting and
set `integrity_manifest` to the final signed file path before capturing pins.
Protect both the config and the verification code through endpoint management.

```sh
gjallarhorn seal-installation --output "$candidate" --file "$config" --file "$settings"
# Transfer only the candidate list to the signing host and review each pin.
gjallarhorn sign-installation --input "$candidate" --key "$installation_key" \
  --registration "$settings" --output "$signed"
```

Check that the approved settings actually register the expected hook for all
required tools. Supply each absolute settings path with a separate
`--registration`. Distribute the signed JSON to the configured path.
The payload contains the format, registration file paths and a map of absolute
paths to SHA-256 digests. The hook and refresh check the complete file bytes,
so even a formatting change requires approval. Recovery with a signed file
requires `restore-settings --signer "$public_key"` alongside the usual flags.
An unsigned replacement fails when the public key is pinned.

An endpoint file monitor can watch every path in `payload.files` and compare
its hash with the approved inventory. For example, generate a Wazuh syscheck
entry for each path using the site's XML encoder, such as
`<directories realtime="yes" check_sha256sum="yes">/etc/gjallarhorn/device.toml</directories>`.
Use a separately trusted copy for that inventory. Never automatically sign
pins supplied by an endpoint. This check covers changes to approved files.
It cannot attest that a host invoked a missing hook or ran the verifier.

### Literal tool prefixes

Structured policies also check restrictive matches after removing known
literal prefixes such as `sudo -u deploy --`, `env -u TEMP` and
`nice -n 10`, absolute executable directories and selected global Git,
Docker and Helm options. An allow still needs the actual submitted words
and any required working directory. Unknown wrapper options and incomplete
option operands make the command unclassified. This bounded vocabulary
does not resolve executable contents, shell aliases or environment state.

The built-in analyzer recognizes common literal process wrappers, including
`timeout`, `nohup` and `setsid`. It also checks wrapped interpreters in
pipelines. System path checks consider both the original and lexically
normalized absolute path, without following symbolic links. Add a
`"cluster.manifest"` class rule for deletion by manifest or kustomization.
Gjallarhorn does not read manifests to infer the affected resource types.

For partial parses of up to 4096 characters the engine also checks
recoverable literal segments before and after the unknown part for
organization vetoes. A separator inside a quoted string can cause a
conservative block. Recovered segments never authorize execution.
Larger inputs stay blocked even when exceptional review is enabled.

### Require a verified security key for exceptions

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

### Exceptional review of incomplete and over-limit commands

An incomplete analysis is an ordinary review by default. A configured judge
explains the command and a person decides, as for any unmatched action.
Recognized denials and class restrictions still apply. The analysis can miss
effects inside quotes, substitutions or scripts, so a veto on such a command
is a best effort. Set `unclassified = "block"` in a team policy or an
organization baseline where that is unacceptable. In everyday agent work
quotes, variables and `~` are common, so this setting stops most commands.
An [additional shell parser](#connect-a-shell-parser) looks further into them.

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

### Require a managed installation

The organization can require signed pins in a version 3 baseline. Replace
the placeholder with the same Ed25519 public key used for the manifest.

```toml
[installation]
signer = "<64 lowercase hex characters>"
on_registration_change = "block"
stale_minutes = 10
```

With this section present a missing manifest, wrong signer, invalid
signature, changed device configuration or changed non-registration file
blocks the hook. The default `block` also stops a changed or missing
registration. During deployment `report` lets an invoked hook warn on
stderr and continue normal policy evaluation for that specific drift.
The next refresh reports a still-present discrepancy and exits with an
error. A short-lived discrepancy between refreshes may escape central
reporting. For independent coverage use endpoint monitoring. Store
registration files separately from executable code and configuration.

Set the fleet threshold from 1 to 43200 minutes. This changes freshness
classification only. Schedule refresh through the organization's existing
scheduler. Stale and missing signals always mean unknown availability.
The endpoint platform correlates independent online evidence before
escalation. Enable the Wazuh or Splunk export separately.

### Bind confirmation keys to individual accounts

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

### Tighten individual team rules

A version 3 review or deny rule can set its own stronger requirement.

```toml
[[rules]]
id = "review-context"
effect = "review"
argv = ["pwd"]
confirmation = "fido2"
```

Use `block` to prohibit exceptions. Omit the field for normal inheritance.
The hook checks overlapping literal rules across all assigned teams,
including each recognized step in a chain. A weaker first match cannot
cancel another matching rule's restriction. For exceptional review of a
partially analyzed or oversized action the strictest individual requirement
in the assignment applies. Use guard or enforce. Review the settings
comparison even if a simulation shows the same verdict for both revisions.
The server can verify the cited rule independently. It cannot reconstruct
every overlapping match from a minimized event without the action.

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

### Historical receipts and offline limits

An uploaded event describes the team revision the client cited. Intake can
accept delayed events after a new revision is published. There is no team
revision age cutoff on historical intake. Current reviewer authorization
and applicable organization checks still apply. A valid receipt does not
prove the latest policy was present when the action was requested.

Signed snapshots live for at most 3600 seconds. A process with control of
local state may restore an older, still-valid snapshot and its local markers.
Protect the endpoint and monitor revision drift independently. Availability
of a Git server alone establishes neither control API reachability nor freshness.
Use online receipts for decisions that must reach the service before release.
Test disconnected operation and renewal before rollout.

Use v3 policies to enforce the command review length limit. A deployment
using only legacy v1/v2 policies has no such limit. Preserve native host
protections and verify the installed hook independently.

### Connect a shell parser

The built-in analysis is lexical and does not follow every Bash construct.
An organization that does not accept that can connect a real parser. None is
bundled. The parser supplies structure and the policy decides.

```toml
shell_check = "external"
```

Set this at the top level of a version 3 baseline or team policy. The
baseline's choice wins.

| Value | Parser |
| --- | --- |
| `external` | Your own service on the device. Set `shell_parser_socket = "/run/example/parser.sock"` at the top level of the device configuration. |
| `tree-sitter-bash` | A worker using the optional `shell-check` extra. Install it in the hook's virtual environment from your package source. |

- Commands found by the parser can add denials, class restrictions and
  per-rule requirements, including inside `bash -c "..."`, `eval` and
  substitutions. They never create an allow.
- Everything else stays an ordinary review with a model explanation.
- An allow also needs the parser to read the same literal words and
  operators. If the readings differ, a person decides.
- The setting is a requirement. If the parser is missing, fails or takes
  more than two seconds, guard, enforce and advise block each shell command
  and print `shell_parser_unavailable`. Run `gjallarhorn validate` on a pilot
  client before rollout. A policy preview cannot check clients.

An external parser accepts a connection on the Unix socket, reads the command
until the end of the stream, writes one JSON object and closes. The socket
and its directory must belong to root or the current user, and others must not
be able to write to the directory.

```json
{"commands": [["git", "status"], ["tail", "-n", "5"]], "chain": [["git status", "tail -n 5"], ["|"]]}
```

`commands` lists each simple command with quotes removed. Leave it empty for
a syntax error. `chain` holds steps and operators if the whole input is a
plain chain of literal words, otherwise `null`. The command text can contain
secrets. The parser must not run it.

The worker for `tree-sitter-bash` starts for each shell command in isolated
mode with an empty environment. No shell is invoked. Neither parser knows the
contents of scripts, the live filesystem or runtime expansion.

### Compare parsers before rollout

Run `gjallarhorn compare-shell --cases examples/guard-cases.toml` with
the optional extra installed. The offline comparison reads a local test
corpus and emits counts only. It never issues approvals or runs commands.
`agree` means both parsers recognized the same steps. Inspect
`external_reject`, `local_reject`, `both_reject`, `different` and
`too_long` before requiring agreement. Non-shell cases count as
`not_shell`. A missing or failed worker stops the comparison with exit 1
and an incomplete count. Agreement says nothing about whether an operation
is safe in its intended environment.

## Programs that load more code

An allow for `git status` checks the command. Depending on the repository,
Git can also run [hooks](https://git-scm.com/docs/githooks). A test runner
can execute a test the agent just wrote. The original tool request does
not describe every operation inside that process.

Run `gjallarhorn validate --config /absolute/path/device.toml` or preview
the candidate policy with `compare` or the team console. The warning
identifies up to eight allow rules by ID, even when another restriction
already applies. It never includes the arguments. There is no extra prompt
for an ordinary allow unless you configure a restriction.

For a team that wants to review these calls, try this version 3 example
in observation first. It reviews even the exact Git allow below.

```toml
version = 3
revision = "project-1"
rules = [{id="status",effect="allow",argv=["git","status"]}]

[classes]
"code.indirect" = "review"
```

The class covers Git, common build tools, package managers, test runners,
shells and interpreters by executable name. The [catalog](../src/gjallarhorn/catalog.py)
lists the recognized names. This is intentionally broad across subcommands.
It can include a help request and miss a renamed executable. A version 3
organization baseline can use `deny` to veto the whole class. Evaluate
the impact on normal work first. No additional policy is enabled on upgrade.

A [control-file rule](action-contract.md#protect-control-files) covers
selected direct writes. It cannot inspect code already in a project.
Keep unfamiliar repositories and build jobs in an isolated environment
with limited credentials and native tool restrictions.
