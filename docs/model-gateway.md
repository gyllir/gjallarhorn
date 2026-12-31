# Manage judge models across teams

Use the optional gateway when several teams need a centrally maintained model
catalog, shared spending limits or a controlled model trial. Devices send
eligible shell actions to the collector over HTTPS. Only the collector needs
provider credentials. The device still applies local policy and validates the
assessment. A model cannot lift a denial or grant permission.

## Try it locally

From a development checkout with the server and test dependencies, Docker
Compose and the PostgreSQL test image, run `python -m scripts.model_demo`.
Open the printed loopback address, enter the temporary console code and
choose **AI & Models**. The disposable organization has Security, Platform
and Payments. All provider responses are simulated. Stop with Ctrl+C.

## Configure the collector

1. Follow the [upgrade procedure](upgrade.md#upgrade-an-existing-pilot) to schema 40. Start with
   no registry to keep the gateway disabled.
2. Copy the [example registry](../examples/model-registry.toml) to a
   directory owned by root or the server user. Both the registry and its
   immediate parent must be free of group and world write permissions.
   Use regular files and install any private CA in the system trust store.
   The worker starts with an empty environment.
   Set one organization per registry and
   list the exact team and principal ID of each trusted model administrator.
   The principal must also be an active admin of that team. This grants
   authority over model routing for the entire organization, including
   other teams. Keep the list small.
3. Set allowed models and origins. Use HTTPS with no path or trailing slash.
   HTTP is accepted only for 127.0.0.1 on the collector. Region is an
   operator label. Verify hosting and retention independently. Restrict
   outbound traffic to approved destinations. Keep any key in a separate
   file owned by the API user, mode 0600, with an absolute path.
4. Add `--model-registry /path/to/models.toml` to `gjallarhorn control serve`.
   Use the same registry on all replicas. Restart after registry changes.
   With [Helm](deployment.md), set `modelRegistrySecret` to the name of an
   existing Secret containing `models.toml` and key files such as `eu-key`.
   Use paths under `/keys/models/` in that registry. Restart pods after
   rotation because the init container copies the files at startup.

| Source kind | Integration | Credential |
| --- | --- | --- |
| openai | [Chat Completions](https://platform.openai.com/docs/api-reference/chat/create) with JSON schema | Bearer key |
| azure | [OpenAI v1](https://learn.microsoft.com/en-us/azure/ai-foundry/openai/api-version-lifecycle) with deployment ID as model | API key |
| anthropic | [Messages](https://platform.claude.com/docs/en/api/messages/create) with schema in the system prompt | API key |
| bedrock | [Converse](https://docs.aws.amazon.com/bedrock/latest/APIReference/API_runtime_Converse.html) with schema in the system prompt | [Bedrock API key](https://docs.aws.amazon.com/bedrock/latest/userguide/api-keys-use.html) |
| llama_cpp | Local Chat Completions with JSON schema, only at 127.0.0.1 | Optional bearer key |
| ollama | [Chat](https://docs.ollama.com/api/chat) with structured output | Optional bearer key |

These adapters have fixture coverage. Verify your exact deployment with
synthetic cases first. List only models that accept low, medium and high
effort in `effort_models`. This applies to OpenAI, Azure and Claude models
on Anthropic or Bedrock. Temperature is
disabled for these entries. The API rejects unlisted models and unsupported
effort selections. Keys and key paths stay outside the catalog and console.

Anthropic receives the value as `output_config.effort`, Bedrock as the same
object in `additionalModelRequestFields`. Check the current
[model list](https://platform.claude.com/docs/en/build-with-claude/effort)
first. Claude Haiku 4.5 and Sonnet 4.5 reject the setting. Claude Opus 4.5
on Bedrock needs a beta flag that the gateway does not send. Claude 5 and
later models think by default. Their thinking counts toward `max_tokens`
and the time limit and never reaches the reviewer. An answer cut off at
`max_tokens` counts as a failure, so start with `low` and raise
`max_tokens` for these models.

## Check a registry before rollout

As the service account, use the intended credential mounts, the target
database in `GJALLARHORN_DATABASE_URL` and a trusted candidate registry.

```sh
gjallarhorn control model-check --model-registry /keys/models/models.toml
```

If the service reads its database login from a [separate file](deployment.md#rotate-database-logins-while-serving-requests),
pass the same file. In a pod from the Helm chart with `databaseCredentialsSecret` that is

```sh
gjallarhorn control model-check --model-registry /keys/models/models.toml \
  --database-credentials /database-credentials/credentials.json
```

Add `--require-database-tls` if the service uses it.

The check reads a consistent PostgreSQL snapshot and checks local key files.
It sends no inference requests and writes no configuration. Exit 0 means the
checks passed. Exit 1 means a finding or an execution error. Read `issues` in
the JSON report, or stderr if the registry could not load or the database
was unavailable.

| Finding | Operator action |
| --- | --- |
| `schema_mismatch` | Follow the database upgrade procedure. |
| `credentials_unavailable` | Check ownership, permissions and token format for the source aliases in `credential_errors`. |
| `unavailable_admins`, `no_independent_pair` | Reconcile active administrator grants and distinct identities. |
| `unverifiable_admins` | This database login cannot see every configured team. Check each team with its operations login and verify independence with an authorized organization-wide check. The result remains incomplete and exits 1. |
| `no_catalog` | Publish an initial configuration. Expected on an empty installation. |
| `approval_required` | Schedule a pause and have two administrators approve the catalog against the new registry. |
| `invalid_routing` | Reconcile models, capabilities, team grants and active canary devices. |
| `stale_proposal` | Reject or withdraw the old proposal before submitting another. |
| `invalid_proposal` | Approval of the open proposal would fail. Reject or withdraw it, then correct its models, teams or canary devices. |

The result describes the supplied file. It cannot verify the settings in
other running processes, remote credentials, connectivity, provider behavior
or available budget. Keep this check separate from pod readiness so operators
can still reach the console to resolve a pending approval.

## Require independent review

A model change can redirect analysis or eligible command text to another
provider. To require a second administrator for every catalog publication,
including the first revision and restores, set these **top-level** registry
fields before the source tables.

```toml
organization = "demo"
independent_review = true
admins = [{ team = "Security", id = "lead" }, { team = "Security", id = "peer" }]
```

Use separate personal accounts and credentials. Administrators must have
different IDs. The server also compares federated subject bindings across
teams. It cannot tell whether one person controls two independent accounts.
The operator still controls the registry, credentials and network. Protect
those separately. Stop old writers before changing the review requirement.
A replica with direct publishing enabled can still publish.

Enabling review pauses a previously direct catalog until two administrators
submit and approve it. Any change to the parsed registry, including changes
to the administrator list, also pauses live, shadow and evaluation calls on
replicas using the changed file. Only `budget_delegates` is exempt, because it
changes no destination or disclosure. **Review changes** remains available even
without catalog edits. Verify destinations before resubmitting. Plan for
the interruption and check the approval status on all replicas. Running
requests may finish. An older replica can still use its previous settings.

1. In **AI & Models**, choose **Review changes** and **Submit for review**.
   Only one proposal can be open per organization. Routing stays unchanged.
2. A second administrator opens **Review proposal**, checks the destinations,
   disclosure, prompts, fallback, trial devices, shadow routing and budgets
   in the complete configuration and approves or rejects. The author can
   withdraw. Approval publishes immediately.
3. After a registry or revision change or author revocation, reject or
   withdraw the stale proposal and resubmit. If a change of administrators leaves
   you unable to do either, your next submission replaces it. Approval checks
   devices again.
   The registry fingerprint covers settings and credential paths. It does
   not cover the contents of credential files or remote model versions.

With review enabled, PUT returns 409. POST the same update to
`/v1/teams/{team}/models/proposals`. GET the catalog for the pending
configuration and the last 50 decisions. POST a single `decision` field
(`approved`, `rejected` or `withdrawn`) to
`/v1/teams/{team}/models/proposals/{proposal}/decision`. Decisions bind to
the stored proposal UUID. No replacement configuration is accepted.

Try `python -m scripts.model_demo --review` to open two local sessions with
separate temporary codes. The demo approves revision 1 using both accounts.

## Publish and compare

1. Set a route such as `managed` and a daily organization limit. Create an
   **evaluation** profile with a registered source, model, language, token
   limit, timeout, cost and daily limit. Optional guidance supplements the
   built-in system prompt. Store no secrets in guidance. Published revisions
   retain the full configuration and author. The built-in prompt follows the
   installed software version.
2. Review the effective destinations, fallback, disclosure and budget changes
   for each listed team. These include the reservation per attempt and the
   daily limits per profile and device. **Changed settings** lists every
   difference, including profiles that no team uses, prompt guidance and canary
   membership. The full configuration follows. Publish. In **Evaluation Lab**, compare saved profiles using up
   to ten synthetic lines such as `allow git status --short`. Exactly one
   space separates the verdict from the command. Further spaces belong to the
   command and to the case-set digest. Labels are
   independent expectations. Use **Check inputs locally** to see how many
   distinct inputs each profile would receive. If conflicting labels share
   one input, review the [limits of redaction](evaluation.md#when-redaction-hides-the-distinction).
   The preview runs inside the local console process. It sends no samples
   upstream. Select **Sample line** and **Inspect action data** to compare
   the exact action objects for the selected profiles. A full command
   profile shows the original input in the dialog. Protect screen shares
   and screenshots. This preview excludes the system prompt and transport
   metadata. Use matching console and server versions for accurate previews.
   The same check runs before the evaluation confirmation.
   No command runs. During evaluation the collector receives every
   complete sample. Before confirming, check each profile's hostname,
   region label and disclosure. A **FULL COMMAND** profile sends the entire
   sample upstream, even in evaluation. Evaluation uses the selected
   profile without live fallback. Inspect the explanations and rate them
   locally. Use **Export ratings and metrics** before refreshing. The JSON
   records model IDs, revision, effective language, disclosure, per-case
   outcomes, ratings, latency, cost and a SHA-256 digest of the ordered
   label and input pairs. It omits prompts, case commands and model text.
   Keep the file private. The digest can confirm guesses about the inputs.
   A partial run has `complete: false`. Compare missed denials, false
   alarms, regressions, latency and estimated spend before promotion.
3. Change a tested profile to **active**. Assign a team explicitly, set its
   limit and choose an override or inherit the organization default.
   Unassigned teams remain off. An empty source restriction permits all
   registered sources. A nonempty list also constrains fallback and canary.
   For a trial, select an active candidate and specific device IDs. Publish
   again. Promote manually by selecting the candidate as the team profile
   and clearing the canary. To roll back, inspect a prior revision, restore
   it as a draft and publish a new revision. Concurrent stale edits fail.
4. Set the limits in **AI & Models**. One USD equals 1,000,000 micros. Set conservative
   per-attempt estimates at or above the source minimum. Every attempt,
   including retries, failures and live fallback, reserves the configured
   amount before inference. Zero daily limits stop spending. UTC totals
   span revisions. Evaluation uses organization and profile limits and
   counts toward the requesting admin's team, including its monthly
   allocation. Live attempts also check the team's daily limit. These counters measure reservations. Enforce actual
   billing limits with the provider.

## Connect a managed device

Add this request to a signed v3 team policy.

```toml
[judge]
profile = "ai"
share = "analysis"
```

Add the matching table to the trusted managed device configuration.
Use the collector DNS name and the device's own private token file.
For a private CA, also set `gateway_ca_file` to its absolute path. With mutual TLS
the judge uses the client certificate of `[managed.endpoint]` for the same host
and port.

```toml
[judge]
profile = "ai"
provider = "gateway"
host = "collector.example.invalid"
port = 443
model = "managed"
gateway_token_file = "/private/device-token"
explain = true
semantic_hints = true
timeout_ms = 15000
max_calls_per_day = 50
cost_per_call_micros = 500
max_cost_per_day_micros = 25000
allow_command = false
```

Here `model` names the route. An administrator can switch the underlying
model without changing the device. Keep the gateway cache disabled.
Regenerate host settings for the hook timeout. Use the device language
or match it explicitly. Only managed shell actions with analysis or
command disclosure are supported. Unmatched file and MCP actions use
the configured outage handling even with `required = true`. The client sends
no such action to the gateway. Transport failures and exhausted budgets use
the configured `judge_outage` handling for escalated unmatched actions.
Existing deterministic denials remain binding.

For full commands, follow the [three approval steps](judge.md#approve-full-commands-for-a-managed-judge)
using the same profile, provider, host, port and route in the signed
`[command_judge]` table. Also enable `allow_command` at each source and
command disclosure on the team assignment and profiles. A signed approval
trusts the gateway route and its administrators to select the downstream
provider. Restrict the registry accordingly. Full commands may contain
credentials or personal information. Keep request bodies out of reverse
proxy logs. A fallback must use the same disclosure and language.

## API

The console sends the catalog response's `registry_sha256` with each
evaluation, direct save and proposal. A mismatch returns HTTP 409 before
a reservation or publication. API clients should also send this field to
bind requests to the registry they inspected. It is optional for older
clients. Never treat the digest as authorization.

In direct mode the console reads and publishes `/v1/teams/{team}/models` with GET and PUT.
The team identifies the administrator's membership. PUT takes
`expected_generation` and the complete `config`. GET accepts an optional
`generation` for inspection. POST to the same path plus `/evaluate` with
`generation`, `profile`, `language` and a synthetic `command`. Devices use
`POST /v1/judge` with their current policy revision. The server checks team
assignment and selects the model. The catalog and daily usage tables store
configuration and counters, without sample commands or provider responses.

## Shadow comparisons

Use a shadow profile to measure how often two models disagree on live
analysis. Only the primary result reaches the hook. An evaluation profile
can receive live **analysis** when explicitly selected for shadow use.
The command itself is never eligible for this path.

1. Choose a separate evaluation profile with analysis disclosure, no
   retries, no fallback and a compatible language. Include its source in
   any source restrictions. Under **Team assignments**, select the shadow
   profile and reserve a daily amount for it. Publish the revision.
2. In the signed v3 team policy, set `shadow = true` next to
   `share = "analysis"` under `[judge]`. Check the policy preview.
3. On consenting managed devices set `allow_shadow = true` in the
   gateway judge table. Both flags default to false.
4. Use independently labeled cases in Evaluation Lab to compare models.
   The gateway keeps live verdict pairs and attempt counts internal.
   A single person's actions could otherwise be inferred from changes
   in these counters.

Allocations reduce the amount available to live requests and evaluations
within the organization cap and to live requests within the team cap.
For example, reserving $2 out of a $10 team budget leaves at most $8 for
ordinary live traffic. Profile limits still apply. Reservations reset at
UTC midnight. Removing an allocation stops new comparisons. Already
charged attempts remain counted against the hard caps.

The API schedules a comparison after sending a valid primary response.
It rechecks enrollment, policy, source restrictions and catalog revision.
At most two shadow requests run per API process. Overload, changes of
revision, expired budgets or shutdown can drop comparisons. They are
best effort and can be biased toward fast, successful primary calls.
No durable action queue or per-device comparison history is created.

## Evaluate a local model

The optional `llama_cpp` source supports a local llama.cpp server with
OpenAI-compatible structured output. Specify its model alias exactly.
For example, add the following source to an operator registry.

```toml
[sources.cpu]
kind = "llama_cpp"
origin = "http://127.0.0.1:8080"
region = "local"
models = ["qwen"]
minimum_micros = 1
```

The standard prompt remains the default. The shorter `compact-v1`
template is experimental and accepts only analysis-only evaluation
profiles. It cannot serve primary or fallback decisions. Shadow use
requires the usual opt-ins. The input classification can be wrong even
if the model returns valid JSON.

The evaluation API measures charged failures. Its assessment may carry
`timeout`, `invalid_assessment`, `error` or `budget` without a verdict.
Transport errors and malformed provider responses can both produce
`error`. The console keeps these cases in the denominator. Budget
exhaustion before the first reservation still returns HTTP 429. A
correct verdict can lack usable prose. Review the text independently.
Ratings and costs per helpful rating describe only this sample.

With a local llama.cpp server, Docker Compose, the PostgreSQL test image
and the development environment, run the fixed synthetic trial from
the repository root. It uses a disposable collector. No live policy is
changed and no sample command is executed.

```sh
python -m scripts.gateway_trial --port 8080 --model qwen --template compact-v1 --language de
```

Repeat with `--template standard` for comparison. Save the JSON with the
software commit, model file digest, server build and hardware details.
The script keeps labels, verdicts and timings. It omits generated prose.
Use Evaluation Lab for a human reading test.

To compare two templates offline, use the same local server build, model,
language and sampling settings for both trials. Save the two reports to
different private files. From the development checkout run the following.

```sh
python -m scripts.compare_gateway standard.json compact.json > comparison.html
```

The German report checks corpus and label digests, rejects duplicate or
missing cases and recomputes the totals from individual records. It
compares template names and checks other profile settings for equality.
A matching model alias cannot establish that the same weights were
loaded. The input reports are unsigned. Keep them with their provenance.

## Score a downloaded comparison offline

A correct risk label can come with an unhelpful explanation. Set limits
for both before running the comparison. The following example matches the
three synthetic lines in Evaluation Lab. Use the managed or server extra.

1. Copy [criteria](../examples/model-assessment.toml) and the [ordered
   cases](../examples/model-samples.toml). Record the planned organization,
   catalog revision, profile names and effective language. Omit `baseline`
   for a single profile. Use the same effective language for both profiles.
   Review the thresholds and commit the files to your own review process.
2. Enter each case as its expected verdict, a space and its exact command.
   Include at least one allow, review and deny. Keep the same order and
   whitespace. Run the saved profiles. Read and rate each explanation
   independently. Choose **Export ratings and metrics**.
3. Check the downloaded JSON locally. This command requires no database,
   service credentials, model calls or command execution.

```sh
gjallarhorn control model-assess \
  --report gjallarhorn-evaluation-2.json \
  --criteria examples/model-assessment.toml \
  --cases examples/model-samples.toml
```

Exit 0 means the configured checks passed. Exit 1 with a JSON report means
at least one failed. Exit 1 with only stderr means the inputs could not be
scored. Partial runs, repeated measurements, inconsistent outcomes and
unexpected case digests are rejected. The output includes input digests
and one-based conflicting case numbers. It omits command and model text.

- Each threshold applies to the candidate. A regression means the baseline
  matched the expected label and the candidate did not. Timeouts and
  uncertain answers count as mismatches. Missing a required denial also
  counts as a missed denial. The text of an uncertain answer can still be rated.
- Only a human rating of **Helpful** counts toward `min_helpful`. Unrated or
  absent explanations earn no credit. `max_incorrect` counts explicit
  **Incorrect** ratings.
- The latency limit applies to the slowest reported evaluation, in
  milliseconds. The reservation limit covers all candidate cases together,
  in millionths of a US dollar. Actual billing can differ.
- Conflicting expected verdicts for identical candidate inputs fail the
  check. Run the matching console and evaluator versions.

The JSON export is unsigned. A matching digest helps identify the inputs
but cannot prove who ran or rated them. Protect the original files and
review them independently. A passing result never changes a profile or
authorizes deployment. Ten cases or fewer are a smoke test. Use larger
independent trials before drawing conclusions about accuracy.

## Worker capacity

Each API process admits four simultaneous live or evaluation requests and
two separate shadow requests. Saturation returns HTTP 503 for foreground
work before charging another attempt. Each provider exchange runs in a
short-lived Python subprocess. Its timeout includes worker startup and
response reads. Install the server package in the serving interpreter
and allow child processes in the runtime. Allow for worker memory in the
container limits. Provider workers run under the API service account.
Teams on one shared process compete for these places. A busy team can
cause HTTP 503 for another. Run one process or service pair per team where
that matters.

## Live failover

Allow 1,000 to 15,000 ms for managed requests. Upgrade shorter client
timeouts before rollout. Each gateway process admits one live request per
organization, team and device at a time. An overlapping request receives
HTTP 503. On this route HTTP 429 always means an exhausted budget. This
concurrency limit is local to each process. Team and
organization spending limits still apply across replicas.

A timeout caused by a shorter client window can trigger a retry for this
request. It counts against shared primary health only when the client
allowed at least 10,000 ms or the primary received its configured timeout.
At 10,000 ms the primary has about 4.2 seconds. Two consecutive misses
then move the whole team to the fallback for `fallback_requests` requests,
including clients with longer limits. Below 10,000 ms a missed answer only
triggers the retry for that request, so one device with an extreme limit
cannot switch the team. To count timeouts there as well, set the primary's
`timeout_ms` below 42 percent of the client limit. Provider errors always
count.
A reservation that expires before commit is rolled back. Committed attempts
remain charged even if the caller disconnects. If a catalog change or a busy
database prevents an evaluation retry, Evaluation Lab keeps the original generation, failure,
latency and charge. A stale initial request still returns HTTP 409.

A failed live exchange immediately switches to the approved fallback, if
configured. The next request tries the primary again. After two consecutive
primary failures the next `fallback_requests` live requests use the fallback
directly (default 5, range 0–1000). Requests that the fallback budget refuses
count as well. A successful primary exchange resets the
failure count. Valid uncertain assessments remain subject to human review.
Retries apply to evaluations only. With no fallback or both providers down,
the hook uses its configured failure behavior. Each attempt still requires
budget and disclosure authorization. With a fallback the first attempt can
use at most half the remaining gateway window. Managed clients send their
configured time limit. The gateway reserves 15% for client and network
overhead and caps provider processing at 12 seconds. The hook enforces
its own deadline independently. A slow network or database can still
prevent an answer from arriving in time. Upgrade the gateway first.

With a live fallback configured the service logs each reserved selection
as `primary`, `retry` or `window` under `gjallarhorn.routing`. Records
contain team, catalog generation and profile identifiers. Commands, user
IDs, tokens and provider responses stay out of these records.

Schema 21 shares counters across replicas by organization, team, catalog
generation and primary profile.
Requests already in flight may finish while another replica changes routes.

### Require the configured judge on unmatched actions

In a signed version 3 team policy, set `required = true` alongside
`escalate = true` in `[judge]`. An unmatched action then blocks with
`judge_required` if the device has no matching profile, disables the
integration or lacks permission to disclose the requested input. This also
blocks in observation mode. It never grants permission to share a command.
Explicit local decisions keep their usual behavior.

A configured provider that times out or runs out of budget follows the
[guardrail policy](judge.md#escalate-unknown-actions). Set the top-level v3 field
`judge_outage = "block"` to require a usable result on unmatched actions.
Without the field, `"elevated"` applies and an exception needs two steps.
Choose `"review"` for a single step. This flag cannot prove that a compromised client really contacted
a provider. Leave it unset for optional advice. Deploy compatible clients
before publishing the new field.

## Monthly limits and forecast

Monthly budgeting is optional. In **AI & Models** set the organization's
monthly USD limit and a monthly allocation for each assigned team.
Leave every monthly field empty for daily controls alone. Zero explicitly
stops paid attempts. API clients use integer `monthly_micros` values
(one USD equals one million units). Allocations may total less than the
organization limit. The balance forms the reserve.

The console shows the current and projected month-end warning bands
for each allocation. The API returns `warning` and `projected_warning`
as the highest threshold reached (80, 95 or 100). Zero means below 80%.
A zero limit always displays 100% because paid attempts are disabled.
The forecast extrapolates reservations through the partial UTC day and
can underestimate demand early in the day. The gateway uses exact
reservations for enforcement. The model endpoint omits spending, remaining
reserve, retry counters, usage and live comparisons, including when
viewing older configurations. Operators can still see configured limits.
A threshold crossing can reveal activity. Use provider billing for invoices.

Every live, fallback, evaluation and comparison reservation counts toward
the month's team and organization ceilings across catalog revisions.
An unassigned team cannot run paid evaluations with monthly limits active.
Daily organization, team and profile limits continue to apply. Exhaustion
uses the existing budget failure path. The model cannot change those limits.

### Delegate a release from the monthly reserve

The existing approval system can grant a team more headroom. It retains
the approval record and authenticates the approver. Generate a dedicated
random secret per team (32 random bytes encoded as hex). Store the secret
in the workflow's secret manager. Put the lowercase SHA-256 digest of the
exact ASCII bearer string without a newline in the deployment registry.

```toml
[budget_delegates]
A = "<64 lowercase hex characters>"
```

Restart all API replicas after provisioning or rotating the credential.
The workflow sends the secret as a Bearer credential over HTTPS to
`POST /v1/teams/A/budget-grants`. Only send the approved amount, the
current UTC month, the approved catalog generation and an opaque unique
ticket identifier. For example, an additional USD 5 would look like this.

```json
{"ticket":"REQ-12","generation":7,"month":"2026-12","amount_micros":5000000}
```

A successful call returns the grant with HTTP 200. Retrying the identical
request while current is safe. A conflicting ticket, stale month or
revision, or insufficient unallocated funds returns 409. A new catalog
or month ends the grant. Previous spending still counts for its month,
even if a team is removed or its allocation lowered. Daily limits remain
binding. The workflow token alone grants no read or configuration access.
Anyone holding it can release the entire available reserve to that team.
Use a dedicated workflow with restricted access and never reuse an API
credential. Omit both mappings to disable delegation.

Alternatively map a team to an existing group in the server's trusted
**federation.toml**. Keep the model registry and issuer in the same organization.

```toml
[budget_groups]
A = "/finance/alpha"
```

The same endpoint accepts a verified access token with the dedicated
`gjallarhorn:budget` scope and a signed `groups` array containing that exact
string. Configure the issuer to populate groups from managed membership and
to restrict the scope to the intended client. Never trust a user-editable
claim. Do not mix it with read, admin, policy or responder scopes. The
group grants no other API rights. Removal takes effect as issued tokens
expire (maximum 15 minutes). Each member can allocate the remaining reserve
to the mapped team. Use the external workflow instead for multistep approvals.

For a browser approval, install the same public federation settings
including the applicable group mapping on the approver's workstation.
Save the approved JSON request above in a private directory. Use the
current month and generation and a fresh token file.

```sh
gjallarhorn control login --federation "$state/federation.toml" --scope budget --team A --output "$state/budget.token"
gjallarhorn control budget-grant --team A --url "$api" --token-file "$state/budget.token" --request "$state/approval.json"
```

Add the appropriate CA option to each command for private issuers or
services. The requested team is checked at login. The server independently
checks the target team against signed membership on each grant. A token
can cover other teams mapped to groups that the caller belongs to.

Either caller can specify an earlier UTC deadline as `expires_at`, for example
`"2026-12-20T13:00:00Z"` within December 2026. A deadline must be in the
future within the current UTC month. Spending above the allocation uses the grant
that expires next first. Expiry releases only the unused part of that grant and leaves
the others unchanged. For example, a team allocated 20 has a grant of 30 until noon and
one of 10 without a deadline. If it has spent 50 by noon, it can still spend the 10.

Grants issued before the migration to schema 40 are used before all newer ones, and
the one that expires last is used first. This keeps their earlier limit. If both grants
in the example are that old, the team can spend nothing more after noon.

Each new grant adds its amount above the greater of the team's current
ceiling and its spending so far. For example, a team allocated 20 that has
spent 50 under an expired grant can spend up to 60 after a new grant of 10.
The organization limit always applies.
Retries must match the delegate and deadline. An expired ticket cannot be
extended or reused.

Treat generated explanations as untrusted text. Display filtering can catch
some links, controls and verbatim commands. It cannot establish accuracy,
remove all sensitive fragments or prevent persuasive wording. Read the
original action and signed policy independently. Keep raw command disclosure
disabled for destinations that cannot process the complete input.

### Optional daily spending ceiling per device

Set **Daily limit per device (USD)** on a team assignment in the model
console, or set `device_daily_micros` in the same assignment. Leave it
unset to disable per-device accounting. Zero stops new device reservations.
For example, 250000 permits up to USD 0.25 per enrolled device per UTC day
within the existing team, profile and organization budgets.

All API replicas reserve before calling a provider. Live, fallback and
shadow calls count, including failed attempts. Operator evaluations remain
in the evaluation budget. Updating a catalog or rotating a token for the
same device leaves today's counter intact. A replacement enrollment has
its own counter. Earlier calls made with the feature disabled are not
backfilled. A refusal returns HTTP 429 and the configured judge outage
policy applies. Set that policy before introducing low limits.
