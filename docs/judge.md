# Have a model explain actions

A judge is a language model that explains an action no rule covers and rates
its risk. It never grants permission. For a ready-made setup on one machine
use [have commands explained](install.md#have-commands-explained).

## Configure a local judge

By default only a deterministic `review` requests advice. A recommendation,
including `allow`, leaves the original verdict and host response intact by default.
Version 3 teams in guard or enforce ask for [two confirmations](#escalate-unknown-actions) after a high-risk rating or without a reliable one.
Without a [reviewer](guardrails.md), enforcement and delegation block a review. Observation continues.
The Kiro replay, policy comparison and rollout preview never call a judge.

The following examples use a local judge. Managed installations can also
select the [organization model gateway](model-gateway.md). To pick a model see
[choose a local model](#choose-a-local-model).

Add a team request to a v2 policy. A managed device verifies this as part
of the signed assignment. Organization baselines cannot request advice.

```toml
[judge]
profile = "local-review"
share = "shape"
```

Separately add a matching profile to the trusted device config only after
reviewing the local service and its own logging, forwarding and retention.
Use a private state directory. This example assumes a compatible service
already running on the device.

```toml
[judge]
profile = "local-review"
provider = "openai_chat"
model = "local-model"
port = 8080
timeout_ms = 1200
max_calls_per_day = 50
cost_per_call_micros = 100
max_cost_per_day_micros = 3000
allow_command = false
```

Both tables are optional. Managed command requests also require a
[matching organization approval](#approve-full-commands-for-a-managed-judge). Without either side there is no call. A profile
mismatch or refused disclosure records `disabled`. Teams cannot set a URL,
model name, port, timeout or spending limit on the device.

- `shape` sends the action kind and, for recognized shell input, word
  counts and operators. It supports verdicts only. Plain-language explanations
  require `analysis` or `command` sharing.
- `analysis` shares a bounded tree of command slots, operators and
  [fixed categories](../src/gjallarhorn/catalog.py). It sends no argument
  values. Non-shell inputs send kind and categories. Unsupported Bash
  syntax gets partial hints or an unknown node. Hints cannot grant access.
  The response must also select an input category and give an integer
  `confidence` from 0 to 100. Below 70 the result is `uncertain`. The
  model score is uncalibrated. The local catalog supplies fallback text
  when model explanations are disabled or unusable.
- `share = "command"` requires local `allow_command = true` and sends
  the complete shell string up to 4096 UTF-8 bytes. That string can
  contain secrets. PowerShell keeps its original spelling while categories,
  structure and hints use the normalized reading. Other kinds send just the
  kind and receive only a verdict and risk rating. The adapter omits
  separate cwd, identifiers, conversation, descriptions and tool payloads.
- For direct local profiles a short-lived worker sends one POST to `127.0.0.1`. `openai_chat` uses
  `/v1/chat/completions` and `ollama_chat` uses `/api/chat`. No redirects,
  proxy settings, credentials or retry. A local service could itself
  contact external systems. The worker timeout includes Python startup
  and is capped at two seconds by default. Local disk work is outside this limit.
- Responses must complete normally, fit in 64 KiB and contain a single
  JSON recommendation such as `{"verdict":"review","risk":"medium"}`.
  The only pairs are `allow/low`, `review/medium` and `deny/high`.
  Audit records contain an optional `advice` with a status of `ok` plus
  the validated pair, or just `disabled`, `budget`, `timeout` or `error`.
  They contain no model explanation or raw reply. Only an optional
  [sealed decision record](decision-evidence.md) keeps the displayed text.
- Set optional local `cache_seconds` (0–86400) and `breaker_seconds`
  (0–3600) in the device judge table. Both default to zero. A private
  `.advice` sidecar stores up to 128 hashed keys and verdicts. Identical
  actions under the same team and baseline revisions, profile and model
  job can return `cached`. Treat the hashes as sensitive. Three consecutive
  provider errors or timeouts activate `circuit_open`. Another provider, host, port or
  model starts with a new count. A missing gateway token or a damaged budget file on the
  device does not count. A valid uncertain answer
  resets the failure count and stays out of the cache. Inspect counters
  with `gjallarhorn judge-stats --config /absolute/config.toml`. If both settings
  are off, the next model request removes this file with its counters. No
  cached result can replace policy evaluation, audit or a fresh confirmation.
- The private `.budget` file beside the audit log reserves a call and a
  fixed estimated cost in millionths of a US dollar before sending.
  Limits apply per audit path per UTC day across worker processes. This
  example permits 30 attempts including failures. A private `.budget.lock`
  serializes reservations. Workers replace the ledger atomically before
  each call. Upgrade all workers together. An existing empty or damaged
  ledger still disables advice. Restore trusted accounting or wait until
  the next UTC day before archiving the damaged file with workers stopped.
  The lock is released before calling the advisory process. Lock contention,
  damaged state or a backwards date prevent calls. The estimate cannot
  enforce provider billing. Deleting state or using another audit path
  resets the accounting boundary.

## Escalate unknown actions

Add this table to a version 3 team policy with a new
revision and configure the [device profile](#configure-a-local-judge).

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
an [exception setting](guardrails.md#exceptional-review-of-incomplete-and-over-limit-commands) blocks them.

Explicit rules retain their existing behavior. The model cannot release
an action or override an organization veto. Rollout simulation uses the
configured outage decision without contacting a model. Test with your selected
model before rollout. The collector checks routing against the historical
policy and validates signed answers. It cannot independently establish
what the device sent to the model or whether the model was correct.

## Plain-language explanations

Choose a matching profile in the team policy and the device configuration.
The policy selects the input. This example keeps literal values private.

```toml
[judge]
profile = "local-review"
share = "analysis"
```

Set `language = "de"` or `"en"` at the top level of the device file.
In the existing device judge table above, replace the timeout and add
the two explanation options.

```toml
timeout_ms = 10000
explain = true
explain_denials = true
```

The second switch also sends denied attempts to the configured model,
including organization and personal denials outside observation. Both
options default to false. Regenerate hook settings after increasing the
timeout. Explanation mode accepts up to 15 seconds and requests at most
512 generated tokens. Try a local model with synthetic data first.

With `analysis`, the model sees action categories and redacted structure.
It cannot know a hidden target or argument. To explain exact shell
arguments choose `share = "command"` and explicitly enable
`allow_command = true` on the device. That sends the entire command,
potentially including secrets, to the loopback service. The host can
forward model text. For detailed advisory explanations, prefer `command`
only when the organization approves the exact endpoint for raw shell
input and the device allows it. Check forwarding and retention settings.
Using the same model name in the host does not establish those conditions.
No automatic secret removal takes place in this mode. On managed devices
sharing the command requires a signed organization approval. Keep `shape` for
the older verdict-only protocol.

For pending reviews the explanation request omits the policy verdict.
The prompt asks for an independent assessment of the most consequential
step. It distinguishes routine inspection, changes that need context,
and concrete threats of hard-to-reverse loss. Confidence refers to the
classification, so a model can be confident that a review is needed.
A denial still includes `policy: deny`. A model cannot authorize execution.

The model returns the analysis verdict, risk, category and confidence,
plus five short strings named `effect`, `danger`, `recovery`, `reason`
and `alternative`. The client renders the recommendation separately
from the policy result. An explanation for a denial requires deny/high.
Model prose can be mistaken or misleading. Review the original action.
The client validates risk and explanation separately from one response.
Missing or unusable text falls back to the catalog and rule guidance.
A valid high-risk verdict still escalates when its prose is unusable.
The client rejects duplicate fields of prose, nonprintable text, values
outside 8–360 characters, HTTP links and, with `share = "command"`,
verbatim copies of commands at least eight characters long. It removes backticks and keeps the text. These checks cannot guarantee
accuracy, plain language or removal of sensitive fragments. An invalid
risk pair leaves the assessment unavailable. The person sees the model's own
confidence as a percentage. Below 70 the assessment counts as `uncertain`. Its
text stays visible and never recommends proceeding. The budget and circuit breaker still apply.
Explanation mode bypasses the verdict cache. Prose is shown locally
and omitted from receipts. Pending reviews use `advice`. A fixed policy
denial can carry the separate `denial_explanation` status when denial
explanations are enabled. Upgrade collectors first. Older collectors
reject unknown receipt fields.

- `available` means locally validated text was available. It cannot
  establish that a person read it or that the explanation was correct.
- `no_text` means the risk assessment passed but the prose was absent
  or failed validation.
- `disabled`, `budget`, `timeout`, `error`, `circuit_open` and `uncertain`
  distinguish unavailable explanations. Some require no provider call.

The field is absent on older receipts, in observation, on replays and
when the device does not request denial explanations. The team overview
counts requests and available text for the previous UTC day. An attempt to explain
a denial cannot change its verdict or count as a model escalation.

### Local response and context options

These optional **device** settings belong under the existing `[judge]`
table. Both default to false.

```toml
structured_output = true
semantic_hints = true
```

With `structured_output`, the worker requests a JSON schema via
`response_format.json_schema` for OpenAI-compatible servers or `format`
for Ollama-compatible servers. An incompatible endpoint can reject this
request. The client always validates the returned object and the
verdict/risk pair. A valid schema cannot guarantee a correct explanation.

With `semantic_hints` and team disclosure `analysis`, or for shell commands
with `command` and explanations enabled, the local model can
also see selected Git operations (including a current branch query),
version queries, directory listings, compact output, one versus multiple
history steps, known option names, environment markers and script-name
categories. In explanation mode it receives a fixed catalog description
in the requested language. This reveals more about the action. Review the
[finite vocabulary](../src/gjallarhorn/hints.py) before enabling it.
A production marker is a naming hint. Gjallarhorn does not read a script,
inspect a cluster or verify the actual target. No names, arbitrary
argument values, source text or paths are added to the payload by these
hints. They are excluded from audit events.

## Approve full commands for a managed judge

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

3. In the [trusted device profile](#configure-a-local-judge)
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

## Choose a local model

Two things decide whether a local model is usable, its answer time and its
judgment. The device waits at most 15 seconds, including startup of the worker.
In guard and enforce a late answer means two confirmations.

- Load the model before you start working and keep it loaded. The first
  request otherwise includes loading time.
- Try your own typical commands with `gjallarhorn check` and look at `advice`
  and the time. Small models are fast and often wrong.
- Treat the percentage with care. The models we tried reported 90 to 100 for
  every answer, including poor ones. The threshold of 70 rarely applies then.
- Gjallarhorn turns off the reasoning phase of Ollama models, because it can
  use up the whole answer limit.

See our [measurements on a Mac mini](evaluation.md#two-gemma-models-on-a-mac-mini)
and the [earlier trial on a CPU](evaluation.md#development-trial-on-a-cpu).
