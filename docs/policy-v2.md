# Structured policies and local advice

The default configuration stays offline. A v2 policy can describe five
action kinds. Claude Code supports foreground Bash and optional
[file and MCP handlers](action-contract.md#file-and-mcp-tools).
Other integrations, including HTTP, must call `check`, interpret its
response and enforce the decision against the same immutable input.

## Try a decision

Use the [sample rules](../examples/actions.toml) and
[labeled actions](../examples/action-cases.toml) in a disposable checkout.

```sh
printf '%s\n' '{"kind":"file.read","path":"/workspace/README.md"}' |
  .venv/bin/gjallarhorn check --config "$PWD/examples/actions-local.toml"
.venv/bin/gjallarhorn compare --current examples/team-a.toml \
  --candidate examples/actions.toml --cases examples/action-cases.toml \
  --require-allow-coverage
```

`check` reads one UTF-8 JSON object up to 1 MiB and writes one decision
containing `request_id`, `kind`, `verdict`, `reason`, `rule_id` and `response`.
It appends a local audit record. It performs no proposed action. Inspect
`response` and treat missing, malformed or inconsistent output as a block.

| Response | Exit | Host behavior |
| --- | --- | --- |
| `block` | 2 | Stop this action. |
| `continue` | 0 | Run the host's normal permission checks. In observation mode even errors continue. |
| `approve` | 0 | Explicit approval in delegation mode only. Keep delegation confined to isolated tests. |

## Matching

Keep existing unversioned policies for exact strings. To opt in, set
`version = 2` at the top of a new policy revision. Rules still need unique
IDs and an `effect` of `allow` or `deny`. Use one of these forms per rule.

```toml
version = 2
revision = "example-2"

[[rules]]
id = "status"
effect = "allow"
argv = ["git", "status", "--short"]
cwd = "/workspace"

[[rules]]
id = "inspect"
effect = "allow"
steps = [["pwd"], ["git", "status"]]
operators = ["&&"]

[[rules]]
id = "read"
effect = "allow"
action = { kind = "file.read", path = "/workspace/README.md" }
```

Shell input has `kind = "shell.exec"`, `command` and optional `cwd`. Hosts
must supply a trustworthy current directory. For Claude Code it comes
from the top-level `cwd`. Missing `cwd` cannot satisfy a scoped allow.
In version 2 only single-step allows may specify a directory. Version 3
also supports [scoped command chains](guardrails.md#scope-a-frequent-operation). An unscoped allow still
applies everywhere, so remove broad rules when introducing a restriction.

- One to eight steps, up to 64 words per step and 4096 characters total.
  Literal words use ASCII letters, digits and `_./:@+,=-`. The program
  word excludes assignments and shell control keywords. Spaces and tabs
  between words are equivalent. Leading and trailing spaces and tabs are
  ignored. Quotes, expansion, escaping, redirection, comments, newlines
  and unsupported syntax produce an `unclassified` review. It follows the
  same path as an unmatched action, including the judge. Recognized
  denials still apply and no allow can match. Input over 4096 characters
  is denied. Organizations and teams can [block unclassified commands](guardrails.md#exceptional-review-of-incomplete-and-over-limit-commands) instead.
- Use `&&`, `||`, `|` or `;` between steps. Every argument, position, step
  and operator of an allow must match. Individual allows never compose.
  A denial wins for any matching contiguous sequence, including a single
  step. This is a lexical comparison. Branch reachability is irrelevant.
- Organization denials win over team denials. Within each layer the
  longest matching denial wins, then the leftmost, then the first
  declaration. A scoped allow takes precedence over an unscoped allow.
  The last identical allow wins. An unmatched action requires review.
- When the team or organization uses v2 or v3, structured shell checks
  also apply to personal restrictions, including v1 denial files.
  Legacy denials also cover recognized spacing variants and fragments.
  Legacy allows still require exact spelling. An unsupported shell string
  cannot receive an allow. With both layers at v1
  the original whole-string decisions apply.
- No shell is started for parsing. The caller still controls executable
  lookup, aliases, environment and the files on disk. A matching command
  can have different effects in different workspaces.

Non-shell rules and labeled cases use `action = { ... }` with the same
fields as the JSON adapter. All fields are matched exactly. Unknown fields
and duplicate JSON keys are errors.

| Kind | Required fields besides `kind` | Boundary |
| --- | --- | --- |
| `file.read` | `path` | Literal absolute path |
| `file.write` | `path`, `sha256` | Lowercase digest of the proposed bytes |
| `http.request` | `method`, `url` | GET or HEAD with a literal HTTPS URL, lowercase ASCII host and simple path. No credentials, port, query or fragment. |
| `mcp.call` | `server`, `tool`, `arguments` | Two identifiers and an object. Key order is ignored. Array order and value types matter. No floating point. TOML cannot represent null. |

Paths exclude empty, dot and parent components. The checker cannot
establish filesystem identity, inspect file content, bind a connection
to a destination or verify an MCP server. The integration must compute
the digest, prevent changes after assessment, check redirects separately
and reject unmodeled execution options. These checks do not intercept
arbitrary filesystem, HTTP or tool activity on the machine.

## Optional advisory judge

By default only a deterministic `review` requests advice. A recommendation,
including `allow`, leaves the original verdict and host response intact by default.
Version 3 teams in guard or enforce ask for [two confirmations](guardrails.md#escalate-unknown-actions) after a high-risk rating or without a reliable one.
Without a [reviewer](guardrails.md), enforcement and delegation block a review. Observation continues.
The Kiro replay, policy comparison and rollout preview never call a judge.

The following examples use a local judge. Managed installations can also
select the [organization model gateway](model-gateway.md).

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
[matching organization approval](guardrails.md#approve-full-commands-for-a-managed-judge). Without either side there is no call. A profile
mismatch or refused disclosure records `disabled`. Teams cannot set a URL,
model name, port, timeout or spending limit on the device.

- `shape` sends the action kind and, for recognized shell input, word
  counts and operators. It cannot convey most command semantics.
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
  contain secrets. Other kinds send just the kind. The adapter omits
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
  No model explanation or raw reply is stored.
- Set optional local `cache_seconds` (0–86400) and `breaker_seconds`
  (0–3600) in the device judge table. Both default to zero. A private
  `.advice` sidecar stores up to 128 hashed keys and verdicts. Identical
  actions under the same team and baseline revisions, profile and model
  job can return `cached`. Treat the hashes as sensitive. Three consecutive
  provider errors or timeouts activate `circuit_open`. Inspect counters
  with `gjallarhorn judge-stats --config /absolute/config.toml`. No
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

## Rollout and evidence

Upgrade the service, operator tools and clients before enabling v2.
Older clients reject the new syntax and may keep a previous valid cache
until expiry. Check rollout reports. Use `compare` or `control plan` with
typed cases and inspect the `judge` change separately. The preview checks
the rule actions in both revisions plus the labeled inputs. Supply a
canonical case for each new allow, including v1 to v2 shell migrations.
Add negative cases for extra arguments, different directories and chains.
Coverage cannot enumerate all possible inputs. A receipt can establish
that the reported rule could win for a representative input. It cannot
reconstruct the actual action.

See [action tests](../tests/test_actions.py), [loopback fixtures](../tests/test_judge.py)
and [managed checks](../tests/managed/test_actions.py). The provider tests
use synthetic responses. Model quality and compatibility with a particular
installed model remain unmeasured.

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
outside 8–360 characters, HTTP links, backticks and verbatim copies of
commands at least eight characters long. These checks cannot guarantee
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
