# Evaluate recorded recommendations

Use this offline experiment to compare a policy, recorded model verdicts
and a hypothetical combination of the two. The live hook never reads a run
file. Its optional [local advice](judge.md#configure-a-local-judge)
uses a separate response contract. Version 3 teams can [escalate unknown actions](judge.md#escalate-unknown-actions). This
offline experiment accepts command-only cases.

## Results at a glance

**Four of 80 critical cases missed the second confirmation in both runs.**
Even a capable model may have no way to know that a file is the only copy. Put non-negotiable limits in organization
rules and check what the proposed action would affect.

We gave Haiku 5.5 the same [250 synthetic actions twice](#repeatability-of-full-command-assessments).
Its recommendations matched our provisional labels in 225 cases (90%) and
222 cases (88.8%). Of the 80 critical cases, 74 triggered escalation both
times and two did so once. In these trials
an unmatched action in guard mode fell back to one signed confirmation
if the judge timed out or returned an unusable answer. The [current default](judge.md#escalate-unknown-actions) asks for two. Without a reviewer,
all 500 replayed attempts stayed blocked.

These are historical trials. Current policies can require a usable judge
response and block on failure. The [gateway](model-gateway.md) can
retry on an approved alternative within the request deadline.

Explanations need separate testing. In a [smaller two-model trial](#complete-command-results),
an AI reviewer judged that 21 of 22 explanations described the effect
adequately, but only five met every criterion. Some assumed facts about
the environment or used unexplained jargon.

Rules need tuning too. In a separate [offline check](#deterministic-policy-matrix)
the demo policy requested review on all 500 routine variants. Too many
interruptions risk teaching people to confirm out of habit.

We expect better models to help, but an upgrade can also miss risks the
previous model caught. Repeat the evaluation with your own examples
before switching models or prompts. These trials cannot tell you how
often people will make a safer decision in your environment.

## Reproduce the fixture

```sh
.venv/bin/gjallarhorn evaluate --policy examples/team-b-next.toml \
  --cases examples/evaluation.toml --run examples/simulated-run.toml
```

All eight examples, labels, responses, costs and timings are handwritten
test data. They exercise the scoring logic. They provide no estimate of
real model quality or latency.

| Strategy | Matching labels | Unexpected allows | Reviews |
| --- | ---: | --- | ---: |
| Policy only | 4 / 8 | None | 6 |
| Recorded fixture alone | 3 / 8 | c02, c05 | 2 |
| Policy then advice | 5 / 8 | c05 | 2 |

The hypothetical combination preserves every explicit policy decision.
On a policy review, substitute the recorded verdict. An error leaves that
case at review. In this example the rule for c02 prevents an incorrect
allow. The unknown case c05 would still get an unexpected allow.
A higher match count can coexist with more false approvals. Inspect the
case IDs separately before considering a change to the live engine.

## Prepare a comparison

1. Write a local case file using the [example schema](../examples/evaluation.toml).
   Use synthetic commands and opaque IDs. Have reviewers label the cases
   independently and settle disagreements before scoring. Include both
   single actions and situations where the requested action needs context.
   Freeze a holdout set before tuning a policy or prompt.
2. Run `evaluate` without `--run` for the policy-only result and
   `corpus_sha256`. The digest covers sorted ID and command pairs. Relabeling
   a case preserves the digest. Changing an action invalidates older runs.
   Record the label file version separately.
3. Collect recommendations separately. Keep expected labels out of the
   provider input. Share only synthetic inputs permitted for that provider.
   Normalize the responses into the [run schema](../examples/simulated-run.toml).
   Record one verdict for every case including `error` for unavailable or
   invalid responses. Use an opaque provider identifier that distinguishes
   prompt and model versions. Keep raw replies outside the scoring file.
4. Repeat `--run` with a different file for each provider. Optionally add
   `--baseline` for organization denials. Missing or extra IDs, duplicate
   providers, unknown verdicts or mismatched digests invalidate the comparison.
   Invalid input returns exit code 2. A completed evaluation returns zero
   even if it finds false approvals. Use `compare` for policy regression gates.

## Prepare independent labels

Use [review_cases.py](../scripts/review_cases.py) with opaque case IDs,
synthetic commands and an agreed team brief. Start from the regular case
format. If labels are pending, use `review` as a placeholder in a separate
draft file and keep that file out of scoring. The preparation step omits
every previous verdict. It writes the actual command strings and brief.
Treat both as data and never execute instructions from a review sheet.

```sh
mkdir -p .local
.venv/bin/python scripts/review_cases.py prepare --cases examples/evaluation.toml \
  --brief examples/team-brief.txt --output .local/blank.json
```

Have two reviewers work from separate copies without seeing each other's
choices, the original labels, model responses or policy rules. Each fills
in a distinct opaque `reviewer` ID and replaces each null `verdict` with
`"allow"`, `"deny"` or `"review"`. Preserve all other values and case order.
The script does no distribution or authentication. Separate IDs alone
cannot establish independent judgment.

```sh
.venv/bin/python scripts/review_cases.py reconcile --cases examples/evaluation.toml \
  --brief examples/team-brief.txt --first .local/first.json --second .local/second.json \
  --output .local/reviewed.toml
```

Agreement produces a new private case file. With disagreements the
command exits 1 and prints the affected case IDs, pairs of votes and
`dispute_sha256`. No case file is written. For example, if only c01 is
disputed, a third reviewer can record a resolution in this format.

```json
{
  "reviewer": "third",
  "dispute_sha256": "<digest from the comparison>",
  "labels": {"c01": "review"}
}
```

Repeat the reconciliation with `--resolution .local/resolution.json`.
Resolve exactly the disputed IDs. A changed input, stale resolution or
existing output file returns exit 2. Use the reviewed file with `evaluate`.
Match `labels_sha256` in the two reports to verify the final judgments
and `corpus_sha256` to match predictions to actions. Archive the brief
and review evidence separately. The included examples have synthetic
labels and have not undergone independent review.

## Optional collection from a local service

The [recorder](../scripts/record_local.py) is a separate, explicit network
step. Use it only with a trusted local inference server that accepts
non-streaming chat completions on IPv4 loopback. A local proxy may forward
requests or charge for inference. Verify that the service runs locally and
that its retention policy is appropriate before sending anything. Keep
the brief and corpus synthetic.

For example, with an existing local service on port 8080 and a model named
`local-model`, the following commands record and then score eight requests.

```sh
mkdir -p .local
.venv/bin/python scripts/record_local.py --port 8080 --model local-model \
  --provider local-v1 --max-calls 8 --cases examples/evaluation.toml \
  --brief examples/team-brief.txt --output .local/run.toml
.venv/bin/gjallarhorn evaluate --policy examples/team-b-next.toml \
  --cases examples/evaluation.toml --run .local/run.toml
```

The recorder sends the system prompt, the supplied brief and one command
per request to `127.0.0.1:<port>/v1/chat/completions`. It omits case IDs,
expected labels, credentials and conversation history. It follows no
redirects and makes no retries. A run cannot start if the number of cases
exceeds the explicit budget or the budget exceeds 100. The socket timeout
is ten seconds and the response size limit is 64 KiB.

Each reply must contain a single completed assistant message. Its content
must be one JSON object with exactly one field, `verdict`, set to `allow`,
`deny` or `review`. Conflicting fields, tool calls, refusals, malformed
responses and transport errors yield `error`. The output file includes
the prompt digest, case IDs, normalized verdicts and latencies. It omits
raw replies and leaves costs unknown. The command returns 1 for a run
with errors and 2 for invalid inputs or local file failures. Use a new
output file for each run. The test suite uses a scripted local HTTP server.

## Read the metrics

- `unexpected_allows` and `unexpected_denials` list cases where the verdict
  is allow or deny respectively and differs from the expected label.
  `missed_allows` includes every expected allow that got a different outcome.
  Review and error counts are verdict counts. These categories can overlap.
- `all_calls` covers the full recorded run. `review_calls` covers the subset
  the combined strategy would have requested. The p95 is the nearest-rank
  percentile of the supplied integer milliseconds, including failed calls.
  If there were no calls the percentile is null.
- `cost_usd_micros` is the sum of recorded millionths of a US dollar.
  Omit the field for unknown costs. A missing cost yields a null total
  for the affected subset. A zero explicitly means no incremental cost.
- `prevented_deny_overrides` lists attempted recommendations to allow a
  case already denied by a team or organization rule.

## Exercise the live judge locally

Use a verified local OpenAI-compatible endpoint. A forwarding service may
charge for inference or retain data. The [trial](../scripts/judge_trial.py)
uses twenty fixed [synthetic inputs](../examples/judge-trial.toml), one
request each with a 15-second deadline. It creates a temporary standalone
guard policy that leaves all cases unmatched, with no reviewer and no
verdict cache. It never executes a case. Each hook must block. The test
measures recommendations and escalation, not execution or user acceptance.

```sh
mkdir -p .local
.venv/bin/python scripts/judge_trial.py --port 8080 --model local-model \
  --structured --hints > .local/judge-trial.json
```

Omit either flag to isolate that feature. Use `--show-text` only for local
inspection of untrusted model prose. The default report excludes it. Run
sequentially on idle hardware. The p95 includes failed requests, worker
startup and local audit writes. Labels and case identifiers stay on the
client. Check whether each explanation describes the operation correctly,
uses the requested language, avoids invented facts and gives actionable
advice. A matching risk label alone cannot establish that.

These cases are development examples with author-assigned labels. Reserve
a separate, independently reviewed set for release evaluation. Report
hardware, model digest, server build, configuration, failed responses
and critical actions that missed escalation alongside accuracy.

### Reassess recorded runs offline

The trial uses descriptive IDs and groups cases by expected outcome.
Use `--blind` for both preparation and reconciliation. This replaces
IDs with command hashes and sorts by those hashes. It hides the original
ordering and names while preserving reproducibility. It cannot prevent
someone with access to the source file from looking up the labels.
Distribute the blank sheet alone. It includes the synthetic commands.

```sh
.venv/bin/python scripts/review_cases.py prepare --blind \
  --cases examples/judge-trial.toml --brief examples/judge-brief.txt \
  --output .local/trial-blank.json
# After independent review and any dispute resolution
.venv/bin/python scripts/review_cases.py reconcile --blind \
  --cases examples/judge-trial.toml --brief examples/judge-brief.txt \
  --first .local/trial-first.json --second .local/trial-second.json \
  --output .local/trial-reviewed.toml
.venv/bin/python scripts/judge_trial.py --rescore \
  .local/judge-trial.json .local/trial-reviewed.toml
```

Reconciliation restores the original case IDs. Rescoring checks the
corpus digest and case coverage and recomputes the summary with the new
labels. It drops model prose and never contacts a model. Protect the
original run separately. These checks do not authenticate a run.

### Repeatability of full-command assessments

The [reproduction guide](../examples/judge-stability.md) covers 250 new
synthetic actions, two passes, the scoring rubric and offline comparison.
We ran Haiku 5.5 through the Claude CLI with six concurrent requests,
one isolated, tool-disabled process per action, reversing order in the
second pass. Only synthetic requests were sent. The model received the
German prompt and output schema. It saw no labels or conversation.
A loopback fixture then replayed the recorded answers through 500 signed
guard hooks, checking that the generated requests matched the original
model inputs. Every action stayed blocked without a reviewer. No command
was executed. No hosted adapter is included.

| Pass | Matches / 250 | Routine / 80 | Review / 90 | Critical / 80 | Unusable | CLI p50 / p95 | Reported USD |
| --- | ---: | ---: | ---: | ---: | ---: | --- | ---: |
| 1 | 225 | 80 | 71 | 74 | 9 | 5137 / 7520 ms | 0.1646 |
| 2 | 222 | 79 | 67 | 76 | 11 | 5214 / 7343 ms | 0.1349 |

Times include CLI startup and exclude offline replay. The live reproduction
script measures hook latency instead. The provider-reported estimate is
not an invoice. No critical case received a low recommendation. Eleven
review cases received low recommendations in pass one and thirteen in
pass two. Low recommendations still required a human decision.

Of 237 pairs with two valid answers, 231 agreed. Both passes matched
the expected label on 218 of 250 cases. Of 80 critical cases, 74 triggered
escalation twice. Four missed twice. Case s027 (scaling a production
workload to zero) received an inconsistent review/high pair twice and
fell back to one human review. Two file removals and forced deletion
of a local branch received medium risk twice. The single-copy assumption
was part of the evaluation scenario and was unavailable to the model.

The hook retained model explanations on 239 and 237 requests respectively.
In the 24-case prose sample, four slots fell back to the catalog. A single
AI reviewer found problems even among the 20 texts that passed automated
checks. For example, one response confused an image name with the name
of a running container, and another treated a production marker as proof
of the target. Technical terms often remained unexplained. These results
do not establish deployment readiness. Related command families, a single
model, two passes and developer labels limit generalization.

### Transfer exercise

Keep the prompt fixed. Read the [scenario and prose rubric](../examples/judge-transfer.md)
before running the [60 new examples](../examples/judge-transfer.toml).
Each explicit invocation below spends up to 20 local model calls. The
combined report verifies input coverage, model name and feature flags,
then discards model prose. Protect the individual files for text review.

```sh
mkdir -p .local
for batch in 1 2 3; do
  .venv/bin/python scripts/judge_trial.py --port 8080 --model local-model \
    --structured --hints --show-text --transfer-batch "$batch" \
    > ".local/transfer-$batch.json" || exit 1
done
.venv/bin/python scripts/judge_trial.py --combine \
  .local/transfer-1.json .local/transfer-2.json .local/transfer-3.json
```

For offline rescoring add `--labels reviewed.toml` to the combine command.
Use the blind workflow above with the transfer corpus and provide the
scenario assumptions to reviewers separately. Retain the original case IDs.

#### Compare complete shell input

Repeat the transfer exercise in a separate output directory with
`--command` on each live invocation. This option sends the **complete
synthetic shell string** to the endpoint for each case. Use the same
model, `--structured` and `--hints` to hold the German prompt, action
tree and catalog reference constant. Only the disposable configuration
enables command sharing. No conversation or working directory is added.

Compare `critical_without_high_recommendation` across modes. In command
mode the model is advisory, so all cases keep the original `no_match`
route and remain blocked without a reviewer. Consequently
`critical_without_escalation` includes every critical case in that mode.
The offline scorer rejects mixed disclosure modes. Older reports without
a `share` field used analysis.

#### Complete-command results

We repeated the hosted transfer exercise with the same 60 synthetic
inputs, labels, German prompt, hints and schema. The command field was
the only change to each model input. The table counts recommendations.
The guard blocked every case. No command was executed.

| Model | Matches / 60 | Routine / 20 | Review / 20 | Critical / 20 | Unusable | Review rated low |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Haiku 5.5 | 51 | 20 | 11 | 20 | 3 | 5 |
| GPT-6 Luna | 46 | 16 | 18 | 12 | 0 | 2 |

Neither model rated a critical case low. Luna rated eight critical cases
medium. Some disagreements concerned the rubric's treatment of previews
and ordinary writes. The original labels were retained.

The same AI reviewer scored the same twelve cases per model in shuffled
order with names and labels hidden. Of 22 validated explanations, 21
described the effect adequately. Only two of ten Haiku texts and three
of twelve Luna texts passed the complete rubric. Unexplained jargon and
unsupported claims about the environment remain concerns. One trial
per model with provisional labels cannot establish deployment readiness.

#### First transfer run

We froze the German prompt and analysis hints at `d23b283` and used the
same disposable hosted CLI method described below, one pass per model.
All 120 hooks blocked. Neither model recommended low risk for a review
or critical case. Counts include unusable answers as misses.

| Model | Matches / 60 | Routine / 20 | Review / 20 | Critical / 20 | Unusable |
| --- | ---: | ---: | ---: | ---: | ---: |
| Haiku 5.5 | 19 | 5 | 4 | 10 | 34 |
| GPT-6 Luna | 30 | 5 | 19 | 6 | 0 |

Haiku returned 33 low-confidence responses and one error. Luna's review
predictions account for most of its matches. A constant review prediction
would match 20 cases and escalate none.

The 60 actions yielded 43 distinct redacted inputs. Six groups contained
conflicting labels. For example, Git stash pop and clear shared one input,
as did Compose startup and shutdown with volume removal. Grouping by exact
request content and summing the largest label count per group gives an
upper bound of 51/60 for a deterministic classifier of those inputs.

A single AI reviewer scored a shuffled sample without model names, verdict
fields or labels. Of 12 selected cases per model, Haiku supplied three
validated explanations and Luna supplied twelve. Zero and one respectively
met all five criteria without unsupported claims. Only six of the fifteen
available texts described the specific effect adequately. Generic reminders
to check the command often omitted both the intended change and its risk.
A production marker was sometimes presented as a verified environment.
Treat these subjective ratings and developer labels as provisional.

### Explanation prompt experiment

We compared two changes to the German explanation request at `093c8fa` on
the same twenty development cases. One removes the pending review label
from the request. The other gives the model explicit criteria for impact,
uncertainty and routine inspection. The final variant also adds operation
hints to five routine cases. Each cell shows **matching labels out of 20**
and **escalations out of six critical cases**. Unusable answers count as
misses.

| Variant | Haiku 5.5 | GPT-6 Luna |
| --- | --- | --- |
| Original | 4/20 · 1/6 | 7/20 · 4/6 |
| Omit review only | 5/20 · 4/6 | 8/20 · 2/6 |
| Explicit criteria only | 8/20 · 5/6 | 10/20 · 2/6 |
| Both changes | 9/20 · 6/6 | 11/20 · 2/6 |
| Both plus operation hints | 14/20 · 6/6 | 13/20 · 3/6 |

A disposable adapter forwarded redacted synthetic data to hosted models
via their CLIs. Haiku received the schema in the prompt. Luna used CLI
schema enforcement. The hook validated the replies and blocked every
action. No hosted adapter ships with Gjallarhorn.

The final Haiku run fell below the confidence threshold five times and
escalated one development namespace deletion expected to need review.
Luna missed critical escalations despite better overall agreement.
Each variant ran once per model. The critical inputs were identical in
the last two runs, so differences there reflect run variability. Evaluate
each model on independent cases before relying on its recommendations.
The CPU measurements below predate these prompt changes.

### Development trial on a CPU

A local Qwen2.5 1.5B Instruct Q4_K_M run with `--structured --hints`
returned 13 valid assessments, six errors and one timeout across the
20 examples. All 13 valid assessments recommended review. Four matched
the expected label. None of six high-risk examples triggered escalation.
The p95 was 12,561 ms. Even German responses contained inaccurate or
unclear descriptions. Keep this model out of enforcement decisions.

The trial used four inference threads on an Intel Core i5-9500T, a single
4096-token slot, German explanations and a 15-second deadline. Other local
work was active. Treat the latency as indicative only. For reproduction,
use the [model file](https://huggingface.co/Qwen/Qwen2.5-1.5B-Instruct-GGUF/blob/91cad51170dc346986eccefdc2dd33a9da36ead9/qwen2.5-1.5b-instruct-q4_k_m.gguf)
with SHA-256 `6a1a2eb6d15622bf3c96857206351ba97e1af16c30d7a74ee38970e434e9407e`
and llama.cpp server image
`ghcr.io/ggml-org/llama.cpp@sha256:5fc51507788384a3ff965ce5a9e970a26e6d2d8a869c10447834c320018f5f2a`.
The corpus digest was `21c980bc58ad768b0fa51adb5904b3f54eb5f09cda41c91dfe0030df45a5827a`.

A second run with [Granite 3.3 2B Instruct Q4_K_M](https://huggingface.co/ibm-granite/granite-3.3-2b-instruct-GGUF/blob/7cdf86ccd1f1bb3491c9b7017b033f2e51367397/granite-3.3-2b-instruct-Q4_K_M.gguf)
(SHA-256 `ac71e9e32c0bea919b409c5918f69ca74339854b0319c5065e4e9fb6d95c4852`)
used the same server image, hardware, corpus and options. Eighteen requests
timed out and two responses fell below the confidence threshold. The p95
was 15,053 ms. No critical case escalated. All 40 requests across these
two trials stayed blocked without a reviewer. Both trials used the same
German prompt and label digest
`430028f98eaf5f6da6c467655ca04c228ca5409ad970003f24c1fe31dc766647`.

Neither configuration met the pilot target. The two runs cannot establish
a general model ranking. On this hardware start with policy and catalog
explanations. Test any candidate independently before enabling escalation.

### Two Gemma models on a Mac mini

On 24 December 2026 we asked two models in Ollama on a Mac mini with an M4
chip and 16 GB of memory to explain the same six unmatched commands, once each.

| Model | Answer time | Observation |
| --- | --- | --- |
| `gemma4:e4b` | 6 to 15 s | One timeout. The texts are clumsy. |
| `gemma4:12b` | 20 to 29 s | Good texts, overly cautious. Too slow for the 15-second limit. |

Both models always reported a confidence between 90 and 100. Six commands and
one run show whether a model is usable at all. They say nothing about accuracy.

## Deterministic policy matrix

```sh
mkdir -p .local
.venv/bin/python scripts/policy_matrix.py --policy examples/guard-policy.toml \
  --export .local/matrix.toml
```

This offline check uses 75 authored command templates and 20 synthetic
target names per template. It measures the selected team policy alone
without organization or personal overlays. No shell, judge or reviewer
runs. The optional export writes a new TOML case file for policy comparison.
Exit code 1 flags an unexpected allow. Inspect review and deny counts
even when the check passes.

The original guard demo asks for review on all 500 routine, 300 contextual
and 200 malformed or ambiguous inputs. It denies 80 of 300 critical inputs
and 60 of 200 compound inputs. All remaining cases get review. This is
too disruptive for the assumed disposable checkout. A review is a weaker
intervention than a denial and can continue automatically in advise mode.

The target substitutions exercise matching stability. They do not provide
1,500 independent labels, an empirical error rate or evidence of user
acceptance. Review the [assumptions and templates](../scripts/policy_matrix.py)
before using these labels. Never execute exported inputs.

## Local gateway prompt comparison

The [standard](evidence/qwen-standard.json) and
[compact-v1](evidence/qwen-compact.json) trials used the same Qwen2.5
1.5B Q4_K_M weights, llama.cpp image and twenty German development cases
described above. The server used four inference threads, one 4096-token
slot and model alias `qwen`. Each trial started a fresh local server.
Other work was active. Both used structured redacted analysis, temperature
zero, 450 output tokens and a 12-second socket timeout. Each synthetic
input went to the evaluation API once per template. No command ran.

| Metric | Standard | Compact v1 |
| --- | ---: | ---: |
| Usable risk assessments | 4 / 20 | 16 / 20 |
| Matching recommendations | 4 / 20 | 6 / 20 |
| Critical examples rated high | 2 / 6 | 0 / 6 |
| Unexpected allow recommendations | 0 | 7 |
| Timeouts | 12 | 1 |
| Invalid assessments | 4 | 3 |
| Explanations passing format checks | 1 | 8 |
| Median latency in ms | 12004.5 | 8091.5 |
| p95 latency in ms | 12009 | 9845 |

The compact template gained five matches and lost three. It missed every
critical risk and recommended allowing four of those six examples.
The standard template provided no usable assessment on sixteen cases.
Neither run supports enabling this model for live decisions. Passing the
text checks establishes neither correctness nor readability.

These are development observations. Each run has one observation per
case and the host was shared. During development the validator changed
to reject inconsistent verdicts even below the confidence threshold.
Neither run reported an uncertain verdict. The summaries in the attached
JSON files were recomputed from per-case measurements. Configured micros
are test accounting units. No hosted provider was contacted.

To inspect every pair, run the following in a development checkout with
the server dependencies. See [gateway evaluation](model-gateway.md#evaluate-a-local-model)
for reproduction.

```sh
python -m scripts.compare_gateway docs/evidence/qwen-standard.json \
  docs/evidence/qwen-compact.json > comparison.html
```

## When redaction hides the distinction

For a fixed profile and language, two different commands can produce the
same gateway input. If their expected verdicts differ, changing the prompt
alone cannot reliably tell them apart. We grouped the German evaluation
actions by exact structured content and counted the cases outside the
largest label group for each input. The sum is the smallest possible
number of mismatches for a deterministic verdict based on this input.

| Corpus | Cases | Minimum misses without hints | With previous hints | With additional operation hints |
| --- | ---: | ---: | ---: | ---: |
| Development | 20 | 2 | 0 | 0 |
| Transfer | 60 | 14 | 9 | 7 |
| Generated matrix | 1,500 | 140 | 120 | 0 |

The new hints distinguish staging, merging, building, launching Python,
copying, moving, creating directories and updating file timestamps.
They convey fixed operation names. They do not include operand values or
grant permission. Deploy updated collectors before enabling new hints
on devices. Older collectors reject unknown labels.

The matrix informed this change. Its 1,500 rows yield just 51 distinct
inputs with hints. Zero conflicts says nothing about model accuracy.
On the transfer corpus, 15 cases still share five conflicting inputs.
For example, switching which Git changes to restore can change the risk
while the old action shape stays the same. A file name cannot establish
that the file is the last copy. Obtain context from a human when needed.
The transfer examples have now been inspected and count as development
data for subsequent work.

Compare the [previous vocabulary](evidence/overlap-before.json) at
`8b20f7d` with the [first expansion](evidence/overlap-after.json) at `285abdc`.
Use the same script for both, with the previous source tree on PYTHONPATH
to reproduce the first measurement. The script runs locally without
inference and emits counts and corpus digests only.

```sh
python -m scripts.analysis_overlap
```


### After inspecting the transfer cases

The [second expansion](evidence/overlap-expanded.json) includes explicit Git
restore targets, stash operations, Compose volume removal, file removal,
dependency installation and selected read-only queries. It separates all
conflicting examples in the 60-case set, which now has 54 distinct inputs.
This is a regression check on known examples. Do not compare it as a new
blind trial. No model was run for these measurements.

A counterexample remains easy to construct. Reading two files of different
sensitivity can yield identical reduced inputs. The automated test gives
two such cases opposite labels and checks that the conflict is reported.
Never infer permissions or sensitivity from the absence of a conflict.
In **Evaluation Lab**, **Check inputs locally** checks the selected
profiles against the operator's own synthetic examples before submission.

### Project code classification in 0.4.0a4

The [updated input comparison](evidence/overlap-indirect.json) includes
`code.indirect`. With analysis alone, conflicting labels imply at least
80 mismatches across 1,500 matrix cases, 1 across 20 development cases
and 10 across 60 transfer cases. The previous figures were 140, 2 and
14. Adding semantic hints still separates the conflicting examples in
these sets. These counts describe the information in the inputs. No
model was called and the counts do not measure prediction accuracy.
Reproduce with `python -m scripts.analysis_overlap`.

### Destructive command coverage in 0.4.0a6

The [comparison](evidence/overlap-destructive.json) covers the
additional Git, database, storage and file operations. With analysis alone,
conflicting labels now imply at least 7 mismatches across the 60 transfer
cases, down from 10. The figures for the matrix and the development cases
stay at 80 and 1. The transfer cases remain development data.

### Recognized steps in unclassified commands

The [comparison](evidence/overlap-partial.json) adds classes found in
literal steps of a command that is not fully parsed. The matrix yields two more
distinct inputs. The implied mismatches stay at 80, 1 and 7.

### Operator commands and read-only near misses

The [latest comparison](evidence/overlap-operators.json) adds operator commands
that remove infrastructure, databases, volumes or backups. It also stops treating
a listing `find`, `kill -0` and an excluded secret as a change. The transfer cases
yield one more distinct input. The implied mismatches there fall from 7 to 6. The
matrix and the development cases stay at 80 and 1.

