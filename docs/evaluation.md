# Evaluate recorded recommendations

Use this offline experiment to compare a policy, recorded model verdicts
and a hypothetical combination of the two. The live hook never reads a run
file, calls a model or delegates a decision to these recommendations.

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
