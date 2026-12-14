# Hook latency

Run `.venv/bin/python scripts/benchmark.py` after installing the managed
or server extra. This starts a new hook process per observation, checks its
response and verifies the audit records. It performs no network requests.
The final rule in each synthetic policy allows the same command. The first
three runs in each group warm the filesystem cache and are excluded.

## Reference run

```sh
.venv/bin/python scripts/benchmark.py --version 1 --version 2 --samples 50
```

Linux x86-64, Python 3.14.10. Each profile uses 50 separate measured
processes. Times include process launch, configuration and policy parsing,
the decision and the audit append. Managed runs also verify the signed
assignment. The p95 is the nearest-rank 95th percentile in milliseconds.
With no version argument the script runs the v1 profiles.

| Policy | Profile | Team rules | Organization rules | Median ms | p95 ms |
| --- | --- | ---: | ---: | ---: | ---: |
| 1 | standalone | 1 | 0 | 115.20 | 120.09 |
| 1 | managed | 1 | 0 | 128.58 | 137.20 |
| 1 | bounded | 1 | 1 | 142.56 | 152.41 |
| 1 | standalone | 1,000 | 0 | 137.27 | 144.88 |
| 1 | managed | 1,000 | 0 | 157.26 | 162.41 |
| 1 | bounded | 1,000 | 1,000 | 191.99 | 201.73 |
| 2 | standalone | 1 | 0 | 114.58 | 119.09 |
| 2 | managed | 1 | 0 | 132.73 | 145.39 |
| 2 | bounded | 1 | 1 | 148.53 | 158.60 |
| 2 | standalone | 1,000 | 0 | 151.13 | 155.84 |
| 2 | managed | 1,000 | 0 | 164.30 | 171.83 |
| 2 | bounded | 1,000 | 1,000 | 211.92 | 257.98 |

Version 1 uses complete command strings. Version 2 uses literal argument
arrays for the same decisions. The bounded profile adds a second layer of
organization denials and an 8 MiB audit queue with a local lock and data
flush. Each organization rule is a nonmatch. The measurement checks the
recorded baseline revision and verdict.

Structured rules store canonical words and operators. The engine now
reuses that representation for fragment checks. The matching v2 bounded
1,000 + 1,000 profile on the preceding engine (`e251b50`) measured
224.73 ms median and 270.34 ms p95 with the same benchmark harness.
Individual runs vary with local load. A separate 30-sample diagnostic
that only parsed the two in-memory TOML documents and evaluated one
action in Python dropped from 86.50 to 65.05 ms median. This narrower
measurement excludes startup, I/O and signature verification.

These are single-client observations without competing writers, queue
compaction or model calls. They do not measure end-to-end agent latency
or server throughput. Recheck on the target machine before setting a
latency budget.

## Local managed rollout

From the checkout run `.venv/bin/python -m scripts.fleet_benchmark` with
the server extra and the local [Compose prerequisites](managed-pilot.md#run-the-acceptance-test).
This experiment provisions 16 synthetic devices in two teams in a disposable
database. Eight worker threads each process one device at a time. Every
cycle synchronizes an assignment, runs five decisions in the same Python
process and delivers the five receipts individually. The hook writes to a
bounded queue. There is no model, external service, TLS or host CLI.

Reference run on Linux x86-64, Python 3.14.10 and PostgreSQL 16. All
16 devices reported the target generations at the end of each wave.
The block counts in this table are per wave.

| Published state | A blocks / 40 | B blocks / 40 | Wave duration |
| --- | ---: | ---: | ---: |
| A1 allows, B1 denies | 0 | 40 | 1.17 s |
| B2 allows | 0 | 0 | 1.26 s |
| Shared denial | 40 | 40 | 1.26 s |

The server counted 120 events per team, 240 in total. The measurements
cover 48 device cycles. They exclude queueing for a worker, setup, publication
and final metrics queries. Wave durations include worker queueing.

| Cycle stage | Median | p95 |
| --- | ---: | ---: |
| Fetch, activate and report | 134.63 ms | 170.97 ms |
| Five in-process decisions and appends | 74.32 ms | 93.37 ms |
| Five uploads and cursor writes | 376.55 ms | 440.60 ms |
| Entire cycle | 600.20 ms | 652.64 ms |

Individual delivery took the most time in this run. The decision timings
exclude interpreter startup, unlike the hook benchmark above. This small
local experiment checks consistency under concurrency. It cannot establish
a production capacity limit or predict workstation or WAN latency.

## Comparing audit delivery

Repeat the same rollout with `--batch-size 1` or `--batch-size 5`.
The table follows the order of four local runs with the updated server.
Each run started from an empty database. Each finished with the same
verified counts for all 240 events.

| Records per request | Five receipts, median | Five receipts, p95 | Full cycle, median | Total time across waves |
| ---: | ---: | ---: | ---: | ---: |
| 1 | 358.58 ms | 440.13 ms | 550.82 ms | 3.54 s |
| 5 | 92.16 ms | 127.30 ms | 303.16 ms | 1.99 s |
| 5 | 95.49 ms | 122.37 ms | 314.30 ms | 2.02 s |
| 1 | 356.07 ms | 398.48 ms | 553.90 ms | 3.44 s |

Groups of five reduced median delivery time for these five records by
about 74% in this experiment. Grouping shares one HTTP request, one
database transaction and one durable cursor update. Each event still
undergoes policy validation. An invalid event now holds up its group.
[Delivery options](managed-pilot.md#deliver-a-group-of-audit-events)
remain opt-in for compatibility with existing pilot installations.

## Stage a revision on a synthetic fleet

Use `--per-team` to choose 1–500 devices per team. With a canary, choose
1–100 test devices in B and leave at least one device outside the group.
The script checks every device's signed revision and baseline generation,
each hook response, upload counts, target status and per-team counters.
Before promotion it checks the exact set of confirmed test devices.

```sh
.venv/bin/python -m scripts.fleet_benchmark --batch-size 5 \
  --per-team 500 --canary-size 100 > fleet.json
```

One local run used 1,000 synthetic devices, eight worker threads, Python
3.14.10 and PostgreSQL 16. The values below are **per wave**. The JSON
report uses cumulative counts. Other test suites were running on the
same machine during part of this exercise. Treat the times as observations
of that run only.

| Assignment | A blocks / 2,500 | B blocks / 2,500 | Wave duration |
| --- | ---: | ---: | ---: |
| A1 and B1 | 0 | 2,500 | 59.58 s |
| 100 devices on B2, 400 on B1 | 0 | 2,000 | 43.20 s |
| All of B on B2 | 0 | 0 | 37.60 s |
| Shared denial | 2,500 | 2,500 | 36.69 s |

All 4,000 cycles completed. Central counters recorded 20,000 events.
A cycle included sync, five in-process decisions and a single batch
upload. Its median was 313.51 ms and p95 was 606.58 ms. The exercise
uses loopback HTTP, synthetic credentials and individual local files.
A real fleet will have different concurrency, network and host costs.

To exercise the other decision, run a small trial with `--abort`. Team B
should return to B1's denials under revision B3. For the example below,
B blocks 20, 10, 20 and 20 requests in the four waves.

```sh
.venv/bin/python -m scripts.fleet_benchmark --batch-size 5 \
  --per-team 4 --canary-size 2 --abort
```

## Guardrails profile

Run `.venv/bin/python -m scripts.benchmark --version 3 --samples 50`
for the literal allow path with three additional class checks. The
bounded managed profile also verifies a signed organization layer,
syncs the receipt and updates a local digest head. The timer includes
process startup. It excludes host launch, a human exchange, judge and
remote upload. Measure those separately on the intended machines.

## Three organizations and repeated team names

Run from the checkout with the server test environment, local Docker and
the database image used by the demo. These commands create disposable
databases. They take no production connection string.

```sh
.venv/bin/python -m scripts.enterprise_trial
.venv/bin/python -m scripts.enterprise_trial --people 2000
.venv/bin/python -m scripts.benchmark --samples 40 --version 3
```

The exercise assigns synthetic person references to devices in 20 teams
across three organizations. It deliberately reuses team names. One
organization permits a status query while the others deny it. Eight
workers each take a device through signed sync, five in-process hooks and
one batched upload. The script checks identity totals, event counts and
responses against the owning organization. Enrollment is outside timing.
Directory login is tested separately in the [Keycloak exercise](federation.md).
These workloads use local device tokens, local HTTP and a single API.

| People | Devices | Events | Wave seconds | Events/s | Device cycle p95 | Audit table including indexes |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 200 | 300 | 1,500 | 13.78 | 108.82 | 432 ms | 1,531,904 bytes |
| 2,000 | 3,000 | 15,000 | 189.39 | 79.20 | 793 ms | 10,780,672 bytes |

One local run of each size on x86-64, Python 3.14.10, with other tests
sharing the machine. At the larger size the p95 times for sync, five
hooks and upload were 363, 149 and 313 ms respectively. The table
occupied about 719 bytes per event, including indexes, with roughly
366 bytes per JSON payload. These are status requests without encrypted
evidence. **Illustrative extrapolation** at 100 events per person per
day for 2,000 people over 30 days yields about 4.3 GB for that table
at the measured ratio. Add other tables, backups, logs, indexes as
they grow, and actual vault sizes. The exercise cannot size CPU, memory
or a cluster for peak traffic without measurements on target hardware.

A separate fresh-process benchmark reported median/p95 of 157/182 ms
for one standalone v3 rule and 240/260 ms for a bounded managed queue
with 1,000 team and 1,000 organization rules (40 samples per profile).
Host startup, reviewer time and external inference require separate
measurements.

### Estimate optional model expenses

The benchmark made zero model calls. For each profile multiply reserved
calls by its configured cost in millionths of a currency unit. Include
fallback and shadow reservations separately. For example, 200,000 daily
actions with 5% routed and 2,000 micros per call reserve 20 units daily
before retries and comparisons. A second paid attempt on 10% of those
requests adds two units at the same rate. Compare with actual provider
invoices and token prices before setting a monthly ceiling. The
[budget ledger](model-gateway.md) measures reservations, including
unsuccessful calls. Its forecast is not an invoice.

### Verify tenant boundaries with a real browser login

With the [Keycloak test prerequisites](federation.md), run

```sh
GJALLARHORN_FLEET_TEST=1 GJALLARHORN_KEYCLOAK_TEST=1 GJALLARHORN_POSTGRES_TEST=1 \
  CHROMIUM="$(command -v chromium)" .venv/bin/pytest -q tests/managed/test_keycloak.py -k repeated_team
```

This combines the 200-person workload with one interactive test identity.
The reader sees only its own organization and team, including the correct
policy revision for a team name reused in other organizations. The other
devices use synthetic enrollment. This exercise measures neither concurrent
SSO throughput nor transaction-bound MFA.

### Resource sample after the optional telemetry change

With length bands off, a repeat at 2,000 people and 3,000 devices took
167.28 seconds for 15,000 events (89.67 events/s). Total JSON size was
5,496,450 bytes. PostgreSQL reported 11,419,648 bytes including indexes
(761 bytes/event). Allocation varies between runs.

The Linux parent sampled the disposable database container's cgroup v2
`memory.current` and `cpu.stat` every three seconds, including startup.
Across 63 samples the highest observed memory was 141,053,952 bytes and
the last CPU reading was 268.68 CPU seconds. Child process accounting
(`getrusage(RUSAGE_CHILDREN)`, including monitoring clients) reported
103,568 KiB maximum RSS for the largest child and 233.21 CPU seconds in
total. Concurrent jobs shared this host. Sampling can miss peaks and
maximum child RSS cannot describe aggregate memory.

## Compare builds

Use identical data generation, telemetry choices, concurrency, warmups,
hardware and dependency versions. Record at least three runs per build
before drawing conclusions. Keep one row per run and include failures.

| Commit / run | CPU / RAM / OS | Python / PostgreSQL | People / devices / workers | Events / errors | Wall s / events per s | Sync / five hooks / upload p95 ms | Payload / table bytes | Peak sampled DB bytes / interval | App / DB CPU s | Model reservations / actual cost |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Baseline | | | | | | | | | | |
| Candidate | | | | | | | | | | |

Also record denied actions, rejected uploads, queue backlog, whether
models were simulated, and any competing load. Compare the same action
mix and include operator wait separately from machine latency.
