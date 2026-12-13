# Hook latency

Run `.venv/bin/python scripts/benchmark.py` after installing the managed
or server extra. This starts a new hook process per observation, checks its
response and verifies the audit records. It performs no network requests.
The final rule in each synthetic policy allows the same command. The first
three runs in each group warm the filesystem cache and are excluded.

## Reference run

Linux x86-64, Python 3.14.10, 50 samples per configuration. Numbers include
process launch, configuration and policy parsing, the decision and the audit
append. Managed runs also verify the signed assignment. Times are milliseconds.
The p95 is the nearest-rank 95th percentile.

| Profile | Team rules | Organization rules | Median | p95 |
| --- | ---: | ---: | ---: | ---: |
| Standalone | 1 | 0 | 85.02 | 102.78 |
| Managed | 1 | 0 | 96.30 | 107.26 |
| Bounded | 1 | 1 | 96.90 | 110.78 |
| Standalone | 1,000 | 0 | 98.31 | 119.89 |
| Managed | 1,000 | 0 | 111.64 | 130.21 |
| Bounded | 1,000 | 1,000 | 150.61 | 164.11 |

The bounded profile adds a second layer of organization-wide denials and
an 8 MiB audit queue with a local lock and data flush. Each organization
rule is a nonmatch, so each attempt scans both rule sets. The measurement
checks the recorded baseline revision. It uses a temporary directory on
the test host. Disk performance and temporary filesystem configuration
can affect the flush cost.

The largest measured p95 was 164.11 ms. Verification remains enabled on
every invocation. These figures describe a single client without competing
writers or queue compaction. They do not measure model latency, end-to-end
agent experience or server throughput. Recheck the relevant profiles on
the target machine before setting a latency budget.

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
