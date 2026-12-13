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
