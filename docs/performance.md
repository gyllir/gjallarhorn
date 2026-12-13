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

| Policy | Rules | Median | p95 |
| --- | ---: | ---: | ---: |
| Standalone | 1 | 71.60 | 75.19 |
| Managed | 1 | 82.29 | 88.05 |
| Standalone | 1,000 | 90.34 | 94.55 |
| Managed | 1,000 | 105.02 | 110.14 |

On this host the additional work on the managed path cost about 11–15 ms
at the median. That comparison includes imports and decoding. It does not
isolate the cost of the signature algorithm. The largest measured p95 was
110 ms, so the pilot keeps verification on every call. This run measures
a single client at a time and says nothing about model latency, end-to-end
agent experience or server throughput.
