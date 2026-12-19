# Warm policy review latency

The [paired benchmark](../scripts/bench-policy-latency.mjs) measures synchronous
core API calls in one Node process. It separates changes to one-shot calls from
the benefit and cost of retaining a session. No cluster, external service, CLI
startup, browser rendering or filesystem I/O is inside the timers.

## Run locally

```sh
npm run build:core
node scripts/bench-policy-latency.mjs --quick
node scripts/bench-policy-latency.mjs --trials 24
```

By default the reference is the compiled module at
`dist/latency-before/node_modules/@shear/core/dist/index.js`. This local snapshot
is optional. Without it the reference is the **current one-shot API**. In that
mode the first four comparisons measure run-to-run variation and only the
session comparisons measure different code paths. The two-pair quick mode
checks the fixtures, APIs and invariants without publishing measurements.

To compare revisions, build the earlier core separately with the same Node
version and locked dependencies. Keep its compiled directory, ESM package
metadata and dependencies together. Pass its entry point explicitly from the
candidate checkout, for example

```sh
node scripts/bench-policy-latency.mjs --baseline ../before/packages/core/dist/index.js --trials 24 --write
```

Run on an idle machine with other benchmarks and builds stopped. Only
`--write` replaces `benchmarks/results/policy-latency.json`. It requires an
external reference and at least 20 non-quick pairs. Compare recorded module
hashes before treating a rerun as an exact replication. A local development
snapshot may include changes between commits. The report fingerprints the
compiled JavaScript files, benchmark, starting policies, contracts and candidate
YAML. It records CPU model, Node version, platform and architecture.

## Inputs and comparison

* **Small** uses the [release example](../examples/rbac-repair), two documents
  and a required read that prevents unbinding the ServiceAccount.
* **Medium** uses the entire vendored [Dashboard distribution](../benchmarks/corpora/cncf-production/kubernetes-dashboard.yaml).
  Its synthetic contract keeps get on the settings ConfigMap and removes update.
* **Large** generates 16 namespaces with a ConfigMap, a Role and a RoleBinding
  each. Four namespaces have protected read and forbidden update requests.
  The remaining rules and payloads exercise mixed-document handling. This is a
  larger input for the benchmark, with only four independent active decisions.

The reference always runs one-shot. Both sides receive the same inputs.

| Report key | Candidate work |
|---|---|
| `review` | One-shot review, including the plan, patch, choices and internal checks |
| `compare` | One-shot comparison against the reference's candidate YAML |
| `verifyProof` | Replay the reference's v1 repair receipt |
| `verifyReview` | Verify its complete review, including choice recomputation |
| `changingContract` | Session review of the same source with a new edit cost each time |
| `changingCandidate` | Session comparison of unique candidate bytes, with intended and unchanged permissions |
| `repeatReview`, `repeatCompare` | Identical calls on a warm session |
| `changingSource` | Session review of a fresh source revision, including changes that remove a required read |

Each session starts fresh for its row and workload. Clearing it and checking
another request after the timed sequence provides a correctness control. All
pairs, including warm-ups, must agree on the complete JSON payload apart from
elapsed time fields. The harness independently checks known costs, expected
pass or fail outcomes, successful replay and the transition to infeasibility.
An exhausted review budget fails the run.

## Reading the numbers

After three untimed warm-up pairs per row, the default run collects 24 pairs.
Reference-first and candidate-first execution alternate. The changing source
and candidate scenarios use a four-trial cycle so each outcome sees both
orders. Timers include parsing, allocation and any garbage collection during
the call. Fixture generation, session construction and assertions run outside
the timers.

`pairsMs` stores chronological pairs in **[reference, candidate]** order even
when the candidate ran first. p50 uses the median and p95 uses the nearest
rank for 20 or more observations. At 24 trials p95 is the second slowest call.
The speedup is the median of within-pair reference time divided by candidate
time. Values below one indicate a slowdown. Do not divide the reported medians
to reconstruct this statistic.

The 95% interval uses 2,000 seeded percentile bootstrap resamples of complete
pairs. It summarizes variation in this process only. Serial correlation,
garbage collection, machine load and JIT compilation can affect the result.
Intervals spanning one give weak evidence of a directional change. Repeat
in independent processes for release decisions. Neither the interval nor the
single-process p95 establishes production tail latency. The design draws on
[Google Benchmark's discussion of interleaving](https://github.com/google/benchmark/blob/main/docs/random_interleaving.md)
and [Kalibera and Jones on repetition and uncertainty](https://kar.kent.ac.uk/33611/).
