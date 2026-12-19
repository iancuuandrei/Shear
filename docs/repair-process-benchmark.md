# Cold CLI latency and process footprint

This benchmark measures the time a local caller waits for one command to return.
It also measures how much CPU and resident memory a fresh Node process uses.
The host runs the two builds sequentially against the same local inputs.

## Reproduce

Use the repository's installed dependencies. Keep a built baseline in
`dist/latency-before/cli/dist` and `dist/latency-before/node_modules/@shear/core/dist`,
with each package's matching `package.json` one level above its `dist`.
Build the candidate in `packages/core/dist` and `packages/cli/dist`. The two
versions must support the same review, verification and comparison commands.
The script records hashes of the non-test JavaScript trees, checks the local
core package resolution for each CLI, and rejects builds that change during the run.
Stop other builds and benchmarks before collecting timings.

~~~sh
node scripts/bench-repair-process.mjs --quick
node scripts/bench-repair-process.mjs --write
~~~

The quick check uses two cold pairs and one instrumented pair per scenario.
It creates temporary inputs only. The full command writes
`benchmarks/results/repair-process.json` after every check succeeds. Omitting
both flags runs the full experiment without writing results.

## Workloads

The [split fixture](../examples/rbac-split) requires three of four permissions
to remain and one to disappear. One untimed baseline review creates the shared
receipt and proposed YAML. Both builds must accept this same receipt.

| Scenario | What the parent waits for | Cold pairs |
|---|---|---:|
| Bootstrap | Start Node, run an empty expression and exit | 20 |
| Review | Read YAML and contract, plan, analyze choices and emit the JSON review with embedded candidate | 20 |
| Verify | Read the receipt and candidate, check the bytes, replay the proof and recheck choices under `--require-optimal` | 20 |
| Compare | Check the supplied proposal against the four requests and emit a decision report | 20 |
| Review, 130 documents | Repeat review with 64 extra unrelated Role and RoleBinding pairs | 4 |

The extra policies have distinct namespaces and other service accounts. All extra
documents must survive byte for byte. This case increases parsing and output
volume while keeping the logical repair the same. It does not measure growth in
the number of interacting choices.

Each pair alternates which build runs first. Workload order rotates each round.
Every child gets a fresh Node process. The filesystem and OS caches may be warm.
Cold wall time in milliseconds starts immediately before synchronous spawn and
ends after child exit and output collection. This includes process launch, imports,
file reads, computation, JSON serialization and pipe transfer. Parent-side parsing,
validation and fixture generation are outside the timer. The bootstrap control
uses the same Node executable on both sides. Its timing is reported separately
without subtraction.

## Reading the evidence

- Every exit must succeed. The parent compares complete parsed JSON across
  repetitions and builds, normalizing only finite nonnegative `elapsedMs` fields.
  It also checks the expected optimal cost, unique choice count, candidate bytes,
  verification or comparison verdict as appropriate. Agreement can still reflect
  shared implementation errors.
- Raw pairs have a global sequence, execution order, wall milliseconds and stdout
  and stderr byte counts per child. Inputs include byte counts and SHA-256
  digests. The normalized output digest excludes timing fluctuations. The raw
  receipt input hash can change between runs because the proof contains time fields.
- Four **additional** pairs per scenario load a small exit hook via `--import`.
  The hook writes CPU and memory figures to a separate file descriptor. The
  instrumented bootstrap shows the cost of this setup. These wall times are
  excluded from the cold samples.
- [Node process counters](https://nodejs.org/download/release/v22.16.0/docs/api/process.html#processresourceusage)
  give lifetime peak RSS in KiB and user and system CPU time in microseconds.
  `cpuMs` sums those two counters and divides by 1,000. The hook samples just
  before process exit. Peak RSS includes Node and imported code. It cannot
  distinguish retained heap, transient allocations, or an individual phase.
- p50 is the median, averaging the middle two observations for an even count.
  p95 uses nearest rank and is withheld below 20 pairs. At 20 samples it is
  the second largest observation, a noisy tail estimate. `pairedDelta` summarizes
  candidate minus baseline within each pair. A negative value means less time,
  memory or output for that metric. Raw observations are retained without trimming.

The benchmark covers local batch use on one host. It cannot establish service
throughput or a cluster latency objective. For comparison, the
[Cedar benchmark](https://github.com/cedar-policy/cedar/blob/main/cedar-policy/benches/cedar_benchmarks.rs#L120-L144)
separates request construction and authorization, and
[OPA's evaluator benchmark](https://github.com/open-policy-agent/opa/blob/main/cmd/bench.go#L232-L275)
excludes metrics processing from its timed loop. Those units of work differ from
a full CLI review.
