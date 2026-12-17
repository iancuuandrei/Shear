# Relate review history benchmark

The benchmark checks whether native Relate and Relate WASM return the same
answers as a review history grows. It also measures how long a reviewer waits
to list prior decisions, compare policy choices and trace a proposal back to
earlier reviews.

After installing the locked dependencies and building core and CLI, run from
the repository root.

~~~sh
node scripts/bench-review-history.mjs --quick
node scripts/bench-review-history.mjs --write
node scripts/bench-review-history.mjs --check
~~~

The quick check uses four records in memory and writes no files. The full run
uses 64 records, checks a temporary native database and writes
`benchmarks/results/relate-review-history.json` only after all checks pass.
Omit both flags to run the full experiment without replacing the result.

`--check` reads the saved report without loading Relate, starting timers or
writing files. It checks dependency versions against the lockfile, validates
SHA-256 fingerprints of the benchmark, core history implementation and fixtures
after LF normalization, and reconstructs expected rows from the fixture,
generated contracts and three recorded candidate strings. It rechecks result
digests and sizes, raw timing validity, alternating order, sample counts,
medians, tail estimates and matching before/after database digests. The report
checksum detects accidental edits. It is unsigned and cannot authenticate a
measurement or independently reproduce a discarded database.

## Graph counts

The harness queries the live stores outside the timing loops. It checks all node
labels and relationship types, all-node and all-edge totals, and distinct keys
for operations and edits. The native read-only reopen repeats the final counts.

| Reviews | Nodes including store marker | Unique operations | Unique edits | Directed relationships |
|---:|---:|---:|---:|---:|
| 1 | 10 | 4 | 2 | 9 |
| 16 | 26 | 4 | 2 | 128 |
| 64 | 76 | 4 | 3 | 509 |

At 64 reviews, the expected relationships are 64 source links, 64 output links,
127 edit weights, 222 operation decisions and 32 edit impacts. Each review
references shared operation and edit nodes. A decision or price belongs to its
review.

## What is being checked

The [source](../examples/rbac-split/access.yaml) contains one Role and one
RoleBinding. Each of the first 63 contracts forbids updating a named ConfigMap
and requires reads of that ConfigMap and a Service. There are two eligible edits.
Deleting the whole update verb costs 1. Removing only its ConfigMap cell costs
the sequence number plus 1.

- Odd reviews also require updating the Service. The cell edit is the unique
  optimum. Removing the verb alone breaks one protected operation.
- Even reviews permit dropping that operation. Removing the verb is the unique
  optimum. Comparing review 1 with review 16 or 62 should therefore find two
  changed choices, one removed requirement and a cost decrease of 1.
- Review 64 uses the first candidate as its input, forbids the ConfigMap read
  and permits one binding edit. All 32 earlier odd reviews produced those same
  bytes. A trace must return every matching parent ID exactly once. These links
  show content equality and chronology. They cannot establish which earlier
  review a person actually used.

Both backends receive the same JSON-round-tripped reports. The harness derives
expected costs, counts, selections, impacts and order directly from the fixtures,
using Node SHA-256 for IDs and byte digests. Candidate digests use the actual
rendered bytes. It compares all returned rows across engines and repetitions,
checks the semantic differences and graph links, and confirms that recording the
first review again does not add a row. Both backends share the same application
logic, so their agreement alone would not prove the policy evaluator correct.

## Timing boundaries

All samples are elapsed milliseconds measured with a monotonic clock in one
Node process. The script runs operations sequentially, alternating which engine
goes first. Initial module loading and opening an empty history are single
observations. The WASM observation includes reading the installed binary and
`initSync`. Neither includes Node startup or the shared core import.

Report generation is outside the timers. A standalone replay measures
verification alone. Each `record` measurement includes verification again plus
the history work. The 64 insertions are a growing stream with varying contracts.
Subtracting replay time would not reliably isolate storage cost.

At depths 1, 16 and 64, two discarded warmups precede 30 measurements per
available query and engine. List returns the entire history. Comparison starts
at depth 16. The final depth adds the 32-parent lookup. Query timings include
the shared history API, driver and result conversion. They exclude the
benchmark's assertions, JSON sizing and hashing. Medians average the middle two
values for even samples. p95 uses nearest rank and is withheld below 20 samples.

The full run separately inserts the same stream into a temporary native
`.rl` database. The native driver checkpoints after each persisted batch. The
final explicit checkpoint timing therefore covers only remaining work. After
closing the writer the script measures a read-only reopen, store validation and
one call per final query. It checks the answers against the in-memory results
and verifies the file digest remained unchanged. File size reports logical
bytes. These calls bypass CLI process startup, file locking and publication.

WASM runs under Node using an in-memory database and sequential statement
execution. These measurements do not establish browser, OPFS, transaction
failure, crash recovery or concurrent-writer behavior.
