# Review session endurance

This offline benchmark checks whether a long-lived RBAC review session produces the same answers as fresh calls while source text, contracts and candidate changes vary. The inputs are small synthetic Role and RoleBinding documents. The benchmark uses the locally built `@shear/core` package and never contacts a cluster.

## Run

Build the core package with `npm run build:core` after installing the workspace dependencies. Run these commands from the repository root.

```sh
node scripts/bench-review-endurance.mjs --quick
node --expose-gc scripts/bench-review-endurance.mjs
node --expose-gc scripts/bench-review-endurance.mjs --write
```

All modes print JSON. The first command runs two smoke cycles without writing files. The full run requires explicit GC and uses ten batches of eighteen cycles. Only the last command replaces `benchmarks/results/review-endurance.json`, after every assertion succeeds. Combining `--quick` and `--write` is an error.

## What must agree

Every ordinary call compares the complete session result against the corresponding stateless API with strict deep equality. Only fields named `elapsedMs` are omitted. The benchmark also asserts expected statuses and selected costs independently, and compares exception names and messages for the representative limit. Both APIs share implementation code, so agreement alone cannot establish that the policy model is correct.

The full workload schedules 1,440 reviews, 1,637 comparisons and 180 additional limit-error checks. Counts include the initial boundary checks and a final independent session check. Each cycle includes the following changes.

- Changing edit costs and required requests changes the preferred repair or makes the problem infeasible. A one-state limit exercises a budget stop before returning to a larger budget.
- Candidate changes and stricter preservation requirements alternate passing and failing proposals. A rejection caused by the representative limit must leave the session usable.
- Mutations to returned choices, patches, nested requests and decision lists must leave the next result unchanged.
- Same-length subject substitutions change the source or candidate. A unique trailing comment per cycle causes both slots to turn over.

Separate probes change the default namespace while holding the manifest text fixed, verify distinct sessions and detached statistics, and exercise retention limits of zero, just below the source length, and exactly at source and candidate lengths. Clearing a session must reset both entries and counters without affecting its peer.

## Interpret the record

- `inputSequenceSha256` identifies the ordered method calls and their inputs. It does not identify a source revision or authenticate results.
- `entries` and `retainedChars` refer to the session's reported text slots. Each slot can retain up to `maxRetainedCharsPerSlot` JavaScript UTF-16 code units. A candidate is retained only with a retained source. Hits and misses count input lookups, so one API call can contribute multiple lookups.
- `memoryBytes` gives process heap usage and resident set size before the cycles, after each batch, and after clearing. The full run requests GC immediately before each snapshot. Both implementations and the harness share this process. Allocator behavior, JIT compilation and garbage collection can move either measure. The portable assertions cover reported slot and character bounds. These observations cannot rule out memory leaks or establish production memory requirements.
- `statelessMs` and `sessionMs` sum ordinary calls, including preflight probes. The stateless call always runs first. These timings exclude result comparison, explicit collection and the expected exceptions. They are descriptive observations from a single process, with no randomized order or production latency guarantee.
