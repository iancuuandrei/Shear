# Coupled weighted choices

Every instance here starts as one connected component. Each Boolean variable has a positive integer cost. Every forbidden clause must contain a selected variable. Each protected operation must retain at least one grant containing no selected variables.

Run `node scripts/bench-coupled-choices.mjs --check` from the repository root after installing dependencies. The script transpiles the standalone TypeScript engine in memory. It checks the current source hash, input dimensions, oracle results, status, states, cache hits, component counts and serialized output hash against [the recorded run](../benchmarks/results/coupled-choices.json). Replay checks the recorded sample counts and medians for internal consistency. Fresh timings can vary and have no pass threshold. No cluster, external service or package build is used.

## Observed results

Median latency fell by a factor of **2.08 to 3.05** across the nine paired synthetic cases. Both versions already used frontier sweeps. Their serialized answers matched in every paired trial, including witness IDs, state counts and cache hits. The four larger, unpaired rows give absolute timings only.

Each version ran twice to warm up, then twelve times per case. The first timed pair ran the previous implementation first and the order alternated thereafter. The JSON includes every timed sample in milliseconds. Each median covers just the solver call, excluding transpilation, case generation, oracle calculation, hashing and validation. Measurements were taken on Node 25.9.0, AMD Ryzen 9 9955HX. JIT compilation, garbage collection and machine load can influence these measurements. They do not predict end-to-end application latency.

| Instance | State cap | States | Previous ms | Current ms | Ratio | Minimum | Optimal sets |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Grid 2 × 100 | 8,000 | 596 | 5.102 | 2.434 | 2.10× | 396 | 610 |
| Grid 3 × 24 | 8,000 | 347 | 2.393 | 1.027 | 2.33× | 177 | 1 |
| Grid 4 × 32 | 8,000 | 991 | 6.224 | 2.589 | 2.40× | 299 | 1 |
| Grid 5 × 40 | 8,000 | 2,524 | 13.512 | 4.426 | 3.05× | 460 | 1 |
| Protected grid 4 × 48 | 8,000 | 1,330 | 8.204 | 3.945 | 2.08× | 453 | 1 |
| Comb 2 × 512 | 8,000 | 2,047 | — | 7.795 | — | 1,533 | Fibonacci(514) |
| Grid 8 × 96 | 50,000 | 41,608 | — | 58.332 | — | 1,616 | 64 |
| Grid 9 × 96 | 50,000 | 50,000 | — | 26.339 | — | budget | — |
| Grid 9 × 96 | 100,000 | 75,699 | — | 70.636 | — | 1,816 | 1 |
| Dense 14 | 8,000 | 56 | 2.898 | 1.065 | 2.72× | 32 | 1 |
| Dense 16 | 8,000 | 29 | 2.001 | 0.802 | 2.50× | 30 | 1 |
| Dense 18 | 8,000 | 76 | 4.477 | 1.991 | 2.25× | 42 | 1 |
| Dense 20 | 8,000 | 122 | 7.365 | 3.028 | 2.43× | 45 | 1 |

The 50,000-state pressure run returned only budget status and statistics. The reference answer in the JSON belongs to the independent oracle. The second run solved that same instance with a higher cap. Each solver call also has a 30-second deadline. Unexpected time exhaustion fails the benchmark.

## Independent checks

- **Weighted rectangular grids.** Each horizontal or vertical adjacency needs one endpoint selected. The protected variant forbids selecting both top endpoints of a vertical edge every third column. The reference enumerates legal column masks, checks horizontal compatibility between adjacent columns and sums counts for tied minimum prefixes. A reverse pass combines prefix and suffix costs, subtracting the shared column once. Taking the minimum per bit value gives every forced and excluded cost. For fixed width this is linear in length, with at most 4^width transitions per column. Each family also checks the transfer recurrence against exhaustive enumeration on two columns.
- **Weighted comb.** Only the upper horizontal rail remains. Equal positive endpoint weights on each rung force one endpoint per rung in an optimum. Omitting two neighboring upper endpoints would uncover a rail edge. The number of valid strings of length 512 is Fibonacci(514), using F(0) = 0 and F(1) = 1. The JSON stores the full decimal count.
- **Dense mixed formulas.** A seeded generator builds a cycle, overlapping three-variable clauses and protected operations with singleton and paired grants. An even-index assignment ensures feasibility. The oracle enumerates every bit mask, up to 1,048,576 assignments at 20 variables.

Each completed solver run must match the reference minimum, count, both conditional minima and classification for every variable. The script independently checks the witness against the original clauses, preservation conditions and cost. The hash of the full conditional table uses catalog order with [excluded, forced] pairs and null for infeasible conditions.

## How the solver chooses a strategy

At the root, independent components still split. For each original connected component of at least 12 variables, the solver tries catalog order and two breadth-first traversals through the constraint incidence graph. It chooses the narrowest of those orders when at most 12 constraints cross any boundary. This heuristic bounds the number of crossing constraints, while the possible residuals of a single multi-grant constraint can still be numerous.

Each constraint enters at its first variable. All nodes at the same depth share the same future variables and unstarted constraints. Equal residual crossing constraints therefore have identical continuations and can share one node. The solver drops the lookup table after each layer and keeps the decision nodes for exact counting and conditional costs. Wider cases retain recursive factorization via the iterative component solver. Budget limits apply to both strategies.

The current solver represents each distinct residual constraint by a numeric ID. It reuses unchanged constraints and scratch arrays when identifying components. For narrow sweeps consisting entirely of two-variable clauses and protected operations with two singleton grants, each crossing constraint can require only one future variable to be selected or omitted. Two bits per live variable represent those obligations. The width limit guarantees that 24 bits suffice. Slots are reused when a variable leaves the frontier. Contradictions remain visible until the variable is decided, preserving the previous solver's state accounting.

## Baseline provenance

The comparison uses the immediately preceding local frontier solver. Its standalone TypeScript source was saved before editing under the ignored path `dist/latency-before/repairChoices.ts`. It has no separate commit. The JSON identifies both sources by SHA-256 after stripping any leading BOM and normalizing CRLF to LF. Both were compiled using the same TypeScript options. The earlier prototype predating frontier sweeps contributes no samples to this comparison.

With that snapshot available, run `node scripts/bench-coupled-choices.mjs --baseline=dist/latency-before/repairChoices.ts` to repeat the paired experiment. Adding `--write` replaces the recorded comparison only if the previous source hash matches the frozen baseline. A clean checkout can replay all current answers with `--check` and inspect the historical samples, but needs the previous source to remeasure those timings.
