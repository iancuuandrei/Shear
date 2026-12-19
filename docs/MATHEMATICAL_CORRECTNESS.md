# Mathematical correctness

This document records how Shear's graph and optimisation components were checked against reference implementations that share no code with the engine. Every check is agreement on finite instances. The one exception is the exhaustive enumeration of all 4,096 labelled 4-vertex digraphs for dominators. Finite agreement is evidence, not a proof of correctness for all graphs.

**Reproduce:**

```sh
npm run benchmark:math-verify
node --test benchmarks/independent/oracles/math-properties.test.mjs
```

The first command runs in about 31 s; the test run takes about 12 s.

**Code:**

| File | Contents |
|---|---|
| [`oracles/graph-oracles.mjs`](../benchmarks/independent/oracles/graph-oracles.mjs) | Breadth-first reachability, brute-force single-edge and whole-cut bridge sets, naive vertex dominators, exhaustive cut subsets, BigInt Edmonds–Karp max flow, exhaustive guard-subset margins, permutation optima for anytime sequencing |
| [`oracles/random-graphs.mjs`](../benchmarks/independent/oracles/random-graphs.mjs) | Seeded, domain-neutral generators for DAGs and cyclic digraphs, multi-entry/multi-target, shared cutIds, permanent edges, extreme weights |
| [`oracles/math-properties.test.mjs`](../benchmarks/independent/oracles/math-properties.test.mjs) | Property, metamorphic and determinism tests |
| [`oracles/native-wasm-equivalence.mjs`](../benchmarks/independent/oracles/native-wasm-equivalence.mjs) | Native vs WASM Cypher equivalence |
| [`oracles/f7-f9-independent.mjs`](../benchmarks/independent/oracles/f7-f9-independent.mjs) | Benchmark fixture re-checks |

**Results:**

- [`math-verification.json`](../benchmarks/results/complete-audit/math/math-verification.json) and [`math-verification.csv`](../benchmarks/results/complete-audit/math/math-verification.csv)
- [`counterexamples/`](../benchmarks/results/complete-audit/math/counterexamples/) (minimised)

**Independence.** The oracles import nothing from `@shear/core`; the engine is only the system under test. Declared exceptions:

- The guard set from `extractLatentGuards` is input data for the margin oracle.
- The F7b system-under-test plan uses the engine's telemetry parser.

## Results

| Property | Engine function | Oracle | Instances | Agree | Verdict |
|---|---|---|---:|---:|---|
| Reachable pairs, zero-reachability certificate | `computeExactUnboundedReachability`, `certifyZeroReachability` | BFS per entry | 400 | 400 | Validated |
| Certified bridges (single-edge definition) | `computeAttackDominators().certifiedBridges` | Remove one remediable edge, recount | 400 | 399 | 1 = DEF-DOM-01 |
| Same, no permanent edges | | | 400 | 400 | Validated |
| Same, stress with shared permanent edges | | | 600 | 597 | 3 = DEF-DOM-01 |
| "Exact" single-cut broken-pair counts | `exactSingleCutPairCounts` | Remove whole cut, recount | 680 / 755 / 670 | 679 / 755 / 669 | 2 = DEF-DOM-01 |
| Dominator tree | `computeDominatorTree` (Lengauer–Tarjan) | Naive deletion definition | 4,396 (incl. all 4,096 4-vertex digraphs) | 4,396 | Validated, exhaustive at n = 4 |
| s–t and multi-terminal min cut | `computeWeightedDinicMinCut`, `computeMultiTerminalWeightedDinicMinCut` | BigInt Edmonds–Karp; arc-subset enumeration on 341 instances | 400 | 400 | Validated (see numerical note) |
| Exhaustive optimal cut | `exhaustiveBruteForceOptimalCut` | Subset enumeration | 300 | 300 | Validated |
| Certifying optimiser | `solveCertifyingOptimalCut` | Subset enumeration incl. infeasible-to-zero instances | 300 | 300 | Validated |
| Certificate verification | `verifyRemediationCertificate`, `verifySecurityCertificate` | Genuine certificates plus four forgery classes | 847 | 847 | Validated |
| Security margin M* | `analyzeSecurityMargin` | Exhaustive guard subsets | 300 | 300 | Validated given the guard set |
| Anytime sequencing, exact mode | `sequenceAnytimeRiskIntegral` | All m! orders, m ≤ 7 | 150 | 150 | Validated |
| Anytime sequencing, additive surrogate | `sequenceAnytimeRiskIntegral` | All m! orders under the surrogate | 150 | 150 | Validated for the surrogate model only |
| Metamorphic relations | several | Invariance (relabel + shuffle, disjoint component, parallel duplicate) | 381 | 377 | 4 = DEF-DOM-01 |
| Determinism | several | Byte equality of repeated runs | 100 | 100 | Validated |
| Relate Cypher reachability | `RelateAttackAnalyzer.runAudit().paths` | BFS pairs within the hop bound | 60 | 60 | Validated |
| Default/cost-aware planner feasibility | `runAudit({computeMinimalCut, objective})` | Subset enumeration | 120 | 120 | Feasibility validated; optimality measured, not asserted |

Every disagreement belongs to one classified engine defect. None is unexplained.

## DEF-DOM-01: a non-remediable edge can certify a bridge

> **Update 2026-12-18: fixed.** The correction, its mathematical justification and the before/after validation (502 → 0 violating graphs out of 8,251; 11,471/11,471 property instances after the fix) are in [DEF-DOM-01.md](DEF-DOM-01.md). The text below is the record as found during the audit; the pre-fix evidence in `complete-audit/math/` is preserved unchanged.

**Component.** `packages/core/src/engine/dominators.ts`, `computeAttackDominators` (`certifiedBridges`, `exactSingleCutPairCounts`).

**Defect.** Edge-split post-dominance is tested over every edge that carries a cutId, including permanent (`remediable: false`) edges. Applying a cut never removes a permanent edge (`isEdgeRemovedByCuts`). A cut whose only dominating edge is permanent is nevertheless certified as a guaranteed zero-detour bridge, with an "exact" broken-pair count, although applying it breaks nothing.

**Minimal reproduction** ([`known-bridge-defect-minimal.json`](../benchmarks/results/complete-audit/math/counterexamples/known-bridge-defect-minimal.json)). Three nodes `e → a → t`:

| Edge | From → to | cutId | Remediable |
|---|---|---|---|
| `p1` | e → a | X | no |
| `r1` | a → t | X | yes |
| `p2` | a → t | Y | no |

The engine certifies X with `edgeIds: ["p1"]`, `guaranteedZeroDetour: true`, exact count 1. Its own reachability function still finds the pair after applying X. This was reproduced independently during the audit with a hand-written BFS.

**Reach.** The trigger is a cutId shared by a permanent edge and a remediable edge. It occurred in 0 of 54 graphs compiled from the benchmark inputs: the F7 topologies, the F9 scenarios, 128 BadPods and 36 CNCF manifests. It is latent for the published benchmarks.

**Classification.** A genuine implementation defect. It was fixed afterwards in a separate, isolated change ([DEF-DOM-01.md](DEF-DOM-01.md)).

## Benchmark fixtures re-checked

Record: [`f7-f9-independent.json`](../benchmarks/results/complete-audit/math/f7-f9-independent.json).

**F7b, 12 topologies.** Cut safety is re-derived from the raw Hubble/Tetragon JSONL with a rule stated in advance. No engine safety function is used, which removes the circularity in the earlier reconstruction.

| Check | Result |
|---|---|
| Zero residual feasible, strict rule | 0/12 |
| Zero residual feasible, lenient rule | 12/12 |
| Shear uses only safe cuts | 12/12 |
| Shear reaches the strict optimum residual (50%) | 12/12 |
| Shear cut count minimal | 12/12 |
| Authored plan cuts an unobserved workload | 12/12 |

**F7c, 16 graphs.**

| Comparison | Agreement |
|---|---:|
| Shear vs single-edge per-pair oracle | 16/16 |
| Shear vs whole-cut per-pair oracle | 16/16 |
| Shear vs fixture | 12/16 |
| Fixture vs maximal-bridge oracle | 16/16 |
| Margins vs exhaustive enumeration and fixture | 16/16 |

**F9 margins.** Equal to exhaustive enumeration 9/9. The authored lower bound is met 8/9; the miss is margin 0 caused by the disputed reachability decision on `f9-tn11`.

**S14, 12 virtual-patch graphs** ([`fixture-oracles.json`](../benchmarks/results/complete-audit/fixture-oracles/fixture-oracles.json)). Authored minima are correct 12/12, and Shear's plans are optimal 12/12. 11 of 12 instances have a single-cut optimum.

**S21/F8, 4 timelines.** Authored culprits equal the last clean→exposed transition 4/4.

**S03, Kubernetes Goat.** Zero residual is feasible; the plan is stopped by a fixed step budget. See [BENCHMARK_ROOT_CAUSES.md](BENCHMARK_ROOT_CAUSES.md#7-s03-incomplete-objective-satisfaction).

## Numerical stability and determinism

**Min-cut precision.** In 9/400 min-cut instances that mix a 1e-6 capacity with capacities of 6e7–1e9, double-precision addition loses the 1e-6 term. The absolute error is ≤ 1e-6 and the relative error is about 1e-15. The returned cut side is still a valid minimum cut. This is a precision observation, not a correctness failure, and the oracle uses BigInt for that reason.

**Determinism.** Repeated calls are byte-identical (100/100) once timing fields are removed. Determinism across Node versions, platforms or the WASM build was not tested.

## Native and WASM equivalence

[`native-wasm-equivalence.json`](../benchmarks/results/complete-audit/math/native-wasm-equivalence.json) runs 40 random generic graphs on `@relate/relate@1.5.0` (native) and `@relate/relate-wasm@1.5.0` across four Cypher result sets: reachable pairs, shortest hop counts, out-degree, and pairs after a cut set.

- 160/160 executions match row for row, with 0 errors and 0 skipped.
- The three dimensions with an oracle also equal BFS (120/120).
- The fresh S22d tier run adds BFS and cut-plan identity on 9/9 product tiers, and CVE identity on the 4/4 tiers where it applies.

This compares Cypher result sets and selected pipeline outputs, not the full Shear pipeline under WASM.

## What is and is not established

**Independently validated on finite instances:**

- dominator trees (exhaustive at n = 4)
- reachability and zero-reachability certificates
- Dinic min cut
- exhaustive and certifying optimal cuts, including infeasibility and partial optima
- certificate verification against four forgery classes
- security margins given a guard set
- anytime sequencing (exact and surrogate)
- determinism
- Relate Cypher reachability
- planner feasibility

**Validated with a defect:** certified bridges and "exact" single-cut counts, correct except DEF-DOM-01.

**Not established:**

- correctness for all graphs
- graphs larger than about 11 nodes and 16 cuts
- `BLOCKED`/`POSSIBLE` evidence states
- hop bounds beyond 14
- the certifying optimiser's timeout and node-limit paths
- correctness of guard extraction (`extractLatentGuards`)
- whether the additive surrogate matches true graph risk
- optimality of the default greedy plan, which reached the exhaustive optimum on 57/60 (min-cost) and 55/60 (unweighted) instances; 2/120 plans contained a redundant cut
- full-pipeline WASM equivalence
