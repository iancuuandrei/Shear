# Checking repair choices against exhaustive search

The [recorded run](../benchmarks/results/repair-choices.json) matched the independent
oracle on **264 small contracts** covering 228,220 edit subsets. A separate
64-component case checked exact counting above JavaScript's safe integer range.
All runs use local YAML, with no cluster, network calls or live authorization checks.

| Inputs | Contracts | Feasible | Infeasible | Ties with a second verified patch |
|---|---:|---:|---:|---:|
| Generated, fixed cases and repository example | 261 | 160 | 101 | 23 |
| Manifest pairs with synthetic requirements | 3 | 3 | 0 | 0 |
| Independent pairs with an analytic answer | 1 | 1 | 0 | 1 |

## Reproduce

From the repository root with dependencies installed, build core and run either mode.

```sh
npm run build:core
npm run benchmark:repairs -- --quick
npm run benchmark:repairs
```

Quick mode takes the first 16 of 256 seeded cases and retains all fixed,
manifest and analytic cases. It prints JSON without writing files. The full run
replaces the recorded JSON only after all assertions pass. The
[script](../scripts/bench-repair-choices.mjs) records the seed, Node version,
platform and SHA-256 of the ordered case IDs, YAML strings and contracts.
Line endings are normalized to LF before generating inputs.

## What is compared

The oracle filters original rule indices, subjects and verbs in ordinary YAML
objects for every subset of up to 12 explicitly priced edits. It joins each
ServiceAccount's RoleBindings to Roles by namespace and name, then checks literal
ConfigMap grants. It uses no Shear graph, grant compiler or solver. It shares the
YAML parser with the implementation. For each feasible contract the benchmark
compares minimum cost, number of optimal edit sets, every edit's frequency
among optima, and the minimum total cost with that edit required or excluded.
A null conditional cost means no feasible subset meets the condition.

Every primary receipt goes through the public verifier. For feasible plans,
the script compares the entire parsed patch to the oracle's edited objects
and rechecks forbidden and required operations. Ties must yield a distinct
optimal witness with matching YAML and a second valid receipt. Infeasible
plans must have no selection or patch. A budget exit fails the run.

The seeded matrices give two or three service accounts access to three named
ConfigMaps through overlapping Roles. Cases vary allowed edits and weights.
In 52 cases the API infers other access to preserve while the oracle explicitly
protects every non-forbidden cell. Fixed cases cover an already satisfied
contract, restricted edits, a tie, a shared rule and the [release example](../examples/rbac-repair).

The baseline visits edits in ascending cost and catalog order, accepting an
edit only if it preserves required access and reduces the number of matching
forbidden grants. It never backtracks. Among 160 feasible synthetic and example
cases, it matched the optimum 79 times, spent more 57 times and stalled 24 times.
The 57 costlier plans spent 145 extra synthetic cost units in total. These
frequencies depend on the generator and cost distribution.

The three [vendored sources](../benchmarks/corpora/SOURCES.json) are Kubernetes
Dashboard, AWS Cluster Autoscaler and Tekton Pipelines. Each case reserializes
one named Role and its matching RoleBinding, asks to retain ConfigMap get while
removing update and allows unbinding or removing one verb. Both methods found
the cost-three solution on all three. This narrow exercise makes no claim about
the application's actual requirements, complete manifests or deployed access.

The analytic case has 64 independent grants. Each requires one of two unit-cost
removals, so minimum cost is 64 and exactly **18,446,744,073,709,551,616** edit
sets attain it. Forcing or excluding any single edit leaves that cost unchanged.
This tests factorization and decimal count precision. Highly coupled inputs can
require substantially more search.

## Timing

`reviewMs` measures one public review call per case, including parsing, planning,
internal checks, choice analysis and any alternative or conflict generation.
`replayMs` measures a separate primary receipt verification. Generation, exhaustive
search, greedy comparison, external YAML checks and alternative replay are outside
both timers. Percentiles use nearest ranks across cases without warm-up. The
recorded timings describe one local run and are sensitive to machine load.

Run `npm run benchmark:repairs -- --check` to replay the full set of cases against the saved decision evidence without updating measurements. Runtime-dependent timings are excluded from this comparison.
Each stored row contains a digest of the choice results, per-edit consequences and conflict explanation. The runner also verifies the serialized full review for each case. This extra replay is outside the latency measurements.
