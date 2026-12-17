# What does deleting one verb–resource pair buy?

On 18 synthetic policy changes, the default catalog produced 6 verified optimal repairs.
Enabling `editCosts: { "remove-rule-cell": 1 }` produced 12 (+33.33 percentage points).
All six gains were cases deliberately constructed to need a split. The other 12
outcomes and costs stayed the same. The gain measures expressiveness on this
fixture mix. It cannot estimate how often a team needs a split in production.

## Paired decisions

Each input contains a namespaced Role with one rule and one RoleBinding for
a service account. The rule grants every combination in a square of explicit
verbs and core API resources. The first pair is `get` on `configmaps`, and the
second diagonal pair is `update` on `services`. The 2×2 and 4×4 rules restrict
access to objects named `example`. The 8×8 rule is unrestricted by name and
includes collection verbs. Its cell edits affect all names. Each retained cell
has a required request.

| Change, repeated at each size | Default catalog | With cell edits |
|---|---|---|
| Remove the first pair | Infeasible | Cost 1 |
| Remove the first two diagonal pairs | Infeasible | Cost 2 |
| Remove all `get` permissions | Cost 1 | Cost 1 |
| Forbid a resource absent from the rule | Cost 0 | Cost 0 |
| Remove the first pair with `edits: []` in both arms | Infeasible | Infeasible |
| Both require and forbid the first pair | Infeasible | Infeasible |

For the first two changes, every row and column still has a required permission.
Removing any verb, resource, rule or subject would therefore violate a requirement.
The only available changes that can work are individual cell removals, each
costing one. This establishes the expected optimum independently of the solver.
For the full-row control one verb removal suffices, and positive prices rule out
a cheaper change.

The [script](../scripts/bench-rule-splitting.mjs) serializes and replays every
receipt, including infeasibility proofs. A separate matrix checker reparses
each candidate, verifies the entire binding, Role header, API groups and name
restriction, and compares the union of the rendered rule rectangles to the exact
expected set. It rejects new verbs and resources. Each pass checks 36 receipts
and 504 cells across 18 rendered candidates. This checker shares the YAML library
with Shear and uses no Shear authorization evaluator. It covers these explicit
rules only. No cluster, admission or workload behavior was tested.

## Output size and time

| Matrix | Original YAML bytes | One hole, rules / bytes | Two holes, rules / bytes |
|---|---:|---:|---:|
| 2×2 | 526 | 2 / 628 | 2 / 613 |
| 4×4 | 586 | 2 / 717 | 3 / 845 |
| 8×8 | 707 | 2 / 870 | 3 / 1,030 |

The [recorded run](../benchmarks/results/rule-splitting.json) used Node v25.9.0
on Windows. Each pair had one discarded warmup per arm and five recorded passes,
alternating execution order. Each column below pools 90 observations per arm,
including infeasible cases. Generation includes the adapter's own checks.
Replay measures a second verification after JSON round-trip. Both timers exclude
the external matrix checker and JSON serialization. Receipt sizes include any
embedded candidate and may vary with solver timing fields.

| Median | Default catalog | With cell edits |
|---|---:|---:|
| Generation | 8.605 ms | 10.255 ms |
| Replay | 5.764 ms | 7.635 ms |
| Receipt | 1,896 bytes | 3,423 bytes |

These are local measurements with different mixes of feasible and infeasible
results. The experiment compares two catalogs in the same build. It does not
isolate solver speed or compare historical releases.

After `npm ci`, run `npm run build:core` and `npm run benchmark:splits` to
regenerate the JSON. Use `npm run benchmark:splits -- --quick` for one pass
over all cases without writing results.

Run `npm run benchmark:splits -- --check` to replay the full set of cases against the saved decision evidence without updating measurements. Runtime-dependent timings are excluded from this comparison.
