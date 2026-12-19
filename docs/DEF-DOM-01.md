# DEF-DOM-01: bridge certification through non-removable edges

**Status: fixed and independently validated (2026-12-18).**

| | |
|---|---|
| Component | `packages/core/src/engine/dominators.ts`, `computeAttackDominators` |
| Outputs affected | `certifiedBridges`, `exactSingleCutPairCounts` |
| Found by | Independent property testing during the benchmark audit ([MATHEMATICAL_CORRECTNESS.md](MATHEMATICAL_CORRECTNESS.md)) |
| Evidence | [`def-dom-01-validation.json`](../benchmarks/results/complete-audit/def-dom-01/def-dom-01-validation.json) · [`math-post-fix/`](../benchmarks/results/complete-audit/math-post-fix/) · pre-fix record preserved in [`math/`](../benchmarks/results/complete-audit/math/), hash-pinned by [`pre-fix-math-evidence.sha256`](../benchmarks/results/complete-audit/def-dom-01/pre-fix-math-evidence.sha256) |

## The problem, stated without security vocabulary

Let *G = (V, E)* be a directed multigraph. Each edge *e* has an optional label *cut(e)* and a flag *removable(e)*. Applying a label *c* deletes exactly the edges

  *R(c) = { e ∈ E : cut(e) = c ∧ removable(e) }*.

This is the semantics of `isEdgeRemovedByCuts`, used by every reachability and certificate function in the engine. Given a set of active source–target pairs *P*, a label *c* is a **certified bridge** for a pair *(s, t) ∈ P* when some single edge of *c* lies on every *s → t* path. Then deleting that edge, and therefore applying *c*, disconnects the pair.

The engine decides this with Lengauer–Tarjan post-dominators on the edge-split graph. Every edge *e* is replaced by a vertex *x_e*, and *c* dominates *(s, t)* if some *x_e* with *e* in *c* post-dominates *s* with respect to *t*.

## Violated invariant

**Soundness.** For every certified bridge *c* and every pair it claims to dominate, *t* is unreachable from *s* in *G − R(c)*.

**Exactness.** If `exactSingleCutPairCounts[c] = k`, then applying *c* disconnects exactly *k* active pairs.

The implementation tested dominance over *all* edges carrying label *c*, including non-removable ones. A non-removable edge *e* can post-dominate *s* while *e ∉ R(c)*, so applying *c* leaves it in place. The engine then certified a bridge whose application breaks nothing. The same edges also entered the per-target multiplicity count that decides whether a single-cut count is "exact".

## Minimal counterexample (preserved)

Three vertices, three edges:

| Edge | Arc | Label | Removable |
|---|---|---|---|
| p1 | e → a | X | no |
| r1 | a → t | X | yes |
| p2 | a → t | Y | no |

*(e, t)* is reachable. *x_p1* post-dominates *e*, so the old implementation certified *X* with witness `p1`, `guaranteedZeroDetour: true` and exact count 1. But *R(X) = {r1}*, and *p2* still connects *a* to *t*, so applying *X* breaks nothing. The record is in [`known-bridge-defect-minimal.json`](../benchmarks/results/complete-audit/math/counterexamples/known-bridge-defect-minimal.json), and the regression test is `def-dom-01.test.mjs`.

## Correction

When indexing edges by label, only edges in *R(c)* are registered as candidate witnesses: `remediable !== false` and a non-empty `cutId`, the same predicate as `isEdgeRemovedByCuts`. Non-removable edges stay in the graph. They still route paths and still participate in the edge-split dominator trees, but they can no longer witness dominance for a label, or count towards its multiplicity.

**Justification.**

1. **Soundness.** If a certified witness *e ∈ R(c)* post-dominates *s* in the edge-split graph, every *s → t* path uses *e*. Deleting *R(c) ∋ e* therefore disconnects the pair.
2. **Completeness for the single-edge definition.** If some *e ∈ R(c)* lies on every *s → t* path, *x_e* post-dominates *s*. The restricted index still contains *e*, so *c* is certified. Excluding non-removable edges therefore removes only unsound certifications, never sound ones.
3. **Exactness.** The multiplicity test now counts only edges that applying *c* deletes, which is the quantity the exactness argument assumes.

The change is one guarded block inside the indexing loop. It is generic: no fixture, label name or domain concept is special-cased. No other function was modified.

## Validation

**Independent oracle.** [`graph-oracles.mjs`](../benchmarks/independent/oracles/graph-oracles.mjs) shares no code with the engine. For each label it computes, by brute-force BFS, the pairs broken by deleting each single removable edge (the per-pair single-edge definition) and by applying the whole label. The invariant checker is [`def-dom-01-oracle.mjs`](../benchmarks/independent/oracles/def-dom-01-oracle.mjs).

**Both builds measured on the same 8,251 generic graphs** ([`def-dom-01-validation.mjs`](../benchmarks/independent/oracles/def-dom-01-validation.mjs)):

| Graph family | Graphs | Violating before the fix | Violating after |
|---|---:|---:|---:|
| Minimal counterexample | 1 | 1 | 0 |
| Exhaustive: e→a ×2, a→t ×2, e→t; every slot absent or {X, Y} × {removable, permanent} | 3,125 | 48 | 0 |
| Exhaustive: two-branch diamond e→a, a→t, e→b, b→t, a→b; same slot states | 3,125 | 332 | 0 |
| Random digraphs, 5–9 vertices, 50% label sharing, 40% permanent edges | 2,000 | 121 | 0 |
| **Total** | **8,251** | **502** | **0** |

Before the fix, 80 certifications claimed pairs that applying the label did not break, and 521 witnesses were not removable by their label.

**Earlier properties still hold, now with no tolerated failure class** ([`math-post-fix/math-verification.json`](../benchmarks/results/complete-audit/math-post-fix/math-verification.json)). All 19 property checks agree with their oracles on 11,471 instances. This includes the stress families with shared permanent edges and the metamorphic relations (relabelling, disjoint components, parallel duplicates), which previously failed only in this defect class. Dominator trees still match on all 4,096 four-vertex digraphs. The F7c fixtures are unchanged (16/16 under the per-pair definition).

**Permanent regression tests (in `npm run test:benchmark`):**

- [`def-dom-01.test.mjs`](../benchmarks/independent/oracles/def-dom-01.test.mjs): the minimal counterexample, three variants (permanent witness upstream, downstream, and a label consisting only of a permanent edge, alongside a genuine bridge that must still be certified), both exhaustive families and the random family.
- In [`math-properties.test.mjs`](../benchmarks/independent/oracles/math-properties.test.mjs), the former `todo` test now passes, and the stress and metamorphic properties require zero failures.

On the build compiled from the unfixed source, all five `def-dom-01.test.mjs` tests fail. That confirms they detect the defect.

**Product test suites.** `npm test` (Vitest, core and CLI) gives 219/220, identical before and after the fix. The single failure is the known Cyclonus strict gate, which is unrelated.

## Scope of the claim

Correctness is demonstrated by exhaustive enumeration of two edge-slot layouts and by randomised testing on small graphs, together with the proof sketch above. It is not a machine-checked proof for all graphs.

None of the 54 graphs compiled from the benchmark inputs contains a label shared between removable and permanent edges. No previously published benchmark number changes because of this fix.
