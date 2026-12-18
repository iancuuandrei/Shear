# Remaining limitations

These are the limitations that remain after the complete audit. They are what an independent reader should keep in mind before relying on any Shear benchmark. The earlier [BENCHMARK_LIMITATIONS.md](BENCHMARK_LIMITATIONS.md) is preserved; this document supersedes it where they differ.

## Ground truth

1. **Authored references.** Most internal benchmarks (S11, S14, S15/F3b, S18/F4b, S19/F6a, S20/F7, S21/F8, S23/F9, F4a) were authored by Shear's developers. Agreement with them shows Shear does what its authors intended. It does not show agreement with an external authority.
2. **No held-out external accuracy set with Shear-native labels.**
   - The external manifests (BadPods, Checkov, Trivy and Kubescape fixtures) carry labels for other tools' rules, and several are single-rule labels that contradict general security judgement.
   - VEX-Bench could not be run blind offline.
   - No time-split, held-out production repository was evaluated.
3. **Disputed labels.** Each of these is reported both ways and never resolved in Shear's favour:
   - `f9-tn11` (GCP owner minus `setIamPolicy`)
   - `f7-istio-tn6` (method-subset DENY)
   - `f7-cilium-tp1` (`fromEndpoints: [{}]`)
   - the single-rule negatives in S04/S06
4. **Conformance corpora are development fixtures.** Cyclonus and Datadog guided implementation changes. There is no pre-tuning freeze or holdout receipt.

## Evidence gaps

5. **No live measurements.** No live AWS, Kubernetes, Istio or Cilium oracle run is archived or was run. Collector results are fixture replays.
6. **No archived source revision.** The v3 reports name revision `9d8194ed…`, which is absent from the local object database, so historical behaviour cannot be re-executed exactly.
7. **Not re-run in this audit:**
   - the competitors (case-level data come from the 2026-12-17 reconstruction)
   - the Kubernetes API-server RBAC oracle (needs the pinned binaries)
   - external CI/CD linters (`zizmor`, `actionlint`)
   - `checkov`
   - `osv-scanner`
8. **Packaging test unverified.** The isolated npm-consumer packaging test failed with `ENOTCACHED` because offline npm could not fetch a tarball (`verify-repairs.log`). The other 20 repair-verification checks passed.

## Evaluation contracts that remain mismatched

9. **Cyclonus.** The conformance test scores a connectivity label against an availability verdict. The test in `externalConformance.test.ts` now pins the audited contract (0 wrong, 163 decided, 80 fail-closed `UNVERIFIED`) instead of a 243/243 claim that the API cannot meet. A connectivity-level API or a per-cell contract with full coverage is still needed for a full-coverage test.
10. **F6a.** The official contract omits the source-inventory attestation. Whether real deployments can supply that attestation determines which number (60% or 100% coverage) is relevant in practice.
11. **F7a.** The confounded fixture is still in the repository. Its replacement needs the confounder removed and the Tier-Zero predicate fixed in advance.

## Implementation limitations found

12. **DEF-DOM-01 (resolved 2026-12-18).** A cutId shared with a non-remediable edge could be certified as a bridge. It is now fixed and validated on 8,251 generic graphs ([DEF-DOM-01.md](DEF-DOM-01.md)); the remaining limit is that the validation is exhaustive only for small layouts.
13. **Plan step budget.** `MAX_STEPS = 20` for the default plan, and `maxSteps` 25 for cost-aware objectives. Plans stop at the budget even when zero residual is feasible (S03); the stop is reported as `budget-limited`.
14. **Istio and Cilium semantics.** Not modelled:
    - DENY with `notNamespaces`
    - AuthorizationPolicy port matching on target ports
    - hostNetwork pods bypassing endpoint policies
15. **Standalone RBAC YAML.** Unbound `Role`/`ClusterRole` documents produce no path, so recall on such inputs is low (S04: 33%).

## Statistical limits

16. **Small samples.** Most internal sets have 12–40 cases, so Wilson lower bounds for perfect scores lie between 51% (n = 4) and 91% (n = 40).
17. **Multiplicity.** After Holm correction, only advantages against Kubescape, default-configured tools and internal ablations remain significant. Smaller real differences may exist but are not detectable at these sizes.
18. **Equivalence with Trivy is conditional.** It depends on BadPods, on the treatment of disputed labels, and on comparing against Trivy's security configuration.

## Mathematical scope

19. **Finite instances only.** All mathematical validation uses finite random or small exhaustive instances (≤ 11 nodes, ≤ 16 cuts; exhaustive only for 4-vertex dominators).
20. **Not covered by the mathematical checks:**
    - large graphs
    - `BLOCKED`/`POSSIBLE` evidence states
    - hop bounds above 14
    - optimiser timeouts
    - guard extraction
    - the surrogate risk model's fidelity

## Performance

21. **Contended fresh timings.** Fresh timings were taken on one machine while other audit jobs ran.
22. **Not reproduced.** The archived S12 query latency is not reproduced (94 ms vs 10 ms), and the archived revision is unavailable to explain why.
23. **No equal-work cross-tool comparison.** No cross-tool speed comparison measures equal work. Six historical speed claims are withdrawn.
24. **Scaling exponents.** They come from seven tiers up to about 10k nodes; they are not complexity bounds.

## Working-tree provenance

25. **Prior uncommitted work.** The checkout already contained uncommitted changes from earlier sessions before this audit began, including in `packages/cli` and the benchmark harness code under `packages/core/src/benchmarks`. The detection-engine directories were checked unchanged from `HEAD`: `packages/core/src/engine`, `reachability`, `parser` and `cypher`. This audit modified nothing under `packages/`.
26. **Diff baseline.** The implementation diff for this audit is taken against a snapshot tree of the pre-audit working copy ([`IMPLEMENTATION_DIFF.patch`](../benchmarks/results/complete-audit/IMPLEMENTATION_DIFF.patch)), not against `HEAD`.
