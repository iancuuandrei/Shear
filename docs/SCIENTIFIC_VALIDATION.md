# Scientific validation

This document states how the audit separates evidence from inference. It then reports the full metric set for every benchmark with case-level rows, and the results of treating every perfect score as a hypothesis.

## Evidence rules

1. **Missing evidence is not failure, and abstention is not success.** `UNVERIFIED`, `UNCERTAIN_DYNAMIC`, abstention, error and timeout are never counted correct. Coverage, abstention rate, conditional accuracy and all-case accuracy are reported separately.
2. **Execution is not correctness.** A run that completes says nothing about its answer. Every correctness statement names its reference and how that reference was obtained.
3. **Fresh vs archived.** Archived values are labelled `ARCHIVED` and are never presented as fresh. Every fresh result is reproducible from a script in `benchmarks/independent/`.
4. **Evidence is preserved.** The 1,496 pre-audit evidence files (`benchmarks/results/**`, `benchmarks/*.json`, `benchmarks/corpora/**`) are hashed in [`evidence-manifest.sha256`](../benchmarks/results/complete-audit/evidence-manifest.sha256). `registry.test.mjs` verifies them byte for byte on every run.
5. **Diagnostics are not scores.** A contract variant (for example, supplying an attestation) is reported next to the official result, never instead of it, and only if it is applied label-blind to every case.
6. **Equivalence needs TOST.** "Practically equivalent" requires the 90% paired interval inside a pre-stated ±5 pp. A non-significant test is reported as inconclusive.
7. **Multiplicity.** Holm correction is applied over a declared primary family (69 tests) and a global family (964 tests); Benjamini–Hochberg is secondary.

## Statistical methods

| Quantity | Method | Implementation |
|---|---|---|
| Proportion intervals | Wilson; Clopper–Pearson where noted | [`comparative/stats.mjs`](../benchmarks/independent/comparative/stats.mjs) |
| Paired accuracy difference | Newcombe hybrid-score interval; exact two-sided McNemar | same |
| Equivalence | TOST via 90% Newcombe interval, margin ±5 pp | same |
| Multiplicity | Holm step-down; Benjamini–Hochberg | same |
| Effect size | Risk difference, Cohen's h, discordant odds ratio | same |
| Dependence between cases | Cluster bootstrap over spec families and upstream rule families (10,000 resamples, fixed seed) | same |
| Composition sensitivity | Canonical and spec-family deduplication, leave-one-dataset-out, dataset- and family-balanced macro averages, disputed-label exclusion and flip | [`run-comparative.mjs`](../benchmarks/independent/comparative/run-comparative.mjs) |
| Performance | Median, nearest-rank p95, type-7 IQR, paired bootstrap ratio intervals, rotated order, cold processes | [`perf-stats.mjs`](../benchmarks/independent/performance/perf-stats.mjs) |

The formulas are unit-tested against hand-computed values in [`stats.test.mjs`](../benchmarks/independent/comparative/stats.test.mjs): 11 tests, including invariance to row order and case-ID relabelling.

## Full metric set (generated: [`audit-metrics.csv`](../benchmarks/results/complete-audit/audit-metrics.csv))

Recall and specificity are conditional on a definitive decision. All-case recall is given where abstention occurs.

| Benchmark (variant) | n | Cover. | All-case acc. (Wilson 95%) | Cond. acc. | Prec. | Recall (all-case) | Spec. | F1 | Bal. acc. | MCC |
|---|---:|---:|---|---:|---:|---:|---:|---:|---:|---:|
| Cyclonus (official contract) | 243 | 67.1% | 67.1% (60.9–72.7) | 100% | 100% | 100% (58.3%) | 100% | 100% | 100% | 1.000 |
| Cyclonus (policy-consistent coverage, diagnostic) | 243 | 90.5% | 90.5% (86.2–93.6) | 100% | 100% | 100% (88.0%) | 100% | 100% | 100% | 1.000 |
| F6a (official contract) | 40 | 60.0% | 60.0% (44.6–73.7) | 100% | 100% | 100% | 100% | 100% | 100% | 1.000 |
| F6a (attested inventory, diagnostic) | 40 | 100% | 100% (91.2–100) | 100% | 100% | 100% | 100% | 100% | 100% | 1.000 |
| F7a original (confounded) | 24 | 100% | 100% (86.2–100) | 100% | 100% | 100% | 100% | 100% | 100% | 1.000 |
| F7a deconfounded, path rule | 24 | 100% | 50.0% (31.4–68.6) | 50.0% | 50.0% | 100% | 0% | 66.7% | 50.0% | undefined |
| F7a deconfounded, internet-entry rule | 24 | 100% | 79.2% (59.5–90.8) | 79.2% | 76.9% | 83.3% | 75.0% | 80.0% | 79.2% | 0.585 |
| … undisputed labels only | 22 | 100% | 86.4% (66.7–95.3) | 86.4% | 83.3% | 90.9% | 81.8% | 87.0% | 86.4% | 0.730 |
| F9 (authored labels) | 24 | 100% | 95.8% (79.8–99.3) | 95.8% | 92.3% | 100% | 91.7% | 96.0% | 95.8% | 0.920 |
| External K8s pool (`shear-path`) | 257 | 100% | 87.9% (83.4–91.4) | 87.9% | 97.7% | 86.5% | 93.0% | 91.8% | 89.7% | 0.713 |
| S01 BadPods | 128 | 100% | 100% (97.1–100) | | 100% | 100% | 100% | 100% | 100% | 1.000 |
| S04 Checkov K8s | 34 | 100% | 61.8% (45.0–76.1) | | 85.7% | 33.3% | 93.8% | 48.0% | 63.5% | 0.334 |
| S05 Trivy K8s | 16 | 100% | 93.8% (71.7–98.9) | | 100% | 87.5% | 100% | 93.3% | 93.8% | 0.882 |
| S06 Kubescape Rego | 79 | 100% | 78.5% (68.2–86.1) | | 94.1% | 77.4% | 82.4% | 85.0% | 79.9% | 0.514 |
| S11 authored, 30 (unscoped) | 30 | 100% | 96.7% (83.3–99.4) | | 95.7% | 100% | 87.5% | 97.8% | 93.8% | 0.915 |
| F4a Terraform, 24 unique | 24 | 100% | 100% (86.2–100) | | 100% | 100% | 100% | 100% | 100% | 1.000 |
| S14 virtual patch (optimality, oracle) | 12 | — | 12/12 optimal (75.8–100) | | | | | | | |
| S21/F8 attribution (oracle) | 4 | — | 4/4 (51.0–100) | | | | | | | |

Competitor metrics, paired tests and sensitivity variants are in [COMPETITIVE_POSITIONING.md](COMPETITIVE_POSITIONING.md).

## Perfect scores treated as hypotheses

Every 100% result was checked for:

- ground-truth leakage
- trivial or redundant construction
- confounding
- hardcoded values
- circular validation
- shared implementation between solver and reference
- the treatment of missing evidence

**Construction audit** ([`perfect-score-audit.mjs`](../benchmarks/independent/perfect-score-audit.mjs), [`dataset-construction-audit.csv`](../benchmarks/results/complete-audit/perfect-scores/dataset-construction-audit.csv)). The scan is domain-neutral and never reads Shear output. It searches every token and line for a single feature that reproduces the labels, and it measures near-duplicates and label-spelling identifiers.

| Dataset | n | Perfect single-token separators | Best single-token accuracy | Inputs that spell the label | Finding |
|---|---:|---:|---:|---:|---|
| S11 graph accuracy | 30 | 0 | 80.0% | 3 | No trivial separator |
| S15/F3b CI/CD | 20 | 0 | 75.0% | 3 (`tenant-safe`) | No trivial separator |
| S18/F4b multi-cloud | 24 | 0 | 75.0% | 4 (`hardened-aks`) | No trivial separator |
| S19/F6a call graph | 40 | 0 | 62.5% | 40 (app names `f6-js-tp1-…`) | Labels spelled in identifiers |
| S20/F7a mesh | 24 | **13** (all RBAC/automount tokens) | **100%** | 24 (`mesh-tn3`, `cil-tp1`) | Confounded and labels spelled in identifiers |
| S23/F9 guardrails | 24 | 0 | 66.7% | 0 | No trivial separator |
| S01 BadPods | 128 | 0 | 89.1% (`nothing-allowed-pod`) | 0 | Category name nearly reproduces the label; 64 exec/revshell near-duplicate pairs (spec-family audit) |

**Leakage test** ([`metamorphic-label-leakage.mjs`](../benchmarks/independent/metamorphic-label-leakage.mjs)). Every label-bearing identifier (`tpN`, `tnN`, `safe`, `hardened`, `secure`, …) is renamed to a per-case neutral hash. The engine's complete output must then be identical modulo the renaming: reachable entry→Tier-Zero pairs plus per-workload CVE reachability states. It was identical in 202/202 runs across F7a, F6a (both contracts), F4b, F3b, F9 and S11.

The first run reported 6 differences on Cilium positives. These were an oracle bug: the renaming regex did not treat `=`/`>` as delimiters. The bug was fixed in the oracle and recorded here; the engine was not involved.

**Conclusion.** The identifiers leak the labels into the inputs, but Shear's decisions do not use them. Scanners would not use them either, so the leak does not bias the comparisons. It should still be removed from the fixtures.

**Disposition of each perfect score:**

| Perfect score | Verdict | Evidence |
|---|---|---|
| S01 128/128 | Genuine but easy. Category labels; about 64 effective cases; three competitor configurations also score 128/128 | Construction audit, spec-family audit |
| S11 30/30 | Artefact. Case-specific scope; unscoped 29/30 | Reconstructed head-to-head |
| S13b 75/75 | Leakage | Runner writes labels into the input |
| S14 12/12 | Genuine and independently verified, but small (11/12 need one cut) | Exhaustive oracle |
| S15/F3b 20/20, S18/F4b 24/24 | Survive every check; authored labels only; no peer | Construction + metamorphic |
| S21/F8 4/4 | Independently verified; 3/4 histories have one transition | Transition oracle |
| F2 12/12 | Shear part genuine (= S14); comparator literals | |
| F4a 60/60 | Redundant (24 templates); 24/24 on unique inputs, authored | |
| F6a 40/40 (archive) | Not reproducible under the official contract (24/40). 40/40 only with the inventory attestation | Root causes §2 |
| F7a 24/24 | Confounded | Root causes §3 |
| F7c 16/16 bridges | Definition-dependent (12/16 against the fixture) | Root causes §5 |
| F7c margins 16/16, F9 margins 9/9 (vs exhaustive) | Genuine, given the guard set | Math oracle |
| Cyclonus 163/163 decided | Genuine conditional accuracy at 67.1% coverage | Root causes §1 |
| Math properties (100% agreement) | Genuine on finite instances (DEF-DOM-01 found here, since fixed) | [MATHEMATICAL_CORRECTNESS.md](MATHEMATICAL_CORRECTNESS.md) |
| Native/WASM parity | Genuine on applicable dimensions (22/22, 160/160) | Root causes §9 |

## Circularity and shared implementation

**Removed during this audit:**

- **F7b cut safety.** Earlier this used an engine function; it is now re-derived from raw telemetry.
- **F7c post hoc reference.** The definition chosen after seeing the output is now pre-stated and computed by an independent oracle.

**Remaining, and declared:**

- **Snapshot parsing.** The F8 and S03 oracles compile inputs with Shear's parser, so only reachability and bisection are independent.
- **Guard extraction.** The margin oracles take `extractLatentGuards` output as input.
- **Cyclonus diagnostic.** The coverage variant uses the independent oracle to choose allowed auxiliary peers. That makes it oracle-assisted, which is why it is never a score.
- **Authored fixtures.** Nearly every internal benchmark was written by the engine's developers. Agreement with authored labels is agreement with the developers' intent, not with an external ground truth.

## Effective sample sizes

| Dataset | Recorded rows | Effective sample |
|---|---:|---|
| Pool | 257 | 253 byte-unique inputs, 194 spec families, 39 rule families. Cluster bootstraps widen the `trivy-security` accuracy interval from ±4.5 to ±5.5 pp. |
| BadPods | 128 | About 64 distinct security specifications |
| F4a | 60 | 24 templates |
| S14 | 12 | 11 single-cut instances |
| F8 | 4 | 3 single-transition histories |

Composition sensitivity, including leave-one-dataset-out and dataset- and family-balanced weighting, is reported in [COMPETITIVE_POSITIONING.md](COMPETITIVE_POSITIONING.md).
