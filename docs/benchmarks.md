# Benchmarks

This is the authoritative description of how Shear is evaluated and what the evidence shows.

- Every figure is recomputed from preserved case-level observations by scorers that share no code with the engine.
- Headline figures are bound to their source artifacts by `npm run test:audit` ([`headline-claims.json`](../benchmarks/results/complete-audit/headline-claims.json)).
- The [master table](../benchmarks/results/complete-audit/master-table.csv) lists every benchmark in the repository with its validity assessment.

**Labels used in this document:**

| Label | Meaning |
|---|---|
| **External** | A third-party public corpus, pinned to an upstream commit |
| **Development fixture** | An external corpus that was used while building Shear (not held out) |
| **Authored** | A scenario written by the Shear developers |
| **Synthetic** | A generated, domain-neutral mathematical instance |
| **Fresh** | Measured in the current evaluation (2026-12-17/18) |
| **Archived** | Quoted from a preserved earlier report |

---

## A. Executive summary

| Area | Result | Status |
|---|---|---|
| External classification | On 253 distinct third-party manifests, Shear has the highest precision (98.3%, 3 false positives), specificity (94.4%), balanced accuracy (90.4%) and MCC (0.718) of all configurations compared. Its accuracy (88.1%) is practically equivalent to Trivy's security profile (TOST, ±5 pp). It is ahead of Kubescape by +15.0 pp (Holm-adjusted). | External, fresh re-scoring |
| Mathematical correctness | 11,471 synthetic instances agree with independent oracles, with 0 disagreements. Dominators are exhaustive over 4,096 four-vertex digraphs. One latent defect (DEF-DOM-01) was found and fixed, then re-validated on 6,250 exhaustive and 2,000 random graphs. | Synthetic, fresh |
| Optimisation and certificates | 264 repair contracts match exhaustive enumeration of 228,220 edit subsets, and all 101 infeasible contracts are identified as infeasible. Certificate verifiers reject four forgery classes. | Synthetic, archived and replayed |
| Reference implementation | 1,608 RBAC authorization decisions match a real Kubernetes v1.32.0 API server | External oracle, archived |
| Constrained remediation | On 12 traffic-aware topologies where full remediation is infeasible without disruption, Shear identifies the infeasibility and reaches the best achievable residual with minimum cuts in 12/12. | Authored, fresh oracle |
| Explicit uncertainty | Cyclonus NetworkPolicy: 163/243 cells decided (67.1% coverage), every decision correct | Development fixture, fresh |
| Cross-runtime consistency | Native vs WASM Relate: 160/160 random-graph result sets and 22/22 applicable tier checks identical | Synthetic + authored, fresh |

---

## B. External comparative evaluation

### Corpus and protocol

| Dataset | Origin | Upstream pin | Cases (distinct) | Label source |
|---|---|---|---:|---|
| BishopFox BadPods | External | `BishopFox/badPods@107e5d8c` | 128 (128) | Directory class (7 privileged categories vs `nothing-allowed`) |
| Checkov Kubernetes checks | External | `bridgecrewio/checkov@e03636b3` | 34 (34) | Upstream PASS/FAIL fixture names, single rule each |
| Trivy Kubernetes checks | External | `aquasecurity/trivy-checks@0385b946` | 16 (16) | Upstream good/bad fixtures |
| Kubescape regolibrary | External | `kubescape/regolibrary@5f8ae7e0` | 79 (75) | Upstream rule test expectations |
| **Pool** | | | **257 recorded (253 distinct)** | |

**Execution:**

- Every tool received identical bytes under opaque file names (`case-NNNN.yaml`). Labels were hidden from every tool.
- Each tool's output went through a frozen adapter to `positive` / `negative` / `abstention` / `error`.
- Scoring was done by [`comparative/run-comparative.mjs`](../benchmarks/independent/comparative/run-comparative.mjs), with statistics in [`stats.mjs`](../benchmarks/independent/comparative/stats.mjs), which is unit-tested.

**Tools and configurations** (case-level runs recorded on 2026-12-17; adapters in [`head-to-head.mjs`](../benchmarks/independent/head-to-head.mjs)):

| Tool | Version | `default` configuration | `security` configuration |
|---|---|---|---|
| Shear | 1.0.0 | `shear-path`: any proven path to a Tier-Zero target | — |
| Trivy | v0.77.0 | Any HIGH/CRITICAL misconfiguration | Allowlist of KSV checks for container escape, host access, dangerous capabilities and RBAC escalation |
| Kubescape | v4.0.21 | Any HIGH/CRITICAL control failure | Allowlist of escape and RBAC controls |
| KubeLinter | v0.8.3 | Default checks | Security-relevant checks only |
| Polaris | v10.2.7 | Any `danger` result | Security checks at `danger` |
| Grype | v0.122.1 | — | Image/SBOM scanner; abstains on manifests and is not ranked |

The `security` configurations were defined by the Shear evaluators to make each scanner's task as close as possible to Shear's. They are reported because they are the fairest comparison, not because they are the scanners' defaults.

### Primary results (253 distinct inputs)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/benchmarks/accuracy-intervals-dark.svg">
  <img src="assets/benchmarks/accuracy-intervals-light.svg" alt="Accuracy with 95% Wilson intervals for each configuration" width="100%">
</picture>

Best observed value per column in **bold**. 95% Wilson intervals. Abstentions count as incorrect in accuracy and are reported in Coverage.

| Configuration | Accuracy (95% CI) | Precision | Recall | Specificity | F1 | MCC | FP | FN | Coverage |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **Shear** | **88.1%** (83.6–91.6) | **98.3%** | 86.4% | **94.4%** | 92.0% | **0.718** | **3** | 27 | 100% |
| Trivy (security) | **88.1%** (83.6–91.6) | 91.6% | 93.5% | 68.5% | **92.5%** | 0.638 | 17 | 13 | 100% |
| Polaris (security) | 84.2% (79.2–88.2) | 95.5% | 84.4% | 84.9% | 89.6% | 0.616 | 8 | 31 | 99.6% |
| KubeLinter (security) | 81.0% (75.7–85.4) | 90.8% | 84.4% | 68.5% | 87.5% | 0.489 | 17 | 31 | 100% |
| Trivy (default) | 79.8% (74.5–84.3) | 82.2% | **95.0%** | 24.1% | 88.1% | 0.271 | 41 | **10** | 100% |
| Polaris (default) | 75.5% (69.8–80.4) | 81.7% | 89.4% | 24.5% | 85.4% | 0.167 | 40 | 21 | 99.6% |
| KubeLinter (default) | 75.1% (69.4–80.0) | 83.7% | 84.9% | 38.9% | 84.3% | 0.243 | 33 | 30 | 100% |
| Kubescape (security) | 73.1% (67.3–78.2) | 97.3% | 77.7% | 90.7% | 86.4% | 0.558 | 4 | 42 | 91.3% |
| Kubescape (default) | 66.0% (60.0–71.6) | 83.3% | 82.4% | 27.9% | 82.9% | 0.102 | 31 | 33 | 91.3% |

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/benchmarks/error-profile-dark.svg">
  <img src="assets/benchmarks/error-profile-light.svg" alt="False positives, false negatives and abstentions per configuration" width="100%">
</picture>

### Paired comparisons (Shear minus competitor, 253 inputs)

| Competitor | Δ accuracy (95% CI) | Exact McNemar p | Holm-adjusted p | Verdict |
|---|---|---:|---:|---|
| Trivy (security) | 0.0 (−4.6, +4.6) | 1.00 | 1.00 | **Practically equivalent** (90% CI −3.8 pp to +3.8 pp, TOST ±5 pp) |
| Polaris (security) | +4.0 (+0.2, +7.9) | 0.053 | 1.00 | Observed lead, not statistically supported |
| KubeLinter (security) | +7.1 (+1.9, +12.5) | 0.011 | 0.38 | Observed lead, not statistically supported |
| Trivy (default) | +8.3 (+2.6, +14.1) | 0.0065 | 0.25 | Observed lead, not statistically supported |
| Polaris (default) | +12.6 (+7.3, +18.1) | 5.6e−6 | 3.7e−4 | **Shear better** |
| KubeLinter (default) | +13.0 (+8.8, +17.6) | 2.1e−9 | 1.4e−7 | **Shear better** |
| Kubescape (security) | +15.0 pp (+10.6, +19.7) | 7.3e−12 | 5.0e−10 | **Shear better** |
| Kubescape (default) | +22.1 (+16.9, +27.5) | 4.1e−16 | 2.8e−14 | **Shear better** |

**How to read this table:**

- **"Shear better"** requires Holm-adjusted p < 0.05 and a difference of at least 5 pp.
- **"Observed lead"** marks a positive difference that does not survive multiplicity correction.
- **The Kubescape advantage** also holds when restricted to the 231 cases both tools decided (+11.7 pp, p = 1.5e−8) and under cluster bootstrap over rule families (+11.0 to +19.9 pp).

### Per-dataset results (Shear vs Trivy security)

| Dataset | n | Shear accuracy | Trivy (sec.) accuracy | Shear precision / recall | Trivy precision / recall |
|---|---:|---:|---:|---|---|
| BadPods | 128 | 100% | 100% | 100% / 100% | 100% / 100% |
| Checkov | 34 | 61.8% | 61.8% | **85.7%** / 33.3% | 63.2% / **66.7%** |
| Trivy checks | 16 | 93.8% | **100%** | 100% / 87.5% | 100% / 100% |
| Kubescape regolibrary | 75 | **78.7%** | 77.3% | **95.9%** / 77.0% | 84.4% / **88.5%** |

On every dataset Shear trades some recall for precision. Its lowest recall is on Checkov, whose positives are mostly standalone `Role`/`ClusterRole` documents with no bound subject. These create no path, so a path-based model reports nothing.

### Capabilities without an external comparator

These tasks are not attempted by any of the compared scanners. Results are on authored scenarios.

| Protocol | Task | Shear result | Origin |
|---|---|---|---|
| S11 | Multi-hop RBAC, container escape and cloud breakout chains | 29/30. On the 26-case unscoped subset Shear scores 26/26 and single-resource scanners 42–73% | Authored |
| F3b / S15 | CI/CD → OIDC → cloud → cluster paths | 20/20 | Authored |
| F4b / S18 | Cross-cloud pivots (Kubernetes + GitHub Actions + Terraform) | 24/24 | Authored |
| F4a | Terraform IaC risk (24 unique templates) | 24/24; Trivy default 16/24 (Holm-adjusted p = 0.29) | Authored |
| F6a / S19 | Function-level CVE reachability (JS, Python, Go, Java) | 24/24 decided under the default contract. 40/40 when the source inventory is attested complete | Authored |
| F9 / S23 | Identity guardrails (Okta, Entra ID, AWS SCP, permission boundaries, GCP deny) | 23/24; the miss is one disputed GCP label | Authored |
| F8 / S21 | Commit attribution by history bisection | 4/4, independently confirmed by a transition oracle | Authored |
| S14 / F2 | Virtual patches for unpatched CVEs | 12/12 optimal plans (exhaustive oracle) | Authored |

**Checks on these results:**

- All of these were checked for label leakage. Renaming every label-bearing identifier left all 202 engine outputs unchanged.
- No single input token separates the labels in any of them except the original F7a mesh set. That set is confounded and is excluded from claims ([root causes](BENCHMARK_ROOT_CAUSES.md#3-f7a-confounded-mesh-fixtures)).

---

## C. Mathematical correctness

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/benchmarks/math-validation-dark.svg">
  <img src="assets/benchmarks/math-validation-light.svg" alt="Instances validated against independent oracles per property" width="100%">
</picture>

**Oracles.** The reference implementations in [`benchmarks/independent/oracles/`](../benchmarks/independent/oracles/) import nothing from the engine:

- breadth-first reachability
- naive (deletion) dominators
- brute-force single-edge and whole-cut bridge sets
- exhaustive cut subsets
- BigInt Edmonds–Karp max flow
- exhaustive guard subsets for security margins
- permutation optima for sequencing

**Instances.** Seeded random digraphs (DAG and cyclic, shared labels, permanent edges, extreme weights) and exhaustive enumerations: all 4,096 four-vertex digraphs for dominators, and 6,250 mixed-remediability multigraphs for bridge certification.

**Results** (after the DEF-DOM-01 fix; [`math-post-fix/math-verification.json`](../benchmarks/results/complete-audit/math-post-fix/math-verification.json)):

| Property | Instances | Disagreements |
|---|---:|---:|
| Reachability and zero-reachability certificates | 400 | 0 |
| Certified bridges (three graph regimes) | 1,400 | 0 |
| Exact single-cut broken-pair counts | 2,167 | 0 |
| Dominator trees (incl. all 4,096 four-vertex digraphs) | 4,396 | 0 |
| Dinic s–t and multi-terminal min cut | 400 | 0 |
| Exhaustive optimal cut | 300 | 0 |
| Certifying optimiser, including infeasible-to-zero | 300 | 0 |
| Certificate verification vs forgeries | 847 | 0 |
| Security margin M* | 300 | 0 |
| Anytime sequencing (exact and surrogate) | 300 | 0 |
| Metamorphic relations | 381 | 0 |
| Determinism | 100 | 0 |
| Relate Cypher reachability vs BFS | 60 | 0 |
| Planner feasibility | 120 | 0 |
| **Total** | **11,471** | **0** |

**DEF-DOM-01.** This validation found a latent defect in bridge certification: a label shared by a removable and a permanent edge could be certified through the permanent edge. It was fixed in isolation. On the same 8,251 generic graphs, the number of violating graphs went from 502 before the fix to 0 after ([DEF-DOM-01.md](DEF-DOM-01.md)). No published benchmark number depended on it.

**Scope.** These results show agreement on finite instances: small graphs of up to about 11 nodes and 16 labels, plus exhaustive small layouts. They are not proofs for all graphs. Guard extraction is treated as input, and the default greedy plan is heuristic: it matched the exhaustive optimum on 112/120 instances. Proven optimality is the certifying optimiser's job.

## D. Optimisation and certificate validation

| Study | Result | Origin | Evidence |
|---|---|---|---|
| Protected-repair optimality | 264 contracts, 228,220 enumerated edit subsets: 160 proven optimal, 101 correctly infeasible | Synthetic + 3 upstream manifests | [`repair-choices.json`](../benchmarks/results/repair-choices.json) |
| Greedy baseline on the same contracts | Optimal on 79/160 feasible contracts; more expensive on 57; stalled on 24 | Synthetic | same |
| Kubernetes API-server differential | 1,608 original, 204 split and 972 proposal decisions; 0 mismatches | External oracle (kube-apiserver v1.32.0 + etcd, pinned hashes) | [`rbac-kubernetes-oracle.json`](../benchmarks/results/rbac-kubernetes-oracle.json) |
| Third-party proposal review | 359/359 expected verdicts; 6 of 36 bundles reported unsupported | Upstream manifests, synthetic requirements | [`rbac-proposals.json`](../benchmarks/results/rbac-proposals.json) |
| Constrained zero-downtime cuts (F7b) | 12/12 best achievable residual with minimum cuts. 0/12 topologies admit a full remediation without disrupting unobserved workloads, and Shear reports this | Authored; independent telemetry-derived oracle | [`f7-f9-independent.json`](../benchmarks/results/complete-audit/math/f7-f9-independent.json) |
| Virtual patching (S14) | 12/12 plans equal the exhaustive minimum | Authored | [`fixture-oracles.json`](../benchmarks/results/complete-audit/fixture-oracles/fixture-oracles.json) |
| Security margins | 16/16 resilience fixtures and 9/9 identity fixtures equal exhaustive enumeration | Authored | [`f7-f9-independent.json`](../benchmarks/results/complete-audit/math/f7-f9-independent.json) |

## E. Cross-runtime consistency

| Check | Result | Origin |
|---|---|---|
| Native vs WASM Cypher result sets on random graphs (reachable pairs, hop counts, out-degree, pairs after cuts) | 160/160 identical; the three oracle-checkable dimensions also equal BFS (120/120) | Synthetic, fresh |
| Native vs WASM on 9 product-sized tiers (shortest-path rows, cut plan, CVE query where an SBOM exists) | 22/22 applicable checks identical; CVE parity applies to 4 tiers | Authored + external inputs, fresh |
| Determinism of solver outputs across repeated runs | 100/100 byte-identical | Synthetic, fresh |

These comparisons cover query result sets and selected pipeline outputs, not every pipeline stage.

## F. Computational performance

**Measurement conditions.** All fresh measurements were taken on 2026-12-17 on one machine (AMD Ryzen 9 9955HX, Windows, Node v25.9.0) while other evaluation jobs were running. Absolute times may be inflated. Ratios use paired, order-rotated runs.

| Measurement | Fresh result |
|---|---|
| Speculative admission check, in process | 1.17 ms median (p95 2.21 ms) |
| Admission check as a cold CLI command | 536 ms median, dominated by Node start-up |
| History bisection, search phase (T = 100 commits) | 6 driver queries; 8.2× faster than a newest-first linear scan and 29.8× faster than a full scan |
| History bisection, end to end in a fresh process | ≈1.0× vs linear, because ledger construction dominates |
| Native vs WASM, warm, 33-node sample cluster | WASM 0.93× of native time |
| Native vs WASM, warm, 1k–50k-node synthetic | WASM 1.35–2.06× slower |
| Native vs WASM, cold start | WASM 260 ms vs native 177 ms process |
| Scaling, 109–10,269 nodes | Ingest ~linear (slope 0.94); path query slope 0.66; 10k nodes: 2.9 s ingest, 94 ms query, 361 MB peak |

**Cross-tool comparisons.** Shear does more work per input than single-resource linters, so no cross-tool speed ratios are claimed. For reference, on 128 BadPods files KubeLinter and Polaris complete faster than the Shear CLI.

The full claim-by-claim review is in [PERFORMANCE_VALIDATION.md](PERFORMANCE_VALIDATION.md).

## G. Dataset provenance

| Category | Datasets | Notes |
|---|---|---|
| External (not used for tuning) | BadPods, Checkov, Trivy checks, Kubescape regolibrary, IAM Vulnerable, CloudGoat, Kubernetes Goat, CNCF manifests, VEX-Bench | Pinned in [`benchmarks/corpora/SOURCES.json`](../benchmarks/corpora/SOURCES.json) |
| External development fixtures (used while building Shear) | Cyclonus NetworkPolicy truth tables, Datadog pathfinding.cloud | Results are regression evidence, not held-out accuracy |
| External reference implementations | Kubernetes API server v1.32.0 | Pinned binary hashes |
| Authored scenarios | S11, F3b, F4a, F4b, F6a, F7a–c, F8, F9, S14 | Written by the Shear developers |
| Synthetic mathematical instances | Random and exhaustive graphs | Seeded and reproducible |

**Deduplication.** The 257 recorded external observations contain four byte-identical manifests. In the Kubescape regolibrary, the same file is the test input for two different rules. The primary analysis keeps one observation per distinct canonical input (253). Spec-family deduplication removes inputs that differ only in names, images and commands, leaving 193–194 inputs. The full inventory is in [`DUPLICATE_INVENTORY.csv`](../benchmarks/results/deduplicated-analysis/DUPLICATE_INVENTORY.csv).

## H. Statistical methodology

| Topic | Procedure |
|---|---|
| Scoring | Correct = definitive outcome equal to the label. Abstention, `UNVERIFIED`, error and timeout are never correct. |
| Intervals | Wilson 95% for proportions; Newcombe hybrid-score interval for paired differences |
| Paired test | Exact two-sided McNemar on per-case correctness |
| Multiplicity | Holm over the primary family (69 tests: primary population, Shear vs every task-aligned competitor configuration, all datasets); Holm over all 964 Shear-vs-competitor tests as a secondary family; Benjamini–Hochberg reported |
| Practical threshold | 5 percentage points of accuracy |
| Equivalence | TOST: the 90% paired interval must lie within ±5 pp. A non-significant test is never reported as equivalence. |
| Dependence | Cluster bootstrap (10,000 resamples, fixed seed) over spec families and upstream rule families |
| Effect sizes | Risk difference, Cohen's h, discordant-pair odds ratio |

**Change of primary population.** An earlier revision of this analysis used the 257 recorded observations as the primary population. It was changed to the 253 distinct inputs after those results were known, to avoid counting byte-identical inputs twice. Both populations are reported below and lead to the same conclusions.

## I. Sensitivity analyses

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/benchmarks/sensitivity-trivy-dark.svg">
  <img src="assets/benchmarks/sensitivity-trivy-light.svg" alt="Sensitivity of the Shear versus Trivy accuracy difference across variants and populations" width="100%">
</picture>

| Variant | 253-input population | 257-row population |
|---|---|---|
| All cases | Δ 0.0 pp (90% CI −3.8, +3.8); equivalent | Δ +0.4 (−3.4, +4.2); equivalent |
| Disputed single-rule negatives excluded | −0.8 (−4.6, +2.9), n = 249; equivalent | −0.8 (−4.5, +2.9), n = 251; equivalent |
| Disputed negatives relabelled positive | −1.6 (−5.4, +2.2); not established | −1.9 (−5.8, +1.8); not established |
| Without BadPods | 0.0 (−7.6, +7.6), n = 125; not established | +0.8 (−6.7, +8.2), n = 129; not established |
| Without Checkov | 0.0 (−3.6, +3.6), n = 219; equivalent | +0.4 (−3.1, +4.0), n = 223; equivalent |
| Without Trivy checks | +0.4 (−3.6, +4.4), n = 237; equivalent | +0.8 (−3.1, +4.8), n = 241; equivalent |
| Without Kubescape regolibrary | −0.6 (−4.2, +3.1), n = 178; equivalent | identical (all duplicates are in that dataset) |
| Dataset-balanced (macro) | −1.2 | −0.9 |
| Rule-family-balanced | −2.4 | −2.3 |
| Spec-family dedup | 0.0 (−4.8, +4.8), n = 193; equivalent | — |

**Robust:** Shear's precision advantage (higher in every variant) and its advantage over Kubescape and default-configured scanners.

**Composition-sensitive:** equivalence with Trivy's security profile. It is not established without BadPods, where both tools are perfect, or with the disputed labels flipped. In none of these variants is either tool significantly more accurate.

Coverage versus conditional accuracy for the verifiers that may abstain:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/benchmarks/coverage-vs-accuracy-dark.svg">
  <img src="assets/benchmarks/coverage-vs-accuracy-light.svg" alt="Coverage versus accuracy of decided cases for Cyclonus and call-graph reachability" width="100%">
</picture>

## J. Limitations and reproducibility

**Limitations:**

- **Authored scenarios.** External accuracy is measured on public scanner test suites whose labels reflect each upstream rule's intent. Shear's distinctive multi-plane capabilities are evaluated on authored scenarios only.
- **Not re-executed here.** The Kubernetes API-server oracle, the live cloud collectors and the external CI linters were not re-run in this evaluation.
- **Finite validation.** The mathematical validation covers small finite instances.
- **Single machine.** All performance figures come from one machine.

The complete list is in [REMAINING_LIMITATIONS.md](REMAINING_LIMITATIONS.md).

**Reproduce:**

```bash
npm run test:benchmark      # scoring, statistics, mathematical properties, DEF-DOM-01 regression
npm run test:audit          # re-runs investigations; checks every published number and evidence integrity
npm run benchmark:audit     # regenerates all evaluation artifacts from preserved observations
npm run benchmark:performance-audit   # fresh timing (about 7 minutes)
```

**Further reading:**

- [Root causes of every corrected result](BENCHMARK_ROOT_CAUSES.md)
- [Statistical validation](SCIENTIFIC_VALIDATION.md)
- [Competitive analysis including all 45 protocol × competitor cells](COMPETITIVE_POSITIONING.md)
- [Complete evaluation record](COMPLETE_BENCHMARK_AUDIT.md)

Historical records are kept for traceability:

- [archived methodology](benchmarks-archived-methodology.md)
- [archived v3 scorecard](benchmark-evidence.md)
- [archive replay](benchmark-review.md)
- [first integrity audit](BENCHMARK_AUDIT.md)
- [prior head-to-head report](BENCHMARK_COMPARISON.md)
