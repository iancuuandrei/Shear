# Publication-ready benchmarks

These are the only benchmark statements cleared for external communication (for example to Neo4j), each with the wording it must keep. Anything not listed here should not be quoted. The basis is the [complete audit](COMPLETE_BENCHMARK_AUDIT.md) and its [master table](../benchmarks/results/complete-audit/master-table.csv) (`publicPresentation` = `yes` or `qualified`).

Every number below is bound to a machine-readable artifact by `npm run test:audit`.

## Statements that may be quoted

### Mathematical components

> "Shear's dominator trees, Dinic min-cut, exhaustive and certifying optimal-cut solvers, remediation and security certificate verifiers, security-margin computation and anytime remediation sequencing agreed with independently written reference implementations on every one of several thousand generated instances, including all 4,096 four-vertex digraphs for dominators. Infeasible-to-zero instances were reported as infeasible. A latent defect in bridge certification, found by this validation, has been fixed and re-validated."

- **Must keep:** finite instances; the defect disclosure and its fix ([DEF-DOM-01.md](DEF-DOM-01.md)).
- **Source:** [MATHEMATICAL_CORRECTNESS.md](MATHEMATICAL_CORRECTNESS.md).

### Protected RBAC repair

> "On 264 small contracts, the minimum-cost repair matched exhaustive enumeration of 228,220 edit subsets, and 101 infeasible contracts were reported as infeasible. RBAC authorization decisions matched an isolated Kubernetes v1.32.0 API server on 1,608 original, 204 split and 972 proposal checks."

- **Must keep:** small synthetic contracts; supplied namespaced scope. The API-server comparison is archived and was not re-run in this audit.
- **Source:** [`repair-choices.json`](../benchmarks/results/repair-choices.json), [`rbac-kubernetes-oracle.json`](../benchmarks/results/rbac-kubernetes-oracle.json).

### Cyclonus NetworkPolicy conformance

> "On the 243-cell Cyclonus truth table, Shear's availability verifier made 163 definitive decisions, all correct (51/51 denials, 112 allows), and returned UNVERIFIED for the other 80 (coverage 67.1%). All 80 come from one cause: the verifier requires observed traffic for every workload a policy targets, and the test supplies one flow per cell."

- **Must keep:** coverage; that `UNVERIFIED` is not counted as correct; that the verifier answers an availability question, not the connectivity question.
- **Never say** "243/243".

### Head-to-head on 257 external Kubernetes manifests

> "On 257 external Kubernetes manifests scored on identical bytes, Shear's accuracy (87.9%) was practically equivalent to Trivy's security configuration (87.5%) within ±5 points by a TOST equivalence test, with higher precision (97.7% vs 90.8%) and lower recall (86.5% vs 93.5%). Shear was significantly more accurate than Kubescape (+14.8 points, Holm-adjusted p < 1e-9) and than default-configured KubeLinter and Polaris."

- **Must keep:** that the equivalence does not survive dropping BadPods or flipping disputed labels; configuration dependence.
- **Never say** "beats Trivy", "tied" or "statistically indistinguishable".

### Native and WASM Relate

> "The same Cypher reachability, hop-count and cut queries returned identical result sets on native Relate and Relate WASM for 40 random graphs (160/160) and on every applicable dimension of 9 product-sized tiers. Warm WASM queries ran at about native speed on small graphs and 1.35–2.06× slower on larger synthetic workloads. WASM cold start is slower."

- **Must keep:** result-set identity, not whole-pipeline equivalence; fresh but contended timings.

### Zero-downtime remediation (F7b)

> "On 12 modelled topologies where complete remediation is infeasible without disrupting unobserved workloads, Shear refused every unverifiable cut and reached the best achievable residual with the minimum number of cuts in 12/12 cases, as checked by an oracle that classifies cut safety from raw telemetry."

- **Must keep:** modelled RPS; one stated safety rule; that the original benchmark target was infeasible.

### Security margins

> "Security margins matched exhaustive guard enumeration on all 16 resilience fixtures and all 9 identity-guardrail fixtures."

- **Must keep:** given the extracted guard set.

### Temporal attribution (F8)

> "On four authored histories, bisection identified the commit that introduced the current exposure in 4/4 cases, using 6 queries instead of up to 100; end to end, a full fresh-process run is not faster than a linear scan, because building the history ledger dominates."

- **Must keep:** that query reduction is not wall-clock speedup.

### Admission check

> "The speculative admission check itself takes about 1–2 ms in process (median 1.17 ms, p95 2.21 ms); the CLI command including Node start-up takes about 0.5 s."

- **Never say** "sub-5 ms admission" without saying it is the in-process check.

## Statements that may be quoted only with the stated qualifier

| Statement | Required qualifier |
|---|---|
| S11: 26/26 on multi-hop authored clusters vs 16/26 for `trivy-security` | Authored by the developers; not significant after Holm correction (p = 0.086) |
| F4a: 24/24 Terraform templates vs 16/24 for Trivy default | Authored templates; not significant after Holm (p = 0.29); the 60-row version repeats templates |
| F9: 23/24 guardrail fixtures | One disputed GCP label; the comparator is an internal ablation |
| F6a: 24/24 decided call-graph cases (40/40 with an inventory attestation) | Authored fixtures; coverage 60% under the official contract |
| S14: 12/12 virtual-patch plans optimal | 11/12 instances need a single cut |
| BadPods 128/128 | Three competitor configurations also score 128/128; about 64 distinct specifications |

## Statements that must not be used

| Withdrawn statement | Reason |
|---|---|
| "243/243 Cyclonus" | 80 cells undecided |
| "F6a 40/40" without the contract | 24/40 under the official contract |
| "F7a 24/24", "Shear blocks 9/12 deconfounded negatives vs 0/12" | Confounded fixture; mixed predicates |
| "9/9 exact native/WASM parity" | CVE parity applies to 4 tiers |
| "16/16 dominator bridges" without the definition | 12/16 against the authored fixture |
| VEX-Bench 75/75; F1 60/60 | Label leakage |
| F2 "12/12 vs 0/12 scanners" | Comparator literals |
| F6b "2,681 → 1 (99.96%)" | Constructed reference workload |
| Any "N× faster" cross-tool or ablation ratio: F4a 30.8×, F7a 14.4×, S22a 5.63×, F8 20×, F5 overhead percentages, K8s-scale ratios | Different work, operation counts, or values not in the saved runs |
| S22b "2,133 req/s", S16 "2,315 req/s" as throughput | Attempts including errors |
| "1,000 clusters / 10M assets in 368 KB" as a measured inventory | 10M is a model input |
| Any claim of a statistical tie with Trivy | Inferred from a non-significant test |
| "Shear is more accurate than Trivy" | Not supported |

## Recommended single-paragraph summary

> Shear's graph algorithms (dominators, min-cut, certified optimal cuts, security margins, remediation sequencing) agree with independent reference implementations on several thousand generated instances, with one latent bridge-certification defect disclosed. Its RBAC repair matches exhaustive search and a real Kubernetes API server. On 257 third-party Kubernetes manifests its accuracy is practically equivalent (TOST, ±5 points) to Trivy's security profile, with higher precision and lower recall, and significantly better than Kubescape. Its distinctive capabilities (cross-plane attack paths, guardrail-aware reachability, zero-downtime remediation planning, history bisection) are demonstrated on authored fixtures. No competitor attempts these tasks, and no external ground truth for them exists yet.
