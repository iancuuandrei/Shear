# Shear Benchmarks: Revised Methodology, Results, and Limitations

**Notice on benchmark corrections:** An independent audit of the original v1.0 benchmark suite identified methodological flaws including asymmetric input preparation, hardcoded comparator counts, label leakage in VEX-Bench, permissive Cyclonus assertions, duplicate-input weighting, and unverified residual exposure. All original archived JSON reports (`benchmarks/results/latest.json`, `enterprise-head-to-head.json`, `v2-latest.json`, `v2-head-to-head.json`, `v3-latest.json`, `v3-head-to-head.json`, `v3-wasm-parity.json`) are preserved untouched byte-for-byte for traceability, and every claim has been reconstructed under strict, equivalent-condition, label-blind evaluation.

---

## Navigation

| Document | Contents |
|---|---|
| **[Deduplicated Shear vs. Trivy Comparison](DEDUPLICATED_COMPARISON.md)** | Primary before-and-after comparison across 15 evaluation variants (original, byte/canonical/spec-family dedup, strict comparability, dataset-balanced macro, equal-family weighting, leave-one-dataset-out), exact paired McNemar tests, and cluster-aware bootstrap 95% CIs. |
| **[Duplicate-Input & Hash-Salting Audit](DUPLICATE_AUDIT.md)** | Forensic audit of duplicate inputs, artificial uniqueness remediation, conflicting ground-truth labels, distinct upstream evaluation objectives, and complete traceability ([`DUPLICATE_INVENTORY.csv`](../benchmarks/results/deduplicated-analysis/DUPLICATE_INVENTORY.csv)). |
| **[Full 6-Tool Reconstructed Comparison](BENCHMARK_COMPARISON.md)** | Complete head-to-head evaluation of Shear `1.0.0` vs. Trivy `v0.77.0`, Kubescape `v4.0.21`, KubeLinter `v0.8.3`, Polaris `v10.2.7`, and Grype `v0.122.1` across Kubernetes, Terraform (`F4a`), Service Mesh (`F7a` + deconfounded ablation), 50 real CycloneDX SBOMs, paired latency, and all 23 suites / 9 protocols. |
| **[Independent Integrity Audit](BENCHMARK_AUDIT.md)** | Suite-by-suite integrity audit of the original 23 suites, F1–F9 protocols, and conformance suites. |
| **[Independent Scoring Methodology](BENCHMARK_METHODOLOGY.md)** | Frozen-manifest, label-blind scoring specification, 7-outcome taxonomy (`positive`, `negative`, `abstention`, `unknown`, `unverified`, `error`, `timeout`), Wilson CIs, and paired McNemar + Holm protocol. |
| **[Limitations](BENCHMARK_LIMITATIONS.md)** | Explicit boundaries of current evidence, non-comparable tasks, and outstanding measurements. |
| **[Unsupported Historical Claims](BENCHMARK_UNSUPPORTED_CLAIMS.md)** | Traceable ledger of earlier overstated or contradicted claims and their supported wording. |
| **[Archive Replay & Before/After Table](benchmark-review.md)** · **[Recorded v3 Scorecard](benchmark-evidence.md)** | Byte-verified recomputation of preserved archive reports (`qualification.passed: false` recorded transparently). |

---

## Key Verified Results at a Glance

### 1. External Single-Manifest Kubernetes (`253` Canonical Deduplicated Cases: BadPods 128 + Checkov 34 + Trivy 16 + Kubescape Rego 75)

Every tool received identical raw YAML bytes under opaque filenames (`case-0001.yaml` ..) with zero Shear-only RBAC wrapping and explicit `abstention` for unsupported resource kinds (`Grype` = 100% `abstention`):

| Tool | All-Case Acc | Precision | Recall | F1 | MCC | Specificity | Coverage |
|---|---:|---:|---:|---:|---:|---:|---:|
| **`shear-path`** | **88.1%** | **98.3%** | 86.4% | 92.0% | **0.718** | **94.4%** | 100.0% |
| **`trivy-security`** | **88.1%** | 91.6% | **93.5%** | **92.5%** | 0.638 | 68.5% | 100.0% |
| `polaris-security` | 84.2% | 95.5% | 84.4% | 89.6% | 0.616 | 84.9% | 99.6% |
| `kube-linter-security` | 81.0% | 90.8% | 84.4% | 87.5% | 0.489 | 68.5% | 100.0% |
| `trivy-default-hc` | 79.8% | 82.2% | 95.0% | 88.1% | 0.271 | 24.1% | 100.0% |
| `kubescape-security` | 73.1% | 97.3% | 77.7% | 86.4% | 0.558 | 90.7% | 91.3% |

- **Shear vs. `trivy-security`:** Exact tie in overall accuracy (**88.1% vs. 88.1%**, `16` vs. `16` discordant, McNemar `p = 1.00`; template-cluster bootstrap `[-4.4, +4.3] pp`). Shear is statistically and practically stronger in **precision** (`98.3%` vs. `91.6%`, rule-family bootstrap `[+2.6, +13.0] pp`), while Trivy is statistically and practically stronger in **recall** (`93.5%` vs. `86.4%`, rule-family bootstrap `[-16.0, -1.6] pp`, primarily on standalone unbound `Role`/`ClusterRole` files). Neither demonstrated statistically significant superiority in overall accuracy, F1, or MCC under cluster-aware bootstrap.
- **BadPods sensitivity (`G1`, excluding BadPods, `N = 125`):** `shear-path` and `trivy-security` remain tied in accuracy (**76.0% vs. 76.0%**, `p = 1.00`), with Shear ahead on precision (`95.2%` vs. `81.3%`) and MCC point estimate (`0.562` vs. `0.417`, bootstrap includes 0) and Trivy ahead on recall (`85.1%` vs. `69.0%`) and F1 (`83.1%` vs. `80.0%`). Under dataset-balanced macro weighting (25% per suite), `trivy-security` edges Shear on accuracy (`84.8%` vs. `83.5%`) and F1 (`87.8%` vs. `81.7%`), while Shear leads on precision (`95.4%` vs. `86.9%`) and MCC (`0.683` vs. `0.605`).

### 2. Multi-Resource Cluster Attack Paths, IaC, SBOMs, and Latency

- **Multi-resource cluster paths (`S11`, `26` unscoped internal scenarios):** `shear-path` **100.0%** (`MCC 1.000`) vs. `trivy-default-hc` **73.1%** (`p = 0.0156`), `trivy-security` **61.5%** (`p = 0.00195`), `polaris-security` **46.2%** (`Holm p = 0.0137`), `kubescape-security` & `kube-linter-security` **42.3%** (`Holm p = 0.00708`).
- **Multi-cloud Terraform (`F4a`, `60` cases / `24` unique internal templates):** Shear **100.0%** vs. `trivy-default-hc` **63.3%** (`66.7%` unique, `p = 0.00781`); Kubescape, KubeLinter, Polaris, and Grype abstain on HCL2. *(External labeled Terraform evaluation remains outstanding.)*
- **Real SBOM scanning (`50` CycloneDX SBOMs):** Trivy (`50/50`, `2,845` image-CVEs, `188.9 ms` median) and Grype (`50/50`, `6,639` image-CVEs, `4,818.6 ms` median) perform standalone CVE database matching (`12.4%` mean Jaccard overlap); Shear ingests SBOM + scanner outputs (`11.36 ms` median) for reachability without shipping a standalone CVE database.
- **Equivalent-work latency (`128` BadPods, 1 warmup + 3 rotating repeats):** KubeLinter **132.2 ms** (`968.2/s`), Polaris **238.5 ms** (`536.7/s`), Shear CLI **930.0 ms** (`137.6/s`), Trivy config **4,636.6 ms** (`27.6/s`), Kubescape scan **9,318.2 ms** (`13.7/s`).

### 3. Strict Conformance & Exhaustive Mathematical Verification

- **Cyclonus NetworkPolicy (`243` cells):** Under strict evidence criteria, **163/243 (`67.1%`)** decisions were confirmed (`51/51` denies as `DISRUPTIVE`, `112/192` allows as `VERIFIED`, `0` false denials) and **80/243** were classified as `UNVERIFIED`.
- **F7b Zero-Downtime Traffic-Safe Remediation:** Exhaustive brute-force $2^k$ subset verification confirmed that all 12 original F7b topologies are **mathematically infeasible** for `0%` residual exposure under `strictZeroDisruption` (dormant workloads have zero telemetry). Shear achieved **12/12 feasibility detection** and **12/12 optimal partial solutions** (`50%` exposure reduction, `0` disrupted RPS, `0/12` complete remediation), and **12/12 complete `0%`-residual remediation** on 12 matched feasible synthetic controls with verified 0-RPS telemetry.
- **F7c Dominator Bridges & Security Margin $M^*$:** Brute-force BFS edge-removal verification confirmed **16/16 (`100%`)** exact per-pair zero-detour bridges (`12/16` vs. original fixture expectations, which omitted single-pair hub leaf bridges `w0..w5`) and **16/16 (`100%`)** exact security margins.
- **F7a Service Mesh L7 (`24` cases):** Audit exposed a `100%` `ClusterRoleBinding -> cluster-admin` confounder in the original fixtures; in a deconfounded ablation holding `cluster-admin` constant on negative controls, Shear blocked internet ingress on **9/12** (`6/6` Cilium, `3/6` Istio) vs. **0/12** for Trivy and KubeLinter, surfacing 3 Istio gaps (`tn2`, `tn4`, `tn6`).
- **F9 IdP & Guardrails (`24` cases):** **23/24 (`95.8%`, MCC `0.920`)** vs. guardrail-blind ablation **54.2%** (`p = 0.00195`), `8/9` margin lower bounds; the sole FP (`f9-tn11-gcp-deny-owner-setiampolicy`) reflects an overly simplified fixture label where denying only `projects.setIamPolicy` does not neutralize `roles/owner`.
- **Suite 22d Native vs. WASM Parity (`9` tiers):** Fresh execution achieved **9/9 BFS**, **9/9 Cut**, and **4/4 applicable SBOM CVE tiers** matched with **0 mismatches**.

---

## Machine-Readable Evidence Files

- [`benchmarks/results/deduplicated-analysis/deduplicated-metrics.json`](../benchmarks/results/deduplicated-analysis/deduplicated-metrics.json)
- [`benchmarks/results/deduplicated-analysis/SHEAR_VS_TRIVY_SENSITIVITY.csv`](../benchmarks/results/deduplicated-analysis/SHEAR_VS_TRIVY_SENSITIVITY.csv)
- [`benchmarks/results/deduplicated-analysis/DUPLICATE_INVENTORY.csv`](../benchmarks/results/deduplicated-analysis/DUPLICATE_INVENTORY.csv)
- [`benchmarks/results/deduplicated-analysis/ALL_TOOLS_BY_VARIANT.csv`](../benchmarks/results/deduplicated-analysis/ALL_TOOLS_BY_VARIANT.csv)
- [`benchmarks/results/head-to-head-reconstructed/head-to-head-summary.json`](../benchmarks/results/head-to-head-reconstructed/head-to-head-summary.json)
- [`benchmarks/results/math-and-protocols-reconstructed/f7b-f7c-protocols-summary.json`](../benchmarks/results/math-and-protocols-reconstructed/f7b-f7c-protocols-summary.json)
- [`benchmarks/results/math-and-protocols-reconstructed/s22d-parity-fresh.json`](../benchmarks/results/math-and-protocols-reconstructed/s22d-parity-fresh.json)
- [`benchmarks/cyclonus-observations.json`](../benchmarks/cyclonus-observations.json) · [`benchmarks/math-observations.json`](../benchmarks/math-observations.json) · [`benchmarks/review.json`](../benchmarks/review.json)
