# Competitive positioning

All statistics are recomputed from the recorded case-level observations by an independently written scorer.

| File | Contents |
|---|---|
| [`comparative/stats.mjs`](../benchmarks/independent/comparative/stats.mjs) | Statistical functions, tested in [`stats.test.mjs`](../benchmarks/independent/comparative/stats.test.mjs) |
| [`comparative/run-comparative.mjs`](../benchmarks/independent/comparative/run-comparative.mjs) | The scorer |
| [`comparative.json`](../benchmarks/results/complete-audit/comparative/comparative.json), [`all-metrics.csv`](../benchmarks/results/complete-audit/comparative/all-metrics.csv), [`pairwise-tests.csv`](../benchmarks/results/complete-audit/comparative/pairwise-tests.csv), [`sensitivity.csv`](../benchmarks/results/complete-audit/comparative/sensitivity.csv), [`protocol-competitor-matrix.csv`](../benchmarks/results/complete-audit/comparative/protocol-competitor-matrix.csv) | Results |

No scanner was re-run. The recorded runs used Trivy v0.77.0, Kubescape v4.0.21, KubeLinter v0.8.3, Polaris v10.2.7 and Grype v0.122.1 on identical opaque bytes.

## Decision rules (fixed before reading outcomes)

| Topic | Rule |
|---|---|
| Correctness | Abstention, `unverified`, error and timeout are never counted as correct. Coverage is reported separately. |
| Paired test | Exact two-sided McNemar on per-case correctness |
| Primary multiplicity family | Holm over 69 tests: original data, primary Shear variant vs every task-aligned competitor configuration, all scopes. Secondary: Holm over all 964 Shear-vs-competitor tests, and Benjamini–Hochberg. |
| "Better" | Holm p < 0.05 and an accuracy gap of at least 5 pp |
| "Practically equivalent" | Only if the 90% Newcombe paired interval lies inside ±5 pp (TOST). A non-significant p is reported as *inconclusive*, never as a tie. |
| Effect sizes | Paired risk difference with Newcombe 95% CI, Cohen's h, discordant-pair odds ratio, cluster bootstrap (10,000 resamples, seed 20261218) over spec families and upstream rule families |
| Different tasks | Grype is an image/SBOM scanner and abstains on manifests. KubeLinter and Polaris are best-practice linters. None of the five attempts cross-plane paths, call graphs, temporal attribution or guardrail intersection. Such cells are *not comparable*. A tool is never ranked as a loser on a task it does not attempt. |

## External Kubernetes pool (257 manifests: BadPods 128, Checkov 34, Trivy 16, Kubescape Rego 79)

| Tool | Acc. | 95% CI | Prec. | Recall | Spec. | MCC | Coverage |
|---|---:|---|---:|---:|---:|---:|---:|
| `shear-path` | 87.9% | 83.4–91.4 | 97.7% | 86.5% | 93.0% | 0.713 | 100% |
| `trivy-security` | 87.5% | | 90.8% | 93.5% | 66.7% | 0.627 | 100% |
| `polaris-security` | 84.0% | | 94.9% | 84.5% | 83.9% | 0.615 | 99.6% |
| `kube-linter-security` | 80.2% | | 89.4% | 84.5% | 64.9% | 0.465 | 100% |
| `trivy-default-hc` | 79.8% | | 81.9% | 95.0% | 26.3% | 0.299 | 100% |
| `kubescape-security` | 73.2% | | 96.7% | 77.8% | 89.1% | 0.555 | 91.4% |

**Paired comparisons, `shear-path` minus competitor:**

| Competitor | Δ acc. (95% CI) | McNemar p | Holm (primary) | Verdict |
|---|---|---:|---:|---|
| `trivy-security` | +0.4 (−4.2, +4.9) | 1.00 | 1.00 | Practically equivalent (TOST ±5 pp) |
| `polaris-security` | +3.9 (+0.2, +7.7) | 0.053 | 1.00 | Inconclusive |
| `kube-linter-security` | +7.8 (+2.5, +13.1) | 0.0055 | 0.22 | Inconclusive |
| `trivy-default-hc` | +8.2 (+2.5, +13.9) | 0.0065 | 0.25 | Inconclusive |
| `polaris-default-danger` | +12.5 (+7.2, +17.8) | 5.6e-6 | 3.7e-4 | Shear better |
| `kube-linter-default` | +12.8 (+8.6, +17.3) | 2.1e-9 | 1.4e-7 | Shear better |
| `kubescape-security` | +14.8 (+10.5, +19.4) | 7.3e-12 | 4.9e-10 | Shear better |
| `kubescape-default-hc` | +21.8 (+16.6, +27.1) | 4.1e-16 | 2.8e-14 | Shear better |

**Strictly comparable observations** (both tools decided). The Kubescape advantage is not an abstention artefact: +11.5 pp on 235 cases, p = 1.5e-8, cluster bootstrap 9.9–20.1 pp. Against `trivy-security` the result is unchanged: +0.4 pp on 257 cases.

**Sensitivity of the `trivy-security` comparison:**

| Variant | n | Δ acc. | Verdict |
|---|---:|---:|---|
| Original | 257 | +0.4 | Equivalent (TOST) |
| Canonical dedup (exact YAML) | 253 | 0.0 | Equivalent (TOST) |
| Spec-family dedup (drop label conflicts) | 193 | 0.0 | Equivalent (TOST) |
| Spec-family dedup (majority label) | 194 | 0.0 | Equivalent (TOST) |
| Disputed single-rule negatives excluded | 251 | −0.8 | Equivalent (TOST) |
| Disputed negatives flipped to positive | 257 | −1.9 | Inconclusive |
| Leave out BadPods | 125 | 0.0 | Inconclusive (interval too wide) |
| Leave out Checkov / Trivy / Kubescape Rego | 219 / 237 / 178 | 0.0 / +0.4 / −0.6 | Equivalent (TOST) |
| Dataset-balanced (macro) | 4 datasets | −1.2 | Descriptive |
| Family-balanced (39 rule families) | | −2.4 | Descriptive |
| Cluster bootstrap, 194 spec families | | 95% CI −4.4 to +4.5 | |
| Cluster bootstrap, 39 rule families | | 95% CI −5.6 to +5.3 | |
| MCC difference | | 95% CI −0.03 to +0.21 | |

**Interpretation.** Shear and security-configured Trivy reach the same accuracy within ±5 pp. They get there differently: Shear has higher precision and specificity, Trivy higher recall. They disagree on 33 cases (17 vs 16). The equivalence result depends on BadPods and on the treatment of disputed labels.

**Configuration dependence.** Competitors' security configurations beat their defaults by 5–9 pp on the pool, and by up to 50 pp on F7a and S05. Most "Shear better" verdicts are against default configurations. Shear's own path and edge variants differ by 0.8 pp (p = 0.69).

## Per-dataset results (`shear-path`, original data)

| Dataset | n | Shear acc. (95% CI) | Best competitor | Δ | Holm (primary) | Verdict |
|---|---:|---|---|---:|---:|---|
| S01 BadPods | 128 | 100% (97.1–100) | `kube-linter-security`, `polaris-security`, `trivy-security` 100% | 0 | 1.00 | Equivalent (TOST); Shear better vs every default config and `kubescape-security` |
| S04 Checkov K8s | 34 | 61.8% (45.0–76.1) | `trivy-default-hc` 61.8% | 0 | 1.00 | Inconclusive; Shear recall 33% (standalone RBAC YAML) |
| S05 Trivy K8s | 16 | 93.8% (71.7–98.9) | `trivy-security` 100% | −6.3 | 1.00 | Inconclusive |
| S06 Kubescape Rego | 79 | 78.5% (68.2–86.1) | `trivy-default-hc` 81.0% | −2.5 | 1.00 | Inconclusive; Shear better vs `kubescape-security` (+13.9, Holm 0.046) |
| S11 authored, 26 unscoped | 26 | 100% (87.1–100) | `kubescape-default-hc` 73.1% | +26.9 | 0.48 | Inconclusive; Shear better vs flat baseline and the three linter/Kubescape security configs |
| S11 authored, 30 | 30 | 96.7% (83.3–99.4) | `kubescape-default-hc` 73.3% | +23.3 | 0.48 | Inconclusive |
| F4a Terraform, 24 unique templates | 24 | 100% (86.2–100) | `trivy-default-hc` 66.7% | +33.3 | 0.29 | Inconclusive; the 60-row version repeats templates and is invalid for inference |
| F7a mesh (confounded) | 24 | 100% | `trivy-security`, `kube-linter-security` 100% | 0 | — | Invalid: the fixture is confounded |
| F9 guardrails vs internal ablation | 24 | 95.8% (79.8–99.3) | guardrail-blind 54.2% | +41.7 | 0.086 | Inconclusive; the comparator is an ablation |

## The 45 protocol × competitor combinations

Verdict counts from the computed matrix: 37 not comparable, 5 inconclusive, 3 aggregate-only. The audit then applies one override: the four F7 cells with a competitor that attempts the task are invalid, because the F7a fixture is perfectly confounded (see [BENCHMARK_ROOT_CAUSES.md](BENCHMARK_ROOT_CAUSES.md#3-f7a-confounded-mesh-fixtures)).

| Protocol | Trivy | Kubescape | KubeLinter | Polaris | Grype |
|---|---|---|---|---|---|
| F1 CVE reachability | Aggregate only (rule emulation, VEX leak) | Aggregate only | Not comparable | Not comparable | Aggregate only |
| F2 Unpatched containment | Not comparable (0/12 literals) | Not comparable | Not comparable | Not comparable | Not comparable |
| F3 CI/CD supply chain | Not comparable | Not comparable | Not comparable | Not comparable | Not comparable |
| F4 IaC and cross-cloud | Inconclusive (F4a-24: +33.3 pp, Holm 0.29) | Not comparable (abstains on HCL) | Not comparable | Not comparable | Not comparable |
| F5 Pipeline latency | Not comparable (different work) | Not comparable | Not comparable | Not comparable | Not comparable |
| F6 Call-graph reachability | Not comparable | Not comparable | Not comparable | Not comparable | Not comparable |
| F7 Mesh, traffic, resilience | Invalid (confounded) | Invalid (confounded) | Invalid (confounded) | Invalid (confounded) | Not comparable |
| F8 Temporal attribution | Not comparable | Not comparable | Not comparable | Not comparable | Not comparable |
| F9 Identity guardrails | Not comparable | Not comparable | Not comparable | Not comparable | Not comparable |

No F1–F9 cell yields "Shear better" or "competitor better". The protocols mostly measure capabilities the competitors do not have. That shows those capabilities are unique to Shear; it does not show Shear is better at a shared task.

## What survives

**Advantages that survive Holm correction and the 5 pp threshold:**

- **Against Kubescape:** pool vs `kubescape-security` +14.8 pp and vs default +21.8 pp. These survive every deduplication, ground-truth and leave-one-out variant, and the strictly comparable subset.
- **Against default-configured Trivy, KubeLinter, Polaris and Kubescape on BadPods:** +12.5 to +21.9 pp.
- **On the pool:** against KubeLinter default (+12.8 pp) and Polaris default (+12.5 pp).
- **On authored multi-hop attack paths (S11):** against the internal flat baseline and the three security-configured linters and Kubescape (+54 to +65 pp, n = 26).

**Advantages that do not survive:**

- The pool advantage over `trivy-default-hc`.
- Anything against `trivy-security`.
- S11 against Trivy (Holm 0.086).
- F4a (Holm 0.29).
- F9 against its ablation (Holm 0.086).
- Every speed comparison (see [PERFORMANCE_VALIDATION.md](PERFORMANCE_VALIDATION.md)).

**Where Shear is behind or no better:**

- Recall on standalone RBAC YAML (S04: 33% vs 67–72%).
- The Trivy home suite (S05).
- The Kubescape Rego all-case accuracy against Trivy default (−2.5 pp, n.s.).
- Wall-clock speed against KubeLinter and Polaris.

## Disagreements with earlier comparison documents

1. **The earlier claim of a tie with `trivy-security`.** It was inferred from p = 1.00. It is replaced by the TOST result above.
2. **Advantages called "statistically significant".** S11-26 vs `trivy-security` (p = 0.002) and F4a-24 (p = 0.008) are significant only before multiplicity correction.
3. **F7a "9/12 deconfounded negatives blocked vs 0/12".** It mixes decision predicates (see the root-cause document).
4. **Spec-family deduplication.** The prior rule gave 186 families; the independent rule keeps security-relevant fields and gives 194. Both give Δ = 0 against `trivy-security`. All other prior counts match (68/78 cross-checks; the 10 mismatches are these spec-family rows).
5. **Provenance.** The recorded S06 `cases.csv` still holds four comment-salted hashes. The runner resolves them to the true bytes.
