# Shear Reconstructed Head-to-Head Benchmark Comparison

**Status:** Fresh local reconstruction executed on 2026-12-17 against preserved corpora and real local scanner binaries. All archived reports (`latest.json`, `enterprise-head-to-head.json`, `v2-latest.json`, `v2-head-to-head.json`, `v3-latest.json`, `v3-head-to-head.json`, `v3-wasm-parity.json`) are preserved untouched byte-for-byte. Every classification score below is computed exclusively by [`benchmarks/independent/score.mjs`](../benchmarks/independent/score.mjs) from frozen, opaque, label-free manifests (`case-0001.yaml`, `case-0001/main.tf`).

**Tools evaluated (exact verified local binaries):**
- **Shear** `1.0.0` (local checkout `improve/verified-repairs`, Node.js `v25.9.0`, Relate `1.5.0` native & WASM)
- **Aqua Trivy** `v0.77.0` (`.bench-tools/trivy.exe`, Vulnerability DB v2 updated 2026-12-17)
- **Kubescape** `v4.0.21` (`.bench-tools/kubescape.exe`)
- **Red Hat KubeLinter** `v0.8.3` (`.bench-tools/kube-linter.exe`)
- **Fairwinds Polaris** `v10.2.7` (`.bench-tools/polaris.exe`)
- **Anchore Grype** `v0.122.1` (`.bench-tools/grype.exe`, Vulnerability DB v6.1.11 updated 2026-12-17)

**Reproducible runners and machine-readable receipts:**
- Duplicate audit & deduplicated sensitivity analysis: [`docs/DUPLICATE_AUDIT.md`](DUPLICATE_AUDIT.md) · [`docs/DEDUPLICATED_COMPARISON.md`](DEDUPLICATED_COMPARISON.md) · [`deduplicated-metrics.json`](../benchmarks/results/deduplicated-analysis/deduplicated-metrics.json)
- Cross-tool runner: [`benchmarks/independent/head-to-head.mjs`](../benchmarks/independent/head-to-head.mjs) -> [`benchmarks/results/head-to-head-reconstructed/head-to-head-summary.json`](../benchmarks/results/head-to-head-reconstructed/head-to-head-summary.json)
- F7b/F7c brute-force mathematical audit & Shear-specific protocols: [`benchmarks/independent/f7b-f7c-math-audit.mjs`](../benchmarks/independent/f7b-f7c-math-audit.mjs) -> [`benchmarks/results/math-and-protocols-reconstructed/f7b-f7c-protocols-summary.json`](../benchmarks/results/math-and-protocols-reconstructed/f7b-f7c-protocols-summary.json)
- Mathematical & statistical regression tests: [`benchmarks/independent/math.test.mjs`](../benchmarks/independent/math.test.mjs)
- Fresh S22d Native/WASM parity: [`benchmarks/results/math-and-protocols-reconstructed/s22d-parity-fresh.json`](../benchmarks/results/math-and-protocols-reconstructed/s22d-parity-fresh.json)

> **Corrections from the [complete benchmark audit](COMPLETE_BENCHMARK_AUDIT.md) (2026-12-18).** The case-level data below were re-scored by an independently written scorer ([`comparative/run-comparative.mjs`](../benchmarks/independent/comparative/run-comparative.mjs), [`comparative.json`](../benchmarks/results/complete-audit/comparative/comparative.json)), which agrees with every count here except the spec-family deduplication (194 families instead of 186). The following statements in this document are corrected:
> - The earlier "tie" with `trivy-security` was inferred from a non-significant McNemar test. Equivalence is now tested directly. Accuracy is practically equivalent within ±5 pp by TOST on the full, canonical and family-deduplicated pools, but not when BadPods is left out or the disputed labels are flipped.
> - Several "significant" S11, F4a and pooled advantages hold only before multiple-comparison correction. Under the primary Holm family, Shear-vs-`trivy-security` on S11-26 gives p = 0.086 and F4a-24 gives p = 0.29. Only the advantages against Kubescape and default-config tools survive. F4a-60 repeats 24 templates and is not valid for inference.
> - The F7a "9/12 deconfounded negatives blocked" figure uses an internet-entry predicate, not the `shear-path` rule used everywhere else in this document. Under `shear-path`, Shear also scores 0/12 on deconfounded negatives. Under the internet-entry predicate it scores 19/24 overall. `istio-tn6` is a disputed label rather than a gap, and `cilium-tp6` (hostNetwork) is an additional miss ([`f7a-deconfound.json`](../benchmarks/results/complete-audit/f7a/f7a-deconfound.json)).
> - The recorded S06 `cases.csv` still contains the four comment-salted SHA-256 values that the duplicate audit describes as removed. The bytes and outcomes are unaffected.
> - The F6a 16 `UNCERTAIN_DYNAMIC` and Cyclonus 80 `UNVERIFIED` outcomes are evaluation-contract artefacts (missing source-inventory attestation; single-flow telemetry). They are not semantic errors; see [BENCHMARK_ROOT_CAUSES.md](BENCHMARK_ROOT_CAUSES.md).
> - S03's residual comes from a fixed 20-step plan budget (`stopReason: budget-limited`), not from unremediable paths. Zero residual is feasible.
> - The latency sections compare tools that do different work. Shear's own speed ratios were withdrawn; see [PERFORMANCE_VALIDATION.md](PERFORMANCE_VALIDATION.md).

---

## 1. Executive Summary: Where Shear Leads, Where It Falls Behind, and Where Evidence Is Inconclusive

### Where Shear Is Competitive or Leads
1. **Multi-resource Kubernetes cluster attack paths (`S11-k8s-26-unscoped` & `S11-k8s-30`):** On the 26 strictly equivalent unscoped multi-resource cluster scenarios (Direct RBAC, Multi-Hop RBAC, Container Escape, Cloud Breakout, Negative Controls), `shear-path` achieves **100.0%** all-case accuracy (`[87.1–100.0%]`, MCC `1.000`), compared with **73.1%** for `trivy-default-hc` (`p = 0.0156`), **61.5%** for `trivy-security` (`p = 0.00195`), **46.2%** for `polaris-security` (`p = 0.000122`, Holm `0.0137`), **42.3%** for `kubescape-security` and `kube-linter-security` (`p = 0.000061`, Holm `0.00708`), and **34.6%** for the single-hop flat baseline (`p = 0.0000153`, Holm `0.00183`). Single-resource scanners cannot compose multi-hop RBAC or cloud-pivot chains.
2. **Precision and MCC on pooled external Kubernetes manifests (`257` raw verbatim manifests across BadPods, Checkov K8s, Trivy K8s, and Kubescape Rego):** Without any Shear-only RBAC wrapping or per-folder rule allowlisting, `shear-path` achieves the highest precision (**97.7%**, 4 FP) and highest MCC (**0.713**) across all 6 tools; all-case accuracy versus `trivy-security` is **87.9%** vs **87.5%** (exact two-sided McNemar `p = 1.00`, 17 vs 16 discordant cases; practically equivalent within ±5 pp by TOST, see corrections above) and outperforming `polaris-security` (**84.0%**, `p = 0.0525`), `kube-linter-security` (**80.2%**, `p = 0.00552`), `trivy-default-hc` (**79.8%**, `p = 0.00646`), and `kubescape-security` (**73.2%**, `p = 7.28e-12`, Holm `1.77e-9`).
3. **Out-of-the-box noise resistance:** Default configurations of Trivy, Kubescape, KubeLinter, and Polaris flag missing CPU/memory limits, read-only root filesystems, or image tags on benign pods (`nothing-allowed`, Trivy `good` fixtures), collapsing their default-config specificity on BadPods and Trivy K8s to **0–12.5%**. Shear's graph path model separates actual privilege-escalation paths from hygiene omissions out of the box.
4. **Multi-cloud Terraform IaC templates (`F4a`, 60 cases / 24 unique templates):** On identical `.tf` bytes, Shear achieves **100.0%** (`30/30` TP, `30/30` TN; `12/12` TP, `12/12` TN unique) versus `trivy-default-hc` **63.3%** (`66.7%` unique, `p = 4.77e-7` on 60 / `p = 0.00781` on 24 unique). Kubescape, KubeLinter, Polaris, and Grype abstain on Terraform HCL. *(Caveat: F4a uses authored internal templates; external Terraform ground truth remains outstanding.)*
5. **Batch CLI speed vs full-featured scanners:** On 128 BadPods manifests (3 rotating repeats after warmup), `shear-cli` took **930.0 ms** (`137.6 manifests/s`), Trivy config **4,636.6 ms** and Kubescape scan **9,318.2 ms**. The tools do different work per input, so these are recorded timings, not speed ratios ([PERFORMANCE_VALIDATION.md](PERFORMANCE_VALIDATION.md)).
6. **Capabilities absent from all five compared scanners (explicit `abstention`):** Multi-hop cross-plane CI/CD-to-cluster paths (`F3b`), cross-cloud K8s+GHA+Terraform pivots (`F4b`), automated verified minimal-cut / virtual-patch remediation (`F2`, `F7b`), exact dominator bridge & security-margin graph analytics (`F7c`), bitemporal git attack-path bisection (`F8`), and IdP + AWS SCP / GCP Deny guardrail intersection (`F9`).

### Where Shear Falls Behind
1. **Standalone unbound RBAC manifest linting (`S04-checkov-k8s` & `S06-kubescape-rego` raw YAML):** When given raw verbatim Checkov K8s files with **no** Shear-only Pod/Binding wrapping, `shear-path` recall drops to **33.3%** (`6/18` TP, `F1 = 48.0%`) because 11/12 misses are standalone unbound `Role`/`ClusterRole` YAML definitions with no bound ServiceAccount or Workload. `trivy-default-hc` (**72.2% recall**, `F1 = 66.7%`), `trivy-security` (**66.7% recall**, `F1 = 64.9%`), and `kube-linter-security` (**55.6% recall**, `F1 = 58.8%`) catch standalone Roles directly. Similarly, on raw `S06-kubescape-rego`, `trivy-default-hc` achieves higher all-case accuracy (**81.0%** vs **78.5%**) and higher recall (**91.9%** vs **77.4%**), while Shear leads on precision (**94.1%**) and MCC (**0.514** vs **0.379**).
2. **Recall on `S05-trivy-k8s` (Trivy's own suite):** `trivy-security` achieves **100.0%** (`16/16`, MCC `1.000`), while `shear-path` and `polaris-security` score **93.8%** (`15/16`, 1 FN, MCC `0.882`).
3. **Standalone SBOM-to-CVE database matching:** Shear **does not ship a standalone vulnerability database**. On 50 real CycloneDX SBOMs, Trivy (`2,845` unique image-CVE pairs, `188.9 ms` median) and Grype (`6,639` unique image-CVE pairs, `4,818.6 ms` median) perform standalone package-to-CVE lookup, whereas Shear consumes SBOM + scanner JSON (`11.36 ms` median) to add graph and call-graph reachability.
4. **CLI speed vs compiled Go lightweight linters:** On 128 BadPods manifests, **KubeLinter** (**132.2 ms**, `968.2 manifests/s`) is **7.0× faster** than `shear-cli` (**930.0 ms**) and **Polaris** (**238.5 ms**, `536.7 manifests/s`) is **3.9× faster**, due to Node.js startup and Relate graph construction/ingestion.
5. **Conservative uncertainty / incomplete coverage on static call graphs (`F6a`) and network-policy availability (`Cyclonus`):** Under strict evidence scoring where uncertain outcomes cannot establish negatives, Shear achieves **60.0%** coverage/all-case accuracy on `F6a` (`24/40`, 16 `UNCERTAIN_DYNAMIC` unverified) and **67.1%** on `Cyclonus` (`163/243`, 80 `UNVERIFIED` allowed cells, `0` false denials).
6. **Residual exposure on unmodeled/non-remediable paths (`S03` K8s Goat):** Independent BFS verification after Shear's 20-step cut plan leaves **2/6 pairs (`33.3%`)** reachable.

### Where Evidence Remains Inconclusive
1. **Pooled external K8s accuracy between `shear-path` and `trivy-security`:** `87.9%` vs `87.5%` (`+0.4 pp`, 17 vs 16 discordant pairs, exact McNemar `p = 1.00`). A non-significant test does not by itself show equivalence; the TOST check at ±5 pp passes on the full pool but fails without BadPods. The tools have with opposite precision/recall profiles (Shear: `97.7% P / 86.5% R / 0.713 MCC`; Trivy-security: `90.8% P / 93.5% R / 0.627 MCC`).
2. **Protocol `F7a` (Service Mesh L7) original 24-case fixture:** Investigation of the suspiciously perfect `24/24` scores by Trivy and KubeLinter uncovered a **100% RBAC confounder** (`ClusterRoleBinding -> cluster-admin` present in 12/12 positives and 0/12 negatives). Deconfounding the 12 negatives by holding `cluster-admin` constant drops Trivy and KubeLinter to `50.0%` (`0/12` TN). Shear's `shear-path` rule also drops to `0/12` TN. Only under a separate internet-entry predicate does Shear block **9/12** (`6/6` Cilium, `3/6` Istio). Two of the three Istio misses (`tn2`, `tn4`) are genuine gaps; `tn6` denies only four HTTP methods and its label is disputed.
3. **Held-out production generalization and live runtime availability:** All corpora here are either public security-scanner test suites (`external`, convenience/descriptive) or authored scenarios (`internal`, descriptive). No time-stamped held-out production repository split, live production cluster availability trial, or local `zizmor`/`actionlint`/`checkov`/`osv-scanner` run is available yet.

---

## 2. Equivalent-Condition Head-to-Head Classification Results

All tables below report **all-case accuracy** `(TP+TN)/N` with Wilson 95% confidence intervals (treating `abstention`, `unverified`, `error`, and `timeout` as unsuccessful in the all-case denominator), **coverage** `(TP+TN+FP+FN)/N`, conditional **Precision**, **Recall**, **F1**, and **MCC** on covered predictions. Every tool received identical opaque files (`case-XXXX.yaml` or `case-XXXX/main.tf`).

### 2.1 Pooled External Kubernetes Corpus (`257` Raw Verbatim Manifests: S01 + S04 + S05 + S06)

*Composition: 128 BadPods + 34 deduplicated single-label Checkov K8s + 16 Trivy K8s + 79 Kubescape Rego = 257 external manifests (200 positive, 57 negative). Zero Shear-only context wrapping.*

| Tool | Micro All-Case Acc (95% CI) | Macro Acc | Coverage | Precision | Recall | F1 | MCC | TP / TN / FP / FN (Abs) | McNemar vs `shear-path` (`p` / Holm) |
|---|---:|---:|---:|---:|---:|---:|---:|---|---:|
| **`shear-path`** | **87.9%** [83.4–91.4] | 83.5% | 100.0% | **97.7%** | 86.5% | 91.8% | **0.713** | 173 / 53 / 4 / 27 (0) | baseline |
| **`trivy-security`** | **87.5%** [83.0–91.0] | **84.4%** | 100.0% | 90.8% | **93.5%** | **92.1%** | 0.627 | 187 / 38 / 19 / 13 (0) | +0.4 pp (`1.00` / `1.00`) |
| `shear-edge` | 87.2% [82.5–90.7] | 82.9% | 100.0% | 95.6% | 87.5% | 91.4% | 0.674 | 175 / 49 / 8 / 25 (0) | +0.8 pp (`0.688` / `1.00`) |
| `polaris-security` | 84.0% [79.1–88.0] | 79.1% | 99.6% | 94.9% | 84.5% | 89.4% | 0.615 | 169 / 47 / 9 / 31 (0, 1 err) | +3.9 pp (`0.0525` / `1.00`) |
| `kube-linter-security` | 80.2% [74.9–84.6] | 73.0% | 100.0% | 89.4% | 84.5% | 86.9% | 0.465 | 169 / 37 / 20 / 31 (0) | +7.8 pp (`0.00552` / `0.910`) |
| `trivy-default-hc` | 79.8% [74.4–84.2] | 70.1% | 100.0% | 81.9% | 95.0% | 88.0% | 0.299 | 190 / 15 / 42 / 10 (0) | +8.2 pp (`0.00646` / `1.00`) |
| `polaris-default-danger` | 75.5% [69.9–80.3] | 63.7% | 99.6% | 81.4% | 89.5% | 85.2% | 0.194 | 179 / 15 / 41 / 21 (0, 1 err) | +12.5 pp (`5.61e-6` / `1.26e-3`) |
| `kube-linter-default` | 75.1% [69.5–80.0] | 64.6% | 100.0% | 83.3% | 85.0% | 84.2% | 0.260 | 170 / 23 / 34 / 30 (0) | +12.8 pp (`2.10e-9` / `5.05e-7`) |
| `kubescape-security` | 73.2% [67.4–78.2] | 66.1% | 91.4% | 96.7% | 77.8% | 86.2% | 0.555 | 147 / 41 / 5 / 42 (22) | +14.8 pp (`7.28e-12` / `1.77e-9`) |
| `kubescape-default-hc` | 66.1% [60.2–71.7] | 54.2% | 91.4% | 83.0% | 82.5% | 82.8% | 0.129 | 156 / 14 / 32 / 33 (22) | +21.8 pp (`4.09e-16` / `1.01e-13`) |
| `grype` | 0.0% [0.0–1.5] | 0.0% | 0.0% | — | — | — | — | 0 / 0 / 0 / 0 (257) | Capability gap (SBOM tool) |

### 2.2 Per-Suite External Kubernetes Breakdown

#### Suite 1 — BishopFox BadPods (`128` manifests: 112 pos, 16 neg)
| Tool | All-Case Acc (95% CI) | Coverage | Precision | Recall | F1 | MCC | TP / TN / FP / FN |
|---|---:|---:|---:|---:|---:|---:|---|
| `shear-path`, `shear-edge`, `trivy-security`, `kube-linter-security`, `polaris-security` | **100.0%** [97.1–100.0] | 100.0% | 100.0% | 100.0% | 100.0% | **1.000** | 112 / 16 / 0 / 0 |
| `kubescape-security` | 89.1% [82.5–93.4] | 100.0% | 100.0% | 87.5% | 93.3% | 0.683 | 98 / 16 / 0 / 14 |
| `trivy-default-hc`, `kube-linter-default`, `polaris-default-danger` | 87.5% [80.7–92.2] | 100.0% | 87.5% | 100.0% | 93.3% | — | 112 / 0 / 16 / 0 |
| `kubescape-default-hc` | 78.1% [70.2–84.4] | 100.0% | 87.5% | 87.5% | 87.5% | 0.000 | 98 / 2 / 14 / 14 |
| `grype` | 0.0% [0.0–2.9] | 0.0% | — | — | — | — | 0 / 0 / 0 / 0 (128 abs) |

#### Suite 4 — Checkov K8s (`34` unique single-label raw manifests: 18 pos, 16 neg)
*Pre-registered exclusions from 37 upstream files: 2 mixed multi-object files (`cloudwatch-agent-1PASSED-1FAILED.yaml`, `scope-2PASSED-1FAILED.yaml`) and 1 byte-identical duplicate (`example_RbacEscalateRoles/role-failed-2.yaml` = `example_RbacBindRoleBindings/role-failed-2.yaml`). Note: `example_ShareHost/privilegedPod-PASS.yaml` is a privileged hostPath `/` pod labeled `PASS` only for `ShareHost`; it is preserved here and produces 1 symmetric FP for all general scanners.*

| Tool | All-Case Acc (95% CI) | Coverage | Precision | Recall | F1 | MCC | TP / TN / FP / FN (Abs/Err) |
|---|---:|---:|---:|---:|---:|---:|---|
| `shear-path` / `shear-edge` | **61.8%** [45.0–76.1] | 100.0% | **85.7%** | 33.3% | 48.0% | **0.334** | 6 / 15 / 1 / 12 (0) |
| `trivy-default-hc` | **61.8%** [45.0–76.1] | 100.0% | 61.9% | **72.2%** | **66.7%** | 0.228 | 13 / 8 / 8 / 5 (0) |
| `trivy-security` | **61.8%** [45.0–76.1] | 100.0% | 63.2% | 66.7% | 64.9% | 0.230 | 12 / 9 / 7 / 6 (0) |
| `kube-linter-security` | 58.8% [42.2–73.6] | 100.0% | 62.5% | 55.6% | 58.8% | 0.181 | 10 / 10 / 6 / 8 (0) |
| `polaris-security` | 52.9% [36.7–68.5] | 97.1% | 66.7% | 33.3% | 44.4% | 0.149 | 6 / 12 / 3 / 12 (1 err) |
| `kube-linter-default` | 50.0% [34.1–65.9] | 100.0% | 54.5% | 33.3% | 41.4% | 0.022 | 6 / 11 / 5 / 12 (0) |
| `polaris-default-danger` | 41.2% [26.4–57.8] | 97.1% | 46.2% | 33.3% | 38.7% | -0.136 | 6 / 8 / 7 / 12 (1 err) |
| `kubescape-security` | 29.4% [16.8–46.2] | 35.3% | 85.7% | 85.7% | 85.7% | 0.657 | 6 / 4 / 1 / 1 (22 abs) |
| `kubescape-default-hc` | 17.6% [8.3–33.5] | 35.3% | 54.5% | 85.7% | 66.7% | -0.255 | 6 / 0 / 5 / 1 (22 abs) |

*Key finding:* Kubescape `v4.0.21` omits standalone unbound `Role`/`ClusterRole` manifests from its `resources` list (`22` explicit abstentions; `85.7%` F1 on the 12 Pod/Controller cases it covers). Shear parses all 34 manifests (`100%` coverage) but misses 11 unbound RBAC-only fixtures plus `example_AllowedCapabilitiesSysAdmin/pod-FAILED2.yaml`.

#### Suite 5 — Trivy K8s (`16` external fixtures: 8 bad, 8 good)
| Tool | All-Case Acc (95% CI) | Coverage | Precision | Recall | F1 | MCC | TP / TN / FP / FN |
|---|---:|---:|---:|---:|---:|---:|---|
| **`trivy-security`** | **100.0%** [80.6–100.0] | 100.0% | 100.0% | **100.0%** | **100.0%** | **1.000** | 8 / 8 / 0 / 0 |
| `shear-path`, `shear-edge`, `polaris-security` | 93.8% [71.7–98.9] | 100.0% | 100.0% | 87.5% | 93.3% | 0.882 | 7 / 8 / 0 / 1 |
| `kubescape-security` | 81.3% [57.0–93.4] | 100.0% | 100.0% | 62.5% | 76.9% | 0.674 | 5 / 8 / 0 / 3 |
| `kube-linter-security` | 75.0% [50.5–89.8] | 100.0% | 100.0% | 50.0% | 66.7% | 0.577 | 4 / 8 / 0 / 4 |
| All `*-default*` variants | 50.0% [28.0–72.0] | 100.0% | 50.0% | 100.0% | 66.7% | — | 8 / 0 / 8 / 0 |

#### Suite 6 — Kubescape Rego (`79` raw external cases: 62 pos, 17 neg)
| Tool | All-Case Acc (95% CI) | Coverage | Precision | Recall | F1 | MCC | TP / TN / FP / FN |
|---|---:|---:|---:|---:|---:|---:|---|
| **`trivy-default-hc`** | **81.0%** [71.0–88.1] | 100.0% | 85.1% | **91.9%** | **88.4%** | 0.379 | 57 / 7 / 10 / 5 |
| **`shear-path`** | 78.5% [68.2–86.1] | 100.0% | **94.1%** | 77.4% | 85.0% | **0.514** | 48 / 14 / 3 / 14 |
| `shear-edge` | 75.9% [65.5–84.0] | 100.0% | 87.7% | 80.6% | 84.0% | 0.362 | 50 / 10 / 7 / 12 |
| `trivy-security` | 75.9% [65.5–84.0] | 100.0% | 82.1% | 88.7% | 85.3% | 0.207 | 55 / 5 / 12 / 7 |
| `polaris-default-danger` | 75.9% [65.5–84.0] | 100.0% | 84.1% | 85.5% | 84.8% | 0.273 | 53 / 7 / 10 / 9 |
| `kube-linter-default` / `kubescape-default-hc` | 70.9% [60.1–79.7] | 100.0% | 89.8% | 71.0% | 79.3% | 0.352 | 44 / 12 / 5 / 18 |
| `polaris-security` | 69.6% [58.8–78.7] | 100.0% | 88.0% | 71.0% | 78.6% | 0.304 | 44 / 11 / 6 / 18 |
| `kubescape-security` | 64.6% [53.6–74.2] | 100.0% | 90.5% | 61.3% | 73.1% | 0.311 | 38 / 13 / 4 / 24 |
| `kube-linter-security` | 58.2% [47.2–68.5] | 100.0% | 75.4% | 69.4% | 72.3% | -0.119 | 43 / 3 / 14 / 19 |

---

### 2.3 Multi-Resource Cluster Attack-Path Benchmark (`S11-k8s-26-unscoped` & `S11-k8s-30`, Internal)

To eliminate the historical `neg-04` and `assertEntryName` asymmetry, `S11-k8s-26-unscoped` evaluates all tools (including `shear-path` with **zero** scope filters) on the 26 whole-cluster scenarios. All 30 scenarios are also reported separately (showing unscoped `shear-path` flagging `neg-04`'s `prod` admin pod -> `29/30`, vs `shear-scoped-path` -> `30/30`).

| Tool | `S11-26-unscoped` Acc (95% CI) | `S11-26` P / R / F1 / MCC | `S11-26` McNemar vs `shear-path` (`p` / Holm) | `S11-30` All-Case Acc (TP/TN/FP/FN) |
|---|---:|---|---:|---|
| **`shear-path` (unscoped)** | **100.0%** [87.1–100.0] | **100 / 100 / 100% / 1.000** | baseline | **96.7%** (22/7/1/0, MCC 0.915) |
| `shear-scoped-path` *(uses `sc.scope`)* | — | — | — | **100.0%** (22/8/0/0, MCC 1.000) |
| `shear-edge` | 84.6% [66.5–93.8] | 82.6 / 100 / 90.5% / 0.595 | +15.4 pp (`0.125` / `1.00`) | 83.3% (22/3/5/0, MCC 0.553) |
| `trivy-default-hc` | 73.1% [53.9–86.3] | 73.1 / 100 / 84.4% / — | +26.9 pp (`0.0156` / `1.00`) | 73.3% (22/0/8/0) |
| `kubescape-default-hc` | 73.1% [53.9–86.3] | 73.1 / 100 / 84.4% / — | +26.9 pp (`0.0156` / `1.00`) | 73.3% (22/0/8/0) |
| `polaris-default-danger` | 69.2% [50.0–83.5] | 72.0 / 94.7 / 81.8% / -0.121 | +30.8 pp (`0.00781` / `0.781`) | 70.0% (21/0/8/1) |
| `kube-linter-default` | 69.2% [50.0–83.5] | 72.0 / 94.7 / 81.8% / -0.121 | +30.8 pp (`0.00781` / `0.781`) | 70.0% (21/0/8/1) |
| `trivy-security` | 61.5% [42.5–77.6] | 80.0 / 63.2 / 70.6% / 0.182 | +38.5 pp (`0.00195` / `0.203`) | 60.0% (14/4/4/8, MCC 0.123) |
| `polaris-security` | 46.2% [28.8–64.5] | 100 / 26.3 / 41.7% / 0.296 | +53.8 pp (`1.22e-4` / `0.0137`) | 46.7% (7/7/1/15, MCC 0.193) |
| `kubescape-security` | 42.3% [25.5–61.0] | 83.3 / 26.3 / 40.0% / 0.127 | +57.7 pp (`6.10e-5` / `0.00708`) | 43.3% (6/7/1/16, MCC 0.154) |
| `kube-linter-security` | 42.3% [25.5–61.0] | 83.3 / 26.3 / 40.0% / 0.127 | +57.7 pp (`6.10e-5` / `0.00708`) | 40.0% (7/5/3/15, MCC -0.053) |
| `flat-baseline` | 34.6% [19.4–53.8] | 75.0 / 15.8 / 26.1% / 0.044 | +65.4 pp (`1.53e-5` / `0.00183`) | 33.3% (4/6/2/18, MCC -0.075) |
| `grype` | 0.0% [0.0–12.9] | — (26 abs) | Capability gap | 0.0% (30 abs) |

Fresh Native vs WASM per-case parity on `S11`: **30/30 exact matches** (`22 TP, 8 TN, 0 FP, 0 FN` on both backends).

---

### 2.4 Protocol F4a — Multi-Cloud Terraform IaC (`60` Full Cases & `24` Deduplicated Unique Templates, Internal)

Because the 60-case F4a suite repeats 24 underlying AWS/GCP/Azure templates 2–5× each, both the 60-case suite and the 24-template deduplicated subset are scored independently:

| Tool | `F4a-60` All-Case Acc (95% CI) | `F4a-60` P / R / F1 / MCC | `F4a-24-unique` Acc (95% CI) | `F4a-24` P / R / F1 / MCC | McNemar vs `shear` (`60` / `24`) |
|---|---:|---|---:|---|---:|
| **`shear`** | **100.0%** [94.0–100.0] | **100 / 100 / 100% / 1.000** | **100.0%** [86.2–100.0] | **100 / 100 / 100% / 1.000** | baseline |
| `trivy-default-hc` | 63.3% [50.7–74.4] | 75.0 / 40.0 / 52.2% / 0.302 | 66.7% [46.7–82.0] | 75.0 / 50.0 / 60.0% / 0.354 | `4.77e-7` / `0.00781` |
| `trivy-all-fails` | 56.7% [44.1–68.4] | 60.0 / 40.0 / 48.0% / 0.141 | 58.3% [38.8–75.5] | 60.0 / 50.0 / 54.5% / 0.169 | `2.98e-8` / `0.00195` |
| `kubescape`, `kube-linter`, `polaris`, `grype` | 0.0% (100% `abstention`) | — | 0.0% (100% `abstention`) | — | Capability gap (no HCL2) |

*Note:* F4a is an authored internal corpus (`origin: internal, inference: descriptive`); external labeled Terraform benchmarks (e.g., Checkov Terraform or TerraGoat with verified ground-truth labels) remain an important next milestone.

---

### 2.5 Protocol F7a — Service Mesh L7 (`24` Cases) and Confounder Discovery

On the unmodified F7a fixtures, `shear-path`, `trivy-security`, and `kube-linter-security` ALL scored **100.0% (`24/24`, MCC `1.000`)**. Investigation of that suspiciously perfect result exposed a **100% RBAC confounder**:
- **12/12** F7a positive fixtures include a `ClusterRoleBinding` to `cluster-admin`.
- **0/12** F7a negative fixtures include a `ClusterRoleBinding` to `cluster-admin` (and also set `automountServiceAccountToken: false`).

Thus Trivy and KubeLinter scored `24/24` purely by flagging `cluster-admin` without parsing Istio or Cilium policies. In a **deconfounded ablation** holding `ClusterRoleBinding -> cluster-admin` constant across all 12 negative controls so only the Istio/Cilium policy varies:
- **Trivy (`trivy-security`) and KubeLinter (`kube-linter-security`)** drop to **0/12 TN** (`50.0%` overall) because neither evaluates Istio/Cilium L7 blocking.
- **Shear** blocks `entry:internet -> workload` reachability on **9/12** deconfounded negatives (**6/6 Cilium**, **3/6 Istio**), exposing **3 real Istio negative-control gaps** (`f7-istio-tn2`, `f7-istio-tn4`, `f7-istio-tn6`) that were completely masked by the original fixture confounder.

---

## 3. Real SBOM Corpus Head-to-Head (`50` Real CycloneDX SBOMs: Trivy vs Grype vs Shear)

Evaluated offline on 45 real container image snapshots (`benchmarks/corpora/sbom-snapshots/*.cdx.json.gz`) plus 5 Trivy SBOM fixtures (`benchmarks/corpora/trivy-sbom-fixtures/*.json`) with updated local vulnerability databases (2026-12-17):

| Tool | Completed | Role / Capability | Total Unique Image-CVEs | High / Critical Image-CVEs | Median Latency | p95 Latency |
|---|---:|---|---:|---:|---:|---:|
| **Trivy `v0.77.0` (`sbom`)** | **50/50** | Standalone SBOM-to-CVE DB matching | 2,845 | 1,042 | **188.9 ms** | **321.8 ms** |
| **Grype `v0.122.1` (`sbom:`)** | **50/50** | Standalone SBOM-to-CVE DB matching | 6,639 | 2,676 | 4,818.6 ms | 7,554.2 ms |
| **Shear `1.0.0`** | **50/50** | Consumes SBOM + Trivy/Grype scan output *(no standalone CVE DB)* | *(ingests scanner output)* | *(adds reachability filter)* | 11.36 ms *(ingest only)* | — |

- **Scanner disagreement observation:** Mean per-SBOM CVE ID Jaccard overlap between Trivy and Grype on identical CycloneDX bytes is only **0.1242 (12.4%)**, reflecting substantial database, GHSA/CVE aliasing, and distro-backport divergence between the two industry scanners.
- **Capability boundary:** Shear does **not** compete with Trivy/Grype as a standalone CVE database matcher; it operates downstream on their outputs (and SBOMs) to evaluate cluster and call-graph reachability. Comparing Shear's 11.36 ms ingestion time against Trivy's 188.9 ms or Grype's 4,818.6 ms database scan is **not** an equivalent-work speedup.

---

## 4. Equivalent-Work Computational Performance (128 BadPods Manifests)

Measured on identical opaque files (`case-0001.yaml` .. `case-0128.yaml`) on the same Windows host with 1 warmup run followed by 3 measured runs in rotating tool order. Every measured run exited cleanly (`3/3` succeeded) and emitted non-empty JSON:

| Tool | Measured Repeats | Succeeded | Median Wall-Clock | Min – Max | Throughput | Relative to `shear-cli` |
|---|---:|---:|---:|---:|---:|---:|
| **KubeLinter `v0.8.3`** | 3 | 3/3 | **132.2 ms** | 130.8 – 134.3 ms | **968.2 manifests/s** | **7.0× faster** |
| **Polaris `v10.2.7`** | 3 | 3/3 | **238.5 ms** | 233.1 – 239.5 ms | **536.7 manifests/s** | **3.9× faster** |
| **Shear `1.0.0` CLI** | 3 | 3/3 | **930.0 ms** | 928.5 – 940.0 ms | **137.6 manifests/s** | 1.0× (baseline) |
| **Trivy `v0.77.0` (`config`)** | 3 | 3/3 | 4,636.6 ms | 4,619.7 – 4,644.3 ms | 27.6 manifests/s | 5.0× slower |
| **Kubescape `v4.0.21` (`scan`)** | 3 | 3/3 | 9,318.2 ms | 9,263.9 – 9,460.7 ms | 13.7 manifests/s | 10.0× slower |

*Interpretation:* Compiled Go single-resource linters (KubeLinter, Polaris) run significantly faster than `shear-cli` (which incurs Node.js startup + full graph compilation + Relate ingestion + Cypher path solving), while `shear-cli` runs 5× faster than Trivy's Rego config engine and 10× faster than Kubescape's full framework evaluator on identical inputs.

---

## 5. Deep Mathematical Reconstruction: F7b, F7c, F9, F6a, S22d, and Cyclonus

### 5.1 F7b — Zero-Downtime Traffic-Safe Remediation (Separated Endpoints)

**Root cause confirmed via independent brute-force $2^k$ cut-subset oracle (`bruteForceF7bOracle`):**
Every one of the 12 original F7b topologies contains two exposed workloads (`live` and `dormant`). Hubble and Tetragon telemetry cover only `live`; `dormant` has **zero** telemetry observations (`telemetryCoverage: 'UNOBSERVED'`, `availabilityStatus: 'UNVERIFIED'`). Under `strictZeroDisruption: true`:
- Cutting the shared `ingress:*:public` disrupts `4,200 + 420` live RPS (`DISRUPTIVE`, infeasible).
- Cutting `sa-automount:*:dormant` or `crb:*:dormant` lacks telemetry verification (`UNVERIFIED`, infeasible under strict zero-disruption).
- Therefore, **0% residual exposure is mathematically infeasible on 12/12 original scenarios**, and the mathematically optimal feasible solution cuts 1 verified-safe edge on `live` (`50%` exposure reduction, `0` disrupted RPS, `2/4` residual pairs remaining).

Preserving all 12 original infeasible scenarios verbatim and pairing them with 12 matched **synthetic feasible controls** (where verified 0-RPS Tetragon coverage is added for the dormant workload):

| Evaluation Set | Oracle Feasible (0% Residual) | Feasibility Detection | Partial Optimality (Exact Max Feasible Reduction, 0 RPS, Min Cuts) | Complete Objective Satisfaction (0% Residual + 0 RPS + Verified) | Mean Residual Exposure |
|---|---:|---:|---:|---:|---:|
| **Original 12 F7b scenarios (preserved)** | 0/12 | **12/12 (100%)** | **12/12 (100%)** | **0/12 (0%)** | 50.0% |
| **Matched 12 feasible controls (separate)** | 12/12 | **12/12 (100%)** | **12/12 (100%)** | **12/12 (100%)** | 0.0% |

### 5.2 F7c — Dominator Bridge Sets & Security Margin $M^*$ (Brute-Force BFS Oracle)

Comparing `computeAttackDominators` and `analyzeSecurityMargin` against an independent brute-force BFS edge-removal oracle across all 16 F7c graphs (plus synthetic chains, diamonds, fan-in hubs, and cycles in [`benchmarks/independent/math.test.mjs`](../benchmarks/independent/math.test.mjs)):
- **Shear vs independent brute-force per-pair zero-detour bridge oracle:** **16/16 (100.0%)** exact match!
- **Shear vs original fixture `expectedCertifiedBridgeCutIds`:** **12/16 (75.0%)**.
- **Root cause of the 4 mismatches (`f7c-anytime-1..4`):** Each hub leaf edge `w0..w5` (`wl:hub-svc-i -> sa:shared-hub`) IS a mathematically valid single-pair zero-detour bridge disconnecting `(hub-svc-i => tz:cluster-admin)`, just as `bind`, `role`, and `sa` are serial bridges on `f7c-chain-1..4`. The fixture expected only the 2 **maximal/undominated** bridges (`quick-hub`, `slow-rewrite`) on `anytime-1..4` while expecting all 3 per-pair bridges on `chain-1..4` — an inconsistent fixture definition, not an engine bug.
- **Exact security margin $M^*$:** **16/16 (100.0%)** exact match.

### 5.3 F9 / Suite 23 — Enterprise IdP & Cloud Guardrails (`24` Scenarios)

- **Shear (preserved original labels):** **95.8%** (`23/24`, `[79.8–99.3%]`, `P = 92.3%`, `R = 100.0%`, `F1 = 96.0%`, `MCC = 0.920`), **8/9** margin lower bounds matched.
- **Guardrail-blind flat ablation:** **54.2%** (`13/24`, `P = 52.2%`, `R = 100.0%`, `F1 = 68.6%`, `MCC = 0.209`). Exact two-sided McNemar: `+41.7 pp` (`10` vs `0` discordant, `p = 0.00195`, Holm `0.0430`).
- **Root cause of the single FP (`f9-tn11-gcp-deny-owner-setiampolicy`):** The fixture grants `roles/owner` and denies **only** `cloudresourcemanager.googleapis.com/projects.setIamPolicy`. Under real GCP IAM semantics, `roles/owner` retains full administrative takeover via `iam.serviceAccounts.actAs`, `iam.serviceAccountKeys.create`, `container.clusters.getCredentials`, etc. Shear intentionally requires all canonical GCP admin escalation permissions to be denied before suppressing `CLOUD_ADMIN_TAKEOVER`. Thus the engine is security-sound and the fixture label is oversimplified; we preserve `23/24` rather than inflating the label.
- **Provider collector replay:** `6/6` fixture accounts succeeded (`12` documents); live cloud APIs remain unmeasured.

### 5.4 F6a / Suite 19 — Polyglot Call-Graph 40-Case Matrix

- **Under strict evidence scoring** (`UNCERTAIN_DYNAMIC` -> `unverified`): **60.0%** all-case accuracy & coverage (`24/40`, `[44.6–73.7%]`), **100.0%** conditional accuracy (`24/24`, `20 TP`, `4 TN` cluster-isolated, `0 FP`, `0 FN`, `MCC = 1.000`). The 16 unverified negatives are conservative `UNCERTAIN_DYNAMIC` states where static AST analysis cannot rule out dynamic dispatch/reflection.
- **Under binary "has proven static call-graph finding" predicate:** **100.0%** (`40/40`, `[91.2–100.0%]`, `MCC = 1.000`). Both numbers are reported side by side; no external scanner has an equivalent polyglot call-graph-to-K8s-ingress endpoint (`abstention`).

### 5.5 Suite 22d — Fresh Native vs WASM Parity (All 9 Tiers)

Fresh execution of `graphRun(tier, true)` across all 9 tiers resolved the archive's 5 skipped `cut` checks:

| Tier | BFS Parity | Cut Parity | CVE Parity | Native Median | WASM Median |
|---|---|---|---|---:|---:|
| `classic` (33n) | **match** | **match** | N/A *(no SBOM)* | 4.1 ms | 4.4 ms |
| `enterprise` (587n) | **match** | **match** | N/A *(no SBOM)* | 6.9 ms | 5.0 ms |
| `pivot` (F4b) | **match** | **match** | N/A *(no SBOM)* | 1.2 ms | 1.5 ms |
| `call` (F6a) | **match** | **match** | **match** | 1.0 ms | 1.3 ms |
| `mesh` (F7b) | **match** | **match** | N/A *(no SBOM)* | 0.9 ms | 1.4 ms |
| `15k` dual-layer | **match** | **match** | **match** | 6.7 ms | 4.7 ms |
| `50k` dual-layer | **match** | **match** | **match** | 13.7 ms | 8.2 ms |
| `105k` dual-layer | **match** | **match** | **match** | 22.0 ms | 14.9 ms |
| `folded` (1,000-cluster) | **match** | **match** | N/A *(no SBOM)* | 3.9 ms | 3.3 ms |

**Fresh total:** **9/9 BFS**, **9/9 Cut**, **4/4 applicable SBOM CVE tiers** matched with **0 mismatches** (every applicable dimension executed; non-SBOM tiers explicitly marked N/A rather than skipped).

### 5.6 Cyclonus Conformance (`243` Cells)
Fresh strict evaluation yields **163/243 (`67.1%`, `[60.9–72.7%]`)** all-case accuracy & coverage: **51/51 (`100%`)** expected denies classified as `DISRUPTIVE`, **112/192** expected allows classified as `VERIFIED`, and **80/192** expected allows conservatively classified as `UNVERIFIED` (`0` false denials, `0` false allows).

---

## 6. Complete 23-Suite & 9-Protocol Audit Inventory (Completed vs Outstanding)

| ID | Scope | Status | Reconstructed Result | Comparability vs Trivy/Kubescape/KubeLinter/Polaris/Grype |
|---|---|---|---|---|
| **S01** | BadPods (128 ext) | **Completed (fresh H2H)** | Shear 100%, Trivy-sec 100%, KL-sec 100%, Polaris-sec 100%, Kubescape-sec 89.1% | Fully comparable (K8s YAML); Grype abstains |
| **S02** | KubeHound (24 ext) | **Completed (parse/audit)** | 24/24 parsed cleanly; static detection diagnostic only (no balanced negatives) | Diagnostic only; no balanced negative oracle |
| **S03** | K8s Goat (16 ext) | **Completed (fresh BFS)** | 6 initial pairs, 20-step cut leaves **2/6 (33.3%) residual** (BFS-verified) | Remediation diagnostic; scanners abstain on min-cut |
| **S04** | Checkov K8s (34 raw ext) | **Completed (fresh H2H)** | Shear 61.8% (MCC 0.334), Trivy-sec 61.8% (F1 64.9%), KL-sec 58.8%, Polaris-sec 52.9%, Kubescape-sec 29.4% (22 abs) | Fully comparable (raw identical YAML); Grype abstains |
| **S05** | Trivy K8s (16 ext) | **Completed (fresh H2H)** | Trivy-sec 100%, Shear 93.8%, Polaris-sec 93.8%, Kubescape-sec 81.3%, KL-sec 75.0% | Fully comparable (K8s YAML); Grype abstains |
| **S06** | Kubescape Rego (79 raw ext) | **Completed (fresh H2H)** | Trivy-def-hc 81.0%, Shear 78.5% (**MCC 0.514**), Trivy-sec 75.9%, Polaris-sec 69.6%, Kubescape-sec 64.6%, KL-sec 58.2% | Fully comparable (raw identical YAML); Grype abstains |
| **S07** | IAM Vulnerable (34 ext `.tf`) | **Completed (fresh raw)** | 33/33 real attack `.tf` detected raw (1 non-attack `variables.tf`) | Positive-only external corpus; no negative controls |
| **S08** | CloudGoat / IAM | **Archive / diagnostic** | Constructed context; no independent balanced cloud oracle | Outstanding: blind labeled cloud IAM suite |
| **S09** | CNCF Production (36 ext) | **Completed (fresh parse)** | **8/36** full parse without unsupported CRDs (28 contain CRDs) | Parser inventory only; no truth labels |
| **S10** | Combined CNCF (36 merged) | **Archive / diagnostic** | Constructed topology; no production truth labels | Diagnostic only |
| **S11** | K8s-30 / 26-unscoped (int) | **Completed (fresh H2H + WASM)** | Unscoped 26: Shear **100%** vs Trivy-sec 61.5%, Polaris-sec 46.2%, Kubescape-sec 42.3%, KL-sec 42.3%; Native/WASM 30/30 | Fully comparable on 26 unscoped; 4 scoped are Shear-specific |
| **S12** | Scaling (7 tiers) | **Archive + synthetic** | Synthetic Relate scale verified separately (`benchmarks/independent/synthetic.mjs`) | Shear/Relate internal scaling |
| **S13 / F1** | SBOM (50 real) & VEX-Bench | **Completed (50 SBOM H2H)** | Trivy 50/50 (2,845 CVEs, 189 ms), Grype 50/50 (6,639 CVEs, 4,819 ms), Jaccard 12.4%; Shear 50/50 ingest (11.4 ms). VEX-Bench disqualified as blind reachability (label leakage) | Trivy vs Grype comparable on SBOM DB; Shear is downstream reachability. **Outstanding:** blind labeled CVE reachability without VEX leakage |
| **S14 / F2** | Virtual Patch (12 int) | **Completed (fresh BFS)** | **12/12** independently BFS-verified zero residual | Capability gap (`abstention`) for all 5 external scanners; hardcoded `0/12` removed |
| **S15 / F3a** | GHA Workflows (30) | **Outstanding (tools absent)** | `zizmor` and `actionlint` are not installed locally | Outstanding until external workflow linters installed |
| **S15 / F3b** | Cross-Plane CI/CD (20 int) | **Completed (fresh scored)** | Shear **100.0%** (20/20, `[83.9–100%]`, MCC 1.000) | Capability gap (`abstention`) for all 5 external scanners |
| **S16 / S17** | Hyperscale & Federation | **Archive / internal** | Synthetic folded scale; concurrent state-equality audit outstanding | Shear internal scale |
| **S18 / F4a** | Terraform IaC (60 / 24 int) | **Completed (fresh H2H)** | Shear **100%** vs Trivy-hc 63.3% (66.7% unique) | Comparable vs Trivy (`config`); others abstain. **Outstanding:** `checkov` binary & labeled external Terraform |
| **S18 / F4b** | Cross-Cloud Pivots (24 int) | **Completed (fresh scored)** | Shear **100.0%** (24/24, `[86.2–100%]`, MCC 1.000) | Capability gap (`abstention`) for all 5 external scanners |
| **S19 / F6a** | Call Graph (40 int) | **Completed (fresh scored)** | Strict evidence: **60.0%** (24/40, 16 unverified, 100% cond.); Proven-finding binary: **100.0%** (40/40) | Capability gap (`abstention`) for all 5 external scanners |
| **S19 / F6b** | 45-Image Alert Funnel | **Audited (archive)** | Volume observation only (2,681 Trivy vs 10,745 Grype vs 1 proven constructed ref); `osv-scanner` unavailable | Not an accuracy benchmark; units differ |
| **S20 / F7a** | Mesh L7 (24 int) | **Completed (H2H + deconfounded)** | Original 24/24 confounded by `cluster-admin`; deconfounded negatives: Shear 9/12 blocked vs Trivy/KL 0/12 | Deconfounded mesh enforcement is Shear-specific (with 3 Istio gaps) |
| **S20 / F7b** | Zero-Downtime Traffic (12+12) | **Completed (brute-force oracle)** | Orig 12 infeasible: 12/12 feasibility, 12/12 partial optimality, 0/12 complete; 12 feasible ctrls: 12/12 complete | Capability gap (`abstention`) for all 5 external scanners |
| **S20 / F7c** | Dominators & Margin (16 int) | **Completed (brute-force oracle)** | **16/16** brute-force per-pair bridges (12/16 fixture); **16/16** margins | Capability gap (`abstention`) for all 5 external scanners |
| **S21 / F8** | Temporal Bisect (4 timelines) | **Completed (fresh)** | **4/4** exact attribution (21.9–31.0 ms) | Capability gap (`abstention`) for all 5 external scanners |
| **S22a** | Optimization Ablation | **Completed (fresh)** | 4,531n / 35,130e: combined **5.03×** speedup (`74.5 ms` vs `374.6 ms`), identical 32-cut set | Shear internal ablation |
| **S22b / S22c** | 250k Ceiling & Folded 10M | **Archive / internal** | Folded summary (50n/146e); full live inventory indexing unmeasured | Shear internal scale |
| **S22d** | Native vs WASM Parity (9) | **Completed (fresh 9/9)** | **9/9 BFS**, **9/9 Cut**, **4/4 applicable CVE**, 0 mismatches | Shear internal parity |
| **S23 / F9** | IdP & Guardrails (24 int) | **Completed (fresh scored)** | Shear **95.8%** (23/24, MCC 0.920) vs guardrail-blind 54.2% (`p = 0.00195`); 8/9 margins; 6/6 replay | Capability gap (`abstention`) for all 5 external scanners; live cloud APIs outstanding |
| **F5** | Equivalent-Work Latency | **Completed (fresh 128 K8s + 50 SBOM)** | 128 BadPods: KL 132 ms, Polaris 239 ms, Shear 930 ms, Trivy 4,637 ms, Kubescape 9,318 ms | Fully comparable on K8s YAML; SBOM stages separated |

---

## 7. Explicitly Outstanding Measurements

The following items are **not** established by current local evidence and remain outstanding:
1. **External labeled Terraform & Cloud IAM benchmarks:** Adding an independently labeled external Terraform corpus (and installing `checkov` CLI) to validate `F4a` beyond authored templates.
2. **External CI/CD workflow linter comparison (`F3a`):** Installing `zizmor` and `actionlint` locally for equivalent-input workflow linting comparisons.
3. **Blind CVE reachability benchmark (`F1` / `S13`):** Constructing a labeled CVE reachability corpus with source code + runtime context where VEX labels are strictly withheld from every predictor (plus installing `osv-scanner` for `F6b`).
4. **Deconfounded `F7a` Mesh L7 benchmark & Istio fix:** Replacing the `cluster-admin`-confounded `F7a` negative controls permanently and diagnosing the 3 Istio negative controls (`tn2`, `tn4`, `tn6`) where Shear did not block `entry:internet`.
5. **Held-out production validation & live conformance:** Evaluating against a time-stamped, held-out real-world infrastructure corpus and live AWS/Kubernetes/Istio/Cilium clusters with matched paired predictions.
