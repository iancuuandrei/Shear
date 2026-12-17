# Deduplicated & Sensitivity-Controlled Comparison: Shear vs. Trivy (and All Competitors)

**Scope:** Complete recomputation of the external Kubernetes benchmark comparison from preserved original observations and raw corpora after eliminating artificial YAML comment injection and hash salting, controlling for duplicate families, dataset composition, BadPods dominance, and cluster-level statistical dependence.

**Artifacts & Reproducibility:**
- Duplicate forensic audit: [`docs/DUPLICATE_AUDIT.md`](DUPLICATE_AUDIT.md)
- Duplicate inventory CSV: [`DUPLICATE_INVENTORY.csv`](../benchmarks/results/deduplicated-analysis/DUPLICATE_INVENTORY.csv)
- Shear vs Trivy sensitivity CSV: [`SHEAR_VS_TRIVY_SENSITIVITY.csv`](../benchmarks/results/deduplicated-analysis/SHEAR_VS_TRIVY_SENSITIVITY.csv)
- All 11 competitors by variant CSV: [`ALL_TOOLS_BY_VARIANT.csv`](../benchmarks/results/deduplicated-analysis/ALL_TOOLS_BY_VARIANT.csv)
- Machine-readable corrected metrics JSON: [`deduplicated-metrics.json`](../benchmarks/results/deduplicated-analysis/deduplicated-metrics.json)
- Analysis script: `node benchmarks/independent/run-dedup-analysis.mjs`

---

## 1. Executive Verdict: Answering the Final Question

> **After removing duplicate weighting, controlling for dataset composition, and correcting for statistical dependence, does Shear outperform, match, or underperform Trivy on external single-manifest Kubernetes benchmarks?**

The answer splits sharply by **metric** and by **Trivy configuration** (`trivy-security` = task-aligned security checks vs `trivy-default-hc` = out-of-the-box HIGH/CRITICAL default ruleset):

| Metric | `shear-path` vs `trivy-security` | `shear-path` vs `trivy-default-hc` | Practical vs Statistical Interpretation |
|---|---|---|---|
| **Accuracy** | **Inconclusive (exact tie to slight Trivy lean)** (`0.0 pp` on dedup `N=253`, `0.0 pp` without BadPods `N=125`, `-0.8 pp` strict `N=249`, `-1.2 pp` macro, `-2.4 pp` equal-family; McNemar `p = 0.86–1.00`) | **Shear leads on full pool, inconclusive without BadPods** (`+8.3 pp`, `p = 0.0065` on `N=253`; drops to `+4.0 pp`, `p = 0.522` without BadPods; rule-family bootstrap `[-2.6, +23.4] pp`) | **Duplicate correction erased Shear's entire `+0.4 pp` accuracy edge over `trivy-security`.** Failure to reject (`p = 1.00`) with 95% CIs of `±4.4` to `±11.9 pp` does **not** prove equivalence. |
| **Precision** | **Shear clearly outperforms** (`+6.7 pp` on `N=253`, `+13.9 pp` without BadPods; 95% cluster bootstrap strictly > 0 in **every** variant, even under coarse rule-family clustering!) | **Shear decisively outperforms** (`+16.1 pp` on `N=253`, `+19.7 pp` without BadPods; rule-family bootstrap `[+6.3, +31.7] pp` and `[+12.1, +30.3] pp`) | **Both statistically and practically significant.** Shear's attack-path requirement cuts false positives by 5–14× (3 FP vs 17 FP for `trivy-security` and 41 FP for `trivy-default-hc` on `N=253`). |
| **Recall** | **Shear clearly underperforms** (`-7.0 pp` on `N=253`, `-16.1 pp` without BadPods; 95% cluster bootstrap strictly < 0 in **every** variant, even under coarse rule-family clustering!) | **Shear decisively underperforms** (`-8.5 pp` on `N=253`, `-19.5 pp` without BadPods; rule-family bootstrap `[-17.5, -3.2] pp` and `[-35.3, -8.1] pp`) | **Both statistically and practically significant.** Shear misses 27/199 positives (`13.6%`), predominantly standalone unbound `Role`/`ClusterRole` manifests in Checkov (`S04`) and Kubescape Rego (`S06`) where no bound Workload exists to form an attack path. |
| **F1** | **Inconclusive (consistent Trivy point-estimate lean)** (`-0.5 pp` on `N=253`, `-3.1 pp` without BadPods, `-6.1 pp` macro, `-3.9 pp` equal-family; 95% cluster bootstrap CIs cross 0 in all variants) | **Shear leads on full pool (`+3.9 pp`), flips to slight Trivy lean without BadPods (`-1.5 pp`)** (rule-family bootstrap crosses 0 in all variants) | Because F1 weighs recall and precision symmetrically and ignores true negatives, Trivy's higher recall gives `trivy-security` a consistent point-estimate edge (`-0.5` to `-6.1 pp`), though statistically inconclusive under cluster resampling. |
| **MCC** *(and Balanced Accuracy / Specificity)* | **Shear leads on point estimate in every variant, but NOT statistically significant under cluster bootstrap** (`+0.080` on `N=253`, `+0.145` without BadPods, `+0.078` macro; template bootstrap `[-0.031, +0.197]` and `[-0.021, +0.314]`) | **Shear decisively and statistically significantly outperforms in every variant** (`+0.447` on `N=253`, rule-family boot `[+0.159, +0.683]`; `+0.292` without BadPods, rule-family boot `[+0.088, +0.503]`) | Against `trivy-security`, Shear's +26 to +37 pp higher specificity produces a practically meaningful MCC point advantage (`0.718` vs `0.638`; `0.562` vs `0.417` without BadPods), but cluster-aware 95% CIs straddle zero (`N` and cluster count $K$ are too small to claim statistical significance). Against `trivy-default-hc`, Shear's MCC superiority is large and statistically robust. |

**Bottom line:** On **external single-manifest Kubernetes benchmarks**, Shear and security-configured Trivy (`trivy-security`) are **complementary operating points on opposite sides of the precision–recall curve**, NOT a clear accuracy winner: **Shear wins precision/specificity**, **`trivy-security` wins recall**, accuracy is an **exact tie on deduplicated micro (`88.1% vs 88.1%`) and leans slightly toward Trivy under dataset-balanced macro (`83.5% vs 84.8%`) and equal-family weighting (`81.1% vs 83.5%`)**, F1 leans slightly toward Trivy (`92.0% vs 92.5%`, `-3.1 pp` without BadPods), and MCC leans toward Shear (`0.718 vs 0.638`, `+0.145` without BadPods) without crossing cluster-bootstrap significance. Shear's statistically significant end-to-end accuracy superiority over `trivy-security` appears on **multi-resource cluster attack paths (`S11-26-unscoped`: `100.0%` vs `61.5%`, `p = 0.00195`)** and **multi-cloud Terraform templates (`F4a-24-unique`: `100.0%` vs `66.7%`, `p = 0.00781`)**, not on raw single-manifest K8s linting.

---

## 2. Before-and-After Comparison: `shear-path` vs `trivy-security` Across All Variants (A–I)

All 15 evaluation variants apply identical inclusion/exclusion rules to every competitor. Cluster-aware percentile bootstrap 95% CIs use `B = 4,000` deterministic resamples over both **template clusters** (`K = 178` on `N=253`: BadPods 64 `(category, kind)` pairs + Trivy 8 check pairs + spec clusters) and **coarse upstream rule/category families** (`K = 39`: 8 BadPods categories + 9 Checkov rules + 8 Trivy checks + 14 Kubescape rules).

| Variant | `N` | Shear TP/TN/FP/FN | Trivy-sec TP/TN/FP/FN | Acc (S vs T, Δ) | Prec (S vs T) | Rec (S vs T) | F1 (S vs T) | MCC (S vs T) | BalAcc (S vs T) | Spec (S vs T) | Paired `(Both✓ / S-only / T-only / Both✗)` | Exact McNemar `p` | Paired Wald ΔAcc 95% CI | Template-Cluster Boot ΔAcc / ΔMCC 95% CI |
|---|---:|---|---|---:|---:|---:|---:|---:|---:|---:|---|---:|---|---|
| **A. Original pool** | 257 | 173/53/4/27 | 187/38/19/13 | 87.9% vs 87.5% (**+0.4pp**) | 97.7% vs 90.8% | 86.5% vs 93.5% | 91.8% vs 92.1% | 0.713 vs 0.627 | 89.7% vs 80.1% | 93.0% vs 66.7% | 209 / 17 / 16 / 15 | `1.00` | `[-4.0, +4.8]pp` | `[-4.0, +4.8]pp` / `[-0.026, +0.204]` |
| **B. Byte dedup** | 253 | 172/51/3/27 | 186/37/17/13 | **88.1% vs 88.1% (0.0pp)** | **98.3%** vs 91.6% | 86.4% vs **93.5%** | 92.0% vs **92.5%** | **0.718** vs 0.638 | **90.4%** vs 81.0% | **94.4%** vs 68.5% | 207 / 16 / 16 / 14 | `1.00` | `[-4.4, +4.4]pp` | `[-4.4, +4.3]pp` / `[-0.031, +0.197]` |
| **C. Canonical YAML dedup** | 253 | 172/51/3/27 | 186/37/17/13 | **88.1% vs 88.1% (0.0pp)** | **98.3%** vs 91.6% | 86.4% vs **93.5%** | 92.0% vs **92.5%** | **0.718** vs 0.638 | **90.4%** vs 81.0% | **94.4%** vs 68.5% | 207 / 16 / 16 / 14 | `1.00` | `[-4.4, +4.4]pp` | `[-4.4, +4.3]pp` / `[-0.031, +0.197]` |
| **C2. Spec-family dedup (consistent)** | 184 | 119/37/3/25 | 131/25/15/13 | **84.8% vs 84.8% (0.0pp)** | **97.5%** vs 89.7% | 82.6% vs **91.0%** | 89.5% vs **90.3%** | **0.656** vs 0.545 | **87.6%** vs 76.7% | **92.5%** vs 62.5% | 142 / 14 / 14 / 14 | `1.00` | `[-5.6, +5.6]pp` | `[-5.5, +5.5]pp` / `[-0.027, +0.248]` |
| **D. Cross-dataset dedup** | 253 | 172/51/3/27 | 186/37/17/13 | **88.1% vs 88.1% (0.0pp)** | **98.3%** vs 91.6% | 86.4% vs **93.5%** | 92.0% vs **92.5%** | **0.718** vs 0.638 | **90.4%** vs 81.0% | **94.4%** vs 68.5% | 207 / 16 / 16 / 14 | `1.00` | `[-4.4, +4.4]pp` | `[-4.4, +4.3]pp` / `[-0.031, +0.197]` |
| **E. Unique consistent GT** | 253 | 172/51/3/27 | 186/37/17/13 | **88.1% vs 88.1% (0.0pp)** | **98.3%** vs 91.6% | 86.4% vs **93.5%** | 92.0% vs **92.5%** | **0.718** vs 0.638 | **90.4%** vs 81.0% | **94.4%** vs 68.5% | 207 / 16 / 16 / 14 | `1.00` | `[-4.4, +4.4]pp` | `[-4.4, +4.3]pp` / `[-0.031, +0.197]` |
| **E2. Strictly comparable (excl. 4 narrow-rule conflicts)** | 249 | 172/49/1/27 | 186/37/13/13 | 88.8% vs **89.6% (-0.8pp)** | **99.4%** vs 93.5% | 86.4% vs **93.5%** | 92.5% vs **93.5%** | **0.734** vs 0.675 | **92.2%** vs 83.7% | **98.0%** vs 74.0% | 207 / 14 / 16 / 12 | `0.856` | `[-5.1, +3.5]pp` | `[-5.5, +3.7]pp` / `[-0.056, +0.182]` |
| **F. Dataset-balanced macro (4×25%)** | 253 | *(macro avg)* | *(macro avg)* | 83.5% vs **84.8% (-1.2pp)** | **95.4%** vs 86.9% | 74.5% vs **88.8%** | 81.7% vs **87.8%** | **0.683** vs 0.605 | **84.7%** vs 80.0% | **94.9%** vs 71.2% | *(4 suites)* | — | — | — |
| **H. Equal-weight 39 families** | 253 | *(weighted)* | *(weighted)* | 81.1% vs **83.5% (-2.4pp)** | **98.1%** vs 86.5% | 73.7% vs **89.9%** | 84.2% vs **88.1%** | **0.657** vs 0.611 | **85.9%** vs 76.2% | **98.1%** vs 62.6% | *(39 families)* | — | — | — |
| **G1. Exclude S01 BadPods** | 125 | 60/35/3/27 | 74/21/17/13 | **76.0% vs 76.0% (0.0pp)** | **95.2%** vs 81.3% | 69.0% vs **85.1%** | 80.0% vs **83.1%** | **0.562** vs 0.417 | **80.5%** vs 70.2% | **92.1%** vs 55.3% | 79 / 16 / 16 / 14 | `1.00` | `[-8.9, +8.9]pp` | `[-8.7, +9.0]pp` / `[-0.021, +0.314]` |
| **G2. Exclude S04 Checkov** | 219 | 166/36/2/15 | 174/28/10/7 | **92.2% vs 92.2% (0.0pp)** | **98.8%** vs 94.6% | 91.7% vs **96.1%** | 95.1% vs **95.3%** | **0.775** vs 0.722 | **93.2%** vs 84.9% | **94.7%** vs 73.7% | 192 / 10 / 10 / 7 | `1.00` | `[-4.0, +4.0]pp` | `[-4.0, +4.0]pp` / `[-0.061, +0.187]` |
| **G3. Exclude S05 Trivy** | 237 | 165/43/3/26 | 178/29/17/13 | **87.8%** vs 87.3% (+0.4pp) | **98.2%** vs 91.3% | 86.4% vs **93.2%** | 91.9% vs **92.2%** | **0.695** vs 0.582 | **89.9%** vs 78.1% | **93.5%** vs 63.0% | 192 / 16 / 15 / 14 | `1.00` | `[-4.3, +5.1]pp` | `[-4.3, +4.9]pp` / `[-0.011, +0.247]` |
| **G4. Exclude S06 Kubescape** | 178 | 125/39/1/13 | 132/33/7/6 | 92.1% vs **92.7% (-0.6pp)** | **99.2%** vs 95.0% | 90.6% vs **95.7%** | 94.7% vs **95.3%** | **0.808** vs 0.789 | **94.0%** vs 89.1% | **97.5%** vs 82.5% | 158 / 6 / 7 / 7 | `1.00` | `[-4.5, +3.4]pp` | `[-4.5, +3.4]pp` / `[-0.078, +0.129]` |
| **I. Exclude BadPods + 4 conflicts** | 121 | 60/33/1/27 | 74/21/13/13 | 76.9% vs **78.5% (-1.7pp)** | **98.4%** vs 85.1% | 69.0% vs **85.1%** | 81.1% vs **85.1%** | **0.594** vs 0.468 | **83.0%** vs 73.4% | **97.1%** vs 61.8% | 79 / 14 / 16 / 12 | `0.856` | `[-10.5, +7.2]pp` | `[-11.1, +7.4]pp` / `[-0.051, +0.306]` |

*Coverage:* Both `shear-path` and `trivy-security` achieve **100.0% coverage** across every variant above.

### Coarse Rule-Family Bootstrap 95% CIs (`K = 31–39` upstream families) for `shear-path − trivy-security`

| Variant | `K` Families | ΔAcc 95% CI | ΔPrecision 95% CI | ΔRecall 95% CI | ΔF1 95% CI | ΔMCC 95% CI |
|---|---:|---|---|---|---|---|
| **C. Canonical dedup (`N=253`)** | 39 | `[-5.8, +5.2]pp` | **`[+2.6, +13.0]pp`** | **`[-16.0, -1.6]pp`** | `[-5.1, +2.8]pp` | `[-0.050, +0.268]` |
| **C2. Spec-family dedup (`N=184`)** | 37 | `[-6.4, +5.9]pp` | **`[+2.7, +15.2]pp`** | **`[-18.3, -1.9]pp`** | `[-6.4, +2.9]pp` | `[-0.036, +0.303]` |
| **E2. Strictly comparable (`N=249`)** | 39 | `[-6.6, +4.3]pp` | **`[+1.9, +12.2]pp`** | **`[-16.0, -1.6]pp`** | `[-5.7, +2.3]pp` | `[-0.068, +0.248]` |
| **G1. Exclude BadPods (`N=125`)** | 31 | `[-11.9, +10.1]pp` | **`[+5.6, +24.0]pp`** | **`[-32.9, -3.7]pp`** | `[-16.3, +4.7]pp` | `[-0.062, +0.339]` |
| **I. No BadPods + strict (`N=121`)** | 31 | `[-13.6, +8.5]pp` | **`[+4.8, +23.7]pp`** | **`[-32.9, -3.7]pp`** | `[-17.3, +4.1]pp` | `[-0.087, +0.317]` |

---

## 3. Before-and-After Comparison: `shear-path` vs `trivy-default-hc` (Out-of-the-Box Trivy)

| Variant | `N` | Trivy-def TP/TN/FP/FN | Acc (S vs T, Δ) | Prec (S vs T) | Rec (S vs T) | F1 (S vs T) | MCC (S vs T) | Spec (S vs T) | Paired `(Both✓ / S-only / T-only / Both✗)` | Exact McNemar `p` | Template Boot ΔAcc / ΔMCC 95% CI |
|---|---:|---|---:|---:|---:|---:|---:|---:|---|---:|---|
| **A. Original pool** | 257 | 190/15/42/10 | **87.9%** vs 79.8% (+8.2pp) | **97.7%** vs 81.9% | 86.5% vs **95.0%** | **91.8%** vs 88.0% | **0.713** vs 0.299 | **93.0%** vs 26.3% | 188 / 38 / 17 / 14 | `0.00646` | `[+2.0, +14.4]pp` / `[+0.253, +0.583]` |
| **C. Canonical YAML dedup** | 253 | 189/13/41/10 | **88.1%** vs 79.8% (+8.3pp) | **98.3%** vs 82.2% | 86.4% vs **95.0%** | **92.0%** vs 88.1% | **0.718** vs 0.271 | **94.4%** vs 24.1% | 185 / 38 / 17 / 13 | `0.00646` | `[+2.0, +14.6]pp` / `[+0.286, +0.608]` |
| **C2. Spec-family dedup** | 184 | 134/13/27/10 | **84.8%** vs 79.9% (+4.9pp) | **97.5%** vs 83.2% | 82.6% vs **93.1%** | **89.5%** vs 87.9% | **0.656** vs 0.319 | **92.5%** vs 32.5% | 132 / 24 / 15 / 13 | `0.200` | `[-1.6, +11.6]pp` / `[+0.167, +0.512]` |
| **E2. Strictly comparable** | 249 | 189/12/38/10 | **88.8%** vs 80.7% (+8.0pp) | **99.4%** vs 83.3% | 86.4% vs **95.0%** | **92.5%** vs 88.7% | **0.734** vs 0.268 | **98.0%** vs 24.0% | 184 / 37 / 17 / 11 | `0.00907` | `[+1.6, +14.6]pp` / `[+0.297, +0.630]` |
| **F. Dataset-balanced macro** | 253 | *(macro avg)* | **83.5%** vs 70.1% (+13.4pp) | **95.4%** vs 71.4% | 74.5% vs **91.0%** | **81.7%** vs 78.9% | **0.683** vs — | **94.9%** vs 21.4% | *(4 suites)* | — | — |
| **H. Equal-weight 39 families** | 253 | *(weighted)* | **81.1%** vs 72.2% (+8.9pp) | **98.1%** vs 73.8% | 73.7% vs **92.0%** | **84.2%** vs 81.9% | **0.657** vs 0.282 | **98.1%** vs 21.9% | *(39 families)* | — | — |
| **G1. Exclude S01 BadPods** | 125 | 77/13/25/10 | **76.0%** vs 72.0% (+4.0pp) | **95.2%** vs 75.5% | 69.0% vs **88.5%** | 80.0% vs **81.5%** | **0.562** vs 0.270 | **92.1%** vs 34.2% | 73 / 22 / 17 / 13 | `0.522` | `[-5.6, +13.1]pp` / `[+0.107, +0.480]` |
| **I. Exclude BadPods + 4 conflicts** | 121 | 77/12/22/10 | **76.9%** vs 73.6% (+3.3pp) | **98.4%** vs 77.8% | 69.0% vs **88.5%** | 81.1% vs **82.8%** | **0.594** vs 0.277 | **97.1%** vs 35.3% | 72 / 21 / 17 / 11 | `0.627` | `[-7.4, +13.2]pp` / `[+0.117, +0.510]` |

---

## 4. Dataset Dependence & BadPods Dominance Analysis

**BadPods (`S01`) constitutes `128 / 253 = 50.6%` of the deduplicated corpus (`128 / 257 = 49.8%` of the original pool).** On BadPods, `shear-path`, `trivy-security`, `kube-linter-security`, and `polaris-security` all score an identical **100.0% (`128/128`, 0 discordant pairs)**. Its structural effects on the pooled numbers are dramatic:

1. **Inflation of absolute scores:** Including BadPods raises both `shear-path` and `trivy-security` accuracy by **+12.1 percentage points** (`76.0%` -> `88.1%`), F1 by **+12.0 pp** (Shear) / **+9.4 pp** (Trivy), and MCC by **+0.156** (Shear) / **+0.221** (Trivy).
2. **Dilution of real divergence:** All **32 discordant cases** (`16` Shear-only + `16` Trivy-sec-only) between `shear-path` and `trivy-security` live inside the **125 non-BadPods cases** (`S04` + `S05` + `S06`). BadPods adds 128 concordant wins (`bothCorrect = 128`), shrinking the visible precision gap (`+13.9 pp` -> `+6.7 pp`), shrinking the visible recall gap (`-16.1 pp` -> `-7.0 pp`), and halving the apparent F1 gap (`-3.1 pp` -> `-0.5 pp`).
3. **Driving statistical significance vs `trivy-default-hc`:** `trivy-default-hc` fails `16/16` BadPods `nothing-allowed` controls due to default hygiene rules (`KSV-0014`, `KSV-0118`). Removing BadPods cuts Shear's accuracy lead over `trivy-default-hc` from `+8.3 pp` (`p = 0.00646`) to `+4.0 pp` (`p = 0.522`), and flips F1 from `+3.9 pp` (Shear) to `-1.5 pp` (`trivy-default-hc`).
4. **Per-dataset deduplicated contribution (`N = 253`):**
   - **S01 BadPods (`128`):** Shear `100.0%` vs Trivy-sec `100.0%` (`0` vs `0` discordant) — neutral on ranking vs `trivy-security`, strongly favors Shear vs `trivy-default-hc` (`+12.5 pp`, `16` vs `0`).
   - **S04 Checkov K8s (`34`):** Shear `61.8%` (`P 85.7% / R 33.3% / F1 48.0% / MCC 0.334`) vs Trivy-sec `61.8%` (`P 63.2% / R 66.7% / F1 64.9% / MCC 0.230`) — `6` vs `6` discordant; biggest driver of Shear's recall deficit (11 unbound Roles).
   - **S05 Trivy K8s (`16`):** Shear `93.8%` (`MCC 0.882`) vs Trivy-sec `100.0%` (`MCC 1.000`) — `0` vs `1` discordant; favors Trivy on its home suite.
   - **S06 Kubescape Rego deduplicated (`75`, down from `79`):** Shear `78.7%` (`P 94.0% / R 77.0% / F1 84.7% / MCC 0.528`) vs Trivy-sec `77.3%` (`P 84.4% / R 88.5% / F1 86.4% / MCC 0.289`) — `10` vs `9` discordant (was `11` vs `9` before removing comment-salted Pair 3).

---

## 5. All 11 Competitors Under Canonical Deduplication (`C`), No-BadPods (`G1`), and Dataset-Balanced Macro (`F`)

| Tool | `C` Canonical Dedup (`N=253`) Acc / P / R / F1 / MCC / Cov | `G1` Exclude BadPods (`N=125`) Acc / P / R / F1 / MCC / Cov | `F` Dataset-Balanced Macro (4×25%) Acc / P / R / F1 / MCC |
|---|---|---|---|
| **`shear-path`** | **88.1%** / **98.3%** / 86.4% / 92.0% / **0.718** / 100% | **76.0%** / **95.2%** / 69.0% / 80.0% / **0.562** / 100% | 83.5% / **95.4%** / 74.5% / 81.7% / **0.683** |
| **`trivy-security`** | **88.1%** / 91.6% / **93.5%** / **92.5%** / 0.638 / 100% | **76.0%** / 81.3% / **85.1%** / **83.1%** / 0.417 / 100% | **84.8%** / 86.9% / **88.8%** / **87.8%** / 0.605 |
| `shear-edge` | 87.4% / 96.1% / 87.4% / 91.6% / 0.676 / 100% | 74.4% / 89.9% / 71.3% / 79.5% / 0.489 / 100% | 82.9% / 93.7% / 75.3% / 81.5% / 0.637 |
| `polaris-security` | 84.2% / 95.5% / 84.4% / 89.6% / 0.616 / 99.6% | 68.0% / 87.5% / 64.4% / 74.2% / 0.391 / 99.2% | 79.0% / 89.1% / 72.8% / 79.2% / 0.578 |
| `kube-linter-security` | 81.0% / 90.8% / 84.4% / 87.5% / 0.489 / 100% | 61.6% / 76.7% / 64.4% / 70.0% / 0.183 / 100% | 73.5% / 85.4% / 68.6% / 74.8% / 0.419 |
| `trivy-default-hc` | 79.8% / 82.2% / 95.0% / 88.1% / 0.271 / 100% | 72.0% / 75.5% / 88.5% / 81.5% / 0.270 / 100% | 70.1% / 71.4% / 91.0% / 78.9% / — |
| `polaris-default-danger` | 75.5% / 81.7% / 89.4% / 85.4% / 0.167 / 99.6% | 63.2% / 73.3% / 75.9% / 74.6% / 0.113 / 99.2% | 63.7% / 67.2% / 79.6% / 71.0% / — |
| `kube-linter-default` | 75.1% / 83.7% / 84.9% / 84.3% / 0.243 / 100% | 62.4% / 77.0% / 65.5% / 70.8% / 0.194 / 100% | 64.5% / 70.9% / 76.0% / 70.3% / — |
| `kubescape-security` | 73.1% / 97.3% / 77.7% / 86.4% / 0.558 / 91.3% | 56.8% / 92.3% / 63.2% / 75.0% / 0.425 / 82.4% | 65.9% / 94.6% / 74.1% / 82.3% / 0.580 |
| `kubescape-default-hc` | 66.0% / 83.3% / 82.4% / 82.9% / 0.102 / 91.3% | 53.6% / 77.0% / 75.0% / 76.0% / 0.118 / 82.4% | 54.1% / 70.9% / 85.9% / 75.1% / — |
| `grype` | 0.0% / — / — / — / — / 0.0% | 0.0% / — / — / — / — / 0.0% | 0.0% / — / — / — / — |
