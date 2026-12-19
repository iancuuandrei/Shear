# Benchmark comparison against published claims

Cyclonus and Suite 11 native are fresh regressions. F7c includes separate fresh checks. Other rows describe historical evidence. Fresh measurements are required for broader claims. The source ledger and individual decisions are in the JSON report. Reused suite rows appear again under their corresponding protocol and must never be pooled twice.

Coverage counts archived categorical decisions or complete parity tiers. Original execution coverage is unknown. Intervals are descriptive Wilson intervals. A dash marks an unavailable or inapplicable quantity. Differences use published claims, in percentage points and percent respectively.

| Study | Measurement | Published or recorded | Recomputed | Change pp | Relative % | Coverage | 95% interval | Finding | Limit |
|---|---|---|---|---:|---:|---:|---|---|---|
|  S01 | historical only | 128/128 | — | — | — | — | — | unsupported or unavailable | Category labels and aggregate counts only |
|  S02 | historical only | 17/17 plus 2 controls | — | — | — | — | — | unsupported or unavailable | Broad edge predicate and selected denominator |
|  S03 | historical only | 6 paths, 14.3% residual | — | — | — | — | — | unsupported or unavailable | No reference inventory or plan replay |
|  S04 | historical only | 29/34 | — | — | — | — | — | unsupported or unavailable | Augmented context and named exclusion |
|  S05 | historical only | 15/16 | — | — | — | — | — | unsupported or unavailable | Policy labels and path objective differ |
|  S06 | historical only | 73/79 (header 81) | — | — | — | — | — | unsupported or unavailable | Rule-dependent mapping and missing eligibility records |
|  S07 | historical only | 43/43 | — | — | — | — | — | unsupported or unavailable | External positives and authored controls mixed |
|  S08 | historical only | 8/9 CloudGoat | — | — | — | — | — | unsupported or unavailable | Constructed context, no independent labels |
|  S09 | historical only | 36 files (caption 35) | — | — | — | — | — | unsupported or unavailable | File inventory only |
|  S10 | historical only | 149 paths, 18.2% residual | — | — | — | — | — | unsupported or unavailable | Merged model lacks independent truth |
|  S11 | fresh | 30/30 native and WASM, 8/8 traps | 30/30 | 0.00 | 0.00 | 100.00% | 88.65%–100.00% | survives within fixture scope | Fresh native scoped regression only. Full parity unavailable |
|  S12 | historical only | 7 tiers | — | — | — | — | — | unsupported or unavailable | No raw repetitions or paired outputs |
|  S13 | historical only | 26/26 parser, 75/75 VEX | — | — | — | — | — | unsupported or unavailable | Truth supplied to VEX, parser accepts any overlay |
|  S14 | historical only | 12/12 | — | — | — | — | — | unsupported or unavailable | Best of multiple residuals, plan receipts missing |
|  S15 | archive replay | 20/20 | 20/20 | 0.00 | 0.00 | 100.00% | 83.89%–100.00% | survives within fixture scope | Authored cross-plane Boolean outcomes |
|  S16 | historical only | 100% sequential, 2,315 attempts/s | — | — | — | — | — | unsupported or unavailable | Concurrent verdicts and state equality unavailable |
|  S17 | historical only | 100 clusters, 1M effective assets | — | — | — | — | — | unsupported or unavailable | Folded simulation only |
|  S18 | archive replay | 24/24 | 24/24 | 0.00 | 0.00 | 100.00% | 86.20%–100.00% | survives within fixture scope | Authored pivot outcomes, external parse counts separate |
|  S19 | archive replay | 40/40 | 24/40 | -40.00 | -40.00 | 60.00% | 44.60%–73.65% | overstated | Sensitivity treating uncertain states as unverified |
|  S20 | archive replay | 24/24 L7 | 24/24 | 0.00 | 0.00 | 100.00% | 86.20%–100.00% | survives within fixture scope | Authored L7 outcomes, see F7b and F7c |
|  S21 | archive replay | 4/4 | 4/4 | 0.00 | 0.00 | 100.00% | 51.01%–100.00% | survives within fixture scope | Authored timelines only |
|  S22a | historical only | 5.63× published, 4.03× archived | — | — | — | — | — | unsupported or unavailable | Unpaired single configuration |
|  S22b | historical only | 2,133 published, 176.1 archived attempts/s | — | — | — | — | — | unsupported or unavailable | No completed-operation receipts |
|  S22c | historical only | 332 KB published, 368 KB archived | — | — | — | — | — | unsupported or unavailable | Folded summary, expected-count fallback possible |
|  S22d | archive replay | 9/9 full parity | 0/9 | -100.00 | -100.00 | 0.00% | — | overstated | Tiers with every dimension executed and passing |
|  S23 | archive replay | 24/24 | 23/24 | -4.17 | -4.17 | 100.00% | 79.76%–99.26% | overstated | Authored guardrail outcomes, collector replay only |
|  K8S-206 | historical only | 200/206 vs 184, 171, 171, 162 | — | — | — | — | — | unsupported or unavailable | Different endpoints, no comparable case ledger |
|  K8S-scale | historical only | 397.5 ms Shear vs 176.6 ms KubeLinter | — | — | — | — | — | unsupported or unavailable | Different work, no verified execution receipts |
|  F1 | historical only | 60/60 and 98% reduction | — | — | — | — | — | unsupported or unavailable | VEX input leakage and incompatible count units |
|  F2 | historical only | 12/12 vs 0/12 | — | — | — | — | — | unsupported or unavailable | Comparator literals and fixture-derived heuristic |
|  F3a | historical only | 29/30 vs 27/30 high threshold | — | — | — | — | — | unsupported or unavailable | Different diagnostic types and unchecked exits |
|  F3b | archive replay | 20/20 | 20/20 | 0.00 | 0.00 | 100.00% | 83.89%–100.00% | survives within fixture scope | Suite replay only, workflow linters incomparable |
|  F4a | historical only | 60/60 vs 38/60 | — | — | — | — | — | unsupported or unavailable | Aggregate only, distinct alert predicates and timing boundaries |
|  F4b | archive replay | 24/24 | 24/24 | 0.00 | 0.00 | 100.00% | 86.20%–100.00% | survives within fixture scope | Suite replay only, no paired peer |
|  F5 | historical only | 10.9% and 0.6% overhead | — | — | — | — | — | unsupported or unavailable | No exit validation or equivalent stages |
|  F6a | archive replay | 40/40 | 24/40 | -40.00 | -40.00 | 60.00% | 44.60%–73.65% | overstated | Suite sensitivity, no equivalent comparator |
|  F6b | historical only | 2,681 to 1, 99.96% | — | — | — | — | — | unsupported or unavailable | Proven result from constructed reference, population differs |
|  F7a | archive replay | 24/24 vs 12/24 | 24/24 | 0.00 | 0.00 | 100.00% | 86.20%–100.00% | survives within fixture scope | Suite replay only, scanner objective differs |
|  F7b | archive replay | 100% modeled RPS | 0/12 | — | — | 100.00% | — | different endpoint | Empty residual lists, separate endpoint from RPS |
|  F7c | archived and fresh | 16/16 bridges | 12/16 | -25.00 | -25.00 | 100.00% | 50.50%–89.82% | overstated | Exact expected bridge sets |
|  F7c-margin | archived and fresh | 16/16 margins | 16/16 | 0.00 | 0.00 | 100.00% | 80.64%–100.00% | survives within fixture scope | Finite fixture margin equality |
|  F8 | archive replay | 4/4 | 4/4 | 0.00 | 0.00 | 100.00% | 51.01%–100.00% | survives within fixture scope | Suite attribution only, no comparative speed inference |
|  F9 | archive replay | 24/24 | 23/24 | -4.17 | -4.17 | 100.00% | 79.76%–99.26% | overstated | Suite outcomes only, flat peer has aggregate counts |
|  F9-bound | archive replay | 9/9 | 8/9 | -11.11 | -11.11 | 100.00% | 56.50%–98.01% | overstated | Lower bounds only |
|  Cyclonus | fresh | 243/243 | 163/243 | -32.92 | -32.92 | 67.08% | 60.94%–72.68% | overstated | Fresh regression, uncertain decisions excluded from coverage |
|  Datadog | historical only | 55/55 | — | — | — | — | — | unsupported or unavailable | Broad edge smoke checks, development corpus |
|  k8s.io | historical only | 57 files | — | — | — | — | — | unsupported or unavailable | Combined compilation only |
|  Cilium-Istio | historical only | 11 + 29 documents | — | — | — | — | — | unsupported or unavailable | Parser counts only |
|  live-AWS | historical only | Unavailable | — | — | — | — | — | unsupported or unavailable | No archived matched live decisions |
|  live-Kubernetes | historical only | Unavailable | — | — | — | — | — | unsupported or unavailable | No archived matched live decisions |
|  live-Istio | historical only | Unavailable | — | — | — | — | — | unsupported or unavailable | No archived matched live decisions |
|  live-Cilium | historical only | Unavailable | — | — | — | — | — | unsupported or unavailable | No archived matched live decisions |

Fresh synthetic graph checks matched 12/16 bridge sets and 16/16 exact margins.

KubeLinter recorded a shorter duration than Shear on the large fixture. The archive cannot establish equal completed work, a comparable latency advantage or an accuracy winner. The strongest evidence is agreement with selected authored references. The bridge-set errors, guardrail false positive, incomplete parity and residual exposure limit broader claims.
