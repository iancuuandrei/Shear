# Claims inventory: before and after the evaluation review

The table below lists every public headline claim that changed. The "before" column is the hackathon-era wording, from the README, docs, website, deck and video. The "after" column is the current wording and the artifact that backs it. Figures marked † are bound to their evidence by [`headline-claims.json`](../benchmarks/results/complete-audit/headline-claims.json) and checked by `npm run test:audit`.

## Strengthened or newly established

| Topic | Before | After | Evidence |
|---|---|---|---|
| Mathematical validation | Not quantified | 11,471† instances agree with independent oracles, with 0 disagreements. Dominators are exhaustive over 4,096† four-vertex digraphs. | [`math-post-fix/`](../benchmarks/results/complete-audit/math-post-fix/math-verification.json) |
| Bridge certification | Assumed correct | Defect DEF-DOM-01 found and fixed: 502 → 0 violating graphs out of 8,251, with 6,250† enumerated exhaustively | [`def-dom-01-validation.json`](../benchmarks/results/complete-audit/def-dom-01/def-dom-01-validation.json) |
| Precision | "99.2% precision" (archived, mixed decision rules) | 98.3%† precision, the highest of all configurations compared on 253† distinct external manifests, with 3 false positives† | [`comparative.json`](../benchmarks/results/complete-audit/comparative/comparative.json) |
| Competitive accuracy | "Every benchmark scores higher" / "97.1% on 206 files" | 88.1%† accuracy, practically equivalent to Trivy's security profile (TOST ±5 pp). Significantly ahead of Kubescape (+15.0 pp†) and of default-configured scanners. | same |
| Constrained remediation (F7b) | "Qualification failed: 0/12 remediated" | The target was infeasible by construction. Shear detects the infeasibility and reaches the optimal partial residual in 12/12†. | [`f7-f9-independent.json`](../benchmarks/results/complete-audit/math/f7-f9-independent.json) |
| Call-graph reachability (F6a) | "24/40 strict" (later reading) | 24/24 decided under the default contract; 40/40 with the inventory attestation the engine requires | [`f6a-investigation.json`](../benchmarks/results/complete-audit/f6a/f6a-investigation.json) |
| Native/WASM parity | "0/9 full parity" (archive) | 22/22† applicable checks and 160/160† random-graph result sets identical | [`s22d-parity-fresh.json`](../benchmarks/results/math-and-protocols-reconstructed/s22d-parity-fresh.json) |

## Qualified

| Topic | Before | After |
|---|---|---|
| Cyclonus | "243/243 truth table" | 163/243† decided, all correct, 67.1%† coverage. The remaining cells are `UNVERIFIED` because the test supplies one observed flow per cell. |
| Dominator bridges (F7c) | "16/16" | 16/16 under the per-pair definition; 12/16 against the fixture's maximal-bridge definition |
| Identity guardrails (F9) | "24/24" | 23/24. The miss is one GCP case whose label is disputed. Margins equal exhaustive enumeration 9/9. |
| S11 multi-hop accuracy | "30/30" | 29/30 without case-specific scoping. 26/26 on the unscoped subset (single-resource scanners 42–73%), not significant after multiplicity correction against Trivy. |
| Admission latency | "Sub-5 ms" | About 1–2 ms for the in-process check (1.17 ms† median). The cold CLI command takes about 0.5 s. |
| Federation | "1,000 clusters / 10M assets in 368 KB" | A 368 KB folded summary of a modelled 1,000-cluster fleet; 10M is a model input |
| Statistical relation to Trivy | "Statistically tied" | Practically equivalent by TOST (±5 pp). Not established without BadPods or with disputed labels flipped. |
| Primary external population | 257 observations | 253 distinct inputs (four byte-identical manifests appeared under two rules each); 257 reported as a sensitivity analysis |

## Withdrawn

| Claim | Reason |
|---|---|
| VEX-Bench 75/75, F1 60/60 | The ground-truth label was supplied as input |
| F7a mesh 24/24, "9/12 deconfounded vs 0/12" | Fixture perfectly confounded with a cluster-admin binding; mixed decision predicates |
| F2 "12/12 vs 0/12 scanners" | The scanner values were literals; scanners do not attempt the task (Shear's 12/12 is retained under S14) |
| F6b "2,681 → 1 (99.96%)" | The single finding came from a constructed reference workload |
| "298/298 third-party conformance" | Combined Cyclonus 243/243 (see above) with a broad edge-presence check on a development corpus |
| F4a "30.8× faster", F7a "14.4× faster", S22a "5.63×", F8 "20×", F5 overhead percentages, K8s-scale ratios | Values not in the saved runs, operation counts presented as time, or different work per tool |
| S16/S22b "2,315 / 2,133 req/s" | Attempted operations, including errors |
| BadPods "112 security alerts" | A hardcoded literal |
| "Every benchmark scores higher than a flat linter" | Mixed decision rules and augmented inputs |

## Where the old wording still appears

- **Archive files** keep the original wording so that the review can be traced: `benchmarks/results/*.json` (byte-identical), the first integrity audit and archive replay documents, and [`docs/assets/archive/`](assets/archive/).
- **The hackathon demo video** is marked as a historical artifact in [`video/remotion/README.md`](../video/remotion/README.md).
