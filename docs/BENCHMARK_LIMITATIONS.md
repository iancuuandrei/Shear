# Shear benchmark limitations

## What the archive can establish

The [audit](BENCHMARK_AUDIT.md) distinguishes recomputed row results, historical aggregates, unverified claims and unavailable measurements. Replay checked seven archived files and did not generate new scanner or engine predictions. The legacy runner source was inspected at local base `dc74f874af58ee8eed925e941e07f6432529b4c8` with pre-existing edits. The v3 archived SHA was absent as a local Git object. The source receipt does not establish a clean tree, exact binary identity, raw inputs for the run, or reproducing every archived result. Earlier reports lack source revisions.

| Gap | Consequence |
|---|---|
| The original unfiltered Suite 11 decisions, including `neg-04`, are absent. | Recomputed 30/30 is conditional on the archived filter. An ID-neutral outcome or corrected 30-case score is unavailable. |
| Legacy comparator predictions use either aggregate-only storage or different task predicates. | A fair paired test, coverage-adjusted ranking, and a revised combined K8s score are unavailable. F4a and F7a archive complete reported matrices without proving complete per-case execution. |
| Early reports lack complete process status, per-case scan receipts and raw stdout/stderr. | Historical false negatives and true negatives may include failures or unhandled cases. Their frequency and effect cannot be recovered. The recorded name of a scanner mode does not prove execution. |
| VEX classification receives assigned labels. | VEX-Bench propagation can be regression-tested, but an independent diagnostic accuracy estimate needs labels withheld from the predictor. |
| V3 F6a has uncertainty states. | The sensitivity score shows what happens to archived coverage and end-to-end correctness under stricter evidence. It does not repair labels, rerun the model or validate four cluster-isolated negatives independently. |
| Historical cases are convenience fixtures with correlated templates and overlapping subprotocols. | Do not pool unrelated tasks or repeated suite/protocol representations, estimate population prevalence, or interpret fixture intervals as production uncertainty. No eligible historical pool across distinct datasets shares a verified task and a complete receipt. |
| Upstream external conformance was used in development, or checks coarse properties. | External origin does not establish blindness, independent labels or complete policy semantics. Neither effective input counts nor a test pass authorizes a held-out claim. |
| Provisioning and live execution logs are unavailable. | Recorded replay and model-based traffic preservation cannot certify live service availability. F7b did not record availability statuses. |
| Timings generally report one batch or summaries without raw matched observations. | Performance claims remain environment- and workload-specific. Statistical latency comparison and service throughput cannot be established from the old summaries. |
| Scaling and federation use generated topologies and folded effective sizes. | Folded node counts and file sizes do not describe the cost of indexing a full live fleet. The source contains fallback paths that would need separate receipts. |

## Boundaries of the independent scorer

The scorer checks a fixed binary task over explicit outcomes. It requires a common manifest, a declared run inventory, matching hashes and a complete case matrix. It can verify the bytes it receives. Data selection, adapter faithfulness, upstream licensing, declared input identity, external labels and sampling design require independent review of the frozen artifacts. A tool can still claim the right digest while supplying misleading results. Independent scoring cannot retroactively repair ground-truth leakage or establish label validity.

Per-dataset and pooled intervals assume independent units under their working models. Selection, clustering and heterogeneous strata can invalidate that model. Sparse results can yield wide or undefined metrics. Exact paired tests concern correctness under the registered binary outcome rule. The scoring implementation provides no cluster-level sampling correction and no paired significance test for latency, continuous traffic, benefit/cost or multi-class labels.

The [reconstructed head-to-head comparison](BENCHMARK_COMPARISON.md) supersedes the archive-only assessment for equivalent-input Kubernetes (257 external manifests + S11), Terraform (`F4a`), Service Mesh (`F7a` + deconfounded ablation), real SBOM scanning (50 CycloneDX SBOMs), paired latency (128 BadPods), F7b feasibility/optimality, F7c brute-force bridge verification, and 9-tier S22d Native/WASM parity. Historical runner references in the audit refer to the pre-integration sources. External labeled Terraform/Cloud-IAM suites, `zizmor`/`actionlint`/`checkov`/`osv-scanner` runs, blind non-VEX CVE reachability, and held-out production workload trials remain outstanding.
