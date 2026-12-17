# Shear independent benchmark methodology

The independent scorer consumes a frozen label manifest and precomputed predictions. It runs with Node.js 20 or newer and uses the Node standard library. The scorer loads neither the engine nor external scanners.

## Freeze the task before predictions

1. **Define one case unit and decision rule.** For example, label one item positive if the frozen reference meets the target condition. State which evidence confirms a positive, which evidence confirms a negative, and the behavior under incomplete analysis. Record task scope, input preparation, invocation policy and timeout. Use the same rule and exact prepared inputs for every tool within a comparative task. If a tool cannot express that target, report a capability gap or use a separately declared task.
2. **Register the full evaluation inventory.** Freeze all selected cases, origins, eligibility and planned tools. Publish the selection and reasons for any exclusions before looking at predictions. Keep variants, duplicate families and repeated runs together when splitting data. Retain every attempted evaluation and operation boundary, including failed and retried runs. Agree on a retry policy before collecting outputs.
3. **Keep the truth and identifiers out of the tools.** A custodian holds the label manifest. Prepare a label-free handoff containing only inputs, necessary contextual state, and opaque identifiers. Use identical input bundles for each tool. Preserve meaningful format, layout and filenames when the task requires them. Evaluate renaming or ordering as end-to-end sensitivity checks where semantics permit. A shared scoped endpoint, actor or target belongs in the registered case input or task contract, with a generic matching rule for every tool.
4. **Preserve provenance separately for inputs and labels.** Record original source, exact revision or snapshot, transformation, label source, and selection rule. An externally published input with internally authored scaffolding belongs in the mixed stratum. External source alone does not establish label independence or holdout status. Reserve held-out claims for a time-stamped split recorded before tuning, with controlled access, deduplication and an independent truth process.
5. **Lock adapters and validate execution.** Keep tool release and binary hashes, adapter source, full configuration, database/policy snapshots, environment, arguments, working directory, logs, status and raw output. Translate each tool only by a frozen, label-blind rule. A negative requires successful handling of the specific case and sufficient evidence under the task contract. Emit explicit nonprediction rows for cases with no defensible class. Never convert an empty, malformed or unmatched output into a negative merely because it contains no positive finding.
6. **Run the independent join after collection.** The custodian attaches the exact manifest SHA-256 to each run receipt. Verify input and output digests against the preserved artifact bytes before accepting a publication. Keep the report, input manifests, prediction rows and raw evidence together. Publish all registered cases and tools, regardless of outcome.

## Input and commands

From the repository root, use a fresh output directory with an existing parent.

```sh
node benchmarks/independent/cli.mjs manifest.json predictions.json new-report-dir
node --test benchmarks/independent/score.test.mjs
node benchmarks/independent/recompute-archive.mjs . new-archive-report-dir
```

All files are UTF-8 JSON. Hashes are lowercase 64-digit SHA-256 strings. The Node API accepts UTF-8 bytes as `score(manifestBytes, predictionBytes)` from `benchmarks/independent/score.mjs`.

| Object | Required fields |
|---|---|
| Manifest | `schemaVersion: 1`, `task`, `plannedRuns`, `datasets` |
| Task | Nonempty strings `id`, `unit`, `decisionRule`, `preparation`, `protocolRevision`, and `executionPolicySha256`. The latter hashes the frozen policy for execution, timeouts, supported statuses and adapter contract. |
| Planned run | `tool`, `version`, `adapterSha256`, `configurationSha256`. Use a unique tool name for every registered variant. |
| Dataset | `id`, `origin` (`external`, `internal` `mixed` or `held-out`), `inference` (`independent` or `descriptive`), `provenance`, and nonempty `cases`. Set `descriptive` whenever independently sampled case units have not been established. |
| Dataset provenance | `source`, `revision`, `labelSource`, `selection`, `snapshotSha256`. The snapshot digest covers preserved corpus bytes or a frozen inventory with file digests. |
| Label row | Globally unique `caseId` and `inputSha256`, plus `label` (`positive` or `negative`). An input digest covers the exact case payload, including the scope of distinct case units from a single input, fixture context and meaningful path layout. |
| Prediction document | `schemaVersion: 1`, `manifestSha256`, `runs`. All registered runs must be present. |
| Prediction run | The four registered tool fields, exact `manifestSha256`, `rawOutputSha256`, and `predictions`. |
| Prediction row | `caseId`, `inputSha256`, and `outcome` from the outcome table below. |

The scorer verifies the exact manifest bytes against all bindings, the frozen tool specifications, and per-case input hash equality. Missing, duplicate and unexpected case rows or runs cause an error before report creation. Labels are joined by opaque ID and are used only for scoring. Row order and optional filename fields do not affect counts or tests. Re-encoding the manifest changes its byte digest and requires rebinding. The output also records a per-dataset SHA-256 of sorted JSON tuples `[caseId, label, inputSha256]` and SHA-256 of the entire prediction file. Immutability requires keeping the frozen evidence alongside the report and checking its bytes against those digests.

| Outcome | Meaning |
|---|---|
| `positive`, `negative` | Valid categorical decision under the common task rule. |
| `abstention` | Tool deliberately declines or the declared task is unsupported for the case. |
| `unknown` | Explicitly unknown decision. |
| `unverified` | Output provides insufficient, uncertain or incomplete evidence for either class. |
| `error` | Launch, nonpermitted exit, malformed output, or other execution/adapter failure. |
| `timeout` | The registered time limit was reached. |

## Estimands and uncertainty

| Quantity | Definition |
|---|---|
| Full outcome matrix | Two truth rows by seven outcome columns. The binary 2×2 TP/TN/FP/FN submatrix uses only positive and negative outcomes. |
| All-case accuracy | (TP + TN) divided by every registered case. All uncovered cases are unsuccessful here. This is the primary comparison endpoint. |
| Accuracy, precision, recall and specificity | On covered decisions, (TP + TN)/covered, TP/(TP + FP), TP/(TP + FN), and TN/(TN + FP). Conditional recall can be high at low positive-class coverage. |
| F1, balanced accuracy and MCC | 2TP/(2TP + FP + FN), the mean of recall and specificity, and (TP×TN − FP×FN) divided by the square root of the product of the four marginal totals. |
| Coverage and failure rates | Covered/total, coverage within each truth class, and one rate over total for each of abstention, unknown, unverified, error and timeout. |
| Pooling | Per-dataset output and micro metrics from summed counts. Macro is the unweighted mean of per-dataset metrics. Pools are calculated separately for external, internal, mixed and held-out origins. |
| Undefined metrics | A zero denominator yields JSON `null` and an empty CSV cell. If any macro component is undefined, the corresponding macro metric is undefined. All contributing datasets and counts remain visible. |

Approximate **95% confidence intervals** use Wilson scores for proportions. F1 uses the monotone transform of the Wilson interval on Jaccard, `TP/(TP+FP+FN)`. Balanced accuracy averages two Wilson intervals using a Bonferroni allocation. MCC uses a Bonferroni box on the four multinomial cell probabilities, propagated conservatively through the formula and clipped to [−1, 1]. Under sparse marginals it can be very wide. Macro intervals allocate the error level across all member datasets and average their lower and upper bounds. Micro intervals use a pooled independent-unit working model. The reported intervals are marginal per metric and scope. On authored, tuned, clustered or convenience samples, regard them as descriptive working-model intervals. They provide no estimate of production generalization.

**Paired comparison.** Every declared tool pair is joined on all registered cases for each dataset and each origin pool. Exact two-sided McNemar tests use discordant pairs in all-case correctness, with all uncovered outcomes counted as unsuccessful. Report both discordant counts, the paired accuracy gap, a conservative approximate 95% Wilson–Bonferroni interval for the gap, and raw and Holm-adjusted p-values across the report. The output flags descriptive dataset and pool tests. Treat p-values as inferential evidence only under a defensible independent unit design. For collections with multiple rows per project, deployment or fixture template, preregister a grouped design and obtain a group-aware analysis before making an inferential claim. Do not recover pairs or p-values from aggregate counts.

## Reports

`report.json` contains provenance, frozen digests, all metrics, paired comparisons and case rows. `metrics.csv` contains counts and intervals by scope, `comparisons.csv` the paired tests, `datasets.csv` the provenance and `cases.csv` the joined case ledger. Strings resembling spreadsheet formulas are escaped in CSV. JSON retains exact strings. Report generation reserves an exclusive directory and writes the JSON last. A write failure can leave an incomplete directory. Store each complete report as a separate receipt.

The archive replay writes separate tables. Its row views defer to original outcome interpretation except for the explicitly labeled F6a sensitivity. Its aggregate table recomputes point metrics only from stored counts. Historic coverage, comparability and execution receipts remain unknown. Keep alerts, latency, throughput, traffic preservation, exact parity and remediation as separately defined outcomes.

## Non-classification protocols

For timings, register the unit, phase boundaries, hardware, software/database versions, warmup/cache policy, process isolation, run order and number of repeats. Measure the same completed work under the same budgets. Archive raw samples, success/timeout counts and a paired latency analysis based on matched repetitions. Report throughput in successfully completed operations and show attempted operations separately.

For an integration or parity check, define required dimensions and compare complete canonical outputs against a pinned independent oracle or state which equality is implemented. Keep unexecuted dimensions in the requested denominator. For remediation require receipts for the applied plan, independent checks of residual exposure and preserved dependencies, and a distinct availability status. Report fixture simulation as such. Alert count reductions require a common unit plus an adjudicated matched population before interpreting reductions as false-positive savings.
