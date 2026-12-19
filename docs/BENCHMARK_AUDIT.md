# Shear independent benchmark integrity audit

See the [subsequent measurement review](benchmark-review.md). Source line references below describe the preserved pre-integration checkout.

## Decision

The local archive does not support a fair scanner ranking, a held-out evaluation claim, or release qualification. It supports narrower, traceable statements about the saved fixture records. The clearest integrity defects are an alert count assigned by literal, a case-ID-dependent prediction, asymmetric input augmentation, labels written into predictor input, and scoring paths that collapse missing or uncertain evidence into negatives. These are findings about the evaluation layer.

**Recomputed from archived rows.** F9 was **23/24 (95.8%)**, including one false positive and one lost margin lower-bound check. F7b retained **100% of modeled RPS across 12/12** rows with numeric measurements, and **0/12** rows had an empty residual-pair list. F7c matched **12/16** expected bridge sets and **16/16** margins. Suite 22d had **0/9** fully tested exact tiers, with 17 executed checks, 10 skipped checks and zero recorded differences. Both v3 qualification records say `passed: false`.

**F6a sensitivity to evidence status.** The historical decision `has a proven finding` produced 20 TP and 20 TN. The 20 recorded negatives include **16 `UNCERTAIN_DYNAMIC`** states and four call-graph-proven rows that the composed endpoint classifies as cluster-isolated. Under the audit rule that an uncertain call graph cannot establish non-reachability, the same saved rows yield 20 TP, 4 TN, 0 FP, 0 FN and 16 unverified negative-label cases. Coverage and all-case accuracy are both **24/40 (60%)**, with an approximate Wilson 95% interval of **44.6–73.7%**. Accuracy conditional on predictions is **24/24 (100%)**, interval **86.2–100%**. This sensitivity analysis changes the evidentiary rule applied to archived rows. The remaining covered negatives still lack an independent oracle. [v3 suite archive](../benchmarks/results/v3-latest.json)

## Scope and evidence status

Reviewed the 23 numbered suites, F1–F9 including subprotocols, the additional Wave 1 scanner comparison, and upstream and live conformance. The comparison source was the local working copy at base `dc74f874af58ee8eed925e941e07f6432529b4c8` with pre-existing local changes. The seven input reports were preserved byte-for-byte. The archived v3 reports declare revision `9d8194ed853d4948c0f85363d6e2f2f4642f76bf`, which was absent from the local Git object database. Earlier waves contain timestamps and environment details but lack a source commit. Current runner source is evidence of how the local implementation works. Historical behavior is attributed to the bytes actually retained or to source paths consistent with those bytes.

| Status | Meaning |
|---|---|
| Recomputed | Arithmetic or outcome accounting repeated from archived per-case rows, or aggregate arithmetic checked from aggregate counts. |
| Historical | A value the old report recorded. Its task, mapping, execution conditions and provenance constrain interpretation. |
| Unverified | A claim with insufficient artifacts, an unresolved validity flaw, or a documented pass predicate that does not establish the claim. |
| Unavailable | The necessary per-case record, execution status, original raw output, oracle, or same-task comparator is absent. |

The archive replay emits eight row views and 76 aggregate matrices or subgroup matrices with their source SHA-256 digests and JSON pointers. Aggregates carry neither reconstructed individual predictions nor inferred coverage. The audit ran the independent scorer tests, archive replay and existing v3 consistency checker. It did not rerun detection, scanners, live probes, or workload benchmarks.

## Findings across suites

| Finding | Evidence and consequence |
|---|---|
| Hardcoded BadPods count | `scripts/run-enterprise-head-to-head.mjs:350` sets Shear's `securityAlerts: 112`. The archive repeats 112. Its equality to the TP count does not identify a measured alert total. Other tools count different objects. No replacement alert count is recoverable. |
| ID-dependent reachability | `packages/core/src/benchmarks/accuracySuite.ts:1024–1036` and `scripts/run-enterprise-head-to-head.mjs:592–596` select `entryNamespace === 'dev'` only for `neg-04`. A separate `assertEntryName` condition scopes more cases for Shear. The archive stores filtered `pathsFound: 0` for `neg-04`. The unfiltered decision is unavailable. The flat rule and scanners do not apply the same scope. Fixture identifiers should serve as join keys. |
| Asymmetric preparation and benchmark-specific mappings | Enterprise Checkov sends the original file to scanners while Shear sees added role/binding/workload context in applicable cases and tests only the mapped edge kinds for that fixture family. Likewise, Suite 6 evaluates Shear on rule-specific augmented resources and the flat rule on raw inputs. Both choices change the task. `run-enterprise-head-to-head.mjs:448–550`, `run-full-benchmarks.mjs:543–655`. |
| Label leakage | Suite 13b converts the actual VEX-Bench reference label into CycloneDX `analysis.state` before predicting. This is a label-preservation test. F1 uses deliberately assigned VEX states for a known subgroup and provides the graph system context absent from the threshold baselines. Suite 22c can use fixture expected counts in reported before-values when computed results are absent. F2 derives the nominal single-cut result from fixture metadata. `run-v2-benchmarks.mjs:188–287`, `run-v2-head-to-head.mjs:192–363,465–502`, `run-v3-benchmarks.mjs:1271–1273`. |
| Missing and failed results | Enterprise uses `Boolean(hitMap.get(key))` after optional output and positive-only mappings. Blank, malformed, timed-out, empty and unmatched outputs can become negative predictions. Async scanner results carry a timeout flag that per-case hit counting ignores. Bundle status and coverage are missing from the archived accuracy rows. v2 F3 similarly uses empty-map fallbacks and ignores exit status for scoring. `run-enterprise-head-to-head.mjs:120–165,340–349,407–435,540–554,627–639`, `run-v2-head-to-head.mjs:569–628`. |
| Partial v3 failure handling | F4a/F7a reject unavailable whole output and record null scores when necessary. A parseable but incomplete or mismapped output can still receive a complete score. Presence of a successful directory invocation does not prove each case was enumerated or supported. `run-v3-head-to-head.mjs:299–327,911–937`. |
| Unverified outcomes | Cyclonus treats `status !== 'DISRUPTIVE'` as allowed, including `UNVERIFIED`. F6a directly records uncertain states that are mapped to negative Boolean outputs. F7b gives credit for a finite preservation percentage without archiving the availability status. It preserves null numeric measurements in source, so a numeric value alone cannot identify how many underlying verdicts were verified. `externalConformance.test.ts:215–219`, `run-v3-benchmarks.mjs:399–458,587–634`. |
| Timing and execution failures | F5 sums command wall times regardless of status, timeout or parse result. V2 and v3 concurrency throughput uses attempted mutations in the numerator even when catch blocks record errors, and checks only edge count equality for rollback. Istio can count a nonzero exit or timeout as a match when no recognized schema-error text appears. The original frequency of these scanner or live-probe failures cannot be recovered. `run-v2-head-to-head.mjs:703–727`, `run-v2-benchmarks.mjs:702–737`, `run-v3-benchmarks.mjs:1107–1133`, `run-live-conformance.mjs:266–288`. |

## Suite inventory

Runner links identify the source of each group. `latest.json`, `v2-latest.json` and `v3-latest.json` are the corresponding archive names under `benchmarks/results/`. Provenance describes the evaluated inputs, including internally constructed context around upstream bytes.

| Suite | Provenance and archived evidence | Integrity assessment |
|---|---|---|
| 1 · BadPods | External manifests, category-derived labels. Shear 128/128, flat rule 46/128. | Labels come from the directory class, path existence and flat flags differ, and only category and aggregate counts are saved. The alert literal is in the additional comparative runner. |
| 2 · KubeHound | External files in one compiled environment. 17/17 selected static positives, 2/2 separate named controls, 24 files total. | Six hand-mapped helper/runtime files are outside the positive denominator. Any nonexcluded edge or path participation can count as detection. This is a scoped integration diagnostic. |
| 3 · Kubernetes Goat | External files, combined graph. 16 files, six reported paths and 14.3% residual exposure. | No independent expected-path inventory. `minimalCutStepsToZero` records plan length despite remaining exposure. |
| 4 · Checkov K8s | External fixtures plus benchmark context. 29/34 Shear and 19/34 flat. | PASS/FAIL filenames, family-specific edge mappings and context. Ambiguous/unlabeled files and a named case are skipped. The external runner sends raw bytes to scanners. |
| 5 · Trivy K8s | External check fixtures, unpacked good/bad YAML. 15/16 Shear and 9/16 flat. | Upstream policy labels are compared with Tier Zero path presence or flat flags. The materialized filenames in the comparative runner expose good/bad classes. |
| 6 · Kubescape Rego | External fixture assertions plus internal augmentation. 79 scored, 73/79 Shear and 20/79 flat. | `expected.json` reduced to object/array non-emptiness. Known rule mapping chooses edge or path criterion, Shear gets added context, flat rule receives raw inputs, incomplete test folders can disappear. Header says 81 but report says 79. |
| 7 · IAM Vulnerable | External policy vectors in authored scaffolding plus ten authored controls. 43/43 Shear and 10/43 flat. | Mixed-origin positive-only external subgroup and internally authored negatives. A miss list and totals do not establish case-level coverage or an independent cloud oracle. |
| 8 · CloudGoat and production IAM | Mixed. CloudGoat 8/9 constructed scenarios. Cloudsplaining is a graph profile, and the ALB input is a single control. | Terraform actions are extracted and repackaged into an evaluation context. The miss is retained. The other outputs are integration diagnostics without complete reference labels. |
| 9 · CNCF components | External manifests. 36 report rows with manifest sizes, graph counts and timings. | Input catalog and integration smoke study. No labeled negatives, independently adjudicated findings or paired timing samples. Old 35-system caption disagrees with 36 rows. |
| 10 · Combined CNCF | Mixed assembly of external manifests. 36 combined, 149 reported paths, 18.2% exposure after cuts. | Merged cluster is a constructed topology. Reports measured counts and model outcomes, with no production truth labels. |
| 11 · Graph accuracy and cut traps | Internal. Native 30/30 versus flat 10/30. WASM 30/30 aggregate. Eight cut traps. | `neg-04` and scoped Shear predicates, unequal flat criterion. Only native and flat have paired Boolean results. The traps use generated models and engine-derived checks. Equal native/WASM totals cannot establish row parity. |
| 12 · Scaling | Internal, seven tiers. Graph sizes, query and ingest percentiles, optional WASM. | Timing passes use different repetition counts. No stored timing samples or WASM result rows for correctness parity. Missing counterfactual timing can become zero. Seven points are insufficient to establish asymptotic complexity. |

[Wave 1 benchmark runner](../scripts/run-full-benchmarks.mjs) · [Wave 1 suite archive](../benchmarks/results/latest.json)

| Suite | Provenance and archived evidence | Integrity assessment |
|---|---|---|
| 13 · SBOM, VEX and OCI | Mixed. 26 parser fixtures, 75 VEX-Bench source labels and 45 real OCI snapshots in a constructed audit. | Parser success accepts any scan or overlay. VEX state encodes the label, and the Tier Zero endpoint counts a DoS-only case separately. Snapshot filter counts differ in units and do not measure production false positives. |
| 14 · Virtual patch | Internal. 12/12 modeled `solvedToZero` rows. | Suite may choose the lower residual across two paths and uses a fallback when initial exposure is zero. Scanner results are literals. Verify the applied plan independently against all starting pairs in future runs. |
| 15 · Workflow/GitOps | Internal 20/20 cross-plane rows plus external Flux and workflow examples. | Case-level Shear results can be recomputed. The Flux finding count and authored expectations are insufficient to establish false-positive rates on external workloads. F3b has capability annotations for workflow linters. |
| 16 · Hyperscale and speculative decisions | Internal load tiers with snapshot-derived package data. 50 sequential decisions per tested tier and 40 concurrent attempts. | Concurrent verdict correctness and state identity are unavailable. Conflict counter catches errors, throughput uses attempts and rollback checks edge counts. Disk and timing are archived observations. |
| 17 · Flat federation | Internal. Four folded synthetic fleets, 10–100 clusters. | Effective assets and graph reduction are model inputs/derived summaries. No full-inventory input receipt or independent end-to-end equivalence check. |

[Wave 2 benchmark runner](../scripts/run-v2-benchmarks.mjs) · [Wave 2 suite archive](../benchmarks/results/v2-latest.json)

| Suite | Provenance and archived evidence | Integrity assessment |
|---|---|---|
| 18 · Multi-cloud | External 73 files with parse counts plus 24 internal F4b cases. | External workload coverage is a parser count. Recomputed internal F4b 24/24 describes fixture outcomes, not external accuracy. F4a is a separate head-to-head subprotocol. |
| 19 · Call graph | Internal F6a, external polyglot parse corpus, separate mixed F6b funnel. | Archive Boolean 40/40 becomes 24/40 correct across all cases with strict uncertainty handling. The 57 external source files have parser counts but no independent case-level reachability labels. |
| 20 · Mesh, traffic and resilience | Internal. F7a 24/24. F7b 0/12 fully remediated. F7c 12/16 bridges, 16/16 margins. | Separate classification, traffic and exact-graph tasks. Numeric preservation measures a modeled quantity. No recorded availability status. Margin exactness and bridge-set exactness must remain separate. |
| 21 · Temporal bisect | Four authored timelines plus external snapshots at five release tags. | 4/4 exact authored root causes recomputed. Tag labels and query reductions do not establish live vulnerability detection or end-to-end speed. Skipped timelines are omitted from the legacy rate. |
| 22 · Ablation, ceiling, federation, native/WASM | Internal generated benchmarks with some external package inputs. | 22a archived 4.03× combined timing, a single configuration with recorded cut equivalence. 22b archived 176.1 attempts/s, verdict accuracy sequential and rollback count-only. 22c reports a 50-node folded representation, with expected-count fallbacks for missing before-values. 22d has 0/9 full exact tiers. Cut equality compares sorted IDs and CVE equality selected workload/CVE keys, even when both dimensions run. |
| 23 · Identity, guardrails and collectors | Internal labeled guardrail fixtures, six-provider replay and recorded drift sequence. | 23/24 classification, 8/9 margin lower bounds. Six-provider replay and three epochs exercise fixtures. Live coverage and exact-margin equivalence are unavailable. |

[Wave 3 benchmark runner](../scripts/run-v3-benchmarks.mjs) · [Wave 3 suite archive](../benchmarks/results/v3-latest.json) · [Parity archive](../benchmarks/results/v3-wasm-parity.json)

## Comparative protocols

| Protocol | Case unit and inputs | Assessment |
|---|---|---|
| F1 · CVE reachability | 60 constructed pairs and separate OCI observations. | Graph endpoint uses context and selected VEX answers, while policy functions use severity, fix status, KEV or EPSS. Several named scanner settings are rule emulations. Raw findings and actionable unique CVEs have different units. Only confusion totals for comparisons are retained. |
| F2 · Unpatched containment | Twelve scenarios. | Three scanner 0/12 values are constants, and the 7/12 naive baseline uses fixture flags and expected cut count. Shear has a simulation record. Equal-task scanner remediation predictions are unavailable. |
| F3 · CI/CD | F3a selected public workflow inputs plus three internal controls. F3b authored cross-plane inputs. | F3a any supply-chain edge, any zizmor finding at selected thresholds and any actionlint diagnostic are different targets. Missing fixtures and scanner results can disappear or count as clean. F3b marks linters unsupported. No comparator case rows. |
| F4 · IaC and pivots | F4a 60 generated Terraform variants. F4b 24 authored multi-cloud cases. | F4a thresholds both look like high severity, but edges and named policy failures differ. Shear receives in-memory text, Trivy reads on-disk files with an appended newline and a different invocation scope. Whole-output handling improved, case coverage remains unproven. Checkov unavailable. Aggregate confusion matrices only for F4a. F4b recorded Shear with no equal-task peer. |
| F5 · Pipeline latency | 45 SBOM rows in archive. Per-image scanner calls and a separate Shear CLI audit on a constructed manifest/scan-data directory. | Unchecked statuses contribute to timings. Shear consumes existing scan data and skips the equivalent scanner task. The arithmetic sum is illustrative overhead without success receipts, repetitions or paired uncertainty. |
| F6 · Call graph and alert funnel | F6a 40 authored labels, F6b external images in constructed topology. | F6a flat baseline only aggregate, uncertainty accounted separately above. F6b counts 46 workloads, 45 real images, five exposed workloads and four mapped to source, including the constructed reference that contributes the only proven result. Raw alert ratios are volume observations, not accuracy. Archived OSV sample unavailable and auto-VEX count 0. |
| F7 · Mesh, traffic and graph resilience | 24 authored L7, 12 modeled traffic and 16 authored graph fixtures. | F7a Shear any path versus Trivy any severity-filtered failure, with aggregate comparator counts and no independent execution coverage map. F7b naive percentage comes from fixture RPS fields. F7c bridge oracle and margin checks are independent of each other and must retain failures. |
| F8 · Temporal fault attribution | Four authored timelines. | Only Shear has case rows. The linear comparison counts driver work at different boundaries and assumes a scan policy. In the 100-commit record there are 2 reported Relate queries, 15 total driver queries and 16.06× recorded latency ratio. These are different quantities. |
| F9 · Guardrails | 24 internal cases, guardrail-blind rule and provider replay. | The flat model ignores guardrail concepts by design. Only aggregate flat counts survive. F9 is 23/24, with the GCP Deny negative misclassified. Replay does not establish live collection success. |

[Wave 2 comparisons](../scripts/run-v2-head-to-head.mjs) · [Wave 3 comparisons](../scripts/run-v3-head-to-head.mjs)

The separate Wave 1 K8s headline pools BadPods 128, Trivy 16, Checkov 34 and a 28-case subset of Suite 11 for 206 items. Shear's 200, Trivy's 184, Kubescape's 171, KubeLinter's 171 and Polaris's 162 correct are historical aggregate counts under different decision predicates. The source also combines per-file and directory scans. Several maps reduce paths to a basename or join name/kind within a category, without a complete per-case join receipt. The 5,479-manifest stress run uses a different workload from the accuracy pool. These records cannot establish a comparative accuracy–latency frontier. [Wave 1 comparison runner](../scripts/run-enterprise-head-to-head.mjs) · [Wave 1 comparison archive](../benchmarks/results/enterprise-head-to-head.json)

## Conformance

| Corpus or probe | What the local code actually establishes |
|---|---|
| Cyclonus | 243 calls compare an expected cell with a Boolean. `UNVERIFIED` passes an expected allow, and unsupported expected-grid cells can become denials by the `=== '.'` conversion. Parse acceptance of at least 12 docs does not assert exact rule identities. Historical status coverage is unavailable. |
| Datadog | 55 upstream definitions provide permissions used to build test inputs. A broad edge-class or target match suffices and two read-only controls are checked. The test does not bind each result to its particular upstream chain. The corpus drove additions to supported rules. |
| Kubernetes production infrastructure | 57 inputs pass through a combined graph compilation. Assertions check a nonempty graph, incomplete coverage and a rejected safety certificate. No per-file semantic truth labels. |
| Cilium and Istio fixtures | Counts and parser coverage are asserted. The test comment promises a counterfactual availability check, but its final graph assertions only require defined warning arrays. Policy-semantic conformance is unavailable from this test. |
| Live AWS | Compares the simulator with a broad Shear edge predicate that admits nonblocked uncertain edges. An absent simulator decision becomes a denial. One failed evaluation can change a whole partially executed probe to skipped. |
| Live Kubernetes | One anonymous-access smoke probe against an expected denial. It does not evaluate a matched Shear decision in the same function. |
| Live Istio and Cilium | First five sorted Istio files, with no requirement for a successful analyzer exit in the matcher. Cilium checks the client and skips the datapath oracle. Default strict mode fails disagreements and can allow all probes to skip unless `--require-all` is used. |

Pinned upstream commits describe origin. Documentation records tuning with Cyclonus and Datadog, which makes these development/regression fixtures. The archive contains no before-tuning freeze or independent holdback receipt. [Conformance tests](../packages/core/src/externalConformance.test.ts) · [Live probe runner](../scripts/run-live-conformance.mjs)

## Disposition

Use the [independent scoring protocol](BENCHMARK_METHODOLOGY.md) for prospective comparisons. The [claims inventory](BENCHMARK_UNSUPPORTED_CLAIMS.md) records contradicted and unsupported statements. The [limitations](BENCHMARK_LIMITATIONS.md) specify unavailable measurements and requirements for interpreting future reports. The proposed reporting changes keep the old records available, identify them as archives in the documentation and web UI, and withdraw hardcoded scanner-remediation comparisons from the landing page.
