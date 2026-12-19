# Benchmark root causes

Each discrepancy is traced to one of six origins:

- the implementation
- the benchmark construction
- the reference solution
- the evaluation contract
- missing evidence
- the scoring or reporting methodology

Every finding comes with the script that reproduces it and the artifact that records it. `npm run test:audit` re-runs the investigations into a temporary directory and fails if any recorded finding changes.

Diagnostic variants change only the evidence supplied to the engine, never its code. They are not substituted for official scores.

## Summary

| Benchmark | Recorded result | Established | Incorrect | Uncertain | Origin |
|---|---|---|---|---|---|
| Cyclonus | 163/243 decided, 80 `UNVERIFIED` | Reference correct (243/243 independent re-derivation). All 80 share one cause. With the coverage gate satisfied, 0 of them hide a wrong decision. | Reading the 80 as either correct or wrong | Whether Shear answers the Cyclonus question for 23 cells: it cannot under its availability contract | Evaluation contract + missing evidence |
| F6a | 24/40 decided, 16 `UNCERTAIN_DYNAMIC` | The 16 are the engine refusing to assert absence without an inventory attestation. With the attestation (applied to all 40, label-blind) the result is 40/40. | Archived 40/40 under the original contract; the reconstructed harness mapping | Generalisation beyond authored fixtures | Evaluation contract + scoring mapping |
| F7a | 24/24 | Labels perfectly confounded. Deconfounded: 12/24 under the path rule, 19/24 under the internet-entry rule. | The archived 24/24 and the earlier "9/12 vs 0/12" headline | Labels for `istio-tn6` and `cilium-tp1` | Benchmark construction + implementation |
| F7b | 0/12 zero residual (qualification failed) | Zero residual is infeasible under the strict constraint. Shear's plans are feasible and partially optimal 12/12. | The qualification target | The strict safety rule is one stated rule | Reference solution |
| F7c | 12/16 bridges (later "16/16") | Both numbers are correct under different definitions | Quoting either without its definition | Which definition the product promises (the type contract says per-pair) | Reference definition |
| F9 | 23/24, 8/9 margins | One case drives both misses. Margins match exhaustive enumeration 9/9. | Counting them as two independent errors | The label of `f9-tn11` | Reference ambiguity |
| S03 | 14.3% (archived), 33.3% (reconstructed) residual | Both describe the same 2 pairs. A fixed 20-step budget stops the plan; zero residual is feasible. | "Minimal cut steps to zero" | Cut-count optimality | Implementation + reporting |
| S13b | 75/75 | Ground-truth label written into the input | The 75/75 | Blind performance (needs 35 external repos) | Benchmark construction (leakage) |
| S22d | 9/9 full parity (claim), 0/9 (archive) | BFS and cut parity 9/9. CVE parity applies to 4 tiers and holds there. | Both headline numbers | Semantic equivalence beyond selected outputs | Reporting |
| F8 | 20× | Operation count, not time. End-to-end in a fresh process ≈ 1.0×. Search-only vs a fair backward scan 8.2×. | 20× as speed; the 1.23× end-to-end figure (not reproduced) | Absolute latency under load | Reporting methodology |

---

## 1. Cyclonus: 80 `UNVERIFIED` outcomes

**Script:** [`cyclonus-investigation.mjs`](../benchmarks/independent/cyclonus-investigation.mjs). **Ledger:** [`cyclonus-cells.csv`](../benchmarks/results/complete-audit/cyclonus/cyclonus-cells.csv) (243 rows, every variant). **Summary:** [`cyclonus-investigation.json`](../benchmarks/results/complete-audit/cyclonus/cyclonus-investigation.json).

### Is the reference valid?

Yes. [`netpol-oracle.mjs`](../benchmarks/independent/netpol-oracle.mjs) is a NetworkPolicy evaluator written from the Kubernetes API semantics. It covers additive allow-unions, namespace-local `podSelector`, `namespaceSelector`, `matchExpressions`, `ipBlock`/`except`, named ports and `policyTypes` defaulting, and it imports nothing from the engine. It reproduces all 243 cells of `analyze-probe.txt` for the seven `simple-example` policies. Unit tests in [`audit-findings.test.mjs`](../benchmarks/independent/audit-findings.test.mjs) check the oracle on hand-built cases.

### What the test measures versus what the API answers

`externalConformance.test.ts` builds one graph per cell. Each graph has a single edge and a telemetry window containing exactly one observed flow, `src → dst`. The test then calls `verifyCounterfactualAvailability(graph, ['apply-cyclonus'], telemetry)`.

That function answers a different question: is applying this policy set zero-downtime for every workload it targets, given the traffic observed for those workloads? Its targets include both edge endpoints. Its NetworkPolicy branch returns `VERIFIED` only when every target has observed traffic in every governed direction.

### Individual outcomes

| Class | Cells | Verifier reason |
|---|---:|---|
| Expected deny, `DISRUPTIVE` | 51 | Policy blocks the observed flow |
| Expected allow, `VERIFIED` | 112 | All targets covered and nothing blocked |
| Expected allow, `UNVERIFIED` | 80 | "Target workload(s) lack complete inbound/outbound Hubble coverage" (27 inbound, 34 outbound, 19 both) |

Every one of the 80 touches namespace `y`, where all policies live:

- 30 cells have the destination in `y`.
- 42 cells have the source in `y`.
- 8 cells have both endpoints in `y`.

The sole explanation is the coverage gate.

### Do the abstentions hide errors?

Four harness variants change only the evidence supplied:

- **Profiling all pods, or setting the flow direction from the section:** no change, 80 still `UNVERIFIED`.
- **Synthetic inbound plus kube-API evidence on both endpoints:** 30 cells turn `DISRUPTIVE`. This variant is confounded. The synthetic inbound traffic to `y/a`/`y/c` and the kube-API egress of `y/c` are themselves blocked by the policies, so `DISRUPTIVE` refers to them, not to the cell flow. It is kept on record as a negative example of diagnostic design.
- **Policy-consistent auxiliary coverage:** for each endpoint and governed direction not covered by the cell flow, one observed flow to or from a peer that the independent oracle allows is added. Under that contract:
  - 57 cells become `VERIFIED` and correct.
  - 0 become `DISRUPTIVE`.
  - 23 stay `UNVERIFIED`, and all 23 are cells where no allowed peer exists: `y/c` ingress in the Ingress set (8), `y/c` egress in the Egress set (8), and `y/a` ingress in the Combined set (7).
  - No decided cell changes. Choosing the last allowed peer instead of the first gives identical results.

### Conclusions

| Question | Answer |
|---|---|
| Same logical property? | No. Cyclonus asks about connectivity of one flow; the API certifies the availability of a policy rollout. |
| Policy-level semantic correctness | 163/163 decided cells correct; 0 errors exposed when coverage is supplied (220/220 decided under the diagnostic contract) |
| Runtime availability verification | `UNVERIFIED` is the correct availability answer for the 23 cells whose coverage cannot be observed without disruption |
| Insufficient evidence | 57/80 |
| Unsupported semantics | None observed (no `unsupportedPolicyFeatures`) |
| Invalid reference | None |
| Incorrect evaluation contract | Yes: single-flow telemetry per cell, and a connectivity label scored against an availability verdict |

**Metrics, original contract:**

| Metric | Value |
|---|---|
| Coverage | 163/243 = 67.1% |
| Abstention rate | 32.9% |
| Conditional accuracy | 163/163 = 100% (Wilson 97.7–100%) |
| All-case accuracy | 67.1% (Wilson 60.9–72.7%) |
| Specificity on expected deny | 51/51 |
| Decided recall on expected allow | 112/192 |
| Incorrect definitive decisions | 0 |

`UNVERIFIED` is not counted as correct anywhere. The gate in `externalConformance.test.ts` originally demanded 243/243 decided cells and failed. After the audit it was replaced by the audited contract: zero wrong decisions, no undecided deny cell, every `UNVERIFIED` cell attributed to missing Hubble coverage, and the 163/80 split pinned so any change in either direction fails the test.

## 2. F6a: 16 uncertain call-graph outcomes

**Script:** [`f6a-investigation.mjs`](../benchmarks/independent/f6a-investigation.mjs). **Ledger:** [`f6a-cases.csv`](../benchmarks/results/complete-audit/f6a/f6a-cases.csv).

The 16 cases are dead code, comments, docstrings, javadoc, test files and safe symbols. All 16 carry one barrier: `UNVERIFIED_SOURCE_COMPLETENESS: ... ad-hoc source file(s) lack explicit complete build/source inventory attestation`. `callGraph.ts` deliberately refuses to assert `UNREACHABLE_DEAD_CODE`, or to emit OpenVEX `not_affected`, unless the source inventory is attested complete.

The fixtures are self-contained: each case supplies every source file of its workload, so the attestation is factually true. Passing `callGraphOptions: { sourceInventoryComplete: true }` to all 40 cases, independent of labels, gives these transitions:

- 20 positives: `CALL_GRAPH_PROVEN` → `CALL_GRAPH_PROVEN`
- 16 negatives: `UNCERTAIN_DYNAMIC` → `UNREACHABLE_DEAD_CODE`
- 4 cluster-isolated negatives: unchanged (proven call, no exposed route)

The scores under each contract:

| Contract | TP | TN | FP | FN | Unverified | Coverage | Conditional | All-case |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Original (no attestation) | 20 | 4 | 0 | 0 | 16 | 60% | 100% | 60% (Wilson 44.6–73.7%) |
| Attested inventory | 20 | 20 | 0 | 0 | 0 | 100% | 100% | 100% (Wilson 91.2–100%) |
| Explicitly incomplete | 20 | 4 | 0 | 0 | 16 | 60% | 100% | 60% |

**Second defect: the reconstructed harness mapping.** `f7b-f7c-math-audit.mjs` maps only `CALL_GRAPH_PROVEN`-but-unexposed to `negative`, and sends `UNREACHABLE_DEAD_CODE` to `unverified`. That harness can therefore never score a correct absence proof. Under its mapping the attested run still reads 24/40. The corrected strict mapping is in `f6a-investigation.mjs`.

**Origin.** The evaluation contract (attestation never supplied) and the scoring mapping. Neither is an implementation defect. The 40 labels remain authored by the developers.

## 3. F7a: confounded mesh fixtures

**Script:** [`f7a-deconfound.mjs`](../benchmarks/independent/f7a-deconfound.mjs). **Record:** [`f7a-deconfound.json`](../benchmarks/results/complete-audit/f7a/f7a-deconfound.json).

**Confounder.** All 12 positives carry `ClusterRoleBinding → cluster-admin` with an automounted token. All 12 negatives carry neither (`automountServiceAccountToken: false`). Any RBAC detector separates the classes without reading a mesh policy. `trivy-security` and `kube-linter-security` score 24/24 on the original fixtures. [`perfect-score-audit.mjs`](../benchmarks/independent/perfect-score-audit.mjs) independently finds 13 single tokens that separate F7a perfectly, all of them RBAC or automount tokens.

**Deconfounding.** Each negative receives the positive template's binding, and its automount opt-out is removed, so only the mesh policy differs. Two decision predicates are evaluated:

| Predicate | TP | TN | FP | FN | Correct |
|---|---:|---:|---:|---:|---:|
| Any Tier-Zero path (`shear-path`, the head-to-head rule) | 12 | 0 | 12 | 0 | 12/24 |
| Internet-entry path (mesh-exposure rule) | 10 | 9 | 3 | 2 | 19/24 |

**Why the path rule fails.** Shear treats a workload whose token is bound to `cluster-admin` as an entry point (assumed breach). Under that rule, mesh policy cannot remove the path.

**Earlier claim.** The "9/12 deconfounded negatives blocked vs 0/12 for Trivy/KubeLinter" used the internet-entry predicate. Under the rule used for every other comparison, Shear also scores 0/12.

**Individual readings** (documented in the script; an expert reading, not an executable oracle):

| Case | Internet-entry result | Independent reading | Classification |
|---|---|---|---|
| `istio-tn2` | reachable | DENY when source namespace ∉ {trusted-internal}; ingress traffic matches, so denied | Implementation limitation |
| `istio-tn4` | reachable | DENY on ports 8443/8080; AuthorizationPolicy ports match the target port 8080 behind Service 80 | Implementation limitation |
| `istio-tn6` | reachable | DENY only GET/POST/PUT/DELETE; PATCH/HEAD/OPTIONS remain allowed through a meshed ingress | Disputed label |
| `cilium-tp6` | not reachable | hostNetwork pods are not Cilium endpoints, so the endpoint-selected deny does not apply | Implementation limitation |
| `cilium-tp1` | not reachable | `fromEndpoints: [{}]` excludes the world entity, so world traffic is default-denied | Disputed label |

**Origin.** Benchmark construction (confounding) plus three genuine implementation limitations: Istio DENY with `notNamespaces`, port matching against the target port, and hostNetwork exposure. The fixture remains confounded until it is replaced.

## 4. F7b: zero-downtime remediation

**Script:** [`oracles/f7-f9-independent.mjs`](../benchmarks/independent/oracles/f7-f9-independent.mjs). **Record:** [`f7-f9-independent.json`](../benchmarks/results/complete-audit/math/f7-f9-independent.json).

**Circularity in the earlier reconstruction.** It classified each cut's safety with `core.computeTrafficCostAdjustment`, an engine function. This check re-derives safety from the raw Hubble/Tetragon JSONL with a rule stated before the run: a cut is safe iff every workload it severs has observed telemetry and no observed RPS is disrupted. Subsets of the safe cuts are then enumerated.

| Quantity | Result |
|---|---|
| Zero residual feasible under the strict rule | 0/12 |
| Zero residual feasible if unobserved workloads are assumed safe | 12/12 |
| Shear used only independently-safe cuts | 12/12 |
| Shear residual equals the strict optimum (50%) | 12/12 |
| Shear cut count minimal | 12/12 |
| Authored expected plan cuts an unobserved workload | 12/12 |

**Origin.** The reference solution. The authored objective (zero residual with zero verified disruption) is infeasible under the constraint the benchmark itself imposes (`strictZeroDisruption`). The archived qualification failure ("0/12 zero residual") is therefore a benchmark artefact.

**What is established:**

| Property | Result |
|---|---|
| Feasibility detection | 12/12 |
| Partial optimality | 12/12 |
| Complete objective satisfaction under the strict rule | 0/12, and correctly so |
| Complete satisfaction on the matched controls with telemetry | 12/12 (earlier reconstruction) |

## 5. F7c: dominator bridges

**Record:** [`f7-f9-independent.json`](../benchmarks/results/complete-audit/math/f7-f9-independent.json) (`f7c`).

| Comparison | Agreement |
|---|---:|
| Shear vs single-edge per-pair bridge oracle | 16/16 |
| Shear vs whole-cut per-pair bridge oracle | 16/16 |
| Shear vs authored fixture | 12/16 |
| Authored fixture vs "maximal bridge" oracle (bridges not strictly subsumed by another) | 16/16 |
| Security margins vs exhaustive enumeration | 16/16 |

The four differences are the hub leaf edges `w0..w5` in `f7c-anytime-1..4`. Each disconnects exactly one (hub-service, cluster-admin) pair, so each is a per-pair bridge but not a maximal one.

**Origin.** The reference definition. The engine's type contract (`certifiedBridges: Mathematically certified 0-detour bridge cuts across active paths`) describes per-pair bridges. The earlier "16/16" re-scored against a definition chosen after the output was known. It is now confirmed by an oracle written beforehand, but both numbers must be quoted with their definitions.

A separate latent defect in the same function, DEF-DOM-01, is described in [MATHEMATICAL_CORRECTNESS.md](MATHEMATICAL_CORRECTNESS.md). No F7c fixture triggers it.

## 6. F9: guardrail classification and margins

**The disputed case.** `f9-tn11-gcp-deny-owner-setiampolicy` grants `roles/owner` and denies only `cloudresourcemanager.googleapis.com/projects.setIamPolicy`. Shear reports a Tier-Zero path (one FP). Because a path exists, the margin is 0 against an expected lower bound of 1. That is the single miss among the 9 margins.

**Margins are otherwise correct.** `analyzeSecurityMargin` equals exhaustive guard enumeration 9/9 ([`f7-f9-independent.json`](../benchmarks/results/complete-audit/math/f7-f9-independent.json), `f9`). The two discrepancies are one event, not two independent errors.

**Why the label is disputed.** Under GCP IAM, an owner without `setIamPolicy` still holds `iam.serviceAccountKeys.create`, `iam.serviceAccounts.getAccessToken` and full resource administration. Whether that counts as "cloud-admin takeover" depends on the Tier-Zero definition, which the fixture does not state. The official score stays 23/24 (95.8%, Wilson 79.8–99.3%). The alternative reading (24/24) is reported only as a reference-sensitivity bound.

## 7. S03: incomplete objective satisfaction

**Script:** [`s03-investigation.mjs`](../benchmarks/independent/s03-investigation.mjs). **Record:** [`s03-investigation.json`](../benchmarks/results/complete-audit/s03/s03-investigation.json).

| Quantity | Value |
|---|---|
| Initial entry→Tier-Zero pairs | 6 (all independently reachable) |
| Pairs reachable only through non-remediable edges | 0, so zero residual is feasible |
| Default plan | 20 steps, 2 pairs left, `stopReason: budget-limited` |
| `min-cost` objective | 24 steps, 1 pair left, budget-limited |
| `triage` objective | 25 steps, 1 pair left, budget-limited |
| Archived "14.3%" | 2 residual of 14 entries |
| Reconstructed "33.3%" | 2 residual of 6 exposed pairs |

**Origin.** An implementation limitation: a fixed greedy step budget (`cypher/engine.ts: const MAX_STEPS = 20`; `parallelSafeCelf.ts` `maxSteps` default 25) combined with per-mount cut granularity. `docker-bench-security` alone has 10 remediable edges: 9 privilege edges into the node plus its token mount. The engine reports the stop honestly. The archive's `minimalCutStepsToZero` recorded the plan length although zero was not reached, which is a reporting defect.

## 8. S13: VEX-Bench

At HEAD, `scripts/run-v2-benchmarks.mjs` sets `vexState = expectedExploitable ? 'exploitable' : 'not_affected'` from `row.ground_truth` and writes it into the CycloneDX input before predicting. 75/75 therefore measures VEX-state propagation, not reachability.

The corpus (`vex_bench.jsonl`: 75 tasks across 35 repositories at pinned commits; 22 exploitable, 53 not exploitable) contains no source code. A blind evaluation needs those repositories checked out, which this offline audit could not do.

**Origin.** Label leakage in benchmark construction. The benchmark is invalid as a reachability measurement and cannot be presented.

## 9. S22d: native/WASM parity

`graph-runs.mjs` marks a dimension `unmeasured` when either side lacks a value. The CVE query runs only when the graph has an SBOM.

| Dimension | Applicable tiers | Identical |
|---|---:|---:|
| BFS digest | 9 | 9/9 |
| Cut plan | 9 | 9/9 |
| CVE query | 4 (no SBOM on the other 5) | 4/4 |
| **All applicable dimension checks** | | **22/22** |

The archive executed cut and CVE parity on only 4/9 tiers and reported 0/9 as "fully exact". The public claim said 9/9 full parity.

**Origin.** Reporting. The archive conflated "not applicable" with failure, and the claim conflated it with success.

[`native-wasm-equivalence.json`](../benchmarks/results/complete-audit/math/native-wasm-equivalence.json) adds 40 random generic graphs × 4 Cypher dimensions, identical row-for-row (160/160).

## 10. F8: operation counts and wall-clock time

See [PERFORMANCE_VALIDATION.md](PERFORMANCE_VALIDATION.md#f8-temporal-bisect).

- **The 20× figure** is 100 linear queries against 5 bisect queries. It counts operations, not time.
- **Fresh driver-query counts:** bisect uses 6 queries (11 with surgical revert); a linear full scan uses T; a newest-first backward scan uses 9–24.
- **Search phase only (warm):**
  - Linear full scan / bisect: 29.8×.
  - Backward scan / bisect: 8.2×. This is the fair baseline, and it also finds 4/4 roots.
- **End to end in a fresh process** (import, ledger build, ingest, search): 1.01–1.04×, every interval containing 1. Ledger build (0.7–4.7 s) dominates search (6–24 ms).
- **The "1.23× end-to-end" figure** from earlier notes was not reproduced under the fresh protocol.

**Attribution correctness, measured separately:** 4/4. The authored guilty commits equal the last clean→exposed transition found by an independent BFS over each snapshot ([`fixture-oracles.json`](../benchmarks/results/complete-audit/fixture-oracles/fixture-oracles.json)). Only `f8-flapping-100` has more than one transition (22 and 78).

## 11. Other discrepancies carried from earlier reports

| Item | Origin | Status |
|---|---|---|
| S01 alert count 112 | Hardcoded literal (`run-enterprise-head-to-head.mjs:350`) | Withdrawn |
| S11 30/30 | Case-ID scope for `neg-04` | Unscoped 29/30; 26-case unscoped subset 26/26 |
| S04, S06 Shear given augmented context | Asymmetric preparation | Replaced by raw-byte reconstruction |
| S06 comment-salted hashes | Recorded `cases.csv` still holds the 4 salted digests | Detected and resolved to true bytes by the comparative runner |
| F2 scanner 0/12 | Literals | Not comparable |
| F4a 60 rows | 24 templates repeated | Only the 24-unique set is valid for inference |
| F6b 2,681 → 1 | The single proven finding is the constructed reference workload | Not an accuracy result |
| F1 | VEX states supplied to the graph side | Leaked |
| S16, S22b throughput | Errors counted as attempts | Withdrawn |
