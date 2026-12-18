# Minimum-cost repair that preserves required access

Shear can compute an exact repair for modeled forbidden access while preserving declared service routes. For a supported subset of Kubernetes RBAC it can discover candidate changes in authored YAML, generate the changed file, and independently check its bytes and access decisions. The receipt answers a scoped question about the supplied inputs and eligible edits. Production inventory, Kubernetes admission, successful execution of a workload, and post-deployment convergence each require additional evidence.

See [reviewing changes](repair-review.md) for rule splitting, alternative plans, conflicts, proposal comparison and the standalone reviewer.

## Try it on authored source

After `npm ci` and `npm run build`, run from the repository root with new output filenames.

```sh
node packages/cli/dist/index.js rbac-repair examples/rbac-repair/access.yaml examples/rbac-repair/contract.json --out receipt.json --patched-out candidate.yaml
node packages/cli/dist/index.js verify-rbac-repair examples/rbac-repair/access.yaml examples/rbac-repair/contract.json receipt.json candidate.yaml
git diff --no-index examples/rbac-repair/access.yaml candidate.yaml
```

The example's release account needs to read a named ConfigMap. The team wants to revoke its ability to update that object. The explicitly permitted edits cost 1 for removing the binding subject and 3 for removing the write rule. Only the latter preserves reads. Changing the source, contract, or candidate bytes invalidates the replay. The command never contacts a cluster. A valid receipt may describe an infeasible or interrupted run. For an optimal reviewed candidate, require `valid`, `hasCandidate`, `status === "optimal"`, and supply the candidate manifest to the verification command.

For automatic discovery, omit the `edits` property. Shear enumerates removals of matching subjects, rules, explicit verbs, and (in `supplied-kubernetes-rbac`) explicit resources in grants that authorize the forbidden request. A positive-cost removal that affects none of these grants cannot improve a solution. Default costs are 1 for an individual verb or resource, 2 for a whole rule, and 3 for a binding subject. These configurable policy weights rank common edit types. Teams can calibrate them against observed change costs. In the full scope, opt in to individual verb–resource removals with `editCosts: {"remove-rule-cell": 1}`. Set `editCosts` for per-type overrides, or specify an explicit list with individual costs and edit IDs. An empty list means no changes are permitted. Wildcard verbs (`*`) and wildcard resources (`*`, `*/<subresource>`) must be removed with their rule or binding in this catalog.

Two contract scopes are supported:

- **`supplied-namespaced-rbac` (strict legacy scope):** One UTF-8 YAML stream containing only namespaced `Role` and `RoleBinding` documents, explicit namespaces, named service-account subjects, and resolvable `Role` references. Supported requests are named `get`, `update`, `patch`, and `delete` on core `configmaps`/`secrets` and `apps/deployments`.
- **`supplied-kubernetes-rbac` (full mixed-manifest RBAC scope):** Multi-document UTF-8 YAML streams mixing `Role`, `RoleBinding`, `ClusterRole`, `ClusterRoleBinding`, and arbitrary non-RBAC Kubernetes manifests (`Deployment`, `Service`, `ServiceAccount`, `ConfigMap`, `Namespace`, `CRD`, empty docs, comments). Every untouched document — including every non-RBAC resource — is preserved byte-for-byte. Models `ClusterRoleBinding -> ClusterRole` (all namespaces + cluster-scoped `namespace: ""` + `nonResourceURLs`), `RoleBinding -> ClusterRole` (restricted to the binding's namespace, excluding `nonResourceURLs`), `ServiceAccount`, `User`, and `Group` subjects (including Kubernetes' implicit `system:authenticated`, `system:serviceaccounts`, and `system:serviceaccounts:<ns>` group memberships for service accounts), arbitrary API groups, subresources (`pods/exec`, `*/status`), collection requests (`name: ""`), `resourceNames`, `nonResourceURLs` prefix wildcards, `remove-rule-resource` edits, and optional `defaultNamespace` for `kubectl apply -n` bundles. Fails closed on unresolved external/built-in `roleRef`s (such as `cluster-admin` or `system:auth-delegator`), `ClusterRole.aggregationRule`, RBAC inside `List` wrappers, aliases, and ambiguous YAML 1.1/1.2 scalars in RBAC documents.

Set `preserveOtherSupportedAccess: true` to preserve every other previously allowed request within the contract's scope. In `supplied-kubernetes-rbac`, the checker constructs a data-driven finite quotient across every API group, resource/subresource, verb, `resourceNames` literal, `nonResourceURL`, namespace, cluster scope, and subject present in the supplied policy, plus fresh representatives for every wildcard dimension and implicit group. Two obligations whose surviving edit alternatives are identical share one optimization constraint; the rendered YAML is independently reparsed and checked on the full set of representatives. A cluster may still have additional grants outside the supplied documents.

### End-to-end Kustomize authored-source repair (`source-repair`)

For Kustomize repositories with shared bases and environment overlays (including overlay `namespace:`, `namePrefix:`, and `nameSuffix:` transformers), Shear renders the overlay locally via `kubectl kustomize` (or `kustomize build`), solves exact minimum-cost protected RBAC repair across the complete rendered cluster manifest, traces edited RBAC objects back to their authored base/overlay files, synthesizes RFC 6902 JSON Patch files inside the overlay without mutating shared `base/` manifests, re-renders the patched overlay, and independently verifies canonical RBAC equality, non-RBAC workload invariance, and zero-edit contract satisfaction:

```sh
node packages/cli/dist/index.js source-repair examples/kustomize-repair/overlays/prod examples/kustomize-repair/contract.json --out source-receipt.json --patched-overlay-out patched-kustomize
node packages/cli/dist/index.js verify-source-repair examples/kustomize-repair/overlays/prod examples/kustomize-repair/contract.json source-receipt.json patched-kustomize
```

The same in-memory protected RBAC solver and independent verifier are also exposed over MCP stdio as `rbac_repair` and `verify_rbac_repair` (`shear mcp`, 32 tools total, zero disk writes).

## Use the graph model

```sh
node packages/cli/dist/index.js fix estate.rl --preserve service.json --out plan.json
node packages/cli/dist/index.js verify-repair estate.rl service.json plan.json
```

A version-1 service contract has `nodes`, directed `edges`, `required` ordered endpoint pairs, and optional integer `weights` keyed by security-graph edit ID. An unlabeled service edge always survives. A labeled edge disappears when that edit is selected. Service edges are declared guaranteed routes. A potential or missing route cannot serve as evidence for a required operation. The security graph includes proven, possible and unknown edges under Shear's upper projection, with blocked edges omitted. Security entry and target sets must be disjoint in this mode. Gaps in collection and parsing remain part of the evidence scope. The graph-only receipt verifies the supplied topology and contract. The RBAC source adapter additionally binds and evaluates the actual rendered bytes.

For example, this contract declares a backup operation with two alternative routes. The labels must exist in the supplied store.

```json
{
  "version": 1,
  "nodes": ["backup", "archive"],
  "edges": [
    {"from": "backup", "to": "archive", "cutId": "permission-a"},
    {"from": "backup", "to": "archive", "cutId": "permission-b"}
  ],
  "required": [{"from": "backup", "to": "archive"}],
  "weights": {"permission-a": 2, "permission-b": 3}
}
```

Each eligible edit defaults to weight 1 in the generic contract. Ordinary CLI remediation keeps its existing interfaces. The new protected objective is selected through `--preserve`. For a subsequent change, supply `--reuse prior-plan.json`. The planner recomputes the factorization and only reuses a completed proof after independent replay against the current graph, eligibility, requirements, and costs. Fresh work is `subproblems - (reusedSubproblems ?? 0)`. Prior receipts may be untrusted. The checker remains the authority even on a cache hit. Options `--timeout-ms` and `--max-subproblems` limit search. Input validation, hashing, graph traversals, and independent replay can add elapsed time beyond this budget. Interrupted results report the verified candidate when available and a conservative lower bound. A missing candidate is represented as null. Infeasibility is a distinct result with no finite optimal cost.

## Mathematics and implementation

For a finite catalog of deletions with positive costs, select binary edits x to minimize the sum of c times x. Every forbidden path in the upper graph must contain a selected editable label. Every required operation must retain a path in the declared service graph with no selected labels. A label is paid for once even when it changes many edges. Weighted label cut generalizes minimum hitting set and has exponentially many implicit path constraints. Standard edge capacities generally double-count shared edits. Published integrality-gap results also limit what an LP relaxation alone can establish. [Weighted label cut](https://arxiv.org/abs/2011.06204) · [Integrality gaps](https://arxiv.org/abs/1908.11491)

**Batch certified lower bounds.** Each concrete forbidden path gives a constraint that at least one distinct edit label on it must be selected. Assign nonnegative prices to witnessed paths. If the sum of path prices charged against any one label never exceeds its edit cost, total path price lower-bounds every repair. The fast path builds many witnesses from a traversal, accounts for residual label capacity, and tries to extract a matching feasible cut. Full separation plus equal lower and upper costs closes the proof. The general search handles instances where this packing leaves a gap. A pre-existing exact solver and certificate format are reused.

**Learn from broken service routes.** Solve security separation under the current set of edits that must be kept unused. If the cheapest relaxation disconnects a required service, reach forward from its source. The labels on the outgoing boundary of that reachable region form a conflict. If all those labels were selected, the service would still be disconnected regardless of the other edits. Every feasible solution must therefore keep at least one boundary label. Branch on those alternatives, deduplicate equal states, and check them against the security relaxation. An empty boundary proves that the requirement already lacks a route. This inference is valid for deletions. A rewrite that can grant new access or create a route requires a different encoding. [SAT modulo monotonic theories](https://arxiv.org/abs/1406.0043) · [Combinatorial Benders cuts](https://doi.org/10.1287/opre.1060.0286)

**Factor independent decisions.** Union security edges sharing an interior node or an edit label. Connect the service edges, labels and endpoints of each required operation to those same components. Under the checked terminal orientations, a forbidden path cannot cross components. A service obligation and every edit that can affect it belong to the same component. The feasible set is a Cartesian product and the optimum is the sum of the optima. This also permits short independent proofs. Tests cover shared labels that must join apparently independent regions. The implementation conservatively uses monolithic search when the prerequisites are absent.

**Reuse independently checkable work.** Recompute the dependency partition on each new snapshot. Digest pairs locate candidate proofs, then full replay checks every candidate against the current factor. A changed action cost, a new shared label, or a changed required route can invalidate old work. A budget-limited previous run can still contribute completed child proofs. Replay and copying have their own cost. On four synthetic factors each with four required services, medians over seven measured runs were 13.757 ms cold and 6.730 ms warm for an unchanged instance. With one factor changed, 124 fresh subproblems fell to 31 and median time fell from 12.657 to 7.836 ms. [Incremental benchmark and raw samples](../benchmarks/results/protected-repair-reuse.json)

**Verify the receipt.** A separate procedure replays subproblem coverage, service conflicts, separation, bound certificates, and selected-plan costs. It recomputes decomposition and verifies the assembled candidate against the original graphs. The checker does not invoke either optimizer. Proof and solver share the input semantics and certain graph helpers. This is an executable checker in the same codebase. It is not a machine-checked theorem about the TypeScript implementation. The source adapter additionally reparses candidate YAML and checks each request through a separate evaluator.

The protected checker verifies dual capacities and lower bounds in checked integer millionths. Graph scope and source scope are independently recomputed by the verifying command.

**Independent reference.** The optional HiGHS model uses a binary selection per edit and a source-side partition for security. An active edge must preserve the partition unless its edit is selected. Each required operation has a separate unit flow with capacity zero on selected edges. This asks for reachability per obligation. Concurrent bandwidth, scheduling and capacity reservations are different problems. The Python model shares no search, graph traversal, or proof code with Shear. Exhaustive enumeration provides an additional reference on small inputs.

## Experiments

| Question | Experiment | Finding |
|---|---|---|
| Does the exact fast path earn its complexity? | Pinned upstream solver versus new solver. Seven alternating timing samples after two warmups, identical inputs, costs and independent proof checks. | 8,192 independent branches went from 1,192.913 to 76.902 ms. The shared-label case went from 8.062 to 1.031 ms. A fractional-gap case regressed from 1.119 to 1.469 ms. The three shipped examples moved by less than 0.02 ms each. |
| Do service constraints actually change the answer? | 32 independent forbidden branches and one required service with 32 alternative routes. | The security-only solution costs 32 and removes every service route. The verified constrained optimum costs 33. |
| Does decomposition improve what can be proved? | Same algorithm and 256-subproblem cap with decomposition enabled and disabled. | With 6 independent services, both prove cost 18 in 18 versus 127 subproblems. With 64 services, decomposition proves 192 in 192 subproblems. The coupled search returns cost 192 and a lower bound of 128 at the cap. |
| Can another method reproduce the decisions? | 256 seeded protected-planning instances by exhaustive enumeration, 36 component checks, and 8 independent HiGHS comparisons with 12 to 30 labels. | All matched. A separate 256-case suite checks the security-only optimization. |
| Does the rendered policy agree with Kubernetes? | Eleven configurations (7 `supplied-namespaced-rbac` × 144 queries + 4 `supplied-kubernetes-rbac` × 150 queries) checked on a private disposable Kubernetes v1.32.0 API server. | 1,608 matching decisions (`0` mismatches), including 116 allows and 1,492 denials across `Role`, `ClusterRole`, `RoleBinding -> ClusterRole`, `ClusterRoleBinding`, `pods/exec`, `*/status`, `nonResourceURLs`, `User`/`Group`/implicit SA groups, and `remove-rule-resource`. In both relational repairs, the API server confirmed precisely the requested loss and preservation of every other tested decision. |

The mixed-manifest applicability study makes both the before/after expansion and the remaining fail-closed boundaries measurable across all 36 checked-in CNCF distribution bundles (752 non-empty documents; 32 containing RBAC):

- **Legacy `supplied-namespaced-rbac` baseline:** `0 / 36` complete unmodified files accepted (`19 / 36` only after stripping non-RBAC and cluster-scoped documents to a namespaced projection; `8` ConfigMap read+write tasks across `7` files: `7` optimal, `1` infeasible).
- **Full `supplied-kubernetes-rbac` scope (zero document stripping):** **`27 / 36`** complete unmodified files accepted directly with no `defaultNamespace`, and **`30 / 36`** (**`26 / 32`** RBAC bundles) accepted when `defaultNamespace` is provided for `kubectl apply -n` manifests (`argo-workflows`, `argocd-core-install`, `strimzi-kafka-operator`). The remaining `6 / 36` fail closed cleanly with exact diagnostics: `4` reference external/built-in cluster roles (`flux2-install`, `longhorn`, `keda-core`, `metrics-server`) and `2` rely on controller-managed `ClusterRole.aggregationRule` (`knative-serving`, `kyverno`). Across the `30` accepted full bundles, `59` synthetic read+write repair tasks spanning `20` real CNCF manifests (`configmaps`, `secrets`, `coordination.k8s.io/leases`) solved and independently replayed (`56` optimal, `3` infeasible, `0` budget), including `20` explicit-name relational tasks (`8` optimal under `preserveOtherSupportedAccess: true`), with **`733 / 733`** non-RBAC documents verified byte-for-byte identical. No claim about the workload owner's actual intent follows from synthetic tasks. Five of the 36 metadata records identify an upstream commit and 19 files explicitly identify CRD filtering. [Per-file inputs, digests and outcomes](../benchmarks/results/rbac-applicability.json)

The speed difference applies to eligible structures. The 57-file upstream Kubernetes corpus compiled to a 14-node graph with incomplete coverage and showed essentially unchanged solve time. It provides no basis for claiming a 15-fold speedup on production estates. Timings in the different suites have separate protocols. Compare exact decision status and bound alongside latency. [Path-packing samples](../benchmarks/results/certifying-path-packing.json) · [Joint optimization results](../benchmarks/results/protected-repair-reference.json) · [API server reproduction](rbac-kubernetes-oracle.md)

```sh
npm run build
npm test
node scripts/bench-protected-repair.mjs --mip
node scripts/bench-repair-reuse.mjs
node scripts/bench-rbac-applicability.mjs
node scripts/bench-path-packing.mjs
```

The MIP reference needs Python with SciPy and HiGHS. The path-packing script accepts the path of a separately built baseline solver to reproduce the paired comparison. Build the baseline at commit `690caf1f85445fac16d2eb0e621b7950ac0c7889` in a second checkout. The production solver adds no native optimizer dependency.

## Enterprise engineering priorities

1. **Carry relational checking into real packaging.** The namespaced adapter now compares all previously allowed operations within its supported query language. The immediate delivery problem is reaching the owning source inside mixed manifests, Helm output and Kustomize overlays while accounting for inherited cluster grants. Build provenance from a rendered object back to its editable input. Require a clean render and conformance replay before making the source-level claim. Rela's work on historical backbone changes shows why compact relational contracts can be practical. Batfish provides a reference for comparing concrete snapshots. [Rela, SIGCOMM 2024](https://doi.org/10.1145/3651890.3672238) · [Batfish differential reachability](https://batfish.readthedocs.io/en/latest/notebooks/linked/introduction-to-forwarding-change-validation.html)
2. **Measure incremental reuse on actual PR histories.** The implemented factor cache replays proofs against the new inputs. Its next test is chronological, held-out IaC changes, including edits that merge components or alter trust boundaries. Compare full rebuild, validated proof reuse, and verification alone. Measure time spent hashing, compiling, solving, and checking separately. Cedar's executable specification, verification and differential testing provide an engineering precedent for this discipline. [How we built Cedar](https://www.amazon.science/publications/how-we-built-cedar-a-verification-guided-approach)
3. **Attack the shared-label cases where the bound stays loose.** For a label whose directed edges form a complete bipartite relation between its tails and heads, one priced gate can represent it exactly. Test a max-flow specialization on eligible security-only factors. An unguarded gate for arbitrary endpoints invents connectivity. For genuinely coupled instances, compare graph-theory clause learning and a native pseudo-Boolean backend with independent proof checking. Measure time to first valid repair, time to a closed gap, proof bytes, peak memory and verifier latency separately. Published graph-SMT and pseudo-Boolean proof systems make these realistic baselines. [Proof-producing graph SMT](https://link.springer.com/chapter/10.1007/978-3-031-57246-3_1) · [VeriPB and CakePB](https://doi.org/10.4230/LIPIcs.CP.2025.21)
4. **Qualify provider semantics before expanding certification.** Extend authored-source support to complete role aggregation, cluster grants and groups, then to a selected AWS IAM policy fragment with explicit deny and effective scope. Differentially check proposed and reference policies for overlapping semantics. Keep runtime allow/deny observations separate from static predictions and from proofs of workload success. Historical use can seed requirements, but infrequent business operations require explicit declaration. [Microsoft datacenter validation](https://www.microsoft.com/en-us/research/publication/validating-datacenters-at-scale/) · [Amazon policy refinement](https://www.amazon.science/publications/automatically-reducing-privilege-for-access-control-policies) · [Google Connectivity Tests](https://docs.cloud.google.com/network-intelligence-center/docs/connectivity-tests/concepts/overview)
5. **Earn the product comparison on held-out infrastructure changes.** Obtain authorized historical IaC changes with pre-change source, independent owner requirements, and observed outcomes. Freeze cases before tuning. Include broken inventory, impossible repairs, alternative routes, quiet recovery jobs and drift. Measure unsafe approvals and abstentions together, eligible repair coverage, reviewer time, and post-merge regressions. Compare on tasks a competing system actually performs. An enterprise user's strongest evidence will be a correct repair they can understand and deploy on a change their team did not design as a benchmark.
