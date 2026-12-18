# Review a Kubernetes access change

A release bot can read and update two objects. The team wants to stop ConfigMap updates while retaining Service updates and both reads. The [manifest](../examples/rbac-split/access.yaml) contains one rule. The [contract](../examples/rbac-split/contract.json) spells out the four decisions.

| Operation on `payments/release-info` | Before | Desired | After splitting |
|---|---|---|---|
| Read ConfigMap | Allowed | Keep | Allowed |
| Update ConfigMap | Allowed | Remove | Denied |
| Read Service | Allowed | Keep | Allowed |
| Update Service | Allowed | Keep | Allowed |

## Browser

Run `npm ci` and `npm run build:offline`. Open `packages/web/dist/Shear-repair.html` in a modern browser. This file bundles the worker, examples, styles and UI. It needs no server or network. It keeps manifest and contract inputs in memory. Downloaded files remain on your device.

1. Choose **Split a shared rule**. Turn off rule splitting. The remaining eligible edits cannot satisfy both the requested removal and the protected operations. Inspect the conflicting set.
2. Enable splitting to compare the rewritten rule with the original. Expand the affected operations under a rejected edit. **Replay proof** checks the selected plan. Download the corresponding YAML and receipt together.
3. Choose **Compare equal costs** and switch between primary and alternative. Turn on **Keep all other supported access** to restrict the result. These controls update the actual JSON contract and rerun the analysis.
4. Use **Proposal** for a hand-edited candidate, or **Compare access** for the selected repair. Use **Verify a saved receipt** to replay a single receipt or a full report against the exact manifest and contract. The candidate input checks the primary bytes for a full report.

In the regular web build the same screen lives at `#/repair`. The two builds share the policy engine. The standalone file excludes the separate graph workbench. Copying through a text editor can change line endings. Use the saved original inputs for byte-sensitive replay.

## Command line

Build this checkout with `npm ci` and `npm run build`. Use a clean output directory or new output names. Every command below reads local files. The first generates the proposal, the second checks its proof, and the third can independently evaluate any proposed YAML.

```sh
node packages/cli/dist/index.js rbac-review examples/rbac-split/access.yaml examples/rbac-split/contract.json --out review.json --patched-out candidate.yaml
node packages/cli/dist/index.js verify-rbac-review examples/rbac-split/access.yaml examples/rbac-split/contract.json review.json candidate.yaml --require-optimal
node packages/cli/dist/index.js compare-rbac-change examples/rbac-split/access.yaml examples/rbac-split/contract.json candidate.yaml
```

For continuous integration, supply a separately reviewed original policy and service contract. Review changes to the contract itself. A contract edited alongside a patch can change what counts as success.

## Relate review history

Run the commands below after generating the review above. Record the original decision, then use its exact candidate as the next input. The second review should now have a minimum cost of zero. List the two full IDs and replace `FIRST_ID` and `SECOND_ID` with the respective IDs, including the `sha256:` prefix.

```sh
node packages/cli/dist/index.js review-record reviews.rl examples/rbac-split/access.yaml examples/rbac-split/contract.json review.json
node packages/cli/dist/index.js rbac-review candidate.yaml examples/rbac-split/contract.json --out followup.json
node packages/cli/dist/index.js review-record reviews.rl candidate.yaml examples/rbac-split/contract.json followup.json
node packages/cli/dist/index.js review-history reviews.rl
node packages/cli/dist/index.js review-history reviews.rl --trace FIRST_ID
node packages/cli/dist/index.js review-history reviews.rl --left FIRST_ID --right SECOND_ID
```

In the browser, record **Split a shared rule**, switch to **Compare equal costs** and record again. Compare these two decisions. The optimum still costs one, but the second contract drops two requirements and admits a second optimal edit set. **Trace** shows individual edits that would remove required operations. The browser starts a separate Relate WebAssembly worker on the first recording. Clear history or leave the reviewer to discard the session.

Every insert independently replays the full report, including duplicates. An incomplete report or exhausted replay budget cannot enter the graph. A verified infeasibility result has no candidate, cost or optimal-set count. An ID is the SHA-256 digest of the JSON pair of exact source and contract digests. Whitespace changes create new inputs. Repeating the same inputs does not create another record. Sequence numbers reflect insertion order.

Relate joins revisions through shared manifest digests, operations and edits. The input of a later review must exactly match a prior primary output for a lineage link. Multiple earlier reviews may have produced the same bytes. This establishes content equality only. It cannot show which candidate was deployed. Edits are compared by source digest and resolved position, operation and target. A changed source produces additions and removals, avoiding accidental matches between unrelated rules at the same index. A change to cost alone remains comparable. Requirement changes cover declared requests. The protected count and single-edit impacts also cover inferred preservation obligations. Joint effects of several edits still require replay.

The dedicated CLI file retains digests, edit labels, subjects, object names, request labels and decision metadata. Treat it as sensitive. Keep the original YAML, contracts and receipts separately for verification. The graph omits those files and is neither signed nor tamper evident. Use a single local writer. The CLI checks a staged copy, checkpoints and reopens it before publication. Duplicate inserts leave the file untouched. An interrupted writer may leave a sibling `.write-lock` directory. Inspect it and confirm no writer is active before moving it aside. Allow disk space for a second copy while writing.

For timing methods and sample limits, see [the performance guide](performance.md).

## Exit codes

| Action | Exit 0 | Exit 2 |
|---|---|---|
| `rbac-review` | Candidate proven optimal and choices computed | Infeasible or interrupted |
| `verify-rbac-review` | Report valid, including a valid infeasibility result | Invalid or incomplete review, failed replay or mismatched candidate |
| `verify-rbac-repair` | Individual plan receipt valid | Invalid proof or mismatched candidate |
| Add `--require-optimal` to a verifier | Valid optimum with supplied matching candidate | Validity or optimality condition failed |
| `compare-rbac-change` | Authorized change meets the scoped contract | One or more policy conditions failed |

Exit 1 is a usage, input or runtime error. A missing candidate argument with `--require-optimal` is a usage error. This flag also works on `verify-source-repair` with a patched Kustomize workspace. Verification output paths must be new.

## Evaluate a developer's own change

`compareRbacChangeFromStrings(original, contract, candidate)` partitions the union of both policies' vocabularies, retaining the original bindings on each side. It evaluates both policies at representative requests from that partition. This includes literals present only in the candidate and representatives for supported wildcard classes. Reported counts measure classes of requests. They are not counts of live resources or users.

- `decisions` shows every explicit request before and after the change. A required request missing in the proposal or a forbidden request still allowed fails the check.
- `added` lists newly allowed representatives. Any addition in scope fails this restrictive change policy, even if it is also required. This review is intended for access reductions.
- `removedForbidden` lists requested removals. `lost` lists all other formerly allowed representatives that disappeared. Such losses fail when `preserveOtherSupportedAccess` is true. An explicitly required loss always fails.
- The report binds the three inputs with SHA-256 digests. It does not certify edit eligibility, optimality or non-RBAC bytes. Use the receipt verifier for that candidate-specific claim. A regular authorization comparison intentionally ignores changes to unrelated workload fields.

`--max-representatives` defaults to 250,000. Exceeding the bound stops comparison without a passing verdict. This limits representative output, not peak memory or parser work. Unsupported schemas, unresolved roles and aggregation rules report errors. Include all relevant role definitions. The [supported scopes](protected-repair.md) differ significantly. The legacy namespaced contract checks a narrow resource and verb vocabulary. Choose `supplied-kubernetes-rbac` for the fuller model. Neither scope infers external directory memberships, other authorizers, admission, API resource discovery, runtime dependencies or service health.

## Generate a precise repair

With automatic discovery, set `"editCosts": { "remove-rule-cell": 1 }` in a full-scope contract to allow a single verb–resource removal. This is opt-in. Existing contracts keep their previous choice set. Explicit catalogs can also name an edit directly.

```json
{
  "id": "stop-config-updates",
  "op": "remove-rule-cell",
  "cost": 1,
  "targetKind": "Role",
  "namespace": "payments",
  "name": "release-editor",
  "ruleIndex": 0,
  "resource": "configmaps",
  "verb": "update"
}
```

The operation applies to every name and API group covered by that rule. The rule must enumerate concrete resources, groups and verbs. The renderer first applies selected row and column removals, then groups resources with identical surviving verb sets. Each group becomes one rule carrying the same API groups and name restrictions. Untouched documents retain their bytes. The verifier reparses the result. A Kustomize overlay uses a single replacement of the affected role's rules when splitting changes their indices and verifies the re-rendered result without changing the shared base.

## What the proof and counts mean

One Boolean variable represents one eligible edit with a positive integer cost. Each originally allowed forbidden grant must be hit by at least one selected edit. Each protected request must have at least one grant untouched by all selected edits. The minimum objective is the sum of the declared costs. A cheapest plan can contain more edits than another plan.

The existing [protected planner and checker](protected-repair.md) provide a replayable bound and incumbent. A separate exact computation builds a deterministic decision diagram over the grant constraints. It factors independent components, memoizes equivalent residual obligations and uses a narrow frontier when possible. A decision takes the cheaper branch and adds counts on ties. Independent components add costs and multiply counts. Propagating the cheapest outside cost through both branches yields the global minima with each edit forced or excluded. Exact counts are decimal strings.

- `always`, `sometimes` and `never` describe membership in the set of cheapest edit sets. A null conditional cost means infeasible. Distinct edit sets can render identical YAML.
- `catalog[].breaks` lists currently allowed required operations lost by that edit alone. Combined edits can break an operation even when no individual edit does. Conditional minima account for combinations.
- An equal-cost alternative is rendered and its own receipt checked against the lower bound. The original receipt alone proves no count. Full review replay recomputes the choices with the same implementation. The two computations share policy parsing and grant construction. External checks are described below.
- When infeasible, the reviewer removes dispensable preservation requirements one at a time while keeping denials and eligible edits fixed. `minimal: true` means inclusion-minimal. A smaller conflict of different membership may exist. An empty conflict means the denials alone are impossible.
- The review defaults to 100,000 decision states and a 5,000 ms search budget. `--max-states` and `--timeout-ms` control review and replay. Parsing, rendering and proof checking can add elapsed time. Hard instances remain exponential. Incomplete analysis never supplies an invented count. Check available v1 receipts separately if choice replay is incomplete.

## Research and evidence

[Darwiche's work on deterministic decomposable NNF](https://arxiv.org/abs/cs/0003044) explains the counting principle. [Janota, Lynce and Marques-Silva](https://sat.inesc-id.pt/~mikolas/rcra12_bb.pdf) study assignments shared by all models. Here the classification is restricted to cost-optimal models.

[Amazon's IAM-PolicyRefiner](https://www.amazon.science/publications/automatically-reducing-privilege-for-access-control-policies) studies automatic privilege reduction. [AWS custom policy checks](https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-custom-policy-checks.html) include no-new-access and designated denials. [Google Policy Simulator](https://docs.cloud.google.com/policy-intelligence/docs/iam-simulator-overview) evaluates historical attempts. Shear uses an owner-supplied Kubernetes contract, which can explicitly protect an infrequent recovery operation. No cross-product speed or accuracy comparison follows.

See the [exhaustive oracle](repair-choices-benchmark.md), [coupled instances](coupled-choices.md), [paired splits](rule-splitting-benchmark.md), [proposal cases](rbac-proposals-benchmark.md), [isolated Kubernetes checks](rbac-kubernetes-oracle.md) and [release inventory](release-readiness.md).
