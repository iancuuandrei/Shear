# Provider Capability, Fail-Closed Contract & Third-Party Conformance

Shear models heterogeneous infrastructure policies (Kubernetes, AWS, Google Cloud, Azure, Okta/Entra ID, GitHub Actions/GitOps, Istio/Cilium/eBPF, and SBOM/Call-Graph/OpenVEX) inside one embedded **Relate by Neo4j** graph. Because static & control-plane models always have a boundary, Shear publishes a **machine-readable capability contract** stating:

1. **Exact supported inputs, semantics, and conditions** per provider.
2. **Explicit unmodeled gaps** and the **fail-closed behavior** (`UNKNOWN` / `POSSIBLE` / `parseCoverage.complete = false` / `UNVERIFIED`) whenever Shear encounters an out-of-scope construct.
3. **Third-party regression fixtures** pinned by commit SHA and checked by `npm test`. These fixtures informed implementation changes.
4. **Opt-in live-oracle differential testing** (`npm run conformance:live`) comparing Shear directly against real vendor CLIs (`aws iam simulate-custom-policy`, `kubectl auth can-i`, `istioctl analyze`, `cilium`) when available.

---

## Inspecting the Machine-Readable Contract

Run the built-in CLI command (or call `getProviderCapabilities()` from `@shear/core`):

```bash
# Human-readable terminal summary
node packages/cli/dist/index.js capabilities

# Machine-readable JSON contract (ruleVersion, schemaVersion, epistemicModel, all 8 providers)
node packages/cli/dist/index.js capabilities --format json

# Filter to a single provider (kubernetes | aws | gcp | azure | okta-entra | github-actions | mesh-ebpf | supply-chain-vex)
node packages/cli/dist/index.js capabilities aws --format json
```

Programmatic TypeScript access:

```ts
import { getProviderCapabilities } from '@shear/core';

const contract = getProviderCapabilities();
console.log(contract.ruleVersion, contract.schemaVersion, contract.epistemicModel);
```

---

## Epistemic Fail-Closed Guarantees

Every attack edge in Shear carries a four-state evidence label (`PROVEN` | `POSSIBLE` | `BLOCKED` | `UNKNOWN`), defining two explicit graph projections ($G^- \subseteq G_{\text{actual}} \subseteq G^+$):

- **Lower bound ($G^-$):** `PROVEN` edges only — used for confirmed attack witnesses.
- **Upper bound ($G^+$):** `PROVEN`, `POSSIBLE`, and `UNKNOWN` edges (excluding only explicitly `BLOCKED` edges) — used for security-margin and safety certification.
- **Fail-closed defaults:**
  - Any edge missing `evidenceState` defaults to `UNKNOWN` (retained in $G^+$, never silently dropped).
  - Any graph missing `parseCoverage` defaults to `{ complete: false }` — strict safety verification (`requireCompleteCoverage: true`) refuses `CERTIFIED_SAFE_UPPER` when malformed or unsupported CRDs/resources exist.
  - Missing runtime telemetry or unmodeled mesh policy features return `availabilityStatus: "UNVERIFIED"` and `zeroDowntimeVerified: false`.
  - Unattested/partial source uploads stay `PARTIAL` and emit **zero** `not_affected` OpenVEX statements and **zero** pruned CVE edges.

---

## Provider Capability & Explicit Unmodeled-Gap Matrix

| Provider | Supported Inputs | Key Modeled Semantics | Explicit Unmodeled Gaps (Fail-Closed) | Live Oracle CLI |
|---|---|---|---|---|
| **`kubernetes`** | K8s YAML/JSON & `*List`, Helm/Kustomize output, live read-only kube-apiserver (Secret payloads redacted at transport) | RBAC (`Role`, `ClusterRole`, aggregated roles, `resourceNames`), Pod/Workload securityContext & PSA, NetworkPolicy ingress/egress additive union + canonical `(apiGroup, kind, namespace, name)` replacement/deletion, `matchLabels`/`matchExpressions`/`ipBlock`/`except`/ports | Custom Admission Webhooks / OPA Gatekeeper / Kyverno CEL bodies (`unsupportedKinds` → `parseCoverage.complete = false`), NetworkPolicy SCTP & IPv6 CIDRs, custom AppArmor/SELinux profiles | `kubectl auth can-i` / `cyclonus` |
| **`aws`** | Terraform HCL2 (`.tf`/`.tfvars`), `terraform show -json` Plan, `terraform.tfstate` v4, `CloudIAMRole`, SCP & Permission Boundary JSON, live IAM/Org/EKS/S3/Identity Center collectors | All `49/49` Datadog `pathfinding.cloud` AWS escalation paths (IAM, STS, Lambda, EC2, ECS, CloudFormation, SSM), hierarchical Root→OU→Account SCP union/intersection, management account & `/aws-service-role/` exemptions, Permission Boundaries, `NotAction`/`NotResource`, IRSA OIDC pinning | Dynamic runtime IAM condition keys (`aws:SourceIp`, `aws:SourceVpc`, `aws:CurrentTime`, session tags → `UNKNOWN`), non-modeled service resource policies beyond S3/SecretsManager/KMS/IAM trust, cross-account KMS grant chains | `aws iam simulate-custom-policy` |
| **`gcp`** | Terraform HCL2 / Plan / State JSON, GCP IAM v2 Deny JSON (URL-encoded `%2F` attachment points), live Cloud Asset/IAM/GKE collector | All `6/6` Datadog `pathfinding.cloud` GCP escalation paths (`iam.serviceAccounts.setIamPolicy`, `actAs`+compute/functions/run), Org→Folder→Project Deny ancestry, `exceptionPermissions`/`exceptionPrincipals`, explicit target-resource binding, `resource.matchTag` CEL | Arbitrary CEL expressions beyond `matchTag` (`UNKNOWN`), VPC Service Controls (VPC-SC) perimeters, Organization Policy constraints beyond IAM Deny v2 | `gcloud policy-troubleshoot iam` |
| **`azure`** | Terraform HCL2 / Plan / State JSON (`azurerm_role_assignment`, AKS, Key Vault, UAMI, Entra FIC), live ARM/Graph collector | ARM scope hierarchy (Tenant→MG→Subscription→RG→Resource), strict scope containment (RG/resource `Owner`/`UAA` never escalate to subscription `tz:cloud-admin`), AKS Workload Identity & Entra FIC claims | Azure ABAC role assignment condition expressions, Azure Policy Deny/Modify & Blueprints, legacy Key Vault Access Policies when `enable_rbac_authorization` is omitted | `az role assignment list` |
| **`okta-entra`** | Okta Export JSON, Entra ID Export JSON (CA + PIM), live SSRF-guarded Okta & Microsoft Graph collectors | Strict `(provider, tenantId)` isolation, active enforcing phishing-resistant MFA scoping (enrollment alone → `POSSIBLE`, never `BLOCKED`), `excludeApplications`, non-widened `includeRoles`, report-only state, Entra PIM unprotected vs gated elevation | Device compliance, named IP locations, risk-based sign-in policies (flagged in `unmodeledConditions`), Okta custom OGNL expressions | — |
| **`github-actions`** | `.github/workflows/*.yml`, Argo CD `Application`/`ApplicationSet`/`AppProject`, Flux `GitRepository`/`Kustomization` | Per-context `(event, ref, environment)` OIDC evaluation across multi-trigger workflows (`push` + `pull_request`), missing trust policy → `POSSIBLE`, `pull_request_target`, script injection, unpinned actions, artifact poisoning, self-hosted PR runners | Dynamic job-level `if:` runtime expressions & nested `workflow_call` input substitution, custom org/repo OIDC subject claim templates | — |
| **`mesh-ebpf`** | Istio `Gateway`/`VirtualService`/`AuthorizationPolicy`/`PeerAuthentication`, Cilium `CNP`/`CCNP`, Hubble/Tetragon/Falco NDJSON | Canonical `(apiGroup, kind, namespace, name)` policy diff/overlay, unified full-plan counterfactual availability verification, strict separation of `liveRpsPreservedPct` from quiet declared-dependency breakage | Cilium `toFQDNs`/`toServices`/`toGroups`/`authentication` (`UNVERIFIED`), Istio `CUSTOM` external authorizers & CEL `when` conditions (`UNVERIFIED`), raw EnvoyFilter Lua/WASM | `istioctl analyze` / `cilium` |
| **`supply-chain-vex`** | CycloneDX 1.4–1.6, SPDX 2.2–2.3, Trivy/Grype JSON, OpenVEX v0.2.0, OSV JSON, KEV, EPSS, JS/TS/Py/Go/Java/Rust source + SCIP + `govulncheck` + runtime traces | Product + subcomponent OpenVEX v0.2.0 binding on export & import, unbounded call-graph BFS with dynamic-barrier detection, strict complete-inventory gating for auto-VEX & CVE pruning, PEP 440 / SemVer / dpkg ranges | C/C++ native binary call graphs, unattested partial source drops (`PARTIAL`), OSV `GIT` commit-hash ranges without repo checkout | — |

---

## Third-Party Upstream Regression Fixtures

The [new cell ledger](../benchmarks/cyclonus-observations.json) records 163/243 matched decisions, 80 unverified and zero observed disagreements. The test asserts exactly that contract: no wrong decision, no undecided deny cell, and every `UNVERIFIED` cell explained by missing Hubble coverage. This is a development corpus.

**Cyclonus root cause ([investigation](../benchmarks/independent/cyclonus-investigation.mjs), [cell ledger](../benchmarks/results/complete-audit/cyclonus/cyclonus-cells.csv)).**

- **Reference.** An independent NetworkPolicy evaluator ([`netpol-oracle.mjs`](../benchmarks/independent/netpol-oracle.mjs), no engine imports) reproduces all 243 upstream cells.
- **Results.** Expected deny: 51/51 confirmed. Expected allow: 112/192 confirmed and 80/192 `UNVERIFIED`. There are no incorrect definitive decisions. Coverage is 67.1%, conditional accuracy 100% and all-case accuracy 67.1%.
- **A single cause.** Every one of the 80 carries the verifier's reason "target workload(s) lack complete Hubble coverage". The test asks whether `src → dst` is allowed. The API answers a different question: whether applying the whole policy set is zero-downtime for every targeted workload, given the observed traffic. The test supplies only one flow per cell.
- **Policy-consistent observations (diagnostic, not a score).** When the evidence includes an allowed observed flow for every targeted endpoint and governed direction, 57 of the 80 become `VERIFIED` and correct. None becomes a wrong decision, and the 163 decided cells do not change.
- **Unanswerable cells.** The remaining 23 involve a pod whose every flow in the governed direction is blocked: `y/c` ingress, `y/c` egress, or `y/a` in the combined set. The required coverage can never be observed without disruption, so `UNVERIFIED` is the correct answer to the availability question.
- **What this does not show.** It is not a semantic error. It is also not evidence that Shear answers the Cyclonus question for those cells.

The five upstream corpora are pinned in [`benchmarks/corpora/SOURCES.json`](../benchmarks/corpora/SOURCES.json). The [test suite](../packages/core/src/externalConformance.test.ts) checks selected fixture assertions. The [integrity audit](BENCHMARK_AUDIT.md#conformance) documents which assertions support each interpretation.

| Corpus | Upstream Repo & License | Pinned Commit SHA | Files | Regression Check |
|---|---|---|---:|---|
| **SIG-Network Cyclonus Truth Table** | [`mattfenwick/cyclonus`](https://github.com/mattfenwick/cyclonus) (`MIT`) | `12f646fbd7d3` | 17 | 243 cell comparisons. The historical predicate treated every status other than `DISRUPTIVE` as allowed, including `UNVERIFIED`. |
| **Datadog `pathfinding.cloud` AWS + GCP** | [`DataDog/pathfinding.cloud`](https://github.com/DataDog/pathfinding.cloud) (`Apache-2.0`) | `b3f449e50cb7` | 55 | 55 constructed inputs checked for a qualifying edge or cloud-admin target. The test also checks two distinct read-only controls. |
| **Kubernetes Production Infra (`k8s.io`)** | [`kubernetes/k8s.io`](https://github.com/kubernetes/k8s.io) (`Apache-2.0`) | `050adcd7cf57` | 57 | **57 / 57** real production AWS/GCP Terraform & K8s manifests compiled with **0 crashes**; surfaces real CRDs (`Certificate`, `ManagedCertificate`, `ConfigMap`) in `parseCoverage.unsupportedKinds` (`complete: false`) and rejects strict `CERTIFIED_SAFE_UPPER` |
| **Official Cilium Example Policies** | [`cilium/cilium`](https://github.com/cilium/cilium) (`Apache-2.0`) | `28a6f5a5f41a` | 10 | **10 / 10** upstream L3/L4/L7 & clusterwide CNP/CCNP files (`11/11` YAML docs parsed, `0` malformed) |
| **Official Istio AuthZ Builder Fixtures** | [`istio/istio`](https://github.com/istio/istio) (`Apache-2.0`) | `2131a0a6725e` | 16 | **16 / 16** upstream `AuthorizationPolicy` manifests (`29/29` YAML docs parsed, `0` malformed) |

### Real Conformance Bugs Surfaced & Fixed by Third-Party Corpora

These upstream regression fixtures informed two implementation changes.

1. Cyclonus prompted a fix for comma-separated `k=v` selector labels in `availabilityVerifier.ts`.
2. Datadog examples prompted additions to the AWS and GCP rule coverage in `multiCloudCompiler.ts`.

---

## Opt-In Live-Oracle Differential Harness

When running on a workstation or staging runner with real vendor CLIs installed, run:

```bash
# Terminal summary (offline-safe: skips unavailable CLIs honestly without faking passes)
npm run conformance:live

# Machine-readable JSON report, failing if any executed live oracle disagrees with Shear
node scripts/run-live-conformance.mjs --format json --strict
```

| Oracle | CLI Invoked | Mode |
|---|---|---|
| AWS IAM Policy Simulator | `aws iam simulate-custom-policy` | Read-only live AWS API (skipped if `aws` missing or unauthenticated) |
| Kubernetes RBAC | `kubectl auth can-i --as=system:anonymous` | Read-only kube-apiserver check (skipped if no active cluster context) |
| Istio Policy Analyzer | `istioctl analyze --use-kube=false` | Offline smoke check on five pinned upstream fixtures. The historical matcher can accept an execution failure when its output lacks known schema-error text. |
| Cilium CLI | `cilium version --client` | Client probe (cluster datapath requires live Cilium agent) |
