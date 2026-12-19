# AGENTS.md — Shear v1.0 Coding-Agent & Automation Guide

**Shear v1.0** (CLI binary `shear` + backward-compatible `kubecut` alias; workspaces `@shear/core`, `@shear/cli`, `@shear/web`) is a zero-server Multi-Cloud, Kubernetes, Enterprise Identity (Okta/Entra ID + AWS SCP/Permission Boundary/GCP Deny), 7-Layer Call-Graph CVE, Service Mesh/eBPF, CI/CD, and Temporal Attack-Path engine powered by **Relate by Neo4j** (`@relate/relate@1.5.0` native C ABI + `@relate/relate-wasm@1.5.0` browser WebAssembly). Everything runs 100% locally with zero API keys and zero database servers.

## Fast Verification Commands

```bash
npm run build                   # Build @shear/core, @shear/cli, and @shear/web (Vite + WASM)
npm test                        # Run all core and CLI Vitest suites, including protected access, Kustomize and MCP checks
npm run conformance:live        # Opt-in live-oracle differential check against local aws/kubectl/istioctl/cilium CLIs (see docs/conformance.md)
npm run benchmark               # Fast 30-scenario accuracy + 587-node scale check
npm run benchmark:review        # Review historical evidence and fresh fixture receipts
npm run test:benchmark          # Independent scoring and reporting tests
npm run benchmark:full          # Wave 1 review, --measure --out DIR for synthetic scale
npm run benchmark:v2            # Wave 2 review, --measure --out DIR for snapshot recount
npm run benchmark:v3            # Wave 3 review, --measure --out DIR for graph mathematics
npm run generate:stores         # Rebuild all showcase stores/*.rl and examples/
npm run generate:visuals        # Rebuild supported illustrations in docs/assets/
```

## Production CLI Patterns (Pipe-Friendly & CI-Safe)

- **Live read-only multi-cloud & IdP collection (or offline replay) + continuous drift watch:**
  ```bash
  node packages/cli/dist/index.js collect --replay-fixtures examples/live-collector-fixtures/default --audit --format json
  node packages/cli/dist/index.js watch --replay-sequence examples/live-collector-fixtures/watch-sequence --ledger drift.rl --iterations 3 --fail-on-drift
  ```
- **Zero-disk live cluster, Helm, Terraform, IdP, or SBOM audit over stdin:**
  ```bash
  helm template app ./chart | node packages/cli/dist/index.js scan - --audit --format sarif --fail-on-toxic
  ```
- **Executive Risk Grade scorecard & Graph-Theoretic Resilience (`M*`, Dominators, Anytime Sequencing):**
  ```bash
  node packages/cli/dist/index.js summary stores/acme-prod-eks.rl --format json
  node packages/cli/dist/index.js resilience stores/acme-prod-eks.rl --format json
  ```
- **7-Layer Call-Graph, SCIP Compiler Index, `govulncheck` & Runtime Trace CVE Audit + Coverage-Sound Auto-OpenVEX:**
  ```bash
  node packages/cli/dist/index.js callgraph-audit ./k8s.yaml --sbom ./sbom.cdx.json --source-dir ./src --scip ./index.scip --govulncheck ./govulncheck.json --runtime-trace ./trace.json --vex-out auto.openvex.json
  ```
- **Certified Minimum-Cost Protected Repair (RBAC YAML Source, Kustomize Overlays & Graph Service Contracts):**
  ```bash
  node packages/cli/dist/index.js rbac-repair examples/rbac-repair/access.yaml examples/rbac-repair/contract.json --out receipt.json --patched-out candidate.yaml
  node packages/cli/dist/index.js verify-rbac-repair examples/rbac-repair/access.yaml examples/rbac-repair/contract.json receipt.json candidate.yaml
  node packages/cli/dist/index.js source-repair examples/kustomize-repair/overlays/prod examples/kustomize-repair/contract.json --out source-receipt.json --patched-overlay-out patched-kustomize
  node packages/cli/dist/index.js verify-source-repair examples/kustomize-repair/overlays/prod examples/kustomize-repair/contract.json source-receipt.json patched-kustomize
  node packages/cli/dist/index.js fix stores/acme-prod-eks.rl --preserve service.json --out plan.json
  node packages/cli/dist/index.js verify-repair stores/acme-prod-eks.rl service.json plan.json
  ```
- **Unpatched Zero-Day Virtual Patching & Zero-Downtime eBPF Remediation:**
  ```bash
  node packages/cli/dist/index.js zero-day stores/acme-prod-eks.rl --purl pkg:oci/ingress-nginx --cve CVE-2025-1974 --virtual-patch-only
  node packages/cli/dist/index.js fix stores/acme-prod-eks.rl --hubble ./hubble.ndjson --zero-downtime --anytime-sequence --out remediation.sh
  ```
- **Speculative MVCC Admission Borrow-Checker (≈1–2 ms in-process check) & PR Diff Gate:**
  ```bash
  node packages/cli/dist/index.js admit-check stores/acme-prod-eks.rl examples/pr-diff/head-risky-pr.yaml
  node packages/cli/dist/index.js diff examples/pr-diff/base.yaml examples/pr-diff/head-risky-pr.yaml --fail-on-new
  ```
- **O(log T) Temporal Attack-Path Bisect & 2-Level Hierarchical Federation Min-Cut:**
  ```bash
  node packages/cli/dist/index.js history stores/temporal-ingress-history.rl --format json
  node packages/cli/dist/index.js bisect stores/temporal-ingress-history.rl --mode path --surgical-revert --format json
  node packages/cli/dist/index.js federate shard1.rl shard2.rl --hierarchical --min-cut --format json
  ```
- **Exit codes:** `0` = pass / `ALLOW`, `1` = runtime/usage error or `--fail-on-new` regression, `2` = policy gate breached (`--fail-on-toxic`, `--fail-on-critical`, `--fail-on-exposure <pct>`, `admit-check` `REJECT`, or `watch --fail-on-drift`).

## MCP Server (`shear-relate v1.0.0` — 32 Structured Tools)

```bash
node packages/cli/dist/index.js init-mcp stores/acme-prod-eks.rl --client claude --write
# Or stateless (no .rl required):
node packages/cli/dist/index.js mcp
```

| Tool | Requires `.rl`? | What an agent should use it for |
|---|---|---|
| `audit_idp_sso_graph` | No | Audit Okta/Entra SSO, CA, PIM + AWS SCP/Permission Boundary/GCP Deny intersection + Security Margin $M^*$ |
| `collect_live_snapshot` | No | Run read-only 6-provider collectors (`k8s, aws, gcp, azure, github, okta`) live or via `replayFixturesDir` + LKG cache |
| `audit_inline_yaml` | No | Audit raw K8s YAML/JSON, Terraform `.tf`, or multi-file K8s + Cloud IAM arrays directly before committing |
| `check_manifest_diff` | No | Gate proposed PR manifest edits against baseline (`verdict: PASS \| FAIL`) |
| `speculative_admit_check` | Optional | Rollback-only MVCC Admission Borrow-Checker, ≈1–2 ms in-process (`ALLOW \| REJECT`, zero disk writes) |
| `generate_remediation_plan` | Optional | Produce ordered minimal-cut patches, dry-run `.sh` / YAML plan, and verification commands |
| `cost_aware_remediation_plan` | Optional | Solve `triage` (virtual patches first) or `min-cost` (Dinic) minimal-cut plans |
| `zero_downtime_remediation_plan` | Optional | Fuse Hubble RPS, Tetragon syscalls & Falco alerts to solve `maxDisruptedRps`-safe zero-downtime + Anytime plans |
| `analyze_resilience_margin` | Optional | Compute Lengauer-Tarjan certified Dominator bridges, Security Margin $M^*$, and Held-Karp Anytime Risk-Integral plan |
| `audit_cve_reachability` | Optional | 4-Gate Plane-B SBOM/CVE/VEX/KEV/EPSS reachability joined to Tier-Zero attack paths |
| `audit_callgraph_reachability` | No | 7-Layer JS/TS/Python/Go/Java function-level call-graph CVE reachability + auto-generated OpenVEX assertions |
| `simulate_zero_day_virtual_patch` | Optional | Inject unpatched zero-day CVE (`patchAvailable=false`) in rollback-only MVCC and prove architectural virtual patches |
| `audit_cicd_supply_chain` | No | Audit GitHub Actions, Argo CD / Flux GitOps, and Cloud OIDC/IAM trust policies for cross-plane takeovers |
| `audit_mesh_l7_policies` | No | Audit Istio `Gateway`/`VirtualService`/`AuthorizationPolicy`/`PeerAuthentication` & Cilium `CNP`/`CCNP` L7/IMDS posture |
| `audit_multicloud_iac` | No | Parse & audit multi-cloud Terraform HCL2 (`.tf`/`.tfvars`) + K8s + GHA across AWS, GCP, Azure & `cloud-data` |
| `temporal_history` | Optional | Inspect chronological commit/epoch Tier-Zero exposure, Security Margin $M^*$, and regression inflection points |
| `temporal_bisect` | Optional | $O(\log T)$ Relate Temporal Bisect pinpointing exact guilty commit, precursor $M^*$ decay, and MVCC Surgical Revert |
| `federate_clusters` | No | Compress multiple `.rl` shards or inline clusters into a Flat Portal Super-Graph + cross-cluster choke points |
| `federate_global_min_cut` | No | Fold multi-region shards into a 2-Level Hierarchical Tropical-Semiring Super-Graph and solve exact Global Minimal Cut |
| `cluster_summary` | Yes | Fast Risk Grade (A–F), Tier-Zero exposure %, namespaces, and top 5 choke points |
| `find_attack_paths` | Yes | Filterable shortest paths to `cluster-admin`, `node-root`, `cloud-admin`, `cluster-secrets`, `cloud-data` |
| `analyze_choke_points` | Yes | Full Relate MVCC counterfactual choke points + Safe-CELF minimal-cut plan |
| `simulate_remediation` | Yes | Counterfactual What-If cut verifying eliminated paths + `fallbackDetoursRevealed` |
| `explain_choke_point` | Yes | Deep breakdown of one `cutId` including MITRE context & `recommendedCompanionCutId` |
| `blast_radius` | Yes | Reachable Tier-Zero targets, Secrets, CloudRoles, DataAssets, and Workloads from one asset |
| `search_assets` | Yes | Relate native `FULLTEXT INDEX SEARCH` across all cluster nodes |
| `run_cypher` | Yes | Execute ad-hoc read-only Cypher 25 directly against the `.rl` store |
| `rbac_repair` | No | Compute certified minimum-cost protected Kubernetes RBAC repair on inline YAML (`supplied-namespaced-rbac` & full mixed-manifest `supplied-kubernetes-rbac`) |
| `verify_rbac_repair` | No | Independently replay `shear-rbac-repair-v1` proof receipts and verify candidate patched YAML bytes in memory |
| `rbac_review` | No | Compare minimum-cost RBAC edit sets, alternatives and conflicts using exact YAML and contract strings |
| `verify_rbac_review` | No | Replay an RBAC review and optionally compare candidate bytes |
| `compare_rbac_change` | No | Evaluate independently proposed YAML against supplied access requirements |

## Relate Graph Schema & Key Cypher 25 Patterns

- **Plane A (`:Asset`):** Domain labels (`:EntryPoint`, `:Workload`, `:Principal`, `:Role`, `:Secret`, `:Node`, `:CloudRole`, `:DataAsset`, `:CodeRepo`, `:Pipeline`, `:GitOpsApp`, `:RegistryImage`, `:ClusterPortal`, `:ExposureGate`, `:CrownJewel`), `<= 5` `:TierZero` crown jewels, `:AttackEntry`, `:Portal`. Single directed `:ATTACK` type (`112` `AttackEdgeKind`s across `13` layers) + deduplicated `:CutSpec` nodes.
- **Plane B (`:SbomEntity`, strictly isolated from `:Asset`):** `:Image`, `:Package` (`:VulnPkg`/`:CriticalPkg`), `:CVE` (`:HighRiskCve`), `:CodeEntry`, `:CodeSymbol` (`:RouteHandler`), `:SbomMeta`, connected via `:RUNS_IMAGE`, lean `:CONTAINS_PKG`, `:AFFECTED_BY`, `:EXPOSES_ROUTE`, `:HANDLES_VIA`, `:CALLS`, `:CALLS_VULN_API`.
- **Bitemporal Plane:** Live `HEAD` on `:Asset`/`:ATTACK` (`validTo = 999999999`); retired history segregated to `:AssetHist`/`:ATTACK_HIST` + `:Commit`/`:CommitDelta` (0% `HEAD` overhead).
- **Fastest Reverse-Anchored Shortest-Path Pattern (always anchor on `:TierZero` to avoid `CartesianProduct`):**
  ```cypher
  MATCH (tz:TierZero)
  WHERE EXISTS { ()-[:ATTACK]->(tz) }
  MATCH p = ANY SHORTEST (tz)<-[:ATTACK]-{1,14}(entry:Asset {isEntryPoint: true})
  WHERE entry.id <> tz.id
  RETURN entry.id, tz.id, length(p) AS hops
  ```

## Programmatic TypeScript SDK (`@shear/core`)

```ts
import {
  auditManifests,
  computeRiskGrade,
  analyzeSecurityMargin,
  formatRemediationScript,
} from '@shear/core';
import { createNativeMemoryDriver } from '@shear/cli/dist/driver.js';

const { graph, audit } = await auditManifests(createNativeMemoryDriver, 'prod', [
  { filename: 'cluster.yaml', content: yamlText },
  { filename: 'infra.tf', content: tfText },
  { filename: 'okta.json', content: oktaJson },
  { filename: 'aws-scp.json', content: scpJson },
]);
console.log(computeRiskGrade(audit), analyzeSecurityMargin(graph, audit.paths));
console.log(formatRemediationScript(audit));
```
