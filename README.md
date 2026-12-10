<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/hero-banner-dark.png">
  <img src="docs/assets/hero-banner-light.png" alt="Shear v1.0 — See every path to full takeover. Close them all with zero downtime. Powered by Relate by Neo4j across Kubernetes, AWS, Google Cloud, Azure, Okta, GitHub, Terraform, Istio, Cilium, Argo CD, and MCP." width="100%">
</picture>

<br>

**[Try it in your browser](https://iancuuandrei.github.io/Shear/)** &ensp;·&ensp;
**[Guided demo](https://iancuuandrei.github.io/Shear/?demo=1)** &ensp;·&ensp;
**[Use it from your agent](#use-it-from-your-coding-agent)** &ensp;·&ensp;
**[Use Case](#use-case)** &ensp;·&ensp;
**[Benchmarks](#benchmarks)** &ensp;·&ensp;
**[How It Uses Relate](#how-it-uses-relate)** &ensp;·&ensp;
**[Setup &amp; Run](#setup-and-run)** &ensp;·&ensp;
**[Docs &amp; Data](#where-the-data-lives)**

</div>

---

## Use it from your coding agent

Shear ships an MCP server with 29 tools, published on npm as [`shear-cli`](https://www.npmjs.com/package/shear-cli). Connect it once and ask your agent things like "is this manifest safe to commit?" (`audit_inline_yaml`), "does this PR open a new path to cluster-admin?" (`check_manifest_diff`) or "give me the fewest changes that close every path" (`generate_remediation_plan`). Requires Node.js 20+.

```bash
claude mcp add --scope user shear -- npx -y shear-cli mcp   # Claude Code (on Windows: ... -- cmd /c npx -y shear-cli mcp)
codex mcp add shear -- npx -y shear-cli mcp                 # Codex
```

Cursor: add `"shear": { "command": "npx", "args": ["-y", "shear-cli", "mcp"] }` under `mcpServers` in `~/.cursor/mcp.json`.

Append a store (`mcp cluster.rl`) to unlock the tools that need a saved cluster. Agents that only have a shell can call the CLI directly: `npx shear-cli scan ./k8s --audit --format json`, `summary`, `diff` and `fix` print JSON and exit `2` when a policy gate is breached. Full tool list: [AGENTS.md](AGENTS.md) and [llms.txt](https://iancuuandrei.github.io/Shear/llms.txt).

---

## Use case

Cloud-native breaches chain across systems — an identity without phishing-resistant MFA or a reachable flaw in application code leads to a Kubernetes role, a cloud IAM assumption, and full administrative takeover (`cluster-admin`, `node-root`, `cloud-admin`, `cluster-secrets`, or `cloud-data`).

Existing tools force an awkward trade-off:
- **Cloud SaaS graphs** (*Wiz, BloodHound Enterprise, Datadog KubeHound*) map cross-account identities, but require streaming infrastructure metadata to external servers or operating dedicated graph clusters — so they cannot gate pull requests locally, run air-gapped, or power local AI coding agents.
- **Offline CLI scanners** (*Trivy, Kubescape, Grype, zizmor, KubeLinter, Polaris*) run locally, but check one file or package at a time — producing thousands of unreachable CVE alerts, false alarms when AWS SCPs or GCP Deny policies already block access, and zero guidance on unpatched zero-days.

**Shear** is a local-first **proof-carrying infrastructure security compiler** — the mathematical decision and verification layer above existing scanners (`Trivy`, `Grype`, `Terraform`, `SCIP`, cloud IAM) inside one embedded **[Relate by Neo4j](https://relatedb.ai/)** `.rl` file (or in-browser WebAssembly), with zero servers, zero SaaS uploads, and zero cluster agents. Every transition carries four-state evidence (`PROVEN` | `POSSIBLE` | `BLOCKED` | `UNKNOWN`) defining lower/upper graph projections ($G^- \subseteq G_{\text{actual}} \subseteq G^+$), checked by a standalone linear-time $O(|V|+|E|)$ verification kernel alongside counterfactual availability and globally optimal minimum-cost remediations.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/attack-graph-cut-dark.png">
  <img src="docs/assets/attack-graph-cut-light.png" alt="Flat scanners dump 118 warnings. Shear proves the 4 verified changes that drop takeover exposure from 71.4% to 0.0%." width="100%">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/production-workflow-dark.png">
  <img src="docs/assets/production-workflow-light.png" alt="Shear across the security lifecycle: continuous cloud and identity monitoring, pre-merge pull-request gates, vulnerability and zero-day containment, and commit root-cause bisect plus AI agents." width="100%">
</picture>

For full technical coverage of all **112 modeled attack primitives and cloud guardrails**, see **[docs/attack-primitives.md](docs/attack-primitives.md)**, the machine-readable **[Provider Capability & Third-Party Conformance Contract](docs/conformance.md)** (`shear capabilities --format json`), and the standalone read-only onboarding Terraform modules in **[examples/readonly-collectors/](examples/readonly-collectors/README.md)** ([`aws/`](examples/readonly-collectors/aws/main.tf), [`gcp/`](examples/readonly-collectors/gcp/main.tf), [`azure/`](examples/readonly-collectors/azure/main.tf)).

---

## Verified source repairs

Generate a candidate Kubernetes RBAC manifest that removes forbidden access and preserves declared service operations. Shear checks the actual rendered bytes and emits a replayable minimum-cost proof for the supported edit catalog. The generic graph solver is available through `shear fix --preserve`. [Example and commands](docs/protected-repair.md#try-it-on-authored-source) · [Mathematics and measurements](docs/protected-repair.md#mathematics-and-implementation) · [Independent Kubernetes checks](docs/rbac-kubernetes-oracle.md)

---

## Benchmarks

Every result is reproducible offline with zero API keys across **80 open-source corpora** ([`SOURCES.json`](benchmarks/corpora/SOURCES.json), including 5 pinned third-party conformance suites — `mattfenwick/cyclonus` `243/243`, `DataDog/pathfinding.cloud` `55/55`, `kubernetes/k8s.io` `57` real prod files, `cilium/cilium`, and `istio/istio`) and **45 real OCI container images**, tested head-to-head against **8 pinned enterprise scanners** (Trivy `v0.77.0`, Kubescape `v4.0.21`, Grype `v0.122.1`, OSV-Scanner `v2.7.1`, zizmor `v1.33.1`, actionlint `v1.7.12`, KubeLinter `v0.8.3`, Polaris `v10.2.7`).

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/benchmark-accuracy-matrix-dark.png">
  <img src="docs/assets/benchmark-accuracy-matrix-light.png" alt="Shear v1.0 offline head-to-head accuracy across IdP/SCP guardrails, multi-cloud Terraform, Kubernetes, service mesh, GitHub Actions, 7-layer CVE reachability, and unpatched zero-days." width="100%">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/v3-scale-federation-dark.png">
  <img src="docs/assets/v3-scale-federation-light.png" alt="Shear v1.0 single-file scaling up to 250,365 nodes (0.96 ms query), 1,000-cluster 10M-asset federation in 332 KB, and 9/9 Native vs Browser WASM parity." width="100%">
</picture>

→ See **[docs/benchmarks.md](docs/benchmarks.md)** for all **23 benchmark suites**, **9 head-to-head protocols**, methodology qualifications, zero-downtime eBPF and temporal-bisect charts, and the full capability comparison against Wiz, KubeHound, BloodHound, Trivy, Kubescape, Grype, and zizmor.

> **Benchmark scope, parity & optimality notes:**
> - **Protocol `F6b` (45 real OCI images + 1 constructed polyglot reference workload = 46 total workloads):** `4` of `5` internet-exposed edge workloads carry mapped application source (`1` exposed workload, `ingress-nginx-v1.11.0`, and `41` internal isolated workloads are reported explicitly as unmapped/internal in the workload coverage denominator); `100%` call-graph precision/recall is measured independently on the 40-case 4-language ground-truth matrix (`F6a`).
> - **Protocol `F8` (Temporal Bisect):** reports both search query reduction (`50x` Relate query / `6.67x` total driver query reduction vs linear scan at $T=100$) and measured wall-clock end-to-end latency speedup (`16.06x`, `32.35 ms` vs `519.63 ms`).
> - **Native vs Browser WASM parity (Suite 22d, 9 scale tiers, 0 diffs on executed checks):** BFS row parity runs on all `9/9` tiers; Minimal-Cut parity runs on Tiers 1–3 & 5 (classic/multi-cloud/mesh topologies), CVE reachability parity runs on Tiers 4 & 6–8 (SBOM dual-layer topologies up to 105k nodes), and Tier 9 (1,000-cluster federation) checks BFS parity only.
> - **Federation & Optimality:** The `368 KB` `1,000`-cluster (`10M`-asset) store is the folded cross-cluster portal super-graph including `shear-store-v2` provenance metadata (per-cluster graphs stay in their own `.rl` shards). Remediation supports both fast Safe-CELF heuristics and exact Branch-and-Cut global minimum-cost certificates (`solveCertifyingOptimalCut`), independently verified `60/60` in-repo (and `1,700/1,700` externally) against exhaustive $2^m$ enumeration.

---

## How it uses Relate

- **Mode:** `single file` (`.rl` database via `@relate/relate@1.5.0` native C ABI in the CLI, live watch daemon, SDK, and MCP server) + `in memory` (`@relate/relate-wasm@1.5.0` in a browser Web Worker, verified with **0 diffs across 9 scale tiers** up to 105k nodes and 1,000-cluster federation: BFS on 9/9 tiers, Minimal-Cut on Tiers 1–3 & 5, CVE reachability on Tiers 4 & 6–8, BFS-only on Tier 9).
- **Why this mode:**
  - **Portable `.rl` files** (`96–148 KB` per cluster, `332 KB` for 1,000 federated clusters, `157.8 MB` at 250k nodes) can be committed to git, passed between CI jobs, queried directly with Neo4j's `relate` CLI, or mounted behind AI agents over MCP with zero database operations.
  - **Browser WASM** executes the exact same pure-TypeScript compiler (`0` `node:*` imports) and Cypher 25 queries locally in a tab within `0.88×–2.41×` of native Rust, so private manifests and IAM exports never leave the user's machine.
- **What the graph models:**
  - **Plane A (`:Asset` + domain labels + `<= 5` `:TierZero` targets):** Cloud IAM, Okta/Entra identities, Kubernetes workloads/RBAC, Istio/Cilium policies, CI/CD pipelines, and data stores linked by `:ATTACK` edges and deduplicated `:CutSpec` remediation nodes.
  - **Plane B (`:SbomEntity`, isolated from `:Asset`):** `:Image`, `:Package`, `:CVE`, `:CodeEntry`, and `:CodeSymbol` nodes joined via `:CALLS` and `:CALLS_VULN_API` so SBOM volume never slows Plane-A path traversal (`0.96 ms` at 250,365 nodes).
  - **Bitemporal history (`:Commit` / `:ATTACK_HIST` + materialized exposure intervals):** Segregates retired commits from live `HEAD` (`0%` live overhead) and indexes half-open exposure intervals + compressed bitmaps so `shear bisect` attributes both monotonic and flapping non-monotonic histories (`O(log T)` / `O(1)` lookup, zero depth cap).
  - **Counterfactual MVCC rollbacks & proof-carrying verification:** Speculative `begin() → DELETE/CREATE → queryAsync() → rollback()` transactions verify every remediation and admission check with `0` disk writes and `0` write conflicts (`2,133 req/s` at 250k nodes; `65×` fewer queries with Lengauer-Tarjan dominators), backed by exact unbounded $O(|T|(|V|+|E|))$ reachability, dual-graph availability verification, and Branch-and-Cut optimality certificates.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/architecture-dark.png">
  <img src="docs/assets/architecture-light.png" alt="Shear v1.0 Dual-Plane, Bitemporal, and Hierarchical Federation architecture on Relate 1.5.0" width="100%">
</picture>

<details>
<summary>Inspect the zero-warning Relate Cypher 25 queries</summary>

```cypher
-- 7-Layer Call-Graph CVE Reachability (0 CartesianProduct, 0 planner warnings)
MATCH (tz:TierZero)
WHERE EXISTS { ()-[:ATTACK]->(tz) }
MATCH pAtk = ANY SHORTEST (tz)<-[:ATTACK]-{1,14}(wl:Workload)
WHERE EXISTS { (wl)-[:EXPOSES_ROUTE]->() }
WITH collect([wl.id, tz.id, length(pAtk), wl.internetExposed]) AS wlRefs
WITH wlRefs, [w IN wlRefs | w[0]] AS wlIds
CALL (wlIds) {
  MATCH (caller:CodeSymbol)-[va:CALLS_VULN_API]->(cve)
  WHERE va.workloadId IN wlIds
    AND coalesce(cve.exploitClass, '') <> 'DOS_ONLY'
    AND (cve.isKev = true OR cve.epss >= $minEpss OR cve.cvss >= $minCvss)
  MATCH (pkg:SbomEntity {id: va.pkgId})-[aff:AFFECTED_BY]->(cve)
  WHERE coalesce(aff.vexStatus, '') <> 'not_affected'
    AND coalesce(aff.vexStatus, '') <> 'fixed'
    AND coalesce(aff.vexStatus, '') <> 'false_positive'
  MATCH pCall = ANY SHORTEST (caller)<-[:CALLS]-{0,10}(entryFn:RouteHandler)
  MATCH (route)-[:HANDLES_VIA]->(entryFn)
  WHERE route.workloadId = va.workloadId
  RETURN cve, pkg, route, pCall, va
}
UNWIND [w IN wlRefs WHERE w[0] = va.workloadId] AS wr
RETURN cve.cveId AS cveId, pkg.name AS packageName, wr[0] AS workloadId, wr[1] AS targetId,
       wr[2] AS hopsToTierZero, route.routePath AS routePath, [n IN nodes(pCall) | n.name] AS callChain
ORDER BY cve.isKev DESC, cve.epss DESC, cve.cvss DESC, hopsToTierZero ASC
LIMIT $limit;
```

</details>

---

## Setup and run

Requires **Node.js 20+** and **npm** (no Docker, no Neo4j server, no Rust toolchain, no API keys):

```bash
git clone https://github.com/iancuuandrei/Shear.git
cd Shear
npm install
npm run build
```

Run offline immediately against committed stores and 6-provider fixtures (or link globally with `npm link --workspace=@shear/cli`):

```bash
# Audit an existing .rl store & generate a dry-run remediation plan
node packages/cli/dist/index.js summary stores/acme-prod-eks.rl
node packages/cli/dist/index.js fix stores/acme-prod-eks.rl --anytime-sequence --out remediation.sh

# Replay all 6 read-only live collectors (K8s, AWS/SCP, GCP/Deny, Azure/Entra, Okta, GitHub)
node packages/cli/dist/index.js collect --replay-fixtures examples/live-collector-fixtures/default --audit

# Continuous drift watch -> bitemporal .rl ledger -> O(log T) guilty-commit bisect
node packages/cli/dist/index.js watch --replay-sequence examples/live-collector-fixtures/watch-sequence --ledger drift.rl --iterations 3
node packages/cli/dist/index.js bisect drift.rl --mode path --surgical-revert

# Pre-merge PR gate (<5 ms, exits 2 on regression) & unpatched zero-day virtual patching
node packages/cli/dist/index.js admit-check stores/acme-prod-eks.rl examples/pr-diff/head-risky-pr.yaml
node packages/cli/dist/index.js zero-day stores/acme-prod-eks.rl --purl pkg:oci/ingress-nginx --cve CVE-2025-1974 --virtual-patch-only

# Start the 29-tool MCP server (Claude Code, Cursor, Codex) or open the Browser WASM app locally
node packages/cli/dist/index.js init-mcp stores/acme-prod-eks.rl --client claude --write
npm run dev:web
```

| Surface | Entry point | Purpose |
|---|---|---|
| **CLI &amp; Watch** | `shear collect \| watch \| scan \| admit-check \| callgraph-audit \| zero-day \| bisect \| federate \| fix \| rbac-repair \| source-repair \| capabilities` | Live polling, CI/CD gates, SARIF, OpenVEX, certified protected RBAC &amp; Kustomize repair, capability contract &amp; remediation scripts |
| **Browser WASM** | **[Try it](https://iancuuandrei.github.io/Shear/)**, **[guided demo](https://iancuuandrei.github.io/Shear/?demo=1)** or `npm run dev:web` | Zero-upload drag-and-drop analysis, interactive cuts &amp; Cypher console |
| **MCP Server** | `shear mcp [store.rl]` / `shear init-mcp` | 29 structured tools for AI coding agents |
| **TypeScript SDK** | `import { auditManifests } from '@shear/core'` | Pure-TS (`0` `node:*` imports) graph engine for custom tooling |

---

## Where the data lives

### Repository &amp; documentation map

| Path | Contents |
|---|---|
| [`packages/core/`](packages/core/) | `@shear/core` — pure-TS evidence-aware parsers (K8s, HCL2, Terraform Plan/State, AWS Org SCP hierarchy, GCP Deny v2 + CEL, Entra/Okta CA, SCIP/`govulncheck`), Relate Cypher 25 solvers, certified protected-repair planner, capability contract &amp; standalone linear-time verification kernel (`21` suites, `188` tests) |
| [`packages/cli/`](packages/cli/) | `@shear/cli` — `shear` CLI (`kubecut` alias), native Relate driver, transport-redacted live collectors &amp; HTTPS chaos suite, restart-safe atomic watch daemon, certified RBAC &amp; Kustomize source repair, read-only-by-default 29-tool MCP (`7` suites, `44` tests) |
| [`packages/web/`](packages/web/) | `@shear/web` — Browser WASM workbench ([`DESIGN.md`](packages/web/DESIGN.md), [`PRODUCT.md`](packages/web/PRODUCT.md)) |
| [`examples/readonly-collectors/`](examples/readonly-collectors/README.md) | Standalone least-privilege read-only Terraform modules for [AWS](examples/readonly-collectors/aws/main.tf), [GCP](examples/readonly-collectors/gcp/main.tf) &amp; [Azure](examples/readonly-collectors/azure/main.tf) |
| [`examples/live-collector-fixtures/`](examples/live-collector-fixtures/) | Recorded offline API snapshots across all 6 providers + 3-epoch drift sequence |
| [`stores/`](stores/) | 5 pre-built `.rl` stores ready to query with `shear` or Neo4j's `relate` CLI |
| [`benchmarks/`](benchmarks/) | 80 allowlisted corpora ([`SOURCES.json`](benchmarks/corpora/SOURCES.json)), 5 third-party conformance suites, 45 real OCI SBOMs &amp; verified `results/*.json` |
| [`docs/`](docs/) | [Getting Started](docs/getting-started.md) · [Conformance](docs/conformance.md) · [Architecture](docs/architecture.md) · [Benchmarks](docs/benchmarks.md) · [MCP &amp; CI](docs/mcp-and-agents.md) · [112 Primitives](docs/attack-primitives.md) · [Demo Script](docs/demo-script.md) · [AGENTS.md](AGENTS.md) |

### Committed `.rl` stores

| Store | Size | Scope |
|---|---:|---|
| [`stores/acme-prod-eks.rl`](stores/acme-prod-eks.rl) | 148 KB | Production AWS EKS + IRSA cluster with hidden fallback detour &amp; hardened control ([YAML](examples/acme-prod-eks.yaml)) |
| [`stores/k8s-goat-badpods.rl`](stores/k8s-goat-badpods.rl) | 120 KB | Kubernetes Goat &amp; BadPods container escapes, CSR forgery, aggregated roles ([YAML](examples/k8s-goat-badpods.yaml)) |
| [`stores/helm-gitops-stack.rl`](stores/helm-gitops-stack.rl) | 96 KB | Argo CD, Prometheus `nodes/proxy`, Ingress-NGINX &amp; wildcard OIDC ([YAML](examples/helm-gitops-stack.yaml)) |
| [`stores/federation-1000-clusters.rl`](stores/federation-1000-clusters.rl) | 332 KB | 1,000-cluster (`10M`-asset) 2-level hierarchical super-graph across 25 regions |
| [`stores/temporal-ingress-history.rl`](stores/temporal-ingress-history.rl) | 416 KB | 20-commit bitemporal regression ledger for `shear bisect` |

Reproduce tests, stores, benchmarks, and charts locally:

```bash
npm test                                                                                   # 28 Vitest suites (232 tests, incl. protected-repair proofs & third-party conformance)
npm run conformance:live                                                                   # Opt-in live-oracle differential check (aws/kubectl/istioctl)
npm run generate:stores                                                                    # Rebuild stores/*.rl
npm run benchmark:full && npm run benchmark:v2 && npm run benchmark:v3                     # Suites 1–23
npm run benchmark:enterprise && npm run benchmark:enterprise:v2 && npm run benchmark:enterprise:v3  # Protocols F1–F9
npm run generate:visuals                                                                   # Rebuild 26 dark/light PNGs
```

## License

[MIT](LICENSE) · See [TESTING.md](TESTING.md) · [SECURITY.md](SECURITY.md) · [CONTRIBUTING.md](CONTRIBUTING.md)
