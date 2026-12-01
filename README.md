<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/readme-header-dark.png">
  <img src="docs/assets/readme-header-light.png" width="340" height="82" alt="KubeCut">
</picture>

### Zero-server Kubernetes & Cloud IAM attack-path analysis, powered by [Relate by Neo4j](https://relatedb.ai).

Find every multi-hop path to cluster takeover and prove the smallest set of fixes that collapses exposure to zero — in a single portable `.rl` file or right in your browser.

<table>
<tr>
<td align="center" width="25%"><h3>97.1% accuracy</h3>across 206 Kubernetes files<br><sub>Only 1 false alarm · vs 89% Trivy &amp; 83% Kubescape</sub></td>
<td align="center" width="25%"><h3>97× faster</h3>than Aqua Trivy at scale<br><sub>0.40 s vs 38.4 s on 5,479 manifests</sub></td>
<td align="center" width="25%"><h3>9.0 ms</h3>query time at 10,269 nodes<br><sub>One 19 MB <code>.rl</code> file · zero servers</sub></td>
<td align="center" width="25%"><h3>4 fixes → 0%</h3>verified minimal-cut plan<br><sub>Catches hidden fallback bypasses</sub></td>
</tr>
</table>

<br>

**[Why KubeCut?](#use-case)** &ensp;·&ensp;
**[How it uses Relate](#how-it-uses-relate)** &ensp;·&ensp;
**[Quick Start](#setup-and-run)** &ensp;·&ensp;
**[Benchmarks](#benchmarks)** &ensp;·&ensp;
**[Data & Stores](#where-the-data-lives)** &ensp;·&ensp;
**[Docs](docs/getting-started.md)**

</div>

<br>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/attack-graph-cut-dark.png">
  <img src="docs/assets/attack-graph-cut-light.png" alt="Flat scanners dump 118 alerts. KubeCut proves the 4 changes that drop takeover risk to 0%." width="100%">
</picture>

## Use case

### Why we built KubeCut

Real Kubernetes compromises are **graph problems**, not single-line YAML mistakes. Attackers rarely find a direct `cluster-admin` binding. Instead, they chain ordinary permissions across layers: an internet-exposed pod runs `pods/exec` into a CI runner, reads a ServiceAccount token, or assumes an AWS IAM role via IRSA and escalates to `cloud-admin`. Even deploying clean CNCF projects together can silently create cross-app attack paths — in our combined 35-system CNCF benchmark, a single `RoleBinding` in `argo-workflows.yaml:533` connected co-located workloads into **34 cross-app takeover paths and 6 internet-exposed toxic combinations**.

Today, security teams have to choose between two imperfect tools:

- **Enterprise attack-graph platforms** (**BloodHound Enterprise**, **Datadog KubeHound**, **Wiz Security Graph**) proved the right mental model: map identities and workloads as a graph, find paths to **Tier Zero**, and cut the smallest set of **choke points**. *The catch:* BloodHound and KubeHound require deploying **Neo4j** or **Docker + JanusGraph + MongoDB** against a live cluster; Wiz requires uploading cluster RBAC and Cloud IAM data to a cloud SaaS. None of them run inside a pull request, a laptop, a coding agent, or a browser tab.
- **Local CI scanners** (**Aqua Trivy**, **CNCF Kubescape**, **Red Hat KubeLinter**, **Fairwinds Polaris**) run offline without a server, *but* inspect manifests one resource at a time. In default mode on 5,479 manifests they emit **23,000–29,000 flat alerts**; even stripped strictly to security-only rules, they miss multi-hop RBAC and AWS IRSA chains, fire **7–11× more false alarms** on hardened guardrails, and never verify whether fixing one issue leaves a hidden fallback bypass behind.

**KubeCut bridges both worlds.** Powered by **[Relate by Neo4j](https://relatedb.ai)**, it brings BloodHound-style attack graphs and mathematically proven minimal-cut remediation to a **single portable `.rl` file** and a **zero-upload Browser WebAssembly workbench** — with zero database servers, zero cluster agents, and zero API keys.

| Layer | What KubeCut models (47 MITRE-mapped primitives) | Hardened guardrails respected (0 false alarms) |
|---|---|---|
| **Exposure** | `Ingress`, Gateway API (`HTTPRoute`/`GRPCRoute`/`TLSRoute`/`TCPRoute`), `LoadBalancer`, `NodePort`, `externalIPs`, `hostPort`, `system:unauthenticated` / `authenticated` | Default-deny ingress `NetworkPolicy` |
| **Container escape** | `privileged`, `hostPath` (`volumeMounts`-verified), runtime sockets (`docker.sock`, `containerd.sock`, `crio.sock`), `hostPID`, `hostIPC`, `hostNetwork` IMDS, dangerous caps, control-plane tolerations | `PodSecurity` (`restricted` / `baseline`), pod-level `runAsNonRoot` / non-zero UID |
| **RBAC & credentials** | `pods/exec`, `pods/patch`, `pods/create`, `ephemeralcontainers`, `serviceaccounts/token`, projected SA tokens, `impersonate`, `escalate`, `bind`, `*/<subresource>`, `aggregationRule`, `nodes/proxy`, CSR forgery, webhooks, static SA token Secrets | `automountServiceAccountToken: false`, RBAC `resourceNames`, literal `pods/*`, namespace-scoped `RoleBinding → ClusterRole` |
| **Cloud breakout** | AWS IRSA, GCP & Azure Workload Identity, wildcard OIDC & `Principal: "*"` trusts, `sts:AssumeRole` chains, 21+ AWS/GCP/Azure IAM privilege-escalation vectors | Explicit unconditional `Deny` > `Allow`, conditional IAM statements (verified 0 FP on the official 16-statement AWS ALB Controller IRSA policy) |

## How it uses Relate

- **Mode:** `single file` (portable `.rl` store via `@relate/relate` native Rust C ABI in the CLI, SDK & MCP server) + `in memory` (via `@relate/relate-wasm` inside a Web Worker in the browser workbench).
- **Why this mode:**
  - **Single-file `.rl` stores** pack a complete cluster attack graph into one **56–128 KB** file (scaling linearly at **~1.90 KB/node**, fitting **10,269 nodes** into **19.1 MB**). Teams can commit `.rl` stores to git, archive them in CI, query them directly with Neo4j's standalone `relate` CLI, or mount them behind AI coding agents over MCP — without operating a database server.
  - **Browser WASM (`@relate/relate-wasm`)** runs the exact same attack compiler and Cypher 25 shortest-path queries locally in a browser tab within **1.37×** of native Rust speed at 4,903 nodes (**7.1 ms**), so security teams can inspect sensitive `kubectl`, Terraform `.tf`, or AWS IAM exports with zero data ever leaving their machine.
- **What the graph models:**
  - **Vertices (`:Asset` + domain label + `:TierZero` / `:AttackEntry`):** `EntryPoint`, `Workload`, `Principal`, `Role` (scoped per binding), `Secret`, `Node`, `CloudRole`, and canonical `:TierZero` crown jewels (`cluster-admin`, `node-root`, `cloud-admin`, `cluster-secrets`).
  - **Edges (`:ATTACK`):** Directed, provenance-tracked escalation steps carrying `kind`, `mitreId`, `severity`, `cutId`, `remediationPatch`, `sourceFile`, and `sourceLine`.
  - **Built specifically for Relate 1.5.0 internals:**
    1. **String-blob `UNWIND split()` ingestion** cuts C ABI crossings by **66×** (`167k → 3` on 4,903 nodes), paired with a zero-AST fast-path K8s YAML parser (**18×–27× faster** parsing at scale).
    2. **Reverse-anchored `shortestPath((tz:TierZero)<-[:ATTACK*1..12]-(entry))`** avoids Relate's `CartesianProduct` planner bottleneck (**5.1× faster**; **9.0 ms** median at **10,269 nodes**).
    3. **Endpoint-anchored 4-connection parallel MVCC rollbacks** (`begin() → DELETE → queryAsync(shortestPath) → rollback()`) + **Witness-Guided Safe-CELF** prove each fix's true path reduction and reveal surviving fallback detours with **zero disk writes** (**>50,000× faster** than inline-filtered QPP on Datadog KubeHound's dense cyclic graph).
    4. **Native `FULLTEXT INDEX` search** powers instant asset discovery across the cluster graph.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/architecture-dark.png">
  <img src="docs/assets/architecture-light.png" alt="One Rust graph engine. Zero servers to run." width="100%">
</picture>

<details>
<summary>Inspect the Relate Cypher 25 reverse-anchored BFS &amp; MVCC rollback query</summary>

```cypher
-- Executed across 4 parallel Relate MVCC transactions (begin() ... queryAsync() ... rollback())
-- Read-only .rl stores hydrate a lazy slim :memory: shadow so disk files are never modified.

-- 1. Endpoint-anchored edge severing (uses asset_id_idx; 15x-23x faster than global scan)
UNWIND $fromIds AS fid
MATCH (a:Asset {id: fid})-[r:ATTACK]->()
WHERE r.cutId IN $cutIds
DELETE r;

-- 2. Reverse-anchored O(V+E) shortestPath BFS (no CartesianProduct)
MATCH (tz:TierZero)
WHERE EXISTS { ()-[:ATTACK]->(tz) }
MATCH p = shortestPath((tz)<-[:ATTACK*1..12]-(entry:Asset {isEntryPoint: true}))
WHERE entry.id <> tz.id
RETURN
  count(p) AS remainingPaths,
  count(DISTINCT CASE WHEN entry.id <> 'entry:internet' THEN entry.id ELSE NULL END) AS remainingEntries,
  sum(CASE WHEN entry.id = 'entry:internet' OR entry.internetExposed = true THEN 1 ELSE 0 END) AS remainingToxic;

-- 3. rollback() restores every edge instantaneously in memory (0 disk writes)
```

</details>

## Setup and run

Requires **Node.js 20+** and **npm**. No Docker, no Neo4j server, no Rust toolchain, and no API keys (`@relate/relate` installs prebuilt binaries automatically).

```bash
git clone https://github.com/iancuuandrei/kubecut.git
cd kubecut
npm install
npm run build
```

### Try it in 60 seconds

```bash
# 1. Executive risk grade & top choke points on a committed single-file .rl store (<10 ms)
node packages/cli/dist/index.js summary stores/acme-prod-eks.rl

# 2. Prove why Cut #1 wins, see surviving fallback detours, & emit a safe DRY_RUN=1 bash fix script
node packages/cli/dist/index.js explain stores/acme-prod-eks.rl crb:release-deployer-rbac-binding
node packages/cli/dist/index.js fix stores/acme-prod-eks.rl --out fix-plan.sh

# 3. Gate a PR that sneaks in a 7-hop pods/exec escalation chain (exits non-zero on regression)
node packages/cli/dist/index.js diff examples/pr-diff/base.yaml examples/pr-diff/head-risky-pr.yaml --fail-on-new

# 4. Launch the interactive zero-upload Browser WASM Workbench (drag-and-drop YAML/JSON)
npm run dev:web
```

### Live demo

**[iancuuandrei.github.io/kubecut](https://iancuuandrei.github.io/kubecut/)** runs the whole workbench in your browser: Relate compiled to WebAssembly, no server, no upload. Press **Guided demo** (or open [`?demo=1`](https://iancuuandrei.github.io/kubecut/?demo=1)) for a one-minute walk: a 7-step takeover path, the obvious fix that changes nothing because the attacker takes a detour, the 4-change plan that takes exposure from 71.4% to 0%, the PR check and the Cypher behind it. Add `?theme=light` for the light theme.

The site is built and published by [`.github/workflows/deploy-pages.yml`](.github/workflows/deploy-pages.yml) on every push to `main` that touches `packages/core` or `packages/web`. To enable it once: *Settings > Pages > Build and deployment > Source: GitHub Actions*. To build the same static site locally: `npm run build:core && npm run build:web`, then serve `packages/web/dist/` from any static file server.

Or query the committed `.rl` store directly with Neo4j's standalone `relate` CLI:

```bash
relate -d stores/acme-prod-eks.rl "
MATCH (tz:TierZero)
MATCH p = shortestPath((tz)<-[:ATTACK*1..12]-(net:Asset {id: 'entry:internet'}))
RETURN tz.name AS target, length(p) AS hops, [n IN reverse(nodes(p)) | n.name] AS chain
"
```

### Four zero-server surfaces

| Surface | Entry command | Built for |
|---|---|---|
| **CLI & CI Gate** | `kubecut scan \| summary \| audit \| explain \| fix \| diff` | Piping `helm template` via stdin (`-`), SARIF 2.1.0 `codeFlows`, exit code `2` policy gates (`--fail-on-toxic`), bash-safe `DRY_RUN=1` remediation scripts |
| **Browser WASM** | `npm run dev:web` or the [live demo](https://iancuuandrei.github.io/kubecut/) | Guided demo, drag-and-drop multi-file analysis, click-to-cut with undo and live detour detection, fix plan with script export, PR check, Cypher console, dark and light themes |
| **11-Tool MCP Server** | `kubecut mcp [store.rl]` / `kubecut init-mcp` | Claude Code, Cursor, Codex, Antigravity — works over a `.rl` store *or* statelessly on inline YAML (`audit_inline_yaml`, `check_manifest_diff`). See [AGENTS.md](AGENTS.md) |
| **TypeScript SDK** | `import { auditManifests } from '@kubecut/core'` | 3-line programmatic embedding in internal security platforms and admission webhooks |

## Benchmarks

Every chart below is generated directly from reproducible offline runs — no API keys, no synthetic cherry-picking. To keep enterprise comparisons fair, all 4 external scanners run with their native security-only configs (operational hygiene checks stripped), KubeCut is timed with full Node CLI cold-start, and Cloud IAM rules are excluded from K8s-only accuracy scores.

### 1. Apples-to-apples head-to-head vs 4 real enterprise scanners

Run `npm run benchmark:enterprise` to reproduce against pinned prebuilt binaries of **Aqua Security Trivy `v0.77.0`**, **CNCF Kubescape `v4.0.21`**, **Red Hat KubeLinter `v0.8.3`**, and **Fairwinds Polaris `v10.2.7`** ([`enterprise-head-to-head.json`](benchmarks/results/enterprise-head-to-head.json)):

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/benchmark-enterprise-dark.png">
  <img src="docs/assets/benchmark-enterprise-light.png" alt="Apples-to-apples head-to-head vs 4 real enterprise scanners: Pareto frontier, 97.1% across 206 standard K8s files (1 FP), 97x faster than Trivy, 56x faster than Kubescape, and 2x faster than Polaris on 5,479 manifests cold CLI" width="100%">
</picture>

### 2. Eight external ground-truth corpora & counterfactual MVCC traps

Run `npm run benchmark:full` to evaluate **425 real upstream artifacts across 45 pinned repositories** (MIT / Apache-2.0 / BSD-3-Clause in [`SOURCES.json`](benchmarks/corpora/SOURCES.json)) in ~8 seconds ([`latest.json`](benchmarks/results/latest.json)):

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/benchmark-comparison-dark.png">
  <img src="docs/assets/benchmark-comparison-light.png" alt="346 of 359 ground-truth tests right with only 2 false alarms across 8 external corpora, 0.0% MVCC choke-point error, and -34 cross-app paths on the 35-system CNCF Mega-Cluster" width="100%">
</picture>

### 3. Linear scaling to 10,269 nodes & 35 real CNCF production systems

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/benchmark-scaling-dark.png">
  <img src="docs/assets/benchmark-scaling-light.png" alt="Linear scaling to 10,269 nodes in 9.0 ms p50 in a single 19.1 MB .rl file, Browser WASM within 1.37x at 4,903 nodes, plus 35 real CNCF systems and Salesforce Cloudsplaining 78-role AWS JSON" width="100%">
</picture>

→ See **[docs/benchmarks.md](docs/benchmarks.md)** for complete tables across all 12 suites, enterprise capability matrix vs **Datadog KubeHound / BloodHound / Wiz**, honest syntax-vs-exploitability boundary notes, and all 35 CNCF system audits.

## Where the data lives

All persistent Relate stores are committed directly in [`stores/`](stores/) alongside their source YAML in [`examples/`](examples/), pinned upstream corpora live in [`benchmarks/corpora/`](benchmarks/corpora/), and raw reproducible measurements live in [`benchmarks/results/`](benchmarks/results/):

| Relate Store (`.rl`) | Size | Graph | Scenario & Source |
|---|---:|---|---|
| [`stores/acme-prod-eks.rl`](stores/acme-prod-eks.rl) | 128 KB | 33 nodes · 43 edges · 17 paths (7 toxic) | Production AWS EKS + IRSA cluster with fallback bypasses & hardened control ([YAML](examples/acme-prod-eks.yaml)) |
| [`stores/k8s-goat-badpods.rl`](stores/k8s-goat-badpods.rl) | 108 KB | 24 nodes · 30 edges · 10 paths (2 toxic) | Kubernetes Goat & BadPods escapes, CSR forgery, impersonation, aggregated ClusterRoles ([YAML](examples/k8s-goat-badpods.yaml)) |
| [`stores/helm-gitops-stack.rl`](stores/helm-gitops-stack.rl) | 96 KB | 20 nodes · 24 edges · 9 paths (4 toxic) | ArgoCD, Prometheus `nodes/proxy`, Ingress-NGINX, `system:authenticated` & wildcard OIDC ([YAML](examples/helm-gitops-stack.yaml)) |

Regenerate all stores, benchmarks, and visuals locally at any time:

```bash
npm run generate:stores && npm run benchmark:full && npm run generate:visuals
```

## Documentation

- [Getting started](docs/getting-started.md) — live `kubectl` snapshots, stdin Helm pipes, AWS IAM exports, `summary`/`explain`/`fix`, TypeScript SDK
- [Architecture](docs/architecture.md) — graph schema, Relate 1.5.0 reverse-anchored BFS & string-blob C ABI engineering, Witness-Guided Safe-CELF theorems
- [Benchmarks & enterprise comparison](docs/benchmarks.md) — full 4-enterprise head-to-head + 12-suite tables & KubeHound/BloodHound/Wiz matrix
- [MCP server & CI integration](docs/mcp-and-agents.md) — all 11 MCP tools, stateless vs `.rl` mode, `init-mcp`, GitHub SARIF `codeFlows`
- [Attack primitives catalog](docs/attack-primitives.md) · [Coding agent guide (`AGENTS.md`)](AGENTS.md) · [Testing](TESTING.md) · [Security](SECURITY.md) · [Contributing](CONTRIBUTING.md)

## License

[MIT](LICENSE)
