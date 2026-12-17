<div align="center">

<img src="docs/assets/deck/01-cover.png" alt="Shear: every path to takeover, closed with the fewest changes. iancuuandrei.github.io/Shear and npx -y shear-cli mcp. Built on Relate by Neo4j." width="100%">

<br>

**[Try it in your browser](https://iancuuandrei.github.io/Shear/)** &ensp;·&ensp;
**[Guided demo](https://iancuuandrei.github.io/Shear/?demo=1)** &ensp;·&ensp;
**[Run it in 2 minutes](#run-it-in-2-minutes)** &ensp;·&ensp;
**[Use it from your agent](#use-it-from-your-coding-agent)** &ensp;·&ensp;
**[How it uses Relate](#how-it-uses-relate)**

</div>

# Shear

**Shear finds every path an attacker can take from the internet to full control of your Kubernetes cluster and cloud account, then hands you the fewest changes that close all of them. It runs on one Relate file, in your terminal, your browser, your CI and your coding agent.**

Your scanner tells you about 118 problems. An attacker needs one path. Shear shows you that path, and the 4 changes that end it.

<img src="docs/assets/deck/02-noise.png" alt="Scanners bury you in warnings: Trivy 2,681, Grype 10,745 on 45 real container images. Shear keeps the 1 an attacker can actually reach." width="100%">

---

## Run it in 2 minutes

No build, no database server, no API keys. Node.js 20+ is all you need.

<img src="docs/assets/deck/09-try.png" alt="Try it now, nothing to install: the live site audits a sample cluster in the browser, and npx -y shear-cli summary prints the same verdict in a terminal." width="100%">

**In the browser:** open **[iancuuandrei.github.io/Shear](https://iancuuandrei.github.io/Shear/)**. Relate runs as WebAssembly in the tab, audits a sample cluster in under a second, and lets you drop your own Kubernetes, Terraform or IAM files. Nothing is uploaded.

**In a terminal**, against the Relate store committed in this repo:

```bash
git clone https://github.com/iancuuandrei/Shear.git && cd Shear

# 1. The verdict: grade F, 17 paths to Tier Zero, 5 of 7 entry points compromised
npx -y shear-cli summary stores/acme-prod-eks.rl

# 2. The trap: the "obvious" fix closes 0 paths and reveals 5 hidden detours
npx -y shear-cli explain stores/acme-prod-eks.rl automount:edge/deployment/edge-gateway

# 3. The answer: 4 verified changes, with file and line, that take exposure from 71.4% to 0%
npx -y shear-cli fix stores/acme-prod-eks.rl --format markdown

# 4. The graph itself: query the .rl file with Cypher
npx -y shear-cli cypher stores/acme-prod-eks.rl "MATCH (tz:TierZero) MATCH p = ANY SHORTEST (tz)<-[:ATTACK]-{1,14}(e:Asset {isEntryPoint: true}) WHERE e.id <> tz.id RETURN e.name AS entry, tz.name AS target, length(p) AS hops ORDER BY hops LIMIT 10"

# 5. The gate: this pull request opens a new path to cluster-admin, so it exits 1
npx -y shear-cli diff examples/pr-diff/base.yaml examples/pr-diff/head-risky-pr.yaml --fail-on-new
```

---

## Use case

Cloud breaches are chains of small permissions. A public pod can exec into a CI pod. The CI service account is bound to a role that can edit RBAC. That role grants cluster-admin. Each link looks harmless in its own file. Together they hand over the cluster, and through IRSA, the AWS account.

Here is one of the 17 chains in the committed sample cluster, `stores/acme-prod-eks.rl`:

<img src="docs/assets/deck/03-path.png" alt="7 steps from the internet to full control of the cluster: Internet, edge-gateway, edge-gateway-sa, pod-diagnostics-exec, release-deployer, release-deployer-sa, release-rbac-operator, cluster-admin." width="100%">

Most teams fix the first thing they see: stop mounting the service-account token on the internet-facing pod. Shear proves that changes nothing. Every path survives through a legacy token Secret, and 5 detours appear:

<img src="docs/assets/deck/05-obvious-fix.png" alt="The obvious fix closes nothing: with the token mount switched off, the attacker takes a detour through an old key. Still 17 routes." width="100%">

The real fix is 4 changes, three of them nowhere near the internet:

<img src="docs/assets/deck/06-four-changes.png" alt="Shear finds the 4 changes that close every route, each with its file and line. Exposure goes from 71.4% to 0%." width="100%">

### What Shear does

<img src="docs/assets/deck/04-three-things.png" alt="Shear does three things: finds every path to takeover, gives you the fewest changes that close them, stops new paths before they merge." width="100%">

1. **Finds every path to takeover.** Kubernetes RBAC, workloads, secrets and nodes, plus AWS, GCP and Azure IAM, joined into one attack graph. Shear walks it from every entry point to five crown jewels: `cluster-admin`, `node-root`, `cloud-admin`, `cluster-secrets` and `cloud-data`.
2. **Gives you the fewest changes that close them all, with zero downtime.** A minimum cut over the graph, every step verified by replaying it inside a Relate transaction and rolling back. Detours are caught before you ship the fix, and with live traffic data Shear picks cuts that no real request depends on. Output is a dry-run script, YAML, SARIF or Markdown, each change pointing at its file and line.
3. **Stops new paths before they merge.** `shear diff --fail-on-new` fails the pull request that opens a new route to Tier Zero. The same check runs inside Claude Code, Cursor and Codex through 29 MCP tools, so an agent can ask "is this manifest safe to commit?" before it writes the commit.

<img src="docs/assets/deck/08-gate.png" alt="PR #412 adds pods/exec for quick debugging: shear diff blocks it with 2 new paths to cluster-admin, exposure 50% to 100%. A coding agent asks if the manifest is safe to commit and gets the same answer over MCP." width="100%">

### Who it is for

Platform and security engineers who run Kubernetes on a cloud provider, and the coding agents that now write their YAML and Terraform. Wiz and BloodHound Enterprise answer this question as SaaS products that need your infrastructure metadata. Trivy, Kubescape and KubeLinter run locally but check one file at a time. Shear does the graph locally, on one file you can commit.

---

## How it uses Relate

Attack paths are a graph problem. A breach is a walk across relationships between things that live in different files and different systems. Relate makes that graph cheap enough to build on every commit, small enough to commit to git, and private enough to run in a browser tab.

<img src="docs/assets/deck/07-relate.png" alt="All of it runs on one 156 KB Relate file: one Cypher query finds all 17 paths, each fix is tested in a transaction and rolled back, and the same file runs in a terminal, in CI, in a coding agent over MCP and in a browser tab." width="100%">

- **Mode:** **single file** (`.rl`, via `@relate/relate@1.5.0`) for the CLI, CI, the watch daemon and the MCP server, **plus in memory** (`@relate/relate-wasm@1.5.0` in a Web Worker) for the browser.
- **Why this mode:**
  - **A cluster's attack graph becomes an artifact.** One `.rl` file (108 to 156 KB per cluster) can be committed next to the manifests, passed between CI jobs, attached to a pull request, or handed to a coding agent over MCP. The [5 stores in this repo](#where-the-data-lives) are exactly that.
  - **Private config never leaves the machine.** In the browser the same engine and the same Cypher queries run in memory inside the tab, within 0.88x to 2.41x of native speed, with 0 result differences across 9 scale tiers.
- **What the graph models:**
  - **Assets** (`:Asset` with `:EntryPoint`, `:Workload`, `:Principal`, `:Role`, `:Secret`, `:Node`, `:CloudRole`, `:DataAsset` and more), up to five `:TierZero` crown jewels, joined by one `:ATTACK` relationship type that carries the technique, its MITRE ID and the source file and line. 112 attack techniques across 13 layers.
  - **Fixes** as `:CutSpec` nodes linked to the edges they remove, so one cut can close many paths at once.
  - **Software supply chain** on a separate plane (`:Image`, `:Package`, `:CVE`, `:CodeSymbol` joined by `:CALLS` and `:CALLS_VULN_API`), so 10,745 CVE matches never slow down path search.
  - **History** as `:Commit` nodes and retired `:ATTACK_HIST` edges, so Shear can bisect to the exact commit that opened a path.

### What Relate makes possible

| Relate feature | What Shear does with it |
|---|---|
| Cypher 25 `ANY SHORTEST` quantified paths | Shortest route from every entry point to every crown jewel in milliseconds, anchored on `:TierZero` so the planner never builds a Cartesian product |
| Transactions with rollback | Every proposed fix is tested for real: begin, delete the cut edges, re-run the path query, roll back. 0 disk writes, 2,133 checks per second at 250k nodes |
| One file per graph | Committed stores, CI artifacts, 1,000 federated clusters (10M assets) in a 368 KB file |
| WebAssembly build | The full audit in a browser tab with nothing installed and nothing uploaded |
| MCP | 29 tools that let a coding agent read the attack graph and gate its own changes |
| Full-text index | `search_assets` finds any workload, role or identity by name across the graph |

<details>
<summary>The full architecture and the core Cypher 25 queries</summary>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/architecture-dark.png">
  <img src="docs/assets/architecture-light.png" alt="Shear architecture on Relate 1.5.0: dual-plane graph, bitemporal history and hierarchical federation" width="100%">
</picture>

Every path to Tier Zero, reverse-anchored on the crown jewels:

```cypher
MATCH (tz:TierZero)
WHERE EXISTS { ()-[:ATTACK]->(tz) }
MATCH p = ANY SHORTEST (tz)<-[:ATTACK]-{1,14}(entry:Asset {isEntryPoint: true})
WHERE entry.id <> tz.id
RETURN entry.id, tz.id, length(p) AS hops
```

CVEs that are actually reachable: a vulnerable function, called from a route handler, in a workload that sits on a path to Tier Zero:

```cypher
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

Requires **Node.js 20+**. Nothing else: no Docker, no Neo4j server, no Rust toolchain, no API keys.

### Use it from your coding agent

Shear is on npm as [`shear-cli`](https://www.npmjs.com/package/shear-cli). One line connects its 29 MCP tools:

```bash
claude mcp add --scope user shear -- npx -y shear-cli mcp   # Claude Code (Windows: ... -- cmd /c npx -y shear-cli mcp)
codex mcp add shear -- npx -y shear-cli mcp                 # Codex
```

Cursor: add `"shear": { "command": "npx", "args": ["-y", "shear-cli", "mcp"] }` under `mcpServers` in `~/.cursor/mcp.json`. Put a store after `mcp` (`mcp cluster.rl`) to unlock the tools that work on a saved cluster.

Then ask in plain words:

| Ask your agent | Tool it calls |
|---|---|
| Is this manifest safe to commit? | `audit_inline_yaml` |
| Does this PR open a new path to cluster-admin? | `check_manifest_diff` |
| Give me the fewest changes that close every path. | `generate_remediation_plan` |
| What could an attacker reach from this pod? | `blast_radius` |
| There is no patch for this CVE yet. What can we change? | `simulate_zero_day_virtual_patch` |

Full tool list in [AGENTS.md](AGENTS.md) and [llms.txt](https://iancuuandrei.github.io/Shear/llms.txt).

### Use it on your own cluster

```bash
# Files, folders, Helm output or stdin; Kubernetes YAML, kubectl JSON, Terraform and IAM policies
npx -y shear-cli scan ./k8s --out cluster.rl --audit
helm template app ./chart | npx -y shear-cli scan - --audit --format sarif --fail-on-toxic

# Grade, exposure and top fixes as JSON for dashboards and scripts
npx -y shear-cli summary cluster.rl --format json

# Gate every pull request
npx -y shear-cli diff base.yaml head.yaml --fail-on-new
```

Exit codes: `0` pass, `1` error or a new path (`--fail-on-new`), `2` policy gate breached.

### Build from source

```bash
git clone https://github.com/iancuuandrei/Shear.git && cd Shear
npm ci && npm run build      # @shear/core, @shear/cli and the web app (Vite + WASM)
npm test                     # Vitest suites across core and CLI
npm run dev:web              # the browser app on localhost
```

Every CLI command is then available as `node packages/cli/dist/index.js <command>`. More recipes in [docs/getting-started.md](docs/getting-started.md).

---

## Where the data lives

Five persistent Relate stores are committed in [`stores/`](stores/). Open any of them with `npx -y shear-cli summary`, `explain`, `fix` or `cypher`, or point the MCP server at one.

| Store | Size | What is inside |
|---|---:|---|
| [`stores/acme-prod-eks.rl`](stores/acme-prod-eks.rl) | 156 KB | A production-shaped EKS cluster with AWS IRSA, a hidden fallback detour and a hardened control ([source YAML](examples/acme-prod-eks.yaml)) |
| [`stores/k8s-goat-badpods.rl`](stores/k8s-goat-badpods.rl) | 128 KB | Kubernetes Goat and BadPods: container escapes, CSR forgery, aggregated roles ([source YAML](examples/k8s-goat-badpods.yaml)) |
| [`stores/helm-gitops-stack.rl`](stores/helm-gitops-stack.rl) | 108 KB | Argo CD, Prometheus `nodes/proxy`, Ingress-NGINX and wildcard OIDC ([source YAML](examples/helm-gitops-stack.yaml)) |
| [`stores/federation-1000-clusters.rl`](stores/federation-1000-clusters.rl) | 368 KB | 1,000 clusters (10M assets) across 25 regions folded into one super-graph |
| [`stores/temporal-ingress-history.rl`](stores/temporal-ingress-history.rl) | 468 KB | 20 commits of history for `shear bisect` to find the one that opened a path |

Rebuild them with `npm run generate:stores`. Benchmark results live in [`benchmarks/results/`](benchmarks/results/) as JSON, and the browser app reads its numbers straight from them.

| Path | Contents |
|---|---|
| [`packages/core/`](packages/core/) | The engine: parsers, the attack-graph compiler, Cypher 25 solvers, the minimum-cut planner and the verification kernel. Pure TypeScript, runs in Node and the browser |
| [`packages/cli/`](packages/cli/) | The `shear` CLI, the native Relate driver, live collectors, the watch daemon and the 29-tool MCP server |
| [`packages/web/`](packages/web/) | The browser app on Relate WebAssembly |
| [`examples/`](examples/) | Source manifests, PR diff fixtures, recorded collector snapshots, read-only collector Terraform for AWS, GCP and Azure |
| [`benchmarks/`](benchmarks/) | 80 open-source corpora, 5 third-party conformance suites, 45 real container image SBOMs, and the results |
| [`docs/`](docs/) | [Getting started](docs/getting-started.md) · [Architecture](docs/architecture.md) · [Benchmarks](docs/benchmarks.md) · [MCP and CI](docs/mcp-and-agents.md) · [112 attack techniques](docs/attack-primitives.md) · [Conformance](docs/conformance.md) |

---

## The same graph also covers

Everything below feeds the same attack graph, so it shows up in the same paths, the same fixes and the same gate.

- **Identity and cloud guardrails.** Okta and Entra ID sign-in, conditional access and PIM, intersected with AWS SCPs, permission boundaries and GCP deny policies, so a path blocked by a guardrail is not reported. `shear collect`
- **Multi-cloud Terraform.** HCL2, plan and state for AWS, GCP and Azure, parsed in pure TypeScript. `shear scan infra.tf`
- **CI/CD and GitOps.** GitHub Actions, Argo CD, Flux and cloud OIDC trust policies, where a workflow can become a cloud admin. `audit_cicd_supply_chain`
- **Service mesh.** Istio and Cilium L7 policies, including access to the cloud metadata endpoint. `audit_mesh_l7_policies`
- **CVE reachability.** Models software supply chain and static call-graph reachability from image SBOMs and scanner outputs; Shear does not ship a standalone CVE database and consumes Trivy/Grype scan results. `shear callgraph-audit`
- **Unpatched zero-days.** Simulates topology-level virtual-patch cuts around unpatched CVEs (12/12 independently BFS-verified zero residual on authored scenarios; external scanners do not perform topology patching). `shear zero-day`
- **Traffic-aware remediation.** Integrates Hubble, Tetragon and Falco telemetry to avoid disrupting verified live traffic while reporting residual exposure separately from preserved RPS. `shear fix --zero-downtime`
- **Time.** Continuous drift watch into a history ledger, and `shear bisect` to attribute the commit that opened an attack path. `shear watch`, `shear bisect`
- **Scale.** Single-file Relate graphs and folded hierarchical federation summaries for large multi-cluster topologies. `shear federate`
- **Protected RBAC repair.** Generates a patched RBAC or Kustomize manifest that removes forbidden access while preserving declared required operations, with a replayable verification receipt. `shear rbac-repair`, [details](docs/protected-repair.md)

---

## Proof & Revised Benchmark Methodology

Following a full independent integrity audit and duplicate-input reconstruction, earlier overstated headline claims (such as `298/298` conformance, `97.1%` vs `89.3%` on 206 Kubernetes files, and hardcoded `0/12` scanner remediation scores) have been corrected and replaced with equivalent-condition, label-blind evaluations. See **[docs/benchmarks.md](docs/benchmarks.md)** for the complete revised methodology, results, and limitations.

- **Deduplicated external Kubernetes (`253` canonical unique manifests across BadPods, Checkov K8s, Trivy K8s, Kubescape Rego):** On identical opaque YAML inputs with zero Shear-only context wrapping, **Shear (`88.1%`) and security-configured Trivy (`88.1%`) tied in overall accuracy** (exact McNemar `p = 1.00`, 16 vs. 16 discordant pairs). Shear achieved higher precision (**`98.3%` vs. `91.6%`**), while Trivy achieved higher recall (**`93.5%` vs. `86.4%`**, driven by standalone unbound `Role`/`ClusterRole` manifests). Against out-of-the-box Trivy (`trivy-default-hc`, `79.8%` accuracy, `82.2%` precision), Shear reduced false positives substantially, though overall accuracy gaps narrowed and lost statistical significance once BadPods was excluded (`76.0%` vs. `72.0%`, `p = 0.522`). See **[docs/DEDUPLICATED_COMPARISON.md](docs/DEDUPLICATED_COMPARISON.md)** and **[docs/DUPLICATE_AUDIT.md](docs/DUPLICATE_AUDIT.md)**.
- **Multi-resource cluster attack paths (`S11`, `26` unscoped clusters, internal):** Shear scored **`100.0%`** (`MCC 1.000`) versus `trivy-default-hc` (`73.1%`), `trivy-security` (`61.5%`), `polaris-security` (`46.2%`), and `kubescape-security` / `kube-linter-security` (`42.3%`), with **`30/30`** Native/WASM parity.
- **Equivalent-work latency (`128` BadPods manifests, median of 3 rotating repeats):** Compiled Go single-resource linters **KubeLinter (`132.2 ms`)** and **Polaris (`238.5 ms`)** are faster than `shear-cli` (**`930.0 ms`**), while `shear-cli` is **5.0× faster than Trivy config (`4,636.6 ms`)** and **10.0× faster than Kubescape (`9,318.2 ms`)**.
- **Real SBOM corpus (`50` CycloneDX SBOMs):** Trivy (`50/50`, `2,845` image-CVEs, `188.9 ms` median) and Grype (`50/50`, `6,639` image-CVEs, `4,818.6 ms` median) perform standalone CVE database matching (`12.4%` mean Jaccard overlap); Shear ingests SBOM + scanner outputs (`11.36 ms` median) for reachability rather than competing as a standalone CVE database.
- **Strict Cyclonus NetworkPolicy conformance:** Under stricter evidence criteria that do not treat `UNVERIFIED` as allowed, **`163 of 243`** decisions were confirmed (`51/51` denies as `DISRUPTIVE`, `112/192` allows as `VERIFIED`, `0` false denials) and **`80 of 243`** were classified as `UNVERIFIED`.
- **Mathematical verification of remediation & graph analytics:** Independent brute-force $2^k$ verification of the `F7b` traffic-safe optimizer confirmed **`12/12` feasibility detection and `12/12` optimal partial solutions** (`50%` exposure reduction, `0` disrupted RPS) across the 12 originally infeasible scenarios (where dormant workloads lack telemetry, yielding `0/12` complete remediation), alongside **`12/12` complete `0%`-residual remediation** on 12 matched feasible synthetic controls. Independent brute-force BFS verification confirmed **`16/16` per-pair zero-detour bridges** (`12/16` vs. original `F7c` fixture expectations) and **`16/16` exact security margins**, plus fresh **`9/9` BFS, `9/9` Cut, and `4/4` applicable SBOM CVE Native/WASM parity** (`S22d`).

All detailed reports, raw CSV/JSON tables, and known limitations are published in:
- **[Benchmarks overview & methodology](docs/benchmarks.md)**
- **[Deduplicated Shear vs. Trivy sensitivity comparison](docs/DEDUPLICATED_COMPARISON.md)**
- **[Duplicate-input & hash-salting audit](docs/DUPLICATE_AUDIT.md)**
- **[Full 6-tool reconstructed comparison](docs/BENCHMARK_COMPARISON.md)**
- **[Integrity audit](docs/BENCHMARK_AUDIT.md)** · **[Unsupported historical claims](docs/BENCHMARK_UNSUPPORTED_CLAIMS.md)** · **[Limitations](docs/BENCHMARK_LIMITATIONS.md)** · **[Independent scoring methodology](docs/BENCHMARK_METHODOLOGY.md)**

---

## License

[MIT](LICENSE) · [TESTING.md](TESTING.md) · [SECURITY.md](SECURITY.md) · [CONTRIBUTING.md](CONTRIBUTING.md)
