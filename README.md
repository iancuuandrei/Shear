<div align="center">

# Shear

**Verified attack-path analysis and minimum-cost repair for Kubernetes and cloud identity, computed locally on an embedded Relate graph.**

[Try it in your browser](https://iancuuandrei.github.io/Shear/) · [Guided demo](https://iancuuandrei.github.io/Shear/?demo=1) · [Run it in 2 minutes](#run-it-in-2-minutes) · [Benchmarks](docs/benchmarks.md) · [How it uses Relate](#how-it-uses-relate)

</div>

Security findings in infrastructure are rarely single misconfigurations. A public pod that can exec into a CI pod, whose service account can edit RBAC, which can grant cluster-admin: each link looks harmless in its own file. Shear compiles Kubernetes, cloud IAM, identity providers, CI/CD and mesh policy into one attack graph, finds every route to your crown jewels, and computes the smallest set of changes that closes them.

Every remediation comes with a certificate that an independent verifier can replay.

Three things set it apart:

- **Mathematically verified.** The graph algorithms behind every answer — dominators, min-cut, certified optimal cuts, security margins, remediation sequencing — agree with independently written reference implementations on 11,471 generated instances, including every one of the 4,096 four-vertex digraphs. The minimum-cost RBAC repair matches exhaustive enumeration of 228,220 edit subsets, and its authorization decisions match a real Kubernetes API server on 1,608 checks.
- **Precise.** On 253 distinct third-party Kubernetes manifests, Shear has the highest precision of the nine configurations compared (98.3%, 3 false positives). Its accuracy matches Trivy's security profile (TOST-equivalent within ±5 points), and it is significantly ahead of Kubescape (+15.0 pp after multiple-comparison correction).
- **Embedded and local-first.** The whole analysis runs on Relate by Neo4j, as a single portable `.rl` file natively or as WebAssembly in a browser tab. There is no server, no API key and no upload. Native and browser runtimes return identical results: 160/160 random-graph result sets and 22/22 applicable product-tier checks.

<img src="docs/assets/deck/09-try.png" alt="Try it now, nothing to install: the live site audits a sample cluster in the browser, and npx -y shear-cli summary prints the same verdict in a terminal." width="100%">

---

## Run it in 2 minutes

No build, no database server, no API keys. Node.js 20+ is all you need.

**In the browser:** open **[iancuuandrei.github.io/Shear](https://iancuuandrei.github.io/Shear/)**. Relate runs as WebAssembly in the tab, audits a sample cluster in under a second, and accepts your own Kubernetes, Terraform or IAM files. Nothing leaves the tab.

**In a terminal**, against a Relate store committed in this repository:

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

## Use case

Cloud breaches are chains of small permissions. A public pod can exec into a CI pod, the CI service account is bound to a role that can edit RBAC, and that role grants cluster-admin. Each link looks harmless in its own file. Shear reports the chains, not the individual findings.

Here is one of the 17 chains in the committed sample cluster:

<img src="docs/assets/deck/03-path.png" alt="7 steps from the internet to full control of the cluster: Internet, edge-gateway, edge-gateway-sa, pod-diagnostics-exec, release-deployer, release-deployer-sa, release-rbac-operator, cluster-admin." width="100%">

Most teams fix the first thing they see: stop mounting the service-account token on the internet-facing pod. Shear shows that this closes nothing. Every path survives through a legacy token Secret, and 5 detours appear:

<img src="docs/assets/deck/05-obvious-fix.png" alt="The obvious fix closes nothing: with the token mount switched off, the attacker takes a detour through an old key. Still 17 routes." width="100%">

The real fix is 4 changes, three of them nowhere near the internet:

<img src="docs/assets/deck/06-four-changes.png" alt="Shear finds the 4 changes that close every route, each with its file and line. Exposure goes from 71.4% to 0%." width="100%">

---

## Key capabilities

| Capability | What it does |
|---|---|
| **Attack-path compilation** | Kubernetes RBAC and workloads, AWS/GCP/Azure IAM and Terraform, Okta and Entra ID with AWS SCPs, permission boundaries and GCP deny policies, GitHub Actions and GitOps, Istio and Cilium. Everything goes into one graph with 112 attack techniques across 13 layers. |
| **Minimum-cost remediation** | Graph cuts that close every route. A certifying optimiser proves optimality or reports infeasibility and the best achievable residual. |
| **Protected RBAC repair** | Owners declare the operations that must keep working; Shear finds the cheapest edit set that removes the unwanted access while preserving them, and emits a [replayable receipt](docs/repair-review.md). |
| **Certificates** | Remediation and security certificates bind the input bytes and the claimed result. Independent verifiers re-check them and reject tampered graphs, dropped cuts and understated costs. |
| **Explicit uncertainty** | When evidence is missing (unobserved traffic, unattested source inventory), Shear answers `UNVERIFIED` instead of guessing. It never counts an abstention as a pass. |
| **PR gate and history** | `diff --fail-on-new` blocks a change that opens a new path. `bisect` finds the commit that introduced an exposure. |
| **Agent-native** | A 32-tool MCP server for Claude Code, Codex and Cursor. |

<details>
<summary><b>Protected RBAC repair, end to end</b></summary>

A release bot can read and update both ConfigMaps and Services. The team wants to remove only ConfigMap updates. Dropping the whole verb also loses Service updates, and dropping the resource loses reads. [Splitting one rule](examples/rbac-split/access.yaml) preserves the three permissions in the [contract](examples/rbac-split/contract.json).

```sh
npm ci && npm run build
node packages/cli/dist/index.js rbac-review examples/rbac-split/access.yaml examples/rbac-split/contract.json --out review.json --patched-out candidate.yaml
node packages/cli/dist/index.js verify-rbac-review examples/rbac-split/access.yaml examples/rbac-split/contract.json review.json candidate.yaml --require-optimal
node packages/cli/dist/index.js compare-rbac-change examples/rbac-split/access.yaml examples/rbac-split/contract.json candidate.yaml
```

The receipt binds the input bytes and the eligible edit set, and verification replays it. `npm run offline --workspace=@shear/web` builds a single-file browser reviewer (`packages/web/dist/Shear-repair.html`) that runs without Node, network or cluster. See [the review guide](docs/repair-review.md).

</details>

---

## Verified benchmark highlights

<img src="docs/assets/deck/10-proof.png" alt="Verified, not asserted: 11,471 graph results matching independent oracles; 98.3% precision on 253 third-party Kubernetes files with 3 false alarms against 17 for Trivy and 4 for Kubescape; 1,608 RBAC decisions identical to a real Kubernetes API server; 160/160 identical native and WebAssembly result sets." width="100%">

All figures are recomputed from preserved case-level observations by an independent scorer. Every number below is bound to its source artifact by an automated test ([`headline-claims.json`](benchmarks/results/complete-audit/headline-claims.json)). The full methodology, sensitivity analyses and limitations are in **[docs/benchmarks.md](docs/benchmarks.md)**.

### Classification on third-party Kubernetes manifests

**Corpus:** 253 distinct manifests from four public test suites (BishopFox BadPods, Checkov, Trivy, Kubescape regolibrary). Every tool received identical opaque bytes. Scanner versions: Trivy v0.77.0, Kubescape v4.0.21, KubeLinter v0.8.3, Polaris v10.2.7, each in default and security-focused configurations.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/benchmarks/precision-recall-dark.svg">
  <img src="docs/assets/benchmarks/precision-recall-light.svg" alt="Precision versus recall for Shear and eight scanner configurations on 253 external manifests" width="100%">
</picture>

| | Shear | Trivy (security) | Polaris (security) | Kubescape (security) |
|---|---:|---:|---:|---:|
| Precision | **98.3%** | 91.6% | 95.5% | 97.3% |
| Recall | 86.4% | **93.5%** | 84.4% | 77.7% |
| Accuracy | **88.1%** | **88.1%** | 84.2% | 73.1% |
| MCC | **0.718** | 0.638 | 0.616 | 0.558 |
| False positives | **3** | 17 | 8 | 4 |

- **Against Trivy's security profile:** accuracy is practically equivalent (TOST, ±5 pp). The two tools trade errors: Shear raises fewer false alarms, Trivy misses fewer positives.
- **Against Kubescape and default-configured scanners:** the advantage is statistically supported after Holm correction.
- **Robustness:** the result holds on the full 257-row record and under spec-family deduplication. Equivalence is not established when BadPods is removed or the disputed single-rule labels are flipped ([sensitivity analysis](docs/benchmarks.md#i-sensitivity-analyses)).

### Mathematical correctness

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/benchmarks/math-validation-dark.svg">
  <img src="docs/assets/benchmarks/math-validation-light.svg" alt="Instances validated against independent mathematical oracles per property" width="100%">
</picture>

| Result | Evidence |
|---|---|
| 11,471 generated instances agree with independent oracles across reachability, dominators, min-cut, optimal cuts, certificates, margins and sequencing | [Mathematical correctness](docs/MATHEMATICAL_CORRECTNESS.md) |
| Dominator trees match on all 4,096 labelled four-vertex digraphs | Exhaustive enumeration |
| A latent bridge-certification defect, found by this validation, has been fixed and re-validated on 8,251 generic graphs | [DEF-DOM-01](docs/DEF-DOM-01.md) |
| 264 repair contracts match exhaustive enumeration of 228,220 edit subsets | [Choice oracle](docs/repair-choices-benchmark.md) |
| 1,608 authorization decisions match an isolated Kubernetes v1.32.0 API server | [Kubernetes comparison](docs/rbac-kubernetes-oracle.md) |
| On 12 traffic-aware topologies where complete remediation is infeasible without disruption, Shear detects the infeasibility and reaches the best achievable residual with minimum cuts in every case | [Root causes §4](docs/BENCHMARK_ROOT_CAUSES.md#4-f7b-zero-downtime-remediation) |

### Explicit uncertainty

On the Cyclonus NetworkPolicy truth table, Shear decided 163/243 cells, all correctly, for 67.1% coverage. It marked the rest `UNVERIFIED` because the test supplied too little observed traffic to certify a disruption-free rollout. Supplying policy-consistent observations raises coverage to 90.5% with no wrong decisions ([conformance](docs/conformance.md)).

---

## How it uses Relate

Attack paths are a graph problem, and Relate makes the graph an artifact: cheap to build on every commit, small enough to commit to git, and private enough to run in a browser tab.

- **Mode:** **single file** (`.rl`, via `@relate/relate@1.5.0`) for the CLI, CI, the watch daemon and the MCP server, **plus in memory** (`@relate/relate-wasm@1.5.0` in a Web Worker) for the browser.
- **Why this mode:**
  - **A cluster's attack graph becomes an artifact.** One `.rl` file can be committed next to the manifests, passed between CI jobs, attached to a pull request or handed to a coding agent over MCP. The [five stores in this repository](#where-the-data-lives) are exactly that.
  - **Private configuration never leaves the machine.** In the browser the same engine and the same Cypher queries run in memory inside the tab.
- **What the graph models:** assets and attack techniques, the remediations that cut them, a separate software supply-chain plane and commit history, as detailed below.

<img src="docs/assets/deck/07-relate.png" alt="All of it runs on one Relate file: one Cypher query finds all 17 paths, each fix is tested in a transaction and rolled back, and the same file runs in a terminal, in CI, in a coding agent over MCP and in a browser tab." width="100%">

| Relate feature | What Shear does with it |
|---|---|
| Single-file stores (`@relate/relate@1.5.0`) | A cluster's attack graph is a 108–468 KB `.rl` file, committed next to the manifests, passed between CI jobs or handed to an agent |
| WebAssembly (`@relate/relate-wasm@1.5.0`) | The same analysis in a browser Web Worker, with nothing installed and nothing uploaded |
| Cypher 25 `ANY SHORTEST` quantified paths | Shortest route from every entry point to every crown jewel, anchored on `:TierZero` so the planner never builds a Cartesian product |
| Transactions with rollback | Every candidate fix is applied, measured and rolled back before it is proposed |
| Full-text index | `search_assets` finds any workload, role or identity by name |

**The graph model:**

- **Assets:** `:Asset` nodes with domain labels (`:EntryPoint`, `:Workload`, `:Principal`, `:Role`, `:Secret`, `:Node`, `:CloudRole`, `:DataAsset`, …) and up to five `:TierZero` crown jewels. One `:ATTACK` relationship type carries the technique, its MITRE ID, and the source file and line.
- **Remediations:** `:CutSpec` nodes, so one cut can close many paths.
- **Supply chain:** a separate plane (`:Image`, `:Package`, `:CVE`, `:CodeSymbol`) for call-graph CVE reachability.
- **History:** `:Commit` nodes and retired `:ATTACK_HIST` edges.

<details>
<summary>Architecture diagram and core Cypher</summary>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/architecture-dark.png">
  <img src="docs/assets/architecture-light.png" alt="Shear architecture on Relate 1.5.0" width="100%">
</picture>

```cypher
MATCH (tz:TierZero)
WHERE EXISTS { ()-[:ATTACK]->(tz) }
MATCH p = ANY SHORTEST (tz)<-[:ATTACK]-{1,14}(entry:Asset {isEntryPoint: true})
WHERE entry.id <> tz.id
RETURN entry.id, tz.id, length(p) AS hops
```

See [docs/architecture.md](docs/architecture.md) for the dual-plane schema, bitemporal history and federation.

</details>

## Mathematical foundations

| Component | Method | Validation |
|---|---|---|
| Reachability | Cypher 25 quantified shortest paths on Relate; unbounded reachability certificates | Equal to BFS on every tested graph |
| Choke points and bridges | Lengauer–Tarjan dominators and edge-split post-dominators | Exhaustive at n = 4; per-pair bridge oracle |
| Minimum cut | Weighted and multi-terminal Dinic; exhaustive and certifying optimisers | Edmonds–Karp and subset enumeration, including infeasible instances |
| Security margin M* | Minimum number of latent guards whose failure opens a path | Exhaustive guard enumeration |
| Remediation order | Anytime risk-integral sequencing (Held–Karp exact; Smith rule for large plans) | All m! orders |
| Certificates | Byte-bound remediation and security certificates | Rejection of four forgery classes |
| Protected repair | Minimum-cost edit selection under preservation contracts | Exhaustive enumeration and a real Kubernetes API server |

Details and scope are in [MATHEMATICAL_CORRECTNESS.md](docs/MATHEMATICAL_CORRECTNESS.md).

## Native and browser execution

The CLI, CI jobs, the watch daemon and the MCP server use native Relate on a file. The web app runs Relate WebAssembly in a Web Worker. On identical graphs, the two runtimes return identical result sets (160/160 random-graph checks, 22/22 applicable product-tier checks). Warm browser queries on small graphs run at native speed; WASM start-up is slower ([performance](docs/PERFORMANCE_VALIDATION.md)).

---

## Setup and run

Requires **Node.js 20+**. No Docker, no database server, no API keys.

### From your coding agent

```bash
claude mcp add --scope user shear -- npx -y shear-cli mcp   # Claude Code (Windows: ... -- cmd /c npx -y shear-cli mcp)
codex mcp add shear -- npx -y shear-cli mcp                 # Codex
```

For Cursor, add `"shear": { "command": "npx", "args": ["-y", "shear-cli", "mcp"] }` under `mcpServers` in `~/.cursor/mcp.json`. Put a store after `mcp` (`mcp cluster.rl`) to unlock the tools that work on a saved cluster.

| Ask your agent | Tool it calls |
|---|---|
| Is this manifest safe to commit? | `audit_inline_yaml` |
| Does this PR open a new path to cluster-admin? | `check_manifest_diff` |
| Does this change meet our access requirements? | `compare_rbac_change` |
| Which edits must appear in every minimum-cost repair? | `rbac_review` |
| What could an attacker reach from this pod? | `blast_radius` |
| There is no patch for this CVE yet. What can we change? | `simulate_zero_day_virtual_patch` |

Full tool list: [AGENTS.md](AGENTS.md) · [llms.txt](https://iancuuandrei.github.io/Shear/llms.txt).

### On your own cluster

```bash
npx -y shear-cli scan ./k8s --out cluster.rl --audit                                  # files, folders or stdin
helm template app ./chart | npx -y shear-cli scan - --audit --format sarif --fail-on-toxic
npx -y shear-cli summary cluster.rl --format json                                     # grade, exposure, top fixes
npx -y shear-cli diff base.yaml head.yaml --fail-on-new                               # gate every pull request
```

**Exit codes:** `0` pass, `1` error or a new path (`--fail-on-new`), `2` policy gate breached.

### From source

```bash
npm ci && npm run build   # @shear/core, @shear/cli and the web app
npm test                  # Vitest suites across core and CLI
npm run dev:web           # the browser app on localhost
```

## Where the data lives

Five persistent Relate stores are committed in [`stores/`](stores/). Open any of them with `npx -y shear-cli summary`, `explain`, `fix` or `cypher`, or point the MCP server at one.

| Store | Size | What is inside |
|---|---:|---|
| [`stores/acme-prod-eks.rl`](stores/acme-prod-eks.rl) | 156 KB | A production-shaped EKS cluster with AWS IRSA, a hidden fallback detour and a hardened control ([source YAML](examples/acme-prod-eks.yaml)) |
| [`stores/k8s-goat-badpods.rl`](stores/k8s-goat-badpods.rl) | 128 KB | Kubernetes Goat and BadPods: container escapes, CSR forgery, aggregated roles ([source YAML](examples/k8s-goat-badpods.yaml)) |
| [`stores/helm-gitops-stack.rl`](stores/helm-gitops-stack.rl) | 108 KB | Argo CD, Prometheus `nodes/proxy`, Ingress-NGINX and wildcard OIDC ([source YAML](examples/helm-gitops-stack.yaml)) |
| [`stores/federation-1000-clusters.rl`](stores/federation-1000-clusters.rl) | 368 KB | A modelled 1,000-cluster federation across 25 regions, folded into one super-graph |
| [`stores/temporal-ingress-history.rl`](stores/temporal-ingress-history.rl) | 468 KB | 20 commits of history for `shear bisect` to find the one that opened a path |

Rebuild them with `npm run generate:stores`. Benchmark results live in [`benchmarks/results/`](benchmarks/results/) as JSON, and the browser app reads its numbers from them.

---

## Reproducibility

Every benchmark artifact, scorer and oracle is in the repository.

```bash
npm run test:benchmark    # scoring, statistics and mathematical property tests (incl. exhaustive enumeration)
npm run test:audit        # re-runs every investigation and checks each published number against its artifact
npm run benchmark:audit   # regenerates all evaluation artifacts from preserved observations
npm run verify:repairs    # protected-repair oracles, policy parity and browser checks
```

The evaluation methodology, dataset provenance and statistical procedures are documented in [docs/benchmarks.md](docs/benchmarks.md). The correction record from the evaluation review is in [COMPLETE_BENCHMARK_AUDIT.md](docs/COMPLETE_BENCHMARK_AUDIT.md). Original benchmark records are preserved byte-for-byte and verified by a test.

## Scope and limitations

- **Model-based results.** Results describe the supplied manifests and policies, so coverage depends on what you provide. Kinds Shear cannot model are reported, not silently ignored.
- **Who wrote the scenarios.** Shear's distinctive capabilities (cross-plane paths, guardrail intersection, call-graph reachability, traffic-aware planning, history bisection) are demonstrated on scenarios written by the project. No external labelled benchmark for these tasks exists yet, and no competitor attempts them.
- **Standalone RBAC files.** Unbound `Role`/`ClusterRole` documents produce no path, so Shear reports fewer findings on them than single-resource linters do.
- **Speed.** Compiled single-resource linters such as KubeLinter and Polaris are faster than the Shear CLI on per-file scans. Shear does more work per input, so cross-tool speed ratios are not reported.
- **Not tested here.** Live-cluster and live-cloud collectors are exercised with recorded fixtures in this repository; production behaviour depends on your environment.

## Repository

| Path | Contents |
|---|---|
| [`packages/core/`](packages/core/) | Engine: parsers, attack-graph compiler, Cypher 25 solvers, cut planners, verification kernel. Pure TypeScript, runs in Node and the browser |
| [`packages/cli/`](packages/cli/) | `shear` CLI, native Relate driver, collectors, watch daemon, MCP server |
| [`packages/web/`](packages/web/) | Browser app on Relate WebAssembly |
| [`stores/`](stores/) | Five committed Relate stores (sample EKS cluster, Kubernetes Goat + BadPods, Helm/GitOps stack, modelled 1,000-cluster federation, 20-commit history) |
| [`benchmarks/`](benchmarks/) | Pinned open-source corpora, independent scorers and oracles, and all results |
| [`docs/`](docs/) | [Getting started](docs/getting-started.md) · [Architecture](docs/architecture.md) · [Benchmarks](docs/benchmarks.md) · [Conformance](docs/conformance.md) · [MCP and CI](docs/mcp-and-agents.md) · [Attack techniques](docs/attack-primitives.md) |

## Contributing and license

Contributions are welcome; see [CONTRIBUTING.md](CONTRIBUTING.md), [TESTING.md](TESTING.md) and [SECURITY.md](SECURITY.md). Licensed under [MIT](LICENSE).
