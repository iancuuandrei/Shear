# AGENTS.md — KubeCut Coding-Agent & Automation Guide

KubeCut is a zero-server Kubernetes & Cloud IAM attack-path graph and minimal-cut remediation engine powered by **Relate by Neo4j** (`@relate/relate` native C ABI + `@relate/relate-wasm` browser WebAssembly). Everything runs 100% locally with zero API keys and zero database servers.

## Fast Verification Commands

```bash
npm run build            # Build @kubecut/core, @kubecut/cli, and @kubecut/web (Vite + WASM)
npm test                 # Run Vitest unit & contract tests
npm run benchmark            # Fast 30-scenario accuracy + 587-node scale check
npm run benchmark:full       # Full 12-suite external & production benchmark -> benchmarks/results/latest.json
npm run benchmark:enterprise # Head-to-head vs Aqua Trivy, CNCF Kubescape, Red Hat KubeLinter, Fairwinds Polaris
npm run generate:stores      # Rebuild stores/*.rl and examples/
npm run generate:visuals     # Rebuild 12 dark/light 2x Retina PNG charts in docs/assets/
```

## Production CLI Patterns (Pipe-Friendly & CI-Safe)

- **Zero-disk live cluster or Helm audit over stdin:**
  ```bash
  helm template app ./chart | node packages/cli/dist/index.js scan - --audit --format sarif --fail-on-toxic
  ```
- **Executive Risk Grade scorecard (<5 ms on `.rl`):**
  ```bash
  node packages/cli/dist/index.js summary stores/acme-prod-eks.rl --format json
  ```
- **Explain a choke point (eliminated paths + surviving fallback detours + companion cut):**
  ```bash
  node packages/cli/dist/index.js explain stores/acme-prod-eks.rl crb:release-deployer-rbac-binding --format json
  ```
- **Generate dry-run-by-default bash/YAML remediation script to 0% Tier Zero exposure:**
  ```bash
  node packages/cli/dist/index.js fix stores/acme-prod-eks.rl --out remediation.sh
  ```
- **Gate a PR against newly introduced multi-hop escalation chains:**
  ```bash
  node packages/cli/dist/index.js diff examples/pr-diff/base.yaml examples/pr-diff/head-risky-pr.yaml --fail-on-new
  ```
- **Exit codes:** `0` = pass, `1` = runtime/usage error or `--fail-on-new` regression, `2` = policy gate breached (`--fail-on-toxic`, `--fail-on-critical`, `--fail-on-exposure <pct>`).

## MCP Server (11 Structured Tools — Works With or Without a `.rl` Store!)

Generate client config in one command:

```bash
node packages/cli/dist/index.js init-mcp stores/acme-prod-eks.rl --client claude --write
# Or stateless (no .rl required):
node packages/cli/dist/index.js mcp
```

| Tool | Requires `.rl`? | What an agent should use it for |
|---|---|---|
| `audit_inline_yaml` | No | Audit raw K8s YAML/JSON or multi-file K8s + AWS IAM arrays directly before committing |
| `check_manifest_diff` | No | Gate proposed PR manifest edits against baseline (`verdict: PASS \| FAIL`) |
| `generate_remediation_plan` | Optional | Produce ordered minimal-cut patches, dry-run `.sh` / YAML plan, and verification commands |
| `cluster_summary` | Yes | Fast Risk Grade (A–F), Tier Zero exposure %, namespaces, and top 5 choke points |
| `find_attack_paths` | Yes | Filterable shortest paths to `cluster-admin`, `node-root`, `cloud-admin`, `cluster-secrets` |
| `analyze_choke_points` | Yes | Full Relate MVCC counterfactual choke points + Safe-CELF minimal-cut plan |
| `simulate_remediation` | Yes | Counterfactual What-If cut verifying eliminated paths + `fallbackDetoursRevealed` |
| `explain_choke_point` | Yes | Deep breakdown of one `cutId` including MITRE context & `recommendedCompanionCutId` |
| `blast_radius` | Yes | Reachable Tier Zero targets, Secrets, CloudRoles, and Workloads from one asset |
| `search_assets` | Yes | Relate native `FULLTEXT INDEX SEARCH` across all cluster nodes |
| `run_cypher` | Yes | Execute ad-hoc read-only Cypher 25 directly against the `.rl` store |

## Relate Graph Schema & Key Cypher Pattern

- **Labels:** Every vertex has `:Asset` plus a domain label (`:EntryPoint`, `:Workload`, `:Principal`, `:Role`, `:Secret`, `:Node`, `:CloudRole`, `:CrownJewel`), `:TierZero` on the 4 canonical crown jewels, and `:AttackEntry` on entry footholds.
- **Relationships:** Single directed type `:ATTACK` carrying `kind`, `mitreId`, `severity`, `remediable`, `cutId`, `sourceFile`, `sourceLine`, `remediationPatch`.
- **Fastest Shortest-Path Pattern (Always reverse-anchor from `:TierZero` to avoid Cartesian products):**
  ```cypher
  MATCH (tz:TierZero)
  WHERE EXISTS { ()-[:ATTACK]->(tz) }
  MATCH p = shortestPath((tz)<-[:ATTACK*1..12]-(entry:Asset {isEntryPoint: true}))
  WHERE entry.id <> tz.id
  RETURN entry.id, tz.id, length(p) AS hops
  ```

## Programmatic TypeScript SDK (`@kubecut/core`)

```ts
import { auditManifests, computeRiskGrade, formatRemediationScript } from '@kubecut/core';
import { createNativeMemoryDriver } from '@kubecut/cli/dist/driver.js';

const { audit } = await auditManifests(createNativeMemoryDriver, 'prod', [
  { filename: 'cluster.yaml', content: yamlText },
]);
console.log(computeRiskGrade(audit), formatRemediationScript(audit));
```
