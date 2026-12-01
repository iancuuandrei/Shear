# MCP server, coding agents & CI integration

KubeCut exposes a native **Model Context Protocol (MCP)** stdio server that works **either** over a persistent single-file `.rl` Relate store **or statelessly with zero `.rl` file** (auditing inline YAML / PR diffs directly in memory). Pair it with [`AGENTS.md`](../AGENTS.md) so coding agents automatically verify Kubernetes RBAC, workload security, and Cloud IAM changes before opening PRs.

## One-command setup (`init-mcp`)

Generate the exact MCP config file for your coding agent automatically (add `--write` to write the config file directly):

```bash
# Claude Code (.mcp.json)
node packages/cli/dist/index.js init-mcp stores/acme-prod-eks.rl --client claude --write

# Cursor (.cursor/mcp.json)
node packages/cli/dist/index.js init-mcp stores/acme-prod-eks.rl --client cursor --write

# Codex CLI / Antigravity (stateless mode — no .rl store required)
node packages/cli/dist/index.js init-mcp --client codex
```

### Stateless mode (no `.rl` file required)

Omit the store argument to launch KubeCut in stateless mode — `audit_inline_yaml`, `check_manifest_diff`, and `generate_remediation_plan` (with `inlineYaml`) work immediately on raw manifests or PR diffs:

```json
{
  "mcpServers": {
    "kubecut": {
      "command": "node",
      "args": ["packages/cli/dist/index.js", "mcp"]
    }
  }
}
```

### Attached `.rl` store mode (all 11 tools enabled)

```json
{
  "mcpServers": {
    "kubecut": {
      "command": "node",
      "args": ["packages/cli/dist/index.js", "mcp", "stores/acme-prod-eks.rl"]
    }
  }
}
```

## Available MCP tools (11)

| Tool | Mode | Purpose | Key Arguments |
|---|---|---|---|
| `audit_inline_yaml` | **Stateless or Store** | Compiles and audits raw YAML/JSON manifests (or multi-file K8s + AWS IAM arrays) in an ephemeral in-memory Relate DB; returns A–F risk grade, paths, choke points & minimal-cut plan | `yaml?`, `files?`, `clusterName?`, `cutIds?` |
| `check_manifest_diff` | **Stateless or Store** | Compares `baseYaml` vs `headYaml` in two isolated Relate graphs and returns compact `PASS`/`FAIL` + newly introduced Tier Zero paths | `baseYaml`, `headYaml` |
| `generate_remediation_plan` | **Stateless or Store** | Generates an ordered minimal-cut plan, bash-safe `DRY_RUN=1` remediation script, or YAML patch plan from the `.rl` store or `inlineYaml` | `format?` (`structured` \| `shell` \| `yaml`), `inlineYaml?`, `cutIds?` |
| `cluster_summary` | Store | Returns A–F `riskGrade`, Tier Zero exposure %, toxic combination counts, graph size, top choke points, and Relate timing | *(none)* |
| `find_attack_paths` | Store | Queries Relate reverse-anchored O(V+E) `shortestPath` BFS to Tier Zero with hop-by-hop MITRE IDs and `file:line` provenance | `target?`, `namespace?`, `toxicOnly?`, `cutIds?`, `limit?` |
| `analyze_choke_points` | Store | Runs 4-connection parallel Relate MVCC counterfactual verification + Witness-Guided Safe-CELF Minimal-Cut Plan to 0% exposure | `cutIds?` |
| `explain_choke_point` | Store | Explains why a specific `cutId` ranks where it does: exact broken paths, surviving fallback detours, before/after exposure, and recommended companion cut | `cutId` (required), `existingCutIds?` |
| `simulate_remediation` | Store | Counterfactually disables one or more `cutId`s and returns eliminated paths plus `fallbackDetoursRevealed` | `cutIds` (required) |
| `blast_radius` | Store | Single-source Relate traversal of every Tier Zero target, Secret, CloudRole, and Workload reachable from a compromised asset (with fuzzy suggestions on miss) | `asset` (id or name), `cutIds?` |
| `search_assets` | Store | Full-text search across all graph nodes using Relate's native `FULLTEXT INDEX SEARCH` | `term` |
| `run_cypher` | Store | Executes read-only Cypher 25 directly against the embedded `.rl` store | `cypher` |

## Example agent workflow

1. Developer asks the agent to add a debugging `Role` with `pods/exec` to `prod`.
2. Following [`AGENTS.md`](../AGENTS.md), the agent calls `check_manifest_diff(baseYaml, headYaml)` → KubeCut returns `verdict: "FAIL"` with the exact 7-hop path `Internet -> public-api -> api-sa -> api-debug-helper -> release-bot -> release-sa -> cluster-admin`.
3. The agent calls `explain_choke_point("rule:Role/prod/api-debug-helper:pods-exec")` or `simulate_remediation(...)` → KubeCut proves in `<2 ms` that scoping or removing `pods/exec` collapses the regression back to `0` new paths with zero fallback detours.
4. For existing clusters, the agent calls `generate_remediation_plan(format: "shell")` to hand the engineer an idempotent dry-run-by-default patch script.

## GitHub Actions CI, policy gates & SARIF Code Scanning

See [`.github/workflows/kubecut-ci.yml`](../.github/workflows/kubecut-ci.yml) for a ready-to-use workflow. KubeCut exits with code `2` on policy threshold breaches (`--fail-on-toxic`, `--fail-on-critical`, `--fail-on-exposure <pct>`), supports stdin piping (`helm template ... | kubecut scan - --audit`), and exports **SARIF 2.1.0 with hop-by-hop `codeFlows`** for GitHub Code Scanning:

```yaml
- name: Render Helm & run KubeCut CI Gate + SARIF
  run: |
    helm template prod ./chart \
      | node packages/cli/dist/index.js scan - --audit \
          --format sarif \
          --out kubecut.sarif \
          --fail-on-toxic

- name: Upload SARIF to GitHub Security
  if: always()
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: kubecut.sarif
```
