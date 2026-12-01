# Testing & Verification

KubeCut verifies parser accuracy, 47 MITRE-mapped attack primitives, native `.rl` persistence, Relate Cypher 25 reverse-anchored O(V+E) `shortestPath` + 4-connection parallel MVCC rollbacks + Witness-Guided Safe-CELF, WebAssembly lossless cut parity, CI policy gates, and all 11 MCP stdio tools with zero external API keys.

## Verification commands

| Check | Command | What it verifies |
|---|---|---|
| TypeScript & Vite WASM build | `npm run build` | Compiles `@kubecut/core`, `@kubecut/cli`, and bundles `@kubecut/web` + `relate_bg.wasm` |
| Unit tests (Vitest, 13 tests) | `npm test` | YAML line tracking, `automountServiceAccountToken: false`, `aggregationRule`, AWS IAM JSON & explicit `Deny`, Gateway API & projected SA tokens, `*/<subresource>` vs literal `pods/*`, SARIF 2.1.0 `codeFlows`, shell-injection-safe `formatRemediationScript`, `pods/exec` GET, `hostPID`+`SYS_ADMIN` dual escapes, `procMount: Unmasked`, CSR `signers:approve`, additive `NetworkPolicy`, native Terraform `.tf` AWS IAM parsing, and read-only Cypher guard |
| **Enterprise head-to-head benchmark** | `npm run benchmark:enterprise` | Downloads pinned binaries of Aqua Trivy `v0.77.0`, CNCF Kubescape `v4.0.21`, Red Hat KubeLinter `v0.8.3`, and Fairwinds Polaris `v10.2.7` into gitignored `.bench-tools/`, strips every tool to native security-only configs, and benchmarks KubeCut (full CLI cold-start) head-to-head across 206 standard Kubernetes files (`badPods` 128 + `trivy-checks` 16 + `checkov` 34 + 28 K8s multi-hop), `acme-prod-eks`, `DataDog/KubeHound`, the 35-system CNCF Mega-Cluster, and the 5,479-manifest Hyperscale stress test; writes [`benchmarks/results/enterprise-head-to-head.json`](benchmarks/results/enterprise-head-to-head.json) |
| **Exhaustive 12-suite benchmark** | `npm run benchmark:full` | Evaluates 425 real upstream artifacts across 45 pinned sources (`badPods`, `KubeHound`, `kubernetes-goat`, `Checkov`, `Trivy`, `Kubescape`, `iam-vulnerable`, `CloudGoat`, `Cloudsplaining` 78-role AWS JSON, AWS ALB IRSA 0-FP control, 35 real CNCF systems + Combined Mega-Cluster, 30 multi-hop scenarios, 8 choke-point traps) + 7 scaling tiers up to **10,269 nodes**; writes [`benchmarks/results/latest.json`](benchmarks/results/latest.json) |
| Fast CLI accuracy & scale check | `npm run benchmark` | Compares KubeCut on Relate (30/30, 100%) vs flat single-hop linter (10/30, 33.3%) and profiles the 587-node cluster |
| Persistent `.rl` regeneration | `npm run generate:stores` | Rebuilds `stores/*.rl` and `examples/` from source definitions |
| Data-driven 2× Retina PNG visuals | `npm run generate:visuals` | Regenerates all 12 dark/light 2× Retina Geist/Hanken Grotesk PNG charts in `docs/assets/` directly from `stores/acme-prod-eks.rl`, `benchmarks/results/latest.json`, and `benchmarks/results/enterprise-head-to-head.json` |
| PR diff security gate | `node packages/cli/dist/index.js diff examples/pr-diff/base.yaml examples/pr-diff/head-risky-pr.yaml --fail-on-new` | Confirms exit code `1` on newly introduced 6- and 7-hop `pods/exec` escalation paths |
| Stdin CI policy gate + SARIF | `cat examples/acme-prod-eks.yaml \| node packages/cli/dist/index.js scan - --audit --format sarif --fail-on-toxic` | Verifies stdin piping, SARIF 2.1.0 with hop-by-hop `codeFlows`, and exit code `2` on policy breach |
| Bash-safe remediation script | `node packages/cli/dist/index.js fix stores/acme-prod-eks.rl` | Produces `set -euo pipefail` + `DRY_RUN=1` bash remediation script with single-quoted shell safety |
| Stateless & store MCP server | `node packages/cli/dist/index.js mcp [stores/acme-prod-eks.rl]` | Verifies JSON-RPC 2.0 `initialize`, `tools/list` (11 tools), and live `audit_inline_yaml` / `explain_choke_point` calls |

## Known verification boundaries

- **Static & snapshot analysis:** KubeCut models Kubernetes API authorization, workload specs, PodSecurity labels, NetworkPolicy default-deny rules, Gateway API routes, and multi-cloud IAM policies from manifests or `kubectl`/AWS exports. Runtime-only conditions (such as dynamic OPA/Kyverno webhook policies, intra-pod sidecar secrets without manifest Secrets, ECS privileged task flags, or unexported AWS SCPs/permission boundaries) are outside the static graph unless represented in the input snapshot.
- **Browser WASM storage mode:** `@relate/relate-wasm` runs the exact same reverse-anchored Cypher 25 `shortestPath` engine and lossless counterfactual cut simulation (via reversible `:ATTACK` ↔ `:CUT_EDGE` with `SET r2 = properties(r)`) in-memory inside a Web Worker; `.rl` single-file binary bundles and 4-connection parallel native MVCC `begin/DELETE/rollback` transactions run via `@relate/relate` in Node CLI and MCP.
