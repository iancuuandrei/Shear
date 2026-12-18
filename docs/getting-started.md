# Getting started with Shear

Go from zero to live multi-cloud & enterprise IdP collection, continuous drift monitoring, 7-layer call-graph CVE reachability, zero-downtime eBPF remediation, and speculative admission checks (about 1–2 ms in process, about 0.5 s as a cold CLI command) in under 60 seconds — with zero database servers, zero cluster agents, and zero SaaS egress.

## Prerequisites

- **Node.js 20+** and **npm**
- No Docker, no Neo4j server, no Rust toolchain, and no API keys (`@relate/relate` installs prebuilt native binaries for Linux, macOS, and Windows x64/arm64, and `@relate/relate-wasm` ships the prebuilt WebAssembly engine).

## Install and build

```bash
git clone https://github.com/iancuuandrei/Shear.git
cd Shear
npm install
npm run build
```

Optional global CLI link (exposes both `shear` and the legacy `kubecut` alias):

```bash
npm link --workspace=@shear/cli
```

---

## 1. Live read-only multi-cloud & IdP collection (`collect` & `watch`)

Run all 6 read-only collectors (`k8s`, `aws`, `gcp`, `azure`, `github`, `okta`) offline with zero credentials using the committed recorded fixtures, or deploy the standalone least-privilege read-only Terraform modules in [`examples/readonly-collectors/aws/main.tf`](../examples/readonly-collectors/aws/main.tf), [`examples/readonly-collectors/gcp/main.tf`](../examples/readonly-collectors/gcp/main.tf), and [`examples/readonly-collectors/azure/main.tf`](../examples/readonly-collectors/azure/main.tf) (see [`examples/readonly-collectors/README.md`](../examples/readonly-collectors/README.md)) to poll your live production estate:

```bash
# Offline 6-provider replay (42 API docs across K8s, AWS/SCP, GCP/Deny, Azure/Entra, GitHub & Okta in ~20 ms)
node packages/cli/dist/index.js collect \
  --replay-fixtures examples/live-collector-fixtures/default --audit

# Continuous drift watch -> bitemporal .rl ledger (alerts on M* decay before breach + new Tier-Zero paths)
node packages/cli/dist/index.js watch \
  --replay-sequence examples/live-collector-fixtures/watch-sequence \
  --ledger live-drift.rl --iterations 3

# Pinpoint exact regression epoch & precursor M* decay in O(log T)
node packages/cli/dist/index.js bisect live-drift.rl --mode path --surgical-revert

# Live estate polling with Last-Known-Good (LKG) partial-failure cache & webhook alerts
# (matches examples/readonly-collectors/aws/main.tf default role_name and ExternalId)
node packages/cli/dist/index.js watch \
  --all-providers --aws-accounts 111122223333,444455556666 \
  --aws-role-name shear-readonly-audit-role --aws-external-id shear-prod-audit-2026 \
  --gcp-projects acme-prod-gcp --azure-subscriptions sub-prod-001 \
  --github acme-corp --okta acme.okta.com \
  --cache-dir .shear-lkg --ledger prod-ledger.rl --interval 300 --webhook https://alerts.internal/shear
```

---

## 2. Executive summary, resilience margin & zero-downtime remediation

Five persistent single-file Relate showcase stores are committed in [`stores/`](../stores/) so you can inspect results immediately:

```bash
# 1-screen A–F risk grade & top MVCC-verified choke points (<10 ms)
node packages/cli/dist/index.js summary stores/acme-prod-eks.rl

# Full Tier-Zero audit with shortest paths, toxic combinations, and Minimal-Cut Plan
node packages/cli/dist/index.js audit stores/acme-prod-eks.rl

# Exact Structural Security Margin (M*), Lengauer-Tarjan Dominator Bridges & Anytime Risk-Integral Plan
node packages/cli/dist/index.js resilience stores/acme-prod-eks.rl

# Explain why a cut ranks #1 (eliminated paths + surviving fallback detours) and emit a DRY_RUN=1 script
node packages/cli/dist/index.js explain stores/acme-prod-eks.rl crb:release-deployer-rbac-binding
node packages/cli/dist/index.js fix stores/acme-prod-eks.rl --anytime-sequence --out fix-plan.sh

# Enforce 0 live customer RPS disrupted with Hubble/Tetragon/Falco eBPF traces
node packages/cli/dist/index.js fix stores/acme-prod-eks.rl \
  --hubble ./hubble.ndjson --tetragon ./tetragon.ndjson --falco ./falco.ndjson \
  --zero-downtime --anytime-sequence --out zero-downtime-fix.sh
```

---

## 3. Scan static repos, Helm pipes, Terraform HCL2, IdP exports & SBOMs

```bash
# Pipe Helm renders directly via stdin (-) with zero disk writes
helm template my-release ./charts/my-app \
  | node packages/cli/dist/index.js scan - --audit --fail-on-toxic

# Scan directories of K8s YAML, Istio/Cilium CRDs, Terraform .tf/.tfvars, Okta/Entra/SCP JSON, GitHub Actions & SBOMs
node packages/cli/dist/index.js scan ./k8s/ ./terraform/ ./.github/workflows/ okta-export.json aws-scp.json \
  --sbom ./sbom.cdx.json --source-dir ./src \
  --hubble ./hubble.ndjson --zero-downtime --anytime-sequence \
  --out prod-cluster.rl --audit
```

---

## 4. 7-Layer Call-Graph CVE Reachability & Zero-Day Virtual Patching

```bash
# Polyglot (JS/TS, Python, Go, Java) function-level reachability + auto-generated OpenVEX suppressions
node packages/cli/dist/index.js callgraph-audit ./k8s.yaml \
  --sbom ./sbom.cdx.json --source-dir ./src --vex-out auto-suppressed.openvex.json

# Simulate an unpatched zero-day CVE in rollback-only MVCC & emit architectural virtual patches
node packages/cli/dist/index.js zero-day stores/acme-prod-eks.rl \
  --purl pkg:oci/ingress-nginx --cve CVE-2025-1974 --virtual-patch-only --format shell
```

---

## 5. Speculative Admission Checks & PR Diff Gates

The speculative check itself takes about 1–2 ms in process; the CLI command below includes Node start-up (about 0.5 s). See [performance validation](PERFORMANCE_VALIDATION.md).

```bash
# Speculative MVCC Admission Borrow-Checker (exits 0 on ALLOW, 2 on REJECT, 0 disk writes)
node packages/cli/dist/index.js admit-check stores/acme-prod-eks.rl examples/pr-diff/head-risky-pr.yaml

# Fail (exit 1) only when a PR introduces new Tier-Zero multi-hop escalation chains
node packages/cli/dist/index.js diff \
  examples/pr-diff/base.yaml examples/pr-diff/head-risky-pr.yaml --fail-on-new

# CI policy thresholds (exit 2 on breach) + SARIF 2.1.0 with hop-by-hop codeFlows
node packages/cli/dist/index.js audit stores/acme-prod-eks.rl \
  --format sarif --out shear.sarif --fail-on-toxic --fail-on-exposure 10
```

---

## 6. Temporal Bisect & 1,000-Cluster Hierarchical Federation

```bash
# Inspect commit-level exposure & Security Margin (M*) timeline, then bisect in O(log T)
node packages/cli/dist/index.js history stores/temporal-ingress-history.rl
node packages/cli/dist/index.js bisect stores/temporal-ingress-history.rl --mode path --surgical-revert

# Fold multi-region cluster shards into a 2-Level Hierarchical Super-Graph + Global Minimal Cut
node packages/cli/dist/index.js federate shard-us-east.rl shard-eu-west.rl \
  --global-iam org-iam.json --hierarchical --min-cut --out federation.rl
```

---

## 7. Embed Shear in TypeScript / Node (`@shear/core` SDK)

```ts
import {
  auditManifests,
  computeRiskGrade,
  analyzeSecurityMargin,
  formatRemediationScript,
} from '@shear/core';
import { createNativeMemoryDriver } from '@shear/cli/dist/driver.js';

const { graph, audit } = await auditManifests(createNativeMemoryDriver, 'prod', [
  { filename: 'cluster.yaml', content: yamlString },
  { filename: 'main.tf', content: terraformString },
  { filename: 'okta.json', content: oktaJson },
  { filename: 'aws-scp.json', content: scpJson },
]);
console.log(computeRiskGrade(audit), analyzeSecurityMargin(graph, audit.paths));
console.log(formatRemediationScript(audit));
```

---

## 8. Browser WASM Workbench (zero upload)

Open the hosted zero-backend demo at **[iancuuandrei.github.io/Shear](https://iancuuandrei.github.io/Shear/)** (add `?demo=1` for the guided tour or `?theme=light` for light mode), or run it locally:

```bash
npm run dev:web
```

- **Five zero-server tabs:** **Graph** (anchored pre-cut layout, click-to-cut with Undo/Redo and amber fallback-detour detection), **Fix plan** (ordered minimal-cut patches + dry-run `.sh` script), **PR check** (live base vs head diff gate), **Query** (live Cypher 25 console), and **Benchmarks** (live in-tab Relate WASM check covering 30 scenarios + 587-node stress + 1,000-cluster / 10M-asset federation alongside all 23 committed suites and 9 enterprise protocols).
- **Full drag-and-drop:** Drop Kubernetes YAML, `kubectl -o json`, Okta/Entra ID JSON, AWS SCP/Permission Boundary JSON, GCP Deny JSON, Istio/Cilium policies, Terraform `.tf`/`.tfvars`, `.github/workflows`, SBOMs, eBPF `.ndjson` traces, or JS/TS/Python/Go/Java source folders directly onto the window. Zero bytes ever leave the browser tab.
