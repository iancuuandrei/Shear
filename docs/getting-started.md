# Getting started

This guide takes you from zero to auditing a real Kubernetes cluster and multi-cloud IAM estate in under 60 seconds — with no database server, no cluster agent, and no API keys.

## Prerequisites

- **Node.js 20+** and **npm**
- No Docker, no Neo4j server, no Rust toolchain, and no LLM API keys required (`@relate/relate` installs prebuilt native binaries for Linux, macOS, and Windows x64/arm64, and `@relate/relate-wasm` ships the prebuilt WebAssembly engine).

## Install and build

```bash
git clone https://github.com/iancuuandrei/kubecut.git
cd kubecut
npm install
npm run build
```

## 1. Executive summary & full Tier Zero audit

Three persistent single-file Relate stores are committed in [`stores/`](../stores/) so you can run queries immediately:

```bash
# 1-screen A–F risk grade & top choke points (sub-10ms)
node packages/cli/dist/index.js summary stores/acme-prod-eks.rl

# Full Tier Zero audit with shortest paths, toxic combinations, and Minimal-Cut Plan
node packages/cli/dist/index.js audit stores/acme-prod-eks.rl
```

### Explain a choke point & generate a safe remediation script

Inspect *why* a cut ranks #1 (including exact broken paths and any surviving fallback detours), then emit a bash-safe `DRY_RUN=1` patch script (previewing changes until you run `DRY_RUN=0 bash fix-plan.sh`):

```bash
node packages/cli/dist/index.js explain stores/acme-prod-eks.rl crb:release-deployer-rbac-binding
node packages/cli/dist/index.js fix stores/acme-prod-eks.rl --out fix-plan.sh
```

### Simulate What-If cuts without editing YAML

```bash
node packages/cli/dist/index.js audit stores/acme-prod-eks.rl \
  --cut crb:release-deployer-rbac-binding
```

Relate immediately recomputes reverse-anchored O(V+E) `shortestPath` inside an MVCC rollback transaction excluding that cut and reveals the exact **surviving fallback paths** (such as the AWS IRSA path through `eks-release-deployer`).

## 2. Scan your own cluster, Helm chart, or stdin pipeline

### Pipe directly from Helm or `kubectl` via stdin (`-`)

```bash
helm template my-release ./charts/my-app \
  | node packages/cli/dist/index.js scan - --audit --fail-on-toxic
```

### Scan local directories or YAML files into a single `.rl` store

```bash
node packages/cli/dist/index.js scan ./k8s-manifests/ --out my-app-audit.rl
```

### From a live Kubernetes cluster (read-only snapshot)

Export RBAC, workloads, secrets metadata, services, ingresses, Gateway API routes, nodes, namespaces, and network policies without installing any in-cluster agent:

```bash
kubectl get \
  namespaces,nodes,serviceaccounts,roles,rolebindings,clusterroles,clusterrolebindings,pods,deployments,daemonsets,statefulsets,cronjobs,jobs,services,ingresses,networkpolicies,secrets \
  -A -o json > cluster-snapshot.json

node packages/cli/dist/index.js scan cluster-snapshot.json --out prod-cluster.rl
```

### Include AWS IAM policies (IRSA & cross-role chaining)

Export AWS IAM authorization details alongside your Kubernetes snapshot and pass both files to `scan`:

```bash
aws iam get-account-authorization-details --filter Role LocalManagedPolicy > aws-iam.json

node packages/cli/dist/index.js scan cluster-snapshot.json aws-iam.json --out prod-eks-full.rl
```

KubeCut automatically links ServiceAccount `eks.amazonaws.com/role-arn` annotations and unpinned OIDC trust policies to AWS IAM roles, `sts:AssumeRole` chains, and all 21+ Rhino/Bishop Fox AWS IAM privilege-escalation vectors while honoring explicit unconditional `Deny` and `Condition` blocks.

## 3. Trace blast radius of a single pod or ServiceAccount

```bash
node packages/cli/dist/index.js blast-radius stores/acme-prod-eks.rl edge-gateway
```

## 4. Gate pull requests & CI policy thresholds

```bash
# Fail (exit 1) only when a PR introduces new Tier Zero paths
node packages/cli/dist/index.js diff \
  examples/pr-diff/base.yaml \
  examples/pr-diff/head-risky-pr.yaml \
  --fail-on-new

# CI policy thresholds (exit 2 on breach) + SARIF 2.1.0 with hop-by-hop codeFlows
node packages/cli/dist/index.js audit stores/acme-prod-eks.rl \
  --format sarif \
  --out kubecut.sarif \
  --fail-on-toxic \
  --fail-on-exposure 10
```

## 5. Embed KubeCut in TypeScript / Node (3-line SDK)

```ts
import { auditManifests, computeRiskGrade } from '@kubecut/core';
import { createNativeMemoryDriver } from '@kubecut/cli/dist/driver.js';

const { audit } = await auditManifests(createNativeMemoryDriver, 'prod', [
  { filename: 'deploy.yaml', content: yamlString },
]);
console.log(computeRiskGrade(audit), audit.summary.tierZeroExposurePct, audit.minimalCutPlan);
```

## 6. Query the `.rl` store directly with Relate CLI

Because KubeCut writes standard Relate `.rl` bundles, you can inspect any store directly with the standalone `relate` binary:

```bash
relate -d stores/acme-prod-eks.rl "
MATCH (tz:TierZero)
MATCH p = shortestPath((tz)<-[:ATTACK*1..12]-(net:Asset {id: 'entry:internet'}))
RETURN tz.name AS crownJewel, length(p) AS hops, [n IN reverse(nodes(p)) | n.name] AS chain
"
```

## 7. Launch the Browser WASM Workbench

```bash
npm run dev:web
```

Drag-and-drop multiple YAML, `kubectl -o json`, or AWS IAM JSON files (or click `+ Add file` to append) directly onto the window. Parsing, graph compilation, Cypher 25 path finding, Undo/Redo Click-to-Cut simulation with live fallback-detour detection, synchronized filtering, and `.sh`/SARIF/Markdown exports all execute 100% locally in a dedicated `@relate/relate-wasm` Web Worker — zero bytes leave your browser. Press `?` anywhere in the UI to view keyboard shortcuts.
