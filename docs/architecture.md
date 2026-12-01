# Architecture

KubeCut combines the security modeling patterns of **BloodHound Enterprise** (Tier Zero, choke points, minimal-cut remediation), **Datadog KubeHound** (multi-hop Kubernetes attack primitives), and **Wiz Security Graph** (Internet-to-Cloud toxic combinations) on top of **Relate by Neo4j** — eliminating the operational overhead of running a dedicated graph server.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/architecture-dark.png">
    <img src="assets/architecture-light.png" alt="KubeCut Architecture Diagram" width="100%">
  </picture>
</p>

## Why one shared TypeScript core + dual Relate engines

The performance-critical graph engine is **Rust** in every deployment mode:
- **Node CLI, SDK & MCP Server** link `@relate/relate` (typed C ABI v2 over prebuilt native binaries) to read and write durable single-file `.rl` bundles with 4-connection parallel MVCC transactions.
- **Browser Workbench** runs `@relate/relate-wasm` inside a dedicated Web Worker (`packages/web/src/worker/relateWorker.ts`) for 60 fps zero-backend interactivity.

Both drivers implement a compact `RelateDriver` interface (`query`, `executeBatch`, `withSimulatedCuts`, optional `withParallelSimulatedCuts`, `close`), so the exact same O(N) YAML parser, **47 MITRE-mapped attack primitives**, Cypher 25 query suite, Witness-Guided Safe-CELF minimal-cut solver, and accuracy benchmark execute identically natively and in WebAssembly.

## Four-layer graph schema

Every vertex carries the universal indexed label `:Asset`, a specific domain label, and structural fast-anchor labels (`:TierZero` for canonical crown jewels, `:AttackEntry` for entrypoints):

| Layer | Domain Labels | Key Properties |
|---|---|---|
| **1. Exposure** | `:EntryPoint:AttackEntry` | `id: "entry:internet"`, `internetExposed: true` (covers `Ingress`, Kubernetes Gateway API `HTTPRoute`/`GRPCRoute`/`TLSRoute`/`TCPRoute`, `LoadBalancer`, `NodePort`, `externalIPs`, non-loopback `hostPort`) |
| **2. Workloads** | `:Workload` | `kind` (`Pod`, `Deployment`, `DaemonSet`, `StatefulSet`, `ReplicaSet`, `ReplicationController`, `Job`, `CronJob`), `namespace`, `serviceAccount`, `privileged`, `hostPID`, `hostNetwork`, `automountToken`, projected SA tokens & pod-level `securityContext` inheritance |
| **3. Identity & RBAC** | `:Principal`, `:Role`, `:Secret` | `kind` (`ServiceAccount`, `User`, `Group`, `Role`, `ClusterRole`, `Secret`), scoped per binding (`ClusterRole` bound via `RoleBinding` is scoped strictly to that binding's namespace; implicit `system:serviceaccounts` / `system:serviceaccounts:<ns>` groups modeled) |
| **4. Infrastructure & Cloud** | `:Node`, `:CloudRole`, `:CrownJewel:TierZero` | `isControlPlane`, `arn`, `provider` (AWS/GCP/Azure), canonical Tier Zero targets (`cluster-admin`, `node-root`, `cloud-admin`, `cluster-secrets`) |

### Directed `:ATTACK` edges and remediation units (`cutId`)

All attack transitions use a single directed relationship type `:ATTACK` with structured metadata so Relate's shortest-path BFS executes over one tight adjacency scan:

- **Provenance:** `sourceFile`, `sourceLine`, `resourceRef`, `reason`
- **Classification:** `kind` (47 MITRE-mapped primitives), `layer`, `technique`, `mitreId`, `severity`
- **Remediation:** `remediable`, `cutId`, `remediationKind`, `remediationTitle`, `remediationSummary`, `remediationPatch`

Grouping edges by a deterministic **`cutId`** gives three granularities of remediation:
- **Binding-level cut** (`crb:<name>`, `rb:<ns>/<name>`) severs the principal's attachment to a role.
- **Rule-level cut** (`rule:<roleRef>:<primitive>`) strips only the dangerous verb/resource rule (e.g., `pods/exec`) while leaving legitimate read rules intact.
- **Workload / namespace / cloud cuts** (`harden:...`, `automount:...`, `psa:...`, `irsa:...`, `cloud-esc:...`) harden specific container flags, enforce PodSecurity `restricted`, or scope down IRSA/IAM policies.

## Relate 1.5.0 planner, C ABI & algorithmic optimizations

We audited `@relate/relate` and `@relate/relate-wasm` 1.5.0 internals and proved four formal graph optimizations that drove a **5×–14× end-to-end speedup** across 10,269-node clusters and dense cyclic attack graphs:

### 1. String-blob `UNWIND split()` ingestion & 1-packed-column reads (66× fewer FFI calls)
Passing nested JS arrays of objects into koffi's C ABI marshals every leaf key/value individually (`~167,000` FFI crossings on a 4,903-node graph). Encoding chunks with ASCII Record/Unit Separators (`\x1e` / `\x1f`) into a single `$blob` string parameter and unpacking inside Rust via `UNWIND split($blob, $rs) AS line WITH split(line, $us) AS f` reduces FFI crossings by **66×** (`167k → 3`), and reading `.rl` stores back via 1-packed-column projections accelerates cache hydration by **3.9×–4.5×**. We also dropped two unused secondary indexes (`asset_tz_idx`, `asset_entry_idx`), relying on `:TierZero` label lookup + `asset_id_idx` + `FULLTEXT INDEX asset_search_idx`.

### 2. Reverse-anchored O(V+E) `shortestPath` BFS (eliminating `CartesianProduct`)
In Relate 1.5.0's query planner, matching two independent start patterns `MATCH (entry:Asset {isEntryPoint: true}), (tz:TierZero) MATCH p = shortestPath((entry)-[:ATTACK*1..12]->(tz))` compiles to a **`CartesianProduct`** over `|Entries| × |TierZero|` pairs before path search. Anchoring on the 4 `:TierZero` vertices and traversing backwards eliminates the `CartesianProduct` completely (**5.1× faster** at 4,903 nodes; **8.96 ms** p50 at **10,269 nodes**):

```cypher
MATCH (tz:TierZero)
WHERE EXISTS { ()-[:ATTACK]->(tz) }
MATCH p = shortestPath((tz)<-[:ATTACK*1..12]-(entry:Asset {isEntryPoint: true}))
WHERE entry.id <> tz.id
RETURN
  entry.id AS entryId,
  tz.id AS targetId,
  length(p) AS hops,
  [n IN nodes(p) | n.id] AS nodeIds,
  [rel IN relationships(p) | rel.id] AS edgeIds
ORDER BY hops ASC
```

Single-source `blastRadiusFromNode` applies the same single-`MATCH` anchor (`MATCH (src:Asset {id: $nodeId}) MATCH p = shortestPath((src)-[:ATTACK*1..10]->(dst:Asset))`), running **19× faster**.

### 3. Endpoint-anchored 4-connection parallel MVCC rollback cuts & lossless WASM isolation
- **Native CLI & MCP (`@relate/relate`):** Instead of scanning all relationships (`MATCH ()-[r:ATTACK]->() WHERE r.cutId IN $cutIds DELETE r`), we pass the candidate cut's exact source vertex IDs `$fromIds` and run `UNWIND $fromIds AS fid MATCH (a:Asset {id: fid})-[r:ATTACK]->() WHERE r.cutId IN $cutIds DELETE r` (**15×–23× faster** delete via `asset_id_idx`). Furthermore, `NativeRelateDriver.withParallelSimulatedCuts` fans candidate evaluations across **4 independent `db.connect()` MVCC connections** using `queryAsync()` (`begin() → DELETE → queryAsync(shortestPath) → rollback()`) with zero write-write conflicts and zero disk mutations (read-only `.rl` stores lazily hydrate a slim `:memory:` shadow).
- **Browser Workbench (`@relate/relate-wasm`):** Uses the same `$fromIds` endpoint anchoring with lossless property preservation (`CREATE (a)-[r2:CUT_EDGE]->(b) SET r2 = properties(r) DELETE r`) inside a `try/finally` block, and explicitly frees ephemeral WASM instances (`db.free()`).

### 4. Exact Counterfactual Math: Theorem 1, Witness-Guided Safe-CELF & Harmonic Bottleneck
- **Theorem 1 (Exact Affected-Pair Preservation):** Cutting `cutId` can ONLY affect `(entry, target)` pairs whose current shortest-path witness contains an edge in `cutId`. When the affected pair set is small, `checkAffectedPairs` re-queries only those affected targets rather than the entire cluster (hybrid adaptive threshold).
- **Theorem 2 (Witness-Guided Safe-CELF under Non-Submodularity):** Minimum Label Cut on Kubernetes attack graphs is **neither submodular nor supermodular** — parallel bypasses cause marginal gains to jump *upward* when the sibling bypass is cut (e.g., `cp-03` jumps `0 → 2`, KubeHound Step 17 jumps `1 → 1 → 4`). Naive Minoux (1978) CELF is therefore mathematically unsound on K8s graphs. Our **Witness-Guided Safe-CELF** tracks witness-dirty flags, re-evaluates only dirty candidates plus newly exposed bottlenecks, and uses **Corollary 1c** to skip redundant transition queries — guaranteeing **100% exact rankings** while cutting MVCC queries by >70%.
- **Theorem 4.1 & Stage 2 Harmonic Residual Cut-Width ($\Phi_k$):** When every single cut has `0` immediate path reduction due to $k$-way parallel escapes (e.g., `privileged` + `docker.sock` + `hostPID`), KubeCut first checks Witness-Guided 2-Cut Lookahead pairs and then ranks cuts by Harmonic Residual Bottleneck Score $\Phi_k(c) = \sum_{p \in \text{paths}(c)} 1/\hat{\lambda}_k(p)$ so the narrowest multi-escape pod collapses first rather than stalling.

## Negative controls (precision by construction)

KubeCut explicitly models seven real Kubernetes & Cloud IAM security boundaries so hardened clusters achieve **99.2% precision across 359 ground-truth cases (only 2 FP total)**:

1. **`automountServiceAccountToken: false`** (on PodSpec or ServiceAccount, respecting PodSpec override semantics) suppresses `USES_SERVICE_ACCOUNT`.
2. **PodSecurity Admission (`pod-security.kubernetes.io/enforce: restricted` or `baseline`)** suppresses `POD_CREATE_PRIVILEGED_ESCAPE`, while still modeling `POD_CREATE_SA_PIVOT` within the namespace.
3. **RBAC `resourceNames` & literal `pods/*` semantics** constrain edges strictly to named resources and match upstream Kubernetes authorizer behavior (`*/exec` matches `pods/exec`, while `pods/*` is literal).
4. **Namespace-scoped `RoleBinding -> ClusterRole`** projects the ClusterRole strictly into the RoleBinding's namespace rather than cluster-wide.
5. **Default-deny ingress `NetworkPolicy`** suppresses `EXPOSES_WORKLOAD` for isolated pods.
6. **Pod-level `securityContext` inheritance & `volumeMounts` verification** prevent false container-escape alerts on non-root pods or declared-but-unmounted `volumes[]`.
7. **Unconditional Cloud IAM explicit `Deny` > `Allow` & `Condition` awareness** prevent false positives on real least-privilege IRSA policies (verified 0 FP on the official 16-statement AWS Load Balancer Controller IRSA policy).
