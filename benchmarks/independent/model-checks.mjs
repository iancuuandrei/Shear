import os from 'node:os';
import { isDeepStrictEqual } from 'node:util';
import { NativeRelateDriver } from '../../packages/cli/dist/driver.js';
import {
  generateEnterpriseClusterYaml, compileClusterGraph, ingestGraphToRelate,
  CYPHER_QUERIES, runParallelSafeCelf, generateF7MeshEbpfScenarios, parseRuntimeTelemetry,
  fuseRuntimeTelemetry, RelateAttackAnalyzer, computeZeroDowntimePlanSummary,
  ZERO_DAY_VIRTUAL_PATCH_SCENARIOS,
} from '../../packages/core/dist/index.js';

export async function containment() {
  const rows = [];
  for (const fixture of ZERO_DAY_VIRTUAL_PATCH_SCENARIOS) {
    const db = new NativeRelateDriver(':memory:');
    try {
      await ingestGraphToRelate(db, fixture.graph, { includeFulltext: false, deduplicateCutSpecs: true });
      const analyzer = new RelateAttackAnalyzer(db, fixture.graph);
      const initial = await analyzer.runAudit({ computeMinimalCut: true, objective: 'triage', virtualPatchOnly: true });
      const cutIds = initial.minimalCutPlan.map(step => step.cutId);
      const after = await analyzer.runAudit({ cutIds, computeMinimalCut: false, maxChokeCandidates: 0 });
      rows.push({ id: fixture.id, initial: initial.paths.length, cutIds, residual: after.paths.length,
        status: after.paths.length ? 'residual' : 'unverified', independentReplay: false });
    } catch (error) {
      rows.push({ id: fixture.id, status: 'error', error: error.message });
    } finally { await db.close(); }
  }
  return rows;
}

export async function traffic() {
  const bundle = generateF7MeshEbpfScenarios();
  const rows = [];
  for (const topo of bundle.zeroDowntimeTopologies) {
    const telemetry =
      typeof parseRuntimeTelemetry === 'function'
        ? parseRuntimeTelemetry(
            [
              { filename: 'hubble.jsonl', content: topo.hubbleJsonl },
              { filename: 'tetragon.jsonl', content: topo.tetragonJsonl },
              { filename: 'falco.jsonl', content: topo.falcoJsonl },
            ],
            { windowSeconds: 1 }
          )
        : null;

    if (telemetry && typeof fuseRuntimeTelemetry === 'function') {
      fuseRuntimeTelemetry(topo.graph, telemetry);
    }

    const drv = new NativeRelateDriver(':memory:');
    await ingestGraphToRelate(drv, topo.graph, { includeFulltext: false, deduplicateCutSpecs: true });
    const analyzer = new RelateAttackAnalyzer(drv, topo.graph);

    // Run traffic-safe zero-downtime audit (strictZeroDisruption + maxDisruptedRps: 0)
    const zdAudit = await analyzer.runAudit({
      computeMinimalCut: true,
      objective: 'min-cost',
      maxDisruptedRps: 0,
      strictZeroDisruption: true,
      availabilityRequirement: { maxDisruptedRps: 0, strictZeroDisruption: true },
      runtimeTelemetry: telemetry ?? undefined,
    });

    const minCutSteps = zdAudit.minimalCutPlan;
    const chosenCutIds = minCutSteps.map((s) => s.cutId);

    // Verify ACTUAL post-plan reachability (NEVER assign 0% residual exposure to an empty plan on an exposed graph!)
    const postAudit = await analyzer.runAudit({
      cutIds: chosenCutIds,
      computeMinimalCut: false,
      maxChokeCandidates: 0,
    });
    const residualPairIds = [...new Set((postAudit.paths).map((p) => `${p.entryId}=>${p.targetId}`))];
    const exposureAfterPct = postAudit.summary.tierZeroExposurePct;

    const zdSummary =
      telemetry && typeof computeZeroDowntimePlanSummary === 'function'
        ? computeZeroDowntimePlanSummary(
            minCutSteps,
            topo.graph.edges,
            telemetry,
            residualPairIds,
            zdAudit.paths ?? []
          )
        : null;

    rows.push({ id: topo.id, chosenCutIds, residualPairIds, exposureAfterPct,
      modeledPreservation: zdSummary?.liveRpsPreservedPct ?? null,
      availability: zdSummary?.availabilityStatus ?? 'UNVERIFIED',
      status: residualPairIds.length ? 'residual' : 'unverified', independentReplay: false });
    await drv.close();
  }
  return rows;
}

export async function ablation() {
  const docs = [];
  for (let ns = 1; ns <= 24; ns++) {
    const nsName = `team-${String(ns).padStart(2, '0')}`;
    const isDiamond = ns > 18; // 18 4-hop serial chains + 6 parallel-diamond detour chains
    docs.push(`apiVersion: v1
kind: Namespace
metadata: { name: ${nsName} }
---
apiVersion: v1
kind: ServiceAccount
metadata: { name: app-sa, namespace: ${nsName} }
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: { name: ${nsName}-role-a }
rules:
  - apiGroups: [""]
    resources: ["secrets"]
    verbs: ["get", "list"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: { name: ${nsName}-bind-a }
subjects: [{ kind: ServiceAccount, name: app-sa, namespace: ${nsName} }]
roleRef: { apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: ${nsName}-role-a }
---
apiVersion: apps/v1
kind: Deployment
metadata: { name: api, namespace: ${nsName} }
spec:
  selector: { matchLabels: { app: api } }
  template:
    metadata: { labels: { app: api } }
    spec:
      serviceAccountName: app-sa
      containers:
        - name: api
          image: ghcr.io/acme/api:1.0
          ports: [{ containerPort: 8080 }]${isDiamond ? '\n          securityContext:\n            privileged: true' : ''}
---
apiVersion: v1
kind: Service
metadata: { name: api-svc, namespace: ${nsName} }
spec: { selector: { app: api }, ports: [{ port: 80, targetPort: 8080 }] }
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata: { name: api-ing, namespace: ${nsName} }
spec:
  rules:
    - host: ${nsName}.acme.example
      http: { paths: [{ path: /, pathType: Prefix, backend: { service: { name: api-svc, port: { number: 80 } } } }] }`);
  }
  const extraScaleInputs = generateEnterpriseClusterYaml(80, 16);
  const graph = compileClusterGraph('ablation-enterprise-5k', [
    { filename: 'ablation-chains.yaml', content: docs.join('\n---\n') },
    ...extraScaleInputs,
  ]);

  const drv = new NativeRelateDriver(':memory:');
  await ingestGraphToRelate(drv, graph, { includeFulltext: false, deduplicateCutSpecs: true });

  const nodeCache = new Map(graph.nodes.map((n) => [n.id, n]));
  const edgeCache = new Map(graph.edges.map((e) => [e.id, e]));
  const cutFromSets = new Map();
  for (const e of graph.edges) {
    if (!e.remediable || !e.cutId) continue;
    let s = cutFromSets.get(e.cutId);
    if (!s) { s = new Set(); cutFromSets.set(e.cutId, s); }
    s.add(e.from);
  }
  const cutFromMap = new Map([...cutFromSets.entries()].map(([k, s]) => [k, [...s]]));
  const workers = Math.max(4, Math.min(8, Number(process.env.UV_THREADPOOL_SIZE ?? 4) || 4, os.availableParallelism()));

  await drv.query(CYPHER_QUERIES.shortestPathsToTierZero);

  const tA = performance.now();
  const resA = await runParallelSafeCelf(drv, nodeCache, edgeCache, cutFromMap, null, {
    objective: 'triage',
    useDominatorPruning: false,
    concurrency: 1,
    maxSteps: 40,
  });
  const baselineSeqMs = Number((performance.now() - tA).toFixed(2));

  const tB = performance.now();
  const resB = await runParallelSafeCelf(drv, nodeCache, edgeCache, cutFromMap, null, {
    objective: 'triage',
    useDominatorPruning: true,
    concurrency: 1,
    maxSteps: 40,
  });
  const domSeqMs = Number((performance.now() - tB).toFixed(2));

  const tC = performance.now();
  const resC = await runParallelSafeCelf(drv, nodeCache, edgeCache, cutFromMap, null, {
    objective: 'triage',
    useDominatorPruning: false,
    concurrency: workers,
    maxSteps: 40,
  });
  const parOnlyMs = Number((performance.now() - tC).toFixed(2));

  const tD = performance.now();
  const resD = await runParallelSafeCelf(drv, nodeCache, edgeCache, cutFromMap, null, {
    objective: 'triage',
    useDominatorPruning: true,
    concurrency: workers,
    maxSteps: 40,
  });
  const combinedMs = Number((performance.now() - tD).toFixed(2));

  await drv.close();
  const runs = [resA, resB, resC, resD].map((result, i) => ({
    algorithm: ['sequential','pruned','parallel','combined'][i],
    ms: [baselineSeqMs, domSeqMs, parOnlyMs, combinedMs][i],
    orderedCutIds: result.steps.map(step => step.cutId),
    residualRisk: result.totalRiskAfter, stats: result.stats,
  }));
  return { workers, nodes: graph.nodes.length, edges: graph.edges.length, runs,
    sameCutSets: runs.every(row => isDeepStrictEqual([...row.orderedCutIds].sort(), [...runs[0].orderedCutIds].sort())),
    sameOrderedCuts: runs.every(row => isDeepStrictEqual(row.orderedCutIds, runs[0].orderedCutIds)) };
}
