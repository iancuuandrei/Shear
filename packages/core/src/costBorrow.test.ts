import { describe, expect, it } from 'vitest';
import { NativeRelateDriver } from '../../cli/src/driver.js';
import { CYPHER_QUERIES } from './cypher/queries.js';
import { ingestGraphToRelate } from './cypher/engine.js';
import { compileClusterGraph } from './engine/compiler.js';
import {
  computeCutCostSpecs,
  computePathRiskWeight,
  DEFAULT_REMEDIATION_BASE_COSTS,
  inferCutCategory,
} from './engine/costModel.js';
import {
  buildWeightedCapacityGraph,
  computeMultiTerminalWeightedDinicMinCut,
  computeWeightedDinicMinCut,
} from './engine/dinicMinCut.js';
import {
  runCostAwareMinimalCut,
  simulateZeroDayVirtualPatch,
} from './engine/costAwareSolver.js';
import {
  ClusterDocumentIndex,
  RelateSpeculativeBorrowChecker,
} from './engine/borrowChecker.js';
import type {
  AttackEdgeKind,
  CompiledGraph,
  GraphEdge,
  GraphNode,
  RemediationKind,
  Severity,
} from './model/types.js';

const RS = '\x1e';
const US = '\x1f';

function makeNode(
  id: string,
  label: GraphNode['label'],
  opts?: Partial<GraphNode>
): GraphNode {
  return {
    id,
    label,
    kind: opts?.kind ?? label,
    name: opts?.name ?? id.split(':').pop() ?? id,
    namespace: opts?.namespace ?? 'default',
    tierZero: opts?.tierZero ?? label === 'CrownJewel',
    isEntryPoint: opts?.isEntryPoint ?? false,
    internetExposed: opts?.internetExposed ?? false,
    riskScore: opts?.riskScore ?? 50,
    summary: opts?.summary ?? id,
    sourceFile: opts?.sourceFile ?? 'test.yaml',
    sourceLine: opts?.sourceLine ?? 1,
    metadata: opts?.metadata ?? {},
  };
}

function makeEdge(
  id: string,
  from: string,
  to: string,
  opts: {
    cutId: string;
    kind?: AttackEdgeKind;
    layer?: GraphEdge['layer'];
    severity?: Severity;
    remediable?: boolean;
    remediationKind?: RemediationKind | 'none';
    remediationTitle?: string;
    remediationCost?: number;
    patchAvailable?: boolean;
    isVirtualPatch?: boolean;
    inKev?: boolean;
    epss?: number;
    cvss?: number;
    cveId?: string;
  }
): GraphEdge {
  return {
    id,
    from,
    to,
    kind: opts.kind ?? 'BOUND_TO_ROLE',
    layer: opts.layer ?? 'rbac',
    technique: opts.kind ?? 'BOUND_TO_ROLE',
    mitreId: 'T1078',
    severity: opts.severity ?? 'CRITICAL',
    weight: 1,
    remediable: opts.remediable ?? true,
    cutId: opts.cutId,
    remediationKind: opts.remediationKind ?? 'narrow-role-rule',
    remediationTitle: opts.remediationTitle ?? `Fix ${opts.cutId}`,
    remediationSummary: `Remediate ${opts.cutId}`,
    remediationPatch: `kubectl delete ${opts.cutId}`,
    reason: `Edge ${id}`,
    sourceFile: 'test.yaml',
    sourceLine: 10,
    resourceRef: opts.cutId,
    remediationCost: opts.remediationCost,
    patchAvailable: opts.patchAvailable,
    isVirtualPatch: opts.isVirtualPatch,
    inKev: opts.inKev,
    epss: opts.epss,
    cvss: opts.cvss,
    cveId: opts.cveId,
  };
}

function buildWorkedZeroDayGraph(): {
  graph: CompiledGraph;
  nodeCache: Map<string, GraphNode>;
  edgeCache: Map<string, GraphEdge>;
  cutFromMap: Map<string, string[]>;
} {
  const nodes: GraphNode[] = [
    makeNode('entry:internet', 'EntryPoint', {
      name: 'internet',
      namespace: 'external',
      isEntryPoint: true,
      internetExposed: true,
      metadata: { external: true },
    }),
    makeNode('gate:netpol-checkout', 'ExposureGate', {
      name: 'netpol-checkout',
      namespace: 'payments',
    }),
    makeNode('gate:zeroday-checkout', 'ExposureGate', {
      name: 'zeroday-checkout',
      namespace: 'payments',
    }),
    makeNode('wl:payments/deployment/checkout-api', 'Workload', {
      name: 'checkout-api',
      namespace: 'payments',
      isEntryPoint: true,
      internetExposed: false, // cve-gated: internet exposure flows strictly through entry:internet -> gates -> wl
      metadata: { hasPublicIngress: true },
    }),
    makeNode('sa:payments/checkout-sa', 'Principal', {
      name: 'checkout-sa',
      namespace: 'payments',
    }),
    makeNode('role:cluster/checkout-admin', 'Role', {
      name: 'checkout-admin',
      namespace: 'cluster',
    }),
    makeNode('cloud:billing-admin', 'CloudRole', {
      name: 'billing-admin',
      namespace: 'aws',
    }),
    makeNode('node:worker-1', 'Node', {
      name: 'worker-1',
      namespace: 'cluster',
    }),
    makeNode('tz:cluster-admin', 'CrownJewel', {
      name: 'cluster-admin',
      namespace: 'cluster',
      tierZero: true,
    }),
    makeNode('tz:cloud-admin', 'CrownJewel', {
      name: 'cloud-admin',
      namespace: 'cluster',
      tierZero: true,
    }),
    makeNode('tz:node-root', 'CrownJewel', {
      name: 'node-root',
      namespace: 'cluster',
      tierZero: true,
    }),
  ];

  const edges: GraphEdge[] = [
    // Internet -> Ingress (cost=30, revenue outage!) -> NetPol Virtual Patch (cost=5) -> Zero-Day CVE (patchAvailable=false => cost=Infinity) -> checkout-api
    makeEdge('e1', 'entry:internet', 'gate:netpol-checkout', {
      cutId: 'ing:checkout-public',
      kind: 'EXPOSES_WORKLOAD',
      layer: 'exposure',
      remediationKind: 'restrict-ingress',
      remediationCost: 30,
    }),
    makeEdge('e2', 'gate:netpol-checkout', 'gate:zeroday-checkout', {
      cutId: 'vpatch:netpol-waf-checkout',
      kind: 'EXPOSES_WORKLOAD',
      layer: 'exposure',
      remediationKind: 'apply-network-policy',
      remediationCost: 5,
      isVirtualPatch: true,
    }),
    makeEdge('e2b', 'gate:zeroday-checkout', 'wl:payments/deployment/checkout-api', {
      cutId: 'pkg-upgrade:CVE-2026-ZERO-DAY',
      kind: 'CVE_EXPLOIT_RCE',
      layer: 'vulnerability',
      remediationKind: 'upgrade-package',
      remediable: false,
      patchAvailable: false,
      cveId: 'CVE-2026-ZERO-DAY',
      inKev: true,
      cvss: 9.8,
    }),
    // Internal escalations from checkout-api:
    // automount (cost=4) fans out to BOTH crb (cost=2) -> cluster-admin AND irsa (cost=3) -> cloud-admin
    makeEdge('e3', 'wl:payments/deployment/checkout-api', 'sa:payments/checkout-sa', {
      cutId: 'automount:checkout-api',
      kind: 'USES_SERVICE_ACCOUNT',
      layer: 'workload',
      remediationKind: 'disable-automount',
      remediationCost: 4,
    }),
    makeEdge('e4', 'sa:payments/checkout-sa', 'role:cluster/checkout-admin', {
      cutId: 'crb:checkout-admin',
      kind: 'BOUND_TO_ROLE',
      layer: 'rbac',
      remediationKind: 'remove-binding',
      remediationCost: 2,
    }),
    makeEdge('e5', 'role:cluster/checkout-admin', 'tz:cluster-admin', {
      cutId: 'nonrem:admin',
      kind: 'DIRECT_CLUSTER_ADMIN',
      layer: 'rbac',
      remediable: false,
      remediationKind: 'none',
    }),
    makeEdge('e6', 'sa:payments/checkout-sa', 'cloud:billing-admin', {
      cutId: 'irsa:checkout-billing',
      kind: 'IRSA_ASSUME_CLOUD_ROLE',
      layer: 'cloud',
      remediationKind: 'pin-irsa-trust',
      remediationCost: 3,
    }),
    makeEdge('e7', 'cloud:billing-admin', 'tz:cloud-admin', {
      cutId: 'cloud-admin:billing',
      kind: 'CLOUD_ADMIN_TAKEOVER',
      layer: 'cloud',
      remediationKind: 'least-privilege-cloud-iam',
      remediationCost: 8,
    }),
    // Container escape branch: harden-priv (cost=6) -> node-root
    makeEdge('e8', 'wl:payments/deployment/checkout-api', 'node:worker-1', {
      cutId: 'harden:checkout-priv',
      kind: 'CE_PRIVILEGED',
      layer: 'container-escape',
      remediationKind: 'harden-workload',
      remediationCost: 6,
    }),
    makeEdge('e9', 'node:worker-1', 'tz:node-root', {
      cutId: 'nonrem:node',
      kind: 'NODE_ROOT_TAKEOVER',
      layer: 'container-escape',
      remediable: false,
      remediationKind: 'none',
    }),
  ];

  const graph: CompiledGraph = {
    name: 'worked-zero-day',
    nodes,
    edges,
    stats: {
      resourcesParsed: 10,
      namespaces: 1,
      workloads: 1,
      principals: 1,
      roles: 1,
      secrets: 0,
      cloudRoles: 1,
      tierZeroCount: 3,
      internetExposedCount: 1,
      parseMs: 0.1,
      compileMs: 0.1,
    },
    warnings: [],
  };

  const nodeCache = new Map(nodes.map((n) => [n.id, n]));
  const edgeCache = new Map(edges.map((e) => [e.id, e]));
  const cutFromMap = new Map<string, string[]>();
  for (const e of edges) {
    const arr = cutFromMap.get(e.cutId) ?? [];
    if (!arr.includes(e.from)) arr.push(e.from);
    cutFromMap.set(e.cutId, arr);
  }
  return { graph, nodeCache, edgeCache, cutFromMap };
}

describe('Module 3: Cost Model & Weighted Dinic Min-Cut', () => {
  it('computes operational costs, zero-day Infinity, blast-radius scaling, overrides, and virtual-patch-only mode', () => {
    expect(DEFAULT_REMEDIATION_BASE_COSTS['disable-automount']).toBe(1.5);
    expect(DEFAULT_REMEDIATION_BASE_COSTS['remove-binding']).toBe(2.0);
    expect(DEFAULT_REMEDIATION_BASE_COSTS['apply-network-policy']).toBe(4.0);
    expect(DEFAULT_REMEDIATION_BASE_COSTS['restrict-ingress']).toBe(30.0);
    expect(DEFAULT_REMEDIATION_BASE_COSTS['isolate-node']).toBe(40.0);

    const edges: GraphEdge[] = [
      makeEdge('e-zero', 'gate:1', 'wl:1', {
        cutId: 'pkg-upgrade:0day',
        remediationKind: 'upgrade-package',
        patchAvailable: false,
      }),
      makeEdge('e-patch', 'gate:2', 'wl:2', {
        cutId: 'pkg-upgrade:minor',
        remediationKind: 'upgrade-package',
        patchAvailable: true,
      }),
      makeEdge('e-vpatch', 'entry:internet', 'gate:1', {
        cutId: 'vpatch:netpol:1',
        remediationKind: 'apply-network-policy',
        isVirtualPatch: true,
      }),
      // Shared role cut touching 6 workloads (tests 1 + 0.25 * ln(1 + blastRadiusCount) scaling)
      ...Array.from({ length: 6 }, (_, i) =>
        makeEdge(`e-shared-${i}`, `sa:ns/sa-${i}`, 'role:cluster/shared', {
          cutId: 'rule:shared-role',
          remediationKind: 'narrow-role-rule',
        })
      ),
      makeEdge('e-single', 'sa:ns/sa-only', 'role:cluster/single', {
        cutId: 'rule:single-role',
        remediationKind: 'narrow-role-rule',
      }),
    ];

    const specs = computeCutCostSpecs(edges);
    expect(specs.get('pkg-upgrade:0day')!.effectiveCost).toBe(Number.POSITIVE_INFINITY);
    expect(specs.get('pkg-upgrade:0day')!.patchAvailable).toBe(false);
    expect(specs.get('pkg-upgrade:minor')!.effectiveCost).toBeGreaterThan(0);
    expect(specs.get('vpatch:netpol:1')!.isVirtualPatch).toBe(true);
    expect(inferCutCategory(edges[2])).toBe('virtual-patch');

    // Blast radius scaling: shared role touching 6 SAs costs more than single-SA role
    const sharedCost = specs.get('rule:shared-role')!.effectiveCost;
    const singleCost = specs.get('rule:single-role')!.effectiveCost;
    expect(sharedCost).toBeGreaterThan(singleCost);

    // virtualPatchOnly forces software-patch cuts to Infinity while preserving virtual patches
    const vpOnlySpecs = computeCutCostSpecs(edges, { virtualPatchOnly: true });
    expect(vpOnlySpecs.get('pkg-upgrade:minor')!.effectiveCost).toBe(Number.POSITIVE_INFINITY);
    expect(Number.isFinite(vpOnlySpecs.get('vpatch:netpol:1')!.effectiveCost)).toBe(true);

    // costOverrides take exact precedence
    const overridden = computeCutCostSpecs(edges, { costOverrides: { 'vpatch:netpol:1': 1.25 } });
    expect(overridden.get('vpatch:netpol:1')!.effectiveCost).toBe(1.25);

    // Path risk weighting hierarchy: Internet+KEV (100) > CI/CD (40) > Internet (25) > Internal Critical (5)
    const { nodeCache, edgeCache } = buildWorkedZeroDayGraph();
    const kevRisk = computePathRiskWeight(
      {
        entryId: 'entry:internet',
        targetId: 'tz:cluster-admin',
        isToxic: true,
        edgeIds: ['e1', 'e2', 'e2b', 'e3', 'e4', 'e5'],
      },
      edgeCache,
      nodeCache
    );
    const internalRisk = computePathRiskWeight(
      {
        entryId: 'wl:payments/deployment/checkout-api',
        targetId: 'tz:cluster-admin',
        isToxic: false,
        edgeIds: ['e3', 'e4', 'e5'],
      },
      edgeCache,
      nodeCache
    );
    expect(kevRisk).toBe(100);
    expect(internalRisk).toBe(5);
  });

  it('computes exact global min-cut via integer-scaled Dinic and detects unremediable all-INF paths', () => {
    const { edgeCache } = buildWorkedZeroDayGraph();
    const specs = computeCutCostSpecs(edgeCache.values());
    const adj = buildWeightedCapacityGraph(edgeCache.values(), new Set(), specs);

    // Global min-cut from {entry:internet, checkout-api} -> {cluster-admin, cloud-admin, node-root}
    // Exact global optimum is automount(4) + harden-priv(6) = 10!
    const dinic = computeMultiTerminalWeightedDinicMinCut(
      adj,
      ['entry:internet', 'wl:payments/deployment/checkout-api'],
      ['tz:cluster-admin', 'tz:cloud-admin', 'tz:node-root']
    );
    expect(dinic.unremediable).toBe(false);
    expect(dinic.maxFlow).toBe(10);
    expect(dinic.saturatedCutIds.has('automount:checkout-api')).toBe(true);
    expect(dinic.saturatedCutIds.has('harden:checkout-priv')).toBe(true);

    // Single pair with all-INF unbreakable path -> unremediable = true
    const infEdges = [
      makeEdge('i1', 'wl:a', 'node:1', { cutId: '0day', remediable: false, patchAvailable: false }),
      makeEdge('i2', 'node:1', 'tz:node-root', { cutId: 'nr', remediable: false }),
    ];
    const infAdj = buildWeightedCapacityGraph(infEdges, new Set(), computeCutCostSpecs(infEdges));
    const infRes = computeWeightedDinicMinCut(infAdj, 'wl:a', 'tz:node-root');
    expect(infRes.unremediable).toBe(true);
    expect(infRes.maxFlow).toBe(Number.POSITIVE_INFINITY);
  });
});

describe('Module 3: Cost-Aware Safe-CELF & Zero-Day Virtual Patching on Relate 1.5.0', () => {
  it('triage selects NetPol virtual patch Step 1 while min-cost backward-prunes to exact Dinic optimum (totalCost=10)', async () => {
    const { graph, nodeCache, edgeCache, cutFromMap } = buildWorkedZeroDayGraph();
    const driver = new NativeRelateDriver(':memory:');
    await ingestGraphToRelate(driver, graph, { includeFulltext: false, slim: true });

    // Mode 1: 'triage' -> Step 1 MUST neutralize 100% of Internet+ZeroDay toxic risk via vpatch:netpol (w=5, NOT ingress w=30!)
    const triageRes = await runCostAwareMinimalCut(
      driver,
      nodeCache,
      edgeCache,
      cutFromMap,
      null,
      { objective: 'triage' }
    );
    expect(triageRes.steps.length).toBeGreaterThanOrEqual(3);
    expect(triageRes.steps[0].cutId).toBe('vpatch:netpol-waf-checkout');
    expect(triageRes.steps[0].isVirtualPatch).toBe(true);
    expect(triageRes.steps[0].phase).toBe('immediate-virtual-patch');
    expect(triageRes.steps[0].pathsBrokenThisStep).toBe(3); // All 3 Internet+ZeroDay paths severed!
    expect(triageRes.steps.some((s) => s.cutId === 'ing:checkout-public')).toBe(false);
    expect(triageRes.steps.some((s) => s.cutId === 'pkg-upgrade:CVE-2026-ZERO-DAY')).toBe(false);
    expect(triageRes.immediateVirtualPatches.map((s) => s.cutId)).toContain(
      'vpatch:netpol-waf-checkout'
    );
    expect(triageRes.totalRiskAfter).toBe(0);
    expect(triageRes.unremediablePairIds).toHaveLength(0);

    // Mode 2: 'min-cost' -> backward-prunes vpatch:netpol to exact global optimum [automount (4), harden-priv (6)] = 10!
    const minCostRes = await runCostAwareMinimalCut(
      driver,
      nodeCache,
      edgeCache,
      cutFromMap,
      null,
      { objective: 'min-cost' }
    );
    const chosenCuts = new Set(minCostRes.steps.map((s) => s.cutId));
    expect(chosenCuts).toEqual(new Set(['automount:checkout-api', 'harden:checkout-priv']));
    expect(minCostRes.totalCost).toBe(10);
    expect(minCostRes.totalRiskAfter).toBe(0);

    // Cross-check exact equality against Dinic!
    const dinic = computeMultiTerminalWeightedDinicMinCut(
      buildWeightedCapacityGraph(edgeCache.values(), new Set(), computeCutCostSpecs(edgeCache.values())),
      ['entry:internet', 'wl:payments/deployment/checkout-api'],
      ['tz:cluster-admin', 'tz:cloud-admin', 'tz:node-root']
    );
    expect(minCostRes.totalCost).toBe(dinic.maxFlow);
  });

  it('quarantines unbreakable all-INF parallel bypass into unremediablePairIds cleanly without looping', async () => {
    const nodes: GraphNode[] = [
      makeNode('wl:unbreakable', 'Workload', { isEntryPoint: true }),
      makeNode('wl:fixable', 'Workload', { isEntryPoint: true }),
      makeNode('sa:fixable-sa', 'Principal'),
      makeNode('node:unbreakable-host', 'Node'),
      makeNode('tz:node-root', 'CrownJewel', { tierZero: true }),
      makeNode('tz:cluster-admin', 'CrownJewel', { tierZero: true }),
    ];
    const edges: GraphEdge[] = [
      // Parallel bypass on wl:unbreakable: 1 remediable edge AND 1 all-INF unbreakable bypass!
      makeEdge('u1', 'wl:unbreakable', 'sa:fixable-sa', {
        cutId: 'am:unbreakable',
        remediationKind: 'disable-automount',
        remediationCost: 2,
      }),
      makeEdge('u2', 'wl:unbreakable', 'node:unbreakable-host', {
        cutId: '0day:kernel-unpatchable',
        kind: 'CVE_CONTAINER_ESCAPE',
        layer: 'vulnerability',
        remediable: false,
        patchAvailable: false,
      }),
      makeEdge('u3', 'node:unbreakable-host', 'tz:node-root', {
        cutId: 'nonrem:node-root',
        kind: 'NODE_ROOT_TAKEOVER',
        remediable: false,
        remediationKind: 'none',
      }),
      // Cleanly fixable workload
      makeEdge('f1', 'wl:fixable', 'sa:fixable-sa', {
        cutId: 'am:fixable',
        remediationKind: 'disable-automount',
        remediationCost: 1.5,
      }),
      makeEdge('f2', 'sa:fixable-sa', 'tz:cluster-admin', {
        cutId: 'crb:shared-admin',
        remediationKind: 'remove-binding',
        remediationCost: 2,
      }),
    ];

    const graph: CompiledGraph = {
      name: 'unremediable-trap',
      nodes,
      edges,
      stats: {
        resourcesParsed: 5,
        namespaces: 1,
        workloads: 2,
        principals: 1,
        roles: 0,
        secrets: 0,
        cloudRoles: 0,
        tierZeroCount: 2,
        internetExposedCount: 0,
        parseMs: 0.1,
        compileMs: 0.1,
      },
      warnings: [],
    };
    const driver = new NativeRelateDriver(':memory:');
    await ingestGraphToRelate(driver, graph, { includeFulltext: false, slim: true });

    const nodeCache = new Map(nodes.map((n) => [n.id, n]));
    const edgeCache = new Map(edges.map((e) => [e.id, e]));
    const cutFromMap = new Map<string, string[]>();
    for (const e of edges) {
      const arr = cutFromMap.get(e.cutId) ?? [];
      if (!arr.includes(e.from)) arr.push(e.from);
      cutFromMap.set(e.cutId, arr);
    }

    const res = await runCostAwareMinimalCut(driver, nodeCache, edgeCache, cutFromMap, null, {
      objective: 'min-cost',
    });
    expect(res.unremediablePairIds).toContain('wl:unbreakable=>tz:node-root');
    // Fixable workload + cluster-admin branch MUST still be completely remediated!
    expect(res.steps.some((s) => s.cutId === 'crb:shared-admin')).toBe(true);
    expect(res.elapsedMs).toBeLessThan(2000);
  });

  it('simulateZeroDayVirtualPatch discovers virtual patches in speculative MVCC and leaves 0 mutations after ROLLBACK', async () => {
    const yaml = `
apiVersion: v1
kind: ServiceAccount
metadata: { name: app-sa, namespace: prod }
---
apiVersion: apps/v1
kind: Deployment
metadata: { name: web-gateway, namespace: prod }
spec:
  template:
    spec:
      serviceAccountName: app-sa
      containers:
        - name: web
          image: acme/web-gateway:1.0.0
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: { name: web-cluster-admin }
subjects: [{ kind: ServiceAccount, name: app-sa, namespace: prod }]
roleRef: { kind: ClusterRole, name: cluster-admin, apiGroup: rbac.authorization.k8s.io }
`;
    const compiled = compileClusterGraph('zd-sim', [{ filename: 'app.yaml', content: yaml }]);
    const driver = new NativeRelateDriver(':memory:');
    await ingestGraphToRelate(driver, compiled, { includeFulltext: false, slim: false });

    // Attach Plane-B :SbomEntity image -> package (pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1)
    await driver.query(CYPHER_QUERIES.createSbomIdIndex);
    const wlNode = compiled.nodes.find((n) => n.label === 'Workload')!;
    await driver.executeBatch([
      {
        cypher: `
          CREATE (img:SbomEntity:Image {id: 'img:acme/web-gateway:1.0.0', name: 'web-gateway'})
          CREATE (pkg:SbomEntity:Package {id: 'pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1', name: 'log4j-core', purl: 'pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1', version: '2.14.1'})
          CREATE (img)-[:CONTAINS_PKG {direct: true, depth: 1, runtimeScope: 'runtime'}]->(pkg)
          WITH img
          MATCH (w:Asset {id: $wlId})
          CREATE (w)-[:RUNS_IMAGE {containerName: 'web', matchTier: 2}]->(img)
        `,
        params: { wlId: wlNode.id },
      },
    ]);

    const nodesBefore = Number(
      (await driver.query('MATCH (n:Asset) RETURN count(n) AS n')).rows[0].n
    );
    const edgesBefore = Number(
      (await driver.query('MATCH ()-[r:ATTACK]->() RETURN count(r) AS n')).rows[0].n
    );

    const nodeCache = new Map(compiled.nodes.map((n) => [n.id, n]));
    const edgeCache = new Map(compiled.edges.map((e) => [e.id, e]));

    // 1. RCE zero-day matched via Plane-B PURL prefix
    const rceReport = await simulateZeroDayVirtualPatch(driver, nodeCache, edgeCache, {
      cveId: 'CVE-2021-44228',
      purlPrefix: 'pkg:maven/org.apache.logging.log4j/log4j-core',
      exploitClass: 'RCE',
      virtualPatchOnly: true,
    });
    expect(rceReport.affectedWorkloadIds).toEqual([wlNode.id]);
    expect(rceReport.exposedPathsBefore).toBeGreaterThan(0);
    expect(rceReport.exposedPathsAfter).toBe(0);
    expect(rceReport.mitigationConfidence).toBe('EXACT_GRAPH_CUT');
    expect(rceReport.virtualPatchSteps.length).toBeGreaterThan(0);

    // 2. Container-escape zero-day -> DEFENSE_IN_DEPTH_HOST
    const ceReport = await simulateZeroDayVirtualPatch(driver, nodeCache, edgeCache, {
      cveId: 'CVE-2024-21626',
      workloadIds: [wlNode.id],
      exploitClass: 'CONTAINER_ESCAPE',
      virtualPatchOnly: true,
    });
    expect(ceReport.exposedPathsAfter).toBe(0);
    expect(ceReport.mitigationConfidence).toBe('DEFENSE_IN_DEPTH_HOST');
    expect(ceReport.virtualPatchSteps.some((s) => s.remediationKind === 'enforce-runtime-mac')).toBe(
      true
    );

    // 3. K8S_CLUSTER_NET_RCE (IngressNightmare CVE-2025-1974 webhook :8443 virtual patch):
    // When controller SA/CRB cannot be revoked without breaking ingress routing (high operational cost),
    // the cost-aware solver automatically discovers the NetworkPolicy :8443 virtual patch!
    const highCostOverrides: Record<string, number> = {};
    for (const e of compiled.edges) {
      if (e.remediable) highCostOverrides[e.cutId] = 25;
    }
    const webhookReport = await simulateZeroDayVirtualPatch(driver, nodeCache, edgeCache, {
      cveId: 'CVE-2025-1974',
      workloadIds: [wlNode.id],
      exploitClass: 'K8S_CLUSTER_NET_RCE',
      virtualPatchOnly: true,
      costOverrides: highCostOverrides,
    });
    expect(webhookReport.exposedPathsAfter).toBe(0);
    expect(webhookReport.mitigationConfidence).toBe('EXACT_GRAPH_CUT');
    expect(webhookReport.virtualPatchSteps[0].cutId).toContain('vpatch:netpol-8443:');

    // Verify ZERO mutations leaked into Relate store after all 3 speculative rollbacks!
    const nodesAfter = Number(
      (await driver.query('MATCH (n:Asset) RETURN count(n) AS n')).rows[0].n
    );
    const edgesAfter = Number(
      (await driver.query('MATCH ()-[r:ATTACK]->() RETURN count(r) AS n')).rows[0].n
    );
    expect(nodesAfter).toBe(nodesBefore);
    expect(edgesAfter).toBe(edgesBefore);
  });

  it('uses parallel 2-cut lookahead and Dinic Phi_w(c) to break a 3-way parallel zero-gain bypass at minimum cost', async () => {
    // Entry -> Workload -> 3 parallel container escapes (costs 2, 3, 25) -> Node -> tz:node-root
    // Plus a single cheaper upstream automount/isolation? No — here all 3 escapes must be cut OR a 2-cut diamond
    // Compare 2 branches:
    //   Branch A (cost 2 + cost 3 = 5) vs Branch B (single shared upstream cut? Let's test 2 parallel diamonds:
    //   wl:d1 has 2 redundant escapes: priv (cost=6) + docker.sock (cost=4) -> node:1 -> tz:node-root
    //   cutting either alone breaks 0 paths (zero-marginal-gain regime!), so 2-cut lookahead MUST pick them cleanly!)
    const nodes: GraphNode[] = [
      makeNode('wl:dind', 'Workload', { isEntryPoint: true }),
      makeNode('node:worker-1', 'Node'),
      makeNode('tz:node-root', 'CrownJewel', { tierZero: true }),
    ];
    const edges: GraphEdge[] = [
      makeEdge('d1', 'wl:dind', 'node:worker-1', {
        cutId: 'harden:dind:priv',
        kind: 'CE_PRIVILEGED',
        layer: 'container-escape',
        remediationKind: 'harden-workload',
        remediationCost: 6,
      }),
      makeEdge('d2', 'wl:dind', 'node:worker-1', {
        cutId: 'harden:dind:sock',
        kind: 'CE_RUNTIME_SOCKET',
        layer: 'container-escape',
        remediationKind: 'harden-workload',
        remediationCost: 4,
      }),
      makeEdge('d3', 'node:worker-1', 'tz:node-root', {
        cutId: 'nonrem:worker-1',
        kind: 'NODE_ROOT_TAKEOVER',
        layer: 'container-escape',
        remediable: false,
        remediationKind: 'none',
      }),
    ];
    const graph: CompiledGraph = {
      name: 'dual-escape-zero-gain',
      nodes,
      edges,
      stats: {
        resourcesParsed: 2,
        namespaces: 1,
        workloads: 1,
        principals: 0,
        roles: 0,
        secrets: 0,
        cloudRoles: 0,
        tierZeroCount: 1,
        internetExposedCount: 0,
        parseMs: 0.1,
        compileMs: 0.1,
      },
      warnings: [],
    };
    const driver = new NativeRelateDriver(':memory:');
    await ingestGraphToRelate(driver, graph, { includeFulltext: false, slim: true });
    const nodeCache = new Map(nodes.map((n) => [n.id, n]));
    const edgeCache = new Map(edges.map((e) => [e.id, e]));
    const cutFromMap = new Map<string, string[]>([
      ['harden:dind:priv', ['wl:dind']],
      ['harden:dind:sock', ['wl:dind']],
      ['nonrem:worker-1', ['node:worker-1']],
    ]);

    const res = await runCostAwareMinimalCut(driver, nodeCache, edgeCache, cutFromMap, null, {
      objective: 'min-cost',
    });
    expect(res.steps).toHaveLength(2);
    expect(res.steps[0].cutId).toBe('harden:dind:sock'); // lower-cost lead cut first!
    expect(res.steps[1].cutId).toBe('harden:dind:priv');
    expect(res.totalCost).toBe(10);
    expect(res.totalRiskAfter).toBe(0);
  });
});

describe('Module 3: Speculative MVCC Admission / PR Borrow-Checker', () => {
  it('catches non-local NetworkPolicy deletion and ClusterRole aggregation hijack with zero baseline mutation', async () => {
    const baselineYaml = `
apiVersion: v1
kind: Namespace
metadata: { name: prod }
---
apiVersion: v1
kind: ServiceAccount
metadata: { name: api-sa, namespace: prod }
---
apiVersion: v1
kind: Pod
metadata:
  name: public-api
  namespace: prod
  labels: { app: api }
spec:
  serviceAccountName: api-sa
  containers: [{ name: c, image: nginx:1.27 }]
---
apiVersion: v1
kind: Service
metadata: { name: api-lb, namespace: prod }
spec:
  type: LoadBalancer
  selector: { app: api }
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: { name: deny-all-ingress, namespace: prod }
spec:
  podSelector: {}
  policyTypes: ["Ingress"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: { name: api-admin-bind }
subjects: [{ kind: ServiceAccount, name: api-sa, namespace: prod }]
roleRef: { kind: ClusterRole, name: cluster-admin, apiGroup: rbac.authorization.k8s.io }
---
apiVersion: v1
kind: ServiceAccount
metadata: { name: reader-sa, namespace: prod }
---
apiVersion: v1
kind: Pod
metadata: { name: reader-pod, namespace: prod }
spec:
  serviceAccountName: reader-sa
  containers: [{ name: c, image: alpine }]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: { name: agg-reader }
aggregationRule:
  clusterRoleSelectors:
    - matchLabels: { "kubecut.io/agg-reader": "true" }
rules: []
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: { name: bind-agg-reader }
subjects: [{ kind: ServiceAccount, name: reader-sa, namespace: prod }]
roleRef: { kind: ClusterRole, name: agg-reader, apiGroup: rbac.authorization.k8s.io }
`;
    const baseInputs = [{ filename: 'baseline.yaml', content: baselineYaml }];
    const compiled = compileClusterGraph('borrow-base', baseInputs);
    const driver = new NativeRelateDriver(':memory:');
    await ingestGraphToRelate(driver, compiled, { includeFulltext: false, slim: true });

    const checker = new RelateSpeculativeBorrowChecker(driver, compiled, baseInputs);
    await checker.initialize();

    const baseNodeCount = Number(
      (await driver.query('MATCH (n:Asset) RETURN count(n) AS n')).rows[0].n
    );
    const baseEdgeCount = Number(
      (await driver.query('MATCH ()-[r:ATTACK]->() RETURN count(r) AS n')).rows[0].n
    );

    // 1. Safe new Pod with no privileges -> PASS + fast-path short-circuit!
    const safePodYaml = `
apiVersion: v1
kind: Pod
metadata: { name: harmless-worker, namespace: prod }
spec:
  automountServiceAccountToken: false
  containers: [{ name: c, image: busybox }]
`;
    const safeVerdict = await checker.checkManifests([
      { filename: 'safe.yaml', content: safePodYaml },
    ]);
    expect(safeVerdict.verdict).toBe('PASS');
    expect(safeVerdict.introducedPaths).toHaveLength(0);

    // 2. Non-local NetworkPolicy deletion -> exposes public-api behind LoadBalancer to entry:internet -> FAIL (new Toxic Combination!)
    const netpolDeleteVerdict = await checker.checkManifests([], {
      deletedKeys: ['NetworkPolicy/prod/deny-all-ingress'],
    });
    expect(netpolDeleteVerdict.verdict).toBe('FAIL');
    expect(netpolDeleteVerdict.introducedToxicCount).toBeGreaterThanOrEqual(1);
    expect(
      netpolDeleteVerdict.introducedPaths.some((p) => p.entryId === 'entry:internet')
    ).toBe(true);
    expect(netpolDeleteVerdict.suggestedImmediateFix).not.toBeNull();

    // 3. Non-local ClusterRole aggregation hijack -> adding child ClusterRole with matching label escalates reader-pod -> cluster-admin!
    const aggHijackYaml = `
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: evil-agg-extension
  labels: { "kubecut.io/agg-reader": "true" }
rules:
  - apiGroups: [""]
    resources: ["nodes/proxy"]
    verbs: ["get", "create"]
`;
    const aggVerdict = await checker.checkManifests([
      { filename: 'agg-pr.yaml', content: aggHijackYaml },
    ]);
    expect(aggVerdict.verdict).toBe('FAIL');
    expect(
      aggVerdict.introducedPaths.some(
        (p) => p.entryId.includes('reader-pod') && p.targetId === 'tz:cluster-admin'
      )
    ).toBe(true);

    // Confirm zero baseline mutations after all speculative checks
    expect(Number((await driver.query('MATCH (n:Asset) RETURN count(n) AS n')).rows[0].n)).toBe(
      baseNodeCount
    );
    expect(
      Number((await driver.query('MATCH ()-[r:ATTACK]->() RETURN count(r) AS n')).rows[0].n)
    ).toBe(baseEdgeCount);

    // 4. Commit the agg hijack delta and verify epoch increments & subsequent identical delta passes
    const { delta, proposedDocs } = checker.computeManifestDelta([
      { filename: 'agg-pr.yaml', content: aggHijackYaml },
    ]);
    const commitRes = await checker.applyCommittedDelta(delta, { upsertDocs: proposedDocs });
    expect(commitRes.epoch).toBe(1);
    const afterCommitVerdict = await checker.checkManifests([
      { filename: 'agg-pr.yaml', content: aggHijackYaml },
    ]);
    expect(afterCommitVerdict.verdict).toBe('PASS');
    expect(ClusterDocumentIndex.getResourceKey(proposedDocs[0])).toBe(
      'ClusterRole/cluster/evil-agg-extension'
    );
  });

  it('handles 40 concurrent speculative checks across 4 workers with 0 conflicts and 100% atomic rollback', async () => {
    // Build a 1,000-node baseline cluster in memory
    const nodes: GraphNode[] = [
      makeNode('tz:cluster-admin', 'CrownJewel', { tierZero: true }),
      makeNode('role:admin', 'Role'),
      makeNode('role:viewer', 'Role'),
    ];
    const edges: GraphEdge[] = [
      makeEdge('e_admin_tz', 'role:admin', 'tz:cluster-admin', {
        cutId: 'rule:admin',
        remediable: true,
      }),
    ];
    for (let i = 0; i < 400; i++) {
      nodes.push(makeNode(`wl:ns/app-${i}`, 'Workload', { isEntryPoint: true }));
      nodes.push(makeNode(`sa:ns/sa-${i}`, 'Principal'));
      edges.push(
        makeEdge(`e_am_${i}`, `wl:ns/app-${i}`, `sa:ns/sa-${i}`, {
          cutId: `am:${i}`,
          kind: 'USES_SERVICE_ACCOUNT',
          layer: 'workload',
          remediationKind: 'disable-automount',
        })
      );
    }

    const graph: CompiledGraph = {
      name: 'concurrent-borrow',
      nodes,
      edges,
      stats: {
        resourcesParsed: 800,
        namespaces: 1,
        workloads: 400,
        principals: 400,
        roles: 2,
        secrets: 0,
        cloudRoles: 0,
        tierZeroCount: 1,
        internetExposedCount: 0,
        parseMs: 0.1,
        compileMs: 0.1,
      },
      warnings: [],
    };

    const driver = new NativeRelateDriver(':memory:');
    await ingestGraphToRelate(driver, graph, { includeFulltext: false, slim: true });
    driver.openPool(4);

    const checker = new RelateSpeculativeBorrowChecker(driver, graph);
    await checker.initialize();

    const nodesBefore = Number(
      (await driver.query('MATCH (n:Asset) RETURN count(n) AS n')).rows[0].n
    );
    const edgesBefore = Number(
      (await driver.query('MATCH ()-[r:ATTACK]->() RETURN count(r) AS n')).rows[0].n
    );

    const tasks = Array.from({ length: 40 }, (_, i) => {
      const risky = i % 2 === 0;
      const saId = `sa:ns/sa-${i}`;
      const targetRole = risky ? 'role:admin' : 'role:viewer';
      return checker.checkDelta({
        resourceKey: `ClusterRoleBinding/cluster/req-${i}`,
        removeNodeIds: [],
        removeEdges: [],
        upsertNodes: [],
        addEdges: [
          makeEdge(`conc_e_${i}`, saId, targetRole, {
            cutId: `crb:req-${i}`,
            kind: 'BOUND_TO_ROLE',
            layer: 'rbac',
            remediationKind: 'remove-binding',
          }),
        ],
      });
    });

    const verdicts = await Promise.all(tasks);
    const fails = verdicts.filter((v) => v.verdict === 'FAIL');
    const passes = verdicts.filter((v) => v.verdict === 'PASS');

    expect(fails).toHaveLength(20);
    expect(passes).toHaveLength(20);
    expect(passes.every((v) => v.shortCircuited)).toBe(true);
    expect(verdicts.every((v) => !v.statementTimeoutHit)).toBe(true);

    // 100% atomic rollback verification: identical node & edge counts!
    const nodesAfter = Number(
      (await driver.query('MATCH (n:Asset) RETURN count(n) AS n')).rows[0].n
    );
    const edgesAfter = Number(
      (await driver.query('MATCH ()-[r:ATTACK]->() RETURN count(r) AS n')).rows[0].n
    );
    expect(nodesAfter).toBe(nodesBefore);
    expect(edgesAfter).toBe(edgesBefore);
  });
});

interface PlanNodeShape {
  operator: string;
  details: string;
  children?: PlanNodeShape[];
}

function collectLeafOperators(node: PlanNodeShape | undefined, out: PlanNodeShape[] = []): PlanNodeShape[] {
  if (!node) return out;
  if (!node.children || node.children.length === 0) {
    out.push(node);
  } else {
    for (const ch of node.children) collectLeafOperators(ch, out);
  }
  return out;
}

describe('Relate 1.5.0 Query-Planner CI Contract Test (10k Dual-Layer)', () => {
  it('PROFILE verifies 0 CartesianProduct warnings, NodeByLabelScan(:TierZero) leaf, and <15ms latency', async () => {
    const driver = new NativeRelateDriver(':memory:');
    await driver.query(CYPHER_QUERIES.createIdIndex);
    await driver.query(CYPHER_QUERIES.createSbomIdIndex);

    // Construct a 10,000-node Dual-Layer graph (1,500 core :Asset + 8,500 Plane-B :SbomEntity)
    const wlCount = 675;
    const saCount = 375;
    const roleCount = 225;
    const cloudCount = 150;
    const nodeCount = 70;
    const imgCount = 500;
    const pkgCount = 6500;
    const cveCount = 1500;

    const coreRows: string[] = [
      ['tz:cluster-admin', 'CrownJewel,TierZero', '1', '0', '0'].join(US),
      ['tz:node-root', 'CrownJewel,TierZero', '1', '0', '0'].join(US),
      ['tz:cloud-admin', 'CrownJewel,TierZero', '1', '0', '0'].join(US),
      ['tz:cluster-secrets', 'CrownJewel,TierZero', '1', '0', '0'].join(US),
      ['entry:internet', 'EntryPoint,AttackEntry', '0', '1', '1'].join(US),
    ];
    for (let i = 0; i < wlCount; i++) {
      coreRows.push([`wl:ns${i % 40}/app-${i}`, 'Workload,AttackEntry', '0', '1', i % 10 === 0 ? '1' : '0'].join(US));
    }
    for (let i = 0; i < saCount; i++) coreRows.push([`sa:ns${i % 40}/sa-${i}`, 'Principal', '0', '0', '0'].join(US));
    for (let i = 0; i < roleCount; i++) coreRows.push([`role:r-${i}`, 'Role', '0', '0', '0'].join(US));
    for (let i = 0; i < cloudCount; i++) coreRows.push([`cloud:cr-${i}`, 'CloudRole', '0', '0', '0'].join(US));
    for (let i = 0; i < nodeCount; i++) coreRows.push([`node:w-${i}`, 'Node', '0', '0', '0'].join(US));

    const attackEdgeRows: string[] = [];
    let eid = 0;
    for (let i = 0; i < wlCount; i++) {
      if (i % 10 === 0) attackEdgeRows.push([`ea_${++eid}`, 'entry:internet', `wl:ns${i % 40}/app-${i}`, `ing:${i}`].join(US));
      attackEdgeRows.push([`ea_${++eid}`, `wl:ns${i % 40}/app-${i}`, `sa:ns${(i % saCount) % 40}/sa-${i % saCount}`, `am:${i}`].join(US));
      if (i % 50 === 0) attackEdgeRows.push([`ea_${++eid}`, `wl:ns${i % 40}/app-${i}`, `node:w-${i % nodeCount}`, `ce:${i}`].join(US));
    }
    for (let i = 0; i < nodeCount; i++) attackEdgeRows.push([`ea_${++eid}`, `node:w-${i}`, 'tz:node-root', `nr:${i}`].join(US));
    for (let i = 0; i < saCount; i++) {
      attackEdgeRows.push([`ea_${++eid}`, `sa:ns${i % 40}/sa-${i}`, `role:r-${i % roleCount}`, `rb:${i}`].join(US));
      if (i % 10 === 0) attackEdgeRows.push([`ea_${++eid}`, `sa:ns${i % 40}/sa-${i}`, `cloud:cr-${i % cloudCount}`, `irsa:${i}`].join(US));
    }
    for (let i = 0; i < roleCount; i++) {
      if (i % 20 === 0) attackEdgeRows.push([`ea_${++eid}`, `role:r-${i}`, i % 40 === 0 ? 'tz:cluster-admin' : 'tz:cluster-secrets', `rl:${i}`].join(US));
    }
    for (let i = 0; i < cloudCount; i++) {
      if (i % 15 === 0) attackEdgeRows.push([`ea_${++eid}`, `cloud:cr-${i}`, 'tz:cloud-admin', `ca:${i}`].join(US));
    }

    const sbomRows: string[] = [];
    for (let i = 0; i < imgCount; i++) {
      sbomRows.push([`img:sha256-${i}`, 'Image', 'Image', `repo/img-${i}`, '1.0', 'oci', '', `sha256:${i}`, '', '0', '0', '0', '1', '', 'unknown', '', '{}'].join(US));
    }
    for (let i = 0; i < pkgCount; i++) {
      sbomRows.push([`pkg:npm/lib-${i}@1.0.0`, 'Package', 'Package', `lib-${i}`, '1.0.0', 'npm', `pkg:npm/lib-${i}@1.0.0`, '', '', '0', '0', '0', '1', '', 'unknown', '', '{}'].join(US));
    }
    for (let i = 0; i < cveCount; i++) {
      const isKev = i % 100 === 0 ? '1' : '0';
      sbomRows.push([`cve:CVE-2025-${i}`, 'CVE', 'CVE', `CVE-2025-${i}`, '', '', '', '', `CVE-2025-${i}`, '9.8', isKev === '1' ? '0.92' : '0.02', isKev, '1', '1.0.1', 'affected', 'REMOTE_RCE', '{}'].join(US));
    }

    const wiRows: string[] = [];
    for (let i = 0; i < wlCount; i++) wiRows.push([`wl:ns${i % 40}/app-${i}`, `img:sha256-${i % imgCount}`, 'app', '1'].join(US));
    const ipRows: string[] = [];
    for (let i = 0; i < pkgCount; i++) ipRows.push([`img:sha256-${i % imgCount}`, `pkg:npm/lib-${i}@1.0.0`, '1', '1', 'runtime'].join(US));
    const pcRows: string[] = [];
    for (let i = 0; i < cveCount; i++) pcRows.push([`pkg:npm/lib-${(i * 3) % pkgCount}@1.0.0`, `cve:CVE-2025-${i}`, `pkg-upgrade:${i}`, '1', '1.0.1', 'affected', '', 'PACKAGE_PRESENT'].join(US));

    const stmts: Array<{ cypher: string; params: Record<string, unknown> }> = [
      { cypher: CYPHER_QUERIES.ingestNodesSlimBlob, params: { blob: coreRows.join(RS), rs: RS, us: US } },
      { cypher: CYPHER_QUERIES.ingestEdgesSlimBlob, params: { blob: attackEdgeRows.join(RS), rs: RS, us: US } },
    ];
    for (let i = 0; i < sbomRows.length; i += 5000) {
      stmts.push({ cypher: CYPHER_QUERIES.ingestSbomNodesBlob, params: { blob: sbomRows.slice(i, i + 5000).join(RS), rs: RS, us: US } });
    }
    stmts.push(
      { cypher: CYPHER_QUERIES.ingestSbomRunsImageBlob, params: { blob: wiRows.join(RS), rs: RS, us: US } },
      { cypher: CYPHER_QUERIES.ingestSbomContainsPkgBlob, params: { blob: ipRows.join(RS), rs: RS, us: US } },
      { cypher: CYPHER_QUERIES.ingestSbomAffectedByBlob, params: { blob: pcRows.join(RS), rs: RS, us: US } }
    );
    await driver.executeBatch(stmts);

    // Warmup
    await driver.query(CYPHER_QUERIES.shortestPathsToTierZero);

    // 1. PROFILE shortestPathsToTierZero
    const profSp = await driver.query(`PROFILE ${CYPHER_QUERIES.shortestPathsToTierZero}`);
    expect(profSp.rows.length).toBeGreaterThan(0);
    expect(profSp.elapsedMs).toBeLessThan(15);
    expect(
      (profSp.notifications ?? []).filter((n) => n.code.includes('CartesianProduct'))
    ).toHaveLength(0);
    const spRoot = (profSp.plan as { root?: PlanNodeShape } | undefined)?.root;
    const spLeaves = collectLeafOperators(spRoot);
    expect(
      spLeaves.some((l) => l.operator === 'NodeByLabelScan' && l.details.includes(':TierZero'))
    ).toBe(true);

    // 2. PROFILE checkAffectedGrouped (warm plan once to eliminate cold-CI JIT contention)
    const sampleEntries = Array.from({ length: 40 }, (_, i) => `wl:ns${i % 40}/app-${i}`);
    await driver.query(CYPHER_QUERIES.checkAffectedGrouped, {
      groups: [{ targetId: 'tz:cluster-admin', entryIds: sampleEntries }],
    });
    const profGrp = await driver.query(`PROFILE ${CYPHER_QUERIES.checkAffectedGrouped}`, {
      groups: [{ targetId: 'tz:cluster-admin', entryIds: sampleEntries }],
    });
    expect(profGrp.elapsedMs).toBeLessThan(15);
    expect(
      (profGrp.notifications ?? []).filter((n) => n.code.includes('CartesianProduct'))
    ).toHaveLength(0);

    // 3. PROFILE queryToxicReachableCves (warm plan once to eliminate cold-CI JIT contention)
    await driver.query(CYPHER_QUERIES.queryToxicReachableCves, {
      minEpss: 0.7,
      minCvss: 9.0,
      limit: 100,
    });
    const profCve = await driver.query(`PROFILE ${CYPHER_QUERIES.queryToxicReachableCves}`, {
      minEpss: 0.7,
      minCvss: 9.0,
      limit: 100,
    });
    expect(profCve.elapsedMs).toBeLessThan(75);
    expect(
      (profCve.notifications ?? []).filter((n) => n.code.includes('CartesianProduct'))
    ).toHaveLength(0);
    const cveRoot = (profCve.plan as { root?: PlanNodeShape } | undefined)?.root;
    const cveLeaves = collectLeafOperators(cveRoot);
    expect(
      cveLeaves.some((l) => l.operator === 'NodeByLabelScan' && l.details.includes(':TierZero'))
    ).toBe(true);
  });
});
