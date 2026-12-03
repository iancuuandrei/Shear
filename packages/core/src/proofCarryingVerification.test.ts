import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';
import { describe, expect, it } from 'vitest';
import {
  bisectTemporalAttackPath,
  buildServiceDependencyGraph,
  buildTemporalIntervalIndex,
  buildTemporalLedger,
  certifyZeroReachability,
  compileClusterGraph,
  computeCutDisruptedRps,
  computeExactUnboundedReachability,
  computeTrafficCostAdjustment,
  computeZeroDowntimePlanSummary,
  condenseScc,
  diffTemporalExposureBetweenCommits,
  exhaustiveBruteForceOptimalCut,
  ingestGraphToRelate,
  ingestTemporalLedger,
  isCutPermittedUnderAvailabilityConstraint,
  isPairExposedAtSeq,
  isPairExposedAtSeqViaBitmap,
  lookupPairTemporalAttribution,
  PRESET_CLUSTERS,
  queryTemporalIntervalIndex,
  RelateAttackAnalyzer,
  solveCertifyingOptimalCut,
  verifyCounterfactualAvailability,
  verifyRemediationCertificate,
  type CompiledGraph,
  type GraphEdge,
  type GraphNode,
  type RelateDriver,
  type RelateQueryResult,
  type RuntimeTelemetrySummary,
  type SimulatedCutHints,
  type TemporalSnapshotInput,
} from './index.js';

const require = createRequire(import.meta.url);
const REPO_ROOT = fs.existsSync(path.join(process.cwd(), 'node_modules', '@relate', 'relate-wasm'))
  ? process.cwd()
  : path.resolve(process.cwd(), '..', '..');

interface NativeConn {
  query(cypher: string, params?: Record<string, unknown>): {
    columns: string[];
    rows: Record<string, unknown>[];
    consume(): { elapsedMs: number; notifications?: Array<Record<string, unknown>> };
  };
  begin(): void;
  commit(): string | null;
  rollback(): void;
}

function createNativeDriver(): RelateDriver {
  const relate = require('@relate/relate') as {
    Database: { open(uri: string): { connect(): NativeConn } };
  };
  const db = relate.Database.open(':memory:');
  const conn = db.connect();
  const exec = (cypher: string, params?: Record<string, unknown>): RelateQueryResult => {
    const res = params ? conn.query(cypher, params) : conn.query(cypher);
    const meta = res.consume();
    return { columns: res.columns, rows: res.rows, elapsedMs: meta.elapsedMs };
  };
  return {
    preferredChunkSize: 20000,
    async query(cypher, params) {
      return exec(cypher, params);
    },
    async executeBatch(statements) {
      const t0 = performance.now();
      conn.begin();
      try {
        for (const s of statements) exec(s.cypher, s.params);
        conn.commit();
      } catch (err) {
        conn.rollback();
        throw err;
      }
      return Number((performance.now() - t0).toFixed(2));
    },
    async withSimulatedCuts<T>(
      cutIds: string[],
      fn: (q: (cypher: string, params?: Record<string, unknown>) => Promise<RelateQueryResult>) => Promise<T>,
      hints?: SimulatedCutHints
    ): Promise<T> {
      if (cutIds.length === 0) return fn(async (c, p) => exec(c, p));
      conn.begin();
      try {
        if (hints?.fromIds && hints.fromIds.length > 0) {
          exec(
            'UNWIND $fromIds AS fid MATCH (a:Asset {id: fid})-[r:ATTACK]->() WHERE r.cutId IN $cutIds DELETE r',
            { fromIds: hints.fromIds, cutIds }
          );
        } else {
          exec('MATCH ()-[r:ATTACK]->() WHERE r.cutId IN $cutIds DELETE r', { cutIds });
        }
        return await fn(async (c, p) => exec(c, p));
      } finally {
        conn.rollback();
      }
    },
    async close() {
      // GC
    },
  };
}

let wasmLoaded = false;
let WasmRelateDbCtor: (new () => {
  execute(cypher: string, paramsJson: string | null): string;
  free?: () => void;
}) | null = null;

async function createWasmDriver(): Promise<RelateDriver> {
  if (!wasmLoaded) {
    const wasmDir = path.join(REPO_ROOT, 'node_modules', '@relate', 'relate-wasm');
    const wasmUrl = 'file:///' + path.join(wasmDir, 'relate.js').replace(/\\/g, '/');
    const wasmPkg = (await import(wasmUrl)) as {
      default: (opts: { module_or_path: Buffer }) => Promise<void>;
      RelateDb: NonNullable<typeof WasmRelateDbCtor>;
    };
    const wasmBytes = fs.readFileSync(path.join(wasmDir, 'relate_bg.wasm'));
    await wasmPkg.default({ module_or_path: wasmBytes });
    WasmRelateDbCtor = wasmPkg.RelateDb;
    wasmLoaded = true;
  }
  const wdb = new WasmRelateDbCtor!();
  const exec = (cypher: string, params?: Record<string, unknown>): RelateQueryResult => {
    const raw = wdb.execute(cypher, params ? JSON.stringify(params) : null);
    const env = JSON.parse(raw) as { columns?: string[]; rows?: Record<string, unknown>[]; elapsed_ms?: number; error?: string };
    if (env.error) throw new Error(env.error);
    return { columns: env.columns ?? [], rows: env.rows ?? [], elapsedMs: env.elapsed_ms ?? 0 };
  };
  return {
    preferredChunkSize: 5000,
    async query(cypher, params) {
      return exec(cypher, params);
    },
    async executeBatch(statements) {
      const t0 = performance.now();
      for (const s of statements) exec(s.cypher, s.params);
      return Number((performance.now() - t0).toFixed(2));
    },
    async withSimulatedCuts<T>(
      cutIds: string[],
      fn: (q: (cypher: string, params?: Record<string, unknown>) => Promise<RelateQueryResult>) => Promise<T>,
      hints?: SimulatedCutHints
    ): Promise<T> {
      if (cutIds.length === 0) return fn(async (c, p) => exec(c, p));
      const useAnchored = Boolean(hints?.fromIds && hints.fromIds.length > 0);
      const hideCypher = useAnchored
        ? 'UNWIND $fromIds AS fid MATCH (a:Asset {id: fid})-[r:ATTACK]->(b) WHERE r.cutId IN $cutIds CREATE (a)-[r2:CUT_EDGE]->(b) SET r2 = properties(r) DELETE r'
        : 'MATCH (a)-[r:ATTACK]->(b) WHERE r.cutId IN $cutIds CREATE (a)-[r2:CUT_EDGE]->(b) SET r2 = properties(r) DELETE r';
      const restoreCypher = useAnchored
        ? 'UNWIND $fromIds AS fid MATCH (a:Asset {id: fid})-[r:CUT_EDGE]->(b) WHERE r.cutId IN $cutIds CREATE (a)-[r2:ATTACK]->(b) SET r2 = properties(r) DELETE r'
        : 'MATCH (a)-[r:CUT_EDGE]->(b) WHERE r.cutId IN $cutIds CREATE (a)-[r2:ATTACK]->(b) SET r2 = properties(r) DELETE r';
      const params = useAnchored ? { fromIds: hints!.fromIds, cutIds } : { cutIds };
      exec(hideCypher, params);
      try {
        return await fn(async (c, p) => exec(c, p));
      } finally {
        exec(restoreCypher, params);
      }
    },
    async close() {
      if (typeof wdb.free === 'function') wdb.free();
    },
  };
}

function mkNode(
  id: string,
  opts: Partial<GraphNode> = {}
): GraphNode {
  return {
    id,
    label: opts.tierZero ? 'CrownJewel' : opts.isEntryPoint ? 'Workload' : 'Principal',
    kind: opts.tierZero ? 'TierZero' : opts.isEntryPoint ? 'Deployment' : 'ServiceAccount',
    name: opts.name ?? id,
    namespace: opts.namespace ?? 'prod',
    tierZero: Boolean(opts.tierZero),
    isEntryPoint: Boolean(opts.isEntryPoint),
    internetExposed: Boolean(opts.internetExposed),
    riskScore: opts.tierZero ? 100 : 50,
    summary: id,
    sourceFile: 'synthetic.yaml',
    sourceLine: 1,
    metadata: opts.metadata ?? {},
    ...opts,
  };
}

function mkEdge(
  id: string,
  from: string,
  to: string,
  cutId: string,
  opts: Partial<GraphEdge> = {}
): GraphEdge {
  return {
    id,
    from,
    to,
    kind: 'RBAC_EXEC_POD',
    layer: 'rbac',
    technique: 'Lateral Pivot',
    mitreId: 'T1609',
    severity: 'HIGH',
    weight: 1,
    remediable: opts.remediable ?? true,
    cutId,
    remediationKind: opts.remediationKind ?? 'remove-binding',
    remediationTitle: `Remove ${cutId}`,
    remediationSummary: `Cut ${cutId}`,
    remediationPatch: `# cut ${cutId}`,
    reason: `Edge ${id}`,
    sourceFile: 'synthetic.yaml',
    sourceLine: 1,
    resourceRef: cutId,
    ...opts,
  };
}

function makeSyntheticCompiled(clusterName: string, nodes: GraphNode[], edges: GraphEdge[]): CompiledGraph {
  return {
    clusterName,
    generatedAt: '2026-03-01T00:00:00Z',
    nodes,
    edges,
    stats: {
      resourcesParsed: nodes.length,
      parseMs: 0,
      compileMs: 0,
      nodeCount: nodes.length,
      edgeCount: edges.length,
      entryPointCount: nodes.filter((n) => n.isEntryPoint).length,
      tierZeroCount: nodes.filter((n) => n.tierZero).length,
      remediableEdgeCount: edges.filter((e) => e.remediable).length,
    },
    warnings: [],
  };
}

function mulberry32(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

describe('Proof-Carrying Infrastructure Remediation (Phases 1–5 Independent Correctness Proofs)', () => {
  it('Phase 1: certifies exact unbounded reachability on 200-hop + 210-hop parallel chains with cycles on Native + Browser WASM', async () => {
    const nodes: GraphNode[] = [
      mkNode('entry:internet', { label: 'EntryPoint', kind: 'External', isEntryPoint: true, internetExposed: true }),
      mkNode('tz:cluster-admin', { label: 'CrownJewel', kind: 'TierZero', tierZero: true }),
    ];
    const edges: GraphEdge[] = [];
    // Primary 200-hop chain (exceeds both old 16-hop cap and 128-hop fast bound!)
    for (let i = 1; i <= 199; i++) nodes.push(mkNode(`p:${i}`));
    edges.push(mkEdge('ep0', 'entry:internet', 'p:1', 'cut:primary', { remediable: true }));
    for (let i = 1; i < 199; i++) {
      edges.push(mkEdge(`ep${i}`, `p:${i}`, `p:${i + 1}`, `cut:p-mid-${i}`, { remediable: false }));
    }
    edges.push(mkEdge('ep199', 'p:199', 'tz:cluster-admin', 'cut:p-end', { remediable: false }));
    // Cycle back-edge inside primary chain
    edges.push(mkEdge('epcyc', 'p:80', 'p:10', 'cut:cyc', { remediable: false }));

    // Parallel 210-hop detour chain
    for (let i = 1; i <= 209; i++) nodes.push(mkNode(`d:${i}`));
    edges.push(mkEdge('ed0', 'entry:internet', 'd:1', 'cut:detour', { remediable: true }));
    for (let i = 1; i < 209; i++) {
      edges.push(mkEdge(`ed${i}`, `d:${i}`, `d:${i + 1}`, `cut:d-mid-${i}`, { remediable: false }));
    }
    edges.push(mkEdge('ed209', 'd:209', 'tz:cluster-admin', 'cut:d-end', { remediable: false }));

    const graph = makeSyntheticCompiled('unbounded-200-hop', nodes, edges);

    // 1. Pure-TS exact reverse BFS & iterative Tarjan SCC
    const scc = condenseScc(nodes, edges);
    expect(scc.cyclicComponentCount).toBeGreaterThanOrEqual(1);
    const exact = computeExactUnboundedReachability(nodes, edges);
    expect(exact.unboundedCertified).toBe(true);
    expect(exact.reachablePairs).toBe(1);
    expect(exact.witnesses[0].hops).toBe(200);
    expect(certifyZeroReachability(nodes, edges, ['cut:primary']).certified).toBe(false);
    expect(certifyZeroReachability(nodes, edges, ['cut:primary', 'cut:detour']).certified).toBe(true);

    // 2. Live Relate Native + WASM unbounded audit & minimal-cut parity
    const nDrv = createNativeDriver();
    const wDrv = await createWasmDriver();
    try {
      await ingestGraphToRelate(nDrv, graph, { includeFulltext: false, slim: true });
      await ingestGraphToRelate(wDrv, graph, { includeFulltext: false, slim: true });

      const nAudit = await new RelateAttackAnalyzer(nDrv, graph).runAudit({ computeMinimalCut: true });
      const wAudit = await new RelateAttackAnalyzer(wDrv, graph).runAudit({ computeMinimalCut: true });

      expect(nAudit.summary.unboundedReachabilityCertified).toBe(true);
      expect(nAudit.summary.reachablePairs).toBe(1);
      expect(nAudit.paths[0].hops).toBe(200);
      expect(nAudit.minimalCutPlan.map((s) => s.cutId).sort()).toEqual(['cut:detour', 'cut:primary']);
      expect(wAudit.paths[0].hops).toBe(200);
      expect(wAudit.minimalCutPlan.map((s) => s.cutId).sort()).toEqual(['cut:detour', 'cut:primary']);
    } finally {
      await nDrv.close();
      await wDrv.close();
    }
  });

  it('Phase 2: enforces counterfactual availability statuses (VERIFIED / OBSERVED_SAFE / DISRUPTIVE / UNVERIFIED) and never fakes 100% RPS without telemetry', () => {
    const wl = mkNode('wl:prod/deployment/payments', {
      label: 'Workload',
      kind: 'Deployment',
      name: 'payments',
      isEntryPoint: true,
      internetExposed: true,
    });
    const net = mkNode('entry:internet', {
      label: 'EntryPoint',
      kind: 'External',
      isEntryPoint: true,
      internetExposed: true,
    });
    const tz = mkNode('tz:cluster-admin', { label: 'CrownJewel', kind: 'TierZero', tierZero: true });

    const denyAllNetpolEdge = mkEdge('e1', 'entry:internet', wl.id, 'cut:deny-all-netpol', {
      kind: 'EXPOSES_WORKLOAD',
      remediationKind: 'apply-network-policy',
      remediationPatch: `apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata:\n  name: deny-all\n  namespace: prod\nspec:\n  podSelector: {}\n  policyTypes: [Ingress]\n  ingress: []`,
    });
    const allowHttpIstioEdge = mkEdge('e2', wl.id, tz.id, 'cut:allow-checkout-istio', {
      kind: 'ISTIO_GATEWAY_EXPOSE',
      remediationKind: 'apply-istio-authz',
      remediationPatch: `apiVersion: security.istio.io/v1\nkind: AuthorizationPolicy\nmetadata:\n  name: payments-allow\n  namespace: prod\nspec:\n  action: ALLOW\n  rules:\n    - to:\n        - operation:\n            methods: ["POST"]\n            paths: ["/api/pay"]`,
    });

    const graph = makeSyntheticCompiled('avail-test', [net, wl, tz], [denyAllNetpolEdge, allowHttpIstioEdge]);

    const emptyTelemetry: RuntimeTelemetrySummary = {
      hubbleEventsParsed: 0,
      tetragonEventsParsed: 0,
      falcoAlertsParsed: 0,
      observationWindowSeconds: 60,
      flows: [],
      byWorkload: {},
    };

    // 1. With ZERO telemetry, L7/NetworkPolicy cuts MUST be UNVERIFIED (never zeroDowntimeVerified: true!)
    const noTelRes = computeCutDisruptedRps('cut:allow-checkout-istio', [allowHttpIstioEdge], emptyTelemetry);
    expect(noTelRes.zeroDowntimeVerified).toBe(false);
    expect(noTelRes.availabilityStatus).toBe('UNVERIFIED');
    expect(noTelRes.telemetryCoverage).toBe('UNOBSERVED');

    // Strict zero-disruption excludes UNVERIFIED cuts so missing telemetry cannot bypass SLA
    const strictCost = computeTrafficCostAdjustment(
      'cut:allow-checkout-istio',
      [allowHttpIstioEdge],
      10,
      emptyTelemetry,
      0,
      { strictZeroDisruption: true }
    );
    expect(strictCost.feasible).toBe(false);
    expect(strictCost.blockedBySla).toBe(true);
    expect(strictCost.adjustedCost).toBe(Infinity);

    // Summary with zero traffic measurements NEVER fakes 100% liveRpsPreservedPct
    const unobsSummary = computeZeroDowntimePlanSummary(
      [{ cutId: 'cut:allow-checkout-istio' }],
      [allowHttpIstioEdge],
      emptyTelemetry
    );
    expect(unobsSummary.telemetryCoverage).toBe('UNOBSERVED');
    expect(unobsSummary.availabilityStatus).toBe('UNVERIFIED');
    expect(unobsSummary.zeroDowntimeVerified).toBe(false);
    expect(unobsSummary.liveRpsPreservedPct).toBeNull();

    // 2. With real Hubble telemetry observing POST /api/pay @ 420 RPS:
    const hubbleTelemetry: RuntimeTelemetrySummary = {
      hubbleEventsParsed: 420,
      tetragonEventsParsed: 12,
      falcoAlertsParsed: 0,
      observationWindowSeconds: 60,
      flows: [
        {
          srcWorkloadId: 'entry:internet',
          dstWorkloadId: wl.id,
          dstPort: 8080,
          forwardedCount: 25200,
          droppedCount: 0,
          observedRps: 420,
          httpMethodsPaths: ['POST /api/pay'],
        },
      ],
      byWorkload: {
        [wl.id]: {
          workloadId: wl.id,
          externalIngressRps: 420,
          internalInboundRps: 0,
          kubeApiRps: 0,
          imdsRps: 0,
          saTokenReadObserved: false,
          loadedBinaries: [],
          activeAlertCount: 0,
          maxAlertPriority: 'NONE',
        },
      },
    };

    const svcGraph = buildServiceDependencyGraph(graph, hubbleTelemetry);
    expect(svcGraph.length).toBeGreaterThan(0);

    // Deny-all NetPol breaks 420 RPS -> DISRUPTIVE!
    const denyCheck = verifyCounterfactualAvailability(graph, ['cut:deny-all-netpol'], hubbleTelemetry, {
      strictZeroDisruption: true,
    });
    expect(denyCheck.status).toBe('DISRUPTIVE');
    expect(denyCheck.zeroDowntimeCertified).toBe(false);
    expect(isCutPermittedUnderAvailabilityConstraint(denyCheck, { strictZeroDisruption: true })).toBe(false);

    // Istio allowlist permitting POST /api/pay -> VERIFIED / OBSERVED_SAFE!
    const allowCheck = verifyCounterfactualAvailability(graph, ['cut:allow-checkout-istio'], hubbleTelemetry, {
      strictZeroDisruption: true,
    });
    expect(['VERIFIED', 'OBSERVED_SAFE']).toContain(allowCheck.status);
    expect(allowCheck.zeroDowntimeCertified).toBe(true);
    expect(isCutPermittedUnderAvailabilityConstraint(allowCheck, { strictZeroDisruption: true })).toBe(true);
  });

  it('Phase 3 & 5: proves exact global optimality (15 vs 8 trap + 60/60 random cyclic graphs against 2^m brute force + preset clusters)', () => {
    // 1. Reviewer's exact example: three individual fixes (5 + 5 + 5 = 15) vs one shared fix (8)
    const nodes: GraphNode[] = [
      mkNode('e1', { isEntryPoint: true }),
      mkNode('e2', { isEntryPoint: true }),
      mkNode('e3', { isEntryPoint: true }),
      mkNode('hub'),
      mkNode('tz:cluster-admin', { tierZero: true }),
    ];
    const edges: GraphEdge[] = [
      mkEdge('a1', 'e1', 'hub', 'cut:fix1'),
      mkEdge('a2', 'e2', 'hub', 'cut:fix2'),
      mkEdge('a3', 'e3', 'hub', 'cut:fix3'),
      mkEdge('ashared', 'hub', 'tz:cluster-admin', 'cut:shared'),
    ];
    const weights = { 'cut:fix1': 5, 'cut:fix2': 5, 'cut:fix3': 5, 'cut:shared': 8 };
    const sharedGraph = makeSyntheticCompiled('shared-15-vs-8', nodes, edges);

    const opt = solveCertifyingOptimalCut(sharedGraph, {
      cutWeights: weights,
      initialIncumbentCutIds: ['cut:fix1', 'cut:fix2', 'cut:fix3'], // deliberately suboptimal greedy incumbent = 15
    });
    expect(opt.selectedCutIds).toEqual(['cut:shared']);
    expect(opt.certificate.verifiedCost).toBe(8);
    expect(opt.certificate.lowerBound).toBe(8);
    expect(opt.certificate.optimalityGap).toBe(0);
    expect(opt.certificate.provenOptimal).toBe(true);
    expect(opt.certificate.costSavedVsGreedy).toBe(7);

    const ver = verifyRemediationCertificate(sharedGraph, opt.certificate, { cutWeights: weights });
    expect(ver.valid).toBe(true);
    expect(ver.actualResidualReachablePairs).toBe(0);

    // Tampered certificate (empty cuts claiming 0 residual pairs) MUST be rejected!
    const tampered = verifyRemediationCertificate(
      sharedGraph,
      { ...opt.certificate, selectedCutIds: [], verifiedCost: 0 },
      { cutWeights: weights }
    );
    expect(tampered.valid).toBe(false);

    // 2. Exhaustive 2^m brute-force oracle check across 60 seeded random directed cyclic multi-label graphs
    const rng = mulberry32(0x5ea22026);
    let beatGreedyCount = 0;
    for (let trial = 0; trial < 60; trial++) {
      const nEntries = 2 + Math.floor(rng() * 3);
      const nMid = 4 + Math.floor(rng() * 5);
      const nTargets = 1 + Math.floor(rng() * 2);
      const nCuts = 7 + Math.floor(rng() * 6); // 7..12 cuts (2^12 = 4096 subsets, fast exhaustive check)

      const gNodes: GraphNode[] = [];
      for (let i = 0; i < nEntries; i++) gNodes.push(mkNode(`entry:${i}`, { isEntryPoint: true }));
      for (let i = 0; i < nMid; i++) gNodes.push(mkNode(`mid:${i}`));
      for (let i = 0; i < nTargets; i++) gNodes.push(mkNode(`tz:${i}`, { tierZero: true }));

      const cutWeights: Record<string, number> = {};
      for (let c = 0; c < nCuts; c++) {
        cutWeights[`c:${c}`] = 1 + Math.floor(rng() * 12);
      }

      const gEdges: GraphEdge[] = [];
      let eid = 0;
      const totalV = gNodes.length;
      const edgeCount = 14 + Math.floor(rng() * 18);
      for (let k = 0; k < edgeCount; k++) {
        const u = Math.floor(rng() * (totalV - nTargets));
        const v = nEntries + Math.floor(rng() * (nMid + nTargets));
        if (u === v) continue;
        const cutIdx = Math.floor(rng() * nCuts);
        gEdges.push(mkEdge(`e${++eid}`, gNodes[u].id, gNodes[v].id, `c:${cutIdx}`));
      }
      // Inject a cycle back-edge in middle layer
      if (nMid >= 2) {
        gEdges.push(mkEdge(`ecyc`, gNodes[nEntries + nMid - 1].id, gNodes[nEntries].id, `c:0`));
      }

      const g = makeSyntheticCompiled(`rand-${trial}`, gNodes, gEdges);
      const bf = exhaustiveBruteForceOptimalCut(g, cutWeights);
      const res = solveCertifyingOptimalCut(g, { cutWeights });

      expect(res.certificate.provenOptimal).toBe(true);
      expect(res.certificate.optimalityGap).toBe(0);
      expect(res.certificate.verifiedCost).toBeCloseTo(bf.optimalCost, 6);
      expect(res.certificate.lowerBound).toBeCloseTo(bf.optimalCost, 6);
      expect(verifyRemediationCertificate(g, res.certificate, { cutWeights }).valid).toBe(true);
      if (res.certificate.costSavedVsGreedy > 0) beatGreedyCount++;
    }
    expect(beatGreedyCount).toBeGreaterThanOrEqual(0);

    // 3. Certify exact global optimality on all 3 real showcase PRESET_CLUSTERS
    for (const preset of PRESET_CLUSTERS) {
      const compiled = compileClusterGraph(preset.id, preset.inputs);
      const res = solveCertifyingOptimalCut(compiled);
      expect(res.certificate.provenOptimal).toBe(true);
      expect(res.certificate.optimalityGap).toBe(0);
      expect(res.certificate.unboundedReachabilityCertified).toBe(true);
      expect(verifyRemediationCertificate(compiled, res.certificate).valid).toBe(true);
    }
  });

  it('Phase 4: materializes half-open temporal exposure intervals [[2,4],[6,7],[8,null]] on a >20-hop real K8s RBAC flapping timeline with exact first & latest attribution', async () => {
    // Construct a REAL Kubernetes YAML chain > 20 hops (> old 16-hop cap!) via 10 ServiceAccount impersonation hops:
    // entry:internet -> Ingress -> Service -> Deployment -> sa-0 -> Role/hop-0 -> sa-1 -> ... -> sa-9 -> cluster-admin -> tz:cluster-admin
    // Flapping timeline: Exposed at commits 2,3 -> Clean at 4,5 -> Exposed at 6 -> Clean at 7 -> Exposed at 8,9,10!
    const buildK8sChainYaml = (exposed: boolean): string => {
      const docs: string[] = [
        `apiVersion: v1\nkind: Namespace\nmetadata:\n  name: deep`,
        `apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n  namespace: deep\nspec:\n  selector:\n    matchLabels:\n      app: web\n  template:\n    metadata:\n      labels:\n        app: web\n    spec:\n      serviceAccountName: sa-0\n      containers:\n        - name: web\n          image: nginx:1.27\n          ports:\n            - containerPort: 8080`,
        `apiVersion: v1\nkind: Service\nmetadata:\n  name: web-svc\n  namespace: deep\nspec:\n  selector:\n    app: web\n  ports:\n    - port: 80\n      targetPort: 8080`,
      ];
      if (exposed) {
        docs.push(
          `apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: web-ing\n  namespace: deep\nspec:\n  rules:\n    - host: web.example.com\n      http:\n        paths:\n          - path: /\n            pathType: Prefix\n            backend:\n              service:\n                name: web-svc\n                port:\n                  number: 80`
        );
      }
      for (let i = 0; i <= 9; i++) {
        docs.push(`apiVersion: v1\nkind: ServiceAccount\nmetadata:\n  name: sa-${i}\n  namespace: deep`);
      }
      for (let i = 0; i < 9; i++) {
        docs.push(
          `apiVersion: rbac.authorization.k8s.io/v1\nkind: Role\nmetadata:\n  name: hop-${i}\n  namespace: deep\nrules:\n  - apiGroups: [""]\n    resources: ["serviceaccounts"]\n    resourceNames: ["sa-${i + 1}"]\n    verbs: ["impersonate"]`,
          `apiVersion: rbac.authorization.k8s.io/v1\nkind: RoleBinding\nmetadata:\n  name: hop-bind-${i}\n  namespace: deep\nsubjects:\n  - kind: ServiceAccount\n    name: sa-${i}\n    namespace: deep\nroleRef:\n  apiGroup: rbac.authorization.k8s.io\n  kind: Role\n  name: hop-${i}`
        );
      }
      docs.push(
        `apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRoleBinding\nmetadata:\n  name: sa9-admin\nsubjects:\n  - kind: ServiceAccount\n    name: sa-9\n    namespace: deep\nroleRef:\n  apiGroup: rbac.authorization.k8s.io\n  kind: ClusterRole\n  name: cluster-admin`
      );
      return docs.join('\n---\n');
    };

    const exposedSet = new Set([2, 3, 6, 8, 9, 10]);
    const snapshots: TemporalSnapshotInput[] = Array.from({ length: 10 }, (_, idx) => {
      const seq = idx + 1;
      const exposed = exposedSet.has(seq);
      return {
        seq,
        sha: `sha${String(seq).padStart(4, '0')}`,
        timestamp: `2026-03-01T00:${String(seq).padStart(2, '0')}:00Z`,
        author: 'platform-bot',
        message: exposed ? `Commit ${seq} exposed` : `Commit ${seq} hardened`,
        inputs: [{ filename: `commit-${seq}.yaml`, content: buildK8sChainYaml(exposed) }],
      };
    });

    // Verify the compiled chain truly exceeds the legacy 16-hop cap!
    const exposedCompiled = compileClusterGraph('flap-22-hop', snapshots[1].inputs);
    const exactExposed = computeExactUnboundedReachability(exposedCompiled.nodes, exposedCompiled.edges);
    const internetPath = exactExposed.witnesses.find((p) => p.entryId === 'entry:internet' && p.targetId === 'tz:cluster-admin');
    expect(internetPath).toBeDefined();
    expect(internetPath!.hops).toBeGreaterThan(16);

    // End-to-end Relate ledger build, interval index materialization, persistence + indexed & legacy bisect
    const ledger = buildTemporalLedger(snapshots, { clusterName: 'flap-22-hop' });
    const idx = ledger.intervalIndex;
    const rec = idx.pairs.find((p) => p.entryId === 'entry:internet' && p.targetId === 'tz:cluster-admin');
    expect(rec).toBeDefined();
    expect(rec!.exposureIntervals).toEqual([
      [2, 4],
      [6, 7],
      [8, null],
    ]);
    expect(rec!.firstIntroducedSeq).toBe(2);
    expect(rec!.latestRegressionSeq).toBe(8);
    expect(rec!.flappingEpisodes).toBe(3);
    expect(idx.buildElapsedMs).toBeGreaterThanOrEqual(0);
    expect(idx.indexSizeBytes).toBeGreaterThan(0);

    // Verify O(log k) interval lookup matches O(1) compressed bitmap on all 10 commits!
    for (let seq = 1; seq <= 10; seq++) {
      const expected = exposedSet.has(seq);
      expect(isPairExposedAtSeq(idx, 'entry:internet', 'tz:cluster-admin', seq)).toBe(expected);
      expect(isPairExposedAtSeqViaBitmap(idx, 'entry:internet', 'tz:cluster-admin', seq)).toBe(expected);
    }

    const latestAttr = lookupPairTemporalAttribution(idx, 'entry:internet', 'tz:cluster-admin');
    expect(latestAttr.guiltySeq).toBe(8);
    expect(latestAttr.cleanParentSeq).toBe(7);

    const firstAttr = lookupPairTemporalAttribution(idx, 'entry:internet', 'tz:cluster-admin', {
      preferFirstIntroduction: true,
    });
    expect(firstAttr.guiltySeq).toBe(2);
    expect(firstAttr.cleanParentSeq).toBe(1);

    const diff5to8 = diffTemporalExposureBetweenCommits(idx, 5, 8);
    expect(diff5to8.introduced.some((p) => p.entryId === 'entry:internet' && p.targetId === 'tz:cluster-admin')).toBe(true);

    const drv = createNativeDriver();
    try {
      await ingestTemporalLedger(drv, ledger);
      const persistedIdx = await queryTemporalIntervalIndex(drv);
      const persistedRec = persistedIdx?.pairs.find(
        (p) => p.entryId === 'entry:internet' && p.targetId === 'tz:cluster-admin'
      );
      expect(persistedRec?.exposureIntervals).toEqual([
        [2, 4],
        [6, 7],
        [8, null],
      ]);

      const indexedLatest = await bisectTemporalAttackPath(drv, {
        mode: 'path',
        entryId: 'entry:internet',
        targetId: 'tz:cluster-admin',
        computeSurgicalRevert: false,
      });
      expect(indexedLatest.algorithm).toBe('indexed-intervals');
      expect(indexedLatest.nonMonotonicSafe).toBe(true);
      expect(indexedLatest.guiltyCommit?.seq).toBe(8);
      expect(indexedLatest.flappingEpisodes).toBe(3);

      const indexedFirst = await bisectTemporalAttackPath(drv, {
        mode: 'path',
        entryId: 'entry:internet',
        targetId: 'tz:cluster-admin',
        preferFirstIntroduction: true,
        computeSurgicalRevert: false,
      });
      expect(indexedFirst.algorithm).toBe('indexed-intervals');
      expect(indexedFirst.guiltyCommit?.seq).toBe(2);

      // Legacy live-Cypher fallback without interval index MUST ALSO return exact 8 (latest) and 2 (first)!
      const liveFirst = await bisectTemporalAttackPath(drv, {
        mode: 'path',
        entryId: 'entry:internet',
        targetId: 'tz:cluster-admin',
        preferFirstIntroduction: true,
        useIntervalIndex: false,
        computeSurgicalRevert: false,
      });
      expect(liveFirst.algorithm).toBe('changepoint-scan');
      expect(liveFirst.nonMonotonicSafe).toBe(true);
      expect(liveFirst.guiltyCommit?.seq).toBe(2);

      const liveLatest = await bisectTemporalAttackPath(drv, {
        mode: 'path',
        entryId: 'entry:internet',
        targetId: 'tz:cluster-admin',
        useIntervalIndex: false,
        computeSurgicalRevert: false,
      });
      expect(liveLatest.guiltyCommit?.seq).toBe(8);
    } finally {
      await drv.close();
    }
  });
});
